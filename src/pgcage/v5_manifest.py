"""Compiler-anchored pgcage.lock/v7 capture and single-transaction verification (GD-05 / W2 Fork 2A + Fork 3).

Transaction protocol, identical for `capture_manifest_v7` and `check_manifest_v7`. Nothing outlives the one
transaction, so the protocol is natively safe behind PgBouncer `pool_mode = transaction`:

1. Connection opened with `autocommit=False, prepare_threshold=None` (no server-side prepared statements, no
   session state), then `BEGIN ISOLATION LEVEL REPEATABLE READ`.
2. `SET LOCAL search_path = ''`, `lock_timeout`, `statement_timeout`, `idle_in_transaction_session_timeout`,
   `transaction_timeout` (PG 17+) and `jit = off`.
3. `LOCK TABLE ONLY pgcage.coord_lock, pgcage.v_grant_invariants, pgcage.v_ledger_invariants IN ACCESS SHARE
   MODE`. Locking a view also locks every base ledger table it reads, and LOCK takes no snapshot, so the
   REPEATABLE READ snapshot is established AFTER migrations (which hold `ACCESS EXCLUSIVE` on `coord_lock`) are
   fenced out. A missing or unlockable relation is a `FAIL`, never a crash.
4. `in_recovery_start := pg_is_in_recovery()` (the first snapshot). `capture` refuses a hot standby.
5. Primary only: the compiler's invariant views are created as TEMP views, deparsed with `pg_get_viewdef`, and
   dropped again; then `SET TRANSACTION READ ONLY` (legal mid-transaction on PG 18.7, only ISOLATION LEVEL and
   READ WRITE are restricted after the first query). A top-level create+drop is used instead of a SAVEPOINT
   because a subtransaction that writes is assigned a second XID: the whole check consumes at most ONE XID and
   it is always rolled back (zero committed XIDs).
6. Every attestation query runs in that snapshot through the `_v7_check_*` domain helpers over one typed
   `_CheckCtx`. Finally `in_recovery_end := pg_is_in_recovery()`: a change means the server was promoted
   mid-check -> `INCOMPLETE` `STANDBY_PROMOTED_DURING_CHECK` (exit 2).
7. `ROLLBACK`. `55P03` -> `INCOMPLETE` `MIGRATION_LOCK_TIMEOUT` (with `pg_locks` holders read afterwards);
   `40001` or a recovery-conflict cancel -> `INCOMPLETE` `STANDBY_REPLAY_CONFLICT` (retried `max_rc_retries`
   times first).

Every check is anchored to deterministic compiler ground truth or to an intrinsic rule and runs as the plain
non-superuser `<prefix>_auditor`: only catalogs and functions readable by PUBLIC are used (never
`pg_file_settings`, `pg_hba_file_rules` or `pg_authid`). Intrinsic `FAIL` rules run at BOTH capture (which then
refuses to bless the state) and check. Invariant views are only evaluated by `check`, inside the same locked
snapshot, and never when any `FAIL` exists. Exit codes: `PASS`/`WARN` -> 0, any `FAIL` -> 1 (never downgraded,
including pre-connect lock/spec failures), otherwise any `INCOMPLETE` -> 2.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psycopg

from pgcage import __version__ as PGCAGE_VERSION
from pgcage.catalog import _USER_NSP_SQL, SQL_TEXT_EXECUTOR_FNS, callable_by, trigger_attachable_by
from pgcage.compiler import (
    BUILTIN_DET_COLLATION_SQL,
    DECIDING_GRANT_TRIGGER,
    DECIDING_GRANT_TRIGGER_FN,
    DELEGATED_GRANT_TRIGGER,
    DELEGATED_GRANT_TRIGGER_FN,
    RECEIPT_DURABILITY_TRIGGER,
    RECEIPT_DURABILITY_TRIGGER_FN,
    JOURNAL_RECEIPT_COLUMNS,
    JOURNAL_RECEIPT_REL,
    CompiledCage,
    TableCatalogInfo,
    compile_spec,
    introspect_spec_tables,
    journal_constraint_names,
    journal_forbidden_schema_owners,
    journal_max_amount,
    journal_owner_code_sql,
    journal_owner_separation_sql,
    journal_subscription_bypass_sql,
    projector_exposed_tables,
    projector_owner_code_sql,
    unique_key_index_sql,
    validate_journal_catalog,
)
from pgcage.phantom_compiler import (
    PHANTOM_GATE_TRIGGER,
    PHANTOM_INVARIANT_KEYS,
    PHANTOM_INVARIANT_VIEW,
    PHANTOM_S4_REVOKED_PROCS,
    PHANTOM_UNDO_DURABILITY_TRIGGER,
    PhantomCatalog,
    introspect_phantom_tables,
    phantom_trigger_name,
    render_phantom_invariant_view_sql,
)
from pgcage.roles import (
    V5_AUDITOR_READ_TABLES,
    V5_DELEGATION_TABLES,
    V5_LEDGER_TABLES,
    V5_PHANTOM_AUDITOR_READ_TABLES,
    V5_PHANTOM_TABLES,
    V5RoleRegistry,
    v5_ledger_tables,
)
from pgcage.schema_ir import (
    CONTRACT_FORMAT_VERSION,
    ENGINE_SCHEMA_VERSION,
    LEDGER_NULLABLE_COLUMNS,
    expected_ledger_columns,
    render_canonical_invariant_view_temp_sql,
    verify_invariant_view_truth,
)
from pgcage.spec import JOURNAL_EVIDENCE, CageSpec, JournalSpec, SpecError, parse_canonical_spec

LOCK_FORMAT_V7 = "pgcage.lock/v7"
_INFORMATIONAL_INVARIANT_KEYS = frozenset({"agent_grants_without_on_behalf_of"})
_WARN_INVARIANT_KEYS = frozenset({"stale_reconcile_count", "unprojected_reconciled_count"})

EXPECTED_GRANT_INV_KEYS = frozenset({
    "ttl_over_28800s",
    "agent_ttl_over_900s",
    "mixed_or_unknown_scopes",
    "bad_scope_sets",
    "agent_without_tenant",
    "single_tenant_violation",
    "reconcile_without_tenant",
    "global_scope_mismatch",
    "global_scope_disallowed",
    "pool_caps_on_approver",
    "bad_pool_caps",
    "minted_in_future",
    "bad_identity",
    "bad_minted_by",
    "identity_too_long",
    "missing_required_on_behalf_of",
    "agent_grants_without_on_behalf_of",
})

EXPECTED_LEDGER_INV_KEYS = frozenset({
    "missing_events",
    "status_mismatch",
    "seq_gaps",
    "bad_initial_event",
    "broken_event_chain",
    "illegal_transitions",
    "executed_missing_evidence",
    "four_eyes_violations",
    "approver_event_mismatch",
    "executed_at_drift",
    "amount_args_mismatch",
    "pool_mismatch",
    "subject_key_encoding_bad",
    "spec_rev_ahead",
    "receipt_ref_mismatch",
    "stale_reconcile_count",
    "unprojected_reconciled_count",
})

_CAGE_SCHEMAS = ("pgcage", "pgcage_api", "agent_api")
_INVARIANT_VIEWS = ("pgcage.v_grant_invariants", "pgcage.v_ledger_invariants")
_COORD_LOCK_REL = "pgcage.coord_lock"
# Relations locked ACCESS SHARE at the start of every attestation transaction (views lock their base tables).
_ATTESTATION_LOCK_RELS = (_COORD_LOCK_REL, *_INVARIANT_VIEWS)
_EXPECTED_CAGE_RELATIONS = frozenset(V5_LEDGER_TABLES) | frozenset({
    "pgcage.actions_id_seq",
    "pgcage.admin_events_id_seq",
    "pgcage.v_grant_invariants",
    "pgcage.v_ledger_invariants",
})
# Predefined roles that bypass object ACLs (read/write every table, VACUUM FULL/LOCK any table, server files).
_BROAD_PREDEFINED_ROLES = (
    "pg_read_all_data", "pg_write_all_data", "pg_maintain",
    "pg_execute_server_program", "pg_read_server_files", "pg_write_server_files",
)
# Parameters whose server/role/database value or SET/ALTER SYSTEM privilege silently disables cage enforcement:
# `session_replication_role = replica` stops every FK RI trigger (ledger + journal bijection); `row_security`
# changes how RLS-protected bound tables behave for the reader roles.
_GUARDED_PARAMETERS = ("session_replication_role", "row_security")
_RELATION_WRITE_PRIVS = frozenset({"INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN"})
# Declared platform admins and their INHERIT members (privileges, not a bare or SET-only membership: Sol B9 / Neon P2-2).
_PLATFORM_ADMIN_SQL = ("EXISTS (SELECT 1 FROM pg_catalog.pg_roles pa WHERE pa.rolname = ANY (%(pa)s) "
                       "AND pg_catalog.pg_has_role({x}.oid, pa.oid, 'USAGE'))")
_DEFAULT_ACL_WRITE_PRIVS = _RELATION_WRITE_PRIVS | {"CREATE"}
_SEQUENCE_WRITE_PRIVS = frozenset({"USAGE", "UPDATE"})  # USAGE permits nextval() (Sol B15)
_JOURNAL_PROJECTOR_PRIVS = frozenset({"SELECT", "INSERT", "UPDATE", "DELETE"})
_RI_ACTION_FN = {"a": "noaction", "r": "restrict", "c": "cascade", "n": "setnull", "d": "setdefault"}
# W17 AB-5: only these RI triggers inherit the constraint's deferral flags; RESTRICT/CASCADE/SET NULL/SET DEFAULT
# action triggers are always created NOT DEFERRABLE, even on a DEFERRABLE INITIALLY DEFERRED foreign key.
_DEFERRABLE_RI_FNS = frozenset({"RI_FKey_check_ins", "RI_FKey_check_upd", "RI_FKey_noaction_del", "RI_FKey_noaction_upd"})
_DECIDING_GRANT_TRIGGERDEF = (
    f"CREATE CONSTRAINT TRIGGER {DECIDING_GRANT_TRIGGER} AFTER INSERT ON pgcage.action_events DEFERRABLE INITIALLY "
    f"DEFERRED FOR EACH ROW WHEN (((new.detail ? 'grant_sha256'::text) OR (new.detail ? 'verify_claim_action_id'::text))) "
    f"EXECUTE FUNCTION {DECIDING_GRANT_TRIGGER_FN}"
)
_DELEGATED_GRANT_TRIGGERDEF = (
    f"CREATE CONSTRAINT TRIGGER {DELEGATED_GRANT_TRIGGER} AFTER INSERT ON pgcage.grants DEFERRABLE INITIALLY DEFERRED "
    f"FOR EACH ROW WHEN ((new.parent_grant_sha256 IS NOT NULL)) EXECUTE FUNCTION {DELEGATED_GRANT_TRIGGER_FN}"
)
_RECEIPT_DURABILITY_TRIGGERDEF = (
    f"CREATE CONSTRAINT TRIGGER {RECEIPT_DURABILITY_TRIGGER} AFTER INSERT ON pgcage.projection_receipts DEFERRABLE "
    f"INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {RECEIPT_DURABILITY_TRIGGER_FN}"
)
_PHANTOM_GATE_TRIGGERDEF = (
    f"CREATE CONSTRAINT TRIGGER {PHANTOM_GATE_TRIGGER} AFTER INSERT OR UPDATE ON pgcage.phantom_tx_gate DEFERRABLE "
    "INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION pgcage._ph_gate_refuse()"
)
_PHANTOM_UNDO_DURABILITY_TRIGGERDEF = (
    f"CREATE CONSTRAINT TRIGGER {PHANTOM_UNDO_DURABILITY_TRIGGER} AFTER INSERT ON pgcage.phantom_undo_journal DEFERRABLE "
    f"INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {RECEIPT_DURABILITY_TRIGGER_FN}"
)
_PHANTOM_ACTION_GEN_COLS = frozenset({"phantom_exec_uid", "phantom_exec_gen", "phantom_exec_ref"})
_PHANTOM_ACTION_GEN_EXPRS: dict[str, frozenset[str]] = {
    "phantom_exec_uid": frozenset({
        'CASE WHEN (((status COLLATE "C") = \'EXECUTED\'::text) AND ((verb COLLATE "C") = ANY (ARRAY[\'phantom_apply\'::text, \'phantom_undo\'::text]))) THEN action_uid ELSE NULL::uuid END',
    }),
    "phantom_exec_gen": frozenset({
        'CASE WHEN (((status COLLATE "C") = \'EXECUTED\'::text) AND ((verb COLLATE "C") = ANY (ARRAY[\'phantom_apply\'::text, \'phantom_undo\'::text]))) THEN claim_generation ELSE NULL::integer END',
    }),
    "phantom_exec_ref": frozenset({
        'CASE WHEN (((status COLLATE "C") = \'EXECUTED\'::text) AND ((verb COLLATE "C") = ANY (ARRAY[\'phantom_apply\'::text, \'phantom_undo\'::text]))) THEN (external_ref COLLATE "C") ELSE NULL::text END',
    }),
}


def _spec_meta(spec: CageSpec, coord_key: int) -> dict[str, Any]:
    """The `install_meta` / lock `compiled` flags the canonical spec and compiler fix (W5 Neon B-03 / Sol B-3: an edited
    lock field can no longer bless a drifted live flag)."""
    return {"allow_global_approver": spec.allow_global_approver, "require_on_behalf_of": spec.require_on_behalf_of,
            "compat_v04": spec.compat_v04, "tenancy": spec.tenancy, "tenant_type": spec.tenant_type,
            "role_prefix": spec.role_prefix, "schema_version": ENGINE_SCHEMA_VERSION, "coord_lock_key": coord_key}


def _spec_table_columns(tbl: Any) -> list[str]:
    return sorted(set(tbl.columns) | set(tbl.key_columns) | ({tbl.tenant_column} if tbl.tenant_column else set()))


def _expected_cage_relations(delegation: bool, phantom: bool = False) -> frozenset[str]:
    rels = _EXPECTED_CAGE_RELATIONS | frozenset(V5_DELEGATION_TABLES) if delegation else _EXPECTED_CAGE_RELATIONS
    if phantom:
        rels = rels | frozenset(V5_PHANTOM_TABLES) | frozenset({PHANTOM_INVARIANT_VIEW, "pgcage.phantom_refuse_seq"})
    return rels


@dataclass(frozen=True)
class V7Finding:
    code: str
    severity: str  # FAIL | WARN | INCOMPLETE
    message: str
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "severity": self.severity, "message": self.message, "detail": self.detail}


@dataclass
class V7CheckResult:
    status: str  # PASS | FAIL | INCOMPLETE
    exit_code: int  # 0 | 1 | 2
    findings: list[V7Finding] = field(default_factory=list)
    invariants: dict[str, Any] = field(default_factory=dict)
    backend_pid: int | None = None
    spec_rev: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": "pgcage.check/v7",
            "status": self.status,
            "exit_code": self.exit_code,
            "backend_pid": self.backend_pid,
            "spec_rev": self.spec_rev,
            "findings": [f.to_dict() for f in self.findings],
            "invariants": self.invariants,
        }


def _sha256_str(s: str) -> str:
    return hashlib.sha256(s.strip().encode("utf-8")).hexdigest()


def _spec_json_digest(obj: Any) -> str:
    """SHA-256 of a stored `spec_revisions.spec` value re-serialized exactly like `CageSpec.canonical_json()`.

    JSONB normalizes key order and whitespace, and every canonical spec value round-trips losslessly through
    JSON, so this reproduces the digest the engine stored without re-parsing (historical specs written by older
    engine versions stay verifiable even if today's grammar changed).
    """
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _parse_semver(v: str) -> tuple[int, ...]:
    parts = []
    for tok in v.split("."):
        digits = "".join(ch for ch in tok if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


# ---------------------------------------------------------------------------------------------------------------
# Compiler routine contract (argument names / modes / all-argument types / set-returning / defaults / rows)
# ---------------------------------------------------------------------------------------------------------------

_ROUTINE_HEADER_RE = re.compile(r"CREATE OR REPLACE FUNCTION (.+?)\nLANGUAGE ", re.S)
_ARG_MODES = {"IN": "i", "OUT": "o", "INOUT": "b", "VARIADIC": "v"}
_TYPE_ALIASES = {
    "int": "integer", "int4": "integer", "int8": "bigint", "int2": "smallint",
    "bool": "boolean", "float8": "double precision", "float4": "real", "decimal": "numeric",
    "varchar": "character varying", "char": "character", "timestamptz": "timestamp with time zone",
    "timestamp": "timestamp without time zone", "timetz": "time with time zone", "time": "time without time zone",
}


def _norm_type(raw: str) -> str:
    """Canonicalize a compiler-written type name to `pg_catalog.format_type(oid, NULL)` spelling."""
    t = " ".join(raw.strip().split()).lower()
    if t.startswith("pg_catalog."):
        t = t[len("pg_catalog."):]
    suffix = ""
    while t.endswith("[]"):
        suffix += "[]"
        t = t[:-2].rstrip()
    return _TYPE_ALIASES.get(t, t) + suffix


def _norm_default(expr: str, typ: str) -> str:
    """`pg_get_expr(proargdefaults, 0)` spelling of a compiler-written default (NULL, true/false, an integer, 'text' or
    'literal'::type): an untyped NULL or string literal is coerced to the parameter type."""
    expr = expr.strip()
    if expr.upper() == "NULL":
        return f"NULL::{typ}"
    return f"{expr}::{typ}" if expr.startswith("'") and "::" not in expr else expr


def _matching_paren(s: str, start: int) -> int | None:
    depth = 0
    quote: str | None = None
    for i in range(start, len(s)):
        ch = s[i]
        if quote is not None:
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
            if depth == 0:
                return i
    return None


def _split_top_level(s: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    quote: str | None = None
    for ch in s:
        if quote is not None:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_routine_header(header: str) -> tuple[str, dict[str, Any]] | None:
    """Parse one compiler routine header into `(regprocedure signature, pg_proc argument contract)`."""
    text = " ".join(header.split())
    lp = text.find("(")
    rp = _matching_paren(text, lp) if lp > 0 else None
    if rp is None:
        return None
    rest = text[rp + 1:].strip()
    if not rest.upper().startswith("RETURNS "):
        return None
    ret = rest[len("RETURNS "):].strip()
    names: list[str] = []
    modes: list[str] = []
    types: list[str] = []
    in_types: list[str] = []
    defaults: list[str] = []
    for param in _split_top_level(text[lp + 1:rp]):
        decl, *default = re.split(r"\s+DEFAULT\s+", param, maxsplit=1, flags=re.I)
        toks = decl.split()
        mode = _ARG_MODES.get(toks[0].upper()) if toks else None
        if mode is not None:
            toks = toks[1:]
        else:
            mode = "i"
        if len(toks) < 2:
            return None  # the compiler always names its parameters
        typ = _norm_type(" ".join(toks[1:]))
        names.append(toks[0])
        modes.append(mode)
        types.append(typ)
        if mode in ("i", "b", "v"):
            in_types.append(typ)
        if default:
            defaults.append(_norm_default(default[0], typ))
    retset = False
    if ret.upper().startswith("TABLE"):
        tlp = ret.find("(")
        trp = _matching_paren(ret, tlp) if tlp >= 0 else None
        if trp is None:
            return None
        for col in _split_top_level(ret[tlp + 1:trp]):
            toks = col.split()
            if len(toks) < 2:
                return None
            names.append(toks[0])
            modes.append("t")
            types.append(_norm_type(" ".join(toks[1:])))
        retset = True
    elif ret.upper().startswith("SETOF "):
        retset = True
    non_in = any(m != "i" for m in modes)
    sig = f"{text[:lp].strip()}({','.join(in_types)})"
    return sig, {
        "argnames": names or None,
        "argmodes": modes if non_in else None,
        "allargtypes": types if non_in else None,
        "retset": retset,
        "argdefaults": ", ".join(defaults) or None,
        "rows": 1000.0 if retset else 0.0,
    }


def _build_routine_contract(comp: CompiledCage) -> dict[str, dict[str, Any]]:
    """Derive the exact pg_proc argument contract of every compiled routine from the compiler's own SQL."""
    out: dict[str, dict[str, Any]] = {}
    for header in _ROUTINE_HEADER_RE.findall(comp.full_install_sql):
        parsed = _parse_routine_header(header)
        if parsed is not None and parsed[0] in comp.routine_meta:
            out[parsed[0]] = parsed[1]
    return out


# ---------------------------------------------------------------------------------------------------------------
# Catalog readers shared by capture and check
# ---------------------------------------------------------------------------------------------------------------

def _read_bound_table_rls(conn: psycopg.Connection, schema: str, table: str) -> tuple[bool, list[dict[str, Any]]]:
    row = conn.execute(
        """
        SELECT c.oid, c.relrowsecurity
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = %s AND c.relname = %s
        """,
        (schema, table),
    ).fetchone()
    if row is None:
        return False, []
    oid, rls_on = int(row[0]), bool(row[1])
    pols = [
        {
            "name": r[0],
            "cmd": str(r[1]),
            "permissive": bool(r[2]),
            "roles": sorted(r[3] or []),
            "qual": r[4],
            "with_check": r[5],
        }
        for r in conn.execute(
            """
            SELECT p.polname,
                   p.polcmd::pg_catalog.text,
                   p.polpermissive,
                   ARRAY(
                     SELECT CASE WHEN x = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(x) END
                       FROM pg_catalog.unnest(p.polroles) AS x
                   ),
                   pg_catalog.pg_get_expr(p.polqual, p.polrelid),
                   pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid)
              FROM pg_catalog.pg_policy p
             WHERE p.polrelid = %s
             ORDER BY p.polname
            """,
            (oid,),
        ).fetchall()
    ]
    return rls_on, pols


def _filter_cage_policies(
    pols: list[dict[str, Any]],
    own_rr: str,
    cage_pol_name: str,
) -> list[dict[str, Any]]:
    """Keep only cage-owned, reader-targeted, or restrictive policies for lock pinning (P4-F2 + X3-C).

    Chesterton's fence (W2 Fork 1): extra non-cage PERMISSIVE policies targeting other roles or PUBLIC (normal on
    Supabase) are deliberately neither pinned nor failed. They are not inert: PostgreSQL ORs every permissive qual,
    and while planning a read by `<reader>` it may evaluate (or constant-fold an IMMUTABLE call inside) a PUBLIC
    qual, so such a qual can raise an error (availability) or run owner-chosen code with the reader role's
    identity. Both are powers the untrusted bound-table owner already holds over its own table, and the
    DECLARE-less definer guard in every reader-owned routine stops that code from ever escalating to
    `<prefix>_owner` / `writer_fn` / `ops_fn`. RESTRICTIVE policies (which could hide rows from the cage) and any
    policy targeting `<reader>` are ALWAYS pinned and audited strictly (P3-15).
    """
    return [
        p for p in pols
        if p["name"] == cage_pol_name
        or own_rr in p.get("roles", [])
        or not p.get("permissive", True)
    ]


def _verify_bound_table_rls_policies(
    tkey: str,
    rls_on: bool,
    cur_pols: list[dict[str, Any]],
    own_rr: str,
    cage_pol_name: str,
    findings: list[V7Finding],
) -> None:
    """Intrinsic RLS policy check at BOTH capture and check (closes P3-15 / X3-C while allowing P4-F2!)."""
    cage_pol: dict[str, Any] | None = None
    for p in cur_pols:
        proles = set(p.get("roles", []))
        pcmd = str(p.get("cmd", ""))
        is_perm = bool(p.get("permissive", True))
        if p["name"] == cage_pol_name:
            cage_pol = p
            continue
        if not is_perm:
            if own_rr in proles or ("PUBLIC" in proles and pcmd in ("r", "*")):
                findings.append(V7Finding(
                    "BOUND_TABLE_RESTRICTIVE_POLICY", "FAIL",
                    f"{tkey}: prohibited RESTRICTIVE RLS policy {p['name']!r} targets {sorted(proles)} (cmd={pcmd!r})",
                ))
            continue
        if own_rr in proles:
            findings.append(V7Finding(
                "BOUND_TABLE_POLICY_DRIFT", "FAIL",
                f"{tkey}: unexpected non-cage RLS policy {p['name']!r} targets reader role {own_rr!r}",
            ))
    if rls_on:
        if cage_pol is None:
            findings.append(V7Finding(
                "BOUND_TABLE_POLICY_DRIFT", "FAIL",
                f"{tkey}: missing required cage RLS policy {cage_pol_name!r} while RLS is enabled",
            ))
        else:
            qnorm = " ".join(str(cage_pol.get("qual") or "").split()).lower()
            if (
                not cage_pol.get("permissive", False)
                or str(cage_pol.get("cmd", "")) != "r"
                or list(cage_pol.get("roles", [])) != [own_rr]
                or qnorm != "true"
                or cage_pol.get("with_check") is not None
            ):
                findings.append(V7Finding(
                    "BOUND_TABLE_POLICY_DRIFT", "FAIL",
                    f"{tkey}: cage RLS policy {cage_pol_name!r} does not match exact PERMISSIVE FOR SELECT TO {own_rr} USING (true)",
                ))


def _read_role_admins(conn: psycopg.Connection, roles: V5RoleRegistry) -> dict[str, list[str]]:
    """Non-superusers holding ADMIN on each cage role through ANY membership chain: PostgreSQL 16+ `is_admin_of_role`
    ignores INHERIT/SET, so a CREATEROLE member of an ADMIN holder may `ALTER ROLE ... PASSWORD` it (Opus B-1)."""
    out: dict[str, list[str]] = {r: [] for r in sorted(roles.all)}
    for rname, holder in conn.execute(
        """
        SELECT r.rolname, x.rolname
          FROM pg_catalog.pg_roles r
          JOIN pg_catalog.pg_roles x
            ON x.oid <> r.oid AND NOT x.rolsuper AND pg_catalog.pg_has_role(x.oid, r.oid, 'USAGE WITH ADMIN OPTION')
         WHERE r.rolname = ANY (%s)
         ORDER BY 1, 2
        """,
        (list(roles.all),),
    ).fetchall():
        out[rname].append(holder)
    return out


def _read_environment_metadata(conn: psycopg.Connection, roles: V5RoleRegistry, in_recovery: bool) -> dict[str, Any] | None:
    """Read cluster/DB environment metadata without invoking any live invariant definer.

    `in_recovery` is the single recovery sample taken at the start of the transaction (never re-sampled here, so
    a mid-check promotion cannot produce a mixed observation). Returns None when `install_meta` is empty.
    """
    ver_num = int(conn.execute("SELECT pg_catalog.current_setting('server_version_num')::pg_catalog.int4").fetchone()[0])
    meta = conn.execute(
        "SELECT pgcage_version, schema_version, role_prefix, tenancy, tenant_type, compat_v04, "
        "roles_managed, owner_mode, installer, coord_lock_key, allow_global_approver, require_on_behalf_of, "
        "upgraded_from_v04, role_creator, installation_id::pg_catalog.text, "
        "cluster_system_id, database_oid, database_name, timeline_id "
        "FROM ONLY pgcage.install_meta LIMIT 1"
    ).fetchone()
    if meta is None:
        return None
    meta_dict = {
        "pgcage_version": meta[0],
        "schema_version": int(meta[1]),
        "role_prefix": meta[2],
        "tenancy": meta[3],
        "tenant_type": meta[4],
        "compat_v04": bool(meta[5]),
        "roles_managed": bool(meta[6]),
        "owner_mode": meta[7],
        "installer": meta[8],
        "coord_lock_key": int(meta[9]),
        "allow_global_approver": bool(meta[10]),
        "require_on_behalf_of": bool(meta[11]),
        "upgraded_from_v04": bool(meta[12]),
        "role_creator": meta[13],
        "installation_id": meta[14],
        "cluster_system_id": int(meta[15]) if meta[15] is not None else None,
        "database_oid": int(meta[16]) if meta[16] is not None else None,
        "database_name": meta[17],
        "timeline_id": int(meta[18]) if meta[18] is not None else None,
    }

    # Live cluster/database/timeline identity for clone/restore & failover detection (P2 / P6 / P3 / v0.6)
    if in_recovery:
        id_row = conn.execute(
            """
            SELECT (SELECT system_identifier FROM pg_catalog.pg_control_system()),
                   d.oid::pg_catalog.int8,
                   d.datname,
                   (SELECT timeline_id FROM pg_catalog.pg_control_checkpoint()),
                   pg_catalog.current_setting('synchronous_standby_names'),
                   (SELECT min_recovery_end_timeline FROM pg_catalog.pg_control_recovery()),
                   (SELECT received_tli FROM pg_catalog.pg_stat_wal_receiver LIMIT 1)
              FROM pg_catalog.pg_database d
             WHERE d.datname = pg_catalog.current_database()
            """
        ).fetchone()
    else:
        id_row = conn.execute(
            """
            SELECT (SELECT system_identifier FROM pg_catalog.pg_control_system()),
                   d.oid::pg_catalog.int8,
                   d.datname,
                   ('x' || pg_catalog.substr(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_lsn()), 1, 8))
                       ::pg_catalog.bit(32)::pg_catalog.int4,
                   pg_catalog.current_setting('synchronous_standby_names'),
                   NULL::pg_catalog.int4,
                   NULL::pg_catalog.int4
              FROM pg_catalog.pg_database d
             WHERE d.datname = pg_catalog.current_database()
            """
        ).fetchone()
    checkpoint_tli = int(id_row[3])
    min_recovery_tli = int(id_row[5]) if (in_recovery and id_row[5] is not None and int(id_row[5]) > 0) else None
    received_tli = int(id_row[6]) if (in_recovery and id_row[6] is not None and int(id_row[6]) > 0) else None
    live_identity = {
        "cluster_system_id": int(id_row[0]),
        "database_oid": int(id_row[1]),
        "database_name": str(id_row[2]),
        "timeline_id": (received_tli if received_tli is not None else checkpoint_tli) if in_recovery else checkpoint_tli,
        "standby_checkpoint_timeline_id": checkpoint_tli if in_recovery else None,
        "standby_min_recovery_timeline_id": min_recovery_tli,
        "standby_received_timeline_id": received_tli,
        "timeline_verified": (received_tli is not None) if in_recovery else True,
    }
    sync_standby_names = str(id_row[4] or "")

    role_admins = _read_role_admins(conn, roles)

    # Active event triggers + bound function provenance (Sol B02 H6)
    evtr = [
        {
            "name": row[0],
            "event": row[1],
            "enabled": row[2],
            "owner": row[3],
            "tags": sorted(row[4] or []),
            "fn_schema": row[5],
            "fn_name": row[6],
            "fn_owner": row[7],
            "fn_secdef": bool(row[8]),
            "fn_lang": row[9],
            "fn_config": sorted(row[10] or []),
            "fn_body_sha256": _sha256_str(row[11] or ""),
        }
        for row in conn.execute(
            """
            SELECT e.evtname,
                   e.evtevent,
                   e.evtenabled::pg_catalog.text,
                   pg_catalog.pg_get_userbyid(e.evtowner),
                   e.evttags,
                   n.nspname,
                   p.proname,
                   pg_catalog.pg_get_userbyid(p.proowner),
                   p.prosecdef,
                   l.lanname,
                   p.proconfig,
                   p.prosrc
              FROM pg_catalog.pg_event_trigger e
              JOIN pg_catalog.pg_proc p ON p.oid = e.evtfoid
              JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
              JOIN pg_catalog.pg_language l ON l.oid = p.prolang
             ORDER BY e.evtname
            """
        ).fetchall()
    ]

    # Per-role connection limits & expiry on cage roles (Opus N14 + P4-B5 Vault rotation bounds)
    role_limits: dict[str, dict[str, Any]] = {}
    role_valid_remaining_s: dict[str, float | None] = {}
    for rname, connlim, valuntil, rem_s in conn.execute(
        """
        SELECT rolname,
               rolconnlimit,
               rolvaliduntil::pg_catalog.text,
               CASE
                 WHEN rolvaliduntil IS NULL THEN NULL
                 WHEN rolvaliduntil = 'infinity'::pg_catalog.timestamptz THEN 'infinity'::pg_catalog.float8
                 ELSE EXTRACT(EPOCH FROM (rolvaliduntil - pg_catalog.clock_timestamp()))::pg_catalog.float8
               END
          FROM pg_catalog.pg_roles
         WHERE rolname = ANY (%s)
         ORDER BY rolname
        """,
        (list(roles.all),),
    ).fetchall():
        role_limits[rname] = {"connlimit": int(connlim), "valid_until": valuntil}
        role_valid_remaining_s[rname] = float(rem_s) if rem_s is not None else None

    # Per-role GUC settings on cage roles and DB-wide ones (setrole = 0, catches Opus T32!). W8 (Sol B-3): a setting
    # scoped to this database (entry prefixed `db:`) overrides the cluster-wide one, so the two scopes stay apart.
    role_settings: dict[str, list[str]] = {r: [] for r in sorted(roles.all)}
    db_settings: list[str] = []
    for rname, in_db, cfg in conn.execute(
        """
        SELECT r.rolname, s.setdatabase <> 0, s.setconfig
          FROM pg_catalog.pg_db_role_setting s
          LEFT JOIN pg_catalog.pg_roles r ON r.oid = s.setrole
         WHERE (s.setrole = 0 OR r.rolname = ANY (%s))
           AND (s.setdatabase = 0 OR s.setdatabase = (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database()))
        """,
        (list(roles.all),),
    ).fetchall():
        scoped = ["db:" + c if in_db else c for c in cfg or ()]
        if rname is None:
            db_settings = sorted(set(db_settings) | set(scoped))
        else:
            role_settings[rname] = sorted(set(role_settings[rname]) | set(scoped))

    # Builtin pg_catalog routines (oid < 16384) as a whole: a CREATE OR REPLACE keeps the oid (Fable B-02). Hashed here,
    # not with pg_catalog.sha256, so a replaced builtin can never vouch for itself. W5 (Opus B-1, Neon B-10, Sol B-8):
    # an ALTER FUNCTION keeps the body too (owner, volatility, support function, defaults, EXECUTE ACL).
    builtin_sha = hashlib.sha256(json.dumps(conn.execute(
        """
        SELECT p.oid::pg_catalog.int8, p.prolang::pg_catalog.int8, p.prosecdef, p.proconfig, p.prosrc,
               p.prosqlbody::pg_catalog.text, p.proowner::pg_catalog.int8, p.probin, p.prosupport::pg_catalog.oid::pg_catalog.int8,
               p.proargdefaults::pg_catalog.text, p.provolatile::pg_catalog.text, p.proisstrict, p.proleakproof,
               p.proacl::pg_catalog.text
          FROM pg_catalog.pg_proc p
         WHERE p.pronamespace = 'pg_catalog'::pg_catalog.regnamespace AND p.oid < 16384
         ORDER BY 1
        """
    ).fetchall(), separators=(",", ":")).encode("utf-8")).hexdigest()

    # Raised or paused tenant limit overrides (cap above the pool's, or a spend freeze: Fable B-07)
    raised = [
        {
            "tenant_id": row[0],
            "pool": row[1],
            "cap_units": row[2],
            "cap_count": row[3],
            "paused": bool(row[4]),
        }
        for row in conn.execute(
            """
            SELECT tl.tenant_id, tl.pool, tl.cap_units, tl.cap_count, tl.paused
              FROM ONLY pgcage.tenant_limits tl
              JOIN ONLY pgcage.pools pl ON pl.pool = tl.pool
             WHERE tl.paused
                OR (tl.cap_units IS NOT NULL AND tl.cap_units > pl.cap_units)
                OR (tl.cap_count IS NOT NULL AND tl.cap_count > pl.cap_count)
             ORDER BY tl.tenant_id, tl.pool
            """
        ).fetchall()
    ]

    return {
        "server_version_num": ver_num,
        "meta": meta_dict,
        "live_identity": live_identity,
        "synchronous_standby_names": sync_standby_names,
        "in_recovery": in_recovery,
        "role_admins": role_admins,
        "role_limits": role_limits,
        "role_valid_remaining_s": role_valid_remaining_s,
        "event_triggers": evtr,
        "role_settings": role_settings,
        "db_settings": db_settings,
        "raised_tenant_limits": raised,
        "builtin_routines_sha256": builtin_sha,
    }


def _read_ledger_schema_fingerprint(
    conn: psycopg.Connection, delegation: bool = False, *, phantom: bool = False,
) -> dict[str, Any]:
    """Full structural fingerprint of every ledger table: persistence, columns/defaults/collations/generated,
    constraint definitions (including PG 18 NOT NULL constraints, contype 'n') with validation and enforcement
    flags, and index definitions (Opus NF-1 / N01b-N16 / Sol B02 / W1-08 F-05).
    """
    out: dict[str, Any] = {}
    for ltbl in v5_ledger_tables(delegation, phantom=phantom):
        sn, rn = ltbl.split(".", 1)
        trow = conn.execute(
            """
            SELECT c.oid, c.relpersistence::pg_catalog.text
              FROM pg_catalog.pg_class c
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = %s AND c.relname = %s AND c.relkind = 'r'
            """,
            (sn, rn),
        ).fetchone()
        if trow is None:
            continue
        oid, pers = int(trow[0]), str(trow[1])
        cols = [
            {
                "name": r[0],
                "type": r[1],
                "collation": r[2] or "",
                "not_null": bool(r[3]),
                "default": r[4],
                "identity": str(r[5] or ""),
                "generated": str(r[6] or ""),
            }
            for r in conn.execute(
                """
                SELECT a.attname,
                       pg_catalog.format_type(a.atttypid, a.atttypmod),
                       co.collname,
                       a.attnotnull,
                       pg_catalog.pg_get_expr(ad.adbin, ad.adrelid),
                       a.attidentity::pg_catalog.text,
                       a.attgenerated::pg_catalog.text
                  FROM pg_catalog.pg_attribute a
                  LEFT JOIN pg_catalog.pg_collation co ON co.oid = a.attcollation
                  LEFT JOIN pg_catalog.pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
                 WHERE a.attrelid = %s AND a.attnum > 0 AND NOT a.attisdropped
                 ORDER BY a.attname
                """,
                (oid,),
            ).fetchall()
        ]
        cons = [
            {
                "name": r[0],
                "type": str(r[1]),
                "validated": bool(r[2]),
                "def": r[3],
                "enforced": bool(r[4]),
            }
            for r in conn.execute(
                """
                SELECT con.conname,
                       con.contype::pg_catalog.text,
                       con.convalidated,
                       pg_catalog.pg_get_constraintdef(con.oid, true),
                       COALESCE((pg_catalog.to_jsonb(con) OPERATOR(pg_catalog.->>) 'conenforced')::pg_catalog.bool, true)
                  FROM pg_catalog.pg_constraint con
                 WHERE con.conrelid = %s AND con.contype IN ('p', 'u', 'c', 'f', 'x', 'n')
                 ORDER BY con.conname
                """,
                (oid,),
            ).fetchall()
        ]
        idxs = [
            {
                "name": r[0],
                "unique": bool(r[1]),
                "valid": bool(r[2]),
                "ready": bool(r[3]),
                "def": r[4],
            }
            for r in conn.execute(
                """
                SELECT ic.relname,
                       i.indisunique,
                       i.indisvalid,
                       i.indisready,
                       pg_catalog.pg_get_indexdef(i.indexrelid)
                  FROM pg_catalog.pg_index i
                  JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
                 WHERE i.indrelid = %s
                 ORDER BY ic.relname
                """,
                (oid,),
            ).fetchall()
        ]
        out[ltbl] = {
            "persistence": pers,
            "columns": cols,
            "constraints": cons,
            "indexes": idxs,
        }
    return out


def _read_retired_policy_rows(conn: psycopg.Connection) -> dict[str, list[dict[str, Any]]]:
    """Read retired/unbound historical policy rows so ghost row injection (Opus N15) is caught. W6 (Neon B-07): with
    every immutable column `v_ledger_invariants` and `IMMUTABLE_RESURRECTION_REFUSED` still judge them by."""
    def rows(cols: str, rel: str, retired: str, order: str) -> list[dict[str, Any]]:
        cur = conn.execute(f"SELECT {cols}, {retired} FROM ONLY {rel} WHERE {retired} IS NOT NULL ORDER BY {order}")
        return [dict(zip([d.name for d in cur.description], r, strict=True)) for r in cur.fetchall()]

    return {
        "pgcage.pools": rows("pool, kind, unit", "pgcage.pools", "retired_rev", "pool"),
        "pgcage.bound_tables": rows("table_key, schema_name, table_name, owner_role, reader_role, tenant_column, "
                                    "key_columns, key_types, owner_grant_mode", "pgcage.bound_tables", "unbound_rev", "table_key"),
        "pgcage.verbs": rows("verb, kind, pool, table_key, balance_id, subject_mode, subject_arg, amount_arg",
                             "pgcage.verbs", "retired_rev", "verb"),
        "pgcage.readers": rows("reader, table_key, mode", "pgcage.readers", "retired_rev", "reader"),
    }


def _read_invariant_views_with_truth(
    conn: psycopg.Connection,
    *,
    phantom: bool = False,
) -> tuple[dict[str, dict[str, Any]], dict[str, tuple[str, set[str]]]]:
    """Read metadata + raw viewdef & pg_depend base tables for lock-pinnable invariant views (Sol R1 + PC6)."""
    out: dict[str, dict[str, Any]] = {}
    raw_truth: dict[str, tuple[str, set[str]]] = {}
    view_list = (*_INVARIANT_VIEWS, PHANTOM_INVARIANT_VIEW) if phantom else _INVARIANT_VIEWS
    for vfqn in view_list:
        sn, vn = vfqn.split(".", 1)
        row = conn.execute(
            """
            SELECT c.oid,
                   pg_catalog.pg_get_userbyid(c.relowner),
                   c.reloptions,
                   pg_catalog.pg_get_viewdef(c.oid, true)
              FROM pg_catalog.pg_class c
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = %s AND c.relname = %s AND c.relkind = 'v'
            """,
            (sn, vn),
        ).fetchone()
        if row is None:
            continue
        void, owner, opts, vdef = int(row[0]), row[1], sorted(row[2] or ()), row[3] or ""
        dep_tables = {
            f"{r[0]}.{r[1]}"
            for r in conn.execute(
                """
                SELECT DISTINCT rn.nspname, rc.relname
                  FROM pg_catalog.pg_rewrite rw
                  JOIN pg_catalog.pg_depend d
                    ON d.classid = 'pg_catalog.pg_rewrite'::pg_catalog.regclass AND d.objid = rw.oid
                  JOIN pg_catalog.pg_class rc
                    ON d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass AND rc.oid = d.refobjid
                  JOIN pg_catalog.pg_namespace rn ON rn.oid = rc.relnamespace
                 WHERE rw.ev_class = %s AND rw.rulename = '_RETURN' AND rc.oid <> %s
                """,
                (void, void),
            ).fetchall()
        }
        raw_truth[vfqn] = (vdef, dep_tables)
        acls: dict[str, list[str]] = {}
        grant_opts: list[str] = []
        for grantee, priv, is_opt in conn.execute(
            """
            SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END,
                   a.privilege_type,
                   a.is_grantable
              FROM pg_catalog.pg_class c,
                   LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
             WHERE c.oid = %s
            """,
            (void,),
        ).fetchall():
            if grantee == owner:
                continue
            if is_opt:
                grant_opts.append(f"{grantee}:{priv}")
            acls.setdefault(grantee, []).append(priv)
        rules = [
            r[0]
            for r in conn.execute(
                "SELECT rulename FROM pg_catalog.pg_rewrite WHERE ev_class = %s ORDER BY rulename",
                (void,),
            ).fetchall()
        ]
        trgs = [
            r[0]
            for r in conn.execute(
                "SELECT tgname FROM pg_catalog.pg_trigger WHERE tgrelid = %s AND NOT tgisinternal ORDER BY tgname",
                (void,),
            ).fetchall()
        ]
        col_acls = [
            f"{r[0]}:{r[1]}:{r[2]}"
            for r in conn.execute(
                """
                SELECT att.attname,
                       CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END,
                       a.privilege_type
                  FROM pg_catalog.pg_attribute att,
                       LATERAL pg_catalog.aclexplode(att.attacl) a
                 WHERE att.attrelid = %s AND att.attnum > 0 AND NOT att.attisdropped AND att.attacl IS NOT NULL
                 ORDER BY 1, 2, 3
                """,
                (void,),
            ).fetchall()
        ]
        out[vfqn] = {
            "owner": owner,
            "options": opts,
            "def_sha256": _sha256_str(vdef),
            "acls": {k: sorted(v) for k, v in sorted(acls.items())},
            "col_acls": col_acls,
            "grant_options": sorted(grant_opts),
            "rules": rules,
            "triggers": trgs,
        }
    return out, raw_truth


_CLOCK_TS_DEFAULTS = frozenset({"clock_timestamp()", "pg_catalog.clock_timestamp()"})
_UUID_DEFAULTS = frozenset({"gen_random_uuid()", "pg_catalog.gen_random_uuid()"})
_EXPECTED_LEDGER_COL_DEFAULTS: dict[tuple[str, str], frozenset[str]] = {
    ("pgcage.verbs", "auto_max_units"): frozenset({"0"}),
    ("pgcage.verbs", "max_single_units"): frozenset({"1"}),
    ("pgcage.verbs", "max_attempts"): frozenset({"3"}),
    ("pgcage.verbs", "ttl_seconds"): frozenset({"900"}),
    ("pgcage.verbs", "requires_projection"): frozenset({"false"}),
    ("pgcage.readers", "max_limit"): frozenset({"50"}),
    ("pgcage.spec_revisions", "plan_summary"): frozenset({"'{}'::jsonb"}),
    ("pgcage.spec_revisions", "applied_at"): _CLOCK_TS_DEFAULTS,
    ("pgcage.tenant_limits", "paused"): frozenset({"false"}),
    ("pgcage.grants", "minted_at"): _CLOCK_TS_DEFAULTS,
    # [delegation] opt-in columns (only consulted when the column exists)
    ("pgcage.grants", "delegation_depth"): frozenset({"0"}),
    ("pgcage.grants", "delegable"): frozenset({"false"}),
    ("pgcage.grants", "max_delegation_depth"): frozenset({"0"}),
    ("pgcage.grants", "force_human"): frozenset({"false"}),
    ("pgcage.actions", "amount"): frozenset({"0"}),
    ("pgcage.actions", "claim_generation"): frozenset({"0"}),
    ("pgcage.actions", "attempts"): frozenset({"0"}),
    ("pgcage.actions", "dispatch_uncertain"): frozenset({"false"}),
    ("pgcage.actions", "projection_confirmed"): frozenset({"true"}),
    ("pgcage.actions", "created_at"): _CLOCK_TS_DEFAULTS,
    ("pgcage.actions", "updated_at"): _CLOCK_TS_DEFAULTS,
    ("pgcage.projection_receipts", "projected_at"): _CLOCK_TS_DEFAULTS,
    ("pgcage.action_events", "at"): _CLOCK_TS_DEFAULTS,
    ("pgcage.action_events", "detail"): frozenset({"'{}'::jsonb"}),
    ("pgcage.admin_events", "detail"): frozenset({"'{}'::jsonb"}),
    ("pgcage.admin_events", "at"): _CLOCK_TS_DEFAULTS,
    ("pgcage.install_meta", "singleton"): frozenset({"true"}),
    ("pgcage.install_meta", "installed_at"): _CLOCK_TS_DEFAULTS,
    ("pgcage.install_meta", "upgraded_from_v04"): frozenset({"false"}),
    ("pgcage.install_meta", "installation_id"): _UUID_DEFAULTS,
    # W4 claim fairness cursor (its rows are runtime state and never fingerprinted)
    ("pgcage.claim_cursors", "last_id"): frozenset({"0"}),
    # [phantom] opt-in ledger table defaults
    ("pgcage.phantom_meta", "singleton"): frozenset({"true"}),
    ("pgcage.phantom_meta", "installed_at"): _CLOCK_TS_DEFAULTS,
    ("pgcage.phantom_keys", "signing"): frozenset({"false"}),
    ("pgcage.phantom_keys", "created_at"): _CLOCK_TS_DEFAULTS,
    ("pgcage.phantom_bind", "bound_at"): _CLOCK_TS_DEFAULTS,
    ("pgcage.phantom_tx_gate", "rows"): frozenset({"0"}),
    ("pgcage.phantom_tx_gate", "bytes"): frozenset({"0"}),
    ("pgcage.phantom_tx_gate", "stmts"): frozenset({"0"}),
    ("pgcage.phantom_tx_gate", "armed_at"): _CLOCK_TS_DEFAULTS,
    ("pgcage.phantom_apply_ctx", "started_at"): _CLOCK_TS_DEFAULTS,
    ("pgcage.phantom_drafts", "created_at"): _CLOCK_TS_DEFAULTS,
    ("pgcage.phantom_undo_journal", "applied_at"): _CLOCK_TS_DEFAULTS,
}

def _norm_check_expr(cdef: str) -> str:
    # Preserve exact case and text (including 'pg_catalog.') inside single-quoted SQL string literals (Opus L6-3 / Sol S4B #1)
    raw = " ".join(str(cdef or "").strip().split())
    parts: list[str] = []
    in_sq = False
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "'":
            parts.append(ch)
            if in_sq and i + 1 < len(raw) and raw[i + 1] == "'":
                parts.append("'")
                i += 2
                continue
            in_sq = not in_sq
            i += 1
        elif not in_sq and raw[i:i + 11].lower() == "pg_catalog.":
            i += 11
        else:
            parts.append(ch if in_sq else ch.lower())
            i += 1
    s = "".join(parts)
    if s.startswith("check "):
        s = s[6:].strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        wraps = True
        for i, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(s) - 1:
                    wraps = False
                    break
        if wraps:
            s = s[1:-1].strip()
        else:
            break
    return s


_CRITICAL_CHECK_EXACT: dict[tuple[str, str], frozenset[str]] = {
    ("pgcage.actions", "actions_amount_check"): frozenset({"amount >= 0"}),
    ("pgcage.actions", "actions_args_sha256_check"): frozenset({"octet_length(args_sha256) = 32"}),
    ("pgcage.actions", "actions_executed_at_check"): frozenset({
        "(status = 'EXECUTED'::text) = (executed_at is not null)",
    }),
    ("pgcage.grants", "grants_token_sha256_check"): frozenset({"octet_length(token_sha256) = 32"}),
    ("pgcage.install_meta", "install_meta_singleton_check"): frozenset({"singleton"}),
    ("pgcage.pools", "pools_cap_units_check"): frozenset({"cap_units >= 0"}),
    ("pgcage.pools", "pools_cap_count_check"): frozenset({"cap_count > 0"}),
    ("pgcage.verbs", "verbs_max_attempts_check"): frozenset({"max_attempts > 0"}),
    ("pgcage.verbs", "verbs_auto_max_units_check"): frozenset({"auto_max_units >= 0"}),
    ("pgcage.verbs", "verbs_max_single_units_check"): frozenset({"max_single_units >= 0"}),
    ("pgcage.tenant_limits", "tenant_limits_cap_units_check"): frozenset({"cap_units >= 0"}),
    ("pgcage.tenant_limits", "tenant_limits_cap_count_check"): frozenset({"cap_count >= 0"}),
    # W5 (Neon B-09 / Sol B-10): every remaining compiler CHECK too (a same-name `CHECK (true)` passed capture).
    ("pgcage.actions", "actions_subject_key_check"): frozenset({
        "subject_key is null or subject_key <> ''::text and octet_length(subject_key) <= 1100"}),
    ("pgcage.bound_tables", "bound_tables_owner_grant_mode_check"): frozenset({
        "owner_grant_mode = any (array['set_role'::text, 'external'::text])"}),
    ("pgcage.claim_cursors", "claim_cursors_last_id_check"): frozenset({"last_id >= 0"}),
    ("pgcage.pools", "pools_pool_check"): frozenset({"pool ~ '^[a-z][a-z0-9_]{0,39}$'::text"}),
    ("pgcage.pools", "pools_unit_check"): frozenset({"unit ~ '^[a-z][a-z0-9_]{0,15}$'::text"}),
    ("pgcage.pools", "pools_window_seconds_check"): frozenset({"window_seconds = any (array[3600, 86400, 604800, 2592000])"}),
    ("pgcage.readers", "readers_mode_check"): frozenset({"mode = any (array['get'::text, 'list'::text])"}),
    ("pgcage.tenant_controls", "tenant_controls_tenant_id_check"): frozenset({
        "tenant_id <> ''::text and octet_length(tenant_id) <= 256"}),
    ("pgcage.transitions", "transitions_actor_kind_check"): frozenset({
        "actor_kind = any (array['approver'::text, 'reconciler'::text, 'worker'::text, 'sweeper'::text])"}),
    ("pgcage.verbs", "verbs_auto_mode_check"): frozenset({"auto_mode = any (array['auto'::text, 'human'::text, 'threshold'::text])"}),
    ("pgcage.verbs", "verbs_subject_mode_check"): frozenset({
        "subject_mode = any (array['table_key'::text, 'arg'::text, 'none'::text])"}),
    ("pgcage.verbs", "verbs_ttl_seconds_check"): frozenset({"ttl_seconds >= 60 and ttl_seconds <= 86400"}),
    ("pgcage.verbs", "verbs_verb_check"): frozenset({"verb ~ '^[a-z][a-z0-9_]{0,39}$'::text"}),
}

# W5 (Sol B-9 / Neon B-09): every ledger FK is compiler-defined MATCH SIMPLE / NO ACTION / NO ACTION and immediate,
# which pg_get_constraintdef renders as the bare clause: a same-name CHECK, CASCADE or deferrable replacement differs.
_LEDGER_FKS: dict[str, dict[str, str]] = {
    tbl: {f"{tbl.removeprefix('pgcage.')}_{col}_fkey": f"FOREIGN KEY ({col}) REFERENCES pgcage.{ref}" for col, ref in fks}
    for tbl, fks in {
        "pgcage.transitions": (("kind", "kinds(kind)"), ("from_status", "action_states(status)"),
                               ("to_status", "action_states(status)")),
        "pgcage.pools": (("kind", "kinds(kind)"),),
        "pgcage.verbs": (("kind", "kinds(kind)"), ("pool", "pools(pool)"), ("table_key", "bound_tables(table_key)")),
        "pgcage.verb_blocks": (("verb", "verbs(verb)"), ("hold_verb", "verbs(verb)")),
        "pgcage.readers": (("table_key", "bound_tables(table_key)"),),
        "pgcage.projectors": (("binding", "bound_tables(table_key)"),),
        "pgcage.tenant_limits": (("pool", "pools(pool)"),),
        "pgcage.actions": (("verb", "verbs(verb)"), ("pool", "pools(pool)"), ("binding", "bound_tables(table_key)"),
                           ("status", "action_states(status)"), ("grant_sha256", "grants(token_sha256)")),
        "pgcage.projection_receipts": (("action_uid", "actions(action_uid)"), ("binding", "bound_tables(table_key)")),
        "pgcage.action_events": (("action_id", "actions(id)"), ("from_status", "action_states(status)"),
                                 ("to_status", "action_states(status)")),
        "pgcage.grants": (("parent_grant_sha256", "grants(token_sha256)"), ("root_grant_sha256", "grants(token_sha256)")),
        "pgcage.grant_lineage": (("descendant_sha256", "grants(token_sha256)"), ("ancestor_sha256", "grants(token_sha256)")),
    }.items()
}

# Fable B-05 / Sol B6: the compiler's PRIMARY KEY / UNIQUE key of every ledger constraint (name-only checks blessed a
# same-name widened key) and its COLLATE "C" identity columns (the journal receipt evidence is _read_bijection's).
_LEDGER_KEYS: dict[str, dict[str, str]] = {
    "pgcage.kinds": {"kinds_pkey": "PRIMARY KEY (kind)"},
    "pgcage.action_states": {"action_states_pkey": "PRIMARY KEY (status)"},
    "pgcage.transitions": {"transitions_pkey": "PRIMARY KEY (kind, from_status, to_status)"},
    "pgcage.pools": {"pools_pkey": "PRIMARY KEY (pool)"},
    "pgcage.bound_tables": {"bound_tables_pkey": "PRIMARY KEY (table_key)"},
    "pgcage.verbs": {"verbs_pkey": "PRIMARY KEY (verb)"},
    "pgcage.verb_blocks": {"verb_blocks_pkey": "PRIMARY KEY (verb, hold_verb)"},
    "pgcage.readers": {"readers_pkey": "PRIMARY KEY (reader)"},
    "pgcage.projectors": {"projectors_pkey": "PRIMARY KEY (role_name, binding)"},
    "pgcage.spec_revisions": {"spec_revisions_pkey": "PRIMARY KEY (rev)"},
    "pgcage.tenant_controls": {"tenant_controls_pkey": "PRIMARY KEY (tenant_id)"},
    "pgcage.tenant_limits": {"tenant_limits_pkey": "PRIMARY KEY (tenant_id, pool)"},
    "pgcage.grants": {"grants_pkey": "PRIMARY KEY (token_sha256)"},
    "pgcage.actions": {"actions_pkey": "PRIMARY KEY (id)", "actions_action_uid_key": "UNIQUE (action_uid)",
                       "actions_tenant_id_operation_id_key": "UNIQUE (tenant_id, operation_id)"},
    "pgcage.projection_receipts": {"projection_receipts_pkey": "PRIMARY KEY (action_uid)"},
    "pgcage.action_events": {"action_events_pkey": "PRIMARY KEY (action_id, seq)"},
    "pgcage.admin_events": {"admin_events_pkey": "PRIMARY KEY (id)"},
    "pgcage.install_meta": {"install_meta_pkey": "PRIMARY KEY (singleton)"},
    "pgcage.claim_cursors": {"claim_cursors_pkey": "PRIMARY KEY (verb)"},
    "pgcage.grant_lineage": {"grant_lineage_pkey": "PRIMARY KEY (descendant_sha256, ancestor_sha256)"},
}
_LEDGER_C_COLLATED: dict[str, frozenset[str]] = {
    "pgcage.tenant_controls": frozenset({"tenant_id"}),
    "pgcage.tenant_limits": frozenset({"tenant_id"}),
    "pgcage.grants": frozenset({"tenant_id", "pinned_subject_key", "pinned_binding"}),
    "pgcage.actions": frozenset({"tenant_id", "operation_id", "subject_key"}),
    "pgcage.projection_receipts": frozenset({"tenant_id", "subject_key"}),
    "pgcage.claim_cursors": frozenset({"verb"}),
}


_DELEGATION_CHECK_EXACT: dict[tuple[str, str], frozenset[str]] = {
    ("pgcage.grants", "grants_delegation_depth_check"): frozenset({"delegation_depth >= 0 and delegation_depth <= 8"}),
    ("pgcage.grants", "grants_max_delegation_depth_check"): frozenset({"max_delegation_depth >= 0 and max_delegation_depth <= 8"}),
    ("pgcage.grants", "grants_delegation_shape_check"): frozenset({
        "(parent_grant_sha256 is null) = (delegation_depth = 0) and delegation_depth <= max_delegation_depth",
    }),
    ("pgcage.grants", "grants_max_single_override_check"): frozenset({"max_single_override > 0"}),
    ("pgcage.grants", "grants_pinned_args_sha256_check"): frozenset({"octet_length(pinned_args_sha256) = 32"}),
    ("pgcage.grants", "grants_max_uses_check"): frozenset({"max_uses > 0"}),
    ("pgcage.grant_lineage", "grant_lineage_depth_offset_check"): frozenset({"depth_offset >= 0 and depth_offset <= 8"}),
    ("pgcage.grants", "grants_pinned_subject_key_check"): frozenset({
        "pinned_subject_key <> ''::text and octet_length(pinned_subject_key) <= 1100"}),
    ("pgcage.grants", "grants_pinned_binding_check"): frozenset({
        "pinned_binding is null or pinned_subject_key is not null and pinned_binding ~ '^(verb:)?[a-z][a-z0-9_]{0,39}$'::text"}),
    ("pgcage.grants", "grants_delegation_label_check"): frozenset({
        "char_length(delegation_label) >= 1 and char_length(delegation_label) <= 64 "
        "and delegation_label ~ '^[A-Za-z0-9 ._:/-]+$'::text"}),
}

_DELEGATION_INDEX_EXACT: dict[tuple[str, str], tuple[bool, str]] = {
    ("pgcage.grants", "grants_parent_idx"): (
        False,
        "create index grants_parent_idx on pgcage.grants using btree (parent_grant_sha256) where (parent_grant_sha256 is not null)",
    ),
    ("pgcage.grants", "grants_root_idx"): (
        False,
        "create index grants_root_idx on pgcage.grants using btree (root_grant_sha256) where (root_grant_sha256 is not null)",
    ),
    ("pgcage.grant_lineage", "grant_lineage_ancestor_idx"): (
        False,
        "create index grant_lineage_ancestor_idx on pgcage.grant_lineage using btree (ancestor_sha256, descendant_sha256)",
    ),
}

_PHANTOM_CHECK_EXACT: dict[tuple[str, str], frozenset[str]] = {
    ("pgcage.phantom_meta", "phantom_meta_singleton_check"): frozenset({"singleton"}),
    ("pgcage.phantom_meta", "phantom_meta_schema_version_check"): frozenset({"schema_version = 1"}),
    ("pgcage.phantom_meta", "phantom_meta_topology_check"): frozenset({
        "topology = any (array['self_hosted'::text, 'cloud'::text])"}),
    ("pgcage.phantom_logins", "phantom_logins_tenants_check"): frozenset({"cardinality(tenants) >= 1"}),
    ("pgcage.phantom_logins", "phantom_logins_tables_check"): frozenset({"cardinality(tables) >= 1"}),
    ("pgcage.phantom_keys", "phantom_keys_epoch_check"): frozenset({"epoch >= 1"}),
    ("pgcage.phantom_tx_gate", "phantom_tx_gate_rows_check"): frozenset({"rows >= 0"}),
    ("pgcage.phantom_tx_gate", "phantom_tx_gate_bytes_check"): frozenset({"bytes >= 0"}),
    ("pgcage.phantom_cap", "phantom_cap_mode_check"): frozenset({
        "mode = any (array['D'::\"char\", 'M'::\"char\"])"}),
    ("pgcage.phantom_cap", "phantom_cap_sgn_check"): frozenset({"sgn = any (array['-1'::integer, 1])"}),
    ("pgcage.phantom_drafts", "phantom_drafts_direction_check"): frozenset({
        "direction = any (array['apply'::text, 'undo'::text])"}),
    ("pgcage.phantom_drafts", "phantom_drafts_diff_sha256_check"): frozenset({"octet_length(diff_sha256) = 32"}),
    ("pgcage.phantom_drafts", "phantom_drafts_row_count_check"): frozenset({"row_count > 0"}),
    ("pgcage.phantom_undo_journal", "phantom_undo_journal_claim_generation_check"): frozenset({"claim_generation > 0"}),
    ("pgcage.phantom_undo_journal", "phantom_undo_journal_direction_check"): frozenset({
        "direction = any (array['apply'::text, 'undo'::text])"}),
    ("pgcage.phantom_undo_journal", "phantom_undo_journal_diff_sha256_check"): frozenset({"octet_length(diff_sha256) = 32"}),
    ("pgcage.phantom_undo_journal", "phantom_undo_journal_provider_ref_check"): frozenset({
        "provider_ref = ((('phantom:'::text || draft_uid::text) || ':'::text) || encode(diff_sha256, 'hex'::text))",
        "provider_ref = ((('phantom:'::text || (draft_uid)::text) || ':'::text) || encode(diff_sha256, 'hex'::text))",
    }),
}

_PHANTOM_INDEX_EXACT: dict[tuple[str, str], tuple[bool, str]] = {
    ("pgcage.phantom_keys", "phantom_keys_one_signing"): (
        True,
        "create unique index phantom_keys_one_signing on pgcage.phantom_keys using btree (signing) where signing",
    ),
    ("pgcage.phantom_cap", "phantom_cap_xid_mode_idx"): (
        False,
        "create index phantom_cap_xid_mode_idx on pgcage.phantom_cap using btree (xid, mode)",
    ),
    ("pgcage.phantom_drafts", "phantom_drafts_nonce_uidx"): (
        True,
        "create unique index phantom_drafts_nonce_uidx on pgcage.phantom_drafts using btree (key_epoch, nonce)",
    ),
}

_PHANTOM_KEYS: dict[str, dict[str, str]] = {
    "pgcage.actions": {
        "actions_phantom_exec_key": "UNIQUE (phantom_exec_uid, phantom_exec_gen, phantom_exec_ref)",
    },
    "pgcage.phantom_meta": {"phantom_meta_pkey": "PRIMARY KEY (singleton)"},
    "pgcage.phantom_logins": {
        "phantom_logins_pkey": "PRIMARY KEY (role_oid)",
        "phantom_logins_rolname_key": "UNIQUE (rolname)",
    },
    "pgcage.phantom_tables": {
        "phantom_tables_pkey": "PRIMARY KEY (table_key)",
        "phantom_tables_relid_key": "UNIQUE (relid)",
    },
    "pgcage.phantom_keys": {"phantom_keys_pkey": "PRIMARY KEY (epoch)"},
    "pgcage.phantom_bind": {"phantom_bind_pkey": "PRIMARY KEY (xid)"},
    "pgcage.phantom_tx_gate": {"phantom_tx_gate_pkey": "PRIMARY KEY (xid)"},
    "pgcage.phantom_apply_ctx": {"phantom_apply_ctx_pkey": "PRIMARY KEY (xid)"},
    "pgcage.phantom_drafts": {
        "phantom_drafts_pkey": "PRIMARY KEY (draft_uid)",
        "phantom_drafts_action_uid_key": "UNIQUE (action_uid)",
    },
    "pgcage.phantom_undo_journal": {
        "phantom_undo_journal_pkey": "PRIMARY KEY (undo_id)",
        "phantom_undo_journal_action_uid_key": "UNIQUE (action_uid)",
        "phantom_undo_journal_inverse_of_key": "UNIQUE (inverse_of_action_uid)",
        "phantom_undo_journal_exec_key": "UNIQUE (action_uid, claim_generation, provider_ref)",
    },
}

_PHANTOM_FKS: dict[str, dict[str, str]] = {
    "pgcage.actions": {
        "actions_phantom_undo_fk": (
            "FOREIGN KEY (phantom_exec_uid, phantom_exec_gen, phantom_exec_ref) "
            "REFERENCES pgcage.phantom_undo_journal(action_uid, claim_generation, provider_ref) "
            "MATCH FULL DEFERRABLE INITIALLY DEFERRED"
        ),
    },
    "pgcage.phantom_drafts": {
        "phantom_drafts_key_epoch_fkey": "FOREIGN KEY (key_epoch) REFERENCES pgcage.phantom_keys(epoch)",
    },
    "pgcage.phantom_undo_journal": {
        "phantom_undo_journal_draft_uid_fkey": "FOREIGN KEY (draft_uid) REFERENCES pgcage.phantom_drafts(draft_uid)",
        "phantom_undo_journal_inverse_of_fkey": (
            "FOREIGN KEY (inverse_of_action_uid) REFERENCES pgcage.phantom_undo_journal(action_uid)"
        ),
        "phantom_undo_journal_action_fk": (
            "FOREIGN KEY (action_uid, claim_generation, provider_ref) "
            "REFERENCES pgcage.actions(phantom_exec_uid, phantom_exec_gen, phantom_exec_ref) "
            "MATCH FULL DEFERRABLE INITIALLY DEFERRED"
        ),
    },
}

_PHANTOM_C_COLLATED: dict[str, frozenset[str]] = {
    "pgcage.actions": frozenset({"phantom_exec_ref"}),
    "pgcage.phantom_tables": frozenset({"table_key"}),
    "pgcage.phantom_bind": frozenset({"tenant_id"}),
    "pgcage.phantom_tx_gate": frozenset({"tenant_id"}),
    "pgcage.phantom_cap": frozenset({"tkey", "pk"}),
    "pgcage.phantom_apply_ctx": frozenset({"tenant_id"}),
    "pgcage.phantom_drafts": frozenset({"tenant_id"}),
    "pgcage.phantom_undo_journal": frozenset({"provider_ref", "tenant_id"}),
}


_LEDGER_IDENTITY_SEQ = {("pgcage.actions", "id"): "pgcage.actions_id_seq",
                        ("pgcage.admin_events", "id"): "pgcage.admin_events_id_seq"}
# (type, start, increment, max, min, cache, cycle, relpersistence) of both ledger identity sequences.
_LEDGER_SEQUENCE_DEF = ("bigint", 1, 1, 9223372036854775807, 1, 1, False, "p")

_EXPECTED_LEDGER_INDEX_EXACT: dict[tuple[str, str], tuple[bool, str]] = {
    ("pgcage.actions", "actions_one_active_hold"): (
        True,
        "create unique index actions_one_active_hold on pgcage.actions using btree (tenant_id, verb, subject_key) where (status = 'ACTIVE'::text)",
    ),
    ("pgcage.actions", "actions_active_pool_idx"): (
        False,
        "create index actions_active_pool_idx on pgcage.actions using btree (tenant_id, pool) include (amount, status) "
        "where (status = any (array['AWAITING_APPROVAL'::text, 'APPROVED'::text, 'CLAIMED'::text, 'RECONCILE_REQUIRED'::text, 'ACTIVE'::text]))",
    ),
    ("pgcage.actions", "actions_lease_idx"): (
        False,
        "create index actions_lease_idx on pgcage.actions using btree (claimed_until, id) where (status = 'CLAIMED'::text)",
    ),
    ("pgcage.actions", "actions_retry_idx"): (
        False,
        "create index actions_retry_idx on pgcage.actions using btree (verb, attempts, id) "
        "where ((status = 'APPROVED'::text) and (attempts > 0))",
    ),
    ("pgcage.actions", "actions_executed_window_idx"): (
        False,
        "create index actions_executed_window_idx on pgcage.actions using btree (tenant_id, pool, executed_at) include (amount) "
        "where (status = 'EXECUTED'::text)",
    ),
    ("pgcage.actions", "actions_balance_pending_idx"): (
        False,
        "create index actions_balance_pending_idx on pgcage.actions using btree (tenant_id, balance_id, subject_key) include (amount) "
        "where ((balance_id is not null) and ((status = any (array['AWAITING_APPROVAL'::text, 'APPROVED'::text, 'CLAIMED'::text, 'RECONCILE_REQUIRED'::text])) "
        "or ((status = 'EXECUTED'::text) and (not projection_confirmed))))",
    ),
    ("pgcage.actions", "actions_grant_sha256_idx"): (
        False,
        "create index actions_grant_sha256_idx on pgcage.actions using btree (grant_sha256, pool) include (amount, status)",
    ),
    ("pgcage.actions", "actions_claim_queue_idx"): (
        False,
        "create index actions_claim_queue_idx on pgcage.actions using btree (verb, id) "
        "where (status = any (array['APPROVED'::text, 'CLAIMED'::text]))",
    ),
    ("pgcage.actions", "actions_expiry_idx"): (
        False,
        "create index actions_expiry_idx on pgcage.actions using btree (expires_at, id) "
        "where (((status = any (array['AWAITING_APPROVAL'::text, 'APPROVED'::text])) and (not dispatch_uncertain)) or (status = 'ACTIVE'::text))",
    ),
    ("pgcage.actions", "actions_pending_approval_idx"): (
        False,
        "create index actions_pending_approval_idx on pgcage.actions using btree (tenant_id, verb, id) "
        "where (status = 'AWAITING_APPROVAL'::text)",
    ),
    ("pgcage.grants", "grants_unrevoked_idx"): (
        False,
        "create index grants_unrevoked_idx on pgcage.grants using btree (expires_at) where (revoked_at is null)",
    ),
    ("pgcage.bound_tables", "bound_tables_active_rel_uidx"): (
        True,
        "create unique index bound_tables_active_rel_uidx on pgcage.bound_tables using btree (schema_name, table_name) "
        "where (unbound_rev is null)",
    ),
    # W7 (Neon B-02): a same-name UNIQUE (op) index would make every second revocation tombstone fail (23505).
    ("pgcage.admin_events", "admin_events_revoke_tombstone_idx"): (
        False,
        "create index admin_events_revoke_tombstone_idx on pgcage.admin_events using btree (target) "
        "where (op = 'grant_revoked_tombstone'::text)",
    ),
}


def _read_bijection(
    conn: psycopg.Connection,
    spec: CageSpec,
    ledger_schema: dict[str, Any],
    findings: list[V7Finding],
) -> dict[str, Any]:
    """Attest the compiler-defined journal contract and return portable catalog evidence.

    The `session_replication_role` posture that keeps the mutual FKs firing is attested unconditionally (for every
    cage, journaled or not) by `_v7_check_gucs_and_parameters`.
    """
    binding = spec.journal_binding
    if binding is None:
        return {}
    key, journal = binding
    receipt_fk, journal_fk, receipt_unique, journal_unique = journal_constraint_names(key)
    receipt_rel = ("pgcage", "projection_receipts")
    journal_rel = (journal.schema, journal.table)
    snapshot: dict[str, Any] = {}

    try:
        # W5 (Sol B-14 / Neon B-08): the amount column must still hold every admissible amount.
        validate_journal_catalog(conn, journal, journal_forbidden_schema_owners(spec), journal_max_amount(spec))
    except SpecError as exc:
        findings.append(V7Finding("BIJECTION_JOURNAL_DRIFT", "FAIL", str(exc)))
    snapshot["journal_column_types"] = dict(conn.execute(
        "SELECT a.attname::pg_catalog.text, pg_catalog.format_type(a.atttypid, a.atttypmod) FROM pg_catalog.pg_attribute a "
        "JOIN pg_catalog.pg_class c ON c.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = %s AND c.relname = %s AND a.attname = ANY (%s) AND NOT a.attisdropped ORDER BY 1",
        (journal.schema, journal.table, list(journal.columns)),
    ).fetchall())

    receipt = ledger_schema.get(JOURNAL_RECEIPT_REL, {})
    columns = {column["name"]: column for column in receipt.get("columns", [])}
    for source, pg_type in {**JOURNAL_EVIDENCE, "binding": "text"}.items():
        col = columns.get(source, {})
        collation = "C" if pg_type == "text" else ""
        if col.get("type") != pg_type or not col.get("not_null") or col.get("collation") != collation:
            findings.append(V7Finding("BIJECTION_RECEIPT_COLUMN_DRIFT", "FAIL", f"receipt evidence column {source} drifted"))
    for dest, (source, pg_type) in zip(JOURNAL_RECEIPT_COLUMNS, JOURNAL_EVIDENCE.items(), strict=True):
        col = columns.get(dest, {})
        collation = "C" if pg_type == "text" else ""
        expected = f"CASE WHEN (binding = '{key}'::text) THEN {source} ELSE NULL::{pg_type} END"
        if (col.get("type") != pg_type or col.get("generated") != "s" or col.get("not_null")
                or col.get("collation") != collation or " ".join((col.get("default") or "").split()) != expected):
            findings.append(V7Finding("BIJECTION_GENERATED_COLUMN_DRIFT", "FAIL", f"receipt evidence column {dest} drifted"))

    for rel, name, local, target, remote in (
        (receipt_rel, receipt_fk, JOURNAL_RECEIPT_COLUMNS, journal_rel, journal.columns),
        (journal_rel, journal_fk, journal.columns, receipt_rel, JOURNAL_RECEIPT_COLUMNS),
        (receipt_rel, receipt_unique, JOURNAL_RECEIPT_COLUMNS, None, ()),
        (journal_rel, journal_unique, journal.columns, None, ()),
        (receipt_rel, "projection_receipts_pkey", ("action_uid",), None, ()),
    ):
        row = conn.execute(
            """
            SELECT c.contype::pg_catalog.text, dst_n.nspname, dst.relname,
                   ARRAY(SELECT a.attname FROM pg_catalog.unnest(c.conkey) WITH ORDINALITY AS k(attnum, pos)
                          JOIN pg_catalog.pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
                          ORDER BY k.pos),
                   ARRAY(SELECT a.attname FROM pg_catalog.unnest(c.confkey) WITH ORDINALITY AS k(attnum, pos)
                          JOIN pg_catalog.pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.attnum
                          ORDER BY k.pos),
                   c.confmatchtype::pg_catalog.text, c.condeferrable, c.condeferred, c.convalidated,
                   COALESCE((pg_catalog.to_jsonb(c) OPERATOR(pg_catalog.->>) 'conenforced')::pg_catalog.bool, true),
                   c.confupdtype::pg_catalog.text, c.confdeltype::pg_catalog.text,
                   i.indisunique AND i.indisvalid AND i.indisready AND i.indislive AND i.indimmediate
                       AND i.indpred IS NULL AND i.indexprs IS NULL
                       AND i.indrelid = CASE WHEN c.contype = 'f' THEN c.confrelid ELSE c.conrelid END
                       AND NOT EXISTS (
                           SELECT 1 FROM ROWS FROM (pg_catalog.unnest(i.indclass), pg_catalog.unnest(i.indcollation), pg_catalog.unnest(i.indkey)) AS k(opclass, coll_oid, attnum)
                             JOIN pg_catalog.pg_opclass op ON op.oid = k.opclass
                             JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
                            WHERE op.opcnamespace <> 'pg_catalog'::pg_catalog.regnamespace OR op.oid >= 16384
                               OR NOT op.opcdefault OR k.coll_oid <> a.attcollation
                       ),
                   ARRAY(SELECT a.attname FROM pg_catalog.unnest(i.indkey) WITH ORDINALITY AS k(attnum, pos)
                          JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
                          WHERE k.pos <= i.indnkeyatts ORDER BY k.pos),
                   (SELECT pg_catalog.count(*) = 4 AND pg_catalog.bool_and(t.tgisinternal AND t.tgenabled IN ('O', 'A'))
                      FROM pg_catalog.pg_trigger t WHERE t.tgconstraint = c.oid)
              FROM pg_catalog.pg_constraint c
              JOIN pg_catalog.pg_class src ON src.oid = c.conrelid
              JOIN pg_catalog.pg_namespace src_n ON src_n.oid = src.relnamespace
              LEFT JOIN pg_catalog.pg_class dst ON dst.oid = c.confrelid
              LEFT JOIN pg_catalog.pg_namespace dst_n ON dst_n.oid = dst.relnamespace
              LEFT JOIN pg_catalog.pg_index i ON i.indexrelid = c.conindid
             WHERE src_n.nspname = %s AND src.relname = %s AND c.conname = %s
            """,
            (*rel, name),
        ).fetchone()
        code = "BIJECTION_FK_DRIFT" if target else "BIJECTION_UNIQUE_DRIFT"
        if row is None:
            findings.append(V7Finding(code, "FAIL", f"{name} is missing on {'.'.join(rel)}"))
            continue
        (kind, dst_schema, dst_table, conkey, confkey, match, deferrable, deferred, validated, enforced,
         on_update, on_delete, index_valid, index_key, triggers_enabled) = row
        expected_kind = "f" if target else ("p" if name == "projection_receipts_pkey" else "u")
        index_matches = index_valid and sorted(index_key) == sorted(remote if target else local)
        definition_matches = kind == expected_kind and conkey == list(local) and validated
        if target:
            if not enforced:
                findings.append(V7Finding("BIJECTION_FK_NOT_ENFORCED", "FAIL", f"{name} is NOT ENFORCED"))
            definition_matches = (
                definition_matches and (dst_schema, dst_table) == target and confkey == list(remote)
                and match == "f" and deferrable and deferred and on_update == on_delete == "a"
            )
            if enforced and not triggers_enabled:
                findings.append(V7Finding("BIJECTION_FK_DRIFT", "FAIL", f"{name} has inactive or missing RI triggers"))
        else:
            definition_matches = definition_matches and not deferrable and enforced
        if not definition_matches or not index_matches:
            findings.append(V7Finding(code, "FAIL", f"{name} constraint or supporting index differs from compiler contract"))
        snapshot[name] = {
            "type": kind,
            "relation": list(rel),
            "key": conkey,
            "referenced_relation": [dst_schema, dst_table] if target else None,
            "referenced_key": confkey,
            "match": match,
            "deferrable": deferrable,
            "initially_deferred": deferred,
            "validated": validated,
            "enforced": enforced,
            "index_valid": index_valid,
            "index_key": index_key,
            "on_update": on_update,
            "on_delete": on_delete,
            "ri_triggers_enabled": triggers_enabled if target else None,
        }
    return snapshot


def _check_journal_references_grant(
    conn: psycopg.Connection,
    role: str,
    rel_oid: int,
    table_privileges: str,
    columns: tuple[str, ...],
    findings: list[V7Finding],
) -> None:
    table_or_dml, refs, grant_option = conn.execute(
        """
        SELECT pg_catalog.has_table_privilege(%(role)s, %(rel)s::pg_catalog.oid, %(privs)s)
                   OR pg_catalog.has_any_column_privilege(%(role)s, %(rel)s::pg_catalog.oid, 'SELECT, INSERT, UPDATE'),
               ARRAY(SELECT a.attname FROM pg_catalog.pg_attribute a
                      WHERE a.attrelid = %(rel)s AND a.attnum > 0 AND NOT a.attisdropped
                        AND pg_catalog.has_column_privilege(%(role)s, %(rel)s::pg_catalog.oid, a.attnum, 'REFERENCES')
                      ORDER BY a.attname),
               pg_catalog.has_any_column_privilege(%(role)s, %(rel)s::pg_catalog.oid, 'REFERENCES WITH GRANT OPTION')
        """,
        {"role": role, "rel": rel_oid, "privs": table_privileges},
    ).fetchone()
    if table_or_dml or grant_option or refs != sorted(columns):
        findings.append(V7Finding(
            "BIJECTION_JOURNAL_ACL_DRIFT", "FAIL",
            f"{role} must hold only column-scoped REFERENCES on the journal evidence tuple",
        ))


def _verify_ledger_compiler_truth(
    ledger_schema: dict[str, Any],
    findings: list[V7Finding],
    delegation: bool = False,
    *,
    journaled: bool = False,
    phantom: bool = False,
) -> None:
    """Intrinsic compiler ground-truth verification of ledger tables (runs at BOTH capture AND check — Opus PC2-PC5 / L5-3 / Sol R1)."""
    check_exact = dict(_CRITICAL_CHECK_EXACT)
    if delegation:
        check_exact.update(_DELEGATION_CHECK_EXACT)
    if phantom:
        check_exact.update(_PHANTOM_CHECK_EXACT)
    index_exact = dict(_EXPECTED_LEDGER_INDEX_EXACT)
    if delegation:
        index_exact.update(_DELEGATION_INDEX_EXACT)
    if phantom:
        index_exact.update(_PHANTOM_INDEX_EXACT)
    for ltbl in (V5_DELEGATION_TABLES if delegation else ()):
        if ltbl not in ledger_schema:
            findings.append(V7Finding("LEDGER_TABLE_MISSING", "FAIL", f"missing delegation ledger table {ltbl}"))
    for ltbl in (V5_PHANTOM_TABLES if phantom else ()):
        if ltbl not in ledger_schema:
            findings.append(V7Finding("LEDGER_TABLE_MISSING", "FAIL", f"missing phantom ledger table {ltbl}"))
    exp_columns = expected_ledger_columns(delegation, JOURNAL_RECEIPT_COLUMNS if journaled else (), phantom=phantom)
    for ltbl, ls in sorted(ledger_schema.items()):
        # W6 (Neon B-01, Sol B-3): exact compiler column names and types (a domain or narrowed type never passes).
        exp_cols = exp_columns.get(ltbl, {})
        got_cols = {c["name"]: c.get("type") for c in ls.get("columns", [])}
        drift = sorted(n for n in exp_cols.keys() | got_cols.keys()
                       if n not in exp_cols or n not in got_cols or exp_cols[n] not in ("*", got_cols[n]))
        if drift:
            findings.append(V7Finding("LEDGER_COLUMN_TYPE_DRIFT", "FAIL",
                                      f"{ltbl} columns {drift} differ from the compiler's names/types"))
        want_pers = (
            "u"
            if (phantom and ltbl in ("pgcage.phantom_cap", "pgcage.phantom_bind", "pgcage.phantom_refuse_once"))
            else "p"
        )
        if ls.get("persistence") != want_pers:
            findings.append(V7Finding("LEDGER_PERSISTENCE_DRIFT", "FAIL", f"{ltbl} relpersistence={ls.get('persistence')!r} != {want_pers!r}"))
        if ltbl == _COORD_LOCK_REL and (ls.get("columns") or ls.get("constraints") or ls.get("indexes")):
            findings.append(V7Finding(
                "COORD_LOCK_DRIFT", "FAIL",
                f"{_COORD_LOCK_REL} must be a zero-column relation without constraints or indexes",
            ))
        nullable = LEDGER_NULLABLE_COLUMNS.get(ltbl, frozenset())
        c_coll = _LEDGER_C_COLLATED.get(ltbl, frozenset()) | (_PHANTOM_C_COLLATED.get(ltbl, frozenset()) if phantom else frozenset())
        for col_d in ls.get("columns", []):
            if journaled and ltbl == JOURNAL_RECEIPT_REL and col_d["name"] in JOURNAL_RECEIPT_COLUMNS:
                continue  # _read_bijection verifies their full compiler-defined expressions and types.
            if phantom and ltbl == "pgcage.actions" and col_d["name"] in _PHANTOM_ACTION_GEN_COLS:
                if col_d.get("generated") != "s" or col_d.get("not_null"):
                    findings.append(V7Finding(
                        "LEDGER_GENERATED_COLUMN", "FAIL",
                        f"{ltbl}.{col_d['name']} must be a nullable STORED generated column",
                    ))
                got_expr = " ".join(str(col_d.get("default") or "").strip().split())
                if got_expr not in _PHANTOM_ACTION_GEN_EXPRS[col_d["name"]]:
                    findings.append(V7Finding(
                        "LEDGER_GENERATED_COLUMN_DRIFT", "FAIL",
                        f"{ltbl}.{col_d['name']} generated expression {got_expr!r} drifted from compiler truth",
                    ))
                if col_d["name"] in c_coll and col_d.get("collation") != "C":
                    findings.append(V7Finding(
                        "LEDGER_COLLATION_DRIFT", "FAIL",
                        f"{ltbl}.{col_d['name']} uses collation {col_d.get('collation')!r}, compiler pins \"C\"",
                    ))
                continue
            if col_d.get("generated"):
                findings.append(V7Finding("LEDGER_GENERATED_COLUMN", "FAIL", f"{ltbl}.{col_d['name']} is a generated column"))
            if col_d["name"] in c_coll and col_d.get("collation") != "C":
                findings.append(V7Finding("LEDGER_COLLATION_DRIFT", "FAIL",
                                          f"{ltbl}.{col_d['name']} uses collation {col_d.get('collation')!r}, compiler pins \"C\""))
            # W7 (Sol B-05): exact compiler nullability for every ledger column (a NULL pause flag reads as unpaused).
            if col_d["name"] in exp_cols and bool(col_d.get("not_null")) == (col_d["name"] in nullable):
                lost = col_d["name"] not in nullable
                findings.append(V7Finding("LEDGER_COLUMN_NULLABLE" if lost else "LEDGER_COLUMN_DRIFT", "FAIL",
                                          f"{ltbl}.{col_d['name']} {'lost' if lost else 'gained'} NOT NULL"))
            dflt = col_d.get("default")
            exp_dflts = _EXPECTED_LEDGER_COL_DEFAULTS.get((ltbl, col_d["name"]))
            # W8 (Sol B-2 / Neon B-02): `actions.id` / `admin_events.id` are GENERATED ALWAYS AS IDENTITY (no DEFAULT,
            # sequence bound below); no other ledger column is an identity.
            if (col_d.get("identity") or "") != ("a" if (ltbl, col_d["name"]) in _LEDGER_IDENTITY_SEQ else ""):
                findings.append(V7Finding("LEDGER_IDENTITY_DRIFT", "FAIL",
                                          f"{ltbl}.{col_d['name']} identity {col_d.get('identity')!r} != compiler"))
            if dflt is not None:
                norm_d = " ".join(str(dflt).strip().lower().split())
                if exp_dflts is None or norm_d not in exp_dflts:
                    findings.append(V7Finding(
                        "LEDGER_UNEXPECTED_DEFAULT", "FAIL",
                        f"{ltbl}.{col_d['name']} has non-compiler default {dflt!r}",
                    ))
            elif exp_dflts is not None and not col_d.get("identity"):
                findings.append(V7Finding(
                    "LEDGER_MISSING_DEFAULT", "FAIL",
                    f"{ltbl}.{col_d['name']} is missing compiler default",
                ))
        con_by_name = {c["name"]: c for c in ls.get("constraints", [])}
        # Opus L6-3: require every critical CHECK for this table to exist (reject dropped CHECK even at capture!)
        for (req_tbl, req_cname) in sorted(check_exact):
            if req_tbl == ltbl and req_cname not in con_by_name:
                findings.append(V7Finding(
                    "LEDGER_CONSTRAINT_MISSING", "FAIL",
                    f"{ltbl}.{req_cname} critical CHECK constraint is missing",
                ))
        exp_keys = {**_LEDGER_KEYS.get(ltbl, {}), **(_PHANTOM_KEYS.get(ltbl, {}) if phantom else {})}
        for cname, key_def in exp_keys.items():
            if cname in con_by_name and con_by_name[cname].get("def") != key_def:
                findings.append(V7Finding("LEDGER_CONSTRAINT_KEY_DRIFT", "FAIL",
                                          f"{ltbl}.{cname} is {con_by_name[cname].get('def')!r}, compiler key is {key_def!r}"))
        exp_fks = {**_LEDGER_FKS.get(ltbl, {}), **(_PHANTOM_FKS.get(ltbl, {}) if phantom else {})}
        for cname, fk_def in exp_fks.items():
            got = con_by_name.get(cname)
            if got is not None and (got.get("type") != "f" or got.get("def") != fk_def):
                findings.append(V7Finding("LEDGER_FK_DEF_DRIFT", "FAIL",
                                          f"{ltbl}.{cname} is {got.get('def')!r}, compiler FK is {fk_def!r}"))
        for cname, cinfo in sorted(con_by_name.items()):
            if not cinfo.get("validated", True):
                findings.append(V7Finding("LEDGER_CONSTRAINT_UNVALIDATED", "FAIL", f"{ltbl}.{cname} is NOT VALID"))
            cdef_low = " ".join(str(cinfo.get("def") or "").lower().split())
            if cinfo.get("enforced") is False or "not enforced" in cdef_low:
                findings.append(V7Finding("LEDGER_CONSTRAINT_NOT_ENFORCED", "FAIL", f"{ltbl}.{cname} is NOT ENFORCED"))
            req_exact = check_exact.get((ltbl, cname))
            if req_exact and _norm_check_expr(cinfo.get("def") or "") not in req_exact:
                findings.append(V7Finding(
                    "LEDGER_CONSTRAINT_PREDICATE_TAMPERED", "FAIL",
                    f"{ltbl}.{cname} predicate {cinfo.get('def')!r} violates compiler truth",
                ))
        idx_by_name = {i["name"]: i for i in ls.get("indexes", [])}
        for iname, iinfo in sorted(idx_by_name.items()):
            if not iinfo.get("valid", True) or not iinfo.get("ready", True):
                findings.append(V7Finding("LEDGER_INDEX_INVALID", "FAIL", f"{ltbl}.{iname} is invalid/not ready"))
        for (req_tbl, req_iname), (req_uniq, exp_idef) in sorted(index_exact.items()):
            if req_tbl != ltbl:
                continue
            iinfo = idx_by_name.get(req_iname)
            got_def = _norm_check_expr((iinfo or {}).get("def") or "")
            if iinfo is None or bool(iinfo.get("unique")) != req_uniq or got_def != exp_idef:
                findings.append(V7Finding(
                    "LEDGER_INDEX_DEF_DRIFT", "FAIL",
                    f"{ltbl}.{req_iname} must match exact compiler index definition",
                ))


def _check_cage_external_deps_and_inherits(
    conn: psycopg.Connection,
    findings: list[V7Finding],
    roles: V5RoleRegistry | None = None,
    journal_fk: tuple[str, str, str] | None = None,
) -> None:
    """Intrinsic checks (zero lock baseline trust required — runs at BOTH capture AND check!):
    1. Zero pg_inherits children/parents touching cage schemas (Opus NF-2).
    2. Zero pg_statistic_ext extended statistics on ledger tables (Opus L4-2).
    3. Zero objects owned by any cage role outside cage schemas, in this database and in the shared catalogs
       (databases, tablespaces: `pg_shdepend.dbid = 0`) (Opus L4-1 / W1-08 F-07). Other databases are out of scope:
       cage roles are cluster-wide, so a same-cluster clone/restore legitimately owns its own copy of the cage there,
       and their catalogs are unreadable from here.
    4. Zero pg_depend edges from cage objects/views/defaults/constraints/indexes/routines to external routines/operators
       OR to superuser-planted pg_catalog routines/operators with oid >= 16384 (Opus NF-1 / PC2 / PC3 / Sol R1).
    5. Zero external objects (views/matviews/FKs/stats) depending on cage ledger tables (Opus L4-2 / X11 / X14).
    6. Zero pg_publication_tables covering cage tables (Opus N17).
    7. Zero extension members inside cage schemas (no extension exemption for cage objects, W2 Fork 3).
    8. Zero pg_subscription_rel rows targeting a cage relation (W7 Sol B-02).
    """
    inh = conn.execute(
        """
        SELECT pn.nspname || '.' || p.relname, cn.nspname || '.' || c.relname
          FROM pg_catalog.pg_inherits i
          JOIN pg_catalog.pg_class p ON p.oid = i.inhparent
          JOIN pg_catalog.pg_namespace pn ON pn.oid = p.relnamespace
          JOIN pg_catalog.pg_class c ON c.oid = i.inhrelid
          JOIN pg_catalog.pg_namespace cn ON cn.oid = c.relnamespace
         WHERE pn.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
            OR cn.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
        """
    ).fetchall()
    for parent, child in inh:
        findings.append(V7Finding(
            "LEDGER_INHERITANCE_DETECTED", "FAIL",
            f"prohibited table inheritance edge {child} INHERITS ({parent})",
        ))

    # W7 (Sol B-02, Neon B-01): no subscription (enabled or not) maps a cage relation, journaled or not: its apply
    # worker writes the ledger with session_replication_role = replica, around every cage routine and lock.
    for subname, relfq in conn.execute(
        """
        SELECT s.subname::pg_catalog.text, n.nspname || '.' || c.relname
          FROM pg_catalog.pg_subscription_rel sr
          JOIN pg_catalog.pg_subscription s ON s.oid = sr.srsubid
          JOIN pg_catalog.pg_class c ON c.oid = sr.srrelid
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api') ORDER BY 1, 2
        """
    ).fetchall():
        findings.append(V7Finding("LEDGER_SUBSCRIPTION_TARGET", "FAIL",
                                  f"subscription {subname} applies rows to cage relation {relfq} with triggers disarmed"))

    # Opus L4-2: zero extended statistics on any cage relation (expressions run as table owner on ANALYZE/autovacuum!)
    ext_stats = conn.execute(
        """
        SELECT sn.nspname || '.' || st.stxname, tn.nspname || '.' || tc.relname
          FROM pg_catalog.pg_statistic_ext st
          JOIN pg_catalog.pg_namespace sn ON sn.oid = st.stxnamespace
          JOIN pg_catalog.pg_class tc ON tc.oid = st.stxrelid
          JOIN pg_catalog.pg_namespace tn ON tn.oid = tc.relnamespace
         WHERE tn.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
        """
    ).fetchall()
    for stname, relfq in ext_stats:
        findings.append(V7Finding(
            "LEDGER_EXTENDED_STATISTICS", "FAIL",
            f"prohibited extended statistics {stname} on cage relation {relfq}",
        ))

    # Opus L4-1 + W1-08 F-07: zero objects outside cage schemas owned by any cage role (pg_shdepend deptype='o'),
    # including shared objects (dbid = 0: a cage role owning a database or tablespace).
    if roles is not None:
        ext_owned = conn.execute(
            """
            WITH cur AS (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database())
            SELECT r.rolname,
                   sd.classid::pg_catalog.regclass::pg_catalog.text,
                   CASE
                     WHEN sd.dbid = 0 THEN COALESCE(
                       (SELECT 'database ' || d.datname FROM pg_catalog.pg_database d
                         WHERE sd.classid = 'pg_catalog.pg_database'::pg_catalog.regclass AND d.oid = sd.objid),
                       (SELECT 'tablespace ' || t.spcname FROM pg_catalog.pg_tablespace t
                         WHERE sd.classid = 'pg_catalog.pg_tablespace'::pg_catalog.regclass AND t.oid = sd.objid),
                       sd.objid::pg_catalog.text)
                     ELSE COALESCE(
                       (SELECT n.nspname || '.' || c.relname FROM pg_catalog.pg_class c
                          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                         WHERE sd.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND c.oid = sd.objid),
                       (SELECT n.nspname || '.' || p.proname FROM pg_catalog.pg_proc p
                          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                         WHERE sd.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND p.oid = sd.objid),
                       (SELECT n.nspname FROM pg_catalog.pg_namespace n
                         WHERE sd.classid = 'pg_catalog.pg_namespace'::pg_catalog.regclass AND n.oid = sd.objid),
                       (SELECT n.nspname || '.' || t.typname FROM pg_catalog.pg_type t
                          JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
                         WHERE sd.classid = 'pg_catalog.pg_type'::pg_catalog.regclass AND t.oid = sd.objid),
                       (SELECT n.nspname || '.' || o.oprname FROM pg_catalog.pg_operator o
                          JOIN pg_catalog.pg_namespace n ON n.oid = o.oprnamespace
                         WHERE sd.classid = 'pg_catalog.pg_operator'::pg_catalog.regclass AND o.oid = sd.objid),
                       (SELECT n.nspname || '.' || st.stxname FROM pg_catalog.pg_statistic_ext st
                          JOIN pg_catalog.pg_namespace n ON n.oid = st.stxnamespace
                         WHERE sd.classid = 'pg_catalog.pg_statistic_ext'::pg_catalog.regclass AND st.oid = sd.objid),
                       sd.objid::pg_catalog.text)
                   END AS obj_label,
                   CASE WHEN sd.dbid = (SELECT oid FROM cur) THEN COALESCE(
                       (SELECT n.nspname FROM pg_catalog.pg_class c
                          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                         WHERE sd.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND c.oid = sd.objid),
                       (SELECT n.nspname FROM pg_catalog.pg_proc p
                          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                         WHERE sd.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND p.oid = sd.objid),
                       (SELECT n.nspname FROM pg_catalog.pg_namespace n
                         WHERE sd.classid = 'pg_catalog.pg_namespace'::pg_catalog.regclass AND n.oid = sd.objid),
                       (SELECT n.nspname FROM pg_catalog.pg_type t
                          JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
                         WHERE sd.classid = 'pg_catalog.pg_type'::pg_catalog.regclass AND t.oid = sd.objid),
                       (SELECT n.nspname FROM pg_catalog.pg_operator o
                          JOIN pg_catalog.pg_namespace n ON n.oid = o.oprnamespace
                         WHERE sd.classid = 'pg_catalog.pg_operator'::pg_catalog.regclass AND o.oid = sd.objid),
                       (SELECT n.nspname FROM pg_catalog.pg_statistic_ext st
                          JOIN pg_catalog.pg_namespace n ON n.oid = st.stxnamespace
                         WHERE sd.classid = 'pg_catalog.pg_statistic_ext'::pg_catalog.regclass AND st.oid = sd.objid),
                       '') ELSE '' END AS obj_nsp
              FROM pg_catalog.pg_shdepend sd
              JOIN pg_catalog.pg_roles r ON r.oid = sd.refobjid
             WHERE sd.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass
               AND sd.deptype = 'o'
               AND sd.dbid IN (0, (SELECT oid FROM cur))
               AND r.rolname = ANY (%s)
            """,
            (list(roles.all),),
        ).fetchall()
        for rname, cls_name, obj_label, obj_nsp in ext_owned:
            if obj_nsp in _CAGE_SCHEMAS:
                continue
            findings.append(V7Finding(
                "CAGE_ROLE_EXTERNAL_OWNED_OBJECT", "FAIL",
                f"cage role {rname} owns external {cls_name} object {obj_label} outside cage schemas",
            ))

    # External routine & operator dependencies from cage defaults, constraints, indexes, views, or routines
    # ALSO catches superuser-planted pg_catalog routines/operators with oid >= 16384 (FirstNormalObjectId, Opus PC2/PC3)!
    ext_deps = conn.execute(
        """
        SELECT DISTINCT 'attrdef:' || tn.nspname || '.' || tc.relname || '.' || a.attname AS src,
               rn.nspname || '.' || rp.proname AS target,
               (rn.nspname = 'pg_catalog' AND rp.oid >= 16384) AS planted_cat
          FROM pg_catalog.pg_attrdef ad
          JOIN pg_catalog.pg_class tc ON tc.oid = ad.adrelid
          JOIN pg_catalog.pg_namespace tn ON tn.oid = tc.relnamespace
          JOIN pg_catalog.pg_attribute a ON a.attrelid = ad.adrelid AND a.attnum = ad.adnum
          JOIN pg_catalog.pg_depend d ON d.classid = 'pg_catalog.pg_attrdef'::pg_catalog.regclass AND d.objid = ad.oid
          JOIN pg_catalog.pg_proc rp ON rp.oid = d.refobjid AND d.refclassid = 'pg_catalog.pg_proc'::pg_catalog.regclass
          JOIN pg_catalog.pg_namespace rn ON rn.oid = rp.pronamespace
         WHERE tn.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
           AND (rn.nspname NOT IN ('pg_catalog', 'pgcage', 'pgcage_api', 'agent_api') OR rp.oid >= 16384)
        UNION ALL
        SELECT DISTINCT 'attrdef_op:' || tn.nspname || '.' || tc.relname || '.' || a.attname,
               rn.nspname || '.' || ro.oprname,
               (rn.nspname = 'pg_catalog' AND ro.oid >= 16384)
          FROM pg_catalog.pg_attrdef ad
          JOIN pg_catalog.pg_class tc ON tc.oid = ad.adrelid
          JOIN pg_catalog.pg_namespace tn ON tn.oid = tc.relnamespace
          JOIN pg_catalog.pg_attribute a ON a.attrelid = ad.adrelid AND a.attnum = ad.adnum
          JOIN pg_catalog.pg_depend d ON d.classid = 'pg_catalog.pg_attrdef'::pg_catalog.regclass AND d.objid = ad.oid
          JOIN pg_catalog.pg_operator ro ON ro.oid = d.refobjid AND d.refclassid = 'pg_catalog.pg_operator'::pg_catalog.regclass
          JOIN pg_catalog.pg_namespace rn ON rn.oid = ro.oprnamespace
         WHERE tn.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
           AND (rn.nspname NOT IN ('pg_catalog', 'pgcage', 'pgcage_api', 'agent_api') OR ro.oid >= 16384)
        UNION ALL
        SELECT DISTINCT 'constraint:' || tn.nspname || '.' || tc.relname || '.' || con.conname,
               rn.nspname || '.' || rp.proname,
               (rn.nspname = 'pg_catalog' AND rp.oid >= 16384)
          FROM pg_catalog.pg_constraint con
          JOIN pg_catalog.pg_class tc ON tc.oid = con.conrelid
          JOIN pg_catalog.pg_namespace tn ON tn.oid = tc.relnamespace
          JOIN pg_catalog.pg_depend d ON d.classid = 'pg_catalog.pg_constraint'::pg_catalog.regclass AND d.objid = con.oid
          JOIN pg_catalog.pg_proc rp ON rp.oid = d.refobjid AND d.refclassid = 'pg_catalog.pg_proc'::pg_catalog.regclass
          JOIN pg_catalog.pg_namespace rn ON rn.oid = rp.pronamespace
         WHERE tn.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
           AND (rn.nspname NOT IN ('pg_catalog', 'pgcage', 'pgcage_api', 'agent_api') OR rp.oid >= 16384)
        UNION ALL
        SELECT DISTINCT 'index:' || tn.nspname || '.' || ic.relname,
               rn.nspname || '.' || rp.proname,
               (rn.nspname = 'pg_catalog' AND rp.oid >= 16384)
          FROM pg_catalog.pg_index i
          JOIN pg_catalog.pg_class tc ON tc.oid = i.indrelid
          JOIN pg_catalog.pg_namespace tn ON tn.oid = tc.relnamespace
          JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
          JOIN pg_catalog.pg_depend d ON d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.objid = ic.oid
          JOIN pg_catalog.pg_proc rp ON rp.oid = d.refobjid AND d.refclassid = 'pg_catalog.pg_proc'::pg_catalog.regclass
          JOIN pg_catalog.pg_namespace rn ON rn.oid = rp.pronamespace
         WHERE tn.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
           AND (rn.nspname NOT IN ('pg_catalog', 'pgcage', 'pgcage_api', 'agent_api') OR rp.oid >= 16384)
        UNION ALL
        SELECT DISTINCT 'view:' || vn.nspname || '.' || vc.relname,
               rn.nspname || '.' || rp.proname,
               (rn.nspname = 'pg_catalog' AND rp.oid >= 16384)
          FROM pg_catalog.pg_rewrite rw
          JOIN pg_catalog.pg_class vc ON vc.oid = rw.ev_class
          JOIN pg_catalog.pg_namespace vn ON vn.oid = vc.relnamespace
          JOIN pg_catalog.pg_depend d ON d.classid = 'pg_catalog.pg_rewrite'::pg_catalog.regclass AND d.objid = rw.oid
          JOIN pg_catalog.pg_proc rp ON rp.oid = d.refobjid AND d.refclassid = 'pg_catalog.pg_proc'::pg_catalog.regclass
          JOIN pg_catalog.pg_namespace rn ON rn.oid = rp.pronamespace
         WHERE vn.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
           AND (rn.nspname NOT IN ('pg_catalog', 'pgcage', 'pgcage_api', 'agent_api') OR rp.oid >= 16384)
        UNION ALL
        SELECT DISTINCT 'routine:' || pn.nspname || '.' || p.proname,
               rn.nspname || '.' || rp.proname,
               (rn.nspname = 'pg_catalog' AND rp.oid >= 16384)
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace pn ON pn.oid = p.pronamespace
          JOIN pg_catalog.pg_depend d ON d.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND d.objid = p.oid
          JOIN pg_catalog.pg_proc rp ON rp.oid = d.refobjid AND d.refclassid = 'pg_catalog.pg_proc'::pg_catalog.regclass
          JOIN pg_catalog.pg_namespace rn ON rn.oid = rp.pronamespace
         WHERE pn.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
           AND (rn.nspname NOT IN ('pg_catalog', 'pgcage', 'pgcage_api', 'agent_api') OR rp.oid >= 16384)
        """
    ).fetchall()
    for src, target, planted_cat in ext_deps:
        code = "UNTRUSTED_PG_CATALOG_OBJECT" if planted_cat else "LEDGER_EXTERNAL_DEPENDENCY"
        findings.append(V7Finding(
            code, "FAIL",
            f"cage object {src} depends on untrusted/external routine or operator {target}",
        ))

    # Reverse pg_depend: catch external views/matviews/FK constraints referencing cage ledger tables (Opus L4-2 / X11 / X14)!
    rev_deps = conn.execute(
        """
        SELECT DISTINCT 'view:' || vn.nspname || '.' || vc.relname AS dep_obj,
               rn.nspname || '.' || rc.relname AS ledger_rel, NULL, NULL, NULL
          FROM pg_catalog.pg_depend d
          JOIN pg_catalog.pg_class rc ON rc.oid = d.refobjid AND d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass
          JOIN pg_catalog.pg_namespace rn ON rn.oid = rc.relnamespace
          JOIN pg_catalog.pg_rewrite rw ON rw.oid = d.objid AND d.classid = 'pg_catalog.pg_rewrite'::pg_catalog.regclass
          JOIN pg_catalog.pg_class vc ON vc.oid = rw.ev_class
          JOIN pg_catalog.pg_namespace vn ON vn.oid = vc.relnamespace
         WHERE rn.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
           AND vn.nspname NOT IN ('pgcage', 'pgcage_api', 'agent_api')
        UNION ALL
        SELECT DISTINCT 'fk:' || cn.nspname || '.' || cc.relname || '.' || con.conname,
               rn.nspname || '.' || rc.relname, cn.nspname, cc.relname, con.conname
          FROM pg_catalog.pg_constraint con
          JOIN pg_catalog.pg_class rc ON rc.oid = con.confrelid
          JOIN pg_catalog.pg_namespace rn ON rn.oid = rc.relnamespace
          JOIN pg_catalog.pg_class cc ON cc.oid = con.conrelid
          JOIN pg_catalog.pg_namespace cn ON cn.oid = cc.relnamespace
         WHERE con.contype = 'f'
           AND rn.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
           AND cn.nspname NOT IN ('pgcage', 'pgcage_api', 'agent_api')
        """
    ).fetchall()
    for dep_obj, ledger_rel, schema, table, constraint in rev_deps:
        if journal_fk == (schema, table, constraint) and ledger_rel == JOURNAL_RECEIPT_REL:
            continue  # Exact journal FK definition is checked independently.
        findings.append(V7Finding(
            "LEDGER_EXTERNAL_DEPENDENT", "FAIL",
            f"external object {dep_obj} depends on cage relation {ledger_rel}",
        ))

    # Opus L5-1 + L6-1: fail on ANY object planted in pg_catalog (oid >= 16384 = FirstNormalObjectId),
    # EVEN IF attached to an extension (e.g. ALTER EXTENSION plpgsql ADD FUNCTION pg_catalog.convert_to(text,text))!
    # Standard extensions install into public or their own schema, never into pg_catalog (builtin objects have oid < 16384).
    # `CREATE OR REPLACE` of a builtin keeps its oid (Fable B-02): builtins are internal / C / SQL (PostgreSQL 18 ships
    # 50 SQL ones), never SECURITY DEFINER or SET; any other in-place rewrite is caught by the lock's
    # `builtin_routines_sha256`.
    planted_cat_objs = conn.execute(
        """
        SELECT 'proc:' || p.oid::pg_catalog.regprocedure::pg_catalog.text AS label
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'pg_catalog' AND p.oid >= 16384
        UNION ALL
        SELECT 'operator:' || o.oid::pg_catalog.regoperator::pg_catalog.text
          FROM pg_catalog.pg_operator o
          JOIN pg_catalog.pg_namespace n ON n.oid = o.oprnamespace
         WHERE n.nspname = 'pg_catalog' AND o.oid >= 16384
        UNION ALL
        SELECT 'cast:' || c.castsource::pg_catalog.regtype::pg_catalog.text || '->' || c.casttarget::pg_catalog.regtype::pg_catalog.text
          FROM pg_catalog.pg_cast c
         WHERE c.oid >= 16384
           AND c.castsource < 16384 AND c.casttarget < 16384
        UNION ALL
        SELECT 'type:' || t.oid::pg_catalog.regtype::pg_catalog.text
          FROM pg_catalog.pg_type t
          JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
         WHERE n.nspname = 'pg_catalog' AND t.oid >= 16384
        UNION ALL
        SELECT 'builtin-replaced:' || p.oid::pg_catalog.regprocedure::pg_catalog.text
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
          JOIN pg_catalog.pg_language l ON l.oid = p.prolang
          JOIN pg_catalog.pg_roles o ON o.oid = p.proowner
         WHERE n.nspname = 'pg_catalog' AND p.oid < 16384
           AND (
             l.lanname NOT IN ('internal', 'c', 'sql')
             OR p.prosecdef
             OR p.proconfig IS NOT NULL
             OR NOT o.rolsuper
             OR (
               l.lanname <> 'internal'
               AND p.proname IN (
                 'sha256', 'encode', 'decode', 'convert_to', 'set_config', 'current_setting',
                 'pg_has_role', 'has_table_privilege', 'has_column_privilege', 'has_schema_privilege',
                 'has_database_privilege', 'has_parameter_privilege', 'pg_get_functiondef',
                 'pg_get_viewdef', 'pg_get_expr', 'pg_get_constraintdef', 'pg_get_indexdef',
                 'pg_get_triggerdef', 'pg_is_in_recovery', 'pg_control_checkpoint',
                 'pg_control_system', 'clock_timestamp', 'statement_timestamp',
                 'lower', 'btrim', 'pg_walfile_name', 'gen_random_uuid'
               )
             )
           )
        """
    ).fetchall()
    for (label,) in planted_cat_objs:
        findings.append(V7Finding(
            "UNTRUSTED_PG_CATALOG_OBJECT", "FAIL",
            f"{label} in pg_catalog is planted (oid >= 16384) or a builtin replaced in place (Fable B-02)",
        ))

    pubs = conn.execute(
        """
        SELECT pubname, schemaname || '.' || tablename
          FROM pg_catalog.pg_publication_tables
         WHERE schemaname IN ('pgcage', 'pgcage_api', 'agent_api')
        """
    ).fetchall()
    for pubname, fq in pubs:
        findings.append(V7Finding(
            "LEDGER_IN_PUBLICATION", "FAIL",
            f"cage table {fq} is exposed in logical replication publication {pubname}",
        ))

    # W2 Fork 3: no extension exemption inside cage schemas -- an extension member there is itself drift.
    ext_members = conn.execute(
        """
        SELECT d.classid::pg_catalog.regclass::pg_catalog.text, d.objid::pg_catalog.int8, e.extname
          FROM pg_catalog.pg_depend d
          JOIN pg_catalog.pg_extension e
            ON e.oid = d.refobjid AND d.refclassid = 'pg_catalog.pg_extension'::pg_catalog.regclass
         WHERE d.deptype = 'e'
           AND COALESCE(
                 (SELECT n.nspname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                   WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND c.oid = d.objid),
                 (SELECT n.nspname FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                   WHERE d.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND p.oid = d.objid),
                 (SELECT n.nspname FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
                   WHERE d.classid = 'pg_catalog.pg_type'::pg_catalog.regclass AND t.oid = d.objid),
                 (SELECT n.nspname FROM pg_catalog.pg_operator o JOIN pg_catalog.pg_namespace n ON n.oid = o.oprnamespace
                   WHERE d.classid = 'pg_catalog.pg_operator'::pg_catalog.regclass AND o.oid = d.objid),
                 (SELECT n.nspname FROM pg_catalog.pg_namespace n
                   WHERE d.classid = 'pg_catalog.pg_namespace'::pg_catalog.regclass AND n.oid = d.objid)
               ) IN ('pgcage', 'pgcage_api', 'agent_api')
         ORDER BY 1, 2
        """
    ).fetchall()
    for cls_name, objid, extname in ext_members:
        findings.append(V7Finding(
            "CAGE_OBJECT_EXTENSION_MEMBER", "FAIL",
            f"cage-schema {cls_name} object {objid} is a member of extension {extname} (no extension exemption in cage schemas)",
        ))


def _compiled_section(
    spec: CageSpec,
    comp: Any,
    tinfo: dict[str, TableCatalogInfo],
    bound_rls: dict[str, tuple[bool, list[dict[str, Any]]]],
    *,
    db_engine_version: str | None = None,
    phantom_catalog: PhantomCatalog | None = None,
) -> dict[str, Any]:
    roles_dict: dict[str, Any] = {
        "definers": list(comp.roles.definers),
        "logins": list(comp.roles.logins),
        "reader_roles": dict(comp.roles.binding_readers),
        "projectors": list(comp.roles.projectors),
    }
    if spec.phantom_enabled and spec.phantom is not None:
        roles_dict["phantom_logins"] = list(comp.roles.phantom_login_roles)
        roles_dict["phantom_replay_roles"] = {
            k: comp.roles.phantom_replay_role(k) for k in sorted(spec.phantom.tables)
        }
    return {
        "contract_format": getattr(comp, "contract_format", CONTRACT_FORMAT_VERSION),
        "engine_version": db_engine_version or PGCAGE_VERSION,
        "schema_version": ENGINE_SCHEMA_VERSION,
        "spec_sha256": spec.spec_sha256,
        "schema_ir_sha256": getattr(comp, "schema_ir_sha256", ""),
        "compiled_sha256": comp.compiled_sha256,
        "spec_rev": comp.spec_rev,
        "coord_lock_key": comp.coord_key,
        "role_prefix": spec.role_prefix,
        "tenancy": spec.tenancy,
        "tenant_type": spec.tenant_type,
        "compat_v04": spec.compat_v04,
        "allow_global_approver": spec.allow_global_approver,
        "require_on_behalf_of": spec.require_on_behalf_of,
        "roles": roles_dict,
        "bound_tables": {
            tkey: {
                "schema": tbl.schema,
                "table": tbl.table,
                "owner": tbl.owner,
                "reader_role": comp.roles.reader_role(tkey),
                "tenant_column": tbl.tenant_column,
                "key_columns": list(tbl.key_columns),
                "col_types": dict(sorted(tinfo[tkey].col_types.items())),
                "not_null": sorted(tinfo[tkey].not_null),
                "enum_cols": dict(sorted(tinfo[tkey].enum_cols.items())),
                "columns": dict(sorted(tbl.columns.items())),
                "rls_enabled": bound_rls.get(tkey, (False, []))[0],
                "policies": _filter_cage_policies(
                    bound_rls.get(tkey, (False, []))[1],
                    comp.roles.reader_role(tkey),
                    comp.roles.policy_name(tkey),
                ),
            }
            for tkey, tbl in sorted(spec.tables.items())
        },
        "routine_digests": dict(sorted(comp.routine_digests.items())),
        "routine_meta": dict(sorted(comp.routine_meta.items())),
        "expected_policy_rows": comp.expected_policy_rows,
        "expected_ledger_constraints": comp.expected_ledger_constraints,
        "expected_ledger_indexes": comp.expected_ledger_indexes,
        **({"delegation": spec.delegation.to_canonical()} if spec.delegation_enabled and spec.delegation else {}),
        **(
            {
                "phantom": spec.phantom.to_canonical(),
                **({"phantom_catalog": phantom_catalog.to_lock_dict()} if phantom_catalog is not None else {}),
            }
            if spec.phantom_enabled and spec.phantom is not None
            else {}
        ),
    }


def _read_live_policy_rows(conn: psycopg.Connection) -> dict[str, list[dict[str, Any]]]:
    """Read live rows of ALL 9 policy tables in canonical shape for byte-exact diffing (Opus T01-T09)."""
    out: dict[str, list[dict[str, Any]]] = {}
    out["pgcage.kinds"] = [
        {"kind": r[0]}
        for r in conn.execute("SELECT kind FROM ONLY pgcage.kinds ORDER BY kind").fetchall()
    ]
    out["pgcage.action_states"] = [
        {"status": r[0], "reserves": bool(r[1]), "terminal": bool(r[2])}
        for r in conn.execute("SELECT status, reserves, terminal FROM ONLY pgcage.action_states ORDER BY status").fetchall()
    ]
    out["pgcage.transitions"] = [
        {"kind": r[0], "from_status": r[1], "to_status": r[2], "actor_kind": r[3]}
        for r in conn.execute(
            "SELECT kind, from_status, to_status, actor_kind FROM ONLY pgcage.transitions ORDER BY kind, from_status, to_status"
        ).fetchall()
    ]
    out["pgcage.pools"] = [
        {
            "pool": r[0], "kind": r[1], "unit": r[2],
            "window_seconds": r[3], "cap_units": int(r[4]), "cap_count": int(r[5]),
            "retired": False,
        }
        for r in conn.execute(
            "SELECT pool, kind, unit, window_seconds, cap_units, cap_count "
            "FROM ONLY pgcage.pools WHERE retired_rev IS NULL ORDER BY pool"
        ).fetchall()
    ]
    out["pgcage.bound_tables"] = [
        {
            "table_key": r[0], "schema_name": r[1], "table_name": r[2],
            "owner_role": r[3], "reader_role": r[4], "tenant_column": r[5],
            "key_columns": list(r[6]), "key_types": list(r[7]),
            "contract_columns": dict(sorted((r[8] or {}).items())),
            "owner_grant_mode": r[9],
            "unbound": False,
        }
        for r in conn.execute(
            "SELECT table_key, schema_name, table_name, owner_role, reader_role, tenant_column, "
            "key_columns, key_types, contract_columns, owner_grant_mode "
            "FROM ONLY pgcage.bound_tables WHERE unbound_rev IS NULL ORDER BY table_key"
        ).fetchall()
    ]
    out["pgcage.verbs"] = [
        {
            "verb": r[0], "kind": r[1], "pool": r[2], "table_key": r[3],
            "balance_id": r[4], "subject_mode": r[5], "subject_arg": r[6], "amount_arg": r[7],
            "auto_mode": r[8], "auto_max_units": int(r[9]), "max_single_units": int(r[10]),
            "max_attempts": int(r[11]), "ttl_seconds": int(r[12]),
            "requires_projection": bool(r[13]), "retired": False,
        }
        for r in conn.execute(
            "SELECT verb, kind, pool, table_key, balance_id, subject_mode, subject_arg, amount_arg, "
            "auto_mode, auto_max_units, max_single_units, max_attempts, ttl_seconds, requires_projection "
            "FROM ONLY pgcage.verbs WHERE retired_rev IS NULL ORDER BY verb"
        ).fetchall()
    ]
    out["pgcage.verb_blocks"] = [
        {"verb": r[0], "hold_verb": r[1]}
        for r in conn.execute("SELECT verb, hold_verb FROM ONLY pgcage.verb_blocks ORDER BY verb, hold_verb").fetchall()
    ]
    out["pgcage.readers"] = [
        {
            "reader": r[0], "table_key": r[1], "mode": r[2],
            "max_limit": int(r[3]), "retired": False,
        }
        for r in conn.execute(
            "SELECT reader, table_key, mode, max_limit FROM ONLY pgcage.readers WHERE retired_rev IS NULL ORDER BY reader"
        ).fetchall()
    ]
    out["pgcage.projectors"] = [
        {"role_name": r[0], "binding": r[1]}
        for r in conn.execute("SELECT role_name, binding FROM ONLY pgcage.projectors ORDER BY role_name, binding").fetchall()
    ]
    return out


def _check_ledger_acl_shape(
    conn: psycopg.Connection,
    roles: V5RoleRegistry,
    findings: list[V7Finding],
    delegation: bool = False,
    *,
    journal_owner: str | None = None,
    phantom: bool = False,
    allow_sync_switchover: bool = False,
) -> None:
    """Verify exact table-level AND column-level ACLs on ALL ledger tables across ALL grantees (Opus T20-T22, Sol B03/S04)."""
    expected_shapes = roles.ledger_acl_shape(
        delegation=delegation,
        phantom=phantom,
        allow_sync_switchover=allow_sync_switchover,
    )
    auditor_tables = (V5_AUDITOR_READ_TABLES | V5_PHANTOM_AUDITOR_READ_TABLES) if phantom else V5_AUDITOR_READ_TABLES

    for ltbl in v5_ledger_tables(delegation, phantom=phantom):
        schema_name, rel_name = ltbl.split(".", 1)
        row = conn.execute(
            """
            SELECT c.oid, pg_catalog.pg_get_userbyid(c.relowner), c.relrowsecurity, c.relforcerowsecurity
              FROM pg_catalog.pg_class c
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = %s AND c.relname = %s
            """,
            (schema_name, rel_name),
        ).fetchone()
        if row is None:
            findings.append(V7Finding("LEDGER_TABLE_MISSING", "FAIL", f"missing ledger table {ltbl}"))
            continue
        oid, owner, rls_on, force_rls = int(row[0]), row[1], bool(row[2]), bool(row[3])
        if owner != roles.owner:
            findings.append(V7Finding("LEDGER_OWNER_DRIFT", "FAIL", f"{ltbl} owned by {owner!r}, expected {roles.owner!r}"))
        if rls_on or force_rls:
            findings.append(V7Finding("LEDGER_RLS_ENABLED", "FAIL", f"{ltbl} has RLS enabled (rls={rls_on}, force={force_rls})"))

        # Expected non-owner table-level & column-level privileges
        exp_table: dict[str, set[str]] = {}
        exp_cols: dict[str, dict[str, set[str]]] = {}  # role -> {priv -> {col,...}}
        for rname, shp in expected_shapes.get(ltbl, {}).items():
            if shp["table"]:
                exp_table.setdefault(rname, set()).update(shp["table"])
            for priv, cols in shp["columns"].items():
                exp_cols.setdefault(rname, {}).setdefault(priv, set()).update(cols)
        if ltbl == JOURNAL_RECEIPT_REL and journal_owner:
            exp_cols.setdefault(journal_owner, {})["REFERENCES"] = set(JOURNAL_RECEIPT_COLUMNS)
        if ltbl in auditor_tables:
            exp_table.setdefault(roles.auditor, set()).add("SELECT")

        # 1. Inspect actual table-level ACL entries (excluding owner self-privileges)
        actual_table: dict[str, set[str]] = {}
        tbl_acls = conn.execute(
            """
            SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END,
                   a.privilege_type,
                   a.is_grantable
              FROM pg_catalog.pg_class c,
                   LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
             WHERE c.oid = %s
            """,
            (oid,),
        ).fetchall()
        for grantee, priv, is_grantable in tbl_acls:
            if grantee == roles.owner:
                continue
            if is_grantable:
                findings.append(V7Finding("LEDGER_GRANT_OPTION", "FAIL", f"{grantee} holds {priv} WITH GRANT OPTION on {ltbl}"))
            actual_table.setdefault(grantee, set()).add(priv)

        if actual_table != exp_table:
            findings.append(V7Finding(
                "LEDGER_TABLE_ACL_DRIFT", "FAIL",
                f"{ltbl} table ACL drifted (actual={ {k: sorted(v) for k, v in sorted(actual_table.items())} }, "
                f"expected={ {k: sorted(v) for k, v in sorted(exp_table.items())} })",
            ))

        # 2. Inspect actual column-level ACL entries
        actual_cols: dict[str, dict[str, set[str]]] = {}
        col_acls = conn.execute(
            """
            SELECT att.attname,
                   CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END,
                   a.privilege_type,
                   a.is_grantable
              FROM pg_catalog.pg_attribute att,
                   LATERAL pg_catalog.aclexplode(att.attacl) a
             WHERE att.attrelid = %s AND att.attnum > 0 AND NOT att.attisdropped AND att.attacl IS NOT NULL
            """,
            (oid,),
        ).fetchall()
        for cname, grantee, priv, is_grantable in col_acls:
            if grantee == roles.owner:
                continue
            if is_grantable:
                findings.append(V7Finding("LEDGER_COL_GRANT_OPTION", "FAIL", f"{grantee} holds {priv}({cname}) WITH GRANT OPTION on {ltbl}"))
            actual_cols.setdefault(grantee, {}).setdefault(priv, set()).add(cname)

        if actual_cols != exp_cols:
            findings.append(V7Finding(
                "LEDGER_COL_ACL_DRIFT", "FAIL",
                f"{ltbl} column ACL drifted",
                {
                    "table": ltbl,
                    "actual": {r: {p: sorted(cs) for p, cs in sorted(pm.items())} for r, pm in sorted(actual_cols.items())},
                    "expected": {r: {p: sorted(cs) for p, cs in sorted(pm.items())} for r, pm in sorted(exp_cols.items())},
                },
            ))

    # 3. Verify exact sequence ownership & ACLs in pgcage schema (Opus N09 / Sol B02)
    expected_seq_acls: dict[str, dict[str, set[str]]] = {
        "pgcage.actions_id_seq": {roles.writer_fn: {"SELECT", "USAGE"}},
        "pgcage.admin_events_id_seq": {roles.ops_fn: {"SELECT", "USAGE"}},
    }
    if phantom:
        expected_seq_acls["pgcage.phantom_refuse_seq"] = {roles.phantom_fn: {"SELECT", "USAGE", "UPDATE"}}
    for seq_fqn, exp_sq in sorted(expected_seq_acls.items()):
        sn, rn = seq_fqn.split(".", 1)
        srow = conn.execute(
            """
            SELECT c.oid, pg_catalog.pg_get_userbyid(c.relowner)
              FROM pg_catalog.pg_class c
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = %s AND c.relname = %s AND c.relkind = 'S'
            """,
            (sn, rn),
        ).fetchone()
        if srow is None:
            findings.append(V7Finding("LEDGER_SEQUENCE_MISSING", "FAIL", f"missing sequence {seq_fqn}"))
            continue
        soid, sowner = int(srow[0]), srow[1]
        if sowner != roles.owner:
            findings.append(V7Finding("LEDGER_SEQUENCE_OWNER_DRIFT", "FAIL", f"{seq_fqn} owner={sowner!r} != {roles.owner!r}"))
        # W7 (Sol B-04, Fable B-3): the compiler's identity definition; a MAXVALUE cap, CYCLE, narrower type or an
        # UNLOGGED (crash-rewound) sequence would fail admissions / the admin lanes while the cage attested PASS.
        # Exception: pgcage.phantom_refuse_seq is deliberately UNLOGGED (per-backend xid8 refusal dedup marker).
        sdef = conn.execute(
            "SELECT s.seqtypid::pg_catalog.regtype::pg_catalog.text, s.seqstart, s.seqincrement, s.seqmax, s.seqmin, "
            "s.seqcache, s.seqcycle, c.relpersistence::pg_catalog.text FROM pg_catalog.pg_sequence s "
            "JOIN pg_catalog.pg_class c ON c.oid = s.seqrelid WHERE s.seqrelid = %s", (soid,),
        ).fetchone()
        exp_sdef = (
            (*_LEDGER_SEQUENCE_DEF[:-1], "u") if seq_fqn == "pgcage.phantom_refuse_seq" else _LEDGER_SEQUENCE_DEF
        )
        if sdef != exp_sdef:
            findings.append(V7Finding("LEDGER_SEQUENCE_DEF_DRIFT", "FAIL",
                                      f"{seq_fqn} definition {sdef!r} != compiler {exp_sdef!r}"))
        # W8 (Sol B-2 / Neon B-02): the sequence is the one bound to its identity column, not a same-name standalone one.
        if seq_fqn != "pgcage.phantom_refuse_seq":
            tbl_fqn = next(t for (t, _c), sq in _LEDGER_IDENTITY_SEQ.items() if sq == seq_fqn)
            bound = conn.execute("SELECT pg_catalog.pg_get_serial_sequence(%s, 'id')::pg_catalog.regclass::pg_catalog.oid",
                                 (tbl_fqn,)).fetchone()[0]
            if bound != soid:
                findings.append(V7Finding("LEDGER_SEQUENCE_UNBOUND", "FAIL", f"{seq_fqn} is not the identity sequence of {tbl_fqn}.id"))
        act_sq: dict[str, set[str]] = {}
        for grantee, priv, is_grantable in conn.execute(
            """
            SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END,
                   a.privilege_type,
                   a.is_grantable
              FROM pg_catalog.pg_class c,
                   LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('s', c.relowner))) a
             WHERE c.oid = %s
            """,
            (soid,),
        ).fetchall():
            if grantee == roles.owner:
                continue
            if is_grantable:
                findings.append(V7Finding("LEDGER_SEQ_GRANT_OPTION", "FAIL", f"{grantee} holds {priv} WITH GRANT OPTION on {seq_fqn}"))
            act_sq.setdefault(grantee, set()).add(priv)
        if act_sq != exp_sq:
            findings.append(V7Finding(
                "LEDGER_SEQUENCE_ACL_DRIFT", "FAIL",
                f"{seq_fqn} ACL drifted (actual={ {k: sorted(v) for k, v in sorted(act_sq.items())} }, "
                f"expected={ {k: sorted(v) for k, v in sorted(exp_sq.items())} })",
            ))


# ---------------------------------------------------------------------------------------------------------------
# Single-transaction attestation protocol
# ---------------------------------------------------------------------------------------------------------------

@dataclass
class _CheckCtx:
    """Shared state of one attestation transaction (capture or check)."""

    conn: psycopg.Connection
    spec: CageSpec
    roles: V5RoleRegistry
    comp: CompiledCage
    # The compiled section: `lock["compiled"]` for check, a freshly compiled section for capture.
    compiled: dict[str, Any]
    env_lock: dict[str, Any] | None  # `lock["environment"]`; None at capture
    capture: bool
    in_recovery: bool
    server_version_num: int
    canon_view_defs: dict[str, str] | None
    portable_lock: bool = False
    prior_fail: bool = False  # pre-connect FAIL findings exist (blocks invariant evaluation)
    routine_contract: dict[str, dict[str, Any]] = field(default_factory=dict)
    phantom_catalog: PhantomCatalog | None = None
    live_phantom_catalog: PhantomCatalog | None = None
    findings: list[V7Finding] = field(default_factory=list)
    # Discovered inside the transaction (shared by helpers, used to assemble a captured manifest)
    rel_oids: dict[tuple[str, str], int] = field(default_factory=dict)
    ledger_oids: list[int] = field(default_factory=list)
    bound_oid_by_tkey: dict[str, int] = field(default_factory=dict)
    bound_oid_by_reader: dict[str, int] = field(default_factory=dict)
    journal_oid: int | None = None
    cur_env: dict[str, Any] | None = None
    db_rev: int | None = None
    db_engine_version: str | None = None
    spec_history: list[dict[str, Any]] = field(default_factory=list)
    ledger_schema: dict[str, Any] = field(default_factory=dict)
    bijection: dict[str, Any] = field(default_factory=dict)
    invariant_views: dict[str, Any] = field(default_factory=dict)
    retired_policy: dict[str, Any] = field(default_factory=dict)
    routine_arg_meta: dict[str, Any] = field(default_factory=dict)
    invariants: dict[str, Any] = field(default_factory=dict)

    @property
    def delegation(self) -> bool:
        return self.spec.delegation_enabled

    @property
    def phantom(self) -> bool:
        return self.spec.phantom_enabled

    @property
    def journal_key(self) -> str | None:
        binding = self.spec.journal_binding
        return binding[0] if binding else None

    @property
    def journal(self) -> JournalSpec | None:
        binding = self.spec.journal_binding
        return binding[1] if binding else None

    @property
    def journal_fk(self) -> tuple[str, str, str] | None:
        binding = self.spec.journal_binding
        if binding is None:
            return None
        return binding[1].schema, binding[1].table, journal_constraint_names(binding[0])[1]

    @property
    def write_table_privs(self) -> str:
        return ("INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN" if self.server_version_num >= 170000
                else "INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER")

    @property
    def all_table_privs(self) -> str:
        return f"SELECT, {self.write_table_privs}"

    @property
    def tcb_roles(self) -> frozenset[str]:
        """The pinned installer and role_creator (live at capture, the lock's at check): besides superusers, the only
        roles that are TCB-equivalent (never "anyone holding ADMIN through some membership chain", Opus B-1)."""
        pinned = (self.cur_env or {}).get("meta", {}) if self.capture else (self.env_lock or {})
        return frozenset(r for r in (pinned.get("installer"), pinned.get("role_creator")) if r)

    def fail(self, code: str, message: str, detail: dict[str, Any] | None = None) -> None:
        self.findings.append(V7Finding(code, "FAIL", message, detail or {}))

    def warn(self, code: str, message: str, detail: dict[str, Any] | None = None) -> None:
        self.findings.append(V7Finding(code, "WARN", message, detail or {}))

    def incomplete(self, code: str, message: str, detail: dict[str, Any] | None = None) -> None:
        self.findings.append(V7Finding(code, "INCOMPLETE", message, detail or {}))

    def has_fail(self) -> bool:
        return self.prior_fail or any(f.severity == "FAIL" for f in self.findings)


class _AttestationAbort(Exception):
    """Abort the transaction with one INCOMPLETE finding (optionally discarding the in-transaction findings)."""

    def __init__(self, finding: V7Finding, *, discard: bool = False) -> None:
        super().__init__(finding.message)
        self.finding = finding
        self.discard = discard


_TRANSIENT_DB_ERRORS = (
    psycopg.errors.LockNotAvailable,
    psycopg.errors.QueryCanceled,
    psycopg.errors.SerializationFailure,
    psycopg.OperationalError,
)
_LOCK_TARGET_ERRORS = (
    psycopg.errors.UndefinedTable,
    psycopg.errors.InvalidSchemaName,
    psycopg.errors.InsufficientPrivilege,
    psycopg.errors.WrongObjectType,
)


def _timeouts(lock_timeout_ms: int, statement_timeout_ms: int) -> tuple[int, int, int]:
    lock_ms = max(1, min(300000, int(lock_timeout_ms)))
    stmt_ms = max(5000, min(300000, int(statement_timeout_ms)))
    return lock_ms, stmt_ms, max(60000, stmt_ms + 15000)


def _open_attestation_conn(dsn: str) -> psycopg.Connection:
    """One connection, one REPEATABLE READ transaction: no prepared statements, no session-level settings."""
    conn = psycopg.connect(dsn, autocommit=False, prepare_threshold=None)
    conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
    return conn


def _begin_attestation_tx(conn: psycopg.Connection, lock_ms: int, stmt_ms: int, tx_ms: int,
                          findings: list[V7Finding]) -> None:
    """`BEGIN ISOLATION LEVEL REPEATABLE READ` + transaction-local settings + the ACCESS SHARE attestation locks.

    Nothing here takes a snapshot (utility statements only). A missing/unlockable lock target becomes a FAIL
    finding instead of aborting the transaction (each relation is retried under its own SAVEPOINT), appended to the
    caller's `findings` as soon as it is observed (W5 Sol B-6: a later lock timeout can no longer drop it). Every
    client setting that changes how a compared catalog value renders is pinned too (Opus B-5).
    """
    conn.execute("SET LOCAL search_path = ''")
    conn.execute(f"SET LOCAL lock_timeout = '{int(lock_ms)}ms'")
    conn.execute(f"SET LOCAL statement_timeout = '{int(stmt_ms)}ms'")
    conn.execute("SET LOCAL idle_in_transaction_session_timeout = '30s'")
    if conn.info.server_version >= 170000:
        # A running transaction_timeout timer is not re-armed by a new positive value: disarm it first.
        conn.execute("SET LOCAL transaction_timeout = 0")
        conn.execute(f"SET LOCAL transaction_timeout = '{int(tx_ms)}ms'")
    conn.execute("SET LOCAL jit = off")
    conn.execute("SET LOCAL constraint_exclusion = off")  # no CHECK is folded at plan time
    for setting in ("TimeZone = 'UTC'", "DateStyle = 'ISO, YMD'", "IntervalStyle = 'postgres'",
                    "quote_all_identifiers = off", "extra_float_digits = 3", "bytea_output = 'hex'",
                    "lc_monetary = 'C'", "standard_conforming_strings = on"):
        conn.execute(f"SET LOCAL {setting}")

    def found(f: V7Finding) -> None:
        if f not in findings:
            findings.append(f)

    conn.execute("SAVEPOINT pgcage_attest_lock")
    try:
        conn.execute(f"LOCK TABLE ONLY {', '.join(_ATTESTATION_LOCK_RELS)} IN ACCESS SHARE MODE")
    except _LOCK_TARGET_ERRORS:
        conn.execute("ROLLBACK TO SAVEPOINT pgcage_attest_lock")
        for rel in _ATTESTATION_LOCK_RELS:
            conn.execute("SAVEPOINT pgcage_attest_lock_one")
            try:
                conn.execute(f"LOCK TABLE ONLY {rel} IN ACCESS SHARE MODE")
            except (psycopg.errors.UndefinedTable, psycopg.errors.InvalidSchemaName):
                conn.execute("ROLLBACK TO SAVEPOINT pgcage_attest_lock_one")
                if rel == _COORD_LOCK_REL:
                    found(V7Finding(
                        "COORD_LOCK_MISSING", "FAIL",
                        f"{_COORD_LOCK_REL} is missing: migrations can no longer be fenced from runtime calls or checks",
                    ))
                # A missing invariant view is reported by _v7_check_views_and_invariants (MISSING_INVARIANT_VIEW).
            except (psycopg.errors.InsufficientPrivilege, psycopg.errors.WrongObjectType) as exc:
                conn.execute("ROLLBACK TO SAVEPOINT pgcage_attest_lock_one")
                code = "COORD_LOCK_UNAVAILABLE" if rel == _COORD_LOCK_REL else "INVARIANT_VIEW_ACL_DRIFT"
                found(V7Finding(code, "FAIL", f"auditor cannot lock {rel} ({type(exc).__name__})"))
            else:
                conn.execute("RELEASE SAVEPOINT pgcage_attest_lock_one")
    conn.execute("RELEASE SAVEPOINT pgcage_attest_lock")


def _sample_recovery(conn: psycopg.Connection) -> tuple[bool, int]:
    """First snapshot-taking statement of the transaction (taken AFTER the attestation locks)."""
    row = conn.execute("SELECT pg_catalog.pg_is_in_recovery(), pg_catalog.pg_backend_pid()").fetchone()
    return bool(row[0]), int(row[1])


def _require_replay_running(conn: psycopg.Connection) -> None:
    """Fail closed (INCOMPLETE) on a hot standby whose WAL replay is paused: never attest stale security state."""
    try:
        paused = bool(conn.execute("SELECT pg_catalog.pg_is_wal_replay_paused()").fetchone()[0])
    except psycopg.errors.ObjectNotInPrerequisiteState as exc:
        raise _AttestationAbort(V7Finding(
            "STANDBY_PROMOTED_DURING_CHECK", "INCOMPLETE",
            "standby was promoted while checking WAL replay state; re-run `pgcage check`",
        ), discard=True) from exc
    if paused:
        raise _AttestationAbort(V7Finding(
            "STANDBY_REPLAY_PAUSED", "INCOMPLETE",
            "hot standby WAL replay is paused; refusing to attest potentially stale security/spend state",
        ))


def _canonicalize_invariant_views(conn: psycopg.Connection, spec: CageSpec, roles: V5RoleRegistry) -> dict[str, str]:
    """Same-server byte-exact canonical `pg_get_viewdef(..., true)` of the compiler's invariant views.

    The TEMP views are created and dropped at the top level of the attestation transaction (one XID, rolled back
    with the transaction); the caller then switches the transaction to READ ONLY. That DDL fires DDL event triggers,
    so it refuses (ValueError, before any DDL) when one would run a function a non-superuser can rewrite: such code
    would execute in the auditor's session before it is attested (Sol B2).
    """
    untrusted = [r[0] for r in conn.execute(
        """
        SELECT e.evtname || ' -> ' || p.oid::pg_catalog.regprocedure::pg_catalog.text
          FROM pg_catalog.pg_event_trigger e
          JOIN pg_catalog.pg_proc p ON p.oid = e.evtfoid
          JOIN pg_catalog.pg_roles o ON o.oid = p.proowner
         WHERE e.evtenabled <> 'D' AND e.evtevent IN ('ddl_command_start', 'ddl_command_end', 'sql_drop') AND NOT o.rolsuper
         ORDER BY 1
        """
    ).fetchall()]
    if untrusted:
        raise ValueError(f"enabled DDL event trigger(s) {untrusted} would run non-superuser code in the auditor session")
    out: dict[str, str] = {}
    temp_sql = render_canonical_invariant_view_temp_sql(spec, roles)
    if spec.phantom_enabled:
        temp_sql[PHANTOM_INVARIANT_VIEW] = (
            "_pgcage_canon_v_phantom_invariants",
            render_phantom_invariant_view_sql(view_name="_pgcage_canon_v_phantom_invariants", temp=True),
        )
    for vfqn, (temp_name, ddl) in temp_sql.items():
        conn.execute(ddl)
        row = conn.execute(
            "SELECT pg_catalog.pg_get_viewdef(pg_catalog.to_regclass(%s), true)", (f"pg_temp.{temp_name}",)
        ).fetchone()
        out[vfqn] = str(row[0] if row and row[0] is not None else "")
    for temp_name, _ in temp_sql.values():
        conn.execute(f"DROP VIEW pg_temp.{temp_name}")
    return out


def _canon_error(exc: Exception, conn: psycopg.Connection, roles: V5RoleRegistry) -> str:
    """Why canonical invariant-view parity could not be computed (with the fix for CIS-hardened databases, Neon P1-3)."""
    text = f"{type(exc).__name__}: {str(exc).splitlines()[0] if str(exc) else ''}"
    if isinstance(exc, psycopg.errors.InsufficientPrivilege) and "temporary" in str(exc).lower():
        text += (f"; this database revoked TEMPORARY from PUBLIC: GRANT TEMPORARY ON DATABASE "
                 f"\"{conn.info.dbname}\" TO \"{roles.auditor}\"")
    return text


def _coord_lock_holders(conn: psycopg.Connection) -> list[dict[str, Any]]:
    """Best-effort fresh read of who holds or awaits the coordination relations (after the timed-out tx)."""
    try:
        conn.rollback()
        conn.execute("SET LOCAL statement_timeout = '5s'")
        rows = conn.execute(
            """
            SELECT l.pid, l.mode, l.granted, a.usename, a.application_name, a.state, rc.relname
              FROM pg_catalog.pg_locks l
              JOIN pg_catalog.pg_class rc ON rc.oid = l.relation
              JOIN pg_catalog.pg_namespace rn ON rn.oid = rc.relnamespace
              LEFT JOIN pg_catalog.pg_stat_activity a ON a.pid = l.pid
             WHERE l.locktype = 'relation'
               AND l.database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database())
               AND rn.nspname = 'pgcage'
               AND (rc.relname = 'coord_lock' OR (l.granted AND l.mode = 'AccessExclusiveLock'))
             ORDER BY l.granted DESC, l.pid
            """
        ).fetchall()
        conn.rollback()
    except Exception:  # diagnostics must never mask the INCOMPLETE verdict
        try:
            conn.rollback()
        except Exception:
            pass
        return []
    return [
        {"pid": r[0], "mode": r[1], "granted": bool(r[2]), "usename": r[3], "application_name": r[4], "state": r[5],
         "relation": f"pgcage.{r[6]}"}
        for r in rows
    ]


def _classify_db_error(exc: psycopg.Error) -> tuple[V7Finding, bool]:
    """Map a database error raised inside the attestation transaction to `(finding, retryable)`."""
    state = getattr(exc, "sqlstate", None) or ""
    text = str(exc).lower()
    label = f"{type(exc).__name__}{f' ({state})' if state else ''}"
    if "conflict with recovery" in text or state == "40001":
        return V7Finding(
            "STANDBY_REPLAY_CONFLICT", "INCOMPLETE",
            f"hot standby recovery conflict canceled the attestation transaction ({label}); re-run `pgcage check`",
        ), True
    if state == "55000" and "recovery is not in progress" in text:
        return V7Finding(
            "STANDBY_PROMOTED_DURING_CHECK", "INCOMPLETE",
            "standby was promoted during the check; re-run `pgcage check`",
        ), False
    if state in ("57014", "25P03", "25P04"):
        return V7Finding("STATEMENT_TIMEOUT", "INCOMPLETE", f"statement/transaction timeout canceled the check ({label})"), False
    if isinstance(exc, psycopg.OperationalError) or state.startswith("08") or state.startswith("57P"):
        return V7Finding("CONNECTION_LOST", "INCOMPLETE", f"connection lost during the check ({label})"), False
    return V7Finding("CATALOG_ACCESS_ERROR", "FAIL", f"database error during catalog/invariant check: {label}"), False


# ---------------------------------------------------------------------------------------------------------------
# Domain helpers (run in order by _run_attestation_helpers; each appends to ctx.findings)
# ---------------------------------------------------------------------------------------------------------------

def _resolve_relation_oids(ctx: _CheckCtx) -> None:
    ledger_names = [(s, r) for s, r in (t.split(".", 1) for t in v5_ledger_tables(ctx.delegation, phantom=ctx.phantom))]
    wanted: list[tuple[str, str]] = list(ledger_names)
    for bt in ctx.compiled["bound_tables"].values():
        wanted.append((bt["schema"], bt["table"]))
    if ctx.phantom and ctx.spec.phantom is not None:
        for pt in ctx.spec.phantom.tables.values():
            wanted.append((pt.schema, pt.table))
    if ctx.journal is not None:
        wanted.append((ctx.journal.schema, ctx.journal.table))
    rows = ctx.conn.execute(
        """
        SELECT w.s, w.r, c.oid::pg_catalog.int8
          FROM ROWS FROM (pg_catalog.unnest(%s::pg_catalog.text[]), pg_catalog.unnest(%s::pg_catalog.text[])) AS w(s, r)
          JOIN pg_catalog.pg_namespace n ON n.nspname = w.s
          JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = w.r
        """,
        ([s for s, _ in wanted], [r for _, r in wanted]),
    ).fetchall()
    ctx.rel_oids = {(s, r): int(o) for s, r, o in rows}
    ctx.ledger_oids = [ctx.rel_oids[name] for name in ledger_names if name in ctx.rel_oids]
    ctx.bound_oid_by_tkey = {
        tkey: ctx.rel_oids[(bt["schema"], bt["table"])]
        for tkey, bt in ctx.compiled["bound_tables"].items()
        if (bt["schema"], bt["table"]) in ctx.rel_oids
    }
    ctx.journal_oid = ctx.rel_oids.get((ctx.journal.schema, ctx.journal.table)) if ctx.journal is not None else None


def standby_timeline_verdict(
    meta_tli: int | None,
    live_id: dict[str, Any],
    *,
    allow_sync_switchover: bool = False,
) -> tuple[str, str, str] | None:
    """`(severity, code, message)` for a hot standby's timeline evidence, or None when it matches `install_meta`.

    W5 (Sol B-7): the WAL receiver's timeline is live evidence; the restartpoint and minimum-recovery timelines are
    historical and may still trail a replayed rebind. Only a received mismatch, or a historical timeline AHEAD of
    install_meta, proves a promotion (FAIL under `fence_all`, WARN under `allow_sync_switchover` for forward advances);
    a lagging one alone is INCOMPLETE.
    """
    recv = live_id.get("standby_received_timeline_id")
    hist = [t for t in (live_id.get("standby_checkpoint_timeline_id"), live_id.get("standby_min_recovery_timeline_id"))
            if t is not None]
    mismatched = ([recv] if recv is not None and recv != meta_tli else []) + [
        t for t in hist if meta_tli is None or t > meta_tli]
    if mismatched:
        if allow_sync_switchover and meta_tli is not None and all(t > meta_tli for t in mismatched):
            return ("WARN", "TIMELINE_SWITCHOVER_OBSERVED",
                    f"standby timeline_id={mismatched[0]} advanced past install_meta.timeline_id={meta_tli} "
                    "under failover_policy='allow_sync_switchover'; inspect pgcage.admin_events and re-capture pgcage.lock.json")
        return ("FAIL", "TIMELINE_CHANGED",
                f"install_meta.timeline_id={meta_tli} != standby timeline_id={mismatched[0]} "
                "(possible upstream promotion or PITR; run `pgcage check` on the primary and rebind/disarm)")
    if hist and min(hist) < meta_tli:
        return ("INCOMPLETE", "STANDBY_TIMELINE_LAGGING",
                f"the standby's restartpoint still records a timeline older than install_meta.timeline_id={meta_tli}; "
                "re-run `pgcage check` after the next restartpoint")
    if not live_id.get("timeline_verified"):
        return ("INCOMPLETE", "STANDBY_TIMELINE_UNVERIFIABLE",
                "hot standby live replay timeline cannot be established without pg_stat_wal_receiver visibility "
                "(pg_control_checkpoint() lags across timeline switches); run `pgcage check` against the primary "
                "for an authoritative PASS")
    return None


def _v7_check_meta_and_revisions(ctx: _CheckCtx) -> None:
    """install_meta anchor, head + historical `spec_revisions` integrity, policy rows, identity and timeline."""
    conn, compiled, env_lock = ctx.conn, ctx.compiled, ctx.env_lock or {}
    env = _read_environment_metadata(conn, ctx.roles, ctx.in_recovery)
    ctx.cur_env = env
    if env is None:
        ctx.fail("MISSING_INSTALL_META", "pgcage.install_meta is empty: there is no installation anchor to attest against")

    # Head + EVERY historical revision: the stored spec JSONB must hash to its own spec_sha256 (W1-08 F-03 / Sol C04:
    # `v_ledger_invariants.receipt_ref_mismatch` and the reconciler read `spec_revisions.spec`).
    rows = conn.execute(
        "SELECT r.rev, pg_catalog.encode(r.spec_sha256, 'hex'), pg_catalog.encode(r.compiled_sha256, 'hex'), "
        "r.engine_version, r.spec FROM ONLY pgcage.spec_revisions r ORDER BY r.rev"
    ).fetchall()
    upgraded_v04 = bool(env and env["meta"]["upgraded_from_v04"])
    history: list[dict[str, Any]] = []
    for rev, spec_sha, comp_sha, eng, body in rows:
        rev = int(rev)
        history.append({"rev": rev, "spec_sha256": spec_sha, "compiled_sha256": comp_sha, "engine_version": eng})
        if rev <= 0:
            if rev != 0 or not upgraded_v04:
                ctx.fail("SPEC_REVISION_SENTINEL_UNEXPECTED",
                         f"spec_revisions contains rev {rev} (only an upgraded v0.4 cage may carry a rev-0 sentinel)")
            continue
        digest = _spec_json_digest(body)
        if digest != spec_sha:
            ctx.fail("SPEC_REVISION_BODY_TAMPERED",
                     f"spec_revisions rev {rev}: stored spec JSONB digest {digest[:12]} != recorded spec_sha256 {str(spec_sha)[:12]}")
    ctx.spec_history = history
    if not rows:
        ctx.fail("MISSING_SPEC_REVISION", "pgcage.spec_revisions is empty")
    else:
        db_rev, db_spec_sha, db_comp_sha, db_eng, head_body = int(rows[-1][0]), rows[-1][1], rows[-1][2], rows[-1][3], rows[-1][4]
        ctx.db_rev, ctx.db_engine_version = db_rev, db_eng
        if head_body != json.loads(ctx.spec.canonical_json()):
            ctx.fail("SPEC_REVISION_HEAD_SPEC_MISMATCH", f"spec_revisions head rev {db_rev} stores a spec that differs from the attested spec")
        if ctx.capture:
            if db_spec_sha != ctx.spec.spec_sha256 or db_comp_sha != ctx.comp.compiled_sha256:
                ctx.fail("SPEC_REVISION_MISMATCH",
                         f"database revision {db_rev} does not match compiled spec (db spec={str(db_spec_sha)[:12]} "
                         f"comp={str(db_comp_sha)[:12]} vs expected spec={ctx.spec.spec_sha256[:12]} comp={ctx.comp.compiled_sha256[:12]})")
        else:
            if db_rev != int(compiled["spec_rev"]):
                ctx.fail("SPEC_REV_DRIFT", f"db spec_rev={db_rev} != lock {compiled['spec_rev']}")
            if db_spec_sha != compiled["spec_sha256"]:
                ctx.fail("SPEC_SHA_DRIFT", f"db spec_sha256 {str(db_spec_sha)[:12]} != lock {compiled['spec_sha256'][:12]}")
            if db_comp_sha != compiled["compiled_sha256"]:
                ctx.fail("COMPILED_SHA_DRIFT", f"db compiled_sha256 {str(db_comp_sha)[:12]} != lock {compiled['compiled_sha256'][:12]}")
            if _parse_semver(str(db_eng)) < _parse_semver(str(compiled["engine_version"])):
                ctx.fail("ENGINE_VERSION_DOWNGRADE", f"db engine_version {db_eng} < lock {compiled['engine_version']}")
            if history != compiled["spec_revision_history"]:
                ctx.fail("SPEC_REVISION_HISTORY_DRIFT", "spec_revisions history (rev, digests, engine) differs from the lock")

    # All 9 policy tables + retired policy rows diffed byte-for-byte (Opus T01-T09, N15; Sol B02)
    live_policy = _read_live_policy_rows(conn)
    for ptbl, exp_rows in sorted(ctx.comp.expected_policy_rows.items()):
        act_rows = live_policy.get(ptbl, [])
        if act_rows != exp_rows:
            ctx.fail("POLICY_TABLE_DRIFT", f"policy table {ptbl} rows drifted from compiled spec",
                     {"table": ptbl, "actual_count": len(act_rows), "expected_count": len(exp_rows)})
    ctx.retired_policy = _read_retired_policy_rows(conn)
    if not ctx.capture and ctx.retired_policy != compiled["retired_policy_rows"]:
        ctx.fail("RETIRED_POLICY_DRIFT", "retired/unbound policy table rows drifted from lock (possible ghost row injection)")

    if env is None:
        return
    cur_meta = env["meta"]
    for flag, want in _spec_meta(ctx.spec, ctx.comp.coord_key).items():
        if cur_meta[flag] != want:
            ctx.fail("INSTALL_META_DRIFT", f"install_meta.{flag}={cur_meta[flag]!r} != compiled {want!r}")
    if not ctx.capture:
        for eflag in ("roles_managed", "owner_mode", "installer"):
            if cur_meta[eflag] != env_lock[eflag]:
                ctx.fail("INSTALL_META_DRIFT", f"install_meta.{eflag}={cur_meta[eflag]!r} != lock {env_lock[eflag]!r}")
        if cur_meta["upgraded_from_v04"] != bool(env_lock["upgraded_from_v04"]):
            ctx.fail("INSTALL_META_DRIFT",
                     f"install_meta.upgraded_from_v04={cur_meta['upgraded_from_v04']!r} != lock {env_lock['upgraded_from_v04']!r}")
        if cur_meta["role_creator"] != env_lock["role_creator"]:
            ctx.fail("INSTALL_META_DRIFT", f"install_meta.role_creator={cur_meta['role_creator']!r} != lock {env_lock['role_creator']!r}")

    # Clone / restore / failover identity fence
    live_id = env["live_identity"]
    allow_sync = ctx.spec.failover_policy == "allow_sync_switchover"
    if (
        cur_meta["cluster_system_id"] != live_id["cluster_system_id"]
        or cur_meta["database_oid"] != live_id["database_oid"]
        or cur_meta["database_name"] != live_id["database_name"]
    ):
        ctx.fail("ENVIRONMENT_IDENTITY_MISMATCH",
                 "install_meta cluster/database identity does not match live database (possible undisarmed clone/restore; "
                 "run `pgcage disarm` or `pgcage rebind`)")
    if not ctx.in_recovery:
        if cur_meta["timeline_id"] != live_id["timeline_id"]:
            if (
                allow_sync
                and cur_meta["timeline_id"] is not None
                and live_id["timeline_id"] > cur_meta["timeline_id"]
            ):
                ctx.warn(
                    "TIMELINE_SWITCHOVER_OBSERVED",
                    f"live timeline_id={live_id['timeline_id']} advanced past install_meta.timeline_id={cur_meta['timeline_id']} "
                    "under failover_policy='allow_sync_switchover'; inspect pgcage.admin_events and re-capture pgcage.lock.json",
                    {
                        "old_timeline_id": cur_meta["timeline_id"],
                        "live_timeline_id": live_id["timeline_id"],
                        "failover_policy": ctx.spec.failover_policy,
                    },
                )
            else:
                ctx.fail("TIMELINE_CHANGED",
                         f"install_meta.timeline_id={cur_meta['timeline_id']} != live timeline_id={live_id['timeline_id']} "
                         "(possible standby promotion or PITR; audit revocations/pauses and run `pgcage rebind` or `pgcage disarm`)")
    else:
        verdict = standby_timeline_verdict(
            cur_meta["timeline_id"], live_id, allow_sync_switchover=allow_sync
        )
        if verdict is not None:
            emit = {"FAIL": ctx.fail, "WARN": ctx.warn, "INCOMPLETE": ctx.incomplete}[verdict[0]]
            emit(verdict[1], verdict[2])
    if not ctx.capture and not ctx.in_recovery and not str(env.get("synchronous_standby_names") or "").strip():
        if allow_sync:
            ctx.warn(
                "DURABILITY_POSTURE",
                "synchronous_standby_names is empty under failover_policy='allow_sync_switchover'; safe only on "
                "storage-replicated quorum platforms (e.g. Aurora) — otherwise configure synchronous_standby_names "
                "or switch back to failover_policy='fence_all'",
            )
        else:
            ctx.warn("DURABILITY_POSTURE",
                     "synchronous_standby_names is empty; committed revocations and tenant pauses can be lost on async failover "
                     "(configure synchronous_standby_names for failover-durable security state)")
    if not ctx.capture:
        lock_id = env_lock["identity"]
        cur_id = {k: cur_meta[k] for k, _ in _IDENTITY_KEYS}
        if cur_id != lock_id:
            non_tl_match = all(
                cur_id[k] == lock_id[k]
                for k in ("installation_id", "cluster_system_id", "database_oid", "database_name")
            )
            tl_advanced = (
                cur_id["timeline_id"] is not None
                and lock_id["timeline_id"] is not None
                and cur_id["timeline_id"] > lock_id["timeline_id"]
            )
            if allow_sync and non_tl_match and tl_advanced:
                ctx.warn(
                    "TIMELINE_SWITCHOVER_OBSERVED",
                    f"install_meta.timeline_id={cur_id['timeline_id']} advanced past lock timeline_id={lock_id['timeline_id']} "
                    "under failover_policy='allow_sync_switchover'; inspect pgcage.admin_events and re-capture pgcage.lock.json",
                    {
                        "lock_timeline_id": lock_id["timeline_id"],
                        "install_meta_timeline_id": cur_id["timeline_id"],
                        "live_timeline_id": live_id["timeline_id"],
                        "failover_policy": ctx.spec.failover_policy,
                    },
                )
            elif ctx.portable_lock:
                ctx.warn("PORTABLE_LOCK_IDENTITY_DIFFERENT", "live environment identity differs from portable lock baseline")
            else:
                ctx.fail("ENVIRONMENT_IDENTITY_MISMATCH",
                         "live environment identity differs from lock identity (pass --portable-lock if intentional across environments)")


def _v7_check_roles_and_memberships(ctx: _CheckCtx) -> None:
    """Cage role attributes, the membership lattice, auth markers, predefined broad roles, and role limits."""
    conn, roles = ctx.conn, ctx.roles
    all_roles = list(roles.all)
    meta = (ctx.cur_env or {}).get("meta", {})
    env_lock = ctx.env_lock or {}
    installer = meta.get("installer") if ctx.capture else env_lock.get("installer")
    rc = meta.get("role_creator") if ctx.capture else env_lock.get("role_creator")

    role_rows = {
        r[0]: r[1:]
        for r in conn.execute(
            """
            SELECT rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, rolbypassrls
              FROM pg_catalog.pg_roles
             WHERE rolname = ANY (%s)
            """,
            (all_roles,),
        ).fetchall()
    }
    for rname in all_roles:
        if rname not in role_rows:
            ctx.fail("MISSING_ROLE", f"missing cage role {rname}")
            continue
        rsuper, rinh, rcr, rcdb, rlog, rrep, rbyp = role_rows[rname]
        if rsuper or rinh or rcr or rcdb or rrep or rbyp:
            ctx.fail("ROLE_ATTR_DRIFT", f"dangerous role attribute on {rname}")
        want_login = rname in roles.logins or rname in roles.phantom_login_roles
        if rlog != want_login:
            ctx.fail("ROLE_LOGIN_DRIFT", f"role {rname} rolcanlogin={rlog} != {want_login}")

    if ctx.capture and rc is not None:
        forbidden_rc = set(roles.all) | set(roles.projectors) | {t.owner for t in ctx.spec.tables.values()}
        if ctx.phantom and ctx.spec.phantom is not None:
            forbidden_rc |= {t.owner for t in ctx.spec.phantom.tables.values()}
        if ctx.journal is not None:
            forbidden_rc.add(ctx.journal.owner)
        if rc in forbidden_rc:
            ctx.fail("ROLE_CREATOR_PROHIBITED", f"prohibited role_creator {rc!r}")

    # Direct edges into cage roles: only ADMIN-only custody edges are ever compiled (an inert edge is not, Neon P0-1).
    for rname, mname, inh_o, set_o, adm_o in conn.execute(
        """
        SELECT r.rolname, m.rolname, am.inherit_option, am.set_option, am.admin_option
          FROM pg_catalog.pg_auth_members am
          JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
          JOIN pg_catalog.pg_roles m ON m.oid = am.member
         WHERE r.rolname = ANY (%s)
         ORDER BY 1, 2
        """,
        (all_roles,),
    ).fetchall():
        if inh_o or set_o or not adm_o:
            ctx.fail("UNAUTHORIZED_ROLE_EDGE",
                     f"unauthorized edge {mname} -> {rname} (inherit={inh_o}, set={set_o}, admin={adm_o})")

    # Transitive ADMIN (Opus B-1): only the pinned installer and a CREATEROLE role_creator, and at check only the
    # holders the lock pinned. Superusers are the trust root and excluded by the reader.
    trust = {r[0]: (bool(r[1]), bool(r[2])) for r in conn.execute(
        "SELECT rolname, rolsuper, rolcreaterole FROM pg_catalog.pg_roles WHERE rolname = ANY (%s)", ([installer, rc],)
    ).fetchall()}
    allowed = {installer} | ({rc} if rc is not None and trust.get(rc, (False, False))[1] else set())
    exp_admins = env_lock.get("role_admins", {})
    role_admins = (ctx.cur_env or {}).get("role_admins") or _read_role_admins(conn, roles)
    for rname, holders in sorted(role_admins.items()):
        for holder in holders:
            if holder not in allowed or (not ctx.capture and holder not in exp_admins.get(rname, [])):
                ctx.fail("UNEXPECTED_ROLE_ADMIN",
                         f"unauthorized ADMIN edge {holder} -> {rname} (directly or through membership; only the pinned "
                         "installer and CREATEROLE role_creator may hold ADMIN on cage roles)")

    if rc is not None and not ctx.capture:
        ctx.warn("ROLE_CREATOR_TRUST_ROOT",
                 f"pinned CREATEROLE role_creator {rc!r} holds ADMIN OPTION on cage roles (cloud/IaC trust root)")
    # A member of a non-superuser trust root shares its custody through ANY chain (Opus B-1 / Neon P0-1).
    for code, root in (("INSTALLER_INBOUND_MEMBERSHIP", installer), ("ROLE_CREATOR_INBOUND_MEMBERSHIP", rc)):
        if root is None or trust.get(root, (True, False))[0]:
            continue
        for (member,) in conn.execute(
            """
            SELECT m.rolname FROM pg_catalog.pg_roles m JOIN pg_catalog.pg_roles t ON t.rolname = %s
             WHERE m.oid <> t.oid AND NOT m.rolsuper AND pg_catalog.pg_has_role(m.oid, t.oid, 'MEMBER')
             ORDER BY 1
            """,
            (root,),
        ).fetchall():
            ctx.fail(code, f"non-superuser role {member!r} is a member of pinned {code.split('_INBOUND')[0].lower()} {root!r}")

    # Outbound memberships: forbidden, except a cage LOGIN's pinned edge to a declared inert auth marker role
    # (`[roles] auth_marker_roles`, e.g. RDS `rds_iam`) with INHERIT FALSE, SET FALSE, ADMIN FALSE.
    markers = set(ctx.spec.auth_marker_roles)
    for mname, rname, inh_o, set_o, adm_o in conn.execute(
        """
        SELECT m.rolname, r.rolname, am.inherit_option, am.set_option, am.admin_option
          FROM pg_catalog.pg_auth_members am
          JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
          JOIN pg_catalog.pg_roles m ON m.oid = am.member
         WHERE m.rolname = ANY (%s)
         ORDER BY 1, 2
        """,
        (all_roles,),
    ).fetchall():
        if rname in markers:
            if mname not in roles.logins and mname not in roles.phantom_login_roles:
                ctx.fail("AUTH_MARKER_ON_INTERNAL_ROLE",
                         f"auth marker role {rname} is granted to nologin internal cage role {mname} (allowed on cage logins only)")
            elif inh_o or set_o or adm_o:
                ctx.fail("AUTH_MARKER_EDGE_UNPINNED",
                         f"{mname} -> auth marker {rname} must be INHERIT FALSE, SET FALSE, ADMIN FALSE "
                         f"(inherit={inh_o}, set={set_o}, admin={adm_o})")
            continue
        if (
            ctx.phantom
            and roles.phantom_reaper
            and mname == roles.phantom_reaper_role
            and rname in ("pg_signal_backend", "pg_read_all_stats")
            and inh_o
            and not set_o
            and not adm_o
        ):
            continue
        ctx.fail("CAGE_ROLE_OUTBOUND_MEMBERSHIP", f"cage role {mname} is member of {rname}")

    _check_auth_marker_inertness(ctx)
    _check_predefined_broad_roles(ctx)
    _check_role_limits(ctx)


def _check_auth_marker_inertness(ctx: _CheckCtx) -> None:
    markers = sorted(ctx.spec.auth_marker_roles)
    if not markers:
        return
    for (name, canlogin, rsuper, rbyp, rcr, rcdb, rrep, owned, acl_refs, outbound) in ctx.conn.execute(
        """
        SELECT r.rolname, r.rolcanlogin, r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb, r.rolreplication,
               (SELECT pg_catalog.count(*) FROM pg_catalog.pg_shdepend s
                 WHERE s.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass AND s.refobjid = r.oid AND s.deptype = 'o'),
               (SELECT pg_catalog.count(*) FROM pg_catalog.pg_shdepend s
                 WHERE s.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass AND s.refobjid = r.oid AND s.deptype = 'a'),
               (SELECT pg_catalog.count(*) FROM pg_catalog.pg_auth_members am WHERE am.member = r.oid)
          FROM pg_catalog.pg_roles r
         WHERE r.rolname = ANY (%s)
         ORDER BY 1
        """,
        (markers,),
    ).fetchall():
        problems = [
            label for label, bad in (
                ("LOGIN", canlogin), ("SUPERUSER", rsuper), ("BYPASSRLS", rbyp), ("CREATEROLE", rcr),
                ("CREATEDB", rcdb), ("REPLICATION", rrep), (f"owns {owned} object(s)", owned),
                (f"holds {acl_refs} privilege grant(s)", acl_refs), (f"is a member of {outbound} role(s)", outbound),
            )
            if bad
        ]
        if problems:
            ctx.fail("AUTH_MARKER_NOT_INERT", f"auth marker role {name} is not inert: {', '.join(problems)}")


def _check_predefined_broad_roles(ctx: _CheckCtx) -> None:
    """Holders of ACL-bypassing predefined roles must be superusers, TCB-equivalent, or declared platform admins."""
    roles = ctx.roles
    strict = set(roles.all) | set(roles.projectors) | {t.owner for t in ctx.spec.tables.values()}
    if ctx.phantom and ctx.spec.phantom is not None:
        strict |= {t.owner for t in ctx.spec.phantom.tables.values()}
    if ctx.journal is not None:
        strict.add(ctx.journal.owner)
    for holder, prole, platform_admin in ctx.conn.execute(
        f"""
        SELECT h.rolname, p.rolname, {_PLATFORM_ADMIN_SQL.format(x='h')}
          FROM pg_catalog.pg_roles p
          JOIN pg_catalog.pg_roles h
            ON h.oid <> p.oid AND NOT h.rolsuper AND h.oid >= 16384 AND pg_catalog.pg_has_role(h.oid, p.oid, 'MEMBER')
         WHERE p.rolname = ANY (%(broad)s)
         ORDER BY 1, 2
        """,
        {"pa": list(ctx.spec.platform_admin_roles), "broad": list(_BROAD_PREDEFINED_ROLES)},
    ).fetchall():
        if holder in strict:
            ctx.fail("PREDEFINED_ROLE_CAGE_HOLDER",
                     f"cage/projector/bound-owner/journal-owner role {holder} is a member of {prole} (bypasses every cage ACL)")
        elif not (holder in ctx.tcb_roles or platform_admin):
            ctx.fail("PREDEFINED_ROLE_UNTRUSTED_HOLDER",
                     f"non-superuser role {holder} is a member of {prole} but is neither the pinned installer / role_creator "
                     "nor a declared [environment] platform_admin_roles member")


def _check_role_limits(ctx: _CheckCtx) -> None:
    env = ctx.cur_env
    if env is None:
        return
    roles, env_lock = ctx.roles, ctx.env_lock or {}
    rl_spec = ctx.spec.role_limits
    if rl_spec is None:
        if not ctx.capture and env["role_limits"] != env_lock["role_limits"]:
            ctx.fail("ROLE_LIMIT_DRIFT", "role connection limit or VALID UNTIL drifted from lock")
        return
    lane_by_role = {
        roles.exec: "exec",
        roles.worker: "worker",
        roles.approver: "approver",
        roles.admin: "admin",
        roles.agent_issuer: "agent_issuer",
        roles.approver_issuer: "approver_issuer",
        roles.auditor: "auditor",
    }
    rem_map = env.get("role_valid_remaining_s", {})
    lock_limits = env_lock.get("role_limits", {})
    for rname in sorted(roles.all):
        cur_rl = env["role_limits"].get(rname, {})
        exp_rl = lock_limits.get(rname, {})
        lane = lane_by_role.get(rname)
        if lane is not None and lane in rl_spec.connlimit_bounds:
            lo, hi = rl_spec.connlimit_bounds[lane]
            cl = cur_rl.get("connlimit")
            if cl is None or cl <= 0 or cl < lo or cl > hi:
                ctx.fail("ROLE_LIMIT_DRIFT", f"role {rname} connlimit={cl} outside declared [{lo}, {hi}]")
        elif not ctx.capture and cur_rl.get("connlimit") != exp_rl.get("connlimit"):
            ctx.fail("ROLE_LIMIT_DRIFT", f"role {rname} connlimit={cur_rl.get('connlimit')} != lock {exp_rl.get('connlimit')}")
        if rl_spec.max_password_validity_seconds is not None and (rname in roles.logins or rname in roles.phantom_login_roles):
            max_s = rl_spec.max_password_validity_seconds
            rem_s = rem_map.get(rname)
            if cur_rl.get("valid_until") is None or rem_s is None or math.isinf(rem_s):
                ctx.fail("ROLE_LIMIT_DRIFT", f"role {rname} has NULL/infinity VALID UNTIL (max_password_validity_seconds={max_s})")
            elif rem_s <= 0:
                ctx.fail("ROLE_LIMIT_DRIFT", f"role {rname} password VALID UNTIL has expired")
            elif rem_s > max_s:
                ctx.fail("ROLE_LIMIT_DRIFT", f"role {rname} VALID UNTIL exceeds max_password_validity_seconds ({int(rem_s)}s > {max_s}s)")
            elif rem_s < min(86400, max_s / 4.0):
                ctx.warn("ROLE_PASSWORD_EXPIRING_SOON", f"role {rname} password expires in {int(rem_s)}s")
        elif not ctx.capture and cur_rl.get("valid_until") != exp_rl.get("valid_until"):
            ctx.fail("ROLE_LIMIT_DRIFT", f"role {rname} VALID UNTIL drifted from lock")


def _v7_check_tables_columns_and_collations(ctx: _CheckCtx) -> None:
    """Exact cage-schema object set, ledger structure vs compiler truth (and lock), and ledger collation identity."""
    conn, findings = ctx.conn, ctx.findings
    cage_rels = {
        f"{r[0]}.{r[1]}": r[2]
        for r in conn.execute(
            """
            SELECT n.nspname, c.relname, c.relkind::pg_catalog.text
              FROM pg_catalog.pg_class c
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
               AND c.relkind NOT IN ('i', 'I', 't')
            """
        ).fetchall()
    }
    exp_cage_rels = _expected_cage_relations(ctx.delegation, ctx.phantom)
    inv_views = (*_INVARIANT_VIEWS, PHANTOM_INVARIANT_VIEW) if ctx.phantom else _INVARIANT_VIEWS
    for extra_rel in sorted(set(cage_rels) - exp_cage_rels):
        ctx.fail("UNEXPECTED_CAGE_OBJECT", f"unexpected relation {extra_rel} (kind={cage_rels[extra_rel]}) in cage schema")
    for miss_rel in sorted(exp_cage_rels - set(cage_rels)):
        ctx.fail("MISSING_CAGE_OBJECT", f"missing expected relation {miss_rel}")
    for exp_rel in sorted(exp_cage_rels & set(cage_rels)):
        want_kind = "S" if exp_rel.endswith("_seq") else ("v" if exp_rel in inv_views else "r")
        if cage_rels[exp_rel] != want_kind:
            ctx.fail("CAGE_OBJECT_KIND_DRIFT", f"{exp_rel} relkind={cage_rels[exp_rel]!r} != {want_kind!r}")

    # Zero custom operators/types/collations/conversions/opclasses/text-search objects in cage schemas (T31 / F-17)
    for (opname,) in conn.execute(
        """
        SELECT n.nspname || '.' || o.oprname
          FROM pg_catalog.pg_operator o
          JOIN pg_catalog.pg_namespace n ON n.oid = o.oprnamespace
         WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
        """
    ).fetchall():
        ctx.fail("UNEXPECTED_CAGE_OPERATOR", f"unexpected operator {opname} in cage schema")
    for (tname,) in conn.execute(
        """
        SELECT n.nspname || '.' || t.typname
          FROM pg_catalog.pg_type t
          JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
         WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
           AND t.typtype NOT IN ('c')
           AND NOT (t.typtype = 'b' AND t.typelem <> 0 AND EXISTS (
             SELECT 1 FROM pg_catalog.pg_type e WHERE e.oid = t.typelem AND e.typtype = 'c' AND e.typnamespace = t.typnamespace
           ))
        """
    ).fetchall():
        ctx.fail("UNEXPECTED_CAGE_TYPE", f"unexpected type/domain {tname} in cage schema")
    for (label,) in conn.execute(
        """
        SELECT 'collation ' || n.nspname || '.' || o.collname FROM pg_catalog.pg_collation o
          JOIN pg_catalog.pg_namespace n ON n.oid = o.collnamespace WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
        UNION ALL
        SELECT 'conversion ' || n.nspname || '.' || o.conname FROM pg_catalog.pg_conversion o
          JOIN pg_catalog.pg_namespace n ON n.oid = o.connamespace WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
        UNION ALL
        SELECT 'operator class ' || n.nspname || '.' || o.opcname FROM pg_catalog.pg_opclass o
          JOIN pg_catalog.pg_namespace n ON n.oid = o.opcnamespace WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
        UNION ALL
        SELECT 'operator family ' || n.nspname || '.' || o.opfname FROM pg_catalog.pg_opfamily o
          JOIN pg_catalog.pg_namespace n ON n.oid = o.opfnamespace WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
        UNION ALL
        SELECT 'text search configuration ' || n.nspname || '.' || o.cfgname FROM pg_catalog.pg_ts_config o
          JOIN pg_catalog.pg_namespace n ON n.oid = o.cfgnamespace WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
        UNION ALL
        SELECT 'text search dictionary ' || n.nspname || '.' || o.dictname FROM pg_catalog.pg_ts_dict o
          JOIN pg_catalog.pg_namespace n ON n.oid = o.dictnamespace WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
        UNION ALL
        SELECT 'text search parser ' || n.nspname || '.' || o.prsname FROM pg_catalog.pg_ts_parser o
          JOIN pg_catalog.pg_namespace n ON n.oid = o.prsnamespace WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
        UNION ALL
        SELECT 'text search template ' || n.nspname || '.' || o.tmplname FROM pg_catalog.pg_ts_template o
          JOIN pg_catalog.pg_namespace n ON n.oid = o.tmplnamespace WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
        UNION ALL
        SELECT 'statistics object ' || n.nspname || '.' || o.stxname FROM pg_catalog.pg_statistic_ext o
          JOIN pg_catalog.pg_namespace n ON n.oid = o.stxnamespace WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
        ORDER BY 1
        """
    ).fetchall():
        ctx.fail("UNEXPECTED_CAGE_OBJECT", f"unexpected {label} in cage schema")

    # Full structural ledger schema: compiler ground truth (both modes) + lock diff (check)
    ledger_schema = _read_ledger_schema_fingerprint(conn, ctx.delegation, phantom=ctx.phantom)
    ctx.ledger_schema = ledger_schema
    _verify_ledger_compiler_truth(ledger_schema, findings, ctx.delegation, journaled=ctx.journal is not None, phantom=ctx.phantom)
    if not ctx.capture:
        lock_ledger_schema = ctx.compiled["ledger_schema"]
        for ltbl, cur_ls in sorted(ledger_schema.items()):
            exp_ls = lock_ledger_schema.get(ltbl)
            if not isinstance(exp_ls, dict):
                ctx.fail("LEDGER_SCHEMA_MISSING_FROM_LOCK", f"{ltbl} missing from lock ledger_schema")
                continue
            if cur_ls["columns"] != exp_ls.get("columns"):
                ctx.fail("LEDGER_COLUMN_SCHEMA_DRIFT", f"{ltbl} column/default/collation/nullability drifted from lock")
            if cur_ls["constraints"] != exp_ls.get("constraints"):
                ctx.fail("LEDGER_CONSTRAINT_DEF_DRIFT", f"{ltbl} constraint definition/validation drifted from lock")
            if cur_ls["indexes"] != exp_ls.get("indexes"):
                ctx.fail("LEDGER_INDEX_DEF_DRIFT", f"{ltbl} index definition/uniqueness drifted from lock")

    # Exact constraint and index name sets (Opus T25)
    for ltbl, exp_cons in sorted(ctx.comp.expected_ledger_constraints.items()):
        sn, rn = ltbl.split(".", 1)
        act_cons = sorted(
            r[0]
            for r in conn.execute(
                """
                SELECT con.conname
                  FROM pg_catalog.pg_constraint con
                  JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
                  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = %s AND c.relname = %s AND con.contype IN ('p', 'u', 'c', 'f', 'x')
                """,
                (sn, rn),
            ).fetchall()
        )
        if act_cons != sorted(exp_cons):
            ctx.fail("LEDGER_CONSTRAINT_DRIFT",
                     f"{ltbl} constraints drifted (missing={sorted(set(exp_cons) - set(act_cons))}, extra={sorted(set(act_cons) - set(exp_cons))})")
    for ltbl, exp_idxs in sorted(ctx.comp.expected_ledger_indexes.items()):
        sn, rn = ltbl.split(".", 1)
        act_idxs = sorted(
            r[0]
            for r in conn.execute(
                """
                SELECT ic.relname
                  FROM pg_catalog.pg_index i
                  JOIN pg_catalog.pg_class tc ON tc.oid = i.indrelid
                  JOIN pg_catalog.pg_namespace tn ON tn.oid = tc.relnamespace
                  JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
                 WHERE tn.nspname = %s AND tc.relname = %s AND i.indisvalid
                """,
                (sn, rn),
            ).fetchall()
        )
        if act_idxs != sorted(exp_idxs):
            ctx.fail("LEDGER_INDEX_DRIFT",
                     f"{ltbl} indexes drifted (missing={sorted(set(exp_idxs) - set(act_idxs))}, extra={sorted(set(act_idxs) - set(exp_idxs))})")

    # W1-08 F-04: every collatable ledger column must use a deterministic BUILT-IN pg_catalog collation. A name-only
    # fingerprint accepts a nondeterministic `app."C"` that silently merges tenants/keys.
    for rel, col, coll_ns, coll_name, coll_oid, deterministic in conn.execute(
        """
        SELECT n.nspname || '.' || c.relname, a.attname, cn.nspname, co.collname, co.oid::pg_catalog.int8, co.collisdeterministic
          FROM pg_catalog.pg_attribute a
          JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
          JOIN pg_catalog.pg_collation co ON co.oid = a.attcollation
          JOIN pg_catalog.pg_namespace cn ON cn.oid = co.collnamespace
         WHERE a.attrelid = ANY (%s::pg_catalog.oid[]) AND a.attnum > 0 AND NOT a.attisdropped AND a.attcollation <> 0
           AND NOT (co.oid < 16384 AND co.collnamespace = 'pg_catalog'::pg_catalog.regnamespace AND co.collisdeterministic)
         ORDER BY 1, 2
        """,
        (ctx.ledger_oids,),
    ).fetchall():
        ctx.fail("LEDGER_COLLATION_UNTRUSTED",
                 f"{rel}.{col} uses collation {coll_ns}.{coll_name} (oid {coll_oid}, deterministic={deterministic}); "
                 "ledger columns require a deterministic built-in pg_catalog collation")

    # W6 (Neon B-01): ledger columns use built-in pg_catalog base types only (a domain's VOLATILE CHECK would run as
    # the writing definer on every INSERT).
    for rel, col, typ in conn.execute(
        """
        SELECT c.oid::pg_catalog.regclass::pg_catalog.text, a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod)
          FROM pg_catalog.pg_attribute a
          JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
          JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
         WHERE a.attrelid = ANY (%s::pg_catalog.oid[]) AND a.attnum > 0 AND NOT a.attisdropped
           AND NOT (t.oid < 16384 AND t.typnamespace = 'pg_catalog'::pg_catalog.regnamespace AND t.typtype = 'b')
         ORDER BY 1, 2
        """,
        (ctx.ledger_oids,),
    ).fetchall():
        ctx.fail("LEDGER_COLUMN_TYPE_UNTRUSTED", f"{rel}.{col} has type {typ}; ledger columns require a built-in pg_catalog base type")
    # W6 (Neon B-02): every ledger index is an immediate btree over default built-in opclasses with each column's own
    # collation, and depends on no non-built-in routine, operator, operator class or cast.
    for rel, iname in conn.execute(
        """
        SELECT i.indrelid::pg_catalog.regclass::pg_catalog.text, ic.relname
          FROM pg_catalog.pg_index i
          JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
          JOIN pg_catalog.pg_am am ON am.oid = ic.relam
         WHERE i.indrelid = ANY (%s::pg_catalog.oid[])
           AND (am.amname <> 'btree' OR NOT i.indimmediate
                OR EXISTS (SELECT 1 FROM ROWS FROM (pg_catalog.unnest(i.indclass), pg_catalog.unnest(i.indcollation),
                                                     pg_catalog.unnest(i.indkey)) AS k(opclass, coll_oid, attnum)
                             JOIN pg_catalog.pg_opclass op ON op.oid = k.opclass
                             LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
                            WHERE op.opcnamespace <> 'pg_catalog'::pg_catalog.regnamespace OR op.oid >= 16384
                               OR NOT op.opcdefault OR k.coll_oid IS DISTINCT FROM a.attcollation)
                OR EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                            WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.objid = i.indexrelid
                              AND d.refobjid >= 16384
                              AND d.refclassid IN ('pg_catalog.pg_proc'::pg_catalog.regclass, 'pg_catalog.pg_operator'::pg_catalog.regclass,
                                                   'pg_catalog.pg_opclass'::pg_catalog.regclass, 'pg_catalog.pg_cast'::pg_catalog.regclass)))
         ORDER BY 1, 2
        """,
        (ctx.ledger_oids,),
    ).fetchall():
        ctx.fail("LEDGER_INDEX_UNTRUSTED", f"{rel} index {iname} is not a plain btree over default built-in operator "
                 "classes and collations, or depends on a non-built-in routine/operator/opclass/cast")

    # Intrinsic NF-1 / NF-2 / L4-1 / L4-2 / N17 checks
    _check_cage_external_deps_and_inherits(conn, findings, ctx.roles, ctx.journal_fk)


def _v7_check_triggers_rules_constraints_and_rls(ctx: _CheckCtx) -> None:
    """Triggers, rules, latent policies, internal FK RI triggers, and NOT VALID constraints."""
    conn = ctx.conn
    deciding: tuple[str, str] | None = None
    delegated: tuple[str, str] | None = None
    receipt: tuple[str, str] | None = None
    phantom_gate: tuple[str, str] | None = None
    phantom_undo_dur: tuple[str, str] | None = None
    for rel_s, tgname, enabled, tdef in conn.execute(
        """
        SELECT n.nspname || '.' || c.relname, t.tgname, t.tgenabled::pg_catalog.text, pg_catalog.pg_get_triggerdef(t.oid)
          FROM pg_catalog.pg_trigger t
          JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api') AND NOT t.tgisinternal
        """
    ).fetchall():
        if (rel_s, tgname) == ("pgcage.action_events", DECIDING_GRANT_TRIGGER):
            deciding = (enabled, tdef)
        elif ctx.delegation and (rel_s, tgname) == ("pgcage.grants", DELEGATED_GRANT_TRIGGER):
            delegated = (enabled, tdef)
        elif (rel_s, tgname) == ("pgcage.projection_receipts", RECEIPT_DURABILITY_TRIGGER):
            receipt = (enabled, tdef)
        elif ctx.phantom and (rel_s, tgname) == ("pgcage.phantom_tx_gate", PHANTOM_GATE_TRIGGER):
            phantom_gate = (enabled, tdef)
        elif ctx.phantom and (rel_s, tgname) == ("pgcage.phantom_undo_journal", PHANTOM_UNDO_DURABILITY_TRIGGER):
            phantom_undo_dur = (enabled, tdef)
        else:
            ctx.fail("UNEXPECTED_LEDGER_TRIGGER", f"unexpected trigger {tgname} on {rel_s}")
    # W4: decide / release / resolve are re-verified at COMMIT by the compiler's deferred constraint trigger.
    if deciding is None or deciding[0] not in ("O", "A") or deciding[1] != _DECIDING_GRANT_TRIGGERDEF:
        ctx.fail("DECIDING_GRANT_TRIGGER_DRIFT",
                 f"pgcage.action_events.{DECIDING_GRANT_TRIGGER} is "
                 + ("missing" if deciding is None else f"disabled or altered (tgenabled={deciding[0]!r})")
                 + ": a decision on a revoked grant would commit")
    # W6 (A-1): a delegation whose ancestor chain died before its COMMIT is aborted by this deferred trigger.
    if ctx.delegation and (delegated is None or delegated[0] not in ("O", "A") or delegated[1] != _DELEGATED_GRANT_TRIGGERDEF):
        ctx.fail("DELEGATED_GRANT_TRIGGER_DRIFT",
                 f"pgcage.grants.{DELEGATED_GRANT_TRIGGER} is " + ("missing" if delegated is None else "disabled or altered")
                 + ": a child grant under a revoked ancestor would commit")
    # W9R6-A-Opus A-1: a projection receipt whose COMMIT was downgraded below the durability floor aborts.
    if receipt is None or receipt[0] not in ("O", "A") or receipt[1] != _RECEIPT_DURABILITY_TRIGGERDEF:
        ctx.fail("RECEIPT_DURABILITY_TRIGGER_DRIFT",
                 f"pgcage.projection_receipts.{RECEIPT_DURABILITY_TRIGGER} is "
                 + ("missing" if receipt is None else "disabled or altered")
                 + ": a projection receipt could commit asynchronously")
    if ctx.phantom and (phantom_gate is None or phantom_gate[0] != "A" or phantom_gate[1] != _PHANTOM_GATE_TRIGGERDEF):
        ctx.fail("PHANTOM_GATE_TRIGGER_DRIFT",
                 f"pgcage.phantom_tx_gate.{PHANTOM_GATE_TRIGGER} is "
                 + ("missing" if phantom_gate is None else f"not ENABLE ALWAYS or altered (tgenabled={phantom_gate[0]!r})")
                 + ": phantom transactions could commit!")
    if ctx.phantom and (phantom_undo_dur is None or phantom_undo_dur[0] not in ("O", "A") or phantom_undo_dur[1] != _PHANTOM_UNDO_DURABILITY_TRIGGERDEF):
        ctx.fail("PHANTOM_UNDO_DURABILITY_TRIGGER_DRIFT",
                 f"pgcage.phantom_undo_journal.{PHANTOM_UNDO_DURABILITY_TRIGGER} is "
                 + ("missing" if phantom_undo_dur is None else f"disabled or altered (tgenabled={phantom_undo_dur[0]!r})"))
    allowed_view_names = ("v_grant_invariants", "v_ledger_invariants", "v_phantom_invariants") if ctx.phantom else ("v_grant_invariants", "v_ledger_invariants")
    for rel_s, rname in conn.execute(
        """
        SELECT n.nspname || '.' || c.relname, r.rulename
          FROM pg_catalog.pg_rewrite r
          JOIN pg_catalog.pg_class c ON c.oid = r.ev_class
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
           AND NOT (c.relkind = 'v' AND r.ev_type = '1' AND r.rulename = '_RETURN'
                    AND n.nspname = 'pgcage' AND c.relname = ANY (%s))
        """,
        (list(allowed_view_names),),
    ).fetchall():
        ctx.fail("UNEXPECTED_LEDGER_RULE", f"unexpected rewrite rule {rname} on {rel_s}")
    # W1-08 F-22: latent pg_policy rows on cage relations (inert while RLS is off, armed the moment it is enabled)
    for rel_s, polname in conn.execute(
        """
        SELECT n.nspname || '.' || c.relname, p.polname
          FROM pg_catalog.pg_policy p
          JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
        """
    ).fetchall():
        ctx.fail("LEDGER_POLICY_PRESENT", f"unexpected RLS policy {polname} on cage relation {rel_s}")

    # W1-08 F-01: every FK touching a ledger table (and the journal) must keep its 4 internal RI triggers, enabled
    # (ORIGIN or ALWAYS), with the compiler's deferral flags. `ALTER TABLE ... DISABLE TRIGGER ALL` or a replica-only
    # RI trigger leaves pg_constraint unchanged while orphan rows stop being refused.
    fk_scope = sorted(set(ctx.ledger_oids) | ({ctx.journal_oid} if ctx.journal_oid is not None else set()))
    for (con_oid, conname, rel_s, conrelid, confrelid, deferrable, deferred, upd, dele, enforced, trgs) in conn.execute(
        """
        SELECT con.oid::pg_catalog.int8, con.conname, cn.nspname || '.' || cc.relname,
               con.conrelid::pg_catalog.int8, con.confrelid::pg_catalog.int8,
               con.condeferrable, con.condeferred, con.confupdtype::pg_catalog.text, con.confdeltype::pg_catalog.text,
               COALESCE((pg_catalog.to_jsonb(con) OPERATOR(pg_catalog.->>) 'conenforced')::pg_catalog.bool, true),
               COALESCE((
                 SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                          'relid', t.tgrelid::pg_catalog.int8, 'fn', p.proname,
                          'builtin', p.pronamespace = 'pg_catalog'::pg_catalog.regnamespace AND p.oid < 16384,
                          'enabled', t.tgenabled::pg_catalog.text, 'internal', t.tgisinternal,
                          'deferrable', t.tgdeferrable, 'deferred', t.tginitdeferred,
                          'constrrelid', t.tgconstrrelid::pg_catalog.int8))
                   FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
                  WHERE t.tgconstraint = con.oid), '[]'::pg_catalog.jsonb)
          FROM pg_catalog.pg_constraint con
          JOIN pg_catalog.pg_class cc ON cc.oid = con.conrelid
          JOIN pg_catalog.pg_namespace cn ON cn.oid = cc.relnamespace
         WHERE con.contype = 'f'
           AND (con.conrelid = ANY (%s::pg_catalog.oid[]) OR con.confrelid = ANY (%s::pg_catalog.oid[]))
         ORDER BY 2, 1
        """,
        (fk_scope, fk_scope),
    ).fetchall():
        if not enforced:
            continue  # NOT ENFORCED FKs are FAILed by the constraint fingerprint / bijection checks
        expected = {
            "RI_FKey_check_ins": (conrelid, confrelid),
            "RI_FKey_check_upd": (conrelid, confrelid),
            f"RI_FKey_{_RI_ACTION_FN.get(dele, '?')}_del": (confrelid, conrelid),
            f"RI_FKey_{_RI_ACTION_FN.get(upd, '?')}_upd": (confrelid, conrelid),
        }
        seen = sorted(t["fn"] for t in trgs)
        disabled = sorted(t["fn"] for t in trgs if t["enabled"] not in ("O", "A"))
        shape_ok = len(trgs) == 4 and seen == sorted(expected) and all(
            t["internal"] and t["builtin"] and expected.get(t["fn"]) == (t["relid"], t["constrrelid"])
            and (t["deferrable"], t["deferred"]) == ((deferrable, deferred) if t["fn"] in _DEFERRABLE_RI_FNS else (False, False))
            for t in trgs
        )
        if disabled:
            ctx.fail("LEDGER_FK_TRIGGER_DISABLED",
                     f"{conname} on {rel_s}: internal RI trigger(s) {disabled} are disabled or replica-only "
                     "(orphan rows are no longer refused)", {"constraint_oid": con_oid})
        if not shape_ok:
            ctx.fail("LEDGER_FK_TRIGGER_DRIFT",
                     f"{conname} on {rel_s}: internal RI triggers {seen} differ from the 4 expected {sorted(expected)}",
                     {"constraint_oid": con_oid})

    # W1-08 F-05: zero NOT VALID constraints (PG 18 NOT NULL NOT VALID 'n', CHECK 'c', FK 'f', ...) on ledger, bound,
    # and journal tables: attnotnull / a "present" constraint do not prove anything about pre-existing rows.
    scope = sorted(set(ctx.ledger_oids) | set(ctx.bound_oid_by_tkey.values())
                   | ({ctx.journal_oid} if ctx.journal_oid is not None else set()))
    for rel_s, conname, contype in conn.execute(
        """
        SELECT n.nspname || '.' || c.relname, con.conname, con.contype::pg_catalog.text
          FROM pg_catalog.pg_constraint con
          JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE con.conrelid = ANY (%s::pg_catalog.oid[]) AND NOT con.convalidated
         ORDER BY 1, 2
        """,
        (scope,),
    ).fetchall():
        ctx.fail("CONSTRAINT_NOT_VALIDATED", f"{rel_s}.{conname} (contype {contype!r}) is NOT VALID")


def _v7_check_routines_and_metadata(ctx: _CheckCtx) -> None:
    """Exact routine set and full pg_proc metadata vs the compiler (routine_meta + parsed argument contract)."""
    conn = ctx.conn
    exp_meta = ctx.comp.routine_meta
    db_rows = conn.execute(
        """
        SELECT p.oid::pg_catalog.regprocedure::pg_catalog.text, n.nspname, p.proname,
               pg_catalog.pg_get_userbyid(p.proowner), p.prosecdef, p.provolatile::pg_catalog.text, p.proisstrict,
               l.lanname, pg_catalog.format_type(p.prorettype, NULL), p.proconfig, p.prosrc,
               p.proparallel::pg_catalog.text, p.procost::pg_catalog.float8,
               pg_catalog.pg_get_expr(p.proargdefaults, 0), p.proargmodes::pg_catalog.text[],
               p.prokind::pg_catalog.text, p.proretset, p.proargnames::pg_catalog.text[],
               CASE WHEN p.proallargtypes IS NULL THEN NULL ELSE ARRAY(
                   SELECT pg_catalog.format_type(u.t, NULL)
                     FROM pg_catalog.unnest(p.proallargtypes) WITH ORDINALITY AS u(t, i) ORDER BY u.i) END,
               p.prorows::pg_catalog.float8, p.proleakproof,
               p.prosupport::pg_catalog.oid::pg_catalog.int8
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
          JOIN pg_catalog.pg_language l ON l.oid = p.prolang
         WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
        """
    ).fetchall()
    db_map = {r[0]: r for r in db_rows}
    ctx.routine_arg_meta = {sig: {"arg_defaults": r[13], "arg_modes": list(r[14]) if r[14] else None}
                            for sig, r in sorted(db_map.items())}

    proc_grantees: dict[str, set[str]] = {sig: set() for sig in db_map}
    owner_exec: set[str] = set()
    for sig, owner, grantee, priv, is_grantable in conn.execute(
        """
        SELECT p.oid::pg_catalog.regprocedure::pg_catalog.text,
               pg_catalog.pg_get_userbyid(p.proowner),
               CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END,
               a.privilege_type,
               a.is_grantable
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace,
               LATERAL pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
         WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
        """
    ).fetchall():
        if grantee == owner:
            if priv == "EXECUTE":
                owner_exec.add(sig)
            continue
        if is_grantable:
            ctx.fail("ROUTINE_GRANT_OPTION", f"{grantee} holds {priv} WITH GRANT OPTION on {sig}")
        if priv != "EXECUTE":
            ctx.fail("ROUTINE_UNEXPECTED_PRIV", f"{grantee} holds {priv} on {sig}")
        if grantee == "PUBLIC":
            ctx.fail("CAGE_OBJECT_PUBLIC_PRIVILEGE", f"PUBLIC holds {priv} on cage routine {sig}")
        proc_grantees.setdefault(sig, set()).add(grantee)

    for sig in sorted(set(exp_meta) - set(db_map)):
        ctx.fail("MISSING_ROUTINE", f"missing cage routine {sig}")
    for sig in sorted(set(db_map) - set(exp_meta)):
        ctx.fail("UNEXPECTED_ROUTINE", f"unexpected routine in cage schema: {sig}")

    lock_arg_meta = {} if ctx.capture else ctx.compiled["routine_arg_meta"]
    for sig, row in sorted(db_map.items()):
        (_, nspname, proname, owner, secdef, provol, prostrict, lanname, rettype, proconfig, prosrc, propar, procost,
         argdef, argmodes, prokind, retset, argnames, allargtypes, prorows, leakproof, support) = row
        # Intrinsic on EVERY routine in a cage schema (W1-08 F-02): planner-visible attributes the compiler never sets.
        if prokind != "f":
            ctx.fail("ROUTINE_KIND_DRIFT", f"{sig} prokind={prokind!r} != 'f'")
        if leakproof:
            ctx.fail("ROUTINE_LEAKPROOF", f"{sig} is LEAKPROOF (evaluated ahead of security barriers)")
        if int(support) != 0:
            ctx.fail("ROUTINE_SUPPORT_FUNCTION", f"{sig} has a planner SUPPORT function (runs code at plan time)")
        if proname.startswith("_row_") and nspname != "agent_api":
            ctx.fail("ROW_HELPER_SCHEMA_DRIFT", f"{sig}: _row_<binding> helpers must live in agent_api")
        em = exp_meta.get(sig)
        if em is None:
            continue
        actual_sha = _sha256_str(prosrc)
        if actual_sha != em["body_sha256"]:
            ctx.fail("ROUTINE_BODY_DRIFT", f"routine body changed: {sig}")
        if owner != em["owner"]:
            ctx.fail("ROUTINE_OWNER_DRIFT", f"{sig} owner={owner!r} != {em['owner']!r}")
        if bool(secdef) != bool(em["secdef"]):
            ctx.fail("ROUTINE_SECDEF_DRIFT", f"{sig} prosecdef={bool(secdef)} != {bool(em['secdef'])}")
        if provol != em["volatility"]:
            ctx.fail("ROUTINE_VOLATILITY_DRIFT", f"{sig} volatility={provol!r} != {em['volatility']!r}")
        if bool(prostrict) != bool(em["strict"]):
            ctx.fail("ROUTINE_STRICT_DRIFT", f"{sig} proisstrict={bool(prostrict)} != {bool(em['strict'])}")
        if lanname != em["lang"]:
            ctx.fail("ROUTINE_LANG_DRIFT", f"{sig} lang={lanname!r} != {em['lang']!r}")
        if rettype != em["rettype"]:
            ctx.fail("ROUTINE_RETTYPE_DRIFT", f"{sig} rettype={rettype!r} != {em['rettype']!r}")
        if propar != em.get("parallel", "u"):
            ctx.fail("ROUTINE_PARALLEL_DRIFT", f"{sig} proparallel={propar!r} != {em.get('parallel', 'u')!r}")
        if float(procost) != float(em.get("cost", 100.0)):
            ctx.fail("ROUTINE_COST_DRIFT", f"{sig} procost={procost} != {em.get('cost', 100.0)}")
        actual_cfg = sorted(proconfig or ())
        if actual_cfg != em["config"]:
            ctx.fail("ROUTINE_CONFIG_DRIFT", f"{sig} proconfig={actual_cfg} != {em['config']}")
        # W6 (Sol B-4): ownership does not imply EXECUTE; an owner that revoked its own breaks every call it makes.
        if sig not in owner_exec:
            ctx.fail("ROUTINE_OWNER_EXECUTE_REVOKED", f"{sig}: owner {owner} no longer holds EXECUTE")
        actual_gr = sorted(proc_grantees.get(sig, set()))
        if actual_gr != em["execute_grantees"]:
            ctx.fail("ROUTINE_ACL_DRIFT", f"{sig} EXECUTE grantees={actual_gr} != expected {em['execute_grantees']}")
        # Every compiled routine has a parsed header contract; argument DEFAULT expressions are part of it, so capture
        # can no longer bless a body-identical CREATE OR REPLACE with changed defaults (Opus B-4 / Fable B-06 / Sol B5).
        contract = ctx.routine_contract.get(sig)
        if contract is None:
            ctx.fail("ROUTINE_SIGNATURE_META_DRIFT", f"{sig} has no parsed compiler header contract")
        else:
            drift = [
                attr for attr, got, want in (
                    ("proargnames", list(argnames) if argnames is not None else None, contract["argnames"]),
                    ("proargmodes", list(argmodes) if argmodes else None, contract["argmodes"]),
                    ("proallargtypes", list(allargtypes) if allargtypes is not None else None, contract["allargtypes"]),
                    ("proretset", bool(retset), contract["retset"]),
                    ("proargdefaults", argdef, contract["argdefaults"]),
                    ("prorows", float(prorows), contract["rows"]),
                )
                if got != want
            ]
            if drift:
                ctx.fail("ROUTINE_SIGNATURE_META_DRIFT",
                         f"{sig} {', '.join(drift)} drifted from the compiler contract (named-call/OUT binding changed)",
                         {"attributes": drift})
        if not ctx.capture:
            lm = lock_arg_meta.get(sig)
            if not isinstance(lm, dict):
                ctx.fail("ROUTINE_ARG_META_DRIFT", f"{sig} is missing from lock routine_arg_meta")
            elif argdef != lm.get("arg_defaults") or (list(argmodes) if argmodes else None) != lm.get("arg_modes"):
                ctx.fail("ROUTINE_ARG_META_DRIFT", f"{sig} argument defaults/modes drifted from lock")


def _v7_check_bound_and_journal_tables(ctx: _CheckCtx) -> None:
    """Bound-table contract, reader isolation, RLS policies, journal bijection evidence and journal hygiene."""
    conn, roles, spec, findings = ctx.conn, ctx.roles, ctx.spec, ctx.findings
    write_table_privs = ctx.write_table_privs
    exposed = set(projector_exposed_tables(spec))
    for prole, ps in sorted(spec.projectors.items()):
        # W10 AB-4: one projector writing several owners' tables lets each owner's code act on the others' tables.
        if len(owners := sorted({spec.tables[k].owner for k in ps.bindings if k in spec.tables})) > 1:
            ctx.warn("PROJECTOR_SPANS_OWNERS", f"projector {prole} writes tables of {len(owners)} owners "
                     f"({', '.join(owners)}): give each untrusted owner its own projector role", {"owners": owners})
    for tkey, bt in sorted(ctx.compiled["bound_tables"].items()):
        trow = conn.execute(
            """
            SELECT c.oid, c.relkind::pg_catalog.text, pg_catalog.pg_get_userbyid(c.relowner),
                   c.relrowsecurity, c.relforcerowsecurity,
                   EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid = c.oid)
              FROM pg_catalog.pg_class c
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = %s AND c.relname = %s
            """,
            (bt["schema"], bt["table"]),
        ).fetchone()
        if trow is None:
            ctx.fail("BOUND_TABLE_MISSING", f"bound table {bt['schema']}.{bt['table']} missing")
            continue
        rel_oid, relkind, relowner, force_rls, is_child = int(trow[0]), trow[1], trow[2], bool(trow[4]), bool(trow[5])
        own_rr = bt["reader_role"]
        ctx.bound_oid_by_reader[own_rr] = rel_oid
        if relkind != "r" or is_child or relowner != bt["owner"] or force_rls:
            # W5 (Sol A6 / Opus C-2): an inheritance child (a partition is one) is readable through its parent.
            ctx.fail("BOUND_TABLE_CONTRACT_DRIFT",
                     f"{tkey}: relkind={relkind} inheritance_child={is_child} owner={relowner} force_rls={force_rls}")
        cur_rls, cur_pols = _read_bound_table_rls(conn, bt["schema"], bt["table"])
        if not ctx.capture and cur_rls != bt["rls_enabled"]:
            ctx.fail("BOUND_TABLE_RLS_DRIFT", f"{tkey}: relrowsecurity={cur_rls} != lock {bt['rls_enabled']}")
        cage_pol_name = roles.policy_name(tkey)
        _verify_bound_table_rls_policies(tkey, cur_rls, cur_pols, own_rr, cage_pol_name, findings)
        if tkey in exposed:
            for (what,) in conn.execute(f"SELECT DISTINCT x.what FROM ({projector_owner_code_sql(str(rel_oid) + '::pg_catalog.oid')}) "
                                        "AS x(code, what) ORDER BY 1").fetchall():
                ctx.fail("PROJECTOR_RUNS_OWNER_CODE",
                         f"{tkey}: {what} on {bt['schema']}.{bt['table']} would run the table owner's code with the "
                         "authority of a projector other than the owner (W9R6-A-Opus A-1)")
        if not ctx.capture:
            if _filter_cage_policies(cur_pols, own_rr, cage_pol_name) != _filter_cage_policies(bt["policies"], own_rr, cage_pol_name):
                ctx.fail("BOUND_TABLE_POLICY_DRIFT", f"{tkey}: cage RLS policies drifted from lock")

        # P4-F1 scoped required NOT NULL columns (key/tenant/balance/require — NOT display cols!)
        bal_cols: set[str] = set()
        req_pred_cols: set[str] = set()
        for v in spec.verbs.values():
            if v.table_key == tkey:
                if v.balance is not None:
                    bal_cols.add(v.balance.used_or_balance_col)
                    if v.balance.limit_col:
                        bal_cols.add(v.balance.limit_col)
                for rp in v.require:
                    if rp.op not in ("is_null", "not_null"):
                        req_pred_cols.add(rp.column)
        req_nn_cols = set(bt["key_columns"]) | bal_cols | (req_pred_cols & set(bt["not_null"]))
        if bt.get("tenant_column"):
            req_nn_cols.add(bt["tenant_column"])

        # Exact contract columns, types, collations, scoped NOT NULL, and safe PG ENUMs (X3-A)
        col_rows = {
            r[0]: (r[1], bool(r[2]), r[3], r[4], bool(r[5]), r[6], int(r[7]), r[8], r[9], r[10], r[11], r[12])
            for r in conn.execute(
                f"""
                SELECT a.attname, pg_catalog.format_type(a.atttypid, NULL), a.attnotnull,
                       t.typtype::pg_catalog.text, tn.nspname, COALESCE(co.collisdeterministic, true),
                       a.attgenerated::pg_catalog.text,
                       t.oid::pg_catalog.int8,
                       pg_catalog.pg_get_userbyid(t.typowner),
                       t.typinput::pg_catalog.regproc::pg_catalog.text,
                       t.typoutput::pg_catalog.regproc::pg_catalog.text,
                       {BUILTIN_DET_COLLATION_SQL},
                       t.typname::pg_catalog.text
                  FROM pg_catalog.pg_attribute a
                  JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
                  JOIN pg_catalog.pg_namespace tn ON tn.oid = t.typnamespace
                  LEFT JOIN pg_catalog.pg_collation co ON co.oid = a.attcollation
                 WHERE a.attrelid = %s AND a.attnum > 0 AND NOT a.attisdropped
                """,
                (rel_oid,),
            ).fetchall()
        }
        req_cols = set(bt["col_types"].keys())
        enum_meta = bt.get("enum_cols", {})
        for cname, ctype in bt["col_types"].items():
            info = col_rows.get(cname)
            if info is None:
                ctx.fail("CONTRACT_COL_MISSING", f"{tkey}.{cname} missing")
                continue
            ft, nn, typtype, tnsp, det, gen, typ_oid, typ_owner, typ_in, typ_out, builtin_coll, typ_name = info
            if cname in enum_meta:
                ec = enum_meta[cname]
                cur_labels = [
                    r[0]
                    for r in conn.execute(
                        "SELECT enumlabel FROM pg_catalog.pg_enum WHERE enumtypid = %s ORDER BY enumsortorder",
                        (typ_oid,),
                    ).fetchall()
                ]
                has_bad_cast_op = conn.execute(
                    """
                    SELECT EXISTS (
                      SELECT 1 FROM pg_catalog.pg_cast pc
                       LEFT JOIN pg_catalog.pg_proc pp ON pp.oid = pc.castfunc
                       LEFT JOIN pg_catalog.pg_roles pr ON pr.oid = pp.proowner
                       WHERE pc.oid >= 16384 AND (pc.castsource = %s OR pc.casttarget = %s)
                         AND (pc.castsource < 16384 OR pc.casttarget < 16384 OR pr.rolname = %s OR COALESCE(pr.rolsuper, false))
                    ) OR EXISTS (
                      SELECT 1 FROM pg_catalog.pg_operator po
                       JOIN pg_catalog.pg_roles ro ON ro.oid = po.oprowner
                       WHERE po.oid >= 16384 AND (po.oprleft = %s OR po.oprright = %s)
                         AND (ro.rolname = %s OR ro.rolsuper OR po.oprnamespace = 'pg_catalog'::pg_catalog.regnamespace)
                    )
                    """,
                    (typ_oid, typ_oid, relowner, typ_oid, typ_oid, relowner),
                ).fetchone()[0]
                enum_id_mismatch = (
                    (tnsp != ec.get("schema") or typ_name != ec.get("name"))
                    if (ctx.portable_lock and ctx.phantom and ec.get("schema") and ec.get("name"))
                    else (typ_oid != int(ec["oid"]))
                )
                if (
                    typtype != "e"
                    or enum_id_mismatch
                    or typ_owner != relowner
                    or typ_in not in ("enum_in", "pg_catalog.enum_in")
                    or typ_out not in ("enum_out", "pg_catalog.enum_out")
                    or cur_labels != list(ec["labels"])
                    or has_bad_cast_op
                    or gen != ""
                ):
                    ctx.fail("CONTRACT_COL_TYPE_DRIFT", f"{tkey}.{cname} enum type/owner/labels/casts drifted")
            elif ft != ctype or typtype != "b" or tnsp != "pg_catalog" or not det or gen != "":
                ctx.fail("CONTRACT_COL_TYPE_DRIFT", f"{tkey}.{cname} type/collation drifted ({ft})")
            if cname in req_nn_cols and not nn:
                ctx.fail("CONTRACT_COL_NULLABLE", f"{tkey}.{cname} lost NOT NULL")
        # Key / tenant columns are what the cage compares and joins on: built-in deterministic collation only.
        for cname in sorted(set(bt["key_columns"]) | ({bt["tenant_column"]} if bt.get("tenant_column") else set())):
            info = col_rows.get(cname)
            if info is not None and not info[10]:
                ctx.fail("BOUND_KEY_COLLATION_UNTRUSTED",
                         f"{tkey}.{cname} (key/tenant column) must use a deterministic built-in pg_catalog collation")

        # Bound table must still have a valid, immediate, non-partial UNIQUE/PK index within the key plus the tenant
        # column, exactly as introspection accepts it (Sol S02 / Neon P1-2: a (tenant, id) PK on a multi-tenant table)
        key_cols_set = set(bt["key_columns"]) | ({bt["tenant_column"]} if bt.get("tenant_column") else set())
        # W13 AB-6: the OID inline, no bind parameters: a `%` in a key column name is never a placeholder.
        has_uk = conn.execute(
            f"SELECT {unique_key_index_sql(f'{int(rel_oid)}::pg_catalog.oid', sorted(key_cols_set))}").fetchone()[0]
        if not has_uk:
            ctx.fail("BOUND_TABLE_UNIQUE_KEY_MISSING", f"{tkey} lacks a valid non-partial UNIQUE/PK index covering {bt['key_columns']}")

        # Own reader: schema USAGE (its runtime query is schema-qualified) without grant option (Sol B9 / Neon P2-2)
        usage, usage_opt = conn.execute(
            "SELECT pg_catalog.has_schema_privilege(%s, c.relnamespace, 'USAGE'), "
            "pg_catalog.has_schema_privilege(%s, c.relnamespace, 'USAGE WITH GRANT OPTION') "
            "FROM pg_catalog.pg_class c WHERE c.oid = %s",
            (own_rr, own_rr, rel_oid),
        ).fetchone()
        if not usage or usage_opt:
            ctx.fail("READER_SCHEMA_USAGE_DRIFT",
                     f"{own_rr} must hold USAGE without grant option on schema {bt['schema']} (usage={usage}, grantable={usage_opt})")
        # Own reader: exact column SELECT on req_cols ONLY, zero table-level SELECT (Sol B03), zero grant options/writes
        if conn.execute(
            """
            SELECT EXISTS (
                SELECT 1
                  FROM pg_catalog.pg_class c,
                       LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
                 WHERE c.oid = %s
                   AND a.grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = %s)
                   AND a.privilege_type = 'SELECT'
            )
            """,
            (rel_oid, own_rr),
        ).fetchone()[0]:
            ctx.fail("READER_TABLE_LEVEL_SELECT", f"{own_rr} holds table-level SELECT on {tkey} (must be column-scoped SELECT only)")
        if conn.execute(
            "SELECT pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, %s) "
            "OR pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, 'SELECT WITH GRANT OPTION')",
            (own_rr, rel_oid, write_table_privs, own_rr, rel_oid),
        ).fetchone()[0]:
            ctx.fail("READER_EXCESS_TABLE_PRIV", f"{own_rr} holds write/grant-option/ref/maintain priv on {tkey}")
        for cname in col_rows:
            has_sel, has_sel_opt, has_other = conn.execute(
                """
                SELECT pg_catalog.has_column_privilege(%s, %s::pg_catalog.oid, %s, 'SELECT'),
                       pg_catalog.has_column_privilege(%s, %s::pg_catalog.oid, %s, 'SELECT WITH GRANT OPTION'),
                       pg_catalog.has_column_privilege(%s, %s::pg_catalog.oid, %s, 'INSERT, UPDATE, REFERENCES')
                """,
                (own_rr, rel_oid, cname, own_rr, rel_oid, cname, own_rr, rel_oid, cname),
            ).fetchone()
            if cname in req_cols and not has_sel:
                ctx.fail("READER_MISSING_SELECT", f"{own_rr} lacks SELECT on {tkey}.{cname}")
            elif cname not in req_cols and has_sel:
                ctx.fail("READER_EXTRA_COLUMN_SELECT", f"{own_rr} can read undeclared {tkey}.{cname}")
            if has_sel_opt or has_other:
                ctx.fail("READER_EXTRA_COL_PRIV", f"{own_rr} holds grant-option/write/ref on {tkey}.{cname}")

    if ctx.journal is None:
        return
    ctx.bijection = _read_bijection(conn, spec, ctx.ledger_schema, findings)
    if not ctx.capture and ctx.bijection != ctx.compiled.get("bijection"):
        ctx.fail("BIJECTION_LOCK_DRIFT", "receipt/journal catalog evidence differs from lock")
    _check_journal_table_hygiene(ctx)


def _check_journal_table_hygiene(ctx: _CheckCtx) -> None:
    """W1-08 F-12 / B1-15: the journal relation carries no side channels and only the compiled grantees."""
    journal, key, j_oid = ctx.journal, ctx.journal_key, ctx.journal_oid
    if journal is None or key is None:
        return
    conn, roles = ctx.conn, ctx.roles
    jrel = f"{journal.schema}.{journal.table}"
    if journal.owner in ctx.spec.projectors:
        ctx.fail("JOURNAL_OWNER_IS_PROJECTOR", f"journal owner {journal.owner} is also an enrolled projector")
    for member, target in conn.execute(journal_owner_separation_sql(journal, journal_forbidden_schema_owners(ctx.spec))):
        what = "journal owner" if target == journal.owner else f"owner of journal schema {journal.schema}"
        ctx.fail("JOURNAL_OWNER_SEPARATION",
                 f"{member} is a member (through any chain or option) of {what} {target}; "
                 "projectors and bound-table owners must stay separate from the journal owner")
    if j_oid is None:
        return  # missing journal relation: reported by _read_bijection (BIJECTION_JOURNAL_DRIFT)
    rls_on, force_rls = conn.execute(
        "SELECT c.relrowsecurity, c.relforcerowsecurity FROM pg_catalog.pg_class c WHERE c.oid = %s", (j_oid,)
    ).fetchone()
    if rls_on:
        ctx.fail("JOURNAL_RLS_ENABLED", f"journal {jrel} has row level security enabled")
    if force_rls:
        ctx.fail("JOURNAL_FORCE_RLS", f"journal {jrel} has FORCE ROW LEVEL SECURITY")
    for col, gen in conn.execute(
        """
        SELECT a.attname, a.attgenerated::pg_catalog.text
          FROM pg_catalog.pg_attribute a
         WHERE a.attrelid = %s AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated <> ''
         ORDER BY 1
        """,
        (j_oid,),
    ).fetchall():
        ctx.fail("JOURNAL_GENERATED_COLUMN",
                 f"journal {jrel}.{col} is a {'virtual' if gen == 'v' else 'stored'} generated column (attgenerated={gen!r})")
    for (tgname,) in conn.execute(
        "SELECT t.tgname FROM pg_catalog.pg_trigger t WHERE t.tgrelid = %s AND NOT t.tgisinternal ORDER BY 1", (j_oid,)
    ).fetchall():
        ctx.fail("JOURNAL_USER_TRIGGER", f"journal {jrel} has user trigger {tgname}")
    for (rulename,) in conn.execute(
        "SELECT r.rulename FROM pg_catalog.pg_rewrite r WHERE r.ev_class = %s ORDER BY 1", (j_oid,)
    ).fetchall():
        ctx.fail("JOURNAL_RULE", f"journal {jrel} has rewrite rule {rulename}")
    for (polname,) in conn.execute(
        "SELECT p.polname FROM pg_catalog.pg_policy p WHERE p.polrelid = %s ORDER BY 1", (j_oid,)
    ).fetchall():
        ctx.fail("JOURNAL_POLICY", f"journal {jrel} has RLS policy {polname}")

    projectors = {name for name, ps in ctx.spec.projectors.items() if key in ps.bindings}
    bad: dict[str, set[str]] = {}
    for grantee, priv, grantable in conn.execute(
        """
        SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END, a.privilege_type, a.is_grantable
          FROM pg_catalog.pg_class c, LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
         WHERE c.oid = %(rel)s
        UNION ALL
        SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END, a.privilege_type, a.is_grantable
          FROM pg_catalog.pg_attribute att, LATERAL pg_catalog.aclexplode(att.attacl) a
         WHERE att.attrelid = %(rel)s AND att.attnum > 0 AND NOT att.attisdropped AND att.attacl IS NOT NULL
        """,
        {"rel": j_oid},
    ).fetchall():
        # PUBLIC (JOURNAL_PUBLIC_GRANT) and cage roles (D1 isolation + exact owner REFERENCES) are judged elsewhere.
        if grantee in (journal.owner, "PUBLIC") or grantee in roles.all:
            continue
        if grantable:
            bad.setdefault(grantee, set()).add(f"{priv} WITH GRANT OPTION")
        elif grantee not in projectors or priv not in _JOURNAL_PROJECTOR_PRIVS:
            bad.setdefault(grantee, set()).add(priv)
    for grantee, privs in sorted(bad.items()):
        ctx.fail("JOURNAL_ACL_DRIFT",
                 f"{grantee} holds {sorted(privs)} on journal {jrel}; only the journal owner and the enrolled projectors "
                 f"of binding {key!r} (SELECT/INSERT/UPDATE/DELETE) may hold journal privileges")
    # W6 (Opus B-1): logical-replication apply runs with session_replication_role = replica (RI triggers off).
    for code, detail in conn.execute(journal_subscription_bypass_sql(journal)).fetchall():
        ctx.fail(code, f"subscription {detail} applies rows with RI triggers disarmed: the journal bijection does not hold"
                 if code == "JOURNAL_SUBSCRIPTION_BYPASS" else
                 f"{detail} can create a run_as_owner subscription that writes journal {jrel} with RI triggers disarmed")
    # W6 (Fable B-F1) / W7 (Neon DA-01): owner code a cage role may plan or a projector's INSERT may run.
    for code, what in conn.execute(journal_owner_code_sql("%(rel)s") + " ORDER BY 1, 2", {"rel": j_oid}).fetchall():
        ctx.fail(code, f"journal {jrel} {what}: depends on non-built-in code a cage or projector role may run")


def _v7_check_acls_public_and_default_acl(ctx: _CheckCtx) -> None:
    """Cage schema/ledger ACLs, PUBLIC privileges, default ACLs, D1 isolation, DB/schema CREATE, foreign grants."""
    conn, roles, findings = ctx.conn, ctx.roles, ctx.findings
    pgcage_usage = {roles.writer_fn, roles.ops_fn, roles.auditor, *roles.reader_roles}
    pgcage_api_usage = {roles.writer_fn, roles.ops_fn, *roles.api_logins, *roles.projectors}
    if ctx.phantom:
        pgcage_usage |= {roles.phantom_fn, roles.applier_fn, *roles.phantom_replay_roles}
        pgcage_api_usage |= {roles.phantom_fn, roles.applier_fn, roles.auditor}
        if roles.phantom_reaper:
            pgcage_usage.add(roles.phantom_reaper_role)
            pgcage_api_usage.add(roles.phantom_reaper_role)
    expected_schema_usage: dict[str, set[str]] = {
        "pgcage": pgcage_usage,
        "pgcage_api": pgcage_api_usage,
        "agent_api": {roles.exec, roles.ops_fn, *((roles.writer_fn,) if roles.reader_roles else ())},
    }
    for sch in _CAGE_SCHEMAS:
        srow = conn.execute(
            "SELECT oid, pg_catalog.pg_get_userbyid(nspowner) FROM pg_catalog.pg_namespace WHERE nspname = %s", (sch,)
        ).fetchone()
        if srow is None:
            ctx.fail("CAGE_SCHEMA_MISSING", f"schema {sch} missing")
            continue
        soid, sowner = int(srow[0]), srow[1]
        if sowner != roles.owner:
            ctx.fail("CAGE_SCHEMA_OWNER_DRIFT", f"schema {sch} owner={sowner!r} != {roles.owner!r}")
        actual_usage: set[str] = set()
        for grantee, priv, is_grantable in conn.execute(
            """
            SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END,
                   a.privilege_type,
                   a.is_grantable
              FROM pg_catalog.pg_namespace n,
                   LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) a
             WHERE n.oid = %s
            """,
            (soid,),
        ).fetchall():
            if grantee == roles.owner:
                continue
            if is_grantable:
                ctx.fail("SCHEMA_GRANT_OPTION", f"{grantee} holds {priv} WITH GRANT OPTION on schema {sch}")
            if grantee == "PUBLIC":
                ctx.fail("CAGE_OBJECT_PUBLIC_PRIVILEGE", f"PUBLIC holds {priv} on cage schema {sch}")
            if priv == "CREATE":
                ctx.fail("SCHEMA_CREATE_PRIV", f"{grantee} holds CREATE on schema {sch}")
            elif priv == "USAGE":
                actual_usage.add(grantee)
            else:
                ctx.fail("SCHEMA_UNEXPECTED_PRIV", f"{grantee} holds {priv} on schema {sch}")
        if actual_usage != expected_schema_usage[sch]:
            ctx.fail("SCHEMA_USAGE_DRIFT", f"schema {sch} USAGE grantees={sorted(actual_usage)} != expected {sorted(expected_schema_usage[sch])}")
    # W2 Fork 1: no reader role may reach agent_api at all (by any path), so none can ALTER/GRANT its routines by name.
    for rr, usage, create in conn.execute(
        """
        SELECT r.rolname, pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE'), pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE')
          FROM pg_catalog.pg_roles r CROSS JOIN pg_catalog.pg_namespace n
         WHERE n.nspname = 'agent_api' AND r.rolname = ANY (%s)
         ORDER BY 1
        """,
        (list(roles.reader_roles),),
    ).fetchall():
        if usage or create:
            ctx.fail("READER_AGENT_API_USAGE", f"reader role {rr} holds USAGE={usage}/CREATE={create} on schema agent_api")

    _check_ledger_acl_shape(
        conn, roles, findings, ctx.delegation,
        journal_owner=ctx.journal.owner if ctx.journal else None,
        phantom=ctx.phantom,
        allow_sync_switchover=(ctx.spec.failover_policy == "allow_sync_switchover"),
    )

    # PUBLIC privileges on relations/columns anywhere in the database (W1-08 F-06 / W2 Fork 3)
    bound_oids = set(ctx.bound_oid_by_tkey.values())
    # W10 AB-7: a materialized view or a definer-rights view over a bound table (directly or through other views,
    # security_invoker ones included) reads it as the view owner, so PUBLIC access to it bypasses the reader roles.
    # W15 CD-1: so does a materialized view running SQL text through a built-in, as an owner who may read one.
    # W17 AB-2a: to a fixed point (a materialized view running SQL text over such a view), and over the ledger too.
    bound_view_oids = _protected_view_oids(conn, bound_oids)
    phantom_oids: set[int] = set()
    if ctx.phantom and ctx.spec.phantom is not None:
        # Neon P1-2 + Sol P1-3: resolve live root + recursive pg_inherits children from live DB
        # (NEVER trust lockfile source-DB leaf_relids integers under --portable-lock!).
        root_oids = [
            int(ctx.rel_oids[(pt.schema, pt.table)])
            for pt in ctx.spec.phantom.tables.values()
            if (pt.schema, pt.table) in ctx.rel_oids
        ]
        if root_oids:
            for (poid,) in conn.execute(
                """
                WITH RECURSIVE pt(oid) AS (
                  SELECT pg_catalog.unnest(%s::pg_catalog.oid[])
                  UNION
                  SELECT i.inhrelid FROM pg_catalog.pg_inherits i JOIN pt ON i.inhparent = pt.oid
                )
                SELECT oid::pg_catalog.int8 FROM pt
                """,
                (root_oids,),
            ).fetchall():
                phantom_oids.add(int(poid))
    phantom_view_oids = _protected_view_oids(conn, phantom_oids) if phantom_oids else set()
    journal_view_oids = _protected_view_oids(conn, {ctx.journal_oid}) if ctx.journal_oid is not None else set()
    ledger_view_oids = _protected_view_oids(conn, set(ctx.ledger_oids))
    public_hits: dict[tuple[str, str], dict[str, Any]] = {}
    for rel_oid, nsp, rel, relkind, is_ext, col, priv in conn.execute(
        f"""
        SELECT c.oid::pg_catalog.int8, n.nspname, c.relname, c.relkind::pg_catalog.text,
               EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass
                        AND d.objid = c.oid AND d.deptype = 'e'),
               NULL::pg_catalog.text, a.privilege_type
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
          CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) a
         WHERE c.relacl IS NOT NULL AND a.grantee = 0 AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') AND {_USER_NSP_SQL}
        UNION ALL
        SELECT c.oid::pg_catalog.int8, n.nspname, c.relname, c.relkind::pg_catalog.text,
               EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass
                        AND d.objid = c.oid AND d.deptype = 'e'),
               att.attname::pg_catalog.text, a.privilege_type
          FROM pg_catalog.pg_attribute att
          JOIN pg_catalog.pg_class c ON c.oid = att.attrelid
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
          CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) a
         WHERE att.attacl IS NOT NULL AND att.attnum > 0 AND NOT att.attisdropped AND a.grantee = 0
           AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') AND {_USER_NSP_SQL}
        """
    ).fetchall():
        write_privs = _SEQUENCE_WRITE_PRIVS if relkind == "S" else _RELATION_WRITE_PRIVS
        if nsp in _CAGE_SCHEMAS:
            code = "CAGE_OBJECT_PUBLIC_PRIVILEGE"
        elif int(rel_oid) in bound_oids or int(rel_oid) in bound_view_oids:
            code = "BOUND_TABLE_PUBLIC_PRIVILEGE"
        elif int(rel_oid) in phantom_oids or int(rel_oid) in phantom_view_oids:
            code = "PHANTOM_TABLE_PUBLIC_PRIVILEGE"
        elif int(rel_oid) == ctx.journal_oid or int(rel_oid) in journal_view_oids:
            code = "JOURNAL_PUBLIC_GRANT"
        elif int(rel_oid) in ledger_view_oids:
            code = "CAGE_OBJECT_PUBLIC_PRIVILEGE"
        elif priv in write_privs:
            code = "PUBLIC_RELATION_WRITE"
        elif is_ext:
            continue  # extension-owned PUBLIC read access outside cage schemas (pg_stat_statements & co)
        else:
            code = "PUBLIC_RELATION_ACCESS"
        view = (
            "the bound table" if int(rel_oid) in bound_view_oids
            else "the phantom table" if int(rel_oid) in phantom_view_oids
            else "the journal" if int(rel_oid) in journal_view_oids
            else "a cage ledger table" if int(rel_oid) in ledger_view_oids
            else None
        )
        hit = public_hits.setdefault((code, f"{nsp}.{rel}"), {"privs": set(), "view": view})
        hit["privs"].add(f"{priv}({col})" if col else priv)
    flagged = {fq for (code, fq) in public_hits if code != "PUBLIC_RELATION_ACCESS"}
    for (code, fq), hit in sorted(public_hits.items()):
        privs = sorted(hit["privs"])
        if code == "PUBLIC_RELATION_ACCESS":
            if fq not in flagged:
                ctx.warn(code, f"relation {fq} grants privileges to PUBLIC (reachable by all cluster roles)", {"privileges": privs})
        elif code == "PUBLIC_RELATION_WRITE":
            ctx.fail(code, f"PUBLIC holds write privileges {privs} on relation {fq}")
        else:
            over = f", a PUBLIC-accessible view or materialized view over {hit['view']}" if hit["view"] else ""
            ctx.fail(code, f"PUBLIC holds {privs} on {fq}{over}")

    # Default ACLs by ANY creator: none by or for cage roles, none inside cage schemas, no PUBLIC write (W1-08 F-08)
    cage_set = set(roles.all)
    for d_role, d_nsp, d_obj, grantee, priv in conn.execute(
        """
        SELECT pg_catalog.pg_get_userbyid(d.defaclrole), n.nspname, d.defaclobjtype::pg_catalog.text,
               CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END, a.privilege_type
          FROM pg_catalog.pg_default_acl d
          LEFT JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace
          LEFT JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) a ON true
         ORDER BY 1, 2, 3, 4, 5
        """
    ).fetchall():
        where = f"{d_obj} in schema {d_nsp}" if d_nsp else f"{d_obj} (all schemas)"
        if d_role in cage_set:
            ctx.fail("UNEXPECTED_DEFAULT_ACL", f"cage role {d_role} has pg_default_acl for {where}")
        elif d_nsp in _CAGE_SCHEMAS:
            ctx.fail("UNEXPECTED_DEFAULT_ACL", f"pg_default_acl by {d_role} targets cage schema {d_nsp}")
        elif grantee in cage_set:
            ctx.fail("UNEXPECTED_DEFAULT_ACL", f"pg_default_acl by {d_role} grants {priv} on future {where} to cage role {grantee}")
        elif grantee == "PUBLIC" and priv in (_SEQUENCE_WRITE_PRIVS if d_obj == "S" else _DEFAULT_ACL_WRITE_PRIVS):
            ctx.fail("UNEXPECTED_DEFAULT_ACL", f"pg_default_acl by {d_role} grants {priv} on future {where} to PUBLIC")

    # DB-wide column-aware D1 isolation across ALL non-cage relations for EVERY cage role (set-based). Direct grants
    # or ownership always FAIL (even on extension members, Opus L4-3); PUBLIC-derived access is judged above.
    journal = ctx.journal
    # Compiled phantom table & sequence access (verified column-by-column in _v7_check_phantom).
    # Leaf partitions are NEVER in phantom_allowed_rels, so any grant on a leaf partition FAILS D1 isolation!
    phantom_allowed_rels: set[tuple[str, int]] = set()
    if ctx.phantom and ctx.spec.phantom is not None:
        ph_spec = ctx.spec.phantom
        # Neon P1-2: derive sequence exemptions strictly from live-introspected catalog (never unverified lockfile fields!)
        pcat = ctx.live_phantom_catalog
        for tkey, pt in ph_spec.tables.items():
            table_logins = [
                roles.phantom_login_role(lk)
                for lk, ls in sorted(ph_spec.logins.items())
                if tkey in ls.tables
            ]
            toid = ctx.rel_oids.get((pt.schema, pt.table))
            if toid is not None:
                phantom_allowed_rels.add((roles.phantom_replay_role(tkey), toid))
                for pl in table_logins:
                    phantom_allowed_rels.add((pl, toid))
            if pcat is not None and tkey in pcat.tables:
                seqs = sorted({c.owned_sequence for c in pcat.tables[tkey].columns if c.owned_sequence is not None})
                for s_nsp, s_name in seqs:
                    srow = conn.execute(
                        "SELECT c.oid::pg_catalog.int8 FROM pg_catalog.pg_class c "
                        "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                        "WHERE n.nspname = %s AND c.relname = %s AND c.relkind = 'S'",
                        (s_nsp, s_name),
                    ).fetchone()
                    if srow is not None:
                        soid = int(srow[0])
                        phantom_allowed_rels.add((roles.phantom_replay_role(tkey), soid))
                        if "insert" in pt.allow_ops and ph_spec.side_effects.sequences == "allow_gaps":
                            for pl in table_logins:
                                phantom_allowed_rels.add((pl, soid))
    for rel_oid, nsp, rel, cr, has_any, has_direct in conn.execute(
        f"""
        SELECT c.oid::pg_catalog.int8, n.nspname, c.relname, r.rolname,
               CASE WHEN c.relkind = 'S'
                    THEN pg_catalog.has_sequence_privilege(r.oid, c.oid, 'USAGE, SELECT, UPDATE')
                    ELSE pg_catalog.has_any_column_privilege(r.oid, c.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
                         OR pg_catalog.has_table_privilege(r.oid, c.oid, %(privs)s) END,
               c.relowner = r.oid
                 OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(c.relacl) a WHERE c.relacl IS NOT NULL AND a.grantee = r.oid)
                 OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute att, LATERAL pg_catalog.aclexplode(att.attacl) a
                             WHERE att.attrelid = c.oid AND att.attnum > 0 AND NOT att.attisdropped
                               AND att.attacl IS NOT NULL AND a.grantee = r.oid)
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
          CROSS JOIN pg_catalog.pg_roles r
         WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') AND {_USER_NSP_SQL}
           AND n.nspname NOT IN ('pgcage', 'pgcage_api', 'agent_api')
           AND r.rolname = ANY (%(roles)s)
         ORDER BY 2, 3, 4
        """,
        {"privs": ctx.all_table_privs, "roles": list(roles.all)},
    ).fetchall():
        if not has_any:
            continue
        if ctx.bound_oid_by_reader.get(cr) == int(rel_oid):
            continue  # own bound table: verified column-by-column above
        if (cr, int(rel_oid)) in phantom_allowed_rels:
            continue  # declared phantom root table / owned sequence: verified in _v7_check_phantom
        if journal is not None and cr == roles.owner and int(rel_oid) == ctx.journal_oid:
            continue  # exact column REFERENCES verified below
        if has_direct:
            code = "CROSS_BINDING_READER_LEAK" if cr in roles.reader_roles else "CAGE_ROLE_APP_TABLE_ACCESS"
            ctx.fail(code, f"cage role {cr} holds unauthorized table/column privilege on {nsp}.{rel}")
    if journal is not None and ctx.journal_oid is not None:
        _check_journal_references_grant(conn, roles.owner, ctx.journal_oid, ctx.all_table_privs, journal.columns, findings)

    # No cage role may CREATE in this database or in any schema, by direct grant or through PUBLIC (W1-08 F-07)
    for (cr,) in conn.execute(
        """
        SELECT r.rolname FROM pg_catalog.pg_roles r CROSS JOIN pg_catalog.pg_database d
         WHERE d.datname = pg_catalog.current_database() AND r.rolname = ANY (%s)
           AND pg_catalog.has_database_privilege(r.oid, d.oid, 'CREATE')
         ORDER BY 1
        """,
        (list(roles.all),),
    ).fetchall():
        ctx.fail("CAGE_ROLE_DATABASE_CREATE", f"cage role {cr} can CREATE in the current database")
    for cr, nsp in conn.execute(
        """
        SELECT r.rolname, n.nspname FROM pg_catalog.pg_roles r CROSS JOIN pg_catalog.pg_namespace n
         WHERE r.rolname = ANY (%s) AND NOT pg_catalog.starts_with(n.nspname, 'pg_toast')
           AND NOT pg_catalog.starts_with(n.nspname, 'pg_temp_')
           AND n.nspname NOT IN ('pgcage', 'pgcage_api', 'agent_api')
           AND pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE')
         ORDER BY 1, 2
        """,
        (list(roles.all),),
    ).fetchall():
        ctx.fail("CAGE_ROLE_SCHEMA_CREATE", f"cage role {cr} can CREATE in schema {nsp}")

    _check_cage_role_foreign_privileges(ctx)
    _check_public_pg_catalog_grants(ctx)
    journal_oids = ({ctx.journal_oid} | journal_view_oids) if ctx.journal_oid is not None else set()
    _check_foreign_secdef_callable(
        ctx,
        bound_view_oids | journal_oids | ledger_view_oids | phantom_oids | phantom_view_oids,
    )


def _check_public_pg_catalog_grants(ctx: _CheckCtx) -> None:
    """W13 AB-3a: a PUBLIC privilege on a builtin pg_catalog relation or column that initdb did not grant
    (`pg_init_privs`): `GRANT SELECT ON pg_statistic TO PUBLIC` hands every cage login masked columns' histograms and
    other tenants' values; `GRANT SELECT (rolpassword) ON pg_authid` the password verifiers."""
    for rel, col, priv in ctx.conn.execute(
        """
        WITH g(relid, rel, attnum, col, priv) AS (
            SELECT c.oid, c.relname, 0::pg_catalog.int2, NULL::pg_catalog.name, a.privilege_type
              FROM pg_catalog.pg_class c CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) a
             WHERE c.relnamespace = 'pg_catalog'::pg_catalog.regnamespace AND c.oid < 16384
               AND c.relacl IS NOT NULL AND a.grantee = 0
            UNION ALL
            SELECT c.oid, c.relname, att.attnum, att.attname, a.privilege_type
              FROM pg_catalog.pg_class c
              JOIN pg_catalog.pg_attribute att ON att.attrelid = c.oid
             CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) a
             WHERE c.relnamespace = 'pg_catalog'::pg_catalog.regnamespace AND c.oid < 16384
               AND att.attnum > 0 AND NOT att.attisdropped AND att.attacl IS NOT NULL AND a.grantee = 0
        )
        SELECT DISTINCT g.rel::pg_catalog.text, g.col::pg_catalog.text, g.priv FROM g
         WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_init_privs ip CROSS JOIN LATERAL pg_catalog.aclexplode(ip.initprivs) ia
                            WHERE ip.classoid = 'pg_catalog.pg_class'::pg_catalog.regclass AND ip.objoid = g.relid
                              AND ip.objsubid = g.attnum AND ip.privtype = 'i'
                              AND ia.grantee = 0 AND ia.privilege_type = g.priv)
         ORDER BY 1, 2, 3
        """
    ).fetchall():
        ctx.fail("UNTRUSTED_PG_CATALOG_OBJECT",
                 f"PUBLIC holds {priv} on pg_catalog.{rel}{f'({col})' if col else ''}, which initdb never granted "
                 "(every cage login inherits it)")
    # W15 AB-3: the same for EXECUTE on a builtin function initdb restricted (`pg_read_binary_file(text)` reads any
    # heap page). One without an initdb ACL row keeps PostgreSQL's default PUBLIC EXECUTE.
    for (sig,) in ctx.conn.execute(
        """
        SELECT p.oid::pg_catalog.regprocedure::pg_catalog.text
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_init_privs ip
            ON ip.classoid = 'pg_catalog.pg_proc'::pg_catalog.regclass
           AND ip.objoid = p.oid AND ip.objsubid = 0 AND ip.privtype = 'i'
         WHERE p.pronamespace = 'pg_catalog'::pg_catalog.regnamespace AND p.oid < 16384
           AND EXISTS (SELECT 1 FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
                        WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE')
           AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(ip.initprivs) ia
                            WHERE ia.grantee = 0 AND ia.privilege_type = 'EXECUTE')
         ORDER BY 1
        """
    ).fetchall():
        ctx.fail("UNTRUSTED_PG_CATALOG_OBJECT",
                 f"PUBLIC holds EXECUTE on pg_catalog.{sig}, which initdb never granted (every cage login inherits it)")
    # W17 AB-1: likewise an extension routine whose script withheld PUBLIC EXECUTE (`pg_init_privs` privtype 'e':
    # pg_walinspect's page readers, dblink_connect_u) and that a later GRANT ... TO PUBLIC handed every cage login.
    for sig, ext in ctx.conn.execute(
        """
        SELECT p.oid::pg_catalog.regprocedure::pg_catalog.text, e.extname::pg_catalog.text
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_depend d ON d.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND d.objid = p.oid
           AND d.refclassid = 'pg_catalog.pg_extension'::pg_catalog.regclass AND d.deptype = 'e'
          JOIN pg_catalog.pg_extension e ON e.oid = d.refobjid
          JOIN pg_catalog.pg_init_privs ip ON ip.classoid = 'pg_catalog.pg_proc'::pg_catalog.regclass
           AND ip.objoid = p.oid AND ip.objsubid = 0 AND ip.privtype = 'e'
         WHERE EXISTS (SELECT 1 FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
                        WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE')
           AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(ip.initprivs) ia
                            WHERE ia.grantee = 0 AND ia.privilege_type = 'EXECUTE')
         ORDER BY 1
        """
    ).fetchall():
        ctx.fail("EXTENSION_PUBLIC_EXECUTE_DRIFT",
                 f"PUBLIC holds EXECUTE on {sig} (extension {ext}), which the extension script withheld from PUBLIC "
                 "(every cage login inherits it); REVOKE EXECUTE ... FROM PUBLIC")


def _protected_view_oids(conn: psycopg.Connection, roots: set[int]) -> set[int]:
    """W17 AB-2a: `_definer_view_oids` over `roots` plus the executor materialized views over them, iterated to a fixed
    point: a materialized view may run SQL text naming a definer view over a root (no pg_depend row to it)."""
    views: set[int] = set()
    while True:
        cur = roots | views
        grown = _definer_view_oids(conn, cur | _executor_matview_oids(conn, cur))
        if grown <= views:
            return views
        views |= grown


def _executor_matview_oids(conn: psycopg.Connection, root_oids: set[int]) -> set[int]:
    """W15 CD-1: materialized views whose query, or an ordinary view under it at any depth, calls a built-in that runs
    SQL text and returns its rows (`SQL_TEXT_EXECUTOR_FNS`, found by `:funcid` in the stored query tree: pinned
    built-ins record no pg_depend row) while the owner may SELECT one of `root_oids`. REFRESH runs that text as the
    owner, so any table the owner can read is one string away from the stored rows.

    W16 AB-2: likewise a call (function, operator, aggregate or window function) of a user routine whose body pg_depend
    cannot see (`prosqlbody IS NULL`: plpgsql, a string-body SQL function, C - extension members too, `crosstab` runs
    SQL text), also through `BEGIN ATOMIC` callees at any depth, whose node trees are read the same way. The identity
    that runs it is the materialized view's owner, or the owner of the SECURITY DEFINER routine on the way (`who`); it
    counts when it may SELECT a root, or may SET ROLE to or grant itself a role that can. W17 AB-2a: an aggregate's
    support functions (a SECURITY DEFINER transition function runs as its owner) are followed too."""
    calls = r"':(funcid|opfuncid|aggfnoid|winfnoid) ([0-9]+)'"
    return {int(r[0]) for r in conn.execute(
        f"""
        WITH RECURSIVE mv(root, owner, rel) AS (
            SELECT c.oid, c.relowner, c.oid
              FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE c.relkind = 'm' AND {_USER_NSP_SQL}
            UNION
            SELECT mv.root, mv.owner, v.oid
              FROM mv
              JOIN pg_catalog.pg_rewrite w ON w.ev_class = mv.rel AND w.ev_type = '1'
              JOIN pg_catalog.pg_depend d ON d.classid = 'pg_catalog.pg_rewrite'::pg_catalog.regclass AND d.objid = w.oid
               AND d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.refobjid <> w.ev_class
              JOIN pg_catalog.pg_class v ON v.oid = d.refobjid AND v.relkind = 'v'
        ), calls(root, who, fn) AS (
            SELECT mv.root, mv.owner, m.f[2]::pg_catalog.oid
              FROM mv
              JOIN pg_catalog.pg_rewrite w ON w.ev_class = mv.rel AND w.ev_type = '1'
             CROSS JOIN LATERAL pg_catalog.regexp_matches(w.ev_action::pg_catalog.text, {calls}, 'g') m(f)
            UNION
            SELECT c.root, s.who, s.fn
              FROM calls c
             CROSS JOIN LATERAL (
                SELECT CASE WHEN cp.prosecdef THEN cp.proowner ELSE c.who END, m.f[2]::pg_catalog.oid
                  FROM pg_catalog.pg_proc cp
                 CROSS JOIN LATERAL pg_catalog.regexp_matches(cp.prosqlbody::pg_catalog.text, {calls}, 'g') m(f)
                 WHERE cp.oid = c.fn AND cp.prosqlbody IS NOT NULL
                UNION ALL
                SELECT c.who, sf.fn
                  FROM pg_catalog.pg_aggregate a
                 CROSS JOIN LATERAL pg_catalog.unnest(ARRAY[a.aggtransfn, a.aggfinalfn, a.aggcombinefn, a.aggserialfn,
                                                            a.aggdeserialfn, a.aggmtransfn, a.aggminvtransfn,
                                                            a.aggmfinalfn]::pg_catalog.oid[]) sf(fn)
                 WHERE a.aggfnoid = c.fn AND sf.fn <> 0) s(who, fn)
        )
        SELECT DISTINCT c.root::pg_catalog.int8
          FROM calls c
          JOIN pg_catalog.pg_proc p ON p.oid = c.fn
         CROSS JOIN LATERAL (SELECT CASE WHEN p.prosecdef AND p.oid >= 16384 THEN p.proowner ELSE c.who END) x(id)
         WHERE (p.oid IN ({SQL_TEXT_EXECUTOR_FNS}) OR (p.oid >= 16384 AND p.prosqlbody IS NULL))
           AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles r CROSS JOIN pg_catalog.unnest(%s::pg_catalog.oid[]) b(oid)
                        WHERE (pg_catalog.pg_has_role(x.id, r.oid, 'USAGE') OR pg_catalog.pg_has_role(x.id, r.oid, 'SET')
                               OR pg_catalog.pg_has_role(x.id, r.oid, 'MEMBER WITH ADMIN OPTION'))
                          AND pg_catalog.has_any_column_privilege(r.oid, b.oid, 'SELECT'))
        """,
        (sorted(root_oids),),
    ).fetchall()}


def _definer_view_oids(conn: psycopg.Connection, root_oids: set[int]) -> set[int]:
    """Materialized and definer-rights views over `root_oids`, directly or through other views (security_invoker ones
    included): each reads the roots as its owner (W10 AB-7, W11 AB-4a). W13 AB-2: also a materialized view whose query
    calls a SQL-standard (`BEGIN ATOMIC`) function that reads them, at any depth (`pg_depend` records relation ->
    function -> rewrite rule): REFRESH runs it as the materialized view's owner. A plain view calling a function runs
    it as the caller, so that step is never returned itself (`'v'`), but W15 AB-5 follows it to the materialized views
    over such views."""
    return {int(r[0]) for r in conn.execute(
        """
        WITH RECURSIVE dep(cls, oid) AS (
            SELECT 'c'::pg_catalog.text, pg_catalog.unnest(%s::pg_catalog.oid[])
            UNION
            SELECT CASE WHEN d.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass THEN 'p'
                        WHEN dep.cls = 'c' OR rc.relkind = 'm' THEN 'c' ELSE 'v' END,
                   CASE WHEN d.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass THEN d.objid ELSE r.ev_class END
              FROM dep
              JOIN pg_catalog.pg_depend d
                ON d.refclassid = CASE dep.cls WHEN 'p' THEN 'pg_catalog.pg_proc'::pg_catalog.regclass
                                               ELSE 'pg_catalog.pg_class'::pg_catalog.regclass END
               AND d.refobjid = dep.oid
               AND d.classid IN ('pg_catalog.pg_rewrite'::pg_catalog.regclass, 'pg_catalog.pg_proc'::pg_catalog.regclass)
              LEFT JOIN pg_catalog.pg_rewrite r ON d.classid = 'pg_catalog.pg_rewrite'::pg_catalog.regclass AND r.oid = d.objid
                                               AND r.ev_type = '1'
              LEFT JOIN pg_catalog.pg_class rc ON rc.oid = r.ev_class
             WHERE d.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass
                OR (dep.cls IN ('c', 'v') AND r.ev_class <> dep.oid)
                OR (dep.cls = 'p' AND rc.relkind IN ('m', 'v'))
        )
        SELECT c.oid::pg_catalog.int8 FROM dep JOIN pg_catalog.pg_class c ON dep.cls = 'c' AND c.oid = dep.oid
         WHERE c.relkind = 'm' OR (c.relkind = 'v' AND NOT EXISTS (
                   SELECT 1 FROM pg_catalog.pg_options_to_table(c.reloptions) o
                    WHERE o.option_name = 'security_invoker' AND o.option_value::pg_catalog.bool))
        """,
        (sorted(root_oids),),
    ).fetchall()}


def _check_foreign_secdef_callable(ctx: _CheckCtx, extra_oids: set[int]) -> None:
    """FAIL on a non-cage, non-extension SECURITY DEFINER routine the `exec` login can run (`callable_by`: EXECUTE on it
    or an aggregate it supports, reached by name or embedded by OID in a view, default, constraint, operator, ...) whose
    owner is tainted: a superuser, a role that can read or write a bound table, the projection journal, a cage ledger
    table (W14 AB-4), or a definer-rights or materialized view over one (`extra_oids`, W11 AB-4a, W12 AB-2; TRIGGER
    too, W15 AB-1), a broad predefined role or ADMIN OPTION on a cage role (W14 AB-4: such a definer can grant itself
    or the caller into the cage), or - W13 AB-1 - a role that can run such a routine owned by a tainted role, at any
    depth (an outer definer wrapper calling an inner one). W15 AB-1: also any member of a tainted role that inherits
    it (USAGE), may SET ROLE to it (SET), or may grant it to itself (ADMIN OPTION; PostgreSQL 16's CREATEROLE bootstrap
    edge): a definer owned by it can take the tainted role's privileges, or `ALTER FUNCTION ... OWNER TO` it. A
    membership with none of those options (a marker role) passes nothing. It hands the agent login unmasked,
    cross-tenant rows with no grant token (W9R6-B-Opus B-2; the v0.4 check failed it as H4/H5).

    W14 AB-3: a `RETURNS trigger` routine is never called directly, but whoever may EXECUTE it (and name it: `CREATE
    TRIGGER` resolves it by name only, never by OID) and can create a trigger - on a temporary table of its own
    (database TEMPORARY), on any table or view it holds TRIGGER on, or (W15 AB-2) on a table of its own in a schema it
    may CREATE in, or create, (`trig_roles`) - runs it as its owner.

    W17 AB-1: an extension member is skipped only while its script's ACL (`pg_init_privs` privtype 'e') still holds:
    one the script withheld from PUBLIC and later granted to a role the script did not name is checked too."""
    # pg_maintain only VACUUMs/LOCKs/REINDEXes: platform admins commonly hold it and it reads no rows.
    broad = [r for r in _BROAD_PREDEFINED_ROLES if r != "pg_maintain"]

    def runnable_by(who: str) -> str:
        return (f"CASE WHEN p.is_trigger THEN pg_catalog.has_function_privilege({who}, p.oid, 'EXECUTE')"
                f" AND pg_catalog.has_schema_privilege({who}, p.pronamespace, 'USAGE')"
                f" AND {who} IN (SELECT tr.oid FROM trig_roles tr) ELSE {callable_by(who)} END")

    callers = [ctx.roles.exec, *ctx.roles.phantom_login_roles]
    for caller, sig, owner, is_trigger in ctx.conn.execute(
        f"""
        WITH RECURSIVE sd AS MATERIALIZED (
            SELECT p.oid, p.pronamespace, p.proowner, p.oid::pg_catalog.regprocedure::pg_catalog.text AS sig,
                   p.prorettype = 'pg_catalog.trigger'::pg_catalog.regtype AS is_trigger
              FROM pg_catalog.pg_proc p
              JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
             WHERE p.prosecdef AND {_USER_NSP_SQL} AND n.nspname NOT IN ('pgcage', 'pgcage_api', 'agent_api')
               AND p.prorettype <> 'pg_catalog.event_trigger'::pg_catalog.regtype
               AND (NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                                 WHERE d.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass
                                   AND d.objid = p.oid AND d.deptype = 'e')
                    OR EXISTS (SELECT 1 FROM pg_catalog.pg_init_privs ip
                                WHERE ip.classoid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND ip.objoid = p.oid
                                  AND ip.objsubid = 0 AND ip.privtype = 'e'
                                  AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(ip.initprivs) ia
                                                   WHERE ia.grantee = 0 AND ia.privilege_type = 'EXECUTE')
                                  AND EXISTS (SELECT 1 FROM pg_catalog.aclexplode(p.proacl) a
                                               WHERE p.proacl IS NOT NULL AND a.privilege_type = 'EXECUTE'
                                                 AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(ip.initprivs) ia
                                                                  WHERE ia.grantee = a.grantee
                                                                    AND ia.privilege_type = 'EXECUTE'))))
        ), trig_roles(oid) AS MATERIALIZED (
            SELECT r.oid FROM pg_catalog.pg_roles r
             WHERE EXISTS (SELECT 1 FROM sd WHERE sd.is_trigger)
               AND {trigger_attachable_by("r.oid")}
        ), tainted(oid) AS (
            SELECT o.oid FROM pg_catalog.pg_roles o
             WHERE o.rolsuper OR o.rolname = ANY (%(broad)s)
                OR EXISTS (SELECT 1 FROM pg_catalog.unnest(%(bound)s::pg_catalog.oid[]) AS b(rel)
                    WHERE pg_catalog.has_any_column_privilege(o.oid, b.rel, 'SELECT, INSERT, UPDATE, REFERENCES')
                       OR pg_catalog.has_table_privilege(o.oid, b.rel, 'DELETE, TRUNCATE, TRIGGER'))
                OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles cr
                            WHERE cr.rolname = ANY (%(cage)s) AND pg_catalog.pg_has_role(o.oid, cr.oid, 'MEMBER WITH ADMIN OPTION'))
            UNION
            SELECT r.oid
              FROM tainted t
             CROSS JOIN pg_catalog.pg_roles r
             WHERE NOT r.rolsuper
               AND (pg_catalog.pg_has_role(r.oid, t.oid, 'USAGE')
                 OR pg_catalog.pg_has_role(r.oid, t.oid, 'SET')
                 OR pg_catalog.pg_has_role(r.oid, t.oid, 'MEMBER WITH ADMIN OPTION')
                 OR EXISTS (SELECT 1 FROM sd p WHERE p.proowner = t.oid AND {runnable_by("r.oid")}))
        )
        SELECT ex.rolname, p.sig, o.rolname, p.is_trigger
          FROM sd p
          JOIN pg_catalog.pg_roles o ON o.oid = p.proowner
          JOIN pg_catalog.pg_roles ex ON ex.rolname = ANY (%(callers)s)
         WHERE p.proowner IN (SELECT t.oid FROM tainted t) AND {runnable_by("ex.oid")}
         ORDER BY 1, 2
        """,
        {"callers": callers, "broad": broad, "cage": sorted(ctx.roles.all),
         "bound": sorted(set(ctx.bound_oid_by_tkey.values()) | set(ctx.ledger_oids) | extra_oids)},
    ).fetchall():
        fix = ("REVOKE EXECUTE ... FROM PUBLIC (and from the login): existing triggers keep firing; REVOKE TEMPORARY ON "
               "DATABASE ... FROM PUBLIC also closes the temporary-table route" if is_trigger
               else "REVOKE EXECUTE ... FROM PUBLIC (and from the login)")
        ctx.fail("FOREIGN_SECDEF_CALLABLE",
                 f"{caller} can {'attach a trigger running' if is_trigger else 'execute'} SECURITY DEFINER "
                 f"routine {sig} owned by {owner}, a superuser, a role with privileges on a bound/phantom table, the projection "
                 "journal, a cage ledger table or a view over one, a holder of a broad predefined role or of ADMIN "
                 "OPTION on a cage role, a role that can run another such SECURITY DEFINER routine, or a member with "
                 "USAGE, SET or ADMIN OPTION of such a role (transitively); " + fix)


def _check_cage_role_foreign_privileges(ctx: _CheckCtx) -> None:
    """Every ACL entry naming a cage role outside cage schemas must be compiled (pg_shdepend deptype 'a').

    Allowed: each reader's USAGE on its bound tables' schemas (its column SELECT is verified exactly above) and on its
    contract columns' pinned enum types, CONNECT / TEMPORARY on databases (hardened installs revoke them from PUBLIC). Everything else in this database or the
    shared catalogs -- EXECUTE on app routines, USAGE/CREATE on app schemas, types, languages, foreign servers, large
    objects, tablespaces, CREATE on a database, parameter privileges -- is a FAIL. Grants inside other databases are
    out of scope (a same-cluster clone/restore legitimately carries the cage's grants; their catalogs are unreadable).
    """
    roles = ctx.roles
    reader_schemas: dict[str, set[str]] = {}
    reader_enum_types: dict[str, set[int]] = {}
    for bt in ctx.compiled["bound_tables"].values():
        reader_schemas.setdefault(bt["reader_role"], set()).add(bt["schema"])
        for ec in (bt.get("enum_cols") or {}).values():
            if not isinstance(ec, dict):
                continue
            if ctx.portable_lock and ctx.phantom and ec.get("schema") and ec.get("name"):
                trow = ctx.conn.execute(
                    "SELECT t.oid FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace "
                    "WHERE n.nspname = %s AND t.typname = %s AND t.typtype = 'e'",
                    (str(ec["schema"]), str(ec["name"])),
                ).fetchone()
                if trow is not None:
                    reader_enum_types.setdefault(bt["reader_role"], set()).add(int(trow[0]))
            elif isinstance(ec.get("oid"), int):
                reader_enum_types.setdefault(bt["reader_role"], set()).add(int(ec["oid"]))
    phantom_schemas: dict[str, set[str]] = {}
    phantom_types: set[int] = set()
    if ctx.phantom and ctx.spec.phantom is not None:
        ph_spec = ctx.spec.phantom
        for tkey, pt in ph_spec.tables.items():
            rep = roles.phantom_replay_role(tkey)
            table_logins = [
                roles.phantom_login_role(lk)
                for lk, ls in sorted(ph_spec.logins.items())
                if tkey in ls.tables
            ]
            phantom_schemas.setdefault(rep, set()).add(pt.schema)
            for pl in table_logins:
                phantom_schemas.setdefault(pl, set()).add(pt.schema)
            # Neon P1-2: derive schema & custom-type exemptions strictly from live-introspected catalog!
            live_pc = ctx.live_phantom_catalog
            if live_pc is not None and tkey in live_pc.tables:
                tc_meta = live_pc.tables[tkey]
                for c in tc_meta.columns:
                    if c.owned_sequence is not None:
                        phantom_schemas.setdefault(rep, set()).add(c.owned_sequence[0])
                        if "insert" in pt.allow_ops and ph_spec.side_effects.sequences == "allow_gaps":
                            for pl in table_logins:
                                phantom_schemas.setdefault(pl, set()).add(c.owned_sequence[0])
        if ctx.live_phantom_catalog is not None:
            # Sol P1-3 + Neon P1-2: resolve custom types strictly from live-introspected (nspname, typname).
            phantom_types = {int(oid) for oid in ctx.live_phantom_catalog.admitted_type_oids if int(oid) < 16384}
            for tnsp, tname in ctx.live_phantom_catalog.admitted_type_names:
                trow = ctx.conn.execute(
                    "SELECT t.oid FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace "
                    "WHERE n.nspname = %s AND t.typname = %s",
                    (tnsp, tname),
                ).fetchone()
                if trow is not None:
                    phantom_types.add(int(trow[0]))
    for (cr, scope, cls_name, objid, label, nsp, db_privs) in ctx.conn.execute(
        """
        WITH cur AS (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database())
        SELECT DISTINCT r.rolname,
               CASE WHEN sd.dbid = 0 THEN 'shared' ELSE 'local' END,
               sd.classid::pg_catalog.regclass::pg_catalog.text, sd.objid::pg_catalog.int8,
               CASE
                 WHEN sd.dbid = 0 THEN COALESCE(
                   (SELECT 'database ' || d.datname FROM pg_catalog.pg_database d
                     WHERE sd.classid = 'pg_catalog.pg_database'::pg_catalog.regclass AND d.oid = sd.objid),
                   (SELECT 'tablespace ' || t.spcname FROM pg_catalog.pg_tablespace t
                     WHERE sd.classid = 'pg_catalog.pg_tablespace'::pg_catalog.regclass AND t.oid = sd.objid),
                   (SELECT 'parameter ' || p.parname FROM pg_catalog.pg_parameter_acl p
                     WHERE sd.classid = 'pg_catalog.pg_parameter_acl'::pg_catalog.regclass AND p.oid = sd.objid),
                   sd.objid::pg_catalog.text)
                 ELSE COALESCE(
                   (SELECT 'schema ' || n.nspname FROM pg_catalog.pg_namespace n
                     WHERE sd.classid = 'pg_catalog.pg_namespace'::pg_catalog.regclass AND n.oid = sd.objid),
                   (SELECT 'routine ' || p.oid::pg_catalog.regprocedure::pg_catalog.text FROM pg_catalog.pg_proc p
                     WHERE sd.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND p.oid = sd.objid),
                   (SELECT 'type ' || t.oid::pg_catalog.regtype::pg_catalog.text FROM pg_catalog.pg_type t
                     WHERE sd.classid = 'pg_catalog.pg_type'::pg_catalog.regclass AND t.oid = sd.objid),
                   (SELECT 'relation ' || n.nspname || '.' || c.relname FROM pg_catalog.pg_class c
                      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                     WHERE sd.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND c.oid = sd.objid),
                   sd.objid::pg_catalog.text)
               END,
               CASE WHEN sd.dbid = (SELECT oid FROM cur) THEN COALESCE(
                   (SELECT n.nspname FROM pg_catalog.pg_namespace n
                     WHERE sd.classid = 'pg_catalog.pg_namespace'::pg_catalog.regclass AND n.oid = sd.objid),
                   (SELECT n.nspname FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                     WHERE sd.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND p.oid = sd.objid),
                   (SELECT n.nspname FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
                     WHERE sd.classid = 'pg_catalog.pg_type'::pg_catalog.regclass AND t.oid = sd.objid),
                   (SELECT n.nspname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                     WHERE sd.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND c.oid = sd.objid)) END,
               CASE WHEN sd.dbid = 0 AND sd.classid = 'pg_catalog.pg_database'::pg_catalog.regclass THEN ARRAY(
                   SELECT a.privilege_type FROM pg_catalog.pg_database d, LATERAL pg_catalog.aclexplode(d.datacl) a
                    WHERE d.oid = sd.objid AND d.datacl IS NOT NULL AND a.grantee = r.oid) END
          FROM pg_catalog.pg_shdepend sd
          JOIN pg_catalog.pg_roles r ON r.oid = sd.refobjid
         WHERE sd.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass AND sd.deptype = 'a'
           AND sd.dbid IN (0, (SELECT oid FROM cur))
           AND r.rolname = ANY (%s)
         ORDER BY 1, 2, 3, 4
        """,
        (list(roles.all),),
    ).fetchall():
        if scope == "local":
            if cls_name == "pg_default_acl":
                continue  # UNEXPECTED_DEFAULT_ACL
            if cls_name == "pg_class" and nsp not in ("pg_catalog", "information_schema") and not (
                    nsp or "").startswith("pg_toast"):
                continue  # user relations: D1 isolation / exact ledger ACLs (W13 AB-3a: system catalogs fall through)
            if nsp in _CAGE_SCHEMAS:
                continue  # exact cage-schema ACLs are verified by the routine/schema checks
            if cls_name == "pg_namespace" and nsp in reader_schemas.get(cr, set()):
                continue  # compiled: reader USAGE on its bound table's schema
            if cls_name == "pg_namespace" and nsp in phantom_schemas.get(cr, set()):
                continue  # compiled: phantom replay/login USAGE on declared phantom table's schema
            if cls_name == "pg_type" and int(objid) in reader_enum_types.get(cr, set()):
                continue  # hardened apps may grant the reader USAGE on its own contract columns' enum types
            if cls_name == "pg_type" and ctx.phantom and int(objid) in phantom_types and (
                cr in roles.phantom_replay_roles or cr in roles.phantom_login_roles
            ):
                # Neon P2-2: refuse USAGE WITH GRANT OPTION even on admitted phantom custom types!
                has_tgo = bool(ctx.conn.execute(
                    "SELECT pg_catalog.has_type_privilege(%s, %s::pg_catalog.oid, 'USAGE WITH GRANT OPTION')",
                    (cr, int(objid)),
                ).fetchone()[0])
                if not has_tgo:
                    continue  # hardened apps may grant plain USAGE on admitted phantom custom types
            if (
                cls_name == "pg_proc"
                and ctx.phantom
                and cr == roles.phantom_fn
                and label in (
                    "routine pg_logical_emit_message(boolean,text,text,boolean)",
                    "routine pg_logical_emit_message(boolean,text,text)",
                    "routine pg_try_advisory_lock_shared(integer,integer)",
                    "routine pg_advisory_unlock_shared(integer,integer)",
                )
            ):
                # Neon P2-3: refuse EXECUTE WITH GRANT OPTION on S4-exempted pg_proc grants!
                has_pgo = bool(ctx.conn.execute(
                    "SELECT pg_catalog.has_function_privilege(%s, %s::pg_catalog.oid, 'EXECUTE WITH GRANT OPTION')",
                    (cr, int(objid)),
                ).fetchone()[0])
                if not has_pgo:
                    continue  # S4 superuser hardening grants refusal WAL emit & shared advisory dedup ONLY to phantom_fn
            if (
                cls_name == "pg_proc"
                and ctx.phantom
                and cr == roles.owner
                and label == "routine pg_sleep(double precision)"
            ):
                # Opus P2-2 + Neon P2-3: S4 grants non-grantable pg_sleep back to cage owner for coord_lock retries
                has_pgo = bool(ctx.conn.execute(
                    "SELECT pg_catalog.has_function_privilege(%s, %s::pg_catalog.oid, 'EXECUTE WITH GRANT OPTION')",
                    (cr, int(objid)),
                ).fetchone()[0])
                if not has_pgo:
                    continue
            if (
                cls_name == "pg_proc"
                and ctx.phantom
                and roles.phantom_reaper
                and cr == roles.phantom_reaper_role
                and label in ("routine pg_terminate_backend(integer,bigint)", "routine pg_cancel_backend(integer)")
            ):
                has_pgo = bool(ctx.conn.execute(
                    "SELECT pg_catalog.has_function_privilege(%s, %s::pg_catalog.oid, 'EXECUTE WITH GRANT OPTION')",
                    (cr, int(objid)),
                ).fetchone()[0])
                if not has_pgo:
                    continue  # S4 superuser hardening grants backend termination ONLY to phantom_reaper_role
            ctx.fail("CAGE_ROLE_FOREIGN_PRIVILEGE", f"cage role {cr} holds an uncompiled privilege on {label}")
        else:
            if cls_name == "pg_database" and not (set(db_privs or ()) - {"CONNECT", "TEMPORARY"}):
                continue
            ctx.fail("CAGE_ROLE_FOREIGN_PRIVILEGE", f"cage role {cr} holds a privilege on {label}"
                     + (f" ({sorted(db_privs)})" if db_privs else ""))


def _v7_check_gucs_and_parameters(ctx: _CheckCtx) -> None:
    """Unconditional session_replication_role / row_security posture, parameter ACLs, token log hygiene, GUC drift."""
    conn, roles, spec = ctx.conn, ctx.roles, ctx.spec
    for name, value, source in conn.execute(
        "SELECT name, setting, source FROM pg_catalog.pg_settings WHERE name = ANY (%s) ORDER BY 1", (list(_GUARDED_PARAMETERS),)
    ).fetchall():
        if name == "session_replication_role" and value != "origin":
            ctx.fail("SESSION_REPLICATION_ROLE_NOT_ORIGIN",
                     f"effective session_replication_role={value!r}: FK RI triggers (ledger + journal bijection) do not fire")
        elif name == "row_security" and value != "on":
            ctx.fail("ROW_SECURITY_DISABLED", f"effective row_security={value!r} (must be 'on')")
        if source in ("client", "session", "interactive", "user", "database user"):
            # Opus B-3 / Sol B8 / W5 Neon B-04: this connection (or the checking role's own default) overrides the very
            # server value it is meant to attest.
            ctx.incomplete("GUARDED_SETTING_UNVERIFIABLE",
                           f"{name} is set by the checking connection itself (source={source}), which masks the server "
                           "value; run the check without PGOPTIONS / connection options for it")

    # Role / database / global defaults (ALTER ROLE|DATABASE ... SET): every database default, every non-superuser
    # role, and the cage / projector / journal-owner / bound-table-owner roles even when they are superusers. A role
    # default on a cage, projector or journal-owner role (the auditor included) is refused whatever its value: an
    # auditor-scoped 'origin' would hide a server-wide 'replica' from the check (Opus B-3).
    strict = set(roles.all) | set(roles.projectors) | ({ctx.journal.owner} if ctx.journal is not None else set())
    bound_owners = {t.owner for t in spec.tables.values()}
    if ctx.phantom and spec.phantom is not None:
        bound_owners |= {t.owner for t in spec.phantom.tables.values()}
    for label, setting, pinned in conn.execute(
        """
        SELECT CASE WHEN drs.setrole = 0 AND drs.setdatabase = 0 THEN '<all-roles>'
                    WHEN drs.setrole = 0 THEN '<database-default>'
                    ELSE COALESCE(r.rolname, drs.setrole::pg_catalog.text) END,
               s, COALESCE(r.rolname = ANY (%(strict)s), false)
          FROM pg_catalog.pg_db_role_setting drs
          LEFT JOIN pg_catalog.pg_roles r ON r.oid = drs.setrole
          CROSS JOIN LATERAL pg_catalog.unnest(drs.setconfig) AS s
         WHERE drs.setdatabase IN (0, (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database()))
           AND (drs.setrole = 0 OR NOT COALESCE(r.rolsuper, false) OR r.rolname = ANY (%(watch)s))
           AND pg_catalog.lower(pg_catalog.btrim(pg_catalog.split_part(s, '=', 1))) IN ('session_replication_role', 'row_security')
         ORDER BY 1, 2
        """,
        {"strict": sorted(strict), "watch": sorted(strict | bound_owners)},
    ).fetchall():
        name, _, value = setting.partition("=")
        value = value.strip().strip("'\"").lower()
        if pinned:
            ctx.fail("GUARDED_SETTING_ROLE_DEFAULT",
                     f"cage/projector/journal-owner role {label} has a role-level default {setting!r} (any value masks or "
                     "overrides the server posture)")
        elif name.strip().lower() == "session_replication_role":
            if value != "origin":
                ctx.fail("SESSION_REPLICATION_ROLE_GRANTED", f"{label} has non-origin default setting {setting!r}")
        elif value not in ("on", "true", "yes", "1"):
            ctx.fail("ROW_SECURITY_DISABLED", f"{label} has default setting {setting!r}")

    # SET / ALTER SYSTEM on the guarded parameters (pg_parameter_acl via has_parameter_privilege, readable by the
    # plain auditor; pg_file_settings is not). A pending ALTER SYSTEM is invisible until reload, so the ACL itself is
    # the attestable fact. Cage roles, projectors, the journal owner, non-superuser bound-table owners and PUBLIC
    # may never hold it; anyone else must be the pinned installer / role_creator or a declared platform admin.
    # W13 AB-3b: beyond the guarded ones, PUBLIC ALTER SYSTEM on any parameter, or PUBLIC SET on one a plain user
    # cannot already SET (a placeholder or unknown one counts as privileged), is a FAIL too.
    public_privs = {
        (p, pr) for p, pr in conn.execute(
            """
            SELECT p.parname, a.privilege_type
              FROM pg_catalog.pg_parameter_acl p CROSS JOIN LATERAL pg_catalog.aclexplode(p.paracl) a
              LEFT JOIN pg_catalog.pg_settings s ON s.name = p.parname
             WHERE a.grantee = 0 AND (p.parname = ANY (%s) OR a.privilege_type = 'ALTER SYSTEM'
                                      OR COALESCE(s.context, 'superuser') <> 'user')
            """,
            (list(_GUARDED_PARAMETERS),),
        ).fetchall()
    }
    for param, priv in sorted(public_privs):
        if param not in _GUARDED_PARAMETERS:
            ctx.fail("CAGE_ROLE_FOREIGN_PRIVILEGE",
                     f"PUBLIC holds {priv} on parameter {param} (every cage login inherits it)")
            continue
        code = "SESSION_REPLICATION_ROLE_GRANTED" if param == "session_replication_role" else "ROW_SECURITY_PARAMETER_GRANTED"
        ctx.fail(code, f"PUBLIC holds {priv} on parameter {param}")
    params = {"params": list(_GUARDED_PARAMETERS), "pa": list(spec.platform_admin_roles),
              "strict": sorted(strict), "adjacent": sorted(strict | bound_owners)}
    for rname, param, priv, rsuper, platform_admin in conn.execute(
        f"""
        WITH params(p) AS (SELECT pg_catalog.unnest(%(params)s::pg_catalog.text[])),
             privs(pr) AS (VALUES ('SET'), ('ALTER SYSTEM'))
        SELECT r.rolname, params.p, privs.pr, r.rolsuper, {_PLATFORM_ADMIN_SQL.format(x='r')}
          FROM pg_catalog.pg_roles r CROSS JOIN params CROSS JOIN privs
         WHERE (NOT r.rolsuper OR r.rolname = ANY (%(strict)s))
           AND pg_catalog.has_parameter_privilege(r.oid, params.p, privs.pr)
         ORDER BY 1, 2, 3
        """,
        params,
    ).fetchall():
        always = rname in strict or (rname in bound_owners and not rsuper)
        if not always and (rname in ctx.tcb_roles or platform_admin or (param, priv) in public_privs):
            continue
        code = "SESSION_REPLICATION_ROLE_GRANTED" if param == "session_replication_role" else "ROW_SECURITY_PARAMETER_GRANTED"
        who = "cage/projector/journal-owner/bound-owner role" if always else "non-TCB role"
        ctx.fail(code, f"{rname} can {priv} parameter {param} directly or through role membership ({who})")
    # has_parameter_privilege follows INHERIT only (Fable B-01 / Neon P0-2 / Sol B7; W5 Neon B-01 / Sol B-5 / Opus B-1 /
    # Fable B-03). ANY membership chain into a superuser (INHERIT gives it owner rights on the builtins, SET or ADMIN
    # the role itself) is reach; a non-superuser privilege holder is reached through SET edges and ADMIN grants
    # (a role holding ADMIN on another can grant itself SET on it), from every non-superuser. A declared platform admin
    # or a TCB role may hold that reach; a cage-adjacent role never.
    for member, via, via_super, via_params, adjacent, platform_admin in conn.execute(
        f"""
        WITH RECURSIVE params(p) AS (SELECT pg_catalog.unnest(%(params)s::pg_catalog.text[])),
             privs(pr) AS (VALUES ('SET'), ('ALTER SYSTEM')),
             reach(x, r) AS (
               SELECT oid, oid FROM pg_catalog.pg_roles WHERE NOT rolsuper
               UNION
               SELECT reach.x, m.roleid
                 FROM reach
                 JOIN pg_catalog.pg_auth_members m
                   ON (m.member = reach.r AND m.set_option)
                   OR (m.admin_option AND pg_catalog.pg_has_role(reach.r, m.roleid, 'USAGE WITH ADMIN OPTION'))
                 JOIN pg_catalog.pg_roles t ON t.oid = m.roleid AND NOT t.rolsuper
             ),
             cand(x, g) AS (
               SELECT x.oid, g.oid FROM pg_catalog.pg_roles x JOIN pg_catalog.pg_roles g ON g.rolsuper
                WHERE NOT x.rolsuper AND pg_catalog.pg_has_role(x.oid, g.oid, 'MEMBER')
               UNION ALL
               SELECT reach.x, reach.r FROM reach
                WHERE reach.r <> reach.x AND EXISTS (SELECT 1 FROM params CROSS JOIN privs
                                                     WHERE pg_catalog.has_parameter_privilege(reach.r, params.p, privs.pr))
             )
        SELECT x.rolname, g.rolname, g.rolsuper,
               ARRAY(SELECT DISTINCT params.p FROM params CROSS JOIN privs
                      WHERE pg_catalog.has_parameter_privilege(g.oid, params.p, privs.pr) ORDER BY 1),
               x.rolname = ANY (%(adjacent)s), {_PLATFORM_ADMIN_SQL.format(x='x')}
          FROM cand
          JOIN pg_catalog.pg_roles x ON x.oid = cand.x
          JOIN pg_catalog.pg_roles g ON g.oid = cand.g
         ORDER BY 1, 2
        """,
        params,
    ).fetchall():
        if not adjacent and (member in ctx.tcb_roles or platform_admin):
            continue
        srr = via_super or "session_replication_role" in via_params
        ctx.fail("SESSION_REPLICATION_ROLE_GRANTED" if srr else "ROW_SECURITY_PARAMETER_GRANTED",
                 f"{member} can act as {via} (membership into a superuser, or SET / ADMIN reach), which "
                 + ("is a superuser" if via_super else f"holds SET/ALTER SYSTEM on {', '.join(via_params)}"))

    # W5 (Fable B-04): an enabled event trigger whose function a non-superuser owns (and so can rewrite) runs that
    # role's code in cage and auditor sessions (`login` at connect, DDL events on any DDL), on primaries and standbys.
    for (label,) in conn.execute(
        "SELECT e.evtname || ' (' || e.evtevent || ') -> ' || p.oid::pg_catalog.regprocedure::pg_catalog.text "
        "FROM pg_catalog.pg_event_trigger e JOIN pg_catalog.pg_proc p ON p.oid = e.evtfoid "
        "JOIN pg_catalog.pg_roles o ON o.oid = p.proowner WHERE e.evtenabled <> 'D' AND NOT o.rolsuper ORDER BY 1"
    ).fetchall():
        ctx.fail("UNTRUSTED_EVENT_TRIGGER", f"enabled event trigger {label} runs a function a non-superuser owns")

    _check_token_log_hygiene(ctx)
    _check_exec_self_signal(ctx)

    env = ctx.cur_env
    if ctx.capture or env is None:
        return
    env_lock = ctx.env_lock or {}
    if env["event_triggers"] != env_lock["event_triggers"]:
        ctx.fail("EVENT_TRIGGER_DRIFT", "event triggers or bound functions drifted from lock")
    if env["role_settings"] != env_lock["role_settings"]:
        ctx.fail("ROLE_SETTING_DRIFT", "role GUC settings drifted from lock")
    if env["db_settings"] != env_lock["db_settings"]:
        ctx.fail("DB_SETTING_DRIFT", f"database-wide GUCs drifted: {env['db_settings']} != {env_lock['db_settings']}")
    if env["builtin_routines_sha256"] != env_lock["builtin_routines_sha256"]:
        ctx.fail("UNTRUSTED_PG_CATALOG_OBJECT", "a builtin pg_catalog routine was rewritten in place since the lock was "
                 "captured (digest of oid / language / body / SECURITY DEFINER / SET drifted, Fable B-02)")


def _logs_parameters(value: str | None) -> bool:
    """`log_parameter_max_length[_on_error]` logs bind parameters unless it is exactly 0."""
    if value is None:
        return False
    m = re.match(r"\s*(-?\d+)", value)
    return m is None or int(m.group(1)) != 0


def _check_token_log_hygiene(ctx: _CheckCtx) -> None:
    """WARN when bearer tokens passed as bind parameters can land in the server log (restored W1 hygiene check)."""
    issues: list[str] = []
    lpml, lpml_err, pga_param = ctx.conn.execute(
        "SELECT pg_catalog.current_setting('log_parameter_max_length', true), "
        "pg_catalog.current_setting('log_parameter_max_length_on_error', true), "
        "pg_catalog.current_setting('pgaudit.log_parameter', true)"
    ).fetchone()
    if _logs_parameters(lpml):
        issues.append(f"log_parameter_max_length={lpml}")
    if _logs_parameters(lpml_err):
        issues.append(f"log_parameter_max_length_on_error={lpml_err}")
    if pga_param is not None and pga_param.strip().lower() in ("on", "true", "yes", "1"):
        issues.append(f"pgaudit.log_parameter={pga_param}")
    for label, setting in ctx.conn.execute(
        """
        SELECT CASE WHEN drs.setrole = 0 THEN '<database-default>' ELSE r.rolname END, s
          FROM pg_catalog.pg_db_role_setting drs
          LEFT JOIN pg_catalog.pg_roles r ON r.oid = drs.setrole
          CROSS JOIN LATERAL pg_catalog.unnest(drs.setconfig) AS s
         WHERE drs.setdatabase IN (0, (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database()))
           AND (drs.setrole = 0 OR r.rolname = ANY (%s))
           AND pg_catalog.lower(pg_catalog.btrim(pg_catalog.split_part(s, '=', 1)))
               IN ('log_parameter_max_length', 'log_parameter_max_length_on_error', 'pgaudit.log_parameter')
         ORDER BY 1, 2
        """,
        (list(ctx.roles.logins),),
    ).fetchall():
        name, _, value = setting.partition("=")
        if name.strip().lower() == "pgaudit.log_parameter":
            if value.strip().strip("'\"").lower() in ("on", "true", "yes", "1"):
                issues.append(f"{label}: {setting}")
        elif _logs_parameters(value.strip().strip("'\"")):
            issues.append(f"{label}: {setting}")
    if issues:
        ctx.warn("TOKEN_LOG_HYGIENE",
                 "grant tokens are sent as bind parameters and may be written to the server log ("
                 + "; ".join(issues) + "); set log_parameter_max_length = 0 and log_parameter_max_length_on_error = 0"
                 " (and pgaudit.log_parameter = off)", {"issues": issues})


_SELF_SIGNAL_FNS = ("pg_catalog.pg_terminate_backend(integer, bigint)", "pg_catalog.pg_cancel_backend(integer)")


def _check_exec_self_signal(ctx: _CheckCtx) -> None:
    """WARN when the shared `<prefix>_exec` login may signal its own backends (PostgreSQL's PUBLIC default), so a
    leaked password with no grant token can terminate or cancel every other tenant's agent session (W9R6-A-Fable A-1).
    Reported, never fixed in place: revoking from PUBLIC on `pg_catalog` needs a superuser and affects every role."""
    exposed = [fn for fn in _SELF_SIGNAL_FNS if ctx.conn.execute(
        "SELECT pg_catalog.has_function_privilege(%s, %s::pg_catalog.regprocedure, 'EXECUTE')", (ctx.roles.exec, fn)
    ).fetchone()[0]]
    if exposed:
        ctx.warn("EXEC_SELF_SIGNAL_EXPOSED",
                 f"{ctx.roles.exec} can execute {', '.join(exposed)}: without a grant token it can terminate or cancel "
                 "every other agent session of this cage; as a superuser run REVOKE EXECUTE ON FUNCTION "
                 + ", ".join(_SELF_SIGNAL_FNS) + " FROM PUBLIC (re-grant to roles that need it, e.g. pg_signal_backend)",
                 {"functions": exposed})


def _v7_check_live_override_max(ctx: _CheckCtx) -> None:
    """Live `tenant_limits` never exceeds a pool's declared `override_max` (W1-08 F-11 / B1-01 / Sol C12)."""
    bounded = {name: int(p.override_max) for name, p in ctx.spec.pools.items() if p.override_max is not None}
    if bounded:
        for tenant_id, pool, cap_units, cap_count, paused in ctx.conn.execute(
            """
            SELECT tl.tenant_id, tl.pool, tl.cap_units, tl.cap_count, tl.paused
              FROM ONLY pgcage.tenant_limits tl
             WHERE tl.pool = ANY (%s)
             ORDER BY 1, 2
            """,
            (sorted(bounded),),
        ).fetchall():
            omax = bounded[pool]
            if (cap_units is not None and int(cap_units) > omax) or (cap_count is not None and int(cap_count) > omax):
                ctx.fail("TENANT_LIMIT_EXCEEDS_OVERRIDE_MAX",
                         f"tenant_limits ({tenant_id!r}, {pool!r}) cap_units={cap_units} cap_count={cap_count} exceeds "
                         f"override_max={omax} (paused={bool(paused)})",
                         {"tenant_id": tenant_id, "pool": pool, "override_max": omax})
    if not ctx.capture and ctx.cur_env is not None:
        if ctx.cur_env["raised_tenant_limits"] != (ctx.env_lock or {})["raised_tenant_limits"]:
            ctx.fail("RAISED_TENANT_LIMIT_DRIFT", "raised or paused tenant_limits overrides drifted from lock")


def _v7_check_phantom(ctx: _CheckCtx) -> None:
    """Attest UNCOMMITTABLE (`[phantom]`, Mode B) catalog invariants, ENABLE ALWAYS triggers, RLS policies,
    least-privilege column/leaf ACLs, login OID binding, and S4 catalog hardening posture."""
    if not ctx.phantom or ctx.spec.phantom is None:
        return
    conn, roles, spec, ph = ctx.conn, ctx.roles, ctx.spec, ctx.spec.phantom

    # 1. Re-introspect live phantom tables (re-verifies built-in typoutput/typinput, zero user pg_cast to/from text,
    #    deterministic PK, zero leaf FKs/triggers, zero rules/inheritance/unprotected cascades, BEFORE-only triggers).
    try:
        live_pcat = introspect_phantom_tables(conn, spec, allow_existing_managed=True)
    except SpecError as exc:
        ctx.fail("PHANTOM_CATALOG_DRIFT", f"live phantom catalog validation failed: {exc}")
        live_pcat = None
    finally:
        conn.execute("SET LOCAL search_path = ''")
    ctx.live_phantom_catalog = live_pcat

    if live_pcat is not None and ctx.phantom_catalog is not None:
        def _strip_oids(payload: dict[str, Any]) -> dict[str, Any]:
            if not ctx.portable_lock:
                return payload
            out = json.loads(json.dumps(payload))
            for t in out.get("tables", {}).values():
                for c in t.get("columns", []):
                    c.pop("type_oid", None)
            return out

        if _strip_oids(live_pcat.digest_payload()) != _strip_oids(ctx.phantom_catalog.digest_payload()):
            ctx.fail("PHANTOM_CATALOG_DRIFT", "live phantom table catalog drifted from lock baseline")
        else:
            # Opus P2-4: also verify non-digest lock fields against live_pcat so no lock field is inert/unauthenticated!
            lock_pcat = ctx.phantom_catalog
            extra_drift = False
            if not ctx.portable_lock:
                if (
                    live_pcat.all_monitored_relids != lock_pcat.all_monitored_relids
                    or live_pcat.admitted_type_oids != lock_pcat.admitted_type_oids
                ):
                    extra_drift = True
            for tk, ltc in sorted(live_pcat.tables.items()):
                ktc = lock_pcat.tables.get(tk)
                if ktc is None:
                    extra_drift = True
                    break
                if (
                    ltc.leaf_relnames != ktc.leaf_relnames
                    or ltc.physical_leaf_relnames != ktc.physical_leaf_relnames
                    or ltc.nondef_sec_unique_cols != ktc.nondef_sec_unique_cols
                    or ltc.nondef_sec_unique_nnd != ktc.nondef_sec_unique_nnd
                    or ltc.has_self_nondef_fk != ktc.has_self_nondef_fk
                    or ltc.nondef_in_fk_cols != ktc.nondef_in_fk_cols
                    or ltc.nondef_out_fk_cols != ktc.nondef_out_fk_cols
                    or ltc.nondef_fk_children != ktc.nondef_fk_children
                    or [(c.name, c.attnum, c.typlen, c.generated, c.size_expr_kind, c.is_bytea, c.is_json_kind, c.is_bit) for c in ltc.columns]
                    != [(c.name, c.attnum, c.typlen, c.generated, c.size_expr_kind, c.is_bytea, c.is_json_kind, c.is_bit) for c in ktc.columns]
                ):
                    extra_drift = True
                    break
                if not ctx.portable_lock and (
                    ltc.relid != ktc.relid
                    or ltc.leaf_relids != ktc.leaf_relids
                    or [c.type_oid for c in ltc.columns] != [c.type_oid for c in ktc.columns]
                ):
                    extra_drift = True
                    break
            if extra_drift:
                ctx.fail("PHANTOM_CATALOG_DRIFT", "lock phantom_catalog metadata/OID fields drifted from live catalog")

    pcat = live_pcat or ctx.phantom_catalog
    if pcat is None:
        return

    # 2. Per-table ENABLE ALWAYS triggers, zero leaf privs, exact column/replay ACLs, and PERMISSIVE + RESTRICTIVE RLS.
    ph_logins = list(roles.phantom_login_roles)
    disallowed_tbl_privs = "TRUNCATE, REFERENCES, TRIGGER" + (
        ", MAINTAIN" if "MAINTAIN" in ctx.all_table_privs else ""
    )
    for tkey, tc in sorted(pcat.tables.items()):
        tbl = ph.tables[tkey]
        rel_oid = ctx.rel_oids.get((tc.schema, tc.table))
        if rel_oid is None:
            ctx.fail("PHANTOM_TABLE_MISSING", f"phantom table {tc.schema}.{tc.table} missing")
            continue

        # 2a. Exact 5 ENABLE ALWAYS pre-check + capture + truncate triggers on table root (tgtype, tgattr, tgqual IS NULL, transition tables, fn)
        want_trigs = {
            phantom_trigger_name(tkey, "pre"): ("A", "pgcage", f"_ph_pre_{tkey}", 30, "", True, None, None),
            phantom_trigger_name(tkey, "ins"): ("A", "pgcage", f"_ph_cap_{tkey}_ins", 4, "", True, None, "ph_new"),
            phantom_trigger_name(tkey, "upd"): ("A", "pgcage", f"_ph_cap_{tkey}_upd", 16, "", True, "ph_old", "ph_new"),
            phantom_trigger_name(tkey, "del"): ("A", "pgcage", f"_ph_cap_{tkey}_del", 8, "", True, "ph_old", None),
            phantom_trigger_name(tkey, "trn"): ("A", "pgcage", f"_ph_trunc_{tkey}", 34, "", True, None, None),
        }
        got_trigs = {
            r[0]: (str(r[1]), r[2], r[3], int(r[4]), str(r[5] or ""), bool(r[6]), r[7], r[8])
            for r in conn.execute(
                """
                SELECT t.tgname, t.tgenabled::pg_catalog.text, n.nspname, p.proname,
                       t.tgtype::pg_catalog.int4, t.tgattr::pg_catalog.text,
                       (t.tgqual IS NULL), t.tgoldtable::pg_catalog.text, t.tgnewtable::pg_catalog.text
                  FROM pg_catalog.pg_trigger t
                  JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
                  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                 WHERE t.tgrelid = %s AND NOT t.tgisinternal
                """,
                (rel_oid,),
            ).fetchall()
        }
        for tgname, exp_info in want_trigs.items():
            info = got_trigs.get(tgname)
            if info != exp_info:
                ctx.fail(
                    "PHANTOM_CAPTURE_TRIGGER_DRIFT",
                    f"{tkey}: required ENABLE ALWAYS trigger {tgname} drifted: got={info!r} != expected={exp_info!r}",
                )
        allowed_extra_trigs = set(tbl.allow_triggers)
        for extra_tg in sorted(set(got_trigs) - set(want_trigs) - allowed_extra_trigs):
            ctx.fail(
                "PHANTOM_CAPTURE_TRIGGER_DRIFT",
                f"{tkey}: undeclared trigger {extra_tg!r} found on phantom table",
            )

        # 2b. Zero privileges on any leaf partition for any phantom login
        child_leaf_oids = [oid for oid in tc.leaf_relids if oid != tc.relid]
        for leaf_oid, (lnsp, lname) in zip(child_leaf_oids, tc.leaf_relnames, strict=True):
            for pl in ph_logins:
                has_leaf = conn.execute(
                    "SELECT pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, %s) "
                    "OR pg_catalog.has_any_column_privilege(%s, %s::pg_catalog.oid, 'SELECT, INSERT, UPDATE, REFERENCES')",
                    (pl, leaf_oid, ctx.all_table_privs, pl, leaf_oid),
                ).fetchone()[0]
                if has_leaf:
                    ctx.fail("PHANTOM_LEAF_PRIVILEGE_LEAK", f"phantom login {pl} holds privilege on leaf partition {lnsp}.{lname}")

        # 2c. Exact per-login phantom privileges on root table (strictly honors ls.tables, readable/writable/upd_cols,
        #     excluded_generated_cols, zero TRUNCATE/REFERENCES/TRIGGER/MAINTAIN, zero WITH GRANT OPTION)
        table_logins = [
            roles.phantom_login_role(lk)
            for lk, ls in sorted(ph.logins.items())
            if tkey in ls.tables
        ]
        table_login_set = set(table_logins)
        readable_cols = {c.name for c in tc.columns if c.is_readable_by_phantom}
        ins_cols = {c.name for c in tc.columns if c.is_writable}
        upd_cols = {
            c.name for c in tc.columns
            if c.is_writable and not c.is_tenant and (tbl.allow_pk_update or not c.is_pk)
        }
        for pl in ph_logins:
            if pl not in table_login_set:
                has_unauth = conn.execute(
                    "SELECT pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, %s) "
                    "OR pg_catalog.has_any_column_privilege(%s, %s::pg_catalog.oid, 'SELECT, INSERT, UPDATE, REFERENCES')",
                    (pl, rel_oid, ctx.all_table_privs, pl, rel_oid),
                ).fetchone()[0]
                if has_unauth:
                    ctx.fail(
                        "PHANTOM_LOGIN_ACL_DRIFT",
                        f"{pl} holds privilege on {tkey} which is excluded from its [phantom.logins.<k>].tables",
                    )
                continue
            bad_tbl = conn.execute(
                "SELECT pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, %s) "
                "OR pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, 'SELECT WITH GRANT OPTION') "
                "OR pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, 'INSERT WITH GRANT OPTION') "
                "OR pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, 'UPDATE WITH GRANT OPTION') "
                "OR pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, 'DELETE WITH GRANT OPTION') "
                "OR pg_catalog.has_any_column_privilege(%s, %s::pg_catalog.oid, 'SELECT WITH GRANT OPTION') "
                "OR pg_catalog.has_any_column_privilege(%s, %s::pg_catalog.oid, 'INSERT WITH GRANT OPTION') "
                "OR pg_catalog.has_any_column_privilege(%s, %s::pg_catalog.oid, 'UPDATE WITH GRANT OPTION') "
                "OR pg_catalog.has_any_column_privilege(%s, %s::pg_catalog.oid, 'REFERENCES WITH GRANT OPTION')",
                (
                    pl, rel_oid, disallowed_tbl_privs,
                    pl, rel_oid, pl, rel_oid, pl, rel_oid, pl, rel_oid,
                    pl, rel_oid, pl, rel_oid, pl, rel_oid, pl, rel_oid,
                ),
            ).fetchone()[0]
            if bad_tbl:
                ctx.fail("PHANTOM_LOGIN_ACL_DRIFT", f"{pl} holds TRUNCATE/REFERENCES/TRIGGER/MAINTAIN or GRANT OPTION on {tkey}")
            has_del = conn.execute(
                "SELECT pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, 'DELETE')",
                (pl, rel_oid),
            ).fetchone()[0]
            if bool(has_del) != ("delete" in tbl.allow_ops):
                ctx.fail("PHANTOM_LOGIN_ACL_DRIFT", f"{pl} DELETE={has_del} on {tkey} != allow_ops={tbl.allow_ops}")
            for col in tc.columns:
                hs, hi, hu, hr = conn.execute(
                    "SELECT pg_catalog.has_column_privilege(%s, %s::pg_catalog.oid, %s, 'SELECT'), "
                    "pg_catalog.has_column_privilege(%s, %s::pg_catalog.oid, %s, 'INSERT'), "
                    "pg_catalog.has_column_privilege(%s, %s::pg_catalog.oid, %s, 'UPDATE'), "
                    "pg_catalog.has_column_privilege(%s, %s::pg_catalog.oid, %s, 'REFERENCES')",
                    (pl, rel_oid, col.name, pl, rel_oid, col.name, pl, rel_oid, col.name, pl, rel_oid, col.name),
                ).fetchone()
                want_s = col.name in readable_cols
                want_i = "insert" in tbl.allow_ops and col.name in ins_cols
                want_u = "update" in tbl.allow_ops and col.name in upd_cols
                if (bool(hs), bool(hi), bool(hu), bool(hr)) != (want_s, want_i, want_u, False):
                    ctx.fail(
                        "PHANTOM_LOGIN_ACL_DRIFT",
                        f"{pl} column privs on {tkey}.{col.name}={(hs, hi, hu, hr)} != {(want_s, want_i, want_u, False)}",
                    )
            for gcol in tc.excluded_generated_cols:
                has_gen = conn.execute(
                    "SELECT pg_catalog.has_column_privilege(%s, %s::pg_catalog.oid, %s, 'SELECT, INSERT, UPDATE, REFERENCES')",
                    (pl, rel_oid, gcol),
                ).fetchone()[0]
                if has_gen:
                    ctx.fail(
                        "PHANTOM_LOGIN_ACL_DRIFT",
                        f"{pl} holds privilege on excluded generated column {tkey}.{gcol}",
                    )

        # 2d. Exact per-table replay role privileges (zero MAINTAIN, zero column REFERENCES, zero table/column GRANT OPTION)
        rep = roles.phantom_replay_role(tkey)
        rep_ok, rep_bad = conn.execute(
            "SELECT pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, 'SELECT') "
            "AND pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, 'INSERT') "
            "AND pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, 'UPDATE') "
            "AND pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, 'DELETE'), "
            "pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, %s) "
            "OR pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, 'SELECT WITH GRANT OPTION') "
            "OR pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, 'INSERT WITH GRANT OPTION') "
            "OR pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, 'UPDATE WITH GRANT OPTION') "
            "OR pg_catalog.has_table_privilege(%s, %s::pg_catalog.oid, 'DELETE WITH GRANT OPTION') "
            "OR pg_catalog.has_any_column_privilege(%s, %s::pg_catalog.oid, 'REFERENCES') "
            "OR pg_catalog.has_any_column_privilege(%s, %s::pg_catalog.oid, 'SELECT WITH GRANT OPTION') "
            "OR pg_catalog.has_any_column_privilege(%s, %s::pg_catalog.oid, 'INSERT WITH GRANT OPTION') "
            "OR pg_catalog.has_any_column_privilege(%s, %s::pg_catalog.oid, 'UPDATE WITH GRANT OPTION') "
            "OR pg_catalog.has_any_column_privilege(%s, %s::pg_catalog.oid, 'REFERENCES WITH GRANT OPTION')",
            (
                rep, rel_oid, rep, rel_oid, rep, rel_oid, rep, rel_oid,
                rep, rel_oid, disallowed_tbl_privs,
                rep, rel_oid, rep, rel_oid, rep, rel_oid, rep, rel_oid,
                rep, rel_oid, rep, rel_oid, rep, rel_oid, rep, rel_oid, rep, rel_oid,
            ),
        ).fetchone()
        if not rep_ok or rep_bad:
            ctx.fail("PHANTOM_REPLAY_ACL_DRIFT", f"replay role {rep} table privileges drifted on {tkey}")

        # 2d-schema. Schema privilege & GRANT OPTION closure on table schema (Neon P0-1 + P2-02)
        schema_role_checks: list[tuple[str, bool]] = [(rep, True), *[(pl, pl in table_login_set) for pl in ph_logins]]
        for role_chk, must_have_usage in schema_role_checks:
            has_u, has_ugo, has_cr = conn.execute(
                "SELECT pg_catalog.has_schema_privilege(%s, %s, 'USAGE'), "
                "pg_catalog.has_schema_privilege(%s, %s, 'USAGE WITH GRANT OPTION'), "
                "pg_catalog.has_schema_privilege(%s, %s, 'CREATE')",
                (role_chk, tc.schema, role_chk, tc.schema, role_chk, tc.schema),
            ).fetchone()
            if (must_have_usage and not has_u) or has_ugo or has_cr:
                ctx.fail(
                    "PHANTOM_SCHEMA_ACL_DRIFT",
                    f"role {role_chk} schema privileges drifted on {tc.schema!r} "
                    f"(usage={has_u}, grant_opt={has_ugo}, create={has_cr})",
                )

        # 2d-seq. Exact owned sequence privilege attestation (Sol P1-02 / Neon P1-01: zero UPDATE, zero GRANT OPTION!)
        owned_seqs = sorted({c.owned_sequence for c in tc.columns if c.owned_sequence is not None})
        for s_nsp, s_name in owned_seqs:
            seq_row = conn.execute(
                """
                SELECT c.oid, pg_catalog.pg_get_userbyid(c.relowner)::pg_catalog.text
                  FROM pg_catalog.pg_class c
                  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = %s AND c.relname = %s AND c.relkind = 'S'
                """,
                (s_nsp, s_name),
            ).fetchone()
            if seq_row is None:
                ctx.fail("PHANTOM_SEQUENCE_ACL_DRIFT", f"{tkey}: owned sequence {s_nsp}.{s_name} missing")
                continue
            seq_oid, seq_owner = seq_row
            if seq_owner == rep or seq_owner in ph_logins:
                ctx.fail(
                    "PHANTOM_SEQUENCE_ACL_DRIFT",
                    f"{tkey}: owned sequence {s_nsp}.{s_name} is owned by cage/phantom role {seq_owner!r}",
                )
            rep_seq = conn.execute(
                "SELECT pg_catalog.has_sequence_privilege(%s, %s::pg_catalog.oid, 'USAGE'), "
                "pg_catalog.has_sequence_privilege(%s, %s::pg_catalog.oid, 'SELECT'), "
                "pg_catalog.has_sequence_privilege(%s, %s::pg_catalog.oid, 'UPDATE'), "
                "pg_catalog.has_sequence_privilege(%s, %s::pg_catalog.oid, 'USAGE WITH GRANT OPTION'), "
                "pg_catalog.has_sequence_privilege(%s, %s::pg_catalog.oid, 'SELECT WITH GRANT OPTION'), "
                "pg_catalog.has_sequence_privilege(%s, %s::pg_catalog.oid, 'UPDATE WITH GRANT OPTION')",
                (rep, seq_oid, rep, seq_oid, rep, seq_oid, rep, seq_oid, rep, seq_oid, rep, seq_oid),
            ).fetchone()
            if tuple(bool(x) for x in rep_seq) != (True, True, False, False, False, False):
                ctx.fail(
                    "PHANTOM_SEQUENCE_ACL_DRIFT",
                    f"{tkey}: replay role {rep} sequence privs drifted on {s_nsp}.{s_name}: {rep_seq!r}",
                )
            for pl in ph_logins:
                want_seq = (
                    pl in table_login_set
                    and "insert" in tbl.allow_ops
                    and ph.side_effects.sequences == "allow_gaps"
                )
                pl_seq = conn.execute(
                    "SELECT pg_catalog.has_sequence_privilege(%s, %s::pg_catalog.oid, 'USAGE'), "
                    "pg_catalog.has_sequence_privilege(%s, %s::pg_catalog.oid, 'SELECT'), "
                    "pg_catalog.has_sequence_privilege(%s, %s::pg_catalog.oid, 'UPDATE'), "
                    "pg_catalog.has_sequence_privilege(%s, %s::pg_catalog.oid, 'USAGE WITH GRANT OPTION'), "
                    "pg_catalog.has_sequence_privilege(%s, %s::pg_catalog.oid, 'SELECT WITH GRANT OPTION'), "
                    "pg_catalog.has_sequence_privilege(%s, %s::pg_catalog.oid, 'UPDATE WITH GRANT OPTION')",
                    (pl, seq_oid, pl, seq_oid, pl, seq_oid, pl, seq_oid, pl, seq_oid, pl, seq_oid),
                ).fetchone()
                exp_seq = (want_seq, want_seq, False, False, False, False)
                if tuple(bool(x) for x in pl_seq) != exp_seq:
                    ctx.fail(
                        "PHANTOM_SEQUENCE_ACL_DRIFT",
                        f"{tkey}: phantom login {pl} sequence privs on {s_nsp}.{s_name}={pl_seq!r} != {exp_seq!r}",
                    )
            if s_nsp != tc.schema:
                for role_chk in [rep, *ph_logins]:
                    has_ugo, has_cr = conn.execute(
                        "SELECT pg_catalog.has_schema_privilege(%s, %s, 'USAGE WITH GRANT OPTION'), "
                        "pg_catalog.has_schema_privilege(%s, %s, 'CREATE')",
                        (role_chk, s_nsp, role_chk, s_nsp),
                    ).fetchone()
                    if has_ugo or has_cr:
                        ctx.fail(
                            "PHANTOM_SCHEMA_ACL_DRIFT",
                            f"role {role_chk} holds unexpected GRANT OPTION or CREATE on sequence schema {s_nsp!r}",
                        )

        # 2e. RLS enforcement & exact deparsed policies (PERMISSIVE + RESTRICTIVE tenant isolation + zero extra policies!)
        rls_on, pols = _read_bound_table_rls(conn, tc.schema, tc.table)
        if tc.tenant_col is not None and not rls_on:
            ctx.fail(
                "PHANTOM_TENANT_RLS_DISABLED",
                f"{tkey}: tenant_column={tc.tenant_col!r} requires ENABLE ROW LEVEL SECURITY (cross-tenant reads exposed!)",
            )
        if rls_on:
            pol_by_name = {p["name"]: p for p in pols}
            rep_pol_name = roles.phantom_policy_name(tkey, "rep")
            perm_pol_name = roles.phantom_policy_name(tkey, "perm")
            rest_pol_name = roles.phantom_policy_name(tkey, "rest")
            rep_pol = pol_by_name.get(rep_pol_name)
            perm_pol = pol_by_name.get(perm_pol_name)
            rest_pol = pol_by_name.get(rest_pol_name)
            if (
                rep_pol is None
                or not rep_pol["permissive"]
                or set(rep_pol["roles"]) != {rep}
                or rep_pol["cmd"] != "*"
                or " ".join(str(rep_pol.get("qual") or "").split()) != "true"
                or " ".join(str(rep_pol.get("with_check") or "").split()) != "true"
            ):
                ctx.fail("PHANTOM_RLS_POLICY_DRIFT", f"{tkey}: missing/altered replay RLS policy for {rep}")
            if table_login_set:
                if tc.tenant_col is not None:
                    tcol = tc.tenant_col
                    q_tcol = conn.execute("SELECT pg_catalog.quote_ident(%s)", (tcol.name,)).fetchone()[0]
                    exp_preds = {
                        f"(textin({tcol.typoutput}({q_tcol})) = pgcage_api.phantom_tenant())",
                        f"(pg_catalog.textin(pg_catalog.{tcol.typoutput}({q_tcol})) = pgcage_api.phantom_tenant())",
                    }
                else:
                    exp_preds = {"true"}
                if (
                    perm_pol is None
                    or not perm_pol["permissive"]
                    or set(perm_pol["roles"]) != table_login_set
                    or perm_pol["cmd"] != "*"
                    or " ".join(str(perm_pol.get("qual") or "").split()) not in exp_preds
                    or " ".join(str(perm_pol.get("with_check") or "").split()) not in exp_preds
                ):
                    ctx.fail("PHANTOM_RLS_POLICY_DRIFT", f"{tkey}: missing/altered permissive phantom RLS policy")
                if tc.tenant_col is not None:
                    if (
                        rest_pol is None
                        or rest_pol["permissive"]
                        or set(rest_pol["roles"]) != table_login_set
                        or rest_pol["cmd"] != "*"
                        or " ".join(str(rest_pol.get("qual") or "").split()) not in exp_preds
                        or " ".join(str(rest_pol.get("with_check") or "").split()) not in exp_preds
                    ):
                        ctx.fail(
                            "PHANTOM_RLS_POLICY_DRIFT",
                            f"{tkey}: missing/altered RESTRICTIVE tenant isolation RLS policy for phantom logins",
                        )
            elif perm_pol is not None or rest_pol is not None:
                ctx.fail("PHANTOM_RLS_POLICY_DRIFT", f"{tkey}: unexpected phantom login RLS policy for table with zero logins")
            # Neon P1-02 + Opus P2-3: refuse ANY extra RLS policy targeting replay role or phantom logins directly,
            # ANY RESTRICTIVE TO PUBLIC policy, or ANY TO PUBLIC policy not pinned verbatim in the LOCK baseline!
            managed_pol_names = {rep_pol_name, perm_pol_name, rest_pol_name}
            direct_pol_targets = {rep, *ph_logins}
            lock_tc = (
                ctx.phantom_catalog.tables.get(tkey)
                if (ctx.phantom_catalog is not None and not ctx.capture)
                else tc
            )
            admitted_pub_map = {
                str(ap["name"]): (
                    str(ap["cmd"]),
                    " ".join(str(ap.get("qual") or "").split()),
                    " ".join(str(ap.get("with_check") or "").split()),
                )
                for ap in (lock_tc.admitted_public_policies if lock_tc is not None else ())
            }
            for p in pols:
                if p["name"] in managed_pol_names:
                    continue
                p_roles = set(p.get("roles") or ())
                hit_direct = sorted(p_roles & direct_pol_targets)
                if hit_direct:
                    ctx.fail(
                        "PHANTOM_RLS_POLICY_DRIFT",
                        f"{tkey}: extra RLS policy {p['name']!r} targets protected phantom/replay role(s) {hit_direct} "
                        "(can execute arbitrary policy SQL as replay role or widen phantom reads)",
                    )
                    continue
                if "PUBLIC" in p_roles:
                    cur_sig = (
                        str(p.get("cmd") or ""),
                        " ".join(str(p.get("qual") or "").split()),
                        " ".join(str(p.get("with_check") or "").split()),
                    )
                    if not p.get("permissive") or admitted_pub_map.get(str(p["name"])) != cur_sig:
                        ctx.fail(
                            "PHANTOM_RLS_POLICY_DRIFT",
                            f"{tkey}: unexpected or drifted TO PUBLIC RLS policy {p['name']!r} "
                            "(only install-time pinned builtin-safe PERMISSIVE TO PUBLIC policies are admitted)",
                        )

    # 3. Verify phantom_meta, phantom_logins (OID + name + tables parity), phantom_tables (all 16 cols), and runtime GUCs
    pm_row = conn.execute(
        "SELECT schema_version, topology, max_rows, max_capture_rows, max_diff_bytes, max_row_bytes, "
        "draft_ttl_seconds, approval_ttl_seconds, monitored_relids::pg_catalog.int8[] "
        "FROM ONLY pgcage.phantom_meta"
    ).fetchall()
    if len(pm_row) != 1:
        ctx.fail("PHANTOM_META_DRIFT", f"pgcage.phantom_meta must contain exactly 1 row (got {len(pm_row)})")
    else:
        sv, topo, mr, mcr, mdb, mrb, dt, at, mrels = pm_row[0]
        exp_mrels = sorted(pcat.all_monitored_relids)
        if (
            int(sv) != 1 or topo != ph.topology or int(mr) != ph.max_rows or int(mcr) != ph.max_capture_rows
            or int(mdb) != ph.max_diff_bytes or int(mrb) != ph.max_row_bytes
            or int(dt) != ph.draft_ttl_seconds or int(at) != ph.approval_ttl_seconds
            or sorted(int(x) for x in (mrels or [])) != exp_mrels
        ):
            ctx.fail("PHANTOM_META_DRIFT", "pgcage.phantom_meta disagrees with spec or live monitored relation OIDs")

    pl_rows = conn.execute(
        """
        SELECT pl.role_oid::pg_catalog.int8, pl.rolname::pg_catalog.text, pl.login_key, pl.actor, pl.on_behalf_of,
               pl.tenants, pl.tables, r.oid::pg_catalog.int8, r.rolname::pg_catalog.text
          FROM ONLY pgcage.phantom_logins pl
          LEFT JOIN pg_catalog.pg_roles r ON r.oid = pl.role_oid
         ORDER BY pl.login_key
        """
    ).fetchall()
    exp_logins = sorted(ph.logins.items())
    if len(pl_rows) != len(exp_logins):
        ctx.fail("PHANTOM_LOGIN_DRIFT", f"pgcage.phantom_logins count={len(pl_rows)} != spec {len(exp_logins)}")
    for (roid, rname, lkey, actor, obo, tenants, tables, live_oid, live_name), (ekey, espec) in zip(pl_rows, exp_logins, strict=False):
        exp_rname = roles.phantom_login_role(ekey)
        exp_tenants = list(espec.tenants) if espec.tenants else ["_"]
        exp_tables = list(espec.tables) if espec.tables else sorted(ph.tables.keys())
        if (
            lkey != ekey or rname != exp_rname or live_oid != roid or live_name != rname
            or actor != espec.actor or obo != espec.on_behalf_of
            or list(tenants) != exp_tenants or list(tables) != exp_tables
        ):
            ctx.fail(
                "PHANTOM_LOGIN_DRIFT",
                f"phantom_logins entry {lkey!r} drifted (rolname={rname!r}, live={live_name!r}, oid={roid}/{live_oid})",
            )

    pt_rows = {
        r[0]: r[1:]
        for r in conn.execute(
            "SELECT table_key, relid::pg_catalog.int8, schema_name, table_name, owner_role, replay_role, "
            "pk_constraint, pk_columns, tenant_column, allow_ops, allow_pk_update, allow_partitioned, "
            "volatile_columns, topo_rank, col_meta, leaf_relids::pg_catalog.int8[] "
            "FROM ONLY pgcage.phantom_tables"
        ).fetchall()
    }
    if set(pt_rows) != set(pcat.tables):
        ctx.fail("PHANTOM_TABLES_DRIFT", "pgcage.phantom_tables keys disagree with spec")
    else:
        for tkey, tc in sorted(pcat.tables.items()):
            tbl = ph.tables[tkey]
            (
                relid_db, sn, tn, own, rep, pkc, pk_cols, tcol_db, allow_ops,
                allow_pk_upd, allow_part, vol_cols, topo_rank, col_meta, leafs,
            ) = pt_rows[tkey]
            exp_leafs = sorted({tc.relid, *tc.leaf_relids})
            exp_col_meta = [c.to_meta() for c in tc.columns]
            if (
                int(relid_db) != tc.relid or sn != tc.schema or tn != tc.table or own != tc.owner
                or rep != roles.phantom_replay_role(tkey) or pkc != tc.pk_constraint
                or list(pk_cols or []) != list(tbl.key_columns)
                or tcol_db != tbl.tenant_column
                or list(allow_ops or []) != list(tbl.allow_ops)
                or bool(allow_pk_upd) != bool(tbl.allow_pk_update)
                or bool(allow_part) != bool(tbl.allow_partitioned)
                or list(vol_cols or []) != list(tbl.volatile)
                or int(topo_rank) != int(tc.topo_rank)
                or col_meta != exp_col_meta
                or sorted(int(x) for x in (leafs or [])) != exp_leafs
            ):
                ctx.fail("PHANTOM_TABLES_DRIFT", f"pgcage.phantom_tables row for {tkey!r} drifted from live catalog")

    # Verify track_counts is on (required by Layer-1 attempt budget) and fsync is on (Sol P0-03 durability posture)
    tc_val = conn.execute("SELECT setting FROM pg_catalog.pg_settings WHERE name = 'track_counts'").fetchone()
    if tc_val is None or str(tc_val[0]).lower() != "on":
        ctx.fail(
            "PHANTOM_TRACK_COUNTS_OFF",
            f"track_counts={tc_val[0] if tc_val else None!r} must be 'on' for phantom Layer-1 monotone attempt budgets",
        )
    fs_val = conn.execute("SELECT setting FROM pg_catalog.pg_settings WHERE name = 'fsync'").fetchone()
    if fs_val is not None and str(fs_val[0]).lower() != "on":
        ctx.fail(
            "PHANTOM_FSYNC_OFF",
            f"fsync={fs_val[0]!r} must be 'on' for durable commit and refusal WAL guarantees",
        )
    wl_val = conn.execute("SELECT setting FROM pg_catalog.pg_settings WHERE name = 'wal_level'").fetchone()
    if ph.topology == "self_hosted" and (wl_val is None or str(wl_val[0]).lower() != "logical"):
        ctx.warn(
            "PHANTOM_WAL_LEVEL_NOT_LOGICAL",
            f"wal_level={wl_val[0] if wl_val else None!r} is not 'logical' (logical WAL decoding of pgcage.refused receipts unavailable)",
        )

    # Positive attestation of enabled reaper capabilities (Sol P1-15: fail if stats/signaling grants missing!)
    if roles.phantom_reaper:
        rr = roles.phantom_reaper_role
        reaper_edges = {
            (rname, bool(inh), bool(st), bool(adm))
            for rname, inh, st, adm in conn.execute(
                """
                SELECT r.rolname::pg_catalog.text, am.inherit_option, am.set_option, am.admin_option
                  FROM pg_catalog.pg_auth_members am
                  JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
                  JOIN pg_catalog.pg_roles m ON m.oid = am.member
                 WHERE m.rolname = %s
                   AND r.rolname IN ('pg_signal_backend', 'pg_read_all_stats')
                """,
                (rr,),
            ).fetchall()
        }
        missing_reaper: list[str] = []
        for req_role in ("pg_signal_backend", "pg_read_all_stats"):
            if (req_role, True, False, False) not in reaper_edges:
                missing_reaper.append(f"membership:{req_role}(INHERIT TRUE, SET FALSE, ADMIN FALSE)")
        for req_fn in ("pg_catalog.pg_terminate_backend(integer,bigint)", "pg_catalog.pg_cancel_backend(integer)"):
            if conn.execute("SELECT pg_catalog.to_regprocedure(%s) IS NOT NULL", (req_fn,)).fetchone()[0]:
                can_ex = bool(conn.execute(
                    "SELECT pg_catalog.has_function_privilege(%s, %s::pg_catalog.regprocedure, 'EXECUTE')",
                    (rr, req_fn),
                ).fetchone()[0])
                if not can_ex:
                    missing_reaper.append(f"EXECUTE:{req_fn}")
            else:
                missing_reaper.append(f"MISSING:{req_fn}")
        if missing_reaper:
            (ctx.fail if ph.topology == "self_hosted" else ctx.warn)(
                "PHANTOM_REAPER_PRIV_MISSING",
                f"enabled phantom reaper {rr} lacks required signaling/stats privileges: {', '.join(missing_reaper)}",
                {"missing": missing_reaper},
            )

    # Verify max_prepared_transactions posture per [phantom.side_effects].prepared_transactions
    se = ph.side_effects
    mpt_row = conn.execute("SELECT setting::pg_catalog.int4 FROM pg_catalog.pg_settings WHERE name = 'max_prepared_transactions'").fetchone()
    if mpt_row is not None and int(mpt_row[0]) > 0 and se.prepared_transactions != "allow":
        msg = f"max_prepared_transactions={int(mpt_row[0])} > 0 (2PC prepared transactions enabled)"
        (ctx.fail if se.prepared_transactions == "fail" else ctx.warn)("PHANTOM_S4_2PC_ENABLED", msg)

    # 4. S4 catalog side-channel hardening posture (self_hosted -> FAIL on fail-configured channels; cloud -> WARN)
    for pl in ph_logins:
        has_temp = bool(conn.execute(
            "SELECT pg_catalog.has_database_privilege(%s, pg_catalog.current_database(), 'TEMP')",
            (pl,),
        ).fetchone()[0])
        if has_temp:
            msg = f"phantom login {pl} holds TEMP privilege on current database (run `pgcage phantom s4-sql`)"
            (ctx.fail if se.temp_tables == "fail" else ctx.warn)("PHANTOM_S4_TEMP_EXPOSED", msg)

    def _s4_policy(sig: str) -> str:
        if ".lo_" in sig:
            return se.large_objects
        if ".pg_advisory_" in sig or ".pg_try_advisory_" in sig:
            return se.advisory_locks
        if ".pg_logical_emit_message(" in sig:
            return se.logical_messages
        return "fail" if ph.topology == "self_hosted" else "warn"

    exposed_fail: list[str] = []
    exposed_warn: list[str] = []
    for sig in PHANTOM_S4_REVOKED_PROCS:
        exists = conn.execute("SELECT pg_catalog.to_regprocedure(%s) IS NOT NULL", (sig,)).fetchone()[0]
        if not exists:
            continue
        for pl in ph_logins:
            can_exec = bool(conn.execute(
                "SELECT pg_catalog.has_function_privilege(%s, %s::pg_catalog.regprocedure, 'EXECUTE')",
                (pl, sig),
            ).fetchone()[0])
            if can_exec:
                if _s4_policy(sig) == "fail":
                    exposed_fail.append(f"{pl}:{sig}")
                else:
                    exposed_warn.append(f"{pl}:{sig}")
    if exposed_fail:
        ctx.fail(
            "PHANTOM_S4_CATALOG_EXPOSED",
            f"phantom login(s) hold EXECUTE on S4 side-channel built-in(s) ({len(exposed_fail)} grant(s)); "
            "apply superuser S4 hardening via `pgcage phantom s4-sql`",
            {"exposed": exposed_fail[:20]},
        )
    if exposed_warn:
        ctx.warn(
            "PHANTOM_S4_CATALOG_EXPOSED",
            f"phantom login(s) hold EXECUTE on {len(exposed_warn)} side-channel built-in(s) "
            f"(expected under topology={ph.topology!r} without superuser S4 revoke)",
            {"exposed": exposed_warn[:20]},
        )
    # Verify phantom_fn can emit refusal WAL receipts AND run shared advisory-lock dedup (Sol P1-02 + Sol P1-6 + Neon P2-3)
    req_self_hosted_s4 = ph.topology == "self_hosted"
    emit_sig = (
        "pg_catalog.pg_logical_emit_message(boolean,text,text,boolean)"
        if ctx.server_version_num >= 170000
        else "pg_catalog.pg_logical_emit_message(boolean,text,text)"
    )
    if conn.execute("SELECT pg_catalog.to_regprocedure(%s) IS NOT NULL", (emit_sig,)).fetchone()[0]:
        fn_can_emit = bool(conn.execute(
            "SELECT pg_catalog.has_function_privilege(%s, %s::pg_catalog.regprocedure, 'EXECUTE')",
            (roles.phantom_fn, emit_sig),
        ).fetchone()[0])
        if not fn_can_emit:
            msg = f"{roles.phantom_fn} lacks EXECUTE on {emit_sig} (refusal WAL receipts will degrade to PHANTOM_WAL_UNAVAILABLE)"
            (ctx.fail if (req_self_hosted_s4 or se.logical_messages == "fail") else ctx.warn)("PHANTOM_WAL_RECEIPT_UNAVAILABLE", msg)
    else:
        msg = f"required WAL receipt function {emit_sig} is absent on server"
        (ctx.fail if (req_self_hosted_s4 or se.logical_messages == "fail") else ctx.warn)("PHANTOM_WAL_RECEIPT_UNAVAILABLE", msg)
    if ctx.server_version_num < 170000:
        ctx.warn(
            "PHANTOM_PG16_COMPAT_NUANCES",
            "PostgreSQL < 17 lacks pg_logical_emit_message(..., flush => true) synchronous WAL flush and "
            "transaction_timeout; refusal receipts emit via the 3-arg overload and flush on next WAL write",
        )
    for dedup_sig in (
        "pg_catalog.pg_try_advisory_lock_shared(integer,integer)",
        "pg_catalog.pg_advisory_unlock_shared(integer,integer)",
    ):
        if conn.execute("SELECT pg_catalog.to_regprocedure(%s) IS NOT NULL", (dedup_sig,)).fetchone()[0]:
            fn_can_dedup = bool(conn.execute(
                "SELECT pg_catalog.has_function_privilege(%s, %s::pg_catalog.regprocedure, 'EXECUTE')",
                (roles.phantom_fn, dedup_sig),
            ).fetchone()[0])
            if not fn_can_dedup:
                msg = (
                    f"{roles.phantom_fn} lacks EXECUTE on {dedup_sig} "
                    "(refusal WAL deduplication will rely on sequence/pgstat layers)"
                )
                (ctx.fail if (req_self_hosted_s4 or se.logical_messages == "fail" or se.advisory_locks == "fail") else ctx.warn)(
                    "PHANTOM_DEDUP_HELPER_UNAVAILABLE", msg
                )
        else:
            msg = f"required refusal deduplication helper {dedup_sig} is absent on server"
            (ctx.fail if (req_self_hosted_s4 or se.logical_messages == "fail" or se.advisory_locks == "fail") else ctx.warn)(
                "PHANTOM_DEDUP_HELPER_UNAVAILABLE", msg
            )

    # Honest S4 caveat (Opus P1-3 / Sol P2-04): PostgreSQL SQL NOTIFY/LISTEN cannot be revoked via function ACLs
    ctx.warn(
        "PHANTOM_S4_NOTIFY_LIMITATION",
        "PostgreSQL SQL NOTIFY/LISTEN commands require no privilege and cannot be revoked via SQL ACLs; "
        "do not trust unauthenticated NOTIFY payloads from databases with phantom logins",
    )


def _v7_check_views_and_invariants(ctx: _CheckCtx) -> None:
    """Attest the lock-pinnable invariant views, then (check only, zero FAILs) evaluate them in the same snapshot."""
    roles = ctx.roles
    cur_views, cur_raw = _read_invariant_views_with_truth(ctx.conn, phantom=ctx.phantom)
    ctx.invariant_views = cur_views
    lock_views = {} if ctx.capture else ctx.compiled["invariant_views"]
    parity_backed_by_lock = True
    view_list = (*_INVARIANT_VIEWS, PHANTOM_INVARIANT_VIEW) if ctx.phantom else _INVARIANT_VIEWS
    for vfqn in view_list:
        vi = cur_views.get(vfqn)
        if vi is None:
            ctx.fail("MISSING_INVARIANT_VIEW", f"missing invariant view {vfqn}")
            parity_backed_by_lock = False
            continue
        if vi["owner"] != roles.owner:
            ctx.fail("INVARIANT_VIEW_OWNER_DRIFT", f"{vfqn} owner={vi['owner']!r} != {roles.owner!r}")
        if vi["options"] != ["security_barrier=true"]:
            ctx.fail("INVARIANT_VIEW_OPTIONS_DRIFT", f"{vfqn} options={vi['options']} != ['security_barrier=true']")
        if vi["acls"] != {roles.auditor: ["SELECT"]} or vi["grant_options"] or vi.get("col_acls"):
            ctx.fail("INVARIANT_VIEW_ACL_DRIFT", f"{vfqn} ACL drifted: {vi['acls']} col_acls={vi.get('col_acls')} opts={vi['grant_options']}")
        if vi["rules"] != ["_RETURN"] or vi["triggers"]:
            ctx.fail("INVARIANT_VIEW_RULE_DRIFT", f"{vfqn} has unexpected rules/triggers")
        if not ctx.capture:
            lvi = lock_views.get(vfqn)
            if not isinstance(lvi, dict) or vi["def_sha256"] != lvi.get("def_sha256"):
                ctx.fail("INVARIANT_VIEW_DEF_DRIFT", f"{vfqn} view definition drifted from lock")
                parity_backed_by_lock = False
        vdef_raw, dep_tbls = cur_raw[vfqn]
        if ctx.canon_view_defs is not None and vdef_raw != ctx.canon_view_defs.get(vfqn):
            ctx.fail("INVARIANT_VIEW_TRUTH_VIOLATION", f"{vfqn} live view definition does not match byte-exact canonical compiler output")
        for err in verify_invariant_view_truth(vfqn, vdef_raw, dep_tbls, roles, delegation=ctx.delegation):
            ctx.fail("INVARIANT_VIEW_TRUTH_VIOLATION", err)
    if ctx.in_recovery and parity_backed_by_lock:
        # The lock's def_sha256 was verified against same-server canonical output on the primary at capture time
        # (capture refuses standbys), and a physical standby deparses byte-identically: tamper detection holds.
        ctx.warn("READ_REPLICA_EXACT_VIEW_PARITY_SKIPPED",
                 "hot standby cannot create TEMP views; invariant views verified against the primary-verified lock "
                 "def_sha256 + structural checks")

    # Evaluate counts-only invariants INSIDE the same locked REPEATABLE READ snapshot through the lock-pinned
    # pure-SQL views: zero live SECURITY DEFINER execution, never when any FAIL exists (Sol R1).
    if ctx.capture or ctx.has_fail():
        return
    gi_res = ctx.conn.execute("SELECT invariants FROM pgcage.v_grant_invariants").fetchone()[0]
    li_res = ctx.conn.execute("SELECT invariants FROM pgcage.v_ledger_invariants").fetchone()[0]
    ctx.invariants = {"grant_invariants": gi_res, "ledger_invariants": li_res}
    exp_grant_keys = EXPECTED_GRANT_INV_KEYS | ({"bad_lineage_closure", "agent_grants_without_lineage",
                                                 "live_grant_with_revoked_ancestor"} if ctx.delegation else set())
    for group_name, exp_keys, counters in (
        ("grant_invariants", exp_grant_keys, gi_res),
        ("ledger_invariants", EXPECTED_LEDGER_INV_KEYS, li_res),
    ):
        if not isinstance(counters, dict) or set(counters.keys()) != exp_keys:
            ctx.fail("INVARIANT_SCHEMA_MISMATCH", f"{group_name} returned unexpected counter key set")
            continue
        for k in sorted(exp_keys):
            val = counters[k]
            if type(val) is not int or val < 0:
                ctx.fail("INVARIANT_BAD_COUNTER", f"{group_name}.{k} returned non-integer/negative value {val!r}")
                continue
            if k in _INFORMATIONAL_INVARIANT_KEYS or val == 0:
                continue
            sev = "WARN" if k in _WARN_INVARIANT_KEYS else "FAIL"
            ctx.findings.append(V7Finding(
                f"INVARIANT_VIOLATION:{group_name}.{k}", sev,
                f"{group_name}.{k} = {val} (expected 0)",
                {"group": group_name, "counter": k, "value": val},
            ))
    if ctx.phantom:
        ph_row = ctx.conn.execute(
            f"SELECT {', '.join(PHANTOM_INVARIANT_KEYS)} FROM pgcage.v_phantom_invariants"
        ).fetchone()
        ph_dict = {k: int(v) for k, v in zip(PHANTOM_INVARIANT_KEYS, ph_row, strict=True)}
        ctx.invariants["phantom_invariants"] = ph_dict
        for k in PHANTOM_INVARIANT_KEYS:
            val = ph_dict[k]
            if val != 0:
                ctx.findings.append(V7Finding(
                    f"INVARIANT_VIOLATION:phantom_invariants.{k}", "FAIL",
                    f"phantom_invariants.{k} = {val} (expected 0)",
                    {"group": "phantom_invariants", "counter": k, "value": val},
                ))


def _run_attestation_helpers(ctx: _CheckCtx) -> None:
    _resolve_relation_oids(ctx)
    _v7_check_meta_and_revisions(ctx)
    _v7_check_roles_and_memberships(ctx)
    _v7_check_tables_columns_and_collations(ctx)
    _v7_check_triggers_rules_constraints_and_rls(ctx)
    _v7_check_routines_and_metadata(ctx)
    _v7_check_bound_and_journal_tables(ctx)
    _v7_check_phantom(ctx)  # populates ctx.live_phantom_catalog BEFORE ACL exemptions (Neon P1-2)
    _v7_check_acls_public_and_default_acl(ctx)
    _v7_check_gucs_and_parameters(ctx)
    _v7_check_live_override_max(ctx)
    _v7_check_views_and_invariants(ctx)  # last: invariant evaluation is gated on zero FAIL findings


# ---------------------------------------------------------------------------------------------------------------
# capture
# ---------------------------------------------------------------------------------------------------------------

def _refusal_message(fails: list[V7Finding]) -> str:
    parts: list[str] = []
    for f in fails:
        part = f"{f.code}: {f.message}"
        if part not in parts:
            parts.append(part)
    msg = f"refusing to capture lock: {parts[0]}"
    if len(parts) > 1:
        msg += " [also: " + "; ".join(parts[1:25]) + (" ..." if len(parts) > 25 else "") + "]"
    return msg


def capture_manifest_v7(
    dsn: str,
    spec: CageSpec,
    *,
    lock_timeout_ms: int = 5000,
    statement_timeout_ms: int = 60000,
) -> dict[str, Any]:
    """Capture a compiler-anchored `pgcage.lock/v7` manifest (metadata-only: ZERO live definer calls!).

    Runs the same single REPEATABLE READ transaction and the same intrinsic `FAIL` rules as `check_manifest_v7` and
    refuses (ValueError) to bless any state they reject, a hot standby, or a database whose head revision does not
    match the compiled spec.
    """
    lock_ms, stmt_ms, tx_ms = _timeouts(lock_timeout_ms, statement_timeout_ms)
    pre_roles = V5RoleRegistry.from_spec(spec)
    with _open_attestation_conn(dsn) as conn:
        try:
            lock_findings: list[V7Finding] = []
            _begin_attestation_tx(conn, lock_ms, stmt_ms, tx_ms, lock_findings)
            in_recovery, _pid = _sample_recovery(conn)
            if in_recovery:
                raise ValueError("refusing to capture lock from a read-only hot standby (cannot verify exact invariant view compiler parity)")
            try:
                canon_view_defs = _canonicalize_invariant_views(conn, spec, pre_roles)
            except _TRANSIENT_DB_ERRORS:
                raise
            except (psycopg.Error, ValueError) as exc:
                raise ValueError("refusing to capture lock: INVARIANT_VIEW_PARITY_UNVERIFIABLE: cannot compute canonical "
                                 f"invariant views ({_canon_error(exc, conn, pre_roles)})") from exc
            conn.execute("SET TRANSACTION READ ONLY")
            tinfo = introspect_spec_tables(dsn, spec, conn=conn)
            pcat = introspect_phantom_tables(conn, spec, allow_existing_managed=True) if spec.phantom_enabled else None
            conn.execute("SET LOCAL search_path = ''")  # introspection pins its own transaction-local path
            meta_row = conn.execute(
                "SELECT roles_managed, owner_mode, role_creator FROM ONLY pgcage.install_meta LIMIT 1"
            ).fetchone()
            if meta_row is None:
                raise ValueError("refusing to capture lock: MISSING_INSTALL_META: pgcage.install_meta is empty")
            rev_row = conn.execute(
                "SELECT rev, engine_version FROM ONLY pgcage.spec_revisions ORDER BY rev DESC LIMIT 1"
            ).fetchone()
            if rev_row is None:
                raise ValueError("refusing to capture lock: MISSING_SPEC_REVISION: pgcage.spec_revisions is empty")
            roles_managed, owner_mode, role_creator = bool(meta_row[0]), meta_row[1], meta_row[2]
            forbidden_rc = set(pre_roles.all) | set(pre_roles.projectors) | {t.owner for t in spec.tables.values()}
            if spec.phantom_enabled and spec.phantom is not None:
                forbidden_rc |= {t.owner for t in spec.phantom.tables.values()}
            if spec.journal_binding:
                forbidden_rc.add(spec.journal_binding[1].owner)
            if role_creator is not None and role_creator in forbidden_rc:
                raise ValueError(f"refusing to capture lock: prohibited role_creator {role_creator!r}")
            comp = compile_spec(
                spec,
                table_info=tinfo,
                phantom_catalog=pcat,
                external_roles=not roles_managed,
                owner_mode=owner_mode,
                role_creator=role_creator,
                spec_rev=int(rev_row[0]),
            )
            bound_rls = {tkey: _read_bound_table_rls(conn, tbl.schema, tbl.table) for tkey, tbl in sorted(spec.tables.items())}
            compiled_sec = _compiled_section(
                spec, comp, tinfo, bound_rls, db_engine_version=rev_row[1], phantom_catalog=pcat,
            )
            ctx = _CheckCtx(
                conn=conn, spec=spec, roles=comp.roles, comp=comp, compiled=compiled_sec, env_lock=None, capture=True,
                in_recovery=False, server_version_num=conn.info.server_version, canon_view_defs=canon_view_defs,
                routine_contract=_build_routine_contract(comp), phantom_catalog=pcat,
            )
            ctx.findings.extend(lock_findings)
            _run_attestation_helpers(ctx)
            # W5 (Neon B-04): an unverifiable posture is never blessed either.
            fails = [f for f in ctx.findings if f.severity in ("FAIL", "INCOMPLETE")]
            if fails:
                raise ValueError(_refusal_message(fails))
        except psycopg.errors.LockNotAvailable as exc:
            holders = _coord_lock_holders(conn)
            raise ValueError(
                f"refusing to capture lock: MIGRATION_LOCK_TIMEOUT: timed out after {lock_ms}ms waiting for ACCESS SHARE "
                f"on the coordination relations (holders={holders})"
            ) from exc
        finally:
            try:
                conn.rollback()
            except Exception:
                pass

    env = ctx.cur_env
    assert env is not None  # a missing install_meta was refused above
    meta = env["meta"]
    compiled_sec["ledger_schema"] = ctx.ledger_schema
    if spec.journal_binding:
        compiled_sec["bijection"] = ctx.bijection
    compiled_sec["retired_policy_rows"] = ctx.retired_policy
    compiled_sec["routine_arg_meta"] = ctx.routine_arg_meta
    compiled_sec["invariant_views"] = ctx.invariant_views
    compiled_sec["spec_revision_history"] = ctx.spec_history
    return {
        "format": LOCK_FORMAT_V7,
        "compiled": compiled_sec,
        "environment": {
            "server_version_num": env["server_version_num"],
            "roles_managed": meta["roles_managed"],
            "owner_mode": meta["owner_mode"],
            "installer": meta["installer"],
            "role_creator": meta["role_creator"],
            "upgraded_from_v04": meta["upgraded_from_v04"],
            "identity": {
                "installation_id": meta["installation_id"],
                "cluster_system_id": meta["cluster_system_id"],
                "database_oid": meta["database_oid"],
                "database_name": meta["database_name"],
                "timeline_id": meta["timeline_id"],
            },
            "role_admins": env["role_admins"],
            "role_limits": env["role_limits"],
            "event_triggers": env["event_triggers"],
            "role_settings": env["role_settings"],
            "db_settings": env["db_settings"],
            "raised_tenant_limits": env["raised_tenant_limits"],
            "builtin_routines_sha256": env["builtin_routines_sha256"],
        },
        "spec_canonical": json.loads(spec.canonical_json()),
    }


def write_manifest_v7(path: str | Path, manifest: dict[str, Any]) -> None:
    p = Path(path)
    p.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_manifest_v7(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("format") != LOCK_FORMAT_V7:
        got = data.get("format") if isinstance(data, dict) else type(data).__name__
        raise ValueError(f"unsupported lock format {got!r} (expected {LOCK_FORMAT_V7!r})")
    return data


# ---------------------------------------------------------------------------------------------------------------
# check
# ---------------------------------------------------------------------------------------------------------------

# Required v7 lock evidence: (key, accepted types). A missing key -> INCOMPLETE (re-capture); a wrong type -> FAIL.
_REQUIRED_COMPILED: tuple[tuple[str, tuple[type, ...]], ...] = (
    ("spec_sha256", (str,)), ("compiled_sha256", (str,)), ("spec_rev", (int,)), ("engine_version", (str,)),
    ("coord_lock_key", (int,)), ("role_prefix", (str,)), ("tenancy", (str,)), ("tenant_type", (str,)),
    ("compat_v04", (bool,)), ("allow_global_approver", (bool,)), ("require_on_behalf_of", (bool,)),
    ("schema_version", (int,)), ("bound_tables", (dict,)), ("routine_digests", (dict,)), ("routine_meta", (dict,)),
    ("ledger_schema", (dict,)), ("retired_policy_rows", (dict,)), ("routine_arg_meta", (dict,)),
    ("invariant_views", (dict,)), ("spec_revision_history", (list,)),
)
_REQUIRED_ENV: tuple[tuple[str, tuple[type, ...]], ...] = (
    ("roles_managed", (bool,)), ("owner_mode", (str,)), ("installer", (str, type(None))),
    ("role_creator", (str, type(None))), ("upgraded_from_v04", (bool,)), ("identity", (dict,)),
    ("role_admins", (dict,)), ("role_limits", (dict,)), ("event_triggers", (list,)), ("role_settings", (dict,)),
    ("db_settings", (list,)), ("raised_tenant_limits", (list,)), ("builtin_routines_sha256", (str,)),
)
_IDENTITY_KEYS: tuple[tuple[str, tuple[type, ...]], ...] = (
    ("installation_id", (str,)), ("cluster_system_id", (int,)), ("database_oid", (int,)), ("database_name", (str,)),
    ("timeline_id", (int,)),
)
_BOUND_TABLE_KEYS: tuple[tuple[str, tuple[type, ...]], ...] = (
    ("schema", (str,)), ("table", (str,)), ("owner", (str,)), ("reader_role", (str,)),
    ("tenant_column", (str, type(None))), ("key_columns", (list,)), ("col_types", (dict,)), ("not_null", (list,)),
)
# W6 (Sol B-5, Neon B-04): RLS evidence is required too: absent is INCOMPLETE, wrongly typed is MALFORMED.
_BOUND_TABLE_RLS_KEYS: tuple[tuple[str, tuple[type, ...]], ...] = (("rls_enabled", (bool,)), ("policies", (list,)))


@dataclass
class _PreCheck:
    findings: list[V7Finding]
    proceed: bool
    eff_spec: CageSpec | None = None
    comp: CompiledCage | None = None
    compiled_lock: dict[str, Any] = field(default_factory=dict)
    env_lock: dict[str, Any] = field(default_factory=dict)
    routine_contract: dict[str, dict[str, Any]] = field(default_factory=dict)
    phantom_catalog: PhantomCatalog | None = None


def _typed(value: Any, types: tuple[type, ...]) -> bool:
    if bool in types or not isinstance(value, bool):  # bool is an int subclass: never accept it as an int
        return isinstance(value, types)
    return False


def _precheck_lock(lock: Any, spec: CageSpec | None) -> _PreCheck:
    """Pure lock/spec/compiler validation before any connection. FAIL findings found here are never downgraded."""
    findings: list[V7Finding] = []
    if not isinstance(lock, dict) or lock.get("format") != LOCK_FORMAT_V7:
        got = lock.get("format") if isinstance(lock, dict) else type(lock).__name__
        return _PreCheck([V7Finding("BAD_LOCK_FORMAT", "FAIL", f"expected {LOCK_FORMAT_V7}, got {got!r}")], False)
    compiled_lock, env_lock = lock.get("compiled"), lock.get("environment")
    if not isinstance(compiled_lock, dict) or not isinstance(env_lock, dict) or not isinstance(lock.get("spec_canonical"), dict):
        return _PreCheck([V7Finding("MALFORMED_LOCK", "FAIL", "lock compiled/environment/spec_canonical sections must be objects")], False)
    missing: list[str] = []
    malformed: list[str] = []
    for section, container, required in (("compiled", compiled_lock, _REQUIRED_COMPILED), ("environment", env_lock, _REQUIRED_ENV)):
        for key, types in required:
            if key not in container:
                missing.append(f"{section}.{key}")
            elif not _typed(container[key], types):
                malformed.append(f"{section}.{key}")
    identity = env_lock.get("identity")
    for key, types in (_IDENTITY_KEYS if isinstance(identity, dict) else ()):
        # W5 (Sol B-3): a missing timeline_id no longer opts out of the environment baseline.
        if key not in identity:
            missing.append(f"environment.identity.{key}")
        elif not _typed(identity[key], types):
            malformed.append(f"environment.identity.{key}")
    bound_tables = compiled_lock.get("bound_tables")
    for tkey, bt in (bound_tables.items() if isinstance(bound_tables, dict) else ()):
        missing.extend(f"compiled.bound_tables.{tkey}.{k}" for k, _t in _BOUND_TABLE_RLS_KEYS if isinstance(bt, dict) and k not in bt)
        if not isinstance(bt, dict) or any(k not in bt or not _typed(bt[k], t) for k, t in _BOUND_TABLE_KEYS) or any(
                k in bt and not _typed(bt[k], t) for k, t in _BOUND_TABLE_RLS_KEYS) or not (
                all(isinstance(c, str) for c in (*bt["key_columns"], *bt["not_null"]))
                and all(isinstance(p, dict) for p in bt.get("policies", []))
                and isinstance(bt.get("enum_cols", {}), dict)):
            malformed.append(f"compiled.bound_tables.{tkey}")
    if malformed:
        findings.append(V7Finding("MALFORMED_LOCK", "FAIL", f"lock sections have invalid types: {sorted(malformed)}"))

    try:
        lock_spec = parse_canonical_spec(lock["spec_canonical"])
    except Exception as exc:
        findings.append(V7Finding("BAD_LOCK_SPEC", "FAIL", f"lock spec_canonical is invalid: {exc}"))
        return _PreCheck(findings, False)
    lock_sha = compiled_lock.get("spec_sha256")
    if spec is not None and spec.spec_sha256 != lock_spec.spec_sha256:
        findings.append(V7Finding("LOCK_SPEC_MISMATCH", "FAIL",
                                  f"local spec_sha256 {spec.spec_sha256[:12]} != lock {lock_spec.spec_sha256[:12]}"))
    if isinstance(lock_sha, str) and lock_spec.spec_sha256 != lock_sha:  # missing -> INCOMPLETE, never exit 1 (Sol B3)
        findings.append(V7Finding(
            "LOCK_CANONICAL_TAMPERED", "FAIL",
            f"lock spec_canonical hash {lock_spec.spec_sha256[:12]} != compiled.spec_sha256 {str(lock_sha)[:12]}",
        ))
    # Run every compiler comparison the present, well-typed sections allow BEFORE deciding to stop: a tampered
    # lock must surface as FAIL (exit 1) even when it is also missing evidence (never downgraded to exit 2).
    bad = set(missing) | set(malformed)
    can_compile = not bad & {"compiled.bound_tables", "compiled.spec_rev", "environment.roles_managed",
                             "environment.owner_mode", "environment.role_creator"} and not any(
        m.startswith("compiled.bound_tables.") for m in malformed)
    eff_spec = spec if spec is not None else lock_spec
    pcat_local: PhantomCatalog | None = None
    if eff_spec.phantom_enabled:
        raw_ph_spec = compiled_lock.get("phantom")
        if raw_ph_spec is None:
            missing.append("compiled.phantom")
        elif not isinstance(raw_ph_spec, dict):
            findings.append(V7Finding("MALFORMED_LOCK", "FAIL", "lock compiled.phantom must be an object"))
            can_compile = False
        elif eff_spec.phantom is not None and raw_ph_spec != eff_spec.phantom.to_canonical():
            findings.append(V7Finding("LOCK_COMPILED_FLAG_TAMPERED", "FAIL", "lock compiled.phantom differs from canonical spec"))
        raw_pcat = compiled_lock.get("phantom_catalog")
        if raw_pcat is None:
            missing.append("compiled.phantom_catalog")
        elif not isinstance(raw_pcat, dict):
            # Neon P1-1: malformed list already flushed above — emit MALFORMED_LOCK FAIL immediately!
            findings.append(V7Finding("MALFORMED_LOCK", "FAIL", "lock compiled.phantom_catalog must be an object"))
            can_compile = False
        else:
            try:
                pcat_local = PhantomCatalog.from_lock_dict(raw_pcat)
            except Exception as exc:
                findings.append(V7Finding("MALFORMED_LOCK", "FAIL", f"invalid compiled.phantom_catalog: {exc}"))
                can_compile = False
    comp_local: CompiledCage | None = None
    if can_compile and (not eff_spec.phantom_enabled or pcat_local is not None):
        try:
            tinfo_local = {
                tkey: TableCatalogInfo(
                    col_types=dict(bt["col_types"]),
                    not_null=frozenset(bt["not_null"]),
                    rls_enabled=bool(bt.get("rls_enabled", False)),
                    enum_cols=dict(bt.get("enum_cols", {})),
                )
                for tkey, bt in compiled_lock["bound_tables"].items()
            }
            comp_local = compile_spec(
                eff_spec,
                table_info=tinfo_local,
                phantom_catalog=pcat_local,
                external_roles=not env_lock["roles_managed"],
                owner_mode=env_lock["owner_mode"],
                role_creator=env_lock["role_creator"],
                spec_rev=int(compiled_lock["spec_rev"]),
            )
        except Exception as exc:
            findings.append(V7Finding("LOCK_COMPILER_MISMATCH", "FAIL", f"cannot compile lock spec: {exc}"))
    if comp_local is not None:
        lock_contract_fmt = compiled_lock.get("contract_format", 1)
        if not _typed(lock_contract_fmt, (int,)) or lock_contract_fmt < CONTRACT_FORMAT_VERSION:
            findings.append(V7Finding(
                "LEGACY_LOCK_REQUIRES_REFRESH", "FAIL",
                f"lock contract_format={lock_contract_fmt} < {CONTRACT_FORMAT_VERSION}; run `pgcage migrate --apply` and re-capture `pgcage lock --spec`",
            ))
        if "compiled.compiled_sha256" not in bad and comp_local.compiled_sha256 != compiled_lock["compiled_sha256"]:
            findings.append(V7Finding(
                "LOCK_COMPILER_MISMATCH", "FAIL",
                f"lock compiled_sha256 {compiled_lock['compiled_sha256'][:12]} != compiler output {comp_local.compiled_sha256[:12]}",
            ))
        if compiled_lock.get("schema_ir_sha256") and compiled_lock["schema_ir_sha256"] != comp_local.schema_ir_sha256:
            findings.append(V7Finding("LOCK_SCHEMA_IR_MISMATCH", "FAIL", "lock schema_ir_sha256 does not match deterministic Schema IR output"))
        if "compiled.routine_digests" not in bad and (
                dict(sorted(comp_local.routine_digests.items())) != dict(sorted(compiled_lock["routine_digests"].items()))):
            findings.append(V7Finding("LOCK_DIGESTS_TAMPERED", "FAIL", "lock routine_digests do not match deterministic compiler output"))
        if "compiled.routine_meta" not in bad and (
                dict(sorted(comp_local.routine_meta.items())) != dict(sorted(compiled_lock["routine_meta"].items()))):
            findings.append(V7Finding("LOCK_ROUTINE_META_TAMPERED", "FAIL", "lock routine_meta does not match deterministic compiler output"))
        # Spec-derived bound-table fields steer the live checks: they must be the spec's own (Sol B4; W5 Sol B-3: the
        # reader's allowed and required column set too).
        lock_bts = compiled_lock["bound_tables"]
        derived = {tkey: {"schema": t.schema, "table": t.table, "owner": t.owner, "reader_role": comp_local.roles.reader_role(tkey),
                          "tenant_column": t.tenant_column, "key_columns": list(t.key_columns)}
                   for tkey, t in eff_spec.tables.items()}
        if set(lock_bts) != set(derived) or any(
                {k: lock_bts[tkey][k] for k in d} != d or sorted(lock_bts[tkey]["col_types"]) != _spec_table_columns(
                    eff_spec.tables[tkey]) for tkey, d in derived.items()):
            findings.append(V7Finding("LOCK_BOUND_TABLE_TAMPERED", "FAIL",
                                      "lock bound_tables schema/table/owner/reader_role/tenant_column/key_columns/col_types "
                                      "differ from the spec"))
        tampered = sorted(k for k, want in _spec_meta(eff_spec, comp_local.coord_key).items()
                          if k in compiled_lock and compiled_lock[k] != want)
        if tampered:
            findings.append(V7Finding("LOCK_COMPILED_FLAG_TAMPERED", "FAIL",
                                      f"lock compiled {tampered} differ from the spec and compiler"))
    if missing:
        findings.append(V7Finding(
            "INCOMPLETE_LOCK_MANIFEST", "INCOMPLETE",
            f"v7 lock is missing required evidence {sorted(missing)}; re-capture it with `pgcage lock --spec`",
        ))
    if missing or comp_local is None or any(f.severity == "FAIL" and f.code in (
            "MALFORMED_LOCK", "LEGACY_LOCK_REQUIRES_REFRESH") for f in findings):
        # Neon P1-1 fail-closed invariant: returning proceed=False MUST ALWAYS carry a FAIL or INCOMPLETE finding!
        if not any(f.severity in ("FAIL", "INCOMPLETE") for f in findings):
            findings.append(V7Finding("MALFORMED_LOCK", "FAIL", "lock precheck failed closed"))
        return _PreCheck(findings, False)
    return _PreCheck(
        findings, True, eff_spec=eff_spec, comp=comp_local, compiled_lock=compiled_lock, env_lock=env_lock,
        routine_contract=_build_routine_contract(comp_local), phantom_catalog=pcat_local,
    )


@dataclass
class _Attempt:
    findings: list[V7Finding]
    invariants: dict[str, Any] = field(default_factory=dict)
    backend_pid: int | None = None
    db_rev: int | None = None
    retryable: bool = False


def _check_attempt(dsn: str, pre: _PreCheck, *, lock_ms: int, stmt_ms: int, tx_ms: int, portable_lock: bool) -> _Attempt:
    """One complete attestation transaction; every outcome is mapped to findings (never raises for DB errors)."""
    assert pre.eff_spec is not None and pre.comp is not None
    try:
        conn = _open_attestation_conn(dsn)
    except psycopg.Error as exc:
        # No SQLSTATE: the client refused before any server answered (a malformed conninfo is a ProgrammingError, W14
        # CD-7b): the check never ran, so it is INCOMPLETE, not a FAIL. The message never echoes the DSN.
        if isinstance(exc, psycopg.OperationalError) or exc.sqlstate is None:
            return _Attempt([V7Finding("CONNECTION_FAILED", "INCOMPLETE", f"cannot connect for the check ({type(exc).__name__})")])
        return _Attempt([V7Finding("CATALOG_ACCESS_ERROR", "FAIL", f"database error during check startup: {type(exc).__name__}")])
    ctx: _CheckCtx | None = None
    pid: int | None = None
    # Startup lock-target FAILs and the context's findings share this list, so no exit path drops them (Sol B17).
    findings: list[V7Finding] = []
    try:
        _begin_attestation_tx(conn, lock_ms, stmt_ms, tx_ms, findings)
        in_recovery, pid = _sample_recovery(conn)
        if in_recovery:
            _require_replay_running(conn)
        canon: dict[str, str] | None = None
        if not in_recovery:
            try:
                canon = _canonicalize_invariant_views(conn, pre.eff_spec, pre.comp.roles)
            except _TRANSIENT_DB_ERRORS:
                raise
            except (psycopg.Error, ValueError) as exc:
                findings.append(V7Finding(
                    "INVARIANT_VIEW_PARITY_UNVERIFIABLE", "FAIL",
                    f"cannot verify exact invariant view compiler parity on primary ({_canon_error(exc, conn, pre.comp.roles)})",
                ))
                if isinstance(exc, psycopg.Error):
                    conn.rollback()  # the aborted transaction is restarted: same locks, fresh snapshot, no canonicalization
                    _begin_attestation_tx(conn, lock_ms, stmt_ms, tx_ms, findings)
                    in_recovery, pid = _sample_recovery(conn)
        conn.execute("SET TRANSACTION READ ONLY")
        ctx = _CheckCtx(
            conn=conn, spec=pre.eff_spec, roles=pre.comp.roles, comp=pre.comp, compiled=pre.compiled_lock,
            env_lock=pre.env_lock, capture=False, in_recovery=in_recovery, server_version_num=conn.info.server_version,
            canon_view_defs=canon, portable_lock=portable_lock,
            prior_fail=any(f.severity == "FAIL" for f in pre.findings), routine_contract=pre.routine_contract,
            phantom_catalog=pre.phantom_catalog, findings=findings,
        )
        _run_attestation_helpers(ctx)
        in_recovery_end = bool(conn.execute("SELECT pg_catalog.pg_is_in_recovery()").fetchone()[0])
        if in_recovery_end != in_recovery:
            raise _AttestationAbort(V7Finding(
                "STANDBY_PROMOTED_DURING_CHECK", "INCOMPLETE",
                f"server recovery state changed during the check (pg_is_in_recovery {in_recovery} -> {in_recovery_end}); "
                "the snapshot mixes standby and primary observations, re-run `pgcage check`",
            ), discard=True)
        if in_recovery_end:
            _require_replay_running(conn)
        return _Attempt(findings, ctx.invariants, pid, ctx.db_rev)
    except _AttestationAbort as abort:
        finding = abort.finding
        if abort.discard and findings:  # a mixed standby/primary observation: keep it as evidence only
            finding = V7Finding(finding.code, finding.severity, finding.message,
                                {**finding.detail, "discarded_findings": [f.to_dict() for f in findings]})
        return _Attempt([*([] if abort.discard else findings), finding], {}, pid, ctx.db_rev if ctx is not None else None)
    except psycopg.errors.LockNotAvailable:
        holders = _coord_lock_holders(conn)
        return _Attempt([*findings, V7Finding(
            "MIGRATION_LOCK_TIMEOUT", "INCOMPLETE",
            f"timed out after {lock_ms}ms waiting for ACCESS SHARE on the coordination relations (migration in progress?)",
            {"holders": holders},
        )], {}, pid, ctx.db_rev if ctx is not None else None)
    except psycopg.Error as exc:
        finding, retryable = _classify_db_error(exc)
        return _Attempt([*findings, finding], {}, pid, ctx.db_rev if ctx is not None else None, retryable)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as exc:
        return _Attempt([*findings, V7Finding(
            "CHECK_INTERNAL_ERROR", "FAIL", f"attestation aborted on unexpected lock/catalog shape: {type(exc).__name__}: {exc}",
        )], {}, pid, ctx.db_rev if ctx is not None else None)
    finally:
        try:
            conn.rollback()
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass


def _finalize(
    findings: list[V7Finding],
    *,
    invariants: dict[str, Any] | None = None,
    backend_pid: int | None = None,
    spec_rev: int | None = None,
) -> V7CheckResult:
    if any(f.severity == "FAIL" for f in findings):
        status, code = "FAIL", 1
    elif any(f.severity == "INCOMPLETE" for f in findings):
        status, code = "INCOMPLETE", 2
    else:
        status, code = "PASS", 0
    return V7CheckResult(status=status, exit_code=code, findings=findings, invariants=invariants or {},
                         backend_pid=backend_pid, spec_rev=spec_rev)


def check_manifest_v7(
    dsn: str,
    lock: dict[str, Any],
    *,
    spec: CageSpec | None = None,
    lock_timeout_ms: int = 5000,
    statement_timeout_ms: int = 60000,
    portable_lock: bool = False,
    max_rc_retries: int = 3,
) -> V7CheckResult:
    """Verify a live cage against `pgcage.lock/v7` (and optionally a local `CageSpec`) in ONE RR transaction.

    `max_rc_retries` re-runs the whole transaction after a hot-standby recovery conflict before reporting
    `INCOMPLETE` `STANDBY_REPLAY_CONFLICT`.
    """
    pre = _precheck_lock(lock, spec)
    if not pre.proceed:
        pre_findings = list(pre.findings)
        if not any(f.severity in ("FAIL", "INCOMPLETE") for f in pre_findings):
            pre_findings.append(V7Finding("MALFORMED_LOCK", "FAIL", "lock precheck rejected without finding"))
        return _finalize(pre_findings)
    lock_ms, stmt_ms, tx_ms = _timeouts(lock_timeout_ms, statement_timeout_ms)
    attempts = max(0, int(max_rc_retries)) + 1
    attempt = _Attempt([])
    for i in range(attempts):
        attempt = _check_attempt(dsn, pre, lock_ms=lock_ms, stmt_ms=stmt_ms, tx_ms=tx_ms, portable_lock=portable_lock)
        if not attempt.retryable or i == attempts - 1:
            break
    return _finalize([*pre.findings, *attempt.findings], invariants=attempt.invariants,
                     backend_pid=attempt.backend_pid, spec_rev=attempt.db_rev)

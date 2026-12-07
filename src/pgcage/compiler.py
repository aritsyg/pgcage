"""Deterministic, closed-grammar SQL compiler for `pgcage v0.5.0` (GD-01..GD-07).

Design laws enforced by construction:
- Zero arbitrary user SQL, zero `EXECUTE format()` in runtime routines, zero f-string SQL injection.
- Every physical identifier passes through `psycopg.sql.Identifier`; every literal through `psycopg.sql.Literal`.
- Post-render assertion guarantees no routine body contains its own dollar-quote tag (Opus F10).
- Constant `10 + N` role topology: 10 fixed base roles + 1 isolated NOLOGIN reader per bound table (Exploit D1).
- Frozen `*_v1` public entrypoints with `SET search_path = pg_catalog, pg_temp SET lock_timeout = '2s'`,
  `LOCK TABLE ONLY pgcage.coord_lock IN ACCESS SHARE MODE` + spec/engine epoch fence (`40001`),
  `READ COMMITTED` check (`55000`), and
  exact `session_user` lane check (`42501`) — enabling 1-statement `::pg_catalog.*` calls in any language (Probe 1).
- Two installer postures: `createrole` (default) and `admin_only` (`--external-roles`, NO CREATEROLE, Opus F1/F2).
- Two owner handoff modes: `set_role` and `external` (owner-run `02_owner_grants_<owner>.sql`, Probe 3).
"""
from __future__ import annotations

import contextlib
import datetime
import hashlib
import json
import re
import struct
from dataclasses import dataclass, field
from typing import Any, Iterable

import psycopg
from psycopg import sql

from . import __version__ as PGCAGE_VERSION
from .phantom_compiler import (
    PhantomCatalog,
    infer_default_phantom_catalog,
    phantom_pg_compat,
    render_phantom_actions_columns_ddl,
    render_phantom_owner_grants_sql,
    render_phantom_roles_sql,
    render_phantom_routines,
    render_phantom_s4_hardening_sql,
    render_phantom_tables_ddl,
    render_phantom_uninstall_cleanup_sql,
)
from .roles import (
    V5_AUDITOR_READ_TABLES,
    V5_PHANTOM_AUDITOR_READ_TABLES,
    V5_SIG_DELEGATE,
    V5_SIG_LIST_DELEGATIONS,
    V5_SIG_REVOKE_SUBTREE,
    V5RoleRegistry,
)
from .schema_ir import (
    ACTION_STATES_V5,
    CLAIM_CURSORS_TABLE_DDL,
    CONTRACT_FORMAT_VERSION,
    ENGINE_SCHEMA_VERSION,
    TRANSITIONS_V5,
    DELEGATION_GRANT_COLUMNS_DDL,
    DELEGATION_LINEAGE_TABLE_DDL,
    expected_ledger_constraints,
    expected_ledger_indexes,
    render_ledger_index_ddl,
    render_v5_invariant_views_sql,
    schema_ir_digest,
)
from .spec import (
    ALLOWED_BALANCE_COL_TYPES,
    ALLOWED_BOUND_COL_TYPES,
    ALLOWED_KEY_TYPES,
    JOURNAL_EVIDENCE,
    KEY_TYPE_TAG,
    PHYS_IDENT_BAD_RE,
    SINGLE_TENANT_SENTINEL,
    ArgSpec,
    CageSpec,
    JournalSpec,
    PredicateSpec,
    SpecError,
    TableSpec,
    VerbSpec,
    build_descriptor,
)

_PG_TYPE_ALIASES: dict[str, str] = {
    "text": "text",
    "character varying": "character varying",
    "varchar": "character varying",
    "uuid": "uuid",
    "bigint": "bigint",
    "int8": "bigint",
    "integer": "integer",
    "int4": "integer",
    "smallint": "smallint",
    "int2": "smallint",
    "numeric": "numeric",
    "boolean": "boolean",
    "bool": "boolean",
    "date": "date",
    "timestamp without time zone": "timestamp without time zone",
    "timestamp with time zone": "timestamp with time zone",
    "timestamptz": "timestamp with time zone",
}

_PG_CAST_SQL: dict[str, str] = {
    "text": "pg_catalog.text",
    "character varying": "pg_catalog.text",
    "uuid": "pg_catalog.uuid",
    "bigint": "pg_catalog.int8",
    "integer": "pg_catalog.int4",
    "smallint": "pg_catalog.int2",
    "numeric": "pg_catalog.numeric",
    "boolean": "pg_catalog.bool",
    "date": "pg_catalog.date",
    "timestamp without time zone": "pg_catalog.timestamp",
    "timestamp with time zone": "pg_catalog.timestamptz",
}


def advisory_lock_key(role_prefix: str) -> int:
    """Deterministic signed 64-bit PostgreSQL advisory lock key for one installation."""
    digest = hashlib.sha256(f"pgcage:coord:v5:{role_prefix}".encode("utf-8")).digest()
    return struct.unpack(">q", digest[:8])[0]


def _q(name: str) -> str:
    return sql.Identifier(name).as_string(None)


def _lit(val: Any) -> str:
    return sql.Literal(val).as_string(None)


def _rel(schema: str, table: str) -> str:
    return f"{_q(schema)}.{_q(table)}"


def _dollar_wrap(tag: str, body: str) -> str:
    delim = f"${tag}$"
    if delim in body:
        raise SpecError(f"rendered SQL body unexpectedly contains its own dollar-quote delimiter {delim!r} (F10)")
    return f"{delim}\n{body}\n{delim}"


def _norm_pg_type(t: str) -> str:
    return _PG_TYPE_ALIASES.get(t, t)


def _ci(expr: str) -> str:
    """Locale-independent case-folded identity comparison operand (W2 4A four-eyes hardening).

    `lower()` under the database's default collation is locale-dependent (e.g. Turkish dotless i);
    folding under `pg_catalog."C"` maps only ASCII A-Z, identical on every cluster.
    """
    return f'pg_catalog.lower(pg_catalog.btrim({expr}) COLLATE pg_catalog."C")'


# W4 (Sol A7 / Neon A-08): Unicode format / control code points the SQL text decoders refuse on top of C0/DEL:
# C1 controls, ARABIC LETTER MARK, zero-width + bidi embeddings/overrides/isolates, WORD JOINER, BOM, and the
# Unicode tag block (identical class in `pgcage.delegation._FORBIDDEN_TEXT_RE`). Standard-conforming SQL literal.
_FORBIDDEN_FORMAT_CHARS_SQL = "'[\\u0080-\\u009F\\u061C\\u200B-\\u200F\\u202A-\\u202E\\u2060\\u2066-\\u2069\\uFEFF\\U000E0000-\\U000E007F]'"

# W8 (Sol D-5 / Neon D-06): what the MCP edge (`v5_runtime._FORBIDDEN_TEXT`) refuses on top: a list key holding one
# is emitted as an opaque base64 cursor, so `next_after` round-trips through `DescriptorMcpServer`.
_MCP_ONLY_FORBIDDEN_CHARS_SQL = "'[\\u180E\\u2028\\u2029\\u2061-\\u2064]'"

# W8 (Neon A-03 / Sol B-4): a PG 18 `NOT NULL NOT VALID` sets attnotnull but proves nothing about existing rows.
_VALID_NOT_NULL_SQL = ("(a.attnotnull AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint nk WHERE nk.conrelid = a.attrelid"
                       " AND nk.contype = 'n' AND NOT nk.convalidated AND a.attnum = ANY (nk.conkey)))")

# W10 AB-9: key and tenant columns are compared and joined on, so only a deterministic built-in pg_catalog collation (or
# none) is accepted there; shared by introspection, `_tc_<binding>()`, `pgcage init` and `pgcage check`.
BUILTIN_DET_COLLATION_SQL = ("(a.attcollation = 0 OR (co.oid < 16384 AND co.collnamespace = 'pg_catalog'::pg_catalog.regnamespace"
                             " AND co.collisdeterministic))")

_JSONB_PAIRS_PER_CALL = 50  # jsonb_build_object takes at most 100 arguments (FUNC_MAX_ARGS)


def _jsonb_obj(pairs: list[str]) -> str:
    """`jsonb_build_object(k1, v1, ...)`, chunked with `||` past 50 pairs (W2 A24).

    Output for <= 50 pairs is byte-identical to a single call, so compiled digests of every
    realistic spec are unchanged.
    """
    if len(pairs) % 2:
        raise SpecError("jsonb_build_object pairs must be even")
    if not pairs:
        return "'{}'::jsonb"
    step = 2 * _JSONB_PAIRS_PER_CALL
    chunks = [pairs[i:i + step] for i in range(0, len(pairs), step)]
    parts = [f"pg_catalog.jsonb_build_object({', '.join(c)})" for c in chunks]
    return parts[0] if len(parts) == 1 else "(" + " || ".join(parts) + ")"


def _hex64(val: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", val):
        raise SpecError(f"expected a 64-hex digest (got {val!r})")
    return val


def _coord_preamble(spec: CageSpec) -> str:
    """Shared runtime coordination preamble for EVERY public entrypoint (W2 Fork 2A).

    1. `ACCESS SHARE` on the private zero-column `pgcage.coord_lock` (migrations hold a non-queuing
       `ACCESS EXCLUSIVE`; only cage definers and the auditor hold `SELECT`, so no foreign role can
       take or starve it the way any session could take an advisory key).
    2. Cutover epoch fence: a call that waited behind a migration may still be running the
       pre-migration routine body it resolved before the wait; if the committed head
       `spec_revisions` row no longer matches the spec/engine this body was compiled for, abort with
       a retryable `40001 SPEC_REVISION_CHANGED` instead of executing stale policy.
    """
    return (
        "LOCK TABLE ONLY pgcage.coord_lock IN ACCESS SHARE MODE;\n"
        "          IF NOT EXISTS (\n"
        "            SELECT 1 FROM (SELECT r.spec_sha256, r.engine_version\n"
        "                             FROM ONLY pgcage.spec_revisions r ORDER BY r.rev DESC LIMIT 1) h\n"
        f"             WHERE h.spec_sha256 = pg_catalog.decode('{_hex64(spec.spec_sha256)}', 'hex')\n"
        f"               AND h.engine_version = {_lit(PGCAGE_VERSION)}) THEN\n"
        "            RAISE EXCEPTION 'SPEC_REVISION_CHANGED' USING ERRCODE = '40001';\n"
        "          END IF;"
    )


@dataclass(frozen=True)
class TableCatalogInfo:
    """Observed or inferred column types for one bound table."""

    col_types: dict[str, str]  # col_name -> canonical pg_catalog format_type (or 'enum' for PG enum)
    not_null: frozenset[str] = frozenset()
    rls_enabled: bool = False
    # Safe PG ENUM metadata (X3-A): col_name -> {"oid": int, "schema": str, "name": str, "labels": list[str]}
    enum_cols: dict[str, dict[str, Any]] = field(default_factory=dict)


def infer_default_table_info(spec: CageSpec) -> dict[str, TableCatalogInfo]:
    """Deterministic fallback types for offline planning/tests when no live DB is inspected."""
    out: dict[str, TableCatalogInfo] = {}
    for tkey, tbl in spec.tables.items():
        ct: dict[str, str] = {}
        nn: set[str] = set(tbl.key_columns)
        if tbl.tenant_column:
            ct[tbl.tenant_column] = _norm_pg_type(spec.tenant_type)
            nn.add(tbl.tenant_column)
        for col, mask in tbl.columns.items():
            if col in ct:
                continue
            if mask == "year" or col.endswith("_at"):
                ct[col] = "timestamp with time zone"
            elif col.endswith("_cents") or col.endswith("_units") or col == "id" or col.endswith("_id"):
                ct[col] = "uuid" if (spec.tenant_type == "uuid" and col.endswith("_id") and col != "id") else "bigint"
            else:
                ct[col] = "text"
        for v in spec.verbs.values():
            if v.table_key == tkey and v.balance is not None:
                nn.add(v.balance.used_or_balance_col)
                if v.balance.limit_col:
                    nn.add(v.balance.limit_col)
        out[tkey] = TableCatalogInfo(col_types=ct, not_null=frozenset(nn), rls_enabled=False)
    return out


_INT_WIDTH_RANGE: dict[str, tuple[int, int]] = {
    "smallint": (-(1 << 15), (1 << 15) - 1),
    "integer": (-(1 << 31), (1 << 31) - 1),
    "bigint": (-(1 << 63), (1 << 63) - 1),
}


# W11 AB-2a: temporal predicate literals are strict ISO-8601 (or +/-infinity), so the compiled guard never depends on
# DateStyle, timezone_abbreviations, locale month names or the clock (`now`, `today`). A zoned literal takes `Z` or a
# numeric offset (PostgreSQL's +-15:59 range); a zoneless one is read under the routines' pinned TimeZone = 'UTC'.
_ISO_DAY = r"\d{4}-\d{2}-\d{2}"
_ISO_TS = _ISO_DAY + r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?"
_TEMPORAL_LITERAL_RE = {  # column type -> (grammar, the form named in the refusal)
    "date": (re.compile(_ISO_DAY, re.ASCII), "YYYY-MM-DD"),
    "timestamp without time zone": (re.compile(_ISO_TS + ")?", re.ASCII), "YYYY-MM-DD[ HH:MM[:SS[.ffffff]]]"),
    "timestamp with time zone": (re.compile(_ISO_TS + r"(?:[Zz]|[+-](?:0\d|1[0-5])(?::[0-5]\d)?)?)?", re.ASCII),
                                 "YYYY-MM-DD[ HH:MM[:SS[.ffffff]][Z|+HH[:MM]]]"),
}


def _temporal_literal_ok(v: str, col_type: str) -> bool:
    if v.lower() in ("infinity", "-infinity", "+infinity"):
        return True
    if not _TEMPORAL_LITERAL_RE[col_type][0].fullmatch(v):
        return False
    try:  # calendar validity (2026-02-30, 25:00)
        (datetime.date if col_type == "date" else datetime.datetime).fromisoformat(v.upper())
    except ValueError:
        return False
    return True


def _validate_predicate_literal_type(pred: PredicateSpec, col_type: str, ctx: str) -> None:
    if pred.op in ("is_null", "not_null"):
        return
    vals = pred.values if pred.op in ("in", "not_in") else (pred.value,)
    for v in vals:
        if col_type == "boolean":
            if not isinstance(v, bool):
                raise SpecError(f"{ctx}.{pred.column}: boolean column requires boolean literal (got {v!r})")
        elif col_type in ("smallint", "integer", "bigint", "numeric"):
            if isinstance(v, bool) or not isinstance(v, int):
                raise SpecError(f"{ctx}.{pred.column}: numeric column {col_type!r} requires integer literal (got {v!r})")
            lo, hi = _INT_WIDTH_RANGE.get(col_type, (None, None))
            if lo is not None and not (lo <= v <= hi):
                # W2 A32: an out-of-range literal would otherwise fail at runtime (22003) on every call.
                raise SpecError(f"{ctx}.{pred.column}: literal {v!r} is outside the {col_type} range [{lo}, {hi}]")
        else:
            if not isinstance(v, str):
                raise SpecError(f"{ctx}.{pred.column}: {col_type!r} column requires string literal (got {v!r})")
            if col_type in _TEMPORAL_LITERAL_RE and not _temporal_literal_ok(v, col_type):
                raise SpecError(f"{ctx}.{pred.column}: {col_type!r} literal {v!r} must be an ISO-8601 calendar "
                                f"value ({_TEMPORAL_LITERAL_RE[col_type][1]}) or infinity")


JOURNAL_RECEIPT_REL = "pgcage.projection_receipts"
JOURNAL_RECEIPT_COLUMNS = tuple(f"journal_{column}" for column in JOURNAL_EVIDENCE)


def journal_constraint_names(key: str) -> tuple[str, str, str, str]:
    """Receipt FK, journal FK, receipt UNIQUE, journal UNIQUE, in that order."""
    prefixes = ("pgcage_receipt_has_journal_", "pgcage_journal_has_receipt_",
                "pgcage_receipt_evidence_", "pgcage_journal_evidence_")
    suffix = hashlib.sha256(key.encode()).hexdigest()[:10]
    return tuple(
        prefix + (key if len(prefix + key) <= 63 else f"{key[:52 - len(prefix)]}_{suffix}")
        for prefix in prefixes
    )


def journal_forbidden_schema_owners(spec: CageSpec) -> tuple[str, ...]:
    """Roles that must NOT own the journal's schema (W2): a schema owner may DROP any object in it."""
    return tuple(sorted({t.owner for t in spec.tables.values()} | set(spec.projectors)))


def journal_max_amount(spec: CageSpec) -> int:
    """Largest `actions.amount` any verb on the journaled binding can admit (W4 Sol A13).

    A unit verb admits at most min(amount arg `max`, `max_single`); a count verb exactly 1; a hold 0.
    """
    if spec.journal_binding is None:
        return 0
    key = spec.journal_binding[0]
    best = 0
    for v in spec.verbs.values():
        if v.table_key != key or v.kind != "outbox":
            continue
        if spec.pools[v.pool].unit == "count" or v.amount_arg is None:
            best = max(best, 1)
            continue
        a = v.args[v.amount_arg]
        hi = a.max_val if a.max_val is not None else (1 << 63) - 1
        best = max(best, min(hi, v.max_single))
    return best


def _journal_amount_types(max_amount: int | None) -> tuple[str, ...]:
    """Journal `amount` column types able to hold every admissible amount (a narrower posting column would make
    an admitted action impossible to project: its posting insert / the receipt's deferred FK would fail)."""
    if max_amount is None:
        return ("int2", "int4", "int8")
    if max_amount > 2147483647:
        return ("int8",)
    if max_amount > 32767:
        return ("int4", "int8")
    return ("int2", "int4", "int8")


def journal_catalog_error_sql(journal: JournalSpec, forbidden_schema_owners: tuple[str, ...] = (),
                              max_amount: int | None = None) -> str:
    evidence = []
    for physical, (logical, pg_type) in zip(journal.columns, JOURNAL_EVIDENCE.items(), strict=True):
        types = {"amount": _journal_amount_types(max_amount), "claim_generation": ("int4",)}.get(logical, (pg_type,))
        type_array = ", ".join(_lit(f"pg_catalog.{t}") for t in types)
        evidence.append(f"({_lit(physical)}, ARRAY[{type_array}]::regtype[], {_lit(pg_type == 'text')})")
    if forbidden_schema_owners:
        fo_arr = "ARRAY[" + ", ".join(_lit(r) for r in forbidden_schema_owners) + "]::text[]"
        forbidden_case = (
            "EXISTS (SELECT 1 FROM pg_catalog.pg_namespace jn "
            f"WHERE jn.nspname = {_lit(journal.schema)} AND pg_catalog.pg_get_userbyid(jn.nspowner) = ANY ({fo_arr})) "
            f"THEN 'journal schema ' || {_lit(journal.schema)} || ' must not be owned by a bound-table owner or projector'"
        )
    else:
        forbidden_case = "false THEN NULL"
    return f"""
        WITH journal_rel AS (
            SELECT c.oid, c.relkind, c.relpersistence, c.relispartition,
                   pg_catalog.pg_get_userbyid(c.relowner) AS owner
              FROM pg_catalog.pg_class c
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = {_lit(journal.schema)} AND c.relname = {_lit(journal.table)}
        )
        SELECT CASE
            WHEN {forbidden_case}
            WHEN NOT EXISTS (
                SELECT 1 FROM journal_rel r
                 WHERE r.relkind = 'r' AND r.relpersistence = 'p' AND NOT r.relispartition
                   AND r.owner = {_lit(journal.owner)}
                   AND NOT EXISTS (
                       SELECT 1 FROM pg_catalog.pg_inherits i
                        WHERE i.inhrelid = r.oid OR i.inhparent = r.oid
                   )
            ) THEN 'expected a permanent ordinary table without inheritance owned by ' || {_lit(journal.owner)}
            ELSE (
                SELECT 'invalid evidence column ' || e.col ||
                       ' (expected NOT NULL ' || e.types::text ||
                       CASE WHEN e.collated THEN ', with deterministic pg_catalog C or POSIX' ELSE '' END || ')'
                  FROM journal_rel r
                  CROSS JOIN (VALUES {', '.join(evidence)}) AS e(col, types, collated)
                  LEFT JOIN pg_catalog.pg_attribute a
                         ON a.attrelid = r.oid AND a.attname = e.col AND a.attnum > 0 AND NOT a.attisdropped
                  LEFT JOIN pg_catalog.pg_collation co ON co.oid = a.attcollation
                 WHERE a.attnum IS NULL OR NOT a.attnotnull OR a.attgenerated <> ''
                    OR NOT (a.atttypid = ANY (e.types))
                    OR (e.collated AND (
                          co.oid IS NULL OR co.collnamespace <> 'pg_catalog'::regnamespace OR co.oid >= 16384
                          OR co.collname NOT IN ('C', 'POSIX') OR NOT co.collisdeterministic
                       ))
                 ORDER BY e.col LIMIT 1
            )
        END
    """


def validate_journal_catalog(conn: psycopg.Connection, journal: JournalSpec,
                             forbidden_schema_owners: tuple[str, ...] = (), max_amount: int | None = None) -> None:
    error = conn.execute(journal_catalog_error_sql(journal, forbidden_schema_owners, max_amount)).fetchone()[0]
    if error is not None:
        raise SpecError(f"journal {_rel(journal.schema, journal.table)}: {error}")


_CODE_CATALOGS = ", ".join(f"'pg_catalog.{c}'::pg_catalog.regclass" for c in (
    "pg_proc", "pg_type", "pg_operator", "pg_opclass", "pg_opfamily", "pg_collation", "pg_cast"))
# Non-immutable built-ins a journal DEFAULT / CHECK may call (time, uuid and sequence values). Every other non-immutable
# built-in can run SQL text or change settings as the inserting projector (query_to_xml, ts_stat, set_config, ...).
_JOURNAL_EXPR_FN_OK = ", ".join(f"pg_catalog.to_regprocedure('pg_catalog.{f}')" for f in (
    "nextval(regclass)", "now()", "clock_timestamp()", "statement_timestamp()", "transaction_timestamp()",
    "gen_random_uuid()", "uuidv4()", "uuidv7()", "random()"))


# W10 AB-5: a `pg_depend d` filter: an enum is plain (runs no owner code) only with the built-in I/O functions and no
# user cast or operator function on it.
_PLAIN_ENUM_DEP_OK = (
    " AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_type et WHERE et.oid = d.refobjid AND et.typtype = 'e'"
    " AND d.refclassid = 'pg_catalog.pg_type'::pg_catalog.regclass"
    " AND et.typinput = 'pg_catalog.enum_in'::pg_catalog.regproc"
    " AND et.typoutput = 'pg_catalog.enum_out'::pg_catalog.regproc"
    " AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_cast pc"
    " WHERE pc.castfunc >= 16384 AND et.oid IN (pc.castsource, pc.casttarget))"
    " AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_operator po"
    " WHERE po.oprcode::pg_catalog.oid >= 16384 AND et.oid IN (po.oprleft, po.oprright)))")


def journal_owner_code_sql(rel: str, *, bound: bool = False) -> str:
    """`(code, what)` per journal object able to run journal-owner code as a cage or projector role (W6 Fable B-F1,
    W7 Neon DA-01): an index or EXCLUDE/CHECK constraint, column DEFAULT, column type/collation or typed-table type on a
    non-built-in routine/type/operator/opclass/collation/cast; a DEFAULT or CHECK calling a non-immutable built-in
    outside `_JOURNAL_EXPR_FN_OK` (NULL-safe: PG 16/17 have no uuidv4/uuidv7, W8 Neon A-01); an outbound FK other than
    the bijection FK, whose RI check plans the referenced table's predicates as its owner inside the projector's INSERT
    (W8 Opus A-1); expression statistics. `rel` is an SQL expression for the journal OID.

    `bound=True` (a projector-written bound table, W9R6-A-Opus A-1) also scans RLS policy expressions and refuses a policy
    reading another relation, and allows plain enum column types and outbound FKs, which run no owner code as the writer."""
    policy_dep = (
        "\n                  UNION ALL SELECT 'JOURNAL_OWNER_CODE', 'policy ' || pl.polname, "
        f"'pg_catalog.pg_policy'::pg_catalog.regclass, pl.oid FROM pg_catalog.pg_policy pl WHERE pl.polrelid = {rel}"
    ) if bound else ""
    policy_expr = (
        "\n                  UNION ALL SELECT 'policy ' || pl.polname, "
        "COALESCE(pl.polqual::pg_catalog.text, '') || COALESCE(pl.polwithcheck::pg_catalog.text, '') "
        f"FROM pg_catalog.pg_policy pl WHERE pl.polrelid = {rel}"
    ) if bound else ""
    enum_ok = _PLAIN_ENUM_DEP_OK if bound else ""
    # W10 AB-1: a policy reading another relation (a view, another RLS table) runs that relation's owner code too.
    extra = f"""
               UNION ALL
               SELECT 'JOURNAL_OWNER_CODE', 'policy ' || pl.polname || ' reads another relation' FROM pg_catalog.pg_policy pl
                WHERE pl.polrelid = {rel} AND EXISTS (
                      SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_policy'::pg_catalog.regclass
                         AND d.objid = pl.oid AND d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass
                         AND d.refobjid >= 16384 AND d.refobjid <> {rel})""" if bound else f"""
               UNION ALL
               SELECT 'JOURNAL_OWNER_CODE', 'foreign key ' || k.conname FROM pg_catalog.pg_constraint k
                WHERE k.conrelid = {rel} AND k.contype = 'f'
                  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class rc JOIN pg_catalog.pg_namespace rn ON rn.oid = rc.relnamespace
                                   WHERE rc.oid = k.confrelid AND rn.nspname = 'pgcage' AND rc.relname = 'projection_receipts')"""
    return f"""SELECT o.code, o.what FROM (
                  SELECT 'JOURNAL_EXPRESSION_INDEX', 'index ' || ic.relname, 'pg_catalog.pg_class'::pg_catalog.regclass, ic.oid
                    FROM pg_catalog.pg_index ji JOIN pg_catalog.pg_class ic ON ic.oid = ji.indexrelid WHERE ji.indrelid = {rel}
                  UNION ALL SELECT 'JOURNAL_OWNER_CODE', 'constraint ' || k.conname, 'pg_catalog.pg_constraint'::pg_catalog.regclass, k.oid
                    FROM pg_catalog.pg_constraint k WHERE k.conrelid = {rel}
                  UNION ALL SELECT 'JOURNAL_OWNER_CODE', 'default of column ' || a.attname, 'pg_catalog.pg_attrdef'::pg_catalog.regclass, ad.oid
                    FROM pg_catalog.pg_attrdef ad JOIN pg_catalog.pg_attribute a ON a.attrelid = ad.adrelid AND a.attnum = ad.adnum
                   WHERE ad.adrelid = {rel}
                  UNION ALL SELECT 'JOURNAL_OWNER_CODE', 'column type or collation', 'pg_catalog.pg_class'::pg_catalog.regclass, {rel}{policy_dep}
               ) AS o(code, what, classid, objid)
               WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = o.classid AND d.objid = o.objid
                                AND d.refobjid >= 16384 AND d.refclassid IN ({_CODE_CATALOGS}){enum_ok})
               UNION ALL
               SELECT 'JOURNAL_OWNER_CODE', e.what || ' calls ' || m.f[1]::pg_catalog.oid::pg_catalog.regprocedure::pg_catalog.text FROM (
                  SELECT 'default of column ' || a.attname, ad.adbin::pg_catalog.text FROM pg_catalog.pg_attrdef ad
                    JOIN pg_catalog.pg_attribute a ON a.attrelid = ad.adrelid AND a.attnum = ad.adnum WHERE ad.adrelid = {rel}
                  UNION ALL SELECT 'constraint ' || k.conname, k.conbin::pg_catalog.text FROM pg_catalog.pg_constraint k
                   WHERE k.conrelid = {rel} AND k.conbin IS NOT NULL{policy_expr}
               ) AS e(what, tree)
               CROSS JOIN LATERAL pg_catalog.regexp_matches(e.tree, ':funcid ([0-9]+)', 'g') AS m(f)
               LEFT JOIN pg_catalog.pg_proc fp ON fp.oid = m.f[1]::pg_catalog.oid
               WHERE fp.oid IS NULL OR (fp.provolatile <> 'i' AND NOT COALESCE(fp.oid = ANY (ARRAY[{_JOURNAL_EXPR_FN_OK}]), false)){extra}
               UNION ALL
               SELECT 'JOURNAL_EXPRESSION_INDEX', 'statistics ' || sx.stxname FROM pg_catalog.pg_statistic_ext sx
                WHERE sx.stxrelid = {rel} AND sx.stxexprs IS NOT NULL"""


def journal_hygiene_sql(journal: JournalSpec, forbidden_schema_owners: tuple[str, ...] = (),
                        max_amount: int | None = None) -> str:
    """WHERE clause over `pg_class jc JOIN pg_namespace jn`: the journal passes the full install catalog contract
    (`journal_catalog_error_sql`: owner, schema owner, exact evidence types incl. the amount bound) and has no row
    security, user trigger, rewrite rule, NOT VALID constraint, generated column, or owner code a cage or projector
    role may run (`journal_owner_code_sql`). Shared by install, journal enrollment in `pgcage migrate` and the runtime
    `_journal_contract_check` (W6 Sol A-P2, Fable B-F1, W7 Neon DA-01)."""
    return f"""               WHERE jn.nspname = {_lit(journal.schema)} AND jc.relname = {_lit(journal.table)}
                 AND ({journal_catalog_error_sql(journal, forbidden_schema_owners, max_amount)}) IS NULL
                 AND NOT jc.relrowsecurity AND NOT jc.relforcerowsecurity
                 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid = jc.oid AND NOT t.tgisinternal)
                 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_rewrite r WHERE r.ev_class = jc.oid)
                 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint k WHERE k.conrelid = jc.oid AND NOT k.convalidated)
                 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute ga
                                  WHERE ga.attrelid = jc.oid AND ga.attnum > 0 AND NOT ga.attisdropped AND ga.attgenerated <> '')
                 AND NOT EXISTS ({journal_owner_code_sql("jc.oid")})"""


def projector_exposed_tables(spec: CageSpec) -> list[str]:
    """Bindings, journaled or not, with an enrolled projector other than the bound-table owner: the projector's
    documented receipt-transaction DML on that table would run the (untrusted) owner's triggers, rules and policies with
    projector authority (W9R6-A-Opus A-1, W10 AB-3)."""
    return sorted({key for role, ps in spec.projectors.items() for key in ps.bindings
                   if key in spec.tables and role != spec.tables[key].owner})


def projector_owner_code_sql(rel: str) -> str:
    """`(code, what)` per object able to run owner code as a projector writing the bound table `rel` (an SQL OID
    expression). On the table and every table its writes cascade into through an inbound `CASCADE`/`SET NULL`/`SET
    DEFAULT` foreign key (`mut_rel`): a user trigger, a rewrite rule, an inheritance child (W10 AB-2), or an index,
    constraint, default, type or policy on owner code (`journal_owner_code_sql(bound=True)`). On every 1-hop foreign-key
    peer of those and its inheritance children (`fk_peer`), whose RI check the write plans: an index, expression
    statistics, CHECK constraint or expression partition key on owner code (W11 AB-3: the planner folds partition
    constraints and constant partition-key subexpressions), plus the expression partition key of every partition
    ancestor of a written or peer table (`part_anc`, W12 AB-1: tuple routing and the partition check evaluate it),
    or a non-built-in operator or function on the foreign key itself (W10 AB-4), or on its column types: a user type
    (other than a plain enum) or a user cast between paired column types, which the RI query's implicit coercion runs
    as the peer's owner (W14 AB-2). Ordinary foreign keys to or from
    tables with their own triggers and policies stay allowed: RI queries run none of them.
    Shared by install, `pgcage migrate` and `pgcage check`/`lock`."""
    return f"""WITH RECURSIVE mut_rel(oid) AS (
                  SELECT ({rel})::pg_catalog.oid
                  UNION SELECT k.conrelid FROM pg_catalog.pg_constraint k JOIN mut_rel ON k.confrelid = mut_rel.oid
                   WHERE k.contype = 'f' AND (k.confupdtype IN ('c', 'n', 'd') OR k.confdeltype IN ('c', 'n', 'd'))
               ), fk AS (
                  SELECT k.oid, k.conname, k.conrelid, k.confrelid, k.conkey, k.confkey FROM pg_catalog.pg_constraint k
                   WHERE k.contype = 'f' AND (k.conrelid IN (SELECT oid FROM mut_rel) OR k.confrelid IN (SELECT oid FROM mut_rel))
               ), fk_peer(oid) AS (
                  SELECT c.oid FROM fk JOIN pg_catalog.pg_class c ON c.oid IN (fk.conrelid, fk.confrelid)
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                   WHERE NOT (n.nspname = 'pgcage' AND c.relname = 'projection_receipts')
                  UNION SELECT i.inhrelid FROM pg_catalog.pg_inherits i JOIN fk_peer ON i.inhparent = fk_peer.oid
               ), part_anc(oid) AS (
                  SELECT oid FROM mut_rel UNION SELECT oid FROM fk_peer
                  UNION SELECT i.inhparent FROM pg_catalog.pg_inherits i JOIN part_anc ON i.inhrelid = part_anc.oid
               )
               SELECT 'PROJECTOR_RUNS_OWNER_CODE', h.what || CASE WHEN h.rel = ({rel})::pg_catalog.oid THEN ''
                      ELSE ' on ' || h.rel::pg_catalog.regclass::pg_catalog.text END FROM (
                  SELECT 'trigger ' || t.tgname, t.tgrelid FROM pg_catalog.pg_trigger t JOIN mut_rel mr ON mr.oid = t.tgrelid
                   WHERE NOT t.tgisinternal
                  UNION ALL SELECT 'rule ' || r.rulename, r.ev_class FROM pg_catalog.pg_rewrite r JOIN mut_rel mr ON mr.oid = r.ev_class
                  UNION ALL SELECT 'inheritance child ' || i.inhrelid::pg_catalog.regclass::pg_catalog.text, i.inhparent
                    FROM pg_catalog.pg_inherits i JOIN mut_rel mr ON mr.oid = i.inhparent
                  UNION ALL SELECT x.what, mr.oid FROM mut_rel mr
                   CROSS JOIN LATERAL ({journal_owner_code_sql("mr.oid", bound=True)}) AS x(code, what)
                  UNION ALL SELECT 'index ' || ic.relname, ji.indrelid FROM pg_catalog.pg_index ji
                    JOIN fk_peer p ON p.oid = ji.indrelid JOIN pg_catalog.pg_class ic ON ic.oid = ji.indexrelid
                   WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass
                                    AND d.objid = ji.indexrelid AND d.refobjid >= 16384 AND d.refclassid IN ({_CODE_CATALOGS}))
                  UNION ALL SELECT 'statistics ' || sx.stxname, sx.stxrelid FROM pg_catalog.pg_statistic_ext sx
                    JOIN fk_peer p ON p.oid = sx.stxrelid WHERE sx.stxexprs IS NOT NULL
                  UNION ALL SELECT 'constraint ' || k.conname, k.conrelid FROM pg_catalog.pg_constraint k
                    JOIN fk_peer p ON p.oid = k.conrelid
                   WHERE k.contype = 'c' AND EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                          WHERE d.classid = 'pg_catalog.pg_constraint'::pg_catalog.regclass AND d.objid = k.oid
                            AND d.refobjid >= 16384 AND d.refclassid IN ({_CODE_CATALOGS}){_PLAIN_ENUM_DEP_OK})
                  UNION ALL SELECT 'partition key', pt.partrelid FROM pg_catalog.pg_partitioned_table pt
                    JOIN part_anc p ON p.oid = pt.partrelid
                   WHERE pt.partexprs IS NOT NULL AND EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                          WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.objid = pt.partrelid AND d.objsubid = 0
                            AND d.refobjid >= 16384 AND d.refclassid IN ({_CODE_CATALOGS}){_PLAIN_ENUM_DEP_OK})
                  UNION ALL SELECT 'foreign key ' || fk.conname, fk.conrelid FROM fk
                   WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_constraint'::pg_catalog.regclass
                                    AND d.objid = fk.oid AND d.refobjid >= 16384 AND d.refclassid IN (
                                        'pg_catalog.pg_operator'::pg_catalog.regclass, 'pg_catalog.pg_proc'::pg_catalog.regclass))
                  UNION ALL SELECT 'foreign key ' || fk.conname || ' column type or cast', fk.conrelid FROM fk
                   WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass
                                    AND ((d.objid = fk.conrelid AND d.objsubid = ANY (fk.conkey))
                                         OR (d.objid = fk.confrelid AND d.objsubid = ANY (fk.confkey)))
                                    AND d.refobjid >= 16384 AND d.refclassid = 'pg_catalog.pg_type'::pg_catalog.regclass{_PLAIN_ENUM_DEP_OK})
                      OR EXISTS (SELECT 1 FROM ROWS FROM (pg_catalog.unnest(fk.conkey), pg_catalog.unnest(fk.confkey)) AS u(fa, pa)
                                   JOIN pg_catalog.pg_attribute af ON af.attrelid = fk.conrelid AND af.attnum = u.fa
                                   JOIN pg_catalog.pg_attribute ap ON ap.attrelid = fk.confrelid AND ap.attnum = u.pa
                                   JOIN pg_catalog.pg_cast pc ON pc.castfunc >= 16384
                                    AND ((pc.castsource, pc.casttarget) IN ((af.atttypid, ap.atttypid), (ap.atttypid, af.atttypid))))
               ) AS h(what, rel)"""


def render_projector_owner_code_check(spec: CageSpec) -> list[str]:
    """Statements (of a DO block declaring `v_rel oid; v_bad text`) refusing owner code on every projector-exposed
    bound table (resolved through the catalog: the installer may lack USAGE on its schema)."""
    return [
        f"  SELECT c.oid INTO v_rel FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
        f"WHERE n.nspname = {_lit(spec.tables[k].schema)} AND c.relname = {_lit(spec.tables[k].table)};\n"
        f"  SELECT x.what INTO v_bad FROM ({projector_owner_code_sql('v_rel')}) AS x(code, what) ORDER BY 1 LIMIT 1;\n"
        f"  IF v_bad IS NOT NULL THEN\n"
        f"    RAISE EXCEPTION 'PROJECTOR_RUNS_OWNER_CODE:%:%', {_lit(k)}, v_bad USING ERRCODE = '55000',\n"
        "      HINT = 'a projector other than the table owner writes this table: drop the owner code, make the owner the "
        "projector, or project into a table the projector owns';\n"
        "  END IF;"
        for k in projector_exposed_tables(spec)
    ]


def journal_owner_separation_sql(journal: JournalSpec, subjects: Iterable[str]) -> str:
    """`(member, target)` for each projector or bound-table owner that is a member, through ANY chain and option, of the
    journal owner or of its schema's owner (who may DROP the journal): a mixed SET/INHERIT/ADMIN chain defeats the
    bijection like a direct edge does (Neon B-02, Sol B-13). Shared by install, `pgcage migrate` and `pgcage check`."""
    arr = "ARRAY[" + ", ".join(_lit(r) for r in sorted(subjects)) + "]::pg_catalog.text[]"
    return (
        "SELECT x.rolname::pg_catalog.text, t.rolname::pg_catalog.text FROM pg_catalog.pg_roles x "
        f"JOIN pg_catalog.pg_roles t ON t.rolname = {_lit(journal.owner)} OR t.oid = "
        f"(SELECT n.nspowner FROM pg_catalog.pg_namespace n WHERE n.nspname = {_lit(journal.schema)}) "
        f"WHERE x.rolname = ANY ({arr}) AND NOT x.rolsuper AND pg_catalog.pg_has_role(x.oid, t.oid, 'MEMBER') ORDER BY 1, 2"
    )


def journal_subscription_bypass_sql(journal: JournalSpec) -> str:
    """`(code, detail)` per logical-replication route around the journal bijection (W6 Opus B-1): apply workers run with
    `session_replication_role = replica`, so the RI triggers never fire for replicated rows. Any subscription in this
    database, and any non-superuser able to create a `run_as_owner` one (`pg_create_subscription` + database CREATE)
    that can write the journal, each reached through ANY membership chain or option: an ADMIN-only edge can be
    self-granted INHERIT at attack time (W7 Neon B-01). Reads only PUBLIC catalog columns. Shared by install, enrollment and `pgcage check`."""
    jrel = (f"(SELECT c.oid FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {_lit(journal.schema)} AND c.relname = {_lit(journal.table)})")
    return (
        "SELECT 'JOURNAL_SUBSCRIPTION_BYPASS', s.subname::pg_catalog.text || ' (owner ' || "
        "pg_catalog.pg_get_userbyid(s.subowner)::pg_catalog.text || ')' FROM pg_catalog.pg_subscription s "
        "WHERE s.subdbid = (SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname = pg_catalog.current_database()) "
        "UNION ALL "
        "SELECT 'SESSION_REPLICATION_ROLE_GRANTED', r.rolname::pg_catalog.text FROM pg_catalog.pg_roles r "
        "WHERE NOT r.rolsuper AND pg_catalog.pg_has_role(r.oid, 'pg_create_subscription', 'MEMBER') "
        "AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles d WHERE pg_catalog.pg_has_role(r.oid, d.oid, 'MEMBER') "
        "AND pg_catalog.has_database_privilege(d.oid, pg_catalog.current_database(), 'CREATE')) "
        f"AND (pg_catalog.pg_has_role(r.oid, {_lit(journal.owner)}, 'MEMBER') OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles w "
        f"WHERE pg_catalog.pg_has_role(r.oid, w.oid, 'MEMBER') "
        f"AND pg_catalog.has_table_privilege(w.oid, {jrel}, 'INSERT, UPDATE, DELETE'))) ORDER BY 1, 2"
    )


def render_journal_separation_check(journal: JournalSpec, subjects: Iterable[str]) -> str:
    return (
        "DO $journal_separation$ DECLARE v_bad text; BEGIN\n"
        f"  SELECT s.m || ' -> ' || s.t INTO v_bad FROM ({journal_owner_separation_sql(journal, subjects)}) AS s(m, t) LIMIT 1;\n"
        "  IF v_bad IS NOT NULL THEN\n"
        "    RAISE EXCEPTION 'JOURNAL_OWNER_SEPARATION:%', v_bad USING ERRCODE = '42501',\n"
        "      HINT = 'projectors and bound-table owners must hold no membership in the journal owner or its schema owner';\n"
        "  END IF;\n"
        "END $journal_separation$;"
    )


def _as_schema_owner(stmt: str, pad: str, *, pg_major: int | None = None) -> str:
    """plpgsql lines running `stmt` as the schema owner `v_sowner` (declare `v_temp boolean`): directly when the
    installer inherits it (a non-superuser database owner on CIS-hardened `public`, owned by `pg_database_owner`, which
    no one can SET to: W7 Neon DA-04), else through SET, acquiring a transient SET edge through ADMIN OPTION."""
    if pg_major is not None and pg_major < 16:
        lines = [
            "IF pg_catalog.pg_has_role(current_user, v_sowner, 'USAGE') THEN",
            f"  EXECUTE {_lit(stmt)};",
            "ELSIF pg_catalog.pg_has_role(current_user, v_sowner, 'MEMBER') THEN",
            "  EXECUTE pg_catalog.format('SET LOCAL ROLE %I', v_sowner);",
            f"  EXECUTE {_lit(stmt)};",
            "  RESET ROLE;",
            "END IF;",
        ]
        return "".join(f"{pad}{ln}\n" for ln in lines)
    lines = [
        "IF pg_catalog.pg_has_role(current_user, v_sowner, 'USAGE') THEN",
        f"  EXECUTE {_lit(stmt)};",
        "ELSE",
        "  v_temp := false;",
        "  IF NOT pg_catalog.pg_has_role(current_user, v_sowner, 'SET') "
        "AND pg_catalog.pg_has_role(current_user, v_sowner, 'MEMBER WITH ADMIN OPTION') THEN",
        "    EXECUTE pg_catalog.format('GRANT %I TO CURRENT_USER WITH INHERIT FALSE, SET TRUE GRANTED BY CURRENT_USER', v_sowner);",
        "    v_temp := true;",
        "  END IF;",
        "  IF pg_catalog.pg_has_role(current_user, v_sowner, 'SET') THEN",
        "    EXECUTE pg_catalog.format('SET LOCAL ROLE %I', v_sowner);",
        f"    EXECUTE {_lit(stmt)};",
        "    RESET ROLE;",
        "  END IF;",
        "  IF v_temp THEN",
        "    EXECUTE pg_catalog.format('REVOKE %I FROM CURRENT_USER GRANTED BY CURRENT_USER', v_sowner);",
        "  END IF;",
        "END IF;",
    ]
    return "".join(f"{pad}{ln}\n" for ln in lines)


def unique_key_index_sql(rel: str, key_cols: Iterable[str]) -> str:
    """A valid, ready, live, IMMEDIATE, non-partial, expression-free UNIQUE index on `rel` whose key columns all lie in
    `key_cols` (the binding key plus its tenant column) proves one row per subject. Shared by introspection, every
    `_tc_<binding>()` (so a live migration cutover re-checks it) and `pgcage check` (W7 Sol B-03)."""
    arr = "ARRAY[" + ", ".join(_lit(k) for k in key_cols) + "]::pg_catalog.name[]"
    return (
        "EXISTS (SELECT 1 FROM pg_catalog.pg_index ui WHERE ui.indrelid = " + rel + " AND ui.indisunique AND ui.indisvalid"
        " AND ui.indisready AND ui.indislive AND ui.indimmediate AND ui.indpred IS NULL AND ui.indexprs IS NULL"
        " AND ui.indnkeyatts > 0 AND NOT EXISTS (SELECT 1 FROM pg_catalog.unnest(ui.indkey::pg_catalog.int2[])"
        " WITH ORDINALITY AS uk(attnum, ord) JOIN pg_catalog.pg_attribute ua ON ua.attrelid = ui.indrelid"
        f" AND ua.attnum = uk.attnum WHERE uk.ord <= ui.indnkeyatts AND NOT (ua.attname = ANY ({arr}))))"
    )


def _render_journal_sql(key: str, journal: JournalSpec, roles: V5RoleRegistry,
                        forbidden_schema_owners: tuple[str, ...] = (), max_amount: int | None = None) -> list[str]:
    receipt_fk, journal_fk, receipt_unique, journal_unique = map(_q, journal_constraint_names(key))
    journal_rel = _rel(journal.schema, journal.table)
    journal_cols = ", ".join(map(_q, journal.columns))
    receipt_cols = ", ".join(map(_q, JOURNAL_RECEIPT_COLUMNS))
    owner, journal_owner = _q(roles.owner), _q(journal.owner)
    schema = _q(journal.schema)
    generated = []
    for dest, (source, pg_type) in zip(JOURNAL_RECEIPT_COLUMNS, JOURNAL_EVIDENCE.items(), strict=True):
        column_type = 'text COLLATE "C"' if pg_type == "text" else pg_type
        generated.append(
            f"ADD COLUMN {_q(dest)} {column_type} GENERATED ALWAYS AS "
            f"(CASE WHEN binding = {_lit(key)} THEN {_q(source)} END) STORED"
        )
    deferred = "MATCH FULL DEFERRABLE INITIALLY DEFERRED"
    flag = "'pgcage.journal_schema_usage_granted'"

    def owner_switch(stmt: str) -> str:
        # Run `stmt` as the journal schema's owner: directly when the installer inherits it, else through SET
        # (a transient SET edge through ADMIN OPTION when needed, W4 Fable F-C1 / Neon A-04, mirroring Sol-A15).
        return (
            "  IF pg_catalog.pg_has_role(current_user, v_owner, 'USAGE') THEN\n"
            f"    EXECUTE {_lit(stmt)};\n"
            "  ELSE\n"
            "    IF NOT pg_catalog.pg_has_role(current_user, v_owner, 'SET')\n"
            "       AND pg_catalog.pg_has_role(current_user, v_owner, 'MEMBER WITH ADMIN OPTION') THEN\n"
            "      EXECUTE pg_catalog.format('GRANT %I TO CURRENT_USER WITH INHERIT FALSE, SET TRUE GRANTED BY CURRENT_USER', v_owner);\n"
            "      v_temp := true;\n"
            "    END IF;\n"
            "    IF NOT pg_catalog.pg_has_role(current_user, v_owner, 'SET') THEN\n"
            f"      RAISE EXCEPTION 'MISSING_JOURNAL_SCHEMA_USAGE:%:%', {_lit(journal.schema)}, v_owner USING ERRCODE = '42501',\n"
            f"        HINT = {_lit(f'grant the installer SET (or ADMIN OPTION) on the owner of schema {journal.schema}, or GRANT USAGE ON SCHEMA {journal.schema} TO {roles.owner}')};\n"
            "    END IF;\n"
            "    EXECUTE pg_catalog.format('SET LOCAL ROLE %I', v_owner);\n"
            f"    EXECUTE {_lit(stmt)};\n"
            "    RESET ROLE;\n"
            "    IF v_temp THEN\n"
            "      EXECUTE pg_catalog.format('REVOKE %I FROM CURRENT_USER GRANTED BY CURRENT_USER', v_owner);\n"
            "    END IF;\n"
            "  END IF;\n"
        )

    resolve_owner = (
        f"  SELECT pg_catalog.pg_get_userbyid(n.nspowner) INTO v_owner FROM pg_catalog.pg_namespace n "
        f"WHERE n.nspname = {_lit(journal.schema)};\n"
        "  IF v_owner IS NULL THEN\n"
        f"    RAISE EXCEPTION 'MISSING_JOURNAL_SCHEMA:%', {_lit(journal.schema)} USING ERRCODE = '3F000';\n"
        "  END IF;\n"
    )

    def schema_usage(verb: str) -> str:
        # W2: the journal schema's USAGE grant/revoke is issued BY the schema owner (not the installer, who
        # holds no grant option on a foreign schema). Owner resolved from the catalog at install time.
        # W4: the cage owner needs that USAGE only to create its receipt -> journal FK; it is skipped (and later
        # NOT revoked) when the owner already has it, e.g. through PUBLIC's USAGE on `public`, so a journal in a
        # pg_database_owner-owned schema installs without assuming pg_database_owner.
        if verb == "GRANT":
            return (
                "DO $journal_schema_grant$ DECLARE v_owner text; v_temp boolean := false; BEGIN\n"
                + resolve_owner
                + f"  PERFORM pg_catalog.set_config({flag}, 'false', true);\n"
                f"  IF NOT pg_catalog.has_schema_privilege({_lit(roles.owner)}, {_lit(journal.schema)}, 'USAGE') THEN\n"
                + owner_switch(f"GRANT USAGE ON SCHEMA {schema} TO {owner}")
                + f"    PERFORM pg_catalog.set_config({flag}, 'true', true);\n"
                "  END IF;\n"
                "END $journal_schema_grant$;"
            )
        return (
            "DO $journal_schema_revoke$ DECLARE v_owner text; v_temp boolean := false; BEGIN\n"
            f"  IF COALESCE(pg_catalog.current_setting({flag}, true), 'false') <> 'true' THEN\n"
            "    RETURN;\n"
            "  END IF;\n"
            + resolve_owner
            + owner_switch(f"REVOKE USAGE ON SCHEMA {schema} FROM {owner}")
            + "END $journal_schema_revoke$;"
        )

    return [
        "-- Commit-time receipt/posting bijection",
        schema_usage("GRANT"),
        f"SET LOCAL ROLE {journal_owner};",
        f"LOCK TABLE ONLY {journal_rel} IN ACCESS EXCLUSIVE MODE;",
        "DO $journal_contract$ DECLARE v_error text; BEGIN\n"
        f"  v_error := ({journal_catalog_error_sql(journal, forbidden_schema_owners, max_amount)});\n"
        "  IF v_error IS NOT NULL THEN\n"
        "    RAISE EXCEPTION 'invalid projection journal: %', v_error USING ERRCODE = '22023';\n"
        "  END IF;\n"
        # W5 (Sol A4): the runtime `_journal_contract_check` hygiene holds from the start (a journal the first projection
        # would reject is never enrolled), plus no NOT VALID constraint.
        "  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class jc JOIN pg_catalog.pg_namespace jn ON jn.oid = jc.relnamespace\n"
        f"{journal_hygiene_sql(journal, forbidden_schema_owners, max_amount)}) THEN\n"
        f"    RAISE EXCEPTION 'JOURNAL_CONTRACT_DRIFT:%', {_lit(f'{journal.schema}.{journal.table}')} USING ERRCODE = '55000',\n"
        "      HINT = 'the journal must have no row security, user trigger, rewrite rule, NOT VALID constraint, generated "
        "column, or index/constraint/default/column type on non-built-in code';\n"
        "  END IF;\n"
        # W4 (Fable F-C1 / Neon A-04): checked only once the journal contract (incl. its schema owner) holds.
        f"  IF NOT pg_catalog.has_schema_privilege({_lit(journal.owner)}, {_lit(journal.schema)}, 'CREATE') THEN\n"
        f"    RAISE EXCEPTION 'JOURNAL_SCHEMA_NO_CREATE:%:%', {_lit(journal.owner)}, {_lit(journal.schema)}"
        " USING ERRCODE = '42501',\n"
        f"      HINT = {_lit(f'the journal owner builds the evidence UNIQUE index in the journal schema: GRANT CREATE ON SCHEMA {journal.schema} TO {journal.owner} (PostgreSQL 15+ grants PUBLIC only USAGE on public)')};\n"
        "  END IF;\n"
        f"  SELECT b.code || ':' || b.detail INTO v_error FROM ({journal_subscription_bypass_sql(journal)}) AS b(code, detail) LIMIT 1;\n"
        "  IF v_error IS NOT NULL THEN\n"
        "    RAISE EXCEPTION '%', v_error USING ERRCODE = '42501',\n"
        "      HINT = 'a logical-replication subscription applies journal rows with RI triggers disarmed: drop it, or revoke "
        "pg_create_subscription / database CREATE from journal writers';\n"
        "  END IF;\nEND $journal_contract$;",
        render_journal_separation_check(journal, forbidden_schema_owners),
        f"ALTER TABLE {journal_rel} ADD CONSTRAINT {journal_unique} UNIQUE ({journal_cols});",
        f"GRANT REFERENCES ({journal_cols}) ON TABLE {journal_rel} TO {owner};",
        "RESET ROLE;",
        f"SET LOCAL ROLE {owner};",
        f"ALTER TABLE {JOURNAL_RECEIPT_REL} " + ",\n  ".join(generated) + ";",
        f"ALTER TABLE {JOURNAL_RECEIPT_REL} ADD CONSTRAINT {receipt_unique} UNIQUE ({receipt_cols});",
        f"ALTER TABLE {JOURNAL_RECEIPT_REL} ADD CONSTRAINT {receipt_fk} "
        f"FOREIGN KEY ({receipt_cols}) REFERENCES {journal_rel} ({journal_cols}) {deferred};",
        f"GRANT REFERENCES ({receipt_cols}) ON TABLE {JOURNAL_RECEIPT_REL} TO {journal_owner};",
        f"GRANT USAGE ON SCHEMA pgcage TO {journal_owner};",
        "RESET ROLE;",
        f"SET LOCAL ROLE {journal_owner};",
        f"ALTER TABLE {journal_rel} ADD CONSTRAINT {journal_fk} "
        f"FOREIGN KEY ({journal_cols}) REFERENCES {JOURNAL_RECEIPT_REL} ({receipt_cols}) {deferred};",
        "RESET ROLE;",
        f"SET LOCAL ROLE {owner};",
        f"REVOKE USAGE ON SCHEMA pgcage FROM {journal_owner};",
        "RESET ROLE;",
        schema_usage("REVOKE"),
        "",
    ]


def introspect_spec_tables(dsn: str, spec: CageSpec, *, conn: psycopg.Connection | None = None) -> dict[str, TableCatalogInfo]:
    """Read-only pg_catalog introspection of every bound table in `spec` (search_path pinned, Opus B5).

    Pass `conn` to run inside the caller's own transaction (`pgcage try`): the caller has already
    pinned `search_path` with `SET LOCAL`, and no session-level setting is touched.
    """
    if not spec.tables:
        return {}
    out: dict[str, TableCatalogInfo] = {}
    tx_local = conn is not None  # caller's transaction: SET LOCAL only, never a session-level setting
    with (contextlib.nullcontext(conn) if conn is not None else psycopg.connect(dsn, autocommit=True)) as conn:
        # Pin search_path immediately before ANY catalog query (Opus B5)!
        conn.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', %s)", (tx_local,))
        if spec.journal_binding is not None:
            validate_journal_catalog(conn, spec.journal_binding[1], journal_forbidden_schema_owners(spec),
                                     journal_max_amount(spec))
        for tkey, tbl in sorted(spec.tables.items()):
            row = conn.execute(
                """
                SELECT c.oid, c.relkind::pg_catalog.text, pg_catalog.pg_get_userbyid(c.relowner),
                       c.relrowsecurity, EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid = c.oid)
                  FROM pg_catalog.pg_class c
                  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = %s AND c.relname = %s
                """,
                (tbl.schema, tbl.table),
            ).fetchone()
            if row is None:
                raise SpecError(f"bound table {tbl.rel_key!r} does not exist in database")
            oid, relkind, owner, rls, is_child = row
            if relkind != "r" or is_child:
                # W5 (Sol A6 / Opus C-2): an inheritance child (a partition is one) is readable through its parent,
                # whose owner the cage does not control.
                raise SpecError(
                    f"bound table {tbl.rel_key!r} has unsupported relkind={relkind!r} / inheritance child={bool(is_child)} "
                    "(only ordinary heap tables 'r' without an inheritance parent are supported)"
                )
            if owner != tbl.owner:
                raise SpecError(f"bound table {tbl.rel_key!r} is owned by {owner!r}, spec declares {tbl.owner!r}")
            cols_rows = conn.execute(
                f"""
                SELECT a.attname,
                       pg_catalog.format_type(a.atttypid, NULL),
                       t.typtype::pg_catalog.text,
                       tn.nspname,
                       {_VALID_NOT_NULL_SQL},
                       COALESCE(co.collisdeterministic, true),
                       a.attgenerated::pg_catalog.text,
                       a.attnum,
                       t.oid::pg_catalog.int8,
                       t.typname,
                       pg_catalog.pg_get_userbyid(t.typowner),
                       t.typinput::pg_catalog.regproc::pg_catalog.text,
                       t.typoutput::pg_catalog.regproc::pg_catalog.text,
                       {BUILTIN_DET_COLLATION_SQL}
                  FROM pg_catalog.pg_attribute a
                  JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
                  JOIN pg_catalog.pg_namespace tn ON tn.oid = t.typnamespace
                  LEFT JOIN pg_catalog.pg_collation co ON co.oid = a.attcollation
                 WHERE a.attrelid = %s AND a.attnum > 0 AND NOT a.attisdropped
                """,
                (oid,),
            ).fetchall()
            by_col = {r[0]: r for r in cols_rows}
            needed = set(tbl.columns.keys()) | set(tbl.key_columns)
            if tbl.tenant_column:
                needed.add(tbl.tenant_column)
            # Collect balance-guarded columns on this table (Sol B08)
            bal_cols: set[str] = set()
            for v in spec.verbs.values():
                if v.table_key == tkey and v.balance is not None:
                    bal_cols.add(v.balance.used_or_balance_col)
                    if v.balance.limit_col:
                        bal_cols.add(v.balance.limit_col)
            ct: dict[str, str] = {}
            nn: set[str] = set()
            enum_cols: dict[str, dict[str, Any]] = {}
            for cname in sorted(needed):
                cr = by_col.get(cname)
                if cr is None:
                    raise SpecError(f"bound table {tbl.rel_key!r} is missing column {cname!r}")
                (
                    _, fmt_type, typtype, type_schema, attnotnull, is_det, attgen, _,
                    typ_oid, typ_name, typ_owner, typ_in, typ_out, builtin_coll,
                ) = cr
                if attgen:
                    raise SpecError(f"{tbl.rel_key}.{cname}: generated columns are not supported in contract columns")
                if typtype == "e":
                    # X3-A cast-free ENUM support: strict owner/builtin-I/O/no-custom-cast/plain-only/non-key checks!
                    if cname in tbl.key_columns or cname == tbl.tenant_column or cname in bal_cols:
                        raise SpecError(f"{tbl.rel_key}.{cname}: enum columns cannot be key, tenant, or balance columns")
                    if tbl.columns.get(cname) != "plain":
                        raise SpecError(
                            f"{tbl.rel_key}.{cname}: enum column must use mask='plain' (got {tbl.columns.get(cname)!r})"
                        )
                    if typ_owner != owner:
                        raise SpecError(
                            f"{tbl.rel_key}.{cname}: enum type {type_schema}.{typ_name} owner {typ_owner!r} "
                            f"must match bound table owner {owner!r} (X3-A D1 isolation)"
                        )
                    if typ_in not in ("enum_in", "pg_catalog.enum_in") or typ_out not in ("enum_out", "pg_catalog.enum_out"):
                        raise SpecError(f"{tbl.rel_key}.{cname}: enum type has non-builtin I/O ({typ_in}, {typ_out})")
                    bad_cast_op = conn.execute(
                        """
                        SELECT EXISTS (
                          SELECT 1 FROM pg_catalog.pg_cast pc
                           LEFT JOIN pg_catalog.pg_proc pp ON pp.oid = pc.castfunc
                           LEFT JOIN pg_catalog.pg_roles pr ON pr.oid = pp.proowner
                           WHERE pc.oid >= 16384 AND (pc.castsource = %s::oid OR pc.casttarget = %s::oid)
                             AND (pc.castsource < 16384 OR pc.casttarget < 16384 OR pr.rolname = %s OR COALESCE(pr.rolsuper, false))
                        ) OR EXISTS (
                          SELECT 1 FROM pg_catalog.pg_operator po
                           JOIN pg_catalog.pg_roles ro ON ro.oid = po.oprowner
                           WHERE po.oid >= 16384 AND (po.oprleft = %s::oid OR po.oprright = %s::oid)
                             AND (ro.rolname = %s OR ro.rolsuper OR po.oprnamespace = 'pg_catalog'::pg_catalog.regnamespace)
                        )
                        """,
                        (typ_oid, typ_oid, owner, typ_oid, typ_oid, owner),
                    ).fetchone()[0]
                    if bad_cast_op:
                        raise SpecError(
                            f"{tbl.rel_key}.{cname}: enum type {type_schema}.{typ_name} has custom cast or operator (oid >= 16384)"
                        )
                    labels = [
                        r[0]
                        for r in conn.execute(
                            "SELECT enumlabel::pg_catalog.text FROM pg_catalog.pg_enum "
                            "WHERE enumtypid = %s::oid ORDER BY enumsortorder",
                            (typ_oid,),
                        ).fetchall()
                    ]
                    if not labels:
                        raise SpecError(f"{tbl.rel_key}.{cname}: enum type {type_schema}.{typ_name} has no labels")
                    # W14 CD-4: no control, invisible or bidi character (a `$` label stays legal: the renderer refuses
                    # only one that collides with its own dollar-quote delimiter).
                    if bad_labels := [lb for lb in labels if PHYS_IDENT_BAD_RE.search(lb.replace("$", ""))]:
                        raise SpecError(f"{tbl.rel_key}.{cname}: enum type {type_schema}.{typ_name} label {bad_labels[0]!a} "
                                        "contains a forbidden control, invisible/bidi character")
                    norm_t = "text"
                    enum_cols[cname] = {
                        "oid": int(typ_oid),
                        "schema": str(type_schema),
                        "name": str(typ_name),
                        "labels": labels,
                    }
                    ct[cname] = norm_t
                    if attnotnull:
                        nn.add(cname)
                    continue

                norm_t = _norm_pg_type(fmt_type)
                if typtype != "b" or type_schema != "pg_catalog" or norm_t not in ALLOWED_BOUND_COL_TYPES:
                    raise SpecError(
                        f"{tbl.rel_key}.{cname}: unsupported type {type_schema}.{fmt_type} (must be allowed pg_catalog base type or owner-matched enum)"
                    )
                if norm_t in ("text", "character varying") and not is_det:
                    raise SpecError(f"{tbl.rel_key}.{cname}: nondeterministic collation is forbidden")
                if (cname in tbl.key_columns or cname == tbl.tenant_column) and not builtin_coll:
                    raise SpecError(f"{tbl.rel_key}.{cname}: key/tenant column must use a deterministic built-in "
                                    "pg_catalog collation")
                if cname in tbl.key_columns:
                    if norm_t not in ALLOWED_KEY_TYPES:
                        raise SpecError(f"{tbl.rel_key}.{cname}: unsupported key column type {norm_t!r}")
                    if not attnotnull:
                        raise SpecError(f"{tbl.rel_key}.{cname}: key column must be NOT NULL")
                if cname == tbl.tenant_column:
                    if not attnotnull:
                        raise SpecError(f"{tbl.rel_key}.{cname}: tenant column must be NOT NULL")
                    expected_t = _norm_pg_type(spec.tenant_type)
                    if expected_t == "text" and norm_t in ("text", "character varying"):
                        pass
                    elif norm_t != expected_t:
                        raise SpecError(
                            f"{tbl.rel_key}.{cname}: tenant column type {norm_t!r} != spec tenant_type {expected_t!r}"
                        )
                if cname in bal_cols:
                    if norm_t not in ALLOWED_BALANCE_COL_TYPES:
                        raise SpecError(
                            f"{tbl.rel_key}.{cname}: balance guard column must be numeric/integer type (got {norm_t!r})"
                        )
                    if not attnotnull:
                        raise SpecError(f"{tbl.rel_key}.{cname}: balance guard column must be NOT NULL")
                if tbl.columns.get(cname) == "year" and norm_t not in (
                    "date", "timestamp without time zone", "timestamp with time zone"
                ):
                    raise SpecError(f"{tbl.rel_key}.{cname}: mask='year' requires date/timestamp column (got {norm_t!r})")
                ct[cname] = norm_t
                if attnotnull:
                    nn.add(cname)

            # Verify a valid, immediate, non-partial UNIQUE/PRIMARY KEY index guarantees uniqueness on the key (Sol S02)
            uk_cols = sorted(set(tbl.key_columns) | ({tbl.tenant_column} if tbl.tenant_column else set()))
            # W13 AB-6: the OID inline, no bind parameters: a `%` in a key column name is never a placeholder.
            if not conn.execute(f"SELECT {unique_key_index_sql(f'{int(oid)}::pg_catalog.oid', uk_cols)}").fetchone()[0]:
                raise SpecError(
                    f"bound table {tbl.rel_key!r}: declared key {list(tbl.key_columns)!r} must be covered by a "
                    "valid, immediate (not DEFERRABLE), non-partial UNIQUE or PRIMARY KEY index"
                )

            # Validate reader and verb predicate literal types against observed column types (Sol S03 + X3-A enum allowlist)
            for rname, r in tbl.readers.items():
                for w in r.where:
                    _validate_predicate_literal_type(w, ct[w.column], f"[tables.{tkey}.readers.{rname}.where]")
                    if w.column in enum_cols and w.op not in ("eq", "in", "is_null", "not_null"):
                        raise SpecError(
                            f"[tables.{tkey}.readers.{rname}.where.{w.column}]: enum columns allow only eq/in/is_null/not_null (got {w.op!r})"
                        )
            for vname, v in spec.verbs.items():
                if v.table_key == tkey:
                    for req in v.require:
                        _validate_predicate_literal_type(req, ct[req.column], f"[verbs.{vname}.require]")
                        if req.column in enum_cols and req.op not in ("eq", "in", "is_null", "not_null"):
                            raise SpecError(
                                f"[verbs.{vname}.require.{req.column}]: enum columns allow only eq/in/is_null/not_null (got {req.op!r})"
                            )

            out[tkey] = TableCatalogInfo(
                col_types=ct, not_null=frozenset(nn), rls_enabled=bool(rls), enum_cols=enum_cols,
            )
    return out


def _col_expr(col: str, *, alias: str = "o", is_enum: bool = False) -> str:
    """Cast-free SQL expression for reading a column (uses `textin(enum_out(...))` for PG ENUMs, X3-A)."""
    raw = f"{alias}.{_q(col)}"
    if is_enum:
        return f"pg_catalog.textin(pg_catalog.enum_out({raw}))"
    return raw


def _render_mask_expr(col: str, mask: str, pg_type: str, *, is_enum: bool = False) -> str:
    c = _col_expr(col, is_enum=is_enum)
    if mask == "plain":
        return c
    if mask == "email":
        return (
            f"CASE WHEN {c} IS NULL THEN NULL "
            f"WHEN pg_catalog.strpos({c}::pg_catalog.text, '@') > 1 "
            f"THEN pg_catalog.left({c}::pg_catalog.text, 1) || '***' || "
            f"pg_catalog.substr({c}::pg_catalog.text, pg_catalog.strpos({c}::pg_catalog.text, '@')) "
            f"ELSE '***' END"
        )
    if mask == "last4":
        return (
            f"CASE WHEN {c} IS NULL THEN NULL "
            f"WHEN pg_catalog.length({c}::pg_catalog.text) > 4 "
            f"THEN '***' || pg_catalog.right({c}::pg_catalog.text, 4) ELSE '***' END"
        )
    if mask == "redact":
        return f"({c} IS NOT NULL)"
    if mask == "year":
        # W4 (Sol A10): a legal +/-infinity date/timestamp has no calendar year -> NULL (never a 22003 int4 cast).
        if pg_type == "timestamp with time zone":
            # Session-TimeZone-independent (W2 A25): extract the UTC calendar year, never the caller's local year.
            return (f"CASE WHEN pg_catalog.isfinite({c}) THEN "
                    f"EXTRACT(year FROM pg_catalog.timezone('UTC'::pg_catalog.text, {c}))::pg_catalog.int4 END")
        return f"CASE WHEN pg_catalog.isfinite({c}) THEN EXTRACT(year FROM {c})::pg_catalog.int4 END"
    raise SpecError(f"unsupported mask {mask!r}")


def _typed_pred_lit(v: Any, cast: str) -> str:
    # Parenthesize negative integer literals so unary '-' binds before '::cast' (avoids 22003 overflow on
    # type minimums such as (-32768)::pg_catalog.int2, (-2147483648)::pg_catalog.int4, int8 min).
    if isinstance(v, int) and not isinstance(v, bool) and v < 0:
        return f"({_lit(v)})::{cast}"
    return f"{_lit(v)}::{cast}"


def _render_predicate_sql(pred: PredicateSpec, col_type: str, alias: str = "o", *, is_enum: bool = False) -> str:
    c = _col_expr(pred.column, alias=alias, is_enum=is_enum)
    cast = "pg_catalog.text" if is_enum else _PG_CAST_SQL.get(col_type, "pg_catalog.text")
    if pred.op == "is_null":
        return f"({alias}.{_q(pred.column)} IS NULL)"
    if pred.op == "not_null":
        return f"({alias}.{_q(pred.column)} IS NOT NULL)"
    if pred.op in ("in", "not_in"):
        lits = ", ".join(_typed_pred_lit(v, cast) for v in pred.values)
        kw = "IN" if pred.op == "in" else "NOT IN"
        # NULL fails closed on NOT IN (explicit IS NOT NULL)
        null_guard = f"({alias}.{_q(pred.column)} IS NOT NULL AND {c} {kw} ({lits}))" if pred.op == "not_in" else f"({alias}.{_q(pred.column)} IS NOT NULL AND {c} {kw} ({lits}))"
        return null_guard
    op_map = {"eq": "=", "ne": "<>", "lt": "<", "lte": "<=", "gt": ">", "gte": ">="}
    pg_op = op_map[pred.op]
    return f"({alias}.{_q(pred.column)} IS NOT NULL AND {c} OPERATOR(pg_catalog.{pg_op}) {_typed_pred_lit(pred.value, cast)})"


_VOLATILITY_CODE = {"IMMUTABLE": "i", "STABLE": "s", "VOLATILE": "v"}

# W4: session-independent evaluation context pinned in the proconfig of every compiled routine.
ROUTINE_TIMEZONE = "UTC"
ROUTINE_DATESTYLE = "ISO, MDY"
ROUTINE_SEARCH_PATH = "pg_catalog, pg_temp"

# W4 (Fable F1 / Opus F2 / Neon A-01): settings a hostile bound-table owner's code (RLS policy qual, partial-index
# predicate, enum/domain I/O) could flip while a reader routine scans ONLY <rel>. A GUC that is not in the
# reader's own proconfig (and a session-level SET even of one that is) survives the reader's exit, so each
# reader snapshots them before its first statement that touches the bound table and refuses (42501
# DEFINER_DRIFT, which also rolls every such change back) if any of them changed by the time it returns.
# W5 (Fable A-3, Neon A-02): the session timeouts too (`transaction_timeout` exists from PG 17 only). A short async
# timeout that fires DURING the scan still terminates the backend first: that availability residual is documented.
EXEC_TRANSACTION_TIMEOUT = "15s"


def exec_transaction_timeout_sql(exec_role: str) -> str:
    """W7 (Opus A-1, Fable F2): bound how long an exec transaction may hold the tenant fence / coord_lock (a session can
    still lower it: SECURITY.md §3 / §9 give the operator remedy). PG 17+ only. One statement for a fresh install and
    the v0.4 upgrade alike (W13 AB-5)."""
    return (f"DO $exec_tx_timeout$ BEGIN IF pg_catalog.current_setting('server_version_num')::pg_catalog.int4 "
            f">= 170000 THEN EXECUTE {_lit(f'ALTER ROLE {_q(exec_role)} SET transaction_timeout = {_lit(EXEC_TRANSACTION_TIMEOUT)}')}; "
            "END IF; END $exec_tx_timeout$;")
_READER_GUARDED_GUCS = (
    "search_path", "TimeZone", "DateStyle", "IntervalStyle", "synchronous_commit", "lock_timeout",
    "statement_timeout", "idle_in_transaction_session_timeout", "idle_session_timeout", "transaction_timeout",
    "default_transaction_isolation", "default_transaction_read_only", "row_security", "standard_conforming_strings",
    "client_encoding",
)
_READER_GUC_SNAPSHOT = "ARRAY[" + ", ".join(
    f"COALESCE(pg_catalog.current_setting({_lit(g)}, true), '')" if g == "transaction_timeout"
    else f"pg_catalog.current_setting({_lit(g)})" for g in _READER_GUARDED_GUCS
) + "]"


def _reader_guc_verify(indent: str) -> str:
    """Reader-side tail: refuse when any guarded setting moved since the snapshot taken into `v_guc0`."""
    return (
        f"{indent}IF {_READER_GUC_SNAPSHOT} OPERATOR(pg_catalog.<>) v_guc0 THEN\n"
        f"{indent}  RAISE EXCEPTION 'DEFINER_DRIFT' USING ERRCODE = '42501';\n"
        f"{indent}END IF;"
    )


def _definer_drift_check(indent: str, *, mutating: bool) -> str:
    """Caller-side check immediately after a call into reader-owned code (or code that may fire journal-side RI).

    Every operator is schema-qualified, so the check itself cannot be hijacked by the very search_path change it
    detects. On mutating paths the durability floor (`_check_env_fence`) must still hold as well.
    """
    conds = [
        f"pg_catalog.current_setting('search_path') OPERATOR(pg_catalog.<>) {_lit(ROUTINE_SEARCH_PATH)}",
        f"pg_catalog.current_setting('TimeZone') OPERATOR(pg_catalog.<>) {_lit(ROUTINE_TIMEZONE)}",
        f"pg_catalog.current_setting('DateStyle') OPERATOR(pg_catalog.<>) {_lit(ROUTINE_DATESTYLE)}",
    ]
    if mutating:
        conds.append(
            "(pg_catalog.current_setting('synchronous_commit') OPERATOR(pg_catalog.<>) 'on'"
            " AND pg_catalog.current_setting('synchronous_commit') OPERATOR(pg_catalog.<>) 'remote_apply')"
        )
    joined = f"\n{indent}   OR ".join(conds)
    return (
        f"{indent}IF {joined} THEN\n"
        f"{indent}  RAISE EXCEPTION 'DEFINER_DRIFT' USING ERRCODE = '42501';\n"
        f"{indent}END IF;"
    )


def _extract_rettype(sig_header: str) -> str:
    """Derive canonical pg_catalog format_type(prorettype, NULL) from a routine header."""
    idx = sig_header.upper().find("RETURNS ")
    if idx == -1:
        raise SpecError(f"routine header missing RETURNS clause: {sig_header!r}")
    rt = sig_header[idx + 8 :].strip()
    if rt.upper().startswith("TABLE(") or rt.upper().startswith("TABLE ("):
        return "record"
    return rt.lower()


_LEDGER_TABLE_NAMES = (
    "install_meta", "spec_revisions", "kinds", "action_states", "transitions",
    "bound_tables", "readers", "pools", "verbs", "verb_blocks", "projectors",
    "grants", "tenant_controls", "tenant_limits", "actions", "action_events",
    "admin_events", "projection_receipts", "grant_lineage", "claim_cursors",
    "phantom_meta", "phantom_logins", "phantom_tables", "phantom_keys",
    "phantom_bind", "phantom_tx_gate", "phantom_refuse_once", "phantom_cap",
    "phantom_apply_ctx", "phantom_drafts", "phantom_undo_journal",
)
# W6 (Sol P2): string literals, quoted identifiers and comments are matched first and kept verbatim, so a quoted
# spec value (e.g. a text default 'Read FROM pgcage.actions') is never rewritten.
_LEDGER_ONLY_RE = re.compile(
    r"('(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|--[^\n]*|/\*.*?\*/)"
    r"|\b(FROM|JOIN|UPDATE|DELETE\s+FROM)\s+pgcage\.(" + "|".join(_LEDGER_TABLE_NAMES) + r")\b",
    re.IGNORECASE | re.DOTALL,
)


def _enforce_only_ledger_tables(body: str) -> str:
    """Force `ONLY pgcage.<table>` on every ledger query/update/delete so inheritance children are invisible (Opus NF-2)."""
    return _LEDGER_ONLY_RE.sub(lambda m: m.group(1) or f"{m.group(2)} ONLY pgcage.{m.group(3)}", body)


def _render_routine_with_meta(
    sig_header: str,
    body: str,
    *,
    owner: str,
    tag: str,
    lang: str = "plpgsql",
    volatility: str = "VOLATILE",
    secdef: bool = True,
    lock_timeout: str | None = "2s",
    definer_guard: str | None = None,
    jit_off: bool = False,
    extra_settings: dict[str, str] | None = None,
) -> tuple[str, str, dict[str, Any]]:
    """Return `(create_sql, body_sha256, routine_meta)` for one deterministic routine (Sol B01 / Opus B1+NF-2).

    `definer_guard=<role>` (W2 Fork 1, reader-owned SECURITY DEFINER routines only) wraps the body in an
    outer block with ZERO declarations whose first statement asserts `CURRENT_USER = <role>`. The original
    `DECLARE ... BEGIN ... END` runs nested inside, so a hostile `ALTER FUNCTION ... SECURITY INVOKER SET
    search_path = <attacker schema>` can never evaluate an attacker domain `CHECK` (variable initialization)
    under the caller's identity: the guard raises `42501 DEFINER_DRIFT` before any declaration is entered.
    """
    body_clean = _enforce_only_ledger_tables(body.strip())
    if definer_guard is not None:
        if lang != "plpgsql" or not secdef:
            raise SpecError("definer_guard requires a SECURITY DEFINER plpgsql routine")
        body_clean = (
            "BEGIN\n"
            f"  IF CURRENT_USER OPERATOR(pg_catalog.<>) {_lit(definer_guard)}::pg_catalog.name THEN\n"
            "    RAISE EXCEPTION 'DEFINER_DRIFT' USING ERRCODE = '42501';\n"
            "  END IF;\n"
            f"  {body_clean};\n"
            "END"
        )
    sec_kw = " SECURITY DEFINER" if secdef else ""
    # W4 (Fable F1/F3, Opus F2, Neon A-01): EVERY compiled routine also pins TimeZone and DateStyle, so a caller's
    # `SET TimeZone` can never shift a timestamp `where` / `require` predicate and replies always render in UTC.
    # W5 (Sol A7): and standard_conforming_strings, so its backslash regexes and byte escapes parse the same whatever
    # the caller's string-literal mode. A reader (definer_guard) also pins row_security: a session another binding's
    # hostile owner left with row_security=off cannot change how this binding's policies apply.
    settings = {"search_path": "pg_catalog, pg_temp", "TimeZone": ROUTINE_TIMEZONE, "DateStyle": ROUTINE_DATESTYLE,
                "standard_conforming_strings": "on"}
    if definer_guard is not None:
        settings["row_security"] = "on"
    if secdef and lock_timeout:
        settings["lock_timeout"] = lock_timeout
    if jit_off:
        settings["jit"] = "off"
    if extra_settings:
        settings.update(extra_settings)
    cfg = [f"{k}={v}" for k, v in settings.items()]
    wrapped = _dollar_wrap(tag, body_clean)
    stmt = (
        f"CREATE OR REPLACE FUNCTION {sig_header}\n"
        f"LANGUAGE {lang} {volatility}{sec_kw}\n"
        + "".join(f"SET {k} = {v if k == 'search_path' else _lit(v)}\n" for k, v in settings.items())
        + f"AS {wrapped};"
    )
    digest = hashlib.sha256(body_clean.encode("utf-8")).hexdigest()
    meta: dict[str, Any] = {
        "owner": owner,
        "secdef": secdef,
        "volatility": _VOLATILITY_CODE[volatility.upper()],
        "strict": False,
        "lang": lang,
        "rettype": _extract_rettype(sig_header),
        "config": sorted(cfg),
        "parallel": "u",
        "cost": 100.0,
        "body_sha256": digest,
        "execute_grantees": [],
    }
    return stmt, digest, meta


def _render_routine(sig_header: str, body: str, *, owner: str, tag: str, lang: str = "plpgsql",
                    volatility: str = "VOLATILE", secdef: bool = True, lock_timeout: str | None = "2s") -> tuple[str, str]:
    stmt, digest, _ = _render_routine_with_meta(
        sig_header, body, owner=owner, tag=tag, lang=lang, volatility=volatility, secdef=secdef, lock_timeout=lock_timeout
    )
    return stmt, digest


@dataclass
class CompiledCage:
    spec: CageSpec
    roles: V5RoleRegistry
    table_info: dict[str, TableCatalogInfo]
    coord_key: int
    roles_sql: str
    owner_grants_sql: dict[str, str]  # owner_role -> SQL
    schema_sql: str
    full_install_sql: str
    roles_contract: dict[str, Any]
    descriptor: dict[str, Any]
    routine_digests: dict[str, str]  # regprocedure -> expected body sha256
    compiled_sha256: str
    spec_rev: int = 1
    routine_meta: dict[str, dict[str, Any]] = field(default_factory=dict)
    expected_policy_rows: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    expected_ledger_constraints: dict[str, list[str]] = field(default_factory=dict)
    expected_ledger_indexes: dict[str, list[str]] = field(default_factory=dict)
    contract_format: int = CONTRACT_FORMAT_VERSION
    schema_ir_sha256: str = ""
    phantom_catalog: PhantomCatalog | None = None
    phantom_owner_grants_sql: dict[str, str] = field(default_factory=dict)
    phantom_s4_sql: str = ""


def _build_roles_sql(spec: CageSpec, roles: V5RoleRegistry, *, installer_role: str | None = None,
                     passwords: dict[str, str] | None = None,
                     pg_major: int | None = None) -> tuple[str, dict[str, Any]]:
    """Emit `01_roles.sql` (zero passwords unless explicitly supplied for local install) + `roles.contract.json`."""
    is_pg15 = pg_major is not None and pg_major < 16
    lines = [
        f"-- pgcage {PGCAGE_VERSION} · 01_roles.sql (10 fixed base roles + {len(roles.reader_roles)} per-binding reader roles)",
        f"-- role_prefix={spec.role_prefix!r} · spec_sha256={spec.spec_sha256}",
        "SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);",
        *(
            ["-- PostgreSQL 15 target: createrole_self_grant does not exist before PostgreSQL 16."]
            if is_pg15
            else ["SELECT pg_catalog.set_config('createrole_self_grant', '', true);"]
        ),
        "",
    ]
    conn_limits = {
        roles.exec: 20,
        roles.approver: 10,
        roles.agent_issuer: 5,
        roles.approver_issuer: 5,
        roles.admin: 5,
        roles.auditor: 5,
        roles.worker: 10,
    }
    # W2: honor `[roles.limits.connlimit]` bounds (clamp each lane's default into its declared [min, max]).
    if spec.role_limits is not None:
        for lane, (lo, hi) in spec.role_limits.connlimit_bounds.items():
            rname = f"{roles.prefix}_{lane}"
            if rname in conn_limits:
                conn_limits[rname] = max(lo, min(hi, conn_limits[rname]))
    contract_roles: dict[str, Any] = {}
    for r in roles.definers:
        lines.append(f"CREATE ROLE {_q(r)} NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;")
        contract_roles[r] = {"login": False, "inherit": False, "bypassrls": False, "settings": {}}
    for r in roles.logins:
        pw_clause = f" PASSWORD {_lit(passwords[r])}" if (passwords and r in passwords) else ""
        cl = conn_limits[r]
        lines.append(
            f"CREATE ROLE {_q(r)} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS "
            f"CONNECTION LIMIT {cl}{pw_clause};"
        )
        st_timeout = "15s" if r == roles.auditor else "5s"
        settings = {
            "statement_timeout": st_timeout,
            "lock_timeout": "2s",
            "idle_in_transaction_session_timeout": "10s",
            "default_transaction_isolation": "read committed",
        }
        for k, v in settings.items():
            lines.append(f"ALTER ROLE {_q(r)} SET {k} = {_lit(v)};")
        if r == roles.exec:
            if pg_major is None:
                lines.append(exec_transaction_timeout_sql(r))
            elif pg_major >= 17:
                lines.append(f"ALTER ROLE {_q(r)} SET transaction_timeout = {_lit(EXEC_TRANSACTION_TIMEOUT)};")
        contract_roles[r] = {"login": True, "inherit": False, "bypassrls": False, "connection_limit": cl, "settings": settings}
    if spec.phantom_enabled:
        ph_role_lines, ph_contract_roles = render_phantom_roles_sql(
            spec, roles, installer_role=installer_role, passwords=passwords, pg_major=pg_major,
        )
        lines.extend(ph_role_lines)
        contract_roles.update(ph_contract_roles)
    if installer_role:
        lines.append("")
        if is_pg15:
            lines.append(
                "-- PostgreSQL 15 compatibility: WITH ADMIN OPTION granted (PG 15 lacks WITH INHERIT FALSE, SET FALSE; "
                "upgrade to PostgreSQL 16+ for split-custody membership isolation)."
            )
            for r in roles.all:
                lines.append(f"GRANT {_q(r)} TO {_q(installer_role)} WITH ADMIN OPTION;")
        else:
            lines.append("-- Grant ADMIN-only custody to the migration/install role (INHERIT FALSE, SET FALSE; Opus F1):")
            for r in roles.all:
                lines.append(
                    f"GRANT {_q(r)} TO {_q(installer_role)} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;"
                )
    contract = {
        "format": "pgcage.roles_contract/v1",
        "pgcage_version": PGCAGE_VERSION,
        "role_prefix": spec.role_prefix,
        "spec_sha256": spec.spec_sha256,
        "roles": contract_roles,
    }
    return "\n".join(lines) + "\n", contract


def _build_owner_grants_sql(spec: CageSpec, roles: V5RoleRegistry) -> dict[str, str]:
    """Emit per-table-owner `02_owner_grants_<owner>.sql` (works identically for RLS & non-RLS, Probe 3)."""
    by_owner: dict[str, list[TableSpec]] = {}
    for tkey in sorted(spec.tables.keys()):
        tbl = spec.tables[tkey]
        by_owner.setdefault(tbl.owner, []).append(tbl)
    out: dict[str, str] = {}
    for owner, tlist in sorted(by_owner.items()):
        lines = [
            f"-- pgcage {PGCAGE_VERSION} · 02_owner_grants_{owner}.sql",
            f"-- Run as table owner {_q(owner)} (or via transient SET LOCAL ROLE in set_role mode).",
            "SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);",
        ]
        for tbl in tlist:
            rrole = roles.reader_role(tbl.key)
            all_cols = sorted(set(tbl.columns.keys()) | set(tbl.key_columns) | ({tbl.tenant_column} if tbl.tenant_column else set()))
            cols_sql = ", ".join(_q(c) for c in all_cols)
            pol_name = roles.policy_name(tbl.key)
            lines.extend([
                f"GRANT USAGE ON SCHEMA {_q(tbl.schema)} TO {_q(rrole)};",
                f"GRANT SELECT ({cols_sql}) ON {_rel(tbl.schema, tbl.table)} TO {_q(rrole)};",
                f"DO $og_{tbl.key}$",
                "BEGIN",
                f"  IF (SELECT c.relrowsecurity FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                f"WHERE n.nspname = {_lit(tbl.schema)} AND c.relname = {_lit(tbl.table)}) THEN",
                f"    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid = p.polrelid "
                f"JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                f"WHERE n.nspname = {_lit(tbl.schema)} AND c.relname = {_lit(tbl.table)} AND p.polname = {_lit(pol_name)}) THEN",
                f"      EXECUTE {_lit(f'CREATE POLICY {_q(pol_name)} ON {_rel(tbl.schema, tbl.table)} AS PERMISSIVE FOR SELECT TO {_q(rrole)} USING (true)')};",
                "    END IF;",
                "  END IF;",
                f"END $og_{tbl.key}$;",
            ])
        out[owner] = "\n".join(lines) + "\n"
    return out


def _render_core_decoders_and_kernel(
    spec: CageSpec,
    roles: V5RoleRegistry,
    coord_key: int,
    *,
    meta_out: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Render owner-owned decoders, verifier, logger, and counts-only invariant routines."""
    stmts: list[str] = []
    digests: dict[str, str] = {}

    def add(sig_key: str, header: str, body: str, **kw: Any) -> None:
        if spec.delegation_enabled:
            assert spec.delegation is not None
            if sig_key == "pgcage._verify_grant(text,text[])":
                body = _deleg_transform_verify_grant(body, spec.delegation.max_depth)
            elif sig_key == "pgcage._grant_still_active(bytea)":
                body = _deleg_grant_still_active_body(spec.delegation.max_depth)
        s, d, m = _render_routine_with_meta(header, body, owner=roles.owner, **kw)
        stmts.append(s)
        digests[sig_key] = d
        if meta_out is not None:
            meta_out[sig_key] = m

    # 0. _norm_tenant (single canonical tenant validator/normalizer for mint & limits, Sol B07)
    if spec.tenancy == "single":
        norm_tenant_body = f"""
        BEGIN
          IF p_tenant IS NULL OR p_tenant = {_lit(SINGLE_TENANT_SENTINEL)} THEN
            RETURN {_lit(SINGLE_TENANT_SENTINEL)};
          END IF;
          RAISE EXCEPTION 'BAD_TENANT' USING ERRCODE = '22023';
        END
        """
    elif spec.tenant_type == "uuid":
        norm_tenant_body = f"""
        DECLARE
          u uuid;
        BEGIN
          IF p_tenant IS NULL OR p_tenant = '' OR p_tenant = {_lit(SINGLE_TENANT_SENTINEL)}
             OR pg_catalog.octet_length(p_tenant) > 256 OR p_tenant ~ '[\\x00-\\x1f\\x7f]' THEN
            RAISE EXCEPTION 'BAD_TENANT' USING ERRCODE = '22023';
          END IF;
          BEGIN
            u := p_tenant::pg_catalog.uuid;
          EXCEPTION WHEN invalid_text_representation THEN
            RAISE EXCEPTION 'BAD_TENANT' USING ERRCODE = '22023';
          END;
          RETURN u::pg_catalog.text;
        END
        """
    elif spec.tenant_type == "integer":
        norm_tenant_body = """
        DECLARE
          n integer;
        BEGIN
          IF p_tenant IS NULL OR p_tenant !~ '^(0|-?[1-9][0-9]{0,9})$' THEN
            RAISE EXCEPTION 'BAD_TENANT' USING ERRCODE = '22023';
          END IF;
          BEGIN
            n := p_tenant::pg_catalog.int4;
          EXCEPTION WHEN numeric_value_out_of_range THEN
            RAISE EXCEPTION 'BAD_TENANT' USING ERRCODE = '22023';
          END;
          RETURN n::pg_catalog.text;
        END
        """
    elif spec.tenant_type == "bigint":
        norm_tenant_body = """
        DECLARE
          n bigint;
        BEGIN
          IF p_tenant IS NULL OR p_tenant !~ '^(0|-?[1-9][0-9]{0,18})$' THEN
            RAISE EXCEPTION 'BAD_TENANT' USING ERRCODE = '22023';
          END IF;
          BEGIN
            n := p_tenant::pg_catalog.int8;
          EXCEPTION WHEN numeric_value_out_of_range THEN
            RAISE EXCEPTION 'BAD_TENANT' USING ERRCODE = '22023';
          END;
          RETURN n::pg_catalog.text;
        END
        """
    else:
        norm_tenant_body = f"""
        BEGIN
          IF p_tenant IS NULL OR p_tenant = '' OR p_tenant = {_lit(SINGLE_TENANT_SENTINEL)}
             OR pg_catalog.octet_length(p_tenant) > 256 OR p_tenant ~ '[\\x00-\\x1f\\x7f]' THEN
            RAISE EXCEPTION 'BAD_TENANT' USING ERRCODE = '22023';
          END IF;
          RETURN p_tenant;
        END
        """
    add(
        "pgcage._norm_tenant(text)",
        "pgcage._norm_tenant(p_tenant text) RETURNS text",
        norm_tenant_body,
        tag="fn_norm_tenant", volatility="IMMUTABLE", secdef=False,
    )

    # 1. _encode_key_part
    add(
        "pgcage._encode_key_part(text,text)",
        "pgcage._encode_key_part(p_tag text, p_val text) RETURNS text",
        """
        BEGIN
          IF p_tag IS NULL OR p_val IS NULL THEN
            RAISE EXCEPTION 'BAD_KEY' USING ERRCODE = '22023';
          END IF;
          RETURN p_tag || ':' || pg_catalog.octet_length(p_val)::pg_catalog.text || ':' || p_val;
        END
        """,
        tag="fn_enc_kp", volatility="IMMUTABLE", secdef=False,
    )

    # 2. _args_shape
    add(
        "pgcage._args_shape(jsonb,text[],text[])",
        "pgcage._args_shape(p_args jsonb, p_allowed text[], p_required text[]) RETURNS void",
        """
        DECLARE
          v_k text;
        BEGIN
          IF p_args IS NULL OR pg_catalog.jsonb_typeof(p_args) <> 'object'
             OR pg_catalog.octet_length(p_args::pg_catalog.text) > 8192 THEN
            RAISE EXCEPTION 'BAD_ARGS:shape' USING ERRCODE = '22023';
          END IF;
          FOR v_k IN SELECT k FROM pg_catalog.jsonb_object_keys(p_args) AS k LOOP
            IF NOT (v_k = ANY (p_allowed)) THEN
              RAISE EXCEPTION 'BAD_ARGS:unknown_key' USING ERRCODE = '22023';
            END IF;
          END LOOP;
          FOREACH v_k IN ARRAY p_required LOOP
            IF NOT (p_args ? v_k) OR pg_catalog.jsonb_typeof(p_args -> v_k) = 'null' THEN
              RAISE EXCEPTION 'BAD_ARGS:missing_required' USING ERRCODE = '22023';
            END IF;
          END LOOP;
        END
        """,
        tag="fn_args_shape", volatility="IMMUTABLE", secdef=False,
    )

    # 3. _arg_int (strict scale-0 + safe integer range, Opus F6 / D3)
    add(
        "pgcage._arg_int(jsonb,text,bigint,bigint)",
        "pgcage._arg_int(p_args jsonb, p_key text, p_min bigint, p_max bigint) RETURNS bigint",
        """
        DECLARE
          v jsonb := p_args -> p_key;
          n numeric;
        BEGIN
          IF v IS NULL OR pg_catalog.jsonb_typeof(v) <> 'number' THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          END IF;
          n := (v #>> '{}')::pg_catalog.numeric;
          IF pg_catalog.scale(n) <> 0 OR n < p_min OR n > p_max
             OR n < -9007199254740991 OR n > 9007199254740991 THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          END IF;
          RETURN n::pg_catalog.int8;
        END
        """,
        tag="fn_arg_int", volatility="IMMUTABLE", secdef=False,
    )

    # 4. _arg_id (canonical decimal string for integer PKs, strict UUID, or bounded text — Sol GD-02 / Opus Fork 1)
    add(
        "pgcage._arg_id(jsonb,text,text)",
        "pgcage._arg_id(p_args jsonb, p_key text, p_pg_type text) RETURNS text",
        """
        DECLARE
          v jsonb := p_args -> p_key;
          s text;
          n numeric;
          u uuid;
        BEGIN
          IF v IS NULL OR pg_catalog.jsonb_typeof(v) <> 'string' THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          END IF;
          s := v #>> '{}';
          IF p_pg_type IN ('smallint', 'integer', 'bigint') THEN
            IF s !~ '^(0|-?[1-9][0-9]{0,18})$' THEN
              RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
            END IF;
            n := s::pg_catalog.numeric;
            IF (p_pg_type = 'smallint' AND (n < -32768 OR n > 32767))
               OR (p_pg_type = 'integer' AND (n < -2147483648 OR n > 2147483647))
               OR (p_pg_type = 'bigint' AND (n < -9223372036854775808 OR n > 9223372036854775807)) THEN
              RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
            END IF;
            RETURN n::pg_catalog.int8::pg_catalog.text;
          ELSIF p_pg_type = 'uuid' THEN
            BEGIN
              u := s::pg_catalog.uuid;
            EXCEPTION WHEN invalid_text_representation THEN
              RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
            END;
            RETURN u::pg_catalog.text;
          ELSIF p_pg_type IN ('text', 'character varying') THEN
            IF s = '' OR pg_catalog.octet_length(s) > 256 OR s ~ '[\\x00-\\x1f\\x7f]'
               OR s ~ '[\\u0080-\\u009F\\u061C\\u200B-\\u200F\\u202A-\\u202E\\u2060\\u2066-\\u2069\\uFEFF\\U000E0000-\\U000E007F]' THEN
              RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
            END IF;
            RETURN s;
          END IF;
          RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
        END
        """,
        tag="fn_arg_id", volatility="IMMUTABLE", secdef=False,
    )

    # 5. _arg_text
    add(
        "pgcage._arg_text(jsonb,text,integer)",
        "pgcage._arg_text(p_args jsonb, p_key text, p_max_len integer) RETURNS text",
        """
        DECLARE
          v jsonb := p_args -> p_key;
          s text;
        BEGIN
          IF v IS NULL OR pg_catalog.jsonb_typeof(v) <> 'string' THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          END IF;
          s := v #>> '{}';
          IF pg_catalog.length(s) > p_max_len
             OR s ~ '[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f]'
             OR s ~ '[\\u0080-\\u009F\\u061C\\u200B-\\u200F\\u202A-\\u202E\\u2060\\u2066-\\u2069\\uFEFF\\U000E0000-\\U000E007F]' THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          END IF;
          RETURN s;
        END
        """,
        tag="fn_arg_text", volatility="IMMUTABLE", secdef=False,
    )

    # 6. _arg_enum
    add(
        "pgcage._arg_enum(jsonb,text,text[])",
        "pgcage._arg_enum(p_args jsonb, p_key text, p_vals text[]) RETURNS text",
        """
        DECLARE
          v jsonb := p_args -> p_key;
          s text;
        BEGIN
          IF v IS NULL OR pg_catalog.jsonb_typeof(v) <> 'string' THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          END IF;
          s := v #>> '{}';
          IF NOT (s = ANY (p_vals)) THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          END IF;
          RETURN s;
        END
        """,
        tag="fn_arg_enum", volatility="IMMUTABLE", secdef=False,
    )

    # 7. _arg_bool
    add(
        "pgcage._arg_bool(jsonb,text)",
        "pgcage._arg_bool(p_args jsonb, p_key text) RETURNS boolean",
        """
        DECLARE
          v jsonb := p_args -> p_key;
        BEGIN
          IF v IS NULL OR pg_catalog.jsonb_typeof(v) <> 'boolean' THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          END IF;
          RETURN (v #>> '{}')::pg_catalog.bool;
        END
        """,
        tag="fn_arg_bool", volatility="IMMUTABLE", secdef=False,
    )

    # 8. _arg_uuid
    add(
        "pgcage._arg_uuid(jsonb,text)",
        "pgcage._arg_uuid(p_args jsonb, p_key text) RETURNS text",
        """
        DECLARE
          v jsonb := p_args -> p_key;
          u uuid;
        BEGIN
          IF v IS NULL OR pg_catalog.jsonb_typeof(v) <> 'string' THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          END IF;
          BEGIN
            u := (v #>> '{}')::pg_catalog.uuid;
          EXCEPTION WHEN invalid_text_representation THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          END;
          RETURN u::pg_catalog.text;
        END
        """,
        tag="fn_arg_uuid", volatility="IMMUTABLE", secdef=False,
    )

    # 9. _arg_fmt
    add(
        "pgcage._arg_fmt(jsonb,text,text,integer)",
        "pgcage._arg_fmt(p_args jsonb, p_key text, p_fmt text, p_max_len integer) RETURNS text",
        """
        DECLARE
          v jsonb := p_args -> p_key;
          s text;
        BEGIN
          IF v IS NULL OR pg_catalog.jsonb_typeof(v) <> 'string' THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          END IF;
          s := v #>> '{}';
          IF s = '' OR pg_catalog.length(s) > p_max_len THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          END IF;
          IF p_fmt = 'slug' AND s !~ '^[a-z0-9][a-z0-9_-]{0,63}$' THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          ELSIF p_fmt = 'e164' AND s !~ '^\\+[1-9][0-9]{6,14}$' THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          ELSIF p_fmt = 'ascii_token' AND s !~ '^[A-Za-z0-9._-]{1,128}$' THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          ELSIF p_fmt NOT IN ('slug', 'e164', 'ascii_token') THEN
            RAISE EXCEPTION 'BAD_ARGS:%', p_key USING ERRCODE = '22023';
          END IF;
          RETURN s;
        END
        """,
        tag="fn_arg_fmt", volatility="IMMUTABLE", secdef=False,
    )

    # 10. _verify_grant (supports derived scopes + optional compat_v04 legacy scope aliases)
    compat_map = ""
    if spec.compat_v04:
        compat_map = """
          IF 'orders:read' = ANY (v_eff_scopes) THEN
            v_eff_scopes := v_eff_scopes || ARRAY['read:get_order', 'read:list_orders'];
          END IF;
          IF 'refund:request' = ANY (v_eff_scopes) THEN
            v_eff_scopes := v_eff_scopes || ARRAY['verb:request_refund'];
          END IF;
          IF 'order:hold' = ANY (v_eff_scopes) THEN
            v_eff_scopes := v_eff_scopes || ARRAY['verb:hold_order'];
          END IF;
          IF 'refund:approve' = ANY (v_eff_scopes) THEN
            v_eff_scopes := v_eff_scopes || ARRAY['approve:request_refund'];
          END IF;
          IF 'refund:approve:all' = ANY (v_eff_scopes) THEN
            v_eff_scopes := v_eff_scopes || ARRAY['approve_all:request_refund'];
          END IF;
          IF 'order:hold:release' = ANY (v_eff_scopes) THEN
            v_eff_scopes := v_eff_scopes || ARRAY['release:hold_order'];
          END IF;
          IF 'refund:reconcile' = ANY (v_eff_scopes) THEN
            v_eff_scopes := v_eff_scopes || ARRAY['reconcile:request_refund'];
          END IF;
        """
    add(
        "pgcage._verify_grant(text,text[])",
        "pgcage._verify_grant(p_token text, VARIADIC p_required text[]) "
        "RETURNS TABLE(token_sha256 bytea, tenant_id text, actor text, on_behalf_of text, scope text, scopes text[], pool_caps jsonb)",
        f"""
        DECLARE
          v_hash bytea;
          v_g pgcage.grants;
          v_eff_scopes text[];
          v_match text;
          v_allow_glob boolean;
          v_req_obo boolean;
        BEGIN
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          IF p_token IS NULL OR pg_catalog.octet_length(p_token) < 20 OR pg_catalog.octet_length(p_token) > 128 THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;
          v_hash := pg_catalog.sha256(pg_catalog.convert_to(p_token, 'UTF8'::pg_catalog.name));
          SELECT * INTO v_g FROM pgcage.grants g
           WHERE g.token_sha256 = v_hash AND g.revoked_at IS NULL AND g.expires_at > pg_catalog.clock_timestamp();
          IF NOT FOUND THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;
          SELECT m.allow_global_approver, m.require_on_behalf_of INTO v_allow_glob, v_req_obo
            FROM pgcage.install_meta m LIMIT 1;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;
          -- Enforce tightened policy flags immediately on existing grants (Sol B11)
          IF v_g.tenant_id IS NULL AND NOT COALESCE(v_allow_glob, false) THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;
          v_eff_scopes := v_g.scopes;
          {compat_map}
          SELECT r INTO v_match FROM pg_catalog.unnest(p_required) AS r WHERE r = ANY (v_eff_scopes) LIMIT 1;
          IF v_match IS NULL THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;
          IF COALESCE(v_req_obo, false) AND v_g.on_behalf_of IS NULL
             AND (v_match LIKE 'read:%' OR v_match LIKE 'verb:%') THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;
          RETURN QUERY SELECT v_g.token_sha256, v_g.tenant_id, v_g.actor, v_g.on_behalf_of, v_match, v_eff_scopes, v_g.pool_caps;
        END
        """,
        tag="fn_verify_grant", volatility="VOLATILE", secdef=True,
    )

    # 10b. _grant_still_active (used by _writer_fn after tenant_controls lock wait without granting SELECT on pgcage.grants)
    add(
        "pgcage._grant_still_active(bytea)",
        "pgcage._grant_still_active(p_token_sha256 bytea) RETURNS boolean",
        """
        SELECT EXISTS (
          SELECT 1 FROM pgcage.grants g
           WHERE g.token_sha256 = p_token_sha256
             AND g.revoked_at IS NULL
             AND g.expires_at > pg_catalog.clock_timestamp()
        )
        """,
        tag="fn_grant_active", lang="sql", volatility="VOLATILE", secdef=True,
    )

    # 11. _log_transition (keyed by kind)
    add(
        "pgcage._log_transition(bigint,text,text,text,text,text,jsonb)",
        "pgcage._log_transition(p_action_id bigint, p_kind text, p_from text, p_to text, p_actor_kind text, p_actor text, p_detail jsonb) RETURNS integer",
        """
        DECLARE
          v_seq integer;
        BEGIN
          IF NOT EXISTS (
            SELECT 1 FROM pgcage.transitions t
             WHERE t.kind = p_kind AND t.from_status = p_from AND t.to_status = p_to AND t.actor_kind = p_actor_kind
          ) THEN
            RAISE EXCEPTION 'ILLEGAL_TRANSITION' USING ERRCODE = 'P0409';
          END IF;
          SELECT COALESCE(max(e.seq), 0) + 1 INTO v_seq
            FROM pgcage.action_events e WHERE e.action_id = p_action_id;
          INSERT INTO pgcage.action_events (action_id, seq, from_status, to_status, actor, at, detail)
          VALUES (p_action_id, v_seq, p_from, p_to, p_actor, pg_catalog.clock_timestamp(), COALESCE(p_detail, '{}'::jsonb));
          RETURN v_seq;
        END
        """,
        tag="fn_log_trans", volatility="VOLATILE", secdef=False,
    )

    # 10c. _lock_and_verify_grant_active (W2 Fork 2B, W4 Fable F2): approver/reconciler grant check under a
    # `FOR KEY SHARE` row lock. KEY SHARE never conflicts with the revoking `UPDATE ... SET revoked_at` (a non-key
    # column), so a parked, uncommitted decide/release/resolve can NEVER block or starve revocation of its own
    # credential. Commit-time linearizability is restored by the deferred constraint trigger
    # `pgcage_verify_deciding_grant` (`pgcage._check_deciding_grant_at_commit`): a decision whose grant was
    # revoked (or expired) before its COMMIT is aborted AT COMMIT with 28000 GRANT_INVALID.
    deleg_live = ""
    if spec.delegation_enabled:
        assert spec.delegation is not None
        deleg_live = (
            "\n          IF EXISTS (" + _DELEG_ANCESTOR_DEAD_SQL.format(h="p_token_sha256") + ")\n"
            "             OR EXISTS (" + _DELEG_LINEAGE_INCOMPLETE_SQL.format(h="p_token_sha256") + ")\n"
            f"             OR v_depth > {int(spec.delegation.max_depth)} THEN\n"
            "            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';\n"
            "          END IF;"
        )
    add(
        "pgcage._lock_and_verify_grant_active(bytea)",
        "pgcage._lock_and_verify_grant_active(p_token_sha256 bytea) RETURNS void",
        f"""
        DECLARE
          v_ok boolean;
          v_depth integer;
        BEGIN
          SELECT (g.revoked_at IS NULL AND g.expires_at > pg_catalog.clock_timestamp()),
                 {"g.delegation_depth" if spec.delegation_enabled else "0"}
            INTO v_ok, v_depth
            FROM pgcage.grants g
           WHERE g.token_sha256 = p_token_sha256
             FOR KEY SHARE;
          IF NOT FOUND OR NOT v_ok THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;{deleg_live}
        END
        """,
        tag="fn_lock_verify_grant", secdef=True,
    )

    # 10d. _check_deciding_grant_at_commit (W4 Fable F2): body of the DEFERRABLE INITIALLY DEFERRED constraint
    # trigger `pgcage_verify_deciding_grant` AFTER INSERT ON pgcage.action_events WHEN detail ? 'grant_sha256'.
    # decide_v1 / release_hold_v1 / resolve_reconcile_v1 record the deciding grant's digest in the event; at COMMIT
    # a plain, NON-locking read re-verifies that grant is still unrevoked and unexpired (so it can never be held
    # open to block revocation) and aborts the whole decision with 28000 GRANT_INVALID if it is not.
    # W6 (Sol P1-2): a fresh claim's APPROVED -> CLAIMED event carries `verify_claim_action_id`; at COMMIT the claim
    # aborts if the action's admitting or deciding grant was REVOKED meanwhile (mere expiry never voids an admitted
    # action). W11 AB-1: an AWAITING_APPROVAL -> APPROVED decision aborts the same way (P0409 GRANT_REVOKED), so a
    # revocation that committed while the approver's transaction was open cannot be approved past. Under [delegation]
    # every branch is lineage- and tombstone-aware (W6 A-1).
    deleg_dead = f"\n             OR {_grant_revoked_sql(spec, 'v_gsha')}" if spec.delegation_enabled else ""
    add(
        "pgcage._check_deciding_grant_at_commit()",
        "pgcage._check_deciding_grant_at_commit() RETURNS trigger",
        f"""
        DECLARE
          v_gsha bytea;
          v_aid bigint;
        BEGIN
          IF NEW.detail OPERATOR(pg_catalog.?) 'verify_claim_action_id' THEN
            v_aid := (NEW.detail OPERATOR(pg_catalog.->>) 'verify_claim_action_id')::pg_catalog.int8;
            IF EXISTS (SELECT 1 FROM pgcage.actions a
                        WHERE a.id OPERATOR(pg_catalog.=) v_aid
                          AND {_action_grants_revoked_sql(spec, 'a.id', 'a.grant_sha256')}) THEN
              RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
            END IF;
            RETURN NULL;
          END IF;
          v_gsha := pg_catalog.decode(NEW.detail OPERATOR(pg_catalog.->>) 'grant_sha256', 'hex');
          IF NOT EXISTS (
            SELECT 1 FROM pgcage.grants g
             WHERE g.token_sha256 OPERATOR(pg_catalog.=) v_gsha
               AND g.revoked_at IS NULL
               AND g.expires_at OPERATOR(pg_catalog.>) pg_catalog.clock_timestamp()
          ){deleg_dead} THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;
          IF NEW.from_status OPERATOR(pg_catalog.=) 'AWAITING_APPROVAL'
             AND NEW.to_status OPERATOR(pg_catalog.=) 'APPROVED'
             AND EXISTS (SELECT 1 FROM pgcage.actions a
                          WHERE a.id OPERATOR(pg_catalog.=) NEW.action_id
                            AND {_action_grants_revoked_sql(spec, 'a.id', 'a.grant_sha256')}) THEN
            RAISE EXCEPTION 'GRANT_REVOKED' USING ERRCODE = 'P0409';
          END IF;
          RETURN NULL;
        END
        """,
        tag="fn_check_deciding_grant", secdef=True,
    )

    # 10e. _check_receipt_durability_at_commit (W9R6-A-Opus A-1): body of the DEFERRABLE INITIALLY DEFERRED constraint
    # trigger `pgcage_verify_receipt_durability` on projection receipts. Code that ran later in the projector's
    # transaction (e.g. a bound-table owner's trigger on the projector's DML) must not downgrade the receipt's COMMIT
    # below the cage's durability floor.
    add(
        RECEIPT_DURABILITY_TRIGGER_FN,
        f"{RECEIPT_DURABILITY_TRIGGER_FN} RETURNS trigger",
        """
        BEGIN
          IF pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
            RAISE EXCEPTION 'DURABILITY_DOWNGRADED' USING ERRCODE = '55000';
          END IF;
          RETURN NULL;
        END
        """,
        tag="fn_check_receipt_durability", secdef=True,
    )

    # 12. grant_invariants (thin wrapper over lock-pinnable pgcage.v_grant_invariants view, Sol R1)
    add(
        "pgcage.grant_invariants()",
        "pgcage.grant_invariants() RETURNS jsonb",
        "SELECT invariants FROM pgcage.v_grant_invariants",
        tag="fn_grant_inv", lang="sql", volatility="STABLE", secdef=True, jit_off=True,
    )

    # 13. ledger_invariants (thin wrapper over lock-pinnable pgcage.v_ledger_invariants view, Sol R1)
    add(
        "pgcage.ledger_invariants()",
        "pgcage.ledger_invariants() RETURNS jsonb",
        "SELECT invariants FROM pgcage.v_ledger_invariants",
        tag="fn_ledger_inv", lang="sql", volatility="STABLE", secdef=True, jit_off=True,
    )

    # 14. queue_metrics_v1 (auditor-only aggregate operational health, zero PII/args/subject_keys, P4-B6)
    add(
        "pgcage.queue_metrics_v1()",
        "pgcage.queue_metrics_v1() RETURNS jsonb",
        f"""
        DECLARE
          v_by_vs jsonb;
          v_totals jsonb;
          v_now timestamptz := pg_catalog.clock_timestamp();
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.auditor)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
            'verb', sub.verb, 'status', sub.status, 'count', sub.cnt,
            'oldest_age_seconds', sub.oldest_age_seconds
          ) ORDER BY sub.verb, sub.status), '[]'::jsonb) INTO v_by_vs
          FROM (
            SELECT a.verb, a.status, pg_catalog.count(*)::pg_catalog.int8 AS cnt,
                   CASE WHEN a.status IN ('AWAITING_APPROVAL', 'APPROVED', 'CLAIMED', 'RECONCILE_REQUIRED', 'ACTIVE')
                        THEN GREATEST(0, pg_catalog.floor(EXTRACT(epoch FROM (v_now - pg_catalog.min(a.updated_at))))::pg_catalog.int8)
                        ELSE NULL END AS oldest_age_seconds
              FROM pgcage.actions a
             WHERE a.status IN ('AWAITING_APPROVAL', 'APPROVED', 'CLAIMED', 'RECONCILE_REQUIRED', 'ACTIVE')
             GROUP BY a.verb, a.status
          ) sub;
          SELECT pg_catalog.jsonb_build_object(
            'awaiting_approval', pg_catalog.count(*) FILTER (WHERE a.status = 'AWAITING_APPROVAL'),
            'approved', pg_catalog.count(*) FILTER (WHERE a.status = 'APPROVED'),
            'claimed', pg_catalog.count(*) FILTER (WHERE a.status = 'CLAIMED'),
            'reconcile_required', pg_catalog.count(*) FILTER (WHERE a.status = 'RECONCILE_REQUIRED'),
            'active_holds', pg_catalog.count(*) FILTER (WHERE a.status = 'ACTIVE' AND a.expires_at > v_now),
            'expired_unswept', pg_catalog.count(*) FILTER (
              WHERE ((a.status IN ('AWAITING_APPROVAL', 'APPROVED') AND NOT a.dispatch_uncertain
                      AND NOT EXISTS (SELECT 1 FROM pgcage.projection_receipts pr WHERE pr.action_uid = a.action_uid))
                     OR a.status = 'ACTIVE')
                AND a.expires_at <= v_now
            )
          ) INTO v_totals
          FROM pgcage.actions a
          WHERE a.status IN ('AWAITING_APPROVAL', 'APPROVED', 'CLAIMED', 'RECONCILE_REQUIRED', 'ACTIVE');
          RETURN pg_catalog.jsonb_build_object('ok', true, 'totals', v_totals, 'by_verb_status', v_by_vs);
        END
        """,
        tag="fn_queue_metrics_v1", lang="plpgsql", volatility="VOLATILE", secdef=True,
    )

    # 14b. _journal_contract_check (W2 journal hardening, W4 Neon A-02 / Sol A12; W5 Sol A3: outside the generated
    # `_tc_<binding>` namespace): runtime commit-time bijection contract guard for record_projection_v1. The journal
    # must stay an ordinary, owner-pinned, permanent table with NO inheritance parent/child, NO user trigger, NO
    # rewrite rule, NO row security, and exactly six NOT NULL, non-generated evidence columns (MATCH FULL admits
    # all-NULL ghost postings once NOT NULL is dropped). Both mutual FKs must keep MATCH FULL / NO ACTION / NO ACTION,
    # the exact referencing and referenced evidence column lists, validation, initial deferral, PG 18 enforcement and
    # all four enabled internal RI triggers.
    if spec.journal_binding is not None:
        jkey, journal = spec.journal_binding
        receipt_fk, journal_fk, receipt_unique, journal_unique = journal_constraint_names(jkey)
        jcols_arr = "ARRAY[" + ", ".join(_lit(c) for c in journal.columns) + "]::pg_catalog.name[]"
        rcols_arr = "ARRAY[" + ", ".join(_lit(c) for c in JOURNAL_RECEIPT_COLUMNS) + "]::pg_catalog.name[]"

        def _fk_shape(alias: str, local_cols: str, remote_cols: str) -> str:
            return (
                f"{alias}.contype = 'f' AND {alias}.convalidated AND {alias}.condeferrable AND {alias}.condeferred\n"
                f"                                AND {alias}.confmatchtype = 'f' AND {alias}.confupdtype = 'a' AND {alias}.confdeltype = 'a'\n"
                f"                                AND COALESCE((pg_catalog.to_jsonb({alias}) OPERATOR(pg_catalog.->>) 'conenforced')::pg_catalog.bool, true)\n"
                f"                                AND ARRAY(SELECT a.attname FROM pg_catalog.unnest({alias}.conkey) WITH ORDINALITY AS k(attnum, pos)\n"
                f"                                           JOIN pg_catalog.pg_attribute a ON a.attrelid = {alias}.conrelid AND a.attnum = k.attnum\n"
                f"                                          ORDER BY k.pos) = {local_cols}\n"
                f"                                AND ARRAY(SELECT a.attname FROM pg_catalog.unnest({alias}.confkey) WITH ORDINALITY AS k(attnum, pos)\n"
                f"                                           JOIN pg_catalog.pg_attribute a ON a.attrelid = {alias}.confrelid AND a.attnum = k.attnum\n"
                f"                                          ORDER BY k.pos) = {remote_cols}\n"
                f"                                AND (SELECT pg_catalog.count(*) = 4 AND pg_catalog.bool_and(t.tgisinternal AND t.tgenabled IN ('O', 'A'))\n"
                f"                                       FROM pg_catalog.pg_trigger t WHERE t.tgconstraint = {alias}.oid)"
            )

        add(
            "pgcage._journal_contract_check()",
            "pgcage._journal_contract_check() RETURNS boolean",
            f"""
            SELECT EXISTS (
              SELECT 1 FROM pg_catalog.pg_class jc
                JOIN pg_catalog.pg_namespace jn ON jn.oid = jc.relnamespace
{journal_hygiene_sql(journal, journal_forbidden_schema_owners(spec), journal_max_amount(spec))}
                 AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c1
                              WHERE c1.conrelid = jc.oid AND c1.conname = {_lit(journal_fk)}
                                AND c1.confrelid = 'pgcage.projection_receipts'::pg_catalog.regclass
                                AND {_fk_shape("c1", jcols_arr, rcols_arr)})
                 AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c2
                              WHERE c2.conrelid = jc.oid AND c2.conname = {_lit(journal_unique)} AND c2.contype = 'u')
                 AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c3
                              WHERE c3.conrelid = 'pgcage.projection_receipts'::pg_catalog.regclass
                                AND c3.conname = {_lit(receipt_fk)} AND c3.confrelid = jc.oid
                                AND {_fk_shape("c3", rcols_arr, jcols_arr)})
                 AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c4
                              WHERE c4.conrelid = 'pgcage.projection_receipts'::pg_catalog.regclass
                                AND c4.conname = {_lit(receipt_unique)} AND c4.contype = 'u')
            )
            """,
            tag="fn_journal_contract_check", lang="sql", volatility="STABLE", secdef=False,
        )

    # 15. _decode_subject_parts (strict UTF-8 byte-length framed decoder for P3-4 row re-checks)
    add(
        "pgcage._decode_subject_parts(text)",
        "pgcage._decode_subject_parts(p_framed text) RETURNS text[]",
        """
        DECLARE
          v_raw bytea;
          v_len integer;
          v_pos integer := 3;
          v_c1 integer;
          v_c2 integer;
          v_tag text;
          v_nlen_txt text;
          v_nbytes integer;
          v_val text;
          v_out text[] := ARRAY[]::text[];
        BEGIN
          IF p_framed IS NULL OR pg_catalog.left(p_framed, 2) <> '1|' THEN
            RETURN NULL;
          END IF;
          v_raw := pg_catalog.convert_to(p_framed, 'UTF8'::pg_catalog.name);
          v_len := pg_catalog.octet_length(v_raw);
          IF v_len > 1100 OR v_len < 5 THEN
            RETURN NULL;
          END IF;
          WHILE v_pos <= v_len LOOP
            v_c1 := position(':'::bytea IN pg_catalog.substr(v_raw, v_pos));
            IF v_c1 = 0 THEN RETURN NULL; END IF;
            v_c1 := v_pos + v_c1 - 1;
            v_tag := pg_catalog.convert_from(pg_catalog.substr(v_raw, v_pos, v_c1 - v_pos), 'UTF8'::pg_catalog.name);
            IF v_tag NOT IN ('i2', 'i4', 'i8', 'u', 't') THEN RETURN NULL; END IF;
            v_c2 := position(':'::bytea IN pg_catalog.substr(v_raw, v_c1 + 1));
            IF v_c2 = 0 THEN RETURN NULL; END IF;
            v_c2 := v_c1 + v_c2;
            v_nlen_txt := pg_catalog.convert_from(pg_catalog.substr(v_raw, v_c1 + 1, v_c2 - v_c1 - 1), 'UTF8'::pg_catalog.name);
            IF v_nlen_txt !~ '^(0|[1-9][0-9]{0,2})$' THEN RETURN NULL; END IF;  -- W4 (Neon D-18): canonical decimal
            v_nbytes := v_nlen_txt::integer;
            IF v_c2 + v_nbytes > v_len THEN RETURN NULL; END IF;
            v_val := pg_catalog.convert_from(pg_catalog.substr(v_raw, v_c2 + 1, v_nbytes), 'UTF8'::pg_catalog.name);
            v_out := pg_catalog.array_append(v_out, v_val);
            v_pos := v_c2 + v_nbytes + 1;
            IF v_pos <= v_len THEN
              IF pg_catalog.substr(v_raw, v_pos, 1) <> '|'::bytea OR v_pos = v_len THEN
                RETURN NULL;
              END IF;
              v_pos := v_pos + 1;
            END IF;
          END LOOP;
          IF pg_catalog.cardinality(v_out) < 1 OR pg_catalog.cardinality(v_out) > 4 THEN
            RETURN NULL;
          END IF;
          RETURN v_out;
        END
        """,
        tag="fn_dec_subj_parts", lang="plpgsql", volatility="IMMUTABLE", secdef=False,
    )

    return stmts, digests


def _render_binding_routines(
    spec: CageSpec,
    tbl: TableSpec,
    tinfo: TableCatalogInfo,
    roles: V5RoleRegistry,
    *,
    meta_out: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[str], list[str], dict[str, str]]:
    """Render `_tc_<binding>()` (owner) + `_get_<r>`, `_list_<r>`, `_row_<binding>` (per-binding reader role!)."""
    owner_stmts: list[str] = []
    reader_stmts: list[str] = []
    digests: dict[str, str] = {}
    rrole = roles.reader_role(tbl.key)
    rel_sql = _rel(tbl.schema, tbl.table)
    all_contract_cols = sorted(
        set(tbl.columns.keys()) | set(tbl.key_columns) | ({tbl.tenant_column} if tbl.tenant_column else set())
    )
    bal_cols: set[str] = set()
    req_pred_cols: set[str] = set()
    for v in spec.verbs.values():
        if v.table_key == tbl.key:
            if v.balance is not None:
                bal_cols.add(v.balance.used_or_balance_col)
                if v.balance.limit_col:
                    bal_cols.add(v.balance.limit_col)
            for rp in v.require:
                if rp.op not in ("is_null", "not_null"):
                    req_pred_cols.add(rp.column)

    # 1. Runtime target contract guard pgcage._tc_<binding>() (INVOKER, owned by _owner)
    # P4-F1: enforce attnotnull strictly on key, tenant, balance, and require columns (NOT arbitrary display cols!)
    # P3-12 / W5: no inheritance parent (partitions included)
    # X3-A: for PG ENUM columns, enforce typowner = c.relowner, pinned oid, enum_in/enum_out, exact labels, zero custom cast/op!
    col_checks = []
    for cname in all_contract_cols:
        req_nn = (
            cname in tbl.key_columns
            or cname == tbl.tenant_column
            or cname in bal_cols
            or (cname in req_pred_cols and cname in tinfo.not_null)
        )
        nn_sql = f" AND {_VALID_NOT_NULL_SQL}" if req_nn else ""
        if cname in tinfo.enum_cols:
            ec = tinfo.enum_cols[cname]
            labels_arr = "ARRAY[" + ", ".join(_lit(lb) for lb in ec["labels"]) + "]::pg_catalog.text[]"
            # Sol P1-07: keep non-phantom output 100% byte-identical; use portable (schema, name) identity in phantom mixed cages!
            enum_id_sql = (
                f"tn.nspname = {_lit(ec['schema'])} AND t.typname = {_lit(ec['name'])}"
                if spec.phantom_enabled and ec.get("schema") and ec.get("name")
                else f"t.oid = {int(ec['oid'])}::oid"
            )
            col_checks.append(
                f"(a.attname = {_lit(cname)} AND {enum_id_sql} AND t.typtype = 'e' "
                f"AND t.typowner = c.relowner "
                f"AND t.typinput = 'pg_catalog.enum_in'::regproc AND t.typoutput = 'pg_catalog.enum_out'::regproc"
                f"{nn_sql} "
                f"AND (SELECT pg_catalog.array_agg(en.enumlabel::pg_catalog.text ORDER BY en.enumsortorder) "
                f"FROM pg_catalog.pg_enum en WHERE en.enumtypid = t.oid) = {labels_arr} "
                f"AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_cast pc WHERE pc.oid >= 16384 AND (pc.castsource = t.oid OR pc.casttarget = t.oid) "
                f"AND (pc.castsource < 16384 OR pc.casttarget < 16384 OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc pp JOIN pg_catalog.pg_roles pr ON pr.oid = pp.proowner WHERE pp.oid = pc.castfunc AND (pp.proowner = c.relowner OR pr.rolsuper)))) "
                f"AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_operator po JOIN pg_catalog.pg_roles ro ON ro.oid = po.oprowner WHERE po.oid >= 16384 AND (po.oprleft = t.oid OR po.oprright = t.oid) AND (po.oprowner = c.relowner OR ro.rolsuper OR po.oprnamespace = 'pg_catalog'::pg_catalog.regnamespace)))"
            )
        else:
            ctype = tinfo.col_types[cname]
            if cname in tbl.key_columns or cname == tbl.tenant_column:
                det_sql = f" AND {BUILTIN_DET_COLLATION_SQL}"
            else:
                det_sql = " AND COALESCE(co.collisdeterministic, true)" if ctype in ("text", "character varying") else ""
            col_checks.append(
                f"(a.attname = {_lit(cname)} AND t.typtype = 'b' AND tn.nspname = 'pg_catalog' "
                f"AND pg_catalog.format_type(a.atttypid, NULL) = {_lit(ctype)}{nn_sql}{det_sql})"
            )
    tc_sig = f"pgcage._tc_{tbl.key}()"
    uk_cols = sorted(set(tbl.key_columns) | ({tbl.tenant_column} if tbl.tenant_column else set()))
    tc_body = f"""
      SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname = {_lit(tbl.schema)} AND c.relname = {_lit(tbl.table)}
         AND c.relkind = 'r'
         AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid = c.oid)
         AND pg_catalog.pg_get_userbyid(c.relowner) = {_lit(tbl.owner)}
         AND NOT c.relforcerowsecurity
         AND ({unique_key_index_sql("c.oid", uk_cols)})
         AND (
           SELECT count(*) FROM pg_catalog.pg_attribute a
           JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
           JOIN pg_catalog.pg_namespace tn ON tn.oid = t.typnamespace
           LEFT JOIN pg_catalog.pg_collation co ON co.oid = a.attcollation
          WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
            AND a.attgenerated = ''
            AND ({' OR '.join(col_checks)})
         ) = {len(all_contract_cols)}
      )
    """
    s, d, m = _render_routine_with_meta(
        f"{tc_sig} RETURNS boolean", tc_body, owner=roles.owner,
        tag=f"fn_tc_{tbl.key}", lang="sql", volatility="STABLE", secdef=False,
    )
    owner_stmts.append(s)
    owner_stmts.append(f"REVOKE ALL ON FUNCTION {tc_sig} FROM PUBLIC;")
    owner_stmts.append(f"GRANT EXECUTE ON FUNCTION {tc_sig} TO {_q(rrole)};")
    digests[tc_sig] = d
    if meta_out is not None:
        m["execute_grantees"] = [rrole]
        meta_out[tc_sig] = m

    # 1b. Subject-key decoder pgcage._decode_subject_<binding>(text) -> jsonb (P3-4 row re-checks)
    dec_pairs: list[str] = []
    for kidx, kc in enumerate(tbl.key_columns, start=1):
        if kc != tbl.tenant_column:
            dec_pairs.extend([_lit(kc), f"v_parts[{kidx}]"])
    dec_sig = f"pgcage._decode_subject_{tbl.key}(text)"
    dec_body = f"""
    DECLARE
      v_parts text[];
    BEGIN
      v_parts := pgcage._decode_subject_parts(p_subject_key);
      IF v_parts IS NULL OR pg_catalog.cardinality(v_parts) <> {len(tbl.key_columns)} THEN
        RETURN NULL;
      END IF;
      RETURN pg_catalog.jsonb_build_object({', '.join(dec_pairs)});
    END
    """
    s, d, m = _render_routine_with_meta(
        f"pgcage._decode_subject_{tbl.key}(p_subject_key text) RETURNS jsonb",
        dec_body, owner=roles.owner, tag=f"fn_dec_{tbl.key}", lang="plpgsql", volatility="IMMUTABLE", secdef=False,
    )
    owner_stmts.append(s)
    owner_stmts.append(f"REVOKE ALL ON FUNCTION {dec_sig} FROM PUBLIC;")
    owner_stmts.append(f"GRANT EXECUTE ON FUNCTION {dec_sig} TO {_q(roles.ops_fn)};")
    digests[dec_sig] = d
    if meta_out is not None:
        m["execute_grantees"] = [roles.ops_fn]
        meta_out[dec_sig] = m

    # Key decode helper SQL fragment (requester key components + optional tenant component)
    req_kcols = tbl.requester_key_columns
    key_decls = []
    key_parse = []
    key_where = []
    key_frame_parts = []
    if tbl.tenant_column is not None:
        t_cast = _PG_CAST_SQL[tinfo.col_types[tbl.tenant_column]]
        key_where.append(f"o.{_q(tbl.tenant_column)} OPERATOR(pg_catalog.=) p_tenant::{t_cast}")
    for idx, kc in enumerate(tbl.key_columns):
        ktype = tinfo.col_types[kc]
        kcast = _PG_CAST_SQL[ktype]
        ktag = KEY_TYPE_TAG[ktype]
        if kc == tbl.tenant_column:
            key_frame_parts.append(f"pgcage._encode_key_part({_lit(ktag)}, p_tenant)")
        else:
            key_decls.append(f"  v_k{idx} text;")
            key_parse.append(f"  v_k{idx} := pgcage._arg_id(p_key, {_lit(kc)}, {_lit(ktype)});")
            key_where.append(f"o.{_q(kc)} OPERATOR(pg_catalog.=) v_k{idx}::{kcast}")
            key_frame_parts.append(f"pgcage._encode_key_part({_lit(ktag)}, v_k{idx})")
    req_keys_arr = "ARRAY[" + ", ".join(_lit(c) for c in req_kcols) + "]::text[]"
    framed_expr = "'1|' || " + " || '|' || ".join(key_frame_parts)

    # 2. Private agent_api._row_<binding>(p_tenant text, p_key jsonb) for writer_fn & ops_fn recheck.
    # W2 Fork 1: lives in agent_api (where the reader role keeps NO schema USAGE after finalize, so it can
    # never ALTER/GRANT its own routines by name), carries the DECLARE-less definer guard, and is STABLE
    # (W2 Sol A02) so a caller evaluating row + ledger pending sum in ONE statement sees ONE snapshot.
    row_fields = ["'subject_key'", framed_expr]
    for cname in sorted(tbl.columns.keys()):
        row_fields.extend([_lit(cname), _col_expr(cname, is_enum=(cname in tinfo.enum_cols))])
    row_sig = f"agent_api._row_{tbl.key}(text,jsonb)"
    row_body = f"""
    DECLARE
    {chr(10).join(key_decls)}
      v_res jsonb;
      v_guc0 text[];
      v_guc_fence_ok boolean := false;
    BEGIN
      v_guc0 := {_READER_GUC_SNAPSHOT};
      PERFORM pgcage._args_shape(p_key, {req_keys_arr}, {req_keys_arr});
    {chr(10).join(key_parse)}
      BEGIN
        PERFORM 1 FROM ONLY {rel_sql} o WHERE false;
        IF NOT {tc_sig} THEN
          RAISE EXCEPTION 'TARGET_CONTRACT_DRIFT' USING ERRCODE = '55000';
        END IF;
        BEGIN
          SELECT {_jsonb_obj(row_fields)} INTO STRICT v_res
            FROM ONLY {rel_sql} o
           WHERE {' AND '.join(key_where)};
        EXCEPTION
          WHEN no_data_found THEN
            v_res := NULL;
          WHEN too_many_rows THEN
            RAISE EXCEPTION 'SUBJECT_KEY_NOT_UNIQUE' USING ERRCODE = '55000';
        END;
        IF NOT {tc_sig} THEN
          RAISE EXCEPTION 'TARGET_CONTRACT_DRIFT' USING ERRCODE = '55000';
        END IF;
{_reader_guc_verify("        ")}
        v_guc_fence_ok := true;
        RAISE EXCEPTION '__pgcage_guc_fence__' USING ERRCODE = 'P0999';
      EXCEPTION WHEN SQLSTATE 'P0999' THEN
        IF NOT v_guc_fence_ok THEN
          RAISE;
        END IF;
      END;
      RETURN v_res;
    END
    """
    s, d, m = _render_routine_with_meta(
        f"agent_api._row_{tbl.key}(p_tenant text, p_key jsonb) RETURNS jsonb", row_body,
        owner=rrole, tag=f"fn_row_{tbl.key}", secdef=True, volatility="STABLE", definer_guard=rrole,
    )
    reader_stmts.append(s)
    reader_stmts.append(f"REVOKE ALL ON FUNCTION {row_sig} FROM PUBLIC;")
    reader_stmts.append(f"GRANT EXECUTE ON FUNCTION {row_sig} TO {_q(roles.writer_fn)}, {_q(roles.ops_fn)};")
    digests[row_sig] = d
    if meta_out is not None:
        m["execute_grantees"] = sorted([roles.writer_fn, roles.ops_fn])
        meta_out[row_sig] = m

    # 3. Masked projection JSONB expression for readers (cast-free for PG ENUMs, X3-A!)
    proj_pairs: list[str] = []
    for cname, mask in sorted(tbl.columns.items()):
        proj_pairs.extend([_lit(cname), _render_mask_expr(cname, mask, tinfo.col_types[cname], is_enum=(cname in tinfo.enum_cols))])
    proj_jsonb = _jsonb_obj(proj_pairs)

    # 4. Private reader helpers per declared ReaderSpec (owned by per-binding reader role!)
    for rname, r in sorted(tbl.readers.items()):
        where_extra = [_render_predicate_sql(w, tinfo.col_types[w.column], is_enum=(w.column in tinfo.enum_cols)) for w in r.where]
        if r.mode == "get":
            gsig = f"agent_api._get_{rname}(text,jsonb)"
            all_w = [*key_where, *where_extra]
            gbody = f"""
            DECLARE
            {chr(10).join(key_decls)}
              v_row jsonb;
              v_guc0 text[];
              v_guc_fence_ok boolean := false;
            BEGIN
              v_guc0 := {_READER_GUC_SNAPSHOT};
              PERFORM pgcage._args_shape(p_key, {req_keys_arr}, {req_keys_arr});
            {chr(10).join(key_parse)}
              BEGIN
                PERFORM 1 FROM ONLY {rel_sql} o WHERE false;
                IF NOT {tc_sig} THEN
                  RAISE EXCEPTION 'TARGET_CONTRACT_DRIFT' USING ERRCODE = '55000';
                END IF;
                BEGIN
                  SELECT {proj_jsonb} INTO STRICT v_row
                    FROM ONLY {rel_sql} o
                   WHERE {' AND '.join(all_w)};
                EXCEPTION
                  WHEN no_data_found THEN
                    RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE = 'P0404';
                  WHEN too_many_rows THEN
                    RAISE EXCEPTION 'SUBJECT_KEY_NOT_UNIQUE' USING ERRCODE = '55000';
                END;
                IF NOT {tc_sig} THEN
                  RAISE EXCEPTION 'TARGET_CONTRACT_DRIFT' USING ERRCODE = '55000';
                END IF;
{_reader_guc_verify("                ")}
                v_guc_fence_ok := true;
                RAISE EXCEPTION '__pgcage_guc_fence__' USING ERRCODE = 'P0999';
              EXCEPTION WHEN SQLSTATE 'P0999' THEN
                IF NOT v_guc_fence_ok THEN
                  RAISE;
                END IF;
              END;
              RETURN pg_catalog.jsonb_build_object('ok', true, 'row', v_row);
            END
            """
            s, d, m = _render_routine_with_meta(
                f"agent_api._get_{rname}(p_tenant text, p_key jsonb) RETURNS jsonb",
                gbody, owner=rrole, tag=f"fn_get_{rname}", secdef=True, definer_guard=rrole,
            )
            reader_stmts.append(s)
            reader_stmts.append(f"REVOKE ALL ON FUNCTION {gsig} FROM PUBLIC;")
            reader_stmts.append(f"GRANT EXECUTE ON FUNCTION {gsig} TO {_q(roles.owner)};")
            digests[gsig] = d
            if meta_out is not None:
                m["execute_grantees"] = [roles.owner]
                meta_out[gsig] = m
        else:
            # List reader: static CASE over up to 2^len(filters) <= 8 filter combinations + native PK keyset pagination!
            # P3-9: supports opaque base64 cursor {"_cursor": "..."} for text keys containing control chars / empty / >256 bytes!
            lsig = f"agent_api._list_{rname}(text,jsonb)"
            allowed_list_keys = ["limit", "after", *r.filters]
            allowed_arr = "ARRAY[" + ", ".join(_lit(k) for k in allowed_list_keys) + "]::text[]"
            base_w: list[str] = []
            if tbl.tenant_column is not None:
                t_cast = _PG_CAST_SQL[tinfo.col_types[tbl.tenant_column]]
                base_w.append(f"o.{_q(tbl.tenant_column)} OPERATOR(pg_catalog.=) p_tenant::{t_cast}")
            base_w.extend(where_extra)

            filter_decls = []
            filter_parse = []
            for fi, fc in enumerate(r.filters):
                ftype = tinfo.col_types[fc]
                filter_decls.append(f"  v_f{fi} text;")
                if ftype in ("smallint", "integer", "bigint", "uuid", "text", "character varying"):
                    filter_parse.append(
                        f"  IF p_args ? {_lit(fc)} AND pg_catalog.jsonb_typeof(p_args -> {_lit(fc)}) <> 'null' THEN "
                        f"v_f{fi} := pgcage._arg_id(p_args, {_lit(fc)}, {_lit(ftype)}); v_mask := v_mask + {1 << fi}; END IF;"
                    )
                else:
                    # W4 (Neon A-11): validate the typed cast up front, so a malformed boolean/numeric/date/timestamp
                    # filter is a clean 22023 BAD_ARGS:<col> instead of a raw 22P02/22007/22008 echoing the input.
                    fcast_v = _PG_CAST_SQL.get(ftype, "pg_catalog.text")
                    filter_parse.append(
                        f"  IF p_args ? {_lit(fc)} AND pg_catalog.jsonb_typeof(p_args -> {_lit(fc)}) <> 'null' THEN "
                        f"v_f{fi} := pgcage._arg_text(p_args, {_lit(fc)}, 256); v_mask := v_mask + {1 << fi};\n"
                        f"    BEGIN PERFORM v_f{fi}::{fcast_v}; EXCEPTION WHEN data_exception THEN "
                        f"RAISE EXCEPTION 'BAD_ARGS:%', {_lit(fc)} USING ERRCODE = '22023'; END;\n"
                        f"  END IF;"
                    )

            # Native PK ordering & optional keyset cursor (`after` or opaque `{"_cursor": base64}`)
            order_cols = ", ".join(f"o.{_q(kc)} ASC" for kc in req_kcols)
            after_decls = [f"  v_a{idx} text;" for idx in range(len(req_kcols))]
            after_decls.append("  v_cur_obj jsonb;\n  v_cur_b bytea;\n  v_cur_off integer;\n  v_cur_len integer;\n  v_cur_k text;")
            after_std_parse = [
                f"      PERFORM pgcage._args_shape(p_args -> 'after', {req_keys_arr}, {req_keys_arr});"
            ] + [
                f"      v_a{idx} := pgcage._arg_id(p_args -> 'after', {_lit(kc)}, {_lit(tinfo.col_types[kc])});"
                for idx, kc in enumerate(req_kcols)
            ]
            after_opaque_parse = [
                "      PERFORM pgcage._args_shape(p_args -> 'after', ARRAY['_cursor']::text[], ARRAY['_cursor']::text[]);",
                "      IF pg_catalog.jsonb_typeof(p_args -> 'after' -> '_cursor') <> 'string' "
                "OR pg_catalog.octet_length(p_args -> 'after' ->> '_cursor') > 4096 THEN",
                "        RAISE EXCEPTION 'BAD_ARGS:after' USING ERRCODE = '22023';",
                "      END IF;",
                # W7 (Sol A): the cursor is base64 over (int4 byte length, UTF-8 bytes) per key column, so a key of control
                # characters no longer grows 6x through JSON escapes past the 4096-octet bound this check enforces. The
                # decoded object holds exactly the key columns, so no JSON-escaped `_args_shape` re-check (W8 Neon A-02).
                "      BEGIN",
                "        v_cur_b := pg_catalog.decode(p_args -> 'after' ->> '_cursor', 'base64');",
                "        v_cur_obj := '{}'::jsonb;",
                "        v_cur_off := 0;",
                f"        FOREACH v_cur_k IN ARRAY {req_keys_arr} LOOP",
                "          v_cur_len := ('x' || pg_catalog.encode(pg_catalog.substr(v_cur_b, v_cur_off + 1, 4), 'hex'))::pg_catalog.bit(32)::pg_catalog.int4;",
                "          IF v_cur_len < 0 OR v_cur_off + 4 + v_cur_len > pg_catalog.length(v_cur_b) THEN",
                "            RAISE EXCEPTION 'BAD_ARGS:after' USING ERRCODE = '22023';",
                "          END IF;",
                "          v_cur_obj := v_cur_obj || pg_catalog.jsonb_build_object(v_cur_k, pg_catalog.convert_from("
                "pg_catalog.substr(v_cur_b, v_cur_off + 5, v_cur_len), 'UTF8'::pg_catalog.name));",
                "          v_cur_off := v_cur_off + 4 + v_cur_len;",
                "        END LOOP;",
                "        IF v_cur_off <> pg_catalog.length(v_cur_b) THEN",
                "          RAISE EXCEPTION 'BAD_ARGS:after' USING ERRCODE = '22023';",
                "        END IF;",
                "      EXCEPTION WHEN OTHERS THEN",
                "        RAISE EXCEPTION 'BAD_ARGS:after' USING ERRCODE = '22023';",
                "      END;",
            ]
            for idx, kc in enumerate(req_kcols):
                ktype = tinfo.col_types[kc]
                if ktype in ("text", "character varying"):
                    after_opaque_parse.append(
                        f"      IF pg_catalog.jsonb_typeof(v_cur_obj -> {_lit(kc)}) <> 'string' THEN "
                        f"RAISE EXCEPTION 'BAD_ARGS:after' USING ERRCODE = '22023'; END IF;\n"
                        f"      v_a{idx} := v_cur_obj ->> {_lit(kc)};"
                    )
                else:
                    after_opaque_parse.append(
                        f"      v_a{idx} := pgcage._arg_id(v_cur_obj, {_lit(kc)}, {_lit(ktype)});"
                    )
            after_parse = [
                "    IF pg_catalog.jsonb_typeof(p_args -> 'after') = 'object' AND (p_args -> 'after') ? '_cursor' THEN",
                *after_opaque_parse,
                "    ELSE",
                *after_std_parse,
                "    END IF;",
            ]

            # Tuple comparison (o.k0, o.k1) > (v_a0::t0, v_a1::t1)
            lhs_tup = "(" + ", ".join(f"o.{_q(kc)}" for kc in req_kcols) + ")"
            rhs_tup = "(" + ", ".join(f"v_a{idx}::{_PG_CAST_SQL[tinfo.col_types[kc]]}" for idx, kc in enumerate(req_kcols)) + ")"
            after_pred = f"(NOT v_has_after OR {lhs_tup} > {rhs_tup})"

            # Generate static CASE branches for every filter bitmask (0 .. (1<<len(filters))-1)
            cursor_pairs: list[str] = []
            cursor_frames: list[str] = []
            unsafe_text_checks: list[str] = []
            for kc in req_kcols:
                cursor_pairs.extend([_lit(kc), f"o.{_q(kc)}::pg_catalog.text"])
                utf8 = f"pg_catalog.convert_to(o.{_q(kc)}::pg_catalog.text, 'UTF8'::pg_catalog.name)"
                cursor_frames.append(f"pg_catalog.int4send(pg_catalog.length({utf8})) || {utf8}")
                if tinfo.col_types[kc] in ("text", "character varying"):
                    unsafe_text_checks.append(
                        f"(o.{_q(kc)} = '' OR pg_catalog.octet_length(o.{_q(kc)}) > 256 OR o.{_q(kc)} ~ '[\\x00-\\x1f\\x7f]' "
                        f"OR o.{_q(kc)} ~ {_FORBIDDEN_FORMAT_CHARS_SQL} OR o.{_q(kc)} ~ {_MCP_ONLY_FORBIDDEN_CHARS_SQL})"
                    )
            raw_cursor_expr = f"pg_catalog.jsonb_build_object({', '.join(cursor_pairs)})"
            if unsafe_text_checks:
                cursor_expr = (
                    f"CASE WHEN {' OR '.join(unsafe_text_checks)} THEN "
                    f"pg_catalog.jsonb_build_object('_cursor', pg_catalog.replace(pg_catalog.encode({' || '.join(cursor_frames)}, 'base64'), E'\\n', '')) "
                    f"ELSE {raw_cursor_expr} END"
                )
            else:
                cursor_expr = raw_cursor_expr
            branches = []
            for bitmask in range(1 << len(r.filters)):
                conds = [*base_w, after_pred]
                for fi, fc in enumerate(r.filters):
                    if bitmask & (1 << fi):
                        is_enum_f = fc in tinfo.enum_cols
                        fcast = "pg_catalog.text" if is_enum_f else _PG_CAST_SQL[tinfo.col_types[fc]]
                        conds.append(f"{_col_expr(fc, is_enum=is_enum_f)} OPERATOR(pg_catalog.=) v_f{fi}::{fcast}")
                w_clause = " AND ".join(conds) if conds else "true"
                branches.append(
                    f"    WHEN {bitmask} THEN\n"
                    f"      SELECT COALESCE(pg_catalog.jsonb_agg(sub.j ORDER BY sub.rn), '[]'::jsonb),\n"
                    f"             (SELECT sub2.k FROM (SELECT {cursor_expr} AS k, row_number() OVER (ORDER BY {order_cols}) AS rn\n"
                    f"                                    FROM ONLY {rel_sql} o\n"
                    f"                                   WHERE {w_clause}\n"
                    f"                                   ORDER BY {order_cols}\n"
                    f"                                   LIMIT v_lim) sub2 ORDER BY sub2.rn DESC LIMIT 1)\n"
                    f"        INTO v_rows, v_last_k\n"
                    f"        FROM (SELECT {proj_jsonb} AS j, row_number() OVER (ORDER BY {order_cols}) AS rn\n"
                    f"                FROM ONLY {rel_sql} o\n"
                    f"               WHERE {w_clause}\n"
                    f"               ORDER BY {order_cols}\n"
                    f"               LIMIT v_lim) sub;"
                )

            lbody = f"""
            DECLARE
              v_lim integer := {min(20, r.max_limit)};
              v_mask integer := 0;
              v_has_after boolean := false;
              v_rows jsonb := '[]'::jsonb;
              v_last_k jsonb := NULL;
              v_cnt integer := 0;
              v_guc0 text[];
              v_guc_fence_ok boolean := false;
            {chr(10).join(filter_decls)}
            {chr(10).join(after_decls)}
            BEGIN
              v_guc0 := {_READER_GUC_SNAPSHOT};
              PERFORM pgcage._args_shape(COALESCE(p_args, '{{}}'::jsonb), {allowed_arr}, ARRAY[]::text[]);
              IF p_args ? 'limit' THEN
                v_lim := pgcage._arg_int(p_args, 'limit', 1, {r.max_limit})::integer;
              END IF;
              IF p_args ? 'after' AND pg_catalog.jsonb_typeof(p_args -> 'after') <> 'null' THEN
                v_has_after := true;
            {chr(10).join(after_parse)}
              END IF;
            {chr(10).join(filter_parse)}
              BEGIN
                PERFORM 1 FROM ONLY {rel_sql} o WHERE false;
                IF NOT {tc_sig} THEN
                  RAISE EXCEPTION 'TARGET_CONTRACT_DRIFT' USING ERRCODE = '55000';
                END IF;
                CASE v_mask
            {chr(10).join(branches)}
                END CASE;
                IF NOT {tc_sig} THEN
                  RAISE EXCEPTION 'TARGET_CONTRACT_DRIFT' USING ERRCODE = '55000';
                END IF;
{_reader_guc_verify("                ")}
                v_guc_fence_ok := true;
                RAISE EXCEPTION '__pgcage_guc_fence__' USING ERRCODE = 'P0999';
              EXCEPTION WHEN SQLSTATE 'P0999' THEN
                IF NOT v_guc_fence_ok THEN
                  RAISE;
                END IF;
              END;
              v_cnt := pg_catalog.jsonb_array_length(v_rows);
              RETURN pg_catalog.jsonb_build_object(
                'ok', true, 'rows', v_rows, 'count', v_cnt,
                'next_after', CASE WHEN v_cnt = v_lim THEN v_last_k ELSE NULL END
              );
            END
            """
            s, d, m = _render_routine_with_meta(
                f"agent_api._list_{rname}(p_tenant text, p_args jsonb) RETURNS jsonb",
                lbody, owner=rrole, tag=f"fn_list_{rname}", secdef=True, definer_guard=rrole,
            )
            reader_stmts.append(s)
            reader_stmts.append(f"REVOKE ALL ON FUNCTION {lsig} FROM PUBLIC;")
            reader_stmts.append(f"GRANT EXECUTE ON FUNCTION {lsig} TO {_q(roles.owner)};")
            digests[lsig] = d
            if meta_out is not None:
                m["execute_grantees"] = [roles.owner]
                meta_out[lsig] = m

    return owner_stmts, reader_stmts, digests


_OP_MAP = {"eq": "=", "ne": "<>", "lt": "<", "lte": "<=", "gt": ">", "gte": ">="}


def _row_pred_cond(pred: PredicateSpec, cast: str) -> str:
    """`require` predicate over the reader's `v_row` jsonb, every operator schema-qualified (W4 defense in depth:
    the post-reader code of `_v_<verb>` / `_recheck_verb_row` never resolves an operator through search_path)."""
    col = _lit(pred.column)
    as_text = f"v_row OPERATOR(pg_catalog.->>) {col}"
    as_json = f"v_row OPERATOR(pg_catalog.->) {col}"
    if pred.op == "is_null":
        return f"({as_json} IS NULL OR pg_catalog.jsonb_typeof({as_json}) OPERATOR(pg_catalog.=) 'null')"
    if pred.op == "not_null":
        return f"({as_json} IS NOT NULL AND pg_catalog.jsonb_typeof({as_json}) OPERATOR(pg_catalog.<>) 'null')"
    cexpr = f"({as_text})::{cast}"
    if pred.op in ("in", "not_in"):
        lits = ", ".join(_typed_pred_lit(x, cast) for x in pred.values)
        quant = "OPERATOR(pg_catalog.=) ANY" if pred.op == "in" else "OPERATOR(pg_catalog.<>) ALL"
        return f"({as_text} IS NOT NULL AND {cexpr} {quant} (ARRAY[{lits}]))"
    return (f"({as_text} IS NOT NULL AND {cexpr} OPERATOR(pg_catalog.{_OP_MAP[pred.op]}) "
            f"{_typed_pred_lit(pred.value, cast)})")


def _balance_guard_sql(v: VerbSpec, amount_var: str, on_fail: str, indent: str) -> str:
    """Ceiling / floor balance guard over `v_row` + `v_subj_pending` (schema-qualified operators only)."""
    assert v.balance is not None
    num = "pg_catalog.numeric"
    inf = f"ARRAY['Infinity'::{num}, '-Infinity'::{num}]"

    def bad(var: str) -> str:
        return (f"{var} IS NULL OR {var} OPERATOR(pg_catalog.=) 'NaN'::{num} "
                f"OR {var} OPERATOR(pg_catalog.=) ANY ({inf})")

    if v.balance.mode == "ceiling":
        ucol, lcol = v.balance.used_or_balance_col, v.balance.limit_col
        return (
            f"{indent}v_b_used := (v_row OPERATOR(pg_catalog.->>) {_lit(ucol)})::{num};\n"
            f"{indent}v_b_lim := (v_row OPERATOR(pg_catalog.->>) {_lit(lcol)})::{num};\n"
            f"{indent}IF {bad('v_b_used')}\n"
            f"{indent}   OR {bad('v_b_lim')}\n"
            f"{indent}   OR NOT (((v_b_used OPERATOR(pg_catalog.+) v_subj_pending) OPERATOR(pg_catalog.+) "
            f"{amount_var}::{num}) OPERATOR(pg_catalog.<=) v_b_lim) THEN\n"
            f"{indent}  {on_fail}\n"
            f"{indent}END IF;"
        )
    bcol = v.balance.used_or_balance_col
    return (
        f"{indent}v_b_used := (v_row OPERATOR(pg_catalog.->>) {_lit(bcol)})::{num};\n"
        f"{indent}IF {bad('v_b_used')}\n"
        f"{indent}   OR NOT (((v_b_used OPERATOR(pg_catalog.-) v_subj_pending) OPERATOR(pg_catalog.-) "
        f"{amount_var}::{num}) OPERATOR(pg_catalog.>=) {v.balance.min_after}::{num}) THEN\n"
        f"{indent}  {on_fail}\n"
        f"{indent}END IF;"
    )


def _render_verb_helper(
    spec: CageSpec,
    v: VerbSpec,
    table_info: dict[str, TableCatalogInfo],
    roles: V5RoleRegistry,
    *,
    meta_out: dict[str, dict[str, Any]] | None = None,
) -> tuple[str, str, str]:
    """Render private `pgcage._v_<verb>(...)` owned by `<prefix>_writer_fn` (ZERO app-table ACLs!)."""
    pool = spec.pools[v.pool]
    allowed_args = sorted(v.args.keys())
    required_args = [k for k, a in sorted(v.args.items()) if not a.has_default]
    allowed_arr = "ARRAY[" + ", ".join(_lit(k) for k in allowed_args) + "]::text[]"
    req_arr = "ARRAY[" + ", ".join(_lit(k) for k in required_args) + "]::text[]"

    arg_decls: list[str] = []
    arg_decodes: list[str] = []
    canon_pairs: list[str] = []
    for aname, a in sorted(v.args.items()):
        vvar = f"v_a_{aname}"
        if a.type == "int":
            arg_decls.append(f"  {vvar} bigint;")
            dec = f"pgcage._arg_int(v_in_args, {_lit(aname)}, {a.min_val}, {a.max_val})"
        elif a.type == "text":
            arg_decls.append(f"  {vvar} text;")
            dec = f"pgcage._arg_text(v_in_args, {_lit(aname)}, {a.max_len})"
        elif a.type == "enum":
            arg_decls.append(f"  {vvar} text;")
            vals_arr = "ARRAY[" + ", ".join(_lit(x) for x in a.values) + "]::text[]"
            dec = f"pgcage._arg_enum(v_in_args, {_lit(aname)}, {vals_arr})"
        elif a.type == "bool":
            arg_decls.append(f"  {vvar} boolean;")
            dec = f"pgcage._arg_bool(v_in_args, {_lit(aname)})"
        elif a.type == "uuid":
            arg_decls.append(f"  {vvar} text;")
            dec = f"pgcage._arg_uuid(v_in_args, {_lit(aname)})"
        else:  # format
            arg_decls.append(f"  {vvar} text;")
            dec = f"pgcage._arg_fmt(v_in_args, {_lit(aname)}, {_lit(a.fmt)}, {a.max_len})"

        if a.has_default:
            arg_decodes.append(
                f"  IF v_in_args ? {_lit(aname)} THEN {vvar} := {dec}; ELSE {vvar} := {_lit(a.default)}; END IF;"
            )
        else:
            arg_decodes.append(f"  {vvar} := {dec};")
        canon_pairs.extend([_lit(aname), vvar])

    # Amount & subject derivation
    if v.kind == "hold":
        amount_expr = "0::bigint"
    elif pool.unit == "count":
        amount_expr = "1::bigint"
    else:
        amount_expr = f"v_a_{v.amount_arg}"

    subj_pre_decls: list[str] = []
    subj_pre_code: list[str] = []
    if v.table_key is not None:
        tbl = spec.tables[v.table_key]
        tinfo = table_info[v.table_key]
        req_kcols = tbl.requester_key_columns
        req_keys_arr = "ARRAY[" + ", ".join(_lit(c) for c in req_kcols) + "]::text[]"
        frame_parts: list[str] = []
        subj_pre_code.append("  IF p_subject IS NULL OR pg_catalog.jsonb_typeof(p_subject) <> 'object' THEN")
        subj_pre_code.append("    RAISE EXCEPTION 'BAD_ARGS:subject' USING ERRCODE = '22023';")
        subj_pre_code.append("  END IF;")
        subj_pre_code.append(f"  PERFORM pgcage._args_shape(p_subject, {req_keys_arr}, {req_keys_arr});")
        for idx, kc in enumerate(tbl.key_columns):
            ktype = tinfo.col_types[kc]
            ktag = KEY_TYPE_TAG[ktype]
            if kc == tbl.tenant_column:
                frame_parts.append(f"pgcage._encode_key_part({_lit(ktag)}, p_tenant)")
            else:
                subj_pre_decls.append(f"  v_sk{idx} text;")
                subj_pre_code.append(f"  v_sk{idx} := pgcage._arg_id(p_subject, {_lit(kc)}, {_lit(ktype)});")
                frame_parts.append(f"pgcage._encode_key_part({_lit(ktag)}, v_sk{idx})")
        subj_pre_code.append("  v_subject_key := '1|' || " + " || '|' || ".join(frame_parts) + ";")
        subj_setup = f"""
          v_row := agent_api._row_{v.table_key}(p_tenant, p_subject);
          -- W4 (Fable F1, Opus F2, Neon A-01): the reader ran code its bound-table owner controls; refuse if it moved
          -- search_path / TimeZone / DateStyle or the durability floor before ANY further statement runs here.
{_definer_drift_check("          ", mutating=True)}
          IF v_row IS NULL THEN
            RAISE EXCEPTION 'NOT_FOUND_OR_INELIGIBLE' USING ERRCODE = 'P0404';
          END IF;
        """
        # Row preconditions on v_row jsonb (schema-qualified operators only)
        guard_stmts: list[str] = []
        for pred in v.require:
            cast = _PG_CAST_SQL[tinfo.col_types[pred.column]]
            guard_stmts.append(
                f"  IF NOT ({_row_pred_cond(pred, cast)}) THEN "
                "RAISE EXCEPTION 'NOT_FOUND_OR_INELIGIBLE' USING ERRCODE = 'P0404'; END IF;"
            )
        # Hold interlock check (P3-2: only live unexpired ACTIVE holds block!)
        if v.blocked_by:
            hb_arr = "ARRAY[" + ", ".join(_lit(h) for h in v.blocked_by) + "]::pg_catalog.text[]"
            guard_stmts.append(
                f"  IF EXISTS (SELECT 1 FROM pgcage.actions h WHERE h.tenant_id OPERATOR(pg_catalog.=) p_tenant "
                f"AND h.verb OPERATOR(pg_catalog.=) ANY ({hb_arr}) "
                f"AND h.subject_key OPERATOR(pg_catalog.=) v_subject_key AND h.status OPERATOR(pg_catalog.=) 'ACTIVE' "
                f"AND h.expires_at OPERATOR(pg_catalog.>) v_now) THEN\n"
                f"    RAISE EXCEPTION 'SUBJECT_ON_HOLD' USING ERRCODE = 'P0423';\n"
                f"  END IF;"
            )
        # Balance guard keyed on balance_id (Fork 3 D2 fix). W2 A01: an expired-but-unswept reservation keeps
        # reserving until expire_stale_v1's row-locked EXPIRED transition (mutually exclusive with claim_v1),
        # so a lazily "expired" row can never be double-spent by a racing fresh claim.
        if v.balance is not None:
            bid = v.balance_id
            reserving = "ARRAY['AWAITING_APPROVAL', 'APPROVED', 'CLAIMED', 'RECONCILE_REQUIRED']::pg_catalog.text[]"
            guard_stmts.append(
                f"  SELECT COALESCE(pg_catalog.sum(a.amount), 0)::pg_catalog.numeric INTO v_subj_pending\n"
                f"    FROM pgcage.actions a\n"
                f"   WHERE a.tenant_id OPERATOR(pg_catalog.=) p_tenant AND a.balance_id OPERATOR(pg_catalog.=) {_lit(bid)}\n"
                f"     AND a.subject_key OPERATOR(pg_catalog.=) v_subject_key\n"
                f"     AND ((a.status OPERATOR(pg_catalog.=) ANY ({reserving})\n"
                f"           AND NOT (a.status OPERATOR(pg_catalog.=) ANY (ARRAY['CLAIMED', 'RECONCILE_REQUIRED']::pg_catalog.text[])\n"
                f"                    AND a.projection_confirmed\n"
                f"                    AND EXISTS (SELECT 1 FROM pgcage.verbs vb WHERE vb.verb OPERATOR(pg_catalog.=) a.verb\n"
                f"                                  AND vb.requires_projection)))\n"
                f"          OR (a.status OPERATOR(pg_catalog.=) 'EXECUTED' AND NOT a.projection_confirmed));"
            )
            guard_stmts.append(_balance_guard_sql(v, "v_amount",
                                                  "RAISE EXCEPTION 'GUARD_EXCEEDED' USING ERRCODE = 'P0422';", "  "))
    else:
        subj_pre_code.append("  IF p_subject IS NOT NULL AND pg_catalog.jsonb_typeof(p_subject) <> 'null' THEN")
        subj_pre_code.append("    RAISE EXCEPTION 'BAD_ARGS:unexpected_subject' USING ERRCODE = '22023';")
        subj_pre_code.append("  END IF;")
        subj_pre_code.append(
            f"  v_subject_key := v_a_{v.subject_arg}::pg_catalog.text;"
            if v.subject_arg is not None else "  v_subject_key := NULL;"
        )
        subj_setup = ""
        guard_stmts = []

    fence_lock = "FOR UPDATE" if v.kind == "hold" else "FOR NO KEY UPDATE"
    canon_args_expr = _jsonb_obj(canon_pairs)
    if v.kind == "hold":
        # P3-1 (hold pool_caps), P3-2 (live expires_at > v_now + expire stale hold on subject under fence), P3-14 (budget reply)
        budget_block = f"""
          SELECT count(*)::bigint INTO v_used_count
            FROM pgcage.actions a
           WHERE a.tenant_id = p_tenant AND a.pool = {_lit(v.pool)}
             AND a.status = 'ACTIVE' AND a.expires_at > v_now;
          v_used_units := v_used_count;
          IF v_used_count + 1 > v_cap_count THEN
            RAISE EXCEPTION 'BUDGET_EXCEEDED:POOL' USING ERRCODE = 'P0402';
          END IF;
          IF p_pool_caps IS NOT NULL AND p_pool_caps ? {_lit(v.pool)} THEN
            SELECT count(*)::numeric INTO v_grant_used
              FROM pgcage.actions a
             WHERE a.grant_sha256 = p_grant_sha256 AND a.pool = {_lit(v.pool)}
               AND a.status = 'ACTIVE' AND a.expires_at > v_now;
            IF v_grant_used + 1 > (p_pool_caps ->> {_lit(v.pool)})::numeric THEN
              RAISE EXCEPTION 'BUDGET_EXCEEDED:GRANT_CAP' USING ERRCODE = 'P0402';
            END IF;
          END IF;
          v_status := 'ACTIVE';
        """
        pre_insert_hold_sweep = (
            f"      PERFORM pgcage._expire_subject_holds(p_tenant, {_lit(v.name)}, v_subject_key, v_now);"
        )
        reply_used_units_expr = "(v_used_count OPERATOR(pg_catalog.+) 1)::pg_catalog.int8"
        reply_cap_units_expr = "v_cap_count::pg_catalog.int8"
    else:
        # W2 A01: reservations are released ONLY by expire_stale_v1's row-locked EXPIRED transition.
        budget_block = f"""
          SELECT COALESCE(sum(u.amt), 0)::numeric, COALESCE(sum(u.cnt), 0)::bigint
            INTO v_used_units, v_used_count
            FROM (
              SELECT COALESCE(sum(a.amount), 0)::numeric AS amt, count(*)::bigint AS cnt
                FROM pgcage.actions a
               WHERE a.tenant_id = p_tenant AND a.pool = {_lit(v.pool)}
                 AND a.status IN ('AWAITING_APPROVAL', 'APPROVED', 'CLAIMED', 'RECONCILE_REQUIRED')
              UNION ALL
              SELECT COALESCE(sum(a.amount), 0)::numeric AS amt, count(*)::bigint AS cnt
                FROM pgcage.actions a
               WHERE a.tenant_id = p_tenant AND a.pool = {_lit(v.pool)}
                 AND a.status = 'EXECUTED'
                 AND a.executed_at > v_now - pg_catalog.make_interval(secs => v_pool.window_seconds)
            ) u;
          IF v_used_units + v_amount::numeric > v_cap_units::numeric OR v_used_count + 1 > v_cap_count THEN
            RAISE EXCEPTION 'BUDGET_EXCEEDED:POOL' USING ERRCODE = 'P0402';
          END IF;
          IF p_pool_caps IS NOT NULL AND p_pool_caps ? {_lit(v.pool)} THEN
            SELECT COALESCE(sum(a.amount), 0)::numeric INTO v_grant_used
              FROM pgcage.actions a
             WHERE a.grant_sha256 = p_grant_sha256 AND a.pool = {_lit(v.pool)}
               AND a.status IN ('AWAITING_APPROVAL', 'APPROVED', 'CLAIMED', 'RECONCILE_REQUIRED', 'EXECUTED');
            IF v_grant_used + v_amount::numeric > (p_pool_caps ->> {_lit(v.pool)})::numeric THEN
              RAISE EXCEPTION 'BUDGET_EXCEEDED:GRANT_CAP' USING ERRCODE = 'P0402';
            END IF;
          END IF;
          v_status := CASE
            WHEN v_verb.auto_mode = 'auto' THEN 'APPROVED'
            WHEN v_verb.auto_mode = 'human' THEN 'AWAITING_APPROVAL'
            WHEN v_amount <= v_verb.auto_max_units THEN 'APPROVED'
            ELSE 'AWAITING_APPROVAL'
          END;
        """
        pre_insert_hold_sweep = ""
        reply_used_units_expr = "(v_used_units OPERATOR(pg_catalog.+) v_amount::pg_catalog.numeric)::pg_catalog.int8"
        reply_cap_units_expr = "v_cap_units"

    # W2 4B: a pool declaring `override_max` clamps the effective cap at RUNTIME too, so a tenant_limits row
    # written before override_max existed (or lowered) can never lift the cap past the spec bound. cap_count
    # is compared as int8 because override_max may exceed the int4 range of tenant_limits.cap_count.
    if pool.override_max is not None:
        omax = int(pool.override_max)
        cap_units_expr = f"LEAST(COALESCE(v_limits.cap_units, v_pool.cap_units), {omax}::bigint)"
        cap_count_expr = (f"LEAST(COALESCE(v_limits.cap_count, v_pool.cap_count)::pg_catalog.int8, "
                          f"{omax}::pg_catalog.int8)::pg_catalog.int4")
    else:
        cap_units_expr = "COALESCE(v_limits.cap_units, v_pool.cap_units)"
        cap_count_expr = "COALESCE(v_limits.cap_count, v_pool.cap_count)"

    guards_sql = chr(10).join(guard_stmts)
    # W5 (Neon A-04): the static per-action maximum is refused before any delegation walk or bound-row lookup in BOTH
    # modes (no row-existence or balance oracle on an out-of-range amount; the policy witness's evaluation order).
    max_single_check = "" if v.kind == "hold" else """
      IF v_amount > v_verb.max_single_units THEN
        RAISE EXCEPTION 'EXCEEDS_MAX_SINGLE' USING ERRCODE = '22023';
      END IF;"""
    if spec.delegation_enabled:
        # W4 (Opus F3): with [delegation], the subject + bound-row preconditions run BEFORE the tenant pool check,
        # so a delegated key probing a nonexistent/ineligible subject always gets NOT_FOUND_OR_INELIGIBLE and
        # learns nothing about tenant pool headroom (its own slice caps already ran inside `_deleg_admit`).
        admission_sql = f"""-- W4 (Opus F3): subject/row preconditions BEFORE the tenant pool cap (no headroom oracle).
      {subj_setup}
      {guards_sql}
      {budget_block}"""
    else:
        admission_sql = f"""-- P3-3: evaluate cheap budget & grant caps BEFORE reading bound row or running row/balance guards!
      {budget_block}
      {subj_setup}
      {guards_sql}"""

    ph_admit_line = ""
    if v.synthetic and v.name == "phantom_apply":
        ph_admit_line = (
            "\n      PERFORM pgcage._ph_admit('phantom_apply', p_tenant, v_a_draft_uid::pg_catalog.uuid, "
            "v_a_diff_sha256, v_a_row_count, v_uid, p_actor, p_on_behalf_of, NULL::pg_catalog.uuid);"
        )
    elif v.synthetic and v.name == "phantom_undo":
        ph_admit_line = (
            "\n      PERFORM pgcage._ph_admit('phantom_undo', p_tenant, v_a_draft_uid::pg_catalog.uuid, "
            "v_a_diff_sha256, v_a_row_count, v_uid, p_actor, p_on_behalf_of, v_a_target_action_uid::pg_catalog.uuid);"
        )
    sig_key = f"pgcage._v_{v.name}(bytea,text,text,text,jsonb,text,jsonb,jsonb)"
    body = f"""
    DECLARE
      v_in_args jsonb := COALESCE(p_args, '{{}}'::jsonb);
      v_args jsonb;
      v_hash bytea;
      v_row jsonb;
      v_subject_key text;
      v_amount bigint;
      v_existing pgcage.actions;
      v_pool pgcage.pools;
      v_verb pgcage.verbs;
      v_limits pgcage.tenant_limits;
      v_cap_units bigint;
      v_cap_count integer;
      v_used_units numeric := 0;
      v_used_count bigint := 0;
      v_grant_used numeric := 0;
      v_subj_pending numeric := 0;
      v_b_used numeric;
      v_b_lim numeric;
      v_status text;
      v_now timestamptz;
      v_uid uuid;
      v_id bigint;
      v_pass integer;
      v_rev integer;
    {chr(10).join(arg_decls)}
    {chr(10).join(subj_pre_decls)}
    BEGIN
      PERFORM pgcage._args_shape(v_in_args, {allowed_arr}, {req_arr});
    {chr(10).join(arg_decodes)}
    {chr(10).join(subj_pre_code)}
      v_amount := {amount_expr};
      v_args := {canon_args_expr};
      v_hash := pg_catalog.sha256(pg_catalog.convert_to(v_args::pg_catalog.text, 'UTF8'::pg_catalog.name));

      -- W7 (Opus A-1, Fable F2): pass 1 resolves an idempotent REPLAY (or its P0409 mismatch) BEFORE the tenant fence,
      -- so a replay never holds the fence at zero budget cost; pass 2 takes the fence and re-checks under it.
      FOR v_pass IN 1..2 LOOP
      IF v_pass = 2 THEN
      -- Per-tenant serialization fence (GD-03 / live D2 proof!)
      INSERT INTO pgcage.tenant_controls (tenant_id) VALUES (p_tenant) ON CONFLICT (tenant_id) DO NOTHING;
      PERFORM 1 FROM pgcage.tenant_controls tc WHERE tc.tenant_id = p_tenant {fence_lock};

      -- Re-check active grant AFTER lock wait (GD-03, via owner SECURITY DEFINER helper)
      IF NOT pgcage._grant_still_active(p_grant_sha256) THEN
        RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
      END IF;
      END IF;

      -- Idempotent replay check (P3-6: same grant OR same canonical actor + on_behalf_of only!)
      SELECT * INTO v_existing FROM pgcage.actions a
       WHERE a.tenant_id = p_tenant AND a.operation_id = p_operation_id;
      IF FOUND THEN
        IF v_existing.verb <> {_lit(v.name)}
           OR v_existing.args_sha256 <> v_hash
           OR v_existing.subject_key IS DISTINCT FROM v_subject_key
           OR (v_existing.grant_sha256 <> p_grant_sha256
               AND NOT ({_ci('v_existing.requested_by')} = {_ci('p_actor')}
                        AND v_existing.on_behalf_of IS NOT DISTINCT FROM p_on_behalf_of)) THEN
          RAISE EXCEPTION 'CONFLICT' USING ERRCODE = 'P0409';
        END IF;
        RETURN pg_catalog.jsonb_build_object(
          'ok', true, 'status', 'REPLAY', 'action_id', v_existing.id, 'action_uid', v_existing.action_uid,
          'verb', v_existing.verb, 'pool', v_existing.pool,
          'action_status', v_existing.status, 'external_ref', v_existing.external_ref
        );
      END IF;
      END LOOP;

      SELECT * INTO v_verb FROM pgcage.verbs vb WHERE vb.verb = {_lit(v.name)};
      IF NOT FOUND OR v_verb.retired_rev IS NOT NULL THEN
        RAISE EXCEPTION 'VERB_RETIRED' USING ERRCODE = '22023';
      END IF;{max_single_check}
      SELECT * INTO v_pool FROM pgcage.pools pl WHERE pl.pool = v_verb.pool;
      SELECT * INTO v_limits FROM pgcage.tenant_limits tl WHERE tl.tenant_id = p_tenant AND tl.pool = v_verb.pool;
      IF FOUND AND v_limits.paused THEN
        RAISE EXCEPTION 'PAUSED' USING ERRCODE = 'P0423';
      END IF;
      v_cap_units := {cap_units_expr};
      v_cap_count := {cap_count_expr};

      v_now := pg_catalog.clock_timestamp();
      {admission_sql}
      {pre_insert_hold_sweep}

      SELECT COALESCE(pg_catalog.max(r.rev), 1) INTO v_rev FROM pgcage.spec_revisions r;
      v_uid := pg_catalog.gen_random_uuid();{ph_admit_line}
      BEGIN
        INSERT INTO pgcage.actions (
          action_uid, tenant_id, operation_id, verb, pool, binding, balance_id, subject_key,
          amount, args, args_sha256, status, grant_sha256, requested_by, on_behalf_of,
          claim_generation, attempts, dispatch_uncertain, projection_confirmed, spec_rev,
          expires_at, created_at, updated_at
        ) VALUES (
          v_uid, p_tenant, p_operation_id, {_lit(v.name)}, {_lit(v.pool)}, {_lit(v.table_key)},
          {_lit(v.balance_id)}, v_subject_key, v_amount, v_args, v_hash, v_status,
          p_grant_sha256, p_actor, p_on_behalf_of, 0, 0, false,
          {('false' if v.requires_projection else 'true')}, v_rev,
          v_now OPERATOR(pg_catalog.+) pg_catalog.make_interval(secs => v_verb.ttl_seconds), v_now, v_now
        ) RETURNING id INTO v_id;
      EXCEPTION WHEN unique_violation THEN
        RAISE EXCEPTION 'ALREADY_HELD_OR_CONFLICT' USING ERRCODE = 'P0409';
      END;

      -- W5 (Fable A-1): the admitting grant's digest arms pgcage_verify_deciding_grant, so an admission still
      -- uncommitted when its grant is revoked aborts at COMMIT (re-deferred: a prior SET CONSTRAINTS ALL IMMEDIATE).
      {_DEFER_DECIDING_GRANT}
      INSERT INTO pgcage.action_events (action_id, seq, from_status, to_status, actor, at, detail)
      VALUES (v_id, 1, NULL, v_status, p_actor, v_now,
              pg_catalog.jsonb_build_object('verb', {_lit(v.name)}, 'pool', {_lit(v.pool)},
                                            'amount', v_amount, 'on_behalf_of', p_on_behalf_of,
                                            'grant', pg_catalog.encode(pg_catalog.substr(p_grant_sha256, 1, 6), 'hex'),
                                            'grant_sha256', pg_catalog.encode(p_grant_sha256, 'hex')));

      RETURN pg_catalog.jsonb_build_object(
        'ok', true, 'status', v_status, 'action_id', v_id, 'action_uid', v_uid,
        'verb', {_lit(v.name)}, 'pool', {_lit(v.pool)},
        'budget_used_units', {reply_used_units_expr},
        'budget_cap_units', {reply_cap_units_expr},
        'budget_used_count', v_used_count OPERATOR(pg_catalog.+) 1,
        'budget_cap_count', v_cap_count,
        'expires_at', v_now OPERATOR(pg_catalog.+) pg_catalog.make_interval(secs => v_verb.ttl_seconds)
      );
    END
    """
    if spec.delegation_enabled:
        body = _deleg_transform_verb_body(body, v)
    stmt, digest, meta = _render_routine_with_meta(
        f"pgcage._v_{v.name}(p_grant_sha256 bytea, p_tenant text, p_actor text, p_on_behalf_of text, "
        f"p_pool_caps jsonb, p_operation_id text, p_subject jsonb, p_args jsonb) RETURNS jsonb",
        body, owner=roles.writer_fn, tag=f"fn_v_{v.name}", secdef=False,
    )
    if meta_out is not None:
        meta["execute_grantees"] = []
        meta_out[sig_key] = meta
    return sig_key, stmt, digest


def _render_public_dispatchers(
    spec: CageSpec,
    roles: V5RoleRegistry,
    coord_key: int,
    compiled_sha_placeholder: str,
    *,
    meta_out: dict[str, dict[str, Any]] | None = None,
    table_info: dict[str, TableCatalogInfo] | None = None,
) -> tuple[list[str], list[str], dict[str, str]]:
    """Render frozen `*_v1` agent dispatchers: `get_v1`, `list_v1`, `describe_v1` (owner) & `submit_v1` (writer_fn)."""
    coord = _coord_preamble(spec)
    owner_stmts: list[str] = []
    writer_stmts: list[str] = []
    digests: dict[str, str] = {}

    deleg = spec.delegation_enabled
    # W2 4A: a subject-pinned delegated key reads ONLY its pinned row of its pinned binding. The owner frames
    # the canonical subject key itself (identical to `_v_<verb>` framing) BEFORE calling the reader helper.
    pin_exists = (
        "EXISTS (SELECT 1 FROM pgcage.grant_lineage l JOIN pgcage.grants a ON a.token_sha256 = l.ancestor_sha256\n"
        "                       WHERE l.descendant_sha256 = g.token_sha256 AND a.pinned_subject_key IS NOT NULL{extra})"
    )
    get_cases = []
    list_cases = []
    for rname, r in sorted(spec.all_readers.items()):
        tbl = spec.tables[r.table_key]
        t_expr = _lit(SINGLE_TENANT_SENTINEL) if (spec.tenancy == "single" or tbl.global_read_only) else "g.tenant_id"
        if r.mode == "get":
            pin_check = ""
            if deleg:
                tinfo_r = table_info[r.table_key] if table_info is not None else None
                req_arr = "ARRAY[" + ", ".join(_lit(c) for c in tbl.requester_key_columns) + "]::text[]"
                parts: list[str] = []
                for kc in tbl.key_columns:
                    ktype = tinfo_r.col_types[kc] if tinfo_r is not None else "text"
                    ktag = KEY_TYPE_TAG[ktype]
                    if kc == tbl.tenant_column:
                        parts.append(f"pgcage._encode_key_part({_lit(ktag)}, {t_expr})")
                    else:
                        parts.append(f"pgcage._encode_key_part({_lit(ktag)}, pgcage._arg_id(p_key, {_lit(kc)}, {_lit(ktype)}))")
                mismatch = pin_exists.format(extra=(
                    f"\n                         AND (a.pinned_subject_key IS DISTINCT FROM v_sk "
                    f"OR a.pinned_binding IS DISTINCT FROM {_lit(r.table_key)})"))
                pin_check = (
                    f"      IF {pin_exists.format(extra='')} THEN\n"
                    f"        PERFORM pgcage._args_shape(p_key, {req_arr}, {req_arr});\n"
                    f"        v_sk := '1|' || " + " || '|' || ".join(parts) + ";\n"
                    f"        IF {mismatch} THEN\n"
                    "          RAISE EXCEPTION 'CAP_SUBJECT_PINNED' USING ERRCODE = 'P0403';\n"
                    "        END IF;\n"
                    "      END IF;\n"
                )
            get_cases.append(
                f"    WHEN {_lit(rname)} THEN\n"
                f"      SELECT * INTO g FROM pgcage._verify_grant(p_token, {_lit(r.scope)});\n"
                f"{pin_check}"
                f"      v_res := agent_api._get_{rname}({t_expr}, p_key);\n"
                f"{_definer_drift_check('      ', mutating=False)}\n"
                f"      RETURN v_res;"
            )
        else:
            pin_check = (
                f"      IF {pin_exists.format(extra='')} THEN\n"
                "        RAISE EXCEPTION 'CAP_SUBJECT_PINNED' USING ERRCODE = 'P0403';\n"
                "      END IF;\n"
            ) if deleg else ""
            list_cases.append(
                f"    WHEN {_lit(rname)} THEN\n"
                f"      SELECT * INTO g FROM pgcage._verify_grant(p_token, {_lit(r.scope)});\n"
                f"{pin_check}"
                f"      v_res := agent_api._list_{rname}({t_expr}, p_args);\n"
                f"{_definer_drift_check('      ', mutating=False)}\n"
                f"      RETURN v_res;"
            )

    def _reader_dispatch(cases: list[str]) -> str:
        # W6 (Neon A-05): with no reader of a mode, any name (even '') is UNKNOWN_READER, never 2F005.
        unknown = "RAISE EXCEPTION 'UNKNOWN_READER' USING ERRCODE = '22023';"
        if not cases:
            return unknown
        return "CASE p_reader\n    " + "\n".join(cases) + f"\n      ELSE\n        {unknown}\n      END CASE;"

    get_decl = "DECLARE g record; v_sk text; v_res jsonb;" if deleg else "DECLARE g record; v_res jsonb;"
    get_body = f"""
    {get_decl}
    BEGIN
      IF session_user::pg_catalog.text <> {_lit(roles.exec)} THEN
        RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
      END IF;
      IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
      END IF;
      {coord}
      {_reader_dispatch(get_cases)}
    END
    """
    s, d, m = _render_routine_with_meta(
        "agent_api.get_v1(p_token text, p_reader text, p_key jsonb) RETURNS jsonb",
        get_body, owner=roles.owner, tag="fn_get_v1", secdef=True,
    )
    owner_stmts.append(s)
    digests["agent_api.get_v1(text,text,jsonb)"] = d
    if meta_out is not None:
        m["execute_grantees"] = [roles.exec]
        meta_out["agent_api.get_v1(text,text,jsonb)"] = m

    list_body = f"""
    DECLARE g record; v_res jsonb;
    BEGIN
      IF session_user::pg_catalog.text <> {_lit(roles.exec)} THEN
        RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
      END IF;
      IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
      END IF;
      {coord}
      {_reader_dispatch(list_cases)}
    END
    """
    s, d, m = _render_routine_with_meta(
        "agent_api.list_v1(p_token text, p_reader text, p_args jsonb DEFAULT '{}'::jsonb) RETURNS jsonb",
        list_body, owner=roles.owner, tag="fn_list_v1", secdef=True,
    )
    owner_stmts.append(s)
    digests["agent_api.list_v1(text,text,jsonb)"] = d
    if meta_out is not None:
        m["execute_grantees"] = [roles.exec]
        meta_out["agent_api.list_v1(text,text,jsonb)"] = m

    # describe_v1: digest + active scopes ONLY, zero free text (Fork 6a!)
    desc_compat = " OR s IN ('orders:read', 'refund:request', 'order:hold')" if spec.compat_v04 else ""
    # W4 (Neon A-03): report the EFFECTIVE delegation bounds, clamped to the spec's current [delegation].max_depth
    # (a tightening migration leaves stored max_delegation_depth / delegable values that delegate_v1 refuses).
    deleg_max = int(spec.delegation.max_depth) if spec.delegation_enabled and spec.delegation is not None else 0
    desc_deleg = (
        ",\n        'delegable', (v_g.delegable AND v_g.delegation_depth < LEAST(v_g.max_delegation_depth, "
        f"{deleg_max})),"
        "\n        'delegation_depth', v_g.delegation_depth,"
        f"\n        'max_delegation_depth', LEAST(v_g.max_delegation_depth, {deleg_max})"
    ) if spec.delegation_enabled else ""
    desc_body = f"""
    DECLARE
      v_hash bytea;
      v_g pgcage.grants;
      v_rev record;
      v_scopes text[];
      v_req_obo boolean;
    BEGIN
      IF session_user::pg_catalog.text <> {_lit(roles.exec)} THEN
        RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
      END IF;
      IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
      END IF;
      {coord}
      IF p_token IS NULL OR pg_catalog.octet_length(p_token) < 20 OR pg_catalog.octet_length(p_token) > 128 THEN
        RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
      END IF;
      v_hash := pg_catalog.sha256(pg_catalog.convert_to(p_token, 'UTF8'::pg_catalog.name));
      SELECT * INTO v_g FROM pgcage.grants g
       WHERE g.token_sha256 = v_hash AND g.revoked_at IS NULL AND g.expires_at > pg_catalog.clock_timestamp();
      IF NOT FOUND{" OR NOT pgcage._grant_still_active(v_hash)" if spec.delegation_enabled else ""} THEN
        RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
      END IF;
      -- W2 4A: describe_v1 is an AGENT lane call: approver / reconciler / global grants are refused.
      IF v_g.tenant_id IS NULL OR EXISTS (
           SELECT 1 FROM pg_catalog.unnest(v_g.scopes) s
            WHERE NOT (s LIKE 'read:%' OR s LIKE 'verb:%'{desc_compat})) THEN
        RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
      END IF;
      SELECT m.require_on_behalf_of INTO v_req_obo FROM pgcage.install_meta m LIMIT 1;
      IF COALESCE(v_req_obo, false) AND v_g.on_behalf_of IS NULL THEN
        RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
      END IF;
      v_scopes := v_g.scopes;
      {"IF 'orders:read' = ANY (v_scopes) THEN v_scopes := v_scopes || ARRAY['read:get_order','read:list_orders']; END IF;" if spec.compat_v04 else ""}
      {"IF 'refund:request' = ANY (v_scopes) THEN v_scopes := v_scopes || ARRAY['verb:request_refund']; END IF;" if spec.compat_v04 else ""}
      {"IF 'order:hold' = ANY (v_scopes) THEN v_scopes := v_scopes || ARRAY['verb:hold_order']; END IF;" if spec.compat_v04 else ""}
      SELECT r.rev, pg_catalog.encode(r.spec_sha256, 'hex') AS spec_sha,
             pg_catalog.encode(r.compiled_sha256, 'hex') AS comp_sha
        INTO v_rev FROM pgcage.spec_revisions r ORDER BY r.rev DESC LIMIT 1;
      RETURN pg_catalog.jsonb_build_object(
        'wire_version', 1,
        'spec_rev', v_rev.rev,
        'spec_sha256', v_rev.spec_sha,
        'compiled_sha256', v_rev.comp_sha,
        'scopes', pg_catalog.to_jsonb(v_scopes){desc_deleg}
      );
    END
    """
    s, d, m = _render_routine_with_meta(
        "agent_api.describe_v1(p_token text) RETURNS jsonb",
        desc_body, owner=roles.owner, tag="fn_desc_v1", secdef=True,
    )
    owner_stmts.append(s)
    digests["agent_api.describe_v1(text)"] = d
    if meta_out is not None:
        m["execute_grantees"] = [roles.exec]
        meta_out["agent_api.describe_v1(text)"] = m

    # submit_v1 (owned by writer_fn, zero app-table ACLs)
    verb_cases = []
    for vname, v in sorted(spec.verbs.items()):
        verb_cases.append(
            f"    WHEN {_lit(vname)} THEN\n"
            f"      SELECT * INTO g FROM pgcage._verify_grant(p_token, {_lit(v.agent_scope)});\n"
            f"      RETURN pgcage._v_{vname}(g.token_sha256, g.tenant_id, g.actor, g.on_behalf_of, "
            f"g.pool_caps, p_operation_id, v_subj, v_args);"
        )
    submit_body = f"""
    DECLARE
      g record;
      v_req jsonb := COALESCE(p_request, '{{}}'::jsonb);
      v_subj jsonb;
      v_args jsonb;
    BEGIN
      IF session_user::pg_catalog.text <> {_lit(roles.exec)} THEN
        RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
      END IF;
      IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
      END IF;
      {coord}
      PERFORM pgcage._check_env_fence();
      IF p_operation_id IS NULL OR p_operation_id !~ '^[A-Za-z0-9_-]{{8,64}}$' THEN
        RAISE EXCEPTION 'BAD_ARGS:operation_id' USING ERRCODE = '22023';
      END IF;
      PERFORM pgcage._args_shape(v_req, ARRAY['subject', 'args']::text[], ARRAY[]::text[]);
      v_subj := v_req -> 'subject';
      v_args := COALESCE(v_req -> 'args', '{{}}'::jsonb);
      CASE p_verb
    {chr(10).join(verb_cases)}
      ELSE
        RAISE EXCEPTION 'UNKNOWN_VERB' USING ERRCODE = '22023';
      END CASE;
    END
    """
    s, d, m = _render_routine_with_meta(
        "pgcage_api.submit_v1(p_token text, p_verb text, p_operation_id text, p_request jsonb DEFAULT '{}'::jsonb) RETURNS jsonb",
        submit_body, owner=roles.writer_fn, tag="fn_submit_v1", secdef=True,
    )
    writer_stmts.append(s)
    digests["pgcage_api.submit_v1(text,text,text,jsonb)"] = d
    if meta_out is not None:
        m["execute_grantees"] = [roles.exec]
        meta_out["pgcage_api.submit_v1(text,text,text,jsonb)"] = m

    return owner_stmts, writer_stmts, digests


def _grant_revoked_sql(spec: CageSpec, h: str) -> str:
    """`h` (a grant digest) is revoked; under [delegation] also through a revoked or tombstoned ancestor (W6 A-1)."""
    if spec.delegation_enabled:
        return f"pgcage._deleg_lineage_revoked({h})"
    return f"EXISTS (SELECT 1 FROM pgcage.grants gr WHERE gr.token_sha256 = {h} AND gr.revoked_at IS NOT NULL)"


def _action_grants_revoked_sql(spec: CageSpec, action_id: str, grant: str) -> str:
    """The action's admitting grant or any grant one of its events records (the deciding approver's) is revoked."""
    ev_grant = "pg_catalog.decode(ae.detail OPERATOR(pg_catalog.->>) 'grant_sha256', 'hex')"
    return (f"({_grant_revoked_sql(spec, grant)}\n"
            f"                    OR EXISTS (SELECT 1 FROM pgcage.action_events ae WHERE ae.action_id = {action_id}\n"
            f"                                 AND ae.detail OPERATOR(pg_catalog.?) 'grant_sha256'\n"
            f"                                 AND {_grant_revoked_sql(spec, ev_grant)}))")


# W5 (Opus F2, Fable A-1, Sol A1): revocation never queues behind a parked session. `revoked_at` is set FIRST (nothing a
# runtime lane holds conflicts with it); the clean pending actions are then failed under the tenant fence and their row
# locks, waiting at most _REVOKE_WAIT for an in-flight admission, decision or claim (so revocation stays strictly
# ordered against honest traffic). Past that bound the holder is parked: the revocation still commits and settles only
# the free rows; the parked admission aborts at COMMIT (`pgcage_verify_deciding_grant`) and claim_v1 / decide_v1
# refuse whatever is left (GRANT_REVOKED).
_REVOKE_WAIT = "250ms"


def _render_revoke_cascade(tenant: str, grants: str, detail: str, indent: str = "          ", refresh: str = "") -> str:
    """Fail the clean pending actions of the already-revoked `grants` (a bytea[] SQL expression), counting `v_canceled`.
    `refresh` (2-space-indented SQL) runs right after the fence and again at the start of the fallback: the delegation
    guillotine re-derives and revokes the subtree there (W6 A-1), so a child committed meanwhile is caught."""
    def cascade(lock: str) -> str:
        return (
            f"  FOR v_a IN\n"
            f"    SELECT a.* FROM pgcage.actions a\n"
            f"     WHERE a.grant_sha256 = ANY ({grants})\n"
            f"       AND (a.status = 'AWAITING_APPROVAL'\n"
            f"            OR (a.status = 'APPROVED' AND NOT a.dispatch_uncertain\n"
            f"                AND NOT EXISTS (SELECT 1 FROM pgcage.projection_receipts pr WHERE pr.action_uid = a.action_uid)))\n"
            f"     ORDER BY a.id {lock}\n"
            f"  LOOP\n"
            f"    PERFORM pgcage._log_transition(v_a.id, 'outbox', v_a.status, 'FAILED', 'sweeper', 'grant_revoked', {detail});\n"
            f"    UPDATE pgcage.actions a\n"
            f"       SET status = 'FAILED', error_message = 'GRANT_REVOKED', updated_at = pg_catalog.clock_timestamp()\n"
            f"     WHERE a.id = v_a.id;\n"
            f"    v_canceled := v_canceled + 1;\n"
            f"  END LOOP;\n"
        )
    body = (
        "BEGIN\n"
        f"  PERFORM pg_catalog.set_config('lock_timeout', {_lit(_REVOKE_WAIT)}, true);\n"
        f"  IF {tenant} IS NOT NULL THEN\n"
        f"    INSERT INTO pgcage.tenant_controls (tenant_id) VALUES ({tenant}) ON CONFLICT (tenant_id) DO NOTHING;\n"
        f"    PERFORM 1 FROM pgcage.tenant_controls tc WHERE tc.tenant_id = {tenant} FOR NO KEY UPDATE;\n"
        "  END IF;\n"
        + refresh
        + cascade("FOR UPDATE")
        + "EXCEPTION WHEN lock_not_available THEN\n"
        "  v_canceled := 0;\n"
        + refresh
        + cascade("FOR UPDATE SKIP LOCKED")
        + "END;"
    )
    return "\n".join(indent + line for line in body.splitlines())


def _render_override_max_guard(spec: CageSpec) -> str:
    """`set_tenant_limits_v1` guard for pools declaring `override_max`.

    Renders the empty string when no pool declares one, so the routine body, its digest and
    `compiled_sha256` are byte-identical to a spec written before `override_max` existed.
    """
    bounded = [(n, p.override_max) for n, p in sorted(spec.pools.items()) if p.override_max is not None]
    if not bounded:
        return ""
    arms = " ".join(f"WHEN {_lit(n)} THEN {m}::bigint" for n, m in bounded)
    bound = f"(CASE p_pool {arms} ELSE 9223372036854775807::bigint END)"
    return f"""
          IF COALESCE(p_cap_units, 0::bigint) > {bound}
             OR COALESCE(p_cap_count, 0)::bigint > {bound} THEN
            RAISE EXCEPTION 'BAD_ARGS:OVERRIDE_MAX' USING ERRCODE = '22023';
          END IF;"""


def _render_override_max_post_guard(spec: CageSpec) -> str:
    """W2 4B: validate the MERGED stored `tenant_limits` row (a NULL argument keeps the old column, which may
    predate `override_max`). Empty string when no pool declares `override_max` (byte-identical compile).
    W6 (Neon A-03): a pure emergency pause keeps a legacy over-bound row (`_v_<verb>` clamps it, pausing zeroes headroom)."""
    bounded = [(n, p.override_max) for n, p in sorted(spec.pools.items()) if p.override_max is not None]
    if not bounded:
        return ""
    arms = " ".join(f"WHEN {_lit(n)} THEN {m}::bigint" for n, m in bounded)
    bound = f"(CASE v_row.pool {arms} ELSE 9223372036854775807::bigint END)"
    return f"""
          IF NOT (p_paused IS TRUE AND p_cap_units IS NULL AND p_cap_count IS NULL AND p_clear_caps IS NOT TRUE)
             AND (COALESCE(v_row.cap_units, 0::bigint) > {bound}
                  OR COALESCE(v_row.cap_count, 0)::bigint > {bound}) THEN
            RAISE EXCEPTION 'BAD_ARGS:OVERRIDE_MAX' USING ERRCODE = '22023';
          END IF;"""


def _render_ops_routines(
    spec: CageSpec,
    table_info: dict[str, TableCatalogInfo],
    roles: V5RoleRegistry,
    coord_key: int,
    *,
    meta_out: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Render issuer, approver, admin, worker, and atomic projector routines (owned by `<prefix>_ops_fn`)."""
    coord = _coord_preamble(spec)
    stmts: list[str] = []
    digests: dict[str, str] = {}

    def add(sig_key: str, header: str, body: str, **kw: Any) -> None:
        if spec.delegation_enabled:
            if sig_key == "pgcage_api.mint_agent_grant_v1(bytea,text,text,text[],integer,jsonb,text,text)":
                header, body = _deleg_transform_mint_agent(header, body, spec)
                sig_key = "pgcage_api.mint_agent_grant_v1(bytea,text,text,text[],integer,jsonb,text,text,boolean,integer)"
            elif sig_key == "pgcage_api.revoke_agent_grant_v1(bytea)":
                body = _deleg_revoke_agent_body(roles, coord)
            elif sig_key == "pgcage_api.revoke_grant_v1(bytea,text)":
                body = _deleg_revoke_admin_body(roles, coord)
            elif sig_key == "pgcage_api.decide_v1(text,uuid,text,text,text)":
                body = _deleg_transform_decide(body)
            elif sig_key == "pgcage_api.release_hold_v1(text,uuid,text)":
                body = _deleg_transform_decide(body)
            elif sig_key == "pgcage_api.resolve_reconcile_v1(text,uuid,integer,text,text,text)":
                body = _deleg_transform_resolve(body)
        s, d, m = _render_routine_with_meta(header, body, owner=roles.ops_fn, **kw)
        stmts.append(s)
        digests[sig_key] = d
        if meta_out is not None:
            meta_out[sig_key] = m

    # 0a. Layer-1 clone/restore/failover fence + per-transaction sync durability posture (P2-#9 / X2 / X3-F / v0.6 failover)
    if spec.failover_policy == "allow_sync_switchover":
        _env_fence_body = """
        DECLARE
          v_m record;
          v_tl integer;
          v_prev_tl integer;
        BEGIN
          -- W2 2B: FK RI triggers (and every ENABLE ORIGIN trigger) are skipped under replica/local
          -- session_replication_role; a money/authority mutation must never run with them disarmed.
          IF pg_catalog.current_setting('session_replication_role') OPERATOR(pg_catalog.<>) 'origin' THEN
            RAISE EXCEPTION 'SESSION_REPLICATION_ROLE' USING ERRCODE = '55000';
          END IF;
          SELECT m.cluster_system_id, m.database_oid, m.database_name, m.timeline_id INTO v_m
            FROM pgcage.install_meta m LIMIT 1;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'MISSING_INSTALL_META' USING ERRCODE = 'XX000';
          END IF;
          IF v_m.cluster_system_id IS DISTINCT FROM (SELECT system_identifier FROM pg_catalog.pg_control_system())
             OR v_m.database_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database())
             OR v_m.database_name IS DISTINCT FROM pg_catalog.current_database() THEN
            RAISE EXCEPTION 'CLONE_OR_RESTORE_FENCE' USING ERRCODE = '55000';
          END IF;
          SELECT CASE
                   WHEN pg_catalog.pg_is_in_recovery() THEN (SELECT timeline_id FROM pg_catalog.pg_control_checkpoint())
                   ELSE ('x' || pg_catalog.substr(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_lsn()), 1, 8))::pg_catalog.bit(32)::pg_catalog.int4
                 END
            INTO v_tl;
          IF v_m.timeline_id IS DISTINCT FROM v_tl THEN
            IF v_m.timeline_id IS NULL OR v_tl IS NULL OR v_tl < v_m.timeline_id OR pg_catalog.pg_is_in_recovery() THEN
              RAISE EXCEPTION 'TIMELINE_FAILOVER_FENCE' USING ERRCODE = '55000';
            END IF;
            -- Opt-in failover_policy = 'allow_sync_switchover': allow monotonic forward timeline continuity on
            -- verified synchronous Multi-AZ / storage-replicated Aurora switchovers while emitting an audit event.
            SELECT m.timeline_id INTO STRICT v_prev_tl FROM ONLY pgcage.install_meta m FOR UPDATE;
            IF v_tl < v_prev_tl THEN
              RAISE EXCEPTION 'TIMELINE_FAILOVER_FENCE' USING ERRCODE = '55000';
            ELSIF v_tl > v_prev_tl THEN
              UPDATE ONLY pgcage.install_meta SET timeline_id = v_tl;
              INSERT INTO pgcage.admin_events (op, actor, tenant_id, target, detail)
              VALUES (
                'sync_switchover_timeline_advance',
                session_user::pg_catalog.text,
                NULL,
                pg_catalog.current_database(),
                pg_catalog.jsonb_build_object(
                  'failover_policy', 'allow_sync_switchover',
                  'old_timeline_id', v_prev_tl,
                  'new_timeline_id', v_tl,
                  'synchronous_standby_names', pg_catalog.current_setting('synchronous_standby_names')
                )
              );
            END IF;
          END IF;
          -- Enforce transaction-local synchronous_commit >= 'on' for all security/money mutations (neutralizes
          -- pooled session `SET synchronous_commit = off`/`local` bleed while preserving `remote_apply`).
          IF pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
            PERFORM pg_catalog.set_config('synchronous_commit', 'on', true);
          END IF;
        END
        """
    else:
        _env_fence_body = """
        DECLARE
          v_m record;
          v_tl integer;
        BEGIN
          -- W2 2B: FK RI triggers (and every ENABLE ORIGIN trigger) are skipped under replica/local
          -- session_replication_role; a money/authority mutation must never run with them disarmed.
          IF pg_catalog.current_setting('session_replication_role') OPERATOR(pg_catalog.<>) 'origin' THEN
            RAISE EXCEPTION 'SESSION_REPLICATION_ROLE' USING ERRCODE = '55000';
          END IF;
          SELECT m.cluster_system_id, m.database_oid, m.database_name, m.timeline_id INTO v_m
            FROM pgcage.install_meta m LIMIT 1;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'MISSING_INSTALL_META' USING ERRCODE = 'XX000';
          END IF;
          IF v_m.cluster_system_id IS DISTINCT FROM (SELECT system_identifier FROM pg_catalog.pg_control_system())
             OR v_m.database_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database())
             OR v_m.database_name IS DISTINCT FROM pg_catalog.current_database() THEN
            RAISE EXCEPTION 'CLONE_OR_RESTORE_FENCE' USING ERRCODE = '55000';
          END IF;
          SELECT CASE
                   WHEN pg_catalog.pg_is_in_recovery() THEN (SELECT timeline_id FROM pg_catalog.pg_control_checkpoint())
                   ELSE ('x' || pg_catalog.substr(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_lsn()), 1, 8))::pg_catalog.bit(32)::pg_catalog.int4
                 END
            INTO v_tl;
          IF v_m.timeline_id IS DISTINCT FROM v_tl THEN
            RAISE EXCEPTION 'TIMELINE_FAILOVER_FENCE' USING ERRCODE = '55000';
          END IF;
          -- Enforce transaction-local synchronous_commit >= 'on' for all security/money mutations (neutralizes
          -- pooled session `SET synchronous_commit = off`/`local` bleed while preserving `remote_apply`).
          IF pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
            PERFORM pg_catalog.set_config('synchronous_commit', 'on', true);
          END IF;
        END
        """
    add(
        "pgcage._check_env_fence()",
        "pgcage._check_env_fence() RETURNS void",
        _env_fence_body,
        tag="fn_check_env_fence", secdef=True,
    )

    # 0b. Narrow helper to expire stale ACTIVE holds for one subject under fence (P3-2, keeps writer_fn INSERT-only!)
    add(
        "pgcage._expire_subject_holds(text,text,text,timestamp with time zone)",
        "pgcage._expire_subject_holds(p_tenant text, p_verb text, p_subject_key text, p_now timestamptz) RETURNS integer",
        """
        DECLARE
          v_h pgcage.actions;
          v_n integer := 0;
        BEGIN
          FOR v_h IN
            SELECT a.* FROM pgcage.actions a
             WHERE a.tenant_id = p_tenant AND a.verb = p_verb AND a.subject_key = p_subject_key
               AND a.status = 'ACTIVE' AND a.expires_at <= p_now
             ORDER BY a.id FOR UPDATE
          LOOP
            PERFORM pgcage._log_transition(v_h.id, 'hold', 'ACTIVE', 'EXPIRED', 'sweeper', 'hold_ttl_expired', '{}'::jsonb);
            UPDATE pgcage.actions a SET status = 'EXPIRED', updated_at = p_now WHERE a.id = v_h.id;
            v_n := v_n + 1;
          END LOOP;
          RETURN v_n;
        END
        """,
        tag="fn_exp_subj_holds", secdef=True,
    )

    # 0c. Shared live row precondition & balance re-checker (P3-4, called by decide_v1, fresh claim_v1, fresh recheck_v1)
    recheck_cases: list[str] = []
    for vname, v in sorted(spec.verbs.items()):
        if v.kind != "outbox" or v.table_key is None or (not v.require and v.balance is None):
            continue
        tinfo = table_info[v.table_key]
        checks: list[str] = [
            f"      v_key := pgcage._decode_subject_{v.table_key}(p_subject_key);",
            "      IF v_key IS NULL THEN RETURN 'NOT_FOUND_OR_INELIGIBLE'; END IF;",
        ]
        if v.balance is not None:
            # W2 Sol A02: bound row (STABLE reader) + ledger pending sum in ONE statement = ONE snapshot, so a
            # projector committing "used += amount AND receipt" between two reads can never be half-observed.
            bid = v.balance_id
            reserving = "ARRAY['AWAITING_APPROVAL', 'APPROVED', 'CLAIMED', 'RECONCILE_REQUIRED']::pg_catalog.text[]"
            checks.append(
                f"      SELECT agent_api._row_{v.table_key}(p_tenant, v_key),\n"
                f"             (SELECT COALESCE(pg_catalog.sum(a.amount), 0)::pg_catalog.numeric\n"
                f"                FROM pgcage.actions a\n"
                f"               WHERE a.tenant_id OPERATOR(pg_catalog.=) p_tenant\n"
                f"                 AND a.balance_id OPERATOR(pg_catalog.=) {_lit(bid)}\n"
                f"                 AND a.subject_key OPERATOR(pg_catalog.=) p_subject_key\n"
                f"                 AND a.id OPERATOR(pg_catalog.<>) p_exclude_action_id\n"
                f"                 AND ((a.status OPERATOR(pg_catalog.=) ANY ({reserving})\n"
                f"                       AND NOT (a.status OPERATOR(pg_catalog.=) ANY (ARRAY['CLAIMED', 'RECONCILE_REQUIRED']::pg_catalog.text[])\n"
                f"                                AND EXISTS (SELECT 1 FROM pgcage.projection_receipts pr\n"
                f"                                             WHERE pr.action_uid OPERATOR(pg_catalog.=) a.action_uid)))\n"
                f"                      OR (a.status OPERATOR(pg_catalog.=) 'EXECUTED' AND NOT a.projection_confirmed)))\n"
                f"        INTO v_row, v_subj_pending;"
            )
        else:
            checks.append(f"      v_row := agent_api._row_{v.table_key}(p_tenant, v_key);")
        # W4 (Fable F1 / Neon A-01): refuse before evaluating anything else if the reader moved the pinned settings.
        checks.append(_definer_drift_check("      ", mutating=True))
        checks.append("      IF v_row IS NULL THEN RETURN 'NOT_FOUND_OR_INELIGIBLE'; END IF;")
        for pred in v.require:
            ctype = tinfo.col_types[pred.column]
            cast = "pg_catalog.text" if pred.column in tinfo.enum_cols else _PG_CAST_SQL[ctype]
            checks.append(f"      IF NOT ({_row_pred_cond(pred, cast)}) THEN RETURN 'NOT_FOUND_OR_INELIGIBLE'; END IF;")
        if v.balance is not None:
            checks.append(_balance_guard_sql(v, "p_amount", "RETURN 'GUARD_EXCEEDED';", "      "))
        checks.append("      RETURN NULL;")
        recheck_cases.append(f"    WHEN {_lit(vname)} THEN\n" + "\n".join(checks))

    add(
        "pgcage._recheck_verb_row(text,text,text,bigint,bigint)",
        "pgcage._recheck_verb_row(p_verb text, p_tenant text, p_subject_key text, p_amount bigint, p_exclude_action_id bigint) RETURNS text",
        f"""
        DECLARE
          v_key jsonb;
          v_row jsonb;
          v_subj_pending numeric := 0;
          v_b_used numeric;
          v_b_lim numeric;
          v_now timestamptz := pg_catalog.clock_timestamp();
        BEGIN
          CASE p_verb
        {chr(10).join(recheck_cases) if recheck_cases else "    WHEN '' THEN RETURN NULL;"}
          ELSE
            RETURN NULL;
          END CASE;
        END
        """,
        tag="fn_recheck_verb_row", volatility="STABLE", secdef=False,
    )

    # 1. mint_agent_grant_v1
    compat_agent_extra = "OR s = ANY (ARRAY['orders:read','refund:request','order:hold']::text[])" if spec.compat_v04 else ""
    add(
        "pgcage_api.mint_agent_grant_v1(bytea,text,text,text[],integer,jsonb,text,text)",
        "pgcage_api.mint_agent_grant_v1(p_token_sha256 bytea, p_tenant_id text, p_actor text, p_scopes text[], "
        "p_ttl_seconds integer, p_pool_caps jsonb DEFAULT NULL, p_on_behalf_of text DEFAULT NULL, "
        "p_minted_label text DEFAULT NULL) RETURNS jsonb",
        f"""
        DECLARE
          v_req_obo boolean;
          v_tenancy text;
          v_expires timestamptz;
          v_sc text;
          v_k text;
          v_v jsonb;
          v_eff_tenant text;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.agent_issuer)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          SELECT m.require_on_behalf_of, m.tenancy INTO v_req_obo, v_tenancy FROM pgcage.install_meta m LIMIT 1;
          IF NOT FOUND OR v_req_obo IS NULL THEN
            RAISE EXCEPTION 'MISSING_INSTALL_META' USING ERRCODE = 'XX000';
          END IF;
          v_eff_tenant := pgcage._norm_tenant(p_tenant_id);
          -- array_position refuses a multidimensional array (0A000) before the checks below could say BAD_GRANT.
          IF p_scopes IS NULL OR pg_catalog.array_ndims(p_scopes) IS DISTINCT FROM 1 THEN
            RAISE EXCEPTION 'BAD_GRANT' USING ERRCODE = '22023';
          END IF;
          IF p_token_sha256 IS NULL OR pg_catalog.octet_length(p_token_sha256) <> 32
             OR p_actor IS NULL OR p_actor !~ '^[!-~]{{1,128}}$'
             OR (p_on_behalf_of IS NOT NULL AND p_on_behalf_of !~ '^[!-~]{{1,128}}$')
             OR (p_minted_label IS NOT NULL AND (pg_catalog.length(p_minted_label) > 128 OR p_minted_label ~ '[\\x01-\\x1f\\x7f]'))
             OR p_scopes IS NULL OR pg_catalog.cardinality(p_scopes) = 0 OR pg_catalog.array_position(p_scopes, NULL) IS NOT NULL
             OR pg_catalog.cardinality(p_scopes) <> (SELECT count(DISTINCT s) FROM pg_catalog.unnest(p_scopes) s)
             OR p_ttl_seconds IS NULL OR p_ttl_seconds < 1 OR p_ttl_seconds > 900 THEN
            RAISE EXCEPTION 'BAD_GRANT' USING ERRCODE = '22023';
          END IF;
          IF v_req_obo AND p_on_behalf_of IS NULL THEN
            RAISE EXCEPTION 'BAD_GRANT_POLICY' USING ERRCODE = '22023';
          END IF;
          FOREACH v_sc IN ARRAY p_scopes LOOP
            IF NOT (
              (v_sc LIKE 'read:%' AND EXISTS (SELECT 1 FROM pgcage.readers r WHERE r.reader = pg_catalog.substr(v_sc, 6) AND r.retired_rev IS NULL))
              OR (v_sc LIKE 'verb:%' AND EXISTS (SELECT 1 FROM pgcage.verbs vb WHERE vb.verb = pg_catalog.substr(v_sc, 6) AND vb.retired_rev IS NULL))
              {compat_agent_extra.replace(" s ", " v_sc ")}
            ) THEN
              RAISE EXCEPTION 'BAD_GRANT_POLICY' USING ERRCODE = '22023';
            END IF;
          END LOOP;
          IF p_pool_caps IS NOT NULL THEN
            IF pg_catalog.jsonb_typeof(p_pool_caps) <> 'object' THEN
              RAISE EXCEPTION 'BAD_GRANT' USING ERRCODE = '22023';
            END IF;
            FOR v_k, v_v IN SELECT key, value FROM pg_catalog.jsonb_each(p_pool_caps) LOOP
              IF NOT EXISTS (SELECT 1 FROM pgcage.pools pl WHERE pl.pool = v_k AND pl.retired_rev IS NULL)
                 OR pg_catalog.jsonb_typeof(v_v) <> 'number'
                 OR pg_catalog.scale((v_v #>> '{{}}')::numeric) <> 0
                 OR (v_v #>> '{{}}')::numeric < 0 OR (v_v #>> '{{}}')::numeric > 9007199254740991 THEN
                RAISE EXCEPTION 'BAD_GRANT' USING ERRCODE = '22023';
              END IF;
            END LOOP;
          END IF;
          INSERT INTO pgcage.tenant_controls (tenant_id) VALUES (v_eff_tenant) ON CONFLICT (tenant_id) DO NOTHING;
          v_expires := pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => p_ttl_seconds);
          BEGIN
            INSERT INTO pgcage.grants (token_sha256, tenant_id, actor, on_behalf_of, scopes, pool_caps,
                                       minted_by, minted_label, minted_at, expires_at)
            VALUES (p_token_sha256, v_eff_tenant, p_actor, p_on_behalf_of, p_scopes, p_pool_caps,
                    session_user, NULLIF(p_minted_label, ''), pg_catalog.clock_timestamp(), v_expires);
          EXCEPTION WHEN unique_violation THEN
            RAISE EXCEPTION 'GRANT_EXISTS' USING ERRCODE = 'P0409';
          END;
          RETURN pg_catalog.jsonb_build_object('tenant_id', v_eff_tenant, 'actor', p_actor, 'on_behalf_of', p_on_behalf_of,
                                               'scopes', pg_catalog.to_jsonb(p_scopes), 'expires_at', v_expires,
                                               'pool_caps', p_pool_caps, 'minted_by', session_user);
        END
        """,
        tag="fn_mint_agent_v1", secdef=True,
    )

    # 2. mint_approver_grant_v1
    compat_app_extra = "OR v_sc = ANY (ARRAY['refund:approve','refund:approve:all','order:hold:release','refund:reconcile']::text[])" if spec.compat_v04 else ""
    add(
        "pgcage_api.mint_approver_grant_v1(bytea,text,text,text[],integer,text)",
        "pgcage_api.mint_approver_grant_v1(p_token_sha256 bytea, p_tenant_id text, p_actor text, p_scopes text[], "
        "p_ttl_seconds integer, p_minted_label text DEFAULT NULL) RETURNS jsonb",
        f"""
        DECLARE
          v_allow_glob boolean;
          v_tenancy text;
          v_expires timestamptz;
          v_sc text;
          v_has_global boolean := false;
          v_has_reconcile boolean := false;
          v_eff_tenant text := p_tenant_id;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.approver_issuer)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          SELECT m.allow_global_approver, m.tenancy INTO v_allow_glob, v_tenancy FROM pgcage.install_meta m LIMIT 1;
          IF NOT FOUND OR v_allow_glob IS NULL THEN
            RAISE EXCEPTION 'MISSING_INSTALL_META' USING ERRCODE = 'XX000';
          END IF;
          -- array_position refuses a multidimensional array (0A000) before the checks below could say BAD_GRANT.
          IF p_scopes IS NULL OR pg_catalog.array_ndims(p_scopes) IS DISTINCT FROM 1 THEN
            RAISE EXCEPTION 'BAD_GRANT' USING ERRCODE = '22023';
          END IF;
          IF p_token_sha256 IS NULL OR pg_catalog.octet_length(p_token_sha256) <> 32
             OR p_actor IS NULL OR p_actor !~ '^[!-~]{{1,128}}$'
             OR (p_minted_label IS NOT NULL AND (pg_catalog.length(p_minted_label) > 128 OR p_minted_label ~ '[\\x01-\\x1f\\x7f]'))
             OR p_scopes IS NULL OR pg_catalog.cardinality(p_scopes) = 0 OR pg_catalog.array_position(p_scopes, NULL) IS NOT NULL
             OR pg_catalog.cardinality(p_scopes) <> (SELECT count(DISTINCT s) FROM pg_catalog.unnest(p_scopes) s)
             OR p_ttl_seconds IS NULL OR p_ttl_seconds < 1 OR p_ttl_seconds > 28800 THEN
            RAISE EXCEPTION 'BAD_GRANT' USING ERRCODE = '22023';
          END IF;
          FOREACH v_sc IN ARRAY p_scopes LOOP
            IF pg_catalog.starts_with(v_sc, 'approve_all:') OR v_sc = 'refund:approve:all' THEN v_has_global := true; END IF;
            IF v_sc LIKE 'reconcile:%' OR v_sc = 'refund:reconcile' THEN v_has_reconcile := true; END IF;
            IF NOT (
              (v_sc LIKE 'approve:%' AND EXISTS (SELECT 1 FROM pgcage.verbs vb WHERE vb.verb = pg_catalog.substr(v_sc, 9) AND vb.kind = 'outbox' AND vb.retired_rev IS NULL))
              OR (pg_catalog.starts_with(v_sc, 'approve_all:') AND EXISTS (SELECT 1 FROM pgcage.verbs vb WHERE vb.verb = pg_catalog.substr(v_sc, 13) AND vb.kind = 'outbox' AND vb.retired_rev IS NULL))
              OR (v_sc LIKE 'reconcile:%' AND EXISTS (SELECT 1 FROM pgcage.verbs vb WHERE vb.verb = pg_catalog.substr(v_sc, 11) AND vb.kind = 'outbox'))
              OR (v_sc LIKE 'release:%' AND EXISTS (SELECT 1 FROM pgcage.verbs vb WHERE vb.verb = pg_catalog.substr(v_sc, 9) AND vb.kind = 'hold' AND vb.retired_rev IS NULL))
              {compat_app_extra}
            ) THEN
              RAISE EXCEPTION 'BAD_GRANT_POLICY' USING ERRCODE = '22023';
            END IF;
          END LOOP;
          IF v_tenancy = 'single' THEN
            IF v_has_global THEN RAISE EXCEPTION 'BAD_GRANT_POLICY' USING ERRCODE = '22023'; END IF;
            v_eff_tenant := pgcage._norm_tenant(p_tenant_id);
          ELSE
            IF (v_eff_tenant IS NULL) <> v_has_global OR (v_has_global AND NOT v_allow_glob) OR (v_has_reconcile AND v_eff_tenant IS NULL) THEN
              RAISE EXCEPTION 'BAD_GRANT_POLICY' USING ERRCODE = '22023';
            END IF;
            IF v_eff_tenant IS NOT NULL THEN
              v_eff_tenant := pgcage._norm_tenant(v_eff_tenant);
            END IF;
          END IF;
          v_expires := pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => p_ttl_seconds);
          BEGIN
            INSERT INTO pgcage.grants (token_sha256, tenant_id, actor, on_behalf_of, scopes, pool_caps,
                                       minted_by, minted_label, minted_at, expires_at)
            VALUES (p_token_sha256, v_eff_tenant, p_actor, NULL, p_scopes, NULL,
                    session_user, NULLIF(p_minted_label, ''), pg_catalog.clock_timestamp(), v_expires);
          EXCEPTION WHEN unique_violation THEN
            RAISE EXCEPTION 'GRANT_EXISTS' USING ERRCODE = 'P0409';
          END;
          RETURN pg_catalog.jsonb_build_object('tenant_id', v_eff_tenant, 'actor', p_actor,
                                               'scopes', pg_catalog.to_jsonb(p_scopes), 'expires_at', v_expires,
                                               'minted_by', session_user);
        END
        """,
        tag="fn_mint_app_v1", secdef=True,
    )

    # 3 & 4. Lane-scoped revoke (with isolation + coordination lock, Sol S01; P3-5 atomic cancel of unclaimed actions!)
    add(
        "pgcage_api.revoke_agent_grant_v1(bytea)",
        "pgcage_api.revoke_agent_grant_v1(p_token_sha256 bytea) RETURNS boolean",
        f"""
        DECLARE
          n integer;
          v_a pgcage.actions;
          v_tenant text;
          v_canceled integer := 0;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.agent_issuer)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          IF p_token_sha256 IS NULL OR pg_catalog.octet_length(p_token_sha256) <> 32 THEN
            RAISE EXCEPTION 'BAD_DIGEST' USING ERRCODE = '22023';
          END IF;
          UPDATE pgcage.grants g SET revoked_at = pg_catalog.clock_timestamp()
           WHERE g.token_sha256 = p_token_sha256 AND g.revoked_at IS NULL AND g.minted_by = {_lit(roles.agent_issuer)}
          RETURNING g.tenant_id INTO v_tenant;
          GET DIAGNOSTICS n = ROW_COUNT;
          IF n = 0 THEN
            -- W7 (Neon DA-02): a retry still cancels what an earlier revocation's SKIP LOCKED fallback skipped.
            SELECT g.tenant_id INTO v_tenant FROM pgcage.grants g
             WHERE g.token_sha256 = p_token_sha256 AND g.revoked_at IS NOT NULL AND g.minted_by = {_lit(roles.agent_issuer)};
          END IF;
          IF FOUND THEN
{_render_revoke_cascade("v_tenant", "ARRAY[p_token_sha256]", "pg_catalog.jsonb_build_object('reason', 'GRANT_REVOKED')", "            ")}
          END IF;
          RETURN n > 0;
        END
        """,
        tag="fn_rev_agent_v1", secdef=True,
    )
    add(
        "pgcage_api.revoke_approver_grant_v1(bytea)",
        "pgcage_api.revoke_approver_grant_v1(p_token_sha256 bytea) RETURNS boolean",
        f"""
        DECLARE n integer;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.approver_issuer)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          IF p_token_sha256 IS NULL OR pg_catalog.octet_length(p_token_sha256) <> 32 THEN
            RAISE EXCEPTION 'BAD_DIGEST' USING ERRCODE = '22023';
          END IF;
          -- W4 (Fable F2): an approver grant owns no pending action, so revocation touches ONLY its own grant row.
          -- In-flight decide/release/resolve hold just FOR KEY SHARE on it (never conflicts with this UPDATE), and
          -- the deferred `pgcage_verify_deciding_grant` trigger aborts any of them still uncommitted at their COMMIT.
          UPDATE pgcage.grants g SET revoked_at = pg_catalog.clock_timestamp()
           WHERE g.token_sha256 = p_token_sha256 AND g.revoked_at IS NULL AND g.minted_by = {_lit(roles.approver_issuer)};
          GET DIAGNOSTICS n = ROW_COUNT;
          RETURN n > 0;
        END
        """,
        tag="fn_rev_app_v1", secdef=True,
    )

    # 5 & 6. Admin ops (`set_tenant_limits_v1`, `revoke_grant_v1`)
    override_max_guard = _render_override_max_guard(spec)
    override_max_post = _render_override_max_post_guard(spec)
    add(
        "pgcage_api.set_tenant_limits_v1(text,text,bigint,integer,boolean,text,boolean)",
        "pgcage_api.set_tenant_limits_v1(p_tenant_id text, p_pool text, p_cap_units bigint DEFAULT NULL, "
        "p_cap_count integer DEFAULT NULL, p_paused boolean DEFAULT NULL, p_reason text DEFAULT '', "
        "p_clear_caps boolean DEFAULT false) RETURNS jsonb",
        f"""
        DECLARE
          v_reason text := COALESCE(p_reason, '');
          v_eff_tenant text;
          v_row pgcage.tenant_limits;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.admin)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          v_eff_tenant := pgcage._norm_tenant(p_tenant_id);
          IF p_pool IS NULL OR NOT EXISTS (SELECT 1 FROM pgcage.pools pl WHERE pl.pool = p_pool)
             OR (p_cap_units IS NOT NULL AND p_cap_units < 0)
             OR (p_cap_count IS NOT NULL AND p_cap_count < 0)
             OR (p_clear_caps AND (p_cap_units IS NOT NULL OR p_cap_count IS NOT NULL))
             -- W7 (Sol A): a hold pool enforces only its count cap; a unit override would be accepted and ignored.
             OR (p_cap_units IS NOT NULL AND EXISTS (SELECT 1 FROM pgcage.pools pl WHERE pl.pool = p_pool AND pl.kind = 'hold'))
             OR pg_catalog.length(v_reason) > 500 THEN
            RAISE EXCEPTION 'BAD_ARGS' USING ERRCODE = '22023';
          END IF;{override_max_guard}
          IF p_paused IS TRUE AND p_cap_units IS NULL AND p_cap_count IS NULL THEN
            -- W5 (Fable A-1, Opus F2): a pure emergency pause never waits on the fence a parked admission may hold;
            -- admissions re-read tenant_limits after their own fence step, and claims skip a paused tenant.
            -- W6 (Neon A-03): clearing caps while pausing only tightens, so it takes the same wait-free path.
            PERFORM 1 FROM pgcage.tenant_controls tc WHERE tc.tenant_id = v_eff_tenant FOR NO KEY UPDATE SKIP LOCKED;
          ELSE
            INSERT INTO pgcage.tenant_controls (tenant_id) VALUES (v_eff_tenant) ON CONFLICT (tenant_id) DO NOTHING;
            PERFORM 1 FROM pgcage.tenant_controls tc WHERE tc.tenant_id = v_eff_tenant FOR UPDATE;
          END IF;
          INSERT INTO pgcage.tenant_limits (tenant_id, pool, cap_units, cap_count, paused)
          VALUES (v_eff_tenant, p_pool, CASE WHEN p_clear_caps THEN NULL ELSE p_cap_units END,
                  CASE WHEN p_clear_caps THEN NULL ELSE p_cap_count END, COALESCE(p_paused, false))
          ON CONFLICT (tenant_id, pool) DO UPDATE
             SET cap_units = CASE WHEN p_clear_caps THEN NULL ELSE COALESCE(p_cap_units, pgcage.tenant_limits.cap_units) END,
                 cap_count = CASE WHEN p_clear_caps THEN NULL ELSE COALESCE(p_cap_count, pgcage.tenant_limits.cap_count) END,
                 paused    = COALESCE(p_paused, pgcage.tenant_limits.paused)
          RETURNING * INTO v_row;{override_max_post}
          INSERT INTO pgcage.admin_events (op, actor, tenant_id, target, detail)
          VALUES ('set_tenant_limits', session_user, v_eff_tenant, p_pool,
                  pg_catalog.jsonb_build_object('cap_units', v_row.cap_units, 'cap_count', v_row.cap_count,
                                                'paused', v_row.paused, 'clear_caps', p_clear_caps, 'reason', v_reason));
          RETURN pg_catalog.jsonb_build_object('tenant_id', v_row.tenant_id, 'pool', v_row.pool,
                                               'cap_units', v_row.cap_units, 'cap_count', v_row.cap_count, 'paused', v_row.paused);
        END
        """,
        tag="fn_set_lim_v1", secdef=True,
    )
    add(
        "pgcage_api.revoke_grant_v1(bytea,text)",
        "pgcage_api.revoke_grant_v1(p_token_sha256 bytea, p_reason text DEFAULT '') RETURNS boolean",
        f"""
        DECLARE
          n integer;
          v_a pgcage.actions;
          v_tenant text;
          v_canceled integer := 0;
          v_reason text := COALESCE(p_reason, '');
          v_minted_by text;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.admin)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          IF p_token_sha256 IS NULL OR pg_catalog.octet_length(p_token_sha256) <> 32 OR pg_catalog.length(v_reason) > 500 THEN
            RAISE EXCEPTION 'BAD_ARGS' USING ERRCODE = '22023';
          END IF;
          -- W4 (Fable F2): an approver grant owns no pending action, so only an agent grant has a cascade to run.
          UPDATE pgcage.grants g SET revoked_at = pg_catalog.clock_timestamp()
           WHERE g.token_sha256 = p_token_sha256 AND g.revoked_at IS NULL
          RETURNING g.tenant_id, g.minted_by INTO v_tenant, v_minted_by;
          GET DIAGNOSTICS n = ROW_COUNT;
          IF n = 0 THEN
            -- W7 (Neon DA-02): a retry still cancels what an earlier revocation's SKIP LOCKED fallback skipped.
            SELECT g.tenant_id, g.minted_by INTO v_tenant, v_minted_by FROM pgcage.grants g
             WHERE g.token_sha256 = p_token_sha256 AND g.revoked_at IS NOT NULL;
          END IF;
          IF v_minted_by IS NOT NULL AND v_minted_by <> {_lit(roles.approver_issuer)} THEN
{_render_revoke_cascade("v_tenant", "ARRAY[p_token_sha256]", "pg_catalog.jsonb_build_object('reason', 'GRANT_REVOKED')", "            ")}
          END IF;
          INSERT INTO pgcage.admin_events (op, actor, tenant_id, target, detail)
          VALUES ('revoke_grant', session_user, NULL, pg_catalog.encode(pg_catalog.substr(p_token_sha256, 1, 8), 'hex'),
                  pg_catalog.jsonb_build_object('revoked', n > 0, 'canceled_actions', v_canceled, 'reason', v_reason));
          RETURN n > 0;
        END
        """,
        tag="fn_rev_admin_v1", secdef=True,
    )

    # 7..11. Approver routines (list_pending_v1, decide_v1, release_hold_v1, list_holds_v1, list_reconcile_v1, get_reconcile_action_v1, resolve_reconcile_v1)
    add(
        "pgcage_api.list_pending_v1(text,text,integer)",
        "pgcage_api.list_pending_v1(p_token text, p_verb text DEFAULT NULL, p_limit integer DEFAULT 50) RETURNS jsonb",
        f"""
        DECLARE
          g record;
          v_rows jsonb;
          v_lim integer := LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200);
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.approver)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          {coord}
          IF p_verb IS NOT NULL THEN
            SELECT * INTO g FROM pgcage._verify_grant(p_token, 'approve_all:' || p_verb, 'approve:' || p_verb);
          ELSE
            SELECT * INTO g FROM pgcage._verify_grant(p_token, VARIADIC (
              SELECT COALESCE(pg_catalog.array_agg(sc), ARRAY['__none__']::text[]) FROM (
                SELECT 'approve:' || verb AS sc FROM pgcage.verbs WHERE kind = 'outbox'
                UNION ALL SELECT 'approve_all:' || verb AS sc FROM pgcage.verbs WHERE kind = 'outbox'
              ) s
            ));
          END IF;
          SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
            'action_id', sub.id, 'action_uid', sub.action_uid, 'tenant_id', sub.tenant_id,
            'verb', sub.verb, 'pool', sub.pool, 'subject_key', sub.subject_key,
            'amount', sub.amount, 'args', sub.args,
            'display_digest', pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
              sub.action_uid::pg_catalog.text || '|' || sub.tenant_id || '|' || sub.verb || '|'
              || COALESCE(sub.subject_key, '') || '|' || sub.amount::pg_catalog.text || '|' || sub.args::pg_catalog.text,
              'UTF8'::pg_catalog.name
            )), 'hex'),
            'requested_by', sub.requested_by, 'on_behalf_of', sub.on_behalf_of,
            'created_at', sub.created_at, 'expires_at', sub.expires_at
          ) ORDER BY sub.id), '[]'::jsonb) INTO v_rows
          FROM (
            SELECT a.* FROM pgcage.actions a
             WHERE a.status = 'AWAITING_APPROVAL' AND a.expires_at > pg_catalog.clock_timestamp()
               AND (p_verb IS NULL OR a.verb = p_verb)
               AND NOT {_grant_revoked_sql(spec, "a.grant_sha256")}
               AND ((('approve_all:' || a.verb) = ANY (g.scopes))
                    OR (('approve:' || a.verb) = ANY (g.scopes) AND a.tenant_id = g.tenant_id))
             ORDER BY a.id LIMIT v_lim
          ) sub;
          RETURN pg_catalog.jsonb_build_object('ok', true, 'items', v_rows, 'count', pg_catalog.jsonb_array_length(v_rows));
        END
        """,
        tag="fn_list_pend_v1", secdef=True,
    )
    _ph_digest_guard = (
        "\n          IF p_decision = 'APPROVED' AND v_a.verb IN ('phantom_apply', 'phantom_undo')"
        " AND p_expected_display_digest IS NULL THEN"
        "\n            RAISE EXCEPTION 'DISPLAY_DIGEST_REQUIRED' USING ERRCODE = '22023';"
        "\n          END IF;"
        if spec.phantom_enabled
        else ""
    )
    add(
        "pgcage_api.decide_v1(text,uuid,text,text,text)",
        "pgcage_api.decide_v1(p_token text, p_action_uid uuid, p_decision text, p_reason text DEFAULT '', p_expected_display_digest text DEFAULT NULL) RETURNS jsonb",
        f"""
        DECLARE
          g record;
          v_a pgcage.actions;
          v_verb pgcage.verbs;
          v_reason text := COALESCE(p_reason, '');
          v_now timestamptz;
          v_digest text;
          v_recheck_err text;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.approver)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          IF p_action_uid IS NULL OR p_decision IS NULL OR p_decision NOT IN ('APPROVED', 'DENIED') OR pg_catalog.length(v_reason) > 500 THEN
            RAISE EXCEPTION 'BAD_DECISION' USING ERRCODE = '22023';
          END IF;
          -- Verify grant first, then locate action matching tenant & per-verb scope (T14)
          SELECT * INTO g FROM pgcage._verify_grant(p_token, VARIADIC (
            SELECT COALESCE(pg_catalog.array_agg(sc), ARRAY['__none__']::text[]) FROM (
              SELECT 'approve:' || verb AS sc FROM pgcage.verbs WHERE kind = 'outbox'
              UNION ALL SELECT 'approve_all:' || verb AS sc FROM pgcage.verbs WHERE kind = 'outbox'
            ) s
          ));
          SELECT * INTO v_a FROM pgcage.actions a
           WHERE a.action_uid = p_action_uid
             AND ((('approve_all:' || a.verb) = ANY (g.scopes))
                  OR (('approve:' || a.verb) = ANY (g.scopes) AND a.tenant_id = g.tenant_id));
          IF NOT FOUND THEN
            RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE = 'P0404';
          END IF;
          -- W2 2B / W4 F2: verify the approver's own grant under FOR KEY SHARE (never blocks its revocation); the
          -- deferred pgcage_verify_deciding_grant trigger re-checks it at COMMIT.
          PERFORM pgcage._lock_and_verify_grant_active(g.token_sha256);
          SELECT * INTO v_a FROM pgcage.actions a WHERE a.id = v_a.id FOR UPDATE;
          IF {_ci('g.actor')} IS NOT DISTINCT FROM {_ci('v_a.requested_by')}
             OR (v_a.on_behalf_of IS NOT NULL AND {_ci('g.actor')} = {_ci('v_a.on_behalf_of')}) THEN
            RAISE EXCEPTION 'FOUR_EYES' USING ERRCODE = 'P0403';
          END IF;
          v_now := pg_catalog.clock_timestamp();
          IF v_a.status = 'AWAITING_APPROVAL' AND v_a.expires_at <= v_now THEN
            RAISE EXCEPTION 'EXPIRED' USING ERRCODE = 'P0410';
          END IF;{_ph_digest_guard}
          IF p_expected_display_digest IS NOT NULL THEN
            v_digest := pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
              v_a.action_uid::pg_catalog.text || '|' || v_a.tenant_id || '|' || v_a.verb || '|'
              || COALESCE(v_a.subject_key, '') || '|' || v_a.amount::pg_catalog.text || '|' || v_a.args::pg_catalog.text,
              'UTF8'::pg_catalog.name
            )), 'hex');
            IF v_digest <> p_expected_display_digest THEN
              RAISE EXCEPTION 'DISPLAY_DIGEST_MISMATCH' USING ERRCODE = 'P0409';
            END IF;
          END IF;
          SELECT * INTO v_verb FROM pgcage.verbs vb WHERE vb.verb = v_a.verb;
          IF p_decision = 'APPROVED' THEN
            IF v_verb.retired_rev IS NOT NULL THEN
              RAISE EXCEPTION 'VERB_RETIRED' USING ERRCODE = 'P0409';
            END IF;
            -- P3-5 defense-in-depth: refuse approving actions from a revoked grant
            IF {_action_grants_revoked_sql(spec, 'v_a.id', 'v_a.grant_sha256')} THEN
              RAISE EXCEPTION 'GRANT_REVOKED' USING ERRCODE = 'P0409';
            END IF;
            -- P3-4: re-verify bound row preconditions and balance ceiling/floor before approving!
            v_recheck_err := pgcage._recheck_verb_row(v_a.verb, v_a.tenant_id, v_a.subject_key, v_a.amount, v_a.id);
            IF v_recheck_err IS NOT NULL THEN
              RAISE EXCEPTION 'PRECONDITION_STALE:%', v_recheck_err USING ERRCODE = 'P0422';
            END IF;
          END IF;
          {_DEFER_DECIDING_GRANT}
          PERFORM pgcage._log_transition(v_a.id, v_verb.kind, v_a.status, p_decision, 'approver', g.actor,
                    pg_catalog.jsonb_build_object('reason', v_reason,
                                                  'grant_sha256', pg_catalog.encode(g.token_sha256, 'hex')));
          IF p_decision = 'APPROVED' THEN
            UPDATE pgcage.actions a
               SET status = 'APPROVED', approved_by = g.actor,
                   expires_at = v_now + pg_catalog.make_interval(secs => v_verb.ttl_seconds), updated_at = v_now
             WHERE a.id = v_a.id;
          ELSE
            UPDATE pgcage.actions a SET status = 'DENIED', approved_by = g.actor, updated_at = v_now WHERE a.id = v_a.id;
          END IF;
          RETURN pg_catalog.jsonb_build_object('ok', true, 'action_id', v_a.id, 'action_uid', v_a.action_uid,
                                               'tenant_id', v_a.tenant_id, 'decision', p_decision, 'approved_by', g.actor);
        END
        """,
        tag="fn_decide_v1", secdef=True,
    )
    add(
        "pgcage_api.release_hold_v1(text,uuid,text)",
        "pgcage_api.release_hold_v1(p_token text, p_action_uid uuid, p_reason text DEFAULT '') RETURNS jsonb",
        f"""
        DECLARE
          g record;
          v_a pgcage.actions;
          v_now timestamptz;
          v_reason text := COALESCE(p_reason, '');
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.approver)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          IF p_action_uid IS NULL OR pg_catalog.length(v_reason) > 500 THEN
            RAISE EXCEPTION 'BAD_ARGS' USING ERRCODE = '22023';
          END IF;
          SELECT * INTO g FROM pgcage._verify_grant(p_token, VARIADIC (
            SELECT COALESCE(pg_catalog.array_agg('release:' || verb), ARRAY['__none__'])
              FROM pgcage.verbs WHERE kind = 'hold'
          ));
          SELECT * INTO v_a FROM pgcage.actions a
           WHERE a.action_uid = p_action_uid AND a.tenant_id = g.tenant_id AND ('release:' || a.verb) = ANY (g.scopes);
          IF NOT FOUND THEN
            RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE = 'P0404';
          END IF;
          PERFORM pgcage._lock_and_verify_grant_active(g.token_sha256);
          SELECT * INTO v_a FROM pgcage.actions a WHERE a.id = v_a.id FOR UPDATE;
          IF {_ci('g.actor')} IS NOT DISTINCT FROM {_ci('v_a.requested_by')}
             OR (v_a.on_behalf_of IS NOT NULL AND {_ci('g.actor')} = {_ci('v_a.on_behalf_of')}) THEN
            RAISE EXCEPTION 'FOUR_EYES' USING ERRCODE = 'P0403';
          END IF;
          v_now := pg_catalog.clock_timestamp();
          IF v_a.status = 'ACTIVE' AND v_a.expires_at <= v_now THEN
            RAISE EXCEPTION 'EXPIRED' USING ERRCODE = 'P0410';
          END IF;
          {_DEFER_DECIDING_GRANT}
          PERFORM pgcage._log_transition(v_a.id, 'hold', v_a.status, 'RELEASED', 'approver', g.actor,
                    pg_catalog.jsonb_build_object('reason', v_reason,
                                                  'grant_sha256', pg_catalog.encode(g.token_sha256, 'hex')));
          UPDATE pgcage.actions a SET status = 'RELEASED', approved_by = g.actor, updated_at = v_now
           WHERE a.id = v_a.id;
          RETURN pg_catalog.jsonb_build_object('ok', true, 'action_id', v_a.id, 'action_uid', v_a.action_uid,
                                               'status', 'RELEASED', 'released_by', g.actor);
        END
        """,
        tag="fn_rel_hold_v1", secdef=True,
    )
    add(
        "pgcage_api.list_holds_v1(text,text,integer)",
        "pgcage_api.list_holds_v1(p_token text, p_verb text DEFAULT NULL, p_limit integer DEFAULT 50) RETURNS jsonb",
        f"""
        DECLARE
          g record;
          v_rows jsonb;
          v_now timestamptz := pg_catalog.clock_timestamp();
          v_lim integer := LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200);
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.approver)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          {coord}
          IF p_verb IS NOT NULL THEN
            SELECT * INTO g FROM pgcage._verify_grant(p_token, 'release:' || p_verb);
          ELSE
            SELECT * INTO g FROM pgcage._verify_grant(p_token, VARIADIC (
              SELECT COALESCE(pg_catalog.array_agg('release:' || verb), ARRAY['__none__']::text[])
                FROM pgcage.verbs WHERE kind = 'hold'
            ));
          END IF;
          SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
            'action_id', sub.id, 'action_uid', sub.action_uid, 'tenant_id', sub.tenant_id,
            'verb', sub.verb, 'pool', sub.pool, 'subject_key', sub.subject_key,
            'args', sub.args, 'requested_by', sub.requested_by, 'on_behalf_of', sub.on_behalf_of,
            'created_at', sub.created_at, 'expires_at', sub.expires_at
          ) ORDER BY sub.id), '[]'::jsonb) INTO v_rows
          FROM (
            SELECT a.* FROM pgcage.actions a
             WHERE a.status = 'ACTIVE' AND a.expires_at > v_now
               AND a.tenant_id = g.tenant_id
               AND (p_verb IS NULL OR a.verb = p_verb)
               AND ('release:' || a.verb) = ANY (g.scopes)
             ORDER BY a.id LIMIT v_lim
          ) sub;
          RETURN pg_catalog.jsonb_build_object('ok', true, 'items', v_rows, 'count', pg_catalog.jsonb_array_length(v_rows));
        END
        """,
        tag="fn_list_holds_v1", secdef=True,
    )
    add(
        "pgcage_api.list_reconcile_v1(text,text,integer)",
        "pgcage_api.list_reconcile_v1(p_token text, p_verb text DEFAULT NULL, p_limit integer DEFAULT 50) RETURNS jsonb",
        f"""
        DECLARE
          g record;
          v_rows jsonb;
          v_lim integer := LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200);
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.approver)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          {coord}
          IF p_verb IS NOT NULL THEN
            SELECT * INTO g FROM pgcage._verify_grant(p_token, 'reconcile:' || p_verb);
          ELSE
            SELECT * INTO g FROM pgcage._verify_grant(p_token, VARIADIC (
              SELECT COALESCE(pg_catalog.array_agg('reconcile:' || verb), ARRAY['__none__']::text[])
                FROM pgcage.verbs WHERE kind = 'outbox'
            ));
          END IF;
          SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
            'action_id', sub.id, 'action_uid', sub.action_uid, 'tenant_id', sub.tenant_id,
            'verb', sub.verb, 'pool', sub.pool, 'subject_key', sub.subject_key,
            'amount', sub.amount, 'args', sub.args, 'claim_generation', sub.claim_generation,
            'attempts', sub.attempts, 'error_message', sub.error_message,
            'has_projection_receipt', sub.has_receipt, 'updated_at', sub.updated_at
          ) ORDER BY sub.updated_at ASC, sub.id ASC), '[]'::jsonb) INTO v_rows
          FROM (
            SELECT a.*,
                   EXISTS (SELECT 1 FROM pgcage.projection_receipts pr WHERE pr.action_uid = a.action_uid) AS has_receipt
              FROM pgcage.actions a
             WHERE a.status = 'RECONCILE_REQUIRED'
               AND a.tenant_id = g.tenant_id
               AND (p_verb IS NULL OR a.verb = p_verb)
               AND ('reconcile:' || a.verb) = ANY (g.scopes)
             ORDER BY a.updated_at ASC, a.id ASC LIMIT v_lim
          ) sub;
          RETURN pg_catalog.jsonb_build_object('ok', true, 'items', v_rows, 'count', pg_catalog.jsonb_array_length(v_rows));
        END
        """,
        tag="fn_list_rec_v1", secdef=True,
    )
    add(
        "pgcage_api.get_reconcile_action_v1(text,uuid)",
        "pgcage_api.get_reconcile_action_v1(p_token text, p_action_uid uuid) RETURNS jsonb",
        f"""
          DECLARE
            g record;
            v_a pgcage.actions;
            v_verb pgcage.verbs;
            v_has_receipt boolean;
          BEGIN
            IF session_user::pg_catalog.text <> {_lit(roles.approver)} THEN
              RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
            END IF;
            {coord}
            SELECT * INTO g FROM pgcage._verify_grant(p_token, VARIADIC (
              SELECT COALESCE(pg_catalog.array_agg('reconcile:' || verb), ARRAY['__none__']::text[])
                FROM pgcage.verbs WHERE kind = 'outbox'
            ));
            SELECT * INTO v_a FROM pgcage.actions a
             WHERE a.action_uid = p_action_uid AND a.tenant_id = g.tenant_id AND ('reconcile:' || a.verb) = ANY (g.scopes);
            IF NOT FOUND THEN
              RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE = 'P0404';
            END IF;
            SELECT * INTO v_verb FROM pgcage.verbs vb WHERE vb.verb = v_a.verb;
            v_has_receipt := EXISTS (SELECT 1 FROM pgcage.projection_receipts pr WHERE pr.action_uid = v_a.action_uid);
            RETURN pg_catalog.jsonb_build_object(
              'action_id', v_a.id, 'action_uid', v_a.action_uid, 'tenant_id', v_a.tenant_id,
              'verb', v_a.verb, 'pool', v_a.pool, 'binding', v_a.binding, 'subject_key', v_a.subject_key,
              'amount', v_a.amount, 'status', v_a.status, 'claim_generation', v_a.claim_generation,
              'spec_rev', v_a.spec_rev, 'verb_created_rev', v_verb.created_rev,
              'verb_retired_rev', v_verb.retired_rev, 'requires_projection', v_verb.requires_projection,
              'historical_projection', (SELECT sr.spec -> 'verbs' -> v_a.verb -> 'projection'
                                          FROM pgcage.spec_revisions sr WHERE sr.rev = v_a.spec_rev),
              'external_ref', v_a.external_ref, 'projection_confirmed', v_a.projection_confirmed,
              'has_projection_receipt', v_has_receipt
            );
          END
        """,
        tag="fn_get_rec_v1", secdef=True,
    )
    add(
        "pgcage_api.resolve_reconcile_v1(text,uuid,integer,text,text,text)",
        "pgcage_api.resolve_reconcile_v1(p_token text, p_action_uid uuid, p_expected_generation integer, "
        "p_outcome text, p_provider_ref text, p_evidence text) RETURNS jsonb",
        f"""
        DECLARE
          g record;
          v_a pgcage.actions;
          v_verb pgcage.verbs;
          v_pr pgcage.projection_receipts;
          v_now timestamptz;
          v_has_receipt boolean;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.approver)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          IF p_action_uid IS NULL OR p_expected_generation IS NULL OR p_expected_generation < 0
             OR p_outcome IS NULL OR p_outcome NOT IN ('EXECUTED', 'FAILED')
             OR p_evidence IS NULL OR pg_catalog.length(pg_catalog.btrim(p_evidence)) = 0
             OR pg_catalog.length(p_evidence) > 500 OR p_evidence ~ '[\\x01-\\x1f\\x7f]' THEN
            RAISE EXCEPTION 'BAD_RECONCILE' USING ERRCODE = '22023';
          END IF;
          IF p_outcome = 'EXECUTED' AND (p_provider_ref IS NULL OR pg_catalog.length(pg_catalog.btrim(p_provider_ref)) = 0
                                         OR pg_catalog.length(p_provider_ref) > 200 OR p_provider_ref ~ '[\\x01-\\x1f\\x7f]') THEN
            RAISE EXCEPTION 'BAD_RECONCILE' USING ERRCODE = '22023';
          END IF;
          IF p_outcome = 'FAILED' AND p_provider_ref IS NOT NULL THEN
            RAISE EXCEPTION 'BAD_RECONCILE' USING ERRCODE = '22023';
          END IF;
          SELECT * INTO g FROM pgcage._verify_grant(p_token, VARIADIC (
            SELECT COALESCE(pg_catalog.array_agg('reconcile:' || verb), ARRAY['__none__']::text[])
              FROM pgcage.verbs WHERE kind = 'outbox'
          ));
          SELECT * INTO v_a FROM pgcage.actions a
           WHERE a.action_uid = p_action_uid AND a.tenant_id = g.tenant_id AND ('reconcile:' || a.verb) = ANY (g.scopes);
          IF NOT FOUND THEN
            RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE = 'P0404';
          END IF;
          PERFORM pgcage._lock_and_verify_grant_active(g.token_sha256);
          SELECT * INTO v_a FROM pgcage.actions a WHERE a.id = v_a.id FOR UPDATE;
          IF {_ci('g.actor')} IS NOT DISTINCT FROM {_ci('v_a.requested_by')}
             OR (v_a.on_behalf_of IS NOT NULL AND {_ci('g.actor')} = {_ci('v_a.on_behalf_of')})
             OR (v_a.approved_by IS NOT NULL AND {_ci('g.actor')} = {_ci('v_a.approved_by')}) THEN
            RAISE EXCEPTION 'FOUR_EYES' USING ERRCODE = 'P0403';
          END IF;
          IF v_a.claim_generation <> p_expected_generation THEN
            RAISE EXCEPTION 'STALE_GENERATION' USING ERRCODE = 'P0409';
          END IF;
          IF v_a.status = p_outcome AND v_a.external_ref IS NOT DISTINCT FROM p_provider_ref THEN
            RETURN pg_catalog.jsonb_build_object('ok', true, 'status', 'REPLAY', 'action_uid', v_a.action_uid,
                                                 'action_status', v_a.status, 'external_ref', v_a.external_ref,
                                                 'projection_confirmed', v_a.projection_confirmed);
          END IF;
          IF v_a.status <> 'RECONCILE_REQUIRED' THEN
            RAISE EXCEPTION 'ILLEGAL_TRANSITION' USING ERRCODE = 'P0409';
          END IF;
          SELECT * INTO v_pr FROM pgcage.projection_receipts pr WHERE pr.action_uid = v_a.action_uid;
          v_has_receipt := FOUND;
          IF p_outcome = 'FAILED' AND v_has_receipt THEN
            -- Atomic projector receipt already committed: REFUSE FAILED by construction (Fork 4!)
            RAISE EXCEPTION 'PROJECTION_RECEIPT_EXISTS' USING ERRCODE = 'P0409';
          END IF;
          IF p_outcome = 'EXECUTED' AND v_has_receipt AND v_pr.provider_ref IS DISTINCT FROM p_provider_ref THEN
            RAISE EXCEPTION 'PROJECTION_CONFLICT' USING ERRCODE = 'P0409';
          END IF;
          SELECT * INTO v_verb FROM pgcage.verbs vb WHERE vb.verb = v_a.verb;
          v_now := pg_catalog.clock_timestamp();
          {_DEFER_DECIDING_GRANT}
          PERFORM pgcage._log_transition(v_a.id, 'outbox', 'RECONCILE_REQUIRED', p_outcome, 'reconciler', g.actor,
                    pg_catalog.jsonb_build_object('evidence', p_evidence, 'provider_ref', p_provider_ref, 'generation', p_expected_generation,
                                                  'grant_sha256', pg_catalog.encode(g.token_sha256, 'hex'))
                    || CASE WHEN p_outcome = 'EXECUTED'
                            THEN pg_catalog.jsonb_build_object('requires_projection', v_verb.requires_projection)
                            ELSE '{{}}'::jsonb END);
          IF p_outcome = 'EXECUTED' THEN
            -- No approver boolean: projection_confirmed stays false for projected verbs until projector receipt exists!
            UPDATE pgcage.actions a
               SET status = 'EXECUTED', external_ref = p_provider_ref, executed_at = v_now,
                   projection_confirmed = (NOT v_verb.requires_projection OR v_has_receipt),
                   claimed_until = NULL, updated_at = v_now
             WHERE a.id = v_a.id;
          ELSE
            UPDATE pgcage.actions a
               SET status = 'FAILED', error_message = p_evidence, claimed_until = NULL, updated_at = v_now
             WHERE a.id = v_a.id;
          END IF;
          RETURN pg_catalog.jsonb_build_object(
            'ok', true, 'status', p_outcome, 'action_uid', v_a.action_uid,
            'external_ref', p_provider_ref,
            'projection_confirmed', (p_outcome = 'EXECUTED' AND (NOT v_verb.requires_projection OR v_has_receipt))
          );
        END
        """,
        tag="fn_res_rec_v1", secdef=True,
    )

    # 12..17. Worker routines (claim_v1, extend_lease_v1, recheck_v1, finish_v1, fail_v1, expire_stale_v1)
    action_revoked = _action_grants_revoked_sql(spec, "v_a.id", "v_a.grant_sha256")
    add(
        "pgcage_api.claim_v1(text,integer)",
        "pgcage_api.claim_v1(p_verb text, p_lease_seconds integer DEFAULT 30) RETURNS jsonb",
        f"""
        DECLARE
          v_cand pgcage.actions;
          v_a pgcage.actions;
          v_verb pgcage.verbs;
          v_now timestamptz := pg_catalog.clock_timestamp();
          v_gen integer;
          v_key text;
          v_reclaimed boolean;
          v_fail_reason text;
          v_recheck_err text;
          v_proj_ref text;
          v_inst_id text;
          v_start_after bigint := 0;
          v_after_id bigint := 0;
          v_upper_id bigint := NULL;
          v_lo bigint;
          v_hi bigint;
          v_wrapped boolean := false;
          v_t0 timestamptz := pg_catalog.clock_timestamp();
          v_stale_n integer := 0;
          v_pages integer := 0;
          v_batch_n integer;
          v_inspected integer := 0;
          v_exit_cursor bigint := NULL;
          v_first_skip bigint := NULL;
          v_result jsonb := NULL;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.worker)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          IF p_verb IS NULL OR p_lease_seconds IS NULL OR p_lease_seconds < 1 OR p_lease_seconds > 300 THEN
            RAISE EXCEPTION 'BAD_ARGS' USING ERRCODE = '22023';
          END IF;
          SELECT * INTO v_verb FROM pgcage.verbs vb WHERE vb.verb = p_verb AND vb.kind = 'outbox';
          IF NOT FOUND THEN
            RAISE EXCEPTION 'UNKNOWN_VERB' USING ERRCODE = '22023';
          END IF;
          SELECT m.installation_id::pg_catalog.text INTO v_inst_id FROM pgcage.install_meta m LIMIT 1;
          -- W4 head-of-line fairness (Sol A1/A2, Opus F1, Neon A-05): the rotating cursor lives in the owner-owned
          -- `pgcage.claim_cursors` row of this verb (a session GUC was wiped by PgBouncer `DISCARD ALL`). Each call
          -- starts just past it, wraps ONCE, and persists its position on EVERY exit that made progress (claim,
          -- stale burst, wall-clock or page cutoff, completed empty wrap), so a stuck prefix of transiently
          -- unclaimable rows (locked fence/row, balance guard, paused tenant) can never starve the queue behind it.
          SELECT cc.last_id INTO v_start_after FROM pgcage.claim_cursors cc WHERE cc.verb = p_verb;
          v_start_after := COALESCE(v_start_after, 0);
          v_after_id := v_start_after;
          -- Id-window pages over actions_claim_queue_idx: jump to the next queued id, then inspect at most 20
          -- candidates among the next 1000 ids, so no single page statement can scan an unbounded rejected prefix.
          -- Retired verbs cannot start new fresh claims (Opus NF-5); recovery claims are bounded by max_attempts + 2 (Sol B10).
          <<scan>>
          LOOP
            -- W4 (Sol A2): wall-clock budget is also checked BETWEEN pages (progress is always made per page).
            IF v_pages > 0 AND pg_catalog.clock_timestamp() - v_t0 > interval '250 milliseconds' THEN
              v_exit_cursor := v_after_id;
              EXIT scan;
            END IF;
            v_pages := v_pages + 1;
            SELECT a.id INTO v_lo FROM pgcage.actions a
             WHERE a.verb = p_verb AND a.status IN ('APPROVED', 'CLAIMED')
               AND a.id > v_after_id AND a.id <= COALESCE(v_upper_id, 9223372036854775807)
             ORDER BY a.id LIMIT 1;
            IF NOT FOUND THEN
              -- End of this pass: wrap ONCE to the head of the queue (ids <= the starting cursor).
              EXIT scan WHEN v_wrapped OR v_start_after = 0;
              v_wrapped := true;
              v_upper_id := v_start_after;
              v_after_id := 0;
              CONTINUE scan;
            END IF;
            v_hi := CASE WHEN v_lo > 9223372036854774808 THEN 9223372036854775807 ELSE v_lo + 999 END;
            IF v_upper_id IS NOT NULL AND v_hi > v_upper_id THEN
              v_hi := v_upper_id;
            END IF;
            v_batch_n := 0;
            FOR v_cand IN
              SELECT a.* FROM pgcage.actions a
               WHERE a.verb = p_verb
                 AND a.id >= v_lo AND a.id <= v_hi
                 AND ((a.status = 'APPROVED' AND v_verb.retired_rev IS NULL
                       AND a.attempts < v_verb.max_attempts AND (a.expires_at > v_now OR a.dispatch_uncertain))
                      OR (a.status = 'CLAIMED' AND a.claimed_until <= v_now AND a.attempts < v_verb.max_attempts + 2))
                 AND NOT EXISTS (SELECT 1 FROM pgcage.tenant_limits tl WHERE tl.tenant_id = a.tenant_id AND tl.pool = a.pool AND tl.paused)
                 AND NOT EXISTS (SELECT 1 FROM pgcage.verb_blocks vb JOIN pgcage.actions h
                                   ON h.tenant_id = a.tenant_id AND h.verb = vb.hold_verb
                                  AND h.subject_key = a.subject_key AND h.status = 'ACTIVE' AND h.expires_at > v_now
                                  WHERE vb.verb = a.verb)
               ORDER BY a.id LIMIT 20
            LOOP
              v_batch_n := v_batch_n + 1;
              -- W2 2B stale-burst livelock bound: commit progress (RETURN NULL) long before statement_timeout.
              -- W4 (Sol A2): never cut off before inspecting at least one candidate, so a slow candidate still advances.
              IF v_inspected > 0 AND (v_stale_n >= 20 OR pg_catalog.clock_timestamp() - v_t0 > interval '250 milliseconds') THEN
                v_exit_cursor := v_cand.id - 1;
                EXIT scan;
              END IF;
              -- Every inspected candidate (claimed, settled, or skipped as locked / guard-exceeded) is scan progress.
              v_inspected := v_inspected + 1;
              v_after_id := v_cand.id;
              -- W2 P2-1: never queue on a tenant fence held FOR UPDATE (multi-tenant deadlock / convoy); skip it.
              -- W5 (Sol A5): remember the first row skipped only for a transient lock (paused / held rows are not).
              PERFORM 1 FROM pgcage.tenant_controls tc WHERE tc.tenant_id = v_cand.tenant_id FOR KEY SHARE SKIP LOCKED;
              IF NOT FOUND THEN v_first_skip := COALESCE(v_first_skip, v_cand.id); CONTINUE; END IF;
              SELECT * INTO v_a FROM pgcage.actions a WHERE a.id = v_cand.id FOR UPDATE SKIP LOCKED;
              IF NOT FOUND THEN v_first_skip := COALESCE(v_first_skip, v_cand.id); CONTINUE; END IF;
              v_now := pg_catalog.clock_timestamp();
              IF NOT ((v_a.status = 'APPROVED' AND v_verb.retired_rev IS NULL
                       AND v_a.attempts < v_verb.max_attempts AND (v_a.expires_at > v_now OR v_a.dispatch_uncertain))
                      OR (v_a.status = 'CLAIMED' AND v_a.claimed_until <= v_now AND v_a.attempts < v_verb.max_attempts + 2)) THEN CONTINUE; END IF;
              IF EXISTS (SELECT 1 FROM pgcage.tenant_limits tl WHERE tl.tenant_id = v_a.tenant_id AND tl.pool = v_a.pool AND tl.paused) THEN CONTINUE; END IF;
              IF EXISTS (SELECT 1 FROM pgcage.verb_blocks vb JOIN pgcage.actions h
                           ON h.tenant_id = v_a.tenant_id AND h.verb = vb.hold_verb
                          AND h.subject_key = v_a.subject_key AND h.status = 'ACTIVE' AND h.expires_at > v_now
                          WHERE vb.verb = v_a.verb) THEN CONTINUE; END IF;
              -- P3-4 + P3-5 + Stage 4 Opus #1/#2: re-check revoked grant & row preconditions on ANY non-uncertain, unprojected APPROVED claim
              -- (regardless of attempts, so definite transient retries are rechecked; skip on balance-only GUARD_EXCEEDED rather than terminally failing!)
              SELECT pr.provider_ref INTO v_proj_ref FROM pgcage.projection_receipts pr WHERE pr.action_uid = v_a.action_uid;
              IF v_a.status = 'APPROVED' AND NOT v_a.dispatch_uncertain AND v_proj_ref IS NULL THEN
                v_fail_reason := NULL;
                -- W5 (Fable A-2, Opus F1, Neon A-01): also every grant an event of this action records (the admitting
                -- one, the deciding approver's): a decision committed after its grant was revoked (SET CONSTRAINTS ALL
                -- IMMEDIATE, PREPARE TRANSACTION) fails closed here, before any dispatch.
                IF {action_revoked} THEN
                  v_fail_reason := 'GRANT_REVOKED';
                ELSE
                  v_recheck_err := pgcage._recheck_verb_row(v_a.verb, v_a.tenant_id, v_a.subject_key, v_a.amount, v_a.id);
                  IF v_recheck_err = 'GUARD_EXCEEDED' THEN
                    CONTINUE;
                  ELSIF v_recheck_err IS NOT NULL THEN
                    v_fail_reason := 'PRECONDITION_STALE:' || v_recheck_err;
                  -- W6 (Sol P1-2): a revocation committed during the (possibly slow) row check is seen here, and one
                  -- committed later aborts the claim at COMMIT (verify_claim_action_id below).
                  ELSIF {action_revoked} THEN
                    v_fail_reason := 'GRANT_REVOKED';
                  END IF;
                END IF;
                IF v_fail_reason IS NOT NULL THEN
                  PERFORM pgcage._log_transition(v_a.id, 'outbox', 'APPROVED', 'FAILED', 'sweeper', session_user,
                            pg_catalog.jsonb_build_object('reason', v_fail_reason));
                  UPDATE pgcage.actions a
                     SET status = 'FAILED', error_message = v_fail_reason, updated_at = v_now
                   WHERE a.id = v_a.id;
                  v_stale_n := v_stale_n + 1;
                  CONTINUE;
                END IF;
              END IF;
              v_reclaimed := (v_a.status = 'CLAIMED');
              v_gen := v_a.claim_generation + 1;
              IF v_a.provider_idem_key IS NOT NULL THEN
                v_key := v_a.provider_idem_key;
              ELSE
                v_key := 'pgcage_v1_' || pg_catalog.encode(
                  pg_catalog.sha256(pg_catalog.convert_to(
                    pg_catalog.length(COALESCE(v_inst_id, ''))::pg_catalog.text || ':' || COALESCE(v_inst_id, '') || '|'
                    || pg_catalog.length(v_a.tenant_id)::pg_catalog.text || ':' || v_a.tenant_id || '|'
                    || pg_catalog.length(v_a.verb)::pg_catalog.text || ':' || v_a.verb || '|'
                    || pg_catalog.length(v_a.operation_id)::pg_catalog.text || ':' || v_a.operation_id || '|'
                    || pg_catalog.length(COALESCE(v_a.subject_key, ''))::pg_catalog.text || ':' || COALESCE(v_a.subject_key, '') || '|'
                    || pg_catalog.encode(v_a.args_sha256, 'hex'),
                    'UTF8'
                  )),
                  'hex'
                );
              END IF;
              IF v_a.status = 'APPROVED' THEN
                {_DEFER_DECIDING_GRANT}
                PERFORM pgcage._log_transition(v_a.id, 'outbox', 'APPROVED', 'CLAIMED', 'worker', session_user,
                          pg_catalog.jsonb_build_object('generation', v_gen)
                          || CASE WHEN NOT v_a.dispatch_uncertain AND v_proj_ref IS NULL
                                  THEN pg_catalog.jsonb_build_object('verify_claim_action_id', v_a.id)
                                  ELSE '{{}}'::jsonb END);
              END IF;
              -- W4 (Sol A4): the lease deadline comes from a FRESH clock read taken after the (possibly slow) live
              -- bound-row recheck, so a short lease is never already expired when claim_v1 returns.
              v_now := pg_catalog.clock_timestamp();
              UPDATE pgcage.actions a
                 SET status = 'CLAIMED', claim_generation = v_gen, attempts = v_a.attempts + 1,
                     dispatch_uncertain = (v_a.dispatch_uncertain OR v_reclaimed),
                     claimed_until = v_now + pg_catalog.make_interval(secs => p_lease_seconds),
                     provider_idem_key = v_key, updated_at = v_now
               WHERE a.id = v_a.id;
              -- W5 (Sol A5): under a steady backlog the next call revisits a row skipped here for a transient lock
              -- (never past it); scan cutoffs still advance past such rows, so a parked holder cannot pin the cursor.
              v_exit_cursor := LEAST(v_a.id, v_first_skip - 1);
              v_result := pg_catalog.jsonb_build_object(
                'action_id', v_a.id, 'action_uid', v_a.action_uid, 'tenant_id', v_a.tenant_id,
                'verb', v_a.verb, 'pool', v_a.pool, 'binding', v_a.binding,
                'subject_key', v_a.subject_key, 'amount', v_a.amount, 'args', v_a.args,
                'claim_generation', v_gen, 'provider_idem_key', v_key,
                'recovery_only', (v_reclaimed OR v_a.dispatch_uncertain),
                'has_projection_receipt', (v_proj_ref IS NOT NULL),
                'projection_provider_ref', v_proj_ref
              );
              EXIT scan;
            END LOOP;
            IF v_batch_n < 20 THEN
              v_after_id := GREATEST(v_after_id, v_hi);  -- the whole id window was scanned
            END IF;
            IF v_pages >= 50 THEN
              v_exit_cursor := v_after_id;
              EXIT scan;
            END IF;
          END LOOP;
          -- A completed empty wrap resets a non-zero cursor to the head; an empty poll from the head writes NOTHING
          -- (zero row locks, zero XIDs).
          IF v_exit_cursor IS NULL AND v_result IS NULL AND v_start_after > 0 THEN
            v_exit_cursor := 0;
          END IF;
          IF v_exit_cursor IS NOT NULL AND v_exit_cursor IS DISTINCT FROM v_start_after THEN
            -- Wait-free persist: a worker currently holding this verb's cursor row is advancing it itself, so never
            -- queue behind it (a parked worker transaction must not block or time out every other worker).
            PERFORM 1 FROM pgcage.claim_cursors cc WHERE cc.verb = p_verb FOR NO KEY UPDATE SKIP LOCKED;
            IF FOUND THEN
              -- W6 (Sol P2): compare-and-set against this call's starting position, so a slow poll never
              -- overwrites a concurrent poll's newer progress.
              UPDATE pgcage.claim_cursors cc SET last_id = v_exit_cursor
               WHERE cc.verb = p_verb AND cc.last_id = v_start_after AND cc.last_id IS DISTINCT FROM v_exit_cursor;
            ELSIF NOT EXISTS (SELECT 1 FROM pgcage.claim_cursors cc WHERE cc.verb = p_verb) THEN
              INSERT INTO pgcage.claim_cursors (verb, last_id) VALUES (p_verb, v_exit_cursor)
              ON CONFLICT (verb) DO UPDATE SET last_id = EXCLUDED.last_id
               WHERE pgcage.claim_cursors.last_id IS DISTINCT FROM EXCLUDED.last_id;
            END IF;
          END IF;
          RETURN v_result;
        END
        """,
        tag="fn_claim_v1", secdef=True,
    )
    add(
        "pgcage_api.extend_lease_v1(uuid,integer,integer)",
        "pgcage_api.extend_lease_v1(p_action_uid uuid, p_claim_generation integer, p_extend_seconds integer DEFAULT 30) RETURNS boolean",
        f"""
        DECLARE n integer; v_now timestamptz; v_id bigint;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.worker)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          IF p_action_uid IS NULL OR p_claim_generation IS NULL OR p_claim_generation < 1
             OR p_extend_seconds IS NULL OR p_extend_seconds < 1 OR p_extend_seconds > 300 THEN
            RAISE EXCEPTION 'BAD_ARGS' USING ERRCODE = '22023';
          END IF;
          -- W2 Sol A26: take the row lock FIRST, then sample the clock, so a lease that expired while this call
          -- waited behind a reclaiming claim_v1 can never be resurrected with a stale "still valid" timestamp.
          SELECT a.id INTO v_id FROM pgcage.actions a
           WHERE a.action_uid = p_action_uid AND a.status = 'CLAIMED' AND a.claim_generation = p_claim_generation
             FOR UPDATE;
          IF NOT FOUND THEN
            RETURN false;
          END IF;
          v_now := pg_catalog.clock_timestamp();
          -- W4 (Sol A6): a heartbeat only ever EXTENDS a live lease; a shorter request never pulls the deadline in.
          UPDATE pgcage.actions a
             SET claimed_until = GREATEST(a.claimed_until, v_now + pg_catalog.make_interval(secs => p_extend_seconds)),
                 updated_at = v_now
           WHERE a.id = v_id AND a.status = 'CLAIMED'
             AND a.claim_generation = p_claim_generation
             AND a.claimed_until > v_now;
          GET DIAGNOSTICS n = ROW_COUNT;
          RETURN n > 0;
        END
        """,
        tag="fn_ext_lease_v1", secdef=True,
    )
    add(
        "pgcage_api.recheck_v1(uuid,integer)",
        "pgcage_api.recheck_v1(p_action_uid uuid, p_claim_generation integer) RETURNS jsonb",
        f"""
        DECLARE
          v_a record;
          v_row_ok boolean := NULL;
          v_row_reason text := NULL;
          v_now timestamptz := pg_catalog.clock_timestamp();
          v_fin_status text;
          v_fin_gen integer;
          v_fin_until timestamptz;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.worker)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          IF p_action_uid IS NULL OR p_claim_generation IS NULL OR p_claim_generation < 1 THEN
            RAISE EXCEPTION 'BAD_ARGS' USING ERRCODE = '22023';
          END IF;
          -- W5 (Sol A2): the claim, pause, hold and receipt facts come from ONE statement, i.e. one READ COMMITTED
          -- snapshot, so an answer never combines mutually exclusive policy states. W6 (Sol P2): so does the bound-row
          -- recheck (STABLE `_recheck_verb_row`) for a non-uncertain, unprojected claim.
          SELECT x.*,
                 CASE WHEN NOT x.dispatch_uncertain AND NOT x.has_receipt
                      THEN pgcage._recheck_verb_row(x.verb, x.tenant_id, x.subject_key, x.amount, x.id) END AS row_reason
            INTO v_a
            FROM (SELECT a.*,
                         EXISTS (SELECT 1 FROM pgcage.tenant_limits tl WHERE tl.tenant_id = a.tenant_id AND tl.pool = a.pool AND tl.paused) AS paused,
                         EXISTS (SELECT 1 FROM pgcage.verb_blocks vb JOIN pgcage.actions h
                                   ON h.tenant_id = a.tenant_id AND h.verb = vb.hold_verb
                                  AND h.subject_key = a.subject_key AND h.status = 'ACTIVE' AND h.expires_at > v_now
                                  WHERE vb.verb = a.verb) AS held,
                         EXISTS (SELECT 1 FROM pgcage.projection_receipts pr WHERE pr.action_uid = a.action_uid) AS has_receipt
                    FROM pgcage.actions a
                   WHERE a.action_uid = p_action_uid AND a.status = 'CLAIMED' AND a.claim_generation = p_claim_generation) x;
          IF NOT FOUND THEN
            RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'STALE_OR_MISSING');
          END IF;
          IF v_a.claimed_until IS NULL OR v_a.claimed_until <= v_now THEN
            RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'LEASE_EXPIRED');
          END IF;
          -- P3-4 + Opus #2: re-verify row preconditions/balance on ANY non-uncertain, unprojected claim (even after definite transient retries!)
          IF NOT v_a.dispatch_uncertain AND NOT v_a.has_receipt THEN
            v_row_reason := v_a.row_reason;
            v_row_ok := (v_row_reason IS NULL);
          END IF;
          -- W4 (Sol A4): answer only for the claim as it stands NOW: a fresh-snapshot re-read must still show this
          -- generation CLAIMED, with its lease live against a fresh clock (a reclaim or expiry during the checks
          -- above is never reported as ok).
          SELECT a.status, a.claim_generation, a.claimed_until INTO v_fin_status, v_fin_gen, v_fin_until
            FROM pgcage.actions a WHERE a.id = v_a.id;
          IF v_fin_status IS DISTINCT FROM 'CLAIMED' OR v_fin_gen IS DISTINCT FROM p_claim_generation THEN
            RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'STALE_OR_MISSING');
          END IF;
          IF v_fin_until IS NULL OR v_fin_until <= pg_catalog.clock_timestamp() THEN
            RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'LEASE_EXPIRED');
          END IF;
          RETURN pg_catalog.jsonb_build_object(
            'ok', (NOT v_a.paused AND NOT v_a.held AND COALESCE(v_row_ok, true)),
            'paused', v_a.paused, 'held', v_a.held,
            'row_ok', v_row_ok, 'row_reason', v_row_reason,
            'has_projection_receipt', v_a.has_receipt,
            'dispatch_uncertain', v_a.dispatch_uncertain
          );
        END
        """,
        tag="fn_recheck_v1", secdef=True,
    )
    add(
        "pgcage_api.finish_v1(uuid,integer,text)",
        "pgcage_api.finish_v1(p_action_uid uuid, p_claim_generation integer, p_external_ref text) RETURNS boolean",
        f"""
        DECLARE
          v_a pgcage.actions;
          v_verb pgcage.verbs;
          v_pr pgcage.projection_receipts;
          v_now timestamptz;
          v_has_receipt boolean;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.worker)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          IF p_action_uid IS NULL OR p_claim_generation IS NULL OR p_claim_generation < 1
             OR p_external_ref IS NULL OR pg_catalog.length(pg_catalog.btrim(p_external_ref)) = 0
             OR pg_catalog.length(p_external_ref) > 200
             OR p_external_ref ~ '[\\x01-\\x1f\\x7f]' THEN
            RAISE EXCEPTION 'BAD_ARGS' USING ERRCODE = '22023';
          END IF;
          SELECT * INTO v_a FROM pgcage.actions a WHERE a.action_uid = p_action_uid;
          IF NOT FOUND THEN RETURN false; END IF;
          SELECT * INTO v_a FROM pgcage.actions a WHERE a.id = v_a.id FOR UPDATE;
          IF v_a.status = 'EXECUTED' AND v_a.claim_generation = p_claim_generation AND v_a.external_ref = p_external_ref THEN
            RETURN true;
          END IF;
          IF v_a.status <> 'CLAIMED' OR v_a.claim_generation IS DISTINCT FROM p_claim_generation THEN
            RETURN false;
          END IF;
          SELECT * INTO v_verb FROM pgcage.verbs vb WHERE vb.verb = v_a.verb;
          SELECT * INTO v_pr FROM pgcage.projection_receipts pr WHERE pr.action_uid = v_a.action_uid;
          v_has_receipt := FOUND;
          IF v_has_receipt AND v_pr.provider_ref IS DISTINCT FROM p_external_ref THEN
            RAISE EXCEPTION 'PROJECTION_CONFLICT' USING ERRCODE = 'P0409';
          END IF;
          v_now := pg_catalog.clock_timestamp();
          PERFORM pgcage._log_transition(v_a.id, 'outbox', 'CLAIMED', 'EXECUTED', 'worker', session_user,
                    pg_catalog.jsonb_build_object('external_ref', p_external_ref, 'generation', p_claim_generation,
                                                  'requires_projection', v_verb.requires_projection));
          UPDATE pgcage.actions a
             SET status = 'EXECUTED', external_ref = p_external_ref, executed_at = v_now,
                 projection_confirmed = (NOT v_verb.requires_projection OR v_has_receipt),
                 claimed_until = NULL, updated_at = v_now
           WHERE a.id = v_a.id;
          RETURN true;
        END
        """,
        tag="fn_finish_v1", secdef=True,
    )
    add(
        "pgcage_api.fail_v1(uuid,integer,text,boolean,boolean)",
        "pgcage_api.fail_v1(p_action_uid uuid, p_claim_generation integer, p_error text, "
        "p_permanent boolean DEFAULT false, p_uncertain boolean DEFAULT true) RETURNS text",
        f"""
        DECLARE
          v_a pgcage.actions;
          v_verb pgcage.verbs;
          v_unc boolean;
          v_to text;
          v_err text;
          v_now timestamptz;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.worker)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          IF p_action_uid IS NULL OR p_claim_generation IS NULL OR p_claim_generation < 1 THEN
            RAISE EXCEPTION 'BAD_ARGS' USING ERRCODE = '22023';
          END IF;
          SELECT * INTO v_a FROM pgcage.actions a WHERE a.action_uid = p_action_uid;
          IF NOT FOUND THEN RETURN NULL; END IF;
          SELECT * INTO v_a FROM pgcage.actions a WHERE a.id = v_a.id FOR UPDATE;
          IF v_a.status <> 'CLAIMED' OR v_a.claim_generation IS DISTINCT FROM p_claim_generation THEN
            RETURN NULL;
          END IF;
          SELECT * INTO v_verb FROM pgcage.verbs vb WHERE vb.verb = v_a.verb;
          v_unc := v_a.dispatch_uncertain OR COALESCE(p_uncertain, true);
          -- If a projection receipt already committed, NEVER transition to FAILED; route directly to RECONCILE_REQUIRED!
          v_err := pg_catalog.left(COALESCE(p_error, ''), 500);
          IF EXISTS (SELECT 1 FROM pgcage.projection_receipts pr WHERE pr.action_uid = v_a.action_uid) THEN
            v_unc := true;
            v_to := 'RECONCILE_REQUIRED';
          ELSIF NOT v_unc AND {_action_grants_revoked_sql(spec, 'v_a.id', 'v_a.grant_sha256')} THEN
            -- W2 Sol A04: a DEFINITELY failed (no external side effect) claim of a revoked grant must never
            -- return to APPROVED for another attempt; settle it terminally.
            v_to := 'FAILED';
            v_err := 'GRANT_REVOKED';
          ELSIF p_permanent AND NOT v_unc THEN
            v_to := 'FAILED';
          ELSIF v_a.attempts >= v_verb.max_attempts THEN
            v_to := CASE WHEN v_unc THEN 'RECONCILE_REQUIRED' ELSE 'FAILED' END;
          ELSIF p_permanent AND v_unc THEN
            v_to := 'RECONCILE_REQUIRED';
          ELSE
            v_to := 'APPROVED';
          END IF;
          v_now := pg_catalog.clock_timestamp();
          PERFORM pgcage._log_transition(v_a.id, 'outbox', 'CLAIMED', v_to, 'worker', session_user,
                    pg_catalog.jsonb_build_object('error', v_err,
                                                  'permanent', p_permanent, 'uncertain', v_unc, 'generation', p_claim_generation));
          UPDATE pgcage.actions a
             SET status = v_to, error_message = v_err,
                 dispatch_uncertain = v_unc, claimed_until = NULL, updated_at = v_now
           WHERE a.id = v_a.id;
          RETURN v_to;
        END
        """,
        tag="fn_fail_v1", secdef=True,
    )
    # W7 (Neon DA-03): a descendant a revocation skipped (SKIP LOCKED, a delegation committed past its ancestor's
    # revocation) or a tombstoned grant is dead already; record it, so `live_grant_with_revoked_ancestor` stays 0.
    deleg_heal = "          PERFORM pgcage._deleg_heal_revoked(v_lim);\n" if spec.delegation_enabled else ""

    def stranded_blocked(a: str) -> str:
        """Action `a` is kept from any claim: its pool is paused or a live hold of a `blocked_by` verb covers it."""
        return (f"(EXISTS (SELECT 1 FROM pgcage.tenant_limits tl WHERE tl.tenant_id = {a}.tenant_id AND tl.pool = {a}.pool"
                f" AND tl.paused) OR EXISTS (SELECT 1 FROM pgcage.verb_blocks vbk JOIN pgcage.actions h"
                f" ON h.tenant_id = {a}.tenant_id AND h.verb = vbk.hold_verb AND h.subject_key = {a}.subject_key"
                f" AND h.status = 'ACTIVE' AND h.expires_at > v_now WHERE vbk.verb = {a}.verb))")
    add(
        "pgcage_api.expire_stale_v1(integer)",
        "pgcage_api.expire_stale_v1(p_limit integer DEFAULT 100) RETURNS integer",
        f"""
        DECLARE
          v_a pgcage.actions;
          v_vb pgcage.verbs;
          v_cid bigint;
          v_to text;
          v_has_receipt boolean;
          v_n integer := 0;
          v_lim integer := LEAST(GREATEST(COALESCE(p_limit, 100), 1), 500);
          v_share integer;
          v_cap integer;
          v_round integer;
          v_r1 integer[];
          v_target integer;
          v_q2_after bigint;
          v_q2_batch integer;
          v_q2_scanned integer;
          v_now timestamptz := pg_catalog.clock_timestamp();
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.worker)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          -- W4 (Sol A3): round 1 gives clean outbox expiry, hold expiry, the revoked-grant sweep and the stranded sweep
          -- each a bounded share of the budget (continuous work in one can never starve the others); round 2 is
          -- work-conserving. W7 (Sol A): a budget below one slot per phase rotates round 1's slots across calls.
{deleg_heal}          v_share := GREATEST(1, v_lim / 4);
          v_r1 := CASE WHEN v_lim >= 4 THEN ARRAY[v_lim - 3 * v_share, v_share, v_share, v_share]
                       ELSE ARRAY(SELECT ((k - pg_catalog.pg_current_xact_id()::pg_catalog.text::bigint % 4 + 4) % 4 < v_lim)::integer
                                    FROM pg_catalog.generate_series(0, 3) k ORDER BY k) END;
          FOR v_round IN 1..2 LOOP
            EXIT WHEN v_n >= v_lim;
            -- 1. (W2 Day-90, two arms over actions_expiry_idx, each LIMITed + row-locked; per-row PK receipt probe)
            --    1a. Clean unprojected expired AWAITING_APPROVAL / APPROVED (incl. definite transient retries, S4B-1)
            v_cap := LEAST(CASE WHEN v_round = 1 THEN v_r1[1] ELSE v_lim END, v_lim - v_n);
            IF v_cap > 0 THEN
              FOR v_a IN
                SELECT a.* FROM pgcage.actions a
                 WHERE a.status IN ('AWAITING_APPROVAL', 'APPROVED') AND NOT a.dispatch_uncertain
                   AND a.expires_at <= v_now
                   AND NOT EXISTS (SELECT 1 FROM pgcage.projection_receipts pr WHERE pr.action_uid = a.action_uid)
                 ORDER BY a.expires_at, a.id LIMIT v_cap FOR UPDATE OF a SKIP LOCKED
              LOOP
                PERFORM pgcage._log_transition(v_a.id, 'outbox', v_a.status, 'EXPIRED', 'sweeper', session_user, '{{}}'::jsonb);
                UPDATE pgcage.actions a SET status = 'EXPIRED', updated_at = pg_catalog.clock_timestamp() WHERE a.id = v_a.id;
                v_n := v_n + 1;
              END LOOP;
            END IF;
            --    1b. Expired ACTIVE holds -> EXPIRED (P3-2)
            v_cap := LEAST(CASE WHEN v_round = 1 THEN v_r1[2] ELSE v_lim END, v_lim - v_n);
            IF v_cap > 0 THEN
              FOR v_a IN
                SELECT a.* FROM pgcage.actions a
                 WHERE a.status = 'ACTIVE' AND a.expires_at <= v_now
                 ORDER BY a.expires_at, a.id LIMIT v_cap FOR UPDATE SKIP LOCKED
              LOOP
                PERFORM pgcage._log_transition(v_a.id, 'hold', 'ACTIVE', 'EXPIRED', 'sweeper', session_user, '{{}}'::jsonb);
                UPDATE pgcage.actions a SET status = 'EXPIRED', updated_at = pg_catalog.clock_timestamp() WHERE a.id = v_a.id;
                v_n := v_n + 1;
              END LOOP;
            END IF;
            --    1c. (W7 Neon DA-02) clean pending work of a revoked grant that a revocation's SKIP LOCKED fallback
            --        skipped: it would hold pool and balance capacity until its TTL. W8 (Sol A-2): the deciding
            --        approver's grant counts too (revoking an approver never cascades to its approvals).
            v_cap := LEAST(CASE WHEN v_round = 1 THEN v_r1[3] ELSE v_lim END, v_lim - v_n);
            IF v_cap > 0 THEN
              FOR v_a IN
                SELECT a.* FROM pgcage.actions a
                 WHERE a.status IN ('AWAITING_APPROVAL', 'APPROVED') AND NOT a.dispatch_uncertain
                   AND NOT EXISTS (SELECT 1 FROM pgcage.projection_receipts pr WHERE pr.action_uid = a.action_uid)
                   AND {_action_grants_revoked_sql(spec, "a.id", "a.grant_sha256")}
                 ORDER BY a.id LIMIT v_cap FOR UPDATE OF a SKIP LOCKED
              LOOP
                PERFORM pgcage._log_transition(v_a.id, 'outbox', v_a.status, 'FAILED', 'sweeper', 'grant_revoked',
                                               pg_catalog.jsonb_build_object('reason', 'GRANT_REVOKED'));
                UPDATE pgcage.actions a SET status = 'FAILED', error_message = 'GRANT_REVOKED',
                                            updated_at = pg_catalog.clock_timestamp() WHERE a.id = v_a.id;
                v_n := v_n + 1;
              END LOOP;
            END IF;
            -- 2. Stranded APPROVED / retired AWAITING_APPROVAL / expired CLAIMED on retired, paused, or over-cap rows
            --    (Sol N02 / B10 / R3 / Opus NF-5), and uncertain APPROVED work a pause or live hold keeps from any
            --    claim (W8 Sol A-1: only RECONCILE_REQUIRED reaches reconciliation; uncertainty comes from a claim, so
            --    attempts > 0). W2 Day-90: candidate ids come from a UNION ALL whose arms hit the
            --    partial actions_retry_idx / actions_lease_idx (+ a retired-verb arm driven by the tiny verbs table);
            --    every candidate is then row-locked SKIP LOCKED and its stranded predicate RE-CHECKED on the
            --    locked latest version (the id subquery is not re-evaluated by EvalPlanQual).
            --    W4 (Sol A3): candidates are PAGED by id, so a locked low-id prefix is skipped and never consumes
            --    the phase budget; only successful transitions count, under a separate bounded scan budget.
            v_cap := LEAST(CASE WHEN v_round = 1 THEN v_r1[4] ELSE v_lim END, v_lim - v_n);
            IF v_cap > 0 THEN
              v_target := v_n + v_cap;
              v_q2_after := 0;
              v_q2_scanned := 0;
              <<q2>>
              LOOP
                v_q2_batch := 0;
                FOR v_cid IN
                  SELECT c.id FROM (
                    SELECT a1.id FROM pgcage.actions a1 JOIN pgcage.verbs v1 ON v1.verb = a1.verb
                     WHERE a1.status = 'APPROVED' AND a1.attempts > 0 AND a1.attempts >= v1.max_attempts
                    UNION ALL
                    SELECT a2.id FROM pgcage.actions a2 JOIN pgcage.verbs v2 ON v2.verb = a2.verb
                     WHERE a2.status = 'CLAIMED' AND a2.claimed_until <= v_now
                       AND (a2.attempts >= v2.max_attempts + 2 OR v2.retired_rev IS NOT NULL OR {stranded_blocked("a2")})
                    UNION ALL
                    SELECT a4.id FROM pgcage.actions a4
                     WHERE a4.status = 'APPROVED' AND a4.attempts > 0 AND a4.dispatch_uncertain AND {stranded_blocked("a4")}
                    UNION ALL
                    SELECT a3.id FROM pgcage.verbs v3 JOIN pgcage.actions a3 ON a3.verb = v3.verb
                     WHERE v3.retired_rev IS NOT NULL AND a3.status IN ('APPROVED', 'AWAITING_APPROVAL')
                  ) c
                  WHERE c.id > v_q2_after
                  GROUP BY c.id ORDER BY c.id LIMIT 50
                LOOP
                  v_q2_batch := v_q2_batch + 1;
                  v_q2_scanned := v_q2_scanned + 1;
                  v_q2_after := v_cid;
                  EXIT q2 WHEN v_n >= v_target;
                  SELECT * INTO v_a FROM pgcage.actions a WHERE a.id = v_cid FOR UPDATE SKIP LOCKED;
                  CONTINUE WHEN NOT FOUND;
                  SELECT * INTO v_vb FROM pgcage.verbs vb WHERE vb.verb = v_a.verb;
                  CONTINUE WHEN NOT (
                    (v_a.status = 'APPROVED' AND (v_a.attempts >= v_vb.max_attempts OR v_vb.retired_rev IS NOT NULL
                                                  OR (v_a.dispatch_uncertain AND {stranded_blocked("v_a")})))
                    OR (v_a.status = 'AWAITING_APPROVAL' AND v_vb.retired_rev IS NOT NULL)
                    OR (v_a.status = 'CLAIMED' AND v_a.claimed_until <= v_now AND (
                          v_a.attempts >= v_vb.max_attempts + 2 OR v_vb.retired_rev IS NOT NULL OR {stranded_blocked("v_a")})));
                  v_has_receipt := EXISTS (SELECT 1 FROM pgcage.projection_receipts pr WHERE pr.action_uid = v_a.action_uid);
                  IF v_a.status = 'CLAIMED' OR v_a.dispatch_uncertain OR v_has_receipt THEN
                    v_to := 'RECONCILE_REQUIRED';
                  ELSE
                    v_to := 'FAILED';
                  END IF;
                  PERFORM pgcage._log_transition(
                            v_a.id, 'outbox', v_a.status, v_to,
                            CASE WHEN v_a.status = 'CLAIMED' THEN 'worker' ELSE 'sweeper' END,
                            session_user,
                            pg_catalog.jsonb_build_object('reason', 'stranded_or_retired_sweep'));
                  UPDATE pgcage.actions a
                     SET status = v_to, dispatch_uncertain = (v_a.dispatch_uncertain OR v_a.status = 'CLAIMED' OR v_has_receipt),
                         claimed_until = NULL, updated_at = pg_catalog.clock_timestamp()
                   WHERE a.id = v_a.id;
                  v_n := v_n + 1;
                END LOOP;
                EXIT q2 WHEN v_q2_batch < 50 OR v_n >= v_target OR v_q2_scanned >= 4 * v_lim + 50;
              END LOOP;
            END IF;
          END LOOP;
          RETURN v_n;
        END
        """,
        tag="fn_expire_v1", secdef=True,
    )

    # 18 & 19. Lock-free, actor- & on_behalf_of-scoped agent status lookups (P4-B2 + P6-#4 + X3 §2.2)
    # W2 4A: a DELEGATED credential sees ONLY the actions admitted under its own exact grant digest (it shares
    # its ancestors' actor / on_behalf_of identity, so identity matching alone would leak sibling actions).
    status_deleg = (
        "\n             AND (a.grant_sha256 = g.token_sha256 OR NOT pgcage._deleg_is_delegated(g.token_sha256))"
        if spec.delegation_enabled else ""
    )
    add(
        "agent_api.action_status_v1(text,text)",
        "agent_api.action_status_v1(p_token text, p_operation_id text) RETURNS jsonb",
        f"""
        DECLARE
          g record;
          v_a pgcage.actions;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.exec)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          {coord}
          IF p_operation_id IS NULL OR p_operation_id !~ '^[A-Za-z0-9_-]{{8,64}}$' THEN
            RAISE EXCEPTION 'BAD_ARGS:operation_id' USING ERRCODE = '22023';
          END IF;
          SELECT * INTO g FROM pgcage._verify_grant(p_token, VARIADIC (
            SELECT COALESCE(pg_catalog.array_agg('verb:' || verb), ARRAY['__none__']::text[])
              FROM pgcage.verbs
          ));
          SELECT * INTO v_a FROM pgcage.actions a
           WHERE a.tenant_id = g.tenant_id
             AND a.operation_id = p_operation_id
             AND ('verb:' || a.verb) = ANY (g.scopes)
             AND {_ci('a.requested_by')} = {_ci('g.actor')}
             AND a.on_behalf_of IS NOT DISTINCT FROM g.on_behalf_of{status_deleg};
          IF NOT FOUND THEN
            RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE = 'P0404';
          END IF;
          RETURN pg_catalog.jsonb_build_object(
            'ok', true, 'action_id', v_a.id, 'action_uid', v_a.action_uid,
            'operation_id', v_a.operation_id, 'verb', v_a.verb, 'pool', v_a.pool,
            'status', v_a.status, 'amount', v_a.amount,
            'created_at', v_a.created_at, 'expires_at', v_a.expires_at,
            'executed_at', v_a.executed_at, 'external_ref', v_a.external_ref,
            'projection_confirmed', v_a.projection_confirmed
          );
        END
        """,
        tag="fn_act_stat_v1", secdef=True,
    )
    add(
        "agent_api.action_status_by_uid_v1(text,uuid)",
        "agent_api.action_status_by_uid_v1(p_token text, p_action_uid uuid) RETURNS jsonb",
        f"""
        DECLARE
          g record;
          v_a pgcage.actions;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.exec)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          {coord}
          IF p_action_uid IS NULL THEN
            RAISE EXCEPTION 'BAD_ARGS:action_uid' USING ERRCODE = '22023';
          END IF;
          SELECT * INTO g FROM pgcage._verify_grant(p_token, VARIADIC (
            SELECT COALESCE(pg_catalog.array_agg('verb:' || verb), ARRAY['__none__']::text[])
              FROM pgcage.verbs
          ));
          SELECT * INTO v_a FROM pgcage.actions a
           WHERE a.action_uid = p_action_uid
             AND a.tenant_id = g.tenant_id
             AND ('verb:' || a.verb) = ANY (g.scopes)
             AND {_ci('a.requested_by')} = {_ci('g.actor')}
             AND a.on_behalf_of IS NOT DISTINCT FROM g.on_behalf_of{status_deleg};
          IF NOT FOUND THEN
            RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE = 'P0404';
          END IF;
          RETURN pg_catalog.jsonb_build_object(
            'ok', true, 'action_id', v_a.id, 'action_uid', v_a.action_uid,
            'operation_id', v_a.operation_id, 'verb', v_a.verb, 'pool', v_a.pool,
            'status', v_a.status, 'amount', v_a.amount,
            'created_at', v_a.created_at, 'expires_at', v_a.expires_at,
            'executed_at', v_a.executed_at, 'external_ref', v_a.external_ref,
            'projection_confirmed', v_a.projection_confirmed
          );
        END
        """,
        tag="fn_act_stat_uid_v1", secdef=True,
    )

    # 18 & 19. Atomic Projector Receipt Protocol (Fork 4 — Sol + Opus R4-1..R4-4!)
    # W9R6-A-Opus A-1: never from inside a trigger, where a bound-table owner's code runs with projector authority.
    trigger_refusal = (
        "\n          IF pg_catalog.pg_trigger_depth() > 0 THEN\n"
        "            RAISE EXCEPTION 'TRIGGER_CONTEXT' USING ERRCODE = '42501';\n"
        "          END IF;"
    )
    add(
        "pgcage_api.projection_tuple_v1(uuid)",
        "pgcage_api.projection_tuple_v1(p_action_uid uuid) RETURNS jsonb",
        f"""
        DECLARE
          v_a pgcage.actions;
        BEGIN
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;{trigger_refusal}
          {coord}
          SELECT * INTO v_a FROM pgcage.actions a WHERE a.action_uid = p_action_uid;
          IF NOT FOUND OR v_a.binding IS NULL THEN
            RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE = 'P0404';
          END IF;
          IF NOT EXISTS (SELECT 1 FROM pgcage.projectors pr
                          WHERE pr.role_name = session_user::pg_catalog.text AND pr.binding = v_a.binding) THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          RETURN pg_catalog.jsonb_build_object(
            'action_uid', v_a.action_uid, 'tenant_id', v_a.tenant_id, 'verb', v_a.verb,
            'binding', v_a.binding, 'subject_key', v_a.subject_key, 'amount', v_a.amount,
            'status', v_a.status, 'claim_generation', v_a.claim_generation,
            'provider_idem_key', v_a.provider_idem_key, 'args', v_a.args
          );
        END
        """,
        tag="fn_proj_tup_v1", secdef=True,
    )
    journal_key = _lit(spec.journal_binding[0]) if spec.journal_binding else None
    journal_guard = (
        f"\n          IF v_a.binding = {journal_key} AND NOT pgcage._journal_contract_check() THEN\n"
        "            RAISE EXCEPTION 'JOURNAL_CONTRACT_DRIFT' USING ERRCODE = '55000';\n"
        "          END IF;"
    ) if journal_key is not None else ""
    # W4 (Sol A12): from the contract check through the receipt write and COMMIT, hold ROW EXCLUSIVE on the receipt
    # table: every journal DDL that could weaken the bijection FKs (drop / NOT ENFORCED / re-point) must lock the
    # receipt table in SHARE ROW EXCLUSIVE or stronger, so it serializes with this projection instead of racing
    # `_journal_contract_check()`. (The cage holds no privilege on the journal itself, so it cannot lock the journal directly.)
    journal_lock = (
        "\n          LOCK TABLE ONLY pgcage.projection_receipts IN ROW EXCLUSIVE MODE;"
    ) if journal_key is not None else ""
    journal_recheck = (
        f"\n          IF v_a.binding = {journal_key} AND NOT pgcage._journal_contract_check() THEN\n"
        "            RAISE EXCEPTION 'JOURNAL_CONTRACT_DRIFT' USING ERRCODE = '55000';\n"
        "          END IF;"
    ) if journal_key is not None else ""
    provider_matches = "v_a.status = 'EXECUTED' AND v_a.external_ref IS DISTINCT FROM p_provider_ref"
    replay_ref = "v_ex.provider_ref <> p_provider_ref"
    receipt_values = "p_claim_generation, p_provider_ref"
    if journal_key is not None:
        provider_matches = (
            f"(v_a.binding = {journal_key} AND v_a.external_ref IS NOT NULL "
            'AND v_a.external_ref COLLATE "C" IS DISTINCT FROM p_provider_ref) OR '
            f'(v_a.binding <> {journal_key} AND {provider_matches})'
        )
        replay_ref = (
            f'(v_a.binding = {journal_key} AND v_ex.provider_ref COLLATE "C" <> p_provider_ref) OR '
            f'(v_a.binding <> {journal_key} AND {replay_ref})'
        )
        receipt_values = (
            "v_a.claim_generation, "
            f"CASE WHEN v_a.binding = {journal_key} THEN COALESCE(v_a.external_ref, p_provider_ref) "
            "ELSE p_provider_ref END"
        )

    add(
        "pgcage_api.record_projection_v1(uuid,integer,text)",
        "pgcage_api.record_projection_v1(p_action_uid uuid, p_claim_generation integer, p_provider_ref text) RETURNS jsonb",
        f"""
        DECLARE
          v_a pgcage.actions;
          v_ex pgcage.projection_receipts;
          v_now timestamptz;
        BEGIN
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;{trigger_refusal}
          {coord}{journal_lock}
          PERFORM pgcage._check_env_fence();
          IF p_action_uid IS NULL OR p_claim_generation IS NULL OR p_claim_generation < 1
             OR p_provider_ref IS NULL OR pg_catalog.length(pg_catalog.btrim(p_provider_ref)) = 0
             OR pg_catalog.length(p_provider_ref) > 200
             OR p_provider_ref ~ '[\\x01-\\x1f\\x7f]' THEN
            RAISE EXCEPTION 'BAD_ARGS' USING ERRCODE = '22023';
          END IF;
          SELECT * INTO v_a FROM pgcage.actions a WHERE a.action_uid = p_action_uid;
          IF NOT FOUND OR v_a.binding IS NULL THEN
            RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE = 'P0404';
          END IF;
          IF NOT EXISTS (SELECT 1 FROM pgcage.projectors pr
                          WHERE pr.role_name = session_user::pg_catalog.text AND pr.binding = v_a.binding) THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          PERFORM 1 FROM pgcage.tenant_controls tc WHERE tc.tenant_id = v_a.tenant_id FOR NO KEY UPDATE;{journal_guard}
          SELECT * INTO v_a FROM pgcage.actions a WHERE a.id = v_a.id FOR UPDATE;
          IF v_a.status NOT IN ('CLAIMED', 'EXECUTED', 'RECONCILE_REQUIRED') THEN
            RAISE EXCEPTION 'ILLEGAL_TRANSITION' USING ERRCODE = 'P0409';
          END IF;
          IF v_a.claim_generation IS DISTINCT FROM p_claim_generation THEN
            RAISE EXCEPTION 'STALE_GENERATION' USING ERRCODE = 'P0409';
          END IF;
          IF {provider_matches} THEN
            RAISE EXCEPTION 'PROJECTION_CONFLICT' USING ERRCODE = 'P0409';
          END IF;
          SELECT * INTO v_ex FROM pgcage.projection_receipts pr WHERE pr.action_uid = v_a.action_uid;
          IF FOUND THEN
            IF {replay_ref} OR v_ex.claim_generation > p_claim_generation THEN
              RAISE EXCEPTION 'PROJECTION_CONFLICT' USING ERRCODE = 'P0409';
            END IF;
            RETURN pg_catalog.jsonb_build_object('ok', true, 'status', 'REPLAY', 'action_uid', v_a.action_uid,
                                                 'projection_confirmed', true);
          END IF;
          v_now := pg_catalog.clock_timestamp();
          {_DEFER_RECEIPT_DURABILITY}
          INSERT INTO pgcage.projection_receipts (action_uid, tenant_id, binding, subject_key, amount,
                                                  claim_generation, provider_ref, projected_by, projected_at)
          VALUES (v_a.action_uid, v_a.tenant_id, v_a.binding, v_a.subject_key, v_a.amount,
                  {receipt_values}, session_user::pg_catalog.text, v_now);
          -- W4 (Fable F1 follow-up 3): a projector that ran `SET CONSTRAINTS ... IMMEDIATE` makes the receipt INSERT fire
          -- the journal-side RI check right here (journal-owner code may run): refuse if it moved the pinned settings.
{_definer_drift_check("          ", mutating=True)}{journal_recheck}
          UPDATE pgcage.actions a SET projection_confirmed = true, updated_at = v_now WHERE a.id = v_a.id;
          RETURN pg_catalog.jsonb_build_object('ok', true, 'status', 'RECORDED', 'action_uid', v_a.action_uid,
                                               'projection_confirmed', true);
        END
        """,
        tag="fn_rec_proj_v1", secdef=True,
    )

    return stmts, digests


def _render_compat_v04_shims(
    spec: CageSpec,
    roles: V5RoleRegistry,
    *,
    meta_out: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[str], list[str], dict[str, str]]:
    """Thin v0.4 signature shims for `orders_refunds` preset when `compat_v04 = true` (GD-10)."""
    owner_stmts: list[str] = []
    writer_stmts: list[str] = []
    digests: dict[str, str] = {}
    if not spec.compat_v04 or "orders" not in spec.tables:
        return owner_stmts, writer_stmts, digests

    s, d, m = _render_routine_with_meta(
        "agent_api.get_order(p_token text, p_order_id bigint) RETURNS jsonb",
        f"""
        DECLARE v_r jsonb;
        BEGIN
          v_r := agent_api.get_v1(p_token, 'get_order', pg_catalog.jsonb_build_object('id', p_order_id::pg_catalog.text));
{_definer_drift_check("          ", mutating=False)}
          RETURN v_r OPERATOR(pg_catalog.->) 'row';
        END
        """,
        owner=roles.owner, tag="fn_compat_get_order", secdef=False,
    )
    owner_stmts.append(s)
    digests["agent_api.get_order(text,bigint)"] = d
    if meta_out is not None:
        m["execute_grantees"] = [roles.exec]
        meta_out["agent_api.get_order(text,bigint)"] = m

    s, d, m = _render_routine_with_meta(
        "agent_api.list_orders(p_token text, p_limit integer DEFAULT 20) RETURNS jsonb",
        f"""
        DECLARE v_r jsonb;
        BEGIN
          v_r := agent_api.list_v1(p_token, 'list_orders', pg_catalog.jsonb_build_object('limit', COALESCE(p_limit, 20)));
{_definer_drift_check("          ", mutating=False)}
          RETURN v_r OPERATOR(pg_catalog.->) 'rows';
        END
        """,
        owner=roles.owner, tag="fn_compat_list_orders", secdef=False,
    )
    owner_stmts.append(s)
    digests["agent_api.list_orders(text,integer)"] = d
    if meta_out is not None:
        m["execute_grantees"] = [roles.exec]
        meta_out["agent_api.list_orders(text,integer)"] = m

    s, d, m = _render_routine_with_meta(
        "pgcage_api.request_refund(p_token text, p_operation_id text, p_order_id bigint, p_amount_cents bigint, p_reason text DEFAULT '') RETURNS jsonb",
        """
        BEGIN
          RETURN pgcage_api.submit_v1(
            p_token, 'request_refund', p_operation_id,
            pg_catalog.jsonb_build_object(
              'subject', pg_catalog.jsonb_build_object('id', p_order_id::pg_catalog.text),
              'args', pg_catalog.jsonb_build_object('amount_cents', p_amount_cents, 'reason', COALESCE(p_reason, ''))
            )
          );
        END
        """,
        owner=roles.writer_fn, tag="fn_compat_req_refund", secdef=False,
    )
    writer_stmts.append(s)
    digests["pgcage_api.request_refund(text,text,bigint,bigint,text)"] = d
    if meta_out is not None:
        m["execute_grantees"] = [roles.exec]
        meta_out["pgcage_api.request_refund(text,text,bigint,bigint,text)"] = m

    s, d, m = _render_routine_with_meta(
        "pgcage_api.hold_order(p_token text, p_operation_id text, p_order_id bigint, p_reason text DEFAULT '') RETURNS jsonb",
        """
        BEGIN
          RETURN pgcage_api.submit_v1(
            p_token, 'hold_order', p_operation_id,
            pg_catalog.jsonb_build_object(
              'subject', pg_catalog.jsonb_build_object('id', p_order_id::pg_catalog.text),
              'args', pg_catalog.jsonb_build_object('reason', COALESCE(p_reason, ''))
            )
          );
        END
        """,
        owner=roles.writer_fn, tag="fn_compat_hold_order", secdef=False,
    )
    writer_stmts.append(s)
    digests["pgcage_api.hold_order(text,text,bigint,text)"] = d
    if meta_out is not None:
        m["execute_grantees"] = [roles.exec]
        meta_out["pgcage_api.hold_order(text,text,bigint,text)"] = m

    return owner_stmts, writer_stmts, digests


def _build_expected_policy_rows(
    spec: CageSpec,
    roles: V5RoleRegistry,
    tinfo: dict[str, TableCatalogInfo],
    owner_mode: str,
) -> dict[str, list[dict[str, Any]]]:
    """Deterministic expected rows for ALL 9 policy tables (compiler ground truth for lock/v7, Opus B1 / Sol B02)."""
    return {
        "pgcage.kinds": [{"kind": "hold"}, {"kind": "outbox"}],
        "pgcage.action_states": [
            {"status": st, "reserves": resv, "terminal": term}
            for st, resv, term in sorted(ACTION_STATES_V5, key=lambda x: x[0])
        ],
        "pgcage.transitions": [
            {"kind": k, "from_status": fs, "to_status": ts, "actor_kind": ak}
            for k, fs, ts, ak in sorted(TRANSITIONS_V5)
        ],
        "pgcage.pools": [
            {
                "pool": pname, "kind": p.kind, "unit": p.unit,
                "window_seconds": p.window_seconds, "cap_units": p.cap_units, "cap_count": p.cap_count,
                "retired": False,
            }
            for pname, p in sorted(spec.pools.items())
        ],
        "pgcage.bound_tables": [
            {
                "table_key": tkey, "schema_name": tbl.schema, "table_name": tbl.table,
                "owner_role": tbl.owner, "reader_role": roles.reader_role(tkey),
                "tenant_column": tbl.tenant_column,
                "key_columns": list(tbl.key_columns),
                "key_types": [tinfo[tkey].col_types[c] for c in tbl.key_columns],
                "contract_columns": dict(sorted(tbl.columns.items())),
                "owner_grant_mode": owner_mode,
                "unbound": False,
            }
            for tkey, tbl in sorted(spec.tables.items())
        ],
        "pgcage.verbs": [
            {
                "verb": vname, "kind": v.kind, "pool": v.pool, "table_key": v.table_key,
                "balance_id": v.balance_id, "subject_mode": v.subject_mode,
                "subject_arg": v.subject_arg, "amount_arg": v.amount_arg,
                "auto_mode": v.approval_mode, "auto_max_units": v.auto_max,
                "max_single_units": v.max_single, "max_attempts": v.max_attempts,
                "ttl_seconds": v.ttl_seconds, "requires_projection": v.requires_projection,
                "retired": False,
            }
            for vname, v in sorted(spec.verbs.items())
        ],
        "pgcage.verb_blocks": [
            {"verb": vname, "hold_verb": hb}
            for vname, v in sorted(spec.verbs.items())
            for hb in sorted(v.blocked_by)
        ],
        "pgcage.readers": [
            {
                "reader": rname, "table_key": r.table_key, "mode": r.mode,
                "max_limit": r.max_limit, "retired": False,
            }
            for rname, r in sorted(spec.all_readers.items())
        ],
        "pgcage.projectors": [
            {"role_name": prole, "binding": bk}
            for prole, pspec in sorted(spec.projectors.items())
            for bk in sorted(pspec.bindings)
        ],
    }


# ---------------------------------------------------------------------------
# Opt-in `[delegation]`: hierarchical attenuated delegation trees (delegate_v1)
# ---------------------------------------------------------------------------
#
# Every routine below is ONLY rendered when `[delegation].enabled = true`. The disabled compile path
# never calls into this section, so compiled SQL, routine digests, and `compiled_sha256` stay
# byte-identical to v0.6.0 by construction.

DELEG_CAVEAT_KEYS = (
    "scopes", "ttl_seconds", "amount_max", "subject_key", "subject", "verb", "args_sha256",
    "max_uses", "pool_caps", "force_human", "delegable", "max_depth", "label",
)

# W6 (Fable A-2): `_revoke_subtree` never waits on a grant row a parked exec lane holds; it records an append-only
# `grant_revoked_tombstone` (target = full hex digest) instead, and every liveness predicate honours it.
_GRANT_TOMBSTONE_SQL = (
    "EXISTS (SELECT 1 FROM pgcage.admin_events ae WHERE ae.op = 'grant_revoked_tombstone'"
    " AND ae.target = pg_catalog.encode({h}, 'hex'))"
)

_DELEG_ANCESTOR_DEAD_SQL = (
    "SELECT 1 FROM pgcage.grant_lineage l JOIN pgcage.grants a ON a.token_sha256 = l.ancestor_sha256\n"
    "             WHERE l.descendant_sha256 = {h}\n"
    "               AND (a.revoked_at IS NOT NULL OR (l.depth_offset > 0 AND a.expires_at <= pg_catalog.clock_timestamp())\n"
    "                    OR " + _GRANT_TOMBSTONE_SQL.format(h="a.token_sha256") + ")"
)

_DELEG_LINEAGE_INCOMPLETE_SQL = (
    "SELECT 1 FROM pgcage.grants g0\n"
    "             WHERE g0.token_sha256 = {h} AND g0.root_grant_sha256 IS NOT NULL\n"
    "               AND ((SELECT pg_catalog.count(*) FROM pgcage.grant_lineage l0 WHERE l0.descendant_sha256 = {h}) <> g0.delegation_depth + 1\n"
    "                    OR NOT EXISTS (SELECT 1 FROM pgcage.grant_lineage l1\n"
    "                                    WHERE l1.descendant_sha256 = {h}\n"
    "                                      AND l1.ancestor_sha256 = g0.root_grant_sha256\n"
    "                                      AND l1.depth_offset = g0.delegation_depth))"
)


def _deleg_replace_once(body: str, anchor: str, new: str, *, what: str) -> str:
    if body.count(anchor) != 1:
        raise SpecError(f"delegation transform anchor for {what} matched {body.count(anchor)} times (expected 1)")
    return body.replace(anchor, new, 1)


def _deleg_arg_decoder_expr(aname: str, a: ArgSpec, src: str) -> str:
    if a.type == "int":
        return f"pgcage._arg_int({src}, {_lit(aname)}, {a.min_val}, {a.max_val})"
    if a.type == "text":
        return f"pgcage._arg_text({src}, {_lit(aname)}, {a.max_len})"
    if a.type == "enum":
        vals_arr = "ARRAY[" + ", ".join(_lit(x) for x in a.values) + "]::text[]"
        return f"pgcage._arg_enum({src}, {_lit(aname)}, {vals_arr})"
    if a.type == "bool":
        return f"pgcage._arg_bool({src}, {_lit(aname)})"
    if a.type == "uuid":
        return f"pgcage._arg_uuid({src}, {_lit(aname)})"
    return f"pgcage._arg_fmt({src}, {_lit(aname)}, {_lit(a.fmt)}, {a.max_len})"


def _deleg_subject_cases(spec: CageSpec, table_info: dict[str, TableCatalogInfo]) -> str:
    """Per-verb `subject` -> canonical subject_key framing (identical to the compiled `_v_<verb>` framing)."""
    cases: list[str] = []
    for vname, v in sorted(spec.verbs.items()):
        if v.table_key is not None:
            tbl = spec.tables[v.table_key]
            tinfo = table_info[v.table_key]
            req_kcols = tbl.requester_key_columns
            req_keys_arr = "ARRAY[" + ", ".join(_lit(c) for c in req_kcols) + "]::text[]"
            parts: list[str] = []
            for kc in tbl.key_columns:
                ktype = tinfo.col_types[kc]
                ktag = KEY_TYPE_TAG[ktype]
                if kc == tbl.tenant_column:
                    parts.append(f"pgcage._encode_key_part({_lit(ktag)}, v_p.tenant_id)")
                else:
                    parts.append(f"pgcage._encode_key_part({_lit(ktag)}, pgcage._arg_id(v_subj, {_lit(kc)}, {_lit(ktype)}))")
            cases.append(
                f"        WHEN {_lit(vname)} THEN\n"
                f"          PERFORM pgcage._args_shape(v_subj, {req_keys_arr}, {req_keys_arr});\n"
                f"          v_subject := '1|' || " + " || '|' || ".join(parts) + ";"
            )
        elif v.subject_arg is not None:
            sa = v.subject_arg
            dec = _deleg_arg_decoder_expr(sa, v.args[sa], "v_subj")
            arr = f"ARRAY[{_lit(sa)}]::text[]"
            cases.append(
                f"        WHEN {_lit(vname)} THEN\n"
                f"          PERFORM pgcage._args_shape(v_subj, {arr}, {arr});\n"
                f"          v_subject := ({dec})::pg_catalog.text;"
            )
    if not cases:
        cases.append("        WHEN '' THEN NULL;")
    return "\n".join(cases)


def _render_delegation_owner_routines(
    spec: CageSpec,
    table_info: dict[str, TableCatalogInfo],
    roles: V5RoleRegistry,
    coord_key: int,
    *,
    meta_out: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Owner-owned SECURITY DEFINER delegation kernel + exec-facing `delegate_v1` / `list_delegations_v1` /
    `revoke_subtree_v1`. `pgcage.grant_lineage` stays owner-only (zero non-owner ACLs)."""
    coord = _coord_preamble(spec)
    assert spec.delegation is not None and spec.delegation.enabled
    max_depth = spec.delegation.max_depth
    max_children = spec.delegation.max_children_per_grant
    max_root = spec.delegation.max_grants_per_root
    stmts: list[str] = []
    digests: dict[str, str] = {}

    def add(sig_key: str, header: str, body: str, grantees: list[str], *,
            body_subst: dict[str, str] | None = None, **kw: Any) -> None:
        for anchor, value in (body_subst or {}).items():
            body = _deleg_replace_once(body, anchor, value, what=f"{sig_key} {anchor}")
        s, d, m = _render_routine_with_meta(header, body, owner=roles.owner, **kw)
        stmts.append(s)
        digests[sig_key] = d
        if meta_out is not None:
            m["execute_grantees"] = sorted(grantees)
            meta_out[sig_key] = m

    # D1. _deleg_admit: bounded (depth <= 8) ancestor walk under the caller's tenant_controls fence.
    add(
        "pgcage._deleg_admit(bytea,text,text,text,text,text,bytea,bigint,timestamp with time zone)",
        "pgcage._deleg_admit(p_grant_sha256 bytea, p_tenant text, p_kind text, p_pool text, p_binding text, "
        "p_subject_key text, p_args_sha256 bytea, p_amount bigint, p_now timestamptz) RETURNS jsonb",
        """
        DECLARE
          v_anc record;
          v_depth integer;
          v_root_sha bytea;
          v_root_seen boolean := false;
          v_n integer := 0;
          v_force boolean := false;
          v_incr numeric;
          v_cap numeric;
          v_sub_used numeric;
          v_uses bigint;
          v_self_cap numeric;
          v_self_used numeric;
        BEGIN
          v_incr := CASE WHEN p_kind = 'hold' THEN 1 ELSE p_amount END;
          FOR v_anc IN
            SELECT g.token_sha256, g.tenant_id, g.revoked_at, g.expires_at, g.pool_caps, g.delegation_depth,
                   g.root_grant_sha256, g.max_single_override, g.pinned_subject_key, g.pinned_args_sha256,
                   g.pinned_binding, g.max_uses, g.force_human, l.depth_offset
              FROM pgcage.grant_lineage l
              JOIN pgcage.grants g ON g.token_sha256 = l.ancestor_sha256
             WHERE l.descendant_sha256 = p_grant_sha256
             ORDER BY l.depth_offset
          LOOP
            IF v_anc.depth_offset <> v_n THEN
              RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
            END IF;
            IF v_anc.depth_offset = 0 THEN
              v_depth := v_anc.delegation_depth;
              v_root_sha := v_anc.root_grant_sha256;
            END IF;
            IF v_root_sha IS NULL OR v_anc.root_grant_sha256 IS DISTINCT FROM v_root_sha
               OR v_anc.delegation_depth <> v_depth - v_n THEN
              RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
            END IF;
            IF v_anc.token_sha256 = v_root_sha AND v_anc.delegation_depth = 0 THEN
              v_root_seen := true;
            END IF;
            v_n := v_n + 1;
            -- 1. every ancestor unrevoked, unexpired, same tenant
            IF v_anc.revoked_at IS NOT NULL OR v_anc.expires_at <= pg_catalog.clock_timestamp()
               OR v_anc.tenant_id IS DISTINCT FROM p_tenant THEN
              RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
            END IF;
            -- 2. exact subject pin, scoped to its binding (W2 4A: framed keys are binding-agnostic, so a key pinned
            --    to invoices id=1001 must not authorize customers id=1001 nor a table-less verb with that text)
            IF v_anc.pinned_subject_key IS NOT NULL
               AND (v_anc.pinned_subject_key IS DISTINCT FROM p_subject_key
                    OR v_anc.pinned_binding IS DISTINCT FROM p_binding) THEN
              RAISE EXCEPTION 'CAP_SUBJECT_PINNED' USING ERRCODE = 'P0403';
            END IF;
            -- 3. exact-intent pin (compiled canonical args hash)
            IF v_anc.pinned_args_sha256 IS NOT NULL AND v_anc.pinned_args_sha256 <> p_args_sha256 THEN
              RAISE EXCEPTION 'CAP_ARGS_PINNED' USING ERRCODE = 'P0403';
            END IF;
            -- 4. per-action amount override
            IF v_anc.max_single_override IS NOT NULL AND p_amount > v_anc.max_single_override THEN
              RAISE EXCEPTION 'CAP_AMOUNT_EXCEEDED' USING ERRCODE = 'P0402';
            END IF;
            -- 5. force_human (monotone down the tree)
            IF v_anc.force_human THEN
              v_force := true;
            END IF;
            -- 6. max_uses: every admitted row in the ancestor's subtree, regardless of final status
            IF v_anc.max_uses IS NOT NULL THEN
              SELECT count(*) INTO v_uses
                FROM pgcage.grant_lineage d
                JOIN pgcage.actions x ON x.grant_sha256 = d.descendant_sha256
               WHERE d.ancestor_sha256 = v_anc.token_sha256;
              IF v_uses + 1 > v_anc.max_uses THEN
                RAISE EXCEPTION 'CAP_USES_EXCEEDED' USING ERRCODE = 'P0402';
              END IF;
            END IF;
            -- 7. subtree budget conservation (same reserving+executed predicate as the grant-cap check)
            IF v_anc.pool_caps IS NOT NULL AND v_anc.pool_caps ? p_pool THEN
              v_cap := (v_anc.pool_caps ->> p_pool)::numeric;
              IF p_kind = 'hold' THEN
                SELECT count(*)::numeric INTO v_sub_used
                  FROM pgcage.grant_lineage d
                  JOIN pgcage.actions x ON x.grant_sha256 = d.descendant_sha256
                 WHERE d.ancestor_sha256 = v_anc.token_sha256 AND x.pool = p_pool
                   AND x.status = 'ACTIVE' AND x.expires_at > p_now;
              ELSE
                SELECT COALESCE(sum(x.amount), 0)::numeric INTO v_sub_used
                  FROM pgcage.grant_lineage d
                  JOIN pgcage.actions x ON x.grant_sha256 = d.descendant_sha256
                 WHERE d.ancestor_sha256 = v_anc.token_sha256 AND x.pool = p_pool
                   AND x.status IN ('AWAITING_APPROVAL', 'APPROVED', 'CLAIMED', 'RECONCILE_REQUIRED', 'EXECUTED');
              END IF;
              IF v_sub_used + v_incr > v_cap THEN
                RAISE EXCEPTION 'BUDGET_EXCEEDED:SUBTREE_CAP' USING ERRCODE = 'P0402';
              END IF;
              -- W2 4A: the reply reveals ONLY the caller's own local slice (depth_offset = 0), never an ancestor's
              -- subtree spend (which aggregates siblings' activity).
              IF v_anc.depth_offset = 0 THEN
                v_self_cap := v_cap;
                v_self_used := v_sub_used + v_incr;
              END IF;
            END IF;
          END LOOP;
          IF v_n = 0 OR v_depth IS NULL OR v_n <> v_depth + 1 OR NOT v_root_seen THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;
          -- W4 (Neon A-03): a grant deeper than the spec's CURRENT [delegation].max_depth (tightened after mint) is dead.
          IF v_depth > __DELEG_MAX_DEPTH__ THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;
          IF v_force AND p_kind = 'hold' THEN
            RAISE EXCEPTION 'CAP_FORCE_HUMAN' USING ERRCODE = 'P0403';
          END IF;
          RETURN pg_catalog.jsonb_build_object(
            'depth', v_depth, 'force_human', v_force,
            'self_cap_units', v_self_cap::pg_catalog.int8, 'self_used_units', v_self_used::pg_catalog.int8
          );
        END
        """,
        [roles.writer_fn],
        tag="fn_deleg_admit", secdef=True,
        body_subst={"__DELEG_MAX_DEPTH__": str(int(max_depth))},
    )

    # D2. _revoke_subtree: atomic guillotine (grant + every lineage descendant + clean pending actions).
    # W6 (Fable A-2): the revoking UPDATE skips rows a parked exec lane holds (`revoke_subtree_v1`); a skipped
    # descendant is dead through its revoked ancestor, and a skipped TARGET gets an append-only tombstone. W6 (A-1):
    # the subtree is derived under (or past) the tenant fence, so a child committed meanwhile is revoked too. W7 (Fable
    # F1): it is derived only there (once, or twice after a fence timeout), and `max_grants_per_root` bounds its size.
    subtree_revoke = """
  v_subtree := ARRAY(
    WITH RECURSIVE sub(sha, d) AS (
      SELECT p_target, 0
      UNION ALL
      SELECT c.token_sha256, s.d + 1
        FROM sub s
        JOIN pgcage.grants c ON c.parent_grant_sha256 = s.sha
       WHERE s.d < 9
    )
    SELECT DISTINCT u.sha FROM (
      SELECT l.descendant_sha256 AS sha FROM pgcage.grant_lineage l WHERE l.ancestor_sha256 = p_target
      UNION ALL
      SELECT s.sha FROM sub s
    ) u
  );
  UPDATE pgcage.grants g SET revoked_at = v_now
   WHERE g.token_sha256 IN (SELECT x.token_sha256 FROM pgcage.grants x
                             WHERE x.token_sha256 = ANY (v_subtree) AND x.revoked_at IS NULL
                               FOR NO KEY UPDATE SKIP LOCKED);
""".lstrip("\n")
    add(
        "pgcage._revoke_subtree(bytea)",
        "pgcage._revoke_subtree(p_target bytea) RETURNS jsonb",
        """
        DECLARE
          v_subtree bytea[];
          v_tenant text;
          v_found boolean;
          v_now timestamptz;
          v_n integer := 0;
          v_canceled integer := 0;
          v_target_revoked boolean := false;
          v_tombstoned boolean := false;
          v_a pgcage.actions;
        BEGIN
          SELECT g.tenant_id, true INTO v_tenant, v_found FROM pgcage.grants g WHERE g.token_sha256 = p_target;
          IF NOT COALESCE(v_found, false) THEN
            RETURN pg_catalog.jsonb_build_object('revoked_grants', 0, 'canceled_actions', 0, 'subtree_size', 0,
                                                 'target_revoked', false);
          END IF;
          v_now := pg_catalog.clock_timestamp();
""" + _render_revoke_cascade("v_tenant", "v_subtree", "pg_catalog.jsonb_build_object('reason', 'GRANT_REVOKED', "
                             "'subtree_root', pg_catalog.encode(pg_catalog.substr(p_target, 1, 8), 'hex'))",
                             refresh=subtree_revoke) + """
          IF NOT EXISTS (SELECT 1 FROM pgcage.grants g WHERE g.token_sha256 = p_target AND g.revoked_at IS NOT NULL)
             AND NOT """ + _GRANT_TOMBSTONE_SQL.format(h="p_target") + """ THEN
            INSERT INTO pgcage.admin_events (op, actor, tenant_id, target, detail)
            VALUES ('grant_revoked_tombstone', session_user, v_tenant, pg_catalog.encode(p_target, 'hex'),
                    pg_catalog.jsonb_build_object('reason', 'LOCK_CONTENTION_FALLBACK'));
            v_tombstoned := true;
          END IF;
          SELECT pg_catalog.count(*) INTO v_n FROM pgcage.grants g WHERE g.token_sha256 = ANY (v_subtree) AND g.revoked_at = v_now;
          SELECT (g.revoked_at = v_now) INTO v_target_revoked FROM pgcage.grants g WHERE g.token_sha256 = p_target;
          RETURN pg_catalog.jsonb_build_object('revoked_grants', v_n + v_tombstoned::integer, 'canceled_actions', v_canceled,
                                               'subtree_size', pg_catalog.cardinality(v_subtree),
                                               'target_revoked', COALESCE(v_target_revoked, false) OR v_tombstoned);
        END
        """,
        [roles.ops_fn],
        tag="fn_revoke_subtree", secdef=True,
    )

    # D2b. _deleg_lineage_revoked (W6 A-1): the grant itself or any lineage ancestor is revoked or tombstoned, for the
    # ops lane's claim / decide / fail gates (`pgcage.grant_lineage` stays owner-only).
    add(
        "pgcage._deleg_lineage_revoked(bytea)",
        "pgcage._deleg_lineage_revoked(p_grant_sha256 bytea) RETURNS boolean",
        """
        SELECT EXISTS (SELECT 1 FROM pgcage.grants g
                        WHERE g.token_sha256 = p_grant_sha256
                          AND (g.revoked_at IS NOT NULL OR """ + _GRANT_TOMBSTONE_SQL.format(h="g.token_sha256") + """))
            OR EXISTS (SELECT 1 FROM pgcage.grant_lineage l JOIN pgcage.grants a ON a.token_sha256 = l.ancestor_sha256
                        WHERE l.descendant_sha256 = p_grant_sha256
                          AND (a.revoked_at IS NOT NULL OR """ + _GRANT_TOMBSTONE_SQL.format(h="a.token_sha256") + """))
        """,
        [roles.ops_fn],
        tag="fn_deleg_lineage_revoked", lang="sql", volatility="STABLE", secdef=True,
    )

    # D2c'. _deleg_heal_revoked (W7 Neon DA-03): `expire_stale_v1` records `revoked_at` on live grants that are dead
    # through a revoked or tombstoned lineage (owner-only: the ops lane holds no UPDATE on `pgcage.grants`).
    add(
        "pgcage._deleg_heal_revoked(integer)",
        "pgcage._deleg_heal_revoked(p_limit integer) RETURNS integer",
        """
        WITH healed AS (
          UPDATE pgcage.grants g SET revoked_at = pg_catalog.clock_timestamp()
           WHERE g.token_sha256 IN (SELECT x.token_sha256 FROM pgcage.grants x
                                     WHERE x.root_grant_sha256 IS NOT NULL AND x.revoked_at IS NULL
                                       AND x.expires_at > pg_catalog.clock_timestamp()
                                       AND pgcage._deleg_lineage_revoked(x.token_sha256)
                                     LIMIT p_limit FOR NO KEY UPDATE SKIP LOCKED)
          RETURNING 1
        )
        SELECT pg_catalog.count(*)::integer FROM healed
        """,
        [roles.ops_fn],
        tag="fn_deleg_heal_revoked", lang="sql", secdef=True,
    )

    # D2c. _deleg_check_grant_at_commit (W6 A-1): body of the DEFERRABLE INITIALLY DEFERRED constraint trigger
    # `pgcage_verify_delegated_grant` on child-grant inserts: a delegation whose ancestor chain died (revoked, expired,
    # tombstoned) or whose lineage is incomplete before its COMMIT aborts with 28000 GRANT_INVALID.
    add(
        "pgcage._deleg_check_grant_at_commit()",
        "pgcage._deleg_check_grant_at_commit() RETURNS trigger",
        """
        BEGIN
          IF NOT pgcage._grant_still_active(NEW.token_sha256) THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;
          RETURN NULL;
        END
        """,
        [],
        tag="fn_deleg_check_grant_at_commit", secdef=True,
    )

    # D3. _deleg_lineage_conflict: lineage four-eyes (no ancestor actor/on_behalf_of may approve/reconcile).
    add(
        "pgcage._deleg_lineage_conflict(bytea,text)",
        "pgcage._deleg_lineage_conflict(p_grant_sha256 bytea, p_actor text) RETURNS boolean",
        f"""
        SELECT EXISTS (
          SELECT 1 FROM pgcage.grant_lineage l
            JOIN pgcage.grants a ON a.token_sha256 = l.ancestor_sha256
           WHERE l.descendant_sha256 = p_grant_sha256
             AND ({_ci('a.actor')} = {_ci('p_actor')}
                  OR (a.on_behalf_of IS NOT NULL
                      AND {_ci('a.on_behalf_of')} = {_ci('p_actor')}))
        )
        """,
        [roles.ops_fn],
        tag="fn_deleg_lineage_conflict", lang="sql", secdef=True,
    )

    # D3b. _deleg_is_delegated (W2 4A): exact-grant scoping of REPLAY / action_status for delegated credentials.
    add(
        "pgcage._deleg_is_delegated(bytea)",
        "pgcage._deleg_is_delegated(p_grant_sha256 bytea) RETURNS boolean",
        """
        SELECT EXISTS (SELECT 1 FROM pgcage.grants g
                        WHERE g.token_sha256 = p_grant_sha256 AND g.parent_grant_sha256 IS NOT NULL)
        """,
        [roles.writer_fn, roles.ops_fn],
        tag="fn_deleg_is_delegated", lang="sql", volatility="STABLE", secdef=True,
    )

    # D4. _deleg_register_root: self lineage row for every freshly minted root agent grant.
    add(
        "pgcage._deleg_register_root(bytea)",
        "pgcage._deleg_register_root(p_token_sha256 bytea) RETURNS void",
        """
        BEGIN
          IF NOT EXISTS (SELECT 1 FROM pgcage.grants g
                          WHERE g.token_sha256 = p_token_sha256 AND g.parent_grant_sha256 IS NULL
                            AND g.root_grant_sha256 = p_token_sha256 AND g.delegation_depth = 0) THEN
            RAISE EXCEPTION 'BAD_GRANT' USING ERRCODE = '22023';
          END IF;
          INSERT INTO pgcage.grant_lineage (descendant_sha256, ancestor_sha256, depth_offset)
          VALUES (p_token_sha256, p_token_sha256, 0);
        END
        """,
        [roles.ops_fn],
        tag="fn_deleg_reg_root", secdef=True,
    )

    caveat_keys_arr = "ARRAY[" + ", ".join(_lit(k) for k in DELEG_CAVEAT_KEYS) + "]::text[]"
    if spec.compat_v04:
        bind_verb_expr = ("CASE WHEN sc = 'refund:request' THEN 'request_refund' WHEN sc = 'order:hold' THEN 'hold_order' "
                          "ELSE pg_catalog.substr(sc, 6) END")
        bind_verb_compat = " OR sc IN ('refund:request', 'order:hold')"
        # W4 (Neon A-06 / Sol A9): `orders:read` authorizes get_order / list_orders (both on the `orders` binding).
        bind_read_expr = "CASE WHEN sc = 'orders:read' THEN 'get_order' ELSE pg_catalog.substr(sc, 6) END"
        bind_read_compat = " OR sc = 'orders:read'"
    else:
        bind_verb_expr = "pg_catalog.substr(sc, 6)"
        bind_verb_compat = ""
        bind_read_expr = "pg_catalog.substr(sc, 6)"
        bind_read_compat = ""
    subject_cases = _deleg_subject_cases(spec, table_info)
    auth_prelude = f"""
          IF session_user::pg_catalog.text <> {_lit(roles.exec)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}"""
    token_lookup = """
          IF p_token IS NULL OR pg_catalog.octet_length(p_token) < 20 OR pg_catalog.octet_length(p_token) > 128 THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;
          v_hash := pg_catalog.sha256(pg_catalog.convert_to(p_token, 'UTF8'::pg_catalog.name));
          SELECT * INTO v_p FROM pgcage.grants g
           WHERE g.token_sha256 = v_hash AND g.revoked_at IS NULL AND g.expires_at > pg_catalog.clock_timestamp()
             AND g.root_grant_sha256 IS NOT NULL AND g.tenant_id IS NOT NULL;
          IF NOT FOUND OR NOT pgcage._grant_still_active(v_hash) THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;"""
    # W4 (Neon A-06): after a require_on_behalf_of tightening, a pre-existing grant without on_behalf_of is refused by
    # _verify_grant / describe_v1; it must not keep minting (or enumerating) children either.
    obo_gate = """
          IF v_p.on_behalf_of IS NULL
             AND COALESCE((SELECT m.require_on_behalf_of FROM pgcage.install_meta m LIMIT 1), false) THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;"""

    # D5. delegate_v1: exec-callable, monotone attenuation only; client sends ONLY sha256(child token).
    add(
        "pgcage_api.delegate_v1(text,bytea,jsonb)",
        "pgcage_api.delegate_v1(p_parent_token text, p_child_token_sha256 bytea, p_caveats jsonb DEFAULT '{}'::jsonb) RETURNS jsonb",
        f"""
        DECLARE
          v_cav jsonb := COALESCE(p_caveats, '{{}}'::jsonb);
          v_hash bytea;
          v_p pgcage.grants;
          v_k text;
          v_v jsonb;
          v_now timestamptz;
          v_children integer;
          v_scopes text[];
          v_expires timestamptz;
          v_amount_max bigint;
          v_eff_amount_max bigint;
          v_subject text;
          v_subj jsonb;
          v_eff_subject text;
          v_binding text;
          v_eff_binding text;
          v_bind_n integer;
          v_args_pin bytea;
          v_eff_args_pin bytea;
          v_pin_vcount integer;
          v_pin_verb text;
          v_pin_tkey text;
          v_max_uses integer;
          v_eff_max_uses integer;
          v_pool_caps jsonb;
          v_eff_cap numeric;
          v_eff_pool_caps jsonb := '{{}}'::jsonb;
          v_force boolean;
          v_eff_force boolean;
          v_delegable boolean := false;
          v_max_depth integer;
          v_label text;
          v_actor text;
          v_depth integer;
        BEGIN
          {auth_prelude.strip()}
          PERFORM pgcage._check_env_fence();
          IF p_child_token_sha256 IS NULL OR pg_catalog.octet_length(p_child_token_sha256) <> 32 THEN
            RAISE EXCEPTION 'BAD_DIGEST' USING ERRCODE = '22023';
          END IF;
          IF pg_catalog.jsonb_typeof(v_cav) <> 'object' OR pg_catalog.octet_length(v_cav::pg_catalog.text) > 4096 THEN
            RAISE EXCEPTION 'BAD_CAVEAT:shape' USING ERRCODE = '22023';
          END IF;
          FOR v_k IN SELECT k FROM pg_catalog.jsonb_object_keys(v_cav) AS k LOOP
            IF NOT (v_k = ANY ({caveat_keys_arr})) THEN
              RAISE EXCEPTION 'BAD_CAVEAT:unknown_key' USING ERRCODE = '22023';
            END IF;
          END LOOP;
          {token_lookup.strip().replace('p_token', 'p_parent_token')}
          {obo_gate.strip()}
          IF v_hash = p_child_token_sha256 THEN
            RAISE EXCEPTION 'BAD_DIGEST' USING ERRCODE = '22023';
          END IF;

          -- Tenant fence: serializes children-count, lineage writes, submits & subtree revocations.
          INSERT INTO pgcage.tenant_controls (tenant_id) VALUES (v_p.tenant_id) ON CONFLICT (tenant_id) DO NOTHING;
          PERFORM 1 FROM pgcage.tenant_controls tc WHERE tc.tenant_id = v_p.tenant_id FOR NO KEY UPDATE;
          SELECT * INTO v_p FROM pgcage.grants g WHERE g.token_sha256 = v_hash;
          IF v_p.revoked_at IS NOT NULL OR v_p.expires_at <= pg_catalog.clock_timestamp()
             OR NOT pgcage._grant_still_active(v_hash) THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;
          IF NOT v_p.delegable THEN
            RAISE EXCEPTION 'DELEGATION_NOT_PERMITTED' USING ERRCODE = 'P0403';
          END IF;
          IF v_p.delegation_depth >= LEAST(v_p.max_delegation_depth, {max_depth}) THEN
            RAISE EXCEPTION 'DELEGATION_DEPTH_EXCEEDED' USING ERRCODE = 'P0403';
          END IF;
          SELECT count(*) INTO v_children FROM pgcage.grants c WHERE c.parent_grant_sha256 = v_hash;
          IF v_children >= {max_children} THEN
            RAISE EXCEPTION 'DELEGATION_LIMIT_EXCEEDED' USING ERRCODE = 'P0429';
          END IF;
          IF (SELECT count(*) FROM pgcage.grant_lineage l WHERE l.ancestor_sha256 = v_p.root_grant_sha256) >= {max_root} THEN
            RAISE EXCEPTION 'CAP_DELEGATION_ROOT_LIMIT' USING ERRCODE = 'P0402';
          END IF;
          v_depth := v_p.delegation_depth + 1;

          -- Effective (tightest) bounds across the WHOLE ancestor chain (bounded, depth <= 8).
          SELECT pg_catalog.min(g.max_single_override), pg_catalog.min(g.max_uses), pg_catalog.bool_or(g.force_human),
                 (pg_catalog.array_agg(g.pinned_subject_key ORDER BY l.depth_offset) FILTER (WHERE g.pinned_subject_key IS NOT NULL))[1],
                 (pg_catalog.array_agg(g.pinned_binding ORDER BY l.depth_offset) FILTER (WHERE g.pinned_subject_key IS NOT NULL))[1],
                 (pg_catalog.array_agg(g.pinned_args_sha256 ORDER BY l.depth_offset) FILTER (WHERE g.pinned_args_sha256 IS NOT NULL))[1]
            INTO v_eff_amount_max, v_eff_max_uses, v_eff_force, v_eff_subject, v_eff_binding, v_eff_args_pin
            FROM pgcage.grant_lineage l JOIN pgcage.grants g ON g.token_sha256 = l.ancestor_sha256
           WHERE l.descendant_sha256 = v_hash;
          v_now := pg_catalog.clock_timestamp();

          -- scopes: strict subset of the parent's scopes
          IF v_cav ? 'scopes' THEN
            v_v := v_cav -> 'scopes';
            IF pg_catalog.jsonb_typeof(v_v) <> 'array' OR pg_catalog.jsonb_array_length(v_v) = 0
               OR pg_catalog.jsonb_array_length(v_v) > 64
               OR EXISTS (SELECT 1 FROM pg_catalog.jsonb_array_elements(v_v) e WHERE pg_catalog.jsonb_typeof(e) <> 'string') THEN
              RAISE EXCEPTION 'BAD_CAVEAT:scopes' USING ERRCODE = '22023';
            END IF;
            v_scopes := ARRAY(SELECT e FROM pg_catalog.jsonb_array_elements_text(v_v) AS e);
            IF pg_catalog.cardinality(v_scopes) <> (SELECT count(DISTINCT s) FROM pg_catalog.unnest(v_scopes) s) THEN
              RAISE EXCEPTION 'BAD_CAVEAT:scopes' USING ERRCODE = '22023';
            END IF;
            IF EXISTS (SELECT 1 FROM pg_catalog.unnest(v_scopes) s WHERE NOT (s = ANY (v_p.scopes))) THEN
              RAISE EXCEPTION 'CAP_WIDEN:scopes' USING ERRCODE = 'P0403';
            END IF;
          ELSE
            v_scopes := v_p.scopes;
          END IF;

          -- ttl_seconds: child expiry <= parent expiry and > now
          IF v_cav ? 'ttl_seconds' THEN
            v_v := v_cav -> 'ttl_seconds';
            IF pg_catalog.jsonb_typeof(v_v) <> 'number' OR pg_catalog.scale((v_v #>> '{{}}')::numeric) <> 0
               OR (v_v #>> '{{}}')::numeric < 1 OR (v_v #>> '{{}}')::numeric > 900 THEN
              RAISE EXCEPTION 'BAD_CAVEAT:ttl_seconds' USING ERRCODE = '22023';
            END IF;
            v_expires := v_now + pg_catalog.make_interval(secs => (v_v #>> '{{}}')::numeric::pg_catalog.int4);
            IF v_expires > v_p.expires_at THEN
              RAISE EXCEPTION 'CAP_WIDEN:ttl_seconds' USING ERRCODE = 'P0403';
            END IF;
          ELSE
            v_expires := v_p.expires_at;
          END IF;

          -- amount_max: per-action override, <= every ancestor's override
          IF v_cav ? 'amount_max' THEN
            v_v := v_cav -> 'amount_max';
            IF pg_catalog.jsonb_typeof(v_v) <> 'number' OR pg_catalog.scale((v_v #>> '{{}}')::numeric) <> 0
               OR (v_v #>> '{{}}')::numeric < 1 OR (v_v #>> '{{}}')::numeric > 9007199254740991 THEN
              RAISE EXCEPTION 'BAD_CAVEAT:amount_max' USING ERRCODE = '22023';
            END IF;
            v_amount_max := (v_v #>> '{{}}')::numeric::pg_catalog.int8;
            IF v_eff_amount_max IS NOT NULL AND v_amount_max > v_eff_amount_max THEN
              RAISE EXCEPTION 'CAP_WIDEN:amount_max' USING ERRCODE = 'P0403';
            END IF;
          END IF;

          -- subject pin: canonical `subject_key`, or raw `subject` object + `verb` (compiler-identical framing)
          IF (v_cav ? 'subject_key' AND v_cav ? 'subject') OR (v_cav ? 'verb' AND NOT (v_cav ? 'subject')) THEN
            RAISE EXCEPTION 'BAD_CAVEAT:subject' USING ERRCODE = '22023';
          END IF;
          IF v_cav ? 'subject_key' THEN
            v_v := v_cav -> 'subject_key';
            IF pg_catalog.jsonb_typeof(v_v) <> 'string' OR (v_v #>> '{{}}') = ''
               OR pg_catalog.octet_length(v_v #>> '{{}}') > 1100 OR (v_v #>> '{{}}') ~ '[\\x00-\\x1f\\x7f]' THEN
              RAISE EXCEPTION 'BAD_CAVEAT:subject_key' USING ERRCODE = '22023';
            END IF;
            v_subject := v_v #>> '{{}}';
            -- W2 4A: a raw canonical key carries no binding; derive it from the child's scopes (must be unambiguous).
            -- W4 (Opus F4): a table-less verb is its own pin domain `verb:<name>`, never a shared NULL binding.
            SELECT pg_catalog.count(DISTINCT b.tk), pg_catalog.min(b.tk) INTO v_bind_n, v_binding
              FROM (
                SELECT COALESCE(vb.table_key, 'verb:' || vb.verb) AS tk FROM pg_catalog.unnest(v_scopes) sc
                  JOIN pgcage.verbs vb ON vb.verb = {bind_verb_expr}
                 WHERE sc LIKE 'verb:%'{bind_verb_compat}
                UNION ALL
                SELECT r.table_key AS tk FROM pg_catalog.unnest(v_scopes) sc
                  JOIN pgcage.readers r ON r.reader = {bind_read_expr}
                 WHERE sc LIKE 'read:%'{bind_read_compat}
              ) b;
            IF v_bind_n <> 1 THEN
              RAISE EXCEPTION 'BAD_CAVEAT:subject_binding_ambiguous' USING ERRCODE = '22023';
            END IF;
          ELSIF v_cav ? 'subject' THEN
            v_subj := v_cav -> 'subject';
            IF pg_catalog.jsonb_typeof(v_cav -> 'verb') IS DISTINCT FROM 'string'
               OR pg_catalog.jsonb_typeof(v_subj) IS DISTINCT FROM 'object'
               OR NOT (('verb:' || (v_cav ->> 'verb')) = ANY (v_scopes)) THEN
              RAISE EXCEPTION 'BAD_CAVEAT:subject' USING ERRCODE = '22023';
            END IF;
            CASE v_cav ->> 'verb'
{subject_cases}
            ELSE
              RAISE EXCEPTION 'BAD_CAVEAT:subject' USING ERRCODE = '22023';
            END CASE;
            SELECT COALESCE(vb.table_key, 'verb:' || vb.verb) INTO v_binding FROM pgcage.verbs vb WHERE vb.verb = v_cav ->> 'verb';
          END IF;
          IF v_subject IS NOT NULL AND v_eff_subject IS NOT NULL
             AND (v_subject IS DISTINCT FROM v_eff_subject OR v_binding IS DISTINCT FROM v_eff_binding) THEN
            RAISE EXCEPTION 'CAP_WIDEN:subject_key' USING ERRCODE = 'P0403';
          END IF;
          IF v_subject IS NULL THEN
            v_subject := v_eff_subject;
            v_binding := v_eff_binding;
          END IF;
          IF v_subject IS NULL THEN
            v_binding := NULL;
          END IF;

          -- args_sha256: exact-intent pin (64-hex sha256 of the compiled canonical args JSONB)
          IF v_cav ? 'args_sha256' THEN
            v_v := v_cav -> 'args_sha256';
            IF pg_catalog.jsonb_typeof(v_v) <> 'string' OR (v_v #>> '{{}}') !~ '^[0-9a-f]{{64}}$' THEN
              RAISE EXCEPTION 'BAD_CAVEAT:args_sha256' USING ERRCODE = '22023';
            END IF;
            v_args_pin := pg_catalog.decode(v_v #>> '{{}}', 'hex');
            IF v_eff_args_pin IS NOT NULL AND v_args_pin <> v_eff_args_pin THEN
              RAISE EXCEPTION 'CAP_WIDEN:args_sha256' USING ERRCODE = 'P0403';
            END IF;
            IF v_eff_args_pin IS NULL THEN
              SELECT pg_catalog.count(*)::integer, pg_catalog.min(CASE
                       WHEN s = 'refund:request' THEN 'request_refund'
                       WHEN s = 'order:hold' THEN 'hold_order'
                       ELSE pg_catalog.substr(s, 6)
                     END)
                INTO v_pin_vcount, v_pin_verb
                FROM pg_catalog.unnest(v_scopes) s
               WHERE s LIKE 'verb:%' OR s IN ('refund:request', 'order:hold');
              IF v_pin_vcount <> 1 THEN
                RAISE EXCEPTION 'BAD_CAVEAT:args_pin_requires_single_verb' USING ERRCODE = '22023';
              END IF;
              SELECT vb.table_key INTO v_pin_tkey FROM pgcage.verbs vb WHERE vb.verb = v_pin_verb;
              IF v_pin_tkey IS NOT NULL AND v_subject IS NULL THEN
                RAISE EXCEPTION 'BAD_CAVEAT:args_pin_requires_subject' USING ERRCODE = '22023';
              END IF;
            END IF;
          END IF;
          v_args_pin := COALESCE(v_args_pin, v_eff_args_pin);

          -- max_uses: <= every ancestor's max_uses
          IF v_cav ? 'max_uses' THEN
            v_v := v_cav -> 'max_uses';
            IF pg_catalog.jsonb_typeof(v_v) <> 'number' OR pg_catalog.scale((v_v #>> '{{}}')::numeric) <> 0
               OR (v_v #>> '{{}}')::numeric < 1 OR (v_v #>> '{{}}')::numeric > 1000000 THEN
              RAISE EXCEPTION 'BAD_CAVEAT:max_uses' USING ERRCODE = '22023';
            END IF;
            v_max_uses := (v_v #>> '{{}}')::numeric::pg_catalog.int4;
            IF v_eff_max_uses IS NOT NULL AND v_max_uses > v_eff_max_uses THEN
              RAISE EXCEPTION 'CAP_WIDEN:max_uses' USING ERRCODE = 'P0403';
            END IF;
          END IF;

          -- pool_caps: per-pool subtree slice <= every ancestor's slice (siblings MAY oversubscribe)
          IF v_cav ? 'pool_caps' THEN
            v_pool_caps := v_cav -> 'pool_caps';
            IF pg_catalog.jsonb_typeof(v_pool_caps) <> 'object' THEN
              RAISE EXCEPTION 'BAD_CAVEAT:pool_caps' USING ERRCODE = '22023';
            END IF;
            FOR v_k, v_v IN SELECT key, value FROM pg_catalog.jsonb_each(v_pool_caps) LOOP
              IF NOT EXISTS (SELECT 1 FROM pgcage.pools pl WHERE pl.pool = v_k AND pl.retired_rev IS NULL)
                 OR pg_catalog.jsonb_typeof(v_v) <> 'number'
                 OR pg_catalog.scale((v_v #>> '{{}}')::numeric) <> 0
                 OR (v_v #>> '{{}}')::numeric < 0 OR (v_v #>> '{{}}')::numeric > 9007199254740991 THEN
                RAISE EXCEPTION 'BAD_CAVEAT:pool_caps' USING ERRCODE = '22023';
              END IF;
              SELECT pg_catalog.min((g.pool_caps ->> v_k)::numeric) INTO v_eff_cap
                FROM pgcage.grant_lineage l JOIN pgcage.grants g ON g.token_sha256 = l.ancestor_sha256
               WHERE l.descendant_sha256 = v_hash AND g.pool_caps IS NOT NULL AND g.pool_caps ? v_k;
              IF v_eff_cap IS NOT NULL AND (v_v #>> '{{}}')::numeric > v_eff_cap THEN
                RAISE EXCEPTION 'CAP_WIDEN:pool_caps' USING ERRCODE = 'P0403';
              END IF;
            END LOOP;
          END IF;

          -- force_human: monotone (once true on any ancestor, every descendant stays true)
          IF v_cav ? 'force_human' THEN
            IF pg_catalog.jsonb_typeof(v_cav -> 'force_human') <> 'boolean' THEN
              RAISE EXCEPTION 'BAD_CAVEAT:force_human' USING ERRCODE = '22023';
            END IF;
            v_force := (v_cav ->> 'force_human')::boolean;
            IF COALESCE(v_eff_force, false) AND NOT v_force THEN
              RAISE EXCEPTION 'CAP_WIDEN:force_human' USING ERRCODE = 'P0403';
            END IF;
          END IF;
          v_force := COALESCE(v_force, false) OR COALESCE(v_eff_force, false);

          -- max_depth (absolute tree depth limit) & delegable (default false)
          v_max_depth := LEAST(v_p.max_delegation_depth, {max_depth});
          IF v_cav ? 'max_depth' THEN
            v_v := v_cav -> 'max_depth';
            IF pg_catalog.jsonb_typeof(v_v) <> 'number' OR pg_catalog.scale((v_v #>> '{{}}')::numeric) <> 0
               OR (v_v #>> '{{}}')::numeric < v_depth OR (v_v #>> '{{}}')::numeric > 8 THEN
              RAISE EXCEPTION 'BAD_CAVEAT:max_depth' USING ERRCODE = '22023';
            END IF;
            IF (v_v #>> '{{}}')::numeric > v_max_depth THEN
              RAISE EXCEPTION 'CAP_WIDEN:max_depth' USING ERRCODE = 'P0403';
            END IF;
            v_max_depth := (v_v #>> '{{}}')::numeric::pg_catalog.int4;
          END IF;
          IF v_cav ? 'delegable' THEN
            IF pg_catalog.jsonb_typeof(v_cav -> 'delegable') <> 'boolean' THEN
              RAISE EXCEPTION 'BAD_CAVEAT:delegable' USING ERRCODE = '22023';
            END IF;
            v_delegable := (v_cav ->> 'delegable')::boolean;
            IF v_delegable AND v_depth >= v_max_depth THEN
              RAISE EXCEPTION 'DELEGATION_DEPTH_EXCEEDED' USING ERRCODE = 'P0403';
            END IF;
          END IF;

          -- label (informational sub-agent name only; actor ALWAYS inherits trusted issuer-minted parent identity)
          IF v_cav ? 'label' THEN
            v_v := v_cav -> 'label';
            IF pg_catalog.jsonb_typeof(v_v) <> 'string' OR pg_catalog.char_length(v_v #>> '{{}}') < 1
               OR pg_catalog.char_length(v_v #>> '{{}}') > 64 OR (v_v #>> '{{}}') !~ '^[A-Za-z0-9 ._:/-]+$' THEN
              RAISE EXCEPTION 'BAD_CAVEAT:label' USING ERRCODE = '22023';
            END IF;
            v_label := v_v #>> '{{}}';
          END IF;
          v_actor := v_p.actor;

          {_DEFER_DELEGATED_GRANT}
          BEGIN
            INSERT INTO pgcage.grants (token_sha256, tenant_id, actor, on_behalf_of, scopes, pool_caps,
                                       minted_by, minted_label, minted_at, expires_at,
                                       parent_grant_sha256, root_grant_sha256, delegation_depth, delegable,
                                       max_delegation_depth, max_single_override, pinned_subject_key,
                                       pinned_binding, pinned_args_sha256, max_uses, force_human, delegation_label)
            VALUES (p_child_token_sha256, v_p.tenant_id, v_actor, v_p.on_behalf_of, v_scopes, v_pool_caps,
                    v_p.minted_by, 'delegated', v_now, v_expires,
                    v_hash, v_p.root_grant_sha256, v_depth, v_delegable,
                    v_max_depth, v_amount_max, v_subject,
                    v_binding, v_args_pin, v_max_uses, v_force, v_label);
          EXCEPTION WHEN unique_violation THEN
            RAISE EXCEPTION 'GRANT_EXISTS' USING ERRCODE = 'P0409';
          END;
          INSERT INTO pgcage.grant_lineage (descendant_sha256, ancestor_sha256, depth_offset)
          SELECT p_child_token_sha256, p_child_token_sha256, 0
          UNION ALL
          SELECT p_child_token_sha256, l.ancestor_sha256, l.depth_offset + 1
            FROM pgcage.grant_lineage l WHERE l.descendant_sha256 = v_hash;

          SELECT COALESCE(pg_catalog.jsonb_object_agg(k.key, k.cap), '{{}}'::jsonb) INTO v_eff_pool_caps
            FROM (
              SELECT kv.key, pg_catalog.min((kv.value #>> '{{}}')::numeric)::pg_catalog.int8 AS cap
                FROM pgcage.grant_lineage l
                JOIN pgcage.grants g ON g.token_sha256 = l.ancestor_sha256
                CROSS JOIN LATERAL pg_catalog.jsonb_each(COALESCE(g.pool_caps, '{{}}'::jsonb)) kv
               WHERE l.descendant_sha256 = p_child_token_sha256
               GROUP BY kv.key
            ) k;
          INSERT INTO pgcage.admin_events (op, actor, tenant_id, target, detail)
          VALUES ('delegate', session_user, v_p.tenant_id, pg_catalog.encode(pg_catalog.substr(p_child_token_sha256, 1, 8), 'hex'),
                  pg_catalog.jsonb_build_object('parent', pg_catalog.encode(pg_catalog.substr(v_hash, 1, 8), 'hex'),
                                                'depth', v_depth, 'label', v_label, 'actor', v_actor));
          RETURN pg_catalog.jsonb_build_object(
            'ok', true,
            'grant_sha256', pg_catalog.encode(p_child_token_sha256, 'hex'),
            'parent_grant_sha256', pg_catalog.encode(v_hash, 'hex'),
            'root_grant_sha256', pg_catalog.encode(v_p.root_grant_sha256, 'hex'),
            'depth', v_depth,
            'effective_bounds', pg_catalog.jsonb_build_object(
              'tenant_id', v_p.tenant_id, 'actor', v_actor, 'on_behalf_of', v_p.on_behalf_of,
              'scopes', pg_catalog.to_jsonb(v_scopes), 'expires_at', v_expires,
              'amount_max', LEAST(v_amount_max, v_eff_amount_max),
              'max_uses', LEAST(v_max_uses, v_eff_max_uses),
              'pool_caps', v_eff_pool_caps,
              'force_human', v_force, 'delegable', v_delegable, 'max_depth', v_max_depth,
              'pinned_subject_key', v_subject,
              'pinned_binding', v_binding,
              'pinned_args_sha256', pg_catalog.encode(v_args_pin, 'hex'),
              'label', v_label
            )
          );
        END
        """,
        [roles.exec],
        tag="fn_delegate_v1", secdef=True,
    )

    # D6. list_delegations_v1: the caller's own subtree, non-secret metadata only.
    add(
        "pgcage_api.list_delegations_v1(text)",
        "pgcage_api.list_delegations_v1(p_token text) RETURNS jsonb",
        f"""
        DECLARE
          v_hash bytea;
          v_p pgcage.grants;
          v_rows jsonb;
          v_now timestamptz := pg_catalog.clock_timestamp();
        BEGIN
          {auth_prelude.strip()}
          {token_lookup.strip()}
          {obo_gate.strip()}
          SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
            'grant_sha256', pg_catalog.encode(g.token_sha256, 'hex'),
            'parent_grant_sha256', pg_catalog.encode(g.parent_grant_sha256, 'hex'),
            'depth', g.delegation_depth,
            'relative_depth', l.depth_offset,
            'label', g.delegation_label,
            'actor', g.actor,
            'scopes', pg_catalog.to_jsonb(g.scopes),
            'expires_at', g.expires_at,
            -- W7 (Neon DA-03): dead through a revoked or tombstoned ancestor counts as revoked (the sweeper records it).
            'revoked_at', CASE WHEN g.revoked_at IS NULL AND pgcage._deleg_lineage_revoked(g.token_sha256) THEN v_now
                               ELSE g.revoked_at END,
            'pool_caps', g.pool_caps,
            'max_uses', g.max_uses,
            'amount_max', g.max_single_override,
            'force_human', g.force_human,
            'delegable', g.delegable,
            'max_delegation_depth', g.max_delegation_depth,
            'pinned_subject_key', g.pinned_subject_key,
            'pinned_binding', g.pinned_binding,
            'pinned_args_sha256', pg_catalog.encode(g.pinned_args_sha256, 'hex'),
            'active_children_count', (
              SELECT count(*) FROM pgcage.grants c
               WHERE c.parent_grant_sha256 = g.token_sha256 AND c.revoked_at IS NULL AND c.expires_at > v_now
                 AND NOT pgcage._deleg_lineage_revoked(c.token_sha256)
            )
          ) ORDER BY g.delegation_depth, g.minted_at, g.token_sha256), '[]'::jsonb) INTO v_rows
          FROM pgcage.grant_lineage l
          JOIN pgcage.grants g ON g.token_sha256 = l.descendant_sha256
          WHERE l.ancestor_sha256 = v_hash;
          RETURN pg_catalog.jsonb_build_object('ok', true, 'grant_sha256', pg_catalog.encode(v_hash, 'hex'),
                                               'count', pg_catalog.jsonb_array_length(v_rows), 'items', v_rows);
        END
        """,
        [roles.exec],
        tag="fn_list_deleg_v1", secdef=True,
    )

    # D7. revoke_subtree_v1: revoke any grant in the caller's own subtree by grant_sha256 (no child token!).
    add(
        "pgcage_api.revoke_subtree_v1(text,bytea)",
        "pgcage_api.revoke_subtree_v1(p_parent_token text, p_target_grant_sha256 bytea) RETURNS jsonb",
        f"""
        DECLARE
          v_hash bytea;
          v_p pgcage.grants;
          v_r jsonb;
        BEGIN
          {auth_prelude.strip()}
          PERFORM pgcage._check_env_fence();
          IF p_target_grant_sha256 IS NULL OR pg_catalog.octet_length(p_target_grant_sha256) <> 32 THEN
            RAISE EXCEPTION 'BAD_DIGEST' USING ERRCODE = '22023';
          END IF;
          {token_lookup.strip().replace('p_token', 'p_parent_token')}
          IF NOT pgcage._grant_still_active(v_hash) THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;
          IF NOT EXISTS (SELECT 1 FROM pgcage.grant_lineage l
                          WHERE l.ancestor_sha256 = v_hash AND l.descendant_sha256 = p_target_grant_sha256) THEN
            RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE = 'P0404';
          END IF;
          -- W13 AB-4: no blocking tenant fence here: _revoke_subtree takes it on the bounded revocation path (250 ms,
          -- then SKIP LOCKED + tombstone), so a parked exec session of the tenant never holds the revocation off.
          v_r := pgcage._revoke_subtree(p_target_grant_sha256);
          -- W2 A-10: re-verify the CALLER afterwards: a concurrent revocation of the caller's own subtree that committed
          -- first refuses this call (and rolls it back) - never "revoke from a dead key".
          IF v_hash <> p_target_grant_sha256 AND NOT pgcage._grant_still_active(v_hash) THEN
            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';
          END IF;
          INSERT INTO pgcage.admin_events (op, actor, tenant_id, target, detail)
          VALUES ('revoke_subtree', session_user, v_p.tenant_id,
                  pg_catalog.encode(pg_catalog.substr(p_target_grant_sha256, 1, 8), 'hex'),
                  v_r || pg_catalog.jsonb_build_object('by', pg_catalog.encode(pg_catalog.substr(v_hash, 1, 8), 'hex')));
          RETURN v_r || pg_catalog.jsonb_build_object('ok', true, 'grant_sha256', pg_catalog.encode(p_target_grant_sha256, 'hex'));
        END
        """,
        [roles.exec],
        tag="fn_revoke_subtree_v1", secdef=True,
    )
    return stmts, digests


def _deleg_transform_verify_grant(body: str, max_depth: int) -> str:
    return _deleg_replace_once(
        body,
        "          SELECT m.allow_global_approver, m.require_on_behalf_of INTO v_allow_glob, v_req_obo",
        "          -- [delegation] every ancestor in the bounded lineage must be unrevoked, unexpired, and complete, and the\n"
        "          -- grant no deeper than the spec's CURRENT max_depth (W4 Neon A-03: a tightening leaves stored depths)\n"
        "          IF EXISTS (" + _DELEG_ANCESTOR_DEAD_SQL.format(h="v_hash") + ")\n"
        "             OR EXISTS (" + _DELEG_LINEAGE_INCOMPLETE_SQL.format(h="v_hash") + ")\n"
        f"             OR v_g.delegation_depth > {int(max_depth)} THEN\n"
        "            RAISE EXCEPTION 'GRANT_INVALID' USING ERRCODE = '28000';\n"
        "          END IF;\n"
        "          SELECT m.allow_global_approver, m.require_on_behalf_of INTO v_allow_glob, v_req_obo",
        what="_verify_grant",
    )


def _deleg_grant_still_active_body(max_depth: int) -> str:
    return """
        SELECT EXISTS (
          SELECT 1 FROM pgcage.grants g
           WHERE g.token_sha256 = p_token_sha256
             AND g.revoked_at IS NULL
             AND g.expires_at > pg_catalog.clock_timestamp()
             AND g.delegation_depth <= """ + str(int(max_depth)) + """
        ) AND NOT EXISTS (
          """ + _DELEG_ANCESTOR_DEAD_SQL.format(h="p_token_sha256") + """
        ) AND NOT EXISTS (
          """ + _DELEG_LINEAGE_INCOMPLETE_SQL.format(h="p_token_sha256") + """
        )
        """


def _deleg_pin_binding(v: VerbSpec) -> str:
    """The subject-pin domain of a verb (W4 Opus F4): its bound table key, or `verb:<name>` when table-less."""
    return v.table_key if v.table_key is not None else f"verb:{v.name}"


def _deleg_transform_verb_body(body: str, v: VerbSpec) -> str:
    body = _deleg_replace_once(body, "      v_rev integer;\n", "      v_rev integer;\n      v_deleg jsonb;\n      v_reply jsonb;\n",
                               what=f"_v_{v.name} declare")
    body = _deleg_replace_once(
        body,
        "      v_now := pg_catalog.clock_timestamp();\n",
        "      v_now := pg_catalog.clock_timestamp();\n"
        "      -- [delegation] bounded ancestor walk under the tenant fence: liveness, pins, overrides, uses, subtree budgets\n"
        f"      v_deleg := pgcage._deleg_admit(p_grant_sha256, p_tenant, {_lit(v.kind)}, {_lit(v.pool)}, "
        f"{_lit(_deleg_pin_binding(v))}, v_subject_key, v_hash, v_amount, v_now);\n",
        what=f"_v_{v.name} admit",
    )
    # W2 4A: a delegated credential may only REPLAY operations admitted under its own exact grant digest.
    body = _deleg_replace_once(
        body,
        "           OR (v_existing.grant_sha256 <> p_grant_sha256\n",
        "           OR (v_existing.grant_sha256 <> p_grant_sha256 AND pgcage._deleg_is_delegated(p_grant_sha256))\n"
        "           OR (v_existing.grant_sha256 <> p_grant_sha256\n",
        what=f"_v_{v.name} delegated replay",
    )
    body = _deleg_replace_once(
        body,
        "      SELECT COALESCE(pg_catalog.max(r.rev), 1) INTO v_rev FROM pgcage.spec_revisions r;\n",
        "      IF COALESCE((v_deleg OPERATOR(pg_catalog.->>) 'force_human')::pg_catalog.bool, false)\n"
        "         AND v_status OPERATOR(pg_catalog.=) 'APPROVED' THEN\n"
        "        v_status := 'AWAITING_APPROVAL';\n"
        "      END IF;\n"
        "      SELECT COALESCE(pg_catalog.max(r.rev), 1) INTO v_rev FROM pgcage.spec_revisions r;\n",
        what=f"_v_{v.name} force_human",
    )
    body = _deleg_replace_once(
        body,
        "      RETURN pg_catalog.jsonb_build_object(\n        'ok', true, 'status', v_status,",
        "      v_reply := pg_catalog.jsonb_build_object(\n        'ok', true, 'status', v_status,",
        what=f"_v_{v.name} reply",
    )
    body = _deleg_replace_once(
        body,
        "        'expires_at', v_now OPERATOR(pg_catalog.+) pg_catalog.make_interval(secs => v_verb.ttl_seconds)\n      );\n",
        "        'expires_at', v_now OPERATOR(pg_catalog.+) pg_catalog.make_interval(secs => v_verb.ttl_seconds)\n      );\n"
        "      -- [delegation] delegated keys see ONLY their own local slice (depth_offset = 0; NULL when unset):\n"
        "      -- no ancestor/sibling/tenant spend side channel (W2 4A)\n"
        "      IF COALESCE((v_deleg OPERATOR(pg_catalog.->>) 'depth')::pg_catalog.int4, 0) OPERATOR(pg_catalog.>) 0 THEN\n"
        "        v_reply := v_reply OPERATOR(pg_catalog.||) pg_catalog.jsonb_build_object(\n"
        "          'budget_used_units', v_deleg OPERATOR(pg_catalog.->) 'self_used_units',\n"
        "          'budget_cap_units', v_deleg OPERATOR(pg_catalog.->) 'self_cap_units',\n"
        "          'budget_used_count', NULL, 'budget_cap_count', NULL,\n"
        "          'budget_scope', 'delegation_subtree', 'delegation_depth', v_deleg OPERATOR(pg_catalog.->) 'depth');\n"
        "      END IF;\n"
        "      RETURN v_reply;\n",
        what=f"_v_{v.name} reply tail",
    )
    return body


def _deleg_transform_mint_agent(header: str, body: str, spec: CageSpec) -> tuple[str, str]:
    assert spec.delegation is not None
    header = _deleg_replace_once(
        header, "p_minted_label text DEFAULT NULL) RETURNS jsonb",
        "p_minted_label text DEFAULT NULL, p_delegable boolean DEFAULT false, p_max_depth integer DEFAULT 0) RETURNS jsonb",
        what="mint header",
    )
    body = _deleg_replace_once(
        body,
        "             OR p_ttl_seconds IS NULL OR p_ttl_seconds < 1 OR p_ttl_seconds > 900 THEN",
        "             OR p_ttl_seconds IS NULL OR p_ttl_seconds < 1 OR p_ttl_seconds > 900\n"
        f"             OR p_delegable IS NULL OR p_max_depth IS NULL OR p_max_depth < 0 OR p_max_depth > {spec.delegation.max_depth}\n"
        "             OR (p_delegable AND p_max_depth < 1) OR (NOT p_delegable AND p_max_depth <> 0) THEN",
        what="mint validation",
    )
    body = _deleg_replace_once(
        body,
        """            INSERT INTO pgcage.grants (token_sha256, tenant_id, actor, on_behalf_of, scopes, pool_caps,
                                       minted_by, minted_label, minted_at, expires_at)
            VALUES (p_token_sha256, v_eff_tenant, p_actor, p_on_behalf_of, p_scopes, p_pool_caps,
                    session_user, NULLIF(p_minted_label, ''), pg_catalog.clock_timestamp(), v_expires);""",
        """            INSERT INTO pgcage.grants (token_sha256, tenant_id, actor, on_behalf_of, scopes, pool_caps,
                                       minted_by, minted_label, minted_at, expires_at,
                                       root_grant_sha256, delegation_depth, delegable, max_delegation_depth)
            VALUES (p_token_sha256, v_eff_tenant, p_actor, p_on_behalf_of, p_scopes, p_pool_caps,
                    session_user, NULLIF(p_minted_label, ''), pg_catalog.clock_timestamp(), v_expires,
                    p_token_sha256, 0, p_delegable, p_max_depth);""",
        what="mint insert",
    )
    body = _deleg_replace_once(
        body,
        "            RAISE EXCEPTION 'GRANT_EXISTS' USING ERRCODE = 'P0409';\n          END;\n",
        "            RAISE EXCEPTION 'GRANT_EXISTS' USING ERRCODE = 'P0409';\n          END;\n"
        "          PERFORM pgcage._deleg_register_root(p_token_sha256);\n",
        what="mint lineage",
    )
    body = _deleg_replace_once(
        body,
        "'pool_caps', p_pool_caps, 'minted_by', session_user);",
        "'pool_caps', p_pool_caps, 'minted_by', session_user,\n"
        "                                               'delegable', p_delegable, 'max_delegation_depth', p_max_depth);",
        what="mint reply",
    )
    return header, body


def _deleg_revoke_agent_body(roles: V5RoleRegistry, coord: str) -> str:
    return f"""
        DECLARE
          v_r jsonb;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.agent_issuer)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          IF p_token_sha256 IS NULL OR pg_catalog.octet_length(p_token_sha256) <> 32 THEN
            RAISE EXCEPTION 'BAD_DIGEST' USING ERRCODE = '22023';
          END IF;
          IF NOT EXISTS (SELECT 1 FROM pgcage.grants g
                          WHERE g.token_sha256 = p_token_sha256 AND g.minted_by = {_lit(roles.agent_issuer)}) THEN
            RETURN false;
          END IF;
          -- [delegation] atomic subtree guillotine: grant + every lineage descendant + clean pending actions
          v_r := pgcage._revoke_subtree(p_token_sha256);
          RETURN (v_r ->> 'target_revoked')::boolean;
        END
        """


def _deleg_revoke_admin_body(roles: V5RoleRegistry, coord: str) -> str:
    return f"""
        DECLARE
          v_r jsonb;
          v_reason text := COALESCE(p_reason, '');
          v_n integer;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.admin)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord}
          PERFORM pgcage._check_env_fence();
          IF p_token_sha256 IS NULL OR pg_catalog.octet_length(p_token_sha256) <> 32 OR pg_catalog.length(v_reason) > 500 THEN
            RAISE EXCEPTION 'BAD_ARGS' USING ERRCODE = '22023';
          END IF;
          IF EXISTS (SELECT 1 FROM pgcage.grants g
                      WHERE g.token_sha256 = p_token_sha256 AND g.minted_by = {_lit(roles.approver_issuer)}) THEN
            -- W4 (Fable F2): an approver grant has no lineage and owns no pending action: revoke ONLY its row (never
            -- the tenant fence a parked decide may hold); in-flight decisions abort at COMMIT (deciding-grant trigger).
            UPDATE pgcage.grants g SET revoked_at = pg_catalog.clock_timestamp()
             WHERE g.token_sha256 = p_token_sha256 AND g.revoked_at IS NULL;
            GET DIAGNOSTICS v_n = ROW_COUNT;
            v_r := pg_catalog.jsonb_build_object('target_revoked', v_n > 0, 'canceled_actions', 0, 'revoked_grants', v_n);
          ELSE
            -- [delegation] atomic subtree guillotine: grant + every lineage descendant + clean pending actions
            v_r := pgcage._revoke_subtree(p_token_sha256);
          END IF;
          INSERT INTO pgcage.admin_events (op, actor, tenant_id, target, detail)
          VALUES ('revoke_grant', session_user, NULL, pg_catalog.encode(pg_catalog.substr(p_token_sha256, 1, 8), 'hex'),
                  pg_catalog.jsonb_build_object('revoked', (v_r ->> 'target_revoked')::boolean,
                                                'canceled_actions', (v_r ->> 'canceled_actions')::integer,
                                                'subtree_revoked_grants', (v_r ->> 'revoked_grants')::integer,
                                                'reason', v_reason));
          RETURN (v_r ->> 'target_revoked')::boolean;
        END
        """


_DELEG_LINEAGE_FOUR_EYES = (
    "          IF pgcage._deleg_lineage_conflict(v_a.grant_sha256, g.actor) THEN\n"
    "            RAISE EXCEPTION 'FOUR_EYES' USING ERRCODE = 'P0403';\n"
    "          END IF;\n"
)


def _deleg_transform_decide(body: str) -> str:
    anchor = ("            RAISE EXCEPTION 'FOUR_EYES' USING ERRCODE = 'P0403';\n          END IF;\n"
              "          v_now := pg_catalog.clock_timestamp();\n")
    return _deleg_replace_once(
        body, anchor,
        anchor.replace("          v_now := pg_catalog.clock_timestamp();\n", _DELEG_LINEAGE_FOUR_EYES
                       + "          v_now := pg_catalog.clock_timestamp();\n"),
        what="decide_v1 four-eyes",
    )


def _deleg_transform_resolve(body: str) -> str:
    anchor = ("            RAISE EXCEPTION 'FOUR_EYES' USING ERRCODE = 'P0403';\n          END IF;\n"
              "          IF v_a.claim_generation <> p_expected_generation THEN\n")
    return _deleg_replace_once(
        body, anchor,
        anchor.replace("          IF v_a.claim_generation <> p_expected_generation THEN\n", _DELEG_LINEAGE_FOUR_EYES
                       + "          IF v_a.claim_generation <> p_expected_generation THEN\n"),
        what="resolve_reconcile_v1 four-eyes",
    )


def compile_spec(
    spec: CageSpec,
    *,
    table_info: dict[str, TableCatalogInfo] | None = None,
    phantom_catalog: PhantomCatalog | None = None,
    external_roles: bool = False,
    owner_mode: str = "set_role",  # "set_role" | "external"
    installer_role: str | None = None,
    role_creator: str | None = None,
    passwords: dict[str, str] | None = None,
    spec_rev: int = 1,
    pg_major: int | None = None,
) -> CompiledCage:
    """Compile a validated `CageSpec` into deterministic, reviewable PostgreSQL SQL (GD-01..GD-07)."""
    if owner_mode not in ("set_role", "external"):
        raise SpecError(f"owner_mode must be 'set_role' or 'external' (got {owner_mode!r})")
    roles = V5RoleRegistry.from_spec(spec)
    ph_enabled = spec.phantom_enabled
    compat = phantom_pg_compat(pg_major) if pg_major is not None else None
    is_pg15 = compat is not None and not compat.has_role_membership_options
    if is_pg15:
        if not ph_enabled:
            raise SpecError(
                "non-phantom governance specs require PostgreSQL 16+ (role membership INHERIT/SET options); "
                "pg_major=15 is supported only for [phantom] compatibility compilation"
            )
        if external_roles:
            raise SpecError(
                "external_roles=True requires PostgreSQL 16+ (pg_auth_members.inherit_option/set_option); "
                "not supported with pg_major=15"
            )
    if ph_enabled and owner_mode == "external":
        raise SpecError(
            "owner_mode = 'external' is not supported for [phantom] specs in V1; use owner_mode = 'set_role'"
        )
    ph_owners = {t.owner for t in spec.phantom.tables.values()} if (ph_enabled and spec.phantom is not None) else set()
    if role_creator is not None:
        if (
            role_creator in roles.all
            or role_creator in roles.projectors
            or role_creator in {t.owner for t in spec.tables.values()}
            or role_creator in ph_owners
        ):
            raise SpecError(f"role_creator {role_creator!r} cannot be a cage, projector, or bound-table owner role (X3-B)")
    journal_binding = spec.journal_binding
    if journal_binding and role_creator == journal_binding[1].owner:
        raise SpecError(f"role_creator {role_creator!r} cannot be the journal owner")
    if journal_binding and journal_binding[1].owner in spec.projectors:
        raise SpecError("the journal owner cannot also be an enrolled projector")
    journal_sql = (_render_journal_sql(*journal_binding, roles, journal_forbidden_schema_owners(spec),
                                       journal_max_amount(spec))
                   if journal_binding else [])
    receipt_text_collation = ' COLLATE "C"' if journal_binding else ""
    ledger_constraints = expected_ledger_constraints(spec.delegation_enabled, phantom=ph_enabled)
    ledger_indexes = expected_ledger_indexes(spec.delegation_enabled, phantom=ph_enabled)
    if journal_binding:
        receipt_fk, _, receipt_unique, _ = journal_constraint_names(journal_binding[0])
        ledger_constraints = {
            **ledger_constraints,
            JOURNAL_RECEIPT_REL: [*ledger_constraints[JOURNAL_RECEIPT_REL], receipt_fk, receipt_unique],
        }
        ledger_indexes = {**ledger_indexes, JOURNAL_RECEIPT_REL: sorted([*ledger_indexes[JOURNAL_RECEIPT_REL], receipt_unique])}
    tinfo = table_info if table_info is not None else infer_default_table_info(spec)
    pcat: PhantomCatalog | None = (
        (phantom_catalog if phantom_catalog is not None else infer_default_phantom_catalog(spec))
        if ph_enabled else None
    )
    coord_key = advisory_lock_key(spec.role_prefix)

    roles_sql, roles_contract = _build_roles_sql(
        spec, roles, installer_role=installer_role, passwords=passwords, pg_major=pg_major,
    )
    owner_grants_sql = _build_owner_grants_sql(spec, roles)
    phantom_owner_grants_sql = (
        render_phantom_owner_grants_sql(spec, roles, pcat, pg_major=pg_major) if pcat is not None else {}
    )
    phantom_s4_sql = render_phantom_s4_hardening_sql(spec, roles, pg_major=pg_major) if ph_enabled else ""

    # Render all routines first so we can compute compiled_sha256 & full routine_meta deterministically!
    all_digests: dict[str, str] = {}
    all_meta: dict[str, dict[str, Any]] = {}

    def merge(digests: dict[str, str]) -> None:
        # W5 (Sol A3): a generated name (binding, reader, verb) must never CREATE OR REPLACE another routine.
        if dup := sorted(all_digests.keys() & digests.keys()):
            raise SpecError(f"duplicate routine signature(s) {dup}: rename the binding, reader or verb")
        all_digests.update(digests)

    kernel_stmts, k_dig = _render_core_decoders_and_kernel(spec, roles, coord_key, meta_out=all_meta)
    merge(k_dig)

    tc_stmts: list[str] = []
    per_reader_stmts: dict[str, list[str]] = {}
    for tkey in sorted(spec.tables.keys()):
        tbl = spec.tables[tkey]
        o_st, r_st, b_dig = _render_binding_routines(spec, tbl, tinfo[tkey], roles, meta_out=all_meta)
        tc_stmts.extend(o_st)
        per_reader_stmts[tkey] = r_st
        merge(b_dig)

    verb_stmts: list[str] = []
    for vname in sorted(spec.verbs.keys()):
        vsig, vstmt, vdig = _render_verb_helper(spec, spec.verbs[vname], tinfo, roles, meta_out=all_meta)
        verb_stmts.append(vstmt)
        merge({vsig: vdig})

    disp_owner, disp_writer, disp_dig = _render_public_dispatchers(spec, roles, coord_key, "", meta_out=all_meta,
                                                                   table_info=tinfo)
    merge(disp_dig)

    ops_stmts, ops_dig = _render_ops_routines(spec, tinfo, roles, coord_key, meta_out=all_meta)
    merge(ops_dig)

    compat_owner, compat_writer, compat_dig = _render_compat_v04_shims(spec, roles, meta_out=all_meta)
    merge(compat_dig)

    deleg = spec.delegation_enabled
    deleg_owner: list[str] = []
    if deleg:
        deleg_owner, deleg_dig = _render_delegation_owner_routines(spec, tinfo, roles, coord_key, meta_out=all_meta)
        merge(deleg_dig)

    ph_stmts: dict[str, list[str]] = {}
    if pcat is not None:
        ph_stmts, ph_dig = render_phantom_routines(
            spec, roles, pcat,
            render_routine_fn=_render_routine_with_meta,
            coord_preamble_sql=_coord_preamble(spec),
            action_grants_revoked_sql=_action_grants_revoked_sql(spec, "v_a.id", "v_a.grant_sha256"),
            meta_out=all_meta,
            pg_major=pg_major,
        )
        merge(ph_dig)

    # Populate exact execute_grantees on kernel & ops routines in all_meta (compiler ground truth!)
    dec_sigs = (
        "pgcage._args_shape(jsonb,text[],text[])", "pgcage._arg_int(jsonb,text,bigint,bigint)",
        "pgcage._arg_id(jsonb,text,text)", "pgcage._arg_text(jsonb,text,integer)",
        "pgcage._arg_enum(jsonb,text,text[])", "pgcage._arg_bool(jsonb,text)",
        "pgcage._arg_uuid(jsonb,text)", "pgcage._arg_fmt(jsonb,text,text,integer)",
        "pgcage._encode_key_part(text,text)",
    )
    dec_grantee_list = sorted({roles.writer_fn, roles.ops_fn, *roles.reader_roles})
    for ds in dec_sigs:
        all_meta[ds]["execute_grantees"] = dec_grantee_list
    norm_grantees = [roles.writer_fn, roles.ops_fn] + ([roles.phantom_fn] if ph_enabled else [])
    all_meta["pgcage._norm_tenant(text)"]["execute_grantees"] = sorted(norm_grantees)
    all_meta["pgcage._verify_grant(text,text[])"]["execute_grantees"] = sorted(norm_grantees)
    all_meta["pgcage._grant_still_active(bytea)"]["execute_grantees"] = [roles.writer_fn]
    all_meta["pgcage._log_transition(bigint,text,text,text,text,text,jsonb)"]["execute_grantees"] = [roles.ops_fn]
    all_meta["pgcage._decode_subject_parts(text)"]["execute_grantees"] = [roles.ops_fn]
    all_meta["pgcage.grant_invariants()"]["execute_grantees"] = [roles.auditor]
    all_meta["pgcage.ledger_invariants()"]["execute_grantees"] = [roles.auditor]
    all_meta["pgcage.queue_metrics_v1()"]["execute_grantees"] = [roles.auditor]
    all_meta["pgcage._lock_and_verify_grant_active(bytea)"]["execute_grantees"] = [roles.ops_fn]
    if journal_binding:
        all_meta["pgcage._journal_contract_check()"]["execute_grantees"] = [roles.ops_fn]
    fence_grantees = {roles.writer_fn}
    if deleg:
        fence_grantees.add(roles.owner)
    if ph_enabled:
        fence_grantees |= {roles.phantom_fn, roles.applier_fn}
    ops_grantees: dict[str, set[str]] = {
        "pgcage._check_env_fence()": fence_grantees,
        "pgcage._expire_subject_holds(text,text,text,timestamp with time zone)": {roles.writer_fn},
        "agent_api.action_status_v1(text,text)": {roles.exec},
        "agent_api.action_status_by_uid_v1(text,uuid)": {roles.exec},
    }
    for login, sigs in roles.login_surface(compat_v04=spec.compat_v04, delegation=deleg).items():
        if login in (roles.exec, roles.auditor):
            continue
        for sg in sigs:
            ops_grantees.setdefault(sg, set()).add(login)
    for sg in ops_dig:
        all_meta[sg]["execute_grantees"] = sorted(ops_grantees.get(sg, set()))

    # Contract Format v2: deterministic compiled_sha256 decoupled from PGCAGE_VERSION (P5-#5 + X2 C4)!
    ir_sha = schema_ir_digest(spec, roles)
    compiled_payload = json.dumps({
        "contract_format": CONTRACT_FORMAT_VERSION,
        "schema_version": ENGINE_SCHEMA_VERSION,
        "spec_sha256": spec.spec_sha256,
        "schema_ir_sha256": ir_sha,
        **({"journal_sql": journal_sql} if journal_sql else {}),
        **({"phantom_catalog": pcat.digest_payload()} if pcat is not None else {}),
        "routine_meta": dict(sorted(all_meta.items())),
    }, sort_keys=True, separators=(",", ":"))
    compiled_sha256 = hashlib.sha256(compiled_payload.encode("utf-8")).hexdigest()

    # Build 03_schema.sql
    min_ver_num = compat.min_server_version_num if compat is not None else 160000
    min_ver_major = min_ver_num // 10000
    s: list[str] = [
        f"-- pgcage {PGCAGE_VERSION} · 03_schema.sql (engine schema v{ENGINE_SCHEMA_VERSION})",
        f"-- spec_sha256={spec.spec_sha256} · compiled_sha256={compiled_sha256}",
        f"-- posture={'admin_only' if external_roles else 'createrole'} · owner_mode={owner_mode}",
        "SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);",
        *(
            ["-- PostgreSQL 15 target: createrole_self_grant does not exist before PostgreSQL 16."]
            if is_pg15
            else ["SELECT pg_catalog.set_config('createrole_self_grant', '', true);"]
        ),
        "SELECT pg_catalog.set_config('lock_timeout', '5s', true);",
        "SELECT pg_catalog.set_config('standard_conforming_strings', 'on', true);",
        "",
        f"-- 1. Preflight (PG {min_ver_major}+, pristine roles & memberships in external-roles mode, target existence)",
        "DO $preflight$",
        "DECLARE v_r text; v_cnt integer; v_db oid; v_rel oid; v_nsp oid; v_bad text;",
        "BEGIN",
        f"  IF pg_catalog.current_setting('server_version_num')::integer < {min_ver_num} THEN",
        f"    RAISE EXCEPTION 'pgcage{' [phantom]' if spec.phantom_enabled else ''} requires PostgreSQL {min_ver_major}+' USING ERRCODE = '0A000';",
        "  END IF;",
        "  IF EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname IN ('pgcage', 'pgcage_api', 'agent_api')) THEN",
        "    RAISE EXCEPTION 'pgcage schemas already exist; use pgcage migrate or pgcage upgrade' USING ERRCODE = '42P06';",
        "  END IF;",
        # W4 (Sol A8): subject framing counts UTF-8 octets and the text decoders' Unicode classes assume UTF-8.
        "  SELECT pg_catalog.pg_encoding_to_char(d.encoding) INTO v_bad FROM pg_catalog.pg_database d",
        "   WHERE d.datname = pg_catalog.current_database();",
        "  IF v_bad IS DISTINCT FROM 'UTF8' THEN",
        "    RAISE EXCEPTION 'DATABASE_ENCODING_NOT_UTF8:%', v_bad USING ERRCODE = '0A000',",
        "      HINT = 'pgcage requires a UTF8 database (subject keys are framed in UTF-8 octets)';",
        "  END IF;",
    ]
    if external_roles:
        all_r_arr = "ARRAY[" + ", ".join(_lit(r) for r in roles.all) + "]::text[]"
        def_r_arr = "ARRAY[" + ", ".join(_lit(r) for r in roles.definers) + "]::text[]"
        rr_r_arr = "ARRAY[" + ", ".join(_lit(r) for r in roles.reader_roles) + "]::text[]" if roles.reader_roles else "ARRAY[]::text[]"
        log_r_arr = "ARRAY[" + ", ".join(_lit(r) for r in (*roles.logins, *roles.phantom_login_roles)) + "]::text[]"
        # W6 (Neon A-02): a login may carry this database's own CONNECT / auditor TEMPORARY ACL (CIS-hardened clusters
        # revoke them from PUBLIC), never CREATE, a grant option, or a TEMPORARY the cage would not otherwise have.
        marker_arr = "ARRAY[" + ", ".join(_lit(r) for r in spec.auth_marker_roles) + "]::text[]"
        s.extend([
            "  SELECT oid INTO v_db FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database();",
            f"  FOREACH v_r IN ARRAY {all_r_arr} LOOP",
            "    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_r AND NOT rolsuper "
            "AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolbypassrls AND NOT rolinherit AND NOT rolreplication) THEN",
            "      RAISE EXCEPTION 'EXTERNAL_ROLE_INVALID:%', v_r USING ERRCODE = '42704';",
            "    END IF;",
            "    SELECT count(*) INTO v_cnt FROM pg_catalog.pg_shdepend sh "
            "JOIN pg_catalog.pg_roles a ON a.oid = sh.refobjid WHERE a.rolname = v_r"
            f" AND NOT (v_r = ANY ({log_r_arr}) AND sh.dbid = 0 AND sh.classid = 'pg_catalog.pg_database'::pg_catalog.regclass"
            " AND sh.objid = v_db AND sh.deptype = 'a');",
            f"    IF (v_cnt > 0 AND NOT ({_lit(owner_mode)} = 'external' AND v_r = ANY ({rr_r_arr})))",
            f"       OR (v_r = ANY ({log_r_arr}) AND (pg_catalog.has_database_privilege(v_r, v_db, 'CREATE')"
            " OR pg_catalog.has_database_privilege(v_r, v_db, 'CONNECT WITH GRANT OPTION')"
            " OR pg_catalog.has_database_privilege(v_r, v_db, 'TEMPORARY WITH GRANT OPTION')"
            f" OR (v_r <> {_lit(roles.auditor)} AND pg_catalog.has_database_privilege(v_r, v_db, 'TEMPORARY')"
            " AND NOT pg_catalog.has_database_privilege('public', v_db, 'TEMPORARY')))) THEN",
            "      RAISE EXCEPTION 'EXTERNAL_ROLE_NOT_PRISTINE:%', v_r USING ERRCODE = '55000';",
            "    END IF;",
            "  END LOOP;",
            f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = ANY ({def_r_arr}) AND rolcanlogin) THEN",
            "    RAISE EXCEPTION 'EXTERNAL_DEFINER_CAN_LOGIN' USING ERRCODE = '55000';",
            "  END IF;",
            f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = ANY ({log_r_arr}) AND NOT rolcanlogin) THEN",
            "    RAISE EXCEPTION 'EXTERNAL_LOGIN_CANNOT_LOGIN' USING ERRCODE = '55000';",
            "  END IF;",
            # Check pg_auth_members: ZERO outbound memberships, ZERO unauthorized inbound edges (Opus B6 / V1 / V3)
            # W6 (Neon A-02): except a login's membership in a verified-inert `[roles].auth_marker_roles` role, with
            # INHERIT, SET and ADMIN all FALSE exactly as `pgcage check` pins it (W10 AB-10).
            f"  SELECT r.rolname INTO v_bad FROM pg_catalog.pg_auth_members m "
            f"JOIN pg_catalog.pg_roles r ON r.oid = m.member WHERE r.rolname = ANY ({all_r_arr})"
            + (
                f" AND NOT (r.rolname = {_lit(roles.phantom_reaper_role)} AND NOT m.admin_option "
                "AND m.inherit_option AND NOT m.set_option AND EXISTS ("
                "SELECT 1 FROM pg_catalog.pg_roles g WHERE g.oid = m.roleid "
                "AND g.rolname IN ('pg_signal_backend', 'pg_read_all_stats')))"
                if (ph_enabled and roles.phantom_reaper) else ""
            )
            + (f" AND NOT (r.rolname = ANY ({log_r_arr}) AND NOT m.admin_option AND NOT m.inherit_option"
               " AND NOT m.set_option AND EXISTS ("
               "SELECT 1 FROM pg_catalog.pg_roles g WHERE g.oid = m.roleid"
               f" AND g.rolname = ANY ({marker_arr}) AND NOT g.rolsuper AND NOT g.rolcreaterole AND NOT g.rolcreatedb"
               " AND NOT g.rolbypassrls AND NOT g.rolreplication AND NOT g.rolcanlogin"
               " AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members gm WHERE gm.member = g.oid)"
               " AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_shdepend gs WHERE gs.refobjid = g.oid)))"
               if spec.auth_marker_roles else "")
            + " LIMIT 1;",
            "  IF v_bad IS NOT NULL THEN",
            "    RAISE EXCEPTION 'EXTERNAL_ROLE_OUTBOUND_MEMBERSHIP:%', v_bad USING ERRCODE = '55000';",
            "  END IF;",
            f"  SELECT r.rolname INTO v_bad FROM pg_catalog.pg_auth_members m "
            f"JOIN pg_catalog.pg_roles r ON r.oid = m.roleid "
            f"JOIN pg_catalog.pg_roles mem ON mem.oid = m.member "
            f"WHERE r.rolname = ANY ({all_r_arr}) "
            f"AND (m.inherit_option OR m.set_option OR ("
            f"mem.rolname <> current_user AND NOT mem.rolsuper"
            + (
                f" AND NOT (mem.rolname = {_lit(role_creator)} AND mem.rolcreaterole AND m.admin_option)"
                if role_creator else ""
            )
            + ")) LIMIT 1;",
            "  IF v_bad IS NOT NULL THEN",
            "    RAISE EXCEPTION 'EXTERNAL_ROLE_INBOUND_MEMBERSHIP:%', v_bad USING ERRCODE = '55000';",
            "  END IF;",
        ])
        # W4 (Sol A14): externally managed logins must already satisfy the spec's `[roles.limits]` (the managed path
        # clamps CONNECTION LIMIT and pins VALID UNTIL itself; here the cage only verifies, never writes credentials).
        s.extend(render_role_limit_checks(spec, roles, "EXTERNAL_ROLE_LIMIT"))
        # For owner_mode='external', verify EVERY reader role has ONLY its exact bound-table grants (Opus B6 / V4!)
        if owner_mode == "external":
            s.extend(render_external_reader_preflight(spec, roles, spec.tables))
    # W2 managed-cloud preflights (both postures)
    s.extend(render_managed_cloud_preflights(spec, roles, spec.tables, spec.projectors))
    s.extend(render_projector_owner_code_check(spec))
    # Installer must be able to SET to every owner it switches to (bound-table owners in set_role mode, the journal
    # owner always). With ADMIN OPTION but no SET edge, acquire a transient SET edge (revoked at finalize).
    set_targets = sorted(
        ({t.owner for t in spec.tables.values()} if owner_mode == "set_role" else set())
        | (ph_owners if owner_mode == "set_role" else set())
        | ({journal_binding[1].owner} if journal_binding else set())
    )
    if set_targets:
        tgt_arr = "ARRAY[" + ", ".join(_lit(r) for r in set_targets) + "]::text[]"
        if is_pg15:
            s.extend([
                f"  FOREACH v_r IN ARRAY {tgt_arr} LOOP",
                "    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_r) THEN",
                "      RAISE EXCEPTION 'MISSING_OWNER_ROLE:%', v_r USING ERRCODE = '42704';",
                "    END IF;",
                "    IF NOT pg_catalog.pg_has_role(current_user, v_r, 'MEMBER') THEN",
                "      RAISE EXCEPTION 'INSTALLER_CANNOT_SET_OWNER:%', v_r USING ERRCODE = '42501',",
                "        HINT = 'grant the installer membership on this owner role (or run as superuser on PostgreSQL 15)';",
                "    END IF;",
                "  END LOOP;",
            ])
        else:
            s.extend([
                "  PERFORM pg_catalog.set_config('pgcage.transient_owner_set', '[]', true);",
                f"  FOREACH v_r IN ARRAY {tgt_arr} LOOP",
                "    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_r) THEN",
                "      RAISE EXCEPTION 'MISSING_OWNER_ROLE:%', v_r USING ERRCODE = '42704';",
                "    END IF;",
                "    IF NOT pg_catalog.pg_has_role(current_user, v_r, 'SET') THEN",
                "      IF pg_catalog.pg_has_role(current_user, v_r, 'MEMBER WITH ADMIN OPTION') THEN",
                "        EXECUTE pg_catalog.format('GRANT %I TO CURRENT_USER WITH INHERIT FALSE, SET TRUE GRANTED BY CURRENT_USER', v_r);",
                "        PERFORM pg_catalog.set_config('pgcage.transient_owner_set',",
                "          (pg_catalog.current_setting('pgcage.transient_owner_set')::pg_catalog.jsonb || pg_catalog.to_jsonb(v_r))::pg_catalog.text, true);",
                "      ELSE",
                "        RAISE EXCEPTION 'INSTALLER_CANNOT_SET_OWNER:%', v_r USING ERRCODE = '42501',",
                "          HINT = 'grant the installer SET (or ADMIN OPTION) on this owner role, or use --owner-mode external';",
                "      END IF;",
                "    END IF;",
                "  END LOOP;",
            ])
        if journal_binding and not is_pg15:
            # W4 (Fable F-C1 / Neon A-04): the journal schema's owner (resolved from the catalog; never the built-in
            # pg_database_owner, whose membership cannot be granted) issues the cage owner's USAGE grant/revoke: take a
            # transient SET edge through ADMIN OPTION too, revoked with the others at finalize.
            s.extend([
                "  SELECT pg_catalog.pg_get_userbyid(n.nspowner) INTO v_r FROM pg_catalog.pg_namespace n",
                f"   WHERE n.nspname = {_lit(journal_binding[1].schema)};",
                "  IF v_r IS NOT NULL AND v_r <> 'pg_database_owner'",
                "     AND NOT pg_catalog.pg_has_role(current_user, v_r, 'SET')",
                "     AND pg_catalog.pg_has_role(current_user, v_r, 'MEMBER WITH ADMIN OPTION') THEN",
                "    EXECUTE pg_catalog.format('GRANT %I TO CURRENT_USER WITH INHERIT FALSE, SET TRUE GRANTED BY CURRENT_USER', v_r);",
                "    PERFORM pg_catalog.set_config('pgcage.transient_owner_set',",
                "      (pg_catalog.current_setting('pgcage.transient_owner_set')::pg_catalog.jsonb || pg_catalog.to_jsonb(v_r))::pg_catalog.text, true);",
                "  END IF;",
            ])
    s.append("END $preflight$;")
    s.append("")

    # Transient SET edges on definers (PG 16+ ADMIN-only installer; PG 15 has no WITH INHERIT/SET/GRANTED BY)
    if not is_pg15:
        s.append(render_transient_set_edges(_role_list_sql(roles.definers)))
    s.append(f"CREATE SCHEMA pgcage AUTHORIZATION {_q(roles.owner)};")
    s.append(f"CREATE SCHEMA pgcage_api AUTHORIZATION {_q(roles.owner)};")
    s.append(f"CREATE SCHEMA agent_api AUTHORIZATION {_q(roles.owner)};")
    s.append("")

    # 2. Ledger tables (owned by _owner)
    s.append(f"SET LOCAL ROLE {_q(roles.owner)};")
    s.append("REVOKE ALL ON SCHEMA pgcage, pgcage_api, agent_api FROM PUBLIC;")
    s.extend([
        "CREATE TABLE pgcage.kinds (kind text PRIMARY KEY);",
        "CREATE TABLE pgcage.action_states (status text PRIMARY KEY, reserves boolean NOT NULL, terminal boolean NOT NULL);",
        "CREATE TABLE pgcage.transitions ("
        "  kind text NOT NULL REFERENCES pgcage.kinds(kind),"
        "  from_status text NOT NULL REFERENCES pgcage.action_states(status),"
        "  to_status text NOT NULL REFERENCES pgcage.action_states(status),"
        "  actor_kind text NOT NULL CHECK (actor_kind IN ('approver','reconciler','worker','sweeper')),"
        "  PRIMARY KEY (kind, from_status, to_status));",
        "CREATE TABLE pgcage.pools ("
        "  pool text PRIMARY KEY CHECK (pool ~ '^[a-z][a-z0-9_]{0,39}$'),"
        "  kind text NOT NULL REFERENCES pgcage.kinds(kind),"
        "  unit text NOT NULL CHECK (unit ~ '^[a-z][a-z0-9_]{0,15}$'),"
        "  window_seconds integer CHECK (window_seconds IN (3600, 86400, 604800, 2592000)),"
        "  cap_units bigint NOT NULL CHECK (cap_units >= 0),"
        "  cap_count integer NOT NULL CHECK (cap_count > 0),"
        "  created_rev integer NOT NULL,"
        "  retired_rev integer);",
        "CREATE TABLE pgcage.bound_tables ("
        "  table_key text PRIMARY KEY,"
        "  schema_name text NOT NULL,"
        "  table_name text NOT NULL,"
        "  owner_role text NOT NULL,"
        "  reader_role text NOT NULL,"
        "  tenant_column text,"
        "  key_columns text[] NOT NULL,"
        "  key_types text[] NOT NULL,"
        "  contract_columns jsonb NOT NULL,"
        "  owner_grant_mode text NOT NULL CHECK (owner_grant_mode IN ('set_role', 'external')),"
        "  bound_rev integer NOT NULL,"
        "  unbound_rev integer);",
        "CREATE TABLE pgcage.verbs ("
        "  verb text PRIMARY KEY CHECK (verb ~ '^[a-z][a-z0-9_]{0,39}$'),"
        "  kind text NOT NULL REFERENCES pgcage.kinds(kind),"
        "  pool text NOT NULL REFERENCES pgcage.pools(pool),"
        "  table_key text REFERENCES pgcage.bound_tables(table_key),"
        "  balance_id text,"
        "  subject_mode text NOT NULL CHECK (subject_mode IN ('table_key','arg','none')),"
        "  subject_arg text,"
        "  amount_arg text,"
        "  auto_mode text NOT NULL CHECK (auto_mode IN ('auto','human','threshold')),"
        "  auto_max_units bigint NOT NULL DEFAULT 0 CHECK (auto_max_units >= 0),"
        "  max_single_units bigint NOT NULL DEFAULT 1 CHECK (max_single_units >= 0),"
        "  max_attempts integer NOT NULL DEFAULT 3 CHECK (max_attempts > 0),"
        "  ttl_seconds integer NOT NULL DEFAULT 900 CHECK (ttl_seconds BETWEEN 60 AND 86400),"
        "  requires_projection boolean NOT NULL DEFAULT false,"
        "  created_rev integer NOT NULL,"
        "  retired_rev integer);",
        "CREATE TABLE pgcage.verb_blocks ("
        "  verb text NOT NULL REFERENCES pgcage.verbs(verb),"
        "  hold_verb text NOT NULL REFERENCES pgcage.verbs(verb),"
        "  PRIMARY KEY (verb, hold_verb));",
        "CREATE TABLE pgcage.readers ("
        "  reader text PRIMARY KEY,"
        "  table_key text NOT NULL REFERENCES pgcage.bound_tables(table_key),"
        "  mode text NOT NULL CHECK (mode IN ('get','list')),"
        "  max_limit integer NOT NULL DEFAULT 50,"
        "  created_rev integer NOT NULL,"
        "  retired_rev integer);",
        "CREATE TABLE pgcage.projectors ("
        "  role_name text NOT NULL,"
        "  binding text NOT NULL REFERENCES pgcage.bound_tables(table_key),"
        "  PRIMARY KEY (role_name, binding));",
        "CREATE TABLE pgcage.spec_revisions ("
        "  rev integer PRIMARY KEY,"
        "  spec_sha256 bytea NOT NULL,"
        "  compiled_sha256 bytea NOT NULL,"
        "  engine_version text NOT NULL,"
        "  spec jsonb NOT NULL,"
        "  plan_summary jsonb NOT NULL DEFAULT '{}'::jsonb,"
        "  applied_by text NOT NULL,"
        "  applied_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp());",
        "CREATE TABLE pgcage.tenant_controls ("
        "  tenant_id text COLLATE \"C\" PRIMARY KEY CHECK (tenant_id <> '' AND pg_catalog.octet_length(tenant_id) <= 256));",
        "CREATE TABLE pgcage.tenant_limits ("
        "  tenant_id text COLLATE \"C\" NOT NULL,"
        "  pool text NOT NULL REFERENCES pgcage.pools(pool),"
        "  cap_units bigint CHECK (cap_units >= 0),"
        "  cap_count integer CHECK (cap_count >= 0),"
        "  paused boolean NOT NULL DEFAULT false,"
        "  PRIMARY KEY (tenant_id, pool));",
        "CREATE TABLE pgcage.grants ("
        "  token_sha256 bytea PRIMARY KEY CHECK (pg_catalog.octet_length(token_sha256) = 32),"
        "  tenant_id text COLLATE \"C\","
        "  actor text NOT NULL,"
        "  on_behalf_of text,"
        "  scopes text[] NOT NULL,"
        "  pool_caps jsonb,"
        "  minted_by text NOT NULL,"
        "  minted_label text,"
        "  minted_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),"
        "  expires_at timestamptz NOT NULL,"
        + ("  revoked_at timestamptz," + "".join(DELEGATION_GRANT_COLUMNS_DDL)[:-1] + ");" if deleg else
           "  revoked_at timestamptz);"),
        *([DELEGATION_LINEAGE_TABLE_DDL] if deleg else []),
        "CREATE TABLE pgcage.actions ("
        "  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
        "  action_uid uuid NOT NULL UNIQUE,"
        "  tenant_id text COLLATE \"C\" NOT NULL,"
        "  operation_id text COLLATE \"C\" NOT NULL,"
        "  verb text NOT NULL REFERENCES pgcage.verbs(verb),"
        "  pool text NOT NULL REFERENCES pgcage.pools(pool),"
        "  binding text REFERENCES pgcage.bound_tables(table_key),"
        "  balance_id text,"
        "  subject_key text COLLATE \"C\" CHECK (subject_key IS NULL OR (subject_key <> '' AND pg_catalog.octet_length(subject_key) <= 1100)),"
        "  amount bigint NOT NULL DEFAULT 0 CHECK (amount >= 0),"
        "  args jsonb NOT NULL,"
        "  args_sha256 bytea NOT NULL CHECK (pg_catalog.octet_length(args_sha256) = 32),"
        "  status text NOT NULL REFERENCES pgcage.action_states(status),"
        "  grant_sha256 bytea NOT NULL REFERENCES pgcage.grants(token_sha256),"
        "  requested_by text NOT NULL,"
        "  on_behalf_of text,"
        "  approved_by text,"
        "  external_ref text,"
        "  error_message text,"
        "  claim_generation integer NOT NULL DEFAULT 0,"
        "  attempts integer NOT NULL DEFAULT 0,"
        "  claimed_until timestamptz,"
        "  provider_idem_key text,"
        "  dispatch_uncertain boolean NOT NULL DEFAULT false,"
        "  projection_confirmed boolean NOT NULL DEFAULT true,"
        "  spec_rev integer NOT NULL,"
        "  expires_at timestamptz NOT NULL,"
        "  executed_at timestamptz,"
        "  created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),"
        "  updated_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),"
        + (render_phantom_actions_columns_ddl() if ph_enabled else "")
        + "  UNIQUE (tenant_id, operation_id),"
        "  CONSTRAINT actions_executed_at_check CHECK ((status = 'EXECUTED') = (executed_at IS NOT NULL)));",
        "CREATE TABLE pgcage.projection_receipts ("
        "  action_uid uuid PRIMARY KEY REFERENCES pgcage.actions(action_uid),"
        "  tenant_id text COLLATE \"C\" NOT NULL,"
        f"  binding text{receipt_text_collation} NOT NULL REFERENCES pgcage.bound_tables(table_key),"
        "  subject_key text COLLATE \"C\" NOT NULL,"
        "  amount bigint NOT NULL,"
        "  claim_generation integer NOT NULL,"
        f"  provider_ref text{receipt_text_collation} NOT NULL,"
        "  projected_by text NOT NULL,"
        "  projected_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp());",
        "CREATE TABLE pgcage.action_events ("
        "  action_id bigint NOT NULL REFERENCES pgcage.actions(id),"
        "  seq integer NOT NULL,"
        "  from_status text REFERENCES pgcage.action_states(status),"
        "  to_status text NOT NULL REFERENCES pgcage.action_states(status),"
        "  actor text NOT NULL,"
        "  at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),"
        "  detail jsonb NOT NULL DEFAULT '{}'::jsonb,"
        "  PRIMARY KEY (action_id, seq));",
        "CREATE TABLE pgcage.admin_events ("
        "  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
        "  op text NOT NULL,"
        "  actor text NOT NULL,"
        "  tenant_id text,"
        "  target text,"
        "  detail jsonb NOT NULL DEFAULT '{}'::jsonb,"
        "  at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp());",
        "CREATE TABLE pgcage.install_meta ("
        "  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),"
        "  pgcage_version text NOT NULL,"
        "  schema_version integer NOT NULL,"
        "  role_prefix text NOT NULL,"
        "  tenancy text NOT NULL,"
        "  tenant_type text NOT NULL,"
        "  compat_v04 boolean NOT NULL,"
        "  roles_managed boolean NOT NULL,"
        "  owner_mode text NOT NULL,"
        "  installer text NOT NULL,"
        "  coord_lock_key bigint NOT NULL,"
        "  allow_global_approver boolean NOT NULL,"
        "  require_on_behalf_of boolean NOT NULL,"
        "  upgraded_from_v04 boolean NOT NULL DEFAULT false,"
        "  role_creator text,"
        "  installation_id uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),"
        "  cluster_system_id bigint NOT NULL,"
        "  database_oid oid NOT NULL,"
        "  database_name text NOT NULL,"
        "  timeline_id integer NOT NULL,"
        "  installed_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp());",
        # W2 Fork 2A: private coordination relation (zero columns, zero rows; LOCK TABLE target only).
        "CREATE TABLE pgcage.coord_lock ();",
        # W4: PgBouncer-proof per-verb claim fairness cursor (claim_v1).
        CLAIM_CURSORS_TABLE_DDL,
        *render_ledger_index_ddl(delegation=deleg),
    ])

    # Seed policy tables
    s.append("INSERT INTO pgcage.kinds (kind) VALUES ('outbox'), ('hold');")
    for st_name, resv, term in ACTION_STATES_V5:
        s.append(f"INSERT INTO pgcage.action_states (status, reserves, terminal) VALUES ({_lit(st_name)}, {_lit(resv)}, {_lit(term)});")
    for k, f_st, t_st, ak in TRANSITIONS_V5:
        s.append(f"INSERT INTO pgcage.transitions (kind, from_status, to_status, actor_kind) VALUES ({_lit(k)}, {_lit(f_st)}, {_lit(t_st)}, {_lit(ak)});")
    for pname, p in sorted(spec.pools.items()):
        s.append(
            f"INSERT INTO pgcage.pools (pool, kind, unit, window_seconds, cap_units, cap_count, created_rev) "
            f"VALUES ({_lit(pname)}, {_lit(p.kind)}, {_lit(p.unit)}, {_lit(p.window_seconds)}, {p.cap_units}, {p.cap_count}, {spec_rev});"
        )
    for tkey, tbl in sorted(spec.tables.items()):
        kt_list = [tinfo[tkey].col_types[c] for c in tbl.key_columns]
        s.append(
            f"INSERT INTO pgcage.bound_tables (table_key, schema_name, table_name, owner_role, reader_role, "
            f"tenant_column, key_columns, key_types, contract_columns, owner_grant_mode, bound_rev) "
            f"VALUES ({_lit(tkey)}, {_lit(tbl.schema)}, {_lit(tbl.table)}, {_lit(tbl.owner)}, "
            f"{_lit(roles.reader_role(tkey))}, {_lit(tbl.tenant_column)}, "
            f"{_lit(list(tbl.key_columns))}::text[], {_lit(kt_list)}::text[], "
            f"{_lit(json.dumps(dict(sorted(tbl.columns.items())), sort_keys=True))}::jsonb, {_lit(owner_mode)}, {spec_rev});"
        )
    for vname, v in sorted(spec.verbs.items()):
        s.append(
            f"INSERT INTO pgcage.verbs (verb, kind, pool, table_key, balance_id, subject_mode, subject_arg, amount_arg, "
            f"auto_mode, auto_max_units, max_single_units, max_attempts, ttl_seconds, requires_projection, created_rev) "
            f"VALUES ({_lit(vname)}, {_lit(v.kind)}, {_lit(v.pool)}, {_lit(v.table_key)}, {_lit(v.balance_id)}, "
            f"{_lit(v.subject_mode)}, {_lit(v.subject_arg)}, {_lit(v.amount_arg)}, {_lit(v.approval_mode)}, "
            f"{v.auto_max}, {v.max_single}, {v.max_attempts}, {v.ttl_seconds}, {_lit(v.requires_projection)}, {spec_rev});"
        )
    for vname, v in sorted(spec.verbs.items()):
        for hb in sorted(v.blocked_by):
            s.append(f"INSERT INTO pgcage.verb_blocks (verb, hold_verb) VALUES ({_lit(vname)}, {_lit(hb)});")
    for rname, r in sorted(spec.all_readers.items()):
        s.append(
            f"INSERT INTO pgcage.readers (reader, table_key, mode, max_limit, created_rev) "
            f"VALUES ({_lit(rname)}, {_lit(r.table_key)}, {_lit(r.mode)}, {r.max_limit}, {spec_rev});"
        )
    for prole, pspec in sorted(spec.projectors.items()):
        for bk in pspec.bindings:
            s.append(f"INSERT INTO pgcage.projectors (role_name, binding) VALUES ({_lit(prole)}, {_lit(bk)});")
    s.append(
        f"INSERT INTO pgcage.install_meta (pgcage_version, schema_version, role_prefix, tenancy, tenant_type, "
        f"compat_v04, roles_managed, owner_mode, installer, coord_lock_key, allow_global_approver, require_on_behalf_of, "
        f"upgraded_from_v04, role_creator, cluster_system_id, database_oid, database_name, timeline_id) "
        f"VALUES ({_lit(PGCAGE_VERSION)}, {ENGINE_SCHEMA_VERSION}, {_lit(spec.role_prefix)}, {_lit(spec.tenancy)}, "
        f"{_lit(spec.tenant_type)}, {_lit(spec.compat_v04)}, {_lit(not external_roles)}, {_lit(owner_mode)}, "
        f"session_user::pg_catalog.text, {coord_key}::bigint, {_lit(spec.allow_global_approver)}, {_lit(spec.require_on_behalf_of)}, "
        f"false, {_lit(role_creator)}, "
        f"(SELECT system_identifier FROM pg_catalog.pg_control_system()), "
        f"(SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database()), "
        f"pg_catalog.current_database(), "
        f"(CASE WHEN pg_catalog.pg_is_in_recovery() THEN (SELECT timeline_id FROM pg_catalog.pg_control_checkpoint()) "
        f"ELSE ('x' || pg_catalog.substr(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_lsn()), 1, 8))::pg_catalog.bit(32)::pg_catalog.int4 END));"
    )
    s.append(
        f"INSERT INTO pgcage.spec_revisions (rev, spec_sha256, compiled_sha256, engine_version, spec, plan_summary, applied_by) "
        f"VALUES ({spec_rev}, pg_catalog.decode({_lit(spec.spec_sha256)}, 'hex'), pg_catalog.decode({_lit(compiled_sha256)}, 'hex'), "
        f"{_lit(PGCAGE_VERSION)}, {_lit(spec.canonical_json())}::jsonb, "
        f"pg_catalog.jsonb_build_object('op', 'install'), session_user::pg_catalog.text);"
    )
    if spec.tenancy == "single":
        s.append(f"INSERT INTO pgcage.tenant_controls (tenant_id) VALUES ({_lit(SINGLE_TENANT_SENTINEL)});")
    outbox_verbs = sorted(n for n, v in spec.verbs.items() if v.kind == "outbox")
    if outbox_verbs:
        # Pre-seeded cursor rows: claim_v1 then only ever UPDATEs (wait-free, SKIP LOCKED) and never INSERTs.
        s.append("INSERT INTO pgcage.claim_cursors (verb, last_id) VALUES "
                 + ", ".join(f"({_lit(n)}, 0)" for n in outbox_verbs) + ";")

    # Revoke PUBLIC & grant column-level least-privilege ledger ACLs (Sol S04)
    if pcat is not None:
        s.extend(render_phantom_tables_ddl(spec, roles, pcat))
    s.append("REVOKE ALL ON ALL TABLES IN SCHEMA pgcage FROM PUBLIC;")
    s.append("REVOKE ALL ON ALL SEQUENCES IN SCHEMA pgcage FROM PUBLIC;")
    for tbl_name, role_shapes in roles.ledger_acl_shape(
        delegation=deleg,
        phantom=ph_enabled,
        allow_sync_switchover=(spec.failover_policy == "allow_sync_switchover"),
    ).items():
        for rname, shp in role_shapes.items():
            if shp["table"]:
                s.append(f"GRANT {', '.join(sorted(shp['table']))} ON {tbl_name} TO {_q(rname)};")
            for priv, cols in sorted(shp["columns"].items()):
                cols_sql = ", ".join(_q(c) for c in sorted(cols))
                s.append(f"GRANT {priv} ({cols_sql}) ON {tbl_name} TO {_q(rname)};")
    s.append(f"GRANT USAGE, SELECT ON SEQUENCE pgcage.actions_id_seq TO {_q(roles.writer_fn)};")
    s.append(f"GRANT USAGE, SELECT ON SEQUENCE pgcage.admin_events_id_seq TO {_q(roles.ops_fn)};")
    if ph_enabled:
        s.append(f"GRANT USAGE, SELECT, UPDATE ON SEQUENCE pgcage.phantom_refuse_seq TO {_q(roles.phantom_fn)};")
    for tbl_name in sorted(V5_AUDITOR_READ_TABLES):
        s.append(f"GRANT SELECT ON {tbl_name} TO {_q(roles.auditor)};")
    if ph_enabled:
        for tbl_name in sorted(V5_PHANTOM_AUDITOR_READ_TABLES):
            s.append(f"GRANT SELECT ON {tbl_name} TO {_q(roles.auditor)};")

    # Schema USAGE grants (install-time CREATE revoked at finalize!)
    s.append(f"GRANT USAGE ON SCHEMA pgcage TO {_q(roles.writer_fn)}, {_q(roles.ops_fn)}, {_q(roles.auditor)};")
    if roles.reader_roles:
        rr_idents = ", ".join(_q(r) for r in roles.reader_roles)
        # Readers keep pgcage USAGE (they call the shared decoders / _tc_<binding>); agent_api USAGE + CREATE is
        # install-time only (W2 Fork 1: revoked at finalize, so a reader can never ALTER/GRANT its routines by name).
        s.append(f"GRANT USAGE ON SCHEMA pgcage TO {rr_idents};")
        s.append(f"GRANT USAGE, CREATE ON SCHEMA agent_api TO {rr_idents};")
    if ph_enabled:
        ph_pgcage_creators = [roles.phantom_fn, roles.applier_fn, *roles.phantom_replay_roles]
        s.append(f"GRANT USAGE, CREATE ON SCHEMA pgcage TO {', '.join(_q(r) for r in ph_pgcage_creators)};")
        ph_api_creators = [roles.phantom_fn, roles.applier_fn] + ([roles.phantom_reaper_role] if roles.phantom_reaper else [])
        s.append(f"GRANT USAGE, CREATE ON SCHEMA pgcage_api TO {', '.join(_q(r) for r in ph_api_creators)};")
        s.append(f"GRANT USAGE ON SCHEMA pgcage_api TO {_q(roles.auditor)};")
        if roles.phantom_reaper:
            s.append(f"GRANT USAGE ON SCHEMA pgcage TO {_q(roles.phantom_reaper_role)};")
    s.append(f"GRANT USAGE, CREATE ON SCHEMA pgcage TO {_q(roles.writer_fn)}, {_q(roles.ops_fn)};")
    s.append(f"GRANT USAGE, CREATE ON SCHEMA pgcage_api TO {_q(roles.writer_fn)}, {_q(roles.ops_fn)};")
    s.append(f"GRANT USAGE, CREATE ON SCHEMA agent_api TO {_q(roles.ops_fn)};")
    api_logins_sql = ", ".join(_q(r) for r in (*roles.api_logins, *roles.projectors))
    s.append(f"GRANT USAGE ON SCHEMA pgcage_api TO {api_logins_sql};")
    s.append(f"GRANT USAGE ON SCHEMA agent_api TO {_q(roles.exec)};")
    if roles.reader_roles:
        # writer_fn (`_v_<verb>`) and ops_fn (`_recheck_verb_row`) call agent_api._row_<binding>.
        s.append(f"GRANT USAGE ON SCHEMA agent_api TO {_q(roles.writer_fn)};")

    # Lock-pinnable invariant views (owned by _owner; SELECT granted ONLY to _auditor — Sol R1)
    s.extend(render_v5_invariant_views_sql(spec, roles))
    # Owner kernel + decoders + _tc_<binding>
    s.extend(kernel_stmts)
    s.extend(tc_stmts)
    # Lock down owner routines
    s.append("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA pgcage FROM PUBLIC;")
    dec_grantees = ", ".join(_q(r) for r in (roles.writer_fn, roles.ops_fn, *roles.reader_roles))
    s.append(f"GRANT EXECUTE ON FUNCTION {', '.join(dec_sigs)} TO {dec_grantees};")
    norm_grant_sql = ", ".join(_q(r) for r in ([roles.writer_fn, roles.ops_fn] + ([roles.phantom_fn] if ph_enabled else [])))
    s.append(f"GRANT EXECUTE ON FUNCTION pgcage._norm_tenant(text) TO {norm_grant_sql};")
    s.append(f"GRANT EXECUTE ON FUNCTION pgcage._verify_grant(text,text[]) TO {norm_grant_sql};")
    s.append(f"GRANT EXECUTE ON FUNCTION pgcage._grant_still_active(bytea) TO {_q(roles.writer_fn)};")
    s.append(f"GRANT EXECUTE ON FUNCTION pgcage._log_transition(bigint,text,text,text,text,text,jsonb) TO {_q(roles.ops_fn)};")
    s.append(f"GRANT EXECUTE ON FUNCTION pgcage._decode_subject_parts(text) TO {_q(roles.ops_fn)};")
    s.append(f"GRANT EXECUTE ON FUNCTION pgcage.grant_invariants(), pgcage.ledger_invariants(), pgcage.queue_metrics_v1() TO {_q(roles.auditor)};")
    s.append(f"GRANT EXECUTE ON FUNCTION pgcage._lock_and_verify_grant_active(bytea) TO {_q(roles.ops_fn)};")
    if journal_binding:
        s.append(f"GRANT EXECUTE ON FUNCTION pgcage._journal_contract_check() TO {_q(roles.ops_fn)};")
    # W4 (Fable F2): commit-time re-verification of every approver/reconciler decision's grant.
    s.extend(render_deciding_grant_trigger_sql())
    s.extend(render_receipt_durability_trigger_sql())
    if ph_enabled:
        s.extend(ph_stmts["owner"])
    s.append("RESET ROLE;")
    s.append("")

    s.extend(journal_sql)

    # 3. Target grants (inline in set_role mode; pre-applied and verified in external mode)
    if owner_mode == "set_role" and owner_grants_sql:
        s.append("-- 3. Target table column SELECT & RLS policy (set_role mode)")
        for owner_role, og_sql in sorted(owner_grants_sql.items()):
            s.append(f"SET LOCAL ROLE {_q(owner_role)};")
            s.append(og_sql.strip())
            s.append("RESET ROLE;")
        # W2 Sol-A15: when a bound table's schema is owned by a different role than the table owner,
        # `GRANT USAGE ON SCHEMA` under `tbl.owner` silently emits a WARNING and grants nothing.
        # Fall back to the schema owner (nspowner) and fail closed if the reader still lacks USAGE.
        su_checks: list[str] = []
        for tkey, tbl in sorted(spec.tables.items()):
            rrole = roles.reader_role(tkey)
            su_checks.append(
                f"  IF NOT pg_catalog.has_schema_privilege({_lit(rrole)}, {_lit(tbl.schema)}, 'USAGE') THEN\n"
                f"    SELECT pg_catalog.pg_get_userbyid(n.nspowner) INTO v_sowner\n"
                f"      FROM pg_catalog.pg_namespace n WHERE n.nspname = {_lit(tbl.schema)};\n"
                f"    IF v_sowner IS NOT NULL THEN\n"
                + _as_schema_owner(f"GRANT USAGE ON SCHEMA {_q(tbl.schema)} TO {_q(rrole)}", "      ")
                + f"    END IF;\n"
                f"    IF NOT pg_catalog.has_schema_privilege({_lit(rrole)}, {_lit(tbl.schema)}, 'USAGE') THEN\n"
                f"      RAISE EXCEPTION 'MISSING_OWNER_GRANTS:%:%:USAGE', {_lit(rrole)}, {_lit(tkey)} USING ERRCODE = '42501';\n"
                f"    END IF;\n"
                f"  END IF;"
            )
        s.append(f"DO $sr_usage$\nDECLARE v_sowner text; v_temp boolean;\nBEGIN\n{chr(10).join(su_checks)}\nEND $sr_usage$;")
        s.append("")
    elif owner_mode == "external" and spec.tables:
        s.append("-- 3. External owner-grant verification (exact column-scoped SELECT, fail closed — Sol B03/R2)")
        s.append(render_external_owner_grant_check(spec, roles, spec.tables, "ext_og"))
        s.append("")
    if spec.tables:
        s.append(render_bound_table_rls_policy_check(spec, roles, spec.tables, "rls_pol"))
        s.append("")

    # 4. Per-binding isolated reader routines (owned by each binding's dedicated reader role!)
    for tkey in sorted(spec.tables.keys()):
        rrole = roles.reader_role(tkey)
        s.append(f"SET LOCAL ROLE {_q(rrole)};")
        s.extend(per_reader_stmts[tkey])
        s.append("RESET ROLE;")

    # 5. Public agent read dispatchers (owned by _owner, ZERO app-table ACLs)
    s.append(f"SET LOCAL ROLE {_q(roles.owner)};")
    s.extend(disp_owner)
    s.extend(compat_owner)
    exec_agent_sigs = ["agent_api.get_v1(text,text,jsonb)", "agent_api.list_v1(text,text,jsonb)", "agent_api.describe_v1(text)"]
    if spec.compat_v04 and "orders" in spec.tables:
        exec_agent_sigs.extend(["agent_api.get_order(text,bigint)", "agent_api.list_orders(text,integer)"])
    s.append(f"REVOKE ALL ON FUNCTION {', '.join(exec_agent_sigs)} FROM PUBLIC;")
    s.append(f"GRANT EXECUTE ON FUNCTION {', '.join(exec_agent_sigs)} TO {_q(roles.exec)};")
    if deleg:
        s.append("-- 5b. [delegation] owner-owned delegation kernel + exec-facing delegate/list/revoke_subtree")
        s.extend(deleg_owner)
        deleg_sigs = sorted(sig for sig in all_meta if sig.startswith(("pgcage._deleg_", "pgcage._revoke_subtree"))
                            or sig in (V5_SIG_DELEGATE, V5_SIG_LIST_DELEGATIONS, V5_SIG_REVOKE_SUBTREE))
        s.append(f"REVOKE ALL ON FUNCTION {', '.join(deleg_sigs)} FROM PUBLIC;")
        for dsig in deleg_sigs:
            if all_meta[dsig]["execute_grantees"]:
                s.append(f"GRANT EXECUTE ON FUNCTION {dsig} TO {', '.join(_q(r) for r in all_meta[dsig]['execute_grantees'])};")
        s.extend(render_delegated_grant_trigger_sql())
    s.append("RESET ROLE;")

    # 6. Writer verb helpers & submit_v1 (owned by _writer_fn, ZERO app-table ACLs)
    s.append(f"SET LOCAL ROLE {_q(roles.writer_fn)};")
    s.extend(verb_stmts)
    s.extend(disp_writer)
    s.extend(compat_writer)
    for vname in sorted(spec.verbs.keys()):
        s.append(f"REVOKE ALL ON FUNCTION pgcage._v_{vname}(bytea,text,text,text,jsonb,text,jsonb,jsonb) FROM PUBLIC;")
    writer_pub_sigs = ["pgcage_api.submit_v1(text,text,text,jsonb)"]
    if spec.compat_v04 and "orders" in spec.tables:
        writer_pub_sigs.extend([
            "pgcage_api.request_refund(text,text,bigint,bigint,text)",
            "pgcage_api.hold_order(text,text,bigint,text)",
        ])
    s.append(f"REVOKE ALL ON FUNCTION {', '.join(writer_pub_sigs)} FROM PUBLIC;")
    s.append(f"GRANT EXECUTE ON FUNCTION {', '.join(writer_pub_sigs)} TO {_q(roles.exec)};")
    s.append("RESET ROLE;")

    # 7. Ops routines (issuer, approver, admin, worker, projector, internal helpers, agent status — owned by _ops_fn)
    s.append(f"SET LOCAL ROLE {_q(roles.ops_fn)};")
    s.extend(ops_stmts)
    # Lock down internal ops helpers & agent status RPCs
    s.append(
        "REVOKE ALL ON FUNCTION pgcage._check_env_fence(), "
        "pgcage._expire_subject_holds(text,text,text,timestamp with time zone), "
        "pgcage._recheck_verb_row(text,text,text,bigint,bigint), "
        "agent_api.action_status_v1(text,text), "
        "agent_api.action_status_by_uid_v1(text,uuid) FROM PUBLIC;"
    )
    s.append(
        f"GRANT EXECUTE ON FUNCTION pgcage._check_env_fence(), "
        f"pgcage._expire_subject_holds(text,text,text,timestamp with time zone) TO {_q(roles.writer_fn)};"
    )
    if deleg:
        s.append(f"GRANT EXECUTE ON FUNCTION pgcage._check_env_fence() TO {_q(roles.owner)};")
    if ph_enabled:
        s.append(f"GRANT EXECUTE ON FUNCTION pgcage._check_env_fence() TO {_q(roles.phantom_fn)}, {_q(roles.applier_fn)};")
    s.append(
        f"GRANT EXECUTE ON FUNCTION agent_api.action_status_v1(text,text), "
        f"agent_api.action_status_by_uid_v1(text,uuid) TO {_q(roles.exec)};"
    )
    # Always revoke PUBLIC EXECUTE on projector routines even when spec has 0 projectors!
    s.append(
        "REVOKE ALL ON FUNCTION pgcage_api.projection_tuple_v1(uuid), "
        "pgcage_api.record_projection_v1(uuid,integer,text) FROM PUBLIC;"
    )
    for login, sigs in roles.login_surface(compat_v04=spec.compat_v04, delegation=deleg).items():
        if login in (roles.exec, roles.auditor):
            continue
        sig_list = ", ".join(sorted(sigs))
        s.append(f"REVOKE ALL ON FUNCTION {sig_list} FROM PUBLIC;")
        s.append(f"GRANT EXECUTE ON FUNCTION {sig_list} TO {_q(login)};")
    s.append("RESET ROLE;")

    # 7b. [phantom] UNCOMMITTABLE routines, per-table replay helpers, triggers & owner grants
    if ph_enabled and pcat is not None:
        s.append("-- 7b. [phantom] UNCOMMITTABLE capture/gate/replay/apply routines")
        s.append(f"SET LOCAL ROLE {_q(roles.phantom_fn)};")
        s.extend(ph_stmts["phantom_fn"])
        s.append("RESET ROLE;")
        s.append(f"SET LOCAL ROLE {_q(roles.owner)};")
        s.extend(ph_stmts["owner_post_phantom_fn"])
        if owner_mode == "set_role" and ph_owners:
            s.append(f"GRANT USAGE ON SCHEMA pgcage, pgcage_api TO {', '.join(_q(o) for o in sorted(ph_owners))};")
        s.append("RESET ROLE;")
        if owner_mode == "set_role" and phantom_owner_grants_sql:
            for owner_role, ph_og_sql in sorted(phantom_owner_grants_sql.items()):
                s.append(f"SET LOCAL ROLE {_q(owner_role)};")
                s.append(ph_og_sql.strip())
                s.append("RESET ROLE;")
            # Fallback schema USAGE via schema owner if table owner != schema owner (same as Sol-A15)
            ph_su_checks: list[str] = []
            assert spec.phantom is not None
            for tkey, tc in sorted(pcat.tables.items()):
                tbl_logins = [
                    roles.phantom_login_role(lk)
                    for lk, ls in sorted(spec.phantom.logins.items())
                    if tkey in ls.tables
                ]
                targets = [roles.phantom_replay_role(tkey), *tbl_logins]
                req_schema_pairs: list[tuple[str, str]] = [(target_r, tc.schema) for target_r in targets]
                # Neon P2-4: also ensure schema USAGE for cross-schema owned sequences!
                for c_item in tc.columns:
                    if c_item.owned_sequence is not None and c_item.owned_sequence[0] != tc.schema:
                        s_nsp = c_item.owned_sequence[0]
                        req_schema_pairs.append((roles.phantom_replay_role(tkey), s_nsp))
                        if "insert" in spec.phantom.tables[tkey].allow_ops and spec.phantom.side_effects.sequences == "allow_gaps":
                            for pl in tbl_logins:
                                req_schema_pairs.append((pl, s_nsp))
                seen_sp: set[tuple[str, str]] = set()
                for target_r, target_nsp in req_schema_pairs:
                    if (target_r, target_nsp) in seen_sp:
                        continue
                    seen_sp.add((target_r, target_nsp))
                    ph_su_checks.append(
                        f"  IF NOT pg_catalog.has_schema_privilege({_lit(target_r)}, {_lit(target_nsp)}, 'USAGE') THEN\n"
                        f"    SELECT pg_catalog.pg_get_userbyid(n.nspowner) INTO v_sowner\n"
                        f"      FROM pg_catalog.pg_namespace n WHERE n.nspname = {_lit(target_nsp)};\n"
                        f"    IF v_sowner IS NOT NULL THEN\n"
                        + _as_schema_owner(f"GRANT USAGE ON SCHEMA {_q(target_nsp)} TO {_q(target_r)}", "      ", pg_major=pg_major)
                        + "    END IF;\n"
                        "  END IF;\n"
                        f"  IF NOT pg_catalog.has_schema_privilege({_lit(target_r)}, {_lit(target_nsp)}, 'USAGE') THEN\n"
                        f"    RAISE EXCEPTION 'PHANTOM_SCHEMA_USAGE_MISSING:%:%', {_lit(target_r)}, {_lit(target_nsp)} USING ERRCODE = '42501';\n"
                        "  END IF;"
                    )
            s.append(f"DO $ph_sr_usage$\nDECLARE v_sowner text; v_temp boolean;\nBEGIN\n{chr(10).join(ph_su_checks)}\nEND $ph_sr_usage$;")
            s.append(f"SET LOCAL ROLE {_q(roles.owner)};")
            s.append(f"REVOKE USAGE ON SCHEMA pgcage FROM {', '.join(_q(o) for o in sorted(ph_owners))};")
            non_proj_owners = sorted(ph_owners - set(roles.projectors))
            if non_proj_owners:
                s.append(f"REVOKE USAGE ON SCHEMA pgcage_api FROM {', '.join(_q(o) for o in non_proj_owners)};")
            s.append("RESET ROLE;")
        for tkey in sorted(pcat.tables.keys()):
            rep_role = roles.phantom_replay_role(tkey)
            s.append(f"SET LOCAL ROLE {_q(rep_role)};")
            s.extend(ph_stmts[f"replay:{tkey}"])
            s.append("RESET ROLE;")
        s.append(f"SET LOCAL ROLE {_q(roles.applier_fn)};")
        s.extend(ph_stmts["applier_fn"])
        s.append("RESET ROLE;")
        if roles.phantom_reaper:
            s.append(f"SET LOCAL ROLE {_q(roles.phantom_reaper_role)};")
            s.extend(ph_stmts["reaper"])
            s.append("RESET ROLE;")

    # 8. Finalize: drop install-time CREATE privileges + drop all transient SET edges!
    s.append(f"SET LOCAL ROLE {_q(roles.owner)};")
    s.append(f"REVOKE CREATE ON SCHEMA pgcage, pgcage_api, agent_api FROM {_q(roles.writer_fn)}, {_q(roles.ops_fn)};")
    if roles.reader_roles:
        rr_idents = ", ".join(_q(r) for r in roles.reader_roles)
        s.append(f"REVOKE CREATE ON SCHEMA pgcage FROM {rr_idents};")
        s.append(f"REVOKE USAGE, CREATE ON SCHEMA agent_api FROM {rr_idents};")
    if ph_enabled:
        ph_pgcage_creators = [roles.phantom_fn, roles.applier_fn, *roles.phantom_replay_roles]
        s.append(f"REVOKE CREATE ON SCHEMA pgcage FROM {', '.join(_q(r) for r in ph_pgcage_creators)};")
        ph_api_creators = [roles.phantom_fn, roles.applier_fn] + ([roles.phantom_reaper_role] if roles.phantom_reaper else [])
        s.append(f"REVOKE CREATE ON SCHEMA pgcage_api FROM {', '.join(_q(r) for r in ph_api_creators)};")
    s.append("RESET ROLE;")
    if not is_pg15:
        s.append(render_transient_set_revoke())

    # W4 (Neon B-P1-3): CIS-hardened databases revoke TEMPORARY from PUBLIC; `pgcage check` (auditor) builds its
    # canonical invariant-view deparse in TEMP views, so grant the auditor TEMPORARY when the installer can.
    s.extend(render_auditor_temp_grant_sql(roles))

    schema_sql = "\n".join(s) + "\n"
    full_sql = (roles_sql + "\n" + schema_sql) if not external_roles else schema_sql
    descriptor = build_descriptor(
        spec,
        compiled_sha256=compiled_sha256,
        spec_rev=spec_rev,
        col_types={k: v.col_types for k, v in tinfo.items()},
    )
    return CompiledCage(
        spec=spec,
        roles=roles,
        table_info=tinfo,
        coord_key=coord_key,
        roles_sql=roles_sql,
        owner_grants_sql=owner_grants_sql,
        schema_sql=schema_sql,
        full_install_sql=full_sql,
        roles_contract=roles_contract,
        descriptor=descriptor,
        routine_digests=all_digests,
        compiled_sha256=compiled_sha256,
        spec_rev=spec_rev,
        routine_meta=all_meta,
        expected_policy_rows=_build_expected_policy_rows(spec, roles, tinfo, owner_mode),
        expected_ledger_constraints=ledger_constraints,
        expected_ledger_indexes=ledger_indexes,
        contract_format=CONTRACT_FORMAT_VERSION,
        schema_ir_sha256=ir_sha,
        phantom_catalog=pcat,
        phantom_owner_grants_sql=phantom_owner_grants_sql,
        phantom_s4_sql=phantom_s4_sql,
    )


def render_role_limit_checks(spec: CageSpec, roles: V5RoleRegistry, code: str, *, clamp: bool = False) -> list[str]:
    """Logins satisfy `[roles.limits]` (lines for a DO block declaring `v_bad text`): CONNECTION LIMIT within each lane's
    bounds and a finite VALID UNTIL within `max_password_validity`. `clamp=True` (managed roles, `pgcage migrate`, W6
    Sol B-1) first moves an out-of-bounds CONNECTION LIMIT into its bounds exactly like a fresh install does."""
    if spec.role_limits is None:
        return []
    out: list[str] = []
    for lane, (lo, hi) in sorted(spec.role_limits.connlimit_bounds.items()):
        rname = f"{roles.prefix}_{lane}"
        if rname not in roles.logins:
            continue
        bad = f"SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {_lit(rname)} AND (rolconnlimit < {int(lo)} OR rolconnlimit > {int(hi)})"
        if clamp:
            out.extend([
                f"  IF EXISTS ({bad}) THEN",
                f"    EXECUTE pg_catalog.format('ALTER ROLE %I CONNECTION LIMIT %s', {_lit(rname)}, (SELECT GREATEST({int(lo)}, "
                f"LEAST({int(hi)}, rolconnlimit)) FROM pg_catalog.pg_roles WHERE rolname = {_lit(rname)}));",
                "  END IF;",
            ])
        out.extend([
            f"  IF EXISTS ({bad}) THEN",
            f"    RAISE EXCEPTION '{code}:%:connlimit', {_lit(rname)} USING ERRCODE = '55000',",
            f"      HINT = {_lit(f'[roles.limits.connlimit] requires CONNECTION LIMIT in [{lo}, {hi}] (-1 = unlimited is out of bounds)')};",
            "  END IF;",
        ])
    if spec.role_limits.max_password_validity_seconds is not None:
        validity_roles = (*roles.logins, *roles.phantom_login_roles) if spec.phantom_enabled else roles.logins
        log_arr = "ARRAY[" + ", ".join(_lit(r) for r in validity_roles) + "]::text[]"
        secs = int(spec.role_limits.max_password_validity_seconds)
        out.extend([
            f"  SELECT r.rolname INTO v_bad FROM pg_catalog.pg_roles r WHERE r.rolname = ANY ({log_arr})",
            "     AND (r.rolvaliduntil IS NULL OR NOT pg_catalog.isfinite(r.rolvaliduntil)",
            "          OR r.rolvaliduntil <= pg_catalog.clock_timestamp()",
            f"          OR r.rolvaliduntil > pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => {secs}))",
            "   ORDER BY 1 LIMIT 1;",
            "  IF v_bad IS NOT NULL THEN",
            f"    RAISE EXCEPTION '{code}:%:valid_until', v_bad USING ERRCODE = '55000',",
            f"      HINT = {_lit(f'[roles.limits] max_password_validity requires a finite, unexpired VALID UNTIL within {secs}s')};",
            "  END IF;",
        ])
    return out


def render_external_owner_grant_check(spec: CageSpec, roles: V5RoleRegistry, tkeys: Iterable[str], tag: str) -> str:
    """`owner_mode = 'external'`: the reader of each binding in `tkeys` holds schema USAGE without grant option, SELECT on
    exactly the declared columns (never table-level, never with grant option) and nothing else on the bound table (PG 17+
    MAINTAIN included). One DO block shared by install, `pgcage migrate` and the v0.4 upgrade (W8 Neon B-03)."""
    checks: list[str] = []
    for tkey in sorted(tkeys):
        tbl = spec.tables[tkey]
        rrole = roles.reader_role(tkey)
        all_cols = sorted(set(tbl.columns) | set(tbl.key_columns) | ({tbl.tenant_column} if tbl.tenant_column else set()))
        cols_arr = "ARRAY[" + ", ".join(_lit(col) for col in all_cols) + "]::text[]"
        checks.append(
            f"  SELECT c.oid, n.oid INTO v_rel, v_nsp FROM pg_catalog.pg_class c "
            f"JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {_lit(tbl.schema)} AND c.relname = {_lit(tbl.table)};\n"
            f"  IF v_rel IS NULL OR NOT pg_catalog.has_schema_privilege({_lit(rrole)}, v_nsp, 'USAGE') THEN\n"
            f"    RAISE EXCEPTION 'MISSING_OWNER_GRANTS:%:%:USAGE', {_lit(rrole)}, {_lit(tkey)} USING ERRCODE = '42501';\n"
            f"  END IF;\n"
            f"  IF pg_catalog.has_schema_privilege({_lit(rrole)}, v_nsp, 'USAGE WITH GRANT OPTION') THEN\n"
            f"    RAISE EXCEPTION 'EXCESS_OWNER_GRANTS:%:%:USAGE', {_lit(rrole)}, {_lit(tkey)} USING ERRCODE = '42501';\n"
            f"  END IF;\n"
            # Effective table-level SELECT (direct, inherited or PUBLIC) and any PUBLIC table or column privilege on the
            # bound relation, which v7 fails as BOUND_TABLE_PUBLIC_PRIVILEGE after commit (W9R6-B-Sol #5).
            f"  IF pg_catalog.has_table_privilege({_lit(rrole)}, v_rel, 'SELECT') THEN\n"
            f"    RAISE EXCEPTION 'EXCESS_OWNER_GRANTS:%:%:TABLE_SELECT', {_lit(rrole)}, {_lit(tkey)} USING ERRCODE = '42501';\n"
            f"  END IF;\n"
            f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_class c, pg_catalog.aclexplode(c.relacl) a "
            f"WHERE c.oid = v_rel AND a.grantee = 0) OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute att, "
            f"pg_catalog.aclexplode(att.attacl) xa WHERE att.attrelid = v_rel AND att.attnum > 0 AND NOT att.attisdropped "
            f"AND xa.grantee = 0) THEN\n"
            f"    RAISE EXCEPTION 'EXCESS_OWNER_GRANTS:%:%:PUBLIC', {_lit(rrole)}, {_lit(tkey)} USING ERRCODE = '42501';\n"
            f"  END IF;\n"
            f"  IF pg_catalog.has_table_privilege({_lit(rrole)}, v_rel, 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER') "
            f"OR pg_catalog.has_table_privilege({_lit(rrole)}, v_rel, 'SELECT WITH GRANT OPTION') "
            f"OR (pg_catalog.current_setting('server_version_num')::pg_catalog.int4 >= 170000 "
            f"AND pg_catalog.has_table_privilege({_lit(rrole)}, v_rel, 'MAINTAIN')) THEN\n"
            f"    RAISE EXCEPTION 'EXCESS_OWNER_GRANTS:%:%:TABLE_PRIV', {_lit(rrole)}, {_lit(tkey)} USING ERRCODE = '42501';\n"
            f"  END IF;\n"
            f"  FOREACH v_col IN ARRAY {cols_arr} LOOP\n"
            f"    IF NOT pg_catalog.has_column_privilege({_lit(rrole)}, v_rel, v_col, 'SELECT') THEN\n"
            f"      RAISE EXCEPTION 'MISSING_OWNER_GRANTS:%:%:%', {_lit(rrole)}, {_lit(tkey)}, v_col USING ERRCODE = '42501';\n"
            f"    END IF;\n"
            f"    IF pg_catalog.has_column_privilege({_lit(rrole)}, v_rel, v_col, 'INSERT, UPDATE, REFERENCES') "
            f"OR pg_catalog.has_column_privilege({_lit(rrole)}, v_rel, v_col, 'SELECT WITH GRANT OPTION') THEN\n"
            f"      RAISE EXCEPTION 'EXCESS_OWNER_GRANTS:%:%:%', {_lit(rrole)}, {_lit(tkey)}, v_col USING ERRCODE = '42501';\n"
            f"    END IF;\n"
            f"  END LOOP;\n"
            f"  FOR v_col IN SELECT a.attname FROM pg_catalog.pg_attribute a "
            f"WHERE a.attrelid = v_rel AND a.attnum > 0 AND NOT a.attisdropped AND NOT (a.attname = ANY ({cols_arr})) LOOP\n"
            f"    IF pg_catalog.has_column_privilege({_lit(rrole)}, v_rel, v_col, 'SELECT, INSERT, UPDATE, REFERENCES') THEN\n"
            f"      RAISE EXCEPTION 'EXCESS_OWNER_GRANTS:%:%:%', {_lit(rrole)}, {_lit(tkey)}, v_col USING ERRCODE = '42501';\n"
            f"    END IF;\n"
            f"  END LOOP;"
        )
    return f"DO ${tag}$\nDECLARE v_rel oid; v_nsp oid; v_col text;\nBEGIN\n{chr(10).join(checks)}\nEND\n${tag}$;"


def render_bound_table_rls_policy_check(spec: CageSpec, roles: V5RoleRegistry, tkeys: Iterable[str], tag: str) -> str:
    """W16 AB-4: the RLS policy shape `pgcage lock` / `check` attest (`BOUND_TABLE_POLICY_DRIFT`), checked where the
    grants are made, so an install or migration never commits a cage whose reader sees no rows: on an RLS-enabled bound
    table the cage policy is exactly `AS PERMISSIVE FOR SELECT TO <reader> USING (true)`, and no other permissive
    policy names the reader. Install (both owner modes) and `pgcage migrate`, for every binding of `tkeys`."""
    checks = []
    for tkey in sorted(tkeys):
        tbl, rrole, pol = spec.tables[tkey], roles.reader_role(tkey), roles.policy_name(tkey)
        rid = f"{_lit(rrole)}::pg_catalog.regrole::pg_catalog.oid"
        hint = (f"the policy must be exactly CREATE POLICY {_q(pol)} ON {_rel(tbl.schema, tbl.table)} AS PERMISSIVE FOR "
                f"SELECT TO {_q(rrole)} USING (true), and the only permissive policy naming that role")
        checks.append(
            f"  SELECT c.oid, c.relrowsecurity INTO v_rel, v_rls FROM pg_catalog.pg_class c "
            f"JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {_lit(tbl.schema)} AND c.relname = {_lit(tbl.table)};\n"
            f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid = v_rel AND p.polpermissive "
            f"AND p.polname <> {_lit(pol)} AND {rid} = ANY (p.polroles))\n"
            f"     OR (v_rls AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid = v_rel "
            f"AND p.polname = {_lit(pol)} AND p.polpermissive AND p.polcmd = 'r' AND p.polroles = ARRAY[{rid}] "
            f"AND pg_catalog.lower(pg_catalog.btrim(pg_catalog.pg_get_expr(p.polqual, p.polrelid))) = 'true' "
            f"AND p.polwithcheck IS NULL)) THEN\n"
            f"    RAISE EXCEPTION 'BOUND_TABLE_POLICY_DRIFT:%', {_lit(tkey)} USING ERRCODE = '55000', HINT = {_lit(hint)};\n"
            f"  END IF;"
        )
    return f"DO ${tag}$\nDECLARE v_rel oid; v_rls boolean;\nBEGIN\n{chr(10).join(checks)}\nEND ${tag}$;"


def render_external_reader_preflight(spec: CageSpec, roles: V5RoleRegistry, tkeys: Iterable[str]) -> list[str]:
    """`owner_mode = 'external'`: each reader of `tkeys` holds exactly its out-of-band bound-table grants and nothing
    else in any database (lines for a DO block declaring `v_db oid; v_rel oid; v_nsp oid; v_bad text`). Shared by
    install and `pgcage migrate` for added bindings (W5 Neon B-05 / Sol B-11)."""
    out = ["  SELECT oid INTO v_db FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database();"]
    for tkey in sorted(tkeys):
        tbl = spec.tables[tkey]
        rrole = roles.reader_role(tkey)
        pol_name = roles.policy_name(tkey)
        all_cols = sorted(
            set(tbl.columns.keys()) | set(tbl.key_columns) | ({tbl.tenant_column} if tbl.tenant_column else set())
        )
        cols_arr = "ARRAY[" + ", ".join(_lit(c) for c in all_cols) + "]::text[]"
        out.extend([
            f"  SELECT c.oid, n.oid INTO v_rel, v_nsp FROM pg_catalog.pg_class c "
            f"JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {_lit(tbl.schema)} AND c.relname = {_lit(tbl.table)};",
            "  IF v_rel IS NULL THEN",
            f"    RAISE EXCEPTION 'MISSING_BOUND_TABLE:%', {_lit(tbl.rel_key)} USING ERRCODE = '42P01';",
            "  END IF;",
            # Check pg_shdepend across ALL databases: only (v_db, pg_namespace=v_nsp), (v_db, pg_class=v_rel),
            # or (v_db, pg_policy on v_rel with polname=pol_name) are permitted!
            f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_shdepend sh "
            f"JOIN pg_catalog.pg_roles a ON a.oid = sh.refobjid WHERE a.rolname = {_lit(rrole)} "
            f"AND NOT (sh.dbid = v_db AND ("
            f"  (sh.classid = 'pg_catalog.pg_namespace'::regclass AND sh.objid = v_nsp) "
            f"  OR (sh.classid = 'pg_catalog.pg_class'::regclass AND sh.objid = v_rel) "
            f"  OR (sh.classid = 'pg_catalog.pg_policy'::regclass AND sh.objid IN ("
            f"        SELECT p.oid FROM pg_catalog.pg_policy p WHERE p.polrelid = v_rel AND p.polname = {_lit(pol_name)}))"
            f"))) THEN",
            f"    RAISE EXCEPTION 'EXTERNAL_READER_EXTRA_SHDEPEND:%', {_lit(rrole)} USING ERRCODE = '55000';",
            "  END IF;",
            # W5 (Sol B-11): schema USAGE only (no CREATE, no grant option).
            f"  IF pg_catalog.has_schema_privilege({_lit(rrole)}, v_nsp, 'CREATE') "
            f"OR pg_catalog.has_schema_privilege({_lit(rrole)}, v_nsp, 'USAGE WITH GRANT OPTION') THEN",
            f"    RAISE EXCEPTION 'EXTERNAL_READER_EXCESS_SCHEMA_PRIV:%', {_lit(rrole)} USING ERRCODE = '55000';",
            "  END IF;",
            # Also verify zero non-SELECT or undeclared-column grants on v_rel and zero grants on any other relation
            f"  IF pg_catalog.has_table_privilege({_lit(rrole)}, v_rel, "
            f"CASE WHEN pg_catalog.current_setting('server_version_num')::integer >= 170000 "
            f"THEN 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN' "
            f"ELSE 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER' END) "
            f"OR pg_catalog.has_table_privilege({_lit(rrole)}, v_rel, 'SELECT WITH GRANT OPTION') THEN",
            f"    RAISE EXCEPTION 'EXTERNAL_READER_EXCESS_TABLE_PRIV:%', {_lit(rrole)} USING ERRCODE = '55000';",
            "  END IF;",
            f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid = v_rel AND a.attnum > 0 AND NOT a.attisdropped "
            f"AND NOT (a.attname = ANY ({cols_arr})) "
            f"AND pg_catalog.has_column_privilege({_lit(rrole)}, v_rel, a.attnum, 'SELECT, INSERT, UPDATE, REFERENCES')) THEN",
            f"    RAISE EXCEPTION 'EXTERNAL_READER_UNDECLARED_COL_PRIV:%', {_lit(rrole)} USING ERRCODE = '55000';",
            "  END IF;",
            # W2: inspect DIRECT ownership / ACL entries (the reader role is pristine: zero memberships), so
            # PUBLIC-only extension views (pg_stat_statements on managed clouds) no longer false-positive; any
            # PUBLIC grant on a NON-extension relation, or a PUBLIC write anywhere, still blocks. Names the relation.
            f"  SELECT c.oid::pg_catalog.regclass::pg_catalog.text INTO v_bad FROM pg_catalog.pg_class c "
            f"JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE c.oid <> v_rel AND c.relkind IN ('r','p','v','m','f') "
            f"AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
            f"AND (c.relowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = {_lit(rrole)}) "
            f"  OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(c.relacl) x "
            f"              WHERE x.grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = {_lit(rrole)}) "
            f"                 OR (x.grantee = 0 AND (x.privilege_type <> 'SELECT' OR NOT EXISTS ("
            f"                       SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass "
            f"                          AND d.objid = c.oid AND d.deptype = 'e')))) "
            f"  OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute att, LATERAL pg_catalog.aclexplode(att.attacl) xa "
            f"              WHERE att.attrelid = c.oid AND att.attnum > 0 AND NOT att.attisdropped "
            f"                AND (xa.grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = {_lit(rrole)}) "
            f"                     OR xa.grantee = 0))) "
            f"ORDER BY 1 LIMIT 1;",
            "  IF v_bad IS NOT NULL THEN",
            f"    RAISE EXCEPTION 'EXTERNAL_READER_FOREIGN_TABLE_PRIV:%:%', {_lit(rrole)}, v_bad USING ERRCODE = '55000';",
            "  END IF;",
        ])
    return out


def render_managed_cloud_preflights(spec: CageSpec, roles: V5RoleRegistry, table_keys: Iterable[str],
                                    projectors: Iterable[str]) -> list[str]:
    """W2 managed-cloud preflights for the given bindings and projectors, as statements of a DO block that declares
    `v_bad text` (fresh install: every binding; `pgcage migrate`: the added ones, Fable B-04)."""
    projectors = sorted(projectors)
    proj_arr = "ARRAY[" + ", ".join(_lit(r) for r in projectors) + "]::text[]" if projectors else "ARRAY[]::text[]"
    out = [
        # A FOR ALL TABLES publication streams every future table (incl. pgcage.grants / actions) to subscribers.
        "  SELECT p.pubname INTO v_bad FROM pg_catalog.pg_publication p WHERE p.puballtables ORDER BY 1 LIMIT 1;",
        "  IF v_bad IS NOT NULL THEN",
        "    RAISE EXCEPTION 'PUBLICATION_FOR_ALL_TABLES:%', v_bad USING ERRCODE = '55000',",
        "      HINT = 'a FOR ALL TABLES publication would replicate the cage ledger; scope it to explicit tables first';",
        "  END IF;",
        # A projector authorizes on session_user: a NOLOGIN projector can never record a projection (F-12).
        f"  SELECT r.rolname INTO v_bad FROM pg_catalog.pg_roles r WHERE r.rolname = ANY ({proj_arr}) AND NOT r.rolcanlogin ORDER BY 1 LIMIT 1;",
        "  IF v_bad IS NOT NULL THEN",
        "    RAISE EXCEPTION 'PROJECTOR_NOLOGIN:%', v_bad USING ERRCODE = '55000',",
        "      HINT = 'projectors authenticate as session_user; enroll a LOGIN role (not a SET ROLE target)';",
        "  END IF;",
    ]
    for tkey in sorted(table_keys):
        tbl, rrole = spec.tables[tkey], roles.reader_role(tkey)
        out.extend([
            f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {_lit(tbl.schema)} AND c.relname = {_lit(tbl.table)} AND c.relforcerowsecurity) THEN",
            f"    RAISE EXCEPTION 'BOUND_TABLE_FORCE_RLS:%', {_lit(tbl.rel_key)} USING ERRCODE = '55000';",
            "  END IF;",
            f"  SELECT p.polname INTO v_bad FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid = p.polrelid "
            f"JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {_lit(tbl.schema)} AND c.relname = {_lit(tbl.table)} AND NOT p.polpermissive "
            f"AND p.polcmd IN ('r', '*') AND (0::pg_catalog.oid = ANY (p.polroles) "
            f"OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles rr WHERE rr.rolname = {_lit(rrole)} AND rr.oid = ANY (p.polroles))) "
            f"ORDER BY 1 LIMIT 1;",
            "  IF v_bad IS NOT NULL THEN",
            f"    RAISE EXCEPTION 'BOUND_TABLE_RESTRICTIVE_POLICY:%:%', {_lit(tbl.rel_key)}, v_bad USING ERRCODE = '55000';",
            "  END IF;",
        ])
    return out


DECIDING_GRANT_TRIGGER = "pgcage_verify_deciding_grant"
DECIDING_GRANT_TRIGGER_FN = "pgcage._check_deciding_grant_at_commit()"
# W5 (Neon A-01, Opus F1): emitted right before every event that arms the trigger, so a caller's earlier
# `SET CONSTRAINTS ALL IMMEDIATE` cannot fire it inline (a later one is caught at dispatch by claim_v1).
_DEFER_DECIDING_GRANT = f"SET CONSTRAINTS pgcage.{DECIDING_GRANT_TRIGGER} DEFERRED;"


def render_deciding_grant_trigger_sql(*, replace: bool = False) -> list[str]:
    """`pgcage_verify_deciding_grant`: DEFERRABLE INITIALLY DEFERRED constraint trigger on `pgcage.action_events`
    (W4 Fable F2). Run as `<prefix>_owner`. `replace=True` renders the idempotent form for migrations (Stage 4B)."""
    out = [f"DROP TRIGGER IF EXISTS {DECIDING_GRANT_TRIGGER} ON pgcage.action_events;"] if replace else []
    out.append(
        f"CREATE CONSTRAINT TRIGGER {DECIDING_GRANT_TRIGGER}\n"
        "  AFTER INSERT ON pgcage.action_events\n"
        "  DEFERRABLE INITIALLY DEFERRED\n"
        "  FOR EACH ROW\n"
        "  WHEN (NEW.detail OPERATOR(pg_catalog.?) 'grant_sha256' OR NEW.detail OPERATOR(pg_catalog.?) 'verify_claim_action_id')\n"
        f"  EXECUTE FUNCTION {DECIDING_GRANT_TRIGGER_FN};"
    )
    return out


RECEIPT_DURABILITY_TRIGGER = "pgcage_verify_receipt_durability"
RECEIPT_DURABILITY_TRIGGER_FN = "pgcage._check_receipt_durability_at_commit()"
_DEFER_RECEIPT_DURABILITY = f"SET CONSTRAINTS pgcage.{RECEIPT_DURABILITY_TRIGGER} DEFERRED;"


def render_receipt_durability_trigger_sql(*, replace: bool = False) -> list[str]:
    """`pgcage_verify_receipt_durability` (W9R6-A-Opus A-1): DEFERRABLE INITIALLY DEFERRED constraint trigger that
    refuses a projection receipt's COMMIT below the durability floor. Run as `<prefix>_owner`; `replace=True` renders
    the idempotent form for migrations and the v0.4 upgrade."""
    out = [f"DROP TRIGGER IF EXISTS {RECEIPT_DURABILITY_TRIGGER} ON pgcage.projection_receipts;"] if replace else []
    out.append(
        f"CREATE CONSTRAINT TRIGGER {RECEIPT_DURABILITY_TRIGGER}\n"
        "  AFTER INSERT ON pgcage.projection_receipts\n"
        "  DEFERRABLE INITIALLY DEFERRED\n"
        "  FOR EACH ROW\n"
        f"  EXECUTE FUNCTION {RECEIPT_DURABILITY_TRIGGER_FN};"
    )
    return out


DELEGATED_GRANT_TRIGGER = "pgcage_verify_delegated_grant"
DELEGATED_GRANT_TRIGGER_FN = "pgcage._deleg_check_grant_at_commit()"
_DEFER_DELEGATED_GRANT = f"SET CONSTRAINTS pgcage.{DELEGATED_GRANT_TRIGGER} DEFERRED;"


def render_delegated_grant_trigger_sql(*, replace: bool = False) -> list[str]:
    """`pgcage_verify_delegated_grant` ([delegation] only, W6 A-1): DEFERRABLE INITIALLY DEFERRED constraint trigger on
    child-grant inserts. Run as `<prefix>_owner`; `replace=True` renders the idempotent form for migrations."""
    out = [f"DROP TRIGGER IF EXISTS {DELEGATED_GRANT_TRIGGER} ON pgcage.grants;"] if replace else []
    out.append(
        f"CREATE CONSTRAINT TRIGGER {DELEGATED_GRANT_TRIGGER}\n"
        "  AFTER INSERT ON pgcage.grants\n"
        "  DEFERRABLE INITIALLY DEFERRED\n"
        "  FOR EACH ROW\n"
        "  WHEN (NEW.parent_grant_sha256 IS NOT NULL)\n"
        f"  EXECUTE FUNCTION {DELEGATED_GRANT_TRIGGER_FN};"
    )
    return out


def render_auditor_temp_grant_sql(roles: V5RoleRegistry) -> list[str]:
    """Grant `<prefix>_auditor` TEMPORARY on the current database iff PUBLIC lacks it and the installer can grant it."""
    return [
        "DO $auditor_temp$",
        "DECLARE v_db text := pg_catalog.current_database();",
        "BEGIN",
        "  IF NOT pg_catalog.has_database_privilege('public', v_db, 'TEMPORARY')",
        f"     AND NOT pg_catalog.has_database_privilege({_lit(roles.auditor)}, v_db, 'TEMPORARY')",
        "     AND pg_catalog.has_database_privilege(current_user, v_db, 'TEMPORARY WITH GRANT OPTION') THEN",
        f"    EXECUTE pg_catalog.format('GRANT TEMPORARY ON DATABASE %I TO %I', v_db, {_lit(roles.auditor)});",
        "  END IF;",
        "END $auditor_temp$;",
    ]


def render_coord_trylock_block(owner: str, coord_key: int, budget_seconds: int = 30, *, tag: str = "mig_trylock",
                               busy_code: str = "MIGRATION_LOCK_BUSY", create_missing: bool = False,
                               drain: tuple[str, ...] = ()) -> list[str]:
    """Non-queuing exclusive coordination acquisition for migrations / uninstall / disarm / rebind (W2 Fork 2A).

    Runs as `<prefix>_owner` (the installer needs a transient SET edge, granted by the caller) and retries
    `LOCK TABLE ONLY pgcage.coord_lock IN ACCESS EXCLUSIVE MODE NOWAIT` in a subtransaction every 50 ms for at
    most `budget_seconds`: a queued AccessExclusiveLock request would make every runtime RPC queue behind it
    (FIFO convoy brownout). A lock taken in a committed subtransaction stays held by the parent transaction.
    W4 (Fable F6): the legacy advisory key is taken ONLY for a pre-coord_lock cage (no `pgcage.coord_lock`):
    any login can hold an advisory key, so on a modern cage it would let a foreign session starve the caller.
    The primary error message is the bare `busy_code` (SAFE_CODE_RE); holders go to DETAIL, prose to HINT.
    `create_missing` (migrations, W4 Fable B-03): once the legacy key fences a pre-coord_lock cage (released v0.5-v0.7),
    the relation is created as `<prefix>_owner`, whose creating transaction holds it ACCESS EXCLUSIVE until COMMIT.
    `drain` relations are first locked ACCESS EXCLUSIVE NOWAIT (v0.4 ledger callers take neither fence).
    """
    budget = max(1, min(int(budget_seconds), 300))
    rels = ", ".join(f"pg_catalog.to_regclass({_lit(r)})" for r in ("pgcage.coord_lock", *drain))
    on_missing = [
        "      IF v_adv THEN",
        "        BEGIN",
        *([f"          LOCK TABLE {', '.join(drain)} IN ACCESS EXCLUSIVE MODE NOWAIT;"] if drain else []),
        "          CREATE TABLE pgcage.coord_lock ();",
        "          EXIT;",
        "        EXCEPTION WHEN lock_not_available THEN NULL;",
        "        END;",
        "      END IF;",
    ] if create_missing else ["      EXIT WHEN v_adv;"]
    return [
        f"DO ${tag}$",
        f"DECLARE v_deadline timestamptz := pg_catalog.clock_timestamp() + interval '{budget} seconds';",
        "  v_adv boolean := false; v_holders text;",
        "BEGIN",
        f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {_lit(owner)}) THEN",
        f"    EXECUTE pg_catalog.format('SET LOCAL ROLE %I', {_lit(owner)});",
        "  END IF;",
        "  LOOP",
        "    IF pg_catalog.to_regclass('pgcage.coord_lock') IS NULL THEN",
        "      -- pre-coord_lock runtime (or no cage): fence through the legacy advisory key only",
        f"      IF NOT v_adv THEN v_adv := pg_catalog.pg_try_advisory_xact_lock({coord_key}::pg_catalog.int8); END IF;",
        *on_missing,
        "    ELSE",
        "      BEGIN",
        "        LOCK TABLE ONLY pgcage.coord_lock IN ACCESS EXCLUSIVE MODE NOWAIT;",
        "        EXIT;",
        "      EXCEPTION WHEN lock_not_available THEN NULL;",
        "      END;",
        "    END IF;",
        "    IF pg_catalog.clock_timestamp() >= v_deadline THEN",
        "      SELECT pg_catalog.string_agg(l.pid::pg_catalog.text || ':' || l.mode, ',' ORDER BY l.pid) INTO v_holders",
        "        FROM pg_catalog.pg_locks l",
        f"       WHERE l.locktype = 'relation' AND l.relation = ANY (ARRAY[{rels}]) AND l.granted",
        "         AND l.pid <> pg_catalog.pg_backend_pid();",
        f"      RAISE EXCEPTION '{busy_code}' USING ERRCODE = '55P03',",
        "        DETAIL = 'holders=' || COALESCE(v_holders, 'advisory'),",
        f"        HINT = 'timed out after {budget}s waiting for the coordination lock; retry once the listed backends finish';",
        "    END IF;",
        "    PERFORM pg_catalog.pg_sleep(0.05);",
        "  END LOOP;",
        "  RESET ROLE;",
        f"END ${tag}$;",
    ]


def render_transient_set_edges(roles_sql: str, guc: str = "pgcage.transient_owner_set") -> str:
    """Take a transient SET edge (through ADMIN OPTION) on every existing role `roles_sql` selects that the current user
    cannot already SET to, appending it to the jsonb array in `guc` for `render_transient_set_revoke`. W5 (Fable B-06):
    a superuser can SET to any role and so never takes one (a `GRANTED BY CURRENT_USER` grant needs an actual ADMIN
    edge, which only the bootstrap superuser is excused from)."""
    return (
        "DO $pgcage_set_edges$ DECLARE v_r text; BEGIN\n"
        f"  FOR v_r IN {roles_sql} LOOP\n"
        "    CONTINUE WHEN NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_r)\n"
        "      OR pg_catalog.pg_has_role(current_user, v_r, 'SET')\n"
        "      OR NOT pg_catalog.pg_has_role(current_user, v_r, 'MEMBER WITH ADMIN OPTION');\n"
        "    EXECUTE pg_catalog.format('GRANT %I TO CURRENT_USER WITH INHERIT FALSE, SET TRUE GRANTED BY CURRENT_USER', v_r);\n"
        f"    PERFORM pg_catalog.set_config({_lit(guc)}, (COALESCE(NULLIF(pg_catalog.current_setting({_lit(guc)}, true), ''), "
        "'[]')::pg_catalog.jsonb || pg_catalog.to_jsonb(v_r))::pg_catalog.text, true);\n"
        "  END LOOP;\n"
        "END $pgcage_set_edges$;"
    )


def render_transient_set_revoke(guc: str = "pgcage.transient_owner_set") -> str:
    return (
        "DO $pgcage_set_unedges$ DECLARE v_r text; BEGIN\n"
        "  FOR v_r IN SELECT x FROM pg_catalog.jsonb_array_elements_text(\n"
        f"      COALESCE(NULLIF(pg_catalog.current_setting({_lit(guc)}, true), ''), '[]')::pg_catalog.jsonb) AS x LOOP\n"
        "    EXECUTE pg_catalog.format('REVOKE %I FROM CURRENT_USER GRANTED BY CURRENT_USER', v_r);\n"
        "  END LOOP;\n"
        f"  PERFORM pg_catalog.set_config({_lit(guc)}, '[]', true);\n"
        "END $pgcage_set_unedges$;"
    )


def _role_list_sql(names: Iterable[str]) -> str:
    return "SELECT pg_catalog.unnest(ARRAY[" + ", ".join(_lit(r) for r in names) + "]::pg_catalog.text[])"


def render_reader_table_cleanup(schema: str, table: str, reader: str, policy: str, owner: str | None = None) -> str:
    """As the bound table's owner: drop the cage policy and revoke the reader's table (and with it every column)
    privilege and its schema USAGE. W5 (Sol A8, Fable B-07/B-08): the table is resolved from the catalog (`to_regclass`
    needs schema USAGE) and an already dropped table is skipped, so a dead binding can still be unbound or uninstalled.
    W6 (Opus F2, Fable A-3): so is a dropped schema, and with `owner` the block switches to it only if it still exists
    (a dropped owner took its tables and schemas with it)."""
    rel = _rel(schema, table)
    body = (
        "  IF EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace\n"
        f"              WHERE n.nspname = {_lit(schema)} AND c.relname = {_lit(table)}) THEN\n"
        f"    LOCK TABLE ONLY {rel} IN ACCESS EXCLUSIVE MODE;\n"
        f"    DROP POLICY IF EXISTS {_q(policy)} ON {rel};\n"
        f"    REVOKE ALL ON TABLE {rel} FROM {_q(reader)};\n"
        "  END IF;\n"
        f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspname = {_lit(schema)}) THEN\n"
        f"    REVOKE USAGE ON SCHEMA {_q(schema)} FROM {_q(reader)};\n"
        "  END IF;\n"
    )
    if owner is not None:
        body = (f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = {_lit(owner)}) THEN\n"
                f"  SET LOCAL ROLE {_q(owner)};\n{body}  RESET ROLE;\n  END IF;\n")
    return "DO $pgcage_reader_cleanup$ BEGIN\n" + body + "END $pgcage_reader_cleanup$;"


def render_v5_uninstall_sql(
    spec: CageSpec,
    *,
    drop_roles: bool = False,
    force: bool = False,
    owner_mode: str = "set_role",
) -> str:
    """Render clean v0.5.0 uninstall SQL covering 10 + N roles and 0..N bound tables (Neon B1 / Opus NF-7).

    Acquires a transient SET edge on `<prefix>_owner` so both non-superuser `createrole` and
    `admin_only` (`--external-roles`) installers can check active actions and drop cage schemas cleanly.
    W4 (Fable F4/F5, Opus F6, Neon A-04, Sol A15): the installer that installed the cage can uninstall it: the
    same transient SET edges (through ADMIN OPTION) are taken on the bound-table owners, the journal owner and
    any separate bound-table schema owner; schema USAGE granted by a schema owner is revoked by that owner (so
    `--drop-roles` never fails with 2BP01); the journal is located from the catalog (no schema USAGE needed).
    """
    roles = V5RoleRegistry.from_spec(spec)
    coord_key = advisory_lock_key(spec.role_prefix)
    journal = spec.journal_binding[1] if spec.journal_binding else None
    ph_owners = ({t.owner for t in spec.phantom.tables.values()} if (spec.phantom_enabled and spec.phantom is not None) else set())
    ph_schemas = ({t.schema for t in spec.phantom.tables.values()} if (spec.phantom_enabled and spec.phantom is not None) else set())
    edge_roles = sorted(({t.owner for t in spec.tables.values()} if owner_mode == "set_role" else set())
                        | (ph_owners if owner_mode == "set_role" else set())
                        | ({journal.owner} if journal is not None else set()))
    edge_schemas = sorted(({t.schema for t in spec.tables.values()} if owner_mode == "set_role" else set())
                          | (ph_schemas if owner_mode == "set_role" else set()))
    schemas_arr = "ARRAY[" + ", ".join(_lit(x) for x in edge_schemas) + "]::text[]"
    lines: list[str] = [
        f"-- pgcage {PGCAGE_VERSION} · v0.5.0 uninstall (role_prefix={spec.role_prefix!r}, drop_roles={drop_roles})",
        "SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);",
        "SELECT pg_catalog.set_config('lock_timeout', '5s', true);",
        render_transient_set_edges(
            f"{_role_list_sql([roles.owner, *edge_roles])} UNION SELECT pg_catalog.pg_get_userbyid(n.nspowner) "
            f"FROM pg_catalog.pg_namespace n WHERE n.nspname = ANY ({schemas_arr})"),
        *render_coord_trylock_block(roles.owner, coord_key, 30, tag="uninst_trylock", busy_code="UNINSTALL_LOCK_BUSY"),
        "DO $uninst_owner$",
        "DECLARE v_active integer; v_prefix text; v_key bigint; v_sha text;",
        "BEGIN",
        f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {_lit(roles.owner)}) THEN",
        f"    EXECUTE pg_catalog.format('SET LOCAL ROLE %I', {_lit(roles.owner)});",
        "  END IF;",
        # W2: never drop a cage that is not the one this spec describes (even with --force).
        "  IF pg_catalog.to_regclass('pgcage.install_meta') IS NOT NULL THEN",
        "    SELECT m.role_prefix, m.coord_lock_key INTO v_prefix, v_key FROM ONLY pgcage.install_meta m LIMIT 1;",
        f"    IF FOUND AND (v_prefix IS DISTINCT FROM {_lit(spec.role_prefix)} OR v_key IS DISTINCT FROM {coord_key}::bigint) THEN",
        "      RAISE EXCEPTION 'UNINSTALL_IDENTITY_MISMATCH:%', v_prefix USING ERRCODE = '55000',",
        f"        DETAIL = 'installed role_prefix=' || COALESCE(v_prefix, '?') || ', spec role_prefix=' || {_lit(spec.role_prefix)};",
        "    END IF;",
        "  END IF;",
        # W16 AB-7b: the teardown below (journal constraints, bound-table grants and policies) follows this spec, so
        # it must be the cage's head revision: an older spec would leave what a migration added behind (even --force).
        "  IF pg_catalog.to_regclass('pgcage.spec_revisions') IS NOT NULL THEN",
        "    SELECT pg_catalog.encode(r.spec_sha256, 'hex') INTO v_sha FROM ONLY pgcage.spec_revisions r ORDER BY r.rev DESC LIMIT 1;",
        f"    IF FOUND AND v_sha IS DISTINCT FROM {_lit(spec.spec_sha256)} THEN",
        "      RAISE EXCEPTION 'UNINSTALL_SPEC_STALE:%', v_sha USING ERRCODE = '55000',",
        "        HINT = 'uninstall with the spec of the cage''s newest revision (the one last installed or migrated to)';",
        "    END IF;",
        "  END IF;",
    ]
    if not force:
        lines.extend([
            "  IF EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'pgcage' AND c.relname = 'actions') THEN",
            # W2: also refuse live ACTIVE holds, unexpired pending actions, and unprojected EXECUTED actions.
            "    SELECT count(*) INTO v_active FROM ONLY pgcage.actions "
            "WHERE status IN ('CLAIMED', 'RECONCILE_REQUIRED') OR (status = 'APPROVED' AND attempts > 0) "
            "OR (status IN ('AWAITING_APPROVAL', 'APPROVED', 'ACTIVE') AND expires_at > pg_catalog.clock_timestamp()) "
            "OR (status = 'EXECUTED' AND NOT projection_confirmed);",
            "    IF v_active > 0 THEN",
            "      RAISE EXCEPTION 'ACTIVE_INFLIGHT_ACTIONS:%', v_active USING ERRCODE = '55000',",
            "        HINT = 'drain the in-flight actions, or pass --force to override';",
            "    END IF;",
            "  END IF;",
        ])
    if journal is not None:
        key = spec.journal_binding[0]
        receipt_fk, journal_fk, _, journal_unique = map(_q, journal_constraint_names(key))
        journal_rel = _rel(journal.schema, journal.table)
        journal_cols = ", ".join(map(_q, journal.columns))
        lines.extend([
            f"  ALTER TABLE IF EXISTS {JOURNAL_RECEIPT_REL} DROP CONSTRAINT IF EXISTS {receipt_fk};",
            "  RESET ROLE;",
            # Located from the catalog: the installer itself holds no USAGE on the journal schema (to_regclass would 42501).
            "  IF EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace",
            f"              WHERE n.nspname = {_lit(journal.schema)} AND c.relname = {_lit(journal.table)})",
            f"     AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {_lit(journal.owner)}) THEN",
            f"    SET LOCAL ROLE {_q(journal.owner)};",
            f"    ALTER TABLE {journal_rel} DROP CONSTRAINT IF EXISTS {journal_fk}, "
            f"DROP CONSTRAINT IF EXISTS {journal_unique};",
            f"    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {_lit(roles.owner)}) THEN",
            f"      REVOKE REFERENCES ({journal_cols}) ON TABLE {journal_rel} FROM {_q(roles.owner)};",
            "    END IF;",
            "    RESET ROLE;",
            "  END IF;",
            f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {_lit(roles.owner)}) THEN",
            f"    SET LOCAL ROLE {_q(roles.owner)};",
            "  END IF;",
        ])
    lines.extend([
        "  DROP SCHEMA IF EXISTS agent_api CASCADE;",
        "  DROP SCHEMA IF EXISTS pgcage_api CASCADE;",
        "  DROP SCHEMA IF EXISTS pgcage CASCADE;",
        "  RESET ROLE;",
        "END $uninst_owner$;",
    ])
    if owner_mode == "set_role" and spec.phantom_enabled:
        lines.extend(render_phantom_uninstall_cleanup_sql(spec, roles))
        assert spec.phantom is not None
        ph_su_rev: list[str] = []
        seen_ph_su: set[tuple[str, str]] = set()
        for tkey, tbl in sorted(spec.phantom.tables.items()):
            for target_r in (roles.phantom_replay_role(tkey), roles.phantom_fn, *roles.phantom_login_roles):
                pair = (tbl.schema, target_r)
                if pair in seen_ph_su:
                    continue
                seen_ph_su.add(pair)
                direct = (
                    "EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n, LATERAL pg_catalog.aclexplode(n.nspacl) a "
                    f"WHERE n.nspname = {_lit(tbl.schema)} AND n.nspacl IS NOT NULL AND a.grantee = v_rr "
                    "AND a.privilege_type = 'USAGE')"
                )
                ph_su_rev.extend([
                    f"  SELECT oid INTO v_rr FROM pg_catalog.pg_roles WHERE rolname = {_lit(target_r)};",
                    f"  IF v_rr IS NOT NULL AND {direct} THEN",
                    "    SELECT pg_catalog.pg_get_userbyid(n.nspowner) INTO v_sowner FROM pg_catalog.pg_namespace n "
                    f"WHERE n.nspname = {_lit(tbl.schema)};",
                    "    IF v_sowner IS NOT NULL THEN",
                    _as_schema_owner(f"REVOKE USAGE ON SCHEMA {_q(tbl.schema)} FROM {_q(target_r)}", "      ").rstrip("\n"),
                    "    END IF;",
                    "  END IF;",
                ])
        if ph_su_rev:
            # Neon P2-4: also dynamically revoke USAGE on any cross-schema owned-sequence schema held by phantom roles!
            all_ph_roles_arr = (
                "ARRAY[" + ", ".join(_lit(r) for r in (*roles.phantom_replay_roles, roles.phantom_fn, *roles.phantom_login_roles)) + "]::pg_catalog.name[]"
            )
            ph_su_rev.extend([
                "  FOR v_srec IN",
                "    SELECT DISTINCT n.nspname::pg_catalog.text AS nsp, pg_catalog.pg_get_userbyid(n.nspowner)::pg_catalog.text AS sowner, r.rolname::pg_catalog.text AS rname",
                "      FROM pg_catalog.pg_namespace n",
                "      CROSS JOIN LATERAL pg_catalog.aclexplode(n.nspacl) a",
                "      JOIN pg_catalog.pg_roles r ON r.oid = a.grantee",
                f"     WHERE n.nspacl IS NOT NULL AND a.privilege_type = 'USAGE' AND r.rolname = ANY ({all_ph_roles_arr})",
                "       AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pgcage', 'pgcage_api', 'agent_api')",
                "  LOOP",
                "    v_sowner := v_srec.sowner;",
                "    IF v_sowner IS NOT NULL THEN",
                "      BEGIN",
                "        EXECUTE 'SET LOCAL ROLE ' || pg_catalog.quote_ident(v_sowner);",
                "        EXECUTE 'REVOKE USAGE ON SCHEMA ' || pg_catalog.quote_ident(v_srec.nsp) || ' FROM ' || pg_catalog.quote_ident(v_srec.rname);",
                "        RESET ROLE;",
                "      EXCEPTION WHEN insufficient_privilege THEN",
                "        RESET ROLE;",
                "      END;",
                "    END IF;",
                "  END LOOP;",
            ])
            lines.append("DO $uninst_ph_schema_usage$\nDECLARE v_sowner text; v_rr oid; v_temp boolean; v_srec record;\nBEGIN\n"
                         + "\n".join(ph_su_rev) + "\nEND $uninst_ph_schema_usage$;")
    if owner_mode == "set_role" and spec.tables:
        for tkey, tbl in sorted(spec.tables.items()):
            lines.append(render_reader_table_cleanup(tbl.schema, tbl.table, roles.reader_role(tkey),
                                                     roles.policy_name(tkey), tbl.owner))
        # Sol-A15 mirror: USAGE that install granted AS the schema owner is revoked by the schema owner.
        su_checks: list[str] = []
        for tkey, tbl in sorted(spec.tables.items()):
            rrole = roles.reader_role(tkey)
            direct = (
                "EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n, LATERAL pg_catalog.aclexplode(n.nspacl) a "
                f"WHERE n.nspname = {_lit(tbl.schema)} AND n.nspacl IS NOT NULL AND a.grantee = v_rr "
                "AND a.privilege_type = 'USAGE')"
            )
            remains = (
                [
                    f"    IF {direct} THEN",
                    f"      RAISE EXCEPTION 'UNINSTALL_SCHEMA_USAGE_REMAINS:%:%', {_lit(rrole)}, {_lit(tbl.schema)} "
                    "USING ERRCODE = '55000',",
                    f"        HINT = {_lit(f'revoke USAGE on schema {tbl.schema} from {rrole} as its grantor, then retry')};",
                    "    END IF;",
                ] if drop_roles else []
            )
            su_checks.extend([
                f"  SELECT oid INTO v_rr FROM pg_catalog.pg_roles WHERE rolname = {_lit(rrole)};",
                f"  IF v_rr IS NOT NULL AND {direct} THEN",
                "    SELECT pg_catalog.pg_get_userbyid(n.nspowner) INTO v_sowner FROM pg_catalog.pg_namespace n "
                f"WHERE n.nspname = {_lit(tbl.schema)};",
                "    IF v_sowner IS NOT NULL THEN",
                _as_schema_owner(f"REVOKE USAGE ON SCHEMA {_q(tbl.schema)} FROM {_q(rrole)}", "      ").rstrip("\n"),
                "    END IF;",
                *remains,
                "  END IF;",
            ])
        lines.append("DO $uninst_schema_usage$\nDECLARE v_sowner text; v_rr oid; v_temp boolean;\nBEGIN\n" + "\n".join(su_checks)
                     + "\nEND $uninst_schema_usage$;")
    if drop_roles:
        lines.extend([
            # W4 (Neon B-P1-3): database privileges of the roles about to be dropped (the auditor's TEMPORARY grant
            # on a CIS-hardened database) would make DROP ROLE fail with 2BP01. Roles that are KEPT keep theirs: a
            # superuser installer's REVOKE would also strip grants a DBA made (e.g. CONNECT).
            "DO $uninst_db_privs$",
            "DECLARE v_r text;",
            "BEGIN",
            "  FOREACH v_r IN ARRAY ARRAY[" + ", ".join(_lit(r) for r in roles.all) + "]::text[] LOOP",
            "    IF EXISTS (SELECT 1 FROM pg_catalog.pg_database d, LATERAL pg_catalog.aclexplode(d.datacl) a",
            "                WHERE d.datname = pg_catalog.current_database() AND d.datacl IS NOT NULL",
            "                  AND a.grantee = (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = v_r)) THEN",
            "      EXECUTE pg_catalog.format('REVOKE ALL ON DATABASE %I FROM %I', pg_catalog.current_database(), v_r);",
            "    END IF;",
            "  END LOOP;",
            "END $uninst_db_privs$;",
        ])
    lines.append(render_transient_set_revoke())
    if drop_roles:
        for r in reversed(roles.all):
            lines.append(f"DROP ROLE IF EXISTS {_q(r)};")
    return "\n".join(lines) + "\n"

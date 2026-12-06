"""ONE read-only catalog snapshot primitive for `pgcage lock`, `pgcage check` and `pgcage audit`.

`snapshot()` runs inside a single `REPEATABLE READ READ ONLY` transaction with
`search_path = pg_catalog, pg_temp` (pinned through `pg_catalog.set_config` before any query
parses), issues only SELECTs against `pg_catalog` plus - in cage mode - non-secret policy/metadata
tables and counts-only invariant functions (`pgcage.grant_invariants()` and
`pgcage.ledger_invariants()`). It never reads raw rows from `pgcage.grants`, `pgcage.actions`
or `pgcage.action_events`, creates no temp objects, and proves `txid_current_if_assigned()` is NULL.

The path always NAMES `pg_temp`, last. With a bare `search_path = pg_catalog` PostgreSQL searches the
session's temporary schema FIRST for relation and type names, so on a backend handed over by a
pooler a leftover temporary table called `pg_class` or `pg_roles` would answer the snapshot's
unqualified catalog reads.

The two invariant functions are SECURITY DEFINER routines owned by the cage owner; before either is
called its definition is checked (owner, STABLE, the pinned path) AND its body must match an expected
digest: the one the caller took from a lock file, or - when there is no lock yet - the digest of the
canonical body the frozen v0.4 engine installs. A body nobody vouches for is never executed; the
snapshot then reports the invariants as unavailable instead (`meta["invariant_routines"]`).

Performance architecture (DD-07):
- `Q_EXPR_DEPS` pre-filters `pg_depend` once via a `MATERIALIZED` CTE over
  `refclassid IN (pg_proc, pg_operator, pg_cast)` (~4x faster on 300-table schemas with exact
  row parity).
- `Q_DEP_EDGES` filters `d.objid >= 16384` (`FirstNormalObjectId`, source OID only — never
  `refobjid`) to skip built-in `pg_catalog` noise.
- Independent queries run in **4 pipelined waves** via `psycopg` `conn.pipeline()` inside the
  same RR transaction (collapsing ~35 sequential RTTs into 4 flights, with automatic sequential
  fallback if libpq lacks pipeline support).
"""

from __future__ import annotations

import hashlib
import json
import re
import string
import time
from dataclasses import dataclass, field
from typing import Any, Literal

import psycopg
from psycopg.rows import dict_row

from .roles import CAGE_SCHEMAS, RoleRegistry

TABLE_PRIVS = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
WRITE_PRIVS = frozenset({"INSERT", "UPDATE", "DELETE", "TRUNCATE"})
SEQ_PRIVS = ("USAGE", "SELECT", "UPDATE")
FIRST_NORMAL_OID = 16384  # objects below this OID were created by initdb (built-in)


@dataclass(frozen=True)
class CatalogContext:
    """What to govern. Positional order kept compatible with 0.3.x."""

    roles: RoleRegistry | None = None
    schema: str | None = None
    table: str | None = None
    tenant_column: str | None = None
    app_owner: str | None = None
    installer: str | None = None
    refunds_table: str | None = None
    all_user_schemas: bool = False
    include_schemas: tuple[str, ...] = ()
    audit_roles: tuple[str, ...] = ()
    include_all_schema_routines: bool = False
    mode: Literal["cage", "audit"] = "cage"
    expected_invariant_digests: dict[str, str] | None = None

    def __post_init__(self) -> None:
        if self.mode not in ("cage", "audit"):
            raise ValueError("CatalogContext.mode must be 'cage' or 'audit'")

    @property
    def cage_roles(self) -> list[str]:
        return list(self.roles.all) if self.roles else []

    @property
    def logins(self) -> list[str]:
        return sorted({*(self.roles.logins if self.roles else ()), *self.audit_roles})

    @property
    def principals(self) -> list[str]:
        return sorted({*self.cage_roles, *self.audit_roles})

    @property
    def watched_roles(self) -> list[str]:
        extra = [r for r in (self.app_owner, self.installer) if r]
        return sorted({*self.principals, *extra})

    @property
    def audit_scope(self) -> bool:
        return self.all_user_schemas or bool(self.include_schemas)


def normalize_body(body: str | None) -> str | None:
    if body is None:
        return None
    return body.replace("\r\n", "\n")


def sha256_hex(text: str | None) -> str | None:
    return None if text is None else hashlib.sha256(text.encode("utf-8")).hexdigest()


# sha256 of the stored body (`pg_proc.prosrc`) of the two counts-only invariant routines exactly as the
# frozen v0.4 engine installs them. `grant_invariants()` names the two issuer roles of the cage it
# belongs to, so those two literals are put back as the template's placeholders before hashing (see
# `canonical_invariant_src_sha256`); nothing else in either body depends on the installation.
#
# This is the expected digest for a snapshot taken WITHOUT one (`pgcage lock`, before any lock file
# exists): the routines are executed only when their body is byte-for-byte the canonical one. A body
# that was edited - or installed by a build with a different template - is not called; the snapshot
# reports the invariants as unavailable and the lock pins the body it found for review.
# `tests/test_v08_try_witness_audit.py` re-derives both digests from `sql_builder`, so the two cannot
# drift apart silently.
CANONICAL_INVARIANT_SRC_SHA256: dict[str, frozenset[str]] = {
    "pgcage.grant_invariants()": frozenset({"3c21f7ffaef61490e0ec3f565f38550233331af484cdb5f0c4d92c34de678b0a"}),
    "pgcage.ledger_invariants()": frozenset({"03a4153bb648033350df240cc04b804f3e42faee0ee1f9cd289c369a1c55f6d4"}),
}
_INVARIANT_ROLE_PLACEHOLDERS = (("{agent_issuer_lit}", "agent_issuer"), ("{approver_issuer_lit}", "approver_issuer"))


def canonical_invariant_src_sha256(src: str | None, roles: RoleRegistry | None) -> str | None:
    """Digest of an invariant routine's stored body with this cage's issuer-role literals replaced by
    the template placeholders - comparable with `CANONICAL_INVARIANT_SRC_SHA256` for any role prefix."""
    text = normalize_body(src)
    if text is None or roles is None:
        return None
    for placeholder, attr in _INVARIANT_ROLE_PLACEHOLDERS:
        text = text.replace(psycopg.sql.Literal(getattr(roles, attr)).as_string(None), placeholder)
    return sha256_hex(text)


# ----------------------------------------------------------------------------------------------
# Queries (search_path is pg_catalog for the whole snapshot; strictly read-only)
# ----------------------------------------------------------------------------------------------

Q_META = """
SELECT current_setting('server_version') AS server_version,
       current_setting('server_version_num')::int AS server_version_num,
       current_setting('transaction_isolation') AS isolation,
       current_setting('transaction_read_only') AS read_only,
       current_setting('jit') AS jit,
       current_setting('log_parameter_max_length', true) AS log_parameter_max_length,
       current_setting('log_parameter_max_length_on_error', true) AS log_parameter_max_length_on_error,
       current_setting('log_statement', true) AS log_statement,
       current_database() AS database, current_user AS reader,
       EXISTS (SELECT 1 FROM pg_roles pr WHERE pr.rolname = 'PUBLIC') AS role_named_upper_public,
       EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'pgcage' AND c.relname = 'install_meta') AS cage_installed,
       coalesce((SELECT has_schema_privilege(n.oid, 'USAGE') FROM pg_namespace n WHERE n.nspname = 'pgcage'),
                false) AS can_use_pgcage,
       coalesce((SELECT has_function_privilege(p.oid, 'EXECUTE')
                   FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                  WHERE n.nspname = 'pgcage' AND p.proname = 'grant_invariants' AND p.pronargs = 0
                  LIMIT 1), false) AS can_call_grant_invariants,
       coalesce((SELECT has_function_privilege(p.oid, 'EXECUTE')
                   FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                  WHERE n.nspname = 'pgcage' AND p.proname = 'ledger_invariants' AND p.pronargs = 0
                  LIMIT 1), false) AS can_call_ledger_invariants,
       /*PUBLIC_CAN_ATTACH_TRIGGER*/ AS public_can_attach_trigger
"""

# `c` (in schema `n` = pgcage) is the cage's own relation: an ordinary table without row security, owned by
# the schema's owner - a NOLOGIN, non-superuser role that also owns pgcage.install_meta - with built-in column
# types only. Before any install, a login with CREATE on the database can plant a `pgcage` schema; a policy,
# or a user-defined type's cast or output function, would then run as whoever reads it (a superuser's
# `COPY ... TO PROGRAM` included). So would a generated column (PG 18 VIRTUAL ones run on every read), a rule,
# an inheritance relative (a plain FROM scans children), or an expression in an index or extended statistics
# (the planner evaluates them, even on an empty table), or a CHECK / exclusion constraint calling user code
# (`constraint_exclusion` folds a CHECK at plan time): only built-in, expression-free indexes are accepted (a
# built-in partial index predicate such as `WHERE revoked_at IS NULL` stays fine), and only constraints calling
# built-ins. Anything else in its place is treated as absent, and the cage's relations are always read FROM ONLY.
# No non-superuser may act as that owner (SET, or its privileges through INHERIT: `USAGE`; the installer's
# ADMIN-only custody is fine): such a member could add an index, statistics, a policy or a rule between this
# check and the read.
_USER_CODE_DEP = """d.refobjid >= 16384
                   AND d.refclassid IN ('pg_catalog.pg_proc'::pg_catalog.regclass, 'pg_catalog.pg_operator'::pg_catalog.regclass,
                                        'pg_catalog.pg_cast'::pg_catalog.regclass, 'pg_catalog.pg_opclass'::pg_catalog.regclass,
                                        'pg_catalog.pg_type'::pg_catalog.regclass)"""
CAGE_RELATION_TRUSTED = """(
  c.relkind = 'r' AND NOT c.relrowsecurity AND c.relowner = n.nspowner
  AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles o WHERE o.oid = c.relowner AND NOT o.rolcanlogin AND NOT o.rolsuper)
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles m WHERE NOT m.rolsuper AND m.oid <> c.relowner
                     AND (pg_catalog.pg_has_role(m.oid, c.relowner, 'SET')
                          OR pg_catalog.pg_has_role(m.oid, c.relowner, 'USAGE')))
  AND EXISTS (SELECT 1 FROM pg_catalog.pg_class m WHERE m.relnamespace = n.oid AND m.relname = 'install_meta'
                 AND m.relkind = 'r' AND m.relowner = c.relowner)
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0
                     AND NOT a.attisdropped AND (a.atttypid >= 16384 OR a.attgenerated <> ''))
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i WHERE c.oid IN (i.inhrelid, i.inhparent))
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_rewrite w WHERE w.ev_class = c.oid)
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_statistic_ext x WHERE x.stxrelid = c.oid AND x.stxexprs IS NOT NULL)
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_index ix WHERE ix.indrelid = c.oid
                     AND (ix.indexprs IS NOT NULL OR 16384 <= ANY (ix.indclass::pg_catalog.oid[])
                          OR EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                                      WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass
                                        AND d.objid = ix.indexrelid AND """ + _USER_CODE_DEP + """)))
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_depend d
                     ON d.classid = 'pg_catalog.pg_constraint'::pg_catalog.regclass AND d.objid = k.oid
                  WHERE k.conrelid = c.oid AND k.contype IN ('c', 'x') AND """ + _USER_CODE_DEP + """))"""

Q_CAGE_TABLES = """
SELECT c.relname::text AS name, has_table_privilege(c.oid, 'SELECT') AND """ + CAGE_RELATION_TRUSTED + """ AS readable,
       ARRAY(SELECT a.attname::text FROM pg_attribute a
              WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped) AS columns
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'pgcage' AND c.relkind IN ('r', 'p')
   AND c.relname IN ('install_meta', 'verbs', 'transitions', 'action_states', 'tenant_limits', 'grants')
"""

CAGE_SHAPES: dict[str, frozenset[str]] = {
    "install_meta": frozenset({"role_prefix", "installer", "target_schema", "target_table", "target_tenant_column",
                               "app_owner"}),
    "verbs": frozenset({"verb", "cap_cents", "cap_count"}),
    "transitions": frozenset({"verb", "from_status", "to_status"}),
    "action_states": frozenset({"status"}),
    "tenant_limits": frozenset({"tenant_id", "verb", "cap_cents", "cap_count", "paused"}),
    "grants": frozenset({"tenant_id", "actor", "scopes", "spend_cap_cents", "minted_by", "minted_at", "expires_at",
                         "revoked_at"}),
}

Q_INSTALL_META = "SELECT to_jsonb(m) - 'installed_at' AS m FROM ONLY pgcage.install_meta m"

Q_POLICY_DATA = """
SELECT (SELECT coalesce(jsonb_agg(to_jsonb(v) ORDER BY v.verb), '[]') FROM ONLY pgcage.verbs v) AS verbs,
       (SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY t.verb, t.from_status, t.to_status), '[]')
          FROM ONLY pgcage.transitions t) AS transitions,
       (SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.status), '[]') FROM ONLY pgcage.action_states s) AS action_states,
       (SELECT coalesce(jsonb_agg(to_jsonb(tl) - 'paused' ORDER BY tl.tenant_id, tl.verb), '[]')
          FROM ONLY pgcage.tenant_limits tl JOIN ONLY pgcage.verbs v ON v.verb = tl.verb
         WHERE tl.cap_cents > v.cap_cents OR tl.cap_count > v.cap_count) AS raised_overrides
"""

Q_GRANT_INVARIANTS_FN = "SELECT pgcage.grant_invariants() AS gi"
Q_LEDGER_INVARIANTS_FN = "SELECT pgcage.ledger_invariants() AS li"

Q_GOVERNED = """
WITH RECURSIVE
cage_ns AS (SELECT n.oid FROM pg_namespace n WHERE n.nspname = ANY(%(schemas)s)),
user_ns AS (SELECT n.oid FROM pg_namespace n
             WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_toast'
               AND n.nspname !~ '^pg_temp_'),
watch AS (
  SELECT r.oid FROM pg_roles r WHERE r.rolname = ANY(%(principals)s)
  UNION
  -- Audit mode only: every role an audited (non-superuser) role is a member of. What it reaches after
  -- SET ROLE - a table, a sequence - is governed like what it holds directly. Empty in cage mode.
  SELECT r.oid FROM pg_roles me JOIN pg_roles r ON r.oid <> me.oid
   WHERE %(audit_mode)s AND me.rolname = ANY(%(principals)s) AND NOT me.rolsuper
     AND pg_has_role(me.oid, r.oid, 'MEMBER')
),
seed AS (
  SELECT c.oid FROM pg_class c WHERE c.relnamespace IN (SELECT oid FROM cage_ns) AND c.relkind IN ('r','p','v','m','f','S')
  UNION
  SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname = %(schema)s AND c.relname = ANY(%(target_names)s)
  UNION
  -- Audit mode also takes the sequences of the audited schemas: a sequence is written through the
  -- same predefined roles and default ACLs as a table, and was invisible to A2 before.
  SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE (c.relkind IN ('r','p','v','m','f') OR (%(audit_mode)s AND c.relkind = 'S')) AND c.relpersistence <> 't'
     AND ((%(all_user)s AND c.relnamespace IN (SELECT oid FROM user_ns)) OR n.nspname = ANY(%(include_schemas)s))
  UNION
  -- Relations outside the requested schemas that a watched role reaches. An explicit ACL, ownership or
  -- a column ACL is the ordinary way in. Audit mode adds the blanket one: a watched role that is a
  -- superuser or holds pg_read_all_data / pg_write_all_data reaches a relation whose ACL is still the
  -- default (relacl IS NULL) - a bigserial sequence, a table in another schema - just as well, and so does
  -- one holding pg_maintain, for MAINTAIN.
  SELECT c.oid
    FROM pg_class c
   WHERE c.relkind IN ('r','p','v','m','f','S') AND c.relpersistence <> 't'
     AND c.relnamespace IN (SELECT oid FROM user_ns)
     AND (c.relacl IS NOT NULL OR c.relowner IN (SELECT oid FROM watch)
          OR EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0 AND a.attacl IS NOT NULL)
          OR (%(audit_mode)s AND EXISTS (
                SELECT 1 FROM watch w JOIN pg_roles wr ON wr.oid = w.oid
                 WHERE wr.rolsuper OR pg_has_role(w.oid, 'pg_read_all_data'::name, 'USAGE')
                    OR pg_has_role(w.oid, 'pg_write_all_data'::name, 'USAGE')
                    -- pg_maintain (PostgreSQL 17+; looked up so a PostgreSQL 16 server does not fail on it)
                    OR EXISTS (SELECT 1 FROM pg_roles mr
                                WHERE mr.rolname = 'pg_maintain' AND pg_has_role(w.oid, mr.oid, 'USAGE')))))
     AND (CASE WHEN c.relkind = 'S'
               THEN has_sequence_privilege('public', c.oid, 'USAGE,SELECT,UPDATE')
                    OR EXISTS (SELECT 1 FROM watch w WHERE has_sequence_privilege(w.oid, c.oid, 'USAGE,SELECT,UPDATE'))
               ELSE has_table_privilege('public', c.oid, %(privs_csv)s)
                    OR has_any_column_privilege('public', c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
                    OR EXISTS (SELECT 1 FROM watch w
                                WHERE has_table_privilege(w.oid, c.oid, %(privs_csv)s)
                                   OR has_any_column_privilege(w.oid, c.oid, 'SELECT,INSERT,UPDATE,REFERENCES'))
          END)
  UNION
  SELECT con.conrelid FROM pg_constraint con
   WHERE con.contype = 'f'
     AND con.confrelid IN (SELECT c.oid FROM pg_class c WHERE c.relnamespace IN (SELECT oid FROM cage_ns))
),
closure AS (
  SELECT oid FROM seed
  UNION
  SELECT CASE WHEN i.inhparent = cl.oid THEN i.inhrelid ELSE i.inhparent END
    FROM pg_inherits i JOIN closure cl ON cl.oid IN (i.inhparent, i.inhrelid)
),
-- Audit mode only: the base relations a governed view or materialized view reads, transitively and
-- across schemas, so `--schema public` still sees an RLS table in another schema behind a view.
-- Empty in cage mode, so the governed set (and every lock) is unchanged there.
vb AS (
  SELECT cl.oid FROM closure cl JOIN pg_class vc ON vc.oid = cl.oid
   WHERE %(audit_mode)s AND vc.relkind IN ('v', 'm')
  UNION
  SELECT d.refobjid
    FROM vb
    JOIN pg_rewrite w ON w.ev_class = vb.oid AND w.rulename = '_RETURN'
    JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = w.oid
                    AND d.refclassid = 'pg_class'::regclass AND d.deptype = 'n' AND d.refobjid <> w.ev_class
    JOIN pg_class bc ON bc.oid = d.refobjid AND bc.relkind IN ('r','p','v','m','f') AND bc.relpersistence <> 't'
                    AND bc.relnamespace IN (SELECT oid FROM user_ns)
)
SELECT c.oid, format('%%I.%%I', n.nspname, c.relname) AS key, n.nspname AS schema, c.relname AS name,
       c.relkind::text AS kind, pg_get_userbyid(c.relowner) AS owner, c.relrowsecurity AS rls_enabled,
       c.relforcerowsecurity AS rls_forced, coalesce(c.reloptions, '{}'::text[]) AS options,
       c.relpersistence::text AS persistence, (c.relnamespace IN (SELECT oid FROM cage_ns)) AS cage_owned,
       CASE WHEN c.relkind IN ('v', 'm') THEN pg_get_viewdef(c.oid) END AS viewdef,
       ARRAY(SELECT format('%%I.%%I', pn.nspname, pc.relname)
               FROM pg_inherits i JOIN pg_class pc ON pc.oid = i.inhparent JOIN pg_namespace pn ON pn.oid = pc.relnamespace
              WHERE i.inhrelid = c.oid ORDER BY 1) AS parents,
       (SELECT e.extname::text FROM pg_depend d JOIN pg_extension e ON e.oid = d.refobjid
         WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.refclassid = 'pg_extension'::regclass
           AND d.deptype = 'e' LIMIT 1) AS extension,
       (c.oid NOT IN (SELECT oid FROM closure)) AS view_base_only
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.oid IN (SELECT oid FROM closure) OR c.oid IN (SELECT oid FROM vb)
"""

Q_COLUMNS = """
SELECT a.attrelid AS rel, a.attname AS col, format_type(a.atttypid, a.atttypmod) AS type,
       (a.attnotnull AND NOT EXISTS (SELECT 1 FROM pg_constraint nk WHERE nk.conrelid = a.attrelid AND nk.contype = 'n'
                                     AND NOT nk.convalidated AND a.attnum = ANY (nk.conkey))) AS notnull,
       coalesce(co.collname, '') AS collation, co.collisdeterministic AS deterministic,
       a.attidentity::text AS identity, a.attgenerated::text AS generated,
       pg_get_expr(d.adbin, d.adrelid) AS default_expr, t.typtype::text AS typtype, tn.nspname AS type_schema,
       a.atttypid AS type_oid, t.typarray AS type_array_oid
  FROM pg_attribute a
  JOIN pg_type t ON t.oid = a.atttypid JOIN pg_namespace tn ON tn.oid = t.typnamespace
  LEFT JOIN pg_collation co ON co.oid = a.attcollation AND a.attcollation <> 0
  LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
 WHERE a.attrelid = ANY(%(rels)s) AND a.attnum > 0 AND NOT a.attisdropped
"""

Q_CONSTRAINTS = """
SELECT format('%%I.%%I', n.nspname, c.relname) AS rel, NULL::text AS domain, con.conname AS name,
       format('%%I.%%I', n.nspname, c.relname) || '/' || format('%%I', con.conname) AS key,
       con.contype::text AS type, pg_get_constraintdef(con.oid) AS def, con.condeferrable AS deferrable,
       con.condeferred AS deferred, con.convalidated AS validated,
       CASE WHEN con.contype = 'f' THEN format('%%I.%%I', fn.nspname, fc.relname) END AS references,
       con.confupdtype::text AS on_update, con.confdeltype::text AS on_delete, /*ENFORCED*/ AS enforced
  FROM pg_constraint con
  JOIN pg_class c ON c.oid = con.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace
  LEFT JOIN pg_class fc ON fc.oid = con.confrelid LEFT JOIN pg_namespace fn ON fn.oid = fc.relnamespace
 WHERE con.conparentid = 0 AND (con.conrelid = ANY(%(rels)s) OR con.confrelid = ANY(%(rels)s))
UNION ALL
SELECT NULL, format('%%I.%%I', tn.nspname, t.typname), con.conname,
       'domain:' || format('%%I.%%I', tn.nspname, t.typname) || '/' || format('%%I', con.conname),
       con.contype::text, pg_get_constraintdef(con.oid), con.condeferrable, con.condeferred, con.convalidated,
       NULL, NULL, NULL, NULL::boolean
  FROM pg_constraint con JOIN pg_type t ON t.oid = con.contypid JOIN pg_namespace tn ON tn.oid = t.typnamespace
 WHERE con.contypid IN (SELECT a.atttypid FROM pg_attribute a
                         WHERE a.attrelid = ANY(%(rels)s) AND a.attnum > 0 AND NOT a.attisdropped)
"""

Q_INDEXES = """
SELECT format('%%I.%%I', n.nspname, c.relname) AS rel, format('%%I.%%I', xn.nspname, ic.relname) AS key,
       ic.relname AS name,
       i.indisunique AS is_unique, i.indisprimary AS is_primary, i.indisvalid AS is_valid, i.indisready AS is_ready,
       i.indislive AS is_live, i.indimmediate AS is_immediate, i.indnullsnotdistinct AS nulls_not_distinct,
       ARRAY(SELECT CASE WHEN k.attnum = 0 THEN '<expr>' ELSE a.attname::text END
               FROM unnest(i.indkey[0:i.indnkeyatts - 1]) WITH ORDINALITY AS k(attnum, ord)
               LEFT JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum ORDER BY k.ord) AS key_cols,
       ARRAY(SELECT a.attname::text
               FROM unnest(i.indkey[i.indnkeyatts:i.indnatts - 1]) WITH ORDINALITY AS k(attnum, ord)
               JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum ORDER BY k.ord) AS include_cols,
       ARRAY(SELECT format('%%I.%%I', opn.nspname, opc.opcname)
               FROM unnest(i.indclass::oid[]) WITH ORDINALITY AS k(oc, ord)
               JOIN pg_opclass opc ON opc.oid = k.oc JOIN pg_namespace opn ON opn.oid = opc.opcnamespace
              ORDER BY k.ord) AS opclasses,
       ARRAY(SELECT coalesce(co.collname, '')
               FROM unnest(i.indcollation::oid[]) WITH ORDINALITY AS k(cl, ord)
               LEFT JOIN pg_collation co ON co.oid = k.cl ORDER BY k.ord) AS collations,
       pg_get_expr(i.indpred, i.indrelid) AS predicate, pg_get_expr(i.indexprs, i.indrelid) AS expressions
  FROM pg_index i
  JOIN pg_class ic ON ic.oid = i.indexrelid JOIN pg_namespace xn ON xn.oid = ic.relnamespace
  JOIN pg_class c ON c.oid = i.indrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE i.indrelid = ANY(%(index_rels)s)
"""

Q_STATISTICS = """
SELECT format('%%I.%%I', n.nspname, c.relname) AS rel, s.stxname AS name,
       format('%%I.%%I', n.nspname, c.relname) || '/' || format('%%I', s.stxname) AS key,
       pg_get_statisticsobjdef(s.oid) AS def, pg_get_userbyid(s.stxowner) AS owner
  FROM pg_statistic_ext s JOIN pg_class c ON c.oid = s.stxrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE s.stxrelid = ANY(%(rels)s)
"""

Q_TRIGGERS = """
SELECT format('%%I.%%I', n.nspname, c.relname) AS rel, t.tgname AS name,
       format('%%I.%%I', n.nspname, c.relname) || '/' || format('%%I', t.tgname) AS key,
       t.tgenabled::text AS enabled, t.tgtype::int AS tgtype, pg_get_triggerdef(t.oid) AS def,
       t.tgfoid::regprocedure::text AS function, t.tgfoid AS foid,
       encode(sha256(convert_to(coalesce(pg_get_functiondef(t.tgfoid), ''), 'UTF8')), 'hex') AS function_sha256
  FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE t.tgrelid = ANY(%(rels)s) AND NOT t.tgisinternal AND t.tgparentid = 0
"""

Q_RULES = """
SELECT format('%%I.%%I', n.nspname, c.relname) AS rel, w.rulename AS name,
       format('%%I.%%I', n.nspname, c.relname) || '/' || format('%%I', w.rulename) AS key,
       w.ev_type::text AS event, w.is_instead, pg_get_ruledef(w.oid) AS def
  FROM pg_rewrite w JOIN pg_class c ON c.oid = w.ev_class JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE w.ev_class = ANY(%(rels)s) AND w.rulename <> '_RETURN'
"""

Q_POLICIES = """
SELECT format('%%I.%%I', n.nspname, c.relname) AS rel, p.polname AS name,
       format('%%I.%%I', n.nspname, c.relname) || '/' || format('%%I', p.polname) AS key,
       p.polcmd::text AS cmd, p.polpermissive AS permissive,
       ARRAY(SELECT CASE WHEN rid = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(rid)::text END
               FROM unnest(p.polroles) AS rid ORDER BY 1) AS roles,
       ARRAY(SELECT pr.rolname::text
               FROM pg_roles pr
              WHERE pr.rolname = ANY(%(principals)s)
                AND EXISTS (SELECT 1 FROM unnest(p.polroles) AS rid
                             WHERE rid = 0 OR pg_has_role(pr.oid, rid, 'USAGE'))
              ORDER BY 1) AS effective_roles,
       pg_get_expr(p.polqual, p.polrelid) AS qual, pg_get_expr(p.polwithcheck, p.polrelid) AS with_check
  FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE p.polrelid = ANY(%(rels)s)
"""

Q_EVENT_TRIGGERS = """
SELECT e.evtname AS name, e.evtevent AS event, e.evtenabled::text AS enabled, pg_get_userbyid(e.evtowner) AS owner,
       e.evtfoid::regprocedure::text AS function, coalesce(e.evttags, '{}'::text[]) AS tags, e.evtfoid AS foid
  FROM pg_event_trigger e
"""

# A value coerced to a domain (CoerceToDomain) runs the CHECK constraints of that domain and of every domain
# beneath it, while pg_depend records only the outer type: `domain_calls` maps a user type to what they call.
# `type_up` is every way a type's values hold another's: a domain over its base, an array over its element, a
# composite over its attributes, a range over its subtype and a multirange over its range, and a domain whose
# CHECK coerces to another type. `domain_chain` climbs it from each user domain (no user domain: no work).
_DOMAIN_CALLS = """type_up(child, parent) AS MATERIALIZED (
  SELECT t.typbasetype, t.oid FROM pg_type t WHERE t.typtype = 'd' AND t.typbasetype >= 16384
  UNION ALL
  SELECT t.typelem, t.oid FROM pg_type t
   WHERE t.typelem >= 16384 AND t.typsubscript = 'pg_catalog.array_subscript_handler'::pg_catalog.regproc
  UNION ALL
  SELECT a.atttypid, t.oid FROM pg_type t JOIN pg_attribute a ON a.attrelid = t.typrelid
   WHERE t.typtype = 'c' AND a.attnum > 0 AND NOT a.attisdropped AND a.atttypid >= 16384
  UNION ALL
  SELECT r.rngsubtype, r.rngtypid FROM pg_range r WHERE r.rngsubtype >= 16384
  UNION ALL
  SELECT r.rngtypid, r.rngmultitypid FROM pg_range r WHERE r.rngtypid >= 16384
  UNION ALL
  SELECT d.refobjid, k.contypid FROM pg_constraint k
    JOIN pg_depend d ON d.classid = 'pg_constraint'::regclass AND d.objid = k.oid
                    AND d.refclassid = 'pg_type'::regclass AND d.deptype = 'n'
   WHERE k.contypid <> 0 AND d.refobjid >= 16384
), domain_chain(typ, base) AS (
  SELECT t.oid, t.oid FROM pg_type t WHERE t.typtype = 'd' AND t.oid >= 16384
  UNION
  SELECT u.parent, c.base FROM domain_chain c JOIN type_up u ON u.child = c.typ
), domain_calls AS (
  SELECT c.typ, k.conname, d.refclassid, d.refobjid
    FROM domain_chain c JOIN pg_constraint k ON k.contypid = c.base
    JOIN pg_depend d ON d.classid = 'pg_constraint'::regclass AND d.objid = k.oid
   WHERE d.refclassid IN ('pg_proc'::regclass, 'pg_operator'::regclass, 'pg_cast'::regclass)
)"""

# Every function a relation's stored expressions call, per relation (`/*RELS*/` selects them), resolved through
# user operators, casts and domains. A column with no default of its own takes its domain type's DEFAULT (that
# type's own copy: CREATE DOMAIN copies its base's, and a cast to the domain never evaluates it). DD-07
# optimization: materialize pg_depend restricted to refclassid IN (pg_proc, pg_operator, pg_cast) ONCE so all
# expression branches reuse a tiny set (measured ~4x faster on 300-table schemas).
_EXPR_FNS = _DOMAIN_CALLS + """, deps AS MATERIALIZED (
  SELECT d.classid, d.objid, d.refclassid, d.refobjid
    FROM pg_depend d
   WHERE d.refclassid IN ('pg_proc'::regclass, 'pg_operator'::regclass, 'pg_cast'::regclass)
  UNION ALL
  SELECT d.classid, d.objid, dc.refclassid, dc.refobjid
    FROM pg_depend d JOIN domain_calls dc ON d.refclassid = 'pg_type'::regclass AND dc.typ = d.refobjid
   WHERE d.deptype = 'n'
), x AS (
  SELECT 'default'::text AS kind, ad.adrelid AS relid, a.attname::text AS obj, d.refclassid, d.refobjid
    FROM deps d JOIN pg_attrdef ad ON d.classid = 'pg_attrdef'::regclass AND d.objid = ad.oid
    JOIN pg_attribute a ON a.attrelid = ad.adrelid AND a.attnum = ad.adnum
   WHERE ad.adrelid /*RELS*/
  UNION ALL
  SELECT 'constraint', con.conrelid, con.conname::text, d.refclassid, d.refobjid
    FROM deps d JOIN pg_constraint con ON d.classid = 'pg_constraint'::regclass AND d.objid = con.oid
   WHERE con.conrelid /*RELS*/
  UNION ALL
  SELECT 'domain', a.attrelid, a.attname::text || ':' || dc.conname::text, dc.refclassid, dc.refobjid
    FROM pg_attribute a JOIN domain_calls dc ON dc.typ = a.atttypid
   WHERE a.attrelid /*RELS*/ AND a.attnum > 0 AND NOT a.attisdropped
  UNION ALL
  SELECT 'default', a.attrelid, a.attname::text, d.refclassid, d.refobjid
    FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid AND t.typtype = 'd' AND t.typdefaultbin IS NOT NULL
    JOIN deps d ON d.classid = 'pg_type'::regclass AND d.objid = t.oid
   WHERE a.attrelid /*RELS*/ AND a.attnum > 0 AND NOT a.attisdropped AND NOT a.atthasdef
  UNION ALL
  SELECT 'policy', p.polrelid, p.polname::text, d.refclassid, d.refobjid
    FROM deps d JOIN pg_policy p ON d.classid = 'pg_policy'::regclass AND d.objid = p.oid
   WHERE p.polrelid /*RELS*/
  UNION ALL
  SELECT 'trigger', t.tgrelid, t.tgname::text, d.refclassid, d.refobjid
    FROM deps d JOIN pg_trigger t ON d.classid = 'pg_trigger'::regclass AND d.objid = t.oid
   WHERE t.tgrelid /*RELS*/ AND NOT t.tgisinternal
  UNION ALL
  SELECT CASE WHEN w.rulename = '_RETURN' THEN 'view' ELSE 'rule' END, w.ev_class, w.rulename::text,
         d.refclassid, d.refobjid
    FROM deps d JOIN pg_rewrite w ON d.classid = 'pg_rewrite'::regclass AND d.objid = w.oid
   WHERE w.ev_class /*RELS*/
  UNION ALL
  SELECT 'index', i.indrelid, ic.relname::text, d.refclassid, d.refobjid
    FROM deps d JOIN pg_index i ON d.classid = 'pg_class'::regclass AND d.objid = i.indexrelid
    JOIN pg_class ic ON ic.oid = i.indexrelid
   WHERE i.indrelid /*RELS*/
  UNION ALL
  SELECT 'statistics', s.stxrelid, s.stxname::text, d.refclassid, d.refobjid
    FROM deps d JOIN pg_statistic_ext s ON d.classid = 'pg_statistic_ext'::regclass AND d.objid = s.oid
   WHERE s.stxrelid /*RELS*/
), f AS (
  SELECT x.kind, x.relid, x.obj, x.refobjid AS proc, NULL::text AS via, NULL::oid AS via_oid, NULL::text AS via_kind
    FROM x WHERE x.refclassid = 'pg_proc'::regclass
  UNION ALL
  SELECT x.kind, x.relid, x.obj, o.oprcode::oid, 'operator ' || o.oid::regoperator::text, o.oid, 'operator'
    FROM x JOIN pg_operator o ON x.refclassid = 'pg_operator'::regclass AND o.oid = x.refobjid
    JOIN pg_namespace onsp ON onsp.oid = o.oprnamespace
   WHERE onsp.nspname <> 'pg_catalog' AND o.oprcode::oid <> 0
  UNION ALL
  SELECT x.kind, x.relid, x.obj, ca.castfunc,
         'cast ' || format_type(ca.castsource, NULL) || ' -> ' || format_type(ca.casttarget, NULL), ca.oid, 'cast'
    FROM x JOIN pg_cast ca ON x.refclassid = 'pg_cast'::regclass AND ca.oid = x.refobjid
   WHERE ca.castfunc <> 0 AND ca.oid >= 16384
)"""
Q_EXPR_DEPS = "WITH RECURSIVE " + _EXPR_FNS.replace("/*RELS*/", "= ANY(%(rels)s)") + """
SELECT f.kind, format('%%I.%%I', n.nspname, c.relname) AS rel, f.obj, f.proc, f.proc::regprocedure::text AS function,
       pn.nspname AS function_schema, f.via, f.via_oid, f.via_kind
  FROM f
  JOIN pg_class c ON c.oid = f.relid JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_proc p ON p.oid = f.proc JOIN pg_namespace pn ON pn.oid = p.pronamespace
"""

# W15 CD-1: built-in functions that run the SQL text they are given and return its rows (the `*_to_xml` family,
# `ts_stat`, `ts_rewrite(tsquery, text)`). A stored query calling one reads whatever that text names, as whoever
# runs the query: for a materialized view that is the owner, on every REFRESH. These functions are pinned, so
# pg_depend records no row for them, nor for a table named only inside the text; callers match the `:funcid` of
# the stored query tree against this list. The `*_xmlschema` functions only describe the result's columns.
SQL_TEXT_EXECUTOR_NAMES = frozenset({
    "query_to_xml", "query_to_xml_and_xmlschema", "table_to_xml", "table_to_xml_and_xmlschema", "schema_to_xml",
    "schema_to_xml_and_xmlschema", "database_to_xml", "database_to_xml_and_xmlschema", "cursor_to_xml", "ts_stat",
    "ts_rewrite"})
SQL_TEXT_EXECUTOR_FNS = """
SELECT p.oid FROM pg_catalog.pg_proc p
 WHERE p.pronamespace = 'pg_catalog'::pg_catalog.regnamespace
   AND (p.proname IN (""" + ", ".join(f"'{n}'" for n in sorted(SQL_TEXT_EXECUTOR_NAMES - {"ts_rewrite"})) + """)
        OR (p.proname = 'ts_rewrite' AND p.pronargs = 2 AND p.proargtypes[1] = 'pg_catalog.text'::pg_catalog.regtype))"""

# W16 CD-1a: per relation, the `SQL_TEXT_EXECUTOR_FNS` its stored expressions call (`expr_exec(relid, op, proc)`),
# which `_EXPR_FNS` never sees (pinned, so no pg_depend row): CHECK constraints, column and domain defaults, domain
# CHECKs (`domain_chain`, so it follows `_DOMAIN_CALLS`), enabled triggers' WHEN and enabled rules, on the statement
# (`op`) that runs them. The executors are stable or volatile, so an index, statistics, partition key or generated
# column never holds one; a policy never runs under a foreign-key action (RI skips FORCE ROW LEVEL SECURITY).
# W17 CD-1b: INSERT and TRUNCATE triggers' WHEN, ON INSERT rules, ordinary views' queries (`SELECT`; a materialized
# view's query runs only at REFRESH: `Q_MATVIEW_EXECUTORS`) and policies (`POLICY`, matched by no foreign-key action
# step) too, with operator, aggregate and window function calls as well as plain ones.
_EXPR_EXECUTORS = """expr_exec(relid, op, proc) AS (
  SELECT x.relid, x.op, m.f[2]::oid
    FROM (SELECT k.conrelid, 'UPDATE', k.conbin::text FROM pg_constraint k WHERE k.contype = 'c' AND k.conrelid <> 0
          UNION ALL
          SELECT ad.adrelid, 'UPDATE', ad.adbin::text FROM pg_attrdef ad
          UNION ALL
          SELECT a.attrelid, 'UPDATE', t.typdefaultbin::text
            FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid AND t.typtype = 'd' AND t.typdefaultbin IS NOT NULL
           WHERE a.attnum > 0 AND NOT a.attisdropped AND NOT a.atthasdef
          UNION ALL
          SELECT a.attrelid, 'UPDATE', k.conbin::text
            FROM pg_attribute a JOIN domain_chain dc ON dc.typ = a.atttypid JOIN pg_constraint k ON k.contypid = dc.base
           WHERE a.attnum > 0 AND NOT a.attisdropped AND k.conbin IS NOT NULL
          UNION ALL
          SELECT tg.tgrelid, b.op, tg.tgqual::text
            FROM pg_trigger tg CROSS JOIN (VALUES (4, 'INSERT'), (8, 'DELETE'), (16, 'UPDATE'), (32, 'TRUNCATE')) b(bit, op)
           WHERE tg.tgqual IS NOT NULL AND NOT tg.tgisinternal AND tg.tgenabled IN ('O', 'A') AND (tg.tgtype & b.bit) <> 0
          UNION ALL
          SELECT w.ev_class, CASE w.ev_type WHEN '2' THEN 'UPDATE' WHEN '3' THEN 'INSERT' ELSE 'DELETE' END,
                 coalesce(w.ev_qual::text, '') || w.ev_action::text
            FROM pg_rewrite w WHERE w.ev_type IN ('2', '3', '4') AND w.ev_enabled IN ('O', 'A')
          UNION ALL
          SELECT w.ev_class, 'SELECT', w.ev_action::text
            FROM pg_rewrite w JOIN pg_class c ON c.oid = w.ev_class AND c.relkind = 'v' AND w.ev_class >= 16384
           WHERE w.ev_type = '1'
          UNION ALL
          SELECT p.polrelid, 'POLICY', coalesce(p.polqual::text, '') || coalesce(p.polwithcheck::text, '')
            FROM pg_policy p) x(relid, op, tree)
   CROSS JOIN LATERAL regexp_matches(x.tree, ':(funcid|opfuncid|aggfnoid|winfnoid) ([0-9]+)', 'g') m(f)
   WHERE m.f[2]::oid IN (""" + SQL_TEXT_EXECUTOR_FNS + """)
)"""

Q_PROC_UNIVERSE = """
SELECT p.oid, n.nspname AS schema, p.proname AS name, l.lanname AS language, p.prosrc AS src,
       p.prorettype IN ('pg_catalog.trigger'::regtype, 'pg_catalog.event_trigger'::regtype) AS is_trigger
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_language l ON l.oid = p.prolang
 WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_toast'
"""

# DD-07: d.objid >= 16384 filters source OIDs only (never refobjid), skipping initdb catalog noise. A user
# domain the source coerces to stands for what its CHECK constraints call (`domain_calls`).
Q_DEP_EDGES = "WITH RECURSIVE " + _DOMAIN_CALLS + """
SELECT (d.classid = 'pg_rewrite'::regclass) AS from_rule, d.objid AS src,
       CASE coalesce(dc.refclassid, d.refclassid) WHEN 'pg_proc'::regclass THEN 'proc'
            WHEN 'pg_operator'::regclass THEN 'op' WHEN 'pg_cast'::regclass THEN 'cast' ELSE 'rel' END AS kind,
       coalesce(dc.refobjid, d.refobjid) AS dst
  FROM pg_depend d
  LEFT JOIN domain_calls dc ON d.refclassid = 'pg_type'::regclass AND dc.typ = d.refobjid
 WHERE d.objid >= 16384
   AND d.classid IN ('pg_proc'::regclass, 'pg_rewrite'::regclass)
   AND (d.refclassid IN ('pg_proc'::regclass, 'pg_operator'::regclass, 'pg_cast'::regclass, 'pg_class'::regclass)
        OR dc.typ IS NOT NULL)
   AND d.deptype = 'n'
"""

Q_VIEW_RULES = """
SELECT w.ev_class AS rel, w.oid AS rule, format('%%I.%%I', n.nspname, c.relname) AS key
  FROM pg_rewrite w JOIN pg_class c ON c.oid = w.ev_class JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE w.rulename = '_RETURN' AND c.relkind IN ('v', 'm')
"""

Q_USER_OPERATORS = """
SELECT o.oid, o.oid::regoperator::text AS name, o.oprcode::oid AS proc, o.oprcode::regprocedure::text AS function,
       pn.nspname AS function_schema, o.oprleft, o.oprright,
       (SELECT e.extname::text FROM pg_depend d JOIN pg_extension e ON e.oid = d.refobjid
         WHERE d.classid = 'pg_operator'::regclass AND d.objid = o.oid AND d.refclassid = 'pg_extension'::regclass
           AND d.deptype = 'e' LIMIT 1) AS extension
  FROM pg_operator o JOIN pg_namespace n ON n.oid = o.oprnamespace
  JOIN pg_proc p ON p.oid = o.oprcode JOIN pg_namespace pn ON pn.oid = p.pronamespace
 WHERE n.nspname <> 'pg_catalog'
"""

Q_USER_CASTS = """
SELECT ca.oid, format_type(ca.castsource, NULL) AS source, format_type(ca.casttarget, NULL) AS target,
       ca.castsource, ca.casttarget, ca.castfunc AS proc,
       CASE WHEN ca.castfunc <> 0 THEN ca.castfunc::regprocedure::text END AS function,
       pn.nspname AS function_schema, ca.castcontext::text AS context, ca.castmethod::text AS method,
       (SELECT e.extname::text FROM pg_depend d JOIN pg_extension e ON e.oid = d.refobjid
         WHERE d.classid = 'pg_cast'::regclass AND d.objid = ca.oid AND d.refclassid = 'pg_extension'::regclass
           AND d.deptype = 'e' LIMIT 1) AS extension
  FROM pg_cast ca
  LEFT JOIN pg_proc p ON p.oid = ca.castfunc LEFT JOIN pg_namespace pn ON pn.oid = p.pronamespace
 WHERE ca.oid >= 16384
"""

# User namespaces: not the catalogs, toast or temporary schemas (`v5_manifest` filters with it too).
_USER_NSP_SQL = ("n.nspname NOT IN ('pg_catalog', 'information_schema') AND NOT pg_catalog.starts_with(n.nspname, 'pg_toast')"
                 " AND NOT pg_catalog.starts_with(n.nspname, 'pg_temp_')")

# The entries `e(fn, ns)` through which routine `p` runs: `p` itself, and each aggregate it supports - PostgreSQL
# checks the caller's EXECUTE on the aggregate only, and the aggregate owner's on each support function, which
# then runs as itself (a SECURITY DEFINER one as its owner).
AGGREGATE_SUPPORT = ("p.oid IN (a.aggtransfn, a.aggfinalfn, a.aggcombinefn, a.aggserialfn, a.aggdeserialfn, "
                     "a.aggmtransfn, a.aggminvtransfn, a.aggmfinalfn)")
_ENTRIES = ("(SELECT p.oid, p.pronamespace UNION ALL SELECT ap.oid, ap.pronamespace FROM pg_aggregate a"
            f" JOIN pg_proc ap ON ap.oid = a.aggfnoid WHERE {AGGREGATE_SUPPORT}) e(fn, ns)")
# An entry is reached by name (USAGE on its schema) or by OID: a view, rule, default, constraint, domain, policy,
# index, operator, cast, aggregate, argument default or SQL-standard body that embeds it - pg_depend records each
# such call site, and PostgreSQL checks EXECUTE there, never the schema.
_BY_OID = "EXISTS (SELECT 1 FROM pg_depend d WHERE d.refclassid = 'pg_proc'::regclass AND d.refobjid = e.fn)"


def entry_reachable(execute: str, usage: str) -> str:
    """SQL: some entry `e` of routine `p` satisfies `execute` and is reached by name (`usage`) or by OID."""
    return f"EXISTS (SELECT 1 FROM {_ENTRIES} WHERE {execute} AND ({usage} OR {_BY_OID}))"


def callable_by(who: str) -> str:
    """SQL: routine `p` can be run by the role expression `who`: it may EXECUTE an entry it reaches, or - W14 AB-6 -
    `p` is the `subtype_diff` or `canonical` function of a range type `who` may use: range operations call it with no
    EXECUTE check. W16 AB-3: a literal or cast of the range or its multirange checks USAGE on the schema only, never
    on the type, and the planner's range selectivity estimate calls `subtype_diff` too."""
    return ("(" + entry_reachable(f"has_function_privilege({who}, e.fn, 'EXECUTE')",
                                  f"has_schema_privilege({who}, e.ns, 'USAGE')") + f"""
            OR EXISTS (SELECT 1 FROM pg_catalog.pg_range rg
                         JOIN pg_catalog.pg_type rt ON rt.oid IN (rg.rngtypid, rg.rngmultitypid)
                        WHERE p.oid IN (rg.rngsubdiff, rg.rngcanonical)
                          AND pg_catalog.has_schema_privilege({who}, rt.typnamespace, 'USAGE')))""")


def trigger_attachable_by(who: str) -> str:
    """SQL: the role expression `who` can create a trigger: on a temporary table of its own (database TEMPORARY), on a
    table of its own in a schema it may CREATE in or create (database CREATE), or on a table or view it holds TRIGGER
    on (W14 AB-3, W15 AB-2)."""
    return f"""(pg_catalog.has_database_privilege({who}, pg_catalog.current_database(), 'TEMPORARY, CREATE')
            OR EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n WHERE {_USER_NSP_SQL}
                          AND pg_catalog.has_schema_privilege({who}, n.oid, 'CREATE'))
            OR EXISTS (SELECT 1 FROM pg_catalog.pg_class tc JOIN pg_catalog.pg_namespace n ON n.oid = tc.relnamespace
                        WHERE tc.relkind IN ('r', 'p', 'f', 'v') AND {_USER_NSP_SQL}
                          AND pg_catalog.has_table_privilege({who}, tc.oid, 'TRIGGER')))"""


# W17 CD-2a: whether PUBLIC alone can create a trigger (audit mode combines it per identity branch).
Q_META = Q_META.replace("/*PUBLIC_CAN_ATTACH_TRIGGER*/", trigger_attachable_by("'public'"))


def runnable_by(who: str) -> str:
    """SQL: routine `p` runs for the role expression `who`: `callable_by`, or - W16 CD-2 - a `RETURNS trigger` routine
    `who` may EXECUTE and name (`CREATE TRIGGER` resolves it by name only) and attach (`trigger_attachable_by`). An
    event trigger needs a superuser."""
    return (f"(CASE WHEN p.prorettype = 'pg_catalog.trigger'::pg_catalog.regtype"
            f" THEN pg_catalog.has_function_privilege({who}, p.oid, 'EXECUTE')"
            f" AND pg_catalog.has_schema_privilege({who}, p.pronamespace, 'USAGE') AND {trigger_attachable_by(who)}"
            f" ELSE {callable_by(who)} END)")


# W17 CD-2a: audit mode seeds the `RETURNS trigger` definers an audited identity may EXECUTE, name and attach too
# (`runnable_by`), in any schema; a cage-mode snapshot never lists one (its lock stays byte-identical).
_LOGIN_ANY = "EXISTS (SELECT 1 FROM pg_roles l WHERE l.rolname = ANY(%(login_priv_roles)s) AND {})"
Q_SECDEF_REACHABLE = """
SELECT DISTINCT p.oid
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
 WHERE p.prosecdef AND n.nspname NOT IN ('pg_catalog', 'information_schema')
   AND p.prorettype <> 'pg_catalog.event_trigger'::regtype
   AND (p.prorettype <> 'pg_catalog.trigger'::regtype OR %(audit_mode)s)
   AND (EXISTS (SELECT 1 FROM pg_roles l WHERE l.rolname = ANY(%(login_priv_roles)s) AND """ + runnable_by("l.oid") + """)
        OR """ + runnable_by("'public'") + """
        -- audit mode: EXECUTE, USAGE and a trigger's attachability may sit on roles one ADMIN OPTION merges; the
        -- audit decides per identity
        OR (%(audit_mode)s AND p.prorettype = 'pg_catalog.trigger'::regtype
            AND (has_function_privilege('public', p.oid, 'EXECUTE')
                 OR """ + _LOGIN_ANY.format("has_function_privilege(l.oid, p.oid, 'EXECUTE')") + """)
            AND (has_schema_privilege('public', p.pronamespace, 'USAGE')
                 OR """ + _LOGIN_ANY.format("has_schema_privilege(l.oid, p.pronamespace, 'USAGE')") + """)
            AND (""" + trigger_attachable_by("'public'") + """ OR """ + _LOGIN_ANY.format(trigger_attachable_by("l.oid")) + """))
        OR (%(audit_mode)s AND p.prorettype <> 'pg_catalog.trigger'::regtype AND """ + entry_reachable(
    "(has_function_privilege('public', e.fn, 'EXECUTE') OR EXISTS (SELECT 1 FROM pg_roles l"
    " WHERE l.rolname = ANY(%(login_priv_roles)s) AND has_function_privilege(l.oid, e.fn, 'EXECUTE')))",
    "(has_schema_privilege('public', e.ns, 'USAGE') OR EXISTS (SELECT 1 FROM pg_roles l"
    " WHERE l.rolname = ANY(%(login_priv_roles)s) AND has_schema_privilege(l.oid, e.ns, 'USAGE')))") + """))
"""

Q_SCHEMA_ROUTINES = """
SELECT p.oid FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
 WHERE p.prokind IN ('f', 'p')
   AND ((%(all_user)s AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_')
        OR n.nspname = ANY(%(include_schemas)s))
"""

Q_ROUTINES = """
SELECT p.oid, p.oid::regprocedure::text AS signature, n.nspname AS schema, pg_get_userbyid(p.proowner) AS owner,
       p.prosecdef AS secdef, p.prokind::text AS kind, l.lanname AS language, p.provolatile::text AS volatility,
       p.proleakproof AS leakproof, coalesce(p.proconfig, '{}'::text[]) AS config,
       format_type(p.prorettype, NULL) AS returns,
       CASE WHEN p.prokind IN ('f', 'p') THEN pg_get_functiondef(p.oid) END AS body,
       p.prosrc AS src,
       EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) x
                WHERE x.grantee = 0 AND x.privilege_type = 'EXECUTE') AS public_execute,
       ARRAY(SELECT r.rolname::text FROM pg_roles r
              WHERE r.rolname = ANY(%(exec_roles)s) AND has_function_privilege(r.oid, p.oid, 'EXECUTE')
              ORDER BY 1) AS execute_roles,
       ARRAY(SELECT r.rolname::text FROM pg_roles r
              WHERE r.rolname = ANY(%(logins)s) AND """ + runnable_by("r.oid") + """
                AND p.prorettype <> 'pg_catalog.event_trigger'::regtype
                AND (p.prorettype <> 'pg_catalog.trigger'::regtype OR %(audit_mode)s)
              ORDER BY 1) AS reachable_by,
       ARRAY(SELECT DISTINCT rn.nspname::text FROM pg_range rg
               JOIN pg_type rt ON rt.oid IN (rg.rngtypid, rg.rngmultitypid) JOIN pg_namespace rn ON rn.oid = rt.typnamespace
              WHERE %(audit_mode)s AND p.oid IN (rg.rngsubdiff, rg.rngcanonical) ORDER BY 1) AS range_schemas,
       (""" + callable_by("'public'") + """
        AND p.prorettype NOT IN ('pg_catalog.trigger'::regtype, 'pg_catalog.event_trigger'::regtype)) AS public_reachable,
       (p.prorettype = 'pg_catalog.trigger'::regtype AND """ + runnable_by("'public'") + """) AS public_attachable,
       ARRAY(SELECT jsonb_build_object('schema', en.nspname::text, 'by_oid', """ + _BY_OID + """,
                    'execute', ARRAY(SELECT r.rolname::text FROM pg_roles r WHERE (r.rolname = ANY(%(login_priv_roles)s)
                                      AND has_function_privilege(r.oid, e.fn, 'EXECUTE'))
                                     UNION ALL SELECT 'PUBLIC' WHERE has_function_privilege('public', e.fn, 'EXECUTE')
                                     ORDER BY 1))
               FROM """ + _ENTRIES + """ JOIN pg_namespace en ON en.oid = e.ns ORDER BY e.fn) AS entries,
       (SELECT e.extname::text FROM pg_depend d JOIN pg_extension e ON e.oid = d.refobjid
         WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.refclassid = 'pg_extension'::regclass
           AND d.deptype = 'e' LIMIT 1) AS extension
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_language l ON l.oid = p.prolang
 WHERE p.oid = ANY(%(oids)s)
"""

Q_VIEWDEFS = """
SELECT format('%%I.%%I', n.nspname, c.relname) AS key, pg_get_viewdef(c.oid) AS def
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.oid = ANY(%(oids)s) AND c.relkind IN ('v', 'm')
"""

Q_EFFECTIVE = """
SELECT c.oid AS rel, r.name AS role, p.priv
  FROM pg_class c
 CROSS JOIN (SELECT rolname::text AS name FROM pg_roles WHERE rolname = ANY(%(effective_principals)s) UNION ALL SELECT 'public') r
 CROSS JOIN unnest(%(privs)s::text[]) AS p(priv)
 WHERE c.oid = ANY(%(rels)s) AND c.relkind <> 'S'
   AND (has_table_privilege(r.name, c.oid, p.priv)
        OR (p.priv IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES') AND has_any_column_privilege(r.name, c.oid, p.priv)))
UNION ALL
SELECT c.oid, r.name, p.priv
  FROM pg_class c
 CROSS JOIN (SELECT rolname::text AS name FROM pg_roles WHERE rolname = ANY(%(effective_principals)s) UNION ALL SELECT 'public') r
 CROSS JOIN unnest(ARRAY['USAGE', 'SELECT', 'UPDATE']) AS p(priv)
 WHERE c.oid = ANY(%(rels)s) AND c.relkind = 'S' AND has_sequence_privilege(r.name, c.oid, p.priv)
"""

Q_TARGET_COLUMN_PRIVS = """
SELECT r.name AS role, a.attname::text AS col, p.priv
  FROM pg_attribute a
 CROSS JOIN (SELECT rolname::text AS name FROM pg_roles WHERE rolname = ANY(%(principals)s) UNION ALL SELECT 'public') r
 CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) AS p(priv)
 WHERE a.attrelid = ANY(%(target)s) AND a.attnum > 0 AND NOT a.attisdropped
   AND has_column_privilege(r.name, a.attrelid, a.attnum, p.priv)
"""

Q_TABLE_ACL = """
SELECT c.oid AS rel, NULL::text AS col, coalesce(e.rolname::text, 'PUBLIC') AS grantee, g.rolname AS grantor,
       x.privilege_type AS priv, x.is_grantable AS grantable
  FROM pg_class c
 CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault((CASE WHEN c.relkind = 'S' THEN 's' ELSE 'r' END)::"char", c.relowner))) x
  JOIN pg_roles g ON g.oid = x.grantor LEFT JOIN pg_roles e ON e.oid = x.grantee
 WHERE c.oid = ANY(%(rels)s)
UNION ALL
SELECT a.attrelid, a.attname::text, coalesce(e.rolname::text, 'PUBLIC'), g.rolname, x.privilege_type, x.is_grantable
  FROM pg_attribute a
 CROSS JOIN LATERAL aclexplode(a.attacl) x
  JOIN pg_roles g ON g.oid = x.grantor LEFT JOIN pg_roles e ON e.oid = x.grantee
 WHERE a.attrelid = ANY(%(rels)s) AND a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL
"""

Q_SCHEMAS = """
SELECT n.nspname AS schema, pg_get_userbyid(n.nspowner) AS owner,
       ARRAY(SELECT coalesce(e.rolname::text, 'PUBLIC') || ':' || x.privilege_type || ' by ' || g.rolname
               FROM aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) x
               JOIN pg_roles g ON g.oid = x.grantor LEFT JOIN pg_roles e ON e.oid = x.grantee ORDER BY 1) AS acl,
       (SELECT coalesce(jsonb_agg(jsonb_build_object(
                   'grantee', coalesce(e.rolname::text, 'PUBLIC'), 'public', x.grantee = 0,
                   'priv', x.privilege_type, 'grantor', g.rolname::text)
                 ORDER BY coalesce(e.rolname::text, 'PUBLIC'), x.privilege_type, g.rolname::text), '[]'::jsonb)
          FROM aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) x
          JOIN pg_roles g ON g.oid = x.grantor LEFT JOIN pg_roles e ON e.oid = x.grantee) AS acl_entries,
       (SELECT e.extname::text FROM pg_depend d JOIN pg_extension e ON e.oid = d.refobjid
         WHERE d.classid = 'pg_namespace'::regclass AND d.objid = n.oid AND d.refclassid = 'pg_extension'::regclass
           AND d.deptype = 'e' LIMIT 1) AS extension
  FROM pg_namespace n
 WHERE n.nspname = ANY(%(schemas)s)
    OR (%(all_user)s AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_')
    OR (%(audit_mode)s AND n.oid IN (SELECT c.relnamespace FROM pg_class c WHERE c.oid = ANY(%(rels)s)))
"""

# A schema is trusted in a SECURITY DEFINER search_path only when nobody the snapshot is about can
# CREATE in it. "Nobody" is PUBLIC and every effective principal: the named roles and - in audit mode -
# every role one of them is a member of through any chain (what it reaches with SET ROLE, or takes over
# with an ADMIN OPTION). A login that can `SET ROLE builder` plants objects in builder's schema exactly
# as builder does. In cage mode the effective principals ARE the named ones, so locks are unchanged.
Q_SCHEMA_TRUST = """
SELECT n.nspname AS schema
  FROM pg_namespace n
 WHERE n.nspname !~ '^pg_toast' AND n.nspname !~ '^pg_temp_'
   AND NOT has_schema_privilege('public', n.oid, 'CREATE')
   AND NOT EXISTS (SELECT 1 FROM pg_roles r
                    WHERE r.rolname = ANY(%(effective_principals)s) AND has_schema_privilege(r.oid, n.oid, 'CREATE'))
"""

Q_ROLES = """
SELECT r.rolname AS name, r.rolsuper AS superuser, r.rolinherit AS inherit, r.rolcreaterole AS createrole,
       r.rolcreatedb AS createdb, r.rolcanlogin AS login, r.rolreplication AS replication,
       r.rolbypassrls AS bypassrls, r.rolconnlimit AS connlimit,
       ARRAY(SELECT cfg FROM pg_db_role_setting s CROSS JOIN LATERAL unnest(s.setconfig) AS cfg
              WHERE s.setrole = r.oid
                AND s.setdatabase IN (0, (SELECT d.oid FROM pg_database d WHERE d.datname = current_database()))
              ORDER BY 1) AS settings,
       ARRAY(SELECT CASE WHEN s.setdatabase = 0 THEN 'role, every database: ' ELSE 'role in this database: ' END || cfg
               FROM pg_db_role_setting s CROSS JOIN LATERAL unnest(s.setconfig) AS cfg
              WHERE s.setrole = r.oid
                AND s.setdatabase IN (0, (SELECT d.oid FROM pg_database d WHERE d.datname = current_database()))
              ORDER BY 1) AS settings_scope
  FROM pg_roles r
 WHERE r.rolname = ANY(%(watched)s)
    OR (%(audit_mode)s AND (
          r.oid IN (SELECT c.relowner FROM pg_class c WHERE c.oid = ANY(%(rels)s))
          OR r.oid IN (SELECT a.roleid FROM pg_auth_members a) OR r.rolname = 'pg_database_owner'
          OR r.rolsuper OR r.rolbypassrls
        ))
"""

Q_DB_SETTINGS = """
SELECT ARRAY(SELECT CASE WHEN s.setdatabase = 0 THEN 'ALTER ROLE ALL: ' ELSE 'ALTER DATABASE: ' END || cfg
               FROM pg_db_role_setting s CROSS JOIN LATERAL unnest(s.setconfig) AS cfg
              WHERE s.setrole = 0
                AND s.setdatabase IN (0, (SELECT d.oid FROM pg_database d WHERE d.datname = current_database()))
              ORDER BY 1) AS settings
"""

Q_MEMBERS = """
SELECT r.rolname AS role, m.rolname AS member, g.rolname AS grantor, a.admin_option AS admin,
       a.inherit_option AS inherit, a.set_option AS set
  FROM pg_auth_members a
  JOIN pg_roles r ON r.oid = a.roleid JOIN pg_roles m ON m.oid = a.member JOIN pg_roles g ON g.oid = a.grantor
 WHERE %(audit_mode)s OR r.rolname = ANY(%(principals)s) OR m.rolname = ANY(%(principals)s)
    -- A non-superuser installer holds ADMIN on every cage role, so whoever can become it can become any of
    -- them: every edge into it, or into a role that is (transitively) a member of it, given to a
    -- non-superuser. A clean cage has none, so its memberships are unchanged. (Self-owner mode - the installer
    -- IS the app owner - is reported as such by H3, and an app owner's own members are not this finding.)
    OR (NOT m.rolsuper AND EXISTS (SELECT 1 FROM pg_roles inst
                                    WHERE inst.rolname = %(installer)s::name AND NOT inst.rolsuper
                                      AND inst.rolname IS DISTINCT FROM %(app_owner)s::name
                                      AND (r.oid = inst.oid OR pg_has_role(r.oid, inst.oid, 'MEMBER'))))
UNION ALL
-- The current database's owner is an implicit member of pg_database_owner (no pg_auth_members row).
SELECT 'pg_database_owner', pg_get_userbyid(d.datdba), 'implicit (database owner)', false, true, true
  FROM pg_database d WHERE %(audit_mode)s AND d.datname = current_database()
"""

Q_LOGIN_PRIVS = """
SELECT l.rolname AS role,
       has_database_privilege(l.oid, current_database(), 'CREATE') AS db_create,
       has_database_privilege(l.oid, current_database(), 'TEMP') AS db_temp,
       ARRAY(SELECT d.datname::text FROM pg_database d
              WHERE d.datallowconn AND has_database_privilege(l.oid, d.oid, 'CONNECT') ORDER BY 1) AS connect_dbs,
       ARRAY(SELECT n.nspname::text FROM pg_namespace n WHERE has_schema_privilege(l.oid, n.oid, 'CREATE')
              ORDER BY 1) AS schemas_create,
       ARRAY(SELECT n.nspname::text FROM pg_namespace n
              WHERE has_schema_privilege(l.oid, n.oid, 'USAGE')
                AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_'
              ORDER BY 1) AS schemas_usage,
       """ + trigger_attachable_by("l.oid") + """ AS can_attach_trigger
  FROM pg_roles l WHERE l.rolname = ANY(%(login_priv_roles)s)
"""

# Audit mode: every role an audited (non-superuser) role is a member of through ANY membership chain
# (INHERIT, SET or ADMIN-only). `has_table_privilege(<that role>, ...)` then answers what the audited
# role reaches after SET ROLE - including what the target inherits, e.g. pg_write_all_data.
Q_REACH_ROLES = """
SELECT DISTINCT r.rolname::text AS name
  FROM pg_roles me JOIN pg_roles r ON r.oid <> me.oid
 WHERE me.rolname = ANY(%(principals)s) AND NOT me.rolsuper AND pg_has_role(me.oid, r.oid, 'MEMBER')
"""

Q_DEFAULT_ACLS = """
SELECT pg_get_userbyid(d.defaclrole) AS role, coalesce(n.nspname, '*') AS schema, d.defaclobjtype::text AS objtype,
       coalesce(e.rolname::text, 'PUBLIC') AS grantee, x.privilege_type AS priv, x.is_grantable AS grantable
  FROM pg_default_acl d
  LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
 CROSS JOIN LATERAL aclexplode(d.defaclacl) x
  LEFT JOIN pg_roles e ON e.oid = x.grantee
"""

Q_EXTENSIONS = """
SELECT e.extname AS name, e.extversion AS version, n.nspname AS schema, pg_get_userbyid(e.extowner) AS owner
  FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
"""

# One left-to-right pass over possessive tokens - a quoted identifier, a bare one, a stray quote, any other
# run - so no character is scanned more than twice whatever the body holds (a hex blob, a quote run): a
# call is a name followed by `(`. A bare identifier is PostgreSQL's: every non-ASCII character is a letter,
# and only ASCII letters fold to lower case (`_ASCII_LOWER`), as in a UTF-8 database.
_CALL_RE = re.compile(r'"([^"]*+(?:""[^"]*+)*+)"\s*+(\()?|([A-Za-z_\x80-\U0010ffff][A-Za-z0-9_$\x80-\U0010ffff]*+)\s*+(\()?|"|[^"A-Za-z_\x80-\U0010ffff]++')
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


# ----------------------------------------------------------------------------------------------
# SECURITY DEFINER search_path classification (shared by `pgcage check` H5 and `pgcage audit` A3)
# ----------------------------------------------------------------------------------------------

def _split_path(value: str) -> list[tuple[str, bool]] | None:
    out: list[tuple[str, bool]] = []
    i, n = 0, len(value)
    while True:
        while i < n and value[i].isspace():
            i += 1
        if i >= n:
            return None
        if value[i] == '"':
            j, buf = i + 1, []
            while True:
                if j >= n:
                    return None
                if value[j] == '"':
                    if j + 1 < n and value[j + 1] == '"':
                        buf.append('"')
                        j += 2
                        continue
                    j += 1
                    break
                buf.append(value[j])
                j += 1
            if not buf:
                return None
            out.append(("".join(buf), True))
            i = j
        else:
            j = i
            while j < n and value[j] != "," and not value[j].isspace():
                j += 1
            folded = "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in value[i:j])
            out.append((folded, False))
            i = j
        while i < n and value[i].isspace():
            i += 1
        if i >= n:
            return out
        if value[i] != ",":
            return None
        i += 1


MISSING_SEARCH_PATH = "missing search_path"
MISSING_TRAILING_PG_TEMP = "missing trailing pg_temp"
UNTRUSTED_SCHEMA = "untrusted writable schema in search_path"


def definer_path_issues(config: list[str], trusted: frozenset[str] | set[str] = frozenset()) -> list[str]:
    paths = [x.split("=", 1)[1] for x in config if x.lower().startswith("search_path=")]
    if not paths:
        return [MISSING_SEARCH_PATH]
    value = paths[-1]
    if value.strip() in ("", '""'):
        return [f"{MISSING_TRAILING_PG_TEMP} (empty search_path: pg_temp is searched first for relations and types)"]
    parts = _split_path(value)
    if not parts:
        return [f"{MISSING_SEARCH_PATH} (malformed value {value!r})"]
    issues: list[str] = []
    untrusted: list[str] = []
    for idx, (name, quoted) in enumerate(parts):
        if name == "$user":
            untrusted.append('"$user"' if quoted else "$user")
            continue
        # PostgreSQL strips the quotes before it compares a path element with `pg_temp`, so
        # `"pg_temp"` names the alias exactly like `pg_temp` does. Quoting only preserves case:
        # `"Pg_Temp"` is an ordinary schema, and `_split_path` keeps it spelled that way.
        if name == "pg_temp" or re.fullmatch(r"pg_temp_\d+", name):
            if name != "pg_temp" or idx != len(parts) - 1:
                issues.append(f"pg_temp is not last ({value})")
            continue
        if name != "pg_catalog" and name not in trusted:
            untrusted.append(name)
    if parts[-1][0] != "pg_temp":
        issues.insert(0, f"{MISSING_TRAILING_PG_TEMP} ({value})")
    if untrusted:
        issues.append(f"{UNTRUSTED_SCHEMA}: {', '.join(untrusted)}")
    return issues


_DOLLAR_TAG_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$")


def _sql_segments(text: str, *, keep_identifiers: bool = False) -> tuple[str, list[str], list[str]]:
    """Split SQL into (code with literals blanked, string literal contents, dollar-quoted bodies).

    Comments (nested ones included) and double-quoted identifiers are blanked too; with
    `keep_identifiers` the quoted identifiers stay as written, for callers that look for a table name.
    In the returned code a string literal is left as `''` and a dollar-quoted body as `$$`, so a clause
    such as `PASSWORD '...'` keeps its shape and a `;` can only be a statement separator.
    """
    code: list[str] = []
    literals: list[str] = []
    bodies: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "-" and text.startswith("--", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            code.append(" ")
        elif ch == "/" and text.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            i = j
            code.append(" ")
        elif ch == '"':
            j = i + 1
            while j < n:
                if text[j] == '"':
                    if j + 1 < n and text[j + 1] == '"':
                        j += 2
                        continue
                    break
                j += 1
            code.append(text[i:j + 1] if keep_identifiers else ' "" ')
            i = j + 1
        elif ch == "'":
            escaped = i > 0 and text[i - 1] in "eE" and (i < 2 or not (text[i - 2].isalnum() or text[i - 2] == "_"))
            j, buf = i + 1, []
            while j < n:
                if escaped and text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    j += 2
                    continue
                if text[j] == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        buf.append("'")
                        j += 2
                        continue
                    break
                buf.append(text[j])
                j += 1
            literals.append("".join(buf))
            i = j + 1
            code.append("''")
        elif ch == "$":
            m = _DOLLAR_TAG_RE.match(text, i)
            prev = text[i - 1] if i else " "
            if m and not (prev.isalnum() or prev == "_"):
                tag = m.group(0)
                j = text.find(tag, i + len(tag))
                body_end = n if j < 0 else j
                bodies.append(text[i + len(tag):body_end])
                i = n if j < 0 else j + len(tag)
                code.append("$$")
            else:
                code.append(ch)
                i += 1
        else:
            code.append(ch)
            i += 1
    return "".join(code), literals, bodies


def _called_names(src: str | None, _depth: int = 0) -> set[str]:
    """Names called in `src`: a name followed by `(`, read from the lexed code (comments are whitespace, a
    string literal or a quoted identifier is one token) and, for dynamic SQL, from each string literal and
    dollar-quoted body on its own - one linear pass per nesting level."""
    if not src:
        return set()
    code, literals, bodies = _sql_segments(src, keep_identifiers=True)
    out = set()
    for quoted, quoted_call, bare, bare_call in _CALL_RE.findall(code):
        if quoted_call and quoted:
            out.add(quoted.replace('""', '"'))
        elif bare_call:
            out.add(bare.translate(_ASCII_LOWER))
    if _depth < 3:
        for inner in (*literals, *bodies):
            out |= _called_names(inner, _depth + 1)
    return out


@dataclass
class Snapshot:
    state: dict[str, Any]
    meta: dict[str, Any]
    timings_ms: dict[str, float] = field(default_factory=dict)

    @property
    def xid_assigned(self) -> bool:
        return bool(self.state.get("xid_assigned"))


def _run_wave(conn: psycopg.Connection, specs: list[tuple[str, str, dict[str, Any] | None]],
              use_pipeline: bool) -> dict[str, list[dict[str, Any]]]:
    """Execute a batch of independent SELECTs in 1 RTT via conn.pipeline() or sequentially."""
    if not specs:
        return {}
    if use_pipeline and len(specs) > 1:
        cursors: list[tuple[str, psycopg.Cursor]] = []
        with conn.pipeline():
            for name, query, params in specs:
                cursors.append((name, conn.execute(query, params or {})))
        out: dict[str, list[dict[str, Any]]] = {}
        for name, cur in cursors:
            out[name] = [dict(r) for r in cur.fetchall()]
            cur.close()
        return out
    out = {}
    with conn.cursor() as cur:
        for name, query, params in specs:
            cur.execute(query, params or {})
            out[name] = [dict(r) for r in cur.fetchall()]
    return out


def _acl_entry(a: dict[str, Any]) -> dict[str, Any]:
    return {"grantee": a["grantee"], "priv": a["priv"], "grantable": a["grantable"], "grantor": a["grantor"]}


def _acl_sort(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(entries, key=lambda e: (e["grantee"], e["priv"], e["grantor"], e["grantable"]))


def _capture(conn: psycopg.Connection, ctx: CatalogContext, use_pipeline: bool = True) -> Snapshot:
    pipelined = bool(use_pipeline and psycopg.Pipeline.is_supported())
    t: dict[str, float] = {}
    t0 = time.perf_counter()

    # Pin search_path and disable JIT and plan-time CHECK folding BEFORE any Wave-1 query is parsed. `pg_temp`
    # is named, last: left out, PostgreSQL would search the session's temporary schema BEFORE pg_catalog.
    conn.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true), "
                 "pg_catalog.set_config('jit', 'off', true), pg_catalog.set_config('constraint_exclusion', 'off', true)")

    # -- Wave 1: independent cluster / metadata / static catalog queries (1 RTT) ----------------
    w1_specs: list[tuple[str, str, dict[str, Any] | None]] = [
        ("meta", Q_META, None),
        ("event_triggers", Q_EVENT_TRIGGERS, None),
        ("db_settings", Q_DB_SETTINGS, None),
        ("default_acls", Q_DEFAULT_ACLS, None),
        ("extensions", Q_EXTENSIONS, None),
        ("user_ops", Q_USER_OPERATORS, None),
        ("user_casts", Q_USER_CASTS, None),
        ("universe", Q_PROC_UNIVERSE, None),
        ("dep_edges", Q_DEP_EDGES, None),
        ("view_rows", Q_VIEW_RULES, None),
    ]
    if ctx.mode == "cage":
        w1_specs.append(("cage_tables", Q_CAGE_TABLES, None))
    w1 = _run_wave(conn, w1_specs, pipelined)
    meta = w1["meta"][0]
    privs = [*TABLE_PRIVS, *(["MAINTAIN"] if meta["server_version_num"] >= 170000 else [])]
    target_names = [n for n in (ctx.table, ctx.refunds_table) if n]
    base = {
        "schemas": list(CAGE_SCHEMAS), "cage": ctx.cage_roles, "principals": ctx.principals,
        "logins": ctx.logins, "schema": ctx.schema, "target_names": target_names,
        "all_user": ctx.all_user_schemas, "include_schemas": list(ctx.include_schemas),
        "privs": privs, "privs_csv": ",".join(privs), "watched": ctx.watched_roles, "installer": ctx.installer,
        "app_owner": ctx.app_owner,
        "audit_mode": ctx.mode == "audit",
        "exec_roles": sorted({*ctx.principals, *([ctx.app_owner] if ctx.app_owner else [])}),
    }
    t["wave1"] = (time.perf_counter() - t0) * 1000

    # -- Wave 2: governed relation set + cage metadata / policy tables (1 RTT) -----------------
    # Counts-only SECURITY DEFINER invariant functions are NEVER called here; they are verified
    # against provenance + body digest in Wave 4 BEFORE execution (Sol L2-R1 P1).
    t2 = time.perf_counter()
    w2_specs: list[tuple[str, str, dict[str, Any] | None]] = [("governed", Q_GOVERNED, base)]
    audit_mode = ctx.mode == "audit"
    if audit_mode and ctx.principals:
        w2_specs.append(("reach_roles", Q_REACH_ROLES, base))
    can_check_invariants = False
    if ctx.mode == "cage" and meta["cage_installed"] and meta["can_use_pgcage"]:
        usable = {row["name"] for row in w1.get("cage_tables", [])
                  if row["readable"] and CAGE_SHAPES[row["name"]] <= set(row["columns"])}
        if "install_meta" in usable:
            w2_specs.append(("install_meta", Q_INSTALL_META, None))
        if {"verbs", "transitions", "action_states", "tenant_limits"} <= usable:
            w2_specs.append(("policy_data", Q_POLICY_DATA, None))
        can_check_invariants = True
    w2 = _run_wave(conn, w2_specs, pipelined)

    install_meta = w2["install_meta"][0]["m"] if len(w2.get("install_meta") or ()) == 1 else None
    policy_data = ({k: sorted(v, key=lambda x: json.dumps(x, sort_keys=True))
                    for k, v in w2["policy_data"][0].items()} if w2.get("policy_data") else None)
    grant_invariants: dict[str, int] | None = None
    ledger_invariants: dict[str, int] | None = None

    rel_rows = w2["governed"]
    oid_key = {row["oid"]: row["key"] for row in rel_rows}
    rels = list(oid_key)
    cage_rels = [row["oid"] for row in rel_rows if row["cage_owned"]]

    def find(name: str | None) -> list[int]:
        return [row["oid"] for row in rel_rows if name and row["schema"] == ctx.schema and row["name"] == name]

    target_oids, refunds_oids = find(ctx.table), find(ctx.refunds_table)
    index_rels = rels if ctx.audit_scope else cage_rels + target_oids + refunds_oids
    # Cage mode: exactly the roles 0.7 asked about. Audit mode: plus every role an audited role is a
    # member of, so a SET ROLE branch is answered by PostgreSQL's own ACL engine, not re-derived.
    reach_roles = sorted({r["name"] for r in w2.get("reach_roles", [])})
    p = {**base, "rels": rels, "index_rels": index_rels, "target": target_oids,
         "effective_principals": sorted({*ctx.principals, *reach_roles}),
         "login_priv_roles": sorted({*ctx.logins, *reach_roles})}
    # pg_constraint.conenforced exists from PostgreSQL 18 (NOT ENFORCED foreign keys fire no trigger).
    q_constraints = Q_CONSTRAINTS.replace(
        "/*ENFORCED*/", "con.conenforced" if meta["server_version_num"] >= 180000 else "NULL::boolean")
    t["wave2"] = (time.perf_counter() - t2) * 1000

    # -- Wave 3: all relation-parameterized catalog & ACL probes (1 RTT) ------------------------
    t3 = time.perf_counter()
    w3_specs: list[tuple[str, str, dict[str, Any] | None]] = [
        ("cols", Q_COLUMNS, p),
        ("constraints", q_constraints, p),
        ("indexes", Q_INDEXES, p),
        ("statistics", Q_STATISTICS, p),
        ("triggers", Q_TRIGGERS, p),
        ("rules", Q_RULES, p),
        ("policies", Q_POLICIES, p),
        ("expr_deps", Q_EXPR_DEPS, p),
        ("effective_rows", Q_EFFECTIVE, p),
        ("acl_rows", Q_TABLE_ACL, p),
        ("schemas", Q_SCHEMAS, {**p, "schemas": sorted({*CAGE_SCHEMAS, *ctx.include_schemas})}),
        ("trusted_schemas", Q_SCHEMA_TRUST, p),
        ("roles", Q_ROLES, p),
        ("members", Q_MEMBERS, p),
        ("login_privs", Q_LOGIN_PRIVS, p),
        ("secdef_reachable", Q_SECDEF_REACHABLE, p),
    ]
    if target_oids:
        w3_specs.append(("target_col_rows", Q_TARGET_COLUMN_PRIVS, p))
    if ctx.include_all_schema_routines and ctx.audit_scope:
        w3_specs.append(("schema_routines", Q_SCHEMA_ROUTINES, p))
    w3 = _run_wave(conn, w3_specs, pipelined)
    t["wave3"] = (time.perf_counter() - t3) * 1000
    t["catalog"] = (time.perf_counter() - t0) * 1000

    cols = w3["cols"]
    constraints = w3["constraints"]
    indexes = w3["indexes"]
    statistics = w3["statistics"]
    triggers = w3["triggers"]
    rules = w3["rules"]
    policies = w3["policies"]
    event_triggers = w1["event_triggers"]
    expr_deps = w3["expr_deps"]
    effective_rows = w3["effective_rows"]
    target_col_rows = w3.get("target_col_rows", [])
    acl_rows = w3["acl_rows"]
    schemas = w3["schemas"]
    trusted_schemas = sorted(r["schema"] for r in w3["trusted_schemas"])
    roles = w3["roles"]
    db_settings = w1["db_settings"][0]["settings"]
    members = w3["members"]
    login_privs = w3["login_privs"]
    default_acls = w1["default_acls"]
    extensions = w1["extensions"]
    user_ops = w1["user_ops"]
    user_casts = w1["user_casts"]

    # -- effective privileges and cage-writable set (incl. partition/inheritance kin) -----------
    effective: dict[str, dict[str, set[str]]] = {}
    for e in effective_rows:
        role = "PUBLIC" if e["role"] == "public" else e["role"]
        effective.setdefault(oid_key[e["rel"]], {}).setdefault(role, set()).add(e["priv"])
    writers = {*(ctx.roles.routine_owners if ctx.roles else ()), *ctx.logins, "PUBLIC"}
    writable = {k for k, m in effective.items() if any(m.get(w, set()) & WRITE_PRIVS for w in writers)}
    parents = {row["key"]: set(row["parents"]) for row in rel_rows}
    changed = True
    while changed:
        changed = False
        for k, ps in parents.items():
            kin = {k} | ps
            if kin & writable and not kin <= writable:
                writable |= kin
                changed = True
    cage_keys = {oid_key[o] for o in cage_rels}
    target_keys = {oid_key[o] for o in target_oids + refunds_oids}
    target_key = next((oid_key[o] for o in target_oids), None)
    descendants: set[str] = set()
    frontier_keys = {target_key} if target_key else set()
    while frontier_keys:
        nxt_keys = {k for k, ps in parents.items() if ps & frontier_keys} - descendants
        descendants |= nxt_keys
        frontier_keys = nxt_keys
    target_family = ({target_key} if target_key else set()) | descendants

    contract_rel_oids = set(cage_rels) | set(target_oids) | set(refunds_oids)
    contract_types: set[int] = set()
    for c in cols:
        if c["rel"] in contract_rel_oids:
            contract_types.add(c["type_oid"])
            if c["type_array_oid"]:
                contract_types.add(c["type_array_oid"])

    # -- function closure + view dependency graph -----------------------------------------------
    t4 = time.perf_counter()
    universe = w1["universe"]
    by_oid = {u["oid"]: u for u in universe}
    by_name: dict[str, list[int]] = {}
    for u in universe:
        by_name.setdefault(u["name"], []).append(u["oid"])
    proc_edges: dict[int, set[tuple[str, int]]] = {}
    rule_edges: dict[int, set[tuple[str, int]]] = {}
    for e in w1["dep_edges"]:
        (rule_edges if e["from_rule"] else proc_edges).setdefault(e["src"], set()).add((e["kind"], e["dst"]))
    view_rows = w1["view_rows"]
    view_rule = {r["rel"]: r["rule"] for r in view_rows}
    view_key = {r["rel"]: r["key"] for r in view_rows}
    op_by_oid = {o["oid"]: o for o in user_ops}
    cast_by_oid = {c["oid"]: c for c in user_casts if c["proc"]}

    # Direct base relations referenced by each governed view (used by audit.py for DD-08
    # security_invoker=false view RLS-bypass detection; zero extra SQL!).
    view_base_relations: dict[str, list[str]] = {}
    for rel_oid, rule_oid in view_rule.items():
        if rel_oid in oid_key:
            bases = sorted({oid_key[dst] for kind, dst in rule_edges.get(rule_oid, set())
                            if kind == "rel" and dst in oid_key and dst != rel_oid})
            if bases:
                view_base_relations[oid_key[rel_oid]] = bases

    seeds: dict[int, set[str]] = {}

    def seed(oid: int | None, why: str) -> None:
        if oid and oid in by_oid:
            seeds.setdefault(oid, set()).add(why)

    for u in universe:
        if u["schema"] in CAGE_SCHEMAS:
            seed(u["oid"], "cage")
    for row in w3["secdef_reachable"]:
        seed(row["oid"], "secdef_reachable")
    for row in w3.get("schema_routines", []):
        seed(row["oid"], "schema_routine")
    referenced_ops: set[int] = set()
    for d in expr_deps:
        rel = d["rel"]
        relevant = (d["kind"] in ("policy", "view") or rel in writable or rel in cage_keys
                    or (rel in target_family and d["kind"] in ("statistics", "index", "constraint", "default"))
                    or (ctx.include_all_schema_routines and ctx.audit_scope))
        if d["via_kind"] == "operator":
            referenced_ops.add(d["via_oid"])
        if relevant:
            seed(d["proc"], f"{d['kind']}:{rel}/{d['obj']}")
    for ev in event_triggers:
        seed(ev["foid"], f"event_trigger:{ev['name']}")
    if ctx.include_all_schema_routines and ctx.audit_scope:
        for tg in triggers:
            seed(tg["foid"], f"trigger:{tg['rel']}/{tg['name']}")
    for c in user_casts:
        if c["proc"] and (c["castsource"] in contract_types or c["casttarget"] in contract_types):
            seed(c["proc"], f"cast:{c['source']} -> {c['target']}")
    for o in user_ops:
        if o["oid"] in referenced_ops or o["oprleft"] in contract_types or o["oprright"] in contract_types:
            seed(o["proc"], f"operator:{o['name']}")

    reached_views: set[int] = set()
    seen_nodes: set[tuple[str, int]] = set()
    frontier: list[tuple[str, int, str]] = [("proc", oid, "") for oid in seeds]
    while frontier:
        kind, oid, via = frontier.pop()
        if (kind, oid) in seen_nodes:
            continue
        seen_nodes.add((kind, oid))
        nxt: set[tuple[str, int]] = set()
        label = via
        if kind == "proc":
            u = by_oid.get(oid)
            if u is None:
                continue
            if oid not in seeds:
                seeds[oid] = {via}
            label = f"called_by:{u['schema']}.{u['name']}"
            nxt |= proc_edges.get(oid, set())
            if u["language"] in ("sql", "plpgsql"):
                nxt |= {("proc", n) for name in _called_names(u["src"]) for n in by_name.get(name, ())}
        elif kind == "op":
            o = op_by_oid.get(oid)
            if o is not None:
                referenced_ops.add(oid)
                nxt.add(("proc", o["proc"]))
                label = f"operator:{o['name']}"
        elif kind == "cast":
            c = cast_by_oid.get(oid)
            if c is not None:
                nxt.add(("proc", c["proc"]))
                label = f"cast:{c['source']} -> {c['target']}"
        elif kind == "rel":
            rule = view_rule.get(oid)
            if rule is not None:
                reached_views.add(oid)
                nxt |= rule_edges.get(rule, set())
                label = f"view:{view_key[oid]}"
        for k2, o2 in nxt:
            if (k2, o2) not in seen_nodes:
                frontier.append((k2, o2, label))

    # -- Wave 4: closure-selected definitions + verified counts-only invariants + XID proof -----
    w4_specs: list[tuple[str, str, dict[str, Any] | None]] = []
    if seeds:
        w4_specs.append(("routines", Q_ROUTINES, {**p, "oids": list(seeds)}))
    if reached_views:
        w4_specs.append(("closure_views", Q_VIEWDEFS, {"oids": list(reached_views)}))
    if not can_check_invariants:
        w4_specs.append(("xid", "SELECT pg_catalog.txid_current_if_assigned() IS NOT NULL AS x", None))
    w4 = _run_wave(conn, w4_specs, pipelined)
    routine_rows = w4.get("routines", [])
    closure_views = {r["key"]: r["def"] for r in w4.get("closure_views", [])}

    invariant_evidence: dict[str, str] = {}

    def _definer_verified(sig: str, r_map: dict[str, dict[str, Any]]) -> bool:
        """Whether an invariant routine may be executed. Its definition must check out AND its body
        must match an expected digest; the reason for a refusal is recorded, never guessed around."""
        row = r_map.get(sig)
        if row is None or ctx.roles is None:
            invariant_evidence[sig] = "not executed: routine absent or not visible"
            return False
        if row["owner"] != ctx.roles.owner or not row["secdef"] or row["volatility"] != "s":
            invariant_evidence[sig] = "not executed: owner, SECURITY DEFINER or STABLE does not match"
            return False
        if list(row["config"] or []) != ["search_path=pg_catalog, pg_temp"]:
            invariant_evidence[sig] = "not executed: search_path is not pinned to pg_catalog, pg_temp"
            return False
        if ctx.expected_invariant_digests is not None:
            # `pgcage check`: the digest pinned in the lock file (an empty mapping fails closed).
            exp_sha = ctx.expected_invariant_digests.get(sig)
            if not exp_sha or sha256_hex(row["body"]) != exp_sha:
                invariant_evidence[sig] = "not executed: body does not match the expected (lock) digest"
                return False
            invariant_evidence[sig] = "executed: body matches the expected (lock) digest"
            return True
        # No digest from the caller (`pgcage lock` is the first to pin one). READ ONLY does not make an
        # arbitrary SECURITY DEFINER body safe to call, so the body must be the canonical one.
        if canonical_invariant_src_sha256(row.get("src"), ctx.roles) not in CANONICAL_INVARIANT_SRC_SHA256.get(sig, ()):
            invariant_evidence[sig] = ("not executed: no expected digest was supplied and the body is not the "
                                       "canonical one this pgcage version installs")
            return False
        invariant_evidence[sig] = "executed: body is the canonical one (no lock digest supplied)"
        return True

    def _parse_counts(raw: Any) -> dict[str, int] | None:
        if not isinstance(raw, dict):
            return None
        parsed: dict[str, int] = {}
        for k, v in raw.items():
            if not isinstance(k, str) or isinstance(v, bool) or not isinstance(v, int) or v < 0:
                return None
            parsed[k] = v
        return parsed

    if can_check_invariants:
        r_by_sig = {row["signature"]: row for row in routine_rows}
        inv_specs: list[tuple[str, str, dict[str, Any] | None]] = []
        for flag, sig, name, query in (
                ("can_call_grant_invariants", "pgcage.grant_invariants()", "grant_invariants", Q_GRANT_INVARIANTS_FN),
                ("can_call_ledger_invariants", "pgcage.ledger_invariants()", "ledger_invariants", Q_LEDGER_INVARIANTS_FN)):
            if not meta[flag]:
                invariant_evidence[sig] = "not executed: this login may not EXECUTE it"
            elif _definer_verified(sig, r_by_sig):
                inv_specs.append((name, query, None))
        inv_specs.append(("xid", "SELECT pg_catalog.txid_current_if_assigned() IS NOT NULL AS x", None))
        inv_res = _run_wave(conn, inv_specs, pipelined)
        if inv_res.get("grant_invariants"):
            grant_invariants = _parse_counts(inv_res["grant_invariants"][0]["gi"])
        if inv_res.get("ledger_invariants"):
            ledger_invariants = _parse_counts(inv_res["ledger_invariants"][0]["li"])
        xid_assigned = bool(inv_res["xid"][0]["x"])
    else:
        xid_assigned = bool(w4["xid"][0]["x"])
    t["closure"] = (time.perf_counter() - t4) * 1000
    t["pipelined"] = 1.0 if pipelined else 0.0

    # -- assemble OID-free canonical document ---------------------------------------------------
    acl_by_rel: dict[str, list[dict[str, Any]]] = {}
    col_acl_by_rel: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for a in acl_rows:
        key = oid_key[a["rel"]]
        if a["col"] is None:
            acl_by_rel.setdefault(key, []).append(_acl_entry(a))
        else:
            col_acl_by_rel.setdefault(key, {}).setdefault(a["col"], []).append(_acl_entry(a))
    cols_by_rel: dict[str, dict[str, Any]] = {}
    for c in cols:
        cols_by_rel.setdefault(oid_key[c["rel"]], {})[c["col"]] = {
            "type": c["type"], "type_schema": c["type_schema"], "typtype": c["typtype"], "notnull": c["notnull"],
            "collation": c["collation"], "deterministic": c["deterministic"], "identity": c["identity"],
            "generated": c["generated"], "default": c["default_expr"], "domain": c["typtype"] == "d"}
    relations: dict[str, Any] = {}
    for row in rel_rows:
        k = row["key"]
        relations[k] = {
            "schema": row["schema"], "name": row["name"], "kind": row["kind"], "owner": row["owner"],
            "rls_enabled": row["rls_enabled"], "rls_forced": row["rls_forced"], "options": sorted(row["options"]),
            "persistence": row["persistence"], "cage_owned": row["cage_owned"], "viewdef": row["viewdef"],
            "parents": row["parents"], "extension": row["extension"], "columns": cols_by_rel.get(k, {}),
            "acl": _acl_sort(acl_by_rel.get(k, [])),
            "column_acl": {col: _acl_sort(v) for col, v in sorted(col_acl_by_rel.get(k, {}).items())},
            "effective": {role: sorted(v) for role, v in sorted(effective.get(k, {}).items())},
        }
        if audit_mode:  # governed only because a governed view reads it (never part of a cage-mode lock)
            relations[k]["view_base_only"] = bool(row["view_base_only"])
    routines: dict[str, Any] = {}
    for rr in routine_rows:
        routines[rr["signature"]] = {
            "schema": rr["schema"], "owner": rr["owner"], "secdef": rr["secdef"], "kind": rr["kind"],
            "language": rr["language"], "volatility": rr["volatility"], "leakproof": rr["leakproof"],
            "config": list(rr["config"]), "returns": rr["returns"], "body": normalize_body(rr["body"]),
            "body_sha256": sha256_hex(rr["body"]),
            "public_execute": rr["public_execute"], "execute_roles": rr["execute_roles"],
            "entries": rr["entries"],
            "reachable_by": rr["reachable_by"], "public_reachable": rr["public_reachable"],
            "public_attachable": rr["public_attachable"],
            **({"range_schemas": rr["range_schemas"]} if audit_mode else {}),
            "extension": rr["extension"], "seeds": sorted(s for s in seeds.get(rr["oid"], set()) if s),
        }
    target_column_privileges: dict[str, dict[str, list[str]]] = {}
    for x in target_col_rows:
        role = "PUBLIC" if x["role"] == "public" else x["role"]
        target_column_privileges.setdefault(role, {}).setdefault(x["priv"], []).append(x["col"])
    casts = {}
    for c in user_casts:
        involves = c["castsource"] in contract_types or c["casttarget"] in contract_types
        if (c["proc"] and c["function_schema"] != "pg_catalog") or involves:
            casts[f"{c['source']} -> {c['target']}"] = {
                "source": c["source"], "target": c["target"], "function": c["function"],
                "function_schema": c["function_schema"], "context": c["context"], "method": c["method"],
                "involves_contract_type": involves, "extension": c["extension"]}
    operators = {}
    for o in user_ops:
        involves = o["oprleft"] in contract_types or o["oprright"] in contract_types
        if involves or o["oid"] in referenced_ops:
            operators[o["name"]] = {"function": o["function"], "function_schema": o["function_schema"],
                                    "involves_contract_type": involves, "referenced": o["oid"] in referenced_ops,
                                    "extension": o["extension"]}

    def keyed(rows: list[dict[str, Any]], fields: tuple[str, ...]) -> dict[str, Any]:
        return {r["key"]: {f: r[f] for f in fields} for r in rows}

    state: dict[str, Any] = {
        "relations": relations,
        "writable": sorted(writable),
        "constraints": keyed(constraints, ("rel", "domain", "name", "type", "def", "deferrable", "deferred",
                                           "validated", "references", "on_update", "on_delete",
                                           *(("enforced",) if audit_mode else ()))),
        "indexes": keyed(indexes, ("rel", "name", "is_unique", "is_primary", "is_valid", "is_ready", "is_live",
                                   "is_immediate", "nulls_not_distinct", "key_cols", "include_cols", "opclasses",
                                   "collations", "predicate", "expressions")),
        "statistics": keyed(statistics, ("rel", "name", "def", "owner")),
        "triggers": {tg["key"]: {"rel": tg["rel"], "name": tg["name"], "enabled": tg["enabled"],
                                 "events": trigger_events(tg["tgtype"]), "def": tg["def"], "function": tg["function"],
                                 "function_sha256": tg["function_sha256"]} for tg in triggers},
        "rules": keyed(rules, ("rel", "name", "event", "is_instead", "def")),
        "policies": keyed(
            policies,
            ("rel", "name", "cmd", "permissive", "roles", "effective_roles", "qual", "with_check")
            if ctx.mode == "audit"
            else ("rel", "name", "cmd", "permissive", "roles", "qual", "with_check"),
        ),
        "event_triggers": {e["name"]: {k: e[k] for k in ("event", "enabled", "owner", "function", "tags")}
                           for e in event_triggers},
        "expr_functions": sorted(({"kind": d["kind"], "rel": d["rel"], "obj": d["obj"], "function": d["function"],
                                   "function_schema": d["function_schema"], "via": d["via"]} for d in expr_deps),
                                 key=lambda x: json.dumps(x, sort_keys=True)),
        "routines": routines,
        "closure_views": closure_views,
        "view_base_relations": view_base_relations,
        "casts": casts,
        "operators": operators,
        "schemas": {s["schema"]: {"owner": s["owner"], "acl": s["acl"], "extension": s["extension"],
                                  **({"acl_entries": s["acl_entries"]} if audit_mode else {})}
                    for s in schemas},
        "trusted_schemas": trusted_schemas,
        "roles": {x["name"]: {k: x[k] for k in ("superuser", "inherit", "createrole", "createdb", "login",
                                                "replication", "bypassrls", "connlimit", "settings",
                                                "settings_scope")}
                  for x in roles},
        "db_settings": list(db_settings),
        "server_settings": {
            "log_parameter_max_length": meta.get("log_parameter_max_length"),
            "log_parameter_max_length_on_error": meta.get("log_parameter_max_length_on_error"),
            "log_statement": meta.get("log_statement"),
        },
        "memberships": sorted(({k: m[k] for k in ("role", "member", "grantor", "admin", "inherit", "set")}
                               for m in members), key=lambda m: (m["role"], m["member"], m["grantor"])),
        "login_privs": {x["role"]: {k: x[k] for k in ("db_create", "db_temp", "connect_dbs", "schemas_create",
                                                      "schemas_usage", *(("can_attach_trigger",) if audit_mode else ()))}
                        for x in login_privs},
        **({"public_can_attach_trigger": meta["public_can_attach_trigger"]} if audit_mode else {}),
        "default_acls": sorted(({k: d[k] for k in ("role", "schema", "objtype", "grantee", "priv", "grantable")}
                                for d in default_acls), key=lambda x: json.dumps(x, sort_keys=True)),
        "extensions": {e["name"]: {k: e[k] for k in ("version", "schema", "owner")} for e in extensions},
        "target_column_privileges": {r: {pv: sorted(cs) for pv, cs in sorted(m.items())}
                                     for r, m in sorted(target_column_privileges.items())},
        "policy_data": None if policy_data is None else {k: policy_data[k] for k in
                                                         ("verbs", "transitions", "action_states", "raised_overrides")},
        "grant_invariants": grant_invariants,
        "ledger_invariants": ledger_invariants,
        "install_meta": install_meta,
        "target_key": target_key,
        "target_descendants": sorted(descendants),
        "refunds_key": next((oid_key[o] for o in refunds_oids), None),
        "contract_relations": sorted(target_keys | cage_keys),
        "xid_assigned": xid_assigned,
        "mode": ctx.mode,
    }
    state = json.loads(json.dumps(state, sort_keys=True, default=str))
    # Per invariant routine: executed (and against which expected digest) or why it was not. Kept in the
    # snapshot's meta, never in `state`, so no lock file changes shape.
    return Snapshot(state=state, meta={**dict(meta), "invariant_routines": dict(sorted(invariant_evidence.items()))},
                    timings_ms=t)


TG_ROW, TG_BEFORE, TG_INSERT, TG_DELETE, TG_UPDATE, TG_TRUNCATE, TG_INSTEAD = 1, 2, 4, 8, 16, 32, 64


def trigger_events(tgtype: int) -> list[str]:
    return [ev for bit, ev in ((TG_INSERT, "INSERT"), (TG_UPDATE, "UPDATE"), (TG_DELETE, "DELETE"),
                               (TG_TRUNCATE, "TRUNCATE")) if tgtype & bit]


def snapshot(dsn: str, ctx: CatalogContext | None = None, use_pipeline: bool = True,
             statement_timeout_ms: int | None = None) -> tuple[Snapshot, float]:
    """Capture the catalog in ONE `REPEATABLE READ READ ONLY` transaction; returns (snapshot, ms).

    `statement_timeout_ms` bounds every statement of it, and every lock wait to at most 5 s (`SET LOCAL`);
    None keeps the session's own. The transaction is never left idle for more than a minute (or the
    statement timeout, if longer): a stall in the client cannot pin the snapshot horizon indefinitely."""
    ctx = ctx or CatalogContext()
    with psycopg.connect(dsn, autocommit=True, row_factory=dict_row) as conn:
        conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
        conn.read_only = True
        t0 = time.perf_counter()
        with conn.transaction():
            idle_ms = max(int(statement_timeout_ms or 0), 60000)
            conn.execute(f"SET LOCAL idle_in_transaction_session_timeout = '{idle_ms}ms'")
            if statement_timeout_ms is not None:
                conn.execute(f"SET LOCAL statement_timeout = '{int(statement_timeout_ms)}ms'")
                conn.execute(f"SET LOCAL lock_timeout = '{min(int(statement_timeout_ms), 5000)}ms'")
            snap = _capture(conn, ctx, use_pipeline=use_pipeline)
        elapsed = (time.perf_counter() - t0) * 1000
    if snap.meta["isolation"] != "repeatable read" or snap.meta["read_only"] != "on":
        raise RuntimeError(f"catalog snapshot was not REPEATABLE READ READ ONLY: {snap.meta}")
    return snap, elapsed


def read_install_meta(dsn: str) -> dict[str, Any] | None:
    """install_meta via one `REPEATABLE READ READ ONLY` transaction (works for <prefix>_auditor or superuser),
    fenced like `snapshot()`: the trust check and the read see the same catalog, nothing is folded at plan time."""
    with psycopg.connect(dsn, autocommit=True, row_factory=dict_row) as conn:
        conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
        conn.read_only = True
        with conn.transaction():
            conn.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true), "
                         "pg_catalog.set_config('constraint_exclusion', 'off', true), "
                         "pg_catalog.set_config('jit', 'off', true), "
                         "pg_catalog.set_config('statement_timeout', '15s', true), "
                         "pg_catalog.set_config('lock_timeout', '5s', true), "
                         "pg_catalog.set_config('idle_in_transaction_session_timeout', '60s', true)")
            row = conn.execute(
                "SELECT coalesce((SELECT pg_catalog.has_table_privilege(c.oid, 'SELECT') AND " + CAGE_RELATION_TRUSTED +
                " FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'pgcage' AND c.relname = 'install_meta'), false) AS ok, "
                "ARRAY(SELECT a.attname::text FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c "
                "ON c.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'pgcage' AND c.relname = 'install_meta' AND a.attnum > 0 "
                "AND NOT a.attisdropped) AS columns").fetchone()
            if not row["ok"] or not CAGE_SHAPES["install_meta"] <= set(row["columns"]):
                return None
            got = conn.execute(
                "SELECT pg_catalog.to_jsonb(m) - 'installed_at' AS m FROM ONLY pgcage.install_meta m").fetchall()
    return got[0]["m"] if len(got) == 1 else None

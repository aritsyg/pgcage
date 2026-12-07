"""Forward-only atomic spec migrations, disarm, and rebind."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from pgcage import __version__ as PGCAGE_VERSION
from pgcage.compiler import (
    TRANSITIONS_V5,
    CompiledCage,
    TableCatalogInfo,
    _lit,
    _q,
    _rel,
    _render_binding_routines,
    _render_compat_v04_shims,
    _render_core_decoders_and_kernel,
    _render_delegation_owner_routines,
    _render_journal_sql,
    _render_ops_routines,
    _render_public_dispatchers,
    _render_verb_helper,
    _role_list_sql,
    advisory_lock_key,
    compile_spec,
    journal_constraint_names,
    journal_forbidden_schema_owners,
    journal_max_amount,
    journal_subscription_bypass_sql,
    render_bound_table_rls_policy_check,
    render_coord_trylock_block,
    render_deciding_grant_trigger_sql,
    render_delegated_grant_trigger_sql,
    render_external_owner_grant_check,
    render_external_reader_preflight,
    render_journal_separation_check,
    render_ledger_index_ddl,
    render_managed_cloud_preflights,
    projector_exposed_tables,
    render_projector_owner_code_check,
    render_reader_table_cleanup,
    render_receipt_durability_trigger_sql,
    render_role_limit_checks,
    render_transient_set_edges,
    render_transient_set_revoke,
    render_v5_invariant_views_sql,
)
from pgcage.leak_test import _file_part
from pgcage.roles import V5_AUDITOR_READ_TABLES, V5_SIG_MINT_AGENT, V5RoleRegistry
from pgcage.schema_ir import CLAIM_CURSORS_TABLE_DDL, DELEGATION_GRANT_COLUMNS_DDL, DELEGATION_LINEAGE_TABLE_DDL
from pgcage.spec import (
    JOURNAL_EVIDENCE, CageSpec, JournalSpec, TableSpec,
)


_BEGIN_READ_COMMITTED = "BEGIN ISOLATION LEVEL READ COMMITTED;"
_ISOLATION_GUARD = """DO $iso$
BEGIN
  IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'MIGRATION_REQUIRES_READ_COMMITTED' USING ERRCODE = '25001';
  END IF;
END
$iso$;"""
# Opus B-2 / Fable B-08: `transaction_isolation` also reads 'read committed' in autocommit, so every format first proves
# it runs inside ONE transaction (a transaction-local setting survives into the next statement only there).
_SINGLE_TX_GUARD = """SELECT pg_catalog.set_config('pgcage.migration_single_tx', 'on', true);
DO $single_tx$
BEGIN
  IF pg_catalog.current_setting('pgcage.migration_single_tx', true) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION 'MIGRATION_REQUIRES_SINGLE_TRANSACTION' USING ERRCODE = '25001',
      HINT = 'apply the whole file as one transaction (the tool''s transactional mode or psql --single-transaction)';
  END IF;
END
$single_tx$;"""
# W6 (Sol D02): the same transaction-local durability floor as `_check_env_fence()` (a pooled `synchronous_commit = off`
# must not make a committed revision losable), preserving `remote_apply`.
_DURABILITY_FLOOR = ("SELECT pg_catalog.set_config('synchronous_commit', 'on', true) "
                     "WHERE pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply');")
_LEGACY_LEDGER_TABLES = ("pgcage.actions", "pgcage.grants", "pgcage.tenant_limits", "pgcage.install_meta")
_PINNED_BINDING_CHECK = next(
    d for d in DELEGATION_GRANT_COLUMNS_DDL if "grants_pinned_binding_check" in d).strip().removesuffix(",")


def _render_trylock_block(owner: str, coord_key: int, budget_seconds: int = 30, **kw: Any) -> list[str]:
    """The shared non-queuing coordination trylock behind a transient SET edge on `<prefix>_owner` (Fable B-03), taken
    only when needed (W5 Fable B-06) and revoked by `render_transient_set_revoke()`."""
    return [render_transient_set_edges(_role_list_sql([owner])), *render_coord_trylock_block(owner, coord_key, budget_seconds, **kw)]


def _render_ledger_acl_ddl(roles: V5RoleRegistry, *tables: str) -> list[str]:
    """Reconcile the compiler's ledger ACLs (`ledger_acl_shape` plus auditor SELECT) as `<prefix>_owner`."""
    shapes = roles.ledger_acl_shape()
    out: list[str] = []
    for tbl in tables:
        out.append(f"REVOKE ALL ON {tbl} FROM PUBLIC;")
        for rname, shp in shapes[tbl].items():
            if shp["table"]:
                out.append(f"GRANT {', '.join(sorted(shp['table']))} ON {tbl} TO {_q(rname)};")
            for priv, cols in sorted(shp["columns"].items()):
                out.append(f"GRANT {priv} ({', '.join(_q(c) for c in sorted(cols))}) ON {tbl} TO {_q(rname)};")
        if tbl in V5_AUDITOR_READ_TABLES:
            out.append(f"GRANT SELECT ON {tbl} TO {_q(roles.auditor)};")
    return out


def _render_claim_cursors(spec: CageSpec) -> list[str]:
    """W4: create `pgcage.claim_cursors` on a cage that predates it and seed one row per outbox verb (as `<prefix>_owner`,
    before its ACLs are reconciled and claim_v1 is replaced). Rows are runtime state: existing cursors are kept."""
    verbs = sorted(name for name, v in spec.verbs.items() if v.kind == "outbox")
    return [
        "DO $claim_cursors$ BEGIN IF pg_catalog.to_regclass('pgcage.claim_cursors') IS NULL THEN "
        f"{CLAIM_CURSORS_TABLE_DDL} END IF; END $claim_cursors$;",
        *([f"INSERT INTO pgcage.claim_cursors (verb, last_id) VALUES {', '.join(f'({_lit(n)}, 0)' for n in verbs)} "
           "ON CONFLICT (verb) DO NOTHING;"] if verbs else []),
    ]


# W2 Day-90: indexes whose definition widened in place (IF NOT EXISTS would silently keep the old shape).
_WIDENED_INDEX_FRAGMENTS: tuple[tuple[str, str], ...] = (
    ("pgcage.actions_active_pool_idx", "INCLUDE (amount, status)"),
    ("pgcage.actions_grant_sha256_idx", "INCLUDE (amount, status)"),
)


def _render_widened_index_refresh() -> list[str]:
    out = []
    for idx, frag in _WIDENED_INDEX_FRAGMENTS:
        out.append(
            "DO $pgcage_idx_widen$ BEGIN "
            f"IF pg_catalog.to_regclass({_lit(idx)}) IS NOT NULL "
            f"AND pg_catalog.strpos(pg_catalog.pg_get_indexdef(pg_catalog.to_regclass({_lit(idx)})), {_lit(frag)}) = 0 THEN "
            f"DROP INDEX {idx}; END IF; END $pgcage_idx_widen$;"
        )
    return out


class MigrationError(ValueError):
    """Raised when a spec migration or engine upgrade is refused."""

    # Advisory `pgcage.policy_witness/v1` evidence for a refused loosening (display only).
    witness: dict[str, Any] | None = None


def _check_reason(reason: str) -> str:
    """W5 (Fable B-05): `--reason` is rendered inside dollar-quoted blocks; refuse a `$` (the spec-string rule)."""
    if "$" in (reason or ""):
        raise MigrationError("--reason must not contain '$'")
    return reason


def _advisory_witness(old_spec: CageSpec, new_spec: CageSpec, table_info: dict[str, TableCatalogInfo]) -> dict[str, Any]:
    """Semantic witness for the plan and CI diff. It runs after, and is never an input to, the gate."""
    from .policy_witness import ADVISORY_NOTE, FORMAT, witness_migration

    try:
        return witness_migration(old_spec, new_spec, old_table_info=table_info, new_table_info=table_info)
    except Exception as exc:  # evidence must never block or alter a migration decision
        return {"format": FORMAT, "advisory": True, "note": ADVISORY_NOTE, "verbs": [],
                "error": f"{type(exc).__name__}: {exc}",
                "summary": {"compared": 0, "exact": 0, "unsupported": 0, "witnesses": 0}}


@dataclass(frozen=True)
class DiffChange:
    category: str  # ADDITIVE | TIGHTENING | LOOSENING | REFUSED
    target: str
    detail: str


@dataclass(frozen=True)
class SpecDiff:
    changes: tuple[DiffChange, ...]
    added_tables: tuple[str, ...]
    removed_tables: tuple[str, ...]
    added_pools: tuple[str, ...]
    removed_pools: tuple[str, ...]
    added_verbs: tuple[str, ...]
    removed_verbs: tuple[str, ...]
    added_readers: tuple[str, ...]
    removed_readers: tuple[str, ...]
    added_projectors: tuple[str, ...]
    removed_projectors: tuple[str, ...]

    @property
    def refused(self) -> tuple[DiffChange, ...]:
        return tuple(c for c in self.changes if c.category == "REFUSED")

    @property
    def loosenings(self) -> tuple[DiffChange, ...]:
        return tuple(c for c in self.changes if c.category == "LOOSENING")

    @property
    def has_changes(self) -> bool:
        return bool(self.changes)

    @property
    def max_severity(self) -> str:
        if self.refused:
            return "REFUSED"
        if self.loosenings:
            return "LOOSENING"
        if any(c.category == "TIGHTENING" for c in self.changes):
            return "TIGHTENING"
        if any(c.category == "ADDITIVE" for c in self.changes):
            return "ADDITIVE"
        return "NOOP"


@dataclass(frozen=True)
class MigrationPlan:
    from_rev: int
    to_rev: int
    old_spec_sha256: str
    new_spec_sha256: str
    new_compiled_sha256: str
    diff: SpecDiff
    sql: str
    plan_markdown: str
    new_roles_sql: str
    new_owner_grants_sql: dict[str, str]
    compiled: CompiledCage
    # Advisory `pgcage.policy_witness/v1` evidence. Never read by the loosening gate.
    witness: dict[str, Any] = field(default_factory=dict)


_APPROVAL_RANK = {"human": 0, "threshold": 1, "auto": 2}
# W5 (Sol B-4): `year`, `last4` and `email` each reveal what the others hide, so a switch among them is LOOSENING; only
# plain -> mask -> redact tightens.
_MASK_RANK = {"redact": 0, "year": 1, "last4": 1, "email": 1, "plain": 2}


def diff_specs(old: CageSpec, new: CageSpec) -> SpecDiff:
    """Classify every difference between `old` and `new` as ADDITIVE, TIGHTENING, LOOSENING, or REFUSED."""
    changes: list[DiffChange] = []

    # 1. Immutable cage-level settings
    if old.role_prefix != new.role_prefix:
        changes.append(DiffChange("REFUSED", "cage.role_prefix", f"cannot change role_prefix {old.role_prefix!r} -> {new.role_prefix!r}"))
    if old.tenancy != new.tenancy:
        changes.append(DiffChange("REFUSED", "cage.tenancy", f"cannot change tenancy {old.tenancy!r} -> {new.tenancy!r}"))
    if old.tenant_type != new.tenant_type:
        changes.append(DiffChange("REFUSED", "cage.tenant_type", f"cannot change tenant_type {old.tenant_type!r} -> {new.tenant_type!r}"))
    if old.delegation_enabled and not new.delegation_enabled:
        changes.append(DiffChange("REFUSED", "delegation", "cannot disable delegation while retaining grant lineage and history"))
    elif not old.delegation_enabled and new.delegation_enabled:
        changes.append(DiffChange("LOOSENING", "delegation", "enable delegation and enroll existing agent grants as roots"))
    elif old.delegation is not None and new.delegation is not None and new.delegation_enabled:
        for field_name in ("max_depth", "max_children_per_grant", "max_grants_per_root"):
            before, after = getattr(old.delegation, field_name), getattr(new.delegation, field_name)
            if before != after:
                cat = "LOOSENING" if after > before else "TIGHTENING"
                detail = f"{before} -> {after}"
                if field_name == "max_depth" and cat == "TIGHTENING":
                    detail += " (revoke grants above the new depth)"
                changes.append(DiffChange(cat, f"delegation.{field_name}", detail))
    if old.phantom_enabled or new.phantom_enabled:
        changes.append(
            DiffChange(
                "REFUSED",
                "phantom",
                "live migration of [phantom]-enabled cages is not supported in V1; reinstall cleanly instead",
            )
        )
    if old.allow_global_approver != new.allow_global_approver:
        cat = "LOOSENING" if new.allow_global_approver else "TIGHTENING"
        changes.append(DiffChange(cat, "cage.allow_global_approver", f"{old.allow_global_approver} -> {new.allow_global_approver}"))
    if old.require_on_behalf_of != new.require_on_behalf_of:
        cat = "TIGHTENING" if new.require_on_behalf_of else "LOOSENING"
        changes.append(DiffChange(cat, "cage.require_on_behalf_of", f"{old.require_on_behalf_of} -> {new.require_on_behalf_of}"))
    if old.compat_v04 != new.compat_v04:
        cat = "LOOSENING" if new.compat_v04 else "TIGHTENING"
        changes.append(DiffChange(cat, "cage.compat_v04", f"{old.compat_v04} -> {new.compat_v04}"))
    if old.failover_policy != new.failover_policy:
        cat = "LOOSENING" if new.failover_policy == "allow_sync_switchover" else "TIGHTENING"
        changes.append(DiffChange(cat, "cage.failover_policy", f"{old.failover_policy} -> {new.failover_policy}"))

    if old.journal_binding != new.journal_binding:
        if old.journal_binding is not None:
            changes.append(DiffChange("REFUSED", "tables.journal", "cannot remove or change an active journal"))
        else:
            assert new.journal_binding is not None
            key, journal = new.journal_binding
            changes.append(DiffChange("TIGHTENING", f"tables.{key}.journal", f"enroll {journal.schema}.{journal.table}"))
    # Trust lists the attestation exempts (Neon P1-4 / Sol B12): trusting a role is LOOSENING, distrusting TIGHTENING.
    for target, before, after in (
        ("environment.platform_admin_roles", old.platform_admin_roles, new.platform_admin_roles),
        ("roles.auth_marker_roles", old.auth_marker_roles, new.auth_marker_roles),
    ):
        if added := sorted(set(after) - set(before)):
            changes.append(DiffChange("LOOSENING", target, f"trust {added}"))
        if removed := sorted(set(before) - set(after)):
            changes.append(DiffChange("TIGHTENING", target, f"stop trusting {removed}"))

    # 2. Pools
    added_pools = tuple(sorted(set(new.pools) - set(old.pools)))
    removed_pools = tuple(sorted(set(old.pools) - set(new.pools)))
    for pname in added_pools:
        pool = new.pools[pname]
        changes.append(DiffChange("ADDITIVE", f"pools.{pname}", f"add {pool.kind} pool (unit={pool.unit})"))
        if pool.override_max is not None:
            changes.append(DiffChange("TIGHTENING", f"pools.{pname}.override_max", f"None -> {pool.override_max}"))
    for pname in removed_pools:
        changes.append(DiffChange("TIGHTENING", f"pools.{pname}", "retire pool (history preserved)"))
    for pname in sorted(set(old.pools) & set(new.pools)):
        op, np = old.pools[pname], new.pools[pname]
        if op.kind != np.kind:
            changes.append(DiffChange("REFUSED", f"pools.{pname}.kind", f"immutable {op.kind!r} -> {np.kind!r}"))
        if op.unit != np.unit:
            changes.append(DiffChange("REFUSED", f"pools.{pname}.unit", f"immutable {op.unit!r} -> {np.unit!r}"))
        if op.cap_units != np.cap_units:
            cat = "LOOSENING" if np.cap_units > op.cap_units else "TIGHTENING"
            changes.append(DiffChange(cat, f"pools.{pname}.cap", f"{op.cap_units} -> {np.cap_units}"))
        if op.cap_count != np.cap_count:
            cat = "LOOSENING" if np.cap_count > op.cap_count else "TIGHTENING"
            changes.append(DiffChange(cat, f"pools.{pname}.count", f"{op.cap_count} -> {np.cap_count}"))
        if op.override_max != np.override_max:
            # Removing the bound, or raising it, widens what an admin override may grant.
            loosened = np.override_max is None or (op.override_max is not None and np.override_max > op.override_max)
            changes.append(DiffChange("LOOSENING" if loosened else "TIGHTENING", f"pools.{pname}.override_max",
                                      f"{op.override_max} -> {np.override_max}"))
        if op.window_seconds != np.window_seconds:
            if op.window_seconds is None or np.window_seconds is None:
                changes.append(DiffChange("REFUSED", f"pools.{pname}.window", "cannot toggle window presence"))
            else:
                cat = "LOOSENING" if np.window_seconds < op.window_seconds else "TIGHTENING"
                changes.append(DiffChange(cat, f"pools.{pname}.window", f"{op.window_seconds}s -> {np.window_seconds}s"))

    # 3. Tables & readers
    added_tables = tuple(sorted(set(new.tables) - set(old.tables)))
    removed_tables = tuple(sorted(set(old.tables) - set(new.tables)))
    for tkey in added_tables:
        changes.append(DiffChange("ADDITIVE", f"tables.{tkey}", f"bind {new.tables[tkey].rel_key} (new isolated reader role)"))
    for tkey in removed_tables:
        changes.append(DiffChange("TIGHTENING", f"tables.{tkey}", f"unbind {old.tables[tkey].rel_key} (history preserved)"))
    for tkey in sorted(set(old.tables) & set(new.tables)):
        ot, nt = old.tables[tkey], new.tables[tkey]
        if (ot.schema, ot.table) != (nt.schema, nt.table):
            changes.append(DiffChange("REFUSED", f"tables.{tkey}.table", f"immutable {ot.rel_key} -> {nt.rel_key}"))
        if ot.owner != nt.owner:
            changes.append(DiffChange("REFUSED", f"tables.{tkey}.owner", f"immutable {ot.owner!r} -> {nt.owner!r}"))
        if ot.tenant_column != nt.tenant_column:
            changes.append(DiffChange("REFUSED", f"tables.{tkey}.tenant", f"immutable {ot.tenant_column!r} -> {nt.tenant_column!r}"))
        if ot.key_columns != nt.key_columns:
            changes.append(DiffChange("REFUSED", f"tables.{tkey}.key", f"immutable {ot.key_columns!r} -> {nt.key_columns!r}"))
        if ot.reader_role(old.role_prefix) != nt.reader_role(new.role_prefix):
            changes.append(DiffChange("REFUSED", f"tables.{tkey}.reader_role", "immutable reader_role binding"))
        if ot.global_read_only != nt.global_read_only:
            changes.append(DiffChange("REFUSED", f"tables.{tkey}.global_read_only", "immutable global_read_only"))
        for col in sorted(set(nt.columns) - set(ot.columns)):
            changes.append(DiffChange("LOOSENING", f"tables.{tkey}.columns.{col}", f"expose new column (mask={nt.columns[col]})"))
        for col in sorted(set(ot.columns) - set(nt.columns)):
            changes.append(DiffChange("TIGHTENING", f"tables.{tkey}.columns.{col}", "remove exposed column"))
        for col in sorted(set(ot.columns) & set(nt.columns)):
            if ot.columns[col] != nt.columns[col]:
                # Equal-rank sideways mask change (e.g., last4 -> email) is conservatively LOOSENING (Opus NF-8).
                cat = "LOOSENING" if _MASK_RANK[nt.columns[col]] >= _MASK_RANK[ot.columns[col]] else "TIGHTENING"
                changes.append(DiffChange(cat, f"tables.{tkey}.columns.{col}", f"mask {ot.columns[col]} -> {nt.columns[col]}"))

    old_readers = old.all_readers
    new_readers = new.all_readers
    added_readers = tuple(sorted(set(new_readers) - set(old_readers)))
    removed_readers = tuple(sorted(set(old_readers) - set(new_readers)))
    for rname in added_readers:
        changes.append(DiffChange("ADDITIVE", f"readers.{rname}", f"add {new_readers[rname].mode} reader on {new_readers[rname].table_key}"))
    for rname in removed_readers:
        changes.append(DiffChange("TIGHTENING", f"readers.{rname}", "retire reader"))
    for rname in sorted(set(old_readers) & set(new_readers)):
        or_, nr = old_readers[rname], new_readers[rname]
        if or_.table_key != nr.table_key or or_.mode != nr.mode:
            changes.append(DiffChange("REFUSED", f"readers.{rname}", "cannot change reader table or mode; retire and add new"))
        if or_.max_limit != nr.max_limit:
            cat = "LOOSENING" if nr.max_limit > or_.max_limit else "TIGHTENING"
            changes.append(DiffChange(cat, f"readers.{rname}.max_limit", f"{or_.max_limit} -> {nr.max_limit}"))
        if or_.filters != nr.filters:
            added_f = set(nr.filters) - set(or_.filters)
            removed_f = set(or_.filters) - set(nr.filters)
            if added_f:
                changes.append(DiffChange("ADDITIVE", f"readers.{rname}.filters", f"add filters {sorted(added_f)}"))
            if removed_f:
                changes.append(DiffChange("TIGHTENING", f"readers.{rname}.filters", f"remove filters {sorted(removed_f)}"))
        if or_.where != nr.where:
            old_w = set(or_.where)
            new_w = set(nr.where)
            if old_w < new_w:
                changes.append(DiffChange("TIGHTENING", f"readers.{rname}.where", "added static reader WHERE conjunct"))
            else:
                changes.append(DiffChange("LOOSENING", f"readers.{rname}.where", "modified or removed static reader WHERE predicate"))
        if or_.description != nr.description:
            changes.append(DiffChange("ADDITIVE", f"readers.{rname}.description", "updated reader description"))

    # 4. Verbs
    added_verbs = tuple(sorted(set(new.verbs) - set(old.verbs)))
    removed_verbs = tuple(sorted(set(old.verbs) - set(new.verbs)))
    for vname in added_verbs:
        changes.append(DiffChange("ADDITIVE", f"verbs.{vname}", f"add {new.verbs[vname].kind} verb on pool {new.verbs[vname].pool}"))
    for vname in removed_verbs:
        changes.append(DiffChange("TIGHTENING", f"verbs.{vname}", "retire verb (existing ledger history preserved)"))
    for vname in sorted(set(old.verbs) & set(new.verbs)):
        ov, nv = old.verbs[vname], new.verbs[vname]
        for attr in ("kind", "pool", "table_key", "subject_mode", "subject_arg", "amount_arg", "balance_id"):
            if getattr(ov, attr) != getattr(nv, attr):
                changes.append(DiffChange("REFUSED", f"verbs.{vname}.{attr}", f"immutable {getattr(ov, attr)!r} -> {getattr(nv, attr)!r}"))
        if ov.approval_mode != nv.approval_mode:
            cat = "LOOSENING" if _APPROVAL_RANK[nv.approval_mode] > _APPROVAL_RANK[ov.approval_mode] else "TIGHTENING"
            changes.append(DiffChange(cat, f"verbs.{vname}.approval.mode", f"{ov.approval_mode} -> {nv.approval_mode}"))
        if ov.auto_max != nv.auto_max:
            cat = "LOOSENING" if nv.auto_max > ov.auto_max else "TIGHTENING"
            changes.append(DiffChange(cat, f"verbs.{vname}.approval.auto_max", f"{ov.auto_max} -> {nv.auto_max}"))
        if ov.max_single != nv.max_single:
            cat = "LOOSENING" if nv.max_single > ov.max_single else "TIGHTENING"
            changes.append(DiffChange(cat, f"verbs.{vname}.approval.max_single", f"{ov.max_single} -> {nv.max_single}"))
        if ov.ttl_seconds != nv.ttl_seconds:
            # A hold's TTL is how long its interlock blocks `blocked_by` verbs: shortening it loosens (W7 Sol B-08).
            cat = "LOOSENING" if (nv.ttl_seconds > ov.ttl_seconds) != (nv.kind == "hold") else "TIGHTENING"
            changes.append(DiffChange(cat, f"verbs.{vname}.approval.ttl", f"{ov.ttl_seconds}s -> {nv.ttl_seconds}s"))
        if ov.max_attempts != nv.max_attempts:
            cat = "LOOSENING" if nv.max_attempts > ov.max_attempts else "TIGHTENING"
            changes.append(DiffChange(cat, f"verbs.{vname}.worker.max_attempts", f"{ov.max_attempts} -> {nv.max_attempts}"))
        if ov.requires_projection != nv.requires_projection:
            cat = "TIGHTENING" if nv.requires_projection else "LOOSENING"
            changes.append(DiffChange(cat, f"verbs.{vname}.requires_projection", f"{ov.requires_projection} -> {nv.requires_projection}"))
        if set(ov.blocked_by) != set(nv.blocked_by):
            dropped = sorted(set(ov.blocked_by) - set(nv.blocked_by))
            added_h = sorted(set(nv.blocked_by) - set(ov.blocked_by))
            if dropped:
                changes.append(DiffChange("LOOSENING", f"verbs.{vname}.blocked_by", f"remove hold interlock {dropped}"))
            if added_h:
                changes.append(DiffChange("TIGHTENING", f"verbs.{vname}.blocked_by", f"add hold interlock {added_h}"))
        if ov.require != nv.require:
            old_set = set(ov.require)
            new_set = set(nv.require)
            if old_set < new_set:
                changes.append(DiffChange("TIGHTENING", f"verbs.{vname}.require", "added row precondition"))
            else:
                changes.append(DiffChange("LOOSENING", f"verbs.{vname}.require", "modified or removed row precondition"))
        if ov.balance != nv.balance:
            if ov.balance is None and nv.balance is not None:
                changes.append(DiffChange("TIGHTENING", f"verbs.{vname}.balance", "added balance guard"))
            elif ov.balance is not None and nv.balance is None:
                changes.append(DiffChange("LOOSENING", f"verbs.{vname}.balance", "removed balance guard"))
            elif ov.balance and nv.balance and ov.balance.mode != nv.balance.mode:
                # Opus NF-3: switching ceiling <-> floor on same column is LOOSENING
                changes.append(DiffChange("LOOSENING", f"verbs.{vname}.balance.mode", f"{ov.balance.mode} -> {nv.balance.mode}"))
            elif ov.balance and nv.balance and ov.balance.mode == "ceiling":
                # Opus NF-3: changing ceiling limit column is LOOSENING
                changes.append(DiffChange("LOOSENING", f"verbs.{vname}.ceiling.limit", f"{ov.balance.limit_col} -> {nv.balance.limit_col}"))
            elif ov.balance and nv.balance and ov.balance.mode == "floor":
                cat = "TIGHTENING" if nv.balance.min_after > ov.balance.min_after else "LOOSENING"
                changes.append(DiffChange(cat, f"verbs.{vname}.floor.min_after", f"{ov.balance.min_after} -> {nv.balance.min_after}"))
            else:
                changes.append(DiffChange("LOOSENING", f"verbs.{vname}.balance", "modified balance guard"))
        if ov.description != nv.description:
            changes.append(DiffChange("ADDITIVE", f"verbs.{vname}.description", "updated verb description"))
        if ov.projection != nv.projection:
            if ov.projection is None and nv.projection is not None:
                changes.append(DiffChange("TIGHTENING", f"verbs.{vname}.projection", f"add projection target {nv.projection.rel_key}"))
            elif ov.projection is not None and nv.projection is None:
                changes.append(DiffChange("LOOSENING", f"verbs.{vname}.projection", "remove projection target"))
            else:
                changes.append(DiffChange("LOOSENING", f"verbs.{vname}.projection", "modify projection target"))
        # Argument schema changes
        if ov.args != nv.args:
            for ak in sorted(set(nv.args) - set(ov.args)):
                # W7 (Opus B-1): existing `verb:` grants may send agent-chosen data through the new field at once.
                changes.append(DiffChange("LOOSENING", f"verbs.{vname}.args.{ak}", f"add agent-controlled arg ({nv.args[ak].type})"))
                if not nv.args[ak].has_default:
                    changes.append(DiffChange("TIGHTENING", f"verbs.{vname}.args.{ak}", "requests without it now fail"))
            for ak in sorted(set(ov.args) - set(nv.args)):
                changes.append(DiffChange("TIGHTENING", f"verbs.{vname}.args.{ak}", "remove arg"))
            for ak in sorted(set(ov.args) & set(nv.args)):
                oa, na = ov.args[ak], nv.args[ak]
                if oa == na:
                    continue
                default_loosened = (not oa.has_default and na.has_default) or (
                    oa.has_default and na.has_default and oa.default != na.default
                )
                if oa.type != na.type:
                    changes.append(DiffChange("LOOSENING", f"verbs.{vname}.args.{ak}", f"type {oa.type} -> {na.type}"))
                elif oa.type == "int":
                    loosened = (na.min_val < oa.min_val) or (na.max_val > oa.max_val) or default_loosened
                    changes.append(DiffChange("LOOSENING" if loosened else "TIGHTENING",
                                              f"verbs.{vname}.args.{ak}", f"[{oa.min_val},{oa.max_val}] -> [{na.min_val},{na.max_val}]"))
                elif oa.type in ("text", "format"):
                    loosened = (na.max_len > oa.max_len) or (oa.fmt != na.fmt) or default_loosened
                    changes.append(DiffChange("LOOSENING" if loosened else "TIGHTENING",
                                              f"verbs.{vname}.args.{ak}", f"max_len {oa.max_len} -> {na.max_len}"))
                elif oa.type == "enum":
                    loosened = bool(set(na.values) - set(oa.values)) or default_loosened
                    changes.append(DiffChange("LOOSENING" if loosened else "TIGHTENING",
                                              f"verbs.{vname}.args.{ak}", f"enum {oa.values} -> {na.values}"))
                else:
                    changes.append(DiffChange("LOOSENING" if default_loosened else "TIGHTENING",
                                              f"verbs.{vname}.args.{ak}", "updated arg default"))

    # 5. Projectors
    added_proj = tuple(sorted(set(new.projectors) - set(old.projectors)))
    removed_proj = tuple(sorted(set(old.projectors) - set(new.projectors)))
    for pr in added_proj:
        changes.append(DiffChange("LOOSENING", f"projectors.{pr}", f"enroll projector for {list(new.projectors[pr].bindings)}"))
    for pr in removed_proj:
        changes.append(DiffChange("TIGHTENING", f"projectors.{pr}", "unenroll projector"))
    for pr in sorted(set(old.projectors) & set(new.projectors)):
        ob, nb = set(old.projectors[pr].bindings), set(new.projectors[pr].bindings)
        if nb - ob:
            changes.append(DiffChange("LOOSENING", f"projectors.{pr}", f"add projector bindings {sorted(nb - ob)}"))
        if ob - nb:
            changes.append(DiffChange("TIGHTENING", f"projectors.{pr}", f"remove projector bindings {sorted(ob - nb)}"))

    # 5b. [roles.limits] bounded role-limit policy (exact lock pin when omitted vs bounded ranges when declared)
    old_rl = old.role_limits
    new_rl = new.role_limits
    if old_rl != new_rl:
        old_pw = old_rl.max_password_validity_seconds if old_rl else None
        new_pw = new_rl.max_password_validity_seconds if new_rl else None
        if old_pw != new_pw:
            if old_pw is None and new_pw is not None:
                changes.append(DiffChange("LOOSENING", "roles.limits.max_password_validity_seconds", f"relax exact valid_until pin to max {new_pw}s"))
            elif old_pw is not None and new_pw is None:
                changes.append(DiffChange("TIGHTENING", "roles.limits.max_password_validity_seconds", f"restore exact valid_until pin (was max {old_pw}s)"))
            elif new_pw > old_pw:  # type: ignore[operator]
                changes.append(DiffChange("LOOSENING", "roles.limits.max_password_validity_seconds", f"max_password_validity_seconds {old_pw} -> {new_pw}"))
            else:
                changes.append(DiffChange("TIGHTENING", "roles.limits.max_password_validity_seconds", f"max_password_validity_seconds {old_pw} -> {new_pw}"))
        old_cb = old_rl.connlimit_bounds if old_rl else {}
        new_cb = new_rl.connlimit_bounds if new_rl else {}
        for lane in sorted(set(old_cb) | set(new_cb)):
            if lane not in old_cb:
                lo, hi = new_cb[lane]
                changes.append(DiffChange("LOOSENING", f"roles.limits.connlimit.{lane}", f"relax exact connlimit pin to [{lo}, {hi}]"))
            elif lane not in new_cb:
                lo, hi = old_cb[lane]
                changes.append(DiffChange("TIGHTENING", f"roles.limits.connlimit.{lane}", f"restore exact connlimit pin (was [{lo}, {hi}])"))
            elif old_cb[lane] != new_cb[lane]:
                olo, ohi = old_cb[lane]
                nlo, nhi = new_cb[lane]
                if nlo < olo or nhi > ohi:
                    changes.append(DiffChange("LOOSENING", f"roles.limits.connlimit.{lane}", f"widen connlimit [{olo}, {ohi}] -> [{nlo}, {nhi}]"))
                if nlo > olo or nhi < ohi:
                    changes.append(DiffChange("TIGHTENING", f"roles.limits.connlimit.{lane}", f"narrow connlimit [{olo}, {ohi}] -> [{nlo}, {nhi}]"))

    # 6. Per-field fail-safe: refuse ANY individual canonical spec field that slipped past explicit classifiers (Opus NF-3 / Sol B11)!
    old_c = old.to_canonical()
    new_c = new.to_canonical()
    if old_c != new_c:
        recorded_targets = {c.target for c in changes}
        _FIELD_TARGET_MAP: dict[tuple[str, str], tuple[str, ...]] = {
            ("pool", "cap_units"): ("cap",),
            ("pool", "cap_count"): ("count",),
            ("pool", "window_seconds"): ("window",),
            ("table", "columns"): ("columns",),
            ("table", "key_columns"): ("key",),
            ("table", "tenant_column"): ("tenant",),
            ("table", "global_read_only"): ("global_read_only",),
            ("table", "reader_role_override"): ("reader_role",),
            ("reader", "max_limit"): ("max_limit",),
            ("reader", "filters"): ("filters",),
            ("reader", "where"): ("where",),
            ("reader", "description"): ("description",),
            ("verb", "approval_mode"): ("approval.mode",),
            ("verb", "auto_max"): ("approval.auto_max",),
            ("verb", "max_single"): ("approval.max_single",),
            ("verb", "ttl_seconds"): ("approval.ttl",),
            ("verb", "max_attempts"): ("worker.max_attempts",),
            ("verb", "requires_projection"): ("requires_projection",),
            ("verb", "projection"): ("projection",),
            ("verb", "blocked_by"): ("blocked_by",),
            ("verb", "require"): ("require",),
            ("verb", "balance"): ("balance", "balance.mode", "ceiling.limit", "floor.min_after"),
            ("verb", "args"): ("args",),
            ("verb", "description"): ("description",),
            ("projector", "bindings"): ("",),
            ("roles", "limits"): ("limits",),
        }

        def _field_classified(obj_kind: str, base: str, field_name: str) -> bool:
            if base in recorded_targets or f"{base}.{field_name}" in recorded_targets:
                return True
            for alias in _FIELD_TARGET_MAP.get((obj_kind, field_name), ()):
                cand = base if not alias else f"{base}.{alias}"
                if cand in recorded_targets or any(t.startswith(cand + ".") for t in recorded_targets):
                    return True
            return False

        # Every section without per-object loops below (cage, roles, environment, delegation, spec), key by key.
        for section in sorted((set(old_c) | set(new_c)) - {"tables", "pools", "verbs", "projectors"}):
            o_sec, n_sec = old_c.get(section), new_c.get(section)
            if o_sec == n_sec:
                continue
            if not isinstance(o_sec or {}, dict) or not isinstance(n_sec or {}, dict):
                changes.append(DiffChange("REFUSED", section, f"unclassified {section} change"))
                continue
            for k in sorted(set(o_sec or {}) | set(n_sec or {})):
                if (o_sec or {}).get(k) != (n_sec or {}).get(k) and not _field_classified(section, section, k):
                    changes.append(DiffChange("REFUSED", f"{section}.{k}", f"unclassified [{section}].{k} change"))
        for pname in sorted(set(old_c.get("pools", {})) & set(new_c.get("pools", {}))):
            op_c, np_c = old_c["pools"][pname], new_c["pools"][pname]
            for k in sorted(set(op_c) | set(np_c)):
                if op_c.get(k) != np_c.get(k) and not _field_classified("pool", f"pools.{pname}", k):
                    changes.append(DiffChange("REFUSED", f"pools.{pname}.{k}", f"unclassified pool field {k} change"))
        for tkey in sorted(set(old_c.get("tables", {})) & set(new_c.get("tables", {}))):
            ot_c, nt_c = dict(old_c["tables"][tkey]), dict(new_c["tables"][tkey])
            ot_c.pop("readers", None)
            nt_c.pop("readers", None)
            for k in sorted(set(ot_c) | set(nt_c)):
                if ot_c.get(k) != nt_c.get(k) and not _field_classified("table", f"tables.{tkey}", k):
                    changes.append(DiffChange("REFUSED", f"tables.{tkey}.{k}", f"unclassified table field {k} change"))
        for rname in sorted(set(old_readers) & set(new_readers)):
            or_c, nr_c = old_readers[rname].to_canonical(), new_readers[rname].to_canonical()
            for k in sorted(set(or_c) | set(nr_c)):
                if or_c.get(k) != nr_c.get(k) and not _field_classified("reader", f"readers.{rname}", k):
                    changes.append(DiffChange("REFUSED", f"readers.{rname}.{k}", f"unclassified reader field {k} change"))
        for vname in sorted(set(old_c.get("verbs", {})) & set(new_c.get("verbs", {}))):
            ov_c, nv_c = old_c["verbs"][vname], new_c["verbs"][vname]
            for k in sorted(set(ov_c) | set(nv_c)):
                if ov_c.get(k) != nv_c.get(k) and not _field_classified("verb", f"verbs.{vname}", k):
                    changes.append(DiffChange("REFUSED", f"verbs.{vname}.{k}", f"unclassified verb field {k} change"))
        for pr in sorted(set(old_c.get("projectors", {})) & set(new_c.get("projectors", {}))):
            op_c, np_c = old_c["projectors"][pr], new_c["projectors"][pr]
            for k in sorted(set(op_c) | set(np_c)):
                if op_c.get(k) != np_c.get(k) and not _field_classified("projector", f"projectors.{pr}", k):
                    changes.append(DiffChange("REFUSED", f"projectors.{pr}.{k}", f"unclassified projector field {k} change"))

    return SpecDiff(
        changes=tuple(changes),
        added_tables=added_tables,
        removed_tables=removed_tables,
        added_pools=added_pools,
        removed_pools=removed_pools,
        added_verbs=added_verbs,
        removed_verbs=removed_verbs,
        added_readers=added_readers,
        removed_readers=removed_readers,
        added_projectors=added_proj,
        removed_projectors=removed_proj,
    )


def _wrap_migration_format(body_sql: str, *, fmt: str, title: str) -> str:
    """Wrap raw SQL for `plain`, `flyway`, `goose`, or `dbmate` (forward-only; down fails closed, Sol S05)."""
    down_err = (
        "DO $pgcage_no_down$ BEGIN\n"
        "  RAISE EXCEPTION 'pgcage migrations are strictly forward-only; roll forward with a new spec revision' "
        "USING ERRCODE = '0A000';\n"
        "END $pgcage_no_down$;"
    )
    body_sql = f"{_SINGLE_TX_GUARD}\n{body_sql.strip()}"
    if fmt == "plain":
        return f"{_BEGIN_READ_COMMITTED}\n{body_sql.strip()}\nCOMMIT;\n"
    if fmt == "flyway":
        return f"-- Flyway migration: {title}\n{body_sql.strip()}\n"
    if fmt == "goose":
        return (
            f"-- +goose Up\n"
            f"-- +goose StatementBegin\n"
            f"{body_sql.strip()}\n"
            f"-- +goose StatementEnd\n\n"
            f"-- +goose Down\n"
            f"-- +goose StatementBegin\n"
            f"{down_err}\n"
            f"-- +goose StatementEnd\n"
        )
    if fmt == "dbmate":
        return (
            f"-- migrate:up\n"
            f"{body_sql.strip()}\n\n"
            f"-- migrate:down\n"
            f"{down_err}\n"
        )
    raise MigrationError(f"unsupported migration format {fmt!r} (expected plain, flyway, goose, or dbmate)")


def _render_plan_md(
    *,
    title: str,
    from_rev: int,
    to_rev: int,
    old_sha: str,
    new_sha: str,
    comp_sha: str,
    diff: SpecDiff,
    reason: str,
    new_roles: list[str],
    new_owners: list[str],
) -> str:
    lines = [
        f"# {title}",
        "",
        f"- **Revision:** `rev {from_rev} -> rev {to_rev}`",
        f"- **Old spec SHA-256:** `{old_sha}`",
        f"- **New spec SHA-256:** `{new_sha}`",
        f"- **New compiled SHA-256:** `{comp_sha}`",
        f"- **Classification:** `{diff.max_severity}`",
    ]
    if reason:
        safe_reason = (
            reason.replace("\r", " ")
            .replace("\n", " ")
            .replace("`", "'")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )
        lines.append(f"- **Reason:** `{safe_reason}`")
    if new_roles:
        lines.append(f"- **New roles required (external-roles mode):** {', '.join(f'`{r}`' for r in new_roles)}")
    if new_owners:
        lines.append(f"- **Owner grant scripts to apply (external owner mode):** {', '.join(f'`02_owner_grants_{_file_part(o)}.sql`' for o in new_owners)}")
    lines.extend(["", "## Changes", "", "| Category | Target | Detail |", "|---|---|---|"])
    if diff.changes:
        for c in diff.changes:
            lines.append(f"| `{c.category}` | `{c.target}` | {c.detail} |")
    else:
        lines.append("| `NOOP` | — | No policy changes |")
    lines.append("")
    return "\n".join(lines)


def _render_override_cutover(
    old_spec: CageSpec | None, new_spec: CageSpec, *, clamp: bool, revision: int, reason: str,
) -> list[str]:
    """Refuse (or, with `clamp`, audit-clamp) tenant overrides above a new or lowered `override_max`
    (`old_spec=None`: the v0.4 upgrade, where every declared bound is new, Sol B13)."""
    statements: list[str] = []
    for pool, policy in sorted(new_spec.pools.items()):
        maximum = policy.override_max
        old = old_spec.pools.get(pool) if old_spec is not None else None
        if maximum is None or (old and old.override_max is not None and old.override_max <= maximum):
            continue
        violation = f"pool = {_lit(pool)} AND (cap_units > {maximum} OR cap_count > {maximum})"
        if clamp:
            # CASE preserves NULL overrides (PostgreSQL LEAST ignores NULL arguments).
            statements.append(f"""
WITH previous AS (
  SELECT tenant_id, pool, cap_units, cap_count
    FROM ONLY pgcage.tenant_limits WHERE {violation}
), clamped AS (
  UPDATE ONLY pgcage.tenant_limits AS limits
     SET cap_units = CASE WHEN p.cap_units IS NOT NULL THEN LEAST(p.cap_units, {maximum}) END,
         cap_count = CASE WHEN p.cap_count IS NOT NULL THEN LEAST(p.cap_count, {maximum}) END
    FROM previous p
   WHERE limits.tenant_id = p.tenant_id AND limits.pool = p.pool
   RETURNING limits.tenant_id, limits.pool, p.cap_units AS old_units, p.cap_count AS old_count,
             limits.cap_units, limits.cap_count
)
INSERT INTO pgcage.admin_events (op, actor, tenant_id, target, detail)
SELECT 'clamp_tenant_limits', session_user::text, tenant_id, pool,
       pg_catalog.jsonb_build_object(
           'pool', pool, 'previous_cap_units', old_units, 'previous_cap_count', old_count,
           'cap_units', cap_units, 'cap_count', cap_count, 'override_max', {maximum},
           'migration_rev', {revision}, 'reason', {_lit(reason or 'override_max tightened')})
  FROM clamped;
""".strip())
        else:
            statements.append(f"""
DO $override_max$
DECLARE v_count bigint;
BEGIN
  SELECT pg_catalog.count(*) INTO v_count FROM ONLY pgcage.tenant_limits WHERE {violation};
  IF v_count > 0 THEN
    RAISE EXCEPTION 'OVERRIDE_MAX_VIOLATION:%:%', {_lit(pool)}, v_count USING ERRCODE = '23514';
  END IF;
END $override_max$;
""".strip())
    return ["LOCK TABLE ONLY pgcage.tenant_limits IN SHARE ROW EXCLUSIVE MODE;", *statements] if statements else []


def _render_delegation_enrollment(spec: CageSpec, roles: V5RoleRegistry) -> list[str]:
    clauses = []
    for definition in DELEGATION_GRANT_COLUMNS_DDL:
        definition = definition.strip().removesuffix(",")
        clauses.append(("ADD " if definition.startswith("CONSTRAINT ") else "ADD COLUMN ") + definition)
    scope_predicate = "s LIKE 'verb:%' OR s LIKE 'read:%'"
    if spec.compat_v04:
        scope_predicate += " OR s IN ('orders:read', 'refund:request', 'order:hold')"
    return [
        "ALTER TABLE pgcage.grants\n  " + ",\n  ".join(clauses) + ";",
        DELEGATION_LINEAGE_TABLE_DDL,
        "REVOKE ALL ON pgcage.grant_lineage FROM PUBLIC;",
        "WITH roots AS (\n"
        "  UPDATE ONLY pgcage.grants AS g SET root_grant_sha256 = g.token_sha256\n"
        f"   WHERE g.minted_by = {_lit(roles.agent_issuer)}\n"
        "      OR (pg_catalog.cardinality(g.scopes) > 0 AND NOT EXISTS (\n"
        f"            SELECT 1 FROM pg_catalog.unnest(g.scopes) s WHERE NOT ({scope_predicate})))\n"
        "  RETURNING g.token_sha256\n"
        ")\n"
        "INSERT INTO pgcage.grant_lineage (descendant_sha256, ancestor_sha256, depth_offset)\n"
        "SELECT token_sha256, token_sha256, 0 FROM roots;",
    ]


def _render_grant_tightening(op: str, predicate: str, detail: str, revision: int, reason: str,
                             *, delegation: bool = False) -> str:
    """Revoke every live grant matching `predicate` (one `admin_events` row each) and fail its clean pending actions
    exactly like `revoke_agent_grant_v1` (ACTIVE holds are untouched), so the tightened spec attests at once and no
    revoked grant's approval or claim is left stranded (Neon P2-3 / P2-4). Runs as `<prefix>_owner`. W5 (Neon B-07):
    under [delegation] a matched grant's lineage descendants go with it, as in the revocation guillotine."""
    if delegation:  # the inner `g` (an ancestor) shadows the updated row inside the subquery
        predicate = (f"({predicate}) OR g.token_sha256 IN (SELECT l.descendant_sha256 FROM ONLY pgcage.grant_lineage l "
                     f"JOIN ONLY pgcage.grants g ON g.token_sha256 = l.ancestor_sha256 WHERE {predicate})")
    return f"""
DO $tighten$
DECLARE v_revoked bytea[]; v_a pgcage.actions;
BEGIN
  WITH revoked AS (
    UPDATE ONLY pgcage.grants g SET revoked_at = pg_catalog.statement_timestamp()
     WHERE g.revoked_at IS NULL AND ({predicate})
     RETURNING g.*
  ), audit AS (
    INSERT INTO pgcage.admin_events (op, actor, tenant_id, target, detail)
    SELECT {_lit(op)}, session_user::pg_catalog.text, g.tenant_id,
           pg_catalog.encode(pg_catalog.substr(g.token_sha256, 1, 8), 'hex'),
           {detail} || pg_catalog.jsonb_build_object('migration_rev', {revision}, 'reason', {_lit(reason or op)})
      FROM revoked g
  )
  SELECT pg_catalog.array_agg(token_sha256) INTO v_revoked FROM revoked;
  FOR v_a IN
    SELECT a.* FROM ONLY pgcage.actions a
     WHERE a.grant_sha256 = ANY (v_revoked)
       AND (a.status = 'AWAITING_APPROVAL'
            OR (a.status = 'APPROVED' AND NOT a.dispatch_uncertain
                AND NOT EXISTS (SELECT 1 FROM ONLY pgcage.projection_receipts pr WHERE pr.action_uid = a.action_uid)))
     ORDER BY a.id FOR UPDATE
  LOOP
    PERFORM pgcage._log_transition(v_a.id, 'outbox', v_a.status, 'FAILED', 'sweeper', 'grant_revoked',
              pg_catalog.jsonb_build_object('reason', 'GRANT_REVOKED', 'migration_rev', {revision}));
    UPDATE ONLY pgcage.actions SET status = 'FAILED', error_message = 'GRANT_REVOKED',
           updated_at = pg_catalog.clock_timestamp() WHERE id = v_a.id;
  END LOOP;
END $tighten$;
""".strip()


# Spec flags whose tightening invalidates live grants: (flag, value after tightening, violating-grant predicate).
_FLAG_TIGHTENINGS = (
    ("require_on_behalf_of", True, "g.minted_by = {agent} AND g.on_behalf_of IS NULL"),
    ("allow_global_approver", False,
     "EXISTS (SELECT 1 FROM pg_catalog.unnest(g.scopes) s WHERE s LIKE 'approve_all:%' OR s = 'refund:approve:all')"),
    ("compat_v04", False, "g.scopes && ARRAY['orders:read', 'refund:request', 'order:hold', 'refund:approve', "
                          "'refund:approve:all', 'order:hold:release', 'refund:reconcile']::text[]"),
)


def _render_journal_enrollment(
    key: str, journal: JournalSpec, spec: CageSpec, roles: V5RoleRegistry,
) -> list[str]:
    """Reuse the install DDL after verifying the historical pairs under both relation locks.

    Both locks are NOWAIT (Sol B11): a projector that already wrote the journal waits on `coord_lock`, so waiting for
    it here would deadlock; the whole migration fails fast and is simply retried. The shared install DDL checks the
    runtime `_journal_contract_check` hygiene and the journal owner separation under the journal lock. W6 (Fable B-F1):
    the pairing counts run AS THE JOURNAL OWNER (transient column SELECT on the receipt evidence, revoked in this
    transaction), so code that owner planted on its table never runs with a cage role's identity.
    """
    rel = _rel(journal.schema, journal.table)
    cols = ", ".join(map(_q, journal.columns))
    receipt_cols = ", ".join(map(_q, ("binding", *JOURNAL_EVIDENCE)))
    owner, journal_owner = _q(roles.owner), _q(journal.owner)
    matches = " AND ".join(
        f"r.{_q(logical)}" + (' COLLATE pg_catalog."C"' if pg_type == "text" else "")
        + f" = j.{_q(physical)}"
        for (logical, pg_type), physical in zip(JOURNAL_EVIDENCE.items(), journal.columns, strict=True)
    )
    lock = f"LOCK TABLE ONLY {rel} IN ACCESS EXCLUSIVE MODE;"
    ddl = [f"{lock[:-1]} NOWAIT;" if stmt == lock else stmt for stmt in _render_journal_sql(
        key, journal, roles, journal_forbidden_schema_owners(spec), journal_max_amount(spec))]
    _, _, _, unique = journal_constraint_names(key)
    before_unique = ddl.index(f"ALTER TABLE {rel} ADD CONSTRAINT {_q(unique)} UNIQUE ({cols});")
    return [
        f"SET LOCAL ROLE {owner};",
        "LOCK TABLE ONLY pgcage.projection_receipts IN ACCESS EXCLUSIVE MODE NOWAIT;",
        "RESET ROLE;",
        *ddl[:before_unique],
        "RESET ROLE;",
        f"SET LOCAL ROLE {owner};",
        f"GRANT USAGE ON SCHEMA pgcage TO {journal_owner};",
        f"GRANT SELECT ({receipt_cols}) ON TABLE pgcage.projection_receipts TO {journal_owner};",
        "RESET ROLE;",
        f"SET LOCAL ROLE {journal_owner};",
        "DO $journal_orphans$",
        "DECLARE receipt_only bigint; journal_only bigint;",
        "BEGIN",
        "  SELECT pg_catalog.count(*) INTO receipt_only FROM ONLY pgcage.projection_receipts r",
        f"   WHERE r.binding = {_lit(key)} AND NOT EXISTS (SELECT 1 FROM ONLY {rel} j WHERE {matches});",
        f"  SELECT pg_catalog.count(*) INTO journal_only FROM ONLY {rel} j",
        "   WHERE NOT EXISTS (SELECT 1 FROM ONLY pgcage.projection_receipts r",
        f"                      WHERE r.binding = {_lit(key)} AND {matches});",
        "  IF receipt_only > 0 OR journal_only > 0 THEN",
        "    RAISE EXCEPTION 'JOURNAL_ENROLLMENT_ORPHANS:receipt_only=%:journal_only=%', receipt_only, journal_only",
        "      USING ERRCODE = '23503';",
        "  END IF;",
        "END $journal_orphans$;",
        "RESET ROLE;",
        f"SET LOCAL ROLE {owner};",
        f"REVOKE SELECT ({receipt_cols}) ON TABLE pgcage.projection_receipts FROM {journal_owner};",
        f"REVOKE USAGE ON SCHEMA pgcage FROM {journal_owner};",
        "DROP VIEW pgcage.v_ledger_invariants RESTRICT;",
        'ALTER TABLE pgcage.projection_receipts ALTER COLUMN binding TYPE text COLLATE pg_catalog."C",'
        ' ALTER COLUMN provider_ref TYPE text COLLATE pg_catalog."C";',
        "RESET ROLE;",
        f"SET LOCAL ROLE {journal_owner};",
        *ddl[before_unique:],
    ]


def _render_owner_set_edges(owners: set[str], schemas: set[str]) -> list[str]:
    """Enable migration-time SET ROLE when the installer has only ADMIN OPTION. A role without ADMIN OPTION is never
    granted (`pg_database_owner`, the owner of `public`, cannot have explicit members, Neon P1-6)."""
    schemas_sql = ", ".join(_lit(schema) for schema in sorted(schemas))
    return [render_transient_set_edges(
        f"{_role_list_sql(sorted(owners))} UNION SELECT pg_catalog.pg_get_userbyid(nspowner) FROM pg_catalog.pg_namespace "
        f"WHERE nspname = ANY (ARRAY[{schemas_sql}]::text[])")]


def _render_owner_lock(tag: str, owner: str, rel: str, mode: str, *, required: bool = False) -> str:
    """Lock `rel` for the rest of the migration: directly when the installer has the owner's privileges (USAGE), else
    as the owner (SET, possibly a transient edge). `required`: refuse instead of going on unlocked."""
    lock = f"LOCK TABLE ONLY {rel} IN {mode};"
    fallback = (f"RAISE EXCEPTION 'MIGRATION_RELATION_LOCK_UNAVAILABLE:%', {_lit(rel)} USING ERRCODE = '42501', "
                f"HINT = 'the installer needs SET or ADMIN OPTION on ' || {_lit(owner)}; ") if required else ""
    return (f"DO ${tag}$ BEGIN IF pg_catalog.pg_has_role(current_user, {_lit(owner)}, 'USAGE') THEN {lock} "
            f"ELSIF pg_catalog.pg_has_role(current_user, {_lit(owner)}, 'SET') THEN "
            f"EXECUTE pg_catalog.format('SET LOCAL ROLE %I', {_lit(owner)}); {lock} RESET ROLE; "
            + (f"ELSE {fallback}" if required else "") + f"END IF; END ${tag}$;")


def _render_unbind_check(tbl: TableSpec, roles: V5RoleRegistry) -> str:
    """No reader ACL, cage policy or cage trigger survives an unbind. W5 (Fable B-07): the table is resolved from the
    catalog (`to_regclass` needs schema USAGE the installer may lack); a dropped table leaves only the schema check."""
    reader = roles.reader_role(tbl.key)
    return f"""
DO $verify_unbind$
DECLARE
  v_rel oid := (SELECT c.oid FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = {_lit(tbl.schema)} AND c.relname = {_lit(tbl.table)});
  v_reader oid := (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = {_lit(reader)});
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
               JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
               JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
              WHERE t.tgrelid = v_rel AND NOT t.tgisinternal
                AND (n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')
                     OR pg_catalog.starts_with(t.tgname, {_lit(roles.prefix + '_')})))
     OR EXISTS (SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid = v_rel
                  AND (p.polname = {_lit(roles.policy_name(tbl.key))} OR v_reader = ANY (p.polroles)))
     OR EXISTS (SELECT 1 FROM pg_catalog.pg_class c, LATERAL pg_catalog.aclexplode(c.relacl) a
                 WHERE c.oid = v_rel AND a.grantee = v_reader)
     OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute c, LATERAL pg_catalog.aclexplode(c.attacl) a
                 WHERE c.attrelid = v_rel AND a.grantee = v_reader)
     OR EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n, LATERAL pg_catalog.aclexplode(n.nspacl) a
                 WHERE n.nspname = {_lit(tbl.schema)} AND a.grantee = v_reader) THEN
    RAISE EXCEPTION 'STALE_OWNER_BINDING:%:%', {_lit(tbl.key)}, {_lit(reader)} USING ERRCODE = '42501';
  END IF;
END $verify_unbind$;
""".strip()


def plan_spec_migration(
    old_spec: CageSpec,
    new_spec: CageSpec,
    *,
    from_rev: int,
    table_info: dict[str, TableCatalogInfo],
    external_roles: bool = False,
    owner_mode: str = "set_role",
    installer_role: str | None = None,
    role_creator: str | None = None,
    allow_loosening: bool = False,
    clamp_overrides: bool = False,
    reason: str = "",
    lock_budget_seconds: int = 30,
    fmt: str = "plain",
) -> MigrationPlan:
    """Compile a forward-only, revision-guarded, non-destructive SQL migration from `old_spec` -> `new_spec`."""
    if from_rev < 1:
        raise MigrationError("from_rev must be >= 1")
    if old_spec.phantom_enabled or new_spec.phantom_enabled:
        raise MigrationError("live migration of [phantom]-enabled cages is not supported in V1; reinstall cleanly instead")
    _check_reason(reason)
    diff = diff_specs(old_spec, new_spec)
    if diff.refused:
        details = "; ".join(f"{c.target}: {c.detail}" for c in diff.refused)
        raise MigrationError(f"migration refused (immutable fields changed): {details}")
    if diff.loosenings:
        if not allow_loosening:
            details = "; ".join(f"{c.target}: {c.detail}" for c in diff.loosenings)
            refusal = MigrationError(f"migration loosens guardrails ({details}); pass --allow-loosening --reason '...' to proceed")
            refusal.witness = _advisory_witness(old_spec, new_spec, table_info)  # shown to the reviewer; the refusal stands
            raise refusal
        if not reason or not reason.strip():
            raise MigrationError("--allow-loosening requires a non-empty --reason")
    if allow_loosening and (diff.added_pools or diff.added_tables or diff.added_verbs or diff.added_readers
                            or role_creator is not None) and (not reason or not reason.strip()):
        raise MigrationError("--allow-loosening requires a non-empty --reason (including when resurrecting retired objects "
                             "or re-pinning role_creator)")

    to_rev = from_rev + 1
    comp = compile_spec(
        new_spec,
        table_info=table_info,
        external_roles=external_roles,
        owner_mode=owner_mode,
        installer_role=installer_role,
        role_creator=role_creator,
        spec_rev=to_rev,
    )
    old_roles = V5RoleRegistry.from_spec(old_spec)
    new_roles = comp.roles
    ckey = comp.coord_key
    enroll_delegation = new_spec.delegation_enabled and not old_spec.delegation_enabled
    enroll_journal = new_spec.journal_binding if old_spec.journal_binding is None else None
    # The compiler renders the 4 v0.4 shims iff compat_v04 AND an 'orders' binding (Neon P1-5).
    drop_compat = (old_spec.compat_v04 and "orders" in old_spec.tables) and not (
        new_spec.compat_v04 and "orders" in new_spec.tables)

    # Build SQL statements for new roles (if any new bound table was added)
    added_reader_roles = [new_roles.reader_role(t) for t in diff.added_tables]
    new_roles_sql_lines: list[str] = []
    if added_reader_roles:
        new_roles_sql_lines.append(f"-- pgcage {PGCAGE_VERSION} · migration rev {from_rev}->{to_rev} new reader roles")
        new_roles_sql_lines.extend([_ISOLATION_GUARD, "SET LOCAL createrole_self_grant = '';"])
        for rr in added_reader_roles:
            new_roles_sql_lines.append(
                f"CREATE ROLE {_q(rr)} NOLOGIN NOINHERIT NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOSUPERUSER;"
            )
            if installer_role:
                new_roles_sql_lines.append(
                    f"GRANT {_q(rr)} TO {_q(installer_role)} WITH INHERIT FALSE, SET FALSE, ADMIN TRUE;"
                )
    new_roles_sql = _wrap_migration_format("\n".join(new_roles_sql_lines), fmt="plain", title="new reader roles") if new_roles_sql_lines else ""

    # Owner grants / revokes for added tables, unbound tables, or tables with added/removed columns (Sol S05 / Neon B3)
    changed_grant_tables: set[str] = set(diff.added_tables)
    removed_cols_by_table: dict[str, list[str]] = {}
    for tkey in sorted(set(old_spec.tables) & set(new_spec.tables)):
        ot, nt = old_spec.tables[tkey], new_spec.tables[tkey]
        old_all_cols = set(ot.columns) | set(ot.key_columns) | ({ot.tenant_column} if ot.tenant_column else set())
        new_all_cols = set(nt.columns) | set(nt.key_columns) | ({nt.tenant_column} if nt.tenant_column else set())
        if new_all_cols - old_all_cols:
            changed_grant_tables.add(tkey)
        rem_cols = sorted(old_all_cols - new_all_cols)
        if rem_cols:
            removed_cols_by_table[tkey] = rem_cols
    owners_needing_sql: set[str] = set()
    for tkey in changed_grant_tables | set(removed_cols_by_table):
        owners_needing_sql.add(new_spec.tables[tkey].owner)
    for tkey in diff.removed_tables:
        owners_needing_sql.add(old_spec.tables[tkey].owner)
    new_owner_grants: dict[str, str] = {}
    for own in sorted(owners_needing_sql):
        og_lines = [
            f"-- pgcage {PGCAGE_VERSION} · migration rev {from_rev}->{to_rev} owner grants/revokes for {own}",
            "SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);",
        ]
        for tkey in sorted(changed_grant_tables):
            tbl = new_spec.tables[tkey]
            if tbl.owner != own:
                continue
            rr = new_roles.reader_role(tbl.key)
            all_cols = sorted(
                set(tbl.columns.keys()) | set(tbl.key_columns) | ({tbl.tenant_column} if tbl.tenant_column else set())
            )
            cols_sql = ", ".join(_q(c) for c in all_cols)
            og_lines.append(f"GRANT USAGE ON SCHEMA {_q(tbl.schema)} TO {_q(rr)};")
            og_lines.append(f"GRANT SELECT ({cols_sql}) ON {_q(tbl.schema)}.{_q(tbl.table)} TO {_q(rr)};")
            pol_name = new_roles.policy_name(tbl.key)
            og_lines.extend([
                f"DO $og_{tbl.key}$",
                "BEGIN",
                f"  IF (SELECT c.relrowsecurity FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                f"WHERE n.nspname = {_lit(tbl.schema)} AND c.relname = {_lit(tbl.table)}) THEN",
                f"    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid = p.polrelid "
                f"JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                f"WHERE n.nspname = {_lit(tbl.schema)} AND c.relname = {_lit(tbl.table)} AND p.polname = {_lit(pol_name)}) THEN",
                f"      EXECUTE {_lit(f'CREATE POLICY {_q(pol_name)} ON {_q(tbl.schema)}.{_q(tbl.table)} AS PERMISSIVE FOR SELECT TO {_q(rr)} USING (true)')};",
                "    END IF;",
                "  END IF;",
                f"END $og_{tbl.key}$;",
            ])
        for tkey, rem_cols in sorted(removed_cols_by_table.items()):
            tbl = new_spec.tables[tkey]
            if tbl.owner != own:
                continue
            rr = new_roles.reader_role(tbl.key)
            rem_sql = ", ".join(_q(c) for c in rem_cols)
            og_lines.append(f"REVOKE SELECT ({rem_sql}) ON {_q(tbl.schema)}.{_q(tbl.table)} FROM {_q(rr)};")
        for tkey in diff.removed_tables:
            otbl = old_spec.tables[tkey]
            if otbl.owner != own:
                continue
            orr = old_roles.reader_role(otbl.key)
            og_lines.append(render_reader_table_cleanup(otbl.schema, otbl.table, orr, old_roles.policy_name(otbl.key)))
        new_owner_grants[own] = "\n".join(og_lines) + "\n"

    # W9R6-B-Sol #3 / Neon #2: every owner whose relation the cutover locks ($mig_tc_lock$, $mig_journal_lock$) gets a
    # transient SET edge when the installer holds only ADMIN OPTION, not just the owners this revision re-grants.
    set_owners = set(new_owner_grants) | {t.owner for t in new_spec.tables.values()} if owner_mode == "set_role" else set()
    set_schemas: set[str] = set()
    if new_spec.journal_binding is not None:
        set_owners.add(new_spec.journal_binding[1].owner)
    if enroll_journal:
        set_schemas.add(enroll_journal[1].schema)

    # Assemble single atomic migration body
    s: list[str] = [
        f"-- pgcage {PGCAGE_VERSION} · forward-only migration rev {from_rev} -> {to_rev}",
        f"-- old_spec_sha256={old_spec.spec_sha256}",
        f"-- new_spec_sha256={new_spec.spec_sha256} · compiled_sha256={comp.compiled_sha256}",
        _ISOLATION_GUARD,
        "SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);",
        "SELECT pg_catalog.set_config('createrole_self_grant', '', true);",
        "SELECT pg_catalog.set_config('lock_timeout', '5s', true);",
        "SELECT pg_catalog.set_config('standard_conforming_strings', 'on', true);",
        "",
        *_render_trylock_block(new_roles.owner, ckey, lock_budget_seconds, create_missing=True),
        _DURABILITY_FLOOR,
        "",
    ]
    if set_owners or set_schemas:
        s.extend(_render_owner_set_edges(set_owners, set_schemas))

    # If createrole mode and new tables were added, create new reader roles (only if not already created by prior bind!)
    if added_reader_roles and not external_roles:
        for idx, rr in enumerate(added_reader_roles):
            s.append(
                f"DO $cr_{idx}$ BEGIN "
                f"IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {_lit(rr)}) THEN "
                f"CREATE ROLE {_q(rr)} NOLOGIN NOINHERIT NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOSUPERUSER; "
                f"END IF; END $cr_{idx}$;"
            )
        s.append("")

    # Added reader roles (external, or managed ones that already existed: Sol B1) must be pristine BEFORE temporary SET TRUE
    # elevation, owner grants or reader-owned routines (Sol R2 / P4-B1 / X3-B).
    if added_reader_roles:
        rr_arr = "ARRAY[" + ", ".join(_lit(r) for r in added_reader_roles) + "]::text[]"
        rc_clause = (
            f" AND NOT (mem.rolname = {_lit(role_creator)} AND mem.rolcreaterole AND m.admin_option)"
            if role_creator else ""
        )
        s.extend([
            "DO $ext_new_roles$",
            "DECLARE v_r text; v_dep integer;",
            "BEGIN",
            f"  FOREACH v_r IN ARRAY {rr_arr} LOOP",
            "    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_r AND NOT rolcanlogin "
            "AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolbypassrls AND NOT rolinherit AND NOT rolreplication) THEN",
            "      RAISE EXCEPTION 'EXTERNAL_ROLE_INVALID:%', v_r USING ERRCODE = '42704';",
            "    END IF;",
            "    IF EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid = m.member WHERE r.rolname = v_r) THEN",
            "      RAISE EXCEPTION 'EXTERNAL_ROLE_OUTBOUND_MEMBERSHIP:%', v_r USING ERRCODE = '55000';",
            "    END IF;",
            "    IF EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid = m.roleid "
            "JOIN pg_catalog.pg_roles mem ON mem.oid = m.member WHERE r.rolname = v_r "
            f"AND (m.inherit_option OR m.set_option OR (mem.rolname <> current_user AND NOT mem.rolsuper{rc_clause}))) THEN",
            "      RAISE EXCEPTION 'EXTERNAL_ROLE_INBOUND_MEMBERSHIP:%', v_r USING ERRCODE = '55000';",
            "    END IF;",
        ])
        if owner_mode == "set_role":
            s.extend([
                "    SELECT count(*) INTO v_dep FROM pg_catalog.pg_shdepend sd JOIN pg_catalog.pg_roles r ON r.oid = sd.refobjid "
                "WHERE sd.refclassid = 'pg_catalog.pg_authid'::regclass AND r.rolname = v_r;",
                "    IF v_dep > 0 THEN",
                "      RAISE EXCEPTION 'EXTERNAL_ROLE_NOT_PRISTINE:%:%', v_r, v_dep USING ERRCODE = '55000';",
                "    END IF;",
            ])
        else:
            s.extend([
                "    SELECT count(*) INTO v_dep FROM pg_catalog.pg_shdepend sd JOIN pg_catalog.pg_roles r ON r.oid = sd.refobjid "
                "WHERE sd.refclassid = 'pg_catalog.pg_authid'::regclass AND r.rolname = v_r "
                "AND sd.dbid <> (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database());",
                "    IF v_dep > 0 THEN",
                "      RAISE EXCEPTION 'EXTERNAL_ROLE_CROSS_DB_DEPS:%:%', v_r, v_dep USING ERRCODE = '55000';",
                "    END IF;",
            ])
        s.extend([
            "  END LOOP;",
            "END $ext_new_roles$;",
            "",
        ])
        if owner_mode == "external":
            s.extend(["DO $ext_new_readers$", "DECLARE v_db oid; v_rel oid; v_nsp oid; v_bad text;", "BEGIN",
                      *render_external_reader_preflight(new_spec, new_roles, diff.added_tables),
                      "END $ext_new_readers$;"])

    # Transient SET edges on all definers (old + new)
    all_definers = tuple(dict.fromkeys((*old_roles.definers, *new_roles.definers)))
    all_reader_roles = tuple(dict.fromkeys((*old_roles.reader_roles, *new_roles.reader_roles)))
    s.append(render_transient_set_edges(_role_list_sql(all_definers)))

    # Guard block as _owner: verify exact rev + old_spec_sha256 + active reservations + anti-laundering (Opus B4 / Sol B11)
    s.append(f"SET LOCAL ROLE {_q(new_roles.owner)};")
    s.extend([
        "DO $mig_guard$",
        "DECLARE v_rev integer; v_sha text; v_cnt bigint;",
        "BEGIN",
        "  SELECT r.rev, pg_catalog.encode(r.spec_sha256, 'hex') INTO v_rev, v_sha",
        "    FROM pgcage.spec_revisions r ORDER BY r.rev DESC LIMIT 1;",
        f"  IF v_rev IS DISTINCT FROM {from_rev} OR v_sha IS DISTINCT FROM {_lit(old_spec.spec_sha256)} THEN",
        f"    RAISE EXCEPTION 'SPEC_REVISION_MISMATCH:expected_rev=%:got_rev=%', {from_rev}, v_rev USING ERRCODE = '55000';",
        "  END IF;",
        f"  IF NOT EXISTS (SELECT 1 FROM pgcage.install_meta m WHERE m.owner_mode = {_lit(owner_mode)} "
        f"AND m.roles_managed = {_lit(not external_roles)}) THEN",
        "    RAISE EXCEPTION 'INSTALL_POSTURE_MISMATCH' USING ERRCODE = '55000',",
        "      HINT = 'plan with the --owner-mode and --external-roles the cage was installed with (pgcage.install_meta)';",
        "  END IF;",
    ])
    for tkey in sorted(set(old_spec.tables) & set(new_spec.tables)):
        # W5 (Fable B-01): subject keys carry a width tag (i4 vs i8); a retyped key column would orphan every hold and
        # reservation keyed under the old tag, so a kept binding's key types are immutable.
        kt_list = [table_info[tkey].col_types[c] for c in new_spec.tables[tkey].key_columns]
        s.extend([
            f"  IF EXISTS (SELECT 1 FROM pgcage.bound_tables WHERE table_key = {_lit(tkey)} "
            f"AND key_types IS DISTINCT FROM {_lit(kt_list)}::text[]) THEN",
            f"    RAISE EXCEPTION 'IMMUTABLE_BINDING_KEY_TYPE:%', {_lit(tkey)} USING ERRCODE = '55000';",
            "  END IF;",
        ])
    if role_creator is not None and not allow_loosening:
        # W5 (Fable B-10): pinning or swapping the role_creator trust root is a loosening.
        s.extend([
            f"  IF EXISTS (SELECT 1 FROM pgcage.install_meta m WHERE m.role_creator IS DISTINCT FROM {_lit(role_creator)}) THEN",
            "    RAISE EXCEPTION 'LOOSENING_LAUNDERING_REFUSED:role_creator (pinning or changing the role_creator trust root "
            "requires --allow-loosening --reason)' USING ERRCODE = '55000';",
            "  END IF;",
        ])
    for tkey in diff.removed_tables:
        s.extend([
            f"  SELECT count(*) INTO v_cnt FROM pgcage.actions a WHERE a.binding = {_lit(tkey)} "
            f"AND (a.status IN ('AWAITING_APPROVAL','APPROVED','CLAIMED','RECONCILE_REQUIRED','ACTIVE') "
            f"OR (a.status = 'EXECUTED' AND NOT a.projection_confirmed));",
            "  IF v_cnt > 0 THEN",
            f"    RAISE EXCEPTION 'CANNOT_UNBIND_ACTIVE_ACTIONS:%:%', {_lit(tkey)}, v_cnt USING ERRCODE = '55000';",
            "  END IF;",
        ])
    # Anti-laundering & immutable-resurrection checks (Opus B4 / Sol B11):
    # Re-adding ANY previously retired pool/table/verb/reader is a LOOSENING resurrection (requires --allow-loosening)
    # AND MUST preserve every immutable identity column or fail closed!
    for pname in diff.added_pools:
        np = new_spec.pools[pname]
        if not allow_loosening:
            s.extend([
                f"  IF EXISTS (SELECT 1 FROM pgcage.pools WHERE pool = {_lit(pname)} AND retired_rev IS NOT NULL) THEN",
                f"    RAISE EXCEPTION 'LOOSENING_LAUNDERING_REFUSED:pool:% (resurrecting retired pool requires --allow-loosening --reason)', {_lit(pname)} USING ERRCODE = '55000';",
                "  END IF;",
            ])
        s.extend([
            f"  IF EXISTS (SELECT 1 FROM pgcage.pools WHERE pool = {_lit(pname)} AND (kind IS DISTINCT FROM {_lit(np.kind)} OR unit IS DISTINCT FROM {_lit(np.unit)})) THEN",
            f"    RAISE EXCEPTION 'IMMUTABLE_RESURRECTION_REFUSED:pool:%', {_lit(pname)} USING ERRCODE = '55000';",
            "  END IF;",
        ])
    for tkey in diff.added_tables:
        nt = new_spec.tables[tkey]
        kt_list = [table_info[tkey].col_types[c] for c in nt.key_columns]
        if not allow_loosening:
            s.extend([
                f"  IF EXISTS (SELECT 1 FROM pgcage.bound_tables WHERE table_key = {_lit(tkey)} AND unbound_rev IS NOT NULL) THEN",
                f"    RAISE EXCEPTION 'LOOSENING_LAUNDERING_REFUSED:table:% (rebinding retired table requires --allow-loosening --reason)', {_lit(tkey)} USING ERRCODE = '55000';",
                "  END IF;",
            ])
        s.extend([
            f"  IF EXISTS (SELECT 1 FROM pgcage.bound_tables WHERE table_key = {_lit(tkey)} AND ("
            f"schema_name IS DISTINCT FROM {_lit(nt.schema)} OR table_name IS DISTINCT FROM {_lit(nt.table)} "
            f"OR owner_role IS DISTINCT FROM {_lit(nt.owner)} OR reader_role IS DISTINCT FROM {_lit(new_roles.reader_role(tkey))} "
            f"OR tenant_column IS DISTINCT FROM {_lit(nt.tenant_column)} OR key_columns IS DISTINCT FROM {_lit(list(nt.key_columns))}::text[] "
            f"OR key_types IS DISTINCT FROM {_lit(kt_list)}::text[] OR owner_grant_mode IS DISTINCT FROM {_lit(owner_mode)})) THEN",
            f"    RAISE EXCEPTION 'IMMUTABLE_RESURRECTION_REFUSED:table:%', {_lit(tkey)} USING ERRCODE = '55000';",
            "  END IF;",
        ])
    for vname in diff.added_verbs:
        nv = new_spec.verbs[vname]
        if not allow_loosening:
            s.extend([
                f"  IF EXISTS (SELECT 1 FROM pgcage.verbs WHERE verb = {_lit(vname)} AND retired_rev IS NOT NULL) THEN",
                f"    RAISE EXCEPTION 'LOOSENING_LAUNDERING_REFUSED:verb:% (resurrecting retired verb requires --allow-loosening --reason)', {_lit(vname)} USING ERRCODE = '55000';",
                "  END IF;",
            ])
        s.extend([
            f"  IF EXISTS (SELECT 1 FROM pgcage.verbs WHERE verb = {_lit(vname)} AND ("
            f"kind IS DISTINCT FROM {_lit(nv.kind)} OR pool IS DISTINCT FROM {_lit(nv.pool)} "
            f"OR table_key IS DISTINCT FROM {_lit(nv.table_key)} OR balance_id IS DISTINCT FROM {_lit(nv.balance_id)} "
            f"OR subject_mode IS DISTINCT FROM {_lit(nv.subject_mode)} OR subject_arg IS DISTINCT FROM {_lit(nv.subject_arg)} "
            f"OR amount_arg IS DISTINCT FROM {_lit(nv.amount_arg)})) THEN",
            f"    RAISE EXCEPTION 'IMMUTABLE_RESURRECTION_REFUSED:verb:%', {_lit(vname)} USING ERRCODE = '55000';",
            "  END IF;",
        ])
    for rname in diff.added_readers:
        nr = new_spec.all_readers[rname]
        if not allow_loosening:
            s.extend([
                f"  IF EXISTS (SELECT 1 FROM pgcage.readers WHERE reader = {_lit(rname)} AND retired_rev IS NOT NULL) THEN",
                f"    RAISE EXCEPTION 'LOOSENING_LAUNDERING_REFUSED:reader:% (resurrecting retired reader requires --allow-loosening --reason)', {_lit(rname)} USING ERRCODE = '55000';",
                "  END IF;",
            ])
        s.extend([
            f"  IF EXISTS (SELECT 1 FROM pgcage.readers WHERE reader = {_lit(rname)} AND ("
            f"table_key IS DISTINCT FROM {_lit(nr.table_key)} OR mode IS DISTINCT FROM {_lit(nr.mode)})) THEN",
            f"    RAISE EXCEPTION 'IMMUTABLE_RESURRECTION_REFUSED:reader:%', {_lit(rname)} USING ERRCODE = '55000';",
            "  END IF;",
        ])
    s.append("END $mig_guard$;")
    # The installer's managed-cloud preflights for what this migration binds or enrolls (Fable B-04).
    s.extend(["DO $mig_preflight$", "DECLARE v_bad text;", "BEGIN",
              *render_managed_cloud_preflights(new_spec, new_roles, diff.added_tables, diff.added_projectors),
              "END $mig_preflight$;"])
    s.extend(_render_override_cutover(old_spec, new_spec, clamp=clamp_overrides, revision=to_rev, reason=reason))
    # W5 (Neon B-07): the sweeper transitions the tightenings below log exist before they run (pre-P3-5 cages).
    for k, f_st, t_st, ak in TRANSITIONS_V5:
        s.append(
            f"INSERT INTO pgcage.transitions (kind, from_status, to_status, actor_kind) "
            f"VALUES ({_lit(k)}, {_lit(f_st)}, {_lit(t_st)}, {_lit(ak)}) ON CONFLICT (kind, from_status, to_status) DO NOTHING;"
        )
    deleg = new_spec.delegation_enabled
    if enroll_delegation:
        s.extend(_render_delegation_enrollment(new_spec, new_roles))
    elif deleg:
        assert old_spec.delegation is not None and new_spec.delegation is not None
        # W5 (Fable B-02): a released v0.7.0 cage predates `pinned_binding` and the 9-argument `_deleg_admit`.
        s.append("ALTER TABLE pgcage.grants ADD COLUMN IF NOT EXISTS pinned_binding text COLLATE \"C\", "
                 f"DROP CONSTRAINT IF EXISTS grants_pinned_binding_check, ADD {_PINNED_BINDING_CHECK};")
        s.append("DROP FUNCTION IF EXISTS pgcage._deleg_admit(bytea,text,text,text,text,bytea,bigint,timestamp with time zone);")
        depth = new_spec.delegation.max_depth
        if depth < old_spec.delegation.max_depth:
            # Minting and child issuance enforce the new depth in compiler output; deeper grants are revoked.
            s.append(_render_grant_tightening(
                "tighten_delegation_depth", f"g.delegation_depth > {depth}",
                f"pg_catalog.jsonb_build_object('delegation_depth', g.delegation_depth, 'max_depth', {depth})", to_rev, reason,
                delegation=True))
    for flag, tightened, predicate in _FLAG_TIGHTENINGS:
        if getattr(old_spec, flag) != tightened and getattr(new_spec, flag) == tightened:
            s.append(_render_grant_tightening(
                f"tighten_{flag}", predicate.format(agent=_lit(new_roles.agent_issuer)),
                f"pg_catalog.jsonb_build_object('flag', {_lit(flag)})", to_rev, reason, delegation=deleg))
    if enroll_journal:
        s.append("RESET ROLE;")
        s.extend(_render_journal_enrollment(*enroll_journal, new_spec, new_roles))
        s.append(f"SET LOCAL ROLE {_q(new_roles.owner)};")
    elif new_spec.journal_binding is not None:
        s.append(render_journal_separation_check(new_spec.journal_binding[1], journal_forbidden_schema_owners(new_spec)))
    s.extend(_render_claim_cursors(new_spec))

    # Policy table upserts & retirements (NEVER DELETE from pools/bound_tables/verbs/readers!)
    for pname, p in sorted(new_spec.pools.items()):
        s.append(
            f"INSERT INTO pgcage.pools (pool, kind, unit, window_seconds, cap_units, cap_count, created_rev, retired_rev) "
            f"VALUES ({_lit(pname)}, {_lit(p.kind)}, {_lit(p.unit)}, {_lit(p.window_seconds)}, {p.cap_units}, {p.cap_count}, {to_rev}, NULL) "
            f"ON CONFLICT (pool) DO UPDATE SET window_seconds = EXCLUDED.window_seconds, cap_units = EXCLUDED.cap_units, "
            f"cap_count = EXCLUDED.cap_count, retired_rev = NULL;"
        )
    for pname in diff.removed_pools:
        s.append(f"UPDATE pgcage.pools SET retired_rev = {to_rev} WHERE pool = {_lit(pname)} AND retired_rev IS NULL;")

    # W6 (Opus B-2, Neon B-06): retire removed bindings (and a pre-W5 all-rows UNIQUE) BEFORE binding new keys, so one
    # migration can rebind the same physical table under a new key.
    s.append("ALTER TABLE pgcage.bound_tables DROP CONSTRAINT IF EXISTS bound_tables_schema_name_table_name_key;")
    for tkey in diff.removed_tables:
        s.append(f"UPDATE pgcage.bound_tables SET unbound_rev = {to_rev} WHERE table_key = {_lit(tkey)} AND unbound_rev IS NULL;")
    for tkey, tbl in sorted(new_spec.tables.items()):
        kt_list = [table_info[tkey].col_types[c] for c in tbl.key_columns]
        s.append(
            f"INSERT INTO pgcage.bound_tables (table_key, schema_name, table_name, owner_role, reader_role, "
            f"tenant_column, key_columns, key_types, contract_columns, owner_grant_mode, bound_rev, unbound_rev) "
            f"VALUES ({_lit(tkey)}, {_lit(tbl.schema)}, {_lit(tbl.table)}, {_lit(tbl.owner)}, {_lit(new_roles.reader_role(tkey))}, "
            f"{_lit(tbl.tenant_column)}, {_lit(list(tbl.key_columns))}::text[], {_lit(kt_list)}::text[], "
            f"{_lit(json.dumps(dict(sorted(tbl.columns.items())), sort_keys=True))}::jsonb, {_lit(owner_mode)}, {to_rev}, NULL) "
            f"ON CONFLICT (table_key) DO UPDATE SET contract_columns = EXCLUDED.contract_columns, unbound_rev = NULL;"
        )

    for vname, v in sorted(new_spec.verbs.items()):
        s.append(
            f"INSERT INTO pgcage.verbs (verb, kind, pool, table_key, balance_id, subject_mode, subject_arg, amount_arg, "
            f"auto_mode, auto_max_units, max_single_units, max_attempts, ttl_seconds, requires_projection, created_rev, retired_rev) "
            f"VALUES ({_lit(vname)}, {_lit(v.kind)}, {_lit(v.pool)}, {_lit(v.table_key)}, {_lit(v.balance_id)}, "
            f"{_lit(v.subject_mode)}, {_lit(v.subject_arg)}, {_lit(v.amount_arg)}, {_lit(v.approval_mode)}, "
            f"{v.auto_max}, {v.max_single}, {v.max_attempts}, {v.ttl_seconds}, {_lit(v.requires_projection)}, {to_rev}, NULL) "
            f"ON CONFLICT (verb) DO UPDATE SET auto_mode = EXCLUDED.auto_mode, auto_max_units = EXCLUDED.auto_max_units, "
            f"max_single_units = EXCLUDED.max_single_units, max_attempts = EXCLUDED.max_attempts, "
            f"ttl_seconds = EXCLUDED.ttl_seconds, requires_projection = EXCLUDED.requires_projection, retired_rev = NULL;"
        )
    for vname in diff.removed_verbs:
        s.append(f"UPDATE pgcage.verbs SET retired_rev = {to_rev} WHERE verb = {_lit(vname)} AND retired_rev IS NULL;")

    # Sol N02 + R3 + Opus NF-5: atomically settle any APPROVED/AWAITING_APPROVAL rows stranded by tightened max_attempts or retired verbs!
    lowered_attempts_verbs = [
        (vname, new_spec.verbs[vname].max_attempts)
        for vname in sorted(set(old_spec.verbs) & set(new_spec.verbs))
        if new_spec.verbs[vname].max_attempts < old_spec.verbs[vname].max_attempts
    ]
    if lowered_attempts_verbs or diff.removed_verbs:
        s.extend([
            "DO $settle_stranded$",
            "DECLARE v_a pgcage.actions; v_to text; v_has_rcpt boolean; v_seq integer;",
            "BEGIN",
            "  FOR v_a IN",
            "    SELECT a.* FROM ONLY pgcage.actions a",
            "      JOIN ONLY pgcage.verbs v ON v.verb = a.verb",
            "     WHERE (a.status = 'APPROVED' AND (a.attempts >= v.max_attempts OR v.retired_rev IS NOT NULL))",
            "        OR (a.status = 'AWAITING_APPROVAL' AND v.retired_rev IS NOT NULL)",
            "     ORDER BY a.id FOR UPDATE OF a",
            "  LOOP",
            "    v_has_rcpt := EXISTS (SELECT 1 FROM ONLY pgcage.projection_receipts pr WHERE pr.action_uid = v_a.action_uid);",
            "    v_to := CASE WHEN v_a.dispatch_uncertain OR v_has_rcpt THEN 'RECONCILE_REQUIRED' ELSE 'FAILED' END;",
            "    SELECT COALESCE(max(seq), 0) + 1 INTO v_seq FROM ONLY pgcage.action_events WHERE action_id = v_a.id;",
            "    INSERT INTO pgcage.action_events (action_id, seq, from_status, to_status, actor, detail)",
            "    VALUES (v_a.id, v_seq, v_a.status, v_to, session_user::pg_catalog.text,",
            f"            pg_catalog.jsonb_build_object('reason', 'migration_rev_{to_rev}_stranded_settle'));",
            "    UPDATE ONLY pgcage.actions SET status = v_to, dispatch_uncertain = (v_a.dispatch_uncertain OR v_has_rcpt),",
            "           updated_at = pg_catalog.clock_timestamp() WHERE id = v_a.id;",
            "  END LOOP;",
            "END $settle_stranded$;",
        ])

    # Sync verb_blocks (holds)
    s.append("DELETE FROM pgcage.verb_blocks;")
    for vname, v in sorted(new_spec.verbs.items()):
        for hb in sorted(v.blocked_by):
            s.append(f"INSERT INTO pgcage.verb_blocks (verb, hold_verb) VALUES ({_lit(vname)}, {_lit(hb)});")

    # Readers
    for rname, r in sorted(new_spec.all_readers.items()):
        s.append(
            f"INSERT INTO pgcage.readers (reader, table_key, mode, max_limit, created_rev, retired_rev) "
            f"VALUES ({_lit(rname)}, {_lit(r.table_key)}, {_lit(r.mode)}, {r.max_limit}, {to_rev}, NULL) "
            f"ON CONFLICT (reader) DO UPDATE SET max_limit = EXCLUDED.max_limit, retired_rev = NULL;"
        )
    for rname in diff.removed_readers:
        s.append(f"UPDATE pgcage.readers SET retired_rev = {to_rev} WHERE reader = {_lit(rname)} AND retired_rev IS NULL;")

    # Projectors
    s.append("DELETE FROM pgcage.projectors;")
    for prole, pspec in sorted(new_spec.projectors.items()):
        for bk in pspec.bindings:
            s.append(f"INSERT INTO pgcage.projectors (role_name, binding) VALUES ({_lit(prole)}, {_lit(bk)});")
    for prole in diff.added_projectors:
        s.append(f"GRANT USAGE ON SCHEMA pgcage_api TO {_q(prole)};")
    for prole in diff.removed_projectors:
        s.append(f"REVOKE USAGE ON SCHEMA pgcage_api FROM {_q(prole)};")

    # Update install_meta mutable policy flags & append spec_revisions
    s.append(
        f"UPDATE pgcage.install_meta SET pgcage_version = {_lit(PGCAGE_VERSION)}, "
        f"compat_v04 = {_lit(new_spec.compat_v04)}, "
        f"allow_global_approver = {_lit(new_spec.allow_global_approver)}, "
        f"require_on_behalf_of = {_lit(new_spec.require_on_behalf_of)};"
    )
    summary_obj = {
        "op": "migrate",
        "from_rev": from_rev,
        "to_rev": to_rev,
        "severity": diff.max_severity,
        "reason": reason,
        "changes": [{"category": c.category, "target": c.target, "detail": c.detail} for c in diff.changes],
    }
    s.append(
        f"INSERT INTO pgcage.spec_revisions (rev, spec_sha256, compiled_sha256, engine_version, spec, plan_summary, applied_by) "
        f"VALUES ({to_rev}, pg_catalog.decode({_lit(new_spec.spec_sha256)}, 'hex'), "
        f"pg_catalog.decode({_lit(comp.compiled_sha256)}, 'hex'), {_lit(PGCAGE_VERSION)}, "
        f"{_lit(new_spec.canonical_json())}::jsonb, {_lit(json.dumps(summary_obj, sort_keys=True))}::jsonb, "
        f"session_user::pg_catalog.text);"
    )

    # Reconcile install_meta columns and compiler-owned ledger indexes (P2/P5/X2 C4)
    s.extend([
        "DO $pgcage_meta_cols$\n"
        "DECLARE\n"
        "  v_had_upg boolean;\n"
        "BEGIN\n"
        "  SELECT EXISTS (\n"
        "    SELECT 1 FROM pg_catalog.pg_attribute a\n"
        "     WHERE a.attrelid = 'pgcage.install_meta'::pg_catalog.regclass\n"
        "       AND a.attname = 'upgraded_from_v04' AND NOT a.attisdropped\n"
        "  ) INTO v_had_upg;\n"
        "  ALTER TABLE pgcage.install_meta\n"
        "    ADD COLUMN IF NOT EXISTS upgraded_from_v04 boolean NOT NULL DEFAULT false,\n"
        "    ADD COLUMN IF NOT EXISTS role_creator text,\n"
        "    ADD COLUMN IF NOT EXISTS installation_id uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),\n"
        "    ADD COLUMN IF NOT EXISTS cluster_system_id bigint,\n"
        "    ADD COLUMN IF NOT EXISTS database_oid oid,\n"
        "    ADD COLUMN IF NOT EXISTS database_name text,\n"
        "    ADD COLUMN IF NOT EXISTS timeline_id integer;\n"
        "  IF NOT v_had_upg THEN\n"
        "    IF EXISTS (SELECT 1 FROM ONLY pgcage.spec_revisions WHERE rev = 1 AND plan_summary->>'op' = 'upgrade')\n"
        "       OR EXISTS (SELECT 1 FROM ONLY pgcage.actions WHERE spec_rev = 0 LIMIT 1) THEN\n"
        "      UPDATE ONLY pgcage.install_meta SET upgraded_from_v04 = true;\n"
        "    END IF;\n"
        "  END IF;\n"
        "END $pgcage_meta_cols$;",
        *(
            ["INSERT INTO pgcage.admin_events (op, actor, tenant_id, target, detail) "
             f"SELECT 'set_role_creator', session_user::pg_catalog.text, NULL, {_lit(role_creator)}, "
             f"pg_catalog.jsonb_build_object('previous', m.role_creator, 'migration_rev', {to_rev}, 'reason', {_lit(reason)}) "
             f"FROM ONLY pgcage.install_meta m WHERE m.role_creator IS DISTINCT FROM {_lit(role_creator)};",
             f"UPDATE ONLY pgcage.install_meta SET role_creator = {_lit(role_creator)};"]
            if role_creator is not None
            else []
        ),
        "UPDATE pgcage.install_meta SET "
        "cluster_system_id = COALESCE(cluster_system_id, (SELECT system_identifier FROM pg_catalog.pg_control_system())), "
        "database_oid = COALESCE(database_oid, (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database())), "
        "database_name = COALESCE(database_name, pg_catalog.current_database()), "
        "timeline_id = COALESCE(timeline_id, CASE WHEN pg_catalog.pg_is_in_recovery() THEN (SELECT timeline_id FROM pg_catalog.pg_control_checkpoint()) ELSE ('x' || pg_catalog.substr(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_lsn()), 1, 8))::pg_catalog.bit(32)::pg_catalog.int4 END);",
        "ALTER TABLE pgcage.install_meta "
        "ALTER COLUMN cluster_system_id SET NOT NULL, "
        "ALTER COLUMN database_oid SET NOT NULL, "
        "ALTER COLUMN database_name SET NOT NULL, "
        "ALTER COLUMN timeline_id SET NOT NULL;",
        f"GRANT SELECT (installation_id, cluster_system_id, database_oid, database_name, timeline_id) ON pgcage.install_meta TO {_q(new_roles.ops_fn)};",
        (
            f"GRANT UPDATE (timeline_id) ON pgcage.install_meta TO {_q(new_roles.ops_fn)};"
            if new_spec.failover_policy == "allow_sync_switchover"
            else f"REVOKE UPDATE ON pgcage.install_meta FROM {_q(new_roles.ops_fn)};"
        ),
        f"GRANT SELECT (tenant_id) ON pgcage.grants TO {_q(new_roles.ops_fn)};",
        *_render_ledger_acl_ddl(new_roles, "pgcage.coord_lock", "pgcage.claim_cursors"),
        *_render_widened_index_refresh(),
        *render_ledger_index_ddl(if_not_exists=True, delegation=new_spec.delegation_enabled),
        # W5 (Sol A3): the journal guard moved out of the `_tc_<binding>` namespace.
        *([] if "journal" in new_spec.tables else ["DROP FUNCTION IF EXISTS pgcage._tc_journal();"]),
    ])

    # Grant temporary CREATE on schemas to definers for routine replacement
    s.append(f"GRANT USAGE, CREATE ON SCHEMA pgcage TO {_q(new_roles.writer_fn)}, {_q(new_roles.ops_fn)};")
    s.append(f"GRANT USAGE, CREATE ON SCHEMA pgcage_api TO {_q(new_roles.writer_fn)}, {_q(new_roles.ops_fn)};")
    s.append(f"GRANT USAGE, CREATE ON SCHEMA agent_api TO {_q(new_roles.ops_fn)};")
    if all_reader_roles:
        s.append(f"GRANT USAGE, CREATE ON SCHEMA agent_api TO {', '.join(map(_q, all_reader_roles))};")
    if new_roles.reader_roles:
        rr_idents = ", ".join(_q(r) for r in new_roles.reader_roles)
        # W2 Fork 1: readers keep pgcage USAGE only; agent_api USAGE + CREATE is migration-time only.
        s.append(f"GRANT USAGE ON SCHEMA pgcage TO {rr_idents};")
        s.append(f"GRANT USAGE ON SCHEMA agent_api TO {_q(new_roles.writer_fn)};")
        dec_sigs = (
            "pgcage._args_shape(jsonb,text[],text[])", "pgcage._arg_int(jsonb,text,bigint,bigint)",
            "pgcage._arg_id(jsonb,text,text)", "pgcage._arg_text(jsonb,text,integer)",
            "pgcage._arg_enum(jsonb,text,text[])", "pgcage._arg_bool(jsonb,text)",
            "pgcage._arg_uuid(jsonb,text)", "pgcage._arg_fmt(jsonb,text,text,integer)",
            "pgcage._encode_key_part(text,text)",
        )
        s.append(f"GRANT EXECUTE ON FUNCTION {', '.join(dec_sigs)} TO {rr_idents};")

    # Re-render invariant views, owner kernel & _tc_<binding>
    s.extend(render_v5_invariant_views_sql(new_spec, new_roles))
    kernel_stmts, _ = _render_core_decoders_and_kernel(new_spec, new_roles, ckey)
    s.extend(kernel_stmts)
    s.extend(render_deciding_grant_trigger_sql(replace=True))
    s.extend(render_receipt_durability_trigger_sql(replace=True))
    s.append("REVOKE ALL ON FUNCTION pgcage._norm_tenant(text), pgcage._decode_subject_parts(text), pgcage.queue_metrics_v1(), "
             "pgcage._lock_and_verify_grant_active(bytea), pgcage._check_deciding_grant_at_commit(), "
             "pgcage._check_receipt_durability_at_commit() FROM PUBLIC;")
    s.append(f"GRANT EXECUTE ON FUNCTION pgcage._lock_and_verify_grant_active(bytea) TO {_q(new_roles.ops_fn)};")
    if new_spec.journal_binding:
        s.append("REVOKE ALL ON FUNCTION pgcage._journal_contract_check() FROM PUBLIC;")
        s.append(f"GRANT EXECUTE ON FUNCTION pgcage._journal_contract_check() TO {_q(new_roles.ops_fn)};")
    s.append(f"GRANT EXECUTE ON FUNCTION pgcage._norm_tenant(text) TO {_q(new_roles.writer_fn)}, {_q(new_roles.ops_fn)};")
    s.append(f"GRANT EXECUTE ON FUNCTION pgcage._decode_subject_parts(text) TO {_q(new_roles.ops_fn)};")
    s.append(f"GRANT EXECUTE ON FUNCTION pgcage.queue_metrics_v1() TO {_q(new_roles.auditor)};")
    per_reader_stmts: dict[str, list[str]] = {}
    for tkey in sorted(new_spec.tables.keys()):
        o_st, r_st, _ = _render_binding_routines(new_spec, new_spec.tables[tkey], table_info[tkey], new_roles)
        s.extend(o_st)
        per_reader_stmts[tkey] = r_st
    s.append("RESET ROLE;")

    # Apply or verify owner grants for new/expanded/trimmed tables (P4-F5: include removed_cols_by_table!)
    if owner_mode == "set_role" and new_owner_grants:
        for own, og_sql in sorted(new_owner_grants.items()):
            s.append(f"SET LOCAL ROLE {_q(own)};")
            s.append(og_sql.strip())
            s.append("RESET ROLE;")
        # A schema and its table can have different owners. Apply schema ACLs as the schema owner.
        schema_grants = [
            (new_spec.tables[key].schema, "GRANT", "TO", new_roles.reader_role(key))
            for key in sorted(changed_grant_tables)
        ] + [
            (old_spec.tables[key].schema, "REVOKE", "FROM", old_roles.reader_role(key))
            for key in diff.removed_tables
        ]
        for schema, verb, prep, reader in schema_grants:
            needs_acl_change = (
                f"NOT pg_catalog.has_schema_privilege({_lit(reader)}, {_lit(schema)}, 'USAGE')"
                if verb == "GRANT" else
                "EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n, LATERAL pg_catalog.aclexplode(n.nspacl) a "
                f"WHERE n.nspname = {_lit(schema)} AND a.grantee = {_lit(reader)}::regrole AND a.privilege_type = 'USAGE')"
            )
            stmt = _lit(f"{verb} USAGE ON SCHEMA {_q(schema)} {prep} {_q(reader)}")
            # Issued as the schema owner: directly when the installer inherits it (`pg_database_owner` of `public`,
            # Neon P1-6), else through SET, taking a transient SET edge through ADMIN OPTION when needed.
            s.extend([
                "DO $mig_schema_usage$ DECLARE v_owner text; v_added boolean := false; BEGIN",
                f"  IF {needs_acl_change} THEN",
                "    SELECT pg_catalog.pg_get_userbyid(nspowner) INTO STRICT v_owner FROM pg_catalog.pg_namespace",
                f"     WHERE nspname = {_lit(schema)};",
                "    IF pg_catalog.pg_has_role(current_user, v_owner, 'USAGE') THEN",
                f"      EXECUTE {stmt};",
                "    ELSE",
                "      IF NOT pg_catalog.pg_has_role(current_user, v_owner, 'SET')",
                "         AND pg_catalog.pg_has_role(current_user, v_owner, 'MEMBER WITH ADMIN OPTION') THEN",
                "        EXECUTE pg_catalog.format('GRANT %I TO CURRENT_USER WITH INHERIT FALSE, SET TRUE GRANTED BY CURRENT_USER', v_owner);",
                "        v_added := true;",
                "      END IF;",
                "      EXECUTE pg_catalog.format('SET LOCAL ROLE %I', v_owner);",
                f"      EXECUTE {stmt};",
                "      RESET ROLE;",
                "      IF v_added THEN",
                "        EXECUTE pg_catalog.format('REVOKE %I FROM CURRENT_USER GRANTED BY CURRENT_USER', v_owner);",
                "      END IF;",
                "    END IF;",
                "  END IF;",
                "END $mig_schema_usage$;",
            ])
    elif owner_mode == "external" and (changed_grant_tables or removed_cols_by_table):
        s.append(render_external_owner_grant_check(new_spec, new_roles, changed_grant_tables | set(removed_cols_by_table),
                                                   "ext_og_mig"))
    for tkey in diff.removed_tables:
        s.append(_render_unbind_check(old_spec.tables[tkey], old_roles))

    # Replace per-binding reader routines (W2 Fork 1: `_row_<binding>` now lives in agent_api; drop the old copy)
    for tkey in sorted(new_spec.tables.keys()):
        rrole = new_roles.reader_role(tkey)
        s.append(f"SET LOCAL ROLE {_q(rrole)};")
        s.append(f"DROP FUNCTION IF EXISTS pgcage._row_{tkey}(text,jsonb);")
        s.extend(per_reader_stmts[tkey])
        s.append("RESET ROLE;")

    # Replace public read dispatchers (owner) & compat shims
    disp_owner, disp_writer, _ = _render_public_dispatchers(new_spec, new_roles, ckey, "", table_info=table_info)
    compat_owner, compat_writer, _ = _render_compat_v04_shims(new_spec, new_roles)
    s.append(f"SET LOCAL ROLE {_q(new_roles.owner)};")
    s.extend(disp_owner)
    s.extend(compat_owner)
    exec_agent_sigs = ["agent_api.get_v1(text,text,jsonb)", "agent_api.list_v1(text,text,jsonb)", "agent_api.describe_v1(text)"]
    if new_spec.compat_v04 and "orders" in new_spec.tables:
        exec_agent_sigs.extend(["agent_api.get_order(text,bigint)", "agent_api.list_orders(text,integer)"])
    s.append(f"REVOKE ALL ON FUNCTION {', '.join(exec_agent_sigs)} FROM PUBLIC;")
    s.append(f"GRANT EXECUTE ON FUNCTION {', '.join(exec_agent_sigs)} TO {_q(new_roles.exec)};")
    if new_spec.delegation_enabled:
        deleg_stmts, deleg_digests = _render_delegation_owner_routines(new_spec, table_info, new_roles, ckey)
        s.extend(deleg_stmts)
        for sig in sorted(deleg_digests):
            s.append(f"REVOKE ALL ON FUNCTION {sig} FROM PUBLIC;")
            grantees = comp.routine_meta[sig]["execute_grantees"]
            if grantees:
                s.append(f"GRANT EXECUTE ON FUNCTION {sig} TO {', '.join(map(_q, grantees))};")
        s.extend(render_delegated_grant_trigger_sql(replace=True))
    if drop_compat:
        s.append("DROP FUNCTION IF EXISTS agent_api.get_order(text,bigint);")
        s.append("DROP FUNCTION IF EXISTS agent_api.list_orders(text,integer);")
    s.append("RESET ROLE;")

    # Drop retired reader helpers (now unreferenced by dispatchers!)
    for rname in diff.removed_readers:
        or_ = old_spec.all_readers[rname]
        rr = old_roles.reader_role(or_.table_key)
        s.append(f"SET LOCAL ROLE {_q(rr)};")
        fn = f"agent_api._get_{rname}(text,jsonb)" if or_.mode == "get" else f"agent_api._list_{rname}(text,jsonb)"
        s.append(f"DROP FUNCTION IF EXISTS {fn};")
        s.append("RESET ROLE;")
    for tkey in diff.removed_tables:
        rr = old_roles.reader_role(tkey)
        s.append(f"SET LOCAL ROLE {_q(rr)};")
        s.append(f"DROP FUNCTION IF EXISTS pgcage._row_{tkey}(text,jsonb);")
        s.append(f"DROP FUNCTION IF EXISTS agent_api._row_{tkey}(text,jsonb);")
        s.append("RESET ROLE;")
        s.append(f"SET LOCAL ROLE {_q(new_roles.owner)};")
        s.append(f"DROP FUNCTION IF EXISTS pgcage._tc_{tkey}();")
        s.append(f"DROP FUNCTION IF EXISTS pgcage._decode_subject_{tkey}(text);")
        s.append("RESET ROLE;")

    # Replace writer verb helpers & submit_v1
    s.append(f"SET LOCAL ROLE {_q(new_roles.writer_fn)};")
    for vname in sorted(new_spec.verbs.keys()):
        _, vstmt, _ = _render_verb_helper(new_spec, new_spec.verbs[vname], table_info, new_roles)
        s.append(vstmt)
        s.append(f"REVOKE ALL ON FUNCTION pgcage._v_{vname}(bytea,text,text,text,jsonb,text,jsonb,jsonb) FROM PUBLIC;")
    s.extend(disp_writer)
    s.extend(compat_writer)
    writer_pub_sigs = ["pgcage_api.submit_v1(text,text,text,jsonb)"]
    if new_spec.compat_v04 and "orders" in new_spec.tables:
        writer_pub_sigs.extend([
            "pgcage_api.request_refund(text,text,bigint,bigint,text)",
            "pgcage_api.hold_order(text,text,bigint,text)",
        ])
    s.append(f"REVOKE ALL ON FUNCTION {', '.join(writer_pub_sigs)} FROM PUBLIC;")
    s.append(f"GRANT EXECUTE ON FUNCTION {', '.join(writer_pub_sigs)} TO {_q(new_roles.exec)};")
    for vname in diff.removed_verbs:
        s.append(f"DROP FUNCTION IF EXISTS pgcage._v_{vname}(bytea,text,text,text,jsonb,text,jsonb,jsonb);")
    if drop_compat:
        s.append("DROP FUNCTION IF EXISTS pgcage_api.request_refund(text,text,bigint,bigint,text);")
        s.append("DROP FUNCTION IF EXISTS pgcage_api.hold_order(text,text,bigint,text);")
    s.append("RESET ROLE;")

    # Replace ops routines & update projector / login EXECUTE grants
    ops_stmts, _ = _render_ops_routines(new_spec, table_info, new_roles, ckey)
    s.append(f"SET LOCAL ROLE {_q(new_roles.ops_fn)};")
    s.append("DROP FUNCTION IF EXISTS pgcage_api.decide_v1(text,uuid,text,text);")
    if enroll_delegation:
        s.append(f"DROP FUNCTION {V5_SIG_MINT_AGENT} RESTRICT;")
    s.extend(ops_stmts)
    s.append(
        "REVOKE ALL ON FUNCTION pgcage._check_env_fence(), "
        "pgcage._expire_subject_holds(text,text,text,timestamp with time zone), "
        "pgcage._recheck_verb_row(text,text,text,bigint,bigint), "
        "agent_api.action_status_v1(text,text), "
        "agent_api.action_status_by_uid_v1(text,uuid) FROM PUBLIC;"
    )
    s.append(
        f"GRANT EXECUTE ON FUNCTION pgcage._check_env_fence(), "
        f"pgcage._expire_subject_holds(text,text,text,timestamp with time zone) TO {_q(new_roles.writer_fn)};"
    )
    s.append(
        f"GRANT EXECUTE ON FUNCTION agent_api.action_status_v1(text,text), "
        f"agent_api.action_status_by_uid_v1(text,uuid) TO {_q(new_roles.exec)};"
    )
    s.append(
        "REVOKE ALL ON FUNCTION pgcage_api.projection_tuple_v1(uuid), "
        "pgcage_api.record_projection_v1(uuid,integer,text) FROM PUBLIC;"
    )
    if new_spec.delegation_enabled:
        s.append(f"GRANT EXECUTE ON FUNCTION pgcage._check_env_fence() TO {_q(new_roles.owner)};")
    for login, sigs in new_roles.login_surface(compat_v04=new_spec.compat_v04, delegation=new_spec.delegation_enabled).items():
        if login in (new_roles.exec, new_roles.auditor):
            continue
        sig_list = ", ".join(sorted(sigs))
        s.append(f"REVOKE ALL ON FUNCTION {sig_list} FROM PUBLIC;")
        s.append(f"GRANT EXECUTE ON FUNCTION {sig_list} TO {_q(login)};")
    for prole in diff.removed_projectors:
        s.append(
            f"REVOKE EXECUTE ON FUNCTION pgcage_api.projection_tuple_v1(uuid), "
            f"pgcage_api.record_projection_v1(uuid,integer,text) FROM {_q(prole)};"
        )
    for prole in diff.added_projectors:
        s.append(
            f"GRANT EXECUTE ON FUNCTION pgcage_api.projection_tuple_v1(uuid), "
            f"pgcage_api.record_projection_v1(uuid,integer,text) TO {_q(prole)};"
        )
    s.append("RESET ROLE;")

    # W6 (Sol B-1 / B-2): the revision commits only while the live catalog still matches what was compiled: every
    # active binding's contract (pinned against concurrent DDL by its owner's ACCESS SHARE lock where the installer can
    # act as that owner) and the logins' `[roles.limits]` (managed roles are clamped like a fresh install). W17 AB-4: a
    # projector-exposed table takes SHARE UPDATE EXCLUSIVE (no DML blocked) so the owner-code check below stays true
    # until COMMIT: CREATE TRIGGER / RULE / POLICY / INDEX / STATISTICS and ADD FOREIGN KEY wait for it.
    proj_exposed = set(projector_exposed_tables(new_spec))
    for tkey, tbl in sorted(new_spec.tables.items()):
        if owner_mode == "set_role":
            s.append(_render_owner_lock("mig_tc_lock", tbl.owner, _rel(tbl.schema, tbl.table),
                                        "SHARE UPDATE EXCLUSIVE MODE" if tkey in proj_exposed else "ACCESS SHARE MODE"))
        s.extend([f"SET LOCAL ROLE {_q(new_roles.owner)};",
                  f"DO $mig_tc$ BEGIN IF NOT pgcage._tc_{tkey}() THEN RAISE EXCEPTION 'TARGET_CONTRACT_DRIFT:%', {_lit(tkey)} "
                  "USING ERRCODE = '55000'; END IF; END $mig_tc$;", "RESET ROLE;"])
    if new_spec.tables:
        s.append(render_bound_table_rls_policy_check(new_spec, new_roles, new_spec.tables, "mig_rls_pol"))
    if owner_checks := render_projector_owner_code_check(new_spec):
        s.append("DO $mig_proj_owner$ DECLARE v_rel oid; v_bad text; BEGIN\n" + "\n".join(owner_checks) + "\nEND $mig_proj_owner$;")
    if new_spec.journal_binding is not None:
        # W7 (Neon B-04): the revision commits only while the journal still satisfies the newly compiled contract
        # (e.g. an amount column wide enough for raised caps) and no subscription route around the bijection exists.
        # W8 (Sol B-5) / W9R6-B-Sol #3: pinned first by a journal lock (NOWAIT, like enrollment) that conflicts with every
        # checked journal DDL, CREATE TRIGGER included, so none can commit between this read and the revision's COMMIT.
        jspec = new_spec.journal_binding[1]
        jname = f"{jspec.schema}.{jspec.table}"
        s.extend([_render_owner_lock("mig_journal_lock", jspec.owner, _rel(jspec.schema, jspec.table),
                                     "SHARE ROW EXCLUSIVE MODE NOWAIT", required=True),
                  f"SET LOCAL ROLE {_q(new_roles.owner)};",
                  "DO $mig_journal$ DECLARE v_error text; BEGIN\n"
                  "  IF NOT pgcage._journal_contract_check() THEN\n"
                  f"    RAISE EXCEPTION 'JOURNAL_CONTRACT_DRIFT:%', {_lit(jname)} USING ERRCODE = '55000';\n"
                  "  END IF;\n"
                  f"  SELECT b.code || ':' || b.detail INTO v_error FROM ({journal_subscription_bypass_sql(new_spec.journal_binding[1])}) "
                  "AS b(code, detail) LIMIT 1;\n"
                  "  IF v_error IS NOT NULL THEN\n"
                  "    RAISE EXCEPTION '%', v_error USING ERRCODE = '42501';\n"
                  "  END IF;\nEND $mig_journal$;", "RESET ROLE;"])
    limit_checks = render_role_limit_checks(new_spec, new_roles, "ROLE_LIMIT_DRIFT", clamp=not external_roles)
    if limit_checks:
        s.extend(["DO $mig_role_limits$ DECLARE v_bad text; BEGIN", *limit_checks, "END $mig_role_limits$;"])

    # Finalize: revoke install-time CREATE + retired reader access + all transient SET edges
    s.append(f"SET LOCAL ROLE {_q(new_roles.owner)};")
    s.append(f"REVOKE CREATE ON SCHEMA pgcage, pgcage_api, agent_api FROM {_q(new_roles.writer_fn)}, {_q(new_roles.ops_fn)};")
    if all_reader_roles:
        s.append(f"REVOKE CREATE ON SCHEMA pgcage FROM {', '.join(map(_q, all_reader_roles))};")
        # W2 Fork 1: no reader role keeps agent_api USAGE after finalize (cannot ALTER/GRANT its routines by name).
        s.append(f"REVOKE USAGE, CREATE ON SCHEMA agent_api FROM {', '.join(map(_q, all_reader_roles))};")
    if not new_roles.reader_roles:
        s.append(f"REVOKE USAGE ON SCHEMA agent_api FROM {_q(new_roles.writer_fn)};")
    for tkey in diff.removed_tables:
        old_rr = old_roles.reader_role(tkey)
        dec_sigs_rev = (
            "pgcage._args_shape(jsonb,text[],text[])", "pgcage._arg_int(jsonb,text,bigint,bigint)",
            "pgcage._arg_id(jsonb,text,text)", "pgcage._arg_text(jsonb,text,integer)",
            "pgcage._arg_enum(jsonb,text,text[])", "pgcage._arg_bool(jsonb,text)",
            "pgcage._arg_uuid(jsonb,text)", "pgcage._arg_fmt(jsonb,text,text,integer)",
            "pgcage._encode_key_part(text,text)",
        )
        s.append(f"REVOKE EXECUTE ON FUNCTION {', '.join(dec_sigs_rev)} FROM {_q(old_rr)};")
        s.append(f"REVOKE USAGE ON SCHEMA pgcage, agent_api FROM {_q(old_rr)};")
    s.append("RESET ROLE;")
    s.append(render_transient_set_revoke())
    if not external_roles:
        for reader in sorted(set(old_roles.reader_roles) - set(new_roles.reader_roles)):
            s.extend([
                "DO $retire_reader$ BEGIN",
                "  IF EXISTS (SELECT 1 FROM pg_catalog.pg_shdepend d JOIN pg_catalog.pg_roles r ON r.oid = d.refobjid",
                f"            WHERE r.rolname = {_lit(reader)} AND d.refclassid = 'pg_catalog.pg_authid'::regclass",
                "              AND d.deptype = 'o') THEN",
                f"    RAISE EXCEPTION 'RETIRED_READER_OWNS_OBJECTS:%', {_lit(reader)} USING ERRCODE = '2BP01';",
                "  END IF;",
                "END $retire_reader$;",
                # DROP ROLE clears its remaining membership edges and refuses unexpected privilege dependencies.
                f"DROP ROLE {_q(reader)};",
            ])

    sql = _wrap_migration_format("\n".join(s), fmt=fmt, title=f"pgcage rev {from_rev} -> {to_rev}")
    plan_md = _render_plan_md(
        title=f"pgcage Spec Migration Plan (rev {from_rev} -> rev {to_rev})",
        from_rev=from_rev,
        to_rev=to_rev,
        old_sha=old_spec.spec_sha256,
        new_sha=new_spec.spec_sha256,
        comp_sha=comp.compiled_sha256,
        diff=diff,
        reason=reason,
        new_roles=added_reader_roles,
        new_owners=sorted(new_owner_grants.keys()),
    )
    witness = _advisory_witness(old_spec, new_spec, table_info)
    if witness.get("verbs"):
        from .policy_witness import render_witness_markdown

        plan_md += "\n" + render_witness_markdown(witness)
    return MigrationPlan(
        from_rev=from_rev,
        to_rev=to_rev,
        old_spec_sha256=old_spec.spec_sha256,
        new_spec_sha256=new_spec.spec_sha256,
        new_compiled_sha256=comp.compiled_sha256,
        diff=diff,
        sql=sql,
        plan_markdown=plan_md,
        new_roles_sql=new_roles_sql,
        new_owner_grants_sql={
            owner: _wrap_migration_format(f"{_ISOLATION_GUARD}\n{sql}", fmt="plain", title="owner grants")
            for owner, sql in new_owner_grants.items()
        },
        compiled=comp,
        witness=witness,
    )


def _render_identity_tx_preamble(spec: CageSpec, roles: V5RoleRegistry, lock_budget_seconds: int) -> list[str]:
    """Shared `disarm` / `rebind` transaction preamble: pinned settings, the non-queuing coordination trylock and the
    transaction-local durability floor (W7 Sol B-01: an acknowledged disarm must survive a crash), then the owner."""
    return [
        _BEGIN_READ_COMMITTED,
        _ISOLATION_GUARD,
        "SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);",
        "SELECT pg_catalog.set_config('standard_conforming_strings', 'on', true);",
        "SELECT pg_catalog.set_config('lock_timeout', '5s', true);",
        *_render_trylock_block(roles.owner, advisory_lock_key(spec.role_prefix), lock_budget_seconds),
        _DURABILITY_FLOOR,
        f"SET LOCAL ROLE {_q(roles.owner)};",
    ]


def render_disarm_sql(
    spec: CageSpec,
    *,
    reason: str = "clone_disarm",
    lock_budget_seconds: int = 30,
    force_on_live: bool = False,
) -> str:
    """Render atomic clone-sanitization SQL (`pgcage disarm`, P2-#9 / P6-#3 / X2 / X3-F / X5 / Sol #4 / Opus #7).

    Refuses to run on a live matching `(cluster_system_id, database_oid, database_name)` unless
    `force_on_live=True` (required for physical clones such as `pg_basebackup`, RDS snapshots,
    Neon branches, and PITR that preserve cluster/DB identity).
    Revokes all active grants, expires clean unprojected pending/hold actions, quarantines all
    `CLAIMED` and uncertain/receipt-backed `APPROVED` retry work into `RECONCILE_REQUIRED`
    through legal `pgcage.transitions` rows, rotates `installation_id`, and re-anchors
    `install_meta` to the current database/cluster identity in one read-committed transaction.
    """
    _check_reason(reason)
    roles = V5RoleRegistry.from_spec(spec)
    lines: list[str] = [
        f"-- pgcage {PGCAGE_VERSION} · atomic clone disarm (role_prefix={spec.role_prefix!r})",
        *_render_identity_tx_preamble(spec, roles, lock_budget_seconds),
        "DO $pgcage_disarm$",
        "DECLARE",
        "  v_now timestamptz := pg_catalog.clock_timestamp();",
        "  v_a pgcage.actions;",
        "  v_pool_kind text;",
        "  v_has_receipt boolean;",
        "  v_grants_revoked integer := 0;",
        "  v_expired integer := 0;",
        "  v_quarantined integer := 0;",
        "  v_seq integer;",
        "  v_new_inst uuid := pg_catalog.gen_random_uuid();",
        "  v_exp_sys bigint; v_exp_oid oid; v_exp_db text; v_exp_tl integer;",
        "  v_cur_sys bigint; v_cur_oid oid; v_cur_db text; v_cur_tl integer;",
        *(["  v_ph_epoch integer;"] if spec.phantom_enabled else []),
        "BEGIN",
        "  SELECT cluster_system_id, database_oid, database_name, timeline_id INTO STRICT v_exp_sys, v_exp_oid, v_exp_db, v_exp_tl FROM ONLY pgcage.install_meta;",
        "  SELECT system_identifier INTO v_cur_sys FROM pg_catalog.pg_control_system();",
        "  SELECT oid INTO v_cur_oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database();",
        "  v_cur_db := pg_catalog.current_database();",
        "  SELECT CASE WHEN pg_catalog.pg_is_in_recovery() THEN (SELECT timeline_id FROM pg_catalog.pg_control_checkpoint()) ELSE ('x' || pg_catalog.substr(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_lsn()), 1, 8))::pg_catalog.bit(32)::pg_catalog.int4 END INTO v_cur_tl;",
        *(
            [
                "  IF v_exp_sys = v_cur_sys AND v_exp_oid = v_cur_oid AND v_exp_db = v_cur_db THEN",
                "    RAISE EXCEPTION 'LIVE_DATABASE_DISARM_REFUSED:cluster/database matches install_meta; pass --force-live only on verified clones or when intentionally disarming a promoted production primary' USING ERRCODE = '55000';",
                "  END IF;",
            ]
            if not force_on_live
            else []
        ),
        "  UPDATE ONLY pgcage.grants SET revoked_at = v_now WHERE revoked_at IS NULL;",
        "  GET DIAGNOSTICS v_grants_revoked = ROW_COUNT;",
        "  FOR v_a IN",
        "    SELECT a.* FROM ONLY pgcage.actions a",
        "     WHERE a.status IN ('AWAITING_APPROVAL', 'APPROVED', 'ACTIVE', 'CLAIMED')",
        "     ORDER BY a.id FOR UPDATE",
        "  LOOP",
        "    SELECT p.kind INTO v_pool_kind FROM ONLY pgcage.pools p WHERE p.pool = v_a.pool;",
        "    SELECT EXISTS (SELECT 1 FROM ONLY pgcage.projection_receipts r WHERE r.action_uid = v_a.action_uid) INTO v_has_receipt;",
        "    IF v_a.status = 'CLAIMED' OR (v_a.status = 'APPROVED' AND (v_a.dispatch_uncertain OR v_has_receipt)) THEN",
        "      IF NOT EXISTS (SELECT 1 FROM ONLY pgcage.transitions t WHERE t.kind = v_pool_kind AND t.from_status = v_a.status AND t.to_status = 'RECONCILE_REQUIRED') THEN",
        "        RAISE EXCEPTION 'DISARM_ILLEGAL_TRANSITION:%:%->RECONCILE_REQUIRED', v_pool_kind, v_a.status USING ERRCODE = '55000';",
        "      END IF;",
        "      SELECT COALESCE(pg_catalog.max(seq), 0) + 1 INTO v_seq FROM ONLY pgcage.action_events WHERE action_id = v_a.id;",
        "      INSERT INTO pgcage.action_events (action_id, seq, from_status, to_status, actor, at, detail)",
        "      VALUES (v_a.id, v_seq, v_a.status, 'RECONCILE_REQUIRED', 'disarm', v_now,",
        f"              pg_catalog.jsonb_build_object('op', 'disarm', 'reason', {_lit(reason)}, 'generation', v_a.claim_generation, 'had_receipt', v_has_receipt, 'was_uncertain', v_a.dispatch_uncertain));",
        "      UPDATE ONLY pgcage.actions",
        "         SET status = 'RECONCILE_REQUIRED', dispatch_uncertain = true, claimed_until = NULL,",
        "             error_message = 'CLONE_DISARMED_QUARANTINE', updated_at = v_now",
        "       WHERE id = v_a.id;",
        "      v_quarantined := v_quarantined + 1;",
        "    ELSE",
        "      IF NOT EXISTS (SELECT 1 FROM ONLY pgcage.transitions t WHERE t.kind = v_pool_kind AND t.from_status = v_a.status AND t.to_status = 'EXPIRED') THEN",
        "        RAISE EXCEPTION 'DISARM_ILLEGAL_TRANSITION:%:%->EXPIRED', v_pool_kind, v_a.status USING ERRCODE = '55000';",
        "      END IF;",
        "      SELECT COALESCE(pg_catalog.max(seq), 0) + 1 INTO v_seq FROM ONLY pgcage.action_events WHERE action_id = v_a.id;",
        "      INSERT INTO pgcage.action_events (action_id, seq, from_status, to_status, actor, at, detail)",
        "      VALUES (v_a.id, v_seq, v_a.status, 'EXPIRED', 'disarm', v_now,",
        f"              pg_catalog.jsonb_build_object('op', 'disarm', 'reason', {_lit(reason)}));",
        "      UPDATE ONLY pgcage.actions SET status = 'EXPIRED', error_message = 'CLONE_DISARMED', updated_at = v_now WHERE id = v_a.id;",
        "      v_expired := v_expired + 1;",
        "    END IF;",
        "  END LOOP;",
        *(
            [
                # Neon P2-3: wipe cloned phantom HMAC keys & unbound drafts/binds so staging clones never hold prod keys
                "  DELETE FROM ONLY pgcage.phantom_bind;",
                "  DELETE FROM ONLY pgcage.phantom_drafts WHERE action_uid IS NULL;",
                "  FOR v_ph_epoch IN SELECT epoch FROM ONLY pgcage.phantom_keys ORDER BY epoch LOOP",
                "    UPDATE ONLY pgcage.phantom_keys SET",
                "      env_ipad = e.ipad, env_opad = e.opad,",
                "      img_ipad = i.ipad, img_opad = i.opad,",
                "      wal_ipad = w.ipad, wal_opad = w.opad",
                "    FROM pgcage._ph_hmac_pads(pg_catalog.sha256(pg_catalog.decode("
                "pg_catalog.replace(pg_catalog.gen_random_uuid()::pg_catalog.text, '-', '') || "
                "pg_catalog.replace(pg_catalog.gen_random_uuid()::pg_catalog.text, '-', ''), 'hex'))) e,",
                "         pgcage._ph_hmac_pads(pg_catalog.sha256(pg_catalog.decode("
                "pg_catalog.replace(pg_catalog.gen_random_uuid()::pg_catalog.text, '-', '') || "
                "pg_catalog.replace(pg_catalog.gen_random_uuid()::pg_catalog.text, '-', ''), 'hex'))) i,",
                "         pgcage._ph_hmac_pads(pg_catalog.sha256(pg_catalog.decode("
                "pg_catalog.replace(pg_catalog.gen_random_uuid()::pg_catalog.text, '-', '') || "
                "pg_catalog.replace(pg_catalog.gen_random_uuid()::pg_catalog.text, '-', ''), 'hex'))) w",
                "    WHERE epoch = v_ph_epoch;",
                "  END LOOP;",
            ]
            if spec.phantom_enabled
            else []
        ),
        "  UPDATE ONLY pgcage.install_meta SET",
        "    installation_id = v_new_inst,",
        "    cluster_system_id = v_cur_sys,",
        "    database_oid = v_cur_oid,",
        "    database_name = v_cur_db,",
        "    timeline_id = v_cur_tl;",
        "  INSERT INTO pgcage.admin_events (op, actor, tenant_id, target, detail)",
        "  VALUES ('disarm', session_user::pg_catalog.text, NULL, v_cur_db,",
        f"          pg_catalog.jsonb_build_object('reason', {_lit(reason)}, 'force_on_live', {str(bool(force_on_live)).lower()}, 'grants_revoked', v_grants_revoked, "
        "'actions_expired', v_expired, 'actions_quarantined', v_quarantined, 'installation_id', v_new_inst));",
        "END $pgcage_disarm$;",
        "RESET ROLE;",
        render_transient_set_revoke(),
        "COMMIT;",
    ]
    return "\n".join(lines) + "\n"


def render_rebind_sql(
    spec: CageSpec,
    *,
    reason: str = "same_environment_rebind",
    lock_budget_seconds: int = 30,
) -> str:
    """Render atomic same-environment identity rebind SQL (`pgcage rebind`, X2 §2.5).

    Re-anchors `install_meta.(cluster_system_id, database_oid, database_name)` after a legitimate
    `pg_upgrade` or RDS Blue/Green promotion without touching active grants or live actions.
    """
    _check_reason(reason)
    roles = V5RoleRegistry.from_spec(spec)
    lines: list[str] = [
        f"-- pgcage {PGCAGE_VERSION} · same-environment identity rebind (role_prefix={spec.role_prefix!r})",
        *_render_identity_tx_preamble(spec, roles, lock_budget_seconds),
        "DO $pgcage_rebind$",
        "DECLARE",
        "  v_old_sys bigint; v_old_oid oid; v_old_db text; v_old_tl integer;",
        "  v_new_sys bigint; v_new_oid oid; v_new_db text; v_new_tl integer;",
        "BEGIN",
        "  SELECT cluster_system_id, database_oid, database_name, timeline_id INTO STRICT v_old_sys, v_old_oid, v_old_db, v_old_tl FROM ONLY pgcage.install_meta;",
        "  SELECT system_identifier INTO v_new_sys FROM pg_catalog.pg_control_system();",
        "  SELECT oid INTO v_new_oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database();",
        "  v_new_db := pg_catalog.current_database();",
        "  SELECT CASE WHEN pg_catalog.pg_is_in_recovery() THEN (SELECT timeline_id FROM pg_catalog.pg_control_checkpoint()) ELSE ('x' || pg_catalog.substr(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_lsn()), 1, 8))::pg_catalog.bit(32)::pg_catalog.int4 END INTO v_new_tl;",
        "  UPDATE ONLY pgcage.install_meta SET",
        "    cluster_system_id = v_new_sys, database_oid = v_new_oid, database_name = v_new_db, timeline_id = v_new_tl;",
        "  INSERT INTO pgcage.admin_events (op, actor, tenant_id, target, detail)",
        "  VALUES ('rebind', session_user::pg_catalog.text, NULL, v_new_db,",
        f"          pg_catalog.jsonb_build_object('reason', {_lit(reason)}, 'old_sysid', v_old_sys, 'new_sysid', v_new_sys, "
        "'old_db_oid', v_old_oid::bigint, 'new_db_oid', v_new_oid::bigint, 'old_db', v_old_db, 'new_db', v_new_db, "
        "'old_timeline_id', v_old_tl, 'new_timeline_id', v_new_tl));",
        "END $pgcage_rebind$;",
        "RESET ROLE;",
        render_transient_set_revoke(),
        "COMMIT;",
    ]
    return "\n".join(lines) + "\n"

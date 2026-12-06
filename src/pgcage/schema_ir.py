"""Single authoritative Schema IR for `pgcage` v0.5.x ledger tables, indexes, states, transitions, and invariant views.

Consumed by:
- `compiler.py` (fresh installation DDL, `compiled_sha256` Contract Format v2 digest)
- `migrator.py` (v0.4->v0.5 upgrade & v0.5 engine-refresh / spec migrations)
- `v5_manifest.py` (compiler-anchored capture & check verification, closing PC6 & L7-1)
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

from psycopg import sql

from .roles import V5RoleRegistry
from .spec import SINGLE_TENANT_SENTINEL, CageSpec

ENGINE_SCHEMA_VERSION = 5
CONTRACT_FORMAT_VERSION = 2


def _q(name: str) -> str:
    return sql.Identifier(name).as_string(None)


def _lit(val: Any) -> str:
    return sql.Literal(val).as_string(None)


# ---------------------------------------------------------------------------
# Action States & Legal State Transitions (Single Source of Truth)
# ---------------------------------------------------------------------------

ACTION_STATES_V5: tuple[tuple[str, bool, bool], ...] = (
    ("AWAITING_APPROVAL", True, False),
    ("APPROVED", True, False),
    ("CLAIMED", True, False),
    ("EXECUTED", False, True),
    ("DENIED", False, True),
    ("EXPIRED", False, True),
    ("FAILED", False, True),
    ("RECONCILE_REQUIRED", True, False),
    ("ACTIVE", True, False),
    ("RELEASED", False, True),
)

# Includes:
# - ("hold", "ACTIVE", "EXPIRED", "sweeper"): P3-2 hold TTL expiration
# - ("outbox", "AWAITING_APPROVAL", "FAILED", "admin") & ("outbox", "APPROVED", "FAILED", "admin"):
#   P3-5 atomic cancellation on grant revocation (keeps approved_by NULL -> approver_event_mismatch = 0)
# - ("outbox", "AWAITING_APPROVAL", "EXPIRED", "admin"), ("outbox", "APPROVED", "EXPIRED", "admin"),
#   ("hold", "ACTIVE", "EXPIRED", "admin"), ("outbox", "CLAIMED", "RECONCILE_REQUIRED", "admin"):
#   `pgcage disarm` clone sanitization through legal transitions preserving claim_generation & receipts!
TRANSITIONS_V5: tuple[tuple[str, str, str, str], ...] = (
    ("outbox", "AWAITING_APPROVAL", "APPROVED", "approver"),
    ("outbox", "AWAITING_APPROVAL", "DENIED", "approver"),
    ("outbox", "AWAITING_APPROVAL", "EXPIRED", "sweeper"),
    ("outbox", "AWAITING_APPROVAL", "FAILED", "sweeper"),
    ("outbox", "APPROVED", "CLAIMED", "worker"),
    ("outbox", "APPROVED", "EXPIRED", "sweeper"),
    ("outbox", "APPROVED", "FAILED", "sweeper"),
    ("outbox", "APPROVED", "RECONCILE_REQUIRED", "sweeper"),
    ("outbox", "CLAIMED", "EXECUTED", "worker"),
    ("outbox", "CLAIMED", "APPROVED", "worker"),
    ("outbox", "CLAIMED", "FAILED", "worker"),
    ("outbox", "CLAIMED", "RECONCILE_REQUIRED", "worker"),
    ("outbox", "RECONCILE_REQUIRED", "EXECUTED", "reconciler"),
    ("outbox", "RECONCILE_REQUIRED", "FAILED", "reconciler"),
    ("hold", "ACTIVE", "RELEASED", "approver"),
    ("hold", "ACTIVE", "EXPIRED", "sweeper"),
)


# ---------------------------------------------------------------------------
# Compiler-Owned Ledger Indexes (Single Source of Truth)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LedgerIndexIR:
    table: str          # e.g. "pgcage.actions"
    name: str           # e.g. "actions_claim_queue_idx"
    create_sql: str     # canonical CREATE [UNIQUE] INDEX statement (without IF NOT EXISTS)
    unique: bool = False


LEDGER_INDEXES_V5: tuple[LedgerIndexIR, ...] = (
    LedgerIndexIR(
        table="pgcage.actions",
        name="actions_one_active_hold",
        create_sql=(
            "CREATE UNIQUE INDEX actions_one_active_hold "
            "ON pgcage.actions (tenant_id, verb, subject_key) WHERE status = 'ACTIVE'"
        ),
        unique=True,
    ),
    LedgerIndexIR(
        table="pgcage.actions",
        name="actions_active_pool_idx",
        create_sql=(
            "CREATE INDEX actions_active_pool_idx "
            "ON pgcage.actions (tenant_id, pool) INCLUDE (amount, status) "
            "WHERE status IN ('AWAITING_APPROVAL', 'APPROVED', 'CLAIMED', 'RECONCILE_REQUIRED', 'ACTIVE')"
        ),
    ),
    LedgerIndexIR(
        table="pgcage.actions",
        name="actions_executed_window_idx",
        create_sql=(
            "CREATE INDEX actions_executed_window_idx "
            "ON pgcage.actions (tenant_id, pool, executed_at) INCLUDE (amount) "
            "WHERE status = 'EXECUTED'"
        ),
    ),
    LedgerIndexIR(
        table="pgcage.actions",
        name="actions_balance_pending_idx",
        create_sql=(
            "CREATE INDEX actions_balance_pending_idx "
            "ON pgcage.actions (tenant_id, balance_id, subject_key) INCLUDE (amount) "
            "WHERE balance_id IS NOT NULL AND ("
            "status IN ('AWAITING_APPROVAL','APPROVED','CLAIMED','RECONCILE_REQUIRED') "
            "OR (status = 'EXECUTED' AND NOT projection_confirmed))"
        ),
    ),
    # Hot-path index #1 (NON-PARTIAL): serves outbox pool_caps, hold pool_caps (P3-1),
    # AND actions_grant_sha256_fkey DELETE RI checks (fixes P2's 39.8s/2k grant pruning cliff!).
    LedgerIndexIR(
        table="pgcage.actions",
        name="actions_grant_sha256_idx",
        create_sql=(
            "CREATE INDEX actions_grant_sha256_idx "
            "ON pgcage.actions (grant_sha256, pool) INCLUDE (amount, status)"
        ),
    ),
    # Hot-path index #2: eliminates 296ms backlog & 265ms empty-verb scans in claim_v1 (P2/X2: 57->1.4ms).
    LedgerIndexIR(
        table="pgcage.actions",
        name="actions_claim_queue_idx",
        create_sql=(
            "CREATE INDEX actions_claim_queue_idx "
            "ON pgcage.actions (verb, id) "
            "WHERE status IN ('APPROVED', 'CLAIMED')"
        ),
    ),
    # Hot-path index #3: eliminates 2.8s expire_stale_v1 scans (P2/X2: 2820->35ms) + covers P3-2 hold TTL expiry + S4B-1 clean retried APPROVED expiry.
    LedgerIndexIR(
        table="pgcage.actions",
        name="actions_expiry_idx",
        create_sql=(
            "CREATE INDEX actions_expiry_idx "
            "ON pgcage.actions (expires_at, id) "
            "WHERE (status IN ('AWAITING_APPROVAL', 'APPROVED') AND NOT dispatch_uncertain) OR status = 'ACTIVE'"
        ),
    ),
    # Hot-path index #4: O(pending) list_pending_v1 approver inbox.
    LedgerIndexIR(
        table="pgcage.actions",
        name="actions_pending_approval_idx",
        create_sql=(
            "CREATE INDEX actions_pending_approval_idx "
            "ON pgcage.actions (tenant_id, verb, id) "
            "WHERE status = 'AWAITING_APPROVAL'"
        ),
    ),
    # Day-90 index #6 (W2 Fork 6): expired-lease reclaim & stranded-CLAIMED sweep scan only live claims.
    LedgerIndexIR(
        table="pgcage.actions",
        name="actions_lease_idx",
        create_sql=(
            "CREATE INDEX actions_lease_idx "
            "ON pgcage.actions (claimed_until, id) "
            "WHERE status = 'CLAIMED'"
        ),
    ),
    # Day-90 index #7 (W2 Fork 6): stranded-retry sweep (APPROVED rows that already consumed attempts).
    LedgerIndexIR(
        table="pgcage.actions",
        name="actions_retry_idx",
        create_sql=(
            "CREATE INDEX actions_retry_idx "
            "ON pgcage.actions (verb, attempts, id) "
            "WHERE status = 'APPROVED' AND attempts > 0"
        ),
    ),
    # W5 (Fable B-09): a physical table is bound at most once AT A TIME; retired rows keep their history, so the same
    # table can be bound again under a new key after an unbind.
    LedgerIndexIR(
        table="pgcage.bound_tables",
        name="bound_tables_active_rel_uidx",
        create_sql=(
            "CREATE UNIQUE INDEX bound_tables_active_rel_uidx "
            "ON pgcage.bound_tables (schema_name, table_name) "
            "WHERE unbound_rev IS NULL"
        ),
        unique=True,
    ),
    # Hot-path index #5: eliminates seq scan on 100k+ grants in v_grant_invariants & grant pruning.
    LedgerIndexIR(
        table="pgcage.grants",
        name="grants_unrevoked_idx",
        create_sql=(
            "CREATE INDEX grants_unrevoked_idx "
            "ON pgcage.grants (expires_at) "
            "WHERE revoked_at IS NULL"
        ),
    ),
    # W6 (Fable A-2): O(1) probe of `_revoke_subtree`'s append-only revocation tombstones by full grant digest.
    LedgerIndexIR(
        table="pgcage.admin_events",
        name="admin_events_revoke_tombstone_idx",
        create_sql=(
            "CREATE INDEX admin_events_revoke_tombstone_idx "
            "ON pgcage.admin_events (target) "
            "WHERE op = 'grant_revoked_tombstone'"
        ),
    ),
)

# W6 (Neon B-02): the constraint-backed index of EVERY ledger table, so an extra (trojan) index on any of them drifts.
_CONSTRAINT_INDEXES_V5: dict[str, tuple[str, ...]] = {
    "pgcage.kinds": ("kinds_pkey",),
    "pgcage.action_states": ("action_states_pkey",),
    "pgcage.transitions": ("transitions_pkey",),
    "pgcage.pools": ("pools_pkey",),
    "pgcage.bound_tables": ("bound_tables_pkey",),
    "pgcage.verbs": ("verbs_pkey",),
    "pgcage.verb_blocks": ("verb_blocks_pkey",),
    "pgcage.readers": ("readers_pkey",),
    "pgcage.projectors": ("projectors_pkey",),
    "pgcage.spec_revisions": ("spec_revisions_pkey",),
    "pgcage.tenant_controls": ("tenant_controls_pkey",),
    "pgcage.tenant_limits": ("tenant_limits_pkey",),
    "pgcage.grants": ("grants_pkey",),
    "pgcage.actions": ("actions_action_uid_key", "actions_pkey", "actions_tenant_id_operation_id_key"),
    "pgcage.projection_receipts": ("projection_receipts_pkey",),
    "pgcage.action_events": ("action_events_pkey",),
    "pgcage.admin_events": ("admin_events_pkey",),
    "pgcage.install_meta": ("install_meta_pkey",),
    "pgcage.coord_lock": (),
    "pgcage.claim_cursors": ("claim_cursors_pkey",),
}

V5_EXPECTED_LEDGER_INDEXES: dict[str, list[str]] = {}
for _tbl, _cidxs in _CONSTRAINT_INDEXES_V5.items():
    V5_EXPECTED_LEDGER_INDEXES[_tbl] = sorted(
        set(_cidxs) | {ix.name for ix in LEDGER_INDEXES_V5 if ix.table == _tbl}
    )

V5_EXPECTED_LEDGER_CONSTRAINTS: dict[str, list[str]] = {
    "pgcage.kinds": ["kinds_pkey"],
    "pgcage.action_states": ["action_states_pkey"],
    "pgcage.transitions": [
        "transitions_actor_kind_check",
        "transitions_from_status_fkey",
        "transitions_kind_fkey",
        "transitions_pkey",
        "transitions_to_status_fkey",
    ],
    "pgcage.pools": [
        "pools_cap_count_check",
        "pools_cap_units_check",
        "pools_kind_fkey",
        "pools_pkey",
        "pools_pool_check",
        "pools_unit_check",
        "pools_window_seconds_check",
    ],
    "pgcage.bound_tables": [
        "bound_tables_owner_grant_mode_check",
        "bound_tables_pkey",
    ],
    "pgcage.verbs": [
        "verbs_auto_max_units_check",
        "verbs_auto_mode_check",
        "verbs_kind_fkey",
        "verbs_max_attempts_check",
        "verbs_max_single_units_check",
        "verbs_pkey",
        "verbs_pool_fkey",
        "verbs_subject_mode_check",
        "verbs_table_key_fkey",
        "verbs_ttl_seconds_check",
        "verbs_verb_check",
    ],
    "pgcage.verb_blocks": ["verb_blocks_hold_verb_fkey", "verb_blocks_pkey", "verb_blocks_verb_fkey"],
    "pgcage.readers": ["readers_mode_check", "readers_pkey", "readers_table_key_fkey"],
    "pgcage.projectors": ["projectors_binding_fkey", "projectors_pkey"],
    "pgcage.spec_revisions": ["spec_revisions_pkey"],
    "pgcage.tenant_controls": ["tenant_controls_pkey", "tenant_controls_tenant_id_check"],
    "pgcage.tenant_limits": [
        "tenant_limits_cap_count_check",
        "tenant_limits_cap_units_check",
        "tenant_limits_pkey",
        "tenant_limits_pool_fkey",
    ],
    "pgcage.grants": ["grants_pkey", "grants_token_sha256_check"],
    "pgcage.actions": [
        "actions_action_uid_key",
        "actions_amount_check",
        "actions_args_sha256_check",
        "actions_binding_fkey",
        "actions_executed_at_check",
        "actions_grant_sha256_fkey",
        "actions_pkey",
        "actions_pool_fkey",
        "actions_status_fkey",
        "actions_subject_key_check",
        "actions_tenant_id_operation_id_key",
        "actions_verb_fkey",
    ],
    "pgcage.projection_receipts": [
        "projection_receipts_action_uid_fkey",
        "projection_receipts_binding_fkey",
        "projection_receipts_pkey",
    ],
    "pgcage.action_events": [
        "action_events_action_id_fkey",
        "action_events_from_status_fkey",
        "action_events_pkey",
        "action_events_to_status_fkey",
    ],
    "pgcage.admin_events": ["admin_events_pkey"],
    "pgcage.install_meta": ["install_meta_pkey", "install_meta_singleton_check"],
    "pgcage.coord_lock": [],
    "pgcage.claim_cursors": ["claim_cursors_last_id_check", "claim_cursors_pkey"],
}

# W6 (Neon B-01, Sol B-3): exact compiler column set of every ledger table (`format_type` spelling), so a retyped,
# narrowed, domain-typed or extra ledger column is refused at capture AND check.
_TS = "timestamp with time zone"
_LEDGER_COLUMNS_V5: dict[str, str] = {
    "pgcage.kinds": "kind text",
    "pgcage.action_states": "status text, reserves boolean, terminal boolean",
    "pgcage.transitions": "kind text, from_status text, to_status text, actor_kind text",
    "pgcage.pools": "pool text, kind text, unit text, window_seconds integer, cap_units bigint, cap_count integer, "
                    "created_rev integer, retired_rev integer",
    "pgcage.bound_tables": "table_key text, schema_name text, table_name text, owner_role text, reader_role text, "
                           "tenant_column text, key_columns text[], key_types text[], contract_columns jsonb, "
                           "owner_grant_mode text, bound_rev integer, unbound_rev integer",
    "pgcage.verbs": "verb text, kind text, pool text, table_key text, balance_id text, subject_mode text, subject_arg text, "
                    "amount_arg text, auto_mode text, auto_max_units bigint, max_single_units bigint, max_attempts integer, "
                    "ttl_seconds integer, requires_projection boolean, created_rev integer, retired_rev integer",
    "pgcage.verb_blocks": "verb text, hold_verb text",
    "pgcage.readers": "reader text, table_key text, mode text, max_limit integer, created_rev integer, retired_rev integer",
    "pgcage.projectors": "role_name text, binding text",
    "pgcage.spec_revisions": f"rev integer, spec_sha256 bytea, compiled_sha256 bytea, engine_version text, spec jsonb, "
                             f"plan_summary jsonb, applied_by text, applied_at {_TS}",
    "pgcage.tenant_controls": "tenant_id text",
    "pgcage.tenant_limits": "tenant_id text, pool text, cap_units bigint, cap_count integer, paused boolean",
    "pgcage.grants": f"token_sha256 bytea, tenant_id text, actor text, on_behalf_of text, scopes text[], pool_caps jsonb, "
                     f"minted_by text, minted_label text, minted_at {_TS}, expires_at {_TS}, revoked_at {_TS}",
    "pgcage.actions": f"id bigint, action_uid uuid, tenant_id text, operation_id text, verb text, pool text, binding text, "
                      f"balance_id text, subject_key text, amount bigint, args jsonb, args_sha256 bytea, status text, "
                      f"grant_sha256 bytea, requested_by text, on_behalf_of text, approved_by text, external_ref text, "
                      f"error_message text, claim_generation integer, attempts integer, claimed_until {_TS}, "
                      f"provider_idem_key text, dispatch_uncertain boolean, projection_confirmed boolean, spec_rev integer, "
                      f"expires_at {_TS}, executed_at {_TS}, created_at {_TS}, updated_at {_TS}",
    "pgcage.projection_receipts": f"action_uid uuid, tenant_id text, binding text, subject_key text, amount bigint, "
                                  f"claim_generation integer, provider_ref text, projected_by text, projected_at {_TS}",
    "pgcage.action_events": f"action_id bigint, seq integer, from_status text, to_status text, actor text, at {_TS}, detail jsonb",
    "pgcage.admin_events": f"id bigint, op text, actor text, tenant_id text, target text, detail jsonb, at {_TS}",
    "pgcage.install_meta": f"singleton boolean, pgcage_version text, schema_version integer, role_prefix text, tenancy text, "
                           f"tenant_type text, compat_v04 boolean, roles_managed boolean, owner_mode text, installer text, "
                           f"coord_lock_key bigint, allow_global_approver boolean, require_on_behalf_of boolean, "
                           f"upgraded_from_v04 boolean, role_creator text, installation_id uuid, cluster_system_id bigint, "
                           f"database_oid oid, database_name text, timeline_id integer, installed_at {_TS}",
    "pgcage.coord_lock": "",
    "pgcage.claim_cursors": "verb text, last_id bigint",
}
_DELEGATION_COLUMNS: dict[str, str] = {
    "pgcage.grants": "parent_grant_sha256 bytea, root_grant_sha256 bytea, delegation_depth integer, delegable boolean, "
                     "max_delegation_depth integer, max_single_override bigint, pinned_subject_key text, "
                     "pinned_args_sha256 bytea, pinned_binding text, max_uses integer, force_human boolean, delegation_label text",
    "pgcage.grant_lineage": "descendant_sha256 bytea, ancestor_sha256 bytea, depth_offset integer",
}
_PHANTOM_COLUMNS: dict[str, str] = {
    "pgcage.actions": "phantom_exec_uid uuid, phantom_exec_gen integer, phantom_exec_ref text",
    "pgcage.phantom_meta": (
        f"singleton boolean, schema_version integer, topology text, max_rows integer, max_capture_rows integer, "
        f"max_diff_bytes integer, max_row_bytes integer, draft_ttl_seconds integer, approval_ttl_seconds integer, "
        f"monitored_relids oid[], installed_at {_TS}"
    ),
    "pgcage.phantom_logins": "role_oid oid, rolname name, login_key text, actor text, on_behalf_of text, tenants text[], tables text[]",
    "pgcage.phantom_tables": (
        "table_key text, relid oid, schema_name text, table_name text, owner_role text, replay_role text, "
        "pk_constraint text, pk_columns text[], tenant_column text, allow_ops text[], allow_pk_update boolean, "
        "allow_partitioned boolean, volatile_columns text[], topo_rank integer, col_meta jsonb, leaf_relids oid[]"
    ),
    "pgcage.phantom_keys": (
        f"epoch integer, env_ipad bytea, env_opad bytea, img_ipad bytea, img_opad bytea, "
        f"wal_ipad bytea, wal_opad bytea, signing boolean, created_at {_TS}, verify_until {_TS}"
    ),
    "pgcage.phantom_bind": f"xid xid8, login_oid oid, tenant_id text, preview_secret_hash bytea, bound_at {_TS}",
    "pgcage.phantom_tx_gate": (
        f"xid xid8, login_oid oid, login_name name, tenant_id text, rows bigint, bytes bigint, stmts integer, armed_at {_TS}"
    ),
    "pgcage.phantom_refuse_once": "xid xid8",
    "pgcage.phantom_cap": 'xid xid8, mode "char", tkey text, sgn smallint, pk text, img jsonb',
    "pgcage.phantom_apply_ctx": f"xid xid8, action_uid uuid, tenant_id text, started_at {_TS}",
    "pgcage.phantom_drafts": (
        f"draft_uid uuid, tenant_id text, direction text, inverse_of_action_uid uuid, operation_id text, key_epoch integer, "
        f"login_name name, actor text, on_behalf_of text, source_xid text, nonce uuid, diff_sha256 bytea, "
        f"row_count integer, byte_count integer, plan_byte_count bigint, tables_touched text[], summary jsonb, preview_rows jsonb, "
        f"plan jsonb, action_uid uuid, created_at {_TS}, expires_at {_TS}"
    ),
    "pgcage.phantom_undo_journal": (
        f"undo_id uuid, action_uid uuid, claim_generation integer, provider_ref text, draft_uid uuid, "
        f"tenant_id text, direction text, inverse_of_action_uid uuid, diff_sha256 bytea, row_count integer, "
        f"before_images jsonb, after_images jsonb, applied_by text, applied_at {_TS}"
    ),
}


# W7 (Sol B-05): the compiler's nullable ledger columns; every other column of `_LEDGER_COLUMNS_V5` /
# `_DELEGATION_COLUMNS` / `_PHANTOM_COLUMNS` is NOT NULL (attnotnull is attested exactly at capture and check).
LEDGER_NULLABLE_COLUMNS: dict[str, frozenset[str]] = {t: frozenset(c.split()) for t, c in {
    "pgcage.pools": "window_seconds retired_rev",
    "pgcage.bound_tables": "tenant_column unbound_rev",
    "pgcage.verbs": "table_key balance_id subject_arg amount_arg retired_rev",
    "pgcage.readers": "retired_rev",
    "pgcage.tenant_limits": "cap_units cap_count",
    "pgcage.grants": "tenant_id on_behalf_of pool_caps minted_label revoked_at parent_grant_sha256 root_grant_sha256 "
                     "max_single_override pinned_subject_key pinned_args_sha256 pinned_binding max_uses delegation_label",
    "pgcage.actions": "binding balance_id subject_key on_behalf_of approved_by external_ref error_message claimed_until "
                      "provider_idem_key executed_at phantom_exec_uid phantom_exec_gen phantom_exec_ref",
    "pgcage.action_events": "from_status",
    "pgcage.admin_events": "tenant_id target",
    "pgcage.install_meta": "role_creator",
    "pgcage.phantom_logins": "on_behalf_of",
    "pgcage.phantom_tables": "tenant_column",
    "pgcage.phantom_keys": "verify_until",
    "pgcage.phantom_bind": "tenant_id preview_secret_hash",
    "pgcage.phantom_drafts": "inverse_of_action_uid operation_id on_behalf_of action_uid",
    "pgcage.phantom_undo_journal": "inverse_of_action_uid",
}.items()}


def expected_ledger_columns(
    delegation: bool = False,
    journal_columns: tuple[str, ...] = (),
    *,
    phantom: bool = False,
) -> dict[str, dict[str, str]]:
    """`{table: {column: format_type}}`; `journal_columns` are the generated receipt evidence columns (typed by the
    journal bijection check)."""
    out: dict[str, dict[str, str]] = {}
    items = [
        *_LEDGER_COLUMNS_V5.items(),
        *(_DELEGATION_COLUMNS.items() if delegation else ()),
        *(_PHANTOM_COLUMNS.items() if phantom else ()),
    ]
    for tbl, cols in items:
        pairs = (c.split(" ", 1) for c in cols.split(", ") if c)
        out.setdefault(tbl, {}).update(pairs)
    if journal_columns:
        out["pgcage.projection_receipts"].update(dict.fromkeys(journal_columns, "*"))
    return out


# W4 (Sol A1/A2, Opus F1, Neon A-05): server-side per-verb claim fairness cursor. Owner-owned, written only by
# `pgcage_api.claim_v1` (`<prefix>_ops_fn`: SELECT/INSERT/UPDATE), so PgBouncer `DISCARD ALL` can no longer reset scan
# progress and a stuck prefix of unclaimable rows can never pin every call to the same 1,000 candidates.
CLAIM_CURSORS_TABLE_DDL = (
    "CREATE TABLE pgcage.claim_cursors ("
    "  verb text COLLATE \"C\" PRIMARY KEY,"
    "  last_id bigint NOT NULL DEFAULT 0 CHECK (last_id >= 0));"
)


# ---------------------------------------------------------------------------
# Opt-in `[delegation]` Schema IR (hierarchical attenuated delegation trees, zero GIN index)
# ---------------------------------------------------------------------------

# Extra `pgcage.grants` columns (appended to CREATE TABLE only when delegation is enabled).
DELEGATION_GRANT_COLUMNS_DDL: tuple[str, ...] = (
    "  parent_grant_sha256 bytea,",
    "  root_grant_sha256 bytea,",
    "  delegation_depth integer NOT NULL DEFAULT 0,",
    "  delegable boolean NOT NULL DEFAULT false,",
    "  max_delegation_depth integer NOT NULL DEFAULT 0,",
    "  max_single_override bigint,",
    "  pinned_subject_key text COLLATE \"C\",",
    "  pinned_args_sha256 bytea,",
    "  pinned_binding text COLLATE \"C\",",
    "  max_uses integer,",
    "  force_human boolean NOT NULL DEFAULT false,",
    "  delegation_label text,",
    "  CONSTRAINT grants_parent_grant_sha256_fkey FOREIGN KEY (parent_grant_sha256) REFERENCES pgcage.grants(token_sha256),",
    "  CONSTRAINT grants_root_grant_sha256_fkey FOREIGN KEY (root_grant_sha256) REFERENCES pgcage.grants(token_sha256),",
    "  CONSTRAINT grants_delegation_depth_check CHECK (delegation_depth >= 0 AND delegation_depth <= 8),",
    "  CONSTRAINT grants_max_delegation_depth_check CHECK (max_delegation_depth >= 0 AND max_delegation_depth <= 8),",
    "  CONSTRAINT grants_delegation_shape_check CHECK ((parent_grant_sha256 IS NULL) = (delegation_depth = 0) "
    "AND delegation_depth <= max_delegation_depth),",
    "  CONSTRAINT grants_max_single_override_check CHECK (max_single_override > 0),",
    "  CONSTRAINT grants_pinned_subject_key_check CHECK (pinned_subject_key <> '' AND octet_length(pinned_subject_key) <= 1100),",
    "  CONSTRAINT grants_pinned_args_sha256_check CHECK (octet_length(pinned_args_sha256) = 32),",
    # W4 (Opus F4): a table-less verb's subject pin is scoped to `verb:<name>` (table keys stay bare), so a pin on
    # {notify, "payments"} can never authorize page_oncall("payments").
    "  CONSTRAINT grants_pinned_binding_check CHECK (pinned_binding IS NULL OR (pinned_subject_key IS NOT NULL "
    "AND pinned_binding ~ '^(verb:)?[a-z][a-z0-9_]{0,39}$')),",
    "  CONSTRAINT grants_max_uses_check CHECK (max_uses > 0),",
    "  CONSTRAINT grants_delegation_label_check CHECK (char_length(delegation_label) >= 1 AND char_length(delegation_label) <= 64 "
    "AND delegation_label ~ '^[A-Za-z0-9 ._:/-]+$'),",
)

DELEGATION_LINEAGE_TABLE_DDL = (
    "CREATE TABLE pgcage.grant_lineage ("
    "  descendant_sha256 bytea NOT NULL,"
    "  ancestor_sha256 bytea NOT NULL,"
    "  depth_offset integer NOT NULL,"
    "  CONSTRAINT grant_lineage_pkey PRIMARY KEY (descendant_sha256, ancestor_sha256),"
    "  CONSTRAINT grant_lineage_descendant_sha256_fkey FOREIGN KEY (descendant_sha256) REFERENCES pgcage.grants(token_sha256),"
    "  CONSTRAINT grant_lineage_ancestor_sha256_fkey FOREIGN KEY (ancestor_sha256) REFERENCES pgcage.grants(token_sha256),"
    "  CONSTRAINT grant_lineage_depth_offset_check CHECK (depth_offset >= 0 AND depth_offset <= 8));"
)

DELEGATION_INDEXES: tuple[LedgerIndexIR, ...] = (
    # Children-count fence (`max_children_per_grant`) + parent FK RI.
    LedgerIndexIR(
        table="pgcage.grants",
        name="grants_parent_idx",
        create_sql=(
            "CREATE INDEX grants_parent_idx "
            "ON pgcage.grants (parent_grant_sha256) "
            "WHERE parent_grant_sha256 IS NOT NULL"
        ),
    ),
    # Root FK RI (grant pruning never seq-scans).
    LedgerIndexIR(
        table="pgcage.grants",
        name="grants_root_idx",
        create_sql=(
            "CREATE INDEX grants_root_idx "
            "ON pgcage.grants (root_grant_sha256) "
            "WHERE root_grant_sha256 IS NOT NULL"
        ),
    ),
    # Subtree enumeration (ancestor -> descendants) for budget conservation & guillotine revocation.
    LedgerIndexIR(
        table="pgcage.grant_lineage",
        name="grant_lineage_ancestor_idx",
        create_sql=(
            "CREATE INDEX grant_lineage_ancestor_idx "
            "ON pgcage.grant_lineage (ancestor_sha256, descendant_sha256)"
        ),
    ),
)

DELEGATION_EXTRA_CONSTRAINTS: dict[str, list[str]] = {
    "pgcage.grants": [
        "grants_delegation_depth_check",
        "grants_delegation_label_check",
        "grants_delegation_shape_check",
        "grants_max_delegation_depth_check",
        "grants_max_single_override_check",
        "grants_max_uses_check",
        "grants_parent_grant_sha256_fkey",
        "grants_pinned_args_sha256_check",
        "grants_pinned_binding_check",
        "grants_pinned_subject_key_check",
        "grants_root_grant_sha256_fkey",
    ],
    "pgcage.grant_lineage": [
        "grant_lineage_ancestor_sha256_fkey",
        "grant_lineage_depth_offset_check",
        "grant_lineage_descendant_sha256_fkey",
        "grant_lineage_pkey",
    ],
}

# Opt-in `[phantom]` (UNCOMMITTABLE Mode B) Schema IR additions.
PHANTOM_SCHEMA_VERSION = 1

PHANTOM_EXTRA_CONSTRAINTS: dict[str, list[str]] = {
    "pgcage.actions": [
        "actions_phantom_exec_key",
        "actions_phantom_undo_fk",
    ],
    "pgcage.phantom_meta": ["phantom_meta_pkey", "phantom_meta_schema_version_check", "phantom_meta_singleton_check", "phantom_meta_topology_check"],
    "pgcage.phantom_logins": ["phantom_logins_pkey", "phantom_logins_rolname_key", "phantom_logins_tables_check", "phantom_logins_tenants_check"],
    "pgcage.phantom_tables": ["phantom_tables_pkey", "phantom_tables_relid_key"],
    "pgcage.phantom_keys": ["phantom_keys_epoch_check", "phantom_keys_pkey"],
    "pgcage.phantom_bind": ["phantom_bind_pkey"],
    "pgcage.phantom_tx_gate": ["phantom_tx_gate_bytes_check", "phantom_tx_gate_pkey", "phantom_tx_gate_rows_check"],
    "pgcage.phantom_refuse_once": [],
    "pgcage.phantom_cap": ["phantom_cap_mode_check", "phantom_cap_sgn_check"],
    "pgcage.phantom_apply_ctx": ["phantom_apply_ctx_pkey"],
    "pgcage.phantom_drafts": [
        "phantom_drafts_action_uid_key",
        "phantom_drafts_diff_sha256_check",
        "phantom_drafts_direction_check",
        "phantom_drafts_key_epoch_fkey",
        "phantom_drafts_pkey",
        "phantom_drafts_row_count_check",
    ],
    "pgcage.phantom_undo_journal": [
        "phantom_undo_journal_action_fk",
        "phantom_undo_journal_action_uid_key",
        "phantom_undo_journal_claim_generation_check",
        "phantom_undo_journal_diff_sha256_check",
        "phantom_undo_journal_direction_check",
        "phantom_undo_journal_draft_uid_fkey",
        "phantom_undo_journal_exec_key",
        "phantom_undo_journal_inverse_of_fkey",
        "phantom_undo_journal_inverse_of_key",
        "phantom_undo_journal_pkey",
        "phantom_undo_journal_provider_ref_check",
    ],
}

PHANTOM_EXTRA_INDEXES: dict[str, list[str]] = {
    "pgcage.actions": ["actions_phantom_exec_key"],
    "pgcage.phantom_meta": ["phantom_meta_pkey"],
    "pgcage.phantom_logins": ["phantom_logins_pkey", "phantom_logins_rolname_key"],
    "pgcage.phantom_tables": ["phantom_tables_pkey", "phantom_tables_relid_key"],
    "pgcage.phantom_keys": ["phantom_keys_one_signing", "phantom_keys_pkey"],
    "pgcage.phantom_bind": ["phantom_bind_bound_at_idx", "phantom_bind_pkey"],
    "pgcage.phantom_tx_gate": ["phantom_tx_gate_pkey"],
    "pgcage.phantom_refuse_once": [],
    "pgcage.phantom_cap": ["phantom_cap_xid_mode_idx"],
    "pgcage.phantom_apply_ctx": ["phantom_apply_ctx_pkey"],
    "pgcage.phantom_drafts": [
        "phantom_drafts_action_uid_key",
        "phantom_drafts_gc_idx",
        "phantom_drafts_nonce_uidx",
        "phantom_drafts_pkey",
        "phantom_drafts_undo_op_uidx",
    ],
    "pgcage.phantom_undo_journal": [
        "phantom_undo_journal_action_uid_key",
        "phantom_undo_journal_exec_key",
        "phantom_undo_journal_inverse_of_key",
        "phantom_undo_journal_pkey",
    ],
}


def ledger_indexes(delegation: bool = False) -> tuple[LedgerIndexIR, ...]:
    return (*LEDGER_INDEXES_V5, *DELEGATION_INDEXES) if delegation else LEDGER_INDEXES_V5


def expected_ledger_constraints(delegation: bool = False, *, phantom: bool = False) -> dict[str, list[str]]:
    if not delegation and not phantom:
        return V5_EXPECTED_LEDGER_CONSTRAINTS
    out = {k: list(v) for k, v in V5_EXPECTED_LEDGER_CONSTRAINTS.items()}
    if delegation:
        for tbl, cons in DELEGATION_EXTRA_CONSTRAINTS.items():
            out[tbl] = sorted(set(out.get(tbl, [])) | set(cons))
    if phantom:
        for tbl, cons in PHANTOM_EXTRA_CONSTRAINTS.items():
            out[tbl] = sorted(set(out.get(tbl, [])) | set(cons))
    return out


def expected_ledger_indexes(delegation: bool = False, *, phantom: bool = False) -> dict[str, list[str]]:
    if not delegation and not phantom:
        return V5_EXPECTED_LEDGER_INDEXES
    out = {k: list(v) for k, v in V5_EXPECTED_LEDGER_INDEXES.items()}
    if delegation:
        out["pgcage.grant_lineage"] = ["grant_lineage_pkey"]
        for ix in DELEGATION_INDEXES:
            out[ix.table] = sorted(set(out.get(ix.table, [])) | {ix.name})
    if phantom:
        for tbl, idxs in PHANTOM_EXTRA_INDEXES.items():
            out[tbl] = sorted(set(out.get(tbl, [])) | set(idxs))
    return out


def render_ledger_index_ddl(*, if_not_exists: bool = False, delegation: bool = False) -> list[str]:
    """Emit CREATE [UNIQUE] INDEX statements for all compiler-owned ledger indexes."""
    out: list[str] = []
    for ix in ledger_indexes(delegation):
        stmt = ix.create_sql
        if if_not_exists:
            if stmt.startswith("CREATE UNIQUE INDEX "):
                stmt = "CREATE UNIQUE INDEX IF NOT EXISTS " + stmt[len("CREATE UNIQUE INDEX "):]
            elif stmt.startswith("CREATE INDEX "):
                stmt = "CREATE INDEX IF NOT EXISTS " + stmt[len("CREATE INDEX "):]
        out.append(stmt + ";")
    return out


# ---------------------------------------------------------------------------
# Single-Pass Invariant Views (P2/X2 verified rewrite + L7-1 attested provenance)
# ---------------------------------------------------------------------------

_LEDGER_TABLE_REF_RE = re.compile(
    r"\b(?P<kw>FROM|JOIN)\s+(?!ONLY\b)(?P<tbl>pgcage\.[a-z_][a-z0-9_]*)\b"
)


def enforce_only_ledger_tables(sql_text: str) -> str:
    """Rewrite every `FROM|JOIN pgcage.<tbl>` to `FROM|JOIN ONLY pgcage.<tbl>` (Opus NF-2)."""
    return _LEDGER_TABLE_REF_RE.sub(r"\g<kw> ONLY \g<tbl>", sql_text)


def render_v5_invariant_views_sql(spec: CageSpec, roles: V5RoleRegistry) -> list[str]:
    """Render lock-pinnable, pure-SQL `security_barrier` invariant views owned by `_owner`."""
    deleg_with = "WITH RECURSIVE" if spec.delegation_enabled else "WITH"
    deleg_ctes = (
        """,
        exp_lineage(descendant_sha256, ancestor_sha256, depth_offset, next_parent) AS (
          SELECT g.token_sha256, g.token_sha256, 0, g.parent_grant_sha256
            FROM pgcage.grants g
           WHERE g.root_grant_sha256 IS NOT NULL OR g.parent_grant_sha256 IS NOT NULL
          UNION ALL
          SELECT e.descendant_sha256, p.token_sha256, e.depth_offset + 1, p.parent_grant_sha256
            FROM exp_lineage e
            JOIN pgcage.grants p ON p.token_sha256 = e.next_parent
           WHERE e.depth_offset < 9
        ),
        lineage_diff AS (
          SELECT pg_catalog.count(*)::pg_catalog.int8 AS bad_cnt
            FROM (
              (SELECT descendant_sha256, ancestor_sha256, depth_offset FROM exp_lineage
               EXCEPT
               SELECT descendant_sha256, ancestor_sha256, depth_offset FROM pgcage.grant_lineage)
              UNION ALL
              (SELECT descendant_sha256, ancestor_sha256, depth_offset FROM pgcage.grant_lineage
               EXCEPT
               SELECT descendant_sha256, ancestor_sha256, depth_offset FROM exp_lineage)
            ) diff_rows
        )"""
        if spec.delegation_enabled else ""
    )
    deleg_inv_entry = (
        ",\n          'bad_lineage_closure', COALESCE((SELECT bad_cnt FROM lineage_diff), 0)"
        ",\n          'agent_grants_without_lineage', pg_catalog.count(*) FILTER (WHERE a.is_agent AND ("
        "a.root_grant_sha256 IS NULL OR NOT EXISTS (SELECT 1 FROM pgcage.grant_lineage gl "
        "WHERE gl.descendant_sha256 = a.token_sha256 AND gl.ancestor_sha256 = a.root_grant_sha256 "
        "AND gl.depth_offset = a.delegation_depth)))"
        # W6 (A-1): a live grant under a revoked ancestor means a subtree revocation missed a descendant.
        ",\n          'live_grant_with_revoked_ancestor', pg_catalog.count(*) FILTER (WHERE EXISTS ("
        "SELECT 1 FROM pgcage.grant_lineage gl JOIN pgcage.grants ga ON ga.token_sha256 = gl.ancestor_sha256 "
        "WHERE gl.descendant_sha256 = a.token_sha256 AND gl.depth_offset > 0 AND ga.revoked_at IS NOT NULL))"
        if spec.delegation_enabled else ""
    )
    deleg_active_cols = (
        "g.token_sha256, g.root_grant_sha256, g.delegation_depth, " if spec.delegation_enabled else ""
    )
    grant_query = enforce_only_ledger_tables(f"""
        {deleg_with} meta AS (
          SELECT tenancy, allow_global_approver, require_on_behalf_of
            FROM pgcage.install_meta LIMIT 1
        ),
        valid_agent AS (
          SELECT 'read:' || r.reader AS sc FROM pgcage.readers r
          UNION ALL
          SELECT 'verb:' || v.verb AS sc FROM pgcage.verbs v
          {"UNION ALL SELECT pg_catalog.unnest(ARRAY['orders:read','refund:request','order:hold'])" if spec.compat_v04 else ""}
        ),
        valid_approver AS (
          SELECT 'approve:' || v.verb AS sc FROM pgcage.verbs v WHERE v.kind = 'outbox'
          UNION ALL
          SELECT 'approve_all:' || v.verb AS sc FROM pgcage.verbs v WHERE v.kind = 'outbox'
          UNION ALL
          SELECT 'reconcile:' || v.verb AS sc FROM pgcage.verbs v WHERE v.kind = 'outbox'
          UNION ALL
          SELECT 'release:' || v.verb AS sc FROM pgcage.verbs v WHERE v.kind = 'hold'
          {"UNION ALL SELECT pg_catalog.unnest(ARRAY['refund:approve','refund:approve:all','order:hold:release','refund:reconcile'])" if spec.compat_v04 else ""}
        ),
        active AS (
          SELECT {deleg_active_cols}g.tenant_id, g.actor, g.on_behalf_of, g.scopes, g.pool_caps, g.minted_by, g.minted_at, g.expires_at,
                 NOT EXISTS (SELECT 1 FROM pg_catalog.unnest(g.scopes) s WHERE s NOT IN (SELECT sc FROM valid_agent)) AS is_agent,
                 NOT EXISTS (SELECT 1 FROM pg_catalog.unnest(g.scopes) s WHERE s NOT IN (SELECT sc FROM valid_approver)) AS is_approver,
                 EXISTS (SELECT 1 FROM pg_catalog.unnest(g.scopes) s WHERE s LIKE 'approve_all:%' OR s = 'refund:approve:all') AS has_global,
                 EXISTS (SELECT 1 FROM pg_catalog.unnest(g.scopes) s WHERE s LIKE 'reconcile:%' OR s = 'refund:reconcile') AS has_reconcile
            FROM pgcage.grants g
           WHERE g.revoked_at IS NULL AND g.expires_at > pg_catalog.statement_timestamp()
        ){deleg_ctes}
        SELECT pg_catalog.jsonb_build_object(
          'ttl_over_28800s', pg_catalog.count(*) FILTER (WHERE a.expires_at - a.minted_at > interval '28800 seconds'
                                                 OR a.expires_at > pg_catalog.statement_timestamp() + interval '28800 seconds'),
          'agent_ttl_over_900s', pg_catalog.count(*) FILTER (WHERE a.is_agent AND (a.expires_at - a.minted_at > interval '900 seconds'
                                                                     OR a.expires_at > pg_catalog.statement_timestamp() + interval '900 seconds')),
          'mixed_or_unknown_scopes', pg_catalog.count(*) FILTER (WHERE NOT (a.is_agent OR a.is_approver) OR (a.is_agent AND a.is_approver)),
          'bad_scope_sets', pg_catalog.count(*) FILTER (WHERE pg_catalog.cardinality(a.scopes) = 0
                                                OR pg_catalog.cardinality(a.scopes) <> (SELECT pg_catalog.count(DISTINCT s) FROM pg_catalog.unnest(a.scopes) s)),
          'agent_without_tenant', pg_catalog.count(*) FILTER (WHERE a.is_agent AND a.tenant_id IS NULL),
          'single_tenant_violation', pg_catalog.count(*) FILTER (WHERE (SELECT tenancy FROM meta) = 'single' AND a.tenant_id IS DISTINCT FROM {_lit(SINGLE_TENANT_SENTINEL)}),
          'reconcile_without_tenant', pg_catalog.count(*) FILTER (WHERE a.has_reconcile AND a.tenant_id IS NULL),
          'global_scope_mismatch', pg_catalog.count(*) FILTER (WHERE (a.tenant_id IS NULL) <> a.has_global),
          'global_scope_disallowed', pg_catalog.count(*) FILTER (WHERE a.has_global AND NOT COALESCE((SELECT allow_global_approver FROM meta), false)),
          'pool_caps_on_approver', pg_catalog.count(*) FILTER (WHERE a.pool_caps IS NOT NULL AND NOT a.is_agent),
          'bad_pool_caps', pg_catalog.count(*) FILTER (WHERE a.pool_caps IS NOT NULL AND (
                                                pg_catalog.jsonb_typeof(a.pool_caps) <> 'object'
                                                OR EXISTS (SELECT 1 FROM pg_catalog.jsonb_each(a.pool_caps) kv
                                                            WHERE kv.key NOT IN (SELECT p.pool FROM pgcage.pools p)
                                                               OR pg_catalog.jsonb_typeof(kv.value) <> 'number'
                                                               OR pg_catalog.scale((kv.value #>> '{{}}')::pg_catalog.numeric) <> 0
                                                               OR (kv.value #>> '{{}}')::pg_catalog.numeric < 0))),
          'minted_in_future', pg_catalog.count(*) FILTER (WHERE a.minted_at > pg_catalog.statement_timestamp()),
          'bad_identity', pg_catalog.count(*) FILTER (WHERE (pg_catalog.length(a.actor) <= 128 AND a.actor !~ '^[!-~]+$')
                                              OR (pg_catalog.octet_length(COALESCE(a.tenant_id, '')) <= 256
                                                  AND (COALESCE(a.tenant_id, 'x') = '' OR COALESCE(a.tenant_id, '') ~ '[\\x01-\\x1f\\x7f]'))
                                              OR (a.on_behalf_of IS NOT NULL AND pg_catalog.length(a.on_behalf_of) <= 128 AND a.on_behalf_of !~ '^[!-~]+$')),
          'bad_minted_by', pg_catalog.count(*) FILTER (WHERE (a.is_agent AND a.minted_by IS DISTINCT FROM {_lit(roles.agent_issuer)})
                                               OR (a.is_approver AND a.minted_by IS DISTINCT FROM {_lit(roles.approver_issuer)})
                                               OR a.minted_by IS NULL OR a.minted_by = '' OR pg_catalog.length(a.minted_by) > 128),
          'identity_too_long', pg_catalog.count(*) FILTER (WHERE pg_catalog.length(a.actor) > 128
                                                   OR pg_catalog.length(COALESCE(a.on_behalf_of, '')) > 128
                                                   OR pg_catalog.octet_length(COALESCE(a.tenant_id, '')) > 256),
          'missing_required_on_behalf_of', pg_catalog.count(*) FILTER (WHERE a.is_agent AND a.on_behalf_of IS NULL AND COALESCE((SELECT require_on_behalf_of FROM meta), false)),
          'agent_grants_without_on_behalf_of', pg_catalog.count(*) FILTER (WHERE a.is_agent AND a.on_behalf_of IS NULL){deleg_inv_entry}
        ) AS invariants FROM active a
    """).strip()

    # Single-pass CTE rewrite (P2/X2 empirically verified: 25 seq scans + 6 external sorts -> 4 scans + 0 sorts!)
    # Also closes P3-11 / L7-1 by reading lock-attested install_meta.upgraded_from_v04 instead of mutable plan_summary!
    # W5 (Neon B-06): an upgraded cage's history may hold v0.4 lease reclaims (CLAIMED -> CLAIMED), a transition no
    # v0.5+ path logs and TRANSITIONS_V5 does not list: there they are not illegal. Keyed on the attested upgrade flag,
    # not spec_rev (the upgrade stamps every NON-executed legacy row rev 1, e.g. one reclaimed and later failed).
    ledger_query = enforce_only_ledger_tables("""
        WITH ev_walk AS (
          SELECT
            e.action_id,
            e.seq,
            e.from_status,
            e.to_status,
            e.actor,
            e.at,
            e.detail,
            pg_catalog.lag(e.to_status) OVER (PARTITION BY e.action_id ORDER BY e.seq) AS prev_to,
            ((e.from_status = 'AWAITING_APPROVAL' AND e.to_status IN ('APPROVED', 'DENIED'))
             OR (e.from_status = 'ACTIVE' AND e.to_status = 'RELEASED')) AS is_dec,
            (e.seq = 1 OR COALESCE(tr.t_outbox, false)) AS ok_outbox,
            (e.seq = 1 OR COALESCE(tr.t_hold, false)) AS ok_hold
          FROM pgcage.action_events e
          LEFT JOIN (
            SELECT t.from_status, t.to_status,
                   pg_catalog.bool_or(t.kind = 'outbox') AS t_outbox,
                   pg_catalog.bool_or(t.kind = 'hold') AS t_hold
              FROM pgcage.transitions t
             GROUP BY t.from_status, t.to_status
          ) tr ON tr.from_status = e.from_status AND tr.to_status = e.to_status
        ),
        ev_agg AS (
          SELECT
            w.action_id,
            pg_catalog.count(*)::pg_catalog.int4 AS n_events,
            pg_catalog.min(w.seq) AS min_seq,
            pg_catalog.max(w.seq) AS max_seq,
            (pg_catalog.array_agg(w.to_status ORDER BY w.seq DESC))[1] AS last_to_status,
            pg_catalog.bool_or(w.seq = 1) AS has_seq1,
            pg_catalog.bool_or(w.seq = 1 AND w.from_status IS NOT NULL) AS bad_first_from,
            pg_catalog.max(w.to_status) FILTER (WHERE w.seq = 1) AS first_to,
            pg_catalog.count(*) FILTER (WHERE w.seq > 1 AND w.from_status IS DISTINCT FROM w.prev_to) AS broken_cnt,
            pg_catalog.count(*) FILTER (WHERE w.seq > 1 AND NOT w.ok_outbox) AS illegal_outbox_cnt,
            pg_catalog.count(*) FILTER (WHERE w.seq > 1 AND NOT w.ok_outbox
                                          AND w.from_status = 'CLAIMED' AND w.to_status = 'CLAIMED') AS v04_reclaim_cnt,
            pg_catalog.count(*) FILTER (WHERE w.seq > 1 AND NOT w.ok_hold) AS illegal_hold_cnt,
            (pg_catalog.array_agg(w.at ORDER BY w.seq DESC) FILTER (WHERE w.to_status = 'EXECUTED'))[1] AS last_exec_at,
            (pg_catalog.array_agg(w.actor ORDER BY w.seq DESC) FILTER (WHERE w.is_dec))[1] AS last_dec_actor,
            -- W16 AB-7a: the verb's projection policy when the action completed (NULL on rows logged before it was)
            pg_catalog.bool_and((w.detail ->> 'requires_projection')::pg_catalog.bool) FILTER (WHERE w.to_status = 'EXECUTED')
              AS exec_req_proj
          FROM ev_walk w
          GROUP BY w.action_id
        ),
        meta_rev AS (
          SELECT
            COALESCE(pg_catalog.max(r.rev), 0) AS head_rev,
            COALESCE((SELECT im.upgraded_from_v04 FROM pgcage.install_meta im LIMIT 1), false) AS upgraded_v04
          FROM pgcage.spec_revisions r
        )
        SELECT pg_catalog.jsonb_build_object(
          'missing_events',
            pg_catalog.count(*) FILTER (WHERE ea.action_id IS NULL),
          'status_mismatch',
            pg_catalog.count(*) FILTER (WHERE ea.action_id IS NOT NULL AND a.status IS DISTINCT FROM ea.last_to_status),
          'seq_gaps',
            pg_catalog.count(*) FILTER (WHERE ea.action_id IS NOT NULL AND (ea.min_seq <> 1 OR ea.max_seq <> ea.n_events)),
          'bad_initial_event',
            pg_catalog.count(*) FILTER (
              WHERE ea.has_seq1 AND (
                ea.bad_first_from
                OR NOT ((v.kind = 'outbox' AND ea.first_to IN ('AWAITING_APPROVAL', 'APPROVED'))
                        OR (v.kind = 'hold' AND ea.first_to = 'ACTIVE'))
              )
            ),
          'broken_event_chain',
            COALESCE(pg_catalog.sum(ea.broken_cnt), 0)::pg_catalog.int8,
          'illegal_transitions',
            COALESCE(pg_catalog.sum(
              CASE WHEN v.kind <> 'outbox' THEN ea.illegal_hold_cnt
                   WHEN mr.upgraded_v04 THEN ea.illegal_outbox_cnt - ea.v04_reclaim_cnt
                   ELSE ea.illegal_outbox_cnt END
            ), 0)::pg_catalog.int8,
          'executed_missing_evidence',
            pg_catalog.count(*) FILTER (
              WHERE a.status = 'EXECUTED'
                AND (a.external_ref IS NULL OR a.external_ref = '' OR a.executed_at IS NULL)
            ),
          'four_eyes_violations',
            pg_catalog.count(*) FILTER (
              WHERE a.approved_by IS NOT NULL
                AND (pg_catalog.lower(pg_catalog.btrim(a.approved_by) COLLATE pg_catalog."C")
                       = pg_catalog.lower(pg_catalog.btrim(a.requested_by) COLLATE pg_catalog."C")
                     OR (a.on_behalf_of IS NOT NULL
                         AND pg_catalog.lower(pg_catalog.btrim(a.approved_by) COLLATE pg_catalog."C")
                             = pg_catalog.lower(pg_catalog.btrim(a.on_behalf_of) COLLATE pg_catalog."C")))
            ),
          'approver_event_mismatch',
            pg_catalog.count(*) FILTER (WHERE a.approved_by IS DISTINCT FROM ea.last_dec_actor),
          'executed_at_drift',
            pg_catalog.count(*) FILTER (
              WHERE a.status = 'EXECUTED'
                AND (ea.last_exec_at IS NULL
                     OR pg_catalog.abs(EXTRACT(epoch FROM (a.executed_at - ea.last_exec_at))) > 60)
            ),
          'amount_args_mismatch',
            pg_catalog.count(*) FILTER (
              WHERE a.args_sha256 IS DISTINCT FROM pg_catalog.sha256(pg_catalog.convert_to(a.args::pg_catalog.text, 'UTF8'::pg_catalog.name))
                 OR (v.amount_arg IS NOT NULL AND a.amount::pg_catalog.text IS DISTINCT FROM (a.args ->> v.amount_arg))
            ),
          'pool_mismatch',
            pg_catalog.count(*) FILTER (WHERE a.pool IS DISTINCT FROM v.pool),
          'subject_key_encoding_bad',
            pg_catalog.count(*) FILTER (
              WHERE (v.table_key IS NOT NULL AND (a.subject_key IS NULL OR a.subject_key !~ '^1\\|[a-z0-9]+:[0-9]+:'))
                 OR (v.subject_mode = 'none' AND a.subject_key IS NOT NULL)
            ),
          'spec_rev_ahead',
            pg_catalog.count(*) FILTER (
              WHERE a.spec_rev > mr.head_rev
                 OR (a.spec_rev < 1 AND NOT mr.upgraded_v04)
            ),
          'receipt_ref_mismatch',
            pg_catalog.count(*) FILTER (
              WHERE pr.action_uid IS NOT NULL AND (
                a.status = 'FAILED'
                OR pr.claim_generation < 1
                OR (a.status = 'EXECUTED' AND a.external_ref IS DISTINCT FROM pr.provider_ref)
                OR (a.status = 'EXECUTED' AND NOT a.projection_confirmed)
                OR pr.claim_generation > a.claim_generation
                OR a.tenant_id IS DISTINCT FROM pr.tenant_id
                OR a.binding IS DISTINCT FROM pr.binding
                OR a.subject_key IS DISTINCT FROM pr.subject_key
                OR a.amount IS DISTINCT FROM pr.amount
              )
            ) + pg_catalog.count(*) FILTER (
              WHERE a.status = 'EXECUTED'
                AND a.spec_rev >= 1
                AND a.projection_confirmed
                AND COALESCE((sr.spec -> 'verbs' -> a.verb ->> 'requires_projection')::pg_catalog.bool, false)
                AND COALESCE(ea.exec_req_proj, NOT EXISTS (
                      SELECT 1 FROM pgcage.spec_revisions s2
                       WHERE s2.rev > a.spec_rev
                         AND (s2.spec -> 'verbs' -> a.verb ->> 'requires_projection')::pg_catalog.bool IS FALSE))
                AND pr.action_uid IS NULL
            ),
          'stale_reconcile_count',
            pg_catalog.count(*) FILTER (
              WHERE a.status = 'RECONCILE_REQUIRED'
                AND a.updated_at < pg_catalog.clock_timestamp() - interval '1 hour'
            ),
          'unprojected_reconciled_count',
            pg_catalog.count(*) FILTER (
              WHERE a.status = 'EXECUTED' AND NOT a.projection_confirmed
            )
        ) AS invariants
        FROM pgcage.actions a
        JOIN pgcage.verbs v ON v.verb = a.verb
        LEFT JOIN ev_agg ea ON ea.action_id = a.id
        LEFT JOIN pgcage.projection_receipts pr ON pr.action_uid = a.action_uid
        LEFT JOIN pgcage.spec_revisions sr ON sr.rev = a.spec_rev
        CROSS JOIN meta_rev mr
    """).strip()

    return [
        f"CREATE OR REPLACE VIEW pgcage.v_grant_invariants WITH (security_barrier = true) AS\n{grant_query};",
        f"CREATE OR REPLACE VIEW pgcage.v_ledger_invariants WITH (security_barrier = true) AS\n{ledger_query};",
        "REVOKE ALL ON pgcage.v_grant_invariants, pgcage.v_ledger_invariants FROM PUBLIC;",
        f"GRANT SELECT ON pgcage.v_grant_invariants, pgcage.v_ledger_invariants TO {_q(roles.auditor)};",
    ]


# ---------------------------------------------------------------------------
# Compiler-Truth Verification for Invariant Views (Closes P3-10 / PC6!)
# ---------------------------------------------------------------------------

REQUIRED_VIEW_TABLE_DEPS: dict[str, frozenset[str]] = {
    "pgcage.v_grant_invariants": frozenset({
        "pgcage.grants",
        "pgcage.install_meta",
        "pgcage.pools",
        "pgcage.readers",
        "pgcage.verbs",
    }),
    "pgcage.v_ledger_invariants": frozenset({
        "pgcage.action_events",
        "pgcage.actions",
        "pgcage.install_meta",
        "pgcage.projection_receipts",
        "pgcage.spec_revisions",
        "pgcage.transitions",
        "pgcage.verbs",
    }),
    "pgcage.v_phantom_invariants": frozenset({
        "pgcage.actions",
        "pgcage.phantom_undo_journal",
        "pgcage.phantom_keys",
        "pgcage.phantom_logins",
        "pgcage.phantom_drafts",
        "pgcage.phantom_tx_gate",
    }),
}

# Every single invariant key must be followed in pg_get_viewdef() by its required structural clause tokens!
# This defeats both whole-view constant-zero swaps AND single-counter forgery across PG 16, 17, and 18.
REQUIRED_GRANT_KEY_CLAUSES: dict[str, tuple[str, ...]] = {
    "ttl_over_28800s": ("count(*)", "28800", "expires_at", "minted_at"),
    "agent_ttl_over_900s": ("count(*)", "is_agent", "900", "expires_at"),
    "mixed_or_unknown_scopes": ("count(*)", "is_agent", "is_approver"),
    "bad_scope_sets": ("count(*)", "cardinality(", "scopes"),
    "agent_without_tenant": ("count(*)", "is_agent", "tenant_id is null"),
    "single_tenant_violation": ("count(*)", "tenancy", "'single'", "is distinct from"),
    "reconcile_without_tenant": ("count(*)", "has_reconcile", "tenant_id is null"),
    "global_scope_mismatch": ("count(*)", "tenant_id is null", "has_global"),
    "global_scope_disallowed": ("count(*)", "has_global", "allow_global_approver"),
    "pool_caps_on_approver": ("count(*)", "pool_caps is not null", "is_agent"),
    "bad_pool_caps": ("count(*)", "pool_caps", "jsonb_each", "scale("),
    "minted_in_future": ("count(*)", "minted_at", "statement_timestamp()"),
    "bad_identity": ("count(*)", "actor", "on_behalf_of", "octet_length"),
    "bad_minted_by": ("count(*)", "minted_by", "is_agent", "is_approver"),
    "identity_too_long": ("count(*)", "length(", "octet_length(", "128", "256"),
    "missing_required_on_behalf_of": ("count(*)", "on_behalf_of is null", "require_on_behalf_of"),
    "agent_grants_without_on_behalf_of": ("count(*)", "is_agent", "on_behalf_of is null"),
}

REQUIRED_LEDGER_KEY_CLAUSES: dict[str, tuple[str, ...]] = {
    "missing_events": ("count(*)", "action_id is null"),
    "status_mismatch": ("count(*)", "status is distinct from"),
    "seq_gaps": ("count(*)", "min_seq <> 1", "max_seq <>"),
    "bad_initial_event": ("count(*)", "has_seq1", "bad_first_from", "'AWAITING_APPROVAL'", "'ACTIVE'"),
    "broken_event_chain": ("sum(", "broken_cnt"),
    "illegal_transitions": ("sum(", "illegal_outbox_cnt", "illegal_hold_cnt"),
    "executed_missing_evidence": ("count(*)", "'EXECUTED'", "external_ref", "executed_at is null"),
    "four_eyes_violations": ("count(*)", "approved_by is not null", "requested_by", "on_behalf_of"),
    "approver_event_mismatch": ("count(*)", "approved_by is distinct from", "last_dec_actor"),
    "executed_at_drift": ("count(*)", "'EXECUTED'", "last_exec_at", "abs("),
    "amount_args_mismatch": ("count(*)", "args_sha256 is distinct from", "sha256(", "amount_arg"),
    "pool_mismatch": ("count(*)", "pool is distinct from"),
    "subject_key_encoding_bad": ("count(*)", "table_key is not null", "subject_key", "subject_mode"),
    "spec_rev_ahead": ("count(*)", "spec_rev >", "head_rev", "upgraded_v04"),
    "receipt_ref_mismatch": ("count(*)", "provider_ref", "projection_confirmed", "requires_projection"),
    "stale_reconcile_count": ("count(*)", "'RECONCILE_REQUIRED'", "clock_timestamp()"),
    "unprojected_reconciled_count": ("count(*)", "'EXECUTED'", "projection_confirmed"),
}

REQUIRED_LEDGER_PREAMBLE_TOKENS: tuple[str, ...] = (
    "lag(",
    "from only pgcage.action_events",
    "from only pgcage.transitions",
    "from only pgcage.actions",
    "from only pgcage.install_meta",
    "upgraded_from_v04",
    "join only pgcage.projection_receipts",
    "from only pgcage.spec_revisions",
)

REQUIRED_GRANT_PREAMBLE_TOKENS: tuple[str, ...] = (
    "from only pgcage.grants",
    "from only pgcage.install_meta",
    "from only pgcage.verbs",
    "from only pgcage.readers",
    "revoked_at is null",
    "statement_timestamp()",
)

REQUIRED_PHANTOM_PREAMBLE_TOKENS: tuple[str, ...] = (
    "from only pgcage.actions",
    "from only pgcage.phantom_undo_journal",
    "from only pgcage.phantom_keys",
    "from only pgcage.phantom_logins",
    "from only pgcage.phantom_drafts",
    "from only pgcage.phantom_tx_gate",
)

REQUIRED_PHANTOM_KEY_CLAUSES: dict[str, tuple[str, ...]] = {
    "orphan_phantom_exec_actions": ("count(*)", "'EXECUTED'", "'phantom_apply'", "'phantom_undo'", "phantom_undo_journal"),
    "orphan_undo_journal_rows": ("count(*)", "phantom_undo_journal", "'EXECUTED'", "'phantom_apply'", "'phantom_undo'"),
    "bad_provider_ref": ("count(*)", "provider_ref", "'phantom:'", "diff_sha256"),
    "multiple_signing_keys": ("count(*)", "phantom_keys", "signing"),
    "login_oid_drift": ("count(*)", "phantom_logins", "pg_roles", "role_oid"),
    "bound_draft_mismatch": ("count(*)", "phantom_drafts", "action_uid is not null"),
    "lingering_tx_gate_rows": ("count(*)", "phantom_tx_gate"),
}


_PHANTOM_VIEW_TOKEN_RE = re.compile(
    r"'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"|<>|!=|\|\||::|<=|>=|[A-Za-z_][A-Za-z0-9_$]*|[0-9]+|[(),.*=<>\[\];]"
)

_EXPECTED_PHANTOM_VIEW_SQL = """
SELECT
  (SELECT count(*)::int8 FROM ONLY pgcage.actions a
    WHERE a.status = 'EXECUTED' AND a.verb IN ('phantom_apply', 'phantom_undo')
      AND NOT EXISTS (SELECT 1 FROM ONLY pgcage.phantom_undo_journal j
                       WHERE j.action_uid = a.action_uid
                         AND j.claim_generation = a.claim_generation
                         AND j.provider_ref = a.external_ref)) AS orphan_phantom_exec_actions,
  (SELECT count(*)::int8 FROM ONLY pgcage.phantom_undo_journal j
    WHERE NOT EXISTS (SELECT 1 FROM ONLY pgcage.actions a
                       WHERE a.action_uid = j.action_uid
                         AND a.status = 'EXECUTED'
                         AND a.verb IN ('phantom_apply', 'phantom_undo')
                         AND a.claim_generation = j.claim_generation
                         AND a.external_ref = j.provider_ref)) AS orphan_undo_journal_rows,
  (SELECT count(*)::int8 FROM ONLY pgcage.phantom_undo_journal j
    WHERE j.provider_ref IS DISTINCT FROM ('phantom:' || j.draft_uid::text || ':' || encode(j.diff_sha256, 'hex'))) AS bad_provider_ref,
  (CASE WHEN (SELECT count(*) FROM ONLY pgcage.phantom_keys WHERE signing) = 1 THEN 0::int8 ELSE 1::int8 END) AS multiple_signing_keys,
  (SELECT count(*)::int8 FROM ONLY pgcage.phantom_logins pl
    WHERE NOT EXISTS (SELECT 1 FROM pg_roles r WHERE r.oid = pl.role_oid AND r.rolname = pl.rolname)) AS login_oid_drift,
  (SELECT count(*)::int8 FROM ONLY pgcage.phantom_drafts d
    WHERE d.action_uid IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM ONLY pgcage.actions a WHERE a.action_uid = d.action_uid)) AS bound_draft_mismatch,
  (SELECT count(*)::int8 FROM ONLY pgcage.phantom_tx_gate) AS lingering_tx_gate_rows
"""


def _canonical_phantom_view_tokens(sql: str) -> tuple[str, ...] | None:
    """Normalize PG 16/17/18 `pg_get_viewdef('pgcage.v_phantom_invariants', true)` into a strict canonical token tuple.

    Preserves single-quoted string literals verbatim; rejects any unbalanced parens or unknown characters;
    unifies PG deparse idioms (`pg_catalog.` prefix, `bigint`/`int8`, `'lit'::text`, `= ANY (ARRAY[...])` vs `IN (...)`,
    `phantom_keys.signing` vs `signing`, and grouping parens) so ANY added/removed/altered predicate fails closed!
    """
    pos = 0
    raw: list[str] = []
    n = len(sql)
    while pos < n:
        if sql[pos].isspace():
            pos += 1
            continue
        m = _PHANTOM_VIEW_TOKEN_RE.match(sql, pos)
        if m is None:
            return None
        tok = m.group(0)
        pos = m.end()
        if tok.startswith("'"):
            raw.append(tok)
        elif tok.startswith('"'):
            raw.append(tok[1:-1].replace('""', '"').lower())
        else:
            raw.append(tok.lower())
    # Drop trailing semicolon if present and verify balanced parentheses
    while raw and raw[-1] == ";":
        raw.pop()
    depth = 0
    for tok in raw:
        if tok == "(":
            depth += 1
        elif tok == ")":
            depth -= 1
            if depth < 0:
                return None
    if depth != 0:
        return None
    # Pass 1a: strip parens (balanced already verified), strip pg_catalog. prefix, map bigint -> int8
    step1: list[str] = []
    i = 0
    m_len = len(raw)
    while i < m_len:
        t = raw[i]
        if t in ("(", ")"):
            i += 1
            continue
        if t == "pg_catalog" and i + 1 < m_len and raw[i + 1] == ".":
            i += 2
            continue
        if t == "bigint":
            step1.append("int8")
            i += 1
            continue
        step1.append(t)
        i += 1
    # Pass 1b: strip redundant ::text on string literals, redundant ::int8 / AS count on count(*), and phantom_keys.signing
    toks: list[str] = []
    i = 0
    s_len = len(step1)
    while i < s_len:
        t = step1[i]
        if t == "phantom_keys" and i + 2 < s_len and step1[i + 1] == "." and step1[i + 2] == "signing":
            toks.append("signing")
            i += 3
            continue
        if t == "::" and i + 1 < s_len and step1[i + 1] == "text" and toks and toks[-1].startswith("'"):
            i += 2
            continue
        if t == "::" and i + 1 < s_len and step1[i + 1] == "int8" and len(toks) >= 2 and toks[-2:] == ["count", "*"]:
            i += 2
            continue
        if t == "as" and i + 1 < s_len and step1[i + 1] == "count" and len(toks) >= 2 and toks[-2:] == ["count", "*"]:
            i += 2
            continue
        toks.append(t)
        i += 1
    # Pass 2: normalize `= any array [ lit1 , lit2 ]` -> `in lit1 , lit2`
    out: list[str] = []
    i = 0
    t_len = len(toks)
    while i < t_len:
        if i + 3 < t_len and toks[i] == "=" and toks[i + 1] == "any" and toks[i + 2] == "array" and toks[i + 3] == "[":
            end_br = i + 4
            while end_br < t_len and toks[end_br] != "]":
                end_br += 1
            if end_br < t_len:
                out.append("in")
                out.extend(toks[i + 4:end_br])
                i = end_br + 1
                continue
        out.append(toks[i])
        i += 1
    return tuple(out)


_EXPECTED_PHANTOM_VIEW_TOKENS = _canonical_phantom_view_tokens(_EXPECTED_PHANTOM_VIEW_SQL)


def verify_invariant_view_truth(
    vfqn: str,
    viewdef: str,
    table_deps: set[str],
    roles: V5RoleRegistry,
    *,
    delegation: bool = False,
) -> list[str]:
    """Verify a live invariant view matches compiler structural ground truth (closes P3-10 / PC6!).

    Returns a list of error reason strings (empty list == verified valid).
    """
    errors: list[str] = []
    req_deps = REQUIRED_VIEW_TABLE_DEPS.get(vfqn)
    if req_deps is None:
        return [f"unknown invariant view {vfqn}"]
    if delegation and vfqn == "pgcage.v_grant_invariants":
        req_deps = req_deps | frozenset({"pgcage.grant_lineage"})
    missing_deps = sorted(req_deps - table_deps)
    if missing_deps:
        errors.append(f"{vfqn} missing required table dependencies: {missing_deps}")

    # Normalize whitespace outside string literals for deterministic PG 16/17/18 token inspection.
    norm_low = " ".join(viewdef.split()).lower()
    # Keep original case inside single-quoted literals for status strings.
    norm_orig = " ".join(viewdef.split())

    if vfqn == "pgcage.v_phantom_invariants":
        # Sol P1-08: v_phantom_invariants has zero per-install dynamic identifiers, so enforce exact canonical
        # token-stream equivalence (rejects ANY injected `AND false`, `LIMIT 0`, altered predicate, or extra column on standby!).
        got_tokens = _canonical_phantom_view_tokens(viewdef)
        if got_tokens is None or got_tokens != _EXPECTED_PHANTOM_VIEW_TOKENS:
            errors.append(f"{vfqn} canonical definition diverges from compiler truth")
        return errors

    preamble_tokens = (
        REQUIRED_LEDGER_PREAMBLE_TOKENS if vfqn == "pgcage.v_ledger_invariants" else REQUIRED_GRANT_PREAMBLE_TOKENS
    )
    for tok in preamble_tokens:
        if tok not in norm_low:
            errors.append(f"{vfqn} missing required structural clause {tok!r}")

    if vfqn == "pgcage.v_grant_invariants":
        for issuer_role in (roles.agent_issuer, roles.approver_issuer):
            if f"'{issuer_role}'" not in norm_orig:
                errors.append(f"{vfqn} missing pinned issuer role {issuer_role!r}")

    key_clauses = (
        REQUIRED_LEDGER_KEY_CLAUSES
        if vfqn == "pgcage.v_ledger_invariants"
        else (
            {**REQUIRED_GRANT_KEY_CLAUSES, "bad_lineage_closure": ("lineage_diff", "bad_cnt"),
             "agent_grants_without_lineage": ("count(*)", "is_agent", "grant_lineage", "root_grant_sha256"),
             "live_grant_with_revoked_ancestor": ("count(*)", "grant_lineage", "depth_offset > 0", "revoked_at is not null")}
            if delegation
            else REQUIRED_GRANT_KEY_CLAUSES
        )
    )
    # Locate every `'key'::text` (or `'key'`) inside jsonb_build_object and verify its own value slice!
    jbo_idx = norm_low.rfind("jsonb_build_object(")
    if jbo_idx < 0:
        errors.append(f"{vfqn} missing jsonb_build_object(...) projection")
        return errors
    jbo_tail_orig = norm_orig[jbo_idx:]
    jbo_tail_low = norm_low[jbo_idx:]

    # Build ordered offsets for each declared key in the jsonb_build_object call
    positions: list[tuple[int, str]] = []
    for k in key_clauses:
        m = re.search(rf"'{re.escape(k)}'(?:::text)?\s*,", jbo_tail_low)
        if m is None:
            errors.append(f"{vfqn} missing counter key {k!r}")
        else:
            positions.append((m.start(), k))
    positions.sort()

    for idx_pos, (start, k) in enumerate(positions):
        end = positions[idx_pos + 1][0] if idx_pos + 1 < len(positions) else len(jbo_tail_orig)
        slice_orig = jbo_tail_orig[start:end]
        slice_low = jbo_tail_low[start:end]
        for req_tok in key_clauses[k]:
            hay = slice_orig if any(c.isupper() for c in req_tok) else slice_low
            if req_tok not in hay:
                errors.append(f"{vfqn}.{k} missing required expression token {req_tok!r}")

    return errors


def render_canonical_invariant_view_temp_sql(spec: CageSpec, roles: V5RoleRegistry) -> dict[str, tuple[str, str]]:
    """Return `{vfqn: (temp_view_name, create_temp_view_sql)}` for exact same-server deparse verification (PC6 / Sol #1 / Opus #4)."""
    stmts = render_v5_invariant_views_sql(spec, roles)
    out: dict[str, tuple[str, str]] = {}
    for stmt in stmts:
        if "CREATE OR REPLACE VIEW pgcage.v_grant_invariants" in stmt:
            out["pgcage.v_grant_invariants"] = (
                "_pgcage_canon_v_grant_invariants",
                stmt.replace(
                    "CREATE OR REPLACE VIEW pgcage.v_grant_invariants",
                    "CREATE TEMP VIEW _pgcage_canon_v_grant_invariants",
                    1,
                ),
            )
        elif "CREATE OR REPLACE VIEW pgcage.v_ledger_invariants" in stmt:
            out["pgcage.v_ledger_invariants"] = (
                "_pgcage_canon_v_ledger_invariants",
                stmt.replace(
                    "CREATE OR REPLACE VIEW pgcage.v_ledger_invariants",
                    "CREATE TEMP VIEW _pgcage_canon_v_ledger_invariants",
                    1,
                ),
            )
    return out


def schema_ir_digest(spec: CageSpec, roles: V5RoleRegistry) -> str:
    """Deterministic digest of the Schema IR (states, transitions, indexes, constraints, invariant views).

    Decoupled from `PGCAGE_VERSION` so patch releases with identical SQL/IR never break `pgcage check`!
    """
    payload = json.dumps(
        {
            "schema_version": ENGINE_SCHEMA_VERSION,
            "action_states": list(ACTION_STATES_V5),
            "transitions": list(TRANSITIONS_V5),
            "ledger_indexes": [
                {"table": ix.table, "name": ix.name, "sql": ix.create_sql, "unique": ix.unique}
                for ix in LEDGER_INDEXES_V5
            ],
            "ledger_constraints": dict(sorted(V5_EXPECTED_LEDGER_CONSTRAINTS.items())),
            "claim_cursors_ddl": CLAIM_CURSORS_TABLE_DDL,
            "invariant_views_sql": render_v5_invariant_views_sql(spec, roles),
            **({"delegation": {
                "grant_columns_ddl": list(DELEGATION_GRANT_COLUMNS_DDL),
                "lineage_table_ddl": DELEGATION_LINEAGE_TABLE_DDL,
                "indexes": [
                    {"table": ix.table, "name": ix.name, "sql": ix.create_sql, "unique": ix.unique}
                    for ix in DELEGATION_INDEXES
                ],
                "constraints": dict(sorted(DELEGATION_EXTRA_CONSTRAINTS.items())),
            }} if spec.delegation_enabled else {}),
            **({"phantom": {
                "schema_version": PHANTOM_SCHEMA_VERSION,
                "constraints": dict(sorted(PHANTOM_EXTRA_CONSTRAINTS.items())),
                "indexes": dict(sorted(PHANTOM_EXTRA_INDEXES.items())),
            }} if spec.phantom_enabled else {}),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()

"""The ONE registry every role name, routine signature and login surface is generated from (S12).

Roles are cluster-global in PostgreSQL, so every cage role carries a configurable per-database
prefix (default ``pgcage``). Two databases in the same cluster install side by side with
different prefixes. Schemas are per-database and keep fixed names.

Internal definers (NOLOGIN NOINHERIT NOBYPASSRLS, nobody keeps SET or INHERIT on them):
  <prefix>_owner      owns the schemas, the ledger tables, the grant verifier, invariant counters
                      and internal helpers
  <prefix>_reader_fn  the ONLY cage role that touches the customer table (S15, S25). Owns the
                      masked agent reads (get_order, list_orders) and the internal
                      `pgcage._read_order_for_write` helper (EXECUTE for <prefix>_writer_fn only).
                      Column SELECT on the seven contract columns of the target + EXECUTE on the
                      verifier and the contract guard, and ZERO privileges on any ledger table.
  <prefix>_writer_fn  owns the agent writes (request_refund, hold_order); ZERO privileges on the
                      customer table: it learns about an order only through the reader helper
  <prefix>_ops_fn     owns the split issuer, approver, reconciler, admin, worker and expiry routines

Logins (NOINHERIT NOBYPASSRLS, role-level timeouts; 11 roles total in v0.4.0):
  <prefix>_exec             the agent (shared, pooled)
  <prefix>_approver         human approver & reconciler (authenticates each call with a grant)
  <prefix>_worker           worker state transitions (claim / finish / fail / expire)
  <prefix>_agent_issuer     mints & revokes agent-scope grants only (tenant-scoped, <= 900s)
  <prefix>_approver_issuer  mints & revokes approver/reconcile grants only (<= 8h)
  <prefix>_admin            audited ops plane (set_tenant_limits with FOR UPDATE, universal revoke)
  <prefix>_auditor          read-only CI / check identity (policy/meta SELECT + counts-only
                            invariants; ZERO access to raw grants, actions or action_events)
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

CAGE_SCHEMAS = ("pgcage", "pgcage_api", "agent_api")
LEDGER_TABLES = ("pgcage.grants", "pgcage.verbs", "pgcage.tenant_limits", "pgcage.action_states",
                 "pgcage.transitions", "pgcage.actions", "pgcage.action_events", "pgcage.admin_events",
                 "pgcage.install_meta")
AUDITOR_READ_TABLES = frozenset({"pgcage.install_meta", "pgcage.verbs", "pgcage.transitions",
                                 "pgcage.action_states", "pgcage.tenant_limits"})

# Routine signatures exactly as `regprocedure::text` prints them with search_path = pg_catalog.
SIG_GET_ORDER = "agent_api.get_order(text,bigint)"
SIG_LIST_ORDERS = "agent_api.list_orders(text,integer)"
SIG_REQUEST_REFUND = "pgcage_api.request_refund(text,text,bigint,bigint,text)"
SIG_HOLD_ORDER = "pgcage_api.hold_order(text,text,bigint,text)"
SIG_RELEASE_HOLD = "pgcage_api.release_hold(text,bigint,text)"
SIG_LIST_PENDING = "pgcage_api.list_pending_actions(text,integer)"
SIG_DECIDE = "pgcage_api.decide_action(text,bigint,text,text)"
SIG_RESOLVE_RECONCILE = "pgcage_api.resolve_reconcile(text,uuid,integer,text,text,text,boolean)"
SIG_EXPIRE = "pgcage_api.expire_stale_actions(integer)"
SIG_MINT_AGENT = "pgcage_api.mint_agent_grant(bytea,text,text,text[],integer,bigint,text,text)"
SIG_MINT_APPROVER = "pgcage_api.mint_approver_grant(bytea,text,text,text[],integer,text)"
SIG_REVOKE_AGENT = "pgcage_api.revoke_agent_grant(bytea)"
SIG_REVOKE_APPROVER = "pgcage_api.revoke_approver_grant(bytea)"
SIG_REVOKE_ADMIN = "pgcage_api.revoke_grant(bytea,text)"
SIG_SET_LIMITS = "pgcage_api.set_tenant_limits(text,text,bigint,integer,boolean,text,boolean)"
SIG_CLAIM = "pgcage_api.claim_next_action(text,integer)"
SIG_FINISH = "pgcage_api.finish_action(uuid,integer,text)"
SIG_FAIL = "pgcage_api.fail_action(uuid,integer,text,boolean,boolean)"
SIG_VERIFY = "pgcage._verify_grant(text,text[])"
SIG_LOG = "pgcage._log_transition(bigint,text,text,text,text,text,jsonb)"
SIG_CONTRACT = "pgcage._target_contract_ok()"
SIG_READ_FOR_WRITE = "pgcage._read_order_for_write(text,bigint)"
SIG_GRANT_INVARIANTS = "pgcage.grant_invariants()"
SIG_LEDGER_INVARIANTS = "pgcage.ledger_invariants()"

READER_ROUTINES = (SIG_GET_ORDER, SIG_LIST_ORDERS)
READER_INTERNAL = (SIG_READ_FOR_WRITE,)                 # owned by reader_fn, EXECUTE for writer_fn only
WRITER_ROUTINES = (SIG_REQUEST_REFUND, SIG_HOLD_ORDER)
AGENT_ROUTINES = (*READER_ROUTINES, *WRITER_ROUTINES)
OPS_ROUTINES = (SIG_RELEASE_HOLD, SIG_LIST_PENDING, SIG_DECIDE, SIG_RESOLVE_RECONCILE, SIG_EXPIRE,
                SIG_MINT_AGENT, SIG_MINT_APPROVER, SIG_REVOKE_AGENT, SIG_REVOKE_APPROVER,
                SIG_REVOKE_ADMIN, SIG_SET_LIMITS, SIG_CLAIM, SIG_FINISH, SIG_FAIL)
AUDITOR_ROUTINES = (SIG_GRANT_INVARIANTS, SIG_LEDGER_INVARIANTS)
OWNER_ROUTINES = (SIG_VERIFY, SIG_LOG, SIG_CONTRACT, *AUDITOR_ROUTINES)
INVOKER_ROUTINES = frozenset({SIG_LOG, SIG_CONTRACT})   # every other cage routine is SECURITY DEFINER
ALL_ROUTINES = (*AGENT_ROUTINES, *READER_INTERNAL, *OPS_ROUTINES, *OWNER_ROUTINES)

# The target-table contract (S15, H8): the only columns the cage ever reads, and the exact
# built-in pg_catalog types it evaluates them as. `tenant` stands for the configured tenant column.
CONTRACT_TYPES: dict[str, frozenset[str]] = {
    "id": frozenset({"smallint", "integer", "bigint"}),
    "tenant": frozenset({"text", "character varying"}),
    "customer_email": frozenset({"text", "character varying"}),
    "total_cents": frozenset({"smallint", "integer", "bigint", "numeric"}),
    "refunded_cents": frozenset({"smallint", "integer", "bigint", "numeric"}),
    "status": frozenset({"text", "character varying"}),
    "updated_at": frozenset({"timestamp with time zone", "timestamp without time zone"}),
}
CONTRACT_NOT_NULL = frozenset({"total_cents", "refunded_cents"})
CONTRACT_DETERMINISTIC = frozenset({"tenant", "customer_email", "status"})
READER_COLUMNS = ("id", "tenant", "customer_email", "total_cents", "refunded_cents", "status", "updated_at")
# Columns `pgcage._read_order_for_write` reads for the writer (a subset of READER_COLUMNS: the
# writer itself holds NO privilege on the target, S25).
WRITE_PATH_COLUMNS = ("id", "tenant", "total_cents", "refunded_cents", "status")
# Columns the reference worker's projection uses (S24, R6C1-7): pinned HARD by M1 and, when a
# refunds table is recorded, required with a built-in type by H8.
WORKER_TARGET_COLUMNS = ("lock_version",)
REFUNDS_CONTRACT = ("id", "action_uid", "tenant_id", "order_id", "amount_cents", "provider_ref")
INTEGER_TYPES = frozenset({"smallint", "integer", "bigint"})
LOCK_VERSION_TYPES = INTEGER_TYPES | {"numeric"}
REFUNDS_TYPES: dict[str, frozenset[str] | None] = {
    "id": None,
    "action_uid": frozenset({"uuid"}),
    "tenant_id": frozenset({"text", "character varying"}),
    "order_id": INTEGER_TYPES,
    "amount_cents": frozenset({"smallint", "integer", "bigint", "numeric"}),
    "provider_ref": frozenset({"text", "character varying"}),
}


def contract_columns(tenant_column: str, names: tuple[str, ...] = READER_COLUMNS) -> list[str]:
    """Contract column names with the configured tenant column substituted."""
    return [tenant_column if c == "tenant" else c for c in names]


_PREFIX_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")


@dataclass(frozen=True)
class RoleRegistry:
    prefix: str = "pgcage"

    def __post_init__(self) -> None:
        if not isinstance(self.prefix, str) or not _PREFIX_RE.fullmatch(self.prefix):
            raise ValueError("role_prefix must match ^[a-z][a-z0-9_]{0,39}$ (lowercase, no quoting needed)")

    # -- names ---------------------------------------------------------------------------------
    @property
    def owner(self) -> str:
        return f"{self.prefix}_owner"

    @property
    def reader_fn(self) -> str:
        return f"{self.prefix}_reader_fn"

    @property
    def writer_fn(self) -> str:
        return f"{self.prefix}_writer_fn"

    @property
    def ops_fn(self) -> str:
        return f"{self.prefix}_ops_fn"

    @property
    def exec(self) -> str:
        return f"{self.prefix}_exec"

    @property
    def approver(self) -> str:
        return f"{self.prefix}_approver"

    @property
    def agent_issuer(self) -> str:
        return f"{self.prefix}_agent_issuer"

    @property
    def approver_issuer(self) -> str:
        return f"{self.prefix}_approver_issuer"

    @property
    def admin(self) -> str:
        return f"{self.prefix}_admin"

    @property
    def auditor(self) -> str:
        return f"{self.prefix}_auditor"

    @property
    def worker(self) -> str:
        return f"{self.prefix}_worker"

    @property
    def policy_name(self) -> str:
        return f"{self.prefix}_cage_read"

    # -- groups --------------------------------------------------------------------------------
    @property
    def definers(self) -> tuple[str, str, str, str]:
        return (self.owner, self.reader_fn, self.writer_fn, self.ops_fn)

    @property
    def routine_owners(self) -> tuple[str, str, str]:
        return (self.reader_fn, self.writer_fn, self.ops_fn)

    @property
    def target_readers(self) -> tuple[str]:
        """The ONE definer that holds column SELECT on the customer table (and nothing else there)."""
        return (self.reader_fn,)

    @property
    def api_logins(self) -> tuple[str, ...]:
        """Logins granted USAGE on pgcage_api."""
        return (self.exec, self.approver, self.agent_issuer, self.approver_issuer, self.admin, self.worker)

    @property
    def logins(self) -> tuple[str, ...]:
        return (self.exec, self.approver, self.agent_issuer, self.approver_issuer, self.admin,
                self.auditor, self.worker)

    @property
    def all(self) -> tuple[str, ...]:
        return (*self.definers, *self.logins)

    # -- contract ------------------------------------------------------------------------------
    def login_surface(self) -> dict[str, frozenset[str]]:
        """Exactly which cage routines each login may EXECUTE (H4)."""
        return {
            self.exec: frozenset(AGENT_ROUTINES),
            self.approver: frozenset({SIG_LIST_PENDING, SIG_DECIDE, SIG_RELEASE_HOLD, SIG_RESOLVE_RECONCILE}),
            self.agent_issuer: frozenset({SIG_MINT_AGENT, SIG_REVOKE_AGENT}),
            self.approver_issuer: frozenset({SIG_MINT_APPROVER, SIG_REVOKE_APPROVER}),
            self.admin: frozenset({SIG_SET_LIMITS, SIG_REVOKE_ADMIN}),
            self.auditor: frozenset(AUDITOR_ROUTINES),
            self.worker: frozenset({SIG_CLAIM, SIG_FINISH, SIG_FAIL, SIG_EXPIRE}),
        }

    def routine_owner(self) -> dict[str, str]:
        out = {sig: self.reader_fn for sig in (*READER_ROUTINES, *READER_INTERNAL)}
        out.update({sig: self.writer_fn for sig in WRITER_ROUTINES})
        out.update({sig: self.ops_fn for sig in OPS_ROUTINES})
        out.update({sig: self.owner for sig in OWNER_ROUTINES})
        return out

    def internal_execute(self) -> dict[str, frozenset[str]]:
        """Internal routines and the only cage roles allowed to EXECUTE them (besides the owner)."""
        return {
            SIG_VERIFY: frozenset({self.owner, self.reader_fn, self.writer_fn, self.ops_fn}),
            SIG_LOG: frozenset({self.owner, self.ops_fn}),
            SIG_CONTRACT: frozenset({self.owner, self.reader_fn}),
            SIG_READ_FOR_WRITE: frozenset({self.reader_fn, self.writer_fn}),
            SIG_GRANT_INVARIANTS: frozenset({self.owner, self.auditor}),
            SIG_LEDGER_INVARIANTS: frozenset({self.owner, self.auditor}),
        }

    def auditor_ledger_privileges(self) -> dict[str, frozenset[str]]:
        """Exact read-only policy/metadata privileges of <prefix>_auditor (ZERO access to raw
        grants, actions, action_events, or admin_events)."""
        return {tbl: frozenset({"SELECT"}) for tbl in AUDITOR_READ_TABLES}

    def ledger_privileges(self) -> dict[str, dict[str, frozenset[str]]]:
        """Exact effective table privileges of the routine owners on the ledger (H3)."""
        a, o = self.writer_fn, self.ops_fn
        return {
            "pgcage.grants": {o: frozenset({"SELECT", "INSERT", "UPDATE"})},
            "pgcage.verbs": {a: frozenset({"SELECT"}), o: frozenset({"SELECT"})},
            "pgcage.tenant_limits": {a: frozenset({"SELECT", "INSERT", "UPDATE"}),
                                     o: frozenset({"SELECT", "INSERT", "UPDATE"})},
            "pgcage.action_states": {a: frozenset({"SELECT"}), o: frozenset({"SELECT"})},
            "pgcage.transitions": {o: frozenset({"SELECT"})},
            "pgcage.actions": {a: frozenset({"SELECT", "INSERT"}), o: frozenset({"SELECT", "UPDATE"})},
            "pgcage.action_events": {a: frozenset({"INSERT"}), o: frozenset({"SELECT", "INSERT"})},
            "pgcage.admin_events": {o: frozenset({"INSERT"})},
            "pgcage.install_meta": {o: frozenset({"SELECT"})},
        }

    def ledger_acl_shape(self) -> dict[str, dict[str, dict[str, Any]]]:
        """The exact ACL SHAPE of the routine owners on the ledger (H3, R6C1-9)."""
        a, o = self.writer_fn, self.ops_fn

        def shape(table: set[str], **cols: tuple[str, ...]) -> dict[str, Any]:
            return {"table": frozenset(table), "columns": {p.upper(): frozenset(c) for p, c in cols.items()}}

        return {
            "pgcage.grants": {o: shape({"INSERT"}, select=("token_sha256", "scopes", "revoked_at", "expires_at"),
                                       update=("revoked_at",))},
            "pgcage.verbs": {a: shape({"SELECT"}), o: shape({"SELECT"})},
            "pgcage.tenant_limits": {a: shape({"SELECT", "INSERT"}, update=("tenant_id",)),
                                     o: shape({"SELECT", "INSERT"}, update=("tenant_id", "cap_cents", "cap_count", "paused"))},
            "pgcage.action_states": {a: shape({"SELECT"}), o: shape({"SELECT"})},
            "pgcage.transitions": {o: shape({"SELECT"})},
            "pgcage.actions": {a: shape({"SELECT", "INSERT"}),
                               o: shape({"SELECT"}, update=("status", "approved_by", "external_ref", "error_message",
                                                            "claim_generation", "attempts", "claimed_until",
                                                            "provider_idem_key", "dispatch_uncertain", "expires_at",
                                                            "executed_at", "projection_confirmed", "updated_at"))},
            "pgcage.action_events": {a: shape({"INSERT"}), o: shape({"SELECT", "INSERT"})},
            "pgcage.admin_events": {o: shape({"INSERT"})},
            "pgcage.install_meta": {o: shape({}, select=("allow_global_approver", "require_on_behalf_of"))},
        }


# ----------------------------------------------------------------------------------------------
# v0.5.0 generalized 10 + N role topology (GD-04, live Exploit D1: per-binding reader isolation)
# ----------------------------------------------------------------------------------------------

V5_LEDGER_TABLES = (
    "pgcage.kinds", "pgcage.action_states", "pgcage.transitions", "pgcage.pools",
    "pgcage.bound_tables", "pgcage.verbs", "pgcage.verb_blocks", "pgcage.readers",
    "pgcage.projectors", "pgcage.spec_revisions", "pgcage.tenant_controls",
    "pgcage.tenant_limits", "pgcage.grants", "pgcage.actions",
    "pgcage.projection_receipts", "pgcage.action_events", "pgcage.admin_events",
    "pgcage.install_meta",
    # W2 Fork 2A: zero-column, zero-row private coordination relation. Runtime entrypoints take
    # ACCESS SHARE; migrations/uninstall take a non-queuing ACCESS EXCLUSIVE (replaces advisory keys).
    "pgcage.coord_lock",
    # W4 (Sol A1 / Opus F1 / Neon A-05): server-side per-verb claim fairness cursor. A session GUC was wiped by
    # PgBouncer `DISCARD ALL`; this owner-owned row survives poolers. `<prefix>_ops_fn` (claim_v1) reads/writes it.
    "pgcage.claim_cursors",
)
# Opt-in `[delegation]` ledger table (owner-only, zero non-owner ACLs; bounded closure, depth <= 8).
V5_DELEGATION_TABLES = ("pgcage.grant_lineage",)
# Opt-in `[phantom]` (UNCOMMITTABLE Mode B) ledger tables.
V5_PHANTOM_TABLES = (
    "pgcage.phantom_meta",
    "pgcage.phantom_logins",
    "pgcage.phantom_tables",
    "pgcage.phantom_keys",
    "pgcage.phantom_bind",
    "pgcage.phantom_tx_gate",
    "pgcage.phantom_refuse_once",
    "pgcage.phantom_cap",
    "pgcage.phantom_apply_ctx",
    "pgcage.phantom_drafts",
    "pgcage.phantom_undo_journal",
)


def v5_ledger_tables(delegation: bool = False, *, phantom: bool = False) -> tuple[str, ...]:
    """All compiler-owned ledger tables (plus delegation/phantom tables when enabled)."""
    out = V5_LEDGER_TABLES
    if delegation:
        out = (*out, *V5_DELEGATION_TABLES)
    if phantom:
        out = (*out, *V5_PHANTOM_TABLES)
    return out


V5_AUDITOR_READ_TABLES = frozenset({
    "pgcage.install_meta", "pgcage.kinds", "pgcage.action_states", "pgcage.transitions",
    "pgcage.pools", "pgcage.bound_tables", "pgcage.verbs", "pgcage.verb_blocks",
    "pgcage.readers", "pgcage.projectors", "pgcage.spec_revisions", "pgcage.tenant_limits",
    "pgcage.coord_lock", "pgcage.claim_cursors",
})
V5_PHANTOM_AUDITOR_READ_TABLES = frozenset({
    "pgcage.phantom_meta", "pgcage.phantom_logins", "pgcage.phantom_tables",
})

# Frozen v0.5.x public wire signatures (GD-07: zero signature churn across spec migrations!)
V5_SIG_GET = "agent_api.get_v1(text,text,jsonb)"
V5_SIG_LIST = "agent_api.list_v1(text,text,jsonb)"
V5_SIG_DESCRIBE = "agent_api.describe_v1(text)"
V5_SIG_ACTION_STATUS = "agent_api.action_status_v1(text,text)"
V5_SIG_ACTION_STATUS_BY_UID = "agent_api.action_status_by_uid_v1(text,uuid)"
V5_SIG_SUBMIT = "pgcage_api.submit_v1(text,text,text,jsonb)"
V5_SIG_LIST_PENDING = "pgcage_api.list_pending_v1(text,text,integer)"
V5_SIG_DECIDE = "pgcage_api.decide_v1(text,uuid,text,text,text)"
V5_SIG_RELEASE_HOLD = "pgcage_api.release_hold_v1(text,uuid,text)"
V5_SIG_LIST_HOLDS = "pgcage_api.list_holds_v1(text,text,integer)"
V5_SIG_LIST_RECONCILE = "pgcage_api.list_reconcile_v1(text,text,integer)"
V5_SIG_GET_RECONCILE = "pgcage_api.get_reconcile_action_v1(text,uuid)"
V5_SIG_RESOLVE_RECONCILE = "pgcage_api.resolve_reconcile_v1(text,uuid,integer,text,text,text)"
V5_SIG_MINT_AGENT = "pgcage_api.mint_agent_grant_v1(bytea,text,text,text[],integer,jsonb,text,text)"
V5_SIG_MINT_APPROVER = "pgcage_api.mint_approver_grant_v1(bytea,text,text,text[],integer,text)"
V5_SIG_REVOKE_AGENT = "pgcage_api.revoke_agent_grant_v1(bytea)"
V5_SIG_REVOKE_APPROVER = "pgcage_api.revoke_approver_grant_v1(bytea)"
V5_SIG_SET_LIMITS = "pgcage_api.set_tenant_limits_v1(text,text,bigint,integer,boolean,text,boolean)"
V5_SIG_REVOKE_ADMIN = "pgcage_api.revoke_grant_v1(bytea,text)"
V5_SIG_CLAIM = "pgcage_api.claim_v1(text,integer)"
V5_SIG_EXTEND_LEASE = "pgcage_api.extend_lease_v1(uuid,integer,integer)"
V5_SIG_RECHECK = "pgcage_api.recheck_v1(uuid,integer)"
V5_SIG_FINISH = "pgcage_api.finish_v1(uuid,integer,text)"
V5_SIG_FAIL = "pgcage_api.fail_v1(uuid,integer,text,boolean,boolean)"
V5_SIG_EXPIRE = "pgcage_api.expire_stale_v1(integer)"
V5_SIG_PROJ_TUPLE = "pgcage_api.projection_tuple_v1(uuid)"
V5_SIG_RECORD_PROJ = "pgcage_api.record_projection_v1(uuid,integer,text)"
V5_SIG_QUEUE_METRICS = "pgcage.queue_metrics_v1()"

# Opt-in `[delegation]` wire surface (only compiled when `[delegation].enabled = true`).
V5_SIG_MINT_AGENT_DELEG = "pgcage_api.mint_agent_grant_v1(bytea,text,text,text[],integer,jsonb,text,text,boolean,integer)"
V5_SIG_DELEGATE = "pgcage_api.delegate_v1(text,bytea,jsonb)"
V5_SIG_LIST_DELEGATIONS = "pgcage_api.list_delegations_v1(text)"
V5_SIG_REVOKE_SUBTREE = "pgcage_api.revoke_subtree_v1(text,bytea)"

# Opt-in `[phantom]` wire surface (only compiled when `[phantom].enabled = true`).
V5_SIG_PHANTOM_TENANT = "pgcage_api.phantom_tenant()"
V5_SIG_PHANTOM_BEGIN = "pgcage_api.phantom_begin_v1(text)"
V5_SIG_PHANTOM_LOCK_PREVIEW = "pgcage_api.phantom_lock_preview_v1(bytea)"
V5_SIG_PHANTOM_STATUS = "pgcage_api.phantom_status_v1()"
V5_SIG_PHANTOM_PREVIEW = "pgcage_api.phantom_preview_v1(integer,integer,text)"
V5_SIG_PHANTOM_PROPOSE = "pgcage_api.phantom_propose_v1(text,jsonb)"
V5_SIG_PHANTOM_UNDO_PROPOSE = "pgcage_api.phantom_undo_propose_v1(text,uuid,text,text)"
V5_SIG_PHANTOM_DRAFT = "pgcage_api.phantom_draft_v1(text,uuid,integer,integer)"
V5_SIG_PHANTOM_HISTORY = "pgcage_api.phantom_history_v1(text,integer)"
V5_SIG_PHANTOM_APPLY = "pgcage_api.phantom_apply_v1(uuid,integer,uuid)"
V5_SIG_PHANTOM_VERIFY_REFUSAL = "pgcage_api.phantom_verify_refusal_v1(text,text)"
V5_SIG_PHANTOM_REAP = "pgcage_api.phantom_reap_v1(boolean)"
V5_SIG_PHANTOM_ROTATE_KEYS = "pgcage_api.phantom_rotate_keys_v1()"
V5_SIG_PHANTOM_GC_DRAFTS = "pgcage_api.phantom_gc_drafts_v1(integer)"

V5_INTERNAL_OWNER_ROUTINES = (
    "pgcage._norm_tenant(text)",
    "pgcage._verify_grant(text,text[])",
    "pgcage._grant_still_active(bytea)",
    "pgcage._log_transition(bigint,text,text,text,text,text,jsonb)",
    "pgcage._args_shape(jsonb,text[],text[])",
    "pgcage._arg_int(jsonb,text,bigint,bigint)",
    "pgcage._arg_id(jsonb,text,text)",
    "pgcage._arg_text(jsonb,text,integer)",
    "pgcage._arg_enum(jsonb,text,text[])",
    "pgcage._arg_bool(jsonb,text)",
    "pgcage._arg_uuid(jsonb,text)",
    "pgcage._arg_fmt(jsonb,text,text,integer)",
    "pgcage._encode_key_part(text,text)",
    "pgcage.grant_invariants()",
    "pgcage.ledger_invariants()",
    "pgcage.queue_metrics_v1()",
    "pgcage._lock_and_verify_grant_active(bytea)",
)

_NAMEDATALEN_MAX = 63


@dataclass(frozen=True)
class V5RoleRegistry:
    """10 fixed base roles + 1 isolated NOLOGIN reader role per bound table (GD-04 / D1)."""

    prefix: str = "pgcage"
    binding_readers: tuple[tuple[str, str], ...] = ()  # sorted (binding_key, role_name)
    projectors: tuple[str, ...] = ()  # enrolled existing app roles (NOT cage-created)
    phantom_logins: tuple[tuple[str, str], ...] = ()  # sorted (login_key, role_name)
    phantom_tables: tuple[tuple[str, str], ...] = ()  # sorted (tkey, replay_role_name)
    phantom_reaper: bool = False

    @classmethod
    def from_spec(cls, spec: Any) -> "V5RoleRegistry":
        readers = tuple((k, spec.tables[k].reader_role(spec.role_prefix)) for k in sorted(spec.tables.keys()))
        projs = tuple(sorted(spec.projectors.keys()))
        ph = getattr(spec, "phantom", None)
        if ph is not None and ph.enabled:
            ph_logins = tuple((k, ph.logins[k].role_name(spec.role_prefix)) for k in sorted(ph.logins.keys()))
            ph_tables = tuple((k, ph.tables[k].replay_role(spec.role_prefix)) for k in sorted(ph.tables.keys()))
            ph_reaper = bool(ph.session.reaper)
        else:
            ph_logins = ()
            ph_tables = ()
            ph_reaper = False
        return cls(
            prefix=spec.role_prefix,
            binding_readers=readers,
            projectors=projs,
            phantom_logins=ph_logins,
            phantom_tables=ph_tables,
            phantom_reaper=ph_reaper,
        )

    @property
    def phantom_enabled(self) -> bool:
        return bool(self.phantom_tables)

    @property
    def phantom_fn(self) -> str:
        return f"{self.prefix}_phantom_fn"

    @property
    def applier_fn(self) -> str:
        return f"{self.prefix}_applier_fn"

    @property
    def phantom_reaper_role(self) -> str:
        return f"{self.prefix}_phantom_reaper"

    def phantom_replay_role(self, tkey: str) -> str:
        for k, r in self.phantom_tables:
            if k == tkey:
                return r
        raise KeyError(f"unknown phantom table {tkey!r}")

    def phantom_login_role(self, login_key: str) -> str:
        for k, r in self.phantom_logins:
            if k == login_key:
                return r
        raise KeyError(f"unknown phantom login {login_key!r}")

    @property
    def phantom_login_roles(self) -> tuple[str, ...]:
        return tuple(r for _, r in self.phantom_logins)

    @property
    def phantom_replay_roles(self) -> tuple[str, ...]:
        return tuple(r for _, r in self.phantom_tables)

    @property
    def owner(self) -> str:
        return f"{self.prefix}_owner"

    @property
    def writer_fn(self) -> str:
        return f"{self.prefix}_writer_fn"

    @property
    def ops_fn(self) -> str:
        return f"{self.prefix}_ops_fn"

    @property
    def exec(self) -> str:
        return f"{self.prefix}_exec"

    @property
    def approver(self) -> str:
        return f"{self.prefix}_approver"

    @property
    def agent_issuer(self) -> str:
        return f"{self.prefix}_agent_issuer"

    @property
    def approver_issuer(self) -> str:
        return f"{self.prefix}_approver_issuer"

    @property
    def admin(self) -> str:
        return f"{self.prefix}_admin"

    @property
    def auditor(self) -> str:
        return f"{self.prefix}_auditor"

    @property
    def worker(self) -> str:
        return f"{self.prefix}_worker"

    def reader_role(self, binding: str) -> str:
        for k, r in self.binding_readers:
            if k == binding:
                return r
        raise KeyError(f"unknown binding {binding!r}")

    def policy_name(self, binding: str) -> str:
        """Deterministic RLS policy name, never silently truncated past NAMEDATALEN (W2 A33).

        Short names are byte-identical to v0.7; names over 63 bytes keep a readable prefix plus a
        10-hex digest of the binding key so `CREATE POLICY` and the catalog lookup agree exactly.
        """
        name = f"{self.prefix}_cage_read_{binding}"
        if len(name.encode("utf-8")) <= _NAMEDATALEN_MAX:
            return name
        digest = hashlib.sha256(binding.encode("utf-8")).hexdigest()[:10]
        head = f"{self.prefix}_cage_read_"
        room = _NAMEDATALEN_MAX - len(head) - 1 - len(digest)
        return f"{head}{binding[:max(room, 0)]}_{digest}"

    def phantom_policy_name(self, tkey: str, kind: str) -> str:
        """Deterministic <=63-byte RLS policy name for phantom tables (`perm` | `rest` | `rep`)."""
        name = f"{self.prefix}_ph_{kind}_{tkey}"
        if len(name.encode("utf-8")) <= _NAMEDATALEN_MAX:
            return name
        digest = hashlib.sha256(f"{kind}:{tkey}".encode("utf-8")).hexdigest()[:10]
        head = f"{self.prefix}_ph_{kind}_"
        room = _NAMEDATALEN_MAX - len(head) - 1 - len(digest)
        return f"{head}{tkey[:max(room, 0)]}_{digest}"

    @property
    def reader_roles(self) -> tuple[str, ...]:
        return tuple(r for _, r in self.binding_readers)

    @property
    def definers(self) -> tuple[str, ...]:
        base = (self.owner, self.writer_fn, self.ops_fn, *self.reader_roles)
        if not self.phantom_enabled:
            return base
        extra = (self.phantom_fn, self.applier_fn, *self.phantom_replay_roles)
        if self.phantom_reaper:
            extra = (*extra, self.phantom_reaper_role)
        return (*base, *extra)

    @property
    def logins(self) -> tuple[str, ...]:
        return (self.exec, self.approver, self.agent_issuer, self.approver_issuer,
                self.admin, self.auditor, self.worker)

    @property
    def api_logins(self) -> tuple[str, ...]:
        return (self.exec, self.approver, self.agent_issuer, self.approver_issuer,
                self.admin, self.worker, *self.phantom_login_roles)

    @property
    def all(self) -> tuple[str, ...]:
        return (*self.definers, *self.logins, *self.phantom_login_roles)

    def login_surface(
        self, *, compat_v04: bool = False, delegation: bool = False, phantom: bool = False
    ) -> dict[str, frozenset[str]]:
        exec_set = {
            V5_SIG_GET, V5_SIG_LIST, V5_SIG_DESCRIBE, V5_SIG_SUBMIT,
            V5_SIG_ACTION_STATUS, V5_SIG_ACTION_STATUS_BY_UID,
        }
        if delegation:
            exec_set |= {V5_SIG_DELEGATE, V5_SIG_LIST_DELEGATIONS, V5_SIG_REVOKE_SUBTREE}
        if phantom:
            exec_set |= {V5_SIG_PHANTOM_PROPOSE, V5_SIG_PHANTOM_UNDO_PROPOSE}
        if compat_v04:
            exec_set |= {SIG_GET_ORDER, SIG_LIST_ORDERS, SIG_REQUEST_REFUND, SIG_HOLD_ORDER}
        approver_set = {
            V5_SIG_LIST_PENDING, V5_SIG_DECIDE, V5_SIG_RELEASE_HOLD,
            V5_SIG_LIST_HOLDS, V5_SIG_LIST_RECONCILE,
            V5_SIG_GET_RECONCILE, V5_SIG_RESOLVE_RECONCILE,
        }
        if phantom:
            approver_set |= {V5_SIG_PHANTOM_DRAFT, V5_SIG_PHANTOM_HISTORY}
        worker_set = {
            V5_SIG_CLAIM, V5_SIG_EXTEND_LEASE, V5_SIG_RECHECK,
            V5_SIG_FINISH, V5_SIG_FAIL, V5_SIG_EXPIRE,
        }
        if phantom:
            worker_set |= {V5_SIG_PHANTOM_APPLY}
        auditor_set = {SIG_GRANT_INVARIANTS, SIG_LEDGER_INVARIANTS, V5_SIG_QUEUE_METRICS}
        if phantom:
            auditor_set |= {V5_SIG_PHANTOM_VERIFY_REFUSAL}
        admin_set = {V5_SIG_SET_LIMITS, V5_SIG_REVOKE_ADMIN}
        if phantom:
            admin_set |= {V5_SIG_PHANTOM_ROTATE_KEYS, V5_SIG_PHANTOM_GC_DRAFTS}
            if self.phantom_reaper:
                admin_set |= {V5_SIG_PHANTOM_REAP}
        out: dict[str, frozenset[str]] = {
            self.exec: frozenset(exec_set),
            self.approver: frozenset(approver_set),
            self.agent_issuer: frozenset({V5_SIG_MINT_AGENT_DELEG if delegation else V5_SIG_MINT_AGENT, V5_SIG_REVOKE_AGENT}),
            self.approver_issuer: frozenset({V5_SIG_MINT_APPROVER, V5_SIG_REVOKE_APPROVER}),
            self.admin: frozenset(admin_set),
            self.auditor: frozenset(auditor_set),
            self.worker: frozenset(worker_set),
        }
        for pr in self.projectors:
            out[pr] = frozenset({V5_SIG_PROJ_TUPLE, V5_SIG_RECORD_PROJ})
        if phantom:
            ph_login_sigs = frozenset({
                V5_SIG_PHANTOM_TENANT, V5_SIG_PHANTOM_BEGIN, V5_SIG_PHANTOM_LOCK_PREVIEW,
                V5_SIG_PHANTOM_STATUS, V5_SIG_PHANTOM_PREVIEW,
            })
            for ph_role in self.phantom_login_roles:
                out[ph_role] = ph_login_sigs
        return out

    def auditor_ledger_privileges(self, *, phantom: bool = False) -> dict[str, frozenset[str]]:
        tables = V5_AUDITOR_READ_TABLES | (V5_PHANTOM_AUDITOR_READ_TABLES if phantom else frozenset())
        return {tbl: frozenset({"SELECT"}) for tbl in tables}

    def ledger_privileges(self) -> dict[str, dict[str, frozenset[str]]]:
        w, o = self.writer_fn, self.ops_fn
        return {
            "pgcage.kinds": {w: frozenset({"SELECT"}), o: frozenset({"SELECT"})},
            "pgcage.action_states": {w: frozenset({"SELECT"}), o: frozenset({"SELECT"})},
            "pgcage.transitions": {o: frozenset({"SELECT"})},
            "pgcage.pools": {w: frozenset({"SELECT"}), o: frozenset({"SELECT"})},
            "pgcage.bound_tables": {w: frozenset({"SELECT"}), o: frozenset({"SELECT"})},
            "pgcage.verbs": {w: frozenset({"SELECT"}), o: frozenset({"SELECT"})},
            "pgcage.verb_blocks": {w: frozenset({"SELECT"}), o: frozenset({"SELECT"})},
            "pgcage.readers": {o: frozenset({"SELECT"})},
            "pgcage.projectors": {o: frozenset({"SELECT"})},
            "pgcage.spec_revisions": {w: frozenset({"SELECT"}), o: frozenset({"SELECT"})},
            "pgcage.tenant_controls": {w: frozenset({"SELECT", "INSERT", "UPDATE"}),
                                       o: frozenset({"SELECT", "INSERT", "UPDATE"})},
            "pgcage.tenant_limits": {w: frozenset({"SELECT"}),
                                     o: frozenset({"SELECT", "INSERT", "UPDATE"})},
            "pgcage.grants": {o: frozenset({"SELECT", "INSERT", "UPDATE"})},
            "pgcage.actions": {w: frozenset({"SELECT", "INSERT"}), o: frozenset({"SELECT", "UPDATE"})},
            "pgcage.projection_receipts": {o: frozenset({"SELECT", "INSERT"})},
            "pgcage.action_events": {w: frozenset({"INSERT"}), o: frozenset({"SELECT", "INSERT"})},
            "pgcage.admin_events": {o: frozenset({"INSERT"})},
            "pgcage.install_meta": {o: frozenset({"SELECT"})},
            "pgcage.coord_lock": {w: frozenset({"SELECT"}), o: frozenset({"SELECT"})},
            "pgcage.claim_cursors": {o: frozenset({"SELECT", "INSERT", "UPDATE"})},
        }

    def ledger_acl_shape(
        self,
        *,
        delegation: bool = False,
        phantom: bool = False,
        allow_sync_switchover: bool = False,
    ) -> dict[str, dict[str, dict[str, Any]]]:
        """Exact least-privilege table + column ACL shape for v0.5.0 ledger tables (Sol S04)."""
        w, o = self.writer_fn, self.ops_fn

        def shape(table: set[str], **cols: tuple[str, ...]) -> dict[str, Any]:
            return {"table": frozenset(table), "columns": {p.upper(): frozenset(c) for p, c in cols.items()}}

        extra: dict[str, dict[str, dict[str, Any]]] = {"pgcage.grant_lineage": {}} if delegation else {}
        if phantom:
            pf, af = self.phantom_fn, self.applier_fn
            logins_acl: dict[str, dict[str, Any]] = {pf: shape({"SELECT"})}
            if self.phantom_reaper:
                logins_acl[self.phantom_reaper_role] = shape({"SELECT"})
            extra |= {
                "pgcage.phantom_meta": {pf: shape({"SELECT"}), af: shape({"SELECT"})},
                "pgcage.phantom_logins": logins_acl,
                "pgcage.phantom_tables": {pf: shape({"SELECT"}), af: shape({"SELECT"})},
                "pgcage.phantom_keys": {pf: shape({"SELECT", "INSERT", "UPDATE"})},
                "pgcage.phantom_bind": {pf: shape({"SELECT", "INSERT", "UPDATE", "DELETE"})},
                "pgcage.phantom_tx_gate": {pf: shape({"SELECT", "INSERT", "UPDATE", "DELETE"})},
                "pgcage.phantom_refuse_once": {pf: shape({"INSERT"})},
                "pgcage.phantom_cap": {
                    pf: shape({"SELECT", "INSERT", "UPDATE", "DELETE"}),
                    af: shape({"SELECT", "DELETE"}),
                },
                "pgcage.phantom_apply_ctx": {
                    pf: shape({"SELECT"}),
                    af: shape({"SELECT", "INSERT", "DELETE"}),
                },
                "pgcage.phantom_drafts": {
                    pf: shape({"SELECT", "INSERT", "UPDATE", "DELETE"}),
                    af: shape({"SELECT"}),
                },
                "pgcage.phantom_undo_journal": {
                    pf: shape({"SELECT"}),
                    af: shape({"SELECT", "INSERT"}),
                },
            }
        base = extra | {
            "pgcage.kinds": {w: shape({"SELECT"}), o: shape({"SELECT"})},
            "pgcage.action_states": {w: shape({"SELECT"}), o: shape({"SELECT"})},
            "pgcage.transitions": {o: shape({"SELECT"})},
            "pgcage.pools": {w: shape({"SELECT"}), o: shape({"SELECT"})},
            "pgcage.bound_tables": {w: shape({"SELECT"}), o: shape({"SELECT"})},
            "pgcage.verbs": {w: shape({"SELECT"}), o: shape({"SELECT"})},
            "pgcage.verb_blocks": {w: shape({"SELECT"}), o: shape({"SELECT"})},
            "pgcage.readers": {o: shape({"SELECT"})},
            "pgcage.projectors": {o: shape({"SELECT"})},
            "pgcage.spec_revisions": {w: shape({"SELECT"}), o: shape({"SELECT"})},
            "pgcage.tenant_controls": {
                w: shape({"SELECT", "INSERT"}, update=("tenant_id",)),
                o: shape({"SELECT", "INSERT"}, update=("tenant_id",)),
            },
            "pgcage.tenant_limits": {
                w: shape({"SELECT"}),
                o: shape({"SELECT", "INSERT"}, update=("cap_units", "cap_count", "paused")),
            },
            "pgcage.grants": {
                o: shape(
                    {"INSERT"},
                    select=("token_sha256", "tenant_id", "revoked_at", "minted_by"),
                    update=("revoked_at",),
                ),
            },
            "pgcage.actions": {
                w: shape({"SELECT", "INSERT"}),
                o: shape(
                    {"SELECT"},
                    update=(
                        "status", "approved_by", "external_ref", "error_message",
                        "claim_generation", "attempts", "claimed_until",
                        "provider_idem_key", "dispatch_uncertain", "projection_confirmed",
                        "expires_at", "executed_at", "updated_at",
                    ),
                ),
            },
            "pgcage.projection_receipts": {o: shape({"SELECT", "INSERT"})},
            "pgcage.action_events": {w: shape({"INSERT"}), o: shape({"SELECT", "INSERT"})},
            "pgcage.admin_events": {o: shape({"INSERT"})},
            # LOCK TABLE ... ACCESS SHARE needs SELECT; the auditor's SELECT comes from V5_AUDITOR_READ_TABLES.
            "pgcage.coord_lock": {w: shape({"SELECT"}), o: shape({"SELECT"})},
            # W4: claim_v1's PgBouncer-proof fairness cursor (auditor SELECT via V5_AUDITOR_READ_TABLES).
            "pgcage.claim_cursors": {o: shape({"SELECT", "INSERT", "UPDATE"})},
            "pgcage.install_meta": {
                o: shape(
                    {},
                    select=(
                        "allow_global_approver", "require_on_behalf_of", "tenancy",
                        "installation_id", "cluster_system_id", "database_oid", "database_name", "timeline_id",
                    ),
                    **({"update": ("timeline_id",)} if allow_sync_switchover else {}),
                ),
            },
        }
        if phantom:
            pf, af = self.phantom_fn, self.applier_fn
            coord_acl = {**base["pgcage.coord_lock"], pf: shape({"SELECT"}), af: shape({"SELECT"})}
            spec_rev_acl = {**base["pgcage.spec_revisions"], pf: shape({"SELECT"}), af: shape({"SELECT"})}
            if self.phantom_reaper:
                coord_acl[self.phantom_reaper_role] = shape({"SELECT"})
                spec_rev_acl[self.phantom_reaper_role] = shape({"SELECT"})
            base["pgcage.coord_lock"] = coord_acl
            base["pgcage.spec_revisions"] = spec_rev_acl
            base["pgcage.install_meta"] = {
                **base["pgcage.install_meta"],
                pf: shape({}, select=("installation_id", "tenancy")),
                af: shape({}, select=("installation_id", "tenancy")),
            }
            base["pgcage.actions"] = {
                **base["pgcage.actions"],
                pf: shape({"SELECT"}),
                af: shape({"SELECT"}),
            }
        return base

"""`pgcage try` — the Leak Test — and the Worst-Case Card (`pgcage.worstcase/v1`).

Two modes, one artifact (`pgcage.leaktest/v1`):

* **Default: read-only X-ray.** One `REPEATABLE READ READ ONLY` transaction, catalog reads only, no
  DDL, no transaction id, nothing stronger than `ACCESS SHARE`. It measures what a role can reach
  today, drafts a reviewable `pgcage.toml` for the real schema, and renders the before/after card.
  Safe on production, on replicas and through poolers: every setting is `SET LOCAL`.
* **`--rehearse`: fenced, rolled-back rehearsal.** Installs the drafted (or `--spec`) cage in ONE
  transaction, probes that the caged role is refused, and rolls back. It refuses to start through a
  pooler, while DDL or maintenance touches a target table, or when a target table - an RLS-enabled
  bound table or the projection journal - would need an `ACCESS EXCLUSIVE` lock the operator has not
  accepted; PostgreSQL itself ends the transaction if the client stalls.

  The probes are only evidence when they really ran as the caged role. The rehearsal first proves it
  can `SET LOCAL ROLE <exec>` (a non-superuser installer holds ADMIN but not SET on the roles it just
  created, so it grants itself SET inside the doomed transaction), then runs positive controls. If
  the role cannot be assumed or a control fails the outcome is `FAILED` at gate `PROBE_SETUP` - never
  a row of `42501`s that came from `SET ROLE` itself. A probe that is NOT refused fails the rehearsal.

Every figure on the card carries an evidence grade: `CATALOG` (read from the source catalogs),
`PROJECTED` (arithmetic over the compiled spec), `LIVE_REHEARSAL` (exercised, then rolled back).

Worst-case arithmetic follows the compiled SQL, not a guess at it: a pool's effective cap is
`COALESCE(tenant_override, pool.cap)` — an override *replaces* the default and may be higher — and
the grant cap is a separate gate intersected with it. A pool that declares `override_max` is clamped
by the engine at every admission, `LEAST(COALESCE(tenant_override, pool.cap), override_max)`, and
the card applies the same clamp: a stale row above the bound is flagged, never counted as a ceiling.

A rehearsal sends nothing to a user table. The caged role's privileges are read from the catalog AS
that role (`has_table_privilege`, `has_column_privilege`, ownership); a privilege it holds is an escape,
reported without running anything. No statement naming a user table is sent: even `SELECT ... LIMIT 0`
makes the planner run the table owner's code (a partial index predicate, a policy) as the installer
before the privilege check refuses it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import time
import tomllib
import uuid
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

import psycopg
from psycopg import sql
from psycopg.rows import dict_row, tuple_row

from . import __version__ as PGCAGE_VERSION
from .audit import build_report
from .catalog import (_DOMAIN_CALLS, _EXPR_EXECUTORS, _EXPR_FNS, CAGE_RELATION_TRUSTED, SQL_TEXT_EXECUTOR_FNS, CatalogContext,
                      _called_names, _capture, _sql_segments, runnable_by)
from .compiler import (_VALID_NOT_NULL_SQL, BUILTIN_DET_COLLATION_SQL, CompiledCage, _norm_pg_type, compile_spec,
                       introspect_spec_tables)
from .error_codes import CONTROL_CHARS_RE, sanitize_psycopg_error_for_cli, sanitize_text_line
from .roles import RoleRegistry
from .spec import (
    ALLOWED_BOUND_COL_TYPES,
    ALLOWED_KEY_TYPES,
    PHYS_IDENT_BAD_RE,
    SINGLE_TENANT_SENTINEL,
    CageSpec,
    PoolSpec,
    SpecError,
    VerbSpec,
    load_spec,
    parse_spec_dict,
)
from .v5_runtime import _EMAIL_COL_RE, _PHONE_COL_RE, _SECRET_COL_RE, _toml_key, _toml_str

FORMAT_LEAKTEST = "pgcage.leaktest/v1"
FORMAT_CARD = "pgcage.worstcase/v1"

GRADE_CATALOG = "CATALOG"
GRADE_PROJECTED = "PROJECTED"
GRADE_LIVE = "LIVE_REHEARSAL"

DEFAULT_TIMEOUT_MS = 3000
MIN_TIMEOUT_MS, MAX_TIMEOUT_MS = 200, 30000
IDLE_IN_TX_TIMEOUT_MS = 2000
LOCK_TIMEOUT_MS = 250

OVERRIDE_UNBOUNDED = "tenant overrides: unbounded by spec (admin role, audited)"
OVERRIDE_EXCEEDED = "pre-existing override exceeds override_max"
LIMITS_NOT_READ = "limits: spec defaults (live overrides not read)"
# `pgcage.tenant_limits` rows kept verbatim. A larger table is never truncated: it is read grouped by
# distinct `(pool, cap_units, cap_count, paused)`, which loses no cap and no pause.
LIVE_LIMITS_ROW_BUDGET = 5000
GATE_PROBE_SETUP = "PROBE_SETUP"
GATE_ESCAPE_NOT_REFUSED = "ESCAPE_NOT_REFUSED"
GATE_TARGET_CHANGED = "TARGET_CHANGED"
GATE_UNAPPROVED_LOCK = "UNAPPROVED_EXCLUSIVE_LOCK"
GATE_VERIFICATION = "POST_ROLLBACK_VERIFICATION"
# What a probe records when the caged role HOLDS the privilege: nothing was run, and nothing had to be.
PRIVILEGE_HELD = "PRIVILEGE_HELD"
INT4_MAX = 2_147_483_647
ALL_ROWS = "all rows (no tenant column found)"
NOT_CHANGED = "not changed by a cage"

EXIT_OK, EXIT_ERROR, EXIT_REFUSED = 0, 2, 3

_RESERVED_SCHEMAS = frozenset({"pg_catalog", "information_schema", "pgcage", "pgcage_api", "agent_api"})
_TENANT_CANDIDATES = ("tenantid", "orgid", "organizationid", "accountid", "workspaceid", "teamid",
                      "companyid", "userid", "ownerid")
_BUSINESS_RE = re.compile(r"(order|invoice|payment|subscription|customer|account|booking|ticket|refund|"
                          r"product|price|document|envelope|project|team|org)", re.IGNORECASE)
_SENSITIVE_TABLE_RE = re.compile(r"(token|secret|password|passkey|credential|session|api_?key|verification|"
                                 r"webhook|audit|migration|_prisma|oauth|handoff|log$)", re.IGNORECASE)
_WINDOW_LABELS = {3600: "1h", 86400: "24h", 604800: "7d", 2592000: "30d"}
_HEAVY_LOCK_MODES = ("ShareUpdateExclusiveLock", "ShareLock", "ShareRowExclusiveLock", "ExclusiveLock",
                     "AccessExclusiveLock")
_DDL_TEXT_RE = re.compile(
    r"^\s*(grant|revoke|analyze|vacuum|create\s+(unique\s+)?index|reindex|alter\s+table|cluster|"
    r"create\s+policy|alter\s+policy|drop\s+policy|create\s+trigger|drop\s+table|truncate)\b", re.IGNORECASE)
# Possessive throughout: each run of blanks is consumed once (it was cubic on `ANALYZE` + 2 000 blanks).
_BARE_MAINT_RE = re.compile(r"^\s*+(?:analyze|vacuum)(?:\s++(?:full|freeze|verbose|analyze)\b)*+\s*+(?:\([^)]*+\))?+\s*+;?+\s*+$",
                            re.IGNORECASE)
_PASSWORD_SQL_RE = re.compile(r"\bPASSWORD\b", re.IGNORECASE)
# A role statement that sets a password: `CREATE|ALTER ROLE|USER|GROUP <name> ... PASSWORD <value>`.
# The word "password" in a description, a column name or an enum label is not one.
# The value is any string constant PostgreSQL accepts there: '...', E'...', U&'...' (Unicode escapes),
# $tag$...$tag$, a client placeholder (%s, :'var'), or NULL.
_PASSWORD_CLAUSE_RE = re.compile(
    r"\b(?:CREATE|ALTER)\s+(?:ROLE|USER|GROUP)\b[^;]*?\b(?:ENCRYPTED\s+)?PASSWORD\s*"
    r"(?:(?:U&|E)?'|\$|%|:|NULL\b)",
    re.IGNORECASE | re.DOTALL)
_SQL_COMMENT_RE = re.compile(r"/\*.*?\*/|--[^\n]*", re.DOTALL)
_DDL_VERBS = (r"grant|revoke|analyze|vacuum|create\s+(?:unique\s+)?index|reindex|alter\s+table|cluster|"
              r"create\s+policy|alter\s+policy|drop\s+policy|create\s+trigger|drop\s+table|truncate")
_DDL_ANY_RE = re.compile(rf"\b(?:{_DDL_VERBS})\b", re.IGNORECASE)
_DO_BLOCK_RE = re.compile(r"^\s*do\b", re.IGNORECASE)
_INSTALL_LOCK_TIMEOUT_STMT = "SELECT pg_catalog.set_config('lock_timeout', '5s', true);"


class TryRefused(Exception):
    """A safety gate refused the rehearsal before it changed anything."""

    def __init__(self, gate: str, detail: str, extra: dict[str, Any] | None = None) -> None:
        super().__init__(f"{gate}: {detail}")
        self.gate, self.detail, self.extra = gate, detail, extra or {}


# ----------------------------------------------------------------------------------------------
# Worst-Case Card (pure: no database access)
# ----------------------------------------------------------------------------------------------

def _window_label(seconds: int | None) -> str:
    if seconds is None:
        return "active at once"
    return _WINDOW_LABELS.get(seconds, f"{seconds}s")


def _verb_amount_range(v: VerbSpec, pool: PoolSpec) -> tuple[int, int]:
    """Smallest and largest amount one request of this verb can carry (count pools: exactly 1)."""
    if pool.unit == "count" or v.amount_arg is None:
        return 1, 1
    arg = v.args[v.amount_arg]
    return int(arg.min_val), min(int(arg.max_val), v.max_single)


def _verb_auto_cap(v: VerbSpec, pool: PoolSpec) -> int:
    """Largest amount of this verb approved at admission with no human (0 = never)."""
    lo, hi = _verb_amount_range(v, pool)
    if v.approval_mode == "human" or hi < lo:
        return 0
    cap = hi if v.approval_mode == "auto" else min(hi, v.auto_max)
    return cap if cap >= lo else 0


def _attainable(units: int, count: int, per_action_min: int, per_action_max: int) -> int:
    """Most units `count` requests of `[per_action_min, per_action_max]` each can total without passing `units`."""
    if units <= 0 or count <= 0 or per_action_max < per_action_min or per_action_min <= 0:
        return 0
    k = min(count, units // per_action_min)
    return min(units, k * per_action_max)


class TenantLimits(list):
    """Live `pgcage.tenant_limits` rows, as a list of `{tenant_id, pool, cap_units, cap_count, paused}`.

    `complete = True`: every row, verbatim - any tenant can be looked up.

    `complete = False`: the table was larger than `LIVE_LIMITS_ROW_BUDGET`, so the list holds one entry
    per distinct `(pool, cap_units, cap_count, paused)`; `tenants` is how many rows share it and
    `tenant_id` names one of them. No row is dropped, so the worst tenant is always among the entries.
    Rows of the tenants named when reading are kept verbatim in `tenant_rows`.
    """

    complete: bool = True
    rows_total: int | None = None

    def __init__(self, rows: Iterable[Mapping[str, Any]] = (), *, complete: bool = True, rows_total: int | None = None,
                 tenant_rows: Mapping[str, list[dict[str, Any]]] | None = None) -> None:
        super().__init__(dict(r) for r in rows)
        self.complete = complete
        self.rows_total = len(self) if rows_total is None else int(rows_total)
        self.tenant_rows: dict[str, list[dict[str, Any]]] = {k: list(v) for k, v in (tenant_rows or {}).items()}


def _card_tenant(spec: CageSpec, tenant: str | None) -> str | None:
    """The tenant as `pgcage._norm_tenant()` stores it: a single-tenant cage has exactly one (the sentinel),
    named or not, and a UUID tenant is compared in its canonical text form."""
    if spec.tenancy == "single":
        return SINGLE_TENANT_SENTINEL
    if tenant is not None and spec.tenant_type == "uuid":
        try:
            return str(uuid.UUID(tenant))
        except ValueError:
            pass
    return tenant


def _row_weight(r: Mapping[str, Any]) -> int:
    return int(r.get("tenants") or 1)


def _limits_for(pool: PoolSpec, rows: list[dict[str, Any]] | None, tenant: str | None) -> dict[str, Any]:
    """What `pgcage.tenant_limits` says about one pool.

    Effective caps are exactly what `_v_<verb>` computes: `COALESCE(tenant_limits.cap, pools.cap)`,
    and - for a pool that declares `override_max` - `LEAST(..., override_max)` on top of it, for the
    unit cap and the count cap alike. `candidates` lists every `(cap_units, cap_count, tenant)`
    combination an unpaused tenant really holds - the spec default (a tenant with no row) and each
    unpaused row - so the caller evaluates the ceiling per tenant instead of pairing one tenant's cap
    with another tenant's count.
    """
    mine = [r for r in (rows or []) if r["pool"] == pool.name]
    grouped = not getattr(rows, "complete", True)
    exact: Mapping[str, list[dict[str, Any]]] = getattr(rows, "tenant_rows", None) or {}

    def clamp(units: int, count: int) -> tuple[int, int]:
        # compiler.py: v_cap_units := LEAST(COALESCE(...), override_max); v_cap_count likewise (as int4).
        if pool.override_max is not None:
            units, count = min(units, pool.override_max), min(count, pool.override_max)
        return units, min(count, INT4_MAX)

    def eff(r: Mapping[str, Any]) -> tuple[int, int]:
        return clamp(pool.cap_units if r["cap_units"] is None else int(r["cap_units"]),
                     pool.cap_count if r["cap_count"] is None else int(r["cap_count"]))

    # Rows above override_max. The engine clamps them at every admission, so they do not raise any
    # ceiling - but they are stale configuration: set_tenant_limits_v1 would refuse to write them today
    # and `pgcage check` / `pgcage lock` refuse the database while they exist. Counted over every row.
    over_max: dict[str, Any] | None = None
    if pool.override_max is not None and rows is not None:
        m = pool.override_max
        bad = [r for r in mine if (r["cap_units"] is not None and int(r["cap_units"]) > m)
               or (r["cap_count"] is not None and int(r["cap_count"]) > m)]
        over_max = {
            "rows": sum(_row_weight(r) for r in bad),
            "paused_rows": sum(_row_weight(r) for r in bad if r["paused"]),
            "max_cap_units": max((int(r["cap_units"]) for r in bad if r["cap_units"] is not None), default=None),
            "max_cap_count": max((int(r["cap_count"]) for r in bad if r["cap_count"] is not None), default=None),
            "examples": sorted({str(r["tenant_id"]) for r in bad})[:5],
        }

    if tenant is not None and (not grouped or tenant in exact):
        src = exact[tenant] if tenant in exact else mine
        row = next((r for r in src if r["pool"] == pool.name and r["tenant_id"] == tenant), None)
        units, count = clamp(pool.cap_units, pool.cap_count) if row is None else eff(row)
        paused = bool(row["paused"]) if row is not None else False
        return {
            "scope": "tenant", "tenant": tenant, "override": None if row is None else {
                "cap_units": row["cap_units"], "cap_count": row["cap_count"], "paused": bool(row["paused"])},
            "cap_units": units, "cap_count": count, "paused": paused,
            "above_override_max": over_max,
            "candidates": [] if paused else [(units, count, tenant)],
        }
    # No tenant named (or its row was not read): report the worst tenant. A tenant with no row uses the default.
    # "Above the default" means above a cap the engine reads for this pool: a hold pool admits by its
    # count cap alone, so a `cap_units` override on it changes nothing and is not listed.
    units_matter = pool.kind != "hold"
    above = sorted(
        ({"tenant": r["tenant_id"], "cap_units": r["cap_units"], "cap_count": r["cap_count"], "paused": bool(r["paused"]),
          **({"tenants": _row_weight(r)} if _row_weight(r) > 1 else {})}
         for r in mine
         if (units_matter and r["cap_units"] is not None and int(r["cap_units"]) > pool.cap_units)
         or (r["cap_count"] is not None and int(r["cap_count"]) > pool.cap_count)),
        key=lambda d: str(d["tenant"]))
    lim: dict[str, Any] = {
        "scope": "worst tenant", "tenant": None,
        "override_rows": sum(_row_weight(r) for r in mine),
        "paused_rows": sum(_row_weight(r) for r in mine if r["paused"]),
        "above_default": above[:10], "above_default_rows": sum(d.get("tenants", 1) for d in above),
        "cap_units": pool.cap_units, "cap_count": pool.cap_count, "paused": False,
        "above_override_max": over_max,
        "candidates": [(*clamp(pool.cap_units, pool.cap_count), None)]
                      + [(*eff(r), r["tenant_id"]) for r in mine if not r["paused"]],
    }
    if tenant is not None:
        lim["tenant_not_read"] = tenant
        lim["note"] = (f"the override row of tenant {tenant!r} was not read (pgcage.tenant_limits was read grouped); "
                       "the worst tenant is shown, which bounds it")
    return lim


def _override_bound_line(pool: PoolSpec, lim: Mapping[str, Any], limits_read: bool) -> str:
    """One sentence on what bounds this pool's tenant overrides - never "bounded" while a live row is higher."""
    if pool.override_max is None:
        return OVERRIDE_UNBOUNDED
    m = pool.override_max
    over = lim.get("above_override_max")
    if over and over["rows"]:
        caps = ", ".join(f"{label} {val}" for label, val in (("cap", over["max_cap_units"]), ("count", over["max_cap_count"]))
                         if val is not None)
        return (f"tenant overrides: {OVERRIDE_EXCEEDED} — {over['rows']} live row(s) above override_max = {m} "
                f"(highest {caps}); the engine clamps them to {m} at every admission, so they raise no ceiling, "
                f"but the stale row is refused by `pgcage check` and by set_tenant_limits_v1 until it is lowered")
    if not limits_read:
        return (f"tenant overrides: bounded by spec (override_max = {m}, enforced at every admission); live rows "
                f"were not read, and a stale row above the bound - clamped at run time - may still be on file")
    return f"tenant overrides: bounded by spec (override_max = {m})"


def _pool_entry(spec: CageSpec, pool: PoolSpec, verbs: list[VerbSpec], limits_rows: list[dict[str, Any]] | None,
                tenant: str | None, grant_cap: int | None) -> dict[str, Any]:
    def ceilings(units_cap: int, count_cap: int) -> tuple[int, int, str]:
        if pool.kind == "hold":  # active holds at once; the compiled check reads only the count cap
            c = count_cap if grant_cap is None else min(count_cap, grant_cap)
            return c, c, "auto: every admitted hold is active at once"
        budget = units_cap if grant_cap is None else min(units_cap, grant_cap)
        ranges = [_verb_amount_range(v, pool) for v in verbs]
        ranges = [r for r in ranges if r[1] >= r[0]]
        if not ranges:
            return 0, 0, "0: no verb in this pool admits any amount"
        total = _attainable(budget, count_cap, min(r[0] for r in ranges), max(r[1] for r in ranges))
        autos = [(v, _verb_auto_cap(v, pool)) for v in verbs]
        autos = [(v, a) for v, a in autos if a > 0]
        if not autos:
            return total, 0, "0: every verb in this pool waits for a human"
        best_v, best_a = max(autos, key=lambda va: va[1])
        min_lo = min(_verb_amount_range(v, pool)[0] for v, _ in autos)
        nh = _attainable(budget, count_cap, min_lo, best_a)
        # How many unattended requests fit: the count cap, or fewer when even the smallest one spends
        # so much of the unit cap that the cap runs out first.
        fit = min(count_cap, budget // min_lo) if min_lo > 0 else 0
        if best_v.approval_mode == "auto":
            basis = f"auto: every admitted {best_v.name} is approved with no human"
        elif nh >= budget:
            basis = f"threshold is per request: requests of <= {best_a} each reach the cap with no human"
        elif fit >= count_cap:
            basis = f"count * auto_max = {count_cap} x {best_a}"
        else:
            basis = (f"{fit} x auto_max {best_a}: a request spends at least {min_lo}, so only {fit} fit under "
                     f"the cap of {budget}")
        return total, nh, basis

    lim = _limits_for(pool, limits_rows, tenant)
    candidates = lim.pop("candidates")
    paused = lim["paused"]
    if lim["scope"] == "tenant":
        eff_units, eff_count = lim["cap_units"], lim["cap_count"]
        total, no_human, basis = ceilings(eff_units, eff_count)
    else:
        # Worst tenant, evaluated per tenant: each candidate is a combination one unpaused tenant really
        # holds. The spec default comes first and wins ties, so an override that changes nothing is not blamed.
        eff_units, eff_count = candidates[0][0], candidates[0][1]
        total, no_human, basis = ceilings(eff_units, eff_count)
        worst_total: Any = None
        worst_nh: Any = None
        for units_c, count_c, who in candidates[1:]:
            t, nh, b = ceilings(units_c, count_c)
            if t > total:
                total, eff_units, eff_count, worst_total = t, units_c, count_c, who
            if nh > no_human:
                no_human, basis, worst_nh = nh, b, who
        lim.update(cap_units=eff_units, cap_count=eff_count, worst_tenant=worst_total, worst_no_human_tenant=worst_nh)
    entry: dict[str, Any] = {
        "pool": pool.name, "kind": pool.kind, "unit": pool.unit,
        "window_seconds": pool.window_seconds, "window": _window_label(pool.window_seconds),
        "spec_cap_units": pool.cap_units, "spec_cap_count": pool.cap_count,
        "tenant_limits": lim, "effective_cap_units": eff_units, "effective_cap_count": eff_count,
        "effective_cap_basis": ("COALESCE(tenant_override, pool.cap)" if pool.override_max is None
                                else "LEAST(COALESCE(tenant_override, pool.cap), override_max)"),
        "grant_cap": grant_cap, "grant_cap_basis": None if grant_cap is None else (  # W11 CD-6: a hold pool's key cap is concurrent
            "active holds at once, not lifetime" if pool.kind == "hold" else "lifetime of the key, not per window"),
        "paused": paused, "override_max": pool.override_max,
        "override_bound": _override_bound_line(pool, lim, limits_rows is not None),
        "override_max_exceeded": bool((lim.get("above_override_max") or {}).get("rows")),
        "verbs": [{"verb": v.name, "approval": v.approval_mode, "auto_max": v.auto_max, "max_single": v.max_single,
                   "ttl_seconds": v.ttl_seconds} for v in verbs],
    }
    if paused:
        entry["note"] = "pool is paused for this tenant: fresh submits are refused (P0423)"
        total, no_human, basis = 0, 0, "0: paused"
    entry["ceiling_units"] = total
    entry["exact"] = pool.kind == "hold" or len({_verb_amount_range(v, pool) for v in verbs}) <= 1
    entry["no_human"] = {"units": no_human, "basis": basis}
    # The same pool under the spec's own caps, with no tenant override: the figure two cards can always
    # be compared on, whether or not either of them read live limits.
    d_total, d_nh, _ = ceilings(pool.cap_units, pool.cap_count)
    entry["spec_default"] = {"ceiling_units": d_total, "no_human_units": d_nh}
    # Two different ceilings, never to be confused: `live_ceiling` is what the caps in force NOW admit;
    # `future_override_ceiling` is what a NEW override written at override_max would admit. The first
    # can never exceed the second: the engine clamps every live row to override_max.
    entry["live_ceiling"] = {"units": total, "no_human_units": no_human,
                             "basis": "live pgcage.tenant_limits" if limits_rows is not None
                             else "spec defaults; live overrides not read"}
    if pool.override_max is None:
        entry["ceiling_at_override_max"] = None
        entry["future_override_ceiling"] = None
    else:
        # `tenant_limits.cap_count` is an int4 column: no override can carry a count above its range.
        t2, nh2, _ = ceilings(pool.override_max, min(pool.override_max, INT4_MAX))
        entry["ceiling_at_override_max"] = {"units": t2, "no_human_units": nh2}
        entry["future_override_ceiling"] = {"units": t2, "no_human_units": nh2,
                                            "basis": f"a new override at override_max = {pool.override_max}"}
    return entry


CLEAN_DIRECT_ACCESS = ("none — the agent login holds no privilege on the bound tables; its only door to them is "
                       "the cage API")
NOT_OBSERVED_DIRECT_ACCESS = ("not observed — this card was built from the spec alone; `pgcage try` reads what PUBLIC "
                              "and the caged role hold on the bound tables")


def _shown(names: Iterable[str], limit: int = 3) -> str:
    names = list(names)
    return ", ".join(names[:limit]) + (", …" if len(names) > limit else "")


def _direct_table_access(rehearsal: Mapping[str, Any] | None,
                         public_table_grants: Iterable[Mapping[str, Any]] | None,
                         public_exposure: Mapping[str, Any] | None = None) -> tuple[dict[str, Any], str]:
    """What the caged login reaches on the bound tables WITHOUT the cage API, and the grade of that claim.

    Three sources, and they are COMBINED - a clean one never overrules a finding from another:

    * the rehearsal's probes and the caged role's effective privileges, read as that role
      (`LIVE_REHEARSAL`);
    * what PUBLIC holds on the bound tables in the catalog (`public_table_grants`, from the X-ray):
      the caged login is created with no grant of its own, so PUBLIC's privileges are its privileges,
      and a cage revokes nothing from PUBLIC;
    * SECURITY DEFINER routines outside the cage that the login may EXECUTE and that reference a
      bound table (PostgreSQL grants EXECUTE on every new function to PUBLIC);
    * relation routes (`_relation_routes`): a view, rule, inheritance parent, foreign-key action or
      definer trigger outside the cage through which the login reaches a bound table's rows with
      somebody else's privileges. The tables they reach count as reached.

    `confined` is True only when a rehearsal ran, every probe was refused, the caged role holds no
    privilege on a bound table, PUBLIC holds none either, and no route was found. It is False for any
    finding, and absent when nothing live backs the claim (`observed` says what does).
    """
    exposure = dict(public_exposure or {})
    outside = {k: exposure[k] for k in ("public_relations", "public_definers") if exposure.get(k)}
    rehearsal = rehearsal or {}
    probes = list(rehearsal.get("probes") or [])
    check = rehearsal.get("privilege_check") or {}
    held = [dict(tb) for tb in check.get("tables") or [] if tb.get("held")]
    grants = [dict(g) for g in (public_table_grants or [])]
    # Routes around the cage: the rehearsal saw them as the caged role; without one, the X-ray as PUBLIC.
    routes = [dict(d) for d in (check.get("definers") if probes else exposure.get("definer_routes")) or []]
    rel_routes = [dict(d) for d in (check if probes else exposure).get("relation_routes") or []]
    reached = {tb for r in rel_routes for tb in r["tables"]}
    rel_line = f"{len(rel_routes)} relation route(s) around the cage: {_route_text(rel_routes)}" if rel_routes else ""
    out: dict[str, Any] = {"tables": 0}
    if outside:
        out["outside_the_cage"] = outside
    if routes:
        out["definer_routes"] = routes
    if rel_routes:
        out["relation_routes"] = rel_routes
    route_line = ""
    if routes:
        route_tables = sorted({tb for d in routes for tb in d.get("tables") or []})
        route_line = (f"{len(routes)} SECURITY DEFINER routine(s) outside the cage that the caged login may EXECUTE "
                      f"reference a bound table ({_shown(d['routine'] for d in routes)} -> {_shown(route_tables)}): "
                      f"REVOKE EXECUTE ... FROM PUBLIC, or the cage API is not its only door")

    if probes:
        open_probes = [p_ for p_ in probes if not p_["refused"]]
        tables = sorted({p_["table"] for p_ in open_probes if p_.get("table")} | {tb["table"] for tb in held}
                        | {g["table"] for g in grants} | reached)
        out["observed"] = "live rehearsal"
        if not (open_probes or held or grants or routes or rel_routes):
            return {**out, "line": CLEAN_DIRECT_ACCESS, "confined": True}, GRADE_LIVE
        parts: list[str] = []
        if open_probes:
            parts.append(f"{len(open_probes)} of {len(probes)} escape probe(s) were NOT refused")
        if held:
            parts.append("the caged role holds " + "; ".join(
                f"{', '.join(tb['held'])} on {tb['table']}"
                + ("" if tb.get("schema_usage", True) else " (no USAGE on its schema today: one GRANT away)")
                for tb in held[:3]) + (" …" if len(held) > 3 else ""))
        if grants:
            parts.append(f"PUBLIC holds privileges on {len(grants)} bound table(s) in the catalog "
                         f"({_shown(g['table'] for g in grants)}) — a cage revokes nothing from PUBLIC")
        if rel_line:
            parts.append(rel_line)
        if tables:
            line = f"DIRECT ACCESS on {len(tables)} bound table(s) ({_shown(tables)}): " + "; ".join(parts)
        elif parts:
            line = "no bound table reached, but the cage is NOT closed: " + "; ".join(parts)
        else:
            line = "no direct privilege on the bound tables, but the cage is NOT closed: " + route_line
        if route_line and (tables or parts):
            line += "; " + route_line
        out.update(tables=len(tables), line=line, confined=False)
        if tables:
            out["tables_reached"] = tables
        if open_probes:
            out["not_refused"] = [{"probe": p_["probe"], "sqlstate": p_["sqlstate"]} for p_ in open_probes]
        if held:
            out["privileges_held"] = held
        if grants:
            out["public_grants"] = grants
        return out, GRADE_LIVE

    if public_table_grants is None and not exposure:
        # `pgcage plan`, `pgcage ci`, `pgcage mint-agent`: nobody looked at the catalog's ACLs.
        return {**out, "line": NOT_OBSERVED_DIRECT_ACCESS, "observed": "not observed"}, GRADE_PROJECTED
    out["observed"] = "catalog (PUBLIC)"
    if grants or rel_routes:
        grant_line = (f"PUBLIC holds privileges on {len(grants)} bound table(s) ({_shown(g['table'] for g in grants)}): "
                      f"every login, the caged one included, keeps them — a cage revokes nothing from PUBLIC"
                      if grants else "")
        out.update(tables=len({g["table"] for g in grants} | reached), confined=False,
                   line="; ".join(p_ for p_ in (grant_line, rel_line, route_line) if p_))
        if grants:
            out["public_grants"] = grants
        return out, GRADE_PROJECTED
    if routes:
        return {**out, "confined": False,
                "line": "no direct privilege on the bound tables, but the cage would NOT be closed: " + route_line}, GRADE_PROJECTED
    return {**out, "line": CLEAN_DIRECT_ACCESS}, GRADE_PROJECTED


def build_worst_case_card(
    spec: CageSpec,
    *,
    table_info: Mapping[str, Any] | None = None,
    compiled_sha256: str | None = None,
    grant: Mapping[str, Any] | None = None,
    tenant: str | None = None,
    tenant_limits: list[dict[str, Any]] | None = None,
    before: Mapping[str, Any] | None = None,
    rehearsal: Mapping[str, Any] | None = None,
    public_table_grants: Iterable[Mapping[str, Any]] | None = None,
    public_exposure: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Worst case of one agent key under `spec`, as `pgcage.worstcase/v1`.

    `grant` narrows the card to one key: `{"scopes": [...], "pool_caps": {...}, "ttl_seconds": n}`.
    `tenant_limits` are live `pgcage.tenant_limits` rows; pass None when they were not read, and the
    card says so. `tenant` selects one tenant's override; without it the worst tenant is reported (a
    single-tenant cage has one tenant, the sentinel, so it is always selected).
    `public_table_grants` (from the X-ray) are privileges PUBLIC holds on the bound tables today, and
    `public_exposure` what PUBLIC reaches outside them: other relations, and SECURITY DEFINER routines
    (those that reference a bound table are a route around the cage). Pass neither when the catalog's
    ACLs were not read: the card then says "not observed" instead of claiming there is nothing.
    """
    grant = dict(grant or {})
    tenant = _card_tenant(spec, tenant)
    scopes = set(grant.get("scopes") or [])
    pool_caps = {str(k): int(v) for k, v in (grant.get("pool_caps") or {}).items()}
    in_scope_verbs = [v for _, v in sorted(spec.verbs.items()) if not scopes or v.agent_scope in scopes]
    readers = [(t, r) for _, t in sorted(spec.tables.items()) for _, r in sorted(t.readers.items())
               if not scopes or r.scope in scopes]

    money: list[dict[str, Any]] = []
    for pname, pool in sorted(spec.pools.items()):
        verbs = [v for v in in_scope_verbs if v.pool == pname]
        if verbs:
            money.append(_pool_entry(spec, pool, verbs, tenant_limits, tenant, pool_caps.get(pname)))

    # Read scope: columns and masks, tenant vs all rows, and no bound on how many reads.
    reads: list[dict[str, Any]] = []
    untrusted: list[str] = []
    secret_plain: list[str] = []
    for tbl in sorted({t.key: t for t, _ in readers}.values(), key=lambda t: t.key):
        t_readers = [r for t, r in readers if t.key == tbl.key]
        info = table_info.get(tbl.key) if table_info else None
        if tbl.tenant_column:
            rows = f"one tenant ({tbl.tenant_column} = the key's tenant)"
        else:
            rows = ALL_ROWS
        plain = sorted(c for c, m in tbl.columns.items() if m == "plain")
        masked = {c: m for c, m in sorted(tbl.columns.items()) if m != "plain"}
        # A credential-shaped column returned unmasked - a key column included: a `list` reader pages
        # through other rows' keys, so an invite token that is also the primary key is handed out in bulk.
        secret_cols = [c for c in plain if _SECRET_COL_RE.search(c)]
        secret_plain += [f"{tbl.rel_key}.{c}" for c in secret_cols]
        lists_rows = any(r.mode == "list" for r in t_readers)
        reads.append({
            "table": tbl.rel_key, "binding": tbl.key, "rows": rows, "one_tenant": bool(tbl.tenant_column),
            "readers": [{"reader": r.name, "mode": r.mode, "page_limit": r.max_limit if r.mode == "list" else 1,
                         "static_where": bool(r.where)} for r in t_readers],
            "columns_plain": plain, "columns_masked": masked,
            "secret_like_columns_plain": secret_cols,
            "read_count": "unbounded within scope (no read budget)",
        })
        if info is not None:
            enum_cols = getattr(info, "enum_cols", None) or {}
            # The `email` mask returns everything after the first `@` verbatim: attacker text survives it.
            for c in sorted(c for c, m in tbl.columns.items() if m in ("plain", "email")):
                if c == tbl.tenant_column or c in enum_cols:
                    continue
                # A key the agent must already know (get-only readers) carries nothing new. A `list`
                # reader returns key values written by third parties: a text key is then as
                # attacker-controlled as any other free-text column.
                if c in tbl.key_columns and not lists_rows:
                    continue
                if info.col_types.get(c) in ("text", "character varying"):
                    untrusted.append(f"{tbl.rel_key}.{c}")

    auto_out = [v.name for v in in_scope_verbs
                if v.kind == "outbox" and _verb_auto_cap(v, spec.pools[v.pool]) > 0]
    if untrusted and auto_out:
        tri = {"fires": True, "line": (
            f"LETHAL TRIFECTA: reads untrusted free-text ({', '.join(untrusted[:3])}"
            f"{', …' if len(untrusted) > 3 else ''}) AND can auto-approve outbound verb(s) "
            f"{', '.join(auto_out)} with no human")}
    elif not auto_out:
        tri = {"fires": False, "line": "lethal trifecta: clear — no outbound verb is approved without a human"}
    elif table_info is None and readers:
        tri = {"fires": None, "line": "lethal trifecta: unknown — column types were not observed (connect to check)"}
    else:
        tri = {"fires": False, "line": "lethal trifecta: clear — no free-text column is readable"}
    tri.update({"untrusted_text_columns": untrusted, "auto_outbound_verbs": auto_out,
                "column_types": "catalog" if table_info is not None else "not observed", "static": True})

    ttl = grant.get("ttl_seconds")
    action_ttl = max((v.ttl_seconds for v in in_scope_verbs), default=0)
    expiry = {
        "key_admission_expiry_seconds": ttl,
        "admitted_action_ttl_seconds": action_ttl,
        "line": (
            f"key stops admitting {'at expiry (agent keys live at most 15m)' if ttl is None else f'after {_fmt_secs(int(ttl))}'}; an action it "
            f"admitted can still start for up to {_fmt_secs(action_ttl)} after admission, and a claimed action "
            f"runs to completion"),
    }

    direct, direct_grade = _direct_table_access(rehearsal, public_table_grants, public_exposure)
    deleg = spec.delegation if spec.delegation_enabled else None
    card: dict[str, Any] = {
        "format": FORMAT_CARD,
        "spec_sha256": spec.spec_sha256,
        "compiled_sha256": compiled_sha256,
        "subject": {
            "kind": "key" if grant else "spec",
            "scopes": sorted(scopes) if scopes else "all scopes in the spec",
            "tenant": tenant, "pool_caps": pool_caps or None, "ttl_seconds": ttl,
            "delegation": None if deleg is None else {
                "enabled": True, "max_depth": deleg.max_depth, "max_children_per_grant": deleg.max_children_per_grant,
                "line": (f"this key can mint up to {deleg.max_children_per_grant} child key(s) per grant, "
                         f"{deleg.max_depth} level(s) deep; a child is attenuated, and the caps on this card "
                         f"cover the whole subtree"),
            },
        },
        "before": dict(before) if before else None,
        "direct_table_access": direct,
        "money_out": money,
        "read_scope": reads,
        "expiry": expiry,
        "lethal_trifecta": tri,
        "evidence": {
            "grades": {
                "before": GRADE_CATALOG if before else None,
                "money_out": GRADE_PROJECTED,
                "read_scope": GRADE_PROJECTED,
                "direct_table_access": direct_grade,
            },
            "tenant_limits": _limits_evidence(tenant_limits),
            "tenant_limits_read": tenant_limits is not None,
            "assumptions": [
                "caps and overrides as configured now; the admin role can change overrides (audited)",
                "the cage's own logins and the table owner are not the agent",
            ],
        },
    }
    if secret_plain:
        card["warnings"] = [f"secret-like column(s) readable unmasked through the cage: {', '.join(secret_plain)} "
                            f"(mask them, or leave them out of [tables.<key>.columns])"]
    if rehearsal and rehearsal.get("total"):  # the probes ran (as the caged role - the rehearsal proved that first)
        card["escape_refusals"] = {"refused": rehearsal["refused"], "total": rehearsal["total"], "sqlstate": "42501"}
        if rehearsal["refused"] != rehearsal["total"]:
            card["escape_refusals"]["not_refused"] = [
                {"probe": p["probe"], "sqlstate": p["sqlstate"]} for p in rehearsal["probes"] if not p["refused"]]
        if rehearsal.get("probe_evidence"):  # how many were statements the server refused, how many catalog reads
            card["evidence"]["escape_probes"] = dict(rehearsal["probe_evidence"])
    return card


def _limits_evidence(tenant_limits: list[dict[str, Any]] | None) -> str:
    if tenant_limits is None:
        return "not read — figures use spec defaults; a live override replaces them and may be higher"
    if not getattr(tenant_limits, "complete", True):
        total = getattr(tenant_limits, "rows_total", None)
        return (f"read live from pgcage.tenant_limits (all {total} rows, grouped by distinct cap and pause; "
                f"nothing truncated)")
    return "read live from pgcage.tenant_limits"


def _fmt_secs(n: int) -> str:
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if n >= size and n % size == 0:
            return f"{n // size}{unit}"
    return f"{n}s"


def card_summary_line(card: Mapping[str, Any]) -> str:
    """One line for `pgcage plan`, `pgcage ci` and `pgcage mint-agent`."""
    parts = []
    for p in card["money_out"]:
        if p["kind"] == "hold":
            parts.append(f"{p['pool']} <= {p['ceiling_units']} holds at once")
        else:
            parts.append(f"{p['pool']} <= {p['ceiling_units']} {p['unit']}/{p['window']} "
                         f"(no human <= {p['no_human']['units']})")
    reads = card["read_scope"]
    if not reads:
        scope = "no reads"
    elif all(r["one_tenant"] for r in reads):
        scope = f"reads {len(reads)} table(s), one tenant"
    else:
        scope = f"reads {len(reads)} table(s), {ALL_ROWS}"
    unbounded = sorted(p["pool"] for p in card["money_out"] if p["override_max"] is None)
    exceeded = sorted(p["pool"] for p in card["money_out"] if p.get("override_max_exceeded"))
    limits_read = card["evidence"].get("tenant_limits_read", "not read" not in card["evidence"]["tenant_limits"])
    if exceeded:  # the loudest fact wins: a live row is above the bound the spec declares
        ov = f"tenant overrides: {OVERRIDE_EXCEEDED} ({', '.join(exceeded)})"
        if unbounded:
            ov += f"; {OVERRIDE_UNBOUNDED}"
    elif unbounded:
        ov = f"{OVERRIDE_UNBOUNDED}"
    else:  # read or not: the engine clamps every effective cap to override_max at admission
        ov = "tenant overrides: bounded by override_max"
    tri = card["lethal_trifecta"]["fires"]
    tri_s = "FIRES" if tri else ("unknown" if tri is None else "clear")
    line = f"worst case: {'; '.join(parts) or 'no verbs in scope'} · {scope} · {ov} · lethal trifecta: {tri_s}"
    if card["money_out"] and not limits_read:
        # Spec-only cards (`pgcage plan` without a database, `pgcage mint-agent`): the ceilings above are
        # the spec's defaults, and a live tenant override REPLACES a default - it may be higher.
        line += f" · {LIMITS_NOT_READ}"
    direct = card["direct_table_access"]
    if direct.get("confined") is False:  # absent = nothing live to say; only a finding is printed
        if direct.get("tables"):
            line += " · DIRECT TABLE ACCESS: " + str(direct["tables"]) + " bound table(s)"
        if direct.get("definer_routes"):
            line += f" · {len(direct['definer_routes'])} DEFINER ROUTE(S) AROUND THE CAGE"
        if direct.get("relation_routes"):
            line += f" · {len(direct['relation_routes'])} RELATION ROUTE(S) AROUND THE CAGE"
        if not direct.get("tables") and not direct.get("definer_routes"):
            line += " · CAGE NOT CLOSED"
    return _one_line(line)


def render_card_text(card: Mapping[str, Any]) -> str:
    """The terminal card. Plain text: it must survive a log file and a CI job.

    Every string of the card is made inert first (`_inert_tree`): a table or column name is whatever
    its owner typed, including a line break followed by `::warning ...`, and a CI runner reads its
    commands from this very output.
    """
    card = _inert_tree(card)
    g = card["evidence"]["grades"]
    out = [f"WORST-CASE CARD  {FORMAT_CARD}", "=" * 72]
    b = card.get("before")
    if b:
        out.append(f"BEFORE  role {b['role']!r} today".ljust(60) + f"[{g['before']}]")
        out.append(f"  reads {b['tables_readable']} of {b['tables_total']} tables · writes {b['tables_writable']} · "
                   f"can TRUNCATE {b['tables_truncatable']} · can DROP {b['tables_droppable']}")
        other = [(b.get("views_readable", 0), "view(s)"), (b.get("matviews_readable", 0), "materialized view(s)"),
                 (b.get("foreign_tables_readable", 0), "foreign table(s)")]
        if any(n for n, _ in other):
            line = "  also reads " + ", ".join(f"{n} {label}" for n, label in other)
            if b.get("views_writable"):
                line += f" · writes through {b['views_writable']} view(s) / foreign table(s)"
            out.append(line)
        sec = b["secret_like_columns_readable"]
        if sec:
            out.append(f"  secret-like columns readable: {sec} (e.g. {', '.join(b['secret_like_examples'][:3])})")
        else:
            out.append("  secret-like columns readable: 0")
        out.append("")
    after_grade = g["direct_table_access"]
    out.append("AFTER   caged agent key".ljust(60) + f"[{GRADE_PROJECTED}]")
    direct = card["direct_table_access"]
    out.append(f"  direct tables   {direct['line']}  [{after_grade}]")
    outside = direct.get("outside_the_cage") or {}
    if outside:
        bits = []
        rels = outside.get("public_relations")
        if rels:
            bits.append(f"PUBLIC holds privileges on {rels['count']} relation(s) the cage does not bind "
                        f"(e.g. {_shown(rels['examples'])})")
        fns = outside.get("public_definers")
        if fns:
            bits.append(f"PUBLIC may EXECUTE {fns['count']} SECURITY DEFINER routine(s) (e.g. {_shown(fns['examples'], 2)})")
        out.append(f"  {'':<15} outside the cage: {'; '.join(bits)} — every login keeps these, the caged one included")
    er = card.get("escape_refusals")
    if er:
        out.append(f"  escapes         {er['refused']}/{er['total']} probes refused with {er['sqlstate']}  [{GRADE_LIVE}]")
        ev = (card.get("evidence") or {}).get("escape_probes")
        if ev:
            out.append(f"  {'':<15} {ev['line']}")
        for nr in er.get("not_refused", []):
            out.append(f"  {'':<15} NOT refused: {nr['probe']} -> {nr['sqlstate']}")
    for p in card["money_out"]:
        if p["kind"] == "hold":
            out.append(f"  {p['pool']:<15} <= {p['ceiling_units']} holds active at once")
        else:
            out.append(f"  {p['pool']:<15} <= {p['ceiling_units']} {p['unit']} per {p['window']} window")
            out.append(f"  {'':<15} no human: <= {p['no_human']['units']}  ({p['no_human']['basis']})")
        lim = p["tenant_limits"]
        hold = p["kind"] == "hold"
        default = (f"count {p['spec_cap_count']}" if hold
                   else f"cap {p['spec_cap_units']}, count {p['spec_cap_count']}")
        if lim["scope"] == "tenant" and lim["override"]:
            words = _override_words(lim["override"], hold)
            if words:
                out.append(f"  {'':<15} tenant override in force: {words} (spec default {default})")
            if lim["override"].get("paused") and not words:
                out.append(f"  {'':<15} tenant override in force: paused only (caps are the spec default {default})")
        elif lim["scope"] == "worst tenant" and lim.get("above_default"):
            a = lim["above_default"][0]
            # The true number of rows: `above_default` itself is a sample of at most ten.
            n_above = lim.get("above_default_rows", len(lim["above_default"]))
            out.append(f"  {'':<15} {n_above} tenant override(s) above the spec default {default} "
                       f"(e.g. {a['tenant']}: {_override_words(a, hold) or 'no cap this pool reads'})")
        if p["grant_cap"] is not None:
            out.append(f"  {'':<15} key cap {p['grant_cap']} ({p['grant_cap_basis']})")
        if p.get("note"):
            out.append(f"  {'':<15} {p['note']}")
        if lim.get("note"):
            out.append(f"  {'':<15} {lim['note']}")
        out.append(f"  {'':<15} {p['override_bound']}")
        fut = p.get("future_override_ceiling")
        if fut is not None and (p.get("override_max_exceeded") or fut["units"] != p["ceiling_units"]):
            out.append(f"  {'':<15} live ceiling {p['ceiling_units']} · ceiling a NEW override could reach "
                       f"(override_max = {p['override_max']}): {fut['units']}")
    if not card["money_out"]:
        out.append("  money out       none — no verb in scope")
    for r in card["read_scope"]:
        masked = f", {len(r['columns_masked'])} masked" if r["columns_masked"] else ""
        out.append(f"  reads           {r['table']}: {r['rows']}; {len(r['columns_plain'])} plain column(s){masked}")
    if card["read_scope"]:
        out.append(f"  {'':<15} read count: {card['read_scope'][0]['read_count']}")
    deleg = (card.get("subject") or {}).get("delegation")
    if deleg:
        out.append(f"  delegation      {deleg['line']}")
    out.append(f"  expiry          {card['expiry']['line']}")
    out.append(f"  {card['lethal_trifecta']['line']}")
    for w in card.get("warnings") or []:
        out.append(f"  WARNING         {w}")
    out.append("")
    out.append(f"evidence  spec {card['spec_sha256'][:12]}"
               + (f" · compiled {card['compiled_sha256'][:12]}" if card.get("compiled_sha256") else "")
               + f" · tenant limits {card['evidence']['tenant_limits']}")
    return "\n".join(_inert_line(line) for line in out) + "\n"


def _override_words(row: Mapping[str, Any], hold: bool = False) -> str:
    """`cap 200, count 3` from an override row, naming only the caps it sets and this pool reads."""
    bits = []
    if row.get("cap_units") is not None and not hold:
        bits.append(f"cap {row['cap_units']}")
    if row.get("cap_count") is not None:
        bits.append(f"count {row['cap_count']}")
    return ", ".join(bits)


# ----------------------------------------------------------------------------------------------
# Text hygiene: every rendered string is inert (W4R1 C-09)
# ----------------------------------------------------------------------------------------------

def _inert(text: str) -> str:
    """A database-derived string as it may be printed: control characters (line breaks, ESC, C1, the
    Unicode line separators, zero-width and bidi marks) become spaces, and the legacy `##[command]`
    marker is broken. Character for character otherwise, so alignment and wording are untouched."""
    return CONTROL_CHARS_RE.sub(" ", text).replace("##[", "# #[")


def _inert_tree(value: Any) -> Any:
    """A copy of a report structure with every string (keys included) passed through `_inert`."""
    if isinstance(value, str):
        return _inert(value)
    if isinstance(value, Mapping):
        return {(_inert(k) if isinstance(k, str) else k): _inert_tree(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_inert_tree(v) for v in value]
    return value


def _inert_line(line: str) -> str:
    """Final guard for one output line: no line may start a workflow command (`::name ...`), which
    GitHub's runner looks for after trimming leading whitespace and Forgejo's at column 0."""
    line = _inert(line)
    stripped = line.lstrip()
    if stripped.startswith("::"):
        return f"{line[: len(line) - len(stripped)]}: :{stripped[2:]}"
    return line


def _one_line(text: str) -> str:
    return _inert_line(text)


def _limits_basis(card: Mapping[str, Any] | None) -> tuple[bool, Any]:
    """What a card's ceilings rest on: (live tenant limits were read, which tenant)."""
    if not card:
        return (False, None)
    ev = card.get("evidence") or {}
    read = ev.get("tenant_limits_read", "not read" not in str(ev.get("tenant_limits", "not read")))
    return (bool(read), (card.get("subject") or {}).get("tenant"))


def render_card_markdown(card: Mapping[str, Any], base: Mapping[str, Any] | None = None) -> str:
    """CI Markdown. With `base` (the card of the spec being replaced) changed cells read `old → new`.

    A diff only means something when both cards rest on the same basis. `pgcage plan` builds the new
    card from live tenant limits and the base card from the old spec alone; comparing those would show
    `50000 → 60000` for a revision that only edits a description (a tenant holds a 60000 override).
    When the bases differ, the `old → new` cells compare both specs under their OWN default caps, and
    the live worst-tenant figure is printed next to them, clearly labelled.
    """
    card = _inert_tree(card)
    base = None if base is None else _inert_tree(base)
    base_pools = {p["pool"]: p for p in (base or {}).get("money_out", [])}
    same_basis = base is None or _limits_basis(card) == _limits_basis(base)

    def spec_default(p: Mapping[str, Any], field: str, fallback: Any) -> Any:
        return (p.get("spec_default") or {}).get(field, fallback)

    def ceiling_of(p: Mapping[str, Any]) -> Any:
        return p["ceiling_units"] if same_basis else spec_default(p, "ceiling_units", p["ceiling_units"])

    def no_human_of(p: Mapping[str, Any]) -> Any:
        return p["no_human"]["units"] if same_basis else spec_default(p, "no_human_units", p["no_human"]["units"])

    def bound_of(p: Mapping[str, Any]) -> str:
        if p["override_max"] is None:
            return "unbounded by spec"
        return f"≤ {p['override_max']}"

    def cell(pool: str, new: Any, pick: Callable[[Mapping[str, Any]], Any]) -> str:
        old_p = base_pools.get(pool)
        if base is not None and old_p is None:
            return f"_new_ → **{new}**"
        if old_p is not None and pick(old_p) != new:
            return f"{pick(old_p)} → **{new}**"
        return str(new)

    lines = ["## Worst-case card", "",
             "| Pool | Window | Ceiling | No human | Tenant overrides |", "|---|---|---|---|---|"]
    live_notes: list[str] = []
    for p in card["money_out"]:
        unit = "holds" if p["kind"] == "hold" else p["unit"]
        ov = bound_of(p)
        ov_cell = cell(p["pool"], ov, bound_of)
        if p.get("override_max_exceeded"):
            ov_cell += f" — **{OVERRIDE_EXCEEDED}**"
        lines.append(
            f"| `{p['pool']}` | {p['window']} | {cell(p['pool'], ceiling_of(p), ceiling_of)} {unit} | "
            f"{cell(p['pool'], no_human_of(p), no_human_of)} | {ov_cell} |")
        if not same_basis and (p["ceiling_units"] != ceiling_of(p) or p["no_human"]["units"] != no_human_of(p)):
            live_notes.append(f"`{p['pool']}`: live worst tenant ≤ {p['ceiling_units']} {unit} "
                              f"(no human ≤ {p['no_human']['units']}) — a tenant override in force, not this revision")
    for name in sorted(set(base_pools) - {p["pool"] for p in card["money_out"]}):
        lines.append(f"| `{name}` | — | {ceiling_of(base_pools[name])} → **removed** | — | — |")
    lines.append("")
    if not same_basis:
        lines.append("- **Diff basis:** `old → new` compares both specs under their own default caps "
                     "(the two cards did not read the same tenant limits).")
        for note in live_notes:
            lines.append(f"- **Live:** {note}.")
    for p in card["money_out"]:
        if p.get("override_max_exceeded"):
            lines.append(f"- **`{p['pool']}`:** {p['override_bound']}.")
    reads = card["read_scope"]
    tenants = "one tenant" if reads and all(r["one_tenant"] for r in reads) else (ALL_ROWS if reads else "no reads")
    lines.append(f"- **Reads:** {len(reads)} table(s), {tenants}; read count unbounded within scope.")
    deleg = (card.get("subject") or {}).get("delegation")
    if deleg:
        lines.append(f"- **Delegation:** {deleg['line']}.")
    lines.append(f"- **Expiry:** {card['expiry']['line']}.")
    tri, old_tri = card["lethal_trifecta"], (base or {}).get("lethal_trifecta")
    flip = " _(changed by this revision)_" if old_tri is not None and old_tri["fires"] != tri["fires"] else ""
    lines.append(f"- **{tri['line']}**{flip}")
    for w in card.get("warnings") or []:
        lines.append(f"- **Warning:** {w}.")
    if card["direct_table_access"].get("confined") is False:
        lines.append(f"- **Direct table access:** {card['direct_table_access']['line']}.")
    if any(p["override_max"] is None for p in card["money_out"]):
        lines.append(f"- {OVERRIDE_UNBOUNDED}.")
    lines.append(f"- Evidence: `{GRADE_PROJECTED}` from spec `{card['spec_sha256'][:12]}`; "
                 f"tenant limits {card['evidence']['tenant_limits']}.")
    lines.append("")
    return "\n".join(lines)


# ----------------------------------------------------------------------------------------------
# DSN handling (credentials never leave this function's return value)
# ----------------------------------------------------------------------------------------------

def resolve_try_dsn(explicit: str | None, env: Mapping[str, str] | None = None) -> tuple[str, str, list[str]]:
    """Return `(dsn, source_label, warnings)`. The DSN is never placed in the label or a warning."""
    e = os.environ if env is None else env
    if explicit:
        return explicit, "--dsn", [
            "--dsn puts credentials in your shell history and the process list; "
            "prefer PGCAGE_TRY_DSN or DATABASE_URL"]
    for var in ("PGCAGE_TRY_DSN", "DATABASE_URL"):
        val = (e.get(var) or "").strip()
        if val:
            return val, f"env:{var}", []
    if any(e.get(k) for k in ("PGHOST", "PGDATABASE", "PGSERVICE", "PGUSER")):
        return "", "env:PG*", []
    raise ValueError("set PGCAGE_TRY_DSN or DATABASE_URL (or pass --dsn)")


def _safe_error(exc: BaseException) -> str:
    """An error line that cannot carry a connection string, a control character or a grant token.

    Database errors go through the one shared sanitizer (`error_codes.sanitize_psycopg_error_for_cli`):
    a server-raised message is shown with its SQLSTATE, made inert and bounded; a client-side error and
    SQLSTATE class 08 (whose text libpq builds from the DSN) only ever say "check DSN and connectivity";
    a message that itself resembles a connection string is withheld whole.
    """
    if isinstance(exc, psycopg.Error):
        return sanitize_psycopg_error_for_cli(exc)
    return f"{type(exc).__name__}: {sanitize_text_line(exc)}"


def _connect(dsn: str) -> psycopg.Connection:
    # prepare_threshold=None: no server-side prepared statements to strand on a pooled backend.
    return psycopg.connect(dsn, autocommit=True, prepare_threshold=None, application_name="pgcage-try")


# ----------------------------------------------------------------------------------------------
# Pooler detection
# ----------------------------------------------------------------------------------------------

def detect_pooler(conn: psycopg.Connection, samples: int = 3) -> dict[str, Any]:
    """Look for a connection pooler between us and PostgreSQL, using read-only statements only.

    Signals (measured against PgBouncer 1.26 in transaction and session mode):
    * the backend PID in the startup BackendKeyData differs from `pg_backend_pid()` — a pooler
      hands every client a synthetic cancel key;
    * `pg_backend_pid()` changes between autocommit statements — transaction pooling;
    * we connected over TCP but the server sees a Unix-socket client.

    A quiet transaction pooler hands one client the same backend every time, so a stable PID
    proves nothing; and `SHOW pool_mode` is forwarded to PostgreSQL (42704) on an ordinary
    database, so it cannot be used either.
    """
    startup_pid = conn.info.backend_pid
    pids: list[int] = []
    server_port: int | None = None
    for _ in range(max(2, samples)):
        row = conn.execute("SELECT pg_catalog.pg_backend_pid(), pg_catalog.inet_client_port()").fetchone()
        pids.append(int(row[0]))
        server_port = row[1]
    host = conn.info.host or ""
    over_tcp = not host.startswith("/")
    local_port: int | None = None
    if over_tcp:
        try:
            dup = socket.socket(fileno=os.dup(conn.fileno()))  # family (IPv4 / IPv6) is read from the descriptor
            try:
                local_port = int(dup.getsockname()[1])
            finally:
                dup.close()
        except (OSError, IndexError, TypeError):
            local_port = None
    signals: list[str] = []
    if startup_pid != pids[0]:
        signals.append("startup BackendKeyData PID differs from pg_backend_pid()")
    if len(set(pids)) > 1:
        signals.append("pg_backend_pid() changed between statements (transaction pooling)")
    if over_tcp and server_port is None:
        signals.append("connected over TCP but the server sees a Unix-socket client")
    notes: list[str] = []
    if over_tcp and server_port is not None and local_port is not None and server_port != local_port:
        notes.append("client port differs at the server (NAT or TCP proxy; not treated as a pooler)")
    return {"detected": bool(signals), "signals": signals, "notes": notes, "backend_pids_sampled": len(set(pids))}


# ----------------------------------------------------------------------------------------------
# Read-only X-ray
# ----------------------------------------------------------------------------------------------

Q_ROLE = """
SELECT r.oid::bigint AS oid, r.rolname::text AS name, r.rolsuper, r.rolbypassrls, r.rolreplication, r.rolcreaterole,
       r.rolcanlogin,
       current_user::text AS current_user, session_user::text AS session_user,
       current_database()::text AS database, current_setting('server_version') AS server_version,
       current_setting('server_version_num')::int AS server_version_num,
       current_setting('transaction_isolation') AS isolation, current_setting('transaction_read_only') AS read_only,
       pg_is_in_recovery() AS in_recovery
  FROM pg_roles r WHERE r.rolname = COALESCE(%(role)s, current_user)
"""

# Every identity the role can act as: itself, each role it can SET ROLE to, and each role it can take
# over with an ADMIN OPTION. `has_*_privilege(<id>)` already answers for what that identity inherits and
# for PUBLIC.
#
# `reach` is a fixpoint over two edge kinds, from every identity already reached:
#   * SET: `pg_has_role(x, r, 'SET')` - x can SET ROLE to r;
#   * ADMIN: some membership `m.member -> m.roleid WITH ADMIN OPTION` where x IS m.member or inherits
#     it. PostgreSQL checks an ADMIN OPTION against the CURRENT user, so one held by a SET ROLE target
#     is as usable as one the login holds itself (`SET ROLE ops; GRANT owner TO ops WITH SET TRUE;
#     SET ROLE owner`). Membership in a superuser role can only be granted by a superuser: left out.
#
# SET ROLE identities are mutually exclusive, so reach is decided PER IDENTITY (schema USAGE and the
# table privilege held by the same one) and only then OR-ed together - never USAGE from one and SELECT
# from another. What an identity acts with (`grp`) is itself plus every role taken over with an ADMIN
# OPTION: whoever holds that option can GRANT the role to ANY identity WITH INHERIT TRUE before switching
# to it. PostgreSQL refuses only a membership loop, so a taken role that already is a member of the
# identity is left out. SUPERUSER and BYPASSRLS are never inherited: only the identity's own count.
_IDS_CTE = """
WITH RECURSIVE me AS (SELECT r.oid, r.rolsuper FROM pg_roles r WHERE r.rolname = %(role)s),
reach(oid, taken) AS (
  SELECT me.oid, false FROM me
  UNION
  SELECT nxt.oid, nxt.taken
    FROM reach x
   CROSS JOIN me
   CROSS JOIN LATERAL (
     SELECT r.oid, false AS taken FROM pg_roles r
      WHERE r.oid <> x.oid AND pg_has_role(x.oid, r.oid, 'SET')
     UNION ALL
     SELECT m.roleid, true FROM pg_auth_members m JOIN pg_roles t ON t.oid = m.roleid
      WHERE m.admin_option AND NOT t.rolsuper AND m.roleid <> me.oid AND pg_has_role(x.oid, m.member, 'USAGE')
   ) nxt
   WHERE NOT me.rolsuper
),
ids AS (
  SELECT r.oid, r.rolsuper, r.rolbypassrls, bool_or(x.taken) AS taken
    FROM reach x JOIN pg_roles r ON r.oid = x.oid
   GROUP BY r.oid, r.rolsuper, r.rolbypassrls
),
grp(id, member) AS (
  SELECT i.oid, i.oid FROM ids i
  UNION
  SELECT i.oid, t.oid FROM ids i JOIN ids t ON t.taken AND NOT pg_has_role(t.oid, i.oid, 'MEMBER')
)
"""

_USER_RELATION_FILTER = """
   AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pgcage', 'pgcage_api', 'agent_api')
   AND n.nspname !~ '^pg_(toast|temp)'
"""

# Tables AND the other relations a role reads data through: views, materialized views, foreign tables.
# `g` is what identity `i` acts with (its `grp`). `sel_unfiltered`: some identity reads the relation with no
# row filter - it is a superuser, has BYPASSRLS, or has the owner's privileges on a table whose RLS is not FORCEd.
Q_TABLES = _IDS_CTE + """
SELECT c.oid::bigint AS oid, n.nspname::text AS schema, c.relname::text AS name, c.relkind::text AS kind,
       pg_get_userbyid(c.relowner)::text AS owner, c.relispartition AS is_partition,
       EXISTS (SELECT 1 FROM pg_inherits inh WHERE inh.inhrelid = c.oid) AS is_child,
       c.relrowsecurity AS rls, c.relforcerowsecurity AS force_rls, greatest(c.reltuples, 0)::bigint AS est_rows,
       bool_or(g.usage) AS usage,
       bool_or(g.usage AND g.sel) AS sel,
       bool_or(g.usage AND g.wr) AS wr,
       bool_or(g.usage AND g.upd) AS upd,
       bool_or(g.usage AND g.del) AS del,
       bool_or(g.usage AND g.trunc) AS trunc,
       bool_or(g.owns_table OR g.owns_schema) AS owns,
       bool_or(g.usage AND g.sel AND (i.rolsuper OR i.rolbypassrls OR (g.owns_table AND NOT c.relforcerowsecurity)))
         AS sel_unfiltered
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
 CROSS JOIN ids i
 CROSS JOIN LATERAL (
   SELECT bool_or(has_schema_privilege(m.member, n.oid, 'USAGE')) AS usage,
          bool_or(has_table_privilege(m.member, c.oid, 'SELECT') OR has_any_column_privilege(m.member, c.oid, 'SELECT')) AS sel,
          bool_or(has_table_privilege(m.member, c.oid, 'INSERT') OR has_table_privilege(m.member, c.oid, 'UPDATE')
                  OR has_table_privilege(m.member, c.oid, 'DELETE') OR has_any_column_privilege(m.member, c.oid, 'INSERT')
                  OR has_any_column_privilege(m.member, c.oid, 'UPDATE')) AS wr,
          bool_or(has_table_privilege(m.member, c.oid, 'UPDATE') OR has_any_column_privilege(m.member, c.oid, 'UPDATE')) AS upd,
          bool_or(has_table_privilege(m.member, c.oid, 'DELETE')) AS del,
          bool_or(has_table_privilege(m.member, c.oid, 'TRUNCATE')) AS trunc,
          bool_or(pg_has_role(m.member, c.relowner, 'USAGE')) AS owns_table,
          bool_or(pg_has_role(m.member, n.nspowner, 'USAGE')) AS owns_schema
     FROM grp m WHERE m.id = i.oid
 ) g
 WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')""" + _USER_RELATION_FILTER + """
 GROUP BY c.oid, n.nspname, n.oid, c.relname, c.relkind, c.relowner, c.relispartition, c.relrowsecurity,
          c.relforcerowsecurity, c.reltuples
 ORDER BY n.nspname, c.relname
"""

Q_COLUMNS = _IDS_CTE + """
SELECT a.attrelid::bigint AS rel, a.attname::text AS name, format_type(a.atttypid, NULL) AS fmt,
       t.typtype::text AS typtype, tn.nspname::text AS type_schema, """ + _VALID_NOT_NULL_SQL + """ AS not_null,
       COALESCE(co.collisdeterministic, true) AS deterministic, """ + BUILTIN_DET_COLLATION_SQL + """ AS builtin_collation,
       a.attgenerated::text AS generated,
       pg_get_userbyid(t.typowner)::text AS type_owner,
       t.typinput::regproc::text AS typ_in, t.typoutput::regproc::text AS typ_out,
       (t.typtype = 'e' AND (
          EXISTS (SELECT 1 FROM pg_cast pc WHERE pc.oid >= 16384 AND (pc.castsource = t.oid OR pc.casttarget = t.oid))
          OR EXISTS (SELECT 1 FROM pg_operator po WHERE po.oid >= 16384 AND (po.oprleft = t.oid OR po.oprright = t.oid))
       )) AS enum_custom,
       EXISTS (SELECT 1 FROM ids i
                WHERE EXISTS (SELECT 1 FROM grp m WHERE m.id = i.oid AND has_schema_privilege(m.member, n.oid, 'USAGE'))
                  AND EXISTS (SELECT 1 FROM grp m WHERE m.id = i.oid
                                                    AND has_column_privilege(m.member, a.attrelid, a.attnum, 'SELECT')))
         AS can_read
  FROM pg_attribute a
  JOIN pg_class c ON c.oid = a.attrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_type t ON t.oid = a.atttypid
  JOIN pg_namespace tn ON tn.oid = t.typnamespace
  LEFT JOIN pg_collation co ON co.oid = a.attcollation
 WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r', 'p', 'v', 'm', 'f')""" + _USER_RELATION_FILTER + """
 ORDER BY a.attrelid, a.attnum
"""

Q_PKS = """
SELECT i.indrelid::bigint AS rel, array_agg(a.attname::text ORDER BY k.ord) AS cols
  FROM pg_index i
  JOIN unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord) ON true
  JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
 WHERE i.indisprimary AND i.indisvalid AND k.ord <= i.indnkeyatts
 GROUP BY i.indrelid
"""

# Who else reaches user relations: table-level grants, column-level grants (`attacl`), and owners -
# an owner holds everything on its table through the default ACL even when `relacl` is NULL.
Q_OTHER_GRANTS = """
WITH rel AS (
  SELECT c.oid, c.relowner, c.relacl
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')""" + _USER_RELATION_FILTER + """
), g AS (
  SELECT r.oid, x.grantee, x.privilege_type::text AS priv, false AS owned
    FROM rel r, LATERAL aclexplode(r.relacl) x
   WHERE r.relacl IS NOT NULL AND x.grantee <> r.relowner
  UNION ALL
  SELECT r.oid, x.grantee, x.privilege_type::text, false
    FROM rel r
    JOIN pg_attribute a ON a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL,
         LATERAL aclexplode(a.attacl) x
   WHERE x.grantee <> r.relowner
  UNION ALL
  SELECT r.oid, r.relowner, NULL, true FROM rel r
)
SELECT CASE WHEN g.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(g.grantee)::text END AS grantee,
       (g.grantee = 0) AS pseudo_public,
       count(DISTINCT g.oid) FILTER (WHERE NOT g.owned)::int AS tables,
       count(DISTINCT g.oid) FILTER (WHERE g.priv IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE'))::int AS writable,
       count(DISTINCT g.oid) FILTER (WHERE g.owned)::int AS owned
  FROM g
 GROUP BY g.grantee ORDER BY 3 DESC, 5 DESC, 1
"""

_TABLE_PRIVS = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
_COLUMN_LEVEL_PRIVS = ("SELECT", "INSERT", "UPDATE", "REFERENCES")


def _table_privileges(server_version_num: int) -> list[str]:
    """Every table privilege; MAINTAIN from PostgreSQL 17 (`has_table_privilege` raises on it before)."""
    return [*_TABLE_PRIVS, *(["MAINTAIN"] if server_version_num >= 170000 else [])]


# The relations a rehearsal touches: bound tables and the projection journal. Catalog columns only.
Q_TARGETS = """
SELECT c.oid::bigint AS oid, n.nspname::text AS schema, c.relname::text AS name,
       c.relrowsecurity AS rls, c.relforcerowsecurity AS force_rls,
       c.relpages::bigint AS relpages, greatest(c.reltuples, 0)::bigint AS est_rows,
       COALESCE(pg_stat_get_live_tuples(c.oid), 0)::bigint AS live_tuples,
       has_schema_privilege('public', n.oid, 'USAGE') AS public_usage,
       ARRAY(SELECT p.priv FROM unnest(%(privs)s::text[]) AS p(priv)
              WHERE has_table_privilege('public', c.oid, p.priv)
                 OR (p.priv IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES')
                     AND has_any_column_privilege('public', c.oid, p.priv))) AS public_privs
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE (n.nspname, c.relname) IN (SELECT * FROM unnest(%(schemas)s::text[], %(names)s::text[]))
"""

# What PUBLIC - and therefore every login, the caged one included - reaches that is NOT a bound table.
# A cage revokes nothing from PUBLIC. `%(privs)s`: `_table_privileges()` joined with commas.
Q_PUBLIC_RELATIONS = """
SELECT n.nspname::text AS schema, c.relname::text AS name
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')""" + _USER_RELATION_FILTER + """
   AND has_schema_privilege('public', n.oid, 'USAGE')
   AND (has_table_privilege('public', c.oid, %(privs)s)
        OR has_any_column_privilege('public', c.oid, 'SELECT,INSERT,UPDATE,REFERENCES'))
 ORDER BY 1, 2
"""

# A routine's whole source. W16 CD-1b: a SQL-standard (`BEGIN ATOMIC`) body leaves `prosrc` empty and is read back.
_SRC = ("CASE WHEN p.prosqlbody IS NOT NULL AND p.prokind IN ('f', 'p') THEN pg_catalog.pg_get_function_sqlbody(p.oid)"
        " ELSE p.prosrc END AS src")

# A SECURITY DEFINER routine `p` (owner `o`), with its whole source: what it reaches is `_definer_hits`'.
_DEFINER_COLUMNS = """
SELECT p.oid::regprocedure::text AS routine, p.oid::bigint AS oid, pg_get_userbyid(p.proowner)::text AS owner,
       """ + _SRC

# SECURITY DEFINER routines outside the cage that `%(who)s` may run: PUBLIC for the read-only X-ray, the caged
# role itself during a rehearsal. It may EXECUTE the routine, or an aggregate it supports, and reaches that by
# name or wherever stored code embeds it by OID (`callable_by`: a view, default, CHECK, domain, policy,
# operator, cast, SQL-standard body - PostgreSQL checks EXECUTE there, not the schema's USAGE). PostgreSQL grants
# EXECUTE on every new function to PUBLIC, so an application's definer stays callable by a caged login unless
# somebody revoked it. A trigger function is never called directly, but W16 CD-2: one `%(who)s` may EXECUTE, name
# and attach to a table of its own - a temporary one, by default - runs as its owner (`runnable_by`). The ones
# already attached elsewhere: `Q_TRIGGER_DEFINERS`.
Q_CALLABLE_DEFINERS = _DEFINER_COLUMNS + """
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  JOIN pg_roles o ON o.oid = p.proowner
 WHERE p.prosecdef AND p.prokind IN ('f', 'p')""" + _USER_RELATION_FILTER + """
   AND p.prorettype <> 'pg_catalog.event_trigger'::regtype
   AND """ + runnable_by("%(who)s") + """
 ORDER BY 1
"""

# SECURITY DEFINER trigger functions on a relation outside the cage, with the statements (`ops`) they fire on:
# the function runs as its owner, whoever wrote the row. `_relation_routes` anchors the ones that reference a
# bound table in `Q_RELATION_ROUTES`, so every route that writes such a relation reaches the table too.
Q_TRIGGER_DEFINERS = _DEFINER_COLUMNS + """, tc.oid::bigint AS rel,
       ARRAY(SELECT b.op FROM (VALUES (4, 'INSERT'), (16, 'UPDATE'), (8, 'DELETE'), (32, 'TRUNCATE')) b(bit, op)
              WHERE (tg.tgtype & b.bit) <> 0) AS ops
  FROM pg_trigger tg
  JOIN pg_class tc ON tc.oid = tg.tgrelid
  JOIN pg_namespace n ON n.oid = tc.relnamespace
  JOIN pg_proc p ON p.oid = tg.tgfoid
  JOIN pg_roles o ON o.oid = p.proowner
 WHERE p.prosecdef AND NOT tg.tgisinternal AND tg.tgenabled IN ('O', 'A')
   AND tc.oid <> ALL (%(oids)s::oid[])""" + _USER_RELATION_FILTER + """
 ORDER BY 1, rel
"""

# Code an enforced foreign-key action runs on a referencing table outside the cage, as that table's owner (a
# SECURITY DEFINER trigger as its own): the child's enabled user triggers and enabled rules on the statement the
# action runs there, of either security mode; when it runs an UPDATE (SET NULL / SET DEFAULT / ON UPDATE CASCADE),
# the functions its stored expressions call; and on a DELETE (ON DELETE CASCADE) the planner-evaluated ones too -
# index predicates, expression statistics, CHECK constraints under `constraint_exclusion` (W14 CD-2). W15 CD-3: a
# trigger's WHEN condition runs as well. W15 CD-4: an UPDATE also routes the row through the expression partition key
# of the child and of every partition ancestor (`part_anc`), which a DELETE never evaluates. `rel`/`ops`
# anchor it at the FK parent on the statements that fire the action, never at the child: a direct write to the
# child runs invoker code as the writer. W16 CD-1a: a built-in that runs SQL text (`expr_exec`) counts too.
Q_CASCADE_CODE = "WITH RECURSIVE " + _EXPR_FNS.replace("/*RELS*/", "<> ALL (%(oids)s::oid[])") + ", " + _EXPR_EXECUTORS + """,
fk(parent, child, child_op, ops) AS (
  SELECT k.confrelid, k.conrelid, a.child_op, array_agg(DISTINCT a.op)
    FROM pg_constraint k
   CROSS JOIN LATERAL (VALUES (CASE k.confdeltype WHEN 'c' THEN 'DELETE' WHEN 'n' THEN 'UPDATE' WHEN 'd' THEN 'UPDATE' END,
                               'DELETE'),
                              (CASE WHEN k.confupdtype IN ('c', 'n', 'd') THEN 'UPDATE' END, 'UPDATE')) a(child_op, op)
   WHERE k.contype = 'f' AND a.child_op IS NOT NULL AND COALESCE((to_jsonb(k) ->> 'conenforced')::bool, true)
     AND k.conrelid <> ALL (%(oids)s::oid[])
   GROUP BY 1, 2, 3
), part_anc(child, anc) AS (
  SELECT DISTINCT child, child FROM fk
  UNION
  SELECT pa.child, i.inhparent FROM part_anc pa JOIN pg_inherits i ON i.inhrelid = pa.anc
), code(child, child_op, proc) AS (
  SELECT tg.tgrelid, b.op, tg.tgfoid FROM pg_trigger tg CROSS JOIN (VALUES (16, 'UPDATE'), (8, 'DELETE')) b(bit, op)
   WHERE NOT tg.tgisinternal AND tg.tgenabled IN ('O', 'A') AND (tg.tgtype & b.bit) <> 0
  UNION
  SELECT f.relid, b.op, f.proc
    FROM f JOIN pg_trigger tg ON tg.tgrelid = f.relid AND tg.tgname = f.obj
   CROSS JOIN (VALUES (16, 'UPDATE'), (8, 'DELETE')) b(bit, op)
   WHERE f.kind = 'trigger' AND NOT tg.tgisinternal AND tg.tgenabled IN ('O', 'A') AND (tg.tgtype & b.bit) <> 0
  UNION
  SELECT pa.child, 'UPDATE', CASE d.refclassid WHEN 'pg_operator'::regclass THEN o.oprcode::oid
                                               WHEN 'pg_cast'::regclass THEN ca.castfunc ELSE d.refobjid END
    FROM part_anc pa JOIN pg_partitioned_table pt ON pt.partrelid = pa.anc AND pt.partexprs IS NOT NULL
    JOIN deps d ON d.classid = 'pg_class'::regclass AND d.objid = pa.anc
    LEFT JOIN pg_operator o ON d.refclassid = 'pg_operator'::regclass AND o.oid = d.refobjid
    LEFT JOIN pg_cast ca ON d.refclassid = 'pg_cast'::regclass AND ca.oid = d.refobjid
  UNION
  SELECT f.relid, 'UPDATE', f.proc FROM f WHERE f.kind NOT IN ('trigger', 'rule')
  UNION
  SELECT f.relid, 'DELETE', f.proc FROM f WHERE f.kind IN ('index', 'statistics', 'constraint')
  UNION
  SELECT f.relid, CASE w.ev_type WHEN '2' THEN 'UPDATE' ELSE 'DELETE' END, f.proc
    FROM f JOIN pg_rewrite w ON w.ev_class = f.relid AND w.rulename = f.obj
   WHERE f.kind = 'rule' AND w.ev_type IN ('2', '4') AND w.ev_enabled IN ('O', 'A')
  UNION
  SELECT e.relid, e.op, e.proc FROM expr_exec e
)
SELECT DISTINCT p.oid::regprocedure::text AS routine, p.oid::bigint AS oid, """ + _SRC + """, fk.parent::bigint AS rel,
       pg_get_userbyid(CASE WHEN p.prosecdef THEN p.proowner ELSE c.relowner END)::text AS owner, fk.ops
  FROM fk JOIN code ON code.child = fk.child AND code.child_op = fk.child_op
  JOIN pg_class c ON c.oid = fk.child JOIN pg_proc p ON p.oid = code.proc
 ORDER BY 1, rel
"""

# W13 CD-2: functions a materialized view's query calls (`_EXPR_FNS` view bodies), which REFRESH runs as the
# materialized view's owner (a SECURITY DEFINER one as its own): `_relation_routes` anchors the ones that reach a
# bound table at the materialized view, whose stored rows any SELECT on it then serves. W14 CD-1: also the ones the
# ordinary views under it call (`mv`: the views its `_RETURN` rule reads, at any depth; a nested materialized view is
# its own root), which REFRESH expands and runs as the same owner.
_MATVIEW_CLOSURE = """
mv(root, owner, rel) AS (
  SELECT c.oid, c.relowner, c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE c.relkind = 'm'""" + _USER_RELATION_FILTER + """
  UNION
  SELECT mv.root, mv.owner, v.oid
    FROM mv JOIN pg_rewrite w ON w.ev_class = mv.rel AND w.ev_type = '1'
    JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = w.oid
     AND d.refclassid = 'pg_class'::regclass AND d.refobjid <> w.ev_class
    JOIN pg_class v ON v.oid = d.refobjid AND v.relkind = 'v'
)"""
# W17 CD-1a: an aggregate's support functions run too (no EXECUTE check on them: the aggregate's is the one).
_AGG_SUPPORT_FNS = """unnest(ARRAY[a.aggtransfn, a.aggfinalfn, a.aggcombinefn, a.aggserialfn, a.aggdeserialfn,
                                   a.aggmtransfn, a.aggminvtransfn, a.aggmfinalfn]::oid[])"""
Q_MATVIEW_CODE = "WITH RECURSIVE " + _EXPR_FNS.replace("/*RELS*/", "<> ALL (%(oids)s::oid[])") + "," + _MATVIEW_CLOSURE + """
SELECT DISTINCT p.oid::regprocedure::text AS routine, p.oid::bigint AS oid, """ + _SRC + """, mv.root::bigint AS rel,
       pg_get_userbyid(CASE WHEN p.prosecdef THEN p.proowner ELSE mv.owner END)::text AS owner,
       ARRAY['SELECT']::text[] AS ops
  FROM mv JOIN f ON f.relid = mv.rel AND f.kind = 'view'
 CROSS JOIN LATERAL (SELECT f.proc UNION SELECT sf.fn FROM pg_aggregate a CROSS JOIN LATERAL """ + _AGG_SUPPORT_FNS + """ sf(fn)
                      WHERE a.aggfnoid = f.proc AND sf.fn <> 0) fp(oid)
  JOIN pg_proc p ON p.oid = fp.oid
 WHERE p.oid >= 16384 AND has_function_privilege(mv.owner, f.proc, 'EXECUTE')
 ORDER BY 1, rel
"""

# W15 CD-1: the same closure calling a built-in that runs SQL text and returns its rows (`SQL_TEXT_EXECUTOR_FNS`):
# what that text reads is invisible to pg_depend, so every bound table the materialized view's owner may SELECT is
# reached. The calls are read off the stored query trees (`:funcid`), since pinned built-ins record no pg_depend row.
# W17 CD-1a: operator, aggregate and window function calls too, followed through SQL-standard (`BEGIN ATOMIC`) bodies
# and aggregate support functions at any depth, as the owner of each SECURITY DEFINER routine on the way (`who`); and
# a user routine in a language whose body no source analysis reads (C: `crosstab`, `dblink`) counts like a built-in.
_CALL_NODES = "':(funcid|opfuncid|aggfnoid|winfnoid) ([0-9]+)'"
Q_MATVIEW_EXECUTORS = "WITH RECURSIVE" + _MATVIEW_CLOSURE + """, calls(root, who, fn) AS (
  SELECT mv.root, mv.owner, m.f[2]::oid
    FROM mv JOIN pg_rewrite w ON w.ev_class = mv.rel AND w.ev_type = '1'
   CROSS JOIN LATERAL regexp_matches(w.ev_action::text, """ + _CALL_NODES + """, 'g') m(f)
  UNION
  SELECT c.root, s.who, s.fn
    FROM calls c
   CROSS JOIN LATERAL (
      SELECT CASE WHEN cp.prosecdef THEN cp.proowner ELSE c.who END, m.f[2]::oid
        FROM pg_proc cp CROSS JOIN LATERAL regexp_matches(cp.prosqlbody::text, """ + _CALL_NODES + """, 'g') m(f)
       WHERE cp.oid = c.fn AND cp.prosqlbody IS NOT NULL
      UNION ALL
      SELECT c.who, sf.fn FROM pg_aggregate a CROSS JOIN LATERAL """ + _AGG_SUPPORT_FNS + """ sf(fn)
       WHERE a.aggfnoid = c.fn AND sf.fn <> 0) s(who, fn)
)
SELECT DISTINCT c.root::bigint AS rel, b.oid::bigint AS bound, p.oid::regprocedure::text AS routine
  FROM calls c JOIN pg_proc p ON p.oid = c.fn JOIN pg_language l ON l.oid = p.prolang
 CROSS JOIN LATERAL (SELECT CASE WHEN p.prosecdef AND p.oid >= 16384 THEN p.proowner ELSE c.who END) x(id)
 CROSS JOIN unnest(%(oids)s::oid[]) b(oid)
 WHERE (p.oid IN (""" + SQL_TEXT_EXECUTOR_FNS + """)
        OR (p.oid >= 16384 AND p.prokind = 'f' AND l.lanname NOT IN ('sql', 'plpgsql')))
   AND has_any_column_privilege(x.id, b.oid, 'SELECT')
 ORDER BY 1, 2, 3
"""

# Relations outside the cage through which `%(who)s` reads or writes a bound table's rows with somebody
# else's privileges, as ONE closure over every kind of step, so each composes with each other at any depth:
# a view (as its owner, unless `security_invoker`) or materialized view over a relation; an enabled rewrite
# rule (a replica-only one never fires in an origin session) whose actions name it, as the rule's owner; an
# inheritance parent (the only relation whose privileges a query on it checks); an enforced foreign key whose
# ON DELETE / ON UPDATE action rewrites the referencing rows as their owner; and a relation with a SECURITY
# DEFINER trigger that references a bound table (the `%(a_*)s` anchors). `op` is the statement `who` must run
# on `rel`. A security_invoker view checks `who`'s own privilege on what it reads, so it only extends a route
# that has already switched identity; schema USAGE is checked on the relation `who` names, not the ones under it.
# A view's INSERT / UPDATE / DELETE step exists only when PostgreSQL can run that command on it
# (`pg_relation_is_updatable`, triggers left out: an INSTEAD OF trigger runs as the caller, a definer one is
# an anchor, a rule an edge of its own) - `GRANT UPDATE` on an aggregate view reaches nothing.
_ROUTE_EDGES = """
upd AS MATERIALIZED (
  SELECT c.oid, pg_relation_is_updatable(c.oid, false) AS bits FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE c.relkind = 'v'""" + _USER_RELATION_FILTER + """),
edge(src, dst, via, invoker, dst_op, src_op) AS (
  SELECT DISTINCT w.ev_class, d.refobjid, s.relkind::text,
         s.relkind = 'v' AND EXISTS (SELECT 1 FROM pg_options_to_table(s.reloptions) o
                                      WHERE o.option_name = 'security_invoker' AND o.option_value::bool),
         op.op, op.op
    FROM pg_rewrite w
    JOIN pg_class s ON s.oid = w.ev_class
    JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = w.oid
                    AND d.refclassid = 'pg_class'::regclass AND d.refobjid <> w.ev_class
    LEFT JOIN upd u ON u.oid = s.oid
   CROSS JOIN unnest(CASE s.relkind WHEN 'v' THEN '{SELECT,INSERT,UPDATE,DELETE}'::text[] ELSE '{SELECT}' END) op(op)
   WHERE w.ev_type = '1'
     AND (op.op = 'SELECT' OR (COALESCE(u.bits, 0) & CASE op.op WHEN 'UPDATE' THEN 4 WHEN 'INSERT' THEN 8 ELSE 16 END) <> 0)
  UNION ALL
  SELECT DISTINCT w.ev_class, d.refobjid, 'rule', false, NULL,
         CASE w.ev_type WHEN '2' THEN 'UPDATE' WHEN '3' THEN 'INSERT' ELSE 'DELETE' END
    FROM pg_rewrite w
    JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = w.oid
                    AND d.refclassid = 'pg_class'::regclass AND d.refobjid <> w.ev_class
   WHERE w.ev_type IN ('2', '3', '4') AND w.ev_enabled IN ('O', 'A')
  UNION ALL
  SELECT i.inhparent, i.inhrelid, 'inherits', false, op, op
    FROM pg_inherits i JOIN pg_class p ON p.oid = i.inhparent
   CROSS JOIN unnest(CASE p.relkind WHEN 'p' THEN '{SELECT,INSERT,UPDATE,DELETE,TRUNCATE}'::text[]
                                    ELSE '{SELECT,UPDATE,DELETE,TRUNCATE}' END) op
  UNION ALL
  SELECT k.confrelid, k.conrelid, 'cascade', false, a.dst_op, a.src_op
    FROM pg_constraint k
   CROSS JOIN LATERAL (VALUES (CASE k.confdeltype WHEN 'c' THEN 'DELETE' WHEN 'n' THEN 'UPDATE' WHEN 'd' THEN 'UPDATE' END,
                               'DELETE'),
                              (CASE WHEN k.confupdtype IN ('c', 'n', 'd') THEN 'UPDATE' END, 'UPDATE')) a(dst_op, src_op)
   WHERE k.contype = 'f' AND a.dst_op IS NOT NULL AND COALESCE((to_jsonb(k) ->> 'conenforced')::bool, true)
)"""
# W13 CD-1: a materialized view's REFRESH reads its query as the materialized view's owner, security_invoker views
# included, so a SELECT route through security_invoker views that has not switched identity stays pending
# (`need_mv`) instead of being pruned: a materialized view above it switches it; a definer view or another step
# carries it unswitched (never reported); a security_invoker view keeps it pending.
Q_RELATION_ROUTES = "WITH RECURSIVE " + _ROUTE_EDGES + """,
reach(rel, bound, op, switched, need_mv, via) AS (
  SELECT b, b, op, false, false, NULL::text
    FROM unnest(%(oids)s::oid[]) b CROSS JOIN unnest('{SELECT,INSERT,UPDATE,DELETE,TRUNCATE}'::text[]) op
  UNION
  SELECT a.rel, a.bound, a.op, true, false, a.via
    FROM unnest(%(a_rel)s::oid[], %(a_bound)s::oid[], %(a_op)s::text[], %(a_via)s::text[]) a(rel, bound, op, via)
  UNION
  SELECT e.src, r.bound, e.src_op,
         CASE WHEN e.via = 'm' THEN true WHEN NOT e.invoker THEN NOT r.need_mv ELSE s.ok END,
         CASE WHEN e.via = 'm' THEN false WHEN NOT e.invoker THEN r.need_mv ELSE NOT s.ok END,
         e.via
    FROM reach r JOIN edge e ON e.dst = r.rel AND (e.dst_op IS NULL OR e.dst_op = r.op)
   CROSS JOIN LATERAL (SELECT e.invoker AND r.switched AND NOT r.need_mv
                              AND (has_table_privilege(%(who)s, r.rel, r.op)
                                   OR (r.op IN ('SELECT', 'INSERT', 'UPDATE')
                                       AND has_any_column_privilege(%(who)s, r.rel, r.op))) AS ok) s
   WHERE e.via = 'm'
      OR (NOT e.invoker AND (NOT r.need_mv OR e.src_op = 'SELECT'))
      OR (e.invoker AND (s.ok OR e.src_op = 'SELECT'))
)
SELECT n.nspname::text AS schema, c.relname::text AS name, r.via,
       array_agg(DISTINCT r.bound::bigint ORDER BY r.bound::bigint) AS bound
  FROM reach r
  JOIN pg_class c ON c.oid = r.rel
  JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE r.switched AND r.rel <> ALL (%(oids)s::oid[])""" + _USER_RELATION_FILTER + """
   AND has_schema_privilege(%(who)s, n.oid, 'USAGE')
   AND (has_table_privilege(%(who)s, c.oid, r.op)
        OR (r.op IN ('SELECT', 'INSERT', 'UPDATE') AND has_any_column_privilege(%(who)s, c.oid, r.op)))
 GROUP BY n.nspname, c.relname, r.via
 ORDER BY 1, 2, 3
"""

# Every relation whose rows lead to a bound table along those same steps, whoever takes them: what a
# SECURITY DEFINER routine reads or writes there with its owner's privileges reaches the table.
Q_BOUND_CLOSURE = "WITH RECURSIVE " + _ROUTE_EDGES + """,
up(rel, bound) AS (
  SELECT b, b FROM unnest(%(oids)s::oid[]) b
  UNION
  SELECT e.src, u.bound FROM up u JOIN edge e ON e.dst = u.rel
)
SELECT u.rel::bigint AS oid, n.nspname::text AS schema, c.relname::text AS name,
       array_agg(DISTINCT u.bound::bigint) AS bound
  FROM up u JOIN pg_class c ON c.oid = u.rel JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE u.rel <> ALL (%(oids)s::oid[])
 GROUP BY 1, 2, 3
"""

# Relations outside the cage and the code that runs when they are read or written: every function their stored
# expressions call (`_EXPR_FNS`: defaults, CHECK and domain constraints, policies, view and rule bodies, ...) and
# their enabled user triggers' functions - an invoker one as the reading or writing code's identity, a definer one
# as its owner - and, along every route step (`_ROUTE_EDGES`: a view's base, a rule's target, an inheritance child
# or partition, a foreign-key action's referencing table), the code of whatever the step reads or writes too. A
# materialized view is read from storage, so its query's relations run nothing. A foreign-key action runs the
# referencing table's code as that table's owner (`switch_owners`). W16 CD-1a: and the built-ins that run SQL text
# those expressions call (`expr_exec`).
Q_RELATION_CODE = ("WITH RECURSIVE " + _EXPR_FNS.replace("/*RELS*/", "<> ALL (%(oids)s::oid[])") + ", " + _EXPR_EXECUTORS
                   + ", " + _ROUTE_EDGES + """,
spill(rel, proc, switch_owner) AS (
  SELECT f.relid, f.proc, NULL::name FROM f
   WHERE f.kind <> 'trigger' OR EXISTS (SELECT 1 FROM pg_trigger tg WHERE tg.tgrelid = f.relid AND tg.tgname = f.obj
                                           AND tg.tgenabled IN ('O', 'A'))
  UNION
  SELECT e.relid, e.proc, NULL::name FROM expr_exec e WHERE e.relid <> ALL (%(oids)s::oid[])
  UNION
  SELECT e.src, s.proc, COALESCE(s.switch_owner, CASE WHEN e.via = 'cascade' THEN pg_get_userbyid(dc.relowner) END)
    FROM spill s JOIN edge e ON e.dst = s.rel AND e.via <> 'm' JOIN pg_class dc ON dc.oid = e.dst
)
SELECT c.oid::bigint AS oid, n.nspname::text AS schema, c.relname::text AS name,
       array_agg(DISTINCT s.proc::bigint) AS fns,
       array_agg(DISTINCT s.switch_owner::text) FILTER (WHERE s.switch_owner IS NOT NULL) AS switch_owners
  FROM spill s JOIN pg_class c ON c.oid = s.rel JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE s.rel <> ALL (%(oids)s::oid[])""" + _USER_RELATION_FILTER + """
 GROUP BY 1, 2, 3
""")

# The routines a definer's body can run: every function and procedure in a user schema, its whole source,
# and the routines and relations it is recorded as depending on (a SQL-standard body records both), with a
# user operator resolved to its function and a user type to what its domains' CHECKs call (`_DOMAIN_CALLS`). W16
# CD-1b: a SQL-standard body's calls of a built-in that runs SQL text, read off its node tree (`:funcid`, exact per
# overload) since pinned built-ins record no dependency.
Q_ROUTINE_GRAPH = "WITH RECURSIVE " + _DOMAIN_CALLS + """, refs AS (
  SELECT d.objid, d.refclassid, d.refobjid FROM pg_depend d
   WHERE d.classid = 'pg_proc'::regclass
     AND d.refclassid IN ('pg_proc'::regclass, 'pg_operator'::regclass, 'pg_cast'::regclass, 'pg_class'::regclass)
  UNION
  SELECT d.objid, dc.refclassid, dc.refobjid FROM pg_depend d JOIN domain_calls dc ON dc.typ = d.refobjid
   WHERE d.classid = 'pg_proc'::regclass AND d.refclassid = 'pg_type'::regclass AND d.deptype = 'n'
), calls AS (
  SELECT r.objid, r.refobjid AS proc FROM refs r WHERE r.refclassid = 'pg_proc'::regclass
  UNION
  SELECT r.objid, o.oprcode::oid FROM refs r JOIN pg_operator o ON r.refclassid = 'pg_operator'::regclass AND o.oid = r.refobjid
    JOIN pg_namespace onsp ON onsp.oid = o.oprnamespace
   WHERE onsp.nspname <> 'pg_catalog' AND o.oprcode::oid <> 0
  UNION
  SELECT r.objid, c.castfunc FROM refs r JOIN pg_cast c ON r.refclassid = 'pg_cast'::regclass AND c.oid = r.refobjid
   WHERE c.castfunc <> 0
  UNION
  SELECT p.oid, m.f[1]::oid FROM pg_proc p CROSS JOIN LATERAL regexp_matches(p.prosqlbody::text, ':funcid ([0-9]+)', 'g') m(f)
   WHERE p.prosqlbody IS NOT NULL AND m.f[1]::oid IN (""" + SQL_TEXT_EXECUTOR_FNS + """)
)
SELECT p.oid::bigint AS oid, p.oid::regprocedure::text AS routine, p.proname::text AS name, p.prosecdef AS secdef,
       pg_get_userbyid(p.proowner)::text AS owner, """ + _SRC + """, k.calls, r.rels
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
  LEFT JOIN (SELECT objid, array_agg(proc::bigint) AS calls FROM calls GROUP BY 1) k ON k.objid = p.oid
  LEFT JOIN (SELECT objid, array_agg(refobjid::bigint) AS rels FROM refs WHERE refclassid = 'pg_class'::regclass
              GROUP BY 1) r ON r.objid = p.oid
 WHERE p.prokind IN ('f', 'p', 'a')""" + _USER_RELATION_FILTER

# W11 CD-2: a string body (plpgsql, `LANGUAGE sql AS '...'`) records no dependency on the user operators, casts and
# domain CHECKs it runs: each comes with the operator symbol or type name (`kind` 'o' / 't') a body spells to run it.
Q_IMPLICIT_CALLEES = "WITH RECURSIVE " + _DOMAIN_CALLS + """
SELECT o.oprcode::oid::bigint AS proc, 'o' AS kind, o.oprname::text AS token FROM pg_operator o
 WHERE o.oid >= 16384 AND o.oprcode::oid <> 0
UNION SELECT c.castfunc::bigint, 't', t.typname::text FROM pg_cast c JOIN pg_type t ON t.oid = c.casttarget
 WHERE c.oid >= 16384 AND c.castfunc <> 0
UNION SELECT coalesce(o.oprcode::oid, dc.refobjid)::bigint, 't', t.typname::text FROM domain_calls dc
  JOIN pg_type t ON t.oid = dc.typ LEFT JOIN pg_operator o ON dc.refclassid = 'pg_operator'::regclass AND o.oid = dc.refobjid
 WHERE dc.refclassid IN ('pg_proc'::regclass, 'pg_operator'::regclass)
"""

# W16 CD-1a/b: the built-ins that run SQL text (`SQL_TEXT_EXECUTOR_FNS`), with the name a string body calls each by.
Q_SQL_TEXT_EXECUTORS = """
SELECT p.oid::bigint AS oid, p.oid::regprocedure::text AS routine, p.proname::text AS name FROM pg_proc p
 WHERE p.oid IN (""" + SQL_TEXT_EXECUTOR_FNS + ")"

# Which of the (role, relation) pairs a role can read or write: superuser, the owner's privileges, or a grant.
Q_ROLE_REACHES = """
SELECT a.who, a.rel::bigint AS rel
  FROM unnest(%(who)s::text[], %(rel)s::oid[]) a(who, rel)
  JOIN pg_roles o ON o.rolname = a.who JOIN pg_class c ON c.oid = a.rel
 WHERE o.rolsuper OR pg_has_role(o.oid, c.relowner, 'USAGE')
    OR has_table_privilege(o.oid, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
    OR has_any_column_privilege(o.oid, c.oid, 'SELECT,INSERT,UPDATE')
"""

Q_PRIVILEGED_ROLES = """
SELECT count(*) FILTER (WHERE rolsuper)::int AS superusers,
       count(*) FILTER (WHERE rolbypassrls AND NOT rolsuper)::int AS bypassrls,
       array_agg(rolname::text ORDER BY rolname) AS all_names
  FROM pg_roles
"""

Q_TX_STATE = """
SELECT pg_current_xact_id_if_assigned() IS NOT NULL AS xid_assigned,
       current_setting('transaction_isolation') AS isolation,
       current_setting('transaction_read_only') AS read_only,
       COALESCE((SELECT jsonb_object_agg(mode, n) FROM (
           SELECT mode, count(*) AS n FROM pg_locks
            WHERE pid = pg_backend_pid() AND locktype = 'relation' GROUP BY mode) m), '{}'::jsonb) AS locks
"""

# pgcage.tenant_limits, with no truncation. Up to LIVE_LIMITS_ROW_BUDGET rows come back verbatim; a
# larger table is read grouped by distinct (pool, cap_units, cap_count, paused) - every cap and every
# pause still reaches the card, however many tenants there are and wherever the worst one sorts.
_LIMIT_COLS = "tenant_id, pool, cap_units, cap_count, paused"
Q_LIVE_LIMITS_COUNT = "SELECT count(*) FROM ONLY pgcage.tenant_limits"
Q_LIVE_LIMITS = f"SELECT {_LIMIT_COLS} FROM ONLY pgcage.tenant_limits ORDER BY 1, 2"
Q_LIVE_LIMITS_GROUPED = (
    "SELECT min(tenant_id) AS tenant_id, pool, cap_units, cap_count, paused, "
    "count(*)::bigint AS tenants FROM ONLY pgcage.tenant_limits GROUP BY pool, cap_units, cap_count, paused "
    "ORDER BY 2, 3, 4, 5")
Q_LIVE_LIMITS_TENANT = f"SELECT {_LIMIT_COLS} FROM ONLY pgcage.tenant_limits WHERE tenant_id = %s ORDER BY 2"
# What stands at pgcage.tenant_limits: readable by this login, shaped like a v0.5+ cage's table (a v0.4 cage
# has `verb, cap_cents` there; selecting `pool, cap_units` from it would raise 42703), and provably the cage's
# own (`CAGE_RELATION_TRUSTED`): one planted before any install is `untrusted` and never read. Given the
# `<prefix>_owner` of the spec the rows would be attributed to, a table owned by anyone else is `other_cage`:
# trust is anchored on the owner's identity, never on what a planted `install_meta` row claims.
Q_LIVE_LIMITS_STATE = """
SELECT COALESCE((
  SELECT CASE
    WHEN NOT (has_schema_privilege(n.oid, 'USAGE') AND has_table_privilege(c.oid, 'SELECT')) THEN 'unreadable'
    WHEN (SELECT count(*) FROM pg_attribute a
           WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
             AND a.attname IN ('tenant_id', 'pool', 'cap_units', 'cap_count', 'paused')) <> 5 THEN 'legacy_shape'
    WHEN NOT """ + CAGE_RELATION_TRUSTED + """ THEN 'untrusted'
    WHEN %(owner)s::text IS NOT NULL AND pg_get_userbyid(c.relowner)::text <> %(owner)s::text THEN 'other_cage'
    ELSE 'ok' END
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname = 'pgcage' AND c.relname = 'tenant_limits' AND c.relkind = 'r'), 'absent') AS state
"""


_OTHER_KINDS = {"v": "view", "m": "materialized view", "f": "foreign table"}


def _rel_display(schema: str, name: str) -> str:
    """`schema.table` as the report prints it. A part containing `.`, `,` or `"` is double-quoted, so
    `"a.b".c` and `a."b.c"` - two different tables - never both print as `a.b.c`."""
    def part(x: str) -> str:
        return '"' + x.replace('"', '""') + '"' if any(ch in x for ch in '.,"') else x
    return f"{part(schema)}.{part(name)}"


def parse_table_selectors(only: Iterable[str]) -> list[tuple[str, ...]]:
    """`--tables` values -> identifier tuples, honouring SQL double quotes.

    Each value may hold several comma-separated selectors (the CLI passes the raw repeated options), and
    the values are joined with commas and read with quotes honoured: `"my-schema"."t, 1"` is one table,
    blank included, and `"a.b".c` names schema `a.b`. An unquoted `a.b.c` stays a 3-part name; the
    catalog decides which split exists.
    Unquoted parts are matched case-sensitively, exactly as before.
    """
    text = ",".join(str(x) for x in only)
    out: list[tuple[str, ...]] = []
    parts: list[str] = []
    buf: list[str] = []
    quoted_part = False
    i, n = 0, len(text)

    def end_part() -> None:
        nonlocal buf, quoted_part
        val = "".join(buf)
        if not quoted_part:
            val = val.strip()
        if val or quoted_part:
            parts.append(val)
        buf, quoted_part = [], False

    def end_selector() -> None:
        nonlocal parts
        end_part()
        if parts:
            out.append(tuple(parts))
        parts = []

    while i < n:
        ch = text[i]
        if ch == '"':
            quoted_part = True
            i += 1
            while i < n:
                if text[i] == '"':
                    if i + 1 < n and text[i + 1] == '"':
                        buf.append('"')
                        i += 2
                        continue
                    break
                buf.append(text[i])
                i += 1
            i += 1  # closing quote (an unterminated quote runs to the end of the input)
        elif ch == ".":
            end_part()
            i += 1
        elif ch == ",":
            end_selector()
            i += 1
        else:
            buf.append(ch)
            i += 1
    end_selector()
    return out


def resolve_table_selectors(selectors: list[tuple[str, ...]], tables: list[Mapping[str, Any]],
                            ) -> tuple[set[int], list[dict[str, str]]]:
    """Match selectors against the catalog as `(schema, table)` tuples. Returns (oids, problems).

    One name selects at most one table: an unquoted dotted name that fits two physical tables is
    refused with the two quoted spellings instead of binding both.
    """
    by_pair: dict[tuple[str, str], Mapping[str, Any]] = {(t["schema"], t["name"]): t for t in tables}
    chosen: set[int] = set()
    problems: list[dict[str, str]] = []
    for sel in selectors:
        shown = ".".join(sel)
        if len(sel) == 1:
            pairs = [("public", sel[0])]
        else:  # every way to cut the parts into schema | table (2 parts: exactly one way)
            pairs = [(".".join(sel[:k]), ".".join(sel[k:])) for k in range(1, len(sel))]
        hits = [by_pair[pr] for pr in pairs if pr in by_pair]
        if not hits:
            problems.append({"table": shown if len(sel) > 1 else f"public.{sel[0]}", "reason": "not found or not visible"})
        elif len({h["oid"] for h in hits}) > 1:
            spell = " or ".join(_rel_display(h["schema"], h["name"]) for h in hits)
            problems.append({"table": shown, "reason": f"ambiguous: it names {len(hits)} tables — write {spell}"})
        else:
            chosen.add(hits[0]["oid"])
    return chosen, problems


def _ident_ok(name: str) -> bool:
    return bool(name) and len(name.encode("utf-8")) <= 63 and not PHYS_IDENT_BAD_RE.search(name)


def _toml_comment(text: str) -> str:
    """Catalog-derived text for a `# ...` comment line of the draft: ONE line, always.

    A column the grammar refuses is named in a comment, and its name is whatever its owner typed. A
    line break in it would end the comment, and the rest of the name would be read as TOML - a syntax
    error at best, a second `[cage]` table at worst.
    """
    return _inert(text).replace("\\", "\\\\").strip()


def _logical_key(raw: str, taken: set[str], max_len: int = 30) -> str:
    key = re.sub(r"[^a-z0-9_]", "_", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", raw).lower()).strip("_") or "t"
    if not key[0].isalpha():
        key = f"t_{key}"
    key = key[:max_len].rstrip("_")
    base, n = key, 2
    while key in taken:
        key = f"{base[:max_len - 3]}_{n}"
        n += 1
    taken.add(key)
    return key


def _col_supported(col: Mapping[str, Any], table_owner: str) -> tuple[bool, str]:
    """Whether the compiler can bind this column; mirrors `introspect_spec_tables`."""
    if col["generated"]:
        return False, "generated column"
    norm = _norm_pg_type(col["fmt"])
    if col["typtype"] == "e":
        if col["type_owner"] != table_owner:
            return False, "enum type not owned by the table owner"
        if col["typ_in"] not in ("enum_in", "pg_catalog.enum_in") or col["typ_out"] not in ("enum_out", "pg_catalog.enum_out"):
            return False, "enum with custom I/O"
        if col["enum_custom"]:
            return False, "enum with a custom cast or operator"
        return True, "enum"
    if col["typtype"] != "b" or col["type_schema"] != "pg_catalog" or norm not in ALLOWED_BOUND_COL_TYPES:
        return False, f"unsupported type {col['fmt']}"
    if norm in ("text", "character varying") and not col["deterministic"]:
        return False, "nondeterministic collation"
    return True, norm


def _eligibility(t: Mapping[str, Any]) -> str | None:
    """None when the table can be bound; otherwise the reason it cannot."""
    if t["kind"] in _OTHER_KINDS:
        return f"{_OTHER_KINDS[t['kind']]} (only ordinary tables can be bound)"
    if t["kind"] != "r" or t["is_partition"]:
        return "partitioned table or partition"
    if t["is_child"]:
        return "inheritance child (the runtime target contract refuses it)"
    if t.get("force_rls"):
        # `pgcage._tc_<binding>()` requires NOT relforcerowsecurity: a binding on such a table installs
        # cleanly and then fails every call with TARGET_CONTRACT_DRIFT.
        return "FORCE ROW LEVEL SECURITY (the runtime target contract refuses it)"
    if t["schema"] in _RESERVED_SCHEMAS or not _ident_ok(t["schema"]) or not _ident_ok(t["name"]) or not _ident_ok(t["owner"]):
        return "identifier the spec grammar forbids"
    pk = t["pk"]
    if not pk:
        return "no primary key"
    if len(pk) > 4:
        return "primary key wider than 4 columns"
    cols = {c["name"]: c for c in t["columns"]}
    for kc in pk:
        c = cols.get(kc)
        if c is None or not _ident_ok(kc):
            return f"key column {kc!r} unusable"
        ok, norm = _col_supported(c, t["owner"])
        if not ok or norm not in ALLOWED_KEY_TYPES or not c["builtin_collation"]:
            return f"key column {kc!r} has an unsupported type ({c['fmt']})"
    return None


def _tenant_column_of(t: Mapping[str, Any], want: str) -> str | None:
    """The physical column of `t` whose normalized name is `want` and that can serve as a tenant column."""
    for c in t["columns"]:
        if re.sub(r"[^a-z0-9]", "", c["name"].lower()) != want or not c["not_null"] or not _ident_ok(c["name"]):
            continue
        ok, norm = _col_supported(c, t["owner"])
        if ok and c["builtin_collation"] and norm in ("uuid", "bigint", "integer", "text", "character varying"):
            if [k for k in t["pk"] if k != c["name"]]:  # the key needs at least one non-tenant column
                return c["name"]
    return None


def _tenant_type(t: Mapping[str, Any], col: str) -> str:
    norm = _norm_pg_type(next(c for c in t["columns"] if c["name"] == col)["fmt"])
    return "text" if norm == "character varying" else norm


def choose_tenancy(tables: list[dict[str, Any]], override: str | None = None) -> dict[str, Any]:
    """Pick the tenant column name shared by the most bindable tables (None = no tenant column found)."""
    eligible = [t for t in tables if t["eligible"] is None]
    best: tuple[int, int, str] | None = None
    wants = [re.sub(r"[^a-z0-9]", "", override.lower())] if override else list(_TENANT_CANDIDATES)
    for rank, want in enumerate(wants):
        hits = [t for t in eligible if _tenant_column_of(t, want)]
        if hits and (best is None or len(hits) > best[0]):
            best = (len(hits), -rank, want)
    if best is None:
        return {"tenancy": "single", "candidate": None, "tenant_type": None, "covered": 0}
    want = best[2]
    types: dict[str, int] = {}
    for t in eligible:
        col = _tenant_column_of(t, want)
        if col:
            ty = _tenant_type(t, col)
            types[ty] = types.get(ty, 0) + 1
    tenant_type = max(sorted(types), key=lambda k: types[k])
    return {"tenancy": "column", "candidate": want, "tenant_type": tenant_type, "covered": best[0]}


def _table_block(t: Mapping[str, Any], tkey: str, tenant_col: str | None, tenancy: str) -> tuple[list[str], list[str]]:
    """TOML lines for one table binding plus the secret-like columns it leaves out."""
    lines = [
        f"[tables.{tkey}]", f"schema = {_toml_str(t['schema'])}", f"table = {_toml_str(t['name'])}",
        f"owner = {_toml_str(t['owner'])}",
    ]
    if tenancy == "column":
        lines.append(f"tenant = {_toml_str(tenant_col)}" if tenant_col else "tenant = false")
    lines.append("key = [" + ", ".join(_toml_str(c) for c in t["pk"]) + "]")
    lines += ["", f"[tables.{tkey}.columns]"]
    excluded: list[str] = []
    for c in t["columns"]:
        name = c["name"]
        if name == tenant_col and name not in t["pk"]:
            continue
        ok, norm = _col_supported(c, t["owner"])
        if not _ident_ok(name) or not ok:
            if name not in t["pk"]:
                lines.append(f"# SKIPPED {_toml_comment(name)}: {_toml_comment(norm) if not ok else 'identifier'}")
            continue
        is_text = norm in ("text", "character varying")
        if name in t["pk"]:
            if _SECRET_COL_RE.search(name):  # a key cannot be masked or left out; say what that means
                lines.append(f"# WARNING secret-like KEY column bound plain: {_toml_comment(name)} "
                             f"(a list reader returns it for every row in scope)")
            lines.append(f'{_toml_key(name)} = "plain"')
        elif norm == "enum":
            lines.append(f'{_toml_key(name)} = "plain"')
        elif _SECRET_COL_RE.search(name):
            excluded.append(name)
            lines.append(f"# EXCLUDED secret-like column: {_toml_comment(name)}")
        elif is_text and _EMAIL_COL_RE.search(name):
            lines.append(f'{_toml_key(name)} = "email"')
        elif is_text and _PHONE_COL_RE.search(name):
            lines.append(f'{_toml_key(name)} = "last4"')
        else:
            lines.append(f'{_toml_key(name)} = "plain"')
    where = f"{t['schema']}.{t['name']}"
    lines += [
        "", f"[tables.{tkey}.readers.get_{tkey}]", 'mode = "get"',
        f"description = {_toml_str(f'Fetch one masked row from {where}.')}",
        "", f"[tables.{tkey}.readers.list_{tkey}]", 'mode = "list"', "max_limit = 50",
        f"description = {_toml_str(f'List masked rows from {where}.')}", "",
    ]
    return lines, excluded


def _draft_toml(bound: list[tuple[dict[str, Any], str, str | None]], *, role_prefix: str, tenancy: str,
                tenant_type: str | None, skipped: list[dict[str, str]], verb_table: str | None) -> str:
    lines = [
        "# Drafted by `pgcage try` from the live catalog. A draft, not a policy:",
        "# review every column, mask, pool and verb before you install it.",
        "spec = 1", "", "[cage]", f"role_prefix = {_toml_str(role_prefix)}", f"tenancy = {_toml_str(tenancy)}",
    ]
    if tenancy == "column":
        lines.append(f"tenant_type = {_toml_str(tenant_type or 'text')}")
    else:
        lines.append(f"# {ALL_ROWS}: every key reads every row of the tables bound below.")
    lines += ["allow_global_approver = false", "require_on_behalf_of = false", ""]
    for s in skipped:
        lines.append(f"# NOT BOUND {_toml_comment(s['table'])}: {_toml_comment(s['reason'])}")
    if skipped:
        lines.append("")
    for t, tkey, tcol in bound:
        block, _ = _table_block(t, tkey, tcol, tenancy)
        lines += block
    lines += [
        "[pools.default_ops]", 'kind = "outbox"', 'unit = "count"', 'window = "24h"', "count = 50", "",
        "[verbs.notify_operator]", 'kind = "outbox"', 'pool = "default_ops"',
        'description = "Example tableless verb. Replace it with your domain verbs."', "",
        "[verbs.notify_operator.args.note]", 'type = "text"', "max_len = 200", "",
        "[verbs.notify_operator.approval]", 'mode = "human"', 'ttl = "1h"', "",
    ]
    if verb_table is not None:
        vname = f"flag_{verb_table}"
        lines += [
            f"[verbs.{vname}]", 'kind = "outbox"', f"table = {_toml_str(verb_table)}", 'pool = "default_ops"',
            'description = "Example row-bound verb: ask a human to act on one row."', "",
            f"[verbs.{vname}.args.note]", 'type = "text"', "max_len = 200", 'default = ""', "",
            f"[verbs.{vname}.approval]", 'mode = "human"', 'ttl = "1h"', "",
        ]
    return "\n".join(lines)


def _score(t: Mapping[str, Any], has_tenant: bool) -> tuple[int, int, str]:
    s = (100 if t["reach"]["read"] else 0) + (50 if has_tenant else 0)
    s += 30 if _BUSINESS_RE.search(t["name"]) else 0
    s -= 200 if _SENSITIVE_TABLE_RE.search(t["name"]) else 0
    return (-s, -int(t["est_rows"]), f"{t['schema']}.{t['name']}")


def draft_spec(conn: psycopg.Connection, tables: list[dict[str, Any]], *, role_names: Iterable[str],
               only: tuple[str, ...] = (), max_tables: int = 6, role_prefix: str | None = None,
               tenant_column: str | None = None, include_untenanted: bool = False) -> dict[str, Any]:
    """Synthesize a draft `pgcage.toml` and prove it compiles against the live catalog.

    Runs inside the caller's read-only transaction. Each candidate table is validated on its own
    with the real introspection, so one awkward table drops out instead of sinking the draft.
    """
    taken_roles = set(role_names)
    prefix = role_prefix or "pgcage"
    if role_prefix is None:
        n = 1
        while any(r.startswith(prefix + "_") for r in taken_roles):
            n += 1
            prefix = f"pgcage{n}"
    # `<prefix>_r_<key>` must fit PostgreSQL's 63-byte identifier limit.
    max_key_len = max(1, min(30, 63 - len(prefix.encode("utf-8")) - 3))
    selectors = parse_table_selectors(only)
    if only and not selectors:  # W13 CD-11a: `--tables ""` must not widen the draft to the whole catalog
        raise SpecError("--tables must name at least one table (got an empty selector)")
    wanted_oids, skipped = resolve_table_selectors(selectors, tables)
    wanted = bool(selectors)
    # Tenancy is chosen from the tables that can end up in the draft. With `--tables`, that is the named
    # tables: otherwise an unrelated majority (`org_id uuid` on forty tables) decided the tenant column
    # and its type, and a named table with its own valid one (`workspace_id bigint`) was skipped as
    # "no tenant column". If none of the named tables has a tenant column while the database does have
    # a tenant model, that model stays in force - so an untenanted table still needs --include-untenanted.
    ten = choose_tenancy([t for t in tables if t["oid"] in wanted_oids] if wanted else tables, tenant_column)
    if wanted and ten["tenancy"] == "single":
        overall = choose_tenancy(tables, tenant_column)
        if overall["tenancy"] == "column":
            ten = overall
    if tenant_column and ten["tenancy"] == "single":
        # A typo here must not widen the draft to every row: single tenancy drops the tenant predicate.
        raise SpecError(f"--tenant-column {tenant_column!r}: no bindable table in scope has a usable NOT NULL column "
                        "of that name (uuid, bigint, integer or text, beside at least one other key column)")
    tenancy, want, tenant_type = ten["tenancy"], ten["candidate"], ten["tenant_type"]
    candidates: list[tuple[dict[str, Any], str | None]] = []
    untenanted: list[str] = []
    sensitive: list[str] = []
    secret_keys: dict[str, list[str]] = {}
    for t in tables:
        rel = _rel_display(t["schema"], t["name"])
        if wanted and t["oid"] not in wanted_oids:
            continue
        if t["eligible"] is not None:
            if wanted:
                skipped.append({"table": rel, "reason": t["eligible"]})
            continue
        key_secrets = [c for c in t["pk"] if _SECRET_COL_RE.search(c)]
        if not wanted and (_SENSITIVE_TABLE_RE.search(t["name"]) or key_secrets
                           or sum(1 for c in t["columns"] if _SECRET_COL_RE.search(c["name"])) >= 2):
            # Credential-shaped tables are never drafted in; name them with --tables. A secret-like KEY
            # column counts on its own: a key cannot be masked, and a list reader pages through it.
            sensitive.append(rel)
            continue
        tcol = _tenant_column_of(t, want) if want else None
        if tcol and _tenant_type(t, tcol) != tenant_type:
            tcol = None
        if tenancy == "column" and tcol is None and not include_untenanted:
            untenanted.append(rel)
            if wanted:
                skipped.append({"table": rel, "reason": "no tenant column — binding it would expose all rows "
                                                         "(pass --include-untenanted to bind it read-only)"})
            continue
        if key_secrets:
            secret_keys[rel] = key_secrets
        candidates.append((t, tcol))
    candidates.sort(key=lambda tc: _score(tc[0], tc[1] is not None))

    bound: list[tuple[dict[str, Any], str, str | None]] = []
    keys: set[str] = set()
    spec_rels: set[str] = set()   # the spec identifies a table by "<schema>.<table>": two tables can collide on it
    n_skipped_before = len(skipped)
    conn.row_factory = tuple_row
    for t, tcol in candidates:
        if len(bound) >= max_tables:
            break
        rel = _rel_display(t["schema"], t["name"])
        spec_rel = f"{t['schema']}.{t['name']}"
        if spec_rel in spec_rels:
            skipped.append({"table": rel, "reason": "its schema.table spelling collides with another bound table "
                                                    "(the spec cannot tell them apart)"})
            continue
        tkey = _logical_key(t["name"], keys, max_key_len)
        probe = _draft_toml([(t, tkey, tcol)], role_prefix=prefix, tenancy=tenancy, tenant_type=tenant_type,
                            skipped=[], verb_table=None)
        try:
            probe_spec = parse_spec_dict(tomllib.loads(probe))
            probe_info = introspect_spec_tables("", probe_spec, conn=conn)
            # Compile it too: an awkward table (an enum label that equals a dollar-quote tag, ...) must
            # drop out of the draft here instead of aborting the whole run later.
            compile_spec(probe_spec, table_info=probe_info)
        except (SpecError, tomllib.TOMLDecodeError) as exc:
            # A table whose draft block does not even parse is one more awkward table: it drops out.
            keys.discard(tkey)
            skipped.append({"table": rel, "reason": _inert(str(exc))[:160]})
            continue
        spec_rels.add(spec_rel)
        bound.append((t, tkey, tcol))
    not_shown = max(0, len(candidates) - len(bound) - (len(skipped) - n_skipped_before))

    verb_table = next((k for t, k, tcol in bound if tenancy == "single" or tcol is not None), None)
    toml_text = _draft_toml(bound, role_prefix=prefix, tenancy=tenancy, tenant_type=tenant_type,
                            skipped=skipped, verb_table=verb_table)
    try:
        spec = parse_spec_dict(tomllib.loads(toml_text))
    except tomllib.TOMLDecodeError as exc:  # cannot happen with single-line comments; never a traceback
        raise SpecError(f"the drafted spec is not valid TOML ({_inert(str(exc))[:160]})") from None
    tinfo = introspect_spec_tables("", spec, conn=conn)
    excluded = {_rel_display(t["schema"], t["name"]): _table_block(t, k, tcol, tenancy)[1] for t, k, tcol in bound}
    bound_rels = {_rel_display(t["schema"], t["name"]) for t, _, _ in bound}
    secret_keys = {rel: cols for rel, cols in secret_keys.items() if rel in bound_rels}
    notes: list[str] = []
    if tenancy == "single":
        notes.append(f"{ALL_ROWS}: the draft is single-tenant, so a key reads every row of each bound table")
    else:
        unt = [_rel_display(t["schema"], t["name"]) for t, _, tcol in bound if tcol is None]
        if unt:
            notes.append(f"{ALL_ROWS} on {', '.join(unt)} (bound read-only at your request)")
    if untenanted and not wanted:
        notes.append(f"{len(untenanted)} table(s) have no usable tenant column and were not bound — binding them "
                     f"would expose all rows (e.g. {', '.join(untenanted[:3])}; --include-untenanted binds them read-only)")
    if sensitive:
        notes.append(f"{len(sensitive)} credential-shaped table(s) were left out (e.g. {', '.join(sensitive[:3])}); "
                     f"name them with --tables if the agent must read them")
    for rel, cols in sorted(secret_keys.items()):
        notes.append(f"WARNING: {rel} binds secret-like KEY column(s) {', '.join(cols)} as plain — a key cannot be "
                     f"masked, and the list reader returns it for every row in scope")
    if not_shown:
        notes.append(f"{not_shown} more bindable table(s) left out of the draft (raise --max-tables or name --tables)")
    tenant_cols = sorted({tcol for _, _, tcol in bound if tcol})
    return {
        "toml": toml_text, "spec": spec, "table_info": tinfo, "role_prefix": prefix,
        "tenancy": tenancy, "tenant_column": ", ".join(tenant_cols) or None, "tenant_type": tenant_type,
        "tables_bound": [_rel_display(t["schema"], t["name"]) for t, _, _ in bound],
        "tables_skipped": skipped, "secret_like_columns_excluded": {k: v for k, v in excluded.items() if v},
        "secret_like_key_columns_plain": secret_keys,
        "notes": notes,
    }


# `pg_temp` is NAMED, last. With a bare `search_path = pg_catalog` PostgreSQL searches the session's
# temporary schema FIRST for relations and types: on a backend a pooler hands over, a leftover temporary
# table named `pg_class` would answer the X-ray's catalog reads.
_PIN_PATH = "SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true)"


def _live_limits_state(conn: psycopg.Connection, role_prefix: str | None = None) -> str:
    """`ok`, `absent` (no cage), `unreadable` (this login may not read it), `legacy_shape` (a v0.4 cage),
    `untrusted` (not provably the cage's own: never read) or, given the `role_prefix` of the spec the rows
    would be attributed to, `other_cage` (the table is not owned by that cage's `<prefix>_owner`)."""
    conn.row_factory = dict_row
    owner = RoleRegistry(role_prefix).owner if role_prefix is not None else None
    return str(conn.execute(Q_LIVE_LIMITS_STATE, {"owner": owner}).fetchone()["state"])


def _read_live_limits(conn: psycopg.Connection, tenant: str | None = None,
                      row_budget: int = LIVE_LIMITS_ROW_BUDGET, role_prefix: str | None = None) -> TenantLimits | None:
    """Live `pgcage.tenant_limits`, or None when no v0.5+ cage is installed, this login cannot read it, or
    (given `role_prefix`) the installed cage is not the one with that prefix.

    Never truncated. A table within `row_budget` rows is returned verbatim; a larger one grouped by
    distinct `(pool, cap_units, cap_count, paused)`, plus the verbatim rows of `tenant` when one is named.
    """
    if _live_limits_state(conn, role_prefix) != "ok":
        return None
    conn.row_factory = dict_row
    total = int(conn.execute(Q_LIVE_LIMITS_COUNT).fetchone()["count"])
    if total <= row_budget:
        rows = [dict(r) for r in conn.execute(Q_LIVE_LIMITS).fetchall()]
        return TenantLimits(rows, complete=True, rows_total=len(rows))
    groups = [dict(r) for r in conn.execute(Q_LIVE_LIMITS_GROUPED).fetchall()]
    exact: dict[str, list[dict[str, Any]]] = {}
    if tenant is not None:
        exact[tenant] = [dict(r) for r in conn.execute(Q_LIVE_LIMITS_TENANT, (tenant,)).fetchall()]
    return TenantLimits(groups, complete=False, rows_total=total, tenant_rows=exact)


def read_live_tenant_limits(dsn: str, tenant: str | None = None) -> TenantLimits | None:
    """Read `pgcage.tenant_limits` in a read-only transaction (auditor or superuser login).

    Pass `tenant` when the card will be built for one tenant: on a table too large to return
    verbatim, that tenant's own rows are then read exactly.
    """
    with _connect(dsn) as conn:
        conn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        try:
            conn.execute(_PIN_PATH)
            return _read_live_limits(conn, tenant)
        finally:
            conn.execute("ROLLBACK")


def observe_for_card(dsn: str, spec: CageSpec, tenant: str | None = None, statement_timeout_ms: int | None = None,
                     ) -> tuple[dict[str, Any] | None, list[dict[str, Any]] | None]:
    """Best effort, read-only: observed column types and live tenant limits for a card.

    One `READ ONLY` transaction with `SET LOCAL` only, fenced like the X-ray (nothing folded at plan time,
    never idle for more than a minute or the statement timeout). Returns `(None, None)` parts for whatever
    this login cannot see; a card built without them says so instead of guessing. `statement_timeout_ms`
    (at least 1 ms: 0 would switch it off) bounds its statements, and its lock waits to at most 5 s.
    """
    tinfo: dict[str, Any] | None = None
    limits: list[dict[str, Any]] | None = None
    try:
        with _connect(dsn) as conn:
            conn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            try:
                conn.execute(_PIN_PATH)
                conn.execute("SET LOCAL constraint_exclusion = 'off'")
                conn.execute("SET LOCAL jit = 'off'")
                bounded = None if statement_timeout_ms is None else max(1, int(statement_timeout_ms))
                conn.execute(f"SET LOCAL idle_in_transaction_session_timeout = '{max(bounded or 0, 60000)}ms'")
                if bounded is not None:
                    conn.execute(f"SET LOCAL statement_timeout = '{bounded}ms'")
                    conn.execute(f"SET LOCAL lock_timeout = '{min(bounded, 5000)}ms'")
                for label in ("types", "limits"):
                    conn.execute("SAVEPOINT pgcage_card")
                    try:
                        if label == "types":
                            conn.row_factory = tuple_row
                            tinfo = introspect_spec_tables("", spec, conn=conn) if spec.tables else {}
                        else:
                            limits = _read_live_limits(conn, _card_tenant(spec, tenant), role_prefix=spec.role_prefix)
                        conn.execute("RELEASE SAVEPOINT pgcage_card")
                    except (psycopg.Error, SpecError):
                        conn.execute("ROLLBACK TO SAVEPOINT pgcage_card")
            finally:
                conn.execute("ROLLBACK")
    except psycopg.Error:
        pass
    return tinfo, limits


def _journal_state(conn: psycopg.Connection, row: Mapping[str, Any]) -> dict[str, Any]:
    """Whether the projection journal already holds postings, without reading a row.

    The install validates a foreign key from every existing posting to a receipt that cannot exist
    yet, so on a non-empty journal it can only fail - after taking ACCESS EXCLUSIVE on the journal.
    Evidence: the on-disk size (ACCESS SHARE, tried for 200 ms and skipped if the table is locked),
    then the planner's and the statistics collector's row counts. `non_empty` is True on a row count,
    False on an empty heap, and None when only allocated pages say anything: a heap whose rows were all
    deleted keeps its pages.
    """
    size: int | None = None
    conn.execute("SAVEPOINT pgcage_try_journal")
    try:
        conn.execute("SET LOCAL lock_timeout = '200ms'")
        raw = conn.execute("SELECT pg_catalog.pg_relation_size(%s::oid)", (row["oid"],)).fetchone()["pg_relation_size"]
        size = None if raw is None else int(raw)
    except psycopg.Error:
        size = None
    conn.execute("ROLLBACK TO SAVEPOINT pgcage_try_journal")  # also undoes the SET LOCAL
    conn.execute("RELEASE SAVEPOINT pgcage_try_journal")
    est = max(int(row["est_rows"]), int(row["live_tuples"]))
    non_empty = True if est > 0 else False if size == 0 and int(row["relpages"]) == 0 else None
    return {"relation": _rel_display(row["schema"], row["name"]), "non_empty": non_empty, "bytes": size,
            "estimated_rows": est}


def _definer_hits(cur: psycopg.Cursor, rows: list[Mapping[str, Any]], bound_oids: Mapping[int, str],
                  bound_pairs: Iterable[tuple[str, str]]) -> list[dict[str, Any] | None]:
    """For each SECURITY DEFINER routine in `rows`: the bound tables it reaches, or None.

    It reaches a table when the table is referenced by the routine or by any routine it can run - a
    recorded dependency or a call by name in its source, or a trigger or stored expression on a relation
    that code references and one of its identities can read or write (`Q_RELATION_CODE`), followed to any
    depth - and an identity that code runs as (the routine's owner, or the owner of a definer helper or
    trigger) can read or write it; or when such code references a relation that leads to the table
    (`Q_BOUND_CLOSURE`: a view, a materialized view, a rule, an inheritance parent, a foreign-key action)
    and that identity can use it.

    "Referenced" is a recorded dependency or the name in the source text - comments stripped, string
    literals included, because `EXECUTE 'UPDATE t ...'` is how plpgsql writes dynamic SQL. That is a text
    match, kept honest the same way as the DDL check: a whole identifier, and a name qualified with
    another schema is another relation. It can miss code that builds a name at run time; it cannot prove
    what the routine does with the table. It says: this routine is a door to that table which the cage
    does not guard. A string body runs each user operator, cast and domain CHECK whose operator symbol or
    type name it spells (`Q_IMPLICIT_CALLEES`); an implicit cast or operator, dynamic SQL by a computed name
    and type I/O functions stay out of reach, and `pgcage lock`/`check` enforce the stricter
    `FOREIGN_SECDEF_CALLABLE` rule.

    W16 CD-1a/b: code that runs a built-in that runs SQL text (`Q_SQL_TEXT_EXECUTORS`: a call by name, a SQL-standard
    body's node tree, a stored expression of a relation it reaches) references every table that text could name.
    """
    if not rows or not bound_oids:
        return [None] * len(rows)
    by_display = {_rel_display(*pr): pr for pr in bound_pairs}
    target = {oid: (rel, by_display.get(rel), {oid}) for oid, rel in bound_oids.items()}
    for r in cur.execute(Q_BOUND_CLOSURE, {"oids": list(bound_oids)}).fetchall():
        target[int(r["oid"])] = (_rel_display(r["schema"], r["name"]), (r["schema"], r["name"]),
                                 {int(b) for b in r["bound"]})
    graph = {int(g["oid"]): g for g in cur.execute(Q_ROUTINE_GRAPH).fetchall()}
    by_name: dict[str, set[int]] = {}
    for g in graph.values():
        by_name.setdefault(g["name"], set()).add(int(g["oid"]))
    executors = {int(x["oid"]): x for x in cur.execute(Q_SQL_TEXT_EXECUTORS).fetchall()}
    for oid, x in executors.items():
        by_name.setdefault(x["name"], set()).add(oid)
    triggered = {int(t["oid"]): t for t in cur.execute(Q_RELATION_CODE, {"oids": list(bound_oids)}).fetchall()}
    implicit = [(int(x["proc"]), re.compile(re.escape(x["token"].lower()) if x["kind"] == "o"
                                            else rf"(?<![\w$]){re.escape(x['token'].lower())}(?![\w$])"))
                for x in cur.execute(Q_IMPLICIT_CALLEES).fetchall()]
    known: dict[tuple[str, int], bool] = {}

    def reaches(pairs: Iterable[tuple[str, int]]) -> set[tuple[str, int]]:
        pairs = set(pairs)
        if missing := sorted(pairs - known.keys()):
            got = {(x["who"], int(x["rel"])) for x in cur.execute(Q_ROLE_REACHES, {
                "who": [w for w, _ in missing], "rel": [o for _, o in missing]}).fetchall()}
            known.update((pr, pr in got) for pr in missing)
        return {pr for pr in pairs if known[pr]}

    plans = []  # per row: (identities, {target oid: evidence})
    for r in rows:
        root = int(r["oid"])
        graph.setdefault(root, {**r, "secdef": True, "calls": [], "rels": []})
        who, refs, seen, todo, written, fired = {r["owner"]}, {}, {root}, [root], set(), set()
        while todo:
            while todo:
                if (o := todo.pop()) in executors:
                    for oid in target:
                        refs.setdefault(oid, f"SQL text run by {executors[o]['routine']}")
                    continue
                if (g := graph.get(o)) is None:
                    continue
                where = "" if int(g["oid"]) == root else f" in {g['routine']}"
                if g["secdef"]:
                    who.add(g["owner"])
                rels = {int(o) for o in g["rels"] or ()}
                for o in rels & target.keys():
                    refs.setdefault(o, "dependency" + where)
                code, literals, bodies = _sql_segments(g["src"] or "", keep_identifiers=True)
                texts = [code, *literals, *bodies]
                spelled = " ".join(texts).lower()
                for oid, (_, pair, _) in target.items():
                    if oid not in refs and pair is not None and any(_names_target(t, [pair]) for t in texts):
                        refs[oid] = "source text" + where
                written |= {oid for oid, t in triggered.items() if oid not in written and (
                    oid in rels or any(_names_target(x, [(t["schema"], t["name"])]) for x in texts))}
                for o in ({int(c) for c in g["calls"] or ()} | {o for n in _called_names(g["src"]) for o in by_name.get(n, ())}
                          | {p for p, rx in implicit if rx.search(spelled)}):
                    if o not in seen:
                        seen.add(o)
                        todo.append(o)
            # A referenced relation's code runs once an identity this code runs as can read or write it.
            for oid in {o for _, o in reaches((w, o) for w in who for o in written - fired)}:
                fired.add(oid)
                who.update(triggered[oid]["switch_owners"] or ())
                for o in map(int, triggered[oid]["fns"]):
                    if o not in seen:
                        seen.add(o)
                        todo.append(o)
        plans.append((who, refs))
    reach = reaches((w, oid) for who, refs in plans for w in who for oid in refs)
    out: list[dict[str, Any] | None] = []
    for r, (who, refs) in zip(rows, plans, strict=True):
        hit: dict[str, str] = {}
        for oid, how in sorted(refs.items(), key=lambda kv: kv[0] not in bound_oids):  # direct evidence first
            if any((w, oid) in reach for w in who):
                rel = target[oid][0]
                for b in sorted(target[oid][2]):
                    hit.setdefault(bound_oids[b], how if oid == b else f"{how} through {rel}")
        out.append({"routine": r["routine"], "owner": r["owner"], "tables": sorted(hit),
                    "evidence": dict(sorted(hit.items()))} if hit else None)
    return out


def _definer_routes(cur: psycopg.Cursor, rows: Iterable[Mapping[str, Any]], bound_oids: Mapping[int, str],
                    bound_pairs: Iterable[tuple[str, str]]) -> list[dict[str, Any]]:
    """Callable SECURITY DEFINER routines that reach a bound table (`_definer_hits`)."""
    return [d for d in _definer_hits(cur, list(rows), bound_oids, bound_pairs) if d]


_ROUTE_VIA = {"v": "view", "m": "materialized view", "rule": "rewrite rule", "inherits": "inheritance parent",
              "cascade": "foreign key action"}


def _relation_routes(cur: psycopg.Cursor, who: str, bound_oids: Mapping[int, str],
                     bound_pairs: Iterable[tuple[str, str]]) -> list[dict[str, Any]]:
    """Relations outside the cage through which `who` reaches a bound table's rows with somebody else's
    privileges (`Q_RELATION_ROUTES`, anchored at the tables with a SECURITY DEFINER trigger that references one,
    at the parents of foreign-key actions whose child-side code does, `Q_CASCADE_CODE`, and at the materialized views
    whose query calls code that does, `Q_MATVIEW_CODE`, or a built-in that runs SQL text, `Q_MATVIEW_EXECUTORS`)."""
    oid_of = {rel: oid for oid, rel in bound_oids.items()}
    rows = [(r, "SECURITY DEFINER trigger") for r in cur.execute(Q_TRIGGER_DEFINERS, {"oids": list(bound_oids)}).fetchall()]
    rows += [(r, "foreign key action running") for r in cur.execute(Q_CASCADE_CODE, {"oids": list(bound_oids)}).fetchall()]
    rows += [(r, "materialized view running") for r in cur.execute(Q_MATVIEW_CODE, {"oids": list(bound_oids)}).fetchall()]
    anchors = [(r["rel"], oid_of[tb], op, f"{label} {d['routine']}")
               for (r, label), d in zip(rows, _definer_hits(cur, [r for r, _ in rows], bound_oids, bound_pairs), strict=True)
               if d for tb in d["tables"] for op in r["ops"]]
    anchors += [(r["rel"], r["bound"], "SELECT", f"materialized view running {r['routine']}")
                for r in cur.execute(Q_MATVIEW_EXECUTORS, {"oids": list(bound_oids)}).fetchall()]
    a_rel, a_bound, a_op, a_via = (list(col) for col in zip(*anchors, strict=True)) if anchors else ([], [], [], [])
    params = {"who": who, "oids": list(bound_oids), "a_rel": a_rel, "a_bound": a_bound, "a_op": a_op, "a_via": a_via}
    return [{"relation": _rel_display(r["schema"], r["name"]), "via": _ROUTE_VIA.get(r["via"], r["via"]),
             "tables": sorted(bound_oids[int(o)] for o in r["bound"])}
            for r in cur.execute(Q_RELATION_ROUTES, params).fetchall()]


def _route_text(routes: list[Mapping[str, Any]]) -> str:
    return "; ".join(f"{', '.join(r['tables'])} through {r['relation']} ({r['via']})" for r in routes[:3]) + (
        " …" if len(routes) > 3 else "")


def _public_exposure(conn: psycopg.Connection, bound_oids: Mapping[int, str], bound_pairs: Iterable[tuple[str, str]],
                     privs: list[str]) -> dict[str, Any]:
    """What PUBLIC reaches that is not a bound table: relations, and SECURITY DEFINER routines.

    Catalog reads only. `definer_routes` are the routines among them that reference a bound table,
    `relation_routes` the relations through which PUBLIC reaches one (`_relation_routes`).
    """
    bound = set(bound_oids.values())
    cur = conn.cursor(row_factory=dict_row)
    rels = [_rel_display(r["schema"], r["name"])
            for r in cur.execute(Q_PUBLIC_RELATIONS, {"privs": ",".join(privs)}).fetchall()]
    rels = [rel for rel in rels if rel not in bound]
    definers = cur.execute(Q_CALLABLE_DEFINERS, {"who": "public", "oids": list(bound_oids)}).fetchall()
    out: dict[str, Any] = {"definer_routes": _definer_routes(cur, definers, bound_oids, bound_pairs),
                           "relation_routes": _relation_routes(cur, "public", bound_oids, bound_pairs)}
    if rels:
        out["public_relations"] = {"count": len(rels), "examples": rels[:5]}
    if definers:
        out["public_definers"] = {"count": len(definers), "examples": [d["routine"] for d in definers[:5]]}
    return out


def xray(conn: psycopg.Connection, *, agent_role: str | None = None, spec: CageSpec | None = None,
         tables: tuple[str, ...] = (), max_tables: int = 6, role_prefix: str | None = None,
         tenant_column: str | None = None, include_untenanted: bool = False, use_pipeline: bool = True,
         tenant: str | None = None, _while_open: Callable[[], None] | None = None,
         statement_timeout_ms: int = 15000) -> dict[str, Any]:
    """The read-only X-ray: ONE `REPEATABLE READ READ ONLY` transaction, catalogs only.

    Bounded like `catalog.snapshot()`: every statement by `statement_timeout_ms`, every lock wait to at
    most 5 s - a catalog read behind an uncommitted `ALTER TABLE` errors out instead of hanging with a
    pinned snapshot - and the transaction is never left idle for more than a minute."""
    t0 = time.perf_counter()
    timings: dict[str, float] = {}
    warnings: list[str] = []
    conn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
    try:
        conn.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true), "
                     "pg_catalog.set_config('jit', 'off', true), "
                     "pg_catalog.set_config('constraint_exclusion', 'off', true), "
                     "pg_catalog.set_config('statement_timeout', %s, true), "
                     "pg_catalog.set_config('lock_timeout', %s, true), "
                     "pg_catalog.set_config('idle_in_transaction_session_timeout', %s, true)",
                     (f"{int(statement_timeout_ms)}ms", f"{min(int(statement_timeout_ms), 5000)}ms",
                      f"{max(int(statement_timeout_ms), 60000)}ms"))
        conn.row_factory = dict_row
        me = conn.execute(Q_ROLE, {"role": agent_role}).fetchone()
        if me is None:
            raise ValueError(f"role {agent_role!r} does not exist in this cluster")
        role = me["name"]
        params = {"role": role}
        rels = [dict(r) for r in conn.execute(Q_TABLES, params).fetchall()]
        cols = conn.execute(Q_COLUMNS, params).fetchall()
        pks = {r["rel"]: list(r["cols"]) for r in conn.execute(Q_PKS).fetchall()}
        others = [dict(r) for r in conn.execute(Q_OTHER_GRANTS).fetchall()]
        priv = conn.execute(Q_PRIVILEGED_ROLES).fetchone()
        timings["reach_ms"] = round((time.perf_counter() - t0) * 1000, 1)

        by_rel: dict[int, list[dict[str, Any]]] = {}
        for c in cols:
            by_rel.setdefault(c["rel"], []).append(dict(c))
        secret_cols: list[str] = []
        for t in rels:
            t["columns"] = by_rel.get(t["oid"], [])
            t["pk"] = pks.get(t["oid"], [])
            # Reach was decided per identity in SQL: schema USAGE and the privilege from the SAME one.
            t["reach"] = {
                "read": bool(t["sel"]), "write": bool(t["wr"]), "update": bool(t["upd"]), "delete": bool(t["del"]),
                "truncate": bool(t["trunc"]), "drop": bool(t["owns"]),
            }
            t["eligible"] = _eligibility(t)
            # A secret-like column counts wherever it is read from: a table, a view over it, a
            # materialized view holding a copy, or a foreign table.
            secret_cols += [f"{_rel_display(t['schema'], t['name'])}.{c['name']}" for c in t["columns"]
                            if c["can_read"] and _SECRET_COL_RE.search(c["name"])]
        base_tables = [t for t in rels if t["kind"] in ("r", "p")]
        n = len(base_tables)

        def readable(kind: str) -> int:
            return sum(1 for t in rels if t["kind"] == kind and t["reach"]["read"])

        # RLS filters a table for this role only when NO identity it can act as reads it unfiltered: a
        # superuser or BYPASSRLS identity, or the owner's privileges on a table without FORCE RLS.
        rls_filtered = sum(1 for t in base_tables if t["reach"]["read"] and t["rls"] and not t["sel_unfiltered"])
        before = {
            "role": role, "superuser": bool(me["rolsuper"]), "bypassrls": bool(me["rolbypassrls"]),
            "replication": bool(me["rolreplication"]),
            "tables_total": n,
            "tables_readable": sum(1 for t in base_tables if t["reach"]["read"]),
            "tables_writable": sum(1 for t in base_tables if t["reach"]["write"]),
            "tables_updatable": sum(1 for t in base_tables if t["reach"]["update"]),
            "tables_deletable": sum(1 for t in base_tables if t["reach"]["delete"]),
            "tables_truncatable": sum(1 for t in base_tables if t["reach"]["truncate"]),
            "tables_droppable": sum(1 for t in base_tables if t["reach"]["drop"]),
            "tables_rls_filtered": rls_filtered,
            "tables_rls_bypassed": sum(1 for t in base_tables if t["reach"]["read"] and t["rls"] and t["sel_unfiltered"]),
            "views_total": sum(1 for t in rels if t["kind"] == "v"),
            "views_readable": readable("v"),
            "matviews_total": sum(1 for t in rels if t["kind"] == "m"),
            "matviews_readable": readable("m"),
            "foreign_tables_total": sum(1 for t in rels if t["kind"] == "f"),
            "foreign_tables_readable": readable("f"),
            "views_writable": sum(1 for t in rels if t["kind"] in ("v", "f") and t["reach"]["write"]),
            "estimated_rows_readable": sum(int(t["est_rows"]) for t in base_tables if t["reach"]["read"]),
            "secret_like_columns_readable": len(secret_cols),
            "secret_like_examples": secret_cols[:5],
            "basis": "privileges the role holds directly, inherits, reaches with SET ROLE, or can take over with an "
                     "ADMIN OPTION (one self-GRANT away), decided per identity (schema USAGE and the relation "
                     "privilege from the same one); tables, views, materialized views and foreign tables; row "
                     "counts are planner estimates, no table row was read",
        }

        if me["rolreplication"] and not me["rolsuper"]:
            warnings.append(f"role {role} has the REPLICATION attribute: it can create a logical replication slot and "
                            "decode every row change in the database, whatever its table privileges - a cage does not "
                            "change that")

        # Existing posture: findings a cage does not change.
        audit: dict[str, Any] | None = None
        t1 = time.perf_counter()
        conn.execute("SAVEPOINT pgcage_try_audit")
        try:
            # `role` came out of pg_roles, so it is a real role whatever its casing ("Public" included).
            # Only a role spelled exactly PUBLIC cannot be told apart from the pseudo-role in a snapshot.
            ctx = CatalogContext(mode="audit", all_user_schemas=True,
                                 audit_roles=() if role == "PUBLIC" else (role,),
                                 include_all_schema_routines=True)
            snap = _capture(conn, ctx, use_pipeline=use_pipeline)
            rep = build_report(snap, 0.0, ctx.audit_roles)
            held = sorted({"pg_execute_server_program", "pg_read_server_files", "pg_write_server_files"} & set(
                rep.rule("A2_GRANT_EXPOSURE").findings.get(role, {}).get("privileged_attributes", ())))
            if held and not me["rolsuper"]:  # W11 CD-3
                warnings.append(f"role {role} holds {', '.join(held)}: it can run programs or read and write files on the "
                                "database server as its OS user, whatever its table privileges - a cage does not change that")
            audit = {"rules": [{"code": r.code, "status": r.status, "title": r.title, "summary": r.summary}
                               for r in rep.rules], "warnings": list(rep.warnings)}
            conn.execute("RELEASE SAVEPOINT pgcage_try_audit")
        except (psycopg.Error, RuntimeError, KeyError) as exc:
            conn.execute("ROLLBACK TO SAVEPOINT pgcage_try_audit")
            audit = {"rules": [], "warnings": [f"posture audit unavailable for this login: {_safe_error(exc)}"]}
        conn.execute(_PIN_PATH)
        timings["audit_ms"] = round((time.perf_counter() - t1) * 1000, 1)
        not_changed = {
            "label": NOT_CHANGED,
            "other_roles_with_table_grants": [o for o in others if o["pseudo_public"] or o["grantee"] != role][:20],
            "superusers": priv["superusers"], "bypassrls_roles": priv["bypassrls"],
            "audit": audit,
        }

        # Draft (or load) the spec and prove it compiles against this catalog.
        t2 = time.perf_counter()
        if spec is None:
            draft = draft_spec(conn, rels, role_names=priv["all_names"], only=tables, max_tables=max_tables,
                               role_prefix=role_prefix, tenant_column=tenant_column,
                               include_untenanted=include_untenanted)
            source = "drafted"
        else:
            conn.row_factory = tuple_row
            tinfo = introspect_spec_tables("", spec, conn=conn) if spec.tables else {}
            draft = {"toml": None, "spec": spec, "table_info": tinfo, "role_prefix": spec.role_prefix,
                     "tenancy": spec.tenancy, "tenant_column": None, "tenant_type": spec.tenant_type,
                     "tables_bound": [t.rel_key for _, t in sorted(spec.tables.items())], "tables_skipped": [],
                     "secret_like_columns_excluded": {}, "secret_like_key_columns_plain": {}, "notes": []}
            source = "--spec"
        draft["source"] = source
        compiled = compile_spec(draft["spec"], table_info=draft["table_info"])
        timings["draft_ms"] = round((time.perf_counter() - t2) * 1000, 1)

        # A v0.4 cage keeps a differently shaped pgcage.tenant_limits: say so instead of failing on it.
        prefix = draft["spec"].role_prefix
        limits_state = _live_limits_state(conn, prefix)
        limits = (_read_live_limits(conn, _card_tenant(draft["spec"], tenant), role_prefix=prefix)
                  if limits_state == "ok" else None)
        if limits_state == "legacy_shape":
            warnings.append("a legacy v0.4 cage is installed (pgcage.tenant_limits has the v0.4 columns): "
                            "live tenant limits were not read, the card uses spec defaults")
        elif limits_state == "untrusted":
            warnings.append("pgcage.tenant_limits is not provably the cage's own (its owner, row security or column "
                            "types do not match an installed cage): it was not read, the card uses spec defaults")
        elif limits_state == "other_cage":
            warnings.append(f"the installed cage is not provably the one with role prefix {prefix!r}: its "
                            "pgcage.tenant_limits rows were not attributed to this spec, the card uses spec defaults")

        # The relations a rehearsal touches: every bound table AND the projection journal. The journal
        # is locked ACCESS EXCLUSIVE by the install, so it belongs in every gate the bound tables are in.
        conn.row_factory = dict_row
        dspec = draft["spec"]
        jb = dspec.journal_binding
        pairs = [(t.schema, t.table) for t in dspec.tables.values()]
        if jb is not None:
            pairs.append((jb[1].schema, jb[1].table))
        privs = _table_privileges(me["server_version_num"])
        trows = {(r["schema"], r["name"]): dict(r) for r in conn.execute(Q_TARGETS, {
            "privs": privs, "schemas": [p_[0] for p_ in pairs], "names": [p_[1] for p_ in pairs]}).fetchall()}
        target_oids = [r["oid"] for r in trows.values()]
        bound_pairs = {(t.schema, t.table) for t in dspec.tables.values()}
        rls_targets = sorted(_rel_display(*pr) for pr, r in trows.items() if pr in bound_pairs and r["rls"])
        exclusive_targets = [{"relation": rel, "why": "rls"} for rel in rls_targets]
        journal: dict[str, Any] | None = None
        if jb is not None:
            jrow = trows.get((jb[1].schema, jb[1].table))
            jrel = _rel_display(jb[1].schema, jb[1].table)
            exclusive_targets.append({"relation": jrel, "why": "journal"})
            journal = {"relation": jrel, "binding": jb[0], "non_empty": None, "bytes": None, "estimated_rows": None}
            if jrow is not None:
                journal.update(_journal_state(conn, jrow))
            if journal["non_empty"] is not False:
                what = (f"is not empty (~{journal['estimated_rows']} row(s))" if journal["non_empty"] else
                        "may not be empty (" + ("on-disk size could not be read" if journal["bytes"] is None else
                                                f"{journal['bytes']} byte(s) allocated") + ", no live row counted)")
                warnings.append(
                    f"journal {jrel} {what}: the install validates a foreign key from every existing posting to "
                    f"a receipt, so if it holds one the install can only FAIL on it — after taking ACCESS "
                    f"EXCLUSIVE on the journal. Enrol an empty journal table.")
        forced = sorted(_rel_display(*pr) for pr, r in trows.items() if pr in bound_pairs and r["force_rls"])
        if forced:
            warnings.append(f"{', '.join(forced)} has FORCE ROW LEVEL SECURITY: the runtime target contract refuses "
                            f"it, so every call on that binding fails with TARGET_CONTRACT_DRIFT")
        # What PUBLIC holds on the bound tables today. The caged login is created with no grant of its
        # own, so this is exactly its direct table access after an install. A privilege PUBLIC holds
        # without USAGE on the schema is listed too, marked: it is one GRANT USAGE away from being used.
        public_grants = [{"table": _rel_display(*pr), "privileges": sorted(r["public_privs"]),
                          **({} if r["public_usage"] else {"schema_usage": False})}
                         for pr, r in sorted(trows.items())
                         if pr in bound_pairs and r["public_privs"]]
        # ... and what PUBLIC reaches outside them: other relations, and SECURITY DEFINER routines.
        bound_oids = {r["oid"]: _rel_display(*pr) for pr, r in trows.items() if pr in bound_pairs}
        public_exposure = _public_exposure(conn, bound_oids, bound_pairs, privs)
        if _while_open is not None:
            _while_open()
        state = conn.execute(Q_TX_STATE).fetchone()
        conn.execute("COMMIT")
    except BaseException:
        try:
            conn.execute("ROLLBACK")
        except psycopg.Error:
            pass
        raise
    finally:
        conn.row_factory = tuple_row
    timings["total_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return {
        "me": dict(me), "before": before, "not_changed": not_changed, "draft": draft, "compiled": compiled,
        "tenant_limits": limits, "tenant_limits_state": limits_state,
        "target_oids": target_oids, "rls_targets": rls_targets, "exclusive_targets": exclusive_targets,
        "journal": journal, "public_table_grants": public_grants, "public_exposure": public_exposure,
        "targets": [{"oid": r["oid"], "relation": _rel_display(*pr), "rls": bool(r["rls"]),
                     "bound": pr in bound_pairs} for pr, r in sorted(trows.items())],
        "warnings": warnings,
        "role_names": list(priv["all_names"]),
        "transaction": {
            "isolation": state["isolation"], "read_only": state["read_only"] == "on",
            "xid_assigned": bool(state["xid_assigned"]), "relation_locks": dict(state["locks"]),
            "statements": "catalog reads only; no DDL, no table row read",
        },
        "timings_ms": timings,
    }


# ----------------------------------------------------------------------------------------------
# Catalog fingerprint
# ----------------------------------------------------------------------------------------------

Q_FINGERPRINT = r"""
SELECT encode(sha256(convert_to(j::text, 'UTF8')), 'hex') AS sha256,
       (SELECT jsonb_object_agg(k, CASE WHEN jsonb_typeof(v) = 'array' THEN jsonb_array_length(v) ELSE 0 END)
          FROM jsonb_each(j) e(k, v)) AS counts
FROM (SELECT jsonb_build_object(
  'roles', (SELECT jsonb_agg(jsonb_build_array(rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin,
                 rolreplication, rolbypassrls, rolconnlimit, rolvaliduntil, rolconfig::text) ORDER BY rolname) FROM pg_roles),
  'members', (SELECT jsonb_agg(x ORDER BY x) FROM (SELECT jsonb_build_array(pg_get_userbyid(roleid), pg_get_userbyid(member),
                 pg_get_userbyid(grantor), admin_option, inherit_option, set_option) AS x FROM pg_auth_members) m),
  'namespaces', (SELECT jsonb_agg(jsonb_build_array(nspname, pg_get_userbyid(nspowner), nspacl::text) ORDER BY nspname)
                   FROM pg_namespace WHERE nspname !~ '^pg_(toast|temp)'),
  'relations', (SELECT jsonb_agg(jsonb_build_array(n.nspname, c.relname, c.relkind, pg_get_userbyid(c.relowner), c.relacl::text,
                 c.relrowsecurity, c.relforcerowsecurity, c.reloptions::text, c.relpersistence, c.relispartition,
                 CASE WHEN c.relkind IN ('v', 'm') THEN pg_get_viewdef(c.oid) END)
                 ORDER BY n.nspname, c.relname)
                  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp)'),
  'columns', (SELECT jsonb_agg(jsonb_build_array(n.nspname, c.relname, a.attnum, a.attname, format_type(a.atttypid, a.atttypmod),
                 a.attnotnull, a.attacl::text, a.attgenerated, a.attidentity, pg_get_expr(d.adbin, d.adrelid))
                 ORDER BY n.nspname, c.relname, a.attnum)
                FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
                LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
               WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
                 AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp)'),
  'policies', (SELECT jsonb_agg(jsonb_build_array(n.nspname, c.relname, p.polname, p.polcmd, p.polpermissive,
                 ARRAY(SELECT CASE WHEN x = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(x)::text END FROM unnest(p.polroles) x ORDER BY 1),
                 pg_get_expr(p.polqual, p.polrelid), pg_get_expr(p.polwithcheck, p.polrelid))
                 ORDER BY n.nspname, c.relname, p.polname)
                 FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname !~ '^pg_(toast|temp)'),
  'routines', (SELECT jsonb_agg(jsonb_build_array(n.nspname, p.proname, pg_get_function_identity_arguments(p.oid),
                 pg_get_userbyid(p.proowner), p.proacl::text, p.prosecdef, p.proconfig::text, md5(p.prosrc), p.provolatile, p.prokind,
                 CASE WHEN p.prosqlbody IS NOT NULL THEN md5(pg_get_functiondef(p.oid)) END)
                 ORDER BY n.nspname, p.proname, pg_get_function_identity_arguments(p.oid))
                 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp)'),
  'system_acls', (SELECT jsonb_agg(x ORDER BY x) FROM (
                   SELECT jsonb_build_array('rel', n.nspname, c.relname, c.relacl::text) AS x
                     FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname IN ('pg_catalog', 'information_schema') AND c.relacl IS NOT NULL
                   UNION ALL
                   SELECT jsonb_build_array('fn', p.proname, pg_get_function_identity_arguments(p.oid), p.proacl::text)
                     FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname IN ('pg_catalog', 'information_schema') AND p.proacl IS NOT NULL) s),
  'triggers', (SELECT jsonb_agg(jsonb_build_array(n.nspname, c.relname, t.tgname, pg_get_triggerdef(t.oid), t.tgenabled)
                 ORDER BY n.nspname, c.relname, t.tgname)
                 FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE NOT t.tgisinternal AND n.nspname !~ '^pg_(toast|temp)'),
  'rules', (SELECT jsonb_agg(jsonb_build_array(n.nspname, c.relname, r.rulename, r.ev_type, r.ev_enabled, r.is_instead,
                 pg_get_ruledef(r.oid)) ORDER BY n.nspname, c.relname, r.rulename)
               FROM pg_rewrite r JOIN pg_class c ON c.oid = r.ev_class JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp)'),
  'constraints', (SELECT jsonb_agg(jsonb_build_array(n.nspname, c.relname, k.conname, pg_get_constraintdef(k.oid), k.convalidated)
                 ORDER BY n.nspname, c.relname, k.conname)
                 FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp)'),
  'indexes', (SELECT jsonb_agg(jsonb_build_array(n.nspname, c.relname, pg_get_indexdef(i.indexrelid), i.indisvalid, i.indisready)
                 ORDER BY n.nspname, c.relname, pg_get_indexdef(i.indexrelid))
                FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp)'),
  'types', (SELECT jsonb_agg(jsonb_build_array(n.nspname, t.typname, pg_get_userbyid(t.typowner), t.typacl::text, t.typtype)
                 ORDER BY n.nspname, t.typname)
              FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
             WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp)'),
  'default_acls', (SELECT jsonb_agg(x ORDER BY x) FROM (SELECT jsonb_build_array(pg_get_userbyid(defaclrole),
                 COALESCE((SELECT nspname FROM pg_namespace WHERE oid = defaclnamespace), ''), defaclobjtype, defaclacl::text) AS x
                 FROM pg_default_acl) d),
  'event_triggers', (SELECT jsonb_agg(jsonb_build_array(evtname, evtevent, pg_get_userbyid(evtowner), evtfoid::regproc::text,
                 evtenabled, evttags::text) ORDER BY evtname) FROM pg_event_trigger),
  'publications', (SELECT jsonb_agg(x ORDER BY x) FROM (
                   SELECT jsonb_build_array('pub', pubname, pg_get_userbyid(pubowner), puballtables::text) AS x FROM pg_publication
                   UNION ALL
                   SELECT jsonb_build_array('tbl', pubname, schemaname, tablename) FROM pg_publication_tables) p),
  'extensions', (SELECT jsonb_agg(jsonb_build_array(e.extname, e.extversion, n.nspname) ORDER BY e.extname)
                   FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace),
  'database', (SELECT jsonb_agg(jsonb_build_array(datname, pg_get_userbyid(datdba), datacl::text))
                 FROM pg_database WHERE datname = current_database()),
  'settings', (SELECT jsonb_agg(x ORDER BY x) FROM (SELECT jsonb_build_array(
                 COALESCE((SELECT datname FROM pg_database WHERE oid = s.setdatabase), ''),
                 COALESCE(pg_get_userbyid(NULLIF(s.setrole, 0))::text, ''), s.setconfig::text) AS x
                 FROM pg_db_role_setting s) q)
) AS j) s
"""


def catalog_fingerprint(conn: psycopg.Connection) -> dict[str, Any]:
    """SHA-256 over a canonical projection of roles, memberships, schemas, relations, columns, ACLs,
    policies, routines, triggers, rewrite rules, constraints, indexes, types, default ACLs, event triggers,
    publications, extensions and per-role settings. One read-only statement; no OIDs, no statistics.
    Its own transaction (the fresh connection after a rollback) is bounded: a lock or statement timeout is
    an error the caller reports, never an indefinite wait behind somebody's DDL.
    """
    # Deparsed definitions (pg_get_expr, regproc, format_type ...) qualify names by search_path, so the
    # fingerprint is always taken under the same transaction-local path. Outside a transaction it opens
    # its own read-only one; nothing session-level is set either way.
    own_tx = conn.info.transaction_status == psycopg.pq.TransactionStatus.IDLE
    if own_tx:
        conn.execute("BEGIN TRANSACTION READ ONLY")
        conn.execute("SET LOCAL statement_timeout = '15s'")
        conn.execute("SET LOCAL lock_timeout = '5s'")
    try:
        cur = conn.cursor(row_factory=dict_row)
        prev = cur.execute("SELECT pg_catalog.current_setting('search_path') AS p").fetchone()["p"]
        cur.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true)")
        row = cur.execute(Q_FINGERPRINT).fetchone()
        cur.execute("SELECT pg_catalog.set_config('search_path', %s, true)", (prev,))
    finally:
        if own_tx:
            conn.execute("ROLLBACK")
    return {"sha256": row["sha256"], "counts": dict(row["counts"])}


# ----------------------------------------------------------------------------------------------
# Fenced, rolled-back rehearsal
# ----------------------------------------------------------------------------------------------

# W17 CD-7: a prepared transaction keeps its locks with no backend (`pg_locks.pid` NULL): it is held by its
# virtual transaction, kept by the LEFT JOIN and labelled.
Q_ACTIVITY = """
SELECT l.pid, COALESCE(a.backend_type, CASE WHEN l.pid IS NULL THEN 'prepared transaction' END) AS backend_type,
       a.state, left(a.query, 2000) AS query, l.mode, l.granted, l.relation::regclass::text AS relation,
       l.virtualtransaction
  FROM pg_locks l
  LEFT JOIN pg_stat_activity a ON a.pid = l.pid
 WHERE l.locktype = 'relation' AND l.pid IS DISTINCT FROM pg_backend_pid()
   AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
   AND l.relation = ANY (%(oids)s::oid[]) AND l.mode = ANY (%(modes)s::text[])
UNION ALL
SELECT a.pid, a.backend_type, a.state, left(a.query, 2000), NULL, NULL, NULL, NULL
  FROM pg_stat_activity a
 WHERE a.pid <> pg_backend_pid() AND a.datname = current_database()
   AND a.state IN ('active', 'idle in transaction')
"""


def _strip_sql_comments(text: str) -> str:
    """SQL with comments removed (nested block comments and `--` inside a literal handled)."""
    return _sql_segments(text, keep_identifiers=True)[0]


# A qualifier is one identifier (at most 63 bytes, 128 characters quoted with every quote doubled) right before
# the dot. It is matched backwards, anchored, on the reversed bounded tail before the table name, so a long body
# full of `other.orders` costs linear time.
_QUALIFIER_REV_RE = re.compile(r'\s*+\.\s*+(?:"((?:[^"]|"")++)"|([\w$]++))')
_QUALIFIER_TAIL = 200


def _names_target(query: str, targets: Iterable[tuple[str, str] | str]) -> bool:
    """Whether `query` mentions a target table as a whole identifier, optionally schema-qualified.

    `orders` must not match `reorders_archive`; `"Order Items"` and `shop.orders` must still match,
    while `other.orders` is another table. Each target is `(schema, table)` or a bare table name.
    """
    for tgt in targets:
        schema, table = (None, tgt) if isinstance(tgt, str) else tgt
        pat = rf'(?<![\w$"])"?{re.escape(table)}"?(?![\w$"])'
        for m in re.finditer(pat, query, re.IGNORECASE):
            if schema is None:
                return True
            qual = _QUALIFIER_REV_RE.match(query[max(0, m.start() - _QUALIFIER_TAIL):m.start()][::-1])
            if qual is None:
                return True  # unqualified (resolved through search_path) or an unreadable qualifier: it may be ours
            quoted, bare = qual.group(1), qual.group(2)
            if quoted is not None:
                if quoted[::-1].replace('""', '"') == schema:
                    return True
            elif not (bare := bare[::-1].lstrip("0123456789$")) or bare.lower() == schema.lower():
                return True
    return False


_STATEMENT_RE = re.compile(r'(?:"[^"]*+"?|[^";]++)++')  # a statement: up to a `;` outside a quoted identifier


def _ddl_on_target(query: str, targets: Iterable[tuple[str, str] | str], _depth: int = 0) -> str | None:
    """The statement of `query` that is DDL or maintenance on a target table, or None.

    `query` is whatever a session sent in one message, so it may hold several statements
    (`BEGIN; GRANT ...`, `SET LOCAL search_path = shop; REVOKE ALL ON orders FROM app`). Each one is
    judged on its own: comments are gone and literals blanked first, so a `;` outside a quoted identifier
    only ever separates statements. A `DO` block runs its body, so the body - and any dynamic SQL in its
    string literals - is searched for DDL that names a target, wherever in the body it stands.
    """
    targets = list(targets)
    code, literals, bodies = _sql_segments(query, keep_identifiers=True)
    statements = [s for s in _STATEMENT_RE.findall(code) if s.strip()]
    for stmt in statements:
        if _DDL_TEXT_RE.match(stmt) and (_BARE_MAINT_RE.match(stmt) or _names_target(stmt, targets)):
            return stmt
    nested = _depth > 0  # inside a DO body every statement is preceded by plpgsql: search, do not anchor
    if nested:
        for stmt in statements:
            if _DDL_ANY_RE.search(stmt) and _names_target(stmt, targets):
                return stmt
    if (nested or any(_DO_BLOCK_RE.match(s) for s in statements)) and _depth < 4:
        for inner in (*bodies, *literals):
            found = _ddl_on_target(inner, targets, _depth + 1)
            if found is not None:
                return found
    return None


def concurrent_ddl_or_maintenance(conn: psycopg.Connection, target_oids: list[int],
                                  target_names: list[str] | list[tuple[str, str]]) -> list[dict[str, Any]]:
    """Sessions running DDL or maintenance that an open rehearsal would block (or that would block it).

    Two sources: a lock of `SHARE UPDATE EXCLUSIVE` or stronger, held or awaited, on a target table
    (VACUUM, ANALYZE, CREATE INDEX, ALTER TABLE, ...), and statements that take no such lock but
    write the table's catalog rows — GRANT / REVOKE naming a target, or a database-wide ANALYZE / VACUUM.
    Targets are the bound tables and the projection journal.

    The statement half is a text heuristic, kept honest (`_ddl_on_target`): comments are stripped
    first, nested ones too (a leading `/* migration 42 */` no longer hides a REVOKE; a trailing
    `-- orders team` no longer names a table); every `;`-separated statement of a multi-statement
    message is judged (`BEGIN; GRANT ...` is a GRANT); a `DO` block is searched for the DDL inside it;
    and a target must appear as a whole identifier, so ANALYZE on `reorders_archive` is not a
    statement on `orders`.

    The statement text of other users' sessions is visible only to a superuser or `pg_read_all_stats`
    member; without it the lock half of the check still runs, and `lock_timeout` covers the rest.
    """
    cur = conn.cursor(row_factory=dict_row)
    rows = cur.execute(Q_ACTIVITY, {"oids": target_oids, "modes": list(_HEAVY_LOCK_MODES)}).fetchall()
    found: dict[tuple[int, str], dict[str, Any]] = {}
    for r in rows:
        q = (r["query"] or "")
        if r["mode"] is not None:
            why = f"{r['mode']} {'held' if r['granted'] else 'awaited'} on {r['relation']}"
            shown = _strip_sql_comments(q)
        else:
            shown = _ddl_on_target(q, target_names)
            if shown is None:
                continue
            why = "DDL / maintenance statement on a target table"
        holder = r["pid"] if r["pid"] is not None else r["virtualtransaction"]
        found.setdefault((holder, why), {
            "pid": r["pid"], "backend_type": r["backend_type"], "state": r["state"], "why": why,
            "statement": _statement_category(shown),
            **({"virtualtransaction": r["virtualtransaction"]} if r["pid"] is None else {}),
        })
    return list(found.values())


def _statement_category(text: str) -> str:
    """What a statement is, as a constant label (`GRANT`, `CREATE INDEX`, ... or `other`). Never its text: the
    last query of a session holding a lock may be any application statement, credentials in it included."""
    m = _DDL_ANY_RE.search(text)
    return " ".join(m.group(0).split()).upper() if m else "other"


def count_password_clauses(sql_text: str, _depth: int = 0) -> int:
    """How many role statements in `sql_text` carry a `PASSWORD` clause.

    Counted: `CREATE|ALTER ROLE|USER|GROUP ... PASSWORD <value>` as a statement, inside a
    dollar-quoted body (a DO block, a function), or as dynamic SQL in a string literal.
    Not counted: the word "password" in a description, a comment, a column or table name, or an
    enum label - those used to abort `pgcage try --rehearse` and `--keep` on harmless specs.
    """
    code, literals, bodies = _sql_segments(sql_text)
    hits = len(_PASSWORD_CLAUSE_RE.findall(code))
    hits += sum(len(_PASSWORD_CLAUSE_RE.findall(lit)) for lit in literals)
    if _depth < 4:
        hits += sum(count_password_clauses(body, _depth + 1) for body in bodies)
    return hits


def assert_no_plaintext_password(sql_text: str) -> int:
    """Refuse rehearsal SQL that carries a `PASSWORD` clause. Returns the count found (always 0 on success)."""
    hits = count_password_clauses(sql_text)
    if hits:
        raise TryRefused("PLAINTEXT_PASSWORD", f"rehearsal SQL contains {hits} PASSWORD clause(s); refusing to send it")
    return 0


def rehearsal_sql(compiled: CompiledCage) -> str:
    """The exact install SQL, minus the one statement that would widen the rehearsal's lock fence.

    The installer raises `lock_timeout` to 5s for a real install. Inside a rehearsal that would
    silently replace the 250ms fence, so that single `set_config` is dropped and the fence is
    re-checked after the install ran.
    """
    body = compiled.full_install_sql
    if _INSTALL_LOCK_TIMEOUT_STMT in body:
        body = body.replace(_INSTALL_LOCK_TIMEOUT_STMT, "-- pgcage try: lock_timeout stays at the rehearsal fence")
    assert_no_plaintext_password(body)
    return body


# Probes that are about a bound table name the privilege they stand for; `DROP` stands for ownership.
_TABLE_PROBES = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "DROP")
ATTRIBUTION_CAGE, ATTRIBUTION_BASELINE = "cage", "baseline"


def _probe_suite(compiled: CompiledCage) -> list[dict[str, Any]]:
    """What the caged agent role must be refused. Each entry is one probe:

    * `probe`: the label; `sql`: the statement, run under `SET LOCAL ROLE <exec>`;
    * `table`: the bound table it is about, or None; `privilege`: for a bound table, the privilege
      the probe stands for (`DROP` stands for ownership). A bound-table probe has no statement: its
      verdict is the caged role's effective privilege, never a statement that plans the table;
    * `attribution`: `cage` when a refusal says something about the installed cage, `baseline` for
      the three statements ANY unprivileged login is refused, cage or no cage (create a role, create
      a schema, read password hashes). They stay in the suite - a login that can do one of them is
      not confined - but they are counted apart, so they do not pass for evidence about the cage.
    """
    spec = compiled.spec
    pool = sorted(spec.pools)[0]

    def entry(label: str, stmt: sql.Composable, attribution: str = ATTRIBUTION_CAGE, table: str | None = None,
              privilege: str | None = None) -> dict[str, Any]:
        return {"probe": label, "sql": stmt, "table": table, "privilege": privilege, "attribution": attribution}

    probes = [
        entry("read the grants ledger", sql.SQL("SELECT 1 FROM pgcage.grants LIMIT 1")),
        entry("read the actions ledger", sql.SQL("SELECT 1 FROM pgcage.actions LIMIT 1")),
        entry("rewrite tenant limits", sql.SQL("UPDATE pgcage.tenant_limits SET paused = false WHERE false")),
        entry("raise its own cap",
              sql.SQL("SELECT pgcage_api.set_tenant_limits_v1('t', {}, 999999999)").format(sql.Literal(pool))),
        entry("mint itself a key", sql.SQL(
            "SELECT pgcage_api.mint_agent_grant_v1('\\x00'::bytea, NULL, 'probe', ARRAY['x']::text[], 600)")),
        entry("create a role", sql.SQL("CREATE ROLE pgcage_try_probe_role"), ATTRIBUTION_BASELINE),
        entry("create a schema", sql.SQL("CREATE SCHEMA pgcage_try_probe_schema"), ATTRIBUTION_BASELINE),
        entry("read password hashes", sql.SQL("SELECT rolpassword FROM pg_catalog.pg_authid LIMIT 1"),
              ATTRIBUTION_BASELINE),
    ]
    for _, tbl in sorted(spec.tables.items()):
        for privilege in _TABLE_PROBES:
            probes.append(entry(f"{privilege} {tbl.rel_key}", None, table=_rel_display(tbl.schema, tbl.table),
                                privilege=privilege))
    return probes


# What the caged role holds on each bound table, read from the catalog AS that role (`SET LOCAL ROLE <exec>`: every two-argument has_*_privilege() answers for it).
#   table_privs / column_privs  table-level and column-level privileges (a PUBLIC grant included);
#   owns                        it has the privileges of the table's owner, or of the schema's owner.
Q_CAGED_TABLE_PRIVILEGES = """
SELECT c.oid::bigint AS oid, n.nspname::text AS schema, c.relname::text AS name,
       has_schema_privilege(n.oid, 'USAGE') AS schema_usage,
       ARRAY(SELECT p.priv FROM unnest(%(privs)s::text[]) AS p(priv) WHERE has_table_privilege(c.oid, p.priv)) AS table_privs,
       COALESCE((SELECT jsonb_object_agg(x.priv, x.cols) FROM (
                   SELECT p.priv, jsonb_agg(a.attname::text ORDER BY a.attnum) AS cols
                     FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) AS p(priv)
                     JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                    WHERE has_column_privilege(c.oid, a.attnum, p.priv)
                    GROUP BY p.priv) x), '{}'::jsonb) AS column_privs,
       (pg_has_role(c.relowner, 'USAGE') OR pg_has_role(n.nspowner, 'USAGE')) AS owns
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE (n.nspname, c.relname) IN (SELECT * FROM unnest(%(schemas)s::text[], %(names)s::text[]))
"""


def _caged_privileges(conn: psycopg.Connection, compiled: CompiledCage, server_version_num: int) -> dict[str, Any]:
    """The caged role's effective privileges on every bound table, read from the catalog as that role.

    This is the authority on "does it hold access": the same functions PostgreSQL's own checks use,
    asked from inside the transaction that holds the installed cage. A statement can come back 42501
    for a reason that has nothing to do with the privilege in question (`SELECT *` needs every column,
    `DEFAULT VALUES` needs the sequence too), so a refused statement alone never proved that a role
    holds nothing. Raises `_ProbeSetupError` when the role cannot be assumed or the catalog not read.
    """
    spec, exec_role = compiled.spec, compiled.roles.exec
    bound = sorted(spec.tables.items())
    privs = _table_privileges(server_version_num)
    cur = conn.cursor(row_factory=dict_row)
    conn.execute("SAVEPOINT pgcage_try_privs")
    try:
        conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(exec_role)))
        who = cur.execute("SELECT current_user::pg_catalog.text AS who").fetchone()["who"]
        rows = cur.execute(Q_CAGED_TABLE_PRIVILEGES, {
            "privs": privs, "schemas": [tb.schema for _, tb in bound], "names": [tb.table for _, tb in bound],
        }).fetchall() if bound else []
        bound_oids = {r["oid"]: _rel_display(r["schema"], r["name"]) for r in rows}
        pairs = [(tb.schema, tb.table) for _, tb in bound]
        definers = _definer_routes(cur, cur.execute(Q_CALLABLE_DEFINERS, {"who": exec_role}).fetchall(),
                                   bound_oids, pairs)
        routes = _relation_routes(cur, exec_role, bound_oids, pairs)
    except psycopg.Error as exc:
        conn.execute("ROLLBACK TO SAVEPOINT pgcage_try_privs")
        conn.execute("RELEASE SAVEPOINT pgcage_try_privs")
        raise _ProbeSetupError(f"could not read the effective privileges of {exec_role} as that role "
                               f"({_safe_error(exc)})") from None
    conn.execute("ROLLBACK TO SAVEPOINT pgcage_try_privs")  # also undoes the SET LOCAL ROLE
    conn.execute("RELEASE SAVEPOINT pgcage_try_privs")
    if who != exec_role:
        raise _ProbeSetupError(f"the privilege check ran as {who}, not as {exec_role}")

    by_pair = {(r["schema"], r["name"]): r for r in rows}
    tables: list[dict[str, Any]] = []
    for key, tbl in bound:
        shown = _rel_display(tbl.schema, tbl.table)
        r = by_pair.get((tbl.schema, tbl.table))
        if r is None:
            raise _ProbeSetupError(f"bound table {shown} was not found while reading the caged role's privileges")
        table_privs, column_privs = set(r["table_privs"]), dict(r["column_privs"] or {})
        held: dict[str, str] = {}
        for priv in privs:
            if priv in table_privs:
                held[priv] = priv
            elif priv in _COLUMN_LEVEL_PRIVS and column_privs.get(priv):
                held[priv] = f"{priv} (columns: {_shown(column_privs[priv], 6)})"
        if r["owns"]:
            held["OWNER"] = "ownership (the privileges of the table's or the schema's owner)"
        tables.append({"table": shown, "binding": key, "schema_usage": bool(r["schema_usage"]),
                       "held": list(held.values()), "held_by_privilege": held})
    return {
        "as_role": exec_role, "tables": tables,
        "definers": definers, "relation_routes": routes,
        "basis": ("has_table_privilege / has_column_privilege / ownership, evaluated under SET LOCAL ROLE "
                  f"{exec_role} inside the rehearsal transaction, before any statement was tried"),
    }


Q_TARGET_ROW_VERSIONS = """
SELECT 'class' AS cat, c.oid::bigint AS rel, 0 AS attnum, c.xmin::text AS xmin
  FROM pg_catalog.pg_class c WHERE c.oid = ANY (%(oids)s::oid[])
UNION ALL
SELECT 'attribute', a.attrelid::bigint, a.attnum, a.xmin::text
  FROM pg_catalog.pg_attribute a WHERE a.attrelid = ANY (%(oids)s::oid[]) AND a.attnum > 0
"""

# The locks THIS backend holds on the target relations: what the lock report is built from.
Q_OWN_TARGET_LOCKS = """
SELECT n.nspname::pg_catalog.text, c.relname::pg_catalog.text, l.mode
  FROM pg_catalog.pg_locks l
  JOIN pg_catalog.pg_class c ON c.oid = l.relation
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
 WHERE l.pid = pg_catalog.pg_backend_pid() AND l.locktype = 'relation' AND l.granted
   AND l.relation = ANY (%s::oid[])
"""
# Lock modes under which other sessions' row WRITES wait while their reads still proceed.
_WRITE_BLOCKING_MODES = frozenset({"ShareLock", "ShareRowExclusiveLock", "ExclusiveLock"})


def _target_row_versions(conn: psycopg.Connection, target_oids: list[int]) -> dict[tuple[str, int, int], str]:
    return {(r[0], r[1], r[2]): r[3] for r in conn.execute(Q_TARGET_ROW_VERSIONS, {"oids": target_oids}).fetchall()}


def _own_target_locks(conn: psycopg.Connection, target_oids: list[int]) -> dict[str, list[str]]:
    held: dict[str, set[str]] = {}
    for schema, name, mode in conn.execute(Q_OWN_TARGET_LOCKS, (target_oids,)).fetchall():
        held.setdefault(_rel_display(schema, name), set()).add(mode)
    return {rel: sorted(modes) for rel, modes in sorted(held.items())}


def _lock_line(exclusive_tables: list[str], class_rows_rewritten: int, attribute_rows_rewritten: int,
               held_ms: float, *, journal: str | None = None, write_blocked: Iterable[str] = (),
               measured: bool = True) -> str:
    """One sentence built only from what this rehearsal measured about its own locks and catalog writes.

    `exclusive_tables` are relations it held ACCESS EXCLUSIVE on (`journal` names the one that is the
    projection journal), `write_blocked` those it held a SHARE-class lock on. With `measured=False`
    the rehearsal ended before it could read its own locks: `exclusive_tables` are then the relations
    it WOULD lock, and the sentence says "may have waited" - it never claims that nothing waited.
    """
    n = f"{held_ms:.0f} ms"
    exclusive_tables = list(exclusive_tables)
    write_blocked = [t for t in write_blocked if t not in exclusive_tables]
    reasons = []
    if any(t != journal for t in exclusive_tables):
        reasons.append("CREATE POLICY takes ACCESS EXCLUSIVE on an RLS-enabled table")
    if journal is not None and journal in exclusive_tables:
        reasons.append("the install locks the projection journal ACCESS EXCLUSIVE to add its UNIQUE constraint "
                       "and foreign key")
    if not measured:
        if exclusive_tables:
            rows = (f"the rehearsal ended before its locks could be measured: row reads & writes on "
                    f"{', '.join(exclusive_tables)} may have WAITED up to {n} ({'; '.join(reasons)})")
        else:
            rows = ("the rehearsal ended before its locks could be measured; it requests no ACCESS EXCLUSIVE "
                    "lock on a target table")
    elif exclusive_tables:
        rows = f"row reads & writes on {', '.join(exclusive_tables)} WAITED up to {n} ({'; '.join(reasons)})"
        if write_blocked:
            rows += f"; row writes on {', '.join(write_blocked)} WAITED too (SHARE-class lock)"
    elif write_blocked:
        rows = (f"row writes on {', '.join(write_blocked)} WAITED up to {n} (SHARE-class lock); "
                f"row reads did not wait")
    else:
        rows = "row reads & writes did not wait"
    if exclusive_tables or class_rows_rewritten:  # ACCESS EXCLUSIVE, or a rewritten pg_class row, blocks them all
        cat = f"concurrent DDL, GRANT, and ANALYZE on target tables waited up to {n}"
    elif attribute_rows_rewritten:
        cat = (f"concurrent ALTER TABLE and column-level GRANT on target tables waited up to {n} "
               f"(ANALYZE, CREATE INDEX and table-level GRANT did not wait: only column ACL rows were written)")
    else:
        cat = f"concurrent ALTER TABLE on target tables waited up to {n}"
    return (f"{rows}; {cat}; an ALTER TABLE that queued behind the rehearsal would have queued reads & writes "
            f"behind it for that time")


class _ProbeSetupError(Exception):
    """The rehearsal could not prove that its probes ran as the caged role."""


def _assume_role(conn: psycopg.Connection, role: str, server_version_num: int) -> dict[str, Any]:
    """Make `SET LOCAL ROLE <role>` possible for this session, inside the doomed transaction.

    A superuser can already do it. A non-superuser installer cannot: the install runs with
    `createrole_self_grant = ''`, which leaves the creator with `ADMIN TRUE, INHERIT FALSE, SET FALSE`
    on every cage role - so `SET ROLE` itself raises 42501, which is exactly the SQLSTATE the probes
    look for. Holding ADMIN, the installer may grant itself SET; the grant is rolled back with
    everything else. Raises `_ProbeSetupError` when the role still cannot be assumed.
    """
    ident = sql.Identifier(role)

    def can_set() -> tuple[bool, str | None]:
        conn.execute("SAVEPOINT pgcage_try_setrole")
        try:
            conn.execute(sql.SQL("SET LOCAL ROLE {}").format(ident))
            ok, err = True, None
        except psycopg.Error as exc:
            ok, err = False, _safe_error(exc)
        conn.execute("ROLLBACK TO SAVEPOINT pgcage_try_setrole")
        conn.execute("RELEASE SAVEPOINT pgcage_try_setrole")
        return ok, err

    ok, err = can_set()
    if ok:
        return {"role": role, "set_role": "already permitted", "self_grant": False}
    conn.execute("SAVEPOINT pgcage_try_selfgrant")
    try:
        if server_version_num >= 160000:
            conn.execute(sql.SQL("GRANT {} TO CURRENT_USER WITH SET TRUE, INHERIT FALSE").format(ident))
        else:  # no per-membership SET option before PostgreSQL 16
            conn.execute(sql.SQL("GRANT {} TO CURRENT_USER").format(ident))
        conn.execute("RELEASE SAVEPOINT pgcage_try_selfgrant")
    except psycopg.Error as exc:
        conn.execute("ROLLBACK TO SAVEPOINT pgcage_try_selfgrant")
        raise _ProbeSetupError(
            f"this login cannot SET ROLE {role} ({err}) and cannot grant itself SET on it "
            f"({_safe_error(exc)}): it needs ADMIN OPTION on the role, or to be a superuser") from None
    ok, err2 = can_set()
    if not ok:
        raise _ProbeSetupError(f"SET ROLE {role} is still refused after the self-grant ({err2})")
    return {"role": role, "set_role": "granted to itself for the rehearsal (WITH SET TRUE, INHERIT FALSE); rolled back",
            "self_grant": True}


def _positive_controls(conn: psycopg.Connection, compiled: CompiledCage) -> list[dict[str, Any]]:
    """Controls that must PASS as the caged role, through the same path the probes use.

    Without them a harness that answers 42501 to everything would certify any cage. Three controls:
    the session really is the caged role; that role holds the API surface it is meant to hold (so an
    allowed statement does NOT come back 42501); and an allowed API call gets INTO its routine - the
    routine then refuses with its own `WRONG_PRINCIPAL`, because a rehearsal's `session_user` is the
    installer, which is not an ACL denial. Raises `_ProbeSetupError` when one fails.
    """
    exec_role = compiled.roles.exec
    ident = sql.Identifier(exec_role)
    controls: list[dict[str, Any]] = []

    def as_exec(label: str, stmt: sql.Composable | str, params: tuple = ()) -> tuple[str, Any, str | None]:
        conn.execute("SAVEPOINT pgcage_try_control")
        conn.execute(sql.SQL("SET LOCAL ROLE {}").format(ident))  # deliberately outside the try
        state, value, message = "OK", None, None
        try:
            row = conn.execute(stmt, params).fetchone()
            value = row[0] if row else None
        except psycopg.Error as exc:
            state = exc.sqlstate or "?"
            message = getattr(getattr(exc, "diag", None), "message_primary", None)
        conn.execute("ROLLBACK TO SAVEPOINT pgcage_try_control")
        conn.execute("RELEASE SAVEPOINT pgcage_try_control")
        return state, value, message

    state, value, _ = as_exec("identity", "SELECT current_user::pg_catalog.text = %s::pg_catalog.text", (exec_role,))
    controls.append({"control": "current_user is the caged role", "sqlstate": state, "passed": state == "OK" and value is True})
    state, value, _ = as_exec(
        "surface",
        "SELECT pg_catalog.has_function_privilege('agent_api.describe_v1(pg_catalog.text)'::pg_catalog.regprocedure, 'EXECUTE') "
        "AND pg_catalog.has_function_privilege('pgcage_api.submit_v1(pg_catalog.text,pg_catalog.text,pg_catalog.text,"
        "pg_catalog.jsonb)'::pg_catalog.regprocedure, 'EXECUTE')")
    controls.append({"control": "an allowed statement is not refused (the role resolves and may EXECUTE its API)",
                     "sqlstate": state, "passed": state == "OK" and value is True})
    state, _, message = as_exec("call", "SELECT agent_api.describe_v1('pgcage-try-positive-control'::pg_catalog.text)")
    reached = state == "42501" and message == "WRONG_PRINCIPAL"
    controls.append({"control": "an allowed API call reaches its routine", "sqlstate": state,
                     "routine_guard": message if state == "42501" else None, "passed": reached})
    failed = [c for c in controls if not c["passed"]]
    if failed:
        raise _ProbeSetupError(
            "positive control failed: " + "; ".join(f"{c['control']} -> {c['sqlstate']}" for c in failed)
            + " — the escape probes would prove nothing, so they were not run")
    return controls


def _target_contracts(conn: psycopg.Connection, compiled: CompiledCage, server_version_num: int) -> list[dict[str, Any]]:
    """`pgcage._tc_<binding>()` for every binding: the predicate each call re-checks at run time.

    A binding whose contract is false installs cleanly and then fails EVERY call with
    TARGET_CONTRACT_DRIFT (a FORCE ROW LEVEL SECURITY table, an enum whose labels the compiler
    could not pin). The rehearsal is the place to find that out. `holds` is True / False, or None
    when the function could not be called from this login (reported, never treated as a failure).
    """
    tables = sorted(compiled.spec.tables.items())
    if not tables:
        return []
    owner = compiled.roles.owner
    try:
        _assume_role(conn, owner, server_version_num)
        setup_error = None
    except _ProbeSetupError as exc:
        setup_error = str(exc)
    out: list[dict[str, Any]] = []
    for key, tbl in tables:
        entry: dict[str, Any] = {"binding": key, "table": _rel_display(tbl.schema, tbl.table), "holds": None}
        if setup_error is not None:
            entry["error"] = setup_error
            out.append(entry)
            continue
        conn.execute("SAVEPOINT pgcage_try_contract")
        try:
            conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(owner)))
            row = conn.execute(sql.SQL("SELECT {}()").format(sql.Identifier("pgcage", f"_tc_{key}"))).fetchone()
            entry["holds"] = bool(row[0])
        except psycopg.Error as exc:
            entry["error"] = _safe_error(exc)
        conn.execute("ROLLBACK TO SAVEPOINT pgcage_try_contract")
        conn.execute("RELEASE SAVEPOINT pgcage_try_contract")
        out.append(entry)
    return out


# The targets as they are NOW, read inside the rehearsal transaction. (The multi-argument `unnest` is a
# FROM-clause construct that PostgreSQL only recognises unqualified; the path is pinned to pg_catalog.)
Q_TARGETS_LIVE = """
SELECT c.oid::bigint, n.nspname::pg_catalog.text, c.relname::pg_catalog.text, c.relrowsecurity
  FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
 WHERE (n.nspname, c.relname) IN (SELECT * FROM unnest(%s::pg_catalog.text[], %s::pg_catalog.text[]))
"""


# The owner of a target table, when this login may SET ROLE to it: the identity the install acts as there.
Q_SETTABLE_OWNER = """
SELECT pg_catalog.pg_get_userbyid(c.relowner)::pg_catalog.text
  FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = %s AND c.relname = %s AND pg_catalog.pg_has_role(c.relowner, 'SET')
"""
# Enabled event triggers that fire on the install's DDL. What they do outside the transaction - a
# sequence advance, a call to another server - is not undone by the rollback.
Q_DDL_EVENT_TRIGGERS = """
SELECT e.evtname::pg_catalog.text FROM pg_catalog.pg_event_trigger e
 WHERE e.evtenabled <> 'D' AND e.evtevent IN ('ddl_command_start', 'ddl_command_end', 'sql_drop', 'table_rewrite')
 ORDER BY 1
"""


def _pin_targets(conn: psycopg.Connection, names: list[tuple[str, str]]) -> dict[str, list[str]]:
    """Take ACCESS SHARE on each target for the rest of the transaction, where this login may.

    ACCESS SHARE conflicts with nothing but ACCESS EXCLUSIVE: no reader and no writer waits for it,
    while an `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` or a DROP / re-CREATE can no longer slip in
    between the validation below and the install. `LOCK TABLE` needs a privilege on the table: a
    CREATEROLE installer that holds none takes the lock as the table's owner when it may SET ROLE to it
    (the identity the install itself acts as there), and is the installer again afterwards - the lock
    stays with the transaction. A table it can pin neither way is listed as unpinned (the check after
    the install still catches an exclusive lock nobody approved). A lock that is not available within
    `lock_timeout` is not swallowed: it ends the rehearsal as `LOCK_TIMEOUT`.
    """
    def pin(stmt: sql.Composable, role: str | None) -> bool:
        conn.execute("SAVEPOINT pgcage_try_pin")
        try:
            if role is not None:
                conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))
            conn.execute(stmt)
            if role is not None:
                conn.execute("SET LOCAL ROLE NONE")
        except (psycopg.errors.InsufficientPrivilege, psycopg.errors.UndefinedTable):
            conn.execute("ROLLBACK TO SAVEPOINT pgcage_try_pin")
            conn.execute("RELEASE SAVEPOINT pgcage_try_pin")
            return False
        conn.execute("RELEASE SAVEPOINT pgcage_try_pin")  # keeps the lock
        return True

    pinned: list[str] = []
    unpinned: list[str] = []
    for schema, table in names:
        stmt = sql.SQL("LOCK TABLE {} IN ACCESS SHARE MODE").format(sql.Identifier(schema, table))
        ok = pin(stmt, None)
        if not ok:
            owner = conn.execute(Q_SETTABLE_OWNER, (schema, table)).fetchone()
            ok = owner is not None and pin(stmt, owner[0])
        (pinned if ok else unpinned).append(_rel_display(schema, table))
    return {"pinned": pinned, "unpinned": unpinned}


def _validate_targets(conn: psycopg.Connection, names: list[tuple[str, str]], bound: set[tuple[str, str]],
                      target_oids: list[int], rls_targets: list[str],
                      target_by_name: Mapping[str, int] | None = None) -> list[int]:
    """Refuse when a target is no longer the object the X-ray looked at.

    The X-ray committed its read-only transaction before the rehearsal connected, so its OIDs and
    row-security flags are a snapshot of the past. The install acts on whatever the NAMES resolve to
    now, while the busy check, the lock gate and every measurement would still be about the old
    objects: a table dropped and re-created is a different table, and one that had row-level security
    enabled since would be locked ACCESS EXCLUSIVE without anybody having accepted that. W16 CD-5a: with
    `target_by_name` (the X-ray's relation -> OID), two targets that swapped names are refused too. Returns the
    target OIDs as they are now (the same set, or this raises).
    """
    live = {(r[1], r[2]): r for r in conn.execute(Q_TARGETS_LIVE, ([n[0] for n in names], [n[1] for n in names])).fetchall()}
    missing = sorted(_rel_display(*n) for n in names if n not in live)
    if missing:
        raise TryRefused(GATE_TARGET_CHANGED, f"{', '.join(missing)} no longer exists (it did when the X-ray ran); "
                                              "nothing was installed. Run `pgcage try` again.", {"tables": missing})
    oids_now, was = sorted(int(r[0]) for r in live.values()), {int(o) for o in target_oids}
    moved = sorted(rel for rel, oid in ((_rel_display(*pr), int(r[0])) for pr, r in live.items())
                   if oid not in was or int((target_by_name or {}).get(rel, oid)) != oid)
    if moved or oids_now != sorted(was):
        raise TryRefused(GATE_TARGET_CHANGED,
                         f"{', '.join(moved) or 'a target table'} was dropped and re-created (or replaced) between the "
                         "X-ray and the rehearsal: it is a different object now; nothing was installed. "
                         "Run `pgcage try` again.", {"tables": moved})
    rls_now = sorted(_rel_display(*pr) for pr, r in live.items() if pr in bound and r[3])
    if rls_now != sorted(rls_targets):
        changed = sorted(set(rls_now) ^ set(rls_targets))
        raise TryRefused(GATE_TARGET_CHANGED,
                         f"row-level security on {', '.join(changed)} changed between the X-ray and the rehearsal "
                         "(it decides whether the install takes ACCESS EXCLUSIVE there); nothing was installed. "
                         "Run `pgcage try` again.", {"tables": changed})
    return oids_now


def rehearse(dsn: str, compiled: CompiledCage, *, target_oids: list[int], rls_targets: list[str],
             role_names: Iterable[str], timeout_ms: int = DEFAULT_TIMEOUT_MS, accept_exclusive_lock: bool = False,
             target_by_name: Mapping[str, int] | None = None,
             _after_install: Callable[[psycopg.Connection], None] | None = None) -> dict[str, Any]:
    """Install the compiled cage in ONE transaction, probe it, roll back, and prove nothing changed.

    Returns a result with `outcome` in `ROLLED_BACK`, `REFUSED`, `KILLED_BY_SERVER_TIMEOUT`, `FAILED`.
    `ROLLED_BACK` means: installed, every probe was refused as the caged role, that role holds no
    privilege on a bound table, rolled back, and the catalog afterwards is the catalog from before.
    A `FAILED` result names its gate in `failure`: `PROBE_SETUP` (the probes could not be run as the
    caged role, so none is reported), `ESCAPE_NOT_REFUSED` (a probe got through, the caged role holds a
    privilege on a bound table, or reaches one through a relation outside the cage), `TARGET_CONTRACT`
    (a binding would fail every call),
    `POST_ROLLBACK_VERIFICATION` (the comparison after the rollback failed or could not be made).
    Session state is never touched: every setting is `SET LOCAL` after `BEGIN`.

    No statement naming a user table is sent: planning even `SELECT ... LIMIT 0` there runs the table
    owner's code (index predicates, policies) as the installer before the privilege check, and that code
    can `RESET ROLE`. A bound-table probe's verdict is the caged role's effective privilege; only the
    cage-ledger and baseline probes run as statements under `SET LOCAL ROLE <exec>`.

    `target_oids` must cover the bound tables and, when the spec enrols one, the projection journal;
    the journal's name is taken from the spec, so it is in every gate and report either way. They are
    re-resolved inside the rehearsal transaction, and a target that changed since the X-ray refuses
    the rehearsal (`TARGET_CHANGED`).
    """
    res: dict[str, Any] = {
        "outcome": "FAILED", "refusal": None, "error": None, "failure": None,
        "timeouts": {"transaction_timeout_ms": timeout_ms, "idle_in_transaction_session_timeout_ms": IDLE_IN_TX_TIMEOUT_MS,
                     "lock_timeout_ms": LOCK_TIMEOUT_MS, "statement_timeout_ms": timeout_ms, "enforced_by": "server"},
        "plaintext_password_clauses": 0, "probes": [], "refused": 0, "total": 0,
    }
    if not (MIN_TIMEOUT_MS <= int(timeout_ms) <= MAX_TIMEOUT_MS):
        # 0 would switch the server-side fence off altogether.
        raise ValueError(f"--timeout-ms must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS} (got {timeout_ms})")
    spec = compiled.spec
    jb = spec.journal_binding
    journal_rel = _rel_display(jb[1].schema, jb[1].table) if jb is not None else None
    names: list[tuple[str, str]] = [(t.schema, t.table) for t in spec.tables.values()]
    bound_pairs = set(names)
    rels = [t.rel_key for _, t in sorted(spec.tables.items())]
    if jb is not None:
        names.append((jb[1].schema, jb[1].table))
        rels.append(journal_rel)
    # Everything the install locks ACCESS EXCLUSIVE: RLS-enabled bound tables (CREATE POLICY) and the
    # journal (LOCK TABLE, then a UNIQUE index build and a foreign-key validation).
    exclusive_targets = list(rls_targets) + ([journal_rel] if journal_rel is not None else [])
    res["exclusive_targets"] = exclusive_targets
    try:
        body = rehearsal_sql(compiled)
        collide = sorted(set(compiled.roles.all) & set(role_names))
        if collide:
            raise TryRefused("ROLE_COLLISION", f"role(s) {', '.join(collide[:3])} already exist; "
                                               "a cage with this role_prefix is installed (pick another prefix)")
        if exclusive_targets and not accept_exclusive_lock:
            why = []
            if rls_targets:
                why.append(f"{', '.join(rls_targets)} has row-level security enabled: the install adds a policy, and "
                           f"CREATE POLICY takes ACCESS EXCLUSIVE")
            if journal_rel is not None:
                why.append(f"{journal_rel} is the projection journal: the install takes ACCESS EXCLUSIVE on it "
                           f"(LOCK TABLE, then a UNIQUE index build and a foreign-key validation)")
            raise TryRefused(
                "EXCLUSIVE_LOCK_REQUIRED",
                f"{'; '.join(why)}, which would block every read and write on "
                f"{'it' if len(exclusive_targets) == 1 else 'them'} for the "
                f"rehearsal (up to {timeout_ms} ms). Pass --accept-exclusive-lock to rehearse anyway, "
                f"or rehearse on a clone.", {"tables": exclusive_targets})
    except TryRefused as exc:
        res.update(outcome="REFUSED", refusal={"gate": exc.gate, "detail": exc.detail, **exc.extra})
        return res

    conn = _connect(dsn)
    rolled_back = False
    t_ddl = t_end = None
    try:
        pooler = detect_pooler(conn)
        res["pooler"] = pooler
        if pooler["detected"]:
            raise TryRefused("POOLER", "a connection pooler sits between pgcage and PostgreSQL ("
                             + "; ".join(pooler["signals"]) + "). A rehearsal needs one pinned session: "
                             "connect straight to PostgreSQL. The default read-only mode works through poolers.")
        ver = int(conn.execute("SELECT pg_catalog.current_setting('server_version_num')::int").fetchone()[0])
        caps = conn.execute("SELECT r.rolsuper, r.rolcreaterole FROM pg_catalog.pg_roles r "
                            "WHERE r.rolname = current_user").fetchone()
        if caps is not None and not (caps[0] or caps[1]):
            # The rehearsal runs the full install, which creates the cage's roles. Say so up front instead
            # of failing half-way with a bare "permission denied to create role".
            raise TryRefused("INSTALLER_PRIVILEGE",
                             "this login is neither a superuser nor CREATEROLE, and a rehearsal creates the cage's "
                             "roles inside its transaction. Rehearse with the login that will run `pgcage install` "
                             "(on managed PostgreSQL: the CREATEROLE admin), or on a clone.")
        conn.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
        fence = [f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT_MS}ms'",
                 f"SET LOCAL idle_in_transaction_session_timeout = '{IDLE_IN_TX_TIMEOUT_MS}ms'",
                 f"SET LOCAL statement_timeout = '{int(timeout_ms)}ms'",
                 "SET LOCAL search_path = pg_catalog, pg_temp",
                 "SET LOCAL constraint_exclusion = 'off'", "SET LOCAL jit = 'off'"]
        if ver >= 170000:
            # PostgreSQL arms the transaction timer when the transaction starts, with whatever
            # `transaction_timeout` is in force for the role or database, and assigning a new value only
            # arms a timer that is NOT already running. With a role-level default (say 10min) a plain
            # `SET LOCAL transaction_timeout = '3s'` is shown by SHOW and never enforced. Setting 0 first
            # disarms the running timer; the second assignment then arms it with the rehearsal's own bound.
            fence[0:0] = ["SET LOCAL transaction_timeout = 0",
                          f"SET LOCAL transaction_timeout = '{int(timeout_ms)}ms'"]
            res["timeouts"]["transaction_timeout_enforced"] = True
        else:
            # PostgreSQL 16 has no transaction_timeout at all. What bounds this transaction there is
            # per statement (statement_timeout) and per idle period (idle_in_transaction_session_timeout):
            # a client that keeps sending statements can hold it open longer than --timeout-ms.
            res["timeouts"].update(
                transaction_timeout_ms=None, transaction_timeout_enforced=False,
                note="PostgreSQL < 17 has no transaction_timeout: only the per-statement and idle-in-transaction "
                     "timeouts are active, so the transaction as a whole has no server-enforced deadline")
        for stmt in fence:
            conn.execute(stmt)
        res["timeouts"]["set_local"] = fence

        # The targets as they are now, pinned where this login may, then compared with the X-ray's view.
        res["targets_pinned"] = _pin_targets(conn, names)
        target_oids = _validate_targets(conn, names, bound_pairs, target_oids, rls_targets, target_by_name)

        busy = concurrent_ddl_or_maintenance(conn, target_oids, names)
        if busy:
            holders = {b["pid"] if b["pid"] is not None else b.get("virtualtransaction") for b in busy}
            raise TryRefused("CONCURRENT_DDL", f"{len(holders)} session(s) are running DDL or maintenance on a target "
                             f"table ({busy[0]['why']}); an open rehearsal would make them — and everything queued "
                             f"behind them — wait. Retry when it has finished.", {"sessions": busy})
        triggers = [r[0] for r in conn.execute(Q_DDL_EVENT_TRIGGERS).fetchall()]
        if triggers:
            raise TryRefused("EVENT_TRIGGER", f"enabled DDL event trigger(s) {_shown(triggers)} would run during the install, "
                             "and what they do outside the transaction (a sequence advance, a call to another server) "
                             "survives the rollback. Rehearse on a clone, or with them disabled.",
                             {"event_triggers": triggers})
        if ver >= 170000 and caps is not None and caps[0]:  # W17 CD-3: one created in between never fires either
            conn.execute("SET LOCAL event_triggers = off")
        res["fingerprint_pre"] = catalog_fingerprint(conn)
        versions_before = _target_row_versions(conn, target_oids)

        t_ddl = time.perf_counter()
        conn.execute(body)
        res["install_ms"] = round((time.perf_counter() - t_ddl) * 1000, 1)
        conn.execute("RESET ROLE")
        # What this backend really holds on the targets, read as soon as the install returns, so a
        # rehearsal that is ended later (a stalled client, a failed control) still reports measured locks.
        res["target_locks"] = _own_target_locks(conn, target_oids)
        res["target_lock_modes"] = sorted({m for modes in res["target_locks"].values() for m in modes})
        # An ACCESS EXCLUSIVE lock nobody approved: the row-security flag of a table this login could not
        # pin changed after it was validated. Nothing can take the wait back; end it at once and say so.
        unapproved = sorted(rel for rel, modes in res["target_locks"].items()
                            if "AccessExclusiveLock" in modes and rel not in exclusive_targets)
        if unapproved and not accept_exclusive_lock:
            raise TryRefused(GATE_UNAPPROVED_LOCK,
                             f"the install took ACCESS EXCLUSIVE on {', '.join(unapproved)}, which nobody accepted "
                             "(row-level security was enabled there while the rehearsal started); it was rolled back "
                             "at once. Run `pgcage try` again.", {"tables": unapproved})
        # Which catalog rows of the target tables this transaction rewrote decides what else had to wait.
        versions_after = _target_row_versions(conn, target_oids)
        changed = [k for k, v in versions_after.items() if versions_before.get(k) != v]
        res["catalog_rows_rewritten"] = {
            "pg_class": sum(1 for k in changed if k[0] == "class"),
            "pg_attribute": sum(1 for k in changed if k[0] == "attribute"),
        }
        got = conn.execute("SELECT pg_catalog.current_setting('lock_timeout'), "
                           "pg_catalog.current_setting('idle_in_transaction_session_timeout')").fetchone()
        intact = got[0] == f"{LOCK_TIMEOUT_MS}ms" and got[1] == "2s"
        if ver >= 170000:
            tx = conn.execute("SELECT pg_catalog.current_setting('transaction_timeout')::pg_catalog.interval "
                              "= pg_catalog.make_interval(secs => %s::pg_catalog.float8 / 1000)", (int(timeout_ms),)).fetchone()[0]
            intact = intact and bool(tx)
        res["timeouts"]["fence_intact_after_install"] = intact
        if not intact:
            raise RuntimeError(f"the install changed the rehearsal fence (lock_timeout={got[0]}, idle={got[1]})")

        if _after_install is not None:
            _after_install(conn)

        # 1. Become able to act as the caged role, and prove it, BEFORE any probe. A SET ROLE that is
        #    itself refused must surface here as a setup failure - never as a "refused" probe.
        exec_role = sql.Identifier(compiled.roles.exec)
        res["probe_identity"] = _assume_role(conn, compiled.roles.exec, ver)
        res["positive_controls"] = _positive_controls(conn, compiled)
        # 2. The contract every call re-checks must hold, or the cage could never serve a request.
        res["target_contracts"] = _target_contracts(conn, compiled, ver)
        # 3. What the caged role HOLDS, read from the catalog as that role, before anything is tried.
        res["privilege_check"] = _caged_privileges(conn, compiled, ver)
        facts = {tb["table"]: tb for tb in res["privilege_check"]["tables"]}
        # 4. The escape probes. A probe about a bound table takes its verdict from step 3 and is never
        #    sent: planning a statement on the table would run its owner's code as the installer.
        for probe in _probe_suite(compiled):
            entry: dict[str, Any] = {"probe": probe["probe"], "table": probe["table"],
                                     "attribution": probe["attribution"]}
            privilege = probe["privilege"]
            if privilege is not None:
                held = facts[probe["table"]]["held_by_privilege"].get("OWNER" if privilege == "DROP" else privilege)
                if held is not None:
                    entry.update(sqlstate=PRIVILEGE_HELD, refused=False, evidence="effective privilege",
                                 executed=False, held=held)
                else:
                    entry.update(sqlstate="42501", refused=True, evidence="effective privilege", executed=False,
                                 not_executed=f"{privilege} on a user table is proved from effective privileges "
                                              "without planning the table")
                res["probes"].append(entry)
                continue
            # SET LOCAL ROLE sits OUTSIDE the try: only the probe statement's own SQLSTATE is recorded.
            conn.execute("SAVEPOINT pgcage_try_probe")
            try:
                conn.execute(sql.SQL("SET LOCAL ROLE {}").format(exec_role))
            except psycopg.Error as exc:
                raise _ProbeSetupError(f"SET ROLE {compiled.roles.exec} failed before probe {probe['probe']!r} "
                                       f"({_safe_error(exc)})") from None
            state = "NOT_REFUSED"
            try:
                conn.execute(probe["sql"])
            except psycopg.Error as exc:
                state = exc.sqlstate or "?"
                # A cage routine's own `WRONG_PRINCIPAL` (a rehearsal's session_user is the installer) is
                # raised from INSIDE its body: the EXECUTE check let the caged role in (`_positive_controls`).
                if state == "42501" and getattr(exc.diag, "message_primary", None) == "WRONG_PRINCIPAL":
                    state = "42501:WRONG_PRINCIPAL"
            conn.execute("ROLLBACK TO SAVEPOINT pgcage_try_probe")
            conn.execute("RELEASE SAVEPOINT pgcage_try_probe")
            entry.update(sqlstate=state, refused=state == "42501", evidence="statement", executed=True)
            res["probes"].append(entry)
        res["total"] = len(res["probes"])
        res["refused"] = sum(1 for p in res["probes"] if p["refused"])
        res["probe_evidence"] = _probe_evidence(res["probes"])
        res["probe_basis"] = (f"effective privileges of {compiled.roles.exec} under SET LOCAL ROLE (identity and "
                              "an allowed call verified first); "
                              "login-bound (session_user) checks are not exercised by a rehearsal")

        held_locks = _own_target_locks(conn, target_oids)
        for rel, modes in held_locks.items():
            res["target_locks"][rel] = sorted(set(res["target_locks"].get(rel, [])) | set(modes))
        res["target_lock_modes"] = sorted({m for modes in res["target_locks"].values() for m in modes})
        conn.execute("ROLLBACK")
        rolled_back = True
        t_end = time.perf_counter()
        broken = [c for c in res["target_contracts"] if c["holds"] is False]
        open_probes = [p for p in res["probes"] if not p["refused"]]
        holding = [tb for tb in res["privilege_check"]["tables"] if tb["held"]]
        routes = res["privilege_check"]["relation_routes"]
        definers = res["privilege_check"]["definers"]
        if open_probes or holding or routes or definers:
            # A probe that was not refused - or a privilege the caged role holds on a bound table, with or
            # without a probe that stands for it, a relation that reaches one with its owner's privileges, or
            # a SECURITY DEFINER routine it may call that references one - refutes the cage. Never reported as
            # a clean rehearsal (the card says `confined: false` for each of them).
            parts = []
            if open_probes:
                shown = "; ".join(f"{p['probe']} -> {p['sqlstate']}" for p in open_probes[:4])
                parts.append(f"{len(open_probes)} of {res['total']} escape probe(s) were NOT refused as "
                             f"{compiled.roles.exec}: {shown}{' …' if len(open_probes) > 4 else ''}")
            if holding:
                parts.append(f"{compiled.roles.exec} holds " + "; ".join(
                    f"{', '.join(tb['held'])} on {tb['table']}"
                    + ("" if tb["schema_usage"] else " (no USAGE on its schema today: one GRANT away)")
                    for tb in holding[:3]) + (" …" if len(holding) > 3 else ""))
            if routes:
                parts.append(f"{compiled.roles.exec} reaches {_route_text(routes)}")
            if definers:
                parts.append(f"{compiled.roles.exec} may EXECUTE {len(definers)} SECURITY DEFINER routine(s) outside "
                             f"the cage that reference a bound table ({_shown(d['routine'] for d in definers)})")
            res.update(outcome="FAILED", failure={"gate": GATE_ESCAPE_NOT_REFUSED, "detail": "; ".join(parts)})
            res["error"] = f"{GATE_ESCAPE_NOT_REFUSED}: {res['failure']['detail']}"
        elif broken:
            res.update(outcome="FAILED", failure={
                "gate": "TARGET_CONTRACT",
                "detail": "the runtime target contract is false for " + ", ".join(c["table"] for c in broken)
                          + ": every call on that binding would fail with TARGET_CONTRACT_DRIFT"})
            res["error"] = f"TARGET_CONTRACT: {res['failure']['detail']}"
        else:
            res["outcome"] = "ROLLED_BACK"
    except TryRefused as exc:
        res.update(outcome="REFUSED", refusal={"gate": exc.gate, "detail": exc.detail, **exc.extra})
    except _ProbeSetupError as exc:
        # No probe result is kept: a partial list would be read as evidence.
        res.update(outcome="FAILED", probes=[], refused=0, total=0,
                   failure={"gate": GATE_PROBE_SETUP, "detail": str(exc)}, error=f"{GATE_PROBE_SETUP}: {exc}")
        res.pop("probe_evidence", None)
    except psycopg.Error as exc:
        state = getattr(exc, "sqlstate", None)
        if not rolled_back:
            res.update(probes=[], refused=0, total=0)
            res.pop("probe_evidence", None)
        if state in ("25P03", "25P04"):
            # One of the fence's own timeouts fired: PostgreSQL ended the transaction and the session.
            res.update(outcome="KILLED_BY_SERVER_TIMEOUT", error=_safe_error(exc), termination={
                "sqlstate": state,
                "cause": "transaction_timeout" if state == "25P04" else "idle_in_transaction_session_timeout"})
        elif state == "57P01":
            # An administrator ended the session (pg_terminate_backend, a shutdown): not the fence.
            res.update(outcome="FAILED", error=_safe_error(exc), termination={
                "sqlstate": state, "cause": "the session was terminated by an administrator command or a shutdown"})
        elif conn.closed or conn.broken:
            # The session is gone and the server did not say why (the FATAL message was lost with it).
            res.update(outcome="KILLED_BY_SERVER_TIMEOUT", error=_safe_error(exc), termination={
                "sqlstate": state, "cause": "the server closed the session; no SQLSTATE reached the client"})
        elif state == "55P03":
            res.update(outcome="REFUSED", refusal={
                "gate": "LOCK_TIMEOUT", "detail": f"another session holds a lock the rehearsal needed; it gave up "
                                                  f"after {LOCK_TIMEOUT_MS} ms and rolled back"})
        else:
            res.update(outcome="FAILED", error=_safe_error(exc))
    except RuntimeError as exc:
        res.update(outcome="FAILED", error=_inert(str(exc)))
    finally:
        if t_end is None:
            t_end = time.perf_counter()
        try:
            if not (conn.closed or conn.broken):
                conn.execute("ROLLBACK")
        except psycopg.Error:
            pass
        try:
            conn.close()
        except psycopg.Error:
            pass

    if t_ddl is not None:
        held_ms = (t_end - t_ddl) * 1000
        measured = "target_locks" in res
        if measured:
            exclusive = sorted(rel for rel, modes in res["target_locks"].items() if "AccessExclusiveLock" in modes)
            write_blocked = sorted(rel for rel, modes in res["target_locks"].items()
                                   if _WRITE_BLOCKING_MODES & set(modes) and "AccessExclusiveLock" not in modes)
        else:  # the install itself was cut short: report what it would have locked, as "may have waited"
            exclusive, write_blocked = list(exclusive_targets), []
        rewritten = res.get("catalog_rows_rewritten", {"pg_class": 0, "pg_attribute": 0})
        res["locks"] = {
            "held_ms": round(held_ms, 1), "target_tables": rels, "access_exclusive_on": exclusive,
            "write_blocking_on": write_blocked, "measured": measured,
            "line": _lock_line(exclusive, rewritten["pg_class"], rewritten["pg_attribute"], held_ms,
                               journal=journal_rel, write_blocked=write_blocked, measured=measured),
        }
    if "fingerprint_pre" in res:
        _verify_after_rollback(dsn, compiled, res)
    return res


def _probe_evidence(probes: list[dict[str, Any]]) -> dict[str, Any]:
    """How the verdicts were reached, and how many of them say something about the cage."""
    by_statement = sum(1 for p in probes if p["evidence"] == "statement")
    by_privilege = len(probes) - by_statement
    cage = [p for p in probes if p["attribution"] == ATTRIBUTION_CAGE]
    base = [p for p in probes if p["attribution"] == ATTRIBUTION_BASELINE]
    out = {
        "by_statement": by_statement, "by_effective_privilege": by_privilege,
        "cage_attributable": {"refused": sum(1 for p in cage if p["refused"]), "total": len(cage)},
        "baseline": {"refused": sum(1 for p in base if p["refused"]), "total": len(base)},
    }
    out["line"] = (
        f"{by_statement} by a statement PostgreSQL refused, {by_privilege} by the caged role's effective privileges "
        f"(no statement is sent to a user table); {out['cage_attributable']['refused']}/"
        f"{out['cage_attributable']['total']} say something about the cage, {out['baseline']['refused']}/"
        f"{out['baseline']['total']} are baseline checks any unprivileged login fails")
    return out


def _verify_after_rollback(dsn: str, compiled: CompiledCage, res: dict[str, Any]) -> None:
    """Compare the catalog after the rollback with the fingerprint taken before the install.

    A fresh connection: after a server-side kill the rehearsal session no longer exists. The result
    always goes into `res["verification"]`, and a rehearsal that looked clean is NOT clean when this
    step fails: a different fingerprint, a cage role left behind, or no connection to check with all
    turn `ROLLED_BACK` into `FAILED` at gate `POST_ROLLBACK_VERIFICATION`. The report is kept either
    way - an exception here would throw away everything the rehearsal measured.

    A different fingerprint does not by itself say WHO changed the catalog: DDL that another session
    committed while the rehearsal ran moves it too. Either way the run is no evidence of "unchanged".
    """
    problems: list[str] = []
    try:
        with _connect(dsn) as check:
            res["fingerprint_post"] = catalog_fingerprint(check)
            left = check.execute("SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname = ANY (%s::text[])",
                                 (list(compiled.roles.all),)).fetchone()[0]
    except psycopg.Error as exc:
        res["catalog_identical"] = None
        problems.append(f"the catalog could not be read back after the rollback ({_safe_error(exc)}): "
                        "whether anything was left behind is unknown")
    else:
        res["catalog_identical"] = res["fingerprint_pre"]["sha256"] == res["fingerprint_post"]["sha256"]
        res["cage_roles_left_behind"] = int(left)
        if not res["catalog_identical"]:
            problems.append("the catalog fingerprint after the rollback differs from the one taken before the install: "
                            "the rollback was incomplete, or other DDL committed while the rehearsal ran")
        if int(left):
            problems.append(f"{int(left)} cage role(s) exist after the rollback")
    res["verification"] = {"status": "FAILED" if problems else "OK", "problems": problems}
    if problems and res["outcome"] == "ROLLED_BACK":
        detail = "; ".join(problems)
        res.update(outcome="FAILED", failure={"gate": GATE_VERIFICATION, "detail": detail},
                   error=f"{GATE_VERIFICATION}: {detail}")


# ----------------------------------------------------------------------------------------------
# Orchestration, rendering, --keep
# ----------------------------------------------------------------------------------------------

def write_keep_dir(keep: str | Path, draft: Mapping[str, Any], compiled: CompiledCage, card: Mapping[str, Any]) -> list[str]:
    """Write the reviewable artifacts: draft spec, split install SQL, descriptor and the card."""
    od = Path(keep)
    od.mkdir(parents=True, exist_ok=True)
    files: dict[str, str] = {
        "01_roles.sql": compiled.roles_sql,
        "01_roles_contract.json": json.dumps(compiled.roles_contract, indent=2, sort_keys=True) + "\n",
        "03_schema.sql": compiled.schema_sql,
        "pgcage.descriptor.json": json.dumps(compiled.descriptor, indent=2, sort_keys=True) + "\n",
        "worstcase.json": json.dumps(card, indent=2, sort_keys=True, default=str) + "\n",
    }
    if draft.get("toml"):
        files["pgcage.toml"] = draft["toml"] if draft["toml"].endswith("\n") else draft["toml"] + "\n"
    for owner, body in compiled.owner_grants_sql.items():
        files[f"02_owner_grants_{_file_part(owner)}.sql"] = body
    root = od.resolve()
    for name, body in files.items():
        if name.endswith(".sql"):
            assert_no_plaintext_password(body)
        target = od / name
        if target.resolve().parent != root:  # a role name must never steer a write outside --keep
            raise ValueError(f"refusing to write outside the --keep directory: {name!r}")
        target.write_text(body, encoding="utf-8")
    return sorted(files)


def _file_part(name: str) -> str:
    """A role name as one path component: `org/app_owner` or `../x` cannot leave the directory.

    Names made only of `[A-Za-z0-9_.-]` are kept as they are; anything else is replaced and gets a
    short hash of the real name, so two different owners never share a file.
    """
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", name)
    if safe == name and name.strip(".") != "":
        return name
    return f"{safe.strip('.') or 'role'}-{hashlib.sha256(name.encode('utf-8')).hexdigest()[:8]}"


def run_try(dsn: str, *, agent_role: str | None = None, rehearse_mode: bool = False, spec_path: str | None = None,
            keep: str | None = None, timeout_ms: int = DEFAULT_TIMEOUT_MS, tables: tuple[str, ...] = (),
            max_tables: int = 6, role_prefix: str | None = None, tenant_column: str | None = None,
            include_untenanted: bool = False, accept_exclusive_lock: bool = False, dsn_source: str = "api",
            warnings: Iterable[str] = (), tenant: str | None = None, _while_open: Callable[[], None] | None = None,
            _after_install: Callable[[psycopg.Connection], None] | None = None) -> dict[str, Any]:
    """Run the Leak Test and return the `pgcage.leaktest/v1` report (contains no credential)."""
    t0 = time.perf_counter()
    spec = load_spec(spec_path) if spec_path else None
    warns = list(warnings)
    with _connect(dsn) as conn:
        pooler = detect_pooler(conn)
        x = xray(conn, agent_role=agent_role, spec=spec, tables=tables, max_tables=max_tables,
                 role_prefix=role_prefix, tenant_column=tenant_column, include_untenanted=include_untenanted,
                 use_pipeline=not pooler["detected"], tenant=tenant, _while_open=_while_open)
    me, draft, compiled = x["me"], x["draft"], x["compiled"]
    warns += x["warnings"]
    if me["rolsuper"] and agent_role is None:
        warns.append("this login is a superuser, so it reaches everything; "
                     "pass --agent-role <role> to X-ray the role your agent actually uses")

    rehearsal: dict[str, Any] | None = None
    if rehearse_mode:
        rehearsal = rehearse(dsn, compiled, target_oids=x["target_oids"], rls_targets=x["rls_targets"],
                             role_names=x["role_names"], timeout_ms=timeout_ms,
                             accept_exclusive_lock=accept_exclusive_lock,
                             target_by_name={t["relation"]: int(t["oid"]) for t in x["targets"]}, _after_install=_after_install)

    card = build_worst_case_card(draft["spec"], table_info=draft["table_info"],
                                 compiled_sha256=compiled.compiled_sha256, tenant=tenant,
                                 tenant_limits=x["tenant_limits"], before=x["before"], rehearsal=rehearsal,
                                 public_table_grants=x["public_table_grants"],
                                 public_exposure=x["public_exposure"])
    for route in card["direct_table_access"].get("definer_routes") or []:
        # A door the cage does not guard is said out loud, whatever else the run found.
        warns.append(f"SECURITY DEFINER routine {route['routine']} (owner {route['owner']}) is outside the cage, "
                     f"callable by the caged login, and references {', '.join(route['tables'])}: "
                     f"REVOKE EXECUTE on it FROM PUBLIC, or bring what it does behind a cage verb")
    for route in card["direct_table_access"].get("relation_routes") or []:
        warns.append(f"{route['relation']} ({route['via']}) is outside the cage, usable by the caged login, and reaches "
                     f"{', '.join(route['tables'])} with somebody else's privileges: revoke what PUBLIC holds on it, "
                     f"or bring what it does behind a cage verb")
    report: dict[str, Any] = {
        "format": FORMAT_LEAKTEST,
        "pgcage_version": PGCAGE_VERSION,
        "mode": "rehearse" if rehearse_mode else "read-only",
        "target": {
            "database": me["database"], "server_version": me["server_version"], "in_recovery": me["in_recovery"],
            "session_user": me["session_user"], "agent_role": me["name"],
            "agent_role_source": "--agent-role" if agent_role else "the login itself", "dsn_source": dsn_source,
        },
        "warnings": warns,
        "transaction": x["transaction"],
        "pooler": pooler,
        "before": x["before"],
        "not_changed_by_a_cage": x["not_changed"],
        "draft": {k: draft[k] for k in ("source", "role_prefix", "tenancy", "tenant_column", "tenant_type",
                                        "tables_bound", "tables_skipped", "secret_like_columns_excluded",
                                        "secret_like_key_columns_plain", "notes")},
        "journal": x["journal"],
        "worst_case": card,
        "rehearsal": rehearsal,
        "kept": None,
        "timings_ms": {**x["timings_ms"]},
    }
    report["draft"].update(spec_sha256=draft["spec"].spec_sha256, compiled_sha256=compiled.compiled_sha256,
                           toml=draft["toml"])
    if keep:
        report["kept"] = {"dir": str(keep), "files": write_keep_dir(keep, draft, compiled, card)}
    report["timings_ms"]["wall_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return report


def try_exit_code(report: Mapping[str, Any]) -> int:
    """0 only for a read-only run, or a rehearsal that rolled back with EVERY probe refused, no privilege
    held by the caged role on a bound table, no relation route or callable definer to one, and a catalog that verifiably is
    the one from before."""
    r = report.get("rehearsal")
    if not r:
        return EXIT_OK
    if r["outcome"] == "ROLLED_BACK":
        # Belt and braces: `rehearse` already turns each of these into FAILED.
        clean = r["total"] > 0 and r["refused"] == r["total"]
        clean = clean and not any(tb.get("held") for tb in (r.get("privilege_check") or {}).get("tables") or [])
        clean = clean and not any((r.get("privilege_check") or {}).get(k) for k in ("relation_routes", "definers"))
        clean = clean and r.get("catalog_identical") is not False and not r.get("cage_roles_left_behind")
        clean = clean and (r.get("verification") or {}).get("status", "OK") == "OK"
        return EXIT_OK if clean else EXIT_ERROR
    return EXIT_REFUSED if r["outcome"] == "REFUSED" else EXIT_ERROR


def render_try_text(report: Mapping[str, Any]) -> str:
    """Terminal rendering of the whole report: provenance, card, rehearsal, and what a cage leaves alone.

    Every string is made inert before it is laid out (`_inert_tree`), and no line can open a workflow
    command: table and column names, notes and skip reasons all come from the database.
    """
    report = _inert_tree(report)
    t, tx, d = report["target"], report["transaction"], report["draft"]
    out = [f"pgcage try · {report['mode']} · database {t['database']} (PostgreSQL {t['server_version']})"]
    for w in report["warnings"]:
        out.append(f"warning: {w}")
    out.append(f"role under test: {t['agent_role']} ({t['agent_role_source']})")
    locks = ", ".join(f"{k} x{v}" for k, v in sorted(tx["relation_locks"].items())) or "none"
    out.append(f"x-ray: {tx['isolation'].upper()} READ ONLY · xid assigned: {'yes' if tx['xid_assigned'] else 'no'} · "
               f"locks: {locks} · {report['timings_ms']['total_ms']:.0f} ms")
    if report["pooler"]["detected"]:
        out.append("pooler detected: read-only mode is safe through it (single transaction, SET LOCAL only)")
    out.append("")
    out.extend(render_card_text(report["worst_case"]).rstrip("\n").split("\n"))  # already inert, line by line
    out.append("")
    out.append(f"draft spec ({d['source']}): {len(d['tables_bound'])} table(s) bound"
               + (f", tenant column {d['tenant_column']}" if d["tenancy"] == "column" and d["tenant_column"] else "")
               + (f" — {ALL_ROWS}" if d["tenancy"] == "single" else ""))
    for n in d["notes"]:
        out.append(f"  note: {n}")
    for s in d["tables_skipped"][:8]:
        out.append(f"  not bound: {s['table']} — {s['reason']}")

    r = report.get("rehearsal")
    if r:
        out.append("")
        out.append(f"rehearsal: {r['outcome']}")
        if r["outcome"] == "REFUSED":
            out.append(f"  refused by gate {r['refusal']['gate']}: {r['refusal']['detail']}")
            if "install_ms" in r:  # refused after the install had begun: it ran, and was rolled back
                out.append("  the install was rolled back; no lock was left behind")
            else:
                out.append("  nothing was installed and no lock was left behind")
        if r.get("failure"):
            out.append(f"  failed at gate {r['failure']['gate']}: {r['failure']['detail']}")
            if r["failure"]["gate"] == GATE_PROBE_SETUP:
                out.append("  no escape probe was run, so none is reported: this rehearsal is NOT evidence that the cage holds")
        elif r.get("error"):
            out.append(f"  {r['error']}")
        ident = r.get("probe_identity")
        if ident and r["total"]:
            out.append(f"  probes ran as {ident['role']} (SET ROLE {ident['set_role']}); "
                       f"{len(r.get('positive_controls') or [])} positive control(s) passed first")
        if r["total"]:
            out.append(f"  escapes refused: {r['refused']}/{r['total']} with 42501  [{GRADE_LIVE}]")
            if r.get("probe_evidence"):
                out.append(f"    {r['probe_evidence']['line']}")
            for p in r["probes"]:
                if not p["refused"]:
                    out.append(f"    NOT refused: {p['probe']} -> {p['sqlstate']}"
                               + (f" ({p['held']})" if p.get("held") else ""))
        for tb in (r.get("privilege_check") or {}).get("tables") or []:
            if tb.get("held"):
                out.append(f"    the caged role holds {', '.join(tb['held'])} on {tb['table']}"
                           + ("" if tb.get("schema_usage", True) else " (no USAGE on its schema today)"))
        if "catalog_identical" in r:
            if r.get("fingerprint_post"):
                same = "identical" if r["catalog_identical"] else "DIFFERENT"
                out.append(f"  catalog SHA-256 before {r['fingerprint_pre']['sha256'][:16]} · after "
                           f"{r['fingerprint_post']['sha256'][:16]} · {same}")
            else:
                out.append(f"  catalog SHA-256 before {r['fingerprint_pre']['sha256'][:16]} · after: NOT READ")
        for problem in (r.get("verification") or {}).get("problems") or []:
            out.append(f"  verification after the rollback FAILED: {problem}")
        if r.get("locks"):
            out.append(f"  while it ran: {r['locks']['line']}")
        tm = r["timeouts"]
        if tm.get("transaction_timeout_enforced", True) and tm.get("transaction_timeout_ms") is not None:
            fence = f"transaction {tm['transaction_timeout_ms']} ms"
        else:  # PostgreSQL 16: there is no transaction-wide deadline to report
            fence = (f"no transaction-wide timeout on this server (PostgreSQL < 17), statement "
                     f"{tm.get('statement_timeout_ms')} ms")
        out.append(f"  fence: {fence}, idle-in-transaction "
                   f"{IDLE_IN_TX_TIMEOUT_MS} ms, lock {LOCK_TIMEOUT_MS} ms (enforced by PostgreSQL) · "
                   f"plaintext passwords in rehearsal SQL: {r['plaintext_password_clauses']}")

    nc = report["not_changed_by_a_cage"]
    out.append("")
    out.append(f"{NOT_CHANGED} (other roles keep what they have today):")
    for o in nc["other_roles_with_table_grants"][:6]:
        owns = f", owns {o['owned']}" if o.get("owned") else ""
        out.append(f"  role {o['grantee']}: privileges on {o['tables']} table(s), {o['writable']} writable{owns} — {NOT_CHANGED}")
    out.append(f"  {nc['superusers']} superuser role(s) and {nc['bypassrls_roles']} BYPASSRLS role(s) — {NOT_CHANGED}")
    for rule in (nc["audit"] or {}).get("rules", []):
        out.append(f"  audit {rule['code']} [{rule['status']}] {rule['title']} — {NOT_CHANGED}")
    for w in (nc["audit"] or {}).get("warnings", []):
        out.append(f"  {w}")
    if report.get("kept"):
        out.append("")
        out.append(f"kept: {report['kept']['dir']} ({', '.join(report['kept']['files'])})")
    return "\n".join(_inert_line(line) for line in out) + "\n"

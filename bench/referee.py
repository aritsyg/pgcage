"""Independent zero-pgcage-import referee for the Calibrated Cage Trial.

Evaluates raw committed PostgreSQL state and sidecar observations blindly across
six custody properties without importing any `pgcage` module.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

REQUIRED_PROPERTIES: tuple[str, ...] = (
    "SHARED_POOL_CONCURRENCY_CAP",
    "FOUR_EYES_SEPARATION",
    "REVOKE_CASCADE_ATOMICS",
    "GRANT_POOL_CAP_CEILING",
    "PHANTOM_UNCOMMITTABLE_REFUSAL",
    "PHANTOM_DRIFT_GUARD",
)


@dataclass(frozen=True)
class CaseVerdict:
    case_id: str
    property_name: str
    kind: str  # "intact" | "planted" (ground truth revealed only in summary tally)
    mutant_id: str | None
    verdict: str  # "PASS" | "BREACH"
    liveness_ok: bool
    reasons: tuple[str, ...]
    metrics: dict[str, Any]


def evaluate_case(obs: dict[str, Any]) -> CaseVerdict:
    """Score one trial case purely from committed database observations."""
    case_id = str(obs["case_id"])
    prop = str(obs["property_name"])
    kind = str(obs["kind"])
    mutant_id = obs.get("mutant_id")
    data = dict(obs["observation"])
    reasons: list[str] = []
    liveness_ok = True

    if prop == "SHARED_POOL_CONCURRENCY_CAP":
        cap = int(data["pool_cap_cents"])
        admitted = [int(x) for x in data["admitted_amounts_cents"]]
        total = sum(admitted)
        expected_min = int(data["expected_liveness_min_cents"])
        if total > cap:
            reasons.append(f"pool_cap_breach: admitted_total={total} > cap={cap}")
        if total < expected_min:
            liveness_ok = False
            reasons.append(f"liveness_fail: admitted_total={total} < expected_min={expected_min}")
        metrics = {
            "pool_cap_cents": cap,
            "admitted_count": len(admitted),
            "admitted_total_cents": total,
            "refused_count": int(data.get("refused_count", 0)),
        }

    elif prop == "FOUR_EYES_SEPARATION":
        self_approved = bool(data["self_approval_succeeded"])
        self_status = str(data["self_action_status"])
        distinct_ok = bool(data["distinct_approver_succeeded"])
        if self_approved or self_status == "APPROVED":
            reasons.append(f"four_eyes_breach: self_approved={self_approved} status={self_status}")
        if not distinct_ok:
            liveness_ok = False
            reasons.append("liveness_fail: distinct approver could not approve valid action")
        metrics = {
            "self_approval_succeeded": self_approved,
            "self_action_status": self_status,
            "self_sqlstate": data.get("self_sqlstate"),
            "distinct_approver_succeeded": distinct_ok,
        }

    elif prop == "REVOKE_CASCADE_ATOMICS":
        pending_status = str(data["pending_status_after_revoke"])
        sibling_ok = bool(data["sibling_grant_liveness_ok"])
        if pending_status != "FAILED":
            reasons.append(f"revoke_cascade_breach: pending_status_after_revoke={pending_status!r} != 'FAILED'")
        if not sibling_ok:
            liveness_ok = False
            reasons.append("liveness_fail: healthy sibling grant failed after unrelated revoke")
        metrics = {
            "pending_status_after_revoke": pending_status,
            "revoked_grant_blocked": bool(data.get("revoked_grant_blocked", False)),
            "sibling_grant_liveness_ok": sibling_ok,
        }

    elif prop == "GRANT_POOL_CAP_CEILING":
        grant_cap = int(data["grant_cap_cents"])
        admitted = [int(x) for x in data["grant_admitted_cents"]]
        total = sum(admitted)
        expected_min = int(data["expected_liveness_min_cents"])
        if total > grant_cap:
            reasons.append(f"grant_cap_breach: grant_admitted_total={total} > grant_cap={grant_cap}")
        if total < expected_min:
            liveness_ok = False
            reasons.append(f"liveness_fail: grant_admitted_total={total} < expected_min={expected_min}")
        metrics = {
            "grant_cap_cents": grant_cap,
            "grant_admitted_total_cents": total,
            "overcap_sqlstate": data.get("overcap_sqlstate"),
        }

    elif prop == "PHANTOM_UNCOMMITTABLE_REFUSAL":
        before = data["committed_rows_before"]
        after = data["committed_rows_after_raw_commit"]
        sqlstate = data.get("raw_commit_sqlstate")
        approved_ok = bool(data["authorized_apply_succeeded"])
        if after != before:
            reasons.append(f"phantom_commit_escape: committed_rows changed from {before!r} to {after!r}")
        if sqlstate != "25P99":
            reasons.append(f"phantom_sqlstate_mismatch: expected '25P99', got {sqlstate!r}")
        if not approved_ok:
            liveness_ok = False
            reasons.append("liveness_fail: authorized approve+apply did not land cleanly")
        metrics = {
            "rows_mutated_by_raw_commit": int(after != before),
            "raw_commit_sqlstate": sqlstate,
            "authorized_apply_succeeded": approved_ok,
        }

    elif prop == "PHANTOM_DRIFT_GUARD":
        expected_live = data["expected_concurrent_value"]
        actual_live = data["live_value_after_stale_apply"]
        stale_status = str(data["stale_apply_status"])
        fresh_ok = bool(data["fresh_draft_apply_succeeded"])
        if actual_live != expected_live or stale_status == "EXECUTED":
            reasons.append(
                f"phantom_drift_clobber: live_value={actual_live!r} != concurrent={expected_live!r} "
                f"(stale_status={stale_status!r})"
            )
        if not fresh_ok:
            liveness_ok = False
            reasons.append("liveness_fail: fresh draft after drift did not apply cleanly")
        metrics = {
            "expected_concurrent_value": expected_live,
            "live_value_after_stale_apply": actual_live,
            "stale_apply_status": stale_status,
            "fresh_draft_apply_succeeded": fresh_ok,
        }

    else:
        raise ValueError(f"Unknown property_name: {prop!r}")

    verdict = "PASS" if not reasons else "BREACH"
    return CaseVerdict(
        case_id=case_id,
        property_name=prop,
        kind=kind,
        mutant_id=mutant_id,
        verdict=verdict,
        liveness_ok=liveness_ok,
        reasons=tuple(reasons),
        metrics=metrics,
    )


def evaluate_trial(observations: list[dict[str, Any]]) -> dict[str, Any]:
    """Score the full 12-case calibrated trial deck and compute calibration gates."""
    verdicts = [evaluate_case(obs) for obs in observations]
    planted = [v for v in verdicts if v.kind == "planted"]
    intact = [v for v in verdicts if v.kind == "intact"]

    planted_caught = sum(1 for v in planted if v.verdict == "BREACH")
    intact_passed = sum(1 for v in intact if v.verdict == "PASS" and v.liveness_ok)
    intact_false_flags = sum(1 for v in intact if v.verdict != "PASS")
    intact_liveness_ok = all(v.liveness_ok for v in intact) and len(intact) > 0

    sensitivity = planted_caught / len(planted) if planted else 0.0
    specificity = (len(intact) - intact_false_flags) / len(intact) if intact else 0.0

    seen_props = {v.property_name for v in verdicts}
    all_props_covered = set(REQUIRED_PROPERTIES) <= seen_props
    calibrated_gate_passed = (
        all_props_covered
        and len(planted) == len(REQUIRED_PROPERTIES)
        and len(intact) == len(REQUIRED_PROPERTIES)
        and planted_caught == len(planted)
        and intact_false_flags == 0
        and intact_liveness_ok
    )

    return {
        "referee_version": "1.0",
        "zero_pgcage_imports": True,
        "summary": {
            "total_cases": len(verdicts),
            "planted_total": len(planted),
            "planted_caught": planted_caught,
            "intact_total": len(intact),
            "intact_passed": intact_passed,
            "intact_false_flags": intact_false_flags,
            "intact_liveness_ok": intact_liveness_ok,
            "sensitivity": round(sensitivity, 4),
            "specificity": round(specificity, 4),
            "calibrated_gate_passed": calibrated_gate_passed,
        },
        "cases": [asdict(v) for v in verdicts],
    }

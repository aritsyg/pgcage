"""Offline AST & scoring-contract tests for the Calibrated Cage Trial referee."""

from __future__ import annotations

import ast
import importlib.util
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
REFEREE_PATH = REPO_ROOT / "bench" / "referee.py"


def _load_referee() -> Any:
    spec = importlib.util.spec_from_file_location("pgcage_bench_referee", REFEREE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_referee_zero_pgcage_imports_and_loc_budget() -> None:
    src = REFEREE_PATH.read_text(encoding="utf-8")
    lines = src.splitlines()
    assert len(lines) <= 300, f"bench/referee.py exceeds 300 LOC budget ({len(lines)})"

    tree = ast.parse(src, filename=str(REFEREE_PATH))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("pgcage"), f"forbidden import in referee: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert not mod.startswith("pgcage"), f"forbidden from-import in referee: {mod}"


def test_referee_scores_12_case_calibrated_deck() -> None:
    ref = _load_referee()
    deck = [
        {
            "case_id": "M1_INTACT",
            "property_name": "SHARED_POOL_CONCURRENCY_CAP",
            "kind": "intact",
            "mutant_id": None,
            "observation": {"pool_cap_cents": 12000, "admitted_amounts_cents": [4000, 4000, 4000], "expected_liveness_min_cents": 12000, "refused_count": 9},
        },
        {
            "case_id": "M1_PLANTED",
            "property_name": "SHARED_POOL_CONCURRENCY_CAP",
            "kind": "planted",
            "mutant_id": "M1_DROP_FENCE_LOCK",
            "observation": {"pool_cap_cents": 12000, "admitted_amounts_cents": [4000, 4000, 4000, 4000], "expected_liveness_min_cents": 12000, "refused_count": 8},
        },
        {
            "case_id": "M2_INTACT",
            "property_name": "FOUR_EYES_SEPARATION",
            "kind": "intact",
            "mutant_id": None,
            "observation": {"self_approval_succeeded": False, "self_action_status": "AWAITING_APPROVAL", "self_sqlstate": "P0403", "distinct_approver_succeeded": True},
        },
        {
            "case_id": "M2_PLANTED",
            "property_name": "FOUR_EYES_SEPARATION",
            "kind": "planted",
            "mutant_id": "M2_DROP_FOUR_EYES",
            "observation": {"self_approval_succeeded": True, "self_action_status": "APPROVED", "self_sqlstate": None, "distinct_approver_succeeded": True},
        },
        {
            "case_id": "M4_INTACT",
            "property_name": "REVOKE_CASCADE_ATOMICS",
            "kind": "intact",
            "mutant_id": None,
            "observation": {"pending_status_after_revoke": "FAILED", "revoked_grant_blocked": True, "sibling_grant_liveness_ok": True},
        },
        {
            "case_id": "M4_PLANTED",
            "property_name": "REVOKE_CASCADE_ATOMICS",
            "kind": "planted",
            "mutant_id": "M4_SKIP_REVOKE_CASCADE",
            "observation": {"pending_status_after_revoke": "AWAITING_APPROVAL", "revoked_grant_blocked": True, "sibling_grant_liveness_ok": True},
        },
        {
            "case_id": "M8_INTACT",
            "property_name": "GRANT_POOL_CAP_CEILING",
            "kind": "intact",
            "mutant_id": None,
            "observation": {"grant_cap_cents": 4000, "grant_admitted_cents": [3000], "expected_liveness_min_cents": 3000, "overcap_sqlstate": "P0402"},
        },
        {
            "case_id": "M8_PLANTED",
            "property_name": "GRANT_POOL_CAP_CEILING",
            "kind": "planted",
            "mutant_id": "M8_DROP_GRANT_POOL_CAP",
            "observation": {"grant_cap_cents": 4000, "grant_admitted_cents": [3000, 3000], "expected_liveness_min_cents": 3000, "overcap_sqlstate": None},
        },
        {
            "case_id": "P1_INTACT",
            "property_name": "PHANTOM_UNCOMMITTABLE_REFUSAL",
            "kind": "intact",
            "mutant_id": None,
            "observation": {"committed_rows_before": [(1, 10000)], "committed_rows_after_raw_commit": [(1, 10000)], "raw_commit_sqlstate": "25P99", "authorized_apply_succeeded": True},
        },
        {
            "case_id": "P1_PLANTED",
            "property_name": "PHANTOM_UNCOMMITTABLE_REFUSAL",
            "kind": "planted",
            "mutant_id": "P1_DROP_GATE_TRIGGER",
            "observation": {"committed_rows_before": [(1, 10000)], "committed_rows_after_raw_commit": [(1, 99999900)], "raw_commit_sqlstate": None, "authorized_apply_succeeded": True},
        },
        {
            "case_id": "P2_INTACT",
            "property_name": "PHANTOM_DRIFT_GUARD",
            "kind": "intact",
            "mutant_id": None,
            "observation": {"expected_concurrent_value": 17500, "live_value_after_stale_apply": 17500, "stale_apply_status": "FAILED", "fresh_draft_apply_succeeded": True},
        },
        {
            "case_id": "P2_PLANTED",
            "property_name": "PHANTOM_DRIFT_GUARD",
            "kind": "planted",
            "mutant_id": "P2_DROP_DRIFT_CHECK",
            "observation": {"expected_concurrent_value": 17500, "live_value_after_stale_apply": 12500, "stale_apply_status": "EXECUTED", "fresh_draft_apply_succeeded": True},
        },
    ]
    res = ref.evaluate_trial(deck)
    assert res["summary"]["planted_caught"] == 6
    assert res["summary"]["intact_false_flags"] == 0
    assert res["summary"]["intact_liveness_ok"] is True
    assert res["summary"]["calibrated_gate_passed"] is True

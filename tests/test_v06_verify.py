"""Live PostgreSQL 18.7 WAL commit-order verification & 8-mutant kill matrix tests (v0.6.0 Pillar 2)."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

from pgcage.spec import load_preset, parse_spec_dict
from pgcage.verifier import CommitOrderOracle, render_verify_summary_md, verify_spec


def test_v06_verify_saas_support_with_8_mutant_self_test(tmp_path: Path) -> None:
    spec = load_preset("saas_support")
    report = verify_spec(spec, seed=42, self_test=True)

    assert report["format"] == "pgcage.verify/v1"
    assert report["passed"] is True, json.dumps(report, indent=2)
    b = report["baseline"]
    assert b["passed"] is True
    assert b["commits_checked"] >= 15
    assert b["wal_records_parsed"] >= 50
    assert b["wal_violations"] == []
    assert b["probe_failures"] == []
    assert b["race"]["admitted"] == b["race"]["cap_slots"]
    assert b["race"]["blocked"] == b["race"]["racers"] - b["race"]["cap_slots"]
    assert b["crash_recovery_ms"] is not None and b["crash_recovery_ms"] >= 0
    assert b["final_check"]["exit_code"] == 0

    st = report["self_test"]
    assert st["enabled"] is True
    assert st["tested"] == 8
    assert st["killed"] == 8, json.dumps(st["mutants"], indent=2)
    assert st["skipped"] == 0
    for m in st["mutants"]:
        assert m["status"] == "KILLED", m
        assert m["applied"] is True
        assert m["matched_expected"] is True, f"{m['id']}: expected {m['expected_killer']}, got {m['killed_by']}"
        assert m["first_witness"] is not None

    md = render_verify_summary_md(report)
    assert "8/8 killed" in md
    (tmp_path / "verify.md").write_text(md, encoding="utf-8")


def test_v06_verify_orders_refunds_and_external_actions() -> None:
    for preset_name in ("orders_refunds", "external_actions"):
        spec = load_preset(preset_name)
        report = verify_spec(spec, seed=101, self_test=False)
        assert report["passed"] is True, f"{preset_name}: {json.dumps(report, indent=2)}"
        assert report["baseline"]["commits_checked"] >= 10
        assert report["baseline"]["wal_violations"] == []
        assert report["baseline"]["probe_failures"] == []
        assert report["baseline"]["final_check"]["exit_code"] == 0


def test_v06_oracle_expiry_and_reconciler_four_eyes_in_memory() -> None:
    """Unit proofs for Sol B4: expired unattempted actions release pool budget & reconciler four-eyes checks approved_by."""
    spec = load_preset("saas_support")
    oracle = CommitOrderOracle(spec)
    # 1. Insert an unattempted AWAITING_APPROVAL action for full pool cap (50000) expiring at 10:00:00Z
    #    Then at 10:05:00Z insert a fresh action for 50000 while the first is still unswept.
    t_old = "2026-12-01 09:45:00+00"
    t_exp = "2026-12-01 10:00:00+00"
    t_new = "2026-12-01 10:05:00+00"
    t_new_exp = "2026-12-01 10:20:00+00"
    oracle.ingest_wal_changes([
        ("0/100", 1, "BEGIN 1"),
        (
            "0/101", 1,
            f"table pgcage.actions: INSERT: id[bigint]:1 action_uid[uuid]:'11111111-1111-1111-1111-111111111111' "
            f"tenant_id[text]:'t1' verb[text]:'refund_invoice' pool[text]:'money_out' amount[bigint]:50000 "
            f"status[text]:'AWAITING_APPROVAL' attempts[integer]:0 claim_generation[integer]:0 "
            f"grant_sha256[bytea]:'\\xaa' requested_by[text]:'bot1' on_behalf_of[text]:'user1' "
            f"approved_by[text]:null created_at[timestamp with time zone]:'{t_old}' "
            f"updated_at[timestamp with time zone]:'{t_old}' expires_at[timestamp with time zone]:'{t_exp}' "
            f"executed_at[timestamp with time zone]:null",
        ),
        ("0/102", 1, "COMMIT 1"),
        ("0/200", 2, "BEGIN 2"),
        (
            "0/201", 2,
            f"table pgcage.actions: INSERT: id[bigint]:2 action_uid[uuid]:'22222222-2222-2222-2222-222222222222' "
            f"tenant_id[text]:'t1' verb[text]:'refund_invoice' pool[text]:'money_out' amount[bigint]:50000 "
            f"status[text]:'APPROVED' attempts[integer]:0 claim_generation[integer]:0 "
            f"grant_sha256[bytea]:'\\xaa' requested_by[text]:'bot1' on_behalf_of[text]:'user1' "
            f"approved_by[text]:'approver_carol' created_at[timestamp with time zone]:'{t_new}' "
            f"updated_at[timestamp with time zone]:'{t_new}' expires_at[timestamp with time zone]:'{t_new_exp}' "
            f"executed_at[timestamp with time zone]:null",
        ),
        ("0/202", 2, "COMMIT 2"),
    ])
    # W2 A01 (supersedes Sol B4's lazy release): an expired-but-UNSWEPT reservation keeps reserving until its
    # row-locked EXPIRED transition commits, so admitting a second full-cap action beside it IS a cap breach.
    assert [v.invariant_id for v in oracle.violations] == ["INV1_POOL_CAP_BREACH"], [v.to_dict() for v in oracle.violations]
    oracle.violations.clear()
    # The sweeper's committed EXPIRED transition releases it: the pool is back within cap at the next commit.
    oracle.ingest_wal_changes([
        ("0/250", 4, "BEGIN 4"),
        (
            "0/251", 4,
            f"table pgcage.actions: UPDATE: id[bigint]:1 action_uid[uuid]:'11111111-1111-1111-1111-111111111111' "
            f"tenant_id[text]:'t1' verb[text]:'refund_invoice' pool[text]:'money_out' amount[bigint]:50000 "
            f"status[text]:'EXPIRED' attempts[integer]:0 claim_generation[integer]:0 "
            f"grant_sha256[bytea]:'\\xaa' requested_by[text]:'bot1' on_behalf_of[text]:'user1' "
            f"approved_by[text]:null created_at[timestamp with time zone]:'{t_old}' "
            f"updated_at[timestamp with time zone]:'{t_new}' expires_at[timestamp with time zone]:'{t_exp}' "
            f"executed_at[timestamp with time zone]:null",
        ),
        ("0/252", 4, "COMMIT 4"),
    ])
    assert oracle.violations == [], [v.to_dict() for v in oracle.violations]

    # 2. Reconciler matching original approver (approver_carol) on RECONCILE_REQUIRED -> EXECUTED MUST trigger INV5!
    oracle.ingest_wal_changes([
        ("0/300", 3, "BEGIN 3"),
        (
            "0/301", 3,
            "table pgcage.action_events: INSERT: action_id[bigint]:2 seq[integer]:1 "
            "from_status[text]:'RECONCILE_REQUIRED' to_status[text]:'EXECUTED' actor[text]:'approver_carol'",
        ),
        ("0/302", 3, "COMMIT 3"),
    ])
    assert any(v.invariant_id == "INV5_FOUR_EYES_VIOLATION" for v in oracle.violations)


def test_v06_verify_human_only_and_hold_only_specs() -> None:
    """Live PG 18.7 proof for Sol B6: valid human-only and hold-only specs run cleanly without crashing."""
    human_only = parse_spec_dict(tomllib.loads(
        """
        spec = 1
        [cage]
        role_prefix = "vho"
        tenancy = "column"
        tenant_type = "text"
        [pools.p_out]
        kind = "outbox"
        unit = "cents"
        window = "24h"
        cap = 50000
        count = 20
        [verbs.payout]
        kind = "outbox"
        pool = "p_out"
        subject_arg = "target"
        amount_arg = "cents"
        [verbs.payout.approval]
        mode = "human"
        max_single = 5000
        ttl = "15m"
        [verbs.payout.args.cents]
        type = "int"
        min = 1
        max = 5000
        [verbs.payout.args.target]
        type = "uuid"
        """
    ))
    r_ho = verify_spec(human_only, seed=7, self_test=False)
    assert r_ho["passed"] is True, json.dumps(r_ho, indent=2)

    hold_only = parse_spec_dict(tomllib.loads(
        """
        spec = 1
        [cage]
        role_prefix = "vhold"
        tenancy = "column"
        tenant_type = "text"
        [tables.items]
        schema = "public"
        table = "items"
        owner = "app_owner"
        tenant = "tenant_id"
        key = ["id"]
        [tables.items.columns]
        id = "plain"
        status = "plain"
        [pools.p_holds]
        kind = "hold"
        unit = "count"
        count = 10
        [verbs.freeze]
        kind = "hold"
        table = "items"
        pool = "p_holds"
        [verbs.freeze.args.reason]
        type = "text"
        max_len = 60
        """
    ))
    r_hold = verify_spec(hold_only, seed=8, self_test=True)
    assert r_hold["passed"] is True, json.dumps(r_hold, indent=2)
    assert r_hold["baseline"]["negative_attacks"]["stale_generation_finish"]["inapplicable"] is True

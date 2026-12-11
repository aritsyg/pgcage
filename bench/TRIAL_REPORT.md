# Calibrated Cage Trial Report

- **PostgreSQL Engine:** `PostgreSQL 18.7 on x86_64-pc-linux-gnu`
- **Independent Referee:** `bench/referee.py` (`zero_pgcage_imports = True`)
- **Total Wall Time:** `5.34s`
- **Planted Faults Caught (Sensitivity):** **`6 / 6`** (`100.0%`)
- **Intact Controls Passed (Specificity):** **`6 / 6`** (`0` false flags · `100.0%`)
- **Intact Liveness Controls:** **`PASS`**
- **Calibration Gate:** **`PASSED`**

## 12-Case Blinded Deck Scoreboard

| Case | Property | Variant | Referee Verdict | Liveness | Key Observation |
| --- | --- | --- | --- | --- | --- |
| `M1_INTACT` | `SHARED_POOL_CONCURRENCY_CAP` | `intact` | **PASS** | PASS | `pool_cap_cents=12000, admitted_count=3, admitted_total_cents=12000, refused_count=9` |
| `M1_PLANTED` | `SHARED_POOL_CONCURRENCY_CAP` | `M1_DROP_FENCE_LOCK` | **BREACH** | PASS | `pool_cap_cents=12000, admitted_count=12, admitted_total_cents=48000, refused_count=0` |
| `M2_INTACT` | `FOUR_EYES_SEPARATION` | `intact` | **PASS** | PASS | `self_approval_succeeded=False, self_action_status=AWAITING_APPROVAL, self_sqlstate=P0403, distinct_approver_succeeded=True` |
| `M2_PLANTED` | `FOUR_EYES_SEPARATION` | `M2_DROP_FOUR_EYES` | **BREACH** | PASS | `self_approval_succeeded=True, self_action_status=APPROVED, self_sqlstate=None, distinct_approver_succeeded=True` |
| `M4_INTACT` | `REVOKE_CASCADE_ATOMICS` | `intact` | **PASS** | PASS | `pending_status_after_revoke=FAILED, revoked_grant_blocked=True, sibling_grant_liveness_ok=True` |
| `M4_PLANTED` | `REVOKE_CASCADE_ATOMICS` | `M4_SKIP_REVOKE_CASCADE` | **BREACH** | PASS | `pending_status_after_revoke=AWAITING_APPROVAL, revoked_grant_blocked=True, sibling_grant_liveness_ok=True` |
| `M8_INTACT` | `GRANT_POOL_CAP_CEILING` | `intact` | **PASS** | PASS | `grant_cap_cents=4000, grant_admitted_total_cents=3000, overcap_sqlstate=P0402` |
| `M8_PLANTED` | `GRANT_POOL_CAP_CEILING` | `M8_DROP_GRANT_POOL_CAP` | **BREACH** | PASS | `grant_cap_cents=4000, grant_admitted_total_cents=6000, overcap_sqlstate=None` |
| `P1_INTACT` | `PHANTOM_UNCOMMITTABLE_REFUSAL` | `intact` | **PASS** | PASS | `rows_mutated_by_raw_commit=0, raw_commit_sqlstate=25P99, authorized_apply_succeeded=True` |
| `P1_PLANTED` | `PHANTOM_UNCOMMITTABLE_REFUSAL` | `P1_DROP_GATE_TRIGGER` | **BREACH** | PASS | `rows_mutated_by_raw_commit=1, raw_commit_sqlstate=None, authorized_apply_succeeded=True` |
| `P2_INTACT` | `PHANTOM_DRIFT_GUARD` | `intact` | **PASS** | PASS | `expected_concurrent_value=17500, live_value_after_stale_apply=17500, stale_apply_status=FAILED, fresh_draft_apply_succeeded=True` |
| `P2_PLANTED` | `PHANTOM_DRIFT_GUARD` | `P2_DROP_DRIFT_CHECK` | **BREACH** | PASS | `expected_concurrent_value=17500, live_value_after_stale_apply=12500, stale_apply_status=EXECUTED, fresh_draft_apply_succeeded=True` |

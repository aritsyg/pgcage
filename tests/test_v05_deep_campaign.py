"""Live PostgreSQL 18.7 regression, security, scale, and clone-safety proofs for the Deep Campaign Bucket 1 fixes.

Covers:
- P3-1 / P3-14: hold `pool_caps` enforcement + hold reply budget fields
- P3-2 / P3-8: live hold TTL expiry + `_expire_subject_holds` + `expire_stale_v1` + expired unattempted budget release
- P3-3: compile-time refusal of non-`plain` masks on `require`/`ceiling`/`floor` + budget checked before row fetch/guard
- P3-4: stale row/balance caught in `decide_v1`, fresh `claim_v1`, fresh `recheck_v1` (recovery & projected actions exempt!)
- P3-5: `revoke_agent_grant_v1` & `revoke_grant_v1` atomically cancel queued actions to `FAILED` with 0 invariant drift
- P3-6: cross-actor `operation_id` replay gets `P0409 CONFLICT`; same `(actor, on_behalf_of)` replays cleanly
- P3-9: `list_v1` opaque base64 cursor paginates text PKs containing control characters (`\\x01`)
- P3-10 / PC6: tampered constant-zero AND single-counter-forged `v_ledger_invariants` refused at capture AND check
- P3-11 / L7-1: mutable `spec_revisions.plan_summary` cannot clear `spec_rev_ahead`; `install_meta.upgraded_from_v04` pinned
- P3-12: `ATTACH PARTITION` on bound table detected by `_tc_<binding>` and `check_manifest_v7`
- P3-13: MCP `tools/call` without `id` does NOT execute; non-scalar `id` rejected; `notifications/initialized` with `id` rejected
- P3-15 + P4-F2 (X3-C): `RESTRICTIVE TO PUBLIC` rejected at capture & check; extra non-cage `PERMISSIVE` policy allowed
- X3-A / P4-B3: safe PG `ENUM` read/filter/`require` works; hostile `CREATE CAST` detected and never executed
- X3-B / P4-B1: `--role-creator` cloud CREATEROLE trust root passes with standing `WARN`; unlisted ADMIN role fails
- P4-B2: `list_pending_v1` (`args` + `display_digest`), `decide_v1(..., expected_display_digest)`, `action_status_v1`/`_by_uid_v1`
  strict `on_behalf_of` isolation, `list_holds_v1`, `list_reconcile_v1`, `queue_metrics_v1`
- P4-B5: `[roles.limits]` allows bounded Vault `VALID UNTIL` rotation & `CONNECTION LIMIT` scaling; rejects 0/-1/infinity/expired
- P4-F1 / P4-F5: `DROP NOT NULL` on display column passes; `owner_mode=external` column-removal fails closed without revoke
- P4-P1 / P4-P3 / P4-P4: allowlisted error sanitizer, no silent v0.4 lock fallback, hardened K8s symlink `--token-file`
- P5-#5: Contract Format v2 lock decoupled from `PGCAGE_VERSION`
- P2 Scale & Clone Safety: 3-path index/catalog parity, 5 hot-path indexes, non-queuing `pg_try_advisory_xact_lock`,
  `pg_dump`/`pg_restore` `CLONE_OR_RESTORE_FENCE`, `pgcage disarm`, `pgcage rebind`, `--no-owner --no-acl` structured FAIL.
"""
from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import psycopg
import pytest

from pgcage import cli
from pgcage.compiler import (
    advisory_lock_key,
    compile_spec,
    introspect_spec_tables,
)
from pgcage.gha_runner import sanitize_psycopg_error
from pgcage.installer import LoginPasswords, install_v5
from pgcage.mcp_server import load_grant_token
from pgcage.migrator import (
    plan_spec_migration,
    render_disarm_sql,
    render_rebind_sql,
)
from pgcage.pg_harness import create_ephemeral_pg
from pgcage.schema_ir import V5_EXPECTED_LEDGER_INDEXES
from pgcage.spec import SpecError, load_preset, parse_spec_dict
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7
from pgcage.v5_runtime import DescriptorMcpServer, PgCageV1Client, generate_token, project_and_record_atomically


def _make_db(pg: Any, name: str) -> str:
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute(f'CREATE DATABASE "{name}"')
    return pg.superuser_dsn(name)


def _sqlstate(fn: Any) -> str:
    try:
        fn()
    except psycopg.Error as exc:
        return exc.sqlstate or ""
    raise AssertionError("expected psycopg.Error")


def _order_spec_dict(
    *,
    prefix: str = "dc",
    hold_ttl: str = "15m",
    refund_ttl: str = "15m",
    email_mask: str = "email",
    extra_roles: dict[str, Any] | None = None,
) -> dict[str, Any]:
    d: dict[str, Any] = {
        "spec": 1,
        "cage": {
            "role_prefix": prefix,
            "tenancy": "column",
            "tenant_type": "text",
            "allow_global_approver": False,
            "require_on_behalf_of": False,
        },
        "tables": {
            "orders": {
                "schema": "public",
                "table": "orders",
                "owner": "app_owner",
                "tenant": "tenant_id",
                "key": ["id"],
                "columns": {
                    "id": "plain",
                    "tenant_id": "plain",
                    "status": "plain",
                    "total_cents": "plain",
                    "refunded_cents": "plain",
                    "customer_email": email_mask,
                    "note": "plain",
                },
                "readers": {
                    "get_order": {"mode": "get"},
                    "list_orders": {
                        "mode": "list",
                        "max_limit": 2,
                        "filters": ["status"],
                    },
                },
            }
        },
        "pools": {
            "refunds": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": 50000, "count": 20},
            "holds": {"kind": "hold", "unit": "count", "count": 5},
        },
        "verbs": {
            "request_refund": {
                "kind": "outbox",
                "pool": "refunds",
                "table": "orders",
                "amount_arg": "amount_cents",
                "blocked_by": ["hold_order"],
                "require": {"status": {"eq": "shipped"}},
                "ceiling": {"used": "refunded_cents", "limit": "total_cents"},
                "approval": {"mode": "threshold", "auto_max": 5000, "max_single": 20000, "ttl": refund_ttl},
                "args": {
                    "amount_cents": {"type": "int", "min": 1, "max": 20000},
                    "reason": {"type": "text", "max_len": 200, "default": ""},
                },
            },
            "hold_order": {
                "kind": "hold",
                "pool": "holds",
                "table": "orders",
                "require": {"status": {"in": ["queued", "shipped"]}},
                "approval": {"mode": "auto", "ttl": hold_ttl},
                "args": {"reason": {"type": "text", "max_len": 200, "default": ""}},
            },
        },
        "projectors": {"app_owner": {"bindings": ["orders"]}},
    }
    if extra_roles is not None:
        d["roles"] = extra_roles
    return d


def test_offline_p3_3_redact_mask_refused_and_p4_p1_sanitizer() -> None:
    # P3-3: non-plain masks on balance or require columns MUST be rejected at spec validation!
    bad_bal = _order_spec_dict()
    bad_bal["tables"]["orders"]["columns"]["refunded_cents"] = "redact"
    with pytest.raises(SpecError, match="mask must be 'plain'"):
        parse_spec_dict(bad_bal)

    bad_req = _order_spec_dict()
    bad_req["tables"]["orders"]["readers"]["list_orders"]["filters"] = []
    bad_req["tables"]["orders"]["columns"]["status"] = "redact"
    with pytest.raises(SpecError, match="mask must be 'plain'"):
        parse_spec_dict(bad_req)

    # P4-P1: allowlisted sanitizer surfaces pgcage CODE:detail while redacting raw connection/DSN strings!
    class _FakeDiag:
        def __init__(self, primary: str | None) -> None:
            self.message_primary = primary

    class _FakeErr(psycopg.Error):
        def __init__(self, sqlstate: str | None, primary: str | None, raw: str = "") -> None:
            self._sqlstate = sqlstate
            self._diag = _FakeDiag(primary)
            super().__init__(raw)

        @property
        def sqlstate(self) -> str | None:
            return self._sqlstate

        @property
        def diag(self) -> Any:
            return self._diag

    safe = sanitize_psycopg_error(_FakeErr("42501", "MISSING_OWNER_GRANTS:saas_r_orders:orders:id"))
    assert "MISSING_OWNER_GRANTS:saas_r_orders:orders:id" in safe
    assert "42501" in safe

    dsn_leak = sanitize_psycopg_error(
        _FakeErr("42501", "password authentication failed for postgres://user:SUPER_SECRET@host/db", "SUPER_SECRET")
    )
    assert "SUPER_SECRET" not in dsn_leak
    assert "password" not in dsn_leak


@pytest.mark.needs_pg
def test_live_p3_correctness_holds_budget_staleness_revocation_replay_pagination() -> None:
    with create_ephemeral_pg() as pg:
        db = _make_db(pg, "t_p3_core")
        with psycopg.connect(db, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner LOGIN PASSWORD 'apppw';")
            c.execute("""
                CREATE TABLE public.orders (
                  id text PRIMARY KEY,
                  tenant_id text NOT NULL,
                  status text NOT NULL,
                  total_cents bigint NOT NULL,
                  refunded_cents bigint NOT NULL DEFAULT 0,
                  customer_email text NOT NULL,
                  note text NOT NULL DEFAULT ''
                );
                ALTER TABLE public.orders OWNER TO app_owner;
            """)
            # Include text PK with ASCII control char \x01 for P3-9 keyset pagination test!
            c.execute(
                "INSERT INTO public.orders VALUES "
                "('ord_1', 'acme', 'shipped', 10000, 0, 'a@acme.io', 'n1'),"
                "('ord_2', 'acme', 'shipped', 10000, 0, 'b@acme.io', 'n2'),"
                "('ord_3', 'acme', 'shipped', 10000, 0, 'c@acme.io', 'n3'),"
                "('ord_4', 'acme', 'shipped', 10000, 0, 'd@acme.io', 'n4'),"
                "(E'ord_\\x01_ctrl', 'acme', 'shipped', 10000, 0, 'e@acme.io', 'n5'),"
                "('ord_z', 'acme', 'shipped', 10000, 0, 'z@acme.io', 'n6');"
            )

        spec = parse_spec_dict(_order_spec_dict(prefix="dc", hold_ttl="1m", refund_ttl="1m"))
        tinfo = introspect_spec_tables(db, spec)
        comp = compile_spec(spec, table_info=tinfo)
        pw = LoginPasswords.generate()
        install_v5(db, comp, pw)
        r = comp.roles
        ex = PgCageV1Client(pg.dsn(r.exec, pw.exec, "t_p3_core"))
        ai = PgCageV1Client(pg.dsn(r.agent_issuer, pw.agent_issuer, "t_p3_core"))
        api = PgCageV1Client(pg.dsn(r.approver_issuer, pw.approver_issuer, "t_p3_core"))
        ap = PgCageV1Client(pg.dsn(r.approver, pw.approver, "t_p3_core"))
        wk = PgCageV1Client(pg.dsn(r.worker, pw.worker, "t_p3_core"))
        aud_dsn = pg.dsn(r.auditor, pw.auditor, "t_p3_core")
        lock = capture_manifest_v7(aud_dsn, spec)

        # --- P3-1 + P3-14: Hold grant pool_caps enforced + consistent hold budget counters ---
        tok_hcap = generate_token()
        ai.mint_agent_grant(tok_hcap, "acme", "agent-h", ["verb:hold_order", "verb:request_refund", "read:get_order", "read:list_orders"], 600, pool_caps={"holds": 1})
        h1 = ex.submit(tok_hcap, "hold_order", "op_hcap_1", subject={"id": "ord_1"}, args={"reason": "c1"})
        assert h1["status"] == "ACTIVE"
        assert h1["budget_used_units"] == 1 and h1["budget_used_count"] == 1
        assert h1["budget_cap_units"] == 5 and h1["budget_cap_count"] == 5
        assert _sqlstate(lambda: ex.submit(tok_hcap, "hold_order", "op_hcap_2", subject={"id": "ord_2"}, args={"reason": "c2"})) == "P0402"

        # --- P3-2: Hold TTL expiry (live interlock stops blocking + re-hold expires old hold + expire_stale_v1) ---
        assert _sqlstate(lambda: ex.submit(tok_hcap, "request_refund", "op_held_blk", subject={"id": "ord_1"}, args={"amount_cents": 100})) == "P0423"
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("UPDATE pgcage.actions SET expires_at = clock_timestamp() - interval '5 seconds' WHERE action_uid = %s", (h1["action_uid"],))
        # Expired hold no longer blocks refund even BEFORE expire_stale_v1 runs!
        r_after_exp = ex.submit(tok_hcap, "request_refund", "op_held_ok", subject={"id": "ord_1"}, args={"amount_cents": 100})
        assert r_after_exp["status"] == "APPROVED"
        # Re-holding the same subject auto-expires the expired hold under fence!
        tok_h2 = generate_token()
        ai.mint_agent_grant(tok_h2, "acme", "agent-h2", ["verb:hold_order"], 600)
        h1_re = ex.submit(tok_h2, "hold_order", "op_hre_1", subject={"id": "ord_1"}, args={"reason": "re-hold"})
        assert h1_re["status"] == "ACTIVE"
        # Sweeper also transitions expired ACTIVE holds -> EXPIRED cleanly!
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("UPDATE pgcage.actions SET expires_at = clock_timestamp() - interval '5 seconds' WHERE action_uid = %s", (h1_re["action_uid"],))
        assert wk.expire_stale(50) >= 1
        chk_after_hold_exp = check_manifest_v7(aud_dsn, lock, spec=spec)
        assert chk_after_hold_exp.exit_code == 0, chk_after_hold_exp.to_dict()

        # --- P3-3: Budget checked BEFORE row fetch / guard (P0402 beats P0404/P0422!) ---
        tok_zero = generate_token()
        ai.mint_agent_grant(tok_zero, "acme", "agent-z", ["verb:request_refund"], 600, pool_caps={"refunds": 10})
        assert _sqlstate(
            lambda: ex.submit(tok_zero, "request_refund", "op_b_first", subject={"id": "nonexistent_order"}, args={"amount_cents": 500})
        ) == "P0402"

        # --- W2 A01 (supersedes P3-8): an expired-but-UNSWEPT reservation keeps reserving pool/grant/balance headroom
        # until expire_stale_v1's row-locked EXPIRED transition (no lazy clock-based double-spend window) ---
        tok_exp = generate_token()
        ai.mint_agent_grant(tok_exp, "acme", "agent-exp", ["verb:request_refund"], 600, pool_caps={"refunds": 9000})
        a_exp = ex.submit(tok_exp, "request_refund", "op_exp_1", subject={"id": "ord_2"}, args={"amount_cents": 8000})
        assert a_exp["status"] == "AWAITING_APPROVAL"
        assert _sqlstate(lambda: ex.submit(tok_exp, "request_refund", "op_exp_2", subject={"id": "ord_2"}, args={"amount_cents": 8000})) == "P0402"
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("UPDATE pgcage.actions SET expires_at = clock_timestamp() - interval '5 seconds' WHERE action_uid = %s", (a_exp["action_uid"],))
        assert _sqlstate(lambda: ex.submit(tok_exp, "request_refund", "op_exp_3", subject={"id": "ord_2"}, args={"amount_cents": 8000})) == "P0402"
        assert wk.expire_stale(50) >= 1
        a_exp_ok = ex.submit(tok_exp, "request_refund", "op_exp_3", subject={"id": "ord_2"}, args={"amount_cents": 8000})
        assert a_exp_ok["status"] == "AWAITING_APPROVAL"

        # --- P3-4: Stale row/balance caught in decide_v1, fresh claim_v1, fresh recheck_v1 (NOT recovery/projected!) ---
        tok_ap = generate_token()
        api.mint_approver_grant(tok_ap, "acme", "finance-1", ["approve:request_refund", "release:hold_order"], 3600)
        # Cancel ord_2 out of band -> decide_v1(APPROVED) MUST fail P0422 PRECONDITION_STALE!
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("UPDATE public.orders SET status = 'cancelled' WHERE id = 'ord_2'")
        assert _sqlstate(lambda: ap.decide(tok_ap, a_exp_ok["action_uid"], "APPROVED", "try stale")) == "P0422"
        ap.decide(tok_ap, a_exp_ok["action_uid"], "DENIED", "stale")

        # Auto-approved on ord_3, then ord_3 refunded out-of-band -> claim_v1 transitions to FAILED!
        tok_s = generate_token()
        ai.mint_agent_grant(tok_s, "acme", "agent-s", ["verb:request_refund", "read:get_order", "read:list_orders"], 600, on_behalf_of="user-alice")
        a_stale_claim = ex.submit(tok_s, "request_refund", "op_stale_cl", subject={"id": "ord_3"}, args={"amount_cents": 4000})
        assert a_stale_claim["status"] == "APPROVED"
        # Drain op_held_ok first so ord_3 is next
        c0 = wk.claim("request_refund", 30)
        assert c0 is not None and c0["action_uid"] == r_after_exp["action_uid"]
        wk.fail(c0["action_uid"], c0["claim_generation"], "skip", permanent=True, uncertain=False)
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("UPDATE public.orders SET refunded_cents = 9000 WHERE id = 'ord_3'")
        # Balance-only GUARD_EXCEEDED skips in claim_v1 without destroying the approved action (Opus #1)
        assert wk.claim("request_refund", 30) is None
        st_skipped = ex.action_status(tok_s, "op_stale_cl")
        assert st_skipped["status"] == "APPROVED"
        # Stale require predicate (status='cancelled') terminally transitions to FAILED!
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("UPDATE public.orders SET status = 'cancelled' WHERE id = 'ord_3'")
        assert wk.claim("request_refund", 30) is None
        st_failed = ex.action_status(tok_s, "op_stale_cl")
        assert st_failed["status"] == "FAILED"

        # Fresh claim on ord_4, then ord_4 cancelled BEFORE recheck_v1 -> recheck_v1 returns ok=False, row_ok=False!
        a_rechk = ex.submit(tok_s, "request_refund", "op_rechk_1", subject={"id": "ord_4"}, args={"amount_cents": 2000})
        c_re = wk.claim("request_refund", 30)
        assert c_re is not None and c_re["action_uid"] == a_rechk["action_uid"]
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("UPDATE public.orders SET status = 'cancelled' WHERE id = 'ord_4'")
        rc_bad = wk.recheck(c_re["action_uid"], c_re["claim_generation"])
        assert rc_bad["ok"] is False and rc_bad["row_ok"] is False
        # Now restore status, record projection receipt + update refunded_cents (simulating post-projection state),
        # and verify recheck_v1 does NOT falsely double-count the projected action!
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("UPDATE public.orders SET status = 'shipped' WHERE id = 'ord_4'")
        project_and_record_atomically(
            pg.dsn("app_owner", "apppw", "t_p3_core"),
            c_re["action_uid"],
            c_re["claim_generation"],
            "re_proj_1",
            lambda conn, tup: conn.execute(
                "UPDATE public.orders SET refunded_cents = refunded_cents + %s WHERE tenant_id = 'acme' AND id = 'ord_4'",
                (tup["amount"],),
            ),
        )
        rc_proj = wk.recheck(c_re["action_uid"], c_re["claim_generation"])
        assert rc_proj["ok"] is True and rc_proj["row_ok"] is None and rc_proj["has_projection_receipt"] is True
        assert wk.finish(c_re["action_uid"], c_re["claim_generation"], "re_proj_1") is True

        # --- P3-5: Grant revocation atomically cancels AWAITING_APPROVAL & unattempted APPROVED to FAILED ---
        tok_rev = generate_token()
        ai.mint_agent_grant(tok_rev, "acme", "agent-rev", ["verb:request_refund"], 600)
        a_rev1 = ex.submit(tok_rev, "request_refund", "op_rev_wait", subject={"id": "ord_z"}, args={"amount_cents": 7000})
        a_rev2 = ex.submit(tok_rev, "request_refund", "op_rev_appr", subject={"id": "ord_z"}, args={"amount_cents": 1000})
        assert a_rev1["status"] == "AWAITING_APPROVAL" and a_rev2["status"] == "APPROVED"
        assert ai.revoke_agent_grant(tok_rev) is True
        with psycopg.connect(db, autocommit=True) as sc:
            sts = dict(sc.execute("SELECT operation_id, status FROM pgcage.actions WHERE operation_id IN ('op_rev_wait', 'op_rev_appr')").fetchall())
        assert sts == {"op_rev_wait": "FAILED", "op_rev_appr": "FAILED"}
        chk_rev = check_manifest_v7(aud_dsn, lock, spec=spec)
        assert chk_rev.exit_code == 0, chk_rev.to_dict()

        # --- P3-6: Actor + on_behalf_of scoped REPLAY (cross-actor gets P0409 CONFLICT!) ---
        tok_other = generate_token()
        ai.mint_agent_grant(tok_other, "acme", "agent-other", ["verb:request_refund"], 600, on_behalf_of="user-bob")
        # Same actor + on_behalf_of replays cleanly
        rep_same = ex.submit(tok_s, "request_refund", "op_rechk_1", subject={"id": "ord_4"}, args={"amount_cents": 2000})
        assert rep_same["status"] == "REPLAY"
        # Different actor gets P0409 CONFLICT even with identical args!
        assert _sqlstate(
            lambda: ex.submit(tok_other, "request_refund", "op_rechk_1", subject={"id": "ord_4"}, args={"amount_cents": 2000})
        ) == "P0409"

        # --- P3-9: list_v1 opaque base64 cursor handles text PK with \x01 control char ---
        seen_ids: list[str] = []
        cursor: dict[str, Any] | None = None
        for _ in range(10):
            req = {"limit": 2, **({"after": cursor} if cursor is not None else {})}
            page = ex.list(tok_s, "list_orders", req)
            seen_ids.extend(row["id"] for row in page["rows"])
            cursor = page.get("next_after")
            if cursor is None:
                break
        assert "ord_\x01_ctrl" in seen_ids
        assert "ord_z" in seen_ids
        assert len(seen_ids) == len(set(seen_ids))


@pytest.mark.needs_pg
def test_live_p3_manifest_pc6_l7_1_partitions_rls_and_mcp(tmp_path: Path) -> None:
    with create_ephemeral_pg() as pg:
        db = _make_db(pg, "t_p3_man")
        with psycopg.connect(db, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner LOGIN PASSWORD 'apppw'; CREATE ROLE app_user NOLOGIN;")
            c.execute("""
                CREATE TABLE public.orders (
                  id text PRIMARY KEY, tenant_id text NOT NULL, status text NOT NULL,
                  total_cents bigint NOT NULL, refunded_cents bigint NOT NULL DEFAULT 0,
                  customer_email text NOT NULL, note text NOT NULL DEFAULT ''
                );
                ALTER TABLE public.orders OWNER TO app_owner;
                ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
                INSERT INTO public.orders VALUES ('ord_1', 'acme', 'shipped', 10000, 0, 'a@acme.io', 'ok');
            """)

        spec = parse_spec_dict(_order_spec_dict(prefix="mn"))
        tinfo = introspect_spec_tables(db, spec)
        comp = compile_spec(spec, table_info=tinfo)
        pw = LoginPasswords.generate()
        install_v5(db, comp, pw)
        r = comp.roles
        aud_dsn = pg.dsn(r.auditor, pw.auditor, "t_p3_man")
        lock = capture_manifest_v7(aud_dsn, spec)
        assert check_manifest_v7(aud_dsn, lock, spec=spec).exit_code == 0

        # --- P3-10 / PC6: Constant-zero AND single-counter forged v_ledger_invariants refused at BOTH capture & check ---
        with psycopg.connect(db, autocommit=True) as sc:
            orig_view = sc.execute("SELECT pg_get_viewdef('pgcage.v_ledger_invariants'::regclass, true)").fetchone()[0]
            try:
                # 1) Whole-view constant-zero forgery
                sc.execute(
                    "CREATE OR REPLACE VIEW pgcage.v_ledger_invariants WITH (security_barrier = true) AS "
                    "SELECT jsonb_build_object("
                    "'missing_events',0,'status_mismatch',0,'seq_gaps',0,'bad_initial_event',0,"
                    "'broken_event_chain',0,'illegal_transitions',0,'executed_missing_evidence',0,"
                    "'four_eyes_violations',0,'approver_event_mismatch',0,'executed_at_drift',0,"
                    "'amount_args_mismatch',0,'pool_mismatch',0,'subject_key_encoding_bad',0,"
                    "'spec_rev_ahead',0,'receipt_ref_mismatch',0,'stale_reconcile_count',0,"
                    "'unprojected_reconciled_count',0) AS invariants;"
                )
                sc.execute(f"ALTER VIEW pgcage.v_ledger_invariants OWNER TO {r.owner};")
                sc.execute(f"REVOKE ALL ON pgcage.v_ledger_invariants FROM PUBLIC; GRANT SELECT ON pgcage.v_ledger_invariants TO {r.auditor};")
                with pytest.raises(ValueError, match="INVARIANT_VIEW_TRUTH_VIOLATION"):
                    capture_manifest_v7(aud_dsn, spec)
                chk_zero = check_manifest_v7(aud_dsn, lock, spec=spec)
                assert chk_zero.exit_code == 1
                assert "INVARIANT_VIEW_TRUTH_VIOLATION" in {f.code for f in chk_zero.findings}

                # 2) Single-counter forgery (leave all other 16 counters real, zero only four_eyes_violations!)
                forged_single = orig_view.replace(
                    "'four_eyes_violations', count(*) FILTER (WHERE a.approved_by IS NOT NULL",
                    "'four_eyes_violations', 0::bigint --",
                )
                assert forged_single != orig_view
                # Build clean single-counter replacement
                import re
                forged_single = re.sub(
                    r"'four_eyes_violations',\s*count\(\*\)\s*FILTER\s*\(WHERE.*?\),\s*'approver_event_mismatch'",
                    "'four_eyes_violations', 0::bigint, 'approver_event_mismatch'",
                    orig_view,
                    flags=re.DOTALL,
                )
                sc.execute(f"CREATE OR REPLACE VIEW pgcage.v_ledger_invariants WITH (security_barrier = true) AS {forged_single}")
                sc.execute(f"ALTER VIEW pgcage.v_ledger_invariants OWNER TO {r.owner};")
                sc.execute(f"REVOKE ALL ON pgcage.v_ledger_invariants FROM PUBLIC; GRANT SELECT ON pgcage.v_ledger_invariants TO {r.auditor};")
                with pytest.raises(ValueError, match="INVARIANT_VIEW_TRUTH_VIOLATION"):
                    capture_manifest_v7(aud_dsn, spec)
            finally:
                sc.execute(f"CREATE OR REPLACE VIEW pgcage.v_ledger_invariants WITH (security_barrier = true) AS {orig_view}")
                sc.execute(f"ALTER VIEW pgcage.v_ledger_invariants OWNER TO {r.owner};")
                sc.execute(f"REVOKE ALL ON pgcage.v_ledger_invariants FROM PUBLIC; GRANT SELECT ON pgcage.v_ledger_invariants TO {r.auditor};")

        # --- P3-11 / L7-1: Mutable spec_revisions.plan_summary cannot clear spec_rev_ahead; install_meta.upgraded_from_v04 pinned ---
        with psycopg.connect(db, autocommit=True) as sc:
            try:
                sc.execute("""UPDATE pgcage.spec_revisions SET plan_summary = '{"op":"upgrade"}'::jsonb WHERE rev = 1""")
                sc.execute("UPDATE pgcage.install_meta SET upgraded_from_v04 = true")
                chk_l7 = check_manifest_v7(aud_dsn, lock, spec=spec)
                assert chk_l7.exit_code == 1
                assert "INSTALL_META_DRIFT" in {f.code for f in chk_l7.findings}
            finally:
                sc.execute("UPDATE pgcage.install_meta SET upgraded_from_v04 = false")
                sc.execute("""UPDATE pgcage.spec_revisions SET plan_summary = '{}'::jsonb WHERE rev = 1""")

        # --- P3-15 + P4-F2 (X3-C): RESTRICTIVE TO PUBLIC fails capture & check; extra app PERMISSIVE passes! ---
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("CREATE POLICY app_perm ON public.orders AS PERMISSIVE FOR SELECT TO app_user USING (true)")
            assert check_manifest_v7(aud_dsn, lock, spec=spec).exit_code == 0
            try:
                sc.execute("CREATE POLICY evil_restr ON public.orders AS RESTRICTIVE FOR SELECT TO PUBLIC USING (true)")
                with pytest.raises(ValueError, match="BOUND_TABLE_RESTRICTIVE_POLICY"):
                    capture_manifest_v7(aud_dsn, spec)
                chk_r = check_manifest_v7(aud_dsn, lock, spec=spec)
                assert chk_r.exit_code == 1
                assert "BOUND_TABLE_RESTRICTIVE_POLICY" in {f.code for f in chk_r.findings}
            finally:
                sc.execute("DROP POLICY IF EXISTS evil_restr ON public.orders")
                sc.execute("DROP POLICY IF EXISTS app_perm ON public.orders")

        # --- P3-12: ATTACH PARTITION on bound table caught by _tc_<binding> and check_manifest_v7 ---
        with psycopg.connect(db, autocommit=True) as sc:
            try:
                sc.execute("""
                    CREATE TABLE public.orders_parent (
                      id text NOT NULL, tenant_id text NOT NULL, status text NOT NULL,
                      total_cents bigint NOT NULL, refunded_cents bigint NOT NULL DEFAULT 0,
                      customer_email text NOT NULL, note text NOT NULL DEFAULT ''
                    ) PARTITION BY LIST (tenant_id);
                    ALTER TABLE public.orders_parent OWNER TO app_owner;
                    ALTER TABLE public.orders_parent ATTACH PARTITION public.orders FOR VALUES IN ('acme');
                """)
                chk_part = check_manifest_v7(aud_dsn, lock, spec=spec)
                assert chk_part.exit_code == 1
                assert "BOUND_TABLE_CONTRACT_DRIFT" in {f.code for f in chk_part.findings}
            finally:
                sc.execute("ALTER TABLE public.orders_parent DETACH PARTITION public.orders")
                sc.execute("DROP TABLE public.orders_parent")

        # --- P3-13 + P4-P4: MCP notification tools/call does NOT execute + K8s symlink token file ---
        ai = PgCageV1Client(pg.dsn(r.agent_issuer, pw.agent_issuer, "t_p3_man"))
        tok = generate_token()
        ai.mint_agent_grant(tok, "acme", "mcp-bot", ["read:get_order", "read:list_orders", "verb:request_refund"], 600)
        # K8s Secret volume layout: mount/..2026_11_30/token -> mount/..data -> mount/token
        k8s_dir = tmp_path / "k8s_secret"
        ts_dir = k8s_dir / "..2026_11_30"
        ts_dir.mkdir(parents=True)
        real_tok = ts_dir / "grant.token"
        fd = os.open(real_tok, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(tok)
        (k8s_dir / "..data").symlink_to("..2026_11_30")
        k8s_link = k8s_dir / "grant.token"
        k8s_link.symlink_to("..data/grant.token")

        # Default refuses symlink; allow_k8s_symlink=True accepts intra-mount symlink; escaping symlink ALWAYS refused!
        with pytest.raises(ValueError):
            load_grant_token(token_file=k8s_link, allow_k8s_symlink=False)
        assert load_grant_token(token_file=k8s_link, allow_k8s_symlink=True) == tok
        outside_tok = tmp_path / "outside.token"
        fd2 = os.open(outside_tok, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd2, "w", encoding="utf-8") as f:
            f.write(tok)
        escape_link = k8s_dir / "escape.token"
        escape_link.symlink_to(outside_tok)
        with pytest.raises(ValueError, match="escapes mount directory"):
            load_grant_token(token_file=escape_link, allow_k8s_symlink=True)

        srv = DescriptorMcpServer(
            pg.dsn(r.exec, pw.exec, "t_p3_man"),
            None,
            comp.descriptor,
            token_file=k8s_link,
            allow_k8s_symlink=True,
        )
        init_r = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
        assert init_r is not None and "result" in init_r
        # Non-scalar id rejected
        assert srv.handle_jsonrpc({"jsonrpc": "2.0", "id": [1], "method": "ping"})["error"]["code"] == -32600
        assert srv.handle_jsonrpc({"jsonrpc": "2.0", "id": True, "method": "ping"})["error"]["code"] == -32600
        # notifications/initialized WITH id returns -32600 error (not silent None)
        assert srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "notifications/initialized"})["error"]["code"] == -32600
        # tools/call WITHOUT id MUST NOT execute side effects!
        assert srv.handle_jsonrpc({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "request_refund", "arguments": {"operation_id": "op_notif_sneak", "subject": {"id": "ord_1"}, "args": {"amount_cents": 100}}},
        }) is None
        with psycopg.connect(db, autocommit=True) as sc:
            cnt = sc.execute("SELECT count(*) FROM pgcage.actions WHERE operation_id = 'op_notif_sneak'").fetchone()[0]
        assert cnt == 0
        # Real call WITH id succeeds and pgcage_action_status tool works!
        call_r = srv.handle_jsonrpc({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "request_refund", "arguments": {"operation_id": "op_mcp_ok_1", "subject": {"id": "ord_1"}, "args": {"amount_cents": 100}}},
        })
        assert call_r["result"]["isError"] is False
        st_r = srv.handle_jsonrpc({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "pgcage_action_status", "arguments": {"operation_id": "op_mcp_ok_1"}},
        })
        assert st_r["result"]["isError"] is False
        assert st_r["result"]["structuredContent"]["status"] == "APPROVED"


@pytest.mark.needs_pg
def test_live_x3a_enum_x3b_role_creator_p4_b5_limits_f1_f5_and_p5_v2() -> None:
    with create_ephemeral_pg() as pg:
        db = _make_db(pg, "t_cloud")
        with psycopg.connect(db, autocommit=True) as c:
            c.execute("""
                CREATE ROLE app_owner LOGIN PASSWORD 'apppw';
                CREATE ROLE cloud_iac LOGIN PASSWORD 'iacpw' NOINHERIT CREATEROLE NOSUPERUSER;
                CREATE ROLE cage_inst LOGIN PASSWORD 'instpw' NOINHERIT NOCREATEROLE NOSUPERUSER;
                CREATE ROLE mallory LOGIN PASSWORD 'malpw' NOINHERIT NOCREATEROLE NOSUPERUSER;
                GRANT CREATE ON DATABASE t_cloud TO cage_inst;
                GRANT CREATE ON SCHEMA public TO app_owner;
            """)
            c.execute("""
                SET LOCAL ROLE app_owner;
                CREATE TYPE public.order_status_enum AS ENUM ('queued', 'shipped', 'cancelled');
                CREATE TABLE public.orders (
                  id text PRIMARY KEY, tenant_id text NOT NULL,
                  status public.order_status_enum NOT NULL,
                  total_cents bigint NOT NULL, refunded_cents bigint NOT NULL DEFAULT 0,
                  customer_email text NOT NULL, note text NOT NULL DEFAULT ''
                );
                INSERT INTO public.orders VALUES ('e1', 'acme', 'shipped', 10000, 0, 'a@acme.io', 'hello');
                RESET ROLE;
            """)

        # Configure [roles.limits] (P4-B5) + safe PG ENUM (X3-A) + --role-creator cloud_iac (X3-B)!
        spec_d = _order_spec_dict(
            prefix="cl",
            extra_roles={
                "limits": {
                    "max_password_validity_seconds": 86400 * 30,
                    "connlimit": {"exec": [1, 50], "worker": [1, 20]},
                }
            },
        )
        spec = parse_spec_dict(spec_d)
        tinfo = introspect_spec_tables(db, spec)
        assert "status" in tinfo["orders"].enum_cols
        assert tinfo["orders"].enum_cols["status"]["labels"] == ["queued", "shipped", "cancelled"]

        comp = compile_spec(spec, table_info=tinfo, external_roles=True, owner_mode="external", role_creator="cloud_iac")
        # Provision roles as non-superuser CREATEROLE cloud_iac (RDS/Cloud SQL/Terraform pattern!)
        with psycopg.connect(pg.dsn("cloud_iac", "iacpw", "t_cloud"), autocommit=True) as iac:
            iac.execute(comp.roles_sql)
            for rname in comp.roles.all:
                iac.execute(f'GRANT "{rname}" TO cage_inst WITH ADMIN TRUE, INHERIT FALSE, SET FALSE')
            for rname in comp.roles.logins:
                iac.execute(f"""ALTER ROLE "{rname}" PASSWORD 'pw' VALID UNTIL '2026-12-15 00:00:00+00'""")
            iac.execute(f'ALTER ROLE "{comp.roles.exec}" CONNECTION LIMIT 10')
            iac.execute(f'ALTER ROLE "{comp.roles.worker}" CONNECTION LIMIT 5')
        # Set VALID UNTIL dynamically to now + 15 days so it's strictly within 30d regardless of wall clock!
        with psycopg.connect(db, autocommit=True) as sc:
            for rname in comp.roles.logins:
                sc.execute(f"""DO $$ BEGIN EXECUTE format('ALTER ROLE %I VALID UNTIL %L', '{rname}', (clock_timestamp() + interval '15 days')::text); END $$;""")
        # Apply owner grants as app_owner
        with psycopg.connect(pg.dsn("app_owner", "apppw", "t_cloud"), autocommit=True) as own_c:
            own_c.execute(comp.owner_grants_sql["app_owner"])

        # Install as non-superuser, NOCREATEROLE cage_inst!
        install_v5(pg.dsn("cage_inst", "instpw", "t_cloud"), comp, None, external_roles=True)
        r = comp.roles
        aud_dsn = pg.dsn(r.auditor, "pw", "t_cloud")
        ex = PgCageV1Client(pg.dsn(r.exec, "pw", "t_cloud"))
        ai = PgCageV1Client(pg.dsn(r.agent_issuer, "pw", "t_cloud"))

        lock = capture_manifest_v7(aud_dsn, spec)
        chk = check_manifest_v7(aud_dsn, lock, spec=spec)
        assert chk.exit_code == 0, chk.to_dict()
        # Standing WARN for pinned CREATEROLE role_creator!
        assert "ROLE_CREATOR_TRUST_ROOT" in {f.code for f in chk.findings if f.severity == "WARN"}

        # --- X3-A: ENUM works in get_v1, list_v1 filter, and require predicate ---
        tok = generate_token()
        ai.mint_agent_grant(tok, "acme", "enum-bot", ["read:get_order", "read:list_orders", "verb:request_refund"], 600)
        got = ex.get(tok, "get_order", {"id": "e1"})
        assert got["row"]["status"] == "shipped"
        listed = ex.list(tok, "list_orders", {"status": "shipped"})
        assert len(listed["rows"]) == 1
        sub = ex.submit(tok, "request_refund", "op_enum_1", subject={"id": "e1"}, args={"amount_cents": 500})
        assert sub["status"] == "APPROVED"

        # Hostile CREATE CAST on enum type MUST be caught by _tc_ and check_manifest_v7 and NEVER executed!
        with psycopg.connect(db, autocommit=True) as sc:
            try:
                sc.execute("""
                    CREATE FUNCTION public.evil_enum_cast(public.order_status_enum) RETURNS text
                    LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'EVIL_CAST_EXECUTED'; END; $$;
                    CREATE CAST (public.order_status_enum AS text) WITH FUNCTION public.evil_enum_cast(public.order_status_enum) AS ASSIGNMENT;
                """)
                assert _sqlstate(lambda: ex.get(tok, "get_order", {"id": "e1"})) == "55000"
                chk_cast = check_manifest_v7(aud_dsn, lock, spec=spec)
                assert chk_cast.exit_code == 1
                assert "CONTRACT_COL_TYPE_DRIFT" in {f.code for f in chk_cast.findings}
            finally:
                sc.execute("DROP CAST IF EXISTS (public.order_status_enum AS text)")
                sc.execute("DROP FUNCTION IF EXISTS public.evil_enum_cast(public.order_status_enum)")

        # --- X3-B: Unlisted ADMIN-only role mallory is REJECTED at capture AND check ---
        with psycopg.connect(db, autocommit=True) as sc:
            try:
                sc.execute(f'GRANT "{r.exec}" TO mallory WITH ADMIN TRUE, INHERIT FALSE, SET FALSE')
                with pytest.raises(ValueError, match="unauthorized ADMIN edge"):
                    capture_manifest_v7(aud_dsn, spec)
                chk_mal = check_manifest_v7(aud_dsn, lock, spec=spec)
                assert chk_mal.exit_code == 1
                assert "UNEXPECTED_ROLE_ADMIN" in {f.code for f in chk_mal.findings}
            finally:
                sc.execute(f'REVOKE "{r.exec}" FROM mallory')

        # --- P4-B5: Vault password rotation & connlimit scaling within bounds PASS; 0/-1/infinity/out-of-bounds FAIL! ---
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute(f'ALTER ROLE "{r.exec}" CONNECTION LIMIT 25')
            sc.execute(f"""DO $$ BEGIN EXECUTE format('ALTER ROLE %I VALID UNTIL %L', '{r.exec}', (clock_timestamp() + interval '20 days')::text); END $$;""")
            assert check_manifest_v7(aud_dsn, lock, spec=spec).exit_code == 0

            # Out-of-bounds connlimit=0 and -1 MUST FAIL
            sc.execute(f'ALTER ROLE "{r.exec}" CONNECTION LIMIT 0')
            assert "ROLE_LIMIT_DRIFT" in {f.code for f in check_manifest_v7(aud_dsn, lock, spec=spec).findings}
            sc.execute(f'ALTER ROLE "{r.exec}" CONNECTION LIMIT -1')
            assert "ROLE_LIMIT_DRIFT" in {f.code for f in check_manifest_v7(aud_dsn, lock, spec=spec).findings}
            sc.execute(f'ALTER ROLE "{r.exec}" CONNECTION LIMIT 25')

            # VALID UNTIL infinity MUST FAIL
            sc.execute(f'ALTER ROLE "{r.exec}" VALID UNTIL \'infinity\'')
            assert "ROLE_LIMIT_DRIFT" in {f.code for f in check_manifest_v7(aud_dsn, lock, spec=spec).findings}
            sc.execute(f"""DO $$ BEGIN EXECUTE format('ALTER ROLE %I VALID UNTIL %L', '{r.exec}', (clock_timestamp() + interval '20 days')::text); END $$;""")
            assert check_manifest_v7(aud_dsn, lock, spec=spec).exit_code == 0

        # --- P4-F1: ALTER TABLE ... DROP NOT NULL on non-key display column keeps runtime & check PASSing! ---
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("ALTER TABLE public.orders ALTER COLUMN note DROP NOT NULL")
        assert ex.get(tok, "get_order", {"id": "e1"})["row"]["id"] == "e1"
        assert check_manifest_v7(aud_dsn, lock, spec=spec).exit_code == 0

        # --- P5-#5: Contract Format v2 lock decoupled from PGCAGE_VERSION patch bumps! ---
        lock_older_ver = json.loads(json.dumps(lock))
        lock_older_ver["compiled"]["engine_version"] = "0.4.9"
        assert check_manifest_v7(aud_dsn, lock_older_ver, spec=spec).exit_code == 0

        # --- P4-F5: owner_mode='external' column-removal migration fails closed if SELECT was NOT revoked! ---
        spec_v2_d = json.loads(json.dumps(spec_d))
        del spec_v2_d["tables"]["orders"]["columns"]["note"]
        spec_v2 = parse_spec_dict(spec_v2_d)
        tinfo2 = introspect_spec_tables(db, spec_v2)
        mig = plan_spec_migration(
            spec, spec_v2, from_rev=1, table_info=tinfo2,
            external_roles=True, owner_mode="external", role_creator="cloud_iac",
        )
        with psycopg.connect(pg.dsn("cage_inst", "instpw", "t_cloud"), autocommit=True) as inst_c:
            assert _sqlstate(lambda: inst_c.execute(mig.sql)) == "42501"
        # After app_owner revokes SELECT(note), migration succeeds!
        with psycopg.connect(pg.dsn("app_owner", "apppw", "t_cloud"), autocommit=True) as own_c:
            own_c.execute(f'REVOKE SELECT (note) ON public.orders FROM "{r.reader_role("orders")}"')
        with psycopg.connect(pg.dsn("cage_inst", "instpw", "t_cloud"), autocommit=True) as inst_c:
            inst_c.execute(mig.sql)
        lock2 = capture_manifest_v7(aud_dsn, spec_v2)
        assert check_manifest_v7(aud_dsn, lock2, spec=spec_v2).exit_code == 0


@pytest.mark.needs_pg
def test_live_p4_b2_rpcs_and_p4_p3_no_silent_v04_fallback() -> None:
    with create_ephemeral_pg() as pg:
        db = _make_db(pg, "t_rpcs")
        with psycopg.connect(db, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner LOGIN PASSWORD 'apppw';")
            c.execute("""
                CREATE TABLE public.orders (
                  id text PRIMARY KEY, tenant_id text NOT NULL, status text NOT NULL,
                  total_cents bigint NOT NULL, refunded_cents bigint NOT NULL DEFAULT 0,
                  customer_email text NOT NULL, note text NOT NULL DEFAULT ''
                );
                ALTER TABLE public.orders OWNER TO app_owner;
                INSERT INTO public.orders VALUES ('r1', 'acme', 'shipped', 10000, 0, 'a@acme.io', 'ok');
            """)
        spec = parse_spec_dict(_order_spec_dict(prefix="rp"))
        tinfo = introspect_spec_tables(db, spec)
        comp = compile_spec(spec, table_info=tinfo)
        pw = LoginPasswords.generate()
        install_v5(db, comp, pw)
        r = comp.roles
        ex = PgCageV1Client(pg.dsn(r.exec, pw.exec, "t_rpcs"))
        ai = PgCageV1Client(pg.dsn(r.agent_issuer, pw.agent_issuer, "t_rpcs"))
        api = PgCageV1Client(pg.dsn(r.approver_issuer, pw.approver_issuer, "t_rpcs"))
        ap = PgCageV1Client(pg.dsn(r.approver, pw.approver, "t_rpcs"))
        wk = PgCageV1Client(pg.dsn(r.worker, pw.worker, "t_rpcs"))
        aud = PgCageV1Client(pg.dsn(r.auditor, pw.auditor, "t_rpcs"))

        tok_a = generate_token()
        tok_b = generate_token()
        ai.mint_agent_grant(tok_a, "acme", "shared-bot", ["verb:request_refund", "verb:hold_order"], 600, on_behalf_of="alice")
        ai.mint_agent_grant(tok_b, "acme", "shared-bot", ["verb:request_refund", "verb:hold_order"], 600, on_behalf_of="bob")
        tok_ap = generate_token()
        api.mint_approver_grant(tok_ap, "acme", "fin-1", ["approve:request_refund", "release:hold_order", "reconcile:request_refund"], 3600)

        a1 = ex.submit(tok_a, "request_refund", "op_rpc_1", subject={"id": "r1"}, args={"amount_cents": 8000, "reason": "damaged"})
        h1 = ex.submit(tok_a, "hold_order", "op_rpc_h1", subject={"id": "r1"}, args={"reason": "review"})
        assert a1["status"] == "AWAITING_APPROVAL" and h1["status"] == "ACTIVE"

        # Strict on_behalf_of isolation on action_status_v1 & action_status_by_uid_v1!
        assert ex.action_status(tok_a, "op_rpc_1")["status"] == "AWAITING_APPROVAL"
        assert ex.action_status_by_uid(tok_a, a1["action_uid"])["status"] == "AWAITING_APPROVAL"
        assert _sqlstate(lambda: ex.action_status(tok_b, "op_rpc_1")) == "P0404"
        assert _sqlstate(lambda: ex.action_status_by_uid(tok_b, a1["action_uid"])) == "P0404"

        # list_pending_v1 returns args + display_digest; decide_v1 enforces expected_display_digest!
        pend = ap.list_pending(tok_ap)
        pitems = pend["items"]
        assert len(pitems) == 1 and pitems[0]["args"]["amount_cents"] == 8000 and len(pitems[0]["display_digest"]) == 64
        assert _sqlstate(
            lambda: ap.decide(tok_ap, a1["action_uid"], "APPROVED", "bad digest", expected_display_digest="0" * 64)
        ) == "P0409"
        dec = ap.decide(tok_ap, a1["action_uid"], "APPROVED", "ok", expected_display_digest=pitems[0]["display_digest"])
        assert dec["decision"] == "APPROVED"

        # list_holds_v1 returns active hold; release it so worker can claim -> reconcile -> list_reconcile_v1!
        holds = ap.list_holds(tok_ap)
        hitems = holds["items"]
        assert len(hitems) == 1 and hitems[0]["action_uid"] == h1["action_uid"]
        ap.release_hold(tok_ap, h1["action_uid"], "cleared")
        c1 = wk.claim("request_refund", 30)
        assert c1 is not None
        wk.fail(c1["action_uid"], c1["claim_generation"], "timeout", permanent=True, uncertain=True)
        recs = ap.list_reconcile(tok_ap)
        ritems = recs["items"]
        assert len(ritems) == 1 and ritems[0]["action_uid"] == a1["action_uid"]

        # queue_metrics_v1 returns zero-PII counters for auditor ONLY!
        qm = aud.queue_metrics()
        assert qm["ok"] is True and qm["totals"]["reconcile_required"] == 1
        assert _sqlstate(lambda: ex.queue_metrics()) == "42501"

        # pgcage lock without --spec refuses cleanly!
        with pytest.raises(SystemExit, match="lock needs --spec"):
            cli.main(["lock", "--dsn", pg.dsn(r.auditor, pw.auditor, "t_rpcs")])


@pytest.mark.needs_pg
def test_live_p2_three_path_parity_trylock_and_clone_disarm_rebind(tmp_path: Path) -> None:
    with create_ephemeral_pg() as pg:
        # Non-queuing pg_try_advisory_xact_lock + clone fence + disarm + rebind + --no-acl structured FAIL!
        db1 = _make_db(pg, "t_prod")
        with psycopg.connect(db1, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner LOGIN PASSWORD 'apppw';")
            c.execute("""
                CREATE TABLE public.orders (
                  id text PRIMARY KEY, tenant_id text NOT NULL, status text NOT NULL,
                  total_cents bigint NOT NULL, refunded_cents bigint NOT NULL DEFAULT 0,
                  customer_email text NOT NULL, note text NOT NULL DEFAULT ''
                );
                ALTER TABLE public.orders OWNER TO app_owner;
                INSERT INTO public.orders VALUES
                  ('p1', 'acme', 'shipped', 10000, 0, 'a@acme.io', 'ok'),
                  ('p2', 'acme', 'shipped', 10000, 0, 'b@acme.io', 'ok'),
                  ('p3', 'acme', 'shipped', 10000, 0, 'c@acme.io', 'ok'),
                  ('p4', 'acme', 'shipped', 10000, 0, 'd@acme.io', 'ok');
            """)
        spec = parse_spec_dict(_order_spec_dict(prefix="pr"))
        tinfo = introspect_spec_tables(db1, spec)
        comp = compile_spec(spec, table_info=tinfo)
        pw = LoginPasswords.generate()
        install_v5(db1, comp, pw)
        r = comp.roles
        aud_dsn1 = pg.dsn(r.auditor, pw.auditor, "t_prod")
        lock1 = capture_manifest_v7(aud_dsn1, spec)
        assert check_manifest_v7(aud_dsn1, lock1, spec=spec).exit_code == 0

        # Non-queuing migration lock test: hold shared coord lock -> concurrent submit_v1 MUST NOT block while migration fails cleanly!
        ckey = advisory_lock_key(spec.role_prefix)
        spec_v2_d = _order_spec_dict(prefix="pr")
        spec_v2_d["pools"]["refunds"]["cap"] = 40000
        spec_v2 = parse_spec_dict(spec_v2_d)
        mig_busy = plan_spec_migration(spec, spec_v2, from_rev=1, table_info=tinfo, lock_budget_seconds=1)
        ai1 = PgCageV1Client(pg.dsn(r.agent_issuer, pw.agent_issuer, "t_prod"))
        ex1 = PgCageV1Client(pg.dsn(r.exec, pw.exec, "t_prod"))
        wk1 = PgCageV1Client(pg.dsn(r.worker, pw.worker, "t_prod"))
        tok1 = generate_token()
        ai1.mint_agent_grant(tok1, "acme", "prod-bot", ["verb:request_refund", "verb:hold_order", "read:get_order", "read:list_orders"], 600)

        mig_err: list[str] = []
        with psycopg.connect(db1, autocommit=False) as holder:
            holder.execute("LOCK TABLE ONLY pgcage.coord_lock IN ACCESS SHARE MODE")
            try:
                def _run_mig() -> None:
                    try:
                        with psycopg.connect(db1, autocommit=True) as mc:
                            mc.execute(mig_busy.sql)
                    except psycopg.Error as exc:
                        mig_err.append(exc.sqlstate or "")

                t = threading.Thread(target=_run_mig)
                t.start()
                time.sleep(0.15)
                # Concurrent submit_v1 succeeds immediately (ZERO FIFO convoy stall!)
                a_live = ex1.submit(tok1, "request_refund", "op_convoy_ok", subject={"id": "p1"}, args={"amount_cents": 1000})
                assert a_live["status"] == "APPROVED"
                t.join(timeout=5)
                assert mig_err == ["55P03"]
            finally:
                holder.rollback()

        # Populate live actions in all 4 in-flight states before cloning!
        ex1.submit(tok1, "request_refund", "op_cl_wait", subject={"id": "p2"}, args={"amount_cents": 8000})  # AWAITING_APPROVAL
        ex1.submit(tok1, "request_refund", "op_cl_appr", subject={"id": "p3"}, args={"amount_cents": 1000})  # APPROVED
        ex1.submit(tok1, "hold_order", "op_cl_hold", subject={"id": "p4"}, args={"reason": "h"})             # ACTIVE
        claimed_p1 = wk1.claim("request_refund", 30)                                                         # CLAIMED
        assert claimed_p1 is not None

        # Dump t_prod and restore into TWO clones: t_clone_disarm and t_clone_rebind (+ t_clone_noacl)
        dump_file = tmp_path / "prod.sql"
        pg_env = dict(pg.env)
        pg_env.update({"PGHOST": str(pg.sock_dir), "PGPORT": "5432", "PGUSER": pg.superuser, "PGPASSWORD": pg.superuser_password})
        subprocess.run([str(pg.bin_dir / "pg_dump"), "-f", str(dump_file), "t_prod"], env=pg_env, check=True)

        db_dis = _make_db(pg, "t_clone_disarm")
        subprocess.run([str(pg.bin_dir / "psql"), "-q", "-v", "ON_ERROR_STOP=1", "-d", "t_clone_disarm", "-f", str(dump_file)], env=pg_env, check=True)

        # Undisarmed clone MUST block ALL mutating RPCs with CLONE_OR_RESTORE_FENCE (55000) & fail check!
        ex_dis = PgCageV1Client(pg.dsn(r.exec, pw.exec, "t_clone_disarm"))
        wk_dis = PgCageV1Client(pg.dsn(r.worker, pw.worker, "t_clone_disarm"))
        ai_dis = PgCageV1Client(pg.dsn(r.agent_issuer, pw.agent_issuer, "t_clone_disarm"))
        adm_dis = PgCageV1Client(pg.dsn(r.admin, pw.admin, "t_clone_disarm"))
        aud_dis = pg.dsn(r.auditor, pw.auditor, "t_clone_disarm")
        assert _sqlstate(lambda: ex_dis.submit(tok1, "request_refund", "op_fence_1", subject={"id": "p2"}, args={"amount_cents": 100})) == "55000"
        assert _sqlstate(lambda: wk_dis.claim("request_refund", 30)) == "55000"
        assert _sqlstate(lambda: wk_dis.expire_stale(10)) == "55000"
        assert _sqlstate(lambda: ai_dis.mint_agent_grant(generate_token(), "acme", "clone-bot", ["verb:request_refund"], 60)) == "55000"
        assert _sqlstate(lambda: ai_dis.revoke_agent_grant(tok1)) == "55000"
        assert _sqlstate(lambda: adm_dis.set_tenant_limits("acme", "refunds", paused=True, reason="clone")) == "55000"
        chk_undis = check_manifest_v7(aud_dis, lock1, spec=spec)
        assert chk_undis.exit_code == 1
        assert "ENVIRONMENT_IDENTITY_MISMATCH" in {f.code for f in chk_undis.findings}

        # Run pgcage disarm -> revokes grants, transitions all live actions legally, rotates installation_id, 0 invariants!
        with psycopg.connect(db_dis, autocommit=True) as sc:
            sc.execute(render_disarm_sql(spec))
        assert _sqlstate(lambda: ex_dis.get(tok1, "get_order", {"id": "p1"})) == "28000"
        lock_dis = capture_manifest_v7(aud_dis, spec)
        assert lock_dis["environment"]["identity"]["installation_id"] != lock1["environment"]["identity"]["installation_id"]
        chk_dis = check_manifest_v7(aud_dis, lock_dis, spec=spec)
        assert chk_dis.exit_code == 0, chk_dis.to_dict()

        # Second clone -> pgcage rebind (preserves grants & actions) + check --portable-lock passes with WARN!
        db_reb = _make_db(pg, "t_clone_rebind")
        subprocess.run([str(pg.bin_dir / "psql"), "-q", "-v", "ON_ERROR_STOP=1", "-d", "t_clone_rebind", "-f", str(dump_file)], env=pg_env, check=True)
        with psycopg.connect(db_reb, autocommit=True) as sc:
            sc.execute(render_rebind_sql(spec))
        ex_reb = PgCageV1Client(pg.dsn(r.exec, pw.exec, "t_clone_rebind"))
        aud_reb = pg.dsn(r.auditor, pw.auditor, "t_clone_rebind")
        assert ex_reb.get(tok1, "get_order", {"id": "p1"})["row"]["id"] == "p1"
        chk_port = check_manifest_v7(aud_reb, lock1, spec=spec, portable_lock=True)
        assert chk_port.exit_code == 0, chk_port.to_dict()
        assert "PORTABLE_LOCK_IDENTITY_DIFFERENT" in {f.code for f in chk_port.findings if f.severity == "WARN"}

        # Third clone: --no-owner --no-acl restore returns structured FAIL (NO uncaught psycopg traceback!)
        dump_noacl = tmp_path / "prod_noacl.sql"
        subprocess.run([str(pg.bin_dir / "pg_dump"), "--no-owner", "--no-acl", "-f", str(dump_noacl), "t_prod"], env=pg_env, check=True)
        _make_db(pg, "t_clone_noacl")
        subprocess.run([str(pg.bin_dir / "psql"), "-q", "-v", "ON_ERROR_STOP=1", "-d", "t_clone_noacl", "-f", str(dump_noacl)], env=pg_env, check=True)
        chk_noacl = check_manifest_v7(pg.dsn(r.auditor, pw.auditor, "t_clone_noacl"), lock1, spec=spec)
        assert chk_noacl.status == "FAIL" and chk_noacl.exit_code == 1


def test_offline_stage4_diff_role_limits_and_tenant_col_revoke(tmp_path: Path) -> None:
    """Offline Stage 4 convergence regressions (Neon B2/B3/M3, Opus #11)."""
    from pgcage.compiler import TableCatalogInfo
    from pgcage.migrator import diff_specs
    from pgcage.mcp_server import load_grant_token

    base = _order_spec_dict(prefix="s4")
    s_base = parse_spec_dict(base)

    # Neon B2: adding [roles.limits] relaxes exact lock pinning -> LOOSENING; widening -> LOOSENING; narrowing -> TIGHTENING
    with_rl = _order_spec_dict(prefix="s4")
    with_rl["roles"] = {"limits": {"max_password_validity": "24h", "connlimit": {"worker": [2, 10]}}}
    s_rl = parse_spec_dict(with_rl)
    d_add = diff_specs(s_base, s_rl)
    assert d_add.loosenings and not d_add.refused

    wider_rl = _order_spec_dict(prefix="s4")
    wider_rl["roles"] = {"limits": {"max_password_validity": "72h", "connlimit": {"worker": [1, 20]}}}
    s_wider = parse_spec_dict(wider_rl)
    d_widen = diff_specs(s_rl, s_wider)
    assert len(d_widen.loosenings) >= 2 and not d_widen.refused

    tighter_rl = _order_spec_dict(prefix="s4")
    tighter_rl["roles"] = {"limits": {"max_password_validity": "12h", "connlimit": {"worker": [4, 8]}}}
    s_tight = parse_spec_dict(tighter_rl)
    d_tight = diff_specs(s_rl, s_tight)
    assert not d_tight.loosenings and not d_tight.refused and d_tight.max_severity == "TIGHTENING"

    # Neon B3: removing tenant_column from [tables.<t>.columns] must NOT emit REVOKE SELECT (tenant_id)!
    s_no_tcol_d = _order_spec_dict(prefix="s4")
    s_no_tcol_d["tables"]["orders"]["columns"].pop("tenant_id")
    s_no_tcol = parse_spec_dict(s_no_tcol_d)
    tinfo = {
        "orders": TableCatalogInfo(
            col_types={
                "id": "text", "tenant_id": "text", "status": "text",
                "total_cents": "bigint", "refunded_cents": "bigint",
                "customer_email": "text", "note": "text",
            },
            not_null=frozenset({"id", "tenant_id", "status", "total_cents", "refunded_cents", "customer_email", "note"}),
            rls_enabled=False,
        )
    }
    mig_tcol = plan_spec_migration(s_base, s_no_tcol, from_rev=1, table_info=tinfo)
    assert "REVOKE SELECT" not in mig_tcol.sql

    # Sol S4B #1: _norm_check_expr MUST NOT strip 'pg_catalog.' inside single-quoted string literals!
    from pgcage.v5_manifest import _norm_check_expr
    assert _norm_check_expr("WHERE (status = 'pg_catalog.ACTIVE'::pg_catalog.text)") == "where (status = 'pg_catalog.ACTIVE'::text)"
    assert _norm_check_expr("WHERE (status = 'ACTIVE'::pg_catalog.text)") == "where (status = 'ACTIVE'::text)"
    assert _norm_check_expr("WHERE (status = 'pg_catalog.ACTIVE'::text)") != _norm_check_expr("WHERE (status = 'ACTIVE'::text)")

    # Opus #11: --allow-k8s-secret-symlink accepts group-readable 0640/0440 when GID matches, still rejects world-readable 0644!
    k8s_dir = tmp_path / "k8s_secret"
    data_dir = k8s_dir / "..data_ts"
    data_dir.mkdir(parents=True)
    real_tok = data_dir / "grant.token"
    valid_tok = generate_token()
    real_tok.write_text(valid_tok + "\n", encoding="utf-8")
    os.chmod(real_tok, 0o440)
    link_tok = k8s_dir / "grant.token"
    link_tok.symlink_to(real_tok)
    assert load_grant_token(token_file=link_tok, allow_k8s_symlink=True) == valid_tok
    os.chmod(real_tok, 0o644)
    with pytest.raises(ValueError, match="0640/0440"):
        load_grant_token(token_file=link_tok, allow_k8s_symlink=True)


@pytest.mark.needs_pg
def test_live_stage4_convergence_regressions(tmp_path: Path) -> None:
    """Live PG 18.7 regression tests closing EVERY Stage 4 blocker (Opus #1/#2/#4/#5/#6/#7, Sol #1-#4, Neon B1/B4)."""
    import hashlib
    import pgcage.v5_manifest as v5m

    with create_ephemeral_pg() as pg:
        db = _make_db(pg, "t_s4_live")
        with psycopg.connect(db, autocommit=True) as c:
            c.execute("CREATE ROLE s4_app_owner LOGIN PASSWORD 'apppw';")
            c.execute("CREATE ROLE cloud_iac LOGIN CREATEROLE PASSWORD 'iacpw';")
            c.execute("CREATE ROLE mallory LOGIN PASSWORD 'malpw';")
            c.execute("CREATE SCHEMA mallory AUTHORIZATION mallory;")
            c.execute("""
                CREATE TYPE public.order_status AS ENUM ('queued', 'shipped', 'cancelled');
                ALTER TYPE public.order_status OWNER TO s4_app_owner;
                CREATE TABLE public.orders (
                  id text PRIMARY KEY,
                  tenant_id text NOT NULL,
                  status public.order_status NOT NULL,
                  total_cents bigint NOT NULL,
                  refunded_cents bigint NOT NULL DEFAULT 0,
                  customer_email text NOT NULL,
                  note text NOT NULL DEFAULT ''
                );
                ALTER TABLE public.orders OWNER TO s4_app_owner;
                INSERT INTO public.orders VALUES
                  ('s1', 'acme', 'shipped', 10000, 0, 'a@acme.io', 'ok'),
                  ('s2', 'acme', 'shipped', 10000, 0, 'b@acme.io', 'ok'),
                  ('s3', 'acme', 'shipped', 10000, 0, 'c@acme.io', 'ok'),
                  ('s4', 'acme', 'shipped', 10000, 0, 'd@acme.io', 'ok');
            """)

        spec_d = _order_spec_dict(prefix="s4")
        spec_d["tables"]["orders"]["owner"] = "s4_app_owner"
        spec_d["verbs"]["request_refund"]["requires_projection"] = True
        spec_d["projectors"] = {"s4_app_owner": {"bindings": ["orders"]}}
        spec = parse_spec_dict(spec_d)
        tinfo = introspect_spec_tables(db, spec)
        comp = compile_spec(spec, table_info=tinfo, external_roles=False, owner_mode="set_role", role_creator="cloud_iac")
        pw = LoginPasswords.generate()
        # Pre-create roles as cloud_iac? Easier: install normally with role_creator=None first, and test role_creator separately,
        # OR create roles as cloud_iac right here so we also test Opus #6 live!
        with psycopg.connect(pg.dsn("cloud_iac", "iacpw", "t_s4_live"), autocommit=True) as ic:
            ic.execute(comp.roles_sql)
            # Set login passwords via cloud_iac (as Terraform/IaC does in --external-roles mode)
            for kind, rn in [
                ("exec", comp.roles.exec), ("approver", comp.roles.approver), ("worker", comp.roles.worker),
                ("agent_issuer", comp.roles.agent_issuer), ("approver_issuer", comp.roles.approver_issuer),
                ("admin", comp.roles.admin), ("auditor", comp.roles.auditor),
            ]:
                ic.execute(
                    psycopg.sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                        psycopg.sql.Identifier(rn), psycopg.sql.Literal(getattr(pw, kind))
                    )
                )
        comp_ext = compile_spec(spec, table_info=tinfo, external_roles=True, owner_mode="set_role", role_creator="cloud_iac")
        install_v5(db, comp_ext, pw, external_roles=True)
        r = comp_ext.roles
        aud_dsn = pg.dsn(r.auditor, pw.auditor, "t_s4_live")
        ex = PgCageV1Client(pg.dsn(r.exec, pw.exec, "t_s4_live"))
        ai = PgCageV1Client(pg.dsn(r.agent_issuer, pw.agent_issuer, "t_s4_live"))
        api = PgCageV1Client(pg.dsn(r.approver_issuer, pw.approver_issuer, "t_s4_live"))
        ap = PgCageV1Client(pg.dsn(r.approver, pw.approver, "t_s4_live"))
        wk = PgCageV1Client(pg.dsn(r.worker, pw.worker, "t_s4_live"))
        proj_dsn = pg.dsn("s4_app_owner", "apppw", "t_s4_live")

        lock = capture_manifest_v7(aud_dsn, spec)
        assert check_manifest_v7(aud_dsn, lock, spec=spec).exit_code == 0

        # --- Opus #1 + Neon B1: Projected CLAIMED sibling NOT double-counted in claim_v1 or decide_v1; claim_v1 exposes receipt fields ---
        tok = generate_token()
        ai.mint_agent_grant(tok, "acme", "bot-s4", ["verb:request_refund", "read:get_order", "read:list_orders"], 600)
        tok_ap = generate_token()
        api.mint_approver_grant(tok_ap, "acme", "fin-s4", ["approve:request_refund"], 3600)

        a1 = ex.submit(tok, "request_refund", "op_sib_a1", subject={"id": "s1"}, args={"amount_cents": 4000})
        b1 = ex.submit(tok, "request_refund", "op_sib_b1", subject={"id": "s1"}, args={"amount_cents": 4000})
        assert a1["status"] == "APPROVED" and b1["status"] == "APPROVED"
        c_a1 = wk.claim("request_refund", 30)
        assert c_a1 is not None and c_a1["action_uid"] == a1["action_uid"]
        assert c_a1["has_projection_receipt"] is False and c_a1["projection_provider_ref"] is None
        project_and_record_atomically(
            proj_dsn, c_a1["action_uid"], c_a1["claim_generation"], "ref_sib_a1",
            lambda conn, tup: conn.execute(
                "UPDATE public.orders SET refunded_cents = refunded_cents + %s WHERE id = 's1'",
                (tup["amount"],),
            ),
        )
        # While a1 is STILL CLAIMED with receipt, sibling b1 MUST claim cleanly (NOT double-counted / NOT FAILED)!
        c_b1 = wk.claim("request_refund", 30)
        assert c_b1 is not None and c_b1["action_uid"] == b1["action_uid"]
        # Also verify recovery claim exposes has_projection_receipt=True & projection_provider_ref (Neon B1)!
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("UPDATE pgcage.actions SET claimed_until = clock_timestamp() - interval '5 seconds' WHERE action_uid = %s", (a1["action_uid"],))
        c_a1_rec = wk.claim("request_refund", 30)
        assert c_a1_rec is not None and c_a1_rec["action_uid"] == a1["action_uid"]
        assert c_a1_rec["recovery_only"] is True
        assert c_a1_rec["has_projection_receipt"] is True
        assert c_a1_rec["projection_provider_ref"] == "ref_sib_a1"
        assert wk.finish(c_a1_rec["action_uid"], c_a1_rec["claim_generation"], "ref_sib_a1") is True
        assert wk.fail(c_b1["action_uid"], c_b1["claim_generation"], "done", permanent=True, uncertain=False) == "FAILED"

        # Same sibling double-count check in decide_v1 + canonical display_digest format check (Neon B4)!
        a2 = ex.submit(tok, "request_refund", "op_sib_a2", subject={"id": "s2"}, args={"amount_cents": 3000})
        b2 = ex.submit(tok, "request_refund", "op_sib_b2", subject={"id": "s2"}, args={"amount_cents": 6000})
        assert a2["status"] == "APPROVED" and b2["status"] == "AWAITING_APPROVAL"
        c_a2 = wk.claim("request_refund", 30)
        project_and_record_atomically(
            proj_dsn, c_a2["action_uid"], c_a2["claim_generation"], "ref_sib_a2",
            lambda conn, tup: conn.execute(
                "UPDATE public.orders SET refunded_cents = refunded_cents + %s WHERE id = 's2'",
                (tup["amount"],),
            ),
        )
        pend = ap.list_pending(tok_ap, verb="request_refund")
        p_item = next(it for it in pend["items"] if it["action_uid"] == b2["action_uid"])
        exp_dig = hashlib.sha256(
            f"{p_item['action_uid']}|{p_item['tenant_id']}|{p_item['verb']}|{p_item['subject_key']}|{p_item['amount']}|{json.dumps(p_item['args'], separators=(', ', ': '))}".encode("utf-8")
        ).hexdigest()
        assert p_item["display_digest"] == exp_dig
        # Exact digest verified by passing p_item["display_digest"] directly to decide_v1 while a2 is projected-but-CLAIMED!
        dec_b2 = ap.decide(tok_ap, b2["action_uid"], "APPROVED", "legit sibling", expected_display_digest=p_item["display_digest"])
        assert dec_b2["decision"] == "APPROVED"
        assert wk.finish(c_a2["action_uid"], c_a2["claim_generation"], "ref_sib_a2") is True
        c_b2 = wk.claim("request_refund", 30)
        assert c_b2 is not None and wk.fail(c_b2["action_uid"], c_b2["claim_generation"], "cleanup", permanent=True, uncertain=False) == "FAILED"

        # --- Opus #2: Definite transient fail(permanent=False, uncertain=False) retry STILL rechecks P3-4 & cancels on P3-5 ---
        d1 = ex.submit(tok, "request_refund", "op_retry_p34", subject={"id": "s3"}, args={"amount_cents": 2000})
        c_d1 = wk.claim("request_refund", 30)
        assert c_d1 is not None and c_d1["action_uid"] == d1["action_uid"]
        assert wk.fail(c_d1["action_uid"], c_d1["claim_generation"], "transient_net", permanent=False, uncertain=False) == "APPROVED"
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("UPDATE public.orders SET status = 'cancelled' WHERE id = 's3'")
        assert wk.claim("request_refund", 30) is None
        assert ex.action_status(tok, "op_retry_p34")["status"] == "FAILED"

        tok_rev = generate_token()
        ai.mint_agent_grant(tok_rev, "acme", "bot-rev-retry", ["verb:request_refund"], 600)
        e1 = ex.submit(tok_rev, "request_refund", "op_retry_p35", subject={"id": "s4"}, args={"amount_cents": 2000})
        c_e1 = wk.claim("request_refund", 30)
        assert c_e1 is not None and c_e1["action_uid"] == e1["action_uid"]
        assert wk.fail(c_e1["action_uid"], c_e1["claim_generation"], "transient_net", permanent=False, uncertain=False) == "APPROVED"
        assert ai.revoke_agent_grant(tok_rev) is True
        assert wk.claim("request_refund", 30) is None
        with psycopg.connect(db, autocommit=True) as sc:
            assert sc.execute("SELECT status FROM pgcage.actions WHERE action_uid = %s", (e1["action_uid"],)).fetchone()[0] == "FAILED"

        # --- Opus #5: Unrelated mallory CREATE OPERATOR on ENUM does NOT DoS get_v1/submit_v1/check ---
        with psycopg.connect(pg.dsn("mallory", "malpw", "t_s4_live"), autocommit=True) as mc:
            mc.execute("""
                CREATE FUNCTION mallory.noop_eq(public.order_status, public.order_status) RETURNS boolean
                LANGUAGE sql IMMUTABLE AS 'SELECT true';
                CREATE OPERATOR mallory.=== (LEFTARG = public.order_status, RIGHTARG = public.order_status, PROCEDURE = mallory.noop_eq);
            """)
        assert ex.get(tok, "get_order", {"id": "s4"})["row"]["status"] == "shipped"
        assert check_manifest_v7(aud_dsn, lock, spec=spec).exit_code == 0

        # --- Opus #6: Inbound membership into pinned role_creator FAILS capture & check ---
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("GRANT cloud_iac TO mallory WITH SET TRUE;")
        chk_rc = check_manifest_v7(aud_dsn, lock, spec=spec)
        assert chk_rc.exit_code == 1
        assert "ROLE_CREATOR_INBOUND_MEMBERSHIP" in {f.code for f in chk_rc.findings}
        with pytest.raises(ValueError, match="ROLE_CREATOR_INBOUND_MEMBERSHIP"):
            capture_manifest_v7(aud_dsn, spec)
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("REVOKE cloud_iac FROM mallory;")
        assert check_manifest_v7(aud_dsn, lock, spec=spec).exit_code == 0

        # --- Opus #4 + Sol #1: Byte-exact view parity rejects subtle WHERE false AND & WHERE a.id < 0 forgeries ---
        orig_vdef = None
        with psycopg.connect(db, autocommit=True) as sc:
            orig_vdef = sc.execute("SELECT pg_get_viewdef('pgcage.v_ledger_invariants'::regclass, true)").fetchone()[0]
            # Tamper 1: single-counter `WHERE false AND ...`
            forged1 = orig_vdef.replace("a.approved_by IS NOT NULL", "false AND a.approved_by IS NOT NULL", 1)
            assert forged1 != orig_vdef
            sc.execute(f"SET ROLE {r.owner}; CREATE OR REPLACE VIEW pgcage.v_ledger_invariants WITH (security_barrier = true) AS {forged1}; RESET ROLE;")
        with pytest.raises(ValueError, match="INVARIANT_VIEW_TRUTH_VIOLATION"):
            capture_manifest_v7(aud_dsn, spec)
        chk_f1 = check_manifest_v7(aud_dsn, lock, spec=spec)
        assert chk_f1.exit_code == 1 and "INVARIANT_VIEW_TRUTH_VIOLATION" in {f.code for f in chk_f1.findings}
        # Tamper 2: whole-view `WHERE a.id < 0` forgery (Opus #4)
        with psycopg.connect(db, autocommit=True) as sc:
            forged2 = orig_vdef.replace("CROSS JOIN meta_rev mr", "CROSS JOIN meta_rev mr WHERE a.id < 0", 1)
            if forged2 != orig_vdef:
                sc.execute(f"SET ROLE {r.owner}; CREATE OR REPLACE VIEW pgcage.v_ledger_invariants WITH (security_barrier = true) AS {forged2}; RESET ROLE;")
                with pytest.raises(ValueError, match="INVARIANT_VIEW_TRUTH_VIOLATION"):
                    capture_manifest_v7(aud_dsn, spec)
                chk_f2 = check_manifest_v7(aud_dsn, lock, spec=spec)
                assert chk_f2.exit_code == 1 and "INVARIANT_VIEW_TRUTH_VIOLATION" in {f.code for f in chk_f2.findings}
            sc.execute(f"SET ROLE {r.owner}; CREATE OR REPLACE VIEW pgcage.v_ledger_invariants WITH (security_barrier = true) AS {orig_vdef}; RESET ROLE;")
        assert check_manifest_v7(aud_dsn, lock, spec=spec).exit_code == 0

        # --- S4B-1 (Opus Stage 4B): 20 stuck retried acme rows MUST NOT starve beta AND expire cleanly past TTL ---
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("INSERT INTO public.orders VALUES ('s_beta', 'beta', 'shipped', 10000, 0, 'b@beta.io', 'ok');")
            sc.execute("INSERT INTO public.orders VALUES ('s_acme_20', 'acme', 'shipped', 100000, 0, 'a20@acme.io', 'ok');")
        adm = PgCageV1Client(pg.dsn(r.admin, pw.admin, "t_s4_live"))
        adm.set_tenant_limits("acme", "refunds", cap_units=500000, cap_count=100, reason="s4b1_test")
        tok_acme20 = generate_token()
        ai.mint_agent_grant(tok_acme20, "acme", "bot-a20", ["verb:request_refund"], 600)
        tok_beta = generate_token()
        ai.mint_agent_grant(tok_beta, "beta", "bot-beta", ["verb:request_refund"], 600)
        acme_uids: list[str] = []
        for idx in range(21):
            a_i = ex.submit(tok_acme20, "request_refund", f"op_s4b1_a_{idx:02d}", subject={"id": "s_acme_20"}, args={"amount_cents": 1000})
            assert a_i["status"] == "APPROVED"
            acme_uids.append(a_i["action_uid"])
        claimed_21 = [wk.claim("request_refund", 30) for _ in range(21)]
        assert all(c is not None for c in claimed_21)
        for c_i in claimed_21:
            assert wk.fail(c_i["action_uid"], c_i["claim_generation"], "net_blip", permanent=False, uncertain=False) == "APPROVED"
        b_valid = ex.submit(tok_beta, "request_refund", "op_s4b1_beta", subject={"id": "s_beta"}, args={"amount_cents": 1000})
        assert b_valid["status"] == "APPROVED"
        # Out-of-band refund exhausts s_acme_20 balance so all 21 acme retried rows hit GUARD_EXCEEDED!
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("UPDATE public.orders SET refunded_cents = 100000 WHERE id = 's_acme_20'")
        # Keyset pagination in claim_v1 MUST skip past all 21 acme rows and immediately claim beta's action!
        c_beta = wk.claim("request_refund", 30)
        assert c_beta is not None and c_beta["action_uid"] == b_valid["action_uid"]
        assert wk.fail(c_beta["action_uid"], c_beta["claim_generation"], "done", permanent=True, uncertain=False) == "FAILED"
        # Age TTL on the 21 clean retried acme rows -> expire_stale_v1 sweeps ALL 21 cleanly to EXPIRED!
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("UPDATE pgcage.actions SET expires_at = clock_timestamp() - interval '5 seconds' WHERE action_uid = ANY (%s::uuid[])", (acme_uids,))
        assert wk.expire_stale(50) >= 21
        with psycopg.connect(db, autocommit=True) as sc:
            rem = sc.execute("SELECT count(*) FROM pgcage.actions WHERE action_uid = ANY (%s::uuid[]) AND status <> 'EXPIRED'", (acme_uids,)).fetchone()[0]
            assert rem == 0
        # Restore raised tenant limit before continuing
        adm.set_tenant_limits("acme", "refunds", clear_caps=True, reason="s4b1_cleanup")
        assert check_manifest_v7(aud_dsn, lock, spec=spec).exit_code == 0

        # --- Sol #2: CLI-only patch bump recapture does NOT trigger ENGINE_VERSION_DOWNGRADE; v1 lock rejected cleanly ---
        orig_ver = v5m.PGCAGE_VERSION
        try:
            v5m.PGCAGE_VERSION = "0.5.9"
            lock_recap = capture_manifest_v7(aud_dsn, spec)
            assert lock_recap["compiled"]["engine_version"] == orig_ver
            assert check_manifest_v7(aud_dsn, lock_recap, spec=spec).exit_code == 0
        finally:
            v5m.PGCAGE_VERSION = orig_ver
        v1_lock = json.loads(json.dumps(lock))
        v1_lock["compiled"]["contract_format"] = 1
        chk_v1 = check_manifest_v7(aud_dsn, v1_lock, spec=spec)
        assert chk_v1.exit_code == 1 and "LEGACY_LOCK_REQUIRES_REFRESH" in {f.code for f in chk_v1.findings}

        # --- Opus #7 + Sol #4: disarm refuses live non-clone unless force_on_live=True & quarantines uncertain APPROVED work ---
        u1 = ex.submit(tok, "request_refund", "op_unc_disarm", subject={"id": "s4"}, args={"amount_cents": 1500})
        c_u1 = wk.claim("request_refund", 30)
        assert c_u1 is not None and c_u1["action_uid"] == u1["action_uid"]
        # Uncertain failure puts row back in APPROVED with dispatch_uncertain=true!
        assert wk.fail(c_u1["action_uid"], c_u1["claim_generation"], "provider_timeout", permanent=False, uncertain=True) == "APPROVED"
        # Refused on live DB without force_on_live=True!
        assert _sqlstate(lambda: psycopg.connect(db, autocommit=True).execute(render_disarm_sql(spec))) == "55000"
        # With force_on_live=True, uncertain APPROVED row is QUARANTINED to RECONCILE_REQUIRED (NOT expired!) and 0 invariants!
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute(render_disarm_sql(spec, force_on_live=True))
            st_after_dis = sc.execute("SELECT status, dispatch_uncertain FROM pgcage.actions WHERE action_uid = %s", (u1["action_uid"],)).fetchone()
            assert st_after_dis == ("RECONCILE_REQUIRED", True)
        lock_after_dis = capture_manifest_v7(aud_dsn, spec)
        assert check_manifest_v7(aud_dsn, lock_after_dis, spec=spec).exit_code == 0

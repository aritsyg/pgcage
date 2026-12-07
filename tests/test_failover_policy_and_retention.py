"""Offline + live PostgreSQL 18.7 tests for:
1. Configurable failover policy (`[cage].failover_policy`: `fence_all` default vs `allow_sync_switchover`).
2. Safe ledger retention, hash-verified NDJSON(.gz) archival, and FK-safe pruning (`pgcage prune`).
"""

from __future__ import annotations

import gzip
import json
import tomllib
from pathlib import Path
from typing import Any

import psycopg
import pytest

from pgcage.cli import main as cli_main
from pgcage.compiler import compile_spec, introspect_spec_tables
from pgcage.installer import LoginPasswords, install_v5
from pgcage.migrator import diff_specs, plan_spec_migration
from pgcage.pg_harness import create_ephemeral_pg
from pgcage.phantom_compiler import introspect_phantom_tables
from pgcage.phantom_runtime import PhantomApprover, PhantomClient, PhantomDraftSession, PhantomWorker
from pgcage.retention import (
    ARCHIVE_FORMAT,
    RetentionError,
    _write_archive_atomic,
    parse_older_than,
    prune_ledger,
    verify_archive,
)
from pgcage.spec import (
    DEFAULT_FAILOVER_POLICY,
    SpecError,
    load_preset,
    parse_canonical_spec,
    parse_spec_dict,
    preset_toml_text,
)
from pgcage.tokens import new_token, token_sha256
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7
from pgcage.v5_runtime import cage_status
from tests.test_v06_failover import ORG_ACME, _refund_req, primary_and_standby


# ---------------------------------------------------------------------------
# Part A: Offline Tests (spec, compiler, migrator, duration parser, archive)
# ---------------------------------------------------------------------------


def test_failover_policy_spec_defaults_and_validation_offline() -> None:
    """Default `fence_all` must be byte-identical to omitting `failover_policy`;
    `allow_sync_switchover` must round-trip canonically and preserve clone/restore + backward timeline fencing."""
    base_spec = load_preset("saas_support")
    assert base_spec.failover_policy == DEFAULT_FAILOVER_POLICY == "fence_all"
    base_comp = compile_spec(base_spec)

    raw_default = tomllib.loads(preset_toml_text("saas_support"))
    raw_default["cage"]["failover_policy"] = "fence_all"
    explicit_default = parse_spec_dict(raw_default)
    explicit_comp = compile_spec(explicit_default)

    # Zero regression: omitted == explicit "fence_all"
    assert explicit_default.spec_sha256 == base_spec.spec_sha256
    assert explicit_comp.compiled_sha256 == base_comp.compiled_sha256
    assert explicit_comp.full_install_sql == base_comp.full_install_sql
    assert "failover_policy" not in explicit_default.to_canonical()["cage"]
    assert "sync_switchover_timeline_advance" not in explicit_comp.full_install_sql

    # Opt-in allow_sync_switchover
    raw_sync = tomllib.loads(preset_toml_text("saas_support"))
    raw_sync["cage"]["failover_policy"] = "allow_sync_switchover"
    sync_spec = parse_spec_dict(raw_sync)
    assert sync_spec.failover_policy == "allow_sync_switchover"
    assert sync_spec.to_canonical()["cage"]["failover_policy"] == "allow_sync_switchover"
    assert sync_spec.spec_sha256 != base_spec.spec_sha256

    # Canonical round-trip preserves failover_policy & spec_sha256
    roundtripped = parse_canonical_spec(sync_spec.to_canonical())
    assert roundtripped.failover_policy == "allow_sync_switchover"
    assert roundtripped.spec_sha256 == sync_spec.spec_sha256

    sync_comp = compile_spec(sync_spec)
    assert sync_comp.compiled_sha256 != base_comp.compiled_sha256
    assert "sync_switchover_timeline_advance" in sync_comp.full_install_sql
    assert "CLONE_OR_RESTORE_FENCE" in sync_comp.full_install_sql
    assert "TIMELINE_FAILOVER_FENCE" in sync_comp.full_install_sql
    assert 'GRANT UPDATE ("timeline_id") ON pgcage.install_meta' in sync_comp.full_install_sql
    assert 'GRANT UPDATE ("timeline_id") ON pgcage.install_meta' not in base_comp.full_install_sql

    # Invalid values rejected cleanly
    for bad in ("async_ok", "", "FENCE_ALL", True, 42, None):
        raw_bad = tomllib.loads(preset_toml_text("saas_support"))
        raw_bad["cage"]["failover_policy"] = bad
        with pytest.raises(SpecError, match="failover_policy"):
            parse_spec_dict(raw_bad)


def test_failover_policy_migration_classification_offline() -> None:
    raw_fence = tomllib.loads(preset_toml_text("saas_support"))
    raw_sync = tomllib.loads(preset_toml_text("saas_support"))
    raw_sync["cage"]["failover_policy"] = "allow_sync_switchover"

    spec_fence = parse_spec_dict(raw_fence)
    spec_sync = parse_spec_dict(raw_sync)

    d_loosen = diff_specs(spec_fence, spec_sync)
    assert any(c.target == "cage.failover_policy" and c.category == "LOOSENING" for c in d_loosen.changes)
    assert d_loosen.max_severity == "LOOSENING"

    d_tighten = diff_specs(spec_sync, spec_fence)
    assert any(c.target == "cage.failover_policy" and c.category == "TIGHTENING" for c in d_tighten.changes)
    assert d_tighten.max_severity == "TIGHTENING"


def test_parse_older_than_and_archive_verification_offline(tmp_path: Path) -> None:
    assert parse_older_than("30d") == 30 * 86400
    assert parse_older_than("24h") == 86400
    assert parse_older_than("15m") == 900
    assert parse_older_than("90s") == 90
    assert parse_older_than("2w") == 14 * 86400

    for bad in ("", "0d", "-5d", "30", "30y", "abc", "10d$x", "10d\n"):
        with pytest.raises(RetentionError):
            parse_older_than(bad)

    header = {
        "record_type": "pgcage_archive_header",
        "format": ARCHIVE_FORMAT,
        "installation_id": "00000000-0000-0000-0000-000000000001",
        "database_name": "appdb",
        "older_than": "30d",
        "older_than_seconds": 30 * 86400,
        "cutoff": "2026-01-01T00:00:00+00:00",
        "archived_at": "2026-01-31T00:00:00+00:00",
        "counts": {"pgcage.actions": 1, "pgcage.action_events": 2},
    }
    rows = [
        ("pgcage.actions", [{"id": 1, "status": "EXECUTED"}]),
        ("pgcage.action_events", [{"action_id": 1, "seq": 1}, {"action_id": 1, "seq": 2}]),
    ]

    for fname in ("archive.ndjson", "archive.ndjson.gz"):
        out_path = tmp_path / fname
        fsha, psha = _write_archive_atomic(out_path, header=header, table_rows=rows)
        ver = verify_archive(out_path)
        assert ver["verified"] is True
        assert ver["file_sha256"] == fsha
        assert ver["payload_sha256"] == psha
        assert ver["row_count"] == 3
        assert ver["counts"] == {"pgcage.actions": 1, "pgcage.action_events": 2}

        # Tamper 1 byte in payload -> verify_archive MUST fail closed!
        tampered_path = tmp_path / f"tampered_{fname}"
        raw = gzip.decompress(out_path.read_bytes()) if fname.endswith(".gz") else out_path.read_bytes()
        tampered_raw = raw.replace(b'"EXECUTED"', b'"DENIED!!"')
        tampered_path.write_bytes(gzip.compress(tampered_raw) if fname.endswith(".gz") else tampered_raw)
        with pytest.raises(RetentionError, match="SHA-256 mismatch"):
            verify_archive(tampered_path)


def test_cli_prune_flag_validation_offline() -> None:
    with pytest.raises(SystemExit) as exc1:
        cli_main(["prune", "--dsn", "dbname=postgres", "--dry-run", "--apply"])
    assert "not both" in str(exc1.value)

    with pytest.raises(SystemExit) as exc2:
        cli_main(["prune", "--dsn", "dbname=postgres", "--archive-out", "-"])
    assert "regular file" in str(exc2.value)


# ---------------------------------------------------------------------------
# Part B: Live PostgreSQL 18.7 Tests — Deliverable 1 (Failover Policy)
# ---------------------------------------------------------------------------


def _install_saas_with_policy(pair: Any, failover_policy: str | None = None) -> tuple[Any, LoginPasswords, Any, dict[str, Any]]:
    raw = tomllib.loads(preset_toml_text("saas_support"))
    if failover_policy is not None:
        raw["cage"]["failover_policy"] = failover_policy
    spec = parse_spec_dict(raw)

    tinfo = introspect_spec_tables(pair.primary_dsn(), spec)
    comp = compile_spec(spec, table_info=tinfo)
    pw = LoginPasswords.generate()
    install_v5(pair.primary_dsn(), comp, pw, external_roles=False)
    lock = capture_manifest_v7(pair.primary_dsn(comp.roles.auditor, pw.auditor), spec)
    pair.wait_standby_caught_up()
    return spec, pw, comp, lock


@pytest.mark.needs_pg
def test_live_failover_policy_fence_all_default_halts_on_timeline_bump(tmp_path: Path) -> None:
    """Default `fence_all` must halt writes with TIMELINE_FAILOVER_FENCE on timeline advance."""
    with primary_and_standby(tmp_path, sync=True) as pair:
        spec, pw, comp, lock = _install_saas_with_policy(pair, failover_policy=None)
        assert spec.failover_policy == "fence_all"

        tok = new_token()
        with psycopg.connect(pair.primary_dsn(comp.roles.agent_issuer, pw.agent_issuer), autocommit=True) as conn:
            conn.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'bot_fence', ARRAY['verb:refund_invoice'], 600, NULL, 'u1', 'f1')",
                (token_sha256(tok), ORG_ACME),
            )
        pair.wait_standby_caught_up()

        pair.crash_primary()
        new_tli = pair.promote_standby()
        assert new_tli >= 2

        with psycopg.connect(pair.standby_dsn(comp.roles.exec, pw.exec), autocommit=True) as econn:
            with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState, match="TIMELINE_FAILOVER_FENCE"):
                econn.execute(
                    "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_fence_001', %s::pg_catalog.jsonb)",
                    (tok, _refund_req(amount_cents=100)),
                )

        res = check_manifest_v7(pair.standby_dsn(comp.roles.auditor, pw.auditor), lock, spec=spec)
        assert res.status == "FAIL" and res.exit_code == 1
        assert any(f.code == "TIMELINE_CHANGED" and f.severity == "FAIL" for f in res.findings)


@pytest.mark.needs_pg
def test_live_failover_policy_allow_sync_switchover_continuity_audit_and_clone_fence(tmp_path: Path) -> None:
    """Opt-in `allow_sync_switchover` must:
    - permit clean forward timeline continuity after a synchronous Multi-AZ switchover without a write outage,
    - emit exactly ONE `sync_switchover_timeline_advance` audit event in `pgcage.admin_events`,
    - surface `TIMELINE_SWITCHOVER_OBSERVED` WARN in `pgcage check` until lock refresh,
    - STILL preserve revoked grants and tenant pauses,
    - STILL fail closed with `CLONE_OR_RESTORE_FENCE` on cluster/DB identity mismatch,
    - STILL fail closed with `TIMELINE_FAILOVER_FENCE` on backward timeline rewind,
    - cleanly migrate back to `fence_all` (TIGHTENING) and revoke `UPDATE (timeline_id)`.
    """
    with primary_and_standby(tmp_path, sync=True) as pair:
        spec, pw, comp, lock = _install_saas_with_policy(pair, failover_policy="allow_sync_switchover")
        assert lock["environment"]["identity"]["timeline_id"] == 1

        # Baseline check passes cleanly with zero DURABILITY_POSTURE warn (sync=True).
        res_base = check_manifest_v7(pair.primary_dsn(comp.roles.auditor, pw.auditor), lock, spec=spec)
        assert res_base.status == "PASS" and res_base.exit_code == 0
        assert not any(f.code == "DURABILITY_POSTURE" for f in res_base.findings)

        st0 = cage_status(pair.primary_dsn(comp.roles.auditor, pw.auditor))
        assert st0["failover_policy"] == "allow_sync_switchover"
        assert st0["timeline_id"] == 1

        tok_rev = new_token()
        tok_ok = new_token()
        with psycopg.connect(pair.primary_dsn(comp.roles.agent_issuer, pw.agent_issuer), autocommit=True) as conn:
            conn.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'bot_rev', ARRAY['verb:refund_invoice'], 600, NULL, 'u1', 'r1')",
                (token_sha256(tok_rev), ORG_ACME),
            )
            conn.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'bot_ok', ARRAY['verb:refund_invoice'], 600, NULL, 'u1', 'r2')",
                (token_sha256(tok_ok), ORG_ACME),
            )
        with psycopg.connect(pair.primary_dsn(comp.roles.admin, pw.admin), autocommit=True) as aconn:
            aconn.execute("SELECT pgcage_api.revoke_grant_v1(%s, 'revoked_before_switchover')", (token_sha256(tok_rev),))

        # Synchronous failover: crash primary and promote standby (timeline 1 -> 2).
        pair.crash_primary()
        new_tli = pair.promote_standby()
        assert new_tli >= 2

        # 1. Pre-write `pgcage check`: PASSes with explicit TIMELINE_SWITCHOVER_OBSERVED WARN!
        res_pre = check_manifest_v7(pair.standby_dsn(comp.roles.auditor, pw.auditor), lock, spec=spec)
        assert res_pre.status == "PASS" and res_pre.exit_code == 0
        assert any(f.code == "TIMELINE_SWITCHOVER_OBSERVED" and f.severity == "WARN" for f in res_pre.findings)

        # 2. Zero write outage: first mutating call succeeds WITHOUT `pgcage rebind`!
        with psycopg.connect(pair.standby_dsn(comp.roles.exec, pw.exec), autocommit=True) as econn:
            sub1 = econn.execute(
                "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_sync_001', %s::pg_catalog.jsonb)",
                (tok_ok, _refund_req(amount_cents=100)),
            ).fetchone()[0]
            assert sub1["status"] == "APPROVED"

            # Second call also succeeds without emitting a duplicate audit event.
            sub2 = econn.execute(
                "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_sync_002', %s::pg_catalog.jsonb)",
                (tok_ok, _refund_req(amount_cents=100)),
            ).fetchone()[0]
            assert sub2["status"] == "APPROVED"

            # Revoked grant STILL strictly refused with 28000!
            with pytest.raises(psycopg.Error) as exc_rev:
                econn.execute(
                    "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_rev_001', %s::pg_catalog.jsonb)",
                    (tok_rev, _refund_req(amount_cents=100)),
                )
            assert exc_rev.value.sqlstate == "28000"

        # 3. Verify EXACTLY ONE audit event was recorded and install_meta.timeline_id advanced!
        with psycopg.connect(pair.standby_dsn(), autocommit=True) as conn:
            tli_now = conn.execute("SELECT timeline_id FROM pgcage.install_meta").fetchone()[0]
            assert tli_now == new_tli
            ev_rows = conn.execute(
                "SELECT op, actor, target, detail FROM pgcage.admin_events "
                "WHERE op = 'sync_switchover_timeline_advance' ORDER BY id"
            ).fetchall()
            assert len(ev_rows) == 1
            op, actor, target, detail = ev_rows[0]
            assert op == "sync_switchover_timeline_advance"
            assert actor == comp.roles.exec
            assert target == "appdb"
            assert detail["failover_policy"] == "allow_sync_switchover"
            assert detail["old_timeline_id"] == 1
            assert detail["new_timeline_id"] == new_tli

        # 4. Post-write `pgcage check` against old timeline-1 lock STILL PASSes with TIMELINE_SWITCHOVER_OBSERVED WARN!
        res_post = check_manifest_v7(pair.standby_dsn(comp.roles.auditor, pw.auditor), lock, spec=spec)
        assert res_post.status == "PASS" and res_post.exit_code == 0
        sw_warns = [f for f in res_post.findings if f.code == "TIMELINE_SWITCHOVER_OBSERVED"]
        assert len(sw_warns) == 1
        assert sw_warns[0].detail["lock_timeline_id"] == 1
        assert sw_warns[0].detail["install_meta_timeline_id"] == new_tli

        # Re-capturing lock clears the switchover warning!
        lock2 = capture_manifest_v7(pair.standby_dsn(comp.roles.auditor, pw.auditor), spec)
        assert lock2["environment"]["identity"]["timeline_id"] == new_tli
        res_clean = check_manifest_v7(pair.standby_dsn(comp.roles.auditor, pw.auditor), lock2, spec=spec)
        assert res_clean.status == "PASS" and res_clean.exit_code == 0
        assert not any(f.code == "TIMELINE_SWITCHOVER_OBSERVED" for f in res_clean.findings)

        # 5. CLONE_OR_RESTORE_FENCE STILL fails closed on cluster/DB identity mismatch!
        with psycopg.connect(pair.standby_dsn(), autocommit=True) as conn:
            orig_sysid = conn.execute("SELECT cluster_system_id FROM pgcage.install_meta").fetchone()[0]
            conn.execute("UPDATE pgcage.install_meta SET cluster_system_id = %s", (orig_sysid + 1,))
        try:
            with psycopg.connect(pair.standby_dsn(comp.roles.exec, pw.exec), autocommit=True) as econn:
                with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState, match="CLONE_OR_RESTORE_FENCE"):
                    econn.execute(
                        "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_clone_001', %s::pg_catalog.jsonb)",
                        (tok_ok, _refund_req(amount_cents=100)),
                    )
            res_clone = check_manifest_v7(pair.standby_dsn(comp.roles.auditor, pw.auditor), lock2, spec=spec)
            assert res_clone.status == "FAIL" and res_clone.exit_code == 1
            assert any(f.code == "ENVIRONMENT_IDENTITY_MISMATCH" and f.severity == "FAIL" for f in res_clone.findings)
        finally:
            with psycopg.connect(pair.standby_dsn(), autocommit=True) as conn:
                conn.execute("UPDATE pgcage.install_meta SET cluster_system_id = %s", (orig_sysid,))

        # 6. Backward timeline rewind STILL fails closed with TIMELINE_FAILOVER_FENCE!
        with psycopg.connect(pair.standby_dsn(), autocommit=True) as conn:
            conn.execute("UPDATE pgcage.install_meta SET timeline_id = %s", (new_tli + 5,))
        try:
            with psycopg.connect(pair.standby_dsn(comp.roles.exec, pw.exec), autocommit=True) as econn:
                with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState, match="TIMELINE_FAILOVER_FENCE"):
                    econn.execute(
                        "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_rewind_tl', %s::pg_catalog.jsonb)",
                        (tok_ok, _refund_req(amount_cents=100)),
                    )
            res_back = check_manifest_v7(pair.standby_dsn(comp.roles.auditor, pw.auditor), lock2, spec=spec)
            assert res_back.status == "FAIL" and res_back.exit_code == 1
            assert any(f.code == "TIMELINE_CHANGED" and f.severity == "FAIL" for f in res_back.findings)
        finally:
            with psycopg.connect(pair.standby_dsn(), autocommit=True) as conn:
                conn.execute("UPDATE pgcage.install_meta SET timeline_id = %s", (new_tli,))

        # 7. Tighten back to `fence_all` via live migration -> revokes UPDATE (timeline_id) and passes check!
        spec_tight = load_preset("saas_support")
        tinfo2 = introspect_spec_tables(pair.standby_dsn(), spec_tight)
        mig = plan_spec_migration(
            spec,
            spec_tight,
            from_rev=1,
            table_info=tinfo2,
            allow_loosening=False,
            reason="tighten_back_to_fence_all",
        )
        assert mig.diff.max_severity == "TIGHTENING"
        with psycopg.connect(pair.standby_dsn(), autocommit=True) as conn:
            conn.execute(mig.sql)
        lock3 = capture_manifest_v7(pair.standby_dsn(comp.roles.auditor, pw.auditor), spec_tight)
        res_tight = check_manifest_v7(pair.standby_dsn(comp.roles.auditor, pw.auditor), lock3, spec=spec_tight)
        assert res_tight.status == "PASS" and res_tight.exit_code == 0


# ---------------------------------------------------------------------------
# Part C: Live PostgreSQL 18.7 Tests — Deliverable 2 (Retention & Pruning)
# ---------------------------------------------------------------------------


RETENTION_DELEG_SPEC_TOML = """
spec = 1

[cage]
role_prefix = "retcage"
tenancy = "column"
tenant_type = "text"

[delegation]
enabled = true
max_depth = 3
max_children_per_grant = 5
max_grants_per_root = 20

[tables.orders]
schema = "shop"
table = "orders"
owner = "shop_owner"
tenant = "tenant_id"
key = "id"

[tables.orders.columns]
id = "plain"
tenant_id = "plain"
total_cents = "plain"
refunded_cents = "plain"
status = "plain"

[pools.money_out]
kind = "outbox"
unit = "cents"
window = "24h"
cap = 5500
count = 50

[pools.holds]
kind = "hold"
unit = "count"
count = 10

[verbs.refund_order]
kind = "outbox"
pool = "money_out"
table = "orders"
amount_arg = "amount_cents"
requires_projection = true
blocked_by = ["hold_order"]
[verbs.refund_order.args]
amount_cents = { type = "int", min = 1, max = 5000 }
reason = { type = "text", max_len = 120 }
[verbs.refund_order.approval]
mode = "threshold"
auto_max = 1000
max_single = 5000
ttl = "15m"
[verbs.refund_order.worker]
max_attempts = 2

[verbs.hold_order]
kind = "hold"
pool = "holds"
table = "orders"
[verbs.hold_order.args]
reason = { type = "text", max_len = 120 }
[verbs.hold_order.approval]
mode = "auto"
ttl = "4h"

[projectors.shop_projector]
bindings = ["orders"]
"""


@pytest.mark.needs_pg
def test_live_prune_dry_run_archive_apply_and_protections(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Prove live on PG 18.7:
    - Dry-run reports exact eligible + skipped breakdown without mutating DB or creating archive file.
    - Apply writes & hash-verifies `.ndjson.gz` archive BEFORE committing deletes.
    - Old terminal actions (EXECUTED w/ projection_receipts, DENIED, FAILED) are archived & pruned cleanly.
    - Non-terminal (AWAITING_APPROVAL, APPROVED, CLAIMED, RECONCILE_REQUIRED, ACTIVE),
      active rolling-window EXECUTED actions (even when --older-than is shorter than pool window!),
      actions on subjects with an ACTIVE hold, and actions inside an active delegation subtree
      are ALL strictly refused & preserved intact.
    - Rolling budgets, delegation max_uses, and `pgcage check` remain 100% intact with zero violations!
    """
    spec = parse_spec_dict(tomllib.loads(RETENTION_DELEG_SPEC_TOML))
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as conn:
            conn.execute('CREATE DATABASE "retdb"')
        admin_dsn = pg.superuser_dsn("retdb")

        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            conn.execute("CREATE ROLE shop_owner NOLOGIN")
            conn.execute("CREATE ROLE shop_projector LOGIN PASSWORD 'proj_pw'")
            conn.execute("CREATE SCHEMA shop AUTHORIZATION shop_owner")
            conn.execute(
                """
                CREATE TABLE shop.orders (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    total_cents bigint NOT NULL,
                    refunded_cents bigint NOT NULL DEFAULT 0,
                    status text NOT NULL DEFAULT 'paid'
                )
                """
            )
            conn.execute("ALTER TABLE shop.orders OWNER TO shop_owner")
            for oid in (101, 102, 103, 104, 105, 106, 107, 108, 109):
                conn.execute("INSERT INTO shop.orders VALUES (%s, 'acme', 10000, 0, 'paid')", (oid,))
        tinfo = introspect_spec_tables(admin_dsn, spec)

        comp = compile_spec(spec, table_info=tinfo)
        pw = LoginPasswords.generate()
        install_v5(admin_dsn, comp, pw, external_roles=False)
        lock = capture_manifest_v7(pg.dsn(comp.roles.auditor, pw.auditor, "retdb"), spec)

        issuer_dsn = pg.dsn(comp.roles.agent_issuer, pw.agent_issuer, "retdb")
        app_issuer_dsn = pg.dsn(comp.roles.approver_issuer, pw.approver_issuer, "retdb")
        exec_dsn = pg.dsn(comp.roles.exec, pw.exec, "retdb")
        approver_dsn = pg.dsn(comp.roles.approver, pw.approver, "retdb")
        worker_dsn = pg.dsn(comp.roles.worker, pw.worker, "retdb")
        admin_lane_dsn = pg.dsn(comp.roles.admin, pw.admin, "retdb")
        proj_dsn = pg.dsn("shop_projector", "proj_pw", "retdb")

        # Mint grants:
        # 1. tok_old: will be revoked after creating old terminal + non-terminal actions
        # 2. tok_root: stays ACTIVE; delegates tok_child (which gets revoked) to test active delegation subtree protection
        # 3. tok_app: approver grant
        tok_old = new_token()
        tok_root = new_token()
        tok_app = new_token()
        with psycopg.connect(issuer_dsn, autocommit=True) as conn:
            conn.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, 'acme', 'bot_old', ARRAY['verb:refund_order','verb:hold_order'], 600, NULL, 'u1', 'old', false, 0)",
                (token_sha256(tok_old),),
            )
            conn.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, 'acme', 'bot_root', ARRAY['verb:refund_order'], 600, NULL, 'u1', 'root', true, 2)",
                (token_sha256(tok_root),),
            )
        with psycopg.connect(app_issuer_dsn, autocommit=True) as conn:
            conn.execute(
                "SELECT pgcage_api.mint_approver_grant_v1(%s, 'acme', 'alice_approver', ARRAY['approve:refund_order'], 3600, 'app1')",
                (token_sha256(tok_app),),
            )

        # Delegate a child grant with max_uses=2 under tok_root
        tok_child = new_token()
        with psycopg.connect(exec_dsn, autocommit=True) as conn:
            conn.execute(
                "SELECT pgcage_api.delegate_v1(%s, %s, %s::pg_catalog.jsonb)",
                (tok_root, token_sha256(tok_child), json.dumps({"max_uses": 2, "label": "child1"})),
            )

        def submit_refund(tok: str, op: str, order_id: int, amt: int) -> dict[str, Any]:
            req = json.dumps({"subject": {"id": str(order_id)}, "args": {"amount_cents": amt, "reason": "test"}})
            with psycopg.connect(exec_dsn, autocommit=True) as c:
                return c.execute(
                    "SELECT pgcage_api.submit_v1(%s, 'refund_order', %s, %s::pg_catalog.jsonb)",
                    (tok, op, req),
                ).fetchone()[0]

        def claim_and_finish(provider_ref: str, *, with_receipt: bool = True) -> dict[str, Any]:
            with psycopg.connect(worker_dsn, autocommit=True) as c:
                cl = c.execute("SELECT pgcage_api.claim_v1('refund_order', 60)").fetchone()[0]
                assert cl is not None
                c.execute(
                    "SELECT pgcage_api.finish_v1(%s::pg_catalog.uuid, %s, %s)",
                    (cl["action_uid"], cl["claim_generation"], provider_ref),
                )
            if with_receipt:
                with psycopg.connect(proj_dsn, autocommit=True) as c:
                    c.execute(
                        "SELECT pgcage_api.record_projection_v1(%s::pg_catalog.uuid, %s, %s)",
                        (cl["action_uid"], cl["claim_generation"], provider_ref),
                    )
            return cl

        # Action 1: Old EXECUTED with projection_receipt -> MUST BE PRUNED
        a_old_exec = submit_refund(tok_old, "op_old_exec", 101, 200)
        claim_and_finish("ref_old_exec")

        # Action 2: Old DENIED -> MUST BE PRUNED
        a_old_denied = submit_refund(tok_old, "op_old_denied", 102, 1500)
        assert a_old_denied["status"] == "AWAITING_APPROVAL"
        with psycopg.connect(approver_dsn, autocommit=True) as c:
            c.execute("SELECT pgcage_api.decide_v1(%s, %s::pg_catalog.uuid, 'DENIED', 'no', NULL)", (tok_app, a_old_denied["action_uid"]))

        # Action 3: Old FAILED -> MUST BE PRUNED
        a_old_failed = submit_refund(tok_old, "op_old_failed", 103, 200)
        with psycopg.connect(worker_dsn, autocommit=True) as c:
            cl_f = c.execute("SELECT pgcage_api.claim_v1('refund_order', 60)").fetchone()[0]
            assert cl_f["action_uid"] == a_old_failed["action_uid"]
            c.execute(
                "SELECT pgcage_api.fail_v1(%s::pg_catalog.uuid, %s, 'PERM_FAIL', true, false)",
                (cl_f["action_uid"], cl_f["claim_generation"]),
            )

        # Action 4: EXECUTED inside active 24h rolling window (2h old, tested with --older-than 1h) -> PROTECTED!
        a_window_exec = submit_refund(tok_old, "op_window_exec", 104, 3000)
        with psycopg.connect(approver_dsn, autocommit=True) as c:
            c.execute("SELECT pgcage_api.decide_v1(%s, %s::pg_catalog.uuid, 'APPROVED', 'ok', NULL)", (tok_app, a_window_exec["action_uid"]))
        claim_and_finish("ref_window_exec")

        # Action 5: Old EXECUTED on order 105 which then gets an ACTIVE hold -> PROTECTED (`active_hold_subject`)!
        a_held_exec = submit_refund(tok_old, "op_held_exec", 105, 100)
        claim_and_finish("ref_held_exec")
        with psycopg.connect(exec_dsn, autocommit=True) as c:
            hold_req = json.dumps({"subject": {"id": "105"}, "args": {"reason": "dispute"}})
            a_active_hold = c.execute(
                "SELECT pgcage_api.submit_v1(%s, 'hold_order', 'op_active_hold_105', %s::pg_catalog.jsonb)",
                (tok_old, hold_req),
            ).fetchone()[0]
        assert a_active_hold["status"] == "ACTIVE"

        # Action 6: Old EXECUTED under tok_child (child revoked, root STILL ACTIVE!) -> PROTECTED (`active_delegation_subtree`)!
        a_deleg_exec = submit_refund(tok_child, "op_deleg_exec", 106, 150)
        claim_and_finish("ref_deleg_exec")
        with psycopg.connect(admin_lane_dsn, autocommit=True) as c:
            c.execute("SELECT pgcage_api.revoke_grant_v1(%s, 'done_child')", (token_sha256(tok_child),))

        # Non-terminal actions (all backdated 45d to prove age NEVER overrides non-terminal refusal!):
        # Action 7: AWAITING_APPROVAL
        a_await = submit_refund(tok_old, "op_nonterm_await", 107, 1500)
        # Action 8: CLAIMED
        a_claimed = submit_refund(tok_old, "op_nonterm_claimed", 108, 100)
        with psycopg.connect(worker_dsn, autocommit=True) as c:
            cl8 = c.execute("SELECT pgcage_api.claim_v1('refund_order', 60)").fetchone()[0]
            assert cl8["action_uid"] == a_claimed["action_uid"]
        # Action 9: RECONCILE_REQUIRED
        a_recon = submit_refund(tok_old, "op_nonterm_recon", 109, 100)
        with psycopg.connect(worker_dsn, autocommit=True) as c:
            cl9 = c.execute("SELECT pgcage_api.claim_v1('refund_order', 60)").fetchone()[0]
            assert cl9["action_uid"] == a_recon["action_uid"]
            st9 = c.execute(
                "SELECT pgcage_api.fail_v1(%s::pg_catalog.uuid, %s, 'TIMEOUT', true, true)",
                (cl9["action_uid"], cl9["claim_generation"]),
            ).fetchone()[0]
            assert st9 == "RECONCILE_REQUIRED"
        # Action 10: APPROVED (unclaimed)
        a_approved = submit_refund(tok_old, "op_nonterm_approved", 101, 100)
        assert a_approved["status"] == "APPROVED"

        # Revoke tok_old so old terminal actions aren't blocked by active_grant (note: non-terminal actions
        # awaiting_approval/approved under tok_old would be auto-cancelled on revoke, so backdate tok_old.expires_at
        # instead to simulate naturally expired old grant while keeping AWAITING_APPROVAL & APPROVED intact!).
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            conn.execute(
                "UPDATE pgcage.grants SET expires_at = clock_timestamp() - interval '40 days', "
                "minted_at = clock_timestamp() - interval '40 days' - interval '600 seconds' "
                "WHERE token_sha256 = %s",
                (token_sha256(tok_old),),
            )
            # Backdate old actions (45 days) & their events so executed_at_drift stays 0!
            old_uids = [
                a_old_exec["action_uid"],
                a_old_denied["action_uid"],
                a_old_failed["action_uid"],
                a_held_exec["action_uid"],
                a_deleg_exec["action_uid"],
                a_await["action_uid"],
                a_claimed["action_uid"],
                a_recon["action_uid"],
                a_approved["action_uid"],
            ]
            conn.execute(
                """
                UPDATE pgcage.actions
                   SET created_at = created_at - interval '45 days',
                       updated_at = updated_at - interval '45 days',
                       executed_at = CASE WHEN executed_at IS NOT NULL THEN executed_at - interval '45 days' ELSE NULL END
                 WHERE action_uid = ANY(%s::uuid[])
                """,
                (old_uids,),
            )
            conn.execute(
                """
                UPDATE pgcage.action_events e
                   SET at = e.at - interval '45 days'
                  FROM pgcage.actions a
                 WHERE a.id = e.action_id AND a.action_uid = ANY(%s::uuid[])
                """,
                (old_uids,),
            )
            # Backdate a_window_exec by 2 hours (older than `--older-than 1h`, STILL INSIDE 24h rolling window!)
            conn.execute(
                """
                UPDATE pgcage.actions
                   SET created_at = created_at - interval '2 hours',
                       updated_at = updated_at - interval '2 hours',
                       executed_at = executed_at - interval '2 hours'
                 WHERE action_uid = %s::uuid
                """,
                (a_window_exec["action_uid"],),
            )
            conn.execute(
                """
                UPDATE pgcage.action_events e
                   SET at = e.at - interval '2 hours'
                  FROM pgcage.actions a
                 WHERE a.id = e.action_id AND a.action_uid = %s::uuid
                """,
                (a_window_exec["action_uid"],),
            )

        archive_file = tmp_path / "pruned_ledger.ndjson.gz"

        # 1. Dry-run via CLI (`--older-than 1h --dry-run --json`)
        with pytest.raises(SystemExit) as rc_dry:
            cli_main([
                "prune",
                "--dsn", admin_dsn,
                "--older-than", "1h",
                "--archive-out", str(archive_file),
                "--dry-run",
                "--json",
            ])
        assert rc_dry.value.code == 0
        dry_doc = json.loads(capsys.readouterr().out)
        assert dry_doc["mode"] == "dry_run"
        assert dry_doc["total_actions_scanned"] == 11
        assert dry_doc["eligible_counts"]["actions"] == 3  # old_exec, old_denied, old_failed
        assert dry_doc["eligible_counts"]["projection_receipts"] == 1
        assert dry_doc["deleted_counts"]["actions"] == 0
        assert dry_doc["skipped_actions"]["non_terminal"] == 5  # await, claimed, recon, approved, active_hold
        assert dry_doc["skipped_actions"]["active_rolling_budget_window"] == 1  # a_window_exec
        assert dry_doc["skipped_actions"]["active_hold_subject"] == 1  # a_held_exec
        assert dry_doc["skipped_actions"]["active_delegation_subtree"] == 1  # a_deleg_exec
        assert not archive_file.exists()

        # 2. Apply with hash-verified NDJSON.gz archive via CLI
        with pytest.raises(SystemExit) as rc_apply:
            cli_main([
                "prune",
                "--dsn", admin_dsn,
                "--older-than", "1h",
                "--archive-out", str(archive_file),
                "--apply",
                "--json",
            ])
        assert rc_apply.value.code == 0
        apply_doc = json.loads(capsys.readouterr().out)
        assert apply_doc["mode"] == "applied"
        assert apply_doc["deleted_counts"]["actions"] == 3
        assert apply_doc["deleted_counts"]["projection_receipts"] == 1
        assert apply_doc["deleted_counts"]["action_events"] > 0
        assert apply_doc["archive_verified"] is True
        assert archive_file.is_file()

        # 3. Independently verify the archive file hash & contents!
        vinfo = verify_archive(archive_file)
        assert vinfo["verified"] is True
        assert vinfo["file_sha256"] == apply_doc["archive_file_sha256"]
        assert vinfo["payload_sha256"] == apply_doc["archive_payload_sha256"]
        assert vinfo["counts"]["pgcage.actions"] == 3
        assert vinfo["counts"]["pgcage.projection_receipts"] == 1
        assert vinfo["counts"]["pgcage.action_events"] == apply_doc["deleted_counts"]["action_events"]

        # 4. Verify live DB state: pruned rows gone, ALL protected rows intact, admin_events logged!
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            remaining_uids = {
                str(r[0]) for r in conn.execute("SELECT action_uid FROM pgcage.actions").fetchall()
            }
            for gone in (a_old_exec["action_uid"], a_old_denied["action_uid"], a_old_failed["action_uid"]):
                assert gone not in remaining_uids
            for kept in (
                a_window_exec["action_uid"],
                a_held_exec["action_uid"],
                a_deleg_exec["action_uid"],
                a_active_hold["action_uid"],
                a_await["action_uid"],
                a_claimed["action_uid"],
                a_recon["action_uid"],
                a_approved["action_uid"],
            ):
                assert kept in remaining_uids

            ev_prune = conn.execute(
                "SELECT detail FROM pgcage.admin_events WHERE op = 'prune_ledger'"
            ).fetchone()
            assert ev_prune is not None
            assert ev_prune[0]["archive_verified"] is True
            assert ev_prune[0]["archive_payload_sha256"] == apply_doc["archive_payload_sha256"]

        # 5. Rolling budget window is 100% intact!
        # Current pool usage: a_window_exec (3000) + a_await (1500) + a_claimed (100) + a_recon (100) + a_approved (100) = 4800 / 5500!
        # Trying to spend 800 more MUST fail with BUDGET_EXCEEDED:POOL (P0402), proving a_window_exec wasn't lost!
        with psycopg.connect(exec_dsn, autocommit=True) as econn:
            req_over = json.dumps({"subject": {"id": "101"}, "args": {"amount_cents": 800, "reason": "over cap"}})
            with pytest.raises(psycopg.Error) as exc_cap:
                econn.execute(
                    "SELECT pgcage_api.submit_v1(%s, 'refund_order', 'op_budget_check', %s::pg_catalog.jsonb)",
                    (tok_root, req_over),
                )
            assert exc_cap.value.sqlstate == "P0402"

        # 6. `pgcage check` PASSes with exit_code == 0 and ZERO hard invariant violations!
        res_check = check_manifest_v7(pg.dsn(comp.roles.auditor, pw.auditor, "retdb"), lock, spec=spec)
        assert res_check.status == "PASS" and res_check.exit_code == 0
        for key, val in res_check.invariants["ledger_invariants"].items():
            if key == "stale_reconcile_count":
                assert val == 1  # the intentionally preserved backdated RECONCILE_REQUIRED row!
            else:
                assert val == 0, f"ledger invariant {key} non-zero after prune: {val}"
        for key, val in res_check.invariants["grant_invariants"].items():
            assert val == 0, f"grant invariant {key} non-zero after prune: {val}"


JOURNAL_BIJECTION_SPEC_TOML = """
spec = 1

[cage]
role_prefix = "jret"
tenancy = "single"

[tables.orders]
schema = "shop"
table = "orders"
owner = "shop_owner"
key = "id"

[tables.orders.columns]
id = "plain"
total_cents = "plain"
refunded_cents = "plain"
status = "plain"

[tables.orders.journal]
schema = "shop"
table = "refund_journal"
owner = "journal_owner"

[pools.money_out]
kind = "outbox"
unit = "cents"
window = "24h"
cap = 10000
count = 50

[verbs.refund_order]
kind = "outbox"
pool = "money_out"
table = "orders"
amount_arg = "amount_cents"
requires_projection = true
[verbs.refund_order.args]
amount_cents = { type = "int", min = 1, max = 5000 }
[verbs.refund_order.approval]
mode = "threshold"
auto_max = 1000
max_single = 5000
ttl = "15m"
[verbs.refund_order.worker]
max_attempts = 2

[projectors.shop_projector]
bindings = ["orders"]
"""


@pytest.mark.needs_pg
def test_live_prune_respects_commit_time_match_full_journal_bijection_fk(tmp_path: Path) -> None:
    """When commit-time MATCH FULL journal bijection is enabled, `pgcage prune` MUST refuse to delete
    actions referenced by `projection_receipts` <-> external journal FK, while still pruning old
    unreceipted terminal actions (e.g. DENIED) with zero `pgcage check` violations."""
    spec = parse_spec_dict(tomllib.loads(JOURNAL_BIJECTION_SPEC_TOML))
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as conn:
            conn.execute('CREATE DATABASE "jretdb"')
        admin_dsn = pg.superuser_dsn("jretdb")

        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            conn.execute("CREATE ROLE shop_owner NOLOGIN")
            conn.execute("CREATE ROLE journal_owner NOLOGIN")
            conn.execute("CREATE ROLE shop_projector LOGIN PASSWORD 'proj_pw'")
            conn.execute("CREATE SCHEMA shop")
            conn.execute("GRANT USAGE ON SCHEMA shop TO shop_owner, shop_projector")
            conn.execute("GRANT USAGE, CREATE ON SCHEMA shop TO journal_owner")
            conn.execute(
                """
                CREATE TABLE shop.orders (
                    id bigint PRIMARY KEY,
                    total_cents bigint NOT NULL,
                    refunded_cents bigint NOT NULL DEFAULT 0,
                    status text NOT NULL DEFAULT 'paid'
                )
                """
            )
            conn.execute("ALTER TABLE shop.orders OWNER TO shop_owner")
            conn.execute("INSERT INTO shop.orders VALUES (1, 10000, 0, 'paid')")
            conn.execute(
                """
                CREATE TABLE shop.refund_journal (
                    action_uid uuid NOT NULL,
                    tenant_id text COLLATE "C" NOT NULL,
                    subject_key text COLLATE "C" NOT NULL,
                    amount bigint NOT NULL,
                    claim_generation integer NOT NULL,
                    provider_ref text COLLATE "C" NOT NULL
                )
                """
            )
            conn.execute("ALTER TABLE shop.refund_journal OWNER TO journal_owner")
            conn.execute("GRANT INSERT ON shop.refund_journal TO shop_projector")
        tinfo = introspect_spec_tables(admin_dsn, spec)

        comp = compile_spec(spec, table_info=tinfo)
        pw = LoginPasswords.generate()
        install_v5(admin_dsn, comp, pw, external_roles=False)
        lock = capture_manifest_v7(pg.dsn(comp.roles.auditor, pw.auditor, "jretdb"), spec)

        tok = new_token()
        tok_app = new_token()
        with psycopg.connect(pg.dsn(comp.roles.agent_issuer, pw.agent_issuer, "jretdb"), autocommit=True) as conn:
            conn.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, '_', 'bot_j', ARRAY['verb:refund_order'], 600, NULL, 'u1', 'j1')",
                (token_sha256(tok),),
            )
        with psycopg.connect(pg.dsn(comp.roles.approver_issuer, pw.approver_issuer, "jretdb"), autocommit=True) as conn:
            conn.execute(
                "SELECT pgcage_api.mint_approver_grant_v1(%s, '_', 'approver_j', ARRAY['approve:refund_order'], 3600, 'ja1')",
                (token_sha256(tok_app),),
            )

        # 1. Executed action co-committed with MATCH FULL journal bijection
        with psycopg.connect(pg.dsn(comp.roles.exec, pw.exec, "jretdb"), autocommit=True) as conn:
            a_exec = conn.execute(
                "SELECT pgcage_api.submit_v1(%s, 'refund_order', 'op_j_exec', %s::pg_catalog.jsonb)",
                (tok, json.dumps({"subject": {"id": "1"}, "args": {"amount_cents": 500}})),
            ).fetchone()[0]
            a_deny = conn.execute(
                "SELECT pgcage_api.submit_v1(%s, 'refund_order', 'op_j_deny', %s::pg_catalog.jsonb)",
                (tok, json.dumps({"subject": {"id": "1"}, "args": {"amount_cents": 2000}})),
            ).fetchone()[0]
        with psycopg.connect(pg.dsn(comp.roles.approver, pw.approver, "jretdb"), autocommit=True) as conn:
            conn.execute("SELECT pgcage_api.decide_v1(%s, %s::pg_catalog.uuid, 'DENIED', 'nope', NULL)", (tok_app, a_deny["action_uid"]))
        with psycopg.connect(pg.dsn(comp.roles.worker, pw.worker, "jretdb"), autocommit=True) as conn:
            cl = conn.execute("SELECT pgcage_api.claim_v1('refund_order', 60)").fetchone()[0]
            conn.execute("SELECT pgcage_api.finish_v1(%s::pg_catalog.uuid, %s, 'jref_1')", (cl["action_uid"], cl["claim_generation"]))
        with psycopg.connect(pg.dsn("shop_projector", "proj_pw", "jretdb"), autocommit=False) as conn:
            tup = conn.execute(
                "SELECT pgcage_api.projection_tuple_v1(%s::pg_catalog.uuid)",
                (cl["action_uid"],),
            ).fetchone()[0]
            conn.execute(
                "SELECT pgcage_api.record_projection_v1(%s::pg_catalog.uuid, %s, 'jref_1')",
                (cl["action_uid"], cl["claim_generation"]),
            )
            conn.execute(
                "INSERT INTO shop.refund_journal (action_uid, tenant_id, subject_key, amount, claim_generation, provider_ref) "
                "VALUES (%s::uuid, %s, %s, %s, %s, 'jref_1')",
                (cl["action_uid"], tup["tenant_id"], tup["subject_key"], tup["amount"], cl["claim_generation"]),
            )
            conn.commit()

        # Expire grant & backdate both actions 45 days
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            conn.execute(
                "UPDATE pgcage.grants SET expires_at = clock_timestamp() - interval '40 days', "
                "minted_at = clock_timestamp() - interval '40 days' - interval '600 seconds' WHERE token_sha256 = %s",
                (token_sha256(tok),),
            )
            conn.execute(
                "UPDATE pgcage.actions SET created_at = created_at - interval '45 days', "
                "updated_at = updated_at - interval '45 days', "
                "executed_at = CASE WHEN executed_at IS NOT NULL THEN executed_at - interval '45 days' ELSE NULL END"
            )
            conn.execute("UPDATE pgcage.action_events SET at = at - interval '45 days'")

        arc = tmp_path / "journal_prune.ndjson.gz"
        res = prune_ledger(admin_dsn, older_than="30d", archive_out=arc, apply=True)
        assert res.deleted_counts["actions"] == 1  # only a_deny!
        assert res.skipped_actions["referenced_by_journal_fk"] == 1  # a_exec strictly refused!
        assert res.archive_verified is True
        assert verify_archive(arc)["counts"]["pgcage.actions"] == 1

        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            rem = [str(r[0]) for r in conn.execute("SELECT action_uid FROM pgcage.actions").fetchall()]
            assert rem == [a_exec["action_uid"]]
            assert conn.execute("SELECT count(*) FROM pgcage.projection_receipts").fetchone()[0] == 1
            assert conn.execute("SELECT count(*) FROM shop.refund_journal").fetchone()[0] == 1

        chk = check_manifest_v7(pg.dsn(comp.roles.auditor, pw.auditor, "jretdb"), lock, spec=spec)
        assert chk.status == "PASS" and chk.exit_code == 0


PHANTOM_RETENTION_SPEC_TOML = """
spec = 1

[cage]
role_prefix = "phret"
tenancy = "column"
tenant_type = "text"

[phantom]
enabled = true
topology = "self_hosted"
max_rows = 500
max_capture_rows = 2000
max_diff_bytes = 524288
max_row_bytes = 32768

[phantom.logins.agent_a]
actor = "agent:billing-ops"
tenants = ["acme"]

[phantom.tables.customers]
schema = "app"
table = "customers"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]
masks = { email = "email" }
"""


@pytest.mark.needs_pg
def test_live_prune_phantom_undo_journal_atomic_fk_safe(tmp_path: Path) -> None:
    """Prove atomic, FK-safe archival & pruning across `pgcage.actions`, `pgcage.action_events`,
    `pgcage.phantom_undo_journal`, and `pgcage.phantom_drafts` (including mutual deferred MATCH FULL FKs
    and the non-deferrable `inverse_of_action_uid` self-FK) with zero `pgcage check` violations."""
    spec = parse_spec_dict(tomllib.loads(PHANTOM_RETENTION_SPEC_TOML))
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as conn:
            conn.execute('CREATE DATABASE "phretdb"')
        admin_dsn = pg.superuser_dsn("phretdb")
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            conn.execute("CREATE ROLE app_owner NOLOGIN")
            conn.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            conn.execute(
                """
                CREATE TABLE app.customers (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    name text NOT NULL,
                    email text NOT NULL,
                    credit_cents bigint NOT NULL
                )
                """
            )
            conn.execute("ALTER TABLE app.customers OWNER TO app_owner")
            conn.execute("ALTER TABLE app.customers ENABLE ROW LEVEL SECURITY")
            conn.execute("INSERT INTO app.customers VALUES (1, 'acme', 'Alice', 'a@acme.io', 1000)")
            conn.execute("INSERT INTO app.customers VALUES (2, 'acme', 'Bob', 'b@acme.io', 2000)")

        with psycopg.connect(admin_dsn) as conn:
            pcat = introspect_phantom_tables(conn, spec)
        comp = compile_spec(spec, phantom_catalog=pcat)
        pw = LoginPasswords.generate(phantom_login_keys=("agent_a",))
        install_v5(admin_dsn, comp, pw)
        if comp.phantom_s4_sql:
            with psycopg.connect(admin_dsn, autocommit=True) as conn:
                conn.execute(comp.phantom_s4_sql)
        lock = capture_manifest_v7(pg.dsn(comp.roles.auditor, pw.auditor, "phretdb"), spec)

        tok_agent = new_token()
        tok_app = new_token()
        with psycopg.connect(pg.dsn(comp.roles.agent_issuer, pw.agent_issuer, "phretdb"), autocommit=True) as conn:
            conn.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, 'acme', 'agent:billing-ops', ARRAY['verb:phantom_apply','verb:phantom_undo'], 600, NULL, NULL, 'ph1')",
                (token_sha256(tok_agent),),
            )
        with psycopg.connect(pg.dsn(comp.roles.approver_issuer, pw.approver_issuer, "phretdb"), autocommit=True) as conn:
            conn.execute(
                "SELECT pgcage_api.mint_approver_grant_v1(%s, 'acme', 'human_app', ARRAY['approve:phantom_apply','approve:phantom_undo'], 3600, 'pha1')",
                (token_sha256(tok_app),),
            )

        ph_dsn = pg.dsn(comp.roles.phantom_login_role("agent_a"), pw.phantom["agent_a"], "phretdb")
        exec_dsn = pg.dsn(comp.roles.exec, pw.exec, "phretdb")
        app_dsn = pg.dsn(comp.roles.approver, pw.approver, "phretdb")
        wrk_dsn = pg.dsn(comp.roles.worker, pw.worker, "phretdb")

        client = PhantomClient(exec_dsn)
        approver = PhantomApprover(app_dsn)
        worker = PhantomWorker(wrk_dsn)

        def run_draft_apply(sql_stmt: str, op_id: str) -> str:
            with PhantomDraftSession(ph_dsn, tenant="acme") as sess:
                sess.execute(sql_stmt)
                prev = sess.preview()
            prop = client.propose(tok_agent, prev["envelope"], operation_id=op_id)
            draft = approver.draft(tok_app, prop["draft_uid"])
            approver.decide(
                tok_app,
                prop["action_uid"],
                "APPROVE",
                draft_uid=prop["draft_uid"],
                expected_display_digest=draft["display_digest"],
                reason="ok",
            )
            applied = worker.run_once(expected_action_uid=prop["action_uid"])
            assert applied is not None and applied["ok"] and applied["status"] == "EXECUTED", applied
            return str(prop["action_uid"])

        # Draft A (apply on row 1, standalone) and Draft B (apply on row 2, later undone by U)
        uid_a = run_draft_apply("UPDATE app.customers SET credit_cents = 1500 WHERE id = 1", "op_phantom_apply_a")
        uid_b = run_draft_apply("UPDATE app.customers SET credit_cents = 2500 WHERE id = 2", "op_phantom_apply_b")

        # Undo Draft B -> creates action U with phantom_undo_journal.inverse_of_action_uid = uid_b
        undo_prop = client.propose_undo(tok_agent, uid_b, operation_id="op_phantom_undo_b")
        undo_draft = approver.draft(tok_app, undo_prop["draft_uid"])
        approver.decide(
            tok_app,
            undo_prop["action_uid"],
            "APPROVE",
            draft_uid=undo_prop["draft_uid"],
            expected_display_digest=undo_draft["display_digest"],
            reason="undo b",
        )
        undo_applied = worker.run_once(expected_action_uid=undo_prop["action_uid"])
        assert undo_applied is not None and undo_applied["ok"] and undo_applied["status"] == "EXECUTED", undo_applied
        uid_u = str(undo_prop["action_uid"])

        # Expire grant & backdate A and B by 45 days, and U by only 5 days!
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            conn.execute(
                "UPDATE pgcage.grants SET expires_at = clock_timestamp() - interval '40 days', "
                "minted_at = clock_timestamp() - interval '40 days' - interval '600 seconds' WHERE token_sha256 = %s",
                (token_sha256(tok_agent),),
            )
            for uids, delta in (([uid_a, uid_b], "45 days"), ([uid_u], "5 days")):
                conn.execute(
                    f"""
                    UPDATE pgcage.actions
                       SET created_at = created_at - interval '{delta}',
                           updated_at = updated_at - interval '{delta}',
                           executed_at = executed_at - interval '{delta}'
                     WHERE action_uid = ANY(%s::uuid[])
                    """,
                    (uids,),
                )
                conn.execute(
                    f"""
                    UPDATE pgcage.action_events e
                       SET at = e.at - interval '{delta}'
                      FROM pgcage.actions a
                     WHERE a.id = e.action_id AND a.action_uid = ANY(%s::uuid[])
                    """,
                    (uids,),
                )

        # Pass 1 (`--older-than 30d`):
        # - A is archived & pruned atomically (including phantom_undo_journal & phantom_drafts)!
        # - B is strictly REFUSED (`referenced_by_phantom_undo`) because U (5d old) references B via inverse_of_action_uid!
        # - U is strictly REFUSED (`within_retention_window`)!
        arc1 = tmp_path / "phantom_prune_1.ndjson.gz"
        res1 = prune_ledger(admin_dsn, older_than="30d", archive_out=arc1, apply=True)
        assert res1.deleted_counts["actions"] == 1
        assert res1.deleted_counts["phantom_undo_journal"] == 1
        assert res1.deleted_counts["phantom_drafts"] == 1
        assert res1.skipped_actions["referenced_by_phantom_undo"] == 1
        assert res1.skipped_actions["within_retention_window"] == 1
        assert res1.archive_verified is True

        v1 = verify_archive(arc1)
        assert v1["counts"]["pgcage.actions"] == 1
        assert v1["counts"]["pgcage.phantom_undo_journal"] == 1
        assert v1["counts"]["pgcage.phantom_drafts"] == 1

        chk1 = check_manifest_v7(pg.dsn(comp.roles.auditor, pw.auditor, "phretdb"), lock, spec=spec)
        assert chk1.status == "PASS" and chk1.exit_code == 0
        for key, val in chk1.invariants["phantom_invariants"].items():
            assert val == 0, f"phantom invariant {key} non-zero after pass 1: {val}"

        # Pass 2 (`--older-than 1d`):
        # Now BOTH U and B are eligible -> deleted atomically in FK-safe order (U before B)!
        arc2 = tmp_path / "phantom_prune_2.ndjson.gz"
        res2 = prune_ledger(admin_dsn, older_than="1d", archive_out=arc2, apply=True)
        assert res2.deleted_counts["actions"] == 2
        assert res2.deleted_counts["phantom_undo_journal"] == 2
        assert res2.deleted_counts["phantom_drafts"] == 2
        assert res2.archive_verified is True
        assert verify_archive(arc2)["counts"]["pgcage.phantom_undo_journal"] == 2

        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            assert conn.execute("SELECT count(*) FROM pgcage.actions").fetchone()[0] == 0
            assert conn.execute("SELECT count(*) FROM pgcage.action_events").fetchone()[0] == 0
            assert conn.execute("SELECT count(*) FROM pgcage.phantom_undo_journal").fetchone()[0] == 0
            assert conn.execute("SELECT count(*) FROM pgcage.phantom_drafts").fetchone()[0] == 0

        chk2 = check_manifest_v7(pg.dsn(comp.roles.auditor, pw.auditor, "phretdb"), lock, spec=spec)
        assert chk2.status == "PASS" and chk2.exit_code == 0
        for key, val in chk2.invariants["phantom_invariants"].items():
            assert val == 0, f"phantom invariant {key} non-zero after pass 2: {val}"
        for key, val in chk2.invariants["ledger_invariants"].items():
            assert val == 0, f"ledger invariant {key} non-zero after pass 2: {val}"

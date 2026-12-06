"""Live PostgreSQL 18.7 failover, standby freshness, and deterministic idempotency-key tests (v0.6.0 Pillar 1).

Proves empirically on real streaming primary + hot-standby clusters (`pg_basebackup -R`, `pg_promote()`):
1. Hot-standby `pgcage check` fails closed with `exit_code == 2` (`STANDBY_REPLAY_PAUSED`) when WAL
   replay is paused instead of returning stale `PASS`.
2. Async failover can lose committed revocations/pauses — AND `pgcage` catches it immediately via
   `TIMELINE_FAILOVER_FENCE` (`55000`) on every mutating RPC and `TIMELINE_CHANGED` in `check`/`lock`.
3. With `synchronous_standby_names = '*'`, `_check_env_fence()`'s transaction-local
   `set_config('synchronous_commit', 'on', true)` overrides even a session-level
   `SET synchronous_commit = off`, guaranteeing ZERO lost revocations/pauses across `pg_ctl -m immediate`
   + `pg_promote()`, clearing `DURABILITY_POSTURE` WARN, and cleanly recovering via `pgcage rebind`.
4. `claim_v1` derives a deterministic business-bound `provider_idem_key` (`pgcage_v1_<sha256>`)
   from `(installation_id, tenant_id, verb, operation_id, args_sha256)` so even if a rewind drops
   the original `action_uid`, re-submitting and re-claiming produces the EXACT SAME external
   `Idempotency-Key`.
"""

from __future__ import annotations

import contextlib
import json
import shutil
import socket
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import psycopg
import pytest

from pgcage.compiler import compile_spec, introspect_spec_tables
from pgcage.installer import LoginPasswords, install_v5
from pgcage.migrator import render_disarm_sql, render_rebind_sql
from pgcage.pg_harness import find_pg_bin
from pgcage.spec import load_preset
from pgcage.tokens import new_token, token_sha256
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7

ORG_ACME = "11111111-1111-1111-1111-111111111111"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _dsn(sock_dir: Path, port: int, user: str = "postgres", password: str | None = None, dbname: str = "appdb") -> str:
    parts = [f"host={sock_dir}", f"port={port}", f"dbname={dbname}", f"user={user}"]
    if password is not None:
        parts.append(f"password={password}")
    return " ".join(parts)


def _pg_ctl(
    pg_bin: Path, pg_env: dict[str, str], data_dir: Path, *args: str, check: bool = True
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(pg_bin / "pg_ctl"), "-D", str(data_dir), *args],
        capture_output=True,
        text=True,
        env=pg_env,
        check=check,
    )


@dataclass
class PrimaryStandbyPair:
    pg_bin: Path
    pg_env: dict[str, str]
    sock_dir: Path
    primary_dir: Path
    standby_dir: Path
    primary_port: int
    standby_port: int
    primary_alive: bool = False
    standby_alive: bool = False

    def primary_dsn(self, user: str = "postgres", password: str | None = None, dbname: str = "appdb") -> str:
        return _dsn(self.sock_dir, self.primary_port, user=user, password=password, dbname=dbname)

    def standby_dsn(self, user: str = "postgres", password: str | None = None, dbname: str = "appdb") -> str:
        return _dsn(self.sock_dir, self.standby_port, user=user, password=password, dbname=dbname)

    def wait_standby_caught_up(self, timeout_s: float = 10.0) -> None:
        with psycopg.connect(self.primary_dsn(dbname="postgres"), autocommit=True) as pconn:
            target_lsn = pconn.execute("SELECT pg_current_wal_lsn()").fetchone()[0]
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            with psycopg.connect(self.standby_dsn(dbname="postgres"), autocommit=True) as sconn:
                caught = sconn.execute(
                    "SELECT pg_last_wal_replay_lsn() >= %s::pg_lsn",
                    (target_lsn,),
                ).fetchone()[0]
                if caught:
                    return
            time.sleep(0.05)
        raise TimeoutError(f"standby did not catch up to {target_lsn} within {timeout_s}s")

    def sever_replication(self, timeout_s: float = 10.0) -> None:
        """Simulate a real async network partition by disconnecting the standby's walreceiver."""
        with psycopg.connect(self.standby_dsn(dbname="postgres"), autocommit=True) as sconn:
            sconn.execute("ALTER SYSTEM SET primary_conninfo = ''")
            sconn.execute("SELECT pg_reload_conf()")
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            with psycopg.connect(self.primary_dsn(dbname="postgres"), autocommit=True) as pconn:
                cnt = pconn.execute("SELECT count(*) FROM pg_stat_replication").fetchone()[0]
                if cnt == 0:
                    return
            time.sleep(0.05)
        raise TimeoutError("standby walreceiver did not disconnect within timeout")

    def crash_primary(self) -> None:
        if self.primary_alive:
            _pg_ctl(self.pg_bin, self.pg_env, self.primary_dir, "-m", "immediate", "stop", check=False)
            self.primary_alive = False

    def promote_standby(self) -> int:
        with psycopg.connect(self.standby_dsn(dbname="postgres"), autocommit=True) as sconn:
            ok = sconn.execute("SELECT pg_promote(true, 30)").fetchone()[0]
            assert ok is True
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            with psycopg.connect(self.standby_dsn(dbname="postgres"), autocommit=True) as sconn:
                in_rec, tli = sconn.execute(
                    "SELECT pg_is_in_recovery(), CASE WHEN pg_is_in_recovery() THEN (SELECT timeline_id FROM pg_catalog.pg_control_checkpoint()) ELSE ('x' || pg_catalog.substr(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_lsn()), 1, 8))::pg_catalog.bit(32)::pg_catalog.int4 END"
                ).fetchone()
                if not in_rec:
                    return int(tli)
            time.sleep(0.05)
        raise TimeoutError("standby did not exit recovery after pg_promote()")


@contextlib.contextmanager
def primary_and_standby(tmp_path: Path, *, sync: bool = False) -> Iterator[PrimaryStandbyPair]:
    pg_bin, pg_env = find_pg_bin()
    # Keep Unix socket directory short (< 107 byte UNIX_PATH_MAX on Linux!)
    sock_dir = Path(tempfile.mkdtemp(prefix="pgc_fo_"))
    sock_dir.chmod(0o700)
    primary_dir = tmp_path / "primary"
    standby_dir = tmp_path / "standby"
    primary_port = _free_port()
    standby_port = _free_port()
    while standby_port == primary_port:
        standby_port = _free_port()

    pair = PrimaryStandbyPair(
        pg_bin=pg_bin,
        pg_env=pg_env,
        sock_dir=sock_dir,
        primary_dir=primary_dir,
        standby_dir=standby_dir,
        primary_port=primary_port,
        standby_port=standby_port,
    )
    try:
        subprocess.run(
            [str(pg_bin / "initdb"), "-D", str(primary_dir), "-U", "postgres", "--auth=trust", "--no-locale", "-E", "UTF8"],
            capture_output=True,
            text=True,
            env=pg_env,
            check=True,
        )
        (primary_dir / "pg_hba.conf").write_text(
            "local replication all trust\n"
            "local all postgres trust\n"
            "local all all scram-sha-256\n",
            encoding="utf-8",
        )
        with (primary_dir / "postgresql.conf").open("a", encoding="utf-8") as f:
            f.write(
                f"\nlisten_addresses = ''\n"
                f"unix_socket_directories = '{sock_dir}'\n"
                f"port = {primary_port}\n"
                f"wal_level = replica\n"
                f"max_wal_senders = 6\n"
                f"max_replication_slots = 4\n"
                f"hot_standby = on\n"
                f"fsync = on\n"
                f"log_min_messages = warning\n"
                f"synchronous_standby_names = ''\n"
            )

        _pg_ctl(pg_bin, pg_env, primary_dir, "-l", str(tmp_path / "primary.log"), "start")
        pair.primary_alive = True

        # Create saas_support schema + tables BEFORE basebackup
        with psycopg.connect(pair.primary_dsn(dbname="postgres"), autocommit=True) as conn:
            conn.execute("CREATE DATABASE appdb")
            conn.execute("CREATE ROLE app_owner NOLOGIN")
            conn.execute("CREATE ROLE billing_owner LOGIN")  # saas_support projector: must be able to authenticate
        with psycopg.connect(pair.primary_dsn(dbname="appdb"), autocommit=True) as conn:
            conn.execute("CREATE SCHEMA billing AUTHORIZATION billing_owner")
            conn.execute(
                f"""
                CREATE TABLE public.accounts (
                  id bigint PRIMARY KEY,
                  org_id uuid NOT NULL,
                  display_name text NOT NULL,
                  billing_email text NOT NULL,
                  phone text NOT NULL,
                  plan text NOT NULL,
                  status text NOT NULL,
                  credit_balance_cents bigint NOT NULL DEFAULT 0
                );
                ALTER TABLE public.accounts OWNER TO app_owner;
                INSERT INTO public.accounts (id, org_id, display_name, billing_email, phone, plan, status, credit_balance_cents)
                VALUES (101, '{ORG_ACME}', 'Acme Corp', 'billing@acme.example', '555-0199', 'pro', 'active', 2500);

                CREATE TABLE billing.invoices (
                  org_id uuid NOT NULL,
                  id bigint NOT NULL,
                  account_id bigint NOT NULL,
                  total_cents bigint NOT NULL,
                  refunded_cents bigint NOT NULL DEFAULT 0,
                  status text NOT NULL,
                  issued_at timestamptz NOT NULL DEFAULT now(),
                  PRIMARY KEY (org_id, id)
                );
                ALTER TABLE billing.invoices OWNER TO billing_owner;
                INSERT INTO billing.invoices (org_id, id, account_id, total_cents, refunded_cents, status)
                VALUES ('{ORG_ACME}', 1001, 101, 10000, 0, 'paid');
                """
            )

        # Base backup over Unix socket with -R (writes standby.signal + primary_conninfo)
        subprocess.run(
            [
                str(pg_bin / "pg_basebackup"),
                "-h", str(sock_dir),
                "-p", str(primary_port),
                "-U", "postgres",
                "-D", str(standby_dir),
                "-R",
                "-X", "stream",
                "-c", "fast",
            ],
            capture_output=True,
            text=True,
            env=pg_env,
            check=True,
        )
        with (standby_dir / "postgresql.conf").open("a", encoding="utf-8") as f:
            f.write(
                f"\nport = {standby_port}\n"
                f"synchronous_standby_names = ''\n"
            )
        _pg_ctl(pg_bin, pg_env, standby_dir, "-l", str(tmp_path / "standby.log"), "start")
        pair.standby_alive = True

        # Wait until standby is streaming first, then enable synchronous_standby_names if requested
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            with psycopg.connect(pair.primary_dsn(dbname="postgres"), autocommit=True) as pconn:
                row = pconn.execute(
                    "SELECT state FROM pg_stat_replication LIMIT 1"
                ).fetchone()
                if row and row[0] == "streaming":
                    break
            time.sleep(0.05)
        else:
            raise TimeoutError("standby did not reach streaming state")

        if sync:
            with psycopg.connect(pair.primary_dsn(dbname="postgres"), autocommit=True) as pconn:
                pconn.execute("ALTER SYSTEM SET synchronous_standby_names = '*'")
                pconn.execute("SELECT pg_reload_conf()")
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                with psycopg.connect(pair.primary_dsn(dbname="postgres"), autocommit=True) as pconn:
                    row = pconn.execute(
                        "SELECT state, sync_state FROM pg_stat_replication LIMIT 1"
                    ).fetchone()
                    if row and row[0] == "streaming" and row[1] == "sync":
                        break
                time.sleep(0.05)
            else:
                raise TimeoutError("standby did not reach sync_state = 'sync'")

        yield pair
    finally:
        if pair.standby_alive:
            _pg_ctl(pg_bin, pg_env, standby_dir, "-m", "immediate", "stop", check=False)
        if pair.primary_alive:
            _pg_ctl(pg_bin, pg_env, primary_dir, "-m", "immediate", "stop", check=False)
        shutil.rmtree(primary_dir, ignore_errors=True)
        shutil.rmtree(standby_dir, ignore_errors=True)
        shutil.rmtree(sock_dir, ignore_errors=True)


def _install_saas(pair: PrimaryStandbyPair):
    spec = load_preset("saas_support")
    pw = LoginPasswords.generate()
    tinfo = introspect_spec_tables(pair.primary_dsn(), spec)
    comp = compile_spec(spec, table_info=tinfo)
    install_v5(pair.primary_dsn(), comp, passwords=pw)
    lock = capture_manifest_v7(pair.primary_dsn(comp.roles.auditor, pw.auditor), spec)
    pair.wait_standby_caught_up()
    return spec, pw, comp, lock


def _refund_req(invoice_id: str = "1001", amount_cents: int = 500, reason: str = "customer request") -> str:
    return json.dumps({"subject": {"id": invoice_id}, "args": {"amount_cents": amount_cents, "reason": reason}})


def test_v06_standby_check_and_paused_replay_gate(tmp_path: Path) -> None:
    with primary_and_standby(tmp_path, sync=False) as pair:
        spec, pw, comp, lock = _install_saas(pair)

        # Primary check passes with DURABILITY_POSTURE WARN (synchronous_standby_names is empty)
        res_p = check_manifest_v7(pair.primary_dsn(comp.roles.auditor, pw.auditor), lock, spec=spec)
        assert res_p.status == "PASS" and res_p.exit_code == 0
        assert any(f.code == "DURABILITY_POSTURE" and f.severity == "WARN" for f in res_p.findings)

        # Unprivileged auditor on hot standby cannot observe pg_stat_wal_receiver.received_tli, so it
        # MUST fail closed with INCOMPLETE (STANDBY_TIMELINE_UNVERIFIABLE) rather than trust lagging checkpoint tli!
        res_s_aud = check_manifest_v7(pair.standby_dsn(comp.roles.auditor, pw.auditor), lock, spec=spec)
        assert res_s_aud.status == "INCOMPLETE" and res_s_aud.exit_code == 2
        assert any(f.code == "STANDBY_TIMELINE_UNVERIFIABLE" and f.severity == "INCOMPLETE" for f in res_s_aud.findings)

        # Stats-capable role on live streaming standby observes received_tli=1 -> PASS with view-parity WARN
        res_s = check_manifest_v7(pair.standby_dsn(), lock, spec=spec)
        assert res_s.status == "PASS" and res_s.exit_code == 0
        assert any(f.code == "READ_REPLICA_EXACT_VIEW_PARITY_SKIPPED" for f in res_s.findings)
        assert not any(f.code == "DURABILITY_POSTURE" for f in res_s.findings)

        # Pausing WAL replay on standby MUST fail closed (exit 2 / STANDBY_REPLAY_PAUSED) for all callers
        with psycopg.connect(pair.standby_dsn(dbname="postgres"), autocommit=True) as sconn:
            sconn.execute("SELECT pg_wal_replay_pause()")
        try:
            for dsn in (pair.standby_dsn(comp.roles.auditor, pw.auditor), pair.standby_dsn()):
                res_paused = check_manifest_v7(dsn, lock, spec=spec)
                assert res_paused.status == "INCOMPLETE" and res_paused.exit_code == 2
                assert any(f.code == "STANDBY_REPLAY_PAUSED" and f.severity == "INCOMPLETE" for f in res_paused.findings)
        finally:
            with psycopg.connect(pair.standby_dsn(dbname="postgres"), autocommit=True) as sconn:
                sconn.execute("SELECT pg_wal_replay_resume()")

        res_resumed = check_manifest_v7(pair.standby_dsn(), lock, spec=spec)
        assert res_resumed.status == "PASS" and res_resumed.exit_code == 0


def test_v06_async_failover_loss_caught_by_timeline_fence(tmp_path: Path) -> None:
    with primary_and_standby(tmp_path, sync=False) as pair:
        spec, pw, comp, lock = _install_saas(pair)

        tok = new_token()
        with psycopg.connect(pair.primary_dsn(comp.roles.agent_issuer, pw.agent_issuer), autocommit=True) as conn:
            conn.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'bot_async', ARRAY['verb:refund_invoice'], 600, NULL, 'u1', 'async')",
                (token_sha256(tok), ORG_ACME),
            )
        pair.wait_standby_caught_up()

        # Deterministically open a real async network partition before revocation + pause
        pair.sever_replication()

        with psycopg.connect(pair.primary_dsn(comp.roles.admin, pw.admin), autocommit=True) as aconn:
            aconn.execute("SELECT pgcage_api.revoke_grant_v1(%s, 'compromised')", (token_sha256(tok),))
            aconn.execute(
                "SELECT pgcage_api.set_tenant_limits_v1(%s, 'money_out', NULL, NULL, true, 'incident', false)",
                (ORG_ACME,),
            )

        # Crash primary and promote the lagging async standby
        pair.crash_primary()
        new_tli = pair.promote_standby()
        assert new_tli >= 2

        # Confirm the async failover really lost the revocation and pause on the promoted standby
        with psycopg.connect(pair.standby_dsn(), autocommit=True) as conn:
            revoked_at = conn.execute(
                "SELECT revoked_at FROM pgcage.grants WHERE token_sha256 = %s",
                (token_sha256(tok),),
            ).fetchone()[0]
            tl_row = conn.execute(
                "SELECT paused FROM pgcage.tenant_limits WHERE tenant_id = %s AND pool = 'money_out'",
                (ORG_ACME,),
            ).fetchone()
            assert revoked_at is None
            assert tl_row is None or tl_row[0] is False

        # CRITICAL: Even though revoked_at IS NULL on the promoted standby, TIMELINE_FAILOVER_FENCE (55000)
        # immediately blocks EVERY mutating RPC!
        with psycopg.connect(pair.standby_dsn(comp.roles.exec, pw.exec), autocommit=True) as econn:
            with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState, match="TIMELINE_FAILOVER_FENCE"):
                econn.execute(
                    "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_after_async_001', %s::pg_catalog.jsonb)",
                    (tok, _refund_req()),
                )

        # check_manifest_v7 MUST fail with TIMELINE_CHANGED, and capture_manifest_v7 MUST refuse!
        res = check_manifest_v7(pair.standby_dsn(comp.roles.auditor, pw.auditor), lock, spec=spec)
        assert res.status == "FAIL" and res.exit_code == 1
        assert any(f.code == "TIMELINE_CHANGED" and f.severity == "FAIL" for f in res.findings)
        with pytest.raises(ValueError, match="TIMELINE_CHANGED"):
            capture_manifest_v7(pair.standby_dsn(comp.roles.auditor, pw.auditor), spec)

        # Destructive `pgcage disarm` WITHOUT --force-live MUST still refuse on a promoted production primary
        # (cluster_system_id, database_oid, database_name all match — only timeline changed! Sol B2)
        disarm_no_force = render_disarm_sql(spec, reason="accidental_disarm_on_promoted_primary", force_on_live=False)
        with psycopg.connect(pair.standby_dsn(), autocommit=True) as conn:
            with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState, match="LIVE_DATABASE_DISARM_REFUSED"):
                conn.execute(disarm_no_force)


def test_v06_sync_failover_preserves_revocation_and_pause_despite_session_async(tmp_path: Path) -> None:
    with primary_and_standby(tmp_path, sync=True) as pair:
        spec, pw, comp, lock = _install_saas(pair)

        # With synchronous_standby_names = '*', primary check has ZERO DURABILITY_POSTURE WARN!
        res_p = check_manifest_v7(pair.primary_dsn(comp.roles.auditor, pw.auditor), lock, spec=spec)
        assert res_p.status == "PASS" and res_p.exit_code == 0
        assert not any(f.code == "DURABILITY_POSTURE" for f in res_p.findings)

        tok_rev = new_token()
        tok_ok = new_token()
        with psycopg.connect(pair.primary_dsn(comp.roles.agent_issuer, pw.agent_issuer), autocommit=True) as conn:
            conn.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'bot_sync', ARRAY['verb:refund_invoice'], 600, NULL, 'u1', 'sync1')",
                (token_sha256(tok_rev), ORG_ACME),
            )
            conn.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'bot_sync2', ARRAY['verb:refund_invoice'], 600, NULL, 'u1', 'sync2')",
                (token_sha256(tok_ok), ORG_ACME),
            )

        # Deliberately sabotage session synchronous_commit = off (simulating PgBouncer bleed or app async setting)
        with psycopg.connect(pair.primary_dsn(comp.roles.admin, pw.admin), autocommit=True) as aconn:
            aconn.execute("SET synchronous_commit = off")
            assert aconn.execute("SHOW synchronous_commit").fetchone()[0] == "off"
            aconn.execute("SELECT pgcage_api.revoke_grant_v1(%s, 'sync_revoke')", (token_sha256(tok_rev),))
            aconn.execute(
                "SELECT pgcage_api.set_tenant_limits_v1(%s, 'money_out', NULL, NULL, true, 'sync_pause', false)",
                (ORG_ACME,),
            )
            # Transaction-local override must not leak out to the session GUC
            assert aconn.execute("SHOW synchronous_commit").fetchone()[0] == "off"

        # Stronger session setting `remote_apply` MUST be preserved (never downgraded to `on`)!
        with psycopg.connect(pair.primary_dsn(comp.roles.admin, pw.admin), autocommit=False) as aconn:
            aconn.execute("SET synchronous_commit = remote_apply")
            aconn.execute(
                "SELECT pgcage_api.set_tenant_limits_v1(%s, 'money_out', NULL, NULL, true, 'sync_keep_remote_apply', false)",
                (ORG_ACME,),
            )
            assert aconn.execute("SHOW synchronous_commit").fetchone()[0] == "remote_apply"
            aconn.commit()

        # Immediately crash primary (SIGQUIT/immediate) and promote standby!
        pair.crash_primary()
        new_tli = pair.promote_standby()
        assert new_tli >= 2

        # ZERO LOST REVOCATIONS AND ZERO LOST PAUSES!
        with psycopg.connect(pair.standby_dsn(), autocommit=True) as conn:
            revoked_at = conn.execute(
                "SELECT revoked_at FROM pgcage.grants WHERE token_sha256 = %s",
                (token_sha256(tok_rev),),
            ).fetchone()[0]
            paused = conn.execute(
                "SELECT paused FROM pgcage.tenant_limits WHERE tenant_id = %s AND pool = 'money_out'",
                (ORG_ACME,),
            ).fetchone()[0]
            assert revoked_at is not None
            assert paused is True

        # Timeline fence still requires explicit operator rebind after promotion
        with psycopg.connect(pair.standby_dsn(comp.roles.exec, pw.exec), autocommit=True) as econn:
            with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState, match="TIMELINE_FAILOVER_FENCE"):
                econn.execute(
                    "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_before_rebind', %s::pg_catalog.jsonb)",
                    (tok_ok, _refund_req(amount_cents=100)),
                )

        # Operator runs `pgcage rebind` + re-captures lock -> check PASSES cleanly with new timeline_id!
        rebind_sql = render_rebind_sql(spec, reason="planned_sync_failover")
        with psycopg.connect(pair.standby_dsn(), autocommit=True) as conn:
            conn.execute(rebind_sql)
        lock2 = capture_manifest_v7(pair.standby_dsn(comp.roles.auditor, pw.auditor), spec)
        assert lock2["environment"]["identity"]["timeline_id"] == new_tli
        res2 = check_manifest_v7(pair.standby_dsn(comp.roles.auditor, pw.auditor), lock2, spec=spec)
        assert res2.status == "PASS" and res2.exit_code == 0

        # Both the revoked grant AND the paused tenant remain strictly enforced after rebind!
        with psycopg.connect(pair.standby_dsn(comp.roles.exec, pw.exec), autocommit=True) as econn:
            with pytest.raises(psycopg.Error) as exc_rev:
                econn.execute(
                    "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_rev_after_rebind', %s::pg_catalog.jsonb)",
                    (tok_rev, _refund_req(amount_cents=100)),
                )
            assert exc_rev.value.sqlstate == "28000"
            with pytest.raises(psycopg.Error) as exc_pause:
                econn.execute(
                    "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_paused_after_rebind', %s::pg_catalog.jsonb)",
                    (tok_ok, _refund_req(amount_cents=100)),
                )
            assert exc_pause.value.sqlstate == "P0423"


def test_v06_deterministic_provider_idem_key_survives_rewind(tmp_path: Path) -> None:
    with primary_and_standby(tmp_path, sync=False) as pair:
        spec, pw, comp, _lock = _install_saas(pair)

        tok = new_token()
        with psycopg.connect(pair.primary_dsn(comp.roles.agent_issuer, pw.agent_issuer), autocommit=True) as conn:
            conn.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'bot_idem', ARRAY['verb:refund_invoice'], 600, NULL, 'u1', 'idem')",
                (token_sha256(tok), ORG_ACME),
            )
        pair.wait_standby_caught_up()

        # Sever replication BEFORE submit so the admission row is lost on async failover (real lost-commit rewind)
        pair.sever_replication()

        req_json = _refund_req("1001", 500, "customer asked")
        with psycopg.connect(pair.primary_dsn(comp.roles.exec, pw.exec), autocommit=True) as econn:
            sub1 = econn.execute(
                "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_rewind_001', %s::pg_catalog.jsonb)",
                (tok, req_json),
            ).fetchone()[0]
        assert sub1["status"] == "APPROVED"
        with psycopg.connect(pair.primary_dsn(comp.roles.worker, pw.worker), autocommit=True) as wconn:
            claim1 = wconn.execute("SELECT pgcage_api.claim_v1('refund_invoice', 60)").fetchone()[0]
        assert claim1 is not None
        uid1 = claim1["action_uid"]
        idem1 = claim1["provider_idem_key"]
        assert idem1.startswith("pgcage_v1_") and len(idem1) == len("pgcage_v1_") + 64

        # Crash primary, promote standby (lost the action row!), rebind timeline
        pair.crash_primary()
        pair.promote_standby()
        with psycopg.connect(pair.standby_dsn(), autocommit=True) as conn:
            assert conn.execute("SELECT count(*) FROM pgcage.actions").fetchone()[0] == 0
            conn.execute(render_rebind_sql(spec, reason="rewind_recovery"))

        # Agent/caller retries the exact same business operation on the promoted DB -> gets a NEW action_uid,
        # but claim_v1 MUST produce the EXACT SAME business-bound provider_idem_key!
        with psycopg.connect(pair.standby_dsn(), autocommit=True) as conn:
            conn.execute(
                f"INSERT INTO billing.invoices (org_id, id, account_id, total_cents, refunded_cents, status) "
                f"VALUES ('{ORG_ACME}', 1002, 101, 10000, 0, 'paid')"
            )
        with psycopg.connect(pair.standby_dsn(comp.roles.exec, pw.exec), autocommit=True) as econn:
            sub2 = econn.execute(
                "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_rewind_001', %s::pg_catalog.jsonb)",
                (tok, req_json),
            ).fetchone()[0]
        assert sub2["status"] == "APPROVED"
        with psycopg.connect(pair.standby_dsn(comp.roles.worker, pw.worker), autocommit=True) as wconn:
            claim2 = wconn.execute("SELECT pgcage_api.claim_v1('refund_invoice', 60)").fetchone()[0]
        assert claim2 is not None
        uid2 = claim2["action_uid"]
        idem2 = claim2["provider_idem_key"]
        assert uid2 != uid1
        assert idem2 == idem1

        # Changed-subject control (Sol B1): targeting invoice 1002 with the identical operation_id and args
        # after a rewind MUST NOT collide with invoice 1001's provider_idem_key!
        with psycopg.connect(pair.standby_dsn(), autocommit=True) as conn:
            conn.execute("TRUNCATE pgcage.action_events, pgcage.actions CASCADE")
        req_other_subject = _refund_req("1002", 500, "customer asked")
        with psycopg.connect(pair.standby_dsn(comp.roles.exec, pw.exec), autocommit=True) as econn:
            sub3 = econn.execute(
                "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_rewind_001', %s::pg_catalog.jsonb)",
                (tok, req_other_subject),
            ).fetchone()[0]
        assert sub3["status"] == "APPROVED"
        with psycopg.connect(pair.standby_dsn(comp.roles.worker, pw.worker), autocommit=True) as wconn:
            claim3 = wconn.execute("SELECT pgcage_api.claim_v1('refund_invoice', 60)").fetchone()[0]
        assert claim3 is not None
        assert claim3["provider_idem_key"] != idem1

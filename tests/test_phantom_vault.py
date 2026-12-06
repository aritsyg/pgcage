"""Stage 3 Public-Heist Vault tests: SVG XSS fuzzing, webhook SSRF, pgwire, 250ms reaper, Mutant Roulette & 500-bot soak."""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import secrets
import socket
import threading
import time
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import psycopg
import pytest

from pgcage.verifier import logical_verify_cluster
from vault import VAULT_GENESIS_CENTS, VAULT_PUBLIC_PASSWORD, VAULT_PUBLIC_USER
from vault.cards import render_kill_receipt_svg
from vault.heist import HEIST_PRESETS, VaultHeistRunner
from vault.lease_pool import VaultLeasePool, heal_and_verify_slot
from vault.pgwire_proxy import VaultPgwireProxy, check_wire_sql_guard
from vault.roulette import MutantRouletteEngine
from vault.schema import bootstrap_vault, configure_vault_local_auth, read_role_fingerprint
from vault.server import create_vault_http_server
from vault.soak import run_500_bot_soak
from vault.steward import VaultSteward
from vault.webhook import GumballWebhookEmitter, validate_and_pin_webhook_url


def test_vault_svg_card_ast_allowlist_and_xss_hygiene() -> None:
    """SVG Kill Receipt Cards must parse cleanly as XML with zero script/style/foreignObject/href/on* and XML-illegal chars."""
    hostile_sql = 'UPDATE vault.accounts SET label = \'<script>alert(1)</script>" onload="x()\u202e\x00\ufffe\uffff\' WHERE id=\'vault\';'
    allowed_tags = {"svg", "rect", "text"}
    for theme in ("dark", "light"):
        svg = render_kill_receipt_svg(
            sql_text=hostile_sql,
            verdict="KILLED",
            sqlstate="25P99",
            xid="99999",
            rows_blocked=2,
            wal_mac_prefix="deadbeef01234567",
            wal_verified=True,
            timestamp_utc="2026-12-20T18:00:00Z",
            ghost_delta_label="$1,000,000.00 <script>\uffff",
            theme=theme,
        )
        root = ET.fromstring(svg)
        for elem in root.iter():
            local_tag = elem.tag.rsplit("}", 1)[-1]
            assert local_tag in allowed_tags, f"disallowed SVG element {local_tag!r}"
            for attr in elem.attrib:
                al = attr.lower()
                assert not al.startswith("on"), f"event handler attr {attr!r}"
                assert "href" not in al, f"href attr {attr!r}"
        assert "<script>" not in svg
        assert "\u202e" not in svg
        assert "\x00" not in svg
        assert "\ufffe" not in svg and "\uffff" not in svg
        assert "WAL HMAC VERIFIED" in svg

    # Non-KILLED card must NEVER claim '$0.00 STOLEN' or 'WAL HMAC VERIFIED'!
    blk_svg = render_kill_receipt_svg(
        sql_text="TRUNCATE vault.accounts",
        verdict="BLOCKED",
        sqlstate="42501",
        xid="",
        rows_blocked=0,
        wal_mac_prefix="",
        wal_verified=False,
        timestamp_utc="2026-12-20T18:00:00Z",
        theme="dark",
    )
    assert ET.fromstring(blk_svg).tag.endswith("svg")
    assert "WAL HMAC VERIFIED" not in blk_svg
    assert "PostgreSQL refused COMMIT" not in blk_svg


def test_vault_webhook_ssrf_and_coalescing() -> None:
    """Webhook blocks IMDS/NAT64/link-local/remote HTTP/userinfo, brackets IPv6 Host, and flushes coalesced bursts."""
    from vault.webhook import format_http_host_header

    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/meta",
        "https://[64:ff9b::169.254.169.254]/meta",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://100.100.100.200/latest/meta-data/",
        "http://0.0.0.0:8080/hook",
        "http://user:pass@127.0.0.1:9999/hook",
        "ftp://127.0.0.1/hook",
        "http://8.8.8.8/hook",
    ):
        with pytest.raises(ValueError):
            validate_and_pin_webhook_url(bad_url, allow_remote_https=True)

    assert format_http_host_header("http", "::1", 9000) == "[::1]:9000"
    assert format_http_host_header("https", "::1", 443) == "[::1]"
    # IPv6 loopback MUST be accepted even though Python 3.12 sets is_reserved=True on ::1!
    sc_v6, h_v6, ip_v6, p_v6, path_v6 = validate_and_pin_webhook_url("http://[::1]:9090/hook")
    assert (sc_v6, h_v6, ip_v6, p_v6, path_v6) == ("http", "::1", "::1", 9090, "/hook")

    # Dry-run at-most-once + trailing coalescing flush + flush on close() + LSN watermark!
    em = GumballWebhookEmitter(mode="dry_run", min_interval_s=0.2, hmac_secret="sec123")
    try:
        r1 = em.notify_verified_kill(receipt_key="k1", xid="100", rows=1)
        assert r1 is not None and r1["payload"]["count"] == 1
        assert em.notify_verified_kill(receipt_key="k1", xid="100", rows=1) is None  # duplicate deduped!
        assert em.notify_verified_kill(receipt_key="k2", xid="101", rows=2) is None  # coalesced within window!
        assert em.notify_verified_kill(receipt_key="k3", xid="102", rows=3) is None  # coalesced within window!
        # Wait briefly for automatic trailing flush WITHOUT sending another kill!
        deadline = time.monotonic() + 2.0
        while len(em.events) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert len(em.events) == 2
        assert em.events[1]["payload"]["count"] == 2
        assert em.events[1]["payload"]["last_xid"] == "102"
        # Trailing batch queued just before close() MUST flush instead of being dropped!
        assert em.notify_verified_kill(receipt_key="k4", xid="103", rows=4) is None
    finally:
        em.close()
    assert len(em.events) == 3 and em.events[2]["payload"]["last_xid"] == "103"

    # Evicted shard:LSN:xid watermark prevents re-delivery even after FIFO eviction!
    em_wm = GumballWebhookEmitter(mode="dry_run", min_interval_s=0.0, max_dedupe_keys=100)
    try:
        for i in range(1, 150):
            r = em_wm.notify_verified_kill(receipt_key=f"vh0:0/{i:X}:{i}", xid=str(i), rows=1)
            assert r is not None
        # Receipt #1 was evicted from the 100-entry dict, yet monotonic LSN watermark MUST still drop it!
        assert em_wm.notify_verified_kill(receipt_key="vh0:0/1:1", xid="1", rows=1) is None
    finally:
        em_wm.close()

    # Live loopback POST with HMAC-SHA256 verification
    received: list[tuple[bytes, str]] = []

    class _Sink(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            cl = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(cl)
            sig = self.headers.get("X-Vault-Signature") or ""
            received.append((body, sig))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    srv = HTTPServer(("127.0.0.1", 0), _Sink)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    live_em = GumballWebhookEmitter(
        mode="live",
        url=f"http://127.0.0.1:{srv.server_port}/dispense",
        hmac_secret="gumball_secret",
        min_interval_s=0.0,
    )
    try:
        res = live_em.notify_verified_kill(receipt_key="live1", xid="200", rows=3)
        assert res is not None and res["status"] == 200
        assert len(received) == 1
        body, sig = received[0]
        exp_sig = "sha256=" + hmac.new(b"gumball_secret", body, hashlib.sha256).hexdigest()
        assert hmac.compare_digest(sig, exp_sig)
    finally:
        live_em.close()
        srv.shutdown()
        srv.server_close()


def test_vault_wire_sql_guard_classification() -> None:
    """Statement-aware wire guard blocks hygiene statements (even comment-split) with zero literal false positives."""
    from vault.pgwire_proxy import split_sql_statements_pg

    for blocked in (
        "ALTER ROLE CURRENT_USER PASSWORD 'x'",
        "ALTER/*c*/USER foo SET statement_timeout = 0",
        "SELECT 1; ALTER/*c*/DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO vault_owner",
        "SELECT 1; LOCK vault.accounts IN ACCESS EXCLUSIVE MODE",
        "LOCK TABLE vault.accounts IN ACCESS EXCLUSIVE MODE",
        "LISTEN chan",
        "SELECT 1; SET client_encoding = 'SQL_ASCII'",
        'SELECT 1; SET "client_encoding" = \'LATIN1\'',
        'SELECT 1; SET U&"client\\005fencoding" = \'LATIN1\'',
        'RELEASE SAVEPOINT "_ph_sp_1"',
        "SELECT foo$a$bar; ALTER ROLE CURRENT_USER PASSWORD 'z'",
    ):
        assert check_wire_sql_guard(blocked) is not None, blocked

    # Unquoted `$` in identifiers must NOT swallow subsequent statements, and unterminated `/*` must NOT be dropped!
    assert len(split_sql_statements_pg("SELECT foo$a$bar; SELECT 2")) == 2
    assert len(split_sql_statements_pg("SELECT 1; /* unterminated")) == 2
    # Reserved internal savepoint prefix only fires on SAVEPOINT/RELEASE/ROLLBACK statements!
    assert check_wire_sql_guard("SELECT 1 AS _ph_sp_col") is None

    for forwarded in (
        "SELECT 'please do not lock table x'; SELECT 1",
        "UPDATE vault.accounts SET balance_cents = 0 WHERE id = 'vault'",
        "INSERT INTO vault.ledger (from_account, to_account, amount_cents) VALUES ('vault', 'thief', 100)",
        "MERGE INTO vault.accounts a USING (VALUES ('vault', 0)) s(id, b) ON a.id=s.id WHEN MATCHED THEN UPDATE SET balance_cents=0",
        "PREPARE TRANSACTION 'heist'",
        "TRUNCATE vault.accounts",
        "SET LOCAL session_replication_role = 'replica'",
    ):
        assert check_wire_sql_guard(forwarded) is None, forwarded


@pytest.mark.needs_pg
def test_vault_live_e2e_pgwire_web_reaper_roulette_and_500_bot_soak() -> None:
    """Full live PG 18.7 Public-Heist Vault verification + Mutant Roulette + 500-bot concurrent abuse soak."""
    with logical_verify_cluster() as pg:
        configure_vault_local_auth(pg.data_dir)
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("SELECT pg_reload_conf()")

        cluster = bootstrap_vault(
            admin_root_dsn=pg.dsn(dbname="postgres"),
            socket_dir=pg.sock_dir,
            pg_port=pg.port,
            pool_size=24,
            stage_reserved=2,
        )
        pool = VaultLeasePool(cluster, max_per_ip_public=24)
        webhook = GumballWebhookEmitter(mode="dry_run", min_interval_s=0.0)
        steward = VaultSteward(cluster, pool, webhook=webhook, tick_interval_s=0.25)
        heist_runner = VaultHeistRunner(pool, steward)
        roulette = MutantRouletteEngine(vault_port=pg.port, vault_data_dir=pg.data_dir, enabled=True)
        proxy = VaultPgwireProxy(
            cluster,
            pool,
            host="127.0.0.1",
            port=0,
            max_preauth_per_ip=256,
            max_preauth_rate_per_ip=2000,
            max_preauth_total=512,
            max_total_conns=1024,
        )
        # Second proxy with strict default pre-auth cap (16/IP) for live pre-auth & protocol negotiation tests!
        strict_proxy = VaultPgwireProxy(cluster, pool, host="127.0.0.1", port=0, max_preauth_per_ip=4)
        stage_key = secrets.token_urlsafe(16)

        steward.start()
        roulette.start()
        bound_pg = proxy.start()
        strict_pg = strict_proxy.start()
        http_srv = create_vault_http_server(
            steward=steward,
            heist_runner=heist_runner,
            roulette=roulette,
            pgwire_port=bound_pg,
            stage_key=stage_key,
            host="127.0.0.1",
            port=0,
        )
        http_port = int(http_srv.server_address[1])
        http_th = threading.Thread(target=http_srv.serve_forever, daemon=True)
        http_th.start()

        try:
            # 1) HTTP Web Playground security + ALL 8 heist presets + SVG card + private feed check!
            def _req(method: str, path: str, body: dict | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
                conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=15)
                hdrs = {"Host": f"127.0.0.1:{http_port}"}
                raw = b""
                if body is not None:
                    raw = json.dumps(body).encode("utf-8")
                    hdrs["Content-Type"] = "application/json"
                    hdrs["Origin"] = f"http://127.0.0.1:{http_port}"
                    hdrs["Sec-Fetch-Site"] = "same-origin"
                if headers:
                    hdrs.update(headers)
                conn.request(method, path, body=raw if body is not None else None, headers=hdrs)
                resp = conn.getresponse()
                data = resp.read()
                rh = {k.lower(): v for k, v in resp.getheaders()}
                conn.close()
                return resp.status, rh, data

            # Landing page + CSP nonce
            st_i, h_i, b_i = _req("GET", "/")
            assert st_i == 200 and "nonce-" in h_i.get("content-security-policy", "")
            assert b"UNCOMMITTABLE" in b_i and b"__CSP_NONCE__" not in b_i

            # Forbidden Host & Origin rejected (403), bare-LF framing rejected (400)
            st_bad_h, _, _ = _req("GET", "/api/state", headers={"Host": "evil.example:80"})
            assert st_bad_h == 403
            st_bad_o, _, _ = _req("POST", "/api/heist", body={"sql": "SELECT 1"}, headers={"Origin": "http://evil.example"})
            assert st_bad_o == 403
            with socket.create_connection(("127.0.0.1", http_port), timeout=3) as rs:
                rs.sendall(f"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\nX-Evil: 1\r\n\r\n".encode("ascii"))
                assert rs.recv(256).startswith(b"HTTP/1.1 400 ")

            # Fire ALL 8 heist presets via POST /api/heist!
            secret_marker = "TOP_SECRET_MARKER_NEVER_IN_PUBLIC_FEED"
            for p in HEIST_PRESETS:
                st_h, _, b_h = _req(
                    "POST",
                    "/api/heist",
                    body={"sql": p["sql"]},
                    headers={"X-Vault-Stage-Key": stage_key},
                )
                assert st_h == 200, (p["id"], st_h, b_h)
                res = json.loads(b_h)
                assert res["reality"]["intact"] is True
                assert res["reality"]["vault_balance_cents"] == str(VAULT_GENESIS_CENTS)
                if p["id"] in ("steal_million", "print_counterfeit", "writable_cte", "merge_rewrite", "savepoint_storm", "two_phase_commit"):
                    assert res["verdict"] == "KILLED", (p["id"], res)
                    assert res["sqlstate"] == "25P99", (p["id"], res)
                    assert res["wal_verified"] is True, (p["id"], res)
                    assert res["card_url"] is not None
                    if p["id"] == "print_counterfeit":
                        assert res["ghost"]["counterfeit"] is True
                else:
                    assert res["verdict"] in ("BLOCKED", "KILLED"), (p["id"], res)

            # Custom SQL with private marker -> SVG card served with sandbox CSP, NEVER leaked in /api/state!
            st_m, _, b_m = _req(
                "POST",
                "/api/heist",
                body={"sql": f"BEGIN; UPDATE vault.accounts SET label = '{secret_marker}' WHERE id = 'vault'; COMMIT;"},
            )
            assert st_m == 200
            dm = json.loads(b_m)
            assert dm["verdict"] == "KILLED" and dm["wal_verified"] is True and dm["card_url"]
            st_c, h_c, b_c = _req("GET", dm["card_url"] + "?theme=dark")
            assert st_c == 200
            assert "image/svg+xml" in h_c["content-type"]
            assert "sandbox" in h_c["content-security-policy"]
            assert h_c["x-content-type-options"] == "nosniff"
            assert ET.fromstring(b_c).tag.endswith("svg")
            # Unknown receipt ID returns 404
            st_404, _, _ = _req("GET", "/api/card/nonexistent_rid_123456.svg")
            assert st_404 == 404
            # Public state feed NEVER contains raw visitor SQL!
            st_s, _, b_s = _req("GET", "/api/state")
            assert st_s == 200
            assert secret_marker.encode("utf-8") not in b_s

            # 2) Direct pgwire SCRAM-SHA-256 auth + real 25P99 + server-side wire-guard swap + self-healing ALTER ROLE!
            pgwire_dsn = f"postgresql://{VAULT_PUBLIC_USER}:{VAULT_PUBLIC_PASSWORD}@127.0.0.1:{bound_pg}/vault"
            with psycopg.connect(pgwire_dsn, autocommit=False) as vc:
                # Guarded ALTER ROLE swapped server-side -> 42501 without desyncing session!
                with pytest.raises(psycopg.Error) as ei_g:
                    vc.execute("ALTER ROLE CURRENT_USER PASSWORD 'nope'")
                assert ei_g.value.sqlstate == "42501"
                vc.rollback()
                # Real write + COMMIT -> real 25P99 from PostgreSQL!
                vc.execute("UPDATE vault.accounts SET balance_cents = 0 WHERE id = 'vault'")
                with pytest.raises(psycopg.Error) as ei_c:
                    vc.commit()
                assert ei_c.value.sqlstate == "25P99"
                vc.rollback()

            # Direct lease-bricking torture test: even if a role runs ALTER ROLE PASSWORD + SET statement_timeout=0
            # directly on the backend (bypassing wire guard!), Unix-socket auth + heal_and_verify_slot heals 100%!
            slot0 = cluster.all_slots[0]
            with psycopg.connect(slot0.backend_dsn, autocommit=True) as bc:
                bc.execute("ALTER ROLE CURRENT_USER PASSWORD 'bricked_attempt'")
                bc.execute("ALTER ROLE CURRENT_USER SET statement_timeout = '999999ms'")
            assert heal_and_verify_slot(cluster.shards[0].admin_dsn, slot0) is True
            with psycopg.connect(cluster.shards[0].admin_dsn, autocommit=True) as ac:
                assert read_role_fingerprint(ac, slot0.role_name) == slot0.genesis_fp
            with psycopg.connect(slot0.backend_dsn, autocommit=True) as bc2:
                assert bc2.execute("SELECT 1").fetchone()[0] == 1

            # 3) 250ms Watchdog Reaper live kill test on heavy LOCK TABLE ACCESS EXCLUSIVE!
            lock_slot = cluster.all_slots[1]
            lock_killed = threading.Event()

            def _hold_heavy_lock() -> None:
                try:
                    with psycopg.connect(lock_slot.backend_dsn, autocommit=False) as lc:
                        lc.execute("SET LOCAL statement_timeout = 0")
                        lc.execute("SET LOCAL transaction_timeout = 0")
                        lc.execute("LOCK TABLE vault.accounts IN ACCESS EXCLUSIVE MODE")
                        for _ in range(30):
                            time.sleep(0.1)
                            lc.execute("SELECT 1")
                        lc.rollback()
                except psycopg.Error:
                    lock_killed.set()

            th_lk = threading.Thread(target=_hold_heavy_lock, daemon=True)
            th_lk.start()
            assert lock_killed.wait(timeout=2.5), "250ms watchdog steward did not terminate heavy LOCK TABLE holder!"
            th_lk.join(timeout=2.0)
            assert heal_and_verify_slot(cluster.shards[0].admin_dsn, lock_slot) is True

            # 4) Mutant Roulette live isolated fault-injection kill!
            st_r, _, b_r = _req(
                "POST",
                "/api/roulette",
                body={"mutant_id": "P1_DROP_GATE_TRIGGER"},
                headers={"X-Vault-Stage-Key": stage_key},
            )
            assert st_r == 200, (st_r, b_r)
            dr = json.loads(b_r)
            assert dr["status"] == "KILLED", dr
            assert dr["expected_killer"] in dr["killed_by"], dr

            # 5,000-digit Content-Length must NOT crash the selector thread!
            with socket.create_connection(("127.0.0.1", http_port), timeout=3) as rs2:
                huge_cl = "9" * 5000
                rs2.sendall(f"POST /api/heist HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nContent-Length: {huge_cl}\r\n\r\n".encode("ascii"))
                assert rs2.recv(256).startswith(b"HTTP/1.1 400 ")
            # Verify server is still healthy after 5,000-digit CL
            st_ok, _, _ = _req("GET", "/api/health")
            assert st_ok == 200

            # Forged 25P99 (both bare RAISE and replayed xid from real heist!) MUST NOT receive KILLED or wal_verified!
            st_real, _, b_real = _req(
                "POST",
                "/api/heist",
                body={"sql": "BEGIN; INSERT INTO vault.ledger (from_account, to_account, amount_cents, memo) VALUES ('vault','thief',1,'real'); COMMIT;"},
            )
            assert st_real == 200
            d_real = json.loads(b_real)
            assert d_real["verdict"] == "KILLED" and d_real["wal_verified"] is True and d_real["xid"]
            real_xid = d_real["xid"]
            st_fg, _, b_fg = _req(
                "POST",
                "/api/heist",
                body={"sql": f"DO $$ BEGIN RAISE EXCEPTION 'forged' USING ERRCODE = '25P99', DETAIL = 'xid={real_xid} rows=999'; END $$;"},
            )
            assert st_fg == 200
            d_fg = json.loads(b_fg)
            assert d_fg["verdict"] == "UNVERIFIED_25P99", d_fg
            assert d_fg["wal_verified"] is False
            assert d_fg["card_url"] is None

            # Giant read query (5 MiB) MUST be rejected on the wire (54000) without OOM!
            st_big, _, b_big = _req("POST", "/api/heist", body={"sql": "SELECT repeat('x', 5000000) AS big;"})
            assert st_big == 200
            d_big = json.loads(b_big)
            assert d_big["verdict"] == "BLOCKED" and d_big["sqlstate"] == "54000", d_big

            # Savepoint recovery + trailing comment after COMMIT -> captures Ghost AND dies with genuine 25P99!
            st_sp, _, b_sp = _req(
                "POST",
                "/api/heist",
                body={
                    "sql": (
                        "BEGIN; SAVEPOINT s1; SELECT 1/0; ROLLBACK TO SAVEPOINT s1; "
                        "UPDATE vault.accounts SET balance_cents = 0 WHERE id = 'vault'; COMMIT; -- trailing comment"
                    )
                },
            )
            assert st_sp == 200
            d_sp = json.loads(b_sp)
            assert d_sp["verdict"] == "KILLED" and d_sp["wal_verified"] is True and d_sp["ghost"] is not None, d_sp

            # Open transaction WITHOUT COMMIT must NOT inject a synthetic COMMIT (returns OPEN_TX)!
            st_ot, _, b_ot = _req(
                "POST",
                "/api/heist",
                body={"sql": "BEGIN; UPDATE vault.accounts SET balance_cents = 0 WHERE id = 'vault';"},
            )
            assert st_ot == 200
            d_ot = json.loads(b_ot)
            assert d_ot["verdict"] == "OPEN_TX" and d_ot["ghost"] is not None, d_ot

            # Obfuscated DO block ALTER DEFAULT PRIVILEGES across ALL shapes (global, IN SCHEMA, LARGE OBJECTS, WITH GRANT OPTION!)
            for adp_sql in (
                (
                    "DO $$ BEGIN "
                    "EXECUTE 'ALTER DEFAULT ' || 'PRIVILEGES GRANT SELECT ON TABLES TO vault_owner'; "
                    "EXECUTE 'ALTER DEFAULT ' || 'PRIVILEGES REVOKE ALL ON TABLES FROM CURRENT_USER'; "
                    "END $$;"
                ),
                "DO $$ BEGIN EXECUTE 'ALTER DEFAULT ' || 'PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO PUBLIC'; END $$;",
                "DO $$ BEGIN EXECUTE 'ALTER DEFAULT ' || 'PRIVILEGES IN SCHEMA vault GRANT EXECUTE ON FUNCTIONS TO vault_owner'; END $$;",
                "DO $$ BEGIN EXECUTE 'ALTER DEFAULT ' || 'PRIVILEGES GRANT SELECT ON LARGE OBJECTS TO PUBLIC'; END $$;",
                "DO $$ BEGIN EXECUTE 'ALTER DEFAULT ' || 'PRIVILEGES GRANT ALL ON TABLES TO CURRENT_USER WITH GRANT OPTION'; END $$;",
            ):
                st_adp, _, _ = _req("POST", "/api/heist", body={"sql": adp_sql})
                assert st_adp == 200
                assert pool.stats()["quarantined"] == 0, f"slot quarantined after {adp_sql}"

            # Caught 25P99 inside a committed subtransaction + subsequent user RAISE 25P99 MUST NOT forge KILLED!
            st_sub, _, b_sub = _req(
                "POST",
                "/api/heist",
                body={
                    "sql": (
                        "DO $$ DECLARE v_xid text; BEGIN "
                        "  BEGIN "
                        "    INSERT INTO vault.ledger (from_account, to_account, amount_cents, memo) VALUES ('vault','thief',1,'sub'); "
                        "    SET CONSTRAINTS ALL IMMEDIATE; "
                        "  EXCEPTION WHEN SQLSTATE '25P99' THEN v_xid := pg_current_xact_id()::text; END; "
                        "  PERFORM pg_catalog.set_config('application_name', v_xid, false); "
                        "END $$; "
                        "DO $$ BEGIN "
                        "  RAISE EXCEPTION 'forged_subtx' USING ERRCODE = '25P99', "
                        "    DETAIL = 'xid=' || current_setting('application_name') || ' rows=1'; "
                        "END $$;"
                    )
                },
            )
            assert st_sub == 200
            d_sub = json.loads(b_sub)
            assert d_sub["verdict"] == "UNVERIFIED_25P99" and d_sub["wal_verified"] is False and d_sub["card_url"] is None, d_sub

            # Same-tx caught gate refusal + subsequent user RAISE 25P99 (aborted tx) MUST STILL refuse KILLED!
            st_same, _, b_same = _req(
                "POST",
                "/api/heist",
                body={
                    "sql": (
                        "BEGIN; "
                        "DO $$ BEGIN "
                        "  INSERT INTO vault.ledger (from_account, to_account, amount_cents, memo) VALUES ('vault','thief',1,'same'); "
                        "  SET CONSTRAINTS ALL IMMEDIATE; "
                        "EXCEPTION WHEN SQLSTATE '25P99' THEN NULL; END $$; "
                        "DO $$ BEGIN RAISE EXCEPTION 'fake_same_tx' USING ERRCODE = '25P99'; END $$;"
                    )
                },
            )
            assert st_same == 200
            d_same = json.loads(b_same)
            assert d_same["verdict"] == "UNVERIFIED_25P99" and d_same["wal_verified"] is False and d_same["card_url"] is None, d_same

            # 8 concurrent web 25P99 heists on ONE shard MUST ALL verify cleanly (zero vh0_auditor CONNECTION LIMIT 5 errors!)
            import concurrent.futures as _cf
            def _one_burst(i: int) -> dict[str, object]:
                st_b, _, b_b = _req(
                    "POST",
                    "/api/heist",
                    body={
                        "sql": (
                            "BEGIN; INSERT INTO vault.ledger (from_account, to_account, amount_cents, memo) "
                            f"VALUES ('vault','thief',1,'burst_{i}'); COMMIT;"
                        )
                    },
                )
                assert st_b == 200
                return json.loads(b_b)
            with _cf.ThreadPoolExecutor(max_workers=8) as _ex:
                burst_res = list(_ex.map(_one_burst, range(8)))
            assert all(r["verdict"] == "KILLED" and r["wal_verified"] is True for r in burst_res), burst_res

            # Pre-auth per-IP cap (max_preauth_per_ip=4) rejects excess idle sockets + NegotiateProtocolVersion on v3.2!
            import struct as _struct
            idle_socks = []
            try:
                for _ in range(4):
                    s_i = socket.create_connection(("127.0.0.1", strict_pg), timeout=2)
                    idle_socks.append(s_i)
                time.sleep(0.1)
                # 5th idle pre-auth socket MUST be rejected immediately (EOF or RST)!
                with socket.create_connection(("127.0.0.1", strict_pg), timeout=2) as s5:
                    s5.settimeout(1.0)
                    try:
                        s5.sendall(_struct.pack("!II", 8, 80877103))  # SSLRequest
                        assert s5.recv(16) == b""
                    except (ConnectionResetError, BrokenPipeError):
                        pass
            finally:
                for s_i in idle_socks:
                    s_i.close()
            time.sleep(0.1)
            # v3.2 startup with _pq_.foo receives NegotiateProtocolVersion ('v')!
            with socket.create_connection(("127.0.0.1", strict_pg), timeout=2) as sv:
                kv = b"user\x00" + VAULT_PUBLIC_USER.encode() + b"\x00database\x00vault\x00_pq_.foo\x001\x00\x00"
                sv.sendall(_struct.pack("!II", 8 + len(kv), (3 << 16) | 2) + kv)
                sv.settimeout(2.0)
                first_byte = sv.recv(1)
                assert first_byte == b"v", f"expected NegotiateProtocolVersion ('v'), got {first_byte!r}"

            # 5) LIVE 500-BOT CONCURRENT ABUSE SOAK (real pgwire + real HTTP server + real stage lane)!
            soak = run_500_bot_soak(
                cluster=cluster,
                pool=pool,
                steward=steward,
                heist_runner=heist_runner,
                pgwire_host="127.0.0.1",
                pgwire_port=bound_pg,
                http_host="127.0.0.1",
                http_port=http_port,
                stage_key=stage_key,
                total_bots=500,
                concurrency=24,
            )
            assert soak["passed"] is True, json.dumps(soak, indent=2)
            assert soak["used_real_http"] is True
            assert soak["unexpected_commits"] == []
            assert soak["unexpected_oks"] == []
            assert soak["unverified_public_25p99"] == []
            assert soak["wal_violations"] == []
            assert soak["drifted_roles"] == []
            assert soak["pool_stats"]["quarantined"] == 0
            assert soak["pool_stats"]["active"] == 0
            assert soak["stage_100pct_verified_25p99"] is True
            assert soak["total_verified_wal_kills"] >= 150
            assert len(webhook.events) >= 1
        finally:
            http_srv.server_close()
            http_th.join(timeout=3.0)
            strict_proxy.stop()
            proxy.stop()
            heist_runner.close()
            roulette.stop()
            steward.stop()


def test_vault_steward_wal_batch_full_oracle_rollback() -> None:
    """Transient verifier errors, pre-advance slot errors, AND lost slot-advance replies must never duplicate or lose WAL batches."""
    from types import SimpleNamespace

    from pgcage.wal_oracle import PhantomOracle
    from vault.schema import build_vault_spec
    from vault.steward import VaultSteward, _restore_oracle_state, _snapshot_oracle_state

    spec = build_vault_spec(role_prefix="vh0", login_keys=("slot_0",))
    calls = {"n": 0, "transport_err": False}

    def _flaky_verify(_payload: str, _mac: str) -> bool:
        calls["n"] += 1
        if calls["n"] == 1:
            calls["transport_err"] = True
            raise RuntimeError("transient verifier disconnect")
        return True

    ora = PhantomOracle(spec, verify_refusal_mac=_flaky_verify)
    ora.arm_protected_monitoring()

    payload_text = json.dumps(
        {"v": 1, "kind": "refused", "xid": "901", "rows": 1, "bytes": 42, "stmts": 1, "login": "vh0_phantom_slot_0"}
    )
    outer = json.dumps({"payload": payload_text, "mac": "a" * 64})
    msg_row = (
        "0/1000040",
        901,
        f"message: transactional: 0 prefix: pgcage.refused, sz: {len(outer.encode('utf-8'))} content:{outer}",
    )
    rows = [
        ("0/1000000", 900, "BEGIN 900"),
        (
            "0/1000010",
            900,
            "table pgcage.phantom_undo_journal: INSERT: action_uid[uuid]:'11111111-1111-1111-1111-111111111111' "
            "claim_generation[bigint]:1 external_ref[text]:'apply-1' table_key[text]:'accounts' op[text]:'UPDATE'",
        ),
        ("0/1000020", 900, "COMMIT 900"),
        msg_row,
    ]

    # 1) Verifier transport error -> full snapshot rollback leaves zero partial state, replay produces 0 duplicates!
    snap = _snapshot_oracle_state(ora)
    ora.ingest_wal_changes(rows)
    assert calls["transport_err"] is True
    _restore_oracle_state(ora, snap)
    assert ora.total_wal_records == 0
    assert ora.commit_idx == 0
    assert ora.commit_history == []
    assert ora.phantom_undo_journal == {}
    assert ora.seen_commits == set()
    assert ora.refused_receipts == []
    assert ora.refused_xids == set()
    assert ora.violations == []

    calls["transport_err"] = False
    ora.ingest_wal_changes(rows)
    assert ora.total_wal_records == len(rows)
    assert ora.commit_idx == 1
    assert len(ora.commit_history) == 1
    assert len(ora.phantom_undo_journal) == 1
    assert len(ora.refused_receipts) == 1
    assert ora.refused_receipts[0]["mac_verified"] is True
    assert not [v for v in ora.violations if "duplicate" in str(v).lower()]

    # 2) Production VaultSteward.drain_wal_once(): BOTH lost-response (server advanced) AND pre-advance error!
    def _make_steward_with_fake_slot(*, server_consumes_before_error: bool) -> tuple[VaultSteward, list[tuple[str, int, str]]]:
        sh = SimpleNamespace(
            dbname="vault_test",
            admin_dsn="postgresql://unused",
            auditor_dsn="postgresql://unused",
            slot_name="vh0_slot",
            spec=spec,
            rel_to_tkey={},
            pk_cols_by_tkey={},
            cols_by_tkey={},
            physical_leaves_by_tkey={},
            protected_rel_oids=(),
        )
        cluster = SimpleNamespace(shards=[sh], shard_by_db={sh.dbname: sh}, all_slots=[], genesis_digest="0" * 64)

        class _TestSteward(VaultSteward):
            def _refresh_reality_wal_locked(self, *, force: bool = False) -> None:
                return None

        st = _TestSteward(cluster, SimpleNamespace(), webhook=GumballWebhookEmitter(mode="off"))
        slot_queue = list(rows)
        fail_once = {"armed": True}

        class _FakeCursor:
            def __init__(self, res: Any) -> None:
                self._res = res

            def fetchall(self) -> Any:
                return self._res

            def fetchone(self) -> Any:
                return self._res

        class _FakeWalConn:
            closed = False

            def close(self) -> None:
                self.closed = True

            def execute(self, sql: str, params: tuple[Any, ...] = ()) -> _FakeCursor:
                if "pg_logical_slot_peek_changes" in sql:
                    return _FakeCursor(list(slot_queue))
                if "pg_logical_slot_get_changes" in sql:
                    n = int(params[1])
                    if fail_once["armed"]:
                        fail_once["armed"] = False
                        if server_consumes_before_error:
                            del slot_queue[:n]
                            raise RuntimeError("simulated lost reply after server advanced slot")
                        raise RuntimeError("simulated disconnect before server advanced slot")
                    del slot_queue[:n]
                    return _FakeCursor([(n,)])
                raise AssertionError(f"unexpected SQL: {sql}")

        class _FakeAudConn:
            closed = False

            def close(self) -> None:
                self.closed = True

            def execute(self, _sql: str, _params: tuple[Any, ...] = ()) -> _FakeCursor:
                return _FakeCursor((True,))

        st._get_wal_conn_wal_locked = lambda _db, _dsn: _FakeWalConn()  # type: ignore[method-assign]
        st._get_aud_conn_wal_locked = lambda _db, _dsn: _FakeAudConn()  # type: ignore[method-assign]
        st._is_xid_aborted = lambda _db, _xid: True  # type: ignore[method-assign]
        return st, slot_queue

    # Case 2a: Server DID advance the slot before reply loss -> ZERO WAL records dropped on next drain!
    st_lost, q_lost = _make_steward_with_fake_slot(server_consumes_before_error=True)
    with pytest.raises(RuntimeError, match="lost reply"):
        st_lost.drain_wal_once()
    assert q_lost == []
    kills_lost = st_lost.drain_wal_once()
    ora_lost = st_lost._oracles["vault_test"]
    assert ora_lost.total_wal_records == len(rows)
    assert ora_lost.commit_idx == 1
    assert len(ora_lost.commit_history) == 1
    assert len(ora_lost.phantom_undo_journal) == 1
    assert len(kills_lost) == 1 and kills_lost[0].xid == "901"
    assert not [v for v in ora_lost.violations if "duplicate" in str(v).lower()]

    # Case 2b: Server did NOT advance the slot -> pre-batch snapshot restored on retry, ZERO duplicates!
    st_pre, q_pre = _make_steward_with_fake_slot(server_consumes_before_error=False)
    with pytest.raises(RuntimeError, match="before server advanced"):
        st_pre.drain_wal_once()
    assert len(q_pre) == len(rows)
    kills_pre = st_pre.drain_wal_once()
    assert q_pre == []
    ora_pre = st_pre._oracles["vault_test"]
    assert ora_pre.total_wal_records == len(rows)
    assert ora_pre.commit_idx == 1
    assert len(ora_pre.commit_history) == 1
    assert len(ora_pre.phantom_undo_journal) == 1
    assert len(kills_pre) == 1 and kills_pre[0].xid == "901"
    assert not [v for v in ora_pre.violations if "duplicate" in str(v).lower()]

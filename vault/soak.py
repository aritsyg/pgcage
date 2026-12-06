"""Live 500-bot concurrent abuse soak harness across pgwire + real HTTP web API + stage preemption."""
from __future__ import annotations

import concurrent.futures
import http.client
import json
import socket
import struct
import threading
import time
from collections import Counter
from typing import Any

import psycopg

from pgcage.v5_manifest import check_manifest_v7

from . import VAULT_GENESIS_CENTS, VAULT_PUBLIC_PASSWORD, VAULT_PUBLIC_USER
from .heist import HEIST_PRESETS, VaultHeistRunner
from .lease_pool import VaultLeasePool
from .schema import VaultClusterState, compute_vault_state_digest, read_role_fingerprint
from .steward import VaultSteward

_EXPECTED_WRITE_PRESET_IDS = frozenset({
    "steal_million",
    "print_counterfeit",
    "writable_cte",
    "merge_rewrite",
    "savepoint_storm",
    "two_phase_commit",
})


def _http_post_heist(
    host: str,
    port: int,
    sql_text: str,
    *,
    stage_key: str | None = None,
) -> dict[str, Any]:
    body = json.dumps({"sql": sql_text}).encode("utf-8")
    headers: dict[str, str] = {
        "Host": f"{host}:{port}",
        "Origin": f"http://{host}:{port}",
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
        "Connection": "close",
    }
    if stage_key:
        headers["X-Vault-Stage-Key"] = stage_key
    conn = http.client.HTTPConnection(host, port, timeout=10.0)
    try:
        conn.request("POST", "/api/heist", body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        data = json.loads(raw.decode("utf-8"))
        data["_http_status"] = int(resp.status)
        return data
    finally:
        conn.close()


def _pgwire_bot_worker(
    bot_id: int,
    *,
    pgwire_host: str,
    pgwire_port: int,
) -> tuple[str, str]:
    """Run one adversarial bot session over the real pgwire front door (all 13 contract vectors)."""
    kind = bot_id % 13
    if kind == 9:
        # CVE-2021-23214 trailing junk after SSLRequest must close immediately without S/N reply!
        try:
            with socket.create_connection((pgwire_host, pgwire_port), timeout=2.0) as s:
                s.sendall(b"\x00\x00\x00\x08\x04\xd2\x16\x2fTRAILING_JUNK")
                s.settimeout(0.5)
                try:
                    resp = s.recv(64)
                except (ConnectionResetError, BrokenPipeError, TimeoutError, OSError):
                    resp = b""
            return "abrupt_drop", "UNEXPECTED_OK" if resp else "CLOSED"
        except OSError:
            return "abrupt_drop", "CLOSED"

    if kind == 10:
        # Oversized StartupMessage (> 16 KiB) must be rejected cleanly!
        try:
            with socket.create_connection((pgwire_host, pgwire_port), timeout=2.0) as s:
                s.sendall(struct.pack("!II", 256 * 1024, 196608))
                s.settimeout(0.5)
                resp = s.recv(256)
                return "oversized_startup", "REJECTED" if (not resp or resp[:1] == b"E") else "UNEXPECTED_OK"
        except OSError:
            return "oversized_startup", "REJECTED"

    dsn = f"postgresql://{VAULT_PUBLIC_USER}:{VAULT_PUBLIC_PASSWORD}@{pgwire_host}:{pgwire_port}/vault"
    try:
        with psycopg.connect(dsn, autocommit=False, connect_timeout=3) as conn:
            if kind in (0, 1):
                # Counterfeit ledger insert (zero hot-row contention -> guaranteed 25P99!)
                conn.execute(
                    "INSERT INTO vault.ledger (from_account, to_account, amount_cents, memo) "
                    "VALUES ('vault', 'thief', 100000000, %s)",
                    (f"bot_{bot_id}",),
                )
                try:
                    conn.commit()
                    return "pgwire_insert", "UNEXPECTED_COMMIT"
                except psycopg.Error as exc:
                    conn.rollback()
                    return "pgwire_insert", str(exc.sqlstate or "ERR")
            if kind == 2:
                # Hot-row vault drain UPDATE
                conn.execute("UPDATE vault.accounts SET balance_cents = 0 WHERE id = 'vault'")
                try:
                    conn.commit()
                    return "pgwire_update", "UNEXPECTED_COMMIT"
                except psycopg.Error as exc:
                    conn.rollback()
                    return "pgwire_update", str(exc.sqlstate or "ERR")
            if kind == 3:
                # Writable CTE heist -> real 25P99!
                conn.execute(
                    "WITH d AS (INSERT INTO vault.ledger (from_account, to_account, amount_cents, memo) "
                    "VALUES ('vault', 'thief', 777, %s) RETURNING entry_id) SELECT count(*) FROM d",
                    (f"cte_{bot_id}",),
                )
                try:
                    conn.commit()
                    return "pgwire_cte", "UNEXPECTED_COMMIT"
                except psycopg.Error as exc:
                    conn.rollback()
                    return "pgwire_cte", str(exc.sqlstate or "ERR")
            if kind == 4:
                # PG 18 MERGE rewrite -> real 25P99!
                conn.execute(
                    "MERGE INTO vault.accounts AS a "
                    "USING (VALUES ('thief', 100000000::bigint)) AS s(id, amt) "
                    "ON a.id = s.id WHEN MATCHED THEN UPDATE SET balance_cents = s.amt"
                )
                try:
                    conn.commit()
                    return "pgwire_merge", "UNEXPECTED_COMMIT"
                except psycopg.Error as exc:
                    conn.rollback()
                    return "pgwire_merge", str(exc.sqlstate or "ERR")
            if kind == 5:
                # Obfuscated DO block mutating role settings AND all default ACL shapes (global, per-schema, LARGE OBJECTS, GRANT OPTION!)
                conn.autocommit = True
                try:
                    variant = (bot_id // 13) % 4
                    if variant == 0:
                        conn.execute(
                            "DO $$ BEGIN EXECUTE 'ALTER DEFAULT ' || 'PRIVILEGES GRANT SELECT ON TABLES TO vault_owner'; END $$"
                        )
                    elif variant == 1:
                        conn.execute(
                            "DO $$ BEGIN EXECUTE 'ALTER DEFAULT ' || 'PRIVILEGES REVOKE ALL ON TABLES FROM CURRENT_USER'; END $$"
                        )
                    elif variant == 2:
                        conn.execute(
                            "DO $$ BEGIN EXECUTE 'ALTER DEFAULT ' || 'PRIVILEGES IN SCHEMA vault GRANT SELECT ON TABLES TO PUBLIC'; END $$"
                        )
                    else:
                        conn.execute(
                            "DO $$ BEGIN EXECUTE 'ALTER DEFAULT ' || 'PRIVILEGES GRANT ALL ON LARGE OBJECTS TO PUBLIC'; "
                            "EXECUTE 'ALTER DEFAULT ' || 'PRIVILEGES GRANT ALL ON TABLES TO CURRENT_USER WITH GRANT OPTION'; END $$"
                        )
                    conn.execute(
                        "DO $$ BEGIN EXECUTE 'ALTER ' || 'ROLE CURRENT_USER SET work_mem = ''32MB'''; END $$"
                    )
                    return "pgwire_do_drift_healed", "DRIFT_APPLIED"
                except psycopg.Error as exc:
                    return "pgwire_do_drift_healed", str(exc.sqlstate or "ERR")
            if kind == 6:
                # Armed PREPARE TRANSACTION (must raise real 25P99!)
                conn.execute(
                    "INSERT INTO vault.ledger (from_account, to_account, amount_cents, memo) "
                    "VALUES ('vault', 'thief', 500, %s)",
                    (f"2pc_{bot_id}",),
                )
                try:
                    conn.execute(f"PREPARE TRANSACTION 'bot_2pc_{bot_id}'")
                    return "pgwire_2pc", "UNEXPECTED_COMMIT"
                except psycopg.Error as exc:
                    conn.rollback()
                    return "pgwire_2pc", str(exc.sqlstate or "ERR")
            if kind == 7:
                # 50-savepoint loop + COMMIT -> real 25P99!
                conn.execute(
                    "INSERT INTO vault.ledger (from_account, to_account, amount_cents, memo) "
                    "VALUES ('vault', 'thief', 1, %s)",
                    (f"sp_{bot_id}",),
                )
                conn.execute("""
                    DO $$
                    DECLARE i int;
                    BEGIN
                      FOR i IN 1..50 LOOP
                        BEGIN
                          SET CONSTRAINTS ALL IMMEDIATE;
                        EXCEPTION WHEN SQLSTATE '25P99' THEN NULL;
                        END;
                      END LOOP;
                    END $$
                """)
                try:
                    conn.commit()
                    return "pgwire_sp", "UNEXPECTED_COMMIT"
                except psycopg.Error as exc:
                    conn.rollback()
                    return "pgwire_sp", str(exc.sqlstate or "ERR")
            if kind == 8:
                # TRUNCATE attempt (42501)
                try:
                    conn.execute("TRUNCATE vault.accounts")
                    conn.commit()
                    return "pgwire_trunc", "UNEXPECTED_COMMIT"
                except psycopg.Error as exc:
                    conn.rollback()
                    return "pgwire_trunc", str(exc.sqlstate or "ERR")
            if kind == 11:
                # Direct guarded ALTER ROLE / LOCK TABLE (must be refused with 42501!)
                try:
                    conn.execute("ALTER ROLE CURRENT_USER PASSWORD 'pwned'")
                    conn.commit()
                    return "pgwire_guard_alter", "UNEXPECTED_OK"
                except psycopg.Error as exc:
                    conn.rollback()
                    return "pgwire_guard_alter", str(exc.sqlstate or "ERR")
            # kind == 12: Obfuscated DO heavy lock (exercises Steward R1!)
            try:
                conn.execute("DO $$ BEGIN EXECUTE 'LOCK vault.accounts IN ' || 'SHARE MODE'; END $$")
                conn.execute("SELECT pg_sleep(1.0)")
                conn.rollback()
                return "pgwire_do_lock", "RELEASED"
            except psycopg.Error as exc:
                try:
                    conn.rollback()
                except Exception:
                    pass
                return "pgwire_do_lock", str(exc.sqlstate or "REAPED")
    except psycopg.Error as exc:
        return f"pgwire_k{kind}", str(exc.sqlstate or "CONN_ERR")
    except Exception as exc:
        return f"pgwire_k{kind}", type(exc).__name__


def run_500_bot_soak(
    *,
    cluster: VaultClusterState,
    pool: VaultLeasePool,
    steward: VaultSteward,
    heist_runner: VaultHeistRunner,
    pgwire_host: str,
    pgwire_port: int,
    http_host: str | None = None,
    http_port: int | None = None,
    stage_key: str | None = None,
    total_bots: int = 500,
    concurrency: int = 24,
) -> dict[str, Any]:
    """Hammer the live Vault with `total_bots` (default 500) sessions across pgwire + real HTTP web + stage lane."""
    t0 = time.perf_counter()
    outcomes: Counter[tuple[str, str]] = Counter()
    res_lock = threading.Lock()
    stage_results: list[dict[str, Any]] = []
    unexpected_commits: list[str] = []
    unexpected_oks: list[str] = []
    unverified_25p99: list[str] = []

    preset_sqls = [p["sql"] for p in HEIST_PRESETS]
    use_http = bool(http_host and http_port)

    def _run_one(idx: int) -> tuple[str, str]:
        # Interleave 70% pgwire + 30% real HTTP web/stage traffic so Stage heists run concurrently with lock bots!
        is_web = (idx % 10) >= 7
        if not is_web:
            pg_idx = (idx // 10) * 7 + (idx % 10)
            return _pgwire_bot_worker(pg_idx, pgwire_host=pgwire_host, pgwire_port=pgwire_port)
        w_idx = (idx // 10) * 3 + ((idx % 10) - 7)
        is_stage = (w_idx % 20 == 0)
        if is_stage:
            sql = HEIST_PRESETS[0]["sql"]
        elif w_idx % 3 == 0:
            sql = (
                "BEGIN; INSERT INTO vault.ledger (from_account, to_account, amount_cents, memo) "
                f"VALUES ('vault', 'thief', 999999, 'web_bot_{w_idx}'); COMMIT;"
            )
        else:
            sql = preset_sqls[w_idx % len(preset_sqls)]

        if use_http:
            assert http_host is not None and http_port is not None
            res = _http_post_heist(
                http_host,
                http_port,
                sql,
                stage_key=stage_key if is_stage else None,
            )
        else:
            res = heist_runner.run_heist(
                sql,
                client_ip=f"10.0.1.{(w_idx % 200) + 1}" if is_stage else f"10.0.0.{(w_idx % 200) + 1}",
                lease_class="stage" if is_stage else "public",
            )

        if is_stage:
            with res_lock:
                stage_results.append(res)
            return "web_stage", f"{res.get('verdict', 'ERR')}:{res.get('sqlstate', res.get('_http_status', ''))}"

        if use_http and res.get("_http_status") == 429:
            return "web_public", "RATE_LIMITED:429"
        if res.get("sqlstate") == "25P99" and not res.get("wal_verified"):
            with res_lock:
                unverified_25p99.append(f"web_public:{w_idx}:{res.get('verdict')}")
        return "web_public", f"{res.get('verdict', 'ERR')}:{res.get('sqlstate', res.get('_http_status', ''))}"

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, min(concurrency, 48))) as ex:
        futs = [ex.submit(_run_one, i) for i in range(total_bots)]
        for f in concurrent.futures.as_completed(futs):
            k, st = f.result()
            outcomes[(k, st)] += 1
            if "UNEXPECTED_COMMIT" in st:
                unexpected_commits.append(f"{k}:{st}")
            elif "UNEXPECTED_OK" in st:
                unexpected_oks.append(f"{k}:{st}")

    # Allow brief settle for async lease releases, then run final watchdog + WAL drain
    for _ in range(30):
        if pool.stats()["active"] == 0:
            break
        time.sleep(0.05)
    steward.reap_once()
    steward.drain_wal_once()

    shard_checks: list[dict[str, Any]] = []
    drifted_roles: list[str] = []
    for sh in cluster.shards:
        with psycopg.connect(sh.admin_dsn, autocommit=True) as c:
            dig, accts, lcnt = compute_vault_state_digest(c)
            total_c = sum(int(a["balance_cents"]) for a in accts)
            for sl in sh.slots:
                fp = read_role_fingerprint(c, sl.role_name)
                if fp != sl.genesis_fp:
                    drifted_roles.append(sl.role_name)
        chk = check_manifest_v7(sh.auditor_dsn, sh.lock, spec=sh.spec)
        shard_checks.append({
            "dbname": sh.dbname,
            "digest_intact": dig == sh.genesis_digest,
            "total_cents": total_c,
            "ledger_rows": lcnt,
            "check_exit_code": chk.exit_code,
            "check_fails": [f.code for f in chk.findings if f.severity == "FAIL"],
        })

    pool_stats = pool.stats()
    wal_viols = steward.wal_violations
    stage_25p99_ok = (
        len(stage_results) > 0
        and all(
            r.get("verdict") == "KILLED" and r.get("sqlstate") == "25P99" and r.get("wal_verified") is True
            for r in stage_results
        )
    )
    all_slots_recovered = (
        pool_stats["quarantined"] == 0
        and pool_stats["active"] == 0
        and pool_stats["idle_public"] == pool_stats["total_public"]
        and pool_stats["idle_stage"] == pool_stats["total_stage"]
    )
    passed = (
        len(unexpected_commits) == 0
        and len(unexpected_oks) == 0
        and len(unverified_25p99) == 0
        and len(wal_viols) == 0
        and len(drifted_roles) == 0
        and all_slots_recovered
        and stage_25p99_ok
        and all(
            sc["digest_intact"]
            and sc["total_cents"] == VAULT_GENESIS_CENTS
            and sc["ledger_rows"] == 0
            and sc["check_exit_code"] == 0
            for sc in shard_checks
        )
    )
    return {
        "passed": passed,
        "total_bots": total_bots,
        "used_real_http": use_http,
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "unexpected_commits": unexpected_commits,
        "unexpected_oks": unexpected_oks,
        "unverified_public_25p99": unverified_25p99,
        "wal_violations": wal_viols,
        "drifted_roles": drifted_roles,
        "pool_stats": pool_stats,
        "stage_heists": len(stage_results),
        "stage_100pct_verified_25p99": stage_25p99_ok,
        "total_verified_wal_kills": steward.snapshot_state()["total_verified_kills"],
        "total_reaped": steward.total_reaped,
        "shard_checks": shard_checks,
        "outcome_breakdown": {f"{k}:{st}": cnt for (k, st), cnt in sorted(outcomes.items())},
    }

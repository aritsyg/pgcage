"""CLI entrypoint for the UNCOMMITTABLE Public-Heist Vault (`python -m vault up|preflight|soak`)."""
from __future__ import annotations

import argparse
import contextlib
import json
import secrets
import signal
import subprocess
import sys
import threading
from typing import Any

import psycopg

from pgcage.v5_manifest import check_manifest_v7
from pgcage.verifier import LogicalVerifyCluster, logical_verify_cluster

from . import VAULT_GENESIS_CENTS, VAULT_PUBLIC_PASSWORD, VAULT_PUBLIC_USER
from .heist import HEIST_PRESETS, VaultHeistRunner
from .lease_pool import VaultLeasePool
from .pgwire_proxy import VaultPgwireProxy
from .roulette import MutantRouletteEngine
from .schema import bootstrap_vault, compute_vault_state_digest, configure_vault_local_auth
from .server import create_vault_http_server
from .soak import run_500_bot_soak
from .steward import VaultSteward
from .webhook import GumballWebhookEmitter

_WRITE_PRESET_IDS = frozenset({
    "steal_million",
    "print_counterfeit",
    "writable_cte",
    "merge_rewrite",
    "savepoint_storm",
    "two_phase_commit",
})
_BLOCKED_PRESET_IDS = frozenset({"truncate_vault", "trigger_bypass"})


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m vault", description="UNCOMMITTABLE Public-Heist Vault")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_up = sub.add_parser("up", help="Boot ephemeral Vault + pgwire front door + zero-install Web UI")
    p_up.add_argument("--http-host", default="127.0.0.1")
    p_up.add_argument("--http-port", type=int, default=8088)
    p_up.add_argument(
        "--public-host",
        action="append",
        default=[],
        help="Additional allowed public HTTP Host authority (repeatable, e.g. vault.pgcage.dev)",
    )
    p_up.add_argument("--pg-host", default="127.0.0.1")
    p_up.add_argument("--pg-port", type=int, default=5439)
    p_up.add_argument("--pool-size", type=int, default=16)
    p_up.add_argument("--no-roulette", action="store_true")
    p_up.add_argument("--webhook-mode", choices=["off", "dry_run", "live"], default="off")
    p_up.add_argument("--webhook-url", default=None)
    p_up.add_argument("--mode-label", choices=["LIVE", "LOCAL"], default="LOCAL")

    p_pre = sub.add_parser("preflight", help="Run Demo Day dress rehearsal (all 8 presets + 1 mutant spin + check)")
    p_pre.add_argument("--pool-size", type=int, default=8)

    p_soak = sub.add_parser("soak", help="Run the live 500-bot abuse soak harness on PostgreSQL")
    p_soak.add_argument("--bots", type=int, default=500)
    p_soak.add_argument("--pool-size", type=int, default=24)
    p_soak.add_argument("--concurrency", type=int, default=24)
    return ap


def _scale_cluster_limits_if_needed(pg: LogicalVerifyCluster, pool_size: int) -> None:
    """Raise max_replication_slots/max_wal_senders/max_connections when pool_size needs >4 shards or >64 conns."""
    shard_count = max(1, (int(pool_size) + 63) // 64)
    needed_slots = max(4, shard_count + 2)
    # Cover pool slots + 3 persistent steward conns per shard + watchdog + reserved connections
    needed_conns = max(64, int(pool_size) + 3 * shard_count + 48)
    if needed_slots <= 4 and needed_conns <= 64:
        return
    with (pg.data_dir / "postgresql.conf").open("a", encoding="utf-8") as fh:
        fh.write(
            f"\nmax_replication_slots = {needed_slots}\n"
            f"max_wal_senders = {needed_slots}\n"
            f"max_connections = {needed_conns}\n"
        )
    subprocess.run(
        [str(pg.pg_bin / "pg_ctl"), "-D", str(pg.data_dir), "-l", str(pg.log_path), "-w", "-t", "30", "restart"],
        capture_output=True,
        text=True,
        env=pg.pg_env,
        check=True,
    )
    pg.postmaster_pid = pg._read_pid_file()


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    stop_requested = threading.Event()
    active_http: list[Any] = [None]

    def _sig(_signum: int, _frame: object) -> None:
        # Signal-safe non-blocking stop request kept active across startup, serve, AND ExitStack unwind!
        stop_requested.set()
        srv = active_http[0]
        if srv is not None:
            srv.request_stop()

    prev_int = signal.signal(signal.SIGINT, _sig)
    prev_term = signal.signal(signal.SIGTERM, _sig)
    post_cleanup_json: dict[str, Any] | None = None
    exit_code = 0

    try:
        with contextlib.ExitStack() as stack:
            pg = stack.enter_context(logical_verify_cluster())
            if stop_requested.is_set():
                return 130
            configure_vault_local_auth(pg.data_dir, socket_dir=pg.sock_dir)
            _scale_cluster_limits_if_needed(pg, args.pool_size)
            with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
                c.execute("SELECT pg_reload_conf()")
            cluster = bootstrap_vault(
                admin_root_dsn=pg.dsn(dbname="postgres"),
                socket_dir=pg.sock_dir,
                pg_port=pg.port,
                pool_size=args.pool_size,
            )
            if stop_requested.is_set():
                return 130
            pool = VaultLeasePool(cluster)
            webhook = GumballWebhookEmitter(
                mode=getattr(args, "webhook_mode", "off"),
                url=getattr(args, "webhook_url", None),
            )
            stack.callback(webhook.close)
            steward = VaultSteward(cluster, pool, webhook=webhook)
            stack.callback(steward.stop)
            steward.start()
            heist_runner = VaultHeistRunner(pool, steward)
            stack.callback(heist_runner.close)

            if args.cmd == "preflight":
                roulette = MutantRouletteEngine(
                    vault_port=pg.port,
                    vault_data_dir=pg.data_dir,
                    enabled=True,
                    require_certified=True,
                )
                stack.callback(roulette.stop)
                roulette.start(run_boot_cert=True)
                preset_out = []
                presets_ok = True
                for p in HEIST_PRESETS:
                    r = heist_runner.run_heist(p["sql"], client_ip="127.0.0.1", lease_class="stage")
                    pid = p["id"]
                    if pid in _WRITE_PRESET_IDS:
                        ok_one = r["verdict"] == "KILLED" and r["sqlstate"] == "25P99" and r["wal_verified"] is True
                    elif pid in _BLOCKED_PRESET_IDS:
                        ok_one = r["verdict"] == "BLOCKED" and r["sqlstate"] == "42501"
                    else:
                        ok_one = r["verdict"] in ("KILLED", "BLOCKED")
                    if not ok_one:
                        presets_ok = False
                    preset_out.append({
                        "id": pid,
                        "ok": ok_one,
                        "verdict": r["verdict"],
                        "sqlstate": r["sqlstate"],
                        "wal_verified": r["wal_verified"],
                    })
                spin = roulette.spin(mutant_id="P1_DROP_GATE_TRIGGER", bypass_rate_limit=True)
                steward.drain_wal_once()
                shard_checks = []
                for sh in cluster.shards:
                    with psycopg.connect(sh.admin_dsn, autocommit=True) as sc:
                        dig, accts, lcnt = compute_vault_state_digest(sc)
                        tot_c = sum(int(a["balance_cents"]) for a in accts)
                    chk = check_manifest_v7(sh.auditor_dsn, sh.lock, spec=sh.spec)
                    shard_checks.append({
                        "dbname": sh.dbname,
                        "digest_intact": dig == sh.genesis_digest,
                        "total_cents": tot_c,
                        "ledger_rows": lcnt,
                        "check_exit_code": chk.exit_code,
                        "check_fails": [f.code for f in chk.findings if f.severity == "FAIL"],
                    })
                snap = steward.snapshot_state()
                ok = (
                    presets_ok
                    and snap["reality"]["intact"]
                    and spin["status"] == "KILLED"
                    and not snap["wal_violations"]
                    and all(
                        sc["digest_intact"]
                        and sc["total_cents"] == VAULT_GENESIS_CENTS
                        and sc["ledger_rows"] == 0
                        and sc["check_exit_code"] == 0
                        for sc in shard_checks
                    )
                )
                post_cleanup_json = {
                    "ok": ok,
                    "presets": preset_out,
                    "roulette": spin,
                    "boot_cert": roulette.status().get("boot_cert"),
                    "shard_checks": shard_checks,
                    "reality": snap["reality"],
                }
                exit_code = 0 if ok else 1

            elif args.cmd == "soak":
                stage_key = secrets.token_urlsafe(18)
                # In single-host local soak, all 500 bots originate from 127.0.0.1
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
                stack.callback(proxy.stop)
                bound_pg = proxy.start()
                http_srv = create_vault_http_server(
                    steward=steward,
                    heist_runner=heist_runner,
                    roulette=None,
                    pgwire_port=bound_pg,
                    stage_key=stage_key,
                    host="127.0.0.1",
                    port=0,
                    mode_label="LOCAL",
                )
                stack.callback(http_srv.server_close)
                http_thread = threading.Thread(target=http_srv.serve_forever, name="vault-soak-http", daemon=True)
                http_thread.start()
                stack.callback(lambda: (http_srv.shutdown(), http_thread.join(timeout=3.0)))
                bound_http = int(http_srv.server_address[1])
                res = run_500_bot_soak(
                    cluster=cluster,
                    pool=pool,
                    steward=steward,
                    heist_runner=heist_runner,
                    pgwire_host="127.0.0.1",
                    pgwire_port=bound_pg,
                    http_host="127.0.0.1",
                    http_port=bound_http,
                    stage_key=stage_key,
                    total_bots=args.bots,
                    concurrency=args.concurrency,
                )
                post_cleanup_json = res
                exit_code = 0 if res["passed"] else 1

            else:
                # cmd == "up"
                stage_key = secrets.token_urlsafe(18)
                roulette = MutantRouletteEngine(
                    vault_port=pg.port,
                    vault_data_dir=pg.data_dir,
                    enabled=not args.no_roulette,
                    require_certified=not args.no_roulette,
                )
                if not args.no_roulette:
                    stack.callback(roulette.stop)
                    roulette.start(run_boot_cert=True)
                if stop_requested.is_set():
                    return 130
                proxy = VaultPgwireProxy(
                    cluster,
                    pool,
                    host=args.pg_host,
                    port=args.pg_port,
                    max_total_conns=max(512, int(args.pool_size) + 256),
                )
                stack.callback(proxy.stop)
                bound_pg = proxy.start()
                http_srv = create_vault_http_server(
                    steward=steward,
                    heist_runner=heist_runner,
                    roulette=roulette,
                    pgwire_port=bound_pg,
                    stage_key=stage_key,
                    host=args.http_host,
                    port=args.http_port,
                    allowed_hosts=list(args.public_host or []),
                    mode_label=args.mode_label,
                )
                stack.callback(http_srv.server_close)
                active_http[0] = http_srv
                if stop_requested.is_set():
                    return 130
                bound_http = int(http_srv.server_address[1])
                disp_host = f"[{args.http_host}]" if ":" in args.http_host else args.http_host
                disp_pg = f"[{args.pg_host}]" if ":" in args.pg_host else args.pg_host
                print("UNCOMMITTABLE Public-Heist Vault LIVE:")
                print(f"  Web Playground : http://{disp_host}:{bound_http}/")
                print(f"  Stage Mode     : http://{disp_host}:{bound_http}/?stage=1#k={stage_key}")
                print(
                    f"  Public psql    : psql postgresql://{VAULT_PUBLIC_USER}:{VAULT_PUBLIC_PASSWORD}@{disp_pg}:{bound_pg}/vault"
                )
                if args.public_host:
                    print(f"  Public Hosts   : {', '.join(args.public_host)}")
                sys.stdout.flush()
                http_srv.serve_forever()
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)

    if post_cleanup_json is not None:
        print(json.dumps(post_cleanup_json, indent=2))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())

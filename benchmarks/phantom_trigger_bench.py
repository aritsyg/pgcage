#!/usr/bin/env python3
"""Reproducible normal-traffic trigger overhead benchmark for `pgcage phantom`.

Boots an isolated local PostgreSQL 16+ (tested on 18.7) cluster via `pgcage.pg_harness`,
creates two identical databases (`bench_unenrolled` vs `bench_enrolled`) with identical schema,
RLS posture, and normal non-phantom application role (`app_writer`), and measures:

1. Single-row INSERT (committed transactions)
2. Single-row UPDATE (committed transactions)
3. Single-row DELETE (committed transactions)
4. 100-row batch UPDATE (committed transactions)
5. Concurrent 8-worker mixed OLTP writes (50% UPDATE / 25% INSERT / 25% DELETE)

For every workload, reports TPS, mean / p50 / p95 / p99 latency (ms), and exact overhead %
comparing the unenrolled baseline table against the `pgcage phantom`-enrolled table.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import platform
import statistics
import sys
import threading
import time
import tomllib
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psycopg

from pgcage.compiler import compile_spec
from pgcage.installer import LoginPasswords, install_v5
from pgcage.pg_harness import EphemeralPostgres, create_ephemeral_pg
from pgcage.phantom_compiler import introspect_phantom_tables
from pgcage.spec import parse_spec_dict

BENCH_SPEC_TOML = """
spec = 1

[cage]
role_prefix = "phbench"
tenancy = "column"
tenant_type = "text"

[phantom]
enabled = true
topology = "self_hosted"
max_rows = 1000
max_capture_rows = 4000
max_diff_bytes = 4194304
max_row_bytes = 65536

[phantom.logins.agent_a]
actor = "agent:bench"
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


@dataclass(frozen=True)
class WorkloadMetrics:
    txns: int
    rows_per_txn: int
    wall_s: float
    tps: float
    mean_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float


@dataclass(frozen=True)
class ComparisonResult:
    name: str
    synchronous_commit: str
    workers: int
    rounds: int
    unenrolled: WorkloadMetrics
    enrolled: WorkloadMetrics
    tps_delta_pct: float
    p50_delta_ms: float
    p50_overhead_pct: float
    p95_overhead_pct: float
    p99_overhead_pct: float
    mean_overhead_pct: float


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = k - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def _summarize(latencies_ms: list[float], wall_s: float, *, rows_per_txn: int) -> WorkloadMetrics:
    s = sorted(latencies_ms)
    n = len(s)
    return WorkloadMetrics(
        txns=n,
        rows_per_txn=rows_per_txn,
        wall_s=round(wall_s, 4),
        tps=round(n / wall_s if wall_s > 0 else 0.0, 1),
        mean_ms=round(statistics.fmean(s) if s else 0.0, 4),
        p50_ms=round(_percentile(s, 50.0), 4),
        p95_ms=round(_percentile(s, 95.0), 4),
        p99_ms=round(_percentile(s, 99.0), 4),
    )


def _pct_delta(base: float, val: float) -> float:
    if base == 0.0:
        return 0.0
    return round(((val - base) / base) * 100.0, 2)


def _read_hardware_info(pg: EphemeralPostgres) -> dict[str, Any]:
    cpu_model = platform.processor() or "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.lower().startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    mem_gb: float | None = None
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                kb = int(line.split()[1])
                mem_gb = round(kb / (1024.0 * 1024.0), 1)
                break
    except (OSError, ValueError):
        pass
    with psycopg.connect(pg.superuser_dsn(), autocommit=True) as conn:
        pg_version = str(conn.execute("SELECT version()").fetchone()[0])
        shared_buf = str(conn.execute("SHOW shared_buffers").fetchone()[0])
        fsync_val = str(conn.execute("SHOW fsync").fetchone()[0])
        wal_level = str(conn.execute("SHOW wal_level").fetchone()[0])
    return {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "cpu_model": cpu_model,
        "cpu_count": os.cpu_count() or 1,
        "ram_gb": mem_gb,
        "fs_type": pg.fs_type,
        "python_version": platform.python_version(),
        "psycopg_version": psycopg.__version__,
        "postgres_version": pg_version,
        "shared_buffers": shared_buf,
        "fsync": fsync_val,
        "wal_level": wal_level,
    }


def _setup_databases(pg: EphemeralPostgres) -> tuple[str, str, int, int]:
    app_pw = "bench_app_writer_pw"
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as conn:
        conn.execute("CREATE ROLE app_owner NOLOGIN")
        conn.execute(f"CREATE ROLE app_writer LOGIN PASSWORD '{app_pw}'")
        conn.execute("CREATE DATABASE bench_unenrolled")
        conn.execute("CREATE DATABASE bench_enrolled")

    for dbname in ("bench_unenrolled", "bench_enrolled"):
        with psycopg.connect(pg.superuser_dsn(dbname), autocommit=True) as conn:
            conn.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            conn.execute(
                """
                CREATE TABLE app.customers (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    name text NOT NULL,
                    email text NOT NULL,
                    credit_cents bigint NOT NULL,
                    updated_at timestamptz NOT NULL DEFAULT now()
                )
                """
            )
            conn.execute("ALTER TABLE app.customers OWNER TO app_owner")
            conn.execute("ALTER TABLE app.customers ENABLE ROW LEVEL SECURITY")
            conn.execute(
                "CREATE POLICY app_writer_rw ON app.customers FOR ALL TO app_writer USING (true) WITH CHECK (true)"
            )
            conn.execute("GRANT USAGE ON SCHEMA app TO app_writer")
            conn.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON app.customers TO app_writer")

    enrolled_su_dsn = pg.superuser_dsn("bench_enrolled")
    spec = parse_spec_dict(tomllib.loads(BENCH_SPEC_TOML))
    with psycopg.connect(enrolled_su_dsn) as conn:
        pcat = introspect_phantom_tables(conn, spec)
    comp = compile_spec(spec, phantom_catalog=pcat)
    pw = LoginPasswords.generate(phantom_login_keys=("agent_a",))
    install_v5(enrolled_su_dsn, comp, pw)
    if comp.phantom_s4_sql:
        with psycopg.connect(enrolled_su_dsn, autocommit=True) as conn:
            conn.execute(comp.phantom_s4_sql)

    with psycopg.connect(pg.superuser_dsn("bench_unenrolled")) as c_u:
        trig_unenrolled = int(
            c_u.execute(
                "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'app.customers'::regclass AND NOT tgisinternal"
            ).fetchone()[0]
        )
    with psycopg.connect(enrolled_su_dsn) as c_e:
        trig_enrolled = int(
            c_e.execute(
                "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'app.customers'::regclass AND NOT tgisinternal"
            ).fetchone()[0]
        )
    assert trig_unenrolled == 0, f"expected 0 triggers on unenrolled table, got {trig_unenrolled}"
    assert trig_enrolled >= 5, f"expected >=5 phantom triggers on enrolled table, got {trig_enrolled}"

    return (
        pg.dsn("app_writer", app_pw, "bench_unenrolled"),
        pg.dsn("app_writer", app_pw, "bench_enrolled"),
        trig_unenrolled,
        trig_enrolled,
    )


def _reset_and_seed(su_dsn: str, num_rows: int, *, start_id: int = 1) -> None:
    with psycopg.connect(su_dsn, autocommit=True) as conn:
        conn.execute("TRUNCATE TABLE app.customers")
        if num_rows > 0:
            conn.execute(
                """
                INSERT INTO app.customers (id, tenant_id, name, email, credit_cents)
                SELECT g, 'acme', 'Customer ' || g, 'cust' || g || '@acme.io', 10000
                  FROM generate_series(%s::bigint, %s::bigint) AS g
                """,
                (start_id, start_id + num_rows - 1),
            )
        conn.execute("VACUUM ANALYZE app.customers")
        conn.execute("CHECKPOINT")


def _bench_single_insert(su_dsn: str, app_dsn: str, *, n: int, warmup: int, sync_commit: str) -> tuple[list[float], float]:
    _reset_and_seed(su_dsn, 0)
    with psycopg.connect(app_dsn, autocommit=True) as conn:
        conn.execute("SELECT pg_catalog.set_config('synchronous_commit', %s, false)", (sync_commit,))
        stmt = "INSERT INTO app.customers (id, tenant_id, name, email, credit_cents) VALUES (%s, 'acme', %s, %s, 1000)"
        for i in range(1, warmup + 1):
            conn.execute(stmt, (i, f"Warm {i}", f"w{i}@acme.io"), prepare=True)
        lats: list[float] = []
        t_wall0 = time.perf_counter()
        base = warmup + 1
        for i in range(base, base + n):
            t0 = time.perf_counter()
            conn.execute(stmt, (i, f"User {i}", f"u{i}@acme.io"), prepare=True)
            lats.append((time.perf_counter() - t0) * 1000.0)
        wall_s = time.perf_counter() - t_wall0
    return lats, wall_s


def _bench_single_update(su_dsn: str, app_dsn: str, *, n: int, warmup: int, sync_commit: str) -> tuple[list[float], float]:
    pool_rows = max(5000, n)
    _reset_and_seed(su_dsn, pool_rows)
    with psycopg.connect(app_dsn, autocommit=True) as conn:
        conn.execute("SELECT pg_catalog.set_config('synchronous_commit', %s, false)", (sync_commit,))
        stmt = "UPDATE app.customers SET credit_cents = credit_cents + 1, updated_at = clock_timestamp() WHERE id = %s"
        for i in range(warmup):
            conn.execute(stmt, ((i % pool_rows) + 1,), prepare=True)
        lats: list[float] = []
        t_wall0 = time.perf_counter()
        for i in range(n):
            t0 = time.perf_counter()
            conn.execute(stmt, ((i % pool_rows) + 1,), prepare=True)
            lats.append((time.perf_counter() - t0) * 1000.0)
        wall_s = time.perf_counter() - t_wall0
    return lats, wall_s


def _bench_single_delete(su_dsn: str, app_dsn: str, *, n: int, warmup: int, sync_commit: str) -> tuple[list[float], float]:
    _reset_and_seed(su_dsn, n + warmup)
    with psycopg.connect(app_dsn, autocommit=True) as conn:
        conn.execute("SELECT pg_catalog.set_config('synchronous_commit', %s, false)", (sync_commit,))
        stmt = "DELETE FROM app.customers WHERE id = %s"
        for i in range(1, warmup + 1):
            conn.execute(stmt, (i,), prepare=True)
        lats: list[float] = []
        t_wall0 = time.perf_counter()
        base = warmup + 1
        for i in range(base, base + n):
            t0 = time.perf_counter()
            conn.execute(stmt, (i,), prepare=True)
            lats.append((time.perf_counter() - t0) * 1000.0)
        wall_s = time.perf_counter() - t_wall0
    return lats, wall_s


def _bench_batch100_update(su_dsn: str, app_dsn: str, *, n: int, warmup: int, sync_commit: str) -> tuple[list[float], float]:
    total_rows = 10_000
    _reset_and_seed(su_dsn, total_rows)
    num_chunks = total_rows // 100
    with psycopg.connect(app_dsn, autocommit=True) as conn:
        conn.execute("SELECT pg_catalog.set_config('synchronous_commit', %s, false)", (sync_commit,))
        stmt = (
            "UPDATE app.customers SET credit_cents = credit_cents + 1, updated_at = clock_timestamp() "
            "WHERE id BETWEEN %s AND %s"
        )
        for i in range(warmup):
            c = i % num_chunks
            conn.execute(stmt, (c * 100 + 1, (c + 1) * 100), prepare=True)
        lats: list[float] = []
        t_wall0 = time.perf_counter()
        for i in range(n):
            c = i % num_chunks
            t0 = time.perf_counter()
            cur = conn.execute(stmt, (c * 100 + 1, (c + 1) * 100), prepare=True)
            assert cur.rowcount == 100
            lats.append((time.perf_counter() - t0) * 1000.0)
        wall_s = time.perf_counter() - t_wall0
    return lats, wall_s


def _bench_concurrent_oltp(
    su_dsn: str,
    app_dsn: str,
    *,
    workers: int,
    txns_per_worker: int,
    warmup_per_worker: int,
    sync_commit: str,
) -> tuple[list[float], float]:
    # Disjoint ID ranges per worker eliminate artificial row-lock contention and isolate trigger + WAL cost.
    stride = 100_000
    seed_per_worker = max(2000, txns_per_worker + warmup_per_worker)
    with psycopg.connect(su_dsn, autocommit=True) as conn:
        conn.execute("TRUNCATE TABLE app.customers")
        for w in range(workers):
            lo = w * stride + 1
            hi = lo + seed_per_worker - 1
            conn.execute(
                """
                INSERT INTO app.customers (id, tenant_id, name, email, credit_cents)
                SELECT g, 'acme', 'W' || %s || '-' || g, 'w' || %s || '_' || g || '@acme.io', 10000
                  FROM generate_series(%s::bigint, %s::bigint) AS g
                """,
                (w, w, lo, hi),
            )
        conn.execute("VACUUM ANALYZE app.customers")
        conn.execute("CHECKPOINT")

    barrier = threading.Barrier(workers)
    wall_start_box: list[float] = []
    wall_lock = threading.Lock()

    def _worker(w: int) -> list[float]:
        lo = w * stride + 1
        upd_range = 1000
        del_cursor = lo + upd_range
        ins_cursor = lo + seed_per_worker + 10
        upd_stmt = "UPDATE app.customers SET credit_cents = credit_cents + 1, updated_at = clock_timestamp() WHERE id = %s"
        ins_stmt = "INSERT INTO app.customers (id, tenant_id, name, email, credit_cents) VALUES (%s, 'acme', %s, %s, 1000)"
        del_stmt = "DELETE FROM app.customers WHERE id = %s"

        with psycopg.connect(app_dsn, autocommit=True) as conn:
            conn.execute("SELECT pg_catalog.set_config('synchronous_commit', %s, false)", (sync_commit,))
            for i in range(warmup_per_worker):
                r = i % 4
                if r in (0, 1):
                    conn.execute(upd_stmt, (lo + (i % upd_range),), prepare=True)
                elif r == 2:
                    conn.execute(ins_stmt, (ins_cursor, f"W{w}", f"w{w}@acme.io"), prepare=True)
                    ins_cursor += 1
                else:
                    conn.execute(del_stmt, (del_cursor,), prepare=True)
                    del_cursor += 1

            barrier.wait()
            with wall_lock:
                if not wall_start_box:
                    wall_start_box.append(time.perf_counter())

            lats: list[float] = []
            for i in range(txns_per_worker):
                r = i % 4
                t0 = time.perf_counter()
                if r in (0, 1):
                    conn.execute(upd_stmt, (lo + (i % upd_range),), prepare=True)
                elif r == 2:
                    conn.execute(ins_stmt, (ins_cursor, f"W{w}", f"w{w}@acme.io"), prepare=True)
                    ins_cursor += 1
                else:
                    conn.execute(del_stmt, (del_cursor,), prepare=True)
                    del_cursor += 1
                lats.append((time.perf_counter() - t0) * 1000.0)
            return lats

    all_lats: list[float] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(_worker, w) for w in range(workers)]
        for fut in futs:
            all_lats.extend(fut.result())
    wall_s = time.perf_counter() - wall_start_box[0]
    return all_lats, wall_s


def _run_interleaved(
    name: str,
    sync_commit: str,
    workers: int,
    rounds: int,
    rows_per_txn: int,
    fn: Any,
    u_pair: tuple[str, str],
    e_pair: tuple[str, str],
    fn_kwargs: dict[str, Any],
) -> ComparisonResult:
    u_lats: list[float] = []
    e_lats: list[float] = []
    u_wall = 0.0
    e_wall = 0.0
    for r_idx in range(rounds):
        order = ("u", "e") if r_idx % 2 == 0 else ("e", "u")
        for side in order:
            if side == "u":
                lats, w = fn(u_pair[0], u_pair[1], sync_commit=sync_commit, **fn_kwargs)
                u_lats.extend(lats)
                u_wall += w
            else:
                lats, w = fn(e_pair[0], e_pair[1], sync_commit=sync_commit, **fn_kwargs)
                e_lats.extend(lats)
                e_wall += w
    u_m = _summarize(u_lats, u_wall, rows_per_txn=rows_per_txn)
    e_m = _summarize(e_lats, e_wall, rows_per_txn=rows_per_txn)
    return ComparisonResult(
        name=name,
        synchronous_commit=sync_commit,
        workers=workers,
        rounds=rounds,
        unenrolled=u_m,
        enrolled=e_m,
        tps_delta_pct=_pct_delta(u_m.tps, e_m.tps),
        p50_delta_ms=round(e_m.p50_ms - u_m.p50_ms, 4),
        p50_overhead_pct=_pct_delta(u_m.p50_ms, e_m.p50_ms),
        p95_overhead_pct=_pct_delta(u_m.p95_ms, e_m.p95_ms),
        p99_overhead_pct=_pct_delta(u_m.p99_ms, e_m.p99_ms),
        mean_overhead_pct=_pct_delta(u_m.mean_ms, e_m.mean_ms),
    )


def run_suite(
    *,
    pg_bin: str | None = None,
    rounds: int = 3,
    single_iters: int = 1000,
    batch_iters: int = 300,
    workers: int = 8,
    worker_iters: int = 500,
    sync_modes: tuple[str, ...] = ("on", "off"),
) -> dict[str, Any]:
    with create_ephemeral_pg(pg_bin=pg_bin) as pg:
        hw = _read_hardware_info(pg)
        u_app_dsn, e_app_dsn, trig_u, trig_e = _setup_databases(pg)
        u_pair = (pg.superuser_dsn("bench_unenrolled"), u_app_dsn)
        e_pair = (pg.superuser_dsn("bench_enrolled"), e_app_dsn)

        results: list[ComparisonResult] = []
        for sync_mode in sync_modes:
            results.append(
                _run_interleaved(
                    "Single-row INSERT",
                    sync_mode,
                    1,
                    rounds,
                    1,
                    _bench_single_insert,
                    u_pair,
                    e_pair,
                    {"n": single_iters, "warmup": 150},
                )
            )
            results.append(
                _run_interleaved(
                    "Single-row UPDATE",
                    sync_mode,
                    1,
                    rounds,
                    1,
                    _bench_single_update,
                    u_pair,
                    e_pair,
                    {"n": single_iters, "warmup": 150},
                )
            )
            results.append(
                _run_interleaved(
                    "Single-row DELETE",
                    sync_mode,
                    1,
                    rounds,
                    1,
                    _bench_single_delete,
                    u_pair,
                    e_pair,
                    {"n": single_iters, "warmup": 150},
                )
            )
            results.append(
                _run_interleaved(
                    "100-row batch UPDATE",
                    sync_mode,
                    1,
                    rounds,
                    100,
                    _bench_batch100_update,
                    u_pair,
                    e_pair,
                    {"n": batch_iters, "warmup": 30},
                )
            )
            results.append(
                _run_interleaved(
                    f"{workers}-worker mixed OLTP",
                    sync_mode,
                    workers,
                    rounds,
                    1,
                    _bench_concurrent_oltp,
                    u_pair,
                    e_pair,
                    {"workers": workers, "txns_per_worker": worker_iters, "warmup_per_worker": 75},
                )
            )

    return {
        "hardware": hw,
        "triggers": {"unenrolled": trig_u, "enrolled": trig_e},
        "config": {
            "rounds": rounds,
            "single_iters_per_round": single_iters,
            "batch_iters_per_round": batch_iters,
            "workers": workers,
            "worker_iters_per_round": worker_iters,
            "sync_modes": list(sync_modes),
        },
        "results": [asdict(r) for r in results],
    }


def _fmt_pct(val: float) -> str:
    sign = "+" if val > 0 else ""
    return f"{sign}{val:.2f}%"


def _fmt_ms_delta(val: float) -> str:
    sign = "+" if val >= 0 else ""
    return f"{sign}{val:.3f} ms"


def render_markdown_table(rows: list[dict[str, Any]]) -> str:
    lines = [
        "| Workload | Baseline TPS | Enrolled TPS | TPS Delta | p50 Base / Enrolled (ms) | p95 Base / Enrolled (ms) | p99 Base / Enrolled (ms) | p50 Delta |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        u = r["unenrolled"]
        e = r["enrolled"]
        lines.append(
            f"| {r['name']} "
            f"| {u['tps']:,.1f} "
            f"| {e['tps']:,.1f} "
            f"| {_fmt_pct(r['tps_delta_pct'])} "
            f"| {u['p50_ms']:.3f} / {e['p50_ms']:.3f} "
            f"| {u['p95_ms']:.3f} / {e['p95_ms']:.3f} "
            f"| {u['p99_ms']:.3f} / {e['p99_ms']:.3f} "
            f"| {_fmt_ms_delta(r['p50_delta_ms'])} ({_fmt_pct(r['p50_overhead_pct'])}) |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Benchmark normal non-phantom OLTP trigger overhead on PostgreSQL.")
    ap.add_argument("--pg-bin", help="Path to PostgreSQL 16+ bin directory (default: PGCAGE_PG_BIN or PATH)")
    ap.add_argument("--rounds", type=int, default=3, help="Interleaved A/B rounds per workload (default: 3)")
    ap.add_argument("--single-iters", type=int, default=1000, help="Measured txns per round for single-row DML")
    ap.add_argument("--batch-iters", type=int, default=300, help="Measured txns per round for 100-row batch UPDATE")
    ap.add_argument("--workers", type=int, default=8, help="Concurrent OLTP writer count")
    ap.add_argument("--worker-iters", type=int, default=500, help="Measured txns per worker per round")
    ap.add_argument(
        "--synchronous-commit",
        choices=("on", "off", "both"),
        default="both",
        help="PostgreSQL synchronous_commit setting(s) to benchmark (default: both)",
    )
    ap.add_argument("--json-out", help="Optional path to write full JSON benchmark report")
    args = ap.parse_args(argv)

    modes = ("on", "off") if args.synchronous_commit == "both" else (args.synchronous_commit,)
    report = run_suite(
        pg_bin=args.pg_bin,
        rounds=args.rounds,
        single_iters=args.single_iters,
        batch_iters=args.batch_iters,
        workers=args.workers,
        worker_iters=args.worker_iters,
        sync_modes=modes,
    )

    hw = report["hardware"]
    print(f"PostgreSQL: {hw['postgres_version']}")
    print(f"Host: {hw['os']} | CPU: {hw['cpu_model']} ({hw['cpu_count']} cores) | RAM: {hw['ram_gb']} GiB | FS: {hw['fs_type']}")
    print(f"Triggers on app.customers: unenrolled={report['triggers']['unenrolled']}, enrolled={report['triggers']['enrolled']}")
    print()

    for mode in modes:
        subset = [r for r in report["results"] if r["synchronous_commit"] == mode]
        label = "Durable WAL (`synchronous_commit = on`)" if mode == "on" else "CPU / Executor Ceiling (`synchronous_commit = off`)"
        print(f"### {label}\n")
        print(render_markdown_table(subset))
        print()

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

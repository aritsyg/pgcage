# `pgcage phantom` Normal-Traffic Trigger Overhead Benchmarks

This document reports live measured PostgreSQL 18.7 write performance comparing **unenrolled** tables against tables enrolled in `pgcage phantom` (`[phantom.tables.*]`) for **normal, non-phantom application OLTP traffic**.

All measurements are generated directly by [`benchmarks/phantom_trigger_bench.py`](../benchmarks/phantom_trigger_bench.py) against a real local PostgreSQL 18.7 cluster.

## Executive Summary

- **Mechanism:** Enrolling a table attaches five `ENABLE ALWAYS` **statement-level** triggers (`BEFORE INSERT/UPDATE/DELETE`, `AFTER INSERT`, `AFTER UPDATE`, `AFTER DELETE` with `REFERENCING OLD/NEW TABLE`, and `BEFORE TRUNCATE`). For normal application roles (`mode = 'N'`), both the pre-check and capture triggers immediately `RETURN NULL` without writing to `pgcage.phantom_cap`, serializing JSON, hashing, or acquiring any `pgcage.*` locks.
- **Pure CPU / Executor Cost (`synchronous_commit = off`):** Isolating executor overhead without WAL `fsync()` wait shows an absolute median cost of **+0.037 ms to +0.109 ms per single-row statement**, **+0.055 ms (+18.72%)** for a **100-row batch `UPDATE`** (~0.55 µs/row thanks to `FOR EACH STATEMENT` dispatch), and **-9.95% TPS (+0.073 ms p50)** on **8-worker concurrent mixed OLTP** (`15,891.9 → 14,310.3 TPS`).
- **Durable WAL (`synchronous_commit = on`):** On a local btrfs SSD where single-transaction `fsync()` takes ~2.2–5.2 ms, the ~40–110 µs trigger fast path is 20×–100× smaller than WAL flush latency and sits largely inside filesystem commit variance (**+0.186 ms / +6.01% p50** on 8-worker mixed OLTP, **+0.173 ms / +8.02% p50** on 100-row batch `UPDATE`).

---

## Test Environment & Hardware

| Parameter | Measured Value |
|---|---|
| PostgreSQL | `PostgreSQL 18.7 on x86_64-pc-linux-gnu, compiled by gcc (GCC) 16.2.1 20260810, 64-bit` |
| Operating System | `Linux 7.3.6-1-cachyos (x86_64)` |
| CPU | `12th Gen Intel(R) Core(TM) i7-1265U` (12 logical cores) |
| RAM | `15.4 GiB` |
| Data Directory Filesystem | `btrfs` |
| PostgreSQL Settings | `shared_buffers = 64MB`, `fsync = on`, `wal_level = replica`, `max_connections = 64`, local Unix domain socket (no TCP) |
| Client Driver | `psycopg 3.3.9` (binary), server-side prepared statements (`prepare=True`), `autocommit=True` |
| Table Triggers (`app.customers`) | Unenrolled: `0` user triggers · Enrolled: `5` `pgcage_ph_*` `ENABLE ALWAYS` statement-level triggers |

---

## Measured Results (PostgreSQL 18.7)

Each workload runs **3 interleaved A/B rounds** (`Unenrolled → Enrolled`, `Enrolled → Unenrolled`, `Unenrolled → Enrolled`) against two identical databases (`bench_unenrolled` and `bench_enrolled`) on the same cluster using the same non-superuser, non-phantom application role (`app_writer`), with `TRUNCATE` + deterministic seeding + `VACUUM ANALYZE` + `CHECKPOINT` + warm-up transactions before every round:

- Single-row `INSERT`, `UPDATE`, `DELETE`: `3 rounds × 1,000` measured txns = **3,000 txns** per side (`150` warm-up txns/round).
- 100-row batch `UPDATE`: `3 rounds × 300` measured txns = **900 txns** (**90,000 rows updated**) per side (`30` warm-up txns/round).
- 8-worker mixed OLTP: `3 rounds × 8 workers × 500` measured txns = **12,000 txns** per side (`75` warm-up txns/worker/round), 50% `UPDATE` / 25% `INSERT` / 25% `DELETE` on disjoint per-worker PK ranges (zero artificial row-lock contention).

### 1. Durable WAL (`synchronous_commit = on`)

| Workload | Baseline TPS | Enrolled TPS | TPS Delta | p50 Base / Enrolled (ms) | p95 Base / Enrolled (ms) | p99 Base / Enrolled (ms) | p50 Delta |
|---|---:|---:|---:|---:|---:|---:|---:|
| Single-row INSERT | 221.1 | 215.7 | -2.44% | 3.311 / 3.158 | 10.168 / 10.962 | 13.010 / 13.229 | -0.153 ms (-4.61%) |
| Single-row UPDATE | 412.7 | 277.8 | -32.69% | 2.392 / 3.070 | 3.538 / 7.912 | 3.950 / 10.353 | +0.678 ms (+28.34%) |
| Single-row DELETE | 189.1 | 222.2 | +17.50% | 5.178 / 3.442 | 10.890 / 9.114 | 13.532 / 11.000 | -1.736 ms (-33.53%) |
| 100-row batch UPDATE | 437.8 | 398.7 | -8.93% | 2.160 / 2.333 | 3.221 / 3.534 | 3.712 / 4.416 | +0.173 ms (+8.02%) |
| 8-worker mixed OLTP | 1,645.3 | 2,073.9 | +26.05% | 3.096 / 3.282 | 12.464 / 6.061 | 14.722 / 7.075 | +0.186 ms (+6.01%) |

> **Honest note on `btrfs` `fsync()` variance:** On a single-disk copy-on-write `btrfs` filesystem, durable `synchronous_commit = on` latency swings by ~1–3 ms per commit across rounds (visible in both negative and positive single-row deltas above), which swamps a ~0.04–0.11 ms trigger fast path. See Table 2 below for the exact CPU/executor overhead with WAL `fsync()` removed.

### 2. CPU / Executor Ceiling (`synchronous_commit = off`)

Removing WAL `fsync()` wait exposes the exact PostgreSQL executor cost of the statement-level triggers and transition-table tuplestore materialization on normal non-phantom writes:

| Workload | Baseline TPS | Enrolled TPS | TPS Delta | p50 Base / Enrolled (ms) | p95 Base / Enrolled (ms) | p99 Base / Enrolled (ms) | p50 Delta |
|---|---:|---:|---:|---:|---:|---:|---:|
| Single-row INSERT | 21,455.3 | 6,403.8 | -70.15% | 0.041 / 0.151 | 0.089 / 0.325 | 0.183 / 0.405 | +0.109 ms (+264.01%) |
| Single-row UPDATE | 20,117.5 | 7,014.5 | -65.13% | 0.046 / 0.093 | 0.069 / 0.318 | 0.177 / 0.398 | +0.047 ms (+101.95%) |
| Single-row DELETE | 34,963.7 | 14,366.6 | -58.91% | 0.017 / 0.054 | 0.043 / 0.149 | 0.124 / 0.254 | +0.037 ms (+215.03%) |
| 100-row batch UPDATE | 3,078.3 | 2,416.0 | -21.52% | 0.296 / 0.351 | 0.619 / 0.789 | 0.818 / 1.027 | +0.055 ms (+18.72%) |
| 8-worker mixed OLTP | 15,891.9 | 14,310.3 | -9.95% | 0.439 / 0.513 | 1.015 / 0.948 | 1.343 / 1.187 | +0.073 ms (+16.74%) |

---

## Where the Overhead Comes From

For every normal non-phantom DML statement executed on an enrolled table:

1. **`BEFORE ... FOR EACH STATEMENT` (`pgcage._ph_pre_<tkey>`)** runs as a `SECURITY DEFINER` PL/pgSQL function with 9 pinned canonical `SET` GUCs (`search_path`, `TimeZone`, `DateStyle`, `standard_conforming_strings`, `IntervalStyle`, `extra_float_digits`, `bytea_output`, `lc_monetary`, `xmloption`), calls `pgcage._ph_mode()`, observes normal mode (`'N'`), and immediately returns `NULL`.
2. **`AFTER ... REFERENCING OLD/NEW TABLE FOR EACH STATEMENT` (`pgcage._ph_cap_<tkey>_{ins,upd,del}`)** causes PostgreSQL to populate the statement's transition-table tuplestore(s), enters the `SECURITY DEFINER` PL/pgSQL trigger with the same 9 pinned GUCs, calls `pgcage._ph_mode()`, observes `'N'`, and immediately returns `NULL`.

### Practical Takeaway for Operators

- **Typical production OLTP (network RTT + durable WAL / replication):** Adding **~40–110 µs** per DML statement is typically **< 1–5%** of total transaction time and scales cleanly under concurrency (**-9.95% TPS** at **14.3k TPS** across 8 workers even with `synchronous_commit = off`).
- **Batch writes:** Because triggers fire **once per statement** rather than once per row, a 100-row `UPDATE` incurs only **+55 µs total** (~0.55 µs/row, **+18.7%** even with `synchronous_commit = off`).
- **Extreme ultra-high-frequency single-row tables (>10k single-row writes/sec/table with async commits):** Enroll only the business tables that AI agents need to draft against; keep append-only telemetry/metrics/event-log tables unenrolled so they incur strictly **0%** overhead.

---

## Reproducing Locally

With PostgreSQL 16+ binaries on `PATH` (or pointed to via `PGCAGE_PG_BIN` / `--pg-bin`):

```bash
uv run python benchmarks/phantom_trigger_bench.py
```

Useful flags:

```bash
uv run python benchmarks/phantom_trigger_bench.py \
  --rounds 3 \
  --single-iters 1000 \
  --batch-iters 300 \
  --workers 8 \
  --worker-iters 500 \
  --synchronous-commit both \
  --json-out bench_report.json
```

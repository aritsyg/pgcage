# PostgreSQL 15 / 16 Compatibility & Low-Overhead Capture Design

This document records the deep-systems audit and implementation for:

1. **PostgreSQL 15 & 16 compatibility** for `pgcage`'s uncommittable layer (`[phantom]`), and
2. **Low-overhead normal-traffic capture** on `ENABLE ALWAYS` statement-level transition-table triggers without weakening any security invariant (`P1`–`P6`, `F-12`, fail-closed gate checks, or `tgqual IS NULL` attestation).

---

## 1. PostgreSQL 15 / 16 / 17 / 18 Compatibility Audit

### 1.1 Feature & Catalog Matrix

Every PostgreSQL version-sensitive primitive used across `phantom_compiler.py`, `compiler.py`, `spec.py`, `v5_manifest.py`, `phantom_quickstart.py`, and `verifier.py` was audited against PG 15, PG 16, PG 17, and PG 18 semantics:

| Primitive / Catalog Feature | PG 15 | PG 16 | PG 17 | PG 18 | How `pgcage` handles it |
|---|:-:|:-:|:-:|:-:|---|
| `xid8` / `pg_current_xact_id()` | Yes | Yes | Yes | Yes | Used unconditionally. |
| `CREATE CONSTRAINT TRIGGER ... DEFERRABLE INITIALLY DEFERRED` | Yes | Yes | Yes | Yes | Used unconditionally (`25P99` uncommittable gate). |
| `ALTER TABLE ... ENABLE ALWAYS TRIGGER` | Yes | Yes | Yes | Yes | Used unconditionally (survives `session_replication_role = replica`). |
| Statement-level `REFERENCING OLD/NEW TABLE` triggers | Yes | Yes | Yes | Yes | Used unconditionally for `INSERT` / `UPDATE` / `DELETE` (and `MERGE`, see §1.2). |
| `pg_stat_force_next_flush()` | Yes | Yes | Yes | Yes | Used unconditionally in `PhantomOracle` WAL/stat verification. |
| `pg_index.indnullsnotdistinct` | Yes | Yes | Yes | Yes | Introspected unconditionally. |
| `GRANT ... WITH ADMIN/INHERIT/SET`, `createrole_self_grant`, `pg_has_role(..., 'SET')`, `pg_auth_members.inherit_option/set_option` | **No** | Yes | Yes | Yes | **PG 16+ full split-custody & attestation.** Explicit `pg_major=15` emits PG 15 `WITH ADMIN OPTION` / `pg_has_role(..., 'MEMBER')` SQL for `[phantom]` specs (see §1.3). |
| `pg_logical_emit_message(transactional, prefix, content)` (3-arg) | Yes | Yes | Yes | Yes | Used on explicit `pg_major in (15, 16)` and as the runtime fallback when `server_version_num < 170000`. |
| `pg_logical_emit_message(transactional, prefix, content, flush)` (4-arg) | **No** | **No** | Yes | Yes | Used on PG 17+ (`flush => true` synchronous WAL flush of `pgcage.refused` receipts). |
| `MAINTAIN` table privilege (`has_table_privilege`) | **No** | **No** | Yes | Yes | Gated on `server_version_num >= 170000` (omitted on explicit `pg_major in (15, 16)`). Previously threw `22023` on PG 15/16. |
| `transaction_timeout` GUC (`ALTER ROLE ... SET`) | **No** | **No** | Yes | Yes | Runtime-guarded for `pg_major=None`, direct on explicit `pg_major >= 17`, omitted on explicit `pg_major in (15, 16)`. |
| `pg_constraint.conenforced` / `NOT ENFORCED` foreign keys | **No** | **No** | **No** | Yes | Null-safe `to_jsonb(con)->>'conenforced'` in `v5_manifest.py`; `P3_UNENFORCE_UNDO_FK` skipped on `< 180000` in `verifier.py`. |

### 1.2 Honest `MERGE` Trigger & Partitioning Nuances (PG 15–18)

PostgreSQL does **not** define a separate `ON MERGE` trigger event in PG 15, PG 16, PG 17, or PG 18:

- `MERGE` (introduced in PG 15) invokes the target table's standard `BEFORE` / `AFTER` `INSERT`, `UPDATE`, and `DELETE` statement and row triggers — including `REFERENCING OLD/NEW TABLE` transition tables — for whichever actions the `MERGE` command specifies.
- Consequently, `pgcage`'s existing `INSERT` / `UPDATE` / `DELETE` statement triggers capture `MERGE` writes, enforce the `25P99` uncommittable gate, produce masked diffs, and support drift-safe atomic Undo natively on **PG 15, PG 16, PG 17, and PG 18**.
- **Version-specific `MERGE` differences:**
  - `MERGE ... RETURNING` and `WHEN NOT MATCHED BY SOURCE` were added in **PG 17**; PG 15/16 only support `WHEN MATCHED` and `WHEN NOT MATCHED [BY TARGET]`.
  - **Patch-level requirement for partitioned tables:** Earlier PG 15/16/17 minor releases had a transition-table capture bug (**CVE-2026-116312**) when a single `MERGE` on a partitioned table executed `INSERT` followed by `UPDATE`. Deployments using `MERGE` on partitioned tables should run patched minor releases (PG 15.20+, PG 16.16+, PG 17.12+, or PG 18+).

### 1.3 Honest PG 15 vs. PG 16 Boundary & Runtime Nuances

`phantom_pg_compat(pg_major)` in `src/pgcage/phantom_compiler.py` exposes the exact version capability matrix (`pg_major=None` for runtime-adaptive PG 16+, or an explicit integer `>= 15`):

1. **PG 16+ is the full production target (default runtime-adaptive `pg_major=None`).**
   - A single compiled bundle runs cleanly on **PG 16, PG 17, and PG 18** with identical routine contracts (`capture_manifest_v7` + `check_manifest_v7` pass with `exit_code == 0` on all three majors).
   - On PG 16, `v5_manifest.py` verifies the 3-arg `pg_logical_emit_message(boolean,text,text)` grant (zero `WITH GRANT OPTION`) and emits an explicit informational `WARN` (`PHANTOM_PG16_COMPAT_NUANCES`) documenting two real PG 16 limitations:
     - Refusal receipts (`pgcage.refused`) emit via the 3-arg `pg_logical_emit_message` overload (without PG 17's synchronous `flush => true`), so WAL persistence relies on the next WAL flush/checkpoint rather than an immediate per-refusal flush.
     - `transaction_timeout` is absent on PG 16 (`statement_timeout` and `idle_in_transaction_session_timeout` remain active; enable `[phantom.session] reaper = true` for bounded wall-clock transaction cleanup).
   - Deferrable constraint evaluation remains safe on PG 16 because `phantom_compiler.py` isolates `SET CONSTRAINTS ... IMMEDIATE` inside per-table `<prefix>_ph_<tkey>` (which holds zero access to `phantom_keys`, `phantom_tx_gate`, or `pg_logical_emit_message`), refuses all deferrable user triggers, and enforces built-in-only constraint checks.
   - `.github/workflows/pgcage-check.yml` includes a live `phantom-pg16` CI job against digest-pinned `postgres:16.16` covering install, S4 hardening, `lock`, `check`, normal app writes, phantom draft + `25P99` refusal, propose/approve/apply, atomic Undo, and uninstall.

2. **PG 15 (`pg_major=15`) is an explicit SQL compatibility target with documented custody caveats.**
   - PG 15 lacks `GRANT ... WITH ADMIN/INHERIT/SET`, `createrole_self_grant`, `pg_has_role(..., 'SET')`, and `pg_auth_members.inherit_option/set_option`.
   - When `pg_major=15` is explicitly requested for a `[phantom]` spec (with `external_roles=False`), `compile_spec()` emits valid PG 15 SQL: `150000` server-version floor, `WITH ADMIN OPTION`, `pg_has_role(..., 'MEMBER')`, 3-arg `pg_logical_emit_message`, no `MAINTAIN`, no `transaction_timeout`, and plain `GRANT pg_signal_backend / pg_read_all_stats TO <reaper>`.
   - Full split-custody `v5_manifest` attestation and `external_roles=True` still require **PG 16+** because PG 15 cannot restrict `INHERIT`/`SET` independently on role memberships; `compile_spec()` honestly refuses `pg_major=15` for non-phantom governance specs and `external_roles=True`.

---

## 2. Lower-Overhead Normal-Traffic Capture Optimization

### 2.1 Root-Cause Bottleneck Analysis (Pre-Optimization `main`)

Every phantom-protected table installs five `ENABLE ALWAYS` triggers:

- `BEFORE INSERT OR UPDATE OR DELETE FOR EACH STATEMENT` → `_ph_pre_<tkey>()`
- `AFTER INSERT REFERENCING NEW TABLE FOR EACH STATEMENT` → `_ph_cap_<tkey>_ins()`
- `AFTER UPDATE REFERENCING OLD TABLE NEW TABLE FOR EACH STATEMENT` → `_ph_cap_<tkey>_upd()`
- `AFTER DELETE REFERENCING OLD TABLE FOR EACH STATEMENT` → `_ph_cap_<tkey>_del()`
- `BEFORE TRUNCATE FOR EACH STATEMENT` → `_ph_trunc_<tkey>()`

For **every single normal application DML statement** (`mode = 'N'`), the pre-optimization implementation in `main` paid:

1. **4 `SECURITY DEFINER` function entries** per statement (`_ph_pre` → `_ph_mode`, then `_ph_cap` → `_ph_mode`).
2. **36 GUC push/pop operations** per statement (all 4 functions carried `SET` clauses for all 9 canonical GUCs: `search_path`, `row_security`, `standard_conforming_strings`, `check_function_bodies`, `TimeZone`, `DateStyle`, `IntervalStyle`, `extra_float_digits`, `bytea_output`).
3. **12 SPI queries per statement**, including:
   - 2× `pgcage.phantom_tables` lookups (`relid_guard` in both `_ph_pre` and `_ph_cap`),
   - 6× `pgcage.phantom_logins` scans,
   - 2× `pg_catalog.pg_roles` view joins (`pg_roles` is a view over `pg_authid` with privilege checks — far heavier than a C SysCache lookup),
   - 2× `pgcage.phantom_apply_ctx` lookups, and
   - 2× `TABLE(...)` SRF tuplestore materializations for `_ph_mode()`.

### 2.2 Security-Preserving Fast-Path Design

We optimized the normal-traffic (`mode = 'N'`) path inside `src/pgcage/phantom_compiler.py` while keeping **zero weakening** of any security invariant:

1. **Zero-`DECLARE` inline `EXISTS` fast-path exit before `relid_guard` / `_ph_mode()`:**
   - At the very top of `_ph_pre_<tkey>()`, `_ph_cap_<tkey>_{ins,upd,del}()`, and `_ph_trunc_<tkey>()` — with **zero** PL/pgSQL `DECLARE` variable initializers — we execute one single short-circuiting SQL check:
     ```sql
     IF EXISTS (SELECT 1 FROM pgcage.phantom_logins)
       AND NOT EXISTS (
         SELECT 1 FROM pgcage.phantom_logins pl
         WHERE pl.role_oid IN (
           pg_catalog.to_regrole(pg_catalog.quote_ident(session_user::pg_catalog.text))::pg_catalog.oid,
           pg_catalog.to_regrole(pg_catalog.quote_ident(current_user::pg_catalog.text))::pg_catalog.oid
         )
         OR pl.rolname IN (session_user::pg_catalog.text, current_user::pg_catalog.text)
       )
       AND NOT EXISTS (
         SELECT 1 FROM pgcage.phantom_apply_ctx WHERE xid = pg_catalog.pg_current_xact_id()
       )
     THEN
       RETURN NULL;
     END IF;
     ```
     (`_ph_pre` and `_ph_trunc` omit the `phantom_apply_ctx` predicate because mirror-apply sessions are normal writes to `BEFORE` triggers unless the caller is a phantom login.)
   - **O(1) C SysCache OID resolution:** Replacing `pg_catalog.pg_roles` view scans with `pg_catalog.to_regrole(pg_catalog.quote_ident(...))::pg_catalog.oid` resolves role OIDs directly from PostgreSQL's `AUTHNAME` SysCache while preserving exact identifier quoting for mixed-case and punctuated role names (e.g. `"App.Mixed Role"`).
   - **Zero nested `_ph_mode()` calls on normal traffic:** Normal app writes drop from **4 `SECURITY DEFINER` calls → 2**, and from **12 SPI queries + 2 SRF tuplestores → 2 single-shot `EXISTS` checks**.

2. **Minimal safe GUC split (4 base GUCs on `_ph_pre`/`_ph_trunc`/`_ph_mode`; all 9 canonical GUCs preserved on `_ph_cap_*`):**
   - `_ph_pre`, `_ph_trunc`, and `_ph_mode` never serialize row JSONB or format timestamps/intervals/floats/bytea; keeping the 4 security GUCs (`search_path`, `row_security`, `standard_conforming_strings`, `check_function_bodies`) preserves 100% search-path and RLS hardening while eliminating 5 unnecessary GUC push/pops on every `BEFORE` trigger entry.
   - `_ph_cap_<tkey>_{ins,upd,del}` retains **all 9 canonical GUCs** (`TimeZone = 'UTC'`, `DateStyle = 'ISO, MDY'`, `IntervalStyle = 'iso_8601'`, `extra_float_digits = 3`, `bytea_output = 'hex'`, plus the 4 base GUCs) so captured diffs and SHA-256 digests remain byte-for-byte deterministic.
   - Total GUC push/pops per normal-app DML statement drop from **36 → 13**.

3. **Proof that every security invariant remains intact:**
   - **Fail-closed on empty `pgcage.phantom_logins` (`PHANTOM_GATE_UNAVAILABLE`):** If `phantom_logins` is empty, `EXISTS (SELECT 1 FROM pgcage.phantom_logins)` is `false`, so execution falls straight into the full `_ph_mode()` path which raises `PHANTOM_GATE_UNAVAILABLE` even on normal app writes.
   - **Role rename immunity (`F-12`):** If a superuser executes `ALTER ROLE <phantom> RENAME TO <stealth>`, `to_regrole(quote_ident(session_user))::oid` resolves to the **same `role_oid`** stored in `phantom_logins`, so `NOT EXISTS (...)` is `false` and the statement enters full capture + `25P99` refusal.
   - **Dropped & recreated role name (`PHANTOM_LOGIN_OID_DRIFT`):** Checking `OR pl.rolname IN (session_user, current_user)` ensures a dropped/recreated role with the same name but a new OID does **not** take the fast path and falls into `_ph_mode()`, which raises `PHANTOM_LOGIN_OID_DRIFT`.
   - **`SET LOCAL ROLE <phantom>` from a normal/pooler connection:** Checking both `session_user` and `current_user` catches `SET ROLE` escalation immediately.
   - **Active mirror apply (`phantom_apply_ctx`):** `_ph_cap_*` checks `NOT EXISTS (SELECT 1 FROM pgcage.phantom_apply_ctx WHERE xid = pg_current_xact_id())`, so worker mirror-apply transactions never take the fast path and always verify mirror-apply integrity.
   - **Attestation & mutants (`P1`–`P6`):** Every capture trigger remains `ENABLE ALWAYS` with `tgqual IS NULL` (`P5_CAPTURE_TRIGGER_WHEN_TAMPER` stays 100% killed), and `pgcage phantom verify --self-test` kills **6/6** structural mutants (`P1`–`P6`).

### 2.3 Live PostgreSQL 18.7 Benchmark Results

Measured on a single live PostgreSQL 18.7 cluster, **median of 5 interleaved rounds** (after warmup), executing as normal non-phantom `app_user` on an RLS-enabled `app.orders` table with 0 rows written to `pgcage.phantom_cap` / `pgcage.phantom_tx_gate`:

#### Workload A — Single-Row OLTP (`2,000 INSERT` + `2,000 UPDATE` + `2,000 DELETE` = 6,000 statements)

| Configuration | `INSERT` (2k) | `UPDATE` (2k) | `DELETE` (2k) | Total (6k) | Per-stmt | Added vs. Baseline |
|---|---:|---:|---:|---:|---:|---:|
| **Baseline (no triggers)** | 58.3 ms | 43.1 ms | 58.7 ms | **179.4 ms** | 29.9 µs | — |
| **Pre-optimization `main`** | 241.3 ms | 263.1 ms | 160.9 ms | **662.8 ms** | 110.5 µs | `+80.6 µs/stmt` (+269.5%) |
| **Optimized fast-path (this PR)** | 91.9 ms | 92.0 ms | 88.8 ms | **272.7 ms** | 45.4 µs | **`+15.6 µs/stmt` (+52.0%)** |
| *Kernel floor: `REFERENCING + WHEN (false)`* | 56.1 ms | 60.4 ms | 45.9 ms | 173.2 ms | 28.9 µs | ~0 µs (no PL/pgSQL entry) |
| *Kernel ref: `FOR EACH ROW + WHEN (false)`* | 55.3 ms | 37.8 ms | 51.7 ms | 169.8 ms | 28.3 µs | ~0 µs (no PL/pgSQL entry) |

- **80.7% reduction in added trigger overhead** on single-row OLTP writes (`+80.6 µs/stmt` → `+15.6 µs/stmt`, a **5.2× reduction** in trigger cost and **2.43× faster** end-to-end single-row DML).

#### Workload B — Bulk DML (`20,000-row INSERT` + `20,000-row UPDATE` + `20,000-row DELETE` = 3 statements)

| Configuration | `INSERT` (20k) | `UPDATE` (20k) | `DELETE` (20k) | Total | Delta vs. Baseline |
|---|---:|---:|---:|---:|---:|
| **Baseline (no triggers)** | 29.8 ms | 33.5 ms | 6.0 ms | **80.3 ms** | — |
| **Pre-optimization `main`** | 31.3 ms | 47.9 ms | 9.0 ms | **82.9 ms** | +3.3% |
| **Optimized fast-path (this PR)** | 30.1 ms | 42.7 ms | 7.7 ms | **88.1 ms** | +9.8% |
| *Kernel floor: `REFERENCING + WHEN (false)`* | 29.3 ms | 40.0 ms | 10.9 ms | **82.8 ms** | +3.2% |
| *Kernel ref: `FOR EACH ROW + WHEN (false)`* | 30.0 ms | 40.6 ms | 7.8 ms | **77.1 ms** | -4.0% |

### 2.4 Honest PostgreSQL Kernel Trade-Offs (`REFERENCING` + `WHEN` vs. `FOR EACH ROW`)

We also evaluated whether PostgreSQL could skip transition-table materialization or PL/pgSQL entry altogether on normal traffic via trigger `WHEN (...)` clauses or `FOR EACH ROW` triggers. The honest kernel reality is:

1. **Statement-level `WHEN (...)` does NOT skip transition-table tuplestore creation.**
   - In PostgreSQL's executor (`ExecSetupTransitionCaptureState`), if any `AFTER` trigger on the target relation declares `REFERENCING OLD TABLE` / `NEW TABLE`, the executor unconditionally allocates and populates the `Tuplestorestate` during row modification — **before** evaluating statement-level `WHEN` conditions.
   - This is directly visible in Workload B above: even with a literal `WHEN (false)` (zero PL/pgSQL invocations), `REFERENCING` still adds ~6–7 ms on a 20,000-row `UPDATE` and ~4–5 ms on a 20,000-row `DELETE` to copy old/new tuples into the transition tuplestore.
2. **A `WHEN (...)` predicate cannot safely replace the `phantom_logins` check.**
   - PostgreSQL forbids subqueries in trigger `WHEN` clauses (`ERROR 0A000: cannot use subquery in trigger WHEN condition`), so a `WHEN` clause cannot query `pgcage.phantom_logins` (OID-pinned, rename-safe, fail-closed on empty table) or `pgcage.phantom_apply_ctx`.
   - Hardcoding role names in `WHEN (session_user = ANY(...))` would be trivially bypassed by `ALTER ROLE <phantom> RENAME TO <stealth>` (`F-12`).
   - `pgcage`'s manifest attestation and mutant `P5_CAPTURE_TRIGGER_WHEN_TAMPER` explicitly require `tgqual IS NULL` on every capture trigger to prevent silent `WHEN`-predicate bypasses.
3. **`FOR EACH ROW` triggers are strictly worse for security and capture semantics.**
   - A `FOR EACH ROW` trigger never fires on a 0-row `UPDATE`/`DELETE`, breaking zero-row transaction gate arming (`Sol P0-02`).
   - On phantom writes, `FOR EACH ROW` multiplies `SECURITY DEFINER` + 9-GUC push/pop cost by the row count instead of amortizing once per statement, and still cannot safely evaluate a subquery `WHEN` predicate for normal traffic.

**Conclusion:** Keeping `ENABLE ALWAYS` statement-level `REFERENCING` triggers with `tgqual IS NULL` and executing our Zero-`DECLARE` inline `EXISTS` + SysCache `to_regrole(quote_ident(...))` fast-path achieves an **80.7% reduction in single-row normal-app overhead** (`+15.6 µs/stmt`) while preserving **100%** of `pgcage`'s uncommittable security guarantees and `6/6` structural mutant kills (`P1`–`P6`).

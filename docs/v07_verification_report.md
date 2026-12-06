# `pgcage` v0.7.0 Live Verification Report

Every LSN, XID, WAL byte count, timing, SHA-256 digest, and pytest pass/total count below is copied verbatim from [showcase/evidence.json](../showcase/evidence.json) (captured live against real PostgreSQL 18.7 and PgBouncer 1.26 binaries on this machine). Remaining test-design counts (such as concurrent thread counts, probe counts, and mutant IDs) are assertion constants enforced by the linked passing test suites.

## Toolchain & Environment

- **PostgreSQL:** `PostgreSQL 18.7` (`x86_64-pc-linux-gnu`)
- **PgBouncer:** `PgBouncer 1.26.0` (`pool_mode = transaction`)
- **Python:** `3.12.16` (`psycopg 3.3.9`, `pytest 9.2.0`)
- **TypeScript / Node.js:** `Node v22.23.5`, `tsc` (`--noEmit --strict`, `0` diagnostics), `pg`
- **Go:** `go1.27.4` (`github.com/jackc/pgx/v5`, `go test -race`)
- **Terraform:** `Terraform 1.9.8` (`cyrilgdn/postgresql 1.27.0`)
- **Machine-readable evidence bundle:** [showcase/evidence.json](../showcase/evidence.json) · [showcase/index.html](../showcase/index.html)

---

## v0.7.0 Capability I — Leak Test (`pgcage try`), `Worst-Case Card`, & Advisory Migration Witness

**Suite:** [tests/test_s3_leak_test_and_witness.py](../tests/test_s3_leak_test_and_witness.py) — **31 / 31 passed** (`60.0 s`).

- **Read-Only X-Ray across 4 Unmodified Upstream OSS Schemas (`xid_assigned = false`):**
  - `supabase-starter`: `45.7 ms` (`1` table bound)
  - `basejump`: `57.2 ms` (`4` tables bound)
  - `calcom` (`102` tables / `595` migrations): `97.9 ms` (`6` tables bound)
  - `documenso` (`58` tables / `171` migrations): `84.9 ms` (`3` tables bound)
- **Hard-Fenced Single-Transaction Rollback Rehearsal (`pgcage try --rehearse`):**
  - `calcom` (`102` tables): **`274.4 ms`**, `outcome = ROLLED_BACK`, **5 cage-attributable SQL probes executed & refused (`42501`) · 36 effective-privilege catalog checks · 3 baseline controls**, pre- and post-rehearsal catalog SHA-256 **byte-identical** (`catalog_unchanged = true`).
  - Refuses behind PgBouncer (detected via startup `BackendKeyData` PID != `pg_backend_pid()`), refuses across 5 concurrent DDL/maintenance scenarios, requires `--accept-exclusive-lock` for RLS tables (`supabase-starter` `14 / 14` probes refused), enforces server-side `transaction_timeout`, and logs `0` `PASSWORD` clauses.
- **`Worst-Case Card` (`pgcage.worstcase/v1`) & `override_max`:**
  - Mirrors compiled `COALESCE(tenant_override, pool.cap)` semantics, attains every pool ceiling live across all 3 presets (`+1 -> P0402`), enforces `override_max` in `set_tenant_limits_v1` (`22023 BAD_ARGS:OVERRIDE_MAX`), and kills its mutant.
- **Advisory Migration Witness (`policy_witness.py`) + Type-Minimum Compiler Fix:**
  - Closed the negative integer literal cast bug (`(-32768)::pg_catalog.int2`, `(-2147483648)::pg_catalog.int4`, `(-9223372036854775808)::pg_catalog.int8` across `_render_predicate_sql`, `_v_<verb>`, and `_recheck_verb_row`).
  - All **`43 / 43`** differential boundary verbs (including all `8` `int2`/`int4`/`int8` type-minimum verbs) pass live PostgreSQL 18.7 verification with **`0` `22003` errors** and **`0` disagreements** against both the `O(k log k)` interval prover and the independent brute-force reference; catches boundary-flip and 3-valued `NULL` mutants; preserves `pgcage migrate`'s fail-closed loosening gate.

---

## v0.7.0 Capability II — Hierarchical Delegation Trees (`[delegation]`, `delegate_v1`)

**Suite:** [tests/test_s3_delegation_trees.py](../tests/test_s3_delegation_trees.py) — **6 / 6 passed** (`15.4 s`).

- **Zero Regression When Off:** Omitting `[delegation]` or setting `enabled = false` compiles byte-identical SQL, `compiled_sha256`, `schema_ir_sha256`, and `spec_sha256` across all 3 presets × both role modes (`createrole` and `--external-roles`), keeping the 8-arg `mint_agent_grant_v1` signature intact.
- **Monotone Attenuation & Poisoned-Ticket Pinning:** All widening attempts and arbitrary `actor` overrides (`22023 BAD_CAVEAT:unknown_key`) are refused server-side (children always inherit the parent's trusted issuer-minted `actor` and `on_behalf_of`); exact-intent `args_sha256` pinning requires a subject pin on table-bound verbs (`22023 BAD_CAVEAT:args_pin_requires_subject`), rejects altered subjects/amounts/reasons/recipients (`P0403 CAP_SUBJECT_PINNED` / `CAP_ARGS_PINNED`), allows one valid call, and blocks replay/second use (`P0402 CAP_USES_EXCEEDED`). Lineage four-eyes covers `decide_v1`, `release_hold_v1`, and `resolve_reconcile_v1` (`P0403 FOUR_EYES`), and `describe_v1` fails closed (`28000`) when an ancestor is revoked or lineage closure is incomplete.
- **Crash-Injected Oversubscribed Tree Conservation:** `192` submits across two `96`-thread 3-level waves, each interrupted by `pg_ctl -m immediate`, produced **`0` leaf, intermediate, or root cap breaches** in commit-LSN WAL replay.
- **Atomic Subtree Guillotine, Closure Attestation, & Zero-Secret Backups:** Revoking any ancestor revokes the entire descendant subtree (union of `grant_lineage` and bounded parent-chain walk) and cancels all clean pending actions in one XID; `pgcage check` pins closure completeness via `bad_lineage_closure` inside `pgcage.v_grant_invariants`; real `pg_dump` over 10 live root/delegated tokens contained **`0` plaintext token hits**.
- **Delegation Oracle Mutants:** **`3 / 3`** (`D1` subtree cap, `D2` subtree revoke cascade, `D3` args pin) killed by `DelegationOracle`.

---

## v0.7.0 Capability III — Commit-Time Receipt ⇔ Journal Bijection & Multi-Seed WAL Oracle

**Suites:** [tests/test_s3_bijection_and_chaos.py](../tests/test_s3_bijection_and_chaos.py) (**7 / 7 passed**, `116.0 s`) · [tests/test_v07_unified_integration.py](../tests/test_v07_unified_integration.py) (**3 / 3 passed**, `38.9 s`).

- **Commit-Time Mutual Deferred `MATCH FULL` FKs (`[tables.<key>.journal]`):**
  - `7 / 7` orphan/mismatch combinations (two orphans plus mismatches on `amount`, `tenant_id`, `provider_ref`, `subject_key`, and `claim_generation`) rejected at `COMMIT` with `23503`; receipt-first is the supported concurrent protocol; unenrolled sibling bindings remain unaffected.
  - Post-commit `UPDATE`/`DELETE` DML on journal evidence columns fails with `23503`.
  - `pgcage check` catches `NOT ENFORCED` (`BIJECTION_FK_NOT_ENFORCED`), any non-superuser `SET` grant on `session_replication_role` (including `PUBLIC` and role memberships), and any non-`origin` `pg_db_role_setting` default (`SESSION_REPLICATION_ROLE_GRANTED`).
  - Full `pg_dump -Fc` / `pg_restore` round-trip preserves validated+enforced bijection FKs and passes `disarm` → `lock` → `check` (`exit 0`).
- **Joint Composition, Audit Hardening, & Same-Grant `submit`/`revoke` Race Closure:**
  - Verified `override_max` + `[delegation]` + `[tables.<key>.journal]` + `pgcage try` + `Worst-Case Card` + `pgcage check` operating together in one live installation, plus `verify_spec --self-test` killing `10 / 10` mutants on a unified delegation + journal + tight `override_max` spec.
  - Closed the `v0.6.0` concurrent same-grant `submit_v1` / `revoke_grant_v1` / `revoke_agent_grant_v1` race (discovered during multi-seed WAL chaos runs) by checking `FOUND` on grant lookup and acquiring `pgcage.tenant_controls FOR NO KEY UPDATE` before marking `revoked_at` (with column-scoped `SELECT (tenant_id)` on `pgcage.grants` for `<prefix>_ops_fn`): **`30 / 30`** barrier-synchronized concurrent races passed `CommitOrderOracle` with **`0` violations** and **`0` live stragglers**.
- **5-Seed Journaled WAL Oracle (`saas_support` + `[tables.invoices.journal]`, seeds `42..46`, captured in `showcase/capture_evidence.py` and verified in `test_s3_bijection_and_chaos.py`):**
  - **`315` commits** checked across 5 seeds (`63 × 5`) with **`0` invariant violations**.
  - **`10 / 10` planted SQL mutants killed** (exact witnesses from [showcase/evidence.json](../showcase/evidence.json); rendered in [showcase/kill-matrix.svg](../showcase/kill-matrix.svg)):

| Mutant | Sabotage | Status | Killer Invariant / Probe | First Witness |
| --- | --- | --- | --- | --- |
| `M1_DROP_FENCE_LOCK` | Drop `tenant_controls` row lock in `submit_*` | **KILLED** | `INV1_POOL_CAP_BREACH` | Commit #41 · `LSN 0/410E400` · `XID 1576` (`units=650 > cap=550`) |
| `M2_DROP_FOUR_EYES` | Drop four-eyes check in `decide_v1` | **KILLED** | `INV5_FOUR_EYES_VIOLATION` | Commit #16 · `LSN 0/471FE28` · `XID 1664` (self-approval by `bot_alpha`) |
| `M3_UNSCOPED_REPLAY` | Remove actor/`on_behalf_of` check on `REPLAY` | **KILLED** | `NEG_CROSS_ACTOR_REPLAY` | Distinct actor hijacked `REPLAY` |
| `M4_SKIP_REVOKE_CASCADE` | Skip pending-action cancel in `revoke_grant_v1` | **KILLED** | `INV6_REVOKE_CASCADE_MISSED` | Commit #18 · `LSN 0/53506D8` · `XID 1895` (`1` uncancelled action) |
| `M5_DROP_CLAIM_GEN_FENCE` | Drop `claim_generation` fence in `finish_v1` | **KILLED** | `FAULT_STALE_GEN_FINISH` | Stale worker finished reclaimed action |
| `M6_FAIL_IGNORES_RECEIPT` | Allow `fail_v1` to mark receipt-backed row `FAILED` | **KILLED** | `INV7_RECEIPT_FAILED_VIOLATION` | Commit #36 · `LSN 0/5F8BFB0` · `XID 2143` (receipt `prov_proj_001`) |
| `M7_DROP_SYNC_COMMIT_OVERRIDE` | Drop `set_config('synchronous_commit','on',true)` | **KILLED** | `PROBE_SYNC_COMMIT_OVERRIDE` | `synchronous_commit` remained `'off'` inside mutating tx |
| `M8_DROP_GRANT_POOL_CAP` | Drop per-grant `pool_caps` check in `submit_*` | **KILLED** | `INV2_GRANT_CAP_BREACH` | Commit #9 · `LSN 0/6BB28B8` · `XID 2334` (`used=200 > grant_cap=100`) |
| `M9_DROP_RECEIPT_TO_JOURNAL_FK` | Drop receipt → journal deferred bijection FK | **KILLED** | `INV8_BIJECTION_PAIR_MISMATCH` | Commit #41 · `LSN 0/71FC560` · `XID 2509` (orphan receipt committed) |
| `M10_UNENFORCED_JOURNAL_FK` | Mark journal → receipt bijection FK `NOT ENFORCED` | **KILLED** | `INV8_BIJECTION_PAIR_MISMATCH` | Commit #41 · `LSN 0/7844630` · `XID 2628` (orphan posting committed) |

---

## Core v0.6.0 Pillars — Re-Verified Live in v0.7.0

- **Failover Durability & Timeline Fence (`fsync = on`):** Async sever + `pg_ctl -m immediate` + `pg_promote()` lost **`1,552` bytes** of WAL (`00000002.history: 1 0/31EA4B8 no recovery target specified`) and tripped **`55000 TIMELINE_FAILOVER_FENCE`** + `pgcage check` exit `1` (`TIMELINE_CHANGED`); sync standby with session `synchronous_commit = off` lost **`0` revocations / `0` pauses**; async rewind (`4,648` bytes lost) generated a new `action_uid` with **identical** business-bound `provider_idem_key`.
- **Base WAL Oracle (`pgcage verify --preset saas_support --self-test`, seed `42`):** `55` commits / `454` WAL records (`0` violations), postmaster crash recovery `1,420.9 ms`, **`8 / 8` mutants killed** (`M1` `0/244B998` XID `971`, `M2` `0/2A35470` XID `1049`, `M4` `0/361E338` XID `1262`, `M6` `0/4212570` XID `1492`, `M8` `0/4DF3BA8` XID `1665`).
- **Polyglot Conformance × Real PgBouncer 1.26 ([tests/test_v06_polyglot_pgbouncer.py](../tests/test_v06_polyglot_pgbouncer.py)):** **`20 / 20` passed** (`33.8 s`) across Python `psycopg`, compiled TypeScript `pg`, and compiled Go `pgx/v5 -race` (`69 / 69` vectors / `108` SQL RPC steps in all `6 / 6` cells, 24-session 3-language race = `30` admitted / `90` refused / `0` over-cap, `4 / 4` session-bleed probes, `pgcage check` through PgBouncer exits `2` `CONNECTION_POOLER_DETECTED`).
- **Unmodified Upstream OSS Adoption:** Warm `pgcage audit` in `31.1 ms` (`supabase-starter`), `34.5 ms` (`basejump`), `69.9 ms` (`calcom` 102 tables), `48.4 ms` (`documenso` 58 tables); `0` upstream SQL lines edited; host catalog SHA-256 unchanged while installed and byte-identical after uninstall (`9c232a93bfae...`, `1291c14601d7...`, `bbb30fd1a078...`).

# `pgcage` — Give AI Write Access to Postgres Without Letting It Break Anything

**Let AI agents run real SQL writes against real PostgreSQL — every edit looks real to the agent, but Postgres itself refuses to save a single row until a human taps Approve (with 1-click Undo).**

No custom Postgres extensions. No database migration. No middleware proxy an agent can route around. Works on **any PostgreSQL 17+** database (local Docker, self-hosted, Neon, Supabase, RDS).

### How it works in 10 seconds
1. **The agent writes freely:** Your AI (Claude Code, Cursor, MCP, or raw `psql`) runs real `UPDATE`, `INSERT`, `DELETE`, or `MERGE` queries and reads back its own changes inside its draft session to verify its work.
2. **Postgres blocks Save:** The instant the agent tries to `COMMIT`, **PostgreSQL itself aborts the transaction** (`0` real rows changed) — even if the agent is prompt-injected, uses `COPY` or `SAVEPOINT`, or connects directly with a raw database password.
3. **Human sees the real diff & taps Approve:** Instead of guessing what raw SQL might do, you see the **exact rows and totals** that will change in a clean Approve/Undo UI (or let multiple agents race candidate fixes in parallel and approve only the winner).
4. **1-click Undo (with drift protection):** Click **Undo** to snap every row back atomically. If a real user edited any of those rows in the meantime, Postgres refuses to clobber the newer edit (`0` rows overwritten).

---

## Try it locally in 30 seconds

```bash
uv sync --extra dev
```

*(Local demos boot an ephemeral PostgreSQL cluster from `PATH` or `PGCAGE_PG_BIN`: Postgres 17+ for `phantom demo`, Postgres 18+ for full 6-mutant Vault boot certification.)*

### 1. Zero-config local demo (ephemeral Postgres + Approve & Undo UI)

```bash
uv run pgcage phantom demo
```

Spins up a sample database (`app.customers` with auto-masked emails + `app.orders`), opens the local **Approve / Reject / Undo** web UI, and prints a live SQL REPL command to test in another terminal. Hit `Ctrl+C` and everything cleans up in ~0.15s.

### 2. Wire Claude Code to your own Postgres 17+ database in one command

```bash
# Cloud-safe default (Neon / Supabase / RDS — enrolled tables are uncommittable)
uv run pgcage phantom up --dsn "$DATABASE_URL" --claude

# Self-hosted Postgres: also lock down database-wide PUBLIC utility functions
uv run pgcage phantom up --dsn "$DATABASE_URL" --harden-s4 --yes --claude

# Clean teardown (add --uninstall --dsn "$DATABASE_URL" to remove cage roles & schemas)
uv run pgcage phantom down
```

- **OSS Quickstart → Enterprise Split Custody (same engine, zero rewrite):** `pgcage phantom up` is single-operator Quickstart mode — it splits agent credentials (`./.pgcage/`, `0700`, `.gitignore`'d) from human approver credentials (`$XDG_STATE_HOME/pgcage/`, `0700`) and never writes your admin DSN to disk. When moving to production, run `pgcage phantom mcp`, `pgcage phantom ui`, and `pgcage phantom worker` with separate OS users/pods and credentials with **zero schema changes**.

### 3. Try to rob the `$1,000,000` Public-Heist Vault

```bash
# Live browser SQL playground + raw psql login + Mutant Roulette (pass --no-roulette on PG 17)
uv run python -m vault up

# Full Demo Day dress rehearsal (8 attack presets + 6-mutant proof + manifest check)
uv run python -m vault preflight --pool-size 6
```

Connect with stock `psql` or open the browser console, set your balance to `$1,000,000`, watch it show up in your **Ghost Draft** while **Reality** stays pinned at `$1,000,000.00` (`$0.00` stolen), download a signed **Kill Receipt Card**, or spin **Mutant Roulette** to deliberately break a sandbox copy and watch the verifier catch it live.

---

## Under the Hood & Live Proofs (PostgreSQL 18.7)

`pgcage` compiles plain PostgreSQL SQL (**zero extensions**, **zero proxies**, **zero `pgcrypto`** — built-in `sha256()` only) into two complementary modes:
- **Mode B — `UNCOMMITTABLE` (`pgcage phantom`, PG 17+):** Compiled `ENABLE ALWAYS DEFERRABLE INITIALLY DEFERRED` gate triggers refuse phantom writes at `COMMIT` / `PREPARE TRANSACTION` inside the Postgres kernel (`SQLSTATE 25P99`), emitting HMAC-SHA256-authenticated non-transactional WAL refusal receipts (`pgcage.refused`) when `wal_level = logical` is active. Cloud-safe mode (`topology = "cloud"`) leaves `PUBLIC` utility grants (`TEMP`, large objects, `pg_notify`, advisory locks) untouched and flags them as `WARN` in `pgcage check`; self-hosted `--harden-s4 --yes` revokes them on the target database.
- **Mode A — Structured Governance (`pgcage` 0.7.0, PG 16+):** Declarative spend caps, hierarchical delegation trees, commit-time receipt-to-journal bijection, four-eyes approvals, holds, masked reads, and async-failover fencing.

| What we proved live (PostgreSQL 18.7) | Result |
| --- | --- |
| **Core Mode B engine, MCP server, Review UI & 1-click Undo** (`tests/test_phantom_core.py`, `tests/test_phantom_spike.py`) | **`31 / 31` tests passed** (`29` live PG 18.7 + `2` offline spec/compiler tests) — protected write paths (`UPDATE`, `DELETE`, `INSERT`, `MERGE`, writable CTEs, `COPY`, savepoint storms, `PREPARE TRANSACTION` 2PC, `DO` blocks) refused with `25P99`, `0` unauthorized commits, exact atomic apply + 1-click inverse undo, drift detection, masked PII views |
| **Independent Mode B WAL Oracle & Structural Self-Test** (`verify_phantom_spec(..., self_test=True)`) | **`0` WAL violations** on baseline + **`6 / 6` structural mutants (`P1`–`P6`) killed live** (gate trigger drop, drift check drop, undo FK unenforce, envelope HMAC drop, capture trigger tamper, RLS tamper) |
| **1-Command OSS Quickstart (`up`, `demo`, `down`)** (`tests/test_phantom_quickstart.py`) | **`7 / 7` tests passed** — auto-discovery (including partitioned root tables & native enums), strict `0600` no-follow connection files, non-revoking token rotation (pending reviews survive), occupied-port rollback, atomic `installation_id`-bound `--uninstall` (superuser & non-superuser `CREATEROLE` cloud admins, incl. cloud large-object cleanup) |
| **Public-Heist Vault & 500-Bot Concurrent Abuse Soak** (`tests/test_phantom_vault.py`, `vault preflight`) | **`5 / 5` tests + `8 / 8` presets + `500`-bot live soak passed** (`0` unauthorized commits, `0` WAL violations, `0` quarantined slots across global/per-schema/PG 18 `LARGE OBJECTS`/`WITH GRANT OPTION` default-ACL drift, full oracle rollback on WAL verifier retry, `100%` Stage-lane verified `25P99`, `check_manifest_v7` exit `0`) |
| **Core packaging boundary** (`pyproject.toml`, `uv build`) | `vault/` is **100% excluded** from the published wheel; runtime dependencies remain strictly `psycopg[binary]>=3.2.0` and `rich>=13.7.0` |

---

## Mode A: Structured Governance (`pgcage` 0.7.0)

**The agent asks. Postgres decides.**
**Worst case before. Receipt after.**

Spend limits, attenuated delegation trees, commit-time journal bijection, four-eyes approvals, holds, masked reads, and revocations for AI agents — compiled from a declarative `pgcage.toml` into plain PostgreSQL 16+ SQL with zero extensions and zero custom SQL crypto (built-in `sha256()` only, no `pgcrypto`). They hold when the prompt is injected, the middleware is skipped, a connection pooler rotates backends, or the primary crashes.

[![A revoked key comes back after async failover; pgcage refuses every write on the new timeline](showcase/hero.svg)](showcase/index.html)

*Recorded on PostgreSQL 18.7 (`fsync = on`) and PgBouncer 1.26.0. Open the self-contained [evidence page](showcase/index.html) (works offline from `file://`; every dotted value opens its raw JSON receipt in [showcase/evidence.json](showcase/evidence.json)).*

| What we measured live (PostgreSQL 18.7) | Result |
| --- | --- |
| **Leak Test (`pgcage try`) & `Worst-Case Card`** on 4 real unmodified OSS schemas (`supabase-starter`, `basejump`, `calcom` 102 tables, `documenso` 58 tables) | Read-only catalog X-ray in `91.8–226.8 ms` (`xid_assigned = false`); Cal.com `--rehearse`: 5 cage-attributable SQL probes executed & refused (`42501`) · 36 effective-privilege catalog checks · 3 baseline controls (`44 / 44` checks) in `497.1 ms`, rolled back to the byte-identical catalog SHA-256 (`31 / 31` tests, `43 / 43` integer boundary verbs incl. `int2`/`int4`/`int8` minimums with `0` `22003` errors) |
| **Hierarchical Delegation Trees (`[delegation]`, opt-in)** — client-generated child keys (`delegate_v1`), zero custom SQL crypto, closure table | Monotone attenuation + exact-intent `CAP_ARGS_PINNED` (with mandatory subject pin on table-bound verbs); `192` submits across two `96`-thread crash-injected oversubscribed waves = `0` breaches; `1`-XID atomic subtree guillotine; `pg_dump` = `0` plaintext tokens; `3 / 3` delegation mutants (`D1`–`D3`) killed (`6 / 6` tests) |
| **Commit-Time Receipt ⇔ Journal Bijection (`[tables.<key>.journal]`, opt-in)** + multi-seed WAL oracle (`--seeds 5`) | `7 / 7` orphan/mismatch refusals at `COMMIT` (`23503`); post-commit DML tamper refused (`23503`); `pg_dump -Fc`/`pg_restore` preserves validated+enforced FKs; `293` commits across 5 seeds (`0` violations) and **`10 / 10` planted SQL mutants killed** ([kill-matrix.svg](showcase/kill-matrix.svg), `7 / 7` tests + `3 / 3` unified/race tests incl. `30 / 30` concurrent same-grant `submit`/`revoke` races serialized) |
| Async replication link severed (`primary_conninfo = ''`), primary killed (`pg_ctl -m immediate`) after a committed revoke, standby promoted | Revoke lost (`1,560` bytes of unshipped WAL). `pgcage` refused every write on timeline 2: `55000 TIMELINE_FAILOVER_FENCE`; `pgcage check` exited `1` (`TIMELINE_CHANGED`) |
| Same crash with synchronous standby, admin session set to `synchronous_commit = off` | `0` revocations lost, `0` pauses lost (transaction-local `synchronous_commit >= 'on'` inside every mutating RPC; `remote_apply` preserved) |
| Async rewind loses an admitted action row (`5,256` bytes lost); caller retries on timeline 2 | New `action_uid`, **identical** business-bound `provider_idem_key` (`pgcage_v1_<sha256>` covering `subject_key` + length-prefixed request fields) |
| Python (`psycopg`), compiled TypeScript (`pg`/`tsc --strict`), compiled Go (`pgx/v5 -race`) × Direct + PgBouncer 1.26 | `123 / 123` `v07`-profile wire-contract vectors passed in all 6 cells (`42 / 42` tests); 24-session 3-language race = `0` over-cap; `4 / 4` session-bleed probes verified |
| Zero-edit adoption on unmodified upstream OSS schemas (`PGCAGE_OSS_SCHEMAS_DIR`) | `0` upstream SQL files edited; warm `pgcage audit` in `34.8–73.1 ms` (`xid_assigned = false`); scoped host catalog SHA-256 unchanged across `3 / 3` adoption fixtures before install and after uninstall (`documenso` audit-only; `supabase-starter` applies documented function-ACL remediation outside the digest projection) |

---

## Start in three steps

### 1. Measure blast radius & rehearse (read-only by default, installs nothing)

```bash
# Read-only catalog X-ray (xid_assigned = false, safe on prod/replicas/poolers) + Worst-Case Card
PGCAGE_TRY_DSN=postgres://... uv run pgcage try --agent-role app_agent

# Optional: fenced single-transaction rollback rehearsal (refuses poolers & concurrent DDL)
PGCAGE_TRY_DSN=postgres://... uv run pgcage try --rehearse --keep ./draft_cage

# Standalone read-only security posture audit (A1..A4, transitive SET ROLE -> INHERIT closure)
PGCAGE_AUDITOR_DSN=postgres://... uv run pgcage audit --role anon --role authenticated --json-out audit.json
```

`pgcage try` measures what an existing role can reach today, drafts a starter `pgcage.toml`, and prints a `pgcage.worstcase/v1` card showing exact attainable spend ceilings under `COALESCE(tenant_override, pool.cap)` (plus `override_max` when declared) and static lethal-trifecta checks.

### 2. Cage the action that moves money

Describe your pools (with optional `override_max` SQL ceilings), tables (or zero tables via the 46-effective-line `external_actions` preset), opt-in `[delegation]` trees, opt-in `[tables.<key>.journal]` commit-time bijection, and approval thresholds in `pgcage.toml`. Adapted from [src/pgcage/presets/saas_support.toml](src/pgcage/presets/saas_support.toml) (with optional v0.7.0 `override_max` added):

```toml
[pools.money_out]
kind = "outbox"
unit = "cents"
window = "24h"
cap = 50000               # $500 / 24h across every agent for this tenant
count = 40
override_max = 100000     # optional hard SQL ceiling on set_tenant_limits_v1 (22023 above)

[verbs.refund_invoice]
kind = "outbox"
table = "invoices"
pool = "money_out"
amount_arg = "amount_cents"
blocked_by = ["dispute_hold"]
requires_projection = true

[verbs.refund_invoice.approval]
mode = "threshold"
auto_max = 5000           # auto-approved up to $50; four-eyes human approval above $50
max_single = 50000
ttl = "15m"
```

### 3. Verify at commit-LSN order & run from any PostgreSQL driver

`pgcage plan` compiles `pgcage.toml` into plain, reviewable SQL. Production apps in any PostgreSQL driver (**Python `psycopg`, TypeScript `pg`, and Go `pgx/v5` are conformance-tested** against [conformance/vectors.json](conformance/vectors.json)) call the frozen `*_v1` SQL functions directly — **zero Python runtime dependency is required in production** ([docs/sql-contract.md](docs/sql-contract.md)).

When delegating to a sub-agent (opt-in `[delegation] enabled = true`), the caller generates a standard 256-bit `pgc1_` child token locally and sends only `sha256(child)` to `pgcage_api.delegate_v1`: Postgres never sees the child secret, enforces monotonic attenuation (including `args_sha256` exact-intent pinning and subtree `pool_caps` conservation) under the tenant row lock, and revokes whole subtrees atomically in one XID.

When binding an application journal table (opt-in `[tables.<key>.journal]`), mutual `DEFERRABLE INITIALLY DEFERRED MATCH FULL` foreign keys enforce commit-time tuple equality between `pgcage.projection_receipts` and your journal table (`23503` on orphan/mismatch or post-commit tamper), while `pgcage check` pins `convalidated`, `conenforced`, and zero non-superuser `SET` grants on `session_replication_role`.

---

## Why prompt guardrails and app middleware are not enough

| When this happens | Prompt guardrail | App middleware | `pgcage` (inside PostgreSQL) |
| --- | --- | --- | --- |
| The model is prompt-injected (e.g. poisoned support ticket) | It is the thing under attack | Holds only on routes that call it | Agent login holds zero table writes; exact-intent `delegate_v1` pins (`CAP_ARGS_PINNED`) refuse altered amounts/recipients |
| A script, background job, or MCP tool connects directly to Postgres | Not in the path | Not in the path | Same database login, same rules — enforced where the data lives |
| 24 agents in Python, TS, and Go (or 96-thread sub-agent trees) race the same cap | No shared state | Needs external distributed locks | Budget check, reservation, subtree conservation, and same-grant revocation serialize under one tenant row lock |
| A connection pooler hands a dirty backend to another client | No shared state | Session GUCs can bleed across tenants | `::pg_catalog.*` casts + transaction-local `synchronous_commit >= 'on'` + tested [pgbouncer.ini](examples/pgbouncer/pgbouncer.ini) |
| A projector writes a receipt without a matching journal posting (or tampers later) | Unaware | App bug or silent drift | Opt-in mutual deferred `MATCH FULL` FKs reject orphan/mismatched/tampered rows at `COMMIT` (`23503`) |
| A worker crashes after charging the provider | No recovery | Bespoke idempotency code | Lease reclaim (`recovery_only`), receipt-first projection, deterministic `provider_idem_key` |
| The primary dies and an async standby promotes | Unaware | Unaware | Mutating RPCs fail closed (`55000`) when an async standby is promoted (`TIMELINE_FAILOVER_FENCE`) until audited & rebound |

Row-level security answers *"which rows?"* It does not count rolling spend, conserve delegated subtree budgets, bind receipts to journal postings at commit, enforce four-eyes approval, or fail closed (`55000`) when an async standby is promoted.

---

## 60-second quickstart

```bash
uv sync --extra dev

# Commands 1 and 2 boot an ephemeral local PostgreSQL 16+ instance (set PGCAGE_PG_BIN if not on PATH)
# 1. Interactive dark web playground backed by live local Postgres (8 live attack & recovery labs)
uv run pgcage playground --port 8765

# 2. Verify any pgcage.toml across multiple seeds at every WAL commit + kill planted SQL bugs (8/8 on saas_support; 10/10 with [tables.<key>.journal])
uv run pgcage verify --preset saas_support --seeds 5 --self-test

# 3. X-ray any existing PostgreSQL database (read-only, zero installation) + Worst-Case Card
PGCAGE_TRY_DSN=postgres://... uv run pgcage try

# 4. Generate a zero-table starter spec (runs on any empty PG 16+ DB), emit split SQL, install, lock & check
uv run pgcage init --preset external_actions -o pgcage.toml
PGCAGE_ADMIN_DSN=... uv run pgcage plan --spec pgcage.toml --out-dir ./pgcage_plan
PGCAGE_ADMIN_DSN=... uv run pgcage install --spec pgcage.toml --secrets-dir ./secrets --descriptor-out pgcage.descriptor.json
PGCAGE_AUDITOR_DSN=... uv run pgcage lock --spec pgcage.toml -o pgcage.lock.json
PGCAGE_AUDITOR_DSN=... uv run pgcage check --lock pgcage.lock.json --spec pgcage.toml
```

### Native drivers, Terraform IaC, PgBouncer & MCP

- **TypeScript (`pg`, strict `tsc`)**: [examples/ts-node/](examples/ts-node/)
- **Go (`pgx/v5`, `-race`)**: [examples/go-pgx/](examples/go-pgx/)
- **Shared wire-contract vectors (124 vectors; 123 in the `v07` profile)**: [conformance/vectors.json](conformance/vectors.json)
- **Tested PgBouncer 1.26 config**: [examples/pgbouncer/pgbouncer.ini](examples/pgbouncer/pgbouncer.ini)
- **Live-applied Terraform 1.9.8 IaC (`--external-roles`)**: [examples/terraform/main.tf](examples/terraform/main.tf)
- **Descriptor-driven MCP stdio server**: `pgcage mcp --descriptor pgcage.descriptor.json --token-file ./grant.token` (verifies `compiled_sha256` via `describe_v1`; fails closed on drift)

---

## Roles: seven logins, one reader per bound table

| Role (`<prefix>` configurable) | Kind | Can do | Cannot do |
| --- | --- | --- | --- |
| `<prefix>_exec` | `LOGIN` | `agent_api.get_v1`, `list_v1`, `describe_v1`, `action_status_v1`, `action_status_by_uid_v1`, `pgcage_api.submit_v1` (+ `delegate_v1`, `list_delegations_v1`, `revoke_subtree_v1` when `[delegation]` enabled) | read/write any table, approve, `SET ROLE`, cross tenants |
| `<prefix>_approver` | `LOGIN` | `list_pending_v1`, `list_holds_v1`, `list_reconcile_v1`, `decide_v1`, `release_hold_v1`, `get_reconcile_action_v1`, `resolve_reconcile_v1` | read raw ledger directly, violate four-eyes (including delegation ancestors), cross tenants (unless `approve_all:*` opted in) |
| `<prefix>_agent_issuer` | `LOGIN` | `mint_agent_grant_v1`, `revoke_agent_grant_v1` (`minted_by := session_user`) | mint/revoke approver grants, read `pgcage.grants` |
| `<prefix>_approver_issuer` | `LOGIN` | `mint_approver_grant_v1`, `revoke_approver_grant_v1` | mint/revoke agent grants, read `pgcage.grants` |
| `<prefix>_admin` | `LOGIN` | `set_tenant_limits_v1` (bounded by `override_max` when declared), `revoke_grant_v1` (audited in `pgcage.admin_events`) | read/edit `actions`, `grants`, or `action_events` directly |
| `<prefix>_auditor` | `LOGIN` | `pgcage lock`, `check`, `status`, `metrics`, `ci`, `audit`: non-sensitive metadata + counts-only invariants + `queue_metrics_v1` | read raw `grants`, `actions`, `action_events`, `admin_events`, or `projection_receipts` |
| `<prefix>_worker` | `LOGIN` | `claim_v1`, `extend_lease_v1`, `recheck_v1`, `finish_v1`, `fail_v1`, `expire_stale_v1` | read/write any app or ledger table directly |
| `<prefix>_r_<binding>` (`× N`) | `NOLOGIN` | column-level `SELECT` on **only** its single bound table's declared contract columns | touch any sibling bound table or any ledger table |
| `<prefix>_writer_fn`, `<prefix>_ops_fn`, `<prefix>_owner` | `NOLOGIN` | internal routine & ledger owners | log in; zero standing `SET` or `INHERIT` edges |
| Enrolled `[projectors.<role>]` | App role | `projection_tuple_v1`, `record_projection_v1` for enrolled bindings only | anything else in `pgcage.*` |

---

## Honest Trade-Offs & Boundaries

1. **Pilot for high-consequence actions, not default CRUD.** Use `pgcage` where an AI agent moves money, triggers external APIs, or mutates high-impact state requiring four-eyes approval and spend caps. For internal CRUD, app auth + Postgres RLS is simpler.
2. **7-login custody requires separate credential holders.** Placing all 7 DSNs in one `.env` file collapses separation of duties.
3. **Failover durability depends on synchronous replication.** `TIMELINE_FAILOVER_FENCE` (`55000`) stops mutating traffic on a promoted standby so lost async revocations cannot silently execute, but no database can resurrect WAL the dead primary never shipped — operators must audit lost revocations before running `pgcage rebind`. Configure `synchronous_standby_names` for failover-durable revocations and pauses (`pgcage check` emits `DURABILITY_POSTURE` WARN when empty). Read-only routines (`get_v1`/`list_v1`) are not timeline-fenced (bounded by the 900s agent grant TTL).
4. **Physical clones require explicit `disarm`.** Logical restores (`pg_dump`/`pg_restore`) trip `CLONE_OR_RESTORE_FENCE` automatically. Physical clones (`pg_basebackup`, RDS snapshots, Neon branches, PITR) preserve cluster/DB identity and require running `pgcage disarm --spec pgcage.toml --dsn ... --force-live --apply` before enabling traffic.
5. **PgBouncer & direct connections.** Application lanes AND `pgcage check` (single-transaction `coord_lock`) work cleanly through PgBouncer 1.26 in `pool_mode = transaction` with `server_reset_query = DISCARD ALL` and `server_reset_query_always = 1` ([examples/pgbouncer/pgbouncer.ini](examples/pgbouncer/pgbouncer.ini)). DDL operations (`pgcage install`, `migrate`, `disarm`, `rebind`, `try --rehearse`) require a direct session connection.
6. **Operational scope boundaries.** The migration witness (`policy_witness.py`) is strictly advisory for fresh-admission guards and never overrides `pgcage migrate`'s fail-closed loosening gate; live `pgcage migrate` supports `[delegation]` enrollment (`false -> true`) and evolution (`true -> true`), `override_max` tightening (with opt-in `--clamp-overrides`), and live `[tables.<key>.journal]` enrollment (`None -> journal` once orphan counts are zero; one journaled binding per spec, `COLLATE "C"`/`"POSIX"` text columns and integer amounts, receipt-first concurrent protocol; DDL tampering by the journal owner is detected by `pgcage check`, not prevented from the owner itself — keep the journal owner distinct from the projector role and schema owner).
7. **Tested environment.** All runtime, failover (`fsync = on`), WAL oracle, delegation, bijection, PgBouncer 1.26, Terraform 1.9.8, and upstream OSS schema proofs were run locally on PostgreSQL 18.7 (Linux x86_64). Hosted cloud Postgres control planes share the same PG 16+/17+ primitives (`--external-roles --owner-mode external --role-creator`), but have not been live-tested against hosted cloud accounts in this repo. Mode A partitioned bound tables (`relkind = 'p'`) are intentionally rejected fail-closed (Mode B supports partitioned root tables via `allow_partitioned = true`).
8. **Mode B table enrollment scope.** Statement-level transition-table capture triggers (`REFERENCING OLD/NEW TABLE`) are fast on normal OLTP app writes, but PostgreSQL still buffers transition rows for large bulk writes on enrolled tables even from non-phantom roles. Enroll operational tables that AI agents need to touch (`customers`, `orders`, `credits`, `entitlements`), not multi-million-row bulk ETL or analytics firehose tables. Mode B requires PostgreSQL 17+.

---

## Documentation & Verification Artifacts

- **Interactive Recorded Evidence Showcase:** [showcase/index.html](showcase/index.html) · [showcase/evidence.json](showcase/evidence.json)
- **Live v0.7.0 Verification Report:** [docs/v07_verification_report.md](docs/v07_verification_report.md)
- **Architecture & Diagrams:** [ARCHITECTURE.md](ARCHITECTURE.md)
- **Security Policy & Threat Model:** [SECURITY.md](SECURITY.md)
- **Frozen SQL Wire Contract (`*_v1`):** [docs/sql-contract.md](docs/sql-contract.md)
- **Upstream OSS Audit Corpus:** [docs/oss_audit_report.md](docs/oss_audit_report.md)
- **Portable CI (`pgcage ci` & `action.yml`):** works on GitHub Actions, Forgejo Actions, and Woodpecker (`0` PASS, `1` FAIL, `2` INCOMPLETE)
- **License:** Apache-2.0

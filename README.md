# `pgcage` — Transactional Speculative Execution & Custody for Postgres

**Postgres-native speculative execution and deterministic policy enforcement for AI agents and production operations — compiled into plain SQL with zero extensions, zero proxy, and zero database migration.**

Read-only database agents are solved. Write agents on stateful production databases are stuck because **verifying a write requires executing it against live joins, constraints, and balances — and executing mutates state.** `pgcage` solves this inside vanilla PostgreSQL across two unified layers on one custody architecture:

1. **The Uncommittable Layer (`pgcage phantom`, PostgreSQL 17+):** Run real `INSERT`/`UPDATE`/`DELETE`/`MERGE` statements against live data inside zero-lock speculative drafts (`phantom_draft`). PostgreSQL itself structurally refuses raw `COMMIT` (`SQLSTATE 25P99`), captures the DB-evaluated, PII-masked Before/After diff + numeric totals, and executes or reverses changes with drift-safe atomic Apply & Undo.
2. **The Enterprise Governance Core (`pgcage.toml`, PostgreSQL 16+):** Graduate trusted workflows from human-approved drafts to deterministic, DB-enforced autonomy — rolling spend caps, threshold auto-approvals, attenuated sub-agent delegation trees, commit-time receipt-to-journal bijection, four-eyes approvals, async-failover fencing (`TIMELINE_FAILOVER_FENCE`), and 7-role split custody.

---

## Architecture: Day 1 Speculative Drafts → Day 2+ Deterministic Autonomy

| Pillar | What it enforces inside PostgreSQL | Primary entrypoints |
| --- | --- | --- |
| **1. Uncommittable Layer** (`PG 17+`) | Real SQL runs against live state in `<100 ms` zero-lock drafts; raw `COMMIT` aborts at the kernel boundary (`SQLSTATE 25P99`, `0` rows persisted); reviewers approve DB-evaluated, PII-masked Before/After diffs + totals; optimistic drift-checked atomic Apply & Undo. | `pgcage phantom up`, `mcp`, `ui`, `worker`, `run`, `repl`, `race`, `verify`, `down`, `approve`, `undo` |
| **2. Enterprise Governance Core** (`PG 16+`) | Closed-grammar `pgcage.toml` compiled into `SECURITY DEFINER` routines + `10 + N` least-privilege roles: rolling spend caps, threshold auto-approvals, four-eyes, attenuated delegation trees (`delegate_v1`), commit-time receipt ⇔ journal bijection (`23503`), failover timeline fence (`55000`), and read-only blast-radius X-ray (`xid_assigned = false`). | `pgcage try`, `audit`, `plan`, `install`, `migrate`, `lock`, `check`, `verify`, `ci`, `disarm`, `rebind`, `mcp` |

### Why enforce inside PostgreSQL instead of a proxy or DB branch?

| Approach | Structural limitation | `pgcage` |
| --- | --- | --- |
| **SQL approval proxies & MCP gates** | Review raw SQL text before execution — neither agent nor reviewer sees what joins, triggers, or balances actually change; direct DB connections bypass the proxy. | Evaluates real SQL inside Postgres, returns the exact DB-computed Before/After row diff + totals with PII masked, enforces `25P99` at the database kernel, and provides drift-safe atomic Undo. |
| **Copy-on-write DB branching** | Built for DDL/migrations; live branches diverge immediately under production writes and cannot merge row mutations back into hot OLTP tables (and lock into one cloud). | Runs on standard PostgreSQL 17+ and applies/reverses exact row diffs against live production with optimistic drift detection. |
| **Hand-written dry-run APIs** | Requires bespoke preview, masking, approval, and rollback code per workflow. | Compiles directly onto selected operational tables via `pgcage phantom up` or `pgcage.toml`. |

---

## Pillar 1: The Uncommittable Layer (`pgcage phantom`)

### Quickstart on PostgreSQL 17+

```bash
uv sync

# Cloud-safe default: enrolls operational tables with PKs, auto-masks PII columns,
# splits agent (.pgcage/, 0700) and approver ($XDG_STATE_HOME/pgcage/, 0700) credentials,
# never writes your admin DSN to disk, wires Claude Code / MCP, and launches the Review UI
uv run pgcage phantom up --dsn "$DATABASE_URL" --claude

# Self-hosted Postgres: explicitly apply database-wide S4 PUBLIC utility hardening
uv run pgcage phantom up --dsn "$DATABASE_URL" --harden-s4 --yes --claude

# Clean teardown (add --uninstall --dsn "$DATABASE_URL" to drop cage roles & schemas)
uv run pgcage phantom down
```

### Operational workflows

- **AI agents (Claude Code, Cursor, MCP):** `pgcage phantom mcp` exposes `phantom_draft` (zero-lock execute → diff → rollback), `phantom_sql` (interactive uncommittable session), `phantom_preview`, `phantom_propose`, `phantom_undo`, and `phantom_race_compare` (evaluate candidate SQL plans in isolated uncommittable sessions). Even if an agent is prompt-injected or opens a raw `psql` connection with its credentials, PostgreSQL aborts `COMMIT` (`25P99`).
- **Human on-call hotfixes:** `pgcage phantom run` and `pgcage phantom repl` run ad-hoc `UPDATE`/`DELETE`/`MERGE` fixes against live production state and route the DB-evaluated Before/After diff to peer review with drift-safe Undo.
- **Production split custody:** Run `pgcage phantom mcp`, `pgcage phantom ui` (loopback/TLS-hardened Review UI with pairing, CSRF, and CSP), and `pgcage phantom worker` under separate OS users/pods using distinct PostgreSQL roles (`<prefix>_phantom_*`, `<prefix>_exec`, `<prefix>_approver`, `<prefix>_worker`).
- **Drift-safe Undo:** Reversing an applied change checks every affected row's post-apply state inside one transaction; if a concurrent production write touched any row in the meantime, PostgreSQL detects the drift and refuses to clobber newer data.
- **Built-in WAL verification:** `pgcage phantom verify --self-test` replays committed WAL records against an independent `PhantomOracle` and verifies 6/6 structural mutant kills (`P1`–`P6`).

---

## Pillar 2: Enterprise Governance Core (`pgcage.toml`)

When a workflow graduates beyond human review per draft, compile declarative policies directly into PostgreSQL 16+:

```bash
# Read-only blast-radius X-ray (xid_assigned = false; safe on prod, replicas, and poolers)
PGCAGE_TRY_DSN=postgres://... uv run pgcage try --agent-role app_agent

# Read-only security posture audit (A1-A4, transitive SET ROLE -> INHERIT closure)
PGCAGE_AUDITOR_DSN=postgres://... uv run pgcage audit --role app_agent --json-out audit.json

# Compile deterministic SQL -> install -> capture lockfile -> verify drift
uv run pgcage init --preset saas_support -o pgcage.toml
PGCAGE_ADMIN_DSN=... uv run pgcage plan --spec pgcage.toml --out-dir ./pgcage_plan
PGCAGE_ADMIN_DSN=... uv run pgcage install --spec pgcage.toml --secrets-dir ./secrets --descriptor-out pgcage.descriptor.json
PGCAGE_AUDITOR_DSN=... uv run pgcage lock --spec pgcage.toml -o pgcage.lock.json
PGCAGE_AUDITOR_DSN=... uv run pgcage check --lock pgcage.lock.json --spec pgcage.toml

# Multi-seed commit-order WAL oracle + planted SQL mutant self-test
uv run pgcage verify --preset saas_support --seeds 5 --self-test
```

### Key capabilities

- **Rolling spend caps & threshold approvals:** Execution-anchored budget pools (`[pools.<name>]`) with hard SQL `override_max` ceilings, per-action limits, and four-eyes approvals (`FOUR_EYES`, `P0403`).
- **Attenuated sub-agent delegation trees (`[delegation]`):** Client-generated child keys (`delegate_v1`, zero custom SQL crypto, `0` plaintext tokens in `pg_dump`), monotone caveat narrowing, exact-intent `args_sha256` pinning, and 1-XID atomic subtree revocation.
- **Commit-time receipt ⇔ journal bijection (`[tables.<key>.journal]`):** Mutual deferred `MATCH FULL` foreign keys enforce tuple equality between `pgcage.projection_receipts` and application journal rows at `COMMIT` (`23503`).
- **Failover & clone fencing:** Transaction-local `synchronous_commit >= 'on'` floor, automatic `TIMELINE_FAILOVER_FENCE` (`55000`) on async promotion, `CLONE_OR_RESTORE_FENCE`, and explicit `pgcage disarm` / `pgcage rebind` runbooks.
- **7-login split custody & polyglot wire contract:** Frozen `*_v1` SQL entrypoints tested across Python (`psycopg`), TypeScript (`pg`), Go (`pgx/v5`), PgBouncer 1.26 (`pool_mode = transaction`), Terraform (`--external-roles`), and portable CI (`pgcage ci`, `action.yml`, Forgejo/GitHub Actions).

---

## Honest Scope & Technical Boundaries

- **PostgreSQL versions:** **PostgreSQL 17+** for the Uncommittable Layer (`pgcage phantom`); **PostgreSQL 16+** for the Enterprise Governance Core (`pgcage.toml`). Runtime dependencies are strictly `psycopg[binary]` and `rich`.
- **Best fit:** Operational OLTP tables (`customers`, `orders`, `invoices`, `credits`, `entitlements`, `subscriptions`) where AI ops agents or engineers execute targeted state mutations.
- **Not built for:** Schema/DDL migrations (use Alembic/Prisma + DB branches) or multi-million-row bulk ETL firehose tables (capture triggers buffer transition rows on enrolled tables).
- **Zero cross-turn row locks:** `phantom_draft` executes, captures the diff, and rolls back in `<100 ms`; interactive `phantom_sql` enforces strict `lock_timeout` (`2s`) and `idle_in_transaction_session_timeout` (`15s`).
- **Verified environments:** Core engine, Quickstart, multi-seed WAL oracle (10/10 governance mutants + 6/6 phantom mutants), failover fencing, and polyglot PgBouncer 1.26 conformance suites run live on **PostgreSQL 18.7** (plus GitHub Actions CI on **PostgreSQL 17**). Cloud-safe mode uses standard SQL primitives (`CREATEROLE`, zero extensions) and has not yet been live-tested against hosted RDS, Neon, or Supabase control planes.

---

## Documentation & Reference Contracts

- **[Enterprise Governance & Verification Summary](docs/enterprise-governance.md)** — `pgcage.toml` walkthrough, 7-role custody matrix, TypeScript/Go/PgBouncer/Terraform examples
- **[Live Verification Report](docs/v07_verification_report.md)** — Recorded PG 18.7 LSNs, XIDs, WAL byte counts, and mutant kill witnesses
- **[Architecture](ARCHITECTURE.md)** — Compiler, Schema IR, role lattice, state machine, concurrency serialization, and source map
- **[Security Policy & Threat Model](SECURITY.md)** — Trust boundaries, 7-login custody, failover durability, clone disarm protocol, and non-goals
- **[Frozen SQL Wire Contract](docs/sql-contract.md)** — Exact `*_v1` signatures, SQLSTATEs, and conformance vectors ([conformance/vectors.json](conformance/vectors.json))
- **[Upstream OSS Audit Report](docs/oss_audit_report.md)** — Zero-edit audit & adoption benchmarks on real open-source schemas
- **License:** [Apache-2.0](LICENSE)

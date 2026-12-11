# `pgcage` — The Transactional Custody Kernel for AI Agents on PostgreSQL

**Speculative drafts on Day 1. Deterministic spend and authority custody on Day 2 — compiled straight into vanilla PostgreSQL with zero extensions, zero proxy, and zero database migration.**

Prompt guardrails are probabilistic. SQL-text proxies and MCP auth gateways are blind to live state and stateless under concurrency. Copy-on-write DB branches diverge the millisecond production takes a write and cannot merge row mutations back.

> **Empirical Study (Dec 2026):** We strictly replayed **15 famous open-source PostgreSQL startups** (322,405★, 718 tables — Langfuse, Cal.com, Papermark, Trigger.dev, Documenso, Hoppscotch, Umami, listmonk, and more) on PostgreSQL 18.7: **98.5% of real tables have zero RLS**, and a single 1-row `DELETE` silently cascades across **up to 84 of 99 tables**.
> **[Interactive 15-Startup Explorer & Live Unmodified Papermark Cascade Proof →](https://aritsyg.github.io/pgcage/)** · [Full Markdown Report](docs/ecosystem-blast-radius-report.md) · [12-Case Calibrated Fault-Injection Trial](bench/TRIAL_REPORT.md)

**`pgcage` enforces agent custody inside the PostgreSQL transaction boundary itself** — one open-source engine spanning the full autonomy ladder:

1. **Stage 1 — Observe & Bound (`pgcage try` / `audit`, Read-Only):** Zero-write catalog X-ray (`xid_assigned = false`, `<250 ms`) and `Worst-Case Card` exposing real blast radius, transitive `SET ROLE` escapes, `TRUNCATE` RLS bypasses, and `ON DELETE CASCADE` chains on any live Postgres role.
2. **Stage 2 — Speculative Execution (`pgcage phantom`, PG 17+):** Run real `INSERT`/`UPDATE`/`DELETE`/`MERGE` statements against live production state in `<100 ms` zero-lock drafts (`phantom_draft`). PostgreSQL itself structurally refuses raw `COMMIT` (`SQLSTATE 25P99`), returns the DB-evaluated, PII-masked Before/After diff + totals, and applies or reverses changes with optimistic drift-checked atomic Undo.
3. **Stage 3 — Autonomous Custody (`pgcage phantom promote` → `pgcage.toml`, PG 16+):** Graduate trusted workflows — both database mutations and external API side effects (`kind = "outbox"`) — from human-per-draft review to deterministic, DB-enforced autonomy: rolling spend caps, threshold auto-approvals, four-eyes, attenuated sub-agent delegation trees (`delegate_v1`), commit-time receipt ⇔ journal bijection (`23503`), failover fencing, and 7-login split custody.

---

## One Engine, Three Stages of Agent Autonomy

| Stage | Use Case | What PostgreSQL Enforces | Entrypoints |
| --- | --- | --- | --- |
| **1. Observe & Bound** | Day-1 security X-ray on any prod/replica DB | Pure `REPEATABLE READ READ ONLY` (`xid_assigned = false`): transitive role closure, RLS/TRUNCATE gaps, `SECURITY DEFINER` traps, `Worst-Case Card`. | `pgcage try`, `audit` |
| **2. Speculative Execution** | AI coding agents (Claude Code, Cursor, MCP) & break-glass on-call fixes | Zero-lock live dry-runs (`<100 ms`); kernel `COMMIT` refusal (`25P99`); DB-evaluated PII-masked Before/After diffs + totals; drift-safe atomic Apply & Undo. | `pgcage phantom up`, `mcp`, `ui`, `run`, `repl`, `approve`, `undo`, `verify`, `promote` |
| **3. Autonomous Custody** | High-frequency ops, billing/refunds, multi-agent & external outbox workflows | Closed-grammar `pgcage.toml` → `10 + N` least-privilege roles + ledger: rolling spend ceilings, threshold auto-approvals, attenuated delegation trees, 1-XID kill-switch, receipt ⇔ journal bijection (`23503`), failover fence (`55000`). | `pgcage init`, `plan`, `install`, `migrate`, `lock`, `check`, `verify`, `ci`, `mcp` |

### Why enforce custody inside PostgreSQL?

| Approach | Structural Limitation | `pgcage` (Database-Native Custody) |
| --- | --- | --- |
| **Prompt guardrails** | Probabilistic; a single prompt-injected row or support ticket bypasses instructions. | Deterministic kernel enforcement — even a compromised agent opening raw `psql` hits `25P99` / `42501` / `P0402`. |
| **SQL proxies & MCP auth gateways** | Review raw SQL text blind to live joins/triggers/balances; stateless gateways cannot serialize rolling spend caps across parallel sub-agents or enforce ledger bijection; direct DB connections bypass them. | Evaluates real queries against live state, masks PII inside Postgres, serializes rolling caps and delegation trees in ACID transactions, and proves receipt ⇔ journal bijection at `COMMIT`. |
| **Copy-on-write DB branching** | Built for disposable dev/DDL sandboxes; live branches diverge immediately under prod writes and cannot merge row mutations back with drift-safe Undo. | Runs on standard PostgreSQL with optimistic drift-checked Apply & Undo against live production tables. |
| **Bespoke dry-run & cap middleware** | Never built for the long tail of prod ops; breaks across multi-service callers and sub-agent trees. | Compiles directly into PostgreSQL via `pgcage phantom up` or declarative `pgcage.toml` — callable from Python, TypeScript, Go, PgBouncer, and MCP. |

---

## Stage 1 → Stage 2 → Stage 3 in Practice

### Stage 1: Read-only blast-radius X-ray (zero writes, zero installation)

```bash
uv sync

# Read-only catalog X-ray (xid_assigned = false; safe on prod, replicas, and poolers)
PGCAGE_TRY_DSN=postgres://... uv run pgcage try --agent-role app_agent

# Standalone security posture audit (A1-A4, transitive SET ROLE -> INHERIT closure)
PGCAGE_AUDITOR_DSN=postgres://... uv run pgcage audit --role app_agent --json-out audit.json
```

### Stage 2: Speculative execution on live Postgres 17+ (`pgcage phantom`)

```bash
# Cloud-safe default: enrolls operational tables with PKs, auto-masks PII columns,
# splits agent (.pgcage/, 0700) and approver ($XDG_STATE_HOME/pgcage/, 0700) credentials,
# never writes your admin DSN to disk, and launches the Review UI
uv run pgcage phantom up --dsn "$DATABASE_URL"

# Self-hosted Postgres: explicitly apply database-wide S4 PUBLIC utility hardening
uv run pgcage phantom up --dsn "$DATABASE_URL" --harden-s4 --yes

# Clean teardown (add --uninstall --dsn "$DATABASE_URL" to drop cage roles & schemas)
uv run pgcage phantom down
```

**Harness-agnostic — works with every agent stack (zero vendor lock-in):**
- **CLI / Bash (works in Claude Code, Codex CLI, OpenCode, Cursor, Devin, or human on-call — zero MCP config):** `uv run pgcage phantom run --propose --summary "Void duplicate Nov-14 invoices" --sql "UPDATE ..."` (auto-reads `.pgcage/`; or open `pgcage phantom repl` / raw `psql` — PostgreSQL still enforces `25P99`).
- **Standard MCP (optional, for IDE & MCP clients):** `pgcage phantom mcp --connection-file .pgcage/agent-conn.json --token-file .pgcage/agent.token` (exposes zero-lock `phantom_draft`, `phantom_sql`, `phantom_preview`, `phantom_propose`, `phantom_undo`; pass `--mcp-file .mcp.json` or `--mcp-file .cursor/mcp.json` to `phantom up` to write it automatically).
- **Direct PostgreSQL drivers (production backend agents — zero MCP):** Python (`psycopg`), TypeScript (`pg`), and Go (`pgx/v5`) services connect directly to Postgres through the exact same uncommittable roles and `*_v1` SQL entrypoints (including PgBouncer).
- **Production split custody:** Run `pgcage phantom mcp`, `pgcage phantom ui`, and `pgcage phantom worker` under separate OS users/pods using distinct PostgreSQL roles (`<prefix>_phantom_*`, `<prefix>_exec`, `<prefix>_approver`, `<prefix>_worker`).

### Stage 2 → Stage 3: Promote a proven draft into deterministic autonomy

```bash
# Graduate an approved phantom workflow into a validated Stage 3 pgcage.toml spec
uv run pgcage phantom promote --from-live --verb credit_duplicate_invoice --delegation -o pgcage.toml

# Compile deterministic SQL -> install -> capture lockfile -> verify drift
PGCAGE_ADMIN_DSN=... uv run pgcage plan --spec pgcage.toml --out-dir ./pgcage_plan
PGCAGE_ADMIN_DSN=... uv run pgcage install --spec pgcage.toml --secrets-dir ./secrets --descriptor-out pgcage.descriptor.json
PGCAGE_AUDITOR_DSN=... uv run pgcage lock --spec pgcage.toml -o pgcage.lock.json
PGCAGE_AUDITOR_DSN=... uv run pgcage check --lock pgcage.lock.json --spec pgcage.toml

# Multi-seed commit-order WAL oracle + planted SQL mutant self-test
uv run pgcage verify --preset saas_support --seeds 5 --self-test
```

- **Rolling spend caps & threshold approvals:** Execution-anchored budget pools (`[pools.<name>]`) with hard SQL `override_max` ceilings, per-action limits, and four-eyes approvals (`FOUR_EYES`, `P0403`).
- **Attenuated sub-agent delegation trees (`[delegation]`):** Client-generated child keys (`delegate_v1`, zero custom SQL crypto, `0` plaintext tokens in `pg_dump`), monotone caveat narrowing, exact-intent `args_sha256` pinning, and 1-XID atomic subtree revocation.
- **Cross-system outbox custody & receipt bijection (`kind = "outbox"`, `[tables.<key>.journal]`):** Govern both Postgres writes and external provider side effects (Stripe, billing, ERP, internal APIs) with deterministic `provider_idem_key` idempotency and commit-time mutual deferred `MATCH FULL` FK bijection (`23503`).
- **Failover & clone fencing:** Transaction-local `synchronous_commit >= 'on'` floor, automatic `TIMELINE_FAILOVER_FENCE` (`55000`) on async promotion, `CLONE_OR_RESTORE_FENCE`, and explicit `pgcage disarm` / `pgcage rebind` runbooks.
- **7-login split custody & polyglot wire contract:** Frozen `*_v1` SQL entrypoints tested across Python (`psycopg`), TypeScript (`pg`), Go (`pgx/v5`), PgBouncer 1.26 (`pool_mode = transaction`), Terraform (`--external-roles`), and portable CI (`pgcage ci`, `action.yml`).

---

## Honest Scope & Technical Boundaries

- **PostgreSQL versions:** **PostgreSQL 17+** for Stage 2 (`pgcage phantom`); **PostgreSQL 16+** for Stage 1 (`try`/`audit`) and Stage 3 (`pgcage.toml`). Runtime dependencies are strictly `psycopg[binary]` and `rich`.
- **Best fit:** Operational OLTP tables (`customers`, `orders`, `invoices`, `credits`, `entitlements`, `subscriptions`) and outbox-governed financial/operational side effects.
- **Not built for:** Schema/DDL migrations (use Alembic/Prisma + DB branches) or multi-million-row bulk ETL firehose tables (capture triggers buffer transition rows on enrolled tables).
- **Zero cross-turn row locks:** `phantom_draft` executes, captures the diff, and rolls back in `<100 ms`; interactive `phantom_sql` enforces strict `lock_timeout` (`2s`) and `idle_in_transaction_session_timeout` (`15s`).
- **Verified environments:** Core engine, Quickstart, promotion bridge, multi-seed WAL oracle (10/10 governance mutants + 6/6 phantom mutants), failover fencing, and polyglot PgBouncer 1.26 conformance suites run live on **PostgreSQL 18.7** (plus GitHub Actions CI on **PostgreSQL 17**). Cloud-safe mode uses standard SQL primitives (`CREATEROLE`, zero extensions) and has not yet been live-tested against hosted RDS, Neon, or Supabase control planes.

---

## Documentation & Reference Contracts

- **[Enterprise Governance & Verification Summary](docs/enterprise-governance.md)** — `pgcage.toml` walkthrough, 7-role custody matrix, TypeScript/Go/PgBouncer/Terraform examples
- **[Live Verification Report](docs/v07_verification_report.md)** — Recorded PG 18.7 LSNs, XIDs, WAL byte counts, and mutant kill witnesses
- **[Architecture](ARCHITECTURE.md)** — Compiler, Schema IR, role lattice, state machine, concurrency serialization, and source map
- **[Security Policy & Threat Model](SECURITY.md)** — Trust boundaries, 7-login custody, failover durability, clone disarm protocol, and non-goals
- **[Frozen SQL Wire Contract](docs/sql-contract.md)** — Exact `*_v1` signatures, SQLSTATEs, and conformance vectors ([conformance/vectors.json](conformance/vectors.json))
- **[Upstream OSS Audit Report](docs/oss_audit_report.md)** — Zero-edit audit & adoption benchmarks on real open-source schemas
- **License:** [Apache-2.0](LICENSE)

# `pgcage` — Transactional Speculative Execution & Custody for Postgres

**Let AI agents and engineers run real SQL writes against live PostgreSQL inside a kernel-locked draft, inspect the exact DB-evaluated Before/After diff + totals (with PII masked), and apply or undo atomically — without ever granting raw `COMMIT` rights.**

Read-only agents are solved. Write agents on stateful production databases are stuck because **verifying a real write requires executing it against live joins, constraints, and balances — and executing mutates reality.** `pgcage` solves this directly inside vanilla **PostgreSQL 17+** (**zero extensions, zero proxy, zero DB migration**).

---

### How it works

1. **Speculative execution against live state (zero cross-turn row locks):** An agent (Claude Code, Cursor, MCP) or engineer runs real `UPDATE`, `INSERT`, `DELETE`, or `MERGE` statements (`phantom_draft` executes against live data, verifies constraints, captures the diff, and rolls back in `<100ms`).
2. **PostgreSQL itself refuses raw `COMMIT`:** Even if an agent hallucinates, gets prompt-injected, or connects directly via raw `psql` bypassing your app/MCP layer, Postgres aborts finalization at the kernel boundary (`SQLSTATE 25P99`, **`0` rows persisted**).
3. **Never trust the agent's summary — review the DB-evaluated diff:** The Review UI renders the exact rows, numeric/dollar deltas, and masked PII (`g***@navy.mil`) computed by Postgres itself, then applies atomically on **Approve**.
4. **Drift-safe 1-Click Undo:** Tap **Undo Now** to invert every row atomically. If a concurrent production write modified any of those rows in the meantime, Postgres detects the drift and refuses to clobber newer data.
5. **Path from human approval to deterministic autonomy:** Once a workflow is trusted, graduate it on the exact same engine from human approval to **deterministic, DB-enforced policies** — rolling spend caps, threshold auto-approvals, attenuated sub-agent delegation trees, and failover fencing ([Enterprise Governance](docs/enterprise-governance.md)).

---

### Why `pgcage` instead of existing approaches?

| Existing approach | Structural limitation | What `pgcage` does instead |
| --- | --- | --- |
| **SQL approval proxies & MCP gates** (Bytebase, hoop.dev, StrongDM, Teleport, Supabase MCP) | Review **SQL text** before execution — neither the agent nor human sees what joins/triggers actually mutate; direct DB connections bypass the proxy. | Evaluates real SQL inside Postgres, returns the **exact Before/After row diff + totals**, enforces at the DB kernel, and provides **drift-safe Undo**. |
| **Copy-on-write DB branching** (Neon, Supabase branches) | Great for DDL/migrations; live branches diverge immediately and can't cleanly merge row mutations back into busy prod data (and lock you into one cloud). | Works on **any** PG 17+ database and applies/undoes exact row diffs against live production with optimistic drift detection. |
| **Hand-written dry-run APIs** | Forces teams to build custom preview, masking, and rollback endpoints for every workflow. | Compiles directly onto selected operational Postgres tables in one command. |

---

## Try it locally in 30 seconds

```bash
uv sync --extra dev
uv run pgcage phantom demo
```

Boots an ephemeral PostgreSQL cluster (`app.customers` with auto-masked emails + `app.orders`), pre-loads a live AI refund proposal (`Grace Hopper · Order #102 · +$49.00`), and opens the **Approve & 1-Click Undo** Review UI. Hit `Ctrl+C` and everything cleans up cleanly.

*(Requires local PostgreSQL 17+ binaries on `PATH` or `PGCAGE_PG_BIN`; PG 18+ for full 6-mutant Vault boot certification.)*

### Wire Claude Code (or any MCP agent) to your Postgres 17+ database

```bash
# Cloud-safe default (enrolls selected operational tables; leaves PUBLIC grants intact)
uv run pgcage phantom up --dsn "$DATABASE_URL" --claude

# Self-hosted Postgres: also harden database-wide PUBLIC utility functions
uv run pgcage phantom up --dsn "$DATABASE_URL" --harden-s4 --yes --claude

# Clean teardown (add --uninstall --dsn "$DATABASE_URL" to remove cage roles & schemas)
uv run pgcage phantom down
```

- **Human on-call hotfixes use the exact same safety net:** `pgcage phantom run` / `pgcage phantom repl` lets engineers test scary ad-hoc `UPDATE`/`DELETE` fixes against live data and route the exact Before/After diff for peer approval + 1-Click Undo.
- **Single-operator Quickstart → Enterprise Split Custody (zero rewrite):** Quickstart splits agent creds (`./.pgcage/`, `0700`) from approver creds (`$XDG_STATE_HOME/pgcage/`, `0700`) and never writes your admin DSN to disk. In production, run `pgcage phantom mcp`, `pgcage phantom ui`, and `pgcage phantom worker` under separate OS users/pods with 2-step undo approvals.

---

## Want to try breaking the lock with raw SQL?

We built an interactive **$1,000,000 Public-Heist Vault** (`vault/`) where you get real SQL write permissions and try to steal `$1` (plus a **Break Lock & Test Checker** button that sabotages an isolated copy of Postgres to prove the verifier catches it):

```bash
uv run python -m vault up
```

*(Excluded from the published Python wheel; runtime deps remain strictly `psycopg[binary]` and `rich`.)*

---

## Honest Scope & Boundaries

- **Best fit:** Operational OLTP tables (`customers`, `orders`, `credits`, `entitlements`, `subscriptions`) on **PostgreSQL 17+** where engineers or AI ops copilots run targeted data fixes.
- **Not built for:** Schema/DDL migrations (use Prisma/Alembic + DB branches) or multi-million-row bulk ETL firehose tables (capture triggers buffer transition rows on enrolled tables).
- **Zero cross-turn row locks:** `phantom_draft` executes, captures the diff, and rolls back in <100ms; interactive `phantom_sql` enforces strict `lock_timeout` (2s) and `idle_in_transaction_session_timeout` (15s).
- **Tested environment:** All core engine (`31/31`), quickstart (`7/7`), 6/6 structural mutant kills, and 500-bot soak tests run live on PostgreSQL 18.7 (plus CI on PG 17). Cloud-safe mode uses standard PG 17+ SQL primitives (`CREATEROLE`, zero extensions), and has not yet been live-tested against hosted RDS/Neon/Supabase control planes.

---

## Enterprise Governance & Deep Technical Docs

Need rolling **spend caps**, **delegated sub-agent budgets**, **commit-time journal bijection**, **async-failover fencing**, **PgBouncer 1.26**, **TypeScript/Go SDKs**, or **7-login split custody**?

- **[Enterprise Governance & Verification Proofs](docs/enterprise-governance.md)** (Mode A, live benchmarks, 7-role custody, TypeScript/Go/Terraform examples)
- **[Architecture & Diagrams](ARCHITECTURE.md)** · **[Security Policy & Threat Model](SECURITY.md)** · **[Frozen SQL Wire Contract](docs/sql-contract.md)**
- **Portable CI (`pgcage ci` & `action.yml`):** GitHub Actions, Forgejo Actions, Woodpecker (`0` PASS, `1` FAIL, `2` INCOMPLETE)
- **License:** Apache-2.0

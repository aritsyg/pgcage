# `pgcage` — Safe Production Data Changes for Engineers & AI Copilots

**Run real SQL writes in a Postgres-locked draft, review the exact masked Before/After row diff + totals, and tap Approve or 1-Click Undo — without ever granting raw commit rights.**

No custom Postgres extensions. No database migration. No proxy an agent or script can route around. Built on vanilla **PostgreSQL 17+** SQL.

---

### How it works in 10 seconds

1. **AI copilots or engineers write freely in a zero-lock draft:** Claude Code, Cursor, or an on-call engineer runs real `UPDATE`, `INSERT`, `DELETE`, or `MERGE` statements (`phantom_draft` executes, captures the diff, and releases all row locks in <100ms).
2. **PostgreSQL itself blocks raw `COMMIT`:** Even if an agent is prompt-injected or connects directly with raw `psql`, Postgres structurally aborts `COMMIT` (`SQLSTATE 25P99`) — **`0` real rows change**.
3. **Human reviews exact Before/After diffs & totals:** Instead of guessing what raw SQL might hit, the live auto-refreshing Review UI shows the **exact rows changed**, **dollar/numeric totals**, and **auto-masked PII** (e.g. `g***@navy.mil`) — then applies atomically on **Approve**.
4. **True 1-Click Undo (with drift protection):** Tap **Undo Now** to snap every row back atomically. If a real user edited any of those rows in the meantime, Postgres refuses to overwrite the newer change.

---

### Why `pgcage` instead of existing tools?

| Approach | What it does | Why `pgcage` is different |
| --- | --- | --- |
| **SQL approval proxies** (Bytebase, hoop.dev, StrongDM, Teleport, Supabase MCP) | Pause & review **raw SQL text** before running | Shows **evaluated Before/After row diffs + totals** from live Postgres data + **drift-safe 1-Click Undo**. Zero proxy to bypass. |
| **DB branching** (Neon / Supabase branches) | Copy-on-write clone for testing | Great for schema migrations; can't cleanly merge live row edits back into busy prod data, and locks you to one vendor. `pgcage` works on **any** PG 17+ DB. |
| **Read-only DB credentials** | Blocks all writes | Safe, so AI can only read — a human still has to manually write and run every fix. |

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

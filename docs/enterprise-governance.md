# Enterprise Governance & Advanced Capabilities (`pgcage` Mode A)

Beyond interactive `pgcage phantom` drafts (Before/After diffs + 1-click Undo), `pgcage` includes a full **declarative governance engine** (`pgcage.toml`) compiled into plain PostgreSQL 16+ SQL with zero extensions and zero custom SQL crypto (built-in `sha256()` only, no `pgcrypto`).

Use this tier when you need **rolling spend caps**, **attenuated sub-agent delegation trees**, **commit-time receipt-to-journal bijection**, **four-eyes approvals**, **async-failover fencing**, or **7-login split custody** enforced directly inside PostgreSQL.

---

## Live Verification Summary (PostgreSQL 18.7 & PgBouncer 1.26.0)

[![A revoked key comes back after async failover; pgcage refuses every write on the new timeline](../showcase/hero.svg)](../showcase/index.html)

*Recorded on PostgreSQL 18.7 (`fsync = on`) and PgBouncer 1.26.0. Open the self-contained [evidence page](../showcase/index.html) (works offline from `file://`; every dotted value opens its raw JSON receipt in [showcase/evidence.json](../showcase/evidence.json)).*

| What we measured live (PostgreSQL 18.7) | Result |
| --- | --- |
| **Leak Test (`pgcage try`) & `Worst-Case Card`** on 4 real unmodified OSS schemas (`supabase-starter`, `basejump`, `calcom` 102 tables, `documenso` 58 tables) | Read-only catalog X-ray in `91.8–226.8 ms` (`xid_assigned = false`); Cal.com `--rehearse`: 5 cage-attributable SQL probes executed & refused (`42501`) · 36 effective-privilege catalog checks · 3 baseline controls (`44 / 44` checks) in `497.1 ms`, rolled back to the byte-identical catalog SHA-256 (`31 / 31` tests, `43 / 43` integer boundary verbs incl. `int2`/`int4`/`int8` minimums with `0` `22003` errors) |
| **Hierarchical Delegation Trees (`[delegation]`, opt-in)** — client-generated child keys (`delegate_v1`), zero custom SQL crypto, closure table | Monotone attenuation + exact-intent `CAP_ARGS_PINNED` (with mandatory subject pin on table-bound verbs); `192` submits across two `96`-thread crash-injected oversubscribed waves = `0` breaches; `1`-XID atomic subtree guillotine; `pg_dump` = `0` plaintext tokens; `3 / 3` delegation mutants (`D1`–`D3`) killed (`6 / 6` tests) |
| **Commit-Time Receipt ⇔ Journal Bijection (`[tables.<key>.journal]`, opt-in)** + multi-seed WAL oracle (`--seeds 5`) | `7 / 7` orphan/mismatch refusals at `COMMIT` (`23503`); post-commit DML tamper refused (`23503`); `pg_dump -Fc`/`pg_restore` preserves validated+enforced FKs; `293` commits across 5 seeds (`0` violations) and **`10 / 10` planted SQL mutants killed** ([kill-matrix.svg](../showcase/kill-matrix.svg), `7 / 7` tests + `3 / 3` unified/race tests incl. `30 / 30` concurrent same-grant `submit`/`revoke` races serialized) |
| Async replication link severed (`primary_conninfo = ''`), primary killed (`pg_ctl -m immediate`) after a committed revoke, standby promoted | Revoke lost (`1,560` bytes of unshipped WAL). `pgcage` refused every write on timeline 2: `55000 TIMELINE_FAILOVER_FENCE`; `pgcage check` exited `1` (`TIMELINE_CHANGED`) |
| Same crash with synchronous standby, admin session set to `synchronous_commit = off` | `0` revocations lost, `0` pauses lost (transaction-local `synchronous_commit >= 'on'` inside every mutating RPC; `remote_apply` preserved) |
| Async rewind loses an admitted action row (`5,256` bytes lost); caller retries on timeline 2 | New `action_uid`, **identical** business-bound `provider_idem_key` (`pgcage_v1_<sha256>` covering `subject_key` + length-prefixed request fields) |
| Python (`psycopg`), compiled TypeScript (`pg`/`tsc --strict`), compiled Go (`pgx/v5 -race`) × Direct + PgBouncer 1.26 | `123 / 123` `v07`-profile wire-contract vectors passed in all 6 cells (`42 / 42` tests); 24-session 3-language race = `0` over-cap; `4 / 4` session-bleed probes verified |
| Zero-edit adoption on unmodified upstream OSS schemas (`PGCAGE_OSS_SCHEMAS_DIR`) | `0` upstream SQL files edited; warm `pgcage audit` in `34.8–73.1 ms` (`xid_assigned = false`); scoped host catalog SHA-256 unchanged across `3 / 3` adoption fixtures before install and after uninstall |

---

## Start in Three Steps

### 1. Measure blast radius & rehearse (read-only by default, installs nothing)

```bash
# Read-only catalog X-ray (xid_assigned = false, safe on prod/replicas/poolers) + Worst-Case Card
PGCAGE_TRY_DSN=postgres://... uv run pgcage try --agent-role app_agent

# Optional: fenced single-transaction rollback rehearsal (refuses poolers & concurrent DDL)
PGCAGE_TRY_DSN=postgres://... uv run pgcage try --rehearse --keep ./draft_cage

# Standalone read-only security posture audit (A1..A4, transitive SET ROLE -> INHERIT closure)
PGCAGE_AUDITOR_DSN=postgres://... uv run pgcage audit --role anon --role authenticated --json-out audit.json
```

### 2. Declare pools, caps, and approvals in `pgcage.toml`

Adapted from [src/pgcage/presets/saas_support.toml](../src/pgcage/presets/saas_support.toml):

```toml
[pools.money_out]
kind = "outbox"
unit = "cents"
window = "24h"
cap = 50000               # $500 / 24h across every agent for this tenant
count = 40
override_max = 100000     # hard SQL ceiling on set_tenant_limits_v1 (22023 above)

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

### 3. Plan, install, verify, and run from any Postgres driver

```bash
# Interactive dark web playground backed by live local Postgres (8 attack & recovery labs)
uv run pgcage playground --port 8765

# Verify any pgcage.toml across multiple seeds at every WAL commit + kill planted SQL bugs
uv run pgcage verify --preset saas_support --seeds 5 --self-test

# Zero-table starter spec -> split SQL -> install -> lock -> check
uv run pgcage init --preset external_actions -o pgcage.toml
PGCAGE_ADMIN_DSN=... uv run pgcage plan --spec pgcage.toml --out-dir ./pgcage_plan
PGCAGE_ADMIN_DSN=... uv run pgcage install --spec pgcage.toml --secrets-dir ./secrets --descriptor-out pgcage.descriptor.json
PGCAGE_AUDITOR_DSN=... uv run pgcage lock --spec pgcage.toml -o pgcage.lock.json
PGCAGE_AUDITOR_DSN=... uv run pgcage check --lock pgcage.lock.json --spec pgcage.toml
```

### Native Drivers, Terraform IaC, PgBouncer & MCP

- **TypeScript (`pg`, strict `tsc`)**: [examples/ts-node/](../examples/ts-node/)
- **Go (`pgx/v5`, `-race`)**: [examples/go-pgx/](../examples/go-pgx/)
- **Shared wire-contract vectors**: [conformance/vectors.json](../conformance/vectors.json)
- **Tested PgBouncer 1.26 config**: [examples/pgbouncer/pgbouncer.ini](../examples/pgbouncer/pgbouncer.ini)
- **Live-applied Terraform 1.9.8 IaC (`--external-roles`)**: [examples/terraform/main.tf](../examples/terraform/main.tf)
- **Descriptor-driven MCP stdio server**: `pgcage mcp --descriptor pgcage.descriptor.json --token-file ./grant.token`

---

## Seven-Login Custody Model

| Role (`<prefix>` configurable) | Kind | Can do | Cannot do |
| --- | --- | --- | --- |
| `<prefix>_exec` | `LOGIN` | `agent_api.get_v1`, `list_v1`, `describe_v1`, `action_status_v1`, `pgcage_api.submit_v1` (+ `delegate_v1`, `revoke_subtree_v1`) | read/write any table, approve, `SET ROLE`, cross tenants |
| `<prefix>_approver` | `LOGIN` | `list_pending_v1`, `list_holds_v1`, `decide_v1`, `release_hold_v1`, `resolve_reconcile_v1` | read raw ledger directly, violate four-eyes, cross tenants |
| `<prefix>_agent_issuer` | `LOGIN` | `mint_agent_grant_v1`, `revoke_agent_grant_v1` | mint/revoke approver grants, read `pgcage.grants` |
| `<prefix>_approver_issuer` | `LOGIN` | `mint_approver_grant_v1`, `revoke_approver_grant_v1` | mint/revoke agent grants, read `pgcage.grants` |
| `<prefix>_admin` | `LOGIN` | `set_tenant_limits_v1`, `revoke_grant_v1` | read/edit `actions`, `grants`, or `action_events` directly |
| `<prefix>_auditor` | `LOGIN` | `pgcage lock`, `check`, `status`, `metrics`, `ci`, `audit` | read raw `grants`, `actions`, `action_events`, or receipts |
| `<prefix>_worker` | `LOGIN` | `claim_v1`, `extend_lease_v1`, `recheck_v1`, `finish_v1`, `fail_v1` | read/write any app or ledger table directly |
| `<prefix>_r_<binding>` (`× N`) | `NOLOGIN` | column-level `SELECT` on its single bound table's declared contract columns | touch any sibling table or ledger table |

---

## Trade-Offs & Deep Docs

- **7-login custody requires separate credential holders.** Placing all 7 DSNs in one `.env` file collapses separation of duties.
- **Failover durability depends on synchronous replication.** `TIMELINE_FAILOVER_FENCE` (`55000`) halts mutating writes on a promoted async standby until audited & rebound (`pgcage rebind`).
- **Physical clones require explicit `disarm`.** Logical restores trip `CLONE_OR_RESTORE_FENCE` automatically; physical clones require `pgcage disarm --spec pgcage.toml --dsn ... --force-live --apply`.
- **Deep References:** [Live v0.7.0 Verification Report](v07_verification_report.md) · [Architecture](../ARCHITECTURE.md) · [Security Policy](../SECURITY.md) · [Frozen SQL Contract](sql-contract.md) · [Upstream OSS Audit Report](oss_audit_report.md)

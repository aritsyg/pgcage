# `pgcage` Architecture

Applies to `pgcage` v0.7.0 on PostgreSQL 16 or newer. Role names below use the configurable prefix
written as `<prefix>` (default `pgcage`).

`pgcage` is a policy gate for actions that AI agents request against a PostgreSQL-backed system. A
declarative `pgcage.toml` is compiled into plain SQL: roles, ledger tables, and a small set of
`SECURITY DEFINER` routines. At runtime an agent holds one database login that can execute those
routines and nothing else. Reads return masked rows. Writes are recorded as requests in a ledger,
subject to budgets, approval, and holds, and are carried out later by a separate worker identity.

There is no server extension and no runtime service. Enforcement lives in PostgreSQL privileges,
constraints, and row locks. The Python package is a compiler, a migration planner, and a read-only
verifier; production callers use any PostgreSQL driver.

## Contents

1. [Compiler and Schema IR](#1-closed-grammar-compiler-and-schema-ir)
2. [Role lattice and custody boundary](#2-role-lattice-and-custody-boundary)
3. [Action and hold state machine](#3-action-and-hold-state-machine)
4. [Receipt-first projection and crash recovery](#4-receipt-first-projection-and-crash-recovery)
5. [Concurrency serialization](#5-concurrency-serialization)
6. [Verification and failover durability](#6-verification-and-failover-durability)
7. [Failover and clone protection](#7-failover-and-clone-protection)
8. [PgBouncer transaction pooling](#8-pgbouncer-transaction-pooling)
9. [v0.7.0 extensions: Leak Test, Delegation Trees, and Commit-Time Bijection](#9-v070-extensions-leak-test-delegation-trees-and-commit-time-bijection)
10. [Source map](#10-source-map)

## 1. Closed-grammar compiler and Schema IR

### Input

`pgcage.toml` (`spec = 1`) is parsed with the standard-library TOML parser into a validated
`CageSpec`. The grammar is closed:

- Unknown keys are errors, and `$` is forbidden in every string field.
- There is no field that accepts SQL. Row preconditions are a fixed operator set (`eq`, `ne`, `lt`,
  `lte`, `gt`, `gte`, `in`, `not_in`, `is_null`, `not_null`), column masks are a fixed set (`plain`,
  `email`, `last4`, `redact`, `year`), and verb arguments are typed (`int`, `text`, `enum`, `bool`,
  `uuid`, `format`).
- The spec declares bound tables (`[tables.<key>]`) with their readers, verbs (`[verbs.<name>]`),
  budget pools (`[pools.<name>]`), enrolled projector roles (`[projectors.<role>]`), and optional
  role limits (`[roles.limits]`).

A spec may bind zero tables. Verbs are then tableless (`subject_mode = "arg"` or `"none"`) and the
install has exactly ten roles.

### Compilation

`compile_spec` turns the spec plus read-only catalog facts about the bound tables (column types,
nullability, row security, enum labels) into a `CompiledCage`:

| Output | Content |
| --- | --- |
| `01_roles.sql`, `01_roles_contract.json` | The `10 + N` roles, their attributes, connection limits, and role-level settings. The JSON contract is what infrastructure-as-code consumes. |
| `02_owner_grants_<owner>.sql` | Per table owner: schema `USAGE`, column-level `SELECT` on the contract columns for that table's reader role, and a permissive `SELECT` policy when row security is enabled. |
| `03_schema.sql` | Preflight checks, three schemas (`pgcage`, `pgcage_api`, `agent_api`), ledger tables, indexes, invariant views, routines, and the exact ACLs. |
| `pgcage.descriptor.json` | Tool descriptor for the MCP server, bound to `compiled_sha256`. |

Properties the compiler enforces by construction:

- Every identifier is rendered through `psycopg.sql.Identifier` and every literal through
  `psycopg.sql.Literal`. Runtime routines contain no dynamic SQL.
- Every routine is created with `SET search_path = pg_catalog, pg_temp`, and every
  `SECURITY DEFINER` routine also with `SET lock_timeout = '2s'`.
- Public entrypoints are frozen as `*_v1` signatures that take and return `jsonb`. A spec migration
  changes routine bodies and policy rows, never signatures.
- Each public entrypoint checks `session_user` against the one login allowed to call it
  (`WRONG_PRINCIPAL`, `42501`). Every grant-authenticated call, and every issuer, admin, worker,
  and projector call, also requires `READ COMMITTED` (`ISOLATION`, `55000`).
- Installation runs in one transaction. The installer grants itself a transient
  `INHERIT FALSE, SET TRUE` membership on the internal roles, creates each object as its eventual
  owner with `SET LOCAL ROLE`, and revokes those memberships before commit.

### Schema IR

`schema_ir.py` is the single definition of everything that is not spec-dependent: the ten action
states, the sixteen legal transitions, the ledger indexes, the expected constraint names, and
the two invariant views. The installer, the migration planner, and the verifier all consume it, so
they cannot disagree about the ledger shape.

Two digests bind a deployment to its source:

- `spec_sha256` is the hash of the canonical spec.
- `compiled_sha256` covers the contract format version, the engine schema version, `spec_sha256`,
  the Schema IR digest, and the metadata of every routine (owner, security mode, volatility,
  configuration, body hash, `EXECUTE` grantees). It excludes the package version, so a patch
  release that emits identical SQL does not invalidate existing locks.

Both are stored in `pgcage.spec_revisions` at install and on every migration. Agents can read them
through `agent_api.describe_v1`, which returns digests and scopes only.

### Forward-only lifecycle

`pgcage migrate` diffs the spec recorded in a lock against a new spec and classifies each change as
`ADDITIVE`, `TIGHTENING`, `LOOSENING`, or `REFUSED`. Loosening requires `--allow-loosening` and a
reason. Removed verbs, pools, and readers are retired by revision number; ledger rows are never
deleted. Migrations take `LOCK TABLE ONLY pgcage.coord_lock IN ACCESS EXCLUSIVE MODE NOWAIT` in a
bounded, non-queuing retry loop and fail with `55P03` rather than stall live traffic. Live
migrations also support `[delegation]` enrollment (`false -> true`) and evolution (`true -> true`),
live `[tables.<key>.journal]` enrollment (`None -> journal`), and `override_max` tightening
(refusing violating `tenant_limits` rows by default unless `--clamp-overrides` is passed).

## 2. Role lattice and custody boundary

A cage installs `10 + N` roles: seven logins, three internal roles, and one reader role per bound
table. All are `NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`.

```mermaid
flowchart TD
    subgraph LOGINS["7 runtime LOGIN roles - NOINHERIT - one secret scope each"]
        EXEC["exec<br/>AI agent"]
        APPR["approver<br/>approver and reconciler"]
        WORK["worker<br/>dispatch loop"]
        AISS["agent_issuer"]
        PISS["approver_issuer"]
        ADMN["admin"]
        AUDT["auditor<br/>read-only CI"]
    end

    subgraph API["Frozen v1 surface - EXECUTE is the only privilege a login holds"]
        RD["agent_api.get_v1, list_v1, describe_v1"]
        SUB["pgcage_api.submit_v1"]
        OPS["pgcage_api lifecycle routines<br/>mint, revoke, decide, release, reconcile,<br/>claim, finish, fail, expire, set_tenant_limits"]
        INV["invariant views and queue_metrics_v1"]
    end

    subgraph INTERNAL["3 + N internal NOLOGIN roles - NOINHERIT - no standing SET or INHERIT edge"]
        OWN["owner<br/>schemas, ledger tables, kernel helpers, views"]
        WFN["writer_fn<br/>admission only, no app-table privilege"]
        OFN["ops_fn<br/>lifecycle routines"]
        RA["r_a<br/>reader for table A only"]
        RB["r_b<br/>reader for table B only"]
    end

    LEDGER[("Ledger tables in schema pgcage")]
    TA[("Table A - owned by app role A")]
    TB[("Table B - owned by app role B")]
    HOSTILE["Code planted by owner A that PostgreSQL<br/>evaluates while table A is read"]
    INSTALLER["installer and role_creator"]

    EXEC --> RD
    EXEC --> SUB
    APPR --> OPS
    WORK --> OPS
    AISS --> OPS
    PISS --> OPS
    ADMN --> OPS
    AUDT --> INV

    RD -->|runs as| OWN
    SUB -->|runs as| WFN
    OPS -->|runs as| OFN
    INV -->|owned by| OWN

    OWN -->|reader routine for A| RA
    OWN -->|reader routine for B| RB
    WFN -->|bound-row lookup| RA
    OFN -->|precondition recheck| RA

    RA -->|column SELECT on contract columns| TA
    RB -->|column SELECT on contract columns| TB
    WFN -->|insert actions and events| LEDGER
    OFN -->|grants, transitions, receipts| LEDGER
    OWN -->|owns| LEDGER

    HOSTILE -.->|executes as r_a| RA
    RA -.-x|no privilege on table B| TB
    RA -.-x|no privilege on the ledger| LEDGER

    INSTALLER -.->|ADMIN TRUE, INHERIT FALSE, SET FALSE| INTERNAL
    INSTALLER -.->|ADMIN TRUE, INHERIT FALSE, SET FALSE| LOGINS
```

### Runtime logins

| Login | Callable surface |
| --- | --- |
| `<prefix>_exec` | `agent_api.get_v1`, `list_v1`, `describe_v1`, `action_status_v1`, `action_status_by_uid_v1`; `pgcage_api.submit_v1` |
| `<prefix>_approver` | `list_pending_v1`, `list_holds_v1`, `list_reconcile_v1`, `decide_v1`, `release_hold_v1`, `get_reconcile_action_v1`, `resolve_reconcile_v1` |
| `<prefix>_worker` | `claim_v1`, `extend_lease_v1`, `recheck_v1`, `finish_v1`, `fail_v1`, `expire_stale_v1` |
| `<prefix>_agent_issuer` | `mint_agent_grant_v1`, `revoke_agent_grant_v1` |
| `<prefix>_approver_issuer` | `mint_approver_grant_v1`, `revoke_approver_grant_v1` |
| `<prefix>_admin` | `set_tenant_limits_v1`, `revoke_grant_v1` |
| `<prefix>_auditor` | `SELECT` on policy and metadata tables and on the two invariant views; `pgcage.queue_metrics_v1` |

No login holds a privilege on any application table, and none can read `pgcage.grants`,
`pgcage.actions`, `pgcage.action_events`, `pgcage.admin_events`, or `pgcage.projection_receipts`
directly. An enrolled projector is an existing application role, not a cage role; it gains
`projection_tuple_v1` and `record_projection_v1` for its enrolled bindings.

Database login is the first factor. The agent, approver, and reconciler entrypoints additionally
require a grant token: 256 random bits, stored only as a SHA-256 digest, scoped to a tenant, an
actor, and a derived scope list such as `read:<reader>`, `verb:<verb>`, or `approve:<verb>`. Agent
grants live at most 900 seconds and approver grants at most 8 hours.

### Internal roles

| Role | Owns | Privileges |
| --- | --- | --- |
| `<prefix>_owner` | The three schemas, every ledger table, the kernel helpers, the invariant views, and the `get_v1` / `list_v1` / `describe_v1` dispatchers | Ledger ownership. No privilege on application tables. |
| `<prefix>_writer_fn` | `submit_v1` and one `pgcage._v_<verb>` helper per verb | `INSERT` on `actions` and `action_events`, `SELECT` on policy tables, the tenant fence. No privilege on application tables or on `pgcage.grants`. |
| `<prefix>_ops_fn` | Issuer, approver, admin, worker, and projector routines | Column-scoped ledger access, for example `UPDATE (revoked_at)` on `grants` and a fixed column list on `actions`. |
| `<prefix>_r_<binding>` | That binding's `_get_<reader>`, `_list_<reader>`, and `_row_<binding>` routines | Column-level `SELECT` on the declared contract columns of one table. No table-level `SELECT`, no other table, no ledger table. |

### Why the lattice has no traversable edges

PostgreSQL 16 split role membership into three independent options. `pgcage` uses them as follows:

- **`NOINHERIT` on every role and `INHERIT FALSE` on every membership.** No role acquires another
  role's privileges implicitly.
- **`SET FALSE` on every standing membership.** Nobody can `SET ROLE` into a cage role. The only
  `SET TRUE` edges are the transient ones the installer or a migration grants itself and revokes
  inside the same transaction.
- **`ADMIN TRUE` only for the installer, superusers, and an optional pinned role creator.** These
  principals can grant or drop the roles but cannot act as them.
- **No cage role is a member of any role.**

The only way from a login to a table is therefore a `SECURITY DEFINER` call, and each routine's
owner holds only what that routine needs. `pgcage install --external-roles` refuses to proceed if
any pre-provisioned role violates these rules, and `pgcage check` re-verifies them on every run
(`UNAUTHORIZED_ROLE_EDGE`, `UNEXPECTED_ROLE_ADMIN`, `CAGE_ROLE_OUTBOUND_MEMBERSHIP`,
`ROLE_ATTR_DRIFT`).

### Why a hostile table owner cannot read a sibling table

A table owner controls code that PostgreSQL evaluates when someone else reads the table. One
concrete case is an `IMMUTABLE` function in a partial-index predicate: the planner may evaluate it
at plan time, as the role running the query, before any check inside the calling routine executes.
Row-security policy expressions are another.

If one shared role read every bound table, code planted by the owner of table A would run with
`SELECT` on table B. `pgcage` gives each bound table its own reader role. Code planted on table A
executes as `<prefix>_r_a`, whose entire privilege set is column `SELECT` on table A's contract
columns, so an attempt to read table B or the ledger fails with `insufficient_privilege`. The
writer and ops roles never touch application tables at all; they obtain bound-row facts by calling
that binding's reader-owned `_row_<binding>` routine.

`pgcage check` verifies this isolation across every relation in the database and reports a
violation as `CROSS_BINDING_READER_LEAK`, `READER_TABLE_LEVEL_SELECT`, or
`CAGE_ROLE_APP_TABLE_ACCESS`.

The owner of table A remains trusted for table A itself: it can alter what the cage reads from its
own table. The isolation bounds the damage to that one binding, with one availability residual: code it
plants can fail-stop the session reading that binding (a 1 ms `transaction_timeout` fires before any
exit check can run) or leave session-only settings behind through `SET` plus `SET LOCAL`, never a data
or integrity escape: every cage routine pins the settings it depends on.

## 3. Action and hold state machine

Every request is a row in `pgcage.actions`. Its `status` references `pgcage.action_states`, and
every change goes through `pgcage._log_transition`, which raises `ILLEGAL_TRANSITION` (`P0409`)
unless the `(kind, from_status, to_status, actor_kind)` tuple exists in `pgcage.transitions`, and
appends a row to `pgcage.action_events`. There are two kinds: `outbox` verbs perform an external
effect, and `hold` verbs block other verbs on the same subject.

```mermaid
stateDiagram-v2
    direction LR

    [*] --> AWAITING_APPROVAL: submit_v1, approval required
    [*] --> APPROVED: submit_v1, auto-approved
    [*] --> ACTIVE: submit_v1, hold verb

    AWAITING_APPROVAL --> APPROVED: decide_v1 APPROVED
    AWAITING_APPROVAL --> DENIED: decide_v1 DENIED
    AWAITING_APPROVAL --> EXPIRED: expire_stale_v1, TTL passed
    AWAITING_APPROVAL --> FAILED: grant revoked or verb retired

    APPROVED --> CLAIMED: claim_v1
    APPROVED --> EXPIRED: expire_stale_v1, TTL passed
    APPROVED --> FAILED: grant revoked or precondition stale
    APPROVED --> RECONCILE_REQUIRED: stranded with uncertain dispatch or receipt

    CLAIMED --> EXECUTED: finish_v1
    CLAIMED --> APPROVED: fail_v1, retryable
    CLAIMED --> FAILED: fail_v1, permanent and definite
    CLAIMED --> RECONCILE_REQUIRED: fail_v1 uncertain, or expired lease swept

    RECONCILE_REQUIRED --> EXECUTED: resolve_reconcile_v1 EXECUTED
    RECONCILE_REQUIRED --> FAILED: resolve_reconcile_v1 FAILED

    ACTIVE --> RELEASED: release_hold_v1
    ACTIVE --> EXPIRED: hold TTL passed

    EXECUTED --> [*]
    DENIED --> [*]
    EXPIRED --> [*]
    FAILED --> [*]
    RELEASED --> [*]

    note right of FAILED
        Cancellation has no status of its own.
        Revoking a grant moves its unclaimed
        actions to FAILED with GRANT_REVOKED.
    end note
```

| Status | Kind | Reserves budget | Terminal |
| --- | --- | --- | --- |
| `AWAITING_APPROVAL` | outbox | yes | no |
| `APPROVED` | outbox | yes | no |
| `CLAIMED` | outbox | yes | no |
| `RECONCILE_REQUIRED` | outbox | yes | no |
| `EXECUTED` | outbox | counted inside the pool's rolling window | yes |
| `DENIED`, `FAILED` | outbox | no | yes |
| `EXPIRED` | outbox, hold | no | yes |
| `ACTIVE` | hold | yes | no |
| `RELEASED` | hold | no | yes |

Notes on specific edges:

- **Admission.** `[verbs.<name>.approval]` selects the initial status: `auto` admits as `APPROVED`,
  `human` as `AWAITING_APPROVAL`, and `threshold` as `APPROVED` up to `auto_max` and
  `AWAITING_APPROVAL` above it. Budget and per-grant caps are evaluated before the bound row is
  read, so a rejected request learns nothing about masked columns (under `[delegation]` the
  per-grant and subtree caps run first, then the row guards, then the tenant pool cap).
- **Four eyes.** `decide_v1` raises `FOUR_EYES` (`P0403`) when the approver's actor matches the
  requester or the requester's `on_behalf_of`. On approval it refuses actions whose grant was
  revoked and re-evaluates row preconditions and balance guards (`PRECONDITION_STALE`, `P0422`).
- **Cancellation.** There is no `CANCELLED` status. `revoke_agent_grant_v1` and `revoke_grant_v1`
  move every `AWAITING_APPROVAL` action, and every clean `APPROVED` action with no uncertain
  dispatch and no projection receipt, to `FAILED` with `error_message = 'GRANT_REVOKED'` in the
  revoking transaction.
- **Uncertainty is sticky.** A reclaimed lease, an uncertain failure, or a committed projection
  receipt sets `dispatch_uncertain` or routes the action to `RECONCILE_REQUIRED`. Such an action can
  no longer reach `FAILED` or `EXPIRED` automatically. It ends either in `EXECUTED` through
  `finish_v1` with a matching receipt, or through `resolve_reconcile_v1`, a generation-fenced human
  decision under a `reconcile:<verb>` grant.
- **Holds.** A partial unique index allows one `ACTIVE` hold per `(tenant, verb, subject)`. While a
  hold is live, verbs listed in `pgcage.verb_blocks` are refused at admission
  (`SUBJECT_ON_HOLD`, `P0423`) and skipped by `claim_v1`.

Two counts-only views, `pgcage.v_ledger_invariants` and `pgcage.v_grant_invariants`, check the
ledger against these rules. Examples are event chains with gaps, status that disagrees with the
last event, illegal transitions, four-eyes violations, and executed actions without evidence.

## 4. Receipt-first projection and crash recovery

The dangerous interval for an external action lies between the provider accepting a call and the
database learning about it. `pgcage` closes it with three mechanisms: a generation-fenced lease, a
deterministic idempotency key, and a projection receipt committed in the same transaction as the
application's own bookkeeping.

```mermaid
sequenceDiagram
    autonumber
    actor Agent
    actor Approver
    participant PG as PostgreSQL ledger
    participant Worker
    participant Provider as External provider
    participant Projector as Projector role

    Agent->>PG: submit_v1(token, verb, operation_id, request)
    PG-->>Agent: AWAITING_APPROVAL, or APPROVED, or REPLAY
    Approver->>PG: list_pending_v1(token)
    PG-->>Approver: pending items with display_digest
    Approver->>PG: decide_v1(token, action_uid, APPROVED, reason, display_digest)

    Worker->>PG: claim_v1(verb, lease_seconds)
    PG-->>Worker: action_uid, claim_generation 1, provider_idem_key pgcage_v1_#lt;sha256#gt;, recovery_only false
    Worker->>PG: recheck_v1(action_uid, 1)
    Worker->>Provider: provider call with Idempotency-Key set to provider_idem_key
    Provider-->>Worker: provider_ref

    rect rgba(128, 128, 128, 0.15)
        Note over Projector,PG: One application transaction
        Projector->>PG: projection_tuple_v1(action_uid)
        Projector->>PG: record_projection_v1(action_uid, 1, provider_ref)
        PG-->>Projector: RECORDED, or REPLAY which means skip the application DML
        Projector->>PG: application DML, then COMMIT
    end

    Worker->>PG: finish_v1(action_uid, 1, provider_ref)
    PG-->>Worker: true, status EXECUTED

    Note over Worker,PG: Crash recovery. The worker died after the provider call and the lease expired.
    Worker->>PG: claim_v1(verb, lease_seconds)
    PG-->>Worker: same provider_idem_key, claim_generation 2, recovery_only true, has_projection_receipt, projection_provider_ref
    alt has_projection_receipt is true
        Worker->>PG: finish_v1(action_uid, 2, projection_provider_ref)
        PG-->>Worker: true, status EXECUTED
    else no receipt
        Worker->>PG: fail_v1(action_uid, 2, reason, true, true)
        PG-->>Worker: RECONCILE_REQUIRED
        Approver->>PG: resolve_reconcile_v1(token, action_uid, 2, outcome, provider_ref, evidence)
    end
```

### Claim and generation fencing

`claim_v1` selects candidates with `FOR UPDATE SKIP LOCKED`, increments `claim_generation`, and sets
`claimed_until`. `extend_lease_v1` and `recheck_v1` require a live lease and the exact generation.
`finish_v1` and `fail_v1` are fenced on `(action_uid, claim_generation)` only, not on lease
expiry. A provider call that returns after the lease expired can therefore still finalize if nobody
has reclaimed the row. A reclaimed row has a higher generation and the late caller gets `false`.

Before handing out a fresh claim, `claim_v1` verifies that the originating grant is not revoked and
re-evaluates row preconditions. Stale rows move to `FAILED` instead of being dispatched.

### Deterministic `provider_idem_key`

On first claim the routine derives:

```text
provider_idem_key = 'pgcage_v1_' || hex(sha256(
    lp(installation_id) || '|' || lp(tenant_id) || '|' || lp(verb) || '|'
    || lp(operation_id) || '|' || lp(COALESCE(subject_key, '')) || '|' || hex(args_sha256)))
-- where lp(s) = length(s)::text || ':' || s
```

The key is bound to the business request including its canonical `subject_key`, not to the ledger
row. It is stored on the action and returned unchanged on every later claim (and existing stored
keys on upgraded v0.5 rows are preserved verbatim). If the action row itself is lost, for example
to an asynchronous failover that rewinds past the admission, resubmitting the same `operation_id`,
subject, and arguments produces a new row that derives the same key, while targeting a different
subject row derives a distinct key. `installation_id` scopes keys to one installation; `pgcage
disarm` rotates it so a clone can never collide with production.

### Recovery-only claims

A claim carries `recovery_only = true` when the row was reclaimed after a lost lease or was already
marked `dispatch_uncertain`. The worker contract is strict: never call the provider on a
recovery-only claim. If a projection receipt exists, complete with `finish_v1` and the recorded
`projection_provider_ref`. Otherwise call `fail_v1(..., true, true)`, which routes the action to
`RECONCILE_REQUIRED` for a human decision.

### Receipt first

For verbs with `requires_projection = true`, the subject's balance headroom stays reserved until an
enrolled projector role records a receipt. The projector calls `record_projection_v1` before its
own DML, in the same transaction:

- `RECORDED` means this transaction owns the receipt, and the application DML follows. If anything
  fails, the receipt and the DML roll back together.
- `REPLAY` means an earlier transaction already committed both. The caller skips its DML.

`record_projection_v1` takes the tenant fence and the action row lock before inserting into
`pgcage.projection_receipts`, whose primary key is `action_uid`, so concurrent projectors serialize
and exactly one records. Once a receipt is committed:

- `finish_v1` and `resolve_reconcile_v1(... 'EXECUTED' ...)` require a provider reference equal to
  the receipt's (`PROJECTION_CONFLICT`, `P0409`).
- `resolve_reconcile_v1(... 'FAILED' ...)` is refused (`PROJECTION_RECEIPT_EXISTS`, `P0409`).
- `fail_v1` routes to `RECONCILE_REQUIRED`, never to `FAILED`.

By default, the receipt attests to the enrolled role's application DML. A fresh install can opt
one binding into a stronger contract with `[tables.<binding>.journal]`. Declare the journal's
`schema`, `table`, and `owner`. The six evidence columns default to `action_uid`, `tenant_id`,
`subject_key`, `amount`, `claim_generation`, and `provider_ref`, in that order. Use the optional
`action_uid_col`, `tenant_col`, `subject_key_col`, `amount_col`, `claim_generation_col`, and
`provider_ref_col` fields to map existing column names.

The journal must start empty and be a permanent ordinary table. Declare each evidence column
`NOT NULL`, with `uuid` for the action UID, `integer` for the claim generation, and an integer type
for the amount. Use `text COLLATE "C"` or `text COLLATE "POSIX"` for the three text fields. The
installer needs to act as the journal owner and temporarily grant schema usage to the cage owner.
The lasting cross-owner grants are column-scoped `REFERENCES` on the evidence keys.

PostgreSQL checks both directions at commit through deferred `MATCH FULL` foreign keys. The receipt
and its exact journal tuple can be inserted in either order. Other bindings still use the default
receipt protocol. The receipt copies the action evidence under the action lock and uses the action's
provider reference when present. A receipt-first call supplies the reference through the existing
API. `pgcage lock` and `pgcage check` attest both constraints, their supporting keys, and the absence
of `SET` privilege on `session_replication_role` for the cage roles, projectors, and journal owner.
Uninstall removes the constraints while preserving journal rows.

## 5. Concurrency serialization

Three lock layers order concurrent work. All runtime transactions run at `READ COMMITTED`, so each
statement after a lock wait sees the committed state it waited for.

### Coordination lock (`pgcage.coord_lock`) and cutover epoch fence

Every `pgcage_api` and `agent_api` entrypoint takes `LOCK TABLE ONLY pgcage.coord_lock IN ACCESS SHARE MODE`
(a private zero-column, zero-row relation owned by `<prefix>_owner`, with `SELECT` granted only to
internal routine owners and `<prefix>_auditor`) and immediately verifies that the head row of
`pgcage.spec_revisions` matches its compiled `(spec_sha256, engine_version)` (raising `40001`
`SPEC_REVISION_CHANGED` on stale plans). Migrations, `uninstall`, `disarm`, and `rebind` take
`ACCESS EXCLUSIVE MODE NOWAIT` in a bounded retry loop. Runtime calls never block one another on it;
they wait only for a schema or policy change, so no request executes against a half-migrated cage.

### Tenant fence: `pgcage.tenant_controls`

`pgcage.tenant_controls` holds one row per tenant with no payload. It exists to be locked. Budgets
are sums over `pgcage.actions`, and a sum cannot be protected by locking the rows that already
exist: two concurrent admissions would each read the same total and both fit under the cap. Locks
keyed on `(tenant, pool)` are not enough either, because two verbs in different pools may debit one
shared balance. A single fence row per tenant serializes every decision that can change that
tenant's reserved totals.

| Row lock on the fence | Taken by |
| --- | --- |
| `FOR NO KEY UPDATE` | `submit_v1` for outbox verbs, `delegate_v1`, `record_projection_v1`; `revoke_subtree_v1` only through the bounded revocation path (at most 250 ms, then `SKIP LOCKED`) |
| `FOR UPDATE` | `submit_v1` for hold verbs, `set_tenant_limits_v1` |
| `FOR KEY SHARE SKIP LOCKED` | `claim_v1` |

`FOR KEY SHARE` conflicts only with `FOR UPDATE`. Claims therefore run concurrently with ordinary
admissions, but a claim cannot pass a hold placement or cap change that is in flight: it skips the
locked tenant, and re-reads the pause and hold state of any tenant it does lock before taking the row.
Decisions, completions, failures, hold releases and reconciliations (`decide_v1`, `finish_v1`,
`fail_v1`, `release_hold_v1`, `resolve_reconcile_v1`) never take the fence: they only keep or release a
reservation (an admission that reads the older state over-counts, never under-counts: the pool sum is
one statement) and serialize on the `actions(id)` row lock alone, which orders them against claims,
receipts and revocation; so a parked outbox admission or hold placement cannot hold them off (W7, W12).

`submit_v1` resolves idempotent replay on `(tenant_id, operation_id)` before the fence (a replay
never holds it), then again after the fence wait and the re-check that the grant is still active.
A replay with a different verb, arguments, subject, or actor raises `CONFLICT` (`P0409`).

### Action row locks

A routine that takes both locks takes the fence first and the action row second, so the two never
deadlock against each other. `claim_v1` and `expire_stale_v1` use `SKIP LOCKED`, so workers and
sweepers never queue behind each other. `claim_v1` scans candidates in keyset pages, so rows it skips for one tenant do
not starve another.

## 6. Verification and failover durability

Two independent mechanisms keep a deployment honest. `pgcage check` attests that the live database
still equals what the compiler produces for the locked spec. Its attestation transaction is
read-only and lock-pinned and commits nothing: on a primary it consumes exactly one transaction ID, rolled back (the
`TEMP` view that canonicalizes view definitions); on a standby it consumes none. The environment fence runs inside every
mutating routine and refuses to operate in a database that is not the one the cage was installed
into.

```mermaid
flowchart LR
    subgraph CHECK["pgcage check - auditor login - single REPEATABLE READ transaction"]
        direction LR
        C1["Recompile the spec<br/>lock == compile(spec)"]
        C2["BEGIN ISOLATION LEVEL<br/>REPEATABLE READ"]
        C3["LOCK TABLE ONLY coord_lock<br/>and both invariant views<br/>IN ACCESS SHARE MODE"]
        C4["Primary only: canonical view<br/>parity via TEMP views,<br/>then SET TRANSACTION READ ONLY"]
        C5["Recovery and replay gates<br/>pg_is_in_recovery start/end,<br/>MIGRATION_LOCK_TIMEOUT,<br/>STANDBY_REPLAY_CONFLICT"]
        C6["Catalog attestation<br/>routines, pg_proc metadata, RI triggers,<br/>ACLs, default ACLs, GUC/param ACLs,<br/>collations, journal &amp; override_max"]
        C7["Evaluate invariant views<br/>in the same snapshot"]
        C8["Exit 0 PASS<br/>Exit 1 FAIL<br/>Exit 2 INCOMPLETE"]
        C1 --> C2 --> C3 --> C4 --> C5 --> C6 --> C7 --> C8
    end

    subgraph FENCE["Every mutating v1 routine - pgcage._check_env_fence()"]
        direction LR
        F1["Compare install_meta with the live server<br/>cluster_system_id, database_oid, database_name"]
        F2["Compare install_meta.timeline_id<br/>with the live WAL timeline"]
        F3["Verify session_replication_role = origin<br/>and set synchronous_commit = on locally"]
        F4["Routine body runs"]
        F5["COMMIT waits for synchronous standbys<br/>when synchronous_standby_names is set"]
        X1["CLONE_OR_RESTORE_FENCE<br/>SQLSTATE 55000"]
        X2["TIMELINE_FAILOVER_FENCE<br/>SQLSTATE 55000"]
        F1 -->|match| F2
        F2 -->|match| F3
        F3 --> F4 --> F5
        F1 -->|mismatch| X1
        F2 -->|mismatch| X2
    end

    C5 -.->|STANDBY_REPLAY_PAUSED / STANDBY_PROMOTED_DURING_CHECK / MIGRATION_LOCK_TIMEOUT| C8
    C6 -.->|any FAIL skips the invariants| C8
```

### `pgcage check`

The lock file, `pgcage.lock/v7`, records the canonical spec, the compiled contract, and environment
facts such as role settings, connection limits, `ADMIN` holders, and the install identity. A check
runs inside **one single `REPEATABLE READ` transaction** (natively compatible with both direct
connections and PgBouncer transaction pooling):

1. **Compiler anchor.** The spec is recompiled locally. The lock's `compiled_sha256`, routine
   digests, and full `pg_proc` metadata (`prokind`, `proretset`, `proargnames`, `proallargtypes`,
   `proargmodes`, `proleakproof`, `prosupport`) must equal the compiler's output, so an edited lock
   file cannot bless a drifted database.
2. **Single-transaction lock-pinned snapshot.** The verifier opens `BEGIN ISOLATION LEVEL REPEATABLE
   READ` with `search_path = ''` and `jit = off`, and its first statement acquires `LOCK TABLE ONLY
   pgcage.coord_lock, pgcage.v_grant_invariants, pgcage.v_ledger_invariants IN ACCESS SHARE MODE`
   (which also locks every ledger table the views read). Because the snapshot starts after the locks
   are held, no concurrent DDL or migration can race between catalog attestation and invariant
   evaluation. If a migration holds `coord_lock` exclusively past `lock_timeout`, the result is
   `INCOMPLETE` (`MIGRATION_LOCK_TIMEOUT`, exit code `2`) reporting lock holders.
3. **Canonical view parity and read-only enforcement.** On a primary, the verifier deparses canonical
   `TEMP` views through the same server's `pg_get_viewdef`, drops them, and executes `SET TRANSACTION
   READ ONLY` before catalog attestation. On a hot standby (where temp views cannot be created), the
   step is skipped with `READ_REPLICA_EXACT_VIEW_PARITY_SKIPPED` (`WARN` when the lock carries a
   matching primary-verified `def_sha256`).
4. **Promotion and replay gates.** `pg_is_in_recovery()` is sampled at the start and end of the
   transaction (`STANDBY_PROMOTED_DURING_CHECK` if promoted mid-check). Recovery conflicts map to
   `STANDBY_REPLAY_CONFLICT`, paused replay maps to `STANDBY_REPLAY_PAUSED`, and an unreadable
   `pg_stat_wal_receiver.received_tli` maps to `STANDBY_TIMELINE_UNVERIFIABLE` — all `INCOMPLETE`
   (exit code `2`).
5. **Catalog and posture attestation.** Routines (owner, `SECURITY DEFINER`, `proconfig`, body, full
   `pg_proc` metadata, exact ACL), ledger columns/defaults/collations/constraints (including PG 18
   `NOT NULL NOT VALID`), internal FK RI triggers, indexes, table/column/schema/database ACLs,
   `PUBLIC` and `pg_default_acl` hygiene, `session_replication_role`/`row_security` (`pg_settings`,
   `pg_db_role_setting`, `pg_parameter_acl`), predefined broad roles (with optional
   `[environment].platform_admin_roles`), optional inert `[roles].auth_marker_roles`, per-binding
   reader isolation (including `agent_api` `USAGE`/`CREATE` revocation), bound and journal table
   contracts, live `override_max` vs `tenant_limits`, `spec_revisions` history integrity,
   publications, event triggers, and `install_meta` are compared against compiler output and the lock.
6. **Invariants.** Only if no `FAIL` finding exists, the two invariant views are evaluated inside
   the same snapshot. The verifier does not call any live `SECURITY DEFINER` routine, and rolls back
   cleanly on exit.

Exit codes are `0` for `PASS`, `1` when any `FAIL` finding exists, and `2` for `INCOMPLETE`. Warnings
do not change the exit code.

### Environment fence and commit durability

`pgcage._check_env_fence()` is called at the top of seventeen entrypoints, which are every mutating
routine plus `recheck_v1`: `submit_v1`, both mint routines, the three revoke routines,
`set_tenant_limits_v1`, `decide_v1`, `release_hold_v1`, `resolve_reconcile_v1`, `claim_v1`,
`extend_lease_v1`, `recheck_v1`, `finish_v1`, `fail_v1`, `expire_stale_v1`, and
`record_projection_v1` (nineteen with `[delegation]`: `delegate_v1` and `revoke_subtree_v1` too). It performs three steps.

1. It compares `install_meta.(cluster_system_id, database_oid, database_name)` with
   `pg_control_system()` and `pg_database`, and raises `CLONE_OR_RESTORE_FENCE` on a mismatch.
2. It compares `install_meta.timeline_id` with the live timeline and raises
   `TIMELINE_FAILOVER_FENCE` on a mismatch. On a primary the live timeline is decoded from
   `pg_walfile_name(pg_current_wal_lsn())`, which switches the moment a promotion completes. During
   recovery it is `pg_control_checkpoint().timeline_id`.
3. Unless `synchronous_commit` is already `'on'` or `'remote_apply'`, it calls
   `set_config('synchronous_commit', 'on', true)`. The setting is local to the calling transaction
   and overrides a session-level `SET synchronous_commit = off` or `local`, whether an application
   issued it or a pooled connection inherited it, without downgrading `remote_apply`.

Step 3 makes the commit of a revocation, a tenant pause, an approval, or a claim wait for the WAL
flush, and for the synchronous standbys when `synchronous_standby_names` is configured. It cannot
create synchronous replication where none exists. With an empty `synchronous_standby_names`, a
commit is durable on the primary only and an asynchronous failover can lose it. `pgcage check`
reports that posture on a primary as the warning `DURABILITY_POSTURE`.

Read-only entrypoints (`get_v1`, `list_v1`, `describe_v1`, the status and list routines, and
`projection_tuple_v1`) do not call the fence.

## 7. Failover and clone protection

`pgcage.install_meta` is a single-row table written at install. Four of its columns identify where
the cage lives, and a fifth identifies the installation.

| Column | Source | Changes when |
| --- | --- | --- |
| `cluster_system_id` | `pg_control_system().system_identifier` | A new cluster is initialized: `pg_upgrade`, a logical restore into another cluster |
| `database_oid` | `pg_database.oid` | The database is recreated or restored logically |
| `database_name` | `current_database()` | The database is renamed or restored under another name |
| `timeline_id` | The timeline of the current WAL file on a primary; `pg_control_checkpoint().timeline_id` during recovery | A standby is promoted or point-in-time recovery ends |
| `installation_id` | random UUID | `pgcage disarm` rotates it |

### What each event looks like

| Event | Identity columns | Timeline | Automatic result |
| --- | --- | --- | --- |
| `pg_dump` / `pg_restore`, restore into another cluster or database | differ | any | `CLONE_OR_RESTORE_FENCE` on every mutating call |
| Standby promotion, point-in-time recovery | same | differs | `TIMELINE_FAILOVER_FENCE` on every mutating call |
| `pg_upgrade`, blue/green cutover | differ | any | `CLONE_OR_RESTORE_FENCE` on every mutating call |
| Physical clone that has not been promoted onto a new timeline | same | same | None. The copy is indistinguishable from production from inside the database. |

`pgcage check` reports the first three as `ENVIRONMENT_IDENTITY_MISMATCH` or `TIMELINE_CHANGED`, and
`pgcage lock` refuses to capture a lock in either state.

The timeline is read from the WAL insert position, not from the control file, for a reason. After
a promotion PostgreSQL keeps reporting the old timeline through `pg_control_checkpoint()` until the
first checkpoint on the new timeline completes, and it accepts connections before that. The
current WAL file name carries the new timeline immediately, so the fence is already closed when
the promoted node takes its first cage call.

### `rebind` and `disarm`

Both commands run one transaction as `<prefix>_owner` under the exclusive coordination lock, write a
row to `pgcage.admin_events`, and require a fresh `pgcage lock` afterwards. They answer different
questions.

**`pgcage rebind`** is for the same environment continuing under a new identity: after
`pg_upgrade`, a blue/green cutover, or a failover whose consequences an operator has audited. It
rewrites `cluster_system_id`, `database_oid`, `database_name`, and `timeline_id` to the live values
and touches nothing else. Grants, pending approvals, claims, and holds stay live.

**`pgcage disarm`** is for a copy that must never act as production: a staging clone, a restored
backup, a snapshot, a branch. In one transaction it:

1. revokes every unrevoked grant;
2. moves `CLAIMED` actions, and `APPROVED` actions with uncertain dispatch or a projection receipt,
   to `RECONCILE_REQUIRED`;
3. moves the remaining `AWAITING_APPROVAL`, `APPROVED`, and `ACTIVE` actions to `EXPIRED`;
4. rotates `installation_id`, which changes every future `provider_idem_key`;
5. re-anchors the four identity columns.

Each status change is checked against `pgcage.transitions` and logged to `pgcage.action_events`
with actor `disarm`. Without `--force-live`, `disarm` refuses to run when the cluster/database
identity columns (`cluster_system_id`, `database_oid`, `database_name`) match the live database
(`LIVE_DATABASE_DISARM_REFUSED`, SQLSTATE `55000`), which protects both an active primary and a
newly promoted primary from an accidental invocation. A physical clone on the same identity matches
by definition, so disarming it requires `--force-live`.

Neither command can decide for the operator. After a failover, `rebind` asserts that committed
security state was not lost, or that any loss has been repaired. The recovery procedure in
[SECURITY.md](SECURITY.md#5-failover-and-replication-durability) describes that audit.

## 8. PgBouncer transaction pooling

The runtime protocol is one SQL statement per call with explicit `::pg_catalog.*` casts. It needs
no session state, so it is compatible with transaction-mode pooling under the following rules.

| Requirement | Reason |
| --- | --- |
| One pooler user per cage login. Do not map several logins onto one server role. | Each routine compares `session_user` with its one permitted login. A shared server role fails closed with `WRONG_PRINCIPAL` (`42501`) and would collapse credential separation if it did not. |
| `server_reset_query = DISCARD ALL` with `server_reset_query_always = 1` | PgBouncer runs the reset query only in session pooling unless `server_reset_query_always` is set. Without it, one client's session-level `SET` stays on the server connection for the next client. |
| `auditor` sessions (`pgcage check`) work directly or via PgBouncer | `check` runs inside ONE `REPEATABLE READ` transaction pinned by `LOCK TABLE ONLY pgcage.coord_lock IN ACCESS SHARE MODE`, so it works natively through PgBouncer transaction pooling (returning `INCOMPLETE` / `MIGRATION_LOCK_TIMEOUT` if a migration holds `coord_lock` exclusively). `pgcage lock` (`capture`) is still best run directly against the primary. |
| `pgcage install`, `migrate`, `disarm`, and `rebind` connect directly | They are multi-statement DDL transactions that take `coord_lock` exclusively (`ACCESS EXCLUSIVE NOWAIT`) and use `SET LOCAL ROLE`. |
| Projector transactions stay inside one `BEGIN` ... `COMMIT` | The receipt and the application DML must commit atomically. Transaction pooling preserves this; statement pooling does not. |

The routines do not depend on the reset query for correctness. Each one pins its own `search_path`
and `lock_timeout`, rejects a non-`READ COMMITTED` transaction with `ISOLATION` (`55000`), and the
fence overrides `synchronous_commit` for the transaction. The reset query removes the remaining
failure mode, which is availability: a leaked `default_transaction_isolation` makes the next
client's calls fail until the connection is recycled.

The role-level settings from `01_roles.sql` (`statement_timeout`, `lock_timeout`,
`idle_in_transaction_session_timeout`, `default_transaction_isolation`) apply when the pooler opens
a server connection as that role, and `DISCARD ALL` resets to them. Each login's `CONNECTION LIMIT`
bounds server connections, so size every pool at or below its role's limit.

A reference configuration is in [examples/pgbouncer/pgbouncer.ini](examples/pgbouncer/pgbouncer.ini).

## 9. v0.7.0 extensions: Leak Test, Delegation Trees, and Commit-Time Bijection

### Leak Test (`pgcage try`), `Worst-Case Card`, and Advisory Migration Witness

- **`pgcage try` (default read-only X-ray):** Runs one `REPEATABLE READ READ ONLY` catalog snapshot (`xid_assigned = false`, nothing stronger than `ACCESS SHARE`, safe on production, replicas, and behind poolers). Measures what an existing role can reach today, drafts a starter `pgcage.toml`, and renders a `pgcage.worstcase/v1` card showing attainable spend ceilings (exact when a pool's verbs share one amount range; otherwise a conservative upper bound marked `exact: false`) under `COALESCE(tenant_override, pool.cap)` (plus `override_max` when declared in `[pools.<name>]`, enforced in `set_tenant_limits_v1` with `BAD_ARGS:OVERRIDE_MAX` / `22023`).
- **`pgcage try --rehearse`:** Installs the drafted or `--spec` cage inside one rolled-back transaction, executes negative probes as the caged role (confirming `42501` refusal), and proves identical pre/post catalog SHA-256. Refuses to start through a transaction pooler (detected via startup `BackendKeyData` PID mismatch), while DDL or maintenance holds locks on targets, or when RLS target tables would require an `ACCESS EXCLUSIVE` lock without `--accept-exclusive-lock`. Enforces a server-side `transaction_timeout` fence on PostgreSQL 17+ and logs zero `PASSWORD` clauses.
- **Advisory Migration Witness (`policy_witness.py`):** Compares fresh-admission row preconditions and amount/approval bounds between two specs over exact `O(k log k)` integer interval products (`smallint`/`integer`/`bigint`, including type-minimum literals such as `(-32768)::pg_catalog.int2` / `(-9223372036854775808)::pg_catalog.int8` and SQL 3-valued `NULL` semantics), producing minimal replayable counterexample rows. It is strictly advisory and never relaxes `pgcage migrate`'s fail-closed loosening gate.

### Hierarchical Attenuated Delegation Trees (`[delegation]`)

Opt-in via `[delegation] enabled = true` (`max_depth <= 8`, `max_children_per_grant <= 1024`; byte-identical SQL and digests when omitted or `enabled = false`):

- **Zero custom SQL crypto, zero plaintext secrets in Postgres:** The client generates a standard 256-bit `pgc1_` child bearer token locally and sends only `sha256(child)` to `pgcage_api.delegate_v1`. Neither bind parameters, return payloads, server logs, nor `pg_dump` ever contain the child plaintext secret.
- **Closure table (`pgcage.grant_lineage`):** Owner-only table with plain btree indexes (zero GIN index). Every delegated child inherits the parent's trusted issuer-minted `actor` and `on_behalf_of` plus monotone caveats (`scopes`, `ttl_seconds`, `amount_max`, `subject_key`/`subject`+`verb`, `args_sha256` exact-intent pinning with mandatory subject pin on table-bound verbs, `max_uses`, `pool_caps`, `force_human`, `delegable`, `max_depth`, informational `label`).
- **Online enforcement under the tenant fence:** `submit_v1` walks the bounded ancestor chain (depth ≤ 8) under `pgcage.tenant_controls FOR NO KEY UPDATE`, verifying complete closure (`depth + 1` contiguous edges reaching `root_grant_sha256`) and enforcing every ancestor's caveats and subtree `pool_caps` conservation (siblings may be oversubscribed without ever exceeding any ancestor's slice). `pgcage check` pins closure parity via `bad_lineage_closure` inside `pgcage.v_grant_invariants`.
- **Atomic subtree guillotine:** `revoke_subtree_v1`, `revoke_agent_grant_v1`, and `revoke_grant_v1` revoke the entire descendant subtree (union of `grant_lineage` and bounded parent-chain walk) and cancel all clean pending actions in one transaction. Four-eyes checks the full ancestor lineage (`actor` and `on_behalf_of`) across `decide_v1`, `release_hold_v1`, and `resolve_reconcile_v1`.

### Commit-Time Receipt ⇔ Journal Posting Bijection (`[tables.<key>.journal]`)

Opt-in per spec (at installation OR enrolled live via `pgcage migrate` once orphan counts are zero; one journaled binding per spec):

- **Mutual deferred `MATCH FULL` foreign keys:** `pgcage.projection_receipts` adds `STORED` conditional generated columns (`journal_action_uid`, `journal_tenant_id`, `journal_subject_key`, `journal_amount`, `journal_claim_generation`, `journal_provider_ref` populated only for the journaled binding) paired with a `UNIQUE` key on the application journal table (`COLLATE "C"` / `"POSIX"` text columns, integer amount column). Two `DEFERRABLE INITIALLY DEFERRED MATCH FULL` FKs enforce at `COMMIT` that neither an orphan receipt nor an unbacked or mismatched journal posting can commit (SQLSTATE `23503`), and post-commit `UPDATE`/`DELETE` DML on journal evidence columns is refused (`23503`). Receipt-first (`record_projection_v1` before journal `INSERT`) is the supported concurrent protocol.
- **Attestation pinning:** `pgcage check` pins `convalidated` AND `conenforced` on both bijection FKs (`BIJECTION_FK_NOT_ENFORCED`), verifies zero non-superuser `SET` privileges (including `PUBLIC` and memberships) and zero non-`origin` `pg_db_role_setting` defaults on `session_replication_role` (`SESSION_REPLICATION_ROLE_GRANTED`), and `pgcage verify --seeds N` verifies bijection parity in commit-LSN order (`INV8_BIJECTION_PAIR_MISMATCH`) while killing bijection mutants `M9` and `M10`.
- **Same-grant `submit`/`revoke` serialization:** `revoke_agent_grant_v1` and `revoke_grant_v1` look up the grant's tenant (short-circuiting on `NOT FOUND`), mark `grants.revoked_at` first (no runtime lock conflicts with it, so a parked session cannot delay it), then take `pgcage.tenant_controls FOR NO KEY UPDATE` waiting at most 250 ms and cascade cancellations (requiring `SELECT (tenant_id)` on `pgcage.grants` for `<prefix>_ops_fn`): an honest in-flight admission stays strictly ordered before the revocation, and one parked past the bound aborts at `COMMIT` (`pgcage_verify_deciding_grant`).

## 10. Source map

| Module | Responsibility |
| --- | --- |
| `src/pgcage/spec.py` | `pgcage.toml` grammar (including `override_max`, `[delegation]`, `[tables.<key>.journal]`), validation, canonical hashing, presets, MCP descriptor |
| `src/pgcage/roles.py` | Role registry: names, login surface, ledger privilege and column-ACL shape |
| `src/pgcage/schema_ir.py` | Action states, transitions, ledger indexes and constraints, invariant views |
| `src/pgcage/compiler.py` | SQL compiler: roles, owner grants, schema, every routine, `compiled_sha256` |
| `src/pgcage/migrator.py` | Spec diff and forward-only migrations, `disarm`, `rebind` |
| `src/pgcage/v5_manifest.py` | `pgcage.lock/v7` capture and the lock-pinned `check` (including delegation & bijection enforcement checks) |
| `src/pgcage/verifier.py` | `pgcage verify --seeds N`: replays committed ledger + journal transactions from logical decoding against an independent commit-order oracle and kills up to 10 SQL mutants |
| `src/pgcage/leak_test.py` | `pgcage try` read-only X-ray, fenced `--rehearse`, and `pgcage.worstcase/v1` Worst-Case Card |
| `src/pgcage/policy_witness.py` | Advisory exact `O(k log k)` integer interval-product fresh-admission prover and counterexample witness |
| `src/pgcage/delegation.py` | Client-side `delegate()` helper, byte-exact `args_sha256_hex`, `DelegationOracle`, and `D1`/`D2`/`D3` mutants |
| `src/pgcage/installer.py` | Single-transaction install and uninstall |
| `src/pgcage/audit.py`, `catalog.py` | `pgcage audit`: read-only posture audit of any database |
| `src/pgcage/mcp_server.py` | Shared MCP JSON-RPC stdio transport and lifecycle (re-exports `DescriptorMcpServer`) |
| `src/pgcage/v5_runtime.py` | v0.5+ runtime: single-statement `*_v1` client, generic worker, descriptor-driven MCP server over the `exec` login, `init` introspection, `status` |
| `src/pgcage/gha_runner.py` | Portable CI runner for `pgcage ci` and Forgejo/GitHub Actions; symlink-safe report writers |
| `src/pgcage/phantom_compiler.py` | Uncommittable Layer SQL compiler (`[phantom]`): `25P99` commit abort, diff capture triggers, masked previews, drift-safe atomic apply & undo |
| `src/pgcage/phantom_runtime.py` | Uncommittable Layer runtime: `PhantomDraftSession`, `PhantomClient`, `PhantomApprover`, `PhantomWorker`, `race_compare` |
| `src/pgcage/phantom_mcp.py` | Uncommittable MCP JSON-RPC 2.0 stdio server (`phantom_draft`, `phantom_sql`, `phantom_preview`, `phantom_propose`, `phantom_undo`, `phantom_race_compare`) |
| `src/pgcage/phantom_ui.py`, `phantom_ui.html` | Operational Approve / Masked Diff / Drift-Safe Undo Review UI (loopback-hardened, pairing + CSRF + CSP) |
| `src/pgcage/phantom_quickstart.py` | Single-operator `pgcage phantom up` / `down` provisioning with split agent/approver secret lanes and `.mcp.json` merge |
| `src/pgcage/cli.py` | Command-line entrypoints |

The wire contract for every `*_v1` routine is in [docs/sql-contract.md](docs/sql-contract.md). The
threat model and operational security requirements are in [SECURITY.md](SECURITY.md).

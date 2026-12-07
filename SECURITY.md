# Security Policy and Threat Model

Applies to `pgcage` v0.7.0 on PostgreSQL 16 or newer. Role names use the configurable prefix
written as `<prefix>` (default `pgcage`). The mechanisms referenced here are described in
[ARCHITECTURE.md](ARCHITECTURE.md); this document states what they do and do not protect.

## Contents

1. [Supported versions](#1-supported-versions)
2. [Reporting a vulnerability](#2-reporting-a-vulnerability)
3. [Threat model and trust boundaries](#3-threat-model-and-trust-boundaries)
4. [Seven-login credential custody](#4-seven-login-credential-custody)
5. [Failover and replication durability](#5-failover-and-replication-durability)
6. [Physical clone and restore: the disarm protocol](#6-physical-clone-and-restore-the-disarm-protocol)
7. [PgBouncer transaction pooling](#7-pgbouncer-transaction-pooling)
8. [Deployment requirements](#8-deployment-requirements)
9. [Non-goals and known limits](#9-non-goals-and-known-limits)

## 1. Supported versions

| `pgcage` version | Status |
| --- | --- |
| 0.7.x | Supported. Security fixes are released here. |
| 0.6.x | Superseded by 0.7.x; `pgcage migrate` carries the engine changes (including same-grant `submit`/`revoke` tenant-fence serialization). |
| 0.5.x | Not patched. Upgrade to 0.7.x; `pgcage migrate` carries the engine changes. |
| 0.4.0 and earlier | Removed / unsupported. |

PostgreSQL 16 or newer is required, and the installer refuses older servers (SQLSTATE `0A000`).
The role model depends on the `ADMIN`, `INHERIT`, and `SET` membership options that PostgreSQL 16
introduced. The live test suite is developed against PostgreSQL 18. Managed services (RDS and
Aurora, Cloud SQL, Neon, Supabase) are targeted through the `--external-roles` posture but have not
been tested against hosted accounts in this repository.

## 2. Reporting a vulnerability

Report suspected vulnerabilities privately. Do not open a public issue, pull request, or discussion
that contains details.

- Contact the maintainers through the private contact listed on the repository's hosting page. If
  you cannot find a private channel, open an issue that asks for a security contact and includes
  no technical detail.
- Include the `pgcage` version, the PostgreSQL version, the spec or preset involved, the posture
  (`createrole` or `--external-roles`, `set_role` or `external` owner mode), and the smallest
  reproduction you have. Output of `pgcage check --json-out` helps.
- This is a small open-source project maintained on a best-effort basis. The target is to
  acknowledge a report within 5 business days and to agree on a disclosure date with the reporter,
  with a default of no more than 90 days after the report.
- Reporters are credited in the release notes unless they prefer otherwise.

In scope: anything that lets a principal exceed the authority described in section 3. Examples are a
cross-tenant or cross-binding read, an unmasked column reaching the `exec` login, a budget or
per-grant cap bypass, a four-eyes bypass, traversal of the role lattice, a `pgcage check` result of
`PASS` on a database that has drifted from its lock, and a mutating call that succeeds past the
environment fence.

Out of scope: attacks that start from a trusted principal listed in section 3, and the limits
listed in section 9.

## 3. Threat model and trust boundaries

### What is protected

- **Application rows** in bound tables: confidentiality of unmasked columns and isolation between
  tenants and between bindings.
- **External effects** such as refunds, outbound messages, and deployments: bounded by pools,
  per-grant caps, per-action maximums, approval, and holds.
- **The ledger**: grants, actions, their event history, and projection receipts.

### Untrusted principals

Each row assumes full compromise of that principal, including its database credential.

| Principal | Holds | Contained by | Residual capability |
| --- | --- | --- | --- |
| **LLM agent**, and whatever a prompt injection makes it do | `<prefix>_exec` login and a grant token of at most 900 s | Six callable routines (nine with `[delegation]`), no table privilege, tenant taken from the grant and never from arguments, derived scopes, column masks, closed argument grammar, budgets evaluated before any row is read (under `[delegation]` the per-grant and subtree caps run first, then the row guards, then the tenant pool cap), idempotent `operation_id` | Masked reads within its scopes. Requests up to the pool, per-grant, and per-action limits. Auto-approved verbs execute without a human up to those limits. While it keeps a successful call's transaction open it delays its own tenant's admissions, projection receipts and cap changes, and every lifecycle command (see §9, parked `exec` sessions). Every tenant's agent shares the one login, so the login alone, with no grant token, can hold its connection slots and, while PostgreSQL's default `PUBLIC` `EXECUTE` on `pg_terminate_backend` / `pg_cancel_backend` stands, terminate or cancel the other agent sessions of every tenant: availability only, warned as `EXEC_SELF_SIGNAL_EXPOSED` (see §9, shared agent login). |
| **Prompt injection through data** | Nothing of its own. Hostile text in a row or tool result steers the agent. | Same as the agent. `describe_v1` returns digests and scopes with no free text. The MCP server builds tools from a reviewed local descriptor and fails closed when `compiled_sha256` differs. | Whatever the agent's grant already allows. `pgcage` does not sanitize row contents. |
| **Rogue or compromised worker** | `<prefix>_worker` login and, outside `pgcage`, the provider credentials | Cannot mint, approve, or reconcile. Cannot read application tables or the ledger directly. Cannot change an action's verb, amount, arguments, or tenant. Receives work only after admission and approval. Fenced by `claim_generation`. | Can stall or fail claimed work. Can report `finish_v1` with a provider reference it invented. Can use the provider credentials directly, outside the ledger. See section 9. |
| **Hostile bound-table owner** | Ownership of one application table, and with it the ability to plant code that runs when the table is read | A dedicated reader role per binding that holds column `SELECT` on that one table and nothing else. `pgcage check` verifies the isolation across every relation. | Full control of its own table: it can change what the cage reads from it and break verbs bound to it, which fail closed with `TARGET_CONTRACT_DRIFT`. It can fail-stop a session that reads its binding (an asynchronous 1 ms `transaction_timeout`) or leave session-only settings on it; availability only. It cannot read a sibling table or the ledger through the cage. On a binding (journaled or not) written by a projector other than the owner, the projector's receipt-transaction DML would run the owner's triggers, rules and policy code with projector authority, so install, `pgcage migrate`, `pgcage lock` and `pgcage check` refuse such owner code on that table and on what its writes reach (`PROJECTOR_RUNS_OWNER_CODE`, see §9). |
| **Another tenant** | A valid grant for its own tenant | Tenant is bound to the grant and normalized server side. Replay is scoped to `(tenant_id, requested_by, on_behalf_of)`. | None across tenants, unless an approver grant with `approve_all:<verb>` was explicitly enabled by `allow_global_approver`. |

### Trusted principals

Compromise of any of these is outside what `pgcage` defends against.

| Principal | Why it is trusted |
| --- | --- |
| **PostgreSQL superuser, DBA, host, and cloud control plane** | Can read and rewrite everything, including the ledger and the routines. |
| **`<prefix>_owner`** | Owns the ledger and the kernel. It is `NOLOGIN` and has no standing members, but any principal holding `ADMIN` on it can grant itself `SET` and become it. |
| **Installer and the pinned role creator** | They hold `ADMIN` on the cage roles. `pgcage check` pins the expected `ADMIN` holders and reports any standing `SET` or `INHERIT` edge, which is detection after the fact, not prevention. |
| **Issuer credential holders** | `agent_issuer` can mint agent grants for any tenant and scope. `approver_issuer` can mint approver grants for any actor. The `actor` and `on_behalf_of` strings they supply are the identities that four-eyes compares. |
| **`<prefix>_admin` holder** | Can raise or clear tenant caps, pause tenants, and revoke any grant. Every call is written to `pgcage.admin_events`, and a raised limit that is not in the lock fails `pgcage check`. |
| **Enrolled projector roles** | Their receipt is an attestation that the application write happened. `pgcage` does not inspect application tables to confirm it. A projector's DML runs the written table's owner code with projector authority, so a projector is only as trusted as the owners of the tables it writes (see §9, projectors and bound-table owners). |
| **The machine that runs `pgcage install`, `migrate`, and `check`**, and the repository holding `pgcage.toml` and the lock | The check is anchored to the compiler for the compiled contract (routines, policy rows, ledger catalog), so an edited lock cannot bless drift there; environment facts the lock records at capture (role settings, connection limits, event triggers, `ADMIN` holders) are trusted from the lock, so protect it like the spec. An edited spec that is then migrated is a legitimate change. |

### Identity is supplied, not verified

`pgcage` authenticates database logins and bearer grants. It does not authenticate people. Four-eyes
(`FOUR_EYES`, `P0403`) compares the approver grant's `actor` with the request's `requested_by` and
`on_behalf_of`, case-insensitively. Its strength is exactly the strength of the issuing service's
binding between those strings and real identities.

## 4. Seven-login credential custody

The database enforces lanes: every routine compares `session_user` with the single login allowed to
call it and raises `WRONG_PRINCIPAL` (`42501`) otherwise. A token from one lane is useless on a
connection from another. That enforcement only separates duties if the seven credentials are held
by different services or people. One environment file with all seven DSNs reduces the design to a
single trusted backend.

| Login | Belongs with | If it leaks, the attacker can | Keep it away from |
| --- | --- | --- | --- |
| `<prefix>_exec` | The agent runtime | Without a grant token: no data and no action; it can hold the login's connection slots and, unless `PUBLIC` `EXECUTE` on `pg_terminate_backend` / `pg_cancel_backend` is revoked (§8), terminate or cancel the other agent sessions. With one: act as that agent for at most 900 s. | Both issuers, `approver`, `admin` |
| `<prefix>_agent_issuer` | The service that authenticates end users and starts agent sessions | Mint agent grants for any tenant, scope, and `on_behalf_of`. | The agent runtime. An agent that can mint its own grants chooses its own tenant. |
| `<prefix>_approver` | The approval UI backend | Nothing without an approver token. With one: approve or deny within its scopes, except its own actor's requests. | The agent runtime, `agent_issuer` |
| `<prefix>_approver_issuer` | The service that authenticates human approvers | Mint approver and reconciler grants for any actor, valid up to 8 h. | The agent runtime, `agent_issuer`, and ideally `approver` |
| `<prefix>_worker` | The dispatch service that also holds provider credentials | Claim approved work and report outcomes. | The agent runtime and both issuers |
| `<prefix>_admin` | An operations or incident tool with its own access control | Raise caps, lift pauses, revoke grants. | Everything else |
| `<prefix>_auditor` | CI and monitoring | Read policy tables, counts, and queue depth. No grants, actions, or events. | Not sensitive on its own. Keep it out of application runtimes so `check` results cannot be confused with them. |

Combinations that defeat a control:

- **`exec` with `agent_issuer`.** The agent mints itself a grant for any tenant, which defeats tenant
  isolation for reads and requests. Approval and budgets still apply.
- **`agent_issuer`, `approver_issuer`, `exec`, and `approver` together.** One party mints a requester
  identity and a different approver identity and approves its own request. Four-eyes is defeated.
- **`admin` with any requester path.** Caps and pauses stop being limits.

Practical requirements:

- Store each credential in a separate secret scope with a separate access policy, for example seven
  Vault paths or seven Kubernetes Secrets in workloads that do not share a service account.
- Rotate login passwords on a schedule. `[roles.limits] max_password_validity_seconds` makes
  `pgcage check` fail when a login has no finite `VALID UNTIL` inside the bound.
- Grant tokens are bearer secrets. PostgreSQL stores only their SHA-256 digests, but routines
  receive the plaintext as a bind parameter. Set `log_parameter_max_length = 0` and
  `log_parameter_max_length_on_error = 0` so tokens are not written to server logs. A client that interpolates the
  token into the SQL text instead of a server-side bind parameter exposes it in `pg_stat_activity` to every other
  `<prefix>_exec` session (every tenant's agent); the shipped clients refuse client-side binding.

## 5. Failover and replication durability

Security state in `pgcage` is ordinary table data: a revocation is `grants.revoked_at`, a pause is
`tenant_limits.paused`, an approval is a status change. It is exactly as durable as the transaction
that wrote it.

### Asynchronous replication loses the tail

With asynchronous streaming replication, the primary acknowledges a commit before any standby has
it. If the primary fails and a lagging standby is promoted, the most recent transactions no longer
exist. For a cage that can mean:

- a revoked grant is valid again until it expires;
- a paused tenant is no longer paused;
- an approval, a denial, a claim, or a completion is undone;
- an admitted action is gone, while the provider may already have acted on it.

`pgcage` cannot prevent this. Nothing running inside a database can make an asynchronous standby
receive a transaction.

### Synchronous replication and `_check_env_fence()`

With `synchronous_standby_names` set, a commit returns only after the configured standbys confirm
it, provided the transaction's `synchronous_commit` is `on` or stronger. That last condition is a
per-session setting that any client, driver default, or pooled connection can lower.

`pgcage._check_env_fence()` runs at the top of every mutating routine and enforces a floor of
`synchronous_commit = 'on'` for the calling transaction (calling
`set_config('synchronous_commit', 'on', true)` unless the setting is already `'on'` or
`'remote_apply'`). The value is local to the calling transaction and takes precedence over a
session, role, or database setting of `off` or `local`, while preserving a stronger `remote_apply`
setting. Revocations, pauses, approvals, claims, completions, and projection receipts therefore
commit synchronously on a cluster that has synchronous standbys, whatever the connection was
configured to do.

The limits of that guarantee:

- **It does not create synchronous replication.** With an empty `synchronous_standby_names`, `on`
  means a local WAL flush only. `pgcage check` reports this on a primary as the warning
  `DURABILITY_POSTURE`. It is a warning because asynchronous replication is a legitimate choice
  whose consequences are the ones listed above.
- **It raises `off`/`local`/`remote_write` to `on` while preserving `remote_apply`.** Stronger
  cluster defaults (`remote_apply`) are kept intact.
- **PostgreSQL's own caveats apply.** A commit whose synchronous wait is cancelled is committed
  locally without confirmation. An operator who removes standbys from `synchronous_standby_names`
  during an outage makes later commits asynchronous. The warning fires only when the setting is
  empty.
- **It covers one statement.** The setting lasts for the transaction that called the routine. A
  caller who lowers it again later in the same explicit transaction weakens the durability of its
  own call.

### After a promotion: the timeline fence

A promotion starts a new WAL timeline. `install_meta.timeline_id` records the timeline the cage was
installed or last rebound on. On a primary the routines read the live timeline from the current
WAL file name, which changes as soon as the promotion completes and does not wait for a
checkpoint. When the two differ:

- every fenced routine raises `TIMELINE_FAILOVER_FENCE` (SQLSTATE `55000`), so no request is
  admitted, approved, claimed, completed, minted, or revoked;
- `pgcage check` reports `TIMELINE_CHANGED` as a `FAIL` finding and exits `1`;
- `pgcage lock` refuses to capture a new lock.

The fence triggers after every promotion, synchronous or not, because the database cannot tell from
the inside whether a transaction was lost. It converts a silent rewind into an explicit stop that a
person has to clear.

#### Configurable failover policy (`[cage].failover_policy`)

The strict default is `failover_policy = "fence_all"` (above): every timeline change halts all
fenced writes with `TIMELINE_FAILOVER_FENCE` (`55000`) until an operator audits the failover and
runs `pgcage rebind`.

For deployments whose storage or replication architecture guarantees **zero-RPO switchovers** —
specifically **Amazon Aurora PostgreSQL** (quorum storage-replicated volume shared across writers)
or **verified synchronous Multi-AZ** with non-empty `synchronous_standby_names` and no async
promotion path — operators may explicitly opt into:

```toml
[cage]
failover_policy = "allow_sync_switchover"
```

Exact security & durability guarantees under `allow_sync_switchover`:

- **Clone and restore fencing is unchanged.** Any change to `cluster_system_id`, `database_oid`,
  or `database_name` still fails closed immediately with `CLONE_OR_RESTORE_FENCE` (`55000`) at
  runtime and `ENVIRONMENT_IDENTITY_MISMATCH` (`FAIL`) in `pgcage check`.
- **Monotonic forward timelines only.** A backward or null timeline (`live_timeline_id <
  install_meta.timeline_id`) still fails closed with `TIMELINE_FAILOVER_FENCE` (`55000`) at runtime
  and `TIMELINE_CHANGED` (`FAIL`) in `pgcage check`.
- **Single-shot audit event on timeline advance.** On the first mutating call that observes
  `live_timeline_id > install_meta.timeline_id`, `pgcage._check_env_fence()` locks the singleton
  `pgcage.install_meta` row (`FOR UPDATE`), advances `install_meta.timeline_id` to the new timeline,
  and inserts a `sync_switchover_timeline_advance` record into `pgcage.admin_events` (recording
  `old_timeline_id`, `new_timeline_id`, `failover_policy`, and `synchronous_standby_names`) within
  the same transaction. Runtime writes continue without a 3 AM outage.
- **Explicit `pgcage check` visibility.** Until `pgcage.lock.json` is re-captured, `pgcage check`
  emits a `WARN` finding `TIMELINE_SWITCHOVER_OBSERVED` showing the lock, `install_meta`, and live
  timelines, and continues to emit `DURABILITY_POSTURE` whenever `synchronous_standby_names` is
  empty.
- **Migration classification.** Switching `fence_all -> allow_sync_switchover` is classified as a
  `LOOSENING` migration (requiring `--allow-loosening`); switching back is `TIGHTENING` and
  immediately revokes `UPDATE (timeline_id)` on `pgcage.install_meta` from `<prefix>_ops_fn`.
- **Durability assumption (operator responsibility).** `allow_sync_switchover` MUST NOT be enabled
  on clusters that can perform asynchronous failover with RPO > 0 (such as standard async streaming
  replicas or cross-region DR promotions), because a promoted async standby can silently lose
  committed revocations or tenant pauses if writes resume automatically. Keep the default
  `failover_policy = "fence_all"` whenever async promotion is possible.

Read-only routines are not fenced. `get_v1`, `list_v1`, `describe_v1`, and the status and list
routines keep working on a promoted node, including for a grant whose revocation was lost. The
exposure is masked reads within that grant's scopes until it expires, at most 900 s after it was
minted for an agent grant.

### Recovery procedure

1. **Keep cage traffic stopped.** The fence already refuses mutating calls. Also stop the agent
   runtime, the workers, and the approval backend, or block them at the pooler, so that they stay
   stopped after the fence is cleared in step 4.
2. **Run `pgcage check` against the promoted node.** Expect exit code `1` with `TIMELINE_CHANGED`.
3. **Audit what may have been lost.** If the failed primary had confirmed synchronous standbys for
   the whole period, nothing acknowledged was lost. Otherwise compare the revocations, pauses, and
   denials your own systems issued shortly before the failover with what the promoted node holds.
   `pgcage.admin_events` is in the same database and can lose the same tail, so keep an external
   record of those requests.
4. **Clear the fence.** If the node continues as production, run
   `pgcage rebind --spec pgcage.toml --dsn ... --apply --reason "<incident>"`. It re-anchors the
   identity and timeline and preserves grants and in-flight actions.
5. **Re-issue anything the audit found missing**, before restarting agents or workers.
6. **Capture a new lock** with `pgcage lock` and confirm `pgcage check` passes.

If the audit cannot establish what was lost, use `pgcage disarm` instead of `rebind`. It revokes
every grant and quarantines in-flight work for human reconciliation, at the cost of re-minting
grants and of a rotated `installation_id`.

### External effects after a rewind

A lost claim or completion means a worker may dispatch an action that the provider already
processed. `claim_v1` derives `provider_idem_key` as `pgcage_v1_<sha256>` from length-prefixed
`(installation_id, tenant_id, verb, operation_id, subject_key)` and `args_sha256`, so the key is
the same after the rewind when the exact same operation and subject are resubmitted, while
targeting a different subject row produces a distinct key. Previously claimed v0.5 rows preserve
their stored key (note that an async rewind losing a v0.5 action row before upgrade also loses the
UUID needed to reconstruct its legacy key). A provider that deduplicates on `provider_idem_key`
sees one request. A provider without idempotency support can execute it twice, and `pgcage`
cannot prevent that.

### Checks against a standby

`pgcage check` can run against a hot standby, with strict fail-closed guards:

- A standby cannot create temporary views, so the byte-exact view comparison is replaced by a hash
  and structural check, with the warning `READ_REPLICA_EXACT_VIEW_PARITY_SKIPPED`.
- Recovery state is re-verified inside the pinned `REPEATABLE READ READ ONLY` transaction; if a
  standby is promoted mid-check, `pgcage check` exits `2` (`STANDBY_PROMOTED_DURING_CHECK`).
- If WAL replay is paused, the check exits `2` with `STANDBY_REPLAY_PAUSED` and reports no verdict.
  A paused standby shows a snapshot of unbounded age, and `PASS` would claim that revocations and
  spend state are current when they may be hours old.
- Because `pg_control_checkpoint().timeline_id` lags behind replay across timeline switches, a
  standby check can only attest the live timeline when `pg_stat_wal_receiver.received_tli` is
  visible to the caller. An unprivileged `<prefix>_auditor` cannot read `pg_stat_wal_receiver` and
  therefore receives `STANDBY_TIMELINE_UNVERIFIABLE` (exit `2`, `INCOMPLETE`) rather than a
  potentially stale `PASS`.

Exit code `2` means the check could not complete, which CI should treat as a failure to verify.
Replay lag on a standby that is still replaying is not measured. For an authoritative result, run
the check against the primary.

## 6. Physical clone and restore: the disarm protocol

A copy of a caged database contains live grant digests, pending approvals, approved actions waiting
for a worker, and, for a physical copy, the login password verifiers. A worker pointed at an
unsanitized copy dispatches real provider calls. A token issued for production authenticates
against the copy.

### What the database can detect on its own

| How the copy was made | Automatic fence |
| --- | --- |
| `pg_dump` and `pg_restore`, or any restore into a different cluster or database | Yes: `CLONE_OR_RESTORE_FENCE`. The cluster identifier, database OID, or name differs. |
| Point-in-time recovery, or a base backup recovered and then promoted | Yes: `TIMELINE_FAILOVER_FENCE`. The timeline differs. |
| Storage snapshot, provider snapshot restore, copy-on-write branch, or base backup started on the original timeline | **No.** The identity and the timeline equal production's. |

How a managed service starts a restored snapshot or a branch is provider-specific. Assume a
physical copy is not fenced until you have observed the fence, and follow the protocol either way.

### Protocol for any copy that is not production

1. **Isolate first.** Bring the copy up where no agent runtime, worker, approver backend, or
   production secret can reach it.
2. **Disarm.**

   ```bash
   # Fenced copies (identity or timeline already differs)
   pgcage disarm --spec pgcage.toml --dsn "$CLONE_ADMIN_DSN" --apply --reason "staging clone"

   # Physical copies that match production
   pgcage disarm --spec pgcage.toml --dsn "$CLONE_ADMIN_DSN" --force-live --apply --reason "staging clone"
   ```

   In one transaction, `disarm` revokes every grant, moves in-flight work to `RECONCILE_REQUIRED`
   or `EXPIRED` through legal transitions, rotates `installation_id`, re-anchors the identity and
   timeline, and records the operation in `pgcage.admin_events`.
3. **Rotate the seven login passwords on the copy.** A physical copy carries production's
   verifiers. `disarm` does not change role passwords.
4. **Capture a new lock** for the copy and run `pgcage check` against it.
5. Only then connect non-production services.

Without `--force-live`, `disarm` refuses to run when the database matches its own `install_meta` in
its cluster/database identity columns (`cluster_system_id`, `database_oid`, `database_name`),
raising `LIVE_DATABASE_DISARM_REFUSED` (SQLSTATE `55000`). That safeguard also protects a newly
promoted production primary (where only `timeline_id` changed) from accidental destructive disarm.
`--force-live` asserts that the target is a verified clone or that you intentionally want to revoke
all grants and quarantine in-flight work.

### `disarm` or `rebind`

| Situation | Command | Effect on live state |
| --- | --- | --- |
| Staging or test clone, restored backup for inspection, snapshot, branch | `pgcage disarm` | Grants revoked, in-flight work quarantined or expired, new `installation_id` |
| `pg_upgrade`, blue/green cutover, planned switchover, audited failover: the same production environment continuing | `pgcage rebind` | Identity and timeline re-anchored. Grants and in-flight actions preserved. |

Never `rebind` a copy. It would produce a second live cage with valid grants and the same
`installation_id`, and therefore the same provider idempotency keys as production.

## 7. PgBouncer transaction pooling

Runtime calls are single statements and carry no session state, so they work through
transaction-mode pooling. A reference configuration is in
[examples/pgbouncer/pgbouncer.ini](examples/pgbouncer/pgbouncer.ini).

**Required configuration**

- `pool_mode = transaction`. Statement mode breaks the projector's atomic transaction.
- `server_reset_query = DISCARD ALL` and `server_reset_query_always = 1`. PgBouncer skips the reset
  query outside session pooling unless `server_reset_query_always` is set. Without it, a
  session-level `SET` from one client stays on the server connection for the next.
- One pooler user per cage login, each authenticating to PostgreSQL as itself. Do not force a
  shared server user in the `[databases]` section. Routines compare `session_user`, so a shared
  server role fails closed with `WRONG_PRINCIPAL`. It would also put several custody lanes behind
  one PostgreSQL credential.
- Pool sizes at or below each role's `CONNECTION LIMIT`.

**Direct connections vs transaction pooling**

- `<prefix>_auditor` (`pgcage check`) runs inside ONE single `REPEATABLE READ` transaction pinned by
  `LOCK TABLE ONLY pgcage.coord_lock IN ACCESS SHARE MODE`, so it works natively over both direct
  connections and PgBouncer transaction pooling (exiting `2` with `MIGRATION_LOCK_TIMEOUT` if a
  migration holds `coord_lock` exclusively). Run `pgcage lock` directly against the primary.
- `pgcage install`, `migrate`, `disarm`, `rebind`, and `pgcage try --rehearse` connect directly.

**What does not depend on the reset query**

- `search_path`: every routine sets `pg_catalog, pg_temp` itself. Callers still cast arguments with
  explicit `::pg_catalog.*` types, because argument expressions are resolved before the routine's
  setting applies.
- Transaction isolation: routines reject anything other than `READ COMMITTED` (`ISOLATION`, `55000`).
- `synchronous_commit`: the fence sets it per transaction, as described in section 5.

The reset query is still required because a leaked `default_transaction_isolation` or
`statement_timeout` affects the next client's availability, and because it is the only control that
covers settings the routines do not pin.

`DISCARD ALL` also drops server-side prepared statements and session advisory locks. The reference
configuration sets `max_prepared_statements` for drivers that use protocol-level prepared
statements. Test that combination with your driver and PgBouncer version.

## 8. Deployment requirements

- **PostgreSQL 16 or newer**, with the role creator's `createrole_self_grant` left empty.
- **Separate custody** for the seven logins, as in section 4.
- **Token-safe logging**: `log_parameter_max_length = 0` and `log_parameter_max_length_on_error = 0`.
- **No peer signaling by the shared agent login** (superuser, once per caged database): `REVOKE EXECUTE ON FUNCTION
  pg_catalog.pg_terminate_backend(integer, bigint), pg_catalog.pg_cancel_backend(integer) FROM PUBLIC;`, then
  re-grant to roles that need it (for example `pg_signal_backend`). `pgcage check` warns with
  `EXEC_SELF_SIGNAL_EXPOSED` while `<prefix>_exec` can still execute either function. `pgcage` never changes
  `pg_catalog` ACLs itself: that needs a superuser and affects every role in the database.
- **No `PUBLIC`-callable application `SECURITY DEFINER` routine over a bound table**: `REVOKE EXECUTE ... FROM PUBLIC`
  on such routines (and `ALTER DEFAULT PRIVILEGES ... REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC`). `pgcage check` fails
  with `FOREIGN_SECDEF_CALLABLE` when `<prefix>_exec` can run one owned by a superuser or by a role with privileges on
  a bound table, the projection journal, or a definer-rights or materialized view over one, or by a role that can run
  such a `SECURITY DEFINER` routine itself (transitive reach: an outer definer wrapper calling an inner one). Likewise no `PUBLIC` access to a materialized view or a non-`security_invoker` view over a bound table
  (directly or through other views): it reads the table as the view owner, and `pgcage check` fails with
  `BOUND_TABLE_PUBLIC_PRIVILEGE`.
- **No `FOR ALL TABLES` publication** in a caged database. It would replicate `pgcage.grants` and
  `pgcage.actions`; `pgcage check` (`pgcage.lock/v7`) fails with `LEDGER_IN_PUBLICATION`. Scope publications to
  application schemas.
- **`pgcage check` in CI and on a schedule** as `<prefix>_auditor` (direct or PgBouncer transaction pooling), with
  exit codes `1` and `2` both treated as failures. The auditor needs `TEMP` on the database for the
  view comparison on a primary.
- **`synchronous_standby_names` configured** wherever a lost revocation or pause is unacceptable.
- **A promotion runbook** that includes the audit and `pgcage rebind`.
- **A clone runbook** that includes isolation, `pgcage disarm`, and password rotation.
- **Idempotency keys passed to providers.** Send `provider_idem_key` on every external call.

## 9. Non-goals and known limits

**Trust roots**

- A superuser, the DBA, the host, or the cloud control plane can bypass everything.
- Any principal with `ADMIN` on the cage roles can grant itself `SET` on them. `pgcage check`
  detects standing edges when it runs. It does not prevent a transient one between runs.
- `pgcage check` is point-in-time detection. A privileged change made and reverted between two runs
  is not observed.

**Identity and content**

- `pgcage` does not authenticate humans or agents. It trusts the `actor` and `on_behalf_of` values
  the issuers mint.
- `pgcage` is not a prompt-injection filter. It limits what an injected agent can do; it does not
  inspect what the agent reads or why it asks.
- Masks are fixed transformations chosen in the spec. A column declared `plain` is returned as is.
- No claim is made about timing side channels.

**External effects**

- A provider reference passed to `finish_v1` is the worker's statement. `pgcage` does not call the
  provider to confirm it. Verbs with `requires_projection = true` add a second attestation by a
  different role, and the two must agree.
- A projection receipt attests that the application write happened in the same transaction. By default `pgcage` does not inspect the content of that write; when a binding opts into `[tables.<key>.journal]`, mutual `DEFERRABLE INITIALLY DEFERRED MATCH FULL` foreign keys enforce commit-time tuple equality between `pgcage.projection_receipts` and the journal table (`23503` on orphan/mismatch or post-commit DML on evidence columns), and `pgcage check` verifies `convalidated`, `conenforced`, zero non-superuser `SET` privileges (including `PUBLIC` and role memberships), and zero non-`origin` `pg_db_role_setting` defaults on `session_replication_role`. Note that DDL tampering by the journal table owner itself (such as `DROP CONSTRAINT ... CASCADE` or `ALTER CONSTRAINT ... NOT ENFORCED`) is detected by `pgcage check`, not prevented from the owner role — keep the journal owner distinct from the runtime projector role.
- A worker's provider credentials are outside the cage. A compromised worker can call the provider
  without touching the ledger.
- Non-idempotent external APIs can execute twice after an asynchronous rewind or after a worker
  crash between the provider call and the receipt. The deterministic key removes the duplicate only
  for providers that honor it.

**v0.7.0 feature boundaries**

- **Delegation trees (`[delegation]`):** Opt-in. `pgcage migrate` can enable delegation on a live cage (every existing agent grant is enrolled as a root) and change `max_depth` / `max_children_per_grant` / `max_grants_per_root` (default 1024, the whole tree under a root including it, so a root's revocation stays one fast statement; `delegate_v1` refuses past it with `P0402 CAP_DELEGATION_ROOT_LIMIT`): enabling it or raising any bound is a loosening that needs `--allow-loosening --reason`, lowering `max_depth` revokes the deeper grants with audit rows, and delegation can never be disabled again. Delegated children always inherit the parent's trusted issuer-minted `actor` and `on_behalf_of` (only informational `label` is settable by the delegator); `args_sha256` pinning requires a subject pin on table-bound verbs; lineage four-eyes covers `decide_v1`, `release_hold_v1`, and `resolve_reconcile_v1`; `grant_lineage` closure completeness is enforced both at runtime (`28000`) and via `bad_lineage_closure` in `pgcage check`. Child bearer tokens are generated locally by the client; Postgres stores only their SHA-256 digests (`0` plaintext secrets in `pg_dump` or wire replies). Keep `log_parameter_max_length = 0` because parent tokens still authenticate `delegate_v1` calls as bind parameters.
- **Commit-time bijection (`[tables.<key>.journal]`):** One journaled binding per spec. `pgcage migrate` enrolls it on a live cage only once every historical receipt and posting pair up (`JOURNAL_ENROLLMENT_ORPHANS` otherwise), and refuses to change or remove it afterwards. Requires `COLLATE "C"` or `"POSIX"` on text journal columns and integer amount columns; receipt-first (`record_projection_v1` before journal `INSERT`) is the supported concurrent protocol; superuser or `session_replication_role = replica` still bypasses FKs (hence `pgcage check` flags any non-superuser `SET` privilege or non-`origin` startup default on `session_replication_role`). Logical-replication apply workers always run in `replica` mode, so install, enrollment and `pgcage check` also refuse any subscription in the cage database (`JOURNAL_SUBSCRIPTION_BYPASS`) and any non-superuser holding `pg_create_subscription` plus database `CREATE` that can write the journal (`SESSION_REPLICATION_ROLE_GRANTED`). Journal enrollment reads the journal as its own owner, and the journal may carry no index or expression statistics depending on non-built-in routines, operators, operator classes or casts (`JOURNAL_EXPRESSION_INDEX`), no generated column, and no `CHECK`/`EXCLUDE` constraint, column `DEFAULT` or column type (domain, custom type or collation) that depends on non-built-in code or calls a non-immutable built-in other than the time, UUID, `random()` and `nextval` functions (`JOURNAL_OWNER_CODE`): each of those would run journal-owner code as the projector during its `INSERT`. `pgcage check` also refuses any subscription mapping a cage relation on every cage (`LEDGER_SUBSCRIPTION_TARGET`). Keep the journal table owner distinct from runtime projector roles.
- **Shared agent login:** every tenant's agent runtime authenticates as the one `<prefix>_exec` login, and PostgreSQL lets a role signal its own backends. Until the DBA applies the §8 `REVOKE`, a leaked `exec` password with no grant token can terminate or cancel every other agent session of the cage, rolling back their uncommitted admissions and delegations; the ledger records nothing and `pgcage check` only warns (`EXEC_SELF_SIGNAL_EXPOSED`). The login's `CONNECTION LIMIT` slots can be exhausted the same way; PgBouncer in front of the login, with its own client limits, is the remedy. Neither path reads data or moves budget.
- **Projectors and bound-table owners:** PostgreSQL runs a table owner's triggers, rules, row-security expressions, `CHECK`/`DEFAULT` code and similar as the role writing the table. Every binding, journaled or not, whose enrolled projector is not the bound-table owner therefore refuses, at install, `pgcage migrate`, `pgcage lock` and `pgcage check` (`PROJECTOR_RUNS_OWNER_CODE`): every user trigger, rewrite rule and inheritance child of that table; every index, constraint, default, column type or policy expression that depends on non-built-in code or calls a non-immutable built-in other than the time, UUID, `random()` and `nextval` functions, and every policy that reads another relation; the same on every table its writes cascade into through an inbound `CASCADE`/`SET NULL`/`SET DEFAULT` foreign key; and, on each foreign-key peer of those tables (and its inheritance children), any index, expression statistics, `CHECK` constraint or expression partition key on non-built-in code, any non-built-in operator or function on the foreign key itself, and any foreign-key column of a user type (other than a plain enum) or paired column types joined by a user cast, which the RI check plans and coerces; and the expression partition key of every partition ancestor of all those tables, which tuple routing and the partition check evaluate. Plain enum columns (built-in I/O, no user cast or operator function on the type) and ordinary foreign keys to or from tables with their own triggers and policies are allowed. `record_projection_v1` and `projection_tuple_v1` also refuse to run inside a trigger (`42501 TRIGGER_CONTEXT`), and a deferred constraint trigger (`pgcage_verify_receipt_durability`, `55000 DURABILITY_DOWNGRADED`) refuses a receipt whose `COMMIT` was lowered below `synchronous_commit = on`. It guards an honest or accidental lowering at the point it fires: a trusted projector's own `SET CONSTRAINTS ALL IMMEDIATE` fires it early, which is why owner code is refused rather than only detected. Keep the owner refusal satisfiable by design: let the table owner be the projector, or project into a balance table the projector (or another trusted role) owns. Give each untrusted owner its own projector role: `pgcage check` warns `PROJECTOR_SPANS_OWNERS` when one projector's bindings span several table owners.
- **Parked `exec` sessions:** an `exec` session that keeps a successful admission or delegation open holds its tenant's fence (`FOR NO KEY UPDATE`, or `FOR UPDATE` for a hold placement) and `coord_lock` (`ACCESS SHARE`) until the transaction ends, past the revocation and expiry of its grant. Revocation, the emergency pause, claims, decisions, completions, failures, hold releases and reconciliations do not wait on it (claims take the fence `FOR KEY SHARE SKIP LOCKED` and skip a tenant a hold placement holds, the pause takes it `SKIP LOCKED`, decisions, completions, failures, hold releases and reconciliations never take it, and an idempotent replay resolves before the fence); other admissions and delegations of that tenant, `record_projection_v1`, cap changes, `migrate`, `uninstall`, `disarm` and `rebind` do. The role-level timeouts (`statement_timeout = 5s`, `idle_in_transaction_session_timeout = 10s`, and on PostgreSQL 17+ `transaction_timeout = 15s`) bound an honest session, but the session itself can lower them. Operator remedy: terminate `<prefix>_exec` backends whose `xact_start` is older than a few seconds (`pg_terminate_backend`, as a superuser or `pg_signal_backend` member), set PgBouncer `query_timeout`, `idle_transaction_timeout` and `transaction_timeout` (PgBouncer 1.25+), and keep `max_prepared_transactions = 0` on caged databases.
- **Grant revocation and holds:** Revoking an agent grant fails its clean pending actions but intentionally does not release its `ACTIVE` holds: a hold leaves `ACTIVE` only through an approver's `RELEASED` or the sweeper's `EXPIRED`.
- **Revocation is never held off, and a revoked grant never dispatches:** revocation sets `revoked_at` first and waits at most 250 ms for the tenant fence and pending rows (an honest in-flight call stays strictly ordered before it), so a parked transaction cannot delay it; a pure emergency pause does not wait at all. An admission or decision still uncommitted when its grant is revoked aborts at `COMMIT` (`pgcage_verify_deciding_grant`, re-deferred inside every routine). A client can still fire that check early (`SET CONSTRAINTS ALL IMMEDIATE` after the call, or `PREPARE TRANSACTION`) and commit afterwards: `claim_v1` then fails the action (`FAILED`, `GRANT_REVOKED`) when its requesting grant or any grant an event of it records is revoked, so it is never dispatched. A claim that passed this check before the revocation completes, exactly as if it had committed first. Likewise, a hold admitted with `SET CONSTRAINTS ALL IMMEDIATE` before the revocation commits lands `ACTIVE`, exactly like a hold committed just before the revocation.
- **Leak Test (`pgcage try`) & Advisory Migration Witness:** Default `pgcage try` is strictly read-only (`xid_assigned = false`). `--rehearse` rolls back inside one transaction, refuses poolers and concurrent DDL, and requires `--accept-exclusive-lock` when RLS targets would need `CREATE POLICY` (`ACCESS EXCLUSIVE`). `policy_witness` is strictly advisory for fresh-admission guards and never overrides `pgcage migrate`'s fail-closed loosening gate.
- **`override_max`:** Bounds `<prefix>_admin`'s `set_tenant_limits_v1` in SQL (`22023 BAD_ARGS:OVERRIDE_MAX`). An over-limit override row written before `override_max` was introduced stays stored until lowered or cleared, but every admission clamps it to `override_max` (`LEAST(COALESCE(override, pool cap), override_max)`). Pools without `override_max` remain unbounded by spec (explicitly flagged on the `Worst-Case Card`).

**Replication and copies**

- Transactions lost to asynchronous replication cannot be recovered or detected individually. The
  timeline fence stops the cage; it does not say what is missing.
- Read-only routines are not covered by the environment fence.
- A physical copy on the original timeline is indistinguishable from production from inside the
  database. Only the disarm protocol protects it.
- Replay lag on a standby is not measured by `pgcage check`. Only paused replay is refused.

**Scope of support**

- Bound tables must be ordinary tables. Partitioned tables (`relkind = 'p'`) and partitions are
  rejected fail-closed in v0.7.0: the compiler refuses to bind them, the runtime contract check
  raises `TARGET_CONTRACT_DRIFT` (`55000`) if a bound table later becomes one, and `pgcage check`
  reports `BOUND_TABLE_CONTRACT_DRIFT`. Views, materialized views, foreign tables, tables with
  `FORCE ROW LEVEL SECURITY`, and generated contract columns are rejected as well.
- There is no ledger archiving in v0.7.0. `pgcage.actions` and `pgcage.action_events` grow for the
  life of the installation.
- A holder of a valid grant can consume its tenant's budget and count caps. Caps bound the damage;
  they do not distinguish abuse from use.
- Managed PostgreSQL services have not been exercised by this repository's test suite.

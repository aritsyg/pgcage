# `pgcage` Go (`pgx/v5`) Example

The example calls the v0.7.0 `*_v1` SQL entrypoints with explicit `pg_catalog` casts. `NewPoolerSafePool` uses
`pgx.QueryExecModeExec`, which sends bind parameters through the unnamed extended protocol and works with
PgBouncer transaction pooling, including when prepared statement tracking is disabled.

Never use `pgx.QueryExecModeSimpleProtocol` for bearer-token calls. It interpolates bind values into the SQL text,
where PostgreSQL activity and statement logs can expose them. Set `log_parameter_max_length = 0` and
`log_parameter_max_length_on_error = 0` on PostgreSQL and keep bind values out of application traces.

| File | Purpose |
|---|---|
| `main.go` | Refund submission, worker dispatch, receipt-first journal posting, and the subject key decoder |
| `grants.go` | Ten-argument issuer mint, delegation, subtree listing and revocation, and tenant limits |
| `canonical_args.go` | PostgreSQL-compatible argument validation, JSONB rendering, and SHA-256 for exact-intent delegation |
| `conformance_test.go` | Shared vectors and live SDK tests under the race detector |
| `grants_test.go` | Offline tests: explicit empty caveats, lost-reply digests, the subject key length field, vector profiles |

## Install and run

Start from the `saas_support` preset. Enroll the projector in `[projectors.billing_owner]` and configure the invoice
journal before installing the spec. The journal needs its own owner: `pgcage` refuses a journal owned by an enrolled
projector or by the owner of a bound table (`billing_owner` is both), and a journal whose schema either of them
owns. So create a separate `NOLOGIN` role, here `journal_owner`:

```toml
[tables.invoices.journal]
schema = "billing"
table = "invoice_refunds"
owner = "journal_owner"
amount_col = "amount_cents"
```

`journal_owner` owns `billing.invoice_refunds` and the `billing` schema (`billing_owner` keeps `USAGE` on the schema
and its own `billing.invoices`), which is how the live suite sets it up. If `billing_owner` must keep owning
`billing`, put the journal in a schema of its own and change the table name in `postRefund`.

`pgcage plan --spec pgcage.toml --emit journal-ddl` prints the starter DDL for this section: the table owned by
`journal_owner`, the six evidence columns `action_uid` (uuid), `tenant_id` (text), `subject_key` (text),
`amount_cents` (bigint), `claim_generation` (integer) and `provider_ref` (text), all `NOT NULL` with `COLLATE "C"`
on the text columns, and `GRANT INSERT, SELECT` to the projector, which posts rows and never updates or deletes one.
Add the app columns `org_id` and `invoice_id` (uuid) that `postRefund` writes, then run the DDL once, before
`pgcage install`.

```bash
export PGCAGE_WORKER_DSN="postgres://saas_worker:...@localhost:6432/mydb"
export PGCAGE_PROJECTOR_DSN="postgres://billing_owner:...@localhost:6432/mydb"
go run .
```

Pass the stable `provider_idem_key` to your provider as its idempotency key. The projector records the receipt,
updates the invoice, and inserts the matching journal row on one checked-out connection. `REPLAY` skips both
writes. The worker calls `finish_v1` after COMMIT. SQLSTATE `23503` with a journal constraint means the pair was
rolled back. If the COMMIT reply is lost, reconcile the action UID and stored receipt before another provider
dispatch. A reclaimed action with a committed receipt can finish using the recorded provider reference.

## Delegation and limits

Enable `[delegation]` to use `MintAgentGrant` from the agent issuer and `Delegate`, `ListDelegations`, and
`RevokeSubtree` from the exec role. Mint and delegate generate a random `pgc1_` bearer and send its 32-byte
SHA-256 digest. Delegate binds the existing parent bearer. Deliver the resulting bearer only after confirmation.
`Grant.GrantSHA256` is the grant's non-secret id. If the reply is lost, the error is a `*GrantOutcomeUnknownError`
carrying that digest: look it up with `ListDelegations` and revoke an orphan with `RevokeSubtree` before retrying.
To keep the bearer itself across such a failure, generate it first with `NewBearer` and call `DelegateWith` or
`MintAgentGrantWith`. A refusal PostgreSQL answered comes back as the `*pgconn.PgError`; a lost connection (SQLSTATE
class `08`, such as PgBouncer's `08P01`, or `57P01`-`57P03`) answered nothing about the statement and is a
`*GrantOutcomeUnknownError`.

In `DelegationCaveats`, a nil `Scopes`, `PoolCaps` or `Subject` means "inherit"; an empty one is sent as `[]` or
`{}` and PostgreSQL refuses an empty scope list (`22023 BAD_CAVEAT:scopes`), so an intersection that came out empty
can never widen a child to all of its parent's scopes.

Use `CanonicalArgsJSON` or `ArgsSHA256Hex` with the installed verb's argument definitions. An empty map represents
omitted args. A nil map represents explicit null. Compiled defaults apply only to absent keys. Integer args are
bounded to the safe JSON range. Subjects, including int8 keys encoded as decimal strings, belong in the subject
pin. Submit raw request JSON to PostgreSQL when its numeric spelling must be preserved.

`SetTenantLimits` uses the admin role. Decode int8 results with typed `int64` fields. An override above the
configured maximum returns SQLSTATE `22023` with reason `BAD_ARGS:OVERRIDE_MAX`.

## Verification

```bash
go test -race ./...
```

The live harness supplies `PGCAGE_CONF_PROFILE` (`legacy` or `v07`; any other value fails the run),
`PGCAGE_CONF_VARS`, and the `PGCAGE_CONF_DSN_*` variables for exec, approver, worker, projector, journal owner,
agent issuer and admin. It runs the legacy and v0.7 profiles against PostgreSQL 18.7 and PgBouncer 1.26.0 in
transaction mode with prepared tracking at 0 and 200.
Each language and endpoint runs every vector of its profile (`legacy` or `v07`) in the shared [vectors](../../conformance/vectors.json);
see the [live suite](../../tests/test_v06_polyglot_pgbouncer.py).

# `pgcage` TypeScript (`pg`) Example

The example calls the v0.7.0 `*_v1` SQL entrypoints with explicit `pg_catalog` casts and unnamed bind parameters.
It works directly over PostgreSQL and through PgBouncer transaction pooling. The projector holds one checked-out
client for its entire transaction.

| File | Purpose |
|---|---|
| `agent_and_worker.ts` | Agent reads and submission, worker dispatch, receipt-first projection, and subject key decoding |
| `grants.ts` | Ten-argument issuer mint, delegation, subtree listing and revocation, and tenant limits |
| `canonical_args.ts` | PostgreSQL-compatible argument validation, JSONB rendering, and SHA-256 |
| `conformance_runner.ts` | Shared vectors and live SDK flows |

```bash
npm ci
npx tsc --noEmit
npm run build
```

For the worker, use the `saas_support` invoice [journal setup](../go-pgx/README.md#install-and-run) (a separate
`journal_owner` role owns the journal; the projector may only insert postings), enroll the projector role, and
configure a pool acquisition deadline such as `connectionTimeoutMillis`. Keep PostgreSQL's
statement and lock deadlines in place. Local acquisition timeout, PgBouncer queue timeout, PostgreSQL cancellation,
and projection COMMIT errors can require different responses.

Pass the stable `provider_idem_key` to your provider as its idempotency key. `projectAndRecord` records the receipt
before app DML in one transaction and skips DML on `REPLAY`. A journal constraint failure at COMMIT has SQLSTATE
`23503` in `ProjectionError.cause`. If the COMMIT reply is lost, reconcile the action UID and receipt before
another provider dispatch. The recovery tick can finish a reclaimed action using the committed provider reference.

## Delegation and limits

Enable `[delegation]` and call `mintAgentGrant` as the agent issuer. Call `delegate`, `listDelegations`, and
`revokeSubtree` as exec. The new bearer is generated locally and the server receives its SHA-256 digest. Bind
existing bearers as parameters. Set PostgreSQL's `log_parameter_max_length` and
`log_parameter_max_length_on_error` to `0` and leave bind values out of traces. `grant.grantSha256` is the grant's
non-secret id. If no answer arrives, the promise rejects with a `GrantOutcomeUnknownError` carrying that digest:
check it against the authorized subtree (`listDelegations`) and revoke an orphan (`revokeSubtree`) before
retrying. Pass a bearer from `newBearer()` as the last argument to keep the token itself across such a failure. A
refusal PostgreSQL answered rejects with the driver's `DatabaseError`; a lost connection (SQLSTATE class `08`, such as
PgBouncer's `08P01`, or `57P01`-`57P03`) answered nothing about the statement and is a `GrantOutcomeUnknownError`.

A failed provider call is recorded with the fixed reason `provider outcome uncertain`, never the provider's error
text: that text can carry credentials or customer data, and the ledger is read by approvers and kept in backups.

Use `canonicalArgsJson` or `argsSha256Hex` with the installed verb's definitions. Pass `{}` for omitted args.
Explicit null is rejected, and optional fields get their compiled defaults when absent. Quantity args use safe
integers. For raw JSON requests, PostgreSQL also checks numeric scale. Encode an int8 subject key as decimal text.
`setTenantLimits` accepts and returns unit limits as `bigint` and preserves SQLSTATE `22023` and reason
`BAD_ARGS:OVERRIDE_MAX`.

## Conformance

The live harness supplies `PGCAGE_CONF_PROFILE` (`legacy` or `v07`; any other value fails the run),
`PGCAGE_CONF_VARS`, and the `PGCAGE_CONF_DSN_*` variables for exec, approver, worker, projector, journal owner,
agent issuer and admin. It runs the legacy and v0.7 profiles against PostgreSQL 18.7 and PgBouncer 1.26.0 in
transaction mode with prepared tracking at 0 and 200.
Each language and endpoint runs every vector of its profile (`legacy` or `v07`) in the shared [vectors](../../conformance/vectors.json);
see the [live suite](../../tests/test_v06_polyglot_pgbouncer.py).

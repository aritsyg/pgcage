# `pgcage` behind PgBouncer (`pool_mode = transaction`)

[`pgbouncer.ini`](pgbouncer.ini) is the configuration `pgcage` is tested with. The `[pgbouncer]` section of that
exact file is booted by `tests/test_v06_polyglot_pgbouncer.py` against PostgreSQL 18.7 and PgBouncer 1.26.0 — the
test replaces only the listen address/port, the file paths and `default_pool_size` (set to `2` so that helper
traffic forces real backend PID hops). Every number and outcome below is asserted by that test.

## What is pooled, and what is not

| Login | Through PgBouncer? | Why |
|---|---|---|
| `<prefix>_exec`, `<prefix>_approver`, `<prefix>_worker`, `<prefix>_agent_issuer`, `<prefix>_approver_issuer`, `<prefix>_admin` | Yes | Every `*_v1` entrypoint is one statement with explicit `::pg_catalog.*` casts and keeps no session state. |
| enrolled `[projectors.<role>]` app roles | Yes | The receipt-first projection is one explicit `BEGIN … COMMIT`, which transaction pooling pins to one backend. |
| `<prefix>_auditor` (`pgcage check`) | **Yes** (or direct) | `check` runs inside ONE `REPEATABLE READ` transaction pinned by `LOCK TABLE ONLY pgcage.coord_lock IN ACCESS SHARE MODE`, so transaction pooling pins the entire check to one backend with zero session state. |
| installer / migrations (`pgcage install`, `pgcage migrate`, `pgcage try --rehearse`) | **No — connect directly** | Multi-statement DDL transactions taking `coord_lock` exclusively (`ACCESS EXCLUSIVE NOWAIT`) and `SET LOCAL ROLE`. |

## Single-transaction `coord_lock` attestation through PgBouncer

`pgcage check` proves that what it read is one consistent, un-migrated state inside **one single `REPEATABLE READ` transaction**:

1. its first statement acquires `LOCK TABLE ONLY pgcage.coord_lock, pgcage.v_grant_invariants, pgcage.v_ledger_invariants IN ACCESS SHARE MODE`,
2. on a primary it deparses canonical `TEMP` views, drops them, and runs `SET TRANSACTION READ ONLY`,
3. it attests all catalogs and evaluates both invariant views in the same snapshot, then rolls back (releasing `coord_lock` automatically at transaction end).

Measured results of `check_manifest_v7`:

| Connection | Result |
|---|---|
| direct to PostgreSQL | `PASS`, exit `0` |
| this `pgbouncer.ini` (`pool_mode = transaction`, `server_reset_query_always = 1`) | `PASS`, exit `0` — zero leaked locks |
| `server_reset_query_always = 0` (`pool_mode = transaction`) | `PASS`, exit `0` — transaction-scoped `coord_lock` releases automatically on `ROLLBACK` |
| active migration holding `ACCESS EXCLUSIVE` on `pgcage.coord_lock` | `INCOMPLETE`, exit `2`, `MIGRATION_LOCK_TIMEOUT` — recovers to `PASS` immediately when migration completes |
| auditor login absent from `auth_file` | `INCOMPLETE`, exit `2` (login refused; never `PASS`) |
| per-user `pool_mode = session` override | `PASS`, exit `0` |

## Settings that are part of the contract

### `server_reset_query = DISCARD ALL` with `server_reset_query_always = 1`

PgBouncer's default (`server_reset_query_always = 0`) runs no reset in transaction pooling. Measured on a shared
`<prefix>_exec` pool, two clients landing on the same backend:

| Session-level `SET` by client A | Client B afterwards, `always = 0` | Client B afterwards, `always = 1` |
|---|---|---|
| `default_transaction_isolation = 'repeatable read'` | **leaks** — B's transactions run `repeatable read`; `describe_v1` and `submit_v1` fail closed with `ISOLATION` / `55000`, nothing is admitted | reset — `read committed`, calls succeed |
| `synchronous_commit = off` | **leaks** — B sees `off` | reset — `on` |
| `statement_timeout = 12345ms` | **leaks** — B sees `12345ms` | reset — role default `5s` |
| `search_path = evil, pg_catalog` | does not leak (see below) | does not leak |

With `always = 1` the setting does not even survive for client A: its next statement already sees the role
default. The price is one extra `DISCARD ALL` round trip per transaction between PgBouncer and PostgreSQL.

`pgcage` does not rely on the pooler for safety — the reset removes a denial of service, not a bypass:

- **`default_transaction_isolation`**: every grant-authenticated and mutating entrypoint refuses to run outside
  `READ COMMITTED` (`55000`). A leaked value can make calls fail; it cannot make them admit anything.
- **`synchronous_commit`**: every mutating RPC calls `pgcage._check_env_fence()`, which does a transaction-local
  `set_config('synchronous_commit', 'on', true)`. With the leak deliberately in place (`always = 0`), all 19 mutating
  calls probed across all 7 pooled logins (`submit_v1`, `decide_v1`, `release_hold_v1`, `claim_v1`,
  `extend_lease_v1`, `record_projection_v1`, `finish_v1`, `fail_v1`, `expire_stale_v1`, the four issuer mint/revoke
  functions, `set_tenant_limits_v1`, `revoke_grant_v1`) showed `off` before the call, `on` inside the transaction
  after the call, and `off` again after `COMMIT`.

### `track_extra_parameters = IntervalStyle, search_path`

PostgreSQL 18 reports `search_path` to the client, so PgBouncer can keep it per client. Measured: a client that
runs `SET search_path = evil, pg_catalog` keeps that hostile path on whichever backend it lands on, and no other
client sharing those backends ever sees it — in all four combinations of `server_reset_query_always` 0/1 and
`search_path` listed/not listed here on PgBouncer 1.26. Older PostgreSQL versions do not report `search_path`;
keep `server_reset_query_always = 1` there.

Whatever the path is, the call hygiene holds. With `CREATE DOMAIN evil.jsonb` (whose `CHECK` records every use)
first on the path:

- calls written as `$n::pg_catalog.jsonb` never touched `evil.jsonb`, including a full run of the shared
  conformance vectors in Python, TypeScript and Go with the hostile path set as the role default of every pooled
  login;
- the same call written as `$n::jsonb` was resolved to `evil.jsonb`.

Always write the casts as `::pg_catalog.<type>`.

### `max_prepared_statements = 200`

Six calls of one statement, forced to alternate between the two pooled backends (`A B A B A B`); "the other
backend" is the one that did not prepare the statement:

| Client strategy | `200` (this file) | `0`, `always = 1` | `0`, `always = 0` |
|---|---|---|---|
| psycopg `prepare_threshold=None` | ok | ok | ok |
| psycopg `prepare_threshold=0` (named statement) | ok | `26000` on every call | `26000` on the other backend |
| node-pg unnamed query | ok | ok | ok |
| node-pg named query (`{ name, text }`) | ok | `26000` from the second call | `26000` on the other backend |
| pgx `QueryExecModeSimpleProtocol` (never for bearer-token RPCs: see below) | ok | ok | ok |
| pgx `QueryExecModeExec` | ok | ok | ok |
| pgx `QueryExecModeCacheStatement` (pgx default) | ok | `26000` on every call | `26000` on the other backend |

With tracking on, named statements work even though `DISCARD ALL` runs after every transaction. The examples still
use the modes that work in every column (`prepare_threshold=None`, unnamed node-pg queries,
`QueryExecModeExec`), so they do not depend on this setting. Never use `QueryExecModeSimpleProtocol` for the
bearer-token RPCs: pgx interpolates the arguments into the SQL text on the client, which puts the grant token in
`pg_stat_activity.query` and the server logs (`QueryExecModeExec` sends it as an unnamed bind parameter).

## Authentication

`auth_type = scram-sha-256`, and `userlist.txt` holds the SCRAM verifiers of the pooled logins only:

```sql
SELECT '"' || rolname || '" "' || rolpassword || '"'
  FROM pg_catalog.pg_authid
 WHERE rolname IN ('<prefix>_exec', '<prefix>_approver', '<prefix>_worker',
                   '<prefix>_agent_issuer', '<prefix>_approver_issuer', '<prefix>_admin', '<projector role>');
```

PgBouncer authenticates clients against those verifiers and uses the client's SCRAM proof to log in to PostgreSQL,
so no plaintext password is stored on the pooler host. Rotate `userlist.txt` whenever a role password changes.
Enable the commented `client_tls_*` / `server_tls_*` lines in production.

## Concurrency through the pooler

Budget admission is serialized inside PostgreSQL, not in the client, so multiplexing does not weaken it. Measured:
24 client sessions (8 Go, 8 TypeScript, 8 Python) fired 120 simultaneous 700-unit `submit_v1` calls through a
2-backend pool against a 21 000-unit tenant cap — exactly 30 were `APPROVED` (21 000 units), 90 failed with
`P0402`, and the ledger invariants stayed clean.

## Reproducing

```bash
PGCAGE_PG_BIN=/path/to/postgresql-18/bin pytest -v tests/test_v06_polyglot_pgbouncer.py
```

Needs `pgbouncer`, `node` + `npm` and `go` on `PATH`. The test boots its own PostgreSQL cluster and PgBouncer
processes on a loopback port and stops all of them when it finishes.

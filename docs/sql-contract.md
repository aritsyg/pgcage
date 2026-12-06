# `pgcage` v0.7.0 SQL Wire Contract (`*_v1`)

`pgcage` is a **PostgreSQL-native runtime**. Production applications in TypeScript, Go, Rust, Java, Ruby, or Python call the frozen `*_v1` SQL functions directly over any PostgreSQL driver — **zero Python runtime dependency is required in production**.

- Shared language-neutral conformance suite (`124` vectors: `36` canonical-args + `17` subject-key framing + `71` SQL RPC vectors / `212` SQL RPC steps; the `123` vectors of the `v07` profile verified across Python `psycopg`, TypeScript `pg`, and Go `pgx/v5` over both direct PG 18.7 and PgBouncer 1.26): [conformance/vectors.json](../conformance/vectors.json)
- Live-tested PgBouncer transaction-pooling configuration (`server_reset_query_always = 1`, `max_prepared_statements = 200`): [examples/pgbouncer/pgbouncer.ini](../examples/pgbouncer/pgbouncer.ini)

## 1. Call Hygiene (Mandatory)

Always invoke `*_v1` functions in **one single SQL statement** with explicit `::pg_catalog.*` parameter casts:

```sql
SELECT pgcage_api.submit_v1(
  $1::pg_catalog.text,
  $2::pg_catalog.text,
  $3::pg_catalog.text,
  $4::pg_catalog.jsonb
);
```

- **Why:** Even if a pooled session has a polluted ambient `search_path` containing a hostile domain (e.g. `CREATE DOMAIN evil.jsonb`), explicit `::pg_catalog.*` casts prevent call hijacking in one round trip (empirically verified across all 123 `v07`-profile vectors in Python, TypeScript, and Go on PostgreSQL 18.7 + PgBouncer 1.26).
- **Isolation & PgBouncer Reset:** Grant-authenticated calls and mutating worker/admin/projector entrypoints require `READ COMMITTED` transaction isolation (`ISOLATION` / `55000` otherwise). Under PgBouncer transaction pooling, set `server_reset_query = DISCARD ALL` AND `server_reset_query_always = 1` so one client's `SET default_transaction_isolation = 'repeatable read'` cannot bleed into the next tenant sharing the backend.
- **Per-Transaction Durability & Failover Timeline Fence:** Every mutating RPC calls `pgcage._check_env_fence()`, which (1) checks live cluster identity and live WAL timeline (`pg_walfile_name(pg_current_wal_lsn())` on primary), failing closed with `55000 TIMELINE_FAILOVER_FENCE` after standby promotion until explicit operator audit + `pgcage rebind`, and (2) ensures transaction-local `synchronous_commit >= 'on'` (`set_config('synchronous_commit', 'on', true)` unless already `'on'` or `'remote_apply'`) so security and spend mutations survive synchronous standby failover even if a pooled session set `synchronous_commit = off` (without altering the session GUC after `COMMIT`).
- **Single-transaction `pgcage check` (`coord_lock`):** CI drift checks run inside ONE `REPEATABLE READ` transaction pinned by `LOCK TABLE ONLY pgcage.coord_lock IN ACCESS SHARE MODE`, so `pgcage check` works natively both directly and through PgBouncer transaction pooling (returning exit `2` / `MIGRATION_LOCK_TIMEOUT` if a migration holds `coord_lock` exclusively, and `STANDBY_PROMOTED_DURING_CHECK` / `STANDBY_REPLAY_CONFLICT` on mid-check failover or replay conflict).

## 2. JSONB Value Encoding, Scopes, Tenancy & `subject_key`

| Kind | Wire Type | Server Validation |
|---|---|---|
| Bounded integer quantity (`type = "int"`, `pool_caps`, `limit`) | JSON number | Exact integer (`scale(n) = 0`), within IEEE-754 safe integer bounds `-(2^53 - 1) .. (2^53 - 1)` AND declared `[min, max]`. Fractions like `1.5` and unsafe ints like `2^53` fail closed (`22023`). |
| Integer PK / ID component (`int2`/`int4`/`int8`) | Canonical decimal JSON string | Matches `^(0\|-?[1-9][0-9]{0,18})$` and fits target PG integer width (`int2`/`int4`/`int8`). Avoids JS/JSON 64-bit precision loss. |
| UUID PK / ID / arg | JSON string | Valid PostgreSQL `uuid`, canonicalized lowercase. |
| Text / format / enum | JSON string | No NUL, ASCII control chars (`[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]` for free text — permitting `\t`/`\n`/`\r`; all `[\x00-\x1f\x7f]` rejected for IDs), or C1 controls (`U+0080..U+009F`), Unicode formatting chars (`U+061C`, `U+200B..U+200F`, `U+202A..U+202E`, `U+2060`, `U+2066..U+2069`, `U+FEFF`) or tag chars (`U+E0000..U+E007F`), within `max_len`, closed format regex or enum set. |
| Typed reader list filter (`boolean`, `date`, `timestamp`, `numeric` column) | JSON string | A non-null filter value travels as a string (`{"active": "true"}`; JSON `true` fails `22023 BAD_ARGS:active`), as the descriptor's `inputSchema` declares. |
| Object shape | JSON object | Unknown keys rejected (`BAD_ARGS:unknown_key`, `22023`); max payload 8192 bytes. |

### Approval Modes (`[verbs.<name>.approval]`)
- `mode = "auto"`: admitted directly as `APPROVED` (subject to pools, guards, holds, and `max_single`).
- `mode = "human"`: always admitted as `AWAITING_APPROVAL` for human four-eyes review.
- `mode = "threshold"`: `APPROVED` when `amount <= auto_max`, otherwise `AWAITING_APPROVAL`.

### Derived Scopes (Strict, Non-Overridable)
- **Readers:** `read:<reader_name>` (declared under `[tables.<tkey>.readers.<reader_name>]`).
- **Verbs (agent lane):** `verb:<verb_name>` (declared under `[verbs.<verb_name>]`).
- **Approver / reconciler lane:** `approve:<verb_name>`, `approve_all:<verb_name>` (requires `allow_global_approver = true`), `reconcile:<verb_name>`, and `release:<verb_name>` (for `hold` verbs).

### Tenancy Normalization
- `tenancy = "single"`: callers pass `NULL` (or `'_'`) for `p_tenant_id`; canonical tenant value stored in the ledger is `'_'`.
- `tenancy = "column"`: `p_tenant_id` is canonicalized according to the spec's `tenant_type` (`uuid` lowercase, `integer`/`bigint` canonical signed integer text with no leading zeros, or non-empty `text`; invalid values raise `BAD_TENANT` / `22023`).

### Subject Key Formats (`subject_key`)
- **Table-bound subjects (`subject_mode = "table_key"`):** Encoded unambiguously in v1 UTF-8 byte-length-framed format: `1|<tag>:<bytelen>:<canonical_utf8>|...` where `<tag>` is one of `i2`, `i4`, `i8`, `u`, `t` and `<bytelen>` is the exact UTF-8 byte length (for example `1|u:36:11111111-1111-1111-1111-111111111111|i8:2:42`). Components are ordered matching the table's full declared `key` columns (including `tenant` when part of a composite PK). Never split on `:` or `|` naively; parse using the explicit byte length (see `decode_subject_key` in Python, `decodeSubjectKey` in TypeScript, and `DecodeSubjectKey` in Go).
- **Tableless arg-bound subjects (`subject_mode = "arg"`):** Stored directly as the canonical text value of the declared `subject_arg` (no `1|...` framing).
- **Subjectless verbs (`subject_mode = "none"`):** `subject_key` is `NULL`.

## 3. Frozen Entrypoints

### Agent Plane (`<prefix>_exec`)

> **Important (`requester_key_columns`):** For all column-tenancy tables, the tenant value is derived **strictly from the grant token**. Callers MUST omit the tenant column from `get_v1`'s `p_key`, `list_v1`'s `after`, and `submit_v1`'s `subject` (passing the tenant column raises `BAD_ARGS:unknown_key` / `22023`).

- `agent_api.describe_v1(p_token text) -> jsonb`
  Returns `{wire_version, spec_rev, spec_sha256, compiled_sha256, scopes}` (digest + scopes only — zero free text); with `[delegation]` also `delegable`, `delegation_depth` and `max_delegation_depth`.
- `agent_api.get_v1(p_token text, p_reader text, p_key jsonb) -> jsonb`
  `p_key` contains the table's non-tenant key columns only. Returns `{ok: true, row: {...}}` with masked contract columns.
- `agent_api.list_v1(p_token text, p_reader text, p_args jsonb DEFAULT '{}') -> jsonb`
  `p_args` accepts top-level `limit` (1..`max_limit`), optional PK keyset cursor `after` (object matching the table's non-tenant key columns, OR opaque `{"_cursor": "<base64>"}` emitted automatically when a text PK contains control characters or exceeds 256 bytes), and declared equality filter columns directly as top-level keys of `p_args` (e.g. `{"status": "open", "limit": 20, "after": {"id": "42"}}`).
  Returns `{ok: true, rows: [...], count: N, next_after: {...}|null}` where `next_after` is populated from the last row's non-tenant key columns when another page may exist.
- `agent_api.action_status_v1(p_token text, p_operation_id text) -> jsonb`
  Actor- and `on_behalf_of`-scoped status polling (`a.on_behalf_of IS NOT DISTINCT FROM g.on_behalf_of`) for an action submitted by the caller's grant. Returns `{ok: true, action_id, action_uid, operation_id, verb, pool, status, amount, created_at, expires_at, executed_at, external_ref, projection_confirmed}` (or `P0404` if owned by another actor/tenant/`on_behalf_of`).
- `agent_api.action_status_by_uid_v1(p_token text, p_action_uid uuid) -> jsonb`
  Same strict `(tenant_id, requested_by, on_behalf_of)`-scoped status lookup by `action_uid`.
  With `[delegation]` enabled, a delegated (child) credential additionally sees only actions admitted under its own
  exact grant digest (`a.grant_sha256` = the caller's `grant_sha256`) on both status entrypoints: it shares its
  ancestors' `actor` / `on_behalf_of`, so an action of its parent or a sibling raises `P0404` exactly like another
  actor's. A root grant keeps the identity scoping above.
- `pgcage_api.submit_v1(p_token text, p_verb text, p_operation_id text, p_request jsonb DEFAULT '{}') -> jsonb`
  `p_request` shape: `{subject?: {...}, args?: {...}}` (`subject` contains non-tenant key columns only). Enforces the logical clone/restore fence (`CLONE_OR_RESTORE_FENCE` on `pg_dump`/`pg_restore` and cross-cluster/database restores; physical snapshot/branch clones require running `pgcage disarm --force-live --apply` before enabling traffic), checks grant/pool budgets BEFORE row fetch/guards (preventing masked-column error-differential oracles; under `[delegation]` the per-grant and subtree caps run first, then the row guards, then the tenant pool cap), enforces hold `pool_caps` and live TTL expiry, and scopes `REPLAY` strictly to `(tenant_id, requested_by, on_behalf_of)` (`P0409 CONFLICT` on cross-actor reuse). When `[delegation]` is enabled, also walks the bounded ancestor lineage under the tenant fence enforcing `pinned_args_sha256`, `pinned_subject_key`, `max_single_override`, `force_human`, `max_uses`, and ancestor subtree `pool_caps` conservation (`budget_scope = 'delegation_subtree'`). Returns `{ok: true, status: 'APPROVED'|'AWAITING_APPROVAL'|'ACTIVE'|'REPLAY', action_id, action_uid, ...}`.
- **Opt-in `[delegation]` agent entrypoints (`<prefix>_exec`, only compiled when `[delegation] enabled = true`):**
  - `pgcage_api.delegate_v1(p_parent_token text, p_child_token_sha256 bytea, p_caveats jsonb DEFAULT '{}') -> jsonb`
    Client generates the 256-bit `pgc1_` child bearer secret locally and sends only `sha256(child)`. Enforces strict monotonic attenuation over `{scopes, ttl_seconds, amount_max, subject_key, subject, verb, args_sha256, max_uses, pool_caps, force_human, delegable, max_depth, label}` (children always inherit the parent's trusted issuer-minted `actor` and `on_behalf_of`; `args_sha256` requires a single verb scope AND a subject pin whenever that verb is table-bound, raising `22023 BAD_CAVEAT:args_pin_requires_subject` otherwise). Returns `{ok: true, grant_sha256, effective_bounds}` (never a plaintext secret).
  - `pgcage_api.list_delegations_v1(p_token text) -> jsonb`
    Lists active/revoked descendant grants in the caller's subtree by full `grant_sha256` hex digest and effective bounds.
  - `pgcage_api.revoke_subtree_v1(p_parent_token text, p_target_grant_sha256 bytea) -> jsonb`
    Atomically revokes any descendant grant (or self) and its entire descendant subtree plus clean pending actions in one transaction.

### Issuer Planes (`<prefix>_agent_issuer`, `<prefix>_approver_issuer`)

- `pgcage_api.mint_agent_grant_v1(p_token_sha256 bytea, p_tenant_id text, p_actor text, p_scopes text[], p_ttl_seconds integer, p_pool_caps jsonb DEFAULT NULL, p_on_behalf_of text DEFAULT NULL, p_minted_label text DEFAULT NULL) -> jsonb`
  *(When `[delegation] enabled = true`, gains two trailing optional parameters: `p_delegable boolean DEFAULT false, p_max_depth integer DEFAULT 0`.)*
- `pgcage_api.revoke_agent_grant_v1(p_token_sha256 bytea) -> boolean`
  Sets `revoked_at` on the grant (and its entire descendant subtree when `[delegation]` is enabled) first, without waiting on any runtime lock, then takes the grant's `pgcage.tenant_controls FOR NO KEY UPDATE` fence, waiting at most 250 ms (an honest in-flight `submit_v1` stays strictly ordered before it; past that bound only the unlocked rows are settled and a parked admission aborts at `COMMIT`), AND in the same transaction cancels all `AWAITING_APPROVAL` and clean unprojected `APPROVED` actions (`NOT dispatch_uncertain AND NOT EXISTS projection_receipts`) submitted under that grant/subtree to `FAILED` (via legal `action_events` transitions).
- `pgcage_api.mint_approver_grant_v1(p_token_sha256 bytea, p_tenant_id text, p_actor text, p_scopes text[], p_ttl_seconds integer, p_minted_label text DEFAULT NULL) -> jsonb`
- `pgcage_api.revoke_approver_grant_v1(p_token_sha256 bytea) -> boolean`

### Approver & Reconciler Plane (`<prefix>_approver`)

- `pgcage_api.list_pending_v1(p_token text, p_verb text DEFAULT NULL, p_limit integer DEFAULT 50) -> jsonb`
  Returns `{ok: true, count: N, items: [...]}` where each item includes canonical `args` and a 64-hex `display_digest` (`sha256` of `action_uid || '|' || tenant_id || '|' || verb || '|' || COALESCE(subject_key, '') || '|' || amount || '|' || args::text`).
- `pgcage_api.list_holds_v1(p_token text, p_verb text DEFAULT NULL, p_limit integer DEFAULT 50) -> jsonb`
  Returns live unexpired `ACTIVE` holds visible to the approver grant's `release:<verb>` scopes.
- `pgcage_api.list_reconcile_v1(p_token text, p_verb text DEFAULT NULL, p_limit integer DEFAULT 50) -> jsonb`
  Returns `RECONCILE_REQUIRED` actions visible to the grant's `reconcile:<verb>` scopes.
- `pgcage_api.decide_v1(p_token text, p_action_uid uuid, p_decision text, p_reason text DEFAULT '', p_expected_display_digest text DEFAULT NULL) -> jsonb`
  When `p_expected_display_digest` is provided, verifies it against the action's `display_digest` (`DISPLAY_DIGEST_MISMATCH` / `P0409` on mismatch). On `APPROVED`, refuses revoked grants (`GRANT_REVOKED` / `P0409`) and re-verifies bound-table `require` predicates and balance ceilings/floors (`PRECONDITION_STALE:*` / `P0422`).
- `pgcage_api.release_hold_v1(p_token text, p_action_uid uuid, p_reason text DEFAULT '') -> jsonb`
  Enforces the logical clone/restore fence and rejects expired holds (`EXPIRED` / `P0410`).
- `pgcage_api.get_reconcile_action_v1(p_token text, p_action_uid uuid) -> jsonb`
- `pgcage_api.resolve_reconcile_v1(p_token text, p_action_uid uuid, p_expected_generation integer, p_outcome text, p_provider_ref text, p_evidence text) -> jsonb`

### Admin Plane (`<prefix>_admin`)

- `pgcage_api.set_tenant_limits_v1(p_tenant_id text, p_pool text, p_cap_units bigint DEFAULT NULL, p_cap_count integer DEFAULT NULL, p_paused boolean DEFAULT NULL, p_reason text DEFAULT '', p_clear_caps boolean DEFAULT false) -> jsonb`
  Enforces `[pools.<name>].override_max` in SQL when declared (`BAD_ARGS:OVERRIDE_MAX` / `22023`).
- `pgcage_api.revoke_grant_v1(p_token_sha256 bytea, p_reason text DEFAULT '') -> boolean`
  Sets `revoked_at` on the grant (and its entire descendant subtree when `[delegation]` is enabled) first, without waiting on any runtime lock, then takes the grant's `pgcage.tenant_controls FOR NO KEY UPDATE` fence, waiting at most 250 ms (an honest in-flight `submit_v1` stays strictly ordered before it; past that bound only the unlocked rows are settled and a parked admission aborts at `COMMIT`), AND in the same transaction cancels all `AWAITING_APPROVAL` and clean unprojected `APPROVED` actions (`NOT dispatch_uncertain AND NOT EXISTS projection_receipts`) submitted under that grant/subtree to `FAILED`.

### Worker Plane (`<prefix>_worker`)

- `pgcage_api.claim_v1(p_verb text, p_lease_seconds integer DEFAULT 30) -> jsonb`
  Returns claimed item JSONB including `action_uid`, `claim_generation`, `provider_idem_key` (deterministic business-bound `'pgcage_v1_' || sha256(len:installation_id || '|' || len:tenant_id || '|' || len:verb || '|' || len:operation_id || '|' || len:subject_key || '|' || hex(args_sha256))`, preserved across rewinds so re-submitted identical operations generate the same external `Idempotency-Key` even with a new `action_uid`, while targeting a different `subject_key` produces a distinct key; previously stored keys on upgraded rows are preserved verbatim), `amount`, `args`, `subject_key`, `recovery_only: boolean`, `has_projection_receipt: boolean`, and `projection_provider_ref: text|null`. Enforces the logical clone/restore and timeline failover fences; uses keyset-paginated candidate scanning (`a.id > v_after_id`, up to 1,000 rows) so transiently skipped rows from one tenant never starve other tenants; on clean unprojected `APPROVED` actions (`NOT dispatch_uncertain AND NOT has_projection_receipt`, including definite transient retries), verifies the originating grant is not revoked and re-verifies bound-table `require` predicates (failing stale rows to `FAILED`) and balance guards (skipping unexpired balance-only `GUARD_EXCEEDED` without destroying the approved action). Retired verbs cannot start fresh claims.
  **Recovery-only rule (`recovery_only = true`):** NEVER re-dispatch an external provider call when `recovery_only = true`! If `has_projection_receipt = true` and `projection_provider_ref` is non-empty, call `finish_v1(action_uid, claim_generation, projection_provider_ref)` to complete the interrupted commit; otherwise call `fail_v1(action_uid, claim_generation, reason, true, true)` to quarantine into `RECONCILE_REQUIRED`.
- `pgcage_api.extend_lease_v1(p_action_uid uuid, p_claim_generation integer, p_extend_seconds integer DEFAULT 30) -> boolean`
  Enforces the logical clone/restore fence and requires an active unexpired lease (`claimed_until > clock_timestamp()`) and exact `claim_generation`.
- `pgcage_api.recheck_v1(p_action_uid uuid, p_claim_generation integer) -> jsonb`
  Enforces the logical clone/restore fence, active unexpired lease, and exact `claim_generation`; returns `{ok: boolean, paused, held, row_ok, row_reason, has_projection_receipt, dispatch_uncertain, reason?}`. On clean unprojected claims (`NOT dispatch_uncertain AND NOT has_projection_receipt`), re-evaluates bound-table `require` predicates and balance guards (`row_ok: false` if stale); skips row re-evaluation (`row_ok: null`) on uncertain/recovery or already-projected claims to prevent double-counting.
- `pgcage_api.finish_v1(p_action_uid uuid, p_claim_generation integer, p_external_ref text) -> boolean`
  Enforces the logical clone/restore fence and is fenced on `(action_uid, claim_generation)` (not lease expiry, so a slow provider that completed before reclaim can still finalize cleanly without double-billing; always pass `provider_idem_key`). Rejects empty/whitespace `p_external_ref` (`22023`). If a `projection_receipts` row exists for `action_uid`, `p_external_ref` must match `receipt.provider_ref` (`PROJECTION_CONFLICT` / `P0409` otherwise).
- `pgcage_api.fail_v1(p_action_uid uuid, p_claim_generation integer, p_error text, p_permanent boolean DEFAULT false, p_uncertain boolean DEFAULT true) -> text|null`
  Enforces the logical clone/restore fence and returns the resulting action status (`'APPROVED'`, `'FAILED'`, or `'RECONCILE_REQUIRED'`), or SQL `NULL` when no transition occurred (the action is missing, no longer claimed, or its `claim_generation` no longer matches: the lease was lost). If a `projection_receipts` row already exists for `action_uid`, `fail_v1` sets `dispatch_uncertain = true` and transitions **immediately to `'RECONCILE_REQUIRED'`** (never `'FAILED'`, preserving the budget reservation).
- `pgcage_api.expire_stale_v1(p_limit integer DEFAULT 100) -> integer`
  Enforces the logical clone/restore fence; expires clean unprojected `AWAITING_APPROVAL` and `APPROVED` outbox actions (`NOT dispatch_uncertain AND NOT EXISTS projection_receipts`, including definite transient retries past TTL) AND expired `ACTIVE` holds (`EXPIRED`), and settles stranded `APPROVED` or over-reclaimed expired `CLAIMED` actions to `FAILED` (if clean) or `RECONCILE_REQUIRED` (if uncertain or receipt-backed).

### Auditor Plane (`<prefix>_auditor`)

- `pgcage.queue_metrics_v1() -> jsonb`
  Zero-PII operational queue depth and backlog counts (`awaiting_approval`, `approved`, `claimed`, `reconcile_required`, `active_holds`, `expired_unswept`, plus per-`(verb, status)` breakdown). Callable ONLY by `<prefix>_auditor`.

### Atomic Projector Plane (Enrolled App Roles in `[projectors.<role>]`)

For verbs with `requires_projection = true`, `pgcage` keeps subject balance headroom reserved until an enrolled app role commits its app-table update AND records an attestation receipt in the **same transaction**. Calling `record_projection_v1` **first** makes both sequential and concurrent retries 100% replay-safe without duplicating non-idempotent app DML:

1. `BEGIN ISOLATION LEVEL READ COMMITTED;` (pinned: a stricter role or database default is refused with `55000`).
2. `SELECT pgcage_api.projection_tuple_v1($1::pg_catalog.uuid)` — read authoritative `(tenant_id, binding, subject_key, amount, args)`.
3. `SELECT pgcage_api.record_projection_v1($1::pg_catalog.uuid, $2::pg_catalog.int4, $3::pg_catalog.text)` — acquires the action row lock and claims the receipt PK.
   - If the returned `status` is `'REPLAY'`, **skip** step 4 and `COMMIT` (the projection was already committed by an earlier transaction).
   - If the returned `status` is `'RECORDED'`, proceed to step 4.
4. Execute your application `INSERT`/`UPDATE` DML on your own tables. (Any error rolls back **both** the receipt and the app DML atomically.)
5. `COMMIT;`

Projector vs bound-table owner: the step-4 DML runs the written table's owner code (triggers, rules, row-security expressions, `CHECK`/`DEFAULT` code) **as the projector**. On every binding, journaled or not, whose projector is not the bound-table owner, install, `pgcage migrate`, `pgcage lock` and `pgcage check` therefore refuse such owner code (`PROJECTOR_RUNS_OWNER_CODE`): on that table (including policies reading another relation, inheritance children, and enum columns whose type carries a user cast or operator function), on every table its writes cascade into through an inbound `CASCADE`/`SET NULL`/`SET DEFAULT` foreign key, and in the plan-time code (indexes, expression statistics, `CHECK` constraints, expression partition keys, foreign-key operators) of each foreign-key peer, plus the expression partition keys of all those tables and their partition ancestors. Ordinary foreign keys to or from tables with their own triggers and policies stay allowed. `record_projection_v1` and `projection_tuple_v1` refuse to run inside a trigger (`42501 TRIGGER_CONTEXT`), and the receipt's `COMMIT` fails with `55000 DURABILITY_DOWNGRADED` if `synchronous_commit` was lowered below `on` after the call; that deferred check guards an honest or accidental lowering at the point it fires (the projector's own `SET CONSTRAINTS ALL IMMEDIATE` fires it early). To keep owner code on a table, make its owner the projector, or project into a table the projector (or another trusted role) owns. Give each untrusted owner its own projector role (`pgcage check` warns `PROJECTOR_SPANS_OWNERS` otherwise).

Note: By default `record_projection_v1` is a same-transaction attestation by the trusted, enrolled table owner (`[projectors.<role>]`); it does not inspect app tables itself. When a binding opts into **`[tables.<key>.journal]`**, mutual `DEFERRABLE INITIALLY DEFERRED MATCH FULL` foreign keys enforce commit-time bijection between `pgcage.projection_receipts` and the journal table: **receipt-first** (step 3 `record_projection_v1` BEFORE step 4 journal `INSERT`) is the supported concurrent protocol (posting-first works when externally serialized per action, but concurrent mixed orders on the same action can deadlock between `(tenant_controls, actions)` and the journal `UNIQUE` index, and mixed receipt-first and posting-first projectors can also deadlock across different actions whose application DML locks a shared application row). Any orphan or mismatched tuple raises `23503` at `COMMIT`, and post-commit `UPDATE`/`DELETE` DML on journal evidence columns raises `23503`. Once committed:
- `resolve_reconcile_v1(..., 'FAILED', ...)` refuses to release the reservation as `FAILED` (`PROJECTION_RECEIPT_EXISTS` / `P0409`).
- `resolve_reconcile_v1(..., 'EXECUTED', ...)` and `finish_v1(...)` require `provider_ref` to match the recorded receipt (`PROJECTION_CONFLICT` / `P0409`).
- `fail_v1(...)` transitions immediately to `RECONCILE_REQUIRED` with `dispatch_uncertain = true`.

## 4. Standard Error SQLSTATEs

| SQLSTATE | Meaning |
|---|---|
| `28000` | `GRANT_INVALID` (missing, expired, revoked, revoked ancestor, incomplete delegation lineage, missing required scope, or live `require_on_behalf_of`/`allow_global_approver` violation) |
| `42501` | `WRONG_PRINCIPAL` (wrong DB login role for entrypoint), `DEFINER_DRIFT` (reader-owned or journal-side code changed a guarded setting such as `search_path` mid-call), `TRIGGER_CONTEXT` (`record_projection_v1` / `projection_tuple_v1` called from inside a trigger) |
| `22023` | `BAD_ARGS:*` (including `BAD_ARGS:OVERRIDE_MAX`), `BAD_CAVEAT:*` (including `BAD_CAVEAT:args_pin_requires_subject`), `BAD_TENANT`, `BAD_GRANT`, `BAD_GRANT_POLICY`, `BAD_DIGEST`, `BAD_DECISION`, `BAD_RECONCILE`, `EXCEEDS_MAX_SINGLE`, `UNKNOWN_VERB`, `UNKNOWN_READER`, `VERB_RETIRED` |
| `23503` | Mutual deferred bijection FK violation on `[tables.<key>.journal]` at `COMMIT` (orphan receipt, unbacked/mismatched journal posting, or post-commit DML tamper on evidence columns) |
| `P0402` | `BUDGET_EXCEEDED:POOL`, `BUDGET_EXCEEDED:GRANT_CAP`, `BUDGET_EXCEEDED:SUBTREE_CAP`, `CAP_AMOUNT_EXCEEDED`, `CAP_USES_EXCEEDED`, `CAP_DELEGATION_ROOT_LIMIT` |
| `P0403` | `FOUR_EYES` (approver matches requester, `on_behalf_of`, or delegation ancestor across `decide_v1`, `release_hold_v1`, and `resolve_reconcile_v1`), `CAP_ARGS_PINNED`, `CAP_SUBJECT_PINNED`, `CAP_WIDEN:*`, `CAP_FORCE_HUMAN`, `DELEGATION_NOT_PERMITTED`, `DELEGATION_DEPTH_EXCEEDED` |
| `P0404` | `NOT_FOUND` or `NOT_FOUND_OR_INELIGIBLE` |
| `P0409` | `CONFLICT`, `ALREADY_HELD_OR_CONFLICT`, `GRANT_EXISTS`, `ILLEGAL_TRANSITION`, `STALE_GENERATION`, `PROJECTION_RECEIPT_EXISTS`, `PROJECTION_CONFLICT`, `VERB_RETIRED`, `GRANT_REVOKED`, `DISPLAY_DIGEST_MISMATCH` |
| `P0410` | `EXPIRED` |
| `P0422` | `GUARD_EXCEEDED`, `PRECONDITION_STALE:*` (ceiling/floor balance guard exceeded, non-finite/NULL balance column, or row precondition drifted before approval/dispatch) |
| `P0423` | `PAUSED` or `SUBJECT_ON_HOLD` |
| `P0429` | `DELEGATION_LIMIT_EXCEEDED` (`max_children_per_grant` ceiling reached for parent grant) |
| `55000` | `ISOLATION`, `TARGET_CONTRACT_DRIFT`, `CLONE_OR_RESTORE_FENCE`, `TIMELINE_FAILOVER_FENCE`, `SUBJECT_KEY_NOT_UNIQUE`, `LOOSENING_LAUNDERING_REFUSED`, `IMMUTABLE_RESURRECTION_REFUSED`, `DURABILITY_DOWNGRADED` (a projection receipt committing below `synchronous_commit = on`), `SESSION_REPLICATION_ROLE` (called with `session_replication_role` other than `origin`), `JOURNAL_CONTRACT_DRIFT` (the projection journal no longer meets its installed contract) |
| `40001` | `SPEC_REVISION_CHANGED` (the installed spec revision changed during the call; retry) |

# Stage 4 Custody Control Plane & Stage 5 Action Connectors

`pgcage` keeps all authorization, spend conservation, four-eyes review, delegation attenuation,
and outbox state transitions **inside PostgreSQL** behind the frozen `*_v1` SQL wire contract
([sql-contract.md](sql-contract.md)).

Stage 4 (`pgcage.control_plane`) and Stage 5 (`pgcage.connectors`) sit strictly **above** that
kernel using only Python's standard library plus `psycopg` — zero SaaS SDK bloat and zero
changes to the SQL kernel.

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                 Stage 4 — Custody Control Plane (pgcage.control_plane)       │
│  ┌──────────────────┐  ┌────────────────────┐  ┌──────────────────────────┐  │
│  │ OIDC/JWT Broker  │  │ Slack / Webhook    │  │ Fleet Monitor & 1-Click  │  │
│  │ HS256+RS256/JWKS │  │ Diff Approvals     │  │ Subtree Kill-Switch      │  │
│  │ jti replay cache │  │ display_digest     │  │ pgcage check + 1-XID     │  │
│  └────────┬─────────┘  └─────────┬──────────┘  └────────────┬─────────────┘  │
│           │                      │                          │                │
│           ▼                      ▼                          ▼                │
│     mint_*_grant_v1          decide_v1              check_manifest_v7 /      │
│                                                     revoke_subtree_v1 /      │
│                                                     revoke_grant_v1          │
│                                                                              │
│  ┌────────────────────────────────────────────────────────────────────────┐  │
│  │ External Tamper-Evident Audit Stream (audit_sink.py)                   │  │
│  │ Hash-chained NDJSON + optional HMAC + S3 Object Lock batches +         │  │
│  │ offline verify_audit_chain() (closes async-failover audit-tail gap)    │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     │
                 Frozen PostgreSQL Custody Kernel (`*_v1` SQL RPCs)
         7-login split custody · rolling pools · delegation trees · outbox
                                     │
┌────────────────────────────────────┴─────────────────────────────────────────┐
│             Stage 5 — Cross-System Action Custody Connectors                 │
│                         (pgcage.connectors)                                  │
│                                                                              │
│  claim_v1 ─► recheck_v1 ─► [lease heartbeats] ─► OutboxConnector.execute()  │
│                               │                       │                      │
│                      extend_lease_v1          provider_idem_key              │
│                                                       ▼                      │
│                  ┌────────────────────────────────────────────────────┐      │
│                  │ StripeRefundConnector  (Idempotency-Key over HTTPS)│      │
│                  │ ZendeskConnector       (external_id + audit meta)  │      │
│                  │ SignedWebhookConnector (HMAC + SSRF/TLS allowlist) │      │
│                  └──────────────────────────┬─────────────────────────┘      │
│                                             │                                │
│       ok ──► [optional record_projection_v1] ──► finish_v1                   │
│       4xx/429 deterministic ──────────────────► fail_v1(uncertain=False)     │
│       5xx / timeout / ambiguous ──────────────► fail_v1(uncertain=True)      │
│                                                  └─► RECONCILE_REQUIRED      │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## Stage 4: Custody Control Plane (`src/pgcage/control_plane/`)

### 1. OIDC / JWT Ephemeral Grant Broker (`oidc_broker.py`)

Replaces static `.env` login sprawl with short-lived, revocable `pgc1_` grants minted on demand
from verified IdP tokens:

- **Algorithms & JWKS:** Verifies `HS256` and `RS256` (exact RFC 8017 EMSA-PKCS1-v1_5 SHA-256
  against RSA JWKs >= 2048 bits, pure stdlib) with strict algorithm pinning (`alg=none` and
  key-type confusion refused). `JwksKeyStore` supports static JWKs or cached HTTPS `jwks_uri`.
- **Claim & Replay Enforcement:** Strictly validates `iss`, `aud`, `exp`, `nbf`, `iat`, `sub`,
  and single-use `jti` via `JtiReplayCache` (or a custom `ReplayStore`).
- **Declarative Role Bindings (`RoleBinding`):** Maps `(sub, groups, tenant, custom claims)`
  to either the `"agent"` lane (`mint_agent_grant_v1`) or `"approver"` lane
  (`mint_approver_grant_v1`), preserving split issuer custody (`agent_issuer` vs.
  `approver_issuer` DB logins) and never sending plaintext `pgc1_` tokens to PostgreSQL.

```python
from pgcage.control_plane import JwtVerifier, OidcGrantBroker, RoleBinding
from pgcage.v5_runtime import PgCageV1Client

verifier = JwtVerifier(
    issuer="https://idp.example.com",
    audience="pgcage-prod",
    allowed_algorithms=("RS256",),
    jwks=jwks_store,
)
broker = OidcGrantBroker(
    verifier,
    bindings=[
        RoleBinding(
            name="support-agent",
            lane="agent",
            match_groups=("support-ai",),
            scopes=("verb:refund",),
            max_ttl_seconds=300,
            pool_caps={"money": 50_000},
            delegable=True,
            max_depth=2,
        ),
    ],
    agent_issuer=PgCageV1Client(agent_issuer_dsn),
    audit_sink=audit_sink,
)
grant = broker.exchange(idp_jwt)  # grant.token is minted locally; Postgres stores sha256 only
```

### 2. Slack / Webhook Interactive Diff Approval Adapter (`approvals.py`)

Bridges `list_pending_v1` to human four-eyes reviewers and binds every decision to PostgreSQL's
cryptographic `display_digest`:

- **`render_slack_blocks(req)` / `render_webhook_payload(req)`:** Formats masked rows, dollar
  totals (`$125.00 USD`), canonical DB-verified arguments, and a visually fenced
  `untrusted_agent_summary` (stripped of control/bidi characters) alongside `Approve` / `Deny`
  actions carrying `{action_uid, decision, display_digest}`.
- **Signed Callbacks:** `ApprovalAdapter.handle_slack_callback()` verifies Slack
  `X-Slack-Signature` (`v0=<hmac>`) and `handle_webhook_callback()` verifies `sha256=<hmac>`
  within the replay window BEFORE parsing JSON, then passes `expected_display_digest` to
  `pgcage_api.decide_v1` (failing closed with `P0409 DISPLAY_DIGEST_MISMATCH` on any drift).

### 3. Fleet Drift Monitor & 1-Click Global Subtree Kill-Switch (`fleet.py`)

Operates across multiple registered `ClusterTarget`s concurrently:

- **`check_drift()`:** Runs single-transaction `pgcage check` (`check_manifest_v7`) across all
  registered clusters and returns an aggregated `FleetDriftReport` (`PASS` / `FAIL` /
  `INCOMPLETE`).
- **`kill_switch(grant_sha256, reason)`:** Executes atomic 1-XID subtree revocation across
  targets (`revoke_subtree_v1` via `<prefix>_exec`, or `revoke_grant_v1` /
  `revoke_agent_grant_v1` via `<prefix>_admin` / `<prefix>_agent_issuer`), isolating per-cluster
  network failures so an outage on one cluster never blocks revoking the rest of the fleet.

### 4. External Tamper-Evident Audit Stream (`audit_sink.py`)

Streams custody events (`grant.minted`, `approval.decided`, `fleet.kill_switch`,
`fleet.drift_check`, `connector.*`) outside PostgreSQL to close the async-failover audit-tail
gap:

- **Hash Chain + Optional HMAC:** Each NDJSON line links `prev_sha256` -> `entry_sha256` over
  canonical JSON, with optional `hmac_sha256` authentication and defense-in-depth scrubbing of
  any `pgc1_` tokens or credential fields.
- **S3 Object Lock Batches:** `ObjectLockBatchSink` emits immutable NDJSON batches with
  `Content-MD5`, `x-amz-checksum-sha256`, `x-amz-object-lock-mode` (`COMPLIANCE` /
  `GOVERNANCE`), and `x-amz-object-lock-retain-until-date`, maintaining chain linkage across
  batches. `LocalObjectLockStore` provides a local `O_CREAT|O_EXCL` WORM store for tests/air-gapped
  runs.
- **Offline Verification:** `verify_audit_chain(path_or_batches, hmac_key=...)` detects field
  tampering, deletions, insertions, reordering, or forged HMACs without touching PostgreSQL.

---

## Stage 5: Cross-System Action Custody Connectors (`src/pgcage/connectors/`)

### Crash-Safe Outbox Worker (`base.py`)

`OutboxWorker` drives the full `pgcage` outbox protocol:

| Step / Failure Mode | Kernel Call | Outcome & Safety Guarantee |
|---|---|---|
| Normal claim | `claim_v1(verb, lease_seconds)` | Obtains deterministic business-bound `provider_idem_key` (`pgcage_v1_<sha256>`). |
| Pre-dispatch check | `recheck_v1(uid, gen)` | Defers cleanly if tenant paused, subject held, or bound-row guard drifted. |
| Slow external API | Background `extend_lease_v1(uid, gen)` | Renews lease automatically while `connector.execute()` runs. |
| Provider 2xx + ref | Optional `record_projection_v1`, then `finish_v1` | Atomic receipt + app DML before marking `EXECUTED`. |
| Deterministic 4xx refusal | `fail_v1(..., permanent=True, uncertain=False)` | Releases budget (`FAILED`); provider proved no side effect ran. |
| Rate limit (HTTP 429) | `fail_v1(..., permanent=False, uncertain=False)` | Safely retries (`APPROVED`) reusing identical `provider_idem_key`. |
| Timeout / 5xx / malformed 2xx / post-dispatch projection error | `fail_v1(..., uncertain=True)` | Quarantines to **`RECONCILE_REQUIRED`**; budget stays reserved so money is never double-charged. |
| Reclaimed lease (`recovery_only=True`) | Never re-calls `execute()` | Finalizes directly if `has_projection_receipt=True`, calls optional read-only `reconcile()`, or quarantines to `RECONCILE_REQUIRED`. |

### Shipped Reference Connectors

1. **`StripeRefundConnector` (`stripe.py`):** Sends `POST /v1/refunds` (or customer balance
   credit transactions) over HTTPS with mandatory `Idempotency-Key: <provider_idem_key>` and
   pgcage metadata (`pgcage_action_uid`, `pgcage_tenant_id`, `pgcage_verb`, `pgcage_idem_key`).
2. **`ZendeskConnector` (`zendesk.py`):** Executes idempotent ticket creation / updates /
   comments with `X-PgCage-Idempotency-Key`, Zendesk's native `ticket.external_id`, and
   structured custody audit metadata.
3. **`SignedWebhookConnector` (`webhook.py`):** Dispatches signed JSON payloads to internal
   microservices with `X-PgCage-Signature: sha256=<hmac>`, `X-PgCage-Timestamp`,
   `X-PgCage-Idempotency-Key`, disabled HTTP redirects, and strict HTTPS + `allowed_hosts` +
   SSRF private/metadata IP blocking (plus `verify_webhook_signature()` for receivers).

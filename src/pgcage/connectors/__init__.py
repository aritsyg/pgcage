"""Stage 5 Cross-System Action Custody Connectors for pgcage.

Crash-safe outbox worker and external connectors layered directly on `claim_v1` ->
`provider_idem_key` -> optional `record_projection_v1` -> `finish_v1` / `fail_v1`:
- `base`: `OutboxConnector` protocol, `OutboxWorker` (with lease heartbeats and deterministic vs.
  uncertain failure classification), and SSRF-hardened stdlib HTTPS transport.
- `stripe`: Stripe refund & customer credit connector enforcing `Idempotency-Key`.
- `zendesk`: Zendesk support ticket / comment connector with `external_id` idempotency and audit metadata.
- `webhook`: HMAC-SHA256 signed microservice REST/webhook connector with strict SSRF/TLS allowlist.
"""

from .base import (
    ConnectorResult,
    HttpRequest,
    HttpResponse,
    HttpTransport,
    OutboxAction,
    OutboxConnector,
    OutboxWorker,
    ProjectorFn,
    SsrfBlockedError,
    StdlibHttpsTransport,
    TransportError,
    classify_http_failure,
    classify_transport_error,
    validate_outbound_url,
)
from .stripe import STRIPE_DEFAULT_BASE_URL, StripeRefundConnector
from .webhook import (
    WEBHOOK_PAYLOAD_SCHEMA,
    SignedWebhookConnector,
    sign_outbound_webhook,
    verify_webhook_signature,
)
from .zendesk import ZendeskConnector

__all__ = [
    "STRIPE_DEFAULT_BASE_URL",
    "WEBHOOK_PAYLOAD_SCHEMA",
    "ConnectorResult",
    "HttpRequest",
    "HttpResponse",
    "HttpTransport",
    "OutboxAction",
    "OutboxConnector",
    "OutboxWorker",
    "ProjectorFn",
    "SignedWebhookConnector",
    "SsrfBlockedError",
    "StdlibHttpsTransport",
    "StripeRefundConnector",
    "TransportError",
    "ZendeskConnector",
    "classify_http_failure",
    "classify_transport_error",
    "sign_outbound_webhook",
    "validate_outbound_url",
    "verify_webhook_signature",
]

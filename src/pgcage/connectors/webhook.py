"""Signed Internal Microservice REST/Webhook Connector for pgcage (Stage 5 Connectors).

Dispatches approved `pgcage` outbox actions to internal or partner HTTPS microservices with:
- **Cryptographic HMAC-SHA256 request signing:** `X-PgCage-Signature: sha256=<hmac>` over
  `{X-PgCage-Timestamp}.{raw_body}` plus a matching `verify_webhook_signature()` helper for
  receiving services.
- **Idempotency propagation:** `X-PgCage-Idempotency-Key: <action.provider_idem_key>` and
  `X-PgCage-Action-Uid: <action.action_uid>` on every request.
- **Strict SSRF & TLS allowlist:** requires `https://` by default, requires an explicit
  non-empty `allowed_hosts` set, blocks HTTP redirects, and blocks loopback, private,
  link-local, CGNAT, and cloud-metadata (`169.254.169.254`) IP ranges unless explicitly
  permitted via `allowed_cidrs` or `allow_private_ips=True`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from typing import Any, Callable, Collection, Mapping, Sequence

from pgcage.connectors.base import (
    ConnectorResult,
    HttpRequest,
    HttpTransport,
    OutboxAction,
    SsrfBlockedError,
    StdlibHttpsTransport,
    classify_http_failure,
    classify_transport_error,
    validate_outbound_url,
)

WEBHOOK_PAYLOAD_SCHEMA = "pgcage.outbox_webhook/v1"
_SAFE_CODE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_SAFE_REF_RE = re.compile(r"^[!-~]{1,200}$")


def sign_outbound_webhook(signing_secret: str | bytes, timestamp: int | str, body: bytes | str) -> str:
    """Compute `X-PgCage-Signature` (`sha256=<hex>`) over `{timestamp}.{body}`."""
    key = signing_secret.encode("utf-8") if isinstance(signing_secret, str) else bytes(signing_secret)
    if not key:
        raise ValueError("signing_secret must not be empty")
    raw = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    msg = str(int(timestamp)).encode("ascii") + b"." + raw
    return "sha256=" + hmac.new(key, msg, hashlib.sha256).hexdigest()


def verify_webhook_signature(
    signing_secret: str | bytes,
    timestamp: int | str,
    body: bytes | str,
    signature: str,
    *,
    max_age_seconds: int = 300,
    now: float | None = None,
) -> bool:
    """Constant-time verification helper for microservices receiving `SignedWebhookConnector` calls."""
    try:
        ts = int(str(timestamp).strip())
    except (ValueError, TypeError):
        return False
    cur = time.time() if now is None else float(now)
    if abs(cur - ts) > max(0, int(max_age_seconds)):
        return False
    if not isinstance(signature, str) or not signature.startswith("sha256="):
        return False
    expected = sign_outbound_webhook(signing_secret, ts, body)
    return hmac.compare_digest(signature.strip(), expected)


def _safe_error_code(body: bytes) -> str:
    try:
        doc = json.loads(body.decode("utf-8"))
    except Exception:
        return ""
    if not isinstance(doc, Mapping):
        return ""
    for k in ("code", "error_code", "error"):
        val = doc.get(k)
        if isinstance(val, str) and _SAFE_CODE_RE.fullmatch(val):
            return val
    return ""


class SignedWebhookConnector:
    """HMAC-SHA256 signed microservice REST/webhook connector with strict SSRF/TLS allowlist."""

    name = "webhook"

    def __init__(
        self,
        url: str | Callable[[OutboxAction], str],
        signing_secret: str | bytes,
        *,
        allowed_hosts: Collection[str],
        allowed_cidrs: Sequence[str] = (),
        allow_private_ips: bool = False,
        require_https: bool = True,
        method: str = "POST",
        extra_headers: Mapping[str, str] | None = None,
        payload_builder: Callable[[OutboxAction], Mapping[str, Any]] | None = None,
        timeout_seconds: float = 15.0,
        ref_prefix: str = "webhook:",
        transport: HttpTransport | None = None,
        dns_resolver: Callable[[str, int], Sequence[str]] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        key = signing_secret.encode("utf-8") if isinstance(signing_secret, str) else bytes(signing_secret)
        if not key:
            raise ValueError("signing_secret must not be empty")
        hosts = tuple(h.strip() for h in allowed_hosts if isinstance(h, str) and h.strip())
        if not hosts:
            raise ValueError("SignedWebhookConnector requires a non-empty allowed_hosts allowlist")
        if method.upper() not in ("POST", "PUT", "PATCH"):
            raise ValueError("method must be POST, PUT, or PATCH")
        self._url = url
        self._signing_secret = key
        self.allowed_hosts = hosts
        self.allowed_cidrs = tuple(allowed_cidrs)
        self.allow_private_ips = bool(allow_private_ips)
        self.require_https = bool(require_https)
        self.method = method.upper()
        self.extra_headers = dict(extra_headers or {})
        self._payload_builder = payload_builder
        self.timeout_seconds = float(timeout_seconds)
        self.ref_prefix = ref_prefix
        self._dns_resolver = dns_resolver
        self._clock = clock
        self._transport: HttpTransport = transport or StdlibHttpsTransport(
            require_https=self.require_https,
            allowed_hosts=self.allowed_hosts,
            allowed_cidrs=self.allowed_cidrs,
            allow_private_ips=self.allow_private_ips,
            dns_resolver=self._dns_resolver,
        )

    def __repr__(self) -> str:
        return (
            f"SignedWebhookConnector(allowed_hosts={self.allowed_hosts!r}, "
            f"require_https={self.require_https!r}, signing_secret=<redacted>)"
        )

    def _resolve_url(self, action: OutboxAction) -> str:
        target = self._url(action) if callable(self._url) else self._url
        # Always enforce SSRF/TLS allowlist BEFORE sending (even with a plugged-in custom transport!)
        validate_outbound_url(
            target,
            require_https=self.require_https,
            allowed_hosts=self.allowed_hosts,
            allowed_cidrs=self.allowed_cidrs,
            allow_private_ips=self.allow_private_ips,
            dns_resolver=self._dns_resolver,
        )
        return target

    def _default_payload(self, action: OutboxAction) -> dict[str, Any]:
        return {
            "schema_version": WEBHOOK_PAYLOAD_SCHEMA,
            "action_uid": action.action_uid,
            "tenant_id": action.tenant_id,
            "verb": action.verb,
            "pool": action.pool,
            "subject_key": action.subject_key,
            "amount": action.amount,
            "args": dict(action.args),
            "claim_generation": action.claim_generation,
            "idempotency_key": action.provider_idem_key,
        }

    def execute(self, action: OutboxAction) -> ConnectorResult:
        if not action.provider_idem_key:
            return ConnectorResult.deterministic_failure("WEBHOOK_MISSING_IDEM_KEY", permanent=True)
        try:
            target_url = self._resolve_url(action)
        except SsrfBlockedError:
            return ConnectorResult.deterministic_failure("WEBHOOK_SSRF_BLOCKED", permanent=True)
        except Exception as exc:
            return classify_transport_error(exc, provider="WEBHOOK")

        payload = dict(self._payload_builder(action)) if self._payload_builder is not None else self._default_payload(action)
        raw_body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ts = int(self._clock())
        sig = sign_outbound_webhook(self._signing_secret, ts, raw_body)

        headers = {
            **self.extra_headers,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-PgCage-Idempotency-Key": action.provider_idem_key,
            "X-PgCage-Action-Uid": action.action_uid,
            "X-PgCage-Timestamp": str(ts),
            "X-PgCage-Signature": sig,
        }
        req = HttpRequest(
            method=self.method,
            url=target_url,
            headers=headers,
            body=raw_body,
            timeout_seconds=self.timeout_seconds,
        )

        try:
            resp = self._transport.send(req)
        except Exception as exc:
            return classify_transport_error(exc, provider="WEBHOOK")

        if 200 <= resp.status < 300:
            ref: str | None = None
            header_ref = resp.header("X-External-Ref")
            if header_ref and _SAFE_REF_RE.fullmatch(header_ref.strip()):
                ref = header_ref.strip()
            if resp.body:
                try:
                    data = json.loads(resp.body.decode("utf-8"))
                except Exception:
                    if ref is None:
                        return ConnectorResult.uncertain_failure("WEBHOOK_MALFORMED_2XX_JSON")
                else:
                    if isinstance(data, Mapping):
                        for key in ("external_ref", "receipt_id", "id"):
                            val = data.get(key)
                            if isinstance(val, (str, int)) and not isinstance(val, bool):
                                candidate = str(val).strip()
                                if _SAFE_REF_RE.fullmatch(candidate):
                                    ref = candidate
                                    break
            if not ref:
                return ConnectorResult.uncertain_failure("WEBHOOK_2XX_MISSING_REF")
            final_ref = ref if ref.startswith(self.ref_prefix) else f"{self.ref_prefix}{ref}"
            return ConnectorResult.succeeded(
                final_ref,
                metadata={"http_status": resp.status, "idempotency_key": action.provider_idem_key},
            )

        code = _safe_error_code(resp.body)
        return classify_http_failure(resp.status, provider="WEBHOOK", code=code)

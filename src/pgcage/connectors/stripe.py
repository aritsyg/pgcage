"""Stripe Refund & Customer Credit Connector for pgcage (Stage 5 Connectors).

Dispatches approved `pgcage` outbox actions to Stripe over HTTPS using pure Python stdlib
(zero Stripe SDK bloat) while strictly enforcing:
- `Idempotency-Key: <action.provider_idem_key>` on every mutating POST.
- Deterministic vs. uncertain failure classification so 5xx/timeouts quarantine to
  `RECONCILE_REQUIRED` (`uncertain=True`) rather than double-refunding, while 400/402/404
  refusals fail deterministically (`uncertain=False`) and 429 retries safely with the
  exact same `Idempotency-Key`.
- Pluggable `HttpTransport` for deterministic offline and unit testing.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Callable, Mapping

from pgcage.connectors.base import (
    ConnectorResult,
    HttpRequest,
    HttpTransport,
    OutboxAction,
    StdlibHttpsTransport,
    classify_http_failure,
    classify_transport_error,
    validate_outbound_url,
)

STRIPE_DEFAULT_BASE_URL = "https://api.stripe.com"
_STRIPE_REFUND_REASONS = frozenset({"duplicate", "fraudulent", "requested_by_customer"})
_SAFE_CODE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SAFE_STRIPE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,128}$")


def _safe_stripe_error_code(body: bytes) -> str:
    try:
        doc = json.loads(body.decode("utf-8"))
    except Exception:
        return ""
    if not isinstance(doc, Mapping):
        return ""
    err = doc.get("error")
    if not isinstance(err, Mapping):
        return ""
    for field in ("code", "type"):
        val = err.get(field)
        if isinstance(val, str) and _SAFE_CODE_RE.fullmatch(val):
            return val
    return ""


class StripeRefundConnector:
    """Crash-safe Stripe refund and customer-credit connector."""

    name = "stripe"

    def __init__(
        self,
        api_key: str,
        *,
        mode: str = "refund",
        base_url: str = STRIPE_DEFAULT_BASE_URL,
        stripe_version: str = "2024-06-20",
        currency: str = "usd",
        ref_prefix: str = "stripe:",
        timeout_seconds: float = 15.0,
        target_resolver: Callable[[OutboxAction], Mapping[str, str]] | None = None,
        transport: HttpTransport | None = None,
        require_https: bool = True,
    ) -> None:
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("Stripe api_key must be a non-empty string")
        if mode not in ("refund", "customer_credit"):
            raise ValueError("mode must be 'refund' or 'customer_credit'")
        parsed = validate_outbound_url(base_url, require_https=require_https, allow_private_ips=True)
        self._api_key = api_key.strip()
        self.mode = mode
        self.base_url = base_url.rstrip("/")
        self.stripe_version = stripe_version
        self.currency = currency.lower()
        self.ref_prefix = ref_prefix
        self.timeout_seconds = float(timeout_seconds)
        self._target_resolver = target_resolver
        self._transport: HttpTransport = transport or StdlibHttpsTransport(
            require_https=require_https,
            allowed_hosts=(parsed.hostname,) if parsed.hostname else None,
        )

    def __repr__(self) -> str:
        return f"StripeRefundConnector(mode={self.mode!r}, base_url={self.base_url!r}, api_key=<redacted>)"

    def _build_request(self, action: OutboxAction) -> HttpRequest:
        if not action.provider_idem_key:
            raise ValueError("Stripe dispatch refused: missing provider_idem_key")

        amount = int(action.amount if action.amount > 0 else action.args.get("amount_cents", 0))
        if amount <= 0:
            raise ValueError("Stripe amount must be a positive integer in minor currency units")

        resolved = dict(self._target_resolver(action)) if self._target_resolver is not None else {}
        form: dict[str, str] = {
            "metadata[pgcage_action_uid]": action.action_uid,
            "metadata[pgcage_tenant_id]": action.tenant_id,
            "metadata[pgcage_verb]": action.verb,
            "metadata[pgcage_idem_key]": action.provider_idem_key,
        }
        if action.subject_key is not None:
            form["metadata[pgcage_subject_key]"] = action.subject_key[:500]

        if self.mode == "refund":
            url = f"{self.base_url}/v1/refunds"
            form["amount"] = str(amount)
            payment_intent = resolved.get("payment_intent") or action.args.get("payment_intent")
            charge = resolved.get("charge") or action.args.get("charge")
            if isinstance(payment_intent, str) and payment_intent.strip():
                form["payment_intent"] = payment_intent.strip()
            elif isinstance(charge, str) and charge.strip():
                form["charge"] = charge.strip()
            raw_reason = str(resolved.get("reason") or action.args.get("reason") or "").strip().lower()
            if raw_reason in _STRIPE_REFUND_REASONS:
                form["reason"] = raw_reason
            elif raw_reason:
                form["metadata[pgcage_reason]"] = raw_reason[:200]
        else:
            customer_id = resolved.get("customer") or action.args.get("customer") or action.args.get("customer_id")
            if not isinstance(customer_id, str) or not _SAFE_STRIPE_ID_RE.fullmatch(customer_id.strip()):
                raise ValueError("Stripe customer_credit requires a valid customer identifier")
            url = f"{self.base_url}/v1/customers/{urllib.parse.quote(customer_id.strip(), safe='')}/balance_transactions"
            # In Stripe Customer Balance Transactions, negative amounts credit the customer.
            form["amount"] = str(-amount)
            form["currency"] = str(resolved.get("currency") or action.args.get("currency") or self.currency).lower()
            desc = str(resolved.get("description") or action.args.get("reason") or f"pgcage:{action.verb}")
            form["description"] = desc[:200]

        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Idempotency-Key": action.provider_idem_key,
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        }
        if self.stripe_version:
            headers["Stripe-Version"] = self.stripe_version

        encoded_body = urllib.parse.urlencode(sorted(form.items())).encode("utf-8")
        return HttpRequest(
            method="POST",
            url=url,
            headers=headers,
            body=encoded_body,
            timeout_seconds=self.timeout_seconds,
        )

    def execute(self, action: OutboxAction) -> ConnectorResult:
        try:
            req = self._build_request(action)
        except ValueError as exc:
            return ConnectorResult.deterministic_failure(f"STRIPE_INVALID_REQUEST:{type(exc).__name__}", permanent=True)

        try:
            resp = self._transport.send(req)
        except Exception as exc:
            return classify_transport_error(exc, provider="STRIPE")

        if 200 <= resp.status < 300:
            try:
                data = json.loads(resp.body.decode("utf-8"))
            except Exception:
                return ConnectorResult.uncertain_failure("STRIPE_MALFORMED_2XX_JSON")
            obj_id = data.get("id") if isinstance(data, Mapping) else None
            if not isinstance(obj_id, str) or not _SAFE_STRIPE_ID_RE.fullmatch(obj_id):
                return ConnectorResult.uncertain_failure("STRIPE_2XX_MISSING_ID")
            return ConnectorResult.succeeded(
                f"{self.ref_prefix}{obj_id}",
                metadata={
                    "stripe_id": obj_id,
                    "status": data.get("status"),
                    "idempotency_key": action.provider_idem_key,
                },
            )

        code = _safe_stripe_error_code(resp.body)
        return classify_http_failure(resp.status, provider="STRIPE", code=code)

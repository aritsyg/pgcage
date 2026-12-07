"""Zendesk / Support Action Connector for pgcage (Stage 5 Connectors).

Executes idempotent support actions (ticket creation, ticket comments/updates, goodwill
credit/account notifications) against the Zendesk REST API over HTTPS using Python stdlib:
- Propagates `action.provider_idem_key` via BOTH `X-PgCage-Idempotency-Key` header AND
  Zendesk's native `ticket.external_id` correlation field.
- Attaches structured pgcage custody audit metadata (`pgcage_action_uid`, `pgcage_tenant_id`,
  `pgcage_verb`, `pgcage_subject_key`, `pgcage_amount`) to every support action.
- Classifies 4xx refusals as deterministic (`uncertain=False`), 429 as transient retryable,
  and 5xx/transport errors as uncertain (`uncertain=True` -> `RECONCILE_REQUIRED`).
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from typing import Any, Callable, Mapping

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

_SUBDOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SAFE_CODE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SAFE_TICKET_ID_RE = re.compile(r"^[0-9]{1,20}$")

ZendeskPayloadBuilder = Callable[[OutboxAction], tuple[str, str, Mapping[str, Any]]]


def _safe_zendesk_error_code(body: bytes) -> str:
    try:
        doc = json.loads(body.decode("utf-8"))
    except Exception:
        return ""
    if not isinstance(doc, Mapping):
        return ""
    err = doc.get("error")
    if isinstance(err, str) and _SAFE_CODE_RE.fullmatch(err):
        return err
    if isinstance(err, Mapping):
        title = err.get("title")
        if isinstance(title, str) and _SAFE_CODE_RE.fullmatch(title):
            return title
    return ""


class ZendeskConnector:
    """Idempotent Zendesk ticket / support action connector with custody audit metadata."""

    name = "zendesk"

    def __init__(
        self,
        *,
        subdomain: str | None = None,
        base_url: str | None = None,
        email: str | None = None,
        api_token: str | None = None,
        oauth_token: str | None = None,
        mode: str = "update_ticket",
        default_public_comment: bool = False,
        ref_prefix: str = "zendesk:",
        timeout_seconds: float = 15.0,
        payload_builder: ZendeskPayloadBuilder | None = None,
        transport: HttpTransport | None = None,
        require_https: bool = True,
    ) -> None:
        if subdomain is not None and base_url is not None:
            raise ValueError("pass either subdomain or base_url, not both")
        if subdomain is not None:
            sub = subdomain.strip().lower()
            if not _SUBDOMAIN_RE.fullmatch(sub):
                raise ValueError(f"invalid Zendesk subdomain: {subdomain!r}")
            resolved_base = f"https://{sub}.zendesk.com"
        elif base_url is not None:
            resolved_base = base_url.rstrip("/")
        else:
            raise ValueError("ZendeskConnector requires subdomain or base_url")

        parsed = validate_outbound_url(resolved_base, require_https=require_https, allow_private_ips=True)

        if oauth_token:
            self._auth_header = f"Bearer {oauth_token.strip()}"
        elif email and api_token:
            raw_basic = f"{email.strip()}/token:{api_token.strip()}".encode("utf-8")
            self._auth_header = "Basic " + base64.b64encode(raw_basic).decode("ascii")
        else:
            raise ValueError("ZendeskConnector requires either (email + api_token) or oauth_token")

        if mode not in ("create_ticket", "update_ticket", "add_comment"):
            raise ValueError("mode must be 'create_ticket', 'update_ticket', or 'add_comment'")

        self.base_url = resolved_base
        self.mode = mode
        self.default_public_comment = bool(default_public_comment)
        self.ref_prefix = ref_prefix
        self.timeout_seconds = float(timeout_seconds)
        self._payload_builder = payload_builder
        self._transport: HttpTransport = transport or StdlibHttpsTransport(
            require_https=require_https,
            allowed_hosts=(parsed.hostname,) if parsed.hostname else None,
        )

    def __repr__(self) -> str:
        return f"ZendeskConnector(mode={self.mode!r}, base_url={self.base_url!r}, auth=<redacted>)"

    @staticmethod
    def _audit_metadata(action: OutboxAction) -> dict[str, Any]:
        return {
            "pgcage_action_uid": action.action_uid,
            "pgcage_tenant_id": action.tenant_id,
            "pgcage_verb": action.verb,
            "pgcage_pool": action.pool,
            "pgcage_amount": action.amount,
            "pgcage_subject_key": action.subject_key,
            "pgcage_idem_key": action.provider_idem_key,
        }

    def _build_request(self, action: OutboxAction) -> HttpRequest:
        if not action.provider_idem_key:
            raise ValueError("Zendesk dispatch refused: missing provider_idem_key")

        audit_meta = self._audit_metadata(action)
        if self._payload_builder is not None:
            method, path, payload = self._payload_builder(action)
            body_dict = dict(payload)
            if "metadata" not in body_dict:
                body_dict["metadata"] = audit_meta
            url = f"{self.base_url}/{path.lstrip('/')}"
        elif self.mode == "create_ticket":
            method = "POST"
            url = f"{self.base_url}/api/v2/tickets.json"
            subject = str(action.args.get("subject") or f"[pgcage] {action.verb} ({action.action_uid[:8]})")[:200]
            comment_body = str(
                action.args.get("comment")
                or action.args.get("reason")
                or f"Executed pgcage action {action.verb} (amount={action.amount})"
            )[:4000]
            body_dict = {
                "ticket": {
                    "external_id": action.provider_idem_key,
                    "subject": subject,
                    "comment": {
                        "body": comment_body,
                        "public": bool(action.args.get("public", self.default_public_comment)),
                    },
                    "tags": ["pgcage_custody", f"pgcage_verb_{action.verb}"],
                    "metadata": audit_meta,
                }
            }
        else:
            raw_ticket = action.args.get("ticket_id") or action.args.get("ticket")
            ticket_id = str(raw_ticket).strip() if raw_ticket is not None else ""
            if not ticket_id:
                raise ValueError("Zendesk update_ticket/add_comment requires args['ticket_id'] or args['ticket']")
            # Allow numeric Zendesk ticket IDs or slug-style IDs safely URL-encoded.
            if not (_SAFE_TICKET_ID_RE.fullmatch(ticket_id) or re.fullmatch(r"^[A-Za-z0-9_-]{1,64}$", ticket_id)):
                raise ValueError("invalid Zendesk ticket identifier")
            method = "PUT"
            url = f"{self.base_url}/api/v2/tickets/{urllib.parse.quote(ticket_id, safe='')}.json"
            comment_body = str(
                action.args.get("comment")
                or action.args.get("reason")
                or f"pgcage action {action.verb} applied (amount={action.amount}, template={action.args.get('template', '')})"
            )[:4000]
            ticket_payload: dict[str, Any] = {
                "external_id": action.provider_idem_key,
                "comment": {
                    "body": comment_body,
                    "public": bool(action.args.get("public", self.default_public_comment)),
                },
                "additional_tags": ["pgcage_custody", f"pgcage_verb_{action.verb}"],
                "metadata": audit_meta,
            }
            if isinstance(action.args.get("status"), str) and action.args["status"] in (
                "new",
                "open",
                "pending",
                "hold",
                "solved",
            ):
                ticket_payload["status"] = action.args["status"]
            body_dict = {"ticket": ticket_payload}

        raw_body = json.dumps(body_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers = {
            "Authorization": self._auth_header,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-PgCage-Idempotency-Key": action.provider_idem_key,
            "X-PgCage-Action-Uid": action.action_uid,
        }
        return HttpRequest(
            method=method.upper(),
            url=url,
            headers=headers,
            body=raw_body,
            timeout_seconds=self.timeout_seconds,
        )

    def execute(self, action: OutboxAction) -> ConnectorResult:
        try:
            req = self._build_request(action)
        except ValueError as exc:
            return ConnectorResult.deterministic_failure(f"ZENDESK_INVALID_REQUEST:{type(exc).__name__}", permanent=True)

        try:
            resp = self._transport.send(req)
        except Exception as exc:
            return classify_transport_error(exc, provider="ZENDESK")

        if 200 <= resp.status < 300:
            try:
                data = json.loads(resp.body.decode("utf-8"))
            except Exception:
                return ConnectorResult.uncertain_failure("ZENDESK_MALFORMED_2XX_JSON")
            if not isinstance(data, Mapping):
                return ConnectorResult.uncertain_failure("ZENDESK_MALFORMED_2XX_JSON")
            ticket = data.get("ticket")
            audit = data.get("audit")
            ref: str | None = None
            if isinstance(audit, Mapping) and audit.get("id") is not None:
                ref = f"{self.ref_prefix}audit:{audit['id']}"
            elif isinstance(ticket, Mapping) and ticket.get("id") is not None:
                ref = f"{self.ref_prefix}ticket:{ticket['id']}"
            elif data.get("id") is not None:
                ref = f"{self.ref_prefix}{data['id']}"
            if not ref:
                return ConnectorResult.uncertain_failure("ZENDESK_2XX_MISSING_ID")
            return ConnectorResult.succeeded(
                ref,
                metadata={
                    "ticket_id": ticket.get("id") if isinstance(ticket, Mapping) else None,
                    "audit_id": audit.get("id") if isinstance(audit, Mapping) else None,
                    "idempotency_key": action.provider_idem_key,
                },
            )

        code = _safe_zendesk_error_code(resp.body)
        return classify_http_failure(resp.status, provider="ZENDESK", code=code)

"""Slack / Webhook Interactive Diff Approval Adapter for pgcage (Stage 4 Control Plane).

Renders pending four-eyes approval items (from `pgcage_api.list_pending_v1`) into Slack
Block Kit and generic JSON diff approval payloads — including masked rows, formatted dollar
totals, and a clearly fenced untrusted agent summary — and verifies cryptographically signed
Slack/HMAC webhook callbacks strictly bound to `display_digest` before calling
`pgcage_api.decide_v1`.

Security invariants:
- **Strict `display_digest` binding:** callbacks without a valid 64-hex `display_digest` are
  refused before touching PostgreSQL; `decide_v1` is ALWAYS invoked with
  `expected_display_digest=<digest>` so TOCTOU / tampered UI payloads fail closed (`P0409`).
- **Signature-first verification:** Slack `v0=<hmac>` and generic `sha256=<hmac>` signatures
  and timestamp replay windows are verified in constant time BEFORE parsing callback JSON.
- **Untrusted agent summary fencing:** free-text summaries from agents are stripped of control
  and bidi characters, length-bounded, and visually isolated from Postgres-authoritative fields.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Sequence

from pgcage.control_plane.audit_sink import AuditSink
from pgcage.error_codes import sanitize_text_line
from pgcage.v5_runtime import PgCageV1Client

APPROVAL_PAYLOAD_SCHEMA = "pgcage.approval_request/v1"
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_VALID_DECISIONS = frozenset({"APPROVED", "DENIED"})
_DECISION_ALIASES = {
    "approve": "APPROVED",
    "approved": "APPROVED",
    "deny": "DENIED",
    "denied": "DENIED",
    "reject": "DENIED",
}
_MAX_SUMMARY_CHARS = 500
_MAX_MASKED_ROWS = 10


class CallbackVerificationError(ValueError):
    """Raised when an approval callback fails signature, freshness, or payload validation."""


def format_amount(amount: int | None, *, unit: str = "cents", currency: str = "USD") -> str:
    """Format an integer action amount for human reviewers."""
    if amount is None:
        return "0"
    if unit == "cents":
        sign = "-" if amount < 0 else ""
        abs_amt = abs(int(amount))
        dollars, cents = divmod(abs_amt, 100)
        symbol = "$" if currency.upper() == "USD" else ""
        return f"{sign}{symbol}{dollars:,}.{cents:02d} {currency.upper()}".strip()
    return f"{int(amount):,} {unit}".strip()


def _sanitize_untrusted_summary(text: str | None) -> str | None:
    if text is None:
        return None
    cleaned = sanitize_text_line(str(text), limit=_MAX_SUMMARY_CHARS)
    return cleaned if cleaned else None


def _sanitize_row(row: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in row.items():
        key = sanitize_text_line(str(k), limit=64)
        if isinstance(v, str):
            out[key] = sanitize_text_line(v, limit=160)
        elif isinstance(v, (int, float, bool)) or v is None:
            out[key] = v
        else:
            out[key] = sanitize_text_line(json.dumps(v, sort_keys=True), limit=160)
    return out


@dataclass(frozen=True)
class ApprovalRequest:
    """Authoritative pending action plus optional masked context and untrusted agent summary."""

    action_uid: str
    tenant_id: str
    verb: str
    amount: int
    display_digest: str
    args: dict[str, Any] = field(default_factory=dict)
    subject_key: str | None = None
    requested_by: str | None = None
    on_behalf_of: str | None = None
    expires_at: str | None = None
    amount_unit: str = "cents"
    currency: str = "USD"
    masked_rows: tuple[dict[str, Any], ...] = ()
    untrusted_agent_summary: str | None = None

    def __post_init__(self) -> None:
        if not _UUID_RE.fullmatch(str(self.action_uid)):
            raise ValueError(f"invalid action_uid: {self.action_uid!r}")
        if not _HEX64_RE.fullmatch(str(self.display_digest)):
            raise ValueError("display_digest must be a 64-character hex string")

    @property
    def formatted_amount(self) -> str:
        return format_amount(self.amount, unit=self.amount_unit, currency=self.currency)

    @classmethod
    def from_pending_item(
        cls,
        item: Mapping[str, Any],
        *,
        masked_rows: Sequence[Mapping[str, Any]] | None = None,
        untrusted_agent_summary: str | None = None,
        amount_unit: str = "cents",
        currency: str = "USD",
    ) -> "ApprovalRequest":
        rows = tuple(_sanitize_row(r) for r in (masked_rows or ())[:_MAX_MASKED_ROWS])
        return cls(
            action_uid=str(item["action_uid"]),
            tenant_id=str(item.get("tenant_id") or "_"),
            verb=str(item["verb"]),
            amount=int(item.get("amount") or 0),
            display_digest=str(item["display_digest"]).lower(),
            args=dict(item.get("args") or {}),
            subject_key=str(item["subject_key"]) if item.get("subject_key") is not None else None,
            requested_by=str(item["requested_by"]) if item.get("requested_by") is not None else None,
            on_behalf_of=str(item["on_behalf_of"]) if item.get("on_behalf_of") is not None else None,
            expires_at=str(item["expires_at"]) if item.get("expires_at") is not None else None,
            amount_unit=amount_unit,
            currency=currency,
            masked_rows=rows,
            untrusted_agent_summary=_sanitize_untrusted_summary(untrusted_agent_summary),
        )


def _button_value(req: ApprovalRequest, decision: str) -> str:
    return json.dumps(
        {
            "action_uid": req.action_uid,
            "decision": decision,
            "display_digest": req.display_digest.lower(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def render_slack_blocks(
    req: ApprovalRequest,
    *,
    callback_id: str = "pgcage_approval_v1",
) -> dict[str, Any]:
    """Render an `ApprovalRequest` as a Slack Block Kit interactive diff message."""
    fallback = f"pgcage approval required: {req.verb} ({req.formatted_amount}) for tenant {req.tenant_id}"
    fields = [
        {"type": "mrkdwn", "text": f"*Verb:*\n`{sanitize_text_line(req.verb, limit=80)}`"},
        {"type": "mrkdwn", "text": f"*Total:*\n*{req.formatted_amount}*"},
        {"type": "mrkdwn", "text": f"*Tenant:*\n`{sanitize_text_line(req.tenant_id, limit=80)}`"},
        {"type": "mrkdwn", "text": f"*Action UID:*\n`{req.action_uid}`"},
    ]
    if req.subject_key is not None:
        fields.append({"type": "mrkdwn", "text": f"*Subject:*\n`{sanitize_text_line(req.subject_key, limit=120)}`"})
    if req.requested_by is not None:
        fields.append({"type": "mrkdwn", "text": f"*Requested By:*\n`{sanitize_text_line(req.requested_by, limit=80)}`"})
    if req.on_behalf_of is not None:
        fields.append({"type": "mrkdwn", "text": f"*On Behalf Of:*\n`{sanitize_text_line(req.on_behalf_of, limit=80)}`"})
    if req.expires_at is not None:
        fields.append({"type": "mrkdwn", "text": f"*Expires At:*\n`{sanitize_text_line(req.expires_at, limit=64)}`"})

    blocks: list[dict[str, Any]] = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"Approval Required: {sanitize_text_line(req.verb, limit=60)} ({req.formatted_amount})"[:150],
                "emoji": False,
            },
        },
        {
            "type": "section",
            "fields": fields[:10],
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": "*Canonical Action Arguments (DB-verified):*\n```"
                + json.dumps(req.args, sort_keys=True, separators=(",", ":"))[:1500]
                + "```",
            },
        },
    ]

    if req.masked_rows:
        preview_lines = [json.dumps(r, sort_keys=True, separators=(",", ":")) for r in req.masked_rows[:_MAX_MASKED_ROWS]]
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Masked Row Context ({len(req.masked_rows)} row(s)):*\n```"
                    + "\n".join(preview_lines)[:1500]
                    + "```",
                },
            }
        )

    summary = _sanitize_untrusted_summary(req.untrusted_agent_summary)
    if summary:
        blocks.append({"type": "divider"})
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        "*Untrusted Agent Summary* _(unverified free text — verify structured fields above)_:\n"
                        f"> {summary}"
                    ),
                },
            }
        )

    blocks.append(
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": f"Digest bound to `decide_v1`: `{req.display_digest.lower()}`",
                }
            ],
        }
    )

    blocks.append(
        {
            "type": "actions",
            "block_id": f"{callback_id}:{req.action_uid}",
            "elements": [
                {
                    "type": "button",
                    "action_id": "pgcage_approve",
                    "style": "primary",
                    "text": {"type": "plain_text", "text": "Approve", "emoji": False},
                    "value": _button_value(req, "APPROVED"),
                },
                {
                    "type": "button",
                    "action_id": "pgcage_deny",
                    "style": "danger",
                    "text": {"type": "plain_text", "text": "Deny", "emoji": False},
                    "value": _button_value(req, "DENIED"),
                },
            ],
        }
    )
    return {"text": fallback, "blocks": blocks}


def render_webhook_payload(req: ApprovalRequest) -> dict[str, Any]:
    """Render an `ApprovalRequest` as a clean generic JSON interactive diff approval payload."""
    summary = _sanitize_untrusted_summary(req.untrusted_agent_summary)
    return {
        "schema_version": APPROVAL_PAYLOAD_SCHEMA,
        "action_uid": req.action_uid,
        "display_digest": req.display_digest.lower(),
        "structured_diff": {
            "tenant_id": req.tenant_id,
            "verb": req.verb,
            "amount": req.amount,
            "amount_unit": req.amount_unit,
            "currency": req.currency,
            "formatted_amount": req.formatted_amount,
            "subject_key": req.subject_key,
            "requested_by": req.requested_by,
            "on_behalf_of": req.on_behalf_of,
            "expires_at": req.expires_at,
            "args": dict(req.args),
            "masked_rows": [dict(r) for r in req.masked_rows],
        },
        "untrusted_agent_summary": {
            "trusted": False,
            "warning": "Untrusted agent-authored text; verify structured_diff and display_digest.",
            "text": summary,
        },
        "actions": [
            {
                "id": "approve",
                "label": "Approve",
                "decision": "APPROVED",
                "payload": {
                    "action_uid": req.action_uid,
                    "decision": "APPROVED",
                    "display_digest": req.display_digest.lower(),
                },
            },
            {
                "id": "deny",
                "label": "Deny",
                "decision": "DENIED",
                "payload": {
                    "action_uid": req.action_uid,
                    "decision": "DENIED",
                    "display_digest": req.display_digest.lower(),
                },
            },
        ],
    }


# ---------------------------------------------------------------------------
# Cryptographic Callback Signing & Verification
# ---------------------------------------------------------------------------

def _secret_bytes(secret: str | bytes) -> bytes:
    raw = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if not raw:
        raise ValueError("signing secret must not be empty")
    return raw


def _parse_timestamp(timestamp: str | int | float, *, max_age_seconds: int, now: float | None) -> int:
    try:
        ts = int(str(timestamp).strip())
    except (ValueError, TypeError):
        raise CallbackVerificationError("invalid callback timestamp") from None
    cur = time.time() if now is None else float(now)
    if abs(cur - ts) > max(0, int(max_age_seconds)):
        raise CallbackVerificationError("callback timestamp outside replay window")
    return ts


def sign_slack_request(signing_secret: str | bytes, timestamp: str | int, body: bytes | str) -> str:
    """Compute a Slack `X-Slack-Signature` (`v0=<hex>`) over `v0:{timestamp}:{body}`."""
    raw_body = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    basestring = b"v0:" + str(int(timestamp)).encode("ascii") + b":" + raw_body
    digest = hmac.new(_secret_bytes(signing_secret), basestring, hashlib.sha256).hexdigest()
    return f"v0={digest}"


def verify_slack_signature(
    signing_secret: str | bytes,
    timestamp: str | int,
    body: bytes | str,
    signature: str,
    *,
    max_age_seconds: int = 300,
    now: float | None = None,
) -> None:
    """Verify Slack `X-Slack-Signature` and `X-Slack-Request-Timestamp` in constant time."""
    ts = _parse_timestamp(timestamp, max_age_seconds=max_age_seconds, now=now)
    if not isinstance(signature, str) or not signature.startswith("v0="):
        raise CallbackVerificationError("missing or malformed Slack signature header")
    expected = sign_slack_request(signing_secret, ts, body)
    if not hmac.compare_digest(signature.strip(), expected):
        raise CallbackVerificationError("Slack signature mismatch")


def sign_webhook_callback(signing_secret: str | bytes, timestamp: str | int, body: bytes | str) -> str:
    """Compute a generic HMAC-SHA256 webhook signature (`sha256=<hex>`) over `{ts}.{body}`."""
    raw_body = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    basestring = str(int(timestamp)).encode("ascii") + b"." + raw_body
    digest = hmac.new(_secret_bytes(signing_secret), basestring, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_hmac_callback(
    signing_secret: str | bytes,
    timestamp: str | int,
    body: bytes | str,
    signature: str,
    *,
    max_age_seconds: int = 300,
    now: float | None = None,
) -> None:
    """Verify generic HMAC-SHA256 webhook signature (`sha256=<hex>`) and replay window."""
    ts = _parse_timestamp(timestamp, max_age_seconds=max_age_seconds, now=now)
    if not isinstance(signature, str) or not signature.startswith("sha256="):
        raise CallbackVerificationError("missing or malformed HMAC signature header")
    expected = sign_webhook_callback(signing_secret, ts, body)
    if not hmac.compare_digest(signature.strip(), expected):
        raise CallbackVerificationError("HMAC callback signature mismatch")


# ---------------------------------------------------------------------------
# Approval Callback Adapter -> `pgcage_api.decide_v1`
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ApprovalDecisionResult:
    action_uid: str
    decision: str
    display_digest: str
    reviewer: str | None
    reason: str
    channel: str
    reply: dict[str, Any]


def _normalize_decision(raw: Any) -> str:
    if not isinstance(raw, str):
        raise CallbackVerificationError("decision must be a string")
    norm = _DECISION_ALIASES.get(raw.strip().lower())
    if norm not in _VALID_DECISIONS:
        raise CallbackVerificationError(f"unsupported approval decision: {raw!r}")
    return norm


def _strict_parse_json_obj(raw: str | bytes) -> dict[str, Any]:
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    try:
        obj = json.loads(text)
    except Exception as exc:
        raise CallbackVerificationError(f"invalid callback JSON: {exc}") from None
    if not isinstance(obj, dict):
        raise CallbackVerificationError("callback payload must be a JSON object")
    return obj


class ApprovalAdapter:
    """Bridges signed Slack / generic webhook callbacks to `pgcage_api.decide_v1` with digest binding."""

    def __init__(
        self,
        approver_client: PgCageV1Client,
        *,
        slack_signing_secret: str | bytes | None = None,
        webhook_signing_secret: str | bytes | None = None,
        max_age_seconds: int = 300,
        audit_sink: AuditSink | None = None,
        cluster_id: str | None = None,
    ) -> None:
        self.approver_client = approver_client
        self._slack_secret = _secret_bytes(slack_signing_secret) if slack_signing_secret is not None else None
        self._webhook_secret = _secret_bytes(webhook_signing_secret) if webhook_signing_secret is not None else None
        self.max_age_seconds = max(0, int(max_age_seconds))
        self.audit_sink = audit_sink
        self.cluster_id = cluster_id

    def fetch_pending(
        self,
        approver_token: str,
        *,
        verb: str | None = None,
        limit: int = 50,
        amount_unit: str = "cents",
        currency: str = "USD",
    ) -> list[ApprovalRequest]:
        """Fetch pending approvals from Postgres via `list_pending_v1` and wrap as `ApprovalRequest`s."""
        resp = self.approver_client.list_pending(approver_token, verb=verb, limit=limit)
        items = resp.get("items") or []
        return [
            ApprovalRequest.from_pending_item(item, amount_unit=amount_unit, currency=currency)
            for item in items
        ]

    def _resolve_token(
        self,
        *,
        approver_token: str | None,
        token_resolver: Callable[[str | None, Mapping[str, Any]], str] | None,
        reviewer: str | None,
        payload: Mapping[str, Any],
    ) -> str:
        if approver_token is not None:
            return approver_token
        if token_resolver is not None:
            return token_resolver(reviewer, payload)
        raise CallbackVerificationError("either approver_token or token_resolver must be provided")

    def _commit_decision(
        self,
        *,
        approver_token: str,
        action_uid: Any,
        decision_raw: Any,
        display_digest: Any,
        reason: str,
        reviewer: str | None,
        channel: str,
        now: float | None,
    ) -> ApprovalDecisionResult:
        if not isinstance(action_uid, str) or not _UUID_RE.fullmatch(action_uid):
            raise CallbackVerificationError("callback missing valid UUID action_uid")
        if not isinstance(display_digest, str) or not _HEX64_RE.fullmatch(display_digest):
            raise CallbackVerificationError("callback missing required 64-hex display_digest")
        digest = display_digest.lower()
        decision = _normalize_decision(decision_raw)
        clean_reason = sanitize_text_line(reason, limit=240)
        reply = self.approver_client.decide(
            approver_token,
            action_uid,
            decision,
            clean_reason,
            expected_display_digest=digest,
        )
        ts = time.time() if now is None else float(now)
        if self.audit_sink is not None:
            self.audit_sink.emit(
                "approval.decided",
                {
                    "channel": channel,
                    "action_uid": action_uid,
                    "decision": decision,
                    "display_digest": digest,
                    "reviewer": reviewer,
                    "approved_by": reply.get("approved_by") if isinstance(reply, Mapping) else None,
                    "reason": clean_reason,
                    "status": reply.get("decision") or reply.get("status") if isinstance(reply, Mapping) else None,
                },
                cluster_id=self.cluster_id,
                tenant_id=reply.get("tenant_id") if isinstance(reply, Mapping) else None,
                actor=reviewer,
                ts=datetime.fromtimestamp(ts, tz=timezone.utc),
            )
        return ApprovalDecisionResult(
            action_uid=action_uid,
            decision=decision,
            display_digest=digest,
            reviewer=reviewer,
            reason=clean_reason,
            channel=channel,
            reply=dict(reply) if isinstance(reply, Mapping) else {},
        )

    def handle_slack_callback(
        self,
        body: bytes | str,
        *,
        timestamp: str | int,
        signature: str,
        approver_token: str | None = None,
        token_resolver: Callable[[str | None, Mapping[str, Any]], str] | None = None,
        now: float | None = None,
    ) -> ApprovalDecisionResult:
        """Verify a signed Slack Block Kit interaction callback and call `decide_v1` bound to `display_digest`."""
        if self._slack_secret is None:
            raise CallbackVerificationError("slack_signing_secret is not configured")
        raw_body = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        verify_slack_signature(
            self._slack_secret,
            timestamp,
            raw_body,
            signature,
            max_age_seconds=self.max_age_seconds,
            now=now,
        )
        # Slack sends either `payload=<url-encoded JSON>` (form) or raw JSON.
        text = raw_body.decode("utf-8")
        if text.lstrip().startswith("{"):
            outer = _strict_parse_json_obj(text)
        else:
            parsed_form = urllib.parse.parse_qs(text, keep_blank_values=False, strict_parsing=False)
            payload_list = parsed_form.get("payload")
            if not payload_list or len(payload_list) != 1:
                raise CallbackVerificationError("Slack form body missing single 'payload' field")
            outer = _strict_parse_json_obj(payload_list[0])

        actions = outer.get("actions")
        if not isinstance(actions, list) or not actions or not isinstance(actions[0], Mapping):
            raise CallbackVerificationError("Slack interactive payload missing actions[0]")
        action_obj = actions[0]
        raw_value = action_obj.get("value")
        if not isinstance(raw_value, str) or not raw_value.strip():
            raise CallbackVerificationError("Slack action missing JSON value")
        value = _strict_parse_json_obj(raw_value)

        user_obj = outer.get("user") if isinstance(outer.get("user"), Mapping) else {}
        reviewer_raw = user_obj.get("username") or user_obj.get("name") or user_obj.get("id")
        reviewer = sanitize_text_line(str(reviewer_raw), limit=128) if reviewer_raw else None
        reason = str(value.get("reason") or f"slack:{reviewer or 'unknown'}")

        token = self._resolve_token(
            approver_token=approver_token,
            token_resolver=token_resolver,
            reviewer=reviewer,
            payload=outer,
        )
        return self._commit_decision(
            approver_token=token,
            action_uid=value.get("action_uid"),
            decision_raw=value.get("decision"),
            display_digest=value.get("display_digest"),
            reason=reason,
            reviewer=reviewer,
            channel="slack",
            now=now,
        )

    def handle_webhook_callback(
        self,
        body: bytes | str,
        *,
        timestamp: str | int,
        signature: str,
        approver_token: str | None = None,
        token_resolver: Callable[[str | None, Mapping[str, Any]], str] | None = None,
        now: float | None = None,
    ) -> ApprovalDecisionResult:
        """Verify a generic HMAC-SHA256 approval callback and call `decide_v1` bound to `display_digest`."""
        if self._webhook_secret is None:
            raise CallbackVerificationError("webhook_signing_secret is not configured")
        raw_body = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        verify_hmac_callback(
            self._webhook_secret,
            timestamp,
            raw_body,
            signature,
            max_age_seconds=self.max_age_seconds,
            now=now,
        )
        payload = _strict_parse_json_obj(raw_body)
        reviewer_raw = payload.get("reviewer") or payload.get("actor")
        reviewer = sanitize_text_line(str(reviewer_raw), limit=128) if reviewer_raw else None
        reason = str(payload.get("reason") or f"webhook:{reviewer or 'unknown'}")

        token = self._resolve_token(
            approver_token=approver_token,
            token_resolver=token_resolver,
            reviewer=reviewer,
            payload=payload,
        )
        return self._commit_decision(
            approver_token=token,
            action_uid=payload.get("action_uid"),
            decision_raw=payload.get("decision"),
            display_digest=payload.get("display_digest"),
            reason=reason,
            reviewer=reviewer,
            channel="webhook",
            now=now,
        )

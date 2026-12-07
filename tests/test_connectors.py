"""Unit and live PostgreSQL 18.7 E2E tests for Stage 5 Action Custody Connectors."""

from __future__ import annotations

import json
import time
import urllib.parse
from typing import Any

import psycopg
import pytest

from pgcage.compiler import compile_spec, introspect_spec_tables
from pgcage.connectors import (
    HttpRequest,
    HttpResponse,
    OutboxAction,
    OutboxWorker,
    SignedWebhookConnector,
    SsrfBlockedError,
    StripeRefundConnector,
    TransportError,
    ZendeskConnector,
    classify_http_failure,
    validate_outbound_url,
    verify_webhook_signature,
)
from pgcage.control_plane import InMemoryAuditSink, verify_audit_chain
from pgcage.installer import LoginPasswords, install_v5
from pgcage.pg_harness import create_ephemeral_pg
from pgcage.spec import load_preset
from pgcage.tokens import new_token
from pgcage.v5_runtime import PgCageV1Client, project_and_record_atomically


class FakeTransport:
    """Deterministic programmable HTTP transport recording every outbound request."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.requests: list[HttpRequest] = []

    def send(self, request: HttpRequest) -> HttpResponse:
        self.requests.append(request)
        res = self._handler(request)
        if isinstance(res, BaseException):
            raise res
        return res


def _sample_action(**overrides: Any) -> OutboxAction:
    base: dict[str, Any] = {
        "action_id": 1,
        "action_uid": "11111111-2222-4333-8444-555555555555",
        "verb": "refund_invoice",
        "tenant_id": "11111111-1111-4111-8111-111111111111",
        "pool": "money_out",
        "amount": 2500,
        "args": {"amount_cents": 2500, "reason": "requested_by_customer", "payment_intent": "pi_3ABC"},
        "claim_generation": 1,
        "provider_idem_key": "pgcage_v1_" + "a" * 64,
        "subject_key": "1|u:36:11111111-1111-4111-8111-111111111111|u:36:22222222-2222-4222-8222-222222222222",
    }
    base.update(overrides)
    return OutboxAction.from_claim(base)


# ---------------------------------------------------------------------------
# Offline Unit Tests — Failure Classification, SSRF Guard, and Connectors
# ---------------------------------------------------------------------------


def test_http_failure_classification_deterministic_vs_uncertain() -> None:
    # Deterministic permanent 4xx
    r402 = classify_http_failure(402, provider="STRIPE", code="charge_already_refunded")
    assert r402.ok is False and r402.permanent is True and r402.uncertain is False

    # Deterministic transient 429 (safe to retry with identical provider_idem_key)
    r429 = classify_http_failure(429, provider="STRIPE")
    assert r429.ok is False and r429.permanent is False and r429.uncertain is False

    # Uncertain 5xx & 408 -> RECONCILE_REQUIRED (never blindly double-charge!)
    for status in (408, 500, 502, 503, 504):
        r = classify_http_failure(status, provider="STRIPE")
        assert r.ok is False and r.uncertain is True


def test_ssrf_and_tls_url_validation() -> None:
    # Plain HTTP rejected by default
    with pytest.raises(SsrfBlockedError, match="https"):
        validate_outbound_url("http://hooks.internal.example/v1", allowed_hosts=("hooks.internal.example",))

    # Disallowed host rejected
    with pytest.raises(SsrfBlockedError, match="allowed_hosts"):
        validate_outbound_url(
            "https://evil.example/v1",
            allowed_hosts=("hooks.internal.example",),
            dns_resolver=lambda _h, _p: ["93.184.216.34"],
        )

    # Cloud metadata IP 169.254.169.254 and loopback 127.0.0.1 rejected!
    for blocked_ip in ("169.254.169.254", "127.0.0.1", "10.0.0.5", "::1", "fe80::1", "100.64.0.1"):
        with pytest.raises(SsrfBlockedError, match="blocked IP"):
            validate_outbound_url(
                "https://hooks.internal.example/v1",
                allowed_hosts=("hooks.internal.example",),
                dns_resolver=lambda _h, _p, ip=blocked_ip: [ip],
            )

    # Explicit internal VPC CIDR allowlist permits that range while still blocking metadata IP
    validate_outbound_url(
        "https://hooks.internal.example/v1",
        allowed_hosts=("hooks.internal.example",),
        allowed_cidrs=("10.20.0.0/16",),
        dns_resolver=lambda _h, _p: ["10.20.1.15"],
    )
    with pytest.raises(SsrfBlockedError, match="blocked IP"):
        validate_outbound_url(
            "https://hooks.internal.example/v1",
            allowed_hosts=("hooks.internal.example",),
            allowed_cidrs=("10.20.0.0/16",),
            dns_resolver=lambda _h, _p: ["169.254.169.254"],
        )


def test_stripe_connector_idempotency_key_and_error_modes() -> None:
    action = _sample_action()

    # 1. Success path: verifies Idempotency-Key header, form body, and metadata
    transport_ok = FakeTransport(
        lambda _req: HttpResponse(status=200, body=json.dumps({"id": "re_12345", "status": "succeeded"}).encode())
    )
    stripe = StripeRefundConnector("sk_test_secret_never_logged", transport=transport_ok)
    assert "sk_test_secret_never_logged" not in repr(stripe)

    res = stripe.execute(action)
    assert res.ok is True
    assert res.external_ref == "stripe:re_12345"
    req = transport_ok.requests[0]
    assert req.url == "https://api.stripe.com/v1/refunds"
    assert req.headers["Idempotency-Key"] == action.provider_idem_key
    form = dict(urllib.parse.parse_qsl(req.body.decode("utf-8")))
    assert form["amount"] == "2500"
    assert form["payment_intent"] == "pi_3ABC"
    assert form["reason"] == "requested_by_customer"
    assert form["metadata[pgcage_action_uid]"] == action.action_uid

    # 2. Customer credit mode sends negative amount to balance_transactions
    credit_action = _sample_action(
        verb="issue_account_credit",
        amount=1500,
        args={"amount_cents": 1500, "customer": "cus_999", "reason": "outage"},
    )
    transport_credit = FakeTransport(
        lambda _req: HttpResponse(status=200, body=json.dumps({"id": "cbtxn_777"}).encode())
    )
    stripe_credit = StripeRefundConnector("sk_test_xyz", mode="customer_credit", transport=transport_credit)
    res_credit = stripe_credit.execute(credit_action)
    assert res_credit.ok is True and res_credit.external_ref == "stripe:cbtxn_777"
    assert transport_credit.requests[0].url == "https://api.stripe.com/v1/customers/cus_999/balance_transactions"
    credit_form = dict(urllib.parse.parse_qsl(transport_credit.requests[0].body.decode("utf-8")))
    assert credit_form["amount"] == "-1500"

    # 3. Deterministic 402 refusal -> uncertain=False, permanent=True
    transport_402 = FakeTransport(
        lambda _req: HttpResponse(
            status=402,
            body=json.dumps({"error": {"type": "card_error", "code": "charge_already_refunded", "message": "raw"}}).encode(),
        )
    )
    res_402 = StripeRefundConnector("sk_test_xyz", transport=transport_402).execute(action)
    assert res_402.ok is False and res_402.permanent is True and res_402.uncertain is False
    assert "charge_already_refunded" in res_402.error

    # 4. Network timeout -> uncertain=True (RECONCILE_REQUIRED)
    transport_timeout = FakeTransport(lambda _req: TransportError("read timed out", uncertain=True, code="TRANSPORT_TIMEOUT"))
    res_to = StripeRefundConnector("sk_test_xyz", transport=transport_timeout).execute(action)
    assert res_to.ok is False and res_to.uncertain is True


def test_zendesk_connector_idempotency_and_audit_metadata() -> None:
    action = _sample_action(
        verb="send_customer_email",
        amount=0,
        args={"ticket": "4201", "template": "refund_issued", "comment": "Refund processed"},
    )
    transport = FakeTransport(
        lambda _req: HttpResponse(status=200, body=json.dumps({"ticket": {"id": 4201}, "audit": {"id": 99001}}).encode())
    )
    zd = ZendeskConnector(
        subdomain="acme-support",
        email="bot@acme.io",
        api_token="zd-secret-token",
        mode="update_ticket",
        transport=transport,
    )
    assert "zd-secret-token" not in repr(zd)

    res = zd.execute(action)
    assert res.ok is True
    assert res.external_ref == "zendesk:audit:99001"
    req = transport.requests[0]
    assert req.url == "https://acme-support.zendesk.com/api/v2/tickets/4201.json"
    assert req.headers["X-PgCage-Idempotency-Key"] == action.provider_idem_key
    body = json.loads(req.body.decode("utf-8"))
    assert body["ticket"]["external_id"] == action.provider_idem_key
    assert body["ticket"]["metadata"]["pgcage_action_uid"] == action.action_uid


def test_signed_webhook_connector_hmac_and_ssrf_enforcement() -> None:
    action = _sample_action(verb="notify_partner", amount=0, args={"endpoint": "crm_sync", "event": "refund_requested"})
    secret = "microservice-hmac-signing-secret"
    transport = FakeTransport(
        lambda _req: HttpResponse(status=202, body=json.dumps({"receipt_id": "rcpt_8821"}).encode())
    )
    hook = SignedWebhookConnector(
        "https://crm.internal.example/hooks/pgcage",
        signing_secret=secret,
        allowed_hosts=("crm.internal.example",),
        dns_resolver=lambda _h, _p: ["93.184.216.34"],
        transport=transport,
        clock=lambda: 1_800_000_000.0,
    )
    assert secret not in repr(hook)

    res = hook.execute(action)
    assert res.ok is True
    assert res.external_ref == "webhook:rcpt_8821"
    req = transport.requests[0]
    assert req.headers["X-PgCage-Idempotency-Key"] == action.provider_idem_key
    assert verify_webhook_signature(
        secret,
        req.headers["X-PgCage-Timestamp"],
        req.body,
        req.headers["X-PgCage-Signature"],
        now=1_800_000_010.0,
    )
    # Tampering with body fails signature verification
    assert not verify_webhook_signature(
        secret,
        req.headers["X-PgCage-Timestamp"],
        req.body + b" ",
        req.headers["X-PgCage-Signature"],
        now=1_800_000_010.0,
    )

    # Dynamic URL resolving to blocked metadata IP is stopped BEFORE sending!
    ssrf_transport = FakeTransport(lambda _req: AssertionError("must never be called"))
    ssrf_hook = SignedWebhookConnector(
        lambda _a: "https://crm.internal.example/hooks/pgcage",
        signing_secret=secret,
        allowed_hosts=("crm.internal.example",),
        dns_resolver=lambda _h, _p: ["169.254.169.254"],
        transport=ssrf_transport,
    )
    res_ssrf = ssrf_hook.execute(action)
    assert res_ssrf.ok is False and res_ssrf.permanent is True and res_ssrf.uncertain is False
    assert res_ssrf.error == "WEBHOOK_SSRF_BLOCKED"
    assert ssrf_transport.requests == []


def test_outbox_worker_recovery_reconcile_projection_failure_and_recheck_defer() -> None:
    from pgcage.connectors import ConnectorResult

    class FakeWorkerClient:
        def __init__(self, items: list[dict[str, Any]], recheck_reply: dict[str, Any] | None = None) -> None:
            self.items = list(items)
            self.recheck_reply = recheck_reply or {"ok": True}
            self.finished: list[tuple[str, int, str]] = []
            self.failed: list[tuple[str, int, str, bool, bool]] = []

        def claim(self, verb: str, lease_seconds: int = 30) -> dict[str, Any] | None:
            return self.items.pop(0) if self.items else None

        def recheck(self, uid: str, gen: int) -> dict[str, Any]:
            return dict(self.recheck_reply)

        def extend_lease(self, uid: str, gen: int, extend_seconds: int = 30) -> bool:
            return True

        def finish(self, uid: str, gen: int, external_ref: str) -> bool:
            self.finished.append((uid, gen, external_ref))
            return True

        def fail(self, uid: str, gen: int, error: str, *, permanent: bool = False, uncertain: bool = True) -> str:
            self.failed.append((uid, gen, error, permanent, uncertain))
            return "RECONCILE_REQUIRED" if uncertain else ("FAILED" if permanent else "APPROVED")

    # 1. recovery_only with a connector implementing read-only reconcile(): NEVER calls execute()!
    exec_called = False
    rec_called = False

    class ReconcilingConnector:
        name = "reconciler"

        def execute(self, action: OutboxAction) -> ConnectorResult:
            nonlocal exec_called
            exec_called = True
            return ConnectorResult.succeeded("should-not-run")

        def reconcile(self, action: OutboxAction) -> ConnectorResult:
            nonlocal rec_called
            rec_called = True
            return ConnectorResult.succeeded(f"reconciled:{action.provider_idem_key[:16]}")

    rec_item = {
        "action_uid": "11111111-2222-4333-8444-555555555555",
        "verb": "refund_invoice",
        "tenant_id": "t1",
        "pool": "money",
        "amount": 500,
        "args": {},
        "claim_generation": 2,
        "provider_idem_key": "pgcage_v1_" + "c" * 64,
        "recovery_only": True,
        "has_projection_receipt": False,
        "projection_provider_ref": None,
    }
    fc1 = FakeWorkerClient([rec_item])
    w1 = OutboxWorker(client=fc1, connectors={"refund_invoice": ReconcilingConnector()})  # type: ignore[arg-type]
    r1 = w1.run_once("refund_invoice")
    assert r1 is not None and r1["result"] == "EXECUTED"
    assert exec_called is False and rec_called is True
    assert len(fc1.finished) == 1

    # 2. Projector fails AFTER provider succeeded -> fail_v1(..., uncertain=True) -> RECONCILE_REQUIRED!
    class OkConnector:
        name = "ok"

        def execute(self, action: OutboxAction) -> ConnectorResult:
            return ConnectorResult.succeeded("stripe:re_already_charged")

    normal_item = {**rec_item, "claim_generation": 1, "recovery_only": False}
    fc2 = FakeWorkerClient([normal_item])

    def broken_projector(_action: OutboxAction, _ref: str) -> None:
        raise RuntimeError("app DB deadlocked after stripe charge")

    w2 = OutboxWorker(
        client=fc2,  # type: ignore[arg-type]
        connectors={"refund_invoice": OkConnector()},
        projectors={"refund_invoice": broken_projector},
    )
    r2 = w2.run_once("refund_invoice")
    assert r2 is not None and r2["result"] == "PROJECTION_FAILED"
    assert r2["status"] == "RECONCILE_REQUIRED"
    assert fc2.failed[0][4] is True  # uncertain=True preserved!

    # 3. recheck_v1 returns ok=False (paused) -> execute() is never invoked, action deferred cleanly
    dispatched = False

    class GuardedConnector:
        name = "guarded"

        def execute(self, action: OutboxAction) -> ConnectorResult:
            nonlocal dispatched
            dispatched = True
            return ConnectorResult.succeeded("never")

    fc3 = FakeWorkerClient([normal_item], recheck_reply={"ok": False, "paused": True, "held": False, "reason": "PAUSED"})
    w3 = OutboxWorker(client=fc3, connectors={"refund_invoice": GuardedConnector()})  # type: ignore[arg-type]
    r3 = w3.run_once("refund_invoice")
    assert r3 is not None and r3["result"] == "DEFERRED"
    assert dispatched is False
    assert fc3.failed[0][4] is False  # uncertain=False since dispatch never happened!


# ---------------------------------------------------------------------------
# Live PostgreSQL 18.7 E2E — Outbox Protocol + Connectors + Projection + Heartbeat
# ---------------------------------------------------------------------------


@pytest.mark.needs_pg
def test_connectors_live_pg18_e2e_stripe_zendesk_webhook_reconcile_and_projection() -> None:
    """Full live PG 18.7 E2E against `saas_support` preset proving:
    1. `submit_v1` -> `claim_v1` -> `StripeRefundConnector` (`Idempotency-Key: provider_idem_key`)
       -> atomic `record_projection_v1` + app DML -> `finish_v1` -> `EXECUTED` + `projection_confirmed=True`.
    2. HTTP 429 rate-limit -> deterministic transient retry (`APPROVED`) -> 2nd claim delivers
       IDENTICAL `provider_idem_key` -> `EXECUTED`.
    3. Transport timeout / HTTP 502 -> `fail_v1(..., uncertain=True)` -> `RECONCILE_REQUIRED`
       (verified via `list_reconcile_v1`, never double-charged!).
    4. Deterministic HTTP 402 refusal -> `fail_v1(..., permanent=True, uncertain=False)` -> `FAILED`.
    5. Live background `extend_lease_v1` heartbeat during slow dispatch.
    6. `recovery_only` reclaim with existing projection receipt finishes directly WITHOUT re-calling Stripe!
    7. Live `ZendeskConnector` (`send_customer_email`) & `SignedWebhookConnector` (`notify_partner`) E2E.
    """
    org_u = "11111111-1111-4111-8111-111111111111"
    acc_u = "33333333-3333-4333-8333-333333333333"
    inv_u = "22222222-2222-4222-8222-222222222222"

    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as su:
            su.execute('CREATE DATABASE "conn_e2e"')
        db = pg.superuser_dsn("conn_e2e")
        with psycopg.connect(db, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN; CREATE ROLE billing_owner LOGIN PASSWORD 'projpw';")
            c.execute("CREATE SCHEMA billing AUTHORIZATION billing_owner;")
            c.execute("""
                CREATE TABLE public.accounts (
                  id uuid PRIMARY KEY, org_id uuid NOT NULL, display_name text NOT NULL,
                  billing_email text NOT NULL, phone text NOT NULL, plan text NOT NULL,
                  status text NOT NULL, credit_balance_cents bigint NOT NULL DEFAULT 0
                );
                ALTER TABLE public.accounts OWNER TO app_owner;
                CREATE TABLE billing.invoices (
                  org_id uuid NOT NULL, id uuid NOT NULL, account_id uuid NOT NULL,
                  total_cents bigint NOT NULL, refunded_cents bigint NOT NULL DEFAULT 0,
                  status text NOT NULL, issued_at timestamptz NOT NULL DEFAULT now(),
                  PRIMARY KEY (org_id, id)
                );
                ALTER TABLE billing.invoices OWNER TO billing_owner;
                CREATE TABLE billing.invoice_refunds (
                  action_uid uuid PRIMARY KEY, invoice_id uuid NOT NULL,
                  amount_cents bigint NOT NULL, provider_ref text NOT NULL
                );
                ALTER TABLE billing.invoice_refunds OWNER TO billing_owner;
            """)
            c.execute(
                "INSERT INTO public.accounts VALUES (%s,%s,'Acme','a@acme.io','+15551234567','pro','active',0)",
                (acc_u, org_u),
            )
            c.execute(
                "INSERT INTO billing.invoices VALUES (%s,%s,%s,20000,0,'paid',now())",
                (org_u, inv_u, acc_u),
            )

        spec = load_preset("saas_support")
        tinfo = introspect_spec_tables(db, spec)
        comp = compile_spec(spec, table_info=tinfo, external_roles=False)
        pw = LoginPasswords.generate()
        install_v5(db, comp, pw, external_roles=False)

        roles = comp.roles
        exec_client = PgCageV1Client(pg.dsn(roles.exec, pw.exec, "conn_e2e"))
        agent_issuer = PgCageV1Client(pg.dsn(roles.agent_issuer, pw.agent_issuer, "conn_e2e"))
        approver_issuer = PgCageV1Client(pg.dsn(roles.approver_issuer, pw.approver_issuer, "conn_e2e"))
        approver_client = PgCageV1Client(pg.dsn(roles.approver, pw.approver, "conn_e2e"))
        worker_dsn = pg.dsn(roles.worker, pw.worker, "conn_e2e")
        projector_dsn = pg.dsn("billing_owner", "projpw", "conn_e2e")

        agent_tok = new_token()
        agent_issuer.mint_agent_grant(
            agent_tok,
            org_u,
            "support-agent-1",
            ["verb:refund_invoice", "verb:send_customer_email", "verb:notify_partner"],
            600,
            on_behalf_of="human-alice",
        )
        reconciler_tok = new_token()
        approver_issuer.mint_approver_grant(
            reconciler_tok,
            org_u,
            "finance-reconciler",
            ["reconcile:refund_invoice"],
            3600,
        )

        # Atomic projector callback for `refund_invoice` (requires_projection = true)
        def project_refund(action: OutboxAction, provider_ref: str) -> dict[str, Any]:
            def apply_dml(conn: psycopg.Connection, tup: dict[str, Any]) -> None:
                conn.execute(
                    "INSERT INTO billing.invoice_refunds (action_uid, invoice_id, amount_cents, provider_ref) "
                    "VALUES (%s::uuid, %s::uuid, %s, %s)",
                    (tup["action_uid"], inv_u, int(tup["amount"]), provider_ref),
                )
                conn.execute(
                    "UPDATE billing.invoices SET refunded_cents = refunded_cents + %s WHERE org_id = %s::uuid AND id = %s::uuid",
                    (int(tup["amount"]), org_u, inv_u),
                )

            return project_and_record_atomically(
                projector_dsn, action.action_uid, action.claim_generation, provider_ref, apply_dml
            )

        audit = InMemoryAuditSink(hmac_key="stage5-audit-key")

        # --- Scenario 1: Happy path + slow dispatch verifying live extend_lease_v1 heartbeat + atomic projection ---
        def stripe_slow_ok(_req: HttpRequest) -> HttpResponse:
            time.sleep(0.30)
            return HttpResponse(status=200, body=json.dumps({"id": "re_live_001", "status": "succeeded"}).encode())

        stripe_ok_transport = FakeTransport(stripe_slow_ok)
        worker = OutboxWorker(
            worker_dsn,
            connectors={"refund_invoice": StripeRefundConnector("sk_test_live", transport=stripe_ok_transport)},
            projectors={"refund_invoice": project_refund},
            lease_seconds=10,
            heartbeat_interval_seconds=0.08,
            audit_sink=audit,
            cluster_id="e2e-pg18",
        )

        s1 = exec_client.submit(
            agent_tok,
            "refund_invoice",
            "op_stripe_ok_1",
            subject={"id": inv_u},
            args={"amount_cents": 1500, "reason": "requested_by_customer"},
        )
        assert s1["status"] == "APPROVED"

        r1 = worker.run_once("refund_invoice")
        assert r1 is not None
        assert r1["result"] == "EXECUTED"
        assert r1["external_ref"] == "stripe:re_live_001"
        assert r1["heartbeats"] >= 1
        assert stripe_ok_transport.requests[0].headers["Idempotency-Key"] == r1["provider_idem_key"]
        assert r1["provider_idem_key"].startswith("pgcage_v1_")

        st1 = exec_client.action_status(agent_tok, "op_stripe_ok_1")
        assert st1["status"] == "EXECUTED"
        assert st1["external_ref"] == "stripe:re_live_001"
        assert st1["projection_confirmed"] is True

        # --- Scenario 2: HTTP 429 rate-limit -> safe retry reusing IDENTICAL Idempotency-Key ---
        attempts_429 = 0

        def stripe_429_then_ok(_req: HttpRequest) -> HttpResponse:
            nonlocal attempts_429
            attempts_429 += 1
            if attempts_429 == 1:
                return HttpResponse(status=429, body=b'{"error":{"code":"rate_limit"}}')
            return HttpResponse(status=200, body=json.dumps({"id": "re_live_002"}).encode())

        t_429 = FakeTransport(stripe_429_then_ok)
        worker.register("refund_invoice", StripeRefundConnector("sk_test_live", transport=t_429), projector=project_refund)

        exec_client.submit(
            agent_tok,
            "refund_invoice",
            "op_stripe_429_2",
            subject={"id": inv_u},
            args={"amount_cents": 1000, "reason": "duplicate"},
        )
        r2_first = worker.run_once("refund_invoice")
        assert r2_first is not None
        assert r2_first["status"] == "APPROVED"  # safely returned to APPROVED for retry
        assert r2_first["uncertain"] is False

        r2_second = worker.run_once("refund_invoice")
        assert r2_second is not None
        assert r2_second["result"] == "EXECUTED"
        assert r2_second["external_ref"] == "stripe:re_live_002"
        # CRITICAL: exact same Idempotency-Key sent on retry!
        assert len(t_429.requests) == 2
        assert t_429.requests[0].headers["Idempotency-Key"] == t_429.requests[1].headers["Idempotency-Key"]

        # --- Scenario 3: Transport timeout -> uncertain=True -> RECONCILE_REQUIRED (never double-charged!) ---
        t_timeout = FakeTransport(lambda _req: TransportError("socket read timeout", uncertain=True, code="TRANSPORT_TIMEOUT"))
        worker.register("refund_invoice", StripeRefundConnector("sk_test_live", transport=t_timeout), projector=project_refund)

        s3 = exec_client.submit(
            agent_tok,
            "refund_invoice",
            "op_stripe_timeout_3",
            subject={"id": inv_u},
            args={"amount_cents": 1200, "reason": "requested_by_customer"},
        )
        r3 = worker.run_once("refund_invoice")
        assert r3 is not None
        assert r3["status"] == "RECONCILE_REQUIRED"
        assert r3["uncertain"] is True

        rec_list = approver_client.list_reconcile(reconciler_tok, verb="refund_invoice")
        assert any(item["action_uid"] == s3["action_uid"] for item in rec_list["items"])

        # --- Scenario 4: Deterministic HTTP 402 refusal -> permanent FAILED (budget released) ---
        t_402 = FakeTransport(
            lambda _req: HttpResponse(status=402, body=b'{"error":{"code":"charge_already_refunded"}}')
        )
        worker.register("refund_invoice", StripeRefundConnector("sk_test_live", transport=t_402), projector=project_refund)
        exec_client.submit(
            agent_tok,
            "refund_invoice",
            "op_stripe_402_4",
            subject={"id": inv_u},
            args={"amount_cents": 500, "reason": "duplicate"},
        )
        r4 = worker.run_once("refund_invoice")
        assert r4 is not None
        assert r4["status"] == "FAILED"
        assert r4["permanent"] is True and r4["uncertain"] is False

        # --- Scenario 5: recovery_only with already-committed projection receipt finishes WITHOUT re-calling Stripe! ---
        exec_client.submit(
            agent_tok,
            "refund_invoice",
            "op_stripe_crash_5",
            subject={"id": inv_u},
            args={"amount_cents": 800, "reason": "requested_by_customer"},
        )
        # Simulate Worker A claiming with 1s lease, succeeding at Stripe + committing projection, then crashing before finish_v1!
        raw_claim = PgCageV1Client(worker_dsn).claim("refund_invoice", lease_seconds=1)
        assert raw_claim is not None
        action5 = OutboxAction.from_claim(raw_claim)
        project_refund(action5, "stripe:re_live_005")
        time.sleep(1.2)  # lease expires -> next claim is recovery_only=True with has_projection_receipt=True!

        t_never = FakeTransport(lambda _req: AssertionError("recovery_only MUST NOT re-dispatch Stripe!"))
        worker.register("refund_invoice", StripeRefundConnector("sk_test_live", transport=t_never), projector=project_refund)
        r5 = worker.run_once("refund_invoice")
        assert r5 is not None
        assert r5["result"] == "EXECUTED"
        assert r5["external_ref"] == "stripe:re_live_005"
        assert t_never.requests == []

        # --- Scenario 6: Live Zendesk + SignedWebhookConnector E2E ---
        zd_transport = FakeTransport(
            lambda _req: HttpResponse(status=200, body=json.dumps({"ticket": {"id": 77}, "audit": {"id": 5001}}).encode())
        )
        hook_secret = "partner-webhook-hmac-secret"
        hook_transport = FakeTransport(
            lambda _req: HttpResponse(status=200, body=json.dumps({"external_ref": "partner_ok_9"}).encode())
        )
        worker.register(
            "send_customer_email",
            ZendeskConnector(
                subdomain="acme-live",
                email="ops@acme.io",
                api_token="zd-tok",
                mode="update_ticket",
                transport=zd_transport,
            ),
        )
        worker.register(
            "notify_partner",
            SignedWebhookConnector(
                "https://partner.example.com/webhooks/pgcage",
                signing_secret=hook_secret,
                allowed_hosts=("partner.example.com",),
                dns_resolver=lambda _h, _p: ["93.184.216.34"],
                transport=hook_transport,
            ),
        )

        exec_client.submit(
            agent_tok,
            "send_customer_email",
            "op_zd_live_6",
            subject={"id": acc_u},
            args={"template": "refund_issued", "ticket": "77"},
        )
        exec_client.submit(
            agent_tok,
            "notify_partner",
            "op_hook_live_7",
            args={"endpoint": "crm_sync", "event": "refund_requested"},
        )

        drained = worker.drain(["send_customer_email", "notify_partner"])
        assert len(drained) == 2
        by_verb = {d["verb"]: d for d in drained}
        assert by_verb["send_customer_email"]["result"] == "EXECUTED"
        assert by_verb["send_customer_email"]["external_ref"] == "zendesk:audit:5001"
        assert by_verb["notify_partner"]["result"] == "EXECUTED"
        assert by_verb["notify_partner"]["external_ref"] == "webhook:partner_ok_9"

        # Verify downstream microservice can verify X-PgCage-Signature
        sent_hook = hook_transport.requests[0]
        assert sent_hook.headers["X-PgCage-Idempotency-Key"] == by_verb["notify_partner"]["provider_idem_key"]
        assert verify_webhook_signature(
            hook_secret,
            sent_hook.headers["X-PgCage-Timestamp"],
            sent_hook.body,
            sent_hook.headers["X-PgCage-Signature"],
        )

        # Verify Stage 5 audit trail hash-chain integrity
        v_chain = verify_audit_chain(audit.to_ndjson().splitlines(), hmac_key="stage5-audit-key")
        assert v_chain.ok is True
        assert v_chain.entries_checked >= 7

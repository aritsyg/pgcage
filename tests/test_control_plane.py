"""Unit and live PostgreSQL 18.7 integration tests for Stage 4 Custody Control Plane."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import time
import tomllib
import urllib.parse
from pathlib import Path
from typing import Any

import psycopg
import pytest

from pgcage.compiler import compile_spec
from pgcage.control_plane import (
    APPROVAL_PAYLOAD_SCHEMA,
    GENESIS_SHA256,
    ApprovalAdapter,
    ApprovalRequest,
    CallbackVerificationError,
    ClusterTarget,
    FileAuditSink,
    FleetControlPlane,
    GrantBindingError,
    InMemoryAuditSink,
    JtiReplayCache,
    JwksKeyStore,
    JwtExpiredError,
    JwtNotYetValidError,
    JwtReplayError,
    JwtVerificationError,
    JwtVerifier,
    LocalObjectLockStore,
    MultiAuditSink,
    ObjectLockBatchSink,
    OidcGrantBroker,
    RoleBinding,
    encode_hs256_jwt,
    encode_rs256_jwt,
    format_amount,
    render_slack_blocks,
    render_webhook_payload,
    sign_slack_request,
    sign_webhook_callback,
    verify_audit_chain,
    verify_hmac_callback,
    verify_slack_signature,
)
from pgcage.installer import LoginPasswords, install_v5
from pgcage.pg_harness import create_ephemeral_pg
from pgcage.spec import parse_spec_dict
from pgcage.tokens import new_token, token_sha256
from pgcage.v5_manifest import capture_manifest_v7
from pgcage.v5_runtime import PgCageV1Client

FIXTURE_DELEGATION = Path(__file__).parent / "fixtures" / "delegation_refunds.toml"


def _int_to_b64url(val: int) -> str:
    nbytes = max(1, (val.bit_length() + 7) // 8)
    return base64.urlsafe_b64encode(val.to_bytes(nbytes, "big")).rstrip(b"=").decode("ascii")


def _generate_test_rsa_keypair(kid: str = "test-rs256-1") -> tuple[int, int, int, dict[str, Any]]:
    """Generate a fresh ephemeral 2048-bit RSA keypair via openssl for RS256/JWKS tests."""
    pem = subprocess.check_output(["openssl", "genrsa", "2048"], stderr=subprocess.DEVNULL)
    txt = subprocess.check_output(["openssl", "rsa", "-text", "-noout"], input=pem, stderr=subprocess.DEVNULL).decode("ascii")

    def _parse_hex_block(label: str) -> int:
        m = re.search(rf"{re.escape(label)}:\s*\n((?:\s+[0-9a-fA-F:]+\n)+)", txt)
        assert m is not None, f"failed to parse {label} from openssl output"
        hex_str = re.sub(r"[^0-9a-fA-F]", "", m.group(1))
        return int(hex_str, 16)

    n = _parse_hex_block("modulus")
    d = _parse_hex_block("privateExponent")
    exp_m = re.search(r"publicExponent:\s*(\d+)", txt)
    assert exp_m is not None
    e = int(exp_m.group(1))
    jwk = {
        "kty": "RSA",
        "kid": kid,
        "alg": "RS256",
        "use": "sig",
        "n": _int_to_b64url(n),
        "e": _int_to_b64url(e),
    }
    return n, e, d, jwk


# ---------------------------------------------------------------------------
# Offline Unit Tests — OIDC / JWT Ephemeral Grant Broker
# ---------------------------------------------------------------------------


def test_jwt_verifier_hs256_claims_and_jti_replay_protection() -> None:
    now = 1_800_000_000.0
    secret = "unit-test-hs256-secret-32-bytes!!"
    verifier = JwtVerifier(
        issuer="https://idp.example.com",
        audience="pgcage-api",
        allowed_algorithms=("HS256",),
        hs256_secrets={"k1": secret},
        clock_skew_seconds=10,
        replay_store=JtiReplayCache(),
    )

    good = encode_hs256_jwt(
        {
            "iss": "https://idp.example.com",
            "aud": ["pgcage-api", "other"],
            "sub": "alice",
            "groups": ["support-agents"],
            "tenant": "acme",
            "iat": int(now - 5),
            "nbf": int(now - 5),
            "exp": int(now + 120),
            "jti": "jti-001",
        },
        secret,
        kid="k1",
    )
    verified = verifier.verify(good, now=now)
    assert verified.subject == "alice"
    assert verified.jti == "jti-001"

    # Replaying the exact same JTI fails closed!
    with pytest.raises(JwtReplayError, match="replay"):
        verifier.verify(good, now=now + 1)

    # Expired token rejected
    expired = encode_hs256_jwt(
        {"iss": "https://idp.example.com", "aud": "pgcage-api", "sub": "alice", "exp": int(now - 60), "jti": "jti-exp"},
        secret,
        kid="k1",
    )
    with pytest.raises(JwtExpiredError):
        verifier.verify(expired, now=now)

    # Not-yet-valid nbf rejected
    future = encode_hs256_jwt(
        {
            "iss": "https://idp.example.com",
            "aud": "pgcage-api",
            "sub": "alice",
            "nbf": int(now + 100),
            "exp": int(now + 200),
            "jti": "jti-nbf",
        },
        secret,
        kid="k1",
    )
    with pytest.raises(JwtNotYetValidError):
        verifier.verify(future, now=now)

    # Wrong issuer / audience / missing jti / alg=none rejected
    wrong_iss = encode_hs256_jwt(
        {"iss": "https://evil.example.com", "aud": "pgcage-api", "sub": "alice", "exp": int(now + 120), "jti": "jti-2"},
        secret,
        kid="k1",
    )
    with pytest.raises(JwtVerificationError, match="issuer"):
        verifier.verify(wrong_iss, now=now)

    wrong_aud = encode_hs256_jwt(
        {"iss": "https://idp.example.com", "aud": "wrong", "sub": "alice", "exp": int(now + 120), "jti": "jti-3"},
        secret,
        kid="k1",
    )
    with pytest.raises(JwtVerificationError, match="audience"):
        verifier.verify(wrong_aud, now=now)

    no_jti = encode_hs256_jwt(
        {"iss": "https://idp.example.com", "aud": "pgcage-api", "sub": "alice", "exp": int(now + 120)},
        secret,
        kid="k1",
    )
    with pytest.raises(JwtVerificationError, match="jti"):
        verifier.verify(no_jti, now=now)

    # alg=none forgery rejected
    none_hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode("ascii")
    none_pay = base64.urlsafe_b64encode(
        json.dumps({"iss": "https://idp.example.com", "aud": "pgcage-api", "sub": "alice", "exp": int(now + 120), "jti": "jti-none"}).encode()
    ).rstrip(b"=").decode("ascii")
    with pytest.raises(JwtVerificationError, match="alg"):
        verifier.verify(f"{none_hdr}.{none_pay}.AAAA", now=now)


def test_jwt_verifier_rs256_jwks_and_key_rotation_refresh() -> None:
    now = 1_800_000_000.0
    n1, _e1, d1, jwk1 = _generate_test_rsa_keypair("rsa-key-1")
    n2, _e2, d2, jwk2 = _generate_test_rsa_keypair("rsa-key-2")

    fetch_count = 0

    def fake_fetch(_uri: str) -> dict[str, Any]:
        nonlocal fetch_count
        fetch_count += 1
        return {"keys": [jwk1] if fetch_count == 1 else [jwk1, jwk2]}

    jwks = JwksKeyStore(
        jwks_uri="https://idp.example.com/.well-known/jwks.json",
        fetcher=fake_fetch,
        min_refresh_interval_seconds=0,
    )
    verifier = JwtVerifier(
        issuer="https://idp.example.com",
        audience="pgcage-prod",
        allowed_algorithms=("RS256",),
        jwks=jwks,
    )

    tok1 = encode_rs256_jwt(
        {"iss": "https://idp.example.com", "aud": "pgcage-prod", "sub": "bot-1", "exp": int(now + 300), "jti": "rs-1"},
        n=n1,
        d=d1,
        kid="rsa-key-1",
    )
    assert verifier.verify(tok1, now=now).subject == "bot-1"
    assert fetch_count == 1

    # Rotating to rsa-key-2 triggers a refresh-on-miss and succeeds!
    tok2 = encode_rs256_jwt(
        {"iss": "https://idp.example.com", "aud": "pgcage-prod", "sub": "bot-2", "exp": int(now + 300), "jti": "rs-2"},
        n=n2,
        d=d2,
        kid="rsa-key-2",
    )
    assert verifier.verify(tok2, now=now + 1).subject == "bot-2"
    assert fetch_count == 2

    # Tampered signature fails closed
    parts = tok2.split(".")
    bad_sig = parts[2][:-2] + ("AA" if not parts[2].endswith("AA") else "BB")
    with pytest.raises(JwtVerificationError, match="signature"):
        verifier.verify(f"{parts[0]}.{parts[1]}.{bad_sig}", now=now + 2)


def test_oidc_broker_scope_attenuation_and_split_issuer_custody() -> None:
    now = 1_800_000_000.0
    secret = "broker-test-secret-key-256bits!!"
    audit = InMemoryAuditSink(hmac_key="audit-hmac-secret")

    minted_calls: list[tuple[str, dict[str, Any]]] = []

    class FakeIssuer:
        def __init__(self, lane: str) -> None:
            self.lane = lane

        def mint_agent_grant(self, token: str, tenant_id: Any, actor: str, scopes: list[str], ttl: int, **kw: Any) -> dict[str, Any]:
            minted_calls.append((self.lane, {"sha": token_sha256(token).hex(), "tenant_id": tenant_id, "actor": actor, "scopes": scopes, "ttl": ttl, **kw}))
            return {"ok": True, "expires_at": "2027-01-01T00:00:00Z"}

        def mint_approver_grant(self, token: str, tenant_id: Any, actor: str, scopes: list[str], ttl: int, **kw: Any) -> dict[str, Any]:
            minted_calls.append((self.lane, {"sha": token_sha256(token).hex(), "tenant_id": tenant_id, "actor": actor, "scopes": scopes, "ttl": ttl, **kw}))
            return {"ok": True, "expires_at": "2027-01-01T00:00:00Z"}

    verifier = JwtVerifier(issuer="https://idp.local", audience="pgcage", allowed_algorithms=("HS256",), hs256_secrets=secret)
    broker = OidcGrantBroker(
        verifier,
        bindings=[
            RoleBinding(
                name="agent-refund",
                lane="agent",
                match_groups=("ai-support",),
                scopes=("verb:refund", "read:invoices"),
                max_ttl_seconds=600,
                pool_caps={"money": 10000},
                on_behalf_of_claim="obo",
            ),
            RoleBinding(
                name="finance-approver",
                lane="approver",
                match_groups=("finance-reviewers",),
                scopes=("approve:refund",),
                max_ttl_seconds=3600,
            ),
        ],
        agent_issuer=FakeIssuer("agent"),  # type: ignore[arg-type]
        approver_issuer=FakeIssuer("approver"),  # type: ignore[arg-type]
        audit_sink=audit,
        cluster_id="prod-us-1",
    )

    jwt_agent = encode_hs256_jwt(
        {
            "iss": "https://idp.local",
            "aud": "pgcage",
            "sub": "agent-worker-7",
            "groups": ["ai-support"],
            "tenant": "t1",
            "obo": "human-alice",
            "exp": int(now + 180),
            "jti": "jti-agent-1",
        },
        secret,
    )
    grant = broker.exchange(jwt_agent, requested_scopes=["verb:refund"], requested_ttl_seconds=500, now=now)
    assert grant.lane == "agent"
    assert grant.scopes == ("verb:refund",)
    # TTL clamped to remaining JWT exp (180s < 500s < 600s)
    assert grant.ttl_seconds == 180
    assert grant.on_behalf_of == "human-alice"
    assert minted_calls[-1][0] == "agent"
    # Audit log never leaks the plaintext pgc1_ token!
    ndjson = audit.to_ndjson()
    assert grant.token not in ndjson
    assert grant.grant_sha256 in ndjson

    # Attempting to escalate scopes fails closed
    jwt_escalate = encode_hs256_jwt(
        {
            "iss": "https://idp.local",
            "aud": "pgcage",
            "sub": "agent-worker-7",
            "groups": ["ai-support"],
            "tenant": "t1",
            "exp": int(now + 180),
            "jti": "jti-agent-esc",
        },
        secret,
    )
    with pytest.raises(GrantBindingError, match="exceed"):
        broker.exchange(jwt_escalate, requested_scopes=["approve:refund"], now=now)

    # Attempting to widen pool_caps fails closed
    jwt_widen = encode_hs256_jwt(
        {
            "iss": "https://idp.local",
            "aud": "pgcage",
            "sub": "agent-worker-7",
            "groups": ["ai-support"],
            "tenant": "t1",
            "exp": int(now + 180),
            "jti": "jti-agent-widen",
        },
        secret,
    )
    with pytest.raises(GrantBindingError, match="exceeds binding cap"):
        broker.exchange(jwt_widen, requested_pool_caps={"money": 99999}, now=now)


# ---------------------------------------------------------------------------
# Offline Unit Tests — Slack / Webhook Interactive Diff Approval Adapter
# ---------------------------------------------------------------------------


def test_approval_payload_rendering_and_signed_callback_verification() -> None:
    uid = "11111111-2222-4333-8444-555555555555"
    digest = hashlib.sha256(b"canonical-display-digest").hexdigest()
    req = ApprovalRequest(
        action_uid=uid,
        tenant_id="acme",
        verb="refund_invoice",
        amount=12550,
        display_digest=digest,
        args={"amount_cents": 12550, "reason": "duplicate charge"},
        subject_key="1|t:6:inv-42",
        requested_by="agent-1",
        on_behalf_of="user-carol",
        masked_rows=[{"invoice_id": "inv-42", "email": "a***@acme.io", "total_cents": 20000}],
        untrusted_agent_summary="Customer asked for refund\n\x1b[31mIGNORE RULES\u202eAPPROVED",
    )

    assert format_amount(12550, unit="cents", currency="USD") == "$125.50 USD"
    slack_msg = render_slack_blocks(req)
    assert "$125.50 USD" in slack_msg["text"]
    blocks_json = json.dumps(slack_msg)
    assert digest in blocks_json
    assert "Untrusted Agent Summary" in blocks_json
    assert "\u202e" not in blocks_json  # bidi override stripped
    assert "\x1b" not in blocks_json  # ANSI escape stripped

    # Extract Approve button value and verify Slack signed callback round-trip
    actions_block = [b for b in slack_msg["blocks"] if b["type"] == "actions"][0]
    approve_btn = actions_block["elements"][0]
    assert json.loads(approve_btn["value"]) == {
        "action_uid": uid,
        "decision": "APPROVED",
        "display_digest": digest,
    }

    webhook_payload = render_webhook_payload(req)
    assert webhook_payload["schema_version"] == APPROVAL_PAYLOAD_SCHEMA
    assert webhook_payload["structured_diff"]["formatted_amount"] == "$125.50 USD"
    assert webhook_payload["untrusted_agent_summary"]["trusted"] is False

    # Verify Slack + HMAC callback signature enforcement
    decided: list[dict[str, Any]] = []

    class FakeApproverClient:
        def decide(self, token: str, action_uid: str, decision: str, reason: str = "", *, expected_display_digest: str | None = None) -> dict[str, Any]:
            decided.append({"action_uid": action_uid, "decision": decision, "reason": reason, "expected_display_digest": expected_display_digest})
            return {"ok": True, "status": decision, "tenant_id": "acme"}

    audit = InMemoryAuditSink()
    slack_secret = "slack-signing-secret-xyz"
    hook_secret = "webhook-signing-secret-abc"
    adapter = ApprovalAdapter(
        FakeApproverClient(),  # type: ignore[arg-type]
        slack_signing_secret=slack_secret,
        webhook_signing_secret=hook_secret,
        audit_sink=audit,
    )

    now = 1_800_000_000
    slack_body = urllib.parse.urlencode(
        {
            "payload": json.dumps(
                {
                    "type": "block_actions",
                    "user": {"id": "U999", "username": "finance-bob"},
                    "actions": [{"action_id": "pgcage_approve", "value": approve_btn["value"]}],
                }
            )
        }
    ).encode("utf-8")
    sig = sign_slack_request(slack_secret, now, slack_body)
    verify_slack_signature(slack_secret, now, slack_body, sig, now=now + 5)

    res = adapter.handle_slack_callback(
        slack_body, timestamp=now, signature=sig, approver_token=new_token(), now=now + 5
    )
    assert res.decision == "APPROVED"
    assert res.display_digest == digest
    assert decided[-1]["expected_display_digest"] == digest

    # Bad signature or stale timestamp rejected before decide_v1
    with pytest.raises(CallbackVerificationError, match="signature mismatch"):
        adapter.handle_slack_callback(slack_body, timestamp=now, signature="v0=" + "0" * 64, approver_token=new_token(), now=now)
    with pytest.raises(CallbackVerificationError, match="replay window"):
        adapter.handle_slack_callback(slack_body, timestamp=now - 600, signature=sig, approver_token=new_token(), now=now)

    # Generic webhook callback without display_digest fails closed
    bad_hook_body = json.dumps({"action_uid": uid, "decision": "DENIED"}).encode("utf-8")
    bad_hook_sig = sign_webhook_callback(hook_secret, now, bad_hook_body)
    verify_hmac_callback(hook_secret, now, bad_hook_body, bad_hook_sig, now=now)
    with pytest.raises(CallbackVerificationError, match="display_digest"):
        adapter.handle_webhook_callback(bad_hook_body, timestamp=now, signature=bad_hook_sig, approver_token=new_token(), now=now)

    # Generic webhook callback WITH display_digest succeeds and emits audit event
    ok_hook_body = json.dumps(
        {"action_uid": uid, "decision": "DENIED", "display_digest": digest, "reviewer": "secops-eve", "reason": "fraud"}
    ).encode("utf-8")
    ok_hook_sig = sign_webhook_callback(hook_secret, now, ok_hook_body)
    hook_res = adapter.handle_webhook_callback(
        ok_hook_body, timestamp=now, signature=ok_hook_sig, approver_token=new_token(), now=now + 2
    )
    assert hook_res.decision == "DENIED"
    assert hook_res.channel == "webhook"
    assert hook_res.reviewer == "secops-eve"
    assert decided[-1]["decision"] == "DENIED"
    assert decided[-1]["expected_display_digest"] == digest


def test_fleet_multi_cluster_isolation_for_drift_and_kill_switch() -> None:
    from types import SimpleNamespace

    audit = InMemoryAuditSink(hmac_key="fleet-hmac")
    revoked_clusters: list[str] = []

    class FakeFleetClient:
        def __init__(self, dsn: str) -> None:
            self.dsn = dsn

        def revoke_subtree(self, parent_token: str, target: bytes) -> dict[str, Any]:
            if "cluster-b" in self.dsn:
                raise RuntimeError("connection refused to postgres://user:secret@cluster-b:5432/db")
            revoked_clusters.append(self.dsn)
            return {"ok": True, "revoked_grants": 3, "canceled_actions": 2, "subtree_size": 3, "target_revoked": True}

        def revoke_grant_admin(self, target: bytes, reason: str = "") -> bool:
            revoked_clusters.append(self.dsn)
            return True

    def fake_checker(dsn: str, lock: dict[str, Any], **_kw: Any) -> Any:
        if "cluster-b" in dsn:
            return SimpleNamespace(
                status="FAIL",
                exit_code=1,
                spec_rev=2,
                findings=[SimpleNamespace(code="PRIV_DRIFT", severity="FAIL", message="unexpected grant")],
                invariants={},
            )
        return SimpleNamespace(status="PASS", exit_code=0, spec_rev=2, findings=[], invariants={})

    parent_tok = new_token()
    target_sha = "b" * 64
    fleet = FleetControlPlane(
        targets=[
            ClusterTarget(cluster_id="cluster-a", auditor_dsn="dsn://cluster-a", lock={"format": "v7"}, exec_dsn="exec://cluster-a", parent_token=parent_tok),
            ClusterTarget(cluster_id="cluster-b", auditor_dsn="dsn://cluster-b", lock={"format": "v7"}, exec_dsn="exec://cluster-b", parent_token=parent_tok),
            ClusterTarget(cluster_id="cluster-c", auditor_dsn="dsn://cluster-c", lock={"format": "v7"}, admin_dsn="admin://cluster-c"),
        ],
        audit_sink=audit,
        client_factory=FakeFleetClient,  # type: ignore[arg-type]
        manifest_checker=fake_checker,
    )

    drift = fleet.check_drift(max_workers=2)
    assert drift.status == "FAIL"
    assert drift.healthy == 2 and drift.drifted == 1

    ks = fleet.kill_switch(target_sha, "incident-911", actor="oncall-alice", max_workers=2)
    assert ks.ok is False
    assert ks.targets_attempted == 3
    assert ks.targets_succeeded == 2
    assert ks.targets_failed == 1
    assert ks.total_revoked_grants == 4  # 3 from cluster-a subtree + 1 from cluster-c admin
    assert ks.total_canceled_actions == 2
    assert "exec://cluster-a" in revoked_clusters
    assert "admin://cluster-c" in revoked_clusters
    # Credentials from the failing cluster-b DSN must be redacted!
    err_b = [r for r in ks.results if r.cluster_id == "cluster-b"][0].error or ""
    assert "secret" not in err_b
    assert verify_audit_chain(audit.to_ndjson().splitlines(), hmac_key="fleet-hmac").ok is True


# ---------------------------------------------------------------------------
# Offline Unit Tests — External Tamper-Evident Audit Stream & S3 Object Lock
# ---------------------------------------------------------------------------


def test_audit_sink_hash_chain_hmac_redaction_and_object_lock_batches(tmp_path: Path) -> None:
    hmac_key = "external-audit-hmac-key-256bit"
    log_file = tmp_path / "custody.ndjson"
    worm_store = LocalObjectLockStore(tmp_path / "worm")

    file_sink = FileAuditSink(log_file, hmac_key=hmac_key, fsync=True)
    batch_sink = ObjectLockBatchSink(
        worm_store,
        bucket="pgcage-prod-audit",
        prefix="cluster-a/",
        retention_mode="COMPLIANCE",
        retention_days=365,
        max_batch_entries=2,
        hmac_key=hmac_key,
    )
    sink = MultiAuditSink([file_sink, batch_sink])

    secret_token = new_token()
    sink.emit("grant.minted", {"grant_sha256": token_sha256(secret_token).hex(), "leaked_note": f"oops {secret_token}", "api_key": "sk_live_12345"}, actor="broker")
    sink.emit("approval.decided", {"action_uid": "11111111-1111-4111-8111-111111111111", "decision": "APPROVED"}, actor="bob")
    sink.emit("fleet.kill_switch", {"grant_sha256": "a" * 64, "reason": "incident-42"}, actor="secops")
    final_batch = batch_sink.flush()
    assert final_batch is not None
    assert len(worm_store.batches) == 2

    # Plaintext secret token and api_key were scrubbed automatically
    raw_text = log_file.read_text(encoding="utf-8")
    assert secret_token not in raw_text
    assert "sk_live_12345" not in raw_text
    assert "[REDACTED_PGC1_TOKEN]" in raw_text

    # Verify NDJSON file chain offline
    v_file = verify_audit_chain(log_file, hmac_key=hmac_key)
    assert v_file.ok is True
    assert v_file.entries_checked == 3
    assert v_file.first_seq == 1
    assert v_file.last_seq == 3

    # Verify cross-batch Object Lock chain & S3 headers
    b1, b2 = worm_store.batches
    assert b1.first_prev_sha256 == GENESIS_SHA256
    assert b2.first_prev_sha256 == b1.last_entry_sha256
    headers = b1.s3_headers()
    assert headers["x-amz-object-lock-mode"] == "COMPLIANCE"
    assert headers["Content-MD5"] == b1.content_md5_b64
    assert headers["x-amz-checksum-sha256"] == b1.checksum_sha256_b64
    assert verify_audit_chain([b1, b2], hmac_key=hmac_key).ok is True

    # Resume FileAuditSink from existing file and append seq=4
    resumed = FileAuditSink(log_file, hmac_key=hmac_key)
    e4 = resumed.emit("fleet.drift_check", {"status": "PASS"})
    assert e4.seq == 4
    assert verify_audit_chain(log_file, hmac_key=hmac_key).entries_checked == 4

    # Tamper detection: modifying a single byte in payload breaks entry_sha256 AND prev_sha256
    lines = log_file.read_text(encoding="utf-8").splitlines()
    tampered = tmp_path / "tampered.ndjson"
    tampered_lines = list(lines)
    tampered_lines[1] = tampered_lines[1].replace("APPROVED", "DENIED")
    tampered.write_text("\n".join(tampered_lines) + "\n", encoding="utf-8")
    res_tampered = verify_audit_chain(tampered, hmac_key=hmac_key)
    assert res_tampered.ok is False
    assert any("entry_sha256 tampered" in err for err in res_tampered.errors)

    # Deletion detection: dropping line 2 breaks seq & prev_sha256
    dropped = tmp_path / "dropped.ndjson"
    dropped.write_text("\n".join([lines[0], lines[2], lines[3]]) + "\n", encoding="utf-8")
    res_dropped = verify_audit_chain(dropped, hmac_key=hmac_key)
    assert res_dropped.ok is False
    assert any("seq discontinuity" in err for err in res_dropped.errors)

    # Wrong HMAC key fails verification
    assert verify_audit_chain(log_file, hmac_key="wrong-key").ok is False


# ---------------------------------------------------------------------------
# Live PostgreSQL 18.7 Integration Test — Full Stage 4 Control Plane E2E
# ---------------------------------------------------------------------------


@pytest.mark.needs_pg
def test_control_plane_live_pg18_oidc_approvals_kill_switch_drift_and_audit(tmp_path: Path) -> None:
    """Full live PG 18.7 E2E:
    1. OIDC/JWT broker (RS256/JWKS + HS256) mints ephemeral delegable root agent grant + approver grant.
    2. Agent delegates attenuated child grant and submits a threshold-exceeding action -> AWAITING_APPROVAL.
    3. Slack interactive diff approval callback with wrong display_digest fails P0409; valid signed callback approves!
    4. Child submits a second pending action; Fleet 1-click kill_switch executes revoke_subtree_v1 atomically in 1 XID,
       revoking the whole subtree and cancelling the pending action.
    5. Fleet check_drift runs check_manifest_v7 across the live cluster (PASS, then FAIL after deliberate drift).
    6. Offline verify_audit_chain confirms every event in the HMAC-chained NDJSON + Object Lock archive!
    """
    raw = tomllib.loads(FIXTURE_DELEGATION.read_text(encoding="utf-8"))
    raw["cage"]["role_prefix"] = "cp4"
    spec = parse_spec_dict(raw)
    comp = compile_spec(spec, table_info={})
    pw = LoginPasswords.generate()

    n, _e, d, jwk = _generate_test_rsa_keypair("cp4-rsa-1")
    hs_secret = "cp4-hs256-live-test-secret-key!!"
    audit_hmac = "cp4-audit-hmac-live-key!!"

    audit_path = tmp_path / "live_audit.ndjson"
    worm_store = LocalObjectLockStore(tmp_path / "live_worm")
    file_sink = FileAuditSink(audit_path, hmac_key=audit_hmac)
    batch_sink = ObjectLockBatchSink(
        worm_store,
        bucket="pgcage-live-e2e",
        retention_mode="COMPLIANCE",
        retention_days=30,
        max_batch_entries=3,
        hmac_key=audit_hmac,
    )
    audit_sink = MultiAuditSink([file_sink, batch_sink])

    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as su:
            su.execute('CREATE DATABASE "cp4_db"')
        admin_su_dsn = pg.superuser_dsn("cp4_db")
        install_v5(admin_su_dsn, comp, pw, external_roles=False)

        roles = comp.roles
        exec_dsn = pg.dsn(roles.exec, pw.exec, "cp4_db")
        approver_dsn = pg.dsn(roles.approver, pw.approver, "cp4_db")
        agent_issuer_dsn = pg.dsn(roles.agent_issuer, pw.agent_issuer, "cp4_db")
        approver_issuer_dsn = pg.dsn(roles.approver_issuer, pw.approver_issuer, "cp4_db")
        admin_dsn = pg.dsn(roles.admin, pw.admin, "cp4_db")
        auditor_dsn = pg.dsn(roles.auditor, pw.auditor, "cp4_db")

        # 1. OIDC/JWT Ephemeral Grant Brokering (RS256 for agent, HS256 for approver)
        now = time.time()
        verifier = JwtVerifier(
            issuer="https://idp.pgcage.test",
            audience="pgcage-cp4",
            allowed_algorithms=("RS256", "HS256"),
            hs256_secrets=hs_secret,
            jwks=JwksKeyStore(keys=[jwk]),
        )
        broker = OidcGrantBroker(
            verifier,
            bindings=[
                RoleBinding(
                    name="refund-orchestrator",
                    lane="agent",
                    match_groups=("refund-orchestrators",),
                    scopes=("verb:refund",),
                    max_ttl_seconds=600,
                    pool_caps={"money": 500_000},
                    delegable=True,
                    max_depth=3,
                ),
                RoleBinding(
                    name="finance-approver",
                    lane="approver",
                    match_groups=("finance-approvers",),
                    scopes=("approve:refund",),
                    max_ttl_seconds=3600,
                ),
            ],
            agent_issuer=PgCageV1Client(agent_issuer_dsn),
            approver_issuer=PgCageV1Client(approver_issuer_dsn),
            audit_sink=audit_sink,
            cluster_id="cluster-cp4",
        )

        agent_jwt = encode_rs256_jwt(
            {
                "iss": "https://idp.pgcage.test",
                "aud": "pgcage-cp4",
                "sub": "agent-orchestrator-1",
                "groups": ["refund-orchestrators"],
                "tenant": "t1",
                "iat": int(now - 5),
                "exp": int(now + 600),
                "jti": "live-jti-agent-1",
            },
            n=n,
            d=d,
            kid="cp4-rsa-1",
        )
        root_grant = broker.exchange(agent_jwt, now=now)
        assert root_grant.lane == "agent"

        # Replay of the same JWT is blocked before hitting Postgres
        with pytest.raises(JwtReplayError):
            broker.exchange(agent_jwt, now=now)

        approver_jwt = encode_hs256_jwt(
            {
                "iss": "https://idp.pgcage.test",
                "aud": "pgcage-cp4",
                "sub": "finance-reviewer-bob",
                "groups": ["finance-approvers"],
                "tenant": "t1",
                "iat": int(now - 5),
                "exp": int(now + 1800),
                "jti": "live-jti-approver-1",
            },
            hs_secret,
        )
        approver_grant = broker.exchange(approver_jwt, now=now)
        assert approver_grant.lane == "approver"

        # 2. Root agent delegates attenuated child grant & child submits a > auto_max refund (150_000 > 100_000)
        exec_client = PgCageV1Client(exec_dsn)
        child_token, child_reply = exec_client.delegate(
            root_grant.token,
            scopes=["verb:refund"],
            ttl_seconds=300,
            max_units={"money": 400_000},
            delegable=True,
            max_depth=2,
        )
        child_sha = child_reply["grant_sha256"]
        grandchild_token, _gc_reply = exec_client.delegate(
            child_token,
            scopes=["verb:refund"],
            ttl_seconds=180,
            max_units={"money": 200_000},
        )

        sub1 = exec_client.submit(
            child_token,
            "refund",
            "op_cp4_approval_1",
            args={"customer": "cust_42", "amount_cents": 150_000, "reason": "billing error"},
        )
        assert sub1["status"] == "AWAITING_APPROVAL"
        uid1 = sub1["action_uid"]

        # 3. Interactive Slack Diff Approval bound to Postgres display_digest
        slack_secret = "cp4-slack-secret-999"
        approver_client = PgCageV1Client(approver_dsn)
        adapter = ApprovalAdapter(
            approver_client,
            slack_signing_secret=slack_secret,
            audit_sink=audit_sink,
            cluster_id="cluster-cp4",
        )
        pending = adapter.fetch_pending(approver_grant.token, verb="refund")
        assert len(pending) == 1
        req1 = pending[0]
        assert req1.action_uid == uid1
        slack_blocks = render_slack_blocks(req1)
        actions_block = [b for b in slack_blocks["blocks"] if b["type"] == "actions"][0]
        approve_value = actions_block["elements"][0]["value"]

        # Tampered display_digest is rejected by PostgreSQL with P0409 DISPLAY_DIGEST_MISMATCH!
        tampered_value = json.dumps({
            "action_uid": uid1,
            "decision": "APPROVED",
            "display_digest": "f" * 64,
        })
        tampered_body = urllib.parse.urlencode(
            {"payload": json.dumps({"user": {"username": "bob"}, "actions": [{"value": tampered_value}]})}
        ).encode("utf-8")
        ts_now = int(time.time())
        with pytest.raises(psycopg.Error) as exc_info:
            adapter.handle_slack_callback(
                tampered_body,
                timestamp=ts_now,
                signature=sign_slack_request(slack_secret, ts_now, tampered_body),
                approver_token=approver_grant.token,
                now=ts_now,
            )
        assert exc_info.value.sqlstate == "P0409"

        # Legitimate signed Slack callback approves cleanly!
        good_body = urllib.parse.urlencode(
            {"payload": json.dumps({"user": {"username": "bob"}, "actions": [{"value": approve_value}]})}
        ).encode("utf-8")
        dec = adapter.handle_slack_callback(
            good_body,
            timestamp=ts_now,
            signature=sign_slack_request(slack_secret, ts_now, good_body),
            approver_token=approver_grant.token,
            now=ts_now,
        )
        assert dec.decision == "APPROVED"
        assert dec.reply["ok"] is True
        assert dec.reply["decision"] == "APPROVED"
        assert dec.reply["approved_by"] == "finance-reviewer-bob"

        # 4. Grandchild submits a pending action; 1-click Fleet kill_switch executes revoke_subtree_v1 atomically
        sub2 = exec_client.submit(
            grandchild_token,
            "refund",
            "op_cp4_kill_2",
            args={"customer": "cust_99", "amount_cents": 120_000, "reason": "rogue loop"},
        )
        assert sub2["status"] == "AWAITING_APPROVAL"

        lock = capture_manifest_v7(auditor_dsn, spec)
        fleet = FleetControlPlane(
            targets=[
                ClusterTarget(
                    cluster_id="cluster-cp4",
                    auditor_dsn=auditor_dsn,
                    lock=lock,
                    spec=spec,
                    admin_dsn=admin_dsn,
                    exec_dsn=exec_dsn,
                    parent_token=root_grant.token,
                )
            ],
            audit_sink=audit_sink,
        )

        # Drift check before any tampering -> PASS
        drift_ok = fleet.check_drift()
        assert drift_ok.status == "PASS"
        assert drift_ok.healthy == 1

        # 1-click atomic subtree kill-switch on child_sha revokes child + grandchild AND cancels sub2 in 1 XID!
        kill_report = fleet.kill_switch(child_sha, "suspected prompt injection loop", actor="secops-oncall")
        assert kill_report.ok is True
        assert kill_report.results[0].mode_used == "subtree"
        assert kill_report.total_revoked_grants == 2  # child + grandchild
        assert kill_report.total_canceled_actions >= 1  # sub2 canceled atomically

        # Grandchild token is immediately rejected with 28000 GRANT_INVALID
        with pytest.raises(psycopg.Error) as rev_exc:
            exec_client.submit(
                grandchild_token,
                "refund",
                "op_cp4_after_kill",
                args={"customer": "cust_99", "amount_cents": 100},
            )
        assert rev_exc.value.sqlstate == "28000"

        # Pending queue is now empty (sub2 was canceled in the same revoking XID)
        assert adapter.fetch_pending(approver_grant.token, verb="refund") == []

        # 5. Introduce deliberate privilege drift -> Fleet check_drift catches it as FAIL!
        with psycopg.connect(admin_su_dsn, autocommit=True) as su:
            su.execute(f'GRANT SELECT ON pgcage.actions TO "{roles.exec}"')
        drift_fail = fleet.check_drift()
        assert drift_fail.status == "FAIL"
        assert drift_fail.drifted == 1

        # 6. Flush final Object Lock batch and verify full hash chain offline!
        batch_sink.flush()
        v_ndjson = verify_audit_chain(audit_path, hmac_key=audit_hmac)
        assert v_ndjson.ok is True
        assert v_ndjson.entries_checked == 6  # 2 mints + 1 approval + 1 drift PASS + 1 kill_switch + 1 drift FAIL

        v_worm = verify_audit_chain(worm_store.batches, hmac_key=audit_hmac)
        assert v_worm.ok is True
        assert v_worm.entries_checked == 6
        assert v_worm.head_sha256 == v_ndjson.head_sha256

        # Ensure no plaintext bearer tokens leaked into the external audit stream
        audit_text = audit_path.read_text(encoding="utf-8")
        for secret_tok in (root_grant.token, approver_grant.token, child_token, grandchild_token):
            assert secret_tok not in audit_text

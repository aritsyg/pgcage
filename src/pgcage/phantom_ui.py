"""Zero-dependency mobile-first Approve / Masked Diff / Atomic Undo HTTP server (`pgcage phantom ui`).

Security posture (loopback hardening + pairing authentication):
- Binds strictly to IPv4 loopback (`127.0.0.1` or `localhost`) unless `allow_lan=True` AND explicit
  `allowed_hosts` are supplied by the operator.
- Requires out-of-band pairing (`/?pair=<secret>` or `POST /api/pair`) to mint an `HttpOnly;
  SameSite=Strict` session cookie paired with a per-session CSRF token; unauthenticated requests
  never receive CSRF tokens or draft diffs.
- Enforces exact `Host` authority validation on every HTTP method (anti-DNS-rebinding).
- Enforces `Sec-Fetch-Site` (`same-origin`, `none`, or absent) on every API request.
- Enforces single same-origin `Origin`, exact `Content-Type: application/json`, and constant-time
  per-session `X-PgCage-CSRF` on every authenticated `POST`.
- Fresh per-response CSP nonce (`default-src 'none'`, zero `'unsafe-inline'`), `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, strict HTTP/1.1 framing, 16 KiB
  body cap, bounded concurrency semaphore (32), and strict duplicate-key / NaN-rejecting JSON parsing.
- Zero arbitrary SQL endpoint: every route executes only typed `PhantomApprover` / `PhantomWorker` /
  `PhantomClient` RPCs.
"""
from __future__ import annotations

import concurrent.futures
import io
import ipaddress
import json
import re
import secrets
import selectors
import socket
import ssl
import threading
import time
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import parse_qs, urlparse

import psycopg

from .error_codes import sanitize_text_line
from .mcp_server import strict_json_loads
from .phantom_runtime import (
    PhantomApprover,
    PhantomClient,
    PhantomSqlProvenanceStore,
    PhantomWorker,
    _safe_pg_error_text,
)
from .v5_runtime import CommitOutcomeUnknown
from .tokens import load_grant_token

__all__ = ["PhantomUiService", "create_phantom_ui_server"]

UI_HTML_PATH = Path(__file__).with_name("phantom_ui.html")
MAX_HEADER_BYTES = 16_384
MAX_BODY_BYTES = 16_384
MAX_CONCURRENT_REQUESTS = 32
MAX_WORKER_QUEUE = 128
MAX_PENDING_INGRESS = 512
MAX_PER_IP_REQUESTS = 4
MAX_UI_SESSIONS = 32
SOCKET_TIMEOUT_S = 5.0
REQUEST_DEADLINE_S = 5.0
SESSION_COOKIE_NAME = "pgcage_ph_sid"
ALLOWED_FETCH_SITES = frozenset({"same-origin", "none"})
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"),
    ("Cache-Control", "no-store"),
)

_PAIR_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>pgcage UNCOMMITTABLE — Pair Session</title>
<style nonce="__CSP_NONCE__">
body{margin:0;background:#0a0d12;color:#edf2f8;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:16px}
.box{width:100%;max-width:400px;background:#121720;border:1px solid #252f42;border-radius:12px;padding:20px}
.tag{display:inline-block;padding:3px 8px;border-radius:6px;font-family:ui-monospace,monospace;font-size:11px;font-weight:700;background:rgba(52,211,153,.12);color:#34d399;border:1px solid rgba(52,211,153,.3);margin-bottom:10px}
h1{margin:0 0 6px;font-size:18px}
p{margin:0 0 14px;color:#8b9bb4;font-size:13px;line-height:1.45}
input{width:100%;box-sizing:border-box;min-height:42px;padding:8px 10px;border-radius:8px;border:1px solid #252f42;background:#0a0d12;color:#edf2f8;font-family:ui-monospace,monospace;font-size:13px;margin-bottom:10px}
button{width:100%;min-height:44px;border-radius:10px;border:1px solid #10b981;background:#059669;color:#fff;font-size:14px;font-weight:600;cursor:pointer}
.err{color:#f87171;font-size:12px;margin-top:8px;min-height:16px}
</style>
</head>
<body>
<div class="box">
  <span class="tag">25P99 GATE</span>
  <h1>Pair Review Session</h1>
  <p>Open the pairing link printed by <code>pgcage phantom ui</code> or paste the pairing code below.</p>
  <input id="code" type="password" autocomplete="off" placeholder="Paste pairing code">
  <button id="go" type="button">Unlock Review UI</button>
  <div id="err" class="err"></div>
</div>
<script nonce="__CSP_NONCE__">
(function(){
  "use strict";
  const btn = document.getElementById("go");
  const inp = document.getElementById("code");
  const err = document.getElementById("err");
  async function submit(){
    err.textContent = "";
    btn.disabled = true;
    try {
      const res = await fetch("/api/pair", {
        method: "POST",
        credentials: "same-origin",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({secret: inp.value.trim()})
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
      window.location.replace("/");
    } catch (e) {
      err.textContent = String(e.message || e);
      btn.disabled = false;
    }
  }
  btn.addEventListener("click", submit);
  inp.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
})();
</script>
</body>
</html>"""


def _csp(nonce: str) -> str:
    return (
        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
        "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )


class PhantomUiService:
    """Backend state adapter for the UNCOMMITTABLE review UI."""

    def __init__(
        self,
        *,
        approver_dsn: str,
        approver_token: str | None = None,
        approver_token_file: str | Path | None = None,
        approver_token_loader: Callable[[], str] | None = None,
        worker_dsn: str | None = None,
        exec_dsn: str | None = None,
        agent_token: str | None = None,
        agent_token_file: str | Path | None = None,
        agent_token_loader: Callable[[], str] | None = None,
        pair_secret: str | None = None,
        one_click_undo: bool = False,
        provenance_store: PhantomSqlProvenanceStore | None = None,
        provenance_dir: str | Path | None = None,
    ) -> None:
        self.pair_secret = pair_secret or secrets.token_urlsafe(24)
        self._one_click_undo = bool(one_click_undo)
        self._session_lock = threading.Lock()
        self._sessions: OrderedDict[str, str] = OrderedDict()  # sid -> per-session csrf token
        self._approver = PhantomApprover(approver_dsn)
        self._approver_token = approver_token
        self._approver_token_file = Path(approver_token_file) if approver_token_file else None
        self._approver_token_loader = approver_token_loader
        self._worker = PhantomWorker(worker_dsn) if worker_dsn else None
        self._client = PhantomClient(exec_dsn) if exec_dsn else None
        self._agent_token = agent_token
        self._agent_token_file = Path(agent_token_file) if agent_token_file else None
        self._agent_token_loader = agent_token_loader
        self._provenance = (
            provenance_store
            if provenance_store is not None
            else PhantomSqlProvenanceStore(storage_dir=provenance_dir)
        )

    def record_sql_preview(
        self,
        sql_text: str,
        *,
        action_uid: str | None = None,
        draft_uid: str | None = None,
    ) -> str | None:
        """Attach an untrusted SQL provenance snippet to an action/draft for UI inspection."""
        return self._provenance.record(sql_text, action_uid=action_uid, draft_uid=draft_uid)

    def verify_pair_secret(self, candidate: str) -> bool:
        try:
            with self._session_lock:
                return bool(candidate) and secrets.compare_digest(
                    candidate.encode("ascii"),
                    self.pair_secret.encode("ascii"),
                )
        except UnicodeEncodeError:
            return False

    def consume_pair_secret(self, candidate: str) -> bool:
        """Verify pairing secret in constant time and rotate immediately on success (single-use — Opus P2-10 / Sol P1-14)."""
        try:
            cand_bytes = candidate.encode("ascii")
        except UnicodeEncodeError:
            return False
        with self._session_lock:
            if not candidate or not secrets.compare_digest(cand_bytes, self.pair_secret.encode("ascii")):
                return False
            self.pair_secret = secrets.token_urlsafe(24)
            return True

    def create_session(self) -> tuple[str, str]:
        sid = secrets.token_urlsafe(24)
        csrf = secrets.token_urlsafe(24)
        with self._session_lock:
            self._sessions[sid] = csrf
            while len(self._sessions) > MAX_UI_SESSIONS:
                self._sessions.popitem(last=False)
        return sid, csrf

    def get_session_csrf(self, sid: str | None) -> str | None:
        if not sid:
            return None
        with self._session_lock:
            csrf = self._sessions.get(sid)
            if csrf is not None:
                self._sessions.move_to_end(sid)
            return csrf

    @property
    def auto_apply(self) -> bool:
        return self._worker is not None

    @property
    def can_undo(self) -> bool:
        return self._client is not None and (
            self._agent_token is not None
            or self._agent_token_file is not None
            or self._agent_token_loader is not None
        )

    def _get_approver_token(self) -> str:
        if self._approver_token_loader is not None:
            return self._approver_token_loader()
        if self._approver_token_file is not None:
            return load_grant_token(token_file=self._approver_token_file)
        if self._approver_token:
            return self._approver_token
        raise RuntimeError("approver grant token not configured")

    def _get_agent_token(self) -> str:
        if self._agent_token_loader is not None:
            return self._agent_token_loader()
        if self._agent_token_file is not None:
            return load_grant_token(token_file=self._agent_token_file)
        if self._agent_token:
            return self._agent_token
        raise RuntimeError("agent grant token not configured")

    def snapshot_state(self, *, preview_limit: int = 50) -> dict[str, Any]:
        tok = self._get_approver_token()
        pending = self._approver.list_pending(tok, limit=50)
        enriched: list[dict[str, Any]] = []
        for item in pending:
            args = item.get("args") or {}
            duid = args.get("draft_uid")
            auid = item.get("action_uid")
            draft_data: dict[str, Any] | None = None
            if isinstance(duid, str) and _UUID_RE.match(duid):
                try:
                    draft_data = self._approver.draft(tok, duid, limit=preview_limit, offset=0)
                except psycopg.Error:
                    draft_data = None
            sql_preview = self._provenance.lookup(
                action_uid=auid if isinstance(auid, str) else None,
                draft_uid=duid if isinstance(duid, str) else None,
            )
            row_item: dict[str, Any] = {**item, "draft": draft_data}
            if sql_preview:
                row_item["sql_preview"] = sql_preview
            enriched.append(row_item)
        hist = self._approver.history(tok, limit=50)
        hist_items: list[dict[str, Any]] = []
        for h in (hist.get("items") or []):
            h_item = dict(h)
            h_auid = h_item.get("action_uid")
            h_duid = h_item.get("draft_uid")
            h_sql = self._provenance.lookup(
                action_uid=h_auid if isinstance(h_auid, str) else None,
                draft_uid=h_duid if isinstance(h_duid, str) else None,
            )
            if h_sql:
                h_item["sql_preview"] = h_sql
            hist_items.append(h_item)
        return {
            "ok": True,
            "auto_apply": self.auto_apply,
            "can_undo": self.can_undo,
            "one_click_undo": bool(self._one_click_undo and self.can_undo),
            "pending": enriched,
            "history": hist_items,
        }

    def get_draft(self, draft_uid: str, *, limit: int = 100, offset: int = 0) -> dict[str, Any]:
        if not _UUID_RE.match(draft_uid):
            raise ValueError("draft_uid must be a valid UUID")
        if not (1 <= int(limit) <= 200):
            raise ValueError("limit must be in [1, 200]")
        if int(offset) < 0:
            raise ValueError("offset must be non-negative")
        tok = self._get_approver_token()
        return self._approver.draft(tok, draft_uid, limit=int(limit), offset=int(offset))

    def decide_and_maybe_apply(
        self,
        *,
        action_uid: str,
        draft_uid: str | None,
        decision: str,
        reason: str = "",
        display_digest: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(action_uid, str) or not _UUID_RE.match(action_uid):
            raise ValueError("action_uid must be a valid UUID")
        if draft_uid is not None and (not isinstance(draft_uid, str) or not _UUID_RE.match(draft_uid)):
            raise ValueError("draft_uid must be a valid UUID")
        if not isinstance(decision, str):
            raise ValueError("decision must be a string")
        if not isinstance(reason, str):
            raise ValueError("reason must be a string")
        norm_dec = decision.strip().upper()
        if norm_dec in ("APPROVE", "APPROVED"):
            if not isinstance(display_digest, str) or not _HEX64_RE.match(display_digest.strip()):
                raise ValueError("display_digest must be a 64-character lowercase hex SHA-256 digest when approving")
            display_digest = display_digest.strip()
        elif display_digest is not None:
            if not isinstance(display_digest, str) or not _HEX64_RE.match(display_digest.strip()):
                raise ValueError("display_digest must be a 64-character lowercase hex SHA-256 digest")
            display_digest = display_digest.strip()
        tok = self._get_approver_token()
        dec = self._approver.decide(
            tok,
            action_uid,
            decision,
            draft_uid=draft_uid,
            reason=reason[:200],
            expected_display_digest=display_digest,
        )
        applied: dict[str, Any] | None = None
        if self._worker is not None and norm_dec in ("APPROVE", "APPROVED"):
            # Sol P1-12: run_once(expected_action_uid=...) NEVER claims/executes an unrelated queue head!
            applied = self._worker.run_once(expected_action_uid=action_uid)
        return {"ok": True, "approved_action_uid": action_uid, "decision": dec, "applied": applied}

    def propose_undo(self, target_action_uid: str, *, immediate: bool = False) -> dict[str, Any]:
        if not isinstance(target_action_uid, str) or not _UUID_RE.match(target_action_uid):
            raise ValueError("target_action_uid must be a valid UUID")
        if self._client is None:
            raise ValueError("undo requires --exec-dsn and --agent-token-file")
        tok = self._get_agent_token()
        prop = self._client.propose_undo(tok, target_action_uid)
        if immediate and self._one_click_undo:
            undo_action_uid = str(prop.get("action_uid") or "")
            undo_draft_uid = str(prop.get("draft_uid") or "")
            if _UUID_RE.match(undo_action_uid) and _UUID_RE.match(undo_draft_uid):
                appr_tok = self._get_approver_token()
                draft_obj = self._approver.draft(appr_tok, undo_draft_uid, limit=1, offset=0)
                digest = str(draft_obj.get("display_digest") or "").strip()
                if _HEX64_RE.match(digest):
                    dec = self._approver.decide(
                        appr_tok,
                        undo_action_uid,
                        "APPROVED",
                        draft_uid=undo_draft_uid,
                        reason="1-click undo",
                        expected_display_digest=digest,
                    )
                    applied = (
                        self._worker.run_once(expected_action_uid=undo_action_uid)
                        if self._worker is not None
                        else None
                    )
                    return {
                        **prop,
                        "immediate": True,
                        "decision": dec,
                        "applied": applied,
                    }
        return prop


def _normalize_allowed_hosts(raw: str, port: int, *, use_tls: bool) -> tuple[set[str], set[str]]:
    """Return `(valid_host_headers, valid_origins)` handling IPv6 brackets and default ports 80/443 (Neon P2-07 + Sol P2-2)."""
    h = raw.strip().lower()
    if not h or any(ch in h for ch in ("/", "\\", "@", " ", "\r", "\n")):
        raise ValueError(f"invalid allowed host {raw!r}")
    scheme = "https" if use_tls else "http"
    default_port = 443 if use_tls else 80
    if h.startswith("["):
        end_b = h.find("]")
        if end_b == -1:
            raise ValueError(f"invalid IPv6 allowed host {raw!r}")
        inner = h[1:end_b]
        try:
            ipv6_norm = ipaddress.IPv6Address(inner).compressed
        except ValueError as exc:
            raise ValueError(f"invalid IPv6 literal in allowed host {raw!r}") from exc
        host_only = f"[{ipv6_norm}]"
        rest = h[end_b + 1 :]
        if not rest:
            port_num = port
        elif rest.startswith(":") and rest[1:].isdigit():
            port_num = int(rest[1:])
        else:
            raise ValueError(f"invalid IPv6 allowed host {raw!r}")
    elif "[" in h or "]" in h:
        raise ValueError(f"invalid allowed host {raw!r}")
    elif ":" in h:
        # Neon P1-4: reject unbracketed IPv6 literals (e.g. ::1 or 2001:db8::443) instead of corrupting host/port!
        if h.count(":") > 1:
            raise ValueError(f"IPv6 allowed host must be bracketed (e.g. [::1]:8766), got {raw!r}")
        host_only, port_s = h.rsplit(":", 1)
        if not host_only or not port_s.isdigit():
            raise ValueError(f"invalid allowed host {raw!r}")
        port_num = int(port_s)
    else:
        host_only = h
        port_num = port
    if not (1 <= port_num <= 65535):
        raise ValueError(f"invalid port {port_num} in allowed host {raw!r}")
    hosts = {f"{host_only}:{port_num}"}
    origins = {f"{scheme}://{host_only}:{port_num}"}
    if port_num == default_port:
        hosts.add(host_only)
        origins.add(f"{scheme}://{host_only}")
    return hosts, origins


def create_phantom_ui_server(
    service: PhantomUiService,
    *,
    host: str = "127.0.0.1",
    port: int = 8766,
    allow_lan: bool = False,
    allowed_hosts: Iterable[str] | None = None,
    ssl_certfile: str | Path | None = None,
    ssl_keyfile: str | Path | None = None,
    allow_insecure_lan: bool = False,
    request_deadline_s: float = REQUEST_DEADLINE_S,
    max_per_ip: int = MAX_PER_IP_REQUESTS,
) -> Any:
    """Create a hardened stdlib event-driven ingress + bounded-worker HTTP/HTTPS server for the UNCOMMITTABLE review UI."""
    extra_hosts = [h.strip() for h in (allowed_hosts or ()) if isinstance(h, str) and h.strip()]
    use_tls = bool(ssl_certfile or ssl_keyfile)
    if bool(ssl_certfile) != bool(ssl_keyfile):
        raise ValueError("both ssl_certfile and ssl_keyfile must be provided together for TLS")
    if not allow_lan and host.strip("[]") not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"phantom ui binds strictly to loopback 127.0.0.1/localhost/::1 unless allow_lan=True (got {host!r})")
    if allow_lan and not extra_hosts:
        raise ValueError("allow_lan=True requires at least one explicit --allowed-host (e.g. 192.168.1.50:8766)")
    if allow_lan and not use_tls and not allow_insecure_lan:
        raise ValueError(
            "allow_lan=True requires TLS (--tls-cert and --tls-key) to protect pairing & session cookies "
            "(or pass allow_insecure_lan=True / --insecure-lan only behind a trusted TLS proxy)"
        )
    # Sol P2-1/P2-2: validate every --allowed-host syntactically BEFORE creating/binding the server socket!
    if allow_lan:
        probe_port = int(port) if int(port) > 0 else 8766
        for h in extra_hosts:
            _normalize_allowed_hosts(h, probe_port, use_tls=use_tls)
    deadline_s = max(0.2, float(request_deadline_s))
    _ = max_per_ip  # kept for backwards-compatible signature; non-blocking selectors ingress eliminates per-IP lockout
    page_template = UI_HTML_PATH.read_text(encoding="utf-8")
    valid_hosts: set[str] = set()
    valid_origins: set[str] = set()
    req_local = threading.local()

    def _cancel_read_deadline() -> None:
        return

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def version_string(self) -> str:
            return "pgcage-phantom-ui"

        def setup(self) -> None:
            self.connection = self.request
            self.connection.settimeout(SOCKET_TIMEOUT_S)
            self.rfile = io.BytesIO(getattr(req_local, "raw_bytes", b""))
            self.wfile = self.connection.makefile("wb", self.wbufsize)

        def finish(self) -> None:
            try:
                if not self.wfile.closed:
                    self.wfile.flush()
            except OSError:
                pass
            try:
                self.wfile.close()
            except OSError:
                pass
            try:
                self.rfile.close()
            except OSError:
                pass

        def log_message(self, format: str, *args: Any) -> None:
            return

        def handle_expect_100(self) -> bool:
            # _SelectorsReviewServer already handles Expect: 100-continue at header completion (RFC 9110 §10.1.1).
            return True

        def parse_request(self) -> bool:
            self.command = None
            self.request_version = self.protocol_version
            self.close_connection = True
            self.requestline = str(self.raw_requestline, "iso-8859-1").rstrip("\r\n")
            parts = self.requestline.split(" ")
            if len(parts) != 3 or not all(re.fullmatch(r"[!-~]+", p) for p in parts):
                self.send_error(HTTPStatus.BAD_REQUEST)
                return False
            if parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
                known = re.fullmatch(r"HTTP/[0-9]+\.[0-9]+", parts[2])
                self.send_error(HTTPStatus.HTTP_VERSION_NOT_SUPPORTED if known else HTTPStatus.BAD_REQUEST)
                return False
            try:
                urlparse(parts[1])
            except ValueError:
                self.send_error(HTTPStatus.BAD_REQUEST)
                return False
            if not super().parse_request():
                return False
            # Sol P1-12 defense-in-depth: enforce identical framing rules for ALL methods!
            if self.headers.get("Transfer-Encoding") is not None:
                self.send_error(HTTPStatus.BAD_REQUEST)
                return False
            cl_vals = self.headers.get_all("Content-Length") or []
            if len(cl_vals) > 1:
                self.send_error(HTTPStatus.BAD_REQUEST)
                return False
            if cl_vals:
                raw_cl = cl_vals[0].strip()
                if not (raw_cl.isascii() and raw_cl.isdigit()):
                    self.send_error(HTTPStatus.BAD_REQUEST)
                    return False
                if len(raw_cl) > 9 or int(raw_cl) > MAX_BODY_BYTES:
                    self.send_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                    return False
                if parts[0] in ("GET", "HEAD", "OPTIONS") and int(raw_cl) > 0:
                    self.send_error(HTTPStatus.BAD_REQUEST)
                    return False
            exp_vals = self.headers.get_all("Expect") or []
            for ev in exp_vals:
                toks = [t.strip().lower() for t in ev.split(",") if t.strip()]
                if not toks or any(t != "100-continue" for t in toks):
                    self.send_error(HTTPStatus.EXPECTATION_FAILED)
                    return False
            return True

        def _send_headers(
            self,
            status: int,
            content_type: str,
            length: int,
            *,
            close: bool = True,
            nonce: str | None = None,
            extra_headers: tuple[tuple[str, str], ...] = (),
        ) -> None:
            if self.request_version == "HTTP/0.9":
                self.request_version = self.protocol_version
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            for k, v in SECURITY_HEADERS:
                self.send_header(k, v)
            for k, v in extra_headers:
                self.send_header(k, v)
            self.send_header("Content-Security-Policy", _csp(nonce or secrets.token_urlsafe(18)))
            if close:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()

        def _send_json(
            self,
            status: int,
            data: Any,
            *,
            close: bool = True,
            extra_headers: tuple[tuple[str, str], ...] = (),
        ) -> None:
            raw = json.dumps(data, default=str, allow_nan=False).encode("utf-8")
            self._send_headers(
                status, "application/json; charset=utf-8", len(raw), close=close, extra_headers=extra_headers,
            )
            self.wfile.write(raw)

        def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
            try:
                phrase = HTTPStatus(code).phrase.lower()
            except ValueError:
                phrase = "error"
            self._send_json(code, {"error": phrase}, close=True)

        def _check_host(self) -> bool:
            hosts = self.headers.get_all("Host") or []
            if len(hosts) != 1:
                return False
            return hosts[0].strip().lower() in valid_hosts

        def _check_fetch_site(self) -> bool:
            sites = self.headers.get_all("Sec-Fetch-Site") or []
            return all(s.strip().lower() in ALLOWED_FETCH_SITES for s in sites)

        def _check_origin(self) -> bool:
            origins = self.headers.get_all("Origin") or []
            if len(origins) != 1:
                return False
            return origins[0].strip().lower() in valid_origins

        def _check_json_content_type(self) -> bool:
            cts = self.headers.get_all("Content-Type") or []
            if len(cts) != 1:
                return False
            media_type = cts[0].split(";", 1)[0].strip().lower()
            return media_type == "application/json"

        def _session_csrf(self) -> str | None:
            raw_cookies = self.headers.get_all("Cookie") or []
            for header_val in raw_cookies:
                jar: SimpleCookie = SimpleCookie()
                try:
                    jar.load(header_val)
                except CookieError:
                    continue
                morsel = jar.get(SESSION_COOKIE_NAME)
                if morsel is not None:
                    csrf = service.get_session_csrf(morsel.value)
                    if csrf is not None:
                        return csrf
            return None

        def _check_csrf(self, session_csrf: str) -> bool:
            tokens = self.headers.get_all("X-PgCage-CSRF") or []
            if len(tokens) != 1:
                return False
            try:
                return secrets.compare_digest(tokens[0].encode("ascii"), session_csrf.encode("ascii"))
            except UnicodeEncodeError:
                return False

        def _session_cookie_header(self, sid: str) -> tuple[str, str]:
            sec = "; Secure" if use_tls else ""
            return ("Set-Cookie", f"{SESSION_COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict{sec}; Path=/")

        def _read_json_body(self) -> tuple[dict[str, Any] | None, int | None, str | None]:
            if self.headers.get("Transfer-Encoding") is not None:
                return None, HTTPStatus.BAD_REQUEST, "Transfer-Encoding is not supported"
            cl_vals = self.headers.get_all("Content-Length") or []
            if len(cl_vals) > 1:
                return None, HTTPStatus.BAD_REQUEST, "duplicate Content-Length header"
            if not cl_vals:
                return {}, None, None
            raw_cl = cl_vals[0].strip()
            if not (raw_cl.isascii() and raw_cl.isdigit()):
                return None, HTTPStatus.BAD_REQUEST, "invalid Content-Length"
            if len(raw_cl) > 9 or int(raw_cl) > MAX_BODY_BYTES:
                return None, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request body too large"
            length = int(raw_cl)
            if length == 0:
                return {}, None, None
            try:
                raw = self.rfile.read(length)
            except TimeoutError:
                return None, HTTPStatus.REQUEST_TIMEOUT, "request body timed out"
            if len(raw) != length:
                return None, HTTPStatus.BAD_REQUEST, "truncated request body"
            try:
                data = strict_json_loads(raw.decode("utf-8", errors="strict"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                return None, HTTPStatus.BAD_REQUEST, "malformed JSON body"
            if not isinstance(data, dict):
                return None, HTTPStatus.BAD_REQUEST, "JSON body must be an object"
            return data, None, None

        def _reject_method(self) -> None:
            _cancel_read_deadline()
            if not self._check_host():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden host"}, close=True)
                return
            self._send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method not allowed"}, close=True)

        do_HEAD = _reject_method
        do_PUT = _reject_method
        do_DELETE = _reject_method
        do_PATCH = _reject_method
        do_OPTIONS = _reject_method

        def do_GET(self) -> None:
            _cancel_read_deadline()
            try:
                self._handle_get()
            except Exception:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal server error"}, close=True)

        def _handle_get(self) -> None:
            if not self._check_host():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden host"}, close=True)
                return
            parsed = urlparse(self.path)
            if parsed.path in ("/", "/index.html"):
                if not self._check_fetch_site():
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden fetch site"}, close=True)
                    return
                qs = parse_qs(parsed.query, keep_blank_values=True)
                if "pair" in qs:
                    # Query-string pairing is loopback-only; LAN mode requires POST /api/pair JSON body!
                    if allow_lan:
                        self._send_json(
                            HTTPStatus.FORBIDDEN,
                            {"error": "LAN mode requires POST /api/pair instead of URL query pairing"},
                            close=True,
                        )
                        return
                    pair_vals = qs["pair"]
                    if len(pair_vals) != 1 or not service.consume_pair_secret(pair_vals[0]):
                        self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid pairing code"}, close=True)
                        return
                    sid, _csrf = service.create_session()
                    self._send_headers(
                        HTTPStatus.SEE_OTHER,
                        "text/plain; charset=utf-8",
                        0,
                        extra_headers=(("Location", "/"), self._session_cookie_header(sid)),
                    )
                    return
                session_csrf = self._session_csrf()
                nonce = secrets.token_urlsafe(18)
                if session_csrf is None:
                    body = _PAIR_HTML.replace("__CSP_NONCE__", nonce).encode("utf-8")
                else:
                    body = (
                        page_template
                        .replace("__CSRF_TOKEN__", session_csrf)
                        .replace("__CSP_NONCE__", nonce)
                        .encode("utf-8")
                    )
                self._send_headers(HTTPStatus.OK, "text/html; charset=utf-8", len(body), nonce=nonce)
                self.wfile.write(body)
                return
            if not self._check_fetch_site():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden fetch site"}, close=True)
                return
            if self._session_csrf() is None:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "authentication required"}, close=True)
                return
            try:
                if parsed.path == "/api/state":
                    self._send_json(HTTPStatus.OK, service.snapshot_state())
                    return
                if parsed.path == "/api/draft":
                    qs = parse_qs(parsed.query, keep_blank_values=True)
                    if any(len(v) != 1 for v in qs.values()):
                        raise ValueError("duplicate query parameters are not allowed")
                    duid = (qs.get("draft_uid") or [""])[0]
                    limit = int((qs.get("limit") or ["100"])[0])
                    offset = int((qs.get("offset") or ["0"])[0])
                    self._send_json(HTTPStatus.OK, service.get_draft(duid, limit=limit, offset=offset))
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": sanitize_text_line(exc, 200)})
            except CommitOutcomeUnknown as exc:
                # Sol P1-11: surface indeterminate commit outcome distinctly (503) instead of generic 500!
                self._send_json(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    {"error": "COMMIT_OUTCOME_UNKNOWN", "code": "COMMIT_OUTCOME_UNKNOWN", "detail": sanitize_text_line(exc, 200)},
                    close=True,
                )
            except psycopg.Error as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": _safe_pg_error_text(exc)})

        def do_POST(self) -> None:
            try:
                self._handle_post()
            except Exception:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal server error"}, close=True)

        def _handle_post(self) -> None:
            if not self._check_host() or not self._check_fetch_site() or not self._check_origin():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden host or origin"}, close=True)
                return
            if not self._check_json_content_type():
                self._send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "Content-Type must be application/json"}, close=True)
                return
            parsed = urlparse(self.path)
            if parsed.path == "/api/pair":
                data, err_code, err_msg = self._read_json_body()
                _cancel_read_deadline()
                if err_code is not None or data is None:
                    self._send_json(err_code or HTTPStatus.BAD_REQUEST, {"error": err_msg or "bad request"}, close=True)
                    return
                secret_val = data.get("secret")
                if not isinstance(secret_val, str) or not service.consume_pair_secret(secret_val.strip()):
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid pairing code"}, close=True)
                    return
                sid, _csrf = service.create_session()
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True},
                    extra_headers=(self._session_cookie_header(sid),),
                )
                return
            session_csrf = self._session_csrf()
            if session_csrf is None:
                _cancel_read_deadline()
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "authentication required"}, close=True)
                return
            if not self._check_csrf(session_csrf):
                _cancel_read_deadline()
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden csrf"}, close=True)
                return
            data, err_code, err_msg = self._read_json_body()
            _cancel_read_deadline()
            if err_code is not None or data is None:
                self._send_json(err_code or HTTPStatus.BAD_REQUEST, {"error": err_msg or "bad request"}, close=True)
                return
            try:
                if parsed.path == "/api/decide":
                    action_uid = data.get("action_uid")
                    draft_uid = data.get("draft_uid")
                    decision = data.get("decision")
                    reason = data.get("reason", "")
                    digest = data.get("display_digest")
                    if not isinstance(action_uid, str):
                        raise ValueError("action_uid must be a string")
                    if draft_uid is not None and not isinstance(draft_uid, str):
                        raise ValueError("draft_uid must be a string or null")
                    if not isinstance(decision, str):
                        raise ValueError("decision must be a string")
                    if not isinstance(reason, str):
                        raise ValueError("reason must be a string")
                    if digest is not None and not isinstance(digest, str):
                        raise ValueError("display_digest must be a string or null")
                    res = service.decide_and_maybe_apply(
                        action_uid=action_uid,
                        draft_uid=draft_uid,
                        decision=decision,
                        reason=reason,
                        display_digest=digest,
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return
                if parsed.path == "/api/undo":
                    target_uid = data.get("target_action_uid")
                    if not isinstance(target_uid, str):
                        raise ValueError("target_action_uid must be a string")
                    immediate = bool(data.get("immediate", False))
                    res = service.propose_undo(target_uid, immediate=immediate)
                    self._send_json(HTTPStatus.OK, res)
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": sanitize_text_line(exc, 200)})
            except CommitOutcomeUnknown as exc:
                # Sol P1-11: surface indeterminate commit outcome distinctly (503) instead of generic 500!
                self._send_json(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    {"error": "COMMIT_OUTCOME_UNKNOWN", "code": "COMMIT_OUTCOME_UNKNOWN", "detail": sanitize_text_line(exc, 200)},
                    close=True,
                )
            except psycopg.Error as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": _safe_pg_error_text(exc)})

    tls_ctx: ssl.SSLContext | None = None
    if use_tls:
        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        tls_ctx.load_cert_chain(certfile=str(ssl_certfile), keyfile=str(ssl_keyfile))

    # Neon P1-4: detect IPv6 literal bind hosts (e.g. ::1) so ThreadingHTTPServer uses AF_INET6!
    bind_family = socket.AF_INET
    try:
        if ipaddress.ip_address(host.strip("[]")).version == 6:
            bind_family = socket.AF_INET6
            host = host.strip("[]")
    except ValueError:
        pass

    def _validate_and_frame_headers(
        head_bytes: bytes,
    ) -> tuple[int, bool, tuple[bytes, bytes] | None]:
        """Single strict HTTP framing decision for ALL methods before worker handoff (Sol P1-12).

        Returns `(expected_total_bytes, send_100_continue, error_response_or_None)`.
        """
        head_len = len(head_bytes)
        lines = head_bytes.split(b"\r\n")
        if not lines or not lines[0]:
            return head_len, False, (b"400 Bad Request", b'{"error": "bad request"}')
        # Neon P2-1 / Sol P2-03: reject bare CR or LF inside request line or any header line (RFC 9112)!
        if any(b"\r" in ln or b"\n" in ln for ln in lines):
            return head_len, False, (b"400 Bad Request", b'{"error": "malformed line ending"}')
        try:
            req_line = lines[0].decode("iso-8859-1")
        except UnicodeDecodeError:
            return head_len, False, (b"400 Bad Request", b'{"error": "bad request"}')
        parts = req_line.split(" ")
        if len(parts) != 3 or not all(re.fullmatch(r"[!-~]+", p) for p in parts):
            return head_len, False, (b"400 Bad Request", b'{"error": "bad request"}')
        method, target, version = parts
        if version not in ("HTTP/1.0", "HTTP/1.1"):
            known = re.fullmatch(r"HTTP/[0-9]+\.[0-9]+", version)
            if known:
                return head_len, False, (b"505 HTTP Version Not Supported", b'{"error": "http version not supported"}')
            return head_len, False, (b"400 Bad Request", b'{"error": "bad request"}')
        try:
            urlparse(target)
        except ValueError:
            return head_len, False, (b"400 Bad Request", b'{"error": "bad request"}')

        cl_vals: list[bytes] = []
        expect_100 = False
        for ln in lines[1:]:
            if not ln:
                continue
            # Reject obs-fold (leading whitespace) or lines without ':'
            if ln[:1] in (b" ", b"\t") or b":" not in ln:
                return head_len, False, (b"400 Bad Request", b'{"error": "malformed header"}')
            k, v = ln.split(b":", 1)
            if not k or any(ch <= 32 or ch >= 127 for ch in k):
                return head_len, False, (b"400 Bad Request", b'{"error": "malformed header name"}')
            kl = k.lower()
            vs = v.strip()
            if kl == b"transfer-encoding":
                return head_len, False, (b"400 Bad Request", b'{"error": "transfer-encoding not supported"}')
            if kl == b"content-length":
                cl_vals.append(vs)
            elif kl == b"expect":
                try:
                    ev = vs.decode("iso-8859-1")
                except UnicodeDecodeError:
                    return head_len, False, (b"417 Expectation Failed", b'{"error": "expectation failed"}')
                toks = [t.strip().lower() for t in ev.split(",") if t.strip()]
                if not toks or any(t != "100-continue" for t in toks):
                    return head_len, False, (b"417 Expectation Failed", b'{"error": "expectation failed"}')
                expect_100 = True

        if len(cl_vals) > 1:
            return head_len, False, (b"400 Bad Request", b'{"error": "duplicate content-length"}')
        cl_int = 0
        if len(cl_vals) == 1:
            raw_cl = cl_vals[0]
            if not (raw_cl.isascii() and raw_cl.isdigit()):
                return head_len, False, (b"400 Bad Request", b'{"error": "invalid content-length"}')
            if len(raw_cl) > 9 or int(raw_cl) > MAX_BODY_BYTES:
                return head_len, False, (b"413 Content Too Large", b'{"error": "request body too large"}')
            cl_int = int(raw_cl)
        if method in ("GET", "HEAD", "OPTIONS") and cl_int > 0:
            return head_len, False, (b"400 Bad Request", b'{"error": "request body not allowed for method"}')
        send_100 = bool(expect_100 and version == "HTTP/1.1" and cl_int > 0)
        return head_len + cl_int, send_100, None

    @dataclass
    class _IngressConn:
        sock: socket.socket
        addr: Any
        client_ip: str
        created_at: float
        phase: str  # "tls" | "read" | "write_100"
        buf: bytearray = field(default_factory=bytearray)
        out_buf: bytearray = field(default_factory=bytearray)
        head_end: int = -1
        expected_total: int = -1
        events: int = selectors.EVENT_READ

    class _SelectorsReviewServer:
        """Non-blocking `selectors` TLS + HTTP ingress feeding a bounded FIFO worker pool (Opus P1-1 / Sol P2-2).

        Incomplete TLS handshakes and slow header/body drippers NEVER occupy worker threads or semaphore slots.
        Even hundreds of reconnecting slowloris sockets from loopback or multiple LAN IPs cannot starve
        legitimate HTTP/HTTPS requests!
        """

        def __init__(self, bind_addr: tuple[str, int]) -> None:
            lsock = socket.socket(bind_family, socket.SOCK_STREAM)
            lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            lsock.bind(bind_addr)
            lsock.listen(128)
            lsock.setblocking(False)
            self._lsock = lsock
            self.server_address = lsock.getsockname()
            self.server_name = host
            self.server_port = int(self.server_address[1])
            self._wake_r, self._wake_w = socket.socketpair()
            self._wake_r.setblocking(False)
            self._wake_w.setblocking(False)
            self._sel = selectors.DefaultSelector()
            self._sel.register(self._lsock, selectors.EVENT_READ, data="accept")
            self._sel.register(self._wake_r, selectors.EVENT_READ, data="wake")
            self._pending: dict[int, _IngressConn] = {}
            self._stop_ev = threading.Event()
            self._stopped_ev = threading.Event()
            self._stopped_ev.set()  # Idle until serve_forever() enters its loop (single-owner shutdown, Sol P1-11)
            self._closed = False
            self._pool = concurrent.futures.ThreadPoolExecutor(
                max_workers=MAX_CONCURRENT_REQUESTS,
                thread_name_prefix="pgcage-ph-ui",
            )
            self._queue_sem = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS + MAX_WORKER_QUEUE)
            self._active_lock = threading.Lock()
            self._dispatched: dict[concurrent.futures.Future[None], Any] = {}

        def __enter__(self) -> "_SelectorsReviewServer":
            return self

        def __exit__(self, _et: Any, _ev: Any, _tb: Any) -> None:
            self.server_close()

        def _close_sock(self, sock: Any) -> None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

        def _drop_pending(self, st: _IngressConn, *, close_sock: bool = True) -> None:
            fd = st.sock.fileno()
            if fd >= 0:
                self._pending.pop(fd, None)
            else:
                for k, v in list(self._pending.items()):
                    if v is st:
                        self._pending.pop(k, None)
            try:
                self._sel.unregister(st.sock)
            except (KeyError, ValueError, OSError):
                pass
            if close_sock:
                self._close_sock(st.sock)

        def _set_events(self, st: _IngressConn, ev: int) -> None:
            if st.events != ev:
                st.events = ev
                try:
                    self._sel.modify(st.sock, ev, data=st)
                except (KeyError, ValueError, OSError):
                    self._drop_pending(st)

        def _evict_one_slow(self) -> None:
            if not self._pending:
                return
            ip_tally = Counter(st.client_ip for st in self._pending.values())
            top_ip, top_cnt = ip_tally.most_common(1)[0]
            if top_cnt > 1:
                candidates = [st for st in self._pending.values() if st.client_ip == top_ip]
            else:
                candidates = list(self._pending.values())
            victim = min(candidates, key=lambda s: s.created_at)
            self._drop_pending(victim)

        def _send_simple_response(self, sock: Any, status_line: bytes, body: bytes) -> None:
            # Sol P1-11 + Neon P2-2: STRICTLY NON-BLOCKING single best-effort send on selector thread (NEVER blocks ingress!)
            sec_hdrs = b"".join(f"{k}: {v}\r\n".encode("ascii") for k, v in SECURITY_HEADERS)
            resp = (
                b"HTTP/1.1 " + status_line + b"\r\n"
                b"Content-Type: application/json; charset=utf-8\r\n"
                b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
                + sec_hdrs
                + b"Connection: close\r\n\r\n" + body
            )
            try:
                sock.setblocking(False)
                sock.send(resp)
            except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError, ssl.SSLError, OSError):
                pass
            self._close_sock(sock)

        def _dispatch_ready(self, st: _IngressConn, raw_bytes: bytes) -> None:
            self._drop_pending(st, close_sock=False)
            if self._stop_ev.is_set() or self._closed:
                self._close_sock(st.sock)
                return
            if not self._queue_sem.acquire(blocking=False):
                self._send_simple_response(st.sock, b"503 Service Unavailable", b'{"error": "server busy"}')
                return
            try:
                st.sock.setblocking(True)
                st.sock.settimeout(SOCKET_TIMEOUT_S)
                fut = self._pool.submit(self._run_worker, st.sock, st.addr, raw_bytes)
                with self._active_lock:
                    self._dispatched[fut] = st.sock
                fut.add_done_callback(self._on_worker_done)
            except Exception:
                self._queue_sem.release()
                self._close_sock(st.sock)

        def _on_worker_done(self, fut: concurrent.futures.Future[None]) -> None:
            with self._active_lock:
                sock = self._dispatched.pop(fut, None)
            if fut.cancelled() and sock is not None:
                self._close_sock(sock)
                self._queue_sem.release()

        def _run_worker(self, conn_sock: Any, client_addr: Any, raw_bytes: bytes) -> None:
            req_local.raw_bytes = raw_bytes
            try:
                Handler(conn_sock, client_addr, self)
            except (ssl.SSLError, TimeoutError, OSError, ValueError):
                pass
            finally:
                req_local.raw_bytes = b""
                self._close_sock(conn_sock)
                self._queue_sem.release()

        def _accept_new(self) -> None:
            for _ in range(64):
                try:
                    raw_sock, addr = self._lsock.accept()
                except BlockingIOError:
                    break
                except OSError:
                    break
                try:
                    raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
                raw_sock.setblocking(False)
                if len(self._pending) >= MAX_PENDING_INGRESS:
                    self._evict_one_slow()
                client_ip = str(addr[0]) if isinstance(addr, tuple) and addr else "unknown"
                if tls_ctx is not None:
                    try:
                        conn_sock: socket.socket = tls_ctx.wrap_socket(
                            raw_sock, server_side=True, do_handshake_on_connect=False
                        )
                    except (ssl.SSLError, OSError):
                        self._close_sock(raw_sock)
                        continue
                    phase = "tls"
                else:
                    conn_sock = raw_sock
                    phase = "read"
                st = _IngressConn(
                    sock=conn_sock,
                    addr=addr,
                    client_ip=client_ip,
                    created_at=time.monotonic(),
                    phase=phase,
                )
                try:
                    self._sel.register(conn_sock, selectors.EVENT_READ, data=st)
                except (ValueError, OSError):
                    self._close_sock(conn_sock)
                    continue
                self._pending[conn_sock.fileno()] = st
                # Drive initial TLS handshake step / immediate read right away!
                self._step_conn(st)

        def _flush_out_buf(self, st: _IngressConn) -> bool:
            """Non-blocking flush of interim `100 Continue` bytes; returns True when flushed."""
            while st.out_buf:
                try:
                    sent = st.sock.send(st.out_buf)
                except (BlockingIOError, ssl.SSLWantWriteError):
                    self._set_events(st, selectors.EVENT_WRITE)
                    return False
                except ssl.SSLWantReadError:
                    self._set_events(st, selectors.EVENT_READ)
                    return False
                except (ssl.SSLError, OSError):
                    self._drop_pending(st)
                    return False
                if sent <= 0:
                    self._drop_pending(st)
                    return False
                del st.out_buf[:sent]
            st.phase = "read"
            self._set_events(st, selectors.EVENT_READ)
            return True

        def _step_conn(self, st: _IngressConn) -> None:
            if st.phase == "tls":
                try:
                    st.sock.do_handshake()  # type: ignore[attr-defined]
                except ssl.SSLWantReadError:
                    self._set_events(st, selectors.EVENT_READ)
                    return
                except ssl.SSLWantWriteError:
                    self._set_events(st, selectors.EVENT_WRITE)
                    return
                except (ssl.SSLError, OSError):
                    self._drop_pending(st)
                    return
                st.phase = "read"
                self._set_events(st, selectors.EVENT_READ)
            if st.phase == "write_100":
                if not self._flush_out_buf(st):
                    return
            # Non-blocking read loop (drains buffered TLS application records too!)
            while True:
                try:
                    chunk = st.sock.recv(4096)
                except (BlockingIOError, ssl.SSLWantReadError):
                    self._set_events(st, selectors.EVENT_READ)
                    return
                except ssl.SSLWantWriteError:
                    self._set_events(st, selectors.EVENT_WRITE)
                    return
                except (ssl.SSLError, OSError):
                    self._drop_pending(st)
                    return
                if not chunk:
                    # Client closed write side early: if headers arrived with incomplete body -> 400, else drop
                    if st.head_end != -1:
                        self._drop_pending(st, close_sock=False)
                        self._send_simple_response(
                            st.sock,
                            b"400 Bad Request",
                            b'{"error": "truncated request body"}',
                        )
                    else:
                        self._drop_pending(st)
                    return
                st.buf.extend(chunk)
                if st.head_end == -1:
                    idx = st.buf.find(b"\r\n\r\n")
                    if idx == -1:
                        if len(st.buf) > MAX_HEADER_BYTES:
                            self._drop_pending(st, close_sock=False)
                            self._send_simple_response(
                                st.sock,
                                b"431 Request Header Fields Too Large",
                                b'{"error": "request headers too large"}',
                            )
                            return
                        continue
                    if idx > MAX_HEADER_BYTES:
                        self._drop_pending(st, close_sock=False)
                        self._send_simple_response(
                            st.sock,
                            b"431 Request Header Fields Too Large",
                            b'{"error": "request headers too large"}',
                        )
                        return
                    exp_total, send_100, err_resp = _validate_and_frame_headers(bytes(st.buf[: idx + 4]))
                    if err_resp is not None:
                        self._drop_pending(st, close_sock=False)
                        self._send_simple_response(st.sock, err_resp[0], err_resp[1])
                        return
                    st.head_end = idx
                    st.expected_total = exp_total
                    if send_100 and len(st.buf) < st.expected_total:
                        st.out_buf = bytearray(b"HTTP/1.1 100 Continue\r\n\r\n")
                        st.phase = "write_100"
                        if not self._flush_out_buf(st):
                            return
                if len(st.buf) > st.expected_total:
                    # Sol P1-12: refuse trailing / pipelined bytes after declared Content-Length (never silently discard!)
                    self._drop_pending(st, close_sock=False)
                    self._send_simple_response(
                        st.sock,
                        b"400 Bad Request",
                        b'{"error": "unexpected trailing bytes"}',
                    )
                    return
                if len(st.buf) == st.expected_total:
                    self._dispatch_ready(st, bytes(st.buf))
                    return

        def serve_forever(self, poll_interval: float = 0.05) -> None:
            self._stopped_ev.clear()
            tick = max(0.01, min(float(poll_interval), 0.1))
            try:
                while not self._stop_ev.is_set():
                    try:
                        events = self._sel.select(timeout=tick)
                    except OSError:
                        if self._stop_ev.is_set():
                            break
                        continue
                    for key, _mask in events:
                        if key.data == "accept":
                            self._accept_new()
                        elif key.data == "wake":
                            try:
                                self._wake_r.recv(1024)
                            except OSError:
                                pass
                        elif isinstance(key.data, _IngressConn):
                            if key.data.sock.fileno() in self._pending:
                                self._step_conn(key.data)
                    now = time.monotonic()
                    expired = [st for st in self._pending.values() if now - st.created_at >= deadline_s]
                    for st in expired:
                        self._drop_pending(st)
            finally:
                for st in list(self._pending.values()):
                    self._drop_pending(st)
                self._stopped_ev.set()

        def shutdown(self) -> None:
            self._stop_ev.set()
            try:
                self._wake_w.send(b"x")
            except OSError:
                pass
            self._stopped_ev.wait(timeout=5.0)

        def server_close(self) -> None:
            if self._closed:
                return
            self._closed = True
            # Sol P1-10/P1-11: wait for serve_forever() to exit cleanly first (single owner of _sel/_pending),
            # cancel queued workers & close their sockets, give running workers a bounded grace drain (2s),
            # and close any remaining active sockets so shutdown returns cleanly without leaking FDs.
            self.shutdown()
            for st in list(self._pending.values()):
                self._drop_pending(st)
            try:
                self._sel.close()
            except OSError:
                pass
            for s in (self._lsock, self._wake_r, self._wake_w):
                try:
                    s.close()
                except OSError:
                    pass
            with self._active_lock:
                items = list(self._dispatched.items())
            running_futs: list[concurrent.futures.Future[None]] = []
            for fut, sock in items:
                if fut.cancel():
                    with self._active_lock:
                        self._dispatched.pop(fut, None)
                    self._close_sock(sock)
                else:
                    running_futs.append(fut)
            if running_futs:
                concurrent.futures.wait(running_futs, timeout=2.0)
            with self._active_lock:
                leftover = list(self._dispatched.values())
                self._dispatched.clear()
            for sock in leftover:
                self._close_sock(sock)
            self._pool.shutdown(wait=False, cancel_futures=True)

    srv = _SelectorsReviewServer((host, int(port)))
    bound_port = int(srv.server_address[1])
    if allow_lan:
        for h in extra_hosts:
            nh, no = _normalize_allowed_hosts(h, bound_port, use_tls=use_tls)
            valid_hosts.update(nh)
            valid_origins.update(no)
    else:
        for lh in ("127.0.0.1", "localhost", "[::1]"):
            nh, no = _normalize_allowed_hosts(lh, bound_port, use_tls=use_tls)
            valid_hosts.update(nh)
            valid_origins.update(no)
    return srv

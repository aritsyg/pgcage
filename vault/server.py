"""Hardened non-blocking selectors HTTP server for the UNCOMMITTABLE Public-Heist Vault web playground."""
from __future__ import annotations

import concurrent.futures
import hmac
import io
import json
import re
import secrets
import selectors
import socket
import threading
import time
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from pgcage.error_codes import sanitize_text_line
from pgcage.mcp_server import strict_json_loads

from . import VAULT_PUBLIC_PASSWORD, VAULT_PUBLIC_USER
from .cards import render_kill_receipt_svg
from .heist import HEIST_PRESETS, VaultHeistRunner
from .roulette import MutantRouletteEngine
from .steward import VaultSteward

MAX_BODY_BYTES = 16 * 1024
MAX_HEADER_BYTES = 16 * 1024
MAX_PENDING_INGRESS = 256
MAX_WORKERS = 24
MAX_WORKER_QUEUE = 48
MAX_STAGE_WORKERS = 4
MAX_STAGE_QUEUE = 8
INGRESS_DEADLINE_S = 5.0
SOCKET_TIMEOUT_S = 10.0
RATE_WINDOW_S = 60.0
MAX_HEISTS_PER_IP_MIN = 120
MAX_RATE_IPS = 10_000

_HTML_PATH = Path(__file__).with_name("web") / "index.html"
_CARD_PATH_RE = re.compile(r"^/api/card/([A-Za-z0-9_-]{16,40})\.svg$")


def _extract_host_only(host_hdr: str) -> str:
    """Extract hostname (preserving IPv6 brackets if present) without port from a Host header."""
    h = host_hdr.strip()
    if h.startswith("["):
        end = h.find("]")
        return h[: end + 1] if end != -1 else h
    return h.split(":", 1)[0]


def _validate_http_headers(
    head_bytes: bytes,
    *,
    stage_key_bytes: bytes | None = None,
) -> tuple[int, bool, tuple[bytes, bytes] | None]:
    """Strict RFC 9112 framing check before worker handoff; also authenticates Stage-lane key at ingress."""
    head_len = len(head_bytes)
    if head_len > MAX_HEADER_BYTES:
        return head_len, False, (b"431 Request Header Fields Too Large", b'{"error":"headers too large"}')
    lines = head_bytes.split(b"\r\n")
    if not lines or not lines[0]:
        return head_len, False, (b"400 Bad Request", b'{"error":"bad request"}')
    if any(b"\r" in ln or b"\n" in ln for ln in lines):
        return head_len, False, (b"400 Bad Request", b'{"error":"malformed line ending"}')
    try:
        req_line = lines[0].decode("iso-8859-1")
    except UnicodeDecodeError:
        return head_len, False, (b"400 Bad Request", b'{"error":"bad request"}')
    parts = req_line.split(" ")
    if len(parts) != 3 or not all(re.fullmatch(r"[!-~]+", p) for p in parts):
        return head_len, False, (b"400 Bad Request", b'{"error":"bad request"}')
    method, _target, version = parts
    if version not in ("HTTP/1.0", "HTTP/1.1"):
        return head_len, False, (b"505 HTTP Version Not Supported", b'{"error":"unsupported http version"}')

    cl_vals: list[bytes] = []
    stage_vals: list[bytes] = []
    for ln in lines[1:]:
        if not ln:
            continue
        if ln[:1] in (b" ", b"\t") or b":" not in ln:
            return head_len, False, (b"400 Bad Request", b'{"error":"malformed header"}')
        k, v = ln.split(b":", 1)
        if not k or any(ch <= 32 or ch >= 127 for ch in k):
            return head_len, False, (b"400 Bad Request", b'{"error":"malformed header name"}')
        kl = k.lower()
        if kl == b"transfer-encoding":
            return head_len, False, (b"400 Bad Request", b'{"error":"transfer-encoding unsupported"}')
        if kl == b"content-length":
            cl_vals.append(v.strip())
        elif kl == b"x-vault-stage-key":
            stage_vals.append(v.strip())
    if len(cl_vals) > 1:
        return head_len, False, (b"400 Bad Request", b'{"error":"duplicate content-length"}')
    cl = 0
    if cl_vals:
        raw_cl = cl_vals[0]
        # Bound decimal digit length BEFORE int() to prevent Python 4300-digit conversion DoS!
        if not raw_cl or len(raw_cl) > 10 or not raw_cl.isdigit():
            return head_len, False, (b"400 Bad Request", b'{"error":"invalid content-length"}')
        cl = int(raw_cl)
        if cl > MAX_BODY_BYTES:
            return head_len, False, (b"413 Content Too Large", b'{"error":"body too large"}')
    if method in ("GET", "HEAD") and cl > 0:
        return head_len, False, (b"400 Bad Request", b'{"error":"unexpected body on GET/HEAD"}')

    is_stage = bool(
        stage_key_bytes
        and len(stage_vals) == 1
        and hmac.compare_digest(stage_vals[0], stage_key_bytes)
    )
    return head_len + cl, is_stage, None


@dataclass
class _IngressConn:
    sock: socket.socket
    addr: Any
    created_at: float
    buf: bytearray = field(default_factory=bytearray)
    head_end: int = -1
    expected_total: int = 0
    is_stage: bool = False


def create_vault_http_server(
    *,
    steward: VaultSteward,
    heist_runner: VaultHeistRunner,
    roulette: MutantRouletteEngine | None = None,
    pgwire_port: int = 5439,
    stage_key: str | None = None,
    host: str = "127.0.0.1",
    port: int = 0,
    allowed_hosts: list[str] | None = None,
    mode_label: str = "LOCAL",
) -> Any:
    """Create a hardened non-blocking selectors HTTP server with dedicated Stage-lane admission priority."""
    html_template = _HTML_PATH.read_text(encoding="utf-8")
    req_local = threading.local()
    rate_lock = threading.Lock()
    rate_hits: dict[str, list[float]] = {}
    last_rate_prune = [time.monotonic()]
    valid_hosts: set[str] = set()
    stage_key_b = stage_key.encode("utf-8") if stage_key else None

    def _check_rate(ip: str) -> bool:
        now = time.monotonic()
        with rate_lock:
            if now - last_rate_prune[0] > 60.0 or len(rate_hits) > MAX_RATE_IPS:
                for k in list(rate_hits.keys()):
                    kept = [t for t in rate_hits[k] if now - t < RATE_WINDOW_S]
                    if kept:
                        rate_hits[k] = kept
                    else:
                        rate_hits.pop(k, None)
                while len(rate_hits) > MAX_RATE_IPS:
                    rate_hits.pop(next(iter(rate_hits)), None)
                last_rate_prune[0] = now
            hist = [t for t in rate_hits.get(ip, []) if now - t < RATE_WINDOW_S]
            if len(hist) >= MAX_HEISTS_PER_IP_MIN:
                rate_hits[ip] = hist
                return False
            hist.append(now)
            rate_hits[ip] = hist
            return True

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        rbufsize = 0

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def setup(self) -> None:
            self.connection = self.request
            raw = getattr(req_local, "raw_bytes", b"")
            self.rfile = io.BytesIO(raw)
            self.wfile = self.connection.makefile("wb", 0)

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

        def _client_ip(self) -> str:
            return str(self.client_address[0]) if isinstance(self.client_address, tuple) and self.client_address else "unknown"

        def _validated_host(self) -> str | None:
            hosts = self.headers.get_all("Host") or []
            if len(hosts) != 1:
                return None
            h = hosts[0].strip().lower()
            return h if h in valid_hosts else None

        def _check_post_csrf_headers(self, validated_host: str) -> bool:
            sfs_all = self.headers.get_all("Sec-Fetch-Site") or []
            if len(sfs_all) > 1:
                return False
            if sfs_all:
                sfs = sfs_all[0].strip().lower()
                if sfs not in ("same-origin", "none"):
                    return False
            origins = self.headers.get_all("Origin") or []
            if origins:
                if len(origins) != 1:
                    return False
                # Match Origin authority strictly to THIS request's receiving Host!
                orig = origins[0].strip().lower()
                if orig not in (f"http://{validated_host}", f"https://{validated_host}"):
                    return False
            cts = self.headers.get_all("Content-Type") or []
            if len(cts) != 1:
                return False
            ct = cts[0].split(";", 1)[0].strip().lower()
            return ct == "application/json"

        def _send_bytes(
            self,
            status: HTTPStatus,
            body: bytes,
            content_type: str,
            *,
            csp: str | None = None,
            extra_headers: tuple[tuple[str, str], ...] = (),
        ) -> None:
            self.send_response(int(status))
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            if csp:
                self.send_header("Content-Security-Policy", csp)
            for k, v in extra_headers:
                self.send_header(k, v)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

        def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
            data = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
            self._send_bytes(status, data, "application/json; charset=utf-8")

        def _read_json(self) -> dict[str, Any] | None:
            raw_cl = (self.headers.get("Content-Length") or "0").strip()
            if len(raw_cl) > 10 or not raw_cl.isdigit():
                return None
            cl = int(raw_cl)
            if cl <= 0 or cl > MAX_BODY_BYTES:
                return None
            raw = self.rfile.read(cl)
            try:
                parsed = strict_json_loads(raw.decode("utf-8"))
            except Exception:
                return None
            return parsed if isinstance(parsed, dict) else None

        def do_GET(self) -> None:
            try:
                vhost = self._validated_host()
                if vhost is None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden host"})
                    return
                parsed = urlparse(self.path)
                path = parsed.path
                qs = parse_qs(parsed.query)

                if path == "/":
                    nonce = secrets.token_urlsafe(18)
                    body = html_template.replace("__CSP_NONCE__", nonce).encode("utf-8")
                    csp = (
                        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
                        "base-uri 'none'; form-action 'none'"
                    )
                    self._send_bytes(HTTPStatus.OK, body, "text/html; charset=utf-8", csp=csp)
                    return

                if path == "/api/health":
                    snap = steward.snapshot_state()
                    self._send_json(HTTPStatus.OK, {
                        "ok": True,
                        "mode": snap["mode"],
                        "intact": snap["reality"]["intact"],
                        "reality_stale": snap["reality_stale"],
                        "wal_violations": len(snap["wal_violations"]),
                    })
                    return

                if path == "/api/presets":
                    self._send_json(HTTPStatus.OK, {"presets": list(HEIST_PRESETS)})
                    return

                if path == "/api/state":
                    snap = steward.snapshot_state()
                    host_only = _extract_host_only(vhost)
                    snap["psql_cmd"] = (
                        f"psql postgresql://{VAULT_PUBLIC_USER}:{VAULT_PUBLIC_PASSWORD}@{host_only}:{pgwire_port}/vault"
                    )
                    # Honest mode: only report operator's LIVE/LOCAL label when Steward confirms healthy reality!
                    snap["mode"] = mode_label if snap.get("mode") == "LIVE" else "DEGRADED"
                    snap["roulette"] = roulette.status() if roulette is not None else {"enabled": False, "catalog": []}
                    self._send_json(HTTPStatus.OK, snap)
                    return

                if path == "/api/roulette":
                    st = roulette.status() if roulette is not None else {"enabled": False, "catalog": []}
                    self._send_json(HTTPStatus.OK, st)
                    return

                m_card = _CARD_PATH_RE.match(path)
                if m_card:
                    rid = m_card.group(1)
                    rec = heist_runner.get_receipt(rid)
                    if rec is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "receipt not found or expired"})
                        return
                    theme = (qs.get("theme") or ["dark"])[0]
                    dl = (qs.get("download") or ["0"])[0] == "1"
                    svg = render_kill_receipt_svg(
                        sql_text=rec.sql_text,
                        verdict=rec.verdict,
                        sqlstate=rec.sqlstate,
                        xid=rec.xid,
                        rows_blocked=rec.rows_blocked,
                        wal_mac_prefix=rec.wal_mac_prefix,
                        wal_verified=rec.wal_verified,
                        timestamp_utc=rec.timestamp_utc,
                        ghost_delta_label=rec.ghost_delta_label,
                        theme="light" if theme == "light" else "dark",
                        reality_balance_usd=rec.reality_balance_usd,
                        reality_intact=rec.reality_intact,
                    ).encode("utf-8")
                    extra: tuple[tuple[str, str], ...] = (
                        (("Content-Disposition", f'attachment; filename="kill-receipt-{rid[:12]}.svg"'),)
                        if dl else ()
                    )
                    self._send_bytes(
                        HTTPStatus.OK,
                        svg,
                        "image/svg+xml; charset=utf-8",
                        csp="default-src 'none'; sandbox; frame-ancestors 'none'",
                        extra_headers=extra,
                    )
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            except Exception:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal server error"})

        def _is_stage_request(self) -> bool:
            """Use the single ingress-authenticated Stage classification (zero mismatch across layers)."""
            return bool(getattr(req_local, "is_stage", False))

        def do_POST(self) -> None:
            try:
                vhost = self._validated_host()
                if vhost is None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden host"})
                    return
                if not self._check_post_csrf_headers(vhost):
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden origin or content-type"})
                    return
                parsed = urlparse(self.path)
                path = parsed.path
                body = self._read_json()
                if body is None:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid json body"})
                    return
                ip = self._client_ip()

                if path == "/api/heist":
                    is_stage = self._is_stage_request()
                    if not is_stage and not _check_rate(ip):
                        self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "rate limit exceeded; slow down"})
                        return
                    sql_txt = body.get("sql")
                    if not isinstance(sql_txt, str):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "sql must be a string"})
                        return
                    try:
                        res = heist_runner.run_heist(
                            sql_txt,
                            client_ip=ip,
                            lease_class="stage" if is_stage else "public",
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": sanitize_text_line(exc, 200)})
                    return

                if path == "/api/roulette":
                    if roulette is None:
                        self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "mutant roulette disabled"})
                        return
                    mid = body.get("mutant_id")
                    if mid is not None and not isinstance(mid, str):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "mutant_id must be a string"})
                        return
                    is_stage = self._is_stage_request()
                    try:
                        res = roulette.spin(mutant_id=mid, client_ip=ip, bypass_rate_limit=is_stage)
                        self._send_json(HTTPStatus.OK, res)
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": sanitize_text_line(exc, 200)})
                    except RuntimeError as exc:
                        self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": sanitize_text_line(exc, 200)})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            except Exception:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal server error"})

    class _VaultSelectorsServer:
        def __init__(self, bind_addr: tuple[str, int]) -> None:
            fam = socket.AF_INET6 if ":" in bind_addr[0] else socket.AF_INET
            lsock = socket.socket(fam, socket.SOCK_STREAM)
            lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            lsock.bind(bind_addr)
            lsock.listen(128)
            lsock.setblocking(False)
            self._lsock = lsock
            self.server_address = lsock.getsockname()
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
            self._stopped_ev.set()
            self._closed = False
            # Separate dedicated Stage executor + semaphore so public floods NEVER 503 Stage Mode!
            self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="vault-http")
            self._sem = threading.BoundedSemaphore(MAX_WORKERS + MAX_WORKER_QUEUE)
            self._stage_pool = concurrent.futures.ThreadPoolExecutor(
                max_workers=MAX_STAGE_WORKERS, thread_name_prefix="vault-stage"
            )
            self._stage_sem = threading.BoundedSemaphore(MAX_STAGE_WORKERS + MAX_STAGE_QUEUE)

        def _close_sock(self, sock: socket.socket) -> None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

        def _drop(self, st: _IngressConn, *, close_sock: bool = True) -> None:
            fd = st.sock.fileno()
            if fd >= 0:
                self._pending.pop(fd, None)
            try:
                self._sel.unregister(st.sock)
            except (KeyError, ValueError, OSError):
                pass
            if close_sock:
                self._close_sock(st.sock)

        def _quick_resp(self, sock: socket.socket, status: bytes, body: bytes) -> None:
            resp = (
                b"HTTP/1.1 " + status + b"\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
                b"X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nConnection: close\r\n\r\n" + body
            )
            try:
                sock.setblocking(False)
                sock.send(resp)
            except OSError:
                pass
            self._close_sock(sock)

        def _dispatch(self, st: _IngressConn, raw_bytes: bytes) -> None:
            self._drop(st, close_sock=False)
            pool = self._stage_pool if st.is_stage else self._pool
            sem = self._stage_sem if st.is_stage else self._sem
            if not sem.acquire(blocking=False):
                self._quick_resp(st.sock, b"503 Service Unavailable", b'{"error":"server busy"}')
                return
            try:
                st.sock.setblocking(True)
                st.sock.settimeout(SOCKET_TIMEOUT_S)
                pool.submit(self._run_worker, st.sock, st.addr, raw_bytes, st.is_stage, sem)
            except Exception:
                sem.release()
                self._close_sock(st.sock)

        def _run_worker(
            self,
            sock: socket.socket,
            addr: Any,
            raw_bytes: bytes,
            is_stage: bool,
            sem: threading.BoundedSemaphore,
        ) -> None:
            req_local.raw_bytes = raw_bytes
            req_local.is_stage = is_stage
            try:
                Handler(sock, addr, self)  # type: ignore[arg-type]
            except (TimeoutError, OSError, ValueError):
                pass
            finally:
                req_local.raw_bytes = b""
                req_local.is_stage = False
                self._close_sock(sock)
                sem.release()

        def _accept(self) -> None:
            for _ in range(64):
                try:
                    csock, addr = self._lsock.accept()
                except OSError:
                    break
                csock.setblocking(False)
                if len(self._pending) >= MAX_PENDING_INGRESS:
                    non_stage = [x for x in self._pending.values() if not x.is_stage]
                    victim = min(non_stage or list(self._pending.values()), key=lambda x: x.created_at)
                    self._drop(victim)
                st = _IngressConn(sock=csock, addr=addr, created_at=time.monotonic())
                try:
                    self._sel.register(csock, selectors.EVENT_READ, data=st)
                except OSError:
                    self._close_sock(csock)
                    continue
                self._pending[csock.fileno()] = st
                self._step(st)

        def _step(self, st: _IngressConn) -> None:
            try:
                while True:
                    try:
                        chunk = st.sock.recv(4096)
                    except BlockingIOError:
                        return
                    except OSError:
                        self._drop(st)
                        return
                    if not chunk:
                        self._drop(st)
                        return
                    st.buf.extend(chunk)
                    if st.head_end == -1:
                        idx = st.buf.find(b"\r\n\r\n")
                        if idx == -1:
                            if len(st.buf) > MAX_HEADER_BYTES:
                                self._drop(st, close_sock=False)
                                self._quick_resp(
                                    st.sock,
                                    b"431 Request Header Fields Too Large",
                                    b'{"error":"headers too large"}',
                                )
                                return
                            continue
                        exp_total, is_stage, err_resp = _validate_http_headers(
                            bytes(st.buf[: idx + 4]),
                            stage_key_bytes=stage_key_b,
                        )
                        if err_resp is not None:
                            self._drop(st, close_sock=False)
                            self._quick_resp(st.sock, err_resp[0], err_resp[1])
                            return
                        st.head_end = idx
                        st.expected_total = exp_total
                        st.is_stage = is_stage
                    if len(st.buf) > st.expected_total:
                        self._drop(st, close_sock=False)
                        self._quick_resp(st.sock, b"400 Bad Request", b'{"error":"trailing bytes"}')
                        return
                    if len(st.buf) == st.expected_total:
                        self._dispatch(st, bytes(st.buf))
                        return
            except Exception:
                # Contain ANY parse/framing exception strictly to this single connection!
                self._drop(st, close_sock=False)
                self._quick_resp(st.sock, b"400 Bad Request", b'{"error":"malformed request"}')

        def serve_forever(self) -> None:
            self._stopped_ev.clear()
            try:
                while not self._stop_ev.is_set():
                    try:
                        events = self._sel.select(timeout=0.05)
                    except OSError:
                        if self._stop_ev.is_set():
                            break
                        continue
                    for key, _mask in events:
                        if key.data == "accept":
                            self._accept()
                        elif key.data == "wake":
                            try:
                                self._wake_r.recv(1024)
                            except OSError:
                                pass
                        elif isinstance(key.data, _IngressConn) and key.data.sock.fileno() in self._pending:
                            self._step(key.data)
                    now = time.monotonic()
                    for st in [x for x in self._pending.values() if now - x.created_at >= INGRESS_DEADLINE_S]:
                        self._drop(st)
            finally:
                for st in list(self._pending.values()):
                    self._drop(st)
                self._stopped_ev.set()

        def request_stop(self) -> None:
            """Signal-safe, non-blocking stop request (NEVER waits on _stopped_ev on the serve_forever thread!)."""
            self._stop_ev.set()
            try:
                self._wake_w.send(b"x")
            except OSError:
                pass

        def shutdown(self) -> None:
            self.request_stop()
            self._stopped_ev.wait(timeout=5.0)

        def server_close(self) -> None:
            if self._closed:
                return
            self._closed = True
            self.shutdown()
            try:
                self._sel.close()
            except OSError:
                pass
            for s in (self._lsock, self._wake_r, self._wake_w):
                try:
                    s.close()
                except OSError:
                    pass
            # Drain active worker threads BEFORE returning so callers never tear down clusters underneath live handlers!
            self._pool.shutdown(wait=True, cancel_futures=True)
            self._stage_pool.shutdown(wait=True, cancel_futures=True)

    srv = _VaultSelectorsServer((host, int(port)))
    bp = srv.server_port
    hosts_list = list(allowed_hosts or []) + ["127.0.0.1", "localhost", "[::1]"]
    if host and host not in ("0.0.0.0", "::", ""):
        hosts_list.append(f"[{host}]" if ":" in host and not host.startswith("[") else host)

    for h in hosts_list:
        hl = h.strip().lower()
        if not hl:
            continue
        # Detect if explicit port was already given (handling bracketed IPv6 like `[::1]:8080`)
        has_explicit_port = False
        if hl.startswith("["):
            end_b = hl.find("]")
            has_explicit_port = end_b != -1 and len(hl) > end_b + 1 and hl[end_b + 1] == ":"
        elif ":" in hl:
            has_explicit_port = True

        if has_explicit_port:
            valid_hosts.add(hl)
        else:
            valid_hosts.add(f"{hl}:{bp}")
            # Allow bare host for standard HTTP/HTTPS proxy ports (80/443) or configured public hosts
            if bp in (80, 443) or (allowed_hosts and h in allowed_hosts):
                valid_hosts.add(hl)
    return srv

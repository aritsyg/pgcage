"""SSRF-proof optional USB Gumball / Webhook emitter triggered ONLY on HMAC-verified 25P99 WAL kills."""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import socket
import ssl
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

_ALWAYS_DENIED_NETS = (
    ipaddress.ip_network("169.254.0.0/16"),     # IPv4 link-local / cloud IMDS
    ipaddress.ip_network("fe80::/10"),          # IPv6 link-local
    ipaddress.ip_network("0.0.0.0/8"),          # IPv4 unspecified
    ipaddress.ip_network("::/128"),             # IPv6 unspecified
    ipaddress.ip_network("224.0.0.0/4"),        # IPv4 multicast
    ipaddress.ip_network("ff00::/8"),           # IPv6 multicast
    ipaddress.ip_network("64:ff9b::/96"),       # NAT64 well-known prefix
    ipaddress.ip_network("64:ff9b:1::/48"),     # NAT64 local-use prefix
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
    ipaddress.ip_network("100.100.100.200/32"), # Alibaba Cloud IMDS
)


def _ip_is_always_denied(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _ip_is_always_denied(ip.ipv4_mapped)
    # Check loopback BEFORE is_reserved because Python 3.12 marks IPv6 `::1` as both loopback and reserved!
    if ip.is_loopback:
        return False
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return True
    return any(ip in net for net in _ALWAYS_DENIED_NETS)


def _parse_shard_lsn_key(receipt_key: str) -> tuple[str, int] | None:
    """Parse canonical `shard:HI/LO:xid` WAL receipt keys into `(shard, lsn_int)` for monotonic eviction watermarks."""
    parts = receipt_key.split(":")
    if len(parts) != 3 or "/" not in parts[1]:
        return None
    hi_s, lo_s = parts[1].split("/", 1)
    try:
        lsn_int = (int(hi_s, 16) << 32) | int(lo_s, 16)
    except ValueError:
        return None
    return parts[0], lsn_int


def format_http_host_header(scheme: str, orig_host: str, port: int) -> str:
    """Format HTTP Host authority, bracketing literal IPv6 addresses."""
    host_part = f"[{orig_host}]" if ":" in orig_host and not orig_host.startswith("[") else orig_host
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return host_part
    return f"{host_part}:{port}"


def validate_and_pin_webhook_url(
    url: str,
    *,
    allow_cidrs: tuple[str, ...] = (),
    allow_remote_https: bool = False,
) -> tuple[str, str, str, int, str]:
    """Validate operator-configured webhook URL once at startup across ALL DNS records and pin one safe IP."""
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"webhook URL scheme must be http or https, got {scheme!r}")
    if parsed.username or parsed.password:
        raise ValueError("webhook URL must not embed userinfo")
    host = (parsed.hostname or "").strip()
    if not host:
        raise ValueError("webhook URL missing hostname")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    allowed_nets = [ipaddress.ip_network(c, strict=False) for c in allow_cidrs]
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError(f"webhook host {host!r} did not resolve")

    validated_ips: list[str] = []
    for _fam, _st, _pr, _cn, sockaddr in infos:
        ip_obj = ipaddress.ip_address(sockaddr[0])
        if _ip_is_always_denied(ip_obj):
            raise ValueError(
                f"webhook target IP {ip_obj} is unconditionally denied (IMDS/NAT64/link-local/reserved/multicast)"
            )
        if ip_obj.is_loopback or any(ip_obj in net for net in allowed_nets):
            validated_ips.append(str(ip_obj))
            continue
        if allow_remote_https and scheme == "https" and ip_obj.is_global and not ip_obj.is_private:
            validated_ips.append(str(ip_obj))
            continue
        raise ValueError(
            f"webhook target IP {ip_obj} rejected (loopback only by default; pass allow_cidrs or allow_remote_https)"
        )
    if not validated_ips:
        raise ValueError(f"webhook host {host!r} yielded no permitted addresses")
    return scheme, host, validated_ips[0], int(port), path


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect strictly to pinned IP literal while validating TLS certificate against original SNI hostname."""

    def __init__(self, pinned_ip: str, sni_host: str, port: int, timeout: float = 1.0) -> None:
        ctx = ssl.create_default_context()
        super().__init__(host=pinned_ip, port=port, timeout=timeout, context=ctx)
        self._pinned_ip = pinned_ip
        self._sni_host = sni_host

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), timeout=self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self._sni_host)


@dataclass
class GumballWebhookEmitter:
    """Async, rate-limited, trailing-flush coalescing, at-most-once webhook emitter for verified 25P99 kills."""

    mode: str = "off"  # "off" | "dry_run" | "live"
    url: str | None = None
    hmac_secret: str | None = None
    min_interval_s: float = 3.0
    timeout_s: float = 1.0
    allow_cidrs: tuple[str, ...] = ()
    allow_remote_https: bool = False
    max_dedupe_keys: int = 10_000
    _pinned: tuple[str, str, str, int, str] | None = field(default=None, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _cond: threading.Condition = field(init=False, repr=False)
    _seen_receipts: OrderedDict[str, tuple[str, int] | None] = field(default_factory=OrderedDict, init=False, repr=False)
    _shard_evicted_lsn_hwm: dict[str, int] = field(default_factory=dict, init=False, repr=False)
    _last_sent_at: float = field(default=0.0, init=False, repr=False)
    _pending_count: int = field(default=0, init=False, repr=False)
    _pending_last_xid: str = field(default="", init=False, repr=False)
    _pending_rows: int = field(default=0, init=False, repr=False)
    _queue: list[dict[str, Any]] = field(default_factory=list, init=False, repr=False)
    _closed: bool = field(default=False, init=False, repr=False)
    _worker: threading.Thread | None = field(default=None, init=False, repr=False)
    events: list[dict[str, Any]] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        self._cond = threading.Condition(self._lock)
        if self.mode not in ("off", "dry_run", "live"):
            raise ValueError(f"invalid webhook mode: {self.mode!r}")
        if self.mode == "live":
            if not self.url:
                raise ValueError("webhook mode='live' requires a url")
            self._pinned = validate_and_pin_webhook_url(
                self.url,
                allow_cidrs=self.allow_cidrs,
                allow_remote_https=self.allow_remote_https,
            )
        elif self.url:
            self._pinned = validate_and_pin_webhook_url(
                self.url,
                allow_cidrs=self.allow_cidrs,
                allow_remote_https=self.allow_remote_https,
            )
        if self.mode in ("dry_run", "live"):
            self._worker = threading.Thread(
                target=self._worker_loop, name="pgcage-vault-webhook", daemon=True
            )
            self._worker.start()

    def close(self, timeout_s: float = 2.0) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()
        if self._worker is not None:
            self._worker.join(timeout=timeout_s)

    def enqueue_verified_kill(self, *, receipt_key: str, xid: str, rows: int) -> None:
        """Strictly non-blocking enqueue for background threads (never stalls watchdog/WAL loops)."""
        self.notify_verified_kill(receipt_key=receipt_key, xid=xid, rows=rows, block=False)

    def notify_verified_kill(
        self,
        *,
        receipt_key: str,
        xid: str,
        rows: int,
        block: bool = True,
    ) -> dict[str, Any] | None:
        """Record a verified 25P99 WAL refusal receipt (at-most-once, trailing-flush coalesced)."""
        if self.mode == "off":
            return None
        immediate_payload: dict[str, Any] | None = None
        lsn_meta = _parse_shard_lsn_key(receipt_key)
        with self._cond:
            if self._closed or receipt_key in self._seen_receipts:
                return None
            if lsn_meta is not None:
                sh_name, lsn_int = lsn_meta
                if lsn_int <= self._shard_evicted_lsn_hwm.get(sh_name, -1):
                    return None
            # Bounded FIFO eviction with monotonic per-shard LSN high-water mark (strict at-most-once!)
            self._seen_receipts[receipt_key] = lsn_meta
            while len(self._seen_receipts) > max(100, int(self.max_dedupe_keys)):
                _ev_k, ev_meta = self._seen_receipts.popitem(last=False)
                if ev_meta is not None:
                    ev_sh, ev_lsn = ev_meta
                    prev = self._shard_evicted_lsn_hwm.get(ev_sh, -1)
                    if ev_lsn > prev:
                        self._shard_evicted_lsn_hwm[ev_sh] = ev_lsn

            now = time.monotonic()
            self._pending_count += 1
            self._pending_last_xid = str(xid)
            self._pending_rows += int(rows)

            can_send_now = self._last_sent_at == 0.0 or (now - self._last_sent_at >= self.min_interval_s)
            if can_send_now:
                payload = self._pop_pending_locked(now)
                if block or self.mode == "dry_run":
                    immediate_payload = payload
                else:
                    self._queue.append(payload)
                    self._cond.notify_all()
            else:
                # Wake worker so its timed wait schedules the trailing flush at `_last_sent_at + min_interval_s`!
                self._cond.notify_all()

        if immediate_payload is not None:
            return self._dispatch(immediate_payload)
        return None

    def _pop_pending_locked(self, now: float) -> dict[str, Any]:
        count = self._pending_count
        rows_sum = self._pending_rows
        last_xid = self._pending_last_xid
        self._pending_count = 0
        self._pending_rows = 0
        self._last_sent_at = now
        return {
            "event": "vault.kill.verified",
            "count": count,
            "last_xid": last_xid,
            "rows_blocked": int(rows_sum),
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

    def _worker_loop(self) -> None:
        while True:
            payload: dict[str, Any] | None = None
            with self._cond:
                while not self._closed:
                    if self._queue:
                        payload = self._queue.pop(0)
                        break
                    if self._pending_count > 0:
                        now = time.monotonic()
                        due = self._last_sent_at + self.min_interval_s
                        if now >= due:
                            payload = self._pop_pending_locked(now)
                            break
                        self._cond.wait(timeout=max(0.01, due - now))
                    else:
                        self._cond.wait(timeout=0.5)
                if self._closed:
                    # Drain any remaining queued item AND any trailing coalesced batch before exiting!
                    if self._queue:
                        payload = self._queue.pop(0)
                    elif self._pending_count > 0:
                        payload = self._pop_pending_locked(time.monotonic())
                    else:
                        return
            if payload is not None:
                self._dispatch(payload)

    def _dispatch(self, payload: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "User-Agent": "pgcage-vault-webhook/1",
            "Connection": "close",
        }
        if self.hmac_secret:
            sig = hmac.new(self.hmac_secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
            headers["X-Vault-Signature"] = f"sha256={sig}"

        if self.mode == "dry_run" or self._pinned is None:
            rec = {"mode": "dry_run", "status": 200, "payload": payload}
            with self._lock:
                self.events.append(rec)
                if len(self.events) > 200:
                    del self.events[:-200]
            return rec

        scheme, orig_host, pinned_ip, port, path = self._pinned
        headers["Host"] = format_http_host_header(scheme, orig_host, port)
        conn: http.client.HTTPConnection | None = None
        status = 0
        err: str | None = None
        try:
            if scheme == "https":
                conn = _PinnedHTTPSConnection(pinned_ip, orig_host, port, timeout=self.timeout_s)
            else:
                conn = http.client.HTTPConnection(pinned_ip, port, timeout=self.timeout_s)
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            status = int(resp.status)
            resp.read(4096)  # Capped response drain; zero redirects followed!
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"[:160]
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        rec = {"mode": "live", "status": status, "error": err, "payload": payload}
        with self._lock:
            self.events.append(rec)
            if len(self.events) > 200:
                del self.events[:-200]
        return rec

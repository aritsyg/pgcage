"""Crash-safe Outbox Worker & Connector Protocol for pgcage (Stage 5 Connectors).

Sits directly on top of `pgcage`'s frozen outbox protocol:
`claim_v1` -> `recheck_v1` -> external dispatch (with `provider_idem_key` + background
`extend_lease_v1` heartbeats) -> optional atomic `record_projection_v1` -> `finish_v1` / `fail_v1`.

Key safety invariants:
- **Never double-charge on transport ambiguity:** any uncertain failure (timeouts, socket
  resets, HTTP 408/5xx, truncated JSON, post-dispatch projection error) passes
  `uncertain=True` to `fail_v1`, quarantining the action into `RECONCILE_REQUIRED` while
  keeping its budget reservation intact.
- **Deterministic vs. uncertain classification:** clear pre-mutation refusals (HTTP 400/401/
  402/403/404/409/422) pass `uncertain=False, permanent=True`; HTTP 429 rate limits pass
  `uncertain=False, permanent=False` so `pgcage` can safely retry with the same
  `provider_idem_key`.
- **Recovery-only fence:** when `claim_v1` returns `recovery_only=True`, `OutboxWorker`
  NEVER re-invokes `connector.execute()`. If a committed projection receipt already proves
  `projection_provider_ref`, it calls `finish_v1` directly; otherwise it consults an
  optional read-only `connector.reconcile()` hook or fails closed into `RECONCILE_REQUIRED`.
- **Zero heavy SDKs:** pure Python stdlib HTTPS transport with strict TLS, redirect blocking,
  and SSRF private/metadata IP filtering.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Collection, Mapping, Protocol, Sequence, runtime_checkable

from pgcage.control_plane.audit_sink import AuditSink
from pgcage.error_codes import sanitize_worker_error
from pgcage.v5_runtime import PgCageV1Client

# Shared non-global IP networks blocked by default to prevent SSRF (incl. cloud metadata 169.254.169.254)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_V4 = ipaddress.ip_network("169.254.0.0/16")


class SsrfBlockedError(ValueError):
    """Raised when an outbound URL violates HTTPS, host allowlist, or IP SSRF rules."""


class TransportError(RuntimeError):
    """Network/socket/TLS/timeout error during connector HTTP dispatch.

    Defaults to `uncertain=True` so any ambiguous transport failure routes to `RECONCILE_REQUIRED`.
    """

    def __init__(self, message: str, *, uncertain: bool = True, code: str = "TRANSPORT_ERROR") -> None:
        super().__init__(message)
        self.uncertain = bool(uncertain)
        self.pgcage_code = code


@dataclass(frozen=True)
class HttpRequest:
    method: str
    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""
    timeout_seconds: float = 15.0


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""

    def header(self, name: str, default: str | None = None) -> str | None:
        target = name.lower()
        for k, v in self.headers.items():
            if k.lower() == target:
                return v
        return default


class HttpTransport(Protocol):
    """Pluggable HTTP transport protocol for production HTTPS and deterministic offline tests."""

    def send(self, request: HttpRequest) -> HttpResponse: ...


def _normalize_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def _ip_is_blocked(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and (ip_obj in _CGNAT_NET or ip_obj in _METADATA_V4):
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _ip_is_blocked(ip_obj.ipv4_mapped)
    return False


def validate_outbound_url(
    url: str,
    *,
    require_https: bool = True,
    allowed_hosts: Collection[str] | None = None,
    allowed_cidrs: Sequence[str] = (),
    allow_private_ips: bool = False,
    dns_resolver: Callable[[str, int], Sequence[str]] | None = None,
) -> urllib.parse.ParseResult:
    """Validate scheme, host allowlist, and resolved IP addresses against SSRF rules."""
    if not isinstance(url, str) or not url.strip():
        raise SsrfBlockedError("outbound URL must be a non-empty string")
    parsed = urllib.parse.urlparse(url.strip())
    if require_https:
        if parsed.scheme != "https":
            raise SsrfBlockedError(f"outbound URL must use https:// (got {parsed.scheme!r})")
    elif parsed.scheme not in ("https", "http"):
        raise SsrfBlockedError(f"unsupported URL scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise SsrfBlockedError("embedded credentials in outbound URL are forbidden")
    if not parsed.hostname:
        raise SsrfBlockedError("outbound URL missing hostname")

    host = _normalize_host(parsed.hostname)
    if allowed_hosts is not None:
        allowed_norm = {_normalize_host(h) for h in allowed_hosts if h and h.strip()}
        if not allowed_norm or host not in allowed_norm:
            raise SsrfBlockedError(f"outbound host {host!r} is not in allowed_hosts")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    networks = [ipaddress.ip_network(c, strict=False) for c in allowed_cidrs]

    if not allow_private_ips:
        ips: list[str] = []
        try:
            ipaddress.ip_address(host)
            ips = [host]
        except ValueError:
            if dns_resolver is not None:
                ips = list(dns_resolver(host, port))
            else:
                try:
                    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
                except OSError as exc:
                    raise TransportError(f"DNS resolution failed for {host}: {exc}", uncertain=False, code="DNS_FAILED") from None
                ips = list(dict.fromkeys(info[4][0] for info in infos))
        if not ips:
            raise SsrfBlockedError(f"hostname {host!r} resolved to no IP addresses")
        for ip_str in ips:
            ip_obj = ipaddress.ip_address(ip_str)
            if any(ip_obj in net for net in networks):
                continue
            if _ip_is_blocked(ip_obj):
                raise SsrfBlockedError(f"outbound target {host!r} resolved to blocked IP {ip_obj}")
    return parsed


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: Any, msg: Any, headers: Any, newurl: Any) -> Any:
        raise SsrfBlockedError(f"HTTP redirects are disabled for outbound connectors (status {code})")


class StdlibHttpsTransport:
    """Pure-stdlib HTTPS transport with strict TLS, disabled redirects, and SSRF validation."""

    def __init__(
        self,
        *,
        require_https: bool = True,
        allowed_hosts: Collection[str] | None = None,
        allowed_cidrs: Sequence[str] = (),
        allow_private_ips: bool = False,
        max_response_bytes: int = 262_144,
        ssl_context: ssl.SSLContext | None = None,
        dns_resolver: Callable[[str, int], Sequence[str]] | None = None,
    ) -> None:
        self.require_https = require_https
        self.allowed_hosts = tuple(allowed_hosts) if allowed_hosts is not None else None
        self.allowed_cidrs = tuple(allowed_cidrs)
        self.allow_private_ips = allow_private_ips
        self.max_response_bytes = max(1024, int(max_response_bytes))
        self.ssl_context = ssl_context or ssl.create_default_context()
        self.dns_resolver = dns_resolver

    def send(self, request: HttpRequest) -> HttpResponse:
        validate_outbound_url(
            request.url,
            require_https=self.require_https,
            allowed_hosts=self.allowed_hosts,
            allowed_cidrs=self.allowed_cidrs,
            allow_private_ips=self.allow_private_ips,
            dns_resolver=self.dns_resolver,
        )
        req = urllib.request.Request(
            request.url,
            data=request.body if request.body else None,
            headers=dict(request.headers),
            method=request.method.upper(),
        )
        opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=self.ssl_context),
        )
        try:
            with opener.open(req, timeout=request.timeout_seconds) as resp:
                raw = resp.read(self.max_response_bytes + 1)
                if len(raw) > self.max_response_bytes:
                    raise TransportError("response exceeded max_response_bytes", uncertain=True, code="RESPONSE_TOO_LARGE")
                return HttpResponse(status=int(resp.status), headers=dict(resp.headers.items()), body=raw)
        except urllib.error.HTTPError as exc:
            body = b""
            try:
                body = exc.read(self.max_response_bytes)
            except Exception:
                pass
            return HttpResponse(
                status=int(exc.code),
                headers=dict(exc.headers.items()) if exc.headers else {},
                body=body,
            )
        except SsrfBlockedError:
            raise
        except TimeoutError as exc:
            raise TransportError(f"request timed out: {exc}", uncertain=True, code="TRANSPORT_TIMEOUT") from None
        except urllib.error.URLError as exc:
            raise TransportError(f"transport error: {exc.reason}", uncertain=True, code="TRANSPORT_ERROR") from None
        except OSError as exc:
            raise TransportError(f"socket error: {type(exc).__name__}", uncertain=True, code="TRANSPORT_ERROR") from None


# ---------------------------------------------------------------------------
# Outbox Action, Connector Protocol & Failure Classification
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class OutboxAction:
    """Typed wrapper around a row claimed via `pgcage_api.claim_v1`."""

    action_uid: str
    verb: str
    tenant_id: str
    pool: str
    amount: int
    args: dict[str, Any]
    claim_generation: int
    provider_idem_key: str
    action_id: int | None = None
    binding: str | None = None
    subject_key: str | None = None
    recovery_only: bool = False
    has_projection_receipt: bool = False
    projection_provider_ref: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.provider_idem_key or not isinstance(self.provider_idem_key, str):
            raise ValueError("OutboxAction requires a non-empty provider_idem_key")

    @classmethod
    def from_claim(cls, item: Mapping[str, Any]) -> "OutboxAction":
        idem = item.get("provider_idem_key")
        if not isinstance(idem, str) or not idem.strip():
            raise ValueError("claimed item missing provider_idem_key")
        return cls(
            action_id=int(item["action_id"]) if item.get("action_id") is not None else None,
            action_uid=str(item["action_uid"]),
            verb=str(item["verb"]),
            tenant_id=str(item.get("tenant_id") or "_"),
            pool=str(item.get("pool") or ""),
            binding=str(item["binding"]) if item.get("binding") is not None else None,
            subject_key=str(item["subject_key"]) if item.get("subject_key") is not None else None,
            amount=int(item.get("amount") or 0),
            args=dict(item.get("args") or {}),
            claim_generation=int(item["claim_generation"]),
            provider_idem_key=idem.strip(),
            recovery_only=bool(item.get("recovery_only")),
            has_projection_receipt=bool(item.get("has_projection_receipt")),
            projection_provider_ref=(
                str(item["projection_provider_ref"]) if item.get("projection_provider_ref") is not None else None
            ),
            raw=dict(item),
        )


@dataclass(frozen=True)
class ConnectorResult:
    """Outcome of executing an external side effect for a claimed `OutboxAction`.

    `uncertain` defaults to `True` (fail-closed -> `RECONCILE_REQUIRED`) so callers must
    explicitly assert that a failure occurred deterministically before any external side effect.
    """

    ok: bool
    external_ref: str | None = None
    error: str = ""
    permanent: bool = False
    uncertain: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def succeeded(cls, external_ref: str, *, metadata: Mapping[str, Any] | None = None) -> "ConnectorResult":
        ref = str(external_ref).strip()
        if not ref:
            return cls.uncertain_failure("CONNECTOR_EMPTY_EXTERNAL_REF")
        return cls(ok=True, external_ref=ref, error="", permanent=False, uncertain=False, metadata=dict(metadata or {}))

    @classmethod
    def deterministic_failure(cls, error: str, *, permanent: bool = True) -> "ConnectorResult":
        return cls(ok=False, external_ref=None, error=error, permanent=permanent, uncertain=False)

    @classmethod
    def transient_failure(cls, error: str) -> "ConnectorResult":
        return cls(ok=False, external_ref=None, error=error, permanent=False, uncertain=False)

    @classmethod
    def uncertain_failure(cls, error: str, *, permanent: bool = False) -> "ConnectorResult":
        return cls(ok=False, external_ref=None, error=error, permanent=permanent, uncertain=True)


def classify_http_failure(status: int, *, provider: str = "HTTP", code: str = "") -> ConnectorResult:
    """Classify an HTTP error status into deterministic vs. uncertain (`RECONCILE_REQUIRED`) failure."""
    suffix = f":{code}" if code else ""
    if status == 429:
        return ConnectorResult.transient_failure(f"{provider}_429{suffix}")
    if status in (400, 401, 402, 403, 404, 405, 409, 410, 422):
        return ConnectorResult.deterministic_failure(f"{provider}_{status}{suffix}", permanent=True)
    # 408 timeout, 5xx server error, 3xx unexpected redirect, etc.: downstream may have committed.
    return ConnectorResult.uncertain_failure(f"{provider}_{status}{suffix}", permanent=False)


def classify_transport_error(exc: BaseException, *, provider: str = "HTTP") -> ConnectorResult:
    """Classify a transport/SSRF exception into deterministic (pre-send block) vs. uncertain failure."""
    if isinstance(exc, SsrfBlockedError):
        # Blocked locally before any packet left the process.
        return ConnectorResult.deterministic_failure(f"{provider}_SSRF_BLOCKED", permanent=True)
    if isinstance(exc, TransportError):
        if not exc.uncertain:
            return ConnectorResult.transient_failure(f"{provider}_{exc.pgcage_code}")
        return ConnectorResult.uncertain_failure(f"{provider}_{exc.pgcage_code}")
    return ConnectorResult.uncertain_failure(f"{provider}_{type(exc).__name__}")


@runtime_checkable
class OutboxConnector(Protocol):
    """Protocol implemented by all Stage 5 external action connectors."""

    name: str

    def execute(self, action: OutboxAction) -> ConnectorResult:
        """Execute the external side effect using `action.provider_idem_key` for idempotency."""
        ...


ProjectorFn = Callable[[OutboxAction, str], Mapping[str, Any] | None]


# ---------------------------------------------------------------------------
# Lease Heartbeat Helper
# ---------------------------------------------------------------------------

class _LeaseHeartbeat:
    """Background lease-extension thread calling `extend_lease_v1` during slow connector calls."""

    def __init__(
        self,
        client_factory: Callable[[], PgCageV1Client],
        action_uid: str,
        claim_generation: int,
        *,
        lease_seconds: int,
        interval_seconds: float,
    ) -> None:
        self._client_factory = client_factory
        self._uid = action_uid
        self._gen = claim_generation
        self._lease_seconds = lease_seconds
        self._interval = max(0.05, float(interval_seconds))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.renewals = 0
        self.lost_lease = False

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._loop,
            name=f"pgcage-lease-{self._uid[:8]}",
            daemon=True,
        )
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                client = self._client_factory()
                ok = client.extend_lease(self._uid, self._gen, extend_seconds=self._lease_seconds)
                if ok:
                    self.renewals += 1
                else:
                    self.lost_lease = True
                    return
            except Exception:
                # Next tick will retry; finish_v1/fail_v1 fencing remains authoritative.
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Crash-Safe OutboxWorker
# ---------------------------------------------------------------------------

class OutboxWorker:
    """Crash-safe outbox worker driving `claim_v1` -> connector -> projection -> `finish_v1`/`fail_v1`.

    Supports:
    - Automatic `provider_idem_key` validation & propagation into every `OutboxConnector`.
    - Background `extend_lease_v1` lease heartbeats during long-running external API calls.
    - Optional per-verb atomic projection hooks (`record_projection_v1` + app DML) executed
      after provider confirmation and before `finish_v1`.
    - Strict `recovery_only` handling (never re-dispatches `execute()`; finishes proven
      projection receipts or calls optional read-only `reconcile()` or quarantines to
      `RECONCILE_REQUIRED`).
    - Optional `AuditSink` streaming of every dispatch/failure/reconciliation transition.
    """

    def __init__(
        self,
        worker_dsn: str | None = None,
        connectors: Mapping[str, OutboxConnector] | None = None,
        *,
        client: PgCageV1Client | None = None,
        heartbeat_client_factory: Callable[[], PgCageV1Client] | None = None,
        projectors: Mapping[str, ProjectorFn] | None = None,
        lease_seconds: int = 30,
        heartbeat_interval_seconds: float | None = None,
        audit_sink: AuditSink | None = None,
        cluster_id: str | None = None,
    ) -> None:
        if client is None and not worker_dsn:
            raise ValueError("OutboxWorker requires either worker_dsn or client")
        if lease_seconds < 1:
            raise ValueError("lease_seconds must be >= 1")
        self.worker_dsn = worker_dsn
        self.client = client if client is not None else PgCageV1Client(worker_dsn)
        if heartbeat_client_factory is not None:
            self._heartbeat_client_factory = heartbeat_client_factory
        elif worker_dsn:
            self._heartbeat_client_factory = lambda: PgCageV1Client(worker_dsn)
        else:
            self._heartbeat_client_factory = lambda: self.client
        self.connectors: dict[str, OutboxConnector] = dict(connectors or {})
        self.projectors: dict[str, ProjectorFn] = dict(projectors or {})
        self.lease_seconds = int(lease_seconds)
        self.heartbeat_interval_seconds = (
            float(heartbeat_interval_seconds)
            if heartbeat_interval_seconds is not None
            else max(1.0, self.lease_seconds / 3.0)
        )
        self.audit_sink = audit_sink
        self.cluster_id = cluster_id

    def register(
        self,
        verb: str,
        connector: OutboxConnector,
        *,
        projector: ProjectorFn | None = None,
    ) -> None:
        self.connectors[verb] = connector
        if projector is not None:
            self.projectors[verb] = projector

    def _audit(self, event_type: str, action: OutboxAction, details: Mapping[str, Any]) -> None:
        if self.audit_sink is None:
            return
        self.audit_sink.emit(
            event_type,
            {
                "action_uid": action.action_uid,
                "verb": action.verb,
                "claim_generation": action.claim_generation,
                "provider_idem_key": action.provider_idem_key,
                "amount": action.amount,
                **dict(details),
            },
            cluster_id=self.cluster_id,
            tenant_id=action.tenant_id,
            actor=f"worker:{action.verb}",
        )

    def _project_and_finish(
        self,
        action: OutboxAction,
        external_ref: str,
        *,
        skip_projector: bool = False,
        connector_name: str,
        heartbeats: int = 0,
    ) -> dict[str, Any]:
        projector = None if skip_projector else self.projectors.get(action.verb)
        projection_reply: Mapping[str, Any] | None = None
        if projector is not None:
            try:
                projection_reply = projector(action, external_ref)
            except Exception as exc:
                # External provider ALREADY succeeded; fail as uncertain=True so manual/automated
                # reconciliation finishes the projection instead of re-charging!
                err_code = f"PROJECTION_FAILED:{sanitize_worker_error(exc)}"
                new_state = self.client.fail(
                    action.action_uid,
                    action.claim_generation,
                    err_code,
                    permanent=False,
                    uncertain=True,
                )
                self._audit(
                    "connector.projection_failed",
                    action,
                    {
                        "connector": connector_name,
                        "external_ref": external_ref,
                        "status": new_state,
                        "error": err_code,
                        "heartbeats": heartbeats,
                    },
                )
                return {
                    "action_uid": action.action_uid,
                    "verb": action.verb,
                    "connector": connector_name,
                    "provider_idem_key": action.provider_idem_key,
                    "result": "PROJECTION_FAILED",
                    "status": new_state,
                    "external_ref": external_ref,
                    "error": err_code,
                    "heartbeats": heartbeats,
                }
        finished = self.client.finish(action.action_uid, action.claim_generation, external_ref)
        result_tag = "EXECUTED" if finished else "STALE_LEASE"
        self._audit(
            "connector.executed",
            action,
            {
                "connector": connector_name,
                "external_ref": external_ref,
                "result": result_tag,
                "projected": projector is not None,
                "heartbeats": heartbeats,
            },
        )
        return {
            "action_uid": action.action_uid,
            "verb": action.verb,
            "connector": connector_name,
            "provider_idem_key": action.provider_idem_key,
            "result": result_tag,
            "external_ref": external_ref,
            "projection": dict(projection_reply) if isinstance(projection_reply, Mapping) else None,
            "heartbeats": heartbeats,
        }

    def run_once(self, verb: str) -> dict[str, Any] | None:
        """Claim and process at most one outbox item for `verb`."""
        connector = self.connectors.get(verb)
        if connector is None:
            raise KeyError(f"no connector registered for verb {verb!r}")
        raw_item = self.client.claim(verb, lease_seconds=self.lease_seconds)
        if raw_item is None:
            return None
        action = OutboxAction.from_claim(raw_item)
        uid = action.action_uid
        gen = action.claim_generation
        cname = getattr(connector, "name", type(connector).__name__)

        # Recovery-only rule: NEVER blindly re-dispatch external side effects!
        if action.recovery_only:
            if action.has_projection_receipt and action.projection_provider_ref:
                return self._project_and_finish(
                    action,
                    action.projection_provider_ref,
                    skip_projector=True,
                    connector_name=cname,
                )
            reconcile_fn = getattr(connector, "reconcile", None)
            if callable(reconcile_fn):
                try:
                    rec_outcome = reconcile_fn(action)
                except Exception as exc:
                    rec_outcome = ConnectorResult.uncertain_failure(f"RECONCILE_ERROR:{sanitize_worker_error(exc)}")
                if isinstance(rec_outcome, ConnectorResult) and rec_outcome.ok and rec_outcome.external_ref:
                    return self._project_and_finish(
                        action,
                        rec_outcome.external_ref,
                        skip_projector=action.has_projection_receipt,
                        connector_name=cname,
                    )
            new_state = self.client.fail(
                uid,
                gen,
                "recovery_only_reconcile_required",
                permanent=True,
                uncertain=True,
            )
            self._audit(
                "connector.recovery_quarantined",
                action,
                {"connector": cname, "status": new_state},
            )
            return {
                "action_uid": uid,
                "verb": verb,
                "connector": cname,
                "provider_idem_key": action.provider_idem_key,
                "result": new_state or "STALE_LEASE",
                "status": new_state,
            }

        # Pre-dispatch recheck (pauses, holds, bound-row guards)
        chk = self.client.recheck(uid, gen)
        if not chk.get("ok"):
            is_unc = bool(chk.get("dispatch_uncertain"))
            reason = chk.get("reason") or chk.get("row_reason")
            new_state = self.client.fail(
                uid,
                gen,
                f"recheck_blocked:paused={chk.get('paused')},held={chk.get('held')},reason={reason}",
                permanent=False,
                uncertain=is_unc,
            )
            self._audit(
                "connector.deferred",
                action,
                {"connector": cname, "status": new_state, "reason": reason},
            )
            return {
                "action_uid": uid,
                "verb": verb,
                "connector": cname,
                "provider_idem_key": action.provider_idem_key,
                "result": "DEFERRED",
                "status": new_state,
                "reason": reason,
            }

        # Dispatch external call with background lease heartbeat
        heartbeat = _LeaseHeartbeat(
            self._heartbeat_client_factory,
            uid,
            gen,
            lease_seconds=self.lease_seconds,
            interval_seconds=self.heartbeat_interval_seconds,
        )
        heartbeat.start()
        try:
            outcome = connector.execute(action)
        except Exception as exc:
            outcome = classify_transport_error(exc, provider=cname.upper())
        finally:
            heartbeat.stop()

        if outcome.ok:
            if not outcome.external_ref:
                new_state = self.client.fail(uid, gen, "connector_missing_external_ref", permanent=False, uncertain=True)
                self._audit(
                    "connector.failed",
                    action,
                    {"connector": cname, "status": new_state, "uncertain": True, "error": "connector_missing_external_ref"},
                )
                return {
                    "action_uid": uid,
                    "verb": verb,
                    "connector": cname,
                    "provider_idem_key": action.provider_idem_key,
                    "result": "ERROR",
                    "status": new_state,
                    "heartbeats": heartbeat.renewals,
                }
            return self._project_and_finish(
                action,
                outcome.external_ref,
                connector_name=cname,
                heartbeats=heartbeat.renewals,
            )

        err_text = sanitize_worker_error(outcome.error or "connector_failed")
        has_reconcile = callable(getattr(connector, "reconcile", None))
        # When an outcome is uncertain and the connector has no automated read-only reconcile() hook,
        # pass permanent=True + uncertain=True so fail_v1 transitions directly to RECONCILE_REQUIRED
        # instead of burning retry attempts that would only hit recovery_only quarantine.
        effective_permanent = outcome.permanent or (outcome.uncertain and not has_reconcile)
        new_state = self.client.fail(
            uid,
            gen,
            err_text,
            permanent=effective_permanent,
            uncertain=outcome.uncertain,
        )
        self._audit(
            "connector.failed",
            action,
            {
                "connector": cname,
                "status": new_state,
                "permanent": outcome.permanent,
                "uncertain": outcome.uncertain,
                "error": err_text,
                "heartbeats": heartbeat.renewals,
            },
        )
        return {
            "action_uid": uid,
            "verb": verb,
            "connector": cname,
            "provider_idem_key": action.provider_idem_key,
            "result": "FAILED",
            "status": new_state,
            "permanent": outcome.permanent,
            "uncertain": outcome.uncertain,
            "error": err_text,
            "heartbeats": heartbeat.renewals,
        }

    def drain(self, verbs: Sequence[str] | None = None, *, max_items: int = 100) -> list[dict[str, Any]]:
        """Drain all currently claimable actions across `verbs` (up to `max_items`)."""
        target_verbs = list(verbs) if verbs is not None else sorted(self.connectors)
        results: list[dict[str, Any]] = []
        while len(results) < max_items:
            progressed = False
            for verb in target_verbs:
                if len(results) >= max_items:
                    break
                r = self.run_once(verb)
                if r is not None:
                    results.append(r)
                    progressed = True
            if not progressed:
                break
        return results

    def run_forever(
        self,
        verbs: Sequence[str] | None = None,
        *,
        poll_interval_seconds: float = 0.5,
        stop_event: threading.Event | None = None,
        max_cycles: int | None = None,
    ) -> list[dict[str, Any]]:
        """Poll registered verbs continuously until `stop_event` is set or `max_cycles` completes."""
        target_verbs = list(verbs) if verbs is not None else sorted(self.connectors)
        stopper = stop_event or threading.Event()
        all_results: list[dict[str, Any]] = []
        cycles = 0
        while not stopper.is_set():
            batch = self.drain(target_verbs)
            all_results.extend(batch)
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            if not batch:
                stopper.wait(max(0.01, float(poll_interval_seconds)))
        return all_results

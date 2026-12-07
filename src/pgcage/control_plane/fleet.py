"""Fleet Drift Monitor & 1-Click Global Subtree Kill-Switch (Stage 4 Control Plane).

Manages multiple registered `pgcage` PostgreSQL targets:
1. **Fleet Drift Monitor (`check_drift`):** runs single-transaction `pgcage check`
   (`check_manifest_v7`) across all registered clusters, aggregating `PASS` / `FAIL` /
   `INCOMPLETE` / `ERROR` states and emitting an audited summary.
2. **1-Click Global Subtree Kill-Switch (`kill_switch`):** executes atomic 1-XID subtree
   revocation (`revoke_subtree_v1` via `<prefix>_exec` when a delegating parent token is
   configured, or `revoke_grant_v1` / `revoke_agent_grant_v1` via `<prefix>_admin` /
   `<prefix>_agent_issuer`) across every targeted cluster in parallel without allowing one
   unreachable cluster to block revocation on healthy clusters, and records an audited
   event to `AuditSink`.
"""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from pgcage.control_plane.audit_sink import AuditSink
from pgcage.error_codes import redact_secrets, sanitize_text_line
from pgcage.spec import CageSpec
from pgcage.v5_manifest import V7CheckResult, check_manifest_v7
from pgcage.v5_runtime import PgCageV1Client, grant_digest, grant_id_of

VALID_KILL_MODES = frozenset({"auto", "subtree", "admin", "agent_issuer"})


@dataclass(frozen=True)
class ClusterTarget:
    """Registered PostgreSQL cluster managed by `FleetControlPlane`."""

    cluster_id: str
    auditor_dsn: str | None = field(default=None, repr=False)
    lock: dict[str, Any] | None = field(default=None, repr=False)
    spec: CageSpec | None = field(default=None, repr=False)
    admin_dsn: str | None = field(default=None, repr=False)
    exec_dsn: str | None = field(default=None, repr=False)
    agent_issuer_dsn: str | None = field(default=None, repr=False)
    parent_token: str | None = field(default=None, repr=False)
    labels: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.cluster_id, str) or not self.cluster_id.strip():
            raise ValueError("cluster_id must be a non-empty string")


@dataclass(frozen=True)
class ClusterDriftStatus:
    cluster_id: str
    status: str  # "PASS", "FAIL", "INCOMPLETE", "ERROR"
    exit_code: int
    spec_rev: int | None
    findings: tuple[dict[str, Any], ...]
    invariants: dict[str, Any]
    duration_ms: float
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "status": self.status,
            "exit_code": self.exit_code,
            "spec_rev": self.spec_rev,
            "findings": list(self.findings),
            "invariants": self.invariants,
            "duration_ms": round(self.duration_ms, 2),
            "error": self.error,
        }


@dataclass(frozen=True)
class FleetDriftReport:
    status: str  # "PASS", "FAIL", "INCOMPLETE"
    checked: int
    healthy: int
    drifted: int
    incomplete: int
    clusters: tuple[ClusterDriftStatus, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "checked": self.checked,
            "healthy": self.healthy,
            "drifted": self.drifted,
            "incomplete": self.incomplete,
            "clusters": [c.to_dict() for c in self.clusters],
        }


@dataclass(frozen=True)
class ClusterKillResult:
    cluster_id: str
    ok: bool
    mode_used: str
    revoked: bool
    revoked_grants: int | None = None
    canceled_actions: int | None = None
    subtree_size: int | None = None
    error: str | None = None
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "ok": self.ok,
            "mode_used": self.mode_used,
            "revoked": self.revoked,
            "revoked_grants": self.revoked_grants,
            "canceled_actions": self.canceled_actions,
            "subtree_size": self.subtree_size,
            "error": self.error,
            "duration_ms": round(self.duration_ms, 2),
        }


@dataclass(frozen=True)
class KillSwitchReport:
    ok: bool
    grant_sha256: str
    grant_id: str
    reason: str
    actor: str
    targets_attempted: int
    targets_succeeded: int
    targets_failed: int
    total_revoked_grants: int
    total_canceled_actions: int
    results: tuple[ClusterKillResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "grant_sha256": self.grant_sha256,
            "grant_id": self.grant_id,
            "reason": self.reason,
            "actor": self.actor,
            "targets_attempted": self.targets_attempted,
            "targets_succeeded": self.targets_succeeded,
            "targets_failed": self.targets_failed,
            "total_revoked_grants": self.total_revoked_grants,
            "total_canceled_actions": self.total_canceled_actions,
            "results": [r.to_dict() for r in self.results],
        }


def _safe_error(exc: BaseException) -> str:
    return sanitize_text_line(redact_secrets(f"{type(exc).__name__}: {exc}"), limit=200)


class FleetControlPlane:
    """Fleet-wide drift monitor (`pgcage check`) and 1-click atomic subtree kill-switch."""

    def __init__(
        self,
        targets: Sequence[ClusterTarget] = (),
        *,
        audit_sink: AuditSink | None = None,
        client_factory: Callable[[str], PgCageV1Client] = PgCageV1Client,
        manifest_checker: Callable[..., V7CheckResult] = check_manifest_v7,
    ) -> None:
        self._lock = threading.Lock()
        self._targets: dict[str, ClusterTarget] = {}
        self.audit_sink = audit_sink
        self._client_factory = client_factory
        self._manifest_checker = manifest_checker
        for t in targets:
            self.register(t)

    def register(self, target: ClusterTarget) -> None:
        with self._lock:
            self._targets[target.cluster_id] = target

    def unregister(self, cluster_id: str) -> bool:
        with self._lock:
            return self._targets.pop(cluster_id, None) is not None

    def list_targets(self) -> list[ClusterTarget]:
        with self._lock:
            return [self._targets[k] for k in sorted(self._targets)]

    def _select_targets(self, cluster_ids: Sequence[str] | None) -> list[ClusterTarget]:
        with self._lock:
            if cluster_ids is None:
                selected = [self._targets[k] for k in sorted(self._targets)]
            else:
                missing = [cid for cid in cluster_ids if cid not in self._targets]
                if missing:
                    raise KeyError(f"unregistered cluster_id(s): {', '.join(missing)}")
                selected = [self._targets[cid] for cid in cluster_ids]
        if not selected:
            raise ValueError("no fleet clusters registered")
        return selected

    def check_drift(
        self,
        *,
        cluster_ids: Sequence[str] | None = None,
        lock_timeout_ms: int = 5000,
        statement_timeout_ms: int = 60000,
        portable_lock: bool = False,
        max_workers: int = 4,
    ) -> FleetDriftReport:
        """Run `check_manifest_v7` across registered targets and aggregate drift status."""
        targets = self._select_targets(cluster_ids)

        def _check_one(t: ClusterTarget) -> ClusterDriftStatus:
            t0 = time.monotonic()
            if not t.auditor_dsn or t.lock is None:
                return ClusterDriftStatus(
                    cluster_id=t.cluster_id,
                    status="ERROR",
                    exit_code=2,
                    spec_rev=None,
                    findings=(),
                    invariants={},
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                    error="cluster target missing auditor_dsn or lock manifest",
                )
            try:
                res = self._manifest_checker(
                    t.auditor_dsn,
                    t.lock,
                    spec=t.spec,
                    lock_timeout_ms=lock_timeout_ms,
                    statement_timeout_ms=statement_timeout_ms,
                    portable_lock=portable_lock,
                )
                findings = tuple(
                    {
                        "code": getattr(f, "code", ""),
                        "severity": getattr(f, "severity", ""),
                        "message": getattr(f, "message", ""),
                    }
                    for f in (res.findings or ())
                )
                return ClusterDriftStatus(
                    cluster_id=t.cluster_id,
                    status=res.status,
                    exit_code=int(res.exit_code),
                    spec_rev=res.spec_rev,
                    findings=findings,
                    invariants=dict(res.invariants or {}),
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )
            except Exception as exc:
                return ClusterDriftStatus(
                    cluster_id=t.cluster_id,
                    status="ERROR",
                    exit_code=2,
                    spec_rev=None,
                    findings=(),
                    invariants={},
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                    error=_safe_error(exc),
                )

        workers = max(1, min(int(max_workers), len(targets)))
        if workers == 1:
            results = [_check_one(t) for t in targets]
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(_check_one, targets))

        healthy = sum(1 for r in results if r.status == "PASS")
        drifted = sum(1 for r in results if r.status == "FAIL")
        incomplete = sum(1 for r in results if r.status in ("INCOMPLETE", "ERROR"))
        if drifted > 0:
            overall = "FAIL"
        elif incomplete > 0:
            overall = "INCOMPLETE"
        else:
            overall = "PASS"

        report = FleetDriftReport(
            status=overall,
            checked=len(results),
            healthy=healthy,
            drifted=drifted,
            incomplete=incomplete,
            clusters=tuple(results),
        )
        if self.audit_sink is not None:
            self.audit_sink.emit(
                "fleet.drift_check",
                {
                    "status": report.status,
                    "checked": report.checked,
                    "healthy": report.healthy,
                    "drifted": report.drifted,
                    "incomplete": report.incomplete,
                    "clusters": [
                        {
                            "cluster_id": c.cluster_id,
                            "status": c.status,
                            "exit_code": c.exit_code,
                            "spec_rev": c.spec_rev,
                            "finding_codes": [f["code"] for f in c.findings],
                            "error": c.error,
                        }
                        for c in report.clusters
                    ],
                },
                actor="fleet_monitor",
            )
        return report

    def kill_switch(
        self,
        grant_sha256: str | bytes,
        reason: str,
        *,
        actor: str = "control_plane",
        cluster_ids: Sequence[str] | None = None,
        mode: str = "auto",
        parent_tokens: Mapping[str, str] | None = None,
        max_workers: int = 4,
    ) -> KillSwitchReport:
        """Atomically revoke `grant_sha256` and its entire subtree across registered targets in 1 XID each."""
        if mode not in VALID_KILL_MODES:
            raise ValueError(f"mode must be one of {sorted(VALID_KILL_MODES)}")
        clean_reason = sanitize_text_line(reason, limit=240)
        if not clean_reason:
            raise ValueError("kill_switch requires a non-empty audit reason")
        digest_bytes = grant_digest(grant_sha256)
        digest_hex = digest_bytes.hex()
        gid = grant_id_of(digest_hex)
        clean_actor = sanitize_text_line(actor, limit=128) or "control_plane"
        targets = self._select_targets(cluster_ids)
        token_overrides = dict(parent_tokens or {})

        def _revoke_one(t: ClusterTarget) -> ClusterKillResult:
            t0 = time.monotonic()
            parent_tok = token_overrides.get(t.cluster_id, t.parent_token)
            chosen = mode
            if chosen == "auto":
                if t.exec_dsn and parent_tok:
                    chosen = "subtree"
                elif t.admin_dsn:
                    chosen = "admin"
                elif t.agent_issuer_dsn:
                    chosen = "agent_issuer"
                else:
                    return ClusterKillResult(
                        cluster_id=t.cluster_id,
                        ok=False,
                        mode_used="none",
                        revoked=False,
                        error="cluster target has no revocation DSN/credentials configured",
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )

            try:
                if chosen == "subtree":
                    if not t.exec_dsn or not parent_tok:
                        raise ValueError("subtree kill mode requires exec_dsn and parent_token")
                    client = self._client_factory(t.exec_dsn)
                    reply = client.revoke_subtree(parent_tok, digest_bytes)
                    revoked_grants = int(reply.get("revoked_grants") or 0)
                    canceled_actions = int(reply.get("canceled_actions") or 0)
                    subtree_size = int(reply.get("subtree_size") or 0)
                    target_revoked = bool(reply.get("target_revoked", revoked_grants > 0))
                    return ClusterKillResult(
                        cluster_id=t.cluster_id,
                        ok=bool(reply.get("ok", True)),
                        mode_used="subtree",
                        revoked=target_revoked,
                        revoked_grants=revoked_grants,
                        canceled_actions=canceled_actions,
                        subtree_size=subtree_size,
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                if chosen == "admin":
                    if not t.admin_dsn:
                        raise ValueError("admin kill mode requires admin_dsn")
                    client = self._client_factory(t.admin_dsn)
                    revoked = bool(client.revoke_grant_admin(digest_bytes, clean_reason))
                    return ClusterKillResult(
                        cluster_id=t.cluster_id,
                        ok=True,
                        mode_used="admin",
                        revoked=revoked,
                        revoked_grants=1 if revoked else 0,
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                if chosen == "agent_issuer":
                    if not t.agent_issuer_dsn:
                        raise ValueError("agent_issuer kill mode requires agent_issuer_dsn")
                    client = self._client_factory(t.agent_issuer_dsn)
                    revoked = bool(client.revoke_agent_grant(digest_bytes))
                    return ClusterKillResult(
                        cluster_id=t.cluster_id,
                        ok=True,
                        mode_used="agent_issuer",
                        revoked=revoked,
                        revoked_grants=1 if revoked else 0,
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                raise ValueError(f"unsupported kill mode: {chosen!r}")  # pragma: no cover
            except Exception as exc:
                return ClusterKillResult(
                    cluster_id=t.cluster_id,
                    ok=False,
                    mode_used=chosen,
                    revoked=False,
                    error=_safe_error(exc),
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )

        workers = max(1, min(int(max_workers), len(targets)))
        if workers == 1:
            results = [_revoke_one(t) for t in targets]
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(_revoke_one, targets))

        succeeded = sum(1 for r in results if r.ok)
        failed = len(results) - succeeded
        total_revoked = sum(r.revoked_grants or 0 for r in results if r.ok)
        total_canceled = sum(r.canceled_actions or 0 for r in results if r.ok)
        report = KillSwitchReport(
            ok=failed == 0,
            grant_sha256=digest_hex,
            grant_id=gid,
            reason=clean_reason,
            actor=clean_actor,
            targets_attempted=len(results),
            targets_succeeded=succeeded,
            targets_failed=failed,
            total_revoked_grants=total_revoked,
            total_canceled_actions=total_canceled,
            results=tuple(results),
        )
        if self.audit_sink is not None:
            self.audit_sink.emit(
                "fleet.kill_switch",
                {
                    "grant_sha256": digest_hex,
                    "grant_id": gid,
                    "reason": clean_reason,
                    "ok": report.ok,
                    "targets_attempted": report.targets_attempted,
                    "targets_succeeded": report.targets_succeeded,
                    "targets_failed": report.targets_failed,
                    "total_revoked_grants": report.total_revoked_grants,
                    "total_canceled_actions": report.total_canceled_actions,
                    "results": [r.to_dict() for r in report.results],
                },
                actor=clean_actor,
            )
        return report

"""External tamper-evident audit stream for pgcage (Stage 4 Control Plane).

Streams custody decisions, ephemeral grant mints, revocations, fleet drift checks, and
cross-system connector dispatches *outside* PostgreSQL into a hash-chained append-only log,
closing the async-failover audit-tail gap where unshipped WAL could otherwise lose the last
few seconds of governance history.

Design properties:
- **Zero third-party dependencies:** pure Python stdlib (`hashlib`, `hmac`, `json`, `os`, `urllib`).
- **Tamper-evident hash chain:** every entry carries `seq`, `prev_sha256` (`"0"*64` for genesis),
  `entry_sha256` over canonical JSON (`sort_keys=True, separators=(",", ":")`), and optional
  `hmac_sha256` keyed authentication.
- **Secret-hygiene defense-in-depth:** recursively redacts any `pgc1_` bearer tokens or credential
  values before serialization so secrets never enter the external audit trail.
- **S3-Object-Lock-compatible immutable batch writer:** computes `Content-MD5`,
  `x-amz-checksum-sha256`, `x-amz-object-lock-mode` (`COMPLIANCE`/`GOVERNANCE`), and
  `x-amz-object-lock-retain-until-date`, preserving chain linkage across batch boundaries.
- **Offline chain verifier:** `verify_audit_chain()` validates single NDJSON files, streams, or
  multi-batch Object Lock archives without touching PostgreSQL.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Protocol, Sequence

from pgcage.error_codes import redact_secrets

AUDIT_SCHEMA_VERSION = "pgcage.audit/v1"
GENESIS_SHA256 = "0" * 64
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_IDEM_KEY_RE = re.compile(r"^pgcage_v1_[0-9a-f]{64}$")
_TOKEN_RE = re.compile(r"pgc1_[A-Za-z0-9_-]{20,}")
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:token|secret|password|passwd|api_key|apikey|authorization|private_key|signing_key|bearer)(?:$|_)"
)
_SAFE_DIGEST_KEY_SUFFIXES = ("_sha256", "_hash", "_digest", "_uid", "_idem_key", "_id")
VALID_RETENTION_MODES = frozenset({"COMPLIANCE", "GOVERNANCE"})


def _utc_now_iso(now: datetime | None = None) -> str:
    dt = now if now is not None else datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _sanitize_value(value: Any, *, key_name: str | None = None) -> Any:
    """Defense-in-depth scrubbing: never allow plaintext `pgc1_` tokens or raw secrets in audit records."""
    lower = key_name.lower() if key_name is not None else ""
    is_digest_key = bool(lower) and lower.endswith(_SAFE_DIGEST_KEY_SUFFIXES)
    if key_name is not None and _SENSITIVE_KEY_RE.search(key_name) and not is_digest_key:
        return "[REDACTED]"
    if isinstance(value, str):
        if _TOKEN_RE.search(value):
            return _TOKEN_RE.sub("[REDACTED_PGC1_TOKEN]", value)
        # Preserve well-known non-secret cryptographic digests, UUIDs, and pgcage idempotency keys
        # intact (redact_secrets's generic opaque-run heuristic would otherwise redact 64-hex hashes).
        if _HEX64_RE.fullmatch(value) or _UUID_RE.fullmatch(value) or _IDEM_KEY_RE.fullmatch(value):
            return value
        return redact_secrets(value)
    if isinstance(value, Mapping):
        return {str(k): _sanitize_value(v, key_name=str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<bytes:{len(value)}>"
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    return redact_secrets(str(value))


def _compute_entry_sha256(body: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()


def _compute_entry_hmac(hmac_key: bytes, entry_sha256: str) -> str:
    return hmac.new(hmac_key, entry_sha256.encode("ascii"), hashlib.sha256).hexdigest()


def _parse_hmac_key(hmac_key: str | bytes | None) -> bytes | None:
    if hmac_key is None:
        return None
    raw = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else bytes(hmac_key)
    if not raw:
        raise ValueError("hmac_key must not be empty")
    return raw


@dataclass(frozen=True)
class AuditEntry:
    """One immutable, hash-chained audit record."""

    schema_version: str
    seq: int
    ts: str
    event_type: str
    prev_sha256: str
    entry_sha256: str
    cluster_id: str | None = None
    tenant_id: str | None = None
    actor: str | None = None
    payload: dict[str, Any] = field(default_factory=dict)
    hmac_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "seq": self.seq,
            "ts": self.ts,
            "event_type": self.event_type,
            "cluster_id": self.cluster_id,
            "tenant_id": self.tenant_id,
            "actor": self.actor,
            "payload": self.payload,
            "prev_sha256": self.prev_sha256,
            "entry_sha256": self.entry_sha256,
        }
        if self.hmac_sha256 is not None:
            out["hmac_sha256"] = self.hmac_sha256
        return out

    def to_json_line(self) -> str:
        return _canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AuditEntry":
        return cls(
            schema_version=str(data["schema_version"]),
            seq=int(data["seq"]),
            ts=str(data["ts"]),
            event_type=str(data["event_type"]),
            cluster_id=data.get("cluster_id"),
            tenant_id=data.get("tenant_id"),
            actor=data.get("actor"),
            payload=dict(data.get("payload") or {}),
            prev_sha256=str(data["prev_sha256"]),
            entry_sha256=str(data["entry_sha256"]),
            hmac_sha256=data.get("hmac_sha256"),
        )


def _build_entry(
    *,
    seq: int,
    prev_sha256: str,
    event_type: str,
    payload: Mapping[str, Any] | None = None,
    cluster_id: str | None = None,
    tenant_id: str | None = None,
    actor: str | None = None,
    ts: datetime | None = None,
    hmac_key: bytes | None = None,
) -> AuditEntry:
    if not isinstance(event_type, str) or not event_type.strip():
        raise ValueError("event_type must be a non-empty string")
    clean_payload = _sanitize_value(dict(payload or {}))
    clean_actor = _sanitize_value(actor) if actor is not None else None
    clean_tenant = _sanitize_value(tenant_id) if tenant_id is not None else None
    clean_cluster = _sanitize_value(cluster_id) if cluster_id is not None else None
    ts_iso = _utc_now_iso(ts)
    hash_input = {
        "schema_version": AUDIT_SCHEMA_VERSION,
        "seq": seq,
        "ts": ts_iso,
        "event_type": event_type,
        "cluster_id": clean_cluster,
        "tenant_id": clean_tenant,
        "actor": clean_actor,
        "payload": clean_payload,
        "prev_sha256": prev_sha256,
    }
    entry_hash = _compute_entry_sha256(hash_input)
    mac = _compute_entry_hmac(hmac_key, entry_hash) if hmac_key is not None else None
    return AuditEntry(
        schema_version=AUDIT_SCHEMA_VERSION,
        seq=seq,
        ts=ts_iso,
        event_type=event_type,
        cluster_id=clean_cluster,
        tenant_id=clean_tenant,
        actor=clean_actor,
        payload=clean_payload,
        prev_sha256=prev_sha256,
        entry_sha256=entry_hash,
        hmac_sha256=mac,
    )


class AuditSink(Protocol):
    """Sink interface accepted by Control Plane modules and Stage 5 Connectors."""

    def emit(
        self,
        event_type: str,
        payload: Mapping[str, Any] | None = None,
        *,
        cluster_id: str | None = None,
        tenant_id: str | None = None,
        actor: str | None = None,
        ts: datetime | None = None,
    ) -> AuditEntry: ...


class InMemoryAuditSink:
    """Thread-safe in-memory hash-chained sink (ideal for tests and short-lived CLIs)."""

    def __init__(self, *, hmac_key: str | bytes | None = None) -> None:
        self._hmac_key = _parse_hmac_key(hmac_key)
        self._lock = threading.Lock()
        self._entries: list[AuditEntry] = []
        self._seq = 0
        self._head_sha256 = GENESIS_SHA256

    @property
    def entries(self) -> list[AuditEntry]:
        with self._lock:
            return list(self._entries)

    @property
    def head_sha256(self) -> str:
        with self._lock:
            return self._head_sha256

    def emit(
        self,
        event_type: str,
        payload: Mapping[str, Any] | None = None,
        *,
        cluster_id: str | None = None,
        tenant_id: str | None = None,
        actor: str | None = None,
        ts: datetime | None = None,
    ) -> AuditEntry:
        with self._lock:
            entry = _build_entry(
                seq=self._seq + 1,
                prev_sha256=self._head_sha256,
                event_type=event_type,
                payload=payload,
                cluster_id=cluster_id,
                tenant_id=tenant_id,
                actor=actor,
                ts=ts,
                hmac_key=self._hmac_key,
            )
            self._seq = entry.seq
            self._head_sha256 = entry.entry_sha256
            self._entries.append(entry)
            return entry

    def to_ndjson(self) -> str:
        with self._lock:
            return "".join(e.to_json_line() + "\n" for e in self._entries)


class FileAuditSink:
    """Append-only, hash-chained NDJSON file sink with optional `fsync` and startup resume."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        hmac_key: str | bytes | None = None,
        fsync: bool = True,
    ) -> None:
        self.path = Path(path)
        self._hmac_key = _parse_hmac_key(hmac_key)
        self._fsync = fsync
        self._lock = threading.Lock()
        self._seq = 0
        self._head_sha256 = GENESIS_SHA256
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists() and self.path.stat().st_size > 0:
            self._resume_from_existing()

    def _resume_from_existing(self) -> None:
        result = verify_audit_chain(self.path, hmac_key=self._hmac_key)
        if not result.ok:
            raise ValueError(f"cannot resume corrupted audit log {self.path}: {'; '.join(result.errors)}")
        if result.last_seq is not None and result.head_sha256 is not None:
            self._seq = result.last_seq
            self._head_sha256 = result.head_sha256

    @property
    def seq(self) -> int:
        with self._lock:
            return self._seq

    @property
    def head_sha256(self) -> str:
        with self._lock:
            return self._head_sha256

    def emit(
        self,
        event_type: str,
        payload: Mapping[str, Any] | None = None,
        *,
        cluster_id: str | None = None,
        tenant_id: str | None = None,
        actor: str | None = None,
        ts: datetime | None = None,
    ) -> AuditEntry:
        with self._lock:
            entry = _build_entry(
                seq=self._seq + 1,
                prev_sha256=self._head_sha256,
                event_type=event_type,
                payload=payload,
                cluster_id=cluster_id,
                tenant_id=tenant_id,
                actor=actor,
                ts=ts,
                hmac_key=self._hmac_key,
            )
            line = (entry.to_json_line() + "\n").encode("utf-8")
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                view = memoryview(line)
                while view:
                    written = os.write(fd, view)
                    view = view[written:]
                if self._fsync:
                    os.fsync(fd)
            finally:
                os.close(fd)
            self._seq = entry.seq
            self._head_sha256 = entry.entry_sha256
            return entry


# ---------------------------------------------------------------------------
# S3-Object-Lock-compatible immutable batch writer
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ObjectLockBatch:
    """An immutable NDJSON audit batch carrying S3 Object Lock headers and integrity proofs."""

    bucket: str
    key: str
    body: bytes
    content_md5_b64: str
    checksum_sha256_b64: str
    batch_sha256: str
    retention_mode: str
    retain_until: str
    first_seq: int
    last_seq: int
    entry_count: int
    first_prev_sha256: str
    last_entry_sha256: str

    def s3_headers(self) -> dict[str, str]:
        """Exact headers expected by S3 / MinIO / R2 `PutObject` with Object Lock enabled."""
        return {
            "Content-Type": "application/x-ndjson",
            "Content-MD5": self.content_md5_b64,
            "x-amz-checksum-sha256": self.checksum_sha256_b64,
            "x-amz-object-lock-mode": self.retention_mode,
            "x-amz-object-lock-retain-until-date": self.retain_until,
            "x-amz-meta-pgcage-first-seq": str(self.first_seq),
            "x-amz-meta-pgcage-last-seq": str(self.last_seq),
            "x-amz-meta-pgcage-first-prev-sha256": self.first_prev_sha256,
            "x-amz-meta-pgcage-last-entry-sha256": self.last_entry_sha256,
            "x-amz-meta-pgcage-batch-sha256": self.batch_sha256,
        }

    def manifest_dict(self) -> dict[str, Any]:
        return {
            "bucket": self.bucket,
            "key": self.key,
            "content_md5_b64": self.content_md5_b64,
            "checksum_sha256_b64": self.checksum_sha256_b64,
            "batch_sha256": self.batch_sha256,
            "retention_mode": self.retention_mode,
            "retain_until": self.retain_until,
            "first_seq": self.first_seq,
            "last_seq": self.last_seq,
            "entry_count": self.entry_count,
            "first_prev_sha256": self.first_prev_sha256,
            "last_entry_sha256": self.last_entry_sha256,
            "headers": self.s3_headers(),
        }


class ObjectLockWriter(Protocol):
    """Pluggable storage backend for immutable `ObjectLockBatch` uploads."""

    def put_object(self, batch: ObjectLockBatch) -> None: ...


class LocalObjectLockStore:
    """Local WORM filesystem backend emulating S3 Object Lock immutability (`O_CREAT|O_EXCL` + `0444`)."""

    def __init__(self, root_dir: str | os.PathLike[str]) -> None:
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self._batches: list[ObjectLockBatch] = []

    @property
    def batches(self) -> list[ObjectLockBatch]:
        return list(self._batches)

    def _safe_path(self, bucket: str, key: str) -> Path:
        parts = [p for p in Path(key).parts if p not in ("", ".", "..", "/")]
        if not parts:
            raise ValueError("invalid object key")
        target = (self.root_dir / bucket / Path(*parts)).resolve()
        root_resolved = self.root_dir.resolve()
        if os.path.commonpath([root_resolved, target]) != str(root_resolved):
            raise ValueError("object key escapes store root")
        return target

    def put_object(self, batch: ObjectLockBatch) -> None:
        target = self._safe_path(batch.bucket, batch.key)
        meta_path = target.with_suffix(target.suffix + ".meta.json")
        target.parent.mkdir(parents=True, exist_ok=True)
        for path, data in (
            (target, batch.body),
            (meta_path, (_canonical_json(batch.manifest_dict()) + "\n").encode("utf-8")),
        ):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
            try:
                view = memoryview(data)
                while view:
                    written = os.write(fd, view)
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
        self._batches.append(batch)

    def list_batch_paths(self, bucket: str) -> list[Path]:
        base = self.root_dir / bucket
        if not base.exists():
            return []
        return sorted(p for p in base.rglob("*.ndjson") if p.is_file())


class ObjectLockBatchSink:
    """Hash-chained audit sink that flushes immutable S3-Object-Lock-compatible NDJSON batches."""

    def __init__(
        self,
        writer: ObjectLockWriter,
        *,
        bucket: str,
        prefix: str = "pgcage-audit/",
        retention_mode: str = "COMPLIANCE",
        retention_days: int = 365,
        max_batch_entries: int = 100,
        hmac_key: str | bytes | None = None,
    ) -> None:
        if retention_mode not in VALID_RETENTION_MODES:
            raise ValueError(f"retention_mode must be one of {sorted(VALID_RETENTION_MODES)}")
        if retention_days < 1:
            raise ValueError("retention_days must be >= 1")
        if max_batch_entries < 1:
            raise ValueError("max_batch_entries must be >= 1")
        if not bucket or "/" in bucket:
            raise ValueError("bucket must be a non-empty bucket name")
        self._writer = writer
        self.bucket = bucket
        self.prefix = prefix.lstrip("/")
        if self.prefix and not self.prefix.endswith("/"):
            self.prefix += "/"
        self.retention_mode = retention_mode
        self.retention_days = retention_days
        self.max_batch_entries = max_batch_entries
        self._hmac_key = _parse_hmac_key(hmac_key)
        self._lock = threading.Lock()
        self._seq = 0
        self._head_sha256 = GENESIS_SHA256
        self._pending: list[AuditEntry] = []
        self._flushed_batches: list[ObjectLockBatch] = []

    @property
    def flushed_batches(self) -> list[ObjectLockBatch]:
        with self._lock:
            return list(self._flushed_batches)

    def emit(
        self,
        event_type: str,
        payload: Mapping[str, Any] | None = None,
        *,
        cluster_id: str | None = None,
        tenant_id: str | None = None,
        actor: str | None = None,
        ts: datetime | None = None,
    ) -> AuditEntry:
        with self._lock:
            entry = _build_entry(
                seq=self._seq + 1,
                prev_sha256=self._head_sha256,
                event_type=event_type,
                payload=payload,
                cluster_id=cluster_id,
                tenant_id=tenant_id,
                actor=actor,
                ts=ts,
                hmac_key=self._hmac_key,
            )
            self._seq = entry.seq
            self._head_sha256 = entry.entry_sha256
            self._pending.append(entry)
            if len(self._pending) >= self.max_batch_entries:
                self._flush_locked(now=ts)
            return entry

    def flush(self, *, now: datetime | None = None) -> ObjectLockBatch | None:
        with self._lock:
            return self._flush_locked(now=now)

    def _flush_locked(self, *, now: datetime | None = None) -> ObjectLockBatch | None:
        if not self._pending:
            return None
        entries = list(self._pending)
        body = "".join(e.to_json_line() + "\n" for e in entries).encode("utf-8")
        md5_b64 = base64.b64encode(hashlib.md5(body).digest()).decode("ascii")  # noqa: S324 - required by S3 Object Lock Content-MD5
        sha256_raw = hashlib.sha256(body).digest()
        sha256_b64 = base64.b64encode(sha256_raw).decode("ascii")
        sha256_hex = sha256_raw.hex()
        dt_now = now if now is not None else datetime.now(timezone.utc)
        if dt_now.tzinfo is None:
            dt_now = dt_now.replace(tzinfo=timezone.utc)
        retain_until = (dt_now + timedelta(days=self.retention_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        first = entries[0]
        last = entries[-1]
        key = (
            f"{self.prefix}{dt_now.strftime('%Y/%m/%d')}/"
            f"audit-{first.seq:012d}-{last.seq:012d}-{sha256_hex[:12]}.ndjson"
        )
        batch = ObjectLockBatch(
            bucket=self.bucket,
            key=key,
            body=body,
            content_md5_b64=md5_b64,
            checksum_sha256_b64=sha256_b64,
            batch_sha256=sha256_hex,
            retention_mode=self.retention_mode,
            retain_until=retain_until,
            first_seq=first.seq,
            last_seq=last.seq,
            entry_count=len(entries),
            first_prev_sha256=first.prev_sha256,
            last_entry_sha256=last.entry_sha256,
        )
        self._writer.put_object(batch)
        self._pending.clear()
        self._flushed_batches.append(batch)
        return batch


class MultiAuditSink:
    """Fan-out wrapper emitting each audit event to multiple sinks."""

    def __init__(self, sinks: Sequence[AuditSink]) -> None:
        if not sinks:
            raise ValueError("MultiAuditSink requires at least one sink")
        self._sinks = list(sinks)

    def emit(
        self,
        event_type: str,
        payload: Mapping[str, Any] | None = None,
        *,
        cluster_id: str | None = None,
        tenant_id: str | None = None,
        actor: str | None = None,
        ts: datetime | None = None,
    ) -> AuditEntry:
        effective_ts = ts if ts is not None else datetime.now(timezone.utc)
        first_entry: AuditEntry | None = None
        for sink in self._sinks:
            entry = sink.emit(
                event_type,
                payload,
                cluster_id=cluster_id,
                tenant_id=tenant_id,
                actor=actor,
                ts=effective_ts,
            )
            if first_entry is None:
                first_entry = entry
        assert first_entry is not None
        return first_entry


# ---------------------------------------------------------------------------
# Offline hash-chain verifier
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ChainVerificationResult:
    ok: bool
    entries_checked: int
    first_seq: int | None
    last_seq: int | None
    head_sha256: str | None
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "entries_checked": self.entries_checked,
            "first_seq": self.first_seq,
            "last_seq": self.last_seq,
            "head_sha256": self.head_sha256,
            "errors": list(self.errors),
        }


def _iter_lines(
    source: str | os.PathLike[str] | Iterable[str | bytes] | Sequence[ObjectLockBatch],
) -> Iterable[str]:
    if isinstance(source, (str, os.PathLike)):
        with open(source, "r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped:
                    yield stripped
        return
    for item in source:
        if isinstance(item, ObjectLockBatch):
            # Verify batch body digest integrity before reading lines.
            actual_sha = hashlib.sha256(item.body).hexdigest()
            if actual_sha != item.batch_sha256:
                raise ValueError(f"batch {item.key} sha256 mismatch: expected {item.batch_sha256}, got {actual_sha}")
            actual_md5 = base64.b64encode(hashlib.md5(item.body).digest()).decode("ascii")  # noqa: S324
            if actual_md5 != item.content_md5_b64:
                raise ValueError(f"batch {item.key} Content-MD5 mismatch")
            for raw_line in item.body.decode("utf-8").splitlines():
                stripped = raw_line.strip()
                if stripped:
                    yield stripped
        elif isinstance(item, Path):
            with open(item, "r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if stripped:
                        yield stripped
        elif isinstance(item, bytes):
            for raw_line in item.decode("utf-8").splitlines():
                stripped = raw_line.strip()
                if stripped:
                    yield stripped
        elif isinstance(item, str):
            stripped = item.strip()
            if stripped:
                yield stripped
        else:
            raise TypeError(f"unsupported audit chain source item: {type(item).__name__}")


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def verify_audit_chain(
    source: str | os.PathLike[str] | Iterable[str | bytes] | Sequence[ObjectLockBatch],
    *,
    hmac_key: str | bytes | None = None,
    start_seq: int = 1,
    expected_prev_sha256: str = GENESIS_SHA256,
) -> ChainVerificationResult:
    """Verify hash-chain integrity, sequence monotonicity, and optional HMAC signatures offline."""
    key_bytes = _parse_hmac_key(hmac_key)
    errors: list[str] = []
    expected_seq = start_seq
    prev_hash = expected_prev_sha256
    first_seq: int | None = None
    last_seq: int | None = None
    head_sha256: str | None = None
    count = 0

    try:
        lines = list(_iter_lines(source))
    except Exception as exc:
        return ChainVerificationResult(
            ok=False,
            entries_checked=0,
            first_seq=None,
            last_seq=None,
            head_sha256=None,
            errors=(f"source error: {exc}",),
        )

    for line_no, line in enumerate(lines, start=1):
        try:
            data = json.loads(line, object_pairs_hook=_reject_dup_keys)
        except Exception as exc:
            errors.append(f"line {line_no}: invalid JSON ({exc})")
            continue
        if not isinstance(data, dict):
            errors.append(f"line {line_no}: entry must be a JSON object")
            continue

        count += 1
        if data.get("schema_version") != AUDIT_SCHEMA_VERSION:
            errors.append(f"line {line_no}: unexpected schema_version {data.get('schema_version')!r}")
        seq = data.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int):
            errors.append(f"line {line_no}: seq must be an integer")
            continue
        if seq != expected_seq:
            errors.append(f"line {line_no}: seq discontinuity (expected {expected_seq}, got {seq})")
        if first_seq is None:
            first_seq = seq
        last_seq = seq
        expected_seq = seq + 1

        got_prev = data.get("prev_sha256")
        if not isinstance(got_prev, str) or not _HEX64_RE.fullmatch(got_prev):
            errors.append(f"line {line_no}: malformed prev_sha256")
        elif got_prev != prev_hash:
            errors.append(f"line {line_no}: prev_sha256 mismatch (expected {prev_hash[:12]}..., got {got_prev[:12]}...)")

        got_entry_hash = data.get("entry_sha256")
        if not isinstance(got_entry_hash, str) or not _HEX64_RE.fullmatch(got_entry_hash):
            errors.append(f"line {line_no}: malformed entry_sha256")
            continue

        body = {
            "schema_version": data.get("schema_version"),
            "seq": seq,
            "ts": data.get("ts"),
            "event_type": data.get("event_type"),
            "cluster_id": data.get("cluster_id"),
            "tenant_id": data.get("tenant_id"),
            "actor": data.get("actor"),
            "payload": data.get("payload"),
            "prev_sha256": got_prev,
        }
        expected_entry_hash = _compute_entry_sha256(body)
        if not hmac.compare_digest(got_entry_hash, expected_entry_hash):
            errors.append(
                f"line {line_no}: entry_sha256 tampered "
                f"(expected {expected_entry_hash[:12]}..., got {got_entry_hash[:12]}...)"
            )

        if key_bytes is not None:
            got_mac = data.get("hmac_sha256")
            if not isinstance(got_mac, str) or not _HEX64_RE.fullmatch(got_mac):
                errors.append(f"line {line_no}: missing or malformed hmac_sha256")
            else:
                expected_mac = _compute_entry_hmac(key_bytes, got_entry_hash)
                if not hmac.compare_digest(got_mac, expected_mac):
                    errors.append(f"line {line_no}: hmac_sha256 verification failed")

        prev_hash = got_entry_hash
        head_sha256 = got_entry_hash

    return ChainVerificationResult(
        ok=len(errors) == 0,
        entries_checked=count,
        first_seq=first_seq,
        last_seq=last_seq,
        head_sha256=head_sha256,
        errors=tuple(errors),
    )

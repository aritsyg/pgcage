"""Declarative specification (`pgcage.toml`), validation, canonical hashing, and MCP descriptor builder (v0.5.0).

Closed grammar only (GD-01 / GD-02):
- Parsed with stdlib `tomllib` (zero new runtime dependencies).
- Unknown keys are hard errors; `$` is forbidden in every string field (Opus F10 dollar-tag hygiene).
- Quantity args are JSON integers bounded within IEEE-754 safe integer range `±(2^53 - 1)` (Opus D3).
- Identifier/key components are canonical decimal strings / UUIDs / bounded deterministic text,
  length-framed into `1|<tag>:<bytelen>:<bytes>|...` (Sol GD-03 / Opus Fork 6b).
- Built-in presets (`orders_refunds`, `saas_support`, `external_actions`) compile through the exact
  same pipeline as user specs.
"""
from __future__ import annotations

import hashlib
import importlib.resources
import json
import re
import tomllib
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SPEC_VERSION = 1
WIRE_VERSION = 1
SINGLE_TENANT_SENTINEL = "_"
MAX_SAFE_INT = (1 << 53) - 1  # 9_007_199_254_740_991 (IEEE-754 exact integer bound, Opus D3)
MIN_SAFE_INT = -MAX_SAFE_INT
MAX_SUBJECT_KEY_BYTES = 1100  # 4 x 256-byte text components + v1 framing = 1053 (W8 Sol A-5)
MAX_NAMEDATALEN = 63

LOGICAL_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
UNIT_RE = re.compile(r"^[a-z][a-z0-9_]{0,15}$")
ENUM_VAL_RE = re.compile(r"^[!-~]{1,64}$")
# Physical identifiers (schemas, tables, columns, roles, enum labels) refuse C0/C1 controls, DEL, `$`, and the
# invisible or bidi format characters a reviewer cannot see (W14 CD-4); ZWNJ/ZWJ (U+200C/U+200D) stay legal: Persian,
# Indic and emoji names need them.
PHYS_IDENT_BAD_RE = re.compile(r"[\x00-\x1f\x7f-\x9f$\u061c\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]")

ALLOWED_TENANCY = frozenset({"column", "single"})
ALLOWED_TENANT_TYPES = frozenset({"text", "uuid", "bigint", "integer"})
ALLOWED_FAILOVER_POLICIES = frozenset({"fence_all", "allow_sync_switchover"})
DEFAULT_FAILOVER_POLICY = "fence_all"
ALLOWED_MASKS = frozenset({"plain", "email", "last4", "redact", "year"})
ALLOWED_POOL_KINDS = frozenset({"outbox", "hold"})
ALLOWED_WINDOWS: dict[str, int] = {"1h": 3600, "24h": 86400, "7d": 604800, "30d": 2592000}
ALLOWED_TTL_UNITS: dict[str, int] = {"s": 1, "m": 60, "h": 3600}
ALLOWED_VALIDITY_UNITS: dict[str, int] = {"s": 1, "m": 60, "h": 3600, "d": 86400}
ALLOWED_ROLE_LIMIT_LANES = frozenset({
    "exec", "approver", "worker", "agent_issuer", "approver_issuer", "admin", "auditor",
})
ALLOWED_ARG_TYPES = frozenset({"int", "text", "enum", "bool", "uuid", "format"})
ALLOWED_FORMATS = frozenset({"slug", "e164", "ascii_token"})
# Byte-for-byte aligned with the compiled `pgcage._arg_fmt` regexes (W2): a value the Python side
# accepts (spec defaults, client-side canonical args) is exactly a value the database accepts.
FORMAT_REGEXES: dict[str, re.Pattern[str]] = {
    "slug": re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$"),
    "e164": re.compile(r"^\+[1-9][0-9]{6,14}$"),
    "ascii_token": re.compile(r"^[A-Za-z0-9._-]{1,128}$"),
}
FORMAT_MIN_LEN = {"e164": 8}
ALLOWED_PRED_OPS = frozenset({"eq", "ne", "lt", "lte", "gt", "gte", "in", "not_in", "is_null", "not_null"})
ALLOWED_APPROVAL_MODES = frozenset({"auto", "human", "threshold"})
RESERVED_LIST_WIRE_KEYS = frozenset({"limit", "after"})
ALLOWED_KEY_TYPES = frozenset({"smallint", "integer", "bigint", "uuid", "text", "character varying"})
KEY_TYPE_TAG: dict[str, str] = {
    "smallint": "i2",
    "integer": "i4",
    "bigint": "i8",
    "uuid": "u",
    "text": "t",
    "character varying": "t",
}
ALLOWED_BALANCE_COL_TYPES = frozenset({"smallint", "integer", "bigint", "numeric"})
ALLOWED_BOUND_COL_TYPES = frozenset({
    "smallint", "integer", "bigint", "numeric", "text", "character varying",
    "boolean", "uuid", "date", "timestamp without time zone", "timestamp with time zone",
})
ALLOWED_PHANTOM_TOPOLOGIES = frozenset({"self_hosted", "cloud"})
ALLOWED_PHANTOM_OPS = frozenset({"insert", "update", "delete"})
ALLOWED_PHANTOM_SIDE_EFFECT_MODES = frozenset({"warn", "fail"})
ALLOWED_PHANTOM_SEQUENCES = frozenset({"reject", "allow_gaps"})
PHANTOM_RESERVED_POOL = "phantom"
PHANTOM_VERB_APPLY = "phantom_apply"
PHANTOM_VERB_UNDO = "phantom_undo"
PHANTOM_SYNTHETIC_VERBS = frozenset({PHANTOM_VERB_APPLY, PHANTOM_VERB_UNDO})
PHANTOM_MAX_ROWS_HARD = 100_000
PHANTOM_MAX_DIFF_BYTES_HARD = 64 * 1024 * 1024
PHANTOM_MAX_ROW_BYTES_HARD = 1024 * 1024
PRESET_NAMES = ("orders_refunds", "saas_support", "external_actions")


class SpecError(ValueError):
    """Raised when `pgcage.toml` violates the closed grammar or safety invariants."""


def _reject_unknown_keys(d: dict[str, Any], allowed: set[str] | frozenset[str], path: str) -> None:
    extra = sorted(set(d.keys()) - set(allowed))
    if extra:
        raise SpecError(f"{path}: unknown key(s): {', '.join(extra)}")


def _check_no_dollar(val: str, path: str) -> str:
    if "$" in val:
        raise SpecError(f"{path}: '$' is forbidden in spec strings (dollar-quote hygiene, F10)")
    if "\x00" in val or any(ord(c) < 32 and c not in ("\n", "\t") for c in val) or "\x7f" in val:
        raise SpecError(f"{path}: control characters are forbidden")
    return val


def _check_logical_key(val: Any, path: str) -> str:
    if not isinstance(val, str) or not LOGICAL_KEY_RE.fullmatch(val):
        raise SpecError(f"{path}: must match ^[a-z][a-z0-9_]{{0,39}}$ (got {val!r})")
    return val


# What `pgcage._arg_text` refuses at runtime (C1, U+061C, bidi/format, tag characters), so an omitted argument's default
# is always a value a caller could also send explicitly (W9R6-A-Sol #4); plus every C0 control and '$' (literal hygiene).
_TEXT_DEFAULT_FORBIDDEN = frozenset(map(chr, (
    *range(0x00, 0x20), 0x7F, *range(0x80, 0xA0), 0x061C, *range(0x200B, 0x2010), *range(0x202A, 0x202F), 0x2060,
    *range(0x2066, 0x206A), 0xFEFF, *range(0xE0000, 0xE0080), ord("$"),
)))


def _check_phys_ident(val: Any, path: str) -> str:
    if not isinstance(val, str) or not val or len(val.encode("utf-8")) > MAX_NAMEDATALEN:
        raise SpecError(f"{path}: identifier must be 1..63 UTF-8 bytes (got {val!r})")
    if PHYS_IDENT_BAD_RE.search(val):
        raise SpecError(f"{path}: identifier contains a forbidden control character, invisible/bidi character or '$': {val!r}")
    return val


def _check_int(val: Any, path: str, *, lo: int, hi: int) -> int:
    if not isinstance(val, int) or isinstance(val, bool) or not (lo <= val <= hi):
        raise SpecError(f"{path}: must be integer in [{lo}, {hi}] (got {val!r})")
    return val


def _parse_duration(val: Any, path: str, *, lo: int = 1, hi: int = 86400) -> int:
    if isinstance(val, int) and not isinstance(val, bool):
        return _check_int(val, path, lo=lo, hi=hi)
    if not isinstance(val, str) or len(val) < 2:
        raise SpecError(f"{path}: expected duration like '15m', '4h', '900s' (got {val!r})")
    _check_no_dollar(val, path)
    unit = val[-1]
    if unit not in ALLOWED_TTL_UNITS or not val[:-1].isdigit():
        raise SpecError(f"{path}: unsupported duration {val!r}")
    secs = int(val[:-1]) * ALLOWED_TTL_UNITS[unit]
    if not (lo <= secs <= hi):
        raise SpecError(f"{path}: duration {val!r} ({secs}s) outside [{lo}, {hi}]")
    return secs


def encode_subject_key(components: list[tuple[str, str]]) -> str:
    """Encode 1..4 typed key components into unambiguous length-framed v1 text:
    `1|<tag>:<bytelen>:<canonical_utf8>|...` (Sol GD-03 / Opus Fork 6b).
    """
    if not (1 <= len(components) <= 4):
        raise ValueError("subject key requires 1..4 components")
    parts = ["1"]
    for pg_type, canonical_val in components:
        tag = KEY_TYPE_TAG.get(pg_type, pg_type)
        if tag not in ("i2", "i4", "i8", "u", "t"):
            raise ValueError(f"unsupported key component tag: {pg_type!r}")
        raw = canonical_val.encode("utf-8")
        if len(raw) > (cap := 256 if tag == "t" else 999):  # W11 AB-10: what decode_subject_key and the SQL accept
            raise ValueError(f"subject key component exceeds {cap} bytes")
        parts.append(f"{tag}:{len(raw)}:{canonical_val}")
    out = "|".join(parts)
    if len(out.encode("utf-8")) > MAX_SUBJECT_KEY_BYTES:
        raise ValueError(f"encoded subject key exceeds {MAX_SUBJECT_KEY_BYTES} bytes")
    return out


_SUBJECT_LEN_RE = re.compile(rb"0|[1-9][0-9]{0,2}")


def decode_subject_key(framed: str) -> list[tuple[str, str]]:
    """Strictly parse a v1 length-framed subject key `1|<tag>:<bytelen>:<utf8_bytes>|...`.

    Handles arbitrary `|` or `:` inside `t` values because framing uses exact UTF-8 byte lengths.
    """
    if not isinstance(framed, str) or not framed.startswith("1|"):
        raise ValueError(f"invalid subject_key framing: {framed!r}")
    raw = framed.encode("utf-8")
    if len(raw) > MAX_SUBJECT_KEY_BYTES:
        raise ValueError(f"subject_key exceeds {MAX_SUBJECT_KEY_BYTES} bytes")
    pos = 2  # after b"1|"
    out: list[tuple[str, str]] = []
    valid_tags = frozenset({"i2", "i4", "i8", "u", "t"})
    while pos < len(raw):
        c1 = raw.find(b":", pos)
        if c1 == -1:
            raise ValueError(f"malformed subject_key tag at byte {pos}")
        tag = raw[pos:c1].decode("ascii", errors="strict")
        if tag not in valid_tags:
            raise ValueError(f"unknown subject_key tag {tag!r}")
        c2 = raw.find(b":", c1 + 1)
        if c2 == -1:
            raise ValueError(f"malformed subject_key length at byte {c1 + 1}")
        len_bytes = raw[c1 + 1 : c2]
        # W4 (Neon D-18): canonical decimal only (no leading zeros, <= 3 digits), byte-identical to the SQL decoder.
        if not _SUBJECT_LEN_RE.fullmatch(len_bytes):
            raise ValueError(f"non-canonical subject_key length at byte {c1 + 1}")
        nbytes = int(len_bytes)
        val_start = c2 + 1
        val_end = val_start + nbytes
        if val_end > len(raw):
            raise ValueError(f"truncated subject_key component at byte {val_start}")
        val_str = raw[val_start:val_end].decode("utf-8", errors="strict")
        out.append((tag, val_str))
        if val_end == len(raw):
            break
        if raw[val_end : val_end + 1] != b"|":
            raise ValueError(f"expected '|' separator at byte {val_end}")
        pos = val_end + 1
        if pos == len(raw):
            raise ValueError("trailing '|' in subject_key")
    if not (1 <= len(out) <= 4):
        raise ValueError(f"subject_key must contain 1..4 components (got {len(out)})")
    return out


@dataclass(frozen=True)
class PredicateSpec:
    column: str
    op: str
    value: Any = None
    values: tuple[Any, ...] = ()

    def to_canonical(self) -> dict[str, Any]:
        d: dict[str, Any] = {"column": self.column, "op": self.op}
        if self.op in ("in", "not_in"):
            d["values"] = list(self.values)
        elif self.op not in ("is_null", "not_null"):
            d["value"] = self.value
        return d


@dataclass(frozen=True)
class ReaderSpec:
    name: str
    table_key: str
    mode: str  # "get" | "list"
    max_limit: int = 50
    filters: tuple[str, ...] = ()
    where: tuple[PredicateSpec, ...] = ()
    description: str = ""

    @property
    def scope(self) -> str:
        return f"read:{self.name}"

    def to_canonical(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "table_key": self.table_key,
            "mode": self.mode,
            "max_limit": self.max_limit,
            "filters": list(self.filters),
            "where": [w.to_canonical() for w in self.where],
            "description": self.description,
        }


# The tuple order is shared by the foreign keys and the WAL oracle.
JOURNAL_EVIDENCE = {
    "action_uid": "uuid",
    "tenant_id": "text",
    "subject_key": "text",
    "amount": "bigint",
    "claim_generation": "integer",
    "provider_ref": "text",
}
_JOURNAL_COLUMN_FIELDS = (
    "action_uid_col", "tenant_col", "subject_key_col",
    "amount_col", "claim_generation_col", "provider_ref_col",
)


@dataclass(frozen=True)
class JournalSpec:
    schema: str
    table: str
    owner: str
    action_uid_col: str = "action_uid"
    tenant_col: str = "tenant_id"
    subject_key_col: str = "subject_key"
    amount_col: str = "amount"
    claim_generation_col: str = "claim_generation"
    provider_ref_col: str = "provider_ref"

    @property
    def columns(self) -> tuple[str, ...]:
        return tuple(getattr(self, name) for name in _JOURNAL_COLUMN_FIELDS)

    def to_canonical(self) -> dict[str, str]:
        return {name: getattr(self, name) for name in ("schema", "table", "owner", *_JOURNAL_COLUMN_FIELDS)}


def _parse_journal(raw: Any, path: str) -> JournalSpec:
    if not isinstance(raw, dict):
        raise SpecError(f"{path}: must be a table")
    names = ("schema", "table", "owner")
    _reject_unknown_keys(raw, {*names, *_JOURNAL_COLUMN_FIELDS}, path)
    values = {name: _check_phys_ident(raw.get(name), f"{path}.{name}") for name in names}
    for name, default in zip(_JOURNAL_COLUMN_FIELDS, JOURNAL_EVIDENCE, strict=True):
        values[name] = _check_phys_ident(raw.get(name, default), f"{path}.{name}")
    journal = JournalSpec(**values)
    if journal.schema in ("pg_catalog", "information_schema", "pgcage", "pgcage_api", "agent_api"):
        raise SpecError(f"{path}.schema: reserved schema {journal.schema!r}")
    if len(set(journal.columns)) != len(journal.columns):
        raise SpecError(f"{path}: evidence columns must be distinct")
    return journal


@dataclass(frozen=True)
class TableSpec:
    key: str
    schema: str
    table: str
    owner: str
    tenant_column: str | None  # None iff single-tenant OR global read-only (tenant=false)
    global_read_only: bool
    key_columns: tuple[str, ...]  # 1..4 PK columns in native order
    columns: dict[str, str]  # physical col name -> mask ("plain"|"email"|"last4"|"redact"|"year")
    readers: dict[str, ReaderSpec]
    reader_role_override: str | None = None
    journal: JournalSpec | None = None

    @property
    def rel_key(self) -> str:
        return f"{self.schema}.{self.table}"

    @property
    def requester_key_columns(self) -> tuple[str, ...]:
        if self.tenant_column:
            return tuple(c for c in self.key_columns if c != self.tenant_column)
        return self.key_columns

    def reader_role(self, role_prefix: str) -> str:
        return self.reader_role_override or f"{role_prefix}_r_{self.key}"

    def to_canonical(self) -> dict[str, Any]:
        out = {
            "key": self.key,
            "schema": self.schema,
            "table": self.table,
            "owner": self.owner,
            "tenant_column": self.tenant_column,
            "global_read_only": self.global_read_only,
            "key_columns": list(self.key_columns),
            "columns": dict(sorted(self.columns.items())),
            "readers": {k: v.to_canonical() for k, v in sorted(self.readers.items())},
            "reader_role_override": self.reader_role_override,
        }
        if self.journal is not None:
            out["journal"] = self.journal.to_canonical()
        return out



@dataclass(frozen=True)
class PoolSpec:
    name: str
    kind: str  # "outbox" | "hold"
    unit: str  # "count" | "cents" | custom ASCII label
    window_seconds: int | None  # None for hold pools
    cap_units: int
    cap_count: int
    # Optional ceiling on per-tenant overrides (`set_tenant_limits_v1`). None = unbounded by spec.
    override_max: int | None = None
    synthetic: bool = False

    def to_canonical(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "name": self.name,
            "kind": self.kind,
            "unit": self.unit,
            "window_seconds": self.window_seconds,
            "cap_units": self.cap_units,
            "cap_count": self.cap_count,
        }
        if self.override_max is not None:  # omitted when unset: canonical form and spec_sha256 stay unchanged
            d["override_max"] = self.override_max
        return d


@dataclass(frozen=True)
class ArgSpec:
    name: str
    type: str  # "int" | "text" | "enum" | "bool" | "uuid" | "format"
    min_val: int | None = None
    max_val: int | None = None
    max_len: int | None = None
    values: tuple[str, ...] = ()
    fmt: str | None = None
    default: Any = None
    has_default: bool = False

    def to_canonical(self) -> dict[str, Any]:
        d: dict[str, Any] = {"name": self.name, "type": self.type}
        if self.min_val is not None:
            d["min"] = self.min_val
        if self.max_val is not None:
            d["max"] = self.max_val
        if self.max_len is not None:
            d["max_len"] = self.max_len
        if self.values:
            d["values"] = list(self.values)
        if self.fmt is not None:
            d["format"] = self.fmt
        if self.has_default:
            d["default"] = self.default
        return d


@dataclass(frozen=True)
class BalanceSpec:
    mode: str  # "ceiling" | "floor"
    used_or_balance_col: str
    limit_col: str | None = None
    min_after: int = 0

    def balance_id(self, table_key: str) -> str:
        # Key solely by consumed column (Opus B3 / D2): two ceilings on the same `used` column
        # with different `limit` columns MUST share ONE balance reservation bucket.
        return f"{table_key}:{self.used_or_balance_col}"

    def to_canonical(self) -> dict[str, Any]:
        if self.mode == "ceiling":
            return {"mode": "ceiling", "used": self.used_or_balance_col, "limit": self.limit_col}
        return {"mode": "floor", "balance": self.used_or_balance_col, "min_after": self.min_after}


@dataclass(frozen=True)
class ProjectionSpec:
    schema: str
    table: str
    uid_column: str
    subject_column: str
    amount_column: str
    ref_column: str

    @property
    def rel_key(self) -> str:
        return f"{self.schema}.{self.table}"

    def to_canonical(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "table": self.table,
            "uid_column": self.uid_column,
            "subject_column": self.subject_column,
            "amount_column": self.amount_column,
            "ref_column": self.ref_column,
        }


@dataclass(frozen=True)
class VerbSpec:
    name: str
    kind: str  # "outbox" | "hold"
    pool: str
    table_key: str | None
    subject_arg: str | None  # for tableless verbs with explicit subject arg
    amount_arg: str | None  # for unit pools
    args: dict[str, ArgSpec]
    require: tuple[PredicateSpec, ...]
    balance: BalanceSpec | None
    blocked_by: tuple[str, ...]
    approval_mode: str  # "auto" | "human" | "threshold"
    auto_max: int
    max_single: int
    ttl_seconds: int
    max_attempts: int
    requires_projection: bool
    projection: ProjectionSpec | None
    description: str = ""
    synthetic: bool = False

    @property
    def subject_mode(self) -> str:
        if self.table_key is not None:
            return "table_key"
        if self.subject_arg is not None:
            return "arg"
        return "none"

    @property
    def balance_id(self) -> str | None:
        if self.balance is None or self.table_key is None:
            return None
        return self.balance.balance_id(self.table_key)

    @property
    def agent_scope(self) -> str:
        return f"verb:{self.name}"

    @property
    def approve_scope(self) -> str:
        return f"release:{self.name}" if self.kind == "hold" else f"approve:{self.name}"

    @property
    def approve_all_scope(self) -> str | None:
        return None if self.kind == "hold" else f"approve_all:{self.name}"

    @property
    def reconcile_scope(self) -> str | None:
        return None if self.kind == "hold" else f"reconcile:{self.name}"

    def to_canonical(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "pool": self.pool,
            "table_key": self.table_key,
            "subject_mode": self.subject_mode,
            "subject_arg": self.subject_arg,
            "amount_arg": self.amount_arg,
            "args": {k: v.to_canonical() for k, v in sorted(self.args.items())},
            "require": [r.to_canonical() for r in self.require],
            "balance": self.balance.to_canonical() if self.balance else None,
            "balance_id": self.balance_id,
            "blocked_by": sorted(self.blocked_by),
            "approval_mode": self.approval_mode,
            "auto_max": self.auto_max,
            "max_single": self.max_single,
            "ttl_seconds": self.ttl_seconds,
            "max_attempts": self.max_attempts,
            "requires_projection": self.requires_projection,
            "projection": self.projection.to_canonical() if self.projection else None,
            "description": self.description,
        }


def _parse_validity_duration(val: Any, path: str, *, lo: int = 3600, hi: int = 365 * 86400) -> int:
    if isinstance(val, int) and not isinstance(val, bool):
        return _check_int(val, path, lo=lo, hi=hi)
    if not isinstance(val, str) or len(val) < 2:
        raise SpecError(f"{path}: expected duration like '24h', '90d', '86400s' (got {val!r})")
    _check_no_dollar(val, path)
    unit = val[-1]
    if unit not in ALLOWED_VALIDITY_UNITS or not val[:-1].isdigit():
        raise SpecError(f"{path}: unsupported duration {val!r}")
    secs = int(val[:-1]) * ALLOWED_VALIDITY_UNITS[unit]
    if not (lo <= secs <= hi):
        raise SpecError(f"{path}: duration {val!r} ({secs}s) outside [{lo}, {hi}]")
    return secs


@dataclass(frozen=True)
class RoleLimitsSpec:
    """Optional security-strict role limit bounds (`[roles.limits]`) allowing safe Vault rotation & scaling."""

    max_password_validity_seconds: int | None = None
    connlimit_bounds: dict[str, tuple[int, int]] = field(default_factory=dict)  # lane -> (min, max)

    def to_canonical(self) -> dict[str, Any]:
        d: dict[str, Any] = {}
        if self.max_password_validity_seconds is not None:
            d["max_password_validity_seconds"] = self.max_password_validity_seconds
        if self.connlimit_bounds:
            d["connlimit"] = {k: [lo, hi] for k, (lo, hi) in sorted(self.connlimit_bounds.items())}
        return d


@dataclass(frozen=True)
class ProjectorSpec:
    role: str
    bindings: tuple[str, ...]

    def to_canonical(self) -> dict[str, Any]:
        return {"role": self.role, "bindings": sorted(self.bindings)}


DELEGATION_HARD_MAX_DEPTH = 8
DELEGATION_DEFAULT_MAX_CHILDREN = 64
DELEGATION_DEFAULT_MAX_GRANTS_PER_ROOT = 1024


@dataclass(frozen=True)
class DelegationSpec:
    """Optional `[delegation]` section: hierarchical attenuated delegation trees (`delegate_v1`).

    Strictly opt-in. When omitted or `enabled = false`, the canonical spec (and therefore
    `spec_sha256`, compiled SQL, routine digests, and `compiled_sha256`) is byte-identical to a
    spec without the section.
    """

    enabled: bool = False
    max_depth: int = DELEGATION_HARD_MAX_DEPTH
    max_children_per_grant: int = DELEGATION_DEFAULT_MAX_CHILDREN
    # W7 (Fable F1): bounds the whole tree under a root (root included), so its revocation stays one fast statement.
    max_grants_per_root: int = DELEGATION_DEFAULT_MAX_GRANTS_PER_ROOT

    def to_canonical(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "enabled": self.enabled,
            "max_depth": self.max_depth,
            "max_children_per_grant": self.max_children_per_grant,
        }
        if self.max_grants_per_root != DELEGATION_DEFAULT_MAX_GRANTS_PER_ROOT:
            out["max_grants_per_root"] = self.max_grants_per_root  # default omitted: existing spec digests unchanged
        return out


def _parse_delegation(raw: Any, path: str) -> DelegationSpec | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise SpecError(f"{path} must be a table")
    _reject_unknown_keys(raw, {"enabled", "max_depth", "max_children_per_grant", "max_grants_per_root"}, path)
    enabled = raw.get("enabled", False)
    if not isinstance(enabled, bool):
        raise SpecError(f"{path}.enabled: must be boolean")
    max_depth = _check_int(raw.get("max_depth", DELEGATION_HARD_MAX_DEPTH), f"{path}.max_depth",
                           lo=1, hi=DELEGATION_HARD_MAX_DEPTH)
    max_children = _check_int(raw.get("max_children_per_grant", DELEGATION_DEFAULT_MAX_CHILDREN),
                              f"{path}.max_children_per_grant", lo=1, hi=1024)
    max_root = _check_int(raw.get("max_grants_per_root", DELEGATION_DEFAULT_MAX_GRANTS_PER_ROOT),
                          f"{path}.max_grants_per_root", lo=1, hi=65536)
    if not enabled:
        # Disabled delegation is canonically identical to an omitted section (byte-identical compile).
        return None
    return DelegationSpec(enabled=True, max_depth=max_depth, max_children_per_grant=max_children,
                          max_grants_per_root=max_root)


@dataclass(frozen=True)
class PhantomTableSpec:
    """One protected table enrolled in `[phantom.tables.<key>]`."""

    key: str
    schema: str
    table: str
    owner: str
    key_columns: tuple[str, ...]
    tenant_column: str | None
    allow_ops: tuple[str, ...] = ("delete", "insert", "update")
    allow_pk_update: bool = False
    allow_partitioned: bool = False
    allow_triggers: tuple[str, ...] = ()
    volatile: tuple[str, ...] = ()
    writable: tuple[str, ...] | None = None
    masks: dict[str, str] = field(default_factory=dict)

    @property
    def rel_key(self) -> str:
        return f"{self.schema}.{self.table}"

    @property
    def allow_insert(self) -> bool:
        return "insert" in self.allow_ops

    @property
    def allow_update(self) -> bool:
        return "update" in self.allow_ops

    @property
    def allow_delete(self) -> bool:
        return "delete" in self.allow_ops

    def replay_role(self, prefix: str) -> str:
        return f"{prefix}_ph_{self.key}"

    def to_canonical(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": self.schema,
            "table": self.table,
            "owner": self.owner,
            "pk": list(self.key_columns),
            "tenant_column": self.tenant_column,
            "allow_ops": sorted(self.allow_ops),
            "allow_pk_update": self.allow_pk_update,
            "allow_partitioned": self.allow_partitioned,
            "allow_triggers": sorted(self.allow_triggers),
            "volatile": sorted(self.volatile),
            "masks": dict(sorted(self.masks.items())),
        }
        if self.writable is not None:
            out["writable"] = list(self.writable)
        return out


@dataclass(frozen=True)
class PhantomLoginSpec:
    """One enrolled phantom login role (`<prefix>_phantom_<key>` or explicit login name)."""

    key: str
    actor: str
    tenants: tuple[str, ...]
    on_behalf_of: str | None = None
    tables: tuple[str, ...] = ()

    def role_name(self, prefix: str) -> str:
        return f"{prefix}_phantom_{self.key}"

    def to_canonical(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "actor": self.actor,
            "tenants": list(self.tenants),
            "tables": list(self.tables),
        }
        if self.on_behalf_of is not None:
            out["on_behalf_of"] = self.on_behalf_of
        return out


@dataclass(frozen=True)
class PhantomSessionSpec:
    statement_timeout_ms: int = 15_000
    lock_timeout_ms: int = 2_000
    idle_in_transaction_ms: int = 30_000
    transaction_timeout_ms: int = 120_000
    connection_limit: int = 8
    reaper: bool = False

    def to_canonical(self) -> dict[str, Any]:
        return {
            "statement_timeout_ms": self.statement_timeout_ms,
            "lock_timeout_ms": self.lock_timeout_ms,
            "idle_in_transaction_ms": self.idle_in_transaction_ms,
            "transaction_timeout_ms": self.transaction_timeout_ms,
            "connection_limit": self.connection_limit,
            "reaper": self.reaper,
        }


@dataclass(frozen=True)
class PhantomSideEffectsSpec:
    temp_tables: str = "fail"
    large_objects: str = "fail"
    advisory_locks: str = "fail"
    logical_messages: str = "fail"
    sequences: str = "allow_gaps"
    prepared_transactions: str = "fail"

    def to_canonical(self) -> dict[str, Any]:
        return {
            "temp_tables": self.temp_tables,
            "large_objects": self.large_objects,
            "advisory_locks": self.advisory_locks,
            "logical_messages": self.logical_messages,
            "sequences": self.sequences,
            "prepared_transactions": self.prepared_transactions,
        }


@dataclass(frozen=True)
class PhantomPoolSpec:
    window_seconds: int = 86400
    cap_rows: int = 5000
    cap_proposals: int = 100
    override_max: int | None = None

    def to_canonical(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "window_seconds": self.window_seconds,
            "cap_rows": self.cap_rows,
            "cap_proposals": self.cap_proposals,
        }
        if self.override_max is not None:
            out["override_max"] = self.override_max
        return out


@dataclass(frozen=True)
class PhantomSpec:
    """Optional `[phantom]` section: UNCOMMITTABLE Mode B (uncommittable draft + drift-pinned apply + atomic undo)."""

    enabled: bool = False
    topology: str = "self_hosted"
    max_rows: int = 1000
    max_capture_rows: int = 4000
    max_diff_bytes: int = 4 * 1024 * 1024
    max_row_bytes: int = 65_536
    draft_ttl_seconds: int = 900
    approval_ttl_seconds: int = 3600
    max_attempts: int = 3
    pool: PhantomPoolSpec = field(default_factory=PhantomPoolSpec)
    session: PhantomSessionSpec = field(default_factory=PhantomSessionSpec)
    side_effects: PhantomSideEffectsSpec = field(default_factory=PhantomSideEffectsSpec)
    tables: dict[str, PhantomTableSpec] = field(default_factory=dict)
    logins: dict[str, PhantomLoginSpec] = field(default_factory=dict)

    def to_canonical(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "topology": self.topology,
            "max_rows": self.max_rows,
            "max_capture_rows": self.max_capture_rows,
            "max_diff_bytes": self.max_diff_bytes,
            "max_row_bytes": self.max_row_bytes,
            "draft_ttl_seconds": self.draft_ttl_seconds,
            "approval_ttl_seconds": self.approval_ttl_seconds,
            "max_attempts": self.max_attempts,
            "pool": self.pool.to_canonical(),
            "session": self.session.to_canonical(),
            "side_effects": self.side_effects.to_canonical(),
            "tables": {k: v.to_canonical() for k, v in sorted(self.tables.items())},
            "logins": {k: v.to_canonical() for k, v in sorted(self.logins.items())},
        }


def _normalize_phantom_tenant(raw: str, tenant_type: str, path: str) -> str:
    """Validate and canonicalize a phantom tenant ID to match `pgcage._norm_tenant(text)`."""
    if tenant_type == "uuid":
        try:
            return str(uuid.UUID(raw))
        except ValueError as exc:
            raise SpecError(f"{path}: invalid uuid tenant {raw!r}") from exc
    if tenant_type == "bigint":
        if not re.fullmatch(r"-?[0-9]+", raw):
            raise SpecError(f"{path}: invalid bigint tenant {raw!r}")
        v = int(raw)
        if v < -(1 << 63) or v > (1 << 63) - 1:
            raise SpecError(f"{path}: bigint tenant out of int8 range: {raw!r}")
        return str(v)
    if tenant_type == "integer":
        if not re.fullmatch(r"-?[0-9]+", raw):
            raise SpecError(f"{path}: invalid integer tenant {raw!r}")
        v = int(raw)
        if v < -(1 << 31) or v > (1 << 31) - 1:
            raise SpecError(f"{path}: integer tenant out of int4 range: {raw!r}")
        return str(v)
    if raw == SINGLE_TENANT_SENTINEL or any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise SpecError(f"{path}: invalid text tenant {raw!r} (reserved sentinel or control char)")
    return raw


def _parse_phantom(
    raw: Any,
    path: str,
    *,
    role_prefix: str,
    tenancy: str,
    tenant_type: str,
    require_obo: bool,
    bound_tables: dict[str, TableSpec],
    seen_role_names: set[str],
) -> PhantomSpec | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise SpecError(f"{path} must be a table")
    _reject_unknown_keys(
        raw,
        {
            "enabled", "topology", "max_rows", "max_capture_rows", "max_diff_bytes", "max_row_bytes",
            "draft_ttl", "draft_ttl_seconds", "approval_ttl", "approval_ttl_seconds", "max_attempts",
            "pool", "session", "side_effects", "tables", "logins",
        },
        path,
    )
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        raise SpecError(f"{path}.enabled: must be boolean")
    if not enabled:
        return None

    topology = raw.get("topology", "self_hosted")
    if not isinstance(topology, str) or topology not in ALLOWED_PHANTOM_TOPOLOGIES:
        raise SpecError(f"{path}.topology: must be one of {sorted(ALLOWED_PHANTOM_TOPOLOGIES)}")

    max_rows = _check_int(raw.get("max_rows", 1000), f"{path}.max_rows", lo=1, hi=PHANTOM_MAX_ROWS_HARD)
    max_capture_rows = _check_int(
        raw.get("max_capture_rows", min(max_rows * 4, PHANTOM_MAX_ROWS_HARD * 4)),
        f"{path}.max_capture_rows", lo=max_rows, hi=PHANTOM_MAX_ROWS_HARD * 4,
    )
    max_diff_bytes = _check_int(
        raw.get("max_diff_bytes", 4 * 1024 * 1024),
        f"{path}.max_diff_bytes", lo=4096, hi=PHANTOM_MAX_DIFF_BYTES_HARD,
    )
    max_row_bytes = _check_int(
        raw.get("max_row_bytes", min(65_536, max_diff_bytes)),
        f"{path}.max_row_bytes", lo=256, hi=min(PHANTOM_MAX_ROW_BYTES_HARD, max_diff_bytes),
    )
    draft_ttl = (
        _check_int(raw["draft_ttl_seconds"], f"{path}.draft_ttl_seconds", lo=60, hi=86400)
        if "draft_ttl_seconds" in raw
        else _parse_duration(raw.get("draft_ttl", "15m"), f"{path}.draft_ttl", lo=60, hi=86400)
    )
    approval_ttl = (
        _check_int(raw["approval_ttl_seconds"], f"{path}.approval_ttl_seconds", lo=60, hi=86400)
        if "approval_ttl_seconds" in raw
        else _parse_duration(raw.get("approval_ttl", "1h"), f"{path}.approval_ttl", lo=60, hi=86400)
    )
    max_attempts = _check_int(raw.get("max_attempts", 3), f"{path}.max_attempts", lo=1, hi=20)

    # [phantom.pool]
    pool_raw = _opt_table(raw, "pool", f"{path}.pool")
    _reject_unknown_keys(pool_raw, {"window", "window_seconds", "cap_rows", "cap_proposals", "override_max"}, f"{path}.pool")
    if "window_seconds" in pool_raw:
        p_win = _check_int(pool_raw["window_seconds"], f"{path}.pool.window_seconds", lo=3600, hi=2592000)
        if p_win not in _WINDOWS_BY_SECONDS:
            raise SpecError(f"{path}.pool.window_seconds: must match one of {sorted(_WINDOWS_BY_SECONDS)}")
    else:
        win_s = pool_raw.get("window", "24h")
        if not isinstance(win_s, str) or win_s not in ALLOWED_WINDOWS:
            raise SpecError(f"{path}.pool.window: must be one of {sorted(ALLOWED_WINDOWS)}")
        p_win = ALLOWED_WINDOWS[win_s]
    cap_rows = _check_int(pool_raw.get("cap_rows", max(5000, max_rows)), f"{path}.pool.cap_rows", lo=1, hi=MAX_SAFE_INT)
    cap_props = _check_int(pool_raw.get("cap_proposals", 100), f"{path}.pool.cap_proposals", lo=1, hi=1_000_000)
    ov_max = None
    if "override_max" in pool_raw and pool_raw["override_max"] is not None:
        ov_max = _check_int(pool_raw["override_max"], f"{path}.pool.override_max", lo=max(cap_rows, cap_props), hi=MAX_SAFE_INT)
    ph_pool = PhantomPoolSpec(window_seconds=p_win, cap_rows=cap_rows, cap_proposals=cap_props, override_max=ov_max)

    # [phantom.session]
    sess_raw = _opt_table(raw, "session", f"{path}.session")
    _reject_unknown_keys(
        sess_raw,
        {
            "statement_timeout_ms", "lock_timeout_ms", "idle_in_transaction_ms",
            "transaction_timeout_ms", "connection_limit", "reaper",
        },
        f"{path}.session",
    )
    reaper = sess_raw.get("reaper", False)
    if not isinstance(reaper, bool):
        raise SpecError(f"{path}.session.reaper: must be boolean")
    ph_session = PhantomSessionSpec(
        statement_timeout_ms=_check_int(sess_raw.get("statement_timeout_ms", 15_000), f"{path}.session.statement_timeout_ms", lo=500, hi=60_000),
        lock_timeout_ms=_check_int(sess_raw.get("lock_timeout_ms", 2_000), f"{path}.session.lock_timeout_ms", lo=100, hi=10_000),
        idle_in_transaction_ms=_check_int(sess_raw.get("idle_in_transaction_ms", 30_000), f"{path}.session.idle_in_transaction_ms", lo=1_000, hi=300_000),
        transaction_timeout_ms=_check_int(sess_raw.get("transaction_timeout_ms", 120_000), f"{path}.session.transaction_timeout_ms", lo=5_000, hi=600_000),
        connection_limit=_check_int(sess_raw.get("connection_limit", 8), f"{path}.session.connection_limit", lo=1, hi=64),
        reaper=reaper,
    )

    # [phantom.side_effects]
    se_raw = _opt_table(raw, "side_effects", f"{path}.side_effects")
    _reject_unknown_keys(
        se_raw,
        {"temp_tables", "large_objects", "advisory_locks", "logical_messages", "sequences", "prepared_transactions"},
        f"{path}.side_effects",
    )
    default_se = "warn" if topology == "cloud" else "fail"
    se_vals: dict[str, str] = {}
    for k in ("temp_tables", "large_objects", "advisory_locks", "logical_messages", "prepared_transactions"):
        default_k = default_se
        v = se_raw.get(k, default_k)
        if not isinstance(v, str) or v not in ALLOWED_PHANTOM_SIDE_EFFECT_MODES:
            raise SpecError(f"{path}.side_effects.{k}: must be 'warn' or 'fail'")
        if topology == "cloud" and k in ("large_objects", "advisory_locks", "logical_messages") and v == "fail":
            raise SpecError(f"{path}.side_effects.{k}: cannot be 'fail' under topology = 'cloud'")
        if topology == "self_hosted" and k in ("temp_tables", "large_objects", "advisory_locks", "logical_messages") and v != "fail":
            raise SpecError(
                f"{path}.side_effects.{k}: must be 'fail' under topology = 'self_hosted' "
                f"(use topology = 'cloud' for warn-attested managed Postgres)"
            )
        se_vals[k] = v
    seq_mode = se_raw.get("sequences", "allow_gaps")
    if not isinstance(seq_mode, str) or seq_mode not in ALLOWED_PHANTOM_SEQUENCES:
        raise SpecError(f"{path}.side_effects.sequences: must be one of {sorted(ALLOWED_PHANTOM_SEQUENCES)}")
    ph_se = PhantomSideEffectsSpec(
        temp_tables=se_vals["temp_tables"],
        large_objects=se_vals["large_objects"],
        advisory_locks=se_vals["advisory_locks"],
        logical_messages=se_vals["logical_messages"],
        sequences=seq_mode,
        prepared_transactions=se_vals["prepared_transactions"],
    )

    # [phantom.tables.*]
    tables_raw = _opt_table(raw, "tables", f"{path}.tables")
    if not tables_raw or len(tables_raw) > 32:
        raise SpecError(f"{path}.tables: must declare between 1 and 32 protected tables")
    ph_tables: dict[str, PhantomTableSpec] = {}
    seen_rels: set[tuple[str, str]] = set()
    reserved_schemas = frozenset({"pg_catalog", "information_schema", "pgcage", "pgcage_api", "agent_api"})
    bound_by_rel = {(bt.schema, bt.table): bt for bt in bound_tables.values()}
    for tkey, td in sorted(tables_raw.items()):
        _check_logical_key(tkey, f"{path}.tables.{tkey}")
        if not isinstance(td, dict):
            raise SpecError(f"{path}.tables.{tkey} must be a table")
        _reject_unknown_keys(
            td,
            {
                "schema", "table", "owner", "pk", "tenant", "tenant_column", "allow_ops",
                "allow_pk_update", "allow_partitioned", "allow_triggers", "volatile", "writable", "masks",
            },
            f"{path}.tables.{tkey}",
        )
        schema = _check_phys_ident(td.get("schema"), f"{path}.tables.{tkey}.schema")
        if schema in reserved_schemas:
            raise SpecError(f"{path}.tables.{tkey}.schema: reserved schema {schema!r}")
        table = _check_phys_ident(td.get("table"), f"{path}.tables.{tkey}.table")
        if (schema, table) in seen_rels:
            raise SpecError(f"{path}.tables.{tkey}: duplicate relation {schema}.{table}")
        seen_rels.add((schema, table))
        owner = _check_phys_ident(td.get("owner"), f"{path}.tables.{tkey}.owner")
        if owner in seen_role_names:
            raise SpecError(f"{path}.tables.{tkey}.owner: cannot be a cage role ({owner!r})")
        pk_raw = td.get("pk")
        if isinstance(pk_raw, str):
            pk_list = [pk_raw]
        elif isinstance(pk_raw, list) and 1 <= len(pk_raw) <= 8:
            pk_list = pk_raw
        else:
            raise SpecError(f"{path}.tables.{tkey}.pk: must be a column name or list of 1..8 column names")
        pk_cols = tuple(_check_phys_ident(c, f"{path}.tables.{tkey}.pk[{i}]") for i, c in enumerate(pk_list))
        if len(set(pk_cols)) != len(pk_cols):
            raise SpecError(f"{path}.tables.{tkey}.pk: duplicate PK column")

        if "tenant" in td and "tenant_column" in td:
            raise SpecError(f"{path}.tables.{tkey}: specify only one of 'tenant' or 'tenant_column', not both")
        raw_tenant = td.get("tenant_column", td.get("tenant"))
        tenant_col: str | None
        if tenancy == "single":
            if raw_tenant not in (None, False):
                raise SpecError(f"{path}.tables.{tkey}.tenant: forbidden when tenancy = 'single'")
            tenant_col = None
        else:
            if not isinstance(raw_tenant, str):
                raise SpecError(f"{path}.tables.{tkey}.tenant: required column name when tenancy = 'column'")
            tenant_col = _check_phys_ident(raw_tenant, f"{path}.tables.{tkey}.tenant")

        ops_raw = td.get("allow_ops", ["insert", "update", "delete"])
        if not isinstance(ops_raw, list) or not ops_raw:
            raise SpecError(f"{path}.tables.{tkey}.allow_ops: must be a non-empty list")
        allow_ops_set: set[str] = set()
        for op in ops_raw:
            if not isinstance(op, str) or op not in ALLOWED_PHANTOM_OPS:
                raise SpecError(f"{path}.tables.{tkey}.allow_ops: unsupported op {op!r}")
            allow_ops_set.add(op)
        allow_ops = tuple(sorted(allow_ops_set))

        allow_pk_upd = td.get("allow_pk_update", False)
        allow_part = td.get("allow_partitioned", False)
        if not isinstance(allow_pk_upd, bool) or not isinstance(allow_part, bool):
            raise SpecError(f"{path}.tables.{tkey}: allow_pk_update/allow_partitioned must be boolean")

        trig_raw = _opt_list(td, "allow_triggers", f"{path}.tables.{tkey}.allow_triggers")
        if len(trig_raw) > 8:
            raise SpecError(f"{path}.tables.{tkey}.allow_triggers: at most 8 triggers allowed")
        allow_trigs = tuple(sorted({_check_phys_ident(t, f"{path}.tables.{tkey}.allow_triggers[{i}]") for i, t in enumerate(trig_raw)}))

        vol_raw = _opt_list(td, "volatile", f"{path}.tables.{tkey}.volatile")
        volatile = tuple(sorted({_check_phys_ident(c, f"{path}.tables.{tkey}.volatile[{i}]") for i, c in enumerate(vol_raw)}))
        if set(volatile) & set(pk_cols):
            raise SpecError(f"{path}.tables.{tkey}.volatile: PK columns cannot be volatile")
        if tenant_col is not None and tenant_col in volatile:
            raise SpecError(f"{path}.tables.{tkey}.volatile: tenant column cannot be volatile")

        writable_raw = td.get("writable")
        writable: tuple[str, ...] | None = None
        if writable_raw is not None:
            if not isinstance(writable_raw, list) or not writable_raw:
                raise SpecError(f"{path}.tables.{tkey}.writable: must be a non-empty list")
            writable = tuple(_check_phys_ident(c, f"{path}.tables.{tkey}.writable[{i}]") for i, c in enumerate(writable_raw))
            if set(writable) & set(volatile):
                raise SpecError(f"{path}.tables.{tkey}.writable: overlaps volatile columns")

        masks_raw = _opt_table(td, "masks", f"{path}.tables.{tkey}.masks")
        masks: dict[str, str] = {}
        for col, m in sorted(masks_raw.items()):
            _check_phys_ident(col, f"{path}.tables.{tkey}.masks.{col}")
            if not isinstance(m, str) or m not in ALLOWED_MASKS:
                raise SpecError(f"{path}.tables.{tkey}.masks.{col}: unsupported mask {m!r}")
            masks[col] = m
        for pkc in pk_cols:
            if masks.get(pkc, "plain") != "plain":
                raise SpecError(f"{path}.tables.{tkey}.masks.{pkc}: PK columns must have mask = 'plain'")
        if tenant_col is not None and masks.get(tenant_col, "plain") != "plain":
            raise SpecError(f"{path}.tables.{tkey}.masks.{tenant_col}: tenant column must have mask = 'plain'")
        if writable is not None:
            masked_writable = sorted(c for c in writable if masks.get(c, "plain") != "plain")
            if masked_writable:
                raise SpecError(
                    f"{path}.tables.{tkey}.writable: masked/unreadable columns cannot be writable in V1 ({masked_writable})"
                )
        if (schema, table) in bound_by_rel:
            bt = bound_by_rel[(schema, table)]
            if bt.owner != owner or bt.tenant_column != tenant_col:
                raise SpecError(f"{path}.tables.{tkey}: owner/tenant must match bound [tables.{bt.key}]")

        replay_role = f"{role_prefix}_ph_{tkey}"
        if len(replay_role.encode("utf-8")) > MAX_NAMEDATALEN:
            raise SpecError(f"{path}.tables.{tkey}: derived replay role {replay_role!r} exceeds {MAX_NAMEDATALEN} bytes")
        if replay_role in seen_role_names:
            raise SpecError(f"{path}.tables.{tkey}: derived replay role {replay_role!r} collides with existing role")
        seen_role_names.add(replay_role)

        ph_tables[tkey] = PhantomTableSpec(
            key=tkey, schema=schema, table=table, owner=owner, key_columns=pk_cols,
            tenant_column=tenant_col, allow_ops=allow_ops, allow_pk_update=allow_pk_upd,
            allow_partitioned=allow_part, allow_triggers=allow_trigs, volatile=volatile,
            writable=writable, masks=masks,
        )

    # [phantom.logins.*] (default one login "agent" if omitted!)
    logins_raw = _opt_table(raw, "logins", f"{path}.logins")
    if not logins_raw:
        logins_raw = {"agent": {"actor": "phantom:agent", "tenants": [SINGLE_TENANT_SENTINEL] if tenancy == "single" else []}}
    if len(logins_raw) > 64:
        raise SpecError(f"{path}.logins: at most 64 phantom logins allowed")
    ph_logins: dict[str, PhantomLoginSpec] = {}
    for lkey, ld in sorted(logins_raw.items()):
        _check_logical_key(lkey, f"{path}.logins.{lkey}")
        if not isinstance(ld, dict):
            raise SpecError(f"{path}.logins.{lkey} must be a table")
        _reject_unknown_keys(ld, {"actor", "tenants", "on_behalf_of", "tables"}, f"{path}.logins.{lkey}")
        actor = ld.get("actor", f"phantom:{lkey}")
        if not isinstance(actor, str) or not re.fullmatch(r"^[!-~]{1,128}$", actor):
            raise SpecError(f"{path}.logins.{lkey}.actor: must be 1..128 printable ASCII chars without spaces")
        _check_no_dollar(actor, f"{path}.logins.{lkey}.actor")
        obo = ld.get("on_behalf_of")
        if obo is not None:
            if not isinstance(obo, str) or not re.fullmatch(r"^[!-~]{1,128}$", obo):
                raise SpecError(f"{path}.logins.{lkey}.on_behalf_of: invalid format")
            _check_no_dollar(obo, f"{path}.logins.{lkey}.on_behalf_of")
        elif require_obo:
            raise SpecError(f"{path}.logins.{lkey}.on_behalf_of: required when [cage].require_on_behalf_of = true")
        raw_tenants = ld.get("tenants")
        if tenancy == "single":
            if raw_tenants is None:
                tenants = (SINGLE_TENANT_SENTINEL,)
            elif isinstance(raw_tenants, list) and raw_tenants == [SINGLE_TENANT_SENTINEL]:
                tenants = (SINGLE_TENANT_SENTINEL,)
            else:
                raise SpecError(f"{path}.logins.{lkey}.tenants: must be ['_'] when tenancy = 'single'")
        else:
            if not isinstance(raw_tenants, list) or not (1 <= len(raw_tenants) <= 64):
                raise SpecError(f"{path}.logins.{lkey}.tenants: must be a list of 1..64 tenant IDs in column tenancy")
            t_out: list[str] = []
            for ti, tv in enumerate(raw_tenants):
                if not isinstance(tv, str) or not tv or len(tv) > 128:
                    raise SpecError(f"{path}.logins.{lkey}.tenants[{ti}]: invalid tenant string")
                _check_no_dollar(tv, f"{path}.logins.{lkey}.tenants[{ti}]")
                norm_tv = _normalize_phantom_tenant(tv, tenant_type, f"{path}.logins.{lkey}.tenants[{ti}]")
                if norm_tv not in t_out:
                    t_out.append(norm_tv)
            tenants = tuple(t_out)
        ltables_raw = ld.get("tables")
        if ltables_raw is None:
            ltables = tuple(sorted(ph_tables.keys()))
        else:
            if not isinstance(ltables_raw, list) or not ltables_raw:
                raise SpecError(f"{path}.logins.{lkey}.tables: must be a non-empty list of phantom table keys")
            for tk in ltables_raw:
                if tk not in ph_tables:
                    raise SpecError(f"{path}.logins.{lkey}.tables: unknown phantom table {tk!r}")
            ltables = tuple(sorted(set(ltables_raw)))

        lrole = f"{role_prefix}_phantom_{lkey}"
        if len(lrole.encode("utf-8")) > MAX_NAMEDATALEN:
            raise SpecError(f"{path}.logins.{lkey}: derived role {lrole!r} exceeds {MAX_NAMEDATALEN} bytes")
        if lrole in seen_role_names:
            raise SpecError(f"{path}.logins.{lkey}: derived role {lrole!r} collides with existing role")
        seen_role_names.add(lrole)
        ph_logins[lkey] = PhantomLoginSpec(
            key=lkey, actor=actor, tenants=tenants, on_behalf_of=obo, tables=ltables,
        )

    for fn_role in (f"{role_prefix}_phantom_fn", f"{role_prefix}_applier_fn"):
        if len(fn_role.encode("utf-8")) > MAX_NAMEDATALEN:
            raise SpecError(f"{path}: derived role {fn_role!r} exceeds {MAX_NAMEDATALEN} bytes")
        if fn_role in seen_role_names:
            raise SpecError(f"{path}: derived role {fn_role!r} collides with existing role")
        seen_role_names.add(fn_role)
    if ph_session.reaper:
        reaper_role = f"{role_prefix}_phantom_reaper"
        if len(reaper_role.encode("utf-8")) > MAX_NAMEDATALEN:
            raise SpecError(f"{path}: derived role {reaper_role!r} exceeds {MAX_NAMEDATALEN} bytes")
        if reaper_role in seen_role_names:
            raise SpecError(f"{path}: derived role {reaper_role!r} collides with existing role")
        seen_role_names.add(reaper_role)

    # Re-validate every phantom table owner against the complete set of derived cage + phantom roles
    for tkey, pt in ph_tables.items():
        if pt.owner in seen_role_names:
            raise SpecError(f"{path}.tables.{tkey}.owner: cannot be a cage or phantom role ({pt.owner!r})")

    return PhantomSpec(
        enabled=True,
        topology=topology,
        max_rows=max_rows,
        max_capture_rows=max_capture_rows,
        max_diff_bytes=max_diff_bytes,
        max_row_bytes=max_row_bytes,
        draft_ttl_seconds=draft_ttl,
        approval_ttl_seconds=approval_ttl,
        max_attempts=max_attempts,
        pool=ph_pool,
        session=ph_session,
        side_effects=ph_se,
        tables=ph_tables,
        logins=ph_logins,
    )


@dataclass(frozen=True)
class CageSpec:
    spec_version: int
    role_prefix: str
    tenancy: str  # "column" | "single"
    tenant_type: str  # "text" | "uuid" | "bigint" | "integer"
    allow_global_approver: bool
    require_on_behalf_of: bool
    compat_v04: bool
    tables: dict[str, TableSpec] = field(default_factory=dict)
    pools: dict[str, PoolSpec] = field(default_factory=dict)
    verbs: dict[str, VerbSpec] = field(default_factory=dict)
    projectors: dict[str, ProjectorSpec] = field(default_factory=dict)
    role_limits: RoleLimitsSpec | None = None
    delegation: DelegationSpec | None = None
    phantom: PhantomSpec | None = None
    # W2 (optional, default empty => zero canonical/digest impact): `[roles] auth_marker_roles` are inert
    # authentication marker roles (e.g. RDS `rds_iam`) a cage login may be a member of;
    # `[environment] platform_admin_roles` are operator-declared managed-platform admin roles.
    auth_marker_roles: tuple[str, ...] = ()
    platform_admin_roles: tuple[str, ...] = ()
    # Opt-in `[cage].failover_policy`: "fence_all" (strict default, omitted from canonical JSON) or
    # "allow_sync_switchover" (storage-replicated Aurora / verified synchronous Multi-AZ switchovers).
    failover_policy: str = DEFAULT_FAILOVER_POLICY

    @property
    def delegation_enabled(self) -> bool:
        return self.delegation is not None and self.delegation.enabled

    @property
    def phantom_enabled(self) -> bool:
        return self.phantom is not None and self.phantom.enabled

    def to_canonical(self) -> dict[str, Any]:
        cage_out: dict[str, Any] = {
            "role_prefix": self.role_prefix,
            "tenancy": self.tenancy,
            "tenant_type": self.tenant_type,
            "allow_global_approver": self.allow_global_approver,
            "require_on_behalf_of": self.require_on_behalf_of,
            "compat_v04": self.compat_v04,
        }
        if self.failover_policy != DEFAULT_FAILOVER_POLICY:
            cage_out["failover_policy"] = self.failover_policy
        out = {
            "spec": self.spec_version,
            "cage": cage_out,
            "tables": {k: v.to_canonical() for k, v in sorted(self.tables.items())},
            "pools": {k: v.to_canonical() for k, v in sorted(self.pools.items()) if not v.synthetic},
            "verbs": {k: v.to_canonical() for k, v in sorted(self.verbs.items()) if not v.synthetic},
            "projectors": {k: v.to_canonical() for k, v in sorted(self.projectors.items())},
        }
        if self.role_limits is not None or self.auth_marker_roles:
            roles_out: dict[str, Any] = {}
            if self.role_limits is not None:
                roles_out["limits"] = self.role_limits.to_canonical()
            if self.auth_marker_roles:
                roles_out["auth_marker_roles"] = sorted(self.auth_marker_roles)
            out["roles"] = roles_out
        if self.platform_admin_roles:
            out["environment"] = {"platform_admin_roles": sorted(self.platform_admin_roles)}
        if self.delegation_enabled:
            assert self.delegation is not None
            out["delegation"] = self.delegation.to_canonical()
        if self.phantom_enabled:
            assert self.phantom is not None
            out["phantom"] = self.phantom.to_canonical()
        return out

    def canonical_json(self) -> str:
        return json.dumps(self.to_canonical(), sort_keys=True, separators=(",", ":"))

    @property
    def spec_sha256(self) -> str:
        return hashlib.sha256(self.canonical_json().encode("utf-8")).hexdigest()

    @property
    def journal_binding(self) -> tuple[str, JournalSpec] | None:
        for key, table in self.tables.items():
            if table.journal is not None:
                return key, table.journal
        return None

    @property
    def all_readers(self) -> dict[str, ReaderSpec]:
        out: dict[str, ReaderSpec] = {}
        for t in self.tables.values():
            out.update(t.readers)
        return out

    def reader_roles(self) -> dict[str, str]:
        return {k: t.reader_role(self.role_prefix) for k, t in sorted(self.tables.items())}

    def all_scopes(self) -> dict[str, dict[str, Any]]:
        """Derived wildcard-free scope registry (GD-03)."""
        scopes: dict[str, dict[str, Any]] = {}
        for rname, r in sorted(self.all_readers.items()):
            scopes[r.scope] = {"lane": "agent", "kind": "read", "verb": None, "reader": rname, "allow_global": False}
        for vname, v in sorted(self.verbs.items()):
            scopes[v.agent_scope] = {
                "lane": "agent", "kind": v.kind, "verb": vname, "reader": None, "allow_global": False,
            }
            if v.kind == "hold":
                scopes[v.approve_scope] = {
                    "lane": "approver", "kind": "release", "verb": vname, "reader": None, "allow_global": False,
                }
            else:
                scopes[v.approve_scope] = {
                    "lane": "approver", "kind": "approve", "verb": vname, "reader": None, "allow_global": False,
                }
                if v.approve_all_scope:
                    scopes[v.approve_all_scope] = {
                        "lane": "approver", "kind": "approve_all", "verb": vname, "reader": None,
                        "allow_global": self.allow_global_approver,
                    }
                if v.reconcile_scope:
                    scopes[v.reconcile_scope] = {
                        "lane": "approver", "kind": "reconcile", "verb": vname, "reader": None, "allow_global": False,
                    }
        return scopes


def _parse_predicates(raw: Any, path: str, allowed_cols: set[str]) -> tuple[PredicateSpec, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, dict):
        raise SpecError(f"{path}: must be a table mapping column -> {{op = value}}")
    if not raw:
        return ()
    preds: list[PredicateSpec] = []
    for col, spec in sorted(raw.items()):
        _check_phys_ident(col, f"{path}.{col}")
        if col not in allowed_cols:
            raise SpecError(f"{path}.{col}: guard column must be declared in table.columns")
        if not isinstance(spec, dict) or len(spec) != 1:
            raise SpecError(f"{path}.{col}: must contain exactly one operator")
        op, val = next(iter(spec.items()))
        if not isinstance(op, str) or op not in ALLOWED_PRED_OPS:
            raise SpecError(f"{path}.{col}.{op}: unsupported operator (allowed: {sorted(ALLOWED_PRED_OPS)})")
        if op in ("is_null", "not_null"):
            if val is not True:
                raise SpecError(f"{path}.{col}.{op}: value must be true")
            preds.append(PredicateSpec(col, op))
        elif op in ("in", "not_in"):
            if not isinstance(val, list) or not (1 <= len(val) <= 32):
                raise SpecError(f"{path}.{col}.{op}: must be a list of 1..32 values")
            for idx, item in enumerate(val):
                if isinstance(item, str):
                    _check_no_dollar(item, f"{path}.{col}.{op}[{idx}]")
                elif not (isinstance(item, (int, bool)) and not isinstance(item, float)):
                    raise SpecError(f"{path}.{col}.{op}[{idx}]: unsupported literal type {type(item).__name__}")
            preds.append(PredicateSpec(col, op, values=tuple(val)))
        else:
            if isinstance(val, str):
                _check_no_dollar(val, f"{path}.{col}.{op}")
            elif isinstance(val, float) or not isinstance(val, (int, bool)):
                raise SpecError(f"{path}.{col}.{op}: unsupported literal type {type(val).__name__}")
            preds.append(PredicateSpec(col, op, value=val))
    if len(preds) > 8:
        raise SpecError(f"{path}: at most 8 predicates allowed (got {len(preds)})")
    return tuple(preds)


def _opt_table(d: dict[str, Any], key: str, path: str) -> dict[str, Any]:
    if key not in d or d[key] is None:
        return {}
    val = d[key]
    if not isinstance(val, dict):
        raise SpecError(f"{path}: must be a table")
    return val


def _opt_list(d: dict[str, Any], key: str, path: str) -> list[Any]:
    if key not in d or d[key] is None:
        return []
    val = d[key]
    if not isinstance(val, list):
        raise SpecError(f"{path}: must be a list")
    return val


def parse_spec_dict(raw: dict[str, Any]) -> CageSpec:
    """Strictly parse and validate a `pgcage.toml` dictionary into a `CageSpec`."""
    if not isinstance(raw, dict):
        raise SpecError("spec root must be a TOML table")
    _reject_unknown_keys(raw, {"spec", "cage", "tables", "pools", "verbs", "projectors", "roles", "delegation",
                               "environment", "phantom"}, "root")
    sv = raw.get("spec")
    if not isinstance(sv, int) or isinstance(sv, bool) or sv != SPEC_VERSION:
        raise SpecError(f"spec: must be integer {SPEC_VERSION} (got {sv!r})")

    cage_raw = raw.get("cage")
    if not isinstance(cage_raw, dict):
        raise SpecError("[cage] section is required")
    _reject_unknown_keys(
        cage_raw,
        {
            "role_prefix", "tenancy", "tenant_type", "allow_global_approver",
            "require_on_behalf_of", "compat_v04", "failover_policy",
        },
        "[cage]",
    )
    role_prefix = _check_logical_key(cage_raw.get("role_prefix", "pgcage"), "[cage].role_prefix")
    tenancy = cage_raw.get("tenancy", "column")
    if not isinstance(tenancy, str) or tenancy not in ALLOWED_TENANCY:
        raise SpecError(f"[cage].tenancy: must be one of {sorted(ALLOWED_TENANCY)} (got {tenancy!r})")
    tenant_type = cage_raw.get("tenant_type", "text")
    if not isinstance(tenant_type, str) or tenant_type not in ALLOWED_TENANT_TYPES:
        raise SpecError(f"[cage].tenant_type: must be one of {sorted(ALLOWED_TENANT_TYPES)} (got {tenant_type!r})")
    if tenancy == "single" and "tenant_type" in cage_raw and tenant_type != "text":
        raise SpecError("[cage].tenant_type: only 'text' is valid when tenancy = 'single'")
    failover_policy = cage_raw.get("failover_policy", DEFAULT_FAILOVER_POLICY)
    if not isinstance(failover_policy, str) or failover_policy not in ALLOWED_FAILOVER_POLICIES:
        raise SpecError(
            f"[cage].failover_policy: must be one of {sorted(ALLOWED_FAILOVER_POLICIES)} (got {failover_policy!r})"
        )
    allow_global = cage_raw.get("allow_global_approver", False)
    require_obo = cage_raw.get("require_on_behalf_of", False)
    compat_v04 = cage_raw.get("compat_v04", False)
    for flag_name, flag_val in (
        ("allow_global_approver", allow_global),
        ("require_on_behalf_of", require_obo),
        ("compat_v04", compat_v04),
    ):
        if not isinstance(flag_val, bool):
            raise SpecError(f"[cage].{flag_name}: must be boolean")

    # 1. Tables (0..N)
    tables: dict[str, TableSpec] = {}
    seen_rels: set[tuple[str, str]] = set()  # (schema, table): dotted names collide for quoted dots (W9R6-A-Sol #3)
    seen_reader_names: set[str] = set()
    seen_role_names: set[str] = {
        f"{role_prefix}_{s}"
        for s in ("owner", "writer_fn", "ops_fn", "exec", "approver", "agent_issuer",
                  "approver_issuer", "admin", "auditor", "worker")
    }
    for rn in seen_role_names:
        if len(rn.encode("utf-8")) > MAX_NAMEDATALEN:
            raise SpecError(f"[cage].role_prefix: derived role name {rn!r} exceeds {MAX_NAMEDATALEN} bytes")
        if rn.startswith("pg_"):  # W17 AB-10: PostgreSQL reserves the pg_ prefix (CREATE ROLE fails 42939)
            raise SpecError(f"[cage].role_prefix: derived role name {rn!r} uses the reserved pg_ prefix")

    tables_raw = _opt_table(raw, "tables", "[tables]")
    for tkey, td in sorted(tables_raw.items()):
        _check_logical_key(tkey, f"[tables.{tkey}]")
        if not isinstance(td, dict):
            raise SpecError(f"[tables.{tkey}] must be a table")
        _reject_unknown_keys(
            td,
            {"schema", "table", "owner", "tenant", "key", "columns", "readers", "reader_role", "journal"},
            f"[tables.{tkey}]",
        )
        schema = _check_phys_ident(td.get("schema"), f"[tables.{tkey}].schema")
        table = _check_phys_ident(td.get("table"), f"[tables.{tkey}].table")
        if schema in ("pg_catalog", "information_schema", "pgcage", "pgcage_api", "agent_api"):
            raise SpecError(f"[tables.{tkey}].schema: reserved schema {schema!r}")
        if (schema, table) in seen_rels:
            raise SpecError(f"[tables.{tkey}]: duplicate binding for physical table ({schema!r}, {table!r})")
        seen_rels.add((schema, table))
        owner = _check_phys_ident(td.get("owner"), f"[tables.{tkey}].owner")

        tenant_raw = td.get("tenant")
        global_ro = False
        tenant_col: str | None = None
        if tenancy == "single":
            if tenant_raw not in (None, False):
                raise SpecError(f"[tables.{tkey}].tenant: forbidden when tenancy = 'single'")
        else:
            if tenant_raw is False:
                global_ro = True
            elif isinstance(tenant_raw, str):
                tenant_col = _check_phys_ident(tenant_raw, f"[tables.{tkey}].tenant")
            else:
                raise SpecError(f"[tables.{tkey}].tenant: column name (or false for global read-only) required in column tenancy")

        key_raw = td.get("key")
        if isinstance(key_raw, str):
            key_cols = (_check_phys_ident(key_raw, f"[tables.{tkey}].key"),)
        elif isinstance(key_raw, list) and 1 <= len(key_raw) <= 4:
            key_cols = tuple(_check_phys_ident(k, f"[tables.{tkey}].key[{i}]") for i, k in enumerate(key_raw))
            if len(set(key_cols)) != len(key_cols):
                raise SpecError(f"[tables.{tkey}].key: duplicate key column")
        else:
            raise SpecError(f"[tables.{tkey}].key: must be a column name or list of 1..4 columns")

        if "_cursor" in key_cols:  # W5 (Sol A6): the list reader's opaque `{"_cursor": ...}` envelope key
            raise SpecError(f"[tables.{tkey}].key: column name '_cursor' is reserved")
        req_keys = tuple(c for c in key_cols if c != tenant_col) if tenant_col else key_cols
        if not req_keys:
            raise SpecError(f"[tables.{tkey}].key: must contain at least one non-tenant column")

        cols_raw = td.get("columns")
        if not isinstance(cols_raw, dict) or not cols_raw:
            raise SpecError(f"[tables.{tkey}.columns]: must declare at least one column")
        columns: dict[str, str] = {}
        for col_name, mask in cols_raw.items():
            _check_phys_ident(col_name, f"[tables.{tkey}.columns.{col_name}]")
            if not isinstance(mask, str) or mask not in ALLOWED_MASKS:
                raise SpecError(f"[tables.{tkey}.columns.{col_name}]: invalid mask {mask!r} (allowed: {sorted(ALLOWED_MASKS)})")
            columns[col_name] = mask
        for kc in key_cols:
            if kc not in columns:
                if kc != tenant_col:
                    raise SpecError(f"[tables.{tkey}]: key column {kc!r} must be declared in columns")
            elif columns[kc] != "plain":
                raise SpecError(f"[tables.{tkey}]: key column {kc!r} must use mask = 'plain'")

        reader_role_override: str | None = None
        if "reader_role" in td:
            reader_role_override = _check_phys_ident(td["reader_role"], f"[tables.{tkey}].reader_role")
            # W5 (Sol B-16): a cage upgraded from v0.4 keeps its pinned orders reader after it retires compat_v04.
            if not compat_v04 and (tkey, reader_role_override) != ("orders", f"{role_prefix}_reader_fn"):
                raise SpecError(f"[tables.{tkey}].reader_role: override is only permitted when compat_v04 = true")
        eff_rrole = reader_role_override or f"{role_prefix}_r_{tkey}"
        if len(eff_rrole.encode("utf-8")) > MAX_NAMEDATALEN:
            raise SpecError(f"[tables.{tkey}]: reader role name {eff_rrole!r} exceeds {MAX_NAMEDATALEN} bytes")
        if eff_rrole.startswith("pg_"):
            raise SpecError(f"[tables.{tkey}]: reader role name {eff_rrole!r} uses the reserved pg_ prefix")
        if eff_rrole in seen_role_names:
            raise SpecError(f"[tables.{tkey}]: reader role name {eff_rrole!r} collides with another role")
        seen_role_names.add(eff_rrole)

        readers: dict[str, ReaderSpec] = {}
        readers_raw = _opt_table(td, "readers", f"[tables.{tkey}.readers]")
        for rname, rd in sorted(readers_raw.items()):
            _check_logical_key(rname, f"[tables.{tkey}.readers.{rname}]")
            if rname in seen_reader_names:
                raise SpecError(f"[tables.{tkey}.readers.{rname}]: duplicate reader name across tables")
            seen_reader_names.add(rname)
            if not isinstance(rd, dict):
                raise SpecError(f"[tables.{tkey}.readers.{rname}] must be a table")
            _reject_unknown_keys(rd, {"mode", "max_limit", "filters", "where", "description"},
                                 f"[tables.{tkey}.readers.{rname}]")
            mode = rd.get("mode")
            if not isinstance(mode, str) or mode not in ("get", "list"):
                raise SpecError(f"[tables.{tkey}.readers.{rname}].mode: must be 'get' or 'list'")
            max_limit = _check_int(rd.get("max_limit", 50), f"[tables.{tkey}.readers.{rname}].max_limit", lo=1, hi=200)
            filters_raw = _opt_list(rd, "filters", f"[tables.{tkey}.readers.{rname}].filters")
            if mode == "get" and filters_raw:
                raise SpecError(f"[tables.{tkey}.readers.{rname}].filters: only valid on mode = 'list'")
            if len(filters_raw) > 3:
                raise SpecError(f"[tables.{tkey}.readers.{rname}].filters: at most 3 equality filters allowed")
            filters: list[str] = []
            for fi, fc in enumerate(filters_raw):
                fc_s = _check_phys_ident(fc, f"[tables.{tkey}.readers.{rname}].filters[{fi}]")
                if fc_s in RESERVED_LIST_WIRE_KEYS:
                    raise SpecError(
                        f"[tables.{tkey}.readers.{rname}].filters[{fi}]: reserved wire key {fc_s!r} cannot be a filter column"
                    )
                if fc_s not in columns or columns[fc_s] != "plain":
                    raise SpecError(
                        f"[tables.{tkey}.readers.{rname}].filters[{fi}]: filter column {fc_s!r} must be a 'plain' visible column (T14)"
                    )
                if fc_s == tenant_col:
                    raise SpecError(f"[tables.{tkey}.readers.{rname}].filters: do not filter on tenant column (implicit)")
                if fc_s in filters:
                    raise SpecError(f"[tables.{tkey}.readers.{rname}].filters: duplicate column {fc_s!r}")
                filters.append(fc_s)
            where = _parse_predicates(rd.get("where"), f"[tables.{tkey}.readers.{rname}].where", set(columns.keys()))
            desc = rd.get("description", "")
            if not isinstance(desc, str) or len(desc) > 256:
                raise SpecError(f"[tables.{tkey}.readers.{rname}].description: must be string <= 256 chars")
            _check_no_dollar(desc, f"[tables.{tkey}.readers.{rname}].description")
            readers[rname] = ReaderSpec(rname, tkey, mode, max_limit, tuple(filters), where, desc)

        journal = _parse_journal(td["journal"], f"[tables.{tkey}.journal]") if "journal" in td else None
        tables[tkey] = TableSpec(
            key=tkey, schema=schema, table=table, owner=owner,
            tenant_column=tenant_col, global_read_only=global_ro,
            key_columns=key_cols, columns=columns, readers=readers,
            reader_role_override=reader_role_override, journal=journal,
        )

    for tkey, t in sorted(tables.items()):
        if t.owner in seen_role_names:
            raise SpecError(f"[tables.{tkey}].owner: {t.owner!r} collides with a cage-managed role")

    journals = [table.journal for table in tables.values() if table.journal is not None]
    if len(journals) > 1:
        raise SpecError("at most one journaled binding is supported")
    if journals:
        journal = journals[0]
        if any((t.schema, t.table) == (journal.schema, journal.table) for t in tables.values()):
            raise SpecError("the journal must be distinct from all bound tables")
        if journal.owner in seen_role_names:
            raise SpecError("the journal owner cannot be a cage role")
        # W4 (Neon A-07): the untrusted bound-table owner and the journal owner are separate trust domains; one role
        # holding both would forge the posting side of the receipt/posting bijection for its own table.
        if journal.owner in {t.owner for t in tables.values()}:
            raise SpecError("the journal owner cannot also be a bound-table owner")

    # 2. Pools (at least 1 if verbs exist)
    pools: dict[str, PoolSpec] = {}
    pools_raw = _opt_table(raw, "pools", "[pools]")
    for pname, pd in sorted(pools_raw.items()):
        _check_logical_key(pname, f"[pools.{pname}]")
        if not isinstance(pd, dict):
            raise SpecError(f"[pools.{pname}] must be a table")
        _reject_unknown_keys(pd, {"kind", "unit", "window", "cap", "count", "override_max"}, f"[pools.{pname}]")
        kind = pd.get("kind", "outbox")
        if not isinstance(kind, str) or kind not in ALLOWED_POOL_KINDS:
            raise SpecError(f"[pools.{pname}].kind: must be 'outbox' or 'hold'")
        unit = pd.get("unit", "count")
        if not isinstance(unit, str) or not UNIT_RE.fullmatch(unit):
            raise SpecError(f"[pools.{pname}].unit: must match ^[a-z][a-z0-9_]{{0,15}}$")
        count = _check_int(pd.get("count"), f"[pools.{pname}].count", lo=1, hi=1_000_000)
        if kind == "hold":
            if unit != "count":
                raise SpecError(f"[pools.{pname}]: hold pools must have unit = 'count'")
            if "window" in pd:
                raise SpecError(f"[pools.{pname}].window: hold pools count active holds and have no window")
            win_s = None
            cap = count
        else:
            win_str = pd.get("window", "24h")
            if not isinstance(win_str, str) or win_str not in ALLOWED_WINDOWS:
                raise SpecError(f"[pools.{pname}].window: must be one of {sorted(ALLOWED_WINDOWS)} (got {win_str!r})")
            win_s = ALLOWED_WINDOWS[win_str]
            if unit == "count":
                cap = _check_int(pd.get("cap", count), f"[pools.{pname}].cap", lo=1, hi=MAX_SAFE_INT)
            else:
                cap = _check_int(pd.get("cap"), f"[pools.{pname}].cap", lo=1, hi=MAX_SAFE_INT)
        override_max: int | None = None
        if "override_max" in pd:
            # A tenant override may raise this pool's cap or count up to, and never past, override_max.
            override_max = _check_int(pd["override_max"], f"[pools.{pname}].override_max",
                                      lo=max(cap, count), hi=MAX_SAFE_INT)
        pools[pname] = PoolSpec(pname, kind, unit, win_s, cap, count, override_max)

    # 3. Verbs
    verbs: dict[str, VerbSpec] = {}
    verbs_raw = _opt_table(raw, "verbs", "[verbs]")
    phantom_raw_opt = raw.get("phantom")
    phantom_will_enable = isinstance(phantom_raw_opt, dict) and phantom_raw_opt.get("enabled", True) is True
    if not verbs_raw and not phantom_will_enable:
        raise SpecError("[verbs]: at least one verb must be declared")
    balance_units: dict[str, str] = {}
    for vname, vd in sorted(verbs_raw.items()):
        _check_logical_key(vname, f"[verbs.{vname}]")
        if vname in seen_reader_names:
            raise SpecError(f"[verbs.{vname}]: verb name collides with reader {vname!r}")
        if not isinstance(vd, dict):
            raise SpecError(f"[verbs.{vname}] must be a table")
        _reject_unknown_keys(
            vd,
            {"kind", "table", "pool", "subject_arg", "amount_arg", "args", "require",
             "ceiling", "floor", "blocked_by", "approval", "worker", "requires_projection",
             "projection", "description"},
            f"[verbs.{vname}]",
        )
        kind = vd.get("kind", "outbox")
        if not isinstance(kind, str) or kind not in ALLOWED_POOL_KINDS:
            raise SpecError(f"[verbs.{vname}].kind: must be 'outbox' or 'hold'")
        pool_name = vd.get("pool")
        if not isinstance(pool_name, str) or pool_name not in pools:
            raise SpecError(f"[verbs.{vname}].pool: unknown pool {pool_name!r}")
        pool = pools[pool_name]
        if pool.kind != kind:
            raise SpecError(f"[verbs.{vname}]: verb kind {kind!r} does not match pool {pool_name!r} kind {pool.kind!r}")

        table_key = vd.get("table")
        if table_key is not None:
            if not isinstance(table_key, str) or table_key not in tables:
                raise SpecError(f"[verbs.{vname}].table: unknown table {table_key!r}")
            if tables[table_key].global_read_only:
                raise SpecError(f"[verbs.{vname}].table: cannot attach verb to global read-only table {table_key!r}")
        elif kind == "hold":
            raise SpecError(f"[verbs.{vname}]: hold verbs must bind a target table")

        # Parse args
        args: dict[str, ArgSpec] = {}
        args_raw = _opt_table(vd, "args", f"[verbs.{vname}.args]")
        for aname, ad in sorted(args_raw.items()):
            _check_logical_key(aname, f"[verbs.{vname}.args.{aname}]")
            if not isinstance(ad, dict):
                raise SpecError(f"[verbs.{vname}.args.{aname}] must be a table")
            _reject_unknown_keys(ad, {"type", "min", "max", "max_len", "values", "format", "default"},
                                 f"[verbs.{vname}.args.{aname}]")
            atype = ad.get("type")
            if not isinstance(atype, str) or atype not in ALLOWED_ARG_TYPES:
                raise SpecError(f"[verbs.{vname}.args.{aname}].type: unsupported {atype!r}")
            has_def = "default" in ad
            def_val = ad.get("default")
            if atype == "int":
                mn = _check_int(ad.get("min"), f"[verbs.{vname}.args.{aname}].min", lo=MIN_SAFE_INT, hi=MAX_SAFE_INT)
                mx = _check_int(ad.get("max"), f"[verbs.{vname}.args.{aname}].max", lo=mn, hi=MAX_SAFE_INT)
                if has_def:
                    _check_int(def_val, f"[verbs.{vname}.args.{aname}].default", lo=mn, hi=mx)
                args[aname] = ArgSpec(aname, "int", min_val=mn, max_val=mx, default=def_val, has_default=has_def)
            elif atype == "text":
                ml = _check_int(ad.get("max_len"), f"[verbs.{vname}.args.{aname}].max_len", lo=1, hi=2000)
                if has_def:
                    if not isinstance(def_val, str) or len(def_val) > ml:
                        raise SpecError(f"[verbs.{vname}.args.{aname}].default: invalid default string")
                    if not _TEXT_DEFAULT_FORBIDDEN.isdisjoint(def_val):
                        raise SpecError(
                            f"[verbs.{vname}.args.{aname}].default: control, Unicode format, or '$' characters forbidden"
                        )
                args[aname] = ArgSpec(aname, "text", max_len=ml, default=def_val, has_default=has_def)
            elif atype == "enum":
                vals = ad.get("values")
                if not isinstance(vals, list) or not (1 <= len(vals) <= 64):
                    raise SpecError(f"[verbs.{vname}.args.{aname}].values: 1..64 enum values required")
                for vi, vitem in enumerate(vals):
                    if not isinstance(vitem, str) or not ENUM_VAL_RE.fullmatch(vitem) or "$" in vitem:
                        raise SpecError(f"[verbs.{vname}.args.{aname}].values[{vi}]: invalid enum value {vitem!r}")
                if len(set(vals)) != len(vals):
                    raise SpecError(f"[verbs.{vname}.args.{aname}].values: duplicate enum value")
                if has_def and (not isinstance(def_val, str) or def_val not in vals):
                    raise SpecError(f"[verbs.{vname}.args.{aname}].default: not in enum values")
                args[aname] = ArgSpec(aname, "enum", values=tuple(vals), default=def_val, has_default=has_def)
            elif atype == "bool":
                if has_def and not isinstance(def_val, bool):
                    raise SpecError(f"[verbs.{vname}.args.{aname}].default: must be bool")
                args[aname] = ArgSpec(aname, "bool", default=def_val, has_default=has_def)
            elif atype == "uuid":
                if has_def:
                    raise SpecError(f"[verbs.{vname}.args.{aname}].default: defaults not supported for uuid")
                args[aname] = ArgSpec(aname, "uuid")
            elif atype == "format":
                fmt = ad.get("format")
                if not isinstance(fmt, str) or fmt not in ALLOWED_FORMATS:
                    raise SpecError(f"[verbs.{vname}.args.{aname}].format: must be one of {sorted(ALLOWED_FORMATS)}")
                # W7 (Sol A): a max_len below the format's shortest value (E.164: '+' and 7 digits) admits nothing.
                ml = _check_int(ad.get("max_len", 64), f"[verbs.{vname}.args.{aname}].max_len",
                                lo=FORMAT_MIN_LEN.get(fmt, 1), hi=256)
                if has_def:
                    if not isinstance(def_val, str) or not (1 <= len(def_val) <= ml):
                        raise SpecError(f"[verbs.{vname}.args.{aname}].default: invalid default length")
                    if not FORMAT_REGEXES[fmt].fullmatch(def_val):
                        raise SpecError(f"[verbs.{vname}.args.{aname}].default: does not match format {fmt!r}")
                    _check_no_dollar(def_val, f"[verbs.{vname}.args.{aname}].default")
                args[aname] = ArgSpec(aname, "format", fmt=fmt, max_len=ml, default=def_val, has_default=has_def)

        subject_arg = vd.get("subject_arg")
        if subject_arg is not None:
            if table_key is not None:
                raise SpecError(f"[verbs.{vname}].subject_arg: forbidden when table is bound")
            if not isinstance(subject_arg, str) or subject_arg not in args or args[subject_arg].type not in ("enum", "uuid", "int", "format"):
                raise SpecError(f"[verbs.{vname}].subject_arg: must reference an enum, uuid, int, or format arg")

        amount_arg = vd.get("amount_arg")
        if pool.unit == "count":
            if amount_arg is not None:
                raise SpecError(f"[verbs.{vname}].amount_arg: forbidden on count-only pool {pool_name!r}")
        else:
            if not isinstance(amount_arg, str) or amount_arg not in args or args[amount_arg].type != "int":
                raise SpecError(f"[verbs.{vname}].amount_arg: must reference a type='int' arg for unit pool {pool_name!r}")
            if (args[amount_arg].min_val or 0) < 1:
                raise SpecError(f"[verbs.{vname}].args.{amount_arg}: amount arg min must be >= 1")

        # Preconditions & balance guards
        if table_key is None:
            if "require" in vd or "ceiling" in vd or "floor" in vd or ("blocked_by" in vd and vd.get("blocked_by")):
                raise SpecError(f"[verbs.{vname}]: tableless verbs cannot declare require/ceiling/floor/blocked_by")
            req_preds: tuple[PredicateSpec, ...] = ()
            balance: BalanceSpec | None = None
        else:
            tcols = set(tables[table_key].columns.keys())
            req_preds = _parse_predicates(vd.get("require"), f"[verbs.{vname}.require]", tcols)
            # P3-3: forbid non-plain masked columns in require predicates (oracle channel)
            for pred in req_preds:
                if tables[table_key].columns.get(pred.column) != "plain":
                    raise SpecError(
                        f"[verbs.{vname}.require.{pred.column}]: column mask must be 'plain' "
                        f"(got {tables[table_key].columns.get(pred.column)!r}); masked columns cannot guard writes"
                    )
            if "ceiling" in vd and "floor" in vd:
                raise SpecError(f"[verbs.{vname}]: declare at most one of ceiling or floor")
            balance = None
            if "ceiling" in vd:
                cd = vd["ceiling"]
                if not isinstance(cd, dict):
                    raise SpecError(f"[verbs.{vname}.ceiling] must be a table")
                _reject_unknown_keys(cd, {"used", "limit"}, f"[verbs.{vname}.ceiling]")
                uc = _check_phys_ident(cd.get("used"), f"[verbs.{vname}.ceiling].used")
                lc = _check_phys_ident(cd.get("limit"), f"[verbs.{vname}.ceiling].limit")
                if uc not in tcols or lc not in tcols:
                    raise SpecError(f"[verbs.{vname}.ceiling]: used/limit columns must be declared in table.columns")
                for bcol_name in (uc, lc):
                    if tables[table_key].columns.get(bcol_name) != "plain":
                        raise SpecError(
                            f"[verbs.{vname}.ceiling]: column {bcol_name!r} mask must be 'plain' "
                            f"(got {tables[table_key].columns.get(bcol_name)!r}); masked balance columns leak via oracle"
                        )
                if amount_arg is None:
                    raise SpecError(f"[verbs.{vname}.ceiling]: requires a unit pool and amount_arg")
                balance = BalanceSpec("ceiling", uc, limit_col=lc)
            elif "floor" in vd:
                fd = vd["floor"]
                if not isinstance(fd, dict):
                    raise SpecError(f"[verbs.{vname}.floor] must be a table")
                _reject_unknown_keys(fd, {"balance", "min_after"}, f"[verbs.{vname}.floor]")
                bc = _check_phys_ident(fd.get("balance"), f"[verbs.{vname}.floor].balance")
                ma = _check_int(fd.get("min_after", 0), f"[verbs.{vname}.floor].min_after", lo=0, hi=MAX_SAFE_INT)
                if bc not in tcols:
                    raise SpecError(f"[verbs.{vname}.floor]: balance column must be declared in table.columns")
                if tables[table_key].columns.get(bc) != "plain":
                    raise SpecError(
                        f"[verbs.{vname}.floor]: column {bc!r} mask must be 'plain' "
                        f"(got {tables[table_key].columns.get(bc)!r}); masked balance columns leak via oracle"
                    )
                if amount_arg is None:
                    raise SpecError(f"[verbs.{vname}.floor]: requires a unit pool and amount_arg")
                balance = BalanceSpec("floor", bc, min_after=ma)
            if balance is not None:
                bid = balance.balance_id(table_key)
                prev_unit = balance_units.get(bid)
                if prev_unit is not None and prev_unit != pool.unit:
                    raise SpecError(
                        f"[verbs.{vname}]: balance {bid!r} already bound to unit {prev_unit!r}, cannot mix with {pool.unit!r}"
                    )
                balance_units[bid] = pool.unit

        # Approval & worker config
        app_raw = _opt_table(vd, "approval", f"[verbs.{vname}.approval]")
        _reject_unknown_keys(app_raw, {"mode", "auto_max", "max_single", "ttl"}, f"[verbs.{vname}.approval]")
        app_mode = app_raw.get("mode", "human" if kind == "outbox" else "auto")
        if not isinstance(app_mode, str) or app_mode not in ALLOWED_APPROVAL_MODES:
            raise SpecError(f"[verbs.{vname}.approval].mode: must be one of {sorted(ALLOWED_APPROVAL_MODES)}")
        if kind == "hold" and app_mode != "auto":
            raise SpecError(f"[verbs.{vname}.approval].mode: hold verbs must use mode = 'auto'")
        ttl_s = _parse_duration(app_raw.get("ttl", "15m"), f"[verbs.{vname}.approval].ttl", lo=60, hi=86400)
        if pool.unit == "count":
            if app_mode == "threshold":
                raise SpecError(f"[verbs.{vname}.approval]: count-only verbs must use mode = 'auto' or 'human'")
            auto_max = 1 if app_mode == "auto" else 0
            max_single = 1
        else:
            max_single = _check_int(
                app_raw.get("max_single", args[amount_arg].max_val if amount_arg else 1),
                f"[verbs.{vname}.approval].max_single", lo=1, hi=MAX_SAFE_INT,
            )
            if app_mode == "threshold":
                auto_max = _check_int(app_raw.get("auto_max"), f"[verbs.{vname}.approval].auto_max", lo=0, hi=max_single)
            elif app_mode == "auto":
                auto_max = max_single
            else:
                auto_max = 0

        wrk_raw = _opt_table(vd, "worker", f"[verbs.{vname}.worker]")
        _reject_unknown_keys(wrk_raw, {"max_attempts"}, f"[verbs.{vname}.worker]")
        max_attempts = _check_int(wrk_raw.get("max_attempts", 3), f"[verbs.{vname}.worker].max_attempts", lo=1, hi=20)

        proj_raw = vd.get("projection")
        projection: ProjectionSpec | None = None
        if proj_raw is not None:
            if table_key is None or kind != "outbox":
                raise SpecError(f"[verbs.{vname}.projection]: only valid on table-bound outbox verbs")
            if not isinstance(proj_raw, dict):
                raise SpecError(f"[verbs.{vname}.projection] must be a table")
            _reject_unknown_keys(
                proj_raw,
                {"schema", "table", "uid_column", "subject_column", "amount_column", "ref_column"},
                f"[verbs.{vname}.projection]",
            )
            projection = ProjectionSpec(
                schema=_check_phys_ident(proj_raw.get("schema"), f"[verbs.{vname}.projection].schema"),
                table=_check_phys_ident(proj_raw.get("table"), f"[verbs.{vname}.projection].table"),
                uid_column=_check_phys_ident(proj_raw.get("uid_column", "action_uid"), f"[verbs.{vname}.projection].uid_column"),
                subject_column=_check_phys_ident(proj_raw.get("subject_column"), f"[verbs.{vname}.projection].subject_column"),
                amount_column=_check_phys_ident(proj_raw.get("amount_column"), f"[verbs.{vname}.projection].amount_column"),
                ref_column=_check_phys_ident(proj_raw.get("ref_column", "provider_ref"), f"[verbs.{vname}.projection].ref_column"),
            )
        req_proj_default = (balance is not None) or (projection is not None)
        requires_proj = vd.get("requires_projection", req_proj_default)
        if not isinstance(requires_proj, bool):
            raise SpecError(f"[verbs.{vname}].requires_projection: must be boolean")
        if balance is not None and not requires_proj:
            raise SpecError(f"[verbs.{vname}].requires_projection: must be true when a balance guard is declared")
        if kind == "hold" and requires_proj:
            raise SpecError(f"[verbs.{vname}].requires_projection: hold verbs do not track projections")
        if table_key is None and requires_proj:
            raise SpecError(f"[verbs.{vname}].requires_projection: a table-less verb has no binding to project into (W2 A20)")

        blocked_raw = _opt_list(vd, "blocked_by", f"[verbs.{vname}].blocked_by")
        blocked_by = tuple(_check_logical_key(b, f"[verbs.{vname}].blocked_by[{i}]") for i, b in enumerate(blocked_raw))
        if len(set(blocked_by)) != len(blocked_by):
            raise SpecError(f"[verbs.{vname}].blocked_by: duplicate hold verb entries")

        desc = vd.get("description", "")
        if not isinstance(desc, str) or len(desc) > 256:
            raise SpecError(f"[verbs.{vname}].description: must be string <= 256 chars")
        _check_no_dollar(desc, f"[verbs.{vname}].description")

        verbs[vname] = VerbSpec(
            name=vname, kind=kind, pool=pool_name, table_key=table_key,
            subject_arg=subject_arg, amount_arg=amount_arg, args=args,
            require=req_preds, balance=balance, blocked_by=blocked_by,
            approval_mode=app_mode, auto_max=auto_max, max_single=max_single,
            ttl_seconds=ttl_s, max_attempts=max_attempts,
            requires_projection=requires_proj, projection=projection, description=desc,
        )

    # Cross-check blocked_by references
    for vname, v in verbs.items():
        for hb in v.blocked_by:
            if hb not in verbs or verbs[hb].kind != "hold":
                raise SpecError(f"[verbs.{vname}].blocked_by: {hb!r} is not a declared hold verb")
            if verbs[hb].table_key != v.table_key:
                raise SpecError(
                    f"[verbs.{vname}].blocked_by: hold {hb!r} targets {verbs[hb].table_key!r}, not {v.table_key!r}"
                )

    # W10 AB-8: a floor's pending debits are reserved per balance column only, so a floor on a column a ceiling reads
    # as its `limit` or `used` is not coupled with that ceiling's pending credits; concurrent admissions overrun both.
    ceiling_cols = {(v.table_key, c) for v in verbs.values() if v.balance and v.balance.mode == "ceiling"
                    for c in (v.balance.used_or_balance_col, v.balance.limit_col)}
    for vname, v in sorted(verbs.items()):
        if v.balance and v.balance.mode == "floor" and (v.table_key, v.balance.used_or_balance_col) in ceiling_cols:
            raise SpecError(f"[verbs.{vname}.floor]: balance column {v.balance.used_or_balance_col!r} is a ceiling's "
                            "limit or used column on the same table; concurrent pending debits on it are not coupled")

    # 4. Projectors (enrolled existing app roles granted record_projection_v1 for specific bindings)
    projectors: dict[str, ProjectorSpec] = {}
    proj_raw_map = _opt_table(raw, "projectors", "[projectors]")
    for role_name, pd in sorted(proj_raw_map.items()):
        _check_phys_ident(role_name, f"[projectors.{role_name}]")
        if role_name in seen_role_names:
            raise SpecError(f"[projectors.{role_name}]: cannot enroll internal cage role as projector")
        if not isinstance(pd, dict):
            raise SpecError(f"[projectors.{role_name}] must be a table")
        _reject_unknown_keys(pd, {"bindings"}, f"[projectors.{role_name}]")
        b_list = pd.get("bindings")
        if not isinstance(b_list, list) or not b_list:
            raise SpecError(f"[projectors.{role_name}].bindings: non-empty list of table keys required")
        for bi, bk in enumerate(b_list):
            if not isinstance(bk, str) or bk not in tables:
                raise SpecError(f"[projectors.{role_name}].bindings[{bi}]: unknown table {bk!r}")
        projectors[role_name] = ProjectorSpec(role_name, tuple(sorted(set(b_list))))

    if journals and journals[0].owner in projectors:
        raise SpecError("[projectors]: the journal owner cannot also be an enrolled projector")

    # 5. Optional security-strict role limits ([roles.limits]) + inert auth marker roles ([roles].auth_marker_roles)
    role_limits: RoleLimitsSpec | None = None
    auth_markers: tuple[str, ...] = ()
    roles_raw = _opt_table(raw, "roles", "[roles]")
    if roles_raw:
        _reject_unknown_keys(roles_raw, {"limits", "auth_marker_roles"}, "[roles]")
        auth_markers = _parse_role_name_list(roles_raw.get("auth_marker_roles"), "[roles].auth_marker_roles",
                                             forbidden=seen_role_names | set(projectors))
        lim_raw = roles_raw.get("limits")
        if lim_raw is not None:
            if not isinstance(lim_raw, dict):
                raise SpecError("[roles.limits] must be a table")
            _reject_unknown_keys(
                lim_raw,
                {"max_password_validity", "max_password_validity_seconds", "connlimit"},
                "[roles.limits]",
            )
            if "max_password_validity" in lim_raw and "max_password_validity_seconds" in lim_raw:
                raise SpecError("[roles.limits]: specify only one of max_password_validity or max_password_validity_seconds")
            max_pv: int | None = None
            if "max_password_validity" in lim_raw:
                max_pv = _parse_validity_duration(lim_raw["max_password_validity"], "[roles.limits].max_password_validity")
            elif "max_password_validity_seconds" in lim_raw:
                max_pv = _parse_validity_duration(
                    lim_raw["max_password_validity_seconds"], "[roles.limits].max_password_validity_seconds"
                )
            cl_bounds: dict[str, tuple[int, int]] = {}
            cl_raw = lim_raw.get("connlimit")
            if cl_raw is not None:
                if not isinstance(cl_raw, dict):
                    raise SpecError("[roles.limits.connlimit] must be a table")
                _reject_unknown_keys(cl_raw, ALLOWED_ROLE_LIMIT_LANES, "[roles.limits.connlimit]")
                for lane, pair in sorted(cl_raw.items()):
                    if not isinstance(pair, list) or len(pair) != 2:
                        raise SpecError(f"[roles.limits.connlimit.{lane}]: must be [min, max]")
                    lo = _check_int(pair[0], f"[roles.limits.connlimit.{lane}][0]", lo=1, hi=10000)
                    hi = _check_int(pair[1], f"[roles.limits.connlimit.{lane}][1]", lo=lo, hi=10000)
                    cl_bounds[lane] = (lo, hi)
            if max_pv is not None or cl_bounds:
                role_limits = RoleLimitsSpec(max_password_validity_seconds=max_pv, connlimit_bounds=cl_bounds)

    delegation = _parse_delegation(raw.get("delegation"), "[delegation]")
    phantom = _parse_phantom(
        raw.get("phantom"),
        "[phantom]",
        role_prefix=role_prefix,
        tenancy=tenancy,
        tenant_type=tenant_type,
        require_obo=require_obo,
        bound_tables=tables,
        seen_role_names=seen_role_names,
    )
    if phantom is not None:
        # Sol P0-1: final role-disjointness pass across EVERY enrolled role lane vs all derived cage + phantom roles
        for proj_name in sorted(projectors):
            if proj_name in seen_role_names:
                raise SpecError(f"[projectors.{proj_name}]: cannot collide with a cage or phantom role")
        for tk, bt in sorted(tables.items()):
            if bt.owner in seen_role_names:
                raise SpecError(f"[tables.{tk}].owner: {bt.owner!r} cannot collide with a cage or phantom role")
        for j in journals:
            if j.owner in seen_role_names:
                raise SpecError(f"journal owner {j.owner!r} cannot collide with a cage or phantom role")
        for am in auth_markers:
            if am in seen_role_names:
                raise SpecError(f"[roles].auth_marker_roles: {am!r} cannot be a cage or phantom role")
        if PHANTOM_RESERVED_POOL in pools:
            raise SpecError(f"[pools.{PHANTOM_RESERVED_POOL}]: reserved pool name when [phantom] is enabled")
        for reserved_v in PHANTOM_SYNTHETIC_VERBS:
            if reserved_v in verbs:
                raise SpecError(f"[verbs.{reserved_v}]: reserved verb name when [phantom] is enabled")
            if reserved_v in seen_reader_names:
                raise SpecError(f"[tables.*.readers.{reserved_v}]: reserved name when [phantom] is enabled")
        pools[PHANTOM_RESERVED_POOL] = PoolSpec(
            name=PHANTOM_RESERVED_POOL,
            kind="outbox",
            unit="rows",
            window_seconds=phantom.pool.window_seconds,
            cap_units=phantom.pool.cap_rows,
            cap_count=phantom.pool.cap_proposals,
            override_max=phantom.pool.override_max,
            synthetic=True,
        )
        verbs[PHANTOM_VERB_APPLY] = VerbSpec(
            name=PHANTOM_VERB_APPLY,
            kind="outbox",
            pool=PHANTOM_RESERVED_POOL,
            table_key=None,
            subject_arg="draft_uid",
            amount_arg="row_count",
            args={
                "draft_uid": ArgSpec("draft_uid", "uuid"),
                "diff_sha256": ArgSpec("diff_sha256", "text", max_len=64),
                "row_count": ArgSpec("row_count", "int", min_val=1, max_val=phantom.max_rows),
                "summary": ArgSpec("summary", "text", max_len=256, default="", has_default=True),
            },
            require=(),
            balance=None,
            blocked_by=(),
            approval_mode="human",
            auto_max=0,
            max_single=phantom.max_rows,
            ttl_seconds=phantom.approval_ttl_seconds,
            max_attempts=phantom.max_attempts,
            requires_projection=False,
            projection=None,
            description="Apply an approved UNCOMMITTABLE phantom diff atomically with drift verification and undo journal.",
            synthetic=True,
        )
        verbs[PHANTOM_VERB_UNDO] = VerbSpec(
            name=PHANTOM_VERB_UNDO,
            kind="outbox",
            pool=PHANTOM_RESERVED_POOL,
            table_key=None,
            subject_arg="target_action_uid",
            amount_arg="row_count",
            args={
                "draft_uid": ArgSpec("draft_uid", "uuid"),
                "target_action_uid": ArgSpec("target_action_uid", "uuid"),
                "diff_sha256": ArgSpec("diff_sha256", "text", max_len=64),
                "row_count": ArgSpec("row_count", "int", min_val=1, max_val=phantom.max_rows),
                "reason": ArgSpec("reason", "text", max_len=256, default="", has_default=True),
            },
            require=(),
            balance=None,
            blocked_by=(),
            approval_mode="human",
            auto_max=0,
            max_single=phantom.max_rows,
            ttl_seconds=phantom.approval_ttl_seconds,
            max_attempts=phantom.max_attempts,
            requires_projection=False,
            projection=None,
            description="Replay the exact mechanical inverse of an executed phantom action with drift verification.",
            synthetic=True,
        )

    env_raw = _opt_table(raw, "environment", "[environment]")
    platform_admins: tuple[str, ...] = ()
    if env_raw:
        _reject_unknown_keys(env_raw, {"platform_admin_roles"}, "[environment]")
        ph_owners = {t.owner for t in phantom.tables.values()} if phantom else set()
        platform_admins = _parse_role_name_list(env_raw.get("platform_admin_roles"), "[environment].platform_admin_roles",
                                                forbidden=seen_role_names | set(projectors) | set(auth_markers)
                                                | {t.owner for t in tables.values()} | {j.owner for j in journals} | ph_owners)

    return CageSpec(
        spec_version=SPEC_VERSION,
        role_prefix=role_prefix,
        tenancy=tenancy,
        tenant_type=tenant_type,
        allow_global_approver=allow_global,
        require_on_behalf_of=require_obo,
        compat_v04=compat_v04,
        tables=tables,
        pools=pools,
        verbs=verbs,
        projectors=projectors,
        role_limits=role_limits,
        delegation=delegation,
        phantom=phantom,
        auth_marker_roles=auth_markers,
        platform_admin_roles=platform_admins,
        failover_policy=failover_policy,
    )


def _parse_role_name_list(raw: Any, path: str, *, forbidden: set[str]) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > 32:
        raise SpecError(f"{path}: must be a list of at most 32 role names")
    out: list[str] = []
    for i, name in enumerate(raw):
        rn = _check_phys_ident(name, f"{path}[{i}]")
        if len(rn.encode("utf-8")) > MAX_NAMEDATALEN:
            raise SpecError(f"{path}[{i}]: role name exceeds {MAX_NAMEDATALEN} bytes")
        if rn in forbidden:
            raise SpecError(f"{path}[{i}]: {rn!r} collides with a cage, projector, or bound-table owner role")
        if rn in out:
            raise SpecError(f"{path}[{i}]: duplicate role {rn!r}")
        out.append(rn)
    return tuple(sorted(out))


_WINDOWS_BY_SECONDS: dict[int, str] = {v: k for k, v in ALLOWED_WINDOWS.items()}


def parse_canonical_spec(canon: dict[str, Any]) -> CageSpec:
    """Decode `CageSpec.to_canonical()` (stored in `pgcage.lock/v7`) back into a `CageSpec` (Sol B04).

    Translates the canonical representation into the exact input grammar validated by `parse_spec_dict`,
    guaranteeing lossless round-trip and identical `spec_sha256`.
    """
    if not isinstance(canon, dict):
        raise SpecError("canonical spec must be an object")
    _reject_unknown_keys(canon, {"spec", "cage", "tables", "pools", "verbs", "projectors", "roles", "delegation",
                                 "environment", "phantom"}, "canonical")
    cage = canon.get("cage")
    if not isinstance(cage, dict):
        raise SpecError("canonical.cage must be an object")
    tenancy = cage.get("tenancy", "column")

    def _preds_list_to_dict(plist: Any, path: str) -> dict[str, dict[str, Any]]:
        if plist is None:
            return {}
        if not isinstance(plist, list):
            raise SpecError(f"{path}: must be a list")
        out: dict[str, dict[str, Any]] = {}
        for idx, item in enumerate(plist):
            if not isinstance(item, dict):
                raise SpecError(f"{path}[{idx}]: must be an object")
            col = item.get("column")
            op = item.get("op")
            if not isinstance(col, str) or not isinstance(op, str):
                raise SpecError(f"{path}[{idx}]: missing column/op")
            if op in ("is_null", "not_null"):
                out[col] = {op: True}
            elif op in ("in", "not_in"):
                out[col] = {op: item.get("values")}
            else:
                out[col] = {op: item.get("value")}
        return out

    raw_tables: dict[str, Any] = {}
    for tkey, td in _opt_table(canon, "tables", "canonical.tables").items():
        if not isinstance(td, dict):
            raise SpecError(f"canonical.tables.{tkey}: must be an object")
        t_out: dict[str, Any] = {
            "schema": td.get("schema"),
            "table": td.get("table"),
            "owner": td.get("owner"),
            "key": td.get("key_columns"),
            "columns": td.get("columns"),
        }
        if tenancy == "column":
            if td.get("global_read_only"):
                t_out["tenant"] = False
            else:
                t_out["tenant"] = td.get("tenant_column")
        if td.get("reader_role_override") is not None:
            t_out["reader_role"] = td["reader_role_override"]
        if "journal" in td:
            t_out["journal"] = td["journal"]
        r_out: dict[str, Any] = {}
        for rname, rd in _opt_table(td, "readers", f"canonical.tables.{tkey}.readers").items():
            if not isinstance(rd, dict):
                raise SpecError(f"canonical.tables.{tkey}.readers.{rname}: must be an object")
            r_item: dict[str, Any] = {
                "mode": rd.get("mode"),
                "max_limit": rd.get("max_limit"),
                "description": rd.get("description", ""),
            }
            if rd.get("mode") == "list" and rd.get("filters"):
                r_item["filters"] = rd["filters"]
            if rd.get("where"):
                r_item["where"] = _preds_list_to_dict(rd["where"], f"canonical.tables.{tkey}.readers.{rname}.where")
            r_out[rname] = r_item
        if r_out:
            t_out["readers"] = r_out
        raw_tables[tkey] = t_out

    raw_pools: dict[str, Any] = {}
    for pname, pd in _opt_table(canon, "pools", "canonical.pools").items():
        if not isinstance(pd, dict):
            raise SpecError(f"canonical.pools.{pname}: must be an object")
        p_out: dict[str, Any] = {
            "kind": pd.get("kind"),
            "unit": pd.get("unit"),
            "count": pd.get("cap_count"),
        }
        if pd.get("kind") != "hold":
            ws = pd.get("window_seconds")
            if not isinstance(ws, int) or isinstance(ws, bool) or ws not in _WINDOWS_BY_SECONDS:
                raise SpecError(f"canonical.pools.{pname}.window_seconds: invalid window {ws!r}")
            p_out["window"] = _WINDOWS_BY_SECONDS[ws]
            p_out["cap"] = pd.get("cap_units")
        if pd.get("override_max") is not None:
            p_out["override_max"] = pd["override_max"]
        raw_pools[pname] = p_out

    raw_verbs: dict[str, Any] = {}
    for vname, vd in _opt_table(canon, "verbs", "canonical.verbs").items():
        if not isinstance(vd, dict):
            raise SpecError(f"canonical.verbs.{vname}: must be an object")
        v_out: dict[str, Any] = {
            "kind": vd.get("kind"),
            "pool": vd.get("pool"),
            "requires_projection": vd.get("requires_projection"),
            "description": vd.get("description", ""),
        }
        if vd.get("table_key") is not None:
            v_out["table"] = vd["table_key"]
        if vd.get("subject_arg") is not None:
            v_out["subject_arg"] = vd["subject_arg"]
        if vd.get("amount_arg") is not None:
            v_out["amount_arg"] = vd["amount_arg"]
        a_out: dict[str, Any] = {}
        for aname, ad in _opt_table(vd, "args", f"canonical.verbs.{vname}.args").items():
            if not isinstance(ad, dict):
                raise SpecError(f"canonical.verbs.{vname}.args.{aname}: must be an object")
            a_item = {k: v for k, v in ad.items() if k != "name"}
            a_out[aname] = a_item
        if a_out:
            v_out["args"] = a_out
        if vd.get("require"):
            v_out["require"] = _preds_list_to_dict(vd["require"], f"canonical.verbs.{vname}.require")
        bal = vd.get("balance")
        if bal is not None:
            if not isinstance(bal, dict):
                raise SpecError(f"canonical.verbs.{vname}.balance: must be an object")
            if bal.get("mode") == "ceiling":
                v_out["ceiling"] = {"used": bal.get("used"), "limit": bal.get("limit")}
            elif bal.get("mode") == "floor":
                v_out["floor"] = {"balance": bal.get("balance"), "min_after": bal.get("min_after", 0)}
            else:
                raise SpecError(f"canonical.verbs.{vname}.balance.mode: invalid {bal.get('mode')!r}")
        if vd.get("blocked_by"):
            v_out["blocked_by"] = vd["blocked_by"]
        app_out: dict[str, Any] = {
            "mode": vd.get("approval_mode"),
            "ttl": vd.get("ttl_seconds"),
        }
        pool_unit = raw_pools.get(str(vd.get("pool")), {}).get("unit", "count")
        if pool_unit != "count":
            app_out["max_single"] = vd.get("max_single")
            if vd.get("approval_mode") == "threshold":
                app_out["auto_max"] = vd.get("auto_max")
        v_out["approval"] = app_out
        v_out["worker"] = {"max_attempts": vd.get("max_attempts")}
        if vd.get("projection") is not None:
            v_out["projection"] = vd["projection"]
        raw_verbs[vname] = v_out

    raw_projectors: dict[str, Any] = {}
    for pr_name, prd in _opt_table(canon, "projectors", "canonical.projectors").items():
        if not isinstance(prd, dict):
            raise SpecError(f"canonical.projectors.{pr_name}: must be an object")
        raw_projectors[pr_name] = {"bindings": prd.get("bindings")}

    raw_spec: dict[str, Any] = {
        "spec": canon.get("spec"),
        "cage": dict(cage),
        "tables": raw_tables,
        "pools": raw_pools,
        "verbs": raw_verbs,
        "projectors": raw_projectors,
    }
    if "roles" in canon and canon["roles"] is not None:
        raw_spec["roles"] = canon["roles"]
    if "delegation" in canon and canon["delegation"] is not None:
        raw_spec["delegation"] = canon["delegation"]
    if "phantom" in canon and canon["phantom"] is not None:
        raw_spec["phantom"] = canon["phantom"]
    if "environment" in canon and canon["environment"] is not None:
        raw_spec["environment"] = canon["environment"]
    return parse_spec_dict(raw_spec)


def load_spec(path: str | Path) -> CageSpec:
    p = Path(path)
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise SpecError(f"cannot load spec {p}: {exc}") from exc
    return parse_spec_dict(data)


def load_preset(name: str) -> CageSpec:
    if name not in PRESET_NAMES:
        raise SpecError(f"unknown preset {name!r} (available: {', '.join(PRESET_NAMES)})")
    text = importlib.resources.files("pgcage.presets").joinpath(f"{name}.toml").read_text(encoding="utf-8")
    return parse_spec_dict(tomllib.loads(text))


def preset_toml_text(name: str) -> str:
    if name not in PRESET_NAMES:
        raise SpecError(f"unknown preset {name!r} (available: {', '.join(PRESET_NAMES)})")
    return importlib.resources.files("pgcage.presets").joinpath(f"{name}.toml").read_text(encoding="utf-8")


def build_descriptor(spec: CageSpec, *, compiled_sha256: str, spec_rev: int = 1,
                     col_types: dict[str, dict[str, str]] | None = None) -> dict[str, Any]:
    """Build the reviewed local `pgcage.descriptor.json` consumed by `pgcage mcp` (GD-08).

    Contains zero secrets, DSNs, or raw SQL; every schema is derived strictly from `spec`.
    """
    col_types = col_types or {}
    tools: list[dict[str, Any]] = []

    def _mask_json_schema(col_pg_type: str | None, mask: str) -> dict[str, Any]:
        if mask == "redact":
            return {"type": ["boolean", "null"]}
        if mask == "year":
            return {"type": ["integer", "null"]}
        if mask in ("email", "last4"):
            return {"type": ["string", "null"]}
        t = col_pg_type or "text"
        if t in ("smallint", "integer", "bigint"):
            return {"type": ["integer", "string", "null"]}
        if t == "boolean":
            return {"type": ["boolean", "null"]}
        return {"type": ["string", "null"]}

    for tkey, tbl in sorted(spec.tables.items()):
        t_types = col_types.get(tkey, {})
        row_props = {
            c: _mask_json_schema(t_types.get(c), mask)
            for c, mask in sorted(tbl.columns.items())
        }
        row_schema = {
            "type": "object",
            "properties": row_props,
            "required": sorted(tbl.columns.keys()),
            "additionalProperties": False,
        }
        for rname, r in sorted(tbl.readers.items()):
            if r.mode == "get":
                key_props = {
                    kc: {"type": "string", "minLength": 1, "maxLength": 256}
                    for kc in tbl.requester_key_columns
                }
                tools.append({
                    "name": rname,
                    "kind": "reader",
                    "mode": "get",
                    "table_key": tkey,
                    "scope": r.scope,
                    "description": r.description or f"Read one masked row from {tkey}.",
                    "inputSchema": {
                        "type": "object",
                        "properties": key_props,
                        "required": list(tbl.requester_key_columns),
                        "additionalProperties": False,
                    },
                    "outputSchema": {
                        "type": "object",
                        "properties": {"ok": {"type": "boolean"}, "row": row_schema},
                        "required": ["ok", "row"],
                        "additionalProperties": False,
                    },
                    "annotations": {
                        "readOnlyHint": True, "destructiveHint": False,
                        "idempotentHint": True, "openWorldHint": False,
                    },
                })
            else:
                list_props: dict[str, Any] = {
                    "limit": {"type": "integer", "minimum": 1, "maximum": r.max_limit},
                    # W4 (Fable F7 / Sol A11): `next_after` is either the plain key object or the opaque
                    # `{"_cursor": <base64>}` the SQL emits for long/unsafe text keys (accepted up to 4096 octets).
                    "after": {
                        "type": "object",
                        "properties": {"_cursor": {"type": "string", "minLength": 1, "maxLength": 4096}},
                        "additionalProperties": {"type": "string", "maxLength": 256},
                    },
                }
                for fc in r.filters:
                    list_props[fc] = {"type": "string", "maxLength": 256}
                tools.append({
                    "name": rname,
                    "kind": "reader",
                    "mode": "list",
                    "table_key": tkey,
                    "scope": r.scope,
                    "description": r.description or f"List masked rows from {tkey}.",
                    "inputSchema": {
                        "type": "object",
                        "properties": list_props,
                        "additionalProperties": False,
                    },
                    "outputSchema": {
                        "type": "object",
                        "properties": {
                            "ok": {"type": "boolean"},
                            "rows": {"type": "array", "items": row_schema},
                            "count": {"type": "integer"},
                            "next_after": {"type": ["object", "null"]},
                        },
                        "required": ["ok", "rows", "count"],
                        "additionalProperties": False,
                    },
                    "annotations": {
                        "readOnlyHint": True, "destructiveHint": False,
                        "idempotentHint": True, "openWorldHint": False,
                    },
                })

    for vname, v in sorted(spec.verbs.items()):
        props: dict[str, Any] = {
            "operation_id": {
                "type": "string", "minLength": 8, "maxLength": 64, "pattern": "^[A-Za-z0-9_-]{8,64}$",
                "description": "Stable caller-chosen idempotency key.",
            },
        }
        req = ["operation_id"]
        if v.table_key is not None:
            tbl = spec.tables[v.table_key]
            subj_props = {
                kc: {"type": "string", "minLength": 1, "maxLength": 256}
                for kc in tbl.requester_key_columns
            }
            props["subject"] = {
                "type": "object",
                "properties": subj_props,
                "required": list(tbl.requester_key_columns),
                "additionalProperties": False,
            }
            req.append("subject")
        arg_props: dict[str, Any] = {}
        arg_req: list[str] = []
        for aname, a in sorted(v.args.items()):
            if a.type == "int":
                arg_props[aname] = {"type": "integer", "minimum": a.min_val, "maximum": a.max_val}
            elif a.type == "text":
                arg_props[aname] = {"type": "string", "maxLength": a.max_len}
            elif a.type == "enum":
                arg_props[aname] = {"type": "string", "enum": list(a.values)}
            elif a.type == "bool":
                arg_props[aname] = {"type": "boolean"}
            elif a.type == "uuid":
                arg_props[aname] = {"type": "string", "format": "uuid", "minLength": 36, "maxLength": 36}
            elif a.type == "format":
                # W4 (Neon A-08): advertise the exact compiled `_arg_fmt` regex (byte-aligned FORMAT_REGEXES).
                arg_props[aname] = {"type": "string", "minLength": 1, "maxLength": a.max_len,
                                    "pattern": FORMAT_REGEXES[a.fmt].pattern, "x-pgcage-format": a.fmt}
            if not a.has_default:
                arg_req.append(aname)
        props["args"] = {
            "type": "object",
            "properties": arg_props,
            "required": arg_req,
            "additionalProperties": False,
        }
        if arg_req:
            req.append("args")
        pool = spec.pools[v.pool]
        tools.append({
            "name": vname,
            "kind": "verb",
            "verb_kind": v.kind,
            "pool": v.pool,
            "table_key": v.table_key,
            "scope": v.agent_scope,
            "description": v.description or f"Submit idempotent {vname} request.",
            "inputSchema": {
                "type": "object",
                "properties": props,
                "required": req,
                "additionalProperties": False,
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "ok": {"type": "boolean"},
                    "status": {"type": "string"},
                    "action_id": {"type": "integer"},
                    "action_uid": {"type": "string"},
                    "verb": {"type": "string"},
                    "pool": {"type": "string"},
                    "action_status": {"type": "string"},
                    "external_ref": {"type": ["string", "null"]},
                    # W2 (W1-04 P0-1): delegated replies carry NULL counts / an unset local slice, plus the
                    # budget scope and depth; the reviewed descriptor must validate them (additionalProperties=false).
                    "budget_used_units": {"type": ["integer", "null"]},
                    "budget_cap_units": {"type": ["integer", "null"]},
                    "budget_used_count": {"type": ["integer", "null"]},
                    "budget_cap_count": {"type": ["integer", "null"]},
                    "budget_scope": {"type": "string", "enum": ["delegation_subtree"]},
                    "delegation_depth": {"type": "integer", "minimum": 1, "maximum": DELEGATION_HARD_MAX_DEPTH},
                    "expires_at": {"type": ["string", "null"]},
                },
                "required": ["ok", "status", "action_id", "action_uid"],
                "additionalProperties": False,
            },
            "annotations": {
                "readOnlyHint": False,
                "destructiveHint": pool.unit != "count",
                "idempotentHint": True,
                "openWorldHint": False,
            },
        })

    return {
        "format": "pgcage.descriptor/v1",
        "wire_version": WIRE_VERSION,
        "spec_sha256": spec.spec_sha256,
        "compiled_sha256": compiled_sha256,
        "spec_rev": spec_rev,
        "role_prefix": spec.role_prefix,
        "tenancy": spec.tenancy,
        "tools": tools,
        "delegation": (
            {"enabled": True, **{k: v for k, v in spec.delegation.to_canonical().items() if k != "enabled"}}
            if spec.delegation_enabled and spec.delegation is not None else {"enabled": False}
        ),
        "worst_case": _descriptor_worst_case(spec),
    }


def _verb_auto_units(v: VerbSpec, pool: PoolSpec) -> int:
    """Largest single amount of `v` admitted with no human (0 = always waits for a human)."""
    if v.approval_mode == "human":
        return 0
    if pool.unit == "count" or v.amount_arg is None:
        return 1
    return v.max_single if v.approval_mode == "auto" else min(v.auto_max, v.max_single)


def _descriptor_worst_case(spec: CageSpec) -> dict[str, Any]:
    """Static per-pool worst-case summary (spec defaults; `pgcage try` renders the full Worst-Case Card)."""
    pools: list[dict[str, Any]] = []
    for pname, pool in sorted(spec.pools.items()):
        verbs = [v for _, v in sorted(spec.verbs.items()) if v.pool == pname]
        if not verbs:
            continue
        best_auto = max((_verb_auto_units(v, pool) for v in verbs), default=0)
        if pool.kind == "hold":
            ceiling = pool.cap_count
            no_human = pool.cap_count if best_auto > 0 else 0
        else:
            ceiling = pool.cap_units
            no_human = min(pool.cap_units, pool.cap_count * best_auto)
        pools.append({
            "pool": pname, "kind": pool.kind, "unit": pool.unit, "window_seconds": pool.window_seconds,
            "cap_units": pool.cap_units, "cap_count": pool.cap_count, "override_max": pool.override_max,
            "ceiling_units": ceiling, "no_human_units": no_human,
            "verbs": [v.name for v in verbs],
        })
    return {
        "format": "pgcage.descriptor_worstcase/v1",
        "basis": "spec defaults per tenant; admin tenant overrides may raise caps"
                 + (" up to each pool's override_max" if any(p.override_max is not None for p in spec.pools.values())
                    else " (unbounded where override_max is unset)"),
        "pools": pools,
    }

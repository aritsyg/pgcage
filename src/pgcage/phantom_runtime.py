"""UNCOMMITTABLE (`pgcage phantom`, Mode B) Python runtime SDK.

Provides four strict-lane runtime components matching pgcage's role separation:
- `PhantomDraftSession`: runs arbitrary SQL as `<prefix>_phantom_<name>` inside a
  guaranteed-uncommittable transaction (preview, status, rollback, intentional commit refusal).
- `PhantomClient`: runs on the `<prefix>_exec` lane with an agent grant token to propose signed
  draft envelopes (`phantom_propose_v1` + frozen `submit_v1`) and server-side atomic undos
  (`phantom_undo_propose_v1` + frozen `submit_v1`).
- `PhantomApprover`: runs on the `<prefix>_approver` lane with an approver grant token to inspect
  masked diffs (`phantom_draft_v1`), decide with exact `expected_display_digest` (`decide_v1`),
  and browse applied/undone history (`phantom_history_v1`).
- `PhantomWorker`: runs on the `<prefix>_worker` lane to claim approved `phantom_apply` /
  `phantom_undo` actions (`claim_v1`), execute `phantom_apply_v1` + frozen `finish_v1` in a
  SINGLE atomic READ COMMITTED transaction, and cleanly settle deterministic refusals via
  `fail_v1(..., uncertain=False)`.

Plus `race_compare`: runs multiple candidate SQL scripts in parallel uncommittable sessions so
humans or orchestrators can inspect every resulting masked diff before proposing the winner.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import math
import os
import re
import secrets
import stat
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg
from psycopg.errors import error_from_result
from psycopg.pq import ExecStatus, Format, TransactionStatus

from .error_codes import classify_psycopg_error, sanitize_text_line
from .v5_runtime import CommitOutcomeUnknown, connection_lost

__all__ = [
    "DETERMINISTIC_APPLY_ERRORS",
    "PhantomApprover",
    "PhantomClient",
    "PhantomDraftSession",
    "PhantomSqlProvenanceStore",
    "PhantomWorker",
    "classify_sql_tx_control",
    "format_sql_preview",
    "race_compare",
]


def _decode_pg_unicode_ident(raw: str, esc: str = "\\") -> str:
    """Decode PostgreSQL U&\"...\" Unicode escape sequences (\\xxxx, \\+xxxxxx, and doubled escape)."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == esc:
            if i + 1 < n and raw[i + 1] == esc:
                out.append(esc)
                i += 2
                continue
            if i + 2 < n and raw[i + 1] == "+" and i + 8 <= n:
                hx = raw[i + 2 : i + 8]
                try:
                    out.append(chr(int(hx, 16)))
                    i += 8
                    continue
                except ValueError:
                    pass
            if i + 5 <= n:
                hx = raw[i + 1 : i + 5]
                try:
                    out.append(chr(int(hx, 16)))
                    i += 5
                    continue
                except ValueError:
                    pass
        out.append(raw[i])
        i += 1
    return "".join(out)


def _tokenize_sql_head(sql_text: str, max_tokens: int = 12) -> list[tuple[str, str]]:
    """Lex the leading tokens of a PostgreSQL statement (skipping `--` and nested `/*...*/` comments).

    Handles bare keywords/identifiers, `"..."` double-quoted identifiers, `U&"..."` (with optional `UESCAPE`),
    single-quoted strings, dollar-quoted strings, and punctuation (`;`). Returns `(kind, value)` pairs where
    `kind` is `'word'`, `'ident'`, `'str'`, or `'punct'`.
    """
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(sql_text)
    while i < n and len(tokens) < max_tokens:
        ch = sql_text[i]
        if ch.isspace():
            i += 1
            continue
        # Line comment --...\n
        if ch == "-" and i + 1 < n and sql_text[i + 1] == "-":
            nl = sql_text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        # Nested block comment /* ... */
        if ch == "/" and i + 1 < n and sql_text[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if i + 1 < n and sql_text[i] == "/" and sql_text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif i + 1 < n and sql_text[i] == "*" and sql_text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue
        # Unicode-escaped identifier U&"..." [UESCAPE 'x']
        if ch in ("u", "U") and i + 2 < n and sql_text[i + 1] == "&" and sql_text[i + 2] == '"':
            i += 3
            buf: list[str] = []
            while i < n:
                if sql_text[i] == '"':
                    if i + 1 < n and sql_text[i + 1] == '"':
                        buf.append('"')
                        i += 2
                        continue
                    i += 1
                    break
                buf.append(sql_text[i])
                i += 1
            raw_u = "".join(buf)
            # Peek for optional UESCAPE 'x'
            j = i
            while j < n and sql_text[j].isspace():
                j += 1
            esc = "\\"
            if sql_text[j : j + 7].upper() == "UESCAPE":
                k = j + 7
                while k < n and sql_text[k].isspace():
                    k += 1
                if k + 2 < n and sql_text[k] == "'" and sql_text[k + 2] == "'":
                    esc = sql_text[k + 1]
                    i = k + 3
            tokens.append(("ident", _decode_pg_unicode_ident(raw_u, esc)))
            continue
        # Double-quoted identifier "..."
        if ch == '"':
            i += 1
            buf = []
            while i < n:
                if sql_text[i] == '"':
                    if i + 1 < n and sql_text[i + 1] == '"':
                        buf.append('"')
                        i += 2
                        continue
                    i += 1
                    break
                buf.append(sql_text[i])
                i += 1
            tokens.append(("ident", "".join(buf)))
            continue
        # Single-quoted string literal ('...' or E'...')
        if ch == "'" or (ch in ("e", "E") and i + 1 < n and sql_text[i + 1] == "'"):
            is_esc = ch in ("e", "E")
            i += 2 if is_esc else 1
            while i < n:
                if is_esc and sql_text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sql_text[i] == "'":
                    if i + 1 < n and sql_text[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            tokens.append(("str", ""))
            continue
        # Dollar-quoted string literal
        if ch == "$":
            m_dq = re.match(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$", sql_text[i:])
            if m_dq:
                tag = m_dq.group(0)
                end_pos = sql_text.find(tag, i + len(tag))
                i = n if end_pos == -1 else end_pos + len(tag)
                tokens.append(("str", ""))
                continue
        # Bare word / keyword
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (sql_text[j].isalnum() or sql_text[j] in ("_", "$")):
                j += 1
            tokens.append(("word", sql_text[i:j].lower()))
            i = j
            continue
        # Punctuation / other single char
        tokens.append(("punct", ch))
        i += 1
    return tokens


def classify_sql_tx_control(sql_text: str) -> str | None:
    """Classify leading PostgreSQL transaction-control / role-altering statements using a real comment-aware lexer.

    Returns:
      - `'FORBIDDEN'` for 2PC (`PREPARE TRANSACTION`, `COMMIT/ROLLBACK PREPARED`), chained transactions
        (`... AND [NO] CHAIN`), operations targeting internal `_ph_sp_*` / `_ph_prev_*` savepoints
        (bare, double-quoted, or `U&"..."` Unicode-quoted), or `ALTER ROLE/USER` self-lockout.
      - `'COMMIT'` for plain `COMMIT [WORK|TRANSACTION]` / `END [WORK|TRANSACTION]`.
      - `'ROLLBACK'` for plain `ROLLBACK [WORK|TRANSACTION]` / `ABORT [WORK|TRANSACTION]`.
      - `None` for all other statements.
    """
    toks = _tokenize_sql_head(sql_text, max_tokens=12)
    if not toks:
        return None
    words = [v.lower() if k == "word" else v for k, v in toks]
    w0 = words[0] if toks[0][0] == "word" else ""
    w1 = words[1] if len(toks) > 1 and toks[1][0] == "word" else ""
    w2 = words[2] if len(toks) > 2 and toks[2][0] == "word" else ""

    # 2PC: PREPARE TRANSACTION / COMMIT PREPARED / ROLLBACK PREPARED
    if w0 == "prepare" and w1 == "transaction":
        return "FORBIDDEN"
    if w0 in ("commit", "rollback") and w1 == "prepared":
        return "FORBIDDEN"
    # Self-lockout / role mutation: ALTER ROLE / ALTER USER
    if w0 == "alter" and w1 in ("role", "user"):
        return "FORBIDDEN"

    # Savepoint operations targeting broker-owned _ph_sp_* / _ph_prev_* names (bare or quoted/Unicode!)
    sp_target: str | None = None
    if w0 == "savepoint" and len(toks) > 1 and toks[1][0] in ("word", "ident"):
        sp_target = toks[1][1].lower()
    elif w0 == "release":
        if w1 == "savepoint" and len(toks) > 2 and toks[2][0] in ("word", "ident"):
            sp_target = toks[2][1].lower()
        elif len(toks) > 1 and toks[1][0] in ("word", "ident"):
            sp_target = toks[1][1].lower()
    elif w0 == "rollback":
        idx = 2 if w1 in ("work", "transaction") else 1
        if idx < len(toks) and toks[idx] == ("word", "to"):
            idx += 1
            if idx < len(toks) and toks[idx] == ("word", "savepoint"):
                idx += 1
            if idx < len(toks) and toks[idx][0] in ("word", "ident"):
                sp_target = toks[idx][1].lower()
    if sp_target is not None and (sp_target.startswith("_ph_sp_") or sp_target.startswith("_ph_prev_")):
        return "FORBIDDEN"

    # COMMIT / END / ROLLBACK / ABORT [WORK|TRANSACTION] [AND [NO] CHAIN]
    if w0 in ("commit", "end", "rollback", "abort"):
        idx = 2 if w1 in ("work", "transaction") else 1
        if idx < len(toks) and toks[idx] == ("word", "and"):
            return "FORBIDDEN"
        if idx == len(toks) or (idx == len(toks) - 1 and toks[idx] == ("punct", ";")):
            return "COMMIT" if w0 in ("commit", "end") else "ROLLBACK"
        # Reject any unexpected trailing tokens on PREPARE/CHAIN/etc. if they contain 'chain' or 'prepared'
        if any(k == "word" and v in ("chain", "prepared") for k, v in toks[1:]):
            return "FORBIDDEN"
    # Defensive check: e.g. w0=='prepare' followed by 'transaction' skipped above? Already handled.
    _ = w2
    return None

# Errors raised by `phantom_apply_v1` that are permanent for a given draft/action and should
# immediately settle the action as FAILED (`p_permanent=True, p_uncertain=False`).
DETERMINISTIC_APPLY_ERRORS: frozenset[str] = frozenset({
    "PHANTOM_DRIFT",
    "PHANTOM_REPLAY_DIVERGED",
    "PHANTOM_REPLAY_CONFLICT",
    "PHANTOM_DRAFT_EXPIRED",
    "PHANTOM_ALREADY_UNDONE",
    "PHANTOM_TENANT_SCOPE",
    "PHANTOM_DRAFT_MISMATCH",
    "PHANTOM_INVALID_PLAN",
    "PHANTOM_TABLE_FORBIDDEN",
    "PHANTOM_ACTOR_MISMATCH",
    "PHANTOM_ROLE_SWITCH",
    "PHANTOM_TX_LIMIT",
    "PHANTOM_EMPTY_DIFF",
    "PHANTOM_UNDO_BIJECTION",
    "PHANTOM_ROW_BUDGET",
    "PHANTOM_ROW_TOO_LARGE",
    "PHANTOM_BYTE_BUDGET",
    "PHANTOM_OP_FORBIDDEN",
    "PHANTOM_TRUNCATE",
    "PHANTOM_UNREADABLE_VALUE",
    "PHANTOM_IDENTITY_ALWAYS_UPDATE",
    "PHANTOM_PK_UPDATE_FORBIDDEN",
    "PHANTOM_REPLAY_ORDER_UNSUPPORTED",
})

# Neon P2-6 + Neon P2-5: exclude EXPLAIN ... ANALYZE/ANALYSE (which executes DML!) from read-only classification
_READ_ONLY_HEAD_RE = re.compile(
    r"^\s*(?:SELECT|SHOW|TABLE|VALUES|EXPLAIN(?![\s\S]*\bANALY[ZS]E\b))\b",
    re.IGNORECASE,
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_OP_ID_RE = re.compile(r"[A-Za-z0-9_-]{8,64}")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

DEFAULT_MAX_SQL_PROVENANCE_ENTRIES = 256
DEFAULT_MAX_SQL_PROVENANCE_CHARS = 4096
_MAX_SQL_PROVENANCE_FILE_BYTES = 16_384
_MAX_SESSION_SQL_STATEMENTS = 64
_MAX_SESSION_SQL_CHARS = 8192
_SQL_TRUNC_MARKER = "\n-- [truncated]"


def format_sql_preview(sql_or_stmts: str | list[str] | tuple[str, ...], *, max_chars: int = DEFAULT_MAX_SQL_PROVENANCE_CHARS) -> str:
    """Normalize and bound untrusted SQL statements into a display-safe plain-text provenance preview."""
    cap = max(64, min(int(max_chars), 16_384))
    if isinstance(sql_or_stmts, str):
        raw = sql_or_stmts.replace("\x00", "").strip()
    else:
        parts: list[str] = []
        for s in sql_or_stmts:
            if not isinstance(s, str):
                continue
            cleaned = s.replace("\x00", "").strip()
            if not cleaned:
                continue
            parts.append(cleaned.rstrip(";").rstrip() + ";")
        raw = "\n".join(parts)
    if not raw:
        return ""
    if len(raw) <= cap:
        return raw
    keep = max(1, cap - len(_SQL_TRUNC_MARKER))
    return raw[:keep].rstrip() + _SQL_TRUNC_MARKER


class PhantomSqlProvenanceStore:
    """Bounded, symlink-safe SQL provenance sidecar keyed strictly by canonical UUID (`action_uid` / `draft_uid`).

    Stores untrusted SQL text OUTSIDE the frozen `phantom_apply` SQL wire contract so `spec.py`,
    `submit_v1`, and `display_digest` anti-TOCTOU verification stay 100% untouched while the Review
    UI can show a collapsible `View SQL (untrusted)` preview strictly via `textContent`.
    """

    def __init__(
        self,
        *,
        storage_dir: str | Path | None = None,
        max_entries: int = DEFAULT_MAX_SQL_PROVENANCE_ENTRIES,
        max_chars: int = DEFAULT_MAX_SQL_PROVENANCE_CHARS,
    ) -> None:
        self._storage_dir = Path(storage_dir) if storage_dir is not None else None
        self._max_entries = max(1, min(int(max_entries), 2048))
        self._max_chars = max(64, min(int(max_chars), 16_384))
        self._lock = threading.Lock()
        self._cache: OrderedDict[str, str] = OrderedDict()

    @property
    def storage_dir(self) -> Path | None:
        return self._storage_dir

    @staticmethod
    def _norm_uid(val: str | None) -> str | None:
        if not isinstance(val, str):
            return None
        s = val.strip()
        if not _UUID_RE.fullmatch(s):
            return None
        return s.lower()

    def _ensure_safe_dir(self, *, create: bool) -> Path | None:
        d = self._storage_dir
        if d is None:
            return None
        try:
            st = os.lstat(d)
        except FileNotFoundError:
            if not create:
                return None
            # Refuse any symlinked parent leaf where possible; create strictly mode 0700.
            d.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.mkdir(d, 0o700)
            except FileExistsError:
                pass
            try:
                st = os.lstat(d)
            except OSError:
                return None
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return None
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            return None
        return d

    def _write_disk_entry(self, d: Path, uid: str, text: str) -> None:
        target = d / f"{uid}.sql"
        try:
            st_t = os.lstat(target)
            if stat.S_ISLNK(st_t.st_mode) or not stat.S_ISREG(st_t.st_mode):
                return
        except FileNotFoundError:
            pass
        except OSError:
            return
        tmp = d / f".tmp-{uid}-{secrets.token_hex(6)}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        data = text.encode("utf-8")
        try:
            fd = os.open(tmp, flags, 0o600)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
            os.replace(tmp, target)
        except OSError:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            return
        self._prune_disk(d)

    def _prune_disk(self, d: Path) -> None:
        try:
            entries: list[tuple[float, Path]] = []
            for p in d.iterdir():
                if not p.name.endswith(".sql"):
                    continue
                stem = p.name[:-4]
                if not _UUID_RE.fullmatch(stem):
                    continue
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                    entries.append((st.st_mtime, p))
            if len(entries) <= self._max_entries:
                return
            entries.sort(key=lambda pair: pair[0])
            for _, victim in entries[: len(entries) - self._max_entries]:
                try:
                    os.unlink(victim)
                except OSError:
                    pass
        except OSError:
            pass

    def _read_disk_entry(self, d: Path, uid: str) -> str | None:
        target = d / f"{uid}.sql"
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target, flags)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None
            if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                return None
            if st.st_size <= 0 or st.st_size > _MAX_SQL_PROVENANCE_FILE_BYTES:
                return None
            chunks: list[bytes] = []
            rem = _MAX_SQL_PROVENANCE_FILE_BYTES + 1
            while rem > 0:
                chunk = os.read(fd, min(4096, rem))
                if not chunk:
                    break
                chunks.append(chunk)
                rem -= len(chunk)
            raw = b"".join(chunks)
            if len(raw) > _MAX_SQL_PROVENANCE_FILE_BYTES:
                return None
        except OSError:
            return None
        finally:
            os.close(fd)
        text = format_sql_preview(raw.decode("utf-8", errors="replace"), max_chars=self._max_chars)
        return text or None

    def record(
        self,
        sql_text: str,
        *,
        action_uid: str | None = None,
        draft_uid: str | None = None,
    ) -> str | None:
        """Record bounded untrusted SQL provenance under `action_uid` and/or `draft_uid`."""
        cleaned = format_sql_preview(sql_text, max_chars=self._max_chars)
        if not cleaned:
            return None
        keys = [k for k in (self._norm_uid(action_uid), self._norm_uid(draft_uid)) if k is not None]
        if not keys:
            return None
        with self._lock:
            for k in keys:
                self._cache[k] = cleaned
                self._cache.move_to_end(k)
            while len(self._cache) > self._max_entries:
                self._cache.popitem(last=False)
            d = self._ensure_safe_dir(create=True)
            if d is not None:
                for k in keys:
                    self._write_disk_entry(d, k, cleaned)
        return cleaned

    def lookup(
        self,
        *,
        action_uid: str | None = None,
        draft_uid: str | None = None,
    ) -> str | None:
        """Look up bounded untrusted SQL provenance by `action_uid` or `draft_uid`."""
        keys = [k for k in (self._norm_uid(action_uid), self._norm_uid(draft_uid)) if k is not None]
        if not keys:
            return None
        with self._lock:
            for k in keys:
                val = self._cache.get(k)
                if val is not None:
                    self._cache.move_to_end(k)
                    return val
            d = self._ensure_safe_dir(create=False)
            if d is not None:
                for k in keys:
                    val = self._read_disk_entry(d, k)
                    if val is not None:
                        self._cache[k] = val
                        self._cache.move_to_end(k)
                        while len(self._cache) > self._max_entries:
                            self._cache.popitem(last=False)
                        return val
        return None


def _extract_pgcage_code(exc: BaseException) -> str:
    if isinstance(exc, psycopg.Error):
        raw = str(exc)
        diag = getattr(exc, "diag", None)
        schema_nm = getattr(diag, "schema_name", None)
        table_nm = getattr(diag, "table_name", None)
        con_nm = getattr(diag, "constraint_name", None)
        # Sol P1-4: classify constraint violations strictly by structured PostgreSQL diagnostic identity
        # (never substring-matching error message text so app FK names can never masquerade as ledger bijection!)
        if exc.sqlstate == "23503":
            if (
                schema_nm == "pgcage"
                and table_nm in ("actions", "phantom_undo_journal")
                and con_nm in ("actions_phantom_undo_fk", "phantom_undo_journal_action_fk")
            ):
                return "PHANTOM_UNDO_BIJECTION"
            if schema_nm != "pgcage":
                return "PHANTOM_REPLAY_CONFLICT"
        if exc.sqlstate in ("23505", "23514", "23502", "23P01"):
            if schema_nm and schema_nm != "pgcage":
                return "PHANTOM_REPLAY_CONFLICT"
        info = classify_psycopg_error(exc)
        err = info.get("error") if isinstance(info, dict) else None
        if isinstance(err, str) and err and err not in ("UNKNOWN", "DATABASE_ERROR"):
            return err
        # Check for PHANTOM_* custom error code at start of primary message
        first = raw.splitlines()[0].strip() if raw else ""
        if first:
            tok = first.split()[0].rstrip(":")
            if tok.startswith("PHANTOM_") or tok in ("WRONG_PRINCIPAL", "ISOLATION", "CONFLICT", "PAUSED", "BAD_ARGS"):
                return tok
        if isinstance(err, str) and err:
            return err
    msg = str(exc).splitlines()[0].strip() if str(exc) else ""
    if msg:
        return msg.split()[0].rstrip(":")
    return type(exc).__name__


def _safe_pg_error_text(exc: BaseException) -> str:
    if isinstance(exc, psycopg.Error):
        info = classify_psycopg_error(exc)
        if isinstance(info, dict):
            code = _extract_pgcage_code(exc)
            sqlstate = str(info.get("sqlstate") or exc.sqlstate or "ERROR")
            hint = str(info.get("hint") or "").strip()
            if hint:
                return sanitize_text_line(f"{code} ({sqlstate}): {hint}", 240)
            return sanitize_text_line(f"{code} ({sqlstate})", 240)
    first = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
    return sanitize_text_line(first, 240)


def _sanitize_nonfinite(val: Any) -> Any:
    """Recursively convert non-finite floats (NaN/±Infinity) to strings for strict RFC 8259 JSON (Sol P1-10 / Neon P2-5)."""
    if isinstance(val, float):
        return val if math.isfinite(val) else str(val)
    if isinstance(val, list):
        return [_sanitize_nonfinite(x) for x in val]
    if isinstance(val, tuple):
        return [_sanitize_nonfinite(x) for x in val]
    if isinstance(val, dict):
        return {k: _sanitize_nonfinite(v) for k, v in val.items()}
    return val


def _json_byte_len(val: Any) -> int:
    """Exact UTF-8 byte length of strict `json.dumps(val, ensure_ascii=True, default=str, allow_nan=False)`."""
    return len(json.dumps(val, ensure_ascii=True, default=str, allow_nan=False).encode("utf-8"))


def _bound_cell(val: Any, max_cell_bytes: int) -> tuple[Any, int, bool]:
    val = _sanitize_nonfinite(val)
    if val is None or isinstance(val, (bool, int, float)):
        return val, _json_byte_len(val), False
    if isinstance(val, (bytes, bytearray, memoryview)):
        raw = bytes(val)
        hx = raw[: max_cell_bytes // 2].hex()
        if len(raw) * 2 > max_cell_bytes:
            out = f"\\x{hx}...[truncated]"
            return out, _json_byte_len(out), True
        out = f"\\x{hx}"
        return out, _json_byte_len(out), False
    if isinstance(val, str):
        jlen = _json_byte_len(val)
        if jlen <= max_cell_bytes:
            return val, jlen, False
        # Trim so JSON-escaped serialization fits strictly within max_cell_bytes + truncation marker!
        s = val[:max_cell_bytes]
        while s and _json_byte_len(s) > max_cell_bytes:
            s = s[: max(1, (len(s) * max_cell_bytes) // max(_json_byte_len(s), max_cell_bytes + 1) - 1)]
        out = s + "...[truncated]"
        return out, _json_byte_len(out), True
    jlen = _json_byte_len(val)
    if jlen <= max_cell_bytes:
        return val, jlen, False
    s = str(val)[:max_cell_bytes]
    while s and _json_byte_len(s) > max_cell_bytes:
        s = s[: max(1, (len(s) * max_cell_bytes) // max(_json_byte_len(s), max_cell_bytes + 1) - 1)]
    out = s + "...[truncated]"
    return out, _json_byte_len(out), True


class PhantomDraftSession:
    """Managed uncommittable SQL draft session on a `<prefix>_phantom_<name>` connection.

    Every statement runs inside a single READ COMMITTED transaction (with per-statement SAVEPOINT
    protection so syntax/runtime errors never abort the draft session). `open()` ALWAYS performs a
    server-side phantom principal handshake (`phantom_begin_v1` / `phantom_status_v1`) before any
    SQL runs so non-phantom DSNs fail closed. `COMMIT` is structurally refused by PostgreSQL with
    `25P99 PHANTOM_UNCOMMITTABLE`, and `__exit__` always rolls back and closes.
    """

    def __init__(
        self,
        phantom_dsn: str,
        *,
        tenant: str | None = None,
        max_display_rows: int = 200,
        max_cell_bytes: int = 8192,
        max_total_bytes: int = 262_144,
        single_statement_only: bool = False,
        lock_preview: bool = False,
        require_bound_tenant: bool = False,
        lock_timeout_ms: int | None = None,
        idle_in_tx_timeout_ms: int | None = None,
    ) -> None:
        self._dsn = phantom_dsn
        self._tenant = tenant
        self._max_display_rows = max(1, min(int(max_display_rows), 2000))
        self._max_cell_bytes = max(256, min(int(max_cell_bytes), 65_536))
        self._max_total_bytes = max(4096, min(int(max_total_bytes), 2 * 1024 * 1024))
        self._single_statement_only = bool(single_statement_only)
        self._lock_preview = bool(lock_preview)
        self._require_bound_tenant = bool(require_bound_tenant)
        self._lock_timeout_ms = None if lock_timeout_ms is None else max(100, min(int(lock_timeout_ms), 60_000))
        self._idle_in_tx_timeout_ms = (
            None if idle_in_tx_timeout_ms is None else max(500, min(int(idle_in_tx_timeout_ms), 300_000))
        )
        self._conn: psycopg.Connection | None = None
        self._session_id: str = secrets.token_hex(8)
        self._sp_seq = 0
        self._tx_gen = 0
        self._bound_tenant: str | None = None
        self._preview_secret: str | None = None
        self._executed_sql: list[str] = []
        self._executed_sql_chars: int = 0

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def bound_tenant(self) -> str | None:
        return self._bound_tenant

    @property
    def tx_gen(self) -> int:
        return self._tx_gen

    @property
    def is_open(self) -> bool:
        return self._conn is not None and not self._conn.closed

    @property
    def executed_sql(self) -> tuple[str, ...]:
        return tuple(self._executed_sql)

    def sql_preview(self, *, max_chars: int = DEFAULT_MAX_SQL_PROVENANCE_CHARS) -> str:
        """Return bounded plain-text SQL executed in the current draft transaction."""
        return format_sql_preview(self._executed_sql, max_chars=max_chars)

    def _record_executed_sql(self, sql_text: str) -> None:
        cleaned = sql_text.replace("\x00", "").strip()
        if not cleaned or len(self._executed_sql) >= _MAX_SESSION_SQL_STATEMENTS:
            return
        if self._executed_sql_chars >= _MAX_SESSION_SQL_CHARS:
            return
        rem = _MAX_SESSION_SQL_CHARS - self._executed_sql_chars
        snippet = cleaned if len(cleaned) <= rem else cleaned[:rem]
        self._executed_sql.append(snippet)
        self._executed_sql_chars += len(snippet)

    def _bind_tenant(self, conn: psycopg.Connection) -> None:
        self._tx_gen += 1
        self._preview_secret = None
        self._executed_sql.clear()
        self._executed_sql_chars = 0
        conn.execute("SET LOCAL TRANSACTION ISOLATION LEVEL READ COMMITTED")
        if self._lock_timeout_ms is not None:
            conn.execute("SELECT pg_catalog.set_config('lock_timeout', %s, true)", (f"{self._lock_timeout_ms}ms",))
        if self._idle_in_tx_timeout_ms is not None:
            conn.execute(
                "SELECT pg_catalog.set_config('idle_in_transaction_session_timeout', %s, true)",
                (f"{self._idle_in_tx_timeout_ms}ms",),
            )
        if self._tenant is not None:
            res = conn.execute("SELECT pgcage_api.phantom_begin_v1(%s)", (self._tenant,)).fetchone()
            if not (res and isinstance(res[0], dict) and res[0].get("ok") is True):
                raise RuntimeError("Connected DSN failed phantom_begin_v1 principal handshake")
            val = res[0].get("tenant")
            self._bound_tenant = str(val) if val is not None else self._tenant
        else:
            # Sol P1-09: ALWAYS verify server-side phantom principal lane BEFORE accepting raw SQL!
            res = conn.execute("SELECT pgcage_api.phantom_status_v1()").fetchone()
            if not (res and isinstance(res[0], dict) and res[0].get("ok") is True and res[0].get("mode") == "D"):
                raise RuntimeError("Connected DSN is not an enrolled phantom login role")
            val = res[0].get("tenant")
            self._bound_tenant = str(val) if val is not None else None
            # Neon P1-3: fail closed in MCP/strict mode when a multi-tenant login has no bound tenant!
            if self._require_bound_tenant and self._bound_tenant is None:
                raise RuntimeError(
                    "multi-tenant phantom login requires an explicit --tenant binding "
                    "(cannot leave phantom_bind.tenant_id unbound for untrusted SQL callers)"
                )
        if self._lock_preview:
            secret = secrets.token_hex(32)
            digest = hashlib.sha256(secret.encode("utf-8")).digest()
            conn.execute("SELECT pgcage_api.phantom_lock_preview_v1(%s::pg_catalog.bytea)", (digest,))
            self._preview_secret = secret

    def open(self) -> "PhantomDraftSession":
        if self._conn is not None and not self._conn.closed:
            return self
        conn = psycopg.connect(self._dsn, autocommit=False, connect_timeout=5)
        self._conn = conn
        self._sp_seq = 0
        try:
            self._bind_tenant(conn)
        except Exception:
            self.close()
            raise
        return self

    def __enter__(self) -> "PhantomDraftSession":
        return self.open()

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    def _require_conn(self) -> psycopg.Connection:
        if self._conn is None or self._conn.closed:
            raise RuntimeError("PhantomDraftSession is not open")
        return self._conn

    def _exec_single_statement_stream(self, conn: psycopg.Connection, sql_text: str) -> dict[str, Any]:
        """Run one SQL statement via PostgreSQL Extended Query Protocol with chunked streaming bounds.

        - PostgreSQL's wire parser unconditionally rejects multi-statement SQL (`42601`).
        - Libpq chunked row mode prevents buffering unbounded result sets in memory.
        """
        pg = conn.pgconn
        pg.send_query_params(sql_text.encode("utf-8"), None)
        # Opus P2-2: single-row chunking prevents buffering multiple multi-MB DataRows simultaneously in libpq!
        pg.set_chunked_rows_mode(1)
        cols: list[str] = []
        ftypes: list[int] = []
        loaders: list[Any] = []
        rows: list[list[Any]] = []
        cell_truncated = False
        stop_stream = False
        rowcount = -1
        statusmsg = ""
        total_bytes = 2  # outer JSON array "[]"
        err_res = None
        cancelled = False

        while True:
            res = pg.get_result()
            if res is None:
                break
            st = res.status
            if st in (ExecStatus.COPY_IN, ExecStatus.COPY_OUT, ExecStatus.COPY_BOTH):
                # Sol P1-8: handle PostgreSQL COPY protocol cleanly so the stream loop NEVER spins!
                if st == ExecStatus.COPY_IN:
                    try:
                        pg.put_copy_end(b"COPY is not supported in phantom_sql")
                    except Exception:
                        self.close()
                        raise RuntimeError("COPY_UNSUPPORTED: COPY protocol is not supported; session reset") from None
                    continue
                # COPY_OUT / COPY_BOTH: cancel & close connection so server stops streaming immediately
                try:
                    conn.cancel_safe(timeout=2.0)
                except Exception:
                    pass
                self.close()
                raise RuntimeError("COPY_UNSUPPORTED: COPY TO STDOUT is not supported; draft session reset")
            if st in (ExecStatus.FATAL_ERROR, ExecStatus.BAD_RESPONSE):
                if err_res is None:
                    err_res = res
                continue
            if st == ExecStatus.COMMAND_OK:
                statusmsg = (res.command_status or b"").decode("utf-8", errors="replace")
                if res.command_tuples is not None:
                    rowcount = res.command_tuples
            elif st in (ExecStatus.TUPLES_CHUNK, ExecStatus.SINGLE_TUPLE, ExecStatus.TUPLES_OK):
                if not cols and res.nfields > 0:
                    cols = [(res.fname(i) or b"").decode("utf-8", errors="replace") for i in range(res.nfields)]
                    ftypes = [res.ftype(i) for i in range(res.nfields)]
                    # Sol P2-2: instantiate psycopg loader classes with (oid, conn) so integers/booleans/JSON keep native types!
                    loaders = []
                    for oid in ftypes:
                        try:
                            lcls = conn.adapters.get_loader(oid, Format.TEXT)
                            if isinstance(lcls, type):
                                loaders.append(lcls(oid, conn))
                            else:
                                loaders.append(lcls)
                        except Exception:
                            loaders.append(None)
                if st == ExecStatus.TUPLES_OK:
                    statusmsg = (res.command_status or b"").decode("utf-8", errors="replace")
                    if res.command_tuples is not None:
                        rowcount = res.command_tuples
                if not stop_stream:
                    for r_i in range(res.ntuples):
                        if len(rows) >= self._max_display_rows or total_bytes >= self._max_total_bytes:
                            stop_stream = True
                            if not cancelled:
                                cancelled = True
                                conn.cancel_safe(timeout=5.0)
                            break
                        row_vals: list[Any] = []
                        row_exceeded = False
                        row_bytes = 2 + (2 if rows else 0)  # "[]" + ", " separator
                        row_cell_trunc = False
                        for c_i in range(res.nfields):
                            # Sol P1-5: measure EXACT serialized JSON byte length (including escape expansion
                            # & array/comma container overhead) BEFORE retaining any cell or row!
                            raw = res.get_value(r_i, c_i)
                            if raw is None:
                                cand_val: Any = None
                                cand_sz = 4  # "null"
                                cand_trunc = False
                            elif len(raw) > self._max_cell_bytes:
                                raw_s = raw[:self._max_cell_bytes].decode("utf-8", errors="replace")
                                bval, bsz, _ = _bound_cell(raw_s, self._max_cell_bytes)
                                if not (isinstance(bval, str) and bval.endswith("...[truncated]")):
                                    bval = str(bval) + "...[truncated]"
                                    bsz = _json_byte_len(bval)
                                cand_val = bval
                                cand_sz = bsz
                                cand_trunc = True
                            else:
                                ldr = loaders[c_i] if c_i < len(loaders) else None
                                try:
                                    val = ldr.load(raw) if ldr is not None else raw.decode("utf-8", errors="replace")
                                except Exception:
                                    val = raw.decode("utf-8", errors="replace")
                                cand_val, cand_sz, cand_trunc = _bound_cell(val, self._max_cell_bytes)
                            sep_sz = 2 if c_i > 0 else 0
                            if total_bytes + row_bytes + sep_sz + cand_sz > self._max_total_bytes:
                                stop_stream = True
                                row_exceeded = True
                                if not cancelled:
                                    cancelled = True
                                    conn.cancel_safe(timeout=5.0)
                                break
                            row_bytes += sep_sz + cand_sz
                            if cand_trunc:
                                row_cell_trunc = True
                            row_vals.append(cand_val)
                        if row_exceeded:
                            break
                        exact_row_sz = _json_byte_len(row_vals) + (2 if rows else 0)
                        if total_bytes + exact_row_sz > self._max_total_bytes:
                            stop_stream = True
                            if not cancelled:
                                cancelled = True
                                conn.cancel_safe(timeout=5.0)
                            break
                        total_bytes += exact_row_sz
                        if row_cell_trunc:
                            cell_truncated = True
                        rows.append(row_vals)

        # Sol P1-9 + Neon P2-6: ONLY suppress server error when we issued cancel AND PG returned 57014 (query_canceled)!
        if err_res is not None:
            exc_obj = error_from_result(err_res, encoding="utf-8")
            if not (cancelled and exc_obj.sqlstate == "57014"):
                raise exc_obj
        return {
            "columns": cols,
            "rows": rows,
            "truncated": bool(cell_truncated or stop_stream),
            "cancelled": cancelled,
            "rowcount": rowcount,
            "statusmessage": statusmsg,
        }

    def _cleanup_orphan_prepared(self, conn: psycopg.Connection) -> None:
        """Defense-in-depth (Opus P1-1): roll back any prepared transaction owned by session_user."""
        try:
            prev_ac = conn.autocommit
            conn.autocommit = True
            try:
                rows = conn.execute(
                    "SELECT gid::pg_catalog.text FROM pg_catalog.pg_prepared_xacts WHERE owner = session_user"
                ).fetchall()
                for (gid,) in rows:
                    if isinstance(gid, str):
                        esc = gid.replace("'", "''")
                        conn.execute(f"ROLLBACK PREPARED '{esc}'")
            finally:
                conn.autocommit = prev_ac
        except Exception:
            pass

    def execute(self, sql_text: str, params: Any = None) -> dict[str, Any]:
        """Run one SQL statement inside a savepoint-protected uncommittable transaction."""
        conn = self._require_conn()
        t0 = time.perf_counter()
        if self._single_statement_only and classify_sql_tx_control(sql_text) == "FORBIDDEN":
            return {
                "ok": False,
                "sqlstate": "0A000",
                "code": "TX_CONTROL_FORBIDDEN",
                "error": "2PC (PREPARE/COMMIT/ROLLBACK PREPARED), chained transactions, internal savepoints, and ALTER ROLE are forbidden in untrusted draft SQL",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        self._sp_seq += 1
        sp = f"_ph_sp_{self._sp_seq}"
        conn.execute(f"SAVEPOINT {sp}")
        try:
            if self._single_statement_only and params is None:
                # Sol P1-09 / Opus P2-2: re-assert a broker-owned statement_timeout inside the savepoint
                # so prior `SET statement_timeout = 0` cannot hang the serial MCP broker indefinitely!
                conn.execute("SET LOCAL statement_timeout = '30000ms'")
                st = self._exec_single_statement_stream(conn, sql_text)
                if conn.info.transaction_status == TransactionStatus.INERROR:
                    conn.execute(f"ROLLBACK TO SAVEPOINT {sp}")
                    conn.execute(f"RELEASE SAVEPOINT {sp}")
                    if st["cancelled"] and not _READ_ONLY_HEAD_RE.match(sql_text):
                        return {
                            "ok": False,
                            "sqlstate": "54000",
                            "code": "RESULT_SIZE_LIMIT_EXCEEDED",
                            "error": "Statement result exceeded display byte/row limit and was rolled back cleanly",
                            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                        }
                elif conn.info.transaction_status == TransactionStatus.IDLE:
                    # Opus P1-1: clean up any prepared xact owned by this login before re-binding a fresh tx!
                    self._cleanup_orphan_prepared(conn)
                    self._bind_tenant(conn)
                else:
                    conn.execute(f"RELEASE SAVEPOINT {sp}")
                    self._record_executed_sql(sql_text)
                return {
                    "ok": True,
                    "columns": st["columns"],
                    "rows": st["rows"],
                    "truncated": st["truncated"],
                    "rowcount": st["rowcount"],
                    "statusmessage": st["statusmessage"],
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }

            cur = conn.execute(sql_text, params)
            cols = [d.name for d in cur.description] if cur.description else []
            rows: list[list[Any]] = []
            truncated = False
            total_bytes = 2  # outer JSON array "[]"
            if cur.description is not None:
                fetched = cur.fetchmany(self._max_display_rows + 1)
                if len(fetched) > self._max_display_rows:
                    truncated = True
                    fetched = fetched[:self._max_display_rows]
                for r in fetched:
                    if total_bytes >= self._max_total_bytes:
                        truncated = True
                        break
                    bounded_row: list[Any] = []
                    row_bytes = 2 + (2 if rows else 0)
                    row_exceeded = False
                    row_cell_trunc = False
                    for c_i, cell in enumerate(r):
                        bval, bsz, ctrunc = _bound_cell(cell, self._max_cell_bytes)
                        sep_sz = 2 if c_i > 0 else 0
                        if total_bytes + row_bytes + sep_sz + bsz > self._max_total_bytes:
                            row_exceeded = True
                            truncated = True
                            break
                        row_bytes += sep_sz + bsz
                        if ctrunc:
                            row_cell_trunc = True
                        bounded_row.append(bval)
                    if row_exceeded:
                        break
                    exact_row_sz = _json_byte_len(bounded_row) + (2 if rows else 0)
                    if total_bytes + exact_row_sz > self._max_total_bytes:
                        truncated = True
                        break
                    total_bytes += exact_row_sz
                    if row_cell_trunc:
                        truncated = True
                    rows.append(bounded_row)
            rowcount = cur.rowcount
            statusmsg = cur.statusmessage or ""
            if conn.info.transaction_status == TransactionStatus.IDLE:
                self._bind_tenant(conn)
            else:
                conn.execute(f"RELEASE SAVEPOINT {sp}")
                self._record_executed_sql(sql_text)
            return {
                "ok": True,
                "columns": cols,
                "rows": rows,
                "truncated": truncated,
                "rowcount": rowcount,
                "statusmessage": statusmsg,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        except RuntimeError as exc:
            if not str(exc).startswith("COPY_UNSUPPORTED:"):
                raise
            return {
                "ok": False,
                "sqlstate": "0A000",
                "code": "COPY_UNSUPPORTED",
                "error": sanitize_text_line(str(exc), 240),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        except psycopg.Error as exc:
            # Sol P1-09: Detect & recover COPY protocol transitions in the default execute() path too!
            is_copy_err = (
                (not conn.closed and conn.info.transaction_status == TransactionStatus.ACTIVE)
                or (exc.sqlstate is None and "copy" in str(exc).lower())
            )
            if is_copy_err:
                pg = conn.pgconn
                still_busy = False
                if not conn.closed and conn.info.transaction_status == TransactionStatus.ACTIVE:
                    try:
                        pg.put_copy_end(b"COPY is not supported in phantom_sql")
                    except Exception:
                        still_busy = True
                    if not still_busy:
                        for _ in range(16):
                            try:
                                r_drain = pg.get_result()
                            except Exception:
                                still_busy = True
                                break
                            if r_drain is None:
                                break
                            if r_drain.status in (ExecStatus.COPY_OUT, ExecStatus.COPY_BOTH):
                                still_busy = True
                                break
                if still_busy or (not conn.closed and conn.info.transaction_status == TransactionStatus.ACTIVE):
                    try:
                        conn.cancel_safe(timeout=2.0)
                    except Exception:
                        pass
                    self.close()
                    return {
                        "ok": False,
                        "sqlstate": "0A000",
                        "code": "COPY_UNSUPPORTED",
                        "error": "COPY_UNSUPPORTED: COPY protocol is not supported; draft session reset",
                        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    }
                try:
                    conn.execute(f"ROLLBACK TO SAVEPOINT {sp}")
                    conn.execute(f"RELEASE SAVEPOINT {sp}")
                except psycopg.Error:
                    self.close()
                return {
                    "ok": False,
                    "sqlstate": "0A000",
                    "code": "COPY_UNSUPPORTED",
                    "error": "COPY_UNSUPPORTED: COPY protocol is not supported in phantom_sql",
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }

            try:
                conn.execute(f"ROLLBACK TO SAVEPOINT {sp}")
                conn.execute(f"RELEASE SAVEPOINT {sp}")
            except psycopg.Error:
                # Transaction itself aborted or ended: cleanly roll back and re-bind tenant,
                # or safely dispose the connection if it cannot be restored!
                if not conn.closed:
                    try:
                        conn.rollback()
                        if not conn.closed:
                            self._bind_tenant(conn)
                    except psycopg.Error:
                        self.close()
            code = _extract_pgcage_code(exc)
            return {
                "ok": False,
                "sqlstate": exc.sqlstate or "ERROR",
                "code": code,
                "error": _safe_pg_error_text(exc),
                "detail": sanitize_text_line(getattr(exc.diag, "message_detail", None) or "", 200),
                "hint": sanitize_text_line(getattr(exc.diag, "message_hint", None) or "", 200),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

    def status(self) -> dict[str, Any]:
        conn = self._require_conn()
        row = conn.execute("SELECT pgcage_api.phantom_status_v1()").fetchone()
        return dict(row[0]) if row and isinstance(row[0], dict) else {}

    def preview(self, *, limit: int = 100, offset: int = 0) -> dict[str, Any]:
        conn = self._require_conn()
        lim = max(1, min(int(limit), 200))
        off = max(0, int(offset))
        self._sp_seq += 1
        sp = f"_ph_prev_{self._sp_seq}"
        conn.execute(f"SAVEPOINT {sp}")
        try:
            row = conn.execute(
                "SELECT pgcage_api.phantom_preview_v1(%s, %s, %s)",
                (lim, off, self._preview_secret),
            ).fetchone()
            conn.execute(f"RELEASE SAVEPOINT {sp}")
            assert row is not None and isinstance(row[0], dict)
            return dict(row[0])
        except psycopg.Error:
            try:
                conn.execute(f"ROLLBACK TO SAVEPOINT {sp}")
                conn.execute(f"RELEASE SAVEPOINT {sp}")
            except psycopg.Error:
                if not conn.closed:
                    try:
                        conn.rollback()
                    except psycopg.Error:
                        pass
                    if not conn.closed:
                        self._bind_tenant(conn)
            raise

    def try_commit(self) -> dict[str, Any]:
        """Attempt `COMMIT` on this uncommittable session and report PostgreSQL's `25P99` refusal."""
        conn = self._require_conn()
        was_armed = bool(self.status().get("armed"))
        t0 = time.perf_counter()
        try:
            conn.commit()
        except psycopg.Error as exc:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            try:
                conn.rollback()
            except psycopg.Error:
                pass
            if not conn.closed:
                self._bind_tenant(conn)
            return {
                "committed": False,
                "refused": exc.sqlstate == "25P99",
                "sqlstate": exc.sqlstate or "ERROR",
                "code": _extract_pgcage_code(exc),
                "message": str(exc).splitlines()[0] if str(exc) else type(exc).__name__,
                "detail": getattr(exc.diag, "message_detail", None) or "",
                "hint": getattr(exc.diag, "message_hint", None) or "",
                "elapsed_ms": elapsed_ms,
            }
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if not conn.closed:
            self._bind_tenant(conn)
        if was_armed:
            return {
                "committed": True,
                "refused": False,
                "sqlstate": "00000",
                "code": "UNEXPECTED_COMMIT",
                "message": "CRITICAL: armed phantom transaction committed instead of refusing with 25P99!",
                "elapsed_ms": elapsed_ms,
            }
        return {
            "committed": True,
            "refused": False,
            "sqlstate": "00000",
            "code": "READ_ONLY_TX",
            "message": "Transaction had no protected writes to gate",
            "elapsed_ms": elapsed_ms,
        }

    def rollback(self) -> None:
        if self._conn is not None and not self._conn.closed:
            try:
                self._conn.rollback()
            except psycopg.Error:
                pass
            if not self._conn.closed:
                self._bind_tenant(self._conn)

    def close(self) -> None:
        # Neon P2-1: ALWAYS close socket even if rollback() raises psycopg.Error (e.g. active COPY_OUT)!
        conn = self._conn
        self._conn = None
        self._executed_sql.clear()
        self._executed_sql_chars = 0
        if conn is not None and not conn.closed:
            try:
                conn.rollback()
            except psycopg.Error:
                pass
            try:
                conn.close()
            except psycopg.Error:
                pass


class PhantomClient:
    """Exec-lane client (`<prefix>_exec` login + agent grant token)."""

    def __init__(
        self,
        exec_dsn: str,
        *,
        connect_timeout_s: int = 5,
        statement_timeout_ms: int = 30_000,
        provenance_store: PhantomSqlProvenanceStore | None = None,
        provenance_dir: str | Path | None = None,
    ) -> None:
        self._dsn = exec_dsn
        self._connect_timeout_s = max(1, int(connect_timeout_s))
        self._statement_timeout_ms = max(100, int(statement_timeout_ms))
        if provenance_store is not None:
            self._provenance: PhantomSqlProvenanceStore | None = provenance_store
        elif provenance_dir is not None:
            self._provenance = PhantomSqlProvenanceStore(storage_dir=provenance_dir)
        else:
            self._provenance = None

    def _connect(self, *, autocommit: bool) -> psycopg.Connection:
        conn = psycopg.connect(self._dsn, autocommit=autocommit, connect_timeout=self._connect_timeout_s)
        try:
            conn.execute("SELECT pg_catalog.set_config('statement_timeout', %s, false)", (f"{self._statement_timeout_ms}ms",))
            if not autocommit:
                conn.commit()
        except Exception:
            conn.close()
            raise
        return conn

    def propose(
        self,
        token: str,
        envelope: dict[str, Any],
        *,
        operation_id: str | None = None,
        summary: str | None = None,
        sql_text: str | None = None,
        provenance_store: PhantomSqlProvenanceStore | None = None,
    ) -> dict[str, Any]:
        """Atomically verify & store a signed phantom draft envelope AND submit a `phantom_apply` action."""
        if operation_id is not None and (not isinstance(operation_id, str) or not _OP_ID_RE.fullmatch(operation_id)):
            raise ValueError("operation_id must match ^[A-Za-z0-9_-]{8,64}$")
        clean_summary = sanitize_text_line(summary, 256) if isinstance(summary, str) and summary.strip() else ""
        op_id = operation_id or f"ph-apply-{secrets.token_hex(12)}"
        with self._connect(autocommit=False) as conn:
            prop = conn.execute(
                "SELECT pgcage_api.phantom_propose_v1(%s, %s::pg_catalog.jsonb)",
                (token, json.dumps(envelope, allow_nan=False)),
            ).fetchone()[0]
            submit_args = dict(prop["submit_args"])
            if clean_summary:
                submit_args["summary"] = clean_summary
            sub = conn.execute(
                "SELECT pgcage_api.submit_v1(%s, 'phantom_apply', %s, %s::pg_catalog.jsonb)",
                (token, op_id, json.dumps({"args": submit_args}, allow_nan=False)),
            ).fetchone()[0]
            try:
                conn.commit()
            except psycopg.Error as exc:
                if connection_lost(exc):
                    raise CommitOutcomeUnknown(f"propose commit outcome unknown for operation_id={op_id}") from exc
                raise
        draft_uid_s = str(prop["draft_uid"])
        action_uid_s = str(sub["action_uid"])
        store = provenance_store if provenance_store is not None else self._provenance
        if store is not None and isinstance(sql_text, str) and sql_text.strip():
            store.record(sql_text, action_uid=action_uid_s, draft_uid=draft_uid_s)
        return {
            "ok": True,
            "operation_id": op_id,
            "draft_uid": draft_uid_s,
            "diff_sha256": str(prop["diff_sha256"]),
            "row_count": int(prop["row_count"]),
            "tables": list(prop.get("tables") or []),
            "summary": prop.get("summary") or {},
            "action_uid": action_uid_s,
            "status": str(sub["status"]),
        }

    def propose_undo(
        self,
        token: str,
        target_action_uid: str,
        *,
        operation_id: str | None = None,
    ) -> dict[str, Any]:
        """Generate a server-side inverse draft from the undo journal AND submit a `phantom_undo` action."""
        if operation_id is not None and (not isinstance(operation_id, str) or not _OP_ID_RE.fullmatch(operation_id)):
            raise ValueError("operation_id must match ^[A-Za-z0-9_-]{8,64}$")
        op_id = operation_id or f"ph-undo-{secrets.token_hex(12)}"
        with self._connect(autocommit=False) as conn:
            prop = conn.execute(
                "SELECT pgcage_api.phantom_undo_propose_v1(%s, %s::pg_catalog.uuid, '', %s)",
                (token, target_action_uid, op_id),
            ).fetchone()[0]
            sub = conn.execute(
                "SELECT pgcage_api.submit_v1(%s, 'phantom_undo', %s, %s::pg_catalog.jsonb)",
                (token, op_id, json.dumps({"args": prop["submit_args"]}, allow_nan=False)),
            ).fetchone()[0]
            try:
                conn.commit()
            except psycopg.Error as exc:
                if connection_lost(exc):
                    raise CommitOutcomeUnknown(f"propose_undo commit outcome unknown for operation_id={op_id}") from exc
                raise
        return {
            "ok": True,
            "operation_id": op_id,
            "target_action_uid": str(target_action_uid),
            "draft_uid": str(prop["draft_uid"]),
            "diff_sha256": str(prop["diff_sha256"]),
            "row_count": int(prop["row_count"]),
            "action_uid": str(sub["action_uid"]),
            "status": str(sub["status"]),
        }

    def action_status(self, token: str, action_uid: str) -> dict[str, Any]:
        with self._connect(autocommit=True) as conn:
            row = conn.execute(
                "SELECT agent_api.action_status_by_uid_v1(%s, %s::pg_catalog.uuid)",
                (token, action_uid),
            ).fetchone()
            return dict(row[0]) if row and isinstance(row[0], dict) else {}


class PhantomApprover:
    """Approver-lane client (`<prefix>_approver` login + approver grant token)."""

    def __init__(self, approver_dsn: str, *, connect_timeout_s: int = 5, statement_timeout_ms: int = 15_000) -> None:
        self._dsn = approver_dsn
        self._connect_timeout_s = max(1, int(connect_timeout_s))
        self._statement_timeout_ms = max(100, int(statement_timeout_ms))

    def _connect(self, *, autocommit: bool) -> psycopg.Connection:
        conn = psycopg.connect(self._dsn, autocommit=autocommit, connect_timeout=self._connect_timeout_s)
        try:
            conn.execute("SELECT pg_catalog.set_config('statement_timeout', %s, false)", (f"{self._statement_timeout_ms}ms",))
            if not autocommit:
                conn.commit()
        except Exception:
            conn.close()
            raise
        return conn

    def list_pending(
        self,
        token: str,
        *,
        verbs: tuple[str, ...] = ("phantom_apply", "phantom_undo"),
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 200))
        by_uid: dict[str, dict[str, Any]] = {}
        # Sol P1-11 + single-verb support: query each phantom verb with a server-side p_verb filter so
        # ordinary pending actions in a mixed cage can never push phantom drafts past LIMIT, while
        # gracefully ignoring verbs the token does not hold approval scope for!
        with self._connect(autocommit=True) as conn:
            if verbs:
                succeeded = 0
                last_exc: Exception | None = None
                for v in verbs:
                    try:
                        res = conn.execute(
                            "SELECT pgcage_api.list_pending_v1(%s, %s, %s)",
                            (token, v, lim),
                        ).fetchone()[0]
                        succeeded += 1
                        for it in (res.get("items") or []):
                            uid = str(it.get("action_uid") or "")
                            if uid:
                                by_uid[uid] = dict(it)
                    except psycopg.Error as exc:
                        last_exc = exc
                if succeeded == 0 and last_exc is not None:
                    raise last_exc
            else:
                res = conn.execute(
                    "SELECT pgcage_api.list_pending_v1(%s, NULL, %s)",
                    (token, lim),
                ).fetchone()[0]
                for it in (res.get("items") or []):
                    uid = str(it.get("action_uid") or "")
                    if uid:
                        by_uid[uid] = dict(it)
        # Sol P2-3: preserve the DB's stable ascending action_id order (oldest first) when merging verbs
        # so an older pending undo is NEVER hidden behind a full page of newer pending applies!
        items = list(by_uid.values())
        items.sort(key=lambda x: (int(x.get("action_id") or 0), str(x.get("created_at") or "")))
        return items[:lim]

    def draft(
        self,
        token: str,
        draft_uid: str,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        lim = max(1, min(int(limit), 200))
        off = max(0, int(offset))
        with self._connect(autocommit=True) as conn:
            row = conn.execute(
                "SELECT pgcage_api.phantom_draft_v1(%s, %s::pg_catalog.uuid, %s, %s)",
                (token, draft_uid, lim, off),
            ).fetchone()
            assert row is not None and isinstance(row[0], dict)
            return dict(row[0])

    def decide(
        self,
        token: str,
        action_uid: str,
        decision: str,
        *,
        draft_uid: str | None = None,
        reason: str = "",
        expected_display_digest: str | None = None,
    ) -> dict[str, Any]:
        dec = decision.strip().upper()
        if dec in ("APPROVE", "APPROVED"):
            dec = "APPROVED"
        elif dec in ("DENY", "DENIED"):
            dec = "DENIED"
        else:
            raise ValueError(f"decision must be APPROVED or DENIED (got {decision!r})")
        digest = expected_display_digest
        with self._connect(autocommit=False) as conn:
            # Sol P2-1 + Neon P2-2: require / auto-fetch display_digest ONLY when approving (DENIED allows NULL!)
            if dec == "APPROVED" and digest is None:
                if draft_uid is None:
                    raise ValueError("expected_display_digest or draft_uid is required to bind human approval")
                dr = conn.execute(
                    "SELECT pgcage_api.phantom_draft_v1(%s, %s::pg_catalog.uuid, 1, 0)",
                    (token, draft_uid),
                ).fetchone()[0]
                raw_dig = dr.get("display_digest") if isinstance(dr, dict) else None
                if not isinstance(raw_dig, str) or not _HEX64_RE.match(raw_dig):
                    raise ValueError("phantom_draft_v1 did not return a valid 64-hex display_digest")
                digest = raw_dig
            res = conn.execute(
                "SELECT pgcage_api.decide_v1(%s, %s::pg_catalog.uuid, %s, %s, %s)",
                (token, action_uid, dec, reason, digest),
            ).fetchone()[0]
            conn.commit()
        return dict(res)

    def history(self, token: str, *, limit: int = 50) -> dict[str, Any]:
        lim = max(1, min(int(limit), 200))
        with self._connect(autocommit=True) as conn:
            row = conn.execute("SELECT pgcage_api.phantom_history_v1(%s, %s)", (token, lim)).fetchone()
            assert row is not None and isinstance(row[0], dict)
            return dict(row[0])


class PhantomWorker:
    """Worker-lane executor (`<prefix>_worker` login) driving single-transaction atomic apply/undo."""

    def __init__(self, worker_dsn: str) -> None:
        self._dsn = worker_dsn

    def run_once(
        self,
        *,
        verbs: tuple[str, ...] = ("phantom_apply", "phantom_undo"),
        lease_seconds: int = 60,
        expected_action_uid: str | None = None,
    ) -> dict[str, Any] | None:
        """Claim at most one approved phantom action and execute `phantom_apply_v1` + `finish_v1` atomically.

        When `expected_action_uid` is specified and the queue head is a different action, this method
        rolls back the `claim_v1` transaction immediately (leaving the unrelated action untouched!)
        and returns `QUEUED_BEHIND_OTHER` instead of executing an unintended action (Sol P1-12).
        """
        claimed: dict[str, Any] | None = None
        claimed_verb: str | None = None
        head_mismatch: dict[str, Any] | None = None
        with psycopg.connect(self._dsn, autocommit=False, connect_timeout=5) as conn:
            for verb in verbs:
                conn.execute("SET LOCAL statement_timeout = '10000ms'")
                row = conn.execute(
                    "SELECT pgcage_api.claim_v1(%s, %s)",
                    (verb, int(lease_seconds)),
                ).fetchone()
                if row and row[0] is not None:
                    cand = dict(row[0])
                    if expected_action_uid is not None and str(cand["action_uid"]) != str(expected_action_uid):
                        # Sol P1-12: NEVER commit a claim for an unrelated action when targeting a specific action_uid!
                        conn.rollback()
                        if head_mismatch is None:
                            head_mismatch = {
                                "ok": False,
                                "verb": verb,
                                "expected_action_uid": str(expected_action_uid),
                                "queued_head_action_uid": str(cand["action_uid"]),
                                "matched_expected": False,
                                "status": "QUEUED_BEHIND_OTHER",
                                "code": "QUEUED_BEHIND_OTHER",
                                "error": (
                                    f"Target action {expected_action_uid} is queued behind "
                                    f"{cand['action_uid']}; run the phantom worker to drain the queue"
                                ),
                            }
                        continue
                    claimed = cand
                    claimed_verb = verb
                    conn.commit()
                    break
                conn.rollback()
        if claimed is None:
            return head_mismatch

        action_uid = str(claimed["action_uid"])
        claim_gen = int(claimed["claim_generation"])
        args = claimed.get("args") or {}
        draft_uid = str(args.get("draft_uid") or "")
        row_count_hint = int(args.get("row_count") or claimed.get("amount") or 0)
        matched_expected = expected_action_uid is None or action_uid == str(expected_action_uid)
        t0 = time.perf_counter()

        # Tx 2: READ COMMITTED 2-statement atomic replay + finish_v1 + durable COMMIT
        with psycopg.connect(self._dsn, autocommit=False, connect_timeout=5) as conn:
            try:
                conn.execute("SET LOCAL TRANSACTION ISOLATION LEVEL READ COMMITTED")
                # Scale statement_timeout smoothly for large batches while bounding runaway queries
                st_timeout_ms = max(5000, min(60_000, 5000 + row_count_hint * 5))
                conn.execute("SELECT pg_catalog.set_config('statement_timeout', %s, true)", (f"{st_timeout_ms}ms",))
                # Sol P0-03: ensure synchronous durability posture is active and never downgraded before COMMIT
                sync_val = str(conn.execute("SELECT pg_catalog.current_setting('synchronous_commit')").fetchone()[0])
                if sync_val not in ("on", "remote_apply"):
                    conn.execute("SELECT pg_catalog.set_config('synchronous_commit', 'on', true)")
                ap = conn.execute(
                    "SELECT pgcage_api.phantom_apply_v1(%s::pg_catalog.uuid, %s, %s::pg_catalog.uuid)",
                    (action_uid, claim_gen, draft_uid),
                ).fetchone()[0]
                provider_ref = str(ap["provider_ref"])
                fin_row = conn.execute(
                    "SELECT pgcage_api.finish_v1(%s::pg_catalog.uuid, %s, %s)",
                    (action_uid, claim_gen, provider_ref),
                ).fetchone()
                if not (fin_row and bool(fin_row[0])):
                    conn.rollback()
                    return {
                        "ok": False,
                        "verb": claimed_verb,
                        "action_uid": action_uid,
                        "draft_uid": draft_uid,
                        "matched_expected": matched_expected,
                        "status": "CLAIM_LOST",
                        "code": "CLAIM_LOST",
                        "error": "finish_v1 returned false (claim generation expired or superseded)",
                        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    }
                sync_pre = str(conn.execute("SELECT pg_catalog.current_setting('synchronous_commit')").fetchone()[0])
                if sync_pre not in ("on", "remote_apply"):
                    conn.rollback()
                    raise RuntimeError(f"DURABILITY_DOWNGRADED: synchronous_commit={sync_pre!r} before COMMIT")
                try:
                    conn.commit()
                except psycopg.Error as exc:
                    if connection_lost(exc):
                        raise CommitOutcomeUnknown(
                            f"phantom apply COMMIT outcome unknown for action_uid={action_uid}"
                        ) from exc
                    raise
                return {
                    "ok": True,
                    "verb": claimed_verb,
                    "action_uid": action_uid,
                    "draft_uid": draft_uid,
                    "matched_expected": matched_expected,
                    "replay": str(ap.get("status") or "") == "REPLAY",
                    "undo_id": str(ap.get("undo_id") or ""),
                    "provider_ref": provider_ref,
                    "row_count": int(ap.get("row_count") or 0),
                    "status": "EXECUTED",
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }
            except CommitOutcomeUnknown:
                raise
            except psycopg.Error as exc:
                code = _extract_pgcage_code(exc)
                err_txt = _safe_pg_error_text(exc)
                try:
                    conn.rollback()
                except psycopg.Error:
                    pass
                deterministic = code in DETERMINISTIC_APPLY_ERRORS
                # Settle deterministic drift/conflict/expiry cleanly via frozen fail_v1(p_permanent=deterministic, p_uncertain=false)
                settled_status = "CLAIM_LOST"
                try:
                    f_row = conn.execute(
                        "SELECT pgcage_api.fail_v1(%s::pg_catalog.uuid, %s, %s, %s, false)",
                        (action_uid, claim_gen, code[:200], deterministic),
                    ).fetchone()
                    if f_row and f_row[0] is not None:
                        settled_status = str(f_row[0])
                    conn.commit()
                except psycopg.Error:
                    try:
                        conn.rollback()
                    except psycopg.Error:
                        pass
                return {
                    "ok": False,
                    "verb": claimed_verb,
                    "action_uid": action_uid,
                    "draft_uid": draft_uid,
                    "matched_expected": matched_expected,
                    "status": settled_status,
                    "code": code,
                    "sqlstate": exc.sqlstate or "ERROR",
                    "error": err_txt,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }

    def run_forever(
        self,
        *,
        verbs: tuple[str, ...] = ("phantom_apply", "phantom_undo"),
        lease_seconds: int = 60,
        poll_interval_s: float = 0.25,
        stop_event: threading.Event | None = None,
        on_result: Any = None,
    ) -> None:
        while stop_event is None or not stop_event.is_set():
            res = self.run_once(verbs=verbs, lease_seconds=lease_seconds)
            if res is not None:
                if on_result is not None:
                    on_result(res)
                continue
            if stop_event is not None:
                stop_event.wait(poll_interval_s)
            else:
                time.sleep(poll_interval_s)


@dataclass(frozen=True)
class RaceVariant:
    label: str
    sql: str


def race_compare(
    phantom_dsn: str,
    variants: list[tuple[str, str]],
    *,
    tenant: str | None = None,
    preview_limit: int = 50,
    max_workers: int = 1,
    single_statement_only: bool = False,
    lock_preview: bool = False,
    require_bound_tenant: bool = False,
) -> list[dict[str, Any]]:
    """Run N candidate SQL scripts in isolated uncommittable draft sessions and compare diffs.

    Defaults to `max_workers=1` (sequential, ~few ms per variant) so candidate plans touching
    overlapping rows never contend on PostgreSQL row locks; callers targeting disjoint rows may
    pass `max_workers > 1`. Zero writes ever commit to production.
    """
    if not variants:
        return []
    workers = max(1, min(len(variants), int(max_workers)))

    def _run_one(label: str, sql_text: str) -> dict[str, Any]:
        t0 = time.perf_counter()
        try:
            with PhantomDraftSession(
                phantom_dsn,
                tenant=tenant,
                single_statement_only=single_statement_only,
                lock_preview=lock_preview,
                require_bound_tenant=require_bound_tenant,
            ) as sess:
                ex = sess.execute(sql_text)
                if not ex["ok"]:
                    return {
                        "label": label,
                        "ok": False,
                        "code": ex.get("code"),
                        "sqlstate": ex.get("sqlstate"),
                        "error": ex.get("error"),
                        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    }
                prev = sess.preview(limit=preview_limit, offset=0)
                return {
                    "label": label,
                    "ok": True,
                    "diff_sha256": prev.get("diff_sha256"),
                    "row_count": prev.get("row_count", 0),
                    "byte_count": prev.get("byte_count", 0),
                    "tables": prev.get("tables") or [],
                    "summary": prev.get("summary") or {},
                    "page": prev.get("page") or {},
                    "envelope": prev.get("envelope"),
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }
        except psycopg.Error as exc:
            return {
                "label": label,
                "ok": False,
                "code": _extract_pgcage_code(exc),
                "sqlstate": exc.sqlstate or "ERROR",
                "error": _safe_pg_error_text(exc),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

    results: list[dict[str, Any] | None] = [None] * len(variants)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(_run_one, lbl, sq): idx for idx, (lbl, sq) in enumerate(variants)}
        for fut in concurrent.futures.as_completed(futs):
            results[futs[fut]] = fut.result()
    return [r for r in results if r is not None]

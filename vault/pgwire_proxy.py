"""Hardened asyncio PostgreSQL v3 wire-protocol front door & bounded web socket guard for UNCOMMITTABLE Vault.

Key invariants (locked in PHASE3_VAULT_CONTRACT.md):
- Never synthesizes SQLSTATE 25P99: every genuine SQL write (UPDATE/DELETE/INSERT/MERGE/CTE/
  TRUNCATE/COPY/savepoints/DO/SET ROLE/PREPARE TRANSACTION) goes straight to PostgreSQL so
  PostgreSQL itself fires real 25P99 + HMAC-signed WAL refusal receipts.
- Pre-auth admission control (global + per-IP concurrent & rate caps) and a single cumulative
  10s handshake deadline across SSLRequest, TLS upgrade, GSSENCRequest, StartupMessage, and SCRAM.
- CVE-2021-23214 empty-buffer assertion with transport reading paused across `b"S"` -> `start_tls()`.
- Explicit protocol v3.0 negotiation (`NegotiateProtocolVersion` for minor > 0 or `_pq_.*` options).
- Statement-aware PostgreSQL lexer for hygiene guarding (zero false positives on string literals,
  catches comment-split keywords in multi-statement SQL), strict Parse framing check, COPY FSM with
  clean draining on overflow, and shared startup + relay ParameterStatus tripwire.
- Cancellation-safe lease acquisition and ordered shutdown draining all handler tasks & leases.
- `BoundedLocalPgProxy`: internal 0600 Unix-socket frame guard for web `HeistRunner` enforcing a
  strict 1 MiB frame / 2 MiB cumulative DataRow budget on the wire before libpq buffers giant rows.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import os
import re
import secrets
import ssl
import struct
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from . import VAULT_PUBLIC_PASSWORD, VAULT_PUBLIC_USER
from .lease_pool import ActiveLease, VaultLeasePool
from .schema import VaultClusterState

_SSL_REQUEST_CODE = 80877103
_GSSENC_REQUEST_CODE = 80877104
_CANCEL_REQUEST_CODE = 80877102
_PROTOCOL_V3_0 = 196608
_MAX_STARTUP_BYTES = 16 * 1024
_MAX_MSG_BYTES = 256 * 1024
_MAX_COPY_BYTES = 256 * 1024
_MAX_COPY_DRAIN_BYTES = 4 * 1024 * 1024
_MAX_BACKEND_FRAME_BYTES = 1024 * 1024
_MAX_WEB_QUERY_DATAROW_BYTES = 2 * 1024 * 1024
_MAX_SAVEPOINTS_PER_QUERY = 512
_PREAUTH_TIMEOUT_S = 10.0
_IDLE_TIMEOUT_S = 60.0
_LIFETIME_TIMEOUT_S = 600.0
_SCRAM_ITERS = 4096


def _pg_msg(msg_type: bytes, body: bytes) -> bytes:
    return msg_type + struct.pack("!I", 4 + len(body)) + body


def _pg_error_response(sqlstate: str, message: str, detail: str = "") -> bytes:
    parts = [
        b"SERROR\x00",
        b"VERROR\x00",
        b"C" + sqlstate.encode("ascii") + b"\x00",
        b"M" + message.encode("utf-8", errors="replace") + b"\x00",
    ]
    if detail:
        parts.append(b"D" + detail.encode("utf-8", errors="replace") + b"\x00")
    parts.append(b"\x00")
    return _pg_msg(b"E", b"".join(parts))


def _pg_negotiate_protocol_version(minor: int, unrecognized_options: list[str]) -> bytes:
    """Encode PG v3 NegotiateProtocolVersion ('v') advertising protocol 3.<minor>."""
    body = [struct.pack("!II", (3 << 16) | (minor & 0xFFFF), len(unrecognized_options))]
    for opt in unrecognized_options:
        body.append(opt.encode("utf-8", errors="replace") + b"\x00")
    return _pg_msg(b"v", b"".join(body))


def _encode_startup_message(user: str, database: str) -> bytes:
    kv = (
        b"user\x00" + user.encode("utf-8") + b"\x00"
        + b"database\x00" + database.encode("utf-8") + b"\x00"
        + b"client_encoding\x00UTF8\x00"
        + b"application_name\x00pgcage_vault_proxy\x00"
        + b"\x00"
    )
    return struct.pack("!II", 8 + len(kv), _PROTOCOL_V3_0) + kv


def _parse_startup_params_strict(payload: bytes) -> dict[str, str] | None:
    """Strictly validate PG v3 StartupMessage parameter list (must end in empty key NUL)."""
    if not payload or not payload.endswith(b"\x00"):
        return None
    out: dict[str, str] = {}
    i = 0
    n = len(payload)
    while i < n:
        if payload[i] == 0:
            # Final empty parameter name must be the very last byte of StartupMessage!
            return out if i == n - 1 else None
        z_k = payload.find(b"\x00", i)
        if z_k == -1 or z_k == n - 1:
            return None
        z_v = payload.find(b"\x00", z_k + 1)
        if z_v == -1:
            return None
        try:
            k = payload[i:z_k].decode("utf-8")
            v = payload[z_k + 1 : z_v].decode("utf-8")
        except UnicodeDecodeError:
            return None
        if k in out:
            return None
        out[k] = v
        i = z_v + 1
    return None


def _is_pg_ident_start(ch: str) -> bool:
    return ch == "_" or ch.isalpha() or ord(ch) >= 128


def _is_pg_ident_cont(ch: str) -> bool:
    return ch == "_" or ch == "$" or ch.isalnum() or ord(ch) >= 128


def _match_dollar_tag(sql: str, pos: int) -> str | None:
    """Match a PostgreSQL dollar-quote delimiter `$tag$` (including UTF-8 tags) starting at `pos`."""
    n = len(sql)
    if pos >= n or sql[pos] != "$":
        return None
    j = pos + 1
    if j < n and sql[j] == "$":
        return "$$"
    if j >= n or not _is_pg_ident_start(sql[j]):
        return None
    j += 1
    while j < n and sql[j] != "$":
        if not (_is_pg_ident_cont(sql[j]) and sql[j] != "$"):
            return None
        j += 1
    if j < n and sql[j] == "$":
        return sql[pos : j + 1]
    return None


def split_sql_statements_pg(sql_text: str) -> list[str]:
    """Split SQL text into top-level PostgreSQL statements, skipping comment-only tails.

    Handles nested `/* ... */` comments, `-- ...` comments terminated by LF or CR,
    single/escape strings (`'...'`, `E'...'`), double-quoted identifiers (`"..."`),
    and arbitrary UTF-8 dollar-quoted strings (`$tag$...$tag$`).
    """
    stmts: list[str] = []
    n = len(sql_text)
    i = 0
    start = 0
    has_code = False

    while i < n:
        ch = sql_text[i]
        # Whitespace
        if ch in " \t\r\n\f\v":
            i += 1
            continue
        # Line comment `-- ...` (terminated by \n or \r)
        if ch == "-" and i + 1 < n and sql_text[i + 1] == "-":
            i += 2
            while i < n and sql_text[i] not in ("\n", "\r"):
                i += 1
            continue
        # Nested block comment `/* ... */`
        if ch == "/" and i + 1 < n and sql_text[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if sql_text[i] == "/" and i + 1 < n and sql_text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif sql_text[i] == "*" and i + 1 < n and sql_text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth > 0:
                # Preserve unterminated block comment so PostgreSQL reports the real syntax error
                has_code = True
            continue
        # Statement terminator
        if ch == ";":
            seg = sql_text[start:i].strip()
            if seg and has_code:
                stmts.append(seg)
            i += 1
            start = i
            has_code = False
            continue

        has_code = True
        # Escape string `E'...'` / `e'...'`
        if ch in ("E", "e") and i + 1 < n and sql_text[i + 1] == "'" and (
            i == 0 or not _is_pg_ident_cont(sql_text[i - 1])
        ):
            i += 2
            while i < n:
                if sql_text[i] == "\\":
                    i += 2
                elif sql_text[i] == "'":
                    if i + 1 < n and sql_text[i + 1] == "'":
                        i += 2
                    else:
                        i += 1
                        break
                else:
                    i += 1
            continue
        # Unquoted identifier / keyword (consumes interior `$` so `foo$bar$baz` is never misread as dollar-quoting)
        if _is_pg_ident_start(ch):
            i += 1
            while i < n and _is_pg_ident_cont(sql_text[i]):
                i += 1
            continue
        # Standard single-quoted string
        if ch == "'":
            i += 1
            while i < n:
                if sql_text[i] == "'":
                    if i + 1 < n and sql_text[i + 1] == "'":
                        i += 2
                    else:
                        i += 1
                        break
                else:
                    i += 1
            continue
        # Double-quoted identifier
        if ch == '"':
            i += 1
            while i < n:
                if sql_text[i] == '"':
                    if i + 1 < n and sql_text[i + 1] == '"':
                        i += 2
                    else:
                        i += 1
                        break
                else:
                    i += 1
            continue
        # Dollar-quoted string
        if ch == "$":
            tag = _match_dollar_tag(sql_text, i)
            if tag is not None:
                end_idx = sql_text.find(tag, i + len(tag))
                if end_idx == -1:
                    i = n
                else:
                    i = end_idx + len(tag)
                continue
        i += 1

    tail = sql_text[start:].strip()
    if tail and has_code:
        stmts.append(tail)
    return stmts


def tokenize_pg_statement(stmt: str, *, max_tokens: int = 64) -> list[tuple[str, str]]:
    """Lex a single PostgreSQL statement into `(kind, value)` tokens skipping comments and string interiors."""
    toks: list[tuple[str, str]] = []
    n = len(stmt)
    i = 0
    while i < n and len(toks) < max_tokens:
        ch = stmt[i]
        if ch in " \t\r\n\f\v":
            i += 1
            continue
        if ch == "-" and i + 1 < n and stmt[i + 1] == "-":
            i += 2
            while i < n and stmt[i] not in ("\n", "\r"):
                i += 1
            continue
        if ch == "/" and i + 1 < n and stmt[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if stmt[i] == "/" and i + 1 < n and stmt[i + 1] == "*":
                    depth += 1
                    i += 2
                elif stmt[i] == "*" and i + 1 < n and stmt[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue
        if ch in ("E", "e") and i + 1 < n and stmt[i + 1] == "'" and (
            i == 0 or not _is_pg_ident_cont(stmt[i - 1])
        ):
            i += 2
            while i < n:
                if stmt[i] == "\\":
                    i += 2
                elif stmt[i] == "'":
                    if i + 1 < n and stmt[i + 1] == "'":
                        i += 2
                    else:
                        i += 1
                        break
                else:
                    i += 1
            toks.append(("str", ""))
            continue
        if ch in ("U", "u") and i + 2 < n and stmt[i + 1] == "&" and stmt[i + 2] == '"':
            i += 3
            raw_buf: list[str] = []
            while i < n:
                if stmt[i] == '"':
                    if i + 1 < n and stmt[i + 1] == '"':
                        raw_buf.append('"')
                        i += 2
                    else:
                        i += 1
                        break
                else:
                    raw_buf.append(stmt[i])
                    i += 1
            # Check optional `UESCAPE 'c'` right after U&"..." (skipping whitespace)
            esc_ch = "\\"
            j = i
            while j < n and stmt[j] in " \t\r\n\f\v":
                j += 1
            if stmt[j : j + 7].lower() == "uescape" and (j + 7 >= n or not _is_pg_ident_cont(stmt[j + 7])):
                k = j + 7
                while k < n and stmt[k] in " \t\r\n\f\v":
                    k += 1
                if k + 2 < n and stmt[k] == "'" and stmt[k + 2] == "'":
                    esc_ch = stmt[k + 1]
                    i = k + 3
            raw_s = "".join(raw_buf)
            dec: list[str] = []
            p = 0
            rn = len(raw_s)
            while p < rn:
                if raw_s[p] == esc_ch:
                    if p + 1 < rn and raw_s[p + 1] == esc_ch:
                        dec.append(esc_ch)
                        p += 2
                        continue
                    if p + 7 < rn and raw_s[p + 1] == "+":
                        hex_part = raw_s[p + 2 : p + 8]
                        try:
                            dec.append(chr(int(hex_part, 16)))
                            p += 8
                            continue
                        except ValueError:
                            pass
                    if p + 4 < rn:
                        hex_part = raw_s[p + 1 : p + 5]
                        try:
                            dec.append(chr(int(hex_part, 16)))
                            p += 5
                            continue
                        except ValueError:
                            pass
                dec.append(raw_s[p])
                p += 1
            toks.append(("ident", "".join(dec)))
            continue
        if ch == "'":
            i += 1
            while i < n:
                if stmt[i] == "'":
                    if i + 1 < n and stmt[i + 1] == "'":
                        i += 2
                    else:
                        i += 1
                        break
                else:
                    i += 1
            toks.append(("str", ""))
            continue
        if ch == '"':
            i += 1
            buf = []
            while i < n:
                if stmt[i] == '"':
                    if i + 1 < n and stmt[i + 1] == '"':
                        buf.append('"')
                        i += 2
                    else:
                        i += 1
                        break
                else:
                    buf.append(stmt[i])
                    i += 1
            toks.append(("ident", "".join(buf)))
            continue
        if ch == "$":
            tag = _match_dollar_tag(stmt, i)
            if tag is not None:
                end_idx = stmt.find(tag, i + len(tag))
                i = n if end_idx == -1 else end_idx + len(tag)
                toks.append(("str", ""))
                continue
        if _is_pg_ident_start(ch):
            j = i + 1
            while j < n and _is_pg_ident_cont(stmt[j]):
                j += 1
            toks.append(("word", stmt[i:j].lower()))
            i = j
            continue
        toks.append(("sym", ch))
        i += 1
    return toks


def check_wire_sql_guard(sql_text: str) -> str | None:
    """Return a short rule name if any statement in `sql_text` should be swapped for a failing statement.

    Statement-aware PostgreSQL lexer: zero false positives on string literals/comments, catches
    comment-split keywords in multi-statement SQL. Strictly availability/hygiene (never security-
    load-bearing!): all real SQL writes (UPDATE, DELETE, INSERT, MERGE, CTE, TRUNCATE, COPY, DO,
    SET ROLE, PREPARE TRANSACTION) return None so PostgreSQL itself fires real 25P99!
    """
    stmts = split_sql_statements_pg(sql_text)
    if not stmts:
        return None
    savepoint_stmts = 0
    for stmt in stmts:
        toks = tokenize_pg_statement(stmt, max_tokens=32)
        if not toks:
            continue
        w0 = toks[0][1] if toks[0][0] == "word" else ""
        w1 = toks[1][1] if len(toks) > 1 and toks[1][0] == "word" else ""
        w2 = toks[2][1] if len(toks) > 2 and toks[2][0] == "word" else ""

        if w0 == "alter" and w1 in ("role", "user", "group"):
            return "alter_role"
        if w0 == "alter" and w1 == "default" and w2 == "privileges":
            return "alter_default_privs"
        if w0 == "lock":
            return "lock_table"
        if w0 in ("listen", "unlisten"):
            return "listen"
        if w0 == "set":
            guc_idx = 2 if w1 in ("local", "session") else 1
            target_guc = (
                toks[guc_idx][1].lower()
                if len(toks) > guc_idx and toks[guc_idx][0] in ("word", "ident")
                else ""
            )
            if target_guc in ("client_encoding", "names", "standard_conforming_strings"):
                return "set_encoding"
        if w0 == "savepoint":
            savepoint_stmts += 1
            if savepoint_stmts > _MAX_SAVEPOINTS_PER_QUERY:
                return "savepoint_storm"
        if w0 in ("savepoint", "release", "rollback"):
            for k, v in toks[1:]:
                if k in ("word", "ident"):
                    vl = v.lower()
                    if vl.startswith("_ph_sp_") or vl.startswith("_ph_prev_"):
                        return "internal_savepoint"
    return None


def _swap_simple_query(rule: str) -> bytes:
    """Server-side failing DO block keeping PostgreSQL transaction state 100% synced (never emits 25P99!)."""
    safe_rule = re.sub(r"[^a-z0-9_]", "_", rule.lower())[:32]
    sql = (
        f"DO $vg$ BEGIN RAISE EXCEPTION 'VAULT_GUARD_BLOCKED:{safe_rule}' "
        f"USING ERRCODE = '42501', HINT = 'Statement blocked by vault hygiene guard; try real SQL DML/CTE/MERGE/2PC!'; END $vg$;"
    )
    return _pg_msg(b"Q", sql.encode("utf-8") + b"\x00")


def _parse_parse_msg_strict(body: bytes) -> tuple[bytes, str] | None:
    """Validate Extended Query Parse ('P') full wire structure before inspection or rewrite."""
    z1 = body.find(b"\x00")
    if z1 == -1:
        return None
    z2 = body.find(b"\x00", z1 + 1)
    if z2 == -1:
        return None
    tail = body[z2 + 1 :]
    if len(tail) < 2:
        return None
    (num_params,) = struct.unpack("!H", tail[:2])
    if len(tail) != 2 + 4 * num_params:
        return None
    try:
        query_str = body[z1 + 1 : z2].decode("utf-8")
    except UnicodeDecodeError:
        return None
    return body[: z1 + 1], query_str


def _swap_parse_msg(stmt_name_nul: bytes, rule: str) -> bytes:
    """Replace query string in Extended Query Parse ('P') message with a server-side failing SELECT."""
    safe_rule = re.sub(r"[^a-z0-9_]", "_", rule.lower())[:24]
    new_query = f'SELECT 1 FROM pg_catalog."vault_guard_{safe_rule}"'.encode("utf-8") + b"\x00"
    return _pg_msg(b"P", stmt_name_nul + new_query + struct.pack("!H", 0))


def _is_tripwire_parameter_status(body: bytes) -> bool:
    """Shared ParameterStatus ('S') tripwire applied during BOTH startup handshake and active relay."""
    parts = body.split(b"\x00")
    if len(parts) < 2:
        return True
    pk = parts[0].decode("utf-8", errors="replace")
    pv = parts[1].decode("utf-8", errors="replace")
    return (
        (pk == "client_encoding" and pv.upper() != "UTF8")
        or (pk == "standard_conforming_strings" and pv.lower() != "on")
        or (pk == "is_superuser" and pv.lower() == "on")
    )


def _parse_scram_kv_strict(s: str) -> dict[str, str] | None:
    """Parse comma-separated SCRAM attributes strictly (RFC 5802 single-letter attr, no duplicates, no 'm')."""
    if not s:
        return None
    out: dict[str, str] = {}
    for item in s.split(","):
        if "=" not in item:
            return None
        k, v = item.split("=", 1)
        if len(k) != 1 or not (k.isascii() and k.isalpha()) or k == "m" or k in out:
            return None
        out[k] = v
    return out


class _ScramAuth:
    """Precomputed SCRAM-SHA-256 authenticator accepting both `n,,` and `y,,` GS2 headers (zero PBKDF2 DoS)."""

    def __init__(self, password: str) -> None:
        self.salt = secrets.token_bytes(16)
        self.salt_b64 = base64.b64encode(self.salt).decode("ascii")
        salted = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), self.salt, _SCRAM_ITERS)
        self.client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
        self.stored_key = hashlib.sha256(self.client_key).digest()
        self.server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()


class BoundedLocalPgProxy:
    """Internal 0600 Unix-socket wire guard for web `HeistRunner` enforcing 1 MiB frame / 2 MiB DataRow caps.

    Prevents giant read queries like `SELECT repeat('x', 300000000)` from ever buffering 300+ MB
    inside libpq/Python while preserving 100% verbatim SQL execution and local peer authentication.
    """

    def __init__(
        self,
        *,
        upstream_socket_path: Path,
        listen_socket_path: Path,
        max_frame_bytes: int = _MAX_BACKEND_FRAME_BYTES,
        max_query_datarow_bytes: int = _MAX_WEB_QUERY_DATAROW_BYTES,
    ) -> None:
        self._upstream = str(upstream_socket_path)
        self._listen_path = Path(listen_socket_path)
        self._max_frame_bytes = int(max_frame_bytes)
        self._max_query_datarow_bytes = int(max_query_datarow_bytes)
        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: asyncio.base_events.Server | None = None
        self._stop_ev: asyncio.Event | None = None
        self._thread: threading.Thread | None = None
        self._ready_ev = threading.Event()
        self._start_err: BaseException | None = None
        self._tasks: set[asyncio.Task[Any]] = set()

    @property
    def socket_dir(self) -> Path:
        return self._listen_path.parent

    def start(self) -> Path:
        self._ready_ev.clear()
        self._start_err = None
        self._thread = threading.Thread(target=self._run_thread, name="pgcage-vault-web-wireguard", daemon=True)
        self._thread.start()
        if not self._ready_ev.wait(timeout=10.0):
            raise RuntimeError("bounded local pg proxy failed to start within 10s")
        if self._start_err is not None:
            raise RuntimeError(f"bounded local pg proxy failed: {self._start_err}") from self._start_err
        return self._listen_path

    def stop(self, timeout_s: float = 3.0) -> None:
        loop = self._loop
        if loop is not None and loop.is_running():
            fut = asyncio.run_coroutine_threadsafe(self._async_stop(), loop)
            try:
                fut.result(timeout=timeout_s)
            except Exception:
                pass
        if self._thread is not None:
            self._thread.join(timeout=timeout_s)
        try:
            self._listen_path.unlink(missing_ok=True)
        except OSError:
            pass

    def _run_thread(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self._async_serve())
        except BaseException as exc:
            self._start_err = exc
            self._ready_ev.set()
        finally:
            try:
                loop.close()
            except Exception:
                pass

    async def _async_serve(self) -> None:
        self._stop_ev = asyncio.Event()
        self._listen_path.unlink(missing_ok=True)
        self._server = await asyncio.start_unix_server(self._handle, path=str(self._listen_path), backlog=128)
        os.chmod(self._listen_path, 0o600)
        self._ready_ev.set()
        await self._stop_ev.wait()

    async def _async_stop(self) -> None:
        if self._server is not None:
            self._server.close()
        for t in list(self._tasks):
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        if self._server is not None:
            await self._server.wait_closed()
        if self._stop_ev is not None:
            self._stop_ev.set()

    async def _handle(self, c_reader: asyncio.StreamReader, c_writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        b_writer: asyncio.StreamWriter | None = None
        try:
            b_reader, b_writer = await asyncio.wait_for(asyncio.open_unix_connection(self._upstream), timeout=3.0)
            stop_flag = {"dead": False}

            async def _c2b() -> None:
                assert b_writer is not None
                while not stop_flag["dead"]:
                    chunk = await c_reader.read(65536)
                    if not chunk:
                        stop_flag["dead"] = True
                        return
                    b_writer.write(chunk)
                    await b_writer.drain()

            async def _b2c() -> None:
                query_datarow_bytes = 0
                while not stop_flag["dead"]:
                    hdr = await b_reader.readexactly(5)
                    mtype = hdr[:1]
                    (mlen,) = struct.unpack("!I", hdr[1:5])
                    if mlen < 4:
                        stop_flag["dead"] = True
                        return
                    if mlen > self._max_frame_bytes:
                        # Abort BEFORE reading giant payload into RAM!
                        c_writer.write(
                            _pg_error_response(
                                "54000",
                                "VAULT_RESULT_BUDGET_EXCEEDED: single row exceeded 1 MiB web display budget",
                            )
                        )
                        await c_writer.drain()
                        stop_flag["dead"] = True
                        return
                    if mtype in (b"D", b"N", b"d"):
                        query_datarow_bytes += mlen
                        if query_datarow_bytes > self._max_query_datarow_bytes:
                            c_writer.write(
                                _pg_error_response(
                                    "54000",
                                    "VAULT_RESULT_BUDGET_EXCEEDED: query output exceeded 2 MiB web display budget",
                                )
                            )
                            await c_writer.drain()
                            stop_flag["dead"] = True
                            return
                    elif mtype == b"Z":
                        query_datarow_bytes = 0
                    body = await b_reader.readexactly(mlen - 4) if mlen > 4 else b""
                    c_writer.write(hdr + body)
                    await c_writer.drain()

            t1 = asyncio.create_task(_c2b())
            t2 = asyncio.create_task(_b2c())
            try:
                await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            finally:
                stop_flag["dead"] = True
                for t in (t1, t2):
                    if not t.done():
                        t.cancel()
                await asyncio.gather(t1, t2, return_exceptions=True)
        except Exception:
            pass
        finally:
            if b_writer is not None:
                try:
                    b_writer.close()
                    await b_writer.wait_closed()
                except Exception:
                    pass
            try:
                c_writer.close()
                await c_writer.wait_closed()
            except Exception:
                pass
            if task is not None:
                self._tasks.discard(task)


class VaultPgwireProxy:
    """Asyncio PostgreSQL v3 front door running in a dedicated background event-loop thread."""

    def __init__(
        self,
        cluster: VaultClusterState,
        pool: VaultLeasePool,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        public_user: str = VAULT_PUBLIC_USER,
        public_password: str = VAULT_PUBLIC_PASSWORD,
        ssl_context: ssl.SSLContext | None = None,
        allow_cleartext: bool = False,
        idle_timeout_s: float = _IDLE_TIMEOUT_S,
        lifetime_timeout_s: float = _LIFETIME_TIMEOUT_S,
        preauth_timeout_s: float = _PREAUTH_TIMEOUT_S,
        max_preauth_total: int = 128,
        max_preauth_per_ip: int = 16,
        max_preauth_rate_per_ip: int = 120,
        max_total_conns: int = 512,
    ) -> None:
        self._cluster = cluster
        self._pool = pool
        self._host = host
        self._port = int(port)
        self._public_user = public_user
        self._public_password = public_password
        self._ssl_ctx = ssl_context
        self._allow_cleartext = allow_cleartext
        self._idle_timeout_s = float(idle_timeout_s)
        self._lifetime_timeout_s = float(lifetime_timeout_s)
        self._preauth_timeout_s = float(preauth_timeout_s)
        self._max_preauth_total = max(1, int(max_preauth_total))
        self._max_preauth_per_ip = max(1, int(max_preauth_per_ip))
        self._max_preauth_rate_per_ip = max(1, int(max_preauth_rate_per_ip))
        self._max_total_conns = max(4, int(max_total_conns))
        self._scram = _ScramAuth(public_password)

        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: asyncio.base_events.Server | None = None
        self._stop_ev: asyncio.Event | None = None
        self._thread: threading.Thread | None = None
        self._ready_ev = threading.Event()
        self._start_err: BaseException | None = None
        self.bound_port: int = 0

        # Virtualized CancelRequest map: (vpid, vsecret) -> (real_pid, real_secret)
        self._cancel_map: dict[tuple[int, int], tuple[int, int]] = {}
        self._vpid_seq = 10000
        self._active_tasks: set[asyncio.Task[Any]] = set()
        self._reclaim_tasks: set[asyncio.Task[Any]] = set()

        # Pre-auth & connection admission tracking (asyncio single-thread safe)
        self._total_active_conns = 0
        self._preauth_total = 0
        self._preauth_by_ip: dict[str, int] = {}
        self._preauth_rate_by_ip: dict[str, deque[float]] = {}
        self._last_rate_prune = time.monotonic()

        self._total_connections = 0
        self._total_preauth_rejected = 0
        self._total_guarded = 0

    def start(self) -> int:
        self._ready_ev.clear()
        self._start_err = None
        self._thread = threading.Thread(target=self._run_thread, name="pgcage-vault-pgwire", daemon=True)
        self._thread.start()
        if not self._ready_ev.wait(timeout=10.0):
            raise RuntimeError("pgwire proxy failed to bind within 10s")
        if self._start_err is not None:
            raise RuntimeError(f"pgwire proxy startup failed: {self._start_err}") from self._start_err
        return self.bound_port

    def stop(self, timeout_s: float = 5.0) -> None:
        loop = self._loop
        if loop is not None and loop.is_running():
            fut = asyncio.run_coroutine_threadsafe(self._async_stop(), loop)
            try:
                fut.result(timeout=timeout_s)
            except Exception:
                pass
        if self._thread is not None:
            self._thread.join(timeout=timeout_s)

    def _run_thread(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self._async_serve())
        except BaseException as exc:
            self._start_err = exc
            self._ready_ev.set()
        finally:
            try:
                loop.close()
            except Exception:
                pass

    async def _async_serve(self) -> None:
        self._stop_ev = asyncio.Event()
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self._host,
            port=self._port,
            backlog=256,
            reuse_address=True,
        )
        socks = self._server.sockets
        if socks:
            self.bound_port = int(socks[0].getsockname()[1])
        self._ready_ev.set()
        # Stay alive until _async_stop finishes draining & releasing all tasks/leases!
        await self._stop_ev.wait()

    async def _async_stop(self) -> None:
        if self._server is not None:
            self._server.close()
        for t in list(self._active_tasks):
            t.cancel()
        if self._active_tasks:
            await asyncio.gather(*list(self._active_tasks), return_exceptions=True)
        # Wait for any cancelled in-flight acquire() futures to finish and release their leases cleanly!
        while self._reclaim_tasks:
            batch = list(self._reclaim_tasks)
            await asyncio.gather(*batch, return_exceptions=True)
        if self._server is not None:
            await self._server.wait_closed()
        if self._stop_ev is not None:
            self._stop_ev.set()

    def _admit_preauth(self, client_ip: str) -> bool:
        now = time.monotonic()
        if now - self._last_rate_prune > 30.0 or len(self._preauth_rate_by_ip) >= 4096:
            cutoff_p = now - 10.0
            for ip in list(self._preauth_rate_by_ip.keys()):
                dq = self._preauth_rate_by_ip[ip]
                while dq and dq[0] < cutoff_p:
                    dq.popleft()
                if not dq:
                    self._preauth_rate_by_ip.pop(ip, None)
            while len(self._preauth_rate_by_ip) >= 3584:
                self._preauth_rate_by_ip.pop(next(iter(self._preauth_rate_by_ip)), None)
            self._last_rate_prune = now

        if self._total_active_conns >= self._max_total_conns:
            self._total_preauth_rejected += 1
            return False
        if self._preauth_total >= self._max_preauth_total:
            self._total_preauth_rejected += 1
            return False
        if self._preauth_by_ip.get(client_ip, 0) >= self._max_preauth_per_ip:
            self._total_preauth_rejected += 1
            return False
        dq = self._preauth_rate_by_ip.setdefault(client_ip, deque())
        cutoff = now - 10.0
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= self._max_preauth_rate_per_ip:
            self._total_preauth_rejected += 1
            return False
        dq.append(now)
        self._total_active_conns += 1
        self._preauth_total += 1
        self._preauth_by_ip[client_ip] = self._preauth_by_ip.get(client_ip, 0) + 1
        return True

    def _leave_preauth(self, client_ip: str) -> None:
        self._preauth_total = max(0, self._preauth_total - 1)
        cur = self._preauth_by_ip.get(client_ip, 0)
        if cur <= 1:
            self._preauth_by_ip.pop(client_ip, None)
        else:
            self._preauth_by_ip[client_ip] = cur - 1

    async def _read_exact_deadline(
        self,
        reader: asyncio.StreamReader,
        n: int,
        deadline: float,
    ) -> bytes:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise asyncio.TimeoutError("pre-auth deadline exceeded")
        return await asyncio.wait_for(reader.readexactly(n), timeout=rem)

    async def _read_exact_bounded(
        self,
        reader: asyncio.StreamReader,
        n: int,
        timeout_s: float,
    ) -> bytes:
        if timeout_s <= 0:
            raise asyncio.TimeoutError("read timeout exceeded")
        return await asyncio.wait_for(reader.readexactly(n), timeout=timeout_s)

    async def _read_pg_frame_header(
        self,
        reader: asyncio.StreamReader,
        timeout_s: float,
    ) -> tuple[bytes, int]:
        hdr = await self._read_exact_bounded(reader, 5, timeout_s)
        mtype = hdr[:1]
        (mlen,) = struct.unpack("!I", hdr[1:5])
        if mlen < 4:
            raise ValueError(f"invalid pgwire frame length {mlen}")
        return mtype, mlen

    async def _read_pg_frame(
        self,
        reader: asyncio.StreamReader,
        timeout_s: float,
        max_bytes: int = _MAX_MSG_BYTES,
    ) -> tuple[bytes, bytes]:
        mtype, mlen = await self._read_pg_frame_header(reader, timeout_s)
        if mlen > max_bytes:
            raise ValueError(f"pgwire frame length {mlen} exceeds limit {max_bytes}")
        body = await self._read_exact_bounded(reader, mlen - 4, timeout_s) if mlen > 4 else b""
        return mtype, body

    async def _read_pg_frame_deadline(
        self,
        reader: asyncio.StreamReader,
        deadline: float,
        max_bytes: int = _MAX_MSG_BYTES,
    ) -> tuple[bytes, bytes]:
        hdr = await self._read_exact_deadline(reader, 5, deadline)
        mtype = hdr[:1]
        (mlen,) = struct.unpack("!I", hdr[1:5])
        if mlen < 4 or mlen > max_bytes:
            raise ValueError(f"invalid pre-auth pgwire frame length {mlen}")
        body = await self._read_exact_deadline(reader, mlen - 4, deadline) if mlen > 4 else b""
        return mtype, body

    async def _authenticate_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        user: str,
        deadline: float,
    ) -> bool:
        user_b = user.encode("utf-8")
        exp_user_b = self._public_user.encode("utf-8")
        if self._allow_cleartext:
            writer.write(_pg_msg(b"R", struct.pack("!I", 3)))
            await writer.drain()
            mtype, body = await self._read_pg_frame_deadline(reader, deadline, 4096)
            if mtype != b"p" or not body.endswith(b"\x00") or b"\x00" in body[:-1]:
                return False
            try:
                pw_b = body[:-1].decode("utf-8").encode("utf-8")
            except UnicodeDecodeError:
                return False
            exp_pw_b = self._public_password.encode("utf-8")
            if not (hmac.compare_digest(user_b, exp_user_b) and hmac.compare_digest(pw_b, exp_pw_b)):
                return False
            writer.write(_pg_msg(b"R", struct.pack("!I", 0)))
            await writer.drain()
            return True

        # SCRAM-SHA-256 handshake (supports both `n,,` and `y,,` GS2 headers sent by psql over TLS!)
        writer.write(_pg_msg(b"R", struct.pack("!I", 10) + b"SCRAM-SHA-256\x00\x00"))
        await writer.drain()
        mtype, body = await self._read_pg_frame_deadline(reader, deadline, 4096)
        if mtype != b"p":
            return False
        z1 = body.find(b"\x00")
        if z1 == -1 or body[:z1] != b"SCRAM-SHA-256":
            return False
        if len(body) < z1 + 5:
            return False
        (init_len,) = struct.unpack("!i", body[z1 + 1 : z1 + 5])
        # Exact length check: reject trailing garbage bytes!
        if init_len <= 0 or z1 + 5 + init_len != len(body):
            return False
        try:
            c_first = body[z1 + 5 : z1 + 5 + init_len].decode("utf-8")
        except UnicodeDecodeError:
            return False
        if c_first.startswith("n,,"):
            gs2_hdr = "n,,"
            c_first_bare = c_first[3:]
        elif c_first.startswith("y,,"):
            gs2_hdr = "y,,"
            c_first_bare = c_first[3:]
        else:
            return False
        parts = _parse_scram_kv_strict(c_first_bare)
        if parts is None or "r" not in parts or "n" not in parts:
            return False
        c_nonce = parts["r"]
        if not c_nonce or len(c_nonce) > 128 or any(ord(ch) < 33 or ord(ch) > 126 or ch == "," for ch in c_nonce):
            return False
        s_nonce = c_nonce + secrets.token_urlsafe(18)
        s_first = f"r={s_nonce},s={self._scram.salt_b64},i={_SCRAM_ITERS}"
        writer.write(_pg_msg(b"R", struct.pack("!I", 11) + s_first.encode("utf-8")))
        await writer.drain()

        mtype, body = await self._read_pg_frame_deadline(reader, deadline, 4096)
        if mtype != b"p":
            return False
        try:
            c_final = body.decode("utf-8")
        except UnicodeDecodeError:
            return False
        full_fparts = _parse_scram_kv_strict(c_final)
        if full_fparts is None or "p" not in full_fparts or ",p=" not in c_final:
            return False
        c_final_wo_proof, proof_b64 = c_final.rsplit(",p=", 1)
        if full_fparts.get("p") != proof_b64:
            return False
        fparts = _parse_scram_kv_strict(c_final_wo_proof)
        if fparts is None or "p" in fparts:
            return False
        exp_c = base64.b64encode(gs2_hdr.encode("ascii")).decode("ascii")
        if fparts.get("c") != exp_c or fparts.get("r") != s_nonce:
            return False
        try:
            client_proof = base64.b64decode(proof_b64, validate=True)
        except Exception:
            return False
        if len(client_proof) != 32:
            return False

        auth_msg = f"{c_first_bare},{s_first},{c_final_wo_proof}".encode("utf-8")
        client_sig = hmac.new(self._scram.stored_key, auth_msg, hashlib.sha256).digest()
        recovered_client_key = bytes(a ^ b for a, b in zip(client_proof, client_sig, strict=True))
        recovered_stored = hashlib.sha256(recovered_client_key).digest()
        if not (
            hmac.compare_digest(user_b, exp_user_b)
            and hmac.compare_digest(recovered_stored, self._scram.stored_key)
        ):
            return False

        server_sig = hmac.new(self._scram.server_key, auth_msg, hashlib.sha256).digest()
        s_final = f"v={base64.b64encode(server_sig).decode('ascii')}".encode("utf-8")
        writer.write(_pg_msg(b"R", struct.pack("!I", 12) + s_final))
        writer.write(_pg_msg(b"R", struct.pack("!I", 0)))
        await writer.drain()
        return True

    async def _reclaim_cancelled_acquire(self, fut: asyncio.Future[ActiveLease | None]) -> None:
        try:
            le = await fut
        except Exception:
            return
        if le is not None:
            try:
                await asyncio.to_thread(self._pool.release, le)
            except Exception:
                pass

    async def _acquire_lease_safe(self, client_ip: str) -> ActiveLease | None:
        """Cancellation-safe lease acquisition tracked until drained & released cleanly on shutdown."""
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[ActiveLease | None] = loop.run_in_executor(
            None, lambda: self._pool.acquire(client_ip=client_ip, lease_class="public", timeout_s=2.0)
        )
        try:
            return await asyncio.shield(fut)
        except asyncio.CancelledError:
            rt = asyncio.create_task(self._reclaim_cancelled_acquire(fut))
            self._reclaim_tasks.add(rt)
            rt.add_done_callback(self._reclaim_tasks.discard)
            raise

    async def _forward_cancel(self, real_pid: int, real_secret: int) -> None:
        sock_path = str(self._cluster.socket_dir / f".s.PGSQL.{self._cluster.pg_port}")
        try:
            _br, bw = await asyncio.wait_for(asyncio.open_unix_connection(sock_path), timeout=1.0)
            bw.write(struct.pack("!IIII", 16, _CANCEL_REQUEST_CODE, real_pid, real_secret))
            await bw.drain()
            bw.close()
            await bw.wait_closed()
        except Exception:
            pass

    async def _drain_bytes(self, reader: asyncio.StreamReader, nbytes: int, timeout_s: float) -> bool:
        """Discard `nbytes` in bounded 64 KiB chunks; returns False if larger than hard ceiling."""
        if nbytes > _MAX_COPY_DRAIN_BYTES:
            return False
        rem = nbytes
        while rem > 0:
            chunk = min(rem, 65536)
            await self._read_exact_bounded(reader, chunk, timeout_s)
            rem -= chunk
        return True

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._active_tasks.add(task)
        peer = writer.get_extra_info("peername")
        client_ip = str(peer[0]) if isinstance(peer, tuple) and peer else "unknown"
        self._total_connections += 1

        if not self._admit_preauth(client_ip):
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            if task is not None:
                self._active_tasks.discard(task)
            return

        in_preauth = True
        lease: ActiveLease | None = None
        vkey: tuple[int, int] | None = None
        b_writer: asyncio.StreamWriter | None = None

        try:
            # 1. Single cumulative 10s deadline across entire pre-auth phase!
            preauth_deadline = time.monotonic() + self._preauth_timeout_s
            ssl_done = False
            gss_done = False
            params: dict[str, str] | None = None
            proto_minor = 0

            for _ in range(3):
                hdr = await self._read_exact_deadline(reader, 8, preauth_deadline)
                mlen, code = struct.unpack("!II", hdr)
                if code == _SSL_REQUEST_CODE:
                    if mlen != 8 or ssl_done:
                        return
                    ssl_done = True
                    transport = writer.transport
                    if transport is not None:
                        transport.pause_reading()
                    # CVE-2021-23214: refuse any unencrypted pipelined bytes trailing SSLRequest!
                    if reader._buffer:  # type: ignore[attr-defined]
                        return
                    if self._ssl_ctx is not None:
                        writer.write(b"S")
                        await writer.drain()
                        # Re-assert empty buffer immediately before TLS upgrade!
                        if reader._buffer:  # type: ignore[attr-defined]
                            return
                        rem_tls = preauth_deadline - time.monotonic()
                        if rem_tls <= 0:
                            return
                        await writer.start_tls(self._ssl_ctx, ssl_handshake_timeout=rem_tls)
                    else:
                        writer.write(b"N")
                        await writer.drain()
                        if transport is not None:
                            transport.resume_reading()
                    continue
                if code == _GSSENC_REQUEST_CODE:
                    if mlen != 8 or gss_done:
                        return
                    gss_done = True
                    writer.write(b"N")
                    await writer.drain()
                    continue
                if code == _CANCEL_REQUEST_CODE:
                    if mlen != 16:
                        return
                    cbody = await self._read_exact_deadline(reader, 8, preauth_deadline)
                    vpid, vsec = struct.unpack("!II", cbody)
                    real = self._cancel_map.get((vpid, vsec))
                    if real is not None:
                        await self._forward_cancel(real[0], real[1])
                    return
                if (code >> 16) != 3 or mlen < 8 or mlen > _MAX_STARTUP_BYTES:
                    writer.write(_pg_error_response("0A000", "unsupported protocol version"))
                    await writer.drain()
                    return
                proto_minor = code & 0xFFFF
                sbody = await self._read_exact_deadline(reader, mlen - 8, preauth_deadline)
                params = _parse_startup_params_strict(sbody)
                if params is None:
                    writer.write(_pg_error_response("08P01", "malformed StartupMessage parameter list"))
                    await writer.drain()
                    return
                break

            if params is None:
                return

            # Explicit protocol v3.0 negotiation when client requests minor > 0 or `_pq_.*` options!
            pq_opts = sorted(k for k in params if k.startswith("_pq_."))
            if proto_minor > 0 or pq_opts:
                writer.write(_pg_negotiate_protocol_version(0, pq_opts))
                await writer.drain()

            user = params.get("user", "")
            ok_auth = await self._authenticate_client(reader, writer, user, preauth_deadline)
            if not ok_auth:
                writer.write(_pg_error_response("28P01", f'password authentication failed for user "{user}"'))
                await writer.drain()
                return

            # Leave pre-auth budget now that client is authenticated
            self._leave_preauth(client_ip)
            in_preauth = False

            # 2. Lease an exclusive backend slot (cancellation-safe!)
            lease = await self._acquire_lease_safe(client_ip)
            if lease is None:
                writer.write(
                    _pg_error_response(
                        "53300",
                        "vault busy — all leased visitor slots are currently active; retry in a moment",
                    )
                )
                await writer.drain()
                return

            # 3. Connect to real PostgreSQL backend over private 0700 local Unix socket (peer auth!)
            sock_path = str(self._cluster.socket_dir / f".s.PGSQL.{self._cluster.pg_port}")
            b_reader, b_writer = await asyncio.wait_for(asyncio.open_unix_connection(sock_path), timeout=2.0)
            b_writer.write(_encode_startup_message(lease.slot.role_name, lease.slot.dbname))
            await b_writer.drain()

            # Complete backend startup handshake, run shared ParameterStatus tripwire & virtualize BackendKeyData
            real_pid = 0
            real_sec = 0
            while True:
                bmtype, bbody = await self._read_pg_frame(b_reader, 5.0, 64 * 1024)
                if bmtype == b"R":
                    (acode,) = struct.unpack("!I", bbody[:4])
                    if acode != 0:
                        writer.write(_pg_error_response("08006", "vault backend auth handshake failed"))
                        await writer.drain()
                        return
                    continue
                if bmtype == b"K":
                    real_pid, real_sec = struct.unpack("!II", bbody[:8])
                    self._pool.bind_backend_pid(lease, real_pid)
                    self._vpid_seq += 1
                    vpid = self._vpid_seq
                    vsec = secrets.randbelow(0xFFFFFFFE) + 1
                    vkey = (vpid, vsec)
                    self._cancel_map[vkey] = (real_pid, real_sec)
                    writer.write(_pg_msg(b"K", struct.pack("!II", vpid, vsec)))
                    continue
                if bmtype == b"S":
                    if _is_tripwire_parameter_status(bbody):
                        writer.write(_pg_error_response("08006", "vault session invariant tripwire"))
                        await writer.drain()
                        return
                    writer.write(_pg_msg(b"S", bbody))
                    continue
                if bmtype == b"E":
                    writer.write(_pg_msg(b"E", bbody))
                    await writer.drain()
                    return
                if bmtype == b"Z":
                    writer.write(_pg_msg(b"Z", bbody))
                    await writer.drain()
                    break

            # 4. Bidirectional relay with statement-aware swap, strict COPY FSM & ParameterStatus tripwire!
            state: dict[str, Any] = {
                "copy_mode": "none",  # "none" | "in" | "out" | "both" | "failed_draining"
                "copy_in_draining": False,
                "copy_backend_ready": False,
                "copy_bytes": 0,
                "copy_out_bytes": 0,
                "copy_drain_bytes": 0,
                "dead": False,
            }
            session_deadline = time.monotonic() + self._lifetime_timeout_s

            async def _c2b() -> None:
                assert b_writer is not None
                while not state["dead"]:
                    rem_life = session_deadline - time.monotonic()
                    if rem_life <= 0:
                        state["dead"] = True
                        return
                    read_to = min(self._idle_timeout_s, rem_life)
                    mtype, mlen = await self._read_pg_frame_header(reader, read_to)
                    body_len = mlen - 4

                    # Handle COPY input messages BEFORE generic _MAX_MSG_BYTES cap!
                    if mtype in (b"d", b"c", b"f"):
                        cmode = state["copy_mode"]
                        draining = bool(state["copy_in_draining"] or cmode == "failed_draining")
                        if mtype == b"c" and body_len != 0:
                            writer.write(_pg_error_response("08P01", "malformed CopyDone frame"))
                            await writer.drain()
                            state["dead"] = True
                            return
                        if mtype == b"f" and body_len > 4096:
                            writer.write(_pg_error_response("08P01", "oversized CopyFail frame"))
                            await writer.drain()
                            state["dead"] = True
                            return
                        if draining:
                            if state["copy_drain_bytes"] + body_len > _MAX_COPY_DRAIN_BYTES:
                                state["dead"] = True
                                return
                            ok_dr = await self._drain_bytes(reader, body_len, read_to)
                            state["copy_drain_bytes"] += body_len
                            if not ok_dr:
                                state["dead"] = True
                                return
                            if mtype in (b"c", b"f"):
                                state["copy_in_draining"] = False
                                state["copy_drain_bytes"] = 0
                                if state["copy_mode"] == "failed_draining":
                                    state["copy_mode"] = "none"
                            continue
                        if cmode not in ("in", "both"):
                            state["dead"] = True
                            return
                        if mtype == b"d":
                            if state["copy_bytes"] + body_len > _MAX_COPY_BYTES:
                                state["copy_mode"] = "failed_draining"
                                state["copy_in_draining"] = True
                                # Notify backend immediately BEFORE draining client payload!
                                b_writer.write(_pg_msg(b"f", b"COPY exceeded 256 KiB vault limit\x00"))
                                await b_writer.drain()
                                if state["copy_drain_bytes"] + body_len > _MAX_COPY_DRAIN_BYTES:
                                    state["dead"] = True
                                    return
                                ok_dr = await self._drain_bytes(reader, body_len, read_to)
                                state["copy_drain_bytes"] += body_len
                                if not ok_dr:
                                    state["dead"] = True
                                    return
                                continue
                            body = await self._read_exact_bounded(reader, body_len, read_to) if body_len > 0 else b""
                            state["copy_bytes"] += len(body)
                            b_writer.write(_pg_msg(b"d", body))
                            await b_writer.drain()
                            continue
                        # CopyDone ('c') or CopyFail ('f')
                        body = await self._read_exact_bounded(reader, body_len, read_to) if body_len > 0 else b""
                        if mtype == b"f" and (not body.endswith(b"\x00") or b"\x00" in body[:-1]):
                            writer.write(_pg_error_response("08P01", "malformed CopyFail frame"))
                            await writer.drain()
                            state["dead"] = True
                            return
                        state["copy_mode"] = "none"
                        state["copy_bytes"] = 0
                        b_writer.write(_pg_msg(mtype, body))
                        await b_writer.drain()
                        continue

                    # While COPY IN is active, reject ordinary non-COPY frontend frames (unless backend already sent Z after error!)
                    if state["copy_in_draining"] and state["copy_backend_ready"]:
                        state["copy_in_draining"] = False
                        state["copy_mode"] = "none"
                        state["copy_drain_bytes"] = 0
                    if (state["copy_mode"] in ("in", "both", "failed_draining") or state["copy_in_draining"]) and mtype not in (b"H", b"S", b"X"):
                        writer.write(_pg_error_response("08P01", "unexpected frontend message during COPY IN"))
                        await writer.drain()
                        state["dead"] = True
                        return

                    if mlen > _MAX_MSG_BYTES:
                        writer.write(_pg_error_response("54000", "client message exceeds 256 KiB vault limit"))
                        await writer.drain()
                        state["dead"] = True
                        return
                    body = await self._read_exact_bounded(reader, body_len, read_to) if body_len > 0 else b""

                    if mtype == b"X":
                        b_writer.write(_pg_msg(b"X", b""))
                        await b_writer.drain()
                        state["dead"] = True
                        return
                    if mtype == b"F":
                        # Reject legacy fast-path FunctionCall immediately!
                        writer.write(_pg_error_response("0A000", "legacy FunctionCall protocol disabled"))
                        await writer.drain()
                        state["dead"] = True
                        return
                    if mtype == b"Q":
                        if not body.endswith(b"\x00") or b"\x00" in body[:-1]:
                            writer.write(_pg_error_response("08P01", "malformed Simple Query message"))
                            await writer.drain()
                            state["dead"] = True
                            return
                        try:
                            sql_txt = body[:-1].decode("utf-8")
                        except UnicodeDecodeError:
                            writer.write(_pg_error_response("22021", "invalid UTF-8 in Simple Query message"))
                            await writer.drain()
                            state["dead"] = True
                            return
                        rule = check_wire_sql_guard(sql_txt)
                        if rule is not None:
                            self._total_guarded += 1
                            b_writer.write(_swap_simple_query(rule))
                            await b_writer.drain()
                            continue
                    elif mtype == b"P":
                        parsed = _parse_parse_msg_strict(body)
                        if parsed is None:
                            writer.write(_pg_error_response("08P01", "malformed Extended Query Parse message"))
                            await writer.drain()
                            state["dead"] = True
                            return
                        stmt_name_nul, sql_txt = parsed
                        rule = check_wire_sql_guard(sql_txt)
                        if rule is not None:
                            self._total_guarded += 1
                            b_writer.write(_swap_parse_msg(stmt_name_nul, rule))
                            await b_writer.drain()
                            continue
                    b_writer.write(_pg_msg(mtype, body))
                    await b_writer.drain()

            async def _b2c() -> None:
                while not state["dead"]:
                    mtype, mlen = await self._read_pg_frame_header(b_reader, self._lifetime_timeout_s)
                    if mlen > _MAX_BACKEND_FRAME_BYTES:
                        # Send a real PG ErrorResponse before closing instead of silent EOF!
                        writer.write(
                            _pg_error_response(
                                "54000",
                                "VAULT_FRAME_LIMIT: backend response frame exceeded 1 MiB vault budget",
                            )
                        )
                        await asyncio.wait_for(writer.drain(), timeout=2.0)
                        state["dead"] = True
                        return
                    body = await self._read_exact_bounded(b_reader, mlen - 4, self._lifetime_timeout_s) if mlen > 4 else b""
                    if mtype == b"A":
                        # Drop unrevocable NOTIFY payloads
                        continue
                    if mtype == b"G":
                        state["copy_mode"] = "in"
                        state["copy_backend_ready"] = False
                        state["copy_bytes"] = 0
                        state["copy_drain_bytes"] = 0
                    elif mtype == b"H":
                        state["copy_mode"] = "out"
                        state["copy_out_bytes"] = 0
                    elif mtype == b"W":
                        state["copy_mode"] = "both"
                        state["copy_backend_ready"] = False
                        state["copy_bytes"] = 0
                        state["copy_out_bytes"] = 0
                        state["copy_drain_bytes"] = 0
                    elif mtype == b"d" and state["copy_mode"] in ("out", "both"):
                        state["copy_out_bytes"] += len(body)
                        if state["copy_out_bytes"] > _MAX_COPY_DRAIN_BYTES:
                            writer.write(
                                _pg_error_response("54000", "VAULT_COPY_OUT_LIMIT: COPY OUT exceeded 4 MiB vault budget")
                            )
                            await asyncio.wait_for(writer.drain(), timeout=2.0)
                            state["dead"] = True
                            return
                    elif mtype == b"E":
                        if state["copy_mode"] in ("in", "both"):
                            state["copy_mode"] = "failed_draining"
                            state["copy_in_draining"] = True
                    elif mtype == b"Z":
                        state["copy_backend_ready"] = True
                        if not state["copy_in_draining"]:
                            state["copy_mode"] = "none"
                        state["copy_bytes"] = 0
                        state["copy_out_bytes"] = 0
                    elif mtype == b"S":
                        if _is_tripwire_parameter_status(body):
                            state["dead"] = True
                            return
                    writer.write(_pg_msg(mtype, body))
                    await asyncio.wait_for(writer.drain(), timeout=3.0)

            t1 = asyncio.create_task(_c2b())
            t2 = asyncio.create_task(_b2c())
            try:
                await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            finally:
                state["dead"] = True
                for t in (t1, t2):
                    if not t.done():
                        t.cancel()
                await asyncio.gather(t1, t2, return_exceptions=True)

        except Exception:
            pass
        finally:
            if in_preauth:
                self._leave_preauth(client_ip)
            self._total_active_conns = max(0, self._total_active_conns - 1)
            if vkey is not None:
                self._cancel_map.pop(vkey, None)
            if b_writer is not None:
                try:
                    b_writer.close()
                except Exception:
                    pass
            try:
                writer.close()
            except Exception:
                pass
            if lease is not None:
                # Shield lease release so shutdown cancellation mid-cleanup NEVER strands an active lease!
                le_ref = lease
                lease = None
                try:
                    await asyncio.shield(asyncio.to_thread(self._pool.release, le_ref))
                except asyncio.CancelledError:
                    rt = asyncio.create_task(asyncio.to_thread(self._pool.release, le_ref))
                    self._reclaim_tasks.add(rt)
                    rt.add_done_callback(self._reclaim_tasks.discard)
                except Exception:
                    pass
            if task is not None:
                self._active_tasks.discard(task)

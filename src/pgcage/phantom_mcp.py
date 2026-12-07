"""Zero-dependency MCP (Model Context Protocol) JSON-RPC 2.0 server for UNCOMMITTABLE (`pgcage phantom`).

Trust boundary:
- Runs OUTSIDE the LLM's trust boundary, holding:
  1. `<prefix>_phantom_<name>` DSN (uncommittable SQL draft session — zero committed writes possible),
  2. `<prefix>_exec` DSN + server-side agent grant token (mode-0600 `--token-file` or env var).
- Signed draft envelopes contain only phantom-readable columns (zero unreadable PII) and are
  HMAC-authenticated by PostgreSQL. `phantom_preview` and `phantom_race_compare` stash each
  envelope in bounded server memory (`OrderedDict`, max 64 entries AND max 32 MiB total) so the
  LLM only handles compact opaque `draft_ref` tokens and masked preview rows.
- The LLM NEVER supplies a tenant ID, credentials, grant token, or raw signed envelope.
"""
from __future__ import annotations

import json
import re
import secrets
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable, TextIO

import psycopg

from .error_codes import classify_psycopg_error, sanitize_text_line
from .mcp_server import DEFAULT_MAX_LINE_BYTES, JsonRpcError, McpStdioServer, load_grant_token
from .phantom_runtime import (
    PhantomClient,
    PhantomDraftSession,
    PhantomSqlProvenanceStore,
    _extract_pgcage_code,
    _sanitize_nonfinite,
    classify_sql_tx_control,
    format_sql_preview,
    race_compare,
)
from .v5_runtime import CommitOutcomeUnknown

__all__ = ["PhantomMcpServer"]

_MAX_STORED_ENVELOPES = 64
_MAX_ENVELOPE_TOTAL_BYTES = 64 * 1024 * 1024  # 64 MiB hard memory bound (supports 4x 16 MiB max_diff_bytes)
_MAX_TOOL_OUTPUT_BYTES = 512 * 1024  # 512 KiB max final serialized JSON-RPC tool result wire bytes
_MCP_ROWS_BYTE_BUDGET = 128 * 1024  # Keeps full escaped text + structuredContent safely under 512 KiB wire cap
_MAX_SQL_CHARS = 32_768
_MAX_RACE_VARIANTS = 5
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# Sol P2-1: match frozen submit_v1 operation_id grammar exactly (ASCII alphanumeric, underscore, hyphen, 8..64 chars)
_OP_ID_RE = re.compile(r"[A-Za-z0-9_-]{8,64}")


def _tool_result(payload: dict[str, Any], *, is_error: bool = False, structured: bool = True) -> dict[str, Any]:
    # Sol P1-10 + Opus P2-3 + Neon P2-5: sanitize non-finite floats AND bound the FINAL serialized JSON-RPC result object!
    safe_payload = _sanitize_nonfinite(payload)
    txt = json.dumps(safe_payload, indent=2, default=str, allow_nan=False)
    out: dict[str, Any] = {
        "content": [{"type": "text", "text": txt}],
        "isError": is_error,
    }
    if structured:
        out["structuredContent"] = safe_payload
    wire_bytes = len(json.dumps(out, ensure_ascii=True, separators=(",", ":"), default=str, allow_nan=False).encode("utf-8"))
    if wire_bytes > _MAX_TOOL_OUTPUT_BYTES:
        # First retry with compact inner JSON (saves indentation bytes without losing data)
        txt = json.dumps(safe_payload, separators=(",", ":"), default=str, allow_nan=False)
        out["content"] = [{"type": "text", "text": txt}]
        wire_bytes = len(json.dumps(out, ensure_ascii=True, separators=(",", ":"), default=str, allow_nan=False).encode("utf-8"))
    if wire_bytes > _MAX_TOOL_OUTPUT_BYTES:
        trimmed = {
            "ok": False,
            "code": "MCP_OUTPUT_TOO_LARGE",
            "error": f"Serialized MCP tool response ({wire_bytes} bytes) exceeded {_MAX_TOOL_OUTPUT_BYTES} byte wire limit; use LIMIT / pagination",
        }
        txt = json.dumps(trimmed, indent=2, allow_nan=False)
        out = {
            "content": [{"type": "text", "text": txt}],
            "isError": True,
        }
        if structured:
            out["structuredContent"] = trimmed
    return out


class PhantomMcpServer(McpStdioServer):
    """MCP JSON-RPC 2.0 stdio server exposing UNCOMMITTABLE SQL draft, diff, propose, race, and undo tools."""

    def __init__(
        self,
        *,
        phantom_dsn: str,
        exec_dsn: str,
        token: str | None = None,
        token_file: str | Path | None = None,
        token_loader: Callable[[], str] | None = None,
        tenant: str | None = None,
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
        err_stream: TextIO | None = None,
        require_initialize: bool = True,
        require_initialized_notification: bool = True,
        strict_initialize_params: bool = True,
        provenance_store: PhantomSqlProvenanceStore | None = None,
        provenance_dir: str | Path | None = None,
    ) -> None:
        super().__init__(
            max_line_bytes=max_line_bytes,
            err_stream=err_stream,
            require_initialize=require_initialize,
            require_initialized_notification=require_initialized_notification,
            strict_initialize_params=strict_initialize_params,
        )
        self._phantom_dsn = phantom_dsn
        self._exec_dsn = exec_dsn
        self._tenant = tenant
        self._token = token
        self._token_file = Path(token_file) if token_file is not None else None
        self._token_loader = token_loader
        self._session: PhantomDraftSession | None = None
        self._client = PhantomClient(
            exec_dsn,
            provenance_store=provenance_store,
            provenance_dir=provenance_dir,
        )
        # Server-side envelope vault: ref -> (envelope, byte_size, (session_id, tx_gen) | None)
        self._envelopes: OrderedDict[str, tuple[dict[str, Any], int, tuple[str, int] | None]] = OrderedDict()
        self._envelope_sql: dict[str, str] = {}
        self._envelope_bytes: int = 0

    def _instructions(self) -> str:
        return (
            "UNCOMMITTABLE (pgcage phantom) SQL sandbox on live PostgreSQL data. "
            "Prefer `phantom_draft` to execute one or more write statements, capture the masked Before/After diff, "
            "and immediately release row locks (<100ms, zero locks held between turns). "
            "Use `phantom_sql` for reads or interactive multi-step exploration — PostgreSQL structurally "
            "refuses COMMIT (SQLSTATE 25P99) so zero writes ever persist without human approval. "
            "Then call `phantom_propose` with `draft_ref` and a plain-English `summary` to submit the diff "
            "for human approval, or `phantom_undo` to propose an atomic rollback of an executed action. "
            "(Note: PostgreSQL SQL NOTIFY/LISTEN cannot be revoked via function ACLs.)"
        )

    def _resolve_token(self) -> str:
        if self._token_loader is not None:
            return self._token_loader()
        if self._token_file is not None:
            return load_grant_token(token_file=self._token_file)
        if self._token:
            return self._token
        raise JsonRpcError(-32000, "No server-side grant token configured")

    def _ensure_session(self) -> PhantomDraftSession:
        if self._session is None or not self._session.is_open:
            # Sol P1-10 + P1-11 + Neon P1-3: Extended-Query single-statement streaming + server preview lock + strict tenant binding!
            self._session = PhantomDraftSession(
                self._phantom_dsn,
                tenant=self._tenant,
                max_total_bytes=_MCP_ROWS_BYTE_BUDGET,
                single_statement_only=True,
                lock_preview=True,
                require_bound_tenant=True,
                lock_timeout_ms=2000,
                idle_in_tx_timeout_ms=15000,
            )
            self._session.open()
        return self._session

    def _stash_envelope(
        self,
        envelope: dict[str, Any],
        *,
        tx_key: tuple[str, int] | None,
        sql_text: str | None = None,
    ) -> str:
        size = len(json.dumps(envelope, separators=(",", ":"), allow_nan=False).encode("utf-8"))
        if size > _MAX_ENVELOPE_TOTAL_BYTES:
            raise JsonRpcError(-32603, "draft envelope exceeds server memory limit")
        ref = f"draft_{secrets.token_urlsafe(12)}"
        while (
            self._envelopes
            and (len(self._envelopes) >= _MAX_STORED_ENVELOPES or self._envelope_bytes + size > _MAX_ENVELOPE_TOTAL_BYTES)
        ):
            old_ref, (_old_env, old_sz, _old_key) = self._envelopes.popitem(last=False)
            self._envelope_sql.pop(old_ref, None)
            self._envelope_bytes -= old_sz
        self._envelopes[ref] = (envelope, size, tx_key)
        if isinstance(sql_text, str):
            bounded_sql = format_sql_preview(sql_text)
            if bounded_sql:
                self._envelope_sql[ref] = bounded_sql
        self._envelope_bytes += size
        return ref

    def _clear_session_envelopes(self, *, only_tx_key: tuple[str, int] | None = None) -> None:
        for k in [
            k for k, (_e, _sz, tkey) in self._envelopes.items()
            if tkey is not None and (only_tx_key is None or tkey == only_tx_key)
        ]:
            _, sz, _ = self._envelopes.pop(k)
            self._envelope_sql.pop(k, None)
            self._envelope_bytes -= sz

    def close(self) -> None:
        if self._session is not None:
            self._session.close()
            self._session = None
        self._envelopes.clear()
        self._envelope_sql.clear()
        self._envelope_bytes = 0

    def _tools_list(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "phantom_draft",
                "description": (
                    "Recommended zero-lock write tool: executes one or more SQL statements in an isolated "
                    "uncommittable session, captures the masked Before/After diff and `draft_ref`, and "
                    "immediately rolls back so zero row locks are held while thinking."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "statements": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 20,
                            "items": {"type": "string"},
                            "description": "Ordered list of single SQL statements to execute in one uncommittable draft.",
                        },
                        "sql": {
                            "type": "string",
                            "description": "Single SQL statement (convenience alternative to `statements`).",
                        },
                        "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                        "offset": {"type": "integer", "minimum": 0, "default": 0},
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "phantom_sql",
                "description": (
                    "Execute SQL inside an uncommittable transaction on live data. "
                    "SELECT/INSERT/UPDATE/DELETE run normally inside the draft; COMMIT is structurally "
                    "refused by PostgreSQL (SQLSTATE 25P99)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sql": {"type": "string", "description": "SQL statement to run in the uncommittable draft."},
                    },
                    "required": ["sql"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "phantom_preview",
                "description": (
                    "Preview the folded, PII-masked diff of all writes in the current draft transaction "
                    "and obtain an opaque `draft_ref` handle for `phantom_propose`."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                        "offset": {"type": "integer", "minimum": 0, "default": 0},
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "phantom_propose",
                "description": (
                    "Submit a previewed draft (by `draft_ref`, or the current active draft if omitted) "
                    "to the human approval queue (`AWAITING_APPROVAL`), and cleanly roll back the draft session."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "draft_ref": {"type": "string", "description": "Opaque handle returned by phantom_draft, phantom_preview, or phantom_race_compare."},
                        "summary": {"type": "string", "maxLength": 256, "description": "Plain-English summary shown to the human reviewer (untrusted agent note)."},
                        "operation_id": {"type": "string", "description": "Optional idempotency key."},
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "phantom_status",
                "description": "Inspect the current draft transaction counters or check an existing `action_uid` status.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action_uid": {"type": "string", "description": "Optional UUID of a previously proposed action."},
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "phantom_undo",
                "description": "Propose a server-side atomic undo of a previously EXECUTED phantom action (requires human approval).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_action_uid": {"type": "string", "description": "UUID of the executed phantom action to undo."},
                        "operation_id": {"type": "string", "description": "Optional idempotency key."},
                    },
                    "required": ["target_action_uid"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "phantom_race_compare",
                "description": (
                    "Run 1 to 5 candidate SQL scripts sequentially in isolated uncommittable sessions and compare "
                    "their masked diffs side by side. Zero writes commit. Each candidate gets a `draft_ref`."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "variants": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": _MAX_RACE_VARIANTS,
                            "items": {
                                "type": "object",
                                "properties": {
                                    "label": {"type": "string"},
                                    "sql": {"type": "string"},
                                },
                                "required": ["label", "sql"],
                                "additionalProperties": False,
                            },
                        },
                        "preview_limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
                    },
                    "required": ["variants"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "phantom_reset",
                "description": "Roll back and clear the current draft transaction without proposing anything.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            },
        ]

    def _dispatch(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "tools/list":
            return {"tools": self._tools_list()}
        if method != "tools/call":
            raise JsonRpcError(-32601, "Method not found")
        name = params.get("name")
        args = params.get("arguments")
        if not isinstance(name, str):
            raise JsonRpcError(-32602, "tools/call requires string name")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise JsonRpcError(-32602, "tools/call arguments must be an object")
        structured = self._use_structured()
        try:
            if name == "phantom_draft":
                return self._call_draft(args, structured)
            if name == "phantom_sql":
                return self._call_sql(args, structured)
            if name == "phantom_preview":
                return self._call_preview(args, structured)
            if name == "phantom_propose":
                return self._call_propose(args, structured)
            if name == "phantom_status":
                return self._call_status(args, structured)
            if name == "phantom_undo":
                return self._call_undo(args, structured)
            if name == "phantom_race_compare":
                return self._call_race(args, structured)
            if name == "phantom_reset":
                return self._call_reset(structured)
            raise JsonRpcError(-32602, f"Unknown tool: {sanitize_text_line(name, 80)}")
        except JsonRpcError:
            raise
        except CommitOutcomeUnknown as exc:
            # Sol P1-11: preserve indeterminate commit outcome distinctly from configuration errors!
            return _tool_result(
                {"ok": False, "code": "COMMIT_OUTCOME_UNKNOWN", "error": sanitize_text_line(str(exc), 300)},
                is_error=True,
                structured=structured,
            )
        except RuntimeError as exc:
            # Opus P2-5: surface session configuration errors (e.g. missing --tenant on multi-tenant login) clearly!
            return _tool_result(
                {"ok": False, "code": "SESSION_CONFIG_ERROR", "error": sanitize_text_line(str(exc), 300)},
                is_error=True,
                structured=structured,
            )
        except psycopg.Error as exc:
            info = classify_psycopg_error(exc)
            code = _extract_pgcage_code(exc)
            sqlstate = str(info.get("sqlstate") or exc.sqlstate or "ERROR")
            hint = str(info.get("hint") or "").strip()
            msg = f"{code} ({sqlstate})" + (f": {hint}" if hint else "")
            return _tool_result(
                {"ok": False, "code": code, "sqlstate": sqlstate, "error": sanitize_text_line(msg, 300)},
                is_error=True,
                structured=structured,
            )

    def _call_draft(self, args: dict[str, Any], structured: bool) -> dict[str, Any]:
        """Single-shot zero-lock draft: execute statements -> capture preview -> stash draft_ref -> immediately rollback."""
        raw_stmts = args.get("statements")
        raw_sql = args.get("sql")
        if raw_stmts is not None and raw_sql is not None:
            raise JsonRpcError(-32602, "phantom_draft accepts either `statements` or `sql`, not both")
        if raw_stmts is not None:
            if not isinstance(raw_stmts, list) or not (1 <= len(raw_stmts) <= 20):
                raise JsonRpcError(-32602, "statements must be a list of 1 to 20 SQL strings")
            stmts = raw_stmts
        elif raw_sql is not None:
            stmts = [raw_sql]
        else:
            raise JsonRpcError(-32602, "phantom_draft requires `statements` or `sql`")
        for s in stmts:
            if not isinstance(s, str) or not s.strip():
                raise JsonRpcError(-32602, "every statement must be a non-empty string")
            if len(s) > _MAX_SQL_CHARS:
                raise JsonRpcError(-32602, f"sql exceeds max length ({_MAX_SQL_CHARS})")
            tx_kind = classify_sql_tx_control(s)
            if tx_kind in ("FORBIDDEN", "COMMIT", "ROLLBACK"):
                return _tool_result(
                    {
                        "ok": False,
                        "sqlstate": "0A000",
                        "code": "TX_CONTROL_FORBIDDEN",
                        "error": "Transaction control statements are not allowed inside phantom_draft (drafts always roll back automatically)",
                    },
                    is_error=True,
                    structured=structured,
                )
        limit = args.get("limit", 50)
        offset = args.get("offset", 0)
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 200):
            raise JsonRpcError(-32602, "limit must be an integer in [1, 200]")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise JsonRpcError(-32602, "offset must be a non-negative integer")

        sess = PhantomDraftSession(
            self._phantom_dsn,
            tenant=self._tenant,
            max_total_bytes=_MCP_ROWS_BYTE_BUDGET,
            single_statement_only=True,
            lock_preview=True,
            require_bound_tenant=True,
            lock_timeout_ms=2000,
            idle_in_tx_timeout_ms=5000,
        )
        results: list[dict[str, Any]] = []
        try:
            sess.open()
            for idx, s in enumerate(stmts, start=1):
                res = sess.execute(s)
                results.append({"index": idx, **res})
                if not res.get("ok", False):
                    return _tool_result(
                        {"ok": False, "failed_index": idx, "results": results, "locks_released": True},
                        is_error=True,
                        structured=structured,
                    )
            prev = sess.preview(limit=limit, offset=offset)
            envelope = prev.get("envelope")
            if not isinstance(envelope, dict):
                raise JsonRpcError(-32603, "preview missing signed envelope")
            draft_ref = self._stash_envelope(envelope, tx_key=None, sql_text=sess.sql_preview())
        finally:
            sess.close()

        safe_view = {
            "ok": True,
            "draft_ref": draft_ref,
            "locks_released": True,
            "tenant": prev.get("tenant"),
            "diff_sha256": prev.get("diff_sha256"),
            "row_count": prev.get("row_count"),
            "byte_count": prev.get("byte_count"),
            "tables": prev.get("tables"),
            "summary": prev.get("summary"),
            "deferred_ok": prev.get("deferred_ok"),
            "deferred_error": prev.get("deferred_error"),
            "expires_at": prev.get("expires_at"),
            "page": prev.get("page"),
            "results": results,
        }
        return _tool_result(safe_view, structured=structured)

    def _call_sql(self, args: dict[str, Any], structured: bool) -> dict[str, Any]:
        sql_text = args.get("sql")
        if not isinstance(sql_text, str) or not sql_text.strip():
            raise JsonRpcError(-32602, "phantom_sql requires non-empty string sql")
        if len(sql_text) > _MAX_SQL_CHARS:
            raise JsonRpcError(-32602, f"sql exceeds max length ({_MAX_SQL_CHARS})")
        sess = self._ensure_session()
        tx_kind = classify_sql_tx_control(sql_text)
        if tx_kind == "FORBIDDEN":
            return _tool_result(
                {
                    "ok": False,
                    "sqlstate": "0A000",
                    "code": "TX_CONTROL_FORBIDDEN",
                    "error": "2PC (PREPARE/COMMIT/ROLLBACK PREPARED), chained transactions, internal savepoints, and ALTER ROLE are forbidden in phantom_sql",
                },
                is_error=True,
                structured=structured,
            )
        if tx_kind == "COMMIT":
            res = sess.try_commit()
            return _tool_result(res, is_error=res.get("refused", False) or res.get("code") == "UNEXPECTED_COMMIT", structured=structured)
        if tx_kind == "ROLLBACK":
            old_key = (sess.session_id, sess.tx_gen)
            sess.rollback()
            self._clear_session_envelopes(only_tx_key=old_key)
            return _tool_result({"ok": True, "rolled_back": True}, structured=structured)
        res = sess.execute(sql_text)
        if not res.get("ok") and res.get("code") == "PHANTOM_PREVIEW_LOCKED":
            res = {
                **res,
                "hint": "Call the phantom_preview tool instead of invoking phantom_preview_v1 directly",
            }
        return _tool_result(res, is_error=not res.get("ok", False), structured=structured)

    def _call_preview(self, args: dict[str, Any], structured: bool) -> dict[str, Any]:
        limit = args.get("limit", 50)
        offset = args.get("offset", 0)
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 200):
            raise JsonRpcError(-32602, "limit must be an integer in [1, 200]")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise JsonRpcError(-32602, "offset must be a non-negative integer")
        sess = self._ensure_session()
        prev = sess.preview(limit=limit, offset=offset)
        envelope = prev.get("envelope")
        if not isinstance(envelope, dict):
            raise JsonRpcError(-32603, "preview missing signed envelope")
        draft_ref = self._stash_envelope(
            envelope,
            tx_key=(sess.session_id, sess.tx_gen),
            sql_text=sess.sql_preview(),
        )
        # Strip signed envelope so it stays in server memory
        safe_view = {
            "ok": True,
            "draft_ref": draft_ref,
            "tenant": prev.get("tenant"),
            "diff_sha256": prev.get("diff_sha256"),
            "row_count": prev.get("row_count"),
            "byte_count": prev.get("byte_count"),
            "tables": prev.get("tables"),
            "summary": prev.get("summary"),
            "deferred_ok": prev.get("deferred_ok"),
            "deferred_error": prev.get("deferred_error"),
            "expires_at": prev.get("expires_at"),
            "page": prev.get("page"),
        }
        return _tool_result(safe_view, structured=structured)

    def _call_propose(self, args: dict[str, Any], structured: bool) -> dict[str, Any]:
        draft_ref = args.get("draft_ref")
        op_id = args.get("operation_id")
        summary = args.get("summary")
        if draft_ref is not None and not isinstance(draft_ref, str):
            raise JsonRpcError(-32602, "draft_ref must be a string")
        if op_id is not None and (not isinstance(op_id, str) or not _OP_ID_RE.fullmatch(op_id)):
            raise JsonRpcError(-32602, "operation_id must match ^[A-Za-z0-9_-]{8,64}$")
        if summary is not None and (not isinstance(summary, str) or len(summary) > 256):
            raise JsonRpcError(-32602, "summary must be a string up to 256 characters")
        envelope: dict[str, Any] | None = None
        entry_tx_key: tuple[str, int] | None = None
        entry_sql: str | None = None
        if draft_ref is not None:
            entry = self._envelopes.get(draft_ref)
            if entry is None:
                return _tool_result(
                    {"ok": False, "error": "UNKNOWN_DRAFT_REF", "message": "Call phantom_draft or phantom_preview first to get a valid draft_ref"},
                    is_error=True,
                    structured=structured,
                )
            envelope, _sz, entry_tx_key = entry
            entry_sql = self._envelope_sql.get(draft_ref)
        else:
            sess = self._ensure_session()
            entry_tx_key = (sess.session_id, sess.tx_gen)
            entry_sql = sess.sql_preview() or None
            prev = sess.preview(limit=1, offset=0)
            envelope = prev.get("envelope")
            if not isinstance(envelope, dict):
                return _tool_result({"ok": False, "error": "PHANTOM_EMPTY_DIFF"}, is_error=True, structured=structured)

        tok = self._resolve_token()
        res = self._client.propose(tok, envelope, operation_id=op_id, summary=summary, sql_text=entry_sql)
        if draft_ref is not None:
            popped = self._envelopes.pop(draft_ref, None)
            self._envelope_sql.pop(draft_ref, None)
            if popped is not None:
                self._envelope_bytes -= popped[1]
        # Sol P1-8 + P2-01: ONLY roll back active session if this draft came from its exact (session_id, tx_gen)!
        if (
            entry_tx_key is not None
            and self._session is not None
            and self._session.is_open
            and (self._session.session_id, self._session.tx_gen) == entry_tx_key
        ):
            self._session.rollback()
            self._clear_session_envelopes(only_tx_key=entry_tx_key)
        return _tool_result(res, structured=structured)

    def _call_status(self, args: dict[str, Any], structured: bool) -> dict[str, Any]:
        action_uid = args.get("action_uid")
        if action_uid is not None:
            if not isinstance(action_uid, str) or not _UUID_RE.match(action_uid):
                raise JsonRpcError(-32602, "action_uid must be a valid UUID")
            tok = self._resolve_token()
            return _tool_result(self._client.action_status(tok, action_uid), structured=structured)
        sess = self._ensure_session()
        return _tool_result(sess.status(), structured=structured)

    def _call_undo(self, args: dict[str, Any], structured: bool) -> dict[str, Any]:
        target_uid = args.get("target_action_uid")
        op_id = args.get("operation_id")
        if not isinstance(target_uid, str) or not _UUID_RE.match(target_uid):
            raise JsonRpcError(-32602, "target_action_uid must be a valid UUID")
        if op_id is not None and (not isinstance(op_id, str) or not _OP_ID_RE.fullmatch(op_id)):
            raise JsonRpcError(-32602, "operation_id must match ^[A-Za-z0-9_-]{8,64}$")
        tok = self._resolve_token()
        res = self._client.propose_undo(tok, target_uid, operation_id=op_id)
        return _tool_result(res, structured=structured)

    def _call_race(self, args: dict[str, Any], structured: bool) -> dict[str, Any]:
        raw_variants = args.get("variants")
        preview_limit = args.get("preview_limit", 25)
        if not isinstance(raw_variants, list) or not (1 <= len(raw_variants) <= _MAX_RACE_VARIANTS):
            raise JsonRpcError(-32602, f"variants must be a list of 1..{_MAX_RACE_VARIANTS} objects")
        if isinstance(preview_limit, bool) or not isinstance(preview_limit, int) or not (1 <= preview_limit <= 100):
            raise JsonRpcError(-32602, "preview_limit must be an integer in [1, 100]")
        pairs: list[tuple[str, str]] = []
        for idx, item in enumerate(raw_variants):
            if not isinstance(item, dict):
                raise JsonRpcError(-32602, f"variants[{idx}] must be an object")
            lbl = item.get("label")
            sq = item.get("sql")
            if not isinstance(lbl, str) or not lbl.strip() or len(lbl) > 64:
                raise JsonRpcError(-32602, f"variants[{idx}].label must be a string (1..64 chars)")
            if not isinstance(sq, str) or not sq.strip() or len(sq) > _MAX_SQL_CHARS:
                raise JsonRpcError(-32602, f"variants[{idx}].sql must be a non-empty string")
            pairs.append((lbl.strip(), sq))

        # Sol P1-11 + Neon P1-1: enforce forbidden tx-control checks on every variant AND run incrementally!
        safe_results: list[dict[str, Any]] = []
        for lbl, sq in pairs:
            if classify_sql_tx_control(sq) in ("FORBIDDEN", "COMMIT", "ROLLBACK"):
                safe_results.append({
                    "label": lbl,
                    "ok": False,
                    "sqlstate": "0A000",
                    "code": "TX_CONTROL_FORBIDDEN",
                    "error": "Transaction-control (2PC/COMMIT/ROLLBACK/CHAIN/internal savepoint) and ALTER ROLE statements are forbidden in phantom_race_compare",
                })
                continue
            one = race_compare(
                self._phantom_dsn,
                [(lbl, sq)],
                tenant=self._tenant,
                preview_limit=preview_limit,
                max_workers=1,
                single_statement_only=True,
                lock_preview=True,
                require_bound_tenant=True,
            )[0]
            env = one.pop("envelope", None)
            if one.get("ok") and isinstance(env, dict):
                one["draft_ref"] = self._stash_envelope(env, tx_key=None, sql_text=sq)
            safe_results.append(one)
        return _tool_result({"ok": True, "variants": safe_results}, structured=structured)

    def _call_reset(self, structured: bool) -> dict[str, Any]:
        if self._session is not None and self._session.is_open:
            self._session.rollback()
        self._clear_session_envelopes()
        return _tool_result({"ok": True, "reset": True}, structured=structured)

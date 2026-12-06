"""Zero-dependency MCP (Model Context Protocol) JSON-RPC 2.0 stdio transport for pgcage.

This module is the single home of the stdio framing and the lifecycle state machine used by
``pgcage.v5_runtime.DescriptorMcpServer`` (also importable from here as ``DescriptorMcpServer``):

* ``serve_stdio_frames`` — a binary, strictly UTF-8, newline-delimited frame reader with a hard
  per-frame size limit and a bounded drain for oversized frames (memory stays O(limit), and the
  next frame is never mis-parsed as the tail of the previous one).
* ``strict_json_loads`` — duplicate object keys, ``NaN``/``Infinity`` and numbers that overflow to
  infinity (``1e400``) are parse errors; replies are serialized with ``allow_nan=False``.
* ``McpStdioServer`` — the JSON-RPC envelope, id and params rules, the MCP lifecycle
  (``initialize`` -> ``notifications/initialized`` -> requests), protocol negotiation and the
  per-revision batching rules.

Trust boundary:
- The server runs OUTSIDE the LLM's trust boundary, holding a database login with zero table
  privileges and a server-side grant token (mode-0600 ``--token-file`` reloaded per call, or
  ``PGCAGE_GRANT_TOKEN``).
- The LLM NEVER supplies a tenant ID, grant token, credentials, or SQL.
- Protocol negotiation (DD-11): supports ``2025-11-25``, ``2025-06-18``, ``2025-03-26`` and
  ``2024-11-05``. The negotiated revision is kept per stdio session, a second ``initialize`` is
  rejected, batches are refused on ``>= 2025-06-18``, before ``initialize``, or when they contain
  ``initialize``, and ``outputSchema`` / ``structuredContent`` (with a text fallback) are emitted on
  ``>= 2025-06-18``.
"""

from __future__ import annotations

import io
import json
import math
import os
import sys
from typing import Any, BinaryIO, Callable, TextIO

from . import __version__
from .tokens import MAX_SECRET_FILE_BYTES, load_grant_token

__all__ = [
    "DEFAULT_MAX_LINE_BYTES",
    "JsonRpcError",
    "MAX_BATCH_SIZE",
    "MAX_DRAIN_MULTIPLIER",
    "McpStdioServer",
    "SUPPORTED_PROTOCOLS",
    "jsonrpc_error",
    "load_grant_token",
    "serve_stdio_frames",
    "strict_json_loads",
]

SUPPORTED_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
_BATCH_PROTOCOLS = frozenset({"2025-03-26", "2024-11-05"})
_STRUCTURED_PROTOCOLS = frozenset({"2025-11-25", "2025-06-18"})

DEFAULT_MAX_LINE_BYTES = 65_536
MIN_MAX_LINE_BYTES = 256
MAX_DRAIN_MULTIPLIER = 16
MAX_BATCH_SIZE = 16
MAX_TOKEN_FILE_BYTES = MAX_SECRET_FILE_BYTES  # one bound, defined once in `pgcage.tokens`


# ----------------------------------------------------------------------------------------------
# Shared stdio framing (W1-04 P1-2, W1B-D D-06): one reader, one parser, one writer
# ----------------------------------------------------------------------------------------------


class JsonRpcError(Exception):
    """A JSON-RPC 2.0 error response raised from a request handler.

    ``message`` and ``data`` are sent to the client verbatim, so they must be constants or values
    that were already sanitized (never ``str(exc)`` of a database or file error).
    """

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


def jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _reject_json_constant(_token: str) -> Any:
    raise ValueError("non-JSON constant not allowed")


def _finite_json_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON object key")
        out[key] = value
    return out


def strict_json_loads(text: str) -> Any:
    """``json.loads`` that refuses duplicate object keys (at every depth), ``NaN``/``Infinity`` and any
    number that only parses as an infinite float (``1e400``, ``-1e400``).

    Two parsers that disagree on which duplicate wins are a smuggling channel between a reviewing
    proxy and this server, so a frame with a repeated key is not a request at all.
    """
    return json.loads(text, object_pairs_hook=_unique_object_pairs, parse_constant=_reject_json_constant,
                      parse_float=_finite_json_float)


def validate_max_line_bytes(max_line_bytes: int) -> int:
    if isinstance(max_line_bytes, bool) or not isinstance(max_line_bytes, int) or max_line_bytes < MIN_MAX_LINE_BYTES:
        raise ValueError(f"max_line_bytes must be >= {MIN_MAX_LINE_BYTES}")
    return max_line_bytes


def _binary_input(inp: BinaryIO | TextIO | None) -> BinaryIO:
    if inp is None:
        return sys.stdin.buffer
    if isinstance(inp, io.TextIOBase):
        buf = getattr(inp, "buffer", None)  # W11 CD-12: a live text stream (sys.stdin) is streamed, never read to EOF first
        if isinstance(buf, io.BufferedIOBase):
            return buf  # type: ignore[return-value]
        return io.BytesIO(inp.read().encode("utf-8"))
    return inp  # type: ignore[return-value]


def _detach_stdout() -> None:
    """After EPIPE on the real stdout: point fd 1 at /dev/null so interpreter shutdown does not
    raise a second ``BrokenPipeError`` while flushing."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)
    except (OSError, ValueError, AttributeError):
        pass


def _frame_too_large(max_line_bytes: int, *, closing: bool = False) -> dict[str, Any]:
    message = f"Frame exceeds max_line_bytes ({max_line_bytes})"
    if closing:
        message += "; no newline within the drain limit, closing the session"
    return jsonrpc_error(None, -32600, message)


def serve_stdio_frames(
    handle: Callable[[Any], Any],
    inp: BinaryIO | TextIO | None = None,
    out: TextIO | None = None,
    *,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
) -> int:
    """Serve newline-delimited JSON-RPC over a byte stream until EOF. Returns a process exit code.

    Framing rules, identical for both pgcage MCP servers:

    * Input is read as BYTES. A frame is everything up to ``\\n`` (one trailing ``\\r`` is
      dropped). The payload may be at most ``max_line_bytes`` bytes: a payload of exactly the limit
      is accepted, one byte more is refused with ``-32600``.
    * At most ``max_line_bytes + 2`` bytes of a frame are ever held in memory. The rest of an
      oversized frame is discarded in bounded chunks up to ``MAX_DRAIN_MULTIPLIER * max_line_bytes``
      bytes; the reader then resumes exactly at the next frame. A frame still unterminated after
      the drain limit ends the session (exit code 1): continuing would mean parsing the middle of
      that frame as a request.
    * A frame that is not strict UTF-8, not JSON, contains ``NaN``/``Infinity`` or a duplicate
      object key, or nests too deeply is answered with ``-32700`` and the session continues.
    * A final frame without a newline is answered with ``-32700`` and never executed.
    * Blank lines are ignored. A closed output pipe ends the session quietly.

    ``handle`` receives the decoded JSON value and returns a response value or ``None``.
    """
    validate_max_line_bytes(max_line_bytes)
    raw_in = _binary_input(inp)
    writer = out if out is not None else sys.stdout
    max_drain = max_line_bytes * MAX_DRAIN_MULTIPLIER

    def send(resp: Any) -> bool:
        try:
            text = json.dumps(resp, default=str, separators=(",", ":"), allow_nan=False)
        except ValueError:
            # NaN/Infinity have no JSON spelling: answer with an error instead of emitting non-JSON.
            req_id = resp.get("id") if isinstance(resp, dict) and _is_valid_id(resp.get("id")) else None
            text = json.dumps(jsonrpc_error(req_id, -32603, "Internal error"), separators=(",", ":"))
        try:
            writer.write(text + "\n")
            writer.flush()
            return True
        except (BrokenPipeError, ConnectionResetError):
            if out is None:
                _detach_stdout()
            return False
        except ValueError:  # the stream was closed underneath us
            return False

    while True:
        try:
            line = raw_in.readline(max_line_bytes + 2)
        except (OSError, ValueError):
            return 1
        if not line:
            return 0
        if not line.endswith(b"\n"):
            if len(line) > max_line_bytes:
                drained = 0
                terminated = False
                hit_eof = False
                while drained < max_drain:
                    try:
                        chunk = raw_in.readline(min(max_line_bytes, max_drain - drained))
                    except (OSError, ValueError):
                        return 1
                    if not chunk:
                        hit_eof = True
                        break
                    drained += len(chunk)
                    if chunk.endswith(b"\n"):
                        terminated = True
                        break
                if terminated:
                    if not send(_frame_too_large(max_line_bytes)):
                        return 0
                    continue
                send(_frame_too_large(max_line_bytes, closing=not hit_eof))
                return 0 if hit_eof else 1
            if line.strip():
                send(jsonrpc_error(None, -32700, "Unterminated frame"))
            return 0

        payload = line[:-1]
        if payload.endswith(b"\r"):
            payload = payload[:-1]
        if len(payload) > max_line_bytes:
            if not send(_frame_too_large(max_line_bytes)):
                return 0
            continue
        if not payload.strip():
            continue
        try:
            msg = strict_json_loads(payload.decode("utf-8", errors="strict"))
        except (UnicodeDecodeError, ValueError, RecursionError):  # JSONDecodeError is a ValueError
            if not send(jsonrpc_error(None, -32700, "Parse error")):
                return 0
            continue
        try:
            resp = handle(msg)
        except Exception:  # a handler bug must never take the session down or leak its text
            resp = jsonrpc_error(None, -32603, "Internal error")
        if resp is not None and not send(resp):
            return 0


def _is_valid_id(value: Any) -> bool:
    return isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool))


class McpStdioServer:
    """JSON-RPC 2.0 envelope + MCP lifecycle shared by both pgcage MCP servers.

    Subclasses implement ``_dispatch(method, params)`` for everything after the handshake and may
    override ``_capabilities``, ``_instructions`` and ``_on_initialize``.

    Lifecycle:

    * ``ping`` is always answered.
    * Before ``initialize`` every other request is refused with ``-32002``; a second
      ``initialize`` is refused with ``-32600``.
    * With ``require_initialized_notification`` (the stdio default) requests stay refused until
      the client's ``notifications/initialized`` arrives, exactly as the MCP lifecycle prescribes.
    * A message without an ``id`` is a notification: it is never answered and never executes a
      request method. A ``notifications/*`` method WITH an ``id`` is an invalid request.
    * ``strict_initialize_params`` requires ``protocolVersion``, ``capabilities`` and
      ``clientInfo{name, version}`` in ``initialize``.
    """

    def __init__(
        self,
        *,
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
        err_stream: TextIO | None = None,
        require_initialize: bool = True,
        require_initialized_notification: bool = True,
        strict_initialize_params: bool = True,
    ) -> None:
        self._max_line_bytes = validate_max_line_bytes(max_line_bytes)
        self._err = err_stream or sys.stderr
        self._require_initialize = bool(require_initialize)
        self._require_initialized_notification = bool(require_initialized_notification)
        self._strict_initialize_params = bool(strict_initialize_params)
        self._init_received = False
        self._initialized = not self._require_initialize
        self._protocol_version: str | None = None if self._require_initialize else SUPPORTED_PROTOCOLS[0]

    # -- overridable hooks ---------------------------------------------------------------------
    def _capabilities(self) -> dict[str, Any]:
        return {"tools": {"listChanged": False}}

    def _instructions(self) -> str | None:
        return None

    def _on_initialize(self, version: str, params: dict[str, Any]) -> dict[str, Any] | None:
        """Called before ``initialize`` is accepted. Raise ``JsonRpcError`` to refuse it; return a
        dict to merge extra members into the result."""
        return None

    def _dispatch(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        raise JsonRpcError(-32601, "Method not found")

    # -- shared state --------------------------------------------------------------------------
    @property
    def protocol_version(self) -> str | None:
        return self._protocol_version

    def _use_structured(self) -> bool:
        return self._protocol_version in _STRUCTURED_PROTOCOLS

    def _log(self, text: str) -> None:
        try:
            print(f"pgcage-mcp: {text}", file=self._err, flush=True)
        except (OSError, ValueError):
            pass

    # -- envelope ------------------------------------------------------------------------------
    def _handle_single(self, msg: Any, *, in_batch: bool = False) -> dict[str, Any] | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return jsonrpc_error(None, -32600, "Invalid Request")
        has_id = "id" in msg
        req_id = msg.get("id")
        if has_id and not _is_valid_id(req_id):
            return jsonrpc_error(None, -32600, "Invalid Request id")

        method = msg["method"]
        params = msg.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            if not has_id:
                return None
            return jsonrpc_error(req_id, -32602, "Invalid params")

        if not has_id:
            # Notifications never execute request methods and are never answered.
            if method == "notifications/initialized" and self._init_received:
                self._initialized = True
            return None
        if method.startswith("notifications/"):
            return jsonrpc_error(req_id, -32600, "notification method must not include id")

        if method == "initialize":
            if in_batch:
                return jsonrpc_error(req_id, -32600, "initialize cannot be batched")
            if self._init_received:
                return jsonrpc_error(req_id, -32600, "Server already initialized")
            req_ver = params.get("protocolVersion")
            if self._strict_initialize_params:
                if not isinstance(req_ver, str) or not req_ver.strip():
                    return jsonrpc_error(req_id, -32602, "initialize requires string protocolVersion")
                if not isinstance(params.get("capabilities"), dict):
                    return jsonrpc_error(req_id, -32602, "initialize requires object capabilities")
                client_info = params.get("clientInfo")
                if (
                    not isinstance(client_info, dict)
                    or not isinstance(client_info.get("name"), str)
                    or not client_info["name"]
                    or not isinstance(client_info.get("version"), str)
                    or not client_info["version"]
                ):
                    return jsonrpc_error(req_id, -32602, "initialize requires clientInfo with string name and version")
            version = req_ver if isinstance(req_ver, str) and req_ver in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
            previous = self._protocol_version
            self._protocol_version = version
            try:
                extra = self._on_initialize(version, params)
            except JsonRpcError as exc:
                self._protocol_version = previous
                return jsonrpc_error(req_id, exc.code, exc.message, exc.data)
            except Exception as exc:
                self._protocol_version = previous
                self._log(f"initialize failed ({type(exc).__name__})")
                return jsonrpc_error(req_id, -32603, "Internal error")
            self._init_received = True
            if not self._require_initialized_notification:
                self._initialized = True
            result: dict[str, Any] = {
                "protocolVersion": version,
                "capabilities": self._capabilities(),
                "serverInfo": {"name": "pgcage", "version": __version__},
            }
            instructions = self._instructions()
            if instructions:
                result["instructions"] = instructions
            if extra:
                result.update(extra)
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if not self._initialized:
            return jsonrpc_error(req_id, -32002, "Server not initialized")

        try:
            result = self._dispatch(method, params)
        except JsonRpcError as exc:
            return jsonrpc_error(req_id, exc.code, exc.message, exc.data)
        except Exception as exc:
            self._log(f"request failed ({type(exc).__name__})")
            return jsonrpc_error(req_id, -32603, "Internal error")
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def handle_message(self, msg: Any) -> dict[str, Any] | list[dict[str, Any]] | None:
        """Process one decoded JSON-RPC 2.0 message or a version-gated, bounded batch (DD-11)."""
        if isinstance(msg, list):
            if not msg:
                return jsonrpc_error(None, -32600, "Empty batch")
            if self._require_initialize and not self._init_received:
                return jsonrpc_error(None, -32600, "JSON-RPC batches are not allowed before initialize")
            if self._protocol_version not in _BATCH_PROTOCOLS:
                return jsonrpc_error(
                    None, -32600, f"JSON-RPC batching is not supported in MCP {self._protocol_version}")
            if len(msg) > MAX_BATCH_SIZE:
                return jsonrpc_error(None, -32600, f"Batch exceeds max size ({MAX_BATCH_SIZE})")
            if any(isinstance(item, dict) and item.get("method") == "initialize" for item in msg):
                return jsonrpc_error(None, -32600, "initialize cannot be batched")
            responses: list[dict[str, Any]] = []
            for item in msg:
                resp = self._handle_single(item, in_batch=True)
                if resp is not None:
                    responses.append(resp)
            return responses if responses else None
        return self._handle_single(msg, in_batch=False)

    def close(self) -> None:
        """Release whatever the server holds (connections). Called when the stdio session ends."""

    def serve_stdio(self, inp: BinaryIO | TextIO | None = None, out: TextIO | None = None) -> int:
        try:
            return serve_stdio_frames(self.handle_message, inp, out, max_line_bytes=self._max_line_bytes)
        finally:
            self.close()


def __getattr__(name: str) -> Any:
    # `DescriptorMcpServer` lives in `pgcage.v5_runtime` and `PhantomMcpServer` lives in `pgcage.phantom_mcp`;
    # expose both lazily so `from pgcage.mcp_server import ...` works cleanly.
    if name in ("DescriptorMcpServer", "DescriptorDriftError"):
        from . import v5_runtime

        return getattr(v5_runtime, name)
    if name == "PhantomMcpServer":
        from . import phantom_mcp

        return phantom_mcp.PhantomMcpServer
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

"""Shared error taxonomy and sanitizers for every surface that shows or stores an error.

One module answers three questions that used to be answered three different ways (W1-04 P1-1,
W1-10 F-05/F-14, W1B-C C-16):

* ``classify_psycopg_error(exc)`` — for agents (both MCP servers) and SDK callers: which stable
  code is this, is a retry useful, and is the grant finished? The answer is a small dict of
  constants plus, at most, one strictly allowlisted ``CODE[:detail]`` string from the server.
* ``sanitize_psycopg_error_for_cli(exc)`` — for operators (``pgcage`` CLI and CI): the server's own
  primary message and SQLSTATE, so a failed ``install``/``migrate`` can be diagnosed, with the
  ``check DSN and connectivity`` line kept for errors that really are about connectivity.
* ``sanitize_worker_error(exc_or_msg)`` — for the ledger: a bounded token that is safe to persist
  in ``pgcage.actions`` and to show to approvers, never the provider's exception text.

Why a server message is safe to show when a client message is not: libpq builds client-side
errors from the connection string it failed to parse or use, so they can quote a password. Those
errors carry no SQLSTATE. An error that has both a SQLSTATE and ``diag.message_primary`` was
written by the PostgreSQL server, which never saw the client's DSN. Class ``08`` (connection
exception) is treated like the client-side case.

This module imports nothing from the rest of the package and nothing from psycopg: errors are
read by duck typing (``.sqlstate``, ``.diag.message_primary``, ``.diag.message_hint``), so it can
be imported by the lightest client and tested without a database.
"""

from __future__ import annotations

import re
from typing import Any, NamedTuple

__all__ = [
    "CONTROL_CHARS_RE",
    "ErrorInfo",
    "PGCAGE_SQLSTATES",
    "SAFE_CODE_RE",
    "classify_psycopg_error",
    "classify_sqlstate",
    "generic_code_for_sqlstate",
    "redact_secrets",
    "safe_error_code",
    "sanitize_psycopg_error_for_cli",
    "sanitize_text_line",
    "sanitize_worker_error",
]

# ----------------------------------------------------------------------------------------------
# Text hygiene shared by every sanitizer
# ----------------------------------------------------------------------------------------------

MAX_CLI_MESSAGE_CHARS = 240
MAX_CLI_HINT_CHARS = 160
MAX_WORKER_ERROR_CHARS = 200

# C0, DEL, C1, the Unicode line/paragraph separators, and the invisible/bidi format characters
# that can reorder or hide text in a log line.
_CONTROL_RE = re.compile("[\\x00-\\x1f\\x7f-\\x9f\\u061c\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u2069\\ufeff]")
# The same class under a public name: `tokens.py` (secret files) and `gha_runner.py` (CI logs) use this
# object instead of spelling the ranges again, so the three sanitizers cannot drift apart.
CONTROL_CHARS_RE = _CONTROL_RE
_SPACE_RUN_RE = re.compile(r" {2,}")
_TOKEN_RE = re.compile(r"pgc1_[A-Za-z0-9_-]{20,}")
# Anything that looks like a connection string. A server message has no business containing one,
# so a match withholds the whole message instead of trusting a partial redaction (a password with
# a space in it would otherwise leave its tail behind). The libpq `password=` form takes a quoted
# value whole - `password='my secret pass'` - and an unterminated quote runs to the end of the text.
_DSN_TAINT_RE = re.compile(
    r"(?i)\b(?:postgres(?:ql)?|pgsql|pg|jdbc:[a-z0-9]+)://\S+"
    r"|//[^/@\s]+:[^/@\s]*@"
    r"|\b(?:password|passwd|sslpassword|passfile)\s*=\s*(?:'(?:\\.|[^'\\])*'?|\"(?:\\.|[^\"\\])*\"?|(?:\\.|\S)+)"
)
_URL_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,15}://\S+")
# A name that says "the value next to me is a credential". The name may be quoted (JSON, a Python
# dict repr) and the quote may itself be backslash-escaped (JSON inside a JSON string). The lookbehind
# anchors a candidate at the START of a name run, which keeps the scan linear on long dotted text.
_SECRET_KEY_RE = re.compile(
    r"(?i)(?:\\?[\"'])?(?<![a-z0-9_.-])(?P<key>"
    r"[a-z0-9_.-]*(?:api[_-]?key|access[_-]?key|private[_-]?key|secret|token|passw(?:or)?d|passwd|passphrase"
    r"|passcode|pwd|auth(?:orization)?|signature|credential|session|cookie|jwt|bearer)[a-z0-9_.-]*"
    r"|[a-z0-9_.-]*pass"
    r")(?:\\?[\"'])?\s*[=:]\s*"
)
# Authorization schemes: the credential is the token AFTER the scheme word.
_AUTH_SCHEME_WORDS = r"bearer|basic|token|api-?key|digest|negotiate|ntlm|hmac|signature|aws4-hmac-sha256"
_AUTH_SCHEME_RE = re.compile(rf"(?i)(?P<scheme>{_AUTH_SCHEME_WORDS})\s+")
_ANY_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}[ \t]+(?=\S)")
# libpq takes a backslash-escaped character into an unquoted keyword value (`password=two\ words` is one value).
_BARE_VALUE_RE = re.compile(r"(?:\\.|[^\s&,;'\"\\])+")
# `Digest username="u", realm="r", nonce="...", response="..."`: every parameter goes.
_AUTH_PARAMS_RE = re.compile(r"(?:\s*,?\s*[A-Za-z][A-Za-z0-9_-]*\s*=\s*(?:\"(?:\\.|[^\"\\])*\"?|[^\s,\"]+))+")
# `Cookie: sid=...; theme=dark` and `Set-Cookie: sid=...; Path=/; HttpOnly`: the whole pair list. A value may
# be quoted (RFC 6265 `cookie-value`): the quotes and what they hold go with it.
_COOKIE_VALUE = r"""(?:"[^"]*"?|'[^']*'?|[^\s;"']*)"""
_COOKIE_PAIRS_RE = re.compile(rf"[^\s;,=\"']+(?:={_COOKIE_VALUE})?(?:\s*;\s*[^\s;,=\"']+(?:={_COOKIE_VALUE})?)*")
# The credential may be `id:secret` (`Basic`-style pairs in provider errors): colons inside it belong to it,
# leading ones too (RFC 7617 allows an empty user-id, `:secret`, and a colon in the password, `u::secret`).
# A trailing colon is prose (`Basic reason: ...`).
_BEARER_RE = re.compile(rf"(?i)\b({_AUTH_SCHEME_WORDS})\s+(:*[A-Za-z0-9._~+/=-]+(?::+[A-Za-z0-9._~+/=-]+)*)")
# A long opaque run that mixes letters and digits is treated as key material (provider keys, JWTs,
# hex digests, UUIDs). Plain snake_case words, however long, are left alone.
_OPAQUE_RE = re.compile(r"[A-Za-z0-9_+/=.-]{24,}")
# Redaction works on a bounded prefix: the result is truncated to a few hundred characters anyway,
# and the key-name patterns are quadratic on a megabyte of dots and dashes.
_MAX_REDACT_SCAN_CHARS = 8192
_BRACKETS = {"{": "}", "[": "]", "(": ")"}


def _strip_controls(text: str) -> str:
    return _SPACE_RUN_RE.sub(" ", _CONTROL_RE.sub(" ", text)).strip()


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: max(limit - 1, 0)] + "…"


def sanitize_text_line(text: object, limit: int = MAX_CLI_MESSAGE_CHARS) -> str:
    """One printable line: control characters become spaces, ``pgc1_`` tokens are redacted, the
    legacy ``##[command]`` workflow-command marker is broken up, and the result is truncated.

    This does not decide whether the text may be shown at all; it only makes shown text inert.
    """
    s = _TOKEN_RE.sub("pgc1_<redacted>", _strip_controls(str(text)))
    return _truncate(s.replace("##[", "# #["), limit)


def _quoted_end(s: str, i: int) -> int:
    """Index just past the quoted string that opens at `s[i]` (`"`, `'`, or the escaped `\\"` / `\\'`).

    An unterminated quote runs to the end of the text: whatever follows it may be the secret.
    """
    n = len(s)
    escaped = s[i] == "\\"
    quote = s[i + 1] if escaped else s[i]
    j = i + (2 if escaped else 1)
    while j < n:
        ch = s[j]
        if ch == "\\":
            # A backslash run: pairs are literal backslashes, an odd one escapes the next character. Inside an
            # escaped string (JSON in a JSON string) the run decodes once more: `\"` closes it, `\\\"` is a
            # literal quote in the value, `\\\\\"` a literal backslash and then the closing quote.
            k = 1
            while j + k < n and s[j + k] == "\\":
                k += 1
            if escaped and k % 4 == 1 and s.startswith(quote, j + k):
                return j + k + 1
            j += k + k % 2
            continue
        if ch == quote:
            if not escaped and s.startswith(quote, j + 1):  # SQL / CSV doubling: `'abc''def'` is one string
                j += 2
                continue
            return j + 1
        j += 1
    return n


def _balanced_end(s: str, i: int) -> int:
    """Index just past the bracketed value that opens at `s[i]`; the end of the text when unbalanced."""
    n = len(s)
    stack = [_BRACKETS[s[i]]]
    j = i + 1
    while j < n and stack:
        ch = s[j]
        if ch in "\"'":
            j = _quoted_end(s, j)
            continue
        if ch in _BRACKETS:
            stack.append(_BRACKETS[ch])
        elif ch == stack[-1]:
            stack.pop()
        j += 1
    return j if not stack else n


def _secret_value_end(s: str, i: int, key: str) -> int:
    """Where the value of a credential-named key ends: a whole quoted string, a whole bracketed
    structure, a cookie pair list, or `<scheme> <credentials>` / one bare token."""
    n = len(s)
    if i >= n:
        return i
    ch = s[i]
    if ch in "\"'" or (ch == "\\" and i + 1 < n and s[i + 1] in "\"'"):
        return _quoted_end(s, i)
    if ch in _BRACKETS:
        return _balanced_end(s, i)
    if "cookie" in key:
        m = _COOKIE_PAIRS_RE.match(s, i)
        return m.end() if m else i
    scheme = _AUTH_SCHEME_RE.match(s, i)
    if scheme is None and key in ("authorization", "proxy-authorization"):
        scheme = _ANY_SCHEME_RE.match(s, i)  # an unknown scheme word is still followed by credentials
    if scheme is not None:
        i = scheme.end()
        params = _AUTH_PARAMS_RE.match(s, i)
        if params is not None:
            return params.end()
        if i < n and s[i] in "\"'":
            return _quoted_end(s, i)
    bare = _BARE_VALUE_RE.match(s, i)
    return bare.end() if bare else i


def _redact_key_values(s: str) -> str:
    """Replace the value of every credential-named key with `<redacted>` - through the closing quote
    or bracket, so no tail of a quoted secret is left behind."""
    out: list[str] = []
    pos = 0
    while True:
        m = _SECRET_KEY_RE.search(s, pos)
        if m is None:
            break
        end = _secret_value_end(s, m.end(), m.group("key").lower())
        out.append(s[pos:m.start()])
        out.append(f"{m.group('key')}=<redacted>")
        pos = max(end, m.end())
    out.append(s[pos:])
    return "".join(out)


def _redact_scheme(m: re.Match[str]) -> str:
    scheme, credential = m.group(1), m.group(2)
    if len(credential) < 8 and ":" not in credential:  # a short word is prose; `Basic :secret` is a credential
        return m.group(0)
    if scheme.lower() not in ("bearer", "basic"):
        # `token`, `signature`, ... are ordinary words too ("token mismatch"): only a run that looks
        # like key material is taken for a credential.
        if len(credential) < 20 and not any(c.isdigit() for c in credential):
            return m.group(0)
    return f"{scheme} <redacted>"


def redact_secrets(text: object, limit: int = MAX_WORKER_ERROR_CHARS) -> str:
    """Best-effort scrub of free text that may carry credentials (provider errors, handler notes).

    Removes whole URLs (query strings and userinfo are where keys live); the value of every key
    whose name looks like a credential - bare (``api_key=...``), quoted (``token='...'``,
    ``password="two words"``), inside JSON or a dict repr (``{"api_key": "..."}``), behind an
    authorization scheme (``Authorization: Token ...``, ``Digest ...``) or in a ``Cookie`` /
    ``Set-Cookie`` header; libpq ``password=`` pairs; ``pgc1_`` tokens; and long opaque
    letter+digit runs. Then strips control characters and truncates. Use ``sanitize_worker_error``
    for anything persisted.
    """
    s = _strip_controls(str(text)[:_MAX_REDACT_SCAN_CHARS])
    s = _TOKEN_RE.sub("pgc1_<redacted>", s)
    s = _URL_RE.sub("<url>", s)
    s = _redact_key_values(s)
    s = _DSN_TAINT_RE.sub("<redacted>", s)
    s = _BEARER_RE.sub(_redact_scheme, s)

    def _opaque(m: re.Match[str]) -> str:
        run = m.group(0)
        mixed = any(c.isdigit() for c in run) and any(c.isalpha() for c in run)
        return "<redacted>" if mixed else run

    s = _OPAQUE_RE.sub(_opaque, s)
    return _truncate(s.replace("##[", "# #["), limit)


# ----------------------------------------------------------------------------------------------
# Taxonomy
# ----------------------------------------------------------------------------------------------


class ErrorInfo(NamedTuple):
    """Static classification of one error code. Every field is a constant from this module."""

    code: str
    category: str
    retryable: bool
    terminal_for_grant: bool
    guidance: str


# `CODE` or `CODE:detail`, exactly as pgcage routines raise them. No spaces, quotes or slashes, so
# a matching message cannot carry prose, SQL, a URL or a path.
SAFE_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}(?::[A-Za-z0-9_.:>-]{0,128})?$")
# The code at the start of a longer message. Several preflights append prose to their code
# (`CODE:3 (pass --force to override)`), which SAFE_CODE_RE rightly refuses as a whole; the head is
# still a stable code, and it is only ever used after a lookup in `_CODE_INFO`.
_CODE_HEAD_RE = re.compile(r"^([A-Z][A-Z0-9_]{2,63})(?![A-Za-z0-9_])")
_SQLSTATE_RE = re.compile(r"^[0-9A-Z]{5}$")

_RETRY_SAME_OP = "safe to retry with the same operation_id"

# Defaults per SQLSTATE. The generic names for the states the v0.4 MCP server already exposed
# (28000, 22023, 42501, 55000, 55P03, 57014, P0402-P0410, P0423) are unchanged.
_SQLSTATE_INFO: dict[str, ErrorInfo] = {
    "28000": ErrorInfo(
        "GRANT_INVALID", "auth", False, True,
        "grant token is invalid, expired, revoked, or lacks the required scope; stop retrying and ask "
        "the operator for a fresh grant"),
    "28P01": ErrorInfo(
        "AUTH_FAILED", "connection", False, False,
        "the database rejected this login role's password; check the lane's DSN and whether the password "
        "has expired (VALID UNTIL)"),
    "22023": ErrorInfo(
        "INVALID_ARGUMENT", "validation", False, False,
        "an argument failed policy validation; fix the arguments before calling again"),
    "3F000": ErrorInfo(
        "INVALID_SCHEMA_NAME", "contract", False, False,
        "a schema referenced by the spec or journal does not exist or is invalid"),
    "42501": ErrorInfo(
        "PERMISSION_DENIED", "permission", False, False,
        "permission denied by PostgreSQL; this login role is not allowed to do that"),
    "42704": ErrorInfo(
        "UNDEFINED_OBJECT", "contract", False, False,
        "a role or object the cage expects does not exist; compare the database with the spec"),
    "42P01": ErrorInfo(
        "UNDEFINED_TABLE", "contract", False, False,
        "a table the cage expects does not exist; compare the database with the spec"),
    "42P06": ErrorInfo(
        "ALREADY_INSTALLED", "contract", False, False,
        "pgcage schemas already exist; use pgcage migrate or pgcage upgrade instead of install"),
    "42883": ErrorInfo(
        "UNDEFINED_ROUTINE", "contract", False, False,
        "the routine does not exist with that signature; the client and the installed cage are different "
        "versions, or the call is missing its pg_catalog casts"),
    "0A000": ErrorInfo(
        "UNSUPPORTED", "unsupported", False, False,
        "the server or the migration wrapper does not support this operation (pgcage needs PostgreSQL 16+)"),
    "25001": ErrorInfo(
        "CONTRACT_OR_ISOLATION_ERROR", "contract", False, False,
        "call each pgcage routine as its own READ COMMITTED statement, outside an explicit transaction"),
    "25006": ErrorInfo(
        "READ_ONLY_DATABASE", "transient", False, False,
        "the database is read-only (a standby, or default_transaction_read_only); writes must go to the primary"),
    # The two session-ending timeouts. PostgreSQL rolls the transaction back and closes the connection,
    # so nothing was committed: reconnect and repeat the call under the same operation_id.
    "25P03": ErrorInfo(
        "TIMEOUT", "transient", True, False,
        "the server ended an idle-in-transaction session (idle_in_transaction_session_timeout) and rolled it "
        f"back; reconnect, then it is {_RETRY_SAME_OP}"),
    "25P04": ErrorInfo(
        "TIMEOUT", "transient", True, False,
        "the server ended the transaction (transaction_timeout) and rolled it back; reconnect, then it is "
        f"{_RETRY_SAME_OP}"),
    "25P99": ErrorInfo(
        "PHANTOM_UNCOMMITTABLE", "policy", False, False,
        "phantom transactions cannot commit writes to protected tables; call phantom_preview_v1(), ROLLBACK, "
        "then propose the draft through the exec lane"),
    "54000": ErrorInfo(
        "PROGRAM_LIMIT_EXCEEDED", "limit", False, False,
        "a PostgreSQL program limit was exceeded (row, column, payload size, or budget)"),
    "55000": ErrorInfo(
        "CONTRACT_OR_ISOLATION_ERROR", "contract", False, False,
        "a database contract or transaction-isolation check failed; this needs an operator, not a retry"),
    "55006": ErrorInfo(
        "OBJECT_IN_USE", "conflict", False, False,
        "the operation is blocked by in-flight work; wait for it to finish or drain it first"),
    "55P03": ErrorInfo("LOCK_TIMEOUT", "transient", True, False, f"database lock wait timed out; {_RETRY_SAME_OP}"),
    "57014": ErrorInfo(
        "TIMEOUT", "transient", True, False, f"the statement timed out or was cancelled; {_RETRY_SAME_OP}"),
    "40001": ErrorInfo(
        "SERIALIZATION_FAILURE", "transient", True, False,
        f"the transaction lost a concurrent-update race; {_RETRY_SAME_OP}"),
    "40P01": ErrorInfo("DEADLOCK_DETECTED", "transient", True, False, f"deadlock detected; {_RETRY_SAME_OP}"),
    "23503": ErrorInfo(
        "BIJECTION_FK_VIOLATION", "integrity", False, False,
        "a projection receipt and its journal posting must be written in the same transaction with "
        "matching evidence (commit-time bijection); nothing was committed"),
    "23505": ErrorInfo(
        "UNIQUE_VIOLATION", "integrity", False, False,
        "a uniqueness rule refused the write; the row already exists"),
    "23514": ErrorInfo("CHECK_VIOLATION", "integrity", False, False, "a table constraint refused the write"),
    "2BP01": ErrorInfo(
        "DEPENDENT_OBJECTS", "contract", False, False,
        "other objects still depend on this one; run pgcage uninstall (and any owner revoke scripts) first"),
    "XX000": ErrorInfo(
        "INTERNAL_ERROR", "internal", False, False,
        "the cage reported an internal inconsistency; run pgcage check and involve an operator"),
    "P0402": ErrorInfo(
        "BUDGET_EXCEEDED", "budget", False, False,
        "a budget or spend cap is exhausted; wait for the window to roll or ask an operator, do not retry now"),
    "P0403": ErrorInfo(
        "FORBIDDEN", "policy", False, False, "the action is forbidden by policy; a retry will not change that"),
    "P0404": ErrorInfo(
        "NOT_FOUND", "not_found", False, False, "the subject was not found or is not eligible for this tenant"),
    "P0409": ErrorInfo(
        "CONFLICT", "conflict", False, False,
        "idempotency conflict or illegal state transition; re-read the current state before deciding what to do"),
    "P0410": ErrorInfo("EXPIRED", "expired", False, False, "the approval deadline has passed; submit a new action"),
    "P0422": ErrorInfo(
        "PRECONDITION_FAILED", "limit", False, False,
        "a guard on the subject row refused the action (limit reached or the row changed); re-read it first"),
    "P0423": ErrorInfo(
        "LOCKED_OR_PAUSED", "paused", False, False,
        "the tenant is paused or the subject has an active hold; an operator or approver must release it"),
    "P0429": ErrorInfo(
        "DELEGATION_LIMIT_EXCEEDED", "limit", False, False,
        "this grant has created its maximum number of child grants (revoked and expired children still count)"),
}

_DEFAULT_BY_CLASS: dict[str, ErrorInfo] = {
    "08": ErrorInfo(
        "CONNECTION_ERROR", "connection", True, False, f"the database connection failed; {_RETRY_SAME_OP}"),
    "22": ErrorInfo("INVALID_ARGUMENT", "validation", False, False, "the database rejected a value as malformed"),
    "23": ErrorInfo("INTEGRITY_VIOLATION", "integrity", False, False, "a table constraint refused the write"),
    "40": ErrorInfo("TRANSACTION_ROLLBACK", "transient", True, False, f"the transaction was rolled back; {_RETRY_SAME_OP}"),
    "53": ErrorInfo(
        "RESOURCE_EXHAUSTED", "transient", True, False,
        f"the server is out of a resource (connections, memory, disk); back off, then it is {_RETRY_SAME_OP}"),
    "57": ErrorInfo(
        "OPERATOR_INTERVENTION", "transient", True, False,
        f"the server cancelled or shut down the session; {_RETRY_SAME_OP}"),
}
_UNKNOWN_SERVER = ErrorInfo("DB_ERROR", "internal", False, False, "the database refused the operation")
_CLIENT_SIDE = ErrorInfo(
    "CONNECTION_ERROR", "connection", True, False, f"the database could not be reached; {_RETRY_SAME_OP}")
_NOT_A_DB_ERROR = ErrorInfo("INTERNAL_ERROR", "internal", False, False, "the request failed before reaching the database")

# SQLSTATEs pgcage routines raise on purpose. A server `CODE[:detail]` message is only surfaced
# as a code under one of these.
PGCAGE_SQLSTATES: frozenset[str] = frozenset({
    "22023", "23503", "23514", "25001", "25P99", "28000", "2BP01", "0A000", "3F000", "40001", "42501", "42704", "42P01", "42P06",
    "54000", "55000", "55006", "55P03", "57014", "XX000",
    "P0402", "P0403", "P0404", "P0409", "P0410", "P0422", "P0423", "P0429",
})

_GRANT_FENCED = (
    "every grant is refused until an operator runs pgcage rebind (or disarms the copy) and mints fresh grants")
_NARROW_ONLY = "a delegated grant can only narrow its parent; the caveat after the colon tried to widen it"
_EXTERNAL_ROLES = (
    "externally provisioned roles do not match 01_roles_contract.json; fix the role named after the colon "
    "and re-run")
_MIGRATION_REFUSED = "the migration preflight refused this change; read the code, then re-plan"

# Overrides by exact code, then by head (the part before the first colon), then the SQLSTATE default.
# value: (category, retryable, terminal_for_grant, guidance)
_CODE_INFO: dict[str, tuple[str, bool, bool, str]] = {
    # --- grants and lanes ---
    "GRANT_INVALID": (
        "auth", False, True,
        "grant token is invalid, expired, revoked, or lacks the required scope; stop retrying and ask the "
        "operator for a fresh grant"),
    # Raised by decide_v1 (P0409) about the REQUESTER's grant: the action waiting for approval was
    # submitted with a grant that has since been revoked. The approver's own token is still valid, so
    # this is a conflict on that one action - never a reason to throw the approver grant away.
    "GRANT_REVOKED": (
        "conflict", False, False,
        "the grant that requested this action was revoked, so the action cannot be approved; the caller's own "
        "grant is unaffected"),
    "GRANT_EXISTS": ("conflict", False, False, "a grant with this token digest already exists; mint a new token"),
    "WRONG_PRINCIPAL": (
        "permission", False, False,
        "this routine belongs to a different custody lane; connect with that lane's login role (no grant changes this)"),
    "MISSING_OWNER_GRANTS": (
        "permission", False, False,
        "the table owner has not applied the column grants the spec needs; apply 02_owner_grants_<owner>.sql"),
    "EXCESS_OWNER_GRANTS": (
        "permission", False, False,
        "a reader role holds more than the spec declares; the table owner must revoke the extra privilege"),
    # --- arguments and caveats (22023) ---
    "BAD_ARGS": ("validation", False, False, "the arguments do not match the verb's schema; the part after the colon names the problem"),
    "BAD_ARGS:OVERRIDE_MAX": (
        "validation", False, False,
        "a tenant limit above the pool's override_max was refused; lower the limit, or raise override_max "
        "through a reviewed spec migration"),
    "OVERRIDE_MAX_VIOLATION": (
        "validation", False, False,
        "a tenant limit above the pool's override_max was refused; lower the limit, or raise override_max "
        "through a reviewed spec migration"),
    "BAD_CAVEAT": ("validation", False, False, "the delegation caveats are malformed; the part after the colon names the caveat"),
    "BAD_TENANT": ("validation", False, False, "the tenant id is missing or malformed"),
    "BAD_DIGEST": ("validation", False, False, "a sha256 digest argument is not 32 bytes"),
    "BAD_GRANT": ("validation", False, False, "the grant request is malformed (scopes, actor, TTL or caps)"),
    "BAD_GRANT_POLICY": ("validation", False, False, "the requested grant exceeds what the spec allows this issuer to mint"),
    "BAD_KEY": ("validation", False, False, "the subject key is malformed"),
    "BAD_DECISION": ("validation", False, False, "the decision must be approve or reject, with a valid reason"),
    "BAD_RECONCILE": ("validation", False, False, "the reconcile request is malformed or not allowed for this action state"),
    "UNKNOWN_VERB": ("validation", False, False, "no such verb in the installed spec revision; reload the descriptor"),
    "UNKNOWN_READER": ("validation", False, False, "no such reader in the installed spec revision; reload the descriptor"),
    "VERB_RETIRED": ("validation", False, False, "this verb was retired by a spec migration; reload the descriptor"),
    "EXCEEDS_MAX_SINGLE": ("limit", False, False, "the amount exceeds the verb's max_single; a smaller amount may be admitted"),
    # --- budgets (P0402) ---
    "BUDGET_EXCEEDED": (
        "budget", False, False,
        "a budget is exhausted; wait for the window to roll or ask an operator, do not retry now"),
    "BUDGET_EXCEEDED:POOL": (
        "budget", False, False,
        "the tenant's rolling pool budget is exhausted; wait for the window to roll or ask an operator to raise the cap"),
    "BUDGET_EXCEEDED:GRANT_CAP": (
        "budget", False, False, "this grant's own pool cap is exhausted; a fresh grant is needed for more"),
    "BUDGET_EXCEEDED:SUBTREE_CAP": (
        "budget", False, False,
        "the delegation subtree's shared cap is exhausted; siblings spend from the same cap, so ask the "
        "parent for a wider one"),
    "GRANT_SPEND_CAP_EXCEEDED": ("budget", False, False, "this grant's spend cap is exhausted; a fresh grant is needed for more"),
    "CAP_AMOUNT_EXCEEDED": ("budget", False, False, "the amount exceeds this delegated grant's amount_max caveat"),
    "CAP_USES_EXCEEDED": ("budget", False, True, "this delegated grant's max_uses is spent; it cannot submit again"),
    "CAP_DELEGATION_ROOT_LIMIT": (
        "budget", False, False,
        "this root grant's delegation tree reached max_grants_per_root; revoke unused descendants or mint a new root"),
    # --- policy (P0403) ---
    "FOUR_EYES": (
        "policy", False, False,
        "the requester cannot approve their own action; a different approver must decide"),
    "CAP_ARGS_PINNED": ("policy", False, False, "this delegated grant is pinned to one exact argument set; only that call is allowed"),
    "CAP_SUBJECT_PINNED": ("policy", False, False, "this delegated grant is pinned to one subject; only that subject is allowed"),
    "CAP_FORCE_HUMAN": ("policy", False, False, "this delegated grant requires human approval and cannot be widened to auto-approval"),
    "CAP_WIDEN": ("policy", False, False, _NARROW_ONLY),
    "DELEGATION_NOT_PERMITTED": ("policy", False, False, "this grant was not minted as delegable; ask the operator for a delegable grant"),
    "DELEGATION_DEPTH_EXCEEDED": ("policy", False, False, "the delegation tree is at its maximum depth; this grant cannot delegate further"),
    "DELEGATION_LIMIT_EXCEEDED": (
        "limit", False, False,
        "this grant has created its maximum number of child grants (revoked and expired children still count)"),
    # --- state (P0404 / P0409 / P0410 / P0422 / P0423) ---
    "NOT_FOUND": ("not_found", False, False, "the subject was not found or is not visible to this tenant"),
    "NOT_FOUND_OR_INELIGIBLE": ("not_found", False, False, "the subject was not found or its current state does not allow this action"),
    "ACTION_NOT_FOUND": ("not_found", False, False, "no such action for this grant"),
    "ORDER_NOT_ELIGIBLE": ("not_found", False, False, "the order's current state does not allow this action"),
    "CONFLICT": (
        "conflict", False, False,
        "the operation_id was already used with different arguments, or the state moved; use a new operation_id "
        "only for a genuinely new request"),
    "ALREADY_HELD": ("conflict", False, False, "the subject already has an active hold"),
    "ALREADY_HELD_OR_CONFLICT": ("conflict", False, False, "the subject already has an active hold, or the operation_id conflicts"),
    "ILLEGAL_TRANSITION": ("conflict", False, False, "the action is not in a state that allows this step; re-read its status"),
    "STALE_GENERATION": ("conflict", False, False, "another worker has taken over this action; drop this attempt"),
    "PROJECTION_CONFLICT": ("conflict", False, False, "a different projection was already recorded for this action"),
    "PROJECTION_RECEIPT_EXISTS": ("conflict", False, False, "this action's projection receipt already exists"),
    "DISPLAY_DIGEST_MISMATCH": ("conflict", False, False, "the approver saw a different request than the one stored; re-fetch before deciding"),
    "EXPIRED": ("expired", False, False, "the approval deadline has passed; submit a new action"),
    "ACTION_EXPIRED": ("expired", False, False, "the approval deadline has passed; submit a new action"),
    "GUARD_EXCEEDED": ("limit", False, False, "the subject row's remaining allowance is smaller than the request"),
    "PRECONDITION_STALE": ("conflict", False, False, "the subject row changed since it was read; re-read it and decide again"),
    "EXCEEDS_ORDER_TOTAL": ("limit", False, False, "the amount exceeds what is still refundable on the order"),
    "PAUSED": ("paused", False, False, "an operator paused this tenant; nothing is admitted until it is resumed"),
    "SUBJECT_ON_HOLD": ("paused", False, False, "the subject has an active hold; an approver must release it"),
    "ORDER_ON_HOLD": ("paused", False, False, "the order has an active hold; an approver must release it"),
    # --- contract, fences and drift (55000 / 40001 / XX000) ---
    "ISOLATION": (
        "contract", False, False,
        "call each pgcage routine as its own READ COMMITTED statement, outside an explicit transaction"),
    "TIMELINE_FAILOVER_FENCE": (
        "contract", False, True, f"the cluster was promoted onto a new timeline; {_GRANT_FENCED}"),
    "CLONE_OR_RESTORE_FENCE": (
        "contract", False, True, f"this database is a clone or restore of the installed cage; {_GRANT_FENCED}"),
    "SPEC_REVISION_CHANGED": (
        "transient", True, False,
        f"a spec migration committed while the call was in flight; reload the descriptor, then it is {_RETRY_SAME_OP}"),
    "SPEC_REVISION_MISMATCH": ("contract", False, False, "the live spec revision is not the one this migration was planned from; re-plan"),
    "TARGET_CONTRACT_DRIFT": (
        "contract", False, False,
        "a bound table no longer matches the spec; run pgcage check, then migrate or repair the table"),
    "DEFINER_DRIFT": (
        "contract", False, False,
        "an installed routine no longer matches the compiled spec; run pgcage check and reinstall or migrate"),
    "MISSING_INSTALL_META": ("internal", False, False, "pgcage.install_meta is missing; the installation is damaged"),
    "MISSING_BOUND_TABLE": ("contract", False, False, "a table the spec binds does not exist"),
    "SUBJECT_KEY_NOT_UNIQUE": ("contract", False, False, "the declared subject key is not backed by a unique index"),
    "MIGRATION_LOCK_BUSY": ("transient", True, False, "another install, migrate or check holds the coordination lock; try again shortly"),
    "ACTIVE_INFLIGHT_ACTIONS": ("conflict", False, False, "actions are still in flight; drain them or pass --force"),
    "CANNOT_UNBIND_ACTIVE_ACTIONS": ("conflict", False, False, "actions on this table are still active; let them finish first"),
    "LIVE_CLAIMS_ACTIVE": ("conflict", False, False, "workers still hold claims; stop them or accept the live-claims flag"),
    "LIVE_DATABASE_DISARM_REFUSED": ("contract", False, False, "this looks like the live database, not a clone; pass --force-live only if that is intended"),
    "LOOSENING_LAUNDERING_REFUSED": ("contract", False, False, "re-adding a retired object is a loosening; pass --allow-loosening with a reason"),
    "IMMUTABLE_RESURRECTION_REFUSED": ("contract", False, False, "a retired name cannot come back with a different definition"),
    "LEDGER_REWRITE_LARGE": ("contract", False, False, "the upgrade would rewrite a large ledger; accept that explicitly"),
    "ALREADY_UPGRADED_TO_V5": ("contract", False, False, "this database is already on the current engine; use pgcage migrate"),
    "DISARM_ILLEGAL_TRANSITION": ("internal", False, False, "disarm met an action state it cannot quarantine"),
    "EXTERNAL_ROLE_INVALID": ("contract", False, False, _EXTERNAL_ROLES),
    "EXTERNAL_ROLE_NOT_PRISTINE": ("contract", False, False, _EXTERNAL_ROLES),
    "EXTERNAL_ROLE_INBOUND_MEMBERSHIP": (
        "contract", False, False,
        "a membership on a cage role has INHERIT or SET enabled; re-grant WITH ADMIN TRUE, INHERIT FALSE, SET FALSE"),
    "EXTERNAL_ROLE_OUTBOUND_MEMBERSHIP": ("contract", False, False, "a cage role is a member of another role; revoke that membership"),
    "EXTERNAL_ROLE_CROSS_DB_DEPS": ("contract", False, False, _EXTERNAL_ROLES),
    "EXTERNAL_LOGIN_CANNOT_LOGIN": ("contract", False, False, _EXTERNAL_ROLES),
    "EXTERNAL_DEFINER_CAN_LOGIN": ("contract", False, False, _EXTERNAL_ROLES),
    "EXTERNAL_READER_EXCESS_TABLE_PRIV": ("contract", False, False, _EXTERNAL_ROLES),
    "EXTERNAL_READER_EXTRA_SHDEPEND": ("contract", False, False, _EXTERNAL_ROLES),
    "EXTERNAL_READER_FOREIGN_TABLE_PRIV": ("contract", False, False, _EXTERNAL_ROLES),
    "EXTERNAL_READER_UNDECLARED_COL_PRIV": ("contract", False, False, _EXTERNAL_ROLES),
    "UPGRADE_POLICY_MISMATCH": ("contract", False, False, _MIGRATION_REFUSED),
    "UPGRADE_POLICY_FLAG_MISMATCH": ("contract", False, False, _MIGRATION_REFUSED),
    "UPGRADE_SOURCE_MISMATCH": ("contract", False, False, _MIGRATION_REFUSED),
    "UPGRADE_SOURCE_VERSION_UNSUPPORTED": ("contract", False, False, _MIGRATION_REFUSED),
    "UPGRADE_UNSUPPORTED_SOURCE_VERBS": ("contract", False, False, _MIGRATION_REFUSED),
    "MISSING_V4_INSTALL_META": ("contract", False, False, _MIGRATION_REFUSED),
    # --- install / migrate / uninstall preflights and runtime fences ---
    "SESSION_REPLICATION_ROLE": (
        "contract", False, False,
        "session_replication_role is not 'origin' on this session, which disarms foreign-key and ORIGIN "
        "triggers; reset it to origin before calling pgcage"),
    "JOURNAL_CONTRACT_DRIFT": (
        "contract", False, False,
        "the projection journal table no longer matches the spec; run pgcage check, then repair the journal or migrate"),
    "MISSING_JOURNAL_SCHEMA": (
        "contract", False, False,
        "the schema of the projection journal (named after the colon) does not exist; create it and the journal "
        "table first"),
    "JOURNAL_SCHEMA_NO_CREATE": (
        "permission", False, False,
        "the journal owner cannot CREATE in the journal's schema, which the journal's UNIQUE index needs; grant "
        "CREATE on that schema to the journal owner"),
    "PUBLICATION_FOR_ALL_TABLES": (
        "contract", False, False,
        "a FOR ALL TABLES publication would replicate the cage ledger; scope the publication named after the "
        "colon to explicit tables first"),
    "PROJECTOR_NOLOGIN": (
        "contract", False, False,
        "a projector role cannot log in; projectors authenticate as session_user, so enroll a LOGIN role"),
    "PROJECTOR_RUNS_OWNER_CODE": (
        "contract", False, False,
        "an external projector writes this table, so the owner code named after the colon would run as the "
        "projector; drop it, make the owner the projector, or project into a projector-owned table"),
    "TRIGGER_CONTEXT": (
        "permission", False, False,
        "record_projection_v1 and projection_tuple_v1 cannot run inside a trigger; call them from the projector's "
        "own transaction"),
    "DURABILITY_DOWNGRADED": (
        "contract", False, False,
        "synchronous_commit was lowered below 'on' after a projection receipt was recorded; commit receipts "
        "synchronously"),
    "MIGRATION_RELATION_LOCK_UNAVAILABLE": (
        "permission", False, False,
        "the installer can neither use nor SET to the owner of the relation named after the colon, so the migration "
        "cannot pin it; grant SET or ADMIN OPTION on that owner"),
    "BOUND_TABLE_FORCE_RLS": (
        "contract", False, False,
        "a bound table has FORCE ROW LEVEL SECURITY, which the runtime target contract refuses; drop FORCE or "
        "leave the table unbound"),
    "BOUND_TABLE_POLICY_DRIFT": (
        "contract", False, False,
        "an RLS-enabled bound table lacks the exact cage policy (AS PERMISSIVE FOR SELECT TO the reader USING (true)), "
        "or another permissive policy names the reader; fix the policy named in the hint"),
    "BOUND_TABLE_RESTRICTIVE_POLICY": (
        "contract", False, False,
        "a bound table has a RESTRICTIVE policy that applies to the cage's reader role, so the cage could not "
        "read its rows; scope or drop that policy"),
    "MISSING_OWNER_ROLE": (
        "contract", False, False, "a table owner or journal owner role named by the spec does not exist"),
    "INSTALLER_CANNOT_SET_OWNER": (
        "permission", False, False,
        "the installer cannot SET ROLE to the owner named after the colon; grant it SET (or ADMIN OPTION) on "
        "that role, or use --owner-mode external"),
    "UNINSTALL_LOCK_BUSY": (
        "transient", True, False, "another install, migrate, check or uninstall holds the coordination lock; try again shortly"),
    "UNINSTALL_IDENTITY_MISMATCH": (
        "contract", False, False,
        "the installed cage has a different role_prefix than the spec given to uninstall; pass the spec the "
        "cage was installed from"),
    "UNINSTALL_SPEC_STALE": (
        "contract", False, False,
        "the spec given to uninstall is not the cage's newest revision (its digest is after the colon); pass the spec "
        "the cage was last installed or migrated with"),
    "JOURNAL_ENROLLMENT_ORPHANS": (
        "integrity", False, False,
        "projection receipts and journal postings do not pair up, so the journal cannot be enrolled; reconcile "
        "the orphans counted after the colon first"),
    "MIGRATION_REQUIRES_READ_COMMITTED": (
        "contract", False, False,
        "a pgcage migration must run in a READ COMMITTED transaction; do not wrap it in REPEATABLE READ or SERIALIZABLE"),
    "MIGRATION_REQUIRES_SINGLE_TRANSACTION": (
        "contract", False, False,
        "a pgcage migration must run as ONE transaction; apply the migration SQL as a whole, not statement by statement"),
    "STALE_OWNER_BINDING": (
        "permission", False, False,
        "a retired binding's reader role still holds grants from the table owner; the owner must apply the "
        "revoke script before the binding can be retired"),
    "RETIRED_READER_OWNS_OBJECTS": (
        "contract", False, False,
        "a retired reader role still owns objects; reassign or drop them before the migration drops the role"),
    # --- raised natively by PostgreSQL, named here so agents get one stable code ---
    "BIJECTION_FK_VIOLATION": (
        "integrity", False, False,
        "a projection receipt and its journal posting must be written in the same transaction with "
        "matching evidence (commit-time bijection); nothing was committed"),
    # --- UNCOMMITTABLE (`pgcage phantom`, Mode B) ---
    "PHANTOM_UNCOMMITTABLE": (
        "policy", False, False,
        "phantom transactions cannot commit writes to protected tables; call phantom_preview_v1(), ROLLBACK, "
        "then propose the draft through the exec lane"),
    "PHANTOM_ROW_BUDGET": (
        "budget", False, False,
        "the phantom transaction exceeded max_rows; narrow the query or roll back"),
    "PHANTOM_BYTE_BUDGET": (
        "budget", False, False,
        "the phantom transaction exceeded max_diff_bytes; narrow the query or roll back"),
    "PHANTOM_ROW_TOO_LARGE": (
        "budget", False, False,
        "a captured row exceeded max_row_bytes; narrow the change set"),
    "PHANTOM_EMPTY_DIFF": (
        "validation", False, False,
        "no net row changes survived folding in this phantom transaction; nothing to propose"),
    "PHANTOM_DRIFT": (
        "conflict", False, False,
        "one or more target rows changed since the phantom draft was captured; re-run the draft on fresh data"),
    "PHANTOM_REPLAY_DIVERGED": (
        "conflict", False, False,
        "mirror capture during replay differed from the approved diff (for example an unexpected cascade or "
        "trigger effect); nothing was committed"),
    "PHANTOM_REPLAY_CONFLICT": (
        "conflict", False, False,
        "replay hit a database constraint (such as immediate secondary unique or FK conflict); nothing was committed"),
    "PHANTOM_REPLAY_ORDER_UNSUPPORTED": (
        "validation", False, False,
        "this draft contains an unorderable immediate FK or secondary-unique cycle that cannot be replayed atomically; split the edit or make the constraint DEFERRABLE"),
    "PHANTOM_PREVIEW_LOCKED": (
        "permission", False, False,
        "phantom_preview_v1 is locked to the MCP broker for this session; use the phantom_preview tool instead"),
    "PHANTOM_OBJECT_COLLISION": (
        "conflict", False, False,
        "a pre-existing trigger or RLS policy collides with a pgcage managed phantom object name or targets a cage role"),
    "PHANTOM_UNREADABLE_VALUE": (
        "permission", False, False,
        "an unreadable non-volatile column received a value from a default or trigger; declare it volatile or "
        "avoid modifying it"),
    "PHANTOM_ENVELOPE_TAMPERED": (
        "permission", False, False,
        "phantom proposal envelope HMAC or shape verification failed"),
    "PHANTOM_DRAFT_EXPIRED": (
        "expired", False, False,
        "the phantom draft TTL expired before submission or execution; create a fresh draft"),
    "PHANTOM_DRAFT_NOT_FOUND": (
        "not_found", False, False,
        "no matching phantom draft exists for this tenant"),
    "PHANTOM_DRAFT_MISMATCH": (
        "validation", False, False,
        "the submitted draft_uid, diff_sha256, or row_count does not match the staged phantom draft"),
    "PHANTOM_DRAFT_ALREADY_BOUND": (
        "conflict", False, False,
        "this phantom draft is already bound to another action"),
    "PHANTOM_ALREADY_UNDONE": (
        "conflict", False, False,
        "this executed phantom action has already been undone; target the undo action to re-apply"),
    "PHANTOM_NOT_APPLIED": (
        "not_found", False, False,
        "only an EXECUTED phantom action belonging to this tenant can be undone"),
    "PHANTOM_NOT_BEGUN": (
        "contract", False, False,
        "this multi-tenant phantom login must call phantom_begin_v1(tenant) before reading or writing"),
    "PHANTOM_TENANT_SCOPE": (
        "permission", False, False,
        "a phantom statement touched a row outside the bound tenant scope"),
    "PHANTOM_OP_FORBIDDEN": (
        "permission", False, False,
        "this DML operation is disabled for the phantom login on this table"),
    "PHANTOM_TABLE_FORBIDDEN": (
        "permission", False, False,
        "this phantom login is not authorized to access this protected table"),
    "PHANTOM_ACTOR_MISMATCH": (
        "permission", False, False,
        "the exec grant actor/on_behalf_of does not match the signed phantom draft envelope"),
    "PHANTOM_ROLE_SWITCH": (
        "permission", False, False,
        "switching phantom login identity inside an active transaction is forbidden"),
    "PHANTOM_TRUNCATE": (
        "permission", False, False,
        "TRUNCATE is forbidden on phantom-protected tables; use DELETE so row deltas are captured"),
    "PHANTOM_PK_UPDATE_FORBIDDEN": (
        "unsupported", False, False,
        "updating primary key columns is disabled on this table"),
    "PHANTOM_IDENTITY_ALWAYS_UPDATE": (
        "unsupported", False, False,
        "mutating a GENERATED ALWAYS identity column on an existing key cannot be replayed"),
    "PHANTOM_LOGIN_OID_DRIFT": (
        "contract", False, False,
        "a phantom login role OID no longer matches pgcage.phantom_logins; run pgcage check"),
    "PHANTOM_TRIGGER_MISUSE": (
        "permission", False, False,
        "a phantom capture or gate trigger was invoked outside its attested relation"),
    "PHANTOM_TRACK_COUNTS_OFF": (
        "contract", False, False,
        "track_counts must be on for phantom budget enforcement"),
    "PHANTOM_FOLD_INVARIANT": (
        "internal", False, False,
        "phantom multiset fold detected an impossible balance; run pgcage check"),
    "PHANTOM_CLAIM_STALE": (
        "conflict", False, False,
        "the phantom action claim is no longer active, its lease expired, or its grant was revoked"),
    "PHANTOM_UNDO_BIJECTION": (
        "integrity", False, False,
        "an applied phantom diff and its EXECUTED transition must commit together in one transaction; "
        "nothing was committed"),
}

# The same code under a different SQLSTATE can mean something else. `GRANT_REVOKED` as P0409 is about
# another grant (see above); raised as an authentication failure (28000) it would be about the
# caller's own token, and that one is finished.
_CODE_INFO_BY_STATE: dict[tuple[str, str], tuple[str, bool, bool, str]] = {
    ("28000", "GRANT_REVOKED"): (
        "auth", False, True, "the grant is already revoked; nothing further can be done with it"),
}


def _info_for_sqlstate(state: str | None) -> ErrorInfo:
    if state is None:
        return _CLIENT_SIDE
    return _SQLSTATE_INFO.get(state) or _DEFAULT_BY_CLASS.get(state[:2]) or _UNKNOWN_SERVER


def generic_code_for_sqlstate(sqlstate: str | None) -> str:
    """The stable generic name for a SQLSTATE (``P0402`` -> ``BUDGET_EXCEEDED``)."""
    return _info_for_sqlstate(sqlstate if isinstance(sqlstate, str) and _SQLSTATE_RE.fullmatch(sqlstate) else None).code


def _exact_error_code(primary: object) -> str | None:
    """``primary`` if the WHOLE message is a pgcage ``CODE[:detail]`` string, else ``None``."""
    if not isinstance(primary, str):
        return None
    candidate = primary.strip()
    if not SAFE_CODE_RE.fullmatch(candidate):
        return None
    return _TOKEN_RE.sub("pgc1_<redacted>", candidate)


def _known_code_head(primary: object) -> str | None:
    """The leading ``CODE`` of a message such as ``ACTIVE_INFLIGHT_ACTIONS:3 (pass --force to
    override)`` - only when that head is a code this module knows. Nothing after the head is kept."""
    if not isinstance(primary, str):
        return None
    m = _CODE_HEAD_RE.match(primary.strip())
    return m.group(1) if m is not None and m.group(1) in _CODE_INFO else None


def safe_error_code(primary: object) -> str | None:
    """The pgcage code a server message carries, or ``None``.

    * The whole message is a ``CODE[:detail]`` string: returned as is. The shape excludes spaces,
      quotes, slashes and ``@``, so nothing that passes can be prose, SQL, a path or a connection
      string. A ``pgc1_`` token in the detail is still redacted.
    * The message STARTS with a code from this module's registry and continues with prose
      (``MIGRATION_LOCK_BUSY:timed out after 30s (holders=...)``,
      ``JOURNAL_ENROLLMENT_ORPHANS:receipt_only=1:journal_only=0``): the head alone is returned.
      It is one of this module's own constants, so no part of the server's text travels with it.
    """
    return _exact_error_code(primary) or _known_code_head(primary)


def _code_override(state: str | None, code: str) -> tuple[str, bool, bool, str] | None:
    head = code.split(":", 1)[0]
    if state is not None:
        by_state = _CODE_INFO_BY_STATE.get((state, code)) or _CODE_INFO_BY_STATE.get((state, head))
        if by_state is not None:
            return by_state
    return _CODE_INFO.get(code) or _CODE_INFO.get(head)


def classify_sqlstate(sqlstate: str | None, primary: object = None) -> dict[str, Any]:
    """Classify from a SQLSTATE and an optional server primary message. See ``classify_psycopg_error``."""
    state = sqlstate if isinstance(sqlstate, str) and _SQLSTATE_RE.fullmatch(sqlstate) else None
    base = _info_for_sqlstate(state)
    code = safe_error_code(primary) if state in PGCAGE_SQLSTATES else None
    error, category, retryable, terminal, guidance = base
    if code is not None:
        error = code
        override = _code_override(state, code)
        if override is not None:
            category, retryable, terminal, guidance = override
    return {
        "error": error,
        "sqlstate": state,
        "category": category,
        "retryable": retryable,
        "terminal_for_grant": terminal,
        "guidance": guidance,
    }


def _sqlstate_of(exc: object) -> str | None:
    state = getattr(exc, "sqlstate", None)
    return state if isinstance(state, str) and _SQLSTATE_RE.fullmatch(state) else None


def _diag_text(exc: object, field: str) -> str | None:
    value = getattr(getattr(exc, "diag", None), field, None)
    return value if isinstance(value, str) and value.strip() else None


def _is_db_error(exc: object) -> bool:
    names = {cls.__name__ for cls in type(exc).__mro__}
    return bool(names & {"Error", "DatabaseError", "OperationalError", "InterfaceError"}) and (
        type(exc).__module__.split(".", 1)[0] in ("psycopg", "psycopg2", "psycopg_pool", "asyncpg", "pg8000")
        or hasattr(exc, "sqlstate")
    )


def classify_psycopg_error(exc: BaseException) -> dict[str, Any]:
    """Classify a database error for agents and SDK callers.

    Returns exactly ``{error, sqlstate, category, retryable, terminal_for_grant, guidance}``:

    * ``error`` — the server's own ``CODE[:detail]`` (``CAP_ARGS_PINNED``,
      ``BUDGET_EXCEEDED:SUBTREE_CAP``, ``BAD_ARGS:OVERRIDE_MAX``) when the primary message has
      exactly that shape and the SQLSTATE is one pgcage raises; otherwise the generic name for the
      SQLSTATE (``P0403`` -> ``FORBIDDEN``, ``23503`` -> ``BIJECTION_FK_VIOLATION``). It is never raw
      server prose and never anything from a client-side error.
    * ``sqlstate`` — the five-character SQLSTATE, or ``None`` for a client-side error.
    * ``category`` — ``auth``, ``validation``, ``permission``, ``budget``, ``policy``, ``not_found``,
      ``conflict``, ``expired``, ``limit``, ``paused``, ``contract``, ``integrity``, ``transient``,
      ``connection``, ``unsupported`` or ``internal``.
    * ``retryable`` — the same call (same ``operation_id``) can succeed later without any change.
    * ``terminal_for_grant`` — no call with this grant can succeed again: stop and get a new grant.
    * ``guidance`` — one constant sentence for the caller.
    """
    state = _sqlstate_of(exc)
    if state is None and not _is_db_error(exc):
        error, category, retryable, terminal, guidance = _NOT_A_DB_ERROR
        return {"error": error, "sqlstate": None, "category": category, "retryable": retryable,
                "terminal_for_grant": terminal, "guidance": guidance}
    res = classify_sqlstate(state, _diag_text(exc, "message_primary") if state else None)
    if state == "23503":
        sname = _diag_text(exc, "schema_name")
        tname = _diag_text(exc, "table_name")
        cname = _diag_text(exc, "constraint_name")
        if (
            sname == "pgcage"
            and tname in ("actions", "phantom_undo_journal")
            and cname in ("actions_phantom_undo_fk", "phantom_undo_journal_action_fk")
        ):
            cat, ret, term, guid = _CODE_INFO["PHANTOM_UNDO_BIJECTION"]
            return {
                "error": "PHANTOM_UNDO_BIJECTION",
                "sqlstate": state,
                "category": cat,
                "retryable": ret,
                "terminal_for_grant": term,
                "guidance": guid,
            }
    return res


# ----------------------------------------------------------------------------------------------
# Operator-facing: CLI and CI
# ----------------------------------------------------------------------------------------------


def _server_text(value: str | None, limit: int) -> tuple[str | None, bool]:
    """(clean text or None, withheld?) for one server-supplied field."""
    if value is None:
        return None, False
    if _DSN_TAINT_RE.search(value):
        return None, True
    return sanitize_text_line(value, limit) or None, False


def sanitize_psycopg_error_for_cli(exc: BaseException) -> str:
    """One safe line describing a database error to an operator.

    * Server-raised error (SQLSTATE and ``diag.message_primary`` both present, class not ``08``):
      the SQLSTATE and the server's primary message, plus ``message_hint`` when there is one. A
      pgcage ``CODE[:detail]`` message keeps the stable ``code=`` form and gains the taxonomy's
      one-line guidance when the code is known. Text is stripped of control characters, capped at
      240 characters, and ``pgc1_`` tokens are redacted. If the message itself resembles a
      connection string (``postgres://...``, ``user:pw@``, ``password=``) the whole message is
      withheld, never partially redacted. ``message_detail`` is never shown: it quotes row values.
    * Client-side error (no SQLSTATE) or class ``08``: only the exception type or SQLSTATE and
      ``check DSN and connectivity``. libpq builds these from the DSN, so the text is never echoed.
    """
    state = _sqlstate_of(exc)
    if state is None or state.startswith("08"):
        detail = f"sqlstate={state}" if state else type(exc).__name__
        return f"database error ({detail}); check DSN and connectivity"
    primary = _diag_text(exc, "message_primary")
    if primary is None:
        return f"database error (sqlstate={state})"
    message, withheld = _server_text(primary, MAX_CLI_MESSAGE_CHARS)
    if withheld or message is None:
        return f"database error (sqlstate={state}); server message withheld (it resembled a connection string)"
    # Only a message that is a code as a whole gets the `code=` form. A code followed by prose
    # (`ACTIVE_INFLIGHT_ACTIONS:3 (pass --force to override)`) is shown as the server wrote it: the
    # operator needs the detail, and the text is server-raised and already made inert above.
    code = _exact_error_code(primary) if state in PGCAGE_SQLSTATES else None
    if code is not None:
        out = f"database error (sqlstate={state}, code={code})"
        known = _code_override(state, code)
        if known is not None:
            out += f": {known[3]}"
    else:
        out = f"database error (sqlstate={state}): {message}"
    hint, _ = _server_text(_diag_text(exc, "message_hint"), MAX_CLI_HINT_CHARS)
    if hint:
        out += f" (hint: {hint})"
    return out


# ----------------------------------------------------------------------------------------------
# Ledger-facing: what a worker may persist about a failed handler
# ----------------------------------------------------------------------------------------------

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,119}$")
_CLASS_NAME_RE = re.compile(r"[^A-Za-z0-9_.]")


def _http_status(exc: object) -> int | None:
    for holder in (exc, getattr(exc, "response", None)):
        if holder is None:
            continue
        for attr in ("status_code", "status"):
            value = getattr(holder, attr, None)
            if isinstance(value, int) and not isinstance(value, bool) and 100 <= value <= 599:
                return value
    return None


def sanitize_worker_error(exc_or_msg: object) -> str:
    """A bounded, credential-free error token for ``fail_v1`` / ``actions.error_message``.

    Handler and provider exceptions routinely embed secrets (``... for url:
    https://api.example/refund?api_key=...``), and whatever a worker passes to ``fail`` is stored in
    the ledger, dumped in backups and shown to approvers. So:

    * an exception becomes ``TypeName`` plus only fields that are safe by construction: an
      optional ``exc.pgcage_code`` (``[A-Za-z0-9_.:-]``, at most 64 chars), a database SQLSTATE and
      allowlisted pgcage code, or an HTTP status. ``str(exc)`` is never used; log it locally.
    * a string that is already a plain code (``handler_missing_external_ref``,
      ``DECLINED:card_expired``) is returned as is;
    * any other string is scrubbed with ``redact_secrets`` (URLs, credential pairs, ``pgc1_``
      tokens, opaque key material, control characters) and capped at 200 characters.

    Never returns an empty string.
    """
    if isinstance(exc_or_msg, BaseException):
        name = _CLASS_NAME_RE.sub("", type(exc_or_msg).__name__)[:64] or "Exception"
        parts = [name]
        custom = getattr(exc_or_msg, "pgcage_code", None)
        if isinstance(custom, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", custom) and not _TOKEN_RE.search(custom):
            parts.append(custom)
        state = _sqlstate_of(exc_or_msg)
        if state is not None:
            parts.append(f"sqlstate={state}")
            code = safe_error_code(_diag_text(exc_or_msg, "message_primary")) if state in PGCAGE_SQLSTATES else None
            # W11 CD-7: only a registered pgcage code with nothing secret-like after it is persisted.
            if code is not None and code.split(":", 1)[0] in _CODE_INFO and redact_secrets(code) == code:
                parts.append(code)
        status = _http_status(exc_or_msg)
        if status is not None:
            parts.append(f"http_{status}")
        return _truncate(":".join(parts), MAX_WORKER_ERROR_CHARS)
    text = _strip_controls("" if exc_or_msg is None else str(exc_or_msg))
    if not text:
        return "error"
    if _SAFE_TOKEN_RE.fullmatch(text) and redact_secrets(text) == text:
        return text
    return redact_secrets(text, MAX_WORKER_ERROR_CHARS) or "error"

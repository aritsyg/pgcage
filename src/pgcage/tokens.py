"""Opaque, revocable grant tokens (S01 / DD-01): 256 random bits, stored in Postgres ONLY as sha256.

Wire format: ``pgc1_`` + 43 base64url characters (32 random bytes, no padding) = 48 ASCII chars.

* Split issuer custody (DD-01): ``<prefix>_agent_issuer`` calls ``pgcage_api.mint_agent_grant``
  (agent scopes, tenant-scoped, TTL <= 900 s, optional ``on_behalf_of`` human subject);
  ``<prefix>_approver_issuer`` calls ``pgcage_api.mint_approver_grant`` (approver and reconcile
  scopes, TTL <= 8 h). Neither issuer can mint or revoke the other lane's grants.
* Postgres never stores or receives the plaintext at mint time. A full ``pg_dump`` holds only
  hashes; revocation is one row and takes effect on the next statement.
* Note on server logs (DD-01 / P5): verbs receive the plaintext token as a bind parameter, so
  production clusters should set ``log_parameter_max_length = 0`` (and
  ``log_parameter_max_length_on_error = 0``) to avoid logging tokens on slow/errored queries.

Secret-file custody (v0.8): this module is also the single home of the secret-file primitives
every lane shares, so the CLI, both MCP servers and the installer cannot drift apart again:

* ``load_secret_file_strict`` / ``load_grant_token`` read a secret without following symlinks,
  refuse pipes and devices, refuse group/other permission bits, refuse (never truncate) oversized
  files, and refuse NUL/control characters.
* ``create_secrets_dir_durable`` creates a private ``0700`` directory and fsyncs every directory
  entry it adds; ``write_secret_file_atomic`` publishes a ``0600`` file that is either absent or
  complete, never overwrites, and is fsynced together with its directory.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import json
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Any

from .error_codes import CONTROL_CHARS_RE

TOKEN_PREFIX = "pgc1_"
TOKEN_RE = re.compile(r"^pgc1_[A-Za-z0-9_-]{43}$")

# Upper bound for any secret file (token, JSON `{"token": ...}` wrapper, password file).
MAX_SECRET_FILE_BYTES = 4096

# Agent scopes (tenant required, TTL <= 900 s)
SCOPE_ORDERS_READ = "orders:read"
SCOPE_REFUND_REQUEST = "refund:request"
SCOPE_ORDER_HOLD = "order:hold"
AGENT_SCOPES = (SCOPE_ORDERS_READ, SCOPE_REFUND_REQUEST, SCOPE_ORDER_HOLD)

# Approver / reconciler scopes (TTL <= 8 h). `refund:approve` and `refund:reconcile` are
# tenant-scoped; `refund:approve:all` is the opt-in global finance scope (tenant = NULL).
SCOPE_REFUND_APPROVE = "refund:approve"
SCOPE_REFUND_APPROVE_ALL = "refund:approve:all"
SCOPE_HOLD_RELEASE = "order:hold:release"
SCOPE_REFUND_RECONCILE = "refund:reconcile"
APPROVER_SCOPES = (SCOPE_REFUND_APPROVE, SCOPE_REFUND_APPROVE_ALL, SCOPE_HOLD_RELEASE, SCOPE_REFUND_RECONCILE)

MAX_AGENT_TTL_S = 900
MAX_APPROVER_TTL_S = 28800
DEFAULT_AGENT_TTL_S = 300


def new_token() -> str:
    """A fresh 256-bit grant token (plaintext; give it to one consumer, never persist it)."""
    return TOKEN_PREFIX + base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")


def token_sha256(token: str) -> bytes:
    """The only form of a token Postgres ever stores: sha256 of its UTF-8 bytes."""
    if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
        raise ValueError("not a pgc1_ grant token")
    return hashlib.sha256(token.encode("utf-8")).digest()


def token_sha256_unchecked(token: str) -> bytes:
    """sha256 of the UTF-8 bytes WITHOUT the ``pgc1_`` format check.

    Only for callers that must hash a value they did not mint (for example to look up a digest a
    database already holds). Everything that mints, delegates or presents a token uses
    ``token_sha256`` so a malformed token is refused before it reaches the wire.
    """
    if not isinstance(token, str):
        raise ValueError("token must be a string")
    return hashlib.sha256(token.encode("utf-8")).digest()


# `v5_runtime.generate_token` historically duplicated `new_token`; one name, one implementation.
generate_token = new_token


def validate_grant_request(tenant_id: str | None, actor: str, scopes: tuple[str, ...], ttl_seconds: int,
                           spend_cap_cents: int | None, on_behalf_of: str | None = None) -> None:
    """Client-side mirror of `mint_agent_grant` / `mint_approver_grant` rules."""
    if not scopes or len(set(scopes)) != len(scopes):
        raise ValueError("scopes must be a non-empty set")
    unknown = set(scopes) - set(AGENT_SCOPES) - set(APPROVER_SCOPES)
    if unknown:
        raise ValueError(f"unknown scopes: {sorted(unknown)}")
    agent = set(scopes) <= set(AGENT_SCOPES)
    approver = set(scopes) <= set(APPROVER_SCOPES)
    if not (agent or approver):
        raise ValueError("a grant carries agent scopes or approver scopes, never both")
    if not isinstance(actor, str) or not re.fullmatch(r"[!-~]{1,128}", actor):
        raise ValueError("actor must be 1..128 printable ASCII non-whitespace characters")
    if on_behalf_of is not None:
        if not agent:
            raise ValueError("on_behalf_of applies to agent grants only")
        if not isinstance(on_behalf_of, str) or not re.fullmatch(r"[!-~]{1,128}", on_behalf_of):
            raise ValueError("on_behalf_of must be 1..128 printable ASCII non-whitespace characters")
    for label, value in (("actor", actor), ("tenant_id", tenant_id), ("on_behalf_of", on_behalf_of)):
        if isinstance(value, str) and any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError(f"{label} must not contain ASCII control characters")
    max_ttl = MAX_AGENT_TTL_S if agent else MAX_APPROVER_TTL_S
    if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool) or not 1 <= ttl_seconds <= max_ttl:
        raise ValueError(f"ttl_seconds must be within 1..{max_ttl}")
    if agent and not tenant_id:
        raise ValueError("agent grants are always tenant-scoped")
    if SCOPE_REFUND_RECONCILE in scopes and not tenant_id:
        raise ValueError("refund:reconcile grants must be tenant-scoped")
    if (tenant_id is None) != (SCOPE_REFUND_APPROVE_ALL in scopes):
        raise ValueError("tenant_id is NULL exactly when the grant carries refund:approve:all")
    if spend_cap_cents is not None and (not agent or spend_cap_cents < 0):
        raise ValueError("spend_cap_cents applies to agent grants only and must be >= 0")


# ----------------------------------------------------------------------------------------------
# Secret-file custody: one loader, one directory creator, one writer (W1-10 F-15/F-16, W1-06 §4.3)
# ----------------------------------------------------------------------------------------------


class SecretFileError(ValueError):
    """A secret file or directory was refused. The message never contains secret material.

    Subclasses ``ValueError`` so every existing ``except ValueError`` around token loading keeps
    working unchanged.
    """


class SecretPublicationUncertain(SecretFileError):
    """A secret file was published but could not be made durable, and could not be withdrawn.

    After a crash the final path may or may not hold the secret. Raised only by
    ``write_secret_file_atomic``; the message names the path, never the secret.
    """


_SECRET_WS = " \t\r\n"
# NUL, C0, DEL, C1, the Unicode line separators AND the invisible / bidi format characters (zero-width
# space and joiners, LRM / RLM, the embedding, override and isolate controls, the BOM). It is the class
# the log and error sanitizers strip, shared as one object: a secret can never carry a character that
# those would hide, reorder or silently drop.
_SECRET_CONTROL_RE = CONTROL_CHARS_RE
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_NOFOLLOW = "O_NOFOLLOW"  # looked up on every call so a platform (or a test) without it fails closed
_DIR_FD_OK = {os.open, os.unlink, os.link, os.stat} <= os.supports_dir_fd


def _strerror(exc: OSError) -> str:
    return exc.strerror or type(exc).__name__


def _open_nofollow(target: str, flags: int, label: str) -> int:
    """`os.open` that never follows a symlink in the final path component.

    With ``O_NOFOLLOW`` the kernel enforces it. Without it we fail closed on everything ``lstat``
    cannot vouch for: the path must be a non-symlink before the open, and the opened descriptor must
    be that same inode both when compared with the earlier ``lstat`` and with a fresh one.
    """
    nofollow = getattr(os, _NOFOLLOW, 0)
    if nofollow:
        try:
            return os.open(target, flags | nofollow | _CLOEXEC)
        except OSError as exc:
            raise SecretFileError(f"cannot open {label} securely: {_strerror(exc)}") from None
    try:
        before = os.lstat(target)
    except OSError as exc:
        raise SecretFileError(f"cannot open {label} securely: {_strerror(exc)}") from None
    if stat.S_ISLNK(before.st_mode):
        raise SecretFileError(f"cannot open {label} securely: symbolic links are refused")
    if not (stat.S_ISREG(before.st_mode) or stat.S_ISDIR(before.st_mode)):
        raise SecretFileError(f"{label} must be a regular file")  # never open a FIFO or device without O_NOFOLLOW
    try:
        fd = os.open(target, flags | _CLOEXEC)
    except OSError as exc:
        raise SecretFileError(f"cannot open {label} securely: {_strerror(exc)}") from None
    try:
        opened = os.fstat(fd)
        after = os.lstat(target)
        ident = (opened.st_dev, opened.st_ino)
        if (stat.S_ISLNK(after.st_mode) or not opened.st_ino
                or ident != (before.st_dev, before.st_ino) or ident != (after.st_dev, after.st_ino)):
            raise SecretFileError(f"cannot open {label} securely: path changed while opening")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_bounded(fd: int, max_bytes: int, label: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, max_bytes + 1 - total)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:  # refuse; a silently truncated secret is a different secret
            raise SecretFileError(f"{label} exceeds maximum size ({max_bytes} bytes)")
        chunks.append(chunk)
    return b"".join(chunks)


def _reject_json_constant(_name: str) -> Any:
    raise ValueError("non-JSON constant")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def load_secret_file_strict(
    path: str | os.PathLike[str],
    *,
    require_token_format: bool = True,
    max_bytes: int = MAX_SECRET_FILE_BYTES,
    allow_k8s_symlink: bool = False,
    json_field: str | None = "token",
    label: str = "secret file",
) -> str:
    """The one canonical secret-file loader. Returns the secret; raises ``SecretFileError`` otherwise.

    Refuses, in this order:

    * a symlink at ``path`` (``O_NOFOLLOW``; an ``lstat``/``fstat`` identity check when the platform
      has no ``O_NOFOLLOW``). ``allow_k8s_symlink=True`` admits exactly the Kubernetes Secret layout:
      the link must resolve inside its own mount directory, and the resolved file is then opened
      with the same no-follow rule and re-identified by ``(st_dev, st_ino)``;
    * anything that is not a regular file (pipes, sockets, devices, directories); the open is
      non-blocking, so a planted FIFO cannot hang the caller;
    * a file not owned by the current user, or with any group/other permission bit
      (``mode & 0o077``). In Kubernetes mode: owner may be root, mode ``0640``/``0440`` or stricter,
      and a group-readable file must match one of the process GIDs;
    * a file larger than ``max_bytes`` — refused, never truncated;
    * bytes that are not UTF-8, an empty secret, and any NUL, control character or invisible
      format character in the secret: C0, DEL, C1, the line separators, zero-width characters,
      bidirectional marks / overrides / isolates and the BOM (whatever ``require_token_format`` and
      ``json_field`` are: the rule holds for a password file as much as for a token).

    A file whose content starts with ``{`` is read as strict JSON (duplicate keys and ``NaN``-style
    constants refused) and the string at ``json_field`` is the secret; pass ``json_field=None`` to
    treat the whole content as the secret. With ``require_token_format=True`` the secret must also
    be a well-formed ``pgc1_`` grant token.
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1 <= max_bytes <= 1 << 20:
        raise ValueError("max_bytes must be an integer within 1..1048576")
    raw_path = os.fspath(path)
    if not raw_path or "\x00" in raw_path:
        raise SecretFileError(f"cannot open {label} securely: invalid path")
    target = raw_path
    resolved_link = False
    if allow_k8s_symlink and os.path.islink(raw_path):
        parent_real = os.path.realpath(os.path.dirname(raw_path) or ".")
        resolved = os.path.realpath(raw_path)
        if os.path.commonpath([parent_real, resolved]) != parent_real:
            raise SecretFileError(f"cannot open {label} securely: symlink escapes mount directory")
        target, resolved_link = resolved, True

    fd = _open_nofollow(target, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0), label)
    try:
        st = os.fstat(fd)
        if resolved_link:
            try:
                lst = os.lstat(target)
            except OSError as exc:
                raise SecretFileError(f"cannot open {label} securely: {_strerror(exc)}") from None
            if (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):
                raise SecretFileError(f"cannot open {label} securely: target changed during resolution")
        if not stat.S_ISREG(st.st_mode):
            raise SecretFileError(f"{label} must be a regular file")
        shown_mode = oct(st.st_mode & 0o777)
        # Ownership is judged by the EFFECTIVE ids, here and in `_check_private_dir`: they are what the
        # kernel checks file access against, and what a setuid or `sudo -u` wrapper actually runs as.
        if allow_k8s_symlink:
            if hasattr(os, "geteuid") and st.st_uid not in (os.geteuid(), 0):
                raise SecretFileError(f"{label} must be owned by current user or root (Kubernetes Secret mount)")
            if st.st_mode & 0o037:
                raise SecretFileError(
                    f"refusing {label} with mode {shown_mode}: must be 0640/0440 or stricter "
                    "(no world or group-write bits)")
            if not st.st_mode & 0o440:  # W13 CD-7: mode 0 is the writer's unfinished staging state
                raise SecretFileError(f"refusing {label} with mode {shown_mode}: not readable by owner or group")
            if (st.st_mode & 0o040) and hasattr(os, "getgroups"):
                allowed_gids = set(os.getgroups())
                if hasattr(os, "getegid"):
                    allowed_gids.add(os.getegid())
                if st.st_gid not in allowed_gids:
                    raise SecretFileError(
                        f"group-readable Kubernetes Secret {label} does not match process GID/fsGroup")
        else:
            if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                raise SecretFileError(f"{label} must be owned by the current user")
            if st.st_mode & 0o077:
                raise SecretFileError(f"refusing {label} with mode {shown_mode}: must be 0600 or stricter")
            if not st.st_mode & 0o400:  # W13 CD-7: mode 0 is the writer's unfinished staging state (root reads it)
                raise SecretFileError(f"refusing {label} with mode {shown_mode}: not readable by its owner")
        if st.st_size > max_bytes:
            raise SecretFileError(f"{label} exceeds maximum size ({max_bytes} bytes)")
        blob = _read_bounded(fd, max_bytes, label)
    finally:
        os.close(fd)

    if b"\x00" in blob:
        raise SecretFileError(f"{label} contains NUL or control characters")
    try:
        text = blob.decode("utf-8", errors="strict").strip(_SECRET_WS)
    except UnicodeDecodeError:
        raise SecretFileError(f"{label} is not valid UTF-8") from None
    if not text:
        raise SecretFileError(f"{label} is empty")
    if json_field is not None and text.startswith("{"):
        try:
            data = json.loads(text, object_pairs_hook=_unique_json_object, parse_constant=_reject_json_constant)
        except (ValueError, RecursionError):
            raise SecretFileError(f"{label} is not valid strict JSON") from None
        value = data.get(json_field) if isinstance(data, dict) else None
        if not isinstance(value, str) or not value.strip(_SECRET_WS):
            raise SecretFileError(f"JSON {label} must contain a string '{json_field}' field")
        secret = value.strip(_SECRET_WS)
    else:
        secret = text
    if _SECRET_CONTROL_RE.search(secret):
        raise SecretFileError(f"{label} contains NUL or control characters")
    if require_token_format and not TOKEN_RE.fullmatch(secret):
        raise SecretFileError("grant token has invalid format (expected pgc1_<43 base64url chars>)")
    return secret


def load_grant_token(
    *,
    token_file: str | os.PathLike[str] | None = None,
    env_var: str = "PGCAGE_GRANT_TOKEN",
    allow_k8s_symlink: bool = False,
) -> str:
    """Load and validate a ``pgc1_`` grant token from a mode-0600 file or, failing that, an env var.

    The file form goes through ``load_secret_file_strict`` (raw token or JSON ``{"token": ...}``).
    """
    if token_file is not None:
        return load_secret_file_strict(
            token_file, require_token_format=True, max_bytes=MAX_SECRET_FILE_BYTES,
            allow_k8s_symlink=allow_k8s_symlink, label="token file",
        )
    token = os.environ.get(env_var, "").strip(_SECRET_WS)
    if not token:
        raise SecretFileError(f"grant token required via --token-file or {env_var}")
    if not TOKEN_RE.fullmatch(token):
        raise SecretFileError("grant token has invalid format (expected pgc1_<43 base64url chars>)")
    return token


def fsync_dir(path: str | os.PathLike[str]) -> None:
    """fsync a directory so entries created, linked or removed inside it survive a crash."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _check_private_dir(st: os.stat_result, shown: str, *, created: bool) -> None:
    if not stat.S_ISDIR(st.st_mode):
        raise SecretFileError(f"{shown} is not a directory")
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise SecretFileError(f"{shown} must be owned by the current user")
    if not created and st.st_mode & 0o077:
        raise SecretFileError(f"{shown} must not be accessible by group or others (chmod 700)")


def create_secrets_dir_durable(path: str | os.PathLike[str]) -> Path:
    """Create (or adopt) a private ``0700`` secrets directory, durably. Returns its absolute path.

    * Every missing component is created with ``mkdir(mode=0o700)``, one at a time, so no
      intermediate directory is ever wider than the secrets directory itself. A component that
      appears between the scan and its ``mkdir`` was made by somebody else: it is opened without
      following a link and must be a directory owned by the current user with no group/other
      bits, exactly like the secrets directory - a planted world-writable parent is refused.
    * The directory must not be a symlink (``O_NOFOLLOW``), must be a real directory owned by the
      current user, and — when it already existed — must have no group/other permission bits.
      An existing loose directory is refused, never silently chmod-ed.
    * Durability: the parent of every newly created directory is fsynced (that is where the new
      entry lives), top-down, and then the secrets directory itself. A crash right after this
      function returns cannot lose the directory that secret files are about to be staged in.
    """
    raw = os.fspath(path)
    if not raw or "\x00" in raw:
        raise SecretFileError("invalid secrets directory path")
    lexical = os.path.abspath(raw)
    name = os.path.basename(lexical)
    if not name:
        raise SecretFileError("refusing to use the filesystem root as a secrets directory")
    # Ancestors may be system symlinks (/tmp -> /private/tmp); the secrets directory itself may not.
    target = os.path.join(os.path.realpath(os.path.dirname(lexical)), name)

    missing: list[str] = []
    cur = target
    while not os.path.lexists(cur):
        missing.append(cur)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    created: list[str] = []
    for directory in reversed(missing):
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            # Appeared between the scan and the mkdir: somebody else made it. The secrets directory
            # itself is verified below like any pre-existing one; an INTERMEDIATE directory gets the
            # same check here. `lstat` + S_ISDIR alone would adopt a mode-0777 directory another user
            # raced into a shared parent, and everything below it would then be theirs to swap.
            if directory == target:
                continue
            try:
                ifd = _open_nofollow(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0), "secrets directory parent")
            except SecretFileError as exc:
                raise SecretFileError(f"{directory} appeared as a non-directory or a link while creating {raw} "
                                      f"({exc})") from None
            try:
                _check_private_dir(os.fstat(ifd), directory, created=False)
            finally:
                os.close(ifd)
        else:
            created.append(directory)

    dfd = _open_nofollow(target, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0), "secrets directory")
    try:
        st = os.fstat(dfd)
        made_leaf = target in created
        _check_private_dir(st, raw, created=made_leaf)
        if made_leaf and (st.st_mode & 0o777) != 0o700:
            os.fchmod(dfd, 0o700)  # an unusual umask can only have cleared bits; restore exactly 0700
        for directory in created:  # top-down: each new entry is made durable in its parent
            fsync_dir(os.path.dirname(directory))
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return Path(target)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


_NO_HARDLINK_ERRNOS = frozenset(
    code for code in (
        errno.EPERM, errno.EMLINK, errno.EXDEV, errno.ENOSYS,
        getattr(errno, "ENOTSUP", None), getattr(errno, "EOPNOTSUPP", None),
    ) if code is not None
)


def write_secret_file_atomic(
    path: str | os.PathLike[str],
    secret: str | bytes,
    *,
    require_private_dir: bool = False,
) -> Path:
    """Publish ``secret`` as a new mode-``0600`` file that is either absent or complete. Returns ``path``.

    * Never overwrites and never follows a symlink: every create is
      ``O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW``. An existing ``path`` of any kind (file, directory,
      dangling symlink) raises ``FileExistsError`` before anything is written.
    * Atomic: the bytes are staged under a random dotfile name in the same directory, fsynced, and
      hard-linked into place. ``link(2)`` is atomic and itself refuses an existing name, so a reader
      can never observe a half-written secret. A filesystem without hard links falls back to an
      exclusive create at the final name; that file is created with mode ``000`` and only becomes
      ``0600`` once its bytes are on disk, so it is unreadable (the strict loader refuses it) for as
      long as it is incomplete, and it is removed again if the write fails.
    * Durable: the file is fsynced before it is published and the parent directory after. If that
      directory fsync fails, the name just published is withdrawn again (and the withdrawal synced)
      before the error is raised: the caller's database change rolls back and a retry starts from a
      clean path. Only when the withdrawal itself cannot be completed or made durable is
      ``SecretPublicationUncertain`` raised: the file may or may not survive a crash.
    * ``require_private_dir=True`` additionally requires the parent to be a non-symlink directory
      owned by the current user with no group/other bits (the ``--secrets-dir`` contract).

    Open the output path BEFORE committing the database change that makes the secret live (mint,
    delegate, rotate): a refused path must cost nothing.
    """
    raw = os.fspath(path)
    if not raw or "\x00" in raw:
        raise SecretFileError("invalid secret file path")
    data = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if not data:
        raise SecretFileError("refusing to write an empty secret file")
    parent, name = os.path.split(os.path.abspath(raw))
    if not name:
        raise SecretFileError("invalid secret file path")
    if not hasattr(os, _NOFOLLOW):
        raise SecretFileError("secure secret-file writes require OS support for O_NOFOLLOW")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    if require_private_dir:
        dfd = _open_nofollow(parent, dir_flags, "secrets directory")
    else:
        dfd = os.open(parent, dir_flags | _CLOEXEC)
    try:
        if require_private_dir:
            _check_private_dir(os.fstat(dfd), parent, created=False)

        def at(entry: str) -> tuple[str, dict[str, Any]]:
            return (entry, {"dir_fd": dfd}) if _DIR_FD_OK else (os.path.join(parent, entry), {})

        final_path, final_kw = at(name)
        try:
            os.stat(final_path, follow_symlinks=False, **final_kw)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError(errno.EEXIST, "refusing to overwrite existing secret file", raw)

        create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, _NOFOLLOW) | _CLOEXEC

        def create_and_fill(entry_path: str, entry_kw: dict[str, Any], *, hidden: bool = False) -> tuple[tuple[int, int], int]:
            """Create `entry_path` exclusively, write the secret, fsync it. Returns `((st_dev, st_ino), fd)`.

            Keeping `fd` open until after the parent directory fsync pins the inode in the kernel so
            filesystems like ext4 cannot recycle its inode number if another process unlinks and
            replaces the name before `withdraw()` checks identity.

            `hidden=True` is the no-hard-link fallback, where the file is created under its FINAL name:
            mode 000 until the bytes are durable, then 0600.
            """
            fd = os.open(entry_path, create_flags, 0o000 if hidden else 0o600, **entry_kw)
            try:
                st = os.fstat(fd)
                if hidden:
                    os.fchmod(fd, 0o000)
                elif hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
                _write_all(fd, data)
                os.fsync(fd)
                if hidden:
                    os.fchmod(fd, 0o600)
                    os.fsync(fd)
            except BaseException:
                os.close(fd)
                try:
                    os.unlink(entry_path, **entry_kw)
                except OSError:
                    pass
                raise
            return (st.st_dev, st.st_ino), fd

        stage_path, stage_kw = at(f".{name}.{secrets.token_hex(8)}.tmp")
        published, pub_fd = create_and_fill(stage_path, stage_kw)
        try:
            try:
                link_kw: dict[str, Any] = {"src_dir_fd": dfd, "dst_dir_fd": dfd} if _DIR_FD_OK else {}
                if os.link in os.supports_follow_symlinks:
                    link_kw["follow_symlinks"] = False
                try:
                    os.link(stage_path, final_path, **link_kw)
                except FileExistsError:
                    raise FileExistsError(errno.EEXIST, "refusing to overwrite existing secret file", raw) from None
                except OSError as exc:
                    if exc.errno not in _NO_HARDLINK_ERRNOS:
                        raise
                    os.close(pub_fd)
                    pub_fd = -1
                    published, pub_fd = create_and_fill(final_path, final_kw, hidden=True)  # no hard links here
            finally:
                try:
                    os.unlink(stage_path, **stage_kw)
                except OSError:
                    pass

            def withdraw() -> bool:
                """Remove the name published above; True when it is gone AND that removal is durable."""
                try:
                    now = os.stat(final_path, follow_symlinks=False, **final_kw)
                    if (now.st_dev, now.st_ino) != published:
                        return False  # not the file this call published: never touch it
                    os.unlink(final_path, **final_kw)
                    os.fsync(dfd)
                except OSError:
                    return False
                return True

            try:
                os.fsync(dfd)
            except BaseException as exc:  # an interrupt during the fsync withdraws the name too
                if not withdraw() and isinstance(exc, OSError):
                    raise SecretPublicationUncertain(
                        f"{raw} was written, but its directory entry could not be made durable "
                        f"({_strerror(exc)}) and could not be withdrawn cleanly: the file may or may not "
                        "survive a crash; check for it before retrying") from exc
                raise
        finally:
            if pub_fd >= 0:
                os.close(pub_fd)
    finally:
        os.close(dfd)
    return Path(raw)

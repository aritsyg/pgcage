"""OSS Progressive-Disclosure Quickstart Front Door for UNCOMMITTABLE (`pgcage phantom up | demo | down`).

Layered strictly on top of the untouched Enterprise Split-Custody engine:
- Honest Single-Operator Quickstart Mode: clearly separates Agent-lane credentials (`./.pgcage/`, 0700)
  from Human/Privileged-lane credentials (`$XDG_STATE_HOME/pgcage/qs-<id>/`, 0700) so an IDE/coding
  agent browsing the repo cannot trivially self-approve, while explicitly explaining that both lanes
  run under your local OS user and showing how to graduate to Enterprise multi-party split custody.
- Admin DSN is NEVER persisted to disk; derived role DSNs copy ONLY an explicit allowlist of endpoint
  and server-verification parameters (never client certificates, private keys, passfiles, or options).
- Real user databases (`up`) default to `topology = "cloud"` (never silently applying target-database S4
  PUBLIC revocations unless `--harden-s4` is explicitly confirmed); `demo` runs ephemeral local PG
  with full S4 hardening out of the box.
- Idempotent re-runs (`up` reuses a verified matching instance cleanly) and ownership-verified teardown
  (`down` removes only allowlisted files owned by the instance — never blind `shutil.rmtree`).
"""
from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql as pgsql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from .compiler import compile_spec, render_v5_uninstall_sql
from .installer import LoginPasswords, install_v5, uninstall_v5
from .mcp_server import strict_json_loads
from .phantom_compiler import ALLOWED_PK_BASE_TYPES, introspect_phantom_tables
from .phantom_runtime import PhantomWorker
from .phantom_ui import PhantomUiService, create_phantom_ui_server
from .roles import V5RoleRegistry
from .spec import CageSpec, SpecError, parse_spec_dict
from .tokens import new_token, token_sha256
from .v5_manifest import capture_manifest_v7, check_manifest_v7
from .verifier import logical_verify_cluster

__all__ = [
    "QuickstartHandle",
    "load_connection_file",
    "merge_mcp_json",
    "quickstart_demo",
    "quickstart_down",
    "quickstart_up",
    "remove_mcp_json_entry",
]

_MCP_SERVER_KEY = "pgcage-phantom"
_AGENT_GRANT_TTL_S = 900       # 15 min grant lifetime (matches tokens.py)
_AGENT_ROTATE_INTERVAL_S = 600 # Rotate at 10 min; prior grants expire naturally (never revoke pending UI actions!)
_APPROVER_GRANT_TTL_S = 3600   # 60 min human review grant
_MAX_SECRET_JSON_BYTES = 65_536

# Allowlisted libpq endpoint + server-TLS-verification parameters copied into derived role DSNs.
# NEVER copies sslcert, sslkey, sslpassword, passfile, service, options, application_name, user, password!
_SAFE_ROLE_DSN_KEYS = frozenset({
    "host",
    "hostaddr",
    "port",
    "dbname",
    "sslmode",
    "sslrootcert",
    "sslcrl",
    "sslcrldir",
    "sslnegotiation",
    "sslminprotocolversion",
    "sslmaxprotocolversion",
    "channel_binding",
    "connect_timeout",
    "target_session_attrs",
    "keepalives",
    "keepalives_idle",
    "keepalives_interval",
    "keepalives_count",
    "tcp_user_timeout",
})

_AGENT_SECRET_FILES = frozenset({
    "agent-conn.json",
    "agent.token",
})

_AGENT_OWNED_FILES = frozenset({
    "agent-conn.json",
    "agent.token",
    "phantom.toml",
    "quickstart.json",
    ".gitignore",
})

_HUMAN_NON_LOCK_FILES = frozenset({
    "human-conn.json",
    "approver.token",
    "lock.json",
})


def _norm_no_follow(path: str | Path) -> Path:
    """Normalize `.`/`..` into an absolute path WITHOUT dereferencing symlinks."""
    return Path(os.path.abspath(os.fspath(path)))


def _refuse_symlink_target(path: Path, *, label: str = "path") -> None:
    """Refuse if `path` or any existing non-OS ancestor component is a symlink (using lstat without dereferencing)."""
    cur = _norm_no_follow(path)
    # Walk path and existing ancestors up to `/`
    chain: list[Path] = [cur]
    p = cur.parent
    while p != p.parent:
        chain.append(p)
        p = p.parent
    for idx, cand in enumerate(chain):
        try:
            st = os.lstat(cand)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            # Allow macOS top-level /var -> /private/var only for ancestors, never for target itself
            if idx > 0 and sys.platform == "darwin" and str(cand) in ("/var", "/tmp", "/etc"):
                continue
            raise ValueError(f"refusing symlink {label}: {cand}")


def _real_for_overlap(path: Path) -> Path:
    """Resolve existing parent chain + final component name for non-overlap checks without chasing a target symlink."""
    _refuse_symlink_target(path, label="state directory")
    return Path(os.path.realpath(str(path.parent))) / path.name


def _validate_non_overlap(agent_dir: Path, human_dir: Path) -> None:
    """Refuse overlapping or nested agent and human state directories."""
    a_real = _real_for_overlap(agent_dir)
    h_real = _real_for_overlap(human_dir)
    if a_real == h_real:
        raise ValueError(f"human_state_dir ({human_dir}) must not equal agent state_dir ({agent_dir})")
    try:
        h_real.relative_to(a_real)
        raise ValueError(f"human_state_dir ({human_dir}) must not be nested inside agent state_dir ({agent_dir})")
    except ValueError as exc:
        if "must not be nested" in str(exc):
            raise
    try:
        a_real.relative_to(h_real)
        raise ValueError(f"agent state_dir ({agent_dir}) must not be nested inside human_state_dir ({human_dir})")
    except ValueError as exc:
        if "must not be nested" in str(exc):
            raise


def _ensure_private_dir(path: Path, *, require_empty: bool = False) -> Path:
    """Create or validate a mode-0700 directory owned by current EUID, refusing symlinks & non-empty dirs when requested."""
    _refuse_symlink_target(path, label="state directory")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
        st2 = os.lstat(path)
        if stat.S_ISLNK(st2.st_mode) or not stat.S_ISDIR(st2.st_mode):
            raise ValueError(f"refusing non-directory or symlink state path: {path}") from None
        os.chmod(path, 0o700)
        return path

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"refusing non-directory or symlink state path: {path}")
    if st.st_uid != os.geteuid():
        raise ValueError(f"refusing state directory not owned by current user: {path}")
    if require_empty and any(path.iterdir()):
        raise ValueError(
            f"refusing to write fresh Quickstart state into non-empty directory {path}; "
            "run `pgcage phantom down` or pass a fresh --state-dir"
        )
    os.chmod(path, 0o700)
    return path


def _write_private_file_atomic(path: Path, text: str, *, mode: int = 0o600) -> None:
    """Atomically write a file using O_CREAT|O_EXCL|O_NOFOLLOW + fchmod + os.replace."""
    _refuse_symlink_target(path, label="file")
    parent = path.parent
    tmp = parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp, flags, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_private_text(
    path: Path,
    *,
    require_strict_mode: bool = True,
    require_exact_mode: int | None = None,
    max_bytes: int = _MAX_SECRET_JSON_BYTES,
) -> str:
    """Strict non-blocking no-follow regular-file reader (refuses symlinks, FIFOs, wrong UID, bad permissions)."""
    _refuse_symlink_target(path, label="secret file")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"refusing symlink secret file: {path}") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular file: {path}")
        if st.st_uid != os.geteuid():
            raise ValueError(f"refusing file not owned by current user: {path}")
        file_mode = st.st_mode & 0o777
        if require_exact_mode is not None:
            if file_mode != require_exact_mode:
                raise ValueError(
                    f"refusing overly permissive or unexpected mode on secret file {path} "
                    f"(mode {oct(file_mode)}; expected {oct(require_exact_mode)})"
                )
        elif require_strict_mode and (st.st_mode & 0o177):
            raise ValueError(
                f"refusing overly permissive secret file {path} (mode {oct(file_mode)}; expected 0600 or 0400)"
            )
        if st.st_size > max_bytes:
            raise ValueError(f"refusing oversized file {path} ({st.st_size} > {max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            b = os.read(fd, 8192)
            if not b:
                break
            total += len(b)
            if total > max_bytes:
                raise ValueError(f"refusing oversized file {path} (> {max_bytes} bytes)")
            chunks.append(b)
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


def load_connection_file(path: str | Path) -> tuple[str, str]:
    """Load `(phantom_dsn, exec_dsn)` from a strict mode-0600 no-follow JSON connection file."""
    p = _norm_no_follow(path)
    raw = _read_private_text(p, require_exact_mode=0o600)
    data = strict_json_loads(raw)
    if not isinstance(data, dict):
        raise ValueError("connection file must contain a JSON object")
    ph = data.get("phantom_dsn")
    ex = data.get("exec_dsn")
    if not isinstance(ph, str) or not ph.strip():
        raise ValueError("connection file missing non-empty string 'phantom_dsn'")
    if not isinstance(ex, str) or not ex.strip():
        raise ValueError("connection file missing non-empty string 'exec_dsn'")
    return ph.strip(), ex.strip()


def _refuse_if_git_tracked(state_dir: Path) -> None:
    """Refuse to write credentials into a directory that is already tracked by git."""
    parent = state_dir.parent
    if not parent.exists():
        return
    try:
        res = subprocess.run(
            ["git", "ls-files", "--error-unmatch", str(state_dir)],
            cwd=str(parent),
            capture_output=True,
            text=True,
            timeout=3,
        )
        if res.returncode == 0:
            raise ValueError(
                f"refusing to store Quickstart credentials in git-tracked path {state_dir}; "
                "untrack it (`git rm -r --cached .pgcage`) or pass a separate --state-dir"
            )
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        pass


def _default_human_state_root() -> Path:
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    base = _norm_no_follow(xdg) if xdg else (_norm_no_follow(Path.home()) / ".local" / "state")
    return base / "pgcage"


def _make_role_dsn(admin_dsn: str, role: str, password: str) -> str:
    """Derive a role-specific DSN copying ONLY allowlisted endpoint & server-TLS-verification settings."""
    admin_params = conninfo_to_dict(admin_dsn)
    safe_params: dict[str, Any] = {
        k: v for k, v in admin_params.items() if k in _SAFE_ROLE_DSN_KEYS and v is not None
    }
    safe_params["user"] = role
    safe_params["password"] = password
    return make_conninfo(**safe_params)


def _discover_candidate_tables(
    conn: psycopg.Connection[Any],
    requested_tables: list[str] | None = None,
    *,
    role_prefix: str = "phqs",
    topology: str = "cloud",
) -> list[dict[str, Any]]:
    """Auto-discover eligible ordinary & partitioned-root tables (excluding partition children) matching compiler rules."""
    req_pairs: set[tuple[str, str]] | None = None
    if requested_tables:
        req_pairs = set()
        for item in requested_tables:
            s = item.strip()
            if not s:
                continue
            if "." in s:
                sch, tbl = s.split(".", 1)
            else:
                sch, tbl = "public", s
            req_pairs.add((sch.strip(), tbl.strip()))

    rows = conn.execute(
        """
        SELECT n.nspname::pg_catalog.text,
               c.relname::pg_catalog.text,
               c.relkind::pg_catalog.text,
               pg_catalog.pg_get_userbyid(c.relowner)::pg_catalog.text,
               ARRAY(
                 SELECT a.attname::pg_catalog.text
                   FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                   JOIN pg_catalog.pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
                  ORDER BY k.ord
               ) AS pk_cols,
               ARRAY(
                 SELECT t.typname::pg_catalog.text
                   FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                   JOIN pg_catalog.pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
                   JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
                  ORDER BY k.ord
               ) AS pk_types,
               ARRAY(
                 SELECT t.typtype::pg_catalog.text
                   FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                   JOIN pg_catalog.pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
                   JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
                  ORDER BY k.ord
               ) AS pk_typtypes,
               ARRAY(
                 SELECT (t.typnamespace = 'pg_catalog'::pg_catalog.regnamespace)
                   FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                   JOIN pg_catalog.pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
                   JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
                  ORDER BY k.ord
               ) AS pk_is_builtin,
               ARRAY(
                 SELECT (
                   a.attcollation = 0
                   OR (
                     col.oid IS NOT NULL
                     AND col.oid < 16384
                     AND cn.nspname = 'pg_catalog'
                     AND COALESCE(col.collisdeterministic, false)
                   )
                 )
                   FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                   JOIN pg_catalog.pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
                   LEFT JOIN pg_catalog.pg_collation col ON col.oid = a.attcollation
                   LEFT JOIN pg_catalog.pg_namespace cn ON cn.oid = col.collnamespace
                  ORDER BY k.ord
               ) AS pk_coll_ok,
               ARRAY(
                 SELECT a.attname::pg_catalog.text
                   FROM pg_catalog.pg_attribute a
                  WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                  ORDER BY a.attnum
               ) AS all_cols,
               ARRAY(
                 SELECT t.typname::pg_catalog.text
                   FROM pg_catalog.pg_attribute a
                   JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
                  WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                  ORDER BY a.attnum
               ) AS all_col_types
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
          JOIN pg_catalog.pg_constraint con ON con.conrelid = c.oid AND con.contype = 'p'
         WHERE c.relkind IN ('r', 'p')
           AND NOT c.relispartition
           AND c.relpersistence = 'p'
           AND NOT con.condeferrable
           AND con.convalidated
           AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pgcage', 'pgcage_api', 'agent_api')
           AND n.nspname NOT LIKE 'pg_%%'
         ORDER BY n.nspname, c.relname
        """
    ).fetchall()

    out: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    for nsp, rel, relkind, owner, pk_cols, pk_types, pk_typtypes, pk_builtin, pk_coll_ok, all_cols, all_col_types in rows:
        if req_pairs is not None and (nsp, rel) not in req_pairs:
            continue
        pk_ok = bool(pk_cols)
        if pk_ok:
            for tname, ttype, is_bi, coll_ok in zip(
                pk_types or (), pk_typtypes or (), pk_builtin or (), pk_coll_ok or (), strict=True
            ):
                if not bool(coll_ok):
                    pk_ok = False
                    break
                if str(ttype) == "e":
                    continue
                if str(ttype) == "b" and bool(is_bi) and str(tname) in ALLOWED_PK_BASE_TYPES:
                    continue
                pk_ok = False
                break
        if not pk_ok:
            if req_pairs is not None:
                raise ValueError(
                    f"table {nsp}.{rel} PK types/collations ({pk_types!r}) are not supported by phantom compiler"
                )
            continue

        # Generate strictly ASCII logical key <= 40 chars matching `LOGICAL_KEY_RE` (`^[a-z][a-z0-9_]{0,39}$`)
        base_key = re.sub(r"[^a-z0-9_]", "_", str(rel).lower()).strip("_") or "tbl"
        if not ("a" <= base_key[0] <= "z"):
            base_key = f"t_{base_key}"
        base_key = base_key[:32]
        tkey = base_key
        n = 2
        while tkey in seen_keys:
            suffix = f"_{n}"
            tkey = f"{base_key[: 40 - len(suffix)]}{suffix}"
            n += 1

        pk_set = {str(k) for k in pk_cols}
        masks: dict[str, str] = {}
        for col, ctype in zip(all_cols or (), all_col_types or (), strict=True):
            col_s = str(col)
            if col_s not in pk_set and ("email" in col_s.lower()) and str(ctype) in ("text", "varchar", "bpchar", "name"):
                masks[col_s] = "email"
        cand = {
            "key": tkey,
            "schema": str(nsp),
            "table": str(rel),
            "owner": str(owner),
            "pk": [str(k) for k in pk_cols],
            "masks": masks,
            "allow_partitioned": str(relkind) == "p",
        }
        if req_pairs is None:
            # Auto-discovery: pre-filter through real compiler introspection so one unsupported table never aborts discovery!
            try:
                probe_spec = _build_quickstart_spec(role_prefix=role_prefix, topology=topology, tables=[cand])
                introspect_phantom_tables(conn, probe_spec)
            except (SpecError, ValueError):
                continue
        seen_keys.add(tkey)
        out.append(cand)
        if req_pairs is None and len(out) >= 16:
            break

    if req_pairs is not None:
        found = {(x["schema"], x["table"]) for x in out}
        missing = sorted(req_pairs - found)
        if missing:
            raise ValueError(f"requested table(s) not found or missing immediate PRIMARY KEY: {missing}")
    if not out:
        raise ValueError(
            "no eligible tables with an immediate PRIMARY KEY found; pass --tables schema.table or run `pgcage phantom demo`"
        )
    return out


def _render_quickstart_spec_toml(
    *,
    role_prefix: str,
    topology: str,
    tables: list[dict[str, Any]],
) -> str:
    def _tq(s: str) -> str:
        return json.dumps(s, ensure_ascii=False)

    lines = [
        "spec = 1",
        "",
        "[cage]",
        f"role_prefix = {_tq(role_prefix)}",
        'tenancy = "single"',
        "",
        "[phantom]",
        "enabled = true",
        f"topology = {_tq(topology)}",
        "",
        "[phantom.logins.quickstart]",
        'actor = "agent:quickstart"',
        f"tables = [{', '.join(_tq(t['key']) for t in tables)}]",
        "",
    ]
    for t in tables:
        lines.extend([
            f"[phantom.tables.{t['key']}]",
            f"schema = {_tq(t['schema'])}",
            f"table = {_tq(t['table'])}",
            f"owner = {_tq(t['owner'])}",
            f"pk = [{', '.join(_tq(k) for k in t['pk'])}]",
            'allow_ops = ["insert", "update", "delete"]',
        ])
        if t.get("allow_partitioned"):
            lines.append("allow_partitioned = true")
        if t["masks"]:
            # Always quote TOML mask column keys so columns with spaces/dots/uppercase parse cleanly!
            m_pairs = ", ".join(f"{_tq(k)} = {_tq(v)}" for k, v in sorted(t["masks"].items()))
            lines.append(f"masks = {{ {m_pairs} }}")
        lines.append("")
    return "\n".join(lines)


def _build_quickstart_spec(
    *,
    role_prefix: str,
    topology: str,
    tables: list[dict[str, Any]],
) -> CageSpec:
    raw: dict[str, Any] = {
        "spec": 1,
        "cage": {"role_prefix": role_prefix, "tenancy": "single"},
        "phantom": {
            "enabled": True,
            "topology": topology,
            "logins": {
                "quickstart": {
                    "actor": "agent:quickstart",
                    "tables": [t["key"] for t in tables],
                },
            },
            "tables": {
                t["key"]: {
                    "schema": t["schema"],
                    "table": t["table"],
                    "owner": t["owner"],
                    "pk": t["pk"],
                    "allow_ops": ["insert", "update", "delete"],
                    **({"allow_partitioned": True} if t.get("allow_partitioned") else {}),
                    **({"masks": t["masks"]} if t["masks"] else {}),
                }
                for t in tables
            },
        },
    }
    return parse_spec_dict(raw)


def _entry_digest(entry: Any) -> str:
    return hashlib.sha256(json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _precheck_port_bindable(host: str, port: int) -> None:
    """Verify `(host, port)` can be bound BEFORE installing into PostgreSQL so port collisions never leave an installed cage."""
    if port == 0:
        return
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, int(port)))


def _open_mcp_lock(mcp_path: Path) -> int:
    lock_p = mcp_path.parent / f".{mcp_path.name}.pgcage.lock"
    _refuse_symlink_target(lock_p, label=".mcp.json lock")
    flags = os.O_CREAT | os.O_RDWR
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(lock_p, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise ValueError(f"refusing foreign or non-regular lock file: {lock_p}")
        fcntl.flock(fd, fcntl.LOCK_EX)
    except Exception:
        os.close(fd)
        raise
    return fd


def _read_regular_no_follow(path: Path, *, max_bytes: int = 1 << 20) -> tuple[str | None, int | None]:
    """Read an existing regular file owned by current user without following symlinks."""
    _refuse_symlink_target(path, label=".mcp.json")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"refusing symlink .mcp.json: {path}") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular .mcp.json: {path}")
        if st.st_uid != os.geteuid():
            raise ValueError(f"refusing .mcp.json not owned by current user: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"refusing oversized .mcp.json: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            b = os.read(fd, 8192)
            if not b:
                break
            total += len(b)
            if total > max_bytes:
                raise ValueError(f"refusing oversized .mcp.json: {path}")
            chunks.append(b)
        return b"".join(chunks).decode("utf-8"), st.st_mode & 0o777
    finally:
        os.close(fd)


def merge_mcp_json(
    mcp_path: Path,
    *,
    conn_file: Path,
    token_file: Path,
    command: str | None = None,
    expected_prior_sha256: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Atomically merge `pgcage-phantom` into `.mcp.json` preserving file mode, unrelated servers, & locking."""
    target = _norm_no_follow(mcp_path)
    _refuse_symlink_target(target, label=".mcp.json")
    lock_fd = _open_mcp_lock(target)
    try:
        raw, orig_mode = _read_regular_no_follow(target)
        existing: dict[str, Any] = {}
        if raw is not None and raw.strip():
            parsed = strict_json_loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError(f"{target} must contain a JSON object")
            existing = parsed

        servers = existing.get("mcpServers")
        if servers is None:
            servers = {}
            existing["mcpServers"] = servers
        if not isinstance(servers, dict):
            raise ValueError(f"{target} field 'mcpServers' must be a JSON object")

        if _MCP_SERVER_KEY in servers:
            cur_ent = servers[_MCP_SERVER_KEY]
            # Require exact digest match on any pre-existing entry (never overwrite user-edited or foreign entries!)
            if expected_prior_sha256 is None or _entry_digest(cur_ent) != expected_prior_sha256:
                raise ValueError(
                    f"refusing to overwrite existing unrelated or user-modified '{_MCP_SERVER_KEY}' entry in {target}"
                )

        cmd = command or shutil.which("pgcage") or sys.executable
        conn_s = str(_norm_no_follow(conn_file))
        tok_s = str(_norm_no_follow(token_file))
        if cmd == sys.executable:
            entry = {
                "command": cmd,
                "args": [
                    "-m", "pgcage.cli", "phantom", "mcp",
                    "--connection-file", conn_s,
                    "--token-file", tok_s,
                ],
            }
        else:
            entry = {
                "command": cmd,
                "args": [
                    "phantom", "mcp",
                    "--connection-file", conn_s,
                    "--token-file", tok_s,
                ],
            }
        servers[_MCP_SERVER_KEY] = entry
        digest = _entry_digest(entry)

        # Preserve existing mode (never widen 0600 -> 0644!); default new files to 0600!
        out_mode = orig_mode if orig_mode is not None else 0o600
        _write_private_file_atomic(target, json.dumps(existing, indent=2) + "\n", mode=out_mode)
        return entry, digest
    finally:
        # Never unlink the POSIX flock file (unlinking creates a lock-inode race for queued writers!)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def remove_mcp_json_entry(mcp_path: Path, *, expected_sha256: str | None = None) -> tuple[bool, str]:
    """Safely remove our owned `pgcage-phantom` entry from `.mcp.json` preserving file mode & unrelated servers."""
    target = _norm_no_follow(mcp_path)
    if not expected_sha256:
        return False, "missing_ownership_digest"
    try:
        _refuse_symlink_target(target, label=".mcp.json")
    except ValueError:
        return False, "symlink_refused"
    if not target.exists():
        return False, "not_present"
    lock_fd = _open_mcp_lock(target)
    try:
        try:
            raw, orig_mode = _read_regular_no_follow(target)
        except ValueError:
            return False, "not_regular"
        if raw is None:
            return False, "not_present"
        try:
            parsed = strict_json_loads(raw)
        except (json.JSONDecodeError, ValueError):
            return False, "invalid_json"
        if not isinstance(parsed, dict) or not isinstance(parsed.get("mcpServers"), dict):
            return False, "no_servers"
        servers = parsed["mcpServers"]
        if _MCP_SERVER_KEY not in servers:
            return False, "absent"
        cur = servers[_MCP_SERVER_KEY]
        # Verify ownership across ANY JSON value type (even if user replaced dict with non-dict)!
        if _entry_digest(cur) != expected_sha256:
            return False, "modified_by_user"
        servers.pop(_MCP_SERVER_KEY, None)
        out_mode = orig_mode if orig_mode is not None else 0o600
        _write_private_file_atomic(target, json.dumps(parsed, indent=2) + "\n", mode=out_mode)
        return True, "removed"
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def _mint_agent_token(agent_issuer_dsn: str, *, ttl_s: int = _AGENT_GRANT_TTL_S) -> str:
    tok = new_token()
    with psycopg.connect(agent_issuer_dsn, autocommit=False, connect_timeout=5) as c:
        c.execute(
            "SELECT pgcage_api.mint_agent_grant_v1(%s, NULL, 'agent:quickstart', %s, %s, NULL, NULL, 'quickstart')",
            (token_sha256(tok), ["verb:phantom_apply", "verb:phantom_undo"], int(ttl_s)),
        )
        c.commit()
    return tok


def _mint_approver_token(approver_issuer_dsn: str, *, ttl_s: int = _APPROVER_GRANT_TTL_S) -> str:
    tok = new_token()
    with psycopg.connect(approver_issuer_dsn, autocommit=False, connect_timeout=5) as c:
        c.execute(
            "SELECT pgcage_api.mint_approver_grant_v1(%s, NULL, 'human:quickstart', %s, %s, 'quickstart')",
            (token_sha256(tok), ["approve:phantom_apply", "approve:phantom_undo"], int(ttl_s)),
        )
        c.commit()
    return tok


def _acquire_instance_lock(human_dir: Path, *, create: bool = True) -> int:
    lock_p = human_dir / "quickstart.lock"
    flags = os.O_RDWR | (os.O_CREAT if create else 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(lock_p, flags, 0o600)
    except FileNotFoundError:
        raise RuntimeError(
            f"Quickstart state in {human_dir} was torn down concurrently; re-run `pgcage phantom up`"
        ) from None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise RuntimeError(
            f"another Quickstart server is already running for {human_dir}; stop it before starting a second instance"
        ) from None
    try:
        st_fd = os.fstat(fd)
        st_path = os.lstat(lock_p)
    except FileNotFoundError:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        raise RuntimeError(
            f"Quickstart state in {human_dir} was torn down concurrently; re-run `pgcage phantom up`"
        ) from None
    if (st_fd.st_dev, st_fd.st_ino) != (st_path.st_dev, st_path.st_ino):
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        raise RuntimeError(
            f"Quickstart lock in {human_dir} changed concurrently; re-run `pgcage phantom up`"
        )
    return fd


@dataclass
class QuickstartHandle:
    instance_id: str
    role_prefix: str
    topology: str
    agent_dir: Path
    human_dir: Path
    agent_conn_file: Path
    agent_token_file: Path
    human_conn_file: Path
    approver_token_file: Path
    spec_path: Path
    mcp_path: Path | None
    mcp_entry_sha256: str | None
    ui_url: str | None = None
    pair_secret: str | None = None
    tables: list[str] | None = None
    reused_existing: bool = False
    demo_mode: bool = False
    _stop_ev: threading.Event | None = None
    _worker_thread: threading.Thread | None = None
    _rotator_thread: threading.Thread | None = None
    _ui_server: Any = None
    _ephemeral_cm: Any = None
    _lock_fd: int | None = None

    def stop(self) -> None:
        if self._stop_ev is not None:
            self._stop_ev.set()
        if self._ui_server is not None:
            try:
                self._ui_server.server_close()
            except Exception:
                pass
            self._ui_server = None
        if self._rotator_thread is not None:
            self._rotator_thread.join(timeout=10.0)
            if not self._rotator_thread.is_alive():
                self._rotator_thread = None
        if self._worker_thread is not None:
            self._worker_thread.join(timeout=10.0)
            if not self._worker_thread.is_alive():
                self._worker_thread = None
        if self._lock_fd is not None:
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._lock_fd)
            except OSError:
                pass
            self._lock_fd = None
        if self._ephemeral_cm is not None:
            try:
                self._ephemeral_cm.__exit__(None, None, None)
            finally:
                self._ephemeral_cm = None


def _normalize_table_names(tables: list[str]) -> set[str]:
    out: set[str] = set()
    for item in tables:
        s = item.strip()
        if not s:
            continue
        if "." in s:
            sch, tbl = s.split(".", 1)
            out.add(f"{sch.strip()}.{tbl.strip()}")
        else:
            out.add(f"public.{s}")
    return out


def _try_load_reusable_instance(
    *,
    admin_dsn: str,
    agent_dir: Path,
    human_state_dir: str | Path | None,
    role_prefix: str,
    expected_topology: str,
    requested_tables: list[str] | None,
) -> dict[str, Any] | None:
    """If `agent_dir` already holds a verified matching Quickstart instance, load it (refusing topology/table mismatches)."""
    meta_p = agent_dir / "quickstart.json"
    if not meta_p.exists():
        return None
    try:
        meta = strict_json_loads(_read_private_text(meta_p, require_strict_mode=True))
    except Exception:
        return None
    if not isinstance(meta, dict) or meta.get("pgcage_quickstart_marker") is not True:
        return None
    if meta.get("torn_down") is True:
        return None
    if meta.get("role_prefix") != role_prefix:
        return None
    inst_id = meta.get("instance_id")
    h_str = meta.get("human_state_dir")
    if not isinstance(inst_id, str) or not isinstance(h_str, str):
        return None
    h_dir = _norm_no_follow(h_str)
    if human_state_dir is not None and _real_for_overlap(_norm_no_follow(human_state_dir)) != _real_for_overlap(h_dir):
        return None
    try:
        _validate_non_overlap(agent_dir, h_dir)
        h_conn = strict_json_loads(_read_private_text(h_dir / "human-conn.json", require_strict_mode=True))
        lock = strict_json_loads(
            _read_private_text(h_dir / "lock.json", require_strict_mode=True, max_bytes=4 * 1024 * 1024)
        )
        spec = parse_spec_dict(tomllib.loads(_read_private_text(agent_dir / "phantom.toml", require_strict_mode=True)))
        ph_dsn, exec_dsn = load_connection_file(agent_dir / "agent-conn.json")
    except Exception:
        return None
    if not isinstance(h_conn, dict) or h_conn.get("pgcage_quickstart_human_marker") is not True:
        return None
    if h_conn.get("instance_id") != inst_id:
        return None
    aud_dsn = h_conn.get("auditor_dsn")
    if not isinstance(aud_dsn, str) or not aud_dsn:
        return None
    try:
        adm_p = conninfo_to_dict(admin_dsn)
        aud_p = conninfo_to_dict(aud_dsn)
        if (
            adm_p.get("host") != aud_p.get("host")
            or adm_p.get("hostaddr") != aud_p.get("hostaddr")
            or adm_p.get("port") != aud_p.get("port")
            or adm_p.get("dbname") != aud_p.get("dbname")
        ):
            return None
        chk = check_manifest_v7(aud_dsn, lock, spec=spec)
    except Exception:
        return None
    if chk.exit_code != 0:
        return None
    existing_topology = str(meta.get("topology") or "cloud")
    if existing_topology != expected_topology:
        raise ValueError(
            f"existing Quickstart instance in {agent_dir} uses topology={existing_topology!r}, "
            f"which does not match requested topology={expected_topology!r}; "
            "run `pgcage phantom down --uninstall --dsn <admin_dsn>` before changing topology"
        )
    existing_tables = list(meta.get("tables") or [])
    if requested_tables is not None:
        if _normalize_table_names(requested_tables) != _normalize_table_names(existing_tables):
            raise ValueError(
                f"existing Quickstart instance in {agent_dir} covers tables {existing_tables!r}, "
                f"not requested {requested_tables!r}; run `pgcage phantom down --uninstall --dsn <admin_dsn>` first"
            )
    return {
        "meta": meta,
        "instance_id": inst_id,
        "human_dir": h_dir,
        "human_conn": h_conn,
        "ph_dsn": ph_dsn,
        "exec_dsn": exec_dsn,
        "topology": existing_topology,
        "tables": existing_tables,
    }


def _with_transient_role(conn: psycopg.Connection[Any], *, is_su: bool, target_role: str, fn: Any) -> Any:
    """Run `fn()` inside an open transaction as `target_role` when `not is_su`, taking a transient SET edge via ADMIN OPTION."""
    if is_su:
        return fn()
    granted_edge = False
    has_set = bool(
        conn.execute(
            "SELECT pg_catalog.pg_has_role(current_user, %s, 'SET')",
            (target_role,),
        ).fetchone()[0]
    )
    if not has_set:
        has_admin = bool(
            conn.execute(
                "SELECT pg_catalog.pg_has_role(current_user, %s, 'MEMBER WITH ADMIN OPTION')",
                (target_role,),
            ).fetchone()[0]
        )
        if has_admin:
            conn.execute(
                pgsql.SQL(
                    "GRANT {} TO CURRENT_USER WITH INHERIT FALSE, SET TRUE GRANTED BY CURRENT_USER"
                ).format(pgsql.Identifier(target_role))
            )
            granted_edge = True
    conn.execute(pgsql.SQL("SET LOCAL ROLE {}").format(pgsql.Identifier(target_role)))
    res = fn()
    conn.execute("RESET ROLE")
    if granted_edge:
        conn.execute(
            pgsql.SQL("REVOKE {} FROM CURRENT_USER GRANTED BY CURRENT_USER").format(
                pgsql.Identifier(target_role)
            )
        )
    return res


def _read_live_db_identity(admin_dsn: str) -> dict[str, Any] | None:
    """Read live installation_id + cluster_system_id + database_oid from PostgreSQL (None if no cage installed).

    Works for both superusers and non-superuser `CREATEROLE` cloud admins by taking a transient `SET` edge
    on the `pgcage` schema owner inside a rolled-back transaction (zero catalog writes committed).
    """
    with psycopg.connect(admin_dsn, autocommit=False, connect_timeout=5) as c:
        try:
            c.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true)")
            ns_row = c.execute(
                "SELECT pg_catalog.pg_get_userbyid(nspowner)::pg_catalog.text "
                "FROM pg_catalog.pg_namespace WHERE nspname = 'pgcage'"
            ).fetchone()
            if not ns_row or not ns_row[0]:
                return None
            pgcage_owner = str(ns_row[0])
            is_su = bool(
                c.execute(
                    "SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = current_user"
                ).fetchone()[0]
            )

            def _read_meta() -> tuple[Any, ...] | None:
                exists = c.execute("SELECT pg_catalog.to_regclass('pgcage.install_meta') IS NOT NULL").fetchone()[0]
                if not exists:
                    return None
                return c.execute(
                    "SELECT installation_id::pg_catalog.text, role_prefix, cluster_system_id, database_oid, database_name "
                    "FROM ONLY pgcage.install_meta LIMIT 1"
                ).fetchone()

            im = _with_transient_role(c, is_su=is_su, target_role=pgcage_owner, fn=_read_meta)
            if not im:
                return None
            sys_id = int(c.execute("SELECT system_identifier FROM pg_catalog.pg_control_system()").fetchone()[0])
            db_row = c.execute(
                "SELECT oid, datname::pg_catalog.text FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database()"
            ).fetchone()
            return {
                "installation_id": str(im[0]) if im[0] is not None else "",
                "role_prefix": str(im[1]) if im[1] is not None else "unknown",
                "meta_cluster_system_id": int(im[2]) if im[2] is not None else None,
                "meta_database_oid": int(im[3]) if im[3] is not None else None,
                "cluster_system_id": sys_id,
                "database_oid": int(db_row[0]),
                "database_name": str(db_row[1]),
            }
        finally:
            try:
                c.rollback()
            except Exception:
                pass


def _check_existing_db_cage(admin_dsn: str) -> str | None:
    """Return existing installed role_prefix if `pgcage.install_meta` already exists in target DB, else None."""
    try:
        ident = _read_live_db_identity(admin_dsn)
        return str(ident["role_prefix"]) if ident is not None else None
    except psycopg.errors.InsufficientPrivilege:
        # Foreign pgcage schema owned by another role without ADMIN OPTION on this admin_dsn.
        with psycopg.connect(admin_dsn, autocommit=True, connect_timeout=5) as c:
            if c.execute("SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'pgcage'").fetchone():
                return "unknown"
        raise


def quickstart_up(
    *,
    admin_dsn: str,
    state_dir: str | Path = ".pgcage",
    human_state_dir: str | Path | None = None,
    tables: list[str] | None = None,
    role_prefix: str = "phqs",
    harden_s4: bool = False,
    write_claude_mcp: bool = False,
    mcp_path: str | Path | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    serve: bool = True,
    rotate_interval_s: float = _AGENT_ROTATE_INTERVAL_S,
    _ephemeral_cm: Any = None,
    _demo_mode: bool = False,
) -> QuickstartHandle:
    """Provision (idempotently) and optionally launch the 1-command OSS Quickstart stack."""
    agent_dir = _norm_no_follow(state_dir)
    _refuse_symlink_target(agent_dir, label="state_dir")
    _refuse_if_git_tracked(agent_dir)

    if human_state_dir is not None:
        _refuse_symlink_target(_norm_no_follow(human_state_dir), label="human_state_dir")
        _validate_non_overlap(agent_dir, _norm_no_follow(human_state_dir))

    # 1. Idempotent reuse check: if local Quickstart state already matches a live PASSing cage, reuse it!
    expected_topology = "self_hosted" if (harden_s4 or _demo_mode) else "cloud"
    reused = _try_load_reusable_instance(
        admin_dsn=admin_dsn,
        agent_dir=agent_dir,
        human_state_dir=human_state_dir,
        role_prefix=role_prefix,
        expected_topology=expected_topology,
        requested_tables=tables,
    )

    created_fresh = False
    db_installed_fresh = False
    installed_spec: CageSpec | None = None
    rollback_mcp: tuple[Path, str] | None = None
    rollback_agent_dir: Path | None = None
    rollback_human_dir: Path | None = None
    created_files: list[Path] = []
    lock_fd: int | None = None
    handle: QuickstartHandle | None = None

    def _write_tracked(path: Path, text: str, *, mode: int = 0o600) -> None:
        _write_private_file_atomic(path, text, mode=mode)
        created_files.append(path)

    try:
        if reused is not None:
            meta = reused["meta"]
            instance_id = reused["instance_id"]
            h_dir = reused["human_dir"]
            topology = reused["topology"]
            table_names = reused["tables"]

            # Acquire instance advisory lock BEFORE rotating tokens or touching .mcp.json, then re-validate ALL state!
            lock_fd = _acquire_instance_lock(h_dir, create=False)
            if (
                not (agent_dir / "quickstart.json").exists()
                or not (agent_dir / "agent-conn.json").exists()
                or not (h_dir / "human-conn.json").exists()
            ):
                raise RuntimeError(
                    f"Quickstart state in {agent_dir} was torn down concurrently; re-run `pgcage phantom up`"
                )
            fresh_meta = strict_json_loads(_read_private_text(agent_dir / "quickstart.json", require_strict_mode=True))
            if not isinstance(fresh_meta, dict) or fresh_meta.get("torn_down") is True or fresh_meta.get("instance_id") != instance_id:
                raise RuntimeError(
                    f"Quickstart state in {agent_dir} changed concurrently; re-run `pgcage phantom up`"
                )
            fresh_h_conn = strict_json_loads(_read_private_text(h_dir / "human-conn.json", require_strict_mode=True))
            if (
                not isinstance(fresh_h_conn, dict)
                or fresh_h_conn.get("pgcage_quickstart_human_marker") is not True
                or fresh_h_conn.get("instance_id") != instance_id
            ):
                raise RuntimeError(
                    f"Quickstart human state in {h_dir} changed concurrently; re-run `pgcage phantom up`"
                )
            _ph_dsn_fresh, exec_dsn = load_connection_file(agent_dir / "agent-conn.json")
            meta = fresh_meta
            h_conn = fresh_h_conn
            appr_dsn = str(h_conn["approver_dsn"])
            wrk_dsn = str(h_conn["worker_dsn"])
            ai_dsn = str(h_conn["agent_issuer_dsn"])
            api_dsn = str(h_conn["approver_issuer_dsn"])

            agent_conn_file = agent_dir / "agent-conn.json"
            agent_token_file = agent_dir / "agent.token"
            spec_path = agent_dir / "phantom.toml"
            human_conn_file = h_dir / "human-conn.json"
            approver_token_file = h_dir / "approver.token"

            # Mint fresh tokens without revoking pending UI actions!
            _write_private_file_atomic(agent_token_file, _mint_agent_token(ai_dsn) + "\n")
            _write_private_file_atomic(approver_token_file, _mint_approver_token(api_dsn) + "\n")

            resolved_mcp: Path | None = (
                _norm_no_follow(mcp_path)
                if mcp_path is not None
                else (_norm_no_follow(meta["mcp_path"]) if meta.get("mcp_path") else None)
            )
            mcp_sha: str | None = meta.get("mcp_entry_sha256")
            if write_claude_mcp:
                if resolved_mcp is None:
                    resolved_mcp = agent_dir.parent / ".mcp.json"
                _entry, mcp_sha = merge_mcp_json(
                    resolved_mcp,
                    conn_file=agent_conn_file,
                    token_file=agent_token_file,
                    expected_prior_sha256=mcp_sha,
                )
                meta["mcp_path"] = str(resolved_mcp)
                meta["mcp_entry_sha256"] = mcp_sha
                _write_private_file_atomic(agent_dir / "quickstart.json", json.dumps(meta, indent=2) + "\n")
        else:
            # Fresh install: check target DB & UI port bindability BEFORE mutating directories or installing!
            existing_prefix = _check_existing_db_cage(admin_dsn)
            if existing_prefix is not None:
                raise RuntimeError(
                    f"database already has a pgcage installation (role_prefix={existing_prefix!r}) that does not match "
                    f"local state in {agent_dir}; run `pgcage phantom down --uninstall --dsn <admin_dsn>` first"
                )
            if serve:
                _precheck_port_bindable(host, int(port))

            topology = expected_topology
            with psycopg.connect(admin_dsn, autocommit=True, connect_timeout=5) as conn:
                discovered = _discover_candidate_tables(conn, tables, role_prefix=role_prefix, topology=topology)

            spec = _build_quickstart_spec(role_prefix=role_prefix, topology=topology, tables=discovered)
            spec_toml = _render_quickstart_spec_toml(role_prefix=role_prefix, topology=topology, tables=discovered)

            with psycopg.connect(admin_dsn, autocommit=True, connect_timeout=5) as conn:
                pcat = introspect_phantom_tables(conn, spec)
            comp = compile_spec(spec, phantom_catalog=pcat)

            # Validate empty directories & non-overlap BEFORE installing into DB!
            instance_id = secrets.token_hex(6)
            h_dir = (
                _norm_no_follow(human_state_dir)
                if human_state_dir is not None
                else (_default_human_state_root() / f"qs-{instance_id}")
            )
            _validate_non_overlap(agent_dir, h_dir)
            _ensure_private_dir(agent_dir, require_empty=True)
            rollback_agent_dir = agent_dir
            # Write .gitignore FIRST so accidental `git add .` can never stage agent credentials!
            _write_tracked(agent_dir / ".gitignore", "*\n")
            _ensure_private_dir(h_dir, require_empty=True)
            rollback_human_dir = h_dir
            created_fresh = True
            lock_fd = _acquire_instance_lock(h_dir)
            created_files.append(h_dir / "quickstart.lock")

            # Show exact target-database S4 revocations BEFORE applying when --harden-s4 is requested on a real DB!
            if topology == "self_hosted" and comp.phantom_s4_sql and not _demo_mode:
                print(
                    "[pgcage] Applying explicit --harden-s4 target-database PUBLIC revocations:\n"
                    + comp.phantom_s4_sql.strip(),
                    file=sys.stderr,
                )

            pw = LoginPasswords.generate(phantom_login_keys=("quickstart",))
            install_v5(admin_dsn, comp, pw)
            # Mark installed ONLY after install_v5 commits so a losing concurrent up can never drop another process's cage!
            db_installed_fresh = True
            installed_spec = spec

            if topology == "self_hosted" and comp.phantom_s4_sql:
                with psycopg.connect(admin_dsn, autocommit=True, connect_timeout=5) as conn:
                    conn.execute(comp.phantom_s4_sql)

            roles = comp.roles
            ph_dsn = _make_role_dsn(admin_dsn, roles.phantom_login_role("quickstart"), pw.phantom["quickstart"])
            exec_dsn = _make_role_dsn(admin_dsn, roles.exec, pw.exec)
            appr_dsn = _make_role_dsn(admin_dsn, roles.approver, pw.approver)
            wrk_dsn = _make_role_dsn(admin_dsn, roles.worker, pw.worker)
            aud_dsn = _make_role_dsn(admin_dsn, roles.auditor, pw.auditor)
            ai_dsn = _make_role_dsn(admin_dsn, roles.agent_issuer, pw.agent_issuer)
            api_dsn = _make_role_dsn(admin_dsn, roles.approver_issuer, pw.approver_issuer)

            lock = capture_manifest_v7(aud_dsn, spec)
            agent_tok = _mint_agent_token(ai_dsn)
            appr_tok = _mint_approver_token(api_dsn)

            # Split-lane secret writes (Admin DSN is NEVER written to disk!)
            agent_conn_file = agent_dir / "agent-conn.json"
            agent_token_file = agent_dir / "agent.token"
            spec_path = agent_dir / "phantom.toml"
            _write_tracked(
                agent_conn_file, json.dumps({"phantom_dsn": ph_dsn, "exec_dsn": exec_dsn}, indent=2) + "\n"
            )
            _write_tracked(agent_token_file, agent_tok + "\n")
            _write_tracked(spec_path, spec_toml)

            human_conn_file = h_dir / "human-conn.json"
            approver_token_file = h_dir / "approver.token"
            lock_file = h_dir / "lock.json"
            _write_tracked(
                human_conn_file,
                json.dumps({
                    "pgcage_quickstart_human_marker": True,
                    "instance_id": instance_id,
                    "approver_dsn": appr_dsn,
                    "worker_dsn": wrk_dsn,
                    "auditor_dsn": aud_dsn,
                    "agent_issuer_dsn": ai_dsn,
                    "approver_issuer_dsn": api_dsn,
                }, indent=2) + "\n",
            )
            _write_tracked(approver_token_file, appr_tok + "\n")
            _write_tracked(lock_file, json.dumps(lock, indent=2) + "\n")

            resolved_mcp = None
            mcp_sha = None
            if write_claude_mcp:
                resolved_mcp = _norm_no_follow(mcp_path) if mcp_path is not None else (agent_dir.parent / ".mcp.json")
                _entry, mcp_sha = merge_mcp_json(
                    resolved_mcp,
                    conn_file=agent_conn_file,
                    token_file=agent_token_file,
                )
                rollback_mcp = (resolved_mcp, mcp_sha)

            table_names = [f"{t['schema']}.{t['table']}" for t in discovered]
            db_ident = dict((lock.get("environment") or {}).get("identity") or {})
            meta = {
                "pgcage_quickstart_marker": True,
                "mode": "single_operator_quickstart",
                "instance_id": instance_id,
                "role_prefix": role_prefix,
                "topology": topology,
                "demo": _demo_mode,
                "tables": table_names,
                "db_identity": db_ident,
                "human_state_dir": str(h_dir),
                "mcp_path": str(resolved_mcp) if resolved_mcp is not None else None,
                "mcp_entry_sha256": mcp_sha,
            }
            _write_tracked(agent_dir / "quickstart.json", json.dumps(meta, indent=2) + "\n")

        handle = QuickstartHandle(
            instance_id=instance_id,
            role_prefix=role_prefix,
            topology=topology,
            agent_dir=agent_dir,
            human_dir=h_dir,
            agent_conn_file=agent_conn_file,
            agent_token_file=agent_token_file,
            human_conn_file=human_conn_file,
            approver_token_file=approver_token_file,
            spec_path=spec_path,
            mcp_path=resolved_mcp,
            mcp_entry_sha256=mcp_sha,
            tables=table_names,
            reused_existing=(reused is not None),
            demo_mode=_demo_mode,
            _ephemeral_cm=None,
        )

        if not serve:
            if lock_fd is not None:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                finally:
                    os.close(lock_fd)
                lock_fd = None
            handle._ephemeral_cm = _ephemeral_cm
            return handle

        handle._lock_fd = lock_fd
        lock_fd = None  # Ownership transferred to handle!

        stop_ev = threading.Event()
        handle._stop_ev = stop_ev
        worker = PhantomWorker(wrk_dsn)

        def _worker_loop() -> None:
            while not stop_ev.is_set():
                try:
                    res = worker.run_once(lease_seconds=60)
                    if res is not None:
                        continue
                except Exception:
                    pass
                stop_ev.wait(timeout=0.3)

        def _rotator_loop() -> None:
            while not stop_ev.wait(timeout=max(5.0, float(rotate_interval_s))):
                if stop_ev.is_set():
                    return
                try:
                    fresh_agent = _mint_agent_token(ai_dsn)
                    if stop_ev.is_set():
                        return
                    _write_private_file_atomic(agent_token_file, fresh_agent + "\n")
                    fresh_appr = _mint_approver_token(api_dsn)
                    if stop_ev.is_set():
                        return
                    _write_private_file_atomic(approver_token_file, fresh_appr + "\n")
                except Exception:
                    pass

        svc = PhantomUiService(
            approver_dsn=appr_dsn,
            approver_token_loader=lambda: _read_private_text(approver_token_file).strip(),
            worker_dsn=None,  # Sole background worker applies approved actions cleanly!
            exec_dsn=exec_dsn,
            agent_token_loader=lambda: _read_private_text(agent_token_file).strip(),
            one_click_undo=True,
        )
        ui_srv = create_phantom_ui_server(svc, host=host, port=int(port))
        bound_host, bound_port = ui_srv.server_address[:2]
        url_host = f"[{bound_host}]" if ":" in str(bound_host) else str(bound_host)
        handle.ui_url = f"http://{url_host}:{bound_port}/?pair={svc.pair_secret}"
        handle.pair_secret = svc.pair_secret
        handle._ui_server = ui_srv

        wt = threading.Thread(target=_worker_loop, name="pgcage-qs-worker", daemon=True)
        rt = threading.Thread(target=_rotator_loop, name="pgcage-qs-rotator", daemon=True)
        wt.start()
        rt.start()
        handle._worker_thread = wt
        handle._rotator_thread = rt
        handle._ephemeral_cm = _ephemeral_cm
        return handle
    except BaseException:
        # Clean rollback of handle, advisory lock, freshly installed DB cage, MCP entry, & newly created files!
        if handle is not None:
            try:
                handle.stop()
            except Exception:
                pass
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(lock_fd)
            except OSError:
                pass
            lock_fd = None
        if created_fresh:
            if rollback_mcp is not None:
                try:
                    remove_mcp_json_entry(rollback_mcp[0], expected_sha256=rollback_mcp[1])
                except Exception:
                    pass
            db_rollback_ok = True
            if db_installed_fresh and installed_spec is not None and not _demo_mode:
                try:
                    uninstall_v5(admin_dsn, installed_spec, drop_roles=True)
                except Exception:
                    db_rollback_ok = False
            if db_rollback_ok:
                for fp in reversed(created_files):
                    try:
                        fst = os.lstat(fp)
                        if stat.S_ISREG(fst.st_mode) or stat.S_ISLNK(fst.st_mode):
                            os.unlink(fp)
                    except OSError:
                        pass
                for d in (rollback_human_dir, rollback_agent_dir):
                    if d is not None:
                        try:
                            os.rmdir(d)
                        except OSError:
                            pass
        raise


def quickstart_demo(
    *,
    state_dir: str | Path = ".pgcage",
    human_state_dir: str | Path | None = None,
    write_claude_mcp: bool = False,
    mcp_path: str | Path | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    serve: bool = True,
    pg_bin: str | Path | None = None,
) -> QuickstartHandle:
    """Spin up an ephemeral local PostgreSQL with realistic sample tables + masked email PII and launch Quickstart."""
    cm = logical_verify_cluster(pg_bin)
    pg = cm.__enter__()
    try:
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE pgcage_demo")
        demo_dsn = pg.dsn(dbname="pgcage_demo")
        with psycopg.connect(demo_dsn, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("""
                CREATE TABLE app.customers (
                    id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                    name text NOT NULL,
                    email text NOT NULL,
                    plan text NOT NULL,
                    credit_cents bigint NOT NULL DEFAULT 0
                )
            """)
            c.execute("""
                CREATE TABLE app.orders (
                    id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                    customer_id bigint NOT NULL REFERENCES app.customers(id),
                    status text NOT NULL,
                    total_cents bigint NOT NULL
                )
            """)
            c.execute("ALTER TABLE app.customers OWNER TO app_owner")
            c.execute("ALTER TABLE app.orders OWNER TO app_owner")
            c.execute("""
                INSERT INTO app.customers (id, name, email, plan, credit_cents) VALUES
                  (1, 'Ada Lovelace', 'ada@analytical.io', 'enterprise', 50000),
                  (2, 'Grace Hopper', 'grace@navy.mil', 'pro', 15000),
                  (3, 'Alan Turing', 'alan@bletchley.uk', 'starter', 2500)
            """)
            c.execute("SELECT pg_catalog.setval(pg_catalog.pg_get_serial_sequence('app.customers', 'id'), 10)")
            c.execute("""
                INSERT INTO app.orders (id, customer_id, status, total_cents) VALUES
                  (101, 1, 'paid', 120000),
                  (102, 2, 'refund_requested', 4900),
                  (103, 3, 'pending', 1900)
            """)
            c.execute("SELECT pg_catalog.setval(pg_catalog.pg_get_serial_sequence('app.orders', 'id'), 200)")
        handle = quickstart_up(
            admin_dsn=demo_dsn,
            state_dir=state_dir,
            human_state_dir=human_state_dir,
            tables=["app.customers", "app.orders"],
            role_prefix="phdemo",
            harden_s4=True,
            write_claude_mcp=write_claude_mcp,
            mcp_path=mcp_path,
            host=host,
            port=port,
            serve=serve,
            _ephemeral_cm=cm,
            _demo_mode=True,
        )
        if serve:
            try:
                from .phantom_mcp import PhantomMcpServer

                ph_dsn, ex_dsn = load_connection_file(handle.agent_conn_file)
                mcp = PhantomMcpServer(phantom_dsn=ph_dsn, exec_dsn=ex_dsn, token_file=handle.agent_token_file)
                try:
                    rd = mcp._dispatch(
                        "tools/call",
                        {
                            "name": "phantom_draft",
                            "arguments": {
                                "statements": [
                                    "UPDATE app.orders SET status = 'refunded' WHERE id = 102",
                                    "UPDATE app.customers SET credit_cents = credit_cents + 4900 WHERE id = 2",
                                ],
                            },
                        },
                    )
                    if not rd.get("isError"):
                        draft_ref = json.loads(rd["content"][0]["text"])["draft_ref"]
                        mcp._dispatch(
                            "tools/call",
                            {
                                "name": "phantom_propose",
                                "arguments": {
                                    "draft_ref": draft_ref,
                                    "summary": "Refund Grace Hopper's $49.00 order (#102) and add $49.00 store credit",
                                },
                            },
                        )
                finally:
                    mcp.close()
            except Exception:
                pass
        return handle
    except BaseException:
        cm.__exit__(None, None, None)
        raise


def _remove_owned_files_only(directory: Path, allowed_names: frozenset[str]) -> bool:
    """Remove ONLY explicitly allowlisted filenames inside `directory` and rmdir ONLY if empty (never rmtree!)."""
    try:
        st = os.lstat(directory)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        return False
    removed_any = False
    for name in allowed_names:
        fp = directory / name
        try:
            fst = os.lstat(fp)
        except FileNotFoundError:
            continue
        if stat.S_ISREG(fst.st_mode) or stat.S_ISLNK(fst.st_mode):
            os.unlink(fp)
            removed_any = True
    try:
        os.rmdir(directory)
        return True
    except OSError:
        return removed_any


def quickstart_down(
    *,
    state_dir: str | Path = ".pgcage",
    uninstall: bool = False,
    admin_dsn: str | None = None,
) -> dict[str, Any]:
    """Safely tear down Quickstart state (verifying ownership markers & DB identity; NEVER blind shutil.rmtree!)."""
    agent_dir = _norm_no_follow(state_dir)
    _refuse_symlink_target(agent_dir, label="state_dir")
    if not agent_dir.exists():
        if uninstall:
            raise ValueError(
                f"cannot uninstall: Quickstart state directory {agent_dir} does not exist "
                "(pass --state-dir pointing to the Quickstart state, or use `pgcage uninstall --spec <toml>`)"
            )
        return {
            "ok": True,
            "mcp_status": "skipped",
            "uninstalled": False,
            "grants_revoked": False,
            "human_state_removed": False,
            "agent_state_removed": False,
        }
    st_a = os.lstat(agent_dir)
    if not stat.S_ISDIR(st_a.st_mode) or st_a.st_uid != os.geteuid():
        raise ValueError(f"refusing teardown on non-directory or foreign-owned state_dir: {agent_dir}")

    meta_path = agent_dir / "quickstart.json"
    if not meta_path.exists():
        raise ValueError(
            f"refusing to delete {agent_dir}: missing Quickstart ownership marker (quickstart.json)"
        )
    meta = strict_json_loads(_read_private_text(meta_path, require_strict_mode=True))
    if not isinstance(meta, dict) or meta.get("pgcage_quickstart_marker") is not True:
        raise ValueError(f"refusing to delete {agent_dir}: invalid Quickstart ownership marker")

    instance_id = meta.get("instance_id")
    if not isinstance(instance_id, str) or not instance_id:
        raise ValueError(f"refusing to delete {agent_dir}: missing instance_id in quickstart.json")

    # Validate human_state_dir strictly via its OWN human-lane ownership marker & matching instance_id!
    validated_human_dir: Path | None = None
    human_conn_data: dict[str, Any] | None = None
    lock_identity: dict[str, Any] | None = None
    h_dir_str = meta.get("human_state_dir")
    if isinstance(h_dir_str, str) and h_dir_str:
        cand_h = _norm_no_follow(h_dir_str)
        try:
            _refuse_symlink_target(cand_h, label="human_state_dir")
            _validate_non_overlap(agent_dir, cand_h)
            if cand_h.exists():
                st_h = os.lstat(cand_h)
                if stat.S_ISDIR(st_h.st_mode) and st_h.st_uid == os.geteuid():
                    hc_path = cand_h / "human-conn.json"
                    if hc_path.exists():
                        hc_obj = strict_json_loads(_read_private_text(hc_path, require_strict_mode=True))
                        if (
                            isinstance(hc_obj, dict)
                            and hc_obj.get("pgcage_quickstart_human_marker") is True
                            and hc_obj.get("instance_id") == instance_id
                        ):
                            validated_human_dir = cand_h
                            human_conn_data = hc_obj
                            lock_p = cand_h / "lock.json"
                            if lock_p.exists():
                                lk_obj = strict_json_loads(
                                    _read_private_text(lock_p, require_strict_mode=True, max_bytes=4 * 1024 * 1024)
                                )
                                if isinstance(lk_obj, dict):
                                    env_id = (lk_obj.get("environment") or {}).get("identity")
                                    if isinstance(env_id, dict):
                                        lock_identity = env_id
        except Exception:
            validated_human_dir = None

    # Acquire instance lock before tearing down so we never delete state out from under a running Quickstart server!
    down_lock_fd: int | None = None
    if validated_human_dir is not None:
        down_lock_fd = _acquire_instance_lock(validated_human_dir)

    try:
        # Validate --uninstall inputs & bind target admin_dsn to recorded DB installation identity BEFORE any mutation!
        uninstall_spec: CageSpec | None = None
        stale_already_absent = False
        if uninstall:
            if not admin_dsn:
                raise ValueError("--uninstall requires --dsn <admin_dsn> (Quickstart never persists admin credentials)")
            adm_params = conninfo_to_dict(admin_dsn)
            for k_multi in ("host", "hostaddr", "port"):
                v_m = adm_params.get(k_multi)
                if isinstance(v_m, str) and "," in v_m:
                    raise ValueError(
                        f"refusing --uninstall on multi-host admin DSN ({k_multi} contains ','); pass a single-target DSN"
                    )
            spec_path = agent_dir / "phantom.toml"
            if not spec_path.exists():
                raise ValueError(f"cannot uninstall: missing {spec_path}")
            uninstall_spec = parse_spec_dict(tomllib.loads(_read_private_text(spec_path, require_strict_mode=True)))
            recorded_id = lock_identity or (meta.get("db_identity") if isinstance(meta.get("db_identity"), dict) else None)
            live_id = _read_live_db_identity(admin_dsn)
            if live_id is None:
                if meta.get("torn_down") is True:
                    # DB cage was already dropped externally after soft down — clean up stale retained metadata!
                    stale_already_absent = True
                else:
                    raise ValueError("cannot uninstall: target database has no pgcage installation")
            else:
                if not recorded_id or not recorded_id.get("installation_id"):
                    raise ValueError(
                        "refusing --uninstall: Quickstart state is missing recorded installation_id binding"
                    )
                if (
                    str(live_id.get("installation_id")) != str(recorded_id.get("installation_id"))
                    or int(live_id.get("cluster_system_id", -1)) != int(recorded_id.get("cluster_system_id", -2))
                    or int(live_id.get("database_oid", -1)) != int(recorded_id.get("database_oid", -2))
                ):
                    raise ValueError(
                        "refusing --uninstall: --dsn points to a different PostgreSQL installation "
                        f"(live installation_id={live_id.get('installation_id')!r}, "
                        f"recorded={recorded_id.get('installation_id')!r})"
                    )

        # Best-effort revoke still-live grants when human lane is valid (even without --uninstall!)
        grants_revoked = False
        if not uninstall and validated_human_dir is not None and human_conn_data is not None:
            try:
                ai_dsn = human_conn_data.get("agent_issuer_dsn")
                api_dsn = human_conn_data.get("approver_issuer_dsn")
                if isinstance(ai_dsn, str) and (agent_dir / "agent.token").exists():
                    atok = _read_private_text(agent_dir / "agent.token", require_strict_mode=True).strip()
                    if atok:
                        with psycopg.connect(ai_dsn, autocommit=True, connect_timeout=3) as c:
                            c.execute("SELECT pgcage_api.revoke_agent_grant_v1(%s)", (token_sha256(atok),))
                        grants_revoked = True
                if isinstance(api_dsn, str) and (validated_human_dir / "approver.token").exists():
                    ptok = _read_private_text(validated_human_dir / "approver.token", require_strict_mode=True).strip()
                    if ptok:
                        with psycopg.connect(api_dsn, autocommit=True, connect_timeout=3) as c:
                            c.execute("SELECT pgcage_api.revoke_approver_grant_v1(%s)", (token_sha256(ptok),))
                        grants_revoked = True
            except Exception:
                pass

        uninstalled = False
        if uninstall and not stale_already_absent and uninstall_spec is not None and admin_dsn:
            # Run identity verification, cloud-mode phantom large-object unlink, AND render_v5_uninstall_sql(..., drop_roles=True)
            # inside ONE single READ COMMITTED transaction so any guard refusal (e.g. UNINSTALL_SPEC_STALE, active actions)
            # rolls back every lo_unlink atomically!
            reg_u = V5RoleRegistry.from_spec(uninstall_spec)
            agent_lo_roles = list(dict.fromkeys([*reg_u.phantom_login_roles, reg_u.exec]))
            with psycopg.connect(admin_dsn, autocommit=True, connect_timeout=5) as c_uninst:
                c_uninst.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', false)")
                c_uninst.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
                try:
                    c_uninst.execute("SELECT pg_catalog.set_config('lock_timeout', '5s', true)")
                    is_su = bool(
                        c_uninst.execute(
                            "SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = current_user"
                        ).fetchone()[0]
                    )
                    im = _with_transient_role(
                        c_uninst,
                        is_su=is_su,
                        target_role=reg_u.owner,
                        fn=lambda: c_uninst.execute(
                            "SELECT installation_id::pg_catalog.text FROM ONLY pgcage.install_meta LIMIT 1"
                        ).fetchone(),
                    )
                    sys_id = int(
                        c_uninst.execute("SELECT system_identifier FROM pg_catalog.pg_control_system()").fetchone()[0]
                    )
                    db_oid = int(
                        c_uninst.execute(
                            "SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database()"
                        ).fetchone()[0]
                    )
                    if (
                        not im
                        or not recorded_id
                        or str(im[0]) != str(recorded_id.get("installation_id"))
                        or sys_id != int(recorded_id.get("cluster_system_id", -2))
                        or db_oid != int(recorded_id.get("database_oid", -2))
                    ):
                        raise ValueError("refusing uninstall: live installation identity mismatch")
                    for ph_role in agent_lo_roles:
                        lo_rows = c_uninst.execute(
                            "SELECT l.oid FROM pg_catalog.pg_largeobject_metadata l "
                            "JOIN pg_catalog.pg_roles r ON r.oid = l.lomowner WHERE r.rolname = %s",
                            (ph_role,),
                        ).fetchall()
                        if not lo_rows:
                            continue

                        def _unlink_rows(rows: list[tuple[Any, ...]] = lo_rows) -> None:
                            for (lo_oid,) in rows:
                                c_uninst.execute("SELECT pg_catalog.lo_unlink(%s)", (int(lo_oid),))

                        _with_transient_role(c_uninst, is_su=is_su, target_role=ph_role, fn=_unlink_rows)
                    c_uninst.execute(render_v5_uninstall_sql(uninstall_spec, drop_roles=True))
                    c_uninst.execute("COMMIT")
                except BaseException:
                    try:
                        c_uninst.execute("ROLLBACK")
                    except Exception:
                        pass
                    raise
            uninstalled = True

        mcp_status = "skipped"
        raw_mcp = meta.get("mcp_path")
        if isinstance(raw_mcp, str) and raw_mcp:
            _removed, mcp_status = remove_mcp_json_entry(
                _norm_no_follow(raw_mcp),
                expected_sha256=meta.get("mcp_entry_sha256"),
            )

        # Remove non-lock human files and agent state FIRST while holding quickstart.lock so a reusing `up`
        # cannot lock a fresh inode and see stale agent/human state; remove quickstart.lock & rmdir LAST!
        human_removed = False
        if validated_human_dir is not None:
            human_removed = _remove_owned_files_only(validated_human_dir, _HUMAN_NON_LOCK_FILES)

        retain_uninstall_meta = (
            not uninstall
            and not bool(meta.get("demo"))
            and isinstance(lock_identity or meta.get("db_identity"), dict)
            and (agent_dir / "phantom.toml").exists()
        )
        if retain_uninstall_meta:
            # Remove all secret/credential files, retaining ONLY non-secret uninstall metadata so `down --uninstall` works!
            _remove_owned_files_only(agent_dir, _AGENT_SECRET_FILES)
            scrubbed_meta = {
                "pgcage_quickstart_marker": True,
                "torn_down": True,
                "instance_id": instance_id,
                "role_prefix": meta.get("role_prefix"),
                "topology": meta.get("topology"),
                "tables": meta.get("tables"),
                "db_identity": lock_identity or meta.get("db_identity"),
            }
            _write_private_file_atomic(meta_path, json.dumps(scrubbed_meta, indent=2) + "\n")
            agent_removed = False
        else:
            agent_removed = _remove_owned_files_only(agent_dir, _AGENT_OWNED_FILES)

        if validated_human_dir is not None:
            if _remove_owned_files_only(validated_human_dir, frozenset({"quickstart.lock"})):
                human_removed = True
    finally:
        # Hold advisory lock across ALL state-file deletions before unlocking & closing!
        if down_lock_fd is not None:
            try:
                fcntl.flock(down_lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(down_lock_fd)
            except OSError:
                pass

    return {
        "ok": True,
        "mcp_status": mcp_status,
        "uninstalled": uninstalled,
        "grants_revoked": grants_revoked,
        "human_state_removed": human_removed,
        "agent_state_removed": agent_removed,
        "uninstall_metadata_retained": retain_uninstall_meta,
    }


def serve_quickstart_forever(handle: QuickstartHandle) -> int:
    """Serve Quickstart UI + worker until SIGINT/SIGTERM with non-blocking signal handling & honest custody banner."""
    assert handle._ui_server is not None
    if handle.demo_mode:
        mode_note = "Single-Operator Quickstart (ephemeral local PG + S4 hardening)"
    elif handle.topology == "self_hosted":
        mode_note = "Single-Operator Quickstart (self-hosted S4 hardening on your database)"
    else:
        mode_note = "Single-Operator Quickstart (cloud posture; target-database S4 not applied)"

    print(f"\nUNCOMMITTABLE Quickstart LIVE — {mode_note}")
    print(
        "  Custody note         : Agent (.pgcage) and Human (~/.local/state/pgcage) lanes are split on disk, "
        "but share your local OS user; graduate to separate OS users/pods (--phantom-dsn/--approver-dsn) for production."
    )
    print(f"  1. Approve & Undo UI : {handle.ui_url}")
    if handle.mcp_path is not None:
        print(
            f"  2. Claude MCP wired  : {handle.mcp_path}  "
            f"(try: 'Update a row in {handle.tables[0] if handle.tables else 'your table'} and show me the diff')"
        )
    else:
        print(
            f"  2. Try raw SQL REPL  : pgcage phantom repl --connection-file {handle.agent_conn_file} "
            f"--token-file {handle.agent_token_file}"
        )
    print(f"  3. Clean teardown    : pgcage phantom down --state-dir {handle.agent_dir}\n")
    sys.stdout.flush()

    stop_dispatched = threading.Event()

    def _on_sig(_signum: int, _frame: object) -> None:
        # NEVER call blocking ui_server.shutdown() synchronously on the serve_forever() thread!
        if stop_dispatched.is_set():
            return
        stop_dispatched.set()
        srv = handle._ui_server
        if srv is not None:
            threading.Thread(target=srv.shutdown, name="pgcage-qs-sigstop", daemon=True).start()

    prev_int = signal.signal(signal.SIGINT, _on_sig)
    prev_term = signal.signal(signal.SIGTERM, _on_sig)
    try:
        handle._ui_server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
        handle.stop()
        if handle.demo_mode:
            try:
                quickstart_down(state_dir=handle.agent_dir)
            except Exception:
                pass
    return 0

"""Disposable local PostgreSQL cluster for `pgcage demo`, `pgcage playground`, `pgcage doctor` and tests.

Isolation & trust contract (S10 / DD-10):
- Binaries come ONLY from ownership- and permission-verified locations:
  1. Explicit `PGCAGE_PG_BIN` (or `--pg-bin`): authoritative override. Every component from `/`
     through the resolved `realpath` of the directory AND of `postgres`, `initdb`, `pg_ctl`
     must be owned by `uid in {0, os.getuid()}` and not group/world-writable. A root-owned
     sticky directory (such as `/tmp`) is allowed as an ancestor ONLY for explicit overrides,
     and ONLY when the child subtree and binaries are owned by `{0, os.getuid()}`.
  2. Automatic discovery (when `PGCAGE_PG_BIN` is unset): strictly excludes `/tmp`, `/var/tmp`,
     and `tempfile.gettempdir()` (both nominal and resolved paths). Searches multi-OS trusted
     system prefixes (Debian/Ubuntu, RHEL/PGDG, Homebrew arm64/Intel, Postgres.app), validated
     `pg_config --bindir`, and `PATH`.
  3. Every candidate is version-checked (`postgres --version >= 16`) BEFORE selection so stale
     PG 14/15 installs fall through automatically.
- No TCP listener (`listen_addresses = ''`); private 0700 Unix socket; SCRAM-SHA-256 auth;
  per-cluster random superuser password; `log_parameter_max_length = 0`.
- `stop()` tracks the entire descendant PID tree BEFORE `pg_ctl stop`, waits for exit, kills
  survivors, and cleans up the data directory only after every process is confirmed gone.
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import weakref
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator

import psycopg
from psycopg.conninfo import make_conninfo

MIN_SERVER_VERSION_NUM = 160000
MIN_MAJOR_VERSION = 16
SOCKET_PORT = 5432  # only names the socket file; there is no TCP listener

SYSTEM_BIN_DIRS: tuple[Path, ...] = (
    *(Path(f"/usr/lib/postgresql/{v}/bin") for v in (18, 17, 16)),
    *(Path(f"/usr/pgsql-{v}/bin") for v in (18, 17, 16)),
    *(Path(f"/opt/homebrew/opt/postgresql@{v}/bin") for v in (18, 17, 16)),
    *(Path(f"/usr/local/opt/postgresql@{v}/bin") for v in (18, 17, 16)),
    *(Path(f"/Applications/Postgres.app/Contents/Versions/{v}/bin") for v in (18, 17, 16, "latest")),
)

_LIVE_CLUSTERS: "weakref.WeakSet[EphemeralPostgres]" = weakref.WeakSet()


@dataclass(frozen=True)
class CandidateCheck:
    source: str
    path: str
    accepted: bool
    reason: str
    version: str | None = None


@dataclass(frozen=True)
class DiscoveryResult:
    bin_dir: Path | None
    version: str | None
    source: str | None
    env: dict[str, str] = field(repr=False)
    trace: tuple[CandidateCheck, ...]


def _allowed_uids() -> set[int]:
    if hasattr(os, "getuid"):
        return {0, os.getuid()}
    return {0}


def _temp_roots() -> tuple[Path, ...]:
    roots: list[Path] = []
    for raw in ("/tmp", "/var/tmp", tempfile.gettempdir()):
        try:
            p = Path(raw)
            roots.append(p)
            roots.append(Path(os.path.realpath(p)))
        except OSError:
            pass
    # deduplicate preserving order
    seen: set[Path] = set()
    out: list[Path] = []
    for r in roots:
        if r not in seen:
            seen.add(r)
            out.append(r)
    return tuple(out)


def _is_under_temp(path: Path) -> bool:
    for candidate in (path, Path(os.path.realpath(path))):
        for root in _temp_roots():
            if candidate == root or root in candidate.parents:
                return True
    return False


def _has_binaries(d: Path) -> bool:
    return all((d / name).is_file() and os.access(d / name, os.X_OK) for name in ("postgres", "initdb", "pg_ctl"))


def _world_writable(path: Path) -> bool:
    st = os.stat(path)
    return bool(st.st_mode & stat.S_IWOTH)


def _check_single_chain(target: Path, *, allow_sticky_ancestor: bool) -> str | None:
    uids = _allowed_uids()
    chain = [target, *target.parents]
    for idx, comp in enumerate(chain):
        try:
            st = os.lstat(comp)
        except OSError as exc:
            return f"cannot stat {comp}: {exc}"
        is_root_sticky_ancestor = (idx > 0 and st.st_uid == 0 and bool(st.st_mode & stat.S_ISVTX))
        if st.st_uid not in uids:
            return f"untrusted owner uid={st.st_uid} on {comp} (expected {sorted(uids)})"
        if not stat.S_ISLNK(st.st_mode):
            if st.st_mode & stat.S_IWOTH:
                if not (allow_sticky_ancestor and is_root_sticky_ancestor):
                    return f"world-writable component {comp}"
            if st.st_mode & stat.S_IWGRP:
                if not (allow_sticky_ancestor and is_root_sticky_ancestor):
                    return f"group-writable component {comp}"
    return None


def _check_chain_trust(path: Path, *, allow_sticky_ancestor: bool, _depth: int = 0) -> str | None:
    """Return None if `path`, every parent & leaf symlink hop + its ancestors, AND the final
    canonical realpath pass ownership + write-bit trust checks (DD-10 / Sol L2-R1 & L3-R1 P1)."""
    if _depth > 40:
        return f"symlink depth exceeded on {path}"
    cur = Path(os.path.abspath(path))
    seen: set[Path] = set()
    for _ in range(40):
        if cur in seen:
            return f"symlink loop on {cur}"
        seen.add(cur)
        reason = _check_single_chain(cur, allow_sticky_ancestor=allow_sticky_ancestor)
        if reason is not None:
            return reason
        # Check every parent component for intermediate directory symlinks and validate their targets.
        for parent in cur.parents:
            try:
                if parent.is_symlink():
                    ptarget = Path(os.readlink(parent))
                    resolved_parent = Path(os.path.normpath(str((parent.parent / ptarget) if not ptarget.is_absolute() else ptarget)))
                    preason = _check_chain_trust(resolved_parent, allow_sticky_ancestor=allow_sticky_ancestor, _depth=_depth + 1)
                    if preason is not None:
                        return preason
            except OSError as exc:
                return f"cannot inspect parent symlink {parent}: {exc}"
        try:
            if not cur.is_symlink():
                break
            link_target = Path(os.readlink(cur))
            cur = (cur.parent / link_target) if not link_target.is_absolute() else link_target
            cur = Path(os.path.normpath(str(cur)))
        except OSError as exc:
            return f"cannot inspect symlink {cur}: {exc}"
    real = Path(os.path.realpath(path))
    return _check_single_chain(real, allow_sticky_ancestor=allow_sticky_ancestor)


def _check_tree_trust(
    root_dir: Path,
    *,
    allow_sticky_ancestor: bool,
    label: str,
    _visited: set[tuple[int, int]] | None = None,
) -> None:
    visited = set() if _visited is None else _visited
    sreason = _check_chain_trust(root_dir, allow_sticky_ancestor=allow_sticky_ancestor)
    if sreason is not None:
        raise RuntimeError(f"refusing untrusted PostgreSQL {label} {root_dir}: {sreason}")
    try:
        st_root = os.stat(root_dir)
        key = (st_root.st_dev, st_root.st_ino)
        if key in visited:
            return
        visited.add(key)

        def _on_walk_error(exc: OSError) -> None:
            raise exc

        for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False, onerror=_on_walk_error):
            dp = Path(dirpath)
            if dp != root_dir:
                dreason = _check_chain_trust(dp, allow_sticky_ancestor=allow_sticky_ancestor)
                if dreason is not None:
                    raise RuntimeError(f"refusing untrusted PostgreSQL {label} {dp}: {dreason}")
            for name in (*dirnames, *filenames):
                entry = dp / name
                ereason = _check_chain_trust(entry, allow_sticky_ancestor=allow_sticky_ancestor)
                if ereason is not None:
                    raise RuntimeError(f"refusing untrusted PostgreSQL {label} {entry}: {ereason}")
                if entry.is_symlink() and entry.is_dir():
                    _check_tree_trust(
                        Path(os.path.realpath(entry)),
                        allow_sticky_ancestor=allow_sticky_ancestor,
                        label=label,
                        _visited=visited,
                    )
    except OSError as exc:
        raise RuntimeError(f"cannot inspect PostgreSQL {label} {root_dir}: {exc}") from exc


def _refuse_untrusted(d: Path, *, allow_sticky_ancestor: bool = True) -> None:
    reason = _check_chain_trust(d, allow_sticky_ancestor=allow_sticky_ancestor)
    if reason is not None:
        raise RuntimeError(f"refusing untrusted PostgreSQL binary directory {d}: {reason}")
    # Check BOTH nominal (d.parent) AND canonical prefixes (v0.5 residual fold for Sol L3-R1b).
    prefixes: set[Path] = {d.parent, Path(os.path.realpath(d)).parent}
    for name in ("postgres", "initdb", "pg_ctl"):
        bin_path = d / name
        breason = _check_chain_trust(bin_path, allow_sticky_ancestor=allow_sticky_ancestor)
        if breason is not None:
            raise RuntimeError(f"refusing untrusted PostgreSQL binary {bin_path}: {breason}")
        prefixes.add(Path(os.path.realpath(bin_path)).parent.parent)
    # Validate sibling lib/postgresql and share/postgresql runtime trees recursively (incl. nested symlinks).
    for prefix in sorted(prefixes):
        for sub in (prefix / "lib" / "postgresql", prefix / "share" / "postgresql"):
            if sub.is_dir() or sub.is_symlink():
                _check_tree_trust(sub, allow_sticky_ancestor=allow_sticky_ancestor, label="runtime directory")


def _ancestors_trusted(d: Path, *, allow_sticky_ancestor: bool = True) -> bool:
    return _check_chain_trust(d, allow_sticky_ancestor=allow_sticky_ancestor) is None


def resolve_trusted_helper(path: str, *, allow_sticky_ancestor: bool = False) -> Path | None:
    """The REAL path of a helper (e.g. `pg_config`) that may be executed, or None (R6C1-6 / DD-10)."""
    p = Path(path)
    if not allow_sticky_ancestor and _is_under_temp(p):
        return None
    real = Path(os.path.realpath(p))
    try:
        if not real.is_file() or not os.access(real, os.X_OK):
            return None
        if _check_chain_trust(real, allow_sticky_ancestor=allow_sticky_ancestor) is not None:
            return None
    except OSError:
        return None
    return real


def _trusted_helper(path: str) -> bool:
    return resolve_trusted_helper(path) is not None


def trusted_lib_dir(lib_dir: Path, *, allow_sticky_ancestor: bool = True) -> bool:
    """A library directory may be prepended to LD_LIBRARY_PATH only if it, its ancestors, its
    shared objects, and any nested `postgresql/` plugins pass ownership and write-bit checks."""
    try:
        if _check_chain_trust(lib_dir, allow_sticky_ancestor=allow_sticky_ancestor) is not None:
            return False
        for f in lib_dir.iterdir():
            if ".so" in f.name:
                if _check_chain_trust(f, allow_sticky_ancestor=allow_sticky_ancestor) is not None:
                    return False
        pg_plugins = lib_dir / "postgresql"
        if pg_plugins.is_dir():
            if _check_chain_trust(pg_plugins, allow_sticky_ancestor=allow_sticky_ancestor) is not None:
                return False
            for f in pg_plugins.iterdir():
                if ".so" in f.name:
                    if _check_chain_trust(f, allow_sticky_ancestor=allow_sticky_ancestor) is not None:
                        return False
        return True
    except OSError:
        return False


def _parse_major(version_str: str) -> int:
    m = re.match(r"^(\d+)", version_str.strip())
    return int(m.group(1)) if m else 0


def binary_version(bin_dir: Path, env: dict[str, str]) -> str:
    exe = os.path.realpath(bin_dir / "postgres")
    out = subprocess.run([exe, "--version"], env=env, capture_output=True, text=True,
                         check=True, timeout=10).stdout
    m = re.search(r"\(PostgreSQL\)\s+(\S+)", out)
    if not m:
        raise RuntimeError(f"Unrecognised `postgres --version` output: {out!r}")
    return m.group(1)


def pg_bin_candidates(env: dict[str, str] | None = None, explicit: str | Path | None = None) -> Iterator[tuple[str, Path]]:
    """Trusted discovery order (S10 / DD-10), evaluated lazily."""
    env = os.environ if env is None else env
    if explicit:
        yield ("--pg-bin", Path(explicit))
    elif env.get("PGCAGE_PG_BIN"):
        yield ("PGCAGE_PG_BIN", Path(env["PGCAGE_PG_BIN"]))
    for d in SYSTEM_BIN_DIRS:
        yield ("system", d)
    pg_config = shutil.which("pg_config", path=env.get("PATH"))
    real = resolve_trusted_helper(pg_config, allow_sticky_ancestor=False) if pg_config else None
    if real is not None:
        try:
            res = subprocess.run([str(real), "--bindir"], capture_output=True, text=True, timeout=10, check=True)
            out = res.stdout.strip()
            if out:
                yield ("pg_config", Path(out))
        except (subprocess.SubprocessError, OSError):
            pass
    on_path = shutil.which("postgres", path=env.get("PATH"))
    if on_path:
        yield ("PATH", Path(on_path).parent)


_SAFE_ENV_KEYS = frozenset({"PATH", "HOME", "USER", "LOGNAME", "LANG", "TZ", "TMPDIR", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"})


def _narrow_pg_env(base_env: dict[str, str]) -> dict[str, str]:
    """Keep only minimal non-secret runtime vars for PostgreSQL subprocesses (Sol S11)."""
    return {
        k: v for k, v in base_env.items()
        if k in _SAFE_ENV_KEYS or k.startswith("LC_")
    }


def _prepare_env_for_cand(source: str, cand_real: Path, base_env: dict[str, str],
                          allow_sticky: bool) -> tuple[dict[str, str] | None, str | None]:
    env = _narrow_pg_env(base_env)
    lib_dir = cand_real.parent / "lib"
    if source in ("PGCAGE_PG_BIN", "--pg-bin") and lib_dir.is_dir():
        lib_real = Path(os.path.realpath(lib_dir))
        if not trusted_lib_dir(lib_real, allow_sticky_ancestor=allow_sticky):
            return None, f"untrusted sibling lib directory {lib_real}"
        prev = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = f"{lib_real}:{prev}" if prev else str(lib_real)
    return env, None


def discover_pg_bin(explicit: str | Path | None = None, env: dict[str, str] | None = None) -> DiscoveryResult:
    """Run trusted, version-aware PostgreSQL 16+ discovery and return a full diagnostic trace."""
    base_env = os.environ.copy() if env is None else dict(env)
    trace: list[CandidateCheck] = []
    seen: set[tuple[str, str]] = set()
    for source, cand in pg_bin_candidates(base_env, explicit=explicit):
        is_explicit = source in ("PGCAGE_PG_BIN", "--pg-bin")
        key = (source, str(cand))
        if key in seen:
            continue
        seen.add(key)

        if not is_explicit and _is_under_temp(cand):
            trace.append(CandidateCheck(source, str(cand), False, "excluded: temporary directory in automatic discovery"))
            continue
        if not cand.exists():
            if is_explicit:
                trace.append(CandidateCheck(source, str(cand), False, "directory does not exist"))
                return DiscoveryResult(None, None, None, base_env, tuple(trace))
            continue
        if not _has_binaries(cand):
            trace.append(CandidateCheck(source, str(cand), False, "missing postgres, initdb, or pg_ctl"))
            if is_explicit:
                return DiscoveryResult(None, None, None, base_env, tuple(trace))
            continue
        # Check BOTH nominal path and canonical realpath for ownership/permissions.
        cand_real = Path(os.path.realpath(cand))
        if not is_explicit and _is_under_temp(cand_real):
            trace.append(CandidateCheck(source, str(cand_real), False, "excluded: resolves inside temporary directory"))
            continue
        try:
            _refuse_untrusted(cand, allow_sticky_ancestor=is_explicit)
            _refuse_untrusted(cand_real, allow_sticky_ancestor=is_explicit)
        except RuntimeError as exc:
            trace.append(CandidateCheck(source, str(cand_real), False, str(exc)))
            if is_explicit:
                return DiscoveryResult(None, None, None, base_env, tuple(trace))
            continue
        cand_env, lib_err = _prepare_env_for_cand(source, cand_real, base_env, allow_sticky=is_explicit)
        if lib_err or cand_env is None:
            trace.append(CandidateCheck(source, str(cand_real), False, lib_err or "untrusted lib dir"))
            if is_explicit:
                return DiscoveryResult(None, None, None, base_env, tuple(trace))
            continue
        try:
            ver = binary_version(cand_real, cand_env)
        except Exception as exc:
            trace.append(CandidateCheck(source, str(cand_real), False, f"version probe failed: {exc}"))
            if is_explicit:
                return DiscoveryResult(None, None, None, base_env, tuple(trace))
            continue
        major = _parse_major(ver)
        if major < MIN_MAJOR_VERSION:
            trace.append(CandidateCheck(source, str(cand_real), False,
                                        f"PostgreSQL {ver} is older than required {MIN_MAJOR_VERSION}+", version=ver))
            if is_explicit:
                return DiscoveryResult(None, None, None, base_env, tuple(trace))
            continue
        trace.append(CandidateCheck(source, str(cand_real), True, f"PostgreSQL {ver}", version=ver))
        return DiscoveryResult(cand_real, ver, source, cand_env, tuple(trace))

    return DiscoveryResult(None, None, None, base_env, tuple(trace))


def find_pg_bin(explicit: str | Path | None = None) -> tuple[Path, dict[str, str]]:
    """Locate PostgreSQL 16+ binaries from trusted canonical locations only (S10 / DD-10)."""
    res = discover_pg_bin(explicit=explicit)
    if res.bin_dir is not None:
        return res.bin_dir, res.env
    details = "; ".join(f"{c.source}={c.path}: {c.reason}" for c in res.trace)
    hint = f" (checked: {details})" if details else ""
    raise RuntimeError(
        f"PostgreSQL {MIN_MAJOR_VERSION}+ binaries (initdb, pg_ctl, postgres) not found{hint}. "
        "Install PostgreSQL 16+ via your package manager or set PGCAGE_PG_BIN=/path/to/pg/bin "
        "(run `pgcage doctor` for details)."
    )


def conf_quote(value: str) -> str:
    """Quote a postgresql.conf string value (single quotes doubled, backslashes escaped)."""
    if any(ch in value for ch in "\n\r\x00"):
        raise ValueError("postgresql.conf values cannot contain newlines or NUL")
    return "'" + value.replace("\\", "\\\\").replace("'", "''") + "'"


def postgres_pids(bin_dir: Path, roots: Iterable[Path] | None = None) -> list[int]:
    """PIDs of every live process whose executable is `<bin_dir>/postgres` (Linux /proc scan). With `roots`, only
    those running in a directory under one of them: a postmaster and its backends run in their data directory,
    which a cluster root holds (still matched once the directory is removed: "<path> (deleted)")."""
    target = os.path.realpath(bin_dir / "postgres")
    prefixes = None if roots is None else tuple(os.path.realpath(r) + os.sep for r in roots)
    pids: list[int] = []
    proc = Path("/proc")
    if not proc.is_dir():
        return pids
    for entry in proc.iterdir():
        if entry.name.isdigit():
            try:
                if os.path.realpath(entry / "exe") == target and (
                        prefixes is None or os.readlink(entry / "cwd").startswith(prefixes)):
                    pids.append(int(entry.name))
            except OSError:
                continue
    return sorted(pids)


def _parent_map() -> dict[int, int]:
    out: dict[int, int] = {}
    proc = Path("/proc")
    if not proc.is_dir():
        return out
    for entry in proc.iterdir():
        if entry.name.isdigit():
            try:
                fields = (entry / "stat").read_text().rsplit(")", 1)[1].split()
                out[int(entry.name)] = int(fields[1])
            except (OSError, IndexError, ValueError):
                continue
    return out


def child_pids(parent: int) -> list[int]:
    return sorted(pid for pid, ppid in _parent_map().items() if ppid == parent)


def descendant_pids(root: int) -> list[int]:
    parents = _parent_map()
    kids: dict[int, list[int]] = {}
    for pid, ppid in parents.items():
        kids.setdefault(ppid, []).append(pid)
    out, frontier = [], [root]
    while frontier:
        for k in kids.get(frontier.pop(), []):
            if k not in out:
                out.append(k)
                frontier.append(k)
    return sorted(out)


def filesystem_type(path: Path) -> str:
    best, fstype = "", "unknown"
    target = os.path.realpath(path)
    try:
        with open("/proc/mounts") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 3 and (target == parts[1] or target.startswith(parts[1].rstrip("/") + "/")):
                    if len(parts[1]) > len(best):
                        best, fstype = parts[1], parts[2]
    except OSError:
        pass
    return fstype


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except (OSError, IndexError):
        return True


def live_cluster_pids() -> dict[str, list[int]]:
    out = {}
    for c in list(_LIVE_CLUSTERS):
        if c.postmaster_pid is not None and _pid_alive(c.postmaster_pid):
            out[str(c.root)] = [c.postmaster_pid, *descendant_pids(c.postmaster_pid)]
    return out


@dataclass(eq=False)
class EphemeralPostgres:
    root: Path
    bin_dir: Path
    env: dict[str, str] = field(repr=False)
    superuser: str = "postgres"
    superuser_password: str = field(default_factory=lambda: secrets.token_urlsafe(24), repr=False)
    server_version: str = ""
    server_version_num: int = 0
    postmaster_pid: int | None = None
    spawned: bool = False

    @property
    def data_dir(self) -> Path:
        return self.root / "data"

    @property
    def sock_dir(self) -> Path:
        return self.root / "sock"

    @property
    def socket_dir(self) -> Path:
        return self.sock_dir

    @property
    def binary_version(self) -> str:
        return binary_version(self.bin_dir, self.env)

    @property
    def log_file(self) -> Path:
        return self.root / "postgres.log"

    @property
    def fs_type(self) -> str:
        return filesystem_type(self.data_dir)

    def dsn(self, user: str, password: str, dbname: str = "appdb") -> str:
        # W13 CD-6a: `hostaddr=''` so an inherited PGHOSTADDR cannot route the disposable cluster's connections over TCP
        # to another server (libpq prefers hostaddr over a Unix-socket host). Never `service=''`: libpq refuses it.
        return make_conninfo(host=str(self.sock_dir), hostaddr="", port=SOCKET_PORT, user=user, password=password,
                             dbname=dbname)

    def libpq_env(self, user: str, password: str) -> dict[str, str]:
        return {**self.env, "PGHOST": str(self.sock_dir), "PGPORT": str(SOCKET_PORT),
                "PGUSER": user, "PGPASSWORD": password}

    def superuser_dsn(self, dbname: str = "postgres") -> str:
        return self.dsn(self.superuser, self.superuser_password, dbname=dbname)

    def _run(self, tool: str, *args: str) -> subprocess.CompletedProcess[str]:
        exe = os.path.realpath(self.bin_dir / tool)
        res = subprocess.run([exe, *args], env=self.env, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"{tool} failed ({res.returncode}):\n{res.stderr or res.stdout}")
        return res

    def start(self) -> "EphemeralPostgres":
        try:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(self.root, 0o700)
            self.sock_dir.mkdir(mode=0o700, exist_ok=True)
            os.chmod(self.sock_dir, 0o700)
            pwfile = self.root / ".superpw"
            fd = os.open(pwfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, (self.superuser_password + "\n").encode("utf-8"))
            finally:
                os.close(fd)
            try:
                self._run("initdb", "-D", str(self.data_dir), "-U", self.superuser, "-A", "scram-sha-256",
                          "--pwfile", str(pwfile), "--encoding=UTF8", "--locale=C", "--no-instructions")
            finally:
                pwfile.unlink(missing_ok=True)
            with (self.data_dir / "postgresql.conf").open("a") as f:
                f.write("\n".join([
                    "",
                    "listen_addresses = ''",
                    f"unix_socket_directories = {conf_quote(str(self.sock_dir))}",
                    "unix_socket_permissions = 0700",
                    f"port = {SOCKET_PORT}",
                    "password_encryption = 'scram-sha-256'",
                    "log_parameter_max_length = 0",
                    "log_parameter_max_length_on_error = 0",
                    "max_connections = 64",
                    "shared_buffers = '64MB'",
                    "fsync = on",
                    "synchronous_commit = on",
                    "log_min_messages = warning",
                    "",
                ]))
            with defer_termination():  # a postmaster that started is recorded, so stop() finds it
                self.spawned = True
                _LIVE_CLUSTERS.add(self)
                self._run("pg_ctl", "-D", str(self.data_dir), "-l", str(self.log_file), "-w", "-t", "30", "start")
                self.postmaster_pid = self._read_pid_file()
            with psycopg.connect(self.superuser_dsn(), autocommit=True) as conn:
                row = conn.execute("SELECT current_setting('server_version'), current_setting('server_version_num')::int, "
                                   "inet_client_addr()::text, current_setting('data_directory')").fetchone()
                assert row is not None
                # W13 CD-6a: fail closed unless this is our own postmaster, reached over its Unix socket.
                if row[2] is not None or os.path.realpath(row[3]) != os.path.realpath(self.data_dir):
                    raise RuntimeError("the disposable cluster's connection reached another server "
                                       f"(client address {row[2]!r}, data directory {row[3]!r})")
                self.server_version, self.server_version_num = row[0], int(row[1])
            if self.server_version_num < MIN_SERVER_VERSION_NUM:
                raise RuntimeError(f"PostgreSQL 16+ required, found {self.server_version}")
            return self
        except BaseException:
            self.stop()
            raise

    def _read_pid_file(self) -> int | None:
        try:
            return int((self.data_dir / "postmaster.pid").read_text().splitlines()[0].strip())
        except (OSError, IndexError, ValueError):
            return None

    def stop(self) -> None:
        with defer_termination():  # a signal never leaves a half-stopped cluster or a half-removed directory
            self._stop()

    def _stop(self) -> None:
        pid = self.postmaster_pid or (self._read_pid_file() if self.spawned else None)
        if self.spawned and (pid is not None or (self.data_dir / "postmaster.pid").exists()):
            tracked = [pid, *descendant_pids(pid)] if pid is not None and _pid_alive(pid) else ([pid] if pid else [])
            pg_ctl = os.path.realpath(self.bin_dir / "pg_ctl")
            for mode in ("fast", "immediate"):
                res = subprocess.run([pg_ctl, "-D", str(self.data_dir), "-m", mode, "-w", "-t", "30", "stop"],
                                     env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if res.returncode == 0:
                    break
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and any(_pid_alive(p) for p in tracked):
                time.sleep(0.02)
            survivors = [p for p in tracked if _pid_alive(p)]
            for p in survivors:
                try:
                    os.kill(p, 9)
                except ProcessLookupError:
                    pass
            if survivors:
                time.sleep(0.2)
                still = [p for p in survivors if _pid_alive(p)]
                if still:
                    raise RuntimeError(f"postgres processes {still} did not exit; leaving {self.root} in place")
        self.postmaster_pid = None
        self.spawned = False
        _LIVE_CLUSTERS.discard(self)
        shutil.rmtree(self.root, ignore_errors=True)

    def __enter__(self) -> "EphemeralPostgres":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


def create_ephemeral_pg(pg_bin: str | Path | None = None) -> EphemeralPostgres:
    bin_dir, env = find_pg_bin(explicit=pg_bin)
    root = Path(tempfile.mkdtemp(prefix="pgcage_pg_"))
    return EphemeralPostgres(root=root, bin_dir=bin_dir, env=env)


_deferred: list[int] | None = None  # signals recorded by the outermost active defer_termination()


@contextmanager
def defer_termination() -> Iterator[None]:
    """While the block runs (in the main thread), SIGTERM, SIGHUP and SIGINT are only recorded, so a cleanup is never
    cut short half way; once it is done the previous handlers are back and the first signal is raised again (a
    nested block defers to the outer one), even when the block raised. A signal set to SIG_IGN stays ignored.
    Handlers, not a blocked mask: child processes see signals as usual."""
    global _deferred
    if _deferred is not None or threading.current_thread() is not threading.main_thread():
        yield
        return
    _deferred = got = []
    sigs = [s for s in (signal.SIGTERM, getattr(signal, "SIGHUP", None), signal.SIGINT)
            if s is not None and signal.getsignal(s) != signal.SIG_IGN]
    previous = {s: signal.signal(s, lambda signum, _frame: got.append(signum)) for s in sigs}
    try:
        yield
    finally:
        _deferred = None
        for s, handler in previous.items():
            signal.signal(s, handler)
        if got:
            signal.raise_signal(got[0])


@contextmanager
def termination_unwinds() -> Iterator[None]:
    """While the block runs (in the main thread), SIGTERM and SIGHUP raise `SystemExit(128 + signum)` instead of
    ending the process on the spot, so every `finally` - a cluster's stop, a cleanup - still runs. The previous
    handlers are restored afterwards. A signal set to SIG_IGN stays ignored."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def _exit(signum: int, _frame: object) -> None:
        sys.exit(128 + signum)

    sigs = [s for s in (signal.SIGTERM, getattr(signal, "SIGHUP", None))
            if s is not None and signal.getsignal(s) != signal.SIG_IGN]
    previous = {s: signal.signal(s, _exit) for s in sigs}
    try:
        yield
    finally:
        for s, handler in previous.items():
            signal.signal(s, handler)

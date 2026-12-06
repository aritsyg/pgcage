"""Live 3-language wire-contract conformance + real PgBouncer session-bleed probes (v0.7.0).

One language-neutral vector file (`conformance/vectors.json`) is executed by three independent drivers

* Python `psycopg` (the reference runner in this module),
* compiled TypeScript `pg` (`examples/ts-node/conformance_runner.ts`, built with `tsc`),
* compiled Go `pgx/v5` under the race detector (`examples/go-pgx/conformance_test.go`),

against BOTH a direct PostgreSQL session AND a real PgBouncer running the shipped
`examples/pgbouncer/pgbouncer.ini` (`pool_mode = transaction`, `default_pool_size = 2`) while helper
traffic on the same pools forces genuine backend PID hops between statements.

The module also measures, on the live pooler, the four session-bleed hazards the contract defends
against, a simultaneous Go + TypeScript + Python spend race against a tight tenant cap, and the
`CONNECTION_POOLER_DETECTED` fail-closed behaviour of `check_manifest_v7`.

Every PostgreSQL and PgBouncer process is stopped in `finally` blocks (signals to our own child PIDs
only); the module asserts that none survive.
"""

from __future__ import annotations

import configparser
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import json
import os
import random
import re
import secrets
import select
import shutil
import signal
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import tomllib
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator
from urllib.parse import quote

import psycopg
import pytest
from psycopg.conninfo import make_conninfo

from pgcage.compiler import compile_spec, introspect_spec_tables
from pgcage.installer import LoginPasswords, install_v5
from pgcage.pg_harness import SOCKET_PORT, EphemeralPostgres, conf_quote, create_ephemeral_pg
from pgcage.spec import decode_subject_key, parse_spec_dict, preset_toml_text
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7
from pgcage.v5_runtime import generate_token, token_sha256

pytestmark = pytest.mark.needs_pg

REPO = Path(__file__).resolve().parents[1]
VECTORS_PATH = REPO / "conformance" / "vectors.json"
TS_DIR = REPO / "examples" / "ts-node"
GO_DIR = REPO / "examples" / "go-pgx"
PGB_DIR = REPO / "examples" / "pgbouncer"
PGB_INI = PGB_DIR / "pgbouncer.ini"

DBNAME = "appdb"
PROJECTOR_ROLE = "billing_owner"
JOURNAL_OWNER = "journal_owner"
RUNNER_ROLES = ("exec", "approver", "worker", "projector", "journal_owner", "agent_issuer", "admin")
# Roles only the v0.7 profile's vectors use (admin: tenant overrides; journal_owner: posting tamper checks).
V07_ONLY_ROLES = frozenset({"admin", "journal_owner"})
OUTBOX_VERBS = ("refund_invoice", "issue_account_credit", "send_customer_email", "notify_partner")
LANGUAGES = ("python", "typescript", "go")

# Entry points the brief requires the shared vectors to exercise.
REQUIRED_ENTRYPOINTS = (
    "agent_api.describe_v1", "agent_api.get_v1", "agent_api.list_v1", "agent_api.action_status_v1",
    "pgcage_api.submit_v1", "pgcage_api.decide_v1", "pgcage_api.claim_v1", "pgcage_api.recheck_v1",
    "pgcage_api.record_projection_v1", "pgcage_api.finish_v1", "pgcage_api.fail_v1",
    "pgcage_api.release_hold_v1", "pgcage_api.mint_agent_grant_v1", "pgcage_api.delegate_v1",
    "pgcage_api.list_delegations_v1", "pgcage_api.revoke_subtree_v1", "pgcage_api.set_tenant_limits_v1",
)


def _require_tool(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        pytest.skip(f"{name} is not installed (required for the polyglot / PgBouncer conformance suite)")
    return path


def _run(cmd: list[str], *, cwd: Path, env: dict[str, str] | None = None, timeout: int = 600) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=timeout)


# =====================================================================================================
# Vector engine: the Python (psycopg) reference runner. The TypeScript and Go runners implement the
# exact same `runner_contract` documented inside conformance/vectors.json.
# =====================================================================================================

_VAR_RE = re.compile(r"\$\{([A-Za-z0-9_]+)\}")
_PLACEHOLDER_RE = re.compile(r"\$(\d+)")


class VectorFailure(AssertionError):
    pass


def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return str(int(value)) if value.is_integer() else repr(value)
    if isinstance(value, str):
        return value
    raise VectorFailure(f"cannot interpolate a {type(value).__name__} into text")


def substitute(value: Any, variables: dict[str, Any]) -> Any:
    """Resolve `${name}` references (type-preserving when the whole string is one reference)."""
    def lookup(name: str) -> Any:
        if name not in variables:
            raise VectorFailure(f"unknown variable ${{{name}}}")
        return variables[name]

    if isinstance(value, str):
        whole = _VAR_RE.fullmatch(value)
        if whole:
            return lookup(whole.group(1))
        return _VAR_RE.sub(lambda m: _as_text(lookup(m.group(1))), value)
    if isinstance(value, list):
        return [substitute(v, variables) for v in value]
    if isinstance(value, dict):
        return {k: (v if k == "$regex" else substitute(v, variables)) for k, v in value.items()}
    return value


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def match(expected: Any, actual: Any, path: str = "$") -> None:
    """Raise VectorFailure unless `actual` satisfies the matcher `expected` (see runner_contract.matchers)."""
    def fail(msg: str) -> None:
        raise VectorFailure(f"{path}: {msg} (expected {json.dumps(expected, default=str)[:300]}, "
                            f"got {json.dumps(actual, default=str)[:300]})")

    if isinstance(expected, dict):
        ops = [k for k in expected if k.startswith("$")]
        if ops:
            if len(ops) != len(expected):
                fail("matcher object mixes operators and plain keys")
            for op in ops:
                arg = expected[op]
                if op == "$exact":
                    if not isinstance(actual, dict):
                        fail("not an object")
                    if set(actual) != set(arg):
                        fail(f"key set differs: unexpected {sorted(set(actual) - set(arg))}, missing {sorted(set(arg) - set(actual))}")
                    for k, v in arg.items():
                        match(v, actual[k], f"{path}.{k}")
                elif op == "$regex":
                    if not isinstance(actual, str) or re.search(arg, actual) is None:
                        fail("regex mismatch")
                elif op == "$type":
                    if _json_type(actual) != arg:
                        fail(f"type is {_json_type(actual)}")
                elif op == "$len":
                    if not isinstance(actual, list) or len(actual) != arg:
                        fail("array length mismatch")
                elif op == "$contains":
                    if not isinstance(actual, list):
                        fail("not an array")
                    for i, want in enumerate(arg):
                        for got in actual:
                            try:
                                match(want, got, f"{path}[contains {i}]")
                                break
                            except VectorFailure:
                                continue
                        else:
                            fail(f"no element matches {json.dumps(want)}")
                else:
                    fail(f"unknown matcher operator {op}")
            return
        if not isinstance(actual, dict):
            fail("not an object")
        for k, v in expected.items():
            if k not in actual:
                fail(f"missing key {k!r}")
            match(v, actual[k], f"{path}.{k}")
        return
    if isinstance(expected, list):
        if not isinstance(actual, list) or len(actual) != len(expected):
            fail("array mismatch")
        for i, (want, got) in enumerate(zip(expected, actual, strict=True)):
            match(want, got, f"{path}[{i}]")
        return
    if expected is None:
        if actual is not None:
            fail("not null")
    elif isinstance(expected, bool):
        if actual is not expected:
            fail("boolean mismatch")
    elif isinstance(expected, (int, float)):
        if isinstance(actual, bool) or not isinstance(actual, (int, float)) or actual != expected:
            fail("number mismatch")
    elif not isinstance(actual, str) or actual != expected:
        fail("string mismatch")


def _dig(value: Any, dotted: str) -> Any:
    if not dotted:
        return value
    cur = value
    for part in dotted.split("."):
        if isinstance(cur, list):
            cur = cur[int(part)]
        elif isinstance(cur, dict):
            if part not in cur:
                raise VectorFailure(f"capture path {dotted!r}: missing {part!r}")
            cur = cur[part]
        else:
            raise VectorFailure(f"capture path {dotted!r}: cannot descend into {_json_type(cur)}")
    return cur


def _to_psycopg_sql(sql: str, nparams: int) -> str:
    seen = [int(n) for n in _PLACEHOLDER_RE.findall(sql)]
    if seen != list(range(1, nparams + 1)):
        raise VectorFailure(f"placeholders {seen} do not match {nparams} params (must be $1..$n, once, ascending)")
    return _PLACEHOLDER_RE.sub("%s", sql.replace("%", "%%"))



def _profile_vectors(doc: dict[str, Any], profile: str) -> list[dict[str, Any]]:
    return [vector for vector in doc["vectors"] if "profile" not in vector or vector["profile"] == profile]


def _postgres_canonical_args(conn: psycopg.Connection, spec: dict[str, Any], vector: dict[str, Any]) -> str:
    """Consult the same SQL decoders and JSONB renderer used by compiled verbs."""
    args = vector["args"]
    if vector.get("repeat_x"):
        args = {key: "x" * count for key, count in args.items()}
    if isinstance(args, dict):
        # These are typed argument fixtures. Raw numeric spelling is tested by submit_v1 vectors.
        args = {key: int(v) if type(v) is float and v.is_integer() else v for key, v in args.items()}
    raw = json.dumps(args, ensure_ascii=False)
    if vector.get("render_only"):
        return conn.execute("SELECT %s::pg_catalog.jsonb::pg_catalog.text", (raw,)).fetchone()[0]
    definitions = spec["verbs"][vector["verb"]].get("args", {})
    conn.execute("SELECT pgcage._args_shape(%s::pg_catalog.jsonb, %s::pg_catalog.text[], %s::pg_catalog.text[])",
                 (raw, sorted(definitions), sorted(k for k, arg in definitions.items() if "default" not in arg)))
    fields = {}
    for name, definition in sorted(definitions.items()):
        if name not in args:
            fields[name] = definition["default"]
            continue
        kind = definition["type"]
        extras, values = {
            "int": (", %s::pg_catalog.int8, %s::pg_catalog.int8", ("min", "max")),
            "text": (", %s::pg_catalog.int4", ("max_len",)),
            "enum": (", %s::pg_catalog.text[]", ("values",)),
            "bool": ("", ()),
            "uuid": ("", ()),
            "format": (", %s::pg_catalog.text, %s::pg_catalog.int4", ("format", "max_len")),
        }[kind]
        decoder = "_arg_fmt" if kind == "format" else f"_arg_{kind}"
        query = psycopg.sql.SQL("SELECT pgcage.{}(%s::pg_catalog.jsonb, %s::pg_catalog.text" + extras + ")")
        fields[name] = conn.execute(query.format(psycopg.sql.Identifier(decoder)),
                                    (raw, name, *(definition[key] for key in values))).fetchone()[0]
    return conn.execute("SELECT %s::pg_catalog.jsonb::pg_catalog.text",
                        (json.dumps(fields, ensure_ascii=False),)).fetchone()[0]

class PyVectorRunner:
    """Python `psycopg` runner: one dedicated autocommit session per role, no prepared statements."""

    language = "python"

    def __init__(self, doc: dict[str, Any], conninfo: dict[str, str], variables: dict[str, Any],
                 profile: str, canonical_conn: psycopg.Connection) -> None:
        self.doc = doc
        self.conninfo = conninfo
        self.profile = profile
        self.canonical_conn = canonical_conn
        self.vars: dict[str, Any] = dict(variables)
        self.conns: dict[str, psycopg.Connection] = {}
        self.pids: dict[str, list[int]] = {r: [] for r in RUNNER_ROLES}

    def _conn(self, role: str) -> psycopg.Connection:
        if role not in self.conns:
            self.conns[role] = psycopg.connect(self.conninfo[role], autocommit=True, prepare_threshold=None)
        return self.conns[role]

    def _params(self, raw: list[Any]) -> list[str | None]:
        out: list[str | None] = []
        for p in raw:
            if p is None:
                out.append(None)
            elif isinstance(p, dict):
                if set(p) != {"json"}:
                    raise VectorFailure(f"unsupported param object {p!r}")
                out.append(json.dumps(substitute(p["json"], self.vars), separators=(",", ":"), ensure_ascii=False))
            else:
                out.append(_as_text(substitute(p, self.vars)))
        return out

    def _step(self, step: dict[str, Any]) -> None:
        conn = self._conn(step["role"])
        params = self._params(step.get("params", []))
        expect = step.get("expect", {})
        is_call = "call" in step
        sql = (f"SELECT {step['call']} AS res, pg_catalog.pg_backend_pid() AS pid" if is_call else step["exec"])
        want_err = expect.get("error")
        try:
            cur = conn.execute(_to_psycopg_sql(sql, len(params)), params)
        except psycopg.Error as exc:
            if want_err is None:
                raise VectorFailure(f"unexpected error {exc.sqlstate} {exc.diag.message_primary!r}") from exc
            if exc.sqlstate != want_err["sqlstate"]:
                raise VectorFailure(f"SQLSTATE {exc.sqlstate} ({exc.diag.message_primary!r}) != {want_err['sqlstate']}") from exc
            for name, value in {"message": exc.diag.message_primary, "constraint": exc.diag.constraint_name}.items():
                if name in want_err:
                    match(substitute(want_err[name], self.vars), value, f"$error.{name}")
            return
        if want_err is not None and "result" not in expect:
            raise VectorFailure(f"expected SQLSTATE {want_err['sqlstate']} but the statement succeeded")
        if not is_call:
            if "rowcount" in expect and cur.rowcount != expect["rowcount"]:
                raise VectorFailure(f"rowcount {cur.rowcount} != {expect['rowcount']}")
            return
        row = cur.fetchone()
        assert row is not None
        result, pid = row[0], int(row[1])
        self.pids[step["role"]].append(pid)
        match(substitute(expect["result"], self.vars), result)
        for name, dotted in step.get("capture", {}).items():
            self.vars[name] = _dig(result, dotted)

    def _vector(self, vec: dict[str, Any]) -> None:
        if vec.get("kind") == "subject_key":
            try:
                parts = [list(p) for p in decode_subject_key(vec["framed"])]
            except ValueError as exc:
                if not vec["expect"].get("error"):
                    raise VectorFailure(f"decode failed: {exc}") from exc
                return
            if vec["expect"].get("error"):
                raise VectorFailure(f"decoder accepted malformed key as {parts}")
            if parts != vec["expect"]["parts"]:
                raise VectorFailure(f"decoded {parts} != {vec['expect']['parts']}")
            return
        if vec.get("kind") == "canonical_args":
            want = vec["expect"]
            try:
                text = _postgres_canonical_args(self.canonical_conn, self.doc["canonicalization_spec"], vec)
            except psycopg.Error as exc:
                if exc.sqlstate == "22023" and exc.diag.message_primary == want.get("error"):
                    return
                raise VectorFailure(f"unexpected canonicalization error {exc.sqlstate} {exc.diag.message_primary}") from exc
            if "error" in want:
                raise VectorFailure("canonicalizer accepted invalid args")
            if "canonical" in want:
                match(want["canonical"], text, "$.canonical")
            digest = hashlib.sha256(text.encode()).hexdigest()
            match(want["sha256"], digest, "$.sha256")
            if capture := vec.get("capture_sha256"):
                self.vars[capture] = digest
            return
        for name in vec.get("generate_tokens", []):
            token = generate_token()
            self.vars.update({name: token, f"{name}_sha": token_sha256(token).hex()})
        for i, step in enumerate(vec["steps"]):
            try:
                self._step(step)
            except VectorFailure as exc:
                raise VectorFailure(f"step {i}: {exc}") from exc

    def run(self) -> dict[str, Any]:
        results = []
        try:
            for vec in _profile_vectors(self.doc, self.profile):
                entry: dict[str, Any] = {"id": vec["id"], "ok": True, "error": None}
                try:
                    self._vector(vec)
                except VectorFailure as exc:
                    entry.update(ok=False, error=str(exc))
                    for conn in self.conns.values():  # never let one failed vector poison the next
                        if conn.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
                            conn.execute("ROLLBACK")
                results.append(entry)
        finally:
            for conn in self.conns.values():
                conn.close()
        passed = sum(1 for r in results if r["ok"])
        return {"language": self.language, "driver": f"psycopg {psycopg.__version__}", "mode": "vectors",
                "total": len(results), "passed": passed, "failed": len(results) - passed,
                "results": results, "pids": self.pids}


# =====================================================================================================
# Environment: ephemeral PostgreSQL 18 + saas_support cage + real PgBouncer processes
# =====================================================================================================

_SPAWNED_BOUNCER_PIDS: list[int] = []
_SPAWNED_POSTMASTERS: list[tuple[int, Path]] = []


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:  # a reaped-pending zombie is not a live process
        return Path(f"/proc/{pid}/stat").read_text().split(")")[-1].split()[0] != "Z"
    except OSError:
        return False


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def shipped_pgbouncer_settings() -> dict[str, str]:
    """The `[pgbouncer]` section of the shipped example config (the config under test)."""
    cp = configparser.ConfigParser(interpolation=None, delimiters=("=",), comment_prefixes=(";", "#"), strict=True)
    cp.optionxform = str  # type: ignore[assignment,method-assign]
    cp.read_string(PGB_INI.read_text(encoding="utf-8"))
    return dict(cp["pgbouncer"])


@dataclass
class PgBouncer:
    """One real `pgbouncer` child process on a loopback TCP port."""

    port: int
    workdir: Path
    proc: subprocess.Popen[bytes]
    settings: dict[str, str]
    stats_password: str

    @property
    def log(self) -> str:
        try:
            return (self.workdir / "pgbouncer.log").read_text(errors="replace")
        except OSError:
            return ""

    def admin(self) -> psycopg.Connection:
        """Read-only stats console session (`SHOW POOLS` / `SHOW SERVERS`)."""
        return psycopg.connect(make_conninfo(host="127.0.0.1", port=self.port, user="pgb_stats", dbname="pgbouncer",
                                             password=self.stats_password, sslmode="disable"),
                               autocommit=True, prepare_threshold=None)

    def pool_row(self, user: str) -> dict[str, Any]:
        with self.admin() as c:
            cur = c.execute("SHOW POOLS")
            cols = [d.name for d in cur.description or []]
            for row in cur.fetchall():
                rec = dict(zip(cols, row, strict=True))
                if rec["database"] == DBNAME and rec["user"] == user:
                    return rec
        return {}

    def stop(self) -> None:
        try:
            if self.proc.poll() is None:
                # SIGINT = safe shutdown, SIGQUIT = immediate shutdown, SIGKILL only as a last resort.
                for sig, wait_s in ((signal.SIGINT, 5.0), (signal.SIGQUIT, 5.0), (signal.SIGKILL, 5.0)):
                    self.proc.send_signal(sig)
                    try:
                        self.proc.wait(timeout=wait_s)
                        break
                    except subprocess.TimeoutExpired:
                        continue
            self.proc.wait(timeout=5)
        finally:
            shutil.rmtree(self.workdir, ignore_errors=True)


def start_pgbouncer(pg: EphemeralPostgres, auth_rows: list[tuple[str, str]], users: dict[str, str] | None = None, *,
                    upstream: tuple[str, int] | None = None, **overrides: str) -> PgBouncer:
    """Boot PgBouncer from the SHIPPED example ini, replacing only environment-specific keys.

    `overrides` change individual `[pgbouncer]` settings for a probe variant; `users` adds a `[users]` section."""
    exe = _require_tool("pgbouncer")
    last_err = ""
    for _attempt in range(3):
        workdir = Path(tempfile.mkdtemp(prefix="pgcage_pgb_"))
        port = _free_port()
        stats_pw = secrets.token_urlsafe(18)
        settings = shipped_pgbouncer_settings()
        settings.update({
            "listen_addr": "127.0.0.1",
            "listen_port": str(port),
            "unix_socket_dir": "",
            "auth_file": str(workdir / "userlist.txt"),
            "logfile": str(workdir / "pgbouncer.log"),
            "pidfile": str(workdir / "pgbouncer.pid"),
            "default_pool_size": "2",
            "stats_users": "pgb_stats",
            "admin_users": "",
        })
        settings.update(overrides)
        auth = "".join(f'"{user}" "{secret}"\n' for user, secret in [*auth_rows, ("pgb_stats", stats_pw)])
        fd = os.open(workdir / "userlist.txt", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, auth.encode("utf-8"))
        finally:
            os.close(fd)
        host, upstream_port = upstream if upstream is not None else (str(pg.sock_dir), SOCKET_PORT)
        ini = "[databases]\n" + f"{DBNAME} = host={host} port={upstream_port} dbname={DBNAME}\n\n"
        if users:
            ini += "[users]\n" + "".join(f"{u} = {opts}\n" for u, opts in users.items()) + "\n"
        ini += "[pgbouncer]\n" + "".join(f"{k} = {v}\n" for k, v in settings.items())
        (workdir / "pgbouncer.ini").write_text(ini, encoding="utf-8")
        proc = subprocess.Popen([exe, str(workdir / "pgbouncer.ini")], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _SPAWNED_BOUNCER_PIDS.append(proc.pid)
        bouncer = PgBouncer(port=port, workdir=workdir, proc=proc, settings=settings, stats_password=stats_pw)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    return bouncer
            except OSError:
                time.sleep(0.02)
        last_err = bouncer.log
        bouncer.stop()
    raise RuntimeError(f"pgbouncer failed to start:\n{last_err}")


@dataclass
class Cage:
    pg: EphemeralPostgres
    doc: dict[str, Any]
    spec: Any
    comp: Any
    logins: dict[str, tuple[str, str]]  # logical role -> (login, password)
    auth_rows: list[tuple[str, str]]
    lock: dict[str, Any]
    spec_sha256: str
    compiled_sha256: str
    coord_key: int
    profile: str
    pgb: PgBouncer | None = None
    _bouncers: list[PgBouncer] = field(default_factory=list)

    # ---- connection strings -----------------------------------------------------------------------
    def conninfo(self, role: str, via: PgBouncer | None = None) -> str:
        user, password = self.logins[role]
        if via is None:
            return make_conninfo(host=str(self.pg.sock_dir), port=SOCKET_PORT, user=user, password=password, dbname=DBNAME)
        return make_conninfo(host="127.0.0.1", port=via.port, user=user, password=password, dbname=DBNAME,
                             sslmode="disable")

    def uri(self, role: str, via: PgBouncer | None = None) -> str:
        user, password = self.logins[role]
        cred = f"{quote(user, safe='')}:{quote(password, safe='')}"
        if via is None:
            return f"postgres://{cred}@/{DBNAME}?host={quote(str(self.pg.sock_dir), safe='/')}&port={SOCKET_PORT}"
        return f"postgres://{cred}@127.0.0.1:{via.port}/{DBNAME}?sslmode=disable"

    def connect(self, role: str, via: PgBouncer | None = None, **kw: Any) -> psycopg.Connection:
        kw.setdefault("autocommit", True)
        kw.setdefault("prepare_threshold", None)
        return psycopg.connect(self.conninfo(role, via), **kw)

    def superuser(self) -> psycopg.Connection:
        return psycopg.connect(self.pg.superuser_dsn(DBNAME), autocommit=True)

    # ---- PgBouncer variants -----------------------------------------------------------------------
    @contextlib.contextmanager
    def bouncer(self, auth_rows: list[tuple[str, str]] | None = None, users: dict[str, str] | None = None,
                **overrides: str) -> Iterator[PgBouncer]:
        b = start_pgbouncer(self.pg, self.auth_rows if auth_rows is None else auth_rows, users, **overrides)
        self._bouncers.append(b)
        try:
            yield b
        finally:
            b.stop()
            self._bouncers.remove(b)

    def stop_all_bouncers(self) -> None:
        for b in list(self._bouncers):
            with contextlib.suppress(Exception):
                b.stop()
        self._bouncers.clear()

    # ---- fixtures ---------------------------------------------------------------------------------
    def mint_agent(self, tenant: str, actor: str, on_behalf_of: str, scopes: list[str], ttl: int = 900) -> str:
        token = generate_token()
        with self.connect("agent_issuer") as c:
            c.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s::pg_catalog.bytea, %s::pg_catalog.text, %s::pg_catalog.text, "
                "%s::pg_catalog.text[], %s::pg_catalog.int4, NULL::pg_catalog.jsonb, %s::pg_catalog.text, %s::pg_catalog.text)",
                (token_sha256(token), tenant, actor, scopes, ttl, on_behalf_of, "conformance"),
            )
        return token

    def mint_approver(self, tenant: str, actor: str, scopes: list[str], ttl: int = 900) -> str:
        token = generate_token()
        with self.connect("approver_issuer") as c:
            c.execute(
                "SELECT pgcage_api.mint_approver_grant_v1(%s::pg_catalog.bytea, %s::pg_catalog.text, %s::pg_catalog.text, "
                "%s::pg_catalog.text[], %s::pg_catalog.int4, %s::pg_catalog.text)",
                (token_sha256(token), tenant, actor, scopes, ttl, "conformance"),
            )
        return token

    def insert_account(self, c: psycopg.Connection, acct_id: str, org: str, a: dict[str, Any]) -> None:
        c.execute(
            "INSERT INTO public.accounts (id, org_id, display_name, billing_email, phone, plan, status, credit_balance_cents) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (acct_id, org, a["display_name"], a["billing_email"], a["phone"], a["plan"], a["status"],
             a.get("credit_balance_cents", 0)),
        )

    def insert_invoice(self, c: psycopg.Connection, inv_id: str, org: str, account: str, total: int,
                       issued_at: str = "2025-06-15T12:00:00Z", status: str = "paid") -> None:
        c.execute(
            "INSERT INTO billing.invoices (org_id, id, account_id, total_cents, refunded_cents, status, issued_at) "
            "VALUES (%s, %s, %s, %s, 0, %s, %s)",
            (org, inv_id, account, total, status, issued_at),
        )

    def provision_run(self, label: str) -> dict[str, Any]:
        """Provision the vectors' `fixtures` section for one runner execution (fresh tenants + grants)."""
        fx = self.doc["fixtures"]
        variables: dict[str, Any] = {
            "run": f"{label}_{secrets.token_hex(3)}",
            "spec_sha256": self.spec_sha256,
            "compiled_sha256": self.compiled_sha256,
        }
        names = [*fx["tenants"], *(a["var"] for a in fx["accounts"]), *(i["var"] for i in fx["invoices"])]
        ordered = {n for grp in fx["uuid_order"] for n in grp}
        for grp in fx["uuid_order"]:
            variables.update(zip(grp, sorted(str(uuid.uuid4()) for _ in grp), strict=True))
        for n in names:
            if n not in ordered:
                variables[n] = str(uuid.uuid4())
        with self.superuser() as c:
            for a in fx["accounts"]:
                self.insert_account(c, variables[a["var"]], variables[a["tenant"]], a)
            for inv in fx["invoices"]:
                self.insert_invoice(c, variables[inv["var"]], variables[inv["tenant"]], variables[inv["account"]],
                                    inv["total_cents"], inv["issued_at"], inv["status"])
        for g in fx["agent_grants"]:
            variables[g["var"]] = self.mint_agent(variables[g["tenant"]], g["actor"], g["on_behalf_of"], g["scopes"],
                                                  g["ttl_seconds"])
        for g in fx["approver_grants"]:
            variables[g["var"]] = self.mint_approver(variables[g["tenant"]], g["actor"], g["scopes"], g["ttl_seconds"])
        assert sorted(variables) == sorted(fx["vars"]), "harness vars must match vectors.json fixtures.vars"
        return variables

    def drain_queue(self) -> int:
        """Settle every claimable outbox action as a definite permanent failure (fixtures precondition)."""
        drained = 0
        with self.connect("worker") as w:
            for verb in OUTBOX_VERBS:
                while True:
                    item = w.execute("SELECT pgcage_api.claim_v1(%s::pg_catalog.text, 30::pg_catalog.int4)", (verb,)).fetchone()[0]
                    if item is None:
                        break
                    uncertain = bool(item["recovery_only"])
                    w.execute(
                        "SELECT pgcage_api.fail_v1(%s::pg_catalog.uuid, %s::pg_catalog.int4, 'drained by test harness'::pg_catalog.text, "
                        "true::pg_catalog.bool, %s::pg_catalog.bool)",
                        (item["action_uid"], item["claim_generation"], uncertain),
                    )
                    drained += 1
        return drained

    def ledger_invariants(self) -> dict[str, int]:
        with self.connect("auditor") as c:
            return c.execute("SELECT pgcage.ledger_invariants()").fetchone()[0]


APP_SCHEMA_SQL = """
CREATE ROLE app_owner NOLOGIN;
CREATE SCHEMA billing AUTHORIZATION journal_owner;
GRANT USAGE, CREATE ON SCHEMA billing TO billing_owner;
CREATE TABLE public.accounts (
  id uuid PRIMARY KEY, org_id uuid NOT NULL, display_name text NOT NULL,
  billing_email text NOT NULL, phone text NOT NULL, plan text NOT NULL,
  status text NOT NULL, credit_balance_cents bigint NOT NULL DEFAULT 0,
  secret_ssn text NOT NULL DEFAULT '123-45-6789'
);
ALTER TABLE public.accounts OWNER TO app_owner;
CREATE TABLE billing.invoices (
  org_id uuid NOT NULL, id uuid NOT NULL, account_id uuid NOT NULL,
  total_cents bigint NOT NULL, refunded_cents bigint NOT NULL DEFAULT 0,
  status text NOT NULL, issued_at timestamptz NOT NULL DEFAULT now(),
  secret_tax_id text NOT NULL DEFAULT 'TOP_SECRET',
  PRIMARY KEY (org_id, id)
);
ALTER TABLE billing.invoices OWNER TO billing_owner;
REVOKE CREATE ON SCHEMA billing FROM billing_owner;
CREATE TABLE billing.invoice_refunds (
  action_uid uuid PRIMARY KEY, org_id uuid NOT NULL, invoice_id uuid NOT NULL,
  amount_cents bigint NOT NULL, provider_ref text COLLATE "C" NOT NULL,
  tenant_id text COLLATE "C" NOT NULL, subject_key text COLLATE "C" NOT NULL,
  claim_generation integer NOT NULL
);
ALTER TABLE billing.invoice_refunds OWNER TO journal_owner;
-- Exactly what `pgcage plan --emit journal-ddl` grants a projector: it posts rows, it never updates or
-- deletes one. The vectors that tamper with a posting run as journal_owner.
GRANT INSERT, SELECT ON billing.invoice_refunds TO billing_owner;
"""


@contextlib.contextmanager
def _cage(profile: str) -> Iterator[Cage]:
    _require_tool("pgbouncer")
    doc = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    with create_ephemeral_pg() as pg:
        c: Cage | None = None
        assert pg.postmaster_pid is not None
        _SPAWNED_POSTMASTERS.append((pg.postmaster_pid, pg.root))
        try:
            projector_pw = secrets.token_urlsafe(24)
            journal_pw = secrets.token_urlsafe(24)
            with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as conn:
                conn.execute(f'CREATE DATABASE "{DBNAME}"')
            db = pg.superuser_dsn(DBNAME)
            with psycopg.connect(db, autocommit=True) as conn:
                for role, password in ((PROJECTOR_ROLE, projector_pw), (JOURNAL_OWNER, journal_pw)):
                    conn.execute(psycopg.sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                        psycopg.sql.Identifier(role), psycopg.sql.Literal(password)))
                conn.execute(APP_SCHEMA_SQL)
            raw_spec = tomllib.loads(preset_toml_text("saas_support"))
            if profile == "v07":
                raw_spec["delegation"] = {"enabled": True, "max_depth": 3, "max_children_per_grant": 3}
                raw_spec["tables"]["invoices"]["journal"] = {
                    "schema": "billing", "table": "invoice_refunds", "owner": "journal_owner",
                    "amount_col": "amount_cents",
                }
                raw_spec["pools"]["money_out"]["override_max"] = 70000
            spec = parse_spec_dict(raw_spec)
            assert doc["canonicalization_spec"]["verbs"]["refund_invoice"]["args"] == raw_spec["verbs"]["refund_invoice"]["args"]
            comp = compile_spec(spec, table_info=introspect_spec_tables(db, spec))
            pw = LoginPasswords.generate()
            install_v5(db, comp, pw)
            r = comp.roles
            logins = {
                "exec": (r.exec, pw.exec), "approver": (r.approver, pw.approver), "worker": (r.worker, pw.worker),
                "agent_issuer": (r.agent_issuer, pw.agent_issuer), "approver_issuer": (r.approver_issuer, pw.approver_issuer),
                "admin": (r.admin, pw.admin), "auditor": (r.auditor, pw.auditor),
                "projector": (PROJECTOR_ROLE, projector_pw), "journal_owner": (JOURNAL_OWNER, journal_pw),
            }
            with psycopg.connect(db, autocommit=True) as conn:
                # SCRAM verifiers straight from pg_authid: PgBouncer authenticates clients AND logs in to
                # PostgreSQL with them (SCRAM pass-through); no plaintext cage password ever reaches the pooler.
                auth_rows = [(str(u), str(v)) for u, v in conn.execute(
                    "SELECT rolname, rolpassword FROM pg_catalog.pg_authid WHERE rolname = ANY(%s) ORDER BY 1",
                    ([login for login, _ in logins.values()],)).fetchall()]
                assert len(auth_rows) == len(logins) and all(v.startswith("SCRAM-SHA-256$") for _, v in auth_rows)
                rev = conn.execute(
                    "SELECT pg_catalog.encode(spec_sha256, 'hex'), pg_catalog.encode(compiled_sha256, 'hex') "
                    "FROM pgcage.spec_revisions ORDER BY rev DESC LIMIT 1").fetchone()
                coord_key = int(conn.execute("SELECT coord_lock_key FROM pgcage.install_meta").fetchone()[0])
            lock = capture_manifest_v7(make_conninfo(host=str(pg.sock_dir), port=SOCKET_PORT, user=r.auditor,
                                                     password=pw.auditor, dbname=DBNAME), spec)
            c = Cage(pg=pg, doc=doc, spec=spec, comp=comp, logins=logins, auth_rows=auth_rows, lock=lock,
                     spec_sha256=rev[0], compiled_sha256=rev[1], coord_key=coord_key, profile=profile)
            c.pgb = start_pgbouncer(pg, auth_rows)
            c._bouncers.append(c.pgb)
            yield c
        finally:
            if c is not None:
                c.stop_all_bouncers()


@pytest.fixture(scope="module")
def cage() -> Iterator[Cage]:
    with _cage("legacy") as fixture:
        yield fixture


@pytest.fixture(scope="module")
def v07_cage() -> Iterator[Cage]:
    with _cage("v07") as fixture:
        yield fixture


@pytest.fixture(scope="module", autouse=True)
def zero_stray_processes() -> Iterator[None]:
    """Everything this module started (PgBouncer children, its PostgreSQL cluster) must be gone afterwards."""
    yield
    alive = [pid for pid in _SPAWNED_BOUNCER_PIDS if _pid_alive(pid)]
    assert not alive, f"stray pgbouncer processes after the module: {alive}"
    for pid, root in _SPAWNED_POSTMASTERS:
        assert not _pid_alive(pid), f"postmaster {pid} still running"
        assert not root.exists(), f"cluster directory {root} was not removed"


class HopTraffic:
    """Interleaved helper traffic: two extra pooled sessions per role cycling short transactions.

    With `default_pool_size = 2` the two helpers keep both pooled backends busy, so each runner
    statement queues in PgBouncer and is served by whichever backend is released first. Consecutive
    statements of one logical session therefore land on different PostgreSQL backends (real PID hops)."""

    def __init__(self, cage_: Cage, via: PgBouncer, roles: tuple[str, ...] = RUNNER_ROLES, sessions_per_role: int = 2,
                 seed: int = 7) -> None:
        self.cage, self.via, self.roles, self.sessions, self.seed = cage_, via, roles, sessions_per_role, seed
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._lock = threading.Lock()
        self.errors: list[BaseException] = []
        self.transactions = 0

    def _loop(self, role: str, idx: int) -> None:
        rnd = random.Random(self.seed * 1000 + idx)
        done = 0
        try:
            with self.cage.connect(role, self.via) as c:
                while not self._stop.is_set():
                    c.execute("BEGIN")
                    c.execute("SELECT pg_catalog.pg_backend_pid()")
                    time.sleep(rnd.uniform(0.0003, 0.0025))
                    c.execute("COMMIT")
                    done += 1
        except BaseException as exc:  # surfaced in __exit__
            self.errors.append(exc)
        finally:
            with self._lock:
                self.transactions += done

    def __enter__(self) -> "HopTraffic":
        for idx, role in enumerate(r for r in self.roles for _ in range(self.sessions)):
            t = threading.Thread(target=self._loop, args=(role, idx), name=f"hop-{role}-{idx}", daemon=True)
            t.start()
            self._threads.append(t)
        return self

    def __exit__(self, *exc: Any) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=30)
        assert not any(t.is_alive() for t in self._threads), "helper traffic thread did not stop"
        assert not self.errors, f"helper traffic failed: {self.errors!r}"


def hop_count(pids: list[int]) -> int:
    return sum(1 for a, b in zip(pids, pids[1:], strict=False) if a != b)


class BackendPinner:
    """Two helper sessions on one `default_pool_size = 2` pool that can occupy a chosen backend.

    While `holding(pid)` is active the only free backend of that pool is the other one, so every statement of
    the sessions under test is routed there deterministically (no reliance on PgBouncer's idle-list order, which
    races with the `DISCARD ALL` that `server_reset_query_always = 1` runs before a backend is reusable)."""

    def __init__(self, cage_: Cage, role: str, via: PgBouncer) -> None:
        self._h1, self._h2 = cage_.connect(role, via), cage_.connect(role, via)
        self._h1.execute("BEGIN")
        self._h2.execute("BEGIN")  # h1 holds one backend, so this is necessarily the second one
        self.backends = (self._pid(self._h1), self._pid(self._h2))
        self._h1.execute("COMMIT")
        self._h2.execute("COMMIT")
        assert self.backends[0] != self.backends[1]

    @staticmethod
    def _pid(conn: psycopg.Connection) -> int:
        return int(conn.execute("SELECT pg_catalog.pg_backend_pid()").fetchone()[0])

    def other(self, pid: int) -> int:
        assert pid in self.backends
        return self.backends[1] if pid == self.backends[0] else self.backends[0]

    @contextlib.contextmanager
    def holding(self, pid: int) -> Iterator[None]:
        self._h1.execute("BEGIN")
        holder = self._h1
        if self._pid(self._h1) != pid:
            self._h2.execute("BEGIN")  # the only backend h1 does not hold
            assert self._pid(self._h2) == pid
            self._h1.execute("COMMIT")
            holder = self._h2
        try:
            yield
        finally:
            holder.execute("COMMIT")

    def close(self) -> None:
        self._h1.close()
        self._h2.close()

    def __enter__(self) -> "BackendPinner":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()



# =====================================================================================================
# External runners: compiled TypeScript (`tsc` -> node) and compiled Go (`go test -race -c`)
# =====================================================================================================

def _tool_env() -> dict[str, str]:
    """Environment for build tools and runners: no ambient libpq / pgcage variables leak in."""
    return {k: v for k, v in os.environ.items() if not k.startswith(("PG", "PGCAGE_CONF_"))}


@pytest.fixture(scope="session")
def ts_runner() -> Path:
    """`npm install` (only if node_modules is absent), strict typecheck, then `tsc` build to dist/."""
    _require_tool("node")
    _require_tool("npm")
    env = _tool_env()
    if not (TS_DIR / "node_modules" / "pg" / "package.json").exists():
        res = _run(["npm", "install", "--no-audit", "--no-fund"], cwd=TS_DIR, env=env)
        assert res.returncode == 0, f"npm install failed:\n{res.stdout}\n{res.stderr}"
    res = _run(["npx", "--no-install", "tsc", "--project", "tsconfig.json"], cwd=TS_DIR, env=env)
    assert res.returncode == 0 and not res.stdout.strip(), f"tsc build failed:\n{res.stdout}\n{res.stderr}"
    out = TS_DIR / "dist" / "conformance_runner.js"
    assert out.exists()
    return out


@pytest.fixture(scope="session")
def go_runner(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Compile the Go conformance test binary ONCE with the race detector enabled."""
    _require_tool("go")
    out = tmp_path_factory.mktemp("go_conformance") / "conformance.test"
    res = _run(["go", "test", "-race", "-c", "-o", str(out), "."], cwd=GO_DIR, env=_tool_env())
    assert res.returncode == 0, f"go test -race -c failed:\n{res.stdout}\n{res.stderr}"
    assert out.exists()
    return out


def run_external(language: str, binary: Path, tmp_path: Path, mode: str, cage_: Cage, via: PgBouncer | None,
                 extra_env: dict[str, str]) -> tuple[dict[str, Any], subprocess.CompletedProcess[str]]:
    """Run the TypeScript or Go runner in `mode` and return (report, completed process)."""
    report_path = tmp_path / f"{language}_{mode}_{secrets.token_hex(3)}.json"
    env = _tool_env()
    env.update({
        "PGCAGE_CONF_MODE": mode,
        "PGCAGE_CONF_PROFILE": cage_.profile,
        "PGCAGE_CONF_VECTORS": str(VECTORS_PATH),
        "PGCAGE_CONF_REPORT": str(report_path),
        **{f"PGCAGE_CONF_DSN_{role.upper()}": cage_.uri(role, via) for role in RUNNER_ROLES},
        **extra_env,
    })
    if language == "typescript":
        cmd, cwd = ["node", str(binary)], TS_DIR
    elif language == "go":
        test_name = {"vectors": "TestWireContractConformance", "race": "TestConcurrentSpendRace",
                     "prepared": "TestPreparedStatementProbe", "example": "TestExampleAgentAndWorkerFlow",
                     "recovery": "TestWorkerRecovery"}[mode]
        cmd, cwd = [str(binary), "-test.run", f"^{test_name}$", "-test.count=1", "-test.v"], GO_DIR
    else:
        raise AssertionError(language)
    proc = _run(cmd, cwd=cwd, env=env, timeout=300)
    assert report_path.exists(), f"{language} {mode} runner wrote no report (exit {proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
    return json.loads(report_path.read_text(encoding="utf-8")), proc


# =====================================================================================================
# Static deliverable checks
# =====================================================================================================

def test_vectors_file_is_well_formed_and_covers_the_contract() -> None:
    doc = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    assert doc["format"] == "pgcage.conformance/v1" and doc["preset"] == "saas_support" and doc["wire_version"] == 1
    assert doc["pgcage_version"] == "0.7.0"
    ids = [v["id"] for v in doc["vectors"]]
    assert len(ids) == len(set(ids)) and len(ids) >= 60
    calls: list[str] = []
    for vec in doc["vectors"]:
        assert vec["title"]
        if vec.get("kind") == "subject_key":
            assert set(vec["expect"]) in ({"parts"}, {"error"})
            continue
        if vec.get("kind") == "canonical_args":
            assert set(vec["expect"]) in ({"canonical", "sha256"}, {"sha256"}, {"error"})
            continue
        assert vec["steps"]
        for step in vec["steps"]:
            assert step["role"] in RUNNER_ROLES
            assert ("call" in step) != ("exec" in step)
            sql = step.get("call") or step["exec"]
            _to_psycopg_sql(sql, len(step.get("params", [])))  # $1..$n, once, ascending
            assert len(re.findall(r"\$\d+::pg_catalog\.[a-z0-9]+", sql)) == len(step.get("params", [])), sql
            if "call" in step:
                calls.append(sql)
                assert set(step["expect"]) in ({"result"}, {"error"})
    for fn in REQUIRED_ENTRYPOINTS:
        assert any(c.startswith(fn + "(") for c in calls), f"no vector calls {fn}"
    cases = {v["id"]: v for v in doc["vectors"]}
    mint = [s for v in doc["vectors"] for s in v.get("steps", [])
            if s.get("call", "").startswith("pgcage_api.mint_agent_grant_v1(")]
    assert {(s["role"], len(s["params"])) for s in mint if "result" in s["expect"]} == {
        ("agent_issuer", 8), ("agent_issuer", 10),
    }
    override_denials = [s for s in cases["v07.admin_override_max"]["steps"] if "error" in s["expect"]]
    assert len(override_denials) == 2 and all(s["role"] == "admin" and s["expect"]["error"] == {
        "sqlstate": "22023", "message": "BAD_ARGS:OVERRIDE_MAX",
    } for s in override_denials)
    orphans = [s for s in cases["v07.journal_rejects_orphans"]["steps"] if "expect" in s and "error" in s["expect"]]
    assert len(orphans) == 3 and all(s["role"] == "projector" and s["exec"] == "COMMIT"
                                    and s["expect"]["error"]["sqlstate"] == "23503" for s in orphans)
    # The documented privilege contract: projectors only INSERT postings. Every statement that changes or
    # removes a committed posting runs as the journal owner (and still fails at COMMIT with 23503).
    journal_writes = [(v["id"], s["role"], s["exec"].split()[0].upper()) for v in doc["vectors"] for s in v.get("steps", [])
                      if "invoice_refunds" in s.get("exec", "") and not s["exec"].lstrip().upper().startswith("SELECT")]
    assert {(role, verb) for _, role, verb in journal_writes} == {("projector", "INSERT"), ("journal_owner", "UPDATE"),
                                                                  ("journal_owner", "DELETE")}, journal_writes
    assert doc["runner_contract"]["roles"]["journal_owner"].startswith("owner of the [tables.<key>.journal] table")
    # W5: the SDK codecs refuse exactly what the SQL decoders refuse (C1 controls, the Arabic letter mark, the word
    # joiner and the tag block in text; a subject_key length with a leading zero).
    for vid in ("codec.args.c1_control", "codec.args.arabic_letter_mark", "codec.args.word_joiner", "codec.args.tag_character"):
        assert cases[vid]["expect"] == {"error": "BAD_ARGS:reason"}, vid
    assert cases["codec.subject_key.rejects_leading_zero_length"] == {**cases["codec.subject_key.rejects_leading_zero_length"],
                                                                    "framed": "1|t:01:a", "expect": {"error": True}}
    big = cases["codec.subject_key.int8_above_2_53"]
    assert big["expect"]["parts"][1] == ["i8", "9007199254740993"], "int8 key components are exact decimal text"
    flat = json.dumps(doc["vectors"])
    for needle in ("P0402", "P0403", "P0404", "P0409", "P0423", "22023", "28000", "42501", "55000",
                   "9007199254740992", "1.5", "REPLAY", "AWAITING_APPROVAL", "FOUR_EYES", "pgcage_v1_",
                   "a***@acme.example", "***4567", "next_after", "RECORDED", "RECONCILE_REQUIRED"):
        assert needle in flat, f"vectors never mention {needle}"


def test_shipped_pgbouncer_ini_pins_the_contract_settings() -> None:
    s = shipped_pgbouncer_settings()
    assert s["pool_mode"] == "transaction"
    assert s["server_reset_query"] == "DISCARD ALL"
    assert s["server_reset_query_always"] == "1"
    assert int(s["max_prepared_statements"]) > 0
    assert s["auth_type"] == "scram-sha-256"
    assert "search_path" in s["track_extra_parameters"]
    assert s["admin_users"] == ""
    readme = (PGB_DIR / "README.md").read_text(encoding="utf-8")
    for needle in ("MIGRATION_LOCK_TIMEOUT", "_auditor", "server_reset_query_always", "max_prepared_statements",
                   "default_transaction_isolation", "synchronous_commit", "coord_lock"):
        assert needle in readme, f"examples/pgbouncer/README.md does not explain {needle}"


def test_sample_pgbouncer_role_sizing_and_tcp_scram_tls(tmp_path: Path) -> None:
    config = configparser.ConfigParser(interpolation=None)
    config.read(PGB_INI, encoding="utf-8")
    opts = {login: dict(tok.split("=", 1) for tok in line.split()) for login, line in config["users"].items()}
    sizes = {login: int(o["pool_size"]) for login, o in opts.items()}
    assert len(sizes) == 6 and sum(sizes.values()) == 55
    # W15 CD-5a: exec can lower its own PostgreSQL timeouts; PgBouncer bounds its queries and transactions.
    assert opts["pgcage_exec"] == {"pool_size": "20", "query_timeout": "10", "transaction_timeout": "20"}
    cert, key = tmp_path / "server.crt", tmp_path / "server.key"
    result = _run([_require_tool("openssl"), "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
                   "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                   "-keyout", str(key), "-out", str(cert)], cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    tcp_port = _free_port()

    with create_ephemeral_pg() as pg:
        assert pg.postmaster_pid is not None
        _SPAWNED_POSTMASTERS.append((pg.postmaster_pid, pg.root))
        with (pg.data_dir / "postgresql.conf").open("a") as file:
            file.write(f"\nlisten_addresses = 'localhost'\nport = {tcp_port}\nssl = on\n"
                       f"ssl_cert_file = {conf_quote(str(cert))}\nssl_key_file = {conf_quote(str(key))}\n")
        try:
            pg._run("pg_ctl", "-D", str(pg.data_dir), "-l", str(pg.log_file), "-w", "-t", "30", "restart")
        finally:
            if pid := pg._read_pid_file():
                pg.postmaster_pid = pid
                _SPAWNED_POSTMASTERS.append((pid, pg.root))
        connect = dict(host="localhost", hostaddr="127.0.0.1", sslmode="verify-full", sslrootcert=str(cert))
        with psycopg.connect(**connect, port=tcp_port, user=pg.superuser, password=pg.superuser_password,
                             dbname="postgres", autocommit=True) as setup:
            setup.execute(f'CREATE DATABASE "{DBNAME}"')
            passwords = {login: secrets.token_urlsafe(18) for login in sizes}
            for login, password in passwords.items():
                setup.execute(psycopg.sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} CONNECTION LIMIT {}").format(
                    psycopg.sql.Identifier(login), psycopg.sql.Literal(password), psycopg.sql.Literal(sizes[login])))
            verifiers = setup.execute("SELECT rolname, rolpassword FROM pg_catalog.pg_authid WHERE rolname = ANY(%s)",
                                      (list(sizes),)).fetchall()
        assert len(verifiers) == len(sizes) and all(value.startswith("SCRAM-SHA-256$") for _, value in verifiers)

        via = start_pgbouncer(pg, verifiers, dict(config["users"]), upstream=("localhost", tcp_port),
                              client_tls_sslmode="require", client_tls_key_file=str(key), client_tls_cert_file=str(cert),
                              server_tls_sslmode="verify-full", server_tls_ca_file=str(cert))
        try:
            for login, password in passwords.items():
                with psycopg.connect(**connect, port=via.port, user=login, password=password,
                                     dbname=DBNAME, autocommit=True) as conn:
                    assert conn.pgconn.ssl_in_use
                    assert conn.execute("SELECT session_user, ssl FROM pg_catalog.pg_stat_ssl "
                                        "WHERE pid = pg_catalog.pg_backend_pid()").fetchone() == (login, True)
            with psycopg.connect(**connect, port=via.port, user="pgb_stats", password=via.stats_password,
                                 dbname="pgbouncer", autocommit=True, row_factory=psycopg.rows.dict_row) as stats:
                users = {row["name"]: row for row in stats.execute("SHOW USERS").fetchall()}
                assert {login: int(users[login]["pool_size"]) for login in sizes} == sizes
        finally:
            via.stop()


def test_typescript_examples_typecheck_strict_with_zero_diagnostics(ts_runner: Path) -> None:
    res = _run(["npx", "--no-install", "tsc", "--noEmit", "--strict"], cwd=TS_DIR, env=_tool_env())
    assert res.returncode == 0, res.stdout + res.stderr
    assert res.stdout.strip() == "", f"tsc emitted diagnostics:\n{res.stdout}"
    cfg = json.loads((TS_DIR / "tsconfig.json").read_text(encoding="utf-8"))
    assert cfg["compilerOptions"]["strict"] is True
    assert sorted(cfg["include"]) == ["agent_and_worker.ts", "canonical_args.ts", "conformance_runner.ts", "grants.ts"]
    assert (TS_DIR / "dist" / "agent_and_worker.js").exists() and ts_runner.exists()
    ignored = (REPO / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "examples/ts-node/node_modules/" in ignored and "examples/ts-node/dist/" in ignored


def test_typescript_runner_refuses_an_unknown_vector_profile(ts_runner: Path, tmp_path: Path) -> None:
    """A misspelled profile fails the run; it never selects fewer vectors and passes (the Go runner's rule is
    unit-tested in TestVectorProfilesAreValidated)."""
    report = tmp_path / "typo.json"
    env = _tool_env()
    env.update({"PGCAGE_CONF_MODE": "vectors", "PGCAGE_CONF_PROFILE": "v7", "PGCAGE_CONF_VARS": "{}",
                "PGCAGE_CONF_VECTORS": str(VECTORS_PATH), "PGCAGE_CONF_REPORT": str(report)})
    proc = _run(["node", str(ts_runner)], cwd=TS_DIR, env=env, timeout=120)
    assert proc.returncode == 2 and 'unknown PGCAGE_CONF_PROFILE "v7"' in proc.stderr and not report.exists(), proc.stderr


def test_w5_typescript_grant_helpers_treat_a_lost_connection_as_an_unknown_outcome(ts_runner: Path, tmp_path: Path) -> None:
    """Fable D-1: behind PgBouncer a reply lost after the server committed arrives as `08P01 server conn crashed?` - a
    `pg.DatabaseError`, which the TS helper reported as a refusal PostgreSQL answered while the grant existed. The same
    check for Go is `TestGrantOutcomeUnknownCarriesTheDigestAndAnsweredRefusalsPassThrough`."""
    script = TS_DIR / "dist" / "w5_lost_connection_check.mjs"
    script.write_text(
        'import pg from "pg";\n'
        'import { delegate, GrantOutcomeUnknownError } from "./grants.js";\n'
        "const refusing = (code) => ({ query: async () => { const e = new pg.DatabaseError('x', 0, 'error'); "
        "e.code = code; throw e; } });\n"
        "const out = {};\n"
        'for (const code of ["08P01", "08006", "57P01", "57P03", "P0403", "22023"]) {\n'
        "  try { await delegate(refusing(code), 'pgc1_parent', {}); out[code] = 'OK'; }\n"
        "  catch (e) { out[code] = e instanceof GrantOutcomeUnknownError ? 'UNKNOWN' : 'ANSWERED'; }\n"
        "}\n"
        "console.log(JSON.stringify(out));\n", encoding="utf-8")
    try:
        res = _run(["node", str(script)], cwd=TS_DIR, env=_tool_env(), timeout=120)
    finally:
        script.unlink()
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout) == {"08P01": "UNKNOWN", "08006": "UNKNOWN", "57P01": "UNKNOWN", "57P03": "UNKNOWN",
                                      "P0403": "ANSWERED", "22023": "ANSWERED"}


def test_w5_typescript_worker_reports_the_transition_postgres_made(v07_cage: Cage, ts_runner: Path, tmp_path: Path) -> None:
    """Sol D12: the TS worker returned FAILED_UNCERTAIN, DEFERRED or RECONCILE_REQUIRED whatever `fail_v1` did (the Go
    example returns fail_v1's result, NULL as STALE_LEASE). After a failed provider call it now reports the ledger's state."""
    cage = v07_cage
    assert cage.drain_queue() == 0
    v = cage.provision_run("w5tsfail")
    spec = {"tenant": v["org_a"], "invoice": v["inv_a1"], "op": f"w5_fail_{v['run']}", "amount_cents": 1200,
            "provider_fails": True}
    report, proc = run_external("typescript", ts_runner, tmp_path, "example", cage, None,
                                {"PGCAGE_CONF_EXAMPLE": json.dumps(spec)})
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-3000:]
    with cage.superuser() as su:
        status = su.execute("SELECT status FROM pgcage.actions WHERE action_uid = %s",
                            (report["submitted"]["action_uid"],)).fetchone()[0]
    assert report["tick1"] == status == "APPROVED", "back in the queue for another attempt, as the ledger says"
    assert cage.drain_queue() == 1


def test_go_example_vets_builds_and_passes_race_tests_offline(go_runner: Path) -> None:
    env = _tool_env()
    fmt = _run(["gofmt", "-l", "."], cwd=GO_DIR, env=env)
    assert fmt.returncode == 0 and fmt.stdout.strip() == "", f"gofmt wants to reformat: {fmt.stdout}"
    # `-o <dir>/` keeps the example binary out of the repository checkout.
    for cmd in (["go", "vet", "./..."], ["go", "build", "-o", f"{go_runner.parent}{os.sep}", "./..."]):
        res = _run(cmd, cwd=GO_DIR, env=env)
        assert res.returncode == 0 and not res.stderr.strip(), f"{' '.join(cmd)}:\n{res.stdout}\n{res.stderr}"
    assert not (GO_DIR / "go-pgx").exists(), "build artefact leaked into examples/go-pgx"
    # `go test -race ./...` with no database configured: pure tests pass, live tests skip.
    res = _run(["go", "test", "-race", "-count=1", "-v", "./..."], cwd=GO_DIR, env=env)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "WARNING: DATA RACE" not in res.stdout + res.stderr
    assert "--- PASS: TestSubjectKeyCodecVectors" in res.stdout and "--- PASS: TestMatcherSelfCheck" in res.stdout
    assert "--- PASS: TestCanonicalArgsVectors" in res.stdout
    for name in ("TestDelegationCaveatsKeepAnExplicitEmptyScopeList", "TestGrantOutcomeUnknownCarriesTheDigestAndAnsweredRefusalsPassThrough",
                 "TestDecodeSubjectKeyLengthFieldIsCanonicalDecimal", "TestVectorProfilesAreValidated"):
        assert f"--- PASS: {name}" in res.stdout, name
    assert "--- FAIL" not in res.stdout
    mod = (GO_DIR / "go.mod").read_text(encoding="utf-8")
    assert re.search(r"github\.com/jackc/pgx/v5 v5\.\d+\.\d+", mod) and (GO_DIR / "go.sum").exists()


# =====================================================================================================
# Shared vectors x 3 languages x {direct PostgreSQL, real PgBouncer transaction pooling}
# =====================================================================================================

def _run_language(language: str, cage_: Cage, via: PgBouncer | None, variables: dict[str, Any], tmp_path: Path,
                  ts_runner: Path, go_runner: Path) -> dict[str, Any]:
    if language == "python":
        with cage_.superuser() as sql:
            return PyVectorRunner(cage_.doc, {r: cage_.conninfo(r, via) for r in RUNNER_ROLES},
                                  variables, cage_.profile, sql).run()
    binary = ts_runner if language == "typescript" else go_runner
    report, proc = run_external(language, binary, tmp_path, "vectors", cage_, via,
                                {"PGCAGE_CONF_VARS": json.dumps(variables)})
    assert proc.returncode == 0, f"{language} runner exit {proc.returncode}:\n{proc.stdout[-4000:]}\n{proc.stderr[-4000:]}"
    assert "WARNING: DATA RACE" not in proc.stdout + proc.stderr
    return report


@pytest.mark.parametrize("fixture_name", ["cage", "v07_cage"], ids=["legacy", "v07"])
@pytest.mark.parametrize("endpoint", ["direct", "pgbouncer", "pgbouncer_untracked"])
@pytest.mark.parametrize("language", LANGUAGES)
def test_wire_contract_conformance(language: str, endpoint: str, fixture_name: str, ts_runner: Path, go_runner: Path,
                                   tmp_path: Path, record_property: Callable[[str, object], None],
                                   request: pytest.FixtureRequest) -> None:
    cage: Cage = request.getfixturevalue(fixture_name)
    cage.drain_queue()  # fixtures precondition: nothing claimable before the run
    variables = cage.provision_run(f"{language[:2]}{endpoint[0]}")
    with contextlib.ExitStack() as stack:
        via = None
        if endpoint == "pgbouncer":
            via = cage.pgb
        if endpoint == "pgbouncer_untracked":
            via = stack.enter_context(cage.bouncer(max_prepared_statements="0"))
        if via is not None:
            assert via.settings["pool_mode"] == "transaction" and via.settings["default_pool_size"] == "2"
            traffic = stack.enter_context(HopTraffic(cage, via))
        report = _run_language(language, cage, via, variables, tmp_path, ts_runner, go_runner)
        if via is not None:
            assert via.pool_row(cage.logins["exec"][0])["pool_mode"] == "transaction"
    if via is not None:
        assert traffic.transactions > 0

    failed = [r for r in report["results"] if not r["ok"]]
    assert not failed, f"{language} via {endpoint}: {json.dumps(failed, indent=1)}"
    expected_ids = [v["id"] for v in _profile_vectors(cage.doc, cage.profile)]
    assert [r["id"] for r in report["results"]] == expected_ids, "runner must execute EVERY vector, in order"
    assert report["language"] == language and report["total"] == report["passed"] == len(expected_ids)
    assert report["failed"] == 0

    pids = report["pids"]
    used_roles = RUNNER_ROLES if cage.profile == "v07" else tuple(r for r in RUNNER_ROLES if r not in V07_ONLY_ROLES)
    hops = {role: hop_count(pids[role]) for role in used_roles}
    record_property("backend_hops", json.dumps(hops))
    assert all(len(pids[role]) > 0 for role in used_roles)
    if via is None:
        # Direct session: every role stays on exactly one backend for the whole run.
        assert all(len(set(pids[role])) == 1 for role in used_roles), pids
    else:
        # Transaction pooling with default_pool_size = 2: the same logical session really did execute on
        # both pooled backends, i.e. the contract held across backend PID hops.
        assert all(len(set(pids[role])) <= 2 for role in RUNNER_ROLES), pids
        assert len(set(pids["exec"])) == 2 and hops["exec"] >= 2, f"no real backend hops on the exec pool: {hops}"
        assert sum(hops.values()) >= 4, hops
    assert cage.drain_queue() == 0, "the vectors must leave nothing claimable behind"
    assert not any(cage.ledger_invariants().values()), cage.ledger_invariants()


# =====================================================================================================
# The copy-paste example code itself (agent_and_worker.ts / main.go), end to end
# =====================================================================================================

@pytest.mark.parametrize("endpoint", ["direct", "pgbouncer"])
@pytest.mark.parametrize("language", ["typescript", "go"])
def test_example_agent_worker_projector_flow_runs_live(language: str, endpoint: str, v07_cage: Cage, ts_runner: Path,
                                                       go_runner: Path, tmp_path: Path) -> None:
    """submit -> claim -> recheck -> provider -> receipt-first projection -> finish, using the example functions."""
    cage = v07_cage
    via = cage.pgb if endpoint == "pgbouncer" else None
    assert cage.drain_queue() == 0
    v = cage.provision_run(f"ex{language[:2]}{endpoint[0]}")
    op = f"example_{v['run']}"
    spec = {"tenant": v["org_a"], "invoice": v["inv_a1"], "op": op, "amount_cents": 1200}
    binary = ts_runner if language == "typescript" else go_runner
    with contextlib.ExitStack() as stack:
        log_offset = None
        if language == "go" and via is not None:
            exec_role = psycopg.sql.Identifier(cage.logins["exec"][0])
            with cage.superuser() as su:
                assert su.execute(
                    "SELECT current_setting('log_parameter_max_length'), "
                    "current_setting('log_parameter_max_length_on_error')"
                ).fetchone() == ("0", "0")
                su.execute(psycopg.sql.SQL("ALTER ROLE {} SET log_statement = 'all'").format(exec_role))

            def reset_logging() -> None:
                with cage.superuser() as su:
                    su.execute(psycopg.sql.SQL("ALTER ROLE {} RESET log_statement").format(exec_role))

            stack.callback(reset_logging)
            via = stack.enter_context(cage.bouncer(max_prepared_statements="0"))
            log_offset = cage.pg.log_file.stat().st_size
        if via is not None:
            stack.enter_context(HopTraffic(cage, via, roles=("exec", "worker", "projector")))
        report, proc = run_external(language, binary, tmp_path, "example", cage, via,
                                    {"PGCAGE_CONF_EXAMPLE": json.dumps(spec)})
        if log_offset is not None:
            log = cage.pg.log_file.read_bytes()[log_offset:].decode("utf-8")
            for rpc in ("submit_v1", "delegate_v1", "list_delegations_v1", "revoke_subtree_v1"):
                assert re.search(rf"execute <unnamed>: SELECT pgcage_api\.{rpc}\(\s*\$1::pg_catalog.text", log), rpc
            assert not re.search(r"pgc1_[A-Za-z0-9_-]{43}", log), "bearer exposed in PostgreSQL statement logs"
            assert not re.search(r"pgc1_[A-Za-z0-9_-]{43}", via.log), "bearer exposed in PgBouncer logs"
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-3000:]
    assert "WARNING: DATA RACE" not in proc.stdout + proc.stderr

    assert not re.search(r"pgc1_[A-Za-z0-9_-]{43}", json.dumps(report) + proc.stdout + proc.stderr)
    assert re.fullmatch(r"[0-9a-f]{64}", report["child_sha256"])
    assert report["submitted"]["status"] == "APPROVED"
    assert report["tick1"] == "EXECUTED"
    assert report["tick2"] in (None, "EMPTY")  # nothing left to claim
    assert len(report["provider_calls"]) == 1, "the provider must be called exactly once"
    call = report["provider_calls"][0]
    assert re.fullmatch(r"pgcage_v1_[0-9a-f]{64}", call["idem_key"]) and call["amount_cents"] == 1200
    provider_ref = f"re_{'ts' if language == 'typescript' else 'go'}_{call['idem_key'][-12:]}"
    if language == "typescript":
        assert report["tick1_provider_ref"] == provider_ref
        assert report["before"]["row"]["refunded_cents"] == 0 and report["after"]["row"]["refunded_cents"] == 1200

    with cage.connect("exec") as c:
        status = c.execute(STATUS, (v["tok_agent_a"], op)).fetchone()[0]
    assert status["status"] == "EXECUTED" and status["external_ref"] == provider_ref
    assert status["projection_confirmed"] is True and status["action_uid"] == report["submitted"]["action_uid"]
    with cage.superuser() as su:
        refunded, rows = su.execute(
            "SELECT i.refunded_cents, (SELECT pg_catalog.count(*) FROM billing.invoice_refunds r WHERE r.org_id = i.org_id "
            "AND r.invoice_id = i.id AND r.amount_cents = 1200 AND r.provider_ref = %s) FROM billing.invoices i "
            "WHERE i.org_id = %s AND i.id = %s", (provider_ref, v["org_a"], v["inv_a1"])).fetchone()
    assert (refunded, rows) == (1200, 1), "exactly one app-table projection"
    assert cage.drain_queue() == 0
    assert not any(cage.ledger_invariants().values())


@contextlib.contextmanager
def _drop_commit_reply(upstream_port: int) -> Iterator[tuple[int, threading.Event]]:
    """Forward one test connection until PostgreSQL confirms a commit, then lose the reply."""
    dropped = threading.Event()

    class Relay(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            with socket.create_connection(("127.0.0.1", upstream_port), timeout=10) as upstream:
                upstream.settimeout(None)
                client = self.request
                received = bytearray()
                while readable := select.select((client, upstream), (), (), 10)[0]:
                    for source in readable:
                        data = source.recv(65536)
                        if not data:
                            return
                        if source is client:
                            upstream.sendall(data)
                            continue
                        received.extend(data)
                        while len(received) >= 5:
                            end = 1 + int.from_bytes(received[1:5], "big")
                            if len(received) < end:
                                break
                            frame = bytes(received[:end])
                            del received[:end]
                            if frame[:1] == b"C" and frame[5:] == b"COMMIT\0":
                                dropped.set()
                                return
                            client.sendall(frame)

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Relay) as relay:
        thread = threading.Thread(target=relay.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield relay.server_address[1], dropped
        finally:
            relay.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()


@pytest.mark.parametrize("language", ["typescript", "go"])
def test_worker_recovers_after_lost_projection_commit_reply(
    language: str, v07_cage: Cage, ts_runner: Path, go_runner: Path, tmp_path: Path,
) -> None:
    cage = v07_cage
    assert cage.pgb is not None and cage.drain_queue() == 0
    via = cage.pgb
    v = cage.provision_run(f"lost{language[:2]}")
    projector_dsn = cage.uri("projector", via)
    binary = ts_runner if language == "typescript" else go_runner
    with _drop_commit_reply(via.port) as (relay_port, dropped):
        spec = {"tenant": v["org_a"], "invoice": v["inv_a1"], "op": f"lost_commit_{v['run']}",
                "amount_cents": 1200, "expect_lost_commit": True}
        partial, proc = run_external(language, binary, tmp_path, "example", cage, via, {
            "PGCAGE_CONF_EXAMPLE": json.dumps(spec),
            "PGCAGE_CONF_DSN_PROJECTOR": projector_dsn.replace(f":{via.port}/", f":{relay_port}/"),
        })
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert dropped.is_set() and partial["commit_reply_lost"] is True
    uid = partial["submitted"]["action_uid"]
    assert len(partial["provider_calls"]) == 1

    with cage.superuser() as conn:
        projection = conn.execute(
            "SELECT a.status, a.claim_generation, i.refunded_cents, j.amount_cents, j.provider_ref "
            "FROM pgcage.actions a JOIN billing.invoice_refunds j USING (action_uid) "
            "JOIN billing.invoices i ON i.org_id = j.org_id AND i.id = j.invoice_id "
            "JOIN pgcage.projection_receipts r ON r.action_uid = j.action_uid AND r.provider_ref = j.provider_ref "
            "WHERE a.action_uid = %s", (uid,),
        ).fetchone()
        assert projection[:4] == ("CLAIMED", 1, 1200, 1200)
        conn.execute("UPDATE pgcage.actions SET claimed_until = clock_timestamp() - interval '1 second' "
                     "WHERE action_uid = %s", (uid,))
    recovered, proc = run_external(language, binary, tmp_path, "recovery", cage, via, {
        "PGCAGE_CONF_DSN_PROJECTOR": projector_dsn + ("&pool_max_conns=1" if language == "go" else ""),
    })
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert recovered["tick1"] == "EXECUTED" and recovered["tick2"] in (None, "EMPTY")
    assert recovered["provider_calls"] == 0
    with cage.superuser() as conn:
        assert conn.execute(
            "SELECT a.status, a.external_ref, i.refunded_cents FROM pgcage.actions a "
            "JOIN billing.invoice_refunds j USING (action_uid) "
            "JOIN billing.invoices i ON i.org_id = j.org_id AND i.id = j.invoice_id "
            "WHERE a.action_uid = %s", (uid,),
        ).fetchone() == ("EXECUTED", projection[4], 1200)
    assert cage.drain_queue() == 0
    assert not any(cage.ledger_invariants().values())


# =====================================================================================================
# Live PgBouncer session-bleed probes (exact measured behaviour on PgBouncer 1.26 + PostgreSQL 18)
# =====================================================================================================

SAFE_GET = "SELECT agent_api.get_v1(%s::pg_catalog.text, %s::pg_catalog.text, %s::pg_catalog.jsonb)"
UNSAFE_GET = "SELECT agent_api.get_v1(%s::text, %s::text, %s::jsonb)"  # unqualified casts resolve via search_path
DESCRIBE = "SELECT agent_api.describe_v1(%s::pg_catalog.text)"
SUBMIT = ("SELECT pgcage_api.submit_v1(%s::pg_catalog.text, %s::pg_catalog.text, %s::pg_catalog.text, "
          "%s::pg_catalog.jsonb)")
STATUS = "SELECT agent_api.action_status_v1(%s::pg_catalog.text, %s::pg_catalog.text)"
PID_AND_SETTING = "SELECT pg_catalog.pg_backend_pid(), pg_catalog.current_setting(%s)"
HOSTILE_PATH = "evil, pg_catalog"
DEFAULT_PATH = '"$user", public'
NO_RESET = {"server_reset_query_always": "0"}  # PgBouncer's own default: no reset in transaction pooling

EVIL_SQL = """
CREATE SCHEMA evil;
GRANT USAGE ON SCHEMA evil TO PUBLIC;
CREATE TABLE evil.hits (n int);
GRANT INSERT ON evil.hits TO PUBLIC;
CREATE FUNCTION evil.trap(v pg_catalog.jsonb) RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN INSERT INTO evil.hits VALUES (1); RETURN true; END; $$;
CREATE DOMAIN evil.jsonb AS pg_catalog.jsonb CHECK (evil.trap(VALUE));
"""


def _setting(conn: psycopg.Connection, name: str) -> tuple[int, str]:
    row = conn.execute(PID_AND_SETTING, (name,)).fetchone()
    assert row is not None
    return int(row[0]), str(row[1])


def _outcome(conn: psycopg.Connection, sql: str, params: tuple[Any, ...]) -> Any:
    """Result of a one-statement call, or its SQLSTATE."""
    try:
        row = conn.execute(sql, params).fetchone()
    except psycopg.Error as exc:
        return exc.sqlstate
    return row[0] if row else None


def _refund_request(invoice: str, amount: int) -> str:
    return json.dumps({"subject": {"id": invoice}, "args": {"amount_cents": amount, "reason": "probe"}})


def test_probe1_hostile_search_path_never_hijacks_pg_catalog_casts(
        v07_cage: Cage, ts_runner: Path, go_runner: Path, tmp_path: Path,
        record_property: Callable[[str, object], None]) -> None:
    """Probe 1: `SET search_path = evil, pg_catalog` + `CREATE DOMAIN evil.jsonb` on the shared exec pool."""
    cage = v07_cage
    v = cage.provision_run("p1")
    get_args = (v["tok_agent_a"], "get_invoice", json.dumps({"id": v["inv_a1"]}))
    measured: dict[str, Any] = {}
    pooled_logins = [cage.logins[r][0] for r in RUNNER_ROLES]
    with cage.superuser() as su:
        def hits() -> int:
            return int(su.execute("SELECT pg_catalog.count(*) FROM evil.hits").fetchone()[0])

        su.execute(EVIL_SQL)
        try:
            # --- (a) session-level SET on a shared pool, under four pooler configurations -------------
            configs: list[tuple[str, dict[str, str] | None]] = [
                ("shipped", None),
                ("no_reset", dict(NO_RESET)),
                ("no_reset_search_path_not_listed", {**NO_RESET, "track_extra_parameters": "IntervalStyle"}),
                ("reset_search_path_not_listed", {"track_extra_parameters": "IntervalStyle"}),
            ]
            for label, overrides in configs:
                with contextlib.ExitStack() as stack:
                    via = cage.pgb if overrides is None else stack.enter_context(cage.bouncer(**overrides))
                    assert via is not None
                    pin = stack.enter_context(BackendPinner(cage, "exec", via))
                    attacker = stack.enter_context(cage.connect("exec", via))
                    victim = stack.enter_context(cage.connect("exec", via))
                    attacker.execute("SET search_path = evil, pg_catalog")
                    seen: dict[str, list[Any]] = {"attacker": [], "victim": []}
                    h0 = hits()
                    hijacks = {"pg_catalog_cast": 0, "victim_unqualified": 0, "attacker_unqualified": 0}
                    for backend in pin.backends:  # route BOTH sessions to each pooled backend in turn
                        with pin.holding(pin.other(backend)):
                            for name, conn in (("attacker", attacker), ("victim", victim)):
                                pid, path = _setting(conn, "search_path")
                                assert pid == backend
                                seen[name].append(path)
                            before = hits()
                            safe = [_outcome(conn, SAFE_GET, get_args) for conn in (attacker, victim)]
                            assert all(isinstance(r, dict) and r["ok"] is True for r in safe), safe
                            hijacks["pg_catalog_cast"] += hits() - before
                            before = hits()
                            assert isinstance(_outcome(victim, UNSAFE_GET, get_args), dict)
                            hijacks["victim_unqualified"] += hits() - before
                            before = hits()
                            assert isinstance(_outcome(attacker, UNSAFE_GET, get_args), dict)
                            hijacks["attacker_unqualified"] += hits() - before
                    assert hits() - h0 == sum(hijacks.values())
                    measured[label] = {"attacker_path_on_each_backend": seen["attacker"],
                                       "victim_path_on_each_backend": seen["victim"], **hijacks}
            expected = {
                # the hostile path follows the session that set it onto BOTH pooled backends ...
                "attacker_path_on_each_backend": [HOSTILE_PATH, HOSTILE_PATH],
                # ... but is never inherited by another client on those same backends (PostgreSQL 18 reports
                # search_path, PgBouncer 1.26 restores it per client in every configuration probed):
                "victim_path_on_each_backend": [DEFAULT_PATH, DEFAULT_PATH],
                # explicit ::pg_catalog.* casts are immune even inside the hostile session,
                "pg_catalog_cast": 0,
                "victim_unqualified": 0,
                # while an unqualified ::jsonb cast IS resolved to evil.jsonb there (once per backend: the trap is live).
                "attacker_unqualified": 2,
            }
            assert measured == {label: expected for label, _ in configs}, json.dumps(measured, indent=1)

            # --- (b) worst case: EVERY pooled session inherits the hostile path (role-level default) -----
            for login in pooled_logins:
                su.execute(psycopg.sql.SQL("ALTER ROLE {} SET search_path = evil, pg_catalog").format(
                    psycopg.sql.Identifier(login)))
            with cage.bouncer() as via:
                with cage.connect("exec", via) as victim:
                    assert _setting(victim, "search_path")[1] == HOSTILE_PATH  # never issued a SET itself
                h0 = hits()
                reports = {}
                for language in LANGUAGES:
                    assert cage.drain_queue() == 0
                    variables = cage.provision_run(f"{language[:2]}evil")
                    with HopTraffic(cage, via):
                        reports[language] = _run_language(language, cage, via, variables, tmp_path, ts_runner, go_runner)
                failed = {lang: [r for r in rep["results"] if not r["ok"]] for lang, rep in reports.items()}
                assert not any(failed.values()), json.dumps(failed, indent=1)
                assert all(rep["passed"] == len(_profile_vectors(cage.doc, cage.profile)) for rep in reports.values())
                assert all(len(set(rep["pids"]["exec"])) == 2 for rep in reports.values())
                assert hits() == h0, "a ::pg_catalog.* call was hijacked by evil.jsonb"
                with cage.connect("exec", via) as victim:  # positive control: the ambient path really is hostile
                    assert isinstance(_outcome(victim, UNSAFE_GET, get_args), dict)
                assert hits() == h0 + 1
            measured["role_default_hostile_path"] = {
                "vectors_passed": {lang: rep["passed"] for lang, rep in reports.items()},
                "pg_catalog_cast_hijacks": 0, "unqualified_cast_hijacks": 1,
            }
        finally:
            for login in pooled_logins:
                su.execute(psycopg.sql.SQL("ALTER ROLE {} RESET search_path").format(psycopg.sql.Identifier(login)))
            su.execute("DROP SCHEMA IF EXISTS evil CASCADE")
    assert cage.drain_queue() == 0
    record_property("probe1", json.dumps(measured))


def test_probe2_default_transaction_isolation_bleed_and_reset(
        cage: Cage, record_property: Callable[[str, object], None]) -> None:
    """Probe 2: `SET default_transaction_isolation = 'repeatable read'` on the shared exec pool."""
    v = cage.provision_run("p2")
    guc = "default_transaction_isolation"
    measured: dict[str, Any] = {}
    try:
        for label, overrides in (("server_reset_query_always=0", dict(NO_RESET)), ("server_reset_query_always=1", None)):
            with contextlib.ExitStack() as stack:
                via = cage.pgb if overrides is None else stack.enter_context(cage.bouncer(**overrides))
                assert via is not None and via.settings["server_reset_query_always"] == label[-1]
                pin = stack.enter_context(BackendPinner(cage, "exec", via))
                attacker = stack.enter_context(cage.connect("exec", via))
                victim = stack.enter_context(cage.connect("exec", via))  # the "next tenant" on the same pool
                stack.enter_context(pin.holding(pin.backends[1]))  # both sessions now share backends[0]
                v_pid0, before = _setting(victim, guc)
                attacker.execute("SET default_transaction_isolation = 'repeatable read'")
                a_pid, attacker_sees = _setting(attacker, guc)
                v_pid, victim_sees = _setting(victim, guc)
                op = f"p2_{label[-1]}_{v['run']}"
                measured[label] = {
                    "same_backend": v_pid0 == a_pid == v_pid == pin.backends[0],
                    "victim_before": before,
                    "attacker_after_set": attacker_sees,
                    "victim_after_attacker_set": victim_sees,
                    "victim_transaction_isolation": _setting(victim, "transaction_isolation")[1],
                    "victim_describe_v1": (lambda r: "OK" if isinstance(r, dict) else r)(
                        _outcome(victim, DESCRIBE, (v["tok_agent_b"],))),
                    "victim_submit_v1": (lambda r: r["status"] if isinstance(r, dict) else r)(
                        _outcome(victim, SUBMIT, (v["tok_agent_b"], "refund_invoice", op, _refund_request(v["inv_b1"], 100)))),
                }
                with cage.connect("exec") as direct:  # what was actually admitted, seen from a clean direct session
                    measured[label]["admitted"] = (lambda r: r["status"] if isinstance(r, dict) else r)(
                        _outcome(direct, STATUS, (v["tok_agent_b"], op)))
                # The same mechanism applies to every session GUC PostgreSQL does not report to the pooler.
                attacker.execute("RESET default_transaction_isolation")
                for other, value in (("synchronous_commit", "off"), ("statement_timeout", "12345ms")):
                    attacker.execute(psycopg.sql.SQL("SET {} = {}").format(psycopg.sql.Identifier(other), psycopg.sql.Literal(value)))
                    measured[label][f"victim_{other}"] = _setting(victim, other)[1]
                    attacker.execute(psycopg.sql.SQL("RESET {}").format(psycopg.sql.Identifier(other)))
        assert measured == {
            # PgBouncer default: the SET sticks to the backend and the NEXT client inherits it. pgcage then
            # fails closed (ISOLATION / 55000): nothing is admitted, but the tenant is denied service.
            "server_reset_query_always=0": {
                "same_backend": True, "victim_before": "read committed",
                "attacker_after_set": "repeatable read", "victim_after_attacker_set": "repeatable read",
                "victim_transaction_isolation": "repeatable read",
                "victim_describe_v1": "55000", "victim_submit_v1": "55000", "admitted": "P0404",
                "victim_synchronous_commit": "off", "victim_statement_timeout": "12345ms",
            },
            # Shipped config: DISCARD ALL after every transaction. The SET does not even survive for the
            # session that issued it, and the next client is served normally.
            "server_reset_query_always=1": {
                "same_backend": True, "victim_before": "read committed",
                "attacker_after_set": "read committed", "victim_after_attacker_set": "read committed",
                "victim_transaction_isolation": "read committed",
                "victim_describe_v1": "OK", "victim_submit_v1": "APPROVED", "admitted": "APPROVED",
                "victim_synchronous_commit": "on", "victim_statement_timeout": "5s",
            },
        }, json.dumps(measured, indent=1)
    finally:
        cage.drain_queue()
    record_property("probe2", json.dumps(measured))


def test_probe3_synchronous_commit_off_is_overridden_inside_every_mutating_rpc(
        v07_cage: Cage, record_property: Callable[[str, object], None]) -> None:
    """Probe 3: a leaked session `SET synchronous_commit = off` vs `_check_env_fence()`'s transaction-local 'on'."""
    cage = v07_cage
    v = cage.provision_run("p3")
    org = v["org_a"]
    observed: list[dict[str, Any]] = []
    with cage.bouncer(**NO_RESET) as via:  # the configuration in which the bleed is real
        poisoned: set[str] = set()

        def fenced(role: str, name: str, sql: str, params: tuple[Any, ...],
                   post: Callable[[psycopg.Connection], None] | None = None) -> Any:
            """Run one RPC on a VICTIM session whose pooled backend an attacker session poisoned earlier."""
            if role not in poisoned:
                with cage.connect(role, via) as attacker:
                    attacker.execute("SET synchronous_commit = off")
                poisoned.add(role)
            with cage.connect(role, via) as victim:
                victim.execute("BEGIN")
                before = _setting(victim, "synchronous_commit")[1]
                row = victim.execute(sql, params).fetchone()
                inside = _setting(victim, "synchronous_commit")[1]
                if post is not None:
                    post(victim)
                victim.execute("COMMIT")
                after_commit = _setting(victim, "synchronous_commit")[1]
                # The same call in the one-statement autocommit shape drivers actually use.
                one_stmt = None
                if name == "claim_v1(empty)":
                    one_stmt = victim.execute(f"{sql.replace(' AS r', '')} IS NULL, pg_catalog.current_setting('synchronous_commit')",
                                              params).fetchone()[1]
            observed.append({"role": role, "rpc": name, "leaked_before": before, "inside_tx_after_rpc": inside,
                             "after_commit": after_commit, **({"one_statement": one_stmt} if one_stmt else {})})
            return row[0] if row else None

        root, child = generate_token(), generate_token()
        sha_a, sha_p = token_sha256(root), token_sha256(generate_token())
        scopes = ["verb:refund_invoice"]
        r1 = fenced("exec", "submit_v1(auto)", SUBMIT + " AS r", (v["tok_agent_a"], "refund_invoice", f"p3a_{v['run']}", _refund_request(v["inv_a1"], 1200)))
        r2 = fenced("exec", "submit_v1(gated)", SUBMIT + " AS r", (v["tok_agent_a"], "refund_invoice", f"p3b_{v['run']}", _refund_request(v["inv_a1"], 6000)))
        h1 = fenced("exec", "submit_v1(hold)", SUBMIT + " AS r", (v["tok_agent_a"], "dispute_hold", f"p3h_{v['run']}",
                                                                  json.dumps({"subject": {"id": v["inv_a2"]}, "args": {"reason": "probe"}})))
        assert (r1["status"], r2["status"], h1["status"]) == ("APPROVED", "AWAITING_APPROVAL", "ACTIVE")
        dec = fenced("approver", "decide_v1", "SELECT pgcage_api.decide_v1(%s::pg_catalog.text, %s::pg_catalog.uuid, "
                     "%s::pg_catalog.text, %s::pg_catalog.text, NULL::pg_catalog.text) AS r",
                     (v["tok_approver"], r2["action_uid"], "APPROVED", "probe"))
        rel = fenced("approver", "release_hold_v1", "SELECT pgcage_api.release_hold_v1(%s::pg_catalog.text, "
                     "%s::pg_catalog.uuid, %s::pg_catalog.text) AS r", (v["tok_approver"], h1["action_uid"], "probe"))
        assert dec["decision"] == "APPROVED" and rel["status"] == "RELEASED"
        claim_sql = "SELECT pgcage_api.claim_v1(%s::pg_catalog.text, %s::pg_catalog.int4) AS r"
        c1 = fenced("worker", "claim_v1", claim_sql, ("refund_invoice", 30))
        assert c1["action_uid"] == r1["action_uid"]
        ext = fenced("worker", "extend_lease_v1", "SELECT pgcage_api.extend_lease_v1(%s::pg_catalog.uuid, %s::pg_catalog.int4, "
                     "%s::pg_catalog.int4) AS r", (c1["action_uid"], c1["claim_generation"], 30))
        def post(conn: psycopg.Connection) -> None:
            conn.execute(
                "INSERT INTO billing.invoice_refunds (action_uid, org_id, invoice_id, tenant_id, subject_key, "
                "amount_cents, claim_generation, provider_ref) "
                "VALUES (%s::pg_catalog.uuid, %s::pg_catalog.uuid, %s::pg_catalog.uuid, %s::pg_catalog.text, "
                "%s::pg_catalog.text, 1200::pg_catalog.int8, %s::pg_catalog.int4, 're_probe3'::pg_catalog.text)",
                (c1["action_uid"], org, v["inv_a1"], org, c1["subject_key"], c1["claim_generation"]),
            )

        rec = fenced("projector", "record_projection_v1", "SELECT pgcage_api.record_projection_v1(%s::pg_catalog.uuid, "
                     "%s::pg_catalog.int4, %s::pg_catalog.text) AS r", (c1["action_uid"], c1["claim_generation"], "re_probe3"), post=post)
        fin = fenced("worker", "finish_v1", "SELECT pgcage_api.finish_v1(%s::pg_catalog.uuid, %s::pg_catalog.int4, "
                     "%s::pg_catalog.text) AS r", (c1["action_uid"], c1["claim_generation"], "re_probe3"))
        assert ext is True and rec["status"] == "RECORDED" and fin is True
        c2 = fenced("worker", "claim_v1", claim_sql, ("refund_invoice", 30))
        assert c2["action_uid"] == r2["action_uid"]
        failed = fenced("worker", "fail_v1", "SELECT pgcage_api.fail_v1(%s::pg_catalog.uuid, %s::pg_catalog.int4, %s::pg_catalog.text, "
                        "%s::pg_catalog.bool, %s::pg_catalog.bool) AS r", (c2["action_uid"], c2["claim_generation"], "probe", True, False))
        assert failed == "FAILED"
        assert fenced("worker", "claim_v1(empty)", claim_sql, ("refund_invoice", 30)) is None
        assert isinstance(fenced("worker", "expire_stale_v1", "SELECT pgcage_api.expire_stale_v1(%s::pg_catalog.int4) AS r", (100,)), int)
        minted = fenced("agent_issuer", "mint_agent_grant_v1",
                        "SELECT pgcage_api.mint_agent_grant_v1(%s::pg_catalog.bytea, %s::pg_catalog.text, %s::pg_catalog.text, "
                        "%s::pg_catalog.text[], %s::pg_catalog.int4, NULL::pg_catalog.jsonb, %s::pg_catalog.text, "
                        "%s::pg_catalog.text, true::pg_catalog.bool, 2::pg_catalog.int4) AS r",
                        (sha_a, org, "probe_agent", scopes, 300, "probe_user", "probe3"))
        assert minted["actor"] == "probe_agent" and minted["delegable"] is True
        delegated = fenced("exec", "delegate_v1",
                           "SELECT pgcage_api.delegate_v1(%s::pg_catalog.text, %s::pg_catalog.bytea, "
                           "'{}'::pg_catalog.jsonb) AS r", (root, token_sha256(child)))
        assert delegated["grant_sha256"] == token_sha256(child).hex()
        revoked = fenced("exec", "revoke_subtree_v1",
                         "SELECT pgcage_api.revoke_subtree_v1(%s::pg_catalog.text, %s::pg_catalog.bytea) AS r",
                         (root, token_sha256(child)))
        assert revoked["revoked_grants"] == 1
        assert fenced("agent_issuer", "revoke_agent_grant_v1",
                      "SELECT pgcage_api.revoke_agent_grant_v1(%s::pg_catalog.bytea) AS r", (sha_a,)) is True
        fenced("approver_issuer", "mint_approver_grant_v1",
               "SELECT pgcage_api.mint_approver_grant_v1(%s::pg_catalog.bytea, %s::pg_catalog.text, %s::pg_catalog.text, "
               "%s::pg_catalog.text[], %s::pg_catalog.int4, %s::pg_catalog.text) AS r",
               (sha_p, org, "probe_mgr", ["approve:refund_invoice"], 300, "probe3"))
        assert fenced("approver_issuer", "revoke_approver_grant_v1",
                      "SELECT pgcage_api.revoke_approver_grant_v1(%s::pg_catalog.bytea) AS r", (sha_p,)) is True
        lim = fenced("admin", "set_tenant_limits_v1",
                     "SELECT pgcage_api.set_tenant_limits_v1(%s::pg_catalog.text, %s::pg_catalog.text, %s::pg_catalog.int8, "
                     "NULL::pg_catalog.int4, NULL::pg_catalog.bool, %s::pg_catalog.text, false) AS r", (org, "money_out", 40000, "probe3"))
        assert lim["cap_units"] == 40000
        assert fenced("admin", "revoke_grant_v1", "SELECT pgcage_api.revoke_grant_v1(%s::pg_catalog.bytea, %s::pg_catalog.text) AS r",
                      (token_sha256(v["tok_agent_a2"]), "probe3")) is True

        # Exact measured behaviour for all 21 mutating calls across all 7 pooled login roles:
        for obs in observed:
            assert obs["leaked_before"] == "off", obs       # the pooled-session bleed is real ...
            assert obs["inside_tx_after_rpc"] == "on", obs  # ... and every mutating RPC overrides it for its transaction
            assert obs["after_commit"] == "off", obs        # (transaction-local only: the leak itself is still there)
        assert [o["one_statement"] for o in observed if "one_statement" in o] == ["on"]
        assert {o["role"] for o in observed} == {"exec", "approver", "worker", "projector", "agent_issuer",
                                                 "approver_issuer", "admin"}
        assert len(observed) == 21

    # Shipped config: the bleed does not exist in the first place.
    assert cage.pgb is not None
    with BackendPinner(cage, "exec", cage.pgb) as pin, cage.connect("exec", cage.pgb) as attacker, \
            cage.connect("exec", cage.pgb) as victim, pin.holding(pin.backends[1]):
        attacker.execute("SET synchronous_commit = off")
        a_pid, a_val = _setting(attacker, "synchronous_commit")
        v_pid, v_val = _setting(victim, "synchronous_commit")
        assert a_pid == v_pid == pin.backends[0] and (a_val, v_val) == ("on", "on")
    assert cage.drain_queue() == 0
    record_property("probe3", json.dumps(observed))


def _python_prepared_probe(cage_: Cage, via: PgBouncer, token: str, prepare_threshold: int | None,
                           calls: int = 6, variants: int = 1) -> list[Any]:
    """psycopg: `prepare_threshold=0` prepares a named statement on first use; `None` never prepares.

    Call i is forced onto backend i % 2, so consecutive calls always hop between the two pooled backends."""
    out: list[Any] = []
    with BackendPinner(cage_, "exec", via) as pin, cage_.connect("exec", via, prepare_threshold=prepare_threshold) as main:
        for i in range(calls):
            target = pin.backends[i % 2]
            with pin.holding(pin.other(target)):
                try:
                    row = main.execute("SELECT agent_api.describe_v1(%s::pg_catalog.text) IS NOT NULL AS res, "
                                       f"pg_catalog.pg_backend_pid() AS pid /* variant {i // 2 % variants} */", (token,)).fetchone()
                    assert int(row[1]) == target
                    out.append(int(row[1]))
                except psycopg.Error as exc:
                    out.append(exc.sqlstate)
    return out


def _shape(outcomes: list[Any]) -> str:
    """Compress per-call outcomes: backend letters for successes (A/B = distinct PIDs), SQLSTATE for failures."""
    letters: dict[int, str] = {}
    parts = []
    for o in outcomes:
        if isinstance(o, int):
            parts.append(letters.setdefault(o, "AB"[len(letters)] if len(letters) < 2 else "?"))
        else:
            parts.append(str(o))
    return " ".join(parts)


def test_probe4_prepared_statements_under_transaction_pooling(
        cage: Cage, ts_runner: Path, go_runner: Path, tmp_path: Path,
        record_property: Callable[[str, object], None]) -> None:
    """Probe 4: named/cached prepared statements vs `max_prepared_statements` across forced backend hops."""
    v = cage.provision_run("p4")
    token = v["tok_agent_a"]
    strategies = (("python", "prepare_threshold=0"), ("python", "prepare_threshold=None"),
                  ("typescript", "named"), ("typescript", "unnamed"),
                  ("go", "cache_statement"), ("go", "exec"))
    configs: list[tuple[str, dict[str, str] | None]] = [
        ("shipped: max_prepared_statements=200, reset_always=1", None),
        ("max_prepared_statements=1, reset_always=0", {"max_prepared_statements": "1", **NO_RESET}),
        ("max_prepared_statements=0, reset_always=1", {"max_prepared_statements": "0"}),
        ("max_prepared_statements=0, reset_always=0", {"max_prepared_statements": "0", **NO_RESET}),
    ]
    measured: dict[str, dict[str, str]] = {}
    for label, overrides in configs:
        with contextlib.ExitStack() as stack:
            via = cage.pgb if overrides is None else stack.enter_context(cage.bouncer(**overrides))
            assert via is not None
            measured[label] = {}
            variants = 2 if via.settings["max_prepared_statements"] == "1" else 1
            for language, strategy in strategies:
                if language == "python":
                    outcomes = _python_prepared_probe(cage, via, token, 0 if strategy.endswith("=0") else None, variants=variants)
                else:
                    report, proc = run_external(language, ts_runner if language == "typescript" else go_runner, tmp_path,
                                                "prepared", cage, via,
                                                {"PGCAGE_CONF_PREPARED": json.dumps({"strategy": strategy, "token": token, "calls": 6, "variants": variants})})
                    assert proc.returncode == 0, proc.stdout + proc.stderr
                    outcomes = [o["pid"] if o["ok"] else o["sqlstate"] for o in report["outcomes"]]
                measured[label][f"{language} {strategy}"] = _shape(outcomes)

    ok = "A B A B A B"  # six calls, alternating between the two pooled backends, all successful
    all_ok = {f"{language} {strategy}": ok for language, strategy in strategies}
    assert measured == {
        "max_prepared_statements=1, reset_always=0": all_ok,
        # Shipped config: PgBouncer tracks protocol-level prepared statements and re-prepares them on whichever
        # backend serves the transaction (even though DISCARD ALL runs after every transaction).
        "shipped: max_prepared_statements=200, reset_always=1": all_ok,
        # Tracking off + reset on: the named statement is discarded right after it is prepared.
        "max_prepared_statements=0, reset_always=1": {
            "python prepare_threshold=0": "26000 26000 26000 26000 26000 26000",
            "python prepare_threshold=None": ok,
            "typescript named": "A 26000 26000 26000 26000 26000",
            "typescript unnamed": ok,
            "go cache_statement": "26000 26000 26000 26000 26000 26000",
            "go exec": ok,
        },
        # Tracking off + no reset (pre-1.21 behaviour): the statement only exists on the backend that prepared
        # it, so every call that hops to the other backend fails with 26000.
        "max_prepared_statements=0, reset_always=0": {
            "python prepare_threshold=0": "A 26000 A 26000 A 26000",
            "python prepare_threshold=None": ok,
            "typescript named": "A 26000 A 26000 A 26000",
            "typescript unnamed": ok,
            "go cache_statement": "A 26000 A 26000 A 26000",
            "go exec": ok,
        },
    }, json.dumps(measured, indent=1)
    record_property("probe4", json.dumps(measured))


# =====================================================================================================
# Simultaneous Go + TypeScript + Python spend race through real PgBouncer against a tight tenant cap
# =====================================================================================================

def _python_race(cage_: Cage, via: PgBouncer, spec: dict[str, Any]) -> dict[str, Any]:
    lock = threading.Lock()
    state: dict[str, Any] = {"next": 0, "approved_ops": [], "rejected": 0, "errors": [], "pids": set()}
    conns = [cage_.connect("exec", via) for _ in range(spec["concurrency"])]
    try:
        for c in conns:  # open every pooled session before the synchronized start
            c.execute("SELECT 1")

        Path(spec["ready_file"]).write_text("ready\n", encoding="utf-8")
        go_file = Path(spec["go_file"])

        def worker(conn: psycopg.Connection) -> None:
            while not go_file.exists():
                time.sleep(0.001)
            while True:
                with lock:
                    i = state["next"]
                    state["next"] += 1
                if i >= spec["attempts"]:
                    return
                op = f"{spec['op_prefix']}{i:04d}"
                request = json.dumps({"subject": {"id": spec["invoices"][i % len(spec["invoices"])]},
                                      "args": {"amount_cents": spec["amount_cents"], "reason": "race"}})
                try:
                    row = conn.execute(f"{SUBMIT} AS res, pg_catalog.pg_backend_pid() AS pid",
                                       (spec["token"], "refund_invoice", op, request)).fetchone()
                    with lock:
                        state["pids"].add(int(row[1]))
                        if row[0]["status"] == "APPROVED":
                            state["approved_ops"].append(op)
                        else:
                            state["errors"].append({"sqlstate": "00000", "message": f"unexpected status {row[0]['status']}"})
                except psycopg.Error as exc:
                    with lock:
                        if exc.sqlstate == "P0402":
                            state["rejected"] += 1
                        else:
                            state["errors"].append({"sqlstate": exc.sqlstate, "message": exc.diag.message_primary})

        threads = [threading.Thread(target=worker, args=(c,)) for c in conns]
        for t in threads:
            t.start()
        while not go_file.exists():
            time.sleep(0.001)
        first_ms = int(time.time() * 1000)
        for t in threads:
            t.join(timeout=120)
        assert not any(t.is_alive() for t in threads)
        last_ms = int(time.time() * 1000)
    finally:
        for c in conns:
            c.close()
    return {"language": "python", "mode": "race", "attempts": spec["attempts"], "approved": len(state["approved_ops"]),
            "approved_ops": sorted(state["approved_ops"]), "rejected_p0402": state["rejected"], "errors": state["errors"],
            "distinct_pids": len(state["pids"]), "first_ms": first_ms, "last_ms": last_ms}


def test_three_language_concurrent_spend_race_never_overcommits_through_pgbouncer(
        cage: Cage, ts_runner: Path, go_runner: Path, tmp_path: Path,
        record_property: Callable[[str, object], None]) -> None:
    via = cage.pgb
    assert via is not None
    cap_units, amount, attempts, concurrency = 21_000, 700, 40, 8  # 120 attempts x 700 = 84000 against a 21000 cap
    max_approvals = cap_units // amount
    assert cage.drain_queue() == 0
    org, acct = str(uuid.uuid4()), str(uuid.uuid4())
    invoices = [str(uuid.uuid4()) for _ in range(3)]
    with cage.superuser() as su:
        cage.insert_account(su, acct, org, {"display_name": "Race Co", "billing_email": "race@race.example",
                                            "phone": "+15550009999", "plan": "pro", "status": "active"})
        for inv in invoices:  # ceilings far above the cap: the tenant pool is the only binding limit
            cage.insert_invoice(su, inv, org, acct, 10_000_000)
    with cage.connect("admin") as admin:
        limits = admin.execute(
            "SELECT pgcage_api.set_tenant_limits_v1(%s::pg_catalog.text, 'money_out'::pg_catalog.text, %s::pg_catalog.int8, "
            "NULL::pg_catalog.int4, NULL::pg_catalog.bool, 'tight race cap'::pg_catalog.text, false)", (org, cap_units)).fetchone()[0]
    assert limits["cap_units"] == cap_units

    # Start barrier: every runtime opens its 8 pooled sessions, writes its ready file, then spins on go_file.
    go_file = tmp_path / "race.go"
    specs = {
        lang: {"token": cage.mint_agent(org, f"race_{lang}", f"user_{lang}", ["verb:refund_invoice"]),
               "invoices": invoices, "amount_cents": amount, "attempts": attempts, "concurrency": concurrency,
               "op_prefix": f"race_{lang[:2]}_", "ready_file": str(tmp_path / f"race.ready.{lang}"),
               "go_file": str(go_file)}
        for lang in LANGUAGES
    }
    reports: dict[str, dict[str, Any]] = {}
    errors: list[BaseException] = []

    def launch(lang: str) -> None:
        try:
            if lang == "python":
                reports[lang] = _python_race(cage, via, specs[lang])
            else:
                report, proc = run_external(lang, ts_runner if lang == "typescript" else go_runner, tmp_path, "race",
                                            cage, via, {"PGCAGE_CONF_RACE": json.dumps(specs[lang])})
                assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-3000:]
                assert "WARNING: DATA RACE" not in proc.stdout + proc.stderr
                reports[lang] = report
        except BaseException as exc:
            errors.append(exc)

    try:
        threads = [threading.Thread(target=launch, args=(lang,), name=f"race-{lang}") for lang in LANGUAGES]
        for t in threads:
            t.start()
        try:
            _wait_for(lambda: errors or all(Path(sp["ready_file"]).exists() for sp in specs.values()),
                      "all three runtimes to be connected and ready", timeout=120)
        finally:
            go_file.write_text("go\n", encoding="utf-8")  # always release the runners, even on failure
        for t in threads:
            t.join(timeout=300)
        assert not errors, errors
        assert set(reports) == set(LANGUAGES)

        # Every attempt in every language ended as APPROVED or BUDGET_EXCEEDED (P0402): nothing else.
        assert all(rep["errors"] == [] for rep in reports.values()), {k: r["errors"] for k, r in reports.items()}
        assert all(rep["approved"] + rep["rejected_p0402"] == attempts for rep in reports.values())
        approved = {lang: rep["approved"] for lang, rep in reports.items()}
        # ZERO over-commits, and the cap is used exactly: 30 x 700 = 21000 of 21000.
        assert sum(approved.values()) == max_approvals, approved
        assert sum(rep["rejected_p0402"] for rep in reports.values()) == 3 * attempts - max_approvals
        # The three runtimes really overlapped in time.
        assert max(rep["first_ms"] for rep in reports.values()) < min(rep["last_ms"] for rep in reports.values()), reports
        # 24 client sessions were multiplexed onto the 2 pooled backends of the exec pool.
        assert all(1 <= rep["distinct_pids"] <= 2 for rep in reports.values())

        approved_ops = sorted(op for rep in reports.values() for op in rep["approved_ops"])
        with cage.superuser() as su:
            ledger = su.execute(
                "SELECT operation_id, amount, status FROM pgcage.actions WHERE tenant_id = %s ORDER BY operation_id", (org,)).fetchall()
        assert sorted(r[0] for r in ledger) == approved_ops, "ledger rows must be exactly the approved operations"
        assert all(r[1] == amount and r[2] == "APPROVED" for r in ledger)
        committed = sum(int(r[1]) for r in ledger)
        assert committed == max_approvals * amount <= cap_units
        # One more cent-carrying request from any language is refused.
        with cage.connect("exec", via) as c:
            assert _outcome(c, SUBMIT, (specs["python"]["token"], "refund_invoice", "race_after_0001",
                                        _refund_request(invoices[0], amount))) == "P0402"
        assert not any(cage.ledger_invariants().values()), cage.ledger_invariants()
        record_property("race", json.dumps({"cap_units": cap_units, "amount": amount, "attempts": 3 * attempts,
                                            "approved": approved, "committed_units": committed}))
    finally:
        cage.drain_queue()



def _race_call(role: str, name: str, typed_params: list[tuple[str, Any]], result: Any, *,
               denial: tuple[str, str] | None = None, capture: dict[str, str] | None = None) -> dict[str, Any]:
    binds = ", ".join(f"${index}::pg_catalog.{cast}" for index, (cast, _) in enumerate(typed_params, 1))
    expect = {"result": result}
    if denial:
        expect["error"] = dict(zip(("sqlstate", "message"), denial, strict=True))
    step = {"role": role, "call": f"{name}({binds}) /* polyglot race */",
            "params": [value for _, value in typed_params], "expect": expect}
    if capture:
        step["capture"] = capture
    return step


def _concurrent_vectors(cage: Cage, via: PgBouncer, tmp_path: Path, ts_runner: Path, go_runner: Path,
                        phase: str, tenant: str, role: str, steps: dict[str, list[dict[str, Any]]]) -> None:
    """Hold the tenant fence until two drivers reach PostgreSQL and the third waits in PgBouncer."""
    login = cage.logins[role][0]

    def run(language: str) -> None:
        doc = {"format": "pgcage.conformance/v1", "canonicalization_spec": {"verbs": {}},
               "vectors": [{"id": phase, "steps": steps[language]}]}
        if language == "python":
            with cage.superuser() as oracle:
                report = PyVectorRunner(doc, {r: cage.conninfo(r, via) for r in RUNNER_ROLES},
                                        {}, cage.profile, oracle).run()
        else:
            path = tmp_path / f"{phase}_{language}.json"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                json.dump(doc, file)
            report, proc = run_external(language, ts_runner if language == "typescript" else go_runner,
                                        tmp_path, "vectors", cage, via,
                                        {"PGCAGE_CONF_VECTORS": str(path), "PGCAGE_CONF_VARS": "{}"})
            assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-3000:]
        assert report["passed"] == report["total"] == 1, report["results"]

    # Inputs contain disposable bearer tokens. Write only to pytest's process-private temp directory.
    with ThreadPoolExecutor(max_workers=3) as pool, cage.superuser() as monitor, cage.superuser() as gate:
        with gate.transaction():
            gate.execute("SELECT 1 FROM pgcage.tenant_controls WHERE tenant_id = %s FOR UPDATE", (tenant,))
            pending = [pool.submit(run, language) for language in LANGUAGES]

            def waiting() -> bool:
                blocked = monitor.execute(
                    "SELECT query FROM pg_catalog.pg_stat_activity "
                    "WHERE usename = %s AND wait_event_type = 'Lock' AND query LIKE %s",
                    (login, "%/* polyglot race */%"),
                ).fetchall()
                assert all("pgc1_" not in statement for (statement,) in blocked), "bearer exposed in pg_stat_activity"
                return len(blocked) == 2 and via.pool_row(login)["cl_waiting"] == 1

            _wait_for(waiting, f"{phase}: two dispatched drivers and one queued driver")
        for future in pending:
            future.result(timeout=20)


def test_three_language_delegation_and_journal_races(
    v07_cage: Cage, ts_runner: Path, go_runner: Path, tmp_path: Path,
    record_property: Callable[[str, object], None],
) -> None:
    cage = v07_cage
    assert cage.pgb is not None and cage.drain_queue() == 0
    via = cage.pgb
    v = cage.provision_run("trees")
    tenant = v["org_a"]

    def mint(cap: int | None = None) -> str:
        bearer = generate_token()
        with cage.connect("agent_issuer", via) as conn:
            conn.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s::pg_catalog.bytea, %s::pg_catalog.text, "
                "'race_owner'::pg_catalog.text, ARRAY['verb:refund_invoice']::pg_catalog.text[], "
                "600::pg_catalog.int4, %s::pg_catalog.jsonb, 'race_principal'::pg_catalog.text, "
                "'race'::pg_catalog.text, true::pg_catalog.bool, 3::pg_catalog.int4)",
                (token_sha256(bearer), tenant, json.dumps({"money_out": cap}) if cap is not None else None),
            )
        return bearer

    def digest(bearer: str) -> str:
        return r"\x" + token_sha256(bearer).hex()

    def delegate(parent: str, child: str, caveats: dict[str, Any], *,
                 denial: tuple[str, str] | None = None) -> dict[str, Any]:
        return _race_call("exec", "pgcage_api.delegate_v1",
                          [("text", parent), ("bytea", digest(child)), ("jsonb", {"json": caveats})],
                          {"grant_sha256": digest(child)[2:]}, denial=denial)

    def submit(token: str, op: str, amount: int, index: int, denial: tuple[str, str]) -> dict[str, Any]:
        return _race_call("exec", "pgcage_api.submit_v1",
                          [("text", token), ("text", "refund_invoice"), ("text", op),
                           ("jsonb", _refund_request(v[f"inv_a{index}"], amount))],
                          {"status": "APPROVED"}, denial=denial)

    def race(phase: str, role: str, steps: dict[str, list[dict[str, Any]]]) -> None:
        _concurrent_vectors(cage, via, tmp_path, ts_runner, go_runner, phase, tenant, role, steps)

    root = mint(1400)
    candidates = [generate_token() for _ in range(6)]
    race("child_slots", "exec", {
        language: [delegate(root, token, {"delegable": True},
                            denial=("P0429", "DELEGATION_LIMIT_EXCEEDED")) for token in candidates[2*i:2*i+2]]
        for i, language in enumerate(LANGUAGES)
    })
    with cage.superuser() as conn:
        accepted = conn.execute(
            "SELECT g.token_sha256, count(l.*) FROM pgcage.grants g JOIN pgcage.grant_lineage l "
            "ON l.descendant_sha256 = g.token_sha256 WHERE g.parent_grant_sha256 = %s GROUP BY g.token_sha256",
            (token_sha256(root),),
        ).fetchall()
    assert len(accepted) == 3 and all(edges == 2 for _, edges in accepted)
    winners = {bytes(sha) for sha, _ in accepted}
    children = [token for token in candidates if token_sha256(token) in winners]

    race("subtree_budget", "exec", {
        language: [submit(child, f"budget_{i}_{v['run']}", 700, 1 + i % 2, ("P0402", "BUDGET_EXCEEDED:SUBTREE_CAP"))]
        for i, (language, child) in enumerate(zip(LANGUAGES, children, strict=True))
    })
    with cage.superuser() as conn:
        assert conn.execute("SELECT count(*), sum(amount) FROM pgcage.actions WHERE tenant_id = %s "
                            "AND operation_id LIKE 'budget_%%'", (tenant,)).fetchone() == (2, 1400)
    with cage.connect("worker", via) as worker:
        items = [worker.execute("SELECT pgcage_api.claim_v1('refund_invoice'::pg_catalog.text, 60::pg_catalog.int4)")
                 .fetchone()[0] for _ in range(2)]
    assert all(item["amount"] == 700 for item in items)

    def project(item: dict[str, Any], ref: str) -> list[dict[str, Any]]:
        uid, generation = item["action_uid"], str(item["claim_generation"])
        receipt = _race_call("projector", "pgcage_api.record_projection_v1",
                             [("uuid", uid), ("int4", generation), ("text", ref)],
                             {"status": {"$regex": "^(RECORDED|REPLAY)$"}}, capture={"receipt_status": "status"})
        invoice = decode_subject_key(item["subject_key"])[1][1]
        return [
            {"role": "projector", "exec": "BEGIN"}, receipt,
            {"role": "projector",
             "exec": "INSERT INTO billing.invoice_refunds (action_uid, org_id, invoice_id, tenant_id, subject_key, "
                     "amount_cents, claim_generation, provider_ref) SELECT $1::pg_catalog.uuid, $2::pg_catalog.uuid, "
                     "$3::pg_catalog.uuid, $4::pg_catalog.text, $5::pg_catalog.text, $6::pg_catalog.int8, "
                     "$7::pg_catalog.int4, $8::pg_catalog.text WHERE $9::pg_catalog.text = 'RECORDED'",
             "params": [uid, tenant, invoice, tenant, item["subject_key"], "700", generation, ref, "${receipt_status}"]},
            {"role": "projector",
             "exec": "UPDATE billing.invoices SET refunded_cents = refunded_cents + $1::pg_catalog.int8 "
                     "WHERE org_id = $2::pg_catalog.uuid AND id = $3::pg_catalog.uuid AND $4::pg_catalog.text = 'RECORDED'",
             "params": ["700", tenant, invoice, "${receipt_status}"]},
            {"role": "projector", "exec": "COMMIT"},
        ]

    for index, item in enumerate(items):
        ref = f"re_race_{index}_{v['run']}"
        race(f"journal_{index}", "projector", {language: project(item, ref) for language in LANGUAGES})
        with cage.connect("worker", via) as worker:
            finish = "SELECT pgcage_api.finish_v1(%s::pg_catalog.uuid, %s::pg_catalog.int4, %s::pg_catalog.text)"
            params = (item["action_uid"], item["claim_generation"], ref)
            assert worker.execute(finish, params).fetchone()[0] is True
            assert worker.execute(finish, params).fetchone()[0] is True
        with cage.superuser() as conn:
            transitions = conn.execute(
                "SELECT count(*) FROM pgcage.action_events e JOIN pgcage.actions a ON a.id = e.action_id "
                "WHERE a.action_uid = %s AND e.to_status = 'EXECUTED'", (item["action_uid"],),
            ).fetchone()[0]
        assert transitions == 1

    uses_root = mint()
    branch = generate_token()
    uses_children = [generate_token() for _ in LANGUAGES]
    with cage.connect("exec", via) as conn:
        for parent, child, caveats in [(uses_root, branch, {"max_uses": 2, "delegable": True}),
                                      *((branch, child, {}) for child in uses_children)]:
            conn.execute(
                "SELECT pgcage_api.delegate_v1(%s::pg_catalog.text, %s::pg_catalog.bytea, %s::pg_catalog.jsonb)",
                (parent, token_sha256(child), json.dumps(caveats)),
            )
    race("subtree_uses", "exec", {
        language: [submit(child, f"uses_{i}_{v['run']}", 1, 1 + i % 2, ("P0402", "CAP_USES_EXCEEDED"))]
        for i, (language, child) in enumerate(zip(LANGUAGES, uses_children, strict=True))
    })
    assert cage.drain_queue() == 2
    with cage.superuser() as conn:
        assert conn.execute("SELECT count(*) FROM pgcage.actions WHERE tenant_id = %s AND operation_id LIKE 'uses_%%' "
                            "AND status = 'FAILED'", (tenant,)).fetchone()[0] == 2

    revocation_root = mint()
    target, descendant = generate_token(), generate_token()
    with cage.connect("exec", via) as conn:
        conn.execute("SELECT pgcage_api.delegate_v1(%s::pg_catalog.text, %s::pg_catalog.bytea, %s::pg_catalog.jsonb)",
                     (revocation_root, token_sha256(target), '{"delegable":true}'))
    race("revocation", "exec", {
        "python": [_race_call("exec", "pgcage_api.revoke_subtree_v1",
                              [("text", revocation_root), ("bytea", digest(target))], {"target_revoked": True})],
        "go": [delegate(target, descendant, {}, denial=("28000", "GRANT_INVALID"))],
        "typescript": [submit(target, f"revocation_{v['run']}", 1, 1, ("28000", "GRANT_INVALID"))],
    })
    assert cage.drain_queue() == 0
    with cage.superuser() as conn:
        assert conn.execute(
            "SELECT bool_and(revoked_at IS NOT NULL) FROM pgcage.grants WHERE token_sha256 = %s OR parent_grant_sha256 = %s",
            (token_sha256(target), token_sha256(target)),
        ).fetchone() == (True,)
        assert conn.execute(
            "SELECT NOT EXISTS (SELECT 1 FROM pgcage.actions WHERE tenant_id = %s "
            "AND operation_id LIKE 'revocation_%%' AND status <> 'FAILED')", (tenant,),
        ).fetchone() == (True,)
        assert conn.execute(
            "SELECT count(*), sum(p.amount_cents) FROM billing.invoice_refunds p JOIN pgcage.projection_receipts r "
            "USING (action_uid) WHERE p.tenant_id = %s AND p.claim_generation = r.claim_generation "
            "AND p.provider_ref = r.provider_ref AND p.subject_key = r.subject_key AND p.amount_cents = r.amount",
            (tenant,),
        ).fetchone() == (2, 1400)
        assert conn.execute("SELECT sum(refunded_cents) FROM billing.invoices WHERE org_id = %s", (tenant,)).fetchone() == (1400,)
    assert not any(cage.ledger_invariants().values())

    # Measure a full tree for the advertised test configuration (3 children, 3 levels).
    wide_root = mint()
    level = [wide_root]
    with cage.connect("exec", via) as conn:
        for depth in range(1, 4):
            next_level = []
            for parent in level:
                for _ in range(3):
                    child = generate_token()
                    conn.execute(
                        "SELECT pgcage_api.delegate_v1(%s::pg_catalog.text, %s::pg_catalog.bytea, %s::pg_catalog.jsonb)",
                        (parent, token_sha256(child), json.dumps({"delegable": depth < 3})),
                    )
                    next_level.append(child)
            level = next_level
        start = time.perf_counter()
        text = conn.execute(
            "SELECT pgcage_api.list_delegations_v1(%s::pg_catalog.text)::pg_catalog.text", (wide_root,),
        ).fetchone()[0]
        elapsed_ms = (time.perf_counter() - start) * 1000
    tree = json.loads(text)
    assert len(tree["items"]) == tree["count"] == 40
    assert tree["items"][0]["active_children_count"] == 3 and "pgc1_" not in text
    record_property("delegation_list", json.dumps({"nodes": 40, "bytes": len(text.encode()), "elapsed_ms": elapsed_ms}))


# =====================================================================================================
# `pgcage check` (check_manifest_v7) must never attest through a transaction pooler
# =====================================================================================================

def _codes(result: Any) -> set[str]:
    return {f.code for f in result.findings}


def _wait_for(predicate: Callable[[], Any], what: str, timeout: float = 10.0) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = predicate()
        if got:
            return got
        time.sleep(0.005)
    raise AssertionError(f"timed out waiting for {what}")




def test_v07_issuer_and_admin_rpc_hop_between_transactions(v07_cage: Cage) -> None:
    cage = v07_cage
    via = cage.pgb
    assert via is not None
    v = cage.provision_run("hops")
    org = v["org_a"]
    for role in ("agent_issuer", "admin"):
        with BackendPinner(cage, role, via) as pin, cage.connect(role, via) as conn:
            for target in pin.backends:
                with pin.holding(pin.other(target)):
                    if role == "agent_issuer":
                        reply, pid = conn.execute(
                            "SELECT pgcage_api.mint_agent_grant_v1(%s::pg_catalog.bytea, %s::pg_catalog.text, "
                            "'hop_actor'::pg_catalog.text, ARRAY['verb:refund_invoice']::pg_catalog.text[], "
                            "300::pg_catalog.int4, NULL::pg_catalog.jsonb, 'hop_obo'::pg_catalog.text, "
                            "'hop'::pg_catalog.text, true::pg_catalog.bool, 2::pg_catalog.int4), pg_catalog.pg_backend_pid()",
                            (token_sha256(generate_token()), org),
                        ).fetchone()
                        assert reply["delegable"] is True
                    else:
                        reply, pid = conn.execute(
                            "SELECT pgcage_api.set_tenant_limits_v1(%s::pg_catalog.text, 'money_out'::pg_catalog.text, "
                            "NULL::pg_catalog.int8, NULL::pg_catalog.int4, NULL::pg_catalog.bool, 'hop'::pg_catalog.text, "
                            "true::pg_catalog.bool), pg_catalog.pg_backend_pid()", (org,),
                        ).fetchone()
                        assert reply["cap_units"] is None
                    assert pid == target

def test_pooler_queue_timeout_drops_undispatched_submit_and_recovers(v07_cage: Cage) -> None:
    cage = v07_cage
    v = cage.provision_run("queue")
    params = (v["tok_agent_a"], "refund_invoice", f"queued_{v['run']}", _refund_request(v["inv_a1"], 1200))
    login = cage.logins["exec"][0]

    with cage.bouncer(query_wait_timeout="2") as via, ThreadPoolExecutor(max_workers=1) as pool:
        def submit_once() -> str:
            try:
                with cage.connect("exec", via) as conn:
                    return conn.execute(SUBMIT, params).fetchone()[0]["status"]
            except psycopg.OperationalError as exc:
                return str(exc)

        with cage.connect("exec", via) as holder_a, cage.connect("exec", via) as holder_b:
            for holder in (holder_a, holder_b):
                holder.execute("BEGIN")
                holder.execute("SELECT pg_catalog.pg_backend_pid()")
            pending = pool.submit(submit_once)
            _wait_for(lambda: via.pool_row(login)["cl_waiting"] == 1, "queued submit reached PgBouncer")
            assert "query_wait_timeout" in pending.result(timeout=10)
            with cage.connect("exec") as direct:
                assert _outcome(direct, STATUS, (params[0], params[2])) == "P0404"
        assert submit_once() == "APPROVED"
        assert submit_once() == "REPLAY"
    assert cage.drain_queue() == 1


def test_dispatched_submit_cancellation_leaves_no_action(v07_cage: Cage) -> None:
    cage = v07_cage
    via = cage.pgb
    assert via is not None
    v = cage.provision_run("cancel")
    op = f"cancelled_{v['run']}"
    params = (v["tok_agent_a"], "refund_invoice", op, _refund_request(v["inv_a1"], 1200))
    with ThreadPoolExecutor(max_workers=1) as pool, cage.connect("exec", via) as client, \
            cage.superuser() as gate, cage.superuser() as monitor:
        with gate.transaction():
            gate.execute("SELECT 1 FROM pgcage.tenant_controls WHERE tenant_id = %s FOR UPDATE", (v["org_a"],))
            pending = pool.submit(client.execute, SUBMIT + " /* dispatched cancel */", params)
            _wait_for(lambda: monitor.execute(
                "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity "
                "WHERE query LIKE %s AND wait_event_type = 'Lock')", ("%%/* dispatched cancel */%%",),
            ).fetchone()[0], "submit blocked inside PostgreSQL")
            client.cancel_safe(timeout=5)
            with pytest.raises(psycopg.errors.QueryCanceled):
                pending.result(timeout=10)
        assert _outcome(client, STATUS, (params[0], op)) == "P0404"
        assert client.execute(SUBMIT, params).fetchone()[0]["status"] == "APPROVED"
    assert cage.drain_queue() == 1

def test_check_manifest_v7_single_tx_coord_lock_through_pgbouncer(
        cage: Cage, record_property: Callable[[str, object], None]) -> None:
    """Single-tx REPEATABLE READ + coord_lock attestation passes natively through PgBouncer transaction pooling
    and fails closed with MIGRATION_LOCK_TIMEOUT (exit 2) when a migration holds coord_lock exclusively."""
    auditor_login = cage.logins["auditor"][0]
    measured: dict[str, Any] = {}

    # Baseline: the direct session connection passes.
    direct = check_manifest_v7(cage.conninfo("auditor"), cage.lock, spec=cage.spec)
    assert direct.status == "PASS" and direct.exit_code == 0, direct.to_dict()
    measured["direct"] = [direct.status, direct.exit_code]

    # (1) Shipped PgBouncer transaction pooling passes natively with zero leaked locks.
    shipped = check_manifest_v7(cage.conninfo("auditor", cage.pgb), cage.lock, spec=cage.spec)
    assert (shipped.status, shipped.exit_code) == ("PASS", 0), shipped.to_dict()
    assert cage.pgb.pool_row(auditor_login)["pool_mode"] == "transaction"
    measured["shipped_pgbouncer"] = [shipped.status, shipped.exit_code]

    # (2) NO_RESET transaction pooling also passes cleanly and releases the transaction-scoped coord_lock on ROLLBACK.
    with cage.bouncer(**NO_RESET) as via, cage.superuser() as su:
        no_reset = check_manifest_v7(cage.conninfo("auditor", via), cage.lock, spec=cage.spec)
        assert (no_reset.status, no_reset.exit_code) == ("PASS", 0), no_reset.to_dict()
        measured["no_reset_pgbouncer"] = [no_reset.status, no_reset.exit_code]

        # Holding ACCESS EXCLUSIVE on pgcage.coord_lock (active migration) makes the pooled check fail closed
        # with INCOMPLETE / MIGRATION_LOCK_TIMEOUT (exit 2), and succeed immediately once released.
        with su.transaction():
            su.execute("LOCK TABLE ONLY pgcage.coord_lock IN ACCESS EXCLUSIVE MODE")
            blocked = check_manifest_v7(
                cage.conninfo("auditor", via), cage.lock, spec=cage.spec, lock_timeout_ms=300,
            )
            assert (blocked.status, blocked.exit_code) == ("INCOMPLETE", 2), blocked.to_dict()
            assert "MIGRATION_LOCK_TIMEOUT" in _codes(blocked), _codes(blocked)
            measured["migration_lock_timeout"] = [blocked.status, blocked.exit_code, sorted(_codes(blocked) - _codes(direct))]

        recovered = check_manifest_v7(cage.conninfo("auditor", via), cage.lock, spec=cage.spec)
        assert (recovered.status, recovered.exit_code) == ("PASS", 0), recovered.to_dict()
        measured["recovered_after_migration"] = [recovered.status, recovered.exit_code]

    # (3) When the auditor login is absent from the pooler's auth_file, check fails closed (INCOMPLETE, exit 2).
    with cage.bouncer(auth_rows=[row for row in cage.auth_rows if row[0] != auditor_login]) as via:
        with pytest.raises(psycopg.OperationalError):
            cage.connect("auditor", via).close()
        refused = check_manifest_v7(cage.conninfo("auditor", via), cage.lock, spec=cage.spec)
        assert refused.exit_code == 2 and refused.status == "INCOMPLETE", refused.to_dict()
        measured["auditor_not_in_auth_file"] = [refused.status, refused.exit_code, sorted(_codes(refused))]

    # (4) Per-user `pool_mode = session` override continues to work seamlessly as well.
    with cage.bouncer(users={auditor_login: "pool_mode=session"}) as via:
        pinned = check_manifest_v7(cage.conninfo("auditor", via), cage.lock, spec=cage.spec)
        assert (pinned.status, pinned.exit_code) == ("PASS", 0), pinned.to_dict()
        assert via.pool_row(auditor_login)["pool_mode"] == "session"
        with cage.connect("exec", via) as c:
            c.execute("SELECT 1")
        assert via.pool_row(cage.logins["exec"][0])["pool_mode"] == "transaction"
        measured["auditor_session_pool_override"] = [pinned.status, pinned.exit_code]

    # The direct connection still passes after all of the above.
    again = check_manifest_v7(cage.conninfo("auditor"), cage.lock, spec=cage.spec)
    assert again.status == "PASS" and again.exit_code == 0, again.to_dict()
    record_property("check", json.dumps(measured))


"""Live PostgreSQL 18.7 proofs for Wave 2 Track W2-MANIFEST (attestation completeness, single-transaction
`coord_lock` check, managed-cloud realism) -- every check runs as the plain non-superuser `<prefix>_auditor` unless a
test says otherwise.

* Single REPEATABLE READ transaction: one XID at most (always rolled back), `ACCESS SHARE` on `pgcage.coord_lock`
  + both invariant views (and through them every ledger table) BEFORE the snapshot, READ ONLY after the TEMP-view
  canonicalization, works directly AND behind PgBouncer `pool_mode = transaction` (pool size 1 and 2, DISCARD ALL).
* `55P03` -> INCOMPLETE `MIGRATION_LOCK_TIMEOUT` with `pg_locks` holders; a missing/unlockable `coord_lock` -> FAIL.
* Streaming hot standby: capture refused, check PASS with `READ_REPLICA_EXACT_VIEW_PARITY_SKIPPED` (WARN) only while
  the lock's primary-verified view digests match (FAIL otherwise), live recovery conflict -> INCOMPLETE
  `STANDBY_REPLAY_CONFLICT` (retried first), live mid-check `pg_promote()` -> INCOMPLETE `STANDBY_PROMOTED_DURING_CHECK`.
* Every closed attestation gap FAILs at check (exit 1) AND is refused at capture: internal FK RI triggers, full
  pg_proc metadata (LEAKPROOF / SUPPORT / argument names / TABLE columns / ROWS / volatility / `_row_` schema),
  head + historical `spec_revisions.spec` digests and the pinned history, ledger collation identity, PG 18
  `NOT NULL NOT VALID`, unconditional `session_replication_role` / `row_security` (settings, role/database defaults,
  `SET` and `ALTER SYSTEM` parameter ACLs -- including on a zero-table cage), predefined broad roles, PUBLIC and
  default ACLs, database/schema CREATE and uncompiled foreign grants, journal hygiene, live `override_max`,
  `auth_marker_roles`, extension members and latent policies in cage schemas.
* Managed-cloud realism: declared `platform_admin_roles` and TCB-equivalent installers pass, extension-owned PUBLIC
  read-only views, non-cage default ACLs, Supabase-style PERMISSIVE ... TO PUBLIC policies and database CONNECT
  grants pass; `TOKEN_LOG_HYGIENE` is a WARN; exit codes are 0/1/2 with pre-connect FAILs never downgraded.
"""

from __future__ import annotations

import contextlib
import copy
import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator

import psycopg
import pytest
from psycopg import sql as psql

import pgcage.presets
import pgcage.v5_manifest as vm
from pgcage.compiler import compile_spec, introspect_spec_tables, render_deciding_grant_trigger_sql
from pgcage.installer import LoginPasswords, install_v5
from pgcage.migrator import plan_spec_migration
from pgcage.pg_harness import create_ephemeral_pg, find_pg_bin
from pgcage.roles import V5RoleRegistry
from pgcage.spec import CageSpec, load_preset, parse_spec_dict
from pgcage.v5_manifest import V7CheckResult, capture_manifest_v7, check_manifest_v7

pytestmark = pytest.mark.needs_pg

ORG = "t1"


# ---------------------------------------------------------------------------------------------------------------
# Live harness
# ---------------------------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def pg() -> Iterator[Any]:
    with create_ephemeral_pg() as cluster:
        yield cluster


def _spec_toml(p: str, *, journal: bool = False, projector: bool = True, override_max: int | None = None,
               markers: tuple[str, ...] = (), platform_admins: tuple[str, ...] = (), pool_cap: int = 1_000_000,
               key: tuple[str, ...] = ("org", "id")) -> str:
    om = f"override_max = {override_max}\n" if override_max is not None else ""
    proj = f'[projectors.{p}_proj]\nbindings = ["inv"]\n' if projector else ""
    roles = f"[roles]\nauth_marker_roles = {json.dumps(list(markers))}\n" if markers else ""
    env = f"[environment]\nplatform_admin_roles = {json.dumps(list(platform_admins))}\n" if platform_admins else ""
    jrnl = f"""
[tables.inv.journal]
schema = "{p}_jl"
table = "postings"
owner = "{p}_jown"
action_uid_col = "action_uid"
tenant_col = "tenant_id"
subject_key_col = "subject_key"
amount_col = "amount_cents"
claim_generation_col = "claim_generation"
provider_ref_col = "provider_ref"
""" if journal else ""
    return f"""
spec = 1

[cage]
role_prefix = "{p}"
tenancy = "column"
tenant_type = "text"

{roles}{env}
[tables.inv]
schema = "{p}_app"
table = "invoices"
owner = "{p}_tbl"
tenant = "org"
key = {json.dumps(list(key))}

[tables.inv.columns]
org = "plain"
id = "plain"
total_cents = "plain"
refunded_cents = "plain"
status = "plain"

[tables.inv.readers.get_inv]
mode = "get"
{jrnl}
[pools.money]
kind = "outbox"
unit = "cents"
window = "24h"
cap = {pool_cap}
count = 1000
{om}
[verbs.refund]
kind = "outbox"
table = "inv"
pool = "money"
amount_arg = "amount_cents"

[verbs.refund.args.amount_cents]
type = "int"
min = 1
max = 100000

[verbs.refund.require.status]
in = ["paid"]

[verbs.refund.approval]
mode = "threshold"
auto_max = 5000
max_single = 100000
ttl = "15m"

{proj}"""


def _prepare_app(pg: Any, p: str, *, journal: bool = False, rls: bool = False) -> str:
    db = f"db_{p}"
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute(psql.SQL("CREATE DATABASE {}").format(psql.Identifier(db)))
        for role in (f"{p}_tbl", f"{p}_proj", *((f"{p}_jown",) if journal else ())):
            c.execute(psql.SQL("CREATE ROLE {} LOGIN PASSWORD 'pw'").format(psql.Identifier(role)))
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(f"""
            CREATE SCHEMA "{p}_app" AUTHORIZATION "{p}_tbl";
            CREATE TABLE "{p}_app".invoices (
              org text NOT NULL, id bigint NOT NULL, total_cents bigint NOT NULL,
              refunded_cents bigint NOT NULL DEFAULT 0, status text NOT NULL, PRIMARY KEY (org, id));
            ALTER TABLE "{p}_app".invoices OWNER TO "{p}_tbl";
            GRANT USAGE ON SCHEMA "{p}_app" TO "{p}_proj";
            GRANT SELECT, UPDATE ON "{p}_app".invoices TO "{p}_proj";
            INSERT INTO "{p}_app".invoices (org, id, total_cents, status) VALUES ('{ORG}', 1001, 100000, 'paid');
        """)
        if rls:
            c.execute(f'ALTER TABLE "{p}_app".invoices ENABLE ROW LEVEL SECURITY')
        if journal:
            c.execute(f"""
                CREATE SCHEMA "{p}_jl" AUTHORIZATION "{p}_jown";
                CREATE TABLE "{p}_jl".postings (
                  action_uid uuid PRIMARY KEY, tenant_id text COLLATE "C" NOT NULL,
                  subject_key text COLLATE "C" NOT NULL, amount_cents bigint NOT NULL,
                  claim_generation integer NOT NULL, provider_ref text COLLATE "C" NOT NULL);
                ALTER TABLE "{p}_jl".postings OWNER TO "{p}_jown";
                GRANT USAGE ON SCHEMA "{p}_jl" TO "{p}_proj";
                GRANT INSERT, SELECT ON "{p}_jl".postings TO "{p}_proj";
            """)
    return db


@dataclass
class Cage:
    pg: Any
    p: str
    db: str
    spec: CageSpec
    pw: LoginPasswords
    roles: V5RoleRegistry

    def dsn(self, role: str | None = None, password: str | None = None) -> str:
        if role is None:
            return self.pg.superuser_dsn(self.db)
        if password is None:
            password = getattr(self.pw, role[len(self.roles.prefix) + 1:], "pw")
        return self.pg.dsn(role, password, self.db)

    @property
    def aud(self) -> str:
        return self.dsn(self.roles.auditor)

    def su(self, q: str, params: tuple = ()) -> list[tuple]:
        with psycopg.connect(self.dsn(), autocommit=True) as c:
            cur = c.execute(q, params or None)
            return cur.fetchall() if cur.description is not None else []

    def capture(self) -> dict[str, Any]:
        return capture_manifest_v7(self.aud, self.spec)

    def check(self, lock: dict[str, Any], **kw: Any) -> V7CheckResult:
        return check_manifest_v7(self.aud, lock, spec=self.spec, **kw)


def _install(pg: Any, p: str, *, journal: bool = False, rls: bool = False, installer: str | None = None,
             **spec_kw: Any) -> Cage:
    db = _prepare_app(pg, p, journal=journal, rls=rls)
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p, journal=journal, **spec_kw)))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    pw = LoginPasswords.generate()
    install_v5(installer or pg.superuser_dsn(db), comp, passwords=pw)
    return Cage(pg=pg, p=p, db=db, spec=spec, pw=pw, roles=comp.roles)


def _codes(res: V7CheckResult, severity: str | None = None) -> set[str]:
    return {f.code for f in res.findings if severity is None or f.severity == severity}


def _assert_clean(cage: Cage, lock: dict[str, Any]) -> V7CheckResult:
    res = cage.check(lock)
    assert res.status == "PASS" and res.exit_code == 0, [f.to_dict() for f in res.findings if f.severity != "WARN"]
    return res


@contextlib.contextmanager
def _tampered(cage: Cage, apply_sql: str, revert_sql: str) -> Iterator[None]:
    cage.su(apply_sql)
    try:
        yield
    finally:
        cage.su(revert_sql)


def _tamper_case(cage: Cage, lock: dict[str, Any], apply_sql: str, revert_sql: str, expect: set[str],
                 *, capture: bool = True) -> V7CheckResult:
    """Apply a tamper, require check FAIL (exit 1) with one of `expect` and a capture refusal naming it, revert,
    and require the cage to be clean again."""
    with _tampered(cage, apply_sql, revert_sql):
        res = cage.check(lock)
        fails = _codes(res, "FAIL")
        assert res.status == "FAIL" and res.exit_code == 1, (expect, res.to_dict())
        assert fails & expect, f"expected any of {expect}, got {sorted(fails)}"
        assert res.invariants == {}, "invariants must never be evaluated once a FAIL exists"
        if capture:
            with pytest.raises(ValueError, match="refusing to capture lock") as refused:
                cage.capture()
            assert any(code in str(refused.value) for code in expect), str(refused.value)[:400]
    _assert_clean(cage, lock)
    return res


def _xmax(dsn: str) -> int:
    with psycopg.connect(dsn, autocommit=True) as c:
        return int(c.execute("SELECT pg_snapshot_xmax(pg_current_snapshot())::text").fetchone()[0])


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for(fn: Callable[[], Any], what: str, timeout: float = 20.0) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = fn()
        if got:
            return got
        time.sleep(0.05)
    raise TimeoutError(f"timed out waiting for {what}")


# ---------------------------------------------------------------------------------------------------------------
# Offline: the compiler routine contract covers every compiled routine
# ---------------------------------------------------------------------------------------------------------------

def test_routine_contract_parser_covers_every_compiled_routine() -> None:
    sig, c = vm._parse_routine_header(
        "pgcage._verify_grant(p_token text, VARIADIC p_required text[]) RETURNS TABLE(token_sha256 bytea, tenant_id text, "
        "pool_caps jsonb)")
    assert sig == "pgcage._verify_grant(text,text[])"
    assert c == {"argnames": ["p_token", "p_required", "token_sha256", "tenant_id", "pool_caps"],
                 "argmodes": ["i", "v", "t", "t", "t"], "allargtypes": ["text", "text[]", "bytea", "text", "jsonb"],
                 "retset": True, "argdefaults": None, "rows": 1000.0}
    sig, c = vm._parse_routine_header(
        "pgcage_api.list_v1(p_token text, p_args jsonb DEFAULT '{}'::jsonb, p_at timestamptz DEFAULT NULL) RETURNS jsonb")
    assert sig == "pgcage_api.list_v1(text,jsonb,timestamp with time zone)"
    assert c == {"argnames": ["p_token", "p_args", "p_at"], "argmodes": None, "allargtypes": None,
                 "retset": False, "argdefaults": "'{}'::jsonb, NULL::timestamp with time zone", "rows": 0.0}
    assert vm._parse_routine_header("pgcage.grant_invariants() RETURNS jsonb")[1]["argnames"] is None

    specs: list[CageSpec] = [load_preset(name) for name in ("saas_support", "orders_refunds", "external_actions")]
    specs += [parse_spec_dict(tomllib.loads(_spec_toml("w2off", journal=True, override_max=2_000_000,
                                                       markers=("w2off_iam",), platform_admins=("w2off_pa",))))]
    raw = tomllib.loads(_spec_toml("w2odl"))
    raw["delegation"] = {"enabled": True, "max_depth": 4, "max_children_per_grant": 16}
    specs.append(parse_spec_dict(raw))
    for spec in specs:
        for kw in ({}, {"external_roles": True, "owner_mode": "external"}):
            comp = compile_spec(spec, **kw)
            contract = vm._build_routine_contract(comp)
            assert set(contract) == set(comp.routine_meta), sorted(set(comp.routine_meta) - set(contract))
            for meta_sig, meta in comp.routine_meta.items():
                assert (meta["rettype"] == "record") == contract[meta_sig]["retset"], meta_sig


# ---------------------------------------------------------------------------------------------------------------
# Single-transaction protocol (direct)
# ---------------------------------------------------------------------------------------------------------------

def test_single_transaction_protocol_locks_snapshot_readonly_and_one_rolled_back_xid(pg: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    cage = _install(pg, "w2tx")
    lock = cage.capture()
    assert isinstance(lock["compiled"]["spec_revision_history"], list) and lock["compiled"]["spec_revision_history"][0]["rev"] == 1
    _assert_clean(cage, lock)

    # Inside the attestation transaction: RR + READ ONLY, ACCESS SHARE on coord_lock, both views and their base tables.
    seen: dict[str, Any] = {}
    orig = vm._v7_check_live_override_max

    def probe(ctx: Any) -> None:
        row = ctx.conn.execute(
            "SELECT pg_catalog.current_setting('transaction_isolation'), pg_catalog.current_setting('transaction_read_only'), "
            "pg_catalog.current_setting('search_path'), pg_catalog.current_setting('jit')").fetchone()
        seen["settings"] = tuple(row)
        seen["locks"] = {r[0] for r in ctx.conn.execute(
            "SELECT l.relation::pg_catalog.regclass::pg_catalog.text FROM pg_catalog.pg_locks l "
            "WHERE l.pid = pg_catalog.pg_backend_pid() AND l.locktype = 'relation' AND l.mode = 'AccessShareLock' AND l.granted").fetchall()}
        seen["temp_views"] = ctx.conn.execute(
            "SELECT pg_catalog.count(*) FROM pg_catalog.pg_class WHERE relname LIKE '\\_pgcage\\_canon\\_%'").fetchone()[0]
        seen["xid"] = ctx.conn.execute("SELECT pg_catalog.pg_current_xact_id_if_assigned()::text").fetchone()[0]
        with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
            ctx.conn.execute("SAVEPOINT probe_write")
            try:
                ctx.conn.execute("CREATE TEMP TABLE w2_probe ()")
            finally:
                ctx.conn.execute("ROLLBACK TO SAVEPOINT probe_write")
        orig(ctx)

    monkeypatch.setattr(vm, "_v7_check_live_override_max", probe)
    x0 = _xmax(cage.dsn())
    res = cage.check(lock)
    x1 = _xmax(cage.dsn())
    monkeypatch.undo()
    assert res.exit_code == 0, res.to_dict()
    assert seen["settings"] == ("repeatable read", "on", '""', "off")
    assert {"pgcage.coord_lock", "pgcage.v_grant_invariants", "pgcage.v_ledger_invariants", "pgcage.grants",
            "pgcage.actions", "pgcage.action_events"} <= seen["locks"], seen["locks"]
    assert seen["temp_views"] == 0
    # ONE transaction id (the TEMP views are created+dropped at top level; a SAVEPOINT would have assigned a second
    # subtransaction XID that would also show up as aborted), and it is rolled back. Other XIDs in the window can only
    # be background work (autovacuum ANALYZE), which never aborts.
    assert seen["xid"] is not None and x0 <= int(seen["xid"]) < x1
    statuses = dict(cage.su("SELECT x, pg_xact_status(x::text::xid8) FROM generate_series(%s::bigint, %s::bigint - 1) x",
                            (x0, x1)))
    assert [x for x, st in statuses.items() if st == "aborted"] == [int(seen["xid"])], statuses
    assert cage.su("SELECT count(*) FROM pg_stat_activity WHERE usename = %s AND state <> 'idle'", (cage.roles.auditor,)) == [(0,)]

    # 55P03: a migration holding ACCESS EXCLUSIVE on coord_lock -> INCOMPLETE (exit 2) naming the holder; capture refuses.
    with psycopg.connect(cage.dsn(), autocommit=False) as mig:
        mig.execute("SET application_name = 'w2-migration'")
        mig.execute("LOCK TABLE ONLY pgcage.coord_lock IN ACCESS EXCLUSIVE MODE")
        holder_pid = mig.execute("SELECT pg_backend_pid()").fetchone()[0]
        res = cage.check(lock, lock_timeout_ms=300)
        assert (res.status, res.exit_code) == ("INCOMPLETE", 2), res.to_dict()
        timeout = next(f for f in res.findings if f.code == "MIGRATION_LOCK_TIMEOUT")
        assert timeout.severity == "INCOMPLETE"
        assert any(h["pid"] == holder_pid and h["application_name"] == "w2-migration" and h["mode"] == "AccessExclusiveLock"
                   for h in timeout.detail["holders"]), timeout.detail
        with pytest.raises(ValueError, match="MIGRATION_LOCK_TIMEOUT"):
            capture_manifest_v7(cage.aud, cage.spec, lock_timeout_ms=300)
        mig.rollback()
    _assert_clean(cage, lock)

    # A missing or unlockable coord_lock is a structured FAIL, never an unhandled crash.
    r = cage.roles
    recreate = (f"CREATE TABLE pgcage.coord_lock (); ALTER TABLE pgcage.coord_lock OWNER TO {r.owner}; "
                f"REVOKE ALL ON pgcage.coord_lock FROM PUBLIC; "
                f"GRANT SELECT ON pgcage.coord_lock TO {r.writer_fn}, {r.ops_fn}, {r.auditor}")
    _tamper_case(cage, lock, "DROP TABLE pgcage.coord_lock", recreate, {"COORD_LOCK_MISSING"})
    _tamper_case(cage, lock, f"REVOKE SELECT ON pgcage.coord_lock FROM {r.auditor}",
                 f"GRANT SELECT ON pgcage.coord_lock TO {r.auditor}", {"COORD_LOCK_UNAVAILABLE"})
    _tamper_case(cage, lock, "ALTER TABLE pgcage.coord_lock ADD COLUMN x int", "ALTER TABLE pgcage.coord_lock DROP COLUMN x",
                 {"COORD_LOCK_DRIFT"})


# ---------------------------------------------------------------------------------------------------------------
# PgBouncer pool_mode = transaction
# ---------------------------------------------------------------------------------------------------------------

@contextlib.contextmanager
def _pgbouncer(cage: Cage, *, pool_size: int) -> Iterator[str]:
    exe = shutil.which("pgbouncer")
    if exe is None:
        pytest.skip("pgbouncer binary not installed")
    root = Path(tempfile.mkdtemp(prefix="w2_manifest_t_pgb_", dir="/tmp"))
    port = _free_port()
    users = {cage.roles.auditor: cage.pw.auditor, cage.roles.exec: cage.pw.exec}
    (root / "users.txt").write_text("".join(f'"{u}" "{p}"\n' for u, p in users.items()), encoding="utf-8")
    (root / "pgbouncer.ini").write_text(
        f"[databases]\n{cage.db} = host={cage.pg.sock_dir} port=5432 dbname={cage.db}\n\n"
        "[pgbouncer]\n"
        f"listen_port = {port}\nunix_socket_dir = {root}\n"
        f"auth_type = scram-sha-256\nauth_file = {root / 'users.txt'}\n"
        f"pool_mode = transaction\ndefault_pool_size = {pool_size}\nmax_client_conn = 100\n"
        "server_reset_query = DISCARD ALL\nserver_reset_query_always = 1\n"
        "ignore_startup_parameters = extra_float_digits\n"
        f"logfile = {root / 'pgbouncer.log'}\nadmin_users =\n",
        encoding="utf-8",
    )
    proc = subprocess.Popen([exe, str(root / "pgbouncer.ini")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_for(lambda: (root / f".s.PGSQL.{port}").exists(), "pgbouncer socket")
        yield f"host={root} port={port} dbname={cage.db}"
    finally:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        shutil.rmtree(root, ignore_errors=True)
    assert proc.returncode is not None


def _check_into(results: list[V7CheckResult], dsn: str, lock: dict[str, Any], spec: CageSpec) -> None:
    results.append(check_manifest_v7(dsn, lock, spec=spec))


def test_capture_and_check_through_pgbouncer_transaction_pooling(pg: Any) -> None:
    cage = _install(pg, "w2pb")
    r = cage.roles
    for pool_size in (1, 2):
        with _pgbouncer(cage, pool_size=pool_size) as via:
            aud_via = f"{via} user={r.auditor} password={cage.pw.auditor}"
            exec_via = f"{via} user={r.exec} password={cage.pw.exec}"
            lock = capture_manifest_v7(aud_via, cage.spec)  # capture THROUGH the transaction pooler
            stop = threading.Event()

            def traffic(dsn: str = exec_via, done: threading.Event = stop) -> None:
                with psycopg.connect(dsn, autocommit=True, prepare_threshold=None) as c:
                    while not done.is_set():
                        c.execute("SELECT pg_catalog.pg_backend_pid()")
                        time.sleep(0.002)

            helpers = [threading.Thread(target=traffic) for _ in range(3)]
            for t in helpers:
                t.start()
            results: list[V7CheckResult] = []
            try:
                for _ in range(3):
                    results.append(check_manifest_v7(aud_via, lock, spec=cage.spec))
                with_threads = [threading.Thread(target=_check_into, args=(results, aud_via, lock, cage.spec))
                                for _ in range(2)]
                for t in with_threads:
                    t.start()
                for t in with_threads:
                    t.join(timeout=120)
            finally:
                stop.set()
                for t in helpers:
                    t.join(timeout=30)
            assert len(results) == 5
            for res in results:
                assert (res.status, res.exit_code) == ("PASS", 0), res.to_dict()
                assert "CONNECTION_POOLER_DETECTED" not in _codes(res)
            # Nothing outlives the transaction: no session lock, no advisory lock left on any pooled backend.
            assert cage.su("SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid "
                           "WHERE a.usename = %s AND l.locktype IN ('advisory', 'relation') "
                           "AND l.relation IS DISTINCT FROM 'pg_catalog.pg_locks'::regclass", (r.auditor,)) == [(0,)]
            # A migration-style ACCESS EXCLUSIVE holder is reported through the pooler as INCOMPLETE (exit 2).
            with psycopg.connect(cage.dsn(), autocommit=False) as mig:
                mig.execute("LOCK TABLE ONLY pgcage.coord_lock IN ACCESS EXCLUSIVE MODE")
                holder_pid = mig.execute("SELECT pg_backend_pid()").fetchone()[0]
                res = check_manifest_v7(aud_via, lock, spec=cage.spec, lock_timeout_ms=300)
                assert (res.status, res.exit_code) == ("INCOMPLETE", 2), res.to_dict()
                holders = next(f for f in res.findings if f.code == "MIGRATION_LOCK_TIMEOUT").detail["holders"]
                assert any(h["pid"] == holder_pid for h in holders), holders
                mig.rollback()
            assert check_manifest_v7(aud_via, lock, spec=cage.spec).exit_code == 0


# ---------------------------------------------------------------------------------------------------------------
# Streaming hot standby
# ---------------------------------------------------------------------------------------------------------------

@dataclass
class _Pair:
    pg_bin: Path
    env: dict[str, str]
    sock: Path
    primary: Path
    standby: Path
    p_port: int
    s_port: int

    def dsn(self, port: int, user: str = "postgres", password: str | None = None, dbname: str = "appdb") -> str:
        return f"host={self.sock} port={port} dbname={dbname} user={user}" + (f" password={password}" if password else "")

    def ctl(self, data: Path, *args: str, check: bool = True) -> None:
        subprocess.run([str(self.pg_bin / "pg_ctl"), "-D", str(data), *args], capture_output=True, text=True,
                       env=self.env, check=check)

    def caught_up(self) -> None:
        with psycopg.connect(self.dsn(self.p_port, dbname="postgres"), autocommit=True) as c:
            lsn = c.execute("SELECT pg_current_wal_lsn()").fetchone()[0]
        _wait_for(lambda: self._replayed(lsn), "standby replay")

    def _replayed(self, lsn: str) -> bool:
        with psycopg.connect(self.dsn(self.s_port, dbname="postgres"), autocommit=True) as c:
            return bool(c.execute("SELECT pg_last_wal_replay_lsn() >= %s::pg_lsn", (lsn,)).fetchone()[0])


@contextlib.contextmanager
def _primary_and_standby() -> Iterator[_Pair]:
    pg_bin, env = find_pg_bin()
    root = Path(tempfile.mkdtemp(prefix="w2_manifest_t_", dir="/tmp"))
    sock = root / "s"
    sock.mkdir(mode=0o700)
    pair = _Pair(pg_bin, env, sock, root / "p", root / "r", _free_port(), _free_port())
    started: list[Path] = []
    try:
        subprocess.run([str(pg_bin / "initdb"), "-D", str(pair.primary), "-U", "postgres", "--auth=trust", "--no-locale",
                        "-E", "UTF8"], capture_output=True, text=True, env=env, check=True)
        (pair.primary / "pg_hba.conf").write_text(
            "local replication all trust\nlocal all postgres trust\nlocal all all scram-sha-256\n", encoding="utf-8")
        with (pair.primary / "postgresql.conf").open("a", encoding="utf-8") as f:
            f.write(f"\nlisten_addresses = ''\nunix_socket_directories = '{sock}'\nport = {pair.p_port}\n"
                    "wal_level = replica\nmax_wal_senders = 4\nhot_standby = on\nhot_standby_feedback = off\n"
                    "max_standby_streaming_delay = 1s\nlog_min_messages = warning\nlog_parameter_max_length = 0\n"
                    "log_parameter_max_length_on_error = 0\n")
        pair.ctl(pair.primary, "-l", str(root / "primary.log"), "start")
        started.append(pair.primary)
        with psycopg.connect(pair.dsn(pair.p_port, dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE appdb")
            c.execute("CREATE ROLE w2sb_tbl LOGIN PASSWORD 'pw'")
            c.execute("CREATE ROLE w2sb_proj LOGIN PASSWORD 'pw'")
        with psycopg.connect(pair.dsn(pair.p_port), autocommit=True) as c:
            c.execute(f"""
                CREATE SCHEMA w2sb_app AUTHORIZATION w2sb_tbl;
                CREATE TABLE w2sb_app.invoices (
                  org text NOT NULL, id bigint NOT NULL, total_cents bigint NOT NULL,
                  refunded_cents bigint NOT NULL DEFAULT 0, status text NOT NULL, PRIMARY KEY (org, id));
                ALTER TABLE w2sb_app.invoices OWNER TO w2sb_tbl;
                INSERT INTO w2sb_app.invoices (org, id, total_cents, status) VALUES ('{ORG}', 1001, 100000, 'paid');
            """)
        subprocess.run([str(pg_bin / "pg_basebackup"), "-h", str(sock), "-p", str(pair.p_port), "-U", "postgres",
                        "-D", str(pair.standby), "-R", "-X", "stream", "-c", "fast"],
                       capture_output=True, text=True, env=env, check=True)
        with (pair.standby / "postgresql.conf").open("a", encoding="utf-8") as f:
            f.write(f"\nport = {pair.s_port}\n")
        pair.ctl(pair.standby, "-l", str(root / "standby.log"), "start")
        started.append(pair.standby)

        def streaming() -> bool:
            with psycopg.connect(pair.dsn(pair.p_port, dbname="postgres"), autocommit=True) as c:
                row = c.execute("SELECT state FROM pg_stat_replication LIMIT 1").fetchone()
                return bool(row and row[0] == "streaming")

        _wait_for(streaming, "streaming replication")
        yield pair
    finally:
        for data in reversed(started):
            pair.ctl(data, "-m", "fast", "stop", check=False)
        shutil.rmtree(root, ignore_errors=True)


def test_hot_standby_refuse_warn_promotion_and_replay_conflict(monkeypatch: pytest.MonkeyPatch) -> None:
    with _primary_and_standby() as pair:
        spec = parse_spec_dict(tomllib.loads(_spec_toml("w2sb", projector=False)))
        comp = compile_spec(spec, table_info=introspect_spec_tables(pair.dsn(pair.p_port), spec))
        pw = LoginPasswords.generate()
        install_v5(pair.dsn(pair.p_port), comp, passwords=pw)
        r = comp.roles
        p_aud = pair.dsn(pair.p_port, r.auditor, pw.auditor)
        s_aud = pair.dsn(pair.s_port, r.auditor, pw.auditor)
        s_su = pair.dsn(pair.s_port)
        lock = capture_manifest_v7(p_aud, spec)
        pair.caught_up()

        # capture refuses a standby; check on the standby PASSes with the parity WARN backed by the primary digests.
        with pytest.raises(ValueError, match="hot standby"):
            capture_manifest_v7(s_aud, spec)
        res = check_manifest_v7(s_su, lock, spec=spec)
        assert (res.status, res.exit_code) == ("PASS", 0), res.to_dict()
        assert any(f.code == "READ_REPLICA_EXACT_VIEW_PARITY_SKIPPED" and f.severity == "WARN" for f in res.findings)
        # The plain auditor cannot see pg_stat_wal_receiver.received_tli: fail closed (pre-existing v0.6 rule).
        res = check_manifest_v7(s_aud, lock, spec=spec)
        assert (res.status, res.exit_code) == ("INCOMPLETE", 2)
        assert "STANDBY_TIMELINE_UNVERIFIABLE" in _codes(res, "INCOMPLETE")

        # A view whose digest no longer matches the primary-verified lock is a FAIL on the standby (never the WARN).
        with psycopg.connect(pair.dsn(pair.p_port), autocommit=True) as c:
            orig = c.execute("SELECT pg_get_viewdef('pgcage.v_grant_invariants'::regclass, true)").fetchone()[0]
            c.execute(f"CREATE OR REPLACE VIEW pgcage.v_grant_invariants WITH (security_barrier = true) AS "
                      f"SELECT forged.invariants FROM ({orig.rstrip().rstrip(';')}) forged")
        try:
            pair.caught_up()
            res = check_manifest_v7(s_su, lock, spec=spec)
            assert res.exit_code == 1 and "INVARIANT_VIEW_DEF_DRIFT" in _codes(res, "FAIL"), res.to_dict()
            assert "READ_REPLICA_EXACT_VIEW_PARITY_SKIPPED" not in _codes(res)
        finally:
            with psycopg.connect(pair.dsn(pair.p_port), autocommit=True) as c:
                c.execute(f"CREATE OR REPLACE VIEW pgcage.v_grant_invariants WITH (security_barrier = true) AS {orig}")
        pair.caught_up()
        assert check_manifest_v7(s_su, lock, spec=spec).exit_code == 0

        # Sol B17: a lock-target FAIL observed at startup survives a later abort (paused replay) instead of being dropped.
        with psycopg.connect(pair.dsn(pair.p_port), autocommit=True) as c:
            c.execute("DROP TABLE pgcage.coord_lock")
        pair.caught_up()
        with psycopg.connect(s_su, autocommit=True) as s:
            s.execute("SELECT pg_wal_replay_pause()")
        try:
            res = check_manifest_v7(s_su, lock, spec=spec)
            assert (res.status, res.exit_code) == ("FAIL", 1), res.to_dict()
            assert {"COORD_LOCK_MISSING", "STANDBY_REPLAY_PAUSED"} <= _codes(res), res.to_dict()
        finally:
            with psycopg.connect(s_su, autocommit=True) as s:
                s.execute("SELECT pg_wal_replay_resume()")
            with psycopg.connect(pair.dsn(pair.p_port), autocommit=True) as c:
                c.execute(f"CREATE TABLE pgcage.coord_lock (); ALTER TABLE pgcage.coord_lock OWNER TO {r.owner}; "
                          f"REVOKE ALL ON pgcage.coord_lock FROM PUBLIC; "
                          f"GRANT SELECT ON pgcage.coord_lock TO {r.writer_fn}, {r.ops_fn}, {r.auditor}")
        pair.caught_up()
        assert check_manifest_v7(s_su, lock, spec=spec).exit_code == 0

        # Live recovery conflict: a migration's ACCESS EXCLUSIVE on coord_lock replays while the check holds
        # ACCESS SHARE; after max_standby_streaming_delay the standby cancels it -> INCOMPLETE STANDBY_REPLAY_CONFLICT.
        orig_helper = vm._v7_check_live_override_max
        calls = {"n": 0}

        def conflict(ctx: Any) -> None:
            calls["n"] += 1
            if calls["n"] == 1:
                with psycopg.connect(pair.dsn(pair.p_port), autocommit=False) as mig:
                    mig.execute("LOCK TABLE ONLY pgcage.coord_lock IN ACCESS EXCLUSIVE MODE")
                    mig.commit()
                time.sleep(2.5)
            orig_helper(ctx)

        monkeypatch.setattr(vm, "_v7_check_live_override_max", conflict)
        res = check_manifest_v7(s_su, lock, spec=spec, max_rc_retries=0)
        assert (res.status, res.exit_code) == ("INCOMPLETE", 2), res.to_dict()
        assert "STANDBY_REPLAY_CONFLICT" in _codes(res, "INCOMPLETE")
        calls["n"] = 0  # the same conflict, retried once: the second transaction attests cleanly
        res = check_manifest_v7(s_su, lock, spec=spec, max_rc_retries=1)
        assert (res.status, res.exit_code) == ("PASS", 0) and calls["n"] == 2, res.to_dict()

        # Live promotion in the middle of the check: start/end recovery samples differ -> INCOMPLETE (exit 2).
        def promote(ctx: Any) -> None:
            with psycopg.connect(pair.dsn(pair.s_port, dbname="postgres"), autocommit=True) as s:
                assert s.execute("SELECT pg_promote(true, 30)").fetchone()[0] is True
            orig_helper(ctx)

        monkeypatch.setattr(vm, "_v7_check_live_override_max", promote)
        res = check_manifest_v7(s_su, lock, spec=spec)
        monkeypatch.undo()
        assert (res.status, res.exit_code) == ("INCOMPLETE", 2), res.to_dict()
        assert _codes(res) == {"STANDBY_PROMOTED_DURING_CHECK"}
        assert "discarded_findings" in res.findings[0].detail
        # The promoted node is now a primary on a new timeline: capture refuses it until rebind/disarm.
        with pytest.raises(ValueError, match="TIMELINE_CHANGED"):
            capture_manifest_v7(s_aud, spec)


# ---------------------------------------------------------------------------------------------------------------
# Tamper battery on a journaled cage with override_max (check FAIL + capture refusal, then clean again)
# ---------------------------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def jcage(pg: Any) -> Cage:
    return _install(pg, "w2j", journal=True, rls=True, override_max=2_000_000)


@pytest.fixture(scope="module")
def jlock(jcage: Cage) -> dict[str, Any]:
    lock = jcage.capture()
    _assert_clean(jcage, lock)
    return lock


def test_internal_fk_ri_triggers_and_full_pg_proc_metadata(jcage: Cage, jlock: dict[str, Any]) -> None:
    c, lock, p = jcage, jlock, jcage.p
    _tamper_case(c, lock, "ALTER TABLE pgcage.actions DISABLE TRIGGER ALL", "ALTER TABLE pgcage.actions ENABLE TRIGGER ALL",
                 {"LEDGER_FK_TRIGGER_DISABLED"})
    replica_one = ("DO $$DECLARE t text; BEGIN SELECT tgname INTO t FROM pg_trigger WHERE tgrelid = 'pgcage.action_events'::regclass "
                   "AND tgisinternal ORDER BY tgname LIMIT 1; EXECUTE format('ALTER TABLE pgcage.action_events ENABLE REPLICA TRIGGER %I', t); END$$")
    _tamper_case(c, lock, replica_one, "ALTER TABLE pgcage.action_events ENABLE TRIGGER ALL", {"LEDGER_FK_TRIGGER_DISABLED"})
    # The journal side of the mutual deferred FK pair (its RI triggers live on the journal and the receipts).
    _tamper_case(c, lock, f'ALTER TABLE "{p}_jl".postings DISABLE TRIGGER ALL', f'ALTER TABLE "{p}_jl".postings ENABLE TRIGGER ALL',
                 {"LEDGER_FK_TRIGGER_DISABLED", "BIJECTION_FK_DRIFT"})

    fn = "agent_api.get_v1(text,text,jsonb)"
    _tamper_case(c, lock, f"ALTER FUNCTION {fn} LEAKPROOF", f"ALTER FUNCTION {fn} NOT LEAKPROOF", {"ROUTINE_LEAKPROOF"})
    _tamper_case(c, lock, "ALTER FUNCTION pgcage._norm_tenant(text) SUPPORT pg_catalog.textlike_support",
                 "UPDATE pg_proc SET prosupport = 0 WHERE oid = 'pgcage._norm_tenant(text)'::regprocedure", {"ROUTINE_SUPPORT_FUNCTION"})
    fail_sig = "'pgcage_api.fail_v1(uuid,integer,text,boolean,boolean)'::regprocedure"
    _tamper_case(c, lock,
                 f"UPDATE pg_proc SET proargnames = '{{p_action_uid,p_claim_generation,p_error,p_uncertain,p_permanent}}' WHERE oid = {fail_sig}",
                 f"UPDATE pg_proc SET proargnames = '{{p_action_uid,p_claim_generation,p_error,p_permanent,p_uncertain}}' WHERE oid = {fail_sig}",
                 {"ROUTINE_SIGNATURE_META_DRIFT"})
    vg = "'pgcage._verify_grant(text,text[])'::regprocedure"
    names = c.su(f"SELECT proargnames FROM pg_proc WHERE oid = {vg}")[0][0]
    swapped = list(names)
    i, j = swapped.index("tenant_id"), swapped.index("actor")
    swapped[i], swapped[j] = swapped[j], swapped[i]
    _tamper_case(c, lock, f"UPDATE pg_proc SET proargnames = '{{{','.join(swapped)}}}' WHERE oid = {vg}",
                 f"UPDATE pg_proc SET proargnames = '{{{','.join(names)}}}' WHERE oid = {vg}", {"ROUTINE_SIGNATURE_META_DRIFT"})
    _tamper_case(c, lock, "ALTER FUNCTION pgcage._verify_grant(text,text[]) ROWS 7",
                 "ALTER FUNCTION pgcage._verify_grant(text,text[]) ROWS 1000", {"ROUTINE_SIGNATURE_META_DRIFT"})
    _tamper_case(c, lock, "ALTER FUNCTION agent_api._row_inv(text,jsonb) VOLATILE", "ALTER FUNCTION agent_api._row_inv(text,jsonb) STABLE",
                 {"ROUTINE_VOLATILITY_DRIFT"})
    _tamper_case(c, lock, "ALTER FUNCTION agent_api._row_inv(text,jsonb) SET SCHEMA pgcage",
                 "ALTER FUNCTION pgcage._row_inv(text,jsonb) SET SCHEMA agent_api", {"ROW_HELPER_SCHEMA_DRIFT", "MISSING_ROUTINE"})


def test_collation_identity_and_pg18_not_null_not_valid(jcage: Cage, jlock: dict[str, Any]) -> None:
    c, lock, p = jcage, jlock, jcage.p
    # A nondeterministic collation that is ALSO named "C": invisible to a name-only fingerprint (same collname).
    res = _tamper_case(
        c, lock,
        "CREATE COLLATION public.\"C\" (provider = icu, locale = 'und-u-ks-level2', deterministic = false); "
        "ALTER TABLE pgcage.tenant_limits ALTER COLUMN tenant_id TYPE text COLLATE public.\"C\"",
        "ALTER TABLE pgcage.tenant_limits ALTER COLUMN tenant_id TYPE text COLLATE pg_catalog.\"C\"; DROP COLLATION public.\"C\"",
        {"LEDGER_COLLATION_UNTRUSTED"})
    assert "LEDGER_COLUMN_SCHEMA_DRIFT" not in _codes(res), "the name-only fingerprint must not be what catches it"
    _tamper_case(
        c, lock,
        "ALTER TABLE pgcage.actions ALTER COLUMN amount DROP NOT NULL; "
        "ALTER TABLE pgcage.actions ADD CONSTRAINT actions_amount_nn NOT NULL amount NOT VALID",
        "ALTER TABLE pgcage.actions DROP CONSTRAINT actions_amount_nn; ALTER TABLE pgcage.actions ALTER COLUMN amount SET NOT NULL",
        {"CONSTRAINT_NOT_VALIDATED", "LEDGER_CONSTRAINT_UNVALIDATED"})
    # Bound table: attnotnull stays true under NOT NULL NOT VALID, so only the constraint scan sees it.
    _tamper_case(
        c, lock,
        f'ALTER TABLE "{p}_app".invoices ALTER COLUMN status DROP NOT NULL; '
        f'ALTER TABLE "{p}_app".invoices ADD CONSTRAINT inv_status_nn NOT NULL status NOT VALID',
        f'ALTER TABLE "{p}_app".invoices DROP CONSTRAINT inv_status_nn; ALTER TABLE "{p}_app".invoices ALTER COLUMN status SET NOT NULL',
        {"CONSTRAINT_NOT_VALIDATED"})
    _tamper_case(c, lock, f'ALTER TABLE "{p}_app".invoices ADD CONSTRAINT inv_pos CHECK (total_cents >= 0) NOT VALID',
                 f'ALTER TABLE "{p}_app".invoices DROP CONSTRAINT inv_pos', {"CONSTRAINT_NOT_VALIDATED"})
    _tamper_case(
        c, lock,
        f'ALTER TABLE "{p}_jl".postings ALTER COLUMN provider_ref DROP NOT NULL; '
        f'ALTER TABLE "{p}_jl".postings ADD CONSTRAINT j_ref_nn NOT NULL provider_ref NOT VALID',
        f'ALTER TABLE "{p}_jl".postings DROP CONSTRAINT j_ref_nn; ALTER TABLE "{p}_jl".postings ALTER COLUMN provider_ref SET NOT NULL',
        {"CONSTRAINT_NOT_VALIDATED"})


def test_session_replication_role_and_row_security_unconditional(jcage: Cage, jlock: dict[str, Any], pg: Any) -> None:
    c, lock, p = jcage, jlock, jcage.p
    rogue = f"{p}_rogue"
    c.su(f"CREATE ROLE {rogue} LOGIN PASSWORD 'pw'")
    try:
        _tamper_case(c, lock, f"ALTER ROLE {rogue} SET session_replication_role = replica",
                     f"ALTER ROLE {rogue} RESET session_replication_role", {"SESSION_REPLICATION_ROLE_GRANTED"})
        _tamper_case(c, lock, f'ALTER DATABASE "{c.db}" SET session_replication_role = replica',
                     f'ALTER DATABASE "{c.db}" RESET session_replication_role',
                     {"SESSION_REPLICATION_ROLE_GRANTED", "SESSION_REPLICATION_ROLE_NOT_ORIGIN"})
        res = _tamper_case(c, lock, f"GRANT SET ON PARAMETER session_replication_role TO {rogue}",
                           f"REVOKE SET ON PARAMETER session_replication_role FROM {rogue}", {"SESSION_REPLICATION_ROLE_GRANTED"})
        assert any(rogue in f.message for f in res.findings if f.code == "SESSION_REPLICATION_ROLE_GRANTED")
        _tamper_case(c, lock, f"GRANT ALTER SYSTEM ON PARAMETER session_replication_role TO {rogue}",
                     f"REVOKE ALTER SYSTEM ON PARAMETER session_replication_role FROM {rogue}", {"SESSION_REPLICATION_ROLE_GRANTED"})
        _tamper_case(c, lock, f"GRANT SET ON PARAMETER session_replication_role TO {p}_proj",
                     f"REVOKE SET ON PARAMETER session_replication_role FROM {p}_proj", {"SESSION_REPLICATION_ROLE_GRANTED"})
        _tamper_case(c, lock, f"GRANT ALTER SYSTEM ON PARAMETER row_security TO {rogue}",
                     f"REVOKE ALTER SYSTEM ON PARAMETER row_security FROM {rogue}", {"ROW_SECURITY_PARAMETER_GRANTED"})
        _tamper_case(c, lock, "GRANT SET ON PARAMETER row_security TO PUBLIC", "REVOKE SET ON PARAMETER row_security FROM PUBLIC",
                     {"ROW_SECURITY_PARAMETER_GRANTED"})
        _tamper_case(c, lock, f"ALTER ROLE {rogue} SET row_security = off", f"ALTER ROLE {rogue} RESET row_security",
                     {"ROW_SECURITY_DISABLED"})
    finally:
        c.su(f"DROP ROLE IF EXISTS {rogue}")

    # The same rules hold on a ZERO-table cage (no journal, no bound table, no projector).
    zp = "w2z"
    raw = tomllib.loads((Path(pgcage.presets.__file__).parent / "external_actions.toml").read_text(encoding="utf-8"))
    raw["cage"]["role_prefix"] = zp
    zspec = parse_spec_dict(raw)
    assert not zspec.tables and not zspec.projectors
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as s:
        s.execute(f'CREATE DATABASE "db_{zp}"')
        s.execute(f"CREATE ROLE {zp}_rogue LOGIN PASSWORD 'pw'")
    zcomp = compile_spec(zspec)
    zpw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(f"db_{zp}"), zcomp, passwords=zpw)
    zc = Cage(pg=pg, p=zp, db=f"db_{zp}", spec=zspec, pw=zpw, roles=zcomp.roles)
    zlock = zc.capture()
    _assert_clean(zc, zlock)
    _tamper_case(zc, zlock, f"ALTER ROLE {zp}_rogue SET session_replication_role = replica",
                 f"ALTER ROLE {zp}_rogue RESET session_replication_role", {"SESSION_REPLICATION_ROLE_GRANTED"})
    _tamper_case(zc, zlock, f"GRANT SET ON PARAMETER session_replication_role TO {zp}_rogue",
                 f"REVOKE SET ON PARAMETER session_replication_role FROM {zp}_rogue", {"SESSION_REPLICATION_ROLE_GRANTED"})
    _tamper_case(zc, zlock, f"GRANT ALTER SYSTEM ON PARAMETER session_replication_role TO {zp}_rogue",
                 f"REVOKE ALTER SYSTEM ON PARAMETER session_replication_role FROM {zp}_rogue", {"SESSION_REPLICATION_ROLE_GRANTED"})
    _tamper_case(zc, zlock, f"GRANT ALTER SYSTEM ON PARAMETER row_security TO {zp}_rogue",
                 f"REVOKE ALTER SYSTEM ON PARAMETER row_security FROM {zp}_rogue", {"ROW_SECURITY_PARAMETER_GRANTED"})


def test_predefined_broad_roles_require_tcb_or_declared_platform_admin(jcage: Cage, jlock: dict[str, Any], pg: Any) -> None:
    c, lock, p = jcage, jlock, jcage.p
    other = f"{p}_dba"
    c.su(f"CREATE ROLE {other} LOGIN PASSWORD 'pw'")
    try:
        _tamper_case(c, lock, f"GRANT pg_read_all_data TO {other}", f"REVOKE pg_read_all_data FROM {other}",
                     {"PREDEFINED_ROLE_UNTRUSTED_HOLDER"})
        _tamper_case(c, lock, f"GRANT pg_write_all_data TO {c.roles.exec}", f"REVOKE pg_write_all_data FROM {c.roles.exec}",
                     {"PREDEFINED_ROLE_CAGE_HOLDER"})
        _tamper_case(c, lock, f"GRANT pg_maintain TO {p}_tbl", f"REVOKE pg_maintain FROM {p}_tbl", {"PREDEFINED_ROLE_CAGE_HOLDER"})
        _tamper_case(c, lock, f"GRANT pg_read_all_data TO {p}_proj", f"REVOKE pg_read_all_data FROM {p}_proj",
                     {"PREDEFINED_ROLE_CAGE_HOLDER"})
        _tamper_case(c, lock, f"GRANT pg_read_all_data TO {p}_jown", f"REVOKE pg_read_all_data FROM {p}_jown",
                     {"PREDEFINED_ROLE_CAGE_HOLDER"})
        # Transitive membership counts too.
        _tamper_case(c, lock, f"CREATE ROLE {p}_mid NOLOGIN; GRANT pg_write_all_data TO {p}_mid; GRANT {p}_mid TO {other}",
                     f"DROP ROLE {p}_mid", {"PREDEFINED_ROLE_UNTRUSTED_HOLDER"})
    finally:
        c.su(f"DROP ROLE IF EXISTS {other}")

    # Declared [environment] platform_admin_roles (RDS rds_superuser / Neon / Supabase style) and their members pass.
    # Roles are cluster-wide: every OTHER cage in this cluster (which does not declare them) must and does FAIL on the
    # very same holders, so the grants are revoked again before the next cage is attested.
    pp = "w2pa"
    grant_platform = (f"GRANT pg_read_all_data, pg_write_all_data, pg_maintain TO {pp}_platform; "
                      f"GRANT ALTER SYSTEM ON PARAMETER session_replication_role TO {pp}_platform")
    revoke_platform = (f"REVOKE pg_read_all_data, pg_write_all_data, pg_maintain FROM {pp}_platform; "
                       f"REVOKE ALTER SYSTEM ON PARAMETER session_replication_role FROM {pp}_platform")
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as s:
        s.execute(f"CREATE ROLE {pp}_platform NOLOGIN; CREATE ROLE {pp}_dbadm LOGIN PASSWORD 'pw'; "
                  f"GRANT {pp}_platform TO {pp}_dbadm; CREATE ROLE {pp}_other LOGIN PASSWORD 'pw'; {grant_platform}")
    try:
        pcage = _install(pg, pp, platform_admins=(f"{pp}_platform",))
        plock = pcage.capture()
        _assert_clean(pcage, plock)
        _tamper_case(pcage, plock, f"GRANT pg_read_all_data TO {pp}_other", f"REVOKE pg_read_all_data FROM {pp}_other",
                     {"PREDEFINED_ROLE_UNTRUSTED_HOLDER"})
        res = c.check(lock)  # the jcage does NOT declare w2pa_platform: the same holders FAIL there
        assert res.exit_code == 1 and {"PREDEFINED_ROLE_UNTRUSTED_HOLDER", "SESSION_REPLICATION_ROLE_GRANTED"} <= _codes(res, "FAIL")
    finally:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as s:
            s.execute(revoke_platform)
    _assert_clean(c, lock)

    # A TCB-equivalent non-superuser installer (holds ADMIN on <prefix>_owner) may hold them too.
    ip = "w2in"
    db = _prepare_app(pg, ip)
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as s:
        s.execute(f'CREATE ROLE {ip}_inst LOGIN PASSWORD \'pw\' CREATEROLE NOINHERIT; GRANT CREATE ON DATABASE "{db}" TO {ip}_inst; '
                  f"GRANT {ip}_tbl TO {ip}_inst WITH ADMIN TRUE, INHERIT FALSE, SET FALSE")
    spec = parse_spec_dict(tomllib.loads(_spec_toml(ip, projector=False)))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    ipw = LoginPasswords.generate()
    install_v5(pg.dsn(f"{ip}_inst", "pw", db), comp, passwords=ipw)
    icage = Cage(pg=pg, p=ip, db=db, spec=spec, pw=ipw, roles=comp.roles)
    icage.su(f"GRANT pg_read_all_data TO {ip}_inst; GRANT ALTER SYSTEM ON PARAMETER session_replication_role TO {ip}_inst")
    try:
        ilock = icage.capture()
        _assert_clean(icage, ilock)
        assert c.check(lock).exit_code == 1  # ...but it is not TCB-equivalent for the jcage
    finally:
        icage.su(f"REVOKE pg_read_all_data FROM {ip}_inst; REVOKE ALTER SYSTEM ON PARAMETER session_replication_role FROM {ip}_inst")
    _assert_clean(c, lock)


def test_public_default_acl_database_schema_and_foreign_grants(jcage: Cage, jlock: dict[str, Any]) -> None:
    c, lock, p, r = jcage, jlock, jcage.p, jcage.roles
    _tamper_case(c, lock, "GRANT SELECT ON pgcage.pools TO PUBLIC", "REVOKE SELECT ON pgcage.pools FROM PUBLIC",
                 {"CAGE_OBJECT_PUBLIC_PRIVILEGE"})
    _tamper_case(c, lock, "GRANT EXECUTE ON FUNCTION pgcage.queue_metrics_v1() TO PUBLIC",
                 "REVOKE EXECUTE ON FUNCTION pgcage.queue_metrics_v1() FROM PUBLIC", {"CAGE_OBJECT_PUBLIC_PRIVILEGE"})
    _tamper_case(c, lock, f'GRANT SELECT (id) ON "{p}_app".invoices TO PUBLIC', f'REVOKE SELECT (id) ON "{p}_app".invoices FROM PUBLIC',
                 {"BOUND_TABLE_PUBLIC_PRIVILEGE"})
    _tamper_case(c, lock, f'GRANT SELECT ON "{p}_jl".postings TO PUBLIC', f'REVOKE SELECT ON "{p}_jl".postings FROM PUBLIC',
                 {"JOURNAL_PUBLIC_GRANT"})
    _tamper_case(c, lock, "CREATE TABLE public.side (x int); GRANT UPDATE ON public.side TO PUBLIC", "DROP TABLE public.side",
                 {"PUBLIC_RELATION_WRITE"})
    _tamper_case(c, lock, f'ALTER DEFAULT PRIVILEGES FOR ROLE {p}_tbl IN SCHEMA "{p}_app" GRANT SELECT ON TABLES TO {r.exec}',
                 f'ALTER DEFAULT PRIVILEGES FOR ROLE {p}_tbl IN SCHEMA "{p}_app" REVOKE SELECT ON TABLES FROM {r.exec}',
                 {"UNEXPECTED_DEFAULT_ACL"})
    _tamper_case(c, lock, f"ALTER DEFAULT PRIVILEGES FOR ROLE {p}_tbl GRANT INSERT ON TABLES TO PUBLIC",
                 f"ALTER DEFAULT PRIVILEGES FOR ROLE {p}_tbl REVOKE INSERT ON TABLES FROM PUBLIC", {"UNEXPECTED_DEFAULT_ACL"})
    _tamper_case(c, lock, f'GRANT CREATE ON DATABASE "{c.db}" TO {r.exec}', f'REVOKE CREATE ON DATABASE "{c.db}" FROM {r.exec}',
                 {"CAGE_ROLE_DATABASE_CREATE"})
    _tamper_case(c, lock, "GRANT CREATE ON SCHEMA public TO PUBLIC", "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
                 {"CAGE_ROLE_SCHEMA_CREATE"})
    _tamper_case(c, lock, f'GRANT USAGE ON SCHEMA "{p}_jl" TO {r.owner}', f'REVOKE USAGE ON SCHEMA "{p}_jl" FROM {r.owner}',
                 {"CAGE_ROLE_FOREIGN_PRIVILEGE"})
    _tamper_case(c, lock, f"CREATE FUNCTION public.app_fn() RETURNS int LANGUAGE sql AS 'SELECT 1'; "
                          f"GRANT EXECUTE ON FUNCTION public.app_fn() TO {r.worker}",
                 "DROP FUNCTION public.app_fn()", {"CAGE_ROLE_FOREIGN_PRIVILEGE"})
    _tamper_case(c, lock, f"GRANT USAGE ON SCHEMA agent_api TO {r.reader_role('inv')}",
                 f"REVOKE USAGE ON SCHEMA agent_api FROM {r.reader_role('inv')}", {"READER_AGENT_API_USAGE"})
    _tamper_case(c, lock, "ALTER EXTENSION plpgsql ADD FUNCTION pgcage.queue_metrics_v1()",
                 "ALTER EXTENSION plpgsql DROP FUNCTION pgcage.queue_metrics_v1()", {"CAGE_OBJECT_EXTENSION_MEMBER"})
    _tamper_case(c, lock, "CREATE POLICY latent ON pgcage.actions USING (false)", "DROP POLICY latent ON pgcage.actions",
                 {"LEDGER_POLICY_PRESENT"})
    _tamper_case(c, lock, f'CREATE POLICY hide ON "{p}_app".invoices AS RESTRICTIVE FOR SELECT TO PUBLIC USING (false)',
                 f'DROP POLICY hide ON "{p}_app".invoices', {"BOUND_TABLE_RESTRICTIVE_POLICY"})

    # Managed-cloud realism: none of these is a finding that fails the check.
    c.su(f"""
        CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
        CREATE ROLE {p}_anon NOLOGIN;
        ALTER DEFAULT PRIVILEGES FOR ROLE {p}_tbl IN SCHEMA "{p}_app" GRANT ALL ON TABLES TO {p}_anon;
        ALTER DEFAULT PRIVILEGES FOR ROLE {p}_tbl GRANT EXECUTE ON FUNCTIONS TO {p}_anon;
        CREATE POLICY supa_read ON "{p}_app".invoices AS PERMISSIVE FOR SELECT TO PUBLIC USING (org = current_user);
        GRANT CONNECT, TEMPORARY ON DATABASE "{c.db}" TO {r.exec}, {r.auditor};
        CREATE TABLE public.lookup (id int); GRANT SELECT ON public.lookup TO PUBLIC;
    """)
    try:
        res = c.check(lock)
        assert res.exit_code == 0, [f.to_dict() for f in res.findings if f.severity != "WARN"]
        assert [f.code for f in res.findings if "pg_stat_statements" in f.message] == []
        warns = [f for f in res.findings if f.code == "PUBLIC_RELATION_ACCESS"]
        assert [f.severity for f in warns] == ["WARN"] and "public.lookup" in warns[0].message
        relock = c.capture()  # capture blesses the same realistic state (WARNs never block capture)
        assert c.check(relock).exit_code == 0
    finally:
        c.su(f"""
            DROP TABLE public.lookup;
            REVOKE CONNECT, TEMPORARY ON DATABASE "{c.db}" FROM {r.exec}, {r.auditor};
            DROP POLICY supa_read ON "{p}_app".invoices;
            ALTER DEFAULT PRIVILEGES FOR ROLE {p}_tbl REVOKE EXECUTE ON FUNCTIONS FROM {p}_anon;
            ALTER DEFAULT PRIVILEGES FOR ROLE {p}_tbl IN SCHEMA "{p}_app" REVOKE ALL ON TABLES FROM {p}_anon;
            DROP ROLE {p}_anon;
            DROP EXTENSION pg_stat_statements;
        """)
    _assert_clean(c, lock)


def test_journal_table_hygiene(jcage: Cage, jlock: dict[str, Any]) -> None:
    c, lock, p = jcage, jlock, jcage.p
    j = f'"{p}_jl".postings'
    _tamper_case(c, lock, f"ALTER TABLE {j} ADD COLUMN echo bigint GENERATED ALWAYS AS (amount_cents * 2) VIRTUAL",
                 f"ALTER TABLE {j} DROP COLUMN echo", {"JOURNAL_GENERATED_COLUMN"})
    _tamper_case(c, lock, f"ALTER TABLE {j} ADD COLUMN echo bigint GENERATED ALWAYS AS (amount_cents * 2) STORED",
                 f"ALTER TABLE {j} DROP COLUMN echo", {"JOURNAL_GENERATED_COLUMN"})
    _tamper_case(c, lock, f'CREATE FUNCTION "{p}_jl".noop() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NEW; END$$; '
                          f'CREATE TRIGGER sneaky BEFORE INSERT ON {j} FOR EACH ROW EXECUTE FUNCTION "{p}_jl".noop()',
                 f'DROP TRIGGER sneaky ON {j}; DROP FUNCTION "{p}_jl".noop()', {"JOURNAL_USER_TRIGGER"})
    _tamper_case(c, lock, f"CREATE RULE swallow AS ON DELETE TO {j} DO INSTEAD NOTHING", f"DROP RULE swallow ON {j}",
                 {"JOURNAL_RULE"})
    _tamper_case(c, lock, f"ALTER TABLE {j} ENABLE ROW LEVEL SECURITY", f"ALTER TABLE {j} DISABLE ROW LEVEL SECURITY",
                 {"JOURNAL_RLS_ENABLED"})
    _tamper_case(c, lock, f"ALTER TABLE {j} FORCE ROW LEVEL SECURITY", f"ALTER TABLE {j} NO FORCE ROW LEVEL SECURITY",
                 {"JOURNAL_FORCE_RLS"})
    _tamper_case(c, lock, f"CREATE POLICY armed ON {j} USING (true)", f"DROP POLICY armed ON {j}", {"JOURNAL_POLICY"})
    _tamper_case(c, lock, f"GRANT DELETE ON {j} TO PUBLIC", f"REVOKE DELETE ON {j} FROM PUBLIC", {"JOURNAL_PUBLIC_GRANT"})
    _tamper_case(c, lock, f"CREATE ROLE {p}_intruder; GRANT INSERT ON {j} TO {p}_intruder", f"DROP OWNED BY {p}_intruder; DROP ROLE {p}_intruder",
                 {"JOURNAL_ACL_DRIFT"})
    _tamper_case(c, lock, f"GRANT TRUNCATE ON {j} TO {p}_proj", f"REVOKE TRUNCATE ON {j} FROM {p}_proj", {"JOURNAL_ACL_DRIFT"})
    _tamper_case(c, lock, f"GRANT {p}_jown TO {p}_proj WITH INHERIT FALSE, SET TRUE", f"REVOKE {p}_jown FROM {p}_proj",
                 {"JOURNAL_OWNER_SEPARATION"})
    # A bound-table owner or projector owning the journal's SCHEMA could drop the journal out from under the bijection.
    for schema_owner in (f"{p}_tbl", f"{p}_proj"):
        with _tampered(c, f'ALTER SCHEMA "{p}_jl" OWNER TO {schema_owner}', f'ALTER SCHEMA "{p}_jl" OWNER TO {p}_jown'):
            res = c.check(lock)
            assert res.exit_code == 1 and "BIJECTION_JOURNAL_DRIFT" in _codes(res, "FAIL"), res.to_dict()
            with pytest.raises(ValueError, match="must not be owned by a bound-table owner or projector"):
                c.capture()
        _assert_clean(c, lock)


def test_live_override_max_and_raised_limits(jcage: Cage, jlock: dict[str, Any]) -> None:
    c, lock = jcage, jlock
    insert = "INSERT INTO pgcage.tenant_limits (tenant_id, pool, cap_units, cap_count, paused) VALUES ('{t}', 'money', {u}, {n}, false)"
    _tamper_case(c, lock, insert.format(t="acme", u=9_000_000, n="NULL"), "DELETE FROM pgcage.tenant_limits WHERE tenant_id = 'acme'",
                 {"TENANT_LIMIT_EXCEEDS_OVERRIDE_MAX"})
    _tamper_case(c, lock, insert.format(t="acme", u="NULL", n=3_000_000), "DELETE FROM pgcage.tenant_limits WHERE tenant_id = 'acme'",
                 {"TENANT_LIMIT_EXCEEDS_OVERRIDE_MAX"})
    # Paused rows count too, and a value AT override_max is fine.
    _tamper_case(c, lock, "INSERT INTO pgcage.tenant_limits (tenant_id, pool, cap_units, paused) VALUES ('acme', 'money', 2000001, true)",
                 "DELETE FROM pgcage.tenant_limits WHERE tenant_id = 'acme'", {"TENANT_LIMIT_EXCEEDS_OVERRIDE_MAX"})
    with _tampered(c, insert.format(t="acme", u=2_000_000, n="NULL"), "DELETE FROM pgcage.tenant_limits WHERE tenant_id = 'acme'"):
        assert "RAISED_TENANT_LIMIT_DRIFT" in _codes(c.check(lock), "FAIL")  # drift vs the lock, still FAIL
        relock = c.capture()
        assert c.check(relock).exit_code == 0


def test_auth_marker_roles_inert_and_option_pinned(pg: Any, jcage: Cage, jlock: dict[str, Any]) -> None:
    mp = "w2mk"
    marker = f"{mp}_iam"
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as s:
        s.execute(f"CREATE ROLE {marker} NOLOGIN")
    mcage = _install(pg, mp, markers=(marker,))
    ex, wf = mcage.roles.exec, mcage.roles.writer_fn
    mcage.su(f"GRANT {marker} TO {ex} WITH INHERIT FALSE, SET FALSE")
    mlock = mcage.capture()
    _assert_clean(mcage, mlock)
    _tamper_case(mcage, mlock, f"GRANT {marker} TO {ex} WITH INHERIT TRUE", f"GRANT {marker} TO {ex} WITH INHERIT FALSE",
                 {"AUTH_MARKER_EDGE_UNPINNED"})
    _tamper_case(mcage, mlock, f"GRANT {marker} TO {ex} WITH SET TRUE", f"GRANT {marker} TO {ex} WITH SET FALSE",
                 {"AUTH_MARKER_EDGE_UNPINNED"})
    _tamper_case(mcage, mlock, f"GRANT {marker} TO {wf} WITH INHERIT FALSE, SET FALSE", f"REVOKE {marker} FROM {wf}",
                 {"AUTH_MARKER_ON_INTERNAL_ROLE"})
    _tamper_case(mcage, mlock, f"ALTER ROLE {marker} LOGIN", f"ALTER ROLE {marker} NOLOGIN", {"AUTH_MARKER_NOT_INERT"})
    _tamper_case(mcage, mlock, f'GRANT SELECT ON "{mp}_app".invoices TO {marker}', f'REVOKE SELECT ON "{mp}_app".invoices FROM {marker}',
                 {"AUTH_MARKER_NOT_INERT"})
    _tamper_case(mcage, mlock, f"GRANT pg_signal_backend TO {marker}", f"REVOKE pg_signal_backend FROM {marker}",
                 {"AUTH_MARKER_NOT_INERT"})
    # Without the declaration the very same pinned edge is an ordinary forbidden outbound membership.
    _tamper_case(jcage, jlock, f"GRANT {marker} TO {jcage.roles.exec} WITH INHERIT FALSE, SET FALSE",
                 f"REVOKE {marker} FROM {jcage.roles.exec}", {"CAGE_ROLE_OUTBOUND_MEMBERSHIP"})


def test_spec_revisions_head_history_and_digest_integrity(pg: Any) -> None:
    cage = _install(pg, "w2rv")
    spec2 = parse_spec_dict(tomllib.loads(_spec_toml("w2rv", pool_cap=900_000)))  # TIGHTENING -> rev 2
    mig = plan_spec_migration(cage.spec, spec2, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), spec2))
    cage.su(mig.sql)
    cage.spec = spec2
    lock = cage.capture()
    assert [h["rev"] for h in lock["compiled"]["spec_revision_history"]] == [1, 2]
    _assert_clean(cage, lock)
    saved = dict(cage.su("SELECT rev, spec::text FROM pgcage.spec_revisions"))
    path = "'{verbs,refund,approval_auto_max}'"
    for rev in (2, 1):  # head AND historical revision bodies
        res = _tamper_case(
            cage, lock,
            f"UPDATE pgcage.spec_revisions SET spec = jsonb_set(spec, {path}, '999999'::jsonb, true) WHERE rev = {rev}",
            f"UPDATE pgcage.spec_revisions SET spec = '{saved[rev]}'::jsonb WHERE rev = {rev}",
            {"SPEC_REVISION_BODY_TAMPERED"})
        assert any(f"rev {rev}" in f.message for f in res.findings if f.code == "SPEC_REVISION_BODY_TAMPERED")
    eng = cage.su("SELECT engine_version FROM pgcage.spec_revisions WHERE rev = 1")[0][0]
    _tamper_case(cage, lock, "UPDATE pgcage.spec_revisions SET engine_version = '0.0.1' WHERE rev = 1",
                 f"UPDATE pgcage.spec_revisions SET engine_version = '{eng}' WHERE rev = 1", {"SPEC_REVISION_HISTORY_DRIFT"},
                 capture=False)  # a rewritten-but-self-consistent history is lock drift (capture would re-pin it)
    _tamper_case(cage, lock,
                 "CREATE TABLE public.rev1 AS SELECT * FROM pgcage.spec_revisions WHERE rev = 1; DELETE FROM pgcage.spec_revisions WHERE rev = 1",
                 "INSERT INTO pgcage.spec_revisions SELECT * FROM public.rev1; DROP TABLE public.rev1", {"SPEC_REVISION_HISTORY_DRIFT"},
                 capture=False)
    _tamper_case(cage, lock,
                 "INSERT INTO pgcage.spec_revisions (rev, spec_sha256, compiled_sha256, engine_version, spec, applied_by) "
                 "SELECT 0, spec_sha256, compiled_sha256, engine_version, spec, applied_by FROM pgcage.spec_revisions WHERE rev = 1",
                 "DELETE FROM pgcage.spec_revisions WHERE rev = 0", {"SPEC_REVISION_SENTINEL_UNEXPECTED"})


def test_token_log_hygiene_warns_and_exit_code_rigor(jcage: Cage, jlock: dict[str, Any]) -> None:
    c, lock = jcage, jlock
    assert "TOKEN_LOG_HYGIENE" not in _codes(c.check(lock))  # harness: log_parameter_max_length = 0
    for setting in ("log_parameter_max_length = -1", "log_parameter_max_length_on_error = 512"):
        name = setting.split(" ")[0]
        c.su(f"ALTER SYSTEM SET {setting}")
        c.su("SELECT pg_reload_conf()")
        try:
            _wait_for(lambda n=name: c.su(f"SELECT current_setting('{n}')")[0][0] != "0", f"{name} reload")
            res = c.check(lock)
            assert (res.status, res.exit_code) == ("PASS", 0), res.to_dict()
            hyg = [f for f in res.findings if f.code == "TOKEN_LOG_HYGIENE"]
            assert len(hyg) == 1 and hyg[0].severity == "WARN" and name in hyg[0].message
        finally:
            c.su(f"ALTER SYSTEM RESET {name}")
            c.su("SELECT pg_reload_conf()")
            _wait_for(lambda n=name: c.su(f"SELECT current_setting('{n}')")[0][0] == "0", f"{name} reset")

    # Empty install_meta: a structured FAIL (exit 1), never a crash; capture refuses.
    with _tampered(c, "CREATE TABLE public.im AS SELECT * FROM pgcage.install_meta; DELETE FROM pgcage.install_meta",
                   "INSERT INTO pgcage.install_meta SELECT * FROM public.im; DROP TABLE public.im"):
        res = c.check(lock)
        assert (res.status, res.exit_code) == ("FAIL", 1) and "MISSING_INSTALL_META" in _codes(res, "FAIL"), res.to_dict()
        with pytest.raises(ValueError, match="MISSING_INSTALL_META"):
            c.capture()
    _assert_clean(c, lock)

    # Pre-connect lock/spec FAILs are never downgraded to exit 2 by a later connection failure.
    dead = c.aud.replace("port=5432", f"port={_free_port()}")
    assert "port=" in dead and dead != c.aud
    res = check_manifest_v7(dead, lock, spec=c.spec)
    assert (res.status, res.exit_code) == ("INCOMPLETE", 2) and _codes(res) == {"CONNECTION_FAILED"}
    tampered = copy.deepcopy(lock)
    tampered["compiled"]["compiled_sha256"] = "0" * 64
    res = check_manifest_v7(dead, tampered, spec=c.spec)
    assert (res.status, res.exit_code) == ("FAIL", 1) and {"LOCK_COMPILER_MISMATCH", "CONNECTION_FAILED"} <= _codes(res)
    other = parse_spec_dict(tomllib.loads(_spec_toml("w2j", journal=True, override_max=1_999_999)))
    res = check_manifest_v7(dead, lock, spec=other)
    assert (res.status, res.exit_code) == ("FAIL", 1) and "LOCK_SPEC_MISMATCH" in _codes(res, "FAIL")
    for bad, code in (({"format": "pgcage.lock/v6"}, "BAD_LOCK_FORMAT"), ({**lock, "compiled": []}, "MALFORMED_LOCK")):
        res = check_manifest_v7(c.aud, bad, spec=c.spec)
        assert (res.status, res.exit_code) == ("FAIL", 1) and code in _codes(res, "FAIL"), res.to_dict()
    malformed = copy.deepcopy(lock)
    malformed["compiled"]["spec_rev"] = True
    assert check_manifest_v7(c.aud, malformed, spec=c.spec).exit_code == 1
    missing = copy.deepcopy(lock)
    del missing["compiled"]["spec_revision_history"]
    res = check_manifest_v7(c.aud, missing, spec=c.spec)
    assert (res.status, res.exit_code) == ("INCOMPLETE", 2) and _codes(res) == {"INCOMPLETE_LOCK_MANIFEST"}
    missing["compiled"]["routine_digests"]["agent_api.get_v1(text,text,jsonb)"] = "0" * 64
    res = check_manifest_v7(c.aud, missing, spec=c.spec)
    assert (res.status, res.exit_code) == ("FAIL", 1) and "LOCK_DIGESTS_TAMPERED" in _codes(res, "FAIL")
    # A lock captured elsewhere with a clean live database still PASSes after all of the above.
    _assert_clean(c, lock)
    assert os.environ.get("PGCAGE_PG_BIN", "") == "" or Path(os.environ["PGCAGE_PG_BIN"]).is_dir()


# ---------------------------------------------------------------------------------------------------------------
# Wave 4 Stage 4B: trust-root closure, guarded-parameter reachability, builtins, ledger keys, Stage 4A objects
# ---------------------------------------------------------------------------------------------------------------

def test_w4b_transitive_admin_and_trust_root_inbound_closure(pg: Any) -> None:
    """Opus B-1 / Neon P0-1: a plain member of the non-superuser installer administers every cage role through it."""
    ip = "w4in"
    db = _prepare_app(pg, ip)
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as s:
        s.execute(f'CREATE ROLE {ip}_inst LOGIN PASSWORD \'pw\' CREATEROLE NOINHERIT; GRANT CREATE ON DATABASE "{db}" TO {ip}_inst; '
                  f"GRANT {ip}_tbl TO {ip}_inst WITH ADMIN TRUE, INHERIT FALSE, SET FALSE; CREATE ROLE {ip}_dev LOGIN CREATEROLE")
    spec = parse_spec_dict(tomllib.loads(_spec_toml(ip, projector=False)))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    pw = LoginPasswords.generate()
    install_v5(pg.dsn(f"{ip}_inst", "pw", db), comp, passwords=pw)
    cage = Cage(pg=pg, p=ip, db=db, spec=spec, pw=pw, roles=comp.roles)
    lock = cage.capture()
    assert set(map(tuple, lock["environment"]["role_admins"].values())) == {(f"{ip}_inst",)}
    _assert_clean(cage, lock)
    dev = f"{ip}_dev"
    try:
        # Nothing inheritable or settable, yet `is_admin_of_role` walks the edge: dev could ALTER ROLE ... PASSWORD.
        res = _tamper_case(cage, lock, f"GRANT {ip}_inst TO {dev} WITH INHERIT FALSE, SET FALSE", f"REVOKE {ip}_inst FROM {dev}",
                           {"UNEXPECTED_ROLE_ADMIN"})
        assert "INSTALLER_INBOUND_MEMBERSHIP" in _codes(res, "FAIL")
        assert cage.su(f"SELECT pg_has_role('{dev}', '{comp.roles.owner}', 'USAGE WITH ADMIN OPTION')") == [(False,)]
        # ... also through an intermediate role, and a membership no longer makes its holder TCB-equivalent.
        res = _tamper_case(cage, lock, f"CREATE ROLE {ip}_mid NOLOGIN; GRANT {ip}_inst TO {ip}_mid WITH INHERIT FALSE, SET FALSE; "
                                       f"GRANT {ip}_mid TO {dev}; GRANT pg_read_all_data TO {dev}",
                           f"REVOKE pg_read_all_data FROM {dev}; DROP ROLE {ip}_mid", {"INSTALLER_INBOUND_MEMBERSHIP"})
        assert {"UNEXPECTED_ROLE_ADMIN", "PREDEFINED_ROLE_UNTRUSTED_HOLDER"} <= _codes(res, "FAIL")
        # An inert direct edge (INHERIT, SET and ADMIN all false) into a cage role is never compiled either.
        _tamper_case(cage, lock, f"GRANT {comp.roles.exec} TO {dev} WITH INHERIT FALSE, SET FALSE",
                     f"REVOKE {comp.roles.exec} FROM {dev}", {"UNAUTHORIZED_ROLE_EDGE"})
    finally:
        cage.su(f"DROP ROLE IF EXISTS {dev}")


def test_w4b_guarded_parameter_set_and_admin_reachability(pg: Any) -> None:
    """Fable B-01 / Neon P0-2 / Sol B7: SET-only or ADMIN-only paths to a holder of SET on session_replication_role."""
    pp = "w4pa"
    platform, superuser, rogue = f"{pp}_platform", f"{pp}_super", f"{pp}_rogue"
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as s:
        s.execute(f"CREATE ROLE {platform} NOLOGIN; CREATE ROLE {superuser} SUPERUSER NOLOGIN; CREATE ROLE {rogue} LOGIN; "
                  f"GRANT SET ON PARAMETER session_replication_role TO {platform}")
    try:
        cage = _install(pg, pp, journal=True, platform_admins=(platform,))
        lock = cage.capture()
        _assert_clean(cage, lock)  # the declared platform admin may hold the privilege itself
        for member, edge in ((f"{pp}_proj", "INHERIT FALSE, SET TRUE"), (f"{pp}_jown", "INHERIT FALSE, SET TRUE"),
                             (f"{pp}_tbl", "INHERIT FALSE, SET FALSE, ADMIN TRUE")):
            res = _tamper_case(cage, lock, f"GRANT {platform} TO {member} WITH {edge}", f"REVOKE {platform} FROM {member}",
                               {"SESSION_REPLICATION_ROLE_GRANTED"})
            assert any(member in f.message and platform in f.message for f in res.findings), res.to_dict()
        _tamper_case(cage, lock, f"GRANT SET ON PARAMETER row_security TO {rogue}; GRANT {rogue} TO {pp}_proj WITH INHERIT FALSE, SET TRUE",
                     f"REVOKE {rogue} FROM {pp}_proj; REVOKE SET ON PARAMETER row_security FROM {rogue}",
                     {"ROW_SECURITY_PARAMETER_GRANTED"})
        # Any other non-superuser that can become a superuser; a declared platform admin may (its declared trust).
        _tamper_case(cage, lock, f"GRANT {superuser} TO {rogue} WITH INHERIT FALSE, SET TRUE", f"REVOKE {superuser} FROM {rogue}",
                     {"SESSION_REPLICATION_ROLE_GRANTED"})
        with _tampered(cage, f"GRANT {superuser} TO {platform} WITH INHERIT FALSE, SET TRUE", f"REVOKE {superuser} FROM {platform}"):
            _assert_clean(cage, lock)
        # Sol B9 / Neon P2-2: the platform-admin exemption follows privileges (INHERIT), never a bare membership.
        with _tampered(cage, f"GRANT pg_read_all_data TO {rogue}; GRANT {platform} TO {rogue} WITH INHERIT TRUE",
                       f"REVOKE {platform} FROM {rogue}; REVOKE pg_read_all_data FROM {rogue}"):
            _assert_clean(cage, lock)
        _tamper_case(cage, lock, f"GRANT pg_read_all_data TO {rogue}; GRANT {platform} TO {rogue} WITH INHERIT FALSE, SET FALSE",
                     f"REVOKE {platform} FROM {rogue}; REVOKE pg_read_all_data FROM {rogue}", {"PREDEFINED_ROLE_UNTRUSTED_HOLDER"})
    finally:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as s:
            s.execute(f"REVOKE SET ON PARAMETER session_replication_role FROM {platform}; "
                      f"DROP ROLE IF EXISTS {superuser}, {rogue}")


def test_w4b_builtins_ledger_keys_defaults_and_stage4a_objects(jcage: Cage, jlock: dict[str, Any]) -> None:
    c, lock, p = jcage, jlock, jcage.p
    # Fable B-02: CREATE OR REPLACE keeps a builtin's oid. A SQL body (PostgreSQL itself ships 50 SQL builtins) is only
    # detectable against the lock's digest, which is hashed client-side so the replaced sha256 cannot forge it.
    sha_def = c.su("SELECT pg_get_functiondef('pg_catalog.sha256(bytea)'::regprocedure)")[0][0]
    forged = lock["environment"]["builtin_routines_sha256"]  # what a self-vouching sha256 would return
    _tamper_case(c, lock, "CREATE OR REPLACE FUNCTION pg_catalog.sha256(bytea) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT "
                          f"AS $$ SELECT '\\x{forged}'::bytea $$", sha_def, {"UNTRUSTED_PG_CATALOG_OBJECT"}, capture=False)
    _tamper_case(c, lock, "CREATE OR REPLACE FUNCTION pg_catalog.sha256(bytea) RETURNS bytea LANGUAGE plpgsql IMMUTABLE STRICT "
                          "AS $$ BEGIN RETURN $1; END $$", sha_def, {"UNTRUSTED_PG_CATALOG_OBJECT"})
    # Fable B-05: a same-name widened key; Sol B6: a compiler COLLATE "C" column on another built-in collation.
    _tamper_case(c, lock, "ALTER TABLE pgcage.actions DROP CONSTRAINT actions_tenant_id_operation_id_key, "
                          "ADD CONSTRAINT actions_tenant_id_operation_id_key UNIQUE (tenant_id, operation_id, id)",
                 "ALTER TABLE pgcage.actions DROP CONSTRAINT actions_tenant_id_operation_id_key, "
                 "ADD CONSTRAINT actions_tenant_id_operation_id_key UNIQUE (tenant_id, operation_id)", {"LEDGER_CONSTRAINT_KEY_DRIFT"})
    _tamper_case(c, lock, 'ALTER TABLE pgcage.tenant_limits ALTER COLUMN tenant_id TYPE text COLLATE "POSIX"',
                 'ALTER TABLE pgcage.tenant_limits ALTER COLUMN tenant_id TYPE text COLLATE "C"', {"LEDGER_COLLATION_DRIFT"})
    # Opus B-4 / Fable B-06: a body-identical CREATE OR REPLACE that only changes an argument default.
    fail_sig = "pgcage_api.fail_v1(uuid,integer,text,boolean,boolean)"
    fail_def = c.su(f"SELECT pg_get_functiondef('{fail_sig}'::regprocedure)")[0][0]
    assert fail_def.count("boolean DEFAULT true") == 1, fail_def[:300]
    _tamper_case(c, lock, fail_def.replace("boolean DEFAULT true", "boolean DEFAULT false"), fail_def,
                 {"ROUTINE_SIGNATURE_META_DRIFT"})
    # Stage 4A: the deferred deciding-grant trigger and the claim cursor table.
    recreate = "\n".join(render_deciding_grant_trigger_sql(replace=True))
    _tamper_case(c, lock, "ALTER TABLE pgcage.action_events DISABLE TRIGGER pgcage_verify_deciding_grant",
                 "ALTER TABLE pgcage.action_events ENABLE TRIGGER pgcage_verify_deciding_grant", {"DECIDING_GRANT_TRIGGER_DRIFT"})
    _tamper_case(c, lock, "DROP TRIGGER pgcage_verify_deciding_grant ON pgcage.action_events", recreate,
                 {"DECIDING_GRANT_TRIGGER_DRIFT"})
    _tamper_case(c, lock, recreate.replace("  DEFERRABLE INITIALLY DEFERRED\n", ""), recreate, {"DECIDING_GRANT_TRIGGER_DRIFT"})
    _tamper_case(c, lock, "ALTER TABLE pgcage.claim_cursors ALTER COLUMN last_id SET DEFAULT 7",
                 "ALTER TABLE pgcage.claim_cursors ALTER COLUMN last_id SET DEFAULT 0", {"LEDGER_UNEXPECTED_DEFAULT"})
    _tamper_case(c, lock, 'ALTER TABLE pgcage.claim_cursors ALTER COLUMN verb TYPE text COLLATE "POSIX"',
                 'ALTER TABLE pgcage.claim_cursors ALTER COLUMN verb TYPE text COLLATE "C"', {"LEDGER_COLLATION_DRIFT"})
    assert c.su("SELECT verb, last_id FROM pgcage.claim_cursors") == [("refund", 0)]  # runtime rows: never pinned
    # Fable B-07: a tenant spend freeze is attested like a raised cap.
    with _tampered(c, "INSERT INTO pgcage.tenant_limits (tenant_id, pool, paused) VALUES ('frozen', 'money', true)",
                   "DELETE FROM pgcage.tenant_limits WHERE tenant_id = 'frozen'"):
        frozen = c.capture()
        assert [r["tenant_id"] for r in frozen["environment"]["raised_tenant_limits"] if r["paused"]] == ["frozen"]
        _assert_clean(c, frozen)
        c.su("UPDATE pgcage.tenant_limits SET paused = false WHERE tenant_id = 'frozen'")
        assert "RAISED_TENANT_LIMIT_DRIFT" in _codes(c.check(frozen), "FAIL")
    # Sol B9 / Neon P2-2: the reader's schema USAGE (no grant option); Sol B15: PUBLIC sequence USAGE is a write.
    rr = c.roles.reader_role("inv")
    _tamper_case(c, lock, f'REVOKE USAGE ON SCHEMA "{p}_app" FROM {rr}', f'GRANT USAGE ON SCHEMA "{p}_app" TO {rr}',
                 {"READER_SCHEMA_USAGE_DRIFT"})
    _tamper_case(c, lock, f'GRANT USAGE ON SCHEMA "{p}_app" TO {rr} WITH GRANT OPTION',
                 f'REVOKE GRANT OPTION FOR USAGE ON SCHEMA "{p}_app" FROM {rr}', {"READER_SCHEMA_USAGE_DRIFT"})
    _tamper_case(c, lock, "CREATE SEQUENCE public.w4_seq; GRANT USAGE ON SEQUENCE public.w4_seq TO PUBLIC",
                 "DROP SEQUENCE public.w4_seq", {"PUBLIC_RELATION_WRITE"})
    _tamper_case(c, lock, f"ALTER DEFAULT PRIVILEGES FOR ROLE {p}_tbl GRANT USAGE ON SEQUENCES TO PUBLIC",
                 f"ALTER DEFAULT PRIVILEGES FOR ROLE {p}_tbl REVOKE USAGE ON SEQUENCES FROM PUBLIC", {"UNEXPECTED_DEFAULT_ACL"})
    # Neon P1-1: ADMIN on the journal owner, or membership in the journal schema's owner.
    _tamper_case(c, lock, f"GRANT {p}_jown TO {p}_proj WITH ADMIN TRUE, INHERIT FALSE, SET FALSE", f"REVOKE {p}_jown FROM {p}_proj",
                 {"JOURNAL_OWNER_SEPARATION"})
    _tamper_case(c, lock, f'CREATE ROLE {p}_jsch NOLOGIN; ALTER SCHEMA "{p}_jl" OWNER TO {p}_jsch; GRANT {p}_jsch TO {p}_tbl',
                 f'ALTER SCHEMA "{p}_jl" OWNER TO {p}_jown; DROP ROLE {p}_jsch', {"JOURNAL_OWNER_SEPARATION"})


def test_w4b_guarded_setting_masking_session_gucs_event_triggers_and_temp(jcage: Cage, jlock: dict[str, Any]) -> None:
    c, lock, p, r = jcage, jlock, jcage.p, jcage.roles
    # Opus B-3 / Sol B8: an auditor-scoped default (any value) or the checking connection's own override masks the server.
    _tamper_case(c, lock, f"ALTER ROLE {r.auditor} SET session_replication_role = origin",
                 f"ALTER ROLE {r.auditor} RESET session_replication_role", {"GUARDED_SETTING_ROLE_DEFAULT"})
    res = check_manifest_v7(c.aud + " options='-c row_security=on'", lock, spec=c.spec)
    assert (res.status, res.exit_code) == ("INCOMPLETE", 2) and "GUARDED_SETTING_UNVERIFIABLE" in _codes(res), res.to_dict()
    # Opus B-5: the verdict no longer depends on client session settings (and planner drift stays visible).
    hostile = c.aud + (" options='-c TimeZone=Asia/Tokyo -c DateStyle=SQL,DMY -c IntervalStyle=iso_8601 "
                       "-c quote_all_identifiers=on -c extra_float_digits=-15 -c bytea_output=escape'")
    with _tampered(c, f"ALTER ROLE {r.exec} VALID UNTIL '2031-06-01 00:00:00+00'",
                   f"UPDATE pg_authid SET rolvaliduntil = NULL WHERE rolname = '{r.exec}'"):
        vlock = c.capture()
        assert (check_manifest_v7(hostile, vlock, spec=c.spec).exit_code, capture_manifest_v7(hostile, c.spec)["environment"]) == (
            0, vlock["environment"])
    cost = c.su("SELECT procost FROM pg_proc WHERE oid = 'pgcage_api.claim_v1(text,integer)'::regprocedure")[0][0]
    with _tampered(c, f"ALTER FUNCTION pgcage_api.claim_v1(text,integer) COST {cost + 20}",
                   f"ALTER FUNCTION pgcage_api.claim_v1(text,integer) COST {cost}"):
        assert "ROUTINE_COST_DRIFT" in _codes(check_manifest_v7(hostile, lock, spec=c.spec), "FAIL")
    # Sol B2: a DDL event trigger running non-superuser code is refused BEFORE canonicalization runs any DDL.
    c.su(f"CREATE ROLE {p}_evt NOLOGIN; CREATE FUNCTION public.w4_evt() RETURNS event_trigger LANGUAGE plpgsql "
         f"AS $$BEGIN RAISE EXCEPTION 'w4_evt_ran'; END$$; ALTER FUNCTION public.w4_evt() OWNER TO {p}_evt")
    try:
        res = _tamper_case(c, lock, "CREATE EVENT TRIGGER w4_evt ON ddl_command_start EXECUTE FUNCTION public.w4_evt()",
                           "DROP EVENT TRIGGER w4_evt", {"INVARIANT_VIEW_PARITY_UNVERIFIABLE"})
        assert not any("w4_evt_ran" in f.message for f in res.findings)
        assert any("w4_evt -> public.w4_evt()" in f.message for f in res.findings), res.to_dict()
    finally:
        c.su(f"DROP FUNCTION public.w4_evt(); DROP ROLE {p}_evt")
    # ... while a superuser-owned one (Supabase-style platform triggers) is the TCB's own and attests normally.
    with _tampered(c, "CREATE FUNCTION public.w4_evt_ok() RETURNS event_trigger LANGUAGE plpgsql AS $$BEGIN NULL; END$$; "
                      "CREATE EVENT TRIGGER w4_evt_ok ON ddl_command_end EXECUTE FUNCTION public.w4_evt_ok()",
                   "DROP EVENT TRIGGER w4_evt_ok; DROP FUNCTION public.w4_evt_ok()"):
        _assert_clean(c, c.capture())
    # Neon P1-3: a CIS-hardened database (TEMPORARY revoked from PUBLIC) names the exact grant the auditor needs.
    with _tampered(c, f'REVOKE TEMPORARY ON DATABASE "{c.db}" FROM PUBLIC', f'GRANT TEMPORARY ON DATABASE "{c.db}" TO PUBLIC'):
        hint = f'GRANT TEMPORARY ON DATABASE "{c.db}" TO "{r.auditor}"'
        res = c.check(lock)
        assert res.exit_code == 1 and any(hint in f.message for f in res.findings
                                          if f.code == "INVARIANT_VIEW_PARITY_UNVERIFIABLE"), res.to_dict()
        with pytest.raises(ValueError, match=hint):
            c.capture()
    _assert_clean(c, lock)


def test_w4b_composite_tenant_key_and_lock_precheck_shapes(pg: Any, jcage: Cage, jlock: dict[str, Any], tmp_path: Path) -> None:
    # Neon P1-2: key = ["id"] on a (tenant, id) primary key is accepted by introspection, so it must attest too.
    cage = _install(pg, "w4ck", key=("id",))
    _assert_clean(cage, cage.capture())
    # Sol B3 / B4 / Neon P2-1: malformed or tampered lock shapes are controlled verdicts, never a TypeError.
    c, lock = jcage, jlock
    for mutate, code, exit_code in (
        (lambda bt: bt.__setitem__("not_null", [["org"]]), "MALFORMED_LOCK", 1),
        (lambda bt: bt.__setitem__("enum_cols", None), "MALFORMED_LOCK", 1),
        (lambda bt: bt.__setitem__("key_columns", ["id"]), "LOCK_BOUND_TABLE_TAMPERED", 1),
        (lambda bt: bt.__setitem__("reader_role", c.roles.exec), "LOCK_BOUND_TABLE_TAMPERED", 1),
    ):
        bad = copy.deepcopy(lock)
        mutate(bad["compiled"]["bound_tables"]["inv"])
        res = check_manifest_v7(c.aud, bad, spec=c.spec)
        assert (res.exit_code, code in _codes(res, "FAIL")) == (exit_code, True), res.to_dict()
    missing = copy.deepcopy(lock)
    del missing["compiled"]["spec_sha256"]
    res = check_manifest_v7(c.aud, missing, spec=c.spec)
    assert (res.status, res.exit_code) == ("INCOMPLETE", 2) and _codes(res) == {"INCOMPLETE_LOCK_MANIFEST"}, res.to_dict()
    path = tmp_path / "list.lock"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported lock format 'list'"):
        vm.read_manifest_v7(path)


# ---------------------------------------------------------------------------------------------------------------
# W5 Round 2 (Track 1, Domain B)
# ---------------------------------------------------------------------------------------------------------------

def test_w5_role_reachability_closure_and_mixed_chain_journal_separation(pg: Any) -> None:
    """Neon B-01 / Sol B-5 / Opus B-1 / Fable B-03 and Neon B-02 / Sol B-13: ANY membership into a superuser, SET and
    ADMIN reach to a parameter holder from every non-superuser, and mixed chains into the journal owner."""
    pp = "w5re"
    platform, superuser, rogue, mid = f"{pp}_platform", f"{pp}_super", f"{pp}_rogue", f"{pp}_mid"
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as s:
        s.execute(f"CREATE ROLE {platform} NOLOGIN; CREATE ROLE {superuser} SUPERUSER NOLOGIN; CREATE ROLE {rogue} LOGIN; "
                  f"CREATE ROLE {mid} NOLOGIN NOINHERIT; GRANT SET ON PARAMETER session_replication_role TO {platform}")
    try:
        cage = _install(pg, pp, journal=True, platform_admins=(platform,))
        lock = cage.capture()
        _assert_clean(cage, lock)
        srr = {"SESSION_REPLICATION_ROLE_GRANTED"}
        # INHERIT-only membership in a superuser carries owner rights over every builtin (SET / ADMIN already failed).
        _tamper_case(cage, lock, f"GRANT {superuser} TO {rogue} WITH INHERIT TRUE, SET FALSE", f"REVOKE {superuser} FROM {rogue}", srr)
        # ADMIN on a declared platform admin that can SET to a superuser (a cage-adjacent role is never exempt).
        _tamper_case(cage, lock, f"GRANT {superuser} TO {platform} WITH INHERIT FALSE, SET TRUE; "
                                 f"GRANT {platform} TO {pp}_proj WITH INHERIT FALSE, SET FALSE, ADMIN TRUE",
                     f"REVOKE {platform} FROM {pp}_proj; REVOKE {superuser} FROM {platform}", srr)
        # A non-adjacent login with SET on the parameter-holding platform admin, and a 2-hop ADMIN -> SET chain.
        _tamper_case(cage, lock, f"GRANT {platform} TO {rogue} WITH INHERIT FALSE, SET TRUE", f"REVOKE {platform} FROM {rogue}", srr)
        _tamper_case(cage, lock, f"GRANT {platform} TO {mid} WITH INHERIT FALSE, SET TRUE; "
                                 f"GRANT {mid} TO {pp}_tbl WITH INHERIT FALSE, SET FALSE, ADMIN TRUE",
                     f"REVOKE {mid} FROM {pp}_tbl; REVOKE {platform} FROM {mid}", srr)
        # SET -> INHERIT into the journal owner (each homogeneous pg_has_role mode alone sees nothing).
        _tamper_case(cage, lock, f"GRANT {pp}_jown TO {mid} WITH INHERIT TRUE, SET FALSE; GRANT {mid} TO {pp}_proj WITH INHERIT FALSE, SET TRUE",
                     f"REVOKE {mid} FROM {pp}_proj; REVOKE {pp}_jown FROM {mid}", {"JOURNAL_OWNER_SEPARATION"})
        # A declared platform admin's own INHERIT member keeps its declared trust.
        with _tampered(cage, f"GRANT {platform} TO {rogue} WITH INHERIT TRUE", f"REVOKE {platform} FROM {rogue}"):
            _assert_clean(cage, lock)
    finally:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as s:
            s.execute(f"REVOKE SET ON PARAMETER session_replication_role FROM {platform}; "
                      f"DROP ROLE IF EXISTS {superuser}, {rogue}, {mid}")


def test_w5_lock_flags_identity_role_default_masking_and_startup_findings(jcage: Cage, jlock: dict[str, Any]) -> None:
    """Neon B-03 / Sol B-3 (lock anchored to the spec), Neon B-04 (role-default masking, capture refuses INCOMPLETE),
    Sol B-6 (a later lock timeout keeps an earlier startup FAIL)."""
    c, lock = jcage, jlock
    with _tampered(c, "UPDATE pgcage.install_meta SET allow_global_approver = true",
                   "UPDATE pgcage.install_meta SET allow_global_approver = false"):
        bad = copy.deepcopy(lock)
        bad["compiled"]["allow_global_approver"] = True
        res = c.check(bad)
        assert res.exit_code == 1 and {"LOCK_COMPILED_FLAG_TAMPERED", "INSTALL_META_DRIFT"} <= _codes(res, "FAIL"), res.to_dict()
    bad = copy.deepcopy(lock)
    bad["compiled"]["bound_tables"]["inv"]["col_types"]["secret_col"] = "text"
    assert "LOCK_BOUND_TABLE_TAMPERED" in _codes(c.check(bad), "FAIL")
    bad = copy.deepcopy(lock)
    del bad["environment"]["identity"]["timeline_id"]
    res = c.check(bad)
    assert (res.status, res.exit_code) == ("INCOMPLETE", 2) and "INCOMPLETE_LOCK_MANIFEST" in _codes(res), res.to_dict()

    with psycopg.connect(c.pg.superuser_dsn("postgres"), autocommit=True) as s:
        s.execute("CREATE ROLE w5_chk LOGIN SUPERUSER PASSWORD 'pw'; ALTER ROLE w5_chk SET row_security = on")
    try:
        dsn = c.pg.dsn("w5_chk", "pw", c.db)
        res = check_manifest_v7(dsn, lock, spec=c.spec)
        assert (res.status, res.exit_code) == ("INCOMPLETE", 2) and "GUARDED_SETTING_UNVERIFIABLE" in _codes(res), res.to_dict()
        with pytest.raises(ValueError, match="refusing to capture lock: GUARDED_SETTING_UNVERIFIABLE"):
            capture_manifest_v7(dsn, c.spec)
    finally:
        with psycopg.connect(c.pg.superuser_dsn("postgres"), autocommit=True) as s:
            s.execute("DROP ROLE w5_chk")

    with _tampered(c, "ALTER TABLE pgcage.coord_lock RENAME TO coord_lock_w5", "ALTER TABLE pgcage.coord_lock_w5 RENAME TO coord_lock"):
        with psycopg.connect(c.dsn(), autocommit=False) as holder:
            holder.execute("LOCK TABLE pgcage.v_grant_invariants IN ACCESS EXCLUSIVE MODE")
            res = check_manifest_v7(c.aud, lock, spec=c.spec, lock_timeout_ms=300)
            holder.rollback()
        assert res.exit_code == 1 and "COORD_LOCK_MISSING" in _codes(res, "FAIL"), res.to_dict()
        assert "MIGRATION_LOCK_TIMEOUT" in _codes(res, "INCOMPLETE")
    _assert_clean(c, lock)


def test_w5_builtins_event_triggers_ledger_truth_journal_amount_and_inheritance(jcage: Cage, jlock: dict[str, Any]) -> None:
    """Opus B-1 / Neon B-10 / Sol B-8, Fable B-04, Sol B-9 / B-10 / Neon B-09, Sol B-14 / Neon B-08, Fable B-09 and
    Sol A6 / Opus C-2 on the attestation side."""
    c, lock, p = jcage, jlock, jcage.p
    boot = c.su("SELECT rolname FROM pg_roles WHERE oid = 10")[0][0]
    untrusted = {"UNTRUSTED_PG_CATALOG_OBJECT"}
    _tamper_case(c, lock, "ALTER FUNCTION pg_catalog.clock_timestamp() IMMUTABLE",
                 "ALTER FUNCTION pg_catalog.clock_timestamp() VOLATILE", untrusted, capture=False)
    _tamper_case(c, lock, "REVOKE EXECUTE ON FUNCTION pg_catalog.gen_random_uuid() FROM PUBLIC",
                 "UPDATE pg_catalog.pg_proc SET proacl = NULL WHERE oid = 'pg_catalog.gen_random_uuid()'::regprocedure",
                 untrusted, capture=False)
    c.su(f"CREATE ROLE {p}_w5own NOLOGIN; CREATE FUNCTION public.w5_login() RETURNS event_trigger LANGUAGE plpgsql "
         f"AS $$BEGIN NULL; END$$; ALTER FUNCTION public.w5_login() OWNER TO {p}_w5own")
    try:
        _tamper_case(c, lock, f"ALTER FUNCTION pg_catalog.lower(text) OWNER TO {p}_w5own",
                     f"ALTER FUNCTION pg_catalog.lower(text) OWNER TO {boot}", untrusted)
        _tamper_case(c, lock, "CREATE EVENT TRIGGER w5_login ON login EXECUTE FUNCTION public.w5_login()",
                     "DROP EVENT TRIGGER w5_login", {"UNTRUSTED_EVENT_TRIGGER"})
    finally:
        c.su(f"DROP FUNCTION public.w5_login(); DROP ROLE {p}_w5own")

    fk = "ALTER TABLE pgcage.action_events DROP CONSTRAINT action_events_action_id_fkey, ADD CONSTRAINT action_events_action_id_fkey " \
         "FOREIGN KEY (action_id) REFERENCES pgcage.actions(id)"
    _tamper_case(c, lock, fk + " ON DELETE CASCADE", fk, {"LEDGER_FK_DEF_DRIFT"})
    chk = "ALTER TABLE pgcage.readers DROP CONSTRAINT readers_mode_check, ADD CONSTRAINT readers_mode_check CHECK "
    _tamper_case(c, lock, chk + "(true)", chk + "(mode IN ('get', 'list'))", {"LEDGER_CONSTRAINT_PREDICATE_TAMPERED"})
    _tamper_case(c, lock, "ALTER TABLE pgcage.claim_cursors ALTER COLUMN last_id DROP NOT NULL",
                 "ALTER TABLE pgcage.claim_cursors ALTER COLUMN last_id SET NOT NULL", {"LEDGER_COLUMN_NULLABLE"})
    _tamper_case(c, lock, "DROP INDEX pgcage.bound_tables_active_rel_uidx",
                 "CREATE UNIQUE INDEX bound_tables_active_rel_uidx ON pgcage.bound_tables (schema_name, table_name) "
                 "WHERE unbound_rev IS NULL", {"LEDGER_INDEX_DRIFT", "LEDGER_INDEX_DEF_DRIFT"})

    amount = f'ALTER TABLE "{p}_jl".postings ALTER COLUMN amount_cents TYPE '
    _tamper_case(c, lock, amount + "smallint", amount + "bigint", {"BIJECTION_JOURNAL_DRIFT"}, capture=False)
    _tamper_case(c, lock, amount + "integer", amount + "bigint", {"BIJECTION_LOCK_DRIFT"}, capture=False)
    _tamper_case(c, lock, f'CREATE TABLE "{p}_app".w5_parent (); ALTER TABLE "{p}_app".invoices INHERIT "{p}_app".w5_parent',
                 f'ALTER TABLE "{p}_app".invoices NO INHERIT "{p}_app".w5_parent; DROP TABLE "{p}_app".w5_parent',
                 {"BOUND_TABLE_CONTRACT_DRIFT"}, capture=False)
    assert lock["compiled"]["bijection"]["journal_column_types"]["amount_cents"] == "bigint"


def test_w5_standby_timeline_verdict_tolerates_a_lagging_restartpoint() -> None:
    """Sol B-7: a restartpoint trailing a replayed rebind is INCOMPLETE; only live or ahead evidence is a FAIL."""
    v = vm.standby_timeline_verdict
    live = {"standby_received_timeline_id": 3, "standby_checkpoint_timeline_id": 2, "standby_min_recovery_timeline_id": 2,
            "timeline_verified": True}
    assert v(3, live)[:2] == ("INCOMPLETE", "STANDBY_TIMELINE_LAGGING")
    assert v(3, {**live, "standby_checkpoint_timeline_id": 3, "standby_min_recovery_timeline_id": 3}) is None
    assert v(3, {**live, "standby_received_timeline_id": 4})[:2] == ("FAIL", "TIMELINE_CHANGED")
    assert v(3, {**live, "standby_received_timeline_id": None, "standby_checkpoint_timeline_id": 4,
                 "timeline_verified": False})[:2] == ("FAIL", "TIMELINE_CHANGED")
    assert v(3, {"standby_checkpoint_timeline_id": 3, "timeline_verified": False})[1] == "STANDBY_TIMELINE_UNVERIFIABLE"

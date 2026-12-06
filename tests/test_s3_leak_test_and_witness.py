"""Stage 3 · Spike 1 falsification suite: `pgcage try`, the Worst-Case Card, and the semantic witness.

Every gate runs against live PostgreSQL 18.7 (and real PgBouncer 1.26 where a pooler is involved):

* G1.1  read-only X-ray: no xid, ACCESS SHARE only, concurrent reader + writer, all four pinned
        unmodified OSS schemas, under 5 s warm, no credential and no row data in any output.
* G1.2  fenced `--rehearse`: refuses on concurrent DDL / maintenance and behind a transaction
        pooler, is ended by the server when the client stalls, sends no PASSWORD clause, and leaves
        a byte-identical catalog after ROLLBACK.
* G1.3  Worst-Case Card: `COALESCE(tenant_override, pool.cap)` arithmetic, `override_max` enforced
        in SQL (and mutant-tested), and every printed ceiling attained by real traffic, `+1` -> P0402.
* G1.4  semantic witness: differential against live PostgreSQL at every boundary, witnesses replayed
        on two separately compiled clusters, and the loosening gate untouched by the evidence.

Set `PGCAGE_S3_EVIDENCE_JSON=<path>` to dump the measured timings and replays the proof report cites.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from pathlib import Path
from typing import Any, Callable, Iterator

import psycopg
import pytest
from psycopg.conninfo import make_conninfo

from pgcage import leak_test, policy_witness
from pgcage.compiler import (
    TableCatalogInfo,
    _render_override_max_guard,
    _render_override_max_post_guard,
    compile_spec,
    introspect_spec_tables,
)
from pgcage.installer import LoginPasswords, install_v5, set_role_password
from pgcage.leak_test import (
    ALL_ROWS,
    FORMAT_CARD,
    FORMAT_LEAKTEST,
    NOT_CHANGED,
    OVERRIDE_UNBOUNDED,
    TryRefused,
    assert_no_plaintext_password,
    build_worst_case_card,
    card_summary_line,
    catalog_fingerprint,
    read_live_tenant_limits,
    rehearsal_sql,
    render_card_markdown,
    render_card_text,
    render_try_text,
    run_try,
    try_exit_code,
)
from pgcage.migrator import MigrationError, diff_specs, plan_spec_migration
from pgcage.pg_harness import (SOCKET_PORT, EphemeralPostgres, create_ephemeral_pg, find_pg_bin,
                               live_cluster_pids, postgres_pids)
from pgcage.policy_witness import (
    INT_TYPE_BOUNDS,
    IntDomain,
    column_domain,
    compare_verb,
    extract_fragment,
    replay_witness,
    witness_migration,
)
from pgcage.spec import PredicateSpec, SpecError, load_preset, parse_canonical_spec, parse_spec_dict, preset_toml_text
from pgcage.v5_runtime import PgCageV1Client, generate_token
from pgcage.verifier import _bootstrap_spec_tables, _sample_args
from tests.test_v06_oss_adoption import _scoped_catalog_snapshot, loaded_oss_db

pytestmark = pytest.mark.needs_pg

OSS_FIXTURES: dict[str, tuple[str, ...]] = {
    "supabase-starter": ("bootstrap_supabase.sql",),
    "basejump": ("bootstrap_supabase.sql", "bootstrap_basejump.sql"),
    "calcom": (),
    "documenso": (),
}
OSS_TABLES = {"calcom": 102, "documenso": 58}
# One real committed write per fixture, against an upstream table, made while the X-ray holds its snapshot.
OSS_WRITER: dict[str, tuple[str, str]] = {
    "supabase-starter": ('public.products', "INSERT INTO public.products (id, active, name) VALUES ('prod_try_w', true, 'W')"),
    "basejump": ('auth.users', "INSERT INTO auth.users (id, email) VALUES ('99999999-9999-4999-8999-999999999999', 'w@bj.example')"),
    "calcom": ('public.users', "INSERT INTO public.users (id, uuid, email, name) VALUES (7, '77777777-7777-4777-8777-777777777777', 'w@cal.example', 'W')"),
    "documenso": ('public."Counter"', "INSERT INTO public.\"Counter\" (id, value) VALUES ('pgcage_try_w', 1)"),
}

# v0.7.0 baseline reference: (spec_sha256, compiled_sha256, sha256(full_install_sql)) for every shipped preset.
# W2 / W5 / W7 / W8 / W9 / W16: regenerated for the core hardening SQL (override_max still absent => byte-identical to the
# omitted form; W16: RLS SELECT policy check, completion-time requires_projection, 1-D p_scopes guard, starts_with scope).
V060_PRESET_DIGESTS = {
    "orders_refunds": ("c145368c4a10fc04907e1956fed93a6dfc7346c07e82be77b53f317b021a1ecf",
                       "325a9972a855296267011dfec2a790a7fcd578ae0a465a8ff46e1f83b29fa356",
                       "973ddc347955dc87c5a491329a50603a24add60264611e5c6386750d0e1aff6c"),
    "saas_support": ("70fe77fcb10db212e7d6ea7d2d9b929282da37675e668a0f5979b7df00e426ac",
                     "05bd9609bdc4b3be84963582265b686147da9bbd847d1fdca6fba634a4e0007c",
                     "9feeabcd83103c130098954cabcfb3c32547fc159b08e5d9589c51e26c2983ec"),
    "external_actions": ("90f11d80c1ad612c407a0cf359e68a97cdc34b5a43a3458bd1c94443d8a4e79c",
                         "fed74b529e5600bd305f64f6c4b03668fe69d627c0069433a369f83e6ec54f9e",
                         "e74806c0ba7d152e16658b7a1be3284966030e23d527c9f3121758e013f4cfb0"),
}

EVIDENCE: dict[str, Any] = {}
_SPAWNED_BOUNCERS: list[subprocess.Popen[bytes]] = []


# ----------------------------------------------------------------------------------------------
# Harness
# ----------------------------------------------------------------------------------------------

@pytest.fixture(scope="module", autouse=True)
def evidence_and_no_stray_bouncers() -> Iterator[None]:
    yield
    alive = [p.pid for p in _SPAWNED_BOUNCERS if p.poll() is None]
    assert not alive, f"pgbouncer processes still running: {alive}"
    out = os.environ.get("PGCAGE_S3_EVIDENCE_JSON")
    if out:
        Path(out).write_text(json.dumps(EVIDENCE, indent=2, sort_keys=True, default=str), encoding="utf-8")


@pytest.fixture(scope="module")
def oss() -> Iterator[Callable[[str], tuple[str, Any]]]:
    """Each pinned upstream schema is replayed once per module, on its own PostgreSQL 18.7 cluster."""
    bin_dir, _ = find_pg_bin()
    before = set(postgres_pids(bin_dir))
    with contextlib.ExitStack() as stack:
        cache: dict[str, tuple[str, Any]] = {}

        def get(name: str) -> tuple[str, Any]:
            if name not in cache:
                cache[name] = stack.enter_context(loaded_oss_db(name, OSS_FIXTURES[name]))
            return cache[name]

        yield get
    # `pg_ctl -m immediate stop` returns when the postmaster is gone; wait for its children too, so the
    # session-wide stray-process check never races this fixture's own teardown.
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        tracked = {p for pids in live_cluster_pids().values() for p in pids}
        if not (set(postgres_pids(bin_dir)) - before - tracked):
            break
        time.sleep(0.05)


def sqlstate(fn: Callable[[], Any]) -> str:
    try:
        fn()
    except psycopg.Error as exc:
        return exc.sqlstate or "?"
    return "OK"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _roles_snapshot(dsn: str) -> list[tuple]:
    with psycopg.connect(dsn, autocommit=True) as c:
        return c.execute("SELECT rolname, rolsuper, rolcanlogin, rolconfig::text FROM pg_roles ORDER BY 1").fetchall()


def _independent_catalog_digest(dsn: str) -> str:
    """A second opinion on 'nothing changed', built from different queries than `catalog_fingerprint`."""
    with psycopg.connect(dsn, autocommit=True) as c:
        scoped = _scoped_catalog_snapshot(c)["digest"]
        extra = c.execute(
            "SELECT (SELECT count(*) FROM pg_class), (SELECT count(*) FROM pg_proc), (SELECT count(*) FROM pg_namespace), "
            "(SELECT count(*) FROM pg_attribute WHERE attacl IS NOT NULL), (SELECT count(*) FROM pg_policy), "
            "(SELECT count(*) FROM pg_auth_members), (SELECT count(*) FROM pg_depend), (SELECT count(*) FROM pg_shdepend)"
        ).fetchone()
    return hashlib.sha256(json.dumps([scoped, list(extra), _roles_snapshot(dsn)], default=str).encode()).hexdigest()


@contextlib.contextmanager
def pgbouncer(pg: EphemeralPostgres, dbname: str, *, pool_mode: str = "transaction", pool_size: int = 3) -> Iterator[str]:
    """A real `pgbouncer` child on a loopback port in front of `pg`; yields a superuser DSN through it."""
    exe = shutil.which("pgbouncer")
    if exe is None:
        pytest.skip("pgbouncer binary not on PATH")
    workdir = Path(tempfile.mkdtemp(prefix="pgcage_s3_pgb_"))
    port = _free_port()
    fd = os.open(workdir / "userlist.txt", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, f'"{pg.superuser}" "{pg.superuser_password}"\n'.encode())
    finally:
        os.close(fd)
    (workdir / "pgbouncer.ini").write_text(
        f"[databases]\n{dbname} = host={pg.sock_dir} port={SOCKET_PORT} dbname={dbname}\n\n"
        f"[pgbouncer]\nlisten_addr = 127.0.0.1\nlisten_port = {port}\nunix_socket_dir =\n"
        f"auth_type = scram-sha-256\nauth_file = {workdir}/userlist.txt\npool_mode = {pool_mode}\n"
        f"default_pool_size = {pool_size}\nmax_client_conn = 50\nignore_startup_parameters = extra_float_digits\n"
        f"logfile = {workdir}/pgbouncer.log\npidfile = {workdir}/pgbouncer.pid\n", encoding="utf-8")
    proc = subprocess.Popen([exe, str(workdir / "pgbouncer.ini")], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _SPAWNED_BOUNCERS.append(proc)
    try:
        deadline = time.monotonic() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("pgbouncer failed to start: " + (workdir / "pgbouncer.log").read_text(errors="replace"))
                time.sleep(0.02)
        yield make_conninfo(host="127.0.0.1", port=port, user=pg.superuser, password=pg.superuser_password,
                            dbname=dbname, sslmode="disable")
    finally:
        if proc.poll() is None:
            for sig, wait_s in ((signal.SIGINT, 5.0), (signal.SIGQUIT, 5.0), (signal.SIGKILL, 5.0)):
                proc.send_signal(sig)  # this PID only; never a name-based kill
                try:
                    proc.wait(timeout=wait_s)
                    break
                except subprocess.TimeoutExpired:
                    continue
        shutil.rmtree(workdir, ignore_errors=True)


class Cage:
    """A spec installed on a database of an ephemeral cluster, with every login lane reachable."""

    def __init__(self, pg: EphemeralPostgres, dbname: str, spec: Any, *, install_sql_mutator: Callable[[str], str] | None = None,
                 setup_sql: str | None = None) -> None:
        self.pg, self.dbname, self.spec = pg, dbname, spec
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute(f'CREATE DATABASE "{dbname}"')
        self.super_dsn = pg.superuser_dsn(dbname)
        self.meta: dict[str, dict[str, Any]] = {}
        with psycopg.connect(self.super_dsn, autocommit=True) as c:
            if setup_sql is None:
                self.meta = _bootstrap_spec_tables(c, spec)  # synthetic tables + seed rows for any spec
            else:
                c.execute(setup_sql)
        self.tinfo = introspect_spec_tables(self.super_dsn, spec)
        self.comp = compile_spec(spec, table_info=self.tinfo)
        self.pw = LoginPasswords.generate()
        if install_sql_mutator is None:
            install_v5(self.super_dsn, self.comp, self.pw)
        else:  # install a deliberately mutated build of the same compiled SQL
            body = install_sql_mutator(self.comp.full_install_sql)
            with psycopg.connect(self.super_dsn, autocommit=True) as c:
                c.execute("BEGIN")
                c.execute(body)
                r = self.comp.roles
                for role, pw in ((r.exec, self.pw.exec), (r.approver, self.pw.approver), (r.agent_issuer, self.pw.agent_issuer),
                                 (r.approver_issuer, self.pw.approver_issuer), (r.admin, self.pw.admin),
                                 (r.auditor, self.pw.auditor), (r.worker, self.pw.worker)):
                    set_role_password(c, role, pw)
                c.execute("COMMIT")
        r = self.comp.roles
        self.exec = PgCageV1Client(pg.dsn(r.exec, self.pw.exec, dbname))
        self.issuer = PgCageV1Client(pg.dsn(r.agent_issuer, self.pw.agent_issuer, dbname))
        self.approver_issuer = PgCageV1Client(pg.dsn(r.approver_issuer, self.pw.approver_issuer, dbname))
        self.approver = PgCageV1Client(pg.dsn(r.approver, self.pw.approver, dbname))
        self.admin = PgCageV1Client(pg.dsn(r.admin, self.pw.admin, dbname))
        self.worker = PgCageV1Client(pg.dsn(r.worker, self.pw.worker, dbname))
        self.auditor_dsn = pg.dsn(r.auditor, self.pw.auditor, dbname)
        self._n = 0

    def op(self) -> str:
        self._n += 1
        return f"op_s3_{self._n:07d}"

    def key(self, tenant: str | None, *, scopes: list[str] | None = None, pool_caps: dict[str, int] | None = None,
            ttl: int = 600, actor: str = "bot") -> str:
        tok = generate_token()
        all_scopes = [s for s, d in self.spec.all_scopes().items() if d["lane"] == "agent"]
        self.issuer.mint_agent_grant(tok, tenant, actor, scopes or all_scopes, ttl, pool_caps=pool_caps,
                                     on_behalf_of="user_1" if self.spec.require_on_behalf_of else None)
        return tok

    def sql(self, query: str, params: tuple = ()) -> list[tuple]:
        with psycopg.connect(self.super_dsn, autocommit=True) as c:
            cur = c.execute(query, params)
            return cur.fetchall() if cur.description else []


@pytest.fixture(scope="module")
def pg() -> Iterator[EphemeralPostgres]:
    """One password-authenticated PostgreSQL 18.7 cluster shared by the cage-level tests (one database each)."""
    with create_ephemeral_pg() as cluster:
        yield cluster


def _saas_app_db(pg: EphemeralPostgres, dbname: str) -> tuple[str, Any, str]:
    """An uncaged application database shaped like the `saas_support` preset; returns (dsn, spec, spec_path)."""
    spec = load_preset("saas_support")
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute(f'CREATE DATABASE "{dbname}"')
    dsn = pg.superuser_dsn(dbname)
    with psycopg.connect(dsn, autocommit=True) as c:
        _bootstrap_spec_tables(c, spec)
    path = Path(tempfile.mkdtemp(prefix="pgcage_s3_spec_")) / "pgcage.toml"
    path.write_text(preset_toml_text("saas_support"), encoding="utf-8")
    return dsn, spec, str(path)


@pytest.fixture(scope="module")
def saas_app(pg: EphemeralPostgres) -> Iterator[tuple[str, Any, str]]:
    dsn, spec, path = _saas_app_db(pg, "saas_app")
    yield dsn, spec, path
    shutil.rmtree(Path(path).parent, ignore_errors=True)


# ----------------------------------------------------------------------------------------------
# G1.1 — read-only X-ray: source isolation on all four real pinned OSS schemas
# ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("fixture_name", list(OSS_FIXTURES))
def test_g11_readonly_xray_on_real_oss_schema(fixture_name: str, oss: Callable[[str], tuple[str, Any]]) -> None:
    dsn, _ = oss(fixture_name)
    table, write_sql = OSS_WRITER[fixture_name]
    digest_before = _independent_catalog_digest(dsn)
    run_try(dsn)  # cold run: fills the catalog caches

    seen: dict[str, Any] = {}

    def reader_and_writer_while_snapshot_is_held() -> None:
        # Called inside the X-ray transaction, after all its work, before COMMIT.
        with psycopg.connect(dsn, autocommit=True) as other:
            other.execute("SET lock_timeout = '2s'")
            t0 = time.perf_counter()
            seen["rows_before"] = other.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            other.execute(write_sql)
            seen["rows_after"] = other.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            seen["rw_ms"] = (time.perf_counter() - t0) * 1000
            seen["try_backend"] = other.execute(
                "SELECT a.state, a.backend_xid IS NULL, "
                "       (SELECT array_agg(DISTINCT l.mode) FROM pg_locks l WHERE l.pid = a.pid AND l.locktype = 'relation'), "
                "       (SELECT count(*) FROM pg_locks l WHERE l.pid = a.pid AND l.locktype = 'transactionid') "
                "FROM pg_stat_activity a WHERE a.application_name = 'pgcage-try' AND a.pid <> pg_backend_pid()").fetchone()

    t0 = time.perf_counter()
    rep = run_try(dsn, _while_open=reader_and_writer_while_snapshot_is_held)
    warm_ms = (time.perf_counter() - t0) * 1000

    # Source isolation: one REPEATABLE READ READ ONLY transaction, no xid, nothing above ACCESS SHARE.
    tx = rep["transaction"]
    assert tx["isolation"] == "repeatable read" and tx["read_only"] is True
    assert tx["xid_assigned"] is False
    assert set(tx["relation_locks"]) == {"AccessShareLock"}
    state, no_xid, modes, xid_locks = seen["try_backend"]  # observed from a second session, mid-transaction
    assert state == "idle in transaction" and no_xid is True and modes == ["AccessShareLock"] and xid_locks == 0
    # A concurrent reader and writer on an upstream table committed while the snapshot was still held.
    assert seen["rows_after"] == seen["rows_before"] + 1
    assert seen["rw_ms"] < 2000
    assert warm_ms < 5000, f"{fixture_name}: warm run took {warm_ms:.0f} ms"

    # The X-ray itself wrote nothing: the only difference is the row the test's writer committed.
    assert _independent_catalog_digest(dsn) == digest_before

    # A valid draft spec for the real schema, proven by the real compiler against the live catalog.
    draft = rep["draft"]
    spec = parse_spec_dict(tomllib.loads(draft["toml"]))
    assert spec.spec_sha256 == draft["spec_sha256"]
    comp = compile_spec(spec, table_info=introspect_spec_tables(dsn, spec))
    assert comp.compiled_sha256 == draft["compiled_sha256"]
    assert draft["tables_bound"], "the draft binds at least one real table"
    assert not leak_test._PASSWORD_SQL_RE.search(comp.full_install_sql)
    for rel, cols in draft["secret_like_columns_excluded"].items():
        tkey = next(k for k, t in spec.tables.items() if t.rel_key == rel)
        assert not set(cols) & set(spec.tables[tkey].columns), "secret-like columns never enter a draft"

    # The card: versioned, graded, and honest about tenancy.
    card = rep["worst_case"]
    assert rep["format"] == FORMAT_LEAKTEST and card["format"] == FORMAT_CARD
    assert card["evidence"]["grades"] == {"before": "CATALOG", "money_out": "PROJECTED", "read_scope": "PROJECTED",
                                          "direct_table_access": "PROJECTED"}
    assert card["before"]["tables_total"] >= OSS_TABLES.get(fixture_name, 1)
    if fixture_name in OSS_TABLES:
        with psycopg.connect(dsn, autocommit=True) as c:
            n_public = c.execute("SELECT count(*) FROM pg_tables WHERE schemaname = 'public'").fetchone()[0]
        assert n_public == OSS_TABLES[fixture_name]
    assert all(p["override_bound"] == OVERRIDE_UNBOUNDED for p in card["money_out"])
    assert all(p["no_human"]["units"] == 0 for p in card["money_out"]), "a draft never auto-approves"
    assert card["lethal_trifecta"]["fires"] is False
    text = render_try_text(rep)
    assert NOT_CHANGED in text and "WORST-CASE CARD" in text
    if draft["tenancy"] == "single":
        assert ALL_ROWS in text and all(r["rows"] == ALL_ROWS for r in card["read_scope"])
    else:
        assert all(r["one_tenant"] for r in card["read_scope"])

    EVIDENCE.setdefault("g11", {})[fixture_name] = {
        "warm_ms": round(warm_ms, 1), "xray_ms": rep["timings_ms"], "tables_total": card["before"]["tables_total"],
        "tables_bound": draft["tables_bound"], "tenancy": draft["tenancy"], "tenant_column": draft["tenant_column"],
        "secret_like_columns_readable": card["before"]["secret_like_columns_readable"],
        "relation_locks": tx["relation_locks"], "xid_assigned": tx["xid_assigned"],
        "concurrent_read_write_ms": round(seen["rw_ms"], 1),
    }


def test_g11_no_tenant_column_is_reported_as_all_rows(pg: EphemeralPostgres) -> None:
    """A schema with no tenant column drafts single-tenant and says 'all rows' instead of implying isolation."""
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute('CREATE DATABASE "notenant"')
    dsn = pg.superuser_dsn("notenant")
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute("CREATE TABLE public.invoices (id bigint PRIMARY KEY, total_cents bigint NOT NULL, memo text, api_key text)")
        c.execute("CREATE TABLE public.orders (id bigint PRIMARY KEY, org_id uuid, status text)")  # nullable: unusable
    rep = run_try(dsn)
    assert rep["draft"]["tenancy"] == "single" and rep["draft"]["tenant_column"] is None
    assert sorted(rep["draft"]["tables_bound"]) == ["public.invoices", "public.orders"]
    assert all(r["rows"] == ALL_ROWS and r["one_tenant"] is False for r in rep["worst_case"]["read_scope"])
    assert ALL_ROWS in rep["draft"]["toml"] and ALL_ROWS in card_summary_line(rep["worst_case"])
    assert rep["draft"]["secret_like_columns_excluded"] == {"public.invoices": ["api_key"]}
    assert "api_key" not in parse_spec_dict(tomllib.loads(rep["draft"]["toml"])).tables["invoices"].columns
    assert rep["worst_case"]["before"]["secret_like_examples"] == ["public.invoices.api_key"]


def test_g11_agent_role_xray_and_zero_secrets_through_the_cli(oss: Callable[[str], tuple[str, Any]], tmp_path: Path) -> None:
    """`--agent-role` X-rays the real agent role; no output ever carries the password or a row value."""
    dsn, dsn_fn = oss("supabase-starter")
    secret_pw = "S3cr3t-Leak-Canary-9f2c71"
    row_canary = "ROW-CANARY-51aa07"
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute("CREATE ROLE try_login LOGIN PASSWORD %s" % psycopg.sql.Literal(secret_pw).as_string(c))
        c.execute("INSERT INTO public.products (id, active, name, description) VALUES ('prod_canary', true, %s, %s)",
                  (row_canary, row_canary))
    login_dsn = dsn_fn("try_login", secret_pw)
    keep = tmp_path / "keep"
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG") or k.startswith("PGCAGE_PG")}
    env["PGCAGE_TRY_DSN"] = login_dsn
    cmd = [sys.executable, "-m", "pgcage.cli", "try", "--agent-role", "authenticated", "--keep", str(keep),
           "--json-out", str(tmp_path / "report.json")]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)
    assert res.returncode == 0, res.stderr
    rep = json.loads((tmp_path / "report.json").read_text())
    assert rep["target"]["agent_role"] == "authenticated" and rep["target"]["session_user"] == "try_login"
    assert rep["target"]["dsn_source"] == "env:PGCAGE_TRY_DSN" and rep["warnings"] == []
    b = rep["before"]
    assert b["role"] == "authenticated" and b["superuser"] is False
    assert 0 < b["tables_readable"] < b["tables_total"], "authenticated reaches public tables but not auth.users"
    assert b["tables_droppable"] == 0 and b["tables_rls_filtered"] == b["tables_readable"]
    others = {o["grantee"] for o in rep["not_changed_by_a_cage"]["other_roles_with_table_grants"]}
    assert {"anon", "service_role"} <= others and "authenticated" not in others
    assert rep["transaction"]["xid_assigned"] is False

    # --keep wrote the draft, the split SQL, the descriptor and the card.
    kept = {p.name for p in keep.iterdir()}
    assert {"pgcage.toml", "01_roles.sql", "03_schema.sql", "pgcage.descriptor.json", "worstcase.json"} <= kept
    assert any(n.startswith("02_owner_grants_") for n in kept)
    assert json.loads((keep / "worstcase.json").read_text())["format"] == FORMAT_CARD
    kept_spec = parse_spec_dict(tomllib.loads((keep / "pgcage.toml").read_text()))
    assert json.loads((keep / "pgcage.descriptor.json").read_text())["spec_sha256"] == kept_spec.spec_sha256

    # The same run with --dsn on argv warns, and still echoes no credential.
    env2 = {k: v for k, v in env.items() if k != "PGCAGE_TRY_DSN"}
    res2 = subprocess.run([sys.executable, "-m", "pgcage.cli", "try", "--dsn", login_dsn, "--json"],
                          env=env2, capture_output=True, text=True, timeout=120)
    assert res2.returncode == 0, res2.stderr
    rep2 = json.loads(res2.stdout)
    assert rep2["target"]["dsn_source"] == "--dsn" and any("shell history" in w for w in rep2["warnings"])
    # A wrong password fails without echoing the DSN.
    env3 = dict(env2, PGCAGE_TRY_DSN=dsn_fn("try_login", secret_pw + "-wrong"))
    res3 = subprocess.run([sys.executable, "-m", "pgcage.cli", "try"], env=env3, capture_output=True, text=True, timeout=120)
    assert res3.returncode != 0

    blob = res.stdout + res.stderr + res2.stdout + res2.stderr + res3.stdout + res3.stderr
    blob += "".join(p.read_text() for p in keep.iterdir()) + (tmp_path / "report.json").read_text()
    assert secret_pw not in blob and "password=" not in blob.lower(), "no credential in any output"
    assert row_canary not in blob, "no table row value in any output"
    assert not leak_test._PASSWORD_SQL_RE.search("".join(p.read_text() for p in keep.glob("*.sql")))


def test_g11_readonly_xray_works_through_transaction_pooler_without_bleed(pg: EphemeralPostgres, saas_app: tuple[str, Any, str]) -> None:
    """Default mode is safe behind PgBouncer in transaction mode: it sets nothing at session level."""
    _, _, spec_path = saas_app
    with pgbouncer(pg, "saas_app") as pooled:
        baseline = _pooled_session_state(pooled)
        assert len(baseline) == 1 and next(iter(baseline))[0] == '"$user", public'
        rep = run_try(pooled, spec_path=spec_path)
        assert rep["pooler"]["detected"] is True and rep["transaction"]["xid_assigned"] is False
        assert rep["worst_case"]["format"] == FORMAT_CARD
        assert _pooled_session_state(pooled) == baseline
        # Sensitivity control: a session-level setting sent through the same pooler DOES reach other clients.
        # (PgBouncer 1.26 on PostgreSQL 18 restores search_path per client, because 18 reports it; every
        # other session setting, such as statement_timeout, is inherited by whoever gets that backend next.)
        with psycopg.connect(pooled, autocommit=True, prepare_threshold=None) as c:
            c.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog', false), "
                      "pg_catalog.set_config('statement_timeout', '7s', false)")
        bled = _pooled_session_state(pooled)
        assert bled != baseline and any(st[1] == "7s" for st in bled), "the bleed detector must see a real bleed"
        EVIDENCE.setdefault("g12", {})["pooler_bleed_control"] = {
            "search_path_bled": any(st[0] != '"$user", public' for st in bled),
            "statement_timeout_bled": any(st[1] == "7s" for st in bled)}


_SESSION_GUCS = ("search_path", "statement_timeout", "lock_timeout", "idle_in_transaction_session_timeout",
                 "transaction_timeout", "jit", "role", "transaction_isolation", "transaction_read_only")


def _pooled_session_state(pooled_dsn: str, clients: int = 4) -> set[tuple[str, ...]]:
    """Session settings as seen by several clients that together hold every pooled backend at once."""
    seen: set[tuple[str, ...]] = set()
    conns = [psycopg.connect(pooled_dsn, autocommit=True, prepare_threshold=None) for _ in range(clients)]
    try:
        for c in conns[:3]:  # default_pool_size = 3: pin every pooled backend at the same time
            c.execute("BEGIN")
            seen.add(tuple(c.execute("SELECT current_setting(%s)", (g,)).fetchone()[0] for g in _SESSION_GUCS))
    finally:
        for c in conns:
            with contextlib.suppress(psycopg.Error):
                c.execute("ROLLBACK")
            c.close()
    return seen


# ----------------------------------------------------------------------------------------------
# G1.2 — hard-fenced --rehearse
# ----------------------------------------------------------------------------------------------

def _assert_untouched(dsn: str, digest_before: str, roles_before: list[tuple]) -> None:
    assert _roles_snapshot(dsn) == roles_before, "no cage role was left behind"
    assert _independent_catalog_digest(dsn) == digest_before


def test_g12_clean_rehearsal_on_saas_support_with_truthful_lock_line(saas_app: tuple[str, Any, str]) -> None:
    dsn, spec, spec_path = saas_app
    digest, roles = _independent_catalog_digest(dsn), _roles_snapshot(dsn)
    obs: dict[str, Any] = {}

    def while_rehearsal_is_open(_conn: psycopg.Connection) -> None:
        with psycopg.connect(dsn, autocommit=True) as other:
            other.execute("SET lock_timeout = '300ms'")
            t0 = time.perf_counter()
            other.execute("SELECT count(*) FROM public.accounts").fetchone()
            other.execute("UPDATE public.accounts SET status = status")
            other.execute("INSERT INTO billing.invoices SELECT org_id, id + 900000, account_id, total_cents, refunded_cents, "
                          "status, issued_at FROM billing.invoices LIMIT 1")
            obs["row_rw_ms"] = (time.perf_counter() - t0) * 1000

            def attempt(stmt: str) -> str:  # each DDL is tried and rolled back, so the test itself changes nothing
                other.execute("BEGIN")
                state = sqlstate(lambda: other.execute(stmt))
                other.execute("ROLLBACK")
                return state

            t1 = time.perf_counter()
            obs["column_grant"] = attempt("GRANT SELECT (status) ON public.accounts TO billing_owner")
            obs["alter_table"] = attempt("ALTER TABLE public.accounts ADD COLUMN s3_tmp int")
            obs["blocked_ms"] = (time.perf_counter() - t1) * 1000
            obs["analyze"] = attempt("ANALYZE public.accounts")
            obs["create_index"] = attempt("CREATE INDEX s3_idx_tmp ON public.accounts (plan)")
            obs["table_grant"] = attempt("GRANT SELECT ON public.accounts TO billing_owner")

    rep = run_try(dsn, rehearse_mode=True, spec_path=spec_path, _after_install=while_rehearsal_is_open)
    r = rep["rehearsal"]
    assert r["outcome"] == "ROLLED_BACK" and try_exit_code(rep) == 0, r
    assert r["total"] == 8 + 6 * len(spec.tables) == 20 and r["refused"] == r["total"]
    assert {p["sqlstate"] for p in r["probes"]} == {"42501"}
    assert r["catalog_identical"] is True and r["fingerprint_pre"]["sha256"] == r["fingerprint_post"]["sha256"]
    assert r["cage_roles_left_behind"] == 0 and r["plaintext_password_clauses"] == 0
    assert r["timeouts"]["fence_intact_after_install"] is True
    assert "SET LOCAL transaction_timeout = '3000ms'" in r["timeouts"]["set_local"]
    assert "SET LOCAL lock_timeout = '250ms'" in r["timeouts"]["set_local"]
    assert "SET LOCAL idle_in_transaction_session_timeout = '2000ms'" in r["timeouts"]["set_local"]
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute("DELETE FROM billing.invoices WHERE id >= 900000")
    _assert_untouched(dsn, digest, roles)

    # The lock line is built from what the rehearsal measured, and a second session confirms each clause.
    # Measured on PG 18.7: the compiled install issues column-level GRANTs only, so it rewrites pg_attribute
    # rows and never the table's pg_class row. Opus L8 (ANALYZE / CREATE INDEX / table GRANT blocked) is what
    # a *table-level* GRANT causes; here those three proceed, while column GRANT and ALTER TABLE wait.
    assert obs["row_rw_ms"] < 250, obs
    assert r["catalog_rows_rewritten"]["pg_class"] == 0 and r["catalog_rows_rewritten"]["pg_attribute"] > 0
    assert (obs["column_grant"], obs["alter_table"]) == ("55P03", "55P03") and obs["blocked_ms"] >= 550
    assert (obs["analyze"], obs["create_index"], obs["table_grant"]) == ("OK", "OK", "OK")
    line = r["locks"]["line"]
    assert line.startswith("row reads & writes did not wait; concurrent ALTER TABLE and column-level GRANT on target "
                           "tables waited up to")
    assert "ANALYZE, CREATE INDEX and table-level GRANT did not wait" in line and "queued reads & writes behind it" in line
    assert r["locks"]["access_exclusive_on"] == [] and "AccessExclusiveLock" not in r["target_lock_modes"]
    assert r["locks"]["held_ms"] >= obs["blocked_ms"]
    assert leak_test._lock_line([], 1, 0, 42.0).startswith(
        "row reads & writes did not wait; concurrent DDL, GRANT, and ANALYZE on target tables waited up to 42 ms")
    card = rep["worst_case"]
    assert card["evidence"]["grades"]["direct_table_access"] == "LIVE_REHEARSAL"
    assert card["escape_refusals"] == {"refused": 20, "total": 20, "sqlstate": "42501"}
    text = render_try_text(rep)
    assert "escapes refused: 20/20 with 42501" in text and "identical" in text and NOT_CHANGED in text
    EVIDENCE.setdefault("g12", {})["saas_support"] = {
        "probes": f"{r['refused']}/{r['total']}", "install_ms": r["install_ms"], "held_ms": r["locks"]["held_ms"],
        "lock_line": line, "sha256": r["fingerprint_pre"]["sha256"], "row_rw_ms": round(obs["row_rw_ms"], 1),
        "concurrent": {k: obs[k] for k in ("column_grant", "alter_table", "analyze", "create_index", "table_grant")},
        "catalog_rows_rewritten": r["catalog_rows_rewritten"],
    }


def test_g12_fingerprint_detects_a_real_catalog_change(saas_app: tuple[str, Any, str]) -> None:
    """Sensitivity control for 'byte-identical': one column GRANT, one role setting, one policy each move the hash."""
    dsn, _, _ = saas_app
    with psycopg.connect(dsn, autocommit=True) as c:
        base = catalog_fingerprint(c)["sha256"]
        assert catalog_fingerprint(c)["sha256"] == base
        for change, undo in (
            ("GRANT SELECT (status) ON public.accounts TO app_owner", "REVOKE SELECT (status) ON public.accounts FROM app_owner"),
            ("ALTER ROLE app_owner SET statement_timeout = '7s'", "ALTER ROLE app_owner RESET statement_timeout"),
            ("CREATE ROLE s3_fp_probe NOLOGIN", "DROP ROLE s3_fp_probe"),
            ("CREATE FUNCTION public.s3_fp() RETURNS int LANGUAGE sql AS 'SELECT 1'", "DROP FUNCTION public.s3_fp()"),
        ):
            c.execute(change)
            assert catalog_fingerprint(c)["sha256"] != base, change
            c.execute(undo)
            assert catalog_fingerprint(c)["sha256"] == base, undo
        # Same hash whatever the session's search_path: deparsed definitions are pinned.
        c.execute("SET search_path = billing, public")
        assert catalog_fingerprint(c)["sha256"] == base
        assert c.execute("SHOW search_path").fetchone()[0] == "billing, public"


def test_g12_refuses_while_ddl_or_maintenance_is_active_on_a_target(saas_app: tuple[str, Any, str]) -> None:
    """Opus L8/L9 + Fable M5: with CREATE INDEX / ANALYZE / GRANT in flight the rehearsal does not start."""
    dsn, _, spec_path = saas_app
    digest, roles = _independent_catalog_digest(dsn), _roles_snapshot(dsn)
    outcomes: dict[str, Any] = {}

    def refused(label: str, gate: str) -> None:
        t0 = time.perf_counter()
        rep = run_try(dsn, rehearse_mode=True, spec_path=spec_path)
        ms = (time.perf_counter() - t0) * 1000
        r = rep["rehearsal"]
        assert r["outcome"] == "REFUSED" and r["refusal"]["gate"] == gate, (label, r)
        assert try_exit_code(rep) == leak_test.EXIT_REFUSED
        assert "install_ms" not in r and r["probes"] == [], "nothing was installed"
        assert "refused by gate" in render_try_text(rep)
        outcomes[label] = {"gate": gate, "ms": round(ms, 1), "detail": r["refusal"]["detail"][:120]}

    with psycopg.connect(dsn, autocommit=True) as other:
        # 1. An index build holding SHARE on a target table.
        other.execute("BEGIN")
        other.execute("CREATE INDEX s3_idx_accounts_status ON public.accounts (status)")
        refused("create_index_held", "CONCURRENT_DDL")
        # While the migration holds its lock, the refused rehearsal added no wait for readers.
        with psycopg.connect(dsn, autocommit=True) as app:
            app.execute("SET lock_timeout = '300ms'")
            assert app.execute("SELECT count(*) FROM public.accounts").fetchone()[0] >= 1
        other.execute("ROLLBACK")

        # 2. ANALYZE inside an open transaction (SHARE UPDATE EXCLUSIVE until commit).
        other.execute("BEGIN")
        other.execute("ANALYZE billing.invoices")
        refused("analyze_held", "CONCURRENT_DDL")
        with psycopg.connect(dsn, autocommit=True) as app:  # the app still writes: nothing was amplified
            app.execute("SET lock_timeout = '300ms'")
            app.execute("UPDATE billing.invoices SET status = status")
        other.execute("ROLLBACK")

        # 3. A CREATE INDEX that is itself still WAITING for its lock (awaited, not yet granted).
        other.execute("BEGIN")
        other.execute("UPDATE public.accounts SET status = status")  # ROW EXCLUSIVE: makes the index build queue
        waiter_err: list[str] = []

        def waiting_index_build() -> None:
            with psycopg.connect(dsn, autocommit=True) as w:
                w.execute("SET application_name = 's3-waiting-index'")
                waiter_err.append(sqlstate(lambda: w.execute("CREATE INDEX s3_idx_wait ON public.accounts (plan)")))

        th = threading.Thread(target=waiting_index_build)
        th.start()
        try:
            with psycopg.connect(dsn, autocommit=True) as mon:
                deadline = time.monotonic() + 5
                while not mon.execute("SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a USING (pid) "
                                      "WHERE a.application_name = 's3-waiting-index' AND NOT l.granted").fetchone()[0]:
                    assert time.monotonic() < deadline
                    time.sleep(0.02)
                refused("create_index_waiting", "CONCURRENT_DDL")
                mon.execute("SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE application_name = 's3-waiting-index'")
        finally:
            th.join(timeout=10)
            other.execute("ROLLBACK")
        assert waiter_err == ["57014"], "the index build was cancelled by the test, never created"

        # 4. An open transaction whose last statement is a GRANT on a target table (no table lock at all).
        other.execute("BEGIN")
        other.execute("GRANT SELECT (status) ON public.accounts TO billing_owner")
        refused("grant_in_open_transaction", "CONCURRENT_DDL")
        # 5. The same uncommitted column GRANT hidden behind a later statement: the pre-check cannot see it, so
        #    the rehearsal's own GRANT meets the row lock, gives up after lock_timeout (250 ms), and rolls back.
        other.execute("SELECT 1")
        refused("hidden_uncommitted_grant", "LOCK_TIMEOUT")
        assert outcomes["hidden_uncommitted_grant"]["ms"] < 3000
        other.execute("ROLLBACK")

    _assert_untouched(dsn, digest, roles)
    assert all(o["ms"] < 3000 for o in outcomes.values())
    EVIDENCE.setdefault("g12", {})["refusals"] = outcomes


def test_g12_control_lock_queue_amplification_is_real_and_bounded(saas_app: tuple[str, Any, str]) -> None:
    """Control: the hazard the gate and the server timeout exist for (Opus L9 / Fable M5). A migration that
    arrives while a rehearsal is open queues behind it, and then every read and write queues behind the
    migration — until ROLLBACK. With this install the migration that queues is ALTER TABLE (it needs ACCESS
    EXCLUSIVE against the rehearsal's ACCESS SHARE); a CREATE INDEX does not queue, because the install
    writes no pg_class row."""
    dsn, _, spec_path = saas_app
    digest, roles = _independent_catalog_digest(dsn), _roles_snapshot(dsn)
    obs: dict[str, Any] = {}

    def migration_arrives_mid_rehearsal(_conn: psycopg.Connection) -> None:
        result: list[str] = []

        def alter_table() -> None:
            with psycopg.connect(dsn, autocommit=True) as w:
                w.execute("SET application_name = 's3-l9-ddl'")
                w.execute("BEGIN")
                result.append(sqlstate(lambda: w.execute("ALTER TABLE public.accounts ADD COLUMN s3_l9 int")))
                w.execute("ROLLBACK")

        th = threading.Thread(target=alter_table)
        th.start()
        with psycopg.connect(dsn, autocommit=True) as app:
            deadline = time.monotonic() + 5
            while not app.execute("SELECT count(*) FROM pg_stat_activity WHERE application_name = 's3-l9-ddl' "
                                  "AND wait_event_type = 'Lock'").fetchone()[0]:
                assert time.monotonic() < deadline, "the migration never queued behind the rehearsal"
                time.sleep(0.02)
            app.execute("SET lock_timeout = '300ms'")
            obs["update_behind_queued_migration"] = sqlstate(lambda: app.execute("UPDATE public.accounts SET status = status"))
            obs["select_behind_queued_migration"] = sqlstate(lambda: app.execute("SELECT count(*) FROM public.accounts"))
            obs["other_table_unaffected"] = sqlstate(lambda: app.execute("SELECT count(*) FROM pg_class"))
            app.execute("SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE application_name = 's3-l9-ddl'")
        th.join(timeout=10)
        obs["migration"] = result

    rep = run_try(dsn, rehearse_mode=True, spec_path=spec_path, _after_install=migration_arrives_mid_rehearsal)
    r = rep["rehearsal"]
    assert r["outcome"] == "ROLLED_BACK" and r["catalog_identical"] is True
    assert obs == {"update_behind_queued_migration": "55P03", "select_behind_queued_migration": "55P03",
                   "other_table_unaffected": "OK", "migration": ["57014"]}
    assert "queued reads & writes behind it" in r["locks"]["line"]
    assert r["locks"]["held_ms"] <= r["timeouts"]["transaction_timeout_ms"], "the exposure is bounded by the server fence"
    _assert_untouched(dsn, digest, roles)
    EVIDENCE.setdefault("g12", {})["lock_queue_control"] = {**obs, "held_ms": r["locks"]["held_ms"]}


def test_g12_refuses_behind_transaction_pooler_with_zero_search_path_bleed(pg: EphemeralPostgres, saas_app: tuple[str, Any, str]) -> None:
    dsn, _, spec_path = saas_app
    digest, roles = _independent_catalog_digest(dsn), _roles_snapshot(dsn)
    with pgbouncer(pg, "saas_app", pool_mode="transaction") as pooled:
        baseline = _pooled_session_state(pooled)
        with psycopg.connect(pooled, autocommit=True, prepare_threshold=None) as c:
            # What PgBouncer 1.26 does and does not reveal (recorded as evidence for the detection design).
            assert sqlstate(lambda: c.execute("SHOW pool_mode")) == "42704", "SHOW pool_mode reaches PostgreSQL, not the pooler"
            assert c.info.backend_pid != c.execute("SELECT pg_backend_pid()").fetchone()[0]
        rep = run_try(pooled, rehearse_mode=True, spec_path=spec_path)
        r = rep["rehearsal"]
        assert r["outcome"] == "REFUSED" and r["refusal"]["gate"] == "POOLER", r
        assert try_exit_code(rep) == leak_test.EXIT_REFUSED
        assert "fingerprint_pre" not in r and r["probes"] == [], "the rehearsal transaction never began"
        assert any("BackendKeyData" in s for s in r["pooler"]["signals"])
        # No session-level setting reached any pooled backend, from the X-ray or from the refused rehearsal.
        assert _pooled_session_state(pooled) == baseline and next(iter(baseline))[0] == '"$user", public'
    _assert_untouched(dsn, digest, roles)
    with pgbouncer(pg, "saas_app", pool_mode="session") as pooled:  # a pooler we cannot prove pins us is refused too
        r2 = run_try(pooled, rehearse_mode=True, spec_path=spec_path)["rehearsal"]
        assert r2["outcome"] == "REFUSED" and r2["refusal"]["gate"] == "POOLER"
    _assert_untouched(dsn, digest, roles)
    EVIDENCE.setdefault("g12", {})["pooler"] = {"gate": "POOLER", "signals": r["pooler"]["signals"],
                                                "session_state_after": dict(zip(_SESSION_GUCS, next(iter(baseline))))}


def test_g12_server_side_transaction_timeout_kills_a_stalled_rehearsal(saas_app: tuple[str, Any, str]) -> None:
    dsn, _, spec_path = saas_app
    digest, roles = _independent_catalog_digest(dsn), _roles_snapshot(dsn)
    obs: dict[str, Any] = {}

    def client_stalls(conn: psycopg.Connection) -> None:
        obs["pid"] = conn.info.backend_pid
        obs["roles_inside"] = conn.execute("SELECT count(*) FROM pg_roles WHERE rolname LIKE 'saas\\_%'").fetchone()[0]
        t0 = time.perf_counter()
        with psycopg.connect(dsn, autocommit=True) as mon:  # the client does nothing; watch the server end it
            while mon.execute("SELECT count(*) FROM pg_stat_activity WHERE pid = %s", (obs["pid"],)).fetchone()[0]:
                assert time.perf_counter() - t0 < 10, "the server never ended the stalled rehearsal"
                time.sleep(0.02)
        obs["killed_after_ms"] = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    rep = run_try(dsn, rehearse_mode=True, spec_path=spec_path, timeout_ms=1200, _after_install=client_stalls)
    r = rep["rehearsal"]
    assert r["outcome"] == "KILLED_BY_SERVER_TIMEOUT", r
    assert obs["roles_inside"] > 0, "the cage really was installed inside the transaction that was killed"
    assert obs["killed_after_ms"] < 1500, obs  # transaction_timeout (1200 ms) fired, not the 2000 ms idle timeout
    assert (time.perf_counter() - t0) * 1000 < 4000
    assert r["catalog_identical"] is True and r["cage_roles_left_behind"] == 0
    assert try_exit_code(rep) == leak_test.EXIT_ERROR
    _assert_untouched(dsn, digest, roles)
    log = Path(saas_app_log(dsn)).read_text(errors="replace")
    assert "terminating connection due to transaction timeout" in log
    # The fence cannot be switched off from the command line: 0 would disable transaction_timeout.
    for bad in (0, -1, 199, 30001):
        with pytest.raises(ValueError, match="--timeout-ms must be between"):
            run_try(dsn, rehearse_mode=True, spec_path=spec_path, timeout_ms=bad)
    _assert_untouched(dsn, digest, roles)
    EVIDENCE.setdefault("g12", {})["server_timeout"] = {
        "timeout_ms": 1200, "killed_after_ms_from_stall": round(obs["killed_after_ms"], 1), "outcome": r["outcome"]}


def saas_app_log(dsn: str) -> str:
    with psycopg.connect(dsn, autocommit=True) as c:
        data_dir = c.execute("SHOW data_directory").fetchone()[0]
    return str(Path(data_dir).parent / "postgres.log")


def test_g12_zero_plaintext_password_in_rehearsal_ddl(pg: EphemeralPostgres) -> None:
    """Nothing the rehearsal sends carries a PASSWORD clause — checked in the SQL and in the server's own log."""
    dsn, spec, spec_path = _saas_app_db(pg, "saas_pwlog")
    try:
        comp = compile_spec(spec, table_info=introspect_spec_tables(dsn, spec))
        body = rehearsal_sql(comp)
        assert "CREATE ROLE" in body and not leak_test._PASSWORD_SQL_RE.search(body)
        # The guard is live: a build that does carry passwords is refused before anything is sent.
        with_pw = compile_spec(spec, table_info=comp.table_info, passwords={comp.roles.exec: "hunter2-canary"})
        assert "PASSWORD 'hunter2-canary'" in with_pw.full_install_sql
        with pytest.raises(TryRefused, match="PLAINTEXT_PASSWORD"):
            rehearsal_sql(with_pw)
        with pytest.raises(TryRefused):
            assert_no_plaintext_password("ALTER ROLE x password 'p'")

        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("ALTER DATABASE saas_pwlog SET log_statement = 'all'")
        log_path = Path(saas_app_log(dsn))
        start = log_path.stat().st_size
        rep = run_try(dsn, rehearse_mode=True, spec_path=spec_path)
        assert rep["rehearsal"]["outcome"] == "ROLLED_BACK" and rep["rehearsal"]["plaintext_password_clauses"] == 0
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("ALTER DATABASE saas_pwlog RESET log_statement")
        logged = log_path.read_text(errors="replace")[start:]
        assert 'CREATE ROLE "saas_exec" LOGIN' in logged, "the server logged the rehearsal's role DDL"
        assert "SET LOCAL transaction_timeout = '3000ms'" in logged and "ROLLBACK" in logged
        assert not leak_test._PASSWORD_SQL_RE.search(logged), "no PASSWORD clause ever reached the server"
        assert "search_path', 'pg_catalog, pg_temp', false" not in logged, "no session-level search_path"
        assert "'lock_timeout', '5s'" not in logged, "the installer's 5s lock_timeout never replaced the 250ms fence"
        EVIDENCE.setdefault("g12", {})["password_clauses_logged"] = 0
    finally:
        shutil.rmtree(Path(spec_path).parent, ignore_errors=True)


def test_g12_clean_rehearsal_on_supabase_starter_rls_needs_explicit_exclusive_lock(oss: Callable[[str], tuple[str, Any]]) -> None:
    """RLS-enabled target: CREATE POLICY takes ACCESS EXCLUSIVE, so the rehearsal refuses unless told to, and
    when it runs its lock line says readers and writers waited — because they did."""
    dsn, _ = oss("supabase-starter")
    digest, roles = _independent_catalog_digest(dsn), _roles_snapshot(dsn)
    rep0 = run_try(dsn, rehearse_mode=True)
    r0 = rep0["rehearsal"]
    assert r0["outcome"] == "REFUSED" and r0["refusal"]["gate"] == "EXCLUSIVE_LOCK_REQUIRED"
    assert "public.subscriptions" in r0["refusal"]["detail"] and "ACCESS EXCLUSIVE" in r0["refusal"]["detail"]
    _assert_untouched(dsn, digest, roles)

    obs: dict[str, Any] = {}

    def reader_during_rehearsal(_conn: psycopg.Connection) -> None:
        with psycopg.connect(dsn, autocommit=True) as other:
            other.execute("SET lock_timeout = '300ms'")
            obs["bound_table_read"] = sqlstate(lambda: other.execute("SELECT count(*) FROM public.subscriptions"))
            obs["unbound_table_read"] = sqlstate(lambda: other.execute("SELECT count(*) FROM public.products"))

    rep = run_try(dsn, rehearse_mode=True, accept_exclusive_lock=True, _after_install=reader_during_rehearsal)
    r = rep["rehearsal"]
    assert rep["draft"]["tables_bound"] == ["public.subscriptions"] and rep["draft"]["tenant_column"] == "user_id"
    assert r["outcome"] == "ROLLED_BACK", r
    assert (r["refused"], r["total"]) == (14, 14) and {p["sqlstate"] for p in r["probes"]} == {"42501"}
    assert r["catalog_identical"] is True and r["cage_roles_left_behind"] == 0
    _assert_untouched(dsn, digest, roles)
    assert obs == {"bound_table_read": "55P03", "unbound_table_read": "OK"}
    assert "AccessExclusiveLock" in r["target_lock_modes"] and r["locks"]["access_exclusive_on"] == ["public.subscriptions"]
    assert r["locks"]["line"].startswith("row reads & writes on public.subscriptions WAITED up to")
    assert "did not wait" not in r["locks"]["line"]
    assert "concurrent DDL, GRANT, and ANALYZE on target tables waited up to" in r["locks"]["line"]
    EVIDENCE.setdefault("g12", {})["supabase-starter"] = {
        "probes": "14/14", "install_ms": r["install_ms"], "held_ms": r["locks"]["held_ms"], "lock_line": r["locks"]["line"],
        "sha256": r["fingerprint_pre"]["sha256"], "default_gate": r0["refusal"]["gate"]}


def test_g12_clean_rehearsal_on_calcom_102_tables(oss: Callable[[str], tuple[str, Any]]) -> None:
    dsn, _ = oss("calcom")
    digest, roles = _independent_catalog_digest(dsn), _roles_snapshot(dsn)
    with psycopg.connect(dsn, autocommit=True) as c:
        assert c.execute("SELECT count(*) FROM pg_tables WHERE schemaname = 'public'").fetchone()[0] == 102
        fp_before = catalog_fingerprint(c)
    t0 = time.perf_counter()
    rep = run_try(dsn, rehearse_mode=True)
    wall_ms = (time.perf_counter() - t0) * 1000
    r = rep["rehearsal"]
    assert r["outcome"] == "ROLLED_BACK", r
    n_tables = len(rep["draft"]["tables_bound"])
    assert n_tables == 6 and r["total"] == 8 + 6 * n_tables and r["refused"] == r["total"]
    assert {p["sqlstate"] for p in r["probes"]} == {"42501"}
    assert r["catalog_identical"] is True and r["fingerprint_pre"]["sha256"] == fp_before["sha256"]
    assert r["fingerprint_pre"]["counts"]["relations"] > 102 and r["fingerprint_pre"]["counts"]["columns"] > 1000
    assert r["locks"]["line"].startswith("row reads & writes did not wait;")
    assert r["install_ms"] < 3000
    with psycopg.connect(dsn, autocommit=True) as c:
        assert catalog_fingerprint(c) == fp_before
    _assert_untouched(dsn, digest, roles)
    EVIDENCE.setdefault("g12", {})["calcom"] = {
        "probes": f"{r['refused']}/{r['total']}", "install_ms": r["install_ms"], "held_ms": r["locks"]["held_ms"],
        "wall_ms": round(wall_ms, 1), "sha256": r["fingerprint_pre"]["sha256"],
        "fingerprint_counts": r["fingerprint_pre"]["counts"]}


# ----------------------------------------------------------------------------------------------
# G1.3 — Worst-Case Card: arithmetic, override_max, and live attain
# ----------------------------------------------------------------------------------------------

def _tableless_verb(pool: str, approval: dict[str, Any], amax: int = 100) -> dict[str, Any]:
    return {"kind": "outbox", "pool": pool, "subject_arg": "dest", "amount_arg": "amount_cents", "approval": approval,
            "args": {"dest": {"type": "enum", "values": ["a", "b"]},
                     "amount_cents": {"type": "int", "min": 1, "max": amax}}}


def _wc_spec(*, prefix: str = "wc", capped_override_max: int | None = 150) -> Any:
    capped: dict[str, Any] = {"kind": "outbox", "unit": "cents", "window": "24h", "cap": 100, "count": 100}
    if capped_override_max is not None:
        capped["override_max"] = capped_override_max
    return parse_spec_dict({
        "spec": 1,
        "cage": {"role_prefix": prefix, "tenancy": "column", "tenant_type": "text"},
        "pools": {
            "payouts": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": 100, "count": 1000},
            "capped": capped,
            "mixed": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": 1000, "count": 6},
        },
        "verbs": {
            "payout": _tableless_verb("payouts", {"mode": "auto", "max_single": 100}),
            "capped_pay": _tableless_verb("capped", {"mode": "auto", "max_single": 100}),
            "small_pay": _tableless_verb("mixed", {"mode": "threshold", "auto_max": 40, "max_single": 500}, amax=500),
            "fast_pay": _tableless_verb("mixed", {"mode": "auto", "max_single": 100}),
        },
    })


def _pool(card: dict[str, Any], name: str) -> dict[str, Any]:
    return next(p for p in card["money_out"] if p["pool"] == name)


def test_g13_card_arithmetic_follows_the_compiled_coalesce_not_a_min() -> None:
    """Pure arithmetic: an override REPLACES the pool default (it may be higher), and the grant cap intersects it."""
    spec = _wc_spec()
    row = lambda tenant, **kw: {"tenant_id": tenant, "pool": "payouts", "cap_units": None, "cap_count": None, "paused": False, **kw}

    base = _pool(build_worst_case_card(spec, tenant="t", tenant_limits=[]), "payouts")
    assert (base["ceiling_units"], base["effective_cap_units"], base["no_human"]["units"]) == (100, 100, 100)
    assert base["effective_cap_basis"] == "COALESCE(tenant_override, pool.cap)"

    # Default cap 100, tenant override 200: the card says 200. min(pool.cap, tenant_limit) would have said 100.
    hi = _pool(build_worst_case_card(spec, tenant="t", tenant_limits=[row("t", cap_units=200)]), "payouts")
    assert hi["ceiling_units"] == 200 and hi["effective_cap_units"] == 200 and hi["spec_cap_units"] == 100
    assert hi["ceiling_units"] != min(spec.pools["payouts"].cap_units, 200)
    assert "tenant override in force: cap 200" in render_card_text(build_worst_case_card(
        spec, tenant="t", tenant_limits=[row("t", cap_units=200)]))
    # With no tenant named, the worst tenant is what gets reported, and it is named.
    worst = _pool(build_worst_case_card(spec, tenant_limits=[row("t9", cap_units=200), row("t1", cap_units=50)]), "payouts")
    assert worst["ceiling_units"] == 200 and worst["tenant_limits"]["above_default"][0]["tenant"] == "t9"
    # Another tenant's override does not leak into this tenant's card.
    assert _pool(build_worst_case_card(spec, tenant="t", tenant_limits=[row("other", cap_units=200)]), "payouts")["ceiling_units"] == 100

    lo = _pool(build_worst_case_card(spec, tenant="t", tenant_limits=[row("t", cap_units=50)]), "payouts")
    assert lo["ceiling_units"] == 50 and lo["no_human"]["units"] == 50
    # A count override binds through the per-request maximum: 3 requests of <= 100.
    cnt = _pool(build_worst_case_card(spec, tenant="t", tenant_limits=[row("t", cap_units=1000, cap_count=3)]), "payouts")
    assert cnt["ceiling_units"] == 300
    # Restrictive grant cap: a separate gate (lifetime of the key), intersected with the tenant's effective cap.
    capped = _pool(build_worst_case_card(spec, tenant="t", tenant_limits=[row("t", cap_units=200)],
                                         grant={"scopes": ["verb:payout"], "pool_caps": {"payouts": 30}, "ttl_seconds": 600}), "payouts")
    assert capped["ceiling_units"] == 30 and capped["grant_cap"] == 30 and "lifetime" in capped["grant_cap_basis"]
    paused = _pool(build_worst_case_card(spec, tenant="t", tenant_limits=[row("t", cap_units=200, paused=True)]), "payouts")
    assert paused["ceiling_units"] == 0 and paused["paused"] is True and "P0423" in paused["note"]

    # override_max: bounded pools print the bound and its ceiling; unbounded pools say so in these exact words.
    card = build_worst_case_card(spec, tenant="t", tenant_limits=[])
    assert _pool(card, "payouts")["override_bound"] == OVERRIDE_UNBOUNDED == "tenant overrides: unbounded by spec (admin role, audited)"
    assert _pool(card, "payouts")["ceiling_at_override_max"] is None
    assert _pool(card, "capped")["override_bound"] == "tenant overrides: bounded by spec (override_max = 150)"
    assert _pool(card, "capped")["ceiling_at_override_max"] == {"units": 150, "no_human_units": 150}
    assert OVERRIDE_UNBOUNDED in render_card_text(card) and OVERRIDE_UNBOUNDED in card_summary_line(card)
    assert "not read" in build_worst_case_card(spec)["evidence"]["tenant_limits"]

    # Mixed auto/threshold pool (cap 1000, count 6): the auto verb sets the no-human ceiling, 6 x 100.
    mixed = _pool(card, "mixed")
    assert mixed["ceiling_units"] == 1000 and mixed["exact"] is False
    assert mixed["no_human"] == {"units": 600, "basis": "auto: every admitted fast_pay is approved with no human"}
    # Threshold only: count * auto_max. Human only: 0.
    only_small = _pool(build_worst_case_card(spec, tenant="t", tenant_limits=[], grant={"scopes": ["verb:small_pay"]}), "mixed")
    assert only_small["no_human"] == {"units": 240, "basis": "count * auto_max = 6 x 40"}
    human = parse_spec_dict({"spec": 1, "cage": {"role_prefix": "h", "tenancy": "single"},
                             "pools": {"p": {"kind": "outbox", "unit": "cents", "window": "1h", "cap": 500, "count": 9}},
                             "verbs": {"v": _tableless_verb("p", {"mode": "human", "max_single": 100})}})
    hp = _pool(build_worst_case_card(human), "p")
    assert hp["ceiling_units"] == 500 and hp["no_human"]["units"] == 0 and hp["no_human"]["basis"].startswith("0:")
    # A threshold is per request: when count * auto_max >= cap, small requests spend the whole cap unattended.
    thr = load_preset("orders_refunds")
    tp = _pool(build_worst_case_card(thr), "request_refund")
    assert tp["ceiling_units"] == 15000 and tp["no_human"]["units"] == 15000 and "per request" in tp["no_human"]["basis"]

    # Key expiry vs the TTL of what it already admitted, and the CI Markdown diff.
    keyed = build_worst_case_card(thr, grant={"scopes": ["verb:request_refund", "read:get_order"], "ttl_seconds": 300})
    assert keyed["expiry"]["key_admission_expiry_seconds"] == 300 and keyed["expiry"]["admitted_action_ttl_seconds"] == 900
    assert "after 5m" in keyed["expiry"]["line"] and "15m after admission" in keyed["expiry"]["line"]
    assert [r["table"] for r in keyed["read_scope"]] == ["public.orders"] and keyed["read_scope"][0]["one_tenant"] is True
    assert keyed["read_scope"][0]["columns_masked"] == {"customer_email": "email"}
    assert "unbounded within scope" in keyed["read_scope"][0]["read_count"]
    looser = parse_spec_dict(tomllib.loads(preset_toml_text("orders_refunds").replace("cap = 15000", "cap = 25000")))
    md = render_card_markdown(build_worst_case_card(looser), base=build_worst_case_card(thr))
    assert "15000 → **25000**" in md and "## Worst-case card" in md and OVERRIDE_UNBOUNDED in md
    assert json.loads(json.dumps(card))["format"] == FORMAT_CARD


def test_g13_lethal_trifecta_lint_is_static_and_needs_observed_types() -> None:
    spec = load_preset("orders_refunds")
    types = {"id": "bigint", "tenant_id": "text", "customer_email": "text", "total_cents": "bigint",
             "refunded_cents": "bigint", "status": "text", "updated_at": "timestamp with time zone"}
    tinfo = {"orders": TableCatalogInfo(col_types=types, not_null=frozenset(types))}
    tri = build_worst_case_card(spec, table_info=tinfo)["lethal_trifecta"]
    # `status` is plain free text the agent reads, the `email` mask hands out everything after the `@` verbatim (W5,
    # Fable F3), and request_refund auto-approves up to its threshold.
    assert tri["fires"] is True and tri["untrusted_text_columns"] == ["public.orders.customer_email", "public.orders.status"]
    assert tri["auto_outbound_verbs"] == ["request_refund"] and tri["line"].startswith("LETHAL TRIFECTA: reads untrusted free-text")
    assert tri["static"] is True and tri["column_types"] == "catalog"
    # An integer-only read scope is clear; so is a key with no auto verb.
    ints = {"orders": TableCatalogInfo(col_types={**types, "status": "integer", "customer_email": "integer"},
                                       not_null=frozenset(types))}
    assert build_worst_case_card(spec, table_info=ints)["lethal_trifecta"]["fires"] is False
    reads_only = build_worst_case_card(spec, table_info=tinfo, grant={"scopes": ["read:get_order"]})["lethal_trifecta"]
    assert reads_only["fires"] is False and "no outbound verb" in reads_only["line"]
    # Without observed column types the lint says unknown rather than guessing.
    unknown = build_worst_case_card(spec)["lethal_trifecta"]
    assert unknown["fires"] is None and "unknown" in unknown["line"]
    human_only = parse_spec_dict(tomllib.loads(preset_toml_text("orders_refunds").replace('mode = "threshold"', 'mode = "human"')
                                               .replace("auto_max = 5000\n", "")))
    assert build_worst_case_card(human_only, table_info=tinfo)["lethal_trifecta"]["fires"] is False


def test_g13_override_max_is_byte_identical_when_omitted_and_round_trips() -> None:
    """No `override_max` anywhere => the same spec hash, compiled hash and install SQL bytes as v0.6.0."""
    for name, (spec_sha, comp_sha, sql_sha) in V060_PRESET_DIGESTS.items():
        spec = load_preset(name)
        comp = compile_spec(spec)
        assert spec.spec_sha256 == spec_sha and comp.compiled_sha256 == comp_sha
        assert hashlib.sha256(comp.full_install_sql.encode()).hexdigest() == sql_sha
        assert "OVERRIDE_MAX" not in comp.full_install_sql and _render_override_max_guard(spec) == ""
        assert "override_max" not in spec.canonical_json()
    plain, bounded = _wc_spec(capped_override_max=None), _wc_spec()
    assert "OVERRIDE_MAX" not in compile_spec(plain).full_install_sql
    guard = _render_override_max_guard(bounded)
    assert "WHEN 'capped' THEN 150::bigint" in guard and guard in compile_spec(bounded).full_install_sql
    # W2: every public entrypoint embeds its spec digest (cutover epoch fence), so compare routine BODIES with
    # that digest normalized. override_max then changes set_tenant_limits_v1 (pre-check + merged-row check) and,
    # through the runtime LEAST(..., override_max) clamp, the admission body of the bounded pool's verb only.
    def _bodies(spec: Any) -> dict[str, str]:
        sql_text = compile_spec(spec).full_install_sql.replace(spec.spec_sha256, "<spec_sha256>")
        return {c.split("(", 1)[0]: c for c in sql_text.split("CREATE OR REPLACE FUNCTION ")[1:]}
    b_plain, b_bounded = _bodies(plain), _bodies(bounded)
    assert b_plain.keys() == b_bounded.keys()
    assert {k for k in b_plain if b_plain[k] != b_bounded[k]} == {
        "pgcage_api.set_tenant_limits_v1", "pgcage._v_capped_pay"}, \
        "override_max changes exactly the limits routine and the bounded pool's verb body"
    assert parse_canonical_spec(bounded.to_canonical()).spec_sha256 == bounded.spec_sha256 != plain.spec_sha256
    # Grammar: override_max can never sit below the default it bounds.
    with pytest.raises(SpecError, match="override_max"):
        _wc_spec(capped_override_max=99)
    # Migration classifier: removing or raising the bound loosens; adding or lowering it tightens.
    assert diff_specs(bounded, plain).max_severity == "LOOSENING"
    assert diff_specs(bounded, _wc_spec(capped_override_max=300)).max_severity == "LOOSENING"
    assert diff_specs(plain, bounded).max_severity == "TIGHTENING"
    assert diff_specs(_wc_spec(capped_override_max=300), bounded).max_severity == "TIGHTENING"
    assert not diff_specs(plain, bounded).refused


@pytest.fixture(scope="module")
def wc(pg: EphemeralPostgres) -> Cage:
    return Cage(pg, "wc", _wc_spec(), setup_sql="SELECT 1")


def _drive(cage: Cage, tok: str, verb: str, amounts: list[int], *, subject: dict[str, Any] | None = None,
           extra: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    v = cage.spec.verbs[verb]
    out = []
    with cage.exec as ex:
        for amt in amounts:
            args = {**_sample_args(v), **(extra or {})}
            if v.amount_arg:
                args[v.amount_arg] = amt
            out.append(ex.submit(tok, verb, cage.op(), subject=subject, args=args))
    return out


def _plus_one(cage: Cage, tok: str, verb: str, *, subject: dict[str, Any] | None = None) -> str:
    """One more unit (the smallest admissible request) after the ceiling was reached."""
    v = cage.spec.verbs[verb]
    lo = leak_test._verb_amount_range(v, cage.spec.pools[v.pool])[0]
    return sqlstate(lambda: _drive(cage, tok, verb, [lo], subject=subject))


def _live_card(cage: Cage, tenant: str | None, **kw: Any) -> dict[str, Any]:
    limits = read_live_tenant_limits(cage.auditor_dsn)
    assert limits is not None, "the auditor lane reads pgcage.tenant_limits"
    return build_worst_case_card(cage.spec, table_info=cage.tinfo, compiled_sha256=cage.comp.compiled_sha256,
                                 tenant=tenant, tenant_limits=limits, **kw)


def test_g13_live_overrides_grant_cap_pause_and_mixed_pool_attain_exactly(wc: Cage) -> None:
    results: dict[str, Any] = {}

    def attain(label: str, tenant: str, verb: str, amounts: list[int], *, card: dict[str, Any] | None = None,
               tok: str | None = None, statuses: set[str] = frozenset({"APPROVED"})) -> None:
        card = card or _live_card(wc, tenant)
        pool = _pool(card, wc.spec.verbs[verb].pool)
        assert sum(amounts) == pool["ceiling_units"], (label, amounts, pool["ceiling_units"])
        tok = tok or wc.key(tenant)
        replies = _drive(wc, tok, verb, amounts)
        assert {r["status"] for r in replies} <= statuses, (label, replies)
        assert replies[-1]["budget_used_units"] == pool["ceiling_units"], "PostgreSQL's own meter agrees with the card"
        assert _plus_one(wc, tok, verb) == "P0402", f"{label}: one unit past the printed ceiling must fail"
        results[label] = {"ceiling": pool["ceiling_units"], "driven": amounts, "plus_one": "P0402"}

    # Default cap.
    attain("default_cap_100", "t_default", "payout", [100])
    # Tenant override ABOVE the default: 200 is reported and 200 is attainable. Never 100.
    wc.admin.set_tenant_limits("t_hi", "payouts", cap_units=200, reason="raise")
    card_hi = _live_card(wc, "t_hi")
    assert _pool(card_hi, "payouts")["ceiling_units"] == 200 and _pool(card_hi, "payouts")["tenant_limits"]["override"]["cap_units"] == 200
    attain("override_200_above_default_100", "t_hi", "payout", [100, 100], card=card_hi)
    assert _pool(_live_card(wc, None), "payouts")["ceiling_units"] == 200, "tenant-agnostic card reports the worst tenant"
    # Lower override.
    wc.admin.set_tenant_limits("t_lo", "payouts", cap_units=50, reason="lower")
    attain("override_50_below_default", "t_lo", "payout", [50])
    # Count override binding through max_single.
    wc.admin.set_tenant_limits("t_cnt", "payouts", cap_units=1000, cap_count=3, reason="count")
    attain("count_3_x_max_single_100", "t_cnt", "payout", [100, 100, 100])
    # Restrictive grant cap on a tenant whose pool would allow 200.
    wc.admin.set_tenant_limits("t_grant", "payouts", cap_units=200, reason="raise")
    grant = {"scopes": ["verb:payout"], "pool_caps": {"payouts": 30}, "ttl_seconds": 600}
    card_g = _live_card(wc, "t_grant", grant=grant)
    attain("grant_cap_30_under_pool_200", "t_grant", "payout", [30], card=card_g,
           tok=wc.key("t_grant", scopes=["verb:payout"], pool_caps={"payouts": 30}, ttl=600))
    # Paused pool: the card says 0 and the first submit is refused.
    wc.admin.set_tenant_limits("t_paused", "payouts", paused=True, reason="pause")
    card_p = _live_card(wc, "t_paused")
    assert _pool(card_p, "payouts")["ceiling_units"] == 0 and _pool(card_p, "payouts")["paused"] is True
    assert _plus_one(wc, wc.key("t_paused"), "payout") == "P0423"
    results["paused"] = {"ceiling": 0, "first_submit": "P0423"}

    # Mixed auto/threshold pool. No-human ceiling: 6 x fast_pay(100) all APPROVED, then the count cap stops it.
    card_m = _live_card(wc, "t_mix_a")
    assert _pool(card_m, "mixed")["no_human"]["units"] == 600
    tok_a = wc.key("t_mix_a")
    auto = _drive(wc, tok_a, "fast_pay", [100] * 6)
    assert [r["status"] for r in auto] == ["APPROVED"] * 6 and auto[-1]["budget_used_units"] == 600
    assert _plus_one(wc, tok_a, "fast_pay") == "P0402" and _plus_one(wc, tok_a, "small_pay") == "P0402"
    results["mixed_no_human_600"] = {"ceiling": 600, "driven": [100] * 6, "plus_one": "P0402", "all_auto_approved": True}
    # Total ceiling of the same pool: 2 x small_pay(500) = 1000, both waiting for a human.
    attain("mixed_total_1000", "t_mix_b", "small_pay", [500, 500], statuses=frozenset({"AWAITING_APPROVAL"}))
    EVIDENCE.setdefault("g13", {})["custom_spec"] = results


def test_g13_override_max_is_enforced_in_sql_and_the_mutant_is_caught(wc: Cage, pg: EphemeralPostgres) -> None:
    def over(cage: Cage, **kw: Any) -> str:
        return sqlstate(lambda: cage.admin.set_tenant_limits("t_om", "capped", reason="test", **kw))

    assert over(wc, cap_units=151) == "22023" and over(wc, cap_count=151) == "22023"
    assert over(wc, cap_units=10**12) == "22023" and over(wc, cap_units=150, cap_count=151) == "22023"
    with pytest.raises(psycopg.Error, match="BAD_ARGS:OVERRIDE_MAX"):
        wc.admin.set_tenant_limits("t_om", "capped", cap_units=151, reason="test")
    assert wc.sql("SELECT count(*) FROM pgcage.tenant_limits WHERE tenant_id = 't_om'")[0][0] == 0, "refused before any write"
    assert over(wc, cap_units=150) == "OK"
    # At the bound, the card's `ceiling_at_override_max` is exactly what traffic can reach.
    card = _live_card(wc, "t_om")
    assert _pool(card, "capped")["ceiling_units"] == 150 == _pool(card, "capped")["ceiling_at_override_max"]["units"]
    tok = wc.key("t_om")
    assert _drive(wc, tok, "capped_pay", [100, 50])[-1]["budget_used_units"] == 150
    assert _plus_one(wc, tok, "capped_pay") == "P0402"
    # Pools without override_max really are unbounded by spec: the card's sentence is true.
    assert sqlstate(lambda: wc.admin.set_tenant_limits("t_unb", "payouts", cap_units=10**12, reason="test")) == "OK"
    assert _pool(_live_card(wc, "t_unb"), "payouts")["ceiling_units"] == 100 * 1000  # now bound by count x max_single
    assert _pool(_live_card(wc, "t_unb"), "payouts")["override_bound"] == OVERRIDE_UNBOUNDED
    # Clearing and pausing stay available at the bound.
    assert sqlstate(lambda: wc.admin.set_tenant_limits("t_om", "capped", clear_caps=True, reason="clear")) == "OK"

    # Mutant: the same build with the override_max guard deleted. The assertion above must now fail.
    spec_m = _wc_spec(prefix="wcm")
    guard = _render_override_max_guard(spec_m)
    post_guard = _render_override_max_post_guard(spec_m)  # W2: merged stored-row check

    def drop_guard(sql_text: str) -> str:
        assert sql_text.count(guard) == 1 and sql_text.count(post_guard) == 1
        return sql_text.replace(guard, "").replace(post_guard, "")

    mutant = Cage(pg, "wc_mutant", spec_m, setup_sql="SELECT 1", install_sql_mutator=drop_guard)
    assert over(mutant, cap_units=151) == "OK", "mutant accepted an override above override_max"
    assert over(mutant, cap_units=151) != "22023", "=> the 22023 assertion kills the mutant"
    control = Cage(pg, "wc_control", _wc_spec(prefix="wcc"), setup_sql="SELECT 1", install_sql_mutator=lambda q: q)
    assert over(control, cap_units=151) == "22023", "the same custom install path, unmutated, enforces the bound"
    # A forward migration that ADDS the bound is a tightening (no flag needed), refuses violating live
    # overrides by default, and clamps + enforces the bound once clamp_overrides=True is explicitly requested.
    plain, bounded = _wc_spec(prefix="wcg", capped_override_max=None), _wc_spec(prefix="wcg")
    migrated = Cage(pg, "wc_migrated", plain, setup_sql="SELECT 1")
    assert over(migrated, cap_units=151) == "OK", "no override_max yet: unbounded by spec"
    mig = plan_spec_migration(plain, bounded, from_rev=1, table_info={})
    assert mig.diff.max_severity == "TIGHTENING" and [c.target for c in mig.diff.changes] == ["pools.capped.override_max"]
    with psycopg.connect(migrated.super_dsn, autocommit=True) as c:
        with pytest.raises(psycopg.errors.CheckViolation, match="OVERRIDE_MAX_VIOLATION:capped:1"):
            c.execute(mig.sql)
    mig_clamp = plan_spec_migration(plain, bounded, from_rev=1, table_info={}, clamp_overrides=True)
    with psycopg.connect(migrated.super_dsn, autocommit=True) as c:
        c.execute(mig_clamp.sql)
    assert over(migrated, cap_units=152) == "22023" and over(migrated, cap_units=150) == "OK"
    assert over(migrated, clear_caps=True) == "OK"
    with pytest.raises(MigrationError, match="loosens guardrails"):
        plan_spec_migration(bounded, plain, from_rev=2, table_info={})
    EVIDENCE.setdefault("g13", {})["override_max"] = {"real_151": "22023", "real_150": "OK", "mutant_151": "OK",
                                                      "unmutated_control_151": "22023", "mutant_killed": True,
                                                      "added_by_migration_then_152": "22023"}


def _more_rows(cage: Cage, tkey: str, n: int) -> list[dict[str, str]]:
    """`n` extra subjects for tenant 1: copies of the seeded row with a fresh `id`."""
    tbl = cage.spec.tables[tkey]
    cols = list(cage.meta[tkey]["col_types"])
    base_id = int(cage.meta[tkey]["seed1"]["id"])
    sel = ", ".join(f'"{c}" + g' if c == "id" else f'"{c}"' for c in cols)
    cage.sql(f'INSERT INTO "{tbl.schema}"."{tbl.table}" ({", ".join(chr(34) + c + chr(34) for c in cols)}) '
             f'SELECT {sel} FROM "{tbl.schema}"."{tbl.table}", generate_series(1, {n}) g WHERE "id" = {base_id}')
    return [{"id": str(base_id + g)} for g in range(1, n + 1)]


def _attain_pool(cage: Cage, card: dict[str, Any], tok: str, verb: str, amounts: list[int], subjects: list[dict[str, str] | None],
                 expect: str) -> dict[str, Any]:
    """Drive `verb` to the card's printed ceiling for its pool, then prove one more unit is refused with P0402."""
    pool = _pool(card, cage.spec.verbs[verb].pool)
    assert sum(amounts) == pool["ceiling_units"], (verb, sum(amounts), pool["ceiling_units"])
    statuses = []
    for amt, subj in zip(amounts, subjects):
        statuses.append(_drive(cage, tok, verb, [amt], subject=subj)[0])
    assert {s["status"] for s in statuses} == {expect}, (verb, {s["status"] for s in statuses})
    if pool["kind"] == "outbox":
        assert statuses[-1]["budget_used_units"] == pool["ceiling_units"]
        assert statuses[-1]["budget_cap_units"] == pool["effective_cap_units"]
    extra_subject = subjects[-1] if pool["kind"] == "outbox" else None
    return {"pool": pool["pool"], "ceiling": pool["ceiling_units"], "requests": len(amounts), "status": expect,
            "extra_subject": extra_subject}


def test_g13_live_attain_orders_refunds(pg: EphemeralPostgres) -> None:
    cage = Cage(pg, "attain_orders", load_preset("orders_refunds"))
    order = cage.meta["orders"]["primary_subject"]
    held = _more_rows(cage, "orders", 6)
    card = _live_card(cage, "acme")
    assert (_pool(card, "request_refund")["ceiling_units"], _pool(card, "request_refund")["no_human"]["units"]) == (15000, 15000)
    assert _pool(card, "hold_order")["ceiling_units"] == 5
    tok = cage.key("acme")
    out = {}
    # 3 x 5000 at the auto threshold: the whole window cap leaves with no human in the loop.
    out["request_refund"] = _attain_pool(cage, card, tok, "request_refund", [5000] * 3, [order] * 3, "APPROVED")
    assert _plus_one(cage, tok, "request_refund", subject=order) == "P0402"
    out["hold_order"] = _attain_pool(cage, card, tok, "hold_order", [1] * 5, held[:5], "ACTIVE")
    assert _plus_one(cage, tok, "hold_order", subject=held[5]) == "P0402"
    # The other tenant reaches the same ceiling in ONE request, which waits for a human (total ceiling, not no-human).
    tok2 = cage.key("globex")
    big = _drive(cage, tok2, "request_refund", [15000], subject=cage.meta["orders"]["other_tenant_subject"])[0]
    assert big["status"] == "AWAITING_APPROVAL" and big["budget_used_units"] == 15000
    assert _plus_one(cage, tok2, "request_refund", subject=cage.meta["orders"]["other_tenant_subject"]) == "P0402"
    assert card["lethal_trifecta"]["fires"] is True
    EVIDENCE.setdefault("g13", {})["orders_refunds"] = out


def test_g13_live_attain_saas_support(pg: EphemeralPostgres) -> None:
    spec = load_preset("saas_support")
    cage = Cage(pg, "attain_saas", spec)
    t1 = "11111111-1111-1111-1111-111111111111"
    invoice, account = cage.meta["invoices"]["primary_subject"], cage.meta["accounts"]["primary_subject"]
    held = _more_rows(cage, "invoices", 21)
    card = _live_card(cage, t1)
    assert {p["pool"]: p["ceiling_units"] for p in card["money_out"]} == {
        "holds": 20, "money_out": 50000, "outbound_email": 200, "webhooks": 60}
    assert _pool(card, "money_out")["no_human"]["units"] == 50000 and _pool(card, "money_out")["exact"] is False
    tok = cage.key(t1)
    out = {}
    out["money_out"] = _attain_pool(cage, card, tok, "refund_invoice", [5000] * 10, [invoice] * 10, "APPROVED")
    assert _plus_one(cage, tok, "refund_invoice", subject=invoice) == "P0402"
    assert _plus_one(cage, tok, "issue_account_credit", subject=account) == "P0402", "the pool is shared by both money verbs"
    out["outbound_email"] = _attain_pool(cage, card, tok, "send_customer_email", [1] * 200, [account] * 200, "APPROVED")
    assert _plus_one(cage, tok, "send_customer_email", subject=account) == "P0402"
    out["webhooks"] = _attain_pool(cage, card, tok, "notify_partner", [1] * 60, [None] * 60, "APPROVED")
    assert _plus_one(cage, tok, "notify_partner") == "P0402"
    out["holds"] = _attain_pool(cage, card, tok, "dispute_hold", [1] * 20, held[:20], "ACTIVE")
    assert _plus_one(cage, tok, "dispute_hold", subject=held[20]) == "P0402"
    EVIDENCE.setdefault("g13", {})["saas_support"] = out


def test_g13_live_attain_external_actions(pg: EphemeralPostgres) -> None:
    cage = Cage(pg, "attain_ext", load_preset("external_actions"))
    card = _live_card(cage, None)
    assert {p["pool"]: (p["ceiling_units"], p["no_human"]["units"]) for p in card["money_out"]} == {
        "deploys": (10, 0), "secret_ops": (5, 5)}
    assert card["read_scope"] == [] and card["lethal_trifecta"]["fires"] is False
    tok = cage.key(None)
    out = {}
    # deploys: every request waits for a human, and pending requests still spend the window budget.
    out["deploys"] = _attain_pool(cage, card, tok, "trigger_prod_deploy", [1] * 10, [None] * 10, "AWAITING_APPROVAL")
    assert _plus_one(cage, tok, "trigger_prod_deploy") == "P0402"
    out["secret_ops"] = _attain_pool(cage, card, tok, "rotate_webhook_secret", [1] * 5, [None] * 5, "APPROVED")
    assert _plus_one(cage, tok, "rotate_webhook_secret") == "P0402"
    EVIDENCE.setdefault("g13", {})["external_actions"] = out


def test_g13_cli_plan_ci_and_mint_agent_carry_the_card_and_stay_backward_compatible(wc: Cage, tmp_path: Path) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG") or k.startswith("PGCAGE_PG")}
    spec_file = tmp_path / "pgcage.toml"
    spec_file.write_text(preset_toml_text("external_actions"), encoding="utf-8")

    # plan: stdout is the same SQL as before, byte for byte; the summary goes to stderr.
    res = subprocess.run([sys.executable, "-m", "pgcage.cli", "plan", "--spec", str(spec_file)],
                         env=env, capture_output=True, text=True, timeout=120)
    assert res.returncode == 0
    assert hashlib.sha256(res.stdout.encode()).hexdigest() == V060_PRESET_DIGESTS["external_actions"][2]
    assert res.stderr.strip().startswith("worst case: deploys <= 10 count/24h (no human <= 0); secret_ops <= 5 count/24h")
    assert OVERRIDE_UNBOUNDED in res.stderr
    out_dir = tmp_path / "plan"
    res = subprocess.run([sys.executable, "-m", "pgcage.cli", "plan", "--spec", str(spec_file), "--out-dir", str(out_dir)],
                         env=env, capture_output=True, text=True, timeout=120)
    assert res.returncode == 0 and json.loads((out_dir / "worstcase.json").read_text())["format"] == FORMAT_CARD
    assert {"01_roles.sql", "03_schema.sql", "pgcage.descriptor.json"} <= {p.name for p in out_dir.iterdir()}

    # mint-agent: without --spec nothing changes (token only); with --spec the key's own card goes to stderr.
    wc_spec_file = tmp_path / "wc.toml"
    wc_spec_file.write_text(_spec_to_toml_via_keep(wc), encoding="utf-8")
    issuer_env = dict(env, PGCAGE_AGENT_ISSUER_DSN=wc.pg.dsn(wc.comp.roles.agent_issuer, wc.pw.agent_issuer, wc.dbname))
    base = [sys.executable, "-m", "pgcage.cli", "mint-agent", "--tenant", "t_cli", "--actor", "bot",
            "--scopes", "verb:payout", "--ttl", "600", "--pool-caps", '{"payouts": 30}']
    plain = subprocess.run(base, env=issuer_env, capture_output=True, text=True, timeout=120)
    assert plain.returncode == 0 and plain.stderr == "" and len(plain.stdout.strip().splitlines()) == 1
    carded = subprocess.run([*base, "--spec", str(wc_spec_file)], env=issuer_env, capture_output=True, text=True, timeout=120)
    assert carded.returncode == 0 and len(carded.stdout.strip().splitlines()) == 1
    # v0.8 (F25): a spec-only card did not read pgcage.tenant_limits, and its summary line now says so.
    assert carded.stderr.strip() == ("worst case: payouts <= 30 cents/24h (no human <= 30) · no reads · "
                                     f"{OVERRIDE_UNBOUNDED} · lethal trifecta: clear · {leak_test.LIMITS_NOT_READ}")
    token = carded.stdout.strip()
    assert _drive(wc, token, "payout", [30])[0]["status"] == "APPROVED" and _plus_one(wc, token, "payout") == "P0402"

    # ci: the Markdown summary gains the card (with live tenant limits); the verdict and JSON report are unchanged.
    from pgcage.gha_runner import run_ci
    from pgcage.v5_manifest import capture_manifest_v7, write_manifest_v7

    lock_file = tmp_path / "pgcage.lock.json"
    write_manifest_v7(lock_file, capture_manifest_v7(wc.auditor_dsn, wc.spec))
    rc = run_ci(mode="check", dsn=wc.auditor_dsn, lock_file=str(lock_file), spec_file=str(wc_spec_file),
                json_out=str(tmp_path / "ci.json"), summary_md=str(tmp_path / "ci.md"), print_summary=False)
    md = (tmp_path / "ci.md").read_text()
    assert rc == 0 and "## Worst-case card" in md and "read live from pgcage.tenant_limits" in md
    assert "worst_case" not in json.loads((tmp_path / "ci.json").read_text())
    rc2 = run_ci(mode="check", dsn=wc.auditor_dsn, lock_file=str(lock_file), json_out=str(tmp_path / "ci2.json"),
                 summary_md=str(tmp_path / "ci2.md"), print_summary=False)
    assert rc2 == 0 and "Worst-case card" not in (tmp_path / "ci2.md").read_text()


def _spec_to_toml_via_keep(cage: Cage) -> str:
    """The wc spec as TOML (written by hand: the suite builds it from a dict)."""
    lines = ["spec = 1", "", "[cage]", f'role_prefix = "{cage.spec.role_prefix}"', 'tenancy = "column"', 'tenant_type = "text"', ""]
    for name, p in sorted(cage.spec.pools.items()):
        lines += [f"[pools.{name}]", 'kind = "outbox"', f'unit = "{p.unit}"', 'window = "24h"', f"cap = {p.cap_units}",
                  f"count = {p.cap_count}"] + ([f"override_max = {p.override_max}"] if p.override_max is not None else []) + [""]
    for name, v in sorted(cage.spec.verbs.items()):
        amax = v.args["amount_cents"].max_val
        lines += [f"[verbs.{name}]", 'kind = "outbox"', f'pool = "{v.pool}"', 'subject_arg = "dest"', 'amount_arg = "amount_cents"', "",
                  f"[verbs.{name}.args.dest]", 'type = "enum"', 'values = ["a", "b"]', "",
                  f"[verbs.{name}.args.amount_cents]", 'type = "int"', "min = 1", f"max = {amax}", "",
                  f"[verbs.{name}.approval]", f'mode = "{v.approval_mode}"', f"max_single = {v.max_single}"]
        lines += ([f"auto_max = {v.auto_max}"] if v.approval_mode == "threshold" else []) + [""]
    text = "\n".join(lines)
    assert parse_spec_dict(tomllib.loads(text)).spec_sha256 == cage.spec.spec_sha256
    return text


# ----------------------------------------------------------------------------------------------
# G1.4 — semantic migration witness: differential, live replay, and the untouched loosening gate
# ----------------------------------------------------------------------------------------------

TICKETS_DDL = "CREATE TABLE public.tickets (id bigint PRIMARY KEY, risk integer)"


def _risk_spec(require: dict[str, Any], approval: dict[str, Any], *, amin: int = 1, amax: int = 100,
               extra_verb: dict[str, Any] | None = None) -> Any:
    verb: dict[str, Any] = {
        "kind": "outbox", "table": "tickets", "pool": "payouts", "amount_arg": "amount_cents",
        "approval": approval, "args": {"amount_cents": {"type": "int", "min": amin, "max": amax}}}
    if require:
        verb["require"] = require
    return parse_spec_dict({
        "spec": 1,
        "cage": {"role_prefix": "wit", "tenancy": "single"},
        "tables": {"tickets": {"schema": "public", "table": "tickets", "owner": "postgres", "key": ["id"],
                               "columns": {"id": "plain", "risk": "plain"}, "readers": {"get_ticket": {"mode": "get"}}}},
        "pools": {"payouts": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": 10**9, "count": 10**5}},
        "verbs": {"payout": {**verb, **(extra_verb or {})}},
    })


TICKETS_TINFO = {"tickets": TableCatalogInfo(col_types={"id": "bigint", "risk": "integer"}, not_null=frozenset({"id"}))}
OLD_CTRL = dict(require={"risk": {"lte": 5}}, approval={"mode": "threshold", "auto_max": 40, "max_single": 100})
NEW_A = dict(require={"risk": {"lt": 6}}, approval={"mode": "auto", "max_single": 40})
NEW_B = dict(require={"risk": {"lte": 6}}, approval={"mode": "auto", "max_single": 40})


def _witness(old: Any, new: Any, tinfo: Any = TICKETS_TINFO) -> dict[str, Any]:
    rep = witness_migration(old, new, old_table_info=tinfo, new_table_info=tinfo)
    assert rep["format"] == "pgcage.policy_witness/v1" and rep["advisory"] is True
    return rep["verbs"][0]


def ref_admits(op: str, lit: Any, value: int | None) -> bool:
    """Independent reference for ONE compiled predicate: SQL three-valued logic written out by hand."""
    if op == "is_null":
        return value is None
    if op == "not_null":
        return value is not None
    if value is None:
        return False  # the compiled guard is `col IS NOT NULL AND col <op> literal`
    return {"eq": lambda: value == lit, "ne": lambda: value != lit, "lt": lambda: value < lit, "lte": lambda: value <= lit,
            "gt": lambda: value > lit, "gte": lambda: value >= lit, "in": lambda: value in lit,
            "not_in": lambda: value not in lit}[op]()


def _pred(col: str, op: str, lit: Any = None) -> PredicateSpec:
    if op in ("in", "not_in"):
        return PredicateSpec(col, op, values=tuple(lit))
    return PredicateSpec(col, op) if op in ("is_null", "not_null") else PredicateSpec(col, op, value=lit)


def test_g14_positive_and_negative_controls_and_fragment_boundaries() -> None:
    old, a, b = _risk_spec(**OLD_CTRL), _risk_spec(**NEW_A), _risk_spec(**NEW_B)
    # Control A: `risk < 6` is `risk <= 5`; max_single 100 -> 40. Strictly tighter admission, equal auto-approval.
    va = _witness(old, a)
    assert va["status"] == "EXACT" and va["fresh_admission"]["relation"] == "TIGHTENED" and va["auto_approval"]["relation"] == "EQUAL"
    assert va["fresh_admission"]["new_subset_old"] is True and va["fresh_admission"]["old_subset_new"] is False
    (w,) = va["fresh_admission"]["witnesses"]
    assert (w["set"], w["subject_row_values"], w["amount_cents"]) == ("old_only", {"risk": 0}, 41)
    assert w["direction"] == "AWAITING_APPROVAL -> 22023" and va["auto_approval"]["witnesses"] == []
    assert va["fresh_admission"]["factors"]["old"]["risk"] == va["fresh_admission"]["factors"]["new"]["risk"] == {
        "intervals": [[-2147483648, 5]], "allow_null": False}
    # Control B: `risk <= 6` admits risk 6. The minimal witness is risk 6, amount 1: P0404 on old, APPROVED on new.
    vb = _witness(old, b)
    assert vb["fresh_admission"]["relation"] == "INCOMPARABLE" and vb["auto_approval"]["relation"] == "LOOSENED"
    new_only = next(x for x in vb["fresh_admission"]["witnesses"] if x["set"] == "new_only")
    assert (new_only["subject_row_values"], new_only["amount_cents"], new_only["direction"]) == ({"risk": 6}, 1, "P0404 -> APPROVED")
    (auto_w,) = vb["auto_approval"]["witnesses"]
    assert (auto_w["subject_row_values"], auto_w["amount_cents"], auto_w["direction"]) == ({"risk": 6}, 1, "P0404 -> APPROVED")
    # The threshold example from the brief: auto_max 5000 -> 10000 yields {amount_cents: 5001}, human on old, auto on new.
    t_old = _risk_spec({}, {"mode": "threshold", "auto_max": 5000, "max_single": 20000}, amax=20000)
    t_new = _risk_spec({}, {"mode": "threshold", "auto_max": 10000, "max_single": 20000}, amax=20000)
    vt = _witness(t_old, t_new)
    assert vt["fresh_admission"]["relation"] == "EQUAL" and vt["auto_approval"]["relation"] == "LOOSENED"
    (tw,) = vt["auto_approval"]["witnesses"]
    assert (tw["amount_cents"], tw["old_status"], tw["new_status"]) == (5001, "AWAITING_APPROVAL", "APPROVED")
    assert "{amount_cents: 5001}" in policy_witness.render_witness_text(witness_migration(
        t_old, t_new, old_table_info=TICKETS_TINFO, new_table_info=TICKETS_TINFO))
    # An unchanged verb is not compared; a NULL-only difference yields a NULL witness.
    assert witness_migration(old, old, old_table_info=TICKETS_TINFO, new_table_info=TICKETS_TINFO)["verbs"] == []
    vn = _witness(_risk_spec({"risk": {"not_null": True}}, OLD_CTRL["approval"]), _risk_spec({}, OLD_CTRL["approval"]))
    assert vn["fresh_admission"]["relation"] == "LOOSENED"
    assert vn["fresh_admission"]["witnesses"][0]["subject_row_values"] == {"risk": None}
    not_null_col = {"tickets": TableCatalogInfo(col_types={"id": "bigint", "risk": "integer"}, not_null=frozenset({"id", "risk"}))}
    assert _witness(_risk_spec({"risk": {"not_null": True}}, OLD_CTRL["approval"]), _risk_spec({}, OLD_CTRL["approval"]),
                    not_null_col)["status"] == "EXACT_EQUAL", "on a NOT NULL column the NULL row cannot exist"

    # Outside the fragment: UNSUPPORTED with the reason, never a guess.
    def unsupported(o: Any, n: Any, needle: str, tinfo: Any = TICKETS_TINFO) -> None:
        v = _witness(o, n, tinfo)
        assert v["status"] == "UNSUPPORTED" and needle in v["reason"], v
        assert "fresh_admission" not in v

    unsupported(old, b, "not observed", None)
    text_col = {"tickets": TableCatalogInfo(col_types={"id": "bigint", "risk": "text"}, not_null=frozenset({"id"}))}
    unsupported(old, b, "non-integer column", text_col)
    numeric_col = {"tickets": TableCatalogInfo(col_types={"id": "bigint", "risk": "numeric"}, not_null=frozenset({"id"}))}
    unsupported(old, b, "non-integer column", numeric_col)
    small_col = {"tickets": TableCatalogInfo(col_types={"id": "bigint", "risk": "smallint"}, not_null=frozenset({"id"}))}
    unsupported(_risk_spec({"risk": {"lte": 40000}}, OLD_CTRL["approval"]), b, "outside the column type range", small_col)
    unsupported(_risk_spec({"id": {"lte": 5}}, OLD_CTRL["approval"]), b, "key or tenant column")
    unsupported(_risk_spec(OLD_CTRL["require"], OLD_CTRL["approval"], extra_verb={"args": {
        "amount_cents": {"type": "int", "min": 1, "max": 100}, "memo": {"type": "text", "max_len": 20, "default": ""}}}), b,
        "non-amount arguments changed")
    with_default = _risk_spec(OLD_CTRL["require"], OLD_CTRL["approval"], extra_verb={"args": {
        "amount_cents": {"type": "int", "min": 1, "max": 100, "default": 5}}})
    unsupported(with_default, _risk_spec(NEW_B["require"], NEW_B["approval"], extra_verb={"args": {
        "amount_cents": {"type": "int", "min": 1, "max": 100, "default": 5}}}), "has a default")
    # Pool changed, balances, holds, tableless verbs, added verbs: all on shipped presets.
    orders = load_preset("orders_refunds")
    looser = parse_spec_dict(tomllib.loads(preset_toml_text("orders_refunds").replace("auto_max = 5000", "auto_max = 9000")))
    o_types = {"id": "bigint", "tenant_id": "text", "customer_email": "text", "total_cents": "bigint",
               "refunded_cents": "bigint", "status": "text", "updated_at": "timestamp with time zone"}
    o_tinfo = {"orders": TableCatalogInfo(col_types=o_types, not_null=frozenset(o_types))}
    v = witness_migration(orders, looser, old_table_info=o_tinfo, new_table_info=o_tinfo)["verbs"][0]
    assert v["verb"] == "request_refund" and v["status"] == "UNSUPPORTED" and "balance guard" in v["reason"]
    cap_change = parse_spec_dict(tomllib.loads(preset_toml_text("orders_refunds").replace("cap = 15000", "cap = 25000")))
    by_verb = {x["verb"]: x for x in witness_migration(orders, cap_change, old_table_info=o_tinfo, new_table_info=o_tinfo,
                                                       only_changed=False)["verbs"]}
    assert by_verb["hold_order"]["status"] == "UNSUPPORTED" and "hold verbs" in by_verb["hold_order"]["reason"]
    assert "pool 'request_refund' changed" in by_verb["request_refund"]["reason"]
    ext = load_preset("external_actions")
    ext2 = parse_spec_dict(tomllib.loads(preset_toml_text("external_actions").replace('mode = "human"', 'mode = "auto"')))
    assert witness_migration(ext, ext2)["verbs"][0]["reason"].startswith("tableless verb")
    added = witness_migration(parse_spec_dict({**_spec_dict(old), "verbs": {"payout": _spec_dict(old)["verbs"]["payout"]}}),
                              parse_spec_dict({**_spec_dict(old), "verbs": {**_spec_dict(old)["verbs"], "payout2": _spec_dict(old)["verbs"]["payout"]}}),
                              old_table_info=TICKETS_TINFO, new_table_info=TICKETS_TINFO)["verbs"]
    assert [(x["verb"], x["status"]) for x in added] == [("payout2", "UNSUPPORTED")] and "only in the new spec" in added[0]["reason"]


def _spec_dict(spec: Any) -> dict[str, Any]:
    """Round-trip a `_risk_spec` back to its input dict (enough for the suite's single-verb specs)."""
    v = spec.verbs["payout"]
    arg = v.args["amount_cents"]
    appr: dict[str, Any] = {"mode": v.approval_mode, "max_single": v.max_single}
    if v.approval_mode == "threshold":
        appr["auto_max"] = v.auto_max
    verb = {"kind": "outbox", "table": "tickets", "pool": "payouts", "amount_arg": "amount_cents", "approval": appr,
            "args": {"amount_cents": {"type": "int", "min": arg.min_val, "max": arg.max_val}},
            "require": {p.column: {p.op: p.value} for p in v.require}}
    return {"spec": 1, "cage": {"role_prefix": "wit", "tenancy": "single"},
            "tables": {"tickets": {"schema": "public", "table": "tickets", "owner": "postgres", "key": ["id"],
                                   "columns": {"id": "plain", "risk": "plain"}, "readers": {"get_ticket": {"mode": "get"}}}},
            "pools": {"payouts": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": 10**9, "count": 10**5}},
            "verbs": {"payout": verb}}


def _critical_points(literals: list[int], lo: int, hi: int) -> list[int | None]:
    pts: set[int] = {lo, hi, 0, lo + 1, hi - 1}
    for lit in literals:
        pts |= {lit - 1, lit, lit + 1}
    return sorted(p for p in pts if lo <= p <= hi) + [None]


def _pred_sets(lo: int, hi: int) -> list[list[tuple[str, Any]]]:
    """Predicate conjunctions on one column: every operator at ordinary values and at both type extrema,
    intersecting predicates on the same column, and empty results."""
    singles: list[list[tuple[str, Any]]] = []
    for v in (lo, lo + 1, lo + 2, -3, 0, 5, hi - 1, hi):
        singles += [[(op, v)] for op in ("eq", "ne", "lt", "lte", "gt", "gte")]
    singles += [[("in", (1, 3, 4, 9))], [("not_in", (1, 3, 4, 9))], [("in", (lo, hi))], [("not_in", (lo, hi))],
                [("in", (lo + 1, hi))], [("not_in", (lo + 1, hi))],
                [("in", (0,))], [("not_in", (0,))], [("is_null", None)], [("not_null", None)], []]
    combos = [
        [("gte", -3), ("lte", 5)], [("gt", 5), ("lt", 6)], [("gte", 5), ("lte", 5)], [("gt", 5), ("lt", 5)],
        [("ne", 0), ("gte", -1), ("lte", 1)], [("in", (1, 3, 4, 9)), ("gt", 3)], [("not_in", (1, 3, 4, 9)), ("gte", 0), ("lte", 10)],
        [("is_null", None), ("not_null", None)], [("is_null", None), ("lte", 5)], [("not_null", None), ("ne", 0)],
        [("lt", lo)], [("lt", lo + 1)], [("gt", hi)], [("gte", lo), ("lte", hi)], [("gte", lo + 1), ("lte", hi)],
        [("in", (1, 2, 3)), ("not_in", (2,))], [("ne", lo), ("ne", hi)], [("ne", lo + 1), ("ne", hi)],
        [("in", (5, 6, 7)), ("in", (7, 8, 9))], [("in", (5, 6)), ("in", (8, 9))],
    ]
    return singles + combos


def _ref_set_admits(preds: list[tuple[str, Any]], value: int | None) -> bool:
    return all(ref_admits(op, lit, value) for op, lit in preds)


def _domain_disagreements(col_type: str, nullable: bool = True) -> tuple[int, list[str]]:
    """Compare the interval domains with the hand-written reference at every critical point, and every
    inclusion claim (plus its witness) with brute force over the same grid."""
    lo, hi = INT_TYPE_BOUNDS[col_type]
    sets = _pred_sets(lo, hi)
    literals = [x for ps in sets for _, lit in ps for x in (lit if isinstance(lit, tuple) else [lit]) if x is not None]
    grid = _critical_points(literals, lo, hi)
    if not nullable:
        grid = [g for g in grid if g is not None]
    bad: list[str] = []
    checks = 0
    kept: list[list[tuple[str, Any]]] = []
    doms: list[IntDomain] = []
    for ps in sets:
        dom = column_domain([_pred("c", op, lit) for op, lit in ps], col_type, nullable)
        kept.append(ps)
        doms.append(dom)
    sets = kept
    for ps, dom in zip(sets, doms):
        for v in grid:
            checks += 1
            if dom.contains(v) != _ref_set_admits(ps, v):
                bad.append(f"membership {col_type} {ps} at {v}")
    for i, (pa, da) in enumerate(zip(sets, doms)):
        for pb, db in list(zip(sets, doms))[i % 7::7]:  # a spread of pairs, deterministic
            checks += 1
            truth = [v for v in grid if _ref_set_admits(pa, v) and not _ref_set_admits(pb, v)]
            claimed = da.issubset(db)
            if claimed != (not truth):
                bad.append(f"inclusion {col_type} {pa} ⊆ {pb}: claimed {claimed}")
                continue
            if truth:
                diff = da.subtract(db)
                wit = diff.nearest_zero()
                ints = [v for v in truth if v is not None]
                best = min(ints, key=lambda v: (abs(v), v < 0)) if ints else None
                if not (_ref_set_admits(pa, wit) and not _ref_set_admits(pb, wit)) or wit != best:
                    bad.append(f"witness {col_type} {pa} \\ {pb}: got {wit}, minimal is {best}")
    return checks, bad


def test_g14_differential_boundary_matrix_pure_and_mutants(monkeypatch: pytest.MonkeyPatch) -> None:
    """pred/val/succ of every literal, both type extrema for int2/int4/int8, NULL, IN / NOT IN, intersecting
    predicates and empty products — against an independent reference. Then two mutants must be caught."""
    total = 0
    for col_type in ("smallint", "integer", "bigint"):
        for nullable in (True, False):
            n, bad = _domain_disagreements(col_type, nullable)
            assert bad == [], bad[:5]
            total += n
    assert total > 6000
    # int2 exhaustively: every one of the 65,536 values plus NULL, for a sample of conjunctions.
    lo, hi = INT_TYPE_BOUNDS["smallint"]
    for ps in ([("gt", 5), ("lt", 6)], [("not_in", (1, 3, 4, 9)), ("gte", -100), ("ne", 0)], [("ne", lo + 1), ("ne", hi)],
               [("in", (lo + 1, 0, hi))], [("lte", hi)], [("lt", lo + 1)], [("gt", hi)], [("is_null", None)], []):
        dom = column_domain([_pred("c", op, lit) for op, lit in ps], "smallint", True)
        members = {v for a, b in dom.intervals for v in range(a, b + 1)}
        assert members == {v for v in range(lo, hi + 1) if _ref_set_admits(ps, v)}, ps
        assert dom.allow_null == _ref_set_admits(ps, None)
    # Empty products: an empty factor makes the product empty, so it is included in everything.
    assert column_domain([_pred("c", "gt", hi)], "smallint", True).is_empty
    assert column_domain([_pred("c", "is_null"), _pred("c", "not_null")], "smallint", True).is_empty
    # A literal equal to the type minimum is now cleanly supported (compiler parenthesizes negative literals).
    assert column_domain([_pred("c", "gte", lo)], "smallint", True) == IntDomain(((lo, hi),), False)
    assert column_domain([_pred("c", "lt", lo)], "smallint", True).is_empty
    type_min = _witness(_risk_spec({"risk": {"gte": -2147483648}}, OLD_CTRL["approval"]), _risk_spec(**NEW_B))
    assert type_min["status"] == "EXACT" and type_min["fresh_admission"]["relation"] == "TIGHTENED"
    empty_old = _risk_spec({"risk": {"gt": 2147483647}}, OLD_CTRL["approval"])
    ve = _witness(empty_old, _risk_spec(**NEW_B))
    assert ve["fresh_admission"]["old_empty"] is True and ve["fresh_admission"]["old_subset_new"] is True
    assert ve["fresh_admission"]["relation"] == "LOOSENED"
    # Interval hygiene and cost: 10,000 IN literals collapse to merged intervals in well under a second.
    t0 = time.perf_counter()
    big = column_domain([_pred("c", "in", list(range(0, 20000, 2))), _pred("c", "not_in", list(range(1, 20001, 2)))], "integer", True)
    assert len(big.intervals) == 10000 and time.perf_counter() - t0 < 1.0
    assert IntDomain.of([(5, 9), (1, 4), (10, 12), (20, 20)]).intervals == ((1, 12), (20, 20))

    # Mutant 1: a boundary comparison flipped (`lte` treated as `lt`).
    real = policy_witness.predicate_domain

    def lte_as_lt(pred: PredicateSpec, lo_: int, hi_: int) -> IntDomain:
        return real(PredicateSpec(pred.column, "lt", value=pred.value), lo_, hi_) if pred.op == "lte" else real(pred, lo_, hi_)

    monkeypatch.setattr(policy_witness, "predicate_domain", lte_as_lt)
    n1, bad1 = _domain_disagreements("integer")
    assert bad1 and any("lte" in b for b in bad1), "the differential must catch a flipped boundary"
    assert _witness(_risk_spec(**OLD_CTRL), _risk_spec(**NEW_A))["fresh_admission"]["relation"] == "INCOMPARABLE", \
        "under the flipped boundary, `risk <= 5` and `risk < 6` no longer look like the same guard"
    # Mutant 2: a NULL rule flipped (`ne` admits NULL, as naive two-valued logic would).

    def ne_admits_null(pred: PredicateSpec, lo_: int, hi_: int) -> IntDomain:
        d = real(pred, lo_, hi_)
        return IntDomain(d.intervals, True) if pred.op == "ne" else d

    monkeypatch.setattr(policy_witness, "predicate_domain", ne_admits_null)
    n2, bad2 = _domain_disagreements("integer")
    assert bad2 and all("ne" in b for b in bad2), "the differential must catch a flipped NULL rule"
    monkeypatch.setattr(policy_witness, "predicate_domain", real)
    assert _domain_disagreements("integer")[1] == []
    EVIDENCE.setdefault("g14", {})["pure_differential"] = {
        "checks": total, "disagreements": 0, "mutant_flipped_boundary_caught": len(bad1), "mutant_null_rule_caught": len(bad2)}


# One live database carries the whole boundary matrix: three nullable integer columns and one verb per predicate.
MATRIX_DDL = "CREATE TABLE public.m (id bigint PRIMARY KEY, s2 smallint, i4 integer, b8 bigint)"
I2, I4, I8 = INT_TYPE_BOUNDS["smallint"], INT_TYPE_BOUNDS["integer"], INT_TYPE_BOUNDS["bigint"]
MATRIX_PREDS: list[dict[str, tuple[str, Any]]] = [
    {"s2": ("lte", 5)}, {"s2": ("lt", 5)}, {"s2": ("gte", -3)}, {"s2": ("gt", -3)}, {"s2": ("eq", 7)}, {"s2": ("ne", 7)},
    {"s2": ("in", (1, 3, 4, 9))}, {"s2": ("not_in", (1, 3, 4, 9))}, {"s2": ("is_null", True)}, {"s2": ("not_null", True)},
    {"s2": ("lte", I2[1])}, {"s2": ("gte", I2[0])}, {"s2": ("lt", I2[0])}, {"s2": ("gt", I2[1])}, {"s2": ("ne", I2[0])},
    {"s2": ("eq", I2[1])}, {"s2": ("in", (I2[0], I2[1]))},
    {"i4": ("lte", I4[1])}, {"i4": ("gt", I4[1] - 1)}, {"i4": ("lt", I4[0] + 1)}, {"i4": ("in", (I4[0], I4[1]))},
    {"i4": ("not_in", (0,))}, {"i4": ("ne", I4[1])}, {"i4": ("gte", 0)},
    {"b8": ("eq", I8[1])}, {"b8": ("lt", I8[0] + 1)}, {"b8": ("ne", 0)}, {"b8": ("in", (I8[0], I8[1]))}, {"b8": ("gt", I8[1] - 1)},
    {"b8": ("not_in", (I8[0], -1, 0, 1, I8[1]))},
    {"s2": ("lte", 5), "i4": ("gte", 0)}, {"s2": ("ne", 7), "b8": ("is_null", True)}, {"i4": ("in", (I4[0], I4[1])), "b8": ("ne", 0)},
    {"s2": ("gt", I2[1]), "i4": ("gte", 0)},
    # The same extrema one step inside the type, where the compiled guard does evaluate.
    {"s2": ("gte", I2[0] + 1)}, {"s2": ("lt", I2[0] + 1)}, {"s2": ("ne", I2[0] + 1)}, {"s2": ("in", (I2[0] + 1, I2[1]))},
    {"i4": ("in", (I4[0] + 1, I4[1]))}, {"i4": ("lte", I4[0] + 1)}, {"b8": ("in", (I8[0] + 1, I8[1]))},
    {"b8": ("not_in", (I8[0] + 1, -1, 0, 1, I8[1]))}, {"b8": ("gte", I8[0] + 1)},
]
# Verbs whose guard literal IS the type minimum: indices into MATRIX_PREDS.
MATRIX_TYPE_MIN = {11, 12, 14, 16, 20, 27, 29, 32}
MATRIX_AMOUNTS = [0, 1, 40, 41, 60, 61, 100, 101]  # arg 1..100, threshold 40, max_single 60


def _matrix_spec() -> Any:
    verbs: dict[str, Any] = {}
    for i, preds in enumerate(MATRIX_PREDS):
        verbs[f"v{i:02d}"] = {
            "kind": "outbox", "table": "m", "pool": "big", "amount_arg": "amount_cents",
            "require": {c: {op: (list(lit) if isinstance(lit, tuple) else lit)} for c, (op, lit) in preds.items()},
            "approval": {"mode": "threshold", "auto_max": 40, "max_single": 60},
            "args": {"amount_cents": {"type": "int", "min": 1, "max": 100}}}
    verbs["amounts"] = {"kind": "outbox", "table": "m", "pool": "big", "amount_arg": "amount_cents",
                        "approval": {"mode": "threshold", "auto_max": 40, "max_single": 60},
                        "args": {"amount_cents": {"type": "int", "min": 1, "max": 100}}}
    return parse_spec_dict({
        "spec": 1, "cage": {"role_prefix": "mx", "tenancy": "single"},
        "tables": {"m": {"schema": "public", "table": "m", "owner": "postgres", "key": ["id"],
                         "columns": {"id": "plain", "s2": "plain", "i4": "plain", "b8": "plain"},
                         "readers": {"get_m": {"mode": "get"}}}},
        "pools": {"big": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": 10**12, "count": 10**6}},
        "verbs": verbs,
    })


@pytest.fixture(scope="module")
def matrix(pg: EphemeralPostgres) -> dict[str, Any]:
    """Live observations: every matrix verb submitted against every boundary row, through the real exec login."""
    spec = _matrix_spec()
    cage = Cage(pg, "matrix", spec, setup_sql=MATRIX_DDL)
    cols = {"s2": I2, "i4": I4, "b8": I8}
    points: dict[str, list[int | None]] = {}
    for col, (lo, hi) in cols.items():
        lits = [x for preds in MATRIX_PREDS if col in preds
                for x in (preds[col][1] if isinstance(preds[col][1], tuple) else [preds[col][1]]) if not isinstance(x, bool)]
        points[col] = _critical_points(lits, lo, hi)
    n_rows = max(len(v) for v in points.values())
    rows = [{c: points[c][k % len(points[c])] for c in cols} for k in range(n_rows)]
    # Cross rows for the two-column verbs: every pairing of a few boundary values.
    for a in (4, 5, 6, 7, 8, I2[1], None):
        for b in (-1, 0, 1, I4[0], I4[1], None):
            for c in (0, 1, None):
                rows.append({"s2": a, "i4": b, "b8": c})
    with psycopg.connect(cage.super_dsn, autocommit=True) as c:
        c.cursor().executemany("INSERT INTO public.m (id, s2, i4, b8) VALUES (%s, %s, %s, %s)",
                               [(k + 1, r["s2"], r["i4"], r["b8"]) for k, r in enumerate(rows)])
    assert cage.tinfo["m"].col_types == {"id": "bigint", "s2": "smallint", "i4": "integer", "b8": "bigint"}
    tok = cage.key(None)
    obs: list[tuple[str, dict[str, int | None], int, str]] = []
    with psycopg.connect(cage.pg.dsn(cage.comp.roles.exec, cage.pw.exec, cage.dbname), autocommit=True) as ex:
        for i, preds in enumerate(MATRIX_PREDS):
            seen: set[tuple] = set()
            for k, r in enumerate(rows):
                sig = tuple(r[c] for c in sorted(preds))
                if sig in seen:
                    continue
                seen.add(sig)
                obs.append((f"v{i:02d}", r, 1, replay_witness(ex, tok, f"v{i:02d}", cage.op(), {"id": str(k + 1)}, {"amount_cents": 1})))
        for amt in MATRIX_AMOUNTS:
            obs.append(("amounts", rows[0], amt, replay_witness(ex, tok, "amounts", cage.op(), {"id": "1"}, {"amount_cents": amt})))
        # Threshold and max_single boundaries crossed with a row guard, on both sides of the guard.
        guard_rows = [next(i for i, r in enumerate(rows) if r["s2"] == 5), next(i for i, r in enumerate(rows) if r["s2"] == 6)]
        for amt in MATRIX_AMOUNTS:
            for k in guard_rows:
                obs.append(("v00", rows[k], amt, replay_witness(ex, tok, "v00", cage.op(), {"id": str(k + 1)}, {"amount_cents": amt})))
    return {"cage": cage, "obs": obs, "spec": spec}


def _matrix_disagreements(matrix: dict[str, Any]) -> list[str]:
    """Live PostgreSQL vs the witness module's prediction for EVERY observation (including type minimums)."""
    spec, tinfo = matrix["spec"], matrix["cage"].tinfo
    frags = {v: extract_fragment(spec, v, tinfo) for v in spec.verbs}
    return [f"{verb} row={row} amount={amt}: live {live}, predicted {frags[verb].predict(row, amt)}"
            for verb, row, amt, live in matrix["obs"] if frags[verb].predict(row, amt) != live]


def test_g14_differential_live_postgres_matches_witness_at_every_boundary(matrix: dict[str, Any]) -> None:
    obs = matrix["obs"]
    assert len(obs) > 700
    assert _matrix_disagreements(matrix) == []
    # Stage 4 fix verified live on PG 18.7: negative type-minimum literals compile as `(-N)::type`,
    # so ALL 8 type-minimum verbs (int2, int4, int8) now evaluate cleanly with ZERO 22003 errors!
    assert {i for i in range(len(MATRIX_PREDS)) if "22003" in {o[3] for o in obs if o[0] == f"v{i:02d}"}} == set()
    # And the hand-written reference agrees with live PostgreSQL across ALL 43 verbs (three-way agreement).
    ref_bad = []
    for verb, row, amt, live in obs:
        if verb == "amounts":
            exp = "22023" if not (1 <= amt <= 60) else ("APPROVED" if amt <= 40 else "AWAITING_APPROVAL")
        else:
            preds = MATRIX_PREDS[int(verb[1:])]
            ok = all(ref_admits(op, lit, row[c]) for c, (op, lit) in preds.items())
            exp = "22023" if not (1 <= amt <= 60) else ("P0404" if not ok else ("APPROVED" if amt <= 40 else "AWAITING_APPROVAL"))
        if exp != live:
            ref_bad.append((verb, row, amt, live, exp))
    assert ref_bad == []
    by_status = {s: sum(1 for o in obs if o[3] == s) for s in {o[3] for o in obs}}
    assert set(by_status) == {"APPROVED", "AWAITING_APPROVAL", "P0404", "22023"}
    assert by_status["P0404"] > 150 and by_status["APPROVED"] > 150
    # The empty products never admitted a single row live.
    for idx in (13, 33):
        assert {o[3] for o in obs if o[0] == f"v{idx:02d}"} == {"P0404"}
    EVIDENCE.setdefault("g14", {})["live_differential"] = {
        "observations": len(obs), "by_status": by_status, "disagreements": 0,
        "type_minimum_literal_verbs_all_22003": len(MATRIX_TYPE_MIN)}


def test_g14_live_differential_catches_boundary_and_null_mutants(matrix: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    real = policy_witness.predicate_domain
    assert _matrix_disagreements(matrix) == []
    monkeypatch.setattr(policy_witness, "predicate_domain", lambda p, lo, hi: real(
        PredicateSpec(p.column, "lt", value=p.value), lo, hi) if p.op == "lte" else real(p, lo, hi))
    flipped = _matrix_disagreements(matrix)
    lte_verbs = {f"v{i:02d}" for i, preds in enumerate(MATRIX_PREDS) if any(op == "lte" for op, _ in preds.values())}
    assert flipped and {f.split(" ")[0] for f in flipped} == lte_verbs, flipped[:3]
    assert all("live APPROVED, predicted P0404" in f or "live AWAITING_APPROVAL, predicted P0404" in f for f in flipped)
    monkeypatch.setattr(policy_witness, "predicate_domain", lambda p, lo, hi: IntDomain(
        real(p, lo, hi).intervals, True) if p.op in ("ne", "not_in") else real(p, lo, hi))
    nulls = _matrix_disagreements(matrix)
    ne_verbs = {f"v{i:02d}" for i, preds in enumerate(MATRIX_PREDS)
                if any(op in ("ne", "not_in") for op, _ in preds.values())}
    assert nulls and {f.split(" ")[0] for f in nulls} == ne_verbs and all("None" in f for f in nulls), nulls[:3]
    assert all("live P0404, predicted APPROVED" in f for f in nulls), "PostgreSQL refuses the NULL row the mutant admits"
    monkeypatch.setattr(policy_witness, "predicate_domain", real)
    assert _matrix_disagreements(matrix) == []
    EVIDENCE.setdefault("g14", {})["live_mutants"] = {"flipped_boundary_disagreements": len(flipped),
                                                      "null_rule_disagreements": len(nulls)}


def _witness_cage(pg: EphemeralPostgres, dbname: str, spec: Any) -> Cage:
    return Cage(pg, dbname, spec, setup_sql=TICKETS_DDL)


def test_g14_witnesses_replay_live_on_two_separately_compiled_clusters(pg: EphemeralPostgres) -> None:
    """Each witness is submitted through the real exec login on an OLD cluster and on a NEW cluster, with
    identical starting rows; PostgreSQL returns exactly the pair of outcomes the witness names."""
    old, a, b = _risk_spec(**OLD_CTRL), _risk_spec(**NEW_A), _risk_spec(**NEW_B)
    replays: list[dict[str, Any]] = []
    with create_ephemeral_pg() as pg_a, create_ephemeral_pg() as pg_b:
        cages = {"old": _witness_cage(pg, "wit_old", old), "A": _witness_cage(pg_a, "wit_new", a), "B": _witness_cage(pg_b, "wit_new", b)}
        assert len({c.pg.postmaster_pid for c in cages.values()}) == 3, "three separate PostgreSQL clusters"
        assert len({c.comp.compiled_sha256 for c in cages.values()}) == 3, "three separately compiled cages"
        toks = {k: c.key(None) for k, c in cages.items()}
        next_id = 1
        for label, new_spec in (("A", a), ("B", b)):
            rep = witness_migration(old, new_spec, old_table_info=cages["old"].tinfo, new_table_info=cages[label].tinfo)
            (v,) = rep["verbs"]
            assert v["status"] == "EXACT" and v["column_types"] == {"risk": "integer"}
            for section in ("fresh_admission", "auto_approval"):
                for w in v[section]["witnesses"]:
                    next_id += 1
                    row = w["subject_row_values"]
                    observed = {}
                    for side in ("old", label):
                        cage = cages[side]
                        cage.sql("INSERT INTO public.tickets (id, risk) VALUES (%s, %s)", (next_id, row["risk"]))
                        with psycopg.connect(cage.pg.dsn(cage.comp.roles.exec, cage.pw.exec, cage.dbname), autocommit=True) as ex:
                            assert ex.execute("SELECT session_user").fetchone()[0] == "wit_exec"
                            observed[side] = replay_witness(ex, toks[side], "payout", f"op_replay_{next_id:04d}",
                                                            {"id": str(next_id)}, {"amount_cents": w["amount_cents"]})
                    assert (observed["old"], observed[label]) == (w["old_status"], w["new_status"]), (label, section, w, observed)
                    replays.append({"control": label, "set": section, "payload": {"subject_row_values": row,
                                    "amount_cents": w["amount_cents"]}, "predicted": w["direction"],
                                    "live_old": observed["old"], "live_new": observed[label], "evidence": "LIVE"})
        # Inclusion claims hold live too: what control A calls EQUAL auto-approval is equal at the boundary rows.
        for risk, amt in ((5, 40), (5, 1), (6, 1), (None, 1), (-2147483648, 40), (5, 41)):
            next_id += 1
            got = {}
            for side in ("old", "A"):
                cage = cages[side]
                cage.sql("INSERT INTO public.tickets (id, risk) VALUES (%s, %s)", (next_id, risk))
                with psycopg.connect(cage.pg.dsn(cage.comp.roles.exec, cage.pw.exec, cage.dbname), autocommit=True) as ex:
                    got[side] = replay_witness(ex, toks[side], "payout", f"op_incl_{next_id:04d}", {"id": str(next_id)},
                                               {"amount_cents": amt})
            assert (got["old"] == "APPROVED") == (got["A"] == "APPROVED"), (risk, amt, got)
    assert [(r["control"], r["predicted"]) for r in replays] == [
        ("A", "AWAITING_APPROVAL -> 22023"), ("B", "P0404 -> APPROVED"), ("B", "AWAITING_APPROVAL -> 22023"),
        ("B", "P0404 -> APPROVED")]
    EVIDENCE.setdefault("g14", {})["replays"] = replays


def test_g14_in_flight_row_recheck_control_and_the_loosening_gate_is_untouched(pg: EphemeralPostgres,
                                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    """Sol's control. Old: amount.min 10, max_single 100, risk <= 5. New: max_single 9, risk <= 6.
    The new spec admits NOTHING fresh, so the witness calls fresh admission tightened — and yet the
    migration releases an in-flight amount-50 request whose row moved to risk 6. The existing classifier
    calls it LOOSENING, and the advisory witness never changes that."""
    with create_ephemeral_pg() as own_pg:
        _in_flight_control(own_pg, monkeypatch)


def _in_flight_control(pg: EphemeralPostgres, monkeypatch: pytest.MonkeyPatch) -> None:
    human = {"mode": "human", "max_single": 100}
    old = _risk_spec({"risk": {"lte": 5}}, human, amin=10)
    new = _risk_spec({"risk": {"lte": 6}}, {"mode": "human", "max_single": 9}, amin=10)
    cage = _witness_cage(pg, "inflight", old)
    cage.sql("INSERT INTO public.tickets (id, risk) VALUES (1, 5)")

    # The witness: new fresh admission is empty, so new ⊆ old ("TIGHTENED"); nothing is auto-approved either way.
    v = _witness(old, new, cage.tinfo)
    assert v["fresh_admission"]["new_empty"] is True and v["fresh_admission"]["new_subset_old"] is True
    assert v["fresh_admission"]["relation"] == "TIGHTENED" and v["auto_approval"]["relation"] == "EQUAL"
    # The gate: fieldwise classification says LOOSENING, and planning is refused without --allow-loosening.
    diff = diff_specs(old, new)
    assert diff.max_severity == "LOOSENING"
    assert {c.target for c in diff.loosenings} == {"verbs.payout.require"}
    with pytest.raises(MigrationError, match="loosens guardrails") as refused:
        plan_spec_migration(old, new, from_rev=1, table_info=cage.tinfo)
    assert refused.value.witness["verbs"][0]["fresh_admission"]["relation"] == "TIGHTENED", "shown to the reviewer; refusal stands"
    with pytest.raises(MigrationError, match="non-empty --reason"):
        plan_spec_migration(old, new, from_rev=1, table_info=cage.tinfo, allow_loosening=True)
    # Evidence that lies, or evidence that crashes, changes nothing about authorization.
    import pgcage.migrator as migrator

    monkeypatch.setattr(migrator, "_advisory_witness", lambda *_a, **_k: {"verbs": [{"verb": "payout", "status": "EXACT_EQUAL"}],
                                                                          "advisory": True, "summary": {}})
    with pytest.raises(MigrationError, match="loosens guardrails"):
        plan_spec_migration(old, new, from_rev=1, table_info=cage.tinfo)
    monkeypatch.undo()
    monkeypatch.setattr(policy_witness, "witness_migration", lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(MigrationError, match="loosens guardrails"):
        plan_spec_migration(old, new, from_rev=1, table_info=cage.tinfo)
    crashed = plan_spec_migration(old, new, from_rev=1, table_info=cage.tinfo, allow_loosening=True, reason="sol control")
    assert "RuntimeError: boom" in crashed.witness["error"] and crashed.diff.max_severity == "LOOSENING"
    monkeypatch.undo()
    # A pure tightening is planned without the flag, with or without a witness: the gate is the classifier.
    tighter = _risk_spec({"risk": {"lte": 5}}, {"mode": "human", "max_single": 50}, amin=10)
    assert plan_spec_migration(old, tighter, from_rev=1, table_info=cage.tinfo).diff.max_severity == "TIGHTENING"
    # A witness-EQUAL edit the classifier calls LOOSENING (`<= 5` rewritten as `< 6`) is still gated.
    same_set = _risk_spec({"risk": {"lt": 6}}, human, amin=10)
    assert _witness(old, same_set, cage.tinfo)["status"] == "EXACT_EQUAL"
    with pytest.raises(MigrationError, match="loosens guardrails"):
        plan_spec_migration(old, same_set, from_rev=1, table_info=cage.tinfo)

    # In flight: admit amount 50 at risk 5 under the old spec, then move the row to risk 6.
    agent = cage.key(None, actor="agent_bot")
    sub = _drive(cage, agent, "payout", [50], subject={"id": "1"})[0]
    assert sub["status"] == "AWAITING_APPROVAL"
    cage.sql("UPDATE public.tickets SET risk = 6 WHERE id = 1")
    approver_tok = generate_token()
    cage.approver_issuer.mint_approver_grant(approver_tok, None, "human_ops", ["approve:payout"], 3600)
    before = sqlstate(lambda: cage.approver.decide(approver_tok, sub["action_uid"], "APPROVED", "ok"))
    assert before != "OK", "under the old spec the row recheck refuses the risk-6 row"
    assert cage.sql("SELECT status FROM pgcage.actions WHERE action_uid = %s", (sub["action_uid"],))[0][0] == "AWAITING_APPROVAL"

    # Apply the revision the only way the gate allows: explicitly, with a reason.
    mig = plan_spec_migration(old, new, from_rev=1, table_info=cage.tinfo, allow_loosening=True, reason="sol in-flight control")
    assert mig.diff.max_severity == "LOOSENING" and mig.witness["advisory"] is True
    assert "## Semantic witness (advisory)" in mig.plan_markdown and "never changes migration authorization" in mig.plan_markdown
    with psycopg.connect(cage.super_dsn, autocommit=True) as c:
        c.execute(mig.sql)
    # Fresh admission under the new spec really is empty ...
    fresh = {amt: sqlstate(lambda amt=amt: _drive(cage, agent, "payout", [amt], subject={"id": "1"})) for amt in (10, 50, 100)}
    assert set(fresh.values()) == {"22023"}
    # ... and the in-flight request, admitted before the revision, is now approved by the row recheck.
    after = cage.approver.decide(approver_tok, sub["action_uid"], "APPROVED", "ok")
    assert after["ok"] is True
    assert cage.sql("SELECT status, amount FROM pgcage.actions WHERE action_uid = %s", (sub["action_uid"],))[0] == ("APPROVED", 50)
    EVIDENCE.setdefault("g14", {})["in_flight_control"] = {
        "witness_fresh_admission": v["fresh_admission"]["relation"], "witness_new_empty": True,
        "classifier": diff.max_severity, "gate_without_flag": "MigrationError", "decide_before_migration": before,
        "decide_after_migration": "APPROVED", "fresh_submits_after_migration": fresh}

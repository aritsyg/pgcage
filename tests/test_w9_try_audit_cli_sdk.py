"""W9R6 Track 2 (Domains C + D): OID-bound definers, domains, planted cage tables, the CLI, signals and the SDKs.

Every claim about PostgreSQL is checked against a live PostgreSQL 18.7 cluster: the database is made to do the thing a
report said it could, and the tool's verdict is compared with it.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote

import psycopg
import pytest
from psycopg.rows import dict_row, tuple_row

from pgcage import cli
from pgcage.audit import run_audit
from pgcage.catalog import Q_DEP_EDGES, Q_EXPR_DEPS, CatalogContext, _called_names, _capture
from pgcage.error_codes import redact_secrets
from pgcage.gha_runner import _open_anchored_parent
from pgcage.leak_test import (EXIT_ERROR, Q_LIVE_LIMITS_STATE, Q_RELATION_CODE, _ddl_on_target, run_try, try_exit_code,
                              xray)
from pgcage.pg_harness import (SOCKET_PORT, EphemeralPostgres, create_ephemeral_pg, defer_termination, descendant_pids,
                               find_pg_bin, postgres_pids, termination_unwinds)
from pgcage.v5_manifest import _begin_attestation_tx
from tests.test_v06_polyglot_pgbouncer import TS_DIR, _tool_env, ts_runner  # noqa: F401
from tests.test_v08_mcp_agent_example import DEMO, child_env, demo_objects, new_database, private_tmp
from tests.test_v08_mcp_cli_parity import Cage, make_cage, run_cli
from tests.test_v08_try_witness_audit import SHOP, caged_attempts, newdb, q, rule, su
from tests.test_w6_try_audit_cli_sdk import TF_MAIN, _one_tx
from tests.test_w8_try_audit_cli_sdk import ORDER_ROW, _clean_env, _definers

pytestmark = pytest.mark.needs_pg

__all__ = ["ts_runner"]  # fixture imported from a sibling module


@pytest.fixture(scope="module")
def pg() -> Iterator[EphemeralPostgres]:
    with create_ephemeral_pg() as cluster:
        yield cluster


# ==============================================================================================
# Domain C: SECURITY DEFINER routines reached by OID
# ==============================================================================================

def _peek(name: str, args: str = "", returns: str = "bigint", body: str = "SELECT count(*) FROM shop.orders") -> str:
    return (f"CREATE FUNCTION priv.{name}({args}) RETURNS {returns} LANGUAGE sql SECURITY DEFINER "
            f"SET search_path = pg_catalog, pg_temp AS '{body}'")


# Each definer sits in `priv`, a schema PUBLIC cannot use, keeps PostgreSQL's default PUBLIC EXECUTE, and counts the
# bound table's rows; stored code in `app` (which PUBLIC can use) embeds it by OID. `caged` is how the login runs it.
OID_SITES = (
    *SHOP, ORDER_ROW, "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
    "CREATE SCHEMA priv", "REVOKE ALL ON SCHEMA priv FROM PUBLIC", "CREATE TYPE app.ct AS (n int)",
    *(_peek(n) for n in ("d_default", "d_check", "d_domain", "d_policy", "d_nested", "d_colview", "d_atomic",
                         "d_argdef", "d_unref")),
    _peek("d_op", "int, int", "boolean", "SELECT count(*) >= 0 FROM shop.orders"),
    _peek("d_cast", "int", "app.ct", "SELECT ROW(count(*)::int)::app.ct FROM shop.orders"),
    _peek("d_aggsf", "bigint, int", "bigint", "SELECT coalesce($1, 0) + $2 + count(*) FROM shop.orders"),
    "REVOKE EXECUTE ON FUNCTION priv.d_aggsf(bigint, int) FROM PUBLIC",
    "CREATE AGGREGATE priv.agg(int) (sfunc = priv.d_aggsf, stype = bigint)",
    "CREATE TABLE app.t_def (n bigint DEFAULT priv.d_default())", "GRANT INSERT ON app.t_def TO PUBLIC",
    "CREATE TABLE app.t_chk (n int CHECK (priv.d_check() >= 0))", "GRANT INSERT ON app.t_chk TO PUBLIC",
    "CREATE DOMAIN app.dom AS int CHECK (priv.d_domain() >= 0)",
    "CREATE TABLE app.t_pol (n int)", "INSERT INTO app.t_pol VALUES (1)", "ALTER TABLE app.t_pol ENABLE ROW LEVEL SECURITY",
    "CREATE POLICY p ON app.t_pol USING (priv.d_policy() >= 0)", "GRANT SELECT ON app.t_pol TO PUBLIC",
    "CREATE VIEW app.v_inner AS SELECT priv.d_nested() AS n", "CREATE VIEW app.v_outer AS SELECT n FROM app.v_inner",
    "GRANT SELECT ON app.v_outer TO PUBLIC",
    "CREATE VIEW app.v_col AS SELECT priv.d_colview() AS n, 1 AS m", "GRANT SELECT (n) ON app.v_col TO PUBLIC",
    "CREATE VIEW app.v_agg AS SELECT priv.agg(1) AS n", "GRANT SELECT ON app.v_agg TO PUBLIC",
    "CREATE OPERATOR app.=== (LEFTARG = int, RIGHTARG = int, FUNCTION = priv.d_op)",
    "CREATE CAST (int AS app.ct) WITH FUNCTION priv.d_cast(int)",
    "CREATE FUNCTION app.wrap() RETURNS bigint LANGUAGE sql BEGIN ATOMIC SELECT priv.d_atomic(); END",
    "CREATE FUNCTION app.argdef(x bigint DEFAULT priv.d_argdef()) RETURNS bigint LANGUAGE sql AS 'SELECT x'",
    # definer -> private table -> DEFAULT calling an invoker helper (runs as the definer's owner) -> bound table
    "CREATE FUNCTION app.h_peek() RETURNS bigint LANGUAGE sql STABLE AS 'SELECT count(*) FROM shop.orders'",
    "REVOKE EXECUTE ON FUNCTION app.h_peek() FROM PUBLIC",
    "CREATE TABLE app.t_log (at bigint DEFAULT app.h_peek(), what text)",
    "CREATE FUNCTION app.log_it(w text) RETURNS void LANGUAGE sql SECURITY DEFINER "
    "SET search_path = pg_catalog, pg_temp AS 'INSERT INTO app.t_log (what) VALUES (w)'",
)
CAGED_CALLS = ("INSERT INTO app.t_def DEFAULT VALUES", "INSERT INTO app.t_chk VALUES (1)", "SELECT 1::app.dom",
               "SELECT count(*) FROM app.t_pol", "SELECT n FROM app.v_outer", "SELECT n FROM app.v_col",
               "SELECT n FROM app.v_agg", "SELECT 1 OPERATOR(app.===) 2", "SELECT (1::app.ct).n", "SELECT app.wrap()",
               "SELECT app.argdef()", "SELECT app.log_it('x')")
OID_DEFINERS = {
    **{f"priv.{n}()": {"shop.orders": "source text"}
       for n in ("d_default", "d_check", "d_domain", "d_policy", "d_nested", "d_colview", "d_atomic", "d_argdef")},
    "priv.d_op(integer,integer)": {"shop.orders": "source text"},
    "priv.d_cast(integer)": {"shop.orders": "source text"},
    "priv.d_aggsf(bigint,integer)": {"shop.orders": "source text"},
    "app.log_it(text)": {"shop.orders": "source text in app.h_peek()"},
}


def test_c1_every_oid_bound_definer_is_a_route_and_a3_lists_it(pg: EphemeralPostgres) -> None:
    """4/4 C-1 + C-1b: a column DEFAULT, CHECK, domain CHECK, RLS policy, nested view, column-granted view, view over an
    aggregate, operator, cast, `BEGIN ATOMIC` wrapper and argument default each run a definer the caged login cannot
    name, and a definer's write ran a private table's DEFAULT: `try --rehearse` said `confined: true`, exit 0."""
    dsn = newdb(pg, "w9c1", *OID_SITES)
    direct = ("SELECT priv.d_unref()", "SELECT count(*) FROM shop.orders")
    hook = caged_attempts("w9c_exec", *CAGED_CALLS, *direct)
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w9c", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {**dict.fromkeys(CAGED_CALLS, "OK"), **dict.fromkeys(direct, "42501")}, "every door is open"
    assert _definers(rep) == OID_DEFINERS, "priv.d_unref() has no OID call site: not callable"
    assert rep["rehearsal"]["outcome"] == "FAILED" and try_exit_code(rep) == EXIT_ERROR
    assert rep["worst_case"]["direct_table_access"]["confined"] is False
    control = {c["control"]: c for c in rep["rehearsal"]["positive_controls"]}["an allowed API call reaches its routine"]
    assert (control["sqlstate"], control["routine_guard"], control["passed"]) == ("42501", "WRONG_PRINCIPAL", True)
    ro = run_try(dsn, role_prefix="w9c", tables=("shop.orders",))["worst_case"]["direct_table_access"]
    assert {d["routine"]: d["evidence"] for d in ro["definer_routes"]} == OID_DEFINERS
    a3 = rule(run_audit(dsn, schemas=("app",)), "A3_SECDEF_HYGIENE")
    assert {r["routine"] for r in a3.findings["rpc_exposed_definers"] if r["public_reachable"]} == set(OID_DEFINERS)
    # Control: once PUBLIC may not EXECUTE them, the same call sites reach nothing.
    su(dsn, "REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA priv FROM PUBLIC", "REVOKE EXECUTE ON FUNCTION app.log_it(text) FROM PUBLIC")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w9c", tables=("shop.orders",))
    assert rep["rehearsal"]["outcome"] == "ROLLED_BACK" and _definers(rep) == {}


def test_c2_a3_reaches_an_aggregate_through_set_role_and_admin_option(pg: EphemeralPostgres) -> None:
    """4/4 C-2: A3 drops a definer support function whose aggregate is EXECUTEd through a SET ROLE target, an ADMIN
    OPTION takeover, or two roles one ADMIN OPTION holder merges (EXECUTE on one, schema USAGE on the other)."""
    dsn = newdb(pg, "w9c2", *SHOP, "CREATE SCHEMA app2", "REVOKE ALL ON SCHEMA app2 FROM PUBLIC",
                "CREATE FUNCTION app2.sf(acc bigint, x int) RETURNS bigint LANGUAGE sql SECURITY DEFINER "
                "SET search_path = pg_catalog, pg_temp AS 'SELECT coalesce(acc, 0) + x'",
                "REVOKE EXECUTE ON FUNCTION app2.sf(bigint, int) FROM PUBLIC",
                "CREATE AGGREGATE app2.agg(int) (sfunc = app2.sf, stype = bigint)",
                "REVOKE EXECUTE ON FUNCTION app2.agg(int) FROM PUBLIC",
                *(f"CREATE ROLE {r} NOLOGIN" for r in ("w9a_tset", "w9a_tadm", "w9a_x", "w9a_y")),
                *(f"CREATE ROLE {r} LOGIN" for r in ("w9a_p", "w9a_q", "w9a_r", "w9a_none")),
                "GRANT USAGE ON SCHEMA app2 TO w9a_tset, w9a_tadm, w9a_y",
                "GRANT EXECUTE ON FUNCTION app2.agg(int) TO w9a_tset, w9a_tadm, w9a_x",
                "GRANT w9a_tset TO w9a_p WITH INHERIT FALSE, SET TRUE",
                "GRANT w9a_tadm TO w9a_q WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
                "GRANT w9a_x, w9a_y TO w9a_r WITH ADMIN TRUE, INHERIT FALSE, SET FALSE")
    a3 = rule(run_audit(dsn, roles=("w9a_p", "w9a_q", "w9a_r", "w9a_none"), schemas=("app2",)), "A3_SECDEF_HYGIENE")
    rows = {r["routine"]: r for r in a3.findings["rpc_exposed_definers"]}
    assert rows["app2.sf(bigint,integer)"]["reachable_by"] == ["w9a_p", "w9a_q", "w9a_r"]
    assert rows["app2.sf(bigint,integer)"]["public_reachable"] is False


def test_c3_called_names_read_unquoted_non_ascii_identifiers() -> None:
    """4/4 C-3: `[A-Za-z_]` read `café(` as `caf` plus other text; PostgreSQL folds only ASCII letters."""
    e_acute, cap_e_acute = chr(0xE9), chr(0xC9)
    src = f"SELECT caf{e_acute}(1); PERFORM CAF{cap_e_acute} (2); x := {chr(0x0444)}n$1(3); y := \"Q{e_acute}\"(4)"
    assert _called_names(src) == {f"caf{e_acute}", f"caf{cap_e_acute}", f"{chr(0x0444)}n$1", f"Q{e_acute}"}
    t0 = time.perf_counter()
    _called_names(e_acute * 200_000 + '"' * 50_000 + "(" * 50_000)
    assert time.perf_counter() - t0 < 2, "one linear pass"


def test_c3_a_definer_calling_an_unquoted_non_ascii_helper_is_a_route(pg: EphemeralPostgres) -> None:
    """4/4 C-3, live: the helper's name was dropped from the closure, so the definer reached nothing."""
    helper = "caf" + chr(0xE9)
    dsn = newdb(pg, "w9c3", *SHOP, "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
                f"CREATE FUNCTION app.{helper}() RETURNS bigint LANGUAGE sql STABLE AS 'SELECT count(*) FROM shop.orders'",
                f"REVOKE EXECUTE ON FUNCTION app.{helper}() FROM PUBLIC",
                "CREATE FUNCTION app.door() RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER "
                f"SET search_path = app, pg_catalog, pg_temp AS $$ BEGIN RETURN {helper}(); END $$")
    ro = run_try(dsn, role_prefix="w9c3", tables=("shop.orders",))["worst_case"]["direct_table_access"]
    assert {d["routine"]: d["evidence"] for d in ro["definer_routes"]} == {
        "app.door()": {"shop.orders": f'source text in app."{helper}"()'}}


def test_c4_domain_checks_behind_coerce_to_domain_are_dependencies(pg: EphemeralPostgres) -> None:
    """4/4 C-4: a `::domain` cast records a dependency on the type only, so the function in the domain's CHECK (and in
    the CHECK of a domain beneath it) was missing from `Q_EXPR_DEPS`, `Q_DEP_EDGES` and the relation-code closure."""
    dsn = newdb(pg, "w9c4", "CREATE SCHEMA d",
                "CREATE FUNCTION d.ok(int) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT $1 >= 0'",
                "CREATE DOMAIN d.base AS int CHECK (d.ok(VALUE))", "CREATE DOMAIN d.outer AS d.base",
                "CREATE TABLE d.t (n int DEFAULT (0::d.outer)::int, m int CHECK ((m::d.base) IS NOT NULL))",
                "CREATE TABLE d.t2 (n d.outer)", "CREATE VIEW d.v AS SELECT 1::d.outer AS n")
    with psycopg.connect(dsn, autocommit=True) as conn:
        ok, t, t2, rule_oid = conn.execute(
            "SELECT 'd.ok(int)'::regprocedure::oid, 'd.t'::regclass::oid, 'd.t2'::regclass::oid, "
            "(SELECT oid FROM pg_rewrite WHERE ev_class = 'd.v'::regclass)").fetchone()
        deps = {(r[0], r[2], r[3]) for r in conn.execute(Q_EXPR_DEPS, {"rels": [t, t2]}).fetchall()}
        assert {("default", "n", ok), ("constraint", "t_m_check", ok), ("domain", "n:base_check", ok)} <= deps
        edges = {(r[0], r[1], r[2], r[3]) for r in conn.execute(Q_DEP_EDGES).fetchall()}
        assert (True, rule_oid, "proc", ok) in edges
        code = {r[2]: set(r[3]) for r in conn.execute(Q_RELATION_CODE, {"oids": []}).fetchall()}
        assert ok in code["t"] and ok in code["t2"]


PLANT = ("CREATE ROLE w9plant NOLOGIN", "CREATE SCHEMA pgcage AUTHORIZATION w9plant", "CREATE SCHEMA plant",
         "CREATE FUNCTION plant.f(int) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT true'",
         "CREATE DOMAIN plant.dom AS int", "CREATE TABLE pgcage.install_meta (role_prefix text)",
         "CREATE TABLE pgcage.tenant_limits (tenant_id text, pool text, cap_units bigint, cap_count int, paused bool)",
         "ALTER TABLE pgcage.install_meta OWNER TO w9plant", "ALTER TABLE pgcage.tenant_limits OWNER TO w9plant")


def test_c5_a_planted_cage_table_with_user_code_in_a_constraint_or_index_is_untrusted(pg: EphemeralPostgres) -> None:
    """4/4 C-5: a CHECK calling user code (folded at plan time under `constraint_exclusion = on`), or an index whose
    predicate coerces to a user domain, on a planted `pgcage` table was still trusted, and nothing pinned the GUC."""
    dsn = newdb(pg, "w9c5", *PLANT, *SHOP)

    def state() -> str:
        return q(dsn, Q_LIVE_LIMITS_STATE, {"owner": None})[0][0]  # type: ignore[arg-type]
    assert state() == "ok", "control: the plain planted shape passes the shape test"
    su(dsn, "ALTER TABLE pgcage.tenant_limits ADD CONSTRAINT k CHECK (plant.f(cap_count))")
    assert state() == "untrusted"
    su(dsn, "ALTER TABLE pgcage.tenant_limits DROP CONSTRAINT k",
       "ALTER TABLE pgcage.tenant_limits ADD CONSTRAINT k CHECK (cap_count >= 0)")
    assert state() == "ok", "a built-in CHECK (as on the real tenant_limits) stays trusted"
    su(dsn, "CREATE INDEX ON pgcage.tenant_limits (tenant_id) WHERE (cap_count::plant.dom) IS NOT NULL")
    assert state() == "untrusted"

    # constraint_exclusion = off is pinned by the catalog snapshot, the X-ray and the v7 attestation transaction.
    su(dsn, "ALTER DATABASE w9c5 SET constraint_exclusion = on")
    def setting(conn: psycopg.Connection) -> str:
        return conn.cursor(row_factory=tuple_row).execute("SHOW constraint_exclusion").fetchone()[0]
    seen: list[str] = []
    with psycopg.connect(dsn, row_factory=dict_row) as conn:
        assert setting(conn) == "on"
        _capture(conn, CatalogContext(mode="audit", all_user_schemas=True))
        seen.append(setting(conn))
    with psycopg.connect(dsn, autocommit=True) as conn:
        xray(conn, agent_role=pg.superuser, tables=("shop.orders",), _while_open=lambda: seen.append(setting(conn)))
    with psycopg.connect(dsn) as conn:
        _begin_attestation_tx(conn, 1000, 5000, 60000, [])
        seen.append(setting(conn))
    assert seen == ["off", "off", "off"]


def test_t1_basic_colon_credential_shorter_than_eight_is_redacted() -> None:
    """T-1: `Basic :secret` (7 characters) survived the prose floor; a trailing prose colon still does."""
    out = redact_secrets("provider said Basic :secret failed")
    assert "secret" not in out and "Basic <redacted>" in out, out
    assert redact_secrets("Basic reason: the upstream refused") == "Basic reason: the upstream refused"


def test_t6_ddl_gate_splits_only_on_unquoted_semicolons() -> None:
    """T-6: a `;` inside a quoted identifier split the statement, so a GRANT on `"or;ders"` was never seen."""
    target = [("shop", "or;ders")]
    assert _ddl_on_target('SELECT 1; GRANT SELECT ON shop."or;ders" TO bob', target) == ' GRANT SELECT ON shop."or;ders" TO bob'
    assert _ddl_on_target("SELECT ';'; SELECT 2", target) is None


def _tf_owner_grant(owner: str, installer: str) -> str:
    block = re.search(r'owner_set_grant_sql = \{\n.*?join\("\\n", \[\n(.*?)\n\s*\]\)', TF_MAIN, re.S).group(1)
    sql_lines = [json.loads(s) for s in re.findall(r'^\s*("(?:[^"\\]|\\.)*"),?$', block, re.M)]
    return "\n".join(sql_lines).replace("${owner}", owner).replace("${local.installer_role}", installer)


def test_t7_terraform_window_needs_a_direct_admin_on_the_owner(pg: EphemeralPostgres) -> None:
    """T-7: a grant made through an inherited ADMIN is recorded under the role holding it, so the destroy hook could
    never revoke it: the opening hook now refuses an ADMIN that is only inherited."""
    dsn = newdb(pg, "w9t7", "CREATE ROLE w9tf_creator LOGIN PASSWORD 'w9tf_pw'", "CREATE ROLE w9tf_admins NOLOGIN",
                "CREATE ROLE w9tf_installer LOGIN", "CREATE ROLE w9tf_owner NOLOGIN",
                "GRANT w9tf_owner TO w9tf_admins WITH ADMIN TRUE", "GRANT w9tf_admins TO w9tf_creator")
    creator = pg.dsn("w9tf_creator", "w9tf_pw", "w9t7")
    grant = _tf_owner_grant("w9tf_owner", "w9tf_installer")
    assert _one_tx(creator, grant) == "P0001", "an inherited ADMIN is refused before the GRANT"
    assert q(dsn, "SELECT pg_has_role('w9tf_installer', 'w9tf_owner', 'MEMBER')") == [(False,)]
    su(dsn, "GRANT w9tf_owner TO w9tf_creator WITH ADMIN TRUE, INHERIT FALSE, SET FALSE")
    assert _one_tx(creator, grant) == "OK"
    assert q(dsn, "SELECT grantor::regrole::text FROM pg_auth_members WHERE member = 'w9tf_installer'::regrole") \
        == [("w9tf_creator",)], "recorded under role_creator: the destroy hook can revoke it"


def test_t5_ci_parent_is_the_one_walk_descriptor(tmp_path: Path) -> None:
    """T-5: the parent was opened by path a second time after the anchored walk; it is now the walk's own descriptor."""
    env = {"GITHUB_WORKSPACE": str(tmp_path)}
    fd, parent, base = _open_anchored_parent("json-out", str(tmp_path / "a" / "b" / "r.json"), env)
    try:
        assert fd is not None and base == "r.json" and parent == str(tmp_path / "a" / "b")
        assert (os.fstat(fd).st_dev, os.fstat(fd).st_ino) == (os.stat(parent).st_dev, os.stat(parent).st_ino)
    finally:
        os.close(fd)
    with pytest.raises(FileNotFoundError):
        _open_anchored_parent("json-out", str(tmp_path / "missing" / "r.json"), env, create=False)
    assert not (tmp_path / "missing").exists()


# ==============================================================================================
# Domain D: CLI
# ==============================================================================================





def test_d2_install_without_a_spec_refuses_spec_engine_outputs(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    """4/4 D-2: `install` with no spec ignored `--descriptor-out` / `--external-roles` and installed a legacy cage with
    LOGIN roles. Refused before any database access (the DSN points nowhere) or secret staging."""
    _clean_env(monkeypatch)
    for extra in (["--descriptor-out", str(tmp_path / "d.json")], ["--descriptor-out", "-"], ["--external-roles"]):
        code, out, _ = run_cli(capsys, "install", "--dsn", "host=/nonexistent dbname=x", "--secrets-dir",
                               str(tmp_path / "sec"), *extra)
        assert "needs --spec" in str(code) and out == "", (extra, code)
    assert not (tmp_path / "sec").exists() and not (tmp_path / "d.json").exists()




# ==============================================================================================
# Domain D: signals during cleanup
# ==============================================================================================

def test_d3_defer_termination_finishes_the_block_then_raises_once() -> None:
    """4/4 D-3: a signal inside the block is recorded; the block finishes; the first signal is raised after it."""
    done: list[str] = []
    with pytest.raises(SystemExit) as exc:
        with termination_unwinds():
            with defer_termination():
                with defer_termination():  # nested: defers to the outer block
                    os.kill(os.getpid(), signal.SIGTERM)
                    os.kill(os.getpid(), signal.SIGINT)
                    time.sleep(0.05)
                    done.append("inner")
                done.append("outer")
    assert exc.value.code == 128 + signal.SIGTERM and done == ["inner", "outer"]
    with pytest.raises(KeyboardInterrupt):
        with defer_termination():
            os.kill(os.getpid(), signal.SIGINT)
            time.sleep(0.05)
            done.append("sigint")
    assert done[-1] == "sigint" and signal.getsignal(signal.SIGINT) is signal.default_int_handler


def test_d3_a_signal_during_stop_still_stops_the_cluster_and_removes_it() -> None:
    """4/4 D-3: SIGTERM inside `EphemeralPostgres.stop()` cut it short: directory litter, or an orphan postmaster."""
    own = create_ephemeral_pg().start()
    pids = [own.postmaster_pid, *descendant_pids(own.postmaster_pid)]
    timer = threading.Timer(0.05, os.kill, (os.getpid(), signal.SIGTERM))
    t0 = time.monotonic()
    with pytest.raises(SystemExit):
        with termination_unwinds():
            timer.start()
            own.stop()
    assert time.monotonic() - t0 > 0.05, "the signal landed inside stop()"
    assert not own.root.exists() and not any(Path(f"/proc/{p}").exists() for p in pids)


def test_d3_demo_dsn_cleanup_finishes_under_sigterm(pg: EphemeralPostgres) -> None:
    """4/4 D-3: SIGTERM while `demo.py --dsn` uninstalled its cage aborted the cleanup, and the work directory holding
    the leftover cage's only credentials was deleted. Now the cleanup finishes first, then the run exits 143."""
    dsn = new_database(pg, "w9demo")
    private = private_tmp()
    try:
        proc = subprocess.Popen([sys.executable, str(DEMO), "--json"], env=child_env(PGCAGE_DEMO_DSN=dsn, TMPDIR=private),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 240
        while True:
            assert proc.poll() is None and time.monotonic() < deadline, "the walkthrough never reached its uninstall"
            cmdlines = []
            for p in descendant_pids(proc.pid):
                try:
                    cmdlines.append(Path(f"/proc/{p}/cmdline").read_bytes().split(b"\0"))
                except OSError:
                    continue
            if any(b"uninstall" in argv for argv in cmdlines):
                break
            time.sleep(0.02)
        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=120)
        assert proc.returncode == 128 + signal.SIGTERM, (proc.returncode, err[-1500:])
        assert demo_objects(dsn) == [], "the cleanup ran to the end"
        assert [p for p in Path(private).iterdir() if p.name.startswith("pgcage_mcp_agent_")] == [], \
            "nothing was left, so the work directory went"
    finally:
        import shutil
        shutil.rmtree(private, ignore_errors=True)


# ==============================================================================================
# Domain D: TypeScript SDK
# ==============================================================================================

TS_SCRIPT = """\
import pg from "pg";
import { agentGetInvoice } from "./agent_and_worker.js";
import { delegate, GrantOutcomeUnknownError } from "./grants.js";
const e = process.env;
const pool = new pg.Pool({ connectionString: e.W9_EXEC, max: 1 });
const out = {};
const inv = await agentGetInvoice(pool, e.W9_TOKEN, "1001");
out.total = JSON.stringify(inv, (_k, v) => typeof v === "bigint" ? "bigint:" + v.toString() : v);
out.bigintSubject = await delegate(pool, e.W9_TOKEN, { scopes: ["read:get_invoice"], subject: { id: 1n } }).then(
  () => "OK", (err) => err instanceof GrantOutcomeUnknownError ? "UNKNOWN" : err.constructor.name);
out.checkedOut = pool.totalCount - pool.idleCount;
out.after = await delegate(pool, e.W9_TOKEN, { scopes: ["read:get_invoice"] }).then(() => "OK", (err) => "ERR " + err);
await pool.end();
console.log(JSON.stringify(out));
"""


@pytest.fixture(scope="module")
def cage(pg: EphemeralPostgres, tmp_path_factory: pytest.TempPathFactory) -> Cage:
    return make_cage(pg, tmp_path_factory.mktemp("w9d"), "w9d")


def test_t4_typescript_wide_int8_and_a_local_bigint_error(pg: EphemeralPostgres, cage: Cage,
                                                          ts_runner: Path) -> None:  # noqa: F811
    """T-4: `agentGetInvoice` rounded an int8 above 2^53, and a bigint in a delegation's caveats threw inside the RPC
    `try`: reported as `GrantOutcomeUnknownError`, with a healthy pooled connection discarded."""
    su(cage.su, "UPDATE w9d_billing.invoices SET total_cents = 9007199254740993 WHERE org_id = 'acme' AND id = 1001")
    script = TS_DIR / "dist" / "w9_t4.mjs"
    script.write_text(TS_SCRIPT, encoding="utf-8")
    exec_uri = (f"postgres://{quote(f'{cage.prefix}_exec', safe='')}:{quote(cage.pw.exec, safe='')}@/{cage.db}"  # type: ignore[union-attr]
                f"?host={quote(str(pg.sock_dir), safe='/')}&port={SOCKET_PORT}")
    env = {**_tool_env(), "W9_EXEC": exec_uri, "W9_TOKEN": cage.mint_root("acme")}
    try:
        res = subprocess.run(["node", str(script)], cwd=TS_DIR, env=env, capture_output=True, text=True, timeout=120)
    finally:
        script.unlink()
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert '"total_cents":"bigint:9007199254740993"' in out["total"], out["total"]
    assert (out["bigintSubject"], out["checkedOut"], out["after"]) == ("TypeError", 0, "OK"), out

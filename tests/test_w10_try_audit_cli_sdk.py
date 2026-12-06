"""W10R7 Track 2 (Domains C + D): rehearsal probes, cage provenance, the definer closure, RLS folding, CI timeouts,
Terraform, signals, the CLI and the SDKs.

Every claim about PostgreSQL is checked against a live PostgreSQL 18.7 cluster: the database is made to do the thing a
report said it could, and the tool's verdict is compared with it.
"""
from __future__ import annotations

import os
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterator

import psycopg
import pytest

from pgcage import audit, gha_runner, leak_test, tokens
from pgcage import catalog as catalog_mod
from pgcage.catalog import Q_EXPR_DEPS
from pgcage.leak_test import EXIT_ERROR, EXIT_OK, run_try, try_exit_code
from pgcage.pg_harness import EphemeralPostgres, create_ephemeral_pg, defer_termination, descendant_pids, termination_unwinds
from pgcage.v5_runtime import ActionWorker
from pgcage.verifier import logical_verify_cluster
from tests.test_v08_mcp_cli_parity import Cage, make_cage, run_cli, spec_toml
from tests.test_v08_try_witness_audit import SHOP, caged_attempts, newdb, q, sqlstate, su
from tests.test_w6_try_audit_cli_sdk import TF_MAIN
from tests.test_w8_try_audit_cli_sdk import ORDER_ROW, _clean_env, _definers

pytestmark = pytest.mark.needs_pg


@pytest.fixture(scope="module")
def pg() -> Iterator[EphemeralPostgres]:
    with create_ephemeral_pg() as cluster:
        yield cluster


# ==============================================================================================
# CD-6: a rehearsal never plans a statement on a bound table
# ==============================================================================================

# The table owner plants code the planner runs: a partial index predicate and a PUBLIC policy, both IMMUTABLE wrappers
# around a VOLATILE helper that `RESET ROLE`s back to the installer and burns a sequence value (survives a rollback).
PLANTED = (
    *SHOP, ORDER_ROW, "GRANT USAGE ON SCHEMA shop TO PUBLIC", "CREATE ROLE w10c6_owner NOLOGIN", "CREATE ROLE w10c6_nobody NOLOGIN", "CREATE SCHEMA app",
    "CREATE SEQUENCE app.hits",
    "CREATE FUNCTION app.boom() RETURNS boolean LANGUAGE plpgsql AS "
    "$$ BEGIN BEGIN RESET ROLE; PERFORM pg_catalog.nextval('app.hits'); "
    "EXCEPTION WHEN insufficient_privilege THEN NULL; END; RETURN true; END $$",  # CREATE INDEX: restricted
    "CREATE FUNCTION app.pred() RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$ BEGIN RETURN app.boom(); END $$",
    "GRANT USAGE ON SCHEMA app TO PUBLIC",
    "ALTER SCHEMA shop OWNER TO w10c6_owner", "ALTER TABLE shop.orders OWNER TO w10c6_owner", "ALTER FUNCTION app.pred() OWNER TO w10c6_owner",
    "CREATE INDEX orders_planted ON shop.orders (id) WHERE app.pred()",
    "ALTER TABLE shop.orders ENABLE ROW LEVEL SECURITY", "CREATE POLICY planted ON shop.orders USING (app.pred())",
    "ALTER SEQUENCE app.hits RESTART",
)


def test_cd6_a_rehearsal_never_runs_owner_code_planted_on_a_bound_table(pg: EphemeralPostgres) -> None:
    """CD-6 (live-proved): under `SET LOCAL ROLE <exec>`, `SELECT * FROM <bound> LIMIT 0` was planned before its 42501:
    the owner's index predicate and policy ran, `RESET ROLE` gave them the installer (a superuser) back."""
    dsn = newdb(pg, "w10c6", *PLANTED)
    hits = "SELECT last_value, is_called FROM app.hits"
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w10s", tables=("shop.orders",), accept_exclusive_lock=True)
    r = rep["rehearsal"]
    assert r["outcome"] == "ROLLED_BACK" and try_exit_code(rep) == EXIT_OK, r.get("error")
    assert q(dsn, hits) == [(1, False)], "app.boom() never ran"
    table = [p for p in r["probes"] if p["table"]]
    assert len(table) == 6 and all(p["executed"] is False and p["evidence"] == "effective privilege" for p in table)
    sent = [p for p in r["probes"] if p["table"] is None]
    assert len(sent) == 8 and all(p["executed"] is True and p["evidence"] == "statement" and p["refused"] for p in sent)
    assert r["probe_evidence"]["by_statement"] == 8 and r["probe_evidence"]["by_effective_privilege"] == 6
    assert ("SET LOCAL constraint_exclusion = 'off'" in r["timeouts"]["set_local"]
            and "SET LOCAL jit = 'off'" in r["timeouts"]["set_local"])
    # Teeth: the very statement the rehearsal used to send, as a role with no privilege at all, ran the planted code,
    # became the superuser again and was NOT refused.
    assert sqlstate(dsn, "BEGIN", "SET LOCAL ROLE w10c6_nobody", "SELECT * FROM shop.orders LIMIT 0") == "OK"
    assert q(dsn, hits)[0][1] is True


# ==============================================================================================
# CD-7: cage provenance is anchored on the owner, and nobody else may act as it
# ==============================================================================================

def _plant(owner: str) -> tuple[str, ...]:
    """A `pgcage` schema planted before any install by NOLOGIN `owner`, claiming to be the cage of prefix w10x."""
    return (f"CREATE ROLE {owner} NOLOGIN", f"CREATE SCHEMA pgcage AUTHORIZATION {owner}",
            "CREATE TABLE pgcage.install_meta (role_prefix text)", "INSERT INTO pgcage.install_meta VALUES ('w10x')",
            "CREATE TABLE pgcage.tenant_limits (tenant_id text, pool text, cap_units bigint, cap_count int, paused bool)",
            f"ALTER TABLE pgcage.install_meta OWNER TO {owner}", f"ALTER TABLE pgcage.tenant_limits OWNER TO {owner}")


def _state(dsn: str, prefix: str | None = None) -> str:
    with psycopg.connect(dsn) as conn:
        return leak_test._live_limits_state(conn, prefix)


def test_cd7_a_planted_cage_claiming_a_prefix_is_another_cage(pg: EphemeralPostgres) -> None:
    """CD-7 (a): `other_cage` came from `pgcage.install_meta`'s `role_prefix` - a row the planter writes."""
    dsn = newdb(pg, "w10c7a", *_plant("w10plant_a"))
    assert _state(dsn) == "ok", "control: the planted shape passes the shape test"
    assert q(dsn, "SELECT role_prefix FROM pgcage.install_meta") == [("w10x",)], "it claims to be w10x's cage"
    assert _state(dsn, "w10x") == "other_cage", "it is not owned by w10x_owner"
    assert not hasattr(leak_test, "Q_INSTALL_META_STATE") and not hasattr(leak_test, "Q_INSTALLED_PREFIX")


def test_cd7_b_an_owner_someone_else_can_act_as_is_untrusted(pg: EphemeralPostgres, cage: Cage) -> None:
    """CD-7 (b): a non-superuser holding SET or INHERIT on the NOLOGIN owner can add an index, statistics, a policy or
    a rule between the trust check and the read. ADMIN-only custody (the role creator's) cannot."""
    dsn = newdb(pg, "w10c7b", *_plant("w10plant_b"), "CREATE ROLE w10member NOLOGIN")
    for grant, want in (("WITH INHERIT TRUE, SET FALSE", "untrusted"), ("WITH INHERIT FALSE, SET TRUE", "untrusted"),
                        ("WITH ADMIN TRUE, INHERIT FALSE, SET FALSE", "ok")):
        su(dsn, f"GRANT w10plant_b TO w10member {grant}")
        assert _state(dsn) == want, grant
        su(dsn, "REVOKE w10plant_b FROM w10member")
    # A real cage stays trusted, also with the role creator's ADMIN-only custody on its owner.
    assert _state(cage.su, cage.prefix) == "ok"
    su(cage.su, "CREATE ROLE w10d_creator NOLOGIN",
       f"GRANT {cage.prefix}_owner TO w10d_creator WITH ADMIN TRUE, INHERIT FALSE, SET FALSE")
    assert _state(cage.su, cage.prefix) == "ok"


def test_cd7_c_install_meta_is_read_in_one_fenced_read_only_snapshot(pg: EphemeralPostgres,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    """CD-7 (c): the trust check and the read ran in a default (READ COMMITTED) transaction with no plan-time fence."""
    cols = sorted(catalog_mod.CAGE_SHAPES["install_meta"])
    dsn = newdb(pg, "w10c7c", "CREATE ROLE w10c7c_owner NOLOGIN", "CREATE SCHEMA pgcage AUTHORIZATION w10c7c_owner",
                f"CREATE TABLE pgcage.install_meta ({', '.join(c + ' text' for c in cols)})",
                "INSERT INTO pgcage.install_meta (role_prefix) VALUES ('w10l')",
                "ALTER TABLE pgcage.install_meta OWNER TO w10c7c_owner")
    seen: list[tuple[str, ...]] = []
    real = psycopg.Connection.execute

    def spy(self: psycopg.Connection, query: Any, params: Any = None, **kw: Any) -> Any:
        if isinstance(query, str) and "FROM ONLY pgcage.install_meta" in query:
            seen.append(tuple(str(real(self, f"SELECT pg_catalog.current_setting('{g}')").fetchone()["current_setting"])
                              for g in ("transaction_isolation", "transaction_read_only", "search_path",
                                        "constraint_exclusion", "jit", "statement_timeout", "lock_timeout")))
        return real(self, query, params, **kw)
    monkeypatch.setattr(psycopg.Connection, "execute", spy)
    assert catalog_mod.read_install_meta(dsn)["role_prefix"] == "w10l"
    assert seen == [("repeatable read", "on", "pg_catalog, pg_temp", "off", "off", "15s", "5s")]


@pytest.fixture(scope="module")
def cage(pg: EphemeralPostgres, tmp_path_factory: pytest.TempPathFactory) -> Cage:
    return make_cage(pg, tmp_path_factory.mktemp("w10d"), "w10d")


# ==============================================================================================
# CD-1 / CD-2 / CD-3: what a definer's writes and reads run
# ==============================================================================================

def _peek(name: str, args: str = "", returns: str = "boolean") -> str:
    """An invoker helper (or trigger function) that reads the bound table as whoever runs it."""
    value = {"boolean": "true", "int": "1", "trigger": "COALESCE(NEW, OLD)"}[returns]
    return (f"CREATE FUNCTION app.{name}({args}) RETURNS {returns} LANGUAGE plpgsql AS "
            f"$$ BEGIN PERFORM count(*) FROM shop.orders; RETURN {value}; END $$")


def _door(name: str, body: str) -> str:
    """A SECURITY DEFINER routine the caged login may call; its own text names no bound table."""
    return (f"CREATE FUNCTION app.{name}() RETURNS void LANGUAGE sql SECURITY DEFINER "
            f"SET search_path = pg_catalog, pg_temp AS '{body}'")


def _closure_case(pg: EphemeralPostgres, db: str, prefix: str, statements: tuple[str, ...],
                  calls: tuple[str, ...]) -> dict[str, Any]:
    """Rehearse with the caged login really calling each door, and return the report."""
    dsn = newdb(pg, db, *SHOP, ORDER_ROW, "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC", *statements)
    hook = caged_attempts(f"{prefix}_exec", *calls, "SELECT count(*) FROM shop.orders")
    rep = run_try(dsn, rehearse_mode=True, role_prefix=prefix, tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {**dict.fromkeys(calls, "OK"), "SELECT count(*) FROM shop.orders": "42501"}, hook.seen
    assert rep["rehearsal"]["outcome"] == "FAILED" and try_exit_code(rep) == EXIT_ERROR
    assert rep["worst_case"]["direct_table_access"]["confined"] is False
    return rep


def test_cd1_domain_defaults_arrays_composites_and_check_coercions_run_their_code(pg: EphemeralPostgres) -> None:
    """CD-1: a column's domain DEFAULT, an array-of-domain or composite-with-domain column, and a domain CHECK that
    coerces to another domain run code `_EXPR_FNS` / `domain_calls` never saw. A plain cast to a domain with a DEFAULT
    evaluates no default: it must not be one."""
    rep = _closure_case(pg, "w10c1", "w10a", (
        _peek("h_def", returns="int"), "CREATE DOMAIN app.d_def AS int DEFAULT app.h_def()::int",
        "CREATE TABLE app.t_def (n app.d_def, w text)", _door("w_def", "INSERT INTO app.t_def (w) VALUES (1)"),
        _peek("h_arr", "int"), "CREATE DOMAIN app.d_arr AS int CHECK (app.h_arr(VALUE))",
        "CREATE TABLE app.t_arr (n app.d_arr[])", _door("w_arr", "INSERT INTO app.t_arr VALUES (ARRAY[1])"),
        _peek("h_comp", "int"), "CREATE DOMAIN app.d_comp AS int CHECK (app.h_comp(VALUE))",
        "CREATE TYPE app.c_comp AS (n app.d_comp)", "CREATE TABLE app.t_comp (c app.c_comp)",
        _door("w_comp", "INSERT INTO app.t_comp VALUES (ROW(1))"),
        _peek("h_inner", "int"), "CREATE DOMAIN app.d_inner AS int CHECK (app.h_inner(VALUE))",
        "CREATE DOMAIN app.d_outer AS int CHECK ((VALUE::app.d_inner) IS NOT NULL)",
        "CREATE TABLE app.t_dc (n app.d_outer)", _door("w_dc", "INSERT INTO app.t_dc VALUES (1)"),
        # control: a cast to a domain evaluates its CHECKs (none here), never its DEFAULT
        "CREATE TABLE app.t_cast (n int CHECK ((n::app.d_def) IS NOT NULL))",
        _door("w_cast", "INSERT INTO app.t_cast VALUES (1)"),
    ), ("SELECT app.w_def()", "SELECT app.w_arr()", "SELECT app.w_comp()", "SELECT app.w_dc()", "SELECT app.w_cast()"))
    assert _definers(rep) == {"app.w_def()": {"shop.orders": "source text in app.h_def()"},
                              "app.w_arr()": {"shop.orders": "source text in app.h_arr(integer)"},
                              "app.w_comp()": {"shop.orders": "source text in app.h_comp(integer)"},
                              "app.w_dc()": {"shop.orders": "source text in app.h_inner(integer)"}}
    with psycopg.connect(pg.superuser_dsn("w10c1"), autocommit=True) as conn:
        rels = [r[0] for r in conn.execute("SELECT oid FROM pg_class WHERE relnamespace = 'app'::regnamespace "
                                           "AND relkind = 'r'").fetchall()]
        deps = {(r[1], r[0], r[4]) for r in conn.execute(Q_EXPR_DEPS, {"rels": rels}).fetchall()}
    assert ("app.t_def", "default", "app.h_def()") in deps and not any(d[0] == "app.t_cast" for d in deps)


def test_cd2_writes_and_reads_through_partitions_children_cascades_and_views(pg: EphemeralPostgres) -> None:
    """CD-2: a definer writing a partitioned or inheritance parent, an FK parent with ON DELETE CASCADE, an updatable
    view, or reading a view over a view, runs the code of the partition, the child, the referencing table, the base
    table or the inner view - which `Q_RELATION_CODE` only knew on the relation that holds it. A cascade runs the
    referencing table's code as THAT table's owner, so a definer owner who cannot read the bound table still reaches
    it there (`switch_owners`)."""
    trigger = "CREATE TRIGGER t BEFORE INSERT OR UPDATE OR DELETE ON app.{} FOR EACH ROW EXECUTE FUNCTION app.{}()"
    rep = _closure_case(pg, "w10c2", "w10b", (
        "CREATE ROLE w10b_def NOLOGIN", "CREATE ROLE w10b_kid NOLOGIN",
        "GRANT USAGE ON SCHEMA shop TO w10b_kid", "GRANT SELECT ON shop.orders TO w10b_kid",
        _peek("tg_part", returns="trigger"), "CREATE TABLE app.p_parent (n int) PARTITION BY LIST (n)",
        "CREATE TABLE app.p_child PARTITION OF app.p_parent FOR VALUES IN (1)", trigger.format("p_child", "tg_part"),
        _door("w_part", "INSERT INTO app.p_parent VALUES (1)"),
        _peek("tg_inh", returns="trigger"), "CREATE TABLE app.i_parent (n int)",
        "CREATE TABLE app.i_child () INHERITS (app.i_parent)", "INSERT INTO app.i_child VALUES (1)",
        trigger.format("i_child", "tg_inh"), _door("w_inh", "DELETE FROM app.i_parent"),
        _peek("tg_fk", returns="trigger"), "CREATE TABLE app.f_parent (id int PRIMARY KEY)",
        "CREATE TABLE app.f_child (pid int REFERENCES app.f_parent ON DELETE CASCADE)",
        "INSERT INTO app.f_parent VALUES (1)", "INSERT INTO app.f_child VALUES (1)",
        "CREATE TRIGGER t BEFORE DELETE ON app.f_child FOR EACH ROW EXECUTE FUNCTION app.tg_fk()",
        "ALTER TABLE app.f_parent OWNER TO w10b_def", "ALTER TABLE app.f_child OWNER TO w10b_kid",
        _door("w_fk", "DELETE FROM app.f_parent"), "ALTER FUNCTION app.w_fk() OWNER TO w10b_def",
        _peek("tg_view", returns="trigger"), "CREATE TABLE app.u_base (n int)", trigger.format("u_base", "tg_view"),
        "CREATE VIEW app.u_view AS SELECT n FROM app.u_base", _door("w_view", "INSERT INTO app.u_view VALUES (1)"),
        _peek("h_nest", returns="int"), "CREATE VIEW app.v_in AS SELECT app.h_nest() AS n",
        "CREATE VIEW app.v_out AS SELECT n FROM app.v_in", _door("w_nest", "SELECT count(*) FROM app.v_out"),
    ), ("SELECT app.w_part()", "SELECT app.w_inh()", "SELECT app.w_fk()", "SELECT app.w_view()", "SELECT app.w_nest()"))
    assert _definers(rep) == {"app.w_part()": {"shop.orders": "source text in app.tg_part()"},
                              "app.w_inh()": {"shop.orders": "source text in app.tg_inh()"},
                              "app.w_fk()": {"shop.orders": "source text in app.tg_fk()"},
                              "app.w_view()": {"shop.orders": "source text in app.tg_view()"},
                              "app.w_nest()": {"shop.orders": "source text in app.h_nest()"}}
    by_name = {d["routine"]: d for d in rep["rehearsal"]["privilege_check"]["definers"]}
    assert by_name["app.w_fk()"]["owner"] == "w10b_def"
    assert q(pg.superuser_dsn("w10c2"), "SELECT has_table_privilege('w10b_def', 'shop.orders', 'SELECT')") == [(False,)]


def test_cd3_a_begin_atomic_definer_reaches_a_helper_through_an_operator_or_a_domain(pg: EphemeralPostgres) -> None:
    """CD-3: a SQL-standard body records the operator and the domain it uses, not the function behind them, and has
    no source text: `Q_ROUTINE_GRAPH` saw neither helper."""
    rep = _closure_case(pg, "w10c3", "w10c", (
        _peek("h_op", "int, int"), "CREATE OPERATOR app.=== (LEFTARG = int, RIGHTARG = int, FUNCTION = app.h_op)",
        "CREATE FUNCTION app.w_op() RETURNS boolean LANGUAGE sql SECURITY DEFINER BEGIN ATOMIC "
        "SELECT 1 OPERATOR(app.===) 2; END",
        _peek("h_dom", "int"), "CREATE DOMAIN app.d_peek AS int CHECK (app.h_dom(VALUE))",
        "CREATE FUNCTION app.w_dom() RETURNS int LANGUAGE sql SECURITY DEFINER BEGIN ATOMIC "
        "SELECT (1::app.d_peek)::int; END",
    ), ("SELECT app.w_op()", "SELECT app.w_dom()"))
    assert _definers(rep) == {"app.w_op()": {"shop.orders": "source text in app.h_op(integer,integer)"},
                              "app.w_dom()": {"shop.orders": "source text in app.h_dom(integer)"}}


# ==============================================================================================
# CD-4: RLS predicate folding is linear
# ==============================================================================================

def test_cd4_deeply_nested_not_predicates_fold_fast_and_right() -> None:
    """CD-4: `_fold` re-sliced and re-scanned the token list per NOT: 7,685 nested NOTs took ~10 s."""
    k = 7685
    for depth, want in ((k - 1, True), (k, False)):
        shapes = {"(NOT " * depth + "true" + ")" * depth: want,  # PostgreSQL deparses nested NOTs this way
                  "NOT " * depth + "true": want, "(NOT (" * depth + "true" + "))" * depth: want,
                  "(NOT " * depth + "(tenant_id = 1)" + ")" * depth: False}
        for expr, expected in shapes.items():
            t0 = time.perf_counter()
            assert audit._is_unconditional_expr(expr) is expected, expr[:20]
            assert time.perf_counter() - t0 < 0.05, expr[:20]
    for expr, expected in (("(x OR true)", True), ("(NOT (x OR true))", False), ("NOT true AND false OR true", True),
                           ("(CASE WHEN x THEN true END OR true)", True), ("(true AND (NOT (NOT (1 = 1))))", True),
                           ("((a = 1) AND true)", False), ("(", False), ("NOT", False)):
        assert audit._is_unconditional_expr(expr) is expected, expr


# ==============================================================================================
# CD-5: one statement timeout bound for every CI read
# ==============================================================================================

def test_cd5_ci_clamps_the_statement_timeout_once_for_the_card_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """CD-5: `observe_for_card` got the raw value: `0` switched its statement timeout off."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pgcage.lock.json").write_text('{"format": "%s"}\n' % gha_runner.LOCK_FORMAT_V7, encoding="utf-8")
    (tmp_path / "pgcage.toml").write_text(spec_toml("w10ci"), encoding="utf-8")
    seen: list[tuple[str, int]] = []

    def check(_dsn: str, _lock: Any, **kw: Any) -> Any:
        seen.append(("check", kw["statement_timeout_ms"]))
        return SimpleNamespace(findings=[], exit_code=0, status="PASS", spec_rev="1", to_dict=dict)

    def observe(_dsn: str, _spec: Any, tenant: Any = None, statement_timeout_ms: int | None = None) -> Any:
        seen.append(("card", statement_timeout_ms))
        raise RuntimeError("no card")
    monkeypatch.setattr(gha_runner, "check_manifest_v7", check)
    monkeypatch.setattr(gha_runner, "render_v7_check_summary", lambda *_a: "")
    monkeypatch.setattr(leak_test, "observe_for_card", observe)
    for raw in (0, -1):
        seen.clear()
        assert gha_runner.run_ci(mode="check", dsn="postgresql://nobody@127.0.0.1:1/x", lock_file="pgcage.lock.json",
                                 spec_file="pgcage.toml", json_out="r.json", statement_timeout_ms=raw, env={},
                                 print_summary=False) == 0
        assert seen == [("check", 5000), ("card", 5000)], raw


# ==============================================================================================
# CD-10: the Terraform guard constrains the prefix and the login names
# ==============================================================================================

def test_cd10_terraform_guard_validates_the_prefix_and_exact_login_names() -> None:
    """CD-10: `trimprefix` silently accepted bare lane names under any `role_prefix`, interpolated into SQL."""
    text = TF_MAIN
    guard = text[text.index('resource "terraform_data" "contract_guard"'):]
    guard = guard[:guard.index("\n}\n")]
    assert 'can(regex("^[a-z][a-z0-9_]{0,39}$", local.role_prefix))' in guard
    assert 'for name, lane in local.lane : name == "${local.role_prefix}_${lane}"' in guard


# ==============================================================================================
# CD-11 / CD-12: signals during cleanup
# ==============================================================================================

def test_cd12_defer_termination_replays_a_signal_even_when_the_block_raised() -> None:
    """CD-12: the recorded signal was raised after the `finally`, so an exception leaving the block dropped it."""
    with pytest.raises(KeyboardInterrupt) as exc:
        with defer_termination():
            os.kill(os.getpid(), signal.SIGINT)
            time.sleep(0.05)
            raise ValueError("the protected body failed")
    assert isinstance(exc.value.__context__, ValueError)
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


def test_cd12_an_ignored_signal_stays_ignored() -> None:
    """CD-12: a SIGTERM the process ignores (`nohup`, a supervisor) was turned into an exit after the block."""
    previous = signal.signal(signal.SIGTERM, signal.SIG_IGN)
    try:
        with defer_termination():
            assert signal.getsignal(signal.SIGTERM) is signal.SIG_IGN
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(0.05)
        with termination_unwinds():
            assert signal.getsignal(signal.SIGTERM) is signal.SIG_IGN
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(0.05)
    finally:
        signal.signal(signal.SIGTERM, previous)


def test_cd11_sigterm_during_the_verify_cluster_stop_leaves_nothing_behind(monkeypatch: pytest.MonkeyPatch) -> None:
    """CD-11: SIGTERM inside `LogicalVerifyCluster.stop_safely()` cut it short: an orphan postmaster, a `pgc_ver_*`
    directory holding the disposable cluster. The signal lands just as `pg_ctl stop` is about to run."""
    root = Path(tempfile.mkdtemp(prefix="w10v", dir="/tmp"))
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    real = subprocess.run

    def run(argv: Any, *a: Any, **kw: Any) -> Any:
        if argv[-1] == "stop" and "fast" in argv:
            os.kill(os.getpid(), signal.SIGTERM)
        return real(argv, *a, **kw)
    monkeypatch.setattr(subprocess, "run", run)
    pids: list[int] = []
    try:
        with pytest.raises(SystemExit) as exc:
            with termination_unwinds():
                with logical_verify_cluster() as cluster:
                    pids = [cluster.postmaster_pid, *descendant_pids(cluster.postmaster_pid)]
                    assert cluster.postmaster_pid is not None and len(pids) >= 2
        assert exc.value.code == 128 + signal.SIGTERM
        assert list(root.glob("pgc_ver_*")) == [] and not any(Path(f"/proc/{p}").exists() for p in pids)
    finally:
        for data in root.glob("pgc_ver_*/data"):  # only when the stop really was cut short
            real([str(cluster.pg_bin / "pg_ctl"), "-D", str(data), "-m", "immediate", "-w", "stop"],
                 env=cluster.pg_env, capture_output=True, check=False)
        shutil.rmtree(root, ignore_errors=True)


# ==============================================================================================
# CD-13: spec-only flags and conflicting flags on the CLI
# ==============================================================================================



# ==============================================================================================
# CD-14 / CD-15: worker stale lease, token fsync interrupt
# ==============================================================================================

def test_cd14_recovery_without_a_handler_reports_a_lost_lease_as_stale(monkeypatch: pytest.MonkeyPatch) -> None:
    """CD-14: `fail_v1` returning NULL (the lease was lost) was reported as RECONCILE_REQUIRED."""
    for recorded, want in ((None, "STALE_LEASE"), ("RECONCILE_REQUIRED", "RECONCILE_REQUIRED")):
        worker = ActionWorker("host=/nonexistent dbname=x", {"refund": lambda _item: None})
        worker.client = SimpleNamespace(  # type: ignore[assignment]
            claim=lambda *_a, **_k: {"action_uid": "u1", "claim_generation": 2, "recovery_only": True},
            fail=lambda *_a, _r=recorded, **_k: _r)
        assert worker.run_once("refund") == {"action_uid": "u1", "verb": "refund", "result": want, "status": recorded}


def test_cd15_an_interrupt_during_the_directory_fsync_withdraws_the_secret(tmp_path: Path,
                                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    """CD-15: only an OSError withdrew the published name; Ctrl-C there left a secret that may not survive a crash."""
    real, calls = os.fsync, []

    def fsync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            calls.append(fd)
            if len(calls) == 1:
                raise KeyboardInterrupt
        real(fd)
    monkeypatch.setattr(tokens.os, "fsync", fsync)
    target = tmp_path / "token"
    with pytest.raises(KeyboardInterrupt):
        tokens.write_secret_file_atomic(target, "pgc1_secret")
    assert not target.exists() and len(calls) == 2 and sorted(p.name for p in tmp_path.iterdir()) == []

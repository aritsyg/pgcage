"""Live PostgreSQL 18.7 (+ PgBouncer 1.26) regressions for Wave 15 Round 12 (W15-FIX).

CD-1 materialized views running SQL text through a built-in (`query_to_xml`, `ts_stat`, `ts_rewrite`, ...) in `try`
and `check`; AB-1 / AB-2 SECURITY DEFINER taint through USAGE / SET / ADMIN memberships, TRIGGER, view triggers and
CREATE; AB-3 PUBLIC EXECUTE on initdb-restricted pg_catalog functions; AB-5 function -> plain view -> materialized
view; CD-3 / CD-4 foreign-key actions running trigger WHEN conditions and expression partition keys (CD-2 kept as a
refuted regression); CD-5a per-user PgBouncer timeouts on exec; CD-7a / CD-7b / CD-8a / CD-8b CLI; AB-9a / AB-9b
verifier; CD-8d, CD-6, CD-9e, CD-9j shipped text.
"""
from __future__ import annotations

import configparser
import io
import json
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Any, Iterator

import psycopg
import pytest
from psycopg import sql as psql
from psycopg.conninfo import conninfo_to_dict
from rich.console import Console

from pgcage import cli, gha_runner
from pgcage.compiler import compile_spec
from pgcage.installer import LoginPasswords, install_v5
from pgcage.leak_test import GATE_ESCAPE_NOT_REFUSED, run_try
from pgcage.pg_harness import SOCKET_PORT, EphemeralPostgres, create_ephemeral_pg
from pgcage.spec import PredicateSpec, load_spec, preset_toml_text
from pgcage.v5_manifest import capture_manifest_v7
from pgcage.verifier import LogicalVerifyCluster, _pred_seed
from tests.test_v06_polyglot_pgbouncer import DBNAME, PGB_INI, _SPAWNED_BOUNCER_PIDS, _pid_alive, start_pgbouncer
from tests.test_v08_core_hardening import _install
from tests.test_v08_mcp_cli_parity import cli_json, run_cli
from tests.test_v08_try_witness_audit import SHOP, caged_attempts, newdb, q
from tests.test_w7_core_attest_migrate import _fails, _tamper
from tests.test_w14_convergence import _leaky, _messages

pytestmark = pytest.mark.needs_pg

REPO = Path(__file__).resolve().parents[1]
SECDEF = "FOREIGN_SECDEF_CALLABLE"
BOUND = "BOUND_TABLE_PUBLIC_PRIVILEGE"
CATALOG = "UNTRUSTED_PG_CATALOG_OBJECT"
_SECRET_ROW = "INSERT INTO shop.orders VALUES ('00000000-0000-0000-0000-000000000001', 1, 'paid', 'TOPSECRET')"
_APP = ("CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC")


@pytest.fixture(scope="module")
def pg() -> Iterator[EphemeralPostgres]:
    with create_ephemeral_pg() as cluster:
        yield cluster


# ---------------------------------------------------------------------------
# CD-1: materialized views running SQL text through a built-in
# ---------------------------------------------------------------------------

def _executor_bodies(schema: str, table: str) -> dict[str, str]:
    """Materialized-view queries that read `schema.table` only through SQL text a built-in runs (no pg_depend row to
    it), by the built-in's signature."""
    t = f"{schema}.{table}"
    return {
        "query_to_xml(text,boolean,boolean,text)": f"SELECT query_to_xml('SELECT * FROM {t}', true, false, '') AS x",
        "ts_stat(text)": f"SELECT * FROM ts_stat('SELECT to_tsvector(''simple'', id::text) FROM {t}')",
        "ts_rewrite(tsquery,text)": (f"SELECT ts_rewrite('a'::tsquery, 'SELECT ''a''::tsquery, "
                                     f"plainto_tsquery(''simple'', id::text) FROM {t}') AS q"),
        "table_to_xml(regclass,boolean,boolean,text)": (f"SELECT table_to_xml(('{schema}.' || '{table}')::regclass, "
                                                        "true, false, '') AS x"),
    }


def test_w15_cd1_matview_running_sql_text_reaches_bound_rows_in_try(pg: EphemeralPostgres) -> None:
    """CD-1: REFRESH runs the SQL text handed to `query_to_xml` / `ts_stat` / `ts_rewrite(tsquery, text)` /
    `table_to_xml(<regclass computed from text>)` as the materialized view's owner, also from an ordinary view under
    it, and pg_depend records neither the pinned built-in nor the table: `try --rehearse` reported the cage confined."""
    bodies = _executor_bodies("shop", "orders")
    stmts = [f"CREATE MATERIALIZED VIEW app.mv{i} AS {b}" for i, b in enumerate(bodies.values())]
    stmts += ["CREATE VIEW app.v_inner AS " + bodies["ts_stat(text)"],
              "CREATE MATERIALIZED VIEW app.mv_nested AS SELECT * FROM app.v_inner"]
    mvs = [f"app.mv{i}" for i in range(len(bodies))] + ["app.mv_nested"]
    dsn = newdb(pg, "w15cd1", *SHOP, _SECRET_ROW, *_APP, *stmts, f"GRANT SELECT ON {', '.join(mvs)} TO PUBLIC")
    assert "TOPSECRET" in str(q(dsn, "SELECT x FROM app.mv0")[0][0]), "the stored rows hold the bound table's rows"
    hook = caged_attempts("w15y_exec", "SELECT * FROM app.mv0", "SELECT * FROM shop.orders")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w15y", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {"SELECT * FROM app.mv0": "OK", "SELECT * FROM shop.orders": "42501"}, hook.seen
    r = rep["rehearsal"]
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == GATE_ESCAPE_NOT_REFUSED, r.get("failure")
    routes = {x["relation"]: x["via"] for x in r["privilege_check"]["relation_routes"]}
    expected = {f"app.mv{i}": f"materialized view running {fn}" for i, fn in enumerate(bodies)}
    expected["app.mv_nested"] = "materialized view running ts_stat(text)"
    assert routes == expected, routes
    assert rep["worst_case"]["direct_table_access"]["confined"] is False


def test_w15_cd1_plain_view_private_matview_and_xmlschema_stay_confined(pg: EphemeralPostgres) -> None:
    """CD-1 negative controls: a plain view runs the built-in as the caller; a matview nobody else may read; and
    `query_to_xmlschema`, which describes the result's columns only."""
    q_xml = _executor_bodies("shop", "orders")["query_to_xml(text,boolean,boolean,text)"]
    dsn = newdb(pg, "w15cd1n", *SHOP, _SECRET_ROW, *_APP,
                f"CREATE VIEW app.v_xml AS {q_xml}",
                f"CREATE MATERIALIZED VIEW app.mv_priv AS {q_xml}",
                "CREATE MATERIALIZED VIEW app.mv_schema AS "
                "SELECT query_to_xmlschema('SELECT * FROM shop.orders', true, false, '') AS x",
                "GRANT SELECT ON app.v_xml, app.mv_schema TO PUBLIC")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w15z", tables=("shop.orders",))
    assert rep["rehearsal"]["privilege_check"]["relation_routes"] == []
    assert rep["rehearsal"]["outcome"] == "ROLLED_BACK", rep["rehearsal"].get("failure")
    assert rep["worst_case"]["direct_table_access"]["confined"] is True


def test_w15_cd1_matview_running_sql_text_fails_check(pg: EphemeralPostgres) -> None:
    """CD-1: `check` (and `lock`) only WARNed PUBLIC_RELATION_ACCESS on such a materialized view; it is a bound-table
    view now, for each built-in and through a nested ordinary view. Controls: a plain view, a private matview,
    `query_to_xmlschema`, and an owner who cannot read the bound table."""
    cage = _install(pg, "w15x")
    p = cage.p
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    bodies = _executor_bodies(f'"{p}_app"', "invoices")
    mv = f"public.{p}_mv"
    variants = [(f"CREATE MATERIALIZED VIEW {mv} AS {b}", f"DROP MATERIALIZED VIEW {mv}") for b in bodies.values()]
    variants.append((f"CREATE VIEW public.{p}_vi AS {bodies['ts_stat(text)']}; "
                     f"CREATE MATERIALIZED VIEW {mv} AS SELECT * FROM public.{p}_vi",
                     f"DROP MATERIALIZED VIEW {mv}; DROP VIEW public.{p}_vi"))
    for plant, revert in variants:
        plant += f"; GRANT SELECT ON {mv} TO PUBLIC"
        cage.su(plant)
        try:
            msgs = _messages(cage, lock, BOUND)
            assert any(mv in m and "materialized view over the bound table" in m for m in msgs), (plant, msgs)
        finally:
            cage.su(revert)
        _tamper(cage, lock, plant, revert, BOUND)

    q_xml = bodies["query_to_xml(text,boolean,boolean,text)"]
    for ok_plant, ok_revert in (
            (f"CREATE VIEW public.{p}_v AS {q_xml}; GRANT SELECT ON public.{p}_v TO PUBLIC", f"DROP VIEW public.{p}_v"),
            (f"CREATE MATERIALIZED VIEW {mv} AS {q_xml}", f"DROP MATERIALIZED VIEW {mv}"),
            (f"CREATE MATERIALIZED VIEW {mv} AS SELECT query_to_xmlschema('SELECT * FROM \"{p}_app\".invoices', true, "
             f"false, '') AS x; GRANT SELECT ON {mv} TO PUBLIC", f"DROP MATERIALIZED VIEW {mv}"),
            (f"CREATE ROLE {p}_free NOLOGIN; CREATE MATERIALIZED VIEW {mv} AS {q_xml}; "
             f"ALTER MATERIALIZED VIEW {mv} OWNER TO {p}_free; GRANT SELECT ON {mv} TO PUBLIC",
             f"DROP MATERIALIZED VIEW {mv}; DROP ROLE {p}_free")):
        cage.su(ok_plant)
        try:
            assert BOUND not in _fails(cage, lock), ok_plant
        finally:
            cage.su(ok_revert)


# ---------------------------------------------------------------------------
# AB-1 / AB-2: FOREIGN_SECDEF_CALLABLE taint
# ---------------------------------------------------------------------------

def test_w15_ab1_admin_set_trigger_and_multi_hop_owners_are_tainted(pg: EphemeralPostgres) -> None:
    """AB-1: a PUBLIC SECURITY DEFINER routine owned by an ADMIN-only member of the bound-table owner (PostgreSQL 16's
    CREATEROLE bootstrap edge: it can grant itself the owner), a SET-only member (it can `ALTER FUNCTION ... OWNER
    TO` the owner), a TRIGGER-only holder on the bound table, or a SET-only member of an ADMIN-only member passed the
    check. A marker membership (no ADMIN, INHERIT or SET) still passes nothing."""
    cage = _install(pg, "w15s")
    p = cage.p
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    fn = f"public.{p}_door()"

    def owned_by(setup: str) -> tuple[str, str]:
        return (f"CREATE ROLE {p}_o NOLOGIN; CREATE ROLE {p}_m NOLOGIN; {setup}; "
                f"CREATE FUNCTION {fn} RETURNS bigint SECURITY DEFINER LANGUAGE sql AS 'SELECT 1'; "
                f"ALTER FUNCTION {fn} OWNER TO {p}_o",
                f"DROP FUNCTION {fn}; DROP OWNED BY {p}_o, {p}_m; DROP ROLE {p}_o; DROP ROLE {p}_m")

    tbl = f"{p}_tbl"
    for setup in (f"GRANT {tbl} TO {p}_o WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
                  f"GRANT {tbl} TO {p}_o WITH ADMIN FALSE, INHERIT FALSE, SET TRUE",
                  f'GRANT TRIGGER ON "{p}_app".invoices TO {p}_o',
                  f"GRANT {tbl} TO {p}_m WITH ADMIN TRUE, INHERIT FALSE, SET FALSE; "
                  f"GRANT {p}_m TO {p}_o WITH ADMIN FALSE, INHERIT FALSE, SET TRUE"):
        plant, revert = owned_by(setup)
        cage.su(plant)
        try:
            msgs = _messages(cage, lock, SECDEF)
            assert len(msgs) == 1 and f"execute SECURITY DEFINER routine {fn} owned by {p}_o" in msgs[0], (setup, msgs)
            assert "a member with USAGE, SET or ADMIN OPTION of such a role" in msgs[0], msgs
        finally:
            cage.su(revert)
        _tamper(cage, lock, plant, revert, SECDEF)

    plant, revert = owned_by(f"GRANT {tbl} TO {p}_o WITH ADMIN FALSE, INHERIT FALSE, SET FALSE")
    cage.su(plant)
    try:
        assert cage.su(f"SELECT pg_has_role('{p}_o', '{tbl}', 'MEMBER'), pg_has_role('{p}_o', '{tbl}', 'USAGE'), "
                       f"pg_has_role('{p}_o', '{tbl}', 'SET')") == [(True, False, False)]
        assert SECDEF not in _fails(cage, lock), "an inert marker membership passes nothing"
    finally:
        cage.su(revert)
    assert not _fails(cage, lock)


def test_w15_ab2_trigger_route_through_view_trigger_schema_or_database_create(pg: EphemeralPostgres) -> None:
    """AB-2: with TEMPORARY revoked from PUBLIC, a role that may run a SECURITY DEFINER `RETURNS trigger` routine of
    the bound-table owner can still attach it to a view it holds TRIGGER on, or to a table it creates in a schema it
    may CREATE in (or in a schema it creates). A PUBLIC definer wrapper owned by that role then hands `exec` the
    owner's privileges. Controls: the same chain with none of those, and exec alone without TEMPORARY."""
    cage = _install(pg, "w15t")
    p, r = cage.p, cage.roles
    lock = capture_manifest_v7(cage.dsn(r.auditor), cage.spec)
    db = psql.Identifier(cage.db).as_string(None)
    trig, outer = f"public.{p}_trig()", f"public.{p}_out()"
    chain = (f"CREATE ROLE {p}_mid NOLOGIN; "
             f"CREATE FUNCTION {trig} RETURNS trigger SECURITY DEFINER LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$; "
             f"ALTER FUNCTION {trig} OWNER TO {p}_tbl; REVOKE EXECUTE ON FUNCTION {trig} FROM PUBLIC; "
             f"GRANT EXECUTE ON FUNCTION {trig} TO {p}_mid; "
             f"CREATE FUNCTION {outer} RETURNS bigint SECURITY DEFINER LANGUAGE sql AS 'SELECT 1'; "
             f"ALTER FUNCTION {outer} OWNER TO {p}_mid")
    unchain = f"DROP FUNCTION {outer}; DROP FUNCTION {trig}; DROP OWNED BY {p}_mid; DROP ROLE {p}_mid"
    cage.su(f"REVOKE TEMPORARY ON DATABASE {db} FROM PUBLIC; GRANT TEMPORARY ON DATABASE {db} TO {r.auditor}")
    try:
        assert not cage.su(f"SELECT has_database_privilege('{r.exec}', current_database(), 'TEMPORARY')")[0][0]
        for extra, undo in ((f"CREATE VIEW public.{p}_v AS SELECT 1 AS x; GRANT TRIGGER ON public.{p}_v TO {p}_mid",
                             f"DROP VIEW public.{p}_v"),
                            (f"CREATE SCHEMA {p}_ws; GRANT CREATE ON SCHEMA {p}_ws TO {p}_mid", f"DROP SCHEMA {p}_ws"),
                            (f"GRANT CREATE ON DATABASE {db} TO {p}_mid", f"REVOKE CREATE ON DATABASE {db} FROM {p}_mid")):
            plant, revert = f"{chain}; {extra}", f"{undo}; {unchain}"
            cage.su(plant)
            try:
                msgs = _messages(cage, lock, SECDEF)
                assert len(msgs) == 1 and f"execute SECURITY DEFINER routine {outer} owned by {p}_mid" in msgs[0], msgs
            finally:
                cage.su(revert)
            _tamper(cage, lock, plant, revert, SECDEF)
        for ok_plant, ok_revert in ((chain, unchain),
                                    (f"CREATE FUNCTION {trig} RETURNS trigger SECURITY DEFINER LANGUAGE plpgsql AS "
                                     f"$$ BEGIN RETURN NEW; END $$; ALTER FUNCTION {trig} OWNER TO {p}_tbl",
                                     f"DROP FUNCTION {trig}")):
            cage.su(ok_plant)
            try:
                assert SECDEF not in _fails(cage, lock), ok_plant
            finally:
                cage.su(ok_revert)
    finally:
        cage.su(f"GRANT TEMPORARY ON DATABASE {db} TO PUBLIC; REVOKE TEMPORARY ON DATABASE {db} FROM {r.auditor}")


# ---------------------------------------------------------------------------
# AB-3: PUBLIC EXECUTE on initdb-restricted pg_catalog functions
# ---------------------------------------------------------------------------

def test_w15_ab3_public_execute_on_restricted_builtin_is_refused_before_the_lock(pg: EphemeralPostgres) -> None:
    """AB-3: `GRANT EXECUTE ON pg_read_binary_file(text) TO PUBLIC` before `pgcage lock` was blessed (the builtin
    routine digest is lock-relative). It is refused at capture and failed at check now; an extra non-PUBLIC grant on
    a default-PUBLIC builtin and a REVOKE from PUBLIC raise nothing."""
    cage = _install(pg, "w15c")
    p = cage.p
    grant = "GRANT EXECUTE ON FUNCTION pg_catalog.pg_read_binary_file(text) TO PUBLIC"
    revoke = "REVOKE EXECUTE ON FUNCTION pg_catalog.pg_read_binary_file(text) FROM PUBLIC"
    cage.su(grant)
    try:
        with pytest.raises(ValueError, match="refusing to capture lock") as refused:
            capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
        assert CATALOG in str(refused.value) and "pg_read_binary_file(text)" in str(refused.value)
    finally:
        cage.su(revoke)
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    cage.su(grant)
    try:
        msgs = _messages(cage, lock, CATALOG)
        assert ("PUBLIC holds EXECUTE on pg_catalog.pg_read_binary_file(text), which initdb never granted "
                "(every cage login inherits it)") in msgs, msgs
    finally:
        cage.su(revoke)
    _tamper(cage, lock, grant, revoke, CATALOG)

    cage.su(f"CREATE ROLE {p}_o NOLOGIN; GRANT EXECUTE ON FUNCTION pg_catalog.lower(text) TO {p}_o; "
            "REVOKE EXECUTE ON FUNCTION pg_catalog.pg_terminate_backend(integer, bigint) FROM PUBLIC")
    try:
        fresh = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)  # no false positive
        assert not _fails(cage, fresh)
    finally:
        cage.su(f"REVOKE EXECUTE ON FUNCTION pg_catalog.lower(text) FROM {p}_o; DROP ROLE {p}_o; "
                "GRANT EXECUTE ON FUNCTION pg_catalog.pg_terminate_backend(integer, bigint) TO PUBLIC")


# ---------------------------------------------------------------------------
# AB-5: function -> plain view -> materialized view
# ---------------------------------------------------------------------------

def test_w15_ab5_matview_over_a_plain_view_calling_an_atomic_function(pg: EphemeralPostgres) -> None:
    """AB-5: `bound table -> BEGIN ATOMIC function -> plain view -> materialized view`: REFRESH runs the function as
    the materialized view's owner, so PUBLIC SELECT on it serves every tenant's rows. The plain view itself still runs
    the function as the caller and stays a WARN (the W13 AB-2 control)."""
    cage = _install(pg, "w15m")
    p = cage.p
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    fn, v, mv = f"public.{p}_ids()", f"public.{p}_v", f"public.{p}_mv"
    plant = (f'CREATE FUNCTION {fn} RETURNS SETOF bigint LANGUAGE sql STABLE BEGIN ATOMIC SELECT id FROM "{p}_app".invoices; '
             f"END; CREATE VIEW {v} AS SELECT * FROM {fn} AS r(id); CREATE MATERIALIZED VIEW {mv} AS SELECT id FROM {v}; "
             f"GRANT SELECT ON {v}, {mv} TO PUBLIC")
    revert = f"DROP MATERIALIZED VIEW {mv}; DROP VIEW {v}; DROP FUNCTION {fn}"
    cage.su(plant)
    try:
        with cage.conn(cage.roles.exec) as ec:
            assert ec.execute(f"SELECT count(*) FROM {mv}").fetchone()[0] == 80
        msgs = _messages(cage, lock, BOUND)
        assert len(msgs) == 1 and mv in msgs[0] and "materialized view over the bound table" in msgs[0], msgs
    finally:
        cage.su(revert)
    _tamper(cage, lock, plant, revert, BOUND)


# ---------------------------------------------------------------------------
# CD-3 / CD-4 (and the refuted CD-2): foreign-key actions
# ---------------------------------------------------------------------------

_FK = (
    *SHOP, _SECRET_ROW, *_APP,
    _leaky("w_leak", "boolean"), _leaky("part_fn", "int", "IMMUTABLE", "PERFORM 1 FROM shop.orders"), _leaky("r_acc"),
    "CREATE FUNCTION app.tg_ok() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN OLD; END $$",
    # CD-3: a harmless trigger function behind a WHEN condition that writes the bound table.
    "CREATE TABLE app.p_tq (id int PRIMARY KEY)",
    "CREATE TABLE app.c_tq (pid int REFERENCES app.p_tq ON DELETE CASCADE)",
    "CREATE TRIGGER t BEFORE DELETE ON app.c_tq FOR EACH ROW WHEN (app.w_leak(OLD.pid)) EXECUTE FUNCTION app.tg_ok()",
    # CD-4: SET NULL re-routes the child row through its expression partition key; CASCADE never evaluates it.
    *(stmt for n, act in (("pk", "SET NULL"), ("pd", "CASCADE")) for stmt in (
        f"CREATE TABLE app.p_{n} (id int PRIMARY KEY)",
        f"CREATE TABLE app.c_{n} (pid int REFERENCES app.p_{n} ON DELETE {act}) PARTITION BY LIST (app.part_fn(pid))",
        f"CREATE TABLE app.c_{n}0 PARTITION OF app.c_{n} FOR VALUES IN (0)")),
    # CD-2 (refuted): PUBLIC DELETE on one partition of a partitioned referenced table.
    "CREATE TABLE app.accounts (id int PRIMARY KEY) PARTITION BY RANGE (id)",
    "CREATE TABLE app.accounts_p1 PARTITION OF app.accounts FOR VALUES FROM (0) TO (100)",
    "CREATE TABLE app.c_acc (aid int REFERENCES app.accounts ON DELETE CASCADE)",
    "CREATE RULE r AS ON DELETE TO app.c_acc DO ALSO SELECT app.r_acc(1)",
    *(f"INSERT INTO app.{t} VALUES (1)" for t in ("p_tq", "c_tq", "p_pk", "c_pk", "p_pd", "c_pd", "accounts", "c_acc")),
    "GRANT DELETE ON app.p_tq, app.p_pk, app.p_pd, app.accounts_p1 TO PUBLIC",
)


def test_w15_cd3_cd4_fk_action_runs_trigger_when_and_partition_key(pg: EphemeralPostgres) -> None:
    """CD-3: an ON DELETE CASCADE runs the child trigger's WHEN condition as the child's owner. CD-4: an ON DELETE SET
    NULL routes the updated child row through the expression partition key, also as the child's owner, while an ON
    DELETE CASCADE on the same shape does not. CD-2 (refuted): the clone of the FK constraint on each referenced
    partition already anchors a PUBLIC DELETE granted on a partition only."""
    dsn = newdb(pg, "w15cd3", *_FK)
    hook = caged_attempts("w15k_exec", "DELETE FROM app.p_tq", "DELETE FROM app.p_pk", "UPDATE shop.orders SET note = 'x'")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w15k", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {"DELETE FROM app.p_tq": "OK", "DELETE FROM app.p_pk": "OK",
                         "UPDATE shop.orders SET note = 'x'": "42501"}, hook.seen
    routes = {x["relation"]: x["via"] for x in rep["rehearsal"]["privilege_check"]["relation_routes"]}
    assert routes.get("app.p_tq") == "foreign key action running app.w_leak(integer)", routes
    assert routes.get("app.p_pk") == "foreign key action running app.part_fn(integer)", routes
    assert routes.get("app.accounts_p1") == "foreign key action running app.r_acc(integer)", routes
    assert "app.p_pd" not in routes, routes
    assert rep["worst_case"]["direct_table_access"]["confined"] is False


# ---------------------------------------------------------------------------
# CD-5a: per-user PgBouncer timeouts on exec
# ---------------------------------------------------------------------------

def test_w15_cd5a_shipped_pgbouncer_exec_timeouts_cut_a_parked_session(pg: EphemeralPostgres) -> None:
    """CD-5a: an exec session can lower its own PostgreSQL timeouts. The shipped `[users]` line for `pgcage_exec`
    (`query_timeout=10 transaction_timeout=20`) makes PgBouncer 1.26 cut a long statement and a long transaction of
    such a session anyway. Both run at once, so the test takes ~20 s."""
    config = configparser.ConfigParser(interpolation=None)
    config.read(PGB_INI, encoding="utf-8")
    line = config["users"]["pgcage_exec"]
    opts = dict(tok.split("=", 1) for tok in line.split())
    q_limit, tx_limit = int(opts["query_timeout"]), int(opts["transaction_timeout"])
    assert (q_limit, tx_limit) == (10, 20), line
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        if not c.execute("SELECT 1 FROM pg_database WHERE datname = %s", (DBNAME,)).fetchone():
            c.execute(psql.SQL("CREATE DATABASE {}").format(psql.Identifier(DBNAME)))
        password = secrets.token_urlsafe(18)
        c.execute(psql.SQL("CREATE ROLE pgcage_exec LOGIN PASSWORD {}").format(psql.Literal(password)))
        for guc, value in (("statement_timeout", "5s"), ("idle_in_transaction_session_timeout", "10s"),
                           ("transaction_timeout", "15s")):  # the cage's own role-level defaults
            c.execute(f"ALTER ROLE pgcage_exec SET {guc} = '{value}'")
        verifier = c.execute("SELECT rolpassword FROM pg_authid WHERE rolname = 'pgcage_exec'").fetchone()[0]
    via = start_pgbouncer(pg, [("pgcage_exec", verifier)], {"pgcage_exec": line})
    outcome: dict[str, tuple[str, float]] = {}

    def parked(name: str, run: Any) -> None:
        t0 = time.monotonic()
        try:
            with psycopg.connect(host="127.0.0.1", port=via.port, user="pgcage_exec", password=password, dbname=DBNAME,
                                 sslmode="disable", autocommit=True) as conn, conn.transaction():
                for guc in ("statement_timeout", "idle_in_transaction_session_timeout", "transaction_timeout"):
                    conn.execute(f"SET LOCAL {guc} = 0")  # the session lowers its own PostgreSQL bounds
                run(conn)
            outcome[name] = ("completed", time.monotonic() - t0)
        except psycopg.Error as exc:
            outcome[name] = (str(exc), time.monotonic() - t0)

    def long_tx(conn: psycopg.Connection) -> None:
        for _ in range(tx_limit + 10):
            conn.execute("SELECT pg_sleep(1)")

    try:
        threads = [threading.Thread(target=parked, args=("query", lambda c: c.execute(f"SELECT pg_sleep({q_limit + 15})"))),
                   threading.Thread(target=parked, args=("transaction", long_tx))]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        assert not any(t.is_alive() for t in threads)
    finally:
        via.stop()
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute(psql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(psql.Identifier(DBNAME)))
            c.execute("DROP ROLE pgcage_exec")
    assert not any(_pid_alive(pid) for pid in _SPAWNED_BOUNCER_PIDS)
    msg, took = outcome["query"]
    assert "query timeout" in msg and q_limit - 0.5 < took < q_limit + 5, outcome
    msg, took = outcome["transaction"]
    assert "transaction timeout" in msg and tx_limit - 0.5 < took < tx_limit + 5, outcome


# ---------------------------------------------------------------------------
# CD-7a / CD-7b / CD-8a / CD-8b: CLI
# ---------------------------------------------------------------------------

def test_w15_cd7a_lock_diff_names_changed_environment_and_compiled_keys() -> None:
    """CD-7a: `lock --diff` printed only routine digests, so a re-blessed environment baseline (role limits, role
    settings, a moved database) or another compiled fact looked like no change at all."""
    base_env = {"identity": {"database_oid": 1, "timeline_id": 1, "database_name": "app"},
                "role_limits": {"x_exec": 20}, "owner_mode": "managed"}
    old = {"compiled": {"spec_rev": 1, "routine_digests": {"a()": "1"}, "ledger_schema": "pgcage", "bijection": {"j": 1}},
           "environment": base_env}
    new = {"compiled": {"spec_rev": 2, "routine_digests": {"a()": "1"}, "ledger_schema": "other"},
           "environment": {**base_env, "identity": {**base_env["identity"], "database_oid": 2, "timeline_id": 3},
                           "role_limits": {"x_exec": 99}, "role_settings": {"x_exec": ["evil=1"]}, "[red]k": 1}}
    out = io.StringIO()
    cli._diff_v7_locks(old, new, Console(file=out, width=80))
    text = out.getvalue()
    assert ("  environment: 4 changed ([red]k, identity [database_oid, timeline_id], role_limits [x_exec], "
            "role_settings)") in text, text  # a key is printed literally (escaped), a value never
    assert "  compiled: 2 changed (bijection, ledger_schema)" in text and "evil" not in text, text

    clean = io.StringIO()
    cli._diff_v7_locks({"compiled": {"routine_digests": {}}}, {"compiled": {"routine_digests": {"b()": "x"}}},
                       Console(file=clean, width=80))
    assert "environment:" not in clean.getvalue() and "  compiled:" not in clean.getvalue(), clean.getvalue()




def test_w15_cd8b_output_and_descriptor_out_may_not_collide(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """CD-8b: `migrate -o X --descriptor-out X` wrote the SQL and then replaced it with the descriptor (or the other
    way round). It is refused before the lock, the spec or the database is read."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "sub").mkdir()
    for out, desc in (("same.json", "./same.json"), ("sub/../same.json", str(tmp_path / "same.json"))):
        code, _, _ = run_cli(capsys, "migrate", "--from-lock", "absent.json", "--spec", "absent.toml",
                             "-o", out, "--descriptor-out", desc, "--dsn", "dbname=unused")
        assert code == "error: --output and --descriptor-out may not point to the same file", code
    assert sorted(p.name for p in tmp_path.iterdir()) == ["sub"]
    code, _, _ = run_cli(capsys, "migrate", "--from-lock", "absent.json", "--spec", "absent.toml",
                         "-o", "-", "--descriptor-out", "-", "--dsn", "dbname=unused")
    assert "may not point to the same file" not in str(code), code


def test_w15_cd8a_migrate_json_reports_an_unpublished_descriptor(
        pg: EphemeralPostgres, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """CD-8a: when another revision went live first, `migrate --apply --json` did not publish the descriptor but still
    reported `descriptor_out` as written. It reports `descriptor_out: null, descriptor_published: false` (the
    migration itself committed: exit 0)."""
    text = preset_toml_text("external_actions").replace('role_prefix = "ops"', 'role_prefix = "w15g"')
    v1, v2 = tmp_path / "v1.toml", tmp_path / "v2.toml"
    v1.write_text(text, encoding="utf-8")
    v2.write_text(text.replace("count = 10", "count = 8"), encoding="utf-8")  # a tightening
    newdb(pg, "db_w15g")
    su = pg.superuser_dsn("db_w15g")
    install_v5(su, compile_spec(load_spec(v1), table_info={}), LoginPasswords.generate())
    monkeypatch.chdir(tmp_path)
    lock = tmp_path / "v1.lock.json"
    cli_json(capsys, "lock", "--spec", v1, "--dsn", su, "-o", lock, "--json")
    base = ("migrate", "--spec", v2, "--from-lock", lock, "--dsn", su, "--json")

    planned = cli_json(capsys, *base, "-o", tmp_path / "m.sql", "--descriptor-out", tmp_path / "d_plan.json")
    assert planned["descriptor_out"] == str(tmp_path / "d_plan.json") and planned["descriptor_published"] is True
    monkeypatch.setattr(cli, "_publish_migration_descriptor", lambda *a, **k: False)
    applied = cli_json(capsys, *base, "--apply", "--descriptor-out", tmp_path / "d_apply.json")
    assert applied["applied"] is True and applied["to_rev"] == 2, applied
    assert applied["descriptor_out"] is None and applied["descriptor_published"] is False, applied
    assert q(su, "SELECT max(rev) FROM pgcage.spec_revisions") == [(2,)]


# ---------------------------------------------------------------------------
# AB-9a / AB-9b: verifier
# ---------------------------------------------------------------------------

def test_w15_ab9a_verify_cluster_dsn_quotes_role_names(pg: EphemeralPostgres, tmp_path: Path) -> None:
    """AB-9a: the verify cluster's DSN joined raw `key=value` words, so a projector role named with a space, quote or
    backslash could not connect (or split into extra keywords)."""
    role, password = "w15 pro'j\\ector", "p w'd\\x"
    cluster = LogicalVerifyCluster(pg_bin=Path("/nonexistent"), pg_env={}, sock_dir=pg.sock_dir, data_dir=tmp_path,
                                   port=SOCKET_PORT, log_path=tmp_path / "log")
    dsn = cluster.dsn(user=role, password=password, dbname="postgres")
    assert {k: v for k, v in conninfo_to_dict(dsn).items() if k in ("user", "password", "dbname")} == {
        "user": role, "password": password, "dbname": "postgres"}
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute(psql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(psql.Identifier(role), psql.Literal(password)))
    try:
        with psycopg.connect(dsn) as c:
            assert c.execute("SELECT current_user").fetchone()[0] == role
    finally:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute(psql.SQL("DROP ROLE {}").format(psql.Identifier(role)))
    assert "password" not in conninfo_to_dict(cluster.dsn(user=role))


def test_w15_ab9b_pred_seed_handles_infinity(pg: EphemeralPostgres) -> None:
    """AB-9b: a year-masked column bounded by PostgreSQL's `infinity` / `-infinity` crashed the verifier's seed solver
    (`fromisoformat`). The endpoints sort outside every finite day; a finite seed is kept whenever one fits, and every
    seed satisfies its predicates in PostgreSQL."""
    ops = {"eq": "=", "lt": "<", "lte": "<=", "gt": ">", "gte": ">="}
    cases = {
        (("gte", "infinity"),): ("date", "infinity"),
        (("eq", "-infinity"),): ("date", "-infinity"),
        (("lte", "-infinity"),): ("date", "-infinity"),
        (("lt", "infinity"),): ("date", "2026-01-15"),
        (("gt", "-infinity"), ("lt", "infinity")): ("date", "2026-01-15"),
        (("gte", "infinity"), ("eq", "infinity")): ("date", "infinity"),
        (("gte", "2026-02-01T10:00:00Z"), ("lt", "infinity")): ("timestamp with time zone", "2026-02-02T00:00:00Z"),
        (("gte", "2026-02-01T10:00:00Z"), ("gte", "infinity")): ("timestamp with time zone", "infinity"),
    }
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute("SET TIME ZONE 'UTC'")
        for preds, want in cases.items():
            got = _pred_seed([PredicateSpec("d", op, v) for op, v in preds], temporal=True)
            assert got == want, (preds, got)
            typ = psql.SQL(got[0])
            for op, v in preds:
                held = c.execute(psql.SQL("SELECT {}::{} {} {}::{}").format(
                    psql.Literal(got[1]), typ, psql.SQL(ops[op]), psql.Literal(v), typ)).fetchone()[0]
                assert held, (preds, got, op, v)


# ---------------------------------------------------------------------------
# CD-8d, CD-6, CD-9e, CD-9j: shipped text
# ---------------------------------------------------------------------------

def test_w15_shipped_text_fixes() -> None:
    """CD-8d: the playground's run-all and reset buttons start disabled and stay so until the first state arrives.
    CD-6: the Terraform window comment and README carry the rename caveat. CD-9e: the rehearsal `transaction_timeout`
    fence needs PostgreSQL 17+. CD-9j: eight labs; the MCP edge comment lists what `_arg_text` refuses."""
    ui = (REPO / "src/pgcage/playground_ui.html").read_text(encoding="utf-8")
    assert '<button class="btn primary" id="btn-all" type="button" disabled>' in ui
    assert '<button class="btn" id="btn-reset" type="button" disabled>' in ui
    boot = ui[ui.index("(async function boot()"):]
    assert re.search(r"busy = true;.*?try \{.*?\} finally \{\s*busy = false;\s*render\(\);", boot, re.S), boot[:600]
    assert "cannot be left behind unless the role was renamed" in (REPO / "examples/terraform/main.tf").read_text()
    assert "Never remove a\nrenamed owner's old name from `owner_set_roles`" in (REPO / "examples/terraform/README.md").read_text()
    assert "`transaction_timeout` fence on PostgreSQL 17+" in (REPO / "ARCHITECTURE.md").read_text(encoding="utf-8")
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert "(8 live attack & recovery labs)" in readme and "5 live attack" not in readme
    runtime = (REPO / "src/pgcage/v5_runtime.py").read_text(encoding="utf-8")
    comment = runtime[runtime.index("# Characters an agent may never put"):runtime.index("_FORBIDDEN_TEXT = ")]
    assert "C1 controls, U+061C ARABIC LETTER MARK" in comment and "TAG block" in comment.split("plus what")[0], comment
    sec = (REPO / "SECURITY.md").read_text(encoding="utf-8")
    assert "`transaction_timeout` (PgBouncer 1.25+)" in sec
    ini = PGB_INI.read_text(encoding="utf-8")
    assert "Never list <prefix>_auditor" not in ini and "Add <prefix>_auditor only if" in ini

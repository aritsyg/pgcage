"""Live PostgreSQL 18.7 regressions for Wave 16 Round 13 (W16-FIX).

CD-1a foreign-key action child expressions running a SQL-text built-in (CHECK, trigger WHEN, domain DEFAULT, domain
CHECK, rule); CD-1b `BEGIN ATOMIC` bodies and built-ins called inside routines; CD-2 trigger-function definers
attachable to a temporary table (`try`, `audit` A3); AB-1 verify-cluster DSN isolation; AB-2 materialized views over
string-body / opaque routines and `BEGIN ATOMIC` executor wrappers in `check`; AB-3 range `subtype_diff` after
REVOKE USAGE ON TYPE; AB-4 RLS SELECT policy checks at install and migration; AB-7a `requires_projection` round
trip; AB-7b stale-spec uninstall; AB-8b / AB-8d grant scopes; AB-9 verifier fixture fixes; CD-5 / CD-7 / CD-8 /
CD-4 / CD-9 small fixes.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Any, Iterator

import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict
from psycopg.rows import dict_row

from pgcage.audit import run_audit
from pgcage.compiler import compile_spec, introspect_spec_tables
from pgcage.installer import LoginPasswords, install_v5, uninstall_v5
from pgcage.leak_test import GATE_ESCAPE_NOT_REFUSED, GATE_TARGET_CHANGED, _journal_state, run_try
from pgcage.migrator import plan_spec_migration
from pgcage.pg_harness import EphemeralPostgres, conf_quote, create_ephemeral_pg
from pgcage.roles import V5RoleRegistry
from pgcage.spec import parse_spec_dict, preset_toml_text
from pgcage.v5_manifest import capture_manifest_v7
from pgcage.v5_runtime import CommitOutcomeUnknown, DescriptorMcpServer
from pgcage.verifier import _bootstrap_spec_tables, logical_verify_cluster, verify_spec
from tests.test_v08_core_hardening import Cage, _err, _install, _prepare_app, _spec_toml
from tests.test_v08_mcp_cli_parity import run_cli
from tests.test_v08_try_witness_audit import SHOP, _between_xray_and_rehearsal, caged_attempts, newdb, q
from tests.test_w7_core_attest_migrate import _fails, _tamper
from tests.test_w10_core_attest_migrate import _install_err
from tests.test_w14_convergence import _messages

pytestmark = pytest.mark.needs_pg

REPO = Path(__file__).resolve().parents[1]
SECDEF = "FOREIGN_SECDEF_CALLABLE"
BOUND = "BOUND_TABLE_PUBLIC_PRIVILEGE"
_SECRET_ROW = "INSERT INTO shop.orders VALUES ('00000000-0000-0000-0000-000000000001', 1, 'paid', 'TOPSECRET')"
_APP = ("CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC")
_XML = "query_to_xml('SELECT note FROM shop.orders', true, false, '')"


@pytest.fixture(scope="module")
def pg() -> Iterator[EphemeralPostgres]:
    with create_ephemeral_pg() as cluster:
        yield cluster


def _routes(rep: dict) -> dict[str, str]:
    return {x["relation"]: x["via"] for x in rep["rehearsal"]["privilege_check"]["relation_routes"]}


# ---------------------------------------------------------------------------
# CD-1a: FK-action child expressions calling a SQL-text built-in
# ---------------------------------------------------------------------------

def _fk(name: str, action: str, col: str = "int", extra: str = "") -> tuple[str, ...]:
    return (f"CREATE TABLE app.p_{name} (id int PRIMARY KEY)",
            f"CREATE TABLE app.c_{name} (pid {col} REFERENCES app.p_{name} {action}{extra})",
            f"INSERT INTO app.p_{name} VALUES (1)", f"INSERT INTO app.c_{name} VALUES (1)",
            f"GRANT SELECT, UPDATE, DELETE ON app.p_{name} TO PUBLIC")


_CD1A = (
    *SHOP, _SECRET_ROW, *_APP,
    "CREATE FUNCTION app.noop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN OLD; END $$",
    *_fk("chk", "ON UPDATE CASCADE", extra=f", CHECK (pid < 100 OR {_XML}::text::int > 0)"),
    *_fk("tw", "ON DELETE CASCADE"),
    f"CREATE TRIGGER tw BEFORE DELETE ON app.c_tw FOR EACH ROW WHEN ({_XML}::text::int > 0) EXECUTE FUNCTION app.noop()",
    f"CREATE DOMAIN app.d_def AS int DEFAULT ({_XML}::text::int)",
    *_fk("dd", "ON DELETE SET DEFAULT", col="app.d_def"),
    f"CREATE DOMAIN app.d_chk AS int CHECK (VALUE IS NOT NULL OR {_XML}::text::int > 0)",
    *_fk("dc", "ON DELETE SET NULL", col="app.d_chk"),
    *_fk("ru", "ON UPDATE CASCADE"),
    f"CREATE RULE ru AS ON UPDATE TO app.c_ru DO ALSO SELECT {_XML}",
    # Controls: a CHECK on a child only ever DELETEd, an INSERT-only trigger WHEN, the column-describing xmlschema.
    *_fk("nchk", "ON DELETE CASCADE", extra=f", CHECK (pid < 100 OR {_XML}::text::int > 0)"),
    *_fk("ntw", "ON DELETE CASCADE"),
    f"CREATE TRIGGER ntw BEFORE INSERT ON app.c_ntw FOR EACH ROW WHEN ({_XML}::text::int > 0) EXECUTE FUNCTION app.noop()",
    *_fk("nxs", "ON UPDATE CASCADE",
         extra=", CHECK (pid < 100 OR query_to_xmlschema('SELECT note FROM shop.orders', true, false, '')::text::int > 0)"),
)


def test_w16_cd1a_fk_action_child_expressions_running_sql_text(pg: EphemeralPostgres) -> None:
    """CD-1a: the FK action runs the child's CHECK, trigger WHEN, domain DEFAULT / CHECK and rule as the child's owner;
    each called `query_to_xml` on a bound table's text, which pg_depend never records, and `try --rehearse` said
    confined. Controls: statements the action never runs there, and `query_to_xmlschema`."""
    dsn = newdb(pg, "w16cd1a", *_CD1A)
    leaks = ("UPDATE app.p_chk SET id = 1000", "DELETE FROM app.p_tw", "DELETE FROM app.p_dd", "DELETE FROM app.p_dc")
    hook = caged_attempts("w16a_exec", *leaks, "SELECT * FROM shop.orders")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w16a", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {**{s: "22P02" for s in leaks}, "SELECT * FROM shop.orders": "42501"}, hook.seen
    routes = _routes(rep)
    via = "foreign key action running query_to_xml(text,boolean,boolean,text)"
    assert {k: routes.get(k) for k in ("app.p_chk", "app.p_tw", "app.p_dd", "app.p_dc", "app.p_ru")} == dict.fromkeys(
        ("app.p_chk", "app.p_tw", "app.p_dd", "app.p_dc", "app.p_ru"), via), routes
    assert not {"app.p_nchk", "app.p_ntw", "app.p_nxs"} & routes.keys(), routes
    assert rep["rehearsal"]["failure"]["gate"] == GATE_ESCAPE_NOT_REFUSED
    assert rep["worst_case"]["direct_table_access"]["confined"] is False


# ---------------------------------------------------------------------------
# CD-1b: BEGIN ATOMIC bodies and SQL-text built-ins inside called routines
# ---------------------------------------------------------------------------

def test_w16_cd1b_atomic_body_and_builtin_executors_inside_routines(pg: EphemeralPostgres) -> None:
    """CD-1b: a `BEGIN ATOMIC` definer has an empty `prosrc` and no pg_depend row to a table named in `query_to_xml`'s
    text; a plpgsql definer calls `database_to_xml`; a materialized view calls a plpgsql helper that does. Each read
    every tenant's rows and `try` said confined. Control: a `BEGIN ATOMIC` definer over a non-bound table."""
    dsn = newdb(pg, "w16cd1b", *SHOP, _SECRET_ROW, *_APP,
                "CREATE TABLE app.other (x int)",
                f"CREATE FUNCTION app.ba() RETURNS xml LANGUAGE sql SECURITY DEFINER BEGIN ATOMIC SELECT {_XML}; END",
                "CREATE FUNCTION app.bx() RETURNS xml LANGUAGE sql SECURITY DEFINER BEGIN ATOMIC "
                "SELECT query_to_xml('SELECT note FROM shop.ord' || 'ers', true, false, ''); END",
                "CREATE FUNCTION app.dx() RETURNS xml LANGUAGE plpgsql SECURITY DEFINER AS "
                "$$ BEGIN RETURN pg_catalog.database_to_xml(true, false, ''); END $$",
                "CREATE FUNCTION app.helper() RETURNS text LANGUAGE plpgsql AS "
                "$$ BEGIN RETURN database_to_xml(true, false, '')::text; END $$",
                "REVOKE EXECUTE ON FUNCTION app.helper() FROM PUBLIC",
                "CREATE MATERIALIZED VIEW app.mv_h AS SELECT app.helper() AS x",
                "GRANT SELECT ON app.mv_h TO PUBLIC",
                "CREATE FUNCTION app.ok() RETURNS bigint LANGUAGE sql SECURITY DEFINER "
                "BEGIN ATOMIC SELECT count(*) FROM app.other; END")
    hook = caged_attempts("w16b_exec", "SELECT app.ba()", "SELECT app.bx()", "SELECT app.dx()", "SELECT x FROM app.mv_h")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w16b", tables=("shop.orders",), _after_install=hook)
    assert set(hook.seen.values()) == {"OK"}, hook.seen
    pc = rep["rehearsal"]["privilege_check"]
    definers = {d["routine"]: d for d in pc["definers"]}
    assert set(definers) == {"app.ba()", "app.bx()", "app.dx()"}, definers
    assert definers["app.ba()"]["evidence"] == {"shop.orders": "source text"}  # the body is read back now
    assert definers["app.bx()"]["evidence"] == {"shop.orders": "SQL text run by query_to_xml(text,boolean,boolean,text)"}
    assert definers["app.dx()"]["evidence"] == {"shop.orders": "SQL text run by database_to_xml(boolean,boolean,text)"}
    assert _routes(rep) == {"app.mv_h": "materialized view running app.helper()"}
    assert rep["worst_case"]["direct_table_access"]["confined"] is False


# ---------------------------------------------------------------------------
# CD-2: trigger-function definers attachable to a temporary table
# ---------------------------------------------------------------------------

_LEAK_TG = ("CREATE FUNCTION app.tg() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS "
            "$$ BEGIN RAISE EXCEPTION '%', (SELECT string_agg(note, ',') FROM shop.orders); END $$")
_EVT_TG = ("CREATE FUNCTION app.etg() RETURNS event_trigger LANGUAGE plpgsql SECURITY DEFINER AS "
           "$$ BEGIN RAISE EXCEPTION '%', (SELECT string_agg(note, ',') FROM shop.orders); END $$")


def test_w16_cd2_trigger_definer_attachable_to_temp_table_in_try_and_audit(pg: EphemeralPostgres) -> None:
    """CD-2: PUBLIC may EXECUTE a `RETURNS trigger` definer and create a temporary table, so the caged login attaches
    the definer to one and reads every tenant's rows; `try` said confined and `audit` A3 called it trigger-only. An
    event-trigger function stays out (a superuser creates event triggers)."""
    dsn = newdb(pg, "w16cd2", *SHOP, _SECRET_ROW, *_APP, _LEAK_TG, _EVT_TG)
    attach = ("CREATE TEMP TABLE w16t (x int); CREATE TRIGGER w16 BEFORE INSERT ON w16t "
              "FOR EACH ROW EXECUTE FUNCTION app.tg(); INSERT INTO w16t VALUES (1)")
    hook = caged_attempts("w16c_exec", attach)
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w16c", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {attach: "P0001"}, hook.seen
    pc = rep["rehearsal"]["privilege_check"]
    assert [d["routine"] for d in pc["definers"]] == ["app.tg()"], pc["definers"]
    assert rep["worst_case"]["direct_table_access"]["confined"] is False
    xray = rep["worst_case"]["direct_table_access"]
    assert xray["confined"] is False

    a3 = run_audit(dsn).rule("A3_SECDEF_HYGIENE")
    exposed = {r["routine"]: r for r in a3.findings["rpc_exposed_definers"]}
    assert exposed["app.tg()"]["public_reachable"] is True, exposed
    assert "app.etg()" not in exposed
    unsafe = {r["routine"]: r for r in a3.findings["unsafe_definers"]}
    assert unsafe["app.tg()"]["trigger_only"] is False and unsafe["app.etg()"]["trigger_only"] is True

    # Control: with TEMPORARY revoked from PUBLIC and no other way to create a trigger, it is not attachable.
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute('REVOKE TEMPORARY ON DATABASE "w16cd2" FROM PUBLIC')
    a3 = run_audit(dsn).rule("A3_SECDEF_HYGIENE")
    assert "app.tg()" not in {r["routine"] for r in a3.findings["rpc_exposed_definers"]}


# ---------------------------------------------------------------------------
# AB-2: materialized views over string-body / opaque routines in `check`
# ---------------------------------------------------------------------------

def test_w16_ab2_matview_over_opaque_routines_and_atomic_executor_wrappers_fail_check(pg: EphemeralPostgres) -> None:
    """AB-2a: a materialized view calling a plpgsql or string-body SQL function that reads the bound table only WARNed;
    AB-2c: so did one calling a `BEGIN ATOMIC` wrapper around `query_to_xml`; AB-2b: a SECURITY DEFINER wrapper owned by
    a role granted such a materialized view (not PUBLIC), and a materialized view whose owner reads nothing but calls a
    tainted definer, passed. Controls: built-in-only and `BEGIN ATOMIC` helpers over a non-bound table."""
    cage = _install(pg, "w16m")
    p = cage.p
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    inv, mv, fn = f'"{p}_app".invoices', f"public.{p}_mv", f"public.{p}_f()"
    drop = f"DROP MATERIALIZED VIEW IF EXISTS {mv}; DROP FUNCTION IF EXISTS {fn}"
    bodies = {
        "plpgsql": f"LANGUAGE plpgsql AS $$ BEGIN RETURN (SELECT count(*) FROM {inv}); END $$",
        "sql string": f"LANGUAGE sql AS $$ SELECT count(*) FROM {inv} $$",
        "atomic executor": (f"LANGUAGE sql BEGIN ATOMIC SELECT length(query_to_xml('SELECT * FROM \"{p}_app\".inv' "
                            "|| 'oices', true, false, '')::text); END"),
    }
    for what, body in bodies.items():
        plant = (f"CREATE FUNCTION {fn} RETURNS bigint {body}; CREATE MATERIALIZED VIEW {mv} AS SELECT {fn} AS n; "
                 f"GRANT SELECT ON {mv} TO PUBLIC")
        cage.su(plant)
        try:
            assert any(mv in m and "materialized view over the bound table" in m
                       for m in _messages(cage, lock, BOUND)), what
        finally:
            cage.su(drop)
    _tamper(cage, lock, f"CREATE FUNCTION {fn} RETURNS bigint {bodies['plpgsql']}; "
            f"CREATE MATERIALIZED VIEW {mv} AS SELECT {fn} AS n; GRANT SELECT ON {mv} TO PUBLIC", drop, BOUND)

    # AB-2b: a role granted the materialized view (not PUBLIC) owns a PUBLIC SECURITY DEFINER wrapper over it ...
    door = f"public.{p}_door()"
    _tamper(cage, lock,
            f"CREATE ROLE {p}_w NOLOGIN; CREATE FUNCTION {fn} RETURNS bigint {bodies['plpgsql']}; "
            f"CREATE MATERIALIZED VIEW {mv} AS SELECT {fn} AS n; GRANT SELECT ON {mv} TO {p}_w; "
            f"CREATE FUNCTION {door} RETURNS bigint SECURITY DEFINER LANGUAGE sql AS 'SELECT 1'; "
            f"ALTER FUNCTION {door} OWNER TO {p}_w",
            f"DROP FUNCTION {door}; {drop}; DROP ROLE {p}_w", SECDEF)
    # ... and a materialized view owner who reads nothing calls a definer owned by one who does.
    _tamper(cage, lock,
            f"CREATE ROLE {p}_free NOLOGIN; CREATE FUNCTION {fn} RETURNS bigint SECURITY DEFINER {bodies['plpgsql']}; "
            f"GRANT CREATE ON SCHEMA public TO {p}_free; SET ROLE {p}_free; "
            f"CREATE MATERIALIZED VIEW {mv} AS SELECT {fn} AS n; GRANT SELECT ON {mv} TO PUBLIC; RESET ROLE",
            f"{drop}; REVOKE CREATE ON SCHEMA public FROM {p}_free; DROP ROLE {p}_free", BOUND)

    for ok in (f"CREATE MATERIALIZED VIEW {mv} AS SELECT upper('x') AS u, now() AS t, count(*) AS n FROM pg_class",
               f"CREATE TABLE public.{p}_other (x int); CREATE FUNCTION {fn} RETURNS bigint LANGUAGE sql "
               f"BEGIN ATOMIC SELECT count(*) FROM public.{p}_other; END; "
               f"CREATE MATERIALIZED VIEW {mv} AS SELECT {fn} AS n"):
        cage.su(ok + f"; GRANT SELECT ON {mv} TO PUBLIC")
        try:
            assert BOUND not in _fails(cage, lock), ok
        finally:
            cage.su(f"{drop}; DROP TABLE IF EXISTS public.{p}_other")


# ---------------------------------------------------------------------------
# AB-3: range subtype_diff after REVOKE USAGE ON TYPE
# ---------------------------------------------------------------------------

def test_w16_ab3_range_subtype_diff_definer_ignores_type_usage(pg: EphemeralPostgres) -> None:
    """AB-3: a literal or cast of a range checks USAGE on its schema only, and the planner's range selectivity calls
    `subtype_diff` with no EXECUTE check, so REVOKE USAGE ON TYPE + REVOKE EXECUTE hid a tainted definer; so did a
    multirange in a schema the login may use. Control: range and multirange in a private schema."""
    cage = _install(pg, "w16r")
    p = cage.p
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)

    def plant(rng_schema: str, multi_schema: str) -> tuple[str, str]:
        rd = f"{rng_schema}.{p}_rd(int4, int4)"
        return (f"CREATE SCHEMA IF NOT EXISTS {p}_priv; CREATE SCHEMA IF NOT EXISTS {p}_pub; "
                f"GRANT USAGE ON SCHEMA {p}_pub TO PUBLIC; "
                f"CREATE FUNCTION {rd} RETURNS float8 SECURITY DEFINER IMMUTABLE LANGUAGE sql AS 'SELECT ($1 - $2)::float8'; "
                f"CREATE TYPE {rng_schema}.{p}_r AS RANGE (subtype = int4, subtype_diff = {rd}, "
                f"multirange_type_name = {multi_schema}.{p}_mr); "
                f"REVOKE EXECUTE ON FUNCTION {rd} FROM PUBLIC; REVOKE USAGE ON TYPE {rng_schema}.{p}_r FROM PUBLIC",
                f"DROP SCHEMA {p}_priv CASCADE; DROP SCHEMA {p}_pub CASCADE")

    _tamper(cage, lock, *plant(f"{p}_pub", f"{p}_pub"), SECDEF)
    _tamper(cage, lock, *plant(f"{p}_priv", f"{p}_pub"), SECDEF)
    ok, revert = plant(f"{p}_priv", f"{p}_priv")
    cage.su(ok)
    try:
        assert SECDEF not in _fails(cage, lock)
    finally:
        cage.su(revert)


# ---------------------------------------------------------------------------
# AB-4: the attested RLS SELECT policy, checked at install and migration
# ---------------------------------------------------------------------------

def _pol(p: str) -> tuple[str, str, str]:
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p)))
    roles = V5RoleRegistry.from_spec(spec)
    return f'"{p}_app".invoices', roles.policy_name("inv"), roles.reader_role("inv")


def test_w16_ab4_install_refuses_rls_table_without_the_exact_cage_policy(pg: EphemeralPostgres) -> None:
    """AB-4b (set_role): a pre-existing policy with the cage's name but another shape was kept, and AB-4a (external):
    an RLS-enabled bound table without the exact permissive SELECT policy installed; either left a reader that sees no
    rows and a cage `lock` / `check` then failed (BOUND_TABLE_POLICY_DRIFT)."""
    rel, pol, _ = _pol("w16pa")
    assert _install_err(pg, "w16pa", f'ALTER TABLE {rel} ENABLE ROW LEVEL SECURITY; '
                        f'CREATE POLICY "{pol}" ON {rel} FOR SELECT TO PUBLIC USING (false)') == (
        "55000", "BOUND_TABLE_POLICY_DRIFT:inv")

    p = "w16pe"
    db = _prepare_app(pg, p)
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p)))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec),
                        external_roles=True, owner_mode="external")
    rel, pol, _ = _pol(p)
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(comp.roles_sql)
        c.execute(f"CREATE ROLE {p}_inst LOGIN PASSWORD 'pw' NOINHERIT; GRANT CREATE ON DATABASE \"{db}\" TO {p}_inst")
        for role in comp.roles.all:
            c.execute(f'GRANT "{role}" TO {p}_inst WITH ADMIN TRUE, INHERIT FALSE, SET FALSE')
        c.execute(f"ALTER TABLE {rel} ENABLE ROW LEVEL SECURITY")
        for own, og in comp.owner_grants_sql.items():
            c.execute(f'SET ROLE "{own}"; {og}; RESET ROLE')
        c.execute(f"ALTER POLICY \"{pol}\" ON {rel} USING (org = 't1')")
    install = lambda: install_v5(pg.dsn(f"{p}_inst", "pw", db), comp, None, external_roles=True)  # noqa: E731
    assert _err(install) == ("55000", "BOUND_TABLE_POLICY_DRIFT:inv")
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(f'ALTER POLICY "{pol}" ON {rel} USING (true)')
    install()


def test_w16_ab4_migration_refuses_policy_drift_and_v04_upgrade_order_is_unchanged(pg: EphemeralPostgres) -> None:
    """AB-4: `pgcage migrate` committed a revision while the RLS-enabled bound table had no cage policy, or a second
    permissive policy naming the reader. Control: the exact policy alone migrates. The v0.4 external upgrade still
    raises LEGACY_POLICY_NOT_RENAMED for a misshaped renamed policy (its check runs before this one)."""
    cage = _install(pg, "w16pm")
    p = cage.p
    rel, pol, rrole = _pol(p)
    raw = tomllib.loads(_spec_toml(p))
    raw["pools"]["money"]["cap"] = 900_000
    new = parse_spec_dict(raw)

    def migrate() -> tuple[str, str]:
        mig = plan_spec_migration(cage.spec, new, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), new))
        return _err(lambda: cage.su(mig.sql))

    cage.su(f"ALTER TABLE {rel} ENABLE ROW LEVEL SECURITY")
    assert migrate() == ("55000", "BOUND_TABLE_POLICY_DRIFT:inv")
    cage.su(f'CREATE POLICY "{pol}" ON {rel} AS PERMISSIVE FOR SELECT TO "{rrole}" USING (true); '
            f"CREATE POLICY w16_extra ON {rel} FOR SELECT TO \"{rrole}\" USING (org = 't1')")
    assert migrate() == ("55000", "BOUND_TABLE_POLICY_DRIFT:inv")
    cage.su(f"DROP POLICY w16_extra ON {rel}")
    assert migrate() == ("OK", "")


# ---------------------------------------------------------------------------
# AB-7a: requires_projection true -> false -> true
# ---------------------------------------------------------------------------

def test_w16_ab7a_requires_projection_round_trip_keeps_ledger_invariants_clean(pg: EphemeralPostgres) -> None:
    """AB-7a: admitted under rev 1 (projection required), finished under rev 2 (not required: confirmed without a
    receipt), then rev 3 requires it again: `receipt_ref_mismatch` counted the old action for ever and no fresh lock
    could be taken. The completion-time policy is recorded in the EXECUTED event now; a row logged before that falls
    back to "a later revision loosened it". Control: an action finished while required, forged confirmed, still counts."""
    p = "w16j"
    specs = []
    for req in (True, False, True):
        raw = tomllib.loads(_spec_toml(p))
        raw["verbs"]["refund"]["requires_projection"] = req
        del raw["verbs"]["refund"]["ceiling"]  # a balance guard requires projection, and is immutable
        specs.append(parse_spec_dict(raw))
    db = _prepare_app(pg, p)
    comp = compile_spec(specs[0], table_info=introspect_spec_tables(pg.superuser_dsn(db), specs[0]))
    pw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(db), comp, passwords=pw)
    cage = Cage(pg=pg, p=p, db=db, spec=specs[0], comp=comp, pw=pw, roles=comp.roles)

    def migrate(old: Any, new: Any, rev: int) -> None:
        cage.su(plan_spec_migration(old, new, from_rev=rev, table_info=introspect_spec_tables(cage.dsn(), new),
                                    allow_loosening=True, reason="w16 ab7a").sql)

    def mismatch() -> int:
        return int(cage.su("SELECT invariants ->> 'receipt_ref_mismatch' FROM pgcage.v_ledger_invariants")[0][0])

    tok = cage.mint_agent()
    a = cage.submit(tok, "op_w16j_01", 1001, 100)
    claim = cage.claim()
    assert claim["action_uid"] == a["action_uid"]
    migrate(specs[0], specs[1], 1)
    with cage.conn(cage.roles.worker) as wc:
        assert wc.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, 'prov_w16j_01')",
                          (claim["action_uid"], claim["claim_generation"])).fetchone()[0] is True
    migrate(specs[1], specs[2], 2)
    assert mismatch() == 0
    cage.spec = specs[2]
    capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)  # refused on an invariant violation before
    # A pre-fix EXECUTED event (no recorded policy): the loosening revision 2 still explains it.
    cage.su("UPDATE pgcage.action_events SET detail = detail - 'requires_projection' WHERE to_status = 'EXECUTED'")
    assert mismatch() == 0

    b = cage.submit(tok, "op_w16j_02", 1002, 100)
    cb = cage.claim()
    assert cb["action_uid"] == b["action_uid"]
    with cage.conn(cage.roles.worker) as wc:
        wc.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, 'prov_w16j_02')", (cb["action_uid"], cb["claim_generation"]))
    assert mismatch() == 0  # not confirmed: no receipt yet
    cage.su("UPDATE pgcage.actions SET projection_confirmed = true WHERE action_uid = %s::uuid", (b["action_uid"],))
    assert mismatch() == 1


# ---------------------------------------------------------------------------
# AB-7b: uninstall with a stale spec
# ---------------------------------------------------------------------------

def test_w16_ab7b_uninstall_refuses_a_spec_older_than_the_head_revision_even_with_force(pg: EphemeralPostgres) -> None:
    """AB-7b: uninstall tears down journal constraints and bound-table grants by the spec it is given; one from
    before a migration left what the migration added behind and reported success. Now refused, `--force` too."""
    cage = _install(pg, "w16u")
    raw = tomllib.loads(_spec_toml(cage.p))
    raw["pools"]["money"]["cap"] = 900_000
    new = parse_spec_dict(raw)
    cage.su(plan_spec_migration(cage.spec, new, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), new)).sql)
    for force in (False, True):
        code, msg = _err(lambda: uninstall_v5(cage.dsn(), cage.spec, force=force))  # noqa: B023
        assert (code, msg) == ("55000", f"UNINSTALL_SPEC_STALE:{new.spec_sha256}"), force
    uninstall_v5(cage.dsn(), new, drop_roles=True)
    assert cage.su("SELECT to_regnamespace('pgcage')") == [(None,)]


# ---------------------------------------------------------------------------
# AB-8b / AB-8d: grant scopes
# ---------------------------------------------------------------------------

def test_w16_ab8_two_dimensional_scopes_and_like_wildcard_scope(pg: EphemeralPostgres) -> None:
    """AB-8b: a 2-D `p_scopes` reached `array_position` (0A000) before the BAD_GRANT checks. AB-8d: `LIKE
    'approve_all:%'` let `approve:all:refund` (`_` is a wildcard) mint as a global approver scope."""
    cage = _install(pg, "w16g", cage_extra="allow_global_approver = true")
    two_d = [["verb:refund"], ["read:get_inv"]]
    with cage.conn(cage.roles.agent_issuer) as c:
        assert _err(lambda: c.execute("SELECT pgcage_api.mint_agent_grant_v1(%s, 't1', 'bot', %s::text[], 60)",
                                      (b"\x01" * 32, two_d))) == ("22023", "BAD_GRANT")
    with cage.conn(cage.roles.approver_issuer) as c:
        mint = "SELECT pgcage_api.mint_approver_grant_v1(%s, %s, 'boss', %s::text[], 60)"
        assert _err(lambda: c.execute(mint, (b"\x02" * 32, "t1", [["approve:refund"], ["release:hold_inv"]]))) == (
            "22023", "BAD_GRANT")
        assert _err(lambda: c.execute(mint, (b"\x03" * 32, None, ["approve:all:refund"]))) == ("22023", "BAD_GRANT_POLICY")
    cage.mint_approver("boss", "t1", ("approve:refund",))
    cage.mint_approver("boss", None, ("approve_all:refund",))


# ---------------------------------------------------------------------------
# AB-1 / AB-9: verifier
# ---------------------------------------------------------------------------

def test_w16_ab1_verify_cluster_ignores_pghostaddr_and_checks_its_identity(monkeypatch: pytest.MonkeyPatch,
                                                                          tmp_path: Path) -> None:
    """AB-1: an inherited PGHOSTADDR routed the verify cluster's connections over TCP to another server (libpq prefers
    hostaddr over a Unix-socket host), and nothing checked which server answered before CREATE / DROP DATABASE."""
    monkeypatch.setenv("PGHOSTADDR", "127.0.0.1")
    with logical_verify_cluster() as cluster:
        assert conninfo_to_dict(cluster.dsn())["hostaddr"] == ""
        assert f"unix_socket_directories = {conf_quote(str(cluster.sock_dir))}" in (
            cluster.data_dir / "postgresql.conf").read_text(encoding="utf-8")
        with psycopg.connect(cluster.dsn(dbname="postgres")) as c:
            assert c.execute("SELECT inet_client_addr()").fetchone() == (None,)
        assert cluster.crash_and_recover() > 0  # re-checked after the restart
        real = cluster.data_dir
        cluster.data_dir = tmp_path  # as if another server answered
        with pytest.raises(RuntimeError, match="reached another server"):
            cluster._verify_identity()
        cluster.data_dir = real


_AB9 = """
spec = 1
[cage]
role_prefix = "w16v"
tenancy = "column"
tenant_type = "text"

[tables.a]
schema = "evil"
table = "accounts"
owner = "w16v_tbl"
tenant = "org"
key = ["org", "id"]
[tables.a.columns]
org = "plain"
id = "plain"
status = "plain"
[tables.a.readers.get_a]
mode = "get"

[tables.b]
schema = "evil"
table = 'we"ird'
owner = "w16v_tbl"
tenant = "org"
key = ["org", "id"]
[tables.b.columns]
org = "plain"
id = "plain"
[tables.b.readers.get_b]
mode = "get"

[pools.cnt]
kind = "outbox"
unit = "count"
window = "24h"
cap = 100
count = 100

[pools.small]
kind = "outbox"
unit = "cents"
window = "24h"
cap = 5
count = 100

[verbs.adjust]
kind = "outbox"
table = "a"
pool = "cnt"
[verbs.adjust.require.status]
eq = "closed"
[verbs.adjust.approval]
mode = "auto"
ttl = "15m"

[verbs.pay]
kind = "outbox"
table = "a"
pool = "small"
amount_arg = "amt"
[verbs.pay.args.amt]
type = "int"
min = 1
max = 10
[verbs.pay.require.status]
eq = "open"
[verbs.pay.approval]
mode = "threshold"
auto_max = 10
max_single = 10
ttl = "15m"
"""


def test_w16_ab9_verifier_fixture_disjoint_guards_small_unit_pool_quoted_and_evil_names(pg: EphemeralPostgres) -> None:
    """AB-9a: a second bound table named with `"` broke the D1 probe (invalid name). AB-9b: two verbs requiring disjoint
    `status` values shared one seeded row, so the primary verb failed its own guard (P0404). AB-9c: the probe amount
    ignored a 5-unit pool cap (P0402 BUDGET_EXCEEDED). AB-9d: the search_path probe created and then dropped schema
    `evil`, where this spec's tables live. Each failed the baseline on the old verifier."""
    spec = parse_spec_dict(tomllib.loads(_AB9))
    report = verify_spec(spec, seed=5)
    assert report["passed"] is True, report["baseline"].get("probe_failures")
    assert report["baseline"]["final_check"]["exit_code"] == 0
    # The verb the shared row cannot satisfy got eligible rows of its own; the primary probe verb did not need any.
    dsn = newdb(pg, "w16ab9")
    with psycopg.connect(dsn, autocommit=True) as c:
        meta = _bootstrap_spec_tables(c, spec)["a"]
        assert set(meta["verb_subjects"]) == {"adjust"} and meta["seed1"]["status"] == "open"
        for subject, tenant in zip(meta["verb_subjects"]["adjust"], ("acme", "globex"), strict=True):
            assert c.execute("SELECT org, status FROM evil.accounts WHERE id = %s",
                             (int(subject["id"]),)).fetchall() == [(tenant, "closed")], subject


# ---------------------------------------------------------------------------
# CD-5: rehearsal target swap, journal size probe
# ---------------------------------------------------------------------------

def test_w16_cd5a_two_targets_that_swapped_names_refuse_the_rehearsal(pg: EphemeralPostgres,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    """CD-5a: the rehearsal compared the sorted OID set with the X-ray's, so two targets that swapped names in between
    (same set) passed, and the install acted on each other's table."""
    dsn = newdb(pg, "w16cd5a", *SHOP, SHOP[1].replace("shop.orders", "shop.refunds"))
    swap = ("ALTER TABLE shop.orders RENAME TO tmp", "ALTER TABLE shop.refunds RENAME TO orders",
            "ALTER TABLE shop.tmp RENAME TO refunds")
    _between_xray_and_rehearsal(monkeypatch, lambda: [q(dsn, s) for s in swap])
    r = run_try(dsn, rehearse_mode=True, role_prefix="w16s", tables=("shop.orders", "shop.refunds"))["rehearsal"]
    assert r["outcome"] == "REFUSED" and r["refusal"]["gate"] == GATE_TARGET_CHANGED, r
    assert r["refusal"]["tables"] == ["shop.orders", "shop.refunds"] and "install_ms" not in r


def test_w16_cd5b_unreadable_journal_size_is_unknown_not_empty(pg: EphemeralPostgres) -> None:
    """CD-5b: `pg_relation_size` answered NULL (or failed) and no row was counted, so the journal was reported empty and
    its warning suppressed; it is unknown now, and only a zero-byte, zero-page heap is empty."""
    with psycopg.connect(pg.superuser_dsn("postgres"), row_factory=dict_row) as c:  # inside a transaction, like the X-ray
        row = {"oid": 4294967295, "schema": "j", "name": "postings", "est_rows": 0, "live_tuples": 0, "relpages": 0}
        state = _journal_state(c, row)
        assert (state["non_empty"], state["bytes"]) == (None, None), state
        c.execute("CREATE TEMP TABLE w16_empty (x int)")
        oid = c.execute("SELECT 'w16_empty'::regclass::oid AS o").fetchone()["o"]
        assert _journal_state(c, {**row, "oid": oid})["non_empty"] is False
        c.rollback()


# ---------------------------------------------------------------------------
# CD-7: `plan` artifacts and --format
# ---------------------------------------------------------------------------

def test_w16_cd7_plan_outputs_never_overwrite_each_other_and_format_needs_from_lock(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """CD-7a: `--descriptor-out` was written before `-o` / `--out-dir` and then silently overwritten by them (exit 0).
    CD-7b: `--format flyway|goose|dbmate` without `--from-lock` was ignored (plain SQL, exit 0)."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "s.toml").write_text(preset_toml_text("external_actions"), encoding="utf-8")
    base = ("plan", "--spec", "s.toml")
    for extra, what in ((("--descriptor-out", "x.sql", "-o", "x.sql"), "--output"),
                        (("--descriptor-out", "d/03_schema.sql", "--out-dir", "d"), "03_schema.sql")):
        code, _, _ = run_cli(capsys, *base, *extra)
        assert code == f"error: refusing {what}: it names a file this run has already written (every output needs " \
                       "its own path)", code
    assert run_cli(capsys, *base, "--descriptor-out", "y.json", "-o", "z.sql")[0] == 0
    assert json.loads((tmp_path / "y.json").read_text(encoding="utf-8"))
    for extra in (("--format", "flyway"), ("--format", "goose", "--emit", "journal-ddl")):
        code, _, _ = run_cli(capsys, *base, *extra)
        assert code == "error: --format applies to a migration plan (pass --from-lock <pgcage.lock.json>)", code


# ---------------------------------------------------------------------------
# CD-8: MCP retry hint, Playground 503, TypeScript wide integers
# ---------------------------------------------------------------------------

def test_w16_cd8a_lost_commit_hint_names_operation_id_only_for_verbs() -> None:
    """CD-8a: a reader, `action_status` or `list_delegations` call whose COMMIT reply was lost told the caller to retry
    with the same operation_id, which those tools do not take."""
    srv = object.__new__(DescriptorMcpServer)

    def lost() -> dict[str, Any]:
        raise CommitOutcomeUnknown("commit outcome unknown")

    verb, other = (json.dumps(srv._guarded(lost, operation_id_replay=flag)) for flag in (True, False))
    assert "SAME operation_id" in verb and "operation_id" not in other and "same arguments" in other
    assert "list the current state" in json.dumps(srv._guarded(lost, idempotent=False))
    src = (REPO / "src" / "pgcage" / "v5_runtime.py").read_text(encoding="utf-8")
    assert 'return self._guarded(run, pool=pool, operation_id_replay=kind == "verb")' in src


def test_w16_cd8b_playground_drops_a_stale_state_on_503() -> None:
    """CD-8b: after a failed reset `/api/state` answers 503, but the UI kept the previous snapshot (lock PASS badge,
    live buttons); the reset-required panel shows only without a state."""
    html = (REPO / "src" / "pgcage" / "playground_ui.html").read_text(encoding="utf-8")
    assert "err.status = res.status;" in html
    assert html.count('catch (e2) { if (e2.status === 503) state = null;') == 2 and "keep previous state" not in html
    blank = html[html.index("function render() {"):html.index("renderTop();", html.index("function render() {"))]
    assert 'for (const id of ["chips", "cap", "kpis", "tabs"]) $(id).replaceChildren();' in blank


def test_w16_cd8c_parse_json_exact_reads_integers_wider_than_a_double(tmp_path: Path) -> None:
    """CD-8c: a JSON integer literal beyond a double's range reaches the reviver as Infinity, which `Number.isInteger`
    rejected before its digits were read: it came back as Infinity, not a bigint."""
    node = shutil.which("node")
    if node is None or not (REPO / "examples" / "ts-node" / "node_modules" / "pg").is_dir():
        pytest.skip("node and the ts-node example's node_modules are needed")
    probe = tmp_path / "probe.mts"
    probe.write_text(
        "const { parseJsonExact } = await import(process.argv[2]);\n"
        "const v = parseJsonExact(`{\"a\": ${'9'.repeat(401)}, \"b\": 1.5, \"c\": 1e400, \"d\": 9007199254740993}`);\n"
        "console.log(JSON.stringify([typeof v.a, String(v.a).length, v.b, String(v.c), typeof v.d]));\n",
        encoding="utf-8")
    url = (REPO / "examples" / "ts-node" / "agent_and_worker.ts").as_uri()
    out = subprocess.run([node, "--experimental-transform-types", "--no-warnings", str(probe), url],
                         capture_output=True, text=True, timeout=60, check=True).stdout
    assert json.loads(out) == ["bigint", 401, 1.5, "Infinity", "bigint"], out


# ---------------------------------------------------------------------------
# CD-4 / CD-9 / AB-7d / CD-5c: shipped text
# ---------------------------------------------------------------------------

def test_w16_shipped_text() -> None:
    """CD-4: the PgBouncer README said the Go examples use `QueryExecModeSimpleProtocol` (they use `QueryExecModeExec`)
    without warning that it puts the bearer token in SQL text. CD-9a: `fail_v1` returns NULL when nothing changed.
    CD-9b / AB-7d / CD-5c: no brittle index count, the primary check's one rolled-back XID, the card's upper bound."""
    readme = (REPO / "examples" / "pgbouncer" / "README.md").read_text(encoding="utf-8")
    assert "`QueryExecModeExec`), so they do not depend on this setting. Never use `QueryExecModeSimpleProtocol`" in readme
    assert "QueryExecModeSimpleProtocol` (never for bearer-token RPCs" in readme
    go = "".join(p.read_text(encoding="utf-8") for p in (REPO / "examples" / "go-pgx").glob("*.go"))
    assert "QueryExecModeExec" in go
    contract = (REPO / "docs" / "sql-contract.md").read_text(encoding="utf-8")
    assert "p_uncertain boolean DEFAULT true) -> text|null`" in contract and "or SQL `NULL` when no transition" in contract
    arch = (REPO / "ARCHITECTURE.md").read_text(encoding="utf-8")
    assert "nine ledger indexes" not in arch and "the ledger indexes" in arch
    assert "consumes no transaction ID" not in arch and "on a primary it consumes exactly one transaction ID" in arch
    assert "otherwise a conservative upper bound marked `exact: false`" in arch

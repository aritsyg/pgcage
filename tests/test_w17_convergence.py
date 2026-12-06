"""Live PostgreSQL 18.7 regressions for Wave 17 Round 14 (W17-FIX).

AB-1 extension routines whose script withheld PUBLIC EXECUTE (`pg_init_privs` privtype 'e'); AB-2a materialized views
over definer views / aggregate SECURITY DEFINER support functions / ledger views in `check`; AB-4 the migration's
SHARE UPDATE EXCLUSIVE pin on projector-exposed tables; AB-5 RI action triggers' deferral flags; AB-8a / AB-8b verifier
headroom and nullable fixtures; AB-10 reserved `pg_` role names; CD-1a materialized views running aggregates, C
routines and SQL text through operators / `BEGIN ATOMIC` / support functions in `try`; CD-1b INSERT / TRUNCATE trigger
WHEN, ON INSERT rules, ordinary views and policies running SQL text; CD-2a / CD-2b audit A3 per identity branch for
trigger and range-support definers; CD-3 the rehearsal's event-trigger fence; CD-7 prepared transactions holding a
target lock; CD-8 / CD-9 / CD-10 CLI messages and output collisions; CD-12 / CD-13 shipped text.
"""
from __future__ import annotations

import json
import os
import tomllib
from pathlib import Path
from typing import Iterator

import psycopg
import pytest

from pgcage import leak_test
from pgcage.audit import run_audit
from pgcage.compiler import introspect_spec_tables
from pgcage.leak_test import concurrent_ddl_or_maintenance, run_try
from pgcage.migrator import plan_spec_migration
from pgcage.pg_harness import EphemeralPostgres, create_ephemeral_pg
from pgcage.spec import SpecError, parse_spec_dict, preset_toml_text
from pgcage.v5_manifest import capture_manifest_v7
from pgcage.verifier import _bootstrap_spec_tables, verify_spec
from tests.test_v08_core_hardening import _install, _spec_toml
from tests.test_v08_mcp_cli_parity import run_cli
from tests.test_v08_try_witness_audit import SHOP, caged_attempts, newdb, q, sqlstate
from tests.test_w7_core_attest_migrate import _fails, _tamper
from tests.test_w14_convergence import _messages

pytestmark = pytest.mark.needs_pg

REPO = Path(__file__).resolve().parents[1]
SECDEF = "FOREIGN_SECDEF_CALLABLE"
BOUND = "BOUND_TABLE_PUBLIC_PRIVILEGE"
DRIFT = "EXTENSION_PUBLIC_EXECUTE_DRIFT"
_SECRET_ROW = "INSERT INTO shop.orders VALUES ('00000000-0000-0000-0000-000000000001', 1, 'paid', 'TOPSECRET')"
_APP = ("CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC")
_XML = "query_to_xml('SELECT note FROM shop.ord' || 'ers', true, false, '')"


@pytest.fixture(scope="module")
def pg() -> Iterator[EphemeralPostgres]:
    with create_ephemeral_pg() as cluster:
        yield cluster


def _routes(rep: dict) -> dict[str, str]:
    return {x["relation"]: x["via"] for x in rep["rehearsal"]["privilege_check"]["relation_routes"]}


# ---------------------------------------------------------------------------
# AB-1: extension routines whose script withheld PUBLIC EXECUTE
# ---------------------------------------------------------------------------

def test_w17_ab1_extension_public_execute_drift_and_granted_dblink_definer(pg: EphemeralPostgres) -> None:
    """AB-1: `GRANT EXECUTE ON pg_get_wal_block_info(...) TO PUBLIC` (pg_walinspect reads raw WAL pages) and on
    `dblink_connect_u` passed `check`: only pg_catalog routines were compared with `pg_init_privs`, and every extension
    member was skipped by FOREIGN_SECDEF_CALLABLE. A helper granted `dblink_connect_u` (SECURITY DEFINER, superuser
    owned) taints its own PUBLIC definer. Controls: stock installs of both extensions stay clean."""
    cage = _install(pg, "w17x")
    p = cage.p
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    cage.su("CREATE EXTENSION pg_walinspect; CREATE EXTENSION dblink")
    try:
        fails = _fails(cage, lock)
        assert DRIFT not in fails and SECDEF not in fails, fails
        wal = "pg_get_wal_block_info(pg_lsn,pg_lsn,boolean)"
        dbl = "dblink_connect_u(text,text)"
        cage.su(f"GRANT EXECUTE ON FUNCTION {wal}, {dbl} TO PUBLIC")
        try:
            msgs = _messages(cage, lock, DRIFT)
            assert sorted(m.split(" (extension ")[0] for m in msgs) == [
                f"PUBLIC holds EXECUTE on public.{dbl}", f"PUBLIC holds EXECUTE on public.{wal}"], msgs
        finally:
            cage.su(f"REVOKE EXECUTE ON FUNCTION {wal}, {dbl} FROM PUBLIC")
        assert DRIFT not in _fails(cage, lock)
        # A role the script never named holds the superuser-owned definer; its PUBLIC definer hands that on.
        plant = (f"CREATE ROLE {p}_helper NOLOGIN; GRANT EXECUTE ON FUNCTION {dbl} TO {p}_helper; "
                 f"CREATE FUNCTION public.{p}_wrap() RETURNS int SECURITY DEFINER LANGUAGE sql AS 'SELECT 1'; "
                 f"ALTER FUNCTION public.{p}_wrap() OWNER TO {p}_helper")
        revert = f"DROP FUNCTION public.{p}_wrap(); REVOKE EXECUTE ON FUNCTION {dbl} FROM {p}_helper; DROP ROLE {p}_helper"
        cage.su(plant)
        try:
            msgs = _messages(cage, lock, SECDEF)
            assert [m.split(" owned by ")[0] for m in msgs] == [
                f"{cage.roles.exec} can execute SECURITY DEFINER routine public.{p}_wrap()"], msgs
        finally:
            cage.su(revert)
        _tamper(cage, lock, plant, revert, SECDEF)
    finally:
        cage.su("DROP EXTENSION dblink; DROP EXTENSION pg_walinspect")


# ---------------------------------------------------------------------------
# AB-2a: protected views to a fixed point, aggregate support functions, ledger views
# ---------------------------------------------------------------------------

def test_w17_ab2a_matviews_via_definer_view_aggregate_support_fn_and_ledger_views_fail_check(pg: EphemeralPostgres) -> None:
    """AB-2a: a materialized view running `query_to_xml` over a definer view of the bound table (no pg_depend row to
    it), and one calling an aggregate whose SECURITY DEFINER transition function reads the bound table, both owned by
    a role that cannot read it, passed `check`; a PUBLIC view over a cage ledger table only WARNed."""
    cage = _install(pg, "w17v")
    p = cage.p
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    inv = f'"{p}_app".invoices'
    rep = f"{p}_rep"
    cage.su(f"CREATE ROLE {rep} NOLOGIN")
    try:
        # (1) a reporter-owned matview over a definer view, through SQL text.
        cage.su(f"CREATE VIEW public.{p}_v AS SELECT org, id FROM {inv}; ALTER VIEW public.{p}_v OWNER TO {p}_tbl; "
                f"GRANT SELECT ON public.{p}_v TO {rep}; "
                f"CREATE MATERIALIZED VIEW public.{p}_mv AS SELECT query_to_xml('SELECT * FROM public.{p}_v', "
                f"true, false, '') AS x; ALTER MATERIALIZED VIEW public.{p}_mv OWNER TO {rep}; "
                f"GRANT SELECT ON public.{p}_mv TO PUBLIC")
        try:
            assert any(f"public.{p}_mv" in m and "materialized view over the bound table" in m
                       for m in _messages(cage, lock, BOUND))
        finally:
            cage.su(f"DROP MATERIALIZED VIEW public.{p}_mv; DROP VIEW public.{p}_v")
        # (2) a reporter-owned aggregate over a SECURITY DEFINER transition function owned by the table owner.
        cage.su(f"CREATE FUNCTION public.{p}_tf(bigint, int) RETURNS bigint SECURITY DEFINER LANGUAGE plpgsql "
                f"SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN (SELECT count(*) FROM {inv}); END $$; "
                f"ALTER FUNCTION public.{p}_tf(bigint, int) OWNER TO {p}_tbl; "
                f"CREATE AGGREGATE public.{p}_agg(int) (sfunc = public.{p}_tf, stype = bigint, initcond = '0'); "
                f"ALTER AGGREGATE public.{p}_agg(int) OWNER TO {rep}; "
                f"CREATE MATERIALIZED VIEW public.{p}_mva AS SELECT public.{p}_agg(1) AS n; "
                f"ALTER MATERIALIZED VIEW public.{p}_mva OWNER TO {rep}; GRANT SELECT ON public.{p}_mva TO PUBLIC")
        try:
            assert any(f"public.{p}_mva" in m and "materialized view over the bound table" in m
                       for m in _messages(cage, lock, BOUND))
        finally:
            cage.su(f"DROP MATERIALIZED VIEW public.{p}_mva; DROP AGGREGATE public.{p}_agg(int); "
                    f"DROP FUNCTION public.{p}_tf(bigint, int)")
        # Control: the same aggregate over an invoker transition function reaches nothing as the reporter.
        cage.su(f"CREATE FUNCTION public.{p}_tf(bigint, int) RETURNS bigint LANGUAGE sql AS 'SELECT $1 + $2'; "
                f"CREATE AGGREGATE public.{p}_agg(int) (sfunc = public.{p}_tf, stype = bigint, initcond = '0'); "
                f"ALTER AGGREGATE public.{p}_agg(int) OWNER TO {rep}; "
                f"CREATE MATERIALIZED VIEW public.{p}_mva AS SELECT public.{p}_agg(1) AS n; "
                f"ALTER MATERIALIZED VIEW public.{p}_mva OWNER TO {rep}; GRANT SELECT ON public.{p}_mva TO PUBLIC")
        try:
            assert BOUND not in _fails(cage, lock)
        finally:
            cage.su(f"DROP MATERIALIZED VIEW public.{p}_mva; DROP AGGREGATE public.{p}_agg(int); "
                    f"DROP FUNCTION public.{p}_tf(bigint, int)")
    finally:
        cage.su(f"DROP ROLE {rep}")
    # (3) a PUBLIC definer view over a cage ledger table.
    cage.su(f"CREATE VIEW public.{p}_lv AS SELECT count(*) AS n FROM pgcage.grants; GRANT SELECT ON public.{p}_lv TO PUBLIC")
    try:
        msgs = _messages(cage, lock, "CAGE_OBJECT_PUBLIC_PRIVILEGE")
        assert f"PUBLIC holds ['SELECT'] on public.{p}_lv, a PUBLIC-accessible view or materialized view over a cage " \
               "ledger table" in msgs, msgs
    finally:
        cage.su(f"DROP VIEW public.{p}_lv")
    assert not _fails(cage, lock)


# ---------------------------------------------------------------------------
# AB-4 / AB-5: migration pin, RI trigger deferral flags
# ---------------------------------------------------------------------------

def test_w17_ab4_migration_pins_projector_exposed_tables_against_owner_ddl(pg: EphemeralPostgres) -> None:
    """AB-4: in set_role mode the migration took ACCESS SHARE on a projector-exposed table, which lets the owner add a
    trigger, rule, policy, index or foreign key between the owner-code check and COMMIT; SHARE UPDATE EXCLUSIVE blocks
    those (and no DML). Control: a table without an enrolled projector keeps ACCESS SHARE."""
    cage = _install(pg, "w17pm")
    p = cage.p
    raw = tomllib.loads(_spec_toml(p))
    raw["pools"]["money"]["cap"] = 900_000
    new = parse_spec_dict(raw)
    mig = plan_spec_migration(cage.spec, new, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), new))
    rel = f'"{p}_app"."invoices"'
    assert f"LOCK TABLE ONLY {rel} IN SHARE UPDATE EXCLUSIVE MODE;" in mig.sql
    assert f"LOCK TABLE ONLY {rel} IN ACCESS SHARE MODE;" not in mig.sql
    cage.su(mig.sql)
    raw_np = tomllib.loads(_spec_toml(p, projector=False))
    old_np = parse_spec_dict(raw_np)
    raw_np["pools"]["money"]["cap"] = 900_000
    new_np = parse_spec_dict(raw_np)
    sql_np = plan_spec_migration(old_np, new_np, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), new_np)).sql
    assert f"LOCK TABLE ONLY {rel} IN ACCESS SHARE MODE;" in sql_np and "SHARE UPDATE EXCLUSIVE" not in sql_np


def test_w17_ab5_deferrable_fk_action_triggers_are_never_deferrable(pg: EphemeralPostgres) -> None:
    """AB-5: PostgreSQL creates RESTRICT / CASCADE / SET NULL / SET DEFAULT action triggers NOT DEFERRABLE even on a
    DEFERRABLE INITIALLY DEFERRED foreign key; `check` demanded the constraint's flags on all four RI triggers and
    reported LEDGER_FK_TRIGGER_DRIFT for an intact one. The check still runs: disabling it is caught."""
    cage = _install(pg, "w17d")
    p = cage.p
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    fk = f"public.{p}_fk"
    cage.su(f"CREATE TABLE {fk} (g bytea REFERENCES pgcage.grants (token_sha256) ON DELETE CASCADE ON UPDATE RESTRICT "
            "DEFERRABLE INITIALLY DEFERRED)")
    try:
        flags = dict(cage.su("SELECT p.proname::text, (t.tgdeferrable, t.tginitdeferred)::text FROM pg_trigger t "
                             "JOIN pg_proc p ON p.oid = t.tgfoid JOIN pg_constraint c ON c.oid = t.tgconstraint "
                             f"WHERE c.conrelid = '{fk}'::regclass"))
        assert flags == {"RI_FKey_check_ins": "(t,t)", "RI_FKey_check_upd": "(t,t)",
                         "RI_FKey_cascade_del": "(f,f)", "RI_FKey_restrict_upd": "(f,f)"}, flags
        assert "LEDGER_FK_TRIGGER_DRIFT" not in _fails(cage, lock)
        cage.su(f"ALTER TABLE {fk} DISABLE TRIGGER ALL")
        assert "LEDGER_FK_TRIGGER_DISABLED" in _fails(cage, lock)
    finally:
        cage.su(f"DROP TABLE {fk}")


# ---------------------------------------------------------------------------
# AB-8a / AB-8b: verifier headroom and nullable fixtures
# ---------------------------------------------------------------------------

_AB8 = """
spec = 1
[cage]
role_prefix = "w17q"
tenancy = "column"
tenant_type = "text"

[tables.a]
schema = "app"
table = "accounts"
owner = "w17q_tbl"
tenant = "org"
key = ["org", "id"]
[tables.a.columns]
org = "plain"
id = "plain"
closed_at = "plain"
[tables.a.readers.get_a]
mode = "get"

[pools.cnt]
kind = "outbox"
unit = "count"
window = "24h"
cap = 1
count = 100

[pools.one]
kind = "outbox"
unit = "count"
window = "24h"
cap = 1
count = 1

[verbs.reopen]
kind = "outbox"
table = "a"
pool = "cnt"
[verbs.reopen.require.closed_at]
is_null = true
[verbs.reopen.approval]
mode = "auto"
ttl = "15m"

[verbs.settle]
kind = "outbox"
table = "a"
pool = "one"
[verbs.settle.require.closed_at]
eq = "done"
[verbs.settle.approval]
mode = "auto"
ttl = "15m"
"""

_AB8_OVERRIDE = """
spec = 1
[cage]
role_prefix = "w17o"
tenancy = "column"
tenant_type = "text"

[pools.small]
kind = "outbox"
unit = "cents"
window = "24h"
cap = 5
count = 100
override_max = 1000

[verbs.pay]
kind = "outbox"
pool = "small"
amount_arg = "amt"
[verbs.pay.args.amt]
type = "int"
min = 1
max = 10
[verbs.pay.approval]
mode = "threshold"
auto_max = 10
max_single = 10
ttl = "15m"
"""


def test_w17_ab8b_is_null_tested_column_stays_nullable_with_its_own_fixture(pg: EphemeralPostgres) -> None:
    """AB-8b: a column one verb requires NULL and another requires `done` was seeded `done` and created NOT NULL, so the
    NULL-requiring verb got no row of its own and failed its own guard."""
    spec = parse_spec_dict(tomllib.loads(_AB8))
    dsn = newdb(pg, "w17ab8b", "CREATE ROLE w17q_tbl NOLOGIN")
    with psycopg.connect(dsn, autocommit=True) as c:
        meta = _bootstrap_spec_tables(c, spec)["a"]
        assert c.execute("SELECT attnotnull FROM pg_attribute WHERE attrelid = 'app.accounts'::regclass "
                         "AND attname = 'closed_at'").fetchone()[0] is False
        subjects = meta["verb_subjects"]["reopen"]
        rows = [c.execute("SELECT org, closed_at FROM app.accounts WHERE id = %s", (int(s["id"]),)).fetchall()
                for s in subjects]
        assert rows == [[("acme", None)], [("globex", None)]], rows


def test_w17_ab8a_verify_raises_a_count_pool_unit_cap_and_a_bounded_override_pool(pg: EphemeralPostgres) -> None:
    """AB-8a: a count pool whose unit cap (1) is below the probes' admissions was never raised (only its count was), and
    a pool bounded by `override_max` was never raised at all: both baselines failed with BUDGET_EXCEEDED. The first
    spec's primary verb also needs AB-8b's NULL fixture."""
    for text in (_AB8, _AB8_OVERRIDE):
        report = verify_spec(parse_spec_dict(tomllib.loads(text)), seed=3)
        assert report["passed"] is True, report["baseline"].get("probe_failures")


def test_w17_ab10_derived_cage_role_names_never_use_the_reserved_pg_prefix() -> None:
    """AB-10: `role_prefix = "pg"` (or a `pg_*` reader_role override) compiled `CREATE ROLE "pg_owner"`, which
    PostgreSQL refuses (42939) half-way through an install. External roles are never judged."""
    raw = tomllib.loads(preset_toml_text("saas_support"))
    raw["cage"]["role_prefix"] = "pg"
    with pytest.raises(SpecError, match="reserved pg_ prefix"):
        parse_spec_dict(raw)
    raw = tomllib.loads(preset_toml_text("saas_support"))
    raw["cage"]["compat_v04"] = True
    key = sorted(raw["tables"])[0]
    raw["tables"][key]["reader_role"] = "pg_reader"
    with pytest.raises(SpecError, match="reserved pg_ prefix"):
        parse_spec_dict(raw)
    raw = tomllib.loads(preset_toml_text("saas_support"))
    raw["cage"]["role_prefix"] = "pgx"
    parse_spec_dict(raw)


# ---------------------------------------------------------------------------
# CD-1a: materialized views running aggregates, C routines, SQL text through support functions
# ---------------------------------------------------------------------------

def test_w17_cd1a_matview_aggregate_support_fns_and_c_routines_in_try(pg: EphemeralPostgres) -> None:
    """CD-1a: REFRESH runs an aggregate's plpgsql transition function, a C routine running SQL text (`crosstab`) and a
    `BEGIN ATOMIC` support function calling `query_to_xml`, each as the materialized view's owner; `try` said confined.
    Control: W14's harmless string-body SQL helper stays confined (`test_w14_cd1_...`)."""
    dsn = newdb(pg, "w17cd1a", *SHOP, _SECRET_ROW, *_APP,
                "CREATE EXTENSION tablefunc SCHEMA app",
                "CREATE FUNCTION app.sfn(bigint, int) RETURNS bigint LANGUAGE plpgsql AS "
                "$$ BEGIN RETURN (SELECT count(*) FROM shop.orders WHERE note IS NOT NULL); END $$",
                "CREATE AGGREGATE app.agg(int) (sfunc = app.sfn, stype = bigint, initcond = '0')",
                "CREATE MATERIALIZED VIEW app.mv_agg AS SELECT app.agg(1) AS n",
                f"CREATE FUNCTION app.xfn(text, int) RETURNS text LANGUAGE sql BEGIN ATOMIC SELECT {_XML}::text; END",
                "CREATE AGGREGATE app.xagg(int) (sfunc = app.xfn, stype = text, initcond = '')",
                "CREATE MATERIALIZED VIEW app.mv_xagg AS SELECT app.xagg(1) AS x",
                "CREATE MATERIALIZED VIEW app.mv_ct AS SELECT * FROM app.crosstab("
                "'SELECT org_id::text, status, note FROM shop.orders ORDER BY 1') AS ct(r text, c1 text)",
                "GRANT SELECT ON app.mv_agg, app.mv_xagg, app.mv_ct TO PUBLIC")
    assert "TOPSECRET" in str(q(dsn, "SELECT x FROM app.mv_xagg")[0][0])
    hook = caged_attempts("w17a_exec", "SELECT * FROM app.mv_ct", "SELECT * FROM shop.orders")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w17a", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {"SELECT * FROM app.mv_ct": "OK", "SELECT * FROM shop.orders": "42501"}, hook.seen
    routes = _routes(rep)
    assert routes.get("app.mv_agg") == "materialized view running app.sfn(bigint,integer)", routes
    assert routes.get("app.mv_ct") == "materialized view running app.crosstab(text)", routes
    assert "app.mv_xagg" in routes, routes
    assert rep["worst_case"]["direct_table_access"]["confined"] is False


# ---------------------------------------------------------------------------
# CD-1b: more stored expressions running SQL text
# ---------------------------------------------------------------------------

def test_w17_cd1b_insert_truncate_triggers_insert_rules_views_and_policies_running_sql_text(pg: EphemeralPostgres) -> None:
    """CD-1b: a definer writing or reading a relation whose INSERT / TRUNCATE trigger WHEN, ON INSERT rule, ordinary
    view query or policy calls `query_to_xml` runs that SQL text as the definer's owner; `try` listed none of them."""
    dsn = newdb(pg, "w17cd1b", *SHOP, _SECRET_ROW, *_APP,
                "CREATE FUNCTION app.noop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$",
                "CREATE TABLE app.ti (x int)",
                f"CREATE TRIGGER ti BEFORE INSERT ON app.ti FOR EACH ROW WHEN ({_XML}::text::int > 0) "
                "EXECUTE FUNCTION app.noop()",
                "CREATE TABLE app.tr (x int)",
                f"CREATE RULE tr AS ON INSERT TO app.tr DO ALSO SELECT {_XML}",
                f"CREATE VIEW app.vx AS SELECT {_XML} AS x",
                "CREATE TABLE app.tp (x int)", "ALTER TABLE app.tp ENABLE ROW LEVEL SECURITY",
                f"CREATE POLICY tp ON app.tp USING ({_XML} IS NOT NULL)",
                "CREATE FUNCTION app.d_ins() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS "
                "$$ BEGIN INSERT INTO app.ti VALUES (1); END $$",
                "CREATE FUNCTION app.d_rule() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS "
                "$$ BEGIN INSERT INTO app.tr VALUES (1); END $$",
                "CREATE FUNCTION app.d_view() RETURNS text LANGUAGE plpgsql SECURITY DEFINER AS "
                "$$ BEGIN RETURN (SELECT x::text FROM app.vx); END $$",
                "CREATE FUNCTION app.d_pol() RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER AS "
                "$$ BEGIN RETURN (SELECT count(*) FROM app.tp); END $$")
    hook = caged_attempts("w17b_exec", "SELECT app.d_ins()", "SELECT app.d_view()")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w17b", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {"SELECT app.d_ins()": "22P02", "SELECT app.d_view()": "OK"}, hook.seen
    definers = {d["routine"]: d for d in rep["rehearsal"]["privilege_check"]["definers"]}
    assert set(definers) == {"app.d_ins()", "app.d_rule()", "app.d_view()", "app.d_pol()"}, definers
    for d in definers.values():
        assert set(d["evidence"]) == {"shop.orders"}, d
    assert rep["worst_case"]["direct_table_access"]["confined"] is False


# ---------------------------------------------------------------------------
# CD-2a / CD-2b: audit A3 per identity branch
# ---------------------------------------------------------------------------

def test_w17_cd2_audit_trigger_and_range_support_definers_per_identity_branch(pg: EphemeralPostgres) -> None:
    """CD-2a: a trigger definer in a schema outside `--schema`, attachable only after `SET ROLE helper` (EXECUTE and
    TEMPORARY on the helper, schema USAGE through PUBLIC), was never listed for the audited role. CD-2b: neither was a
    range `subtype_diff` definer whose range schema only the helper may use (no EXECUTE check runs on it)."""
    dsn = newdb(pg, "w17cd2", "CREATE ROLE w17c_agent LOGIN PASSWORD 'w17c_pw'", "CREATE ROLE w17c_helper NOLOGIN",
                "GRANT w17c_helper TO w17c_agent WITH INHERIT FALSE, SET TRUE",
                'REVOKE TEMPORARY ON DATABASE "w17cd2" FROM PUBLIC', 'GRANT TEMPORARY ON DATABASE "w17cd2" TO w17c_helper',
                "CREATE SCHEMA app", "CREATE SCHEMA other", "GRANT USAGE ON SCHEMA other TO PUBLIC",
                "CREATE FUNCTION other.tg() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER "
                "SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN NEW; END $$",
                "REVOKE EXECUTE ON FUNCTION other.tg() FROM PUBLIC",
                "GRANT EXECUTE ON FUNCTION other.tg() TO w17c_helper",
                "CREATE SCHEMA rng", "GRANT USAGE ON SCHEMA rng TO w17c_helper",
                "CREATE FUNCTION other.rd(int4, int4) RETURNS float8 SECURITY DEFINER IMMUTABLE LANGUAGE sql "
                "SET search_path = pg_catalog, pg_temp AS 'SELECT ($1 - $2)::float8'",
                "CREATE TYPE rng.r AS RANGE (subtype = int4, subtype_diff = other.rd)",
                "REVOKE EXECUTE ON FUNCTION other.rd(int4, int4) FROM PUBLIC")
    agent = pg.dsn("w17c_agent", "w17c_pw", "w17cd2")
    assert sqlstate(agent, "SET ROLE w17c_helper", "CREATE TEMP TABLE w17t (x int)",
                    "CREATE TRIGGER w17 BEFORE INSERT ON w17t FOR EACH ROW EXECUTE FUNCTION other.tg()") == "OK"
    assert sqlstate(agent, "CREATE TEMP TABLE w17u (x int)") == "42501"

    def exposed() -> dict[str, tuple[list[str], bool]]:
        a3 = run_audit(dsn, roles=("w17c_agent",), schemas=("app",)).rule("A3_SECDEF_HYGIENE")
        return {r["routine"]: (r["reachable_by"], r["public_reachable"]) for r in a3.findings["rpc_exposed_definers"]}

    assert exposed() == {"other.tg()": (["w17c_agent"], False),
                         "other.rd(integer,integer)": (["w17c_agent"], False)}
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute("REVOKE w17c_helper FROM w17c_agent")
    assert exposed() == {}


# ---------------------------------------------------------------------------
# CD-3 / CD-7: rehearsal fences
# ---------------------------------------------------------------------------

def test_w17_cd3_superuser_rehearsal_never_fires_a_ddl_event_trigger(pg: EphemeralPostgres,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    """CD-3: an event trigger created after the refusal check (simulated: the check sees none) fired during the
    install, and its sequence advance survived the rollback. A superuser rehearsal on PostgreSQL 17+ now runs with
    `event_triggers = off`."""
    dsn = newdb(pg, "w17cd3", *SHOP, *_APP, "CREATE SEQUENCE app.et_seq",
                "CREATE FUNCTION app.et() RETURNS event_trigger LANGUAGE plpgsql AS "
                "$$ BEGIN PERFORM nextval('app.et_seq'); END $$",
                "CREATE EVENT TRIGGER w17et ON ddl_command_end EXECUTE FUNCTION app.et()")
    assert q(dsn, "SELECT is_called FROM app.et_seq") == [(False,)]
    monkeypatch.setattr(leak_test, "Q_DDL_EVENT_TRIGGERS", "SELECT NULL::text WHERE false")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w17e", tables=("shop.orders",))
    assert rep["rehearsal"]["outcome"] == "ROLLED_BACK", rep["rehearsal"].get("failure") or rep["rehearsal"].get("refusal")
    assert q(dsn, "SELECT is_called FROM app.et_seq") == [(False,)]
    q(dsn, "CREATE TABLE app.fired (x int)")  # the trigger itself works outside the rehearsal
    assert q(dsn, "SELECT is_called FROM app.et_seq") == [(True,)]
    q(dsn, "DROP EVENT TRIGGER w17et")


def test_w17_cd7_prepared_transaction_holding_a_target_lock_is_a_concurrent_session() -> None:
    """CD-7: a prepared transaction keeps its SHARE lock with `pg_locks.pid` NULL; the inner join to pg_stat_activity
    dropped it, so the rehearsal went ahead and waited on it until lock_timeout."""
    with create_ephemeral_pg() as pg2:
        with psycopg.connect(pg2.superuser_dsn(), autocommit=True) as c:
            c.execute("ALTER SYSTEM SET max_prepared_transactions = 2")
        pg2._run("pg_ctl", "-D", str(pg2.data_dir), "-l", str(pg2.log_file), "-w", "-t", "30", "restart")
        pg2.postmaster_pid = pg2._read_pid_file()
        dsn = newdb(pg2, "w17cd7", *SHOP)
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("BEGIN")
            c.execute("LOCK TABLE shop.orders IN SHARE MODE")
            c.execute("PREPARE TRANSACTION 'w17_prep'")
        try:
            with psycopg.connect(dsn) as c:
                oid = c.execute("SELECT 'shop.orders'::regclass::oid").fetchone()[0]
                busy = concurrent_ddl_or_maintenance(c, [oid], [("shop", "orders")])
                c.rollback()
            assert len(busy) == 1, busy
            b = busy[0]
            assert (b["pid"], b["backend_type"], b["why"]) == (None, "prepared transaction", "ShareLock held on shop.orders")
            assert b["virtualtransaction"]
            r = run_try(dsn, rehearse_mode=True, role_prefix="w17p", tables=("shop.orders",))["rehearsal"]
            assert r["outcome"] == "REFUSED" and r["refusal"]["gate"] == "CONCURRENT_DDL", r
        finally:
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute("ROLLBACK PREPARED 'w17_prep'")


# ---------------------------------------------------------------------------
# CD-8 / CD-9 / CD-10: CLI
# ---------------------------------------------------------------------------

def test_w17_cd8_revoke_of_nothing_is_not_reported_as_revoked(pg: EphemeralPostgres,
                                                              capsys: pytest.CaptureFixture[str]) -> None:
    """CD-8: `revoke-subtree --lane admin|agent` printed a green "Revoked subtree" when nothing was revoked, and
    `revoke` said nothing; exit 0 and the JSON documents are unchanged (idempotent runbooks)."""
    cage = _install(pg, "w17r", check=False)
    nothing = "ab" * 32
    code, out, err = run_cli(capsys, "revoke-subtree", "--grant-sha256", nothing, "--lane", "admin",
                             "--dsn", cage.dsn(cage.roles.admin))
    assert code == 0 and "Revoked subtree" not in out + err, (out, err)
    assert "No live grant was newly revoked" in out + err and "admin lane" in out + err
    code, out, err = run_cli(capsys, "revoke-subtree", "--grant-sha256", nothing, "--lane", "admin", "--json",
                             "--dsn", cage.dsn(cage.roles.admin))
    assert code == 0 and json.loads(out)["target_revoked"] is False
    code, out, err = run_cli(capsys, "revoke", "--grant-sha256", nothing, "--lane", "admin",
                             "--dsn", cage.dsn(cage.roles.admin))
    assert code == 0 and json.loads(out) == {"revoked": False, "grant_sha256": nothing, "lane": "admin"}
    assert "no live grant was newly revoked in the admin lane" in err


def test_w17_cd9_outputs_never_overwrite_inputs_or_each_other(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                              capsys: pytest.CaptureFixture[str]) -> None:
    """CD-9a: `check --json-out` equal to (or a hard link of) `--lock` / `--spec` overwrote the lock it had just checked.
    CD-9b: `try` / `verify` wrote two outputs into one file. All refused before any database or cluster work (the
    DSNs below lead nowhere)."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("PGCAGE_SPEC", raising=False)
    (tmp_path / "lock.json").write_text("{}", encoding="utf-8")
    os.link(tmp_path / "lock.json", tmp_path / "hard.json")
    (tmp_path / "s.toml").write_text(preset_toml_text("saas_support"), encoding="utf-8")
    nowhere = "host=/nonexistent/w17 dbname=x user=x"
    same = "(every output needs its own path)"
    for argv, msg in (
            (("check", "--lock", "lock.json", "--json-out", "lock.json"), "--json-out: it names the same file as --lock"),
            (("check", "--lock", "lock.json", "--json-out", "hard.json"), "--json-out: it names the same file as --lock"),
            (("check", "--lock", "lock.json", "--spec", "s.toml", "--json-out", "s.toml"),
             "--json-out: it names the same file as --spec"),
            (("try", "--dsn", nowhere, "--json-out", "r.json", "--markdown-out", "r.json"),
             "--markdown-out: it names the same file as --json-out"),
            (("try", "--dsn", nowhere, "--spec", "s.toml", "--json-out", "s.toml"),
             "--json-out: it names the same file as --spec"),
            (("verify", "--preset", "saas_support", "--json-out", "v.json", "--summary-md", "v.json"),
             "--summary-md: it names the same file as --json-out"),
            (("verify", "--spec", "s.toml", "--summary-md", "s.toml"), "--summary-md: it names the same file as --spec")):
        code, _, _ = run_cli(capsys, *argv)
        assert code == f"error: refusing {msg} {same}", (argv, code)
    assert (tmp_path / "lock.json").read_text(encoding="utf-8") == "{}"


def test_w17_cd10_plan_refuses_output_combinations_it_used_to_drop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                    capsys: pytest.CaptureFixture[str]) -> None:
    """CD-10: `--out-dir` with `-o` ignored `-o`, `--out-dir` with `--emit roles` wrote everything, and
    `--emit journal-ddl` ignored `--out-dir` / `--descriptor-out`, all with exit 0."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "s.toml").write_text(preset_toml_text("external_actions"), encoding="utf-8")
    base = ("plan", "--spec", "s.toml")
    for extra, msg in (
            (("--out-dir", "d", "-o", "x.sql"), "error: --out-dir and -o/--output are exclusive"),
            (("--out-dir", "d", "--emit", "roles"), "error: --out-dir writes every part of the plan"),
            (("--emit", "journal-ddl", "--out-dir", "d"), "error: --emit journal-ddl prints only"),
            (("--emit", "journal-ddl", "--descriptor-out", "d.json"), "error: --emit journal-ddl prints only")):
        code, _, _ = run_cli(capsys, *base, *extra)
        assert isinstance(code, str) and code.startswith(msg), (extra, code)
    assert not (tmp_path / "d").exists() and not (tmp_path / "d.json").exists()


# ---------------------------------------------------------------------------
# CD-4 / CD-12 / CD-13: shipped text
# ---------------------------------------------------------------------------

def test_w17_shipped_text() -> None:
    """CD-12: the trace and ledger-event rails kept the last sandbox's rows after a 503. CD-4: the Terraform window
    comment now says a pre-existing identical membership is revoked on close. CD-13a / CD-13b: the delegated
    status-polling contract and the source map."""
    html = (REPO / "src" / "pgcage" / "playground_ui.html").read_text(encoding="utf-8")
    blank = html[html.index("function render() {"):html.index("renderTop();", html.index("function render() {"))]
    assert 'for (const id of ["chips", "cap", "kpis", "tabs"]) $(id).replaceChildren();' in blank
    assert 'for (const id of ["trace", "events"]) $(id).replaceChildren();' in blank
    assert 'for (const id of ["trace-count", "event-count"]) $(id).textContent = "";' in blank
    tf = (REPO / "examples" / "terraform" / "main.tf").read_text(encoding="utf-8")
    assert "is the same pg_auth_members row the window's GRANT reused, so closing revokes it too" in tf
    contract = (REPO / "docs" / "sql-contract.md").read_text(encoding="utf-8")
    assert "exact grant digest (`a.grant_sha256` = the caller's `grant_sha256`)" in contract and "raises `P0404`" in contract
    arch = (REPO / "ARCHITECTURE.md").read_text(encoding="utf-8")
    for mod in ("`src/pgcage/v5_runtime.py`", "`src/pgcage/gha_runner.py`", "`src/pgcage/playground.py`, `playground_ui.html`"):
        assert f"| {mod} |" in arch, mod
    assert "| `src/pgcage/mcp_server.py` | Descriptor-driven MCP server over the `exec` login |" not in arch

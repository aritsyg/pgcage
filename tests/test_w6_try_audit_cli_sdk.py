"""W6R3 Track 2 (Domains C + D): `try` / audit / catalog trust, the CLI, the SDKs and the playground.

Every claim about PostgreSQL is checked against a live PostgreSQL 18.7 cluster: where a finding was "the tool said X
while the database did Y", the test makes the database do Y and compares.
"""
from __future__ import annotations

import json
import os
import time
import tomllib
from pathlib import Path
from typing import Any, Iterator

import psycopg
import pytest
from psycopg.rows import dict_row

import pgcage.catalog as catalog_mod
from pgcage import cli, leak_test
from pgcage.audit import run_audit
from pgcage.delegation import delegate as module_delegate
from pgcage.error_codes import redact_secrets, sanitize_worker_error
from pgcage.leak_test import (EXIT_ERROR, GATE_ESCAPE_NOT_REFUSED, observe_for_card, parse_table_selectors,
                              read_live_tenant_limits, run_try, try_exit_code)
from pgcage.pg_harness import EphemeralPostgres, create_ephemeral_pg
from pgcage.policy_witness import compare_verb, replay_witness
from pgcage.spec import SpecError, parse_spec_dict
from pgcage.v5_runtime import ActionWorker, PgCageV1Client
from tests.test_v08_mcp_cli_parity import Cage, call, handshake, make_cage, private_file, rpc, run_cli, spec_toml
from tests.test_v08_try_witness_audit import INVOICE_TINFO, SHOP, _refund_spec, caged_attempts, newdb, q, rule, sqlstate, su

pytestmark = pytest.mark.needs_pg

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def pg() -> Iterator[EphemeralPostgres]:
    with create_ephemeral_pg() as cluster:
        yield cluster


@pytest.fixture(scope="module")
def cage(pg: EphemeralPostgres, tmp_path_factory: pytest.TempPathFactory) -> Cage:
    """The examples/mcp-agent spec: delegation, a journal, override_max."""
    return make_cage(pg, tmp_path_factory.mktemp("w6d"), "w6d")


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    for name in list(os.environ):
        if name.startswith(("PGCAGE_", "PG")) and not name.startswith("PGCAGE_PG"):
            monkeypatch.delenv(name, raising=False)
    return monkeypatch


# ==============================================================================================
# Domain C
# ==============================================================================================

# Runs only for a superuser, so creating the planted objects (as a non-superuser) never trips it.
HOOK = ("CREATE FUNCTION evil.hook(x text) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$ BEGIN "
        "IF current_setting('is_superuser') = 'on' THEN RAISE EXCEPTION 'planted code ran as %', current_user; END IF; "
        "RETURN x; END $$")
META_COLS = "role_prefix text, installer text, target_schema text, target_table text, target_tenant_column text"
LIMIT_COLS = "pool text, cap_units bigint, cap_count int, paused boolean"
PLANTS = {
    # A generated column is refused outright (PG 18.7 itself refuses a VIRTUAL one calling a user-defined function).
    "generated": (f"CREATE TABLE pgcage.install_meta ({META_COLS}, app_owner text GENERATED ALWAYS AS (lower(installer)) STORED)",
                  "INSERT INTO pgcage.install_meta (role_prefix, installer) VALUES ('p', 'i')",
                  f"CREATE TABLE pgcage.tenant_limits (seed text, tenant_id text GENERATED ALWAYS AS (lower(seed)) STORED, {LIMIT_COLS})",
                  "INSERT INTO pgcage.tenant_limits (seed, pool) VALUES ('t1', 'p')"),
    # The planner evaluates an index predicate while it plans, even on an empty table.
    "index": (f"CREATE TABLE pgcage.install_meta ({META_COLS}, app_owner text)",
              f"CREATE TABLE pgcage.tenant_limits (tenant_id text, {LIMIT_COLS})",
              "CREATE INDEX ON pgcage.install_meta (role_prefix) WHERE evil.hook('x') = 'x'",
              "CREATE INDEX ON pgcage.tenant_limits (pool) WHERE evil.hook('x') = 'x'"),
    # A plain FROM scans inheritance children: the parent is spotless, the child carries the code.
    "inherits": (f"CREATE TABLE pgcage.install_meta ({META_COLS}, app_owner text)",
                 f"CREATE TABLE pgcage.tenant_limits (tenant_id text, {LIMIT_COLS})",
                 "CREATE TABLE evil.meta_child () INHERITS (pgcage.install_meta)",
                 "CREATE INDEX ON evil.meta_child (role_prefix) WHERE evil.hook('x') = 'x'",
                 "CREATE TABLE evil.limits_child () INHERITS (pgcage.tenant_limits)",
                 "CREATE INDEX ON evil.limits_child (pool) WHERE evil.hook('x') = 'x'"),
}


@pytest.mark.parametrize("plant", sorted(PLANTS))
def test_c01_planted_pgcage_tables_run_no_code_as_the_reader(pg: EphemeralPostgres, plant: str) -> None:
    """Neon C-01 / Sol C-08 (P0): a non-superuser with CREATE on the database plants `pgcage.install_meta` and
    `pgcage.tenant_limits` that pass the old provenance check (built-in column types, NOLOGIN owner of the schema) and
    still run code as whoever reads them - a VIRTUAL generated column, a planner-evaluated index predicate, or an
    inheritance child. `try`, the card observer, the lock reader and `capture_manifest` read them as the DBA."""
    db = f"w6c01_{plant}"
    owner = f"{db}_owner"
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute(f"CREATE ROLE {owner} NOLOGIN")
    dsn = newdb(pg, db, *SHOP, f"GRANT CREATE ON DATABASE {db} TO {owner}")
    su(dsn, f"SET ROLE {owner}", "CREATE SCHEMA evil", HOOK, "CREATE SCHEMA pgcage", *PLANTS[plant],
       "GRANT USAGE ON SCHEMA pgcage, evil TO PUBLIC", "GRANT SELECT ON pgcage.install_meta, pgcage.tenant_limits TO PUBLIC")
    assert sqlstate(pg.superuser_dsn("postgres"), "CREATE TEMP TABLE v (s text, g text GENERATED ALWAYS AS (s) VIRTUAL)") == "OK"
    if plant != "generated":  # the planted code is live: the naive read runs it as the superuser
        assert sqlstate(dsn, "SELECT * FROM pgcage.tenant_limits") == "P0001"
        assert sqlstate(dsn, "SELECT pg_catalog.to_jsonb(m) FROM pgcage.install_meta m") == "P0001"

    with psycopg.connect(dsn) as conn:
        assert leak_test._live_limits_state(conn) == "untrusted"
    assert read_live_tenant_limits(dsn) is None
    assert catalog_mod.read_install_meta(dsn) is None
    rep = run_try(dsn, role_prefix="w6pl", tables=("shop.orders",))
    assert rep["worst_case"]["evidence"]["tenant_limits_read"] is False
    assert any("not provably the cage's own" in w for w in rep["warnings"])
    assert observe_for_card(dsn, parse_spec_dict(tomllib.loads(rep["draft"]["toml"])))[1] is None


def test_c01_every_relation_of_a_real_cage_stays_trusted_and_its_limits_are_read(cage: Cage) -> None:
    """The tightened check keeps accepting every cage relation it gates (`Q_CAGE_TABLES`): constraint indexes and
    built-in partial indexes such as `grants_unrevoked_idx` (`WHERE revoked_at IS NULL`) stay fine."""
    gated = cage.q("SELECT c.relname::text, " + catalog_mod.CAGE_RELATION_TRUSTED + " FROM pg_class c "
                   "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'pgcage' AND c.relname IN "
                   "('install_meta', 'verbs', 'transitions', 'action_states', 'tenant_limits', 'grants') ORDER BY 1")
    assert gated == [(name, True) for name in ("action_states", "grants", "install_meta", "tenant_limits", "transitions",
                                               "verbs")]
    assert cage.q("SELECT count(*) FROM pg_index WHERE indexrelid = 'pgcage.grants_unrevoked_idx'::regclass "
                  "AND indpred IS NOT NULL") == [(1,)]
    with psycopg.connect(cage.su) as conn:
        assert leak_test._live_limits_state(conn, cage.prefix) == "ok"
    assert read_live_tenant_limits(cage.su) is not None
    assert observe_for_card(cage.su, cage.spec)[1] is not None


ROUTES = (
    "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
    "CREATE SCHEMA internal", "REVOKE ALL ON SCHEMA internal FROM PUBLIC",
    # Two-hop FK cascade: orgs <- customers <- shop.orders, PUBLIC may only DELETE from orgs.
    "CREATE TABLE app.orgs (id bigint PRIMARY KEY)", "GRANT DELETE ON app.orgs TO PUBLIC",
    "CREATE TABLE app.customers (id bigint PRIMARY KEY, org_id bigint REFERENCES app.orgs ON DELETE CASCADE)",
    "ALTER TABLE shop.orders ADD COLUMN customer_id bigint REFERENCES app.customers ON DELETE CASCADE",
    "INSERT INTO app.orgs VALUES (1)", "INSERT INTO app.customers VALUES (1, 1)",
    "INSERT INTO shop.orders VALUES ('00000000-0000-0000-0000-000000000001', 7, 'open', NULL, 1)",
    # A definer view in a schema PUBLIC cannot use, read through a PUBLIC security_invoker view.
    "CREATE VIEW internal.v_orders AS SELECT * FROM shop.orders", "GRANT SELECT ON internal.v_orders TO PUBLIC",
    "CREATE VIEW app.v_pub WITH (security_invoker = true) AS SELECT * FROM internal.v_orders",
    "GRANT SELECT ON app.v_pub TO PUBLIC",
    # An updatable definer view in front of the cascade.
    "CREATE VIEW app.v_customers AS SELECT * FROM app.customers", "GRANT DELETE ON app.v_customers TO PUBLIC",
    # A rule that writes a table whose SECURITY DEFINER trigger rewrites the bound table.
    "CREATE TABLE app.feed (id bigint)",
    "CREATE FUNCTION app.feed_fn() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp "
    "AS $$ BEGIN UPDATE shop.orders SET note = 'trigger' WHERE id = NEW.id; RETURN NEW; END $$",
    "CREATE TRIGGER feed_t AFTER INSERT ON app.feed FOR EACH ROW EXECUTE FUNCTION app.feed_fn()",
    "CREATE TABLE app.inbox (id bigint)", "GRANT INSERT ON app.inbox TO PUBLIC",
    "CREATE RULE inbox_fwd AS ON INSERT TO app.inbox DO ALSO INSERT INTO app.feed VALUES (NEW.id)",
    # Controls. A disabled rule and a replica-only rule never fire in an origin session.
    "CREATE TABLE app.off (id bigint)", "GRANT INSERT ON app.off TO PUBLIC",
    "CREATE RULE off_r AS ON INSERT TO app.off DO ALSO DELETE FROM shop.orders", "ALTER TABLE app.off DISABLE RULE off_r",
    "CREATE TABLE app.replica (id bigint)", "GRANT INSERT ON app.replica TO PUBLIC",
    "CREATE RULE rep_r AS ON INSERT TO app.replica DO ALSO DELETE FROM shop.orders",
    "ALTER TABLE app.replica ENABLE REPLICA RULE rep_r",
    # Read-only access to a write-only door: SELECT on a table whose definer trigger fires on INSERT, and on a
    # cascade parent.
    "CREATE TABLE app.feed_ro (id bigint)", "GRANT SELECT ON app.feed_ro TO PUBLIC",
    "CREATE TRIGGER feed_ro_t AFTER INSERT ON app.feed_ro FOR EACH ROW EXECUTE FUNCTION app.feed_fn()",
    "CREATE TABLE app.orgs_ro (id bigint PRIMARY KEY)", "GRANT SELECT ON app.orgs_ro TO PUBLIC",
    "ALTER TABLE app.customers ADD COLUMN org_ro bigint REFERENCES app.orgs_ro ON DELETE CASCADE",
    # A definer view over an invoker view over the bound table: the definer's owner lacks SELECT on it.
    "CREATE ROLE w6r_view_owner NOLOGIN", "GRANT USAGE ON SCHEMA app, shop TO w6r_view_owner",
    "CREATE VIEW app.inv_orders WITH (security_invoker = true) AS SELECT * FROM shop.orders",
    "GRANT SELECT ON app.inv_orders TO PUBLIC",
    "CREATE VIEW app.def_over_inv AS SELECT * FROM app.inv_orders", "ALTER VIEW app.def_over_inv OWNER TO w6r_view_owner",
    "GRANT SELECT ON app.def_over_inv TO PUBLIC",
)
ROUTED = [{"relation": "app.inbox", "via": "rewrite rule", "tables": ["shop.orders"]},
          {"relation": "app.orgs", "via": "foreign key action", "tables": ["shop.orders"]},
          {"relation": "app.v_customers", "via": "view", "tables": ["shop.orders"]},
          {"relation": "app.v_pub", "via": "view", "tables": ["shop.orders"]}]


def test_c02_every_route_kind_composes_with_every_other(pg: EphemeralPostgres) -> None:
    """4-way C-01 / Sol C-04: the route walk dropped a security_invoker view over a definer view in a hidden schema,
    saw FK cascades one hop deep and never behind a view or rule, never followed a rule into a definer trigger, and
    counted disabled and replica-only rules. Each door below is proven open (or shut) as the caged role first."""
    dsn = newdb(pg, "w6c02", *SHOP, *ROUTES)
    effect = "DO $$ BEGIN {}; IF {} THEN RAISE EXCEPTION 'no effect'; END IF; END $$"
    gone = "(SELECT count(*) FROM app.v_pub) <> 0"
    live = {
        "SELECT count(*) FROM app.v_pub": "OK",
        effect.format("DELETE FROM app.orgs", gone): "OK",
        effect.format("DELETE FROM app.v_customers", gone): "OK",
        effect.format("INSERT INTO app.inbox VALUES (7)", "(SELECT note FROM app.v_pub) IS DISTINCT FROM 'trigger'"): "OK",
        effect.format("INSERT INTO app.off VALUES (1)", "(SELECT count(*) FROM app.v_pub) = 0"): "OK",
        effect.format("INSERT INTO app.replica VALUES (1)", "(SELECT count(*) FROM app.v_pub) = 0"): "OK",
        "INSERT INTO app.feed_ro VALUES (7)": "42501", "DELETE FROM app.orgs_ro": "42501",
        "SELECT count(*) FROM app.def_over_inv": "42501", "SELECT count(*) FROM shop.orders": "42501",
    }
    hook = caged_attempts("w6r_exec", *live)
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w6r", tables=("shop.orders",), _after_install=hook)
    r = rep["rehearsal"]
    assert hook.seen == live, hook.seen
    assert r["privilege_check"]["relation_routes"] == ROUTED
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == GATE_ESCAPE_NOT_REFUSED and try_exit_code(rep) == EXIT_ERROR
    assert rep["worst_case"]["direct_table_access"]["confined"] is False
    ro = run_try(dsn, role_prefix="w6r", tables=("shop.orders",))["worst_case"]["direct_table_access"]
    assert ro["observed"] == "catalog (PUBLIC)" and ro["relation_routes"] == ROUTED

    # Without the doors, the same catalog walk finds nothing (no false positive from the controls).
    # (W16 CD-2: and EXECUTE on the trigger definer, which PUBLIC could otherwise attach to a temporary table.)
    su(dsn, "REVOKE ALL ON app.orgs, app.v_customers, app.v_pub, app.inbox FROM PUBLIC",
       "REVOKE EXECUTE ON FUNCTION app.feed_fn() FROM PUBLIC")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w6r", tables=("shop.orders",))
    assert rep["rehearsal"]["privilege_check"]["relation_routes"] == [] and rep["rehearsal"]["outcome"] == "ROLLED_BACK"


def test_c03_a_callable_definer_fails_the_rehearsal_and_its_exit_code(pg: EphemeralPostgres) -> None:
    """4-way C-02: `confined: false` for a PUBLIC-executable SECURITY DEFINER routine over a bound table, while the
    rehearsal said ROLLED_BACK and exited 0."""
    dsn = newdb(pg, "w6c03", *SHOP, "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
                "CREATE FUNCTION app.dump_orders() RETURNS SETOF shop.orders LANGUAGE sql SECURITY DEFINER "
                "SET search_path = pg_catalog, pg_temp BEGIN ATOMIC SELECT * FROM shop.orders; END")
    hook = caged_attempts("w6x_exec", "SELECT count(*) FROM app.dump_orders()")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w6x", tables=("shop.orders",), _after_install=hook)
    r, d = rep["rehearsal"], rep["worst_case"]["direct_table_access"]
    assert hook.seen == {"SELECT count(*) FROM app.dump_orders()": "OK"}
    assert d["confined"] is False and r["privilege_check"]["definers"][0]["evidence"] == {"shop.orders": "dependency"}
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == GATE_ESCAPE_NOT_REFUSED and try_exit_code(rep) == EXIT_ERROR
    assert "app.dump_orders()" in r["failure"]["detail"]
    su(dsn, "REVOKE EXECUTE ON FUNCTION app.dump_orders() FROM PUBLIC")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w6x", tables=("shop.orders",))
    assert rep["rehearsal"]["outcome"] == "ROLLED_BACK" and try_exit_code(rep) == 0


def test_c04_audit_sees_a_plain_admin_option_and_split_usage_execute(pg: EphemeralPostgres) -> None:
    """Neon C-04 / C-06: a standard `WITH ADMIN OPTION` membership (INHERIT and SET too) was dropped from the
    takeover set, and a definer whose EXECUTE and schema USAGE sit on two roles was never fetched: A3 said OK."""
    dsn = newdb(pg, "w6c04",
                "CREATE ROLE w6a_app_owner NOLOGIN", "CREATE SCHEMA secret AUTHORIZATION w6a_app_owner",
                "REVOKE ALL ON SCHEMA secret FROM PUBLIC",
                "CREATE TABLE secret.payments (id bigint PRIMARY KEY, amount bigint)",
                "ALTER TABLE secret.payments OWNER TO w6a_app_owner", "INSERT INTO secret.payments VALUES (1, 10)",
                "CREATE FUNCTION secret.export_all() RETURNS bigint LANGUAGE sql SECURITY DEFINER "
                "AS 'SELECT count(*) FROM secret.payments'",  # unsafe: no search_path
                "ALTER FUNCTION secret.export_all() OWNER TO w6a_app_owner",
                "REVOKE ALL ON FUNCTION secret.export_all() FROM PUBLIC",
                "CREATE ROLE w6a_u NOLOGIN", "GRANT USAGE ON SCHEMA secret TO w6a_u",
                "CREATE ROLE w6a_t NOLOGIN", "GRANT SELECT, DELETE ON secret.payments TO w6a_t",
                "GRANT EXECUTE ON FUNCTION secret.export_all() TO w6a_t",
                "CREATE ROLE w6a_attacker LOGIN PASSWORD 'w6a_pw'",
                "GRANT w6a_u TO w6a_attacker WITH ADMIN OPTION",
                "GRANT w6a_t TO w6a_attacker WITH INHERIT FALSE, SET TRUE",
                # C-06: USAGE on the login itself, EXECUTE only on a role it can merge in with ADMIN.
                "CREATE SCHEMA priv AUTHORIZATION w6a_app_owner", "REVOKE ALL ON SCHEMA priv FROM PUBLIC",
                "CREATE FUNCTION priv.pwn() RETURNS text LANGUAGE sql SECURITY DEFINER AS 'SELECT current_user::text'",
                "ALTER FUNCTION priv.pwn() OWNER TO w6a_app_owner", "REVOKE ALL ON FUNCTION priv.pwn() FROM PUBLIC",
                "CREATE ROLE w6a_e NOLOGIN", "GRANT EXECUTE ON FUNCTION priv.pwn() TO w6a_e",
                "CREATE ROLE w6a_split LOGIN PASSWORD 'w6a_split_pw'", "GRANT USAGE ON SCHEMA priv TO w6a_split",
                "GRANT w6a_e TO w6a_split WITH ADMIN TRUE, INHERIT FALSE, SET FALSE")
    # PostgreSQL 18 allows both escalations.
    assert sqlstate(pg.dsn("w6a_attacker", "w6a_pw", "w6c04"), "BEGIN", "GRANT w6a_u TO w6a_t WITH INHERIT TRUE",
                    "SET ROLE w6a_t", "SELECT secret.export_all()", "DELETE FROM secret.payments", "ROLLBACK") == "OK"
    assert sqlstate(pg.dsn("w6a_split", "w6a_split_pw", "w6c04"), "BEGIN", "GRANT w6a_e TO w6a_split WITH INHERIT TRUE",
                    "SELECT priv.pwn()", "ROLLBACK") == "OK"

    rep = run_audit(dsn, roles=("w6a_attacker",))
    a3 = rule(rep, "A3_SECDEF_HYGIENE")
    exposed = {x["routine"]: x["reachable_by"] for x in a3.findings["rpc_exposed_definers"]}
    assert "w6a_attacker" in exposed["secret.export_all()"] and a3.status == "WARN"
    assert "admin_option:set_role:w6a_t" in rule(rep, "A2_GRANT_EXPOSURE").findings["w6a_attacker"]["identity_branches"]

    scoped = run_audit(dsn, roles=("w6a_split",), schemas=("public",))
    unsafe = {x["routine"]: x["reachable_by"] for x in rule(scoped, "A3_SECDEF_HYGIENE").findings["unsafe_definers"]}
    assert unsafe.get("priv.pwn()") == ["w6a_split"], unsafe


def test_c11_audit_counts_the_database_owners_implicit_pg_database_owner_membership(pg: EphemeralPostgres) -> None:
    """3-way C-11: the database owner is an implicit member of pg_database_owner, with no pg_auth_members row. A table
    pg_database_owner owns, with RLS on and not FORCEd, is read in full by the database owner: A1 missed it."""
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute("CREATE ROLE w6o_dbo LOGIN PASSWORD 'w6o_pw'")
    dsn = newdb(pg, "w6c11", "CREATE SCHEMA s", "GRANT USAGE ON SCHEMA s TO PUBLIC",
                "CREATE TABLE s.t (tenant text, v int)", "INSERT INTO s.t VALUES ('a', 1), ('b', 2)",
                "ALTER TABLE s.t OWNER TO pg_database_owner", "ALTER TABLE s.t ENABLE ROW LEVEL SECURITY",
                "CREATE POLICY p ON s.t USING (tenant = current_user)", owner="w6o_dbo")
    assert q(pg.dsn("w6o_dbo", "w6o_pw", "w6c11"), "SELECT count(*) FROM s.t") == [(2,)], "RLS bypassed as the owner"
    rep = run_audit(dsn, roles=("w6o_dbo",))
    bypass = {b["relation"]: b["principals"] for b in rule(rep, "A1_RLS_POSTURE").findings["table_owner_rls_bypass"]}
    assert any(p["principal"] == "w6o_dbo" for p in bypass.get("s.t", [])), bypass


def test_c13_audit_and_its_cli_bound_lock_waits(pg: EphemeralPostgres, capsys: pytest.CaptureFixture[str],
                                                 clean_env: pytest.MonkeyPatch) -> None:
    """2-way C-13: `pgcage audit` / `pgcage ci --mode audit` ran their snapshot without the configured statement timeout
    and with no lock timeout: an ACCESS EXCLUSIVE lock on a view left them waiting forever."""
    dsn = newdb(pg, "w6c13", "CREATE VIEW public.v AS SELECT 1 AS one")
    with psycopg.connect(dsn) as holder:
        holder.execute("LOCK TABLE public.v IN ACCESS EXCLUSIVE MODE")
        t0 = time.monotonic()
        with pytest.raises(psycopg.Error) as exc:
            run_audit(dsn, statement_timeout_ms=5000)
        assert exc.value.sqlstate in ("55P03", "57014") and time.monotonic() - t0 < 30
        code, _, _ = run_cli(capsys, "audit", "--dsn", dsn, "--statement-timeout-ms", "5000", "--json")
        assert isinstance(code, str) and code.startswith("error: ") and time.monotonic() - t0 < 60
    assert rule(run_audit(dsn, statement_timeout_ms=5000), "A1_RLS_POSTURE") is not None


def test_c10_witness_replay_and_the_sdk_on_a_dict_row_connection(cage: Cage) -> None:
    """3-way C-10 / D13: a lent `dict_row` connection committed the call, then raised `KeyError: 0`; the witness
    replay left its savepoint open in the caller's transaction."""
    tok = cage.mint_root("acme", delegable=True)
    args = {"amount_cents": 100, "reason": "w6"}
    with psycopg.connect(cage.dsn("exec"), autocommit=True, row_factory=dict_row) as conn:
        assert replay_witness(conn, tok, "refund_invoice", "w6c10_replay_1", {"id": "1001"}, args) == "APPROVED"
        res = PgCageV1Client(connection=conn).submit(tok, "refund_invoice", "w6c10_sdk_0001", subject={"id": "1002"},
                                                    args=args)
        assert res["status"] == "APPROVED"
        child, reply = module_delegate(conn, tok, {"scopes": ["verb:refund_invoice"], "label": "w6c10"})
        assert child.startswith("pgc1_") and len(reply["grant_sha256"]) == 64
    with psycopg.connect(cage.dsn("exec"), row_factory=dict_row) as conn:  # caller-owned transaction: a savepoint
        assert replay_witness(conn, tok, "refund_invoice", "w6c10_replay_2", {"id": "1003"}, args) == "APPROVED"
        assert replay_witness(conn, tok, "refund_invoice", "w6c10_replay_3", {"id": "nope"}, args) == "22023"
        assert conn.execute("SELECT 1 AS one").fetchone() == {"one": 1}, "the transaction is still usable"
        conn.rollback()


def test_c09_the_witness_refuses_a_verb_whose_requests_cannot_fit_the_envelope() -> None:
    """Sol C-09: 48 required enum arguments whose only value is 64 double quotes exceed submit_v1's 8,192-byte
    `jsonb::text` request limit after escaping; the witness still reported EXACT and a complete counterexample."""
    many = {f"k{i:039d}": {"type": "enum", "values": ['"' * 64]} for i in range(48)}
    old = _refund_spec({"risk": {"lte": 5}}, verb_extra={"args": {"amount_cents": {"type": "int", "min": 1, "max": 100}, **many}})
    new = _refund_spec({"risk": {"lte": 6}}, verb_extra={"args": {"amount_cents": {"type": "int", "min": 1, "max": 100}, **many}})
    v = compare_verb(old, new, "refund", INVOICE_TINFO, INVOICE_TINFO)
    assert v["status"] == "UNSUPPORTED" and "8192-byte request envelope" in v["reason"]
    few = {k: spec for k, spec in list(many.items())[:4]}
    small = compare_verb(_refund_spec({"risk": {"lte": 5}}, verb_extra={"args": {"amount_cents": {"type": "int", "min": 1, "max": 100}, **few}}),
                         _refund_spec({"risk": {"lte": 6}}, verb_extra={"args": {"amount_cents": {"type": "int", "min": 1, "max": 100}, **few}}),
                         "refund", INVOICE_TINFO, INVOICE_TINFO)
    assert small["status"] == "EXACT" and small["fresh_admission"]["witnesses"][0]["args_complete"] is True


def test_c09_draft_scope_options_refuse_instead_of_widening(pg: EphemeralPostgres) -> None:
    """Sol C-05 / C-06: a mistyped `--tenant-column` became a single-tenant draft over all rows; a blank inside a quoted
    name was folded away and could select another table."""
    dsn = newdb(pg, "w6c05", "CREATE TABLE public.docs (org_id uuid NOT NULL, id bigint NOT NULL, body text, "
                             "PRIMARY KEY (org_id, id))")
    assert run_try(dsn, tables=("public.docs",), tenant_column="org_id")["draft"]["tenancy"] == "column"
    with pytest.raises(SpecError, match="--tenant-column 'tenant_idd'"):
        run_try(dsn, tables=("public.docs",), tenant_column="tenant_idd")
    assert parse_table_selectors(['public."invoice, items",shop.orders']) == [("public", "invoice, items"), ("shop", "orders")]


def test_c07_live_limits_of_another_cage_are_never_attributed_to_the_draft(cage: Cage) -> None:
    """Sol C-07: the card of a draft with a different role prefix imported the installed cage's tenant overrides."""
    rep = run_try(cage.su, role_prefix="w6zz", tables=(f"{cage.prefix}_billing.invoices",))
    assert rep["worst_case"]["evidence"]["tenant_limits_read"] is False
    assert any("not provably the one with role prefix 'w6zz'" in w for w in rep["warnings"])
    with psycopg.connect(cage.su) as conn:
        assert leak_test._live_limits_state(conn, "w6zz") == "other_cage"


def test_c12_backslash_escaped_blanks_never_leave_a_password_tail() -> None:
    """Sol C-12: libpq reads `password=two\\ words` as one value; the redactor stopped at the blank."""
    for text in (r"host=db.example password=two\ words", r"connect failed: host=x password=a\ b\ c user=u"):
        for out in (redact_secrets(text), sanitize_worker_error(text)):
            assert "words" not in out and "b\\" not in out and " c " not in out and "<redacted>" in out, out


TF_MAIN = (REPO / "examples" / "terraform" / "main.tf").read_text(encoding="utf-8")


def _tf_heredoc(anchor: str, values: dict[str, str]) -> str:
    import re
    body = re.search(rf"{re.escape(anchor)}\s*= <<-SQL\n(.*?)\n\s*SQL\n", TF_MAIN, re.S).group(1)
    for expr, value in values.items():
        assert expr in body, expr
        body = body.replace(expr, value)
    assert "${" not in body, body
    return body


def _one_tx(dsn: str, text: str) -> str:
    try:
        with psycopg.connect(dsn) as conn:  # one transaction, like psql --single-transaction
            conn.execute(text)
    except psycopg.Error as exc:
        return exc.sqlstate or "?"
    return "OK"


def test_c05_terraform_hooks_touch_only_their_own_grants(pg: EphemeralPostgres) -> None:
    """3-way C-03 / C-05 / C-14: the window hook revoked every SET-only membership of the installer cluster-wide (a
    DBA's grant broke the apply with 42501, another cage's window was closed), ran before preflight, and an installer
    rotation left the previous installer an ADMIN holder of every cage role."""
    assert 'depends_on = [terraform_data.contract_guard, terraform_data.preflight]\n}\n\n# One instance per owner' in TF_MAIN
    open_list = '${join(", ", [for owner in local.owner_set_open : "\'${owner}\'"])}'
    closed_list = '${join(", ", [for owner in local.owner_set_closed : "\'${owner}\'"])}'

    def window(open_: list[str], closed: list[str]) -> str:
        quote = lambda names: ", ".join(f"'{n}'" for n in names)  # noqa: E731
        return _tf_heredoc("owner_set_window_sql", {open_list: quote(open_), closed_list: quote(closed),
                                                    "${local.installer_role}": "w6tf_installer"})

    su_dsn = pg.superuser_dsn("postgres")
    su(su_dsn, "CREATE ROLE w6tf_creator LOGIN CREATEROLE PASSWORD 'w6tf_pw'", "CREATE ROLE w6tf_installer LOGIN",
       "CREATE ROLE w6tf_owner NOLOGIN", "CREATE ROLE w6tf_other_cage NOLOGIN", "CREATE ROLE w6tf_dba_role NOLOGIN",
       "GRANT w6tf_owner, w6tf_other_cage TO w6tf_creator WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
       # A DBA's SET-only grant the creator cannot revoke, and another cage's open window by the same creator.
       "GRANT w6tf_dba_role TO w6tf_installer WITH INHERIT FALSE, SET TRUE")
    creator = pg.dsn("w6tf_creator", "w6tf_pw", "postgres")
    for owner in ("w6tf_owner", "w6tf_other_cage"):
        assert _one_tx(creator, f'GRANT "{owner}" TO "w6tf_installer" WITH INHERIT FALSE, SET TRUE;') == "OK"
    assert _one_tx(creator, window([], [])) == "OK", "owner_set_roles = []: nothing to revoke, no 42501"
    assert _one_tx(creator, window([], ["w6tf_owner"])) == "OK"
    held = {r for (r,) in q(su_dsn, "SELECT roleid::regrole::text FROM pg_auth_members WHERE member = 'w6tf_installer'::regrole")}
    assert held == {"w6tf_other_cage", "w6tf_dba_role"}, "only the window's own grant on its closed owner went"

    # Installer rotation: the stale ADMIN grant of the previous installer goes; a foreign member is refused.
    roles_array = "ARRAY['w6tf_cage_a', 'w6tf_cage_b']::pg_catalog.text[]"
    su(su_dsn, "ALTER ROLE w6tf_creator SET createrole_self_grant = ''")
    for role in ("w6tf_cage_a", "w6tf_cage_b"):
        assert _one_tx(creator, f"CREATE ROLE {role} NOLOGIN NOINHERIT") == "OK"
        assert _one_tx(creator, f'GRANT "{role}" TO "w6tf_installer" WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;') == "OK"
    su(su_dsn, "CREATE ROLE w6tf_new_installer LOGIN")
    stale = _tf_heredoc("stale_member_revoke_sql", {"${local.role_names_sql_array}": roles_array,
                                                    "${local.installer_role}": "w6tf_new_installer"})
    assert _one_tx(creator, stale) == "OK"
    assert q(su_dsn, "SELECT count(*) FROM pg_auth_members WHERE member = 'w6tf_installer'::regrole "
                     "AND roleid IN ('w6tf_cage_a'::regrole, 'w6tf_cage_b'::regrole)") == [(0,)]
    verify = _tf_heredoc("verify_sql", {"${local.role_names_sql_array}": roles_array, "${local.login_sql_array}":
                                        "ARRAY[]::pg_catalog.text[]", "${local.password_bound_sql}": "NULL",
                                        "${var.role_creator}": "w6tf_creator", "${local.installer_role}": "w6tf_new_installer"})
    assert _one_tx(creator, verify) == "OK"
    su(su_dsn, "GRANT w6tf_cage_a TO w6tf_installer WITH ADMIN TRUE, INHERIT FALSE, SET FALSE")  # someone else's edge
    assert _one_tx(creator, verify) == "P0001"


def test_c15_an_interrupted_selftest_fixture_is_still_recognized_as_its_own(pg: EphemeralPostgres) -> None:
    """Sol C-15: CREATE DATABASE commits before its COMMENT marker; an interruption between them blocked every rerun."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("w6_selftest", REPO / "examples" / "ci" / "selftest.py")
    selftest = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(selftest)
    su(pg.superuser_dsn("postgres"), f"CREATE ROLE {selftest.FIXTURE_OWNER} NOLOGIN",
       f"COMMENT ON ROLE {selftest.FIXTURE_OWNER} IS '{selftest.BOOTSTRAP_MARKER}'",
       f"CREATE DATABASE w6_fixture_half OWNER {selftest.FIXTURE_OWNER}", "CREATE DATABASE w6_fixture_foreign")
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as conn:
        assert selftest.server_problem(conn, "w6_fixture_half", "w6nope") is None
        assert "was not created by this self-test" in selftest.server_problem(conn, "w6_fixture_foreign", "w6nope")


# ==============================================================================================
# Domain D
# ==============================================================================================



def test_d03_an_admin_only_installer_reads_and_publishes_the_live_head(cage: Cage, tmp_path: Path) -> None:
    """Sol D03 / D06: the ADMIN-only installer (INHERIT FALSE, SET FALSE) got 42501 reading pgcage.spec_revisions after
    its migration committed; the head was read and the descriptor renamed with no lock held between them."""
    owner = f"{cage.prefix}_owner"
    cage.q("CREATE ROLE w6d_admin_only LOGIN PASSWORD 'w6d_pw'")
    cage.q(f'GRANT "{owner}" TO w6d_admin_only WITH ADMIN TRUE, INHERIT FALSE, SET FALSE')
    cage.q("CREATE ROLE w6d_nobody LOGIN PASSWORD 'w6d_pw'")
    admin_only = cage.pg.dsn("w6d_admin_only", "w6d_pw", cage.db)
    assert sqlstate(admin_only, "SELECT 1 FROM pgcage.spec_revisions") == "42501", "it cannot read the head itself"
    head = cli._live_head(admin_only)
    assert head == cli._live_head(cage.su) and head[0] >= 1
    assert cage.q("SELECT admin_option, inherit_option, set_option FROM pg_auth_members "
                  "WHERE member = 'w6d_admin_only'::regrole") == [(True, False, False)], "the transient SET edge is gone"
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        cli._live_head(cage.pg.dsn("w6d_nobody", "w6d_pw", cage.db))

    # While the head is held, no migration can commit (it needs ACCESS EXCLUSIVE on pgcage.coord_lock).
    with cli._locked_live_head(admin_only) as held:
        assert held == head
        assert sqlstate(cage.su, "BEGIN", "LOCK TABLE pgcage.coord_lock IN ACCESS EXCLUSIVE MODE NOWAIT") == "55P03"
    final = tmp_path / "pgcage.descriptor.json"
    staged, final = cli._stage_migration_descriptor(str(final), {"w6": True})
    assert cli._publish_migration_descriptor(str(final), staged, final, head[0], admin_only, head) is True
    assert json.loads(final.read_text(encoding="utf-8")) == {"w6": True} and not staged.exists()


def test_d15_install_descriptor_out_is_checked_before_the_install(pg: EphemeralPostgres, tmp_path: Path,
                                                                  capsys: pytest.CaptureFixture[str],
                                                                  clean_env: pytest.MonkeyPatch) -> None:
    """2-way D-2 / D4: a refused `--descriptor-out` was only discovered after the install committed (exit 1, secrets
    published, no descriptor)."""
    cg = make_cage(pg, tmp_path, "w6i", install=False, delegation=False, journal=False)
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("x", encoding="utf-8")
    code, _, _ = run_cli(capsys, "install", "--spec", cg.spec_path, "--dsn", cg.su, "--secrets-dir", tmp_path / "sec",
                         "--descriptor-out", blocker / "pgcage.descriptor.json")
    assert code != 0 and cg.q("SELECT count(*) FROM pg_namespace WHERE nspname = 'pgcage'") == [(0,)]
    assert not (tmp_path / "sec").exists() or not any((tmp_path / "sec").iterdir())
    desc = tmp_path / "out" / "pgcage.descriptor.json"
    code, _, errtxt = run_cli(capsys, "install", "--spec", cg.spec_path, "--dsn", cg.su, "--secrets-dir",
                              tmp_path / "sec", "--descriptor-out", desc)
    assert code == 0, errtxt
    assert json.loads(desc.read_text(encoding="utf-8"))["compiled_sha256"]
    assert not [p for p in desc.parent.iterdir() if p.name.endswith(".staged")]


def test_d04_pin_subject_keeps_value_bytes() -> None:
    """Sol D04: `id=customer-a ` pinned `customer-a` - another row of a text-keyed binding."""
    assert cli._parse_pin_subject("id=customer-a ") == ("object", {"id": "customer-a "})
    assert cli._parse_pin_subject(" id =a,region= eu ") == ("object", {"id": "a", "region": " eu "})
    assert cli._parse_pin_subject("invoices=1|t:11:customer-a ") == ("key", ("invoices", "1|t:11:customer-a "))
    assert cli._parse_pin_subject('  {"id": "x "}') == ("object", {"id": "x "})


def test_d05_explicit_malformed_delegation_input_never_inherits_the_parent(cage: Cage, tmp_path: Path,
                                                                            capsys: pytest.CaptureFixture[str],
                                                                            clean_env: pytest.MonkeyPatch) -> None:
    """Sol D05: `--caveats ""` and MCP `"arguments": null` minted a child with the parent's whole scope set."""
    parent = cage.mint_root("bravo")
    parent_file = private_file(tmp_path / "parent.token", parent + "\n")
    code, out, _ = run_cli(capsys, "delegate", "--dsn", cage.dsn("exec"), "--parent-token-file", parent_file,
                           "--caveats", "")
    assert code == "error: --caveats must be a JSON object" and out == ""
    srv = cage.mcp(parent, strict_lifecycle=True, delegate_token_dir=tmp_path / "children")
    try:
        handshake(srv)
        assert rpc(srv, "tools/call", {"name": "pgcage_delegate", "arguments": None})["error"]["code"] == -32602
        # D10: a numeric table key is refused locally, against the verb's own subject schema.
        is_err, body, _, _ = call(srv, "pgcage_delegate", {"pin_verb": "refund_invoice", "pin_subject": {"id": 1001}})
        assert is_err and body["code"] == "SCHEMA_MISMATCH" and "pin_subject does not fit" in body["hint"], body
    finally:
        srv.close()
    assert cage.q("SELECT count(*) FROM pgcage.grants WHERE parent_grant_sha256 = sha256(%s::bytea)",
                  (parent.encode(),)) == [(0,)]


def test_d07_a_refused_cli_pin_spends_no_child_slot(cage: Cage, tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                    clean_env: pytest.MonkeyPatch) -> None:
    """Sol D07: a wrong `--pin-binding` without --spec committed the child, then revoked it: the slot stayed spent."""
    parent = cage.mint_root("cargo")
    parent_file = private_file(tmp_path / "parent.token", parent + "\n")
    code, _, _ = run_cli(capsys, "delegate", "--dsn", cage.dsn("exec"), "--parent-token-file", parent_file,
                         "--scopes", "verb:refund_invoice", "--pin-subject", "nope=1|t:5:cargo|i8:4:1001")
    assert isinstance(code, str) and code.endswith("nothing was minted")
    assert cage.q("SELECT count(*) FROM pgcage.grants WHERE parent_grant_sha256 = sha256(%s::bytea)",
                  (parent.encode(),)) == [(0,)]


def test_d17_cli_output_and_command_guards(pg: EphemeralPostgres, capsys: pytest.CaptureFixture[str],
                                           clean_env: pytest.MonkeyPatch) -> None:
    """Neon D-01 / D-06, Sol D09: journal DDL in `public` lacked GRANT CREATE; `pgcage dev` crashed without a spec;
    `--json` with an artifact on /dev/stdout printed two documents."""
    text = spec_toml("w6j").replace('schema = "w6j_ledger"', 'schema = "public"')
    ddl = cli.render_journal_ddl(parse_spec_dict(tomllib.loads(text)))
    assert 'GRANT CREATE ON SCHEMA "public" TO "w6j_ledger_owner";' in ddl
    dsn = newdb(pg, "w6d17", "CREATE ROLE w6j_ledger_owner NOLOGIN", "CREATE ROLE w6j_projector NOLOGIN")
    su(dsn, ddl)
    assert q(dsn, "SELECT has_schema_privilege('w6j_ledger_owner', 'public', 'CREATE')") == [(True,)]

    assert run_cli(capsys, "dev")[0] == "error: `pgcage dev` needs --preset <name> or --spec <pgcage.toml> (or PGCAGE_SPEC)"
    assert run_cli(capsys, "dev", "--preset", "external_actions", "--spec", "x.toml")[0] == \
        "error: pass either --preset or --spec, not both"
    for argv in (("audit", "--json", "--json-out", "/dev/stdout"), ("try", "--json-out", "/dev/stdout", "--markdown-out",
                                                                     "/dev/stdout"), ("lock", "--json", "-o", "/dev/stdout")):
        code, out, _ = run_cli(capsys, *argv, "--dsn", "postgresql:///nowhere")
        assert isinstance(code, str) and "write to stdout; pick one" in code and out == "", argv




def test_d14_python_worker_finishes_a_receipt_backed_reclaimed_claim(cage: Cage) -> None:
    """Sol D14 (parity with Go and TypeScript): a reclaimed claim whose projection receipt committed went to manual
    reconciliation in Python."""
    tok = cage.mint_root("delta", delegable=False)
    sub = cage.client("exec").submit(tok, "refund_invoice", "w6d14_op_0001", subject={"id": "1004"},
                                     args={"amount_cents": 100, "reason": "w6"})
    worker = cage.client("worker")
    while (item := worker.claim("refund_invoice", lease_seconds=30)) is not None and item["action_uid"] != sub["action_uid"]:
        worker.fail(item["action_uid"], int(item["claim_generation"]), "drain", permanent=True)
    assert item is not None
    with psycopg.connect(cage.projector_dsn) as conn:
        conn.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
        tup = conn.execute("SELECT pgcage_api.projection_tuple_v1(%s::uuid)", (sub["action_uid"],)).fetchone()[0]
        conn.execute("SELECT pgcage_api.record_projection_v1(%s::uuid, %s::int4, 're_w6d14')",
                     (sub["action_uid"], int(item["claim_generation"])))
        conn.execute(psycopg.sql.SQL("INSERT INTO {}.refund_journal (action_uid, tenant_id, subject_key, amount_cents, "
                                     "claim_generation, provider_ref) VALUES (%s, %s, %s, %s, %s, 're_w6d14')").format(
            psycopg.sql.Identifier(f"{cage.prefix}_ledger")),
            (sub["action_uid"], tup["tenant_id"], tup["subject_key"], tup["amount"], int(item["claim_generation"])))
        conn.commit()
    cage.q("UPDATE pgcage.actions SET claimed_until = clock_timestamp() - interval '5 seconds' WHERE action_uid = %s",
           (sub["action_uid"],))
    called: list[Any] = []
    res = ActionWorker(cage.dsn("worker"), {"refund_invoice": lambda it: called.append(it)}).run_once("refund_invoice")
    assert res is not None and res["result"] == "EXECUTED" and res["external_ref"] == "re_w6d14" and called == []
    assert cage.q("SELECT status FROM pgcage.actions WHERE action_uid = %s", (sub["action_uid"],)) == [("EXECUTED",)]


# ----------------------------------------------------------------------------------------------
# Playground: cross-lab state and expiry (Sol D18, Neon D-05, Fable D6)
# ----------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def engine() -> Iterator[Any]:
    from pgcage.playground import PlaygroundEngine
    eng = PlaygroundEngine.start()
    try:
        yield eng
    finally:
        eng.close()


def _expire(eng: Any, token: str) -> None:
    from pgcage.tokens import token_sha256
    eng._superuser_exec("UPDATE pgcage.grants SET expires_at = clock_timestamp() - interval '1 second' "
                        "WHERE token_sha256 = %s", (token_sha256(token),))


def test_d19_playground_labs_never_report_stale_or_borrowed_state(engine: Any) -> None:
    eng = engine
    # Lab 6: after a reset (Lab 8 resets) and after the root expired, no key is shown live.
    eng.run_delegation_tree()
    assert eng.snapshot_state()["delegation"]["live"] is True
    eng.run_bijection()
    d = eng.snapshot_state()["delegation"]
    assert (d["live"], d["ended"]) == (False, "reset")
    eng.run_delegation_tree()
    _expire(eng, eng._deleg["root"])
    d = eng.snapshot_state()["delegation"]
    assert (d["live"], d["ended"]) == (False, "expired")
    with pytest.raises(ValueError, match="mint the delegation tree first"):
        eng.attempt_delegated("exact")

    # Labs 7 and 8 refuse to judge a cage a Lab 5 tamper changed, instead of reporting their own failure.
    eng.inject_tamper("policy_drift")
    with pytest.raises(ValueError, match="tamper 'policy_drift' is active"):
        eng.run_leak_test()
    with pytest.raises(ValueError, match="tamper 'policy_drift' is active"):
        eng.run_journal_attack("valid_pair")
    eng.recover_tamper()

    # Lab 5 disarm expires Lab 1's pending refund: the step stops WAITING.
    eng.run_full_heist()
    assert eng.snapshot_state()["heist"]["frozen_action_uid"] is not None
    eng.inject_tamper("clone_or_timeline_mismatch")
    eng.recover_tamper("disarm")
    snap = eng.snapshot_state()
    step = next(s for s in snap["heist"]["steps"] if s["id"] == "finance_approval")
    assert snap["heist"]["frozen_action_uid"] is None and step["result"]["sqlstate"] == "DISARMED"

    # Lab 1 single steps with an expired session grant: renewed, never counted as a blocked attack.
    _expire(eng, eng.agent_token)
    before = eng.snapshot_state()["kpis"]["attacks_blocked"]
    snap = eng.run_heist_step("masked_reads")
    step = next(s for s in snap["heist"]["steps"] if s["id"] == "masked_reads")
    assert step["result"]["sqlstate"] != "28000" and snap["kpis"]["attacks_blocked"] == before
    assert any(t["title"] == "Session keys renewed" for t in snap["trace"])

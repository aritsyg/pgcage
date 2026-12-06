"""Live PostgreSQL 18.7 regressions for Wave 9 Round 6 Track 1 (W9-FIX-AB: Domains A + B).

Domain A: hostile bound-table owner code under a projector write (TRIGGER_CONTEXT, the deferred receipt durability
trigger, PROJECTOR_RUNS_OWNER_CODE), the tokenless exec login signaling its peers, the verifier's race cap and
predicate seeds, quoted-dot relation names and text defaults, the WAL oracle's receipt binding.
Domain B: the complete v0.4 upgrade baseline, PUBLIC-callable foreign definers, `_RETURN` heap rules, PUBLIC SELECT
in the external-owner preflight, relation locks under an ADMIN-only installer, starter introspection.
"""

from __future__ import annotations

import json
import tomllib
from typing import Any, Callable

import psycopg
import pytest

from pgcage.compiler import compile_spec, introspect_spec_tables, projector_owner_code_sql
from pgcage.installer import LoginPasswords, install_v5
from pgcage.migrator import MigrationError, plan_spec_migration
from pgcage.pg_harness import create_ephemeral_pg
from pgcage.spec import PredicateSpec, SpecError, parse_spec_dict
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7
from pgcage.v5_runtime import introspect_init_toml
from pgcage.verifier import _pred_seed, verify_spec
from pgcage.wal_oracle import CommitOrderOracle
from tests.test_v08_core_hardening import Cage, _err, _install, _manifest_ok, _prepare_app, _spec_toml
from tests.test_w7_core_attest_migrate import _fails, _tamper
from tests.test_w8_core_attest_migrate import _orders_raw

pytestmark = pytest.mark.needs_pg


@pytest.fixture(scope="module")
def pg() -> Any:
    with create_ephemeral_pg() as cluster:
        yield cluster


def _as(cage: Cage, role: str, sql_text: str) -> None:
    with psycopg.connect(cage.dsn(role, "pw"), autocommit=True) as c:
        c.execute(sql_text)


def _claimed(cage: Cage, op: str, subject: int) -> tuple[str, int]:
    uid = cage.submit(cage.mint_agent(), op, subject, 100)["action_uid"]
    c = cage.claim()
    assert c["action_uid"] == uid
    return uid, c["claim_generation"]


# ---------------------------------------------------------------------------
# Domain A
# ---------------------------------------------------------------------------

def test_w9_projector_write_never_runs_hostile_bound_table_owner_code(pg: Any) -> None:
    """Opus A-1: the inv projector is not the table owner and the binding is not journaled."""
    cage = _install(pg, "w9p1")
    p, tbl, proj = cage.p, f"{cage.p}_tbl", f"{cage.p}_proj"
    inv = f'"{p}_app".invoices'
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    victim, _ = _claimed(cage, "op_w9p1_v", 1002)
    uid, gen = _claimed(cage, "op_w9p1_a", 1001)
    # The owner's trigger fires on the projector's documented step-4 UPDATE, as the projector.
    evil = (f"CREATE FUNCTION \"{p}_app\".evil() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
            f"PERFORM pgcage_api.projection_tuple_v1('{victim}'); PERFORM pg_catalog.set_config('synchronous_commit', 'off', true); "
            f"RETURN NEW; END $$; CREATE TRIGGER zz_evil AFTER UPDATE ON {inv} FOR EACH ROW EXECUTE FUNCTION \"{p}_app\".evil()")
    unplant = f'DROP TRIGGER zz_evil ON {inv}; DROP FUNCTION "{p}_app".evil()'
    _as(cage, tbl, evil)
    with psycopg.connect(cage.dsn(proj, "pw")) as pc:
        assert pc.execute("SELECT pgcage_api.record_projection_v1(%s, %s, 'prov-1')", (uid, gen)).fetchone()[0]["status"] == "RECORDED"
        assert _err(lambda: pc.execute(f"UPDATE {inv} SET refunded_cents = refunded_cents + 100 WHERE org = 't1' AND id = 1001")) == (
            "42501", "TRIGGER_CONTEXT")
    assert cage.su("SELECT count(*) FROM pgcage.projection_receipts") == [(0,)]
    _as(cage, tbl, unplant)
    _tamper(cage, lock, evil, unplant, "PROJECTOR_RUNS_OWNER_CODE", as_role=tbl)
    # A rule and a policy calling owner code are owner code too; row security on built-in operators is not.
    _tamper(cage, lock, f"CREATE RULE r AS ON UPDATE TO {inv} DO ALSO NOTIFY w9", f"DROP RULE r ON {inv}",
            "PROJECTOR_RUNS_OWNER_CODE", as_role=tbl)
    owner_code = projector_owner_code_sql(str(cage.su(f"SELECT '{inv}'::regclass::oid")[0][0]))
    _as(cage, tbl, f'CREATE POLICY mine ON {inv} USING (org = current_user); '
                   f'CREATE FUNCTION "{p}_app".ok() RETURNS boolean LANGUAGE sql AS \'SELECT true\'')
    assert cage.su(owner_code) == []
    _as(cage, tbl, f'CREATE POLICY own ON {inv} USING ("{p}_app".ok())')
    assert {w for _, w in cage.su(owner_code)} == {"policy own", f"policy own calls {p}_app.ok()"}
    _as(cage, tbl, f'DROP POLICY own ON {inv}; DROP POLICY mine ON {inv}; DROP FUNCTION "{p}_app".ok()')
    # The receipt's COMMIT never goes asynchronous, even with the deferred check fired early before the call.
    with psycopg.connect(cage.dsn(proj, "pw")) as pc:
        pc.execute("SET CONSTRAINTS ALL IMMEDIATE")
        pc.execute("SELECT pgcage_api.record_projection_v1(%s, %s, 'prov-1')", (uid, gen))
        pc.execute("SET LOCAL synchronous_commit = off")
        assert _err(pc.commit) == ("55000", "DURABILITY_DOWNGRADED")
    with psycopg.connect(cage.dsn(proj, "pw")) as pc:
        pc.execute("SELECT pgcage_api.record_projection_v1(%s, %s, 'prov-1')", (uid, gen))
        pc.execute(f"UPDATE {inv} SET refunded_cents = refunded_cents + 100 WHERE org = 't1' AND id = 1001")
    assert cage.su("SELECT action_uid::text, binding FROM pgcage.projection_receipts") == [(uid, "inv")]
    _tamper(cage, lock, "ALTER TABLE pgcage.projection_receipts DISABLE TRIGGER pgcage_verify_receipt_durability",
            "ALTER TABLE pgcage.projection_receipts ENABLE TRIGGER pgcage_verify_receipt_durability",
            "RECEIPT_DURABILITY_TRIGGER_DRIFT")
    # Migrate and install refuse it before COMMIT.
    _as(cage, tbl, evil)
    raw = tomllib.loads(_spec_toml(p))
    raw["pools"]["money"]["cap"] = 900_000
    new = parse_spec_dict(raw)
    mig = plan_spec_migration(cage.spec, new, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), new))
    assert _err(lambda: cage.su(mig.sql)) == ("55000", "PROJECTOR_RUNS_OWNER_CODE:inv:trigger zz_evil")
    db = _prepare_app(pg, "w9p2")
    with psycopg.connect(pg.dsn("w9p2_tbl", "pw", db), autocommit=True) as c:
        c.execute(evil.replace(p, "w9p2").replace(f"'{victim}'", "NULL"))
    spec = parse_spec_dict(tomllib.loads(_spec_toml("w9p2")))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    assert _err(lambda: install_v5(pg.superuser_dsn(db), comp, passwords=LoginPasswords.generate())) == (
        "55000", "PROJECTOR_RUNS_OWNER_CODE:inv:trigger zz_evil")
    # The same trigger is fine when the owner is the projector.
    db = _prepare_app(pg, "w9p3")
    with psycopg.connect(pg.dsn("w9p3_tbl", "pw", db), autocommit=True) as c:
        c.execute(evil.replace(p, "w9p3").replace(f"'{victim}'", "NULL"))
    raw = tomllib.loads(_spec_toml("w9p3", projector=False))
    raw["projectors"] = {"w9p3_tbl": {"bindings": ["inv"]}}
    spec = parse_spec_dict(raw)
    install_v5(pg.superuser_dsn(db), compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec)),
               passwords=LoginPasswords.generate())

def test_w9_tokenless_exec_peer_signaling_is_warned(pg: Any) -> None:
    """Fable A-1: the shared exec login terminates its peers until the DBA revokes PUBLIC EXECUTE."""
    cage = _install(pg, "w9s1")
    r = cage.roles
    fns = "pg_catalog.pg_terminate_backend(integer, bigint), pg_catalog.pg_cancel_backend(integer)"

    def warned() -> bool:
        lock = capture_manifest_v7(cage.dsn(r.auditor), cage.spec)
        chk = check_manifest_v7(cage.dsn(r.auditor), lock, spec=cage.spec)
        hits = [f for f in chk.findings if f.code == "EXEC_SELF_SIGNAL_EXPOSED"]
        assert chk.exit_code == 0 and all(f.severity == "WARN" for f in hits)
        assert not hits or f"REVOKE EXECUTE ON FUNCTION {fns} FROM PUBLIC" in hits[0].message
        return bool(hits)

    kill = "SELECT pg_catalog.pg_terminate_backend(%s)"
    assert warned()
    with cage.conn(r.exec) as victim, cage.conn(r.exec) as attacker:
        assert attacker.execute(kill, (victim.info.backend_pid,)).fetchone()[0] is True
    cage.su(f"REVOKE EXECUTE ON FUNCTION {fns} FROM PUBLIC")
    try:
        assert not warned()
        with cage.conn(r.exec) as victim, cage.conn(r.exec) as attacker:
            assert _err(lambda: attacker.execute(kill, (victim.info.backend_pid,)))[0] == "42501"
            assert victim.execute("SELECT 1").fetchone() == (1,)
    finally:
        cage.su(f"GRANT EXECUTE ON FUNCTION {fns} TO PUBLIC")


_VERIFY = """
spec = 1
[cage]
role_prefix = "w9v"
tenancy = "single"
[tables.acct]
schema = "app"
table = "accounts"
owner = "w9v_tbl"
key = ["id"]
[tables.acct.columns]
id = "plain"
state = "plain"
opened_at = "year"
[tables.acct.readers.list_acct]
mode = "list"
[tables.acct.readers.list_acct.where]
state = {not_in = ["ok_state", "ok_state_2", "ok_state_3"]}
opened_at = {gte = "2026-03-01"}
[pools.credits]
kind = "outbox"
unit = "credits"
window = "24h"
cap = 140
count = 50
[verbs.grant_credit]
kind = "outbox"
table = "acct"
pool = "credits"
amount_arg = "amount"
[verbs.grant_credit.args.amount]
type = "int"
min = 1
max = 50
[verbs.grant_credit.approval]
mode = "auto"
max_single = 50
ttl = "15m"
"""


def test_w9_verifier_clears_its_race_cap_and_seeds_satisfiable_predicates() -> None:
    """Neon P2-1 (cap 140 / count 50, single tenant), Sol #5 (not_in over the default seeds), Sol #6 (year date)."""
    banned = ("ok_state", "ok_state_2", "ok_state_3")
    assert _pred_seed([PredicateSpec("state", "not_in", values=banned)])[1] not in banned
    assert _pred_seed([PredicateSpec("d", "gte", "2026-03-01")], temporal=True) == ("date", "2026-03-01")
    assert _pred_seed([PredicateSpec("d", "lt", "2020-01-01")], temporal=True) == ("date", "2019-12-31")
    assert _pred_seed([PredicateSpec("d", "is_null")], temporal=True) == ("date", None)
    report = verify_spec(parse_spec_dict(tomllib.loads(_VERIFY)), seed=11, self_test=False)
    assert report["passed"] is True, json.dumps(report, indent=2, default=str)[:3000]
    final = report["baseline"]["final_check"]
    assert final["status"] == "PASS" and final["fail_findings"] == [], final


def test_w9_spec_relations_by_tuple_and_text_defaults_the_runtime_accepts() -> None:
    raw = tomllib.loads(_spec_toml("w9d"))
    raw["tables"]["inv"].update(schema="a.b", table="c")
    raw["tables"]["dup"] = {**raw["tables"]["inv"], "schema": "a", "table": "b.c", "readers": {}}
    assert {(t.schema, t.table) for t in parse_spec_dict(raw).tables.values()} == {("a.b", "c"), ("a", "b.c")}  # Sol #3
    raw["tables"]["dup"]["table"] = "c"
    raw["tables"]["dup"]["schema"] = "a.b"
    with pytest.raises(SpecError, match="duplicate binding"):
        parse_spec_dict(raw)
    for ch in map(chr, (0x061C, 0x2060, 0x85, 0xE0041)):  # Sol #4: what `pgcage._arg_text` refuses
        raw = tomllib.loads(_spec_toml("w9d"))
        raw["verbs"]["refund"]["args"]["note"] = {"type": "text", "max_len": 8, "default": f"a{ch}"}
        with pytest.raises(SpecError, match="default"):
            parse_spec_dict(raw)


def test_w9_wal_oracle_compares_the_receipt_binding() -> None:
    """Sol #7: a receipt attributed to the wrong binding is an evidence mismatch."""
    spec = parse_spec_dict(tomllib.loads(_spec_toml("w9or", cust=True)))
    uid = "11111111-1111-1111-1111-111111111111"
    grant = ("token_sha256[bytea]:'\\xab' tenant_id[text]:'t1' actor[text]:'bot1' on_behalf_of[text]:null "
             "scopes[text[]]:'{verb:refund}' pool_caps[jsonb]:null revoked_at[timestamp with time zone]:null")
    action = (f"id[bigint]:1 action_uid[uuid]:'{uid}' tenant_id[text]:'t1' verb[text]:'refund' binding[text]:'inv' "
              "subject_key[text]:'k1' pool[text]:'money' amount[bigint]:10 status[text]:'CLAIMED' attempts[integer]:1 "
              "claim_generation[integer]:1 grant_sha256[bytea]:'\\xab' requested_by[text]:'bot1' on_behalf_of[text]:null "
              "approved_by[text]:null dispatch_uncertain[boolean]:false executed_at[timestamp with time zone]:null "
              "external_ref[text]:null")

    def violations(binding: str) -> set[str]:
        receipt = (f"action_uid[uuid]:'{uid}' tenant_id[text]:'t1' binding[text]:'{binding}' subject_key[text]:'k1' "
                   "amount[bigint]:10 claim_generation[integer]:1 provider_ref[text]:'p1' projected_by[text]:'w9or_proj'")
        o = CommitOrderOracle(spec)
        o.ingest_wal_changes([
            ("0/1", 1, "BEGIN 1"), ("0/2", 1, "table pgcage.grants: INSERT: " + grant),
            ("0/3", 1, "table pgcage.actions: INSERT: " + action), ("0/4", 1, "COMMIT 1"),
            ("0/5", 2, "BEGIN 2"), ("0/6", 2, "table pgcage.projection_receipts: INSERT: " + receipt), ("0/7", 2, "COMMIT 2"),
        ])
        return {v.invariant_id for v in o.violations if v.invariant_id.startswith("INV7")}

    assert violations("inv") == set()
    assert violations("cust") == {"INV7_RECEIPT_EVIDENCE_MISMATCH"}


# ---------------------------------------------------------------------------
# Domain B
# ---------------------------------------------------------------------------



def test_w9_public_callable_foreign_definer_over_a_bound_table_fails_check(pg: Any) -> None:
    """Opus B-2: an app SECURITY DEFINER helper left at EXECUTE TO PUBLIC hands exec unmasked cross-tenant rows."""
    cage = _install(pg, "w9f1")
    p, r = cage.p, cage.roles
    lock = capture_manifest_v7(cage.dsn(r.auditor), cage.spec)
    leak = (f'CREATE FUNCTION public.w9_card() RETURNS SETOF "{p}_app".invoices LANGUAGE sql STABLE SECURITY DEFINER '
            f"SET search_path = pg_catalog AS 'SELECT * FROM \"{p}_app\".invoices'; ALTER FUNCTION public.w9_card() OWNER TO \"{p}_tbl\"")
    cage.su(leak)
    with cage.conn(r.exec) as c:
        assert c.execute("SELECT count(DISTINCT org) FROM public.w9_card()").fetchone() == (2,)
    cage.su("DROP FUNCTION public.w9_card()")
    _tamper(cage, lock, leak, "DROP FUNCTION public.w9_card()", "FOREIGN_SECDEF_CALLABLE")
    # Not callable by exec, or owned by a role with no bound-table privilege: no finding.
    cage.su(leak + "; REVOKE EXECUTE ON FUNCTION public.w9_card() FROM PUBLIC")
    cage.su("CREATE ROLE w9f1_other NOLOGIN; CREATE FUNCTION public.w9_other() RETURNS int LANGUAGE sql SECURITY DEFINER "
            "AS 'SELECT 1'; ALTER FUNCTION public.w9_other() OWNER TO w9f1_other")
    assert not _fails(cage, lock)


def test_w9_return_named_heap_rules_are_rules(pg: Any) -> None:
    """Sol #4: `"_RETURN"` names a view's SELECT rule only on the two invariant views. PostgreSQL refuses the name on a
    non-view rule in DDL, so the catalog state is planted by a superuser."""
    cage = _install(pg, "w9r1", journal=True)
    j = f'"{cage.p}_jl".postings'
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)

    def renamed(rel: str, event: str) -> tuple[str, str]:
        return (f"CREATE RULE swallow AS ON {event} TO {rel} DO INSTEAD NOTHING; UPDATE pg_catalog.pg_rewrite "
                f"SET rulename = '_RETURN' WHERE ev_class = '{rel}'::regclass AND rulename = 'swallow'",
                f"UPDATE pg_catalog.pg_rewrite SET rulename = 'swallow' WHERE ev_class = '{rel}'::regclass "
                f"AND rulename = '_RETURN'; DROP RULE swallow ON {rel}")

    plant, unplant = renamed(j, "INSERT")
    cage.su(plant)
    assert cage.su("SELECT pgcage._journal_contract_check()") == [(False,)]
    cage.su(unplant)
    _tamper(cage, lock, plant, unplant, "JOURNAL_RULE")
    _tamper(cage, lock, *renamed("pgcage.tenant_limits", "UPDATE"), "UNEXPECTED_LEDGER_RULE")



def test_w9_migrate_locks_journal_and_tables_under_an_admin_only_installer(pg: Any) -> None:
    """Sol #3 / Neon #2: an ADMIN-only installer still pins every relation; CREATE TRIGGER conflicts with the journal lock."""
    p = "w9m1"
    db = _prepare_app(pg, p, journal=True)
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(f"""
            CREATE ROLE {p}_inst LOGIN PASSWORD 'pw' CREATEROLE NOINHERIT;
            GRANT CREATE ON DATABASE "{db}" TO {p}_inst;
            GRANT {p}_tbl, {p}_jown TO {p}_inst WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
        """)
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p, journal=True)))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    pw = LoginPasswords.generate()
    inst = pg.dsn(f"{p}_inst", "pw", db)
    install_v5(inst, comp, passwords=pw)
    cage = Cage(pg=pg, p=p, db=db, spec=spec, comp=comp, pw=pw, roles=comp.roles)
    raw = tomllib.loads(_spec_toml(p, journal=True))
    raw["pools"]["money"]["cap"] = 900_000
    new = parse_spec_dict(raw)
    mig = plan_spec_migration(spec, new, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), new))
    assert "SHARE ROW EXCLUSIVE MODE NOWAIT" in mig.sql and mig.sql.index("$mig_journal_lock$") < mig.sql.index("$mig_journal$")
    with psycopg.connect(cage.dsn(f"{p}_jown", "pw")) as ddl:  # an uncommitted CREATE TRIGGER on the journal
        ddl.execute(f'CREATE FUNCTION "{p}_jl".noop() RETURNS trigger LANGUAGE plpgsql AS \'BEGIN RETURN NEW; END\'; '
                    f'CREATE TRIGGER sneaky BEFORE INSERT ON "{p}_jl".postings FOR EACH ROW EXECUTE FUNCTION "{p}_jl".noop()')
        with psycopg.connect(inst, autocommit=True) as ic:
            assert _err(lambda: ic.execute(mig.sql)) == ("55P03", f'could not obtain lock on relation "{p}_jl.postings"')
        ddl.rollback()
    with psycopg.connect(inst, autocommit=True) as ic:
        ic.execute(mig.sql)
    edges = cage.su("SELECT r.rolname, m.set_option, m.admin_option FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid "
                    "WHERE m.member = %s::regrole AND r.rolname IN (%s, %s) ORDER BY 1", (f"{p}_inst", f"{p}_jown", f"{p}_tbl"))
    assert edges == [(f"{p}_jown", False, True), (f"{p}_tbl", False, True)]  # transient SET edges gone, ADMIN kept
    cage.spec = new
    _manifest_ok(cage)


def test_w9_starter_introspection_refuses_what_install_refuses(pg: Any) -> None:
    """Sol #1 (generated tenant column) and Neon #3 (long names, partitions, NOT NULL NOT VALID tenant, enum key)."""
    db = _prepare_app(pg, "w9i1")
    dsn = pg.superuser_dsn(db)
    long_name = "customer_subscription_billing_events_" + "x" * 8
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute(f"""
            CREATE TABLE public.gen (id bigint PRIMARY KEY, raw text NOT NULL,
              tenant_id text GENERATED ALWAYS AS (pg_catalog.lower(raw)) STORED);
            CREATE TABLE public.{long_name} (tenant_id text NOT NULL, id bigint PRIMARY KEY, shown text);
            CREATE TABLE public.{long_name}zz (tenant_id text NOT NULL, id bigint PRIMARY KEY);
            CREATE TABLE public.parted (tenant_id text NOT NULL, id bigint NOT NULL, PRIMARY KEY (tenant_id, id))
              PARTITION BY LIST (tenant_id);
            CREATE TABLE public.parted_t1 PARTITION OF public.parted FOR VALUES IN ('t1');
            CREATE TABLE public.nnv (tenant_id text, id bigint PRIMARY KEY);
            ALTER TABLE public.nnv ADD CONSTRAINT nnv_t NOT NULL tenant_id NOT VALID;
            CREATE TYPE public.kind AS ENUM ('a', 'b');
            CREATE TABLE public.ek (tenant_id text NOT NULL, k public.kind PRIMARY KEY);
        """)
    for table, match in (("public.gen", "generated column"), ("public.parted_t1", "partition or inheritance child"),
                         ("public.nnv", "must be NOT NULL"), ("public.ek", "unsupported key type")):
        with pytest.raises(SpecError, match=match):
            introspect_init_toml(dsn, [table])
    out = tomllib.loads(introspect_init_toml(dsn, [f"public.{long_name}", f"public.{long_name}zz"]))
    keys = sorted(out["tables"])
    assert len(keys) == 2 and all(len(k) <= 35 for k in keys) and len(set(keys)) == 2, keys
    assert all(t["tenant"] == "tenant_id" for t in out["tables"].values())

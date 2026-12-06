"""Live PostgreSQL 18.7 regressions for Wave 10 Round 7 Track 1 (W10-FIX-AB: Domains A + B).

Domain A: projector owner-code isolation on every projector-exposed bound table (journaled ones included): policies
reading other relations, inheritance children, cascading FK children, FK-peer plan-time code, enums with user casts or
operators; one projector across owners; PUBLIC definer views over bound tables; floors on a ceiling's columns.
Domain B: built-in collations on key/tenant columns, the external-roles auth-marker preflight, `pgcage init` enum and
role-name budgets, the v0.4 external upgrade policy shape, the verifier's M10 skip, predicate seeds, the WAL window.
"""

from __future__ import annotations

import tomllib
from types import SimpleNamespace
from typing import Any, Callable

import psycopg
import pytest

import pgcage.verifier as verifier
from pgcage.compiler import compile_spec, introspect_spec_tables
from pgcage.installer import LoginPasswords, install_v5
from pgcage.migrator import plan_spec_migration
from pgcage.pg_harness import create_ephemeral_pg
from pgcage.spec import PredicateSpec, SpecError, parse_spec_dict
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7
from pgcage.v5_runtime import introspect_init_toml
from pgcage.verifier import _pred_seed, verify_spec
from pgcage.wal_oracle import CommitOrderOracle
from tests.test_v08_core_hardening import Cage, _err, _install, _prepare_app, _spec_toml
from tests.test_w7_core_attest_migrate import _fails, _tamper
from tests.test_w8_core_attest_migrate import _orders_raw

pytestmark = pytest.mark.needs_pg

CODE = "PROJECTOR_RUNS_OWNER_CODE"


@pytest.fixture(scope="module")
def pg() -> Any:
    with create_ephemeral_pg() as cluster:
        yield cluster


def _as(cage: Cage, role: str, sql_text: str) -> None:
    with psycopg.connect(cage.dsn(role, "pw"), autocommit=True) as c:
        c.execute(sql_text)


def _plants(p: str) -> dict[str, tuple[str, str, str]]:
    """name -> (plant as the table owner, revert, what the refusal names)."""
    s, inv = f'"{p}_app"', f'"{p}_app".invoices'
    trig = f"CREATE FUNCTION {s}.f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$"
    g = f"CREATE FUNCTION {s}.g(bigint) RETURNS boolean IMMUTABLE LANGUAGE sql AS 'SELECT true'"
    enum = f"CREATE TYPE {s}.en AS ENUM ('a'); ALTER TABLE {inv} ADD COLUMN en {s}.en"
    unenum = f"ALTER TABLE {inv} DROP COLUMN en; DROP TYPE {s}.en CASCADE"
    return {
        # AB-1: a policy reading a view or another row-security table runs that relation's owner code too.
        "policy_view": (f"CREATE VIEW {s}.vv AS SELECT 1 AS x; CREATE POLICY pv ON {inv} USING (EXISTS (SELECT 1 FROM {s}.vv))",
                        f"DROP POLICY pv ON {inv}; DROP VIEW {s}.vv", "policy pv reads another relation"),
        "policy_rls_table": (f"CREATE TABLE {s}.sec (org text); ALTER TABLE {s}.sec ENABLE ROW LEVEL SECURITY; "
                             f"CREATE POLICY ps ON {inv} USING (org IN (SELECT sec.org FROM {s}.sec))",
                             f"DROP POLICY ps ON {inv}; DROP TABLE {s}.sec", "policy ps reads another relation"),
        # AB-2: the projector's UPDATE on the parent scans (and checks) its inheritance children.
        "inherits": (f"CREATE TABLE {s}.ch (CHECK (total_cents >= 0)) INHERITS ({inv})", f"DROP TABLE {s}.ch",
                     "inheritance child "),
        # AB-4: the write cascades into a child with a trigger; an FK peer's index predicate is planned by the RI check.
        "cascade_child_trigger": (f"{trig}; CREATE TABLE {s}.li (org text, id bigint, FOREIGN KEY (org, id) REFERENCES {inv} "
                                  f"ON UPDATE CASCADE); CREATE TRIGGER t BEFORE UPDATE ON {s}.li FOR EACH ROW EXECUTE FUNCTION {s}.f()",
                                  f"DROP TABLE {s}.li; DROP FUNCTION {s}.f()", "trigger t on "),
        "inbound_peer_index": (f"{g}; CREATE TABLE {s}.li (org text, id bigint, FOREIGN KEY (org, id) REFERENCES {inv}); "
                               f"CREATE INDEX li_g ON {s}.li (id) WHERE {s}.g(id)",
                               f"DROP TABLE {s}.li; DROP FUNCTION {s}.g(bigint)", "index li_g on "),
        "outbound_peer_index": (f"{g}; CREATE TABLE {s}.cu (id bigint PRIMARY KEY); CREATE INDEX cu_g ON {s}.cu (id) WHERE {s}.g(id); "
                                f"ALTER TABLE {inv} ADD COLUMN cu_id bigint REFERENCES {s}.cu",
                                f"ALTER TABLE {inv} DROP COLUMN cu_id; DROP TABLE {s}.cu; DROP FUNCTION {s}.g(bigint)",
                                "index cu_g on "),
        # AB-5: an enum whose comparisons or casts call owner code is not a plain enum.
        "enum_cast_fn": (f"{enum}; CREATE FUNCTION {s}.ci({s}.en) RETURNS integer IMMUTABLE LANGUAGE sql AS 'SELECT 1'; "
                         f"CREATE CAST ({s}.en AS integer) WITH FUNCTION {s}.ci({s}.en)", unenum, "column type or collation"),
        "enum_operator": (f"{enum}; CREATE FUNCTION {s}.eq({s}.en, {s}.en) RETURNS boolean IMMUTABLE LANGUAGE sql AS 'SELECT true'; "
                          f"CREATE OPERATOR {s}.= (LEFTARG = {s}.en, RIGHTARG = {s}.en, FUNCTION = {s}.eq)",
                          unenum, "column type or collation"),
    }


def _install_err(pg: Any, p: str, plant: str, **spec_kw: Any) -> tuple[str, str]:
    db = _prepare_app(pg, p, journal=spec_kw.get("journal", False))
    with psycopg.connect(pg.dsn(f"{p}_tbl", "pw", db), autocommit=True) as c:
        c.execute(plant)
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p, **spec_kw)))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    return _err(lambda: install_v5(pg.superuser_dsn(db), comp, passwords=LoginPasswords.generate()))


# ---------------------------------------------------------------------------
# Domain A
# ---------------------------------------------------------------------------

def test_w10_projector_owner_code_covers_policies_children_cascades_peers_and_enums(pg: Any) -> None:
    """AB-1, AB-2, AB-4, AB-5: install, migrate, lock and check all refuse each route."""
    cage = _install(pg, "w10p")
    p, tbl = cage.p, f"{cage.p}_tbl"
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    for name, (plant, revert, what) in _plants(p).items():
        _as(cage, tbl, plant)
        try:
            hits = [f.message for f in check_manifest_v7(cage.dsn(cage.roles.auditor), lock, spec=cage.spec).findings
                    if f.code == CODE]
            assert any(what in m for m in hits), (name, hits)
        finally:
            _as(cage, tbl, revert)
        _tamper(cage, lock, plant, revert, CODE, as_role=tbl)
    # Migrate refuses before COMMIT.
    plant, revert, what = _plants(p)["policy_view"]
    _as(cage, tbl, plant)
    raw = tomllib.loads(_spec_toml(p))
    raw["pools"]["money"]["cap"] = 900_000
    new = parse_spec_dict(raw)
    mig = plan_spec_migration(cage.spec, new, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), new))
    assert _err(lambda: cage.su(mig.sql)) == ("55000", f"{CODE}:inv:{what}")
    _as(cage, tbl, revert)
    # Install refuses them too.
    for i, name in enumerate(("policy_rls_table", "inherits", "cascade_child_trigger", "outbound_peer_index", "enum_operator")):
        q = f"w10i{i}"
        code, msg = _install_err(pg, q, _plants(q)[name][0])
        assert code == "55000" and msg.startswith(f"{CODE}:inv:{_plants(q)[name][2]}"), (name, code, msg)


def test_w10_ordinary_foreign_keys_and_plain_enums_stay_allowed_and_spanning_projector_warns(pg: Any) -> None:
    """AB-4 / AB-5 controls: ordinary SaaS FKs (peers with triggers and RLS), a clean ON DELETE CASCADE child, a plain
    enum and a WITH INOUT cast install and check clean; a projector across two owners is only warned."""
    p = "w10c"
    db = _prepare_app(pg, p, cust=True)
    s, inv = f'"{p}_app"', f'"{p}_app".invoices'
    trig = f"CREATE TRIGGER t BEFORE UPDATE ON {{}} FOR EACH ROW EXECUTE FUNCTION {s}.f()"
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(f"""
            CREATE ROLE {p}_tbl2 LOGIN PASSWORD 'pw';
            GRANT USAGE ON SCHEMA {s} TO {p}_tbl2;
            ALTER TABLE {s}.customers OWNER TO {p}_tbl2;
            GRANT UPDATE ON {s}.customers TO {p}_proj;
            SET ROLE {p}_tbl;
            CREATE TYPE {s}.en AS ENUM ('a'); CREATE CAST ({s}.en AS integer) WITH INOUT;
            ALTER TABLE {inv} ADD COLUMN en {s}.en;
            CREATE FUNCTION {s}.f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
            CREATE TABLE {s}.accounts (org text, id bigint, PRIMARY KEY (org, id));
            {trig.format(f"{s}.accounts")};
            ALTER TABLE {s}.accounts ENABLE ROW LEVEL SECURITY;
            CREATE POLICY pa ON {s}.accounts USING (org = current_user);
            ALTER TABLE {inv} ADD COLUMN acct_id bigint, ADD FOREIGN KEY (org, acct_id) REFERENCES {s}.accounts;
            CREATE TABLE {s}.line_items (org text, inv_id bigint, FOREIGN KEY (org, inv_id) REFERENCES {inv});
            {trig.format(f"{s}.line_items")};
            ALTER TABLE {s}.line_items ENABLE ROW LEVEL SECURITY;
            CREATE POLICY pl ON {s}.line_items USING (org = current_user);
            CREATE TABLE {s}.notes (org text, inv_id bigint, FOREIGN KEY (org, inv_id) REFERENCES {inv} ON DELETE CASCADE);
            RESET ROLE;
        """)
    raw = tomllib.loads(_spec_toml(p, cust=True))
    raw["tables"]["cust"]["owner"] = f"{p}_tbl2"
    raw["projectors"][f"{p}_proj"]["bindings"] = ["inv", "cust"]
    spec = parse_spec_dict(raw)
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    pw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(db), comp, passwords=pw)
    cage = Cage(pg=pg, p=p, db=db, spec=spec, comp=comp, pw=pw, roles=comp.roles)
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), spec)
    chk = check_manifest_v7(cage.dsn(cage.roles.auditor), lock, spec=spec)
    assert chk.exit_code == 0 and not [f for f in chk.findings if f.severity == "FAIL"], chk.findings
    spans = [f for f in chk.findings if f.code == "PROJECTOR_SPANS_OWNERS"]
    assert len(spans) == 1 and spans[0].severity == "WARN" and f"{p}_tbl2" in spans[0].message, spans


def test_w10_journaled_binding_with_a_distinct_projector_is_owner_code_checked(pg: Any) -> None:
    """AB-3: the journaled binding's bound table is no longer exempt (the clean one still installs and checks)."""
    cage = _install(pg, "w10j", journal=True)
    p, tbl, inv = cage.p, f"{cage.p}_tbl", f'"{cage.p}_app".invoices'
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    trigger = (f'CREATE FUNCTION "{p}_app".f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$; '
               f'CREATE TRIGGER zz AFTER UPDATE ON {inv} FOR EACH ROW EXECUTE FUNCTION "{p}_app".f()')
    _tamper(cage, lock, trigger, f'DROP TRIGGER zz ON {inv}; DROP FUNCTION "{p}_app".f()', CODE, as_role=tbl)
    _tamper(cage, lock, f'CREATE FUNCTION "{p}_app".ok() RETURNS boolean LANGUAGE sql AS \'SELECT true\'; '
                        f'CREATE POLICY own ON {inv} USING ("{p}_app".ok())',
            f'DROP POLICY own ON {inv}; DROP FUNCTION "{p}_app".ok()', CODE, as_role=tbl)
    assert _install_err(pg, "w10j2", trigger.replace(p, "w10j2"), journal=True) == ("55000", f"{CODE}:inv:trigger zz")


def test_w10_public_definer_views_over_bound_tables_fail(pg: Any) -> None:
    """AB-7: a PUBLIC definer view, matview, or definer view stacked on a security_invoker view reads the bound table as
    its owner; a PUBLIC security_invoker view and an unrelated PUBLIC lookup table stay warnings."""
    cage = _install(pg, "w10v")
    s, inv, tbl = f'"{cage.p}_app"', f'"{cage.p}_app".invoices', f"{cage.p}_tbl"
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    for plant, revert in (
        (f"CREATE VIEW {s}.pv AS SELECT org, id FROM {inv}; GRANT SELECT ON {s}.pv TO PUBLIC", f"DROP VIEW {s}.pv"),
        (f"CREATE MATERIALIZED VIEW {s}.pm AS SELECT org FROM {inv}; GRANT SELECT ON {s}.pm TO PUBLIC",
         f"DROP MATERIALIZED VIEW {s}.pm"),
        (f"CREATE VIEW {s}.si WITH (security_invoker = true) AS SELECT org FROM {inv}; "
         f"CREATE VIEW {s}.pv2 AS SELECT org FROM {s}.si; GRANT SELECT ON {s}.pv2 TO PUBLIC", f"DROP VIEW {s}.pv2, {s}.si"),
    ):
        _tamper(cage, lock, plant, revert, "BOUND_TABLE_PUBLIC_PRIVILEGE", as_role=tbl)
    _as(cage, tbl, f"CREATE VIEW {s}.si WITH (security_invoker = true) AS SELECT org FROM {inv}; GRANT SELECT ON {s}.si TO PUBLIC; "
                   f"CREATE TABLE {s}.lookup (x integer); GRANT SELECT ON {s}.lookup TO PUBLIC")
    chk = check_manifest_v7(cage.dsn(cage.roles.auditor), lock, spec=cage.spec)
    assert chk.exit_code == 0 and not _fails(cage, lock), chk.findings
    assert {f.message.split()[1] for f in chk.findings if f.code == "PUBLIC_RELATION_ACCESS"} == {
        f"{cage.p}_app.si", f"{cage.p}_app.lookup"}


def test_w10_floor_on_a_ceiling_column_is_refused() -> None:
    """AB-8: a floor debiting a ceiling's `limit` or `used` column is not coupled with that ceiling's reservations."""
    def spec_with_floor(col: str) -> Any:
        raw = tomllib.loads(_spec_toml("w10f", inv_cols_extra='credit_cents = "plain"\n'))
        raw["verbs"]["debit"] = {"kind": "outbox", "table": "inv", "pool": "money", "amount_arg": "amount_cents",
                                 "args": {"amount_cents": {"type": "int", "min": 1, "max": 100}}, "floor": {"balance": col}}
        return parse_spec_dict(raw)

    for col in ("total_cents", "refunded_cents"):
        with pytest.raises(SpecError, match="ceiling's limit or used column"):
            spec_with_floor(col)
    assert spec_with_floor("credit_cents").verbs["debit"].balance.used_or_balance_col == "credit_cents"


# ---------------------------------------------------------------------------
# Domain B
# ---------------------------------------------------------------------------

def test_w10_key_and_tenant_columns_need_a_builtin_collation(pg: Any) -> None:
    """AB-9: introspection, `_tc_<binding>()` and `pgcage init` agree with `pgcage check` on key/tenant collations."""
    cage = _install(pg, "w10k")
    s, inv, tbl = f'"{cage.p}_app"', f'"{cage.p}_app".invoices', f"{cage.p}_tbl"
    _as(cage, tbl, f'CREATE COLLATION {s}.c2 FROM "C"; ALTER TABLE {inv} ALTER COLUMN org TYPE text COLLATE {s}.c2')
    assert cage.su("SELECT pgcage._tc_inv()") == [(False,)]
    with pytest.raises(SpecError, match="deterministic built-in"):
        introspect_spec_tables(cage.dsn(), cage.spec)
    with pytest.raises(SpecError, match="deterministic built-in"):
        introspect_init_toml(cage.dsn(), [f"{cage.p}_app.invoices"], role_prefix="w10kinit", tenant_column="org")
    # An ordinary text column keeps accepting any deterministic collation.
    _as(cage, tbl, f'ALTER TABLE {inv} ALTER COLUMN org TYPE text COLLATE "default", ALTER COLUMN note TYPE text COLLATE {s}.c2')
    assert cage.su("SELECT pgcage._tc_inv()") == [(True,)]
    introspect_spec_tables(cage.dsn(), cage.spec)
    introspect_init_toml(cage.dsn(), [f"{cage.p}_app.invoices"], role_prefix="w10kinit", tenant_column="org")


def test_w10_external_roles_preflight_pins_auth_marker_options(pg: Any) -> None:
    """AB-10: install refuses an auth-marker edge with INHERIT or SET, as `pgcage check` does."""
    p = "w10x"
    db = _prepare_app(pg, p)
    marker = f"{p}_iam"
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p, extra=f'\n[roles]\nauth_marker_roles = ["{marker}"]\n')))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec), external_roles=True)
    pw, ex = LoginPasswords.generate(), comp.roles.exec
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(f"CREATE ROLE {marker} NOLOGIN")
        for r in sorted(comp.roles.all):
            c.execute(f"CREATE ROLE \"{r}\" LOGIN NOINHERIT PASSWORD '{getattr(pw, r[len(p) + 1:])}'"
                      if r in comp.roles.logins else f'CREATE ROLE "{r}" NOLOGIN NOINHERIT')
        for opts in ("INHERIT TRUE, SET FALSE", "INHERIT FALSE, SET TRUE"):
            c.execute(f"GRANT {marker} TO {ex} WITH {opts}")
            assert _err(lambda: install_v5(pg.superuser_dsn(db), comp, external_roles=True)) == (
                "55000", f"EXTERNAL_ROLE_OUTBOUND_MEMBERSHIP:{ex}"), opts
        c.execute(f"GRANT {marker} TO {ex} WITH INHERIT FALSE, SET FALSE")
    install_v5(pg.superuser_dsn(db), comp, external_roles=True)


def test_w10_init_skips_privacy_named_enums_and_fits_the_reader_role_name(pg: Any) -> None:
    """AB-11: enums only take mask = "plain", so privacy-named ones are skipped; `<prefix>_r_<key>` fits 63 bytes."""
    p = "w10n"
    db = _prepare_app(pg, p)
    tname = "inv_" + "x" * 31
    with psycopg.connect(pg.dsn(f"{p}_tbl", "pw", db), autocommit=True) as c:
        c.execute(f"""
            CREATE TYPE "{p}_app".kind AS ENUM ('a', 'b');
            CREATE TABLE "{p}_app".{tname} (id bigint PRIMARY KEY, tenant_id text NOT NULL, contact_email "{p}_app".kind,
                                            work_phone "{p}_app".kind, category "{p}_app".kind)
        """)
    prefix = "a" * 30
    out = introspect_init_toml(pg.superuser_dsn(db), [f"{p}_app.{tname}"], role_prefix=prefix)
    raw = tomllib.loads(out)
    (tkey,) = raw["tables"]
    assert len(f"{prefix}_r_{tkey}".encode()) <= 63 and tkey == tname[:30]
    assert raw["tables"][tkey]["columns"] == {"id": "plain", "tenant_id": "plain", "category": "plain"}
    for col in ("contact_email", "work_phone"):
        assert f'# SKIPPED enum column matching privacy pattern (enums only support mask="plain"): {col}' in out




def test_w10_verifier_skips_m10_before_pg18(monkeypatch: pytest.MonkeyPatch) -> None:
    """AB-13: PostgreSQL < 18 has no NOT ENFORCED foreign keys, so M10 is SKIPPED instead of an ERROR."""
    spec = parse_spec_dict(tomllib.loads(_spec_toml("w10m", journal=True)))

    class FakeConn:
        def __init__(self, num: int) -> None:
            self.num = num

        def __enter__(self) -> FakeConn:
            return self

        def __exit__(self, *exc: Any) -> None:
            return None

        def execute(self, q: str) -> Any:
            return SimpleNamespace(fetchone=lambda: (self.num if "server_version_num" in q else f"PostgreSQL {self.num}",))

    class FakeCluster:
        def __enter__(self) -> Any:
            return SimpleNamespace(dsn=lambda **kw: "fake")

        def __exit__(self, *exc: Any) -> None:
            return None

    m10 = [m for m in verifier.MUTANT_CATALOG if m[0] == "M10_UNENFORCED_JOURNAL_FK"]
    monkeypatch.setattr(verifier, "MUTANT_CATALOG", tuple(m10))
    monkeypatch.setattr(verifier, "logical_verify_cluster", lambda pg_bin: FakeCluster())
    monkeypatch.setattr(verifier, "_run_verification_in_db", lambda *a, **kw: {"passed": True})
    monkeypatch.setattr(verifier, "_drop_verify_db", lambda *a, **kw: None)
    for num, status in ((170006, "SKIPPED"), (180007, "ERROR")):
        monkeypatch.setattr(verifier, "psycopg", SimpleNamespace(connect=lambda *a, n=num, **kw: FakeConn(n)))
        (m,) = verify_spec(spec, self_test=True)["self_test"]["mutants"]
        assert m["id"] == "M10_UNENFORCED_JOURNAL_FK" and m["status"] == status, m


def test_w10_pred_seed_respects_upper_bounds_and_wal_window_is_exclusive() -> None:
    """AB-16a: seeds never walk up past an upper bound, and eq/in candidates honor the bounds. AB-16b: an EXECUTED
    action exactly one window old no longer reserves (SQL: `executed_at > now - window`)."""
    assert _pred_seed([PredicateSpec("c", "lt", 0), PredicateSpec("c", "ne", -1)]) == ("bigint", -2)
    assert _pred_seed([PredicateSpec("c", "lte", 3), PredicateSpec("c", "gte", 3)]) == ("bigint", 3)
    assert _pred_seed([PredicateSpec("c", "gte", 1), PredicateSpec("c", "lt", 3), PredicateSpec("c", "ne", 1)]) == ("bigint", 2)
    assert _pred_seed([PredicateSpec("c", "in", values=(0, 5, 10)), PredicateSpec("c", "gt", 3)]) == ("bigint", 5)
    assert _pred_seed([PredicateSpec("c", "in", values=(0, 5, 10)), PredicateSpec("c", "lt", 3)]) == ("bigint", 0)

    spec = parse_spec_dict(tomllib.loads(_spec_toml("w10or", pool_cap=100000)))
    grant = ("token_sha256[bytea]:'\\xab' tenant_id[text]:'t1' actor[text]:'bot1' on_behalf_of[text]:null "
             "scopes[text[]]:'{verb:refund}' pool_caps[jsonb]:null revoked_at[timestamp with time zone]:null")
    row: Callable[..., str] = (
        "id[bigint]:{id} action_uid[uuid]:'11111111-1111-1111-1111-{id:012d}' tenant_id[text]:'t1' verb[text]:'refund' "
        "pool[text]:'money' amount[bigint]:60000 args[jsonb]:'{{\"amount_cents\": 1}}' status[text]:'{st}' attempts[integer]:0 "
        "claim_generation[integer]:0 grant_sha256[bytea]:'\\xab' requested_by[text]:'bot1' on_behalf_of[text]:null "
        "approved_by[text]:null dispatch_uncertain[boolean]:false created_at[timestamp with time zone]:'{ts}' "
        "updated_at[timestamp with time zone]:'{ts}' expires_at[timestamp with time zone]:'2026-12-09 10:15:00+00' "
        "executed_at[timestamp with time zone]:{ex}").format

    def breach(second_at: str) -> bool:
        o = CommitOrderOracle(spec)
        o.ingest_wal_changes([
            ("0/1", 1, "BEGIN 1"), ("0/2", 1, "table pgcage.grants: INSERT: " + grant),
            ("0/3", 1, "table pgcage.actions: INSERT: " + row(id=1, st="EXECUTED", ts="2026-12-01 10:00:00+00",
                                                               ex="'2026-12-01 10:00:00+00'")), ("0/4", 1, "COMMIT 1"),
            ("0/5", 2, "BEGIN 2"), ("0/6", 2, "table pgcage.actions: INSERT: " + row(id=2, st="APPROVED", ts=second_at, ex="null")),
            ("0/7", 2, "COMMIT 2"),
        ])
        return "INV1_POOL_CAP_BREACH" in {v.invariant_id for v in o.violations}

    assert breach("2026-12-02 09:59:59+00") and not breach("2026-12-02 10:00:00+00")

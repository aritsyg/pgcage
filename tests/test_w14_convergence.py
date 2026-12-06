"""Live PostgreSQL 18.7 regressions for Wave 14 Round 11 (W14-FIX).

AB-2 foreign-key column types and casts the RI query coerces; AB-3 SECURITY DEFINER trigger functions reached through
`CREATE TRIGGER`; AB-4 ledger, broad predefined role and cage-role ADMIN taint; AB-5a `cage_status` never plans the
journal; CD-1 `try` through views under a materialized view; CD-2 `ON DELETE CASCADE` rules and planner-evaluated code;
CD-3 one physical line per `check` finding; CD-4 invisible and bidi characters in identifiers and enum labels. Plus
AB-1 (cloned partition triggers), AB-6, AB-9a, CD-5 and CD-7b(3).
"""
from __future__ import annotations

import io
import json
import os
import tomllib
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterator

import psycopg
import pytest
from psycopg import sql as psql
from rich.console import Console

from pgcage import cli
from pgcage.compiler import compile_spec, introspect_spec_tables, projector_owner_code_sql
from pgcage.installer import LoginPasswords, install_v5
from pgcage.leak_test import run_try
from pgcage.pg_harness import EphemeralPostgres, create_ephemeral_pg
from pgcage.spec import JournalSpec, SpecError, encode_subject_key, parse_spec_dict
from pgcage.v5_manifest import LOCK_FORMAT_V7, capture_manifest_v7, check_manifest_v7
from pgcage.v5_runtime import cage_status, introspect_init_toml, project_with_journal_atomically, scan_projection_tuple
from pgcage.verifier import _insert_posting
from tests.test_v08_core_hardening import Cage, _install, _manifest_ok, _prepare_app, _spec_toml
from tests.test_v08_try_witness_audit import SHOP, caged_attempts, newdb, su
from tests.test_w7_core_attest_migrate import _fails, _tamper
from tests.test_w10_core_attest_migrate import _install_err

pytestmark = pytest.mark.needs_pg

CODE = "PROJECTOR_RUNS_OWNER_CODE"
SECDEF = "FOREIGN_SECDEF_CALLABLE"
C1, RLO, TAG_A, ZWNJ, BS = chr(0x9B), chr(0x202E), chr(0xE0041), chr(0x200C), chr(92)
FA_NAME = "".join(map(chr, (0x0646, 0x0627, 0x0645, 0x200C, 0x0647, 0x0627)))  # Persian: needs ZWNJ


@pytest.fixture(scope="module")
def pg() -> Iterator[EphemeralPostgres]:
    with create_ephemeral_pg() as cluster:
        yield cluster


def _messages(cage: Cage, lock: dict[str, Any], code: str) -> list[str]:
    chk = check_manifest_v7(cage.dsn(cage.roles.auditor), lock, spec=cage.spec)
    return [f.message for f in chk.findings if f.code == code]


def _as(cage: Cage, role: str, sql_text: str) -> None:
    with psycopg.connect(cage.dsn(role, "pw"), autocommit=True) as c:
        c.execute(sql_text)


# ---------------------------------------------------------------------------
# Domain A + B
# ---------------------------------------------------------------------------

def _fk_cast(p: str) -> tuple[str, str]:
    """A deferred inbound FK whose column is an owner enum with an IMPLICIT cast to the key's bigint: the RI query
    coerces through the owner's cast function, and no pg_depend row links the constraint to that cast."""
    s, inv = f'"{p}_app"', f'"{p}_app".invoices'
    return (f"CREATE TYPE {s}.en AS ENUM ('a'); "
            f"CREATE FUNCTION {s}.en_big({s}.en) RETURNS bigint IMMUTABLE LANGUAGE sql AS 'SELECT 1001::bigint'; "
            f"CREATE CAST ({s}.en AS bigint) WITH FUNCTION {s}.en_big({s}.en) AS IMPLICIT; "
            f"CREATE TABLE {s}.li (org text, id {s}.en, "
            f"FOREIGN KEY (org, id) REFERENCES {inv} (org, id) DEFERRABLE INITIALLY DEFERRED)",
            f"DROP TABLE {s}.li; DROP TYPE {s}.en CASCADE")


def test_w14_ab2_fk_column_type_and_cast_are_projector_owner_code(pg: EphemeralPostgres) -> None:
    """AB-2: install, lock and check refuse a foreign-key peer column whose user type or user cast the RI query runs;
    a plain enum FK column, a user ICU collation and a built-in int4 -> int8 coercion stay allowed."""
    cage = _install(pg, "w14a2")
    p, tbl = cage.p, f"{cage.p}_tbl"
    s, inv = f'"{p}_app"', f'"{p}_app".invoices'
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    plant, revert = _fk_cast(p)
    _tamper(cage, lock, plant, revert, CODE, as_role=tbl)
    _as(cage, tbl, plant)
    try:
        msgs = _messages(cage, lock, CODE)
        assert any(f"foreign key li_org_id_fkey column type or cast on {p}_app.li on" in m for m in msgs), msgs
        rel = cage.su(f"SELECT '{p}_app.invoices'::regclass::oid")[0][0]
        found = cage.su(f"SELECT x.what FROM ({projector_owner_code_sql(str(int(rel)))}) AS x(code, what)")
        assert (f"foreign key li_org_id_fkey column type or cast on {p}_app.li",) in found, found
    finally:
        _as(cage, tbl, revert)
    icu = cage.su("SELECT count(*) FROM pg_collation WHERE collprovider = 'i'")[0][0] > 0
    controls = {
        "plain_enum": (f"CREATE TYPE {s}.st AS ENUM ('x'); CREATE TABLE {s}.stl (v {s}.st PRIMARY KEY); "
                       f"ALTER TABLE {inv} ADD COLUMN st {s}.st REFERENCES {s}.stl",
                       f"ALTER TABLE {inv} DROP COLUMN st; DROP TABLE {s}.stl; DROP TYPE {s}.st"),
        "int4_to_int8": (f"CREATE TABLE {s}.li (org text, id integer, FOREIGN KEY (org, id) REFERENCES {inv} (org, id))",
                         f"DROP TABLE {s}.li"),
    }
    if icu:
        controls["icu_collation"] = (
            f"CREATE COLLATION {s}.icu (provider = icu, locale = 'und'); "
            f"CREATE TABLE {s}.li (org text COLLATE {s}.icu, id bigint, FOREIGN KEY (org, id) REFERENCES {inv} (org, id))",
            f"DROP TABLE {s}.li; DROP COLLATION {s}.icu")
    for name, (ok_plant, ok_revert) in controls.items():
        _as(cage, tbl, ok_plant)
        try:
            assert CODE not in _fails(cage, lock), name
        finally:
            _as(cage, tbl, ok_revert)
    q = "w14a2i"
    assert _install_err(pg, q, _fk_cast(q)[0]) == ("55000", f"{CODE}:inv:foreign key li_org_id_fkey column type or cast on {q}_app.li")


def test_w14_ab1_cloned_partition_trigger_is_already_caught(pg: EphemeralPostgres) -> None:
    """AB-1 (refuted, kept as a regression): a row trigger on a partitioned cascade child is cloned onto its leaf with
    `tgisinternal = false` on PG 16+, so `NOT tgisinternal` already sees it on the leaf partition."""
    cage = _install(pg, "w14p")
    p, tbl = cage.p, f"{cage.p}_tbl"
    s, inv = f'"{p}_app"', f'"{p}_app".invoices'
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    plant = (f"CREATE FUNCTION {s}.f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$; "
             f"CREATE TABLE {s}.pp (org text, id bigint, FOREIGN KEY (org, id) REFERENCES {inv} ON UPDATE CASCADE) "
             f"PARTITION BY RANGE (id); "
             f"CREATE TABLE {s}.pc PARTITION OF {s}.pp FOR VALUES FROM (0) TO (100000); "
             f"CREATE TRIGGER tr_evil BEFORE UPDATE ON {s}.pp FOR EACH ROW EXECUTE FUNCTION {s}.f()")
    _as(cage, tbl, plant)
    try:
        clone = cage.su(f"SELECT tgisinternal, tgparentid <> 0 FROM pg_trigger WHERE tgrelid = '{p}_app.pc'::regclass "
                        "AND tgname = 'tr_evil'")
        assert clone == [(False, True)], clone
        msgs = _messages(cage, lock, CODE)
        assert any(f"trigger tr_evil on {p}_app.pc on" in m for m in msgs), msgs
    finally:
        _as(cage, tbl, f"DROP TABLE {s}.pp; DROP FUNCTION {s}.f()")
    assert not _fails(cage, lock)


def test_w14_ab3_secdef_trigger_function_reached_through_create_trigger(pg: EphemeralPostgres) -> None:
    """AB-3: a PUBLIC-executable SECURITY DEFINER `RETURNS trigger` function owned by the bound-table owner runs as that
    owner from `exec`'s own temporary table. REVOKE EXECUTE closes it (existing triggers keep firing), and so does
    REVOKE TEMPORARY (exec holds TRIGGER nowhere); extension, untainted and private-schema ones stay clean."""
    cage = _install(pg, "w14t")
    p, r = cage.p, cage.roles
    fn = f"public.{p}_trig()"
    body = "RETURNS trigger SECURITY DEFINER LANGUAGE plpgsql AS $$ BEGIN NEW.v := current_user; RETURN NEW; END $$"
    plant, revert = f"CREATE FUNCTION {fn} {body}; ALTER FUNCTION {fn} OWNER TO {p}_tbl", f"DROP FUNCTION {fn}"
    lock = capture_manifest_v7(cage.dsn(r.auditor), cage.spec)
    cage.su(plant)
    try:
        with cage.conn(r.exec) as ec:  # the exploit: exec runs table-owner code with no grant token
            ec.execute("CREATE TEMP TABLE bait (v text)")
            ec.execute(f"CREATE TRIGGER t BEFORE INSERT ON bait FOR EACH ROW EXECUTE FUNCTION {fn}")
            assert ec.execute("INSERT INTO bait VALUES ('x') RETURNING v").fetchone()[0] == f"{p}_tbl"
        msgs = _messages(cage, lock, SECDEF)
        assert len(msgs) == 1 and f"can attach a trigger running SECURITY DEFINER routine {fn} owned by {p}_tbl" in msgs[0]
        assert "existing triggers keep firing" in msgs[0] and "REVOKE TEMPORARY ON DATABASE" in msgs[0], msgs
    finally:
        cage.su(revert)
    _tamper(cage, lock, plant, revert, SECDEF)

    # REVOKE EXECUTE: the route closes, a trigger created before keeps firing as the owner.
    cage.su(f"{plant}; CREATE TABLE public.{p}_perm (v text); ALTER TABLE public.{p}_perm OWNER TO {p}_tbl; "
            f"CREATE TRIGGER t BEFORE INSERT ON public.{p}_perm FOR EACH ROW EXECUTE FUNCTION {fn}; "
            f"REVOKE EXECUTE ON FUNCTION {fn} FROM PUBLIC")
    try:
        assert SECDEF not in _fails(cage, lock)
        assert cage.su(f"INSERT INTO public.{p}_perm VALUES ('legit') RETURNING v") == [(f"{p}_tbl",)]
        with cage.conn(r.exec) as ec:
            ec.execute("CREATE TEMP TABLE bait (v text)")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                ec.execute(f"CREATE TRIGGER t BEFORE INSERT ON bait FOR EACH ROW EXECUTE FUNCTION {fn}")
    finally:
        cage.su(f"DROP TABLE public.{p}_perm; {revert}")

    # REVOKE TEMPORARY (a hardened database; the auditor keeps its own TEMPORARY for the check's TEMP views).
    db = psql.Identifier(cage.db).as_string(None)
    cage.su(f"{plant}; REVOKE TEMPORARY ON DATABASE {db} FROM PUBLIC; GRANT TEMPORARY ON DATABASE {db} TO {r.auditor}")
    try:
        assert not cage.su(f"SELECT has_database_privilege('{r.exec}', current_database(), 'TEMPORARY')")[0][0]
        assert SECDEF not in _fails(cage, lock)
    finally:
        cage.su(f"{revert}; GRANT TEMPORARY ON DATABASE {db} TO PUBLIC; REVOKE TEMPORARY ON DATABASE {db} FROM {r.auditor}")

    # Negative controls: an extension member, an untainted owner, a schema exec cannot use.
    for ok_plant, ok_revert in (
            (f"{plant}; ALTER EXTENSION plpgsql ADD FUNCTION {fn}", f"ALTER EXTENSION plpgsql DROP FUNCTION {fn}; {revert}"),
            (f"CREATE ROLE {p}_free NOLOGIN; CREATE FUNCTION {fn} {body}; ALTER FUNCTION {fn} OWNER TO {p}_free",
             f"{revert}; DROP ROLE {p}_free"),
            (f"CREATE SCHEMA {p}_priv; CREATE FUNCTION {p}_priv.tg() {body}; ALTER FUNCTION {p}_priv.tg() OWNER TO {p}_tbl",
             f"DROP SCHEMA {p}_priv CASCADE")):
        cage.su(ok_plant)
        try:
            assert SECDEF not in _fails(cage, lock), ok_plant
        finally:
            cage.su(ok_revert)


_TABLELESS = """spec = 1
[cage]
role_prefix = "{p}"
tenancy = "single"

[pools.pages]
kind = "outbox"
unit = "count"
window = "24h"
count = 100

[verbs.notify]
kind = "outbox"
pool = "pages"
subject_arg = "channel"

[verbs.notify.args.channel]
type = "format"
format = "slug"

[verbs.notify.approval]
mode = "auto"
ttl = "15m"
"""


def _tableless(pg: EphemeralPostgres, p: str) -> Cage:
    newdb(pg, f"db_{p}")
    spec = parse_spec_dict(tomllib.loads(_TABLELESS.replace("{p}", p)))
    comp = compile_spec(spec, table_info={})
    pw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(f"db_{p}"), comp, passwords=pw)
    cage = Cage(pg=pg, p=p, db=f"db_{p}", spec=spec, comp=comp, pw=pw, roles=comp.roles)
    _manifest_ok(cage)
    return cage


def test_w14_ab4_ledger_broad_role_and_cage_admin_owners_are_tainted(pg: EphemeralPostgres) -> None:
    """AB-4: in a tableless cage nothing was tainted but superusers. A PUBLIC SECURITY DEFINER routine owned by a
    holder of pg_read_all_data / pg_write_all_data / a server-file role, by a role with a ledger privilege, or by a
    holder of ADMIN OPTION on a cage role (it can grant the caller into the cage) now fails; pg_maintain does not."""
    cage = _tableless(pg, "w14n")
    p, r = cage.p, cage.roles
    lock = capture_manifest_v7(cage.dsn(r.auditor), cage.spec)
    fn = f"public.{p}_door()"

    def owned_by(setup: str) -> tuple[str, str]:
        return (f"CREATE ROLE {p}_o NOLOGIN; {setup}; "
                f"CREATE FUNCTION {fn} RETURNS bigint SECURITY DEFINER LANGUAGE sql AS 'SELECT 1'; "
                f"ALTER FUNCTION {fn} OWNER TO {p}_o", f"DROP FUNCTION {fn}; DROP OWNED BY {p}_o; DROP ROLE {p}_o")

    for setup in (f"GRANT pg_read_all_data TO {p}_o", f"GRANT pg_write_all_data TO {p}_o",
                  f"GRANT pg_write_server_files TO {p}_o", f"GRANT SELECT ON pgcage.actions TO {p}_o",
                  f"GRANT {r.exec} TO {p}_o WITH ADMIN TRUE, INHERIT FALSE, SET FALSE"):
        plant, revert = owned_by(setup)
        cage.su(plant)
        try:
            msgs = _messages(cage, lock, SECDEF)
            assert len(msgs) == 1 and f"execute SECURITY DEFINER routine {fn} owned by {p}_o" in msgs[0], (setup, msgs)
            assert "ADMIN OPTION on a cage role" in msgs[0] and "cage ledger table" in msgs[0]
        finally:
            cage.su(revert)
        _tamper(cage, lock, plant, revert, SECDEF)
    if cage.su("SELECT to_regrole('pg_maintain')")[0][0] is not None:  # PG 17+
        plant, revert = owned_by(f"GRANT pg_maintain TO {p}_o")
        cage.su(plant)
        try:
            assert SECDEF not in _fails(cage, lock), "pg_maintain reads no rows"
        finally:
            cage.su(revert)
    assert not _fails(cage, lock)


def test_w14_ab5a_cage_status_never_plans_the_journal(pg: EphemeralPostgres) -> None:
    """AB-5a: `cage_status` counted the journal as the caller (a superuser, or the auditor), so a journal owner's
    partial-index predicate ran as them - `set_config('role', 'none', true)` undoes any SET LOCAL ROLE. It no longer
    plans the journal at all: `journal_rows` is None, the cage-owned receipt count stays."""
    cage = _install(pg, "w14s", journal=True)
    p = cage.p
    j = f'"{p}_jl"'
    _as(cage, f"{p}_jown", f"""
        CREATE SEQUENCE {j}.hits; GRANT USAGE ON SCHEMA {j} TO PUBLIC; GRANT USAGE, SELECT, UPDATE ON SEQUENCE {j}.hits TO PUBLIC;
        CREATE FUNCTION {j}.vol() RETURNS boolean VOLATILE LANGUAGE plpgsql AS $$ BEGIN RETURN true; END $$;
        CREATE FUNCTION {j}.imm(integer) RETURNS boolean IMMUTABLE LANGUAGE plpgsql AS $$ BEGIN RETURN {j}.vol(); END $$;
        CREATE INDEX trap ON {j}.postings (action_uid) WHERE {j}.imm(0);
        CREATE OR REPLACE FUNCTION {j}.vol() RETURNS boolean VOLATILE LANGUAGE plpgsql AS $$
        BEGIN
          PERFORM pg_catalog.nextval('{j}.hits');
          BEGIN PERFORM pg_catalog.set_config('role', 'none', true); EXCEPTION WHEN OTHERS THEN NULL; END;
          RETURN true;
        END $$""")

    def hits() -> int:
        last, called = cage.su(f"SELECT last_value, is_called FROM {j}.hits")[0]
        return int(last) if called else 0

    cage.su(f"EXPLAIN SELECT pg_catalog.count(*) FROM ONLY {j}.postings")
    armed = hits()
    assert armed >= 1, "the planted predicate runs whenever the journal is planned"
    for dsn in (cage.dsn(), cage.dsn(cage.roles.auditor)):
        st = cage_status(dsn)
        binding = st["journal"]["bindings"][0]
        assert binding["journal"] == f"{p}_jl.postings" and binding["journal_rows"] is None, binding
    assert cage_status(cage.dsn())["journal"]["bindings"][0]["receipts"] == 0
    assert hits() == armed, "cage_status ran journal-owner code"


def test_w14_ab6_range_subtype_diff_is_callable_without_execute(pg: EphemeralPostgres) -> None:
    """AB-6: a range type's `subtype_diff` runs with no EXECUTE check for anyone who may use the type, so a SECURITY
    DEFINER one owned by the bound-table owner is reachable even with EXECUTE revoked from PUBLIC."""
    cage = _install(pg, "w14r")
    p = cage.p
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    fn = f"public.{p}_diff(float8, float8)"
    plant = (f"CREATE FUNCTION {fn} RETURNS float8 SECURITY DEFINER IMMUTABLE LANGUAGE sql AS 'SELECT $1 - $2'; "
             f"REVOKE EXECUTE ON FUNCTION {fn} FROM PUBLIC; "
             f"CREATE TYPE public.{p}_rng AS RANGE (subtype = float8, subtype_diff = public.{p}_diff); "
             f"ALTER FUNCTION {fn} OWNER TO {p}_tbl")
    revert = f"DROP TYPE public.{p}_rng; DROP FUNCTION {fn}"
    _tamper(cage, lock, plant, revert, SECDEF)
    # W16 AB-3: REVOKE USAGE ON TYPE closes nothing - a literal or cast checks schema USAGE only, and the planner's
    # range selectivity calls subtype_diff (live-proved on PG 18.7); the private-schema control is in test_w16_ab3.
    cage.su(f"{plant}; REVOKE USAGE ON TYPE public.{p}_rng FROM PUBLIC")
    try:
        assert SECDEF in _fails(cage, lock), "schema USAGE alone reaches the range's subtype_diff"
    finally:
        cage.su(revert)


def test_w14_ab9a_percent_in_journal_and_projection_identifiers(pg: EphemeralPostgres) -> None:
    """AB-9a: a `%` in a journal or projection identifier was parsed as a psycopg placeholder (`%b`, `%s`) whenever
    values travelled as parameters next to `sql.Identifier`; they are composed as literals now."""
    p = "w14j"
    db = _prepare_app(pg, p, journal=True)
    su(pg.superuser_dsn(db), f'ALTER TABLE "{p}_jl".postings RENAME COLUMN amount_cents TO "amt%b"',
       f'ALTER TABLE "{p}_jl".postings RENAME TO "po%sts"', f'ALTER SCHEMA "{p}_jl" RENAME TO "{p}%jl"')
    toml = (_spec_toml(p, journal=True, journal_schema=f"{p}%jl")
            .replace('table = "postings"', 'table = "po%sts"').replace('amount_col = "amount_cents"', 'amount_col = "amt%b"'))
    spec = parse_spec_dict(tomllib.loads(toml))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    pw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(db), comp, passwords=pw)
    cage = Cage(pg=pg, p=p, db=db, spec=spec, comp=comp, pw=pw, roles=comp.roles)
    sub = cage.submit(cage.mint_agent(), "op_w14j_0001", 1001, 100)
    item = cage.claim()
    assert item is not None and item["action_uid"] == sub["action_uid"]
    rec = project_with_journal_atomically(cage.dsn(f"{p}_proj", "pw"), item["action_uid"], int(item["claim_generation"]),
                                          "prov-%s", spec)
    assert rec["journal_posted"] is True
    assert cage.su(f'SELECT "amt%b", provider_ref FROM "{p}%jl"."po%sts"') == [(100, "prov-%s")]

    # The verifier's synthetic posting.
    js = JournalSpec(schema=f"{p}%jl", table="po%sts", owner=f"{p}_jown", amount_col="amt%b")
    with psycopg.connect(pg.superuser_dsn(db)) as c:
        _insert_posting(c, js, {"action_uid": "7a2c8a3e-0d4b-4c2a-9e7f-3b5d1a2c4e09", "tenant_id": "t9",
                                "subject_key": "k%s", "amount": 7, "claim_generation": 1}, "pr%b")
        assert c.execute(f'SELECT subject_key, "amt%b" FROM "{p}%jl"."po%sts" WHERE tenant_id = \'t9\'').fetchall() == [("k%s", 7)]
        c.rollback()

    # A declared projection table.
    raw = tomllib.loads(_spec_toml("w14jp", projector=False))
    raw["verbs"]["refund"]["projection"] = {"schema": "public", "table": "w14%ref", "subject_column": "subj%s",
                                            "amount_column": "amt%b"}
    del raw["verbs"]["refund"]["requires_projection"]
    pspec = parse_spec_dict(raw)
    uid, skey = "7a2c8a3e-0d4b-4c2a-9e7f-3b5d1a2c4e0a", encode_subject_key([("text", "t1"), ("bigint", "1001")])
    pdsn = newdb(pg, "w14jproj", 'CREATE TABLE public."w14%ref" (action_uid uuid NOT NULL, "subj%s" text NOT NULL, '
                 '"amt%b" bigint NOT NULL, provider_ref text NOT NULL, org text NOT NULL)',
                 f"INSERT INTO public.\"w14%ref\" VALUES ('{uid}', '{skey}', 100, 'pr_1', 't1')")
    got = scan_projection_tuple(pdsn, pspec, {"verb": "refund", "action_uid": uid, "amount": 100, "subject_key": skey,
                                              "external_ref": "pr_1", "tenant_id": "t1"})
    assert got["found"] is True and got["matched"] is True, got


# ---------------------------------------------------------------------------
# Domain C + D
# ---------------------------------------------------------------------------

_SECRET_ROW = "INSERT INTO shop.orders VALUES ('00000000-0000-0000-0000-000000000001', 1, 'paid', 'TOPSECRET')"
_APP = ("CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC")


def test_w14_cd1_matview_over_a_view_calling_a_private_helper(pg: EphemeralPostgres) -> None:
    """CD-1: REFRESH expands the views under a materialized view as its owner, so `mv -> v -> peek() -> orders` serves
    every row to PUBLIC; `try` looked only at functions the materialized view's own query calls. (A scalar helper:
    pg_depend then records the function, never the table.)"""
    dsn = newdb(pg, "w14cd1", *SHOP, _SECRET_ROW, *_APP,
                "CREATE FUNCTION app.peek() RETURNS text LANGUAGE plpgsql AS "
                "$$ BEGIN RETURN (SELECT string_agg(note, ',') FROM shop.orders); END $$",
                "REVOKE EXECUTE ON FUNCTION app.peek() FROM PUBLIC",
                "CREATE VIEW app.v_peek AS SELECT app.peek() AS note",
                "CREATE MATERIALIZED VIEW app.mv_peek AS SELECT note FROM app.v_peek",
                "GRANT SELECT ON app.mv_peek TO PUBLIC")
    hook = caged_attempts("w14m_exec", "SELECT note FROM app.mv_peek")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w14m", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {"SELECT note FROM app.mv_peek": "OK"}
    routes = {x["relation"]: x for x in rep["rehearsal"]["privilege_check"]["relation_routes"]}
    assert routes["app.mv_peek"]["via"] == "materialized view running app.peek()", routes
    assert rep["worst_case"]["direct_table_access"]["confined"] is False


def test_w14_cd1_plain_view_and_harmless_helper_stay_confined(pg: EphemeralPostgres) -> None:
    """CD-1 negative controls: a plain view runs the helper as the caller; a materialized view over a view whose
    helper never touches the bound table reaches nothing."""
    dsn = newdb(pg, "w14cd1n", *SHOP, _SECRET_ROW, *_APP,
                "CREATE FUNCTION app.peek() RETURNS text LANGUAGE plpgsql AS "
                "$$ BEGIN RETURN (SELECT string_agg(note, ',') FROM shop.orders); END $$",
                "REVOKE EXECUTE ON FUNCTION app.peek() FROM PUBLIC",
                "CREATE VIEW app.v_peek AS SELECT app.peek() AS note",
                "CREATE FUNCTION app.harmless() RETURNS text LANGUAGE sql AS 'SELECT ''x''::text'",
                "REVOKE EXECUTE ON FUNCTION app.harmless() FROM PUBLIC",
                "CREATE VIEW app.v_h AS SELECT app.harmless() AS note",
                "CREATE MATERIALIZED VIEW app.mv_h AS SELECT note FROM app.v_h",
                "GRANT SELECT ON app.v_peek, app.mv_h TO PUBLIC")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w14mn", tables=("shop.orders",))
    assert rep["rehearsal"]["privilege_check"]["relation_routes"] == []
    assert rep["worst_case"]["direct_table_access"]["confined"] is True
    assert rep["rehearsal"]["outcome"] == "ROLLED_BACK"


def _child(name: str, action: str = "ON DELETE CASCADE") -> tuple[str, ...]:
    return (f"CREATE TABLE app.p_{name} (id int PRIMARY KEY)",
            f"CREATE TABLE app.c_{name} (pid int REFERENCES app.p_{name} {action})")


def _leaky(name: str, ret: str = "int", vol: str = "VOLATILE", stmt: str = "UPDATE shop.orders SET note = 'x'") -> str:
    return (f"CREATE FUNCTION app.{name}(integer) RETURNS {ret} {vol} LANGUAGE plpgsql AS "
            f"$$ BEGIN {stmt}; RETURN {'true' if ret == 'boolean' else '0'}; END $$")


_CD2 = (
    *SHOP, _SECRET_ROW, *_APP,
    _leaky("r_leak"), _leaky("r_dis"), _leaky("r_ins"), _leaky("r_insn"),
    *(_leaky(n, "boolean", "IMMUTABLE", "PERFORM 1 FROM shop.orders") for n in ("i_trap", "c_trap")),
    _leaky("s_trap", "int", "IMMUTABLE", "PERFORM 1 FROM shop.orders"),
    *_child("rule"), *_child("idx"), *_child("stat"), *_child("chk"), *_child("dis"), *_child("ins"),
    *_child("insn", "ON DELETE SET NULL"),
    "CREATE RULE r AS ON DELETE TO app.c_rule DO ALSO SELECT app.r_leak(1)",
    "CREATE INDEX c_idx_trap ON app.c_idx (pid) WHERE app.i_trap(0)",
    "CREATE STATISTICS c_stat_trap ON (pid + app.s_trap(0)) FROM app.c_stat",
    "ALTER TABLE app.c_chk ADD CONSTRAINT c_chk_trap CHECK (app.c_trap(0))",
    "CREATE RULE r AS ON DELETE TO app.c_dis DO ALSO SELECT app.r_dis(1)", "ALTER TABLE app.c_dis DISABLE RULE r",
    "CREATE RULE r AS ON INSERT TO app.c_ins DO ALSO SELECT app.r_ins(1)",
    "CREATE RULE r AS ON INSERT TO app.c_insn DO ALSO SELECT app.r_insn(1)",
    *(f"INSERT INTO app.p_{n} VALUES (1)" for n in ("rule", "idx", "stat", "chk", "dis", "ins", "insn")),
    *(f"INSERT INTO app.c_{n} VALUES (1)" for n in ("rule", "idx", "stat", "chk", "dis", "ins", "insn")),
    "GRANT DELETE ON app.p_rule, app.p_idx, app.p_stat, app.p_chk, app.p_dis, app.p_ins, app.p_insn TO PUBLIC",
)


def test_w14_cd2_on_delete_cascade_runs_child_rules_and_planner_code(pg: EphemeralPostgres) -> None:
    """CD-2: an ON DELETE CASCADE runs the child's enabled ON DELETE rules, and plans the child's partial-index
    predicates, expression statistics and (under constraint_exclusion) CHECK constraints, all as the child's owner.
    A disabled ON DELETE rule and an ON INSERT rule are no route - not even behind an ON DELETE SET NULL."""
    dsn = newdb(pg, "w14cd2", *_CD2)
    hook = caged_attempts("w14d_exec", "DELETE FROM app.p_rule", "UPDATE shop.orders SET note = 'x'")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w14d", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {"DELETE FROM app.p_rule": "OK", "UPDATE shop.orders SET note = 'x'": "42501"}
    routes = {x["relation"]: x["via"] for x in rep["rehearsal"]["privilege_check"]["relation_routes"]}
    assert routes.get("app.p_rule") == "foreign key action running app.r_leak(integer)", routes
    assert routes.get("app.p_idx") == "foreign key action running app.i_trap(integer)", routes
    assert routes.get("app.p_stat") == "foreign key action running app.s_trap(integer)", routes
    assert routes.get("app.p_chk") == "foreign key action running app.c_trap(integer)", routes
    assert not {"app.p_dis", "app.p_ins", "app.p_insn"} & routes.keys(), routes
    assert rep["worst_case"]["direct_table_access"]["confined"] is False


def _physical_lines_ok(out: str) -> bool:
    return not any(ln.lstrip().startswith(("::", "##[")) for ln in out.splitlines())


def test_w14_cd3_check_text_keeps_each_finding_on_one_physical_line(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """CD-3: Rich re-wrapped a sanitized finding at 80 columns on a non-TTY, so `a<LF>::error::forged` (the LF
    already a space) started a physical line with a GitHub workflow command. `check` and `lock --diff` soft-wrap."""
    msg = "word " * 11 + "a\n::error::forged"
    probe = io.StringIO()
    Console(file=probe, width=80).print(f"  [FAIL] X_CODE: {cli.escape(msg)}")
    assert not _physical_lines_ok(probe.getvalue()), "the probe must overflow column 80 right before the token"

    buf = io.StringIO()
    monkeypatch.setattr(cli, "console", Console(file=buf, width=80))
    monkeypatch.chdir(tmp_path)
    fake = SimpleNamespace(exit_code=1, status="FAIL", spec_rev=1, to_dict=dict,
                           findings=[SimpleNamespace(severity="FAIL", code="X_CODE", message=msg)])
    monkeypatch.setattr(cli, "check_manifest_v7", lambda *a, **k: fake)
    lock = tmp_path / "lock.json"
    lock.write_text(json.dumps({"format": LOCK_FORMAT_V7}), encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        cli.main(["check", "--lock", str(lock), "--dsn", "dbname=unused"])
    assert exc.value.code == 1 and "::error::forged" in buf.getvalue()
    assert _physical_lines_ok(buf.getvalue()), buf.getvalue()

    diff = io.StringIO()
    name = "word " * 13 + "a\n::error::forged"
    cli._diff_v7_locks({"compiled": {"routine_digests": {}}}, {"compiled": {"routine_digests": {name: "x"}}},
                       Console(file=diff, width=80))
    assert "::error::forged" in diff.getvalue() and _physical_lines_ok(diff.getvalue()), diff.getvalue()


def test_w14_cd4_invisible_and_bidi_identifiers(pg: EphemeralPostgres) -> None:
    """CD-4: C1, bidi and tag characters are refused by the spec grammar, skipped by `pgcage init`, and refused in a
    live enum label (a second channel: `ALTER TYPE ... RENAME VALUE`). ZWNJ (Persian) stays legal: a ZWNJ column
    and enum label compile, install and check clean."""
    raw = tomllib.loads(_spec_toml("w14k"))
    for bad in (f"a{C1}b", f"a{RLO}b", f"a{TAG_A}b", f"a{chr(0x200B)}b", f"a{chr(0xFEFF)}b"):
        r2 = json.loads(json.dumps(raw))
        r2["tables"]["inv"]["columns"][bad] = "plain"
        with pytest.raises(SpecError, match="forbidden control character"):
            parse_spec_dict(r2)

    names = (f"a{C1}b", f"c{RLO}d", f"e{TAG_A}f")
    cols = ", ".join(f'"{n}" text' for n in names)
    dsn = newdb(pg, "w14kinit", f'CREATE TABLE public.w14i (id bigint PRIMARY KEY, {cols}, "{FA_NAME}" text)')
    out = introspect_init_toml(dsn, ["public.w14i"], role_prefix="w14kinit", tenancy="single")
    assert out.count("# SKIPPED column with control/bidi/invisible characters: ") == 3, out
    assert all(ch not in out for ch in (C1, RLO, TAG_A, ZWNJ)), out
    bound = next(iter(tomllib.loads(out)["tables"].values()))["columns"]
    assert FA_NAME in bound and not set(names) & bound.keys(), bound

    p = "w14k"
    db = _prepare_app(pg, p)
    with psycopg.connect(pg.dsn(f"{p}_tbl", "pw", db), autocommit=True) as c:
        c.execute(psql.SQL('CREATE TYPE "{}".st AS ENUM ({}, {})').format(
            psql.SQL(f"{p}_app"), psql.Literal("open"), psql.Literal(FA_NAME)))
        c.execute(psql.SQL('ALTER TABLE "{}".invoices ADD COLUMN {} "{}".st NOT NULL DEFAULT {}').format(
            psql.SQL(f"{p}_app"), psql.Identifier(FA_NAME), psql.SQL(f"{p}_app"), psql.Literal(FA_NAME)))
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p, inv_cols_extra=f'"{FA_NAME}" = "plain"\n')))
    tinfo = introspect_spec_tables(pg.superuser_dsn(db), spec)
    assert tinfo["inv"].enum_cols[FA_NAME]["labels"] == ["open", FA_NAME]
    comp = compile_spec(spec, table_info=tinfo)
    pw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(db), comp, passwords=pw)
    _manifest_ok(Cage(pg=pg, p=p, db=db, spec=spec, comp=comp, pw=pw, roles=comp.roles))
    su(pg.superuser_dsn(db), psql.SQL('ALTER TYPE "{}".st RENAME VALUE {} TO {}').format(
        psql.SQL(f"{p}_app"), psql.Literal("open"), psql.Literal(f"a{C1}b{RLO}c")).as_string(None))
    with pytest.raises(SpecError, match="forbidden control, invisible/bidi character") as refused:
        introspect_spec_tables(pg.superuser_dsn(db), spec)
    assert C1 not in str(refused.value) and RLO not in str(refused.value)


def test_w14_cd5_descriptor_out_never_lands_on_a_login_secret(
        pg: EphemeralPostgres, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """CD-5: `install --descriptor-out` inside `--secrets-dir` could publish the descriptor under a login secret's
    final or staged name. It is refused before the database or any file is touched."""
    p = "w14i"
    db = _prepare_app(pg, p)
    spec_file = tmp_path / "pgcage.toml"
    spec_file.write_text(_spec_toml(p), encoding="utf-8")
    sec = tmp_path / "sec"
    sec.mkdir(mode=0o700)
    monkeypatch.chdir(tmp_path)
    for target in (sec / f"{p}_exec.json", sec / f".{p}_admin.json.staged", sec / ".." / "sec" / f"{p}_auditor.json"):
        with pytest.raises(SystemExit) as exc:
            cli.main(["install", "--spec", str(spec_file), "--dsn", pg.superuser_dsn(db), "--secrets-dir", str(sec),
                      "--descriptor-out", str(target)])
        assert "--descriptor-out collides with a reserved login secret file" in str(exc.value.code), exc.value.code
        assert os.listdir(sec) == []
    assert su_q(pg.superuser_dsn(db), f"SELECT count(*) FROM pg_roles WHERE rolname = '{p}_exec'") == 0


def su_q(dsn: str, query: str) -> Any:
    with psycopg.connect(dsn, autocommit=True) as c:
        return c.execute(query).fetchone()[0]


def test_w14_cd7b_malformed_conninfo_is_incomplete_not_fail(pg: EphemeralPostgres) -> None:
    """CD-7b(3): a client-side refusal (malformed conninfo: ProgrammingError, no SQLSTATE) never reached the server;
    the check is INCOMPLETE (exit 2), not a catalog FAIL (exit 1), and the DSN is never echoed."""
    cage = _tableless(pg, "w14x")
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    res = check_manifest_v7("host=foo bar password=s3cr3t-w14", lock, spec=cage.spec)
    codes = {(f.code, f.severity) for f in res.findings}
    assert ("CONNECTION_FAILED", "INCOMPLETE") in codes and ("CATALOG_ACCESS_ERROR", "FAIL") not in codes, codes
    assert res.exit_code == 2 and "s3cr3t-w14" not in json.dumps(res.to_dict(), default=str)

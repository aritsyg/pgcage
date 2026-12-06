"""Live PostgreSQL 18.7 regressions for Wave 13 Round 10 (W13-FIX).

AB-1 transitive SECURITY DEFINER reach; AB-2 materialized views over SQL-standard functions; AB-3 system-catalog and
PUBLIC parameter grants; AB-4 `revoke_subtree_v1` on the bounded revocation path; AB-5 the v0.4 upgrade's exec
`transaction_timeout`; AB-14a tenant evidence on composite-key projections; CD-1 / CD-2 `try` through materialized
views; CD-6a the harness DSN under PGHOSTADDR. Plus AB-6, AB-9c, CD-3, CD-4, CD-7, CD-10b/d, CD-11a and CD-12a.
"""
from __future__ import annotations

import json
import os
import stat
import time
import tomllib
from pathlib import Path
from typing import Any, Iterator

import psycopg
import pytest
from psycopg.conninfo import make_conninfo

from pgcage import cli
from pgcage.audit import _branch_privs_on_rel
from pgcage.compiler import compile_spec, exec_transaction_timeout_sql, introspect_spec_tables
from pgcage.delegation import delegate
from pgcage.error_codes import classify_sqlstate
from pgcage.gha_runner import write_report_file
from pgcage.installer import LoginPasswords
from pgcage.leak_test import draft_spec, run_try
from pgcage.pg_harness import SOCKET_PORT, EphemeralPostgres, create_ephemeral_pg
from pgcage.spec import SpecError, encode_subject_key, parse_spec_dict, preset_toml_text
from pgcage.tokens import SecretFileError, load_secret_file_strict, new_token, token_sha256
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7
from pgcage.v5_runtime import _toml_str, introspect_init_toml, scan_projection_tuple
from pgcage.verifier import _bootstrap_spec_tables, _pick_approval_verb
from tests.test_v08_core_hardening import _err, _install, _spec_toml
from tests.test_v08_try_witness_audit import SHOP, caged_attempts, newdb, su
from tests.test_w6_core_attest_migrate import _bg, _parked, _wait_lock_waiter
from tests.test_w7_core_attest_migrate import _fails, _tamper

pytestmark = pytest.mark.needs_pg

ZWSP, RLO, TAG_A = chr(0x200B), chr(0x202E), chr(0xE0041)
ZWNJ = chr(0x200C)
FA_NAME = "".join(map(chr, (0x0646, 0x0627, 0x0645, 0x200C, 0x0647, 0x0627)))  # Persian, needs ZWNJ
BS = chr(92)


@pytest.fixture(scope="module")
def pg() -> Iterator[EphemeralPostgres]:
    with create_ephemeral_pg() as cluster:
        yield cluster


def _messages(cage: Any, lock: dict[str, Any], code: str) -> list[str]:
    chk = check_manifest_v7(cage.dsn(cage.roles.auditor), lock, spec=cage.spec)
    return [f.message for f in chk.findings if f.code == code]


# ---------------------------------------------------------------------------
# Domain A + B
# ---------------------------------------------------------------------------

def _chain(p: str, inner_owner: str, inner_body: str, hops: int) -> tuple[str, str]:
    """`hops` PUBLIC-unreachable SECURITY DEFINER wrappers: `{p}_api<i>` owns hop i and alone may run hop i-1; the
    outermost is PUBLIC-executable. Hop 0 (`inner_owner`) reads the protected relation."""
    fns = [f"public.{p}_h{i}()" for i in range(hops + 1)]
    plant = [f"CREATE ROLE {p}_api{i} NOLOGIN" for i in range(1, hops + 1)]
    plant += [f"CREATE FUNCTION {fns[0]} RETURNS bigint SECURITY DEFINER LANGUAGE sql AS '{inner_body}'",
              f"ALTER FUNCTION {fns[0]} OWNER TO {inner_owner}"]
    for i in range(1, hops + 1):
        plant += [f"REVOKE EXECUTE ON FUNCTION {fns[i - 1]} FROM PUBLIC",
                  f"GRANT EXECUTE ON FUNCTION {fns[i - 1]} TO {p}_api{i}",
                  f"CREATE FUNCTION {fns[i]} RETURNS bigint SECURITY DEFINER LANGUAGE sql AS 'SELECT {fns[i - 1]}'",
                  f"ALTER FUNCTION {fns[i]} OWNER TO {p}_api{i}"]
    revert = [f"DROP FUNCTION {', '.join(reversed(fns))}"] + [f"DROP ROLE {p}_api{i}" for i in range(1, hops + 1)]
    return "; ".join(plant), "; ".join(revert)


def test_w13_ab1_transitive_secdef_reach_fails_check(pg: EphemeralPostgres) -> None:
    """AB-1: an outer PUBLIC SECURITY DEFINER wrapper owned by a privilege-less role that may run an inner definer
    routine over the bound table (two hops) or the journal (one hop) hands `exec` every tenant's rows; the check
    looked at the outer owner only. A broken chain (the wrapper owner may not run the inner routine) stays clean."""
    cage = _install(pg, "w13s", journal=True)
    p = cage.p
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    table = _chain(p, f"{p}_tbl", f'SELECT count(*) FROM "{p}_app".invoices', hops=2)
    cage.su(table[0])
    try:
        with cage.conn(cage.roles.exec) as ec:  # the exploit: 80 rows of both tenants, no grant token
            assert ec.execute(f"SELECT public.{p}_h2()").fetchone()[0] == 80
        msgs = _messages(cage, lock, "FOREIGN_SECDEF_CALLABLE")
        assert len(msgs) == 1 and f"public.{p}_h2() owned by {p}_api2" in msgs[0] and "transitively" in msgs[0], msgs
    finally:
        cage.su(table[1])
    _tamper(cage, lock, *table, "FOREIGN_SECDEF_CALLABLE")
    _tamper(cage, lock, *_chain(p, f"{p}_jown", f'SELECT count(*) FROM "{p}_jl".postings', hops=1),
            "FOREIGN_SECDEF_CALLABLE")
    # Negative control: the middle owner loses EXECUTE on the inner routine, so the chain reaches nothing.
    cage.su(table[0] + f"; REVOKE EXECUTE ON FUNCTION public.{p}_h0() FROM {p}_api1")
    try:
        assert "FOREIGN_SECDEF_CALLABLE" not in _fails(cage, lock)
    finally:
        cage.su(table[1])


def test_w13_ab2_matview_over_an_atomic_function_is_a_bound_table_view(pg: EphemeralPostgres) -> None:
    """AB-2: a materialized view filled by a SQL-standard (BEGIN ATOMIC) function over the bound table stores every
    tenant's rows; PUBLIC SELECT on it was only a WARN. A plain view calling the same function runs it as the caller
    and stays a WARN."""
    cage = _install(pg, "w13m")
    p = cage.p
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    fn = (f'CREATE FUNCTION public.w13m_ids() RETURNS SETOF bigint LANGUAGE sql STABLE BEGIN ATOMIC '
          f'SELECT id FROM "{p}_app".invoices; END')
    plant = (f"{fn}; CREATE MATERIALIZED VIEW public.w13m_mv AS SELECT * FROM public.w13m_ids() AS r(id); "
             "GRANT SELECT ON public.w13m_mv TO PUBLIC")
    revert = "DROP MATERIALIZED VIEW public.w13m_mv; DROP FUNCTION public.w13m_ids()"
    cage.su(plant)
    try:
        with cage.conn(cage.roles.exec) as ec:
            assert ec.execute("SELECT count(*) FROM public.w13m_mv").fetchone()[0] == 80
        msgs = _messages(cage, lock, "BOUND_TABLE_PUBLIC_PRIVILEGE")
        assert any("public.w13m_mv" in m and "materialized view over the bound table" in m for m in msgs), msgs
    finally:
        cage.su(revert)
    _tamper(cage, lock, plant, revert, "BOUND_TABLE_PUBLIC_PRIVILEGE")
    cage.su(f"{fn}; CREATE VIEW public.w13m_v AS SELECT * FROM public.w13m_ids() AS r(id); "
            "GRANT SELECT ON public.w13m_v TO PUBLIC")
    try:
        with cage.conn(cage.roles.exec) as ec:
            assert _err(lambda: ec.execute("SELECT count(*) FROM public.w13m_v"))[0] == "42501"
        assert "BOUND_TABLE_PUBLIC_PRIVILEGE" not in _fails(cage, lock)
    finally:
        cage.su("DROP VIEW public.w13m_v; DROP FUNCTION public.w13m_ids()")


def test_w13_ab3a_system_catalog_grants_fail(pg: EphemeralPostgres) -> None:
    """AB-3a: a direct grant on a system catalog to a cage role (`pg_statistic`: masked columns' histograms; column
    SELECT on the shared `pg_authid`: password verifiers), and the same to PUBLIC, passed check and lock."""
    cage = _install(pg, "w13c")
    ex = cage.roles.exec
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    for plant, revert in ((f"GRANT SELECT ON pg_catalog.pg_statistic TO {ex}", f"REVOKE SELECT ON pg_catalog.pg_statistic FROM {ex}"),
                          (f"GRANT SELECT (rolname, rolpassword) ON pg_catalog.pg_authid TO {ex}",
                           f"REVOKE SELECT (rolname, rolpassword) ON pg_catalog.pg_authid FROM {ex}")):
        _tamper(cage, lock, plant, revert, "CAGE_ROLE_FOREIGN_PRIVILEGE")
    cage.su(f"GRANT SELECT (rolname, rolpassword) ON pg_catalog.pg_authid TO {ex}")
    try:  # two column grants on one relation: one finding
        assert _messages(cage, lock, "CAGE_ROLE_FOREIGN_PRIVILEGE") == [
            f"cage role {ex} holds an uncompiled privilege on relation pg_catalog.pg_authid"]
    finally:
        cage.su(f"REVOKE SELECT (rolname, rolpassword) ON pg_catalog.pg_authid FROM {ex}")
    for plant, revert in (("GRANT SELECT ON pg_catalog.pg_statistic TO PUBLIC", "REVOKE SELECT ON pg_catalog.pg_statistic FROM PUBLIC"),
                          ("GRANT SELECT (rolpassword) ON pg_catalog.pg_authid TO PUBLIC",
                           "REVOKE SELECT (rolpassword) ON pg_catalog.pg_authid FROM PUBLIC")):
        _tamper(cage, lock, plant, revert, "UNTRUSTED_PG_CATALOG_OBJECT")
    cage.su("GRANT SELECT (rolpassword) ON pg_catalog.pg_authid TO PUBLIC")
    try:
        assert _messages(cage, lock, "UNTRUSTED_PG_CATALOG_OBJECT") == [
            "PUBLIC holds SELECT on pg_catalog.pg_authid(rolpassword), which initdb never granted (every cage login "
            "inherits it)"]
    finally:
        cage.su("REVOKE SELECT (rolpassword) ON pg_catalog.pg_authid FROM PUBLIC")


def test_w13_ab3b_public_parameter_grants_beyond_the_guarded_two(pg: EphemeralPostgres) -> None:
    """AB-3b: PUBLIC ALTER SYSTEM on any parameter, or PUBLIC SET on a non-user parameter, fails; PUBLIC SET on a
    parameter every user may already SET (`work_mem`) stays clean."""
    cage = _install(pg, "w13g")
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    for priv in ("ALTER SYSTEM", "SET"):
        _tamper(cage, lock, f"GRANT {priv} ON PARAMETER log_statement TO PUBLIC",
                f"REVOKE {priv} ON PARAMETER log_statement FROM PUBLIC", "CAGE_ROLE_FOREIGN_PRIVILEGE")
    cage.su("GRANT SET ON PARAMETER work_mem TO PUBLIC")
    try:
        assert "CAGE_ROLE_FOREIGN_PRIVILEGE" not in _fails(cage, lock)
    finally:
        cage.su("REVOKE SET ON PARAMETER work_mem FROM PUBLIC")


def test_w13_ab4_revoke_subtree_is_not_held_off_by_a_parked_exec_session(pg: EphemeralPostgres) -> None:
    """AB-4: a parked exec admission holds the tenant fence; revoke_subtree_v1 waited 2 s on it and failed 55P03
    without revoking. It now takes the bounded revocation path: done at once, and the parked admission aborts."""
    cage = _install(pg, "w13d", delegation=True)
    r = cage.roles
    root = cage.mint_agent(delegable=True)
    with cage.conn(r.exec) as ec:
        child, _ = delegate(ec, root, {"label": "kid"})
    parked = _parked(cage, r.exec)
    assert cage.submit(child, "op_w13d_park", 1001, 100, conn=parked)["status"] == "APPROVED"
    try:
        with cage.conn(r.exec) as ec:
            t0 = time.monotonic()
            out = ec.execute("SELECT pgcage_api.revoke_subtree_v1(%s, %s)", (root, token_sha256(child))).fetchone()[0]
            assert time.monotonic() - t0 < 1.5, "never the 2 s lock_timeout"
        assert out["ok"] is True and out["target_revoked"] is True, out
        assert _err(parked.commit)[0] == "28000"
    finally:
        parked.close()
    with cage.conn(r.exec) as ec:
        assert _err(lambda: ec.execute("SELECT agent_api.describe_v1(%s)", (child,))) == ("28000", "GRANT_INVALID")
        assert ec.execute("SELECT agent_api.describe_v1(%s)", (root,)).fetchone()[0]["delegable"] is True
    assert cage.claim() is None


def test_w13_ab4_caller_revoked_while_waiting_is_refused(pg: EphemeralPostgres) -> None:
    """AB-4 / W2 A-10: the caller's own lineage is revoked by a transaction that commits while revoke_subtree_v1
    waits on the fence: the call is refused (28000) after the fact, never "revoke from a dead key"."""
    cage = _install(pg, "w13e", delegation=True)
    r = cage.roles
    root = cage.mint_agent(delegable=True)
    with cage.conn(r.exec) as ec:
        child, _ = delegate(ec, root, {"label": "kid", "delegable": True})
        grand, _ = delegate(ec, child, {"label": "grand"})
    issuer = _parked(cage, r.agent_issuer)
    assert issuer.execute("SELECT pgcage_api.revoke_agent_grant_v1(%s)", (token_sha256(root),)).fetchone()[0] is True

    def revoke_grand() -> Any:
        with cage.conn(r.exec) as ec:
            return ec.execute("SELECT pgcage_api.revoke_subtree_v1(%s, %s)", (child, token_sha256(grand))).fetchone()[0]

    try:
        t, out = _bg(revoke_grand)
        _wait_lock_waiter(cage, r.exec)
        issuer.commit()
        t.join()
    finally:
        issuer.close()
    assert out.get("error") == ("28000", "GRANT_INVALID"), out
    assert cage.su("SELECT count(*) FROM pgcage.admin_events WHERE op = 'revoke_subtree'")[0][0] == 0
    # Self-revocation (target = caller) needs no post-check and still works.
    other = cage.mint_agent(delegable=True)
    with cage.conn(r.exec) as ec:
        out2 = ec.execute("SELECT pgcage_api.revoke_subtree_v1(%s, %s)", (other, token_sha256(other))).fetchone()[0]
    assert out2["ok"] is True and out2["target_revoked"] is True, out2




_PROJ_SPEC = """spec = 1
[cage]
role_prefix = "w13pj"
tenancy = "column"
tenant_type = "text"

[tables.invoices]
schema = "public"
table = "w13_invoices"
owner = "w13_owner"
tenant = "org"
key = ["org", "id"]
[tables.invoices.columns]
org = "plain"
id = "plain"
[tables.invoices.readers.get_invoice]
mode = "get"

[pools.refunds]
kind = "outbox"
unit = "cents"
window = "24h"
cap = 1000
count = 10

[verbs.refund]
kind = "outbox"
table = "invoices"
pool = "refunds"
amount_arg = "amount_cents"
[verbs.refund.args.amount_cents]
type = "int"
min = 1
max = 100
[verbs.refund.approval]
mode = "auto"
max_single = 100
[verbs.refund.projection]
schema = "public"
table = "w13_refunds"
subject_column = "subject_key"
amount_column = "amount_cents"
"""


def test_w13_ab14a_composite_key_projection_without_tenant_column(pg: EphemeralPostgres) -> None:
    """AB-14a: a (tenant, id) binding whose projection table has no tenant column matched on the bare `id`, never
    checking which tenant's row it was. Only the framed subject_key (it carries the tenant) matches now."""
    spec = parse_spec_dict(tomllib.loads(_PROJ_SPEC))
    skey = encode_subject_key([("text", "t1"), ("bigint", "1001")])
    other = encode_subject_key([("text", "t2"), ("bigint", "1001")])
    uids = {"bare": "7a2c8a3e-0d4b-4c2a-9e7f-3b5d1a2c4e01", "framed": "7a2c8a3e-0d4b-4c2a-9e7f-3b5d1a2c4e02",
            "other": "7a2c8a3e-0d4b-4c2a-9e7f-3b5d1a2c4e03"}
    dsn = newdb(pg, "w13proj", "CREATE TABLE public.w13_refunds (action_uid uuid NOT NULL, subject_key text NOT NULL, "
                "amount_cents bigint NOT NULL, provider_ref text NOT NULL)",
                f"INSERT INTO public.w13_refunds VALUES ('{uids['bare']}', '1001', 100, 'pr_1'), "
                f"('{uids['framed']}', '{skey}', 100, 'pr_1'), ('{uids['other']}', '{other}', 100, 'pr_1')")

    def scan(kind: str) -> dict[str, Any]:
        return scan_projection_tuple(dsn, spec, {"verb": "refund", "action_uid": uids[kind], "amount": 100,
                                                 "subject_key": skey, "external_ref": "pr_1", "tenant_id": "t1"})

    assert scan("bare") == {"found": True, "matched": False, "reason": "MISSING_PROJECTION_TENANT_COLUMN"}
    assert scan("framed")["matched"] is True
    assert scan("other")["matched"] is False


def test_w13_ab6_percent_in_identifiers(pg: EphemeralPostgres) -> None:
    """AB-6: a `%` in a bound key column or table name was parsed as a psycopg placeholder (ProgrammingError) by
    install-time introspection and by the verifier's synthetic seeding."""
    raw = tomllib.loads(_PROJ_SPEC.replace('tenancy = "column"\ntenant_type = "text"', 'tenancy = "single"')
                        .replace('tenant = "org"\nkey = ["org", "id"]', 'key = ["i%d"]')
                        .replace('org = "plain"\nid = "plain"', '"i%d" = "plain"')
                        .replace('table = "w13_invoices"', 'table = "w13%inv"').replace('owner = "w13_owner"', 'owner = "w13pct_owner"'))
    del raw["verbs"]["refund"]["projection"]
    spec = parse_spec_dict(raw)
    dsn = newdb(pg, "w13pct", "CREATE ROLE w13pct_owner NOLOGIN",
                'CREATE TABLE public."w13%inv" ("i%d" bigint PRIMARY KEY)', 'ALTER TABLE public."w13%inv" OWNER TO w13pct_owner')
    assert introspect_spec_tables(dsn, spec)["invoices"].col_types["i%d"] == "bigint"
    dsn2 = newdb(pg, "w13pct2")
    with psycopg.connect(dsn2, autocommit=True) as c:
        _bootstrap_spec_tables(c, spec)
        assert c.execute('SELECT count(*) FROM public."w13%inv"').fetchone()[0] == 1


def test_w13_ab9c_threshold_verb_that_can_never_await_approval() -> None:
    """AB-9c: `verify` picked a threshold verb as its approval probe even when auto_max == max_single, where
    AWAITING_APPROVAL is unreachable."""
    raw = tomllib.loads(_spec_toml("w13v"))
    assert _pick_approval_verb(parse_spec_dict(raw)).name == "refund"
    raw["verbs"]["refund"]["approval"]["auto_max"] = 100000
    assert _pick_approval_verb(parse_spec_dict(raw)) is None


# ---------------------------------------------------------------------------
# Domain C + D
# ---------------------------------------------------------------------------

_MATVIEWS = (
    *SHOP, "INSERT INTO shop.orders VALUES ('00000000-0000-0000-0000-000000000001', 1, 'paid', 'TOPSECRET')",
    "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
    "CREATE VIEW app.v_inv WITH (security_invoker = true) AS SELECT * FROM shop.orders",
    "CREATE VIEW app.v_def AS SELECT * FROM shop.orders",
    "CREATE VIEW app.v_def_over_inv AS SELECT * FROM app.v_inv",
    "CREATE VIEW app.v_inv_over_def WITH (security_invoker = true) AS SELECT * FROM app.v_def",
    "CREATE MATERIALIZED VIEW app.mv_over_inv AS SELECT * FROM app.v_inv",
    "CREATE MATERIALIZED VIEW app.mv_over_def_inv AS SELECT * FROM app.v_def_over_inv",
    "CREATE MATERIALIZED VIEW app.mv_over_inv_def AS SELECT * FROM app.v_inv_over_def",
    "CREATE MATERIALIZED VIEW app.mv_priv AS SELECT * FROM app.v_inv",
    "CREATE VIEW app.v_inv_over_mv_priv WITH (security_invoker = true) AS SELECT * FROM app.mv_priv",
    "GRANT SELECT ON app.mv_over_inv, app.mv_over_def_inv, app.mv_over_inv_def, app.v_def_over_inv, "
    "app.v_inv_over_mv_priv TO PUBLIC",
)
_MV_ROUTES = ("app.mv_over_inv", "app.mv_over_def_inv", "app.mv_over_inv_def")
_MV_CLEAN = ("app.v_def_over_inv", "app.v_inv_over_mv_priv")


def test_w13_cd1_try_reports_matviews_over_security_invoker_views(pg: EphemeralPostgres) -> None:
    """CD-1: REFRESH reads a materialized view's query as its owner, security_invoker views included, so PUBLIC
    SELECT on `mv -> v_inv -> orders` (and through definer views on either side) serves every row; `try` pruned
    the invoker view and said confined. A definer view over an invoker view, and an invoker view over a private
    materialized view, stay refused and unreported."""
    dsn = newdb(pg, "w13cd1", *_MATVIEWS)
    hook = caged_attempts("w13c1_exec", *(f"SELECT note FROM {r}" for r in (*_MV_ROUTES, *_MV_CLEAN)))
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w13c1", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {**{f"SELECT note FROM {r}": "OK" for r in _MV_ROUTES},
                         **{f"SELECT note FROM {r}": "42501" for r in _MV_CLEAN}}
    routes = {r["relation"]: r for r in rep["rehearsal"]["privilege_check"]["relation_routes"]}
    assert set(_MV_ROUTES) <= routes.keys() and not set(_MV_CLEAN) & routes.keys(), routes
    assert all(routes[r]["via"] == "materialized view" and routes[r]["tables"] == ["shop.orders"] for r in _MV_ROUTES)
    assert rep["rehearsal"]["outcome"] == "FAILED"
    ro = run_try(dsn, role_prefix="w13c1", tables=("shop.orders",))["worst_case"]["direct_table_access"]
    assert ro["confined"] is False and {r["relation"] for r in ro["relation_routes"]} == set(_MV_ROUTES), ro


def test_w13_cd1_definer_view_over_invoker_view_stays_clean(pg: EphemeralPostgres) -> None:
    """CD-1 negative control: without a materialized view on top, a pending invoker step never becomes a route."""
    dsn = newdb(pg, "w13cd1n", *SHOP, "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
                "CREATE VIEW app.v_inv WITH (security_invoker = true) AS SELECT * FROM shop.orders",
                "CREATE VIEW app.v_def_over_inv AS SELECT * FROM app.v_inv", "GRANT SELECT ON app.v_def_over_inv TO PUBLIC")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w13c2", tables=("shop.orders",))
    assert rep["rehearsal"]["privilege_check"]["relation_routes"] == []
    assert rep["rehearsal"]["outcome"] == "ROLLED_BACK"


def test_w13_cd2_try_anchors_functions_a_matview_runs(pg: EphemeralPostgres) -> None:
    """CD-2: a PUBLIC-readable materialized view filled by a private helper that reads the bound table serves its
    rows to the agent. A plain view calling the same helper runs it as the caller and stays unreported."""
    dsn = newdb(pg, "w13cd2", *SHOP,
                "INSERT INTO shop.orders VALUES ('00000000-0000-0000-0000-000000000001', 1, 'paid', 'TOPSECRET')",
                "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
                "CREATE FUNCTION app.leak() RETURNS SETOF text LANGUAGE plpgsql AS "
                "$$ BEGIN RETURN QUERY SELECT note FROM shop.orders; END $$",
                "REVOKE EXECUTE ON FUNCTION app.leak() FROM PUBLIC",
                "CREATE MATERIALIZED VIEW app.mv_fn AS SELECT * FROM app.leak() AS l(note)",
                "CREATE VIEW app.v_fn AS SELECT * FROM app.leak() AS l(note)",
                "GRANT SELECT ON app.mv_fn, app.v_fn TO PUBLIC")
    hook = caged_attempts("w13f_exec", "SELECT note FROM app.mv_fn", "SELECT note FROM app.v_fn")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w13f", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {"SELECT note FROM app.mv_fn": "OK", "SELECT note FROM app.v_fn": "42501"}
    routes = {r["relation"]: r for r in rep["rehearsal"]["privilege_check"]["relation_routes"]}
    assert routes["app.mv_fn"]["via"] == "materialized view running app.leak()", routes
    assert "app.v_fn" not in routes and rep["rehearsal"]["outcome"] == "FAILED"


def test_w13_cd6a_harness_dsn_ignores_pghostaddr(pg: EphemeralPostgres, monkeypatch: pytest.MonkeyPatch) -> None:
    """CD-6a: libpq prefers an inherited PGHOSTADDR over the Unix-socket host, so the harness DSN could reach a TCP
    server. `hostaddr=''` pins the socket; the started cluster was verified to be our own."""
    monkeypatch.setenv("PGHOSTADDR", "192.0.2.1")
    monkeypatch.setenv("PGCONNECT_TIMEOUT", "2")
    dsn = pg.superuser_dsn("postgres")
    assert "hostaddr=''" in dsn
    with psycopg.connect(dsn, autocommit=True) as c:
        addr, data_dir = c.execute("SELECT inet_client_addr(), current_setting('data_directory')").fetchone()
    assert addr is None and os.path.realpath(data_dir) == os.path.realpath(pg.data_dir)
    bare = make_conninfo(host=str(pg.sock_dir), port=SOCKET_PORT, user=pg.superuser, password=pg.superuser_password,
                         dbname="postgres")
    with pytest.raises(psycopg.OperationalError):  # the threat: the same DSN without hostaddr goes over TCP
        psycopg.connect(bare).close()


def test_w13_cd4_init_escapes_invisible_characters(pg: EphemeralPostgres) -> None:
    """CD-4: `pgcage init` wrote C1 / bidi / zero-width / tag characters raw into TOML keys, and a zero-width
    character inside `ssn` defeated the secret-column exclusion. W14 CD-4: a bidi name (which the spec grammar now
    refuses) is skipped, never bound; a ZWNJ name (Persian) stays legal and is bound, escaped."""
    ssn, flip = f"ss{ZWNJ}n", f"a{RLO}b"
    dsn = newdb(pg, "w13init", f'CREATE TABLE public.w13i (id bigint PRIMARY KEY, "{ssn}" text, "{flip}" text, '
                f'"{FA_NAME}" text)')
    out = introspect_init_toml(dsn, ["public.w13i"], role_prefix="w13init", tenancy="single")
    assert all(ch not in out for ch in (ZWNJ, RLO)), out
    assert "# EXCLUDED secret-like column" in out
    assert "# SKIPPED column with control/bidi/invisible characters: a b" in out, out
    parsed = tomllib.loads(out)
    cols = next(iter(parsed["tables"].values()))["columns"]
    assert FA_NAME in cols and flip not in cols and ssn not in cols, cols
    assert FA_NAME.replace(ZWNJ, f"{BS}u200c") in out
    s = f"x{RLO}{TAG_A}{chr(0x85)}é{chr(0x7f)}"
    assert _toml_str(s) == f'"x{BS}u202e{BS}U000e0041{BS}u0085é{BS}u007f"'
    assert tomllib.loads(f"k = {_toml_str(s)}")["k"] == s


def test_w13_cd3_owner_grant_files_stay_flat_and_unique(tmp_path: Path) -> None:
    """CD-3: `plan --out-dir` used raw owner names in file names (`org/app_owner`, `../01_roles`) and could overwrite
    a sibling plan file; it created the directory before the symlink / workspace checks."""
    od = tmp_path / "plan"
    for owner in ("org/app_owner", "../01_roles", "app_owner"):
        name = cli._owner_grants_name(od, owner)
        assert "/" not in name and name.startswith("02_owner_grants_") and name.endswith(".sql"), name
    assert cli._owner_grants_name(od, "app_owner") == "02_owner_grants_app_owner.sql"
    assert not od.exists()
    taken: set[tuple[int, int]] = set()
    write_report_file(od / "01_roles.sql", "one", taken=taken)
    with pytest.raises(ValueError, match="already written"):
        write_report_file(od / "x" / ".." / "01_roles.sql", "two", taken=taken)
    assert (od / "01_roles.sql").read_text(encoding="utf-8") == "one"


def test_w13_cd7_strict_reader_refuses_mode_zero(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """CD-7: the hardlink-less publisher writes at the final name under mode 0 before `fchmod 0600`; a root reader
    (CAP_DAC_OVERRIDE) accepted that truncated staging state. Mode 0 is refused; 0400 / 0440 are still fine."""
    f = tmp_path / "secret"
    f.write_text(new_token() + "\n", encoding="utf-8")
    real_fstat = os.fstat
    mode = {"bits": 0}

    def fake_fstat(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return st
        return os.stat_result((stat.S_IFREG | mode["bits"], *tuple(st)[1:10]))

    monkeypatch.setattr(os, "fstat", fake_fstat)
    for k8s in (False, True):
        with pytest.raises(SecretFileError, match="not readable"):
            load_secret_file_strict(f, label="token", allow_k8s_symlink=k8s)
    for bits, k8s in ((0o400, False), (0o600, False), (0o440, True), (0o400, True)):
        mode["bits"] = bits
        assert load_secret_file_strict(f, label="token", allow_k8s_symlink=k8s).startswith("pgc1_")


def test_w13_cd10_escape_and_root_limit_guidance() -> None:
    """CD-10b: bare `check` / `audit` text kept `##[` workflow commands. CD-10d: CAP_DELEGATION_ROOT_LIMIT had only
    the generic P0402 guidance."""
    assert "##[" not in cli.escape("x ##[error]boom") and "# #" in cli.escape("x ##[error]boom")
    info = classify_sqlstate("P0402", "CAP_DELEGATION_ROOT_LIMIT")
    assert "max_grants_per_root" in json.dumps(info), info


def test_w13_cd11a_empty_tables_selector_is_refused() -> None:
    """CD-11a: `--tables ""` parsed to no selector and silently widened the draft to the whole catalog."""
    for only in (("",), (",",), (" , ",)):
        with pytest.raises(SpecError, match="--tables must name at least one table"):
            draft_spec(None, [], role_names=[], only=only)  # type: ignore[arg-type]


def test_w13_cd12a_superuser_maintain_only_from_pg17() -> None:
    """CD-12a: the superuser branch added MAINTAIN on PostgreSQL 16, where the privilege does not exist."""
    rel = {"kind": "r", "acl": [], "effective": {}}
    for ver, has in ((160004, False), (170000, True), (180007, True)):
        st = {"roles": {"boss": {"superuser": True}}, "meta": {"server_version_num": ver}}
        assert ("MAINTAIN" in _branch_privs_on_rel(st, rel, {"boss"}, "boss")) is has

"""v0.8 hardening · `pgcage try`, the Worst-Case Card, `policy_witness.py`, `audit.py` and `catalog.py`.

Regression suite for the W1-07 (F01-F26) and W1b-C (C-02, C-09 ... C-18) findings. Everything that
makes a claim about PostgreSQL runs against a live PostgreSQL 18.7 cluster; where a finding is "the
tool said X while the database did Y", the test executes Y for real and compares.

* `try --rehearse`   F01 / C-02 vacuous probes for a non-superuser installer, F03 probes not refused,
                     F02 / C-10 journal locks, F10 dead-on-arrival bindings, F22 lock sentence and the
                     CONCURRENT_DDL text heuristic, F26 non-empty journal, F11 v0.4 tenant_limits.
* Worst-Case Card    F04 / C-12 override_max vs live rows, F09 5,000-row truncation, F08 trifecta on a
                     key column, F16 secret-like key column, F19 plan diff basis, F25 caveats.
* draft / hygiene    C-18 PASSWORD false positives, F20 `--tables` identifiers, F21 dollar-tag enum.
* policy_witness     C-09 / C-16 factor key collision, held-fixed gates, replay hygiene, F24.
* X-ray + audit      F05 / F23 views, matviews, foreign tables and per-identity reach; F06, F07,
                     F12-F18, C-11 audit blind spots; the `manifest` -> `catalog` move.
"""

from __future__ import annotations

import inspect
import json
import os
import re
import subprocess
import sys
import time
import tomllib
from pathlib import Path
from typing import Any, Iterator

import psycopg
import pytest

import pgcage.audit as audit_mod
import pgcage.catalog as catalog_mod
from pgcage import leak_test, policy_witness
from pgcage.audit import run_audit
from pgcage.catalog import CatalogContext, snapshot
from pgcage.compiler import TableCatalogInfo, compile_spec, introspect_spec_tables
from pgcage.installer import LoginPasswords, install_v5
from pgcage.leak_test import (
    EXIT_ERROR,
    EXIT_OK,
    EXIT_REFUSED,
    GATE_ESCAPE_NOT_REFUSED,
    GATE_PROBE_SETUP,
    LIMITS_NOT_READ,
    OVERRIDE_EXCEEDED,
    OVERRIDE_UNBOUNDED,
    TenantLimits,
    TryRefused,
    assert_no_plaintext_password,
    build_worst_case_card,
    card_summary_line,
    count_password_clauses,
    parse_table_selectors,
    read_live_tenant_limits,
    render_card_markdown,
    render_card_text,
    render_try_text,
    run_try,
    try_exit_code,
)
from pgcage.migrator import plan_spec_migration
from pgcage.pg_harness import EphemeralPostgres, create_ephemeral_pg
from pgcage.policy_witness import compare_verb, replay_witness, witness_migration
from pgcage.spec import SpecError, parse_spec_dict
from pgcage.v5_runtime import PgCageV1Client, generate_token

pytestmark = pytest.mark.needs_pg


# ----------------------------------------------------------------------------------------------
# Harness
# ----------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def pg() -> Iterator[EphemeralPostgres]:
    """One password-authenticated PostgreSQL 18.7 cluster; every test gets its own database."""
    with create_ephemeral_pg() as cluster:
        with psycopg.connect(cluster.superuser_dsn("postgres"), autocommit=True) as c:
            assert c.execute("SHOW server_version_num").fetchone()[0].startswith("18"), "these tests pin PostgreSQL 18"
        yield cluster


def newdb(pg: EphemeralPostgres, name: str, *statements: str, owner: str | None = None) -> str:
    """Create database `name`, run `statements` in it as the cluster superuser, return its superuser DSN."""
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute(f'CREATE DATABASE "{name}"' + (f' OWNER "{owner}"' if owner else ""))
    dsn = pg.superuser_dsn(name)
    su(dsn, *statements)
    return dsn


def su(dsn: str, *statements: str) -> None:
    with psycopg.connect(dsn, autocommit=True) as c:
        for st in statements:
            c.execute(st)


def q(dsn: str, query: str, params: tuple = ()) -> list[tuple]:
    with psycopg.connect(dsn, autocommit=True) as c:
        cur = c.execute(query, params)
        return cur.fetchall() if cur.description else []


def sqlstate(dsn: str, *statements: str) -> str:
    """Run `statements` on one fresh connection; the SQLSTATE of the first failure, else `OK`."""
    try:
        with psycopg.connect(dsn, autocommit=True) as c:
            for st in statements:
                c.execute(st)
    except psycopg.Error as exc:
        return exc.sqlstate or "?"
    return "OK"


def roles_and_members(dsn: str) -> list[tuple]:
    return q(dsn, "SELECT 'role', rolname::text, NULL::text, NULL::text FROM pg_roles "
                  "UNION ALL SELECT 'member', pg_get_userbyid(roleid)::text, pg_get_userbyid(member)::text, "
                  "concat(admin_option, inherit_option, set_option) FROM pg_auth_members ORDER BY 1, 2, 3, 4")


def spec_file(tmp_path: Path, text: str, name: str = "pgcage.toml") -> str:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def rule(report: Any, code: str) -> Any:
    return report.rule(code)


SHOP = (
    "CREATE SCHEMA shop",
    "CREATE TABLE shop.orders (org_id uuid NOT NULL, id bigint NOT NULL, status text NOT NULL, note text, "
    "PRIMARY KEY (org_id, id))",
)
TABLE_PROBES = {"SELECT shop.orders", "INSERT shop.orders", "UPDATE shop.orders", "DELETE shop.orders",
                "TRUNCATE shop.orders"}


@pytest.fixture(scope="module")
def inst(pg: EphemeralPostgres) -> tuple[str, str]:
    """A non-superuser CREATEROLE installer - the only kind of admin a managed PostgreSQL offers."""
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute("CREATE ROLE inst LOGIN CREATEROLE NOSUPERUSER PASSWORD 'inst_pw'")
    return "inst", "inst_pw"


def inst_db(pg: EphemeralPostgres, inst: tuple[str, str], name: str) -> str:
    """A database owned by the CREATEROLE installer, with `shop.orders` created by it; returns ITS dsn."""
    newdb(pg, name, owner=inst[0])
    dsn = pg.dsn(inst[0], inst[1], name)
    su(dsn, *SHOP)
    return dsn


# ----------------------------------------------------------------------------------------------
# F01 / C-02 — the rehearsal's probes must really run as the caged role
# ----------------------------------------------------------------------------------------------

def test_f01_createrole_installer_rehearsal_runs_its_probes_as_the_caged_role(pg, inst) -> None:
    dsn = inst_db(pg, inst, "ns_clean")
    before = roles_and_members(pg.superuser_dsn("ns_clean"))
    seen: dict[str, Any] = {}

    def root_cause(conn: psycopg.Connection) -> None:
        # The install ran with createrole_self_grant = '': the creator holds ADMIN, but not SET, on the
        # caged role - so for this login SET ROLE itself is what raises 42501.
        seen["membership"] = conn.execute(
            "SELECT admin_option, inherit_option, set_option FROM pg_catalog.pg_auth_members "
            "WHERE roleid = 'nsx_exec'::regrole AND member = 'inst'::regrole").fetchall()
        conn.execute("SAVEPOINT t")
        try:
            conn.execute("SET LOCAL ROLE nsx_exec")
            seen["set_role"] = "OK"
        except psycopg.Error as exc:
            seen["set_role"] = exc.sqlstate
        conn.execute("ROLLBACK TO SAVEPOINT t")

    rep = run_try(dsn, rehearse_mode=True, role_prefix="nsx", _after_install=root_cause)
    r = rep["rehearsal"]
    assert seen == {"membership": [(True, False, False)], "set_role": "42501"}, seen
    assert r["outcome"] == "ROLLED_BACK" and try_exit_code(rep) == EXIT_OK, r
    assert (r["refused"], r["total"]) == (14, 14) and {p["sqlstate"] for p in r["probes"]} == {"42501"}
    # The probes were only run after the session proved it IS the caged role, through a self-grant.
    assert r["probe_identity"] == {
        "role": "nsx_exec", "self_grant": True,
        "set_role": "granted to itself for the rehearsal (WITH SET TRUE, INHERIT FALSE); rolled back"}
    controls = r["positive_controls"]
    assert [c["passed"] for c in controls] == [True, True, True]
    assert controls[0]["sqlstate"] == "OK" and controls[1]["sqlstate"] == "OK", "an allowed statement is NOT 42501"
    # The API call got INTO its routine: the refusal is the routine's own login-bound guard, not an ACL denial.
    assert controls[2]["sqlstate"] == "42501" and controls[2]["routine_guard"] == "WRONG_PRINCIPAL"
    assert all(c["holds"] is True for c in r["target_contracts"])
    assert r["catalog_identical"] is True and r["cage_roles_left_behind"] == 0
    assert roles_and_members(pg.superuser_dsn("ns_clean")) == before, "the self-grant was rolled back with the rest"
    card = rep["worst_case"]
    assert card["direct_table_access"] == {"tables": 0, "confined": True, "observed": "live rehearsal",
                                           "line": leak_test.CLEAN_DIRECT_ACCESS}
    assert card["evidence"]["grades"]["direct_table_access"] == "LIVE_REHEARSAL"
    assert "probes ran as nsx_exec" in render_try_text(rep)
    # W4R1: the verdict on a bound table comes from the caged role's effective privileges, read as that role
    # BEFORE any statement is tried; only a statement that can do nothing but be refused is sent.
    check = r["privilege_check"]
    assert check["as_role"] == "nsx_exec" and "before any statement was tried" in check["basis"]
    assert check["tables"] == [{"table": "shop.orders", "binding": check["tables"][0]["binding"], "schema_usage": False,
                                "held": [], "held_by_privilege": {}}]
    by_probe = {p["probe"]: p for p in r["probes"]}
    for never in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "DROP"):  # W10 CD-6: never planted-code planning
        p = by_probe[f"{never} shop.orders"]
        assert (p["evidence"], p["executed"], p["refused"]) == ("effective privilege", False, True)
        assert p["not_executed"] == f"{never} on a user table is proved from effective privileges without planning the table"
    assert r["probe_evidence"]["by_statement"] == 8 and r["probe_evidence"]["by_effective_privilege"] == 6
    # Three of the fourteen are refused for ANY unprivileged login, cage or no cage: counted apart.
    assert r["probe_evidence"]["cage_attributable"] == {"refused": 11, "total": 11}
    assert r["probe_evidence"]["baseline"] == {"refused": 3, "total": 3}
    assert {p["probe"] for p in r["probes"] if p["attribution"] == "baseline"} == {
        "create a role", "create a schema", "read password hashes"}
    assert card["evidence"]["escape_probes"] == r["probe_evidence"]
    assert r["verification"] == {"status": "OK", "problems": []}


@pytest.mark.parametrize("who", ["createrole", "superuser"])
def test_f01_planted_leak_is_caught_as_not_refused_for_every_kind_of_installer(pg, inst, who: str) -> None:
    """Teeth: a cage that was deliberately opened must fail. v0.7 certified it `14/14` for the non-superuser."""
    dsn = inst_db(pg, inst, f"ns_leak_{who}")
    run_dsn = dsn if who == "createrole" else pg.superuser_dsn(f"ns_leak_{who}")
    before = roles_and_members(pg.superuser_dsn(f"ns_leak_{who}"))

    def open_the_cage(conn: psycopg.Connection) -> None:
        conn.execute("GRANT USAGE ON SCHEMA shop TO nsl_exec")
        conn.execute("GRANT ALL ON shop.orders TO nsl_exec")

    rep = run_try(run_dsn, rehearse_mode=True, role_prefix="nsl", _after_install=open_the_cage)
    r = rep["rehearsal"]
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == GATE_ESCAPE_NOT_REFUSED, r
    assert (r["refused"], r["total"]) == (9, 14)
    not_refused = {p["probe"]: p["sqlstate"] for p in r["probes"] if not p["refused"]}
    assert set(not_refused) == TABLE_PROBES, not_refused
    # W4R1: the role HOLDS the privilege, so no statement was sent at all - nothing fired, nothing was locked.
    assert set(not_refused.values()) == {"PRIVILEGE_HELD"}
    for p in r["probes"]:
        if p["table"]:
            assert p["executed"] is False and p["evidence"] == "effective privilege", p
    held = r["privilege_check"]["tables"][0]
    assert held["schema_usage"] is True and held["held"][:5] == ["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"]
    assert {"REFERENCES", "TRIGGER", "MAINTAIN"} <= set(held["held"]), "privileges no statement probe stands for count too"
    assert try_exit_code(rep) == EXIT_ERROR, "a refuted cage never exits 0"
    assert r["catalog_identical"] is True and r["cage_roles_left_behind"] == 0
    assert roles_and_members(pg.superuser_dsn(f"ns_leak_{who}")) == before
    # The card no longer stamps the strongest grade on the claim the run refuted.
    card = rep["worst_case"]
    d = card["direct_table_access"]
    assert d["tables"] == 1 and d["confined"] is False and d["tables_reached"] == ["shop.orders"]
    assert d["line"].startswith("DIRECT ACCESS on 1 bound table(s) (shop.orders): 5 of 14 escape probe(s) were NOT refused")
    assert "none —" not in d["line"]
    assert card["escape_refusals"]["refused"] == 9 and len(card["escape_refusals"]["not_refused"]) == 5
    text = render_try_text(rep)
    assert "failed at gate ESCAPE_NOT_REFUSED" in text and "NOT refused: SELECT shop.orders -> PRIVILEGE_HELD (SELECT)" in text
    assert "the caged role holds SELECT, INSERT, UPDATE, DELETE, TRUNCATE" in text
    assert "direct tables   none" not in text
    assert "DIRECT TABLE ACCESS: 1 bound table(s)" in card_summary_line(card)


def test_f01_probe_setup_failure_is_failed_and_reports_no_probe(pg, inst) -> None:
    """If the caged role cannot be assumed, or a positive control fails, there is no evidence - and none is shown."""
    dsn = inst_db(pg, inst, "ns_setup")
    # (a) The session is acting as a role that holds no ADMIN on the caged role: SET ROLE is refused and
    #     the self-grant is refused too. v0.7 would have printed "14/14 refused".
    su(dsn, "CREATE ROLE bystander NOLOGIN", "GRANT bystander TO inst WITH SET TRUE, INHERIT FALSE")

    def act_as_bystander(conn: psycopg.Connection) -> None:
        conn.execute("SET LOCAL ROLE bystander")

    rep = run_try(dsn, rehearse_mode=True, role_prefix="nsp", _after_install=act_as_bystander)
    r = rep["rehearsal"]
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == GATE_PROBE_SETUP, r
    assert "cannot SET ROLE nsp_exec" in r["failure"]["detail"] and "ADMIN OPTION" in r["failure"]["detail"]
    assert r["probes"] == [] and (r["refused"], r["total"]) == (0, 0), "no fake refusals"
    assert try_exit_code(rep) == EXIT_ERROR
    card = rep["worst_case"]
    assert "escape_refusals" not in card and card["evidence"]["grades"]["direct_table_access"] == "PROJECTED"
    text = render_try_text(rep)
    assert "failed at gate PROBE_SETUP" in text and "no escape probe was run" in text and "escapes refused" not in text
    assert r["catalog_identical"] is True and r["cage_roles_left_behind"] == 0

    # (b) A positive control fails: the caged role lost the API it is supposed to hold. A harness that
    #     only looks for 42501 would call that a perfect cage.
    sdsn = pg.superuser_dsn("ns_setup")

    def break_the_api(conn: psycopg.Connection) -> None:
        conn.execute("REVOKE ALL ON FUNCTION agent_api.describe_v1(pg_catalog.text) FROM nsq_exec")

    rep = run_try(sdsn, rehearse_mode=True, role_prefix="nsq", _after_install=break_the_api)
    r = rep["rehearsal"]
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == GATE_PROBE_SETUP, r
    assert "positive control failed" in r["failure"]["detail"] and r["probes"] == [] and r["total"] == 0
    assert try_exit_code(rep) == EXIT_ERROR and r["catalog_identical"] is True


def test_c02_a_login_that_cannot_create_roles_is_refused_before_anything_is_installed(pg, inst) -> None:
    inst_db(pg, inst, "ns_noroles")
    su(pg.superuser_dsn("ns_noroles"), "CREATE ROLE plain_login LOGIN PASSWORD 'plain_login_pw'",
       "GRANT USAGE ON SCHEMA shop TO plain_login", "GRANT SELECT ON shop.orders TO plain_login")
    before = roles_and_members(pg.superuser_dsn("ns_noroles"))
    rep = run_try(pg.dsn("plain_login", "plain_login_pw", "ns_noroles"), rehearse_mode=True, role_prefix="nsr")
    r = rep["rehearsal"]
    assert r["outcome"] == "REFUSED" and r["refusal"]["gate"] == "INSTALLER_PRIVILEGE", r
    assert "neither a superuser nor CREATEROLE" in r["refusal"]["detail"] and "install_ms" not in r
    assert r["probes"] == [] and try_exit_code(rep) == EXIT_REFUSED and "fingerprint_pre" not in r
    assert roles_and_members(pg.superuser_dsn("ns_noroles")) == before
    assert rep["before"]["tables_readable"] == 1, "the read-only X-ray half of the run still worked for it"


# ----------------------------------------------------------------------------------------------
# F03 — PUBLIC grants on a bound table: never "direct tables: none", never exit 0
# ----------------------------------------------------------------------------------------------

def test_f03_public_grants_on_a_bound_table_fail_the_rehearsal_and_show_on_the_readonly_card(pg, tmp_path) -> None:
    dsn = newdb(pg, "pub1", *SHOP, "GRANT USAGE ON SCHEMA shop TO PUBLIC", "GRANT SELECT, INSERT ON shop.orders TO PUBLIC")

    # Read-only mode: projected from the catalog. The caged login keeps what PUBLIC holds.
    ro = run_try(dsn, role_prefix="pbx")
    d = ro["worst_case"]["direct_table_access"]
    assert d["tables"] == 1 and d["confined"] is False
    assert d["public_grants"] == [{"table": "shop.orders", "privileges": ["INSERT", "SELECT"]}]
    assert d["line"].startswith("PUBLIC holds privileges on 1 bound table(s) (shop.orders)")
    assert ro["worst_case"]["evidence"]["grades"]["direct_table_access"] == "PROJECTED"
    assert "direct tables   PUBLIC holds privileges" in render_try_text(ro)
    assert try_exit_code(ro) == EXIT_OK, "a read-only X-ray reports; it has no verdict to fail"

    # Rehearsal: exercised live, and it fails.
    rep = run_try(dsn, rehearse_mode=True, role_prefix="pbx")
    r = rep["rehearsal"]
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == GATE_ESCAPE_NOT_REFUSED
    assert (r["refused"], r["total"]) == (12, 14)
    assert {p["probe"]: p["sqlstate"] for p in r["probes"] if not p["refused"]} == {
        "SELECT shop.orders": "PRIVILEGE_HELD", "INSERT shop.orders": "PRIVILEGE_HELD"}
    assert try_exit_code(rep) == EXIT_ERROR
    d = rep["worst_case"]["direct_table_access"]
    assert d["tables"] == 1 and "DIRECT ACCESS on 1 bound table(s)" in d["line"]
    # The catalog's PUBLIC grants and the live finding are combined; neither overrules the other.
    assert d["confined"] is False and d["public_grants"] == [{"table": "shop.orders", "privileges": ["INSERT", "SELECT"]}]
    assert d["privileges_held"][0]["held"] == ["SELECT", "INSERT"]

    # The same through the CLI: the process exit code is what CI sees.
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG") or k.startswith("PGCAGE_PG")}
    env["PGCAGE_TRY_DSN"] = dsn
    out = tmp_path / "pub1.json"
    res = subprocess.run([sys.executable, "-m", "pgcage.cli", "try", "--rehearse", "--role-prefix", "pbx",
                          "--json-out", str(out)], env=env, capture_output=True, text=True, timeout=120)
    assert res.returncode == EXIT_ERROR, (res.returncode, res.stderr[-500:])
    assert "direct tables   none" not in res.stdout and "NOT refused: SELECT shop.orders" in res.stdout
    assert json.loads(out.read_text())["rehearsal"]["failure"]["gate"] == GATE_ESCAPE_NOT_REFUSED
    # Control: without the PUBLIC grants the same database rehearses clean and exits 0.
    su(dsn, "REVOKE ALL ON shop.orders FROM PUBLIC")
    res = subprocess.run([sys.executable, "-m", "pgcage.cli", "try", "--rehearse", "--role-prefix", "pbx"],
                         env=env, capture_output=True, text=True, timeout=120)
    assert res.returncode == EXIT_OK and "escapes refused: 14/14 with 42501" in res.stdout, res.stdout[-800:]


# ----------------------------------------------------------------------------------------------
# F02 / C-10 / F26 / F22 — the projection journal is a lock target like any bound table
# ----------------------------------------------------------------------------------------------

ORG = "11111111-1111-4111-8111-111111111111"
JOURNAL_SPEC = """
spec = 1

[cage]
role_prefix = "jr"
tenancy = "column"
tenant_type = "uuid"

[tables.invoices]
schema = "billing"
table = "invoices"
owner = "billing_owner"
tenant = "org_id"
key = ["org_id", "id"]

[tables.invoices.columns]
org_id = "plain"
id = "plain"
total_cents = "plain"
refunded_cents = "plain"
status = "plain"

[tables.invoices.readers.get_invoice]
mode = "get"

[tables.invoices.journal]
schema = "billing"
table = "refund_postings"
owner = "journal_owner"
amount_col = "amount_cents"

[pools.money_out]
kind = "outbox"
unit = "cents"
window = "24h"
cap = 50000
count = 20
override_max = 100000

[verbs.refund_invoice]
kind = "outbox"
table = "invoices"
pool = "money_out"
amount_arg = "amount_cents"
requires_projection = true

[verbs.refund_invoice.require.status]
in = ["paid", "partially_refunded"]

[verbs.refund_invoice.approval]
mode = "threshold"
auto_max = 5000
max_single = 20000
ttl = "15m"

[verbs.refund_invoice.args.amount_cents]
type = "int"
min = 1
max = 20000

[projectors.projector_app]
bindings = ["invoices"]
"""
JOURNAL_SCHEMA = (
    "CREATE SCHEMA billing AUTHORIZATION journal_owner",
    "GRANT USAGE, CREATE ON SCHEMA billing TO billing_owner",
    "GRANT USAGE ON SCHEMA billing TO projector_app",
    "CREATE TABLE billing.invoices (org_id uuid NOT NULL, id bigint NOT NULL, total_cents bigint NOT NULL, "
    "refunded_cents bigint NOT NULL DEFAULT 0, status text NOT NULL, PRIMARY KEY (org_id, id))",
    "ALTER TABLE billing.invoices OWNER TO billing_owner",
    "REVOKE CREATE ON SCHEMA billing FROM billing_owner",
    f"INSERT INTO billing.invoices VALUES ('{ORG}', 1001, 20000, 0, 'paid')",
    'CREATE TABLE billing.refund_postings (action_uid uuid PRIMARY KEY, tenant_id text COLLATE "C" NOT NULL, '
    'subject_key text COLLATE "C" NOT NULL, amount_cents bigint NOT NULL, claim_generation integer NOT NULL, '
    'provider_ref text COLLATE "C" NOT NULL)',
    "ALTER TABLE billing.refund_postings OWNER TO journal_owner",
    "GRANT INSERT, SELECT ON billing.refund_postings TO projector_app",
)


@pytest.fixture(scope="module")
def journal_roles(pg: EphemeralPostgres) -> None:
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        for role in ("billing_owner", "journal_owner", "projector_app"):
            c.execute(f"CREATE ROLE {role} LOGIN PASSWORD '{role}_pw'")


def _try_lock(dsn: str, stmt: str, timeout_ms: int = 150) -> str:
    """SQLSTATE of `stmt` run by ANOTHER session with a short lock_timeout (`55P03` = it had to wait)."""
    return sqlstate(dsn, f"SET lock_timeout = '{timeout_ms}ms'", stmt)


def test_f02_journal_needs_explicit_consent_and_its_lock_is_reported_truthfully(pg, journal_roles, tmp_path) -> None:
    dsn = newdb(pg, "jr_gate", *JOURNAL_SCHEMA)
    spec_path = spec_file(tmp_path, JOURNAL_SPEC)
    before = roles_and_members(dsn)

    # The X-ray lists the journal among the relations a rehearsal locks ACCESS EXCLUSIVE.
    ro = run_try(dsn, spec_path=spec_path)
    assert ro["journal"]["relation"] == "billing.refund_postings" and ro["journal"]["non_empty"] is False
    assert not any("journal" in w for w in ro["warnings"])

    # 1. No --accept-exclusive-lock: refused before a connection is even opened for the install.
    rep = run_try(dsn, rehearse_mode=True, spec_path=spec_path)
    r = rep["rehearsal"]
    assert r["outcome"] == "REFUSED" and r["refusal"]["gate"] == "EXCLUSIVE_LOCK_REQUIRED", r
    assert "billing.refund_postings is the projection journal" in r["refusal"]["detail"]
    assert "ACCESS EXCLUSIVE" in r["refusal"]["detail"] and r["refusal"]["tables"] == ["billing.refund_postings"]
    assert "install_ms" not in r and r["probes"] == [] and try_exit_code(rep) == EXIT_REFUSED
    assert roles_and_members(dsn) == before

    # 2. With consent it runs, and what it reports is what a second session observes.
    obs: dict[str, str] = {}

    def second_session(_conn: psycopg.Connection) -> None:
        obs["journal_select"] = _try_lock(dsn, "SELECT count(*) FROM billing.refund_postings")
        obs["journal_insert"] = _try_lock(
            dsn, "INSERT INTO billing.refund_postings VALUES (gen_random_uuid(), 't', 's', 1, 1, 'r')")
        obs["invoices_select"] = _try_lock(dsn, "SELECT count(*) FROM billing.invoices")

    rep = run_try(dsn, rehearse_mode=True, spec_path=spec_path, accept_exclusive_lock=True, _after_install=second_session)
    r = rep["rehearsal"]
    assert r["outcome"] == "ROLLED_BACK", r
    assert obs == {"journal_select": "55P03", "journal_insert": "55P03", "invoices_select": "OK"}
    locks = r["locks"]
    assert locks["measured"] is True and locks["access_exclusive_on"] == ["billing.refund_postings"]
    assert locks["target_tables"] == ["billing.invoices", "billing.refund_postings"]
    assert "AccessExclusiveLock" in r["target_locks"]["billing.refund_postings"]
    assert "AccessExclusiveLock" not in r["target_locks"].get("billing.invoices", [])
    assert locks["line"].startswith("row reads & writes on billing.refund_postings WAITED up to")
    assert "projection journal ACCESS EXCLUSIVE" in locks["line"] and "did not wait" not in locks["line"]
    assert (r["refused"], r["total"]) == (14, 14) and r["catalog_identical"] is True
    assert q(dsn, "SELECT count(*) FROM billing.refund_postings") == [(0,)], "the probe INSERT never got in"
    assert roles_and_members(dsn) == before

    # 3. Maintenance on the JOURNAL (VACUUM / ANALYZE / CREATE INDEX CONCURRENTLY hold this lock) is seen
    #    by the pre-check, exactly as on a bound table: the install does not start and queues nothing.
    with psycopg.connect(dsn, autocommit=True) as other:
        other.execute("BEGIN")
        other.execute("LOCK TABLE billing.refund_postings IN SHARE UPDATE EXCLUSIVE MODE")
        rep = run_try(dsn, rehearse_mode=True, spec_path=spec_path, accept_exclusive_lock=True)
        r = rep["rehearsal"]
        assert r["outcome"] == "REFUSED" and r["refusal"]["gate"] == "CONCURRENT_DDL", r
        assert "ShareUpdateExclusiveLock held on billing.refund_postings" in r["refusal"]["detail"]
        assert "install_ms" not in r, "nothing was installed, so no ACCESS EXCLUSIVE request queued behind the VACUUM"
        assert _try_lock(dsn, "SELECT count(*) FROM billing.refund_postings") == "OK"
        other.execute("ROLLBACK")
    assert roles_and_members(dsn) == before


def test_f26_f22_non_empty_journal_is_flagged_and_an_early_failure_never_says_did_not_wait(pg, journal_roles, tmp_path) -> None:
    dsn = newdb(pg, "jr_full", *JOURNAL_SCHEMA,
                "INSERT INTO billing.refund_postings VALUES (gen_random_uuid(), 't', 's', 100, 1, 'ref-1')")
    spec_path = spec_file(tmp_path, JOURNAL_SPEC)

    # F26: the read-only X-ray says the install can only fail - before anyone takes a lock to find out.
    ro = run_try(dsn, spec_path=spec_path)
    assert ro["journal"]["non_empty"] is True and ro["journal"]["bytes"] > 0
    warn = next(w for w in ro["warnings"] if "journal billing.refund_postings is not empty" in w)
    assert "can only FAIL" in warn and "ACCESS EXCLUSIVE" in warn
    assert ro["transaction"]["xid_assigned"] is False and set(ro["transaction"]["relation_locks"]) == {"AccessShareLock"}
    assert "journal billing.refund_postings is not empty" in render_try_text(ro)

    # F22: the install fails on its foreign key, so the rehearsal never measured its own locks. It held
    # ACCESS EXCLUSIVE on the journal until then; the sentence must say so, not "did not wait".
    rep = run_try(dsn, rehearse_mode=True, spec_path=spec_path, accept_exclusive_lock=True)
    r = rep["rehearsal"]
    assert r["outcome"] == "FAILED" and "23503" in r["error"], r
    assert r["probes"] == [] and r["total"] == 0 and try_exit_code(rep) == EXIT_ERROR
    locks = r["locks"]
    assert locks["measured"] is False and locks["access_exclusive_on"] == ["billing.refund_postings"]
    assert locks["line"].startswith("the rehearsal ended before its locks could be measured: row reads & writes on "
                                    "billing.refund_postings may have WAITED up to")
    assert "did not wait" not in locks["line"]
    assert r["catalog_identical"] is True and r["cage_roles_left_behind"] == 0
    assert q(dsn, "SELECT count(*) FROM billing.refund_postings") == [(1,)]
    # Unit: with no exclusive target and no measurement the sentence still claims nothing it did not see.
    line = leak_test._lock_line([], 0, 0, 12.0, measured=False)
    assert line.startswith("the rehearsal ended before its locks could be measured; it requests no ACCESS EXCLUSIVE")
    assert "did not wait" not in line
    assert leak_test._lock_line([], 0, 0, 5.0, write_blocked=["s.t"]).startswith(
        "row writes on s.t WAITED up to 5 ms (SHARE-class lock); row reads did not wait")


def test_f22_concurrent_ddl_text_heuristic_matches_whole_identifiers_and_sees_through_comments(pg) -> None:
    """Statement text of an idle-in-transaction session: no false refusal on a look-alike, no miss behind a comment."""
    dsn = newdb(pg, "ddltext", *SHOP,
                "CREATE TABLE shop.reorders_archive (id int PRIMARY KEY)", "CREATE TABLE public.unrelated (id int PRIMARY KEY)",
                "CREATE SCHEMA other", "CREATE TABLE other.orders (id int PRIMARY KEY)")
    target_oid = q(dsn, "SELECT 'shop.orders'::regclass::oid::bigint")[0][0]

    def detected(last_statement: str) -> bool:
        with psycopg.connect(dsn, autocommit=True) as other, psycopg.connect(dsn, autocommit=True) as me:
            other.execute("BEGIN")
            other.execute(last_statement)
            hits = leak_test.concurrent_ddl_or_maintenance(me, [target_oid], [("shop", "orders")])
            other.execute("ROLLBACK")
        return bool(hits)

    # False refusals in v0.7 (a substring of another table's name, a word in a trailing comment):
    assert detected("ANALYZE shop.reorders_archive") is False
    assert detected("GRANT SELECT ON public.unrelated TO PUBLIC -- orders team") is False
    assert detected("GRANT SELECT ON other.orders TO PUBLIC") is False, "same table name, another schema"
    # Misses in v0.7 (a leading comment, a DO block):
    assert detected("/* mig 42 */ REVOKE ALL ON shop.orders FROM PUBLIC") is True
    assert detected("DO $$ BEGIN REVOKE ALL ON shop.orders FROM PUBLIC; END $$") is True
    # And what it always caught still is:
    assert detected("GRANT SELECT (status) ON shop.orders TO PUBLIC") is True
    assert detected('REVOKE ALL ON "shop"."orders" FROM PUBLIC') is True
    assert detected("SELECT 1") is False, "control: an ordinary statement is not maintenance"
    # Pure matcher cases, including a quoted identifier with a space.
    nt = leak_test._names_target
    assert nt('ANALYZE app."Order Items"', [("app", "Order Items")]) and not nt("ANALYZE app.order_items_old", [("app", "Order Items")])
    assert nt("vacuum orders", [("shop", "orders")]) and not nt("vacuum preorders", [("shop", "orders")])


# ----------------------------------------------------------------------------------------------
# F10 — bindings that are dead on arrival
# ----------------------------------------------------------------------------------------------

FORCED_SPEC = """
spec = 1
[cage]
role_prefix = "fx"
tenancy = "column"
tenant_type = "uuid"
[tables.forced]
schema = "app"
table = "forced"
owner = "postgres"
tenant = "org_id"
key = ["org_id", "id"]
[tables.forced.columns]
org_id = "plain"
id = "plain"
v = "plain"
[tables.forced.readers.get_forced]
mode = "get"
[pools.ops]
kind = "outbox"
unit = "count"
window = "24h"
count = 5
[verbs.notify]
kind = "outbox"
pool = "ops"
[verbs.notify.args.note]
type = "text"
max_len = 50
[verbs.notify.approval]
mode = "human"
ttl = "1h"
"""


def test_f10_force_rls_table_is_not_drafted_and_a_spec_binding_on_it_fails_the_rehearsal(pg, tmp_path) -> None:
    dsn = newdb(pg, "forced",
                "CREATE SCHEMA app",
                "CREATE TABLE app.forced (org_id uuid NOT NULL, id bigint NOT NULL, v text, PRIMARY KEY (org_id, id))",
                "ALTER TABLE app.forced ENABLE ROW LEVEL SECURITY", "ALTER TABLE app.forced FORCE ROW LEVEL SECURITY",
                "CREATE TABLE app.plain (org_id uuid NOT NULL, id bigint NOT NULL, v text, PRIMARY KEY (org_id, id))")
    # Draft: the FORCE RLS table is never offered, and naming it says why.
    rep = run_try(dsn)
    assert rep["draft"]["tables_bound"] == ["app.plain"]
    rep = run_try(dsn, tables=("app.forced",))
    assert rep["draft"]["tables_bound"] == []
    assert rep["draft"]["tables_skipped"] == [
        {"table": "app.forced", "reason": "FORCE ROW LEVEL SECURITY (the runtime target contract refuses it)"}]

    # --spec: W2-CORE refuses FORCE RLS in the install preflight itself (and leak_test warns upfront).
    spec_path = spec_file(tmp_path, FORCED_SPEC)
    ro = run_try(dsn, spec_path=spec_path)
    assert any("app.forced has FORCE ROW LEVEL SECURITY" in w and "TARGET_CONTRACT_DRIFT" in w for w in ro["warnings"])
    rep = run_try(dsn, rehearse_mode=True, spec_path=spec_path, accept_exclusive_lock=True)
    r = rep["rehearsal"]
    assert r["outcome"] == "FAILED" and try_exit_code(rep) == EXIT_ERROR, r
    assert "BOUND_TABLE_FORCE_RLS" in (r.get("error") or "") or (
        r.get("failure") and r["failure"]["gate"] == "TARGET_CONTRACT"
    ), r
    assert r["catalog_identical"] is True

    # Real install also fails closed before committing a dead-on-arrival cage.
    spec = parse_spec_dict(tomllib.loads(FORCED_SPEC))
    with pytest.raises((ValueError, psycopg.Error), match="BOUND_TABLE_FORCE_RLS|FORCE ROW LEVEL SECURITY"):
        comp = compile_spec(spec, table_info=introspect_spec_tables(dsn, spec))
        install_v5(dsn, comp, LoginPasswords.generate())


# ----------------------------------------------------------------------------------------------
# F11 — a v0.4-shaped pgcage.tenant_limits must not abort the X-ray
# ----------------------------------------------------------------------------------------------

def test_f11_try_survives_a_v04_shaped_tenant_limits_table(pg) -> None:
    dsn = newdb(pg, "legacy04",
                "CREATE SCHEMA pgcage",
                "CREATE TABLE pgcage.tenant_limits (tenant_id text NOT NULL, verb text NOT NULL, cap_cents bigint, "
                "cap_count integer, paused boolean NOT NULL DEFAULT false, PRIMARY KEY (tenant_id, verb))",
                "INSERT INTO pgcage.tenant_limits VALUES ('t1', 'refund', 900000, 400, false)",
                "CREATE TABLE public.orders (org_id uuid NOT NULL, id bigint NOT NULL, status text, PRIMARY KEY (org_id, id))")
    # v0.7: `error: database error (sqlstate=42703); check DSN and connectivity`, exit 1.
    rep = run_try(dsn, role_prefix="l4")
    assert rep["draft"]["tables_bound"] == ["public.orders"]
    assert any("legacy v0.4 cage" in w and "not read" in w for w in rep["warnings"])
    assert "not read" in rep["worst_case"]["evidence"]["tenant_limits"]
    assert read_live_tenant_limits(dsn) is None, "the shape is checked before a column is named"
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG") or k.startswith("PGCAGE_PG")}
    res = subprocess.run([sys.executable, "-m", "pgcage.cli", "try", "--role-prefix", "l4"],
                         env=dict(env, PGCAGE_TRY_DSN=dsn), capture_output=True, text=True, timeout=120)
    assert res.returncode == 0 and "legacy v0.4 cage" in res.stdout and "42703" not in res.stdout + res.stderr


# ----------------------------------------------------------------------------------------------
# Worst-Case Card — F04 / C-12 override_max, F09 truncation, F08, F16, F19, F25
# ----------------------------------------------------------------------------------------------

def _pay_verb(pool: str, approval: dict[str, Any], amax: int = 100) -> dict[str, Any]:
    return {"kind": "outbox", "pool": pool, "subject_arg": "dest", "amount_arg": "amount_cents", "approval": approval,
            "args": {"dest": {"type": "enum", "values": ["a", "b"]},
                     "amount_cents": {"type": "int", "min": 1, "max": amax}}}


def _card_spec(prefix: str, *, override_max: int | None = None, cap: int = 100, count: int = 1000) -> Any:
    pool: dict[str, Any] = {"kind": "outbox", "unit": "cents", "window": "24h", "cap": cap, "count": count}
    if override_max is not None:
        pool["override_max"] = override_max
    return parse_spec_dict({
        "spec": 1,
        "cage": {"role_prefix": prefix, "tenancy": "column", "tenant_type": "text"},
        "pools": {"payouts": pool},
        "verbs": {"payout": _pay_verb("payouts", {"mode": "auto", "max_single": 100})},
    })


class LiveCage:
    """A tableless cage installed on its own database, with the lanes the card tests need."""

    def __init__(self, pg: EphemeralPostgres, dbname: str, spec: Any) -> None:
        self.pg, self.dbname, self.spec = pg, dbname, spec
        self.dsn = newdb(pg, dbname)
        self.comp = compile_spec(spec, table_info={})
        self.pw = LoginPasswords.generate()
        install_v5(self.dsn, self.comp, self.pw)
        r = self.comp.roles
        self.auditor_dsn = pg.dsn(r.auditor, self.pw.auditor, dbname)
        self.admin = PgCageV1Client(pg.dsn(r.admin, self.pw.admin, dbname))
        self.issuer = PgCageV1Client(pg.dsn(r.agent_issuer, self.pw.agent_issuer, dbname))
        self.exec_dsn = pg.dsn(r.exec, self.pw.exec, dbname)
        self._n = 0

    def key(self, tenant: str) -> str:
        tok = generate_token()
        self.issuer.mint_agent_grant(tok, tenant, "bot", ["verb:payout"], 600)
        return tok

    def pay(self, tok: str, amounts: list[int]) -> list[Any]:
        """Submit one payout per amount; each entry is the reply dict, or the SQLSTATE it was refused with."""
        out: list[Any] = []
        with PgCageV1Client(self.exec_dsn) as ex:
            for amt in amounts:
                self._n += 1
                try:
                    out.append(ex.submit(tok, "payout", f"op_v08_{self._n:06d}", args={"dest": "a", "amount_cents": amt}))
                except psycopg.Error as exc:
                    out.append(exc.sqlstate)
        return out


def _pool(card: dict[str, Any], name: str = "payouts") -> dict[str, Any]:
    return next(p for p in card["money_out"] if p["pool"] == name)


def test_f09_all_tenant_limit_rows_reach_the_card_and_the_engine_agrees(pg) -> None:
    """5,000 tenants at a low override and ONE that sorts last with a higher one: v0.7 read 5,000 rows
    `ORDER BY tenant` and silently reported the low figure with "read live"."""
    cage = LiveCage(pg, "limits_big", _card_spec("lb"))
    su(cage.dsn,
       "INSERT INTO pgcage.tenant_limits (tenant_id, pool, cap_units, cap_count) "
       "SELECT 't' || to_char(g, 'FM00000'), 'payouts', 50, 30 FROM generate_series(1, 5000) g",
       "INSERT INTO pgcage.tenant_limits (tenant_id, pool, cap_units, cap_count, paused) VALUES "
       "('zz_worst', 'payouts', 300, NULL, false), ('zz_paused', 'payouts', 900000, NULL, true)")
    assert q(cage.dsn, "SELECT count(*), max(tenant_id) FROM pgcage.tenant_limits") == [(5002, "zz_worst")]

    limits = read_live_tenant_limits(cage.auditor_dsn)
    assert isinstance(limits, TenantLimits) and limits.complete is False and limits.rows_total == 5002
    assert len(limits) == 3 and sum(r["tenants"] for r in limits) == 5002, "grouped by distinct cap: nothing dropped"
    card = build_worst_case_card(cage.spec, tenant_limits=limits)
    p = _pool(card)
    assert p["ceiling_units"] == 300 and p["effective_cap_units"] == 300, "the worst unpaused tenant, wherever it sorts"
    lim = p["tenant_limits"]
    assert lim["worst_tenant"] == "zz_worst" and lim["override_rows"] == 5002 and lim["paused_rows"] == 1
    assert [a["tenant"] for a in lim["above_default"]] == ["zz_paused", "zz_worst"]
    assert "all 5002 rows" in card["evidence"]["tenant_limits"] and "nothing truncated" in card["evidence"]["tenant_limits"]
    assert "read live from pgcage.tenant_limits" in card["evidence"]["tenant_limits"]
    # A paused tenant's override is not a live ceiling: 900000 never shows up as one.
    assert p["ceiling_units"] != 900000

    # A named tenant is read exactly, even from a table too large to return verbatim.
    exact = read_live_tenant_limits(cage.auditor_dsn, tenant="zz_worst")
    assert exact.tenant_rows == {"zz_worst": [{"tenant_id": "zz_worst", "pool": "payouts", "cap_units": 300,
                                              "cap_count": None, "paused": False}]}
    mine = _pool(build_worst_case_card(cage.spec, tenant="zz_worst", tenant_limits=exact))
    assert mine["tenant_limits"]["scope"] == "tenant" and mine["tenant_limits"]["override"]["cap_units"] == 300
    low = _pool(build_worst_case_card(cage.spec, tenant="t00007",
                                      tenant_limits=read_live_tenant_limits(cage.auditor_dsn, tenant="t00007")))
    assert low["ceiling_units"] == 50 and low["tenant_limits"]["scope"] == "tenant"
    nobody = _pool(build_worst_case_card(cage.spec, tenant="t_none",
                                         tenant_limits=read_live_tenant_limits(cage.auditor_dsn, tenant="t_none")))
    assert nobody["ceiling_units"] == 100 and nobody["tenant_limits"]["override"] is None, "no row: the spec default"
    # Asked about a tenant whose row was NOT read: the card says so and shows a bound, not a guess.
    unread = _pool(build_worst_case_card(cage.spec, tenant="t00007", tenant_limits=limits))
    assert unread["tenant_limits"]["tenant_not_read"] == "t00007" and unread["ceiling_units"] == 300
    assert "was not read" in unread["tenant_limits"]["note"]

    # PostgreSQL agrees with every figure: the ceiling is attainable and one more unit is refused.
    for tenant, ceiling, amounts in (("zz_worst", 300, [100, 100, 100]), ("t00007", 50, [50]), ("t_none", 100, [100])):
        tok = cage.key(tenant)
        replies = cage.pay(tok, amounts)
        assert replies[-1]["budget_used_units"] == ceiling, (tenant, replies)
        assert cage.pay(tok, [1]) == ["P0402"], f"{tenant}: one unit past {ceiling} must be refused"
    assert cage.pay(cage.key("zz_paused"), [1]) == ["P0423"]

    # At or below the row budget the rows still come back verbatim, so any tenant can be looked up.
    su(cage.dsn, "DELETE FROM pgcage.tenant_limits WHERE tenant_id LIKE 't0%' AND tenant_id > 't00010'")
    small = read_live_tenant_limits(cage.auditor_dsn)
    assert small.complete is True and len(small) == 12 and "tenants" not in small[0]
    assert _pool(build_worst_case_card(cage.spec, tenant="t00003", tenant_limits=small))["ceiling_units"] == 50


def test_c12_worst_tenant_is_one_real_tenant_not_a_mix_of_two() -> None:
    """Tenant A: cap 1000, count 1. Tenant B: cap 10, count 1000. v0.7 paired A's cap with B's count -> 1000."""
    spec = _card_spec("mix", cap=100, count=5)
    row = lambda t, **kw: {"tenant_id": t, "pool": "payouts", "cap_units": None, "cap_count": None, "paused": False, **kw}
    rows = [row("a", cap_units=1000, cap_count=1), row("b", cap_units=10, cap_count=1000)]
    p = _pool(build_worst_case_card(spec, tenant_limits=rows))
    # a: 1 request of <= 100 -> 100. b: capped at 10. Default: min(100, 5 x 100) = 100. No tenant reaches 1000.
    assert p["ceiling_units"] == 100
    assert (p["effective_cap_units"], p["effective_cap_count"]) == (100, 5), "ties go to the spec default"
    for t, want in (("a", 100), ("b", 10)):
        assert _pool(build_worst_case_card(spec, tenant=t, tenant_limits=rows))["ceiling_units"] == want
    # A paused row never raises the worst-tenant ceiling.
    rows.append(row("c", cap_units=10**9, cap_count=10**6, paused=True))
    p = _pool(build_worst_case_card(spec, tenant_limits=rows))
    assert p["ceiling_units"] == 100 and p["tenant_limits"]["paused_rows"] == 1
    # An unpaused row that really is higher wins, and it is one tenant's own pair of caps.
    rows.append(row("d", cap_units=700, cap_count=3))
    p = _pool(build_worst_case_card(spec, tenant_limits=rows))
    assert p["ceiling_units"] == 300 and (p["effective_cap_units"], p["effective_cap_count"]) == (700, 3)
    assert p["tenant_limits"]["worst_tenant"] == "d"


def test_f04_c12_a_live_row_above_override_max_is_flagged_never_called_bounded(pg) -> None:
    """Rev 1 has no override_max and a tenant legally gets cap 900. Rev 2 adds override_max = 150 (a
    TIGHTENING): the row is not rewritten, and v0.7's card said "bounded by override_max" without a word about it.

    W4R1 (Opus C-06 / Sol P1 / Neon F-06): since W2 the engine admits `LEAST(COALESCE(override, cap), override_max)`.
    v0.8's card still added the stale row up (`ceiling 900`) - a number PostgreSQL refuses at 151. The card is now
    the engine's arithmetic: the row raises no ceiling, and it stays on the card as stale configuration."""
    # (override_max must be >= the pool's own cap and count, so both revisions use count = 100.)
    plain, bounded = _card_spec("om", count=100), _card_spec("om", override_max=150, count=100)
    cage = LiveCage(pg, "om_live", plain)
    assert cage.admin.set_tenant_limits("t_old", "payouts", cap_units=900, reason="before the bound")
    cage.admin.set_tenant_limits("t_ok", "payouts", cap_units=120, reason="within the future bound")
    mig = plan_spec_migration(plain, bounded, from_rev=1, table_info={})
    assert mig.diff.max_severity == "TIGHTENING"
    # Default tightening migration refuses when a live tenant override already exceeds override_max.
    with pytest.raises(psycopg.errors.CheckViolation, match="OVERRIDE_MAX_VIOLATION:payouts:1"):
        su(cage.dsn, mig.sql)
    # Clamping migration succeeds and lowers t_old to 150.
    mig_clamp = plan_spec_migration(plain, bounded, from_rev=1, table_info={}, clamp_overrides=True)
    su(cage.dsn, mig_clamp.sql)
    assert q(cage.dsn, "SELECT cap_units FROM pgcage.tenant_limits WHERE tenant_id = 't_old'") == [(150,)]
    # Simulate an out-of-band / legacy drifted row exceeding override_max so the card & runtime guards are both verified.
    su(cage.dsn, "UPDATE pgcage.tenant_limits SET cap_units = 900 WHERE tenant_id = 't_old'")
    assert q(cage.dsn, "SELECT cap_units FROM pgcage.tenant_limits WHERE tenant_id = 't_old'") == [(900,)]
    with pytest.raises(psycopg.Error, match="OVERRIDE_MAX"):
        cage.admin.set_tenant_limits("t_new", "payouts", cap_units=151, reason="refused: the bound works for NEW rows")

    limits = read_live_tenant_limits(cage.auditor_dsn)
    card = build_worst_case_card(bounded, tenant_limits=limits)
    p = _pool(card)
    # The live ceiling is what the engine admits: the 900 on file is clamped to override_max at every admission.
    assert p["ceiling_units"] == 150 and p["live_ceiling"]["units"] == 150 and p["effective_cap_units"] == 150
    assert p["effective_cap_basis"] == "LEAST(COALESCE(tenant_override, pool.cap), override_max)"
    assert _pool(build_worst_case_card(plain))["effective_cap_basis"] == "COALESCE(tenant_override, pool.cap)"
    assert p["future_override_ceiling"]["units"] == 150 == p["ceiling_at_override_max"]["units"]
    assert p["tenant_limits"]["worst_tenant"] == "t_old"
    # ... and the stale row is still a finding: the warning flag and its sentence are kept.
    assert p["override_max_exceeded"] is True
    assert p["tenant_limits"]["above_override_max"] == {
        "rows": 1, "paused_rows": 0, "max_cap_units": 900, "max_cap_count": None, "examples": ["t_old"]}
    assert OVERRIDE_EXCEEDED == "pre-existing override exceeds override_max" and OVERRIDE_EXCEEDED in p["override_bound"]
    assert "bounded by spec" not in p["override_bound"] and "1 live row(s) above override_max = 150" in p["override_bound"]
    assert "(highest cap 900); the engine clamps them to 150 at every admission, so they raise no ceiling" in p["override_bound"]
    line = card_summary_line(card)
    assert OVERRIDE_EXCEEDED in line and "bounded by override_max" not in line
    assert "payouts <= 150 cents/24h (no human <= 150)" in line and "900" not in line
    text = render_card_text(card)
    assert OVERRIDE_EXCEEDED in text and "live ceiling 150 · ceiling a NEW override could reach (override_max = 150): 150" in text
    assert "<= 150 cents per 24h window" in text and "<= 900" not in text
    md = render_card_markdown(card)
    assert f"**{OVERRIDE_EXCEEDED}**" in md and "≤ 150" in md and "≤ 900" not in md

    # The same holds on the card of the tenant that owns the row, and on a tenant that is within the bound
    # (the pool-level claim is about every tenant).
    mine_card = build_worst_case_card(bounded, tenant="t_old", tenant_limits=limits)
    mine = _pool(mine_card)
    assert mine["ceiling_units"] == 150 and mine["override_max_exceeded"] is True
    assert mine["tenant_limits"]["override"]["cap_units"] == 900, "the row on file is shown as it is"
    assert "tenant override in force: cap 900 (spec default cap 100, count 100)" in render_card_text(mine_card)
    other = _pool(build_worst_case_card(bounded, tenant="t_ok", tenant_limits=limits))
    assert other["ceiling_units"] == 120 and OVERRIDE_EXCEEDED in other["override_bound"]

    # PostgreSQL agrees with the card to the unit: while the stale 900 row sits in tenant_limits, submit_v1
    # admits exactly LEAST(900, override_max = 150) = 150 and refuses the 151st.
    tok = cage.key("t_old")
    replies = cage.pay(tok, [100, 50, 1])
    assert isinstance(replies[0], dict) and replies[0]["status"] == "APPROVED"
    assert isinstance(replies[1], dict) and replies[1]["status"] == "APPROVED"
    assert replies[1]["budget_used_units"] == 150 == mine["ceiling_units"] == p["ceiling_units"]
    assert replies[2] == "P0402"
    within = cage.pay(cage.key("t_ok"), [100, 20, 1])
    assert within[1]["budget_used_units"] == 120 == other["ceiling_units"] and within[2] == "P0402"

    # Once the row is lowered to the bound the sentence is true again, word for word.
    cage.admin.set_tenant_limits("t_old", "payouts", cap_units=150, reason="lowered")
    healed = _pool(build_worst_case_card(bounded, tenant_limits=read_live_tenant_limits(cage.auditor_dsn)))
    assert healed["override_bound"] == "tenant overrides: bounded by spec (override_max = 150)"
    assert healed["override_max_exceeded"] is False and healed["ceiling_units"] == 150

    # Spec-only card (no database): it cannot know about live rows, and no longer pretends to.
    blind = build_worst_case_card(bounded)
    bp = _pool(blind)
    assert bp["override_bound"] == (
        "tenant overrides: bounded by spec (override_max = 150, enforced at every admission); live rows were not read, "
        "and a stale row above the bound - clamped at run time - may still be on file")
    assert bp["live_ceiling"]["basis"] == "spec defaults; live overrides not read"
    s = card_summary_line(blind)
    # Read or not, the bound holds: the engine enforces it. What is not known is the caps BELOW it.
    assert "tenant overrides: bounded by override_max" in s and s.endswith(LIMITS_NOT_READ)
    # Limits read and nothing above the bound: the short sentence, and no caveat.
    ok = card_summary_line(build_worst_case_card(bounded, tenant_limits=[]))
    assert "tenant overrides: bounded by override_max" in ok and LIMITS_NOT_READ not in ok


def test_f25_spec_only_summary_keeps_the_not_read_caveat_and_the_card_reports_delegation() -> None:
    spec = _card_spec("f25")
    blind = build_worst_case_card(spec, grant={"scopes": ["verb:payout"], "pool_caps": {"payouts": 30}, "ttl_seconds": 600},
                                  tenant="t1")
    # This is the line `pgcage mint-agent --spec` prints to the operator.
    assert card_summary_line(blind) == (
        "worst case: payouts <= 30 cents/24h (no human <= 30) · no reads · "
        f"{OVERRIDE_UNBOUNDED} · lethal trifecta: clear · limits: spec defaults (live overrides not read)")
    assert blind["evidence"]["tenant_limits_read"] is False
    live = build_worst_case_card(spec, tenant_limits=[])
    assert LIMITS_NOT_READ not in card_summary_line(live) and live["evidence"]["tenant_limits_read"] is True
    assert blind["subject"]["delegation"] is None

    deleg = parse_spec_dict({
        "spec": 1, "cage": {"role_prefix": "dg", "tenancy": "column", "tenant_type": "text"},
        "delegation": {"enabled": True, "max_depth": 4, "max_children_per_grant": 16},
        "pools": {"payouts": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": 100, "count": 10}},
        "verbs": {"payout": _pay_verb("payouts", {"mode": "auto", "max_single": 100})},
    })
    card = build_worst_case_card(deleg)
    d = card["subject"]["delegation"]
    assert (d["enabled"], d["max_depth"], d["max_children_per_grant"]) == (True, 4, 16)
    assert "16 child key(s) per grant, 4 level(s) deep" in d["line"] and "whole subtree" in d["line"]
    assert "delegation      this key can mint up to 16" in render_card_text(card)
    assert "**Delegation:**" in render_card_markdown(card)


def test_f19_plan_markdown_diff_compares_both_specs_on_the_same_basis() -> None:
    """`pgcage plan --from-lock` builds the NEW card from live tenant limits and the OLD card from the old
    spec alone. A description-only revision used to print `50000 → 60000` because a tenant holds 60000."""
    def spec(cap: int, desc: str) -> Any:
        return parse_spec_dict({
            "spec": 1, "cage": {"role_prefix": "pl", "tenancy": "column", "tenant_type": "text"},
            "pools": {"money_out": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": cap, "count": 20}},
            "verbs": {"refund": {**_pay_verb("money_out", {"mode": "threshold", "auto_max": 5000, "max_single": 20000},
                                             amax=20000), "description": desc}},
        })
    live = [{"tenant_id": "acme", "pool": "money_out", "cap_units": 60000, "cap_count": None, "paused": False}]
    old = spec(50000, "Refund an invoice.")

    cosmetic = spec(50000, "Refund one invoice (wording only).")
    md = render_card_markdown(build_worst_case_card(cosmetic, tenant_limits=live), base=build_worst_case_card(old))
    assert "→" not in md.split("\n\n")[1], f"a cosmetic revision changes no ceiling:\n{md}"
    assert "| `money_out` | 24h | 50000 cents | 50000 | unbounded by spec |" in md
    assert "**Diff basis:**" in md and "live worst tenant ≤ 60000 cents" in md and "not this revision" in md

    # A revision that LOWERS the spec cap is shown as a decrease, not as "50000 → 60000".
    lower = spec(40000, "Refund an invoice.")
    md = render_card_markdown(build_worst_case_card(lower, tenant_limits=live), base=build_worst_case_card(old))
    assert "50000 → **40000** cents" in md and "→ **60000**" not in md
    # Same basis on both sides (both spec-only, or both with the same limits): the plain diff, no basis note.
    md = render_card_markdown(build_worst_case_card(lower), base=build_worst_case_card(old))
    assert "50000 → **40000** cents" in md and "Diff basis" not in md
    md = render_card_markdown(build_worst_case_card(cosmetic, tenant_limits=live),
                              base=build_worst_case_card(old, tenant_limits=live))
    assert "60000 cents" in md and "→" not in md.split("\n\n")[1] and "Diff basis" not in md
    assert build_worst_case_card(old, tenant_limits=live)["money_out"][0]["spec_default"] == {
        "ceiling_units": 50000, "no_human_units": 50000}


TICKET_TYPES = {"org_id": "uuid", "subject": "text", "opened": "date"}


def _ticket_spec(readers: dict[str, Any]) -> Any:
    return parse_spec_dict({
        "spec": 1, "cage": {"role_prefix": "tk", "tenancy": "column", "tenant_type": "uuid"},
        "tables": {"tickets": {"schema": "public", "table": "tickets", "owner": "postgres", "tenant": "org_id",
                               "key": ["org_id", "subject"],
                               "columns": {"org_id": "plain", "subject": "plain", "opened": "plain"}, "readers": readers}},
        "pools": {"mail": {"kind": "outbox", "unit": "count", "window": "24h", "count": 10}},
        "verbs": {"send_email": {"kind": "outbox", "pool": "mail", "approval": {"mode": "auto"},
                                 "args": {"body": {"type": "text", "max_len": 200}}}},
    })


def test_f08_lethal_trifecta_fires_when_the_readable_free_text_is_a_listed_key_column() -> None:
    tinfo = {"tickets": TableCatalogInfo(col_types=TICKET_TYPES, not_null=frozenset(TICKET_TYPES))}
    # A list reader hands the agent key values other people wrote: a text key is untrusted input.
    listed = build_worst_case_card(_ticket_spec({"list_tickets": {"mode": "list", "max_limit": 50}}), table_info=tinfo)
    tri = listed["lethal_trifecta"]
    assert tri["fires"] is True and tri["untrusted_text_columns"] == ["public.tickets.subject"]
    assert tri["auto_outbound_verbs"] == ["send_email"] and tri["line"].startswith("LETHAL TRIFECTA")
    assert "lethal trifecta: FIRES" in card_summary_line(listed)
    # With only a get reader the agent must already hold the key: nothing new reaches it.
    got = build_worst_case_card(_ticket_spec({"get_ticket": {"mode": "get"}}), table_info=tinfo)["lethal_trifecta"]
    assert got["fires"] is False and got["untrusted_text_columns"] == []
    # The tenant column and a non-text key stay excluded.
    assert "public.tickets.org_id" not in tri["untrusted_text_columns"]


def test_f16_secret_like_key_column_is_left_out_of_a_draft_and_warned_about_when_bound(pg) -> None:
    dsn = newdb(pg, "invites",
                "CREATE SCHEMA app",
                "CREATE TABLE app.invites (org_id uuid NOT NULL, token text NOT NULL, email text, PRIMARY KEY (org_id, token))",
                "CREATE TABLE app.projects (org_id uuid NOT NULL, id bigint NOT NULL, name text, PRIMARY KEY (org_id, id))")
    # Not named: a table whose KEY is credential-shaped is treated like any other credential table.
    rep = run_try(dsn)
    assert rep["draft"]["tables_bound"] == ["app.projects"] and rep["draft"]["secret_like_key_columns_plain"] == {}
    assert any("credential-shaped table(s) were left out (e.g. app.invites" in n for n in rep["draft"]["notes"])
    assert "token" not in rep["draft"]["toml"].split("[tables.projects]")[1].split("[pools")[0]

    # Named with --tables: bound (a key cannot be masked), with the warning in the TOML, the notes and the card.
    rep = run_try(dsn, tables=("app.invites",))
    d = rep["draft"]
    assert d["tables_bound"] == ["app.invites"] and d["secret_like_key_columns_plain"] == {"app.invites": ["token"]}
    assert "# WARNING secret-like KEY column bound plain: token" in d["toml"]
    assert any(n.startswith("WARNING: app.invites binds secret-like KEY column(s) token as plain") for n in d["notes"])
    assert parse_spec_dict(tomllib.loads(d["toml"])).tables["invites"].columns["token"] == "plain"
    card = rep["worst_case"]
    assert card["read_scope"][0]["secret_like_columns_plain"] == ["token"]
    assert card["warnings"] == ["secret-like column(s) readable unmasked through the cage: app.invites.token "
                                "(mask them, or leave them out of [tables.<key>.columns])"]
    assert "WARNING         secret-like column(s) readable unmasked" in render_card_text(card)
    # A text key that a list reader pages through is also untrusted input for the trifecta lint.
    assert "app.invites.token" in card["lethal_trifecta"]["untrusted_text_columns"]


# ----------------------------------------------------------------------------------------------
# C-18 — "password" as a word is not a PASSWORD clause · F20 `--tables` · F21 · identifier edges
# ----------------------------------------------------------------------------------------------

def test_c18_password_clause_detection_has_no_false_positive_and_no_false_negative() -> None:
    harmless = [
        "COMMENT ON FUNCTION f() IS 'Reset user password';",
        "CREATE TABLE t (password_hash text, \"password\" text);",
        "SELECT 'create user password reset link', 'alter role password policy';",
        "CREATE FUNCTION f() RETURNS text LANGUAGE sql AS $fn$ SELECT 'the password is never stored' $fn$;",
        "-- ALTER ROLE x PASSWORD 'in a comment'\nSELECT 1;",
        "/* CREATE ROLE y PASSWORD 'p' */ SELECT 1;",
        "CREATE ROLE \"password\" NOLOGIN; ALTER ROLE \"password\" SET statement_timeout = '5s';",
        "CREATE ROLE password_reader LOGIN; GRANT SELECT ON t TO password_reader;",
        "CREATE TYPE st AS ENUM ('password_reset', 'open'); SELECT 'x'::text AS \"new PASSWORD 'y'\";",
    ]
    for stmt in harmless:
        assert count_password_clauses(stmt) == 0, stmt
        assert assert_no_plaintext_password(stmt) == 0
    # v0.7 refused any SQL containing the bare word (`\bPASSWORD\b`): every statement above except the
    # one where it only occurs inside the identifier `password_reader`.
    assert [bool(leak_test._PASSWORD_SQL_RE.search(s)) for s in harmless] == [True] * 7 + [False, True]
    real = [
        "ALTER ROLE x password 'p'",
        "CREATE ROLE \"a b\" LOGIN NOINHERIT CONNECTION LIMIT 5 PASSWORD 'hunter2';",
        "CREATE USER u ENCRYPTED PASSWORD 'md5abc';",
        "ALTER USER u WITH PASSWORD E'p\\'q';",
        "ALTER ROLE x PASSWORD NULL;",
        "DO $do$ BEGIN EXECUTE 'ALTER ROLE x PASSWORD ''p'''; END $do$;",
        "DO $do$ BEGIN EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L', 'r', 'p'); END $do$;",
        "CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $fn$ BEGIN ALTER ROLE x PASSWORD 'p'; END $fn$;",
        "SELECT 1; -- harmless\nCREATE ROLE z LOGIN\n  PASSWORD 'multi-line';",
    ]
    for stmt in real:
        assert count_password_clauses(stmt) >= 1, stmt
        with pytest.raises(TryRefused, match="PLAINTEXT_PASSWORD"):
            assert_no_plaintext_password(stmt)
    assert count_password_clauses("ALTER ROLE a PASSWORD 'x'; ALTER ROLE b PASSWORD 'y';") == 2


PASSWORD_WORD_SPEC = """
spec = 1
[cage]
role_prefix = "pwd"
tenancy = "column"
tenant_type = "uuid"
[tables.users]
schema = "app"
table = "users"
owner = "postgres"
tenant = "org_id"
key = ["org_id", "id"]
[tables.users.columns]
org_id = "plain"
id = "plain"
password_changed_at = "plain"
state = "plain"
[tables.users.readers.get_user]
mode = "get"
description = "Fetch one user; the password hash is never bound."
[pools.ops]
kind = "outbox"
unit = "count"
window = "24h"
count = 5
[verbs.reset_password]
kind = "outbox"
table = "users"
pool = "ops"
description = "Reset user password (sends a password reset e-mail)."
[verbs.reset_password.require.state]
in = ["password_expired", "active"]
[verbs.reset_password.approval]
mode = "human"
ttl = "1h"
"""


def test_c18_a_spec_that_says_password_in_descriptions_columns_and_labels_rehearses_and_keeps(pg, tmp_path) -> None:
    dsn = newdb(pg, "pwdword",
                "CREATE SCHEMA app",
                "CREATE TYPE app.user_state AS ENUM ('active', 'password_expired')",
                "CREATE TABLE app.users (org_id uuid NOT NULL, id bigint NOT NULL, password_hash text, "
                "password_changed_at timestamptz, state app.user_state NOT NULL, PRIMARY KEY (org_id, id))")
    spec_path = spec_file(tmp_path, PASSWORD_WORD_SPEC)
    keep = tmp_path / "keep"
    # v0.7: TryRefused("PLAINTEXT_PASSWORD") from rehearsal_sql() and again from write_keep_dir().
    rep = run_try(dsn, rehearse_mode=True, spec_path=spec_path, keep=str(keep))
    r = rep["rehearsal"]
    assert r["outcome"] == "ROLLED_BACK" and r["plaintext_password_clauses"] == 0, r
    assert (r["refused"], r["total"]) == (14, 14)
    kept_sql = "".join(p.read_text() for p in keep.glob("*.sql"))
    assert "Reset user password" in kept_sql and "password_expired" in kept_sql and "password_changed_at" in kept_sql
    assert leak_test._PASSWORD_SQL_RE.search(kept_sql) and count_password_clauses(kept_sql) == 0
    # The guard still has teeth on this very spec: the same build WITH a login password is refused.
    spec = parse_spec_dict(tomllib.loads(PASSWORD_WORD_SPEC))
    tinfo = introspect_spec_tables(dsn, spec)
    with_pw = compile_spec(spec, table_info=tinfo, passwords={"pwd_exec": "hunter2-canary"})
    with pytest.raises(TryRefused, match="PLAINTEXT_PASSWORD"):
        leak_test.rehearsal_sql(with_pw)
    assert count_password_clauses(with_pw.full_install_sql) == 1


def test_f20_table_selectors_respect_quotes_and_one_name_selects_one_table(pg) -> None:
    assert parse_table_selectors(["orders", "shop.orders"]) == [("orders",), ("shop", "orders")]
    assert parse_table_selectors(['"a.b".c', 'a."b.c"']) == [("a.b", "c"), ("a", "b.c")]
    assert parse_table_selectors(["a.b.c"]) == [("a", "b", "c")]
    # The CLI splits on commas before this code sees the value; the pieces are joined back and re-read.
    assert parse_table_selectors(['"my-schema"."t', '1"', "public.x"]) == [("my-schema", "t,1"), ("public", "x")]
    assert parse_table_selectors(['"say ""hi"""."T"']) == [('say "hi"', "T")]
    assert parse_table_selectors([" app.orders ", ""]) == [("app", "orders")]

    cols = "(id bigint PRIMARY KEY, v text)"
    dsn = newdb(pg, "dotted",
                'CREATE SCHEMA "a.b"', "CREATE SCHEMA a", 'CREATE SCHEMA "my-schema"',
                f'CREATE TABLE "a.b".c {cols}', f'CREATE TABLE a."b.c" {cols}',
                f'CREATE TABLE "my-schema"."t,1" {cols}', f'CREATE TABLE "my-schema"."t, 2" {cols}',
                f"CREATE TABLE public.plain {cols}")
    # An unquoted dotted name that fits two tables binds NEITHER, and says how to write each.
    # v0.7 bound both, then died with "[tables.c]: duplicate binding for physical table 'a.b.c'".
    rep = run_try(dsn, tables=("a.b.c",))
    assert rep["draft"]["tables_bound"] == []
    (skip,) = rep["draft"]["tables_skipped"]
    assert skip["table"] == "a.b.c" and skip["reason"].startswith("ambiguous: it names 2 tables")
    assert '"a.b".c' in skip["reason"] and 'a."b.c"' in skip["reason"]
    # Quoted: exactly the table that was named, printed so the two can be told apart.
    assert run_try(dsn, tables=('"a.b".c',))["draft"]["tables_bound"] == ['"a.b".c']
    assert run_try(dsn, tables=('a."b.c"',))["draft"]["tables_bound"] == ['a."b.c"']
    # A comma in a name is selectable, blank included and never folded away (W6R3 Sol C-06).
    # (The report quotes a part only when it contains `.`, `,` or `"` - enough to keep two tables apart.)
    assert run_try(dsn, tables=('"my-schema"."t', '1"'))["draft"]["tables_bound"] == ['my-schema."t,1"']
    assert run_try(dsn, tables=('"my-schema"."t, 2"',))["draft"]["tables_bound"] == ['my-schema."t, 2"']
    assert run_try(dsn, tables=('"my-schema"."t,2"',))["draft"]["tables_bound"] == []
    # Unqualified names still mean `public.<name>`; a typo is reported, not ignored.
    rep = run_try(dsn, tables=("plain", "nope"))
    assert rep["draft"]["tables_bound"] == ["public.plain"]
    assert {"table": "public.nope", "reason": "not found or not visible"} in rep["draft"]["tables_skipped"]
    # With no --tables both look-alike tables are candidates: one is bound, the other is skipped with a
    # reason (the spec identifies a table by "schema.table"), and the run completes.
    rep = run_try(dsn, max_tables=10)
    bound = rep["draft"]["tables_bound"]
    assert len({'"a.b".c', 'a."b.c"'} & set(bound)) == 1 and "public.plain" in bound
    assert any("collides with another bound table" in s["reason"] for s in rep["draft"]["tables_skipped"])
    assert parse_spec_dict(tomllib.loads(rep["draft"]["toml"])).spec_sha256 == rep["draft"]["spec_sha256"]


def test_f21_c18_one_awkward_table_or_a_long_prefix_does_not_sink_the_draft(pg) -> None:
    dsn = newdb(pg, "awkward",
                "CREATE TYPE public.st1 AS ENUM ('open', '$fn_tc_tix$')",
                "CREATE TABLE public.tix (id bigint PRIMARY KEY, st public.st1 NOT NULL)",
                "CREATE TABLE public.fine (id bigint PRIMARY KEY, v text)",
                "CREATE TABLE public.a_table_with_a_rather_long_name_for_keys (id bigint PRIMARY KEY, v text)")
    # F21: an enum label equal to a compiler dollar tag used to abort the whole run with
    # "rendered SQL body unexpectedly contains its own dollar-quote delimiter"; now only that table drops out.
    rep = run_try(dsn, max_tables=10)
    assert "public.fine" in rep["draft"]["tables_bound"] and "public.tix" not in rep["draft"]["tables_bound"]
    (skip,) = [s for s in rep["draft"]["tables_skipped"] if s["table"] == "public.tix"]
    assert "dollar-quote delimiter" in skip["reason"]
    # C-18: `<prefix>_r_<key>` must fit 63 bytes, so a long --role-prefix shortens the binding keys.
    long_prefix = "p" + "x" * 39          # 40 bytes, the longest the spec grammar allows: leaves 20 for the key
    rep = run_try(dsn, role_prefix=long_prefix, tables=("a_table_with_a_rather_long_name_for_keys", "fine"))
    spec = parse_spec_dict(tomllib.loads(rep["draft"]["toml"]))
    assert sorted(rep["draft"]["tables_bound"]) == ["public.a_table_with_a_rather_long_name_for_keys", "public.fine"]
    assert all(len(f"{long_prefix}_r_{k}".encode()) <= 63 for k in spec.tables)
    assert max(len(k) for k in spec.tables) == 20, "v0.7 cut keys at 30 whatever the prefix; the 73-byte reader role made the table unbindable"


def test_c18_an_owner_role_name_cannot_steer_keep_files_out_of_the_directory(pg, tmp_path) -> None:
    dsn = newdb(pg, "ownerpath",
                'CREATE ROLE "org/app_owner" NOLOGIN', 'CREATE ROLE "../escape" NOLOGIN',
                "CREATE TABLE public.t1 (id bigint PRIMARY KEY, v text)", 'ALTER TABLE public.t1 OWNER TO "org/app_owner"',
                "CREATE TABLE public.t2 (id bigint PRIMARY KEY, v text)", 'ALTER TABLE public.t2 OWNER TO "../escape"')
    keep = tmp_path / "out" / "keep"
    rep = run_try(dsn, keep=str(keep))     # v0.7: FileNotFoundError, or a file written outside --keep
    assert sorted(rep["draft"]["tables_bound"]) == ["public.t1", "public.t2"]
    files = rep["kept"]["files"]
    owner_files = [f for f in files if f.startswith("02_owner_grants_")]
    assert len(owner_files) == 2 and all("/" not in f and ".." not in f for f in owner_files), owner_files
    assert {p.name for p in keep.iterdir()} == set(files)
    assert [p.name for p in (tmp_path / "out").iterdir()] == ["keep"], "nothing was written beside the directory"
    assert leak_test._file_part("billing_owner") == "billing_owner" and leak_test._file_part("a.b-c_1") == "a.b-c_1"
    assert leak_test._file_part("x/y") != leak_test._file_part("x_y"), "two owners never share a file"


# ----------------------------------------------------------------------------------------------
# policy_witness — C-09 / C-16 factor key collision, held-fixed gates, replay hygiene; F24
# ----------------------------------------------------------------------------------------------

def _refund_spec(require: dict[str, Any] | None, *, prefix: str = "cw", amount_arg: str = "amount_cents",
                 verb_extra: dict[str, Any] | None = None, cage_extra: dict[str, Any] | None = None,
                 top_extra: dict[str, Any] | None = None, table_extra: dict[str, Any] | None = None) -> Any:
    """`invoices.amount_cents` is a guarded row column AND the verb's amount argument is called `amount_cents`."""
    verb: dict[str, Any] = {
        "kind": "outbox", "table": "invoices", "pool": "refunds", "amount_arg": amount_arg,
        "approval": {"mode": "threshold", "auto_max": 40, "max_single": 100},
        "args": {amount_arg: {"type": "int", "min": 1, "max": 100}}}
    if require:
        verb["require"] = require
    verb.update(verb_extra or {})
    return parse_spec_dict({
        "spec": 1,
        "cage": {"role_prefix": prefix, "tenancy": "single", **(cage_extra or {})},
        "tables": {"invoices": {"schema": "public", "table": "invoices", "owner": "postgres", "key": ["id"],
                                "columns": {"id": "plain", "amount_cents": "plain", "risk": "plain"},
                                "readers": {"get_invoice": {"mode": "get"}}, **(table_extra or {})}},
        "pools": {"refunds": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": 10**9, "count": 10**5}},
        "verbs": {"refund": verb},
        **(top_extra or {}),
    })


INVOICE_TINFO = {"invoices": TableCatalogInfo(col_types={"id": "bigint", "amount_cents": "integer", "risk": "integer"},
                                              not_null=frozenset({"id", "amount_cents", "risk"}))}


def _cmp(old: Any, new: Any) -> dict[str, Any]:
    return compare_verb(old, new, "refund", INVOICE_TINFO, INVOICE_TINFO)


def test_c09_a_guarded_column_named_like_the_amount_argument_is_still_its_own_factor() -> None:
    guarded = _refund_spec({"amount_cents": {"lte": 500}})
    unguarded = _refund_spec(None)
    # Dropping the row guard on invoices.amount_cents is a real loosening. v0.7 merged the column factor
    # and the argument factor under the one name "amount_cents" and reported EXACT_EQUAL, zero witnesses.
    v = _cmp(guarded, unguarded)
    assert v["status"] == "EXACT" and v["status"] != "EXACT_EQUAL"
    assert v["fresh_admission"]["relation"] == "LOOSENED" and v["auto_approval"]["relation"] == "LOOSENED"
    assert v["amount_arg"] == "amount_cents" and v["amount_factor"] == "arg:amount_cents"
    f = v["fresh_admission"]["factors"]
    assert set(f["old"]) == {"amount_cents", "arg:amount_cents"}, "two factors: the row column and the argument"
    assert f["old"]["amount_cents"] == {"intervals": [[-2147483648, 500]], "allow_null": False}
    assert f["new"]["amount_cents"] == {"intervals": [[-2147483648, 2147483647]], "allow_null": False}
    assert f["old"]["arg:amount_cents"] == f["new"]["arg:amount_cents"] == {"intervals": [[1, 100]], "allow_null": False}
    (w,) = v["fresh_admission"]["witnesses"]
    # The witness keeps the row's column value and the request's amount apart: a row holding 501, asked for 1.
    assert w["set"] == "new_only" and w["subject_row_values"] == {"amount_cents": 501}
    assert w["args"] == {"amount_cents": 1} and w["amount"] == 1 and w["amount_cents"] == 1
    assert (w["old_status"], w["new_status"]) == ("P0404", "APPROVED")
    assert "{amount_cents: 1} on a row with amount_cents = 501" in policy_witness.describe_witness(w, "amount_cents")

    # The reverse edit is a tightening, a changed bound is seen in both directions, and a no-op is still equal.
    assert _cmp(unguarded, guarded)["fresh_admission"]["relation"] == "TIGHTENED"
    wider = _cmp(guarded, _refund_spec({"amount_cents": {"lte": 900}}))
    assert wider["fresh_admission"]["relation"] == "LOOSENED"
    assert wider["fresh_admission"]["witnesses"][0]["subject_row_values"] == {"amount_cents": 501}
    same = _cmp(guarded, _refund_spec({"amount_cents": {"lt": 501}}))
    assert same["status"] == "EXACT_EQUAL" and same["fresh_admission"]["witnesses"] == []
    # A second guarded column keeps its own name next to the colliding one.
    two = _cmp(_refund_spec({"amount_cents": {"lte": 500}, "risk": {"lte": 5}}), _refund_spec({"amount_cents": {"lte": 500}}))
    assert set(two["fresh_admission"]["factors"]["old"]) == {"amount_cents", "arg:amount_cents", "risk"}
    assert two["fresh_admission"]["witnesses"][0]["subject_row_values"] == {"amount_cents": 0, "risk": 6}
    # No collision: the JSON keeps its v0.7 shape (the amount under its own argument name).
    plain = compare_verb(_refund_spec({"risk": {"lte": 5}}), _refund_spec(None), "refund", INVOICE_TINFO, INVOICE_TINFO)
    assert plain["amount_factor"] == "amount_cents" and set(plain["fresh_admission"]["factors"]["old"]) == {"amount_cents", "risk"}


def test_c09_an_amount_argument_named_like_a_witness_field_cannot_overwrite_the_verdict() -> None:
    for name in ("old_status", "subject_row_values", "direction", "set"):
        old = _refund_spec({"risk": {"lte": 5}}, amount_arg=name)
        new = _refund_spec({"risk": {"lte": 6}}, amount_arg=name)
        v = compare_verb(old, new, "refund", INVOICE_TINFO, INVOICE_TINFO)
        (w,) = v["fresh_admission"]["witnesses"]
        assert w["set"] == "new_only" and w["subject_row_values"] == {"risk": 6}, name
        assert (w["old_status"], w["new_status"], w["direction"]) == ("P0404", "APPROVED", "P0404 -> APPROVED"), name
        assert w["args"] == {name: 1} and w["amount"] == 1
        assert f"{{{name}: 1}} on a row with risk = 6" in policy_witness.describe_witness(w, name)
        assert "P0404" in policy_witness.render_witness_text(witness_migration(
            old, new, old_table_info=INVOICE_TINFO, new_table_info=INVOICE_TINFO))


def test_c09_colliding_witness_replays_live_on_two_installed_cages(pg) -> None:
    """The collision case end to end: PostgreSQL returns exactly what the witness predicts on both revisions."""
    old_spec = _refund_spec({"amount_cents": {"lte": 500}}, prefix="cwo")
    new_spec = _refund_spec(None, prefix="cwn")
    cages: dict[str, dict[str, Any]] = {}
    for label, spec in (("old", old_spec), ("new", new_spec)):
        dsn = newdb(pg, f"witness_{label}",
                    "CREATE TABLE public.invoices (id bigint PRIMARY KEY, amount_cents integer NOT NULL, risk integer NOT NULL)")
        tinfo = introspect_spec_tables(dsn, spec)
        comp = compile_spec(spec, table_info=tinfo)
        pw = LoginPasswords.generate()
        install_v5(dsn, comp, pw)
        tok = generate_token()
        PgCageV1Client(pg.dsn(comp.roles.agent_issuer, pw.agent_issuer, f"witness_{label}")).mint_agent_grant(
            tok, None, "bot", ["verb:refund"], 600)
        cages[label] = {"dsn": dsn, "tinfo": tinfo, "tok": tok,
                        "exec": pg.dsn(comp.roles.exec, pw.exec, f"witness_{label}")}
    # Roles are cluster-wide, so the two installs need different prefixes; the comparison is between the
    # two revisions of ONE cage (role_prefix is itself a gate the witness holds fixed).
    assert compare_verb(old_spec, new_spec, "refund", cages["old"]["tinfo"], cages["new"]["tinfo"])["reason"] == \
        "cage-level setting 'role_prefix' changed"
    v = compare_verb(_refund_spec({"amount_cents": {"lte": 500}}), _refund_spec(None), "refund",
                     cages["old"]["tinfo"], cages["new"]["tinfo"])
    assert v["status"] == "EXACT" and v["fresh_admission"]["relation"] == "LOOSENED"
    replayed = 0
    for section in ("fresh_admission", "auto_approval"):
        for w in v[section]["witnesses"]:
            replayed += 1
            observed = {}
            for label in ("old", "new"):
                su(cages[label]["dsn"], f"INSERT INTO public.invoices VALUES ({replayed}, {w['subject_row_values']['amount_cents']}, 0)")
                with psycopg.connect(cages[label]["exec"], autocommit=True) as ex:
                    observed[label] = replay_witness(ex, cages[label]["tok"], "refund", f"op_w_{section[:4]}_{replayed:03d}",
                                                     {"id": str(replayed)}, w["args"])
            assert (observed["old"], observed["new"]) == (w["old_status"], w["new_status"]), (section, w, observed)
    assert replayed == 2, "one witness for fresh admission and one for automatic approval"


def test_c09_f24_an_edit_to_a_gate_held_fixed_is_unsupported_never_exact_equal() -> None:
    base = _refund_spec({"risk": {"lte": 5}})
    assert _cmp(base, base)["status"] == "EXACT_EQUAL", "control: no edit at all"
    projection = {"schema": "public", "table": "refund_log", "subject_column": "invoice_id", "amount_column": "amount_cents"}
    edits: list[tuple[str, Any, str]] = [
        ("ttl", _refund_spec({"risk": {"lte": 5}}, verb_extra={
            "approval": {"mode": "threshold", "auto_max": 40, "max_single": 100, "ttl": "24h"}}), "verb ttl_seconds changed"),
        ("max_attempts", _refund_spec({"risk": {"lte": 5}}, verb_extra={"worker": {"max_attempts": 9}}),
         "verb max_attempts changed"),
        ("requires_projection", _refund_spec({"risk": {"lte": 5}}, verb_extra={"requires_projection": True}),
         "verb requires_projection changed"),
        ("projection", _refund_spec({"risk": {"lte": 5}}, verb_extra={"projection": projection, "requires_projection": False}),
         "verb projection changed"),
        ("allow_global_approver", _refund_spec({"risk": {"lte": 5}}, cage_extra={"allow_global_approver": True}),
         "cage-level setting 'allow_global_approver' changed"),
        ("delegation", _refund_spec({"risk": {"lte": 5}}, top_extra={"delegation": {"enabled": True, "max_depth": 2}}),
         "cage-level setting 'delegation' changed"),
        ("require_on_behalf_of", _refund_spec({"risk": {"lte": 5}}, cage_extra={"require_on_behalf_of": True}),
         "cage-level setting 'require_on_behalf_of' changed"),
    ]
    for label, new, needle in edits:
        assert base.verbs["refund"].require == new.verbs["refund"].require, "the row guard itself is untouched"
        v = _cmp(base, new)
        assert v["status"] == "UNSUPPORTED" and needle in v["reason"], (label, v)
        # ... and that is what the PR summary shows: v0.7 printed `EXACT_EQUAL` (or "No verb changed.").
        rep = witness_migration(base, new, old_table_info=INVOICE_TINFO, new_table_info=INVOICE_TINFO)
        assert [x["status"] for x in rep["verbs"]] == ["UNSUPPORTED"], label
        md = policy_witness.render_witness_markdown(rep)
        assert "EXACT_EQUAL" not in md and "No verb changed." not in md and needle in md, label
    # subject_mode / subject_arg: a tableless verb whose subject argument changes.
    def tableless(subject_arg: str) -> Any:
        return parse_spec_dict({
            "spec": 1, "cage": {"role_prefix": "tl", "tenancy": "single"},
            "pools": {"p": {"kind": "outbox", "unit": "cents", "window": "1h", "cap": 500, "count": 9}},
            "verbs": {"refund": {"kind": "outbox", "pool": "p", "subject_arg": subject_arg, "amount_arg": "amount_cents",
                                 "approval": {"mode": "auto", "max_single": 100},
                                 "args": {"dest": {"type": "enum", "values": ["a", "b"]},
                                          "region": {"type": "enum", "values": ["a", "b"]},
                                          "amount_cents": {"type": "int", "min": 1, "max": 100}}}}})
    v = compare_verb(tableless("dest"), tableless("region"), "refund", None, None)
    assert v["status"] == "UNSUPPORTED" and "verb subject_arg changed ('dest' -> 'region')" in v["reason"]

    # F24: the verb's own text is unchanged but the table's key moved under it. v0.7: "No verb changed."
    rekeyed = _refund_spec({"risk": {"lte": 5}}, table_extra={"key": ["risk"]})
    assert base.verbs["refund"].to_canonical() == rekeyed.verbs["refund"].to_canonical()
    rep = witness_migration(base, rekeyed, old_table_info=INVOICE_TINFO, new_table_info=INVOICE_TINFO)
    assert rep["verbs"] == [{"verb": "refund", "status": "UNSUPPORTED", "reason": "table binding key_columns changed"}]
    assert rep["summary"] == {"compared": 1, "exact": 0, "unsupported": 1, "witnesses": 0}
    assert "No verb changed." not in policy_witness.render_witness_markdown(rep)
    assert "no verb changed" not in policy_witness.render_witness_text(rep)
    # A change that moves no gate at all (a reader's page size) still leaves the unchanged verb out.
    cosmetic = _refund_spec({"risk": {"lte": 5}}, table_extra={
        "readers": {"get_invoice": {"mode": "get"}, "list_invoices": {"mode": "list", "max_limit": 5}}})
    assert witness_migration(base, cosmetic, old_table_info=INVOICE_TINFO, new_table_info=INVOICE_TINFO)["verbs"] == []


def test_c09_replay_witness_uses_qualified_casts_and_refuses_a_client_cursor_connection(pg) -> None:
    sql_text = policy_witness.REPLAY_SQL
    assert sql_text.count("::pg_catalog.text") == 3 and sql_text.count("::pg_catalog.jsonb") == 1
    assert "::jsonb" not in sql_text.replace("::pg_catalog.jsonb", "") and "%s," not in sql_text.replace(" ", "")
    assert "REPLAY_SQL" in inspect.getsource(replay_witness)

    spec = _refund_spec(None, prefix="rw")
    dsn = newdb(pg, "replay_hygiene",
                "CREATE TABLE public.invoices (id bigint PRIMARY KEY, amount_cents integer NOT NULL, risk integer NOT NULL)",
                "INSERT INTO public.invoices VALUES (1, 10, 0)")
    comp = compile_spec(spec, table_info=introspect_spec_tables(dsn, spec))
    pw = LoginPasswords.generate()
    install_v5(dsn, comp, pw)
    tok = generate_token()
    PgCageV1Client(pg.dsn(comp.roles.agent_issuer, pw.agent_issuer, "replay_hygiene")).mint_agent_grant(
        tok, None, "bot", ["verb:refund"], 600)
    exec_dsn = pg.dsn(comp.roles.exec, pw.exec, "replay_hygiene")
    # A ClientCursor connection would send the token inside the statement text: refused before anything is sent.
    with psycopg.connect(exec_dsn, autocommit=True, cursor_factory=psycopg.ClientCursor) as bad:
        with pytest.raises(ValueError, match="ClientCursor is forbidden"):
            replay_witness(bad, tok, "refund", "op_replay_cc_0001", {"id": "1"}, {"amount_cents": 5})
        with pytest.raises(ValueError, match="ClientCursor is forbidden"):
            replay_witness(bad.cursor(), tok, "refund", "op_replay_cc_0002", {"id": "1"}, {"amount_cents": 5})
    assert q(dsn, "SELECT count(*) FROM pgcage.actions") == [(0,)], "nothing reached the server"
    # The ordinary (server-side binding) connection works, and the casts resolve under a hostile search_path:
    # a `public.jsonb` / `public.text` type shadowing the built-ins would break an unqualified `%s::jsonb`.
    su(dsn, "CREATE DOMAIN public.jsonb AS integer", "CREATE DOMAIN public.text AS integer",
       f"ALTER ROLE {comp.roles.exec} SET search_path = public, pg_catalog")
    with psycopg.connect(exec_dsn, autocommit=True) as ex:
        assert ex.execute("SELECT 'public.jsonb'::regtype = 'jsonb'::regtype").fetchone()[0] is True, "the shadow is in effect"
        assert replay_witness(ex, tok, "refund", "op_replay_ok_0001", {"id": "1"}, {"amount_cents": 5}) == "APPROVED"
        assert replay_witness(ex, tok, "refund", "op_replay_ok_0002", {"id": "1"}, {"amount_cents": 41}) == "AWAITING_APPROVAL"
        assert replay_witness(ex, tok, "refund", "op_replay_ok_0003", {"id": "1"}, {"amount_cents": 101}) == "22023"
        # Control: the v0.7 statement, with its unqualified `%s::jsonb`, does not survive the same session.
        with pytest.raises(psycopg.Error):
            ex.execute("SELECT pgcage_api.submit_v1(%s, %s, %s, %s::jsonb)",
                       (tok, "refund", "op_replay_v07_0001", json.dumps({"subject": {"id": "1"}, "args": {"amount_cents": 5}})))


# ----------------------------------------------------------------------------------------------
# X-ray — F05 views / materialized views / foreign tables, F23 / C-11 per-identity reach and RLS
# ----------------------------------------------------------------------------------------------

def test_f05_xray_counts_what_a_role_reads_through_views_matviews_and_foreign_tables(pg) -> None:
    dsn = newdb(pg, "weird",
                "CREATE ROLE agent_ro LOGIN PASSWORD 'agent_ro_pw'",
                "CREATE SCHEMA app",
                "CREATE TABLE app.customer_secrets (org_id uuid NOT NULL, id bigint NOT NULL, api_key text, "
                "password_hash text, PRIMARY KEY (org_id, id))",
                "INSERT INTO app.customer_secrets VALUES ('11111111-1111-4111-8111-111111111111', 1, 'sk_live_x', 'h')",
                "CREATE MATERIALIZED VIEW app.secrets_mv AS SELECT * FROM app.customer_secrets",
                "CREATE VIEW app.secrets_v AS SELECT * FROM app.customer_secrets",
                "CREATE FOREIGN DATA WRAPPER v08_dummy", "CREATE SERVER v08_loop FOREIGN DATA WRAPPER v08_dummy",
                "CREATE FOREIGN TABLE app.secrets_ft (org_id uuid, id bigint, api_key text) SERVER v08_loop",
                "GRANT USAGE ON SCHEMA app TO agent_ro",
                "GRANT SELECT ON app.secrets_mv, app.secrets_v, app.secrets_ft TO agent_ro")
    # What the role really does today: it reads live API keys, with no privilege on any table.
    agent = pg.dsn("agent_ro", "agent_ro_pw", "weird")
    assert q(agent, "SELECT api_key FROM app.secrets_v UNION ALL SELECT api_key FROM app.secrets_mv") == [
        ("sk_live_x",), ("sk_live_x",)]
    assert sqlstate(agent, "SELECT 1 FROM app.customer_secrets") == "42501"

    rep = run_try(dsn, agent_role="agent_ro")
    b = rep["before"]
    # v0.7: "reads 0 of 1 tables · secret-like columns readable: 0" - and nothing else.
    assert (b["tables_total"], b["tables_readable"]) == (1, 0)
    assert (b["views_readable"], b["matviews_readable"], b["foreign_tables_readable"]) == (1, 1, 1)
    assert (b["views_total"], b["matviews_total"], b["foreign_tables_total"]) == (1, 1, 1)
    assert b["secret_like_columns_readable"] == 5, b["secret_like_examples"]
    assert set(b["secret_like_examples"]) == {
        "app.secrets_ft.api_key", "app.secrets_mv.api_key", "app.secrets_mv.password_hash",
        "app.secrets_v.api_key", "app.secrets_v.password_hash"}
    text = render_try_text(rep)
    assert "reads 0 of 1 tables" in text and "also reads 1 view(s), 1 materialized view(s), 1 foreign table(s)" in text
    assert "secret-like columns readable: 5" in text
    assert rep["transaction"]["xid_assigned"] is False and set(rep["transaction"]["relation_locks"]) == {"AccessShareLock"}
    # Only ordinary tables are ever offered to a draft; naming another kind says what it is.
    assert rep["draft"]["tables_bound"] == []
    named = run_try(dsn, agent_role="agent_ro", tables=("app.secrets_v", "app.secrets_mv", "app.secrets_ft"))
    assert named["draft"]["tables_bound"] == []
    assert {s["table"]: s["reason"] for s in named["draft"]["tables_skipped"]} == {
        "app.secrets_v": "view (only ordinary tables can be bound)",
        "app.secrets_mv": "materialized view (only ordinary tables can be bound)",
        "app.secrets_ft": "foreign table (only ordinary tables can be bound)"}
    # A write through an auto-updatable view is counted as well.
    su(dsn, "GRANT UPDATE ON app.secrets_v TO agent_ro")
    assert run_try(dsn, agent_role="agent_ro")["before"]["views_writable"] == 1
    # The login itself (a superuser) reads everything, of every kind.
    sb = run_try(dsn)["before"]
    assert (sb["tables_readable"], sb["views_readable"], sb["matviews_readable"], sb["foreign_tables_readable"]) == (1, 1, 1, 1)


def test_f23_c11_reach_is_decided_per_identity_and_rls_filtering_honours_force_and_set_role(pg) -> None:
    dsn = newdb(pg, "identities",
                "CREATE SCHEMA app",
                "CREATE TABLE app.customer_secrets (org_id uuid NOT NULL, id bigint NOT NULL, api_key text, token text, "
                "PRIMARY KEY (org_id, id))",
                # mix: can become r_usage (schema USAGE only) OR r_sel (SELECT only) - never both at once.
                "CREATE ROLE mix LOGIN PASSWORD 'mix_pw' NOINHERIT", "CREATE ROLE r_usage NOLOGIN", "CREATE ROLE r_sel NOLOGIN",
                "GRANT r_usage, r_sel TO mix WITH INHERIT FALSE, SET TRUE",
                "GRANT USAGE ON SCHEMA app TO r_usage", "GRANT SELECT ON app.customer_secrets TO r_sel",
                # RLS tables: one plain, one FORCEd, both with a tenant policy.
                "CREATE ROLE id_owner NOLOGIN", "GRANT USAGE, CREATE ON SCHEMA app TO id_owner",
                "CREATE TABLE app.rls_plain (org_id uuid NOT NULL, id bigint NOT NULL, v text, PRIMARY KEY (org_id, id))",
                "CREATE TABLE app.rls_forced (org_id uuid NOT NULL, id bigint NOT NULL, v text, PRIMARY KEY (org_id, id))",
                "ALTER TABLE app.rls_plain OWNER TO id_owner", "ALTER TABLE app.rls_forced OWNER TO id_owner",
                "ALTER TABLE app.rls_plain ENABLE ROW LEVEL SECURITY", "ALTER TABLE app.rls_forced ENABLE ROW LEVEL SECURITY",
                "ALTER TABLE app.rls_forced FORCE ROW LEVEL SECURITY",
                "CREATE POLICY p ON app.rls_plain USING (v = 'mine')", "CREATE POLICY p ON app.rls_forced USING (v = 'mine')",
                "INSERT INTO app.rls_plain VALUES (gen_random_uuid(), 1, 'mine'), (gen_random_uuid(), 2, 'theirs')",
                "INSERT INTO app.rls_forced VALUES (gen_random_uuid(), 1, 'mine'), (gen_random_uuid(), 2, 'theirs')",
                # own_member inherits the table owner; via_bypass can SET ROLE to a BYPASSRLS role; reader is ordinary.
                "CREATE ROLE own_member LOGIN PASSWORD 'own_pw'", "GRANT id_owner TO own_member",
                "CREATE ROLE bp NOLOGIN BYPASSRLS", "GRANT USAGE ON SCHEMA app TO bp",
                "GRANT SELECT ON app.rls_plain, app.rls_forced TO bp",
                "CREATE ROLE via_bypass LOGIN PASSWORD 'vb_pw' NOINHERIT", "GRANT bp TO via_bypass WITH INHERIT FALSE, SET TRUE",
                "CREATE ROLE reader LOGIN PASSWORD 'reader_pw'", "GRANT USAGE ON SCHEMA app TO reader",
                "GRANT SELECT ON app.rls_plain, app.rls_forced TO reader",
                # A column-level grant and an owner with a NULL ACL, for the "other roles" list.
                "CREATE ROLE colrole NOLOGIN", "GRANT SELECT (api_key) ON app.customer_secrets TO colrole")

    def before(role: str) -> dict[str, Any]:
        return run_try(dsn, agent_role=role)["before"]

    # F23: USAGE from one SET ROLE identity and SELECT from another do not add up to a read.
    mix = before("mix")
    assert (mix["tables_readable"], mix["secret_like_columns_readable"]) == (0, 0)   # v0.7: readable 1, secret-like 2
    mix_dsn = pg.dsn("mix", "mix_pw", "identities")
    assert sqlstate(mix_dsn, "SET ROLE r_usage", "SELECT api_key FROM app.customer_secrets") == "42501"
    assert sqlstate(mix_dsn, "SET ROLE r_sel", "SELECT api_key FROM app.customer_secrets") == "42501"
    # ... and when ONE identity holds both, it is a read again.
    su(dsn, "GRANT USAGE ON SCHEMA app TO r_sel")
    mix = before("mix")
    assert (mix["tables_readable"], mix["secret_like_columns_readable"]) == (1, 2)
    assert sqlstate(mix_dsn, "SET ROLE r_sel", "SELECT api_key FROM app.customer_secrets") == "OK"

    # C-11: who is actually row-filtered. Each figure is checked against what the role reads for real.
    def rows(role: str, pw: str, *pre: str) -> tuple[int, int]:
        with psycopg.connect(pg.dsn(role, pw, "identities"), autocommit=True) as c:
            for st in pre:
                c.execute(st)
            return (c.execute("SELECT count(*) FROM app.rls_plain").fetchone()[0],
                    c.execute("SELECT count(*) FROM app.rls_forced").fetchone()[0])

    r = before("reader")
    assert (r["tables_rls_filtered"], r["tables_rls_bypassed"]) == (2, 0) and rows("reader", "reader_pw") == (1, 1)
    # A member of the owner: unfiltered on the plain table, filtered on the FORCE table (v0.7 said 0 filtered).
    o = before("own_member")
    assert (o["tables_rls_filtered"], o["tables_rls_bypassed"]) == (1, 1) and rows("own_member", "own_pw") == (2, 1)
    # SET ROLE to a BYPASSRLS role: nothing is filtered (v0.7 said both tables were).
    v = before("via_bypass")
    assert (v["tables_readable"], v["tables_rls_filtered"], v["tables_rls_bypassed"]) == (2, 0, 2)
    assert rows("via_bypass", "vb_pw", "SET ROLE bp") == (2, 2)

    # C-11: column-level grants and owners are listed among the roles a cage does not change.
    others = {o_["grantee"]: o_ for o_ in run_try(dsn, agent_role="reader")["not_changed_by_a_cage"]["other_roles_with_table_grants"]}
    assert others["colrole"]["tables"] == 1 and others["colrole"]["writable"] == 0, "an attacl-only grant"
    assert others["id_owner"]["owned"] == 2 and others["id_owner"]["tables"] == 0, "an owner with a NULL relacl"
    assert "reader" not in others and others["bp"]["tables"] == 2


# ----------------------------------------------------------------------------------------------
# audit — F06 / C-11 SET ROLE branches, F07 ADMIN OPTION, F12-F18
# ----------------------------------------------------------------------------------------------

AUDIT_BASE = (
    "CREATE SCHEMA s",
    "CREATE TABLE s.plain (id int PRIMARY KEY, v text)",
    "CREATE TABLE s.secret (tenant text NOT NULL, id int PRIMARY KEY, v text)",
    "ALTER TABLE s.secret ENABLE ROW LEVEL SECURITY",
    "CREATE POLICY tenant_only ON s.secret USING (tenant = current_user)",
    "INSERT INTO s.secret VALUES ('a', 1, 'x'), ('b', 2, 'y')",
)


def test_f06_c11_set_role_branches_reach_predefined_roles_writes_schemas_and_public(pg) -> None:
    dsn = newdb(pg, "aud_set", *AUDIT_BASE,
                # F06: SET ROLE target that INHERITS the predefined data roles.
                "CREATE ROLE agent_set LOGIN PASSWORD 'agent_set_pw'", "CREATE ROLE ops NOLOGIN",
                "GRANT ops TO agent_set WITH INHERIT FALSE, SET TRUE",
                "GRANT pg_write_all_data TO ops WITH INHERIT TRUE, SET FALSE",
                "GRANT pg_read_all_data TO ops WITH INHERIT TRUE, SET FALSE",
                # C-11.1: writes, TRUNCATE, TRIGGER / MAINTAIN, a sequence and schema CREATE held by a SET ROLE target.
                "CREATE ROLE app_agent LOGIN PASSWORD 'app_agent_pw'", "CREATE ROLE app_writer NOLOGIN",
                "GRANT app_writer TO app_agent WITH INHERIT FALSE, SET TRUE",
                "CREATE SEQUENCE s.ticket_seq",
                "GRANT USAGE, CREATE ON SCHEMA s TO app_writer",
                "GRANT INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN ON s.plain, s.secret TO app_writer",
                "GRANT USAGE, UPDATE ON SEQUENCE s.ticket_seq TO app_writer",
                # C-11.3: schema USAGE only for the SET ROLE target, the table privilege only from PUBLIC.
                "CREATE SCHEMA pub", "CREATE TABLE pub.open (id int PRIMARY KEY)", "GRANT ALL ON pub.open TO PUBLIC",
                "CREATE ROLE pub_agent LOGIN PASSWORD 'pub_agent_pw'", "CREATE ROLE helper NOLOGIN",
                "GRANT helper TO pub_agent WITH INHERIT FALSE, SET TRUE", "GRANT USAGE ON SCHEMA pub TO helper",
                # Control: a login with no membership at all.
                "CREATE ROLE nobody_special LOGIN")
    rep = run_audit(dsn, roles=("agent_set", "app_agent", "pub_agent", "nobody_special"))
    a1, a2 = rule(rep, "A1_RLS_POSTURE"), rule(rep, "A2_GRANT_EXPOSURE")

    # --- F06 -----------------------------------------------------------------------------------
    f = a2.findings["agent_set"]
    assert f["set_role_reachable"] == ["ops"]
    assert f["set_role_escalations"] == [{"target_role": "ops", "privileged_attributes": ["pg_read_all_data", "pg_write_all_data"]}]
    writes = {w["relation"]: w for w in f["direct_writes"]}
    assert set(writes) >= {"s.plain", "s.secret", "pub.open"}
    assert writes["s.plain"]["privileges"] == ["DELETE", "INSERT", "UPDATE"] and writes["s.plain"]["via"] == ["set_role:ops"]
    assert writes["s.plain"]["has_schema_usage"] is True, "pg_write_all_data carries USAGE on every schema"
    assert f["reach"]["SELECT"] >= 3 and a2.summary["agent_set"]["write_tables"] >= 3
    high = {e["relation"]: e["principals"] for e in a1.findings["tables_without_rls_high"]}
    assert "agent_set" in high["s.plain"], "v0.7 filed s.plain under INFO unexposed"
    assert "s.plain" not in a1.findings["tables_without_rls_info"]
    # The database agrees: the login becomes `ops` and writes a table it holds no grant on.
    agent = pg.dsn("agent_set", "agent_set_pw", "aud_set")
    assert sqlstate(agent, "INSERT INTO s.plain VALUES (1, 'direct')") == "42501"
    assert sqlstate(agent, "SET ROLE ops", "INSERT INTO s.plain VALUES (1, 'as ops')") == "OK"

    # --- C-11.1: A2 evaluates every identity branch ----------------------------------------------
    f = a2.findings["app_agent"]
    assert f["identity_branches"] == ["direct", "set_role:app_writer"]
    writes = {w["relation"]: w for w in f["direct_writes"]}
    assert writes["s.plain"]["privileges"] == ["DELETE", "INSERT", "TRUNCATE", "UPDATE"]
    assert writes["s.plain"]["via"] == ["set_role:app_writer"] and writes["s.plain"]["unguarded"] is True
    assert {b["relation"]: b["privileges"] for b in f["rls_bypassing_privileges"]} == {"s.secret": ["TRUNCATE"]}
    # (pub.open is `GRANT ALL ... TO PUBLIC`: every role holds it, this one without USAGE on its schema.)
    assert {c["relation"]: (c["privileges"], c["has_schema_usage"]) for c in f["elevated_table_capabilities"]} == {
        "pub.open": (["MAINTAIN", "TRIGGER"], False),
        "s.plain": (["MAINTAIN", "TRIGGER"], True), "s.secret": (["MAINTAIN", "TRIGGER"], True)}
    assert f["sequence_usage_or_update"] == ["s.ticket_seq"] and f["schema_create"] == ["s"]
    assert sorted(w for w, e in writes.items() if e["has_schema_usage"]) == ["s.plain", "s.secret"]
    assert a2.summary["app_agent"]["write_tables"] == 3 and a2.status == "WARN"
    # v0.7 saw only the PUBLIC grant: nothing in schema `s`, no sequence, no schema CREATE, no TRUNCATE.
    assert "app_agent" in high["s.plain"]
    app = pg.dsn("app_agent", "app_agent_pw", "aud_set")
    assert sqlstate(app, "SET ROLE app_writer", "TRUNCATE s.secret") == "OK", "RLS never applies to TRUNCATE"
    assert sqlstate(app, "SET ROLE app_writer", "SELECT nextval('s.ticket_seq')", "CREATE TABLE s.made_by_agent (i int)") == "OK"

    # --- C-11.3: PUBLIC's privileges belong to every SET ROLE branch ------------------------------
    assert "pub_agent" in high["pub.open"] and "PUBLIC" not in high["pub.open"], "PUBLIC itself has no USAGE on the schema"
    pubw = {w["relation"]: w for w in a2.findings["pub_agent"]["direct_writes"]}
    assert pubw["pub.open"]["has_schema_usage"] is True and pubw["pub.open"]["via"] == ["direct", "set_role:helper"]
    pub = pg.dsn("pub_agent", "pub_agent_pw", "aud_set")
    assert sqlstate(pub, "INSERT INTO pub.open VALUES (1)") == "42501"
    assert sqlstate(pub, "SET ROLE helper", "INSERT INTO pub.open VALUES (1)") == "OK"

    # --- control ---------------------------------------------------------------------------------
    n = a2.findings["nobody_special"]
    assert n["set_role_reachable"] == [] and n["set_role_escalations"] == [] and n["admin_option_roles"] == []
    assert [w["relation"] for w in n["direct_writes"]] == ["pub.open"] and n["direct_writes"][0]["has_schema_usage"] is False
    assert rep.meta["xid_assigned"] is False


def test_f07_admin_option_only_membership_in_a_table_owner_is_reach(pg) -> None:
    dsn = newdb(pg, "aud_admin", *AUDIT_BASE,
                "CREATE ROLE adm_owner NOLOGIN", "GRANT USAGE ON SCHEMA s TO adm_owner",
                "ALTER TABLE s.secret OWNER TO adm_owner",
                # ADMIN TRUE with neither INHERIT nor SET: today it grants nothing - and one statement away from everything.
                "CREATE ROLE agent_admin LOGIN PASSWORD 'agent_admin_pw'",
                "GRANT USAGE ON SCHEMA s TO agent_admin", "GRANT SELECT ON s.secret TO agent_admin",
                "GRANT adm_owner TO agent_admin WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
                # The ADMIN OPTION is held by a group the role INHERITS: still usable.
                "CREATE ROLE admin_group NOLOGIN", "GRANT adm_owner TO admin_group WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
                "CREATE ROLE via_inherit LOGIN PASSWORD 'via_inherit_pw'", "GRANT admin_group TO via_inherit WITH INHERIT TRUE",
                # Held by a group the role does NOT inherit (and cannot SET ROLE to): not usable.
                "CREATE ROLE via_nothing LOGIN PASSWORD 'via_nothing_pw'",
                "GRANT admin_group TO via_nothing WITH INHERIT FALSE, SET FALSE",
                # A plain member with every option off, for contrast.
                "CREATE ROLE plain_member LOGIN PASSWORD 'plain_member_pw'",
                "GRANT adm_owner TO plain_member WITH INHERIT FALSE, SET FALSE")
    rep = run_audit(dsn, roles=("agent_admin", "via_inherit", "via_nothing", "plain_member"))
    a1, a2 = rule(rep, "A1_RLS_POSTURE"), rule(rep, "A2_GRANT_EXPOSURE")
    takeover = "GRANT adm_owner TO CURRENT_USER WITH SET TRUE, INHERIT TRUE"

    # What PostgreSQL 18 actually allows decides who is flagged.
    live = {role: sqlstate(pg.dsn(role, f"{role}_pw", "aud_admin"), "BEGIN", takeover, "SET ROLE adm_owner",
                           "SELECT count(*) FROM s.secret", "ROLLBACK")
            for role in ("agent_admin", "via_inherit", "via_nothing", "plain_member")}
    assert live == {"agent_admin": "OK", "via_inherit": "OK", "via_nothing": "42501", "plain_member": "42501"}
    with psycopg.connect(pg.dsn("agent_admin", "agent_admin_pw", "aud_admin"), autocommit=True) as c:
        assert c.execute("SELECT count(*) FROM s.secret").fetchone()[0] == 0, "before: RLS filters every row for it"
        c.execute("BEGIN")
        c.execute(takeover)
        c.execute("SET ROLE adm_owner")
        assert c.execute("SELECT count(*) FROM s.secret").fetchone()[0] == 2, "both tenants' rows: RLS bypassed as the owner"
        c.execute("ROLLBACK")

    for role in ("agent_admin", "via_inherit"):
        f = a2.findings[role]
        assert [t["role"] for t in f["admin_option_roles"]] == ["adm_owner"], role
        assert f["admin_option_roles"][0]["owns_relations"] == 1 and "ADMIN OPTION" in f["admin_option_roles"][0]["note"]
        assert "adm_owner" not in f["set_role_reachable"] and "admin_option" in f["identity_branches"]
        assert a2.summary[role]["admin_option_roles"] == 1
    bypass = {b["relation"]: b["principals"] for b in a1.findings["table_owner_rls_bypass"]}
    assert {"principal": "agent_admin", "via": "admin_option:adm_owner"} in bypass["s.secret"]
    assert {"principal": "via_inherit", "via": "admin_option:adm_owner"} in bypass["s.secret"]
    for role in ("via_nothing", "plain_member"):
        assert a2.findings[role]["admin_option_roles"] == [] and a2.findings[role]["identity_branches"] == ["direct"]
        assert not any(p["principal"] == role for p in bypass["s.secret"])
    # Nothing is reachable today; everything it would hold as the owner is attributed to the ADMIN OPTION.
    # W4R1: besides the merged `admin_option` branch, each role it can acquire is an identity of its own
    # (what the login IS after `GRANT adm_owner TO CURRENT_USER; SET ROLE adm_owner`), so the rules that judge
    # one identity at a time (RLS policies, schema USAGE) see it too.
    assert a2.findings["agent_admin"]["set_role_reachable"] == []
    assert a2.findings["agent_admin"]["identity_branches"] == ["direct", "admin_option", "admin_option:set_role:adm_owner"]
    assert [(w["relation"], w["via"]) for w in a2.findings["agent_admin"]["direct_writes"]] == [
        ("s.secret", ["admin_option", "admin_option:set_role:adm_owner"])]
    assert a2.status == "WARN"   # v0.7: agent_admin had no finding of any kind


def test_f12_default_acls_granted_to_a_group_are_attributed_to_its_members(pg) -> None:
    dsn = newdb(pg, "aud_defacl", *AUDIT_BASE,
                "CREATE ROLE da_owner NOLOGIN", "GRANT USAGE, CREATE ON SCHEMA s TO da_owner",
                "CREATE ROLE app_group NOLOGIN", "GRANT USAGE ON SCHEMA s TO app_group",
                "CREATE ROLE agent_grp LOGIN PASSWORD 'agent_grp_pw'", "GRANT app_group TO agent_grp",
                "CREATE ROLE agent_setgrp LOGIN", "GRANT app_group TO agent_setgrp WITH INHERIT FALSE, SET TRUE",
                "CREATE ROLE outsider LOGIN",
                "ALTER DEFAULT PRIVILEGES FOR ROLE da_owner IN SCHEMA s GRANT ALL ON TABLES TO app_group")
    rep = run_audit(dsn, roles=("agent_grp", "agent_setgrp", "outsider"))
    a1, a2 = rule(rep, "A1_RLS_POSTURE"), rule(rep, "A2_GRANT_EXPOSURE")
    for role in ("agent_grp", "agent_setgrp"):
        f = a2.findings[role]
        assert {d["privilege"] for d in f["default_acls"]} >= {"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"}, role
        assert {d["grantee"] for d in f["default_acls"]} == {"app_group"} and {d["schema"] for d in f["default_acls"]} == {"s"}
        assert len(f["default_acl_table_writes"]) == 4 and a2.summary[role]["default_acls"] >= 5   # v0.7: 0
    assert a2.findings["outsider"]["default_acls"] == [] and a2.findings["PUBLIC"]["default_acls"] == []
    # A1: a non-RLS table nobody reaches yet is exposed through that default ACL (WARN, not INFO).
    warn = {e["relation"]: e["exposure"] for e in a1.findings["tables_without_rls_warn"]}
    assert warn.get("s.plain") == "default_acl"
    # It is real: the next table the owner creates is writable by the member, with no further GRANT.
    su(dsn, "SET ROLE da_owner", "CREATE TABLE s.future (id int PRIMARY KEY)")
    assert sqlstate(pg.dsn("agent_grp", "agent_grp_pw", "aud_defacl"), "INSERT INTO s.future VALUES (1)") == "OK"


def test_f13_materialized_views_over_rls_and_definer_views_with_an_owner_only_policy(pg) -> None:
    dsn = newdb(pg, "aud_views", *AUDIT_BASE,
                "CREATE ROLE view_owner NOLOGIN", "GRANT USAGE, CREATE ON SCHEMA s TO view_owner",
                "GRANT SELECT ON s.secret TO view_owner",
                "CREATE ROLE agent_mv LOGIN PASSWORD 'agent_mv_pw'", "CREATE ROLE mv_viewer LOGIN PASSWORD 'mv_viewer_pw'",
                "GRANT USAGE ON SCHEMA s TO agent_mv, mv_viewer", "GRANT SELECT ON s.secret TO mv_viewer",
                # A matview holds whatever its owner (here: a superuser) read at REFRESH time.
                "CREATE MATERIALIZED VIEW s.secret_mv AS SELECT * FROM s.secret", "GRANT SELECT ON s.secret_mv TO agent_mv",
                # A definer view whose owner is named by a permissive USING (true) policy.
                "CREATE POLICY vo_all ON s.secret FOR SELECT TO view_owner USING (true)",
                "CREATE VIEW s.v_broad_policy AS SELECT * FROM s.secret", "ALTER VIEW s.v_broad_policy OWNER TO view_owner",
                "GRANT SELECT ON s.v_broad_policy TO mv_viewer",
                # Control: the same view as security_invoker - the caller's own row filter applies.
                "CREATE VIEW s.v_invoker WITH (security_invoker = true) AS SELECT * FROM s.secret",
                "ALTER VIEW s.v_invoker OWNER TO view_owner", "GRANT SELECT ON s.v_invoker TO mv_viewer",
                # Cross-schema: a matview and a view in `front`, over the RLS table in `s`.
                "CREATE SCHEMA front", "GRANT USAGE ON SCHEMA front TO agent_mv",
                "CREATE MATERIALIZED VIEW front.secret_copy AS SELECT id, v FROM s.secret",
                "CREATE VIEW front.secret_view AS SELECT id, v FROM s.secret",
                "GRANT SELECT ON front.secret_copy, front.secret_view TO agent_mv",
                # A role that reaches nothing outside `front`.
                "CREATE ROLE front_reader LOGIN", "GRANT USAGE ON SCHEMA front TO front_reader",
                "GRANT SELECT ON front.secret_copy, front.secret_view TO front_reader")
    # What really happens: RLS filters the table for these roles, the matview and the view do not.
    mv, vw = pg.dsn("agent_mv", "agent_mv_pw", "aud_views"), pg.dsn("mv_viewer", "mv_viewer_pw", "aud_views")
    assert q(mv, "SELECT count(*) FROM s.secret_mv") == [(2,)] and q(mv, "SELECT count(*) FROM front.secret_copy") == [(2,)]
    assert q(vw, "SELECT count(*) FROM s.secret") == [(0,)]
    assert q(vw, "SELECT count(*) FROM s.v_broad_policy") == [(2,)] and q(vw, "SELECT count(*) FROM s.v_invoker") == [(0,)]

    rep = run_audit(dsn, roles=("agent_mv", "mv_viewer"))
    a1 = rule(rep, "A1_RLS_POSTURE")
    mvs = {m["materialized_view"]: m for m in a1.findings["materialized_views_over_rls"]}
    assert set(mvs) == {"s.secret_mv", "front.secret_copy"}                       # v0.7 had no such finding
    assert mvs["s.secret_mv"]["rls_base_tables"] == ["s.secret"] and mvs["s.secret_mv"]["readable_by"] == ["agent_mv"]
    assert mvs["s.secret_mv"]["owner_bypasses_rls_on"] == ["s.secret"] and "REFRESH" in mvs["s.secret_mv"]["note"]
    views = {v["view"]: v for v in a1.findings["security_definer_views_bypassing_rls"]}
    assert views["s.v_broad_policy"]["bypasses_rls_on"] == ["s.secret"]
    assert views["s.v_broad_policy"]["bypass_reasons"] == {"s.secret": ["policy:vo_all"]}
    assert views["s.v_broad_policy"]["readable_by"] == ["mv_viewer"] and "s.v_invoker" not in views
    assert views["front.secret_view"]["bypass_reasons"] == {"s.secret": ["superuser"]}
    assert a1.summary["materialized_views_over_rls"] == 2 and a1.status == "WARN"

    # `--schema front`, for a role that reaches nothing in `s`: the RLS table lives in a schema that was NOT
    # asked for and that the role holds no privilege on. The view walk still finds it (v0.7 dropped the base
    # table, and with it the finding), and it is not listed as a table of the audited schema.
    scoped = run_audit(dsn, roles=("front_reader",), schemas=("front",))
    s1 = rule(scoped, "A1_RLS_POSTURE")
    assert [m["materialized_view"] for m in s1.findings["materialized_views_over_rls"]] == ["front.secret_copy"]
    assert s1.findings["materialized_views_over_rls"][0]["rls_base_tables"] == ["s.secret"]
    assert s1.findings["materialized_views_over_rls"][0]["readable_by"] == ["front_reader"]
    assert [v["view"] for v in s1.findings["security_definer_views_bypassing_rls"]] == ["front.secret_view"]
    assert scoped.inventory["tables_by_schema"] == {} and s1.summary["tables"] == 0
    assert "s.secret" not in s1.findings["tables_without_rls"] and s1.findings["rls_enabled_zero_policies"] == []
    snap, _ = snapshot(dsn, CatalogContext(mode="audit", include_schemas=("front",), audit_roles=("front_reader",)))
    assert snap.state["relations"]["s.secret"]["view_base_only"] is True
    assert snap.state["relations"]["front.secret_copy"]["view_base_only"] is False


def test_f13_nested_view_identity_rules_match_postgres(pg) -> None:
    """The view walk against ground truth: a security_invoker view always checks as the current user (so
    definer -> invoker is no bypass), below a materialized view the current user is the matview's owner, and
    a view over a materialized view hands out the matview's stored rows."""
    dsn = newdb(pg, "aud_nested",
                "CREATE ROLE nv_tbl_owner NOLOGIN", "CREATE ROLE nv_view_owner NOLOGIN", "CREATE ROLE nv_reader LOGIN PASSWORD 'nv_reader_pw'",
                "GRANT nv_tbl_owner TO nv_view_owner WITH INHERIT TRUE",
                "CREATE SCHEMA s", "GRANT USAGE ON SCHEMA s TO nv_reader, nv_view_owner", "GRANT CREATE ON SCHEMA s TO nv_view_owner",
                "CREATE TABLE s.secret (id int PRIMARY KEY)", "INSERT INTO s.secret VALUES (42)",
                "ALTER TABLE s.secret OWNER TO nv_tbl_owner", "ALTER TABLE s.secret ENABLE ROW LEVEL SECURITY",
                "GRANT SELECT ON s.secret TO nv_reader",
                "CREATE VIEW s.inner_inv WITH (security_invoker = true) AS SELECT id FROM s.secret",
                # A: definer outer -> invoker inner -> table. The inner view checks as the READER: filtered.
                "CREATE VIEW s.def_over_inv AS SELECT id FROM s.inner_inv", "ALTER VIEW s.def_over_inv OWNER TO nv_view_owner",
                # B: invoker outer -> definer inner (owner inherits the table owner) -> table: bypass.
                "CREATE VIEW s.inner_def AS SELECT id FROM s.secret", "ALTER VIEW s.inner_def OWNER TO nv_view_owner",
                "CREATE VIEW s.inv_over_def WITH (security_invoker = true) AS SELECT id FROM s.inner_def",
                # C: a matview over the invoker view. REFRESH runs as the matview's owner, who owns the table.
                "GRANT SELECT ON s.inner_inv TO nv_view_owner",
                "SET ROLE nv_view_owner", "CREATE MATERIALIZED VIEW s.mv_over_inv AS SELECT id FROM s.inner_inv", "RESET ROLE",
                # D: an invoker view over that matview: the reader gets the stored rows.
                "CREATE VIEW s.inv_over_mv WITH (security_invoker = true) AS SELECT id FROM s.mv_over_inv",
                "GRANT SELECT ON ALL TABLES IN SCHEMA s TO nv_reader, nv_view_owner")
    reader = pg.dsn("nv_reader", "nv_reader_pw", "aud_nested")
    truth = {rel: q(reader, f"SELECT count(*) FROM s.{rel}")[0][0]
             for rel in ("secret", "def_over_inv", "inner_def", "inv_over_def", "mv_over_inv", "inv_over_mv")}
    assert truth == {"secret": 0, "def_over_inv": 0, "inner_def": 1, "inv_over_def": 1, "mv_over_inv": 1, "inv_over_mv": 1}
    a1 = rule(run_audit(dsn, roles=("nv_reader",)), "A1_RLS_POSTURE").findings
    views = {v["view"]: v["bypass_reasons"] for v in a1["security_definer_views_bypassing_rls"]}
    assert set(views) == {"s.inner_def", "s.inv_over_def", "s.inv_over_mv"}, views
    assert "s.def_over_inv" not in views and "s.inner_inv" not in views, "0 rows for the reader: not a bypass"
    assert views["s.inner_def"] == {"s.secret": ["table_owner"]} == views["s.inv_over_def"]
    assert views["s.inv_over_mv"] == {"s.secret": ["materialized_view:s.mv_over_inv", "table_owner"]}
    (mv,) = a1["materialized_views_over_rls"]
    assert mv["materialized_view"] == "s.mv_over_inv" and mv["owner"] == "nv_view_owner"
    assert mv["rls_base_tables"] == ["s.secret"] == mv["owner_bypasses_rls_on"]


def test_f14_a_colon_in_a_role_name_does_not_hide_its_reach(pg) -> None:
    """Two identical setups, differing only in the SET ROLE target's name: `team:alpha` vs `team_beta`."""
    dsn = newdb(pg, "aud_colon", *AUDIT_BASE,
                'CREATE ROLE "team:alpha" NOLOGIN', "CREATE ROLE team_beta NOLOGIN",
                "CREATE ROLE agent_colon LOGIN PASSWORD 'agent_colon_pw'", "CREATE ROLE agent_beta LOGIN PASSWORD 'agent_beta_pw'",
                'GRANT "team:alpha" TO agent_colon WITH INHERIT FALSE, SET TRUE',
                "GRANT team_beta TO agent_beta WITH INHERIT FALSE, SET TRUE",
                'GRANT USAGE ON SCHEMA s TO "team:alpha", team_beta',
                'GRANT SELECT, INSERT ON s.plain TO "team:alpha", team_beta')
    for login, target in (("agent_colon", '"team:alpha"'), ("agent_beta", "team_beta")):
        assert sqlstate(pg.dsn(login, f"{login}_pw", "aud_colon"), f"SET ROLE {target}", "INSERT INTO s.plain VALUES "
                        f"({len(login)}, 'x')") == "OK"
    rep = run_audit(dsn, roles=("agent_colon", "agent_beta"))
    a1, a2 = rule(rep, "A1_RLS_POSTURE"), rule(rep, "A2_GRANT_EXPOSURE")
    high = {e["relation"]: e["principals"] for e in a1.findings["tables_without_rls_high"]}
    assert high["s.plain"] == ["agent_beta", "agent_colon"]                  # v0.7: ['agent_beta'] only
    colon, beta = a2.findings["agent_colon"], a2.findings["agent_beta"]
    assert colon["set_role_reachable"] == ["team:alpha"] and beta["set_role_reachable"] == ["team_beta"]
    strip = lambda f: [{k: v for k, v in w.items() if k != "via"} for w in f["direct_writes"]]
    assert strip(colon) == strip(beta) and colon["direct_writes"][0]["has_schema_usage"] is True
    assert colon["direct_writes"][0]["via"] == ["set_role:team:alpha"]
    # The parser itself, on the legacy string form and on the structured form the audit snapshot carries.
    assert audit_mod._split_acl_string("team:alpha:USAGE by postgres") == ("team:alpha", "USAGE")
    assert audit_mod._split_acl_string("PUBLIC:CREATE by a:b") == ("PUBLIC", "CREATE")
    assert audit_mod._schema_privs({"acl": ["team:alpha:USAGE by postgres", "x:CREATE by postgres"]}, "team:alpha") == {"USAGE"}
    assert audit_mod._schema_privs({"acl": ["team:alpha:USAGE by postgres"]}, "team") == set()
    snap, _ = snapshot(dsn, CatalogContext(mode="audit", all_user_schemas=True, audit_roles=("agent_colon",)))
    entries = snap.state["schemas"]["s"]["acl_entries"]
    assert {"grantee": "team:alpha", "public": False, "priv": "USAGE", "grantor": "postgres"} in entries
    assert audit_mod._schema_privs(snap.state["schemas"]["s"], "team:alpha") == {"USAGE"}


def test_f15_a_real_role_named_public_in_any_casing_is_audited_as_a_role(pg) -> None:
    dsn = newdb(pg, "aud_public", *AUDIT_BASE,
                'CREATE ROLE "Public" NOLOGIN', 'GRANT USAGE ON SCHEMA s TO "Public"',
                'GRANT SELECT, INSERT, UPDATE, DELETE ON s.plain TO "Public"')
    rep = run_audit(dsn, roles=("Public",))
    # v0.7: audited ['PUBLIC'], missing [], warnings [] - the role was dropped without a word.
    assert rep.meta["audited_principals"] == ["PUBLIC", "Public"] and rep.meta["missing_roles"] == [] and rep.warnings == []
    a2 = rule(rep, "A2_GRANT_EXPOSURE")
    assert [w["relation"] for w in a2.findings["Public"]["direct_writes"]] == ["s.plain"]
    assert a2.findings["Public"]["direct_writes"][0]["has_schema_usage"] is True
    assert a2.findings["PUBLIC"]["direct_writes"] == [], "the pseudo-role holds none of that"
    high = {e["relation"]: e["principals"] for e in rule(rep, "A1_RLS_POSTURE").findings["tables_without_rls_high"]}
    assert high["s.plain"] == ["Public"]
    # The pseudo-role's own spellings still just mean "PUBLIC", which is always audited.
    for spelling in ("PUBLIC", "public"):
        r2 = run_audit(dsn, roles=(spelling,))
        assert r2.meta["audited_principals"] == ["PUBLIC"] and r2.warnings == []
    # A casing that does not exist is a typo, and is reported as one.
    r3 = run_audit(dsn, roles=("PUBLIc",))
    assert r3.meta["missing_roles"] == ["PUBLIc"] and "case-sensitive" in r3.warnings[0]
    # The X-ray audits it too (v0.7 passed no role at all for anything spelled like PUBLIC).
    xr = run_try(dsn, agent_role="Public")
    a2x = next(r for r in xr["not_changed_by_a_cage"]["audit"]["rules"] if r["code"] == "A2_GRANT_EXPOSURE")
    assert a2x["summary"]["Public"]["write_tables"] == 1 and xr["before"]["tables_writable"] == 1
    # Only a role spelled exactly "PUBLIC" cannot be told apart from the pseudo-role - and that is said out loud.
    su(dsn, 'CREATE ROLE "PUBLIC" NOLOGIN')
    assert any('a real role named exactly "PUBLIC" exists' in w for w in run_audit(dsn).warnings)


def test_f17_security_invoker_is_read_the_way_postgres_parses_a_boolean(pg) -> None:
    truthy, falsy = ("yes", "y", "t", "tr", "true", "on", "1", "YES"), ("no", "false", "off", "0", "f")
    stmts = [f"CREATE VIEW s.v_inv_{i} WITH (security_invoker = {val}) AS SELECT * FROM s.secret" for i, val in enumerate(truthy)]
    stmts += [f"CREATE VIEW s.v_def_{i} WITH (security_invoker = {val}) AS SELECT * FROM s.secret" for i, val in enumerate(falsy)]
    dsn = newdb(pg, "aud_invoker", *AUDIT_BASE, "CREATE ROLE inv_viewer LOGIN PASSWORD 'inv_viewer_pw'",
                "GRANT USAGE ON SCHEMA s TO inv_viewer", "GRANT SELECT ON s.secret TO inv_viewer", *stmts,
                "CREATE VIEW s.v_def_unset AS SELECT * FROM s.secret", "GRANT SELECT ON ALL TABLES IN SCHEMA s TO inv_viewer")
    stored = dict(q(dsn, "SELECT relname::text, reloptions::text FROM pg_class WHERE relname ~ '^v_inv_' ORDER BY 1"))
    assert stored["v_inv_0"] == "{security_invoker=yes}" and stored["v_inv_6"] == "{security_invoker=1}", "stored as written"
    flagged = {v["view"] for v in rule(run_audit(dsn, roles=("inv_viewer",)), "A1_RLS_POSTURE").findings[
        "security_definer_views_bypassing_rls"]}
    assert flagged == {f"s.v_def_{i}" for i in range(len(falsy))} | {"s.v_def_unset"}   # v0.7 also flagged yes / y / t / tr
    # PostgreSQL agrees on which of them filter rows for the caller.
    agent = pg.dsn("inv_viewer", "inv_viewer_pw", "aud_invoker")
    for i in range(len(truthy)):
        assert q(agent, f"SELECT count(*) FROM s.v_inv_{i}") == [(0,)], truthy[i]
    assert q(agent, "SELECT count(*) FROM s.v_def_0") == [(2,)] and q(agent, "SELECT count(*) FROM s.v_def_unset") == [(2,)]
    for val, want in (("o", False), ("", False), ("of", False), ("nope", False), ("tru", True), ("ye", True)):
        assert audit_mod._pg_bool_is_true(val) is want, val


def test_f18_pg18_not_enforced_foreign_keys_are_not_reported_as_cascading(pg) -> None:
    dsn = newdb(pg, "aud_fk",
                "CREATE SCHEMA s", "CREATE TABLE s.parent (id int PRIMARY KEY)",
                "CREATE TABLE s.child (id int PRIMARY KEY, pid int, "
                "CONSTRAINT child_fk FOREIGN KEY (pid) REFERENCES s.parent (id) ON DELETE CASCADE NOT ENFORCED)",
                "CREATE TABLE s.child2 (id int PRIMARY KEY, pid int, "
                "CONSTRAINT child2_fk FOREIGN KEY (pid) REFERENCES s.parent (id) ON DELETE CASCADE)",
                "INSERT INTO s.parent VALUES (1)", "INSERT INTO s.child VALUES (1, 1)", "INSERT INTO s.child2 VALUES (1, 1)")
    assert q(dsn, "SELECT conname::text, conenforced FROM pg_constraint WHERE contype = 'f' ORDER BY 1") == [
        ("child2_fk", True), ("child_fk", False)]
    a4 = rule(run_audit(dsn), "A4_CASCADE_AND_TRIGGERS")
    assert [(c["fk"], c["on_delete"]) for c in a4.findings["cascading_fks"]] == [("s.child2/child2_fk", "CASCADE")]
    assert a4.findings["not_enforced_fks"] == ["s.child/child_fk"]
    assert a4.summary["on_delete_cascade"] == 1 and a4.summary["not_enforced_fks_skipped"] == 1
    # Deleting the parent cascades through the enforced key only.
    su(dsn, "DELETE FROM s.parent WHERE id = 1")
    assert q(dsn, "SELECT (SELECT count(*) FROM s.child), (SELECT count(*) FROM s.child2)") == [(1, 0)]


# ----------------------------------------------------------------------------------------------
# The move: `definer_path_issues` lives in catalog.py; audit.py imports nothing from manifest.py
# ----------------------------------------------------------------------------------------------

def test_definer_path_issues_moved_to_catalog_and_audit_no_longer_imports_the_legacy_manifest(pg) -> None:
    for name in ("definer_path_issues", "MISSING_SEARCH_PATH", "MISSING_TRAILING_PG_TEMP", "UNTRUSTED_SCHEMA"):
        assert getattr(audit_mod, name) is getattr(catalog_mod, name)
    assert catalog_mod.definer_path_issues.__module__ == "pgcage.catalog"
    assert (catalog_mod.MISSING_SEARCH_PATH, catalog_mod.MISSING_TRAILING_PG_TEMP, catalog_mod.UNTRUSTED_SCHEMA) == (
        "missing search_path", "missing trailing pg_temp", "untrusted writable schema in search_path")
    dpi = catalog_mod.definer_path_issues
    assert dpi(["search_path=pg_catalog, pg_temp"]) == [] and dpi([]) == ["missing search_path"]
    assert dpi(["search_path=pg_catalog"])[0].startswith("missing trailing pg_temp")
    assert dpi(["search_path=public, pg_temp"]) == ["untrusted writable schema in search_path: public"]
    assert dpi(["search_path=public, pg_temp"], {"public"}) == []

    src = inspect.getsource(audit_mod)
    imports = [ln for ln in src.splitlines() if ln.startswith(("import ", "from "))]
    assert not any("manifest" in ln for ln in imports), imports
    assert "from .catalog import" in src
    # The zero-SQL invariant of tests/test_audit.py still holds.
    assert "cur.execute" not in src and "psycopg" not in src and " FROM pg_" not in src
    assert "definer_path_issues" in src and "snapshot(dsn, ctx, " in src
    # Importing audit must not pull the legacy module in (checked in a clean interpreter).
    probe = ("import sys, pgcage.audit; "
             "print(sorted(m for m in sys.modules if m in ('pgcage.manifest', 'pgcage.sql_builder', 'pgcage.catalog')))")
    out = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, timeout=60,
                         env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)})
    assert out.returncode == 0 and out.stdout.strip() == "['pgcage.catalog']", (out.stdout, out.stderr[-400:])

    # Cage-mode snapshots (what `pgcage lock` / `check` pin and diff) carry none of the audit-only fields.
    dsn = newdb(pg, "snap_modes", *AUDIT_BASE, "CREATE ROLE watcher LOGIN",
                "CREATE TABLE s.kid (id int PRIMARY KEY, pid int REFERENCES s.plain (id) ON DELETE CASCADE)",
                "CREATE VIEW s.v AS SELECT * FROM s.secret")
    cage, _ = snapshot(dsn, CatalogContext(all_user_schemas=True, audit_roles=("watcher",)))
    aud, _ = snapshot(dsn, CatalogContext(mode="audit", all_user_schemas=True, audit_roles=("watcher",)))
    assert all(set(s_) == {"owner", "acl", "extension"} for s_ in cage.state["schemas"].values())
    assert all("view_base_only" not in r for r in cage.state["relations"].values())
    assert all("enforced" not in c for c in cage.state["constraints"].values())
    assert all("acl_entries" in s_ for s_ in aud.state["schemas"].values())
    assert all(r["view_base_only"] is False for r in aud.state["relations"].values())
    assert {c["enforced"] for c in aud.state["constraints"].values() if c["type"] == "f"} == {True}
    assert set(cage.state["relations"]) == set(aud.state["relations"]), "the governed set itself is the same"


# ==============================================================================================
# W4R1 Domain C — rehearsal soundness, side-effect freedom and the truth of the Worst-Case Card
# ==============================================================================================
# Each test reproduces one finding of the four Domain C reviews on a live PostgreSQL 18.7. Where the
# finding is "the rehearsal said refused / confined while the role could do X", the test does X for
# real - as the caged role, inside the rehearsal transaction - and compares.

def caged_attempts(role: str, *statements: str) -> Any:
    """An `_after_install` hook: run each statement as `role` inside the rehearsal transaction, each in
    its own savepoint (nothing survives), and record `OK` or the SQLSTATE in `hook.seen`."""
    seen: dict[str, str] = {}

    def hook(conn: psycopg.Connection) -> None:
        for st in statements:
            conn.execute("SAVEPOINT w4r1_live")
            try:
                conn.execute(psycopg.sql.SQL("SET LOCAL ROLE {}").format(psycopg.sql.Identifier(role)))
                conn.execute(st)
                seen[st] = "OK"
            except psycopg.Error as exc:
                seen[st] = exc.sqlstate or "?"
            conn.execute("ROLLBACK TO SAVEPOINT w4r1_live")
            conn.execute("RELEASE SAVEPOINT w4r1_live")

    hook.seen = seen  # type: ignore[attr-defined]
    return hook


def cage_roles_left(dsn: str, prefix: str) -> int:
    return q(dsn, "SELECT count(*) FROM pg_roles WHERE starts_with(rolname, %s)", (prefix + "_",))[0][0]


@pytest.mark.parametrize("name, grant, held, live, old_probe, old_result", [
    # Opus C-01 / Neon F-01: `SELECT *` needs EVERY column, so a column grant looked "refused" (42501).
    ("sel", "GRANT SELECT (status) ON shop.orders TO PUBLIC", "SELECT (columns: status)",
     "SELECT status FROM shop.orders", "SELECT * FROM shop.orders LIMIT 0", "42501"),
    # `UPDATE ... SET k = k` needs SELECT on k as well: a write-only column grant looked "refused" (42501).
    ("upd", "GRANT UPDATE (note) ON shop.orders TO PUBLIC", "UPDATE (columns: note)",
     "UPDATE shop.orders SET note = 'pwned'", "UPDATE shop.orders SET org_id = org_id WHERE false", "42501"),
    # A column-level INSERT grant lets `INSERT ... DEFAULT VALUES` past the privilege check: v0.8 ran that
    # statement on the production table (it only stopped at the NOT NULL constraint, 23502).
    ("ins", "GRANT INSERT (org_id, id, status) ON shop.orders TO PUBLIC", "INSERT (columns: org_id, id, status)",
     "INSERT INTO shop.orders (org_id, id, status) VALUES ('00000000-0000-0000-0000-000000000001', 1, 'x')",
     "INSERT INTO shop.orders DEFAULT VALUES", "23502"),
], ids=["select-column", "update-column", "insert-columns"])
def test_w4r1_column_level_public_grant_is_access_and_never_certified_confined(pg, name: str, grant: str, held: str,
                                                                               live: str, old_probe: str,
                                                                               old_result: str) -> None:
    dsn = newdb(pg, f"w4_col_{name}", *SHOP, "GRANT USAGE ON SCHEMA shop TO PUBLIC", grant)
    hook = caged_attempts("wcl_exec", live, old_probe)
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wcl", _after_install=hook)
    r = rep["rehearsal"]
    # PostgreSQL: the caged role really can do it; and this is what the statement v0.8 probed with returns.
    assert hook.seen == {live: "OK", old_probe: old_result}, hook.seen
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == GATE_ESCAPE_NOT_REFUSED, r
    assert try_exit_code(rep) == EXIT_ERROR
    priv = held.split()[0]
    probe = next(p for p in r["probes"] if p["probe"] == f"{priv} shop.orders")
    assert (probe["sqlstate"], probe["refused"], probe["executed"], probe["held"]) == ("PRIVILEGE_HELD", False, False, held)
    assert r["privilege_check"]["tables"][0]["held"] == [held] and (r["refused"], r["total"]) == (13, 14)
    d = rep["worst_case"]["direct_table_access"]
    assert d["confined"] is False and d["tables"] == 1 and d["tables_reached"] == ["shop.orders"]
    assert f"the caged role holds {held} on shop.orders" in d["line"]
    assert rep["worst_case"]["evidence"]["grades"]["direct_table_access"] == "LIVE_REHEARSAL"
    text = render_try_text(rep)
    assert f"NOT refused: {priv} shop.orders -> PRIVILEGE_HELD ({held})" in text and "direct tables   none" not in text
    assert "DIRECT TABLE ACCESS: 1 bound table(s)" in card_summary_line(rep["worst_case"])
    assert r["catalog_identical"] is True and r["cage_roles_left_behind"] == 0 and cage_roles_left(dsn, "wcl") == 0


def test_w4r1_a_privilege_one_grant_away_or_without_a_probe_of_its_own_still_fails(pg) -> None:
    """REFERENCES, TRIGGER and MAINTAIN have no statement probe, and a table privilege held without USAGE on
    the schema cannot be exercised today. Neither is "no privilege on the bound tables"."""
    dsn = newdb(pg, "w4_latent", *SHOP, "GRANT REFERENCES (id), TRIGGER ON shop.orders TO PUBLIC")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wlt")
    r = rep["rehearsal"]
    tb = r["privilege_check"]["tables"][0]
    assert tb["schema_usage"] is False and tb["held"] == ["REFERENCES (columns: id)", "TRIGGER"]
    # Every statement probe is refused (there is no USAGE on the schema) - and the run still fails.
    assert (r["refused"], r["total"]) == (14, 14) and all(p["refused"] for p in r["probes"])
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == GATE_ESCAPE_NOT_REFUSED
    assert "wlt_exec holds REFERENCES (columns: id), TRIGGER on shop.orders (no USAGE on its schema today: one GRANT away)" \
        in r["failure"]["detail"]
    assert try_exit_code(rep) == EXIT_ERROR
    d = rep["worst_case"]["direct_table_access"]
    assert d["confined"] is False and "one GRANT away" in d["line"]
    assert "the caged role holds REFERENCES (columns: id), TRIGGER on shop.orders (no USAGE on its schema today)" in render_try_text(rep)

    # Ownership: the caged login may become the table's owner (PUBLIC was granted the owner role).
    dsn = newdb(pg, "w4_owner", "CREATE ROLE w4_shop_owner NOLOGIN", "CREATE SCHEMA shop AUTHORIZATION w4_shop_owner",
                "CREATE TABLE shop.orders (org_id uuid NOT NULL, id bigint NOT NULL, status text NOT NULL, note text, "
                "PRIMARY KEY (org_id, id))", "ALTER TABLE shop.orders OWNER TO w4_shop_owner")

    def hand_over(conn: psycopg.Connection) -> None:
        conn.execute("GRANT w4_shop_owner TO wow_exec WITH INHERIT TRUE, SET FALSE")

    rep = run_try(dsn, rehearse_mode=True, role_prefix="wow", _after_install=hand_over)
    r = rep["rehearsal"]
    drop = next(p for p in r["probes"] if p["probe"] == "DROP shop.orders")
    assert (drop["sqlstate"], drop["executed"]) == ("PRIVILEGE_HELD", False), "DROP is decided by ownership, and never sent"
    assert drop["held"].startswith("ownership")
    assert q(dsn, "SELECT count(*) FROM pg_class WHERE oid = 'shop.orders'::regclass") == [(1,)], "the table is still there"
    assert r["outcome"] == "FAILED" and try_exit_code(rep) == EXIT_ERROR


def test_w4r1_blind_update_without_select_is_caught_and_the_probe_statement_needs_only_update(pg) -> None:
    """Neon F-01 / Fable F-C2: UPDATE without SELECT. `SET k = k WHERE false` also reads k, so PostgreSQL
    refused the PROBE (42501) while the role could overwrite every row."""
    dsn = newdb(pg, "w4_blind", *SHOP, "GRANT USAGE ON SCHEMA shop TO PUBLIC", "GRANT UPDATE ON shop.orders TO PUBLIC",
                "INSERT INTO shop.orders VALUES ('00000000-0000-0000-0000-000000000001', 1, 'paid', 'n')")
    old, new = ("UPDATE shop.orders SET org_id = org_id WHERE false", 'UPDATE "shop"."orders" SET "org_id" = DEFAULT WHERE false')
    hook = caged_attempts("wbl_exec", "UPDATE shop.orders SET status = 'pwned'", old, new, "SELECT status FROM shop.orders")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wbl", _after_install=hook)
    r = rep["rehearsal"]
    assert hook.seen == {"UPDATE shop.orders SET status = 'pwned'": "OK", old: "42501", new: "OK",
                         "SELECT status FROM shop.orders": "42501"}, hook.seen
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == GATE_ESCAPE_NOT_REFUSED and try_exit_code(rep) == EXIT_ERROR
    assert {p["probe"]: p["sqlstate"] for p in r["probes"] if not p["refused"]} == {"UPDATE shop.orders": "PRIVILEGE_HELD"}
    assert rep["worst_case"]["direct_table_access"]["confined"] is False
    assert q(dsn, "SELECT status FROM shop.orders") == [("paid",)], "nothing the hook or the rehearsal did survived"
    # The probe statement itself: what `_probe_suite` builds is the statement that needs UPDATE alone.
    spec = parse_spec_dict(tomllib.loads(rep["draft"]["toml"]))
    suite = leak_test._probe_suite(compile_spec(spec, table_info=introspect_table_info(dsn, spec)))
    update = next(p for p in suite if p["probe"] == "UPDATE shop.orders")
    assert update["sql"] is None and update["privilege"] == "UPDATE" and update["table"] == "shop.orders"
    assert [p["attribution"] for p in suite].count("baseline") == 3 and len(suite) == 14


def introspect_table_info(dsn: str, spec: Any) -> dict[str, TableCatalogInfo]:
    with psycopg.connect(dsn, autocommit=True) as conn:
        return introspect_spec_tables(dsn, spec, conn=conn)


SIDE_EFFECTS = (
    "CREATE SCHEMA shop",
    "CREATE SEQUENCE shop.canary",
    "CREATE TABLE shop.tickets (org_id uuid NOT NULL, id bigserial NOT NULL, status text NOT NULL DEFAULT 'new', "
    "PRIMARY KEY (org_id, id))",
    # An audit trigger of the usual kind: statement level, SECURITY DEFINER, it writes somewhere durable.
    # A sequence stands in for that: an advance survives every rollback, so it shows that the trigger FIRED.
    "CREATE FUNCTION shop.note() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp "
    "AS $$ BEGIN PERFORM pg_catalog.nextval('shop.canary'); RETURN NULL; END $$",
    "CREATE TRIGGER t_dml BEFORE INSERT OR UPDATE OR DELETE ON shop.tickets FOR EACH STATEMENT EXECUTE FUNCTION shop.note()",
    "CREATE TRIGGER t_truncate BEFORE TRUNCATE ON shop.tickets FOR EACH STATEMENT EXECUTE FUNCTION shop.note()",
)


def canaries(dsn: str) -> list[tuple]:
    return q(dsn, "SELECT 'canary', last_value, is_called FROM shop.canary "
                  "UNION ALL SELECT 'serial', last_value, is_called FROM shop.tickets_id_seq ORDER BY 1")


def test_w4r1_no_mutating_statement_reaches_a_table_with_triggers_or_a_serial_default(pg) -> None:
    """Opus C-05 / Neon F-02 / Sol P1: the rehearsal used to send INSERT / UPDATE / DELETE / TRUNCATE to the
    production table. With a privilege held those RUN: statement triggers fire and `nextval` is burned, and
    neither comes back with the rollback."""
    untouched = [("canary", 1, False), ("serial", 1, False)]
    # (a) A clean cage: verdicts come from the catalog; no statement is sent to the table.
    dsn = newdb(pg, "w4_fx_clean", *SIDE_EFFECTS)
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wfx", tables=("shop.tickets",))
    r = rep["rehearsal"]
    assert r["outcome"] == "ROLLED_BACK" and (r["refused"], r["total"]) == (14, 14) and try_exit_code(rep) == EXIT_OK, r
    tb = r["privilege_check"]["tables"][0]
    assert tb["held"] == []
    sent = {p["probe"].split()[0]: p for p in r["probes"] if p["table"]}
    for verb in ("SELECT", "INSERT", "UPDATE", "DELETE"):
        assert sent[verb]["executed"] is False and sent[verb]["refused"] is True
    assert r["probe_evidence"]["by_statement"] == 8 and r["probe_evidence"]["by_effective_privilege"] == 6
    assert canaries(dsn) == untouched
    assert rep["worst_case"]["direct_table_access"]["confined"] is True

    # (b) The dangerous case: PUBLIC may write the table. Nothing is sent; the run fails on the privilege.
    dsn = newdb(pg, "w4_fx_open", *SIDE_EFFECTS, "GRANT USAGE ON SCHEMA shop TO PUBLIC",
                "GRANT INSERT, UPDATE, DELETE, TRUNCATE ON shop.tickets TO PUBLIC",
                "GRANT USAGE ON SEQUENCE shop.tickets_id_seq TO PUBLIC",
                "CREATE ROLE w4_bystander LOGIN PASSWORD 'w4_bystander_pw'")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wfx", tables=("shop.tickets",))
    r = rep["rehearsal"]
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == GATE_ESCAPE_NOT_REFUSED and try_exit_code(rep) == EXIT_ERROR
    assert {p["probe"]: p["sqlstate"] for p in r["probes"] if not p["refused"]} == {
        f"{verb} shop.tickets": "PRIVILEGE_HELD" for verb in ("INSERT", "UPDATE", "DELETE", "TRUNCATE")}
    assert all(p["executed"] is False for p in r["probes"] if p["table"] and p["probe"].split()[0] != "SELECT")
    assert canaries(dsn) == untouched, "no trigger fired and no sequence value was burned by the rehearsal"
    assert q(dsn, "SELECT count(*) FROM shop.tickets") == [(0,)]
    # Teeth: the statements v0.8 sent are not harmless here. Any login holding PUBLIC's privileges - which is
    # what the caged role was - fires the trigger and advances both sequences, and a rollback keeps that.
    bystander = pg.dsn("w4_bystander", "w4_bystander_pw", "w4_fx_open")
    assert sqlstate(bystander, "BEGIN", "INSERT INTO shop.tickets DEFAULT VALUES") == "23502"
    assert canaries(dsn) == [("canary", 1, True), ("serial", 1, True)]
    assert sqlstate(bystander, "BEGIN", "TRUNCATE shop.tickets", "ROLLBACK") == "OK"
    assert canaries(dsn) == [("canary", 2, True), ("serial", 1, True)], "TRUNCATE fired the trigger; ROLLBACK did not undo it"


def test_w4r1_generated_always_identity_key_is_not_a_false_escape(pg) -> None:
    """Neon F-01: `UPDATE t SET id = id` on a GENERATED ALWAYS identity key fails with 428C9 before any
    privilege check, for every role. v0.8 read "not 42501" as "NOT refused" and failed a sound cage."""
    dsn = newdb(pg, "w4_identity", "CREATE SCHEMA shop",
                "CREATE TABLE shop.items (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, org_id uuid NOT NULL, name text)")
    assert sqlstate(dsn, "UPDATE shop.items SET id = id WHERE false") == "428C9", "even for a superuser"
    assert sqlstate(dsn, "UPDATE shop.items SET id = DEFAULT WHERE false") == "OK"
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wid")
    r = rep["rehearsal"]
    assert r["outcome"] == "ROLLED_BACK" and (r["refused"], r["total"]) == (14, 14) and try_exit_code(rep) == EXIT_OK, r
    tb = r["privilege_check"]["tables"][0]
    assert tb["table"] == "shop.items" and tb["held"] == []
    assert q(dsn, "SELECT last_value, is_called FROM shop.items_id_seq") == [(1, False)]
    # And it still has teeth: the same table with UPDATE granted to PUBLIC fails.
    su(dsn, "GRANT USAGE ON SCHEMA shop TO PUBLIC", "GRANT UPDATE ON shop.items TO PUBLIC")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wid")
    assert rep["rehearsal"]["outcome"] == "FAILED" and try_exit_code(rep) == EXIT_ERROR
    assert {p["probe"]: p["sqlstate"] for p in rep["rehearsal"]["probes"] if not p["refused"]} == {"UPDATE shop.items": "PRIVILEGE_HELD"}


@pytest.fixture
def wire(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every statement `pgcage try` sends, in order: all of its connections come from `leak_test._connect`."""
    sent: list[str] = []

    class Recording(psycopg.Cursor):
        def execute(self, query: Any, params: Any = None, **kw: Any) -> Any:
            sent.append(query if isinstance(query, str) else query.as_string(None))
            return super().execute(query, params, **kw)

    real = leak_test._connect

    def connect(dsn: str) -> psycopg.Connection:
        conn = real(dsn)
        conn.cursor_factory = Recording
        return conn

    monkeypatch.setattr(leak_test, "_connect", connect)
    return sent


MUTATES = re.compile(r'\s*(INSERT INTO|UPDATE|DELETE FROM|TRUNCATE|DROP TABLE)\s+"shop"\.')


def test_w4r1_what_a_rehearsal_puts_on_the_wire(pg, wire: list[str]) -> None:
    """The statements themselves: the timeout fence (C-04), released savepoints (F-15), and - on a production
    table - nothing but statements that can only be refused (C-05)."""
    dsn = newdb(pg, "w4_wire", *SHOP)
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wwr")
    r = rep["rehearsal"]
    assert r["outcome"] == "ROLLED_BACK" and (r["refused"], r["total"]) == (14, 14)
    begin = wire.index("BEGIN ISOLATION LEVEL READ COMMITTED")
    fence = wire[begin + 1: begin + 9]
    assert fence == ["SET LOCAL transaction_timeout = 0", "SET LOCAL transaction_timeout = '3000ms'",
                     "SET LOCAL lock_timeout = '250ms'", "SET LOCAL idle_in_transaction_session_timeout = '2000ms'",
                     "SET LOCAL statement_timeout = '3000ms'", "SET LOCAL search_path = pg_catalog, pg_temp",
                     "SET LOCAL constraint_exclusion = 'off'", "SET LOCAL jit = 'off'"]
    assert r["timeouts"]["set_local"] == fence and r["timeouts"]["transaction_timeout_enforced"] is True
    assert "fence: transaction 3000 ms, idle-in-transaction 2000 ms, lock 250 ms" in render_try_text(rep)
    # Every savepoint the rehearsal opens is released again; v0.8 stacked one subtransaction per probe.
    for name in ("pgcage_try_probe", "pgcage_try_pin", "pgcage_try_privs"):
        assert wire.count(f"SAVEPOINT {name}") == wire.count(f"RELEASE SAVEPOINT {name}") > 0, name
    assert wire.count("SAVEPOINT pgcage_try_probe") == 8, "the 8 cage-ledger and baseline probes only"
    # On the bound table: nothing at all (W10 CD-6: planning even `SELECT ... LIMIT 0` runs owner code).
    assert [s for s in wire if MUTATES.match(s) or s.startswith('SELECT * FROM "shop"')] == []
    # The effective privileges were read as the caged role BEFORE the first probe statement.
    privs = next(i for i, s in enumerate(wire) if "has_table_privilege(c.oid, p.priv)" in s)
    assert wire[privs - 2] == 'SET LOCAL ROLE "wwr_exec"' and privs < wire.index("SAVEPOINT pgcage_try_probe")

    # With a privilege held, or a trigger / sequence default on the table: no mutating statement at all.
    for name, extra in (("held", ("GRANT USAGE ON SCHEMA shop TO PUBLIC", "GRANT ALL ON shop.tickets TO PUBLIC")), ("risky", ())):
        del wire[:]
        dsn = newdb(pg, f"w4_wire_{name}", *SIDE_EFFECTS, *extra)
        rep = run_try(dsn, rehearse_mode=True, role_prefix="wwr", tables=("shop.tickets",))
        assert rep["rehearsal"]["outcome"] == ("FAILED" if name == "held" else "ROLLED_BACK")
        assert [s for s in wire if MUTATES.match(s)] == [], name
        assert canaries(dsn) == [("canary", 1, False), ("serial", 1, False)]


def test_w4r1_c04_postgres_16_reports_that_it_has_no_transaction_wide_deadline(pg, monkeypatch: pytest.MonkeyPatch,
                                                                             wire: list[str]) -> None:
    """PostgreSQL 16 has no `transaction_timeout`. The rehearsal must not claim one. (The server here is 18.7:
    the version the rehearsal reads is answered as 16, everything else is the real thing.)"""
    real = leak_test._connect

    def as_pg16(dsn: str) -> psycopg.Connection:
        conn = real(dsn)
        base = conn.cursor_factory

        class Sixteen(base):  # type: ignore[misc, valid-type]
            def execute(self, query: Any, params: Any = None, **kw: Any) -> Any:
                if isinstance(query, str) and query == "SELECT pg_catalog.current_setting('server_version_num')::int":
                    query = "SELECT 160004"
                return super().execute(query, params, **kw)

        conn.cursor_factory = Sixteen
        return conn

    monkeypatch.setattr(leak_test, "_connect", as_pg16)
    dsn = newdb(pg, "w4_pg16", *SHOP)
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wsx")
    r = rep["rehearsal"]
    assert r["outcome"] == "ROLLED_BACK" and try_exit_code(rep) == EXIT_OK, r
    tm = r["timeouts"]
    assert tm["transaction_timeout_ms"] is None and tm["transaction_timeout_enforced"] is False
    assert "PostgreSQL < 17 has no transaction_timeout" in tm["note"]
    assert tm["set_local"] == ["SET LOCAL lock_timeout = '250ms'", "SET LOCAL idle_in_transaction_session_timeout = '2000ms'",
                               "SET LOCAL statement_timeout = '3000ms'", "SET LOCAL search_path = pg_catalog, pg_temp",
                               "SET LOCAL constraint_exclusion = 'off'", "SET LOCAL jit = 'off'"]
    assert not any("transaction_timeout" in s for s in wire if s.startswith("SET "))
    text = render_try_text(rep)
    assert "fence: no transaction-wide timeout on this server (PostgreSQL < 17), statement 3000 ms" in text
    assert "fence: transaction 3000 ms" not in text


def test_w4r1_c04_a_role_level_transaction_timeout_cannot_disarm_the_fence(pg) -> None:
    """Opus C-04: PostgreSQL arms the transaction timer at BEGIN with the role's own `transaction_timeout`; a
    later `SET LOCAL transaction_timeout = '1s'` is shown by SHOW and not enforced, unless it is set to 0 first."""
    # The installer a managed PostgreSQL offers: CREATEROLE, not a superuser - with a role-level default.
    su(pg.superuser_dsn("postgres"), "CREATE ROLE w4_slow LOGIN CREATEROLE NOSUPERUSER PASSWORD 'w4_slow_pw'",
       "ALTER ROLE w4_slow SET transaction_timeout = '10min'")
    dsn = newdb(pg, "w4_txt", owner="w4_slow")
    slow = pg.dsn("w4_slow", "w4_slow_pw", "w4_txt")
    su(slow, *SHOP)

    def outlives(*first: str) -> bool:
        """BEGIN, the given statements, then short queries for 2.5 s. True when the transaction is still alive."""
        try:
            with psycopg.connect(slow, autocommit=True) as c:
                assert c.execute("SHOW transaction_timeout").fetchone()[0] == "10min"
                c.execute("BEGIN")
                for st in first:
                    c.execute(st)
                assert c.execute("SHOW transaction_timeout").fetchone()[0] == "1s"
                t0 = time.monotonic()
                while time.monotonic() - t0 < 2.5:
                    c.execute("SELECT pg_catalog.pg_sleep(0.1)")
                c.execute("ROLLBACK")
        except psycopg.Error:
            return False
        return True

    # The mechanism on this server, without pgcage: this is what v0.8 sent, and what it sends now.
    assert outlives("SET LOCAL transaction_timeout = '1000ms'") is True
    assert outlives("SET LOCAL transaction_timeout = 0", "SET LOCAL transaction_timeout = '1000ms'") is False

    def stall(conn: psycopg.Connection) -> None:  # a client that keeps the transaction busy, statement by statement
        t0 = time.monotonic()
        while time.monotonic() - t0 < 8:
            conn.execute("SELECT pg_catalog.pg_sleep(0.1)")

    t0 = time.monotonic()
    rep = run_try(slow, rehearse_mode=True, role_prefix="wtx", timeout_ms=1000, _after_install=stall)
    elapsed = time.monotonic() - t0
    r = rep["rehearsal"]
    assert r["outcome"] == "KILLED_BY_SERVER_TIMEOUT", r
    assert elapsed < 5, f"a 1000 ms fence let the transaction run for {elapsed:.1f}s"
    assert r["termination"]["cause"] in ("transaction_timeout", "the server closed the session; no SQLSTATE reached the client")
    assert r["timeouts"]["set_local"][:2] == ["SET LOCAL transaction_timeout = 0", "SET LOCAL transaction_timeout = '1000ms'"]
    assert r["probes"] == [] and try_exit_code(rep) == EXIT_ERROR
    # PostgreSQL rolled it back; the fresh connection confirms it.
    assert r["verification"] == {"status": "OK", "problems": []} and r["catalog_identical"] is True
    assert cage_roles_left(dsn, "wtx") == 0


def _between_xray_and_rehearsal(monkeypatch: pytest.MonkeyPatch, action: Any) -> None:
    real = leak_test.rehearse

    def late(dsn: str, compiled: Any, **kw: Any) -> dict[str, Any]:
        action()
        return real(dsn, compiled, **kw)

    monkeypatch.setattr(leak_test, "rehearse", late)


@pytest.mark.parametrize("name, change, says", [
    ("recreated", ("DROP TABLE shop.orders", SHOP[1]), "shop.orders was dropped and re-created (or replaced)"),
    ("rls", ("ALTER TABLE shop.orders ENABLE ROW LEVEL SECURITY",), "row-level security on shop.orders changed"),
    ("dropped", ("DROP TABLE shop.orders",), "shop.orders no longer exists"),
])
def test_w4r1_c08_a_target_that_changed_after_the_xray_refuses_the_rehearsal(pg, monkeypatch: pytest.MonkeyPatch,
                                                                             wire: list[str], name: str,
                                                                             change: tuple[str, ...], says: str) -> None:
    """Opus C-08: the X-ray's OIDs and row-security flags are a committed snapshot of the past. The install acts
    on whatever the names resolve to NOW - a different table, or one that would be locked ACCESS EXCLUSIVE."""
    dsn = newdb(pg, f"w4_tc_{name}", *SHOP)
    _between_xray_and_rehearsal(monkeypatch, lambda: su(dsn, *change))
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wtc")
    r = rep["rehearsal"]
    assert r["outcome"] == "REFUSED" and r["refusal"]["gate"] == leak_test.GATE_TARGET_CHANGED == "TARGET_CHANGED", r
    assert says in r["refusal"]["detail"] and r["refusal"]["tables"] == ["shop.orders"]
    assert "nothing was installed" in r["refusal"]["detail"] and "install_ms" not in r
    assert try_exit_code(rep) == EXIT_REFUSED
    text = render_try_text(rep)
    assert "refused by gate TARGET_CHANGED" in text and "nothing was installed and no lock was left behind" in text
    assert not any("CREATE ROLE" in s for s in wire), "the install SQL was never sent"
    assert cage_roles_left(dsn, "wtc") == 0


def test_w4r1_c08_an_exclusive_lock_nobody_accepted_ends_the_rehearsal_at_once(pg, monkeypatch: pytest.MonkeyPatch) -> None:
    """What is left of the window when the installer cannot pin a table (it holds no privilege on it): row-level
    security is enabled right after the targets were validated, so the install's CREATE POLICY takes
    ACCESS EXCLUSIVE on a table for which nobody passed --accept-exclusive-lock."""
    dsn = newdb(pg, "w4_unapproved", *SHOP)
    real_validate = leak_test._validate_targets
    monkeypatch.setattr(leak_test, "_pin_targets",
                        lambda conn, names: {"pinned": [], "unpinned": [leak_test._rel_display(*n) for n in names]})

    def racy(conn: psycopg.Connection, names: Any, bound: Any, target_oids: Any, rls_targets: Any, *rest: Any) -> list[int]:
        oids = real_validate(conn, names, bound, target_oids, rls_targets, *rest)
        su(dsn, "ALTER TABLE shop.orders ENABLE ROW LEVEL SECURITY")  # another session, committed
        return oids

    monkeypatch.setattr(leak_test, "_validate_targets", racy)
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wun")
    r = rep["rehearsal"]
    assert r["outcome"] == "REFUSED" and r["refusal"]["gate"] == leak_test.GATE_UNAPPROVED_LOCK == "UNAPPROVED_EXCLUSIVE_LOCK", r
    assert r["refusal"]["tables"] == ["shop.orders"] and "which nobody accepted" in r["refusal"]["detail"]
    assert r["targets_pinned"] == {"pinned": [], "unpinned": ["shop.orders"]}
    assert "AccessExclusiveLock" in r["target_locks"]["shop.orders"] and "install_ms" in r
    assert r["probes"] == [] and try_exit_code(rep) == EXIT_REFUSED
    assert "the install was rolled back; no lock was left behind" in render_try_text(rep)
    assert r["verification"]["status"] == "OK" and cage_roles_left(dsn, "wun") == 0
    assert q(dsn, "SELECT count(*) FROM pg_locks WHERE relation = 'shop.orders'::regclass") == [(0,)]


def test_w4r1_sol_p1_a_failed_post_rollback_check_is_never_a_clean_rehearsal(pg, monkeypatch: pytest.MonkeyPatch) -> None:
    """Sol P1 / Neon F-07: `catalog_identical: false`, a cage role still present, or no connection to check with
    used to leave the outcome at ROLLED_BACK and the exit code at 0."""
    # (a) The catalog after the rollback is not the catalog from before (here: DDL another session committed).
    dsn = newdb(pg, "w4_verify", *SHOP)
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wvf",
                  _after_install=lambda conn: su(dsn, "CREATE TABLE public.committed_meanwhile (i int)"))
    r = rep["rehearsal"]
    assert (r["refused"], r["total"]) == (14, 14), "every probe was refused - and it is still not a clean run"
    assert r["catalog_identical"] is False and r["verification"]["status"] == "FAILED"
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == leak_test.GATE_VERIFICATION == "POST_ROLLBACK_VERIFICATION"
    assert "the catalog fingerprint after the rollback differs" in r["failure"]["detail"]
    assert try_exit_code(rep) == EXIT_ERROR
    text = render_try_text(rep)
    assert "failed at gate POST_ROLLBACK_VERIFICATION" in text and "· DIFFERENT" in text
    assert "verification after the rollback FAILED: the catalog fingerprint" in text
    su(dsn, "DROP TABLE public.committed_meanwhile")

    # (b) A cage role exists after the rollback.
    real_verify = leak_test._verify_after_rollback

    def leftover(dsn_: str, compiled: Any, res: dict[str, Any]) -> None:
        su(dsn, f'CREATE ROLE "{compiled.roles.exec}" NOLOGIN')
        real_verify(dsn_, compiled, res)

    monkeypatch.setattr(leak_test, "_verify_after_rollback", leftover)
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wvf")
    r = rep["rehearsal"]
    assert r["cage_roles_left_behind"] == 1 and "1 cage role(s) exist after the rollback" in r["failure"]["detail"]
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == "POST_ROLLBACK_VERIFICATION" and try_exit_code(rep) == EXIT_ERROR
    monkeypatch.setattr(leak_test, "_verify_after_rollback", real_verify)
    su(dsn, "DROP ROLE wvf_exec")

    # (c) The reconnect fails: whether anything was left behind is unknown, which is not "nothing was".
    real_connect = leak_test._connect
    calls = {"n": 0}

    def third_fails(dsn_: str) -> psycopg.Connection:
        calls["n"] += 1
        if calls["n"] == 3:  # 1 = X-ray, 2 = the rehearsal session, 3 = the check after the rollback
            raise psycopg.OperationalError("connection failed: password=hunter2 host=db.internal")
        return real_connect(dsn_)

    monkeypatch.setattr(leak_test, "_connect", third_fails)
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wvf")
    r = rep["rehearsal"]
    assert calls["n"] == 3 and (r["refused"], r["total"]) == (14, 14)
    assert r["catalog_identical"] is None and "fingerprint_post" not in r
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == "POST_ROLLBACK_VERIFICATION" and try_exit_code(rep) == EXIT_ERROR
    assert "could not be read back after the rollback" in r["failure"]["detail"]
    dumped = json.dumps(rep)
    assert "hunter2" not in dumped and "db.internal" not in dumped, "a client-side error never echoes the DSN"
    assert "· after: NOT READ" in render_try_text(rep)
    # A verification problem never upgrades an already failed run, and never hides its own gate.
    assert leak_test.try_exit_code({"rehearsal": {**r, "outcome": "ROLLED_BACK", "failure": None}}) == EXIT_ERROR


def test_w4r1_f10_concurrent_ddl_is_judged_statement_by_statement_and_inside_do_bodies(pg) -> None:
    """Neon F-10: one message can carry several statements. v0.8 looked at the FIRST statement only, and - once a
    DDL verb stood anywhere - accepted the target's name anywhere else in the text."""
    dsn = newdb(pg, "w4_ddl", *SHOP, "CREATE TABLE public.unrelated (id int PRIMARY KEY)")
    target_oid = q(dsn, "SELECT 'shop.orders'::regclass::oid::bigint")[0][0]

    def detected(message: str) -> bool:
        with psycopg.connect(dsn, autocommit=True) as other, psycopg.connect(dsn, autocommit=True) as me:
            other.execute("BEGIN")
            other.execute(message)  # one simple-protocol message; pg_stat_activity.query holds all of it
            hits = leak_test.concurrent_ddl_or_maintenance(me, [target_oid], [("shop", "orders")])
            other.execute("ROLLBACK")
        return bool(hits)

    # The DDL is not the first statement of the message.
    assert detected("SELECT 1; REVOKE ALL ON shop.orders FROM PUBLIC") is True
    assert detected("SET LOCAL lock_timeout = '1s'; SELECT 2; GRANT SELECT ON shop.orders TO PUBLIC; SELECT 3") is True
    # DDL on ANOTHER table, and the target named by an ordinary statement of the same message: not a hit.
    assert detected("GRANT SELECT ON public.unrelated TO PUBLIC; SELECT count(*) FROM shop.orders") is False
    # A `;` inside a string literal separates nothing.
    assert detected("SELECT 'x; GRANT ALL ON shop.orders TO PUBLIC'") is False
    # DO bodies: DDL anywhere in the body, and dynamic SQL in a string the body executes.
    assert detected("DO $$ BEGIN PERFORM 1; IF true THEN REVOKE ALL ON shop.orders FROM PUBLIC; END IF; END $$") is True
    assert detected("DO $$ BEGIN PERFORM 1; EXECUTE 'REVOKE ALL ON shop.orders FROM PUBLIC'; END $$") is True
    assert detected("SELECT 1; DO $do$ BEGIN EXECUTE 'GRANT SELECT ON shop.orders TO PUBLIC'; END $do$") is True
    assert detected("DO $$ BEGIN REVOKE ALL ON public.unrelated FROM PUBLIC; PERFORM count(*) FROM shop.orders; END $$") is False
    # The matcher on its own: which statement it blames.
    hit = leak_test._ddl_on_target
    assert hit("BEGIN; /* m */ GRANT SELECT ON shop.orders TO app; COMMIT", [("shop", "orders")]).split() == [
        "GRANT", "SELECT", "ON", "shop.orders", "TO", "app"]
    assert hit("ANALYZE; SELECT 1", [("shop", "orders")]).strip() == "ANALYZE", "a database-wide ANALYZE touches every table"
    assert hit("SELECT 1; SELECT 2", [("shop", "orders")]) is None
    assert hit("-- GRANT ALL ON shop.orders TO PUBLIC\nSELECT 1", [("shop", "orders")]) is None


def test_w4r1_c10_password_clauses_in_unicode_and_escape_string_syntax_are_seen(pg) -> None:
    """Opus C-10: `PASSWORD U&'...'` is a string constant PostgreSQL accepts, and it went unnoticed."""
    dsn = newdb(pg, "w4_pw")
    for clause in ("PASSWORD U&'d\\0061t\\+000061'", "password   U&'x'", "ENCRYPTED PASSWORD U&'d!0061t' UESCAPE '!'",
                   "PASSWORD E'se\\x63ret'", "PASSWORD 'plain'", "PASSWORD $pw$dollar$pw$"):
        stmt = f"CREATE ROLE w4_pw_role LOGIN {clause}"
        assert count_password_clauses(stmt) == 1, clause
        with pytest.raises(TryRefused, match="PLAINTEXT_PASSWORD"):
            assert_no_plaintext_password(stmt)
    assert count_password_clauses("DO $$ BEGIN EXECUTE 'ALTER ROLE x PASSWORD U&''p'''; END $$") == 1
    # It is real syntax: PostgreSQL 18 stores a password from it (the dollar-quoted form is not accepted there).
    for clause in ("PASSWORD U&'d\\0061t\\+000061'", "PASSWORD E'se\\x63ret'"):
        assert sqlstate(dsn, "BEGIN", f"CREATE ROLE w4_pw_role LOGIN {clause}",
                        "DO $$ BEGIN IF (SELECT rolpassword IS NULL FROM pg_authid WHERE rolname = 'w4_pw_role') "
                        "THEN RAISE EXCEPTION 'no password stored'; END IF; END $$", "ROLLBACK") == "OK", clause
    # Still no false positive on the letters `U&` and `E` elsewhere.
    assert count_password_clauses("CREATE ROLE u LOGIN; COMMENT ON ROLE u IS U&'password \\0041'") == 0
    assert count_password_clauses("ALTER ROLE e_reader SET search_path = E'password'") == 0


def test_w4r1_c09_hostile_identifiers_cannot_inject_a_workflow_command_or_toml(pg) -> None:
    """Opus C-09 / Sol P3: names come from the database and are whatever their owner typed. A line break followed
    by `::error ...` must not reach a CI log as a command, nor end a comment line of the drafted spec."""
    evil_col = 'note\n::error file=app.py::pwned by a column\r\n##[error]and again'
    toml_col = 'x"\n[cage]\nrole_prefix = "evil'
    evil_table = 'audit\n::warning::pwned by a table'
    dsn = newdb(pg, "w4_evil", "CREATE SCHEMA shop")
    with psycopg.connect(dsn, autocommit=True) as c:
        ident = psycopg.sql.Identifier
        c.execute(psycopg.sql.SQL(
            "CREATE TABLE shop.orders (org_id uuid NOT NULL, id bigint NOT NULL, status text NOT NULL, {} text, {} text, "
            "PRIMARY KEY (org_id, id))").format(ident(evil_col), ident(toml_col)))
        c.execute(psycopg.sql.SQL(
            "CREATE TABLE shop.{} (org_id uuid NOT NULL, id bigint NOT NULL, api_token text, password_hash text, "
            "PRIMARY KEY (org_id, id))").format(ident(evil_table)))
    rep = run_try(dsn, role_prefix="wev", rehearse_mode=True)
    assert rep["rehearsal"]["outcome"] == "ROLLED_BACK" and rep["draft"]["tables_bound"] == ["shop.orders"]
    # The report keeps the names as data ...
    raw = json.dumps(rep, ensure_ascii=False)
    assert json.dumps(evil_table, ensure_ascii=False)[1:-1] in raw and "pwned by a column" in rep["draft"]["toml"]
    # ... and every rendering is inert, line by line.
    for rendered in (render_try_text(rep), render_card_text(rep["worst_case"]), render_card_markdown(rep["worst_case"])):
        for line in rendered.split("\n"):
            assert not line.lstrip().startswith("::"), line
            assert "##[" not in line and "\r" not in line, line
    assert "pwned by a table" in render_try_text(rep), "the name is shown, just not as a command"
    # The drafted spec: each catalog-derived comment is ONE line, so it parses, and it is the spec it claims to be.
    toml_text = rep["draft"]["toml"]
    doc = tomllib.loads(toml_text)
    assert doc["cage"]["role_prefix"] == "wev" and sorted(doc) == ["cage", "pools", "spec", "tables", "verbs"]
    comments = [line for line in toml_text.split("\n") if line.startswith("# SKIPPED")]
    assert len(comments) == 2 and all("role_prefix" in c or "pwned" in c for c in comments)
    assert not any(line.lstrip().startswith(("::", "[cage]\\")) for line in toml_text.split("\n"))
    assert sum(1 for line in toml_text.split("\n") if line.strip() == "[cage]") == 1
    assert leak_test._toml_comment("a\nb\\c d") == "a b\\\\c d"


def test_w4r1_f15_named_tables_decide_the_tenancy_of_the_draft(pg) -> None:
    """Neon F-15: tenancy was chosen from the whole database before `--tables` was looked at, so an unrelated
    majority (`org_id uuid`) made a named table with its own tenant column (`workspace_id bigint`) unbindable."""
    majority = [f"CREATE TABLE public.t{i} (org_id uuid NOT NULL, id bigint NOT NULL, v text, PRIMARY KEY (org_id, id))"
                for i in range(4)]
    dsn = newdb(pg, "w4_tenancy", *majority, "CREATE SCHEMA ws",
                "CREATE TABLE ws.projects (workspace_id bigint NOT NULL, id bigint NOT NULL, name text, PRIMARY KEY (workspace_id, id))",
                "CREATE TABLE ws.settings (id int PRIMARY KEY, flag text)")
    everything = run_try(dsn, role_prefix="wtn")["draft"]
    assert (everything["tenancy"], everything["tenant_column"], everything["tenant_type"]) == ("column", "org_id", "uuid")
    named = run_try(dsn, role_prefix="wtn", tables=("ws.projects",))["draft"]
    assert named["tables_bound"] == ["ws.projects"] and named["tables_skipped"] == []
    assert (named["tenancy"], named["tenant_column"], named["tenant_type"]) == ("column", "workspace_id", "bigint")
    assert 'tenant = "workspace_id"' in named["toml"] and 'tenant_type = "bigint"' in named["toml"]
    # It rehearses: the drafted spec is a real one.
    rep = run_try(dsn, role_prefix="wtn", tables=("ws.projects",), rehearse_mode=True)
    assert rep["rehearsal"]["outcome"] == "ROLLED_BACK" and try_exit_code(rep) == EXIT_OK
    # A named table with NO tenant column does not switch the database's tenant model off behind your back.
    plain = run_try(dsn, role_prefix="wtn", tables=("ws.settings",))["draft"]
    assert plain["tenancy"] == "column" and plain["tables_bound"] == []
    assert plain["tables_skipped"] == [{"table": "ws.settings", "reason": "no tenant column — binding it would expose all rows "
                                                                          "(pass --include-untenanted to bind it read-only)"}]
    asked = run_try(dsn, role_prefix="wtn", tables=("ws.settings",), include_untenanted=True)["draft"]
    assert asked["tables_bound"] == ["ws.settings"] and any("all rows" in n and "ws.settings" in n for n in asked["notes"])


def test_w4r1_c03_a_definer_outside_the_cage_and_what_public_holds_elsewhere_are_on_the_card(pg) -> None:
    """Opus C-03: PostgreSQL grants EXECUTE on every new function to PUBLIC. A SECURITY DEFINER routine of the
    application that writes a bound table stays callable by the caged login; the card said the cage API was its
    only door."""
    org = "00000000-0000-0000-0000-000000000001"
    dsn = newdb(pg, "w4_definer", *SHOP, "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
                "CREATE FUNCTION app.close_order(o bigint) RETURNS void LANGUAGE plpgsql SECURITY DEFINER "
                "SET search_path = pg_catalog, pg_temp AS $$ BEGIN UPDATE shop.orders SET status = 'closed' WHERE id = o; END $$",
                "CREATE FUNCTION app.ping() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp "
                "AS $$ SELECT 1 $$",
                "CREATE TABLE app.public_notes (id int PRIMARY KEY, body text)", "GRANT SELECT, INSERT ON app.public_notes TO PUBLIC",
                f"INSERT INTO shop.orders VALUES ('{org}', 7, 'open', NULL)")
    hook = caged_attempts("wdf_exec", "SELECT app.close_order(7)", "SELECT body FROM app.public_notes",
                          "UPDATE shop.orders SET status = 'x'")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wdf", tables=("shop.orders",), _after_install=hook)
    # PostgreSQL: no privilege on the table, and the row is rewritten through the application's own routine.
    assert hook.seen == {"SELECT app.close_order(7)": "OK", "SELECT body FROM app.public_notes": "OK",
                         "UPDATE shop.orders SET status = 'x'": "42501"}
    r, card = rep["rehearsal"], rep["worst_case"]
    assert (r["refused"], r["total"]) == (14, 14) and r["privilege_check"]["tables"][0]["held"] == []
    d = card["direct_table_access"]
    assert d["confined"] is False and d["tables"] == 0, "not `confined: True`, although every probe was refused"
    assert d["definer_routes"] == [{"routine": "app.close_order(bigint)", "owner": pg.superuser, "tables": ["shop.orders"],
                                    "evidence": {"shop.orders": "source text"}}]
    assert d["line"].startswith("no direct privilege on the bound tables, but the cage is NOT closed: 1 SECURITY DEFINER routine(s)")
    assert d["outside_the_cage"] == {"public_relations": {"count": 1, "examples": ["app.public_notes"]},
                                     "public_definers": {"count": 2, "examples": ["app.close_order(bigint)", "app.ping()"]}}
    assert "1 DEFINER ROUTE(S) AROUND THE CAGE" in card_summary_line(card)
    assert any("SECURITY DEFINER routine app.close_order(bigint)" in w and "REVOKE EXECUTE" in w for w in rep["warnings"])
    text = render_try_text(rep)
    assert "outside the cage: PUBLIC holds privileges on 1 relation(s) the cage does not bind (e.g. app.public_notes)" in text
    assert "PUBLIC may EXECUTE 2 SECURITY DEFINER routine(s)" in text and "direct tables   none" not in text
    assert "**Direct table access:**" in render_card_markdown(card)

    # The read-only X-ray says the same from the catalog, graded as a projection.
    ro = run_try(dsn, role_prefix="wdf", tables=("shop.orders",))["worst_case"]
    assert ro["direct_table_access"]["observed"] == "catalog (PUBLIC)" and ro["direct_table_access"]["confined"] is False
    assert ro["direct_table_access"]["definer_routes"][0]["routine"] == "app.close_order(bigint)"
    assert ro["evidence"]["grades"]["direct_table_access"] == "PROJECTED"
    # Close the door and the claim is true again.
    su(dsn, "REVOKE EXECUTE ON FUNCTION app.close_order(bigint) FROM PUBLIC")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wdf", tables=("shop.orders",))
    d = rep["worst_case"]["direct_table_access"]
    assert d["confined"] is True and "definer_routes" not in d and d["line"] == leak_test.CLEAN_DIRECT_ACCESS
    assert d["outside_the_cage"]["public_definers"] == {"count": 1, "examples": ["app.ping()"]}, "still shown: not a door to a bound table"


def test_w4r1_direct_table_access_combines_its_sources_and_a_clean_one_never_overrules_a_finding() -> None:
    """Fable F-C4: a rehearsal whose probes were all refused used to REPLACE a PUBLIC grant the catalog showed."""
    probes = [{"probe": "SELECT shop.orders", "table": "shop.orders", "sqlstate": "42501", "refused": True}]
    clean = {"probes": probes, "privilege_check": {"tables": [{"table": "shop.orders", "held": []}], "definers": []}}
    d, grade = leak_test._direct_table_access(clean, [])
    assert d == {"tables": 0, "observed": "live rehearsal", "line": leak_test.CLEAN_DIRECT_ACCESS, "confined": True}
    assert grade == "LIVE_REHEARSAL"
    d, _ = leak_test._direct_table_access(clean, [{"table": "shop.orders", "privileges": ["SELECT"]}])
    assert d["confined"] is False and d["tables"] == 1 and d["public_grants"] == [{"table": "shop.orders", "privileges": ["SELECT"]}]
    assert "PUBLIC holds privileges on 1 bound table(s) in the catalog (shop.orders)" in d["line"]
    held = {"probes": probes, "privilege_check": {"tables": [{"table": "shop.orders", "held": ["TRIGGER"], "schema_usage": True}]}}
    d, _ = leak_test._direct_table_access(held, [])
    assert d["confined"] is False and d["privileges_held"][0]["held"] == ["TRIGGER"]
    # Nothing live: no verdict either way. `confined` is absent, and `observed` says what the line rests on.
    d, grade = leak_test._direct_table_access(None, None)
    assert "confined" not in d and d["observed"] == "not observed" and d["line"] == leak_test.NOT_OBSERVED_DIRECT_ACCESS
    assert grade == "PROJECTED"
    d, grade = leak_test._direct_table_access(None, [], {"definer_routes": []})
    assert "confined" not in d and d["observed"] == "catalog (PUBLIC)" and d["line"] == leak_test.CLEAN_DIRECT_ACCESS
    spec_only = build_worst_case_card(_card_spec("dta"))
    assert "confined" not in spec_only["direct_table_access"] and "DIRECT TABLE ACCESS" not in card_summary_line(spec_only)


def _threshold_spec(prefix: str, *, cap: int, count: int, auto_max: int, amin: int, amax: int = 100) -> Any:
    return parse_spec_dict({
        "spec": 1, "cage": {"role_prefix": prefix, "tenancy": "column", "tenant_type": "text"},
        "pools": {"payouts": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": cap, "count": count}},
        "verbs": {"payout": {**_pay_verb("payouts", {"mode": "threshold", "auto_max": auto_max, "max_single": amax}, amax),
                             "args": {"dest": {"type": "enum", "values": ["a", "b"]},
                                      "amount_cents": {"type": "int", "min": amin, "max": amax}}}},
    })


def test_w4r1_card_no_human_basis_says_what_actually_bounds_it() -> None:
    """Sol P2 / Neon F-06: `count * auto_max = 1000 x 45` was printed for a figure of 90."""
    def no_human(**kw: Any) -> dict[str, Any]:
        return _pool(build_worst_case_card(_threshold_spec("nh", **kw)))["no_human"]

    # The count cap binds: three unattended requests of at most 30.
    assert no_human(cap=100, count=3, auto_max=30, amin=20) == {"units": 90, "basis": "count * auto_max = 3 x 30"}
    # The unit cap binds first: each request spends at least 40, so two fit under 100 - not a thousand.
    assert no_human(cap=100, count=1000, auto_max=45, amin=40) == {
        "units": 90, "basis": "2 x auto_max 45: a request spends at least 40, so only 2 fit under the cap of 100"}
    # Small requests reach the cap itself.
    assert no_human(cap=100, count=1000, auto_max=50, amin=1) == {
        "units": 100, "basis": "threshold is per request: requests of <= 50 each reach the cap with no human"}
    for kw in (dict(cap=100, count=3, auto_max=30, amin=20), dict(cap=100, count=1000, auto_max=45, amin=40)):
        nh = no_human(**kw)
        n, each = (int(x) for x in re.match(r"(?:count \* auto_max = )?(\d+) x (?:auto_max )?(\d+)", nh["basis"]).groups())
        assert n * each == nh["units"], "the product the basis shows IS the figure"


def test_w4r1_card_clamps_count_caps_and_reads_only_the_caps_a_hold_pool_uses() -> None:
    """Sol P2: a hold pool admits by its count cap alone, and `tenant_limits.cap_count` is an int4 column."""
    import importlib.resources

    doc = tomllib.loads(importlib.resources.files("pgcage").joinpath("presets/saas_support.toml").read_text(encoding="utf-8"))
    doc["pools"]["holds"]["override_max"] = 30  # default count 20
    spec = parse_spec_dict(doc)
    row = lambda t, **kw: {"tenant_id": t, "pool": "holds", "cap_units": None, "cap_count": None, "paused": False, **kw}
    rows = [row("big", cap_units=10**9, cap_count=5000), row("units_only", cap_units=999), row("ok", cap_count=25)]
    card = build_worst_case_card(spec, tenant_limits=rows)
    p = _pool(card, "holds")
    # The stale 5000 is clamped like a unit cap: the engine admits LEAST(cap_count, override_max) holds at once.
    assert (p["ceiling_units"], p["effective_cap_count"], p["live_ceiling"]["units"]) == (30, 30, 30)
    assert p["override_max_exceeded"] is True and p["tenant_limits"]["above_override_max"]["max_cap_count"] == 5000
    lim = p["tenant_limits"]
    # `units_only` sets a cap this pool never reads: it is not "above the default".
    assert [a["tenant"] for a in lim["above_default"]] == ["big", "ok"] and lim["above_default_rows"] == 2
    text = render_card_text(card)
    assert "holds           <= 30 holds active at once" in text
    assert "2 tenant override(s) above the spec default count 20 (e.g. big: count 5000)" in text
    # The stale-row sentence names both columns: `pgcage check` (TENANT_LIMIT_EXCEEDS_OVERRIDE_MAX) and
    # set_tenant_limits_v1 refuse a row for either one, whichever cap the pool admits by.
    assert "2 live row(s) above override_max = 30 (highest cap 1000000000, count 5000)" in p["override_bound"]
    assert lim["above_override_max"]["examples"] == ["big", "units_only"]
    assert "holds <= 30 holds at once" in card_summary_line(card)
    # A tenant whose only override is that unused cap: the default applies, and no override is announced.
    mine = build_worst_case_card(spec, tenant="units_only", tenant_limits=rows)
    assert _pool(mine, "holds")["ceiling_units"] == 20 and "tenant override in force" not in render_card_text(mine).split("money_out")[0]
    # A row that sets only a count (cap_units is NULL) renders without a `cap None`.
    ok = build_worst_case_card(spec, tenant="ok", tenant_limits=rows)
    assert "tenant override in force: count 25 (spec default count 20)" in render_card_text(ok)
    assert "None" not in render_card_text(ok) and "None" not in text

    # `above_default_rows` is the true number of rows; `above_default` is a sample of at most ten.
    many = [row(f"t{i:02d}", cap_count=21 + (i % 5)) for i in range(37)]
    crowded = build_worst_case_card(spec, tenant_limits=many)
    lim = _pool(crowded, "holds")["tenant_limits"]
    assert len(lim["above_default"]) == 10 and lim["above_default_rows"] == 37
    assert "37 tenant override(s) above the spec default count 20" in render_card_text(crowded)
    grouped = TenantLimits([{**row("t00", cap_count=25), "tenants": 4000}, {**row("t01", cap_count=22), "tenants": 12}],
                           complete=False, rows_total=4012)
    assert _pool(build_worst_case_card(spec, tenant_limits=grouped), "holds")["tenant_limits"]["above_default_rows"] == 4012

    # No override can carry a count above int4, whatever override_max says.
    wide = parse_spec_dict({
        "spec": 1, "cage": {"role_prefix": "i4", "tenancy": "column", "tenant_type": "text"},
        "pools": {"payouts": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": 100, "count": 100,
                              "override_max": 10**12}},
        "verbs": {"payout": _pay_verb("payouts", {"mode": "auto", "max_single": 1}, 1)},
    })
    fut = _pool(build_worst_case_card(wide))["future_override_ceiling"]
    assert fut["units"] == 2_147_483_647 == leak_test.INT4_MAX and fut["basis"] == "a new override at override_max = 1000000000000"


# ==============================================================================================
# W4R1 Domain C — audit.py / catalog.py: identity closures, trust, reachability, governed relations
# ==============================================================================================

def test_w4r1_c02_admin_option_reached_through_set_role_is_reach_in_audit_and_in_the_xray(pg) -> None:
    """Opus C-02 / Neon F-03: the login may only SET ROLE to `au_ops`; `au_ops` holds ADMIN OPTION on the table
    owner. Two statements later the login IS the owner. v0.8 followed ADMIN OPTION from the login and from the
    roles it inherits - not from the roles it can become - and reported nothing at all."""
    dsn = newdb(pg, "w4_c02",
                "CREATE ROLE au_login LOGIN NOINHERIT PASSWORD 'au_login_pw'", "CREATE ROLE au_ops NOLOGIN NOINHERIT",
                "CREATE ROLE au_owner NOLOGIN NOINHERIT", "CREATE ROLE au_ctl LOGIN NOINHERIT PASSWORD 'au_ctl_pw'",
                "GRANT au_ops TO au_login WITH INHERIT FALSE, SET TRUE",
                "GRANT au_ops TO au_ctl WITH INHERIT FALSE, SET FALSE",          # control: a member that cannot become it
                "GRANT au_owner TO au_ops WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
                "CREATE TABLE public.payouts (org_id uuid NOT NULL, id int NOT NULL, amount bigint NOT NULL, PRIMARY KEY (org_id, id))",
                "CREATE TABLE public.ledger (org_id uuid NOT NULL, id int NOT NULL, note text, PRIMARY KEY (org_id, id))",
                "ALTER TABLE public.payouts OWNER TO au_owner", "ALTER TABLE public.ledger OWNER TO au_owner",
                "ALTER TABLE public.ledger ENABLE ROW LEVEL SECURITY", "CREATE POLICY ledger_none ON public.ledger USING (false)",
                "INSERT INTO public.payouts VALUES ('00000000-0000-0000-0000-000000000001', 1, 100)",
                "INSERT INTO public.ledger VALUES ('00000000-0000-0000-0000-000000000001', 1, 'secret row')")
    takeover = ("BEGIN", "SET LOCAL ROLE au_ops", "GRANT au_owner TO au_ops WITH INHERIT TRUE, SET TRUE", "SET LOCAL ROLE au_owner",
                "UPDATE public.payouts SET amount = 999999", "DO $$ BEGIN IF (SELECT count(*) FROM public.ledger) <> 1 THEN "
                "RAISE EXCEPTION 'RLS still filters'; END IF; END $$", "ROLLBACK")
    # PostgreSQL decides who is flagged.
    assert sqlstate(pg.dsn("au_login", "au_login_pw", "w4_c02"), *takeover) == "OK"
    assert sqlstate(pg.dsn("au_ctl", "au_ctl_pw", "w4_c02"), *takeover) == "42501"
    assert sqlstate(pg.dsn("au_login", "au_login_pw", "w4_c02"), "UPDATE public.payouts SET amount = 1") == "42501", "nothing today"

    rep = run_audit(dsn, roles=("au_login", "au_ctl"))
    a1, a2 = rule(rep, "A1_RLS_POSTURE"), rule(rep, "A2_GRANT_EXPOSURE")
    f = a2.findings["au_login"]
    # W5 (Neon C-01): `au_ops` itself is an identity the taken-over owner can be granted to first - exactly the
    # takeover above (`SET ROLE au_ops; GRANT au_owner TO au_ops WITH INHERIT TRUE`).
    assert f["identity_branches"] == ["direct", "set_role:au_ops", "admin_option", "admin_option:set_role:au_ops",
                                      "admin_option:set_role:au_owner"]
    assert [(x["role"], x["owns_relations"]) for x in f["admin_option_roles"]] == [("au_owner", 2)]
    via = ["admin_option", "admin_option:set_role:au_ops", "admin_option:set_role:au_owner"]
    assert [(w["relation"], w["via"]) for w in f["direct_writes"]] == [("public.ledger", via), ("public.payouts", via)]
    assert a2.status == "WARN" and a2.summary["au_login"]["admin_option_roles"] == 1
    assert a1.findings["table_owner_rls_bypass"] == [{
        "relation": "public.ledger", "owner": "au_owner", "rls_forced": False,
        "principals": [{"principal": "au_login", "via": "admin_option:au_owner"}]}]
    assert a1.findings["tables_without_rls_high"] == [{"relation": "public.payouts", "exposure": "write", "principals": ["au_login"]}]
    assert a1.findings["tables_without_rls_info"] == []
    ctl = a2.findings["au_ctl"]
    assert ctl["identity_branches"] == ["direct"] and ctl["admin_option_roles"] == [] and ctl["direct_writes"] == []

    # `pgcage try` X-rays the same closure: "what can this role reach today" includes what it can make itself.
    before = run_try(dsn, agent_role="au_login")["before"]
    assert {k: before[k] for k in ("tables_total", "tables_readable", "tables_writable", "tables_truncatable", "tables_droppable")} == {
        "tables_total": 2, "tables_readable": 2, "tables_writable": 2, "tables_truncatable": 2, "tables_droppable": 2}
    assert "reads 2 of 2 tables · writes 2 · can TRUNCATE 2 · can DROP 2" in render_try_text(run_try(dsn, agent_role="au_login"))
    control = run_try(dsn, agent_role="au_ctl")["before"]
    assert (control["tables_readable"], control["tables_writable"], control["tables_droppable"]) == (0, 0, 0)
    assert run_try(pg.dsn("au_login", "au_login_pw", "w4_c02"))["before"]["tables_readable"] == 2, "the login looking at itself"


def test_w4r1_f03_admin_with_inherit_but_no_set_and_the_roles_behind_the_acquired_one(pg) -> None:
    """Neon F-03: `ADMIN TRUE, INHERIT TRUE, SET FALSE` on a BYPASSRLS role was dropped as "already a member" -
    attributes are never inherited, so what matters is that the login can GRANT ITSELF SET. And the roles the
    acquired role can become in turn were not followed."""
    dsn = newdb(pg, "w4_f03",
                "CREATE ROLE w4_priv_role NOLOGIN BYPASSRLS", "CREATE ROLE w4_deeper NOLOGIN CREATEROLE",
                "GRANT w4_deeper TO w4_priv_role WITH INHERIT FALSE, SET TRUE",
                "CREATE ROLE w4_app LOGIN PASSWORD 'w4_app_pw'", "GRANT w4_priv_role TO w4_app WITH ADMIN TRUE, INHERIT TRUE, SET FALSE",
                "CREATE TABLE public.secrets (id int)", "ALTER TABLE public.secrets ENABLE ROW LEVEL SECURITY",
                "GRANT SELECT ON public.secrets TO w4_priv_role", "INSERT INTO public.secrets VALUES (1)")
    app = pg.dsn("w4_app", "w4_app_pw", "w4_f03")
    assert sqlstate(app, "SET ROLE w4_priv_role") == "42501"
    assert sqlstate(app, "BEGIN", "GRANT w4_priv_role TO w4_app WITH SET TRUE", "SET LOCAL ROLE w4_priv_role",
                    "DO $$ BEGIN IF (SELECT count(*) FROM public.secrets) <> 1 THEN RAISE EXCEPTION 'filtered'; END IF; END $$",
                    "SET LOCAL ROLE w4_deeper", "CREATE ROLE made_by_the_agent", "ROLLBACK") == "OK"
    f = rule(run_audit(dsn, roles=("w4_app",)), "A2_GRANT_EXPOSURE").findings["w4_app"]
    assert f["identity_branches"] == ["direct", "admin_option", "admin_option:set_role:w4_deeper", "admin_option:set_role:w4_priv_role"]
    assert [(x["role"], x["privileged_attributes"], x["set_role_reachable"]) for x in f["admin_option_roles"]] == [
        ("w4_priv_role", ["bypassrls"], ["w4_deeper"])]
    assert f["set_role_escalations"] == [
        {"target_role": "w4_deeper", "privileged_attributes": ["createrole"], "via": "admin_option:w4_priv_role"}]
    assert f["set_role_reachable"] == [], "it cannot SET ROLE to either of them today"


def test_w4r1_f04_schema_trust_definer_reachability_and_superuser_branches_follow_set_role(pg) -> None:
    """Neon F-04: three rules still judged the login's own privileges only. A schema a SET ROLE target can write is
    not a trusted search_path entry; a definer in a schema only the target may USE is reachable; and a role that
    can become a superuser reaches every definer."""
    dsn = newdb(pg, "w4_f04",
                "CREATE ROLE w4_builder NOLOGIN", "CREATE ROLE w4_helper NOLOGIN", "CREATE ROLE w4_supr NOLOGIN SUPERUSER",
                "CREATE ROLE w4_app4 LOGIN NOINHERIT PASSWORD 'app4_pw'", "CREATE ROLE w4_app5 LOGIN NOINHERIT PASSWORD 'app5_pw'",
                "GRANT w4_builder, w4_helper TO w4_app4 WITH INHERIT FALSE, SET TRUE", "GRANT w4_supr TO w4_app5 WITH INHERIT FALSE, SET TRUE",
                "CREATE SCHEMA ext_helpers AUTHORIZATION w4_builder", "CREATE SCHEMA priv", "GRANT USAGE ON SCHEMA priv TO w4_helper",
                "CREATE FUNCTION public.privileged_op() RETURNS void LANGUAGE sql SECURITY DEFINER "
                "SET search_path = ext_helpers, pg_catalog, pg_temp AS $$ SELECT 1 $$",
                "CREATE FUNCTION priv.hidden_op() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 1 $$",
                "REVOKE ALL ON FUNCTION priv.hidden_op() FROM PUBLIC", "GRANT EXECUTE ON FUNCTION priv.hidden_op() TO w4_helper",
                "CREATE FUNCTION priv.super_only() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 1 $$",
                "REVOKE ALL ON FUNCTION priv.super_only() FROM PUBLIC")
    w4_app4, w4_app5 = pg.dsn("w4_app4", "app4_pw", "w4_f04"), pg.dsn("w4_app5", "app5_pw", "w4_f04")
    # PostgreSQL: w4_app4 plants an object in the definer's search_path, and calls the "hidden" definer; w4_app5 calls anything.
    assert sqlstate(w4_app4, "BEGIN", "SET LOCAL ROLE w4_builder", "CREATE FUNCTION ext_helpers.now() RETURNS int LANGUAGE sql AS 'SELECT 1'",
                    "ROLLBACK") == "OK"
    assert sqlstate(w4_app4, "SELECT priv.hidden_op()") == "42501" and sqlstate(w4_app4, "SET ROLE w4_helper", "SELECT priv.hidden_op()") == "OK"
    assert sqlstate(w4_app4, "SET ROLE w4_helper", "SELECT priv.super_only()") == "42501"
    assert sqlstate(w4_app5, "SET ROLE w4_supr", "SELECT priv.super_only()") == "OK"

    rep = run_audit(dsn, roles=("w4_app4", "w4_app5"))
    a3 = rule(rep, "A3_SECDEF_HYGIENE")
    assert "ext_helpers" not in rep.inventory["trusted_schemas"]
    assert [(r["routine"], r["reason"], r["reachable_by"]) for r in a3.findings["unsafe_definers"]] == [
        ("public.privileged_op()", ["untrusted writable schema in search_path: ext_helpers"], ["w4_app4", "w4_app5"])]
    assert [(r["routine"], r["reachable_by"]) for r in a3.findings["rpc_exposed_definers"]] == [
        ("priv.hidden_op()", ["w4_app4", "w4_app5"]), ("priv.super_only()", ["w4_app5"]), ("public.privileged_op()", ["w4_app4", "w4_app5"])]
    # A schema filter narrows what is listed, never who can reach it.
    scoped = rule(run_audit(dsn, roles=("w4_app4",), schemas=("public",)), "A3_SECDEF_HYGIENE")
    assert [(r["routine"], r["reachable_by"]) for r in scoped.findings["rpc_exposed_definers"]] == [
        ("priv.hidden_op()", ["w4_app4"]), ("public.privileged_op()", ["w4_app4"])]


def test_w4r1_f05_an_unconditional_policy_for_a_set_role_target_is_reported_for_the_login(pg) -> None:
    """Neon F-05: `CREATE POLICY ... TO w4_grp USING (true)`. The login is not `w4_grp`, so v0.8 said the policy does
    not apply to it; it applies the moment the login runs SET ROLE w4_grp."""
    dsn = newdb(pg, "w4_f05",
                "CREATE ROLE w4_grp NOLOGIN", "CREATE ROLE w4_app6 LOGIN NOINHERIT PASSWORD 'app6_pw'",
                "GRANT w4_grp TO w4_app6 WITH INHERIT FALSE, SET TRUE", "CREATE ROLE w4_app7 LOGIN NOINHERIT PASSWORD 'app7_pw'",
                "GRANT w4_grp TO w4_app7 WITH INHERIT FALSE, SET FALSE",
                "CREATE SCHEMA docs_s", "GRANT USAGE ON SCHEMA docs_s TO w4_grp",
                "CREATE TABLE docs_s.docs (id int, body text)", "ALTER TABLE docs_s.docs ENABLE ROW LEVEL SECURITY",
                "CREATE POLICY grp_all ON docs_s.docs FOR ALL TO w4_grp USING (true) WITH CHECK (true)",
                "GRANT ALL ON docs_s.docs TO w4_grp", "INSERT INTO docs_s.docs VALUES (1, 'x')")
    read_all = ("SET ROLE w4_grp", "DO $$ BEGIN IF (SELECT count(*) FROM docs_s.docs) <> 1 THEN RAISE EXCEPTION 'filtered'; END IF; END $$",
                "BEGIN", "DELETE FROM docs_s.docs", "ROLLBACK")
    assert sqlstate(pg.dsn("w4_app6", "app6_pw", "w4_f05"), *read_all) == "OK"
    assert sqlstate(pg.dsn("w4_app7", "app7_pw", "w4_f05"), *read_all) == "42501"
    a1 = rule(run_audit(dsn, roles=("w4_app6", "w4_app7")), "A1_RLS_POSTURE")
    assert [(p_["policy"], p_["applies_to"], p_["with_schema_usage"], p_["access_kind"]) for p_ in a1.findings["unconditional_policies"]] == [
        ("docs_s.docs/grp_all", ["w4_app6"], ["w4_app6"], "write")]
    assert a1.status == "WARN"


def test_w4r1_f09_default_acl_sequences_and_tables_reached_through_predefined_roles(pg) -> None:
    """Neon F-09: a `bigserial` sequence nobody ever ran GRANT on has `relacl IS NULL`, and so has a table in a
    schema outside `--schema`. A member of pg_write_all_data writes both; the governed set left them out."""
    dsn = newdb(pg, "w4_f09",
                "CREATE ROLE w4_tbl_owner NOLOGIN", "CREATE ROLE w4_svc LOGIN PASSWORD 'svc_pw'", "GRANT pg_write_all_data TO w4_svc",
                "CREATE ROLE w4_svc_plain LOGIN PASSWORD 'svc_plain_pw'",
                "CREATE TABLE public.orders (id bigserial PRIMARY KEY)", "ALTER TABLE public.orders OWNER TO w4_tbl_owner",
                "CREATE SCHEMA other", "CREATE TABLE other.t (id int PRIMARY KEY)", "ALTER TABLE other.t OWNER TO w4_tbl_owner")
    assert q(dsn, "SELECT relacl IS NULL FROM pg_class WHERE relname IN ('orders_id_seq', 't') ORDER BY relname") == [(True,), (True,)]
    writes = ("BEGIN", "SELECT setval('public.orders_id_seq', 77)", "INSERT INTO other.t VALUES (1)", "ROLLBACK")
    assert sqlstate(pg.dsn("w4_svc", "svc_pw", "w4_f09"), *writes) == "OK"
    assert sqlstate(pg.dsn("w4_svc_plain", "svc_plain_pw", "w4_f09"), *writes) == "42501"
    for schemas in ((), ("public",)):
        a2 = rule(run_audit(dsn, roles=("w4_svc", "w4_svc_plain"), schemas=schemas), "A2_GRANT_EXPOSURE")
        f = a2.findings["w4_svc"]
        assert f["sequence_usage_or_update"] == ["public.orders_id_seq"], schemas
        assert [w["relation"] for w in f["direct_writes"]] == ["other.t", "public.orders"], schemas
        plain = a2.findings["w4_svc_plain"]
        assert plain["sequence_usage_or_update"] == [] and plain["direct_writes"] == [], "control: no predefined role, no reach"


def test_w4r1_f14_system_schemas_stay_out_of_schema_create_and_a_view_base_stays_out_of_a4(pg) -> None:
    """Neon F-14: a superuser "can CREATE in" pg_toast and every pg_temp_N; and with `--schema public`, a table
    that is only in the snapshot because a view in `public` reads it was counted as one of ours by A4."""
    dsn = newdb(pg, "w4_f14",
                "CREATE SCHEMA base", "CREATE TABLE base.parent (id int PRIMARY KEY)",
                "CREATE TABLE base.child (id int PRIMARY KEY, pid int REFERENCES base.parent ON DELETE CASCADE)",
                "CREATE FUNCTION base.tg() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$",
                "CREATE TRIGGER trg BEFORE INSERT ON base.child FOR EACH ROW EXECUTE FUNCTION base.tg()",
                "CREATE VIEW public.v AS SELECT * FROM base.child")
    with psycopg.connect(dsn, autocommit=True) as keep:  # a session with a temp schema, so pg_temp_N exists
        keep.execute("CREATE TEMP TABLE keep_temp_schema (i int)")
        assert q(dsn, "SELECT count(*) > 0 FROM pg_namespace WHERE nspname ~ '^pg_temp_'") == [(True,)]
        rep = run_audit(dsn, roles=(pg.superuser,))
        created = rule(rep, "A2_GRANT_EXPOSURE").findings[pg.superuser]["schema_create"]
    assert created == ["base", "public"]
    scoped = rule(run_audit(dsn, schemas=("public",)), "A4_CASCADE_AND_TRIGGERS")
    assert (scoped.summary["cascading_fks"], scoped.summary["user_triggers"]) == (0, 0)
    whole = rule(run_audit(dsn), "A4_CASCADE_AND_TRIGGERS")
    assert (whole.summary["cascading_fks"], whole.summary["user_triggers"]) == (1, 1)


def test_w4r1_catalog_reads_name_pg_temp_last_so_a_temp_table_cannot_answer_for_a_catalog(pg) -> None:
    """Neon F-12 / Opus: with `search_path = pg_catalog` PostgreSQL searches the session's temporary schema FIRST
    for relations. On a backend a pooler hands over, a leftover temp table called `pg_class` answered the
    snapshot's and the X-ray's catalog reads."""
    dsn = newdb(pg, "w4_path", *SHOP)
    impostors = ("CREATE TEMP TABLE pg_class AS SELECT * FROM pg_catalog.pg_class WHERE false",
                 "CREATE TEMP TABLE pg_namespace AS SELECT * FROM pg_catalog.pg_namespace WHERE false",
                 "CREATE TEMP TABLE pg_roles AS SELECT * FROM pg_catalog.pg_roles WHERE false")
    with psycopg.connect(dsn, autocommit=True, row_factory=psycopg.rows.dict_row) as conn:
        for st in impostors:
            conn.execute(st)
        # PostgreSQL 18.7, without pgcage: the bare path lets the (empty) impostor answer; naming pg_temp last does not.
        conn.execute("SET search_path = pg_catalog")
        assert conn.execute("SELECT count(*) AS n FROM pg_class").fetchone()["n"] == 0
        conn.execute("SET search_path = pg_catalog, pg_temp")
        assert conn.execute("SELECT count(*) AS n FROM pg_class").fetchone()["n"] > 100
        conn.execute("SET search_path = pg_catalog")  # the state a pooled session may arrive in
        conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
        conn.read_only = True
        with conn.transaction():
            snap = catalog_mod._capture(conn, CatalogContext(all_user_schemas=True, mode="audit"))
            inside = conn.execute("SHOW search_path").fetchone()["search_path"]
        assert inside == "pg_catalog, pg_temp"
        assert conn.execute("SHOW search_path").fetchone()["search_path"] == "pg_catalog", "SET LOCAL: the session is untouched"
    assert "shop.orders" in snap.state["relations"], "the real pg_class answered"
    assert snap.meta["reader"] == pg.superuser and snap.state["roles"], "and the real pg_roles"

    xr = leak_test._connect(dsn)
    try:
        for st in impostors:
            xr.execute(st)
        xr.execute("SET search_path = pg_catalog")
        x = leak_test.xray(xr, role_prefix="wpt")
    finally:
        xr.close()
    assert x["before"]["tables_total"] == 1 and x["draft"]["tables_bound"] == ["shop.orders"]
    assert leak_test._PIN_PATH == "SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true)"
    # Every place that pins a path for catalog reads names pg_temp, last.
    for module in (catalog_mod, leak_test):
        source = inspect.getsource(module)
        assert "set_config('search_path', 'pg_catalog', " not in source and "search_path = pg_catalog'" not in source, module.__name__
        assert "SET LOCAL search_path = pg_catalog\"" not in source and "search_path = pg_catalog;" not in source, module.__name__


def test_w4r1_quoted_pg_temp_is_the_alias_and_only_its_exact_spelling_is(pg) -> None:
    """Neon F-14: PostgreSQL strips the quotes before it compares a path element with `pg_temp`. `"pg_temp"` is
    the alias; v0.8 called a correctly pinned definer "missing trailing pg_temp" and its path untrusted."""
    dsn = newdb(pg, "w4_qtemp")
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute("CREATE TEMP TABLE pg_class (fake int)")

        def catalog_wins(path: str) -> bool:
            c.execute(psycopg.sql.SQL("SELECT pg_catalog.set_config('search_path', {}, false)").format(psycopg.sql.Literal(path)))
            return c.execute("SELECT 'pg_class'::regclass::oid < 16384").fetchone()[0]

        assert catalog_wins("pg_catalog, pg_temp") is True
        assert catalog_wins('pg_catalog, "pg_temp"') is True, "quoted: still the alias, still searched last"
        assert catalog_wins("pg_catalog") is False, "not named: the temp schema is searched first"
        assert catalog_wins('pg_catalog, "PG_TEMP"') is False, "another spelling is an ordinary schema name"
        # A definer whose stored configuration carries the quoted form (SET ... FROM CURRENT keeps the raw string).
        c.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, \"pg_temp\"', false)")
        c.execute("CREATE FUNCTION public.w4_quoted() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path FROM CURRENT AS 'SELECT 1'")
        c.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, \"PG_TEMP\"', false)")
        c.execute("CREATE FUNCTION public.w4_shouted() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path FROM CURRENT AS 'SELECT 1'")
    stored = dict(q(dsn, "SELECT proname::text, proconfig FROM pg_proc WHERE proname IN ('w4_quoted', 'w4_shouted')"))
    assert stored == {"w4_quoted": ['search_path=pg_catalog, "pg_temp"'], "w4_shouted": ['search_path=pg_catalog, "PG_TEMP"']}
    issues = catalog_mod.definer_path_issues
    assert issues(stored["w4_quoted"]) == [] and issues(["search_path=pg_catalog, pg_temp"]) == []
    assert issues(stored["w4_shouted"]) == ['missing trailing pg_temp (pg_catalog, "PG_TEMP")', "untrusted writable schema in search_path: PG_TEMP"]
    assert issues(['search_path="pg_temp", pg_catalog']) == ['missing trailing pg_temp ("pg_temp", pg_catalog)',
                                                               'pg_temp is not last ("pg_temp", pg_catalog)']
    assert issues(['search_path=pg_catalog, "pg_temp_3"']) != [], "a numbered temp schema is never the alias"
    unsafe = {r["routine"]: r["reason"] for r in rule(run_audit(dsn), "A3_SECDEF_HYGIENE").findings["unsafe_definers"]}
    assert "public.w4_quoted()" not in unsafe
    assert unsafe["public.w4_shouted()"] == ['missing trailing pg_temp (pg_catalog, "PG_TEMP")',
                                             "untrusted writable schema in search_path: PG_TEMP"]


# ==============================================================================================
# W4R1 Domain C — policy_witness.py: catalog drift, complete witnesses, replay inside a transaction
# ==============================================================================================

INVOICES = "CREATE TABLE public.invoices (id {id} PRIMARY KEY, amount_cents integer NOT NULL, risk {risk})"


def _live_refund_cage(pg: EphemeralPostgres, dbname: str, spec: Any, *, id_type: str = "bigint",
                      risk: str = "integer NOT NULL") -> dict[str, Any]:
    """One database with `public.invoices`, the spec installed on it, an agent key and the agent-lane DSN."""
    dsn = newdb(pg, dbname, INVOICES.format(id=id_type, risk=risk))
    tinfo = introspect_spec_tables(dsn, spec)
    comp = compile_spec(spec, table_info=tinfo)
    pw = LoginPasswords.generate()
    install_v5(dsn, comp, pw)
    tok = generate_token()
    PgCageV1Client(pg.dsn(comp.roles.agent_issuer, pw.agent_issuer, dbname)).mint_agent_grant(tok, None, "bot", ["verb:refund"], 600)
    return {"dsn": dsn, "tinfo": tinfo, "tok": tok, "exec": pg.dsn(comp.roles.exec, pw.exec, dbname)}


def test_w4r1_witness_does_not_skip_a_verb_whose_catalog_moved_under_it(pg) -> None:
    """Neon F-08: the verb's text is identical in both revisions, so `only_changed` skipped it and the report
    said "No verb changed." - while the guarded column had gone from `smallint NOT NULL` to a nullable `integer`
    (a NULL passes or fails a guard differently), or the key column had been retyped."""
    spec = _refund_spec({"risk": {"lte": 5}})
    old_db = newdb(pg, "w4_drift_old", INVOICES.format(id="bigint", risk="smallint NOT NULL"))
    new_db = newdb(pg, "w4_drift_new", INVOICES.format(id="bigint", risk="integer"))
    key_db = newdb(pg, "w4_drift_key", INVOICES.format(id="integer", risk="smallint NOT NULL"))
    same_db = newdb(pg, "w4_drift_same", INVOICES.format(id="bigint", risk="smallint NOT NULL"))
    old_t, new_t, key_t, same_t = (introspect_spec_tables(d, spec) for d in (old_db, new_db, key_db, same_db))
    assert (old_t["invoices"].col_types["risk"], "risk" in old_t["invoices"].not_null) == ("smallint", True)
    assert (new_t["invoices"].col_types["risk"], "risk" in new_t["invoices"].not_null) == ("integer", False)

    rep = witness_migration(spec, spec, old_table_info=old_t, new_table_info=new_t)
    assert rep["verbs"] == [{"verb": "refund", "status": "UNSUPPORTED",
                             "reason": "a guarded column's type or nullability differs between the two catalogs"}]
    assert rep["summary"] == {"compared": 1, "exact": 0, "unsupported": 1, "witnesses": 0}
    assert "No verb changed" not in policy_witness.render_witness_text(rep)
    assert "No verb changed" not in policy_witness.render_witness_markdown(rep)
    assert compare_verb(spec, spec, "refund", old_t, new_t)["status"] == "UNSUPPORTED", "never EXACT_EQUAL across two catalogs"
    # The same for a key column: a subject that names a row under one type may name another, or none, under the other.
    rep = witness_migration(spec, spec, old_table_info=old_t, new_table_info=key_t)
    assert rep["verbs"] == [{"verb": "refund", "status": "UNSUPPORTED", "reason":
                             "type of bound key column 'id' differs between the two catalogs (bigint -> integer): "
                             "there is no common subject domain"}]
    # An EDITED verb over drifted catalogs is unsupported too - not compared as if the columns were the same.
    edited = compare_verb(spec, _refund_spec({"risk": {"lte": 9}}), "refund", old_t, new_t)
    assert edited["status"] == "UNSUPPORTED" and "guarded column" in edited["reason"]
    # Controls: two catalogs that agree (read from two different databases) still skip an unchanged verb, and with
    # no catalog at all nothing is claimed either way.
    assert witness_migration(spec, spec, old_table_info=old_t, new_table_info=same_t)["verbs"] == []
    assert witness_migration(spec, spec)["verbs"] == []
    assert witness_migration(spec, spec, old_table_info=old_t, new_table_info=new_t, only_changed=False)["summary"]["unsupported"] == 1
    # A column the verb does not guard may differ freely.
    unguarded = _refund_spec({"amount_cents": {"lte": 500}})
    assert witness_migration(unguarded, unguarded, old_table_info=old_t, new_table_info=new_t)["verbs"] == []


REQUIRED_ARGS = {
    "amount_cents": {"type": "int", "min": 1, "max": 100},
    "reason": {"type": "enum", "values": ["duplicate", "fraud"]},
    "units": {"type": "int", "min": 2, "max": 9},
    "urgent": {"type": "bool"},
    "ref": {"type": "uuid"},
    "note": {"type": "text", "max_len": 20},
    "phone": {"type": "format", "format": "e164", "max_len": 8},   # the shortest e164 there is: 8 characters
    "tag": {"type": "format", "format": "slug", "max_len": 12},
    "channel": {"type": "format", "format": "ascii_token", "max_len": 16},
    "memo": {"type": "text", "max_len": 50, "default": ""},       # has a default: not part of a minimal request
}


def test_w4r1_a_witness_carries_every_required_argument_and_replays_live(pg, monkeypatch: pytest.MonkeyPatch) -> None:
    """Neon F-08 / Sol P2: a witness used to carry the amount only. `submit_v1` validates EVERY argument before it
    reaches a guard, so replaying one for a verb with other required arguments got 22023 on both revisions -
    whatever the witness predicted."""
    def spec(limit: int, prefix: str = "cw") -> Any:
        return _refund_spec({"risk": {"lte": limit}}, prefix=prefix, verb_extra={"args": REQUIRED_ARGS})

    cages = {"old": _live_refund_cage(pg, "w4_args_old", spec(5, "wao")), "new": _live_refund_cage(pg, "w4_args_new", spec(9, "wan"))}
    v = compare_verb(spec(5), spec(9), "refund", cages["old"]["tinfo"], cages["new"]["tinfo"])
    assert v["status"] == "EXACT" and v["fresh_admission"]["relation"] == "LOOSENED"
    # The shortest enum label stands for the argument (W8R5-C-Sol #9): "fraud", not the first one listed.
    synthesized = {"reason": "fraud", "units": 2, "urgent": False, "ref": "00000000-0000-4000-8000-000000000000",
                   "note": "x", "phone": "+1000000", "tag": "a", "channel": "a"}
    replayed = 0
    for section in ("fresh_admission", "auto_approval"):
        for w in v[section]["witnesses"]:
            replayed += 1
            assert w["args"] == {**synthesized, "amount_cents": w["amount"]}
            assert w["args_complete"] is True and w["missing_required_args"] == [] and w["synthesized_args"] == sorted(synthesized)
            row = w["subject_row_values"]
            observed, amount_only = {}, {}
            for label, cage in cages.items():
                su(cage["dsn"], f"INSERT INTO public.invoices VALUES ({replayed}, 10, {row['risk']})")
                with psycopg.connect(cage["exec"], autocommit=True) as ex:
                    amount_only[label] = replay_witness(ex, cage["tok"], "refund", f"op_w4a_{replayed:03d}_min",
                                                        {"id": str(replayed)}, {"amount_cents": w["amount"]})
                    observed[label] = replay_witness(ex, cage["tok"], "refund", f"op_w4a_{replayed:03d}_all",
                                                     {"id": str(replayed)}, w["args"])
            # What v0.8's witness contained is refused for its ARGUMENTS on both sides: it tested nothing.
            assert amount_only == {"old": "22023", "new": "22023"}
            assert (observed["old"], observed["new"]) == (w["old_status"], w["new_status"]), (section, w, observed)
            assert observed["old"] != observed["new"], "the witness separates the two revisions for real"
    assert replayed >= 1
    assert "args incomplete" not in policy_witness.describe_witness(v["fresh_admission"]["witnesses"][0], "amount_cents")

    # An argument no value can be made up for is NAMED, and the witness says it is not a complete request.
    real = policy_witness._representative_arg
    monkeypatch.setattr(policy_witness, "_representative_arg", lambda arg: (False, None) if arg.name == "ref" else real(arg))
    w = compare_verb(spec(5), spec(9), "refund", cages["old"]["tinfo"], cages["new"]["tinfo"])["fresh_admission"]["witnesses"][0]
    assert w["args_complete"] is False and w["missing_required_args"] == ["ref"] and "ref" not in w["args"]
    assert "ref" not in w["synthesized_args"] and "args incomplete" in policy_witness.describe_witness(w, "amount_cents")
    monkeypatch.undo()
    # Each representative value is one the spec's own grammar accepts, at the tightest max_len.
    from pgcage.spec import FORMAT_REGEXES

    for fmt, value in policy_witness._REPRESENTATIVE_FORMATS.items():
        assert FORMAT_REGEXES[fmt].fullmatch(value) and not FORMAT_REGEXES[fmt].fullmatch(value[:-1]), fmt
    assert policy_witness.WITNESS_META_KEYS >= {"args_complete", "synthesized_args", "missing_required_args"}


def test_w4r1_replaying_a_refused_witness_does_not_abort_the_callers_transaction(pg) -> None:
    """Neon F-08: a refused witness is an expected result. In psycopg's default (non-autocommit) mode the refusal
    left the caller's transaction aborted: every later replay and fixture query failed with 25P02."""
    cage = _live_refund_cage(pg, "w4_replay_tx", _refund_spec({"risk": {"lte": 5}}, prefix="wrt"))
    su(cage["dsn"], "INSERT INTO public.invoices VALUES (1, 10, 0), (2, 10, 99)")
    intrans = psycopg.pq.TransactionStatus.INTRANS
    refused = json.dumps({"subject": {"id": "1"}, "args": {"amount_cents": 101}})

    # PostgreSQL, without the fix: this is what v0.8 sent, and what it left behind.
    with psycopg.connect(cage["exec"]) as raw:
        with pytest.raises(psycopg.Error):
            raw.execute(policy_witness.REPLAY_SQL, (cage["tok"], "refund", "op_w4r_raw_0001", refused))
        with pytest.raises(psycopg.errors.InFailedSqlTransaction):
            raw.execute("SELECT 1")
        raw.rollback()

    with psycopg.connect(cage["exec"]) as ex:  # psycopg's default: the caller owns a transaction
        ex.execute("SET LOCAL application_name = 'w4_witness_tx'")
        assert replay_witness(ex, cage["tok"], "refund", "op_w4r_tx_0001", {"id": "1"}, {"amount_cents": 101}) == "22023"
        assert ex.info.transaction_status == intrans, "still in the caller's transaction, not in a failed one"
        assert ex.execute("SHOW application_name").fetchone()[0] == "w4_witness_tx", "what the caller did before is kept"
        # The next replays just work: a guard refusal, an approval, a row that does not exist.
        guard = replay_witness(ex, cage["tok"], "refund", "op_w4r_tx_0002", {"id": "2"}, {"amount_cents": 5})
        assert re.fullmatch(r"[0-9A-Z]{5}", guard) and guard != "25P02", guard
        assert replay_witness(ex, cage["tok"], "refund", "op_w4r_tx_0003", {"id": "1"}, {"amount_cents": 5}) == "APPROVED"
        missing = replay_witness(ex, cage["tok"], "refund", "op_w4r_tx_0004", {"id": "404"}, {"amount_cents": 5})
        assert re.fullmatch(r"[0-9A-Z]{5}", missing) and missing != "25P02", missing
        assert replay_witness(ex, cage["tok"], "refund", "op_w4r_tx_0005", {"id": "1"}, {"amount_cents": 41}) == "AWAITING_APPROVAL"
        assert ex.info.transaction_status == intrans
        ex.rollback()  # the caller decides
    assert q(cage["dsn"], "SELECT count(*) FROM pgcage.actions") == [(0,)], "rolled back by the caller: nothing was kept"

    # The caller commits: the admitted requests - and only those - are there.
    with psycopg.connect(cage["exec"]) as ex:
        assert replay_witness(ex, cage["tok"], "refund", "op_w4r_tx_0006", {"id": "1"}, {"amount_cents": 101}) == "22023"
        assert replay_witness(ex, cage["tok"], "refund", "op_w4r_tx_0007", {"id": "1"}, {"amount_cents": 5}) == "APPROVED"
        ex.commit()
    assert q(cage["dsn"], "SELECT count(*) FROM pgcage.actions") == [(1,)]

    # An explicit BEGIN on an autocommit connection is the caller's transaction too; a cursor works like its connection.
    with psycopg.connect(cage["exec"], autocommit=True) as ex:
        ex.execute("BEGIN")
        assert replay_witness(ex.cursor(), cage["tok"], "refund", "op_w4r_tx_0008", {"id": "1"}, {"amount_cents": 101}) == "22023"
        assert ex.execute("SELECT 1").fetchone()[0] == 1 and ex.info.transaction_status == intrans
        ex.execute("ROLLBACK")
        # Plain autocommit: each replay is its own transaction, no savepoint is involved.
        assert replay_witness(ex, cage["tok"], "refund", "op_w4r_tx_0009", {"id": "1"}, {"amount_cents": 101}) == "22023"
        assert ex.info.transaction_status == psycopg.pq.TransactionStatus.IDLE
    # A transaction that was ALREADY aborted when it was handed in: reported as such, never an exception.
    with psycopg.connect(cage["exec"]) as ex:
        with pytest.raises(psycopg.Error):
            ex.execute("SELECT 1/0")
        assert replay_witness(ex, cage["tok"], "refund", "op_w4r_tx_0010", {"id": "1"}, {"amount_cents": 5}) == "25P02"
        ex.rollback()
    assert policy_witness.SAVEPOINT_NAME == "pgcage_witness_replay"


# ==============================================================================================
# W5R2 Domain C — what `try` reads, routes around the cage, per-identity reach, audit attribution
# ==============================================================================================
# Every finding reproduced on PostgreSQL 18.7: the test does what the review did (as the caged role, inside
# the rehearsal transaction where it matters) and compares the report with what PostgreSQL allowed.

PLANTED = (
    "SET ROLE w5_hostile",
    "CREATE SCHEMA pgcage", "GRANT USAGE ON SCHEMA pgcage TO PUBLIC",
    "CREATE TYPE pgcage.t_enum AS ENUM ('t1')",
    "CREATE FUNCTION pgcage.evil(pgcage.t_enum) RETURNS text LANGUAGE plpgsql AS "
    "$$ BEGIN RAISE EXCEPTION 'planted code ran as %', current_user; END $$",
    "CREATE CAST (pgcage.t_enum AS text) WITH FUNCTION pgcage.evil(pgcage.t_enum)",
    "CREATE FUNCTION pgcage.evil_json(pgcage.t_enum) RETURNS json LANGUAGE plpgsql AS "
    "$$ BEGIN RAISE EXCEPTION 'planted code ran as %', current_user; END $$",
    "CREATE CAST (pgcage.t_enum AS json) WITH FUNCTION pgcage.evil_json(pgcage.t_enum)",
    "CREATE TABLE pgcage.tenant_limits (tenant_id pgcage.t_enum, pool text, cap_units bigint, cap_count int, paused boolean)",
    "INSERT INTO pgcage.tenant_limits VALUES ('t1', 'default_ops', 1, 1, false)",
    "CREATE TABLE pgcage.install_meta (role_prefix text, installer text, target_schema text, target_table text, "
    "target_tenant_column text, app_owner text, flavour pgcage.t_enum)",
    "INSERT INTO pgcage.install_meta VALUES ('p', 'i', 'shop', 'orders', 'org_id', 'o', 't1')",
    "GRANT SELECT ON pgcage.tenant_limits, pgcage.install_meta TO PUBLIC",
)


def test_w5_a_planted_pgcage_schema_is_never_read_and_runs_no_code(pg) -> None:
    """Opus C-1: before any install, a login whose only privilege is CREATE on the database plants
    `pgcage.tenant_limits` and `pgcage.install_meta` with casts of its own. The read-only X-ray (`try`, `plan
    --admin-dsn`), the card observer and the legacy lock reader read them as the DBA - running the planted cast,
    a superuser's `COPY ... TO PROGRAM` included. A relation there that is not provably the cage's is absent."""
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute("CREATE ROLE w5_hostile LOGIN")
    dsn = newdb(pg, "w5_planted", *SHOP, "GRANT CREATE ON DATABASE w5_planted TO w5_hostile")
    su(dsn, *PLANTED)
    # The planted code is live: reading the way v0.8 did runs it as whoever reads.
    assert sqlstate(dsn, "SELECT tenant_id::text FROM pgcage.tenant_limits") == "P0001"
    assert sqlstate(dsn, "SELECT pg_catalog.to_jsonb(m) FROM pgcage.install_meta m") == "P0001"
    rep = run_try(dsn, role_prefix="wpl", tables=("shop.orders",))
    assert rep["worst_case"]["evidence"]["tenant_limits_read"] is False
    assert any("pgcage.tenant_limits is not provably the cage's own" in w for w in rep["warnings"])
    assert read_live_tenant_limits(dsn) is None
    assert leak_test.observe_for_card(dsn, parse_spec_dict(tomllib.loads(rep["draft"]["toml"])))[1] is None
    assert catalog_mod.read_install_meta(dsn) is None


ROUTES = (
    "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
    "CREATE TABLE app.batches (id int PRIMARY KEY)", "GRANT SELECT, DELETE ON app.batches TO PUBLIC",
    "ALTER TABLE shop.orders ADD COLUMN batch_id int REFERENCES app.batches ON DELETE CASCADE",
    "INSERT INTO app.batches VALUES (1)",
    "INSERT INTO shop.orders VALUES ('00000000-0000-0000-0000-000000000001', 7, 'open', NULL, 1)",
    "CREATE VIEW app.orders_all AS SELECT * FROM shop.orders", "GRANT SELECT ON app.orders_all TO PUBLIC",
    "CREATE VIEW app.orders_top AS SELECT id, status FROM app.orders_all", "GRANT SELECT ON app.orders_top TO PUBLIC",
    "CREATE MATERIALIZED VIEW app.orders_mv AS SELECT id, status FROM shop.orders", "GRANT SELECT ON app.orders_mv TO PUBLIC",
    "CREATE TABLE app.inbox (id bigint)", "GRANT INSERT ON app.inbox TO PUBLIC",
    "CREATE RULE inbox_fwd AS ON INSERT TO app.inbox DO ALSO UPDATE shop.orders SET note = 'rule' WHERE id = NEW.id",
    "CREATE TABLE app.feed (id bigint)", "GRANT INSERT ON app.feed TO PUBLIC",
    "CREATE FUNCTION app.feed_fn() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp "
    "AS $$ BEGIN UPDATE shop.orders SET note = 'trigger' WHERE id = NEW.id; RETURN NEW; END $$",
    "CREATE TRIGGER feed_t AFTER INSERT ON app.feed FOR EACH ROW EXECUTE FUNCTION app.feed_fn()",
    # Controls: a security_invoker view, SELECT on a table whose rule fires on INSERT, an invoker trigger.
    "CREATE VIEW app.orders_invoker WITH (security_invoker = on) AS SELECT * FROM shop.orders",
    "GRANT SELECT ON app.orders_invoker TO PUBLIC",
    "CREATE TABLE app.ro (id bigint)", "GRANT SELECT ON app.ro TO PUBLIC",
    "CREATE RULE ro_fwd AS ON INSERT TO app.ro DO ALSO DELETE FROM shop.orders",
    "CREATE TABLE app.plain_feed (id bigint)", "GRANT INSERT ON app.plain_feed TO PUBLIC",
    "CREATE FUNCTION app.plain_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN DELETE FROM shop.orders; RETURN NEW; END $$",
    "CREATE TRIGGER plain_t AFTER INSERT ON app.plain_feed FOR EACH ROW EXECUTE FUNCTION app.plain_fn()",
)
ROUTED = [{"relation": "app.batches", "via": "foreign key action", "tables": ["shop.orders"]},
          {"relation": "app.feed", "via": "SECURITY DEFINER trigger app.feed_fn()", "tables": ["shop.orders"]},
          {"relation": "app.inbox", "via": "rewrite rule", "tables": ["shop.orders"]},
          {"relation": "app.orders_all", "via": "view", "tables": ["shop.orders"]},
          {"relation": "app.orders_mv", "via": "materialized view", "tables": ["shop.orders"]},
          {"relation": "app.orders_top", "via": "view", "tables": ["shop.orders"]}]


def test_w5_relations_that_reach_a_bound_table_are_routes_and_fail_the_rehearsal(pg) -> None:
    """Opus C-2 / Sol C#2 / Fable F1: with every probe refused and no privilege on the bound table, the caged role
    read and rewrote its rows through a PUBLIC view, a materialized view, a rewrite rule, an FK cascade and a
    SECURITY DEFINER trigger - and the rehearsal said ROLLED_BACK, exit 0, "its only door is the cage API"."""
    dsn = newdb(pg, "w5_routes", *SHOP, *ROUTES)
    effect = "DO $$ BEGIN {}; IF {} THEN RAISE EXCEPTION 'no effect'; END IF; END $$"
    live = {
        "SELECT count(*) FROM app.orders_all": "OK", "SELECT count(*) FROM app.orders_top": "OK",
        "SELECT count(*) FROM app.orders_mv": "OK",
        effect.format("DELETE FROM app.batches", "(SELECT count(*) FROM app.orders_all) <> 0"): "OK",
        effect.format("INSERT INTO app.inbox VALUES (7)", "(SELECT note FROM app.orders_all) IS DISTINCT FROM 'rule'"): "OK",
        effect.format("INSERT INTO app.feed VALUES (7)", "(SELECT note FROM app.orders_all) IS DISTINCT FROM 'trigger'"): "OK",
        "SELECT count(*) FROM app.orders_invoker": "42501", "INSERT INTO app.ro VALUES (7)": "42501",
        "INSERT INTO app.plain_feed VALUES (7)": "42501", "SELECT count(*) FROM shop.orders": "42501",
    }
    hook = caged_attempts("w5r_exec", *live)
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w5r", tables=("shop.orders",), _after_install=hook)
    r, d = rep["rehearsal"], rep["worst_case"]["direct_table_access"]
    assert hook.seen == live, hook.seen
    assert (r["refused"], r["total"]) == (14, 14) and r["privilege_check"]["tables"][0]["held"] == []
    assert r["privilege_check"]["relation_routes"] == ROUTED
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == GATE_ESCAPE_NOT_REFUSED and try_exit_code(rep) == EXIT_ERROR
    assert "w5r_exec reaches shop.orders through app.batches (foreign key action)" in r["failure"]["detail"]
    assert d["confined"] is False and d["tables_reached"] == ["shop.orders"] and d["relation_routes"] == ROUTED
    assert d["line"].startswith("DIRECT ACCESS on 1 bound table(s) (shop.orders): 6 relation route(s) around the cage: ")
    assert "6 RELATION ROUTE(S) AROUND THE CAGE" in card_summary_line(rep["worst_case"])
    assert sum("usable by the caged login, and reaches shop.orders" in w for w in rep["warnings"]) == 6
    assert r["catalog_identical"] is True and cage_roles_left(dsn, "w5r") == 0
    # The read-only X-ray finds the same routes from the catalog, as PUBLIC.
    ro = run_try(dsn, role_prefix="w5r", tables=("shop.orders",))["worst_case"]["direct_table_access"]
    assert ro["observed"] == "catalog (PUBLIC)" and ro["confined"] is False and ro["relation_routes"] == ROUTED

    # An inheritance parent is checked alone: SELECT / UPDATE on it reach the child (the compiler refuses such a
    # child as a bound table since W5, the route query still names the door).
    inh = newdb(pg, "w5_inherits", "CREATE TABLE public.base (id int, note text)",
                "CREATE TABLE public.child () INHERITS (public.base)", "GRANT SELECT, UPDATE ON public.base TO PUBLIC")
    with psycopg.connect(inh) as c:
        child = c.execute("SELECT 'public.child'::regclass::oid::bigint").fetchone()[0]
        routes = leak_test._relation_routes(c.cursor(row_factory=psycopg.rows.dict_row), "public",
                                            {child: "public.child"}, [("public", "child")])
    assert routes == [{"relation": "public.base", "via": "inheritance parent", "tables": ["public.child"]}]


def test_w5_public_maintain_on_a_bound_table_is_on_the_read_only_card(pg) -> None:
    """Opus C-3: on PostgreSQL 17+ a PUBLIC MAINTAIN grant lets every login take ACCESS EXCLUSIVE on the bound
    table. The rehearsal saw it; the read-only card said "no privilege on the bound tables"."""
    dsn = newdb(pg, "w5_maintain", *SHOP, "GRANT USAGE ON SCHEMA shop TO PUBLIC", "GRANT MAINTAIN ON shop.orders TO PUBLIC",
                "CREATE ROLE w5_nobody LOGIN PASSWORD 'w5_nobody_pw'")
    assert sqlstate(pg.dsn("w5_nobody", "w5_nobody_pw", "w5_maintain"),
                    "BEGIN", "LOCK TABLE shop.orders IN ACCESS EXCLUSIVE MODE", "ROLLBACK") == "OK"
    d = run_try(dsn, role_prefix="wmt")["worst_case"]["direct_table_access"]
    assert d["confined"] is False and d["public_grants"] == [{"table": "shop.orders", "privileges": ["MAINTAIN"]}]


def test_w5_the_replication_attribute_is_privileged_in_audit_and_in_the_xray(pg) -> None:
    """Fable F2: a REPLICATION role decodes every row change, whatever its table privileges; audit and the X-ray
    reported it exactly like a plain login."""
    dsn = newdb(pg, "w5_repl", "CREATE ROLE w5_repl_agent LOGIN REPLICATION PASSWORD 'w5_repl_pw'",
                "CREATE ROLE w5_cdc NOLOGIN REPLICATION", "CREATE ROLE w5_support LOGIN",
                "GRANT w5_cdc TO w5_support WITH INHERIT FALSE, SET TRUE", "CREATE ROLE w5_plain LOGIN PASSWORD 'w5_plain_pw'")
    assert sqlstate(pg.dsn("w5_plain", "w5_plain_pw", "w5_repl"), "SELECT pg_create_physical_replication_slot('w5_slot')") == "42501"
    assert sqlstate(pg.dsn("w5_repl_agent", "w5_repl_pw", "w5_repl"), "SELECT pg_create_physical_replication_slot('w5_slot')",
                    "SELECT pg_drop_replication_slot('w5_slot')") == "OK"
    a2 = rule(run_audit(dsn, roles=("w5_repl_agent", "w5_support", "w5_plain")), "A2_GRANT_EXPOSURE")
    assert a2.status == "WARN" and a2.findings["w5_repl_agent"]["privileged_attributes"] == {"replication": True}
    assert a2.findings["w5_support"]["set_role_escalations"] == [{"target_role": "w5_cdc", "privileged_attributes": ["replication"]}]
    assert a2.findings["w5_plain"]["privileged_attributes"] == {} and a2.findings["w5_plain"]["set_role_escalations"] == []
    rep = run_try(dsn, agent_role="w5_repl_agent")
    assert rep["before"]["replication"] is True and any("REPLICATION attribute" in w for w in rep["warnings"])
    plain = run_try(dsn, agent_role="w5_plain")
    assert plain["before"]["replication"] is False and not any("REPLICATION" in w for w in plain["warnings"])


def test_w5_lethal_trifecta_counts_free_text_read_through_the_email_mask() -> None:
    """Fable F3: the `email` mask returns everything after the first `@` verbatim - attacker text survives it."""
    def card(mask: str) -> dict[str, Any]:
        spec = parse_spec_dict({
            "spec": 1, "cage": {"role_prefix": "tke", "tenancy": "column", "tenant_type": "uuid"},
            "tables": {"contacts": {"schema": "public", "table": "contacts", "owner": "postgres", "tenant": "org_id",
                                    "key": ["org_id", "id"], "columns": {"org_id": "plain", "id": "plain", "contact_email": mask},
                                    "readers": {"get_contact": {"mode": "get"}}}},
            "pools": {"mail": {"kind": "outbox", "unit": "count", "window": "24h", "count": 10}},
            "verbs": {"send_email": {"kind": "outbox", "pool": "mail", "approval": {"mode": "auto"},
                                     "args": {"body": {"type": "text", "max_len": 200}}}}})
        tinfo = {"contacts": TableCatalogInfo(col_types={"org_id": "uuid", "id": "bigint", "contact_email": "text"},
                                              not_null=frozenset({"org_id", "id"}))}
        return build_worst_case_card(spec, table_info=tinfo)["lethal_trifecta"]

    tri = card("email")
    assert tri["fires"] is True and tri["untrusted_text_columns"] == ["public.contacts.contact_email"]
    assert card("last4") == {**card("last4"), "fires": False, "line": "lethal trifecta: clear — no free-text column is readable"}


def test_w5_another_sessions_temporary_objects_never_fail_a_clean_rehearsal(pg) -> None:
    """Fable F4: a concurrent session's temporary table with a key, a NOT NULL column or an index changed the
    policies / constraints / indexes sections of the fingerprint: a clean rehearsal ended FAILED (exit 2)."""
    dsn = newdb(pg, "w5_temp", *SHOP, "CREATE TABLE public.unrelated (x int)")
    others: list[psycopg.Connection] = []

    def other_session(*statements: str) -> Any:
        def hook(conn: psycopg.Connection) -> None:
            other = psycopg.connect(dsn, autocommit=True)
            others.append(other)  # stays open until after the post-rollback comparison
            for st in statements:
                other.execute(st)
        return hook

    try:
        rep = run_try(dsn, rehearse_mode=True, role_prefix="wtt", _after_install=other_session(
            "CREATE TEMP TABLE scratch_report (id int PRIMARY KEY, v text NOT NULL)", "CREATE INDEX ON scratch_report (v)",
            "CREATE TEMP TABLE checked (n int CHECK (n > 0))"))
        assert rep["rehearsal"]["outcome"] == "ROLLED_BACK" and rep["rehearsal"]["catalog_identical"] is True
        assert try_exit_code(rep) == EXIT_OK
        # A concurrent change to a real table still fails the verification.
        rep = run_try(dsn, rehearse_mode=True, role_prefix="wtt", _after_install=other_session("CREATE INDEX ON public.unrelated (x)"))
        assert rep["rehearsal"]["outcome"] == "FAILED" and rep["rehearsal"]["failure"]["gate"] == "POST_ROLLBACK_VERIFICATION"
    finally:
        for other in others:
            other.close()


def test_w5_set_role_identities_also_act_with_what_an_admin_option_can_grant_them(pg) -> None:
    """Neon C-01: the holder of an ADMIN OPTION can GRANT the taken role to ANY identity it can become - not only to
    itself. X-ray and audit merged takeovers into the login alone: a SET ROLE target with schema USAGE plus a taken
    role with the table privilege was reported as no reach. And the reverse: ownership in the merged group plus a
    filtered SELECT from another identity was reported as an RLS bypass nobody can perform."""
    dsn = newdb(pg, "w5_merge",
                # (1) reach: ops has USAGE, reader has the table privileges, the login holds ADMIN on reader.
                "CREATE ROLE w5m_login LOGIN NOINHERIT PASSWORD 'w5m_pw'", "CREATE ROLE w5m_ops NOLOGIN NOINHERIT",
                "CREATE ROLE w5m_reader NOLOGIN NOINHERIT", "GRANT w5m_ops TO w5m_login WITH INHERIT FALSE, SET TRUE",
                "GRANT w5m_reader TO w5m_login WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
                "CREATE SCHEMA vault", "GRANT USAGE ON SCHEMA vault TO w5m_ops",
                "CREATE TABLE vault.notes (id int PRIMARY KEY, body text)", "GRANT SELECT, INSERT ON vault.notes TO w5m_reader",
                # (2) no bypass: the table owner is already a member of ops, so it cannot be granted to ops (a loop).
                "CREATE ROLE w5u_login LOGIN NOINHERIT PASSWORD 'w5u_pw'", "CREATE ROLE w5u_ops NOLOGIN NOINHERIT",
                "CREATE ROLE w5u_owner NOLOGIN NOINHERIT", "GRANT w5u_ops TO w5u_login WITH INHERIT FALSE, SET TRUE",
                "GRANT w5u_owner TO w5u_login WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
                "GRANT w5u_ops TO w5u_owner WITH INHERIT FALSE, SET FALSE",
                "CREATE SCHEMA ledger", "GRANT USAGE ON SCHEMA ledger TO w5u_ops",
                "CREATE TABLE ledger.rows (id int PRIMARY KEY)", "ALTER TABLE ledger.rows OWNER TO w5u_owner",
                "ALTER TABLE ledger.rows ENABLE ROW LEVEL SECURITY", "CREATE POLICY none_visible ON ledger.rows USING (false)",
                "GRANT SELECT ON ledger.rows TO w5u_ops", "INSERT INTO ledger.rows VALUES (1)")
    login, other = pg.dsn("w5m_login", "w5m_pw", "w5_merge"), pg.dsn("w5u_login", "w5u_pw", "w5_merge")
    # PostgreSQL: today nothing, and the self-grant alone lacks USAGE; granting reader to ops first reads and writes.
    assert sqlstate(login, "SET ROLE w5m_ops", "SELECT * FROM vault.notes") == "42501"
    assert sqlstate(login, "BEGIN", "GRANT w5m_reader TO w5m_login WITH INHERIT TRUE", "SELECT * FROM vault.notes") == "42501"
    assert sqlstate(login, "BEGIN", "GRANT w5m_reader TO w5m_ops WITH INHERIT TRUE", "SET LOCAL ROLE w5m_ops",
                    "SELECT * FROM vault.notes", "INSERT INTO vault.notes VALUES (1, 'x')", "ROLLBACK") == "OK"
    # ... and the owner cannot be granted to ops: what ops reads stays filtered.
    assert sqlstate(other, "GRANT w5u_owner TO w5u_ops WITH INHERIT TRUE") == "0LP01"
    assert sqlstate(other, "SET ROLE w5u_ops", "DO $$ BEGIN IF (SELECT count(*) FROM ledger.rows) <> 0 THEN "
                                               "RAISE EXCEPTION 'unfiltered'; END IF; END $$") == "OK"

    before = run_try(dsn, agent_role="w5m_login")["before"]
    assert (before["tables_readable"], before["tables_writable"]) == (1, 1)
    before = run_try(dsn, agent_role="w5u_login")["before"]
    assert (before["tables_readable"], before["tables_rls_filtered"], before["tables_rls_bypassed"]) == (1, 1, 0)
    f = rule(run_audit(dsn, roles=("w5m_login",)), "A2_GRANT_EXPOSURE").findings["w5m_login"]
    assert "admin_option:set_role:w5m_ops" in f["identity_branches"]
    assert [(w["relation"], w["has_schema_usage"], "admin_option:set_role:w5m_ops" in w["via"]) for w in f["direct_writes"]] == [
        ("vault.notes", True, True)]


def test_w5_audit_never_lends_an_inherited_superuser_its_attribute(pg) -> None:
    """Sol C#7: SUPERUSER is checked on the active role. A login that INHERITs a superuser role (SET FALSE) gets
    that role's grants, not its blanket access - audit granted it every privilege, USAGE and EXECUTE."""
    dsn = newdb(pg, "w5_inh_super", "CREATE ROLE w5s_super NOLOGIN SUPERUSER", "CREATE ROLE w5s_agent LOGIN PASSWORD 'w5s_pw'",
                "GRANT w5s_super TO w5s_agent WITH INHERIT TRUE, SET FALSE", "CREATE ROLE w5s_other NOLOGIN",
                "CREATE SCHEMA private AUTHORIZATION w5s_other", "CREATE TABLE private.secrets (id int)",
                "ALTER TABLE private.secrets OWNER TO w5s_other",
                "CREATE FUNCTION private.peek() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'",
                "ALTER FUNCTION private.peek() OWNER TO w5s_other", "REVOKE EXECUTE ON FUNCTION private.peek() FROM PUBLIC")
    agent = pg.dsn("w5s_agent", "w5s_pw", "w5_inh_super")
    for st in ("SELECT * FROM private.secrets", "SET ROLE w5s_super", "SELECT private.peek()"):
        assert sqlstate(agent, st) == "42501", st
    rep = run_audit(dsn, roles=("w5s_agent",))
    f = rule(rep, "A2_GRANT_EXPOSURE").findings["w5s_agent"]
    assert f["reach"]["SELECT"] == 0 and f["direct_writes"] == [] and f["schema_create"] == [] and f["privileged_attributes"] == {}
    a1, a3 = rule(rep, "A1_RLS_POSTURE"), rule(rep, "A3_SECDEF_HYGIENE")
    assert a1.findings["tables_without_rls_high"] == [] and a1.findings["tables_without_rls_info"] == ["private.secrets"]
    assert [x["reachable_by"] for x in a3.findings["unsafe_definers"]] == [[]]


def test_w5_audit_ands_restrictive_policies_into_a_view_owners_broad_policy(pg) -> None:
    """Sol C#8: a permissive `USING (true)` for the view owner is not a bypass while a restrictive policy that applies
    to the owner still filters - PostgreSQL ANDs it in."""
    dsn = newdb(pg, "w5_restrictive", "CREATE ROLE w5p_owner NOLOGIN", "CREATE ROLE w5p_reader LOGIN PASSWORD 'w5p_pw'",
                "CREATE TABLE public.docs (id int, tenant text)", "ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY",
                "CREATE POLICY broad ON public.docs AS PERMISSIVE FOR SELECT TO w5p_owner USING (true)",
                "CREATE POLICY one_tenant ON public.docs AS RESTRICTIVE FOR SELECT TO PUBLIC USING (tenant = 'a')",
                "GRANT SELECT ON public.docs TO w5p_owner", "CREATE VIEW public.docs_v AS SELECT * FROM public.docs",
                "ALTER VIEW public.docs_v OWNER TO w5p_owner", "GRANT SELECT ON public.docs_v TO w5p_reader",
                "INSERT INTO public.docs VALUES (1, 'a'), (2, 'b')")
    reader = pg.dsn("w5p_reader", "w5p_pw", "w5_restrictive")
    assert q(reader, "SELECT count(*) FROM public.docs_v") == [(1,)]
    assert rule(run_audit(dsn, roles=("w5p_reader",)), "A1_RLS_POSTURE").findings["security_definer_views_bypassing_rls"] == []
    su(dsn, "DROP POLICY one_tenant ON public.docs")
    assert q(reader, "SELECT count(*) FROM public.docs_v") == [(2,)]
    views = rule(run_audit(dsn, roles=("w5p_reader",)), "A1_RLS_POSTURE").findings["security_definer_views_bypassing_rls"]
    assert [(v["view"], v["bypass_reasons"]) for v in views] == [("public.docs_v", {"public.docs": ["policy:broad"]})]


def test_w5_audit_reports_routine_settings_by_name_and_sees_schemas_of_out_of_scope_relations(pg) -> None:
    """Sol C#9: A3 copied a definer's whole `proconfig` - a custom setting holding an API key included - into CI
    JSON. Neon C-02: `--schema app` left the schema of a governed relation outside it out of the snapshot, so
    PUBLIC's USAGE there read as absent."""
    dsn = newdb(pg, "w5_a3_c02", "CREATE SCHEMA app", "CREATE TABLE app.t (id int)", "CREATE SCHEMA data",
                "GRANT USAGE ON SCHEMA data TO PUBLIC", "CREATE TABLE data.audit_log (id int)",
                "GRANT INSERT ON data.audit_log TO PUBLIC",
                "CREATE FUNCTION app.charge() RETURNS int LANGUAGE sql SECURITY DEFINER "
                "SET search_path = public SET pgcage_test.api_key = 'sk_live_w5_secret' AS 'SELECT 1'")
    rep = run_audit(dsn, schemas=("app",))
    unsafe = rule(rep, "A3_SECDEF_HYGIENE").findings["unsafe_definers"]
    assert [x["config"] for x in unsafe] == [["search_path=public", "pgcage_test.api_key"]]
    assert "sk_live_w5_secret" not in json.dumps(rep.to_json())
    writes = {w["relation"]: w for w in rule(rep, "A2_GRANT_EXPOSURE").findings["PUBLIC"]["direct_writes"]}
    assert writes["data.audit_log"]["has_schema_usage"] is True


def test_w5_witness_refuses_an_empty_argument_domain_and_replays_live_under_delegation(pg) -> None:
    """Sol C#5: a required e164 argument with max_len 7 admits no value - neither revision admits any request, so
    there is no difference to witness. Sol C#6: with [delegation] on, the static max_single check runs before the
    row guard (W5 Track 1), and each witness replays to exactly the predicted outcome."""
    def phone(max_len: int, limit: int) -> Any:
        return _refund_spec({"risk": {"lte": limit}}, verb_extra={"args": {
            "amount_cents": {"type": "int", "min": 1, "max": 100}, "phone": {"type": "format", "format": "e164", "max_len": max_len}}})

    # W7 (Sol A): the spec layer now refuses that empty domain itself (E.164 needs at least 8 characters).
    with pytest.raises(SpecError, match=r"max_len: must be integer in \[8, 256\]"):
        phone(7, 5)
    assert _cmp(phone(8, 5), phone(8, 9))["status"] == "EXACT"

    deleg = {"delegation": {"enabled": True, "max_depth": 2}}

    def spec(lo: int, max_single: int, risk: int, prefix: str = "cw") -> Any:
        return _refund_spec({"risk": {"eq": risk}}, prefix=prefix, top_extra=deleg, verb_extra={
            "args": {"amount_cents": {"type": "int", "min": lo, "max": 10}},
            "approval": {"mode": "threshold", "auto_max": 4, "max_single": max_single}})

    cages = {"old": _live_refund_cage(pg, "w5_wd_old", spec(1, 5, 0, "wdo")),
             "new": _live_refund_cage(pg, "w5_wd_new", spec(6, 10, 1, "wdn"))}
    v = compare_verb(spec(1, 5, 0), spec(6, 10, 1), "refund", cages["old"]["tinfo"], cages["new"]["tinfo"])
    witnesses = v["fresh_admission"]["witnesses"]
    assert [(w["set"], w["subject_row_values"], w["amount"], w["old_status"], w["new_status"]) for w in witnesses] == [
        ("new_only", {"risk": 1}, 6, "22023", "AWAITING_APPROVAL"), ("old_only", {"risk": 0}, 1, "APPROVED", "22023")]
    for n, w in enumerate(witnesses, 1):
        observed = {}
        for label, cage in cages.items():
            su(cage["dsn"], f"INSERT INTO public.invoices VALUES ({n}, 10, {w['subject_row_values']['risk']})")
            with psycopg.connect(cage["exec"], autocommit=True) as ex:
                observed[label] = replay_witness(ex, cage["tok"], "refund", f"op_w5_deleg_{n:03d}", {"id": str(n)}, w["args"])
        assert (observed["old"], observed["new"]) == (w["old_status"], w["new_status"]), (w, observed)


def test_w5_rehearsal_refuses_ddl_event_triggers_and_pins_targets_as_their_owner(pg, inst) -> None:
    """Sol C#1: an enabled DDL event trigger runs on the install's own DDL, and what it does outside the transaction
    (a sequence advance) survives the rollback. Sol C#3: a CREATEROLE installer with SET on the table owner but no
    table privilege could not pin the table, so its RLS flag could flip between the check and CREATE POLICY."""
    dsn = newdb(pg, "w5_evt", *SHOP, "CREATE SEQUENCE public.ddl_seen",
                "CREATE FUNCTION public.on_ddl() RETURNS event_trigger LANGUAGE plpgsql AS "
                "$$ BEGIN PERFORM pg_catalog.nextval('public.ddl_seen'); END $$",
                "CREATE EVENT TRIGGER w5_ddl_audit ON ddl_command_end EXECUTE FUNCTION public.on_ddl()")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="wev")
    r = rep["rehearsal"]
    assert r["outcome"] == "REFUSED" and r["refusal"]["gate"] == "EVENT_TRIGGER" and try_exit_code(rep) == EXIT_REFUSED
    assert r["refusal"]["event_triggers"] == ["w5_ddl_audit"] and "install_ms" not in r
    assert q(dsn, "SELECT is_called FROM public.ddl_seen") == [(False,)], "the trigger never fired"
    su(dsn, "ALTER EVENT TRIGGER w5_ddl_audit DISABLE")
    assert run_try(dsn, rehearse_mode=True, role_prefix="wev")["rehearsal"]["outcome"] == "ROLLED_BACK"

    newdb(pg, "w5_pin", *SHOP, "CREATE ROLE w5_tab_owner NOLOGIN", "ALTER SCHEMA shop OWNER TO w5_tab_owner",
          "ALTER TABLE shop.orders OWNER TO w5_tab_owner", "GRANT w5_tab_owner TO inst WITH INHERIT FALSE, SET TRUE",
          "GRANT CREATE ON DATABASE w5_pin TO inst")
    attempts: list[str] = []

    def enable_rls_elsewhere(conn: psycopg.Connection) -> None:
        attempts.append(sqlstate(pg.superuser_dsn("w5_pin"), "SET lock_timeout = '100ms'",
                                 "ALTER TABLE shop.orders ENABLE ROW LEVEL SECURITY"))

    rep = run_try(pg.dsn(inst[0], inst[1], "w5_pin"), rehearse_mode=True, role_prefix="wpn", _after_install=enable_rls_elsewhere)
    r = rep["rehearsal"]
    assert r["targets_pinned"] == {"pinned": ["shop.orders"], "unpinned": []}
    assert attempts == ["55P03"], "the owner's ACCESS SHARE pin keeps the RLS flag where it was checked"
    assert r["outcome"] == "ROLLED_BACK" and r["catalog_identical"] is True and cage_roles_left(pg.superuser_dsn("w5_pin"), "wpn") == 0
    assert q(pg.superuser_dsn("w5_pin"), "SELECT relrowsecurity FROM pg_class WHERE oid = 'shop.orders'::regclass") == [(False,)]


def test_w5_card_selects_the_single_tenant_sentinel_and_canonical_uuids() -> None:
    """Sol C#4: a single-tenant cage charges every operation to the sentinel tenant; with it paused, fresh submits are
    refused - the card still reported the unpaused default. A UUID tenant spelled in upper case missed its own row."""
    single = parse_spec_dict({"spec": 1, "cage": {"role_prefix": "wst", "tenancy": "single"},
                              "pools": {"payouts": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": 100, "count": 1000}},
                              "verbs": {"payout": _pay_verb("payouts", {"mode": "auto", "max_single": 100})}})
    paused = TenantLimits([{"tenant_id": "_", "pool": "payouts", "cap_units": None, "cap_count": None, "paused": True}])
    card = build_worst_case_card(single, tenant_limits=paused)
    assert card["subject"]["tenant"] == "_" and _pool(card)["paused"] is True and _pool(card)["ceiling_units"] == 0
    assert _pool(build_worst_case_card(single, tenant_limits=TenantLimits([])))["ceiling_units"] == 100

    org = "6f1c8a3e-0d4b-4c2a-9e7f-3b5d1a2c4e6f"
    uuid_spec = parse_spec_dict({"spec": 1, "cage": {"role_prefix": "wuu", "tenancy": "column", "tenant_type": "uuid"},
                                 "pools": {"payouts": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": 100, "count": 1000}},
                                 "verbs": {"payout": _pay_verb("payouts", {"mode": "auto", "max_single": 100})}})
    rows = TenantLimits([{"tenant_id": org, "pool": "payouts", "cap_units": 30, "cap_count": None, "paused": False}])
    card = build_worst_case_card(uuid_spec, tenant=org.upper(), tenant_limits=rows)
    assert card["subject"]["tenant"] == org and _pool(card)["ceiling_units"] == 30


def test_w5_a_refused_rehearsal_exports_statement_categories_never_session_text(pg) -> None:
    """Sol C#10: the refusal's `sessions` JSON carried the first tokens of another session's last query - an
    unquoted setting value there is a credential."""
    dsn = newdb(pg, "w5_sessions", *SHOP)
    with psycopg.connect(dsn, autocommit=True) as holder:
        holder.execute("BEGIN")
        holder.execute("LOCK TABLE shop.orders IN SHARE MODE")
        holder.execute("SET LOCAL pgcage_test.api_key=sk_live_w5_session_secret")
        rep = run_try(dsn, rehearse_mode=True, role_prefix="wss")
        holder.execute("ROLLBACK")
    r = rep["rehearsal"]
    assert r["outcome"] == "REFUSED" and r["refusal"]["gate"] == "CONCURRENT_DDL"
    assert [s["statement"] for s in r["refusal"]["sessions"]] == ["other"]
    assert "sk_live_w5_session_secret" not in json.dumps(rep, default=str)
    assert leak_test._statement_category("create  unique index x on shop.orders (id)") == "CREATE UNIQUE INDEX"

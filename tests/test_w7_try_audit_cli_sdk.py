"""W7R4 Track 2 (Domains C + D): `try` / rehearsal, audit, the legacy verifier, CI, the CLI, the runtime and the SDKs.

Every claim about PostgreSQL is checked against a live PostgreSQL 18.7 cluster: the database is made to do the thing a
report said it could not (or the reverse), and the tool's verdict is compared with it.
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import time
import tomllib
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote

import psycopg
import pytest

from pgcage import cli
from pgcage.audit import _is_unconditional_expr, run_audit
from pgcage.catalog import _called_names
from pgcage.error_codes import redact_secrets, sanitize_worker_error
from pgcage.gha_runner import _format_audit_rule_summary, run_ci
from pgcage.leak_test import (EXIT_ERROR, GATE_ESCAPE_NOT_REFUSED, _BARE_MAINT_RE, catalog_fingerprint, run_try,
                              try_exit_code)
from pgcage.pg_harness import SOCKET_PORT, EphemeralPostgres, create_ephemeral_pg
from pgcage.policy_witness import Unsupported, compare_verb, extract_fragment
from pgcage.tokens import new_token
from pgcage.v5_runtime import ActionWorker
from tests.test_v06_polyglot_pgbouncer import GO_DIR, TS_DIR, _postgres_canonical_args, _tool_env, ts_runner  # noqa: F401
from tests.test_v08_mcp_cli_parity import Cage, make_cage, run_cli
from tests.test_v08_try_witness_audit import (INVOICE_TINFO, JOURNAL_SCHEMA, JOURNAL_SPEC, SHOP, _refund_spec,
                                              caged_attempts, journal_roles, newdb, q, rule, spec_file, sqlstate, su)
from tests.test_w6_try_audit_cli_sdk import _one_tx, _tf_heredoc

pytestmark = pytest.mark.needs_pg

REPO = Path(__file__).resolve().parents[1]
VECTORS = json.loads((REPO / "conformance" / "vectors.json").read_text(encoding="utf-8"))
__all__ = ["journal_roles", "ts_runner"]  # fixtures imported from sibling modules


@pytest.fixture(scope="module")
def pg() -> Iterator[EphemeralPostgres]:
    with create_ephemeral_pg() as cluster:
        yield cluster


@pytest.fixture(scope="module")
def cage(pg: EphemeralPostgres, tmp_path_factory: pytest.TempPathFactory) -> Cage:
    """The examples/mcp-agent spec: delegation, a journal, override_max."""
    return make_cage(pg, tmp_path_factory.mktemp("w7d"), "w7d")


def _selftest() -> Any:
    spec = importlib.util.spec_from_file_location("w7_selftest", REPO / "examples" / "ci" / "selftest.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


# ==============================================================================================
# Domain C: try / rehearsal
# ==============================================================================================

DOORS = (
    "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
    "INSERT INTO shop.orders VALUES ('00000000-0000-0000-0000-000000000001', 1, 'paid', 'secret')",
    # An owner-only helper reached by name from a plpgsql definer.
    "CREATE FUNCTION app.helper() RETURNS bigint LANGUAGE sql STABLE AS 'SELECT count(*) FROM shop.orders'",
    "REVOKE EXECUTE ON FUNCTION app.helper() FROM PUBLIC",
    "CREATE FUNCTION app.door_helper() RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER "
    "SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN app.helper(); END $$",
    # A SQL-standard chain: recorded pg_proc -> pg_proc -> pg_class dependencies only.
    "CREATE FUNCTION app.helper2() RETURNS bigint LANGUAGE sql STABLE BEGIN ATOMIC SELECT count(*) FROM shop.orders; END",
    "REVOKE EXECUTE ON FUNCTION app.helper2() FROM PUBLIC",
    "CREATE FUNCTION app.door_chain() RETURNS bigint LANGUAGE sql SECURITY DEFINER "
    "SET search_path = pg_catalog, pg_temp BEGIN ATOMIC SELECT app.helper2(); END",
    # A view nobody but its owner may read.
    "CREATE VIEW app.v_orders AS SELECT org_id, id, note FROM shop.orders", "REVOKE ALL ON app.v_orders FROM PUBLIC",
    "CREATE FUNCTION app.door_view() RETURNS bigint LANGUAGE sql SECURITY DEFINER "
    "SET search_path = pg_catalog, pg_temp AS 'SELECT count(*) FROM app.v_orders'",
    # The reference after character 60 000.
    "CREATE FUNCTION app.door_long() RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER "
    "SET search_path = pg_catalog, pg_temp AS $$ BEGIN /* " + "x " * 30500 + " */ "
    "RETURN (SELECT count(*) FROM shop.orders); END $$",
    # Control: a definer that reaches nothing bound.
    "CREATE FUNCTION app.harmless() RETURNS int LANGUAGE sql SECURITY DEFINER "
    "SET search_path = pg_catalog, pg_temp AS 'SELECT 1'",
)
DOOR_EVIDENCE = {
    "app.door_helper()": {"shop.orders": "source text in app.helper()"},
    "app.door_chain()": {"shop.orders": "dependency in app.helper2()"},
    "app.door_view()": {"shop.orders": "source text through app.v_orders"},
    "app.door_long()": {"shop.orders": "source text"},
}


def test_c01_callable_definers_reach_bound_tables_through_helpers_views_and_long_bodies(pg: EphemeralPostgres) -> None:
    """3-way C-Sol #1 / C-Opus F1+F2 / C-Fable C-F1: a definer reaching the bound table through a helper (by name or by
    SQL-standard dependency), through a view, or past character 60 000 of its body left `confined: true`, exit 0."""
    dsn = newdb(pg, "w7c01", *SHOP, *DOORS)
    calls = [f"SELECT {door}" for door in DOOR_EVIDENCE]
    hook = caged_attempts("w7x_exec", *calls, "SELECT count(*) FROM shop.orders", "SELECT count(*) FROM app.v_orders")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w7x", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {**dict.fromkeys(calls, "OK"), "SELECT count(*) FROM shop.orders": "42501",
                         "SELECT count(*) FROM app.v_orders": "42501"}, "every door is open, every direct read shut"
    r = rep["rehearsal"]
    assert {d["routine"]: d["evidence"] for d in r["privilege_check"]["definers"]} == DOOR_EVIDENCE
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == GATE_ESCAPE_NOT_REFUSED and try_exit_code(rep) == EXIT_ERROR
    assert rep["worst_case"]["direct_table_access"]["confined"] is False
    ro = run_try(dsn, role_prefix="w7x", tables=("shop.orders",))["worst_case"]["direct_table_access"]
    assert {d["routine"]: d["evidence"] for d in ro["definer_routes"]} == DOOR_EVIDENCE

    su(dsn, "REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA app FROM PUBLIC")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w7x", tables=("shop.orders",))
    assert rep["rehearsal"]["outcome"] == "ROLLED_BACK" and try_exit_code(rep) == 0


def test_c04_view_dml_routes_need_an_updatable_view(pg: EphemeralPostgres) -> None:
    """C-Sol #3: `GRANT UPDATE` on an aggregate view (PostgreSQL refuses the UPDATE, 55000) was a route to the table."""
    dsn = newdb(pg, "w7c04", *SHOP, "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
                "CREATE VIEW app.v_count AS SELECT count(*) AS n FROM shop.orders", "REVOKE ALL ON app.v_count FROM PUBLIC",
                "GRANT UPDATE ON app.v_count TO PUBLIC")
    stmt = "UPDATE app.v_count SET n = 0"
    hook = caged_attempts("w7v_exec", stmt)
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w7v", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {stmt: "55000"} and rep["rehearsal"]["privilege_check"]["relation_routes"] == []
    assert rep["rehearsal"]["outcome"] == "ROLLED_BACK"
    # Control: an automatically updatable view with the same grant IS a route.
    su(dsn, "CREATE VIEW app.v_rows AS SELECT * FROM shop.orders", "REVOKE ALL ON app.v_rows FROM PUBLIC",
       "GRANT UPDATE (note) ON app.v_rows TO PUBLIC")
    routes = run_try(dsn, role_prefix="w7v", tables=("shop.orders",))["worst_case"]["direct_table_access"]["relation_routes"]
    assert routes == [{"relation": "app.v_rows", "via": "view", "tables": ["shop.orders"]}]


def test_c04_rollback_fingerprint_sees_view_and_sql_standard_bodies(pg: EphemeralPostgres) -> None:
    """C-Sol #4: replacing a view's definition, or a SQL-standard body, left the catalog fingerprint unchanged."""
    dsn = newdb(pg, "w7c04f", "CREATE VIEW public.v AS SELECT 1 AS n",
                "CREATE FUNCTION public.f() RETURNS int LANGUAGE sql RETURN 1")

    def fp() -> str:
        with psycopg.connect(dsn, autocommit=True) as conn:
            return catalog_fingerprint(conn)["sha256"]
    first = fp()
    su(dsn, "CREATE OR REPLACE VIEW public.v AS SELECT 2 AS n")
    second = fp()
    su(dsn, "CREATE OR REPLACE FUNCTION public.f() RETURNS int LANGUAGE sql RETURN 2")
    assert len({first, second, fp()}) == 3


def test_c04_an_emptied_journal_is_reported_as_possibly_empty(pg: EphemeralPostgres, journal_roles: None,
                                                              tmp_path: Path) -> None:
    """C-Sol #5: a journal whose postings were all deleted keeps its heap page; the X-ray said it could only FAIL."""
    dsn = newdb(pg, "w7c04j", *JOURNAL_SCHEMA)
    su(dsn, "INSERT INTO billing.refund_postings VALUES (gen_random_uuid(), 't', 's', 100, 1, 'ref-1')",
       "DELETE FROM billing.refund_postings")
    su(dsn, "ANALYZE billing.refund_postings")
    assert q(dsn, "SELECT pg_relation_size('billing.refund_postings') > 0, count(*) FROM billing.refund_postings") == [(True, 0)]
    ro = run_try(dsn, spec_path=spec_file(tmp_path, JOURNAL_SPEC))
    assert ro["journal"]["non_empty"] is None and ro["journal"]["bytes"] > 0
    warn = next(w for w in ro["warnings"] if w.startswith("journal billing.refund_postings"))
    assert "may not be empty" in warn and "if it holds one" in warn


def test_c02_xray_is_bounded_behind_uncommitted_ddl(pg: EphemeralPostgres) -> None:
    """C-Fable C-F2: the read-only X-ray waited forever (pinning its snapshot) behind an uncommitted ALTER TABLE."""
    dsn = newdb(pg, "w7c02", "CREATE SCHEMA shop", "CREATE TABLE shop.orders (org_id uuid NOT NULL, id bigint NOT NULL, "
                "status text NOT NULL DEFAULT 'new', PRIMARY KEY (org_id, id))")
    with psycopg.connect(dsn) as holder:
        holder.execute("ALTER TABLE shop.orders ADD COLUMN zzz int")
        t0 = time.monotonic()
        rep = run_try(dsn, role_prefix="w7t", tables=("shop.orders",))
        assert time.monotonic() - t0 < 20, "bounded by the 5 s lock wait, not by the DDL's transaction"
        audit = rep["not_changed_by_a_cage"]["audit"]
        assert any("posture audit unavailable" in w and "lock timeout" in w for w in audit["warnings"]), audit
        holder.rollback()
    assert not any("unavailable" in w for w in run_try(dsn, role_prefix="w7t", tables=("shop.orders",))
                   ["not_changed_by_a_cage"]["audit"]["warnings"])


def test_c03_a_wrong_principal_refusal_is_not_an_acl_refusal(pg: EphemeralPostgres) -> None:
    """C-Neon C-03: with EXECUTE leaked to the caged role, the two admin entrypoints raised their own WRONG_PRINCIPAL
    from inside their bodies (a rehearsal's session_user is the installer) and the probes counted as refused."""
    dsn = newdb(pg, "w7c03", *SHOP)

    def leak(conn: psycopg.Connection) -> None:
        conn.execute("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA pgcage_api TO PUBLIC")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w7p", tables=("shop.orders",), _after_install=leak)
    probes = {p["probe"]: p for p in rep["rehearsal"]["probes"]}
    for label in ("raise its own cap", "mint itself a key"):
        assert probes[label]["sqlstate"] == "42501:WRONG_PRINCIPAL" and probes[label]["refused"] is False
    assert rep["rehearsal"]["outcome"] == "FAILED" and try_exit_code(rep) == EXIT_ERROR
    clean = run_try(dsn, rehearse_mode=True, role_prefix="w7p", tables=("shop.orders",))["rehearsal"]
    assert clean["outcome"] == "ROLLED_BACK"
    assert {p["probe"]: p["sqlstate"] for p in clean["probes"]}["mint itself a key"] == "42501"


def test_c05_routine_scanners_are_linear() -> None:
    """C-Opus F3: `_CALL_RE` was quadratic (a 120 000-character hex blob stalled audit for hours) and `_BARE_MAINT_RE`
    cubic. Every adversarial 100 KB body scans in well under 50 ms; the names found are unchanged."""
    assert _called_names('foo(1), "Bar""x" (2), a.b(3), x_y$z (4), 1abc(5) "" (6) plain') == {"foo", 'Bar"x', "b", "x_y$z", "abc"}
    for body in ("deadbeef" * 12_500, "a" * 100_000, '"' * 100_001, '"x""' * 25_000, "a " * 50_000, "(" * 100_000):
        t0 = time.perf_counter()
        _called_names(body)
        assert (time.perf_counter() - t0) < 0.05, len(body)
    for stmt, hit in (("ANALYZE", True), ("vacuum full verbose (x);", True), ("vacuum fullx", False), ("analyze t", False)):
        assert bool(_BARE_MAINT_RE.match(stmt)) is hit, stmt
    for stmt in ("analyze" + " " * 100_000 + "x", "vacuum" + " full" * 20_000 + " x"):
        t0 = time.perf_counter()
        assert not _BARE_MAINT_RE.match(stmt)
        assert (time.perf_counter() - t0) < 0.05


def test_c05_the_catalog_snapshot_cannot_idle_forever(pg: EphemeralPostgres, monkeypatch: pytest.MonkeyPatch) -> None:
    """C-Opus F3: the snapshot transaction set no idle_in_transaction_session_timeout."""
    import pgcage.catalog as catalog_mod
    seen: list[str] = []
    real = catalog_mod._capture

    def capture(conn: psycopg.Connection, *a: Any, **kw: Any) -> Any:
        seen.append(conn.execute("SELECT current_setting('idle_in_transaction_session_timeout')").fetchone()["current_setting"])
        return real(conn, *a, **kw)
    monkeypatch.setattr(catalog_mod, "_capture", capture)
    catalog_mod.snapshot(newdb(pg, "w7c05"))
    assert seen == ["1min"]


# ==============================================================================================
# Domain C: audit
# ==============================================================================================

def test_c06_audit_sees_pg_maintain_and_maintain_on_matviews(pg: EphemeralPostgres) -> None:
    """C-Neon C-01 + C-Sol #8: pg_maintain was no privileged role, its blanket reach outside --schema was never fetched,
    and MAINTAIN on a materialized view was no elevated capability: A2 said OK."""
    dsn = newdb(pg, "w7c06", "CREATE ROLE w7m_owner NOLOGIN", "CREATE ROLE w7m_agent LOGIN PASSWORD 'w7m_pw'",
                "CREATE ROLE w7m_mv LOGIN PASSWORD 'w7m_pw'",
                "CREATE SCHEMA finance AUTHORIZATION w7m_owner", "CREATE SCHEMA app_api AUTHORIZATION w7m_owner",
                "GRANT USAGE ON SCHEMA app_api TO w7m_agent, w7m_mv",
                "CREATE TABLE finance.ledger (id bigint PRIMARY KEY, amount bigint)",
                "ALTER TABLE finance.ledger OWNER TO w7m_owner",
                "CREATE MATERIALIZED VIEW app_api.ledger_mv AS SELECT 1 AS id",
                "ALTER MATERIALIZED VIEW app_api.ledger_mv OWNER TO w7m_owner",
                "GRANT pg_maintain TO w7m_agent", "GRANT MAINTAIN ON app_api.ledger_mv TO w7m_mv")
    # pg_maintain implies no schema USAGE: a bare VACUUM maintains every table it reaches all the same.
    assert sqlstate(pg.dsn("w7m_agent", "w7m_pw", "w7c06"), "VACUUM") == "OK"
    assert q(dsn, "SELECT last_vacuum IS NOT NULL FROM pg_stat_user_tables WHERE relid = 'finance.ledger'::regclass") == [(True,)]
    assert sqlstate(pg.dsn("w7m_mv", "w7m_pw", "w7c06"), "REFRESH MATERIALIZED VIEW app_api.ledger_mv") == "OK"
    try:
        a2 = rule(run_audit(dsn, roles=("w7m_agent", "w7m_mv"), schemas=("app_api",)), "A2_GRANT_EXPOSURE")
    finally:
        su(dsn, "REVOKE pg_maintain FROM w7m_agent")  # cluster-wide: every cage lock here refuses such a holder
    agent, mv = a2.findings["w7m_agent"], a2.findings["w7m_mv"]
    assert agent["privileged_attributes"].get("pg_maintain") is True
    assert "finance.ledger" in {c["relation"] for c in agent["elevated_table_capabilities"]}
    assert [(c["relation"], c["privileges"]) for c in mv["elevated_table_capabilities"]] == [("app_api.ledger_mv", ["MAINTAIN"])]
    assert a2.status == "WARN"


def test_c06_audit_counts_sequence_writes(pg: EphemeralPostgres) -> None:
    """C-Neon C-04: USAGE / UPDATE on a sequence (setval() breaks every INSERT) never made A2 warn or reach the summary."""
    dsn = newdb(pg, "w7c06s", "CREATE ROLE w7s_reader LOGIN PASSWORD 'w7s_pw'", "CREATE SCHEMA app",
                "GRANT USAGE ON SCHEMA app TO PUBLIC",
                "CREATE TABLE app.orders (id bigserial PRIMARY KEY, total bigint NOT NULL)",
                "GRANT USAGE, UPDATE ON SEQUENCE app.orders_id_seq TO PUBLIC",
                "ALTER DEFAULT PRIVILEGES IN SCHEMA app GRANT USAGE ON SEQUENCES TO w7s_reader")
    assert sqlstate(pg.dsn("w7s_reader", "w7s_pw", "w7c06s"), "SELECT setval('app.orders_id_seq', 42)") == "OK"
    a2 = rule(run_audit(dsn, roles=("w7s_reader",), schemas=("app",)), "A2_GRANT_EXPOSURE")
    assert a2.status == "WARN" and a2.findings["PUBLIC"]["sequence_usage_or_update"] == ["app.orders_id_seq"]
    assert a2.summary["PUBLIC"]["sequence_writes"] == 1 and a2.summary["w7s_reader"]["sequence_writes"] >= 2
    assert len(a2.findings["w7s_reader"]["default_acl_sequence_writes"]) == 1
    assert "sequence-writes 1" in _format_audit_rule_summary("A2_GRANT_EXPOSURE", a2.summary)


def test_c06_trigger_functions_are_never_rpc_reachable(pg: EphemeralPostgres) -> None:
    """C-Neon C-05: an audited role was listed as able to call a SECURITY DEFINER trigger / event-trigger function
    (PostgreSQL refuses: 0A000), and an event-trigger function was not `trigger_only`."""
    dsn = newdb(pg, "w7c06t", "CREATE ROLE w7t_agent LOGIN PASSWORD 'w7t_pw'",
                "CREATE FUNCTION public.audit_trig() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER "
                "AS $$ BEGIN RETURN NEW; END $$",
                "CREATE FUNCTION public.audit_evt() RETURNS event_trigger LANGUAGE plpgsql SECURITY DEFINER "
                "AS $$ BEGIN END $$")
    assert sqlstate(pg.dsn("w7t_agent", "w7t_pw", "w7c06t"), "SELECT public.audit_trig()") == "0A000"
    a3 = rule(run_audit(dsn, roles=("w7t_agent",), schemas=("public",)), "A3_SECDEF_HYGIENE")
    rows = {r["routine"]: r for r in a3.findings["unsafe_definers"]}
    # W16 CD-2: a trigger function is still never callable, but PUBLIC (EXECUTE + database TEMPORARY) may attach it to
    # a temporary table of its own, so it runs as its owner. W17 CD-2a: so may the audited role (PUBLIC's EXECUTE,
    # schema USAGE and database TEMPORARY), which is listed too; an event-trigger function stays superuser-only.
    assert {k: (v["reachable_by"], v["trigger_only"]) for k, v in rows.items()} == {
        "public.audit_trig()": (["w7t_agent"], False), "public.audit_evt()": ([], True)}
    assert [(r["routine"], r["public_reachable"], r["reachable_by"]) for r in a3.findings["rpc_exposed_definers"]] == [
        ("public.audit_trig()", True, ["w7t_agent"])]


def test_c06_tautological_policies_are_unconditional(pg: EphemeralPostgres) -> None:
    """C-Fable C-F3: `org = ... OR true` admits every row; A1 said OK and unconditional_policies = 0."""
    folds = {"true": True, "(1 = 1)": True, "(true AND true)": True, "(NOT false)": True, "((id IS NULL) OR true)": True,
             "((org = current_setting('app.org'::text, true)) OR true)": True, "(true OR (x = 1))": True,
             "(NOT (NOT true))": True, "(org = current_setting('app.org'::text, true))": False, "(x AND true)": False,
             "(NOT true)": False, "(x = 'a OR true'::text)": False, "(\"or\" = 1 OR false)": False, "(1 = 2)": False,
             "CASE WHEN (a OR true) THEN false ELSE false END": False, "(coalesce(x, true))": False,
             "(a BETWEEN true AND true)": False, "('unterminated": False}
    assert {e: _is_unconditional_expr(e) for e in folds} == folds
    dsn = newdb(pg, "w7c06p", "CREATE ROLE w7p_reader LOGIN PASSWORD 'w7p_pw'",
                "CREATE TABLE public.customers (id int PRIMARY KEY, org text NOT NULL, ssn text NOT NULL)",
                "INSERT INTO public.customers VALUES (1, 'orgA', '111'), (2, 'orgB', '222')",
                "ALTER TABLE public.customers ENABLE ROW LEVEL SECURITY", "GRANT SELECT ON public.customers TO w7p_reader",
                "CREATE POLICY tenant_scope ON public.customers FOR SELECT TO w7p_reader "
                "USING (org = current_setting('app.org', true) OR true)")
    assert q(pg.dsn("w7p_reader", "w7p_pw", "w7c06p"), "SELECT count(*) FROM public.customers") == [(2,)]
    a1 = rule(run_audit(dsn, roles=("w7p_reader",)), "A1_RLS_POSTURE")
    assert a1.status == "WARN" and a1.summary["unconditional_policies"] == 1


# ==============================================================================================
# Domain C: legacy verifier, Terraform, witness, redaction, CI
# ==============================================================================================



def test_c08_terraform_window_refuses_a_missing_installer(pg: EphemeralPostgres) -> None:
    """C-Sol #2: a renamed installer (same OID, every membership kept) left no row under its old name, and the window
    hook reported `closed`."""
    open_list = '${join(", ", [for owner in local.owner_set_open : "\'${owner}\'"])}'
    closed_list = '${join(", ", [for owner in local.owner_set_closed : "\'${owner}\'"])}'
    su_dsn = pg.superuser_dsn("postgres")
    su(su_dsn, "CREATE ROLE w7tf_installer LOGIN", "CREATE ROLE w7tf_owner NOLOGIN",
       "GRANT w7tf_owner TO w7tf_installer WITH INHERIT FALSE, SET TRUE",
       "ALTER ROLE w7tf_installer RENAME TO w7tf_renamed")

    def window(installer: str) -> str:
        return _tf_heredoc("owner_set_window_sql", {open_list: "", closed_list: "'w7tf_owner'",
                                                    "${local.installer_role}": installer})
    assert q(su_dsn, "SELECT pg_has_role('w7tf_renamed', 'w7tf_owner', 'SET')") == [(True,)]
    assert _one_tx(su_dsn, window("w7tf_installer")) == "P0001", "closure must not be confirmed"
    assert _one_tx(su_dsn, window("w7tf_renamed")) == "OK"
    assert q(su_dsn, "SELECT pg_has_role('w7tf_renamed', 'w7tf_owner', 'SET')") == [(False,)]


def test_c09_the_witness_refuses_amounts_above_override_max() -> None:
    """C-Neon C-06 + C-Sol #6: admission clamps the pool cap to override_max (P0402 above it), and the witness
    predicted APPROVED for such an amount (an EXACT LOOSENED verdict that no replay can reproduce)."""
    pools = lambda om: {"pools": {"refunds": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": 400,  # noqa: E731
                                              "count": 100, "override_max": om}}}
    approval = lambda ms: {"approval": {"mode": "auto", "max_single": ms},  # noqa: E731
                           "args": {"amount_cents": {"type": "int", "min": 1, "max": 1000}}}
    old = _refund_spec(None, verb_extra=approval(500), top_extra=pools(500))
    new = _refund_spec(None, verb_extra=approval(1000), top_extra=pools(500))
    extract_fragment(old, "refund", INVOICE_TINFO)
    with pytest.raises(Unsupported, match="override_max"):
        extract_fragment(new, "refund", INVOICE_TINFO)
    res = compare_verb(old, new, "refund", INVOICE_TINFO, INVOICE_TINFO)
    assert res["status"] == "UNSUPPORTED" and "override_max" in json.dumps(res)
    roomy = _refund_spec(None, verb_extra=approval(1000), top_extra=pools(1000))
    assert compare_verb(old, roomy, "refund", INVOICE_TINFO, INVOICE_TINFO)["status"] == "UNSUPPORTED"
    extract_fragment(roomy, "refund", INVOICE_TINFO)  # override_max at the largest amount clips nothing


def test_c10_redaction_handles_doubled_quotes_and_colon_credentials() -> None:
    """C-Neon C-07: `password='abc''tail'` leaked `tail`, `Bearer id:secret` leaked the secret."""
    for text, gone in (("OPTIONS (password='abc''mySecret99')", "mySecret99"),
                       ("HTTP 401: Bearer key12345:mySecret99", "mySecret99"),
                       ("HTTP 401: Bearer app:mySecret99", "mySecret99"),
                       ('password="abc""def99xyz" user=u', "def99xyz")):
        for out in (redact_secrets(text), sanitize_worker_error(text)):
            assert gone not in out and "<redacted>" in out, out
    assert redact_secrets("token expired: retry") == "token expired: retry", "prose stays prose"
    assert redact_secrets("password='' user=x").endswith("> user=x"), "an empty value ends at its closing quote"


def test_c11_ci_never_writes_over_its_own_inputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    """C-Sol #9: `--json-out` naming the lock (or the spec) replaced the verified lock with the report."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pgcage.lock.json").write_text('{"format": "x"}\n', encoding="utf-8")
    (tmp_path / "pgcage.toml").write_text("spec = 1\n", encoding="utf-8")
    for dest, spec in (("pgcage.lock.json", None), ("./pgcage.lock.json", None), ("pgcage.toml", "pgcage.toml")):
        rc = run_ci(mode="check", dsn="postgresql://nobody@127.0.0.1:1/x", lock_file="pgcage.lock.json",
                    spec_file=spec, json_out=dest, env={}, print_summary=False)
        assert rc == 2 and "names the same file as" in capsys.readouterr().err
    assert (tmp_path / "pgcage.lock.json").read_text(encoding="utf-8") == '{"format": "x"}\n'
    assert (tmp_path / "pgcage.toml").read_text(encoding="utf-8") == "spec = 1\n"


def test_c11_selftest_recognizes_its_unmarked_cage_roles() -> None:
    """C-Sol #10: interrupted between the install's COMMIT and the marking pass, the self-test refused to reset its
    own cage roles. They carry the ADMIN membership PostgreSQL gave the marked CI installer that created them."""
    with create_ephemeral_pg() as own:  # the bootstrap role names are cluster-wide
        _selftest_roles(own)


def _selftest_roles(pg: EphemeralPostgres) -> None:
    st = _selftest()
    su(pg.superuser_dsn("postgres"), f"CREATE ROLE {st.INSTALLER} LOGIN CREATEROLE",
       f"COMMENT ON ROLE {st.INSTALLER} IS '{st.BOOTSTRAP_MARKER}'",
       "CREATE ROLE w7st_owner NOLOGIN", f"GRANT w7st_owner TO {st.INSTALLER} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
       "CREATE ROLE w7sf_owner NOLOGIN")
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as conn:
        assert st.server_problem(conn, "w7_selftest_db", "w7st") is None
        assert "were not created by this self-test" in st.server_problem(conn, "w7_selftest_db", "w7sf")
        conn.execute(f"COMMENT ON ROLE {st.INSTALLER} IS NULL")  # an unmarked installer proves nothing
        assert "were not created by this self-test" in st.server_problem(conn, "w7_selftest_db", "w7st")


# ==============================================================================================
# Domain D: runtime worker, CLI
# ==============================================================================================

def _reclaimable(cage: Cage, tenant: str, invoice: str, op: str, *, receipt: bool) -> tuple[str, dict[str, Any]]:
    """A refund claimed by a worker that died (optionally after committing its projection receipt), lease expired."""
    tok = cage.mint_root(tenant, delegable=False)
    sub = cage.client("exec").submit(tok, "refund_invoice", op, subject={"id": invoice},
                                     args={"amount_cents": 100, "reason": "w7"})
    worker = cage.client("worker")
    while (item := worker.claim("refund_invoice", lease_seconds=30)) is not None and item["action_uid"] != sub["action_uid"]:
        worker.fail(item["action_uid"], int(item["claim_generation"]), "drain", permanent=True)
    assert item is not None
    if receipt:
        with psycopg.connect(cage.projector_dsn) as conn:
            conn.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
            tup = conn.execute("SELECT pgcage_api.projection_tuple_v1(%s::uuid)", (sub["action_uid"],)).fetchone()[0]
            conn.execute("SELECT pgcage_api.record_projection_v1(%s::uuid, %s::int4, 're_w7')",
                         (sub["action_uid"], int(item["claim_generation"])))
            conn.execute(psycopg.sql.SQL("INSERT INTO {}.refund_journal (action_uid, tenant_id, subject_key, amount_cents, "
                                         "claim_generation, provider_ref) VALUES (%s, %s, %s, %s, %s, 're_w7')").format(
                psycopg.sql.Identifier(f"{cage.prefix}_ledger")),
                (sub["action_uid"], tup["tenant_id"], tup["subject_key"], tup["amount"], int(item["claim_generation"])))
            conn.commit()
    cage.q("UPDATE pgcage.actions SET claimed_until = clock_timestamp() - interval '5 seconds' WHERE action_uid = %s",
           (sub["action_uid"],))
    return sub["action_uid"], sub


def test_d12_a_reclaimed_claim_is_decided_before_the_recheck(cage: Cage) -> None:
    """D-Neon D-01 + D-Sol D1: a pause landing between `claim_v1` and `recheck_v1` sent a receipt-backed reclaimed
    refund to RECONCILE_REQUIRED (Go and TypeScript finish it), and bounced one with no recovery handler back to the
    queue instead of failing it closed."""
    admin = cage.client("admin")
    for tenant, invoice, receipt, want_result, want_status in (("echo", "1005", True, "EXECUTED", "EXECUTED"),
                                                                ("fox", "1006", False, "RECONCILE_REQUIRED",
                                                                 "RECONCILE_REQUIRED")):
        uid, _ = _reclaimable(cage, tenant, invoice, f"w7d12_{tenant}_0001", receipt=receipt)
        worker = ActionWorker(cage.dsn("worker"), {"refund_invoice": lambda it: pytest.fail("handler re-run")})
        real_claim = worker.client.claim

        def claim_then_pause(verb: str, *, _t: str = tenant, _claim: Any = real_claim, **kw: Any) -> Any:
            item = _claim(verb, **kw)
            admin.set_tenant_limits(_t, "money_out", paused=True, reason="w7 pause after the claim")
            return item
        worker.client.claim = claim_then_pause  # type: ignore[method-assign]
        try:
            res = worker.run_once("refund_invoice")
        finally:
            admin.set_tenant_limits(tenant, "money_out", paused=False, reason="w7")
        assert res is not None and res["action_uid"] == uid and res["result"] == want_result, res
        assert cage.q("SELECT status FROM pgcage.actions WHERE action_uid = %s", (uid,)) == [(want_status,)]


def _subprocess_cli(args: list[str], stdout_path: Path, env_extra: dict[str, str] | None = None) -> tuple[int, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PGCAGE_", "PG")) or k.startswith("PGCAGE_PG")}
    env.update(PYTHONPATH=str(REPO / "src"), **(env_extra or {}))
    with stdout_path.open("w", encoding="utf-8") as out:
        proc = subprocess.run([sys.executable, "-m", "pgcage", *args], stdout=out, stderr=subprocess.PIPE, text=True,
                              env=env, cwd=stdout_path.parent, timeout=300)
    return proc.returncode, proc.stderr


def test_d13_stdout_carries_exactly_the_artifact(pg: EphemeralPostgres, cage: Cage, tmp_path: Path,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    """4-way D-Neon D-05 / D-Sol D8 / D-Opus D-1 / D-Fable D-2: `--json-out /dev/stdout` and `-o /dev/stdout` shared
    stdout with the human report and "Wrote ..." prose, and `_write_out` reopened /dev/stdout with O_TRUNC (under
    `> file` the prose overwrote the JSON)."""
    dsn = newdb(pg, "w7d13", *SHOP)
    for args, parse in ((["audit", "--dsn", dsn, "--json-out", "/dev/stdout"], json.loads),
                        (["try", "--dsn", dsn, "--tables", "shop.orders", "--role-prefix", "w7o", "--json-out", "-"], json.loads),
                        (["check", "--dsn", cage.su, "--spec", str(cage.spec_path), "--lock", "lock.json",
                          "--json-out", "/dev/stdout"], json.loads),
                        (["lock", "--dsn", cage.su, "--spec", str(cage.spec_path), "-o", "/dev/stdout"], json.loads),
                        (["init", "--preset", "saas_support", "-o", "/dev/stdout"], tomllib.loads)):
        if args[0] == "check":
            rc, err = _subprocess_cli(["lock", "--dsn", cage.su, "--spec", str(cage.spec_path), "-o", "lock.json"],
                                      tmp_path / "ignored.txt")
            assert rc == 0, err[-2000:]
        out = tmp_path / f"{args[0]}.out"
        rc, err = _subprocess_cli(args, out)
        assert rc in (0, 1), err[-2000:]
        doc = parse(out.read_text(encoding="utf-8"))  # the WHOLE file is one document
        assert doc and "\x1b[" not in out.read_text(encoding="utf-8"), args[0]
        assert err.strip(), f"{args[0]}: the human output went to stderr"
    # A second document on stdout is refused before any work.
    code, _, err = run_cli(capsys, "plan", "--spec", str(cage.spec_path), "--descriptor-out", "/dev/stdout")
    assert "would both write to stdout" in str(code), (code, err)
    code, _, _ = run_cli(capsys, "migrate", "--from-lock", "x.json", "--spec", str(cage.spec_path),
                         "--descriptor-out", "/dev/stdout")
    assert "would both write to stdout" in str(code)


def test_d14_cli_engine_and_flag_guards(cage: Cage, tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                        monkeypatch: pytest.MonkeyPatch) -> None:
    """`--pin-args VERB` without `=` is refused, `--pin-subject` honours `--caveats` scopes,
    and a non-list caveat scope is refused cleanly."""
    for name in list(os.environ):
        if name.startswith(("PGCAGE_", "PG")) and not name.startswith("PGCAGE_PG"):
            monkeypatch.delenv(name, raising=False)

    parent = tmp_path / "parent.token"
    parent.write_text(cage.mint_root("golf") + "\n", encoding="utf-8")
    parent.chmod(0o600)
    base = ("delegate", "--dsn", cage.dsn("exec"), "--parent-token-file", str(parent), "--spec", str(cage.spec_path))
    code, _, _ = run_cli(capsys, *base, "--pin-args", "refund_invoice")
    assert "--pin-args must look like VERB=" in str(code)
    code, _, _ = run_cli(capsys, *base, "--pin-subject", "invoices=1|t:4:golf|i8:4:1007", "--caveats", '{"scopes": 123}')
    assert "'scopes' must be a list of strings" in str(code)
    code, out, err = run_cli(capsys, *base, "--caveats", '{"scopes": ["verb:refund_invoice"]}', "--pin-subject", "id=1007")
    assert code == 0, (code, err)
    bounds = json.loads(out)["effective_bounds"]
    assert bounds["pinned_binding"] == "invoices" and bounds["scopes"] == ["verb:refund_invoice"]


def test_d14_an_uncertain_cli_mint_names_its_grant(cage: Cage, tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    """D-Sol D3: a delegation whose COMMIT reply was lost ended with a generic error: the possibly-live child grant had
    no digest to look up or revoke. Here the server really ends the session between the mint and its COMMIT."""
    import pgcage.v5_runtime as rt
    parent = tmp_path / "parent.token"
    parent.write_text(cage.mint_root("hotel") + "\n", encoding="utf-8")
    parent.chmod(0o600)
    real = rt.PgCageV1Client.delegate

    def session_ends_before_commit(self: Any, *a: Any, verify: Any = None, **kw: Any) -> Any:
        def then_terminate(reply: Any) -> None:
            if verify is not None:
                verify(reply)
            cage.q("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = %s "
                   "AND state = 'idle in transaction'", (f"{cage.prefix}_exec",))
        return real(self, *a, verify=then_terminate, **kw)
    monkeypatch.setattr(rt.PgCageV1Client, "delegate", session_ends_before_commit)
    code, out, _ = run_cli(capsys, "delegate", "--dsn", cage.dsn("exec"), "--parent-token-file", str(parent),
                           "--scopes", "verb:refund_invoice")
    text = str(code)
    assert out == "" and "the grant outcome is unknown" in text and "pgcage revoke --grant-sha256" in text, text
    sha = text.split("grant_sha256 ", 1)[1].split(" ", 1)[0]
    assert len(sha) == 64 and int(sha, 16) >= 0


def test_d15_go_example_refuses_empty_pins_and_vectors_agree(cage: Cage) -> None:
    """D-Fable D-1 + D-Neon D-03: `codec.args.negative_zero` was `-0.0` (Python and PostgreSQL refused it; TypeScript
    and Go accepted it); Go's empty string pins are now sent and refused (live: TestExampleAgentAndWorkerFlow)."""
    vec = next(v for v in VECTORS["vectors"] if v["id"] == "codec.args.negative_zero")
    assert type(vec["args"]["n"]) is int, "an integer token: Python's int, IEEE -0 in TypeScript and Go"
    with psycopg.connect(cage.su, autocommit=True) as conn:
        assert _postgres_canonical_args(conn, VECTORS["canonicalization_spec"], vec) == vec["expect"]["canonical"]
    assert cage.q("SELECT pgcage._arg_int('{\"n\": -0}'::jsonb, 'n', -10, 10)") == [(0,)]
    with pytest.raises(psycopg.Error) as exc:
        cage.q("SELECT pgcage._arg_int('{\"n\": -0.0}'::jsonb, 'n', -10, 10)")
    assert exc.value.sqlstate == "22023"
    res = subprocess.run(["go", "test", "-count=1", "-run", "TestCanonicalArgsVectors|TestDelegationCaveatsKeep", "./..."],
                         cwd=GO_DIR, env=_tool_env(), capture_output=True, text=True, timeout=600)
    assert res.returncode == 0, res.stdout + res.stderr


def test_d15_typescript_submit_is_lossless_and_pool_waits_are_not_unknown_outcomes(
        pg: EphemeralPostgres, ts_runner: Path, tmp_path_factory: pytest.TempPathFactory) -> None:  # noqa: F811
    """D-Sol D5 / D6: `budget_cap_units` of 2^53 + 1 came back as 2^53 through node-postgres' jsonb parser, and a local
    pool acquisition timeout (nothing sent) was reported as GrantOutcomeUnknownError."""
    wide = make_cage(pg, tmp_path_factory.mktemp("w7u"), "w7u", override_max=None)
    wide.client("admin").set_tenant_limits("acme", "money_out", cap_units=9007199254740993, reason="w7")
    tok = wide.mint_root("acme")
    script = TS_DIR / "dist" / "w7_wide_and_pool.mjs"
    script.write_text(
        'import pg from "pg";\n'
        'import { agentSubmitRefund } from "./agent_and_worker.js";\n'
        'import { delegate, GrantOutcomeUnknownError } from "./grants.js";\n'
        "const e = process.env;\n"
        "const pool = new pg.Pool({ connectionString: e.W7_DSN, max: 1, connectionTimeoutMillis: 300 });\n"
        "const res = await agentSubmitRefund(pool, e.W7_TOKEN, 'w7_wide_op_0001', '1001', 100, 'w7 wide');\n"
        "const out = { status: res.status, cap_type: typeof res.budget_cap_units, cap: String(res.budget_cap_units) };\n"
        "const held = await pool.connect();\n"
        "try { await delegate(pool, e.W7_TOKEN, { scopes: ['verb:refund_invoice'] }); out.pool = 'SENT'; }\n"
        "catch (err) { out.pool = err instanceof GrantOutcomeUnknownError ? 'UNKNOWN' : 'NOT_SENT'; }\n"
        "held.release(); await pool.end();\n"
        "console.log(JSON.stringify(out));\n", encoding="utf-8")
    pw = wide.pw.exec  # type: ignore[union-attr]
    dsn = (f"postgres://{quote(f'{wide.prefix}_exec', safe='')}:{quote(pw, safe='')}@/{wide.db}"
           f"?host={quote(str(pg.sock_dir), safe='/')}&port={SOCKET_PORT}")
    try:
        res = subprocess.run(["node", str(script)], cwd=TS_DIR, env={**_tool_env(), "W7_DSN": dsn, "W7_TOKEN": tok},
                             capture_output=True, text=True, timeout=120)
    finally:
        script.unlink()
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout) == {"status": "APPROVED", "cap_type": "bigint", "cap": "9007199254740993",
                                      "pool": "NOT_SENT"}
    assert json.loads((TS_DIR / "package.json").read_text(encoding="utf-8"))["engines"]["node"] == ">=22"


# ==============================================================================================
# Domain D: playground, MCP demo, demo / verify-sandbox signals
# ==============================================================================================

@pytest.fixture(scope="module")
def engine() -> Iterator[Any]:
    from pgcage.playground import PlaygroundEngine
    eng = PlaygroundEngine.start()
    try:
        yield eng
    finally:
        eng.close()


def test_d14_playground_heist_stops_waiting_when_its_deadline_passes(engine: Any) -> None:
    """D-Sol D10: after the 15-minute approval window the refund left the decision queue, and Lab 1 still said WAITING."""
    engine.run_full_heist()
    uid = engine.snapshot_state()["heist"]["frozen_action_uid"]
    assert uid is not None
    engine._superuser_exec("UPDATE pgcage.actions SET expires_at = clock_timestamp() - interval '1 second' "
                           "WHERE action_uid = %s", (uid,))
    snap = engine.snapshot_state()
    step = next(s for s in snap["heist"]["steps"] if s["id"] == "finance_approval")
    assert snap["heist"]["frozen_action_uid"] is None and step["result"]["sqlstate"] == "EXPIRED"
    assert all(p["action_uid"] != uid for p in snap["pending_approvals"])


def test_d14_mcp_demo_tracks_a_committed_install_whose_cli_then_failed(tmp_path: Path) -> None:
    """D-Sol D11: the install committed, the CLI then failed (descriptor publication), and cleanup never uninstalled
    the cage. The failure after a real install is injected at the subprocess boundary."""
    spec = importlib.util.spec_from_file_location("w7_demo", REPO / "examples" / "mcp-agent" / "demo.py")
    demo = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(demo)
    with create_ephemeral_pg() as own:
        _demo_install_then_fail(demo, own.superuser_dsn("postgres"), tmp_path)


def _demo_install_then_fail(demo: Any, dsn: str, tmp_path: Path) -> None:
    run = demo.Demo(dsn, tmp_path, server_version="18", quiet=True)
    real_cli = run.cli

    def cli_failing_after_install(*argv: str, **kw: Any) -> Any:
        proc = real_cli(*argv, **kw)
        if argv[0] == "install":
            raise RuntimeError("pgcage install exited 1: could not publish the descriptor")
        return proc
    run.cli = cli_failing_after_install
    with pytest.raises(RuntimeError, match="publish the descriptor"):
        run.bootstrap()
    assert ("cage", run.prefix) in run.created
    run.cli = real_cli
    assert run.cleanup_database() == []
    assert q(dsn, "SELECT count(*) FROM pg_roles WHERE rolname LIKE %s", (f"{run.prefix}\\_%",)) == [(0,)]



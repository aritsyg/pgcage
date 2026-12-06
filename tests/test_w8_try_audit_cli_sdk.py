"""W8R5 Track 2 (Domains C + D): `try` / rehearsal, audit, redaction, CI, Terraform, the CLI, the runtime and the SDKs.

Every claim about PostgreSQL is checked against a live PostgreSQL 18.7 cluster: the database is made to do the thing a
report said it could, and the tool's verdict is compared with it.
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote

import psycopg
import pytest

from pgcage import cli
from pgcage.audit import _is_unconditional_expr, run_audit
from pgcage.catalog import _called_names
from pgcage.error_codes import redact_secrets, sanitize_worker_error
from pgcage.gha_runner import _makedirs_anchored
from pgcage.leak_test import EXIT_ERROR, GATE_ESCAPE_NOT_REFUSED, _names_target, catalog_fingerprint, run_try, try_exit_code
from pgcage.pg_harness import SOCKET_PORT, EphemeralPostgres, create_ephemeral_pg
from pgcage.policy_witness import _representative_arg
from pgcage.spec import ArgSpec
from pgcage.tokens import new_token
from pgcage.v5_runtime import ActionWorker, PgCageV1Client
from tests.test_v06_polyglot_pgbouncer import TS_DIR, _tool_env, ts_runner  # noqa: F401
from tests.test_v08_mcp_cli_parity import Cage, make_cage, run_cli, spec_toml
from tests.test_v08_try_witness_audit import SHOP, caged_attempts, newdb, q, rule, su
from tests.test_w6_try_audit_cli_sdk import _one_tx, _tf_heredoc
from tests.test_w7_try_audit_cli_sdk import _reclaimable, _subprocess_cli

pytestmark = pytest.mark.needs_pg

REPO = Path(__file__).resolve().parents[1]
__all__ = ["ts_runner"]  # fixture imported from a sibling module


@pytest.fixture(scope="module")
def pg() -> Iterator[EphemeralPostgres]:
    with create_ephemeral_pg() as cluster:
        yield cluster


@pytest.fixture(scope="module")
def cage(pg: EphemeralPostgres, tmp_path_factory: pytest.TempPathFactory) -> Cage:
    """The examples/mcp-agent spec: delegation, a journal, override_max."""
    return make_cage(pg, tmp_path_factory.mktemp("w8d"), "w8d")


def _definers(rep: dict[str, Any]) -> dict[str, Any]:
    return {d["routine"]: d["evidence"] for d in rep["rehearsal"]["privilege_check"]["definers"]}


# ==============================================================================================
# Domain C: try / rehearsal
# ==============================================================================================

ORDER_ROW = "INSERT INTO shop.orders VALUES ('00000000-0000-0000-0000-000000000001', 1, 'paid', 'secret')"


def test_c01_an_aggregate_over_a_definer_support_function_is_a_route(pg: EphemeralPostgres) -> None:
    """C-Opus F1: PostgreSQL checks EXECUTE on the aggregate only; its SECURITY DEFINER transition function, revoked from
    PUBLIC, still runs as its owner. `try --rehearse` said `confined: true` and audit A3 counted 0 reachable definers."""
    dsn = newdb(pg, "w8c01", *SHOP, ORDER_ROW, "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
                "CREATE FUNCTION app.agg_sf(acc bigint, x int) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER AS "
                "$$ BEGIN UPDATE shop.orders SET note = 'agg'; RETURN coalesce(acc, 0) + x; END $$",
                "REVOKE EXECUTE ON FUNCTION app.agg_sf(bigint, int) FROM PUBLIC",
                "CREATE AGGREGATE app.innocent(int) (sfunc = app.agg_sf, stype = bigint)")
    call = "SELECT app.innocent(1)"
    hook = caged_attempts("w8a_exec", call, "UPDATE shop.orders SET note = 'x'")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w8a", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {call: "OK", "UPDATE shop.orders SET note = 'x'": "42501"}, "the aggregate is a door"
    assert _definers(rep) == {"app.agg_sf(bigint,integer)": {"shop.orders": "source text"}}
    assert rep["rehearsal"]["outcome"] == "FAILED" and rep["rehearsal"]["failure"]["gate"] == GATE_ESCAPE_NOT_REFUSED
    assert try_exit_code(rep) == EXIT_ERROR and rep["worst_case"]["direct_table_access"]["confined"] is False
    ro = run_try(dsn, role_prefix="w8a", tables=("shop.orders",))["worst_case"]["direct_table_access"]
    assert [d["routine"] for d in ro["definer_routes"]] == ["app.agg_sf(bigint,integer)"]
    a3 = rule(run_audit(dsn, schemas=("app",)), "A3_SECDEF_HYGIENE")
    assert a3.summary["reachable_by_public_or_audited_role"] == 1 and a3.summary["rpc_exposed_definers"] == 1
    assert a3.findings["rpc_exposed_definers"][0]["routine"] == "app.agg_sf(bigint,integer)"
    su(dsn, "REVOKE EXECUTE ON FUNCTION app.innocent(int) FROM PUBLIC")
    assert run_try(dsn, rehearse_mode=True, role_prefix="w8a", tables=("shop.orders",))["rehearsal"]["outcome"] == "ROLLED_BACK"


CLOSURE = (
    *SHOP, ORDER_ROW, "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
    # definer -> private table -> INVOKER trigger (runs as the definer's owner) -> bound table
    "CREATE TABLE app.events (kind text)",
    "CREATE FUNCTION app.events_sync() RETURNS trigger LANGUAGE plpgsql AS "
    "$$ BEGIN UPDATE shop.orders SET note = NEW.kind; RETURN NEW; END $$",
    "CREATE TRIGGER sync AFTER INSERT ON app.events FOR EACH ROW EXECUTE FUNCTION app.events_sync()",
    "CREATE FUNCTION app.log_event(k text) RETURNS void LANGUAGE sql SECURITY DEFINER "
    "SET search_path = pg_catalog, pg_temp AS 'INSERT INTO app.events VALUES (k)'",
    # PUBLIC-writable t1 -> definer trigger -> private t2 -> definer trigger -> bound table
    "CREATE TABLE app.t1 (v text)", "CREATE TABLE app.t2 (v text)", "GRANT INSERT ON app.t1 TO PUBLIC",
    "CREATE FUNCTION app.t2_fn() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp "
    "AS $$ BEGIN DELETE FROM shop.orders; RETURN NEW; END $$",
    "CREATE TRIGGER t2_tg AFTER INSERT ON app.t2 FOR EACH ROW EXECUTE FUNCTION app.t2_fn()",
    "CREATE FUNCTION app.t1_fn() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp "
    "AS $$ BEGIN INSERT INTO app.t2 VALUES (NEW.v); RETURN NEW; END $$",
    "CREATE TRIGGER t1_tg AFTER INSERT ON app.t1 FOR EACH ROW EXECUTE FUNCTION app.t1_fn()",
    # a readable view calls a definer in a schema PUBLIC cannot use: stored by OID, EXECUTE is all that is checked
    "CREATE SCHEMA priv", "REVOKE ALL ON SCHEMA priv FROM PUBLIC",
    "CREATE FUNCTION priv.peek() RETURNS bigint LANGUAGE sql STABLE SECURITY DEFINER "
    "SET search_path = pg_catalog, pg_temp AS 'SELECT count(*) FROM shop.orders'",
    "CREATE VIEW app.v_peek AS SELECT priv.peek() AS n", "GRANT SELECT ON app.v_peek TO PUBLIC",
    # `"` in string literals and a comment between a helper's name and `(` hid the call
    "CREATE FUNCTION app.h2() RETURNS bigint LANGUAGE sql STABLE AS 'SELECT count(*) FROM shop.orders'",
    "REVOKE EXECUTE ON FUNCTION app.h2() FROM PUBLIC",
    "CREATE FUNCTION app.door_quoted() RETURNS text LANGUAGE plpgsql SECURITY DEFINER "
    "SET search_path = pg_catalog, pg_temp AS $$ DECLARE c text; BEGIN c := pg_catalog.replace('a', '\"', ''); "
    "PERFORM app.h2 /* \" */ (); RETURN pg_catalog.replace(c, '\"', ''); END $$",
)
CLOSURE_DEFINERS = {
    "app.log_event(text)": {"shop.orders": "source text in app.events_sync()"},
    "priv.peek()": {"shop.orders": "source text"},
    "app.door_quoted()": {"shop.orders": "source text in app.h2()"},
    # W16 CD-2: PUBLIC may EXECUTE the chain's trigger definers and attach them to a temporary table of its own.
    "app.t1_fn()": {"shop.orders": "source text in app.t2_fn()"},
    "app.t2_fn()": {"shop.orders": "source text"},
}


def test_c02_trigger_chains_view_calls_and_quoted_helper_calls_are_routes(pg: EphemeralPostgres) -> None:
    """4-way C-Sol #1 / C-Opus F2 / C-Neon C-02 / C-Fable C-F1, and C-Sol #2 / C-Neon C-01: a definer writing a table
    whose trigger writes the binding, a chain of definer triggers, a view calling a definer in an unusable schema, and a
    helper call hidden by `"` in literals or a comment before `(` all left `confined: true`."""
    dsn = newdb(pg, "w8c02", *CLOSURE)
    calls = ["SELECT app.log_event('pwned')", "INSERT INTO app.t1 VALUES ('x')", "SELECT n FROM app.v_peek",
             "SELECT app.door_quoted()"]
    hook = caged_attempts("w8b_exec", *calls, "SELECT priv.peek()", "SELECT count(*) FROM shop.orders")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w8b", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {**dict.fromkeys(calls, "OK"), "SELECT priv.peek()": "42501",
                         "SELECT count(*) FROM shop.orders": "42501"}, "every door is open, the direct ones shut"
    assert _definers(rep) == CLOSURE_DEFINERS
    routes = rep["rehearsal"]["privilege_check"]["relation_routes"]
    assert {"relation": "app.t1", "via": "SECURITY DEFINER trigger app.t1_fn()", "tables": ["shop.orders"]} in routes
    assert rep["rehearsal"]["outcome"] == "FAILED" and try_exit_code(rep) == EXIT_ERROR
    ro = run_try(dsn, role_prefix="w8b", tables=("shop.orders",))["worst_case"]["direct_table_access"]
    assert {d["routine"]: d["evidence"] for d in ro["definer_routes"]} == CLOSURE_DEFINERS
    # Control: with the private table's trigger disabled, the definer that writes it reaches nothing.
    su(dsn, "ALTER TABLE app.events DISABLE TRIGGER sync")
    ro = run_try(dsn, role_prefix="w8b", tables=("shop.orders",))["worst_case"]["direct_table_access"]
    assert "app.log_event(text)" not in {d["routine"] for d in ro["definer_routes"]}


def test_c02_partition_insert_and_truncate_reach_a_partition_trigger(pg: EphemeralPostgres) -> None:
    """C-Neon C-03: INSERT / TRUNCATE on a partitioned parent check only the parent and fire the partition's triggers;
    the inheritance edge carried neither."""
    dsn = newdb(pg, "w8c02p", *SHOP, ORDER_ROW, "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
                "CREATE TABLE app.ev (id int) PARTITION BY RANGE (id)",
                "CREATE TABLE app.ev_p1 PARTITION OF app.ev FOR VALUES FROM (0) TO (1000)",
                "CREATE FUNCTION app.ev_fn() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER "
                "SET search_path = pg_catalog, pg_temp AS $$ BEGIN UPDATE shop.orders SET note = 'ev'; RETURN NULL; END $$",
                "CREATE TRIGGER ev_ins AFTER INSERT ON app.ev_p1 FOR EACH ROW EXECUTE FUNCTION app.ev_fn()",
                "CREATE TRIGGER ev_trunc BEFORE TRUNCATE ON app.ev_p1 FOR EACH STATEMENT EXECUTE FUNCTION app.ev_fn()")
    want = {"relation": "app.ev", "via": "inheritance parent", "tables": ["shop.orders"]}
    for grant, stmt in (("INSERT", "INSERT INTO app.ev VALUES (1)"), ("TRUNCATE", "TRUNCATE app.ev")):
        su(dsn, "REVOKE ALL ON app.ev FROM PUBLIC", f"GRANT {grant} ON app.ev TO PUBLIC")
        hook = caged_attempts("w8p_exec", stmt)
        rep = run_try(dsn, rehearse_mode=True, role_prefix="w8p", tables=("shop.orders",), _after_install=hook)
        assert hook.seen == {stmt: "OK"}, "PostgreSQL checks only the parent"
        assert rep["rehearsal"]["privilege_check"]["relation_routes"] == [want], grant
        assert rep["rehearsal"]["outcome"] == "FAILED"


def test_c03_called_names_reads_lexed_sql() -> None:
    """C-Sol #2 + C-Neon C-01: a `"` inside a literal or comment swallowed every later call, and a comment between a
    name and `(` hid it. Dynamic SQL in literals and dollar bodies is still read; scanning stays linear."""
    body = ("c := replace(p, '\"', ''); -- strip \"quotes\"\nPERFORM public.apply_refund(1); "
            "PERFORM helper /* c */ (2); x := replace(c, '\"', ''); EXECUTE 'SELECT dyn(1)'; "
            "EXECUTE $q$ SELECT \"Quoted\"(1) $q$; /* nested /* x( */ y( */ RETURN fin(3);")
    assert _called_names(body) == {"replace", "apply_refund", "helper", "dyn", "Quoted", "fin"}
    for adversarial in ("'" * 100_001, "/*" * 50_000, "$a$" * 33_000, "'\"" * 50_000):
        t0 = time.perf_counter()
        _called_names(adversarial)
        assert time.perf_counter() - t0 < 0.5, len(adversarial)


def test_c04_names_target_is_linear() -> None:
    """3-way C-Sol #7 / C-Opus F3 / C-Fable C-F2: `_QUALIFIER_RE.search(head)` over the whole prefix was quadratic: a
    120 KB body planted by any function author stalled `pgcage try` for minutes. Results are unchanged."""
    for body in ("a" * 120_000 + "!.orders", "x" * 30_000 + " q.orders" * 40, " q.orders" * 13_000,
                 ' "q" . orders' * 9_000):
        t0 = time.perf_counter()
        _names_target(body, [("app", "orders")])
        assert time.perf_counter() - t0 < 0.05, len(body)
    cases = {"shop.orders": True, "other.orders": False, '"shop" . "orders"': True, "orders": True, "reorders_x": False,
             '"Sh""op".orders': False, "x.SHOP.orders": True, 'db."shop"."orders"': True, '"other".orders': False}
    assert {t: _names_target(t, [("shop", "orders")]) for t in cases} == cases
    assert _names_target('"Sh""op".orders', [('Sh"op', "orders")])


def test_c05_rollback_fingerprint_sees_rules_and_is_bounded(pg: EphemeralPostgres) -> None:
    """C-Sol #5 + #6: disabling a rewrite rule left the fingerprint unchanged, and the standalone (post-rollback)
    fingerprint waited forever behind an uncommitted ALTER TABLE."""
    dsn = newdb(pg, "w8c05", "CREATE TABLE public.t (id int DEFAULT 1)", "CREATE TABLE public.log (id int)",
                "CREATE RULE r AS ON INSERT TO public.t DO ALSO INSERT INTO public.log VALUES (NEW.id)")

    def fp() -> str:
        with psycopg.connect(dsn, autocommit=True) as conn:
            return catalog_fingerprint(conn)["sha256"]
    first = fp()
    su(dsn, "ALTER TABLE public.t DISABLE RULE r")
    assert fp() != first
    with psycopg.connect(dsn) as holder:
        holder.execute("ALTER TABLE public.t ADD COLUMN zzz int")
        t0 = time.monotonic()
        with pytest.raises(psycopg.errors.LockNotAvailable):
            fp()
        assert time.monotonic() - t0 < 12
        holder.rollback()


# ==============================================================================================
# Domain C: audit, redaction, witness, CI, Terraform
# ==============================================================================================

def test_c06_rls_fold_spaced_literals_constant_comparisons_and_deep_nesting() -> None:
    """C-Neon C-04 + C-Fable C-F3 + C-Opus obs: a spaced literal defeated the token-coverage check, constant
    comparisons never folded, and 500 nested NOTs raised RecursionError (audit and ci exited with no report)."""
    folds = {"((status = 'in progress'::text) OR true)": True, '(("tenant id" = CURRENT_USER) OR true)': True,
             "((created_at > '2025-01-01 00:00:00+00'::timestamp with time zone) OR true)": True,
             "(true = true)": True, "(NOT (1 = 2))": True, "(1 <> 2)": True, "(2 > 1)": True, "(1.0 = 1.0)": True,
             "(1 = 2)": False, "(true = 1)": False, "(status = 'a OR true'::text)": False, "(NOT (x OR true))": False}
    assert {e: _is_unconditional_expr(e) for e in folds} == folds
    deep = "(tenant = 1)"
    for _ in range(500):
        deep = f"(NOT (NOT {deep}))"
    assert _is_unconditional_expr(deep) is False
    assert _is_unconditional_expr("(NOT " * 501 + "false" + ")" * 501) is True, "an odd number of NOTs"
    assert _is_unconditional_expr("(x OR " * 500 + "true" + ")" * 500) is False, "too deep to classify, never a crash"


def test_c06_view_bypass_needs_the_owner_to_read_the_base(pg: EphemeralPostgres) -> None:
    """C-Sol #8: a BYPASSRLS view owner that lost SELECT on the base table cannot read it (42501), and A1 still
    reported the view as bypassing RLS."""
    dsn = newdb(pg, "w8c06v", "CREATE ROLE w8v_owner BYPASSRLS", "CREATE ROLE w8v_reader LOGIN PASSWORD 'w8v_pw'",
                "CREATE TABLE public.secrets (id int, org text)", "INSERT INTO public.secrets VALUES (1, 'a'), (2, 'b')",
                "ALTER TABLE public.secrets ENABLE ROW LEVEL SECURITY",
                "CREATE POLICY own ON public.secrets USING (org = current_user)",
                "GRANT SELECT ON public.secrets TO w8v_owner, w8v_reader",
                "CREATE VIEW public.v_secrets AS SELECT * FROM public.secrets",
                "ALTER VIEW public.v_secrets OWNER TO w8v_owner", "GRANT SELECT ON public.v_secrets TO w8v_reader")
    reader = pg.dsn("w8v_reader", "w8v_pw", "w8c06v")

    def bypassing() -> int:
        return rule(run_audit(dsn, roles=("w8v_reader",)), "A1_RLS_POSTURE").summary["security_definer_views_bypassing_rls"]
    assert q(reader, "SELECT count(*) FROM public.v_secrets") == [(2,)] and bypassing() == 1
    su(dsn, "REVOKE SELECT ON public.secrets FROM w8v_owner")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        q(reader, "SELECT count(*) FROM public.v_secrets")
    assert bypassing() == 0


def test_c07_redaction_of_nested_json_quotes_and_rfc7617_basic() -> None:
    """C-Sol #3 + C-Neon C-05: `\\\\\\"` (a literal quote inside JSON inside a JSON string) ended the value early and
    leaked its tail; `Basic :secret` and `Basic user::secret` leaked the password."""
    bs = "\\"
    nested = '{"payload": "{' + bs + '"password' + bs + '": ' + bs + '"abc' + bs * 3 + '"tailSecret' + bs + '"}"}'
    for text, gone in ((nested, "tailSecret"), ("upstream rejected Basic :mysecret12", "mysecret12"),
                       ("upstream rejected Basic longuser::mysecret12", "mysecret12"), ("Basic bob::mysecret12", "mysecret12")):
        for out in (redact_secrets(text), sanitize_worker_error(text)):
            assert gone not in out and "<redacted>" in out, out
    assert redact_secrets("Basic reason: denied") == "Basic reason: denied", "a trailing colon is prose"


def test_c09_ci_creates_directories_through_no_follow_descriptors(tmp_path: Path) -> None:
    """C-Sol #10: a path-based `os.makedirs` followed a workspace component swapped for a symlink out of the workspace."""
    _makedirs_anchored("json-out", str(tmp_path / "a" / "b" / "c"))
    assert (tmp_path / "a" / "b" / "c").is_dir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (tmp_path / "ws").mkdir()
    (tmp_path / "ws" / "link").symlink_to(outside)
    with pytest.raises(ValueError, match="not a plain directory"):
        _makedirs_anchored("json-out", str(tmp_path / "ws" / "link" / "x"))
    assert list(outside.iterdir()) == []


def test_c09_witness_holds_an_enum_at_its_shortest_member() -> None:
    """C-Sol #9: the first enum member decided whether a request fit the 8 KiB envelope."""
    assert _representative_arg(ArgSpec("kind", "enum", values=("x" * 64, "a", "bb"))) == (True, "a")


def test_c08_terraform_exec_transaction_timeout_and_a_strict_window_close(pg: EphemeralPostgres) -> None:
    """C-Neon C-06: no PG 17+ `transaction_timeout` on `_exec`. C-Opus obs: ADMIN on an owner passed as "closed".
    C-Sol #4: an owner renamed while the window was open, its name reused, kept the installer's SET grant."""
    su_dsn = newdb(pg, "w8c08", "CREATE ROLE w8tf_exec LOGIN", "CREATE ROLE w8tf_installer LOGIN",
                   "CREATE ROLE w8tf_owner NOLOGIN", "CREATE ROLE w8tf_o2 NOLOGIN")
    assert _one_tx(su_dsn, _tf_heredoc("exec_transaction_timeout_sql", {"${local.role_prefix}": "w8tf"})) == "OK"
    assert q(su_dsn, "SELECT 'transaction_timeout=15s' = ANY (rolconfig) FROM pg_roles WHERE rolname = 'w8tf_exec'") == [(True,)]
    open_list = '${join(", ", [for owner in local.owner_set_open : "\'${owner}\'"])}'
    closed_list = '${join(", ", [for owner in local.owner_set_closed : "\'${owner}\'"])}'

    def close(*owners: str) -> str:
        return _one_tx(su_dsn, _tf_heredoc("owner_set_window_sql", {
            open_list: "", closed_list: ", ".join(f"'{o}'" for o in owners), "${local.installer_role}": "w8tf_installer"}))
    su(su_dsn, "GRANT w8tf_owner TO w8tf_installer WITH ADMIN TRUE, INHERIT FALSE, SET FALSE")
    assert close("w8tf_owner") == "P0001", "one self-GRANT away from SET ROLE"
    su(su_dsn, "REVOKE w8tf_owner FROM w8tf_installer")
    assert close("w8tf_owner") == "OK"
    su(su_dsn, "GRANT w8tf_o2 TO w8tf_installer WITH INHERIT FALSE, SET TRUE",
       "ALTER ROLE w8tf_o2 RENAME TO w8tf_o2_old", "CREATE ROLE w8tf_o2 NOLOGIN")

    def destroy(owner: str) -> str:  # terraform_data.owner_set's destroy-time REVOKE
        return _one_tx(su_dsn, _tf_heredoc("PGCAGE_SQL", {"${self.triggers_replace.owner}": owner,
                                                          "${self.triggers_replace.installer_role}": "w8tf_installer"}))
    assert destroy("w8tf_o2") == "P0001", "a REVOKE on the reused name would only warn"
    assert q(su_dsn, "SELECT pg_has_role('w8tf_installer', 'w8tf_o2_old', 'SET')") == [(True,)]
    su(su_dsn, "REVOKE w8tf_o2_old FROM w8tf_installer", "GRANT w8tf_o2 TO w8tf_installer WITH INHERIT FALSE, SET TRUE")
    assert destroy("w8tf_o2") == "OK" and close("w8tf_o2") == "OK"
    assert q(su_dsn, "SELECT pg_has_role('w8tf_installer', r, 'MEMBER') FROM unnest('{w8tf_o2,w8tf_o2_old}'::name[]) r") \
        == [(False,), (False,)]


# ==============================================================================================
# Domain D: CLI
# ==============================================================================================

def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith(("PGCAGE_", "PG")) and not name.startswith("PGCAGE_PG"):
            monkeypatch.delenv(name, raising=False)




def test_d15_stdout_destinations(pg: EphemeralPostgres, tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                 monkeypatch: pytest.MonkeyPatch) -> None:
    """D-Sol #6 + D-Neon D-02 + D-Opus: `install` / `migrate --apply --descriptor-out -` wrote a literal `./-` file and
    left stdout empty (`/dev/stdout` failed the symlink check), `ci --json-out -` did the same, and `--token-out -`
    put a bearer token in a file named `-`."""
    fresh = make_cage(pg, tmp_path, "w8i", install=False)
    env = {"PGCAGE_ADMIN_DSN": fresh.su}
    rc, err = _subprocess_cli(["install", "--spec", str(fresh.spec_path), "--secrets-dir", str(tmp_path / "sec"),
                               "--descriptor-out", "-"], tmp_path / "install.json", env)
    assert rc == 0, err[-2000:]
    installed = json.loads((tmp_path / "install.json").read_text(encoding="utf-8"))
    rc, err = _subprocess_cli(["lock", "--dsn", fresh.su, "--spec", str(fresh.spec_path), "-o", "lock.json"],
                              tmp_path / "lock.out")
    assert rc == 0, err[-2000:]
    tighter = tmp_path / "tighter.toml"
    tighter.write_text(spec_toml("w8i", cap=40000), encoding="utf-8")
    rc, err = _subprocess_cli(["migrate", "--from-lock", "lock.json", "--spec", str(tighter), "--apply",
                               "--descriptor-out", "/dev/stdout"], tmp_path / "migrate.json", env)
    assert rc == 0, err[-2000:]
    migrated = json.loads((tmp_path / "migrate.json").read_text(encoding="utf-8"))
    assert migrated != installed and "Applied migration" in err
    assert not (tmp_path / "-").exists()

    _clean_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    for flag in ("--json-out", "--summary-md"):
        code, out, _ = run_cli(capsys, "ci", "--mode", "check", flag, "-")
        assert "needs a regular file path" in str(code) and out == "", code
    code, _, _ = run_cli(capsys, "mint-agent", "--dsn", "host=/nonexistent", "--tenant", "acme", "--actor", "bot",
                         "--token-out", "-")
    assert "a secret is never written to stdout" in str(code)
    assert not (tmp_path / "-").exists()


def test_d16_verify_unwinds_and_delegate_reports_a_failed_connect(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                                monkeypatch: pytest.MonkeyPatch) -> None:
    """D-Neon D-05 + D-Fable D-2: `pgcage verify` left its postmaster behind on SIGTERM. D-Fable D-3: a delegation
    whose connection was never made (nothing listening) was reported as an unknown grant outcome."""
    assert getattr(cli.cmd_verify, "__wrapped__", None) is not None
    _clean_env(monkeypatch)
    parent = tmp_path / "parent.token"
    parent.write_text(new_token() + "\n", encoding="utf-8")
    parent.chmod(0o600)
    code, out, _ = run_cli(capsys, "delegate", "--dsn", "host=127.0.0.1 port=1 dbname=x user=x connect_timeout=3",
                           "--parent-token-file", str(parent), "--scopes", "verb:refund_invoice")
    assert "check DSN and connectivity" in str(code) and "outcome is unknown" not in str(code) and out == "", code


# ==============================================================================================
# Domain D: runtime, SDKs, demo
# ==============================================================================================

def test_d13_a_receipt_finishes_a_reclaim_even_with_a_recovery_handler(cage: Cage) -> None:
    """D-Sol #3 + D-Neon D-03: with a recovery handler registered (the Playground's worker), a pause landing between
    `claim_v1` and `recheck_v1` sent a receipt-backed reclaim to RECONCILE_REQUIRED; Go and TypeScript finish it."""
    admin = cage.client("admin")
    uid, _ = _reclaimable(cage, "acme", "1001", "w8d13_acme_0001", receipt=True)
    worker = ActionWorker(cage.dsn("worker"), {"refund_invoice": lambda it: pytest.fail("handler re-run")},
                          recovery_handlers={"refund_invoice": lambda it: pytest.fail("recovery re-run")})
    real_claim = worker.client.claim

    def claim_then_pause(verb: str, **kw: Any) -> Any:
        item = real_claim(verb, **kw)
        admin.set_tenant_limits("acme", "money_out", paused=True, reason="w8 pause after the claim")
        return item
    worker.client.claim = claim_then_pause  # type: ignore[method-assign]
    try:
        res = worker.run_once("refund_invoice")
    finally:
        admin.set_tenant_limits("acme", "money_out", paused=False, reason="w8")
    assert res is not None and res["action_uid"] == uid and res["result"] == "EXECUTED", res
    assert cage.q("SELECT status, external_ref FROM pgcage.actions WHERE action_uid = %s", (uid,)) == [("EXECUTED", "re_w7")]


def test_d14_a_lent_pipeline_connection_is_refused(cage: Cage) -> None:
    """D-Sol #4: inside `conn.pipeline()` a mint's COMMIT result arrived at the owner's sync, after the token was out."""
    tok = cage.mint_root("bravo")
    with psycopg.connect(cage.dsn("exec"), autocommit=True) as conn:
        client = PgCageV1Client(connection=conn)
        with conn.pipeline():
            with pytest.raises(ValueError, match="pipeline"):
                client.describe(tok)
        assert client.describe(tok), "outside the pipeline the same call works"


TS_LOSS = """\
import net from "node:net";
import pg from "pg";
import { delegate, GrantOutcomeUnknownError } from "./grants.js";
const e = process.env;
const admin = new pg.Client({ connectionString: e.W8_SU });
await admin.connect();
// A TCP proxy in front of the server's socket, so the connection can be cut with no ErrorResponse at all.
const sockets = new Set();
const proxy = net.createServer((c) => {
  const s = net.connect(e.W8_SOCK);
  for (const x of [c, s]) { sockets.add(x); x.on("error", () => {}); }
  c.pipe(s); s.pipe(c);
});
await new Promise((ok) => proxy.listen(0, "127.0.0.1", ok));
const pool = new pg.Pool({ host: "127.0.0.1", port: proxy.address().port, user: e.W8_USER, password: e.W8_PW,
                           database: e.W8_DB, max: 1 });
pool.on("error", () => {});  // idle clients only, as the pg documentation asks
const verdict = (p) => p.then(() => "OK", (err) => err instanceof GrantOutcomeUnknownError ? "UNKNOWN" : "OTHER " + err);
const call = () => verdict(delegate(pool, e.W8_TOKEN, { scopes: ["verb:refund_invoice"] }));
async function inFlight(cut) {
  await admin.query("BEGIN");
  await admin.query("LOCK TABLE pgcage.tenant_controls IN ACCESS EXCLUSIVE MODE");  // delegate_v1 waits on it
  const pending = call();
  for (let i = 0; ; i++) {
    if (i > 500) throw new Error("the delegation never waited on the lock: " + await Promise.race([pending, "pending"]));
    await admin.query("SELECT pg_stat_clear_snapshot()");  // pg_stat_activity is cached per transaction
    const r = await admin.query("SELECT pid FROM pg_stat_activity WHERE usename = $1 AND wait_event_type = 'Lock'",
                                [e.W8_USER]);
    if (r.rows.length) { await cut(r.rows[0].pid); break; }
    await new Promise((ok) => setTimeout(ok, 20));
  }
  const res = await pending;
  await admin.query("ROLLBACK");
  return res;
}
const out = {};
out.terminated = await inFlight((pid) => admin.query("SELECT pg_terminate_backend($1)", [pid]));
out.retry1 = await call();
out.dropped = await inFlight(async () => { for (const s of sockets) s.destroy(); });
out.retry2 = await call();
await pool.end(); proxy.close(); await admin.end();
console.log(JSON.stringify(out));
"""


def test_d12_typescript_grants_survive_a_lost_pool_connection(pg: EphemeralPostgres, cage: Cage,
                                                              ts_runner: Path) -> None:  # noqa: F811
    """D-Fable D-1 + D-Neon D-04: through a `pg.Pool`, a connection dropped mid-delegation emitted an unhandled 'error'
    event (the Node process died), and a 57P01 client went back to the pool and crashed the next call."""
    script = TS_DIR / "dist" / "w8_loss.mjs"
    script.write_text(TS_LOSS, encoding="utf-8")
    su_uri = (f"postgres://{quote(pg.superuser, safe='')}:{quote(pg.superuser_password, safe='')}@/{cage.db}"
              f"?host={quote(str(pg.sock_dir), safe='/')}&port={SOCKET_PORT}")
    env = {**_tool_env(), "W8_SU": su_uri, "W8_SOCK": str(pg.sock_dir / f".s.PGSQL.{SOCKET_PORT}"),
           "W8_USER": f"{cage.prefix}_exec", "W8_PW": cage.pw.exec, "W8_DB": cage.db,  # type: ignore[union-attr]
           "W8_TOKEN": cage.mint_root("cargo")}
    try:
        res = subprocess.run(["node", str(script)], cwd=TS_DIR, env=env, capture_output=True, text=True, timeout=120)
    finally:
        script.unlink()
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout) == {"terminated": "UNKNOWN", "retry1": "OK", "dropped": "UNKNOWN", "retry2": "OK"}


def _demo_module() -> Any:
    spec = importlib.util.spec_from_file_location("w8_demo", REPO / "examples" / "mcp-agent" / "demo.py")
    demo = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(demo)
    return demo


def test_d11_demo_never_prints_a_malformed_dsn(tmp_path: Path) -> None:
    """D-Sol #2: a mistyped scheme in PGCAGE_DEMO_DSN made libpq quote the URI, password included, on stderr."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PGCAGE_", "PG")) or k.startswith("PGCAGE_PG")}
    res = subprocess.run([sys.executable, str(REPO / "examples" / "mcp-agent" / "demo.py"), "--json"],
                         env={**env, "PGCAGE_DEMO_DSN": "postgresqlx://demo:fixture-secret@localhost/demo"},
                         cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert res.returncode == 2 and "fixture-secret" not in res.stderr + res.stdout, res.stderr
    assert "check DSN and connectivity" in res.stderr


def test_d11_demo_uninstalls_a_cage_committed_before_its_secrets_were_published(tmp_path: Path) -> None:
    """D-Sol #7: a SIGTERM between the install's COMMIT and the rename of `desk_exec.json` left the committed cage in
    the external database: only the final secret file counted as proof of ownership. The staged one, whose password
    only this run knows, proves it too; a staged file with a wrong password does not."""
    demo = _demo_module()
    with create_ephemeral_pg() as own:
        dsn = own.superuser_dsn("postgres")
        run = demo.Demo(dsn, tmp_path, server_version="18", quiet=True)
        real_cli = run.cli

        def install_then_sigterm(*argv: str, **kw: Any) -> Any:
            proc = real_cli(*argv, **kw)
            if argv[0] == "install":  # as if killed before publishing: only the staged copy exists
                final = run.secrets_dir / f"{run.prefix}_exec.json"
                final.rename(final.with_name(f".{final.name}.staged"))
                raise KeyboardInterrupt
            return proc
        run.cli = install_then_sigterm
        with pytest.raises(KeyboardInterrupt):
            run.bootstrap()
        assert ("cage", run.prefix) in run.created
        staged = run.secrets_dir / f".{run.prefix}_exec.json.staged"
        doc = json.loads(staged.read_text(encoding="utf-8"))
        staged.write_text(json.dumps({**doc, "password": "not-this-run"}), encoding="utf-8")
        assert run.install_is_ours() is False
        run.cli = real_cli
        assert run.cleanup_database() == []
        assert q(dsn, "SELECT count(*) FROM pg_roles WHERE rolname LIKE %s", (f"{run.prefix}\\_%",)) == [(0,)]

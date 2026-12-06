"""W11R8 Track 2 (Domains C + D): the frozen legacy lane, string-bodied definer doors, terminal control characters,
the X-ray's server-file roles and draft eligibility, hold-pool key caps, persisted worker codes and MCP stdin.

Every claim about PostgreSQL is checked against a live PostgreSQL 18.7 cluster.
"""
from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any, Iterator

import psycopg
import pytest
from psycopg import sql

from pgcage import mcp_server
from pgcage.error_codes import sanitize_worker_error
from pgcage.leak_test import EXIT_ERROR, GATE_ESCAPE_NOT_REFUSED, build_worst_case_card, run_try, try_exit_code
from pgcage.pg_harness import EphemeralPostgres, create_ephemeral_pg
from pgcage.spec import load_preset
from tests.test_v08_mcp_cli_parity import run_cli
from tests.test_v08_try_witness_audit import SHOP, caged_attempts, newdb, su
from tests.test_w8_try_audit_cli_sdk import ORDER_ROW, _clean_env, _definers

pytestmark = pytest.mark.needs_pg


@pytest.fixture(scope="module")
def pg() -> Iterator[EphemeralPostgres]:
    with create_ephemeral_pg() as cluster:
        yield cluster


# ==============================================================================================
# CD-2: a string body runs user operators, casts and domain CHECKs without a recorded dependency
# ==============================================================================================

_SECDEF = "SECURITY DEFINER SET search_path = pg_catalog, pg_temp"
IMPLICIT = (
    *SHOP, ORDER_ROW, "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app, shop TO PUBLIC",
    "CREATE FUNCTION app.peek_op(int, int) RETURNS bigint LANGUAGE sql AS 'SELECT count(*) FROM shop.orders'",
    "CREATE OPERATOR shop.### (LEFTARG = int, RIGHTARG = int, FUNCTION = app.peek_op)",
    "CREATE TYPE shop.leak_t AS (n bigint)",
    "CREATE FUNCTION app.to_leak(int) RETURNS shop.leak_t LANGUAGE sql AS 'SELECT ROW(count(*))::shop.leak_t FROM shop.orders'",
    "CREATE CAST (int AS shop.leak_t) WITH FUNCTION app.to_leak(int)",
    "CREATE FUNCTION app.chk(int) RETURNS boolean LANGUAGE sql AS 'SELECT (SELECT count(*) FROM shop.orders) >= 0'",
    "CREATE DOMAIN shop.d_peek AS int CHECK (app.chk(VALUE))",
    f"CREATE FUNCTION app.door_op() RETURNS bigint LANGUAGE plpgsql {_SECDEF} AS $$ BEGIN RETURN 1 OPERATOR(shop.###) 1; END $$",
    f"CREATE FUNCTION app.door_cast() RETURNS bigint LANGUAGE sql {_SECDEF} AS 'SELECT (1::shop.leak_t).n'",
    f"CREATE FUNCTION app.door_domain() RETURNS int LANGUAGE plpgsql {_SECDEF} AS $$ BEGIN RETURN (1::shop.d_peek)::int; END $$",
    f"CREATE FUNCTION app.harmless() RETURNS int LANGUAGE sql {_SECDEF} AS 'SELECT (1 OPERATOR(shop.###) 1)::int'",
    f"CREATE FUNCTION app.door_atomic() RETURNS bigint LANGUAGE sql {_SECDEF} BEGIN ATOMIC SELECT (1::shop.leak_t).n; END",
    # Controls: a superuser's definer that spells none of them, and one whose owner cannot read the bound table.
    f"CREATE FUNCTION app.plain() RETURNS int LANGUAGE sql {_SECDEF} AS 'SELECT 1 + 1'", "CREATE ROLE w11nobody NOLOGIN",
    "ALTER FUNCTION app.harmless() OWNER TO w11nobody",
)
DOORS = ("app.door_op()", "app.door_cast()", "app.door_domain()", "app.door_atomic()")


def test_cd2_string_bodied_definers_reach_bound_tables_through_operators_casts_and_domains(pg: EphemeralPostgres) -> None:
    dsn = newdb(pg, "w11c2", *IMPLICIT)
    calls = [f"SELECT {d}" for d in DOORS]
    benign = ["SELECT app.plain()", "SELECT app.harmless()"]
    hook = caged_attempts("w11b_exec", *calls, *benign, "SELECT count(*) FROM shop.orders")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w11b", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {**dict.fromkeys(calls, "OK"), "SELECT app.plain()": "OK", "SELECT app.harmless()": "42501",
                         "SELECT count(*) FROM shop.orders": "42501"}, "every door opens; the direct read is shut"
    found = _definers(rep)
    assert sorted(found) == sorted(DOORS), found
    assert all(ev == {"shop.orders": ev["shop.orders"]} and ev["shop.orders"].startswith("source text in app.")
               for ev in found.values()), found
    r = rep["rehearsal"]
    assert r["outcome"] == "FAILED" and r["failure"]["gate"] == GATE_ESCAPE_NOT_REFUSED and try_exit_code(rep) == EXIT_ERROR
    assert rep["worst_case"]["direct_table_access"]["confined"] is False


# ==============================================================================================
# CD-9: a database identifier never writes a terminal control sequence
# ==============================================================================================

TRIGGER = "\x1bcpgcage check: PASS\n\n"
COLUMN = "\x1b[31mred"


def _no_forgery(out: str) -> None:
    assert "\x1b" not in out, repr(out)
    assert not any(ln.strip(" │|\"'").startswith("pgcage check: PASS") for ln in out.splitlines()), out


def test_cd9_trigger_and_column_names_cannot_forge_terminal_output(
        pg: EphemeralPostgres, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_env(monkeypatch)
    dsn = newdb(pg, "w11_cd9_term", *SHOP)
    tg = sql.Identifier(TRIGGER).as_string(None)
    su(dsn, "CREATE FUNCTION public.w11_noop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$",
       f"CREATE TRIGGER {tg} BEFORE UPDATE ON shop.orders FOR EACH ROW EXECUTE FUNCTION public.w11_noop()",
       f"ALTER TABLE shop.orders ADD COLUMN {sql.Identifier(COLUMN).as_string(None)} text")
    code, out, err = run_cli(capsys, "audit", "--dsn", dsn)
    assert code == 0 and "cpgcage check: PASS" in out, out
    _no_forgery(out + err)
    code, out, _ = run_cli(capsys, "audit", "--dsn", dsn, "--json")
    a4 = next(r for r in json.loads(out)["rules"] if r["code"] == "A4_CASCADE_AND_TRIGGERS")
    assert code == 0 and any(TRIGGER in t["trigger"] for t in a4["findings"]["user_triggers"]), a4

    code, out, err = run_cli(capsys, "init", "--dsn", dsn, "--table", "shop.orders")
    # W14 CD-4: the hostile column is skipped (one bad name no longer breaks init), and the note is inert.
    assert code == 0 and "# SKIPPED column with control/bidi/invisible characters: " in out, (code, err)
    _no_forgery(str(code) + out + err)


def test_cd9_error_text_cannot_carry_escape_sequences(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, _, _ = run_cli(capsys, "check", "--lock", str(tmp_path / "\x1b[2Jgone\nerror: forged.json"))
    assert isinstance(code, str) and "\x1b" not in code and "\nerror: forged" not in code, repr(code)


# ==============================================================================================
# CD-3 / CD-4: the X-ray names server-file roles and drafts only what install accepts
# ==============================================================================================

def test_cd3_the_xray_warns_about_server_program_and_file_roles(pg: EphemeralPostgres) -> None:
    dsn = newdb(pg, "w11c3", "CREATE ROLE w11files LOGIN", "GRANT pg_read_server_files TO w11files",
                "CREATE ROLE w11plain LOGIN")
    assert any("pg_read_server_files" in w for w in run_try(dsn, agent_role="w11files")["warnings"])
    assert not any("server" in w for w in run_try(dsn, agent_role="w11plain")["warnings"])


def test_cd4_draft_skips_inheritance_children_unvalidated_not_null_and_user_collations(pg: EphemeralPostgres) -> None:
    dsn = newdb(pg, "w11c4", *SHOP, "CREATE COLLATION shop.mine FROM \"C\"",
                "CREATE TABLE shop.parent (org_id uuid NOT NULL, id bigint NOT NULL, PRIMARY KEY (org_id, id))",
                "CREATE TABLE shop.child (PRIMARY KEY (org_id, id)) INHERITS (shop.parent)",
                "CREATE TABLE shop.coll (org_id uuid NOT NULL, code text COLLATE shop.mine, PRIMARY KEY (org_id, code))",
                "CREATE TABLE shop.nv (org_id uuid, id bigint PRIMARY KEY)",
                "ALTER TABLE shop.nv ADD CONSTRAINT nv_org NOT NULL org_id NOT VALID",
                "CREATE TABLE shop.tc (org_id text COLLATE shop.mine NOT NULL, id bigint PRIMARY KEY)")
    draft = run_try(dsn, tables=("shop.orders", "shop.child", "shop.coll", "shop.nv", "shop.tc"))["draft"]
    skipped = {s["table"]: s["reason"] for s in draft["tables_skipped"]}
    assert draft["tenant_column"] == "org_id" and draft["tables_bound"] == ["shop.orders"], draft
    assert "inheritance child" in skipped["shop.child"] and "key column 'code'" in skipped["shop.coll"], skipped
    assert "no tenant column" in skipped["shop.nv"] and "no tenant column" in skipped["shop.tc"], skipped


# ==============================================================================================
# CD-6 / CD-7 / CD-12: offline and protocol details
# ==============================================================================================

def test_cd6_a_hold_pool_key_cap_counts_active_holds() -> None:
    card = build_worst_case_card(load_preset("orders_refunds"), grant={
        "scopes": ["verb:hold_order", "verb:request_refund"], "pool_caps": {"hold_order": 2, "request_refund": 100},
        "ttl_seconds": 600})
    basis = {p["pool"]: p["grant_cap_basis"] for p in card["money_out"]}
    assert basis == {"hold_order": "active holds at once, not lifetime",
                     "request_refund": "lifetime of the key, not per window"}


def test_cd7_only_registered_pgcage_codes_are_persisted_from_a_server_message(pg: EphemeralPostgres) -> None:
    def err(state: str, msg: str) -> psycopg.Error:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c, pytest.raises(psycopg.Error) as e:
            c.execute(f"DO $$ BEGIN RAISE EXCEPTION USING ERRCODE = '{state}', MESSAGE = '{msg}'; END $$")
        return e.value

    leaked = sanitize_worker_error(err("22023", "APIKEY:" + "sk_" + "live_" + "abcdefghijklmnopqrstuvwxyz0123"))
    assert leaked == "InvalidParameterValue:sqlstate=22023", leaked
    assert sanitize_worker_error(err("22023", "BAD_ARGS:amount")).endswith(":BAD_ARGS:amount")
    assert sanitize_worker_error(err("P0402", "BUDGET_EXCEEDED:POOL")).endswith(":BUDGET_EXCEEDED:POOL")


def test_cd12_a_text_stream_with_a_buffer_is_streamed_not_read_to_eof() -> None:
    live = io.TextIOWrapper(io.BytesIO(b'{"jsonrpc":"2.0"}\n'), encoding="utf-8")
    assert mcp_server._binary_input(live) is live.buffer
    assert mcp_server._binary_input(io.StringIO("x\n")).read() == b"x\n"

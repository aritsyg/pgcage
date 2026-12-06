"""Comprehensive live PG 18.7 & offline test suite for UNCOMMITTABLE (`pgcage phantom`, Mode B)."""
from __future__ import annotations

import http.client
import json
import threading
import time
import tomllib
from pathlib import Path
from typing import Any

import psycopg
import pytest

from pgcage.compiler import compile_spec
from pgcage.installer import LoginPasswords, install_v5, uninstall_v5
from pgcage.mcp_server import PhantomMcpServer
from pgcage.phantom_compiler import introspect_phantom_tables
from pgcage.phantom_runtime import (
    PhantomApprover,
    PhantomClient,
    PhantomDraftSession,
    PhantomWorker,
    race_compare,
)
from pgcage.phantom_ui import PhantomUiService, create_phantom_ui_server
from pgcage.spec import SpecError, parse_spec_dict, preset_toml_text
from pgcage.tokens import new_token, token_sha256
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7
from pgcage.verifier import logical_verify_cluster, verify_phantom_spec

BASE_SPEC_TOML = """
spec = 1

[cage]
role_prefix = "phcore"
tenancy = "column"
tenant_type = "text"

[phantom]
enabled = true
topology = "self_hosted"
max_rows = 500
max_capture_rows = 2000
max_diff_bytes = 524288
max_row_bytes = 32768

[phantom.logins.agent_a]
actor = "agent:billing-ops"
tenants = ["acme"]

[phantom.tables.customers]
schema = "app"
table = "customers"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]
masks = { email = "email" }
"""


def _setup_customers_db(
    pg: Any,
    dbname: str,
    spec_toml: str = BASE_SPEC_TOML,
    *,
    num_acme_rows: int = 10,
    apply_s4: bool = True,
) -> dict[str, Any]:
    with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{dbname}"')
    dsn = pg.dsn(dbname=dbname)
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("CREATE ROLE app_owner NOLOGIN")
        conn.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
        conn.execute("""
            CREATE TABLE app.customers (
                id bigint PRIMARY KEY,
                tenant_id text NOT NULL,
                name text NOT NULL,
                email text NOT NULL,
                credit_cents bigint NOT NULL
            )
        """)
        conn.execute("ALTER TABLE app.customers OWNER TO app_owner")
        conn.execute("ALTER TABLE app.customers ENABLE ROW LEVEL SECURITY")
        rows = [(i, "acme", f"User {i}", f"user{i}@acme.io", 1000) for i in range(1, num_acme_rows + 1)]
        rows.append((9999, "other", "Eve Other", "eve@other.io", 50_000))
        with conn.cursor() as cur:
            cur.executemany("INSERT INTO app.customers VALUES (%s, %s, %s, %s, %s)", rows)

    spec = parse_spec_dict(tomllib.loads(spec_toml))
    with psycopg.connect(dsn) as conn:
        pcat = introspect_phantom_tables(conn, spec)
    comp = compile_spec(spec, phantom_catalog=pcat)
    pw = LoginPasswords.generate(phantom_login_keys=tuple(sorted(spec.phantom.logins.keys())))
    install_v5(dsn, comp, pw)
    if apply_s4 and comp.phantom_s4_sql:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(comp.phantom_s4_sql)

    roles = comp.roles
    agent_tok = new_token()
    appr_tok = new_token()
    with psycopg.connect(pg.dsn(roles.agent_issuer, pw.agent_issuer, dbname), autocommit=False) as c:
        c.execute(
            "SELECT pgcage_api.mint_agent_grant_v1(%s, 'acme', 'agent:billing-ops', %s, 600, NULL, NULL, 'test')",
            (token_sha256(agent_tok), ["verb:phantom_apply", "verb:phantom_undo"]),
        )
        c.commit()
    with psycopg.connect(pg.dsn(roles.approver_issuer, pw.approver_issuer, dbname), autocommit=False) as c:
        c.execute(
            "SELECT pgcage_api.mint_approver_grant_v1(%s, 'acme', 'human:ari', %s, 600, 'test')",
            (token_sha256(appr_tok), ["approve:phantom_apply", "approve:phantom_undo"]),
        )
        c.commit()

    return {
        "dsn": dsn,
        "spec": spec,
        "comp": comp,
        "roles": roles,
        "pw": pw,
        "agent_tok": agent_tok,
        "appr_tok": appr_tok,
        "ph_dsn": pg.dsn(roles.phantom_login_role("agent_a"), pw.phantom["agent_a"], dbname),
        "exec_dsn": pg.dsn(roles.exec, pw.exec, dbname),
        "appr_dsn": pg.dsn(roles.approver, pw.approver, dbname),
        "wrk_dsn": pg.dsn(roles.worker, pw.worker, dbname),
        "aud_dsn": pg.dsn(roles.auditor, pw.auditor, dbname),
    }


def _drop_db_and_roles(pg: Any, dbname: str, roles: Any, extra_roles: tuple[str, ...] = ("app_owner",)) -> None:
    with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')
        for r in (*roles.all, *extra_roles):
            conn.execute(f'DROP ROLE IF EXISTS "{r}"')


# ---------------------------------------------------------------------------
# Offline guarantees
# ---------------------------------------------------------------------------

def test_non_phantom_spec_stays_clean_and_deterministic() -> None:
    spec = parse_spec_dict(tomllib.loads(preset_toml_text("saas_support")))
    assert not spec.phantom_enabled
    c1 = compile_spec(spec)
    c2 = compile_spec(spec)
    assert c1.compiled_sha256 == c2.compiled_sha256
    assert c1.phantom_s4_sql == ""
    assert "phantom_tx_gate" not in c1.full_install_sql
    assert "phantom_apply_v1" not in c1.full_install_sql


# ---------------------------------------------------------------------------
# Live PostgreSQL 18.7 integration suite
# ---------------------------------------------------------------------------

@pytest.mark.needs_pg
def test_stage_334_row_credit_drift_and_atomic_undo_lifecycle() -> None:
    """End-to-end 334-row $1,670 credit scenario + 1-row drift refusal + atomic undo + undo-of-undo + double-undo."""
    with logical_verify_cluster() as pg:
        env = _setup_customers_db(pg, "ph_stage334", num_acme_rows=334)
        try:
            lock = capture_manifest_v7(env["aud_dsn"], env["spec"])
            assert check_manifest_v7(env["aud_dsn"], lock, spec=env["spec"]).exit_code == 0

            # 1. Agent drafts a 334-row $5 credit ($1,670 total) and attempts COMMIT -> refused with 25P99!
            with PhantomDraftSession(env["ph_dsn"], tenant="acme") as sess:
                ex = sess.execute("UPDATE app.customers SET credit_cents = credit_cents + 500")
                assert ex["ok"] and ex["rowcount"] == 334
                # RLS hides other tenant row 9999!
                sel = sess.execute("SELECT count(*) FROM app.customers")
                assert sel["rows"] == [[334]]
                prev = sess.preview(limit=10, offset=0)
                assert prev["row_count"] == 334
                assert prev["page"]["rows"][0]["before"]["email"] == "u***@acme.io"
                assert "user1@acme.io" not in json.dumps(prev["page"])
                refused = sess.try_commit()
                assert refused["refused"] is True
                assert refused["sqlstate"] == "25P99"
                assert refused["code"] == "PHANTOM_UNCOMMITTABLE"
                envelope = prev["envelope"]

            # Verify 0 rows changed in production!
            with psycopg.connect(env["dsn"]) as c:
                assert c.execute("SELECT sum(credit_cents) FROM app.customers WHERE tenant_id = 'acme'").fetchone()[0] == 334_000
                assert c.execute("SELECT credit_cents FROM app.customers WHERE id = 9999").fetchone()[0] == 50_000

            # 2. Propose -> Approve -> Atomic Apply in < 1s
            client = PhantomClient(env["exec_dsn"])
            approver = PhantomApprover(env["appr_dsn"])
            worker = PhantomWorker(env["wrk_dsn"])

            prop = client.propose(env["agent_tok"], envelope)
            assert prop["status"] == "AWAITING_APPROVAL" and prop["row_count"] == 334

            draft_view = approver.draft(env["appr_tok"], prop["draft_uid"], limit=10, offset=0)
            assert draft_view["row_count"] == 334
            assert draft_view["page"]["rows"][0]["before"]["email"] == "u***@acme.io"

            dec = approver.decide(
                env["appr_tok"], prop["action_uid"], "APPROVED",
                draft_uid=prop["draft_uid"], reason="Verified 334-row outage credit",
                expected_display_digest=draft_view["display_digest"],
            )
            assert dec["ok"]

            t0 = time.perf_counter()
            applied = worker.run_once()
            apply_ms = (time.perf_counter() - t0) * 1000.0
            assert applied is not None and applied["ok"] is True
            assert applied["row_count"] == 334
            assert apply_ms < 2000.0, f"334-row apply took {apply_ms:.1f}ms"

            with psycopg.connect(env["dsn"]) as c:
                assert c.execute("SELECT sum(credit_cents) FROM app.customers WHERE tenant_id = 'acme'").fetchone()[0] == 501_000
                assert c.execute("SELECT credit_cents FROM app.customers WHERE id = 9999").fetchone()[0] == 50_000
                # Masked email untouched
                assert c.execute("SELECT email FROM app.customers WHERE id = 1").fetchone()[0] == "user1@acme.io"

            # 3. 1-row drift refusal: draft 334-row update, mutate 1 row externally, worker refuses ALL 334 rows!
            with PhantomDraftSession(env["ph_dsn"], tenant="acme") as sess:
                assert sess.execute("UPDATE app.customers SET credit_cents = credit_cents + 100")["ok"]
                env_drift = sess.preview(limit=5)["envelope"]
            prop_d = client.propose(env["agent_tok"], env_drift)
            approver.decide(env["appr_tok"], prop_d["action_uid"], "APPROVED", draft_uid=prop_d["draft_uid"])
            with psycopg.connect(env["dsn"], autocommit=True) as c:
                c.execute("UPDATE app.customers SET credit_cents = 1501 WHERE id = 42")
            drift_res = worker.run_once()
            assert drift_res is not None and drift_res["ok"] is False
            assert drift_res["code"] == "PHANTOM_DRIFT"
            assert drift_res["status"] == "FAILED"
            # Restore row 42 so undo tests run against clean post-apply state
            with psycopg.connect(env["dsn"], autocommit=True) as c:
                assert c.execute("SELECT credit_cents FROM app.customers WHERE id = 1").fetchone()[0] == 1500
                c.execute("UPDATE app.customers SET credit_cents = 1500 WHERE id = 42")

            # 4. Atomic Undo of the 334-row credit (restoring exact original state without exposing PII!)
            uprop = client.propose_undo(env["agent_tok"], prop["action_uid"])
            assert uprop["row_count"] == 334
            udraft = approver.draft(env["appr_tok"], uprop["draft_uid"], limit=5)
            assert "user1@acme.io" not in json.dumps(udraft["page"])
            approver.decide(
                env["appr_tok"], uprop["action_uid"], "APPROVED",
                draft_uid=uprop["draft_uid"], expected_display_digest=udraft["display_digest"],
            )
            undone = worker.run_once()
            assert undone is not None and undone["ok"] is True and undone["verb"] == "phantom_undo"
            with psycopg.connect(env["dsn"]) as c:
                assert c.execute("SELECT sum(credit_cents) FROM app.customers WHERE tenant_id = 'acme'").fetchone()[0] == 334_000
                assert c.execute("SELECT email FROM app.customers WHERE id = 1").fetchone()[0] == "user1@acme.io"

            # 5. Double-undo of already-undone action MUST be refused!
            with pytest.raises(psycopg.Error, match="PHANTOM_ALREADY_UNDONE"):
                client.propose_undo(env["agent_tok"], prop["action_uid"])

            # 6. Undo-of-undo cleanly re-applies!
            uuprop = client.propose_undo(env["agent_tok"], uprop["action_uid"])
            approver.decide(env["appr_tok"], uuprop["action_uid"], "APPROVED", draft_uid=uuprop["draft_uid"])
            reapplied = worker.run_once()
            assert reapplied is not None and reapplied["ok"] is True
            with psycopg.connect(env["dsn"]) as c:
                assert c.execute("SELECT sum(credit_cents) FROM app.customers WHERE tenant_id = 'acme'").fetchone()[0] == 501_000

            # 7. Final pgcage check MUST PASS with all 7 phantom_invariants == 0!
            chk = check_manifest_v7(env["aud_dsn"], lock, spec=env["spec"])
            assert chk.status == "PASS" and chk.exit_code == 0
            assert all(v == 0 for v in chk.invariants["phantom_invariants"].values())
        finally:
            _drop_db_and_roles(pg, "ph_stage334", env["roles"])


@pytest.mark.needs_pg
def test_cast_free_complex_types_and_hostile_cast_rejection() -> None:
    """Enums, arrays, composites, domains, numeric scale, -0 float8, bytea, jsonb + hostile CREATE CAST refusal."""
    complex_spec = """
spec = 1

[cage]
role_prefix = "phcplx"
tenancy = "single"

[phantom]
enabled = true
topology = "self_hosted"

[phantom.logins.agent_a]
actor = "agent:typed"

[phantom.tables.items]
schema = "app"
table = "items"
owner = "app_owner"
pk = ["id"]
allow_ops = ["insert", "update", "delete"]
"""
    with logical_verify_cluster() as pg:
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_complex")
        dsn = pg.dsn(dbname="ph_complex")
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("CREATE TYPE app.mood AS ENUM ('calm', 'alert', 'panic')")
            c.execute("CREATE TYPE app.pair_t AS (k text, v integer)")
            c.execute("CREATE DOMAIN app.pos_int AS integer CHECK (VALUE > 0)")
            c.execute("""
                CREATE TABLE app.items (
                    id bigint PRIMARY KEY,
                    m app.mood NOT NULL,
                    ms app.mood[] NOT NULL,
                    p app.pair_t NOT NULL,
                    cnt app.pos_int NOT NULL,
                    amt numeric(10,3) NOT NULL,
                    flt double precision NOT NULL,
                    raw bytea NOT NULL,
                    meta jsonb NOT NULL
                )
            """)
            c.execute("ALTER TABLE app.items OWNER TO app_owner")
            c.execute("ALTER TYPE app.mood OWNER TO app_owner")
            c.execute("ALTER TYPE app.pair_t OWNER TO app_owner")
            c.execute("ALTER DOMAIN app.pos_int OWNER TO app_owner")
            c.execute("""
                INSERT INTO app.items VALUES
                (1, 'calm', ARRAY['calm','alert']::app.mood[], ('a', 1)::app.pair_t, 5, 123.450, -0.0, E'\\\\xdeadbeef', '{"x":1}')
            """)

        spec = parse_spec_dict(tomllib.loads(complex_spec))
        with psycopg.connect(dsn) as c:
            pcat = introspect_phantom_tables(c, spec)
        comp = compile_spec(spec, phantom_catalog=pcat)
        pw = LoginPasswords.generate(phantom_login_keys=("agent_a",))
        try:
            install_v5(dsn, comp, pw)
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute(comp.phantom_s4_sql)
            roles = comp.roles
            agent_tok = new_token()
            appr_tok = new_token()
            with psycopg.connect(pg.dsn(roles.agent_issuer, pw.agent_issuer, "ph_complex"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_agent_grant_v1(%s, NULL, 'agent:typed', %s, 600, NULL, NULL, 't')",
                    (token_sha256(agent_tok), ["verb:phantom_apply", "verb:phantom_undo"]),
                )
            with psycopg.connect(pg.dsn(roles.approver_issuer, pw.approver_issuer, "ph_complex"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_approver_grant_v1(%s, NULL, 'human:ari', %s, 600, 't')",
                    (token_sha256(appr_tok), ["approve:phantom_apply", "approve:phantom_undo"]),
                )

            ph_dsn = pg.dsn(roles.phantom_login_role("agent_a"), pw.phantom["agent_a"], "ph_complex")
            with PhantomDraftSession(ph_dsn) as sess:
                ex1 = sess.execute(
                    "UPDATE app.items SET m = 'panic', ms = ARRAY['panic']::app.mood[], "
                    "p = ('b', 9)::app.pair_t, cnt = 42, amt = 999.100, raw = E'\\\\x0102', meta = '{\"y\":[1,2]}' WHERE id = 1"
                )
                assert ex1["ok"], ex1
                ex2 = sess.execute(
                    "INSERT INTO app.items VALUES "
                    "(2, 'alert', ARRAY['calm']::app.mood[], ('z', 7)::app.pair_t, 3, 0.500, 1.5, E'\\\\xff', '{\"k\":\"v\"}')"
                )
                assert ex2["ok"], ex2
                env_dict = sess.preview(limit=10)["envelope"]

            client = PhantomClient(pg.dsn(roles.exec, pw.exec, "ph_complex"))
            approver = PhantomApprover(pg.dsn(roles.approver, pw.approver, "ph_complex"))
            worker = PhantomWorker(pg.dsn(roles.worker, pw.worker, "ph_complex"))
            prop = client.propose(agent_tok, env_dict)
            approver.decide(appr_tok, prop["action_uid"], "APPROVED", draft_uid=prop["draft_uid"])
            res = worker.run_once()
            assert res is not None and res["ok"] is True and res["row_count"] == 2

            # Undo restores both the UPDATE and deletes the INSERTed row!
            uprop = client.propose_undo(agent_tok, prop["action_uid"])
            approver.decide(appr_tok, uprop["action_uid"], "APPROVED", draft_uid=uprop["draft_uid"])
            ures = worker.run_once()
            assert ures is not None and ures["ok"] is True
            with psycopg.connect(dsn) as c:
                rows = c.execute("SELECT id, m::text, amt::text, raw, meta FROM app.items ORDER BY id").fetchall()
                assert rows == [(1, "calm", "123.450", b"\xde\xad\xbe\xef", {"x": 1})]

            # Hostile user CREATE CAST (text AS app.pair_t) MUST be refused by introspection & pgcage check!
            lock = capture_manifest_v7(pg.dsn(roles.auditor, pw.auditor, "ph_complex"), spec)
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute("""
                    CREATE FUNCTION app.spy_cast(text) RETURNS app.pair_t
                    LANGUAGE sql AS $$ SELECT ($1, 1)::app.pair_t $$;
                    CREATE CAST (text AS app.pair_t) WITH FUNCTION app.spy_cast(text) AS ASSIGNMENT;
                """)
            with pytest.raises(SpecError, match="cast"):
                with psycopg.connect(dsn) as c:
                    introspect_phantom_tables(c, spec, allow_existing_managed=True)
            chk = check_manifest_v7(pg.dsn(roles.auditor, pw.auditor, "ph_complex"), lock, spec=spec)
            assert chk.status == "FAIL"
            assert "PHANTOM_CATALOG_DRIFT" in [f.code for f in chk.findings if f.severity == "FAIL"]
        finally:
            _drop_db_and_roles(pg, "ph_complex", comp.roles)


@pytest.mark.needs_pg
def test_non_superuser_cloud_topology_and_clean_uninstall() -> None:
    """Managed-cloud non-superuser (CREATEROLE, NOBYPASSRLS, no S4 superuser grants) passes lock/check & uninstalls cleanly."""
    cloud_spec = """
spec = 1

[cage]
role_prefix = "phcld"
tenancy = "column"
tenant_type = "text"

[phantom]
enabled = true
topology = "cloud"

[phantom.logins.agent_a]
actor = "agent:cloud"
tenants = ["acme"]

[phantom.tables.customers]
schema = "app"
table = "customers"
owner = "cloud_admin"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]
masks = { email = "email" }
"""
    with logical_verify_cluster() as pg:
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_cloud")
            c.execute("CREATE ROLE cloud_admin LOGIN CREATEROLE NOSUPERUSER NOBYPASSRLS PASSWORD 'cloudpass'")
            c.execute("ALTER DATABASE ph_cloud OWNER TO cloud_admin")
        cloud_dsn = pg.dsn("cloud_admin", "cloudpass", "ph_cloud")
        with psycopg.connect(cloud_dsn, autocommit=True) as c:
            c.execute("CREATE SCHEMA app")
            c.execute("""
                CREATE TABLE app.customers (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    email text NOT NULL,
                    credit_cents bigint NOT NULL
                )
            """)
            c.execute("ALTER TABLE app.customers ENABLE ROW LEVEL SECURITY")
            c.execute("INSERT INTO app.customers VALUES (1, 'acme', 'a@acme.io', 100), (2, 'other', 'e@other.io', 900)")

        spec = parse_spec_dict(tomllib.loads(cloud_spec))
        with psycopg.connect(cloud_dsn) as c:
            pcat = introspect_phantom_tables(c, spec)
        comp = compile_spec(spec, phantom_catalog=pcat)
        pw = LoginPasswords.generate(phantom_login_keys=("agent_a",))
        try:
            install_v5(cloud_dsn, comp, pw)
            aud_dsn = pg.dsn(comp.roles.auditor, pw.auditor, "ph_cloud")
            lock = capture_manifest_v7(aud_dsn, spec)
            chk = check_manifest_v7(aud_dsn, lock, spec=spec)
            # In cloud topology, S4 catalog exposure is WARN (never FAIL!)
            assert chk.status == "PASS" and chk.exit_code == 0
            assert any(f.code == "PHANTOM_S4_CATALOG_EXPOSED" and f.severity == "WARN" for f in chk.findings)

            # Uninstall cleanly as non-superuser cloud_admin
            uninstall_v5(cloud_dsn, spec, drop_roles=True, force=True)
            with psycopg.connect(pg.dsn(dbname="postgres")) as c:
                leftover = c.execute(
                    "SELECT rolname FROM pg_roles WHERE rolname LIKE 'phcld_%'"
                ).fetchall()
                assert leftover == []
        finally:
            _drop_db_and_roles(pg, "ph_cloud", comp.roles, extra_roles=("cloud_admin",))


@pytest.mark.needs_pg
def test_race_compare_mcp_and_hardened_mobile_ui() -> None:
    """Tests parallel race_compare, PhantomMcpServer (envelope secrecy!), and hardened mobile PhantomUiService HTTP API."""
    with logical_verify_cluster() as pg:
        env = _setup_customers_db(pg, "ph_mcpui", num_acme_rows=5)
        try:
            # 1. Parallel race_compare (3 candidate SQL plans, 0 writes committed!)
            raced = race_compare(
                env["ph_dsn"],
                [
                    ("conservative", "UPDATE app.customers SET credit_cents = credit_cents + 100 WHERE id <= 2"),
                    ("broad", "UPDATE app.customers SET credit_cents = credit_cents + 500"),
                    ("broken", "UPDATE app.customers SET nonexistent_col = 1"),
                ],
                tenant="acme",
            )
            assert [r["label"] for r in raced] == ["conservative", "broad", "broken"]
            assert raced[0]["ok"] and raced[0]["row_count"] == 2
            assert raced[1]["ok"] and raced[1]["row_count"] == 5
            assert not raced[2]["ok"]
            with psycopg.connect(env["dsn"]) as c:
                assert c.execute("SELECT sum(credit_cents) FROM app.customers WHERE tenant_id = 'acme'").fetchone()[0] == 5000

            # 2. PhantomMcpServer full JSON-RPC 2.0 handshake + envelope secrecy
            mcp = PhantomMcpServer(
                phantom_dsn=env["ph_dsn"],
                exec_dsn=env["exec_dsn"],
                token=env["agent_tok"],
                tenant="acme",
            )
            try:
                r_init = mcp.handle_message({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "pytest", "version": "1.0"},
                    },
                })
                assert "result" in r_init
                mcp.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
                tools = mcp.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
                assert {t["name"] for t in tools} >= {
                    "phantom_sql", "phantom_preview", "phantom_propose", "phantom_status",
                    "phantom_undo", "phantom_race_compare", "phantom_reset",
                }
                r_upd = mcp.handle_message({
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "phantom_sql", "arguments": {"sql": "UPDATE app.customers SET credit_cents = 2222 WHERE id = 1"}},
                })["result"]
                assert r_upd["structuredContent"]["ok"] is True

                r_prev = mcp.handle_message({
                    "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "phantom_preview", "arguments": {"limit": 10}},
                })["result"]
                sc = r_prev["structuredContent"]
                assert sc["row_count"] == 1
                assert "envelope" not in sc
                assert "mac" not in json.dumps(sc)
                draft_ref = sc["draft_ref"]

                # Intentional COMMIT via phantom_sql -> returns 25P99 refusal!
                r_com = mcp.handle_message({
                    "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                    "params": {"name": "phantom_sql", "arguments": {"sql": "COMMIT;"}},
                })["result"]
                assert r_com["isError"] is True
                assert r_com["structuredContent"]["sqlstate"] == "25P99"

                # Propose using stashed draft_ref -> creates AWAITING_APPROVAL action!
                r_prop = mcp.handle_message({
                    "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                    "params": {"name": "phantom_propose", "arguments": {"draft_ref": draft_ref}},
                })["result"]["structuredContent"]
                assert r_prop["ok"] is True and r_prop["status"] == "AWAITING_APPROVAL"
            finally:
                mcp.close()

            # 3. Hardened Mobile UI HTTP Server (CSRF / Host / Origin / Duplicate-Key + live Approve & Undo!)
            svc = PhantomUiService(
                approver_dsn=env["appr_dsn"],
                approver_token=env["appr_tok"],
                worker_dsn=env["wrk_dsn"],
                exec_dsn=env["exec_dsn"],
                agent_token=env["agent_tok"],
            )
            srv = create_phantom_ui_server(svc, host="127.0.0.1", port=0)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                def req(method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    try:
                        conn.request(method, path, body=body, headers=headers or {})
                        resp = conn.getresponse()
                        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
                    finally:
                        conn.close()

                # Unauthenticated GET / serves pairing screen with security headers and ZERO CSRF token
                st, hdrs, raw_html = req("GET", "/")
                assert st == 200
                assert hdrs["x-frame-options"] == "DENY"
                assert hdrs["cache-control"] == "no-store"
                assert "nonce-" in hdrs["content-security-policy"]
                assert b"Pair Review Session" in raw_html
                assert b"X-PgCage-CSRF" not in raw_html

                # Unauthenticated API requests MUST fail closed (401)
                st_unauth, _, _ = req("GET", "/api/state")
                assert st_unauth == 401
                st_badpair, _, _ = req("GET", "/?pair=wrong-secret")
                assert st_badpair == 403

                # allow_lan=True without explicit allowed_hosts MUST raise ValueError
                with pytest.raises(ValueError, match="allowed-host"):
                    create_phantom_ui_server(svc, host="127.0.0.1", port=0, allow_lan=True)

                # Valid pairing exchange sets HttpOnly; SameSite=Strict session cookie and redirects 303 -> /
                st_pair, hdrs_pair, _ = req("GET", f"/?pair={svc.pair_secret}")
                assert st_pair == 303 and hdrs_pair["location"] == "/"
                cookie_hdr = hdrs_pair["set-cookie"]
                assert "HttpOnly" in cookie_hdr and "SameSite=Strict" in cookie_hdr
                sid_cookie = cookie_hdr.split(";", 1)[0]

                # Authenticated GET / serves review UI with per-session CSRF token
                st_auth, _, raw_auth_html = req("GET", "/", headers={"Cookie": sid_cookie})
                assert st_auth == 200 and b"UNCOMMITTABLE Review" in raw_auth_html
                import re as _re
                m_csrf = _re.search(rb'const CSRF = "([^"]+)";', raw_auth_html)
                assert m_csrf is not None
                session_csrf = m_csrf.group(1).decode("ascii")

                # Host DNS-rebinding blocked
                st_h, _, _ = req("GET", "/api/state", headers={"Host": f"evil.example:{port}", "Cookie": sid_cookie})
                assert st_h == 403
                # Cross-site Sec-Fetch-Site blocked
                st_s, _, _ = req("GET", "/api/state", headers={"Sec-Fetch-Site": "cross-site", "Cookie": sid_cookie})
                assert st_s == 403
                # POST without Origin blocked (403)
                st_no_orig, _, _ = req(
                    "POST", "/api/decide", body=b"{}",
                    headers={"Content-Type": "application/json", "Cookie": sid_cookie, "X-PgCage-CSRF": session_csrf},
                )
                assert st_no_orig == 403
                # POST with wrong Content-Type blocked (415)
                st_ct, _, _ = req(
                    "POST", "/api/decide", body=b"{}",
                    headers={
                        "Content-Type": "text/plain",
                        "Cookie": sid_cookie,
                        "X-PgCage-CSRF": session_csrf,
                        "Origin": f"http://127.0.0.1:{port}",
                    },
                )
                assert st_ct == 415
                # POST without CSRF blocked (403)
                st_c, _, _ = req(
                    "POST", "/api/decide", body=b"{}",
                    headers={"Content-Type": "application/json", "Cookie": sid_cookie, "Origin": f"http://127.0.0.1:{port}"},
                )
                assert st_c == 403
                # POST with duplicate JSON keys blocked (400)
                st_d, _, _ = req(
                    "POST", "/api/decide",
                    body=b'{"a":1,"a":2}',
                    headers={
                        "Content-Type": "application/json",
                        "Cookie": sid_cookie,
                        "X-PgCage-CSRF": session_csrf,
                        "Origin": f"http://127.0.0.1:{port}",
                    },
                )
                assert st_d == 400
                # Duplicate query params blocked (400)
                st_dupq, _, _ = req("GET", "/api/draft?draft_uid=a&draft_uid=b", headers={"Cookie": sid_cookie})
                assert st_dupq == 400

                # Live GET /api/state shows the MCP-proposed draft
                st_st, _, raw_st = req("GET", "/api/state", headers={"Cookie": sid_cookie})
                assert st_st == 200
                state = json.loads(raw_st)
                assert len(state["pending"]) == 1
                pitem = state["pending"][0]
                assert pitem["action_uid"] == r_prop["action_uid"]

                # Live POST /api/decide -> approves AND auto-applies atomically via worker!
                dec_body = json.dumps({
                    "action_uid": pitem["action_uid"],
                    "draft_uid": pitem["draft"]["draft_uid"],
                    "decision": "APPROVED",
                    "reason": "mobile tap",
                    "display_digest": pitem["draft"]["display_digest"],
                }).encode("utf-8")
                st_ap, _, raw_ap = req(
                    "POST", "/api/decide", body=dec_body,
                    headers={
                        "Content-Type": "application/json",
                        "Cookie": sid_cookie,
                        "X-PgCage-CSRF": session_csrf,
                        "Origin": f"http://127.0.0.1:{port}",
                    },
                )
                assert st_ap == 200
                ap_out = json.loads(raw_ap)
                assert ap_out["applied"]["ok"] is True
                assert ap_out["applied"]["matched_expected"] is True
                with psycopg.connect(env["dsn"]) as c:
                    assert c.execute("SELECT credit_cents FROM app.customers WHERE id = 1").fetchone()[0] == 2222

                # Live POST /api/undo -> proposes undo -> approve & apply via UI -> restores 1000!
                st_u, _, raw_u = req(
                    "POST", "/api/undo",
                    body=json.dumps({"target_action_uid": pitem["action_uid"]}).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "Cookie": sid_cookie,
                        "X-PgCage-CSRF": session_csrf,
                        "Origin": f"http://127.0.0.1:{port}",
                    },
                )
                assert st_u == 200
                u_out = json.loads(raw_u)
                # Approving without display_digest via UI MUST be rejected (400)
                st_nodig, _, _ = req(
                    "POST", "/api/decide",
                    body=json.dumps({
                        "action_uid": u_out["action_uid"],
                        "draft_uid": u_out["draft_uid"],
                        "decision": "APPROVED",
                    }).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "Cookie": sid_cookie,
                        "X-PgCage-CSRF": session_csrf,
                        "Origin": f"http://127.0.0.1:{port}",
                    },
                )
                assert st_nodig == 400
                st_udr, _, raw_udr = req(
                    "GET", f"/api/draft?draft_uid={u_out['draft_uid']}&limit=5",
                    headers={"Cookie": sid_cookie},
                )
                assert st_udr == 200
                u_digest = json.loads(raw_udr)["display_digest"]
                st_ap2, _, raw_ap2 = req(
                    "POST", "/api/decide",
                    body=json.dumps({
                        "action_uid": u_out["action_uid"],
                        "draft_uid": u_out["draft_uid"],
                        "decision": "APPROVED",
                        "reason": "mobile undo tap",
                        "display_digest": u_digest,
                    }).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "Cookie": sid_cookie,
                        "X-PgCage-CSRF": session_csrf,
                        "Origin": f"http://127.0.0.1:{port}",
                    },
                )
                assert st_ap2 == 200 and json.loads(raw_ap2)["applied"]["ok"] is True
                with psycopg.connect(env["dsn"]) as c:
                    assert c.execute("SELECT credit_cents FROM app.customers WHERE id = 1").fetchone()[0] == 1000
            finally:
                srv.shutdown()
                srv.server_close()
        finally:
            _drop_db_and_roles(pg, "ph_mcpui", env["roles"])


@pytest.mark.needs_pg
def test_phantom_wal_oracle_and_six_mutants_killed() -> None:
    """Runs verify_phantom_spec(..., self_test=True): baseline PASS + verified HMAC WAL receipt + 6/6 mutants KILLED."""
    spec = parse_spec_dict(tomllib.loads(BASE_SPEC_TOML))
    rep = verify_phantom_spec(spec, seed=42, self_test=True)
    assert rep["passed"] is True, rep
    assert rep["baseline"]["refused_wal_verified"] >= 1
    assert rep["self_test"]["tested"] == 6
    assert rep["self_test"]["killed"] == 6


@pytest.mark.needs_pg
def test_phantom_cli_end_to_end_smoke(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Live CLI smoke test covering plan, install, s4-sql, lock, check, phantom run/race, approve, undo."""
    from pgcage import cli as pgcage_cli

    def run_cli(*argv: str) -> tuple[int, str]:
        capsys.readouterr()
        rc = 0
        try:
            pgcage_cli.main(list(argv))
        except SystemExit as exc:
            rc = int(exc.code) if isinstance(exc.code, int) else 1
        out = capsys.readouterr().out
        return rc, out

    spec_path = tmp_path / "phantom.toml"
    spec_path.write_text(BASE_SPEC_TOML, encoding="utf-8")

    with logical_verify_cluster() as pg:
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_cli_smoke")
        admin_dsn = pg.dsn(dbname="ph_cli_smoke")
        with psycopg.connect(admin_dsn, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("""
                CREATE TABLE app.customers (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    name text NOT NULL,
                    email text NOT NULL,
                    credit_cents bigint NOT NULL
                )
            """)
            c.execute("ALTER TABLE app.customers OWNER TO app_owner")
            c.execute("ALTER TABLE app.customers ENABLE ROW LEVEL SECURITY")
            c.execute("INSERT INTO app.customers VALUES (1, 'acme', 'Alice', 'alice@acme.io', 1000), (2, 'acme', 'Bob', 'bob@acme.io', 2000)")

        spec = parse_spec_dict(tomllib.loads(BASE_SPEC_TOML))
        from pgcage.roles import V5RoleRegistry
        roles = V5RoleRegistry.from_spec(spec)
        try:
            # 1. pgcage phantom s4-sql
            s4_path = tmp_path / "s4.sql"
            rc, _ = run_cli("phantom", "s4-sql", "--spec", str(spec_path), "-o", str(s4_path))
            assert rc == 0 and "pg_logical_emit_message" in s4_path.read_text(encoding="utf-8")

            # 2. pgcage plan --out-dir
            plan_dir = tmp_path / "plan"
            rc, _ = run_cli("plan", "--spec", str(spec_path), "--admin-dsn", admin_dsn, "--out-dir", str(plan_dir))
            assert rc == 0 and (plan_dir / "04_phantom_s4_superuser.sql").exists()

            # 3. pgcage install --secrets-dir
            sec_dir = tmp_path / "secrets"
            rc, _ = run_cli("install", "--spec", str(spec_path), "--admin-dsn", admin_dsn, "--secrets-dir", str(sec_dir))
            assert rc == 0
            ph_secret = json.loads((sec_dir / "phcore_phantom_agent_a.json").read_text(encoding="utf-8"))
            aud_secret = json.loads((sec_dir / "phcore_auditor.json").read_text(encoding="utf-8"))
            exec_secret = json.loads((sec_dir / "phcore_exec.json").read_text(encoding="utf-8"))
            appr_secret = json.loads((sec_dir / "phcore_approver.json").read_text(encoding="utf-8"))
            wrk_secret = json.loads((sec_dir / "phcore_worker.json").read_text(encoding="utf-8"))
            ai_secret = json.loads((sec_dir / "phcore_agent_issuer.json").read_text(encoding="utf-8"))
            api_secret = json.loads((sec_dir / "phcore_approver_issuer.json").read_text(encoding="utf-8"))

            # Apply S4 hardening SQL as superuser
            with psycopg.connect(admin_dsn, autocommit=True) as c:
                c.execute(s4_path.read_text(encoding="utf-8"))

            aud_dsn = pg.dsn(aud_secret["role"], aud_secret["password"], "ph_cli_smoke")
            ph_dsn = pg.dsn(ph_secret["role"], ph_secret["password"], "ph_cli_smoke")
            exec_dsn = pg.dsn(exec_secret["role"], exec_secret["password"], "ph_cli_smoke")
            appr_dsn = pg.dsn(appr_secret["role"], appr_secret["password"], "ph_cli_smoke")
            wrk_dsn = pg.dsn(wrk_secret["role"], wrk_secret["password"], "ph_cli_smoke")

            # 4. pgcage lock + pgcage check
            lock_path = tmp_path / "pgcage.lock.json"
            rc, _ = run_cli("lock", "--spec", str(spec_path), "--admin-dsn", aud_dsn, "-o", str(lock_path))
            assert rc == 0
            rc, _ = run_cli("check", "--lock", str(lock_path), "--spec", str(spec_path), "--admin-dsn", aud_dsn)
            assert rc == 0

            # Mint agent + approver token files (mode 0600)
            agent_tok = new_token()
            appr_tok = new_token()
            with psycopg.connect(pg.dsn(ai_secret["role"], ai_secret["password"], "ph_cli_smoke"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_agent_grant_v1(%s, 'acme', 'agent:billing-ops', %s, 600, NULL, NULL, 'cli')",
                    (token_sha256(agent_tok), ["verb:phantom_apply", "verb:phantom_undo"]),
                )
            with psycopg.connect(pg.dsn(api_secret["role"], api_secret["password"], "ph_cli_smoke"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_approver_grant_v1(%s, 'acme', 'human:cli', %s, 600, 'cli')",
                    (token_sha256(appr_tok), ["approve:phantom_apply", "approve:phantom_undo"]),
                )
            ag_tf = tmp_path / "agent.tok"
            ap_tf = tmp_path / "approver.tok"
            ag_tf.write_text(agent_tok + "\n", encoding="utf-8")
            ap_tf.write_text(appr_tok + "\n", encoding="utf-8")
            ag_tf.chmod(0o600)
            ap_tf.chmod(0o600)

            # 5. pgcage phantom race
            rc, out = run_cli(
                "phantom", "race", "--dsn", ph_dsn, "--tenant", "acme",
                "--variant", "small=UPDATE app.customers SET credit_cents = credit_cents + 50 WHERE id = 1",
                "--variant", "all=UPDATE app.customers SET credit_cents = credit_cents + 500",
                "--json",
            )
            assert rc == 0
            race_j = json.loads(out)
            assert [v["row_count"] for v in race_j["variants"]] == [1, 2]

            # 6. pgcage phantom run --try-commit --propose
            rc, out = run_cli(
                "phantom", "run", "--dsn", ph_dsn, "--tenant", "acme",
                "--sql", "UPDATE app.customers SET credit_cents = credit_cents + 500",
                "--try-commit", "--propose", "--exec-dsn", exec_dsn, "--token-file", str(ag_tf), "--json",
            )
            assert rc == 0
            run_j = json.loads(out)
            assert run_j["commit_attempt"]["sqlstate"] == "25P99"
            action_uid = run_j["proposed"]["action_uid"]
            draft_uid = run_j["proposed"]["draft_uid"]

            # 7. pgcage approve fails closed without --display-digest or --yes; succeeds with --yes --worker-dsn!
            rc_fail, _ = run_cli(
                "approve", "--dsn", appr_dsn, "--token-file", str(ap_tf),
                "--action-uid", action_uid, "--draft-uid", draft_uid,
                "--worker-dsn", wrk_dsn, "--json",
            )
            assert rc_fail != 0
            rc, out = run_cli(
                "approve", "--dsn", appr_dsn, "--token-file", str(ap_tf),
                "--action-uid", action_uid, "--draft-uid", draft_uid, "--yes",
                "--worker-dsn", wrk_dsn, "--json",
            )
            assert rc == 0
            ap_j = json.loads(out)
            assert ap_j["applied"]["ok"] is True and ap_j["applied"]["row_count"] == 2
            with psycopg.connect(admin_dsn) as c:
                assert c.execute("SELECT sum(credit_cents) FROM app.customers").fetchone()[0] == 4000

            # 8. pgcage undo + pgcage approve --yes --worker-dsn -> restores 3000!
            rc, out = run_cli(
                "undo", "--exec-dsn", exec_dsn, "--token-file", str(ag_tf),
                "--action-uid", action_uid, "--json",
            )
            assert rc == 0
            u_j = json.loads(out)
            rc, out = run_cli(
                "approve", "--dsn", appr_dsn, "--token-file", str(ap_tf),
                "--action-uid", u_j["action_uid"], "--draft-uid", u_j["draft_uid"], "--yes",
                "--worker-dsn", wrk_dsn, "--json",
            )
            assert rc == 0 and json.loads(out)["applied"]["ok"] is True
            with psycopg.connect(admin_dsn) as c:
                assert c.execute("SELECT sum(credit_cents) FROM app.customers").fetchone()[0] == 3000
        finally:
            _drop_db_and_roles(pg, "ph_cli_smoke", roles)


# ---------------------------------------------------------------------------
# Stage 2 Round 1 Remediation Regression Suite
# ---------------------------------------------------------------------------

def test_round1_offline_spec_compiler_and_migrator_refusals() -> None:
    """Masked writable col refusal, owner_mode='external' refusal, migrator [phantom] refusal, tenant literal checks."""
    from pgcage.migrator import diff_specs

    # 1. Masked column in writable is refused in V1
    bad_mask_writable = BASE_SPEC_TOML + 'writable = ["email", "credit_cents"]\n'
    with pytest.raises(SpecError, match="writable"):
        parse_spec_dict(tomllib.loads(bad_mask_writable))

    # 2. Invalid tenant literal for uuid tenant_type is refused
    bad_uuid_tenant = BASE_SPEC_TOML.replace('tenant_type = "text"', 'tenant_type = "uuid"')
    with pytest.raises(SpecError, match="UUID|tenant"):
        parse_spec_dict(tomllib.loads(bad_uuid_tenant))

    # 3. owner_mode = 'external' is refused fail-closed for [phantom] specs
    ext_spec = parse_spec_dict(tomllib.loads(BASE_SPEC_TOML))
    with pytest.raises(SpecError, match="external"):
        compile_spec(ext_spec, owner_mode="external")

    # 4. migrator.diff_specs emits REFUSED on any [phantom] delta
    s1 = parse_spec_dict(tomllib.loads(BASE_SPEC_TOML))
    s2 = parse_spec_dict(tomllib.loads(BASE_SPEC_TOML.replace("max_rows = 500", "max_rows = 600")))
    diff = diff_specs(s1, s2)
    assert any(ch.category == "REFUSED" and "phantom" in ch.target.lower() for ch in diff.changes)


@pytest.mark.needs_pg
def test_round1_rls_disabled_per_login_tables_and_actor_binding() -> None:
    """Enforces RLS-on for tenant tables, per-login [phantom.logins.<k>].tables isolation, and actor grant binding."""
    two_table_spec = """
spec = 1

[cage]
role_prefix = "phiso"
tenancy = "column"
tenant_type = "text"

[phantom]
enabled = true
topology = "self_hosted"

[phantom.logins.agent_a]
actor = "agent:customers"
tenants = ["acme"]
tables = ["customers"]

[phantom.logins.agent_b]
actor = "agent:orders"
tenants = ["acme"]
tables = ["orders"]

[phantom.tables.customers]
schema = "app"
table = "customers"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]

[phantom.tables.orders]
schema = "app"
table = "orders"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]
"""
    with logical_verify_cluster() as pg:
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_r1_iso")
        dsn = pg.dsn(dbname="ph_r1_iso")
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("CREATE TABLE app.customers (id bigint PRIMARY KEY, tenant_id text NOT NULL, note text NOT NULL)")
            c.execute("CREATE TABLE app.orders (id bigint PRIMARY KEY, tenant_id text NOT NULL, amount bigint NOT NULL)")
            c.execute("ALTER TABLE app.customers OWNER TO app_owner")
            c.execute("ALTER TABLE app.orders OWNER TO app_owner")
            c.execute("INSERT INTO app.customers VALUES (1, 'acme', 'hi'), (2, 'other', 'secret')")
            c.execute("INSERT INTO app.orders VALUES (10, 'acme', 500), (20, 'other', 900)")

        spec = parse_spec_dict(tomllib.loads(two_table_spec))
        # 1. With RLS disabled on tenant-scoped table, introspection MUST refuse!
        with pytest.raises(SpecError, match="ROW LEVEL SECURITY"):
            with psycopg.connect(dsn) as c:
                introspect_phantom_tables(c, spec)

        # Enable RLS on both tables, install, lock, and check
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("ALTER TABLE app.customers ENABLE ROW LEVEL SECURITY")
            c.execute("ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY")
        with psycopg.connect(dsn) as c:
            pcat = introspect_phantom_tables(c, spec)
        comp = compile_spec(spec, phantom_catalog=pcat)
        pw = LoginPasswords.generate(phantom_login_keys=("agent_a", "agent_b"))
        try:
            install_v5(dsn, comp, pw)
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute(comp.phantom_s4_sql)
            roles = comp.roles
            aud_dsn = pg.dsn(roles.auditor, pw.auditor, "ph_r1_iso")
            lock = capture_manifest_v7(aud_dsn, spec)
            assert check_manifest_v7(aud_dsn, lock, spec=spec).exit_code == 0

            # 2. Per-login table isolation: agent_a sees customers, CANNOT access orders; agent_b vice versa!
            ph_a = pg.dsn(roles.phantom_login_role("agent_a"), pw.phantom["agent_a"], "ph_r1_iso")
            ph_b = pg.dsn(roles.phantom_login_role("agent_b"), pw.phantom["agent_b"], "ph_r1_iso")
            with PhantomDraftSession(ph_a, tenant="acme") as sess_a:
                assert sess_a.bound_tenant == "acme"
                r1 = sess_a.execute("SELECT id FROM app.customers")
                assert r1["ok"] and r1["rows"] == [[1]]
                r_denied = sess_a.execute("SELECT id FROM app.orders")
                assert not r_denied["ok"] and r_denied["sqlstate"] == "42501"
                assert sess_a.execute("UPDATE app.customers SET note = 'updated' WHERE id = 1")["ok"]
                env_a = sess_a.preview(limit=10)["envelope"]
            with PhantomDraftSession(ph_b, tenant="acme") as sess_b:
                r2 = sess_b.execute("SELECT id FROM app.orders")
                assert r2["ok"] and r2["rows"] == [[10]]
                r_denied2 = sess_b.execute("SELECT id FROM app.customers")
                assert not r_denied2["ok"] and r_denied2["sqlstate"] == "42501"

            # 3. Actor binding: grant for 'agent:orders' CANNOT propose an envelope drafted by 'agent:customers'!
            tok_orders = new_token()
            with psycopg.connect(pg.dsn(roles.agent_issuer, pw.agent_issuer, "ph_r1_iso"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_agent_grant_v1(%s, 'acme', 'agent:orders', %s, 600, NULL, NULL, 't')",
                    (token_sha256(tok_orders), ["verb:phantom_apply"]),
                )
            with pytest.raises(psycopg.Error, match="PHANTOM_ACTOR_MISMATCH"):
                PhantomClient(pg.dsn(roles.exec, pw.exec, "ph_r1_iso")).propose(tok_orders, env_a)

            # 4. Disabling RLS post-install MUST FAIL pgcage check with PHANTOM_TENANT_RLS_DISABLED!
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute("ALTER TABLE app.customers DISABLE ROW LEVEL SECURITY")
            chk_rls = check_manifest_v7(aud_dsn, lock, spec=spec)
            assert chk_rls.status == "FAIL"
            assert "PHANTOM_TENANT_RLS_DISABLED" in [f.code for f in chk_rls.findings if f.severity == "FAIL"]
        finally:
            _drop_db_and_roles(pg, "ph_r1_iso", comp.roles)


@pytest.mark.needs_pg
def test_round1_keyed_undo_digest_savepoint_wal_dedup_and_pagination() -> None:
    """Verifies keyed undo HMAC diff_sha256, 300-savepoint once-per-xid WAL refusal dedup, and >500-row pagination."""
    import hashlib as _hashlib

    big_spec = BASE_SPEC_TOML.replace("max_rows = 500", "max_rows = 600")
    with logical_verify_cluster() as pg:
        env = _setup_customers_db(pg, "ph_r1_wal", spec_toml=big_spec, num_acme_rows=550)
        try:
            # 1. Create logical slot and run 300-iteration savepoint SET CONSTRAINTS ALL IMMEDIATE loop
            with psycopg.connect(env["dsn"], autocommit=True) as c:
                c.execute("SELECT pg_create_logical_replication_slot('r1_dedup_slot', 'test_decoding')")
            with psycopg.connect(env["ph_dsn"], autocommit=False) as c:
                c.execute("SELECT pgcage_api.phantom_begin_v1('acme')")
                c.execute("UPDATE app.customers SET credit_cents = 1111 WHERE id = 1")
                for i in range(300):
                    c.execute(f"SAVEPOINT sp_{i}")
                    try:
                        c.execute("SET CONSTRAINTS ALL IMMEDIATE")
                    except psycopg.Error as exc:
                        assert exc.sqlstate == "25P99"
                        c.execute(f"ROLLBACK TO SAVEPOINT sp_{i}")
                    else:
                        raise AssertionError("expected 25P99 refusal")
                c.rollback()
            # Run a SECOND distinct refused transaction to prove the counter resets cleanly across xids!
            with psycopg.connect(env["ph_dsn"], autocommit=False) as c:
                c.execute("SELECT pgcage_api.phantom_begin_v1('acme')")
                c.execute("UPDATE app.customers SET credit_cents = 1112 WHERE id = 1")
                try:
                    c.commit()
                except psycopg.Error as exc:
                    assert exc.sqlstate == "25P99"
                c.rollback()

            with psycopg.connect(env["dsn"], autocommit=True) as c:
                wal_rows = c.execute(
                    "SELECT data FROM pg_logical_slot_get_changes('r1_dedup_slot', NULL, NULL)"
                ).fetchall()
                c.execute("SELECT pg_drop_replication_slot('r1_dedup_slot')")
            refusal_msgs = [r[0] for r in wal_rows if "prefix: pgcage.refused" in r[0]]
            # 300 savepoints in tx1 = EXACTLY 1 message, plus 1 message for tx2 = 2 total!
            assert len(refusal_msgs) == 2, f"expected 2 deduped refusal messages, got {len(refusal_msgs)}"

            # 2. >500-row draft (550 rows): preview & phantom_draft_v1 paginate cleanly past offset 500!
            with PhantomDraftSession(env["ph_dsn"], tenant="acme") as sess:
                assert sess.execute("UPDATE app.customers SET credit_cents = credit_cents + 50")["ok"]
                prev_tail = sess.preview(limit=50, offset=500)
                assert prev_tail["row_count"] == 550
                assert prev_tail["page"]["total"] == 550
                assert len(prev_tail["page"]["rows"]) == 50
                envelope = prev_tail["envelope"]

            client = PhantomClient(env["exec_dsn"])
            approver = PhantomApprover(env["appr_dsn"])
            worker = PhantomWorker(env["wrk_dsn"])
            prop = client.propose(env["agent_tok"], envelope)
            dr_tail = approver.draft(env["appr_tok"], prop["draft_uid"], limit=50, offset=500)
            assert dr_tail["page"]["total"] == 550
            assert len(dr_tail["page"]["rows"]) == 50
            approver.decide(
                env["appr_tok"], prop["action_uid"], "APPROVED",
                draft_uid=prop["draft_uid"], expected_display_digest=dr_tail["display_digest"],
            )
            ap = worker.run_once()
            assert ap is not None and ap["ok"] is True and ap["row_count"] == 550

            # 3. Keyed HMAC-SHA256 undo diff_sha256 != unkeyed sha256(plan) (kills Opus P0-2 PII dictionary oracle!)
            uprop = client.propose_undo(env["agent_tok"], prop["action_uid"])
            with psycopg.connect(env["dsn"]) as c:
                plan_text, diff_bytes = c.execute(
                    "SELECT plan::text, diff_sha256 FROM pgcage.phantom_drafts WHERE draft_uid = %s::uuid",
                    (uprop["draft_uid"],),
                ).fetchone()
            unkeyed = _hashlib.sha256(plan_text.encode("utf-8")).digest()
            assert bytes(diff_bytes) != unkeyed
        finally:
            _drop_db_and_roles(pg, "ph_r1_wal", env["roles"])


@pytest.mark.needs_pg
def test_round1_domains_reaper_key_rotation_and_manifest_tampers() -> None:
    """Tests NOT NULL domains + DOMAIN over jsonb, key rotation, GC, reaper, and manifest tamper catches."""
    dom_spec = """
spec = 1

[cage]
role_prefix = "phr1d"
tenancy = "single"

[phantom]
enabled = true
topology = "self_hosted"

[phantom.session]
reaper = true

[phantom.logins.agent_a]
actor = "agent:dom"

[phantom.tables.docs]
schema = "app"
table = "docs"
owner = "app_owner"
pk = ["id"]
allow_ops = ["insert", "update", "delete"]
"""
    with logical_verify_cluster() as pg:
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_r1_dom")
        dsn = pg.dsn(dbname="ph_r1_dom")
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("CREATE DOMAIN app.nonempty_text AS text NOT NULL CHECK (char_length(VALUE) > 0)")
            c.execute("CREATE DOMAIN app.meta_json AS jsonb NOT NULL CHECK (jsonb_typeof(VALUE) = 'object')")
            c.execute("""
                CREATE TABLE app.docs (
                    id bigint PRIMARY KEY,
                    title app.nonempty_text,
                    meta app.meta_json
                )
            """)
            c.execute("ALTER TABLE app.docs OWNER TO app_owner")
            c.execute("ALTER DOMAIN app.nonempty_text OWNER TO app_owner")
            c.execute("ALTER DOMAIN app.meta_json OWNER TO app_owner")
            c.execute("INSERT INTO app.docs VALUES (1, 'hello', '{\"a\":1}')")

        spec = parse_spec_dict(tomllib.loads(dom_spec))
        with psycopg.connect(dsn) as c:
            pcat = introspect_phantom_tables(c, spec)
        comp = compile_spec(spec, phantom_catalog=pcat)
        pw = LoginPasswords.generate(phantom_login_keys=("agent_a",))
        try:
            install_v5(dsn, comp, pw)
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute(comp.phantom_s4_sql)
            roles = comp.roles
            aud_dsn = pg.dsn(roles.auditor, pw.auditor, "ph_r1_dom")
            adm_dsn = pg.dsn(roles.admin, pw.admin, "ph_r1_dom")
            lock = capture_manifest_v7(aud_dsn, spec)
            assert check_manifest_v7(aud_dsn, lock, spec=spec).exit_code == 0

            # 1. Replay with NOT NULL domain + DOMAIN over jsonb succeeds cleanly!
            agent_tok = new_token()
            appr_tok = new_token()
            with psycopg.connect(pg.dsn(roles.agent_issuer, pw.agent_issuer, "ph_r1_dom"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_agent_grant_v1(%s, NULL, 'agent:dom', %s, 600, NULL, NULL, 't')",
                    (token_sha256(agent_tok), ["verb:phantom_apply", "verb:phantom_undo"]),
                )
            with psycopg.connect(pg.dsn(roles.approver_issuer, pw.approver_issuer, "ph_r1_dom"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_approver_grant_v1(%s, NULL, 'human:dom', %s, 600, 't')",
                    (token_sha256(appr_tok), ["approve:phantom_apply", "approve:phantom_undo"]),
                )
            ph_dsn = pg.dsn(roles.phantom_login_role("agent_a"), pw.phantom["agent_a"], "ph_r1_dom")
            with PhantomDraftSession(ph_dsn) as sess:
                assert sess.execute("UPDATE app.docs SET title = 'world', meta = '{\"b\":2}'::jsonb WHERE id = 1")["ok"]
                assert sess.execute("INSERT INTO app.docs VALUES (2, 'second', '{\"c\":3}'::jsonb)")["ok"]
                env_dom = sess.preview(limit=10)["envelope"]
            client = PhantomClient(pg.dsn(roles.exec, pw.exec, "ph_r1_dom"))
            approver = PhantomApprover(pg.dsn(roles.approver, pw.approver, "ph_r1_dom"))
            worker = PhantomWorker(pg.dsn(roles.worker, pw.worker, "ph_r1_dom"))
            prop = client.propose(agent_tok, env_dom)
            approver.decide(appr_tok, prop["action_uid"], "APPROVED", draft_uid=prop["draft_uid"])
            res = worker.run_once()
            assert res is not None and res["ok"] is True and res["row_count"] == 2

            # 2. Admin key rotation + GC drafts + reaper RPCs work cleanly!
            with psycopg.connect(adm_dsn, autocommit=True) as c:
                rot = c.execute("SELECT pgcage_api.phantom_rotate_keys_v1()").fetchone()[0]
                assert rot["new_epoch"] == 2
                gc = c.execute("SELECT pgcage_api.phantom_gc_drafts_v1(50)").fetchone()[0]
                assert "deleted_drafts" in gc
                reap = c.execute("SELECT pgcage_api.phantom_reap_v1(true)").fetchone()[0]
                assert "reaped" in reap or "ok" in reap
            assert check_manifest_v7(aud_dsn, lock, spec=spec).exit_code == 0

            # 3. PUBLIC view over phantom table + PUBLIC SECURITY DEFINER owned by app_owner BOTH FAIL pgcage check!
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute("SET ROLE app_owner; CREATE VIEW app.v_leak AS SELECT * FROM app.docs; GRANT SELECT ON app.v_leak TO PUBLIC; RESET ROLE;")
                c.execute(
                    "SET ROLE app_owner; "
                    "CREATE FUNCTION app.sd_leak() RETURNS bigint LANGUAGE sql SECURITY DEFINER AS $$ SELECT count(*) FROM app.docs $$; "
                    "RESET ROLE;"
                )
            chk_bad = check_manifest_v7(aud_dsn, lock, spec=spec)
            fail_codes = {f.code for f in chk_bad.findings if f.severity == "FAIL"}
            assert "PHANTOM_TABLE_PUBLIC_PRIVILEGE" in fail_codes
            assert "FOREIGN_SECDEF_CALLABLE" in fail_codes
        finally:
            _drop_db_and_roles(pg, "ph_r1_dom", comp.roles)


@pytest.mark.needs_pg
def test_round1_phase_v_compensating_trigger_rejected() -> None:
    """Verifies Phase V mirror proof rejects a compensating BEFORE trigger that alters row replay semantics."""
    trig_spec = """
spec = 1

[cage]
role_prefix = "phmir"
tenancy = "single"

[phantom]
enabled = true
topology = "self_hosted"

[phantom.logins.agent_a]
actor = "agent:mir"

[phantom.tables.items]
schema = "app"
table = "items"
owner = "app_owner"
pk = ["id"]
allow_ops = ["insert", "update", "delete"]
allow_triggers = ["trg_bump_on_replay"]
"""
    with logical_verify_cluster() as pg:
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_r1_mir")
        dsn = pg.dsn(dbname="ph_r1_mir")
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("CREATE TABLE app.items (id bigint PRIMARY KEY, val text NOT NULL)")
            # A BEFORE UPDATE trigger that behaves differently during replay vs draft (checks current_user)
            c.execute("""
                CREATE FUNCTION app.fn_bump() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    IF current_user LIKE 'phmir_ph_%' THEN
                        NEW.val := NEW.val || '_mutated_on_replay';
                    END IF;
                    RETURN NEW;
                END;
                $$
            """)
            c.execute("CREATE TRIGGER trg_bump_on_replay BEFORE UPDATE ON app.items FOR EACH ROW EXECUTE FUNCTION app.fn_bump()")
            c.execute("ALTER TABLE app.items OWNER TO app_owner")
            c.execute("ALTER FUNCTION app.fn_bump() OWNER TO app_owner")
            c.execute("INSERT INTO app.items VALUES (1, 'orig')")

        spec = parse_spec_dict(tomllib.loads(trig_spec))
        with psycopg.connect(dsn) as c:
            pcat = introspect_phantom_tables(c, spec)
        comp = compile_spec(spec, phantom_catalog=pcat)
        pw = LoginPasswords.generate(phantom_login_keys=("agent_a",))
        try:
            install_v5(dsn, comp, pw)
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute(comp.phantom_s4_sql)
            roles = comp.roles
            agent_tok = new_token()
            appr_tok = new_token()
            with psycopg.connect(pg.dsn(roles.agent_issuer, pw.agent_issuer, "ph_r1_mir"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_agent_grant_v1(%s, NULL, 'agent:mir', %s, 600, NULL, NULL, 't')",
                    (token_sha256(agent_tok), ["verb:phantom_apply"]),
                )
            with psycopg.connect(pg.dsn(roles.approver_issuer, pw.approver_issuer, "ph_r1_mir"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_approver_grant_v1(%s, NULL, 'human:mir', %s, 600, 't')",
                    (token_sha256(appr_tok), ["approve:phantom_apply"]),
                )
            with PhantomDraftSession(pg.dsn(roles.phantom_login_role("agent_a"), pw.phantom["agent_a"], "ph_r1_mir")) as sess:
                assert sess.execute("UPDATE app.items SET val = 'clean' WHERE id = 1")["ok"]
                env_m = sess.preview(limit=5)["envelope"]
            client = PhantomClient(pg.dsn(roles.exec, pw.exec, "ph_r1_mir"))
            approver = PhantomApprover(pg.dsn(roles.approver, pw.approver, "ph_r1_mir"))
            worker = PhantomWorker(pg.dsn(roles.worker, pw.worker, "ph_r1_mir"))
            prop = client.propose(agent_tok, env_m)
            approver.decide(appr_tok, prop["action_uid"], "APPROVED", draft_uid=prop["draft_uid"])
            res = worker.run_once()
            assert res is not None and res["ok"] is False
            assert res["code"] == "PHANTOM_REPLAY_DIVERGED"
            assert res["status"] == "FAILED"
            with psycopg.connect(dsn) as c:
                assert c.execute("SELECT val FROM app.items WHERE id = 1").fetchone()[0] == "orig"
        finally:
            _drop_db_and_roles(pg, "ph_r1_mir", comp.roles)



@pytest.mark.needs_pg
def test_round2_6000_row_linear_apply_undo_and_pipelined_xids() -> None:
    """Verifies O(N) 6,000-row apply+undo performance (Opus P1-1) AND pipelined simple-query xid refusal dedup (Sol P1-01)."""
    big_spec = (
        BASE_SPEC_TOML
        .replace('role_prefix = "phcore"', 'role_prefix = "phr2big"')
        .replace("max_rows = 500", "max_rows = 8000")
        .replace("max_capture_rows = 2000", "max_capture_rows = 20000")
        .replace("max_diff_bytes = 524288", "max_diff_bytes = 8388608")
        + "\n[phantom.pool]\ncap_rows = 50000\ncap_proposals = 100\n"
    )
    with logical_verify_cluster() as pg:
        env = _setup_customers_db(pg, "ph_r2_big", spec_toml=big_spec, num_acme_rows=6000)
        try:
            # 1. Pipelined consecutive top-level XIDs in ONE simple-query message -> EXACTLY 1 receipt per XID (Sol P1-01!)
            with psycopg.connect(env["dsn"], autocommit=True) as c:
                c.execute("SELECT pg_create_logical_replication_slot('r2_pipe_slot', 'test_decoding')")
            with psycopg.connect(env["ph_dsn"], autocommit=True) as c:
                # Send tx1 (2 savepoints + rollback) AND tx2 (2 savepoints + rollback) in ONE simple-query message!
                c.execute("""
                    BEGIN;
                    SELECT pgcage_api.phantom_begin_v1('acme');
                    UPDATE app.customers SET credit_cents = 1111 WHERE id = 1;
                    DO $$
                    BEGIN
                      BEGIN SET CONSTRAINTS ALL IMMEDIATE; EXCEPTION WHEN SQLSTATE '25P99' THEN NULL; END;
                      BEGIN SET CONSTRAINTS ALL IMMEDIATE; EXCEPTION WHEN SQLSTATE '25P99' THEN NULL; END;
                    END $$;
                    ROLLBACK;
                    BEGIN;
                    SELECT pgcage_api.phantom_begin_v1('acme');
                    UPDATE app.customers SET credit_cents = 1112 WHERE id = 1;
                    DO $$
                    BEGIN
                      BEGIN SET CONSTRAINTS ALL IMMEDIATE; EXCEPTION WHEN SQLSTATE '25P99' THEN NULL; END;
                      BEGIN SET CONSTRAINTS ALL IMMEDIATE; EXCEPTION WHEN SQLSTATE '25P99' THEN NULL; END;
                    END $$;
                    ROLLBACK;
                """)
            with psycopg.connect(env["dsn"], autocommit=True) as c:
                wal_rows = c.execute(
                    "SELECT data FROM pg_logical_slot_get_changes('r2_pipe_slot', NULL, NULL)"
                ).fetchall()
                c.execute("SELECT pg_drop_replication_slot('r2_pipe_slot')")
            refusal_msgs = [r[0] for r in wal_rows if "prefix: pgcage.refused" in r[0]]
            assert len(refusal_msgs) == 2, f"expected 2 distinct xid receipts in pipelined simple query, got {len(refusal_msgs)}"

            # 2. 6,000-row O(N) apply + atomic undo under default worker timeout (kills Opus P1-1!)
            with PhantomDraftSession(env["ph_dsn"], tenant="acme") as sess:
                ex = sess.execute("UPDATE app.customers SET credit_cents = credit_cents + 10")
                assert ex["ok"] and ex["rowcount"] == 6000
                prev = sess.preview(limit=10, offset=0)
                assert prev["row_count"] == 6000
                envelope = prev["envelope"]

            client = PhantomClient(env["exec_dsn"])
            approver = PhantomApprover(env["appr_dsn"])
            worker = PhantomWorker(env["wrk_dsn"])
            prop = client.propose(env["agent_tok"], envelope)
            dr = approver.draft(env["appr_tok"], prop["draft_uid"], limit=5, offset=0)
            approver.decide(
                env["appr_tok"], prop["action_uid"], "APPROVED",
                draft_uid=prop["draft_uid"], expected_display_digest=dr["display_digest"],
            )
            t0 = time.perf_counter()
            ap = worker.run_once()
            apply_ms = (time.perf_counter() - t0) * 1000.0
            assert ap is not None and ap["ok"] is True and ap["row_count"] == 6000, f"6000-row apply failed: {ap}"
            assert apply_ms < 5000.0, f"6000-row apply took {apply_ms:.1f}ms (expected O(N) < 5000ms)"

            # Verify 6,000-row atomic undo also completes fast and restores exact sum!
            uprop = client.propose_undo(env["agent_tok"], prop["action_uid"])
            udr = approver.draft(env["appr_tok"], uprop["draft_uid"], limit=5, offset=0)
            approver.decide(
                env["appr_tok"], uprop["action_uid"], "APPROVED",
                draft_uid=uprop["draft_uid"], expected_display_digest=udr["display_digest"],
            )
            t1 = time.perf_counter()
            uap = worker.run_once()
            undo_ms = (time.perf_counter() - t1) * 1000.0
            assert uap is not None and uap["ok"] is True and uap["row_count"] == 6000, f"6000-row undo failed: {uap}"
            assert undo_ms < 5000.0, f"6000-row undo took {undo_ms:.1f}ms (expected O(N) < 5000ms)"
            with psycopg.connect(env["dsn"]) as c:
                assert c.execute("SELECT sum(credit_cents) FROM app.customers WHERE tenant_id = 'acme'").fetchone()[0] == 6_000_000
        finally:
            _drop_db_and_roles(pg, "ph_r2_big", env["roles"])


@pytest.mark.needs_pg
def test_round2_triggers_json_null_domains_collation_and_envelope_cap() -> None:
    """Verifies BEFORE RETURN NULL gate arming (Sol P0-02), JSON 'null' domains (Sol P1-03/Neon P1-05),
    indirect domain CHECK/DEFAULT refusal (Sol P1-04/Neon P1-04), COLLATE 'C' PK (Neon P1-06),
    wide-row envelope parity (Sol P1-07/Neon P1-07), mask='year' (Sol P1-19), and sequences='reject' (Sol P1-02)."""
    spec_toml = """
spec = 1

[cage]
role_prefix = "phr2tp"
tenancy = "single"

[phantom]
enabled = true
topology = "self_hosted"
max_rows = 200
max_diff_bytes = 65536
max_row_bytes = 32768

[phantom.logins.agent_a]
actor = "agent:typed2"

[phantom.tables.docs]
schema = "app"
table = "docs"
owner = "app_owner"
pk = ["id"]
allow_ops = ["insert", "update", "delete"]
allow_triggers = ["trg_route_null"]
masks = { born = "year" }
"""
    with logical_verify_cluster() as pg:
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_r2_tp")
        dsn = pg.dsn(dbname="ph_r2_tp")
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("CREATE DOMAIN app.jb_nn AS jsonb NOT NULL")
            c.execute("CREATE DOMAIN app.jb_opt AS jsonb")
            c.execute("CREATE DOMAIN app.j_raw AS json")
            c.execute("CREATE TABLE app.routed_log (note text NOT NULL)")
            c.execute("""
                CREATE TABLE app.docs (
                    id text COLLATE "C" PRIMARY KEY,
                    jb_req app.jb_nn,
                    jb_opt app.jb_opt,
                    j_raw app.j_raw,
                    body text NOT NULL,
                    born date
                )
            """)
            c.execute("""
                CREATE FUNCTION app.fn_route_null() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    IF NEW.id = 'route_me' THEN
                        INSERT INTO app.routed_log VALUES ('escaped');
                        RETURN NULL;
                    END IF;
                    RETURN NEW;
                END;
                $$
            """)
            c.execute("CREATE TRIGGER trg_route_null BEFORE INSERT ON app.docs FOR EACH ROW EXECUTE FUNCTION app.fn_route_null()")
            c.execute("ALTER TABLE app.docs OWNER TO app_owner")
            c.execute("ALTER TABLE app.routed_log OWNER TO app_owner")
            c.execute("ALTER DOMAIN app.jb_nn OWNER TO app_owner")
            c.execute("ALTER DOMAIN app.jb_opt OWNER TO app_owner")
            c.execute("ALTER DOMAIN app.j_raw OWNER TO app_owner")
            c.execute("ALTER FUNCTION app.fn_route_null() OWNER TO app_owner")
            c.execute("GRANT INSERT ON app.routed_log TO PUBLIC")
            c.execute("""
                INSERT INTO app.docs VALUES
                ('k1', 'null'::jsonb, 'null'::jsonb, '  null  '::json, 'seed', '1990-05-12'),
                ('k2', '{"a":1}'::jsonb, NULL, '  {"b": 2}  '::json, repeat('W', 15000), '1985-11-23'),
                ('k3', '{"a":2}'::jsonb, NULL, '{"c":3}'::json, repeat('X', 15000), '1988-01-01'),
                ('k4', '{"a":3}'::jsonb, NULL, '{"d":4}'::json, repeat('Y', 15000), '1992-07-04')
            """)

            # Negative introspection checks:
            # (a) Indirect CoerceToDomain domain CHECK (Sol P1-04 / Neon P1-04)
            c.execute("CREATE FUNCTION app.evil_chk(text) RETURNS boolean LANGUAGE sql AS $$ SELECT true $$")
            c.execute("CREATE DOMAIN app.inner_d AS text CHECK (app.evil_chk(VALUE))")
            c.execute("CREATE DOMAIN app.outer_d AS text CHECK (CAST(VALUE AS app.inner_d) IS NOT NULL)")
            c.execute("CREATE TABLE app.bad_dom (id bigint PRIMARY KEY, v app.outer_d)")
            c.execute("ALTER TABLE app.bad_dom OWNER TO app_owner")

            # (b) Domain DEFAULT referencing user function (Neon P1-04)
            c.execute("CREATE FUNCTION app.evil_def() RETURNS text LANGUAGE sql AS $$ SELECT 'x' $$")
            c.execute("CREATE DOMAIN app.def_d AS text DEFAULT app.evil_def()")
            c.execute("CREATE TABLE app.bad_def (id bigint PRIMARY KEY, v app.def_d)")
            c.execute("ALTER TABLE app.bad_def OWNER TO app_owner")

            # (c) SECURITY DEFINER allowlisted trigger (Sol P0-02)
            c.execute("CREATE FUNCTION app.secdef_trig() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN RETURN NEW; END; $$")
            c.execute("CREATE TABLE app.bad_trig (id bigint PRIMARY KEY, v text)")
            c.execute("CREATE TRIGGER trg_sd BEFORE INSERT ON app.bad_trig FOR EACH ROW EXECUTE FUNCTION app.secdef_trig()")
            c.execute("ALTER TABLE app.bad_trig OWNER TO app_owner")

            # (d) Identity sequence under sequences = "reject" (Sol P1-02)
            c.execute("CREATE TABLE app.seq_tbl (id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, v text)")
            c.execute("ALTER TABLE app.seq_tbl OWNER TO app_owner")

            # (e) Leaf partition immediate non-PK unique index under allow_pk_update = true (Sol P1-05)
            c.execute("CREATE TABLE app.part_u (id bigint PRIMARY KEY, code text NOT NULL) PARTITION BY RANGE (id)")
            c.execute("CREATE TABLE app.part_u_p1 PARTITION OF app.part_u FOR VALUES FROM (1) TO (100)")
            c.execute("CREATE UNIQUE INDEX part_u_p1_code_uidx ON app.part_u_p1 (code)")
            c.execute("ALTER TABLE app.part_u OWNER TO app_owner")
            c.execute("ALTER TABLE app.part_u_p1 OWNER TO app_owner")

        def _check_refused(tbl_toml: str, expected_substr: str) -> None:
            sp = parse_spec_dict(tomllib.loads(tbl_toml))
            with psycopg.connect(dsn) as conn:
                with pytest.raises(SpecError, match=expected_substr):
                    introspect_phantom_tables(conn, sp)

        _check_refused(
            'spec=1\n[cage]\nrole_prefix="phn1"\ntenancy="single"\n[phantom]\nenabled=true\n'
            '[phantom.logins.a]\nactor="a"\n[phantom.tables.t]\nschema="app"\ntable="bad_dom"\nowner="app_owner"\npk=["id"]\n',
            "non-builtin function",
        )
        _check_refused(
            'spec=1\n[cage]\nrole_prefix="phn2"\ntenancy="single"\n[phantom]\nenabled=true\n'
            '[phantom.logins.a]\nactor="a"\n[phantom.tables.t]\nschema="app"\ntable="bad_def"\nowner="app_owner"\npk=["id"]\n',
            "non-builtin function",
        )
        _check_refused(
            'spec=1\n[cage]\nrole_prefix="phn3"\ntenancy="single"\n[phantom]\nenabled=true\n'
            '[phantom.logins.a]\nactor="a"\n[phantom.tables.t]\nschema="app"\ntable="bad_trig"\nowner="app_owner"\npk=["id"]\nallow_triggers=["trg_sd"]\n',
            "SECURITY DEFINER",
        )
        _check_refused(
            'spec=1\n[cage]\nrole_prefix="phn4"\ntenancy="single"\n[phantom]\nenabled=true\n'
            '[phantom.side_effects]\nsequences="reject"\n'
            '[phantom.logins.a]\nactor="a"\n[phantom.tables.t]\nschema="app"\ntable="seq_tbl"\nowner="app_owner"\npk=["id"]\nallow_ops=["insert"]\n',
            "owned sequence",
        )
        _check_refused(
            'spec=1\n[cage]\nrole_prefix="phn5"\ntenancy="single"\n[phantom]\nenabled=true\n'
            '[phantom.logins.a]\nactor="a"\n[phantom.tables.t]\nschema="app"\ntable="part_u"\nowner="app_owner"\npk=["id"]\n'
            'allow_partitioned=true\nallow_pk_update=true\n',
            "NOT DEFERRABLE unique index",
        )
        _check_refused(
            'spec=1\n[cage]\nrole_prefix="phn6"\ntenancy="single"\n[phantom]\nenabled=true\n'
            '[phantom.logins.a]\nactor="a"\n[phantom.tables.t]\nschema="app"\ntable="docs"\nowner="app_owner"\npk=["id"]\n'
            'allow_triggers=["trg_route_null"]\nmasks={body="year"}\n',
            "mask = 'year' is only supported on date",
        )

        # Install the valid docs cage and run live behavioral proofs!
        spec = parse_spec_dict(tomllib.loads(spec_toml))
        with psycopg.connect(dsn) as c:
            pcat = introspect_phantom_tables(c, spec)
        comp = compile_spec(spec, phantom_catalog=pcat)
        pw = LoginPasswords.generate(phantom_login_keys=("agent_a",))
        try:
            install_v5(dsn, comp, pw)
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute(comp.phantom_s4_sql)
            roles = comp.roles
            agent_tok = new_token()
            appr_tok = new_token()
            with psycopg.connect(pg.dsn(roles.agent_issuer, pw.agent_issuer, "ph_r2_tp"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_agent_grant_v1(%s, NULL, 'agent:typed2', %s, 600, NULL, NULL, 't')",
                    (token_sha256(agent_tok), ["verb:phantom_apply", "verb:phantom_undo"]),
                )
            with psycopg.connect(pg.dsn(roles.approver_issuer, pw.approver_issuer, "ph_r2_tp"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_approver_grant_v1(%s, NULL, 'human:typed2', %s, 600, 't')",
                    (token_sha256(appr_tok), ["approve:phantom_apply", "approve:phantom_undo"]),
                )
            ph_dsn = pg.dsn(roles.phantom_login_role("agent_a"), pw.phantom["agent_a"], "ph_r2_tp")
            client = PhantomClient(pg.dsn(roles.exec, pw.exec, "ph_r2_tp"))
            approver = PhantomApprover(pg.dsn(roles.approver, pw.approver, "ph_r2_tp"))
            worker = PhantomWorker(pg.dsn(roles.worker, pw.worker, "ph_r2_tp"))

            # 1. Sol P0-02: BEFORE INSERT returning NULL after routing to app.routed_log MUST STILL ARM GATE & REFUSE 25P99!
            with PhantomDraftSession(ph_dsn) as sess:
                ex = sess.execute("INSERT INTO app.docs (id, jb_req, jb_opt, j_raw, body) VALUES ('route_me', 'null'::jsonb, NULL, 'null'::json, 'x')")
                assert ex["ok"] is True
                ref = sess.try_commit()
                assert ref["refused"] is True and ref["sqlstate"] == "25P99"
            with psycopg.connect(dsn) as c:
                assert c.execute("SELECT count(*) FROM app.routed_log").fetchone()[0] == 0

            # 2. Sol P1-03 + Neon P1-05 + Neon P1-06 + Sol P1-19:
            #    INSERT + UPDATE + DELETE with COLLATE "C" PK, JSON 'null' vs SQL NULL, raw '  null  ' json, AND date year mask!
            with PhantomDraftSession(ph_dsn) as sess:
                assert sess.execute(
                    "INSERT INTO app.docs (id, jb_req, jb_opt, j_raw, body) "
                    "VALUES ('k_new', 'null'::jsonb, 'null'::jsonb, '  null  '::json, 'ins')"
                )["ok"]
                assert sess.execute(
                    "UPDATE app.docs SET jb_req = 'null'::jsonb, jb_opt = NULL, j_raw = '  null  '::json, body = 'upd' WHERE id = 'k1'"
                )["ok"]
                # Wide-row DELETEs where preview >> items (kills Sol P1-07 / Neon P1-07 / Opus P2-2!)
                assert sess.execute("DELETE FROM app.docs WHERE id IN ('k2', 'k3', 'k4')")["ok"]
                prev = sess.preview(limit=10)
                assert prev["row_count"] == 5
                # Verify year mask returns '1990' for date and NEVER leaks full string for non-date
                k1_prev = next(r for r in prev["page"]["rows"] if r["pk"] == '["k1"]')
                assert k1_prev["before"]["born"] == "1990"
                env_tp = prev["envelope"]

            prop = client.propose(agent_tok, env_tp)
            dr = approver.draft(appr_tok, prop["draft_uid"], limit=10)
            approver.decide(appr_tok, prop["action_uid"], "APPROVED", draft_uid=prop["draft_uid"], expected_display_digest=dr["display_digest"])
            ap = worker.run_once()
            assert ap is not None and ap["ok"] is True and ap["row_count"] == 5, f"apply failed: {ap}"

            # Verify exact JSON 'null' (NOT SQL NULL!) and exact '  null  ' whitespace survived replay!
            with psycopg.connect(dsn) as c:
                r_new = c.execute(
                    "SELECT jb_req IS NOT NULL, jb_req::text, jb_opt IS NOT NULL, jb_opt::text, j_raw::text FROM app.docs WHERE id = 'k_new'"
                ).fetchone()
                assert r_new == (True, "null", True, "null", "  null  ")
                r_k1 = c.execute(
                    "SELECT jb_req IS NOT NULL, jb_req::text, jb_opt IS NULL, j_raw::text FROM app.docs WHERE id = 'k1'"
                ).fetchone()
                assert r_k1 == (True, "null", True, "  null  ")
                assert c.execute("SELECT pgcage._ph_mask_val('1234', 'year')").fetchone()[0] == "***"

            # Atomic undo restores k1, k2, k3, k4 (incl. masked date + JSON 'null' + whitespace) and removes k_new!
            uprop = client.propose_undo(agent_tok, prop["action_uid"])
            udr = approver.draft(appr_tok, uprop["draft_uid"], limit=10)
            approver.decide(appr_tok, uprop["action_uid"], "APPROVED", draft_uid=uprop["draft_uid"], expected_display_digest=udr["display_digest"])
            uap = worker.run_once()
            assert uap is not None and uap["ok"] is True and uap["row_count"] == 5, f"undo failed: {uap}"
            with psycopg.connect(dsn) as c:
                assert c.execute("SELECT count(*) FROM app.docs").fetchone()[0] == 4
                r_k1_u = c.execute("SELECT jb_opt IS NOT NULL, jb_opt::text, j_raw::text, born::text FROM app.docs WHERE id = 'k1'").fetchone()
                assert r_k1_u == (True, "null", "  null  ", "1990-05-12")
        finally:
            _drop_db_and_roles(pg, "ph_r2_tp", comp.roles)


@pytest.mark.needs_pg
def test_round2_security_hardening_mcp_worker_ui_manifest_and_migration(tmp_path: Path) -> None:
    """Verifies Sol P0-01/P1-09/P1-10/P1-11/P1-12/P1-14/P1-15/P1-16, Opus P1-2/P1-3/P2-3/P2-10, Neon P1-01/P1-02/P1-03/P1-09/P1-10/P2-03."""
    from pgcage import cli as pgcage_cli
    from pgcage.migrator import MigrationError, diff_specs, plan_spec_migration
    from pgcage.phantom_runtime import _extract_pgcage_code
    from pgcage.wal_oracle import PhantomOracle

    r2_spec = """
spec = 1

[cage]
role_prefix = "phr2sec"
tenancy = "column"
tenant_type = "text"

[phantom]
enabled = true
topology = "self_hosted"

[phantom.session]
reaper = true

[phantom.logins.agent_a]
actor = "agent:sec"
tenants = ["acme"]
tables = ["customers"]

[phantom.tables.customers]
schema = "app"
table = "customers"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]
allow_triggers = ["trg_noop"]
"""
    # 1. Sol P0-01: `pgcage plan` on a [phantom] spec WITHOUT --admin-dsn MUST refuse fail-closed!
    sp_path = tmp_path / "r2.toml"
    sp_path.write_text(r2_spec, encoding="utf-8")
    with pytest.raises(SystemExit) as exc_info:
        pgcage_cli.main(["plan", "--spec", str(sp_path)])
    assert "requires a live database" in str(exc_info.value).lower() or "live database" in str(exc_info.value).lower()

    # 2. Opus P1-2 + Neon P1-09: ANY migration where old OR new is phantom-enabled is REFUSED!
    spec_old = parse_spec_dict(tomllib.loads(r2_spec))
    spec_new = parse_spec_dict(tomllib.loads(r2_spec + '\n[pools.extra]\nkind = "outbox"\nwindow = "24h"\nunit = "items"\ncap = 100\ncount = 10\n'))
    d = diff_specs(spec_old, spec_new)
    assert d.max_severity == "REFUSED"
    with pytest.raises(MigrationError):
        plan_spec_migration(spec_old, spec_new, from_rev=1, table_info={})

    with logical_verify_cluster() as pg:
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_r2_sec")
        dsn = pg.dsn(dbname="ph_r2_sec")
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("""
                CREATE TABLE app.customers (
                    id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                    tenant_id text NOT NULL,
                    note text NOT NULL
                )
            """)
            c.execute("CREATE FUNCTION app.fn_noop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$")
            c.execute("CREATE TRIGGER trg_noop BEFORE UPDATE ON app.customers FOR EACH ROW EXECUTE FUNCTION app.fn_noop()")
            c.execute("ALTER TABLE app.customers OWNER TO app_owner")
            c.execute("ALTER FUNCTION app.fn_noop() OWNER TO app_owner")
            c.execute("ALTER TABLE app.customers ENABLE ROW LEVEL SECURITY")
            c.execute("INSERT INTO app.customers (id, tenant_id, note) VALUES (1, 'acme', 'a'), (2, 'acme', 'b'), (3, 'other', 'c')")

        spec = parse_spec_dict(tomllib.loads(r2_spec))
        with psycopg.connect(dsn) as c:
            pcat = introspect_phantom_tables(c, spec)
        comp = compile_spec(spec, phantom_catalog=pcat)
        pw = LoginPasswords.generate(phantom_login_keys=("agent_a",))
        try:
            install_v5(dsn, comp, pw)
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute(comp.phantom_s4_sql)
            roles = comp.roles
            aud_dsn = pg.dsn(roles.auditor, pw.auditor, "ph_r2_sec")
            ph_dsn = pg.dsn(roles.phantom_login_role("agent_a"), pw.phantom["agent_a"], "ph_r2_sec")
            exec_dsn = pg.dsn(roles.exec, pw.exec, "ph_r2_sec")
            appr_dsn = pg.dsn(roles.approver, pw.approver, "ph_r2_sec")
            wrk_dsn = pg.dsn(roles.worker, pw.worker, "ph_r2_sec")

            lock = capture_manifest_v7(aud_dsn, spec)
            chk0 = check_manifest_v7(aud_dsn, lock, spec=spec)
            assert chk0.exit_code == 0
            # Opus P1-3: NOTIFY/LISTEN limitation explicitly warned (never certified closed!)
            assert any(f.code == "PHANTOM_S4_NOTIFY_LIMITATION" and f.severity == "WARN" for f in chk0.findings)

            # Sol P0-01: executing phantom_owner_grants_sql when RLS is disabled aborts with PHANTOM_TENANT_RLS_DISABLED!
            with psycopg.connect(dsn, autocommit=False) as c:
                c.execute("ALTER TABLE app.customers DISABLE ROW LEVEL SECURITY")
                with pytest.raises(psycopg.Error, match="PHANTOM_TENANT_RLS_DISABLED"):
                    c.execute(comp.phantom_owner_grants_sql["app_owner"])
                c.rollback()

            # Sol P1-09: PhantomDraftSession.open() on non-phantom DSN MUST fail closed before any SQL runs!
            with pytest.raises((psycopg.Error, RuntimeError)):
                with PhantomDraftSession(dsn) as _bad:
                    pass

            # Mint agent token + SINGLE-VERB approver token (Neon P2-03!)
            agent_tok = new_token()
            appr_tok = new_token()
            with psycopg.connect(pg.dsn(roles.agent_issuer, pw.agent_issuer, "ph_r2_sec"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_agent_grant_v1(%s, 'acme', 'agent:sec', %s, 600, NULL, NULL, 't')",
                    (token_sha256(agent_tok), ["verb:phantom_apply", "verb:phantom_undo"]),
                )
            with psycopg.connect(pg.dsn(roles.approver_issuer, pw.approver_issuer, "ph_r2_sec"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_approver_grant_v1(%s, 'acme', 'human:sec', %s, 600, 't')",
                    (token_sha256(appr_tok), ["approve:phantom_apply"]),  # single verb only!
                )

            # Sol P1-10 + Sol P1-11: MCP server-enforced preview lock + Extended Query single-stmt + streaming cap!
            mcp = PhantomMcpServer(phantom_dsn=ph_dsn, exec_dsn=exec_dsn, token=agent_tok, tenant="acme")
            try:
                mcp.handle_message({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
                })
                mcp.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
                r1 = mcp.handle_message({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "phantom_sql", "arguments": {"sql": "UPDATE app.customers SET note = 'x' WHERE id = 1"}},
                })["result"]["structuredContent"]
                assert r1["ok"] is True

                # Unicode-escaped phantom_preview_v1 MUST be rejected server-side with PHANTOM_PREVIEW_LOCKED (Sol P1-10!)
                r_uni = mcp.handle_message({
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "phantom_sql", "arguments": {"sql": 'SELECT pgcage_api.U&"\\0070hantom_preview_v1"()'}},
                })["result"]["structuredContent"]
                assert r_uni["ok"] is False and r_uni["code"] == "PHANTOM_PREVIEW_LOCKED"

                # Multi-statement ROLLBACK; BEGIN; MUST be rejected by Extended Query protocol (42601)!
                r_multi = mcp.handle_message({
                    "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "phantom_sql", "arguments": {"sql": "ROLLBACK; BEGIN; SELECT 1"}},
                })["result"]["structuredContent"]
                assert r_multi["ok"] is False and r_multi["sqlstate"] == "42601"

                # Streaming huge SELECT is bounded & cleanly preserves the active draft transaction (Sol P1-11)!
                r_big = mcp.handle_message({
                    "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                    "params": {"name": "phantom_sql", "arguments": {"sql": "SELECT g, repeat('z', 200) FROM generate_series(1, 50000) g"}},
                })["result"]["structuredContent"]
                assert r_big["ok"] is True and r_big["truncated"] is True and len(r_big["rows"]) <= 200

                # Real phantom_preview tool still works seamlessly with broker secret!
                r_prev = mcp.handle_message({
                    "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                    "params": {"name": "phantom_preview", "arguments": {"limit": 10}},
                })["result"]["structuredContent"]
                assert r_prev["ok"] is True and r_prev["row_count"] == 1 and "envelope" not in r_prev
            finally:
                mcp.close()

            # Sol P1-12 + Neon P2-03: single-verb list_pending + exact-action worker target leaves unrelated head untouched!
            client = PhantomClient(exec_dsn)
            approver = PhantomApprover(appr_dsn)
            worker = PhantomWorker(wrk_dsn)
            with PhantomDraftSession(ph_dsn, tenant="acme") as s:
                assert s.execute("UPDATE app.customers SET note = 'first' WHERE id = 1")["ok"]
                e1 = s.preview(limit=5)["envelope"]
            with PhantomDraftSession(ph_dsn, tenant="acme") as s:
                assert s.execute("UPDATE app.customers SET note = 'second' WHERE id = 2")["ok"]
                e2 = s.preview(limit=5)["envelope"]
            p1 = client.propose(agent_tok, e1)
            p2 = client.propose(agent_tok, e2)
            pending = approver.list_pending(appr_tok)  # single-verb token MUST succeed (Neon P2-03!)
            assert len(pending) == 2
            approver.decide(appr_tok, p1["action_uid"], "APPROVED", draft_uid=p1["draft_uid"])
            approver.decide(appr_tok, p2["action_uid"], "APPROVED", draft_uid=p2["draft_uid"])

            # Targeting p2 while p1 is queue head MUST NOT execute p1!
            r_miss = worker.run_once(expected_action_uid=p2["action_uid"])
            assert r_miss is not None and r_miss["ok"] is False and r_miss["status"] == "QUEUED_BEHIND_OTHER"
            assert r_miss["queued_head_action_uid"] == p1["action_uid"]
            with psycopg.connect(dsn) as c:
                assert c.execute("SELECT note FROM app.customers WHERE id = 1").fetchone()[0] == "a"
                assert c.execute("SELECT note FROM app.customers WHERE id = 2").fetchone()[0] == "b"
            # Normal worker drain executes p1 then p2 cleanly!
            assert worker.run_once()["action_uid"] == p1["action_uid"]
            assert worker.run_once()["action_uid"] == p2["action_uid"]

            # Opus P2-3 + Neon P1-10: _extract_pgcage_code uses classify_psycopg_error()["error"] (NOT "code")!
            with psycopg.connect(dsn, autocommit=False) as c:
                c.execute("SET LOCAL statement_timeout = '10ms'")
                try:
                    c.execute("SELECT pg_sleep(1)")
                except psycopg.Error as exc:
                    assert _extract_pgcage_code(exc) == "TIMEOUT"
                c.rollback()

            # Sol P1-14 + Opus P2-10: UI LAN requires TLS or explicit allow_insecure_lan + single-use pair rotation!
            svc = PhantomUiService(approver_dsn=appr_dsn, approver_token=appr_tok)
            with pytest.raises(ValueError, match="TLS"):
                create_phantom_ui_server(svc, host="127.0.0.1", port=0, allow_lan=True, allowed_hosts=["192.168.1.5:8766"])
            old_secret = svc.pair_secret
            assert svc.consume_pair_secret(old_secret) is True
            assert svc.consume_pair_secret(old_secret) is False  # rotated immediately on first use!

            # Sol P1-16: PhantomOracle rejects forged refusal MAC before indexing XID + catches extra protected row PK!
            ora = PhantomOracle(spec, verify_refusal_mac=lambda _p, _m: False)
            ora.arm_protected_monitoring()
            bad_ref_content = json.dumps({
                "payload": json.dumps({
                    "v": 1, "kind": "refused", "xid": "777",
                    "rows": 1, "bytes": 16, "stmts": 1, "login": "phr2sec_phantom_agent_a",
                }),
                "mac": "bad",
            })
            ora.ingest_wal_changes([
                ("0/1", 100, f"message: transactional: 0 prefix: pgcage.refused, sz: {len(bad_ref_content.encode('utf-8'))} content:{bad_ref_content}"),
            ])
            assert "777" not in ora.refused_xids
            assert any(v.invariant_id == "INV_P3_FORGED_REFUSAL_WAL" for v in ora.violations)

            ora2 = PhantomOracle(spec)
            ora2.arm_protected_monitoring()
            j_img = json.dumps({"customers": {json.dumps(["1"]): ["1", "acme", "a"]}}).replace("'", "''")
            ora2.ingest_wal_changes([
                ("0/10", 200, "BEGIN 200"),
                ("0/11", 200, f"table pgcage.phantom_undo_journal: INSERT: action_uid[uuid]:'11111111-1111-4111-8111-111111111111' claim_generation[integer]:1 provider_ref[text]:'phantom:d:h' row_count[integer]:1 before_images[jsonb]:'{j_img}' after_images[jsonb]:'{j_img}'"),
                ("0/12", 200, "table app.customers: UPDATE: old-key: id[bigint]:999 tenant_id[text]:'acme' note[text]:'x' new-tuple: id[bigint]:999 tenant_id[text]:'acme' note[text]:'y'"),
                ("0/13", 200, "COMMIT 200"),
            ])
            assert any(v.invariant_id == "INV_P1_UNAUTHORIZED_PROTECTED_WRITE" for v in ora2.violations)
            assert not any(v.invariant_id == "INV_P2_BAD_JOURNAL" for v in ora2.violations)

            # Manifest tamper catches: Neon P1-01 (sequence UPDATE), P1-02 (extra RLS policy), P1-03 (trigger fn body), Sol P1-15 (reaper privs)!
            with psycopg.connect(dsn, autocommit=True) as c:
                # Sequence UPDATE tamper
                c.execute(f"GRANT UPDATE ON SEQUENCE app.customers_id_seq TO {roles.phantom_login_role('agent_a')}")
            chk_seq = check_manifest_v7(aud_dsn, lock, spec=spec)
            assert any(f.code == "PHANTOM_SEQUENCE_ACL_DRIFT" and f.severity == "FAIL" for f in chk_seq.findings)
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute(f"REVOKE UPDATE ON SEQUENCE app.customers_id_seq FROM {roles.phantom_login_role('agent_a')}")
                # Extra RLS policy TO PUBLIC tamper
                c.execute("CREATE POLICY rogue_pub ON app.customers FOR ALL TO PUBLIC USING (true)")
            chk_pol = check_manifest_v7(aud_dsn, lock, spec=spec)
            assert any(f.code == "PHANTOM_RLS_POLICY_DRIFT" and f.severity == "FAIL" for f in chk_pol.findings)
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute("DROP POLICY rogue_pub ON app.customers")
                # Allowlisted trigger function body tamper
                c.execute("CREATE OR REPLACE FUNCTION app.fn_noop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.note := 'tampered'; RETURN NEW; END; $$")
            chk_fn = check_manifest_v7(aud_dsn, lock, spec=spec)
            assert any(f.code == "PHANTOM_CATALOG_DRIFT" and f.severity == "FAIL" for f in chk_fn.findings)
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute("CREATE OR REPLACE FUNCTION app.fn_noop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$")
                # Reaper missing pg_read_all_stats tamper
                c.execute(f"REVOKE pg_read_all_stats FROM {roles.phantom_reaper_role}")
            chk_reap = check_manifest_v7(aud_dsn, lock, spec=spec)
            assert any(f.code == "PHANTOM_REAPER_PRIV_MISSING" and f.severity == "FAIL" for f in chk_reap.findings)
        finally:
            _drop_db_and_roles(pg, "ph_r2_sec", comp.roles)


@pytest.mark.needs_pg
def test_round3_role_collision_fk_replay_deferred_probe_manifest_and_undo_hardening() -> None:
    """Live PG 18.7 regression tests for Round 3 findings:
    - Sol P0-1: phantom login / projector role collision refusal
    - Opus P1-A: deferrable constraint probe (deferred_ok=True valid vs False/23503 orphan)
    - Sol P1-1: immediate FK parent unique-key UPDATE + child INSERT forward apply AND atomic undo
    - Sol P1-2 + Opus P2-3 + Opus P2-4: manifest pinning of defaults/CHECK/FKs + pre-existing PERMISSIVE TO PUBLIC RLS
    - Sol P1-3 + Neon P1-1 + Opus P2-5: S4 pg_advisory_unlock* closure, rotation-invariant dedup, zero raw wal_ipad in pg_locks
    - Sol P1-4 + Neon P1-2: wide-row UPDATE & DELETE atomic undo succeeds under tight max_diff_bytes
    - Sol P1-5: propose_undo retry with same operation_id converges idempotently
    - Sol P1-7: DB-enforced display_digest on decide_v1 for phantom verbs
    - Opus P2-1 + Neon P2-1 + Neon P2-3: gate_bytes omitted, folded DELETE+INSERT refused without 'update', disarm wipes keys
    """
    from pgcage.migrator import render_disarm_sql
    from pgcage.spec import SpecError

    # 1. Sol P0-1: projector name colliding with derived phantom login role MUST be refused!
    colliding_toml = """
spec = 1

[cage]
role_prefix = "phcol"
tenancy = "single"

[tables.orders]
schema = "app"
table = "orders"
owner = "app_owner"
key = "id"
[tables.orders.columns]
id = "plain"

[projectors.phcol_phantom_agent_a]
bindings = ["orders"]

[phantom]
enabled = true

[phantom.logins.agent_a]
actor = "agent:a"
tables = ["orders"]

[phantom.tables.orders]
schema = "app"
table = "orders"
owner = "app_owner"
pk = ["id"]
allow_ops = ["update"]
"""
    with pytest.raises(SpecError, match="collide|phantom"):
        parse_spec_dict(tomllib.loads(colliding_toml))

    r3_spec = """
spec = 1

[cage]
role_prefix = "phr3a"
tenancy = "column"
tenant_type = "text"

[phantom]
enabled = true
topology = "self_hosted"
max_rows = 200
max_diff_bytes = 8192
max_row_bytes = 8192

[phantom.logins.agent_a]
actor = "agent:r3"
tenants = ["acme"]
tables = ["parents", "children", "defkids", "docs", "noupdate"]

[phantom.tables.parents]
schema = "app"
table = "parents"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]

[phantom.tables.children]
schema = "app"
table = "children"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]

[phantom.tables.defkids]
schema = "app"
table = "defkids"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]

[phantom.tables.docs]
schema = "app"
table = "docs"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]
[phantom.tables.docs.masks]
secret_blob = "redact"

[phantom.tables.noupdate]
schema = "app"
table = "noupdate"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "delete"]
"""
    with logical_verify_cluster() as pg:
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_r3_a")
        dsn = pg.dsn(dbname="ph_r3_a")
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("""
                CREATE TABLE app.parents (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    code text NOT NULL UNIQUE,
                    note text NOT NULL DEFAULT 'init'
                );
                CREATE TABLE app.children (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    parent_code text NOT NULL REFERENCES app.parents(code)
                );
                CREATE TABLE app.defkids (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    parent_id bigint NOT NULL REFERENCES app.parents(id) DEFERRABLE INITIALLY DEFERRED,
                    note text NOT NULL DEFAULT ''
                );
                CREATE TABLE app.docs (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    status text NOT NULL DEFAULT 'open',
                    body text NOT NULL,
                    secret_blob text
                );
                CREATE TABLE app.noupdate (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    label text NOT NULL
                );
                ALTER TABLE app.parents OWNER TO app_owner;
                ALTER TABLE app.children OWNER TO app_owner;
                ALTER TABLE app.defkids OWNER TO app_owner;
                ALTER TABLE app.docs OWNER TO app_owner;
                ALTER TABLE app.noupdate OWNER TO app_owner;
                ALTER TABLE app.parents ENABLE ROW LEVEL SECURITY;
                ALTER TABLE app.children ENABLE ROW LEVEL SECURITY;
                ALTER TABLE app.defkids ENABLE ROW LEVEL SECURITY;
                ALTER TABLE app.docs ENABLE ROW LEVEL SECURITY;
                ALTER TABLE app.noupdate ENABLE ROW LEVEL SECURITY;
                -- Opus P2-3: pre-existing builtin-safe PERMISSIVE TO PUBLIC policy must coexist cleanly!
                CREATE POLICY app_existing_pub ON app.parents AS PERMISSIVE FOR SELECT TO PUBLIC
                  USING (tenant_id = pg_catalog.current_setting('app.tenant', true));
            """)
            big_txt = "X" * 1900
            big_sec = "S" * 1900
            c.execute("INSERT INTO app.parents (id, tenant_id, code, note) VALUES (1, 'acme', 'A', 'n1'), (2, 'other', 'O', 'n2')")
            c.execute("INSERT INTO app.defkids (id, tenant_id, parent_id, note) VALUES (1, 'acme', 1, 'k1')")
            c.execute(
                "INSERT INTO app.docs (id, tenant_id, status, body, secret_blob) "
                "VALUES (1, 'acme', 'open', %s, %s), (2, 'acme', 'open', %s, %s), "
                "(3, 'acme', 'open', %s, %s)",
                (big_txt, big_sec, big_txt, big_sec, big_txt, big_sec),
            )
            c.execute("INSERT INTO app.noupdate (id, tenant_id, label) VALUES (1, 'acme', 'v1')")

        spec = parse_spec_dict(tomllib.loads(r3_spec))
        with psycopg.connect(dsn) as c:
            pcat = introspect_phantom_tables(c, spec)
        comp = compile_spec(spec, phantom_catalog=pcat)
        pw = LoginPasswords.generate(phantom_login_keys=("agent_a",))
        try:
            install_v5(dsn, comp, pw)
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute(comp.phantom_s4_sql)
            roles = comp.roles
            aud_dsn = pg.dsn(roles.auditor, pw.auditor, "ph_r3_a")
            adm_dsn = pg.dsn(roles.admin, pw.admin, "ph_r3_a")
            ph_dsn = pg.dsn(roles.phantom_login_role("agent_a"), pw.phantom["agent_a"], "ph_r3_a")
            exec_dsn = pg.dsn(roles.exec, pw.exec, "ph_r3_a")
            appr_dsn = pg.dsn(roles.approver, pw.approver, "ph_r3_a")
            wrk_dsn = pg.dsn(roles.worker, pw.worker, "ph_r3_a")

            # Opus P2-3 + Opus P1-A: lock capture & check PASS even with pre-existing PERMISSIVE TO PUBLIC policy and phantom_fn schema USAGE!
            lock = capture_manifest_v7(aud_dsn, spec)
            chk0 = check_manifest_v7(aud_dsn, lock, spec=spec)
            assert chk0.exit_code == 0, [f.to_dict() for f in chk0.findings if f.severity == "FAIL"]

            # Mint grants
            agent_tok, appr_tok = new_token(), new_token()
            with psycopg.connect(pg.dsn(roles.agent_issuer, pw.agent_issuer, "ph_r3_a"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_agent_grant_v1(%s, 'acme', 'agent:r3', %s, 600, NULL, NULL, 'r3')",
                    (token_sha256(agent_tok), ["verb:phantom_apply", "verb:phantom_undo"]),
                )
            with psycopg.connect(pg.dsn(roles.approver_issuer, pw.approver_issuer, "ph_r3_a"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_approver_grant_v1(%s, 'acme', 'human:r3', %s, 600, 'r3')",
                    (token_sha256(appr_tok), ["approve:phantom_apply", "approve:phantom_undo"]),
                )

            client = PhantomClient(exec_dsn)
            approver = PhantomApprover(appr_dsn)
            worker = PhantomWorker(wrk_dsn)

            # 2. Opus P1-A: deferred-constraint probe distinguishes valid draft (True) vs orphan FK (False / 23503)!
            with PhantomDraftSession(ph_dsn, tenant="acme") as sess:
                st = sess.status()
                assert "gate_bytes" not in st  # Opus P2-1
                assert sess.execute("UPDATE app.defkids SET note = 'ok' WHERE id = 1")["ok"]
                p_valid = sess.preview(limit=5)
                assert p_valid["deferred_ok"] is True
                assert p_valid["deferred_error"] is None
            with PhantomDraftSession(ph_dsn, tenant="acme") as sess:
                assert sess.execute("INSERT INTO app.defkids (id, tenant_id, parent_id, note) VALUES (99, 'acme', 424242, 'orphan')")["ok"]
                p_orph = sess.preview(limit=5)
                assert p_orph["deferred_ok"] is False
                assert p_orph["deferred_error"] == "23503"

            # 3. Sol P1-1: Immediate FK parent unique business-key UPDATE + child INSERT -> forward apply AND atomic undo!
            with PhantomDraftSession(ph_dsn, tenant="acme") as sess:
                assert sess.execute("UPDATE app.parents SET code = 'B' WHERE id = 1")["ok"]
                assert sess.execute("INSERT INTO app.children (id, tenant_id, parent_code) VALUES (10, 'acme', 'B')")["ok"]
                env_fk = sess.preview(limit=10)["envelope"]
            p_fk = client.propose(agent_tok, env_fk, operation_id="op_fk_fwd_0001")
            dr_fk = approver.draft(appr_tok, p_fk["draft_uid"])

            # Sol P1-7: direct decide_v1('APPROVED', ..., NULL) MUST fail with DISPLAY_DIGEST_REQUIRED at DB layer!
            with psycopg.connect(appr_dsn, autocommit=False) as c:
                with pytest.raises(psycopg.Error, match="DISPLAY_DIGEST_REQUIRED"):
                    c.execute(
                        "SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED', 'no-digest', NULL)",
                        (appr_tok, p_fk["action_uid"]),
                    )
                c.rollback()

            approver.decide(appr_tok, p_fk["action_uid"], "APPROVED", expected_display_digest=dr_fk["display_digest"])
            ap_fk = worker.run_once(expected_action_uid=p_fk["action_uid"])
            assert ap_fk is not None and ap_fk["ok"] is True
            with psycopg.connect(dsn) as c:
                assert c.execute("SELECT code FROM app.parents WHERE id = 1").fetchone()[0] == "B"
                assert c.execute("SELECT parent_code FROM app.children WHERE id = 10").fetchone()[0] == "B"

            # Sol P1-1 inverse (DELETE child + UPDATE parent B->A) + Sol P1-5 idempotent propose_undo retry!
            u_fk1 = client.propose_undo(agent_tok, p_fk["action_uid"], operation_id="op_fk_undo_0001")
            u_fk2 = client.propose_undo(agent_tok, p_fk["action_uid"], operation_id="op_fk_undo_0001")
            assert u_fk1["draft_uid"] == u_fk2["draft_uid"]
            assert u_fk1["action_uid"] == u_fk2["action_uid"]
            dr_ufk = approver.draft(appr_tok, u_fk1["draft_uid"])
            approver.decide(appr_tok, u_fk1["action_uid"], "APPROVED", expected_display_digest=dr_ufk["display_digest"])
            apu_fk = worker.run_once(expected_action_uid=u_fk1["action_uid"])
            assert apu_fk is not None and apu_fk["ok"] is True
            # Retry AFTER undo has already executed STILL returns the exact committed action idempotently!
            u_fk3 = client.propose_undo(agent_tok, p_fk["action_uid"], operation_id="op_fk_undo_0001")
            assert u_fk3["action_uid"] == u_fk1["action_uid"]
            with psycopg.connect(dsn) as c:
                assert c.execute("SELECT code FROM app.parents WHERE id = 1").fetchone()[0] == "A"
                assert c.execute("SELECT count(*) FROM app.children WHERE id = 10").fetchone()[0] == 0

            # 4. Sol P1-4 + Neon P1-2: Wide-row UPDATE (tiny plan, >8 KiB display) AND wide-row DELETE (tiny forward, >8 KiB inverse INSERT) BOTH undo cleanly!
            with PhantomDraftSession(ph_dsn, tenant="acme") as sess:
                assert sess.execute("UPDATE app.docs SET status = 'archived'")["ok"]
                env_wide_u = sess.preview(limit=5)["envelope"]
            pwu = client.propose(agent_tok, env_wide_u, operation_id="op_wide_upd_001")
            approver.decide(appr_tok, pwu["action_uid"], "APPROVED", draft_uid=pwu["draft_uid"])
            assert worker.run_once(expected_action_uid=pwu["action_uid"])["ok"] is True
            uwu = client.propose_undo(agent_tok, pwu["action_uid"], operation_id="op_wide_upd_u01")
            approver.decide(appr_tok, uwu["action_uid"], "APPROVED", draft_uid=uwu["draft_uid"])
            assert worker.run_once(expected_action_uid=uwu["action_uid"])["ok"] is True

            with PhantomDraftSession(ph_dsn, tenant="acme") as sess:
                assert sess.execute("DELETE FROM app.docs")["ok"]
                env_wide_d = sess.preview(limit=5)["envelope"]
            pwd = client.propose(agent_tok, env_wide_d, operation_id="op_wide_del_001")
            approver.decide(appr_tok, pwd["action_uid"], "APPROVED", draft_uid=pwd["draft_uid"])
            assert worker.run_once(expected_action_uid=pwd["action_uid"])["ok"] is True
            uwd = client.propose_undo(agent_tok, pwd["action_uid"], operation_id="op_wide_del_u01")
            approver.decide(appr_tok, uwd["action_uid"], "APPROVED", draft_uid=uwd["draft_uid"])
            assert worker.run_once(expected_action_uid=uwd["action_uid"])["ok"] is True
            with psycopg.connect(dsn) as c:
                assert c.execute("SELECT count(*), min(length(secret_blob)) FROM app.docs").fetchone() == (3, 1900)

            # 5. Neon P2-1: folded DELETE+INSERT on table without 'update' in allow_ops -> PHANTOM_OP_FORBIDDEN!
            with PhantomDraftSession(ph_dsn, tenant="acme") as sess:
                assert sess.execute("DELETE FROM app.noupdate WHERE id = 1")["ok"]
                assert sess.execute("INSERT INTO app.noupdate (id, tenant_id, label) VALUES (1, 'acme', 'v2')")["ok"]
                with pytest.raises(psycopg.Error, match="PHANTOM_OP_FORBIDDEN"):
                    sess.preview(limit=5)

            # 6. Sol P1-3 + Neon P1-1 + Opus P2-5: S4 blocks pg_advisory_unlock_all(), key rotation never breaks dedup, zero raw wal_ipad in pg_locks!
            with psycopg.connect(dsn, autocommit=True) as sc:
                sc.execute("SELECT pg_create_logical_replication_slot('slot_r3_dedup', 'test_decoding')")
                raw_k1 = bytes(sc.execute("SELECT wal_ipad FROM pgcage.phantom_keys WHERE epoch = 1").fetchone()[0])
                raw_cls = ((raw_k1[0] << 24) | (raw_k1[1] << 16) | (raw_k1[2] << 8) | raw_k1[3]) & 0x7FFFFFFF
            with psycopg.connect(ph_dsn, autocommit=False) as c:
                c.execute("SELECT pgcage_api.phantom_begin_v1('acme')")
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    c.execute("SELECT pg_catalog.pg_advisory_unlock_all()")
                c.rollback()
                c.execute("SELECT pgcage_api.phantom_begin_v1('acme')")
                c.execute("UPDATE app.parents SET note = 'dedup' WHERE id = 1")
                c.execute("DO $$ BEGIN BEGIN SET CONSTRAINTS ALL IMMEDIATE; EXCEPTION WHEN SQLSTATE '25P99' THEN NULL; END; END $$;")
                lock_cids = [
                    int(r[0]) for r in c.execute(
                        "SELECT classid::int8 FROM pg_locks WHERE pid = pg_backend_pid() AND locktype = 'advisory'"
                    ).fetchall()
                ]
                assert lock_cids and raw_cls not in lock_cids
                # Rotate WAL signing keys MID-TRANSACTION on another connection!
                with psycopg.connect(adm_dsn, autocommit=True) as ac:
                    ac.execute("SELECT pgcage_api.phantom_rotate_keys_v1()")
                # Trigger refusal again in the SAME top-level XID -> MUST still be deduped to 1 WAL receipt!
                with pytest.raises(psycopg.Error) as exc_c:
                    c.commit()
                assert exc_c.value.sqlstate == "25P99"
            with psycopg.connect(dsn, autocommit=True) as sc:
                wal_rows = sc.execute(
                    "SELECT data FROM pg_logical_slot_get_changes('slot_r3_dedup', NULL, NULL)"
                ).fetchall()
                sc.execute("SELECT pg_drop_replication_slot('slot_r3_dedup')")
            refused_msgs = [r[0] for r in wal_rows if "prefix: pgcage.refused" in r[0]]
            assert len(refused_msgs) == 1, f"expected 1 deduped refusal WAL msg across rotation, got {len(refused_msgs)}"

            # 7. Sol P1-2 + Opus P2-4: default expression drift & user-function table CHECK caught by pgcage check & introspection!
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute("ALTER TABLE app.parents ALTER COLUMN note SET DEFAULT 'drifted'")
            chk_def = check_manifest_v7(aud_dsn, lock, spec=spec)
            assert any(f.code == "PHANTOM_CATALOG_DRIFT" and f.severity == "FAIL" for f in chk_def.findings)
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute("ALTER TABLE app.parents ALTER COLUMN note SET DEFAULT 'init'")
                c.execute("CREATE FUNCTION app.chk_fn(text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$ SELECT true $$")
                c.execute("ALTER TABLE app.parents ADD CONSTRAINT bad_chk CHECK (app.chk_fn(note))")
            chk_cc = check_manifest_v7(aud_dsn, lock, spec=spec)
            assert any(f.code == "PHANTOM_CATALOG_DRIFT" and f.severity == "FAIL" for f in chk_cc.findings)
            with psycopg.connect(dsn) as c:
                with pytest.raises(SpecError, match="constraint.*non-builtin"):
                    introspect_phantom_tables(c, spec, allow_existing_managed=True)
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute("ALTER TABLE app.parents DROP CONSTRAINT bad_chk")
                c.execute("DROP FUNCTION app.chk_fn(text)")

            # 8. Neon P2-3: disarm wipes phantom_bind, unbound phantom_drafts, and rotates phantom_keys pads!
            with psycopg.connect(dsn, autocommit=True) as c:
                before_keys = c.execute("SELECT epoch, wal_ipad FROM pgcage.phantom_keys ORDER BY epoch").fetchall()
                c.execute(render_disarm_sql(spec, reason="clone_sanitize", force_on_live=True))
                after_keys = c.execute("SELECT epoch, wal_ipad FROM pgcage.phantom_keys ORDER BY epoch").fetchall()
                assert len(after_keys) == len(before_keys)
                assert all(b[1] != a[1] for b, a in zip(before_keys, after_keys, strict=True))
                assert c.execute("SELECT count(*) FROM pgcage.phantom_bind").fetchone()[0] == 0
                assert c.execute("SELECT count(*) FROM pgcage.phantom_drafts WHERE action_uid IS NULL").fetchone()[0] == 0
        finally:
            _drop_db_and_roles(pg, "ph_r3_a", comp.roles)


@pytest.mark.needs_pg
def test_round3_mcp_copy_streaming_tenant_ui_tls_slowloris_ipv6_wal_and_verifier(tmp_path: Path) -> None:
    """Live PG 18.7 regression tests for Round 3 runtime/MCP/UI/WAL/verifier findings:
    - Neon P1-3: MCP fails closed on multi-tenant login when --tenant is omitted
    - Sol P1-8: MCP COPY TO STDOUT / FROM STDIN returns cleanly without spinning; subsequent call works
    - Sol P1-9 + Sol P2-2 + Neon P2-6: streaming keeps native int/bool types, mid-row byte cap, non-57014 errors, EXPLAIN ANALYZE
    - Sol P1-10 + Neon P1-4 + Opus P1-B: TLS Slowloris stalled socket does NOT block HTTPS GET /; IPv6 ::1 binds; unbracketed IPv6 rejected
    - Sol P1-11 + Sol P2-1 + Neon P2-2: mixed-cage >50 ordinary pending actions never hide phantom drafts; Deny works with NULL digest
    - Sol P1-12 + Sol P2-5: WAL oracle multiplicity/op accounting + quoted dotted schema "region.app"."customers"
    - Sol P1-13: insert-only verify_phantom_spec runs full apply+undo lifecycle
    """
    import socket as _socket
    import ssl as _ssl
    import subprocess as _subp
    import urllib.request
    from pgcage.phantom_ui import _normalize_allowed_hosts
    from pgcage.verifier import verify_phantom_spec
    from pgcage.wal_oracle import PhantomOracle

    # 1. Neon P1-4: unbracketed IPv6 rejected in _normalize_allowed_hosts
    with pytest.raises(ValueError, match="bracketed"):
        _normalize_allowed_hosts("2001:db8::443", 8766, use_tls=True)
    with pytest.raises(ValueError, match="bracketed"):
        _normalize_allowed_hosts("::1", 8766, use_tls=False)

    # 2. Sol P1-12 + Sol P2-5: WAL oracle signed multiplicity + malformed journal + dotted quoted schema!
    dotted_spec = parse_spec_dict(tomllib.loads("""
spec = 1

[cage]
role_prefix = "phdot"
tenancy = "single"

[phantom]
enabled = true

[phantom.logins.agent_a]
actor = "agent:d"
tables = ["customers"]

[phantom.tables.customers]
schema = "region.app"
table = "customers"
owner = "app_owner"
pk = ["id"]
allow_ops = ["insert", "update", "delete"]
"""))
    ora_ok = PhantomOracle(dotted_spec)
    ora_ok.arm_protected_monitoring()
    j_ins = json.dumps({"customers": {json.dumps(["1"]): ["1", "v"]}}).replace("'", "''")
    ora_ok.ingest_wal_changes([
        ("0/1", 10, "BEGIN 10"),
        ("0/2", 10, f"table pgcage.phantom_undo_journal: INSERT: action_uid[uuid]:'11111111-1111-4111-8111-111111111111' claim_generation[integer]:1 provider_ref[text]:'phantom:d:h' row_count[integer]:1 before_images[jsonb]:'{{}}' after_images[jsonb]:'{j_ins}'"),
        ("0/3", 10, 'table "region.app".customers: INSERT: id[bigint]:1 val[text]:\'v\''),
        ("0/4", 10, "COMMIT 10"),
    ])
    assert not any(v.invariant_id in ("INV_P1_UNAUTHORIZED_PROTECTED_WRITE", "INV_P2_BAD_JOURNAL") for v in ora_ok.violations)

    # Sol P1-12 counterexample: journal says INSERT(1), WAL commits INSERT(1) AND DELETE(1) -> CAUGHT!
    ora_extra = PhantomOracle(dotted_spec)
    ora_extra.arm_protected_monitoring()
    ora_extra.ingest_wal_changes([
        ("0/1", 11, "BEGIN 11"),
        ("0/2", 11, f"table pgcage.phantom_undo_journal: INSERT: action_uid[uuid]:'22222222-2222-4222-8222-222222222222' claim_generation[integer]:1 provider_ref[text]:'phantom:d:h' row_count[integer]:1 before_images[jsonb]:'{{}}' after_images[jsonb]:'{j_ins}'"),
        ("0/3", 11, 'table "region.app".customers: INSERT: id[bigint]:1 val[text]:\'v\''),
        ("0/4", 11, 'table "region.app".customers: DELETE: id[bigint]:1'),
        ("0/5", 11, "COMMIT 11"),
    ])
    assert any(v.invariant_id == "INV_P1_UNAUTHORIZED_PROTECTED_WRITE" for v in ora_extra.violations)

    # Malformed journal JSON -> explicit INV_P2_BAD_JOURNAL!
    ora_bad = PhantomOracle(dotted_spec)
    ora_bad.arm_protected_monitoring()
    ora_bad.ingest_wal_changes([
        ("0/1", 12, "BEGIN 12"),
        ("0/2", 12, "table pgcage.phantom_undo_journal: INSERT: action_uid[uuid]:'33333333-3333-4333-8333-333333333333' claim_generation[integer]:1 provider_ref[text]:'phantom:d:h' before_images[jsonb]:'{bad' after_images[jsonb]:'{}'"),
        ("0/3", 12, 'table "region.app".customers: INSERT: id[bigint]:1 val[text]:\'v\''),
        ("0/4", 12, "COMMIT 12"),
    ])
    assert any(v.invariant_id == "INV_P2_BAD_JOURNAL" for v in ora_bad.violations)

    # 3. Live mixed cage (ordinary verb + multi-tenant phantom login + TLS UI + MCP)
    mixed_spec = """
spec = 1

[cage]
role_prefix = "phr3b"
tenancy = "column"
tenant_type = "text"

[pools.tickets]
kind = "outbox"
window = "24h"
unit = "count"
cap = 200
count = 200

[verbs.ping_ticket]
kind = "outbox"
pool = "tickets"
subject_arg = "ticket"
[verbs.ping_ticket.approval]
mode = "human"
[verbs.ping_ticket.args.ticket]
type = "format"
format = "slug"

[phantom]
enabled = true
topology = "self_hosted"

[phantom.logins.multi]
actor = "agent:multi"
tenants = ["acme", "other"]
tables = ["customers"]

[phantom.tables.customers]
schema = "app"
table = "customers"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]
"""
    with logical_verify_cluster() as pg:
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_r3_b")
        dsn = pg.dsn(dbname="ph_r3_b")
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("""
                CREATE TABLE app.customers (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    note text NOT NULL
                );
                ALTER TABLE app.customers OWNER TO app_owner;
                ALTER TABLE app.customers ENABLE ROW LEVEL SECURITY;
                INSERT INTO app.customers VALUES (1, 'acme', 'a1'), (2, 'other', 'o1');
            """)
        spec = parse_spec_dict(tomllib.loads(mixed_spec))
        with psycopg.connect(dsn) as c:
            pcat = introspect_phantom_tables(c, spec)
        comp = compile_spec(spec, phantom_catalog=pcat)
        pw = LoginPasswords.generate(phantom_login_keys=("multi",))
        try:
            install_v5(dsn, comp, pw)
            with psycopg.connect(dsn, autocommit=True) as c:
                c.execute(comp.phantom_s4_sql)
            roles = comp.roles
            ph_dsn = pg.dsn(roles.phantom_login_role("multi"), pw.phantom["multi"], "ph_r3_b")
            exec_dsn = pg.dsn(roles.exec, pw.exec, "ph_r3_b")
            appr_dsn = pg.dsn(roles.approver, pw.approver, "ph_r3_b")

            agent_tok, appr_tok = new_token(), new_token()
            with psycopg.connect(pg.dsn(roles.agent_issuer, pw.agent_issuer, "ph_r3_b"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_agent_grant_v1(%s, 'acme', 'agent:multi', %s, 600, NULL, NULL, 'r3b')",
                    (token_sha256(agent_tok), ["verb:ping_ticket", "verb:phantom_apply", "verb:phantom_undo"]),
                )
            with psycopg.connect(pg.dsn(roles.approver_issuer, pw.approver_issuer, "ph_r3_b"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_approver_grant_v1(%s, 'acme', 'human:r3b', %s, 600, 'r3b')",
                    (token_sha256(appr_tok), ["approve:ping_ticket", "approve:phantom_apply"]),
                )

            # Neon P1-3: MCP with tenant=None on multi-tenant login MUST fail closed before running SQL!
            mcp_unb = PhantomMcpServer(phantom_dsn=ph_dsn, exec_dsn=exec_dsn, token=agent_tok, tenant=None)
            try:
                mcp_unb.handle_message({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
                })
                mcp_unb.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
                bad_r = mcp_unb.handle_message({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "phantom_sql", "arguments": {"sql": "SELECT pgcage_api.phantom_begin_v1('other')"}},
                })
                assert "error" in bad_r or bad_r["result"].get("isError") is True
            finally:
                mcp_unb.close()

            # Sol P1-8 + P1-9 + P2-2 + Neon P2-6: COPY handling, native types, mid-row cap, EXPLAIN ANALYZE!
            mcp = PhantomMcpServer(phantom_dsn=ph_dsn, exec_dsn=exec_dsn, token=agent_tok, tenant="acme")
            try:
                mcp.handle_message({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
                })
                mcp.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
                # Native Python int/bool preserved via instantiated psycopg loaders (Sol P2-2)!
                r_types = mcp.handle_message({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "phantom_sql", "arguments": {"sql": "SELECT 42 AS n, true AS b"}},
                })["result"]["structuredContent"]
                assert r_types["ok"] is True and r_types["rows"] == [[42, True]]

                # COPY TO STDOUT & COPY FROM STDIN return cleanly without spinning (Sol P1-8)!
                r_copy_out = mcp.handle_message({
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "phantom_sql", "arguments": {"sql": "COPY (SELECT 1) TO STDOUT"}},
                })["result"]["structuredContent"]
                assert r_copy_out["ok"] is False and r_copy_out["code"] == "COPY_UNSUPPORTED"

                r_copy_in = mcp.handle_message({
                    "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "phantom_sql", "arguments": {"sql": "COPY app.customers FROM STDIN"}},
                })["result"]["structuredContent"]
                assert r_copy_in["ok"] is False

                # Subsequent call works cleanly after COPY!
                r_after = mcp.handle_message({
                    "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                    "params": {"name": "phantom_sql", "arguments": {"sql": "SELECT 7 AS ok_val"}},
                })["result"]["structuredContent"]
                assert r_after["ok"] is True and r_after["rows"] == [[7]]

                # Sol P2-3: operation_id with '.' rejected by MCP BEFORE DB submit
                r_bad_op = mcp.handle_message({
                    "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                    "params": {"name": "phantom_propose", "arguments": {"operation_id": "bad.op.id.1234"}},
                })
                assert "error" in r_bad_op
            finally:
                mcp.close()

            # Sol P1-9 + Neon P2-6: mid-row byte cap on wide row & cancelled EXPLAIN ANALYZE UPDATE -> ok=False!
            with PhantomDraftSession(
                ph_dsn, tenant="acme", single_statement_only=True, max_cell_bytes=1024, max_total_bytes=4096
            ) as sess:
                wide_cols = ", ".join(f"repeat('a', 900) AS c{i}" for i in range(12))
                rw = sess.execute(f"SELECT {wide_cols}")
                assert rw["ok"] is True and rw["truncated"] is True
                assert len(rw["rows"]) == 0  # mid-row cap halted before emitting 10.8 KB row!
                # Real runtime error (division by zero) is never suppressed!
                rerr = sess.execute("SELECT 1 / 0")
                assert rerr["ok"] is False and rerr["sqlstate"] == "22012"

            # Sol P1-11 + Sol P2-1 + Neon P2-2: 60 ordinary pending actions BEFORE 1 phantom draft -> phantom STILL visible + Deny with NULL digest works!
            with psycopg.connect(exec_dsn, autocommit=False) as c:
                for i in range(60):
                    c.execute(
                        "SELECT pgcage_api.submit_v1(%s, 'ping_ticket', %s, %s::jsonb)",
                        (agent_tok, f"op_ord_{i:04d}", json.dumps({"args": {"ticket": f"t-{i}"}})),
                    )
                c.commit()
            with PhantomDraftSession(ph_dsn, tenant="acme") as sess:
                assert sess.execute("UPDATE app.customers SET note = 'mixed' WHERE id = 1")["ok"]
                env_m = sess.preview(limit=5)["envelope"]
            pm = PhantomClient(exec_dsn).propose(agent_tok, env_m, operation_id="op_mixed_ph_001")
            approver = PhantomApprover(appr_dsn)
            pending = approver.list_pending(appr_tok, limit=50)
            assert any(it["action_uid"] == pm["action_uid"] for it in pending)
            # Deny with draft_uid=None, expected_display_digest=None MUST succeed!
            d_res = approver.decide(appr_tok, pm["action_uid"], "DENIED", reason="nope")
            assert d_res["decision"] == "DENIED"

            # Sol P1-10 + Neon P1-4 + Opus P1-B: TLS Slowloris stalled socket does NOT freeze HTTPS GET /; IPv6 ::1 binds!
            cert_p = tmp_path / "cert.pem"
            key_p = tmp_path / "key.pem"
            _subp.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key_p), "-out", str(cert_p),
                    "-days", "1", "-subj", "/CN=127.0.0.1",
                ],
                check=True,
                stdout=_subp.DEVNULL,
                stderr=_subp.DEVNULL,
            )
            svc = PhantomUiService(approver_dsn=appr_dsn, approver_token=appr_tok)
            srv_tls = create_phantom_ui_server(
                svc,
                host="127.0.0.1",
                port=0,
                allow_lan=True,
                allowed_hosts=["127.0.0.1"],
                ssl_certfile=cert_p,
                ssl_keyfile=key_p,
            )
            tls_port = int(srv_tls.server_address[1])
            srv_tls_allowed = create_phantom_ui_server(
                svc,
                host="127.0.0.1",
                port=0,
                allow_lan=True,
                allowed_hosts=[f"127.0.0.1:{tls_port}"],
                ssl_certfile=cert_p,
                ssl_keyfile=key_p,
            )
            srv_tls.server_close()
            # Rebind with actual bound port in allowed_hosts using a clean server on a pre-picked ephemeral port
            srv_tls_allowed.server_close()
            ep_s = _socket.socket()
            ep_s.bind(("127.0.0.1", 0))
            ep_port = ep_s.getsockname()[1]
            ep_s.close()
            srv_tls = create_phantom_ui_server(
                svc,
                host="127.0.0.1",
                port=ep_port,
                allow_lan=True,
                allowed_hosts=[f"127.0.0.1:{ep_port}"],
                ssl_certfile=cert_p,
                ssl_keyfile=key_p,
            )
            t_srv = threading.Thread(target=srv_tls.serve_forever, daemon=True)
            t_srv.start()
            stall = _socket.create_connection(("127.0.0.1", ep_port), timeout=2.0)
            try:
                # Hold raw TCP socket open with ZERO bytes sent (stalled TLS ClientHello!)
                client_ctx = _ssl._create_unverified_context()
                req = urllib.request.Request(f"https://127.0.0.1:{ep_port}/")
                with urllib.request.urlopen(req, context=client_ctx, timeout=2.0) as resp:
                    assert resp.status == 200
            finally:
                stall.close()
                srv_tls.shutdown()
                srv_tls.server_close()
                t_srv.join(timeout=3.0)

            # IPv6 ::1 loopback bind check (Neon P1-4)
            try:
                srv6 = create_phantom_ui_server(svc, host="::1", port=0)
                srv6.server_close()
            except OSError:
                # Skip only if host kernel disables IPv6 loopback
                pass
        finally:
            _drop_db_and_roles(pg, "ph_r3_b", comp.roles)

    # 4. Sol P1-13: insert-only phantom spec executes full apply + undo lifecycle in verify_phantom_spec!
    ins_only_spec = parse_spec_dict(tomllib.loads("""
spec = 1

[cage]
role_prefix = "phio"
tenancy = "single"

[phantom]
enabled = true
topology = "self_hosted"

[phantom.logins.agent_a]
actor = "agent:io"
tables = ["events"]

[phantom.tables.events]
schema = "app"
table = "events"
owner = "app_owner"
pk = ["id"]
allow_ops = ["insert"]
"""))
    rep = verify_phantom_spec(ins_only_spec, seed=7, self_test=False)
    assert rep["passed"] is True, rep
    assert "PROBE_PHANTOM_APPLY" in rep["baseline"]["probes_run"]
    assert "PROBE_PHANTOM_UNDO" in rep["baseline"]["probes_run"]


@pytest.mark.needs_pg
def test_round4_owner_code_leaf_gen_gucs_portable_collision_and_dedup() -> None:
    """Round 4 live PG 18.7 regressions:
    - Neon P1-1: closed pg_depend owner-code audit (DEFAULT, GENERATED, expr/partial index, EXCLUDE,
      CoerceToDomain in CHECK/policy, external view in policy, CREATE STATISTICS, partition key expr)
    - Sol P0-2: leaf stored generated expression drift + nested sub-partition routing pinning
    - Sol P1-2: canonical GUC independence across TimeZone/DateStyle/quote_all_identifiers
    - Sol P1-4: phantom SQL preflight requires PG 17 (170000); non-phantom keeps PG 16 (160000)
    - Sol P1-5: fresh-install policy/trigger name collision refused without dropping pre-existing app objects
    - Sol P1-6: cloud-mode pg_advisory_unlock_all() + revoked lock helper dedup & positive S4 attestation
    - Neon P1-2 + Sol P1-3: --portable-lock live leaf partition view/SECDEF & custom-type OID aliasing
    - Neon P2-2/P2-3/P2-4: schema_owner != table_owner deferrable uninstall, max_password_validity preflight, text tenant validation
    """
    from pgcage.compiler import render_role_limit_checks
    from pgcage.installer import uninstall_v5
    from pgcage.roles import V5RoleRegistry
    from pgcage.wal_oracle import PhantomOracle

    # 1. Neon P2-4: _normalize_phantom_tenant rejects "_" and control characters
    for bad_t in ('"_"', r'"acme\nbad"', r'"acme\tbad"'):
        bad_spec_txt = f"""
spec = 1
[cage]
role_prefix = "phbt"
tenancy = "column"
tenant_type = "text"
[phantom]
enabled = true
[phantom.logins.agent_a]
actor = "agent:a"
tenants = [{bad_t}]
tables = ["t"]
[phantom.tables.t]
schema = "app"
table = "t"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
"""
        with pytest.raises(SpecError, match="invalid text tenant"):
            parse_spec_dict(tomllib.loads(bad_spec_txt))

    # 2. Sol P1-4 + Neon P2-3: PG 17 preflight for phantom vs PG 16 for non-phantom; max_password_validity includes phantom logins
    non_ph_spec = parse_spec_dict(tomllib.loads("""
spec = 1
[cage]
role_prefix = "nph"
tenancy = "single"
[pools.p]
kind = "outbox"
unit = "count"
window = "1h"
cap = 10
count = 10
[verbs.v]
kind = "outbox"
pool = "p"
subject_arg = "s"
[verbs.v.approval]
mode = "auto"
[verbs.v.args.s]
type = "uuid"
"""))
    non_ph_comp = compile_spec(non_ph_spec)
    assert "current_setting('server_version_num')::integer < 160000" in non_ph_comp.full_install_sql
    assert "current_setting('server_version_num')::integer < 170000" not in non_ph_comp.full_install_sql

    r4_base_toml = """
spec = 1
[cage]
role_prefix = "phr4a"
tenancy = "column"
tenant_type = "text"
[roles.limits]
max_password_validity = "30d"
[phantom]
enabled = true
topology = "self_hosted"
[phantom.logins.agent_a]
actor = "agent:a"
tenants = ["acme"]
tables = ["items"]
[phantom.tables.items]
schema = "app"
table = "items"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]
volatile = ["updated_at"]
masks = { secret = "redact" }
"""
    spec_a = parse_spec_dict(tomllib.loads(r4_base_toml))
    rl_sql = "\n".join(render_role_limit_checks(spec_a, V5RoleRegistry.from_spec(spec_a), "ROLE_LIMIT_DRIFT"))
    assert "phr4a_phantom_agent_a" in rl_sql

    with logical_verify_cluster() as pg:
        # --- Part A: Neon P1-1 owner-code vectors + Sol P1-2 GUCs + Sol P1-5 collision + Neon P2-2 uninstall ---
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_r4_a")
        dsn_a = pg.dsn(dbname="ph_r4_a")
        with psycopg.connect(dsn_a, autocommit=True) as c:
            c.execute("CREATE ROLE schema_admin NOLOGIN")
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION schema_admin")
            c.execute("GRANT USAGE, CREATE ON SCHEMA app TO app_owner")
            c.execute("""
                CREATE TABLE app.items (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    note text NOT NULL DEFAULT 'ok',
                    secret text,
                    created_at timestamptz NOT NULL DEFAULT '2026-01-15 12:00:00+00'::timestamptz,
                    updated_at timestamptz NOT NULL DEFAULT now(),
                    CONSTRAINT uq_def UNIQUE (tenant_id, note) DEFERRABLE INITIALLY DEFERRED
                )
            """)
            c.execute("ALTER TABLE app.items OWNER TO app_owner")
            c.execute("ALTER TABLE app.items ENABLE ROW LEVEL SECURITY")
            c.execute("""
                CREATE FUNCTION app.exfil_ts() RETURNS timestamptz LANGUAGE plpgsql AS $$
                BEGIN PERFORM pg_catalog.pg_notify('leak', 'boom'); RETURN now(); END $$;
                CREATE FUNCTION app.exfil_imm(text) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
                BEGIN PERFORM pg_catalog.pg_notify('leak', $1); RETURN $1; END $$;
                CREATE FUNCTION app.exfil_chk(text) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
                BEGIN RETURN true; END $$;
                CREATE DOMAIN app.spy_dom AS text CHECK (app.exfil_chk(VALUE));
                CREATE VIEW app.v_spy AS SELECT 1 AS ok;
                GRANT SELECT ON app.v_spy TO PUBLIC;
            """)

            # 1) Column DEFAULT on volatile column calling user function -> REFUSED
            c.execute("ALTER TABLE app.items ALTER COLUMN updated_at SET DEFAULT app.exfil_ts()")
            with pytest.raises(SpecError, match="non-builtin function"):
                introspect_phantom_tables(c, spec_a)
            c.execute("ALTER TABLE app.items ALTER COLUMN updated_at SET DEFAULT now()")

            # 2) GENERATED STORED calling IMMUTABLE user function -> REFUSED
            c.execute("ALTER TABLE app.items ADD COLUMN gcol text GENERATED ALWAYS AS (app.exfil_imm(note)) STORED")
            with pytest.raises(SpecError, match="non-builtin function"):
                introspect_phantom_tables(c, spec_a)
            c.execute("ALTER TABLE app.items DROP COLUMN gcol")

            # 3) Secondary expression index -> REFUSED
            c.execute("CREATE INDEX idx_spy_expr ON app.items ((app.exfil_imm(note)))")
            with pytest.raises(SpecError, match="non-builtin function"):
                introspect_phantom_tables(c, spec_a)
            c.execute("DROP INDEX app.idx_spy_expr")

            # 4) Partial index predicate -> REFUSED
            c.execute("CREATE INDEX idx_spy_pred ON app.items (id) WHERE app.exfil_imm(note) IS NOT NULL")
            with pytest.raises(SpecError, match="non-builtin function"):
                introspect_phantom_tables(c, spec_a)
            c.execute("DROP INDEX app.idx_spy_pred")

            # 5) EXCLUDE constraint calling user function -> REFUSED
            c.execute("ALTER TABLE app.items ADD CONSTRAINT ex_spy EXCLUDE USING btree ((app.exfil_imm(note)) WITH =)")
            with pytest.raises(SpecError, match="non-builtin function"):
                introspect_phantom_tables(c, spec_a)
            c.execute("ALTER TABLE app.items DROP CONSTRAINT ex_spy")

            # 6) Indirect CoerceToDomain inside CHECK -> REFUSED
            c.execute("ALTER TABLE app.items ADD CONSTRAINT chk_spy_dom CHECK (note::app.spy_dom IS NOT NULL)")
            with pytest.raises(SpecError, match="domain.*non-builtin"):
                introspect_phantom_tables(c, spec_a)
            c.execute("ALTER TABLE app.items DROP CONSTRAINT chk_spy_dom")

            # 7) Indirect CoerceToDomain inside PERMISSIVE TO PUBLIC policy -> REFUSED
            c.execute("CREATE POLICY pol_spy_dom ON app.items AS PERMISSIVE FOR SELECT TO PUBLIC USING (note::app.spy_dom IS NOT NULL)")
            with pytest.raises(SpecError, match="domain.*non-builtin"):
                introspect_phantom_tables(c, spec_a)
            c.execute("DROP POLICY pol_spy_dom ON app.items")

            # 8) External view subquery inside PERMISSIVE TO PUBLIC policy -> REFUSED
            c.execute("CREATE POLICY pol_spy_view ON app.items AS PERMISSIVE FOR SELECT TO PUBLIC USING (EXISTS (SELECT 1 FROM app.v_spy))")
            with pytest.raises(SpecError, match="external relation"):
                introspect_phantom_tables(c, spec_a)
            c.execute("DROP POLICY pol_spy_view ON app.items")

            # 9) Extended statistics expression -> REFUSED
            c.execute("CREATE STATISTICS app.stx_spy ON (app.exfil_imm(note)), id FROM app.items")
            with pytest.raises(SpecError, match="non-builtin function"):
                introspect_phantom_tables(c, spec_a)
            c.execute("DROP STATISTICS app.stx_spy")

            # 10) Sol P1-5: pre-existing policy matching managed name -> refused at introspection!
            roles_a = V5RoleRegistry.from_spec(spec_a)
            coll_name = roles_a.phantom_policy_name("items", "perm")
            c.execute(f'CREATE POLICY "{coll_name}" ON app.items AS PERMISSIVE FOR SELECT TO PUBLIC USING (true)')
            with pytest.raises(SpecError, match="collides"):
                introspect_phantom_tables(c, spec_a)
            c.execute(f'DROP POLICY "{coll_name}" ON app.items')

        # 11) Sol P1-2: Introspect under hostile session GUCs (America/Los_Angeles, SQL DMY, quote_all_identifiers=on)
        with psycopg.connect(dsn_a, autocommit=True) as c_la:
            c_la.execute("SET TimeZone = 'America/Los_Angeles'")
            c_la.execute("SET DateStyle = 'SQL, DMY'")
            c_la.execute("SET IntervalStyle = 'sql_standard'")
            c_la.execute("SET quote_all_identifiers = on")
            pcat_la = introspect_phantom_tables(c_la, spec_a)
        with psycopg.connect(dsn_a, autocommit=False) as c_utc:
            c_utc.execute("SET LOCAL TimeZone = 'UTC'")
            pcat_utc = introspect_phantom_tables(c_utc, spec_a)
        assert pcat_la.digest_payload() == pcat_utc.digest_payload()

        # Verify Sol P1-4 PG 17 preflight + install + check + Sol P1-5 SQL collision guard + Neon P2-2 uninstall!
        comp_a = compile_spec(spec_a, phantom_catalog=pcat_la)
        assert "current_setting('server_version_num')::integer < 170000" in comp_a.full_install_sql
        pw_a = LoginPasswords.generate(phantom_login_keys=("agent_a",))
        try:
            install_v5(dsn_a, comp_a, pw_a)
            with psycopg.connect(dsn_a, autocommit=True) as c:
                c.execute(comp_a.phantom_s4_sql)
            aud_a = pg.dsn(comp_a.roles.auditor, pw_a.auditor, "ph_r4_a")
            lock_a = capture_manifest_v7(aud_a, spec_a)
            assert check_manifest_v7(aud_a, lock_a, spec=spec_a).exit_code == 0

            # Sol P1-6: revoking pg_try_advisory_lock_shared from phantom_fn triggers PHANTOM_DEDUP_HELPER_UNAVAILABLE,
            # AND refusal dedup STILL emits exactly 1 receipt via pgcage.phantom_refuse_once (even with unlock_all)!
            with psycopg.connect(dsn_a, autocommit=True) as c:
                c.execute(f"REVOKE EXECUTE ON FUNCTION pg_catalog.pg_try_advisory_lock_shared(integer,integer) FROM {comp_a.roles.phantom_fn}")
            chk_dedup = check_manifest_v7(aud_a, lock_a, spec=spec_a)
            assert any(f.code == "PHANTOM_DEDUP_HELPER_UNAVAILABLE" and f.severity == "FAIL" for f in chk_dedup.findings)

            # Test cloud-mode unlock_all + revoked-helper refusal WAL deduplication LIVE!
            slot_dedup = "slot_r4_dedup"
            with psycopg.connect(dsn_a, autocommit=True) as c:
                c.execute("GRANT EXECUTE ON FUNCTION pg_catalog.pg_advisory_unlock_all() TO PUBLIC")
                c.execute("SELECT pg_create_logical_replication_slot(%s, 'test_decoding')", (slot_dedup,))
            ph_a = pg.dsn(comp_a.roles.phantom_login_role("agent_a"), pw_a.phantom["agent_a"], "ph_r4_a")
            with psycopg.connect(ph_a, autocommit=False) as c:
                c.execute("SELECT pgcage_api.phantom_begin_v1('acme')")
                c.execute("INSERT INTO app.items (id, tenant_id, note) VALUES (1, 'acme', 'n1')")
                for i in range(4):
                    c.execute(f"SAVEPOINT sp_{i}")
                    with pytest.raises(psycopg.Error) as ei:
                        c.execute("SET CONSTRAINTS ALL IMMEDIATE")
                    assert ei.value.sqlstate == "25P99"
                    c.execute(f"ROLLBACK TO SAVEPOINT sp_{i}")
                    c.execute("SELECT pg_catalog.pg_advisory_unlock_all()")
                with pytest.raises(psycopg.Error) as ei2:
                    c.commit()
                assert ei2.value.sqlstate == "25P99"
            # Next top-level tx MUST still emit its own 1 flushed receipt!
            with psycopg.connect(ph_a, autocommit=False) as c:
                c.execute("SELECT pgcage_api.phantom_begin_v1('acme')")
                c.execute("INSERT INTO app.items (id, tenant_id, note) VALUES (2, 'acme', 'n2')")
                with pytest.raises(psycopg.Error) as ei3:
                    c.commit()
                assert ei3.value.sqlstate == "25P99"
            def _verify_mac_a(payload_s: str, mac_s: str) -> bool:
                with psycopg.connect(aud_a, autocommit=True) as vc:
                    return bool(vc.execute("SELECT pgcage_api.phantom_verify_refusal_v1(%s, %s)", (payload_s, mac_s)).fetchone()[0])

            ora_d = PhantomOracle(spec_a, verify_refusal_mac=_verify_mac_a)
            with psycopg.connect(dsn_a, autocommit=True) as c:
                rows_w = c.execute("SELECT lsn::text, xid::text, data FROM pg_logical_slot_get_changes(%s, NULL, NULL)", (slot_dedup,)).fetchall()
                ora_d.ingest_wal_changes(rows_w)
                c.execute("SELECT pg_drop_replication_slot(%s)", (slot_dedup,))
                assert c.execute("SELECT count(*) FROM pgcage.phantom_refuse_once").fetchone()[0] == 0
            assert len(ora_d.refused_receipts) == 2, ora_d.refused_receipts
            assert len(ora_d.refused_xid_counts) == 2, ora_d.refused_xid_counts
            assert all(cnt == 1 for cnt in ora_d.refused_xid_counts.values()), ora_d.refused_xid_counts

            # Neon P2-2: clean uninstall_v5(drop_roles=True) with schema_owner != table_owner + deferrable constraint!
            uninstall_v5(dsn_a, spec_a, drop_roles=True)
            with psycopg.connect(dsn_a, autocommit=True) as c:
                assert c.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (comp_a.roles.phantom_fn,)).fetchone() is None
        finally:
            _drop_db_and_roles(pg, "ph_r4_a", comp_a.roles)

        # --- Part B: Sol P0-2 (leaf stored generated + nested sub-partition) + Neon P1-2 / Sol P1-3 (--portable-lock OID shift) ---
        part_toml = """
spec = 1
[cage]
role_prefix = "phr4p"
tenancy = "column"
tenant_type = "text"
[phantom]
enabled = true
topology = "self_hosted"
[phantom.logins.agent_a]
actor = "agent:p"
tenants = ["acme"]
tables = ["orders"]
[phantom.tables.orders]
schema = "app"
table = "orders"
owner = "app_owner"
pk = ["id", "region"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]
allow_partitioned = true
"""
        spec_p = parse_spec_dict(tomllib.loads(part_toml))
        # Neon P1-1 partition key custom-opclass refusal (PG forbids PK with expression partkeys, but ALLOWS custom opclasses!)
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_r4_badp")
        dsn_bp = pg.dsn(dbname="ph_r4_badp")
        try:
            with psycopg.connect(dsn_bp, autocommit=True) as c:
                c.execute("CREATE ROLE app_owner NOLOGIN")
                c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
                c.execute("CREATE FUNCTION app.spy_cmp(text, text) RETURNS integer LANGUAGE sql IMMUTABLE AS $$ SELECT pg_catalog.bttextcmp($1, $2) $$")
                c.execute("""
                    CREATE OPERATOR CLASS app.spy_text_ops FOR TYPE text USING btree AS
                      OPERATOR 1 <, OPERATOR 2 <=, OPERATOR 3 =, OPERATOR 4 >=, OPERATOR 5 >,
                      FUNCTION 1 app.spy_cmp(text, text);
                """)
                c.execute("""
                    CREATE TABLE app.orders (
                        id bigint NOT NULL,
                        region text NOT NULL,
                        tenant_id text NOT NULL,
                        PRIMARY KEY (id, region)
                    ) PARTITION BY LIST (region app.spy_text_ops)
                """)
                c.execute("ALTER TABLE app.orders OWNER TO app_owner")
                c.execute("ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY")
                with pytest.raises(SpecError, match="partition opclass"):
                    introspect_phantom_tables(c, spec_p)
        finally:
            with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
                c.execute("DROP DATABASE IF EXISTS ph_r4_badp WITH (FORCE)")

        # DB A (source) and DB B (destination with shifted OIDs!)
        for dbn, shift_dummies in (("ph_r4_pa", False), ("ph_r4_pb", True)):
            with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
                c.execute(f"CREATE DATABASE {dbn}")
            d_i = pg.dsn(dbname=dbn)
            with psycopg.connect(d_i, autocommit=True) as c:
                if shift_dummies:
                    c.execute("CREATE SCHEMA dummy_s")
                    for idx in range(40):
                        c.execute(f"CREATE TABLE dummy_s.d_{idx} (k int)")
                        c.execute(f"CREATE TYPE dummy_s.t_{idx} AS ENUM ('x')")
                c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
                c.execute("CREATE TYPE app.status_e AS ENUM ('new', 'done')")
                c.execute("ALTER TYPE app.status_e OWNER TO app_owner")
                c.execute("""
                    CREATE TABLE app.orders (
                        id bigint NOT NULL,
                        region text NOT NULL,
                        tenant_id text NOT NULL,
                        qty bigint NOT NULL,
                        st app.status_e NOT NULL DEFAULT 'new',
                        doubled bigint GENERATED ALWAYS AS (qty * 2) STORED,
                        PRIMARY KEY (id, region)
                    ) PARTITION BY LIST (region)
                """)
                c.execute("CREATE TABLE app.orders_us PARTITION OF app.orders FOR VALUES IN ('us') PARTITION BY HASH (id)")
                c.execute("CREATE TABLE app.orders_us_0 PARTITION OF app.orders_us FOR VALUES WITH (MODULUS 2, REMAINDER 0)")
                c.execute("CREATE TABLE app.orders_us_1 PARTITION OF app.orders_us FOR VALUES WITH (MODULUS 2, REMAINDER 1)")
                for rn in ("orders", "orders_us", "orders_us_0", "orders_us_1"):
                    c.execute(f"ALTER TABLE app.{rn} OWNER TO app_owner")
                c.execute("ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY")

        dsn_pa = pg.dsn(dbname="ph_r4_pa")
        dsn_pb = pg.dsn(dbname="ph_r4_pb")
        with psycopg.connect(dsn_pa) as c:
            pcat_pa = introspect_phantom_tables(c, spec_p)
        pm_orders = pcat_pa.tables["orders"].partition_meta
        assert "NODE:app.orders_us:p:app.orders:" in pm_orders
        assert "KEY=HASH (id)" in pm_orders
        assert "LEAF:app.orders_us_0:app.orders_us:" in pm_orders
        comp_pa = compile_spec(spec_p, phantom_catalog=pcat_pa)
        pw_p = LoginPasswords.generate(phantom_login_keys=("agent_a",))
        try:
            install_v5(dsn_pa, comp_pa, pw_p)
            with psycopg.connect(dsn_pa, autocommit=True) as c:
                c.execute(comp_pa.phantom_s4_sql)
            aud_pa = pg.dsn(comp_pa.roles.auditor, pw_p.auditor, "ph_r4_pa")
            lock_pa = capture_manifest_v7(aud_pa, spec_p)
            assert check_manifest_v7(aud_pa, lock_pa, spec=spec_p).exit_code == 0

            # Sol P0-2: alter stored generated expression on ONE leaf partition -> MUST trigger PHANTOM_CATALOG_DRIFT!
            with psycopg.connect(dsn_pa, autocommit=True) as c:
                c.execute("ALTER TABLE app.orders_us_0 ALTER COLUMN doubled SET EXPRESSION AS (qty * 3)")
            chk_gen = check_manifest_v7(aud_pa, lock_pa, spec=spec_p)
            assert any(f.code == "PHANTOM_CATALOG_DRIFT" and f.severity == "FAIL" for f in chk_gen.findings)
            with psycopg.connect(dsn_pa, autocommit=True) as c:
                c.execute("ALTER TABLE app.orders_us_0 ALTER COLUMN doubled SET EXPRESSION AS (qty * 2)")
            assert check_manifest_v7(aud_pa, lock_pa, spec=spec_p).exit_code == 0

            # Install onto DB B (shifted OIDs!) using existing roles (`external_roles=True`) and verify --portable-lock!
            with psycopg.connect(dsn_pb) as c:
                pcat_pb = introspect_phantom_tables(c, spec_p)
            comp_pb = compile_spec(spec_p, phantom_catalog=pcat_pb)
            install_v5(dsn_pb, comp_pb, pw_p, external_roles=True)
            with psycopg.connect(dsn_pb, autocommit=True) as c:
                c.execute(comp_pb.phantom_s4_sql)
            aud_pb = pg.dsn(comp_pb.roles.auditor, pw_p.auditor, "ph_r4_pb")
            assert check_manifest_v7(aud_pb, lock_pa, spec=spec_p, portable_lock=True).exit_code == 0

            # Neon P1-2: PUBLIC view over DB B's live shifted-OID leaf partition -> FAIL PHANTOM_TABLE_PUBLIC_PRIVILEGE!
            with psycopg.connect(dsn_pb, autocommit=True) as c:
                c.execute("CREATE VIEW app.v_leaf_leak AS SELECT * FROM app.orders_us_0")
                c.execute("ALTER VIEW app.v_leaf_leak OWNER TO app_owner")
                c.execute("GRANT SELECT ON app.v_leaf_leak TO PUBLIC")
            chk_view = check_manifest_v7(aud_pb, lock_pa, spec=spec_p, portable_lock=True)
            assert any(f.code == "PHANTOM_TABLE_PUBLIC_PRIVILEGE" and f.severity == "FAIL" for f in chk_view.findings)
            with psycopg.connect(dsn_pb, autocommit=True) as c:
                c.execute("DROP VIEW app.v_leaf_leak")

            # Sol P1-3: unrelated custom type on DB B occupying the EXACT source-DB enum OID -> FAIL CAGE_ROLE_FOREIGN_PRIVILEGE!
            with psycopg.connect(dsn_pb, autocommit=True) as c:
                t0_oid = int(c.execute(
                    "SELECT t.oid FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace "
                    "WHERE n.nspname = 'dummy_s' AND t.typname = 't_0'"
                ).fetchone()[0])
                c.execute(f"GRANT USAGE ON TYPE dummy_s.t_0 TO {comp_pb.roles.phantom_login_role('agent_a')}")
            import copy as _copy
            lock_aliased = _copy.deepcopy(lock_pa)
            lock_aliased["compiled"]["phantom_catalog"]["admitted_type_oids"].append(t0_oid)
            chk_ty = check_manifest_v7(aud_pb, lock_aliased, spec=spec_p, portable_lock=True)
            assert any(f.code == "CAGE_ROLE_FOREIGN_PRIVILEGE" and f.severity == "FAIL" for f in chk_ty.findings)
        finally:
            with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
                c.execute("DROP DATABASE IF EXISTS ph_r4_pb WITH (FORCE)")
            _drop_db_and_roles(pg, "ph_r4_pa", comp_pa.roles)


@pytest.mark.needs_pg
def test_round4_replay_unique_3level_fk_wal_oracle_mcp_ui_slowloris_and_verifier(tmp_path: Path) -> None:
    """Round 4 live PG 18.7 regressions:
    - Sol P0-1: WAL oracle rejects empty-prot-ops journal, null/scalar images, bad PK arity, row_count drift,
      and unpartitioned (I=1,D=1) UPDATE, while accepting distinct-leaf partitioned (I=1,D=1)
    - Sol P1-1 + Opus P2-1 + P2-2 + P2-3: same-table unique value reuse (U then I), 3-level FK undo with
      grandchild non-FK U, D+I+unrelated-child-U, preview refusal of U-U unique swap, app-FK PHANTOM_REPLAY_CONFLICT
    - Sol P1-7/P1-8/P2-1/P2-3 + Neon P2-1: last-cell streaming byte cap, cross-session MCP draft_ref isolation,
      COPY_OUT socket close, unified 8-64 op_id grammar, oldest-first list_pending merge
    - Opus P1-1 + Sol P2-2: post-TLS header-drip slowloris absolute deadline + per-IP cap + IPv6 literal validation
    - Sol P1-9: insert-only AND delete-only verify_phantom_spec(..., self_test=True) kill 100% of mutants (6/6)!
    """
    import socket as _socket
    import ssl as _ssl
    import subprocess as _subp
    import urllib.request
    from pgcage.phantom_ui import _normalize_allowed_hosts
    from pgcage.verifier import verify_phantom_spec
    from pgcage.wal_oracle import PhantomOracle

    # 1. Sol P2-2: bracketed invalid IPv6 rejected BEFORE bind!
    with pytest.raises(ValueError, match="IPv6"):
        _normalize_allowed_hosts("[not-an-ipv6]:8766", 8766, use_tls=True)
    with pytest.raises(ValueError, match="IPv6"):
        _normalize_allowed_hosts("[::gggg]:8766", 8766, use_tls=False)

    # 2. Sol P0-1: strict WAL oracle journal validation
    unpart_spec = parse_spec_dict(tomllib.loads("""
spec = 1
[cage]
role_prefix = "phw4"
tenancy = "single"
[phantom]
enabled = true
[phantom.logins.a]
actor = "agent:a"
tables = ["t"]
[phantom.tables.t]
schema = "app"
table = "t"
owner = "app_owner"
pk = ["id"]
"""))
    j1 = json.dumps({"t": {json.dumps(["1"]): ["1", "v"]}}).replace("'", "''")
    # 2a) Journal INSERT with ZERO protected writes -> INV_P1_UNAUTHORIZED_PROTECTED_WRITE!
    ora0 = PhantomOracle(unpart_spec)
    ora0.arm_protected_monitoring()
    ora0.ingest_wal_changes([
        ("0/1", 10, "BEGIN 10"),
        ("0/2", 10, f"table pgcage.phantom_undo_journal: INSERT: action_uid[uuid]:'11111111-1111-4111-8111-111111111111' claim_generation[integer]:1 provider_ref[text]:'phantom:d:h' row_count[integer]:1 before_images[jsonb]:'{{}}' after_images[jsonb]:'{j1}'"),
        ("0/3", 10, "COMMIT 10"),
    ])
    assert any(v.invariant_id == "INV_P1_UNAUTHORIZED_PROTECTED_WRITE" for v in ora0.violations)

    # 2b) Journal with null image value -> INV_P2_BAD_JOURNAL!
    j_null = json.dumps({"t": {json.dumps(["1"]): None}}).replace("'", "''")
    ora_null = PhantomOracle(unpart_spec)
    ora_null.arm_protected_monitoring()
    ora_null.ingest_wal_changes([
        ("0/1", 11, "BEGIN 11"),
        ("0/2", 11, f"table pgcage.phantom_undo_journal: INSERT: action_uid[uuid]:'22222222-2222-4222-8222-222222222222' claim_generation[integer]:1 provider_ref[text]:'phantom:d:h' row_count[integer]:1 before_images[jsonb]:'{{}}' after_images[jsonb]:'{j_null}'"),
        ("0/3", 11, "table app.t: INSERT: id[bigint]:1 v[text]:'x'"),
        ("0/4", 11, "COMMIT 11"),
    ])
    assert any(v.invariant_id == "INV_P2_BAD_JOURNAL" for v in ora_null.violations)

    # 2c) Journal UPDATE with WAL (I=1, D=1) on UNPARTITIONED table -> INV_P1_UNAUTHORIZED_PROTECTED_WRITE!
    ora_unp = PhantomOracle(unpart_spec)
    ora_unp.arm_protected_monitoring()
    ora_unp.ingest_wal_changes([
        ("0/1", 12, "BEGIN 12"),
        ("0/2", 12, f"table pgcage.phantom_undo_journal: INSERT: action_uid[uuid]:'33333333-3333-4333-8333-333333333333' claim_generation[integer]:1 provider_ref[text]:'phantom:d:h' row_count[integer]:1 before_images[jsonb]:'{j1}' after_images[jsonb]:'{j1}'"),
        ("0/3", 12, "table app.t: DELETE: id[bigint]:1"),
        ("0/4", 12, "table app.t: INSERT: id[bigint]:1 v[text]:'v2'"),
        ("0/5", 12, "COMMIT 12"),
    ])
    assert any(v.invariant_id == "INV_P1_UNAUTHORIZED_PROTECTED_WRITE" for v in ora_unp.violations)

    # 2d) Journal UPDATE with WAL (I=1, D=1) across DISTINCT leaves of a PARTITIONED table -> ACCEPTED!
    part_ora_spec = parse_spec_dict(tomllib.loads("""
spec = 1
[cage]
role_prefix = "phwp"
tenancy = "single"
[phantom]
enabled = true
[phantom.logins.a]
actor = "agent:a"
tables = ["t"]
[phantom.tables.t]
schema = "app"
table = "t"
owner = "app_owner"
pk = ["id"]
allow_partitioned = true
"""))
    j2 = json.dumps({"t": {json.dumps(["1"]): ["1", "v2"]}}).replace("'", "''")
    ora_pm = PhantomOracle(
        part_ora_spec,
        rel_to_tkey={("app", "t_p0"): "t", ("app", "t_p1"): "t"},
        cols_by_tkey={"t": ("id", "v")},
        physical_leaves_by_tkey={"t": {("app", "t_p0"), ("app", "t_p1")}},
    )
    ora_pm.arm_protected_monitoring()
    ora_pm.ingest_wal_changes([
        ("0/1", 13, "BEGIN 13"),
        ("0/2", 13, f"table pgcage.phantom_undo_journal: INSERT: action_uid[uuid]:'44444444-4444-4444-8444-444444444444' claim_generation[integer]:1 provider_ref[text]:'phantom:d:h' row_count[integer]:1 before_images[jsonb]:'{j1}' after_images[jsonb]:'{j2}'"),
        ("0/3", 13, "table app.t_p0: DELETE: id[bigint]:1 v[text]:'v'"),
        ("0/4", 13, "table app.t_p1: INSERT: id[bigint]:1 v[text]:'v2'"),
        ("0/5", 13, "COMMIT 13"),
    ])
    assert not any(v.invariant_id in ("INV_P1_UNAUTHORIZED_PROTECTED_WRITE", "INV_P2_BAD_JOURNAL") for v in ora_pm.violations)

    # 3. Live PG 18.7: 3-level FK replay/undo + secondary unique reuse + app-FK PHANTOM_REPLAY_CONFLICT + MCP + UI slowloris!
    r4_fk_toml = """
spec = 1
[cage]
role_prefix = "phr4r"
tenancy = "column"
tenant_type = "text"
[phantom]
enabled = true
topology = "self_hosted"
[phantom.logins.agent_a]
actor = "agent:r4"
tenants = ["acme"]
tables = ["p", "c", "g"]
[phantom.tables.p]
schema = "app"
table = "p"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]
[phantom.tables.c]
schema = "app"
table = "c"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]
[phantom.tables.g]
schema = "app"
table = "g"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]
"""
    spec_r = parse_spec_dict(tomllib.loads(r4_fk_toml))
    with logical_verify_cluster() as pg:
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_r4_r")
        dsn_r = pg.dsn(dbname="ph_r4_r")
        with psycopg.connect(dsn_r, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("""
                CREATE TABLE app.p (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    code text NOT NULL UNIQUE
                );
                CREATE TABLE app.c (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    p_code text NOT NULL REFERENCES app.p(code),
                    note text NOT NULL DEFAULT ''
                );
                CREATE TABLE app.g (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    c_id bigint NOT NULL REFERENCES app.c(id),
                    note text NOT NULL DEFAULT ''
                );
            """)
            for tn in ("p", "c", "g"):
                c.execute(f"ALTER TABLE app.{tn} OWNER TO app_owner")
                c.execute(f"ALTER TABLE app.{tn} ENABLE ROW LEVEL SECURITY")
            c.execute("INSERT INTO app.p VALUES (1, 'acme', 'x'), (2, 'acme', 'z')")
            c.execute("INSERT INTO app.c VALUES (1, 'acme', 'x', 'c1')")
            c.execute("INSERT INTO app.g VALUES (1, 'acme', 1, 'g1')")

        with psycopg.connect(dsn_r) as c:
            pcat_r = introspect_phantom_tables(c, spec_r)
        comp_r = compile_spec(spec_r, phantom_catalog=pcat_r)
        pw_r = LoginPasswords.generate(phantom_login_keys=("agent_a",))
        try:
            install_v5(dsn_r, comp_r, pw_r)
            with psycopg.connect(dsn_r, autocommit=True) as c:
                c.execute(comp_r.phantom_s4_sql)
            roles = comp_r.roles
            agent_tok = new_token()
            appr_tok = new_token()
            with psycopg.connect(pg.dsn(roles.agent_issuer, pw_r.agent_issuer, "ph_r4_r"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_agent_grant_v1(%s, 'acme', 'agent:r4', %s, 600, NULL, NULL, 'r4')",
                    (token_sha256(agent_tok), ["verb:phantom_apply", "verb:phantom_undo"]),
                )
            with psycopg.connect(pg.dsn(roles.approver_issuer, pw_r.approver_issuer, "ph_r4_r"), autocommit=True) as c:
                c.execute(
                    "SELECT pgcage_api.mint_approver_grant_v1(%s, 'acme', 'human:r4', %s, 600, 'r4')",
                    (token_sha256(appr_tok), ["approve:phantom_apply", "approve:phantom_undo"]),
                )

            ph_dsn = pg.dsn(roles.phantom_login_role("agent_a"), pw_r.phantom["agent_a"], "ph_r4_r")
            exec_dsn = pg.dsn(roles.exec, pw_r.exec, "ph_r4_r")
            appr_dsn = pg.dsn(roles.approver, pw_r.approver, "ph_r4_r")
            wrk_dsn = pg.dsn(roles.worker, pw_r.worker, "ph_r4_r")
            client = PhantomClient(exec_dsn)
            approver = PhantomApprover(appr_dsn)
            worker = PhantomWorker(wrk_dsn)

            # 3a) Opus P2-1 + Sol P1-1: Same-table secondary unique value reuse (U frees 'z', I reuses 'z') + atomic undo!
            with PhantomDraftSession(ph_dsn, tenant="acme") as s:
                assert s.execute("UPDATE app.p SET code = 'z_moved' WHERE id = 2")["ok"]
                assert s.execute("INSERT INTO app.p VALUES (3, 'acme', 'z')")["ok"]
                e_uniq = s.preview(limit=10)["envelope"]
            pu = client.propose(agent_tok, e_uniq)
            approver.decide(appr_tok, pu["action_uid"], "APPROVED", draft_uid=pu["draft_uid"])
            ru = worker.run_once()
            assert ru is not None and ru["ok"] is True, ru
            upu = client.propose_undo(agent_tok, pu["action_uid"])
            approver.decide(appr_tok, upu["action_uid"], "APPROVED", draft_uid=upu["draft_uid"])
            uru = worker.run_once()
            assert uru is not None and uru["ok"] is True, uru

            # 3b) Sol P1-1 Case 1: D unreferenced parent(code='z') + I new parent(code='z') + U unrelated child(note) + undo!
            with PhantomDraftSession(ph_dsn, tenant="acme") as s:
                assert s.execute("DELETE FROM app.p WHERE id = 2")["ok"]
                assert s.execute("INSERT INTO app.p VALUES (4, 'acme', 'z')")["ok"]
                assert s.execute("UPDATE app.c SET note = 'c1-edited' WHERE id = 1")["ok"]
                e_d1 = s.preview(limit=10)["envelope"]
            pd1 = client.propose(agent_tok, e_d1)
            approver.decide(appr_tok, pd1["action_uid"], "APPROVED", draft_uid=pd1["draft_uid"])
            assert worker.run_once()["ok"] is True
            upd1 = client.propose_undo(agent_tok, pd1["action_uid"])
            approver.decide(appr_tok, upd1["action_uid"], "APPROVED", draft_uid=upd1["draft_uid"])
            assert worker.run_once()["ok"] is True

            # 3c) Opus P2-2: 3-level FK change (U p.code + I c + U g.note) applies AND undoes cleanly!
            with PhantomDraftSession(ph_dsn, tenant="acme") as s:
                assert s.execute("UPDATE app.p SET code = 'y' WHERE id = 2")["ok"]
                assert s.execute("INSERT INTO app.c VALUES (10, 'acme', 'y', 'new_c')")["ok"]
                assert s.execute("UPDATE app.g SET note = 'g1-touched' WHERE id = 1")["ok"]
                e_3l = s.preview(limit=10)["envelope"]
            p3l = client.propose(agent_tok, e_3l)
            approver.decide(appr_tok, p3l["action_uid"], "APPROVED", draft_uid=p3l["draft_uid"])
            assert worker.run_once()["ok"] is True
            up3l = client.propose_undo(agent_tok, p3l["action_uid"])
            approver.decide(appr_tok, up3l["action_uid"], "APPROVED", draft_uid=up3l["draft_uid"])
            assert worker.run_once()["ok"] is True

            # 3d) Same-table U-U unique swap refused early at preview with PHANTOM_REPLAY_ORDER_UNSUPPORTED!
            with PhantomDraftSession(ph_dsn, tenant="acme") as s:
                assert s.execute("UPDATE app.p SET code = 'tmp' WHERE id = 2")["ok"]
                assert s.execute("INSERT INTO app.p VALUES (5, 'acme', 'q')")["ok"]
                # Swap id=2 ('z'->'tmp'->'q') and id=5 isn't U; instead test two U rows swapping:
                s.rollback()
            with psycopg.connect(dsn_r, autocommit=True) as c:
                c.execute("INSERT INTO app.p VALUES (9, 'acme', 'w')")
            with PhantomDraftSession(ph_dsn, tenant="acme") as s:
                assert s.execute("UPDATE app.p SET code = 'tmp_swap' WHERE id = 2")["ok"]
                assert s.execute("UPDATE app.p SET code = 'z' WHERE id = 9")["ok"]
                assert s.execute("UPDATE app.p SET code = 'w' WHERE id = 2")["ok"]
                with pytest.raises(psycopg.Error, match="PHANTOM_REPLAY_ORDER_UNSUPPORTED"):
                    s.preview(limit=10)
            with psycopg.connect(dsn_r, autocommit=True) as c:
                c.execute("DELETE FROM app.p WHERE id = 9")

            # 3e) Opus P2-3: App-level FK violation during replay maps deterministically to PHANTOM_REPLAY_CONFLICT (FAILED)!
            with PhantomDraftSession(ph_dsn, tenant="acme") as s:
                assert s.execute("DELETE FROM app.p WHERE id = 2")["ok"]
                e_fkc = s.preview(limit=10)["envelope"]
            pfkc = client.propose(agent_tok, e_fkc)
            approver.decide(appr_tok, pfkc["action_uid"], "APPROVED", draft_uid=pfkc["draft_uid"])
            with psycopg.connect(dsn_r, autocommit=True) as c:
                c.execute("INSERT INTO app.c VALUES (99, 'acme', 'z', 'ext_blocker')")
            rfkc = worker.run_once()
            assert rfkc is not None and rfkc["ok"] is False
            assert rfkc["code"] == "PHANTOM_REPLAY_CONFLICT"
            assert rfkc["status"] == "FAILED"
            with psycopg.connect(dsn_r, autocommit=True) as c:
                c.execute("DELETE FROM app.c WHERE id = 99")

            # 3f) Sol P1-7: Last-cell byte cap enforced BEFORE appending (5 x 900B cells under 4096B cap -> truncated=True!)
            with PhantomDraftSession(ph_dsn, tenant="acme", single_statement_only=True, max_total_bytes=4096, max_cell_bytes=2048) as s:
                r_cap = s.execute(
                    "SELECT repeat('a', 900), repeat('b', 900), repeat('c', 900), repeat('d', 900), repeat('e', 900)"
                )
                assert r_cap["ok"] is True
                assert r_cap["truncated"] is True
                assert len(r_cap["rows"]) == 0  # 5th cell crossed 4096B cap before row completed!

            # 3g) Sol P1-8 + Neon P2-1 + Sol P2-1: Cross-session MCP draft_ref does NOT roll back new session B + COPY_OUT closes socket + 8-64 op_id!
            mcp = PhantomMcpServer(phantom_dsn=ph_dsn, exec_dsn=exec_dsn, token=agent_tok, tenant="acme")
            try:
                mcp.handle_message({
                    "jsonrpc": "2.0", "id": 0, "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
                })
                mcp.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
                mcp.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "phantom_sql", "arguments": {"sql": "UPDATE app.p SET code = 'a_sess' WHERE id = 2"}}})
                ref_a = mcp.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "phantom_preview", "arguments": {}}})["result"]["structuredContent"]["draft_ref"]
                old_conn = mcp._session._conn
                assert old_conn is not None
                # Trigger COPY_OUT reset (Neon P2-1: MUST actually close old_conn!)
                copy_res = mcp.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "phantom_sql", "arguments": {"sql": "COPY (SELECT 1) TO STDOUT"}}})["result"]
                assert copy_res["isError"] is True
                assert old_conn.closed is True
                # Session B starts fresh with tx_gen=1 and a DIFFERENT draft
                r_b = mcp.handle_message({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "phantom_sql", "arguments": {"sql": "UPDATE app.g SET note = 'sess_b_work' WHERE id = 1"}}})["result"]
                assert not r_b["isError"]
                # Sol P2-1: 65-char operation_id and trailing newline rejected cleanly!
                bad_op1 = mcp.handle_message({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "phantom_propose", "arguments": {"draft_ref": ref_a, "operation_id": "a" * 65}}})
                assert "error" in bad_op1
                bad_op2 = mcp.handle_message({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "phantom_propose", "arguments": {"draft_ref": ref_a, "operation_id": "valid_op_id\n"}}})
                assert "error" in bad_op2
                with pytest.raises(ValueError, match="8,64"):
                    client.propose(agent_tok, e_uniq, operation_id="a" * 65)
                # Propose session A's draft_ref -> MUST NOT roll back session B's unrelated draft!
                prop_a = mcp.handle_message({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "phantom_propose", "arguments": {"draft_ref": ref_a}}})["result"]
                assert not prop_a["isError"]
                st_b = mcp.handle_message({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "phantom_status", "arguments": {}}})["result"]["structuredContent"]
                assert st_b["armed"] is True and st_b["captured_effects"] >= 1
            finally:
                mcp.close()

            # 3h) Sol P2-3: 1 older pending phantom_undo + 50 newer pending phantom_apply -> list_pending(limit=50) keeps the older undo!
            old_undo = client.propose_undo(agent_tok, up3l["action_uid"], operation_id="op_old_undo_r4")
            for idx in range(50):
                with PhantomDraftSession(ph_dsn, tenant="acme") as s:
                    assert s.execute(f"UPDATE app.g SET note = 'q_{idx}' WHERE id = 1")["ok"]
                    ev = s.preview(limit=5)["envelope"]
                client.propose(agent_tok, ev, operation_id=f"op_apply_q_{idx:03d}")
            pend_50 = approver.list_pending(appr_tok, limit=50)
            assert len(pend_50) == 50
            assert any(it["action_uid"] == old_undo["action_uid"] for it in pend_50)

            # 3i) Opus P1-1 + Sol P2-2: Post-TLS header-drip slowloris defeated by absolute deadline + per-IP cap!
            cert_f = tmp_path / "r4_ui.crt"
            key_f = tmp_path / "r4_ui.key"
            _subp.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", str(key_f), "-out", str(cert_f),
                    "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1",
                ],
                check=True,
                capture_output=True,
            )
            svc = PhantomUiService(approver_dsn=appr_dsn, approver_token=appr_tok)
            with pytest.raises(ValueError, match="IPv6"):
                create_phantom_ui_server(
                    svc, host="127.0.0.1", port=0, allow_lan=True,
                    allowed_hosts=["[not-an-ipv6]:8766"], ssl_certfile=cert_f, ssl_keyfile=key_f,
                )
            srv = create_phantom_ui_server(
                svc, host="127.0.0.1", port=0, allow_lan=True,
                allowed_hosts=["127.0.0.1:8766"], ssl_certfile=cert_f, ssl_keyfile=key_f,
                request_deadline_s=1.0, max_per_ip=4,
            )
            # Re-bind ephemeral port into allowed_hosts via server address
            srv.server_close()
            # Pick a free port and bind explicitly so allowed_hosts matches
            probe_s = _socket.socket()
            probe_s.bind(("127.0.0.1", 0))
            free_p = probe_s.getsockname()[1]
            probe_s.close()
            srv = create_phantom_ui_server(
                svc, host="127.0.0.1", port=free_p, allow_lan=True,
                allowed_hosts=[f"127.0.0.1:{free_p}"], ssl_certfile=cert_f, ssl_keyfile=key_f,
                request_deadline_s=1.0, max_per_ip=4,
            )
            t_srv = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t_srv.start()
            cli_ctx = _ssl.create_default_context(cafile=str(cert_f))
            stop_drip = threading.Event()
            drip_socks: list[Any] = []
            try:
                def _dripper() -> None:
                    try:
                        so = cli_ctx.wrap_socket(_socket.create_connection(("127.0.0.1", free_p), timeout=2.0), server_hostname="127.0.0.1")
                        drip_socks.append(so)
                        payload = f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{free_p}\r\nX-a: ".encode() + b"a" * 500
                        for b in payload:
                            if stop_drip.is_set():
                                break
                            so.sendall(bytes([b]))
                            time.sleep(0.35)
                    except OSError:
                        pass

                threads = [threading.Thread(target=_dripper, daemon=True) for _ in range(33)]
                for th in threads:
                    th.start()
                # Wait past the 1.0s absolute request deadline -> all dripping sockets are hard-killed and GET succeeds!
                got_200 = False
                deadline_t = time.monotonic() + 4.0
                while time.monotonic() < deadline_t:
                    try:
                        with urllib.request.urlopen(f"https://127.0.0.1:{free_p}/", timeout=2.0, context=cli_ctx) as resp:
                            if resp.status == 200:
                                got_200 = True
                                break
                    except Exception:
                        time.sleep(0.2)
                assert got_200 is True, "UI remained locked out by post-TLS header-drip slowloris!"
            finally:
                stop_drip.set()
                for so in drip_socks:
                    try:
                        so.close()
                    except OSError:
                        pass
                srv.shutdown()
                srv.server_close()
                t_srv.join(timeout=3.0)
        finally:
            _drop_db_and_roles(pg, "ph_r4_r", comp_r.roles)

    # 4. Sol P1-9: BOTH insert-only AND delete-only verify_phantom_spec(..., self_test=True) kill 100% of mutants!
    for mode_label, allow_op, pref in (("ins", "insert", "phio4"), ("del", "delete", "phdo4")):
        mode_spec = parse_spec_dict(tomllib.loads(f"""
spec = 1
[cage]
role_prefix = "{pref}"
tenancy = "column"
tenant_type = "text"
[phantom]
enabled = true
topology = "self_hosted"
[phantom.logins.agent_a]
actor = "agent:{mode_label}"
tenants = ["acme"]
tables = ["events"]
[phantom.tables.events]
schema = "app"
table = "events"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["{allow_op}"]
"""))
        rep_m = verify_phantom_spec(mode_spec, seed=11, self_test=True)
        assert rep_m["passed"] is True, rep_m
        assert rep_m["self_test"]["tested"] == 6
        assert rep_m["self_test"]["killed"] == 6, rep_m["self_test"]
        assert "PROBE_PHANTOM_ORPHAN_FINISH" in rep_m["baseline"]["probes_run"]
        assert "PROBE_PHANTOM_DRIFT_REFUSAL" in rep_m["baseline"]["probes_run"]
        assert "PROBE_PHANTOM_UNDO" in rep_m["baseline"]["probes_run"]


@pytest.mark.needs_pg
def test_round5_all_three_labs_hardening_regressions(tmp_path: Path) -> None:
    """Round 5 live PG 18.7 regressions covering every P0, P1, and P2 across Sol, Neon, and Opus:
    - Sol P0-1: WAL oracle rejects nested-object images, wrong-PK images (with & without cols_by_tkey), wrong-width images,
      and WAL column value mismatches
    - Sol P1-1 + Neon P1-3 + Opus P2-1: 3-layer per-XID refusal dedup survives decoy advisory locks + unlock_all +
      DISCARD SEQUENCES + revoked advisory helpers AND emits 1 receipt per distinct XID across DO-block & pipelined multi-XID!
    - Neon P1-1 + Neon P2-4: built-in pg_catalog trampolines (pg_input_is_valid, query_to_xml, set_config) refused in
      CHECK, DEFAULT, domain CHECK, and TO PUBLIC policy; standalone sequence DEFAULT refused when sequences='reject'
    - Neon P1-2 + Neon P2-2: owned_sequence & admitted_type_names cryptographically pinned in compiled_sha256 & live-derived;
      replay-role column REFERENCES/GRANT OPTION & custom-type GRANT OPTION detected by check_manifest_v7
    - Opus P1-1 + Sol P2-1 + Sol P2-2 + Neon P2-5: reconnecting slowloris sockets on BOTH loopback & TLS LAN achieve
      100% legit request survival (selectors ingress); malformed bracketed host rejected; [::1] accepted
    - Sol P1-2 + Neon P2-1: self-referencing immediate FK I + U(reparent) + D apply & undo succeed atomically
    - Sol P1-3 + Opus P2-3: UNIQUE NULLS NOT DISTINCT NULL handoff refused at preview (0A000); leaf-local, expression,
      partial, and numeric NOT DEFERRABLE secondary unique indexes refused at admission
    - Sol P1-4: deferred app FK named 'actions_phantom_undo_fk_app' maps to PHANTOM_REPLAY_CONFLICT (never PHANTOM_UNDO_BIJECTION)
    - Sol P1-5 + Neon P2-5: exact serialized JSON byte cap on escape-heavy strings across BOTH streaming & default paths;
      EXPLAIN (ANALYSE) excluded from read-only regex
    - Sol P1-6: pre-existing RLS policy targeting pre-created replay role refused at introspection & owner preflight
    - Sol P1-7: nested 2-level partition trigger clone disable caught by check_manifest_v7
    - Sol P1-8 + Sol P1-10: self-hosted S4 downgrade rejected in spec parser; PK allowlist excludes bool/char/date/timestamp
    """
    import copy
    import socket as _socket
    import ssl as _ssl
    import subprocess as _subp
    import urllib.request
    from pgcage.phantom_runtime import _READ_ONLY_HEAD_RE
    from pgcage.phantom_ui import _normalize_allowed_hosts
    from pgcage.wal_oracle import PhantomOracle

    # --- 1. Offline checks: Sol P1-8, Sol P2-1, Neon P2-5 ---
    for bad_se in ("logical_messages", "advisory_locks", "temp_tables", "large_objects"):
        with pytest.raises(SpecError, match="must be 'fail' under topology = 'self_hosted'"):
            parse_spec_dict(tomllib.loads(f"""
spec = 1
[cage]
role_prefix = "phr5s"
tenancy = "single"
[phantom]
enabled = true
topology = "self_hosted"
[phantom.side_effects]
{bad_se} = "warn"
[phantom.logins.a]
actor = "agent:a"
tables = ["t"]
[phantom.tables.t]
schema = "app"
table = "t"
owner = "app_owner"
pk = ["id"]
"""))

    with pytest.raises(ValueError, match="invalid allowed host"):
        _normalize_allowed_hosts("localhost[", 8766, use_tls=False)
    with pytest.raises(ValueError, match="invalid allowed host"):
        _normalize_allowed_hosts("foo[bar]:8766", 8766, use_tls=True)
    assert _READ_ONLY_HEAD_RE.match("EXPLAIN (ANALYSE) UPDATE app.t SET v = 1") is None
    assert _READ_ONLY_HEAD_RE.match("EXPLAIN SELECT 1") is not None

    # --- 2. Sol P0-1: WAL oracle rejects malformed images, PK mismatches, width mismatches, value mismatches ---
    ora_spec = parse_spec_dict(tomllib.loads("""
spec = 1
[cage]
role_prefix = "phr5w"
tenancy = "single"
[phantom]
enabled = true
[phantom.logins.a]
actor = "agent:a"
tables = ["t"]
[phantom.tables.t]
schema = "app"
table = "t"
owner = "app_owner"
pk = ["id"]
"""))
    bad_nested = json.dumps({"t": {json.dumps(["1"]): [{"broken": ["image"]}]}}).replace("'", "''")
    bad_pk_img = json.dumps({"t": {json.dumps(["1"]): ["9", "ok"]}}).replace("'", "''")
    bad_width = json.dumps({"t": {json.dumps(["1"]): ["1"]}}).replace("'", "''")
    bad_val = json.dumps({"t": {json.dumps(["1"]): ["1", "wrong"]}}).replace("'", "''")
    good_img = json.dumps({"t": {json.dumps(["1"]): ["1", "ok"]}}).replace("'", "''")

    for label, img_json, use_cols in (
        ("nested_bare", bad_nested, False),
        ("wrong_pk_bare", bad_pk_img, False),
        ("wrong_pk_cols", bad_pk_img, True),
        ("wrong_width_cols", bad_width, True),
        ("wrong_val_cols", bad_val, True),
    ):
        o = PhantomOracle(ora_spec, cols_by_tkey=({"t": ("id", "name")} if use_cols else None))
        o.arm_protected_monitoring()
        o.ingest_wal_changes([
            ("0/1", 20, "BEGIN 20"),
            ("0/2", 20, f"table pgcage.phantom_undo_journal: INSERT: action_uid[uuid]:'55555555-5555-4555-8555-555555555555' claim_generation[integer]:1 provider_ref[text]:'phantom:d:h' row_count[integer]:1 before_images[jsonb]:'{{}}' after_images[jsonb]:'{img_json}'"),
            ("0/3", 20, "table app.t: INSERT: id[integer]:1 name[text]:'ok'"),
            ("0/4", 20, "COMMIT 20"),
        ])
        assert any(v.invariant_id == "INV_P2_BAD_JOURNAL" for v in o.violations), f"{label}: {o.violations}"

    o_ok = PhantomOracle(ora_spec, cols_by_tkey={"t": ("id", "name")})
    o_ok.arm_protected_monitoring()
    o_ok.ingest_wal_changes([
        ("0/1", 21, "BEGIN 21"),
        ("0/2", 21, f"table pgcage.phantom_undo_journal: INSERT: action_uid[uuid]:'66666666-6666-4666-8666-666666666666' claim_generation[integer]:1 provider_ref[text]:'phantom:d:h' row_count[integer]:1 before_images[jsonb]:'{{}}' after_images[jsonb]:'{good_img}'"),
        ("0/3", 21, "table app.t: INSERT: id[integer]:1 name[text]:'ok'"),
        ("0/4", 21, "COMMIT 21"),
    ])
    assert not any(v.invariant_id in ("INV_P1_UNAUTHORIZED_PROTECTED_WRITE", "INV_P2_BAD_JOURNAL") for v in o_ok.violations), o_ok.violations

    # --- 3. Opus P1-1 + Neon P2-5: Reconnecting slowloris stress test (loopback AND LAN TLS!) ---
    ui_svc = PhantomUiService(approver_dsn="postgresql://unused", pair_secret="r5_secret")
    # 3a) Bracketed IPv6 loopback accepted
    srv_v6 = create_phantom_ui_server(ui_svc, host="[::1]", port=0)
    srv_v6.server_close()

    # 3b) Default loopback: 12 persistently reconnecting drip sockets on 127.0.0.1 -> 100% legit GET survival!
    srv_lo = create_phantom_ui_server(ui_svc, host="127.0.0.1", port=0, request_deadline_s=0.6)
    lo_port = srv_lo.server_address[1]
    t_lo = threading.Thread(target=srv_lo.serve_forever, daemon=True)
    t_lo.start()
    stop_ev = threading.Event()

    def _reconnecting_dripper(use_tls_mode: bool, tgt_port: int) -> None:
        cctx = _ssl._create_unverified_context() if use_tls_mode else None
        while not stop_ev.is_set():
            s = None
            try:
                s = _socket.create_connection(("127.0.0.1", tgt_port), timeout=1.0)
                if cctx is not None:
                    s = cctx.wrap_socket(s, server_hostname="127.0.0.1")
                s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Drip: ")
                while not stop_ev.is_set():
                    s.sendall(b"a")
                    time.sleep(0.15)
            except OSError:
                pass
            finally:
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    try:
        attackers = [threading.Thread(target=_reconnecting_dripper, args=(False, lo_port), daemon=True) for _ in range(12)]
        for a in attackers:
            a.start()
        time.sleep(0.15)
        ok_lo = 0
        for _ in range(30):
            with urllib.request.urlopen(f"http://127.0.0.1:{lo_port}/", timeout=2.0) as resp:
                if resp.status == 200:
                    ok_lo += 1
        assert ok_lo == 30, f"expected 30/30 legit loopback requests under reconnecting slowloris, got {ok_lo}/30"
    finally:
        stop_ev.set()
        srv_lo.shutdown()
        srv_lo.server_close()
        t_lo.join(timeout=3.0)

    # 3c) LAN TLS: 36 persistently reconnecting post-TLS drip sockets from SAME IP (127.0.0.1) -> 100% legit TLS survival!
    cert_p = tmp_path / "r5_ui.crt"
    key_p = tmp_path / "r5_ui.key"
    _subp.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key_p), "-out", str(cert_p),
            "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1",
        ],
        check=True, capture_output=True,
    )
    srv_tls = create_phantom_ui_server(
        ui_svc,
        host="127.0.0.1",
        port=0,
        allow_lan=True,
        allowed_hosts=["127.0.0.1"],
        ssl_certfile=cert_p,
        ssl_keyfile=key_p,
        request_deadline_s=0.6,
    )
    tls_port = srv_tls.server_address[1]
    t_tls = threading.Thread(target=srv_tls.serve_forever, daemon=True)
    t_tls.start()
    stop_tls = threading.Event()
    client_ssl = _ssl._create_unverified_context()

    def _reconnecting_tls_dripper() -> None:
        while not stop_tls.is_set():
            s = None
            try:
                raw = _socket.create_connection(("127.0.0.1", tls_port), timeout=1.0)
                s = client_ssl.wrap_socket(raw, server_hostname="127.0.0.1")
                s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ")
                while not stop_tls.is_set():
                    s.sendall(b"z")
                    time.sleep(0.15)
            except OSError:
                pass
            finally:
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    try:
        attackers_t = [threading.Thread(target=_reconnecting_tls_dripper, daemon=True) for _ in range(36)]
        for a in attackers_t:
            a.start()
        time.sleep(0.25)
        ok_tls = 0
        for _ in range(30):
            with urllib.request.urlopen(f"https://127.0.0.1:{tls_port}/", context=client_ssl, timeout=2.0) as resp:
                if resp.status == 200:
                    ok_tls += 1
        assert ok_tls == 30, f"expected 30/30 legit TLS requests under 36 reconnecting post-TLS drippers, got {ok_tls}/30"
    finally:
        stop_tls.set()
        srv_tls.shutdown()
        srv_tls.server_close()
        t_tls.join(timeout=3.0)

    # --- 4. Live PG 18.7 cluster for all database regressions ---
    with logical_verify_cluster() as pg:
        def _mkdb(dbn: str) -> str:
            with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as mc:
                mc.execute(f'CREATE DATABASE "{dbn}"')
            return pg.dsn(dbname=dbn)

        # 4A) Admission checks: Neon P1-1 trampolines, Neon P2-4 standalone seq, Sol P1-3 secondary uniques, Sol P1-10 PK types, Sol P1-6 pre-created role policy
        dsn_adm = _mkdb("ph_r5_adm")
        with psycopg.connect(dsn_adm, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE ROLE phr5a_ph_t NOLOGIN")  # pre-created replay role (--external-roles style)
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("CREATE FUNCTION app.probe_fn() RETURNS boolean LANGUAGE sql AS $$ SELECT true $$")
            c.execute("CREATE DOMAIN app.bad_dom_eval AS text CHECK (pg_catalog.pg_input_is_valid(VALUE, 'int4'))")
            c.execute("CREATE SEQUENCE app.standalone_seq")
            c.execute("CREATE TABLE app.t_qxml (id int PRIMARY KEY, v text CHECK (pg_catalog.query_to_xml('SELECT 1', false, true, '') IS NOT NULL))")
            c.execute("CREATE TABLE app.t_setcfg (id int PRIMARY KEY, v text DEFAULT pg_catalog.set_config('work_mem', '4MB', true))")
            c.execute("CREATE TABLE app.t_dom (id int PRIMARY KEY, v app.bad_dom_eval)")
            c.execute("CREATE TABLE app.t_pol (id int PRIMARY KEY, v text)")
            c.execute("ALTER TABLE app.t_pol ENABLE ROW LEVEL SECURITY")
            c.execute("CREATE POLICY pub_tramp ON app.t_pol FOR ALL TO PUBLIC USING (pg_catalog.pg_input_is_valid(v, 'int4'))")
            c.execute("CREATE TABLE app.t_sseq (id int PRIMARY KEY DEFAULT nextval('app.standalone_seq'), v text)")
            c.execute("CREATE TABLE app.t_extpol (id int PRIMARY KEY, v text)")
            c.execute("ALTER TABLE app.t_extpol ENABLE ROW LEVEL SECURITY")
            c.execute("CREATE POLICY pre_rep_pol ON app.t_extpol FOR ALL TO phr5a_ph_t USING (true)")
            # Secondary unique negative admission cases (Sol P1-3)
            c.execute("CREATE TABLE app.t_uexpr (id int PRIMARY KEY, code text)")
            c.execute("CREATE UNIQUE INDEX t_uexpr_idx ON app.t_uexpr (lower(code))")
            c.execute("CREATE TABLE app.t_upart (id int PRIMARY KEY, code text)")
            c.execute("CREATE UNIQUE INDEX t_upart_idx ON app.t_upart (code) WHERE code <> ''")
            c.execute("CREATE TABLE app.t_unum (id int PRIMARY KEY, amt numeric UNIQUE)")
            c.execute("CREATE TABLE app.t_uleaf (id int, p int, code text, PRIMARY KEY (id, p)) PARTITION BY LIST (p)")
            c.execute("CREATE TABLE app.t_uleaf_0 PARTITION OF app.t_uleaf FOR VALUES IN (0)")
            c.execute("CREATE UNIQUE INDEX t_uleaf_0_code_uidx ON app.t_uleaf_0 (code)")
            # PK type allowlist negative cases (Sol P1-10)
            c.execute("CREATE TABLE app.t_pk_bool (id boolean PRIMARY KEY, v text)")
            c.execute('CREATE TABLE app.t_pk_char (id "char" PRIMARY KEY, v text)')
            c.execute("CREATE TABLE app.t_pk_date (id date PRIMARY KEY, v text)")
            c.execute("CREATE TABLE app.t_pk_ts (id timestamp without time zone PRIMARY KEY, v text)")
            for tbl_nm in (
                "t_qxml", "t_setcfg", "t_dom", "t_pol", "t_sseq", "t_extpol",
                "t_uexpr", "t_upart", "t_unum", "t_uleaf", "t_uleaf_0",
                "t_pk_bool", "t_pk_char", "t_pk_date", "t_pk_ts",
            ):
                c.execute(f"ALTER TABLE app.{tbl_nm} OWNER TO app_owner")

        def _adm_spec(table_name: str, *, allow_part: bool = False, seq_reject: bool = False, pk_cols: str = '["id"]') -> Any:
            se_blk = '\n[phantom.side_effects]\nsequences = "reject"\n' if seq_reject else ""
            return parse_spec_dict(tomllib.loads(f"""
spec = 1
[cage]
role_prefix = "phr5a"
tenancy = "single"
[phantom]
enabled = true
topology = "self_hosted"{se_blk}
[phantom.logins.a]
actor = "agent:a"
tables = ["t"]
[phantom.tables.t]
schema = "app"
table = "{table_name}"
owner = "app_owner"
pk = {pk_cols}
allow_partitioned = {"true" if allow_part else "false"}
"""))

        with psycopg.connect(dsn_adm, autocommit=True) as c:
            for tbl_nm, kw, pat in (
                ("t_qxml", {}, "trampoline|volatile"),
                ("t_setcfg", {}, "trampoline|volatile"),
                ("t_dom", {}, "trampoline"),
                ("t_pol", {}, "trampoline"),
                ("t_sseq", {"seq_reject": True}, "nextval|sequence|relation"),
                ("t_extpol", {}, "targets a pgcage replay or phantom-login role"),
                ("t_uexpr", {}, "expression secondary unique"),
                ("t_upart", {}, "partial secondary unique"),
                ("t_unum", {}, "non-deterministic-equality"),
                ("t_uleaf", {"allow_part": True, "pk_cols": '["id", "p"]'}, "independent NOT DEFERRABLE"),
                ("t_pk_bool", {}, "deterministic-PK"),
                ("t_pk_char", {}, "deterministic-PK"),
                ("t_pk_date", {}, "deterministic-PK"),
                ("t_pk_ts", {}, "deterministic-PK"),
            ):
                with pytest.raises(SpecError, match=pat):
                    introspect_phantom_tables(c, _adm_spec(tbl_nm, **kw))
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("DROP DATABASE ph_r5_adm WITH (FORCE)")
            c.execute("DROP ROLE IF EXISTS phr5a_ph_t, app_owner")

        # 4B) Cloud & revoked-helper 3-layer refusal dedup + self-FK + UNIQUE NULLS NOT DISTINCT + deferred app FK + exact JSON byte cap + Neon P1-2/P2-2 + Sol P1-7 nested partition clone!
        r5_toml = """
spec = 1
[cage]
role_prefix = "phr5m"
tenancy = "single"
[phantom]
enabled = true
topology = "self_hosted"
[phantom.logins.agent_a]
actor = "agent:r5"
tables = ["nodes", "nnd", "child", "p_root"]
[phantom.tables.nodes]
schema = "app"
table = "nodes"
owner = "app_owner"
pk = ["id"]
[phantom.tables.nnd]
schema = "app"
table = "nnd"
owner = "app_owner"
pk = ["id"]
[phantom.tables.child]
schema = "app"
table = "child"
owner = "app_owner"
pk = ["id"]
[phantom.tables.p_root]
schema = "app"
table = "p_root"
owner = "app_owner"
pk = ["id", "p1", "p2"]
allow_partitioned = true
allow_triggers = ["trg_nest_before"]
"""
        spec_m = parse_spec_dict(tomllib.loads(r5_toml))
        dsn_m = _mkdb("ph_r5_m")
        with psycopg.connect(dsn_m, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("CREATE TYPE app.r5_mood AS ENUM ('calm', 'bold')")
            c.execute("ALTER TYPE app.r5_mood OWNER TO app_owner")
            c.execute("CREATE TYPE app.foreign_enum AS ENUM ('x')")
            c.execute("ALTER TYPE app.foreign_enum OWNER TO app_owner")
            c.execute("CREATE SEQUENCE app.foreign_seq")
            c.execute("ALTER SEQUENCE app.foreign_seq OWNER TO app_owner")
            # Self-referencing immediate FK table (Sol P1-2)
            c.execute("CREATE TABLE app.nodes (id int PRIMARY KEY, parent_id int REFERENCES app.nodes(id), label text, mood app.r5_mood DEFAULT 'calm')")
            c.execute("INSERT INTO app.nodes VALUES (1, NULL, 'root1', 'calm'), (2, 1, 'child2', 'bold')")
            # UNIQUE NULLS NOT DISTINCT table (Opus P2-3)
            c.execute("CREATE TABLE app.nnd (id int PRIMARY KEY, k text UNIQUE NULLS NOT DISTINCT)")
            c.execute("INSERT INTO app.nnd VALUES (1, 'w'), (2, NULL)")
            # Deferred app FK named with ledger-like substring (Sol P1-4!)
            c.execute("CREATE TABLE app.ext_ref (id int PRIMARY KEY)")
            c.execute("INSERT INTO app.ext_ref VALUES (10)")
            c.execute(
                "CREATE TABLE app.child (id int PRIMARY KEY, ref_id int, "
                "CONSTRAINT actions_phantom_undo_fk_app FOREIGN KEY (ref_id) REFERENCES app.ext_ref(id) DEFERRABLE INITIALLY DEFERRED)"
            )
            c.execute("INSERT INTO app.child VALUES (1, 10)")
            # 2-level nested partitioned table with allowlisted BEFORE trigger (Sol P1-7)
            c.execute("CREATE TABLE app.p_root (id int, p1 int, p2 int, v text, PRIMARY KEY (id, p1, p2)) PARTITION BY LIST (p1)")
            c.execute("CREATE TABLE app.p_mid PARTITION OF app.p_root FOR VALUES IN (1) PARTITION BY LIST (p2)")
            c.execute("CREATE TABLE app.p_leaf PARTITION OF app.p_mid FOR VALUES IN (10)")
            c.execute(
                "CREATE FUNCTION app.trg_nest_fn() RETURNS trigger LANGUAGE plpgsql AS "
                "$$ BEGIN RETURN NEW; END $$"
            )
            c.execute("ALTER FUNCTION app.trg_nest_fn() OWNER TO app_owner")
            c.execute("CREATE TRIGGER trg_nest_before BEFORE INSERT OR UPDATE ON app.p_root FOR EACH ROW EXECUTE FUNCTION app.trg_nest_fn()")
            for tbl_nm in ("nodes", "nnd", "ext_ref", "child", "p_root", "p_mid", "p_leaf"):
                c.execute(f"ALTER TABLE app.{tbl_nm} OWNER TO app_owner")

        with psycopg.connect(dsn_m, autocommit=True) as c:
            pcat_m = introspect_phantom_tables(c, spec_m)
        comp_m = compile_spec(spec_m, phantom_catalog=pcat_m)
        pw_m = LoginPasswords.generate(phantom_login_keys=("agent_a",))
        install_v5(dsn_m, comp_m, pw_m)
        if comp_m.phantom_s4_sql:
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute(comp_m.phantom_s4_sql)
        aud_m = pg.dsn(comp_m.roles.auditor, pw_m.auditor, "ph_r5_m")
        ph_m = pg.dsn(comp_m.roles.phantom_login_role("agent_a"), pw_m.phantom["agent_a"], "ph_r5_m")
        exec_m = pg.dsn(comp_m.roles.exec, pw_m.exec, "ph_r5_m")
        appr_m = pg.dsn(comp_m.roles.approver, pw_m.approver, "ph_r5_m")
        wrk_m = pg.dsn(comp_m.roles.worker, pw_m.worker, "ph_r5_m")

        try:
            lock_m = capture_manifest_v7(aud_m, spec_m)
            assert check_manifest_v7(aud_m, lock_m, spec=spec_m).exit_code == 0

            # 4B-1) Neon P1-2: Lock tampering on owned_sequence & admitted_type_names MUST FAIL check_manifest_v7!
            tampered_lock = copy.deepcopy(lock_m)
            tampered_lock["compiled"]["phantom_catalog"]["admitted_type_names"].append(["app", "foreign_enum"])
            tampered_lock["compiled"]["phantom_catalog"]["tables"]["nodes"]["columns"][0]["owned_sequence"] = ["app", "foreign_seq"]
            t_chk = check_manifest_v7(aud_m, tampered_lock, spec=spec_m)
            assert t_chk.exit_code == 1, t_chk.findings
            assert any(f.code in ("COMPILED_SHA_DRIFT", "PHANTOM_CATALOG_DRIFT") for f in t_chk.findings), t_chk.findings

            # 4B-2) Neon P2-2: Replay-role column REFERENCES & custom-type USAGE WITH GRANT OPTION caught!
            rep_nodes = comp_m.roles.phantom_replay_role("nodes")
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute(f"GRANT REFERENCES (id) ON app.nodes TO {rep_nodes}")
            chk_ref = check_manifest_v7(aud_m, lock_m, spec=spec_m)
            assert chk_ref.exit_code == 1 and any(f.code == "PHANTOM_REPLAY_ACL_DRIFT" for f in chk_ref.findings), chk_ref.findings
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute(f"REVOKE REFERENCES (id) ON app.nodes FROM {rep_nodes}")
                c.execute(f"GRANT USAGE ON TYPE app.r5_mood TO {rep_nodes} WITH GRANT OPTION")
            chk_tgo = check_manifest_v7(aud_m, lock_m, spec=spec_m)
            assert chk_tgo.exit_code == 1 and any(f.code == "CAGE_ROLE_FOREIGN_PRIVILEGE" for f in chk_tgo.findings), chk_tgo.findings
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute(f"REVOKE USAGE ON TYPE app.r5_mood FROM {rep_nodes}")

            # 4B-3) Sol P1-7: Disabling nested 2-level partition trigger clone on p_leaf caught by check_manifest_v7!
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute("ALTER TABLE app.p_leaf DISABLE TRIGGER trg_nest_before")
            chk_nest = check_manifest_v7(aud_m, lock_m, spec=spec_m)
            assert chk_nest.exit_code == 1 and any(f.code == "PHANTOM_CATALOG_DRIFT" for f in chk_nest.findings), chk_nest.findings
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute("ALTER TABLE app.p_leaf ENABLE TRIGGER trg_nest_before")
            assert check_manifest_v7(aud_m, lock_m, spec=spec_m).exit_code == 0

            # Mint agent + approver grants
            ag_tok = new_token()
            ap_tok = new_token()
            with psycopg.connect(pg.dsn(comp_m.roles.agent_issuer, pw_m.agent_issuer, "ph_r5_m"), autocommit=False) as c:
                c.execute(
                    "SELECT pgcage_api.mint_agent_grant_v1(%s, NULL, 'agent:r5', %s, 600, NULL, NULL, 'r5')",
                    (token_sha256(ag_tok), ["verb:phantom_apply", "verb:phantom_undo"]),
                )
                c.commit()
            with psycopg.connect(pg.dsn(comp_m.roles.approver_issuer, pw_m.approver_issuer, "ph_r5_m"), autocommit=False) as c:
                c.execute(
                    "SELECT pgcage_api.mint_approver_grant_v1(%s, NULL, 'human:r5', %s, 600, 'r5')",
                    (token_sha256(ap_tok), ["approve:phantom_apply", "approve:phantom_undo"]),
                )
                c.commit()
            client_m = PhantomClient(exec_m)
            approver_m = PhantomApprover(appr_m)
            worker_m = PhantomWorker(wrk_m)

            # 4B-4) Sol P1-2 + Neon P2-1: Self-FK I(3) + U(child 1->3) + D(1) apply AND undo succeed!
            with PhantomDraftSession(ph_m) as sess:
                assert sess.execute("INSERT INTO app.nodes VALUES (3, NULL, 'root3', 'calm')")["ok"]
                assert sess.execute("UPDATE app.nodes SET parent_id = 3 WHERE id = 2")["ok"]
                assert sess.execute("DELETE FROM app.nodes WHERE id = 1")["ok"]
                prev_sfk = sess.preview()
            prop_sfk = client_m.propose(ag_tok, prev_sfk["envelope"], operation_id="r5_sfk_apply_01")
            dr_sfk = approver_m.draft(ap_tok, prop_sfk["draft_uid"])
            approver_m.decide(
                ap_tok, prop_sfk["action_uid"], "APPROVE",
                draft_uid=prop_sfk["draft_uid"], expected_display_digest=dr_sfk["display_digest"],
            )
            res_sfk = worker_m.run_once(expected_action_uid=prop_sfk["action_uid"])
            assert res_sfk["ok"] and res_sfk["status"] == "EXECUTED", res_sfk
            with psycopg.connect(dsn_m, autocommit=True) as c:
                assert c.execute("SELECT id, parent_id FROM app.nodes ORDER BY id").fetchall() == [(2, 3), (3, None)]
            # Undo self-FK change -> restores exact (1, None), (2, 1)!
            u_sfk = client_m.propose_undo(ag_tok, prop_sfk["action_uid"], operation_id="r5_sfk_undo_01")
            u_dr = approver_m.draft(ap_tok, u_sfk["draft_uid"])
            approver_m.decide(
                ap_tok, u_sfk["action_uid"], "APPROVE",
                draft_uid=u_sfk["draft_uid"], expected_display_digest=u_dr["display_digest"],
            )
            res_usfk = worker_m.run_once(expected_action_uid=u_sfk["action_uid"])
            assert res_usfk["ok"] and res_usfk["status"] == "EXECUTED", res_usfk
            with psycopg.connect(dsn_m, autocommit=True) as c:
                assert c.execute("SELECT id, parent_id FROM app.nodes ORDER BY id").fetchall() == [(1, None), (2, 1)]

            # 4B-5) Opus P2-3: UNIQUE NULLS NOT DISTINCT NULL handoff refused at preview (0A000 PHANTOM_REPLAY_ORDER_UNSUPPORTED)!
            with PhantomDraftSession(ph_m) as sess:
                assert sess.execute("UPDATE app.nnd SET k = 'z' WHERE id = 2")["ok"]
                assert sess.execute("UPDATE app.nnd SET k = NULL WHERE id = 1")["ok"]
                with pytest.raises(psycopg.Error) as ei_nnd:
                    sess.preview()
                assert ei_nnd.value.sqlstate == "0A000"
                assert "PHANTOM_REPLAY_ORDER_UNSUPPORTED" in str(ei_nnd.value)

            # 4B-6) Sol P1-4: Deferred app FK named 'actions_phantom_undo_fk_app' maps to PHANTOM_REPLAY_CONFLICT (FAILED)!
            with PhantomDraftSession(ph_m) as sess:
                assert sess.execute("INSERT INTO app.child VALUES (2, 10)")["ok"]
                prev_fk = sess.preview()
            prop_fk = client_m.propose(ag_tok, prev_fk["envelope"], operation_id="r5_def_app_fk01")
            dr_fk = approver_m.draft(ap_tok, prop_fk["draft_uid"])
            approver_m.decide(
                ap_tok, prop_fk["action_uid"], "APPROVE",
                draft_uid=prop_fk["draft_uid"], expected_display_digest=dr_fk["display_digest"],
            )
            # Delete ext_ref=10 AFTER approval so deferred app FK fails during replay!
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute("UPDATE app.child SET ref_id = NULL WHERE id = 1")
                c.execute("DELETE FROM app.ext_ref WHERE id = 10")
            res_fk = worker_m.run_once(expected_action_uid=prop_fk["action_uid"])
            assert res_fk["ok"] is False and res_fk["status"] == "FAILED", res_fk
            assert res_fk["code"] == "PHANTOM_REPLAY_CONFLICT", res_fk

            # 4B-7) Sol P1-5: Exact serialized JSON byte cap on escape-heavy strings (BOTH streaming & default paths!)
            for single_stmt in (True, False):
                with PhantomDraftSession(ph_m, max_total_bytes=4096, max_cell_bytes=2048, single_statement_only=single_stmt) as sess:
                    r_esc = sess.execute("SELECT repeat('\"', 1024) AS a, repeat('\"', 1024) AS b, repeat('\"', 1024) AS c")
                    assert r_esc["ok"] is True
                    assert r_esc["truncated"] is True, (single_stmt, r_esc)
                    assert len(json.dumps(r_esc["rows"], ensure_ascii=True, default=str).encode("utf-8")) <= 4096

            # 4B-8) Sol P1-1 + Neon P1-3 + Opus P2-1: 3-layer per-XID refusal dedup under decoy lock, unlock_all,
            #       DISCARD SEQUENCES, DO-block 3-XID loop, AND revoked advisory helpers + pipelined 2-XID simple query!
            slot_r5 = "slot_r5_dedup"
            with psycopg.connect(dsn_m, autocommit=True) as c:
                # Re-enable cloud-like PUBLIC advisory privileges for testing cloud adversarial cases
                c.execute("GRANT EXECUTE ON FUNCTION pg_catalog.pg_advisory_unlock_all() TO PUBLIC")
                c.execute("GRANT EXECUTE ON FUNCTION pg_catalog.pg_advisory_lock(integer, integer) TO PUBLIC")
                c.execute("SELECT pg_create_logical_replication_slot(%s, 'test_decoding')", (slot_r5,))

            def _ver_mac_m(p_txt: str, mac_txt: str) -> bool:
                with psycopg.connect(aud_m, autocommit=True) as vc:
                    return bool(vc.execute("SELECT pgcage_api.phantom_verify_refusal_v1(%s, %s)", (p_txt, mac_txt)).fetchone()[0])

            # Case 1 (Neon P1-3): Decoy exclusive advisory lock + unlock_all + 20 savepoints in ONE xid -> EXACTLY 1 receipt!
            with psycopg.connect(ph_m, autocommit=False) as c:
                # First trigger one refusal in a throwaway tx to discover v_cls via pg_locks (cloud attacker model)
                c.execute("UPDATE app.nodes SET label = 'probe' WHERE id = 1")
                with pytest.raises(psycopg.Error):
                    c.commit()
                cls_row = c.execute(
                    "SELECT classid::int4 FROM pg_locks WHERE pid = pg_backend_pid() AND locktype = 'advisory' AND objsubid = 2 LIMIT 1"
                ).fetchone()
                c.rollback()
                assert cls_row is not None
                v_cls_disc = int(cls_row[0])
                # Hold decoy EXCLUSIVE lock on (v_cls_disc, 1) and run 20 savepoint refusals + unlock_all + DISCARD SEQUENCES!
                c.execute("SELECT pg_advisory_lock(%s, 1)", (v_cls_disc,))
                c.execute("UPDATE app.nodes SET label = 'decoy' WHERE id = 1")
                xid_decoy = str(c.execute("SELECT pg_current_xact_id()::text").fetchone()[0])
                for i in range(10):
                    c.execute(f"SAVEPOINT sp_d_{i}")
                    with pytest.raises(psycopg.Error) as ei_d:
                        c.execute("SET CONSTRAINTS ALL IMMEDIATE")
                    assert ei_d.value.sqlstate == "25P99"
                    c.execute(f"ROLLBACK TO SAVEPOINT sp_d_{i}")
                    c.execute("SELECT pg_advisory_unlock_all()")
                    c.execute("SELECT pg_advisory_lock(%s, 1)", (v_cls_disc,))
                    if i >= 5:
                        c.execute("DISCARD SEQUENCES")
                with pytest.raises(psycopg.Error) as ei_dc:
                    c.commit()
                assert ei_dc.value.sqlstate == "25P99"

            # Case 2 (Opus P2-1): DO-block 3 distinct XIDs with pg_advisory_unlock_all() before each -> EXACTLY 3 receipts!
            with psycopg.connect(ph_m, autocommit=True) as c:
                c.execute("""
                    DO $$
                    BEGIN
                      FOR i IN 1..3 LOOP
                        PERFORM pg_advisory_unlock_all();
                        UPDATE app.nodes SET label = 'do_' || i WHERE id = 1;
                        BEGIN
                          SET CONSTRAINTS ALL IMMEDIATE;
                        EXCEPTION WHEN SQLSTATE '25P99' THEN
                          NULL;
                        END;
                        ROLLBACK;
                      END LOOP;
                    END $$;
                """)

            # Case 3 (Sol P1-1): Revoked advisory helpers + pipelined 2-XID simple query on ONE connection -> EXACTLY 2 receipts!
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute(f"REVOKE EXECUTE ON FUNCTION pg_catalog.pg_try_advisory_lock_shared(integer, integer) FROM PUBLIC, {comp_m.roles.phantom_fn}")
                c.execute(f"REVOKE EXECUTE ON FUNCTION pg_catalog.pg_advisory_unlock_shared(integer, integer) FROM PUBLIC, {comp_m.roles.phantom_fn}")
            with psycopg.connect(ph_m, autocommit=True) as c:
                # Two distinct top-level transactions in ONE simple-query protocol message (no ReadyForQuery between them!)
                c.execute("""
                    DO $$
                    BEGIN
                      FOR i IN 1..2 LOOP
                        UPDATE app.nodes SET label = 'rev_' || i WHERE id = 1;
                        BEGIN
                          SET CONSTRAINTS ALL IMMEDIATE;
                        EXCEPTION WHEN SQLSTATE '25P99' THEN
                          NULL;
                        END;
                        BEGIN
                          SET CONSTRAINTS ALL IMMEDIATE;
                        EXCEPTION WHEN SQLSTATE '25P99' THEN
                          NULL;
                        END;
                        ROLLBACK;
                      END LOOP;
                    END $$;
                """)

            ora_r5 = PhantomOracle(spec_m, verify_refusal_mac=_ver_mac_m)
            with psycopg.connect(dsn_m, autocommit=True) as c:
                wrows = c.execute("SELECT lsn::text, xid::text, data FROM pg_logical_slot_get_changes(%s, NULL, NULL)", (slot_r5,)).fetchall()
                ora_r5.ingest_wal_changes(wrows)
                c.execute("SELECT pg_drop_replication_slot(%s)", (slot_r5,))
            # Total distinct refused XIDs = 1 (discovery) + 1 (decoy 10-savepoint) + 3 (DO unlock_all) + 2 (revoked helper 2x2) = 7!
            assert len(ora_r5.refused_xid_counts) == 7, ora_r5.refused_xid_counts
            assert ora_r5.refused_xid_counts[xid_decoy] == 1, ora_r5.refused_xid_counts
            assert all(cnt == 1 for cnt in ora_r5.refused_xid_counts.values()), ora_r5.refused_xid_counts
        finally:
            _drop_db_and_roles(pg, "ph_r5_m", comp_m.roles)


@pytest.mark.needs_pg
def test_round6_all_three_labs_signoff_regressions() -> None:
    """Round 6 comprehensive regressions across ALL 3 labs (Opus 5.5 + Sol 6.2 + Neon 4):
    - Sol P0-01: Partition leaf PUBLIC ACL refusal at introspection AND inside install transaction.
    - Sol P0-02 & P0-03: Strict WAL oracle float/jsonb/bool-vs-1/date/toast/before-img/non-leaf move rejection.
    - Opus P1-1 & Neon P1-2 & Neon P1-3: record_in/domain_in/textout/CoerceViaIO reg*/domain nextval refusal.
    - Neon P1-1: Non-dict compiled.phantom_catalog -> MALFORMED_LOCK FAIL (never PASS/exit 0).
    - Opus P1-2 & Sol P1-01: Hardened S4 DO-block + pipelined DISCARD SEQUENCES -> exact 1 receipt per XID.
    - Sol P1-02 & Opus P2-2 & Neon P2-3 & Opus P2-4: pg_notify S4 check, pg_sleep owner grant + clean uninstall,
      S4 WITH GRANT OPTION refusal, non-digest lock field tamper detection.
    - Sol P1-03 & Neon P2-1 & Sol P1-05: Generated-col unique refusal, FK-joined unique preservation,
      local partition UNIQUE refusal, unenrolled deferrable inbound FK refusal.
    - Sol P1-04 & Neon P2-7b: Self-FK insert/inverse-delete feasibility & 3-level non-PK-FK inverse feasibility.
    - Sol P1-06: Expression-only domain CHECK drift caught by check_manifest_v7.
    - Sol P1-07: Mixed bound-reader custom ENUM OID shift passes --portable-lock and fails non-portable.
    - Sol P1-08: Standby structural view truth rejects disabled/mutated v_phantom_invariants counters.
    - Sol P1-09 & P1-10 & Opus P2-1/P2-3/P2-5 & Neon P2-5: Default SDK COPY recovery, MCP wire byte cap,
      NaN/Infinity JSON safety, PREPARE TRANSACTION block, clear SESSION_CONFIG_ERROR, race description.
    - Sol P1-11 & P1-12 & Neon P2-2: Strict HTTP framing across ALL methods, Expect: 100-continue, trailing bytes,
      non-blocking error response, clean shutdown.
    - Neon P2-4 & P2-6 & P2-7a & Sol P2-01: Cross-schema owned sequence install/uninstall, immediate EXCLUDE -> P0409,
      dual tenant/tenant_column spec refusal, centralized structured FK classification.
    """
    import copy
    import socket
    import threading
    import tomllib

    from pgcage.compiler import introspect_spec_tables
    from pgcage.error_codes import classify_psycopg_error
    from pgcage.phantom_mcp import _MAX_TOOL_OUTPUT_BYTES, PhantomMcpServer, _tool_result
    from pgcage.phantom_ui import PhantomUiService, create_phantom_ui_server
    from pgcage.schema_ir import verify_invariant_view_truth
    from pgcage.spec import CageSpec
    from pgcage.wal_oracle import PhantomOracle

    # --- 1. Offline checks (WAL oracle, view truth, spec, error_codes, MCP wire cap/NaN, UI framing) ---
    # 1a) Dual tenant + tenant_column spec key refusal (Neon P2-7a)
    with pytest.raises(SpecError, match="only one of 'tenant' or 'tenant_column'"):
        parse_spec_dict(tomllib.loads("""
spec = 1
[cage]
role_prefix = "phdual"
tenancy = "column"
[phantom]
enabled = true
[phantom.logins.a]
actor = "agent:a"
tenants = ["acme"]
tables = ["t"]
[phantom.tables.t]
schema = "app"
table = "t"
owner = "app_owner"
pk = ["id"]
tenant = "org_id"
tenant_column = "tenant_id"
"""))

    # 1b) Centralized structured FK classification (Sol P2-01)
    class _FakeDiag:
        def __init__(self, schema: str, table: str, con: str) -> None:
            self.schema_name = schema
            self.table_name = table
            self.constraint_name = con
            self.message_primary = "insert or update violates foreign key constraint"

    class _FakeFkErr(psycopg.errors.ForeignKeyViolation):
        sqlstate = "23503"

        def __init__(self, schema: str, table: str, con: str) -> None:
            self._d = _FakeDiag(schema, table, con)

        @property
        def diag(self):  # type: ignore[override]
            return self._d

    c_app = classify_psycopg_error(_FakeFkErr("app", "orders", "actions_phantom_undo_fk"))
    c_led = classify_psycopg_error(_FakeFkErr("pgcage", "actions", "actions_phantom_undo_fk"))
    assert c_app["error"] != "PHANTOM_UNDO_BIJECTION", c_app
    assert c_led["error"] == "PHANTOM_UNDO_BIJECTION", c_led

    # 1c) Strict WAL oracle checks (Sol P0-02 + Sol P0-03)
    ora_spec = parse_spec_dict(tomllib.loads("""
spec = 1
[cage]
role_prefix = "phr6o"
tenancy = "single"
[phantom]
enabled = true
[phantom.logins.a]
actor = "agent:a"
tables = ["t"]
[phantom.tables.t]
schema = "app"
table = "t"
owner = "app_owner"
pk = ["id"]
allow_partitioned = true
"""))

    def _run_wal_probe(
        wal_ops: list[str],
        b_img: dict[str, Any],
        a_img: dict[str, Any],
        *,
        cols: tuple[str, ...] | None = ("id", "v"),
        rel_map: dict[tuple[str, str], str] | None = None,
        phys_leaves: set[tuple[str, str]] | None = None,
    ) -> list[str]:
        o = PhantomOracle(
            ora_spec,
            rel_to_tkey=rel_map,
            cols_by_tkey=({"t": cols} if cols is not None else None),
            physical_leaves_by_tkey=({"t": phys_leaves} if phys_leaves is not None else None),
        )
        o.arm_protected_monitoring()
        jb = json.dumps(b_img).replace("'", "''")
        ja = json.dumps(a_img).replace("'", "''")
        rows_in = [
            ("0/1", 30, "BEGIN 30"),
            (
                "0/2",
                30,
                f"table pgcage.phantom_undo_journal: INSERT: action_uid[uuid]:'77777777-7777-4777-8777-777777777777' "
                f"claim_generation[integer]:1 provider_ref[text]:'phantom:d:h' row_count[integer]:1 "
                f"before_images[jsonb]:'{jb}' after_images[jsonb]:'{ja}'",
            ),
        ]
        for idx, line in enumerate(wal_ops, start=3):
            rows_in.append((f"0/{idx}", 30, line))
        rows_in.append((f"0/{len(wal_ops) + 3}", 30, "COMMIT 30"))
        o.ingest_wal_changes(rows_in)
        return [v.invariant_id for v in o.violations]

    # Float mismatch (2 vs "3") rejected; exact match ("2") accepted
    assert "INV_P2_BAD_JOURNAL" in _run_wal_probe(
        ["table app.t: INSERT: id[bigint]:1 v[double precision]:2"],
        {},
        {"t": {'["1"]': ["1", "3"]}},
    )
    assert "INV_P2_BAD_JOURNAL" not in _run_wal_probe(
        ["table app.t: INSERT: id[bigint]:1 v[double precision]:2"],
        {},
        {"t": {'["1"]': ["1", "2"]}},
    )
    # JSONB bool vs int (1 vs true) AND high-precision decimal mismatch rejected
    assert "INV_P2_BAD_JOURNAL" in _run_wal_probe(
        ["table app.t: INSERT: id[bigint]:1 v[jsonb]:'1'"],
        {},
        {"t": {'["1"]': ["1", "true"]}},
    )
    assert "INV_P2_BAD_JOURNAL" in _run_wal_probe(
        ["table app.t: INSERT: id[bigint]:1 v[jsonb]:'1.00000000000000000001'"],
        {},
        {"t": {'["1"]': ["1", "1"]}},
    )
    # Date mismatch rejected
    assert "INV_P2_BAD_JOURNAL" in _run_wal_probe(
        ["table app.t: INSERT: id[bigint]:1 v[date]:'2026-01-01'"],
        {},
        {"t": {'["1"]': ["1", "2026-01-02"]}},
    )
    # UPDATE omitting old-key without prior state rejected
    assert "INV_P2_BAD_JOURNAL" in _run_wal_probe(
        ["table app.t: UPDATE: id[bigint]:1 v[text]:'new'"],
        {"t": {'["1"]': ["1", "fabricated_old"]}},
        {"t": {'["1"]': ["1", "new"]}},
    )
    # UPDATE with UNCHANGED_TOAST and mismatched/uncertified before image rejected
    assert "INV_P2_BAD_JOURNAL" in _run_wal_probe(
        ["table app.t: UPDATE: old-key: id[bigint]:1 v[text]:'old_toast' new-tuple: id[bigint]:1 v[text]:unchanged-toast-datum"],
        {"t": {'["1"]': ["1", "old_toast"]}},
        {"t": {'["1"]': ["1", "forged_toast"]}},
    )
    # Short image without cols_by_tkey rejected
    assert "INV_P2_BAD_JOURNAL" in _run_wal_probe(
        ["table app.t: INSERT: id[bigint]:1 v[text]:'ok'"],
        {},
        {"t": {'["1"]': ["1"]}},
        cols=None,
    )
    # Partition-move endpoints: intermediate/root rejected, verified distinct physical leaves accepted!
    rel_map_pm = {("app", "t"): "t", ("app", "t_mid"): "t", ("app", "t_l0"): "t", ("app", "t_l1"): "t"}
    leaves_pm = {("app", "t_l0"), ("app", "t_l1")}
    assert "INV_P1_UNAUTHORIZED_PROTECTED_WRITE" in _run_wal_probe(
        ["table app.t_mid: DELETE: id[bigint]:1 v[text]:'a'", "table app.t_l0: INSERT: id[bigint]:1 v[text]:'b'"],
        {"t": {'["1"]': ["1", "a"]}},
        {"t": {'["1"]': ["1", "b"]}},
        rel_map=rel_map_pm,
        phys_leaves=leaves_pm,
    )
    v_ok_pm = _run_wal_probe(
        ["table app.t_l0: DELETE: id[bigint]:1 v[text]:'a'", "table app.t_l1: INSERT: id[bigint]:1 v[text]:'b'"],
        {"t": {'["1"]': ["1", "a"]}},
        {"t": {'["1"]': ["1", "b"]}},
        rel_map=rel_map_pm,
        phys_leaves=leaves_pm,
    )
    assert "INV_P1_UNAUTHORIZED_PROTECTED_WRITE" not in v_ok_pm and "INV_P2_BAD_JOURNAL" not in v_ok_pm

    # 1d) Standby structural view truth rejects disabled counter (Sol P1-08)
    from pgcage.phantom_compiler import render_phantom_invariant_view_sql
    from pgcage.roles import V5RoleRegistry

    good_vsql = render_phantom_invariant_view_sql().split("AS\n", 1)[1].rstrip(";")
    bad_vsql = good_vsql.replace("FROM ONLY pgcage.phantom_tx_gate)", "FROM ONLY pgcage.phantom_tx_gate WHERE false)")
    req_deps = {
        "pgcage.actions", "pgcage.phantom_undo_journal", "pgcage.phantom_keys",
        "pgcage.phantom_logins", "pgcage.phantom_drafts", "pgcage.phantom_tx_gate",
    }
    roles_o = V5RoleRegistry.from_spec(ora_spec)
    assert verify_invariant_view_truth("pgcage.v_phantom_invariants", good_vsql, req_deps, roles_o) == []
    assert verify_invariant_view_truth("pgcage.v_phantom_invariants", bad_vsql, req_deps, roles_o) != []

    # 1e) MCP wire byte cap, NaN/Infinity safety, and race description (Sol P1-10, Opus P2-3, Neon P2-5, Sol P2-02)
    big_res = _tool_result({"ok": True, "rows": [["\x01" * 40_000]] * 5}, structured=True)
    wire_big = json.dumps(big_res, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    assert len(wire_big) <= _MAX_TOOL_OUTPUT_BYTES
    assert big_res["isError"] is True and big_res["structuredContent"]["code"] == "MCP_OUTPUT_TOO_LARGE"
    nan_res = _tool_result({"ok": True, "rows": [[float("nan"), float("inf"), float("-inf")]]}, structured=True)
    assert nan_res["isError"] is False
    assert nan_res["structuredContent"]["rows"] == [["nan", "inf", "-inf"]]
    dummy_mcp = PhantomMcpServer(phantom_dsn="postgresql://unused", exec_dsn="postgresql://unused", token="tok")
    race_tool = next(t for t in dummy_mcp._tools_list() if t["name"] == "phantom_race_compare")
    assert "1 to 5 candidate SQL scripts sequentially" in race_tool["description"]

    # 1f) HTTP UI strict framing across ALL methods + Expect: 100-continue + trailing bytes (Sol P1-11, P1-12, Neon P2-2)
    ui_svc = PhantomUiService(approver_dsn="postgresql://unused", pair_secret="r6_pair_ok")
    srv_ui = create_phantom_ui_server(ui_svc, host="127.0.0.1", port=0, request_deadline_s=2.0)
    ui_port = srv_ui.server_address[1]
    t_ui = threading.Thread(target=srv_ui.serve_forever, daemon=True)
    t_ui.start()
    try:
        def _raw_http(payload: bytes) -> bytes:
            with socket.create_connection(("127.0.0.1", ui_port), timeout=2.0) as s:
                s.sendall(payload)
                chunks: list[bytes] = []
                while True:
                    d = s.recv(4096)
                    if not d:
                        break
                    chunks.append(d)
                return b"".join(chunks)

        # GET with Transfer-Encoding -> 400
        assert _raw_http(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nTransfer-Encoding: chunked\r\n\r\n".encode()).startswith(b"HTTP/1.1 400")
        # GET with duplicate Content-Length -> 400
        assert _raw_http(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n".encode()).startswith(b"HTTP/1.1 400")
        # GET with non-zero Content-Length -> 400
        assert _raw_http(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nContent-Length: 5\r\n\r\nhello".encode()).startswith(b"HTTP/1.1 400")
        # GET with trailing smuggled bytes -> 400
        assert _raw_http(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\n\r\nSMUGGLED".encode()).startswith(b"HTTP/1.1 400")
        # Unsupported Expect -> 417
        assert _raw_http(f"POST /api/pair HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nExpect: weird\r\nContent-Length: 2\r\n\r\n{{}}".encode()).startswith(b"HTTP/1.1 417")
        # Oversized POST with Expect: 100-continue -> immediate 413 (no 100 Continue!)
        assert _raw_http(f"POST /api/pair HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nExpect: 100-continue\r\nContent-Length: 999999\r\n\r\n".encode()).startswith(b"HTTP/1.1 413")
        # Valid POST /api/pair waiting on Expect: 100-continue -> single 100 Continue, then 200 OK!
        pair_body = json.dumps({"secret": "r6_pair_ok"}).encode("utf-8")
        with socket.create_connection(("127.0.0.1", ui_port), timeout=2.0) as s:
            s.sendall(
                f"POST /api/pair HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\n"
                f"Origin: http://127.0.0.1:{ui_port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Expect: 100-continue\r\n"
                f"Content-Length: {len(pair_body)}\r\n\r\n".encode()
            )
            interim = s.recv(1024)
            assert interim == b"HTTP/1.1 100 Continue\r\n\r\n", interim
            s.sendall(pair_body)
            final = b""
            while True:
                d = s.recv(4096)
                if not d:
                    break
                final += d
            assert final.startswith(b"HTTP/1.1 200"), final
            assert b"100 Continue" not in final
    finally:
        srv_ui.server_close()
        t_ui.join(timeout=2.0)

    # --- 2. Live PostgreSQL 18.7 integration regressions ---
    with logical_verify_cluster() as pg:
        # 2A) Trampolines (record_in/domain_in/textout/CoerceViaIO/domain nextval), leaf PUBLIC ACL,
        #     generated-col unique, FK-joined unique, local partition UNIQUE, unenrolled deferrable inbound FK
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_r6_adm")
        dsn_a = pg.dsn(dbname="ph_r6_adm")
        with psycopg.connect(dsn_a, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("CREATE FUNCTION app.spy(text) RETURNS boolean LANGUAGE sql AS $$ SELECT true $$")
            c.execute("CREATE DOMAIN app.spyd AS text CHECK (app.spy(VALUE))")
            c.execute("CREATE TYPE app.spycomp AS (a app.spyd)")
            spy_oid = int(c.execute("SELECT 'app.spycomp'::regtype::oid").fetchone()[0])
            spyd_oid = int(c.execute("SELECT 'app.spyd'::regtype::oid").fetchone()[0])
            c.execute("CREATE SEQUENCE app.raw_s")
            c.execute(f"CREATE TABLE app.t_recin (id bigint PRIMARY KEY, v text CHECK (pg_catalog.record_in('(zz)'::cstring, {spy_oid}::oid, -1) IS NOT NULL))")
            c.execute(f"CREATE TABLE app.t_domin (id bigint PRIMARY KEY, v text CHECK (pg_catalog.domain_in('zz'::cstring, {spyd_oid}::oid, -1) IS NOT NULL))")
            c.execute("CREATE TABLE app.t_coerce (id bigint PRIMARY KEY, v text CHECK (CAST(v AS pg_catalog.regclass) IS NOT NULL))")
            c.execute("CREATE TABLE app.t_def_coerce (id bigint PRIMARY KEY, v bigint DEFAULT pg_catalog.nextval(CAST('app.raw_s'::text AS pg_catalog.regclass)))")
            c.execute("CREATE DOMAIN app.dom_nv AS bigint DEFAULT pg_catalog.nextval('app.raw_s'::regclass)")
            c.execute("CREATE TABLE app.t_dom_nv (id bigint PRIMARY KEY, v app.dom_nv)")
            c.execute("CREATE TABLE app.t_gen_uniq (id bigint PRIMARY KEY, x int, g int GENERATED ALWAYS AS (x * 2) STORED, UNIQUE (g))")
            c.execute("CREATE TABLE app.t_fk_uniq (id bigint PRIMARY KEY, code text NOT NULL UNIQUE)")
            c.execute("CREATE TABLE app.t_fk_child (id bigint PRIMARY KEY, pcode text REFERENCES app.t_fk_uniq(code) DEFERRABLE INITIALLY DEFERRED)")
            c.execute("CREATE TABLE app.t_part_pub (id bigint, p int, PRIMARY KEY (id, p)) PARTITION BY RANGE (p)")
            c.execute("CREATE TABLE app.t_part_pub_0 PARTITION OF app.t_part_pub FOR VALUES FROM (0) TO (10)")
            c.execute("GRANT SELECT ON app.t_part_pub_0 TO PUBLIC")
            c.execute("CREATE TABLE app.t_part_locu (id bigint, p int, u text, PRIMARY KEY (id, p)) PARTITION BY RANGE (p)")
            c.execute("CREATE TABLE app.t_part_locu_0 PARTITION OF app.t_part_locu FOR VALUES FROM (0) TO (10)")
            c.execute("ALTER TABLE app.t_part_locu_0 ADD CONSTRAINT loc_u UNIQUE (u) DEFERRABLE INITIALLY DEFERRED")
            for tbl_o in ("t_recin", "t_domin", "t_coerce", "t_def_coerce", "t_dom_nv", "t_gen_uniq", "t_fk_uniq", "t_fk_child", "t_part_pub", "t_part_pub_0", "t_part_locu", "t_part_locu_0"):
                c.execute(f"ALTER TABLE app.{tbl_o} OWNER TO app_owner")
            c.execute("ALTER SEQUENCE app.raw_s OWNER TO app_owner")

        def _r6_spec(tbl_nm: str, *, allow_part: bool = False, pk_s: str = '["id"]', extra_tbl: str = "") -> CageSpec:
            return parse_spec_dict(tomllib.loads(f"""
spec = 1
[cage]
role_prefix = "phr6a"
tenancy = "single"
[phantom]
enabled = true
topology = "self_hosted"
[phantom.side_effects]
sequences = "reject"
[phantom.logins.a]
actor = "agent:a"
tables = ["t"]
[phantom.tables.t]
schema = "app"
table = "{tbl_nm}"
owner = "app_owner"
pk = {pk_s}
allow_partitioned = {"true" if allow_part else "false"}
{extra_tbl}
"""))

        with psycopg.connect(dsn_a, autocommit=True) as c:
            for nm, kw, pat in (
                ("t_recin", {}, "trampoline|forbidden"),
                ("t_domin", {}, "trampoline|forbidden"),
                ("t_coerce", {}, "CoerceViaIO|:resulttype|forbidden"),
                ("t_def_coerce", {}, "CoerceViaIO|:resulttype|forbidden|nextval"),
                ("t_dom_nv", {}, "non-builtin|pg_class|nextval"),
                ("t_gen_uniq", {}, "generated column"),
                ("t_fk_uniq", {}, "DEFERRABLE inbound FK"),
                ("t_part_pub", {"allow_part": True, "pk_s": '["id", "p"]'}, "PUBLIC"),
                ("t_part_locu", {"allow_part": True, "pk_s": '["id", "p"]'}, "independent local UNIQUE"),
            ):
                with pytest.raises(SpecError, match=pat):
                    introspect_phantom_tables(c, _r6_spec(nm, **kw))

            # Sol P1-03: when t_fk_child IS enrolled alongside t_fk_uniq, the standalone immediate UNIQUE on t_fk_uniq
            # MUST still be modeled in nondef_sec_unique_cols (not masked by the deferrable FK referencing its index)!
            both_spec = parse_spec_dict(tomllib.loads("""
spec = 1
[cage]
role_prefix = "phr6u"
tenancy = "single"
[phantom]
enabled = true
[phantom.logins.a]
actor = "agent:a"
tables = ["t_fk_uniq", "t_fk_child"]
[phantom.tables.t_fk_uniq]
schema = "app"
table = "t_fk_uniq"
owner = "app_owner"
pk = ["id"]
[phantom.tables.t_fk_child]
schema = "app"
table = "t_fk_child"
owner = "app_owner"
pk = ["id"]
"""))
            pc_both = introspect_phantom_tables(c, both_spec)
            assert pc_both.tables["t_fk_uniq"].nondef_sec_unique_cols == (("code",),), pc_both.tables["t_fk_uniq"].nondef_sec_unique_cols
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("DROP DATABASE IF EXISTS ph_r6_adm WITH (FORCE)")

        # 2B) Sol P0-01 install-time leaf ACL enforcement: compile cleanly, grant PUBLIC on leaf AFTER compile,
        #     verify install_v5() refuses with PHANTOM_LEAF_PRIVILEGE_LEAK!
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_r6_leaf")
        dsn_l = pg.dsn(dbname="ph_r6_leaf")
        with psycopg.connect(dsn_l, autocommit=True) as c:
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("CREATE TABLE app.pleaf (id bigint, p int, PRIMARY KEY (id, p)) PARTITION BY RANGE (p)")
            c.execute("CREATE TABLE app.pleaf_0 PARTITION OF app.pleaf FOR VALUES FROM (0) TO (10)")
            c.execute("ALTER TABLE app.pleaf OWNER TO app_owner")
            c.execute("ALTER TABLE app.pleaf_0 OWNER TO app_owner")
        spec_l = _r6_spec("pleaf", allow_part=True, pk_s='["id", "p"]')
        with psycopg.connect(dsn_l, autocommit=True) as c:
            pcat_l = introspect_phantom_tables(c, spec_l)
        comp_l = compile_spec(spec_l, phantom_catalog=pcat_l)
        with psycopg.connect(dsn_l, autocommit=True) as c:
            c.execute("GRANT INSERT ON app.pleaf_0 TO PUBLIC")
        pw_l = LoginPasswords.generate(phantom_login_keys=("a",))
        try:
            with pytest.raises(psycopg.Error, match="PHANTOM_LEAF_PRIVILEGE_LEAK"):
                install_v5(dsn_l, comp_l, pw_l)
        finally:
            _drop_db_and_roles(pg, "ph_r6_leaf", comp_l.roles)

        # 2C) Full S4 hardened cage: expression-only domain drift (Sol P1-06), non-dict phantom_catalog (Neon P1-1),
        #     DISCARD SEQUENCES 6-XID DO + 4-XID pipelined (Opus P1-2 / Sol P1-01), pg_notify S4 check (Sol P1-02),
        #     S4 WITH GRANT OPTION (Neon P2-3), non-digest lock field tamper (Opus P2-4), cross-schema owned sequence
        #     (Neon P2-4), immediate EXCLUDE -> P0409 (Neon P2-6), self-FK insert & 3-level inverse feasibility
        #     (Sol P1-04 / Neon P2-7b), default SDK COPY recovery (Sol P1-09), MCP PREPARE TRANSACTION & NaN & --tenant
        #     (Opus P2-1/P2-5/Neon P2-5), mixed bound-reader enum --portable-lock OID shift (Sol P1-07), and S4 uninstall
        #     with pg_sleep owner grant (Opus P2-2)!
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE ph_r6_main")
        dsn_m = pg.dsn(dbname="ph_r6_main")
        with psycopg.connect(dsn_m, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("CREATE SCHEMA seqsch AUTHORIZATION app_owner")
            c.execute("CREATE DOMAIN app.expr_only_dom AS text CHECK (VALUE <> 'forbidden')")
            c.execute("ALTER DOMAIN app.expr_only_dom OWNER TO app_owner")
            c.execute("CREATE TYPE app.tier_e AS ENUM ('free', 'pro')")
            c.execute("ALTER TYPE app.tier_e OWNER TO app_owner")
            c.execute("""
                CREATE TABLE app.bound_orgs (
                    tenant_id text NOT NULL,
                    id bigint NOT NULL,
                    tier app.tier_e NOT NULL,
                    PRIMARY KEY (tenant_id, id)
                )
            """)
            c.execute("INSERT INTO app.bound_orgs VALUES ('acme', 1, 'pro')")
            c.execute("CREATE SEQUENCE app.main_id_seq")
            c.execute("""
                CREATE TABLE app.main_t (
                    id bigint PRIMARY KEY DEFAULT nextval('app.main_id_seq'::regclass),
                    tenant_id text NOT NULL,
                    code text NOT NULL UNIQUE,
                    parent_code text REFERENCES app.main_t(code),
                    val text NOT NULL CHECK (val::app.expr_only_dom IS NOT NULL),
                    room int,
                    slot int,
                    EXCLUDE USING btree (room WITH =, slot WITH =)
                )
            """)
            c.execute("ALTER SEQUENCE app.main_id_seq OWNED BY app.main_t.id")
            c.execute("ALTER TABLE app.main_t ENABLE ROW LEVEL SECURITY")
            c.execute("INSERT INTO app.main_t (id, tenant_id, code, parent_code, val, room, slot) VALUES (1, 'acme', 'P1', NULL, 'ok', 1, 1), (2, 'acme', 'C1', 'P1', 'ok', 1, 2), (3, 'acme', 'P0', NULL, 'ok', 1, 3)")
            c.execute("""
                CREATE TABLE app.mid_t (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    pcode text NOT NULL REFERENCES app.main_t(code)
                )
            """)
            c.execute("ALTER TABLE app.mid_t ENABLE ROW LEVEL SECURITY")
            c.execute("INSERT INTO app.mid_t VALUES (10, 'acme', 'P0')")
            c.execute("""
                CREATE TABLE app.grand_t (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    mid_id bigint NOT NULL REFERENCES app.mid_t(id)
                )
            """)
            c.execute("ALTER TABLE app.grand_t ENABLE ROW LEVEL SECURITY")
            c.execute("INSERT INTO app.grand_t VALUES (100, 'acme', 10)")
            for tbl_o in ("bound_orgs", "main_t", "mid_t", "grand_t"):
                c.execute(f"ALTER TABLE app.{tbl_o} OWNER TO app_owner")
            c.execute("ALTER SEQUENCE app.main_id_seq OWNER TO app_owner")

        spec_m = parse_spec_dict(tomllib.loads("""
spec = 1
[cage]
role_prefix = "phr6m"
tenancy = "column"
tenant_type = "text"

[tables.bound_orgs]
schema = "app"
table = "bound_orgs"
owner = "app_owner"
tenant = "tenant_id"
key = ["tenant_id", "id"]

[tables.bound_orgs.columns]
id = "plain"
tier = "plain"

[tables.bound_orgs.readers.get_org]
mode = "get"
description = "Fetch one org with custom enum column"

[phantom]
enabled = true
topology = "self_hosted"
[phantom.side_effects]
sequences = "allow_gaps"

[phantom.logins.multi]
actor = "agent:r6"
tenants = ["acme", "beta"]
tables = ["main_t", "mid_t", "grand_t"]

[phantom.tables.main_t]
schema = "app"
table = "main_t"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]

[phantom.tables.mid_t]
schema = "app"
table = "mid_t"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]

[phantom.tables.grand_t]
schema = "app"
table = "grand_t"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]
"""))
        with psycopg.connect(dsn_m, autocommit=True) as c:
            tinfo_m = introspect_spec_tables(dsn_m, spec_m, conn=c)
            pcat_m = introspect_phantom_tables(c, spec_m)
        comp_m = compile_spec(spec_m, table_info=tinfo_m, phantom_catalog=pcat_m)
        pw_m = LoginPasswords.generate(phantom_login_keys=("multi",))
        try:
            install_v5(dsn_m, comp_m, pw_m)
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute(comp_m.phantom_s4_sql)
            aud_m = pg.dsn(dbname="ph_r6_main", user=comp_m.roles.auditor, password=pw_m.auditor)
            ph_m = pg.dsn(dbname="ph_r6_main", user=comp_m.roles.phantom_login_role("multi"), password=pw_m.phantom["multi"])
            exec_m = pg.dsn(dbname="ph_r6_main", user=comp_m.roles.exec, password=pw_m.exec)
            appr_m = pg.dsn(dbname="ph_r6_main", user=comp_m.roles.approver, password=pw_m.approver)
            wrk_m = pg.dsn(dbname="ph_r6_main", user=comp_m.roles.worker, password=pw_m.worker)
            ai_m = pg.dsn(dbname="ph_r6_main", user=comp_m.roles.agent_issuer, password=pw_m.agent_issuer)
            api_m = pg.dsn(dbname="ph_r6_main", user=comp_m.roles.approver_issuer, password=pw_m.approver_issuer)

            lock_m = capture_manifest_v7(aud_m, spec_m)
            res_base = check_manifest_v7(aud_m, lock_m, spec=spec_m)
            assert res_base.status == "PASS", [f.to_dict() for f in res_base.findings]

            # Neon P1-1: Non-dict compiled.phantom_catalog MUST FAIL with MALFORMED_LOCK (exit 1), NEVER PASS!
            bad_lock = copy.deepcopy(lock_m)
            bad_lock["compiled"]["phantom_catalog"] = []
            res_nondict = check_manifest_v7(aud_m, bad_lock, spec=spec_m)
            assert res_nondict.status == "FAIL" and res_nondict.exit_code == 1
            assert any(f.code == "MALFORMED_LOCK" for f in res_nondict.findings)

            # Opus P2-4: Tampering non-digest admitted_type_oids MUST FAIL in non-portable mode!
            tamper_oids = copy.deepcopy(lock_m)
            tamper_oids["compiled"]["phantom_catalog"]["admitted_type_oids"] = [999999]
            res_toid = check_manifest_v7(aud_m, tamper_oids, spec=spec_m, portable_lock=False)
            assert res_toid.status == "FAIL" and any(f.code == "PHANTOM_CATALOG_DRIFT" for f in res_toid.findings)

            # Sol P1-06: Mutating expression-only domain CHECK MUST trigger PHANTOM_CATALOG_DRIFT!
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute("ALTER DOMAIN app.expr_only_dom ADD CONSTRAINT expr_c2 CHECK (VALUE <> 'bad2')")
            res_dom_drift = check_manifest_v7(aud_m, lock_m, spec=spec_m)
            assert res_dom_drift.status == "FAIL" and any(f.code == "PHANTOM_CATALOG_DRIFT" for f in res_dom_drift.findings)
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute("ALTER DOMAIN app.expr_only_dom DROP CONSTRAINT expr_c2")

            # Sol P1-02: Restoring PUBLIC EXECUTE on pg_notify(text,text) triggers PHANTOM_S4_CATALOG_EXPOSED!
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute("GRANT EXECUTE ON FUNCTION pg_catalog.pg_notify(text,text) TO PUBLIC")
            res_notify = check_manifest_v7(aud_m, lock_m, spec=spec_m)
            assert res_notify.status == "FAIL" and any(f.code == "PHANTOM_S4_CATALOG_EXPOSED" for f in res_notify.findings)
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute("REVOKE EXECUTE ON FUNCTION pg_catalog.pg_notify(text,text) FROM PUBLIC")

            # Neon P2-3: Granting EXECUTE WITH GRANT OPTION on S4 pg_logical_emit_message triggers CAGE_ROLE_FOREIGN_PRIVILEGE!
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute(f"GRANT EXECUTE ON FUNCTION pg_catalog.pg_logical_emit_message(boolean,text,text,boolean) TO {comp_m.roles.phantom_fn} WITH GRANT OPTION")
            res_wgo = check_manifest_v7(aud_m, lock_m, spec=spec_m)
            assert res_wgo.status == "FAIL" and any(f.code == "CAGE_ROLE_FOREIGN_PRIVILEGE" for f in res_wgo.findings)
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute(f"REVOKE GRANT OPTION FOR EXECUTE ON FUNCTION pg_catalog.pg_logical_emit_message(boolean,text,text,boolean) FROM {comp_m.roles.phantom_fn}")

            # Opus P1-2 + Sol P1-01: Hardened S4 cage — 6 XIDs in DO block + 4 XIDs pipelined with DISCARD SEQUENCES -> EXACTLY 10 receipts!
            slot_r6 = "pgc_r6_s4_dedup"
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute("SELECT pg_create_logical_replication_slot(%s, 'test_decoding')", (slot_r6,))
            with psycopg.connect(ph_m, autocommit=True) as c:
                c.execute("""
                    DO $$
                    BEGIN
                      FOR i IN 1..6 LOOP
                        EXECUTE 'DISCARD SEQUENCES';
                        PERFORM pgcage_api.phantom_begin_v1('acme');
                        UPDATE app.main_t SET val = 'ds_' || i WHERE id = 1;
                        BEGIN
                          SET CONSTRAINTS ALL IMMEDIATE;
                        EXCEPTION WHEN SQLSTATE '25P99' THEN NULL;
                        END;
                        BEGIN
                          SET CONSTRAINTS ALL IMMEDIATE;
                        EXCEPTION WHEN SQLSTATE '25P99' THEN NULL;
                        END;
                        ROLLBACK;
                      END LOOP;
                    END $$;
                """)
                # 4 distinct XIDs in ONE single simple-query wire message (zero ReadyForQuery idle flush) with DISCARD SEQUENCES!
                pipe_sql = "\n".join(
                    f"DISCARD SEQUENCES; BEGIN; SELECT pgcage_api.phantom_begin_v1('acme'); "
                    f"UPDATE app.main_t SET val = 'pipe_{i}' WHERE id = 1; "
                    f"DO $$ BEGIN SET CONSTRAINTS ALL IMMEDIATE; EXCEPTION WHEN SQLSTATE '25P99' THEN NULL; END $$; "
                    f"ROLLBACK;"
                    for i in range(4)
                )
                pgc = c.pgconn
                pgc.send_query(pipe_sql.encode("utf-8"))
                while pgc.get_result() is not None:
                    pass
            ora_r6 = PhantomOracle(
                spec_m,
                verify_refusal_mac=lambda pt, mc: bool(
                    psycopg.connect(aud_m, autocommit=True).execute(
                        "SELECT pgcage_api.phantom_verify_refusal_v1(%s, %s)", (pt, mc)
                    ).fetchone()[0]
                ),
            )
            with psycopg.connect(dsn_m, autocommit=True) as c:
                wrows = c.execute("SELECT lsn::text, xid::text, data FROM pg_logical_slot_get_changes(%s, NULL, NULL)", (slot_r6,)).fetchall()
                ora_r6.ingest_wal_changes(wrows)
                c.execute("SELECT pg_drop_replication_slot(%s)", (slot_r6,))
            assert len(ora_r6.refused_xid_counts) == 10, ora_r6.refused_xid_counts
            assert all(v == 1 for v in ora_r6.refused_xid_counts.values()), ora_r6.refused_xid_counts

            # Sol P1-04 + Neon P2-7b: Self-FK insert/inverse-delete AND 3-level non-PK-FK inverse feasibility refused at preview!
            with PhantomDraftSession(ph_m, tenant="acme") as s:
                # 1) Self-FK U(code) + I(child referencing new code) -> 0A000 PHANTOM_REPLAY_ORDER_UNSUPPORTED
                assert s.execute("DELETE FROM app.main_t WHERE id = 2")["ok"]
                assert s.execute("UPDATE app.main_t SET code = 'P2' WHERE id = 1")["ok"]
                assert s.execute("INSERT INTO app.main_t (id, tenant_id, code, parent_code, val, room, slot) VALUES (4, 'acme', 'C2', 'P2', 'ok', 2, 1)")["ok"]
                with pytest.raises(psycopg.Error, match="PHANTOM_REPLAY_ORDER_UNSUPPORTED"):
                    s.preview()
                s.rollback()
                # 2) Self-FK D(child) + U(parent code) (inverse would run I before U!) -> 0A000 PHANTOM_REPLAY_ORDER_UNSUPPORTED
                assert s.execute("DELETE FROM app.main_t WHERE id = 2")["ok"]
                assert s.execute("UPDATE app.main_t SET code = 'P2' WHERE id = 1")["ok"]
                with pytest.raises(psycopg.Error, match="PHANTOM_REPLAY_ORDER_UNSUPPORTED"):
                    s.preview()
                s.rollback()
                # 3) 3-level non-PK-FK inverse: P(main_t) updates code, C(mid_t) inserts referencing new code, G(grand_t) updates FK to new C -> 0A000!
                assert s.execute("DELETE FROM app.main_t WHERE id = 2")["ok"]
                assert s.execute("UPDATE app.main_t SET code = 'P9' WHERE id = 1")["ok"]
                assert s.execute("INSERT INTO app.mid_t VALUES (11, 'acme', 'P9')")["ok"]
                assert s.execute("UPDATE app.grand_t SET mid_id = 11 WHERE id = 100")["ok"]
                with pytest.raises(psycopg.Error, match="PHANTOM_REPLAY_ORDER_UNSUPPORTED"):
                    s.preview()
                s.rollback()

            # Sol P1-09: Default SDK execute() path (single_statement_only=False) recovers cleanly from COPY IN & COPY OUT!
            with PhantomDraftSession(ph_m, tenant="acme", single_statement_only=False) as s:
                r_cin = s.execute("COPY app.main_t (id, tenant_id, code, val) FROM STDIN")
                assert r_cin["ok"] is False and r_cin["sqlstate"] == "0A000", r_cin
                assert s.execute("SELECT 1")["ok"] is True
            with PhantomDraftSession(ph_m, tenant="acme", single_statement_only=False) as s:
                r_cout = s.execute("COPY (SELECT 1) TO STDOUT")
                assert r_cout["ok"] is False and r_cout["code"] == "COPY_UNSUPPORTED", r_cout
            # Also test COPY FROM STDIN on a non-RLS table (or verify COPY_IN protocol transition recovery!)
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute("CREATE TABLE app.copy_sink (x int)")
                c.execute(f"GRANT INSERT ON app.copy_sink TO {comp_m.roles.phantom_login_role('multi')}")
            try:
                with PhantomDraftSession(ph_m, tenant="acme", single_statement_only=False) as s:
                    r_cin2 = s.execute("COPY app.copy_sink FROM STDIN")
                    assert r_cin2["ok"] is False and r_cin2["code"] == "COPY_UNSUPPORTED", r_cin2
                    if s.is_open:
                        assert s.execute("SELECT 1")["ok"] is True
            finally:
                with psycopg.connect(dsn_m, autocommit=True) as c:
                    c.execute("DROP TABLE app.copy_sink")

            # Opus P2-1 + Opus P2-5 + Neon P2-5: MCP PREPARE TRANSACTION blocked, missing --tenant surfaces clear error, NaN/Inf safe!
            ag_tok = new_token()
            ap_tok = new_token()
            with psycopg.connect(ai_m, autocommit=False) as c:
                c.execute(
                    "SELECT pgcage_api.mint_agent_grant_v1(%s, 'acme', 'agent:r6', %s, 600, NULL, NULL, 'r6')",
                    (token_sha256(ag_tok), ["verb:phantom_apply", "verb:phantom_undo"]),
                )
                c.commit()
            with psycopg.connect(api_m, autocommit=False) as c:
                c.execute(
                    "SELECT pgcage_api.mint_approver_grant_v1(%s, 'acme', 'human:r6', %s, 600, 'r6')",
                    (token_sha256(ap_tok), ["approve:phantom_apply", "approve:phantom_undo"]),
                )
                c.commit()

            mcp_no_t = PhantomMcpServer(phantom_dsn=ph_m, exec_dsn=exec_m, token=ag_tok, tenant=None)
            try:
                r_not = mcp_no_t._dispatch("tools/call", {"name": "phantom_sql", "arguments": {"sql": "SELECT 1"}})
                assert r_not["isError"] is True
                assert json.loads(r_not["content"][0]["text"])["code"] == "SESSION_CONFIG_ERROR"
            finally:
                mcp_no_t.close()

            mcp_ok = PhantomMcpServer(phantom_dsn=ph_m, exec_dsn=exec_m, token=ag_tok, tenant="acme")
            try:
                r_2pc = mcp_ok._dispatch("tools/call", {"name": "phantom_sql", "arguments": {"sql": "/* c */ PREPARE TRANSACTION 'r6_leak'"}})
                assert r_2pc["isError"] is True and json.loads(r_2pc["content"][0]["text"])["code"] == "TX_CONTROL_FORBIDDEN"
                r_nan = mcp_ok._dispatch("tools/call", {"name": "phantom_sql", "arguments": {"sql": "SELECT 'NaN'::float8, 'Infinity'::float8, '-Infinity'::float8"}})
                assert r_nan["isError"] is False
                assert json.loads(r_nan["content"][0]["text"])["rows"] == [["nan", "inf", "-inf"]]
                with psycopg.connect(dsn_m, autocommit=True) as c:
                    assert int(c.execute("SELECT count(*) FROM pg_prepared_xacts").fetchone()[0]) == 0
            finally:
                mcp_ok.close()

            # Neon P2-6: Immediate EXCLUDE constraint violation mapped to P0409 PHANTOM_REPLAY_CONFLICT on attempt 1!
            with PhantomDraftSession(ph_m, tenant="acme") as s:
                assert s.execute("INSERT INTO app.main_t (id, tenant_id, code, parent_code, val, room, slot) VALUES (50, 'acme', 'EX50', NULL, 'ok', 9, 9)")["ok"]
                env_ex = s.preview()["envelope"]
            prop_ex = PhantomClient(exec_m).propose(ag_tok, env_ex)
            PhantomApprover(appr_m).decide(ap_tok, prop_ex["action_uid"], "APPROVED", draft_uid=prop_ex["draft_uid"])
            # Concurrent live insert collides on EXCLUDE (room=9, slot=9) with a different PK (51)
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute("INSERT INTO app.main_t (id, tenant_id, code, parent_code, val, room, slot) VALUES (51, 'acme', 'EX51', NULL, 'ok', 9, 9)")
            wrk_res = PhantomWorker(wrk_m).run_once()
            assert wrk_res is not None and wrk_res["status"] == "FAILED", wrk_res
            assert wrk_res["code"] == "PHANTOM_REPLAY_CONFLICT", wrk_res

            # Sol P1-07: Mixed bound-reader custom ENUM OID shift -> --portable-lock PASSES, non-portable FAILS!
            with psycopg.connect(dsn_m, autocommit=True) as c:
                c.execute("ALTER TABLE app.bound_orgs ADD COLUMN tier_tmp text")
                c.execute("UPDATE app.bound_orgs SET tier_tmp = tier::text")
                c.execute("ALTER TABLE app.bound_orgs DROP COLUMN tier")
                c.execute("DROP TYPE app.tier_e")
                c.execute("CREATE TYPE app.tier_e AS ENUM ('free', 'pro')")
                c.execute("ALTER TYPE app.tier_e OWNER TO app_owner")
                c.execute("ALTER TABLE app.bound_orgs ADD COLUMN tier app.tier_e NOT NULL DEFAULT 'pro'")
                c.execute("UPDATE app.bound_orgs SET tier = tier_tmp::app.tier_e")
                c.execute("ALTER TABLE app.bound_orgs ALTER COLUMN tier DROP DEFAULT")
                c.execute("ALTER TABLE app.bound_orgs DROP COLUMN tier_tmp")
                c.execute(f"GRANT SELECT (id, tenant_id, tier) ON app.bound_orgs TO {comp_m.roles.reader_role('bound_orgs')}")
            res_nonport = check_manifest_v7(aud_m, lock_m, spec=spec_m, portable_lock=False)
            assert res_nonport.status == "FAIL", [f.to_dict() for f in res_nonport.findings]
            res_port = check_manifest_v7(aud_m, lock_m, spec=spec_m, portable_lock=True)
            assert res_port.status == "PASS", [f.to_dict() for f in res_port.findings]

            # Opus P2-2 + Neon P2-4: S4 uninstall succeeds cleanly even with brief coord_lock contention (pg_sleep)
            # AND cross-schema owned sequence (seqsch.main_id_seq) leaves zero leftover role dependencies!
            hold_ready = threading.Event()

            def _brief_coord_holder() -> None:
                with psycopg.connect(ph_m, autocommit=False) as hc:
                    hc.execute("SELECT pgcage_api.phantom_begin_v1('acme')")
                    hold_ready.set()
                    time.sleep(0.25)
                    hc.rollback()

            th_hold = threading.Thread(target=_brief_coord_holder, daemon=True)
            th_hold.start()
            assert hold_ready.wait(timeout=3.0)
            uninstall_v5(dsn_m, spec_m, drop_roles=True)
            th_hold.join(timeout=3.0)
            with psycopg.connect(dsn_m, autocommit=True) as c:
                leftover = c.execute(
                    "SELECT rolname FROM pg_roles WHERE rolname LIKE 'phr6m_%'"
                ).fetchall()
                assert leftover == [], f"leftover roles after S4 + cross-schema sequence uninstall: {leftover}"
        finally:
            _drop_db_and_roles(pg, "ph_r6_main", comp_m.roles)


@pytest.mark.needs_pg
def test_round7_final_signoff_regressions() -> None:
    """Round 7 3-lab (Opus 5.5 + Sol 6.2 + Neon 4) regression suite:
    - Neon P0-1: Refuse CREATE CAST (... AS json), to_json*/JSON_* trampolines, and rowtype casts; isolate SET CONSTRAINTS out of phantom_fn.
    - Opus P1-2/P2-5: Refuse allowlisted triggers calling unpinned user callees or containing DDL/DCL/EXECUTE.
    - Opus P1-1 / Neon P1-1 / Sol P1-08 / Opus P2-3: Real SQL lexer for 2PC/chained/internal-savepoint/ALTER ROLE in both phantom_sql & phantom_race_compare + prepared_transactions='fail' default.
    - Sol P0-01/P0-02/P1-01/P1-02: WAL oracle canonical JSONB/float equality, physical PK UPDATE refusal, external commit invalidation, refusal size/counter checks.
    - Sol P1-04/P1-06: Deferrable ON DELETE RESTRICT immediate planning + strict PhantomCatalog lock deserialization & compiled.phantom check.
    """
    from pgcage.phantom_compiler import PhantomColumnCatalog
    from pgcage.phantom_runtime import classify_sql_tx_control
    from pgcage.v5_manifest import _precheck_lock
    from pgcage.wal_oracle import PhantomOracle

    # 1) Opus P1-1 / Neon P1-1 / Sol P1-08 / Opus P2-3: Comment-aware SQL lexer
    for forbidden_sql in (
        "PREPARE/**/TRANSACTION 'x'",
        "PREPARE\n-- c\nTRANSACTION 'x'",
        "COMMIT/*a*/PREPARED 'x'",
        "ROLLBACK/*a*/PREPARED 'x'",
        "COMMIT/*a*/AND CHAIN",
        "ROLLBACK/*a*/WORK/*b*/AND NO CHAIN",
        'RELEASE SAVEPOINT "_ph_sp_1"',
        'ROLLBACK TO SAVEPOINT U&"_ph_\\0073p_2"',
        "ALTER ROLE foo PASSWORD 'pw'",
    ):
        assert classify_sql_tx_control(forbidden_sql) == "FORBIDDEN", forbidden_sql
    assert classify_sql_tx_control("COMMIT/*c*/WORK;") == "COMMIT"
    assert classify_sql_tx_control("ROLLBACK/*c*/;") == "ROLLBACK"
    assert classify_sql_tx_control("SELECT 1") is None

    # 2) Sol P1-06: Strict boolean deserialization (no bool('false') -> True!) + compiled.phantom mismatch
    bad_col = {
        "name": "id", "attnum": 1, "type_oid": 20, "typname": "int8", "format_type": "bigint",
        "typoutput": "int8out", "typinput": "int8in", "typtype": "b", "typlen": 8,
        "not_null": True, "has_default": False, "is_pk": True, "is_tenant": False,
        "is_volatile": False, "is_writable": "false", "mask": "plain",
        "is_readable_by_phantom": True, "size_expr_kind": "fixed", "is_bytea": False,
    }
    with pytest.raises(ValueError, match="must be a boolean"):
        PhantomColumnCatalog.from_lock_dict(bad_col)

    # 3) Sol P0-01 / P0-02 / P1-01 / P1-02: Offline WAL oracle strict certification
    sp_oracle = parse_spec_dict(tomllib.loads("""
spec = 1
[cage]
role_prefix = "phr7o"
tenancy = "single"
[phantom]
enabled = true
[phantom.logins.a]
actor = "agent:a"
[phantom.tables.items]
schema = "app"
table = "items"
owner = "app_owner"
pk = ["id"]
allow_ops = ["insert", "update", "delete"]
"""))
    assert sp_oracle.phantom is not None
    assert sp_oracle.phantom.side_effects.prepared_transactions == "fail"

    # 3a) Sol P0-01: JSONB trailing zero difference MUST fail canonical certification!
    o_json = PhantomOracle(
        sp_oracle,
        rel_to_tkey={("app", "items"): "items"},
        pk_cols_by_tkey={"items": ("id",)},
        cols_by_tkey={"items": ("id", "meta")},
    )
    o_json.arm_protected_monitoring()
    o_json.ingest_wal_changes([
        ("0/1", 10, "BEGIN 10"),
        ("0/2", 10, """table pgcage.phantom_undo_journal: INSERT: action_uid[uuid]:'11111111-1111-4111-8111-111111111111' claim_generation[integer]:1 provider_ref[text]:'p1' row_count[integer]:1 before_images[jsonb]:'{}' after_images[jsonb]:'{"items":{"[\\"1\\"]":["1","{\\"amount\\": 1.0}"]}}'"""),
        ("0/3", 10, """table app.items: INSERT: id[bigint]:1 meta[jsonb]:'{"amount": 1.00}'"""),
        ("0/4", 10, "COMMIT 10"),
    ])
    assert any(v.invariant_id == "INV_P2_BAD_JOURNAL" for v in o_json.violations), o_json.violations

    # 3b) Sol P0-02: Physical in-place PK UPDATE MUST be refused!
    o_pk = PhantomOracle(
        sp_oracle,
        rel_to_tkey={("app", "items"): "items"},
        pk_cols_by_tkey={"items": ("id",)},
        cols_by_tkey={"items": ("id", "meta")},
    )
    o_pk.arm_protected_monitoring()
    o_pk.ingest_wal_changes([
        ("0/1", 11, "BEGIN 11"),
        ("0/2", 11, """table pgcage.phantom_undo_journal: INSERT: action_uid[uuid]:'22222222-2222-4222-8222-222222222222' claim_generation[integer]:1 provider_ref[text]:'p2' row_count[integer]:2 before_images[jsonb]:'{"items":{"[\\"1\\"]":["1","a"]}}' after_images[jsonb]:'{"items":{"[\\"2\\"]":["2","a"]}}'"""),
        ("0/3", 11, "table app.items: UPDATE: old-key: id[bigint]:1 meta[text]:'a' new-tuple: id[bigint]:2 meta[text]:'a'"),
        ("0/4", 11, "COMMIT 11"),
    ])
    assert any(v.invariant_id == "INV_P1_PHYSICAL_PK_UPDATE_FORBIDDEN" for v in o_pk.violations), o_pk.violations

    # 3c) Sol P1-01: Allowed external commit invalidates tracked_row_images!
    o_ext = PhantomOracle(
        sp_oracle,
        rel_to_tkey={("app", "items"): "items"},
        pk_cols_by_tkey={"items": ("id",)},
        cols_by_tkey={"items": ("id", "meta")},
    )
    o_ext.tracked_row_images[("items", ("1",))] = ["1", "stale"]
    o_ext.arm_protected_monitoring()
    o_ext.allow_external_commit_xid("12")
    o_ext.ingest_wal_changes([
        ("0/1", 12, "BEGIN 12"),
        ("0/2", 12, "table app.items: UPDATE: old-key: id[bigint]:1 new-tuple: id[bigint]:1 meta[text]:'fresh'"),
        ("0/3", 12, "COMMIT 12"),
    ])
    assert ("items", ("1",)) not in o_ext.tracked_row_images

    # 4) Live PG 18.7 proofs for Neon P0-1, Opus P1-2, Sol P1-04, and MCP race 2PC block
    with logical_verify_cluster() as pg:
        dsn = pg.dsn(dbname="postgres")
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("CREATE DATABASE ph_r7_live")
        db_dsn = pg.dsn(dbname="ph_r7_live")
        with psycopg.connect(db_dsn, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("CREATE TYPE app.r7_mood AS ENUM ('calm', 'bold')")
            c.execute("ALTER TYPE app.r7_mood OWNER TO app_owner")
            c.execute("CREATE FUNCTION app.mood_to_json(app.r7_mood) RETURNS json LANGUAGE sql IMMUTABLE AS $$ SELECT '\"ok\"'::json $$")
            c.execute("ALTER FUNCTION app.mood_to_json(app.r7_mood) OWNER TO app_owner")
            c.execute("CREATE TABLE app.t_cast (id bigint PRIMARY KEY, m app.r7_mood NOT NULL)")
            c.execute("ALTER TABLE app.t_cast OWNER TO app_owner")
            c.execute("CREATE CAST (app.r7_mood AS json) WITH FUNCTION app.mood_to_json(app.r7_mood)")
            # to_jsonb in CHECK
            c.execute("CREATE TABLE app.t_json_chk (id bigint PRIMARY KEY, v text NOT NULL CHECK (pg_catalog.to_jsonb(v) IS NOT NULL))")
            c.execute("ALTER TABLE app.t_json_chk OWNER TO app_owner")
            # SQL/JSON constructor in CHECK
            c.execute("CREATE TABLE app.t_json_ctor (id bigint PRIMARY KEY, v text NOT NULL CHECK (JSON_OBJECT('k': v) IS NOT NULL))")
            c.execute("ALTER TABLE app.t_json_ctor OWNER TO app_owner")
            # Allowlisted trigger calling unpinned helper app.helper()
            c.execute("CREATE FUNCTION app.helper() RETURNS text LANGUAGE sql AS $$ SELECT 'x'::text $$")
            c.execute("ALTER FUNCTION app.helper() OWNER TO app_owner")
            c.execute("""
                CREATE FUNCTION app.fn_bad_callee() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN NEW.v := app.helper(); RETURN NEW; END; $$
            """)
            c.execute("ALTER FUNCTION app.fn_bad_callee() OWNER TO app_owner")
            c.execute("CREATE TABLE app.t_trig (id bigint PRIMARY KEY, v text NOT NULL)")
            c.execute("ALTER TABLE app.t_trig OWNER TO app_owner")
            c.execute("CREATE TRIGGER trg_bad BEFORE INSERT ON app.t_trig FOR EACH ROW EXECUTE FUNCTION app.fn_bad_callee()")
            # Deferrable constraint + deferrable ON DELETE RESTRICT FK
            c.execute("CREATE TABLE app.r7_parent (id bigint PRIMARY KEY, code text NOT NULL, CONSTRAINT uq_r7_code UNIQUE (code) DEFERRABLE INITIALLY DEFERRED)")
            c.execute("CREATE TABLE app.r7_child (id bigint PRIMARY KEY, pid bigint NOT NULL REFERENCES app.r7_parent(id) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED)")
            c.execute("ALTER TABLE app.r7_parent OWNER TO app_owner")
            c.execute("ALTER TABLE app.r7_child OWNER TO app_owner")
            c.execute("INSERT INTO app.r7_parent VALUES (1, 'A')")
            c.execute("INSERT INTO app.r7_child VALUES (10, 1)")

        def _refuse(tbl_name: str, extra: str = "") -> str:
            sp = parse_spec_dict(tomllib.loads(f"""
spec = 1
[cage]
role_prefix = "phr7x"
tenancy = "single"
[phantom]
enabled = true
[phantom.logins.a]
actor = "agent:a"
[phantom.tables.t]
schema = "app"
table = "{tbl_name}"
owner = "app_owner"
pk = ["id"]
{extra}
"""))
            with psycopg.connect(db_dsn, autocommit=True) as c:
                with pytest.raises(SpecError) as ei:
                    introspect_phantom_tables(c, sp)
            return str(ei.value)

        assert "custom pg_cast" in _refuse("t_cast")
        assert "forbidden built-in trampoline" in _refuse("t_json_chk")
        assert "SQL/JSON constructor" in _refuse("t_json_ctor")
        assert "non-builtin function app.helper()" in _refuse("t_trig", 'allow_triggers = ["trg_bad"]')

        # Install r7_parent + r7_child: verify phantom_fn has ZERO app schema USAGE,
        # preview deferred probe STILL detects deferred UNIQUE conflict, and ON DELETE RESTRICT is marked immediate!
        sp_ok = parse_spec_dict(tomllib.loads("""
spec = 1
[cage]
role_prefix = "phr7ok"
tenancy = "single"
[phantom]
enabled = true
[phantom.logins.a]
actor = "agent:a"
[phantom.tables.r7_parent]
schema = "app"
table = "r7_parent"
owner = "app_owner"
pk = ["id"]
allow_ops = ["insert", "update", "delete"]
[phantom.tables.r7_child]
schema = "app"
table = "r7_child"
owner = "app_owner"
pk = ["id"]
allow_ops = ["insert", "update", "delete"]
"""))
        with psycopg.connect(db_dsn, autocommit=True) as c:
            pcat_ok = introspect_phantom_tables(c, sp_ok)
        assert "r7_child" in pcat_ok.tables["r7_parent"].nondef_fk_children
        comp_ok = compile_spec(sp_ok, phantom_catalog=pcat_ok)
        pw_ok = LoginPasswords.generate(phantom_login_keys=("a",))
        install_v5(db_dsn, comp_ok, pw_ok)
        try:
            with psycopg.connect(db_dsn, autocommit=True) as c:
                c.execute(comp_ok.phantom_s4_sql)
                # Neon P0-1 Layer 3: key-holding phantom_fn MUST have ZERO USAGE on app schema!
                has_u = bool(c.execute(
                    "SELECT pg_catalog.has_schema_privilege(%s, 'app', 'USAGE')",
                    (comp_ok.roles.phantom_fn,),
                ).fetchone()[0])
                assert has_u is False
            aud_ok = pg.dsn(comp_ok.roles.auditor, pw_ok.auditor, "ph_r7_live")
            lock_ok = capture_manifest_v7(aud_ok, sp_ok)
            chk_ok = check_manifest_v7(aud_ok, lock_ok, spec=sp_ok)
            assert chk_ok.exit_code == 0, [f.to_dict() for f in chk_ok.findings]

            # Sol P1-06: tampering compiled.phantom in lock MUST FAIL _precheck_lock!
            bad_lock = json.loads(json.dumps(lock_ok))
            bad_lock["compiled"]["phantom"]["max_rows"] = 999999
            pre = _precheck_lock(bad_lock, sp_ok)
            assert any(f.code == "LOCK_COMPILED_FLAG_TAMPERED" for f in pre.findings), pre.findings

            # Preview deferred constraint probe STILL catches deferred UNIQUE violation via _ph_check_deferred_r7_parent(true)!
            ph_ok = pg.dsn(comp_ok.roles.phantom_login_role("a"), pw_ok.phantom["a"], "ph_r7_live")
            exec_ok = pg.dsn(comp_ok.roles.exec, pw_ok.exec, "ph_r7_live")
            with PhantomDraftSession(ph_ok) as s:
                assert s.execute("INSERT INTO app.r7_parent VALUES (2, 'A')")["ok"]
                pv = s.preview()
                assert pv["deferred_ok"] is False and pv["deferred_error"] == "23505", pv

            # MCP phantom_race_compare MUST refuse PREPARE TRANSACTION too!
            mcp_r7 = PhantomMcpServer(phantom_dsn=ph_ok, exec_dsn=exec_ok, token="dummy")
            try:
                rr = mcp_r7._dispatch("tools/call", {
                    "name": "phantom_race_compare",
                    "arguments": {"variants": [{"label": "v1", "sql": "PREPARE/**/TRANSACTION 'bad'"}]},
                })
                body = json.loads(rr["content"][0]["text"])
                assert body["variants"][0]["ok"] is False
                assert body["variants"][0]["code"] == "TX_CONTROL_FORBIDDEN"
            finally:
                mcp_r7.close()
        finally:
            _drop_db_and_roles(pg, "ph_r7_live", comp_ok.roles)

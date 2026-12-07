"""Tests for Review UI completeness: View SQL (untrusted) provenance + lazy-loaded History row diffs."""
from __future__ import annotations

import http.client
import json
import os
import re
import stat
import threading
import tomllib
import uuid
from pathlib import Path
from typing import Any

import psycopg
import pytest

from pgcage.compiler import compile_spec
from pgcage.installer import LoginPasswords, install_v5
from pgcage.phantom_compiler import introspect_phantom_tables
from pgcage.phantom_mcp import PhantomMcpServer
from pgcage.phantom_runtime import (
    PhantomClient,
    PhantomDraftSession,
    PhantomSqlProvenanceStore,
    format_sql_preview,
)
from pgcage.phantom_ui import UI_HTML_PATH, PhantomUiService, create_phantom_ui_server
from pgcage.spec import parse_spec_dict
from pgcage.tokens import new_token, token_sha256
from pgcage.verifier import logical_verify_cluster

UI_EXTRAS_SPEC_TOML = """
spec = 1

[cage]
role_prefix = "phuix"
tenancy = "column"
tenant_type = "text"

[phantom]
enabled = true
topology = "self_hosted"
max_rows = 200
max_capture_rows = 1000
max_diff_bytes = 524288
max_row_bytes = 32768

[phantom.logins.agent_a]
actor = "agent:ui-extras"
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


def _setup_db(pg: Any, dbname: str, *, num_rows: int = 4) -> dict[str, Any]:
    with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{dbname}"')
    dsn = pg.dsn(dbname=dbname)
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("CREATE ROLE app_owner NOLOGIN")
        conn.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
        conn.execute(
            """
            CREATE TABLE app.customers (
                id bigint PRIMARY KEY,
                tenant_id text NOT NULL,
                name text NOT NULL,
                email text NOT NULL,
                credit_cents bigint NOT NULL
            )
            """
        )
        conn.execute("ALTER TABLE app.customers OWNER TO app_owner")
        conn.execute("ALTER TABLE app.customers ENABLE ROW LEVEL SECURITY")
        rows = [(i, "acme", f"User {i}", f"user{i}@acme.io", 1000) for i in range(1, num_rows + 1)]
        rows.append((9999, "other", "Eve Other", "eve@other.io", 50_000))
        with conn.cursor() as cur:
            cur.executemany("INSERT INTO app.customers VALUES (%s, %s, %s, %s, %s)", rows)

    spec = parse_spec_dict(tomllib.loads(UI_EXTRAS_SPEC_TOML))
    with psycopg.connect(dsn) as conn:
        pcat = introspect_phantom_tables(conn, spec)
    comp = compile_spec(spec, phantom_catalog=pcat)
    pw = LoginPasswords.generate(phantom_login_keys=("agent_a",))
    install_v5(dsn, comp, pw)
    if comp.phantom_s4_sql:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(comp.phantom_s4_sql)

    roles = comp.roles
    agent_tok = new_token()
    appr_tok = new_token()
    with psycopg.connect(pg.dsn(roles.agent_issuer, pw.agent_issuer, dbname), autocommit=False) as c:
        c.execute(
            "SELECT pgcage_api.mint_agent_grant_v1(%s, 'acme', 'agent:ui-extras', %s, 600, NULL, NULL, 'test')",
            (token_sha256(agent_tok), ["verb:phantom_apply", "verb:phantom_undo"]),
        )
        c.commit()
    with psycopg.connect(pg.dsn(roles.approver_issuer, pw.approver_issuer, dbname), autocommit=False) as c:
        c.execute(
            "SELECT pgcage_api.mint_approver_grant_v1(%s, 'acme', 'human:reviewer', %s, 600, 'test')",
            (token_sha256(appr_tok), ["approve:phantom_apply", "approve:phantom_undo"]),
        )
        c.commit()

    return {
        "dsn": dsn,
        "roles": roles,
        "agent_tok": agent_tok,
        "appr_tok": appr_tok,
        "ph_dsn": pg.dsn(roles.phantom_login_role("agent_a"), pw.phantom["agent_a"], dbname),
        "exec_dsn": pg.dsn(roles.exec, pw.exec, dbname),
        "appr_dsn": pg.dsn(roles.approver, pw.approver, dbname),
        "wrk_dsn": pg.dsn(roles.worker, pw.worker, dbname),
    }


def _drop_db_and_roles(pg: Any, dbname: str, roles: Any) -> None:
    with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')
        for r in (*roles.all, "app_owner"):
            conn.execute(f'DROP ROLE IF EXISTS "{r}"')


def _http_req(
    port: int,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


def _pair_ui(port: int, pair_secret: str) -> tuple[str, str]:
    st, hdrs, _ = _http_req(port, "GET", f"/?pair={pair_secret}")
    assert st == 303 and hdrs["location"] == "/"
    sid_cookie = hdrs["set-cookie"].split(";", 1)[0]
    st_html, hdrs_html, raw_html = _http_req(port, "GET", "/", headers={"Cookie": sid_cookie})
    assert st_html == 200
    assert "nonce-" in hdrs_html["content-security-policy"]
    m_csrf = re.search(rb'const CSRF = "([^"]+)";', raw_html)
    assert m_csrf is not None
    return sid_cookie, m_csrf.group(1).decode("ascii")


# ---------------------------------------------------------------------------
# Offline tests: provenance store bounds, symlink safety, & CSP DOM hygiene
# ---------------------------------------------------------------------------


def test_provenance_store_bounds_truncation_disk_and_symlink_safety(tmp_path: Path) -> None:
    # 1. Truncation & NUL stripping
    long_sql = "UPDATE app.customers SET credit_cents = 1 -- \x00" + ("x" * 300)
    formatted = format_sql_preview(long_sql, max_chars=80)
    assert "\x00" not in formatted
    assert len(formatted) <= 80
    assert formatted.endswith("-- [truncated]")

    # 2. In-memory LRU eviction & UUID key validation
    prov_dir = tmp_path / "sql_provenance"
    store = PhantomSqlProvenanceStore(storage_dir=prov_dir, max_entries=3, max_chars=256)
    # Path traversal / non-UUID keys MUST be rejected
    assert store.record("SELECT 1", action_uid="../../etc/passwd", draft_uid="not-a-uuid") is None
    assert store.lookup(action_uid="../../etc/passwd") is None

    uids = [str(uuid.uuid4()) for _ in range(4)]
    for i, u in enumerate(uids):
        res = store.record(f"UPDATE app.customers SET credit_cents = {i} WHERE id = {i + 1}", draft_uid=u)
        assert res is not None
    # Oldest entry evicted from both memory and disk
    assert store.lookup(draft_uid=uids[0]) is None
    assert store.lookup(draft_uid=uids[-1]) == "UPDATE app.customers SET credit_cents = 3 WHERE id = 4"
    assert stat.S_IMODE(os.lstat(prov_dir).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(prov_dir / f"{uids[-1]}.sql").st_mode) == 0o600

    # 3. Cross-instance lookup reads from disk sidecar cleanly
    reader = PhantomSqlProvenanceStore(storage_dir=prov_dir, max_entries=16, max_chars=256)
    assert reader.lookup(draft_uid=uids[-1]) == "UPDATE app.customers SET credit_cents = 3 WHERE id = 4"

    # 4. Symlink refusal: neither symlinked file nor symlinked dir is ever followed!
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("TOP_SECRET_DATA", encoding="utf-8")
    sym_uid = str(uuid.uuid4())
    (prov_dir / f"{sym_uid}.sql").symlink_to(secret_file)
    assert reader.lookup(draft_uid=sym_uid) is None
    # Writing to a symlinked target MUST NOT overwrite the target file
    store.record("UPDATE t SET a = 1", draft_uid=sym_uid)
    assert secret_file.read_text(encoding="utf-8") == "TOP_SECRET_DATA"

    sym_dir = tmp_path / "sym_prov"
    sym_dir.symlink_to(prov_dir)
    sym_reader = PhantomSqlProvenanceStore(storage_dir=sym_dir)
    assert sym_reader.lookup(draft_uid=uids[-1]) is None


def test_phantom_ui_html_csp_hygiene_and_review_controls() -> None:
    html = UI_HTML_PATH.read_text(encoding="utf-8")
    # Strict zero-XSS / zero-innerHTML / strict CSP nonce guarantees
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert forbidden not in html, f"forbidden DOM sink {forbidden!r} found in phantom_ui.html"
    markup_only = re.sub(r"<script\b[^>]*>[\s\S]*?</script>", "", html, flags=re.IGNORECASE)
    assert not re.search(r"\son[a-z]+\s*=", markup_only, flags=re.IGNORECASE), "inline JS event handler found"
    for m in re.finditer(r"<(script|style)\b([^>]*)>", html, flags=re.IGNORECASE):
        assert 'nonce="__CSP_NONCE__"' in m.group(2), f"missing CSP nonce on {m.group(0)}"
    # Feature controls present
    assert "View SQL (untrusted)" in html
    assert "View Diff" in html
    assert "Hide Diff" in html
    assert "/api/draft?draft_uid=" in html
    assert "display_digest" in html


# ---------------------------------------------------------------------------
# Live PostgreSQL 18.7 integration tests: View SQL provenance + History diffs
# ---------------------------------------------------------------------------


@pytest.mark.needs_pg
def test_view_sql_provenance_and_history_row_diffs_live_pg(tmp_path: Path) -> None:
    """Verify View SQL provenance (SDK + MCP cross-process sidecar) and lazy-loaded masked History diffs on PG 18.7."""
    with logical_verify_cluster() as pg:
        env = _setup_db(pg, "ph_ui_extras", num_rows=4)
        prov_dir = tmp_path / "sql_provenance"
        try:
            # 1. SDK draft with multi-statement SQL + untrusted XSS payload in SQL comment -> propose with sidecar
            hostile_sql_1 = (
                "-- <script>alert('xss')</script><img src=x onerror=alert(2)>\n"
                "UPDATE app.customers SET credit_cents = credit_cents + 500 WHERE id <= 2"
            )
            sql_2 = "UPDATE app.customers SET credit_cents = credit_cents + 500 WHERE id > 2"
            with PhantomDraftSession(env["ph_dsn"], tenant="acme") as sess:
                assert sess.execute(hostile_sql_1)["ok"]
                assert sess.execute(sql_2)["ok"]
                captured_sql = sess.sql_preview()
                assert "<script>alert('xss')</script>" in captured_sql
                assert "WHERE id <= 2;" in captured_sql
                assert "WHERE id > 2;" in captured_sql
                prev = sess.preview(limit=10, offset=0)
                envelope = prev["envelope"]

            client = PhantomClient(env["exec_dsn"], provenance_dir=prov_dir)
            prop = client.propose(
                env["agent_tok"],
                envelope,
                summary="Outage credit $5 for 4 customers",
                sql_text=captured_sql,
            )
            assert prop["status"] == "AWAITING_APPROVAL" and prop["row_count"] == 4

            # 2. MCP server (`phantom_draft` -> `phantom_propose`) recording to the SAME provenance_dir
            mcp = PhantomMcpServer(
                phantom_dsn=env["ph_dsn"],
                exec_dsn=env["exec_dsn"],
                token=env["agent_tok"],
                tenant="acme",
                provenance_dir=prov_dir,
            )
            try:
                mcp.handle_message({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "pytest", "version": "1.0"},
                    },
                })
                mcp.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
                mcp_sql = "UPDATE app.customers SET name = 'Alice VIP' WHERE id = 1"
                r_dr = mcp.handle_message({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "phantom_draft", "arguments": {"sql": mcp_sql}},
                })["result"]["structuredContent"]
                assert r_dr["ok"] is True
                r_mp = mcp.handle_message({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "phantom_propose",
                        "arguments": {"draft_ref": r_dr["draft_ref"], "summary": "Rename customer 1"},
                    },
                })["result"]["structuredContent"]
                assert r_mp["ok"] is True
            finally:
                mcp.close()

            # 3. Start independent Review UI service reading ONLY from provenance_dir + PG approver/worker lanes
            svc = PhantomUiService(
                approver_dsn=env["appr_dsn"],
                approver_token=env["appr_tok"],
                worker_dsn=env["wrk_dsn"],
                exec_dsn=env["exec_dsn"],
                agent_token=env["agent_tok"],
                one_click_undo=True,
                provenance_dir=prov_dir,
            )
            srv = create_phantom_ui_server(svc, host="127.0.0.1", port=0)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                sid_cookie, csrf_tok = _pair_ui(port, svc.pair_secret)
                auth_get = {"Cookie": sid_cookie}
                auth_post = {
                    "Content-Type": "application/json",
                    "Cookie": sid_cookie,
                    "X-PgCage-CSRF": csrf_tok,
                    "Origin": f"http://127.0.0.1:{port}",
                }

                # Pending state includes BOTH items with exact untrusted sql_preview AND untouched SQL args contract!
                st_s, _, raw_s = _http_req(port, "GET", "/api/state", headers=auth_get)
                assert st_s == 200
                state = json.loads(raw_s)
                assert len(state["pending"]) == 2
                by_uid = {p["action_uid"]: p for p in state["pending"]}

                p_sdk = by_uid[prop["action_uid"]]
                assert set(p_sdk["args"].keys()) == {"draft_uid", "diff_sha256", "row_count", "summary"}
                assert "<script>alert('xss')</script>" in p_sdk["sql_preview"]
                assert "WHERE id <= 2;" in p_sdk["sql_preview"]
                assert "WHERE id > 2;" in p_sdk["sql_preview"]

                p_mcp = by_uid[r_mp["action_uid"]]
                assert set(p_mcp["args"].keys()) == {"draft_uid", "diff_sha256", "row_count", "summary"}
                assert "UPDATE app.customers SET name = 'Alice VIP' WHERE id = 1;" in p_mcp["sql_preview"]

                # Deny the second pending item cleanly so queue head is p_sdk
                st_den, _, _ = _http_req(
                    port,
                    "POST",
                    "/api/decide",
                    body=json.dumps({
                        "action_uid": p_mcp["action_uid"],
                        "draft_uid": p_mcp["draft"]["draft_uid"],
                        "decision": "DENIED",
                        "reason": "skip rename",
                    }).encode("utf-8"),
                    headers=auth_post,
                )
                assert st_den == 200

                # Anti-TOCTOU display_digest check still enforced on Approve (missing digest -> 400)
                st_bad, _, _ = _http_req(
                    port,
                    "POST",
                    "/api/decide",
                    body=json.dumps({
                        "action_uid": p_sdk["action_uid"],
                        "draft_uid": p_sdk["draft"]["draft_uid"],
                        "decision": "APPROVED",
                    }).encode("utf-8"),
                    headers=auth_post,
                )
                assert st_bad == 400

                # Approve & atomically apply the 4-row credit via UI
                st_app, _, raw_app = _http_req(
                    port,
                    "POST",
                    "/api/decide",
                    body=json.dumps({
                        "action_uid": p_sdk["action_uid"],
                        "draft_uid": p_sdk["draft"]["draft_uid"],
                        "decision": "APPROVED",
                        "reason": "verified 4 customers",
                        "display_digest": p_sdk["draft"]["display_digest"],
                    }).encode("utf-8"),
                    headers=auth_post,
                )
                assert st_app == 200
                app_out = json.loads(raw_app)
                assert app_out["applied"]["ok"] is True and app_out["applied"]["row_count"] == 4

                # 4. History item exposes draft_uid + sql_preview AND lazy-loads paginated masked diffs via /api/draft!
                st_s2, _, raw_s2 = _http_req(port, "GET", "/api/state", headers=auth_get)
                assert st_s2 == 200
                state2 = json.loads(raw_s2)
                assert len(state2["pending"]) == 0
                assert len(state2["history"]) == 1
                h_apply = state2["history"][0]
                assert h_apply["action_uid"] == prop["action_uid"]
                assert h_apply["draft_uid"] == prop["draft_uid"]
                assert h_apply["direction"] == "apply"
                assert h_apply["row_count"] == 4
                assert "WHERE id <= 2;" in h_apply["sql_preview"]

                # Unauthenticated /api/draft MUST fail closed (401); invalid UUID -> 400
                st_unauth, _, _ = _http_req(port, "GET", f"/api/draft?draft_uid={h_apply['draft_uid']}")
                assert st_unauth == 401
                st_bad_uid, _, _ = _http_req(port, "GET", "/api/draft?draft_uid=not-a-uuid", headers=auth_get)
                assert st_bad_uid == 400

                # Lazy-load page 1 (limit=2, offset=0) and page 2 (limit=2, offset=2)
                st_d1, _, raw_d1 = _http_req(
                    port,
                    "GET",
                    f"/api/draft?draft_uid={h_apply['draft_uid']}&limit=2&offset=0",
                    headers=auth_get,
                )
                assert st_d1 == 200
                d1 = json.loads(raw_d1)
                assert d1["ok"] is True
                assert d1["action_status"] == "EXECUTED"
                assert d1["page"]["total"] == 4
                assert len(d1["page"]["rows"]) == 2
                # Masked PII strictly preserved — zero raw emails leaked!
                assert "user1@acme.io" not in raw_d1.decode("utf-8")
                assert d1["page"]["rows"][0]["before"]["email"] == "u***@acme.io"
                assert d1["page"]["rows"][0]["before"]["credit_cents"] == "1000"
                assert d1["page"]["rows"][0]["after"]["credit_cents"] == "1500"

                st_d2, _, raw_d2 = _http_req(
                    port,
                    "GET",
                    f"/api/draft?draft_uid={h_apply['draft_uid']}&limit=2&offset=2",
                    headers=auth_get,
                )
                assert st_d2 == 200
                d2 = json.loads(raw_d2)
                assert len(d2["page"]["rows"]) == 2
                assert d2["page"]["rows"][0]["pk"] != d1["page"]["rows"][0]["pk"]

                # 5. 1-Click Atomic Undo -> History now includes the UNDONE entry whose draft_uid lazy-loads inverse diffs!
                st_u, _, raw_u = _http_req(
                    port,
                    "POST",
                    "/api/undo",
                    body=json.dumps({"target_action_uid": h_apply["action_uid"], "immediate": True}).encode("utf-8"),
                    headers=auth_post,
                )
                assert st_u == 200
                u_out = json.loads(raw_u)
                assert u_out["immediate"] is True and u_out["applied"]["ok"] is True

                st_s3, _, raw_s3 = _http_req(port, "GET", "/api/state", headers=auth_get)
                assert st_s3 == 200
                hist3 = json.loads(raw_s3)["history"]
                assert len(hist3) == 2
                h_undo = next(h for h in hist3 if h["direction"] == "undo")
                assert h_undo["draft_uid"] == u_out["draft_uid"]

                st_ud, _, raw_ud = _http_req(
                    port,
                    "GET",
                    f"/api/draft?draft_uid={h_undo['draft_uid']}&limit=10&offset=0",
                    headers=auth_get,
                )
                assert st_ud == 200
                ud = json.loads(raw_ud)
                assert ud["direction"] == "undo"
                assert ud["page"]["total"] == 4
                assert len(ud["page"]["rows"]) == 4
                assert "user1@acme.io" not in raw_ud.decode("utf-8")
                assert ud["page"]["rows"][0]["before"]["credit_cents"] == "1500"
                assert ud["page"]["rows"][0]["after"]["credit_cents"] == "1000"
            finally:
                srv.shutdown()
                srv.server_close()
        finally:
            _drop_db_and_roles(pg, "ph_ui_extras", env["roles"])


@pytest.mark.needs_pg
def test_mcp_interactive_preview_and_race_sql_provenance_in_memory() -> None:
    """Verify in-memory PhantomSqlProvenanceStore across MCP phantom_sql+phantom_preview, phantom_race_compare, and UI."""
    with logical_verify_cluster() as pg:
        env = _setup_db(pg, "ph_ui_memprov", num_rows=3)
        try:
            shared_store = PhantomSqlProvenanceStore()
            mcp = PhantomMcpServer(
                phantom_dsn=env["ph_dsn"],
                exec_dsn=env["exec_dsn"],
                token=env["agent_tok"],
                tenant="acme",
                provenance_store=shared_store,
            )
            try:
                mcp.handle_message({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "pytest", "version": "1.0"},
                    },
                })
                mcp.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})

                # Path A: phantom_sql -> phantom_preview -> phantom_propose
                r_sql = mcp.handle_message({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "phantom_sql", "arguments": {"sql": "UPDATE app.customers SET credit_cents = 7777 WHERE id = 2"}},
                })["result"]["structuredContent"]
                assert r_sql["ok"] is True
                r_prev = mcp.handle_message({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "phantom_preview", "arguments": {"limit": 5}},
                })["result"]["structuredContent"]
                r_prop_a = mcp.handle_message({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "phantom_propose", "arguments": {"draft_ref": r_prev["draft_ref"]}},
                })["result"]["structuredContent"]
                assert r_prop_a["ok"] is True

                # Path B: phantom_race_compare -> phantom_propose winning variant
                r_race = mcp.handle_message({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "phantom_race_compare",
                        "arguments": {
                            "variants": [
                                {"label": "small", "sql": "UPDATE app.customers SET credit_cents = 8888 WHERE id = 3"},
                            ],
                        },
                    },
                })["result"]["structuredContent"]
                win_ref = r_race["variants"][0]["draft_ref"]
                r_prop_b = mcp.handle_message({
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "phantom_propose", "arguments": {"draft_ref": win_ref}},
                })["result"]["structuredContent"]
                assert r_prop_b["ok"] is True
            finally:
                mcp.close()

            svc = PhantomUiService(
                approver_dsn=env["appr_dsn"],
                approver_token=env["appr_tok"],
                provenance_store=shared_store,
            )
            snap = svc.snapshot_state()
            by_uid = {p["action_uid"]: p for p in snap["pending"]}
            assert "credit_cents = 7777" in by_uid[r_prop_a["action_uid"]]["sql_preview"]
            assert "credit_cents = 8888" in by_uid[r_prop_b["action_uid"]]["sql_preview"]
        finally:
            _drop_db_and_roles(pg, "ph_ui_memprov", env["roles"])


def test_phantom_ui_service_loads_approver_and_agent_token_files(tmp_path: Path) -> None:
    """Regression: PhantomUiService must call load_grant_token(token_file=...) with keyword arg."""
    appr_tok = new_token()
    agent_tok = new_token()
    appr_file = tmp_path / "approver.token"
    agent_file = tmp_path / "agent.token"
    appr_file.write_text(appr_tok + "\n", encoding="utf-8")
    agent_file.write_text(agent_tok + "\n", encoding="utf-8")
    os.chmod(appr_file, 0o600)
    os.chmod(agent_file, 0o600)

    svc = PhantomUiService(
        approver_dsn="postgresql://localhost/postgres",
        approver_token_file=appr_file,
        exec_dsn="postgresql://localhost/postgres",
        agent_token_file=agent_file,
    )
    assert svc._get_approver_token() == appr_tok
    assert svc._get_agent_token() == agent_tok



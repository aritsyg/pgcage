"""Stage 3 OSS Quickstart tests: `pgcage phantom up | demo | down`, split secret lanes, `.mcp.json` merge & rotation."""
from __future__ import annotations

import http.client
import json
import os
import threading
import time
from pathlib import Path

import psycopg
import pytest

from pgcage import cli as pgcage_cli
from pgcage.phantom_mcp import PhantomMcpServer
from pgcage.phantom_quickstart import (
    _mint_agent_token,
    _write_private_file_atomic,
    load_connection_file,
    merge_mcp_json,
    quickstart_demo,
    quickstart_down,
    quickstart_up,
    remove_mcp_json_entry,
)
from pgcage.verifier import logical_verify_cluster


def test_quickstart_mcp_merge_and_connection_file_hygiene(tmp_path: Path) -> None:
    """Verify atomic .mcp.json merge (preserving unrelated servers), symlink refusal, and strict 0600 connection files."""
    conn_f = tmp_path / "agent-conn.json"
    tok_f = tmp_path / "agent.token"
    _write_private_file_atomic(conn_f, json.dumps({"phantom_dsn": "postgresql://u:p@h/d", "exec_dsn": "postgresql://e:p@h/d"}))
    _write_private_file_atomic(tok_f, "tok_abc123\n")

    assert (os.stat(conn_f).st_mode & 0o777) == 0o600
    assert load_connection_file(conn_f) == ("postgresql://u:p@h/d", "postgresql://e:p@h/d")

    # Overly permissive OR non-0600 (0400) file MUST be refused!
    bad_conn = tmp_path / "bad-conn.json"
    bad_conn.write_text('{"phantom_dsn":"a","exec_dsn":"b"}', encoding="utf-8")
    os.chmod(bad_conn, 0o644)
    with pytest.raises(ValueError, match="overly permissive"):
        load_connection_file(bad_conn)
    os.chmod(bad_conn, 0o400)
    with pytest.raises(ValueError, match="0o600"):
        load_connection_file(bad_conn)

    # Symlink connection file AND symlinked ancestor directory MUST be refused!
    sym_conn = tmp_path / "sym-conn.json"
    sym_conn.symlink_to(conn_f)
    with pytest.raises((OSError, ValueError)):
        load_connection_file(sym_conn)
    real_sub = tmp_path / "real_sub"
    real_sub.mkdir(mode=0o700)
    sub_conn = real_sub / "agent-conn.json"
    _write_private_file_atomic(sub_conn, json.dumps({"phantom_dsn": "a", "exec_dsn": "b"}))
    sym_dir = tmp_path / "sym_ancestor"
    sym_dir.symlink_to(real_sub)
    with pytest.raises(ValueError, match="symlink"):
        load_connection_file(sym_dir / "agent-conn.json")

    # .mcp.json merge preserves unrelated servers & embeds ZERO secrets inline!
    mcp_p = tmp_path / ".mcp.json"
    mcp_p.write_text(json.dumps({"mcpServers": {"other-tool": {"command": "echo", "args": ["hi"]}}}), encoding="utf-8")
    entry, sha = merge_mcp_json(mcp_p, conn_file=conn_f, token_file=tok_f, command="pgcage")
    raw_mcp = mcp_p.read_text(encoding="utf-8")
    assert "tok_abc123" not in raw_mcp and "u:p@" not in raw_mcp and "e:p@" not in raw_mcp
    data = json.loads(raw_mcp)
    assert "other-tool" in data["mcpServers"]
    assert data["mcpServers"]["pgcage-phantom"] == entry
    assert "--connection-file" in entry["args"] and "--token-file" in entry["args"]

    # If user edits our entry, BOTH remove_mcp_json_entry AND fresh merge_mcp_json leave it untouched!
    data["mcpServers"]["pgcage-phantom"]["args"].append("--custom")
    mcp_p.write_text(json.dumps(data), encoding="utf-8")
    removed, status = remove_mcp_json_entry(mcp_p, expected_sha256=sha)
    assert removed is False and status == "modified_by_user"
    with pytest.raises(ValueError, match="refusing to overwrite"):
        merge_mcp_json(mcp_p, conn_file=conn_f, token_file=tok_f, command="pgcage")

    # Passing the matching expected_prior_sha256 updates cleanly, and unmodified entry is cleanly removed!
    from pgcage.phantom_quickstart import _entry_digest
    edited_sha = _entry_digest(data["mcpServers"]["pgcage-phantom"])
    _entry2, sha2 = merge_mcp_json(
        mcp_p, conn_file=conn_f, token_file=tok_f, command="pgcage", expected_prior_sha256=edited_sha
    )
    removed2, status2 = remove_mcp_json_entry(mcp_p, expected_sha256=sha2)
    assert removed2 is True and status2 == "removed"
    final_data = json.loads(mcp_p.read_text(encoding="utf-8"))
    assert "other-tool" in final_data["mcpServers"]
    assert "pgcage-phantom" not in final_data["mcpServers"]

    # Malformed .mcp.json returns clean invalid_json status instead of crashing teardown!
    bad_mcp = tmp_path / "broken.mcp.json"
    bad_mcp.write_text("{not valid json", encoding="utf-8")
    assert remove_mcp_json_entry(bad_mcp, expected_sha256=sha2) == (False, "invalid_json")

    # Symlink .mcp.json MUST be refused!
    sym_mcp = tmp_path / "sym.mcp.json"
    sym_mcp.symlink_to(mcp_p)
    with pytest.raises(ValueError, match="symlink"):
        merge_mcp_json(sym_mcp, conn_file=conn_f, token_file=tok_f)


@pytest.mark.needs_pg
def test_quickstart_up_end_to_end_mcp_ui_rotation_and_down(tmp_path: Path) -> None:
    """Live PG 18.7 proof of `phantom up`: split lanes, cloud posture, MCP -> UI Approve -> Worker Apply -> Undo -> non-revoking rotation -> down."""
    with logical_verify_cluster() as pg:
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE qs_app")
        admin_dsn = pg.dsn(dbname="qs_app")
        with psycopg.connect(admin_dsn, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("""
                CREATE TABLE app.customers (
                    id bigint PRIMARY KEY,
                    name text NOT NULL,
                    email text NOT NULL,
                    credit_cents bigint NOT NULL
                )
            """)
            c.execute("ALTER TABLE app.customers OWNER TO app_owner")
            c.execute("INSERT INTO app.customers VALUES (1, 'Ada', 'ada@acme.io', 1000)")

        proj_dir = tmp_path / "myproj"
        proj_dir.mkdir()
        agent_dir = proj_dir / ".pgcage"
        human_dir = tmp_path / "xdg_state" / "qs-human"
        mcp_file = proj_dir / ".mcp.json"
        mcp_file.write_text(json.dumps({"mcpServers": {"keep-me": {"command": "true"}}}), encoding="utf-8")

        handle = quickstart_up(
            admin_dsn=admin_dsn,
            state_dir=agent_dir,
            human_state_dir=human_dir,
            role_prefix="phqst",
            write_claude_mcp=True,
            mcp_path=mcp_file,
            port=0,
            serve=True,
        )
        ui_th = threading.Thread(target=handle._ui_server.serve_forever, daemon=True)
        ui_th.start()
        try:
            # 1) Honest defaults & split secret placement
            assert handle.topology == "cloud"  # S4 NOT silently applied on user DB!
            assert (os.stat(agent_dir).st_mode & 0o777) == 0o700
            assert (os.stat(human_dir).st_mode & 0o777) == 0o700
            assert (agent_dir / ".gitignore").read_text(encoding="utf-8").strip() == "*"
            # Agent dir holds ONLY agent lane; NO approver/worker/admin secrets!
            assert not (agent_dir / "approver.token").exists()
            assert not (agent_dir / "human-conn.json").exists()
            for f in (*agent_dir.iterdir(), *human_dir.iterdir()):
                if f.is_file():
                    assert admin_dsn not in f.read_text(encoding="utf-8")

            # Verify PUBLIC advisory locks were NOT revoked on user DB (cloud default!)
            with psycopg.connect(admin_dsn, autocommit=True) as c:
                pub_adv = bool(c.execute(
                    "SELECT pg_catalog.has_function_privilege('public', 'pg_catalog.pg_advisory_lock(bigint)', 'EXECUTE')"
                ).fetchone()[0])
                assert pub_adv is True

            # 2) Load via --connection-file and run full MCP draft -> preview -> propose!
            ph_dsn, exec_dsn = load_connection_file(handle.agent_conn_file)
            mcp = PhantomMcpServer(
                phantom_dsn=ph_dsn,
                exec_dsn=exec_dsn,
                token_file=handle.agent_token_file,
            )
            try:
                r1 = mcp._dispatch("tools/call", {"name": "phantom_sql", "arguments": {"sql": "UPDATE app.customers SET credit_cents = 2500 WHERE id = 1"}})
                assert r1["isError"] is False
                rp = mcp._dispatch("tools/call", {"name": "phantom_preview", "arguments": {"limit": 10}})
                pbody = json.loads(rp["content"][0]["text"])
                assert pbody["ok"] is True and pbody["row_count"] == 1
                # Auto-masked email column!
                assert "ada@acme.io" not in json.dumps(pbody)
                rprop = mcp._dispatch("tools/call", {"name": "phantom_propose", "arguments": {"draft_ref": pbody["draft_ref"]}})
                prop = json.loads(rprop["content"][0]["text"])
                assert prop["ok"] is True
                action_uid = prop["action_uid"]
                draft_uid = prop["draft_uid"]
            finally:
                mcp.close()

            # 3) Non-revoking agent-token rotation MUST NOT cancel the pending human review!
            h_conn = json.loads(handle.human_conn_file.read_text(encoding="utf-8"))
            fresh_tok = _mint_agent_token(h_conn["agent_issuer_dsn"])
            _write_private_file_atomic(handle.agent_token_file, fresh_tok + "\n")

            # 4) Pair with Review UI, inspect pending draft, Approve -> background worker applies atomically!
            ui_port = int(handle._ui_server.server_address[1])
            hc = http.client.HTTPConnection("127.0.0.1", ui_port, timeout=10)
            hdr_base = {"Host": f"127.0.0.1:{ui_port}", "Origin": f"http://127.0.0.1:{ui_port}", "Sec-Fetch-Site": "same-origin"}
            hc.request("POST", "/api/pair", body=json.dumps({"secret": handle.pair_secret}).encode(), headers={**hdr_base, "Content-Type": "application/json"})
            pr = hc.getresponse()
            assert pr.status == 200
            cookie_hdr = pr.getheader("Set-Cookie", "").split(";", 1)[0]
            pr.read()

            hc.request("GET", "/", headers={**hdr_base, "Cookie": cookie_hdr})
            ir = hc.getresponse()
            assert ir.status == 200
            idx_html = ir.read().decode("utf-8")
            import re as _re
            m_csrf = _re.search(r'const CSRF = "([^"]+)"', idx_html)
            assert m_csrf is not None
            csrf = m_csrf.group(1)

            hc.request("GET", "/api/state", headers={**hdr_base, "Cookie": cookie_hdr})
            sr = hc.getresponse()
            assert sr.status == 200
            st_data = json.loads(sr.read())
            pending = [a for a in st_data["pending"] if a["action_uid"] == action_uid]
            assert len(pending) == 1, f"pending review vanished after token rotation! {st_data}"
            hc.request("GET", f"/api/draft?draft_uid={draft_uid}", headers={**hdr_base, "Cookie": cookie_hdr})
            drr = hc.getresponse()
            assert drr.status == 200
            disp_digest = json.loads(drr.read())["display_digest"]

            hc.request(
                "POST",
                "/api/decide",
                body=json.dumps({
                    "action_uid": action_uid,
                    "draft_uid": draft_uid,
                    "decision": "APPROVED",
                    "display_digest": disp_digest,
                }).encode(),
                headers={**hdr_base, "Cookie": cookie_hdr, "Content-Type": "application/json", "X-PgCage-CSRF": csrf},
            )
            dr = hc.getresponse()
            assert dr.status == 200
            dr.read()
            hc.close()

            # Wait briefly for the single background PhantomWorker thread to apply atomically!
            deadline = time.monotonic() + 5.0
            applied_val = 1000
            while time.monotonic() < deadline:
                with psycopg.connect(admin_dsn, autocommit=True) as c:
                    applied_val = int(c.execute("SELECT credit_cents FROM app.customers WHERE id = 1").fetchone()[0])
                if applied_val == 2500:
                    break
                time.sleep(0.1)
            assert applied_val == 2500
        finally:
            handle.stop()
            ui_th.join(timeout=3.0)

        # 5) Clean `quickstart_down` with uninstall=True removes .mcp.json entry (keeping keep-me!), state dirs, & roles!
        down = quickstart_down(state_dir=agent_dir, uninstall=True, admin_dsn=admin_dsn)
        assert down["ok"] is True and down["mcp_status"] == "removed" and down["uninstalled"] is True
        assert not agent_dir.exists() and not human_dir.exists()
        mcp_after = json.loads(mcp_file.read_text(encoding="utf-8"))
        assert "keep-me" in mcp_after["mcpServers"] and "pgcage-phantom" not in mcp_after["mcpServers"]
        with psycopg.connect(admin_dsn, autocommit=True) as c:
            leftover = c.execute("SELECT rolname FROM pg_roles WHERE rolname LIKE 'phqst_%'").fetchall()
            assert leftover == [], leftover


@pytest.mark.needs_pg
def test_quickstart_demo_ephemeral_pg_and_cli_help(tmp_path: Path) -> None:
    """Live PG 18.7 proof of `pgcage phantom demo` (ephemeral PG + S4 + masked PII) & clean teardown."""
    agent_dir = tmp_path / "demo_agent"
    human_dir = tmp_path / "demo_human"
    mcp_file = tmp_path / ".mcp.json"
    handle = quickstart_demo(
        state_dir=agent_dir,
        human_state_dir=human_dir,
        write_claude_mcp=True,
        mcp_path=mcp_file,
        port=0,
        serve=False,
    )
    try:
        assert handle.topology == "self_hosted"
        assert handle.tables == ["app.customers", "app.orders"]
        ph_dsn, exec_dsn = load_connection_file(handle.agent_conn_file)
        mcp = PhantomMcpServer(phantom_dsn=ph_dsn, exec_dsn=exec_dsn, token_file=handle.agent_token_file)
        try:
            r = mcp._dispatch("tools/call", {"name": "phantom_sql", "arguments": {"sql": "SELECT id, name, credit_cents FROM app.customers ORDER BY id"}})
            assert r["isError"] is False
            rows = json.loads(r["content"][0]["text"])["rows"]
            assert len(rows) == 3 and rows[0][1] == "Ada Lovelace"
            # Masked email column cannot be SELECTed directly by phantom login!
            r_pii = mcp._dispatch("tools/call", {"name": "phantom_sql", "arguments": {"sql": "SELECT email FROM app.customers"}})
            assert r_pii["isError"] is True
        finally:
            mcp.close()
    finally:
        handle.stop()

    # Verify CLI subcommands parse cleanly
    with pytest.raises(SystemExit) as ei:
        pgcage_cli.main(["phantom", "up", "--help"])
    assert ei.value.code == 0
    with pytest.raises(SystemExit) as ei2:
        pgcage_cli.main(["phantom", "demo", "--help"])
    assert ei2.value.code == 0
    with pytest.raises(SystemExit) as ei3:
        pgcage_cli.main(["phantom", "down", "--help"])
    assert ei3.value.code == 0


def test_quickstart_security_regressions(tmp_path: Path) -> None:
    """Regression proofs for P0-01/P0-02/P1-17/P1-18: DSN allowlist, FIFO non-block, .mcp.json mode, safe down."""
    from pgcage.phantom_quickstart import _make_role_dsn

    # 1) Derived role DSN MUST strip admin sslcert/sslkey/sslpassword/passfile/options/application_name!
    admin_dsn = (
        "host=db.example.com port=5432 dbname=app user=admin password=supersecret "
        "sslmode=verify-full sslrootcert=/etc/ca.pem sslcert=/root/admin.crt sslkey=/root/admin.key "
        "sslpassword=keypass passfile=/root/.pgpass options='-c statement_timeout=0' application_name=admin"
    )
    role_dsn = _make_role_dsn(admin_dsn, "phqs_phantom_quickstart", "rolepw")
    assert "host=db.example.com" in role_dsn and "sslmode=verify-full" in role_dsn and "sslrootcert=/etc/ca.pem" in role_dsn
    assert "user=phqs_phantom_quickstart" in role_dsn and "password=rolepw" in role_dsn
    for forbidden in ("sslcert", "sslkey", "sslpassword", "passfile", "options", "application_name", "supersecret", "keypass"):
        assert forbidden not in role_dsn, role_dsn

    # 2) FIFO at connection-file path MUST fail immediately (no hang!)
    fifo_p = tmp_path / "trap.fifo"
    os.mkfifo(fifo_p, 0o600)
    t0 = time.monotonic()
    with pytest.raises(ValueError, match="non-regular"):
        load_connection_file(fifo_p)
    assert (time.monotonic() - t0) < 1.0

    # 3) .mcp.json merge preserves 0600 mode (never widens to 0644!), refuses non-pgcage collision & non-dict removal
    conn_f = tmp_path / "c.json"
    tok_f = tmp_path / "t.tok"
    _write_private_file_atomic(conn_f, json.dumps({"phantom_dsn": "a", "exec_dsn": "b"}))
    _write_private_file_atomic(tok_f, "tok1\n")
    mcp_p = tmp_path / ".mcp.json"
    _write_private_file_atomic(mcp_p, json.dumps({"mcpServers": {"secret-srv": {"command": "x"}}}), mode=0o600)
    assert (os.stat(mcp_p).st_mode & 0o777) == 0o600
    _ent, sha = merge_mcp_json(mcp_p, conn_file=conn_f, token_file=tok_f, command="pgcage")
    assert (os.stat(mcp_p).st_mode & 0o777) == 0o600
    # Missing digest refuses removal
    assert remove_mcp_json_entry(mcp_p, expected_sha256=None) == (False, "missing_ownership_digest")
    # Replacing entry with non-dict refuses removal
    d = json.loads(mcp_p.read_text(encoding="utf-8"))
    d["mcpServers"]["pgcage-phantom"] = "user_string"
    _write_private_file_atomic(mcp_p, json.dumps(d), mode=0o600)
    assert remove_mcp_json_entry(mcp_p, expected_sha256=sha) == (False, "modified_by_user")
    # Unrelated same-name entry refuses overwrite on merge
    with pytest.raises(ValueError, match="unrelated"):
        merge_mcp_json(mcp_p, conn_file=conn_f, token_file=tok_f, command="pgcage")

    # 4) quickstart_down MUST refuse unrelated dir without marker, symlink dir, and tampered human_state_dir!
    unrelated = tmp_path / "user_notes_dir"
    unrelated.mkdir()
    (unrelated / "notes.md").write_text("precious", encoding="utf-8")
    with pytest.raises(ValueError, match="ownership marker"):
        quickstart_down(state_dir=unrelated)
    assert (unrelated / "notes.md").exists()

    sym_dir = tmp_path / "sym_state"
    sym_dir.symlink_to(unrelated)
    with pytest.raises(ValueError, match="symlink"):
        quickstart_down(state_dir=sym_dir)
    assert (unrelated / "notes.md").exists()

    # Tampered agent-lane quickstart.json pointing human_state_dir at victim dir MUST NOT delete victim!
    victim = tmp_path / "victim_important_dir"
    victim.mkdir()
    (victim / "precious.txt").write_text("do not delete", encoding="utf-8")
    tampered_agent = tmp_path / "tampered_agent"
    tampered_agent.mkdir(mode=0o700)
    _write_private_file_atomic(
        tampered_agent / "quickstart.json",
        json.dumps({
            "pgcage_quickstart_marker": True,
            "instance_id": "deadbeef1234",
            "human_state_dir": str(victim),
        }),
    )
    res_down = quickstart_down(state_dir=tampered_agent)
    assert res_down["human_state_removed"] is False
    assert (victim / "precious.txt").read_text(encoding="utf-8") == "do not delete"


@pytest.mark.needs_pg
def test_quickstart_partitioned_tables_overlap_and_idempotent_rerun(tmp_path: Path) -> None:
    """Live PG 18.7 proof: partitioned root discovery, quoted TOML mask keys, lane non-overlap, & idempotent re-run."""
    with logical_verify_cluster() as pg:
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE qs_part")
        admin_dsn = pg.dsn(dbname="qs_part")
        with psycopg.connect(admin_dsn, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("""
                CREATE TABLE app.events (
                    id bigint NOT NULL,
                    region text NOT NULL,
                    "Email.Addr" text NOT NULL,
                    PRIMARY KEY (id, region)
                ) PARTITION BY LIST (region)
            """)
            c.execute("CREATE TABLE app.events_eu PARTITION OF app.events FOR VALUES IN ('eu')")
            c.execute("CREATE TABLE app.events_us PARTITION OF app.events FOR VALUES IN ('us')")
            c.execute("ALTER TABLE app.events OWNER TO app_owner")
            c.execute("ALTER TABLE app.events_eu OWNER TO app_owner")
            c.execute("ALTER TABLE app.events_us OWNER TO app_owner")
            c.execute("INSERT INTO app.events VALUES (1, 'eu', 'eu@acme.io'), (2, 'us', 'us@acme.io')")

        agent_dir = tmp_path / "proj" / ".pgcage"
        human_dir = tmp_path / "xdg" / "qs_part_human"

        # Overlapping human_state_dir inside agent state_dir MUST be refused!
        with pytest.raises(ValueError, match="nested|equal"):
            quickstart_up(
                admin_dsn=admin_dsn,
                state_dir=agent_dir,
                human_state_dir=agent_dir / "nested_human",
                role_prefix="phprt",
                serve=False,
            )

        # 1st up: auto-discovers partitioned root `app.events` (skipping leaf children!) & quotes `"Email.Addr"` TOML key!
        h1 = quickstart_up(
            admin_dsn=admin_dsn,
            state_dir=agent_dir,
            human_state_dir=human_dir,
            role_prefix="phprt",
            serve=False,
        )
        assert h1.tables == ["app.events"]
        assert h1.reused_existing is False
        import tomllib
        parsed_toml = tomllib.loads(h1.spec_path.read_text(encoding="utf-8"))
        assert parsed_toml["phantom"]["tables"]["events"]["masks"] == {"Email.Addr": "email"}

        # 2nd up on SAME database & state_dir: idempotently reuses existing instance without collision!
        h2 = quickstart_up(
            admin_dsn=admin_dsn,
            state_dir=agent_dir,
            human_state_dir=human_dir,
            role_prefix="phprt",
            serve=False,
        )
        assert h2.reused_existing is True
        assert h2.instance_id == h1.instance_id
        assert h2.human_dir == h1.human_dir

        # Clean uninstall succeeds (parsing the quoted TOML mask key cleanly!)
        d = quickstart_down(state_dir=agent_dir, uninstall=True, admin_dsn=admin_dsn)
        assert d["ok"] is True and d["uninstalled"] is True and d["human_state_removed"] is True and d["agent_state_removed"] is True

        # Missing state dir with uninstall=True MUST raise ValueError (never silently return ok=True, uninstalled=False!)
        with pytest.raises(ValueError, match="does not exist"):
            quickstart_down(state_dir=agent_dir, uninstall=True, admin_dsn=admin_dsn)


@pytest.mark.needs_pg
def test_quickstart_lifecycle_recovery_port_rollback_and_install_id_guard(tmp_path: Path) -> None:
    """Live PG 18.7 proof: up->down->down --uninstall->up recovery, occupied-port rollback, & installation_id uninstall binding."""
    import socket as _socket

    with logical_verify_cluster() as pg1, logical_verify_cluster() as pg2:
        for pg, dbname in ((pg1, "qs_db1"), (pg2, "qs_db2")):
            with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as c:
                c.execute(f"CREATE DATABASE {dbname}")
            with psycopg.connect(pg.dsn(dbname=dbname), autocommit=True) as c:
                c.execute("CREATE ROLE app_owner NOLOGIN")
                c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
                c.execute("CREATE TABLE app.items (id bigint PRIMARY KEY, name text NOT NULL)")
                c.execute("ALTER TABLE app.items OWNER TO app_owner")
        dsn1 = pg1.dsn(dbname="qs_db1")
        dsn2 = pg2.dsn(dbname="qs_db2")

        # 1) Occupied UI port MUST fail BEFORE leaving any installed cage or state files!
        with _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM) as blocker:
            blocker.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
            blocker.bind(("127.0.0.1", 0))
            blocker.listen(1)
            busy_port = int(blocker.getsockname()[1])
            agent_busy = tmp_path / "busy_agent"
            human_busy = tmp_path / "busy_human"
            with pytest.raises(OSError):
                quickstart_up(
                    admin_dsn=dsn1,
                    state_dir=agent_busy,
                    human_state_dir=human_busy,
                    role_prefix="phbsy",
                    port=busy_port,
                    serve=True,
                )
        with psycopg.connect(dsn1, autocommit=True) as c:
            assert c.execute("SELECT to_regclass('pgcage.install_meta') IS NULL").fetchone()[0] is True
        assert not agent_busy.exists() and not human_busy.exists()

        # 2) Install identical spec on BOTH db1 and db2 to test installation_id uninstall binding!
        a1, h1_dir = tmp_path / "a1", tmp_path / "h1"
        a2, h2_dir = tmp_path / "a2", tmp_path / "h2"
        q1 = quickstart_up(admin_dsn=dsn1, state_dir=a1, human_state_dir=h1_dir, role_prefix="phid", serve=False)
        q2 = quickstart_up(admin_dsn=dsn2, state_dir=a2, human_state_dir=h2_dir, role_prefix="phid", serve=False)
        assert q1.topology == "cloud" and q2.topology == "cloud"

        # Mismatched topology on reuse MUST be refused (never silently returning old cloud config!)
        with pytest.raises(ValueError, match="topology"):
            quickstart_up(
                admin_dsn=dsn1,
                state_dir=a1,
                human_state_dir=h1_dir,
                role_prefix="phid",
                harden_s4=True,
                serve=False,
            )

        # down --uninstall pointing at db2 while using db1's state MUST refuse (installation_id mismatch!)
        with pytest.raises(ValueError, match="different PostgreSQL installation"):
            quickstart_down(state_dir=a1, uninstall=True, admin_dsn=dsn2)

        # 3) Full up -> down (no --uninstall) -> down --uninstall -> up recovery (ZERO dead ends!)
        d_soft = quickstart_down(state_dir=a1, uninstall=False)
        assert d_soft["ok"] is True and d_soft["uninstalled"] is False
        assert d_soft["human_state_removed"] is True
        assert d_soft["uninstall_metadata_retained"] is True
        # Zero secrets left on disk after soft down!
        assert not (a1 / "agent-conn.json").exists() and not (a1 / "agent.token").exists()
        assert not h1_dir.exists()
        # Next up refuses with actionable uninstall remedy
        with pytest.raises(RuntimeError, match="down --uninstall"):
            quickstart_up(admin_dsn=dsn1, state_dir=a1, human_state_dir=h1_dir, role_prefix="phid", serve=False)
        # Running the printed remedy (`down --uninstall --dsn dsn1`) succeeds cleanly!
        d_hard = quickstart_down(state_dir=a1, uninstall=True, admin_dsn=dsn1)
        assert d_hard["ok"] is True and d_hard["uninstalled"] is True and d_hard["agent_state_removed"] is True
        assert not a1.exists()
        # Now fresh `up` succeeds!
        q1_again = quickstart_up(admin_dsn=dsn1, state_dir=a1, human_state_dir=h1_dir, role_prefix="phid", serve=False)
        assert q1_again.reused_existing is False

        # Cloud-mode agent creates a large object; `down --uninstall` MUST cleanly unlink it and drop all roles!
        ph_dsn1, _ = load_connection_file(q1_again.agent_conn_file)
        with psycopg.connect(ph_dsn1, autocommit=True) as c_ag:
            lo_oid = int(c_ag.execute("SELECT pg_catalog.lo_create(0)").fetchone()[0])
            assert lo_oid > 0
        d_lo = quickstart_down(state_dir=a1, uninstall=True, admin_dsn=dsn1)
        assert d_lo["uninstalled"] is True
        with psycopg.connect(dsn1, autocommit=True) as c_chk:
            assert c_chk.execute("SELECT count(*) FROM pg_catalog.pg_largeobject_metadata WHERE oid = %s", (lo_oid,)).fetchone()[0] == 0
            assert c_chk.execute("SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname LIKE 'phid_%'").fetchone()[0] == 0

        # Clean up db2
        assert quickstart_down(state_dir=a2, uninstall=True, admin_dsn=dsn2)["uninstalled"] is True


@pytest.mark.needs_pg
def test_quickstart_nonsuper_createrole_cloud_lo_and_atomic_uninstall(tmp_path: Path) -> None:
    """Non-superuser CREATEROLE cloud admin: up -> LO creation -> stale-spec rollback atomicity -> clean down --uninstall."""
    from psycopg.conninfo import conninfo_to_dict, make_conninfo

    with logical_verify_cluster() as pg:
        su_pg = pg.dsn(dbname="postgres")
        with psycopg.connect(su_pg, autocommit=True) as c:
            c.execute("CREATE ROLE qcloud_admin LOGIN NOSUPERUSER CREATEROLE NOBYPASSRLS PASSWORD 'qcloud_pw'")
            c.execute("CREATE ROLE qbystander LOGIN NOSUPERUSER PASSWORD 'qbyst_pw'")
            c.execute("CREATE DATABASE cloud_app OWNER qcloud_admin")
        su_app = pg.dsn(dbname="cloud_app")
        with psycopg.connect(su_app, autocommit=True) as c:
            c.execute("ALTER SCHEMA public OWNER TO qcloud_admin")
            c.execute("GRANT CONNECT ON DATABASE cloud_app TO qbystander")

        base_params = conninfo_to_dict(su_app)
        cloud_dsn = make_conninfo(**{**base_params, "user": "qcloud_admin", "password": "qcloud_pw"})
        bystander_dsn = make_conninfo(**{**base_params, "user": "qbystander", "password": "qbyst_pw"})

        with psycopg.connect(cloud_dsn, autocommit=True) as c:
            rol_row = c.execute(
                "SELECT rolsuper, rolcreaterole FROM pg_catalog.pg_roles WHERE rolname = current_user"
            ).fetchone()
            assert rol_row == (False, True)
            c.execute("CREATE TABLE public.accounts (id integer PRIMARY KEY, balance integer NOT NULL)")
            c.execute("INSERT INTO public.accounts VALUES (1, 500)")

        a_ns = tmp_path / "agent_ns"
        h_ns = tmp_path / "human_ns"
        q = quickstart_up(admin_dsn=cloud_dsn, state_dir=a_ns, human_state_dir=h_ns, role_prefix="phns", serve=False)
        assert q.topology == "cloud" and q.reused_existing is False

        # Re-running fresh `up` with a separate state_dir as non-superuser CREATEROLE MUST emit friendly uninstall error (no 42501)!
        with pytest.raises(RuntimeError, match="down --uninstall"):
            quickstart_up(
                admin_dsn=cloud_dsn,
                state_dir=tmp_path / "agent_other",
                human_state_dir=tmp_path / "human_other",
                role_prefix="phns",
                serve=False,
            )

        # Both agent logins (phantom + exec from agent-conn.json) create large objects; bystander creates 1 control LO.
        ph_dsn, ex_dsn = load_connection_file(q.agent_conn_file)
        with psycopg.connect(ph_dsn, autocommit=True) as c_ag:
            lo1 = int(c_ag.execute("SELECT pg_catalog.lo_create(0)").fetchone()[0])
            lo2 = int(c_ag.execute("SELECT pg_catalog.lo_create(0)").fetchone()[0])
        with psycopg.connect(ex_dsn, autocommit=True) as c_ex:
            lo_exec = int(c_ex.execute("SELECT pg_catalog.lo_create(0)").fetchone()[0])
        with psycopg.connect(bystander_dsn, autocommit=True) as c_by:
            lo_bystander = int(c_by.execute("SELECT pg_catalog.lo_create(0)").fetchone()[0])

        # Stale-spec refusal MUST roll back lo_unlink atomically so ZERO large objects are deleted when uninstall refuses!
        spec_p = a_ns / "phantom.toml"
        orig_spec_txt = spec_p.read_text(encoding="utf-8")
        assert 'allow_ops = ["insert", "update", "delete"]' in orig_spec_txt
        stale_spec_txt = orig_spec_txt.replace(
            'allow_ops = ["insert", "update", "delete"]',
            'allow_ops = ["insert", "update"]',
            1,
        )
        assert stale_spec_txt != orig_spec_txt
        spec_p.write_text(stale_spec_txt, encoding="utf-8")
        os.chmod(spec_p, 0o600)
        with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState, match="UNINSTALL_SPEC_STALE"):
            quickstart_down(state_dir=a_ns, uninstall=True, admin_dsn=cloud_dsn)
        with psycopg.connect(su_app, autocommit=True) as c_chk:
            assert (
                c_chk.execute(
                    "SELECT count(*) FROM pg_catalog.pg_largeobject_metadata WHERE oid = ANY(%s)",
                    ([lo1, lo2, lo_exec, lo_bystander],),
                ).fetchone()[0]
                == 4
            )
            assert c_chk.execute("SELECT count(*) FROM pg_catalog.pg_namespace WHERE nspname = 'pgcage'").fetchone()[0] == 1

        # Restore exact spec -> non-superuser CREATEROLE `down --uninstall` cleanly unlinks ONLY agent LOs and drops cage + roles!
        spec_p.write_text(orig_spec_txt, encoding="utf-8")
        os.chmod(spec_p, 0o600)
        res = quickstart_down(state_dir=a_ns, uninstall=True, admin_dsn=cloud_dsn)
        assert res["ok"] is True and res["uninstalled"] is True and res["agent_state_removed"] is True
        with psycopg.connect(su_app, autocommit=True) as c_chk:
            assert (
                c_chk.execute(
                    "SELECT count(*) FROM pg_catalog.pg_largeobject_metadata WHERE oid = ANY(%s)",
                    ([lo1, lo2, lo_exec],),
                ).fetchone()[0]
                == 0
            )
            assert (
                c_chk.execute(
                    "SELECT count(*) FROM pg_catalog.pg_largeobject_metadata WHERE oid = %s",
                    (lo_bystander,),
                ).fetchone()[0]
                == 1
            )
            assert c_chk.execute("SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname LIKE 'phns_%'").fetchone()[0] == 0
            assert c_chk.execute("SELECT count(*) FROM pg_catalog.pg_namespace WHERE nspname = 'pgcage'").fetchone()[0] == 0

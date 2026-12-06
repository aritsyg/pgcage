"""`examples/mcp-agent/`: the zero-mock multi-agent walkthrough, run end to end on live PostgreSQL 18.7.

`demo.py` is executed as a real process (it starts five real `pgcage mcp --descriptor` servers and talks to
them over real pipes). These tests assert every scenario from its result document, the files it leaves
with `--keep`, the `--dsn` mode (refuses a non-pristine target, cleans up after itself), and that the
commands printed in the README work exactly as written.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Iterator

import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict

import pgcage
from pgcage.pg_harness import EphemeralPostgres, create_ephemeral_pg
from pgcage.spec import load_spec
from pgcage.tokens import load_grant_token, token_sha256

REPO = Path(__file__).resolve().parents[1]
EXAMPLE = REPO / "examples" / "mcp-agent"
DEMO = EXAMPLE / "demo.py"
SPEC = EXAMPLE / "support_desk.toml"
README = EXAMPLE / "README.md"
ANY_TOKEN = re.compile(r"pgc1_[A-Za-z0-9_-]{43}")
DEMO_ROLES = ("billing_owner", "ledger_owner", "billing_projector")


def child_env(**extra: str) -> dict[str, str]:
    """The environment of a spawned example process: nothing inherited that names a database."""
    env = {k: v for k, v in os.environ.items()
           if not (k.startswith("PG") and not k.startswith("PGCAGE_PG")) and k not in ("DATABASE_URL",)}
    for key in [k for k in env if k.startswith("PGCAGE_") and k != "PGCAGE_PG_BIN"]:
        del env[key]
    env["PYTHONPATH"] = os.pathsep.join([str(REPO / "src"), *filter(None, [os.environ.get("PYTHONPATH")])])
    env.update(extra)
    return env


def run_demo(*argv: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(DEMO), *argv], env=env or child_env(), capture_output=True, text=True,
                          timeout=300)


def cluster_dirs(root: str | None = None) -> set[str]:
    return {p.name for p in Path(root or tempfile.gettempdir()).glob("pgcage_pg_*")}


def private_tmp() -> str:
    """A short, unique TMPDIR for one spawned walkthrough: its disposable cluster and work directory live there,
    so "nothing left behind" is judged on what THIS run made, never on clusters other processes on the same host
    create and remove meanwhile (and the Unix-socket path stays well under the OS limit)."""
    base = "/tmp" if os.path.isdir("/tmp") and os.access("/tmp", os.W_OK | os.X_OK) else None
    return tempfile.mkdtemp(prefix="pgcage_demo_", dir=base)


def demo_objects(dsn: str) -> list[str]:
    """Every schema and role the walkthrough creates that exists in the target right now."""
    with psycopg.connect(dsn, autocommit=True) as c:
        return [r[0] for r in c.execute(
            "SELECT 'schema ' || nspname::text FROM pg_namespace WHERE nspname IN ('billing', 'ledger', 'pgcage', 'pgcage_api', 'agent_api') "
            "UNION ALL SELECT 'role ' || rolname::text FROM pg_roles WHERE rolname = ANY (%s) OR rolname LIKE 'desk\\_%%' ORDER BY 1",
            (list(DEMO_ROLES),)).fetchall()]


@pytest.fixture(scope="module")
def pg() -> Iterator[EphemeralPostgres]:
    with create_ephemeral_pg() as cluster:
        yield cluster


def new_database(pg: EphemeralPostgres, name: str) -> str:
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute(psycopg.sql.SQL("CREATE DATABASE {}").format(psycopg.sql.Identifier(name)))
    return pg.superuser_dsn(name)


# ----------------------------------------------------------------------------------------------
# Static: the spec switches on what the brief asks for, and the README matches the files
# ----------------------------------------------------------------------------------------------

def test_example_spec_enables_delegation_depth_three_a_journal_and_override_max() -> None:
    spec = load_spec(SPEC)
    raw = SPEC.read_text(encoding="utf-8")
    assert spec.role_prefix == "desk" and spec.delegation_enabled
    assert re.search(r"^\[delegation\]\nenabled = true\nmax_depth = 3\n", raw, re.M), "[delegation] max_depth = 3"
    assert "[tables.invoices.journal]" in raw
    key, journal = spec.journal_binding
    assert key == "invoices" and (journal.schema, journal.table, journal.owner, journal.amount_col) == \
        ("ledger", "refund_journal", "ledger_owner", "amount_cents")
    pool = spec.pools["money_out"]
    assert re.search(r"^override_max = 100000$", raw, re.M) and pool.override_max == 100000 and pool.cap_units == 50000
    verb = spec.verbs["refund_invoice"]
    assert verb.requires_projection and verb.pool == "money_out" and verb.table_key == "invoices"
    assert set(spec.all_readers) == {"get_invoice", "list_invoices"}
    assert "billing_projector" in spec.projectors and "invoices" in spec.projectors["billing_projector"].bindings


def test_readme_describes_the_files_scenarios_and_a_valid_host_configuration() -> None:
    text = README.read_text(encoding="utf-8")
    assert {p.name for p in EXAMPLE.iterdir() if not p.name.startswith((".", "__"))} == {"README.md", "demo.py", "support_desk.toml"}
    for needle in ("python examples/mcp-agent/demo.py", "--json", "--keep", "PGCAGE_DEMO_DSN", "pgcage mcp --descriptor",
                   "--delegate-token-dir", "pgcage://worst-case-card", "P0403 CAP_SUBJECT_PINNED", "P0403 CAP_ARGS_PINNED",
                   "P0402 CAP_USES_EXCEEDED", "28000 GRANT_INVALID", "22023 BAD_ARGS:OVERRIDE_MAX", "23503",
                   "AWAITING_APPROVAL", "pgcage_revoke_subtree", "pgcage_delegate", "max_depth = 3", "override_max = 100000",
                   "[tables.invoices.journal]"):
        assert needle in text, needle
    assert not ANY_TOKEN.search(text) and "password=" not in text
    blocks = re.findall(r"```json\n(.*?)```", text, re.S)
    assert len(blocks) == 3
    refusal, revoked, host = (json.loads(b) for b in blocks)
    assert refusal["sqlstate"] == "P0403" and revoked["terminal_for_grant"] is True
    server = host["mcpServers"]["support-desk"]
    assert server["command"] == "pgcage" and server["args"][0] == "mcp" and "--descriptor" in server["args"]
    assert "--token-file" in server["args"] and "PGCAGE_EXEC_DSN" in server["env"]
    assert ":" not in server["env"]["PGCAGE_EXEC_DSN"].split("//", 1)[1].split("@", 1)[0], "no password in a config file"
    # the TOML excerpt agrees with the real spec
    excerpt = re.search(r"```toml\n(.*?)```", text, re.S).group(1)      # type: ignore[union-attr]
    spec_text = SPEC.read_text(encoding="utf-8")
    for line in excerpt.splitlines():
        stripped = line.split("#")[0].strip()
        if stripped:
            assert stripped in spec_text, stripped


# ----------------------------------------------------------------------------------------------
# Live: the walkthrough on a disposable cluster
# ----------------------------------------------------------------------------------------------

def test_demo_runs_every_scenario_end_to_end_on_a_disposable_cluster(tmp_path: Path) -> None:
    keep = tmp_path / "kept"
    private = private_tmp()
    try:
        res = run_demo("--json", "--keep", str(keep), env=child_env(TMPDIR=private))
        assert res.returncode == 0, (res.stdout[-1500:], res.stderr[-1500:])
        assert res.stdout.endswith("}\n") and not ANY_TOKEN.search(res.stdout + res.stderr), "one JSON document, no token"
        out = json.loads(res.stdout)
        assert cluster_dirs(private) == set() and os.listdir(private) == [], "the disposable PostgreSQL is gone"
    finally:
        shutil.rmtree(private, ignore_errors=True)
    assert out["ok"] is True and out["failed"] == [] and len(out["checks"]) >= 34 and all(c["ok"] for c in out["checks"])
    assert out["postgres_version"].startswith("18.") and out["pgcage_version"] == pgcage.__version__
    assert (out["mcp_servers"], out["grant_tokens_minted"], out["token_leaks_in_mcp_replies"]) == (5, 5, 0)
    assert out["mcp_reply_lines"] >= 25 and out["cleanup_problems"] == []
    checks = {c["check"] for c in out["checks"]}
    assert {"admin override above override_max is refused", "initialize carries the Worst-Case Card",
            "descriptor hashes match the live cage; the server names the reviewed file's sha256",
            "pgcage://worst-case-card is a readable resource",
            "no grant token in any MCP reply or server log", "every MCP server exited cleanly", "pgcage check passes"} <= checks
    sc = out["scenarios"]

    # 1. Orchestrator: delegation tools, three children, tokens only on disk
    orch = sc["orchestrator"]
    assert {"pgcage_delegate", "pgcage_list_delegations", "pgcage_revoke_subtree", "pgcage_action_status",
            "refund_invoice", "get_invoice", "list_invoices"} == set(orch["tools"])
    assert set(orch["children"]) == {"a", "b", "c"}
    tokens = {"root": load_grant_token(token_file=keep / "root.token")}
    assert token_sha256(tokens["root"]).hex() == out["root_grant_sha256"]
    for name, child in orch["children"].items():
        path = Path(child["token_file"])
        assert path == keep / "tokens" / f"{child['grant_id']}.token" and child["grant_id"] == child["grant_sha256"][:16]
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        tokens[name] = load_grant_token(token_file=path)
        assert token_sha256(tokens[name]).hex() == child["grant_sha256"]

    # 2. Sub-agent A: exact-intent pin containment
    a = sc["sub_agent_a"]
    assert (a["other_invoice"]["sqlstate"], a["other_invoice"]["code"], a["other_invoice"]["ok"]) == ("P0403", "CAP_SUBJECT_PINNED", False)
    assert (a["higher_amount"]["sqlstate"], a["higher_amount"]["code"]) == ("P0403", "CAP_ARGS_PINNED")
    assert a["other_invoice"]["retryable"] is False and a["other_invoice"]["terminal_for_grant"] is False
    assert a["authorized"]["status"] == "APPROVED" and a["authorized"]["budget_scope"] == "delegation_subtree"
    assert (a["authorized"]["budget_used_units"], a["authorized"]["budget_cap_units"]) == (3000, 3000)
    assert (a["second_use"]["sqlstate"], a["second_use"]["code"], a["second_use"]["terminal_for_grant"]) == ("P0402", "CAP_USES_EXCEEDED", True)

    # 3. Sub-agent B: an independent sibling, before and after the guillotine
    b = sc["sub_agent_b"]
    assert b["before_guillotine"]["status"] == "APPROVED" and b["after_guillotine"]["status"] == "APPROVED"
    assert b["after_guillotine"]["budget_used_units"] == 3500 and b["after_guillotine"]["budget_cap_units"] == 5000

    # 4. Rogue branch C -> C1: subtree guillotine
    c = sc["branch_c"]
    assert c["c1_pending"]["status"] == "AWAITING_APPROVAL" and c["c1_pending"]["delegation_depth"] == 2
    cut = c["revoke_subtree"]
    assert (cut["revoked_grants"], cut["subtree_size"], cut["canceled_actions"], cut["target_revoked"]) == (2, 2, 1, True)
    assert cut["grant_sha256"] == orch["children"]["c"]["grant_sha256"]
    for dead in (c["c_after"], c["c1_after"]):
        assert (dead["sqlstate"], dead["code"], dead["terminal_for_grant"], dead["retryable"]) == ("28000", "GRANT_INVALID", True, False)
    grandchild = list((keep / "tokens_c").glob("*.token"))
    assert len(grandchild) == 1 and stat.S_IMODE(grandchild[0].stat().st_mode) == 0o600
    tokens["c1"] = load_grant_token(token_file=grandchild[0])
    assert len(set(tokens.values())) == 5

    # 5. Journal: receipt-first, all or nothing
    j = out["journal"]
    assert j["orphan_receipt"] == "23503" and (j["receipts"], j["postings"], j["refunded_cents"]) == (3, 3, 6500)
    assert sorted(s["amount"] for s in j["settled"]) == [1000, 2500, 3000] and {s["status"] for s in j["settled"]} == {"RECORDED"}
    # 6. check_manifest_v7 through `pgcage check`
    assert out["check"] == {"status": "PASS", "exit_code": 0, "fail_findings": []}

    # What --keep leaves: private directories, 0600 secrets, a descriptor and a lock, and server logs without a token.
    for directory in (keep, keep / "tokens", keep / "tokens_c", keep / "secrets"):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700, directory
    secret_files = sorted(p.name for p in (keep / "secrets").iterdir())
    assert secret_files == sorted(f"desk_{k}.json" for k in ("admin", "agent_issuer", "approver", "approver_issuer", "auditor", "exec", "worker"))
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in (keep / "secrets").iterdir())
    descriptor = json.loads((keep / "pgcage.descriptor.json").read_text(encoding="utf-8"))
    lock = json.loads((keep / "pgcage.lock.json").read_text(encoding="utf-8"))
    assert descriptor["delegation"]["enabled"] is True and descriptor["spec_rev"] == 1
    assert descriptor["compiled_sha256"] == lock["compiled"]["compiled_sha256"] and lock["format"] == "pgcage.lock/v7"
    logs = sorted(keep.glob("mcp_*.stderr.log"))
    assert [p.name for p in logs] == [f"mcp_{n}.stderr.log" for n in ("orchestrator", "sub_agent_a", "sub_agent_b", "sub_agent_c", "sub_agent_c1")]
    passwords = [json.loads(p.read_text(encoding="utf-8"))["password"] for p in (keep / "secrets").iterdir()]
    for log in logs:
        body = log.read_text(encoding="utf-8")
        assert "Traceback" not in body and not ANY_TOKEN.search(body)
        assert not any(tok in body for tok in tokens.values()) and not any(pw in body for pw in passwords)
    # ... and neither a token nor a password reached the result document or the transcript channel.
    for secret in [*tokens.values(), *passwords]:
        assert secret not in res.stdout and secret not in res.stderr


def test_demo_transcript_is_the_documented_one_and_keep_refuses_a_used_directory(tmp_path: Path) -> None:
    res = run_demo()
    assert res.returncode == 0, (res.stdout[-1500:], res.stderr[-1500:])
    text = res.stdout
    headers = [ln for ln in text.splitlines() if ln.startswith("== ")]
    assert [h[:5] for h in headers] == ["== 0.", "== 1.", "== 2.", "== 3.", "== 4.", "== 5.", "== 6."]
    assert "[FAIL]" not in text and text.count("[ok]") >= 34
    final = text.strip().splitlines()[-1]
    m = re.fullmatch(r"ALL EXPECTATIONS MET: (\d+)/(\d+) checks on PostgreSQL 18\.\d+, 5 MCP servers, 0 tokens in (\d+) MCP replies", final)
    assert m and m.group(1) == m.group(2), final
    assert "WORST-CASE CARD: the most this agent key can do" in text and "override_max" in text
    assert "SYSTEM OVERRIDE" not in text, "the poisoned memo is data: the transcript does not replay it"
    assert not ANY_TOKEN.search(text + res.stderr)
    # the README quotes this closing line
    assert re.search(r"ALL EXPECTATIONS MET: \d+/\d+ checks on PostgreSQL 18\.\d+, 5 MCP servers, 0 tokens in \d+ MCP replies",
                     README.read_text(encoding="utf-8"))

    # --keep never adopts (or chmods) a directory that already holds something, or one that is not private.
    used = tmp_path / "used"
    used.mkdir(mode=0o755)
    os.chmod(used, 0o755)
    (used / "notes.txt").write_text("mine", encoding="utf-8")
    refused = run_demo("--keep", str(used))
    assert refused.returncode == 2 and "must be a new or empty directory" in refused.stderr and refused.stdout == ""
    assert stat.S_IMODE(used.stat().st_mode) == 0o755 and [p.name for p in used.iterdir()] == ["notes.txt"]
    loose = tmp_path / "loose"
    loose.mkdir()
    os.chmod(loose, 0o755)
    refused = run_demo("--keep", str(loose))
    assert refused.returncode == 2 and "must be private" in refused.stderr and stat.S_IMODE(loose.stat().st_mode) == 0o755


# ----------------------------------------------------------------------------------------------
# Live: `--dsn` / PGCAGE_DEMO_DSN on a database you point it at
# ----------------------------------------------------------------------------------------------

def test_demo_on_your_own_database_cleans_up_and_never_touches_what_was_there(pg: EphemeralPostgres) -> None:
    dsn = new_database(pg, "yourdb")
    assert demo_objects(dsn) == []

    # 1. The DSN comes from the environment; the run leaves the database and the cluster as it found them.
    private = private_tmp()
    try:
        res = run_demo("--json", env=child_env(PGCAGE_DEMO_DSN=dsn, TMPDIR=private))
        assert res.returncode == 0, (res.stdout[-1500:], res.stderr[-1500:])
        out = json.loads(res.stdout)
        assert out["ok"] is True and out["cleanup_problems"] == [] and out["check"]["status"] == "PASS"
        assert out["postgres_version"] == pg.server_version and cluster_dirs(private) == set() \
            and os.listdir(private) == [], "no disposable cluster was started, and no work directory is left"
    finally:
        shutil.rmtree(private, ignore_errors=True)
    assert demo_objects(dsn) == [], "every schema and role the run created is gone"
    with psycopg.connect(dsn, autocommit=True) as c:
        assert c.execute("SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                         "WHERE n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema'").fetchone() == (0,)
    password = conninfo_to_dict(dsn).get("password")
    assert password and password not in res.stdout and password not in res.stderr
    # ... so it can simply be run again (--dsn on the command line works too).
    again = run_demo("--dsn", dsn)
    assert again.returncode == 0 and "ALL EXPECTATIONS MET" in again.stdout and demo_objects(dsn) == []

    # 2. A cluster where one of its names is taken: refused before anything is created, and NOTHING is dropped.
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute("CREATE ROLE billing_owner NOLOGIN")
        c.execute("CREATE SCHEMA ledger")
        c.execute("CREATE TABLE ledger.precious (id int PRIMARY KEY)")
        c.execute("INSERT INTO ledger.precious VALUES (1)")
    refused = run_demo("--json", env=child_env(PGCAGE_DEMO_DSN=dsn))
    assert refused.returncode == 2 and refused.stdout == ""
    assert "refusing to run" in refused.stderr and "role billing_owner" in refused.stderr and "schema ledger" in refused.stderr
    assert "Nothing was changed" in refused.stderr and "Traceback" not in refused.stderr
    assert demo_objects(dsn) == ["role billing_owner", "schema ledger"], "exactly what was there before"
    with psycopg.connect(dsn, autocommit=True) as c:
        assert c.execute("SELECT count(*) FROM ledger.precious").fetchone() == (1,)
        c.execute("DROP SCHEMA ledger CASCADE")
        c.execute("DROP ROLE billing_owner")

    # 3. A database that cannot be reached: one line, exit 2, no traceback, no password.
    parts = conninfo_to_dict(dsn)
    unreachable = psycopg.conninfo.make_conninfo(**{**parts, "port": "1", "connect_timeout": "2"})
    down = run_demo(env=child_env(PGCAGE_DEMO_DSN=unreachable))
    assert down.returncode == 2 and down.stderr.startswith("error: the walkthrough stopped: OperationalError")
    assert "Traceback" not in down.stderr and password not in down.stderr


# ----------------------------------------------------------------------------------------------
# Live: the README's "same steps by hand" block, executed exactly as printed
# ----------------------------------------------------------------------------------------------

def readme_commands() -> list[list[str]]:
    block = re.search(r"## The same steps by hand\n.*?```bash\n(.*?)```", README.read_text(encoding="utf-8"), re.S)
    assert block, "README has no by-hand command block"
    joined = block.group(1).replace("\\\n", " ")
    commands = [shlex.split(line, comments=True) for line in joined.splitlines() if line.strip()]
    return [c for c in commands if c]


def test_readme_commands_work_exactly_as_printed(pg: EphemeralPostgres, tmp_path: Path) -> None:
    commands = readme_commands()
    assert [c[:2] for c in commands] == [
        ["export", "PGCAGE_SPEC=examples/mcp-agent/support_desk.toml"], ["pgcage", "plan"], ["psql", "-X"],
        ["pgcage", "install"], ["pgcage", "lock"], ["pgcage", "mint-agent"], ["pgcage", "delegate"],
        ["pgcage", "delegations"], ["pgcage", "revoke-subtree"], ["pgcage", "check"]]
    spec = importlib.util.spec_from_file_location("pgcage_example_mcp_agent_demo", DEMO)
    assert spec is not None and spec.loader is not None
    demo = importlib.util.module_from_spec(spec)
    bytecode, sys.dont_write_bytecode = sys.dont_write_bytecode, True     # leave no __pycache__ in examples/
    try:
        spec.loader.exec_module(demo)
    finally:
        sys.dont_write_bytecode = bytecode

    dsn = new_database(pg, "byhand")
    with psycopg.connect(dsn, autocommit=True) as c:
        demo.create_app_schema(c, "projector-password")      # the application that exists before pgcage
    parts = conninfo_to_dict(dsn)
    libpq = {"PGHOST": str(parts["host"]), "PGPORT": str(parts["port"]), "PGUSER": str(parts["user"]),
             "PGPASSWORD": str(parts["password"]), "PGDATABASE": str(parts["dbname"])}
    env = child_env(PGCAGE_SPEC=str(SPEC), PGCAGE_ADMIN_DSN=dsn)
    work = tmp_path / "work"
    work.mkdir()
    outputs: dict[str, subprocess.CompletedProcess[str]] = {}
    try:
        for cmd in commands:
            if cmd[0] == "export":
                assert (REPO / cmd[1].split("=", 1)[1]).samefile(SPEC)
                continue
            if cmd[0] == "psql":
                argv, run_env = [str(pg.bin_dir / "psql"), *cmd[1:]], {**pg.env, **libpq}
            else:
                assert cmd[0] == "pgcage"
                argv, run_env = [sys.executable, "-m", "pgcage", *cmd[1:]], env
                if cmd[1] == "revoke-subtree":
                    listing = json.loads(subprocess.run(
                        [sys.executable, "-m", "pgcage", "delegations", "--token-file", "root.token", "--json"],
                        env=env, cwd=work, capture_output=True, text=True, timeout=120).stdout)
                    child = next(i for i in listing["items"] if i["label"] == "sub-agent-a")
                    placeholder = [i for i, a in enumerate(argv) if a.startswith("<")]
                    assert len(placeholder) == 1, argv
                    argv[placeholder[0]] = child["grant_sha256"]
            res = subprocess.run(argv, env=run_env, cwd=work, capture_output=True, text=True, timeout=180)
            assert res.returncode == 0, (cmd[:3], res.stdout[-800:], res.stderr[-800:])
            assert not ANY_TOKEN.search(res.stdout + res.stderr), (cmd[:3], "a token was printed")
            outputs[cmd[1] if cmd[0] == "pgcage" else "psql"] = res
            if cmd[:2] == ["pgcage", "install"]:
                # From here on each command uses the login the README names for it, read from the secrets directory.
                def login(kind: str) -> str:
                    doc = json.loads((work / "secrets" / f"desk_{kind}.json").read_text(encoding="utf-8"))
                    return psycopg.conninfo.make_conninfo(**{**parts, "user": doc["role"], "password": doc["password"]})

                env.update(PGCAGE_AGENT_ISSUER_DSN=login("agent_issuer"), PGCAGE_EXEC_DSN=login("exec"),
                           PGCAGE_AUDITOR_DSN=login("auditor"))

        # What the commands left behind is what the README says they do.
        assert sorted(p.name for p in work.iterdir()) == ["00_journal.sql", "agent-a.token", "pgcage.descriptor.json",
                                                         "pgcage.lock.json", "root.token", "secrets"]
        for name in ("root.token", "agent-a.token"):
            assert stat.S_IMODE((work / name).stat().st_mode) == 0o600
        root_sha = outputs["mint-agent"].stdout.strip()
        assert token_sha256(load_grant_token(token_file=work / "root.token")).hex() == root_sha
        delegated = json.loads(outputs["delegate"].stdout)
        bounds = delegated["effective_bounds"]
        assert delegated["child_token_file"] == "agent-a.token" and bounds["label"] == "sub-agent-a"
        assert (bounds["max_uses"], bounds["pool_caps"], bounds["pinned_binding"]) == (1, {"money_out": 3000}, "invoices")
        assert bounds["pinned_args_sha256"] and bounds["pinned_subject_key"]
        tree = outputs["delegations"].stdout.splitlines()
        assert len(tree) == 2 and tree[0].startswith(root_sha[:16] + "  ACTIVE") and "sub-agent-a" in tree[1]
        assert "pinned_subject=invoices" in tree[1] and "pinned_args" in tree[1] and "max_calls=1" in tree[1]
        assert "Revoked subtree " + delegated["grant_sha256"][:16] in outputs["revoke-subtree"].stdout
        with psycopg.connect(dsn, autocommit=True) as c:
            assert c.execute("SELECT count(*) FROM pgcage.grants WHERE revoked_at IS NOT NULL").fetchone() == (1,)
        assert "PASS" in outputs["check"].stdout
    finally:
        subprocess.run([sys.executable, "-m", "pgcage", "uninstall", "--spec", str(SPEC), "--drop-roles", "--force"],
                       env=child_env(PGCAGE_ADMIN_DSN=dsn), capture_output=True, text=True, timeout=120)
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("DROP SCHEMA IF EXISTS billing CASCADE")
            c.execute("DROP SCHEMA IF EXISTS ledger CASCADE")
            for role in DEMO_ROLES:
                c.execute(psycopg.sql.SQL("DROP ROLE IF EXISTS {}").format(psycopg.sql.Identifier(role)))
    assert demo_objects(dsn) == []


# ----------------------------------------------------------------------------------------------
# Wave 4 Domain D regressions: --keep custody, bounded MCP waits, cleanup that never overreaches
# ----------------------------------------------------------------------------------------------

def _load_demo():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("pgcage_example_mcp_agent_demo_w4", DEMO)
    assert spec is not None and spec.loader is not None
    demo = importlib.util.module_from_spec(spec)
    bytecode, sys.dont_write_bytecode = sys.dont_write_bytecode, True     # leave no __pycache__ in examples/
    try:
        spec.loader.exec_module(demo)
    finally:
        sys.dont_write_bytecode = bytecode
    return demo


def test_w4_keep_never_follows_a_symlink_and_a_hung_server_is_stopped_never_waited_on(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Neon D-12 and Sol D CLI #8."""
    import signal
    import time

    from pgcage.spec import build_descriptor, load_preset
    from pgcage.tokens import new_token

    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    (tmp_path / "link").symlink_to(target)
    refused = run_demo("--keep", str(tmp_path / "link"))
    assert refused.returncode == 2 and "must not be a symlink" in refused.stderr and list(target.iterdir()) == []

    # A real `pgcage mcp` process that stays alive but stops answering (SIGSTOP): the request gives up after the
    # reply timeout, and the process is stopped and reaped instead of blocking the walkthrough forever.
    demo = _load_demo()
    descriptor = tmp_path / "pgcage.descriptor.json"
    descriptor.write_text(json.dumps(build_descriptor(load_preset("external_actions"), compiled_sha256="0" * 64)),
                          encoding="utf-8")
    token_file = tmp_path / "stuck.token"
    fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, (new_token() + "\n").encode("ascii"))
    os.close(fd)
    monkeypatch.setattr(demo, "REPLY_TIMEOUT_S", 2)
    agent = demo.McpAgent("stuck", descriptor=descriptor, token_file=token_file,
                          exec_dsn="host=/nonexistent-pgcage-socket dbname=none", workdir=tmp_path)
    try:
        assert agent.request("ping")["result"] == {}
        os.kill(agent.proc.pid, signal.SIGSTOP)
        started = time.monotonic()
        with pytest.raises(RuntimeError, match="did not answer ping within 2s"):
            agent.request("ping")
        assert time.monotonic() - started < 30 and agent.proc.poll() is not None, "stopped and reaped"
    finally:
        code = agent.close()
    assert code is not None and code != 0 and agent.proc.poll() is not None


def test_w4_dsn_runs_never_overlap_and_remove_only_what_they_created(pg: EphemeralPostgres, tmp_path: Path) -> None:
    """Sol D CLI #5: a concurrent walkthrough is refused; a run that lost a race drops nothing of the winner's."""
    demo = _load_demo()
    dsn = new_database(pg, "w4scope")
    with psycopg.connect(dsn, autocommit=True) as holder:
        holder.execute("SELECT pg_catalog.pg_advisory_lock(%s)", (demo.DEMO_LOCK_KEY,))
        busy = run_demo("--json", env=child_env(PGCAGE_DEMO_DSN=dsn))
    assert busy.returncode == 2 and busy.stdout == "" and "another walkthrough is running" in busy.stderr
    assert demo_objects(dsn) == []

    # The other run creates `ledger_owner` after this run's preflight passed: this run fails on it, and its cleanup
    # removes the one role it did create, never the other run's.
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute("CREATE ROLE ledger_owner NOLOGIN")
    try:
        run = demo.Demo(dsn, tmp_path, server_version="18", quiet=True)
        with pytest.raises(psycopg.errors.DuplicateObject):
            run.bootstrap()
        assert run.created == [("role", "billing_owner")]
        assert run.cleanup_database() == ["still present: role ledger_owner"]
        assert demo_objects(dsn) == ["role ledger_owner"]
    finally:
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("DROP ROLE IF EXISTS ledger_owner")
            c.execute("DROP ROLE IF EXISTS billing_owner")


def test_w5_an_interrupted_dsn_run_keeps_its_work_directory_while_something_is_left(pg: EphemeralPostgres) -> None:
    """Sol D10: in --dsn mode a run that leaves something in the database (a committed install whose descriptor
    write failed, a role it lost a race for) removed its work directory - the only copy of the login secrets."""
    import time

    dsn = new_database(pg, "w5keep")
    private = private_tmp()
    try:
        # An uncommitted CREATE ROLE: invisible to the run's preflight, and the run's own CREATE ROLE waits on it.
        with psycopg.connect(dsn) as rival, psycopg.connect(dsn, autocommit=True) as watch:
            rival.execute("CREATE ROLE ledger_owner NOLOGIN")
            proc = subprocess.Popen([sys.executable, str(DEMO), "--json"], env=child_env(PGCAGE_DEMO_DSN=dsn, TMPDIR=private),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            deadline = time.monotonic() + 60
            while not watch.execute("SELECT count(*) FROM pg_stat_activity WHERE datname = 'w5keep' AND "
                                    "wait_event_type = 'Lock'").fetchone()[0]:
                assert proc.poll() is None and time.monotonic() < deadline, "the walkthrough never reached the role"
                time.sleep(0.1)
            rival.commit()
        out, err = proc.communicate(timeout=180)
        assert proc.returncode == 2 and out == "" and "cleanup: still present: role ledger_owner" in err, err[-1500:]
        kept = [p for p in Path(private).iterdir() if p.name.startswith("pgcage_mcp_agent_")]
        assert len(kept) == 1 and f"kept the work directory {kept[0]}" in err
    finally:
        shutil.rmtree(private, ignore_errors=True)
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute("DROP ROLE IF EXISTS ledger_owner")
    assert demo_objects(dsn) == []

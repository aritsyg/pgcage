"""Live PG 18.7 tests for the reusable GitHub Action (`action.yml` + `gha_runner.py`)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import psycopg
import pytest

from pgcage.compiler import compile_spec, introspect_spec_tables
from pgcage.gha_runner import run_from_env
from pgcage.installer import LoginPasswords, install_v5
from pgcage.pg_harness import create_ephemeral_pg
from pgcage.spec import load_preset, preset_toml_text
from pgcage.v5_manifest import capture_manifest_v7

REPO_ROOT = Path(__file__).resolve().parents[1]


def _parse_gh_output(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


@pytest.mark.needs_pg
def test_gha_runner_check_pass_then_drift_fail_and_audit_mode(tmp_path: Path) -> None:
    spec = load_preset("orders_refunds")
    spec_file = tmp_path / "pgcage.toml"
    spec_file.write_text(preset_toml_text("orders_refunds"), encoding="utf-8")
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as su:
            su.execute("CREATE DATABASE gha_db")
            su.execute("CREATE ROLE app_owner LOGIN PASSWORD 'app_pw'")
        su_dsn = pg.superuser_dsn("gha_db")
        with psycopg.connect(su_dsn, autocommit=True) as c:
            c.execute("""
                CREATE TABLE public.orders (
                    id bigserial PRIMARY KEY,
                    tenant_id text NOT NULL,
                    customer_email text NOT NULL,
                    total_cents bigint NOT NULL,
                    refunded_cents bigint NOT NULL DEFAULT 0,
                    status text NOT NULL,
                    updated_at timestamptz NOT NULL DEFAULT now()
                );
                ALTER TABLE public.orders OWNER TO app_owner;
            """)
        comp = compile_spec(spec, table_info=introspect_spec_tables(su_dsn, spec))
        pw = LoginPasswords.generate()
        install_v5(su_dsn, comp, pw)
        auditor_dsn = pg.dsn(comp.roles.auditor, pw.auditor, "gha_db")

        lock_file = tmp_path / "pgcage.lock.json"
        lock_file.write_text(json.dumps(capture_manifest_v7(auditor_dsn, spec), indent=2), encoding="utf-8")

        # 1. Clean check inheriting job-level PGCAGE_AUDITOR_DSN when INPUT_DSN is empty -> exit 0
        gh_out = tmp_path / "gh_out_pass.txt"
        gh_sum = tmp_path / "gh_sum_pass.md"
        rep_json = tmp_path / "out" / "check-pass.json"
        rc = run_from_env({
            "INPUT_MODE": "check",
            "INPUT_DSN": "",
            "PGCAGE_AUDITOR_DSN": auditor_dsn,
            "INPUT_LOCK_FILE": str(lock_file),
            "INPUT_SPEC_FILE": str(spec_file),
            "INPUT_JSON_OUT": str(rep_json),
            "GITHUB_OUTPUT": str(gh_out),
            "GITHUB_STEP_SUMMARY": str(gh_sum),
        })
        assert rc == 0
        outputs = _parse_gh_output(gh_out)
        assert outputs["passed"] == "true"
        assert outputs["hard-failures"] == "0"
        assert Path(outputs["report-path"]).is_file()
        summary = gh_sum.read_text(encoding="utf-8")
        assert "PASS" in summary
        assert pw.auditor not in summary
        assert pw.auditor not in rep_json.read_text(encoding="utf-8")

        # 2. Hostile migration -> exit 1, passed=false, hard-failures > 0
        with psycopg.connect(pg.dsn("app_owner", "app_pw", "gha_db"), autocommit=True) as conn:
            conn.execute("GRANT SELECT ON public.orders TO PUBLIC")
        gh_out2 = tmp_path / "gh_out_fail.txt"
        gh_sum2 = tmp_path / "gh_sum_fail.md"
        rep_json2 = tmp_path / "out" / "check-fail.json"
        rc2 = run_from_env({
            "INPUT_MODE": "check",
            "INPUT_DSN": auditor_dsn,
            "INPUT_LOCK_FILE": str(lock_file),
            "INPUT_SPEC_FILE": str(spec_file),
            "INPUT_JSON_OUT": str(rep_json2),
            "GITHUB_OUTPUT": str(gh_out2),
            "GITHUB_STEP_SUMMARY": str(gh_sum2),
        })
        assert rc2 == 1
        outputs2 = _parse_gh_output(gh_out2)
        assert outputs2["passed"] == "false"
        assert int(outputs2["hard-failures"]) >= 1
        sum2 = gh_sum2.read_text(encoding="utf-8")
        assert "FAIL" in sum2

        # 3. Audit mode: A2 summary is human-readable (no raw Python dict repr) AND rendered
        #    untrusted role/schema strings are HTML-escaped (no raw <script> or Markdown image!)
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as su:
            su.execute("CREATE DATABASE gha_audit_db")
        audit_dsn = pg.superuser_dsn("gha_audit_db")
        with psycopg.connect(audit_dsn, autocommit=True) as conn:
            conn.execute('CREATE SCHEMA "pipe|schema<script>"')
            conn.execute('CREATE TABLE "pipe|schema<script>".items (id int)')
            conn.execute("CREATE FUNCTION public.unsafe_definer() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$")
        gh_out3 = tmp_path / "gh_out_audit.txt"
        gh_sum3 = tmp_path / "gh_sum_audit.md"
        rep_json3 = tmp_path / "out" / "audit.json"
        rc3 = run_from_env({
            "INPUT_MODE": "audit",
            "INPUT_DSN": audit_dsn,
            "INPUT_ROLES": "anon, ![img](https://evil.example/x)<script>alert(1)</script>",
            "INPUT_JSON_OUT": str(rep_json3),
            "GITHUB_OUTPUT": str(gh_out3),
            "GITHUB_STEP_SUMMARY": str(gh_sum3),
        })
        assert rc3 == 0
        outputs3 = _parse_gh_output(gh_out3)
        assert outputs3["passed"] == "true"
        assert outputs3["hard-failures"] == "0"
        sum3 = gh_sum3.read_text(encoding="utf-8")
        assert "<script>" not in sum3
        assert "&lt;script&gt;" in sum3
        # A2 summary must NOT dump Python dict repr like "{'select':"
        assert "{'select':" not in sum3
        assert "PUBLIC: SELECT" in sum3
        # A3 unsafe SECURITY DEFINER must appear in rendered Key Findings!
        assert "Unsafe SECURITY DEFINER (1)" in sum3
        assert "unsafe_definer" in sum3


def test_gha_runner_sanitizes_bad_dsn_password_malformed_lock_and_multiline_paths(tmp_path: Path) -> None:
    # 1. Malformed URI with embedded password must NOT leak password or traceback
    secret_pw = "SuperSecretDSNPassword_999"
    env = os.environ.copy()
    env.update({
        "INPUT_MODE": "audit",
        "INPUT_DSN": f"postgresql://user:{secret_pw}@127.0.0.1:1/nonexistent_db?connect_timeout=1",
        "INPUT_JSON_OUT": str(tmp_path / "r.json"),
    })
    proc = subprocess.run(
        [sys.executable, "-I", "-m", "pgcage.gha_runner"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 2
    assert secret_pw not in proc.stdout and secret_pw not in proc.stderr
    assert "Traceback" not in proc.stderr
    assert "::error::pgcage-action:" in proc.stderr

    # 2. Non-object JSON lock file or malformed nested state section -> clean exit 2
    bad_lock = tmp_path / "bad_lock.json"
    bad_lock.write_text("[1, 2, 3]", encoding="utf-8")
    assert run_from_env({
        "INPUT_MODE": "check",
        "INPUT_DSN": "postgresql://u:p@127.0.0.1:1/db",
        "INPUT_LOCK_FILE": str(bad_lock),
        "INPUT_JSON_OUT": str(tmp_path / "out.json"),
    }) == 2
    bad_nested = tmp_path / "bad_nested.json"
    bad_nested.write_text(json.dumps({"target": {}, "state": {"constraints": []}}), encoding="utf-8")
    assert run_from_env({
        "INPUT_MODE": "check",
        "INPUT_DSN": "postgresql://u:p@127.0.0.1:1/db",
        "INPUT_LOCK_FILE": str(bad_nested),
        "INPUT_JSON_OUT": str(tmp_path / "out.json"),
    }) == 2

    # 3. Multiline json-out / lock-file rejected BEFORE touching filesystem
    rc_nl = run_from_env({
        "INPUT_MODE": "audit",
        "INPUT_DSN": "postgresql://u:p@127.0.0.1:1/db",
        "INPUT_JSON_OUT": "foo.json\npassed=true",
    })
    assert rc_nl == 2


def test_action_yml_uses_isolated_python_and_zero_shell_expression_injection() -> None:
    text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    in_run = False
    run_indent = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        indent = len(line) - len(stripped)
        if re.match(r"run:\s*\|", stripped):
            in_run = True
            run_indent = indent
            continue
        if in_run:
            if stripped and indent <= run_indent:
                in_run = False
            else:
                assert "${{" not in line, f"action.yml:{lineno} interpolates GHA expression inside run block: {line}"
    assert "python3 -I -m venv" in text
    assert "-I -m pip install" in text
    assert "-I -m pgcage.gha_runner" in text
    assert "mktemp -d" in text
    assert "INPUT_DSN:" in text
    assert "PGCAGE_AUDITOR_DSN:" not in text  # must not clobber job-level PGCAGE_AUDITOR_DSN
    assert "PGCAGE_ADMIN_DSN:" not in text  # must not clobber job-level PGCAGE_ADMIN_DSN
    assert (REPO_ROOT / ".github" / "workflows" / "pgcage-check.yml").is_file()
    assert (REPO_ROOT / ".forgejo" / "workflows" / "pgcage.yml").is_file()

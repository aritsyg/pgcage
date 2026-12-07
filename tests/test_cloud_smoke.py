"""Tests for `pgcage cloud-smoke` (Managed Cloud Postgres Smoke Runner) and PyPI Trusted Publishing."""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from pgcage import cli as pgcage_cli
from pgcage import cloud_smoke
from pgcage.cloud_smoke import (
    FORMAT_CLOUD_SMOKE,
    _detect_provider,
    _preflight_blockers,
    _validate_prefix,
    probe_cloud_posture,
    render_cloud_smoke_markdown,
    run_cloud_smoke,
)
from pgcage.verifier import logical_verify_cluster

REPO_ROOT = Path(__file__).resolve().parents[1]


# ==============================================================================================
# 1. Offline unit & contract tests
# ==============================================================================================


def test_cloud_smoke_prefix_validation() -> None:
    auto = _validate_prefix(None)
    assert re.fullmatch(r"^smk[0-9a-f]{6}$", auto)
    assert _validate_prefix("smk_rds1") == "smk_rds1"
    for bad in ("", "pg_bad", "PGCAGE", "1abc", "a", "a" * 25, "bad-prefix", "bad;drop"):
        with pytest.raises(ValueError, match="invalid --prefix"):
            _validate_prefix(bad)


def test_cloud_smoke_provider_detection_and_preflight_blockers() -> None:
    class _DummyConn:
        pass

    dummy: Any = _DummyConn()
    assert _detect_provider(
        dummy, present_roles={"rds_superuser"}, aurora_proc_exists=True, aurora_version="17.2.0",
        neon_timeline_id=None, rds_extensions=None,
    )[0] == "aws-aurora"
    assert _detect_provider(
        dummy, present_roles={"rds_superuser"}, aurora_proc_exists=False, aurora_version=None,
        neon_timeline_id=None, rds_extensions="aurora_stat_utils,pg_stat_statements",
    )[0] == "aws-aurora"
    assert _detect_provider(
        dummy, present_roles={"rds_superuser", "rds_iam"}, aurora_proc_exists=False, aurora_version=None,
        neon_timeline_id=None, rds_extensions=None,
    )[0] == "aws-rds"
    assert _detect_provider(
        dummy, present_roles={"neon_superuser"}, aurora_proc_exists=False, aurora_version=None,
        neon_timeline_id="abc123", rds_extensions=None,
    )[0] == "neon"
    assert _detect_provider(
        dummy, present_roles={"supabase_admin", "authenticator"}, aurora_proc_exists=False, aurora_version=None,
        neon_timeline_id=None, rds_extensions=None,
    )[0] == "supabase"
    assert _detect_provider(
        dummy, present_roles={"cloudsqlsuperuser"}, aurora_proc_exists=False, aurora_version=None,
        neon_timeline_id=None, rds_extensions=None,
    )[0] == "gcp-cloudsql"
    assert _detect_provider(
        dummy, present_roles={"azure_pg_admin"}, aurora_proc_exists=False, aurora_version=None,
        neon_timeline_id=None, rds_extensions=None,
    )[0] == "azure"
    assert _detect_provider(
        dummy, present_roles=set(), aurora_proc_exists=False, aurora_version=None,
        neon_timeline_id=None, rds_extensions=None,
    )[0] == "self-hosted"

    # Healthy posture produces zero blockers
    healthy = {
        "database": "appdb",
        "server_version": "18.7",
        "pg_major": 18,
        "existing_pgcage_schema": False,
        "in_recovery": False,
        "rolsuper": False,
        "rolcreaterole": True,
        "can_create_schema": True,
        "pg_control_system": {"accessible": True},
        "pooler_probe": {"session_mode_ok": True},
    }
    assert _preflight_blockers(healthy) == []

    # Every hard blocker is reported cleanly
    for patch, needle in (
        ({"existing_pgcage_schema": True}, "already contains schema 'pgcage'"),
        ({"in_recovery": True}, "in recovery"),
        ({"pg_major": 16, "server_version": "16.4"}, "PostgreSQL 17+"),
        ({"rolsuper": False, "rolcreaterole": False}, "lacks CREATEROLE"),
        ({"can_create_schema": False}, "lacks CREATE privilege"),
        ({"pg_control_system": {"accessible": False}}, "pg_control_system()"),
        ({"pooler_probe": {"session_mode_ok": False}}, "transaction-mode pooler"),
    ):
        blockers = _preflight_blockers({**healthy, **patch})
        assert any(needle in b for b in blockers), (patch, blockers)


def test_cloud_smoke_markdown_rendering_and_cli_help() -> None:
    sample = {
        "format": FORMAT_CLOUD_SMOKE,
        "pgcage_version": "0.7.0",
        "ok": True,
        "provider": "aws-rds",
        "prefix": "smk1234",
        "smoke_schema": "pgcage_smoke_abcd1234",
        "wall_ms": 412.5,
        "posture": {
            "provider": "aws-rds",
            "server_version": "17.4",
            "pg_major": 17,
            "installer_mode": "createrole",
            "rolsuper": False,
            "rolcreaterole": True,
            "rolbypassrls": False,
            "member_of_platform_roles": ["rds_superuser"],
            "wal_level": "logical",
            "pg_control_system": {"accessible": True},
            "pooler_probe": {"pooler_detected": False, "session_mode_ok": True},
        },
        "steps": [
            {
                "id": "stage1_try",
                "stage": "Stage 1",
                "name": "Read-only `try` (`xid_assigned=false`)",
                "status": "PASS",
                "elapsed_ms": 42.1,
                "note": "xid_assigned=false | safe\n::error::inject",
            },
        ],
        "cleanup": {"skipped_keep_on_fail": False, "clean": True},
    }
    md = render_cloud_smoke_markdown(sample)
    assert "### Cloud Smoke Report — `aws-rds` (PASS)" in md
    assert "| Stage | Check | Status | Latency (ms) | Notes |" in md
    assert "**PASS**" in md
    assert "\\|" in md  # pipe escaped inside table cell
    assert "\n::error::" not in md  # no workflow command injection

    with pytest.raises(SystemExit) as ei:
        pgcage_cli.main(["cloud-smoke", "--help"])
    assert ei.value.code == 0


def test_release_workflow_and_packaging_metadata() -> None:
    wf_path = REPO_ROOT / ".github" / "workflows" / "release.yml"
    assert wf_path.is_file(), "missing .github/workflows/release.yml"
    wf = wf_path.read_text(encoding="utf-8")

    # Tag trigger + strict OIDC Trusted Publishing (zero static PyPI secrets)
    assert '"v*.*.*"' in wf
    assert "permissions:\n  contents: read" in wf
    assert "id-token: write" in wf
    assert "environment:\n      name: pypi" in wf
    assert "uses: pypa/gh-action-pypi-publish@release/v1" in wf
    for forbidden in ("PYPI_API_TOKEN", "PYPI_TOKEN", "TWINE_PASSWORD", "secrets.PYPI", "pull_request_target"):
        assert forbidden not in wf, forbidden

    # Verification gates before publish
    for required in (
        "uv sync --locked",
        "uv run --locked ruff check src tests examples/ci",
        'uv run --locked pytest -q -m "not needs_pg"',
        'uv build --out-dir "$CI_HOME/dist"',
        "wheel-venv/bin/pgcage --version",
        "wheel-venv/bin/pgcage cloud-smoke --help",
        "License-Expression: Apache-2.0",
        "persist-credentials: false",
    ):
        assert required in wf, required

    # Third-party actions are pinned to commit SHAs (except the requested pypa release/v1 publisher)
    uses = re.findall(r"^\s+(?:- )?uses:\s*(\S+)", wf, re.M)
    assert "pypa/gh-action-pypi-publish@release/v1" in uses
    for ref in uses:
        if ref == "pypa/gh-action-pypi-publish@release/v1":
            continue
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), f"unpinned action ref: {ref}"

    # Packaging metadata in pyproject.toml
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    proj = pyproject["project"]
    assert proj["readme"] == "README.md"
    assert proj["license"] == "Apache-2.0"
    assert proj["license-files"] == ["LICENSE"]
    assert {"postgresql", "ai-agents", "mcp"} <= set(proj["keywords"])
    assert "Typing :: Typed" in proj["classifiers"]
    assert {"Homepage", "Repository", "Documentation", "Issues", "Security"} <= set(proj["urls"])
    # Core runtime deps remain strictly psycopg[binary] + rich
    assert sorted(proj["dependencies"]) == ["psycopg[binary]>=3.2.0", "rich>=13.7.0"]


# ==============================================================================================
# 2. Live PostgreSQL 18.7 tests (non-superuser CREATEROLE cloud emulation)
# ==============================================================================================


@pytest.mark.needs_pg
def test_cloud_smoke_live_nonsuper_createrole_cloud_emulation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Full live PG 18.7 cloud emulation: non-superuser CREATEROLE + NOBYPASSRLS + rds_superuser marker.

    Verifies the complete Stage 1 -> Stage 2 -> Stage 3 -> teardown lifecycle via `pgcage cloud-smoke`,
    confirms zero secret leakage, untouched user tables, and zero leftover roles/schemas.
    """
    secret_pw = "CloudSmokeSecretPw_98765"
    with logical_verify_cluster() as pg:
        su_pg = pg.dsn(dbname="postgres")
        with psycopg.connect(su_pg, autocommit=True) as c:
            # Emulate managed cloud platform role + non-superuser CREATEROLE owner (RDS/Neon/Supabase posture)
            c.execute("CREATE ROLE rds_superuser NOLOGIN NOSUPERUSER NOBYPASSRLS")
            c.execute(
                f"CREATE ROLE cloud_owner LOGIN NOSUPERUSER CREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS "
                f"PASSWORD '{secret_pw}'"
            )
            c.execute("GRANT rds_superuser TO cloud_owner")
            c.execute("CREATE DATABASE cloud_smoke_db OWNER cloud_owner")

        su_app = pg.dsn(dbname="cloud_smoke_db")
        with psycopg.connect(su_app, autocommit=True) as c:
            c.execute("ALTER SCHEMA public OWNER TO cloud_owner")

        base_params = conninfo_to_dict(su_app)
        cloud_dsn = make_conninfo(**{**base_params, "user": "cloud_owner", "password": secret_pw})

        # Create a pre-existing user table that cloud-smoke MUST NEVER touch
        with psycopg.connect(cloud_dsn, autocommit=True) as c:
            assert c.execute(
                "SELECT rolsuper, rolcreaterole, rolbypassrls FROM pg_catalog.pg_roles WHERE rolname = current_user"
            ).fetchone() == (False, True, False)
            c.execute("CREATE TABLE public.user_orders (id bigint PRIMARY KEY, label text NOT NULL, total_cents bigint NOT NULL)")
            c.execute("INSERT INTO public.user_orders VALUES (1, 'untouched-order', 4200)")

        json_out = tmp_path / "cloud_smoke_report.json"
        md_out = tmp_path / "cloud_smoke_report.md"

        with pytest.raises(SystemExit) as ei:
            pgcage_cli.main([
                "cloud-smoke",
                "--dsn", cloud_dsn,
                "--prefix", "smkrds",
                "--json",
                "--json-out", str(json_out),
                "--markdown-out", str(md_out),
            ])
        assert ei.value.code == 0

        captured = capsys.readouterr()
        assert secret_pw not in captured.out and secret_pw not in captured.err
        assert secret_pw not in json_out.read_text(encoding="utf-8")
        assert secret_pw not in md_out.read_text(encoding="utf-8")

        report = json.loads(captured.out)
        assert report["format"] == FORMAT_CLOUD_SMOKE
        assert report["ok"] is True
        assert report["provider"] == "aws-rds"
        assert report["prefix"] == "smkrds"
        assert report["smoke_schema"].startswith("pgcage_smoke_")

        posture = report["posture"]
        assert posture["rolsuper"] is False
        assert posture["rolcreaterole"] is True
        assert posture["rolbypassrls"] is False
        assert posture["installer_mode"] == "createrole"
        assert posture["pg_major"] >= 17
        assert posture["pg_control_system"]["accessible"] is True
        assert posture["wal_level"] is not None
        assert posture["pooler_probe"]["session_mode_ok"] is True
        assert "rds_superuser" in posture["member_of_platform_roles"]

        by_id = {s["id"]: s for s in report["steps"]}
        expected_steps = [
            "posture_probe",
            "setup_disposable_schema",
            "stage1_try",
            "stage2_phantom_up",
            "stage2_draft_and_commit_refusal",
            "stage2_propose",
            "stage2_approve_and_apply",
            "stage2_drift_safe_undo",
            "stage3_promote",
            "teardown_and_zero_leftovers",
        ]
        assert [s["id"] for s in report["steps"]] == expected_steps
        for sid in expected_steps:
            assert by_id[sid]["status"] == "PASS", by_id[sid]

        assert by_id["stage1_try"]["detail"]["xid_assigned"] is False
        assert by_id["stage1_try"]["detail"]["read_only"] is True
        assert by_id["stage2_phantom_up"]["detail"]["topology"] == "cloud"
        assert by_id["stage2_phantom_up"]["detail"]["manifest_status"] == "PASS"
        assert by_id["stage2_draft_and_commit_refusal"]["detail"]["commit_sqlstate"] == "25P99"
        assert by_id["stage2_draft_and_commit_refusal"]["detail"]["commit_refused"] is True
        assert by_id["stage2_draft_and_commit_refusal"]["detail"]["pii_masked"] is True
        assert by_id["stage2_draft_and_commit_refusal"]["detail"]["lingering_write_locks"] == 0
        assert by_id["stage2_approve_and_apply"]["detail"]["credit_cents_after"] == 12500
        assert by_id["stage2_drift_safe_undo"]["detail"]["credit_cents_after"] == 10000
        assert by_id["stage3_promote"]["detail"]["observed_cents_delta"] == 2500
        assert by_id["stage3_promote"]["detail"]["delegation_enabled"] is True

        assert report["cleanup"]["clean"] is True
        assert report["cleanup"]["uninstalled"] is True
        assert report["cleanup"]["schema_dropped"] is True
        assert report["cleanup"]["leftover_roles"] == []
        assert report["cleanup"]["leftover_schemas"] == []

        md_text = md_out.read_text(encoding="utf-8")
        assert "### Cloud Smoke Report — `aws-rds` (PASS)" in md_text
        assert "SQLSTATE 25P99" in md_text
        assert "0 leftover roles, 0 leftover schemas" in md_text

        # Confirm user table is untouched and zero smoke/cage roles or schemas remain in PG!
        with psycopg.connect(su_app, autocommit=True) as c:
            assert c.execute("SELECT id, label, total_cents FROM public.user_orders").fetchall() == [
                (1, "untouched-order", 4200)
            ]
            # Zero triggers attached to user table
            user_trigs = c.execute(
                "SELECT count(*) FROM pg_catalog.pg_trigger t "
                "JOIN pg_catalog.pg_class r ON r.oid = t.tgrelid "
                "WHERE r.relname = 'user_orders' AND NOT t.tgisinternal"
            ).fetchone()[0]
            assert user_trigs == 0
            assert c.execute("SELECT rolname FROM pg_catalog.pg_roles WHERE rolname LIKE 'smkrds_%'").fetchall() == []
            assert c.execute(
                "SELECT nspname FROM pg_catalog.pg_namespace "
                "WHERE nspname IN ('pgcage', 'pgcage_api', 'agent_api') OR nspname LIKE 'pgcage_smoke_%'"
            ).fetchall() == []


@pytest.mark.needs_pg
def test_cloud_smoke_live_neon_posture_preflight_guards_and_keep_on_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Neon posture detection, non-CREATEROLE & existing-cage preflight refusal, and --keep-on-fail."""
    with logical_verify_cluster() as pg:
        su_pg = pg.dsn(dbname="postgres")
        with psycopg.connect(su_pg, autocommit=True) as c:
            c.execute("CREATE ROLE neon_superuser NOLOGIN NOSUPERUSER")
            c.execute("CREATE ROLE neon_owner LOGIN NOSUPERUSER CREATEROLE NOBYPASSRLS PASSWORD 'neon_pw'")
            c.execute("GRANT neon_superuser TO neon_owner")
            c.execute("CREATE ROLE plain_user LOGIN NOSUPERUSER NOCREATEROLE NOBYPASSRLS PASSWORD 'plain_pw'")
            c.execute("CREATE DATABASE neon_db OWNER neon_owner")
            c.execute("GRANT CONNECT ON DATABASE neon_db TO plain_user")

        su_neon = pg.dsn(dbname="neon_db")
        base_params = conninfo_to_dict(su_neon)
        neon_dsn = make_conninfo(**{**base_params, "user": "neon_owner", "password": "neon_pw"})
        plain_dsn = make_conninfo(**{**base_params, "user": "plain_user", "password": "plain_pw"})

        # 1) Neon posture detection
        posture = probe_cloud_posture(neon_dsn)
        assert posture["provider"] == "neon"
        assert "neon_superuser" in posture["member_of_platform_roles"]
        assert posture["installer_mode"] == "createrole"
        assert posture["capabilities"]["stage2_phantom"] is True

        # 2) Non-CREATEROLE user fails closed in preflight without creating any schema
        plain_rep = run_cloud_smoke(plain_dsn, prefix="smkpln")
        assert plain_rep["ok"] is False
        assert plain_rep["steps"][0]["id"] == "posture_probe"
        assert plain_rep["steps"][0]["status"] == "FAIL"
        assert "CREATEROLE" in (plain_rep["steps"][0]["error"] or "")

        # 3) Simulated mid-run failure: default cleans up; keep_on_fail=True preserves schema for debugging
        def _boom(*_a: Any, **_kw: Any) -> Any:
            raise RuntimeError("injected stage1 failure")

        monkeypatch.setattr(cloud_smoke, "run_try", _boom)

        fail_clean = run_cloud_smoke(neon_dsn, prefix="smkcln", keep_on_fail=False)
        assert fail_clean["ok"] is False
        assert fail_clean["cleanup"]["clean"] is True
        assert fail_clean["cleanup"]["schema_dropped"] is True
        with psycopg.connect(neon_dsn, autocommit=True) as c:
            assert c.execute(
                "SELECT nspname FROM pg_catalog.pg_namespace WHERE nspname = %s",
                (fail_clean["smoke_schema"],),
            ).fetchall() == []

        fail_kept = run_cloud_smoke(neon_dsn, prefix="smkkep", keep_on_fail=True)
        assert fail_kept["ok"] is False
        assert fail_kept["cleanup"]["skipped_keep_on_fail"] is True
        assert fail_kept["cleanup"]["clean"] is False
        kept_schema = fail_kept["smoke_schema"]
        with psycopg.connect(neon_dsn, autocommit=True) as c:
            assert c.execute(
                "SELECT nspname FROM pg_catalog.pg_namespace WHERE nspname = %s",
                (kept_schema,),
            ).fetchall() == [(kept_schema,)]
            c.execute(f'DROP SCHEMA "{kept_schema}" CASCADE')
        # Clean up retained temp dir from keep_on_fail test
        retained_dir = fail_kept["cleanup"].get("retained_state_dir")
        if retained_dir:
            import shutil
            shutil.rmtree(Path(retained_dir).parent, ignore_errors=True)

        # 4) Existing `pgcage` schema refuses cleanly in preflight
        with psycopg.connect(neon_dsn, autocommit=True) as c:
            c.execute("CREATE SCHEMA pgcage")
        try:
            existing_rep = run_cloud_smoke(neon_dsn, prefix="smkex")
            assert existing_rep["ok"] is False
            assert "already contains schema 'pgcage'" in (existing_rep["steps"][0]["error"] or "")
        finally:
            with psycopg.connect(neon_dsn, autocommit=True) as c:
                c.execute("DROP SCHEMA pgcage CASCADE")

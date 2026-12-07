"""Managed Cloud PostgreSQL Smoke Runner (`pgcage cloud-smoke`).

End-to-end cloud compatibility verifier that:
1. Automatically detects provider and control-plane posture (AWS Aurora, AWS RDS `rds_superuser`,
   Neon `neon_superuser`, Supabase, GCP Cloud SQL / AlloyDB, Azure Flexible Server, self-hosted;
   `pg_control_system()` accessibility, `CREATEROLE`, `wal_level`, PG major version, pooler and
   session-mode probe).
2. Runs the full Stage 1 -> Stage 2 -> Stage 3 custody lifecycle inside a disposable schema
   (`pgcage_smoke_<rand>`) without touching any user table:
   - Stage 1: read-only `pgcage try` (`xid_assigned = false`)
   - Stage 2: `phantom up` (cloud topology) + `check_manifest_v7`
   - Stage 2: zero-lock `phantom_draft` (PII-masked diff) + raw `COMMIT` refusal (`SQLSTATE 25P99`)
   - Stage 2: `propose` -> `approve` + atomic worker `apply`
   - Stage 2: drift-safe atomic `undo` (restoring original row state)
   - Stage 3: `phantom promote` (`load_spec` + `compile_spec` verified)
   - Teardown: `phantom down --uninstall` + `DROP SCHEMA ... CASCADE` + zero leftover roles/schemas
3. Emits a structured JSON report and a paste-ready Markdown compatibility matrix for
   `docs/cloud-compatibility.md` (containing zero DSNs, passwords, or grant tokens).
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import tempfile
import time
import tomllib
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql as pgsql

from . import __version__ as PGCAGE_VERSION
from .compiler import compile_spec
from .error_codes import redact_secrets, sanitize_psycopg_error_for_cli, sanitize_text_line
from .gha_runner import _markdown_safe
from .leak_test import detect_pooler, run_try
from .phantom_mcp import PhantomMcpServer
from .phantom_promote import promote_phantom_to_spec
from .phantom_quickstart import QuickstartHandle, load_connection_file, quickstart_down, quickstart_up
from .phantom_runtime import PhantomApprover, PhantomClient, PhantomDraftSession, PhantomWorker
from .spec import load_spec, parse_spec_dict
from .v5_manifest import check_manifest_v7

__all__ = [
    "FORMAT_CLOUD_SMOKE",
    "probe_cloud_posture",
    "render_cloud_smoke_markdown",
    "run_cloud_smoke",
]

FORMAT_CLOUD_SMOKE = "pgcage.cloud_smoke/v1"
_PREFIX_RE = re.compile(r"^[a-z][a-z0-9_]{1,20}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

# Provider marker roles; Aurora is checked first via `aurora_version()` / RDS-Aurora signals.
_PROVIDER_ROLE_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("aws-rds", ("rds_superuser", "rdsadmin", "rds_iam", "rds_replication")),
    ("neon", ("neon_superuser",)),
    ("supabase", ("supabase_admin", "authenticator", "supabase_auth_admin")),
    ("gcp-cloudsql", ("cloudsqlsuperuser", "cloudsqladmin")),
    ("gcp-alloydb", ("alloydbsuperuser",)),
    ("azure", ("azure_pg_admin", "azuresu")),
)

_POSTURE_SETTINGS: tuple[str, ...] = (
    "wal_level",
    "createrole_self_grant",
    "session_replication_role",
    "synchronous_commit",
    "password_encryption",
    "log_parameter_max_length",
    "log_parameter_max_length_on_error",
    "ssl",
)


def _safe_error(exc: BaseException) -> str:
    if isinstance(exc, psycopg.Error):
        return sanitize_psycopg_error_for_cli(exc)
    return sanitize_text_line(redact_secrets(str(exc) or type(exc).__name__), 260)


def _validate_prefix(prefix: str | None) -> str:
    if prefix is None:
        return f"smk{secrets.token_hex(3)}"
    clean = prefix.strip()
    if not _PREFIX_RE.fullmatch(clean):
        raise ValueError(f"invalid --prefix {clean!r}: must match ^[a-z][a-z0-9_]{{1,20}}$")
    if clean.startswith("pg_"):
        raise ValueError(f"invalid --prefix {clean!r}: reserved 'pg_' prefix is not allowed")
    return clean


def _probe_session_mode(conn: psycopg.Connection[Any]) -> dict[str, Any]:
    """Check whether session-level state persists across autocommit statements (session mode vs transaction pooling)."""
    pooler = detect_pooler(conn)
    nonce = f"pgcage_smoke_{secrets.token_hex(6)}"
    probe_error: str | None = None
    persisted = False
    pid_before: int | None = None
    pid_after: int | None = None
    try:
        r1 = conn.execute(
            "SELECT pg_catalog.set_config('pgcage_smoke.probe', %s, false), pg_catalog.pg_backend_pid()",
            (nonce,),
        ).fetchone()
        pid_before = int(r1[1]) if r1 and r1[1] is not None else None
        r2 = conn.execute(
            "SELECT pg_catalog.current_setting('pgcage_smoke.probe', true), pg_catalog.pg_backend_pid()"
        ).fetchone()
        read_back = r2[0] if r2 else None
        pid_after = int(r2[1]) if r2 and r2[1] is not None else None
        persisted = (read_back == nonce) and (pid_before is not None and pid_before == pid_after)
    except psycopg.Error as exc:
        probe_error = sanitize_psycopg_error_for_cli(exc)
        persisted = False
    finally:
        try:
            conn.execute("SELECT pg_catalog.set_config('pgcage_smoke.probe', '', false)")
        except psycopg.Error:
            pass

    pid_rotated = int(pooler.get("backend_pids_sampled") or 0) > 1 or (
        pid_before is not None and pid_after is not None and pid_before != pid_after
    )
    session_mode_ok = bool(persisted and not pid_rotated)
    return {
        "pooler_detected": bool(pooler.get("detected")),
        "signals": list(pooler.get("signals") or []),
        "notes": list(pooler.get("notes") or []),
        "backend_pids_sampled": int(pooler.get("backend_pids_sampled") or 0),
        "session_mode_ok": session_mode_ok,
        "session_probe_persisted": bool(persisted),
        "session_probe_error": probe_error,
    }


def _detect_provider(
    conn: psycopg.Connection[Any],
    *,
    present_roles: set[str],
    aurora_proc_exists: bool,
    aurora_version: str | None,
    neon_timeline_id: str | None,
    rds_extensions: str | None,
) -> tuple[str, list[str]]:
    """Classify the PostgreSQL provider from catalog roles, functions, and platform GUCs."""
    signals: list[str] = []
    if aurora_proc_exists or aurora_version:
        signals.append(f"aurora_version={aurora_version}" if aurora_version else "aurora_version() present")
        if "rds_superuser" in present_roles:
            signals.append("role:rds_superuser")
        return "aws-aurora", signals
    if rds_extensions and "aurora" in rds_extensions.lower():
        signals.append("rds.extensions mentions aurora")
        return "aws-aurora", signals

    if neon_timeline_id:
        signals.append("guc:neon.timeline_id")
        if "neon_superuser" in present_roles:
            signals.append("role:neon_superuser")
        return "neon", signals

    for provider, marker_roles in _PROVIDER_ROLE_MARKERS:
        hits = sorted(present_roles & set(marker_roles))
        if hits:
            signals.extend(f"role:{r}" for r in hits)
            return provider, signals

    _ = conn
    return "self-hosted", ["no managed platform marker roles found"]


def probe_cloud_posture(dsn: str) -> dict[str, Any]:
    """Read-only probe of managed-cloud provider, role capabilities, control-plane functions, and pooler mode."""
    with psycopg.connect(dsn, autocommit=True, prepare_threshold=None, connect_timeout=10) as conn:
        conn.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', false)")
        row = conn.execute(
            """
            SELECT current_user::pg_catalog.text,
                   session_user::pg_catalog.text,
                   pg_catalog.current_database()::pg_catalog.text,
                   r.rolsuper,
                   r.rolcreaterole,
                   r.rolbypassrls,
                   r.rolreplication,
                   r.rolcreatedb,
                   pg_catalog.current_setting('server_version'),
                   pg_catalog.current_setting('server_version_num')::pg_catalog.int4,
                   pg_catalog.pg_is_in_recovery(),
                   pg_catalog.has_database_privilege(current_user, pg_catalog.current_database(), 'CREATE'),
                   EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'pgcage')
              FROM pg_catalog.pg_roles r
             WHERE r.rolname = current_user
            """
        ).fetchone()
        assert row is not None
        (
            me,
            sess,
            dbname,
            is_super,
            is_createrole,
            is_bypassrls,
            is_replication,
            is_createdb,
            server_version,
            server_version_num,
            in_recovery,
            can_create_schema,
            existing_pgcage_schema,
        ) = row
        version_num = int(server_version_num)
        pg_major = version_num // 10000

        marker_names = sorted({r for _, roles in _PROVIDER_ROLE_MARKERS for r in roles})
        marker_rows = conn.execute(
            "SELECT r.rolname::pg_catalog.text, pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER') "
            "  FROM pg_catalog.pg_roles r WHERE r.rolname = ANY (%s::pg_catalog.name[]) ORDER BY 1",
            (marker_names,),
        ).fetchall()
        present_roles = {str(r[0]) for r in marker_rows}
        member_of_platform_roles = sorted(str(r[0]) for r in marker_rows if r[1])

        aurora_proc_exists = bool(
            conn.execute("SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_proc WHERE proname = 'aurora_version')").fetchone()[0]
        )
        aurora_version: str | None = None
        if aurora_proc_exists:
            try:
                av_row = conn.execute("SELECT aurora_version()::pg_catalog.text").fetchone()
                if av_row and av_row[0] is not None:
                    aurora_version = str(av_row[0])
            except psycopg.Error:
                aurora_version = None

        neon_timeline_id = conn.execute("SELECT pg_catalog.current_setting('neon.timeline_id', true)").fetchone()[0]
        rds_extensions = conn.execute("SELECT pg_catalog.current_setting('rds.extensions', true)").fetchone()[0]
        provider, provider_signals = _detect_provider(
            conn,
            present_roles=present_roles,
            aurora_proc_exists=aurora_proc_exists,
            aurora_version=aurora_version,
            neon_timeline_id=str(neon_timeline_id) if neon_timeline_id else None,
            rds_extensions=str(rds_extensions) if rds_extensions else None,
        )

        # Control-plane `pg_control_system()` accessibility check
        pg_control_system: dict[str, Any]
        try:
            cs_row = conn.execute("SELECT system_identifier FROM pg_catalog.pg_control_system()").fetchone()
            pg_control_system = {
                "accessible": True,
                "system_identifier": int(cs_row[0]) if cs_row and cs_row[0] is not None else None,
                "sqlstate": None,
                "error": None,
            }
        except psycopg.Error as exc:
            pg_control_system = {
                "accessible": False,
                "system_identifier": None,
                "sqlstate": exc.sqlstate,
                "error": sanitize_psycopg_error_for_cli(exc),
            }

        settings: dict[str, str | None] = {}
        for name in _POSTURE_SETTINGS:
            val = conn.execute("SELECT pg_catalog.current_setting(%s::pg_catalog.text, true)", (name,)).fetchone()[0]
            settings[name] = str(val) if val is not None else None

        pooler_probe = _probe_session_mode(conn)

    installer_mode = "superuser" if is_super else ("createrole" if is_createrole else "external_roles_only")
    can_install = bool(is_super or is_createrole)
    ctrl_ok = bool(pg_control_system["accessible"])
    sess_ok = bool(pooler_probe["session_mode_ok"])

    return {
        "provider": provider,
        "provider_signals": provider_signals,
        "aurora_version": aurora_version,
        "database": str(dbname),
        "current_user": str(me),
        "session_user": str(sess),
        "server_version": str(server_version),
        "server_version_num": version_num,
        "pg_major": pg_major,
        "in_recovery": bool(in_recovery),
        "rolsuper": bool(is_super),
        "rolcreaterole": bool(is_createrole),
        "rolbypassrls": bool(is_bypassrls),
        "rolreplication": bool(is_replication),
        "rolcreatedb": bool(is_createdb),
        "can_create_schema": bool(can_create_schema),
        "existing_pgcage_schema": bool(existing_pgcage_schema),
        "installer_mode": installer_mode,
        "platform_roles_present": sorted(present_roles),
        "member_of_platform_roles": member_of_platform_roles,
        "pg_control_system": pg_control_system,
        "wal_level": settings.get("wal_level"),
        "settings": settings,
        "pooler_probe": pooler_probe,
        "capabilities": {
            "stage1_try": version_num >= 160000,
            "stage2_phantom": bool(version_num >= 170000 and can_install and ctrl_ok and not in_recovery and sess_ok),
            "stage3_core": bool(version_num >= 160000 and can_install and ctrl_ok and not in_recovery),
        },
    }


def _preflight_blockers(posture: Mapping[str, Any]) -> list[str]:
    blockers: list[str] = []
    if posture.get("existing_pgcage_schema"):
        blockers.append(
            "target database already contains schema 'pgcage'; run cloud-smoke against a clean database or uninstall pgcage first"
        )
    if posture.get("in_recovery"):
        blockers.append("target server is in recovery (read-only standby); cloud-smoke requires a writable primary")
    if int(posture.get("pg_major") or 0) < 17:
        blockers.append(
            f"Stage 2 phantom smoke requires PostgreSQL 17+ (connected to PostgreSQL {posture.get('server_version')})"
        )
    if not (posture.get("rolsuper") or posture.get("rolcreaterole")):
        blockers.append("login lacks CREATEROLE (and is not superuser); managed cloud smoke requires CREATEROLE")
    if not posture.get("can_create_schema"):
        blockers.append(f"login lacks CREATE privilege on database {posture.get('database')!r}")
    if not (posture.get("pg_control_system") or {}).get("accessible"):
        blockers.append("pg_catalog.pg_control_system() is not accessible for this login")
    if not (posture.get("pooler_probe") or {}).get("session_mode_ok"):
        blockers.append(
            "transaction-mode pooler detected (session state did not persist across statements); "
            "use a direct or session-mode connection for Stage 2 phantom smoke"
        )
    return blockers


def _verify_zero_leftovers(dsn: str, *, prefix: str, smoke_schema: str) -> tuple[list[str], list[str]]:
    with psycopg.connect(dsn, autocommit=True, connect_timeout=10) as conn:
        conn.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', false)")
        leftover_roles = [
            str(r[0])
            for r in conn.execute(
                "SELECT rolname::pg_catalog.text FROM pg_catalog.pg_roles WHERE rolname LIKE %s ORDER BY 1",
                (f"{prefix}_%",),
            ).fetchall()
        ]
        leftover_schemas = [
            str(r[0])
            for r in conn.execute(
                "SELECT nspname::pg_catalog.text FROM pg_catalog.pg_namespace "
                " WHERE nspname = ANY (%s::pg_catalog.name[]) ORDER BY 1",
                (["pgcage", "pgcage_api", "agent_api", smoke_schema],),
            ).fetchall()
        ]
    return leftover_roles, leftover_schemas


def _cell(text: object, max_len: int = 120) -> str:
    clean = sanitize_text_line(_markdown_safe(str(text)), max_len)
    return clean.replace("|", "\\|")


def render_cloud_smoke_markdown(report: Mapping[str, Any]) -> str:
    """Render a paste-ready Markdown compatibility matrix report for `docs/cloud-compatibility.md`."""
    posture = report.get("posture") if isinstance(report.get("posture"), Mapping) else {}
    provider = str(report.get("provider") or posture.get("provider") or "unknown")
    verdict = "PASS" if report.get("ok") else "FAIL"
    pg_ver = str(posture.get("server_version") or "unknown")
    installer_mode = str(posture.get("installer_mode") or "unknown")
    wal_level = str(posture.get("wal_level") or "unknown")
    ctrl_ok = bool((posture.get("pg_control_system") or {}).get("accessible"))
    pooler = posture.get("pooler_probe") if isinstance(posture.get("pooler_probe"), Mapping) else {}
    pooler_mode = "session-ok" if pooler.get("session_mode_ok") else "transaction-pooler"
    if pooler.get("pooler_detected"):
        pooler_mode += " (pooler detected)"
    platform_members = ", ".join(posture.get("member_of_platform_roles") or []) or "none"

    lines: list[str] = [
        f"### Cloud Smoke Report — `{_cell(provider)}` ({verdict})",
        "",
        f"- **pgcage version:** `{_cell(report.get('pgcage_version', PGCAGE_VERSION))}`",
        f"- **PostgreSQL:** `{_cell(pg_ver)}` (major `{posture.get('pg_major')}`)",
        f"- **Installer posture:** `{_cell(installer_mode)}` (`rolsuper={bool(posture.get('rolsuper'))}`, "
        f"`rolcreaterole={bool(posture.get('rolcreaterole'))}`, `rolbypassrls={bool(posture.get('rolbypassrls'))}`, "
        f"platform roles: `{_cell(platform_members)}`)",
        f"- **Control plane:** `pg_control_system()={'accessible' if ctrl_ok else 'blocked'}`, "
        f"`wal_level={_cell(wal_level)}`, `pooler={_cell(pooler_mode)}`",
        f"- **Disposable scope:** schema `{_cell(report.get('smoke_schema'))}`, prefix `{_cell(report.get('prefix'))}`, "
        f"wall time `{report.get('wall_ms', 0.0)} ms`",
        "",
        "| Stage | Check | Status | Latency (ms) | Notes |",
        "| --- | --- | --- | ---: | --- |",
    ]

    for step in report.get("steps") or []:
        if not isinstance(step, Mapping):
            continue
        stage = _cell(step.get("stage", ""))
        name = _cell(step.get("name", ""))
        status = _cell(step.get("status", ""))
        ms = step.get("elapsed_ms", 0.0)
        note = step.get("note") or step.get("error") or ""
        lines.append(f"| {stage} | {name} | **{status}** | {ms:.1f} | {_cell(note, 140)} |")

    cleanup = report.get("cleanup") if isinstance(report.get("cleanup"), Mapping) else {}
    if cleanup.get("skipped_keep_on_fail"):
        lines.extend([
            "",
            f"**Note:** `--keep-on-fail` preserved disposable schema `{_cell(report.get('smoke_schema'))}` "
            f"and prefix `{_cell(report.get('prefix'))}` for debugging.",
        ])
    lines.append("")
    return "\n".join(lines)


def run_cloud_smoke(
    dsn: str,
    *,
    prefix: str | None = None,
    keep_on_fail: bool = False,
) -> dict[str, Any]:
    """Execute the full managed-cloud compatibility smoke suite in a disposable schema.

    Never touches user tables and never emits raw DSNs, passwords, or grant tokens.
    """
    t_wall = time.perf_counter()
    eff_prefix = _validate_prefix(prefix)
    smoke_schema = f"pgcage_smoke_{secrets.token_hex(4)}"
    smoke_table = f"{smoke_schema}.smoke_accounts"
    started_at = datetime.now(timezone.utc).isoformat()

    steps: list[dict[str, Any]] = []
    posture: dict[str, Any] = {}
    cleanup_info: dict[str, Any] = {
        "executed": False,
        "skipped_keep_on_fail": False,
        "uninstalled": False,
        "schema_dropped": False,
        "leftover_roles": [],
        "leftover_schemas": [],
        "clean": False,
        "error": None,
    }

    def _record(
        step_id: str,
        stage: str,
        name: str,
        status: str,
        elapsed_ms: float,
        *,
        note: str = "",
        detail: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        steps.append({
            "id": step_id,
            "stage": stage,
            "name": name,
            "status": status,
            "elapsed_ms": round(elapsed_ms, 2),
            "note": note,
            "detail": detail or {},
            "error": error,
        })

    # Step 0: Read-only posture probe
    t0 = time.perf_counter()
    try:
        posture = probe_cloud_posture(dsn)
        blockers = _preflight_blockers(posture)
        if blockers:
            _record(
                "posture_probe",
                "Preflight",
                "Provider and control-plane posture",
                "FAIL",
                (time.perf_counter() - t0) * 1000.0,
                note="; ".join(blockers),
                detail={"blockers": blockers},
                error="; ".join(blockers),
            )
            report: dict[str, Any] = {
                "format": FORMAT_CLOUD_SMOKE,
                "pgcage_version": PGCAGE_VERSION,
                "started_at": started_at,
                "ok": False,
                "provider": posture.get("provider", "unknown"),
                "prefix": eff_prefix,
                "smoke_schema": smoke_schema,
                "smoke_table": smoke_table,
                "posture": posture,
                "steps": steps,
                "cleanup": {**cleanup_info, "clean": True},
                "wall_ms": round((time.perf_counter() - t_wall) * 1000.0, 2),
            }
            report["markdown"] = render_cloud_smoke_markdown(report)
            return report
        _record(
            "posture_probe",
            "Preflight",
            "Provider and control-plane posture",
            "PASS",
            (time.perf_counter() - t0) * 1000.0,
            note=(
                f"provider={posture['provider']}, pg={posture['pg_major']}, "
                f"mode={posture['installer_mode']}, wal_level={posture['wal_level']}, "
                f"pg_control_system=ok, session_mode=ok"
            ),
            detail={
                "provider": posture["provider"],
                "pg_major": posture["pg_major"],
                "installer_mode": posture["installer_mode"],
                "wal_level": posture["wal_level"],
            },
        )
    except Exception as exc:
        err = _safe_error(exc)
        _record(
            "posture_probe",
            "Preflight",
            "Provider and control-plane posture",
            "FAIL",
            (time.perf_counter() - t0) * 1000.0,
            note=err,
            error=err,
        )
        report = {
            "format": FORMAT_CLOUD_SMOKE,
            "pgcage_version": PGCAGE_VERSION,
            "started_at": started_at,
            "ok": False,
            "provider": "unknown",
            "prefix": eff_prefix,
            "smoke_schema": smoke_schema,
            "smoke_table": smoke_table,
            "posture": posture,
            "steps": steps,
            "cleanup": cleanup_info,
            "wall_ms": round((time.perf_counter() - t_wall) * 1000.0, 2),
        }
        report["markdown"] = render_cloud_smoke_markdown(report)
        return report

    tmp_root = Path(tempfile.mkdtemp(prefix="pgcage_cloud_smoke_"))
    os.chmod(tmp_root, 0o700)
    agent_dir = tmp_root / "agent"
    human_dir = tmp_root / "human"
    promoted_toml = tmp_root / "promoted_stage3.toml"

    schema_created = False
    phantom_installed = False
    run_failed = False
    handle: QuickstartHandle | None = None

    try:
        # Step 1: Create disposable schema & seed table (zero touch on user tables)
        t0 = time.perf_counter()
        try:
            with psycopg.connect(dsn, autocommit=False, connect_timeout=10) as conn:
                conn.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true)")
                conn.execute(pgsql.SQL("CREATE SCHEMA {}").format(pgsql.Identifier(smoke_schema)))
                conn.execute(
                    pgsql.SQL(
                        "CREATE TABLE {}.{} ("
                        "  id bigint PRIMARY KEY, "
                        "  account_name text NOT NULL, "
                        "  email text NOT NULL, "
                        "  credit_cents bigint NOT NULL"
                        ")"
                    ).format(pgsql.Identifier(smoke_schema), pgsql.Identifier("smoke_accounts"))
                )
                conn.execute(
                    pgsql.SQL(
                        "INSERT INTO {}.{} (id, account_name, email, credit_cents) VALUES "
                        "(1, 'Smoke Acme', 'smoke.acme@example.test', 10000), "
                        "(2, 'Smoke Beta', 'smoke.beta@example.test', 5000)"
                    ).format(pgsql.Identifier(smoke_schema), pgsql.Identifier("smoke_accounts"))
                )
                conn.commit()
            schema_created = True
            _record(
                "setup_disposable_schema",
                "Setup",
                "Disposable schema and seed rows",
                "PASS",
                (time.perf_counter() - t0) * 1000.0,
                note=f"created {smoke_table} (2 rows)",
                detail={"schema": smoke_schema, "table": smoke_table, "rows": 2},
            )
        except Exception as exc:
            run_failed = True
            err = _safe_error(exc)
            _record("setup_disposable_schema", "Setup", "Disposable schema and seed rows", "FAIL",
                    (time.perf_counter() - t0) * 1000.0, note=err, error=err)
            raise

        # Step 2: Stage 1 — Read-only `pgcage try` (xid_assigned = false)
        t0 = time.perf_counter()
        try:
            try_rep = run_try(
                dsn,
                tables=(smoke_table,),
                include_untenanted=True,
                role_prefix=eff_prefix,
                dsn_source="cloud-smoke",
            )
            tx = try_rep.get("transaction") or {}
            xid_assigned = bool(tx.get("xid_assigned"))
            read_only = bool(tx.get("read_only"))
            tables_bound = list((try_rep.get("draft") or {}).get("tables_bound") or [])
            if xid_assigned is not False:
                raise RuntimeError(f"Stage 1 try assigned an XID (xid_assigned={xid_assigned})")
            if not read_only:
                raise RuntimeError("Stage 1 try did not run in a READ ONLY transaction")
            if not tables_bound:
                raise RuntimeError("Stage 1 try drafted zero bound tables for disposable smoke table")
            _record(
                "stage1_try",
                "Stage 1",
                "Read-only `try` X-ray (`xid_assigned=false`)",
                "PASS",
                (time.perf_counter() - t0) * 1000.0,
                note=f"xid_assigned=false, read_only=true, tables_bound={len(tables_bound)}",
                detail={
                    "xid_assigned": xid_assigned,
                    "read_only": read_only,
                    "tables_bound": tables_bound,
                },
            )
        except Exception as exc:
            run_failed = True
            err = _safe_error(exc)
            _record("stage1_try", "Stage 1", "Read-only `try` X-ray (`xid_assigned=false`)", "FAIL",
                    (time.perf_counter() - t0) * 1000.0, note=err, error=err)
            raise

        # Step 3: Stage 2 — `phantom up` (cloud topology) + manifest check
        t0 = time.perf_counter()
        try:
            handle = quickstart_up(
                admin_dsn=dsn,
                state_dir=agent_dir,
                human_state_dir=human_dir,
                tables=[smoke_table],
                role_prefix=eff_prefix,
                harden_s4=False,
                write_claude_mcp=False,
                serve=False,
            )
            phantom_installed = True
            if handle.topology != "cloud":
                raise RuntimeError(f"expected cloud topology, got {handle.topology!r}")
            human_conn = json.loads(handle.human_conn_file.read_text(encoding="utf-8"))
            lock_obj = json.loads((handle.human_dir / "lock.json").read_text(encoding="utf-8"))
            installed_spec = parse_spec_dict(tomllib.loads(handle.spec_path.read_text(encoding="utf-8")))
            chk = check_manifest_v7(str(human_conn["auditor_dsn"]), lock_obj, spec=installed_spec)
            if chk.exit_code != 0:
                raise RuntimeError(f"manifest check failed after phantom up (status={chk.status})")
            _record(
                "stage2_phantom_up",
                "Stage 2",
                "`phantom up` (cloud topology + lock/check)",
                "PASS",
                (time.perf_counter() - t0) * 1000.0,
                note=f"topology={handle.topology}, manifest={chk.status}, prefix={eff_prefix}",
                detail={
                    "topology": handle.topology,
                    "tables": list(handle.tables or []),
                    "manifest_status": chk.status,
                },
            )
        except Exception as exc:
            run_failed = True
            err = _safe_error(exc)
            _record("stage2_phantom_up", "Stage 2", "`phantom up` (cloud topology + lock/check)", "FAIL",
                    (time.perf_counter() - t0) * 1000.0, note=err, error=err)
            raise

        ph_dsn, exec_dsn = load_connection_file(handle.agent_conn_file)
        agent_token = handle.agent_token_file.read_text(encoding="utf-8").strip()
        human_conn = json.loads(handle.human_conn_file.read_text(encoding="utf-8"))
        approver_dsn = str(human_conn["approver_dsn"])
        worker_dsn = str(human_conn["worker_dsn"])
        approver_token = handle.approver_token_file.read_text(encoding="utf-8").strip()

        def _read_row1_cents() -> int:
            with psycopg.connect(dsn, autocommit=True, connect_timeout=10) as c:
                val = c.execute(
                    pgsql.SQL("SELECT credit_cents FROM {}.{} WHERE id = 1").format(
                        pgsql.Identifier(smoke_schema), pgsql.Identifier("smoke_accounts")
                    )
                ).fetchone()
                if not val:
                    raise RuntimeError("smoke row id=1 missing")
                return int(val[0])

        # Step 4: Stage 2 — Zero-lock `phantom_draft` + raw `COMMIT` refusal (`25P99`)
        # Step 5: Stage 2 — `propose`
        draft_ref: str
        action_uid: str
        draft_uid: str
        diff_sha256: str
        mcp = PhantomMcpServer(phantom_dsn=ph_dsn, exec_dsn=exec_dsn, token_file=handle.agent_token_file)
        try:
            t0 = time.perf_counter()
            try:
                draft_sql = (
                    f'UPDATE "{smoke_schema}"."smoke_accounts" '
                    "SET credit_cents = credit_cents + 2500 WHERE id = 1"
                )
                rd = mcp._dispatch("tools/call", {"name": "phantom_draft", "arguments": {"sql": draft_sql}})
                if rd.get("isError"):
                    raise RuntimeError(f"phantom_draft failed: {rd.get('content')}")
                draft_body = json.loads(rd["content"][0]["text"])
                if not draft_body.get("ok") or int(draft_body.get("row_count") or 0) != 1:
                    raise RuntimeError(f"unexpected phantom_draft result: row_count={draft_body.get('row_count')}")
                if "smoke.acme@example.test" in json.dumps(draft_body):
                    raise RuntimeError("PII email column was not masked in phantom_draft preview")
                draft_ref = str(draft_body.get("draft_ref") or "")
                if not draft_ref:
                    raise RuntimeError("phantom_draft did not return a draft_ref")

                # Verify zero lingering row locks & unchanged live table after phantom_draft
                with psycopg.connect(dsn, autocommit=True, connect_timeout=10) as c:
                    held_locks = int(
                        c.execute(
                            """
                            SELECT count(*)
                              FROM pg_catalog.pg_locks l
                              JOIN pg_catalog.pg_class cls ON cls.oid = l.relation
                              JOIN pg_catalog.pg_namespace n ON n.oid = cls.relnamespace
                             WHERE n.nspname = %s
                               AND cls.relname = 'smoke_accounts'
                               AND l.mode IN ('RowExclusiveLock', 'ShareUpdateExclusiveLock', 'ExclusiveLock')
                            """,
                            (smoke_schema,),
                        ).fetchone()[0]
                    )
                if held_locks != 0:
                    raise RuntimeError(f"expected 0 lingering write locks after phantom_draft, found {held_locks}")
                if _read_row1_cents() != 10000:
                    raise RuntimeError("live table mutated during phantom_draft")

                # Intentional raw COMMIT refusal proof (`SQLSTATE 25P99`)
                with PhantomDraftSession(ph_dsn) as sess:
                    ex = sess.execute(
                        f'UPDATE "{smoke_schema}"."smoke_accounts" SET credit_cents = 99999 WHERE id = 1'
                    )
                    if not ex.get("ok") or int(ex.get("rowcount") or 0) != 1:
                        raise RuntimeError(f"draft session UPDATE failed: {ex.get('error')}")
                    cm = sess.try_commit()
                if cm.get("committed") is not False or cm.get("refused") is not True or cm.get("sqlstate") != "25P99":
                    raise RuntimeError(
                        f"COMMIT was not refused with 25P99 (committed={cm.get('committed')}, "
                        f"sqlstate={cm.get('sqlstate')})"
                    )
                if _read_row1_cents() != 10000:
                    raise RuntimeError("live table mutated despite 25P99 COMMIT refusal")

                _record(
                    "stage2_draft_and_commit_refusal",
                    "Stage 2",
                    "Zero-lock `phantom_draft` + `COMMIT` refusal (`25P99`)",
                    "PASS",
                    (time.perf_counter() - t0) * 1000.0,
                    note="0 write locks held, email PII masked, COMMIT refused with SQLSTATE 25P99",
                    detail={
                        "row_count": int(draft_body["row_count"]),
                        "pii_masked": True,
                        "lingering_write_locks": held_locks,
                        "commit_sqlstate": cm["sqlstate"],
                        "commit_refused": True,
                        "live_credit_cents": 10000,
                    },
                )
            except Exception as exc:
                run_failed = True
                err = _safe_error(exc)
                _record(
                    "stage2_draft_and_commit_refusal",
                    "Stage 2",
                    "Zero-lock `phantom_draft` + `COMMIT` refusal (`25P99`)",
                    "FAIL",
                    (time.perf_counter() - t0) * 1000.0,
                    note=err,
                    error=err,
                )
                raise

            # Step 5: Stage 2 — `propose`
            t0 = time.perf_counter()
            try:
                rp = mcp._dispatch(
                    "tools/call",
                    {
                        "name": "phantom_propose",
                        "arguments": {
                            "draft_ref": draft_ref,
                            "summary": "Cloud smoke test +2500 cents credit",
                        },
                    },
                )
                if rp.get("isError"):
                    raise RuntimeError(f"phantom_propose failed: {rp.get('content')}")
                prop = json.loads(rp["content"][0]["text"])
                if not prop.get("ok") or prop.get("status") != "AWAITING_APPROVAL":
                    raise RuntimeError(f"unexpected propose status: {prop.get('status')!r}")
                action_uid = str(prop["action_uid"])
                draft_uid = str(prop["draft_uid"])
                diff_sha256 = str(prop["diff_sha256"])
                _record(
                    "stage2_propose",
                    "Stage 2",
                    "`propose` signed draft envelope",
                    "PASS",
                    (time.perf_counter() - t0) * 1000.0,
                    note=f"status=AWAITING_APPROVAL, diff_sha256={diff_sha256[:12]}",
                    detail={
                        "action_uid": action_uid,
                        "draft_uid": draft_uid,
                        "diff_sha256": diff_sha256,
                        "status": prop["status"],
                    },
                )
            except Exception as exc:
                run_failed = True
                err = _safe_error(exc)
                _record("stage2_propose", "Stage 2", "`propose` signed draft envelope", "FAIL",
                        (time.perf_counter() - t0) * 1000.0, note=err, error=err)
                raise
        finally:
            mcp.close()

        # Step 6: Stage 2 — `approve` + atomic worker `apply`
        approver = PhantomApprover(approver_dsn)
        worker = PhantomWorker(worker_dsn)
        t0 = time.perf_counter()
        try:
            dr = approver.draft(approver_token, draft_uid, limit=50, offset=0)
            display_digest = str(dr.get("display_digest") or "")
            if not _HEX64_RE.fullmatch(display_digest):
                raise RuntimeError("approver draft inspection did not return a 64-hex display_digest")
            if "smoke.acme@example.test" in json.dumps(dr):
                raise RuntimeError("PII email leaked in approver masked draft")
            dec = approver.decide(
                approver_token,
                action_uid,
                "APPROVED",
                expected_display_digest=display_digest,
                reason="cloud-smoke approval",
            )
            if not dec.get("ok") or dec.get("decision") != "APPROVED":
                raise RuntimeError(f"approval failed: {dec}")
            applied = worker.run_once(expected_action_uid=action_uid)
            if not applied or not applied.get("ok") or applied.get("status") != "EXECUTED":
                raise RuntimeError(f"worker apply failed: {applied}")
            after_apply = _read_row1_cents()
            if after_apply != 12500:
                raise RuntimeError(f"expected credit_cents=12500 after apply, got {after_apply}")
            _record(
                "stage2_approve_and_apply",
                "Stage 2",
                "`approve` + atomic worker `apply`",
                "PASS",
                (time.perf_counter() - t0) * 1000.0,
                note=f"status=EXECUTED, credit_cents 10000 → {after_apply}",
                detail={
                    "action_uid": action_uid,
                    "display_digest": display_digest[:16],
                    "row_count": int(applied.get("row_count") or 0),
                    "credit_cents_after": after_apply,
                },
            )
        except Exception as exc:
            run_failed = True
            err = _safe_error(exc)
            _record("stage2_approve_and_apply", "Stage 2", "`approve` + atomic worker `apply`", "FAIL",
                    (time.perf_counter() - t0) * 1000.0, note=err, error=err)
            raise

        # Step 7: Stage 2 — Drift-safe atomic `undo`
        t0 = time.perf_counter()
        try:
            client = PhantomClient(exec_dsn)
            undo_prop = client.propose_undo(agent_token, action_uid)
            if not undo_prop.get("ok") or undo_prop.get("status") != "AWAITING_APPROVAL":
                raise RuntimeError(f"undo propose failed: {undo_prop}")
            undo_action_uid = str(undo_prop["action_uid"])
            undo_draft_uid = str(undo_prop["draft_uid"])
            udr = approver.draft(approver_token, undo_draft_uid, limit=50, offset=0)
            undo_digest = str(udr.get("display_digest") or "")
            if not _HEX64_RE.fullmatch(undo_digest):
                raise RuntimeError("undo draft did not return a valid display_digest")
            udec = approver.decide(
                approver_token,
                undo_action_uid,
                "APPROVED",
                expected_display_digest=undo_digest,
                reason="cloud-smoke undo approval",
            )
            if not udec.get("ok") or udec.get("decision") != "APPROVED":
                raise RuntimeError(f"undo approval failed: {udec}")
            undone = worker.run_once(expected_action_uid=undo_action_uid)
            if not undone or not undone.get("ok") or undone.get("status") != "EXECUTED":
                raise RuntimeError(f"worker undo failed: {undone}")
            after_undo = _read_row1_cents()
            if after_undo != 10000:
                raise RuntimeError(f"expected credit_cents=10000 after undo, got {after_undo}")
            _record(
                "stage2_drift_safe_undo",
                "Stage 2",
                "Drift-safe atomic `undo`",
                "PASS",
                (time.perf_counter() - t0) * 1000.0,
                note=f"status=EXECUTED, credit_cents 12500 → {after_undo}",
                detail={
                    "undo_action_uid": undo_action_uid,
                    "undo_draft_uid": undo_draft_uid,
                    "credit_cents_after": after_undo,
                },
            )
        except Exception as exc:
            run_failed = True
            err = _safe_error(exc)
            _record("stage2_drift_safe_undo", "Stage 2", "Drift-safe atomic `undo`", "FAIL",
                    (time.perf_counter() - t0) * 1000.0, note=err, error=err)
            raise

        # Step 8: Stage 3 — `phantom promote` (`load_spec` + `compile_spec` verified)
        t0 = time.perf_counter()
        try:
            prom = promote_phantom_to_spec(
                verb="smoke_credit_account",
                pool="money_out",
                role_prefix=eff_prefix,
                state_dir=agent_dir,
                draft_uid=draft_uid,
                enable_delegation=True,
                out_path=promoted_toml,
            )
            if not prom.get("ok"):
                raise RuntimeError("promote_phantom_to_spec returned ok=False")
            prov = prom.get("provenance") or {}
            if int(prov.get("observed_cents_delta") or 0) != 2500:
                raise RuntimeError(
                    f"expected observed_cents_delta=2500, got {prov.get('observed_cents_delta')!r}"
                )
            loaded_spec = load_spec(promoted_toml)
            if "smoke_credit_account" not in loaded_spec.verbs or not loaded_spec.delegation_enabled:
                raise RuntimeError("promoted Stage 3 spec failed load_spec verification")
            compiled_stage3 = compile_spec(loaded_spec, table_info={})
            if not _HEX64_RE.fullmatch(compiled_stage3.compiled_sha256):
                raise RuntimeError("Stage 3 spec compile did not yield a valid SHA-256 digest")
            _record(
                "stage3_promote",
                "Stage 3",
                "`phantom promote` (`load_spec` + compile verified)",
                "PASS",
                (time.perf_counter() - t0) * 1000.0,
                note=(
                    f"verb=smoke_credit_account, delta=2500, "
                    f"compiled_sha256={compiled_stage3.compiled_sha256[:12]}"
                ),
                detail={
                    "verb": "smoke_credit_account",
                    "observed_cents_delta": int(prov["observed_cents_delta"]),
                    "delegation_enabled": loaded_spec.delegation_enabled,
                    "spec_sha256": loaded_spec.spec_sha256,
                    "compiled_sha256": compiled_stage3.compiled_sha256,
                },
            )
        except Exception as exc:
            run_failed = True
            err = _safe_error(exc)
            _record("stage3_promote", "Stage 3", "`phantom promote` (`load_spec` + compile verified)", "FAIL",
                    (time.perf_counter() - t0) * 1000.0, note=err, error=err)
            raise
    except Exception:
        run_failed = True
    finally:
        if handle is not None:
            try:
                handle.stop()
            except Exception:
                pass

        if keep_on_fail and run_failed:
            cleanup_info["skipped_keep_on_fail"] = True
            cleanup_info["retained_state_dir"] = str(agent_dir)
            cleanup_info["clean"] = False
            _record(
                "teardown_and_zero_leftovers",
                "Cleanup",
                "`phantom down --uninstall` + zero leftovers",
                "SKIP",
                0.0,
                note=f"skipped due to --keep-on-fail (schema={smoke_schema}, prefix={eff_prefix})",
            )
        else:
            t0 = time.perf_counter()
            cleanup_info["executed"] = True
            cleanup_err: str | None = None
            try:
                if phantom_installed:
                    down = quickstart_down(state_dir=agent_dir, uninstall=True, admin_dsn=dsn)
                    cleanup_info["uninstalled"] = bool(down.get("uninstalled"))
                    if not down.get("ok") or not down.get("uninstalled"):
                        raise RuntimeError(f"phantom down --uninstall did not complete cleanly: {down}")
                if schema_created:
                    with psycopg.connect(dsn, autocommit=True, connect_timeout=10) as conn:
                        conn.execute(
                            pgsql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(pgsql.Identifier(smoke_schema))
                        )
                    cleanup_info["schema_dropped"] = True

                leftover_roles, leftover_schemas = _verify_zero_leftovers(
                    dsn, prefix=eff_prefix, smoke_schema=smoke_schema
                )
                cleanup_info["leftover_roles"] = leftover_roles
                cleanup_info["leftover_schemas"] = leftover_schemas
                cleanup_info["clean"] = (not leftover_roles) and (not leftover_schemas)
                if not cleanup_info["clean"]:
                    raise RuntimeError(
                        f"leftovers remained after teardown: roles={leftover_roles}, schemas={leftover_schemas}"
                    )
                _record(
                    "teardown_and_zero_leftovers",
                    "Cleanup",
                    "`phantom down --uninstall` + zero leftovers",
                    "PASS",
                    (time.perf_counter() - t0) * 1000.0,
                    note="0 leftover roles, 0 leftover schemas",
                    detail={
                        "uninstalled": cleanup_info["uninstalled"],
                        "schema_dropped": cleanup_info["schema_dropped"],
                        "leftover_roles": [],
                        "leftover_schemas": [],
                    },
                )
            except Exception as exc:
                run_failed = True
                cleanup_err = _safe_error(exc)
                cleanup_info["error"] = cleanup_err
                cleanup_info["clean"] = False
                _record(
                    "teardown_and_zero_leftovers",
                    "Cleanup",
                    "`phantom down --uninstall` + zero leftovers",
                    "FAIL",
                    (time.perf_counter() - t0) * 1000.0,
                    note=cleanup_err,
                    detail={
                        "leftover_roles": cleanup_info["leftover_roles"],
                        "leftover_schemas": cleanup_info["leftover_schemas"],
                    },
                    error=cleanup_err,
                )
            finally:
                shutil.rmtree(tmp_root, ignore_errors=True)

    overall_ok = (not run_failed) and all(s["status"] == "PASS" for s in steps) and bool(cleanup_info["clean"])
    report = {
        "format": FORMAT_CLOUD_SMOKE,
        "pgcage_version": PGCAGE_VERSION,
        "started_at": started_at,
        "ok": overall_ok,
        "provider": posture.get("provider", "unknown"),
        "prefix": eff_prefix,
        "smoke_schema": smoke_schema,
        "smoke_table": smoke_table,
        "posture": posture,
        "steps": steps,
        "cleanup": cleanup_info,
        "wall_ms": round((time.perf_counter() - t_wall) * 1000.0, 2),
    }
    report["markdown"] = render_cloud_smoke_markdown(report)
    return report

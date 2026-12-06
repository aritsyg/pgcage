#!/usr/bin/env python3
"""CI self-test: a disposable fixture, then `install -> lock -> check` on a real PostgreSQL.

Both repository workflows (`.github/workflows/pgcage-check.yml`, `.forgejo/workflows/pgcage.yml`)
run this file, and so does the test suite, so the commands CI runs are the commands that are tested.
It drives the public CLI (`python -m pgcage ...`) exactly as an operator would:

  spec engine    init --preset saas_support -> install --spec -> lock --spec -> check --lock --spec
                 -> ci --mode check (lock/v7 + spec) -> ci --mode audit

Rerunnable: every database, cage role and output directory this script creates carries a marker
(a `COMMENT` in the server, a stamp file on disk). A second run against the same server and work
directory removes exactly what the first one left and starts clean. A database, a `<prefix>_*`
role, an installer or table-owner role, or a non-empty output directory WITHOUT the marker belongs to
someone else: the run stops before it drops, deletes or grants anything.

Usage:
    PG_SUPER_DSN=postgresql://postgres:...@127.0.0.1:5432/postgres \
        python examples/ci/selftest.py --workdir ./ci-selftest

Credentials: the superuser DSN is read from the environment only. Every pgcage command receives its
DSN through `PGCAGE_ADMIN_DSN` / `PGCAGE_AUDITOR_DSN`, never on the command line. When `GITHUB_ENV`
is set, the read-only auditor DSN is masked (`::add-mask::`) and exported as
`PGCAGE_SPEC_AUDITOR_DSN` for later workflow steps.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

SPEC_DB = "pgcage_ci_spec"
SPEC_PREFIX = "saas"  # the role prefix of the saas_support preset
INSTALLER = "pgcage_ci_installer"
INSTALLER_PASSWORD = "pgcage_ci_installer_pw"  # throwaway: the cluster is a disposable CI service
MARKER = "pgcage-ci-selftest"  # COMMENT on what this script created in the server; stamp file on disk
STAMP = ".pgcage-ci-selftest"
# Owns each fixture database from its `CREATE DATABASE` on: a fixture whose COMMENT never landed (the run
# was interrupted between the two statements) is still recognized as this script's own.
FIXTURE_OWNER = "pgcage_ci_fixture_owner"
# Cluster-wide roles both engines share: the installer, the fixture owner and the table owners the
# saas_support preset names. Each carries BOOTSTRAP_MARKER from the moment it exists; one without it
# belongs to someone else.
BOOTSTRAP_ROLES = (INSTALLER, FIXTURE_OWNER, "app_owner", "billing_owner")
BOOTSTRAP_MARKER = f"{MARKER}:bootstrap"

SPEC_FIXTURE = """
CREATE SCHEMA billing AUTHORIZATION billing_owner;
CREATE TABLE public.accounts (
    org_id uuid NOT NULL,
    id uuid PRIMARY KEY,
    display_name text NOT NULL,
    billing_email text NOT NULL,
    phone text NOT NULL,
    plan text NOT NULL,
    status text NOT NULL DEFAULT 'active',
    credit_balance_cents bigint NOT NULL DEFAULT 0,
    internal_secret text NOT NULL DEFAULT 's'
);
ALTER TABLE public.accounts OWNER TO app_owner;
CREATE TABLE billing.invoices (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    account_id uuid NOT NULL,
    total_cents bigint NOT NULL,
    refunded_cents bigint NOT NULL DEFAULT 0,
    status text NOT NULL DEFAULT 'paid',
    issued_at date NOT NULL DEFAULT CURRENT_DATE,
    secret_note text NOT NULL DEFAULT 's',
    PRIMARY KEY (org_id, id)
);
ALTER TABLE billing.invoices OWNER TO billing_owner;
ALTER TABLE billing.invoices ENABLE ROW LEVEL SECURITY;
CREATE TABLE billing.invoice_refunds (
    id bigserial PRIMARY KEY,
    action_uid uuid NOT NULL UNIQUE,
    org_id uuid NOT NULL,
    invoice_id uuid NOT NULL,
    amount_cents bigint NOT NULL,
    provider_ref text NOT NULL
);
ALTER TABLE billing.invoice_refunds OWNER TO billing_owner;
"""


def dsn_for(super_dsn: str, *, dbname: str, user: str | None = None, password: str | None = None) -> str:
    """The same server as `super_dsn` (host, port, socket, TLS settings), another database or login."""
    params = conninfo_to_dict(super_dsn)
    params["dbname"] = dbname
    if user is not None:
        params["user"] = user
        params["password"] = password or ""
    return make_conninfo(**params)


def wait_for_server(super_dsn: str, timeout_s: float = 90.0) -> None:
    """Wait until the service container accepts connections (not every runner supports health checks)."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            with psycopg.connect(dsn_for(super_dsn, dbname="postgres"), autocommit=True, connect_timeout=5) as conn:
                conn.execute("SELECT 1")
            return
        except psycopg.OperationalError:
            if time.monotonic() >= deadline:
                raise SystemExit(f"selftest: PostgreSQL did not accept connections within {timeout_s:.0f}s") from None
            time.sleep(1.5)


def pgcage(args: list[str], *, env: dict[str, str], cwd: Path, expect: int = 0) -> None:
    """Run one CLI command with credentials in the environment and insist on its exit code."""
    print(f"$ pgcage {' '.join(args)}", flush=True)
    child_env = {k: v for k, v in os.environ.items() if not k.startswith("PGCAGE_") and k != "PG_SUPER_DSN"}
    child_env.update(env)
    proc = subprocess.run([sys.executable, "-m", "pgcage", *args], env=child_env, cwd=cwd, check=False)
    if proc.returncode != expect:
        raise SystemExit(f"selftest: `pgcage {args[0]}` exited {proc.returncode}, expected {expect}")


def cage_roles(conn: psycopg.Connection, role_prefix: str) -> dict[str, str | None]:
    """`<role_prefix>_*` roles on the server, each with its COMMENT."""
    rows = conn.execute(
        "SELECT r.rolname, pg_catalog.shobj_description(r.oid, 'pg_authid') FROM pg_catalog.pg_roles r "
        "WHERE pg_catalog.starts_with(r.rolname, %s) ORDER BY r.rolname", (f"{role_prefix}_",)).fetchall()
    return dict(rows)


def output_dir_problem(path: Path) -> str | None:
    """Why `path` cannot be replaced, or None: it is absent, empty, or carries this script's stamp."""
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        return f"{path} is not a directory; refusing to replace it"
    if path.is_dir() and any(path.iterdir()) and not (path / STAMP).is_file():
        return f"{path} is not empty and was not written by this self-test; refusing to delete it (choose another --workdir)"
    return None


def server_problem(conn: psycopg.Connection, dbname: str, role_prefix: str) -> str | None:
    """Why the server-side fixture cannot be reset, or None: whatever is in the way carries the marker.

    A database called `dbname` or a `<role_prefix>_*` role without the marker is somebody else's
    (a real cage installed with the same role prefix, for one). An uncommented database owned by
    FIXTURE_OWNER is this script's own, interrupted before its COMMENT (that role's marker is checked below),
    and so is an uncommented cage role the marked CI installer holds ADMIN on.
    """
    marker = f"{MARKER}:{dbname}"
    db = conn.execute(
        "SELECT pg_catalog.shobj_description(d.oid, 'pg_database'), pg_catalog.pg_get_userbyid(d.datdba) "
        "FROM pg_catalog.pg_database d WHERE d.datname = %s", (dbname,)).fetchone()
    if db is not None and db[0] != marker and not (db[0] is None and db[1] == FIXTURE_OWNER):
        return f"database {dbname} exists and was not created by this self-test; refusing to drop it (use a disposable server)"
    # A cage role still unmarked because a run stopped between the install's COMMIT and `mark_cage_roles` is
    # recognised by the ADMIN membership PostgreSQL gave the (marked) CI installer that created it.
    ours = {r[0] for r in conn.execute(
        "SELECT r.rolname FROM pg_catalog.pg_auth_members a JOIN pg_catalog.pg_roles r ON r.oid = a.roleid "
        "JOIN pg_catalog.pg_roles i ON i.oid = a.member WHERE a.admin_option AND i.rolname = %s "
        "AND pg_catalog.shobj_description(i.oid, 'pg_authid') = %s", (INSTALLER, BOOTSTRAP_MARKER)).fetchall()}
    foreign = sorted(name for name, comment in cage_roles(conn, role_prefix).items()
                     if comment != marker and not (comment is None and name in ours))
    if foreign:
        return (f"role(s) {', '.join(foreign)} exist and were not created by this self-test; refusing to continue "
                f"(is a cage with role prefix {role_prefix!r} installed on this server?)")
    bootstrap_roles = conn.execute(
        "SELECT r.rolname, pg_catalog.shobj_description(r.oid, 'pg_authid') FROM pg_catalog.pg_roles r "
        "WHERE r.rolname = ANY (%s) ORDER BY r.rolname", (list(BOOTSTRAP_ROLES),)).fetchall()
    taken = [name for name, comment in bootstrap_roles if comment != BOOTSTRAP_MARKER]
    if taken:
        return (f"role(s) {', '.join(taken)} exist and were not created by this self-test; refusing to grant the "
                f"installer anything on them (use a disposable server)")
    return None


def refuse_foreign_fixture(super_dsn: str, out: Path, dbname: str, role_prefix: str) -> None:
    """Stop, with nothing dropped or deleted yet, unless everything in the way is this script's own."""
    with psycopg.connect(dsn_for(super_dsn, dbname="postgres"), autocommit=True) as conn:
        problem = output_dir_problem(out) or server_problem(conn, dbname, role_prefix)
    if problem:
        raise SystemExit(f"selftest: {problem}")


def fresh_output_dir(path: Path) -> Path:
    """An empty, stamped output directory; the one an earlier run of this script filled is replaced."""
    problem = output_dir_problem(path)
    if problem:
        raise SystemExit(f"selftest: {problem}")
    if path.is_dir():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    (path / STAMP).write_text("written by examples/ci/selftest.py; safe to delete\n", encoding="utf-8")
    return path


def reset_fixture(super_dsn: str, dbname: str, role_prefix: str) -> None:
    """Drop the database and the cage roles an earlier run of this script created, and nothing else."""
    with psycopg.connect(dsn_for(super_dsn, dbname="postgres"), autocommit=True) as conn:
        problem = server_problem(conn, dbname, role_prefix)
        if problem:
            raise SystemExit(f"selftest: {problem}")
        if conn.execute("SELECT 1 FROM pg_catalog.pg_database WHERE datname = %s", (dbname,)).fetchone():
            print(f"selftest: removing the {dbname} fixture of an earlier run", flush=True)
            conn.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(dbname)))
        for name in cage_roles(conn, role_prefix):
            conn.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(name)))


def mark_cage_roles(super_dsn: str, dbname: str, role_prefix: str) -> None:
    """Stamp the cage roles `pgcage install` created, so a later run may remove them."""
    with psycopg.connect(dsn_for(super_dsn, dbname="postgres"), autocommit=True) as conn:
        for name in cage_roles(conn, role_prefix):
            conn.execute(sql.SQL("COMMENT ON ROLE {} IS {}").format(sql.Identifier(name), sql.Literal(f"{MARKER}:{dbname}")))


def bootstrap(
    super_dsn: str,
    dbname: str,
    owners: tuple[str, ...],
    fixture: str,
    *,
    role_prefix: str,
    login_owners: tuple[str, ...] = (),
) -> str:
    """Create the database, the table owners, a non-superuser CREATEROLE installer, and the tables."""
    reset_fixture(super_dsn, dbname, role_prefix)
    with psycopg.connect(dsn_for(super_dsn, dbname="postgres"), autocommit=True) as conn:
        have = {r[0] for r in conn.execute("SELECT rolname FROM pg_catalog.pg_roles").fetchall()}

        def create_role(name: str, options: sql.Composable) -> None:
            if name in have:  # reset_fixture proved it carries the marker
                return
            with conn.transaction():  # created and marked together: no run can leave it unmarked
                conn.execute(sql.SQL("CREATE ROLE {} ").format(sql.Identifier(name)) + options)
                conn.execute(sql.SQL("COMMENT ON ROLE {} IS {}").format(sql.Identifier(name), sql.Literal(BOOTSTRAP_MARKER)))

        create_role(FIXTURE_OWNER, sql.SQL("NOLOGIN NOINHERIT"))
        conn.execute(sql.SQL("CREATE DATABASE {} OWNER {}").format(sql.Identifier(dbname), sql.Identifier(FIXTURE_OWNER)))
        conn.execute(sql.SQL("COMMENT ON DATABASE {} IS {}").format(sql.Identifier(dbname), sql.Literal(f"{MARKER}:{dbname}")))
        create_role(INSTALLER, sql.SQL("LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB CREATEROLE NOINHERIT").format(
            sql.Literal(INSTALLER_PASSWORD)))
        for owner in owners:
            create_role(owner, sql.SQL("LOGIN PASSWORD {} NOINHERIT").format(sql.Literal(f"{owner}_ci_pw"))
                        if owner in login_owners else sql.SQL("NOLOGIN NOINHERIT"))
            # The installer may SET ROLE to each table owner (to apply the column grants) but inherits nothing.
            conn.execute(sql.SQL("GRANT {} TO {} WITH INHERIT FALSE, SET TRUE").format(
                sql.Identifier(owner), sql.Identifier(INSTALLER)))
        conn.execute(sql.SQL("GRANT CREATE ON DATABASE {} TO {}").format(sql.Identifier(dbname), sql.Identifier(INSTALLER)))
    with psycopg.connect(dsn_for(super_dsn, dbname=dbname), autocommit=True) as conn:
        conn.execute(fixture)
    return dsn_for(super_dsn, dbname=dbname, user=INSTALLER, password=INSTALLER_PASSWORD)


def auditor_dsn_from_secrets(super_dsn: str, dbname: str, secrets_dir: Path, prefix: str) -> str:
    secret = secrets_dir / f"{prefix}_auditor.json"
    mode = secret.stat().st_mode & 0o777
    if mode != 0o600:
        raise SystemExit(f"selftest: {secret.name} has mode {mode:o}, expected 600")
    data = json.loads(secret.read_text(encoding="utf-8"))
    return dsn_for(super_dsn, dbname=dbname, user=data["role"], password=data["password"])


def export_for_workflow(name: str, dsn: str) -> None:
    """Hand a read-only DSN to later workflow steps, masked in the log first."""
    github_env = os.environ.get("GITHUB_ENV")
    if not github_env:
        return
    password = conninfo_to_dict(dsn).get("password")
    for value in (dsn, password):
        if value:
            print(f"::add-mask::{value}", flush=True)
    with open(github_env, "a", encoding="utf-8") as f:
        f.write(f"{name}={dsn}\n")


def run_spec_engine(super_dsn: str, work: Path) -> None:
    out = fresh_output_dir(work / "spec")
    installer_dsn = bootstrap(
        super_dsn, SPEC_DB, ("app_owner", "billing_owner"), SPEC_FIXTURE, role_prefix=SPEC_PREFIX, login_owners=("billing_owner",))
    spec, lock, secrets_dir = out / "pgcage.toml", out / "pgcage.lock.json", out / "secrets"
    pgcage(["init", "--preset", "saas_support", "-o", str(spec)], env={}, cwd=out)
    try:
        pgcage(["install", "--spec", str(spec), "--secrets-dir", str(secrets_dir),
                "--descriptor-out", str(out / "pgcage.descriptor.json")],
               env={"PGCAGE_ADMIN_DSN": installer_dsn}, cwd=out)
    finally:
        mark_cage_roles(super_dsn, SPEC_DB, SPEC_PREFIX)
    auditor = {"PGCAGE_AUDITOR_DSN": auditor_dsn_from_secrets(super_dsn, SPEC_DB, secrets_dir, SPEC_PREFIX)}
    pgcage(["lock", "--spec", str(spec), "-o", str(lock)], env=auditor, cwd=out)
    if json.loads(lock.read_text(encoding="utf-8")).get("format") != "pgcage.lock/v7":
        raise SystemExit("selftest: `pgcage lock --spec` did not write a pgcage.lock/v7 file")
    pgcage(["check", "--lock", str(lock), "--spec", str(spec), "--json-out", str(out / "check.json")], env=auditor, cwd=out)
    pgcage(["ci", "--mode", "check", "--lock", str(lock), "--spec", str(spec),
            "--json-out", "ci-check.json", "--summary-md", "ci-check.md"], env=auditor, cwd=out)
    pgcage(["ci", "--mode", "audit", "--role", "app_owner",
            "--json-out", "ci-audit.json", "--summary-md", "ci-audit.md"], env=auditor, cwd=out)
    # Drift must be caught: a table owner hands the whole bound table to PUBLIC.
    with psycopg.connect(dsn_for(super_dsn, dbname=SPEC_DB), autocommit=True) as conn:
        conn.execute("GRANT SELECT ON public.accounts TO PUBLIC")
    pgcage(["ci", "--mode", "check", "--lock", str(lock), "--spec", str(spec), "--json-out", "ci-drift.json"],
           env=auditor, cwd=out, expect=1)
    with psycopg.connect(dsn_for(super_dsn, dbname=SPEC_DB), autocommit=True) as conn:
        conn.execute("REVOKE SELECT ON public.accounts FROM PUBLIC")
    pgcage(["check", "--lock", str(lock), "--spec", str(spec)], env=auditor, cwd=out)
    export_for_workflow("PGCAGE_SPEC_AUDITOR_DSN", auditor["PGCAGE_AUDITOR_DSN"])
    print("selftest: spec engine install -> lock -> check OK (drift detected and cleared)", flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--workdir", required=True, help="directory for specs, locks, secrets and reports")
    parser.add_argument("--engine", choices=["spec"], default="spec")
    args = parser.parse_args(argv)
    super_dsn = os.environ.get("PG_SUPER_DSN", "").strip()
    if not super_dsn:
        print("selftest: set PG_SUPER_DSN to a superuser DSN of a disposable PostgreSQL 16+ server", file=sys.stderr)
        return 2
    work = Path(args.workdir).resolve()
    work.mkdir(parents=True, exist_ok=True)
    wait_for_server(super_dsn)
    refuse_foreign_fixture(super_dsn, work / "spec", SPEC_DB, SPEC_PREFIX)
    run_spec_engine(super_dsn, work)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

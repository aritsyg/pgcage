"""Runtime install / uninstall (secrets never pass through `pgcage plan`)."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any

import psycopg
from psycopg import sql


def set_role_password(conn: psycopg.Connection, role: str, password: str, *,
                      valid_for_seconds: int | None = None) -> None:
    """Set a login password from a client-side SCRAM-SHA-256 verifier (plaintext never sent).

    With `valid_for_seconds` (the spec's `[roles.limits] max_password_validity`), the same `ALTER ROLE` also
    pins `VALID UNTIL` to the server's `clock_timestamp() + validity`, so a freshly rotated password can never
    outlive the declared bound (W2). The timestamp is computed server-side, never from the client clock.
    """
    verifier = conn.pgconn.encrypt_password(password.encode(), role.encode(), b"scram-sha-256").decode()
    if valid_for_seconds is None:
        conn.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role), sql.Literal(verifier)))
        return
    secs = int(valid_for_seconds)
    if secs < 1:
        raise ValueError("valid_for_seconds must be >= 1")
    until = conn.execute(
        "SELECT (pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => %s::pg_catalog.float8))::pg_catalog.text",
        (secs,),
    ).fetchone()[0]
    conn.execute(sql.SQL("ALTER ROLE {} PASSWORD {} VALID UNTIL {}").format(
        sql.Identifier(role), sql.Literal(verifier), sql.Literal(until),
    ))


@dataclass(frozen=True)
class LoginPasswords:
    exec: str
    approver: str
    agent_issuer: str
    approver_issuer: str
    admin: str
    auditor: str
    worker: str
    phantom: dict[str, str] = field(default_factory=dict)

    @classmethod
    def generate(cls, phantom_login_keys: tuple[str, ...] = ()) -> "LoginPasswords":
        base = [secrets.token_urlsafe(24) for _ in range(7)]
        ph = {k: secrets.token_urlsafe(24) for k in phantom_login_keys}
        return cls(*base, phantom=ph)

    def __repr__(self) -> str:  # never print secrets
        extra = f" + {len(self.phantom)} phantom" if self.phantom else ""
        return f"LoginPasswords(<7{extra} redacted>)"


class InstallCommitUncertain(RuntimeError):
    """COMMIT was sent but its outcome is unknown (the connection broke before the server's
    answer arrived): the install may or may not have committed, so credentials staged for it
    must be KEPT until an operator checks (R6C1-12)."""


def install_v5(
    admin_dsn: str,
    compiled: Any,
    passwords: LoginPasswords | None = None,
    *,
    external_roles: bool = False,
) -> None:
    """Install a compiled v0.5.0 `CompiledCage` in ONE transaction.

    In `createrole` mode (`external_roles=False`), sets SCRAM-SHA-256 passwords for the 7 login
    roles inside the same transaction. In `admin_only` mode (`external_roles=True`), roles and
    passwords are pre-managed externally so only `schema_sql` is executed.
    """
    sql_body = compiled.schema_sql if external_roles else compiled.full_install_sql
    limits = getattr(getattr(compiled, "spec", None), "role_limits", None)
    validity = getattr(limits, "max_password_validity_seconds", None)
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        conn.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', false)")
        # Explicit READ COMMITTED (W2): the installer role may default to REPEATABLE READ/SERIALIZABLE, under
        # which the in-transaction preflights would read a stale snapshot taken before their own locks.
        conn.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
        try:
            conn.execute(sql_body)
            if not external_roles and passwords is not None:
                r = compiled.roles
                role_pws = {
                    r.exec: passwords.exec,
                    r.approver: passwords.approver,
                    r.agent_issuer: passwords.agent_issuer,
                    r.approver_issuer: passwords.approver_issuer,
                    r.admin: passwords.admin,
                    r.auditor: passwords.auditor,
                    r.worker: passwords.worker,
                }
                for role, pw in role_pws.items():
                    set_role_password(conn, role, pw, valid_for_seconds=validity)
                for ph_key, ph_role in getattr(r, "phantom_logins", ()):
                    ph_pw = passwords.phantom.get(ph_key) or passwords.phantom.get(ph_role)
                    if ph_pw:
                        set_role_password(conn, ph_role, ph_pw, valid_for_seconds=validity)
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        try:
            conn.execute("COMMIT")
        except psycopg.Error as exc:
            if exc.sqlstate:
                raise
            raise InstallCommitUncertain(f"the install COMMIT outcome is unknown: {type(exc).__name__}") from exc
        except BaseException as exc:
            raise InstallCommitUncertain(
                f"the install COMMIT was interrupted before confirmation: {type(exc).__name__}"
            ) from exc


def uninstall_v5(
    admin_dsn: str,
    spec: Any,
    *,
    drop_roles: bool = False,
    force: bool = False,
    owner_mode: str = "set_role",
) -> None:
    """Uninstall a v0.5.0 cage in ONE READ COMMITTED transaction (handles 10 + N roles & 0..N bound tables)."""
    from .compiler import render_v5_uninstall_sql

    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        conn.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', false)")
        conn.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
        try:
            conn.execute(render_v5_uninstall_sql(spec, drop_roles=drop_roles, force=force, owner_mode=owner_mode))
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise

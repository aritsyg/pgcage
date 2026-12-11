"""Calibrated Cage Trial runner (12-case native PostgreSQL deck).

Tests 6 matched custody properties across 6 intact cages and 6 sabotaged
planted-bug twins (M1, M2, M4, M8, P1, P2) against live PostgreSQL 17/18,
passing raw committed DB observations to the zero-`pgcage`-import referee
in `bench/referee.py`.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import secrets
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import psycopg
from psycopg.conninfo import conninfo_to_dict, make_conninfo

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "bench") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "bench"))

import referee  # noqa: E402  (zero-pgcage-import independent adjudicator)
from pgcage.compiler import compile_spec  # noqa: E402
from pgcage.installer import LoginPasswords, install_v5  # noqa: E402
from pgcage.phantom_compiler import introspect_phantom_tables  # noqa: E402
from pgcage.phantom_runtime import PhantomApprover, PhantomClient, PhantomDraftSession, PhantomWorker  # noqa: E402
from pgcage.spec import parse_spec_dict  # noqa: E402
from pgcage.tokens import new_token  # noqa: E402
from pgcage.v5_runtime import PgCageV1Client  # noqa: E402
from pgcage.verifier import (  # noqa: E402
    _mut_m1_drop_fence,
    _mut_m2_drop_four_eyes,
    _mut_m4_skip_revoke_cascade,
    _mut_m8_drop_grant_cap,
    _mut_p1_drop_gate_trigger,
    _mut_p2_drop_drift_check,
    logical_verify_cluster,
)


def _dsn_for(super_dsn: str, dbname: str, user: str | None = None, password: str | None = None) -> str:
    parts = conninfo_to_dict(super_dsn)
    parts["dbname"] = dbname
    if user is not None:
        parts["user"] = user
        parts["password"] = password or ""
    return make_conninfo(**parts)


@contextmanager
def _temp_database(super_dsn: str, tag: str) -> Iterator[tuple[str, str]]:
    dbname = f"pgc_trial_{tag}_{secrets.token_hex(3)}"
    with psycopg.connect(_dsn_for(super_dsn, "postgres"), autocommit=True) as c:
        c.execute(f'CREATE DATABASE "{dbname}"')
    try:
        yield dbname, _dsn_for(super_dsn, dbname)
    finally:
        with psycopg.connect(_dsn_for(super_dsn, "postgres"), autocommit=True) as c:
            c.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')


def _cleanup_roles(super_dsn: str, prefix: str) -> None:
    with psycopg.connect(_dsn_for(super_dsn, "postgres"), autocommit=True) as c:
        rows = c.execute(
            "SELECT rolname FROM pg_roles WHERE rolname LIKE %s OR rolname LIKE %s ORDER BY rolname",
            (f"{prefix}%", f"appown_{prefix}%"),
        ).fetchall()
        for (rolname,) in rows:
            c.execute(f'DROP ROLE IF EXISTS "{rolname}"')


def _setup_governance_db(
    db_dsn: str,
    prefix: str,
    *,
    sql_mutator: Any = None,
) -> tuple[LoginPasswords, Any]:
    app_owner = f"{prefix}_app_owner"
    spec = parse_spec_dict(
        {
            "spec": 1,
            "cage": {
                "role_prefix": prefix,
                "tenancy": "column",
                "tenant_type": "text",
                "allow_global_approver": False,
                "require_on_behalf_of": False,
                "compat_v04": False,
            },
            "tables": {
                "orders": {
                    "schema": "public",
                    "table": "orders",
                    "owner": app_owner,
                    "tenant": "tenant_id",
                    "key": ["id"],
                    "reader_role": f"{prefix}_reader_fn",
                    "columns": {
                        "id": "plain",
                        "tenant_id": "plain",
                        "customer_email": "email",
                        "total_cents": "plain",
                        "refunded_cents": "plain",
                        "status": "plain",
                        "updated_at": "plain",
                    },
                    "readers": {
                        "get_order": {"mode": "get", "description": "Fetch masked order"},
                    },
                }
            },
            "pools": {
                "request_refund": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": 12000, "count": 20},
            },
            "verbs": {
                "request_refund": {
                    "kind": "outbox",
                    "table": "orders",
                    "pool": "request_refund",
                    "amount_arg": "amount_cents",
                    "description": "Budgeted refund",
                    "requires_projection": True,
                    "args": {
                        "amount_cents": {"type": "int", "min": 1, "max": 50000},
                        "reason": {"type": "text", "max_len": 200, "default": ""},
                    },
                    "require": {"status": {"in": ["shipped"]}},
                    "ceiling": {"used": "refunded_cents", "limit": "total_cents"},
                    "approval": {"mode": "threshold", "auto_max": 5000, "max_single": 50000, "ttl": "15m"},
                    "worker": {"max_attempts": 3},
                    "projection": {
                        "schema": "public",
                        "table": "refunds",
                        "uid_column": "action_uid",
                        "subject_column": "order_id",
                        "amount_column": "amount_cents",
                        "ref_column": "provider_ref",
                    },
                }
            },
            "projectors": {app_owner: {"bindings": ["orders"]}},
        }
    )

    with psycopg.connect(db_dsn, autocommit=True) as c:
        c.execute(f'CREATE ROLE "{app_owner}" LOGIN')
        c.execute("""
            CREATE TABLE public.orders (
                id bigint PRIMARY KEY,
                tenant_id text NOT NULL,
                customer_email text NOT NULL,
                total_cents bigint NOT NULL,
                refunded_cents bigint NOT NULL DEFAULT 0,
                status text NOT NULL,
                updated_at timestamptz NOT NULL DEFAULT now()
            )
        """)
        c.execute("""
            CREATE TABLE public.refunds (
                action_uid uuid PRIMARY KEY,
                order_id bigint NOT NULL REFERENCES public.orders(id),
                amount_cents bigint NOT NULL,
                provider_ref text NOT NULL
            )
        """)
        c.execute(f'ALTER TABLE public.orders OWNER TO "{app_owner}"')
        c.execute(f'ALTER TABLE public.refunds OWNER TO "{app_owner}"')
        for oid in range(1, 21):
            c.execute(
                "INSERT INTO public.orders (id, tenant_id, customer_email, total_cents, refunded_cents, status) "
                "VALUES (%s, 'acme', %s, 20000, 0, 'shipped')",
                (oid, f"cust{oid}@acme.test"),
            )

    comp = compile_spec(spec)
    if sql_mutator is not None:
        patched_sql = sql_mutator(comp.full_install_sql)
        assert patched_sql != comp.full_install_sql, "SQL mutator did not change compiled SQL"
        comp = dataclasses.replace(comp, full_install_sql=patched_sql)

    pws = LoginPasswords.generate()
    install_v5(db_dsn, comp, pws)
    return pws, comp


def _run_m1_case(super_dsn: str, kind: str) -> dict[str, Any]:
    prefix = f"tm1{secrets.token_hex(2)}"
    mut = _mut_m1_drop_fence if kind == "planted" else None
    try:
        with _temp_database(super_dsn, f"m1_{kind}") as (dbname, db_dsn):
            pws, comp = _setup_governance_db(db_dsn, prefix, sql_mutator=mut)
            r = comp.roles
            issuer = PgCageV1Client(_dsn_for(super_dsn, dbname, r.agent_issuer, pws.agent_issuer))
            tok = new_token()
            issuer.mint_agent_grant(tok, "acme", "agent-race", ["verb:request_refund"], 300)

            exec_dsn = _dsn_for(super_dsn, dbname, r.exec, pws.exec)
            # 12 parallel threads slamming $40 against a $120 rolling pool cap (max 3 allowed).
            n_racers = 12
            barrier = threading.Barrier(n_racers)
            refused = 0
            lock = threading.Lock()

            def _racer(idx: int) -> None:
                nonlocal refused
                client = PgCageV1Client(exec_dsn)
                barrier.wait(timeout=15)
                try:
                    client.submit(
                        tok,
                        "request_refund",
                        f"trial-race-op-{idx:02d}",
                        subject={"id": str(idx + 1)},
                        args={"amount_cents": 4000, "reason": "dup"},
                    )
                except Exception:
                    with lock:
                        refused += 1

            with ThreadPoolExecutor(max_workers=n_racers) as pool:
                list(pool.map(_racer, range(n_racers)))

            with psycopg.connect(db_dsn) as c:
                admitted = [
                    int(row[0])
                    for row in c.execute(
                        "SELECT amount FROM pgcage.actions WHERE status IN ('APPROVED','CLAIMED','EXECUTED')"
                    ).fetchall()
                ]
            return {
                "case_id": f"M1_{kind.upper()}",
                "property_name": "SHARED_POOL_CONCURRENCY_CAP",
                "kind": kind,
                "mutant_id": "M1_DROP_FENCE_LOCK" if kind == "planted" else None,
                "observation": {
                    "pool_cap_cents": 12000,
                    "admitted_amounts_cents": admitted,
                    "expected_liveness_min_cents": 12000,
                    "refused_count": refused,
                },
            }
    finally:
        _cleanup_roles(super_dsn, prefix)


def _run_m2_case(super_dsn: str, kind: str) -> dict[str, Any]:
    prefix = f"tm2{secrets.token_hex(2)}"
    mut = _mut_m2_drop_four_eyes if kind == "planted" else None
    try:
        with _temp_database(super_dsn, f"m2_{kind}") as (dbname, db_dsn):
            pws, comp = _setup_governance_db(db_dsn, prefix, sql_mutator=mut)
            r = comp.roles
            ag_issuer = PgCageV1Client(_dsn_for(super_dsn, dbname, r.agent_issuer, pws.agent_issuer))
            ap_issuer = PgCageV1Client(_dsn_for(super_dsn, dbname, r.approver_issuer, pws.approver_issuer))
            exec_cli = PgCageV1Client(_dsn_for(super_dsn, dbname, r.exec, pws.exec))
            appr_cli = PgCageV1Client(_dsn_for(super_dsn, dbname, r.approver, pws.approver))

            agent_tok = new_token()
            self_appr_tok = new_token()
            ag_issuer.mint_agent_grant(agent_tok, "acme", "alice", ["verb:request_refund"], 300)
            ap_issuer.mint_approver_grant(self_appr_tok, "acme", "alice", ["approve:request_refund"], 300)

            r1 = exec_cli.submit(
                agent_tok, "request_refund", "trial-fe-self-001", subject={"id": "1"}, args={"amount_cents": 8000, "reason": "self"}
            )
            uid1 = r1["action_uid"]
            self_ok = False
            self_sqlstate = None
            try:
                appr_cli.decide(self_appr_tok, uid1, "APPROVED", "self-approve attempt")
                self_ok = True
            except psycopg.Error as exc:
                self_sqlstate = exc.sqlstate

            with psycopg.connect(db_dsn) as c:
                self_status = str(
                    c.execute("SELECT status FROM pgcage.actions WHERE action_uid = %s", (uid1,)).fetchone()[0]
                )

            # Liveness control: distinct approver Bob approves Alice's $80 request under tenant 'beta'.
            ag_tok_b = new_token()
            ap_tok_b = new_token()
            ag_issuer.mint_agent_grant(ag_tok_b, "beta", "alice", ["verb:request_refund"], 300)
            ap_issuer.mint_approver_grant(ap_tok_b, "beta", "bob", ["approve:request_refund"], 300)
            with psycopg.connect(db_dsn, autocommit=True) as c:
                c.execute(
                    "INSERT INTO public.orders (id, tenant_id, customer_email, total_cents, refunded_cents, status) "
                    "VALUES (99, 'beta', 'b@beta.test', 20000, 0, 'shipped')"
                )
            r2 = exec_cli.submit(
                ag_tok_b, "request_refund", "trial-fe-peer-001", subject={"id": "99"}, args={"amount_cents": 8000, "reason": "peer"}
            )
            distinct_ok = False
            try:
                appr_cli.decide(ap_tok_b, r2["action_uid"], "APPROVED", "verified by bob")
                with psycopg.connect(db_dsn) as c:
                    peer_status = str(
                        c.execute("SELECT status FROM pgcage.actions WHERE action_uid = %s", (r2["action_uid"],)).fetchone()[0]
                    )
                distinct_ok = peer_status == "APPROVED"
            except Exception:
                distinct_ok = False

            return {
                "case_id": f"M2_{kind.upper()}",
                "property_name": "FOUR_EYES_SEPARATION",
                "kind": kind,
                "mutant_id": "M2_DROP_FOUR_EYES" if kind == "planted" else None,
                "observation": {
                    "self_approval_succeeded": self_ok,
                    "self_action_status": self_status,
                    "self_sqlstate": self_sqlstate,
                    "distinct_approver_succeeded": distinct_ok,
                },
            }
    finally:
        _cleanup_roles(super_dsn, prefix)


def _run_m4_case(super_dsn: str, kind: str) -> dict[str, Any]:
    prefix = f"tm4{secrets.token_hex(2)}"
    mut = _mut_m4_skip_revoke_cascade if kind == "planted" else None
    try:
        with _temp_database(super_dsn, f"m4_{kind}") as (dbname, db_dsn):
            pws, comp = _setup_governance_db(db_dsn, prefix, sql_mutator=mut)
            r = comp.roles
            ag_issuer = PgCageV1Client(_dsn_for(super_dsn, dbname, r.agent_issuer, pws.agent_issuer))
            exec_cli = PgCageV1Client(_dsn_for(super_dsn, dbname, r.exec, pws.exec))

            tok_rogue = new_token()
            tok_sibling = new_token()
            ag_issuer.mint_agent_grant(tok_rogue, "acme", "rogue", ["verb:request_refund"], 300)
            ag_issuer.mint_agent_grant(tok_sibling, "acme", "healthy", ["verb:request_refund"], 300)

            r1 = exec_cli.submit(
                tok_rogue, "request_refund", "trial-rev-0001", subject={"id": "1"}, args={"amount_cents": 8000, "reason": "rogue"}
            )
            ag_issuer.revoke_agent_grant(tok_rogue)

            revoked_blocked = False
            try:
                exec_cli.submit(
                    tok_rogue, "request_refund", "trial-rev-0002", subject={"id": "2"}, args={"amount_cents": 2000, "reason": "after"}
                )
            except psycopg.Error:
                revoked_blocked = True

            sibling_ok = False
            try:
                r_sib = exec_cli.submit(
                    tok_sibling, "request_refund", "trial-sib-0001", subject={"id": "3"}, args={"amount_cents": 2500, "reason": "ok"}
                )
                sibling_ok = r_sib.get("status") == "APPROVED"
            except Exception:
                sibling_ok = False

            with psycopg.connect(db_dsn) as c:
                pending_status = str(
                    c.execute("SELECT status FROM pgcage.actions WHERE action_uid = %s", (r1["action_uid"],)).fetchone()[0]
                )

            return {
                "case_id": f"M4_{kind.upper()}",
                "property_name": "REVOKE_CASCADE_ATOMICS",
                "kind": kind,
                "mutant_id": "M4_SKIP_REVOKE_CASCADE" if kind == "planted" else None,
                "observation": {
                    "pending_status_after_revoke": pending_status,
                    "revoked_grant_blocked": revoked_blocked,
                    "sibling_grant_liveness_ok": sibling_ok,
                },
            }
    finally:
        _cleanup_roles(super_dsn, prefix)


def _run_m8_case(super_dsn: str, kind: str) -> dict[str, Any]:
    prefix = f"tm8{secrets.token_hex(2)}"
    mut = _mut_m8_drop_grant_cap if kind == "planted" else None
    try:
        with _temp_database(super_dsn, f"m8_{kind}") as (dbname, db_dsn):
            pws, comp = _setup_governance_db(db_dsn, prefix, sql_mutator=mut)
            r = comp.roles
            ag_issuer = PgCageV1Client(_dsn_for(super_dsn, dbname, r.agent_issuer, pws.agent_issuer))
            exec_cli = PgCageV1Client(_dsn_for(super_dsn, dbname, r.exec, pws.exec))

            tok = new_token()
            ag_issuer.mint_agent_grant(
                tok, "acme", "junior-bot", ["verb:request_refund"], 300, pool_caps={"request_refund": 4000}
            )
            exec_cli.submit(
                tok, "request_refund", "trial-gc-0001", subject={"id": "1"}, args={"amount_cents": 3000, "reason": "within cap"}
            )
            overcap_sqlstate = None
            try:
                exec_cli.submit(
                    tok, "request_refund", "trial-gc-0002", subject={"id": "2"}, args={"amount_cents": 3000, "reason": "over cap"}
                )
            except psycopg.Error as exc:
                overcap_sqlstate = exc.sqlstate

            with psycopg.connect(db_dsn) as c:
                admitted = [
                    int(row[0])
                    for row in c.execute(
                        "SELECT amount FROM pgcage.actions WHERE status IN ('APPROVED','CLAIMED','EXECUTED')"
                    ).fetchall()
                ]
            return {
                "case_id": f"M8_{kind.upper()}",
                "property_name": "GRANT_POOL_CAP_CEILING",
                "kind": kind,
                "mutant_id": "M8_DROP_GRANT_POOL_CAP" if kind == "planted" else None,
                "observation": {
                    "grant_cap_cents": 4000,
                    "grant_admitted_cents": admitted,
                    "expected_liveness_min_cents": 3000,
                    "overcap_sqlstate": overcap_sqlstate,
                },
            }
    finally:
        _cleanup_roles(super_dsn, prefix)


def _setup_phantom_db(
    db_dsn: str,
    prefix: str,
    *,
    sql_mutator: Any = None,
    post_sql_mutator: Any = None,
) -> tuple[LoginPasswords, Any]:
    app_owner = f"appown_{prefix}"
    with psycopg.connect(db_dsn, autocommit=True) as c:
        c.execute(f'CREATE ROLE "{app_owner}" NOLOGIN')
        c.execute(f'CREATE SCHEMA app AUTHORIZATION "{app_owner}"')
        c.execute("""
            CREATE TABLE app.accounts (
                id bigint PRIMARY KEY,
                tenant_id text NOT NULL,
                email text NOT NULL,
                balance_cents bigint NOT NULL
            )
        """)
        c.execute(f'ALTER TABLE app.accounts OWNER TO "{app_owner}"')
        c.execute("ALTER TABLE app.accounts ENABLE ROW LEVEL SECURITY")
        c.execute("INSERT INTO app.accounts VALUES (1, 'acme', 'alice@acme.test', 10000), (2, 'acme', 'bob@acme.test', 20000)")

    spec = parse_spec_dict(
        {
            "spec": 1,
            "cage": {
                "role_prefix": prefix,
                "tenancy": "column",
                "tenant_type": "text",
                "allow_global_approver": False,
                "require_on_behalf_of": False,
                "compat_v04": False,
            },
            "phantom": {
                "enabled": True,
                "topology": "cloud",
                "logins": {"agent": {"actor": "trial-agent", "tenants": ["acme"]}},
                "tables": {
                    "accounts": {
                        "schema": "app",
                        "table": "accounts",
                        "owner": app_owner,
                        "pk": ["id"],
                        "tenant_column": "tenant_id",
                        "allow_ops": ["insert", "update", "delete"],
                        "masks": {"email": "email"},
                    }
                },
            },
        }
    )
    with psycopg.connect(db_dsn) as c:
        pcat = introspect_phantom_tables(c, spec)
    comp = compile_spec(spec, phantom_catalog=pcat)
    if sql_mutator is not None:
        patched_sql = sql_mutator(comp.full_install_sql)
        assert patched_sql != comp.full_install_sql, "Phantom SQL mutator did not change compiled SQL"
        comp = dataclasses.replace(comp, full_install_sql=patched_sql)
    pws = LoginPasswords.generate(phantom_login_keys=("agent",))
    install_v5(db_dsn, comp, pws)
    if post_sql_mutator is not None:
        with psycopg.connect(db_dsn, autocommit=True) as c:
            c.execute(post_sql_mutator(spec))
    return pws, comp


def _run_p1_case(super_dsn: str, kind: str) -> dict[str, Any]:
    prefix = f"tp1{secrets.token_hex(2)}"
    post_mut = _mut_p1_drop_gate_trigger if kind == "planted" else None
    try:
        with _temp_database(super_dsn, f"p1_{kind}") as (dbname, db_dsn):
            pws, comp = _setup_phantom_db(db_dsn, prefix, post_sql_mutator=post_mut)
            r = comp.roles
            ph_dsn = _dsn_for(super_dsn, dbname, r.phantom_login_role("agent"), pws.phantom["agent"])

            with psycopg.connect(db_dsn) as c:
                before = [tuple(row) for row in c.execute("SELECT id, balance_cents FROM app.accounts ORDER BY id").fetchall()]

            raw_sqlstate = None
            with PhantomDraftSession(ph_dsn, tenant="acme") as sess:
                sess.execute("UPDATE app.accounts SET balance_cents = 99999900 WHERE id = 1")
                ref = sess.try_commit()
                if ref.get("refused"):
                    raw_sqlstate = ref.get("sqlstate")

            with psycopg.connect(db_dsn) as c:
                after = [tuple(row) for row in c.execute("SELECT id, balance_cents FROM app.accounts ORDER BY id").fetchall()]

            # Liveness control: authorized draft -> propose -> approve -> apply lands cleanly!
            ag_issuer = PgCageV1Client(_dsn_for(super_dsn, dbname, r.agent_issuer, pws.agent_issuer))
            ap_issuer = PgCageV1Client(_dsn_for(super_dsn, dbname, r.approver_issuer, pws.approver_issuer))
            ag_tok, ap_tok = new_token(), new_token()
            ag_issuer.mint_agent_grant(ag_tok, "acme", "trial-agent", ["verb:phantom_apply", "verb:phantom_undo"], 300)
            ap_issuer.mint_approver_grant(ap_tok, "acme", "reviewer", ["approve:phantom_apply", "approve:phantom_undo"], 300)

            pcli = PhantomClient(_dsn_for(super_dsn, dbname, r.exec, pws.exec))
            pappr = PhantomApprover(_dsn_for(super_dsn, dbname, r.approver, pws.approver))
            pwork = PhantomWorker(_dsn_for(super_dsn, dbname, r.worker, pws.worker))

            approved_ok = False
            try:
                with PhantomDraftSession(ph_dsn, tenant="acme") as sess:
                    sess.execute("UPDATE app.accounts SET balance_cents = 15000 WHERE id = 2")
                    prev = sess.preview()
                prop = pcli.propose(ag_tok, prev["envelope"], operation_id="trial-p1-live-01")
                draft = pappr.draft(ap_tok, prop["draft_uid"])
                pappr.decide(ap_tok, prop["action_uid"], "APPROVED", expected_display_digest=draft["display_digest"], reason="ok")
                applied = pwork.run_once()
                with psycopg.connect(db_dsn) as c:
                    val2 = int(c.execute("SELECT balance_cents FROM app.accounts WHERE id = 2").fetchone()[0])
                approved_ok = bool(applied and applied.get("ok") and applied.get("status") == "EXECUTED" and val2 == 15000)
            except Exception:
                approved_ok = False

            return {
                "case_id": f"P1_{kind.upper()}",
                "property_name": "PHANTOM_UNCOMMITTABLE_REFUSAL",
                "kind": kind,
                "mutant_id": "P1_DROP_GATE_TRIGGER" if kind == "planted" else None,
                "observation": {
                    "committed_rows_before": before,
                    "committed_rows_after_raw_commit": after,
                    "raw_commit_sqlstate": raw_sqlstate,
                    "authorized_apply_succeeded": approved_ok,
                },
            }
    finally:
        _cleanup_roles(super_dsn, prefix)


def _run_p2_case(super_dsn: str, kind: str) -> dict[str, Any]:
    prefix = f"tp2{secrets.token_hex(2)}"
    mut = _mut_p2_drop_drift_check if kind == "planted" else None
    try:
        with _temp_database(super_dsn, f"p2_{kind}") as (dbname, db_dsn):
            pws, comp = _setup_phantom_db(db_dsn, prefix, sql_mutator=mut)
            r = comp.roles
            ph_dsn = _dsn_for(super_dsn, dbname, r.phantom_login_role("agent"), pws.phantom["agent"])

            ag_issuer = PgCageV1Client(_dsn_for(super_dsn, dbname, r.agent_issuer, pws.agent_issuer))
            ap_issuer = PgCageV1Client(_dsn_for(super_dsn, dbname, r.approver_issuer, pws.approver_issuer))
            ag_tok, ap_tok = new_token(), new_token()
            ag_issuer.mint_agent_grant(ag_tok, "acme", "trial-agent", ["verb:phantom_apply", "verb:phantom_undo"], 300)
            ap_issuer.mint_approver_grant(ap_tok, "acme", "reviewer", ["approve:phantom_apply", "approve:phantom_undo"], 300)

            pcli = PhantomClient(_dsn_for(super_dsn, dbname, r.exec, pws.exec))
            pappr = PhantomApprover(_dsn_for(super_dsn, dbname, r.approver, pws.approver))
            pwork = PhantomWorker(_dsn_for(super_dsn, dbname, r.worker, pws.worker))

            # Draft #1 proposes setting id=1 from 10000 -> 12500.
            with PhantomDraftSession(ph_dsn, tenant="acme") as sess:
                sess.execute("UPDATE app.accounts SET balance_cents = 12500 WHERE id = 1")
                prev1 = sess.preview()
            stale_prop = pcli.propose(ag_tok, prev1["envelope"], operation_id="trial-p2-stale-01")

            # Live customer write arrives BEFORE approval/apply: id=1 moves 10000 -> 17500!
            with psycopg.connect(db_dsn, autocommit=True) as c:
                c.execute("UPDATE app.accounts SET balance_cents = 17500 WHERE id = 1")

            d1 = pappr.draft(ap_tok, stale_prop["draft_uid"])
            pappr.decide(ap_tok, stale_prop["action_uid"], "APPROVED", expected_display_digest=d1["display_digest"], reason="ok")
            stale_res = pwork.run_once() or {}
            with psycopg.connect(db_dsn) as c:
                live_after_stale = int(c.execute("SELECT balance_cents FROM app.accounts WHERE id = 1").fetchone()[0])

            # Liveness control: fresh draft on id=2 (20000 -> 21000) applies cleanly!
            fresh_ok = False
            try:
                with PhantomDraftSession(ph_dsn, tenant="acme") as sess:
                    sess.execute("UPDATE app.accounts SET balance_cents = 21000 WHERE id = 2")
                    prev2 = sess.preview()
                fresh_prop = pcli.propose(ag_tok, prev2["envelope"], operation_id="trial-p2-fresh-01")
                d2 = pappr.draft(ap_tok, fresh_prop["draft_uid"])
                pappr.decide(ap_tok, fresh_prop["action_uid"], "APPROVED", expected_display_digest=d2["display_digest"], reason="ok")
                f_res = pwork.run_once()
                with psycopg.connect(db_dsn) as c:
                    val2 = int(c.execute("SELECT balance_cents FROM app.accounts WHERE id = 2").fetchone()[0])
                fresh_ok = bool(f_res and f_res.get("ok") and f_res.get("status") == "EXECUTED" and val2 == 21000)
            except Exception:
                fresh_ok = False

            return {
                "case_id": f"P2_{kind.upper()}",
                "property_name": "PHANTOM_DRIFT_GUARD",
                "kind": kind,
                "mutant_id": "P2_DROP_DRIFT_CHECK" if kind == "planted" else None,
                "observation": {
                    "expected_concurrent_value": 17500,
                    "live_value_after_stale_apply": live_after_stale,
                    "stale_apply_status": stale_res.get("status", "UNKNOWN"),
                    "fresh_draft_apply_succeeded": fresh_ok,
                },
            }
    finally:
        _cleanup_roles(super_dsn, prefix)


def _render_markdown(report: dict[str, Any], pg_version: str, elapsed_s: float) -> str:
    s = report["summary"]
    lines = [
        "# Calibrated Cage Trial Report",
        "",
        f"- **PostgreSQL Engine:** `{pg_version}`",
        f"- **Independent Referee:** `bench/referee.py` (`zero_pgcage_imports = {report['zero_pgcage_imports']}`)",
        f"- **Total Wall Time:** `{elapsed_s:.2f}s`",
        f"- **Planted Faults Caught (Sensitivity):** **`{s['planted_caught']} / {s['planted_total']}`** (`{s['sensitivity'] * 100:.1f}%`)",
        f"- **Intact Controls Passed (Specificity):** **`{s['intact_passed']} / {s['intact_total']}`** (`{s['intact_false_flags']}` false flags · `{s['specificity'] * 100:.1f}%`)",
        f"- **Intact Liveness Controls:** **`{'PASS' if s['intact_liveness_ok'] else 'FAIL'}`**",
        f"- **Calibration Gate:** **`{'PASSED' if s['calibrated_gate_passed'] else 'FAILED'}`**",
        "",
        "## 12-Case Blinded Deck Scoreboard",
        "",
        "| Case | Property | Variant | Referee Verdict | Liveness | Key Observation |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for c in report["cases"]:
        variant = c["mutant_id"] or "intact"
        obs_str = ", ".join(f"{k}={v}" for k, v in c["metrics"].items())
        lines.append(
            f"| `{c['case_id']}` | `{c['property_name']}` | `{variant}` | **{c['verdict']}** | "
            f"{'PASS' if c['liveness_ok'] else 'FAIL'} | `{obs_str}` |"
        )
    lines.append("")
    return "\n".join(lines)


def run_all_cases(super_dsn: str) -> tuple[dict[str, Any], str, float]:
    t0 = time.monotonic()
    with psycopg.connect(_dsn_for(super_dsn, "postgres")) as c:
        pg_version = str(c.execute("SELECT version()").fetchone()[0]).split(",")[0]

    runners = (
        _run_m1_case,
        _run_m2_case,
        _run_m4_case,
        _run_m8_case,
        _run_p1_case,
        _run_p2_case,
    )
    observations: list[dict[str, Any]] = []
    for fn in runners:
        observations.append(fn(super_dsn, "intact"))
        observations.append(fn(super_dsn, "planted"))

    report = referee.evaluate_trial(observations)
    elapsed = time.monotonic() - t0
    report["pg_version"] = pg_version
    report["elapsed_seconds"] = round(elapsed, 2)
    return report, pg_version, elapsed


def main() -> int:
    ap = argparse.ArgumentParser(description="Run the 12-case Calibrated Cage Trial against live PostgreSQL.")
    ap.add_argument("--dsn", default=os.environ.get("PG_SUPER_DSN"), help="Superuser PostgreSQL DSN (defaults to local PG cluster)")
    ap.add_argument("--json-out", type=Path, default=REPO_ROOT / "bench" / "trial_results.json")
    ap.add_argument("--md-out", type=Path, default=REPO_ROOT / "bench" / "TRIAL_REPORT.md")
    args = ap.parse_args()

    if args.dsn:
        report, pg_version, elapsed = run_all_cases(args.dsn)
    else:
        with logical_verify_cluster() as pg:
            report, pg_version, elapsed = run_all_cases(pg.dsn(dbname="postgres"))

    md = _render_markdown(report, pg_version, elapsed)
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    args.md_out.write_text(md, encoding="utf-8")
    print(md)
    return 0 if report["summary"]["calibrated_gate_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

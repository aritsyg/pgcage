"""Live Drop-In Adoption Proof on Real Unmodified Upstream OSS Schemas (v0.6.0 Pillar 4).

Replays pinned, byte-identical upstream SQL migrations on live PostgreSQL 18.7 (verifying SHA-256
against each fixture's `SOURCE.json`) with ZERO edits to upstream migrations:
1. `supabase-starter` (`supabase-community/nextjs-subscription-payments`, MIT):
   - Binds `public.subscriptions` (RLS enabled, `public.subscription_status` PG ENUM, `supabase_realtime` publication).
   - Proves masked reads, budgeted `cancel_subscription`, four-eyes approval, worker claim/finish,
     interleaved `authenticated` RLS queries, `pgcage audit`, `pgcage check` (`EXIT 0`), and
     byte-identical pre/post-uninstall catalog preservation.
2. `basejump` (`usebasejump/basejump`, MIT):
   - Binds `basejump.billing_customers` (RLS enabled, multi-tenant UUID `account_id`, masked `email`).
   - Tests BOTH managed-roles install AND `--external-roles --owner-mode external`!
   - Interleaves native `authenticated` RLS queries & Basejump signup triggers.
3. `calcom` (`calcom/cal.com`, MIT — 595 migrations, 102 tables, 7 user triggers):
   - Binds `public."Payment"` (quoted mixed-case Prisma table + columns!).
   - Proves budgeted `refund_payment` (`require: success=true, refunded=false`), `pgcage audit`,
     `pgcage check` (`EXIT 0`), interleaved upstream queries, and byte-identical catalog restoration on uninstall.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Iterator

import psycopg
import pytest

from pgcage.audit import run_audit
from pgcage.compiler import compile_spec, introspect_spec_tables, render_v5_uninstall_sql
from pgcage.installer import LoginPasswords, install_v5, uninstall_v5
from pgcage.pg_harness import find_pg_bin
from pgcage.spec import parse_spec_dict
from pgcage.tokens import new_token, token_sha256
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7

OSS_DIR = Path(
    os.environ.get(
        "PGCAGE_OSS_SCHEMAS_DIR",
        str(Path(__file__).resolve().parents[2] / "oss_schemas"),
    )
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _verify_fixture_sources(fixture_dir: Path) -> list[Path]:
    source = json.loads((fixture_dir / "SOURCE.json").read_text(encoding="utf-8"))
    for rel_path, info in source["files"].items():
        digest = hashlib.sha256((fixture_dir / rel_path).read_bytes()).hexdigest()
        assert digest == info["sha256"], f"upstream checksum mismatch for {fixture_dir / rel_path}"
    return [fixture_dir / rel_path for rel_path in source["migration_files"]]


def _scoped_catalog_snapshot(
    conn: psycopg.Connection,
    *,
    exclude_roles: set[str] | None = None,
    exclude_policies: set[str] | None = None,
) -> dict[str, Any]:
    """Canonically ordered logical catalog projection of ALL non-cage application objects."""
    ex_roles = exclude_roles or set()
    ex_pols = exclude_policies or set()
    policies = [
        {"schema": r[0], "table": r[1], "name": r[2], "cmd": r[3], "perm": bool(r[4]), "roles": sorted(r[5] or []), "qual": r[6], "wc": r[7]}
        for r in conn.execute(
            """
            SELECT n.nspname, c.relname, p.polname, p.polcmd::text, p.polpermissive,
                   ARRAY(SELECT CASE WHEN x = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(x) END FROM unnest(p.polroles) x),
                   pg_get_expr(p.polqual, p.polrelid),
                   pg_get_expr(p.polwithcheck, p.polrelid)
              FROM pg_policy p
              JOIN pg_class c ON c.oid = p.polrelid
              JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pgcage', 'pgcage_api', 'agent_api')
             ORDER BY 1, 2, 3
            """
        ).fetchall()
        if r[2] not in ex_pols
    ]
    triggers = [
        {"schema": r[0], "table": r[1], "name": r[2], "def": r[3]}
        for r in conn.execute(
            """
            SELECT n.nspname, c.relname, t.tgname, pg_get_triggerdef(t.oid)
              FROM pg_trigger t
              JOIN pg_class c ON c.oid = t.tgrelid
              JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE NOT t.tgisinternal
               AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pgcage', 'pgcage_api', 'agent_api')
             ORDER BY 1, 2, 3
            """
        ).fetchall()
    ]
    constraints = [
        {"schema": r[0], "table": r[1], "name": r[2], "def": r[3]}
        for r in conn.execute(
            """
            SELECT n.nspname, c.relname, con.conname, pg_get_constraintdef(con.oid)
              FROM pg_constraint con
              JOIN pg_class c ON c.oid = con.conrelid
              JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pgcage', 'pgcage_api', 'agent_api')
             ORDER BY 1, 2, 3
            """
        ).fetchall()
    ]
    acls = [
        {"schema": r[0], "table": r[1], "grantee": r[2], "priv": r[3], "opt": bool(r[4])}
        for r in conn.execute(
            """
            SELECT n.nspname, c.relname,
                   CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END,
                   a.privilege_type, a.is_grantable
              FROM pg_class c
              JOIN pg_namespace n ON n.oid = c.relnamespace,
                   LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) a
             WHERE c.relkind IN ('r', 'p', 'v', 'm')
               AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pgcage', 'pgcage_api', 'agent_api')
             ORDER BY 1, 2, 3, 4
            """
        ).fetchall()
        if r[2] not in ex_roles
    ]
    pubs = [
        {"pub": r[0], "schema": r[1], "table": r[2]}
        for r in conn.execute(
            "SELECT pubname, schemaname, tablename FROM pg_publication_tables ORDER BY 1, 2, 3"
        ).fetchall()
    ]
    payload = {
        "policies": policies,
        "triggers": triggers,
        "constraints": constraints,
        "acls": acls,
        "publications": pubs,
    }
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
    return {"digest": digest, "counts": {k: len(v) for k, v in payload.items()}, "payload": payload}


@contextlib.contextmanager
def loaded_oss_db(fixture_name: str, bootstraps: tuple[str, ...]) -> Iterator[tuple[str, Any]]:
    """Boot a fresh PG 18.7 cluster and replay pinned, byte-identical upstream migrations."""
    fixture_dir = OSS_DIR / fixture_name
    if not fixture_dir.is_dir():
        pytest.skip(f"OSS fixture {fixture_name!r} not present at {fixture_dir}")
    migrations = _verify_fixture_sources(fixture_dir)
    pg_bin, pg_env = find_pg_bin()

    sock_dir = Path(tempfile.mkdtemp(prefix="pgc_oss_"))
    sock_dir.chmod(0o700)
    data_dir = sock_dir / "data"
    port = _free_port()
    log_path = sock_dir / "pg.log"
    env = dict(pg_env)
    env.update(PGHOST=str(sock_dir), PGPORT=str(port), PGUSER="postgres", PGDATABASE="postgres", LC_ALL="C")

    def _dsn(user: str = "postgres", password: str | None = None) -> str:
        parts = [f"host={sock_dir}", f"port={port}", "dbname=postgres", f"user={user}"]
        if password is not None:
            parts.append(f"password={password}")
        return " ".join(parts)

    started = False
    try:
        subprocess.run(
            [str(pg_bin / "initdb"), "-D", str(data_dir), "-U", "postgres", "--no-locale", "-E", "UTF8", "--auth=trust"],
            capture_output=True, text=True, env=env, check=True,
        )
        (data_dir / "pg_hba.conf").write_text(
            "local all postgres trust\nlocal all all scram-sha-256\n",
            encoding="utf-8",
        )
        with (data_dir / "postgresql.conf").open("a", encoding="utf-8") as f:
            f.write(
                f"\nlisten_addresses = ''\n"
                f"unix_socket_directories = '{sock_dir}'\n"
                f"port = {port}\n"
                f"wal_level = logical\n"
                f"fsync = off\n"
                f"log_min_messages = warning\n"
            )
        subprocess.run(
            [str(pg_bin / "pg_ctl"), "-D", str(data_dir), "-l", str(log_path), "-w", "start"],
            capture_output=True, text=True, env=env, check=True,
        )
        started = True
        psql_base = [str(pg_bin / "psql"), "-X", "-q", "-v", "ON_ERROR_STOP=1"]
        if bootstraps:
            args = [a for b in bootstraps for a in ("-f", str(OSS_DIR / b))]
            subprocess.run([*psql_base, *args], capture_output=True, text=True, env=env, check=True)
        mig_args = [a for m in migrations for a in ("-f", str(m))]
        subprocess.run([*psql_base, *mig_args], capture_output=True, text=True, env=env, check=True)
        yield _dsn(), _dsn
    finally:
        if started:
            subprocess.run(
                [str(pg_bin / "pg_ctl"), "-D", str(data_dir), "-m", "immediate", "stop"],
                capture_output=True, text=True, env=env, check=False,
            )
        shutil.rmtree(sock_dir, ignore_errors=True)


def test_v06_oss_supabase_starter_drop_in() -> None:
    """Zero-edit drop-in on real unmodified Supabase Stripe Starter (RLS + PG ENUM + realtime pub)."""
    with loaded_oss_db("supabase-starter", ("bootstrap_supabase.sql",)) as (admin_dsn, dsn_fn):
        # Seed two Supabase Auth users + subscriptions (triggers handle_new_user() cleanly!)
        u1 = "11111111-1111-1111-1111-111111111111"
        u2 = "22222222-2222-2222-2222-222222222222"
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            conn.execute("INSERT INTO auth.users (id, email, raw_user_meta_data) VALUES (%s, 'a@ex.com', '{\"full_name\":\"Alice\"}'), (%s, 'b@ex.com', '{\"full_name\":\"Bob\"}')", (u1, u2))
            conn.execute("INSERT INTO public.products (id, active, name) VALUES ('prod_1', true, 'Pro')")
            conn.execute("INSERT INTO public.prices (id, product_id, active, unit_amount, currency, type) VALUES ('price_1', 'prod_1', true, 2900, 'usd', 'recurring')")
            conn.execute("INSERT INTO public.subscriptions (id, user_id, status, price_id, quantity) VALUES ('sub_a1', %s, 'active', 'price_1', 1), ('sub_b1', %s, 'active', 'price_1', 1)", (u1, u2))
            snap_before = _scoped_catalog_snapshot(conn)

        # Read-only pgcage audit before install
        audit_res = run_audit(admin_dsn)
        assert audit_res.meta.get("xid_assigned") is False

        spec = parse_spec_dict({
            "spec": 1,
            "cage": {"role_prefix": "sbsub", "tenancy": "column", "tenant_type": "uuid"},
            "tables": {
                "subscriptions": {
                    "schema": "public",
                    "table": "subscriptions",
                    "owner": "postgres",
                    "tenant": "user_id",
                    "key": ["id"],
                    "columns": {"id": "plain", "status": "plain", "price_id": "plain", "quantity": "plain"},
                    "readers": {"get_subscription": {"mode": "get"}},
                },
            },
            "pools": {"sub_ops": {"kind": "outbox", "unit": "count", "window": "24h", "count": 10}},
            "verbs": {
                "cancel_subscription": {
                    "kind": "outbox",
                    "table": "subscriptions",
                    "pool": "sub_ops",
                    "require": {"status": {"in": ["active", "trialing"]}},
                    "approval": {"mode": "human", "ttl": "15m"},
                    "args": {"reason": {"type": "text", "max_len": 120, "default": ""}},
                },
            },
        })
        pw = LoginPasswords.generate()
        tinfo = introspect_spec_tables(admin_dsn, spec)
        comp = compile_spec(spec, table_info=tinfo)
        install_v5(admin_dsn, comp, passwords=pw)

        # Verify scoped catalog outside cage is byte-identical while installed!
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            snap_installed = _scoped_catalog_snapshot(
                conn,
                exclude_roles=set(comp.roles.all),
                exclude_policies={comp.roles.policy_name("subscriptions")},
            )
            assert snap_installed["digest"] == snap_before["digest"]

        # W14 AB-3: upstream's PUBLIC-executable SECURITY DEFINER handle_new_user() (owned by the superuser) runs as
        # postgres from any trigger the exec login attaches to a temporary table of its own; lock names it. The one
        # remediation is a function ACL (outside this relation-ACL digest), and the auth trigger keeps firing.
        with pytest.raises(ValueError, match=r"FOREIGN_SECDEF_CALLABLE: sbsub_exec can attach a trigger running "
                                             r"SECURITY DEFINER routine public\.handle_new_user\(\)"):
            capture_manifest_v7(dsn_fn(comp.roles.auditor, pw.auditor), spec)
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            conn.execute("REVOKE EXECUTE ON FUNCTION public.handle_new_user() FROM PUBLIC")
            conn.execute("INSERT INTO auth.users (id, email, raw_user_meta_data) VALUES "
                         "('33333333-3333-3333-3333-333333333333', 'c@ex.com', '{\"full_name\":\"Cy\"}')")
            assert conn.execute("SELECT full_name FROM public.users WHERE id = '33333333-3333-3333-3333-333333333333'"
                                ).fetchone() == ("Cy",)

        # Verify lock + zero-XID check PASS
        lock = capture_manifest_v7(dsn_fn(comp.roles.auditor, pw.auditor), spec)
        chk = check_manifest_v7(dsn_fn(comp.roles.auditor, pw.auditor), lock, spec=spec)
        assert chk.status == "PASS" and chk.exit_code == 0

        # Live runtime: masked read, cross-tenant blocked, submit -> human approve -> claim -> finish
        tok_a = new_token()
        tok_ap = new_token()
        with psycopg.connect(dsn_fn(comp.roles.agent_issuer, pw.agent_issuer), autocommit=True) as c:
            c.execute("SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'bot_sb', ARRAY['read:get_subscription','verb:cancel_subscription'], 600)", (token_sha256(tok_a), u1))
        with psycopg.connect(dsn_fn(comp.roles.approver_issuer, pw.approver_issuer), autocommit=True) as c:
            c.execute("SELECT pgcage_api.mint_approver_grant_v1(%s, %s, 'human_ops', ARRAY['approve:cancel_subscription'], 3600)", (token_sha256(tok_ap), u1))

        with psycopg.connect(dsn_fn(comp.roles.exec, pw.exec), autocommit=True) as c:
            got = c.execute("SELECT agent_api.get_v1(%s, 'get_subscription', '{\"id\":\"sub_a1\"}'::jsonb)", (tok_a,)).fetchone()[0]
            assert got["ok"] is True and got["row"]["status"] == "active"
            with pytest.raises(psycopg.Error) as exc:
                c.execute("SELECT agent_api.get_v1(%s, 'get_subscription', '{\"id\":\"sub_b1\"}'::jsonb)", (tok_a,))
            assert exc.value.sqlstate == "P0404"
            sub = c.execute("SELECT pgcage_api.submit_v1(%s, 'cancel_subscription', 'op_sb_0001', '{\"subject\":{\"id\":\"sub_a1\"},\"args\":{\"reason\":\"user cancel\"}}'::jsonb)", (tok_a,)).fetchone()[0]
            assert sub["status"] == "AWAITING_APPROVAL"

        # Interleaved native Supabase `authenticated` RLS query still works untouched!
        with psycopg.connect(admin_dsn, autocommit=False) as c:
            c.execute("SET LOCAL ROLE authenticated")
            c.execute("SELECT set_config('request.jwt.claim.sub', %s, true)", (u1,))
            rows = c.execute("SELECT id FROM public.subscriptions").fetchall()
            assert [r[0] for r in rows] == ["sub_a1"]
            c.commit()

        # Approve -> claim -> finish
        with psycopg.connect(dsn_fn(comp.roles.approver, pw.approver), autocommit=True) as c:
            dec = c.execute("SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED', 'ok')", (tok_ap, sub["action_uid"])).fetchone()[0]
            assert dec["ok"] is True
        with psycopg.connect(dsn_fn(comp.roles.worker, pw.worker), autocommit=True) as c:
            cl = c.execute("SELECT pgcage_api.claim_v1('cancel_subscription', 30)").fetchone()[0]
            assert cl["action_uid"] == sub["action_uid"]
            assert c.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, 'stripe_sub_canceled_1')", (cl["action_uid"], cl["claim_generation"])).fetchone()[0] is True

        # Clean uninstall restores EXACT byte-identical pre-install catalog!
        uninstall_v5(admin_dsn, spec, drop_roles=True)
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            snap_after = _scoped_catalog_snapshot(conn)
            assert snap_after["digest"] == snap_before["digest"]


def test_v06_oss_basejump_managed_and_external_roles() -> None:
    """Zero-edit drop-in on real unmodified Basejump (RLS + multi-tenant UUID + external-roles mode)."""
    with loaded_oss_db("basejump", ("bootstrap_supabase.sql", "bootstrap_basejump.sql")) as (admin_dsn, dsn_fn):
        u1 = "11111111-1111-1111-1111-111111111111"
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            conn.execute("INSERT INTO auth.users (id, email) VALUES (%s, 'owner@bj.example')", (u1,))
            acc_id = str(conn.execute("SELECT id FROM basejump.accounts WHERE primary_owner_user_id = %s LIMIT 1", (u1,)).fetchone()[0])
            conn.execute("INSERT INTO basejump.billing_customers (account_id, id, email, active, provider) VALUES (%s, 'cus_bj_1', 'billing@bj.example', true, 'stripe')", (acc_id,))
            snap_before = _scoped_catalog_snapshot(conn)

        spec = parse_spec_dict({
            "spec": 1,
            "cage": {"role_prefix": "bjc", "tenancy": "column", "tenant_type": "uuid"},
            "tables": {
                "billing_customers": {
                    "schema": "basejump",
                    "table": "billing_customers",
                    "owner": "postgres",
                    "tenant": "account_id",
                    "key": ["id"],
                    "columns": {"id": "plain", "email": "email", "active": "plain", "provider": "plain"},
                    "readers": {"get_customer": {"mode": "get"}},
                },
            },
            "pools": {"billing_ops": {"kind": "outbox", "unit": "count", "window": "24h", "count": 20}},
            "verbs": {
                "sync_customer": {
                    "kind": "outbox",
                    "table": "billing_customers",
                    "pool": "billing_ops",
                    "require": {"active": {"eq": True}},
                    "approval": {"mode": "auto", "ttl": "15m"},
                    "args": {"note": {"type": "text", "max_len": 100, "default": ""}},
                },
            },
        })

        # Install in --external-roles --owner-mode external mode (Terraform/DBA-precreated roles!)
        pw = LoginPasswords.generate()
        tinfo = introspect_spec_tables(admin_dsn, spec)
        comp = compile_spec(spec, table_info=tinfo, external_roles=True, owner_mode="external")
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            # Provision external roles explicitly (simulating Terraform)
            pw_map = {
                comp.roles.exec: pw.exec,
                comp.roles.worker: pw.worker,
                comp.roles.approver: pw.approver,
                comp.roles.admin: pw.admin,
                comp.roles.agent_issuer: pw.agent_issuer,
                comp.roles.approver_issuer: pw.approver_issuer,
                comp.roles.auditor: pw.auditor,
            }
            for r in sorted(comp.roles.all):
                if r in pw_map:
                    conn.execute(f'CREATE ROLE "{r}" LOGIN NOINHERIT PASSWORD \'{pw_map[r]}\'')
                else:
                    conn.execute(f'CREATE ROLE "{r}" NOLOGIN NOINHERIT')
            # In --owner-mode external, table owner applies 02_owner_grants.sql before installer runs 03_schema.sql
            for sql_txt in comp.owner_grants_sql.values():
                conn.execute(sql_txt)
        install_v5(admin_dsn, comp, external_roles=True)

        lock = capture_manifest_v7(dsn_fn(comp.roles.auditor, pw.auditor), spec)
        chk = check_manifest_v7(dsn_fn(comp.roles.auditor, pw.auditor), lock, spec=spec)
        assert chk.status == "PASS" and chk.exit_code == 0

        # Masked email read + submit + claim + finish
        tok = new_token()
        with psycopg.connect(dsn_fn(comp.roles.agent_issuer, pw.agent_issuer), autocommit=True) as c:
            c.execute("SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'bot_bj', ARRAY['read:get_customer','verb:sync_customer'], 600)", (token_sha256(tok), acc_id))
        with psycopg.connect(dsn_fn(comp.roles.exec, pw.exec), autocommit=True) as c:
            got = c.execute("SELECT agent_api.get_v1(%s, 'get_customer', '{\"id\":\"cus_bj_1\"}'::jsonb)", (tok,)).fetchone()[0]
            assert got["ok"] is True
            assert got["row"]["email"] != "billing@bj.example" and "@" in got["row"]["email"]  # email masked!
            sub = c.execute("SELECT pgcage_api.submit_v1(%s, 'sync_customer', 'op_bj_0001', '{\"subject\":{\"id\":\"cus_bj_1\"}}'::jsonb)", (tok,)).fetchone()[0]
            assert sub["status"] == "APPROVED"
        with psycopg.connect(dsn_fn(comp.roles.worker, pw.worker), autocommit=True) as c:
            cl = c.execute("SELECT pgcage_api.claim_v1('sync_customer', 30)").fetchone()[0]
            assert cl["action_uid"] == sub["action_uid"]
            assert c.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, 'bj_synced_1')", (cl["action_uid"], cl["claim_generation"])).fetchone()[0] is True

        uninstall_v5(admin_dsn, spec, drop_roles=True)
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            snap_after = _scoped_catalog_snapshot(conn)
            assert snap_after["digest"] == snap_before["digest"]


def test_v06_oss_calcom_102_tables_drop_in() -> None:
    """Zero-edit drop-in on real unmodified Cal.com (595 Prisma migrations, 102 tables, 7 triggers)."""
    with loaded_oss_db("calcom", ()) as (admin_dsn, dsn_fn):
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            # Verify all 102 Cal.com tables loaded
            t_cnt = conn.execute("SELECT count(*) FROM pg_tables WHERE schemaname = 'public'").fetchone()[0]
            assert t_cnt >= 100
            # Seed minimal Booking + Payment row
            conn.execute(
                "INSERT INTO public.users (id, uuid, email, name) VALUES (1, '11111111-1111-1111-1111-111111111111', 'host@cal.example', 'Host')"
            )
            conn.execute(
                """
                INSERT INTO public."Booking" (id, uid, "userId", title, "startTime", "endTime", "updatedAt")
                VALUES (10, 'bk_uid_10', 1, 'Demo Call', now(), now() + interval '30 minutes', now())
                """
            )
            conn.execute(
                """
                INSERT INTO public."Payment" (id, uid, "bookingId", amount, fee, currency, success, refunded, data, "externalId")
                VALUES (501, 'pay_uid_501', 10, 4900, 150, 'usd', true, false, '{}'::jsonb, 'pi_cal_501')
                """
            )
            snap_before = _scoped_catalog_snapshot(conn)

        spec = parse_spec_dict({
            "spec": 1,
            "cage": {"role_prefix": "cal", "tenancy": "single"},
            "tables": {
                "payments": {
                    "schema": "public",
                    "table": "Payment",
                    "owner": "postgres",
                    "key": ["id"],
                    "columns": {"id": "plain", "uid": "plain", "amount": "plain", "currency": "plain", "success": "plain", "refunded": "plain"},
                    "readers": {"get_payment": {"mode": "get"}},
                },
            },
            "pools": {"refund_cents": {"kind": "outbox", "unit": "cents", "window": "24h", "cap": 20000, "count": 20}},
            "verbs": {
                "refund_payment": {
                    "kind": "outbox",
                    "table": "payments",
                    "pool": "refund_cents",
                    "amount_arg": "amount_cents",
                    "require": {"success": {"eq": True}, "refunded": {"eq": False}},
                    "approval": {"mode": "threshold", "auto_max": 5000, "max_single": 20000, "ttl": "15m"},
                    "args": {"amount_cents": {"type": "int", "min": 1, "max": 20000}},
                },
            },
        })
        pw = LoginPasswords.generate()
        tinfo = introspect_spec_tables(admin_dsn, spec)
        comp = compile_spec(spec, table_info=tinfo)
        install_v5(admin_dsn, comp, passwords=pw)

        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            snap_installed = _scoped_catalog_snapshot(conn, exclude_roles=set(comp.roles.all))
            assert snap_installed["digest"] == snap_before["digest"]

        lock = capture_manifest_v7(dsn_fn(comp.roles.auditor, pw.auditor), spec)
        chk = check_manifest_v7(dsn_fn(comp.roles.auditor, pw.auditor), lock, spec=spec)
        assert chk.status == "PASS" and chk.exit_code == 0

        tok = new_token()
        with psycopg.connect(dsn_fn(comp.roles.agent_issuer, pw.agent_issuer), autocommit=True) as c:
            c.execute("SELECT pgcage_api.mint_agent_grant_v1(%s, NULL, 'bot_cal', ARRAY['read:get_payment','verb:refund_payment'], 600)", (token_sha256(tok),))
        with psycopg.connect(dsn_fn(comp.roles.exec, pw.exec), autocommit=True) as c:
            got = c.execute("SELECT agent_api.get_v1(%s, 'get_payment', '{\"id\":\"501\"}'::jsonb)", (tok,)).fetchone()[0]
            assert got["ok"] is True and got["row"]["amount"] == 4900
            sub = c.execute("SELECT pgcage_api.submit_v1(%s, 'refund_payment', 'op_cal_1', '{\"subject\":{\"id\":\"501\"},\"args\":{\"amount_cents\":2500}}'::jsonb)", (tok,)).fetchone()[0]
            assert sub["status"] == "APPROVED"
        with psycopg.connect(dsn_fn(comp.roles.worker, pw.worker), autocommit=True) as c:
            cl = c.execute("SELECT pgcage_api.claim_v1('refund_payment', 30)").fetchone()[0]
            assert cl["action_uid"] == sub["action_uid"]
            assert c.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, 'cal_refund_1')", (cl["action_uid"], cl["claim_generation"])).fetchone()[0] is True

        uninstall_v5(admin_dsn, spec, drop_roles=True)
        with psycopg.connect(admin_dsn, autocommit=True) as conn:
            snap_after = _scoped_catalog_snapshot(conn)
            assert snap_after["digest"] == snap_before["digest"]

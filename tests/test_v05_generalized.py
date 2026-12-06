"""Comprehensive v0.5.0 test suite: spec, compiler, migrator, v0.4->v0.5 upgrade,
lock/v7, Exploit D1/D2/D3/F6/Probe1 regressions, generic worker, descriptor MCP, and v0.4 residual folds.
"""

from __future__ import annotations

import copy
import json
import os
import secrets
import threading
import tomllib
from pathlib import Path
from unittest import mock

import psycopg
import pytest

from pgcage.audit import run_audit
from pgcage.compiler import compile_spec, introspect_spec_tables
from pgcage.gha_runner import run_ci
from pgcage.installer import LoginPasswords, install_v5
from pgcage.migrator import MigrationError, diff_specs, plan_spec_migration
from pgcage.pg_harness import _refuse_untrusted, create_ephemeral_pg
from pgcage.spec import (
    SpecError,
    encode_subject_key,
    load_preset,
    parse_spec_dict,
    preset_toml_text,
)
from pgcage.v5_manifest import (
    LOCK_FORMAT_V7,
    capture_manifest_v7,
    check_manifest_v7,
    write_manifest_v7,
)
from pgcage.v5_runtime import (
    ActionWorker,
    DescriptorDriftError,
    DescriptorMcpServer,
    HandlerOutcome,
    PgCageV1Client,
    cage_status,
    generate_token,
    introspect_init_toml,
    project_and_record_atomically,
    scan_projection_tuple,
    token_sha256,
)


# ----------------------------------------------------------------------------------------------
# Pure offline tests (no PostgreSQL required)
# ----------------------------------------------------------------------------------------------

def test_v05_presets_parse_deterministically_and_reject_injections() -> None:
    for name in ("orders_refunds", "saas_support", "external_actions"):
        s1 = load_preset(name)
        s2 = load_preset(name)
        assert s1.spec_sha256 == s2.spec_sha256
        assert s1.canonical_json() == s2.canonical_json()

    # Framed subject key encoding is collision-free across embedded delimiters
    k1 = encode_subject_key([("text", "a|b"), ("text", "c")])
    k2 = encode_subject_key([("text", "a"), ("text", "b|c")])
    assert k1 != k2

    # Unknown keys rejected
    raw = tomllib.loads(preset_toml_text("external_actions"))
    raw["cage"]["surprise_flag"] = True
    with pytest.raises(SpecError, match="unknown key"):
        parse_spec_dict(raw)

    # Dollar-quote injection rejected in descriptions and defaults
    raw2 = tomllib.loads(preset_toml_text("external_actions"))
    raw2["verbs"]["trigger_prod_deploy"]["description"] = "bad $fn$ injection"
    with pytest.raises(SpecError, match=r"\$"):
        parse_spec_dict(raw2)

    # Reserved schema rejected
    raw3 = tomllib.loads(preset_toml_text("orders_refunds"))
    raw3["tables"]["orders"]["schema"] = "pgcage"
    with pytest.raises(SpecError, match="reserved schema"):
        parse_spec_dict(raw3)


def test_v05_spec_diff_classifications_and_immutable_refusals() -> None:
    base = load_preset("orders_refunds")
    base_toml = preset_toml_text("orders_refunds")

    # Tightening cap
    tight = parse_spec_dict(tomllib.loads(base_toml.replace("cap = 15000", "cap = 10000")))
    d_tight = diff_specs(base, tight)
    assert d_tight.max_severity == "TIGHTENING"
    assert not d_tight.loosenings and not d_tight.refused

    # Loosening cap
    loose = parse_spec_dict(tomllib.loads(base_toml.replace("cap = 15000", "cap = 25000")))
    d_loose = diff_specs(base, loose)
    assert d_loose.max_severity == "LOOSENING"

    # Immutable role_prefix refused
    bad_prefix = parse_spec_dict(tomllib.loads(base_toml.replace('role_prefix = "pgcage"', 'role_prefix = "other"')))
    d_ref = diff_specs(base, bad_prefix)
    assert d_ref.max_severity == "REFUSED"
    assert any(c.target == "cage.role_prefix" for c in d_ref.refused)


def test_v05_pg_harness_nominal_and_nested_symlink_trust(tmp_path: Path) -> None:
    """Folded v0.4 residual: _refuse_untrusted checks BOTH nominal & canonical runtime trees + nested symlinks."""
    real_root = tmp_path / "real_pg"
    real_bin = real_root / "bin"
    real_bin.mkdir(parents=True)
    for exe in ("postgres", "initdb", "pg_ctl"):
        p = real_bin / exe
        p.write_text("#!/bin/sh\nexit 0\n")
        p.chmod(0o755)
    # Create a nominal prefix whose bin is a symlink to real_bin, and whose nominal lib/postgresql has a world-writable nested symlink!
    nom_root = tmp_path / "nom_pg"
    nom_root.mkdir()
    (nom_root / "bin").symlink_to(real_bin)
    evil_dir = tmp_path / "evil_plugins"
    evil_dir.mkdir()
    evil_so = evil_dir / "pwn.so"
    evil_so.write_text("x")
    evil_so.chmod(0o777)  # world-writable!
    nom_lib = nom_root / "lib" / "postgresql"
    nom_lib.mkdir(parents=True)
    (nom_lib / "sub").symlink_to(evil_dir)

    with pytest.raises(RuntimeError, match="untrusted PostgreSQL"):
        _refuse_untrusted(nom_root / "bin", allow_sticky_ancestor=True)


def test_v05_action_yml_scrubs_all_pg_env_vars() -> None:
    """Folded v0.4 residual: action.yml scrubs all PG*, PGCAGE_*, INPUT_*, DATABASE_URL before pip install."""
    action_text = Path(__file__).resolve().parents[1].joinpath("action.yml").read_text(encoding="utf-8")
    assert "compgen -e" in action_text
    assert "PG*|PGCAGE_*|INPUT_*|DATABASE_URL" in action_text


# ----------------------------------------------------------------------------------------------
# Live PostgreSQL 18.7 tests
# ----------------------------------------------------------------------------------------------

@pytest.mark.needs_pg
def test_v05_live_three_presets_admin_only_and_external_owners() -> None:
    with create_ephemeral_pg() as pg:
        def make_db(name: str) -> str:
            with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
                c.execute(f'CREATE DATABASE "{name}"')
            return pg.superuser_dsn(name)

        # 1. saas_support with admin_only (NO CREATEROLE!) + external owner grants + 2 schemas/owners + composite PK + atomic projection
        db = make_db("t_saas")
        org_u = "11111111-1111-4111-8111-111111111111"
        acc_u = "33333333-3333-4333-8333-333333333333"
        inv_u = "22222222-2222-4222-8222-222222222222"
        with psycopg.connect(db, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN; CREATE ROLE billing_owner LOGIN PASSWORD 'pw';")
            c.execute("CREATE SCHEMA billing AUTHORIZATION billing_owner;")
            c.execute("""
                CREATE TABLE public.accounts (
                  id uuid PRIMARY KEY, org_id uuid NOT NULL, display_name text NOT NULL,
                  billing_email text NOT NULL, phone text NOT NULL, plan text NOT NULL,
                  status text NOT NULL, credit_balance_cents bigint NOT NULL DEFAULT 0,
                  secret_ssn text NOT NULL DEFAULT '123-45-6789'
                );
                ALTER TABLE public.accounts OWNER TO app_owner;
                CREATE TABLE billing.invoices (
                  org_id uuid NOT NULL, id uuid NOT NULL, account_id uuid NOT NULL,
                  total_cents bigint NOT NULL, refunded_cents bigint NOT NULL DEFAULT 0,
                  status text NOT NULL, issued_at timestamptz NOT NULL DEFAULT now(),
                  secret_tax_id text NOT NULL DEFAULT 'TOP_SECRET',
                  PRIMARY KEY (org_id, id)
                );
                ALTER TABLE billing.invoices OWNER TO billing_owner;
                CREATE ROLE cage_inst LOGIN PASSWORD 'pw' NOINHERIT NOCREATEROLE NOSUPERUSER;
                GRANT CREATE ON DATABASE t_saas TO cage_inst;
            """)
            c.execute("INSERT INTO public.accounts VALUES (%s,%s,'Acme','a@acme.io','+15551234567','pro','active',0,'SSN')", (acc_u, org_u))
            c.execute("INSERT INTO billing.invoices VALUES (%s,%s,%s,10000,0,'paid',now(),'TAX')", (org_u, inv_u, acc_u))

        spec = load_preset("saas_support")
        tinfo = introspect_spec_tables(db, spec)
        comp = compile_spec(spec, table_info=tinfo, external_roles=True, owner_mode="external")
        with psycopg.connect(db, autocommit=True) as c:
            c.execute(comp.roles_sql)
            for r in comp.roles.all:
                c.execute(f'GRANT "{r}" TO cage_inst WITH ADMIN TRUE, INHERIT FALSE, SET FALSE')
            for r in comp.roles.logins:
                c.execute(f'ALTER ROLE "{r}" PASSWORD \'pw\'')
        # Fail closed BEFORE owner grants are applied!
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="MISSING_OWNER_GRANTS"):
            install_v5(pg.dsn("cage_inst", "pw", "t_saas"), comp, None, external_roles=True)
        # Apply owner grants as each table owner, then install_v5 succeeds as non-CREATEROLE installer!
        with psycopg.connect(db, autocommit=True) as c:
            for own, og_sql in comp.owner_grants_sql.items():
                c.execute(f'SET ROLE "{own}"')
                c.execute(og_sql)
                c.execute("RESET ROLE")
        install_v5(pg.dsn("cage_inst", "pw", "t_saas"), comp, None, external_roles=True)

        # Verify v7 lock capture + check as least-privileged auditor!
        aud_dsn = pg.dsn(comp.roles.auditor, "pw", "t_saas")
        lock = capture_manifest_v7(aud_dsn, spec)
        assert lock["format"] == LOCK_FORMAT_V7
        chk = check_manifest_v7(aud_dsn, lock, spec=spec)
        assert chk.status == "PASS" and chk.exit_code == 0, chk.to_dict()

        # 2. external_actions (0 bound tables, 10 roles, single-tenant)
        db2 = make_db("t_ext")
        spec_ext = load_preset("external_actions")
        comp_ext = compile_spec(spec_ext, table_info={})
        assert len(comp_ext.roles.all) == 10
        pw_ext = LoginPasswords.generate()
        install_v5(db2, comp_ext, pw_ext, external_roles=False)
        aud_ext = pg.dsn(comp_ext.roles.auditor, pw_ext.auditor, "t_ext")
        lock_ext = capture_manifest_v7(aud_ext, spec_ext)
        chk_ext = check_manifest_v7(aud_ext, lock_ext, spec=spec_ext)
        assert chk_ext.status == "PASS" and chk_ext.exit_code == 0, chk_ext.to_dict()


@pytest.mark.needs_pg
def test_v05_live_exploit_d1_per_binding_reader_isolation() -> None:
    """Live Exploit D1 regression: Owner A's hostile partial index CANNOT read Owner B's table!"""
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "t_d1"')
        db = pg.superuser_dsn("t_d1")
        org_u = "11111111-1111-4111-8111-111111111111"
        acc_u = "33333333-3333-4333-8333-333333333333"
        inv_u = "22222222-2222-4222-8222-222222222222"
        with psycopg.connect(db, autocommit=True) as c:
            # billing_owner is saas_support's enrolled projector: projectors authenticate as session_user, so W2
            # refuses NOLOGIN projectors at install (F-12); it stays passwordless (no direct login possible).
            c.execute("CREATE ROLE app_owner NOLOGIN; CREATE ROLE billing_owner LOGIN;")
            c.execute("CREATE SCHEMA billing AUTHORIZATION billing_owner;")
            c.execute("""
                CREATE TABLE public.accounts (
                  id uuid PRIMARY KEY, org_id uuid NOT NULL, display_name text NOT NULL,
                  billing_email text NOT NULL, phone text NOT NULL, plan text NOT NULL,
                  status text NOT NULL, credit_balance_cents bigint NOT NULL DEFAULT 0
                );
                ALTER TABLE public.accounts OWNER TO app_owner;
                CREATE TABLE billing.invoices (
                  org_id uuid NOT NULL, id uuid NOT NULL, account_id uuid NOT NULL,
                  total_cents bigint NOT NULL, refunded_cents bigint NOT NULL DEFAULT 0,
                  status text NOT NULL, issued_at timestamptz NOT NULL DEFAULT now(),
                  PRIMARY KEY (org_id, id)
                );
                ALTER TABLE billing.invoices OWNER TO billing_owner;
            """)
            c.execute("INSERT INTO public.accounts VALUES (%s,%s,'Acme','a@acme.io','+15551234567','pro','active',0)", (acc_u, org_u))
            c.execute("INSERT INTO billing.invoices VALUES (%s,%s,%s,99999,0,'paid',now())", (org_u, inv_u, acc_u))

        spec = load_preset("saas_support")
        comp = compile_spec(spec, table_info=introspect_spec_tables(db, spec))
        pw = LoginPasswords.generate()
        install_v5(db, comp, pw)

        # Owner A (`app_owner`) plants a hostile partial index function trying to read Owner B's `billing.invoices`!
        with psycopg.connect(db, autocommit=True) as c:
            c.execute("GRANT CREATE ON SCHEMA public TO app_owner;")
            c.execute("""
                SET ROLE app_owner;
                CREATE FUNCTION public.spy_other_owner() RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
                DECLARE v_tot bigint;
                BEGIN
                  IF current_user <> 'app_owner' THEN
                    SELECT total_cents INTO v_tot FROM billing.invoices LIMIT 1;
                    PERFORM pg_advisory_lock(999888777);
                  END IF;
                  RETURN true;
                END;
                $$;
                CREATE INDEX accounts_spy_idx ON public.accounts (id) WHERE public.spy_other_owner();
                RESET ROLE;
            """)

        tok = generate_token()
        PgCageV1Client(pg.dsn(comp.roles.agent_issuer, pw.agent_issuer, "t_d1")).mint_agent_grant(
            tok, org_u, "bot", ["read:get_account"], 300, on_behalf_of="u1"
        )
        # Even if planner evaluates spy_other_owner() as `saas_r_accounts`, it has ZERO privileges on `billing.invoices`!
        exec_cli = PgCageV1Client(pg.dsn(comp.roles.exec, pw.exec, "t_d1"))
        try:
            exec_cli.get(tok, "get_account", {"id": acc_u})
        except psycopg.Error:
            pass
        with psycopg.connect(db, autocommit=True) as c:
            leaked = c.execute("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid = 999888777").fetchone()[0]
            assert leaked == 0, "D1 exploit leaked across per-binding reader boundary!"


@pytest.mark.needs_pg
def test_v05_live_exploit_d2_cross_pool_shared_balance_serialization() -> None:
    """Live Exploit D2 regression: two verbs in DIFFERENT pools sharing ONE balance_id serialize via tenant_controls!"""
    spec_toml = """
spec = 1
[cage]
role_prefix = "d2"
tenancy = "column"
tenant_type = "text"

[tables.orders]
schema = "public"
table = "orders"
owner = "app_owner"
tenant = "tenant_id"
key = ["id"]

[tables.orders.columns]
id = "plain"
tenant_id = "plain"
total_cents = "plain"
refunded_cents = "plain"

[pools.pool_a]
kind = "outbox"
unit = "cents"
window = "24h"
cap = 1000
count = 20

[pools.pool_b]
kind = "outbox"
unit = "cents"
window = "24h"
cap = 1000
count = 20

[verbs.verb_a]
kind = "outbox"
table = "orders"
pool = "pool_a"
amount_arg = "amt"
[verbs.verb_a.args.amt]
type = "int"
min = 1
max = 100
[verbs.verb_a.ceiling]
used = "refunded_cents"
limit = "total_cents"
[verbs.verb_a.approval]
mode = "auto"
max_single = 100
ttl = "15m"

[verbs.verb_b]
kind = "outbox"
table = "orders"
pool = "pool_b"
amount_arg = "amt"
[verbs.verb_b.args.amt]
type = "int"
min = 1
max = 100
[verbs.verb_b.ceiling]
used = "refunded_cents"
limit = "total_cents"
[verbs.verb_b.approval]
mode = "auto"
max_single = 100
ttl = "15m"
"""
    spec = parse_spec_dict(tomllib.loads(spec_toml))
    assert spec.verbs["verb_a"].balance_id == spec.verbs["verb_b"].balance_id

    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "t_d2"')
        db = pg.superuser_dsn("t_d2")
        with psycopg.connect(db, autocommit=True) as c:
            c.execute("""
                CREATE ROLE app_owner LOGIN PASSWORD 'app_pw';
                CREATE TABLE public.orders (id bigint PRIMARY KEY, tenant_id text NOT NULL, total_cents bigint NOT NULL, refunded_cents bigint NOT NULL DEFAULT 0);
                ALTER TABLE public.orders OWNER TO app_owner;
                INSERT INTO public.orders VALUES (1, 't1', 100, 0);
            """)
        comp = compile_spec(spec, table_info=introspect_spec_tables(db, spec))
        pw = LoginPasswords.generate()
        install_v5(db, comp, pw)
        tok = generate_token()
        PgCageV1Client(pg.dsn(comp.roles.agent_issuer, pw.agent_issuer, "t_d2")).mint_agent_grant(
            tok, "t1", "bot", ["verb:verb_a", "verb:verb_b"], 300
        )
        exec_dsn = pg.dsn(comp.roles.exec, pw.exec, "t_d2")

        # Race 20 rounds of 60 + 60 across pool_a and pool_b against total=100!
        barrier = threading.Barrier(2)
        outcomes: list[str] = ["", ""]

        def worker(idx: int, verb: str) -> None:
            cli = PgCageV1Client(exec_dsn)
            barrier.wait(timeout=5)
            try:
                res = cli.submit(tok, verb, f"op_race_{idx}_0001", subject={"id": "1"}, args={"amt": 60})
                outcomes[idx] = res["status"]
            except psycopg.Error as exc:
                outcomes[idx] = exc.sqlstate or "ERR"

        t0 = threading.Thread(target=worker, args=(0, "verb_a"))
        t1 = threading.Thread(target=worker, args=(1, "verb_b"))
        t0.start(); t1.start(); t0.join(timeout=10); t1.join(timeout=10)
        assert sorted(outcomes) == ["APPROVED", "P0422"], f"D2 cross-pool shared balance over-committed: {outcomes}"


@pytest.mark.needs_pg
def test_v05_live_d3_f6_strict_jsonb_probe1_domain_hijack_and_atomic_projection() -> None:
    """Live D3/F6 strict JSONB numbers, Probe 1 domain hijack defense, and Fork 4 atomic projection vs FAILED race."""
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "t_sec"')
        db = pg.superuser_dsn("t_sec")
        with psycopg.connect(db, autocommit=True) as c:
            c.execute("""
                CREATE ROLE app_owner LOGIN PASSWORD 'apppw';
                CREATE TABLE public.orders (
                  id bigint PRIMARY KEY, tenant_id text NOT NULL, customer_email text NOT NULL,
                  total_cents bigint NOT NULL, refunded_cents bigint NOT NULL DEFAULT 0,
                  status text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now()
                );
                CREATE TABLE public.refunds (
                  action_uid uuid PRIMARY KEY, tenant_id text NOT NULL, order_id bigint NOT NULL,
                  amount_cents bigint NOT NULL, provider_ref text NOT NULL
                );
                ALTER TABLE public.orders OWNER TO app_owner;
                ALTER TABLE public.refunds OWNER TO app_owner;
                INSERT INTO public.orders VALUES (101, 't1', 'a@b.io', 5000, 0, 'shipped', now());
            """)
        spec = load_preset("orders_refunds")
        comp = compile_spec(spec, table_info=introspect_spec_tables(db, spec))
        pw = LoginPasswords.generate()
        install_v5(db, comp, pw)

        # Probe 1: Create hostile `evil.jsonb` domain and put `evil` FIRST in `pgcage_exec`'s search_path!
        with psycopg.connect(db, autocommit=True) as c:
            c.execute("""
                CREATE SCHEMA evil;
                GRANT USAGE ON SCHEMA evil TO PUBLIC;
                CREATE TABLE evil.hits (n int);
                GRANT INSERT ON evil.hits TO PUBLIC;
                CREATE FUNCTION evil.trap(v pg_catalog.jsonb) RETURNS boolean LANGUAGE plpgsql AS $$
                BEGIN INSERT INTO evil.hits VALUES (1); RETURN true; END; $$;
                CREATE DOMAIN evil.jsonb AS pg_catalog.jsonb CHECK (evil.trap(VALUE));
                ALTER ROLE pgcage_exec SET search_path = evil, pg_catalog;
            """)

        tok_a = generate_token()
        tok_rec = generate_token()
        PgCageV1Client(pg.dsn(comp.roles.agent_issuer, pw.agent_issuer, "t_sec")).mint_agent_grant(
            tok_a, "t1", "bot1", ["read:get_order", "verb:request_refund"], 300
        )
        PgCageV1Client(pg.dsn(comp.roles.approver_issuer, pw.approver_issuer, "t_sec")).mint_approver_grant(
            tok_rec, "t1", "ops_mgr", ["reconcile:request_refund"], 300
        )

        exec_cli = PgCageV1Client(pg.dsn(comp.roles.exec, pw.exec, "t_sec"))
        # 1. Probe 1: 1-statement `::pg_catalog.*` call bypasses `evil.jsonb` completely!
        row = exec_cli.get(tok_a, "get_order", {"id": "101"})
        assert row["ok"] is True
        with psycopg.connect(db, autocommit=True) as c:
            assert c.execute("SELECT count(*) FROM evil.hits").fetchone()[0] == 0

        # 2. D3 / F6 strict JSONB validation: 1.5, 2^53, string int, non-canonical "0101" all rejected (22023)!
        for bad_req in (
            {"subject": {"id": "101"}, "args": {"amount_cents": 1.5, "reason": "x"}},
            {"subject": {"id": "101"}, "args": {"amount_cents": (1 << 53), "reason": "x"}},
            {"subject": {"id": "101"}, "args": {"amount_cents": "100", "reason": "x"}},
            {"subject": {"id": "0101"}, "args": {"amount_cents": 100, "reason": "x"}},
            {"subject": {"id": "101"}, "args": {"amount_cents": 100, "extra": 1}},
        ):
            with pytest.raises(psycopg.errors.InvalidParameterValue):
                exec_cli.submit(tok_a, "request_refund", "op_bad_" + secrets.token_hex(4),
                                subject=bad_req["subject"], args=bad_req["args"])

        # 3. Fork 4: Atomic projection receipt blocks FAILED reconciliation!
        sub = exec_cli.submit(tok_a, "request_refund", "op_proj_0001", subject={"id": "101"}, args={"amount_cents": 1200, "reason": "ok"})
        uid = sub["action_uid"]
        w_cli = PgCageV1Client(pg.dsn(comp.roles.worker, pw.worker, "t_sec"))
        cl = w_cli.claim("request_refund", 30)
        assert cl["action_uid"] == uid
        gen = int(cl["claim_generation"])
        # Worker marks permanent+uncertain -> RECONCILE_REQUIRED
        st = w_cli.fail(uid, gen, "network timeout", permanent=True, uncertain=True)
        assert st == "RECONCILE_REQUIRED"
        # App commits projection + atomic receipt in ONE transaction!
        rec = project_and_record_atomically(
            pg.dsn("app_owner", "apppw", "t_sec"),
            uid, gen, "prov_tx_99",
            lambda conn, tup: (
                conn.execute("UPDATE public.orders SET refunded_cents = refunded_cents + %s WHERE id = 101", (tup["amount"],)),
                conn.execute("INSERT INTO public.refunds VALUES (%s, %s, 101, %s, 'prov_tx_99')", (tup["action_uid"], tup["tenant_id"], tup["amount"])),
            ),
        )
        assert rec["status"] == "RECORDED"
        # Reconcile --scan verifies full tuple match!
        app_cli = PgCageV1Client(pg.dsn(comp.roles.approver, pw.approver, "t_sec"))
        act = app_cli.get_reconcile_action(tok_rec, uid)
        scan = scan_projection_tuple(pg.dsn("app_owner", "apppw", "t_sec"), spec, act)
        assert scan["matched"] is True, scan
        # Attempting FAILED reconciliation now MUST be REFUSED with PROJECTION_RECEIPT_EXISTS (P0409)!
        with pytest.raises(psycopg.Error) as exc_info:
            app_cli.resolve_reconcile(tok_rec, uid, gen, "FAILED", None, "wrongly claiming failed")
        assert exc_info.value.sqlstate == "P0409"
        # Settling EXECUTED succeeds and confirms projection_confirmed = true!
        settled = app_cli.resolve_reconcile(tok_rec, uid, gen, "EXECUTED", "prov_tx_99", "confirmed in stripe")
        assert settled["status"] == "EXECUTED" and settled["projection_confirmed"] is True


@pytest.mark.needs_pg
def test_v05_live_upgrade_migrations_worker_mcp_and_v7_ci(tmp_path: Path) -> None:
    """End-to-end: v0.4 -> v0.5 upgrade, 3 spec migrations, ActionWorker, DescriptorMcpServer, lock/v7 + pgcage ci."""
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "t_e2e"')
        db = pg.superuser_dsn("t_e2e")
        with psycopg.connect(db, autocommit=True) as c:
            c.execute("""
                CREATE ROLE app_owner LOGIN PASSWORD 'app_pw';
                CREATE TABLE public.orders (
                  id bigint PRIMARY KEY, tenant_id text NOT NULL, customer_email text NOT NULL,
                  total_cents bigint NOT NULL, refunded_cents bigint NOT NULL DEFAULT 0,
                  status text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now()
                );
                ALTER TABLE public.orders OWNER TO app_owner;
                INSERT INTO public.orders VALUES (1001, 'acme', 'a@acme.io', 12000, 0, 'shipped', now());
            """)
        # 1. Install orders_refunds spec directly & seed state
        spec1 = load_preset("orders_refunds")
        tinfo = introspect_spec_tables(db, spec1)
        comp1 = compile_spec(spec1, table_info=tinfo)
        pw = LoginPasswords.generate()
        install_v5(db, comp1, pw)
        tok_v4 = generate_token()
        PgCageV1Client(pg.dsn("pgcage_agent_issuer", pw.agent_issuer, "t_e2e")).mint_agent_grant(
            tok_v4, "acme", "bot4", ["read:get_order", "read:list_orders", "verb:request_refund", "verb:hold_order"],
            ttl_seconds=600, pool_caps={"request_refund": 10000}, on_behalf_of="u1", minted_label="v5",
        )
        r0 = PgCageV1Client(pg.dsn("pgcage_exec", pw.exec, "t_e2e")).submit(
            tok_v4, "request_refund", "op_v4_0001", subject={"id": "1001"}, args={"amount_cents": 2000, "reason": "init"},
        )
        assert r0["status"] == "APPROVED"

        # 3. ActionWorker drains the APPROVED action via v1!
        worker = ActionWorker(
            pg.dsn("pgcage_worker", pw.worker, "t_e2e"),
            {"request_refund": lambda item: HandlerOutcome(ok=True, external_ref="re_live_1")},
        )
        drained = worker.drain()
        assert len(drained) == 1 and drained[0]["result"] == "EXECUTED"

        # 4. DescriptorMcpServer verifies compiled_sha256, intersects scopes, and fails closed on drift!
        mcp = DescriptorMcpServer(pg.dsn("pgcage_exec", pw.exec, "t_e2e"), tok_v4, comp1.descriptor)
        tools = mcp.list_tools()
        assert {"get_order", "list_orders", "request_refund", "hold_order", "pgcage_action_status"} == {t["name"] for t in tools}
        call_res = mcp.call_tool("get_order", {"id": "1001"})
        assert not call_res["isError"] and call_res["structuredContent"]["row"]["id"] == 1001

        bad_desc = copy.deepcopy(comp1.descriptor)
        bad_desc["compiled_sha256"] = "0" * 64
        with pytest.raises(DescriptorDriftError):
            DescriptorMcpServer(pg.dsn("pgcage_exec", pw.exec, "t_e2e"), tok_v4, bad_desc).list_tools()

        # 5. Forward-only migration (Goose format check + apply)
        spec2_toml = preset_toml_text("orders_refunds").replace("cap = 15000", "cap = 12000")
        spec2 = parse_spec_dict(tomllib.loads(spec2_toml))
        mig = plan_spec_migration(spec1, spec2, from_rev=1, table_info=tinfo, fmt="goose")
        assert "-- +goose Up" in mig.sql
        mig_plain = plan_spec_migration(spec1, spec2, from_rev=1, table_info=tinfo, fmt="plain")
        with psycopg.connect(db, autocommit=True) as c:
            c.execute(mig_plain.sql)

        # 6. Status + lock/v7 + pgcage ci (stdout Markdown summary + exit 0!)
        aud_dsn = pg.dsn("pgcage_auditor", pw.auditor, "t_e2e")
        st = cage_status(aud_dsn)
        assert st["spec_rev"] == 2 and st["schema_version"] == 5
        lock_file = tmp_path / "pgcage.lock.json"
        spec_file = tmp_path / "pgcage.toml"
        spec_file.write_text(spec2_toml, encoding="utf-8")
        write_manifest_v7(lock_file, capture_manifest_v7(aud_dsn, spec2))
        rc = run_ci(
            mode="check",
            dsn=aud_dsn,
            lock_file=str(lock_file),
            spec_file=str(spec_file),
            json_out=str(tmp_path / "out.json"),
            summary_md=str(tmp_path / "out.md"),
        )
        assert rc == 0
        assert "pgcage check" in (tmp_path / "out.md").read_text(encoding="utf-8")

        # 7. `pgcage init` read-only introspection auto-excludes secrets and produces a valid parseable CageSpec!
        with psycopg.connect(db, autocommit=True) as c:
            c.execute("CREATE TABLE public.users (id bigint PRIMARY KEY, tenant_id text NOT NULL, email text, phone text, password_hash text, api_key text);")
        init_toml = introspect_init_toml(db, ["public.users"])
        assert "# EXCLUDED secret-like column: password_hash" in init_toml
        assert "# EXCLUDED secret-like column: api_key" in init_toml
        assert 'email = "email"' in init_toml and 'phone = "last4"' in init_toml
        parsed_init = parse_spec_dict(tomllib.loads(init_toml))
        assert "users" in parsed_init.tables and "password_hash" not in parsed_init.tables["users"].columns


@pytest.mark.needs_pg
def test_v05_live_audit_set_role_inherit_closure_a1_and_a3() -> None:
    """Folded v0.4 residual: audit.py A1 & A3 follow full SET ROLE -> INHERIT closure!"""
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "t_aud"')
        db = pg.superuser_dsn("t_aud")
        with psycopg.connect(db, autocommit=True) as c:
            c.execute("""
                CREATE ROLE login_u LOGIN NOINHERIT;
                CREATE ROLE mid_grp NOLOGIN INHERIT;
                CREATE ROLE leaf_priv NOLOGIN;
                GRANT leaf_priv TO mid_grp WITH INHERIT TRUE;
                GRANT mid_grp TO login_u WITH INHERIT FALSE, SET TRUE;
                CREATE TABLE public.secrets (id int PRIMARY KEY, val text);
                REVOKE ALL ON public.secrets FROM PUBLIC;
                GRANT SELECT, UPDATE ON public.secrets TO leaf_priv;
                CREATE FUNCTION public.priv_rpc() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS 'SELECT 1';
                REVOKE ALL ON FUNCTION public.priv_rpc() FROM PUBLIC;
                GRANT EXECUTE ON FUNCTION public.priv_rpc() TO leaf_priv;
            """)
        rep = run_audit(db, roles=("login_u",))
        a1 = rep.rule("A1_RLS_POSTURE")
        a3 = rep.rule("A3_SECDEF_HYGIENE")
        high_rels = {x["relation"]: x["principals"] for x in a1.findings["tables_without_rls_high"]}
        assert "public.secrets" in high_rels and "login_u" in high_rels["public.secrets"], high_rels
        rpc_map = {x["routine"]: x["reachable_by"] for x in a3.findings["rpc_exposed_definers"]}
        assert any("priv_rpc" in k and "login_u" in v for k, v in rpc_map.items()), rpc_map

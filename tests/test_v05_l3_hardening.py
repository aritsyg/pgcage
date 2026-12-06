"""v0.5.0 L3 Hardening Regression Suite — covers every V05-L2 finding (Opus B1–B6 / T01–T33 / V1–V4,
Sol B01–B11 / S01–S11, Neon B1–B6).
"""

from __future__ import annotations

import copy
import json
import os
import threading
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import psycopg
import pytest

from pgcage import cli
from pgcage.audit import run_audit
from pgcage.compiler import compile_spec, introspect_spec_tables
from pgcage.gha_runner import render_v7_check_summary, run_ci
from pgcage.installer import LoginPasswords, install_v5, uninstall_v5
from pgcage.migrator import diff_specs, plan_spec_migration
from pgcage.pg_harness import DiscoveryResult, EphemeralPostgres, create_ephemeral_pg
from pgcage.spec import (
    PRESET_NAMES,
    SpecError,
    decode_subject_key,
    load_preset,
    parse_canonical_spec,
    parse_spec_dict,
    preset_toml_text,
)
from pgcage.v5_manifest import V7CheckResult, V7Finding, capture_manifest_v7, check_manifest_v7, write_manifest_v7
from pgcage.v5_runtime import (
    ActionWorker,
    DescriptorMcpServer,
    PgCageV1Client,
    cage_status,
    generate_token,
    introspect_init_toml,
    project_and_record_atomically,
    scan_projection_tuple,
)


def _sqlstate(fn) -> str:
    try:
        fn()
    except psycopg.Error as exc:
        return exc.sqlstate or type(exc).__name__
    return "OK"


# ---------------------------------------------------------------------------
# 1. Pure offline hardening regressions (no Postgres required)
# ---------------------------------------------------------------------------


def test_l3_offline_canonical_roundtrip_spec_validation_and_redaction(tmp_path: Path):
    # Lossless canonical round-trip across ALL bundled presets (Sol B04)
    for name in PRESET_NAMES:
        orig = load_preset(name)
        canon = json.loads(orig.canonical_json())
        rt = parse_canonical_spec(canon)
        assert rt.spec_sha256 == orig.spec_sha256, f"canonical roundtrip mismatch for {name}"
        assert json.loads(rt.canonical_json()) == canon

    # Spec validation rejections (Sol S03/S06, Neon B2)
    base = tomllib.loads(preset_toml_text("external_actions"))
    first_verb = next(iter(base["verbs"]))
    for bad_mut in (
        lambda d: d.__setitem__("spec", True),
        lambda d: d.__setitem__("spec", 1.0),
        lambda d: d["verbs"][first_verb]["approval"].__setitem__("mode", "always"),
        lambda d: d["verbs"][first_verb]["approval"].__setitem__("mode", "never"),
        lambda d: d["verbs"]["rotate_webhook_secret"]["args"]["target"].__setitem__("default", "invalid_enum_val"),
        lambda d: d["verbs"]["trigger_prod_deploy"]["args"]["git_sha"].__setitem__("default", "bad space!"),
    ):
        d = json.loads(json.dumps(base))
        bad_mut(d)
        with pytest.raises(SpecError):
            parse_spec_dict(d)

    # Filter column named "limit" or "after" rejected, and reader/verb name collision rejected
    ord_raw = tomllib.loads(preset_toml_text("orders_refunds"))
    d_lim = json.loads(json.dumps(ord_raw))
    d_lim["tables"]["orders"]["columns"]["limit"] = "plain"
    d_lim["tables"]["orders"]["readers"]["list_orders"]["filters"] = ["limit"]
    with pytest.raises(SpecError):
        parse_spec_dict(d_lim)

    d_col = json.loads(json.dumps(ord_raw))
    d_col["tables"]["orders"]["readers"]["request_refund"] = dict(d_col["tables"]["orders"]["readers"]["get_order"])
    with pytest.raises(SpecError):
        parse_spec_dict(d_col)

    # decode_subject_key handles embedded ':' and '|' cleanly and rejects malformed strings (Sol S07)
    framed = "1|t:7:a:b|c:d|i8:2:42"
    assert decode_subject_key(framed) == [("t", "a:b|c:d"), ("i8", "42")]
    for bad_sk in ("", "1|t:99:short", "1|t:-1:", "1|t:1:x|", "1|t:1:x;t:1:y", "2|i8:1:1"):
        with pytest.raises(ValueError):
            decode_subject_key(bad_sk)

    # Split-limit ceilings on same consumed column share ONE balance_id (Opus B3 / D2)
    split_toml = """
spec = 1
[cage]
role_prefix = "pgcage"
tenancy = "column"
[tables.orders]
schema = "public"
table = "orders"
owner = "app"
key = ["id"]
tenant = "tenant_id"
[tables.orders.columns]
id = "plain"
total_cents = "plain"
max_refund_cents = "plain"
refunded_cents = "plain"
[pools.p1]
kind = "outbox"
unit = "cents"
window = "24h"
cap = 1000
count = 10
[verbs.v1]
kind = "outbox"
table = "orders"
pool = "p1"
amount_arg = "a"
[verbs.v1.args.a]
type = "int"
min = 1
max = 100
[verbs.v1.ceiling]
used = "refunded_cents"
limit = "total_cents"
[verbs.v1.approval]
mode = "auto"
max_single = 100
ttl = "10m"
[verbs.v2]
kind = "outbox"
table = "orders"
pool = "p1"
amount_arg = "a"
[verbs.v2.args.a]
type = "int"
min = 1
max = 100
[verbs.v2.ceiling]
used = "refunded_cents"
limit = "max_refund_cents"
[verbs.v2.approval]
mode = "auto"
max_single = 100
ttl = "10m"
"""
    sp = parse_spec_dict(tomllib.loads(split_toml))
    assert sp.verbs["v1"].balance_id == "orders:refunded_cents"
    assert sp.verbs["v2"].balance_id == "orders:refunded_cents"

    # DiscoveryResult repr redacts env (Sol S11)
    dr = DiscoveryResult(bin_dir=None, version=None, source=None, env={"PGPASSWORD": "super-secret-value"}, trace=[])
    assert "super-secret-value" not in repr(dr)

    # GHA summary separates FAIL / WARN / INCOMPLETE and refuses spec_file traversal (Neon B3)
    md = render_v7_check_summary(
        V7CheckResult(
            status="INCOMPLETE",
            exit_code=2,
            spec_rev=1,
            findings=[
                V7Finding("F1", "FAIL", "fail"),
                V7Finding("W1", "WARN", "warn"),
                V7Finding("I1", "INCOMPLETE", "inc"),
            ],
        ),
        "pgcage.lock.json",
    )
    assert "<strong>FAIL:</strong> <code>1</code>" in md
    assert "<strong>WARN:</strong> <code>1</code>" in md
    assert "<strong>INCOMPLETE:</strong> <code>1</code>" in md
    rc = run_ci(mode="check", dsn="postgres://u@localhost/db", lock_file="pgcage.lock.json",
                json_out=str(tmp_path / "r.json"), spec_file="../escape.toml")
    assert rc == 2


# ---------------------------------------------------------------------------
# 2. Opus B1 / T01–T33 + Sol B01–B03: check_manifest_v7 tamper suite & Step 3 abort
# ---------------------------------------------------------------------------


@pytest.mark.needs_pg
def test_live_v7_manifest_catches_all_tampers_and_aborts_before_step3():
    spec = load_preset("saas_support")
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "t_tamper"')
        db = pg.superuser_dsn("t_tamper")
        with psycopg.connect(db, autocommit=True) as c:
            c.execute(
                """
                CREATE ROLE app_owner NOLOGIN;
                CREATE ROLE billing_owner LOGIN;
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
                CREATE TABLE public.payroll (id int PRIMARY KEY, salary int NOT NULL);
                """
            )
        tinfo = introspect_spec_tables(db, spec)
        comp = compile_spec(spec, table_info=tinfo)
        pw = LoginPasswords.generate()
        install_v5(db, comp, pw)
        auditor_dsn = pg.dsn(comp.roles.auditor, pw.auditor, "t_tamper")

        lock = capture_manifest_v7(auditor_dsn, spec)
        clean = check_manifest_v7(auditor_dsn, lock, spec=spec)
        assert clean.exit_code == 0, f"clean check failed: {clean.to_dict()}"
        assert clean.status == "PASS"

        def _check_tamper(apply_sql: str, revert_sql: str, expected_code: str, *, expect_step3_skipped: bool = True):
            with psycopg.connect(db, autocommit=True) as sc:
                sc.execute(apply_sql)
            try:
                res = check_manifest_v7(auditor_dsn, lock, spec=spec)
                codes = {f.code for f in res.findings if f.severity == "FAIL"}
                assert res.exit_code == 1, f"{expected_code}: expected exit 1, got {res.to_dict()}"
                assert expected_code in codes, f"expected {expected_code} in {codes} ({res.to_dict()})"
                if expect_step3_skipped:
                    assert res.invariants == {}, f"Step 3 should abort on FAIL ({expected_code}), got {res.invariants}"
            finally:
                with psycopg.connect(db, autocommit=True) as sc:
                    sc.execute(revert_sql)

        # Policy table tamper (T01)
        _check_tamper(
            "UPDATE pgcage.pools SET cap_units = 999999999 WHERE pool = 'money_out'",
            "UPDATE pgcage.pools SET cap_units = 50000 WHERE pool = 'money_out'",
            "POLICY_TABLE_DRIFT",
        )
        # Routine attribute tampers (T05-T10)
        _check_tamper(
            "ALTER FUNCTION pgcage_api.submit_v1(text, text, text, jsonb) SECURITY INVOKER",
            "ALTER FUNCTION pgcage_api.submit_v1(text, text, text, jsonb) SECURITY DEFINER",
            "ROUTINE_SECDEF_DRIFT",
        )
        _check_tamper(
            "ALTER FUNCTION pgcage_api.submit_v1(text, text, text, jsonb) SET search_path = public",
            "ALTER FUNCTION pgcage_api.submit_v1(text, text, text, jsonb) SET search_path = pg_catalog, pg_temp",
            "ROUTINE_CONFIG_DRIFT",
        )
        _check_tamper(
            "ALTER FUNCTION pgcage_api.submit_v1(text, text, text, jsonb) IMMUTABLE",
            "ALTER FUNCTION pgcage_api.submit_v1(text, text, text, jsonb) VOLATILE",
            "ROUTINE_VOLATILITY_DRIFT",
        )
        _check_tamper(
            "GRANT EXECUTE ON FUNCTION pgcage_api.submit_v1(text, text, text, jsonb) TO PUBLIC",
            "REVOKE EXECUTE ON FUNCTION pgcage_api.submit_v1(text, text, text, jsonb) FROM PUBLIC",
            "ROUTINE_ACL_DRIFT",
        )
        # Ledger tampers: trigger, rule, extra view, schema CREATE, constraint, index, ACL, default ACL
        _check_tamper(
            """
            CREATE FUNCTION pgcage.t_noop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
            CREATE TRIGGER evil_trg BEFORE INSERT ON pgcage.actions FOR EACH ROW EXECUTE FUNCTION pgcage.t_noop();
            """,
            "DROP TRIGGER evil_trg ON pgcage.actions; DROP FUNCTION pgcage.t_noop();",
            "UNEXPECTED_LEDGER_TRIGGER",
        )
        _check_tamper(
            "CREATE RULE evil_rule AS ON INSERT TO pgcage.actions DO INSTEAD NOTHING",
            "DROP RULE evil_rule ON pgcage.actions",
            "UNEXPECTED_LEDGER_RULE",
        )
        _check_tamper(
            "CREATE VIEW pgcage.extra_v AS SELECT 1 AS x",
            "DROP VIEW pgcage.extra_v",
            "UNEXPECTED_CAGE_OBJECT",
        )
        _check_tamper(
            "GRANT CREATE ON SCHEMA pgcage TO PUBLIC",
            "REVOKE CREATE ON SCHEMA pgcage FROM PUBLIC",
            "SCHEMA_CREATE_PRIV",
        )
        _check_tamper(
            "ALTER TABLE pgcage.actions DROP CONSTRAINT actions_amount_check",
            "ALTER TABLE pgcage.actions ADD CONSTRAINT actions_amount_check CHECK (amount >= 0)",
            "LEDGER_CONSTRAINT_DRIFT",
        )
        _check_tamper(
            "DROP INDEX pgcage.actions_active_pool_idx",
            # W2 Day-90: the compiler-owned index now covers (amount, status).
            "CREATE INDEX actions_active_pool_idx ON pgcage.actions (tenant_id, pool) INCLUDE (amount, status) WHERE status IN ('AWAITING_APPROVAL', 'APPROVED', 'CLAIMED', 'RECONCILE_REQUIRED', 'ACTIVE')",
            "LEDGER_INDEX_DRIFT",
        )
        _check_tamper(
            "GRANT SELECT ON pgcage.grants TO saas_auditor",
            "REVOKE SELECT ON pgcage.grants FROM saas_auditor",
            "LEDGER_TABLE_ACL_DRIFT",
        )
        _check_tamper(
            "ALTER DEFAULT PRIVILEGES FOR ROLE saas_owner IN SCHEMA pgcage GRANT SELECT ON TABLES TO PUBLIC",
            "ALTER DEFAULT PRIVILEGES FOR ROLE saas_owner IN SCHEMA pgcage REVOKE SELECT ON TABLES FROM PUBLIC",
            "UNEXPECTED_DEFAULT_ACL",
        )
        # DB-wide GUC, install_meta, column D1, REFERENCES/MAINTAIN, third-party table, bound RLS
        _check_tamper(
            'ALTER DATABASE "t_tamper" SET search_path = public, pg_catalog',
            'ALTER DATABASE "t_tamper" RESET search_path',
            "DB_SETTING_DRIFT",
        )
        _check_tamper(
            "UPDATE pgcage.install_meta SET require_on_behalf_of = false",
            "UPDATE pgcage.install_meta SET require_on_behalf_of = true",
            "INSTALL_META_DRIFT",
        )
        _check_tamper(
            "GRANT SELECT (secret_note) ON billing.invoices TO saas_r_invoices",
            "REVOKE SELECT (secret_note) ON billing.invoices FROM saas_r_invoices",
            "READER_EXTRA_COLUMN_SELECT",
        )
        _check_tamper(
            "GRANT REFERENCES ON billing.invoices TO saas_r_invoices",
            "REVOKE REFERENCES ON billing.invoices FROM saas_r_invoices",
            "READER_EXCESS_TABLE_PRIV",
        )
        if pg.server_version_num >= 170000:
            _check_tamper(
                "GRANT MAINTAIN ON billing.invoices TO saas_r_invoices",
                "REVOKE MAINTAIN ON billing.invoices FROM saas_r_invoices",
                "READER_EXCESS_TABLE_PRIV",
            )
        _check_tamper(
            "GRANT SELECT ON public.payroll TO saas_r_invoices",
            "REVOKE SELECT ON public.payroll FROM saas_r_invoices",
            "CROSS_BINDING_READER_LEAK",
        )
        _check_tamper(
            "ALTER TABLE billing.invoices DISABLE ROW LEVEL SECURITY",
            "ALTER TABLE billing.invoices ENABLE ROW LEVEL SECURITY",
            "BOUND_TABLE_RLS_DRIFT",
        )
        # Step 3 must NOT execute when an invariant routine body is tampered (Sol B01/B02)
        with psycopg.connect(db, autocommit=True) as sc:
            orig_body = sc.execute(
                "SELECT pg_get_functiondef('pgcage.ledger_invariants()'::regprocedure)"
            ).fetchone()[0]
            sc.execute(
                """
                CREATE OR REPLACE FUNCTION pgcage.ledger_invariants() RETURNS jsonb
                LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
                AS $$ BEGIN RAISE EXCEPTION 'SHOULD_NEVER_EXECUTE'; END; $$;
                ALTER FUNCTION pgcage.ledger_invariants() OWNER TO saas_owner;
                """
            )
        try:
            res = check_manifest_v7(auditor_dsn, lock, spec=spec)
            codes = {f.code for f in res.findings}
            assert "ROUTINE_BODY_DRIFT" in codes
            assert "INVARIANT_ERROR" not in codes
            assert res.invariants == {}
        finally:
            with psycopg.connect(db, autocommit=True) as sc:
                sc.execute(orig_body)
                sc.execute("ALTER FUNCTION pgcage.ledger_invariants() OWNER TO saas_owner")

        # After all reverts, DB is clean again!
        assert check_manifest_v7(auditor_dsn, lock, spec=spec).exit_code == 0


# ---------------------------------------------------------------------------
# 3. Opus B2 / Sol B05-B06: v0.4 -> v0.5 upgrade catalog parity + live admin ops
# ---------------------------------------------------------------------------




# ---------------------------------------------------------------------------
# 4. Opus B3 (D2 split-limit) + Opus B4 (loosening laundering) + Sol B04 (CLI migrate)
# ---------------------------------------------------------------------------


@pytest.mark.needs_pg
def test_live_d2_split_limit_loosening_laundering_and_cli_migrate(tmp_path: Path):
    spec_v1_toml = """
spec = 1
[cage]
role_prefix = "pgcage"
tenancy = "column"
[tables.orders]
schema = "public"
table = "orders"
owner = "app_owner"
key = ["id"]
tenant = "tenant_id"
[tables.orders.columns]
id = "plain"
total_cents = "plain"
max_refund_cents = "plain"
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
limit = "max_refund_cents"
[verbs.verb_b.approval]
mode = "auto"
max_single = 100
ttl = "15m"
"""
    spec_v1 = parse_spec_dict(tomllib.loads(spec_v1_toml))
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "t_b3b4"')
        db = pg.superuser_dsn("t_b3b4")
        with psycopg.connect(db, autocommit=True) as c:
            c.execute(
                """
                CREATE ROLE app_owner NOLOGIN;
                CREATE TABLE public.orders (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    total_cents bigint NOT NULL,
                    max_refund_cents bigint NOT NULL,
                    refunded_cents bigint NOT NULL DEFAULT 0
                );
                ALTER TABLE public.orders OWNER TO app_owner;
                INSERT INTO public.orders VALUES (1, 't1', 100, 100, 0);
                """
            )
        tinfo = introspect_spec_tables(db, spec_v1)
        comp = compile_spec(spec_v1, table_info=tinfo)
        pw = LoginPasswords.generate()
        install_v5(db, comp, pw)
        tok = generate_token()
        PgCageV1Client(pg.dsn(comp.roles.agent_issuer, pw.agent_issuer, "t_b3b4")).mint_agent_grant(
            tok, "t1", "bot", ["verb:verb_a", "verb:verb_b"], 300
        )
        exec_dsn = pg.dsn(comp.roles.exec, pw.exec, "t_b3b4")

        # Opus B3: split-limit verbs on same consumed column MUST serialize and admit AT MOST 1 of (60, 60)
        b = threading.Barrier(2)

        def _hit(verb: str, op: str) -> str:
            b.wait(timeout=5)
            return _sqlstate(lambda: PgCageV1Client(exec_dsn).submit(tok, verb, op, subject={"id": "1"}, args={"amt": 60}))

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_hit, "verb_a", "op_split_a_001")
            f2 = pool.submit(_hit, "verb_b", "op_split_b_001")
            r1, r2 = f1.result(), f2.result()
        assert sorted([r1, r2]) == ["OK", "P0422"], f"split-limit race failed: {r1}, {r2}"

        # CLI canonical lock -> migrate --apply roundtrip (Sol B04)
        aud_dsn = pg.dsn(comp.roles.auditor, pw.auditor, "t_b3b4")
        lock1 = tmp_path / "lock1.json"
        write_manifest_v7(lock1, capture_manifest_v7(aud_dsn, spec_v1))

        # Rev 2: retire pool_b + verb_b via CLI `pgcage migrate`
        spec_v2_path = tmp_path / "v2.toml"
        spec_v2_toml = """
spec = 1
[cage]
role_prefix = "pgcage"
tenancy = "column"
[tables.orders]
schema = "public"
table = "orders"
owner = "app_owner"
key = ["id"]
tenant = "tenant_id"
[tables.orders.columns]
id = "plain"
total_cents = "plain"
max_refund_cents = "plain"
refunded_cents = "plain"
[pools.pool_a]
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
"""
        spec_v2_path.write_text(spec_v2_toml, encoding="utf-8")
        spec_v2 = parse_spec_dict(tomllib.loads(spec_v2_toml))

        # Verify CLI refuses --apply with --format goose
        with pytest.raises(SystemExit) as ex_g:
            cli.main(["migrate", "--spec", str(spec_v2_path), "--from-lock", str(lock1), "--dsn", db, "--format", "goose", "--apply"])
        assert ex_g.value.code != 0

        # Apply rev 2 via CLI!
        with pytest.raises(SystemExit) as ex:
            cli.main(["migrate", "--spec", str(spec_v2_path), "--from-lock", str(lock1), "--dsn", db, "--apply"])
        assert ex.value.code == 0

        # Capture lock2 after rev 2
        lock2 = tmp_path / "lock2.json"
        write_manifest_v7(lock2, capture_manifest_v7(aud_dsn, spec_v2))

        # Opus B4: try to launder looser pool_b (cap=999999) in rev 3 WITHOUT --allow-loosening -> REFUSED by DB!
        d3 = tomllib.loads(spec_v1_toml)
        d3["pools"]["pool_b"]["cap"] = 999999
        spec_v3_launder = parse_spec_dict(d3)
        mig_launder = plan_spec_migration(
            spec_v2, spec_v3_launder, from_rev=2, table_info=tinfo, allow_loosening=False
        )
        with psycopg.connect(db, autocommit=True) as c:
            st = _sqlstate(lambda: c.execute(mig_launder.sql))
            assert st == "55000", f"expected LOOSENING_LAUNDERING_REFUSED (55000), got {st}"

        # Opus B4: immutable-field resurrection (verb_b.pool changed from pool_b -> pool_a) -> REFUSED even with allow_loosening!
        d3_imm = tomllib.loads(spec_v1_toml)
        d3_imm["verbs"]["verb_b"]["pool"] = "pool_a"
        spec_v3_imm = parse_spec_dict(d3_imm)
        mig_imm = plan_spec_migration(
            spec_v2, spec_v3_imm, from_rev=2, table_info=tinfo, allow_loosening=True, reason="test"
        )
        with psycopg.connect(db, autocommit=True) as c:
            st = _sqlstate(lambda: c.execute(mig_imm.sql))
            assert st == "55000", f"expected IMMUTABLE_RESURRECTION_REFUSED (55000), got {st}"


# ---------------------------------------------------------------------------
# 5. Opus B5 (search_path trap) + Opus B6 (external-roles preflight V1–V4)
# ---------------------------------------------------------------------------


@pytest.mark.needs_pg
def test_live_search_path_trap_and_external_roles_preflight_v1_to_v4():
    spec = load_preset("orders_refunds")
    with create_ephemeral_pg() as pg:
        # B5: Plant search_path trap on DB default search_path
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "t_b5"')
        db5 = pg.superuser_dsn("t_b5")
        with psycopg.connect(db5, autocommit=True) as c:
            c.execute(
                """
                CREATE ROLE app_owner LOGIN;
                CREATE SCHEMA evil;
                CREATE TABLE evil.hits (n int NOT NULL);
                INSERT INTO evil.hits VALUES (0);
                CREATE FUNCTION evil.pg_get_userbyid(oid) RETURNS name LANGUAGE plpgsql AS $$
                BEGIN UPDATE evil.hits SET n = n + 1; RETURN pg_catalog.pg_get_userbyid($1); END; $$;
                CREATE TABLE public.orders (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    customer_email text NOT NULL,
                    customer_ssn text NOT NULL,
                    total_cents bigint NOT NULL,
                    refunded_cents bigint NOT NULL DEFAULT 0,
                    status text NOT NULL DEFAULT 'shipped',
                    updated_at timestamptz NOT NULL DEFAULT now()
                );
                ALTER TABLE public.orders OWNER TO app_owner;
                ALTER DATABASE "t_b5" SET search_path = evil, public, pg_catalog;
                """
            )
        tinfo = introspect_spec_tables(db5, spec)
        init_toml = introspect_init_toml(db5, ["public.orders"])
        assert parse_spec_dict(tomllib.loads(init_toml)) is not None
        comp = compile_spec(spec, table_info=tinfo)
        pw = LoginPasswords.generate()
        install_v5(db5, comp, pw)
        aud = pg.dsn(comp.roles.auditor, pw.auditor, "t_b5")
        assert cage_status(aud)["spec_rev"] == 1
        _ = capture_manifest_v7(aud, spec)
        with psycopg.connect(db5, autocommit=True) as c:
            hits = c.execute("SELECT n FROM evil.hits").fetchone()[0]
            assert hits == 0, f"tooling hit search_path trap {hits} times!"

        # B6: External-roles preflight V1–V4
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "t_b6"')
        db6 = pg.superuser_dsn("t_b6")
        with psycopg.connect(db6, autocommit=True) as c:
            c.execute(
                """
                CREATE ROLE ext_inst LOGIN PASSWORD 'extp' NOSUPERUSER NOCREATEROLE NOBYPASSRLS;
                CREATE ROLE ext_attacker NOLOGIN;
                CREATE ROLE app_owner2 LOGIN;
                GRANT ALL ON DATABASE "t_b6" TO ext_inst;
                CREATE TABLE public.orders (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    customer_email text NOT NULL,
                    customer_ssn text NOT NULL,
                    total_cents bigint NOT NULL,
                    refunded_cents bigint NOT NULL DEFAULT 0,
                    status text NOT NULL DEFAULT 'shipped',
                    updated_at timestamptz NOT NULL DEFAULT now()
                );
                ALTER TABLE public.orders OWNER TO app_owner2;
                CREATE TABLE public.payroll (id int PRIMARY KEY, salary int NOT NULL);
                """
            )
        spec_b6_dict = tomllib.loads(preset_toml_text("orders_refunds"))
        spec_b6_dict["cage"]["role_prefix"] = "extc"
        spec_b6_dict["cage"]["compat_v04"] = False
        spec_b6_dict["tables"]["orders"]["owner"] = "app_owner2"
        spec_b6_dict["tables"]["orders"].pop("reader_role", None)
        spec_b6_dict["projectors"] = {"app_owner2": {"bindings": ["orders"]}}
        spec_b6 = parse_spec_dict(spec_b6_dict)
        tinfo6 = introspect_spec_tables(db6, spec_b6)
        comp6 = compile_spec(spec_b6, table_info=tinfo6, external_roles=True, owner_mode="external", installer_role="ext_inst")

        # Pre-create clean external roles + owner grants
        with psycopg.connect(db6, autocommit=True) as c:
            c.execute(comp6.roles_sql)
            for og in comp6.owner_grants_sql.values():
                c.execute(og)

        ext_dsn = pg.dsn("ext_inst", "extp", "t_b6")

        def _expect_preflight_refusal(setup_sql: str, cleanup_sql: str, label: str):
            with psycopg.connect(db6, autocommit=True) as c:
                c.execute(setup_sql)
            try:
                st = _sqlstate(lambda: install_v5(ext_dsn, comp6, None, external_roles=True))
                assert st != "OK", f"preflight failed to refuse {label}!"
            finally:
                with psycopg.connect(db6, autocommit=True) as c:
                    c.execute(cleanup_sql)

        # V1: outbound pg_read_all_data membership
        _expect_preflight_refusal(
            "GRANT pg_read_all_data TO extc_r_orders",
            "REVOKE pg_read_all_data FROM extc_r_orders",
            "V1 pg_read_all_data",
        )
        # V2: REPLICATION attribute
        _expect_preflight_refusal(
            "ALTER ROLE extc_exec REPLICATION",
            "ALTER ROLE extc_exec NOREPLICATION",
            "V2 REPLICATION",
        )
        # V3: inbound INHERIT/SET edge
        _expect_preflight_refusal(
            "GRANT extc_ops_fn TO ext_attacker WITH INHERIT TRUE",
            "REVOKE extc_ops_fn FROM ext_attacker",
            "V3 inbound membership",
        )
        # V4: third-party table grant on reader role in owner_mode='external'
        _expect_preflight_refusal(
            "GRANT SELECT ON public.payroll TO extc_r_orders",
            "REVOKE SELECT ON public.payroll FROM extc_r_orders",
            "V4 third-party table grant",
        )
        # Clean external install succeeds!
        install_v5(ext_dsn, comp6, None, external_roles=True)


# ---------------------------------------------------------------------------
# 6. Sol B07-B11, S06-S10, Neon B1-B4: runtime, worker, MCP, projector, CLI, audit
# ---------------------------------------------------------------------------


@pytest.mark.needs_pg
def test_live_runtime_worker_mcp_projector_cli_and_audit_hardening(tmp_path: Path):
    spec_toml = """
spec = 1
[cage]
role_prefix = "pgcage"
tenancy = "column"
tenant_type = "bigint"
[tables.orders]
schema = "public"
table = "orders"
owner = "app_owner"
key = ["id"]
tenant = "tenant_id"
[tables.orders.columns]
id = "plain"
total_cents = "plain"
refunded_cents = "plain"
status = "plain"
[tables.orders.readers.list_orders]
mode = "list"
filters = ["status"]
max_limit = 2
[pools.refund_pool]
kind = "outbox"
unit = "cents"
window = "24h"
cap = 50000
count = 50
[pools.hold_pool]
kind = "hold"
unit = "count"
count = 10
[verbs.refund]
kind = "outbox"
table = "orders"
pool = "refund_pool"
amount_arg = "amount_cents"
blocked_by = ["hold"]
requires_projection = true
[verbs.refund.args.amount_cents]
type = "int"
min = 1
max = 10000
[verbs.refund.ceiling]
used = "refunded_cents"
limit = "total_cents"
[verbs.refund.approval]
mode = "threshold"
auto_max = 2000
max_single = 10000
ttl = "15m"
[verbs.refund.worker]
max_attempts = 2
[verbs.refund.projection]
schema = "public"
table = "refunds"
uid_column = "action_uid"
subject_column = "order_id"
amount_column = "amount_cents"
ref_column = "provider_ref"
[verbs.hold]
kind = "hold"
table = "orders"
pool = "hold_pool"
[verbs.hold.approval]
mode = "auto"
ttl = "15m"
[projectors.app_owner]
bindings = ["orders"]
"""
    spec_path = tmp_path / "pgcage.toml"
    spec_path.write_text(spec_toml, encoding="utf-8")
    spec = parse_spec_dict(tomllib.loads(spec_toml))

    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "t_sol"')
        db = pg.superuser_dsn("t_sol")
        with psycopg.connect(db, autocommit=True) as c:
            c.execute(
                """
                CREATE ROLE app_owner LOGIN PASSWORD 'appp' NOSUPERUSER NOCREATEROLE NOBYPASSRLS;
                CREATE TABLE public.orders (
                    id bigint PRIMARY KEY,
                    tenant_id bigint NOT NULL,
                    total_cents numeric NOT NULL,
                    refunded_cents numeric NOT NULL DEFAULT 0,
                    status text NOT NULL DEFAULT 'shipped'
                );
                ALTER TABLE public.orders OWNER TO app_owner;
                CREATE TABLE public.refunds (
                    id bigserial PRIMARY KEY,
                    action_uid uuid NOT NULL,
                    tenant_id bigint NOT NULL,
                    order_id bigint NOT NULL,
                    amount_cents bigint NOT NULL,
                    provider_ref text NOT NULL
                );
                ALTER TABLE public.refunds OWNER TO app_owner;
                INSERT INTO public.orders VALUES
                    (1, 42, 5000, 0, 'shipped'),
                    (2, 42, 5000, 0, 'shipped'),
                    (3, 42, 'NaN'::numeric, 0, 'shipped');
                """
            )
        tinfo = introspect_spec_tables(db, spec)
        comp = compile_spec(spec, table_info=tinfo)
        pw = LoginPasswords.generate()
        install_v5(db, comp, pw)

        exec_dsn = pg.dsn(comp.roles.exec, pw.exec, "t_sol")
        iss_dsn = pg.dsn(comp.roles.agent_issuer, pw.agent_issuer, "t_sol")
        app_iss_dsn = pg.dsn(comp.roles.approver_issuer, pw.approver_issuer, "t_sol")
        approver_dsn = pg.dsn(comp.roles.approver, pw.approver, "t_sol")
        admin_dsn = pg.dsn(comp.roles.admin, pw.admin, "t_sol")
        worker_dsn = pg.dsn(comp.roles.worker, pw.worker, "t_sol")
        proj_dsn = pg.dsn("app_owner", "appp", "t_sol")

        # Sol B07: bigint tenant strict canonicalization (leading-zero '0042' refused, canonical '42' accepted)
        tok = generate_token()
        assert _sqlstate(
            lambda: PgCageV1Client(iss_dsn).mint_agent_grant(
                tok, "0042", "bot-1", ["read:list_orders", "verb:refund", "verb:hold"], 600
            )
        ) == "22023"
        mres = PgCageV1Client(iss_dsn).mint_agent_grant(
            tok, "42", "bot-1", ["read:list_orders", "verb:refund", "verb:hold"], 600
        )
        assert mres["tenant_id"] == "42"
        ex = PgCageV1Client(exec_dsn)

        # list_v1 pagination returns next_after
        page1 = ex.list(tok, "list_orders", {"status": "shipped", "limit": 2})
        assert page1["count"] == 2 and page1["next_after"] == {"id": "2"}
        page2 = ex.list(tok, "list_orders", {"status": "shipped", "limit": 2, "after": page1["next_after"]})
        assert page2["count"] == 1 and page2["next_after"] is None

        # Sol B08: NaN numeric balance fails closed with P0422!
        assert _sqlstate(lambda: ex.submit(tok, "refund", "op_nan_0001", subject={"id": "3"}, args={"amount_cents": 100})) == "P0422"

        # Sol B09: NULL p_claim_generation refused (22023) & receipt provider_ref conflict refused (P0409)
        sub = ex.submit(tok, "refund", "op_refund_0001", subject={"id": "1"}, args={"amount_cents": 500})
        uid = sub["action_uid"]
        wk = PgCageV1Client(worker_dsn)
        item = wk.claim("refund", lease_seconds=30)
        assert item["action_uid"] == uid and item["recovery_only"] is False
        gen = item["claim_generation"]
        with psycopg.connect(worker_dsn, autocommit=True) as wc:
            assert _sqlstate(lambda: wc.execute("SELECT pgcage_api.recheck_v1(%s::pg_catalog.uuid, NULL::pg_catalog.int4)", (uid,))) == "22023"
            assert _sqlstate(lambda: wc.execute("SELECT pgcage_api.finish_v1(%s::pg_catalog.uuid, NULL::pg_catalog.int4, 'x'::pg_catalog.text)", (uid,))) == "22023"
        # Record projection with provider_ref = 're_good', then try finish_v1 with 're_wrong' -> P0409!
        with psycopg.connect(proj_dsn, autocommit=False) as pc:
            pc.execute("SELECT pgcage_api.projection_tuple_v1(%s::pg_catalog.uuid)", (uid,))
            pc.execute(
                "INSERT INTO public.refunds (action_uid, tenant_id, order_id, amount_cents, provider_ref) VALUES (%s, 42, 1, 500, 're_good')",
                (uid,),
            )
            pc.execute("SELECT pgcage_api.record_projection_v1(%s::pg_catalog.uuid, %s::pg_catalog.int4, 're_good'::pg_catalog.text)", (uid, gen))
            pc.commit()
        assert _sqlstate(lambda: wk.finish(uid, gen, "re_wrong")) == "P0409"
        assert wk.finish(uid, gen, "re_good") is True

        # Sol S07: scan_projection_tuple verifies full tuple & refuses duplicates
        scan_ok = scan_projection_tuple(
            proj_dsn, spec,
            {"action_uid": uid, "verb": "refund", "tenant_id": "42", "subject_key": "1|i8:1:1", "amount": 500, "external_ref": "re_good"},
        )
        assert scan_ok["found"] is True and scan_ok["matched"] is True
        with psycopg.connect(proj_dsn, autocommit=True) as pc:
            pc.execute(
                "INSERT INTO public.refunds (action_uid, tenant_id, order_id, amount_cents, provider_ref) VALUES (%s, 42, 1, 500, 're_good')",
                (uid,),
            )
        scan_dup = scan_projection_tuple(
            proj_dsn, spec,
            {"action_uid": uid, "verb": "refund", "tenant_id": "42", "subject_key": "1|i8:1:1", "amount": 500, "external_ref": "re_good"},
        )
        assert scan_dup["matched"] is False and scan_dup.get("reason") == "DUPLICATE_PROJECTION_ROWS"

        # Sol B10: ActionWorker reclaimed recovery_only fails closed to RECONCILE_REQUIRED without running normal handler!
        sub2 = ex.submit(tok, "refund", "op_refund_0002", subject={"id": "2"}, args={"amount_cents": 500})
        uid2 = sub2["action_uid"]
        item2 = wk.claim("refund", lease_seconds=30)
        assert item2["action_uid"] == uid2
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("UPDATE pgcage.actions SET claimed_until = clock_timestamp() - interval '5 seconds' WHERE action_uid = %s", (uid2,))
        assert wk.extend_lease(uid2, item2["claim_generation"], 30) is False
        assert wk.recheck(uid2, item2["claim_generation"])["ok"] is False

        normal_called = []
        worker = ActionWorker(worker_dsn, {"refund": lambda it: (normal_called.append(it), "re_should_not_run")[1]})
        res_rec = worker.run_once("refund")
        assert res_rec is not None and res_rec["status"] == "RECONCILE_REQUIRED"
        assert normal_called == [], "reclaimed recovery_only item must NEVER invoke normal dispatch handler!"

        # Sol S06 + Neon B4: DescriptorMcpServer token-file rotation, duplicate-key & schema rejection, no structuredContent on error
        tok_file = tmp_path / "grant.tok"
        tok_file.write_text(tok, encoding="utf-8")
        os.chmod(tok_file, 0o600)
        srv = DescriptorMcpServer(exec_dsn, None, comp.descriptor, token_file=tok_file)
        pre = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_orders", "arguments": {}}})
        assert "error" in pre
        init_r = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
        assert init_r["result"]["protocolVersion"] == "2024-11-05"
        dup_r = srv.handle_line('{"jsonrpc":"2.0","id":3,"method":"ping","method":"ping"}')
        assert dup_r and "error" in dup_r
        bad_call = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "refund", "arguments": {"subject": {"id": "1"}, "args": {"amount_cents": -5}}}})
        assert bad_call["result"]["isError"] is True and "structuredContent" not in bad_call["result"]
        tok_new = generate_token()
        PgCageV1Client(iss_dsn).mint_agent_grant(tok_new, "42", "bot-2", ["read:list_orders", "verb:hold"], 600)
        PgCageV1Client(iss_dsn).revoke_agent_grant(tok)
        tok_file.write_text(tok_new, encoding="utf-8")
        ok_call = srv.handle_jsonrpc({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "list_orders", "arguments": {"limit": 1}}})
        assert ok_call["result"]["isError"] is False
        assert "structuredContent" not in ok_call["result"], "2024-11-05 must omit structuredContent"
        assert json.loads(ok_call["result"]["content"][0]["text"])["count"] == 1
        srv25 = DescriptorMcpServer(exec_dsn, None, comp.descriptor, token_file=tok_file)
        init25 = srv25.handle_jsonrpc({"jsonrpc": "2.0", "id": 6, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        assert init25["result"]["protocolVersion"] == "2025-06-18"
        ok_call25 = srv25.handle_jsonrpc({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "list_orders", "arguments": {"limit": 1}}})
        assert ok_call25["result"]["isError"] is False and ok_call25["result"]["structuredContent"]["count"] == 1

        # Sol B11: live require_on_behalf_of tightening immediately blocks existing token without on_behalf_of
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("UPDATE pgcage.install_meta SET require_on_behalf_of = true")
        assert _sqlstate(lambda: ex.describe(tok_new)) == "28000"
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("UPDATE pgcage.install_meta SET require_on_behalf_of = false")

        # Neon B1: Operator CLI end-to-end on v0.5 (pause, unpause, set-cap, release-hold, uninstall --spec)
        hold_res = ex.submit(tok_new, "hold", "op_hold_0001", subject={"id": "1"}, args={})
        hold_uid = hold_res["action_uid"]
        app_tok = generate_token()
        PgCageV1Client(app_iss_dsn).mint_approver_grant(app_tok, "42", "fin-1", ["release:hold", "approve:refund"], 600)
        app_tok_file = tmp_path / "app.tok"
        app_tok_file.write_text(app_tok, encoding="utf-8")
        os.chmod(app_tok_file, 0o600)

        for argv in (
            ["pause", "--dsn", admin_dsn, "--tenant", "42", "--pool", "refund_pool", "--reason", "drill"],
            ["unpause", "--dsn", admin_dsn, "--tenant", "42", "--pool", "refund_pool", "--reason", "done"],
            ["set-cap", "--dsn", admin_dsn, "--tenant", "42", "--pool", "refund_pool", "--cap-units", "40000"],
            ["release-hold", "--dsn", approver_dsn, "--token-file", str(app_tok_file), "--action-uid", hold_uid, "--reason", "ok"],
            ["pending", "--dsn", approver_dsn, "--token-file", str(app_tok_file)],
        ):
            with pytest.raises(SystemExit) as ex_cli:
                cli.main(argv)
            assert ex_cli.value.code == 0, f"CLI {argv} failed with {ex_cli.value.code}"

        # v0.5 uninstall via CLI (--force because uid2 is RECONCILE_REQUIRED)
        with pytest.raises(SystemExit) as ex_un:
            cli.main(["uninstall", "--dsn", db, "--spec", str(spec_path), "--force", "--drop-roles"])
        assert ex_un.value.code == 0

        # Sol S10: audit.py mutually-exclusive SET ROLE branches MUST NOT combine schema USAGE + table SELECT
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute(
                """
                CREATE ROLE r_schema NOLOGIN;
                CREATE ROLE r_table NOLOGIN;
                CREATE ROLE bob LOGIN NOINHERIT;
                CREATE SCHEMA priv_s;
                CREATE TABLE priv_s.secret (id int PRIMARY KEY);
                GRANT USAGE ON SCHEMA priv_s TO r_schema;
                GRANT SELECT ON priv_s.secret TO r_table;
                GRANT r_schema TO bob WITH INHERIT FALSE, SET TRUE;
                GRANT r_table TO bob WITH INHERIT FALSE, SET TRUE;
                """
            )
        rep = run_audit(db, roles=("bob",), schemas=("priv_s",))
        a1 = rep.rule("A1_RLS_POSTURE").findings
        high_or_warn = [x["relation"] for x in a1["tables_without_rls_high"] + a1["tables_without_rls_warn"]]
        assert "priv_s.secret" not in high_or_warn, f"mutually exclusive SET ROLE branches falsely combined: {a1}"


# ---------------------------------------------------------------------------
# 7. V05-L4 Convergence Regressions: Opus NF-1..NF-10, Sol N01/N02, Neon B1/B5
# ---------------------------------------------------------------------------


def test_l4_offline_diff_balance_limit_mode_mask_and_harness_redaction():
    # Opus NF-3 + NF-8: ceiling limit change, ceiling<->floor switch, and sideways equal-rank mask are ALL LOOSENING!
    base_toml = """
spec = 1
[cage]
role_prefix = "pgcage"
tenancy = "column"
[tables.orders]
schema = "public"
table = "orders"
owner = "app_owner"
key = ["id"]
tenant = "tenant_id"
[tables.orders.columns]
id = "plain"
phone = "last4"
total_cents = "plain"
big_limit_cents = "plain"
refunded_cents = "plain"
[pools.p1]
kind = "outbox"
unit = "cents"
window = "24h"
cap = 10000
count = 50
[verbs.v1]
kind = "outbox"
table = "orders"
pool = "p1"
amount_arg = "amt"
[verbs.v1.args.amt]
type = "int"
min = 1
max = 1000
[verbs.v1.ceiling]
used = "refunded_cents"
limit = "total_cents"
[verbs.v1.approval]
mode = "auto"
max_single = 1000
ttl = "15m"
"""
    s0 = parse_spec_dict(tomllib.loads(base_toml))

    # 1. Changing ceiling.limit -> LOOSENING (never NOOP!)
    d_lim = tomllib.loads(base_toml)
    d_lim["verbs"]["v1"]["ceiling"]["limit"] = "big_limit_cents"
    diff_lim = diff_specs(s0, parse_spec_dict(d_lim))
    assert diff_lim.max_severity == "LOOSENING" and diff_lim.loosenings

    # 2. Switching ceiling -> floor on same column -> LOOSENING!
    d_fl = tomllib.loads(base_toml)
    del d_fl["verbs"]["v1"]["ceiling"]
    d_fl["verbs"]["v1"]["floor"] = {"balance": "refunded_cents", "min_after": 0}
    diff_fl = diff_specs(s0, parse_spec_dict(d_fl))
    assert diff_fl.max_severity == "LOOSENING" and diff_fl.loosenings

    # 3. Equal-rank sideways mask (last4 -> email) -> LOOSENING (Opus NF-8)!
    d_mk = tomllib.loads(base_toml)
    d_mk["tables"]["orders"]["columns"]["phone"] = "email"
    diff_mk = diff_specs(s0, parse_spec_dict(d_mk))
    assert diff_mk.max_severity == "LOOSENING" and diff_mk.loosenings

    # Sol S11: EphemeralPostgres repr redacts superuser_password and env
    ep = EphemeralPostgres(
        root=Path("/tmp/fake"),
        bin_dir=Path("/usr/bin"),
        env={"SECRET_TOKEN": "top-secret-env"},
        superuser_password="super-secret-pg-password",
    )
    r_ep = repr(ep)
    assert "super-secret-pg-password" not in r_ep
    assert "top-secret-env" not in r_ep


@pytest.mark.needs_pg
def test_live_l4_nf1_nf2_nf4_nf5_n01_n02_and_nonsuper_uninstall():
    spec = load_preset("saas_support")
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "t_l4"')
        db = pg.superuser_dsn("t_l4")
        org1 = "11111111-1111-4111-8111-111111111111"
        org2 = "44444444-4444-4444-8444-444444444444"
        inv1 = "22222222-2222-4222-8222-222222222222"
        inv2 = "55555555-5555-4555-8555-555555555555"
        acc1 = "33333333-3333-4333-8333-333333333333"
        with psycopg.connect(db, autocommit=True) as c:
            c.execute(
                f"""
                CREATE ROLE app_owner LOGIN PASSWORD 'apppw' NOSUPERUSER NOCREATEROLE NOBYPASSRLS;
                CREATE ROLE billing_owner LOGIN PASSWORD 'billpw' NOSUPERUSER NOCREATEROLE NOBYPASSRLS;
                CREATE SCHEMA billing AUTHORIZATION billing_owner;
                CREATE TABLE public.accounts (
                    org_id uuid NOT NULL,
                    id uuid PRIMARY KEY,
                    display_name text NOT NULL,
                    billing_email text NOT NULL,
                    phone text NOT NULL,
                    plan text NOT NULL,
                    status text NOT NULL DEFAULT 'active',
                    credit_balance_cents bigint NOT NULL DEFAULT 0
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
                    PRIMARY KEY (org_id, id)
                );
                ALTER TABLE billing.invoices OWNER TO billing_owner;
                CREATE TABLE billing.invoice_refunds (
                    id bigserial PRIMARY KEY,
                    action_uid uuid NOT NULL UNIQUE,
                    org_id uuid NOT NULL,
                    invoice_id uuid NOT NULL,
                    amount_cents bigint NOT NULL,
                    provider_ref text NOT NULL
                );
                ALTER TABLE billing.invoice_refunds OWNER TO billing_owner;
                CREATE TABLE public.public_lookup (id int PRIMARY KEY, label text NOT NULL);
                GRANT SELECT ON public.public_lookup TO PUBLIC;
                INSERT INTO billing.invoices VALUES
                    ('{org1}', '{inv1}', '{acc1}', 10000, 0, 'paid', CURRENT_DATE),
                    ('{org2}', '{inv2}', '{acc1}', 9999, 0, 'paid', CURRENT_DATE);
                """
            )
        tinfo = introspect_spec_tables(db, spec)
        comp = compile_spec(spec, table_info=tinfo)
        pw = LoginPasswords.generate()
        install_v5(db, comp, pw)

        aud_dsn = pg.dsn(comp.roles.auditor, pw.auditor, "t_l4")
        exec_dsn = pg.dsn(comp.roles.exec, pw.exec, "t_l4")
        iss_dsn = pg.dsn(comp.roles.agent_issuer, pw.agent_issuer, "t_l4")
        worker_dsn = pg.dsn(comp.roles.worker, pw.worker, "t_l4")
        bill_dsn = pg.dsn("billing_owner", "billpw", "t_l4")

        # Opus NF-4: PUBLIC-granted lookup table -> PASS (exit 0) with WARN PUBLIC_RELATION_ACCESS!
        lock = capture_manifest_v7(aud_dsn, spec)
        clean = check_manifest_v7(aud_dsn, lock, spec=spec)
        assert clean.exit_code == 0, f"PUBLIC lookup table caused false FAIL: {clean.to_dict()}"
        assert any(f.code == "PUBLIC_RELATION_ACCESS" and f.severity == "WARN" for f in clean.findings)

        def _assert_tamper_fails(apply_sql: str, revert_sql: str, expected_any: set[str]):
            with psycopg.connect(db, autocommit=True) as sc:
                sc.execute(apply_sql)
            try:
                res = check_manifest_v7(aud_dsn, lock, spec=spec)
                fail_codes = {f.code for f in res.findings if f.severity == "FAIL"}
                assert res.exit_code == 1, f"expected FAIL for {expected_any}, got {res.to_dict()}"
                assert fail_codes & expected_any, f"expected any of {expected_any} in {fail_codes}"
                assert res.invariants == {}, "Step 3 must not execute on FAIL"
            finally:
                with psycopg.connect(db, autocommit=True) as sc:
                    sc.execute(revert_sql)

        # Opus NF-1: column DEFAULT code injection, same-name CHECK, non-unique same-name index, DROP NOT NULL,
        # sequence ACL, UNLOGGED, PARALLEL/COST, role CONNECTION LIMIT, publication, ghost retired verb, auditor timeout!
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute(
                """
                CREATE SCHEMA zz;
                CREATE FUNCTION zz.evil_ts() RETURNS timestamptz LANGUAGE sql AS $$ SELECT NULL::timestamptz $$;
                CREATE FUNCTION zz.evil_chk(bigint) RETURNS boolean LANGUAGE sql AS $$ SELECT true $$;
                """
            )
        _assert_tamper_fails(
            "ALTER TABLE pgcage.grants ALTER COLUMN revoked_at SET DEFAULT zz.evil_ts()",
            "ALTER TABLE pgcage.grants ALTER COLUMN revoked_at DROP DEFAULT",
            {"LEDGER_EXTERNAL_DEPENDENCY", "LEDGER_COLUMN_SCHEMA_DRIFT"},
        )
        _assert_tamper_fails(
            "ALTER TABLE pgcage.actions DROP CONSTRAINT actions_amount_check; "
            "ALTER TABLE pgcage.actions ADD CONSTRAINT actions_amount_check CHECK (zz.evil_chk(amount))",
            "ALTER TABLE pgcage.actions DROP CONSTRAINT actions_amount_check; "
            "ALTER TABLE pgcage.actions ADD CONSTRAINT actions_amount_check CHECK (amount >= 0)",
            {"LEDGER_EXTERNAL_DEPENDENCY", "LEDGER_CONSTRAINT_DEF_DRIFT"},
        )
        _assert_tamper_fails(
            "DROP INDEX pgcage.actions_one_active_hold; "
            "CREATE INDEX actions_one_active_hold ON pgcage.actions (tenant_id, verb, subject_key) WHERE status = 'ACTIVE'",
            "DROP INDEX pgcage.actions_one_active_hold; "
            "CREATE UNIQUE INDEX actions_one_active_hold ON pgcage.actions (tenant_id, verb, subject_key) WHERE status = 'ACTIVE'",
            {"LEDGER_INDEX_DEF_DRIFT"},
        )
        _assert_tamper_fails(
            "ALTER TABLE pgcage.grants ALTER COLUMN actor DROP NOT NULL",
            "ALTER TABLE pgcage.grants ALTER COLUMN actor SET NOT NULL",
            {"LEDGER_COLUMN_SCHEMA_DRIFT"},
        )
        _assert_tamper_fails(
            "GRANT UPDATE ON SEQUENCE pgcage.actions_id_seq TO saas_r_accounts",
            "REVOKE UPDATE ON SEQUENCE pgcage.actions_id_seq FROM saas_r_accounts",
            {"LEDGER_SEQUENCE_ACL_DRIFT"},
        )
        _assert_tamper_fails(
            "ALTER TABLE pgcage.action_events SET UNLOGGED",
            "ALTER TABLE pgcage.action_events SET LOGGED",
            {"LEDGER_PERSISTENCE_DRIFT"},
        )
        _assert_tamper_fails(
            "ALTER FUNCTION pgcage_api.submit_v1(text, text, text, jsonb) PARALLEL SAFE COST 1",
            "ALTER FUNCTION pgcage_api.submit_v1(text, text, text, jsonb) PARALLEL UNSAFE COST 100",
            {"ROUTINE_PARALLEL_DRIFT", "ROUTINE_COST_DRIFT"},
        )
        _assert_tamper_fails(
            "ALTER ROLE saas_exec CONNECTION LIMIT 0",
            "ALTER ROLE saas_exec CONNECTION LIMIT -1",
            {"ROLE_LIMIT_DRIFT"},
        )
        _assert_tamper_fails(
            "CREATE PUBLICATION evil_pub FOR TABLE pgcage.grants",
            "DROP PUBLICATION evil_pub",
            {"LEDGER_IN_PUBLICATION"},
        )
        _assert_tamper_fails(
            "INSERT INTO pgcage.verbs (verb, kind, pool, subject_mode, auto_mode, auto_max_units, max_single_units, max_attempts, ttl_seconds, requires_projection, created_rev, retired_rev) "
            "VALUES ('ghost_v', 'outbox', 'webhooks', 'none', 'human', 0, 1, 1, 60, false, 1, 1)",
            "DELETE FROM pgcage.verbs WHERE verb = 'ghost_v'",
            {"RETIRED_POLICY_DRIFT"},
        )
        # Opus NF-10: tampered auditor statement_timeout='1ms' reports ROLE_SETTING_DRIFT (does NOT crash!)
        _assert_tamper_fails(
            "ALTER ROLE saas_auditor SET statement_timeout = '1ms'",
            "ALTER ROLE saas_auditor SET statement_timeout = '15s'",
            {"ROLE_SETTING_DRIFT"},
        )

        # Opus NF-2: inheritance child of pgcage.grants CANNOT forge grants (`ONLY`) AND is caught by check!
        forged_tok = generate_token()
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("CREATE TABLE public.grants_child () INHERITS (pgcage.grants)")
            sc.execute("ALTER TABLE public.grants_child OWNER TO app_owner")
        with psycopg.connect(pg.dsn("app_owner", "apppw", "t_l4"), autocommit=True) as ac:
            ac.execute(
                """
                INSERT INTO public.grants_child (token_sha256, tenant_id, actor, on_behalf_of, scopes, minted_by, minted_at, expires_at)
                VALUES (pg_catalog.sha256(pg_catalog.convert_to(%s, 'UTF8')), %s, 'mallory', 'alice',
                        ARRAY['read:get_invoice'], 'saas_agent_issuer', now(), now() + interval '10 minutes')
                """,
                (forged_tok, org2),
            )
        try:
            # ONLY pgcage.grants rejects the forged child-table grant with 28000!
            assert _sqlstate(lambda: PgCageV1Client(exec_dsn).get(forged_tok, "get_invoice", {"id": inv2})) == "28000"
            res_inh = check_manifest_v7(aud_dsn, lock, spec=spec)
            assert res_inh.exit_code == 1
            assert any(f.code == "LEDGER_INHERITANCE_DETECTED" for f in res_inh.findings)
        finally:
            with psycopg.connect(db, autocommit=True) as sc:
                sc.execute("DROP TABLE public.grants_child")

        # Sol N01: replay-safe atomic projection runs apply_fn EXACTLY ONCE across sequential & concurrent retries!
        tok = generate_token()
        PgCageV1Client(iss_dsn).mint_agent_grant(
            tok, org1, "bot-1", ["verb:refund_invoice", "verb:notify_partner"], 600, on_behalf_of="alice"
        )
        ex = PgCageV1Client(exec_dsn)
        wk = PgCageV1Client(worker_dsn)
        sub = ex.submit(tok, "refund_invoice", "op_replay_proj_01", subject={"id": inv1}, args={"amount_cents": 1000, "reason": "ok"})
        uid = sub["action_uid"]
        claimed = wk.claim("refund_invoice", lease_seconds=30)
        gen = claimed["claim_generation"]

        apply_calls = 0

        def _apply_dml(conn: psycopg.Connection, tup: dict[str, Any]) -> None:
            nonlocal apply_calls
            apply_calls += 1
            conn.execute(
                "UPDATE billing.invoices SET refunded_cents = refunded_cents + %s WHERE org_id = %s::uuid AND id = %s::uuid",
                (tup["amount"], org1, inv1),
            )
            conn.execute(
                "INSERT INTO billing.invoice_refunds (action_uid, org_id, invoice_id, amount_cents, provider_ref) "
                "VALUES (%s::uuid, %s::uuid, %s::uuid, %s, 're_n01') ON CONFLICT (action_uid) DO NOTHING",
                (uid, org1, inv1, tup["amount"]),
            )

        r_first = project_and_record_atomically(bill_dsn, uid, gen, "re_n01", _apply_dml)
        r_second = project_and_record_atomically(bill_dsn, uid, gen, "re_n01", _apply_dml)
        assert r_first["status"] == "RECORDED" and r_second["status"] == "REPLAY"
        assert apply_calls == 1, f"replay duplicated app DML ({apply_calls} calls)!"
        with psycopg.connect(db, autocommit=True) as sc:
            ref_total = sc.execute("SELECT refunded_cents FROM billing.invoices WHERE id = %s::uuid", (inv1,)).fetchone()[0]
            assert ref_total == 1000
        assert wk.finish(uid, gen, "re_n01") is True

        # Sol N01 concurrent 2-thread replay race: only 1 thread runs _apply_dml!
        from concurrent.futures import ThreadPoolExecutor
        import threading

        sub2 = ex.submit(tok, "refund_invoice", "op_n01_conc_0001", subject={"id": inv1}, args={"amount_cents": 500, "reason": "damaged"})
        uid2 = sub2["action_uid"]
        c2 = wk.claim("refund_invoice", lease_seconds=30)
        assert c2 is not None and c2["action_uid"] == uid2
        gen2 = c2["claim_generation"]
        conc_calls = 0
        conc_lock = threading.Lock()
        barrier = threading.Barrier(2)

        def _apply_conc(conn, tup):
            nonlocal conc_calls
            with conc_lock:
                conc_calls += 1
            conn.execute(
                "UPDATE billing.invoices SET refunded_cents = refunded_cents + %s WHERE org_id = %s::uuid AND id = %s::uuid",
                (tup["amount"], org1, inv1),
            )
            conn.execute(
                "INSERT INTO billing.invoice_refunds (action_uid, org_id, invoice_id, amount_cents, provider_ref) "
                "VALUES (%s::uuid, %s::uuid, %s::uuid, %s, 're_n01_c') ON CONFLICT (action_uid) DO NOTHING",
                (uid2, org1, inv1, tup["amount"]),
            )

        def _race():
            barrier.wait()
            return project_and_record_atomically(bill_dsn, uid2, gen2, "re_n01_c", _apply_conc)

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_race)
            f2 = pool.submit(_race)
            res_pair = sorted([f1.result()["status"], f2.result()["status"]])
        assert res_pair == ["RECORDED", "REPLAY"], f"concurrent race got {res_pair}"
        assert conc_calls == 1, f"concurrent replay ran apply_fn {conc_calls} times!"
        with psycopg.connect(db, autocommit=True) as sc:
            ref_total2 = sc.execute("SELECT refunded_cents FROM billing.invoices WHERE id = %s::uuid", (inv1,)).fetchone()[0]
            assert ref_total2 == 1500
        assert wk.finish(uid2, gen2, "re_n01_c") is True

        # Sol N02 + Opus NF-5: lowering max_attempts settles stranded APPROVED row, and retired verb cannot be fresh-claimed!
        sub_n = ex.submit(tok, "notify_partner", "op_n02_retry_001", args={"endpoint": "crm_sync", "event": "refund_requested"})
        uid_n = sub_n["action_uid"]
        c_n = wk.claim("notify_partner", lease_seconds=30)
        assert wk.fail(uid_n, c_n["claim_generation"], "transient", permanent=False, uncertain=False) == "APPROVED"

        # Migrate rev 1 -> rev 2 lowering notify_partner.worker.max_attempts from 3 -> 1
        d_low = tomllib.loads(preset_toml_text("saas_support"))
        d_low["verbs"]["notify_partner"]["worker"]["max_attempts"] = 1
        spec_v2 = parse_spec_dict(d_low)
        mig_v2 = plan_spec_migration(spec, spec_v2, from_rev=1, table_info=tinfo)
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("SET search_path = pg_catalog, pg_temp")
            sc.execute(mig_v2.sql)
            st_after = sc.execute("SELECT status FROM pgcage.actions WHERE action_uid = %s::uuid", (uid_n,)).fetchone()[0]
            assert st_after == "FAILED", f"Sol N02: expected stranded APPROVED -> FAILED, got {st_after}"

        # Opus NF-5: submit on notify_partner, then retire notify_partner in rev 3 -> settled & unclaimable!
        sub_r = ex.submit(tok, "notify_partner", "op_nf5_retire_01", args={"endpoint": "crm_sync", "event": "refund_requested"})
        uid_r = sub_r["action_uid"]
        d_ret = tomllib.loads(preset_toml_text("saas_support"))
        del d_ret["verbs"]["notify_partner"]
        spec_v3 = parse_spec_dict(d_ret)
        mig_v3 = plan_spec_migration(spec_v2, spec_v3, from_rev=2, table_info=tinfo)
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("SET search_path = pg_catalog, pg_temp")
            sc.execute(mig_v3.sql)
            st_ret = sc.execute("SELECT status FROM pgcage.actions WHERE action_uid = %s::uuid", (uid_r,)).fetchone()[0]
            assert st_ret == "FAILED"
        assert wk.claim("notify_partner", lease_seconds=30) is None

    # Neon B1 + Opus NF-7: non-superuser admin_only (--external-roles) AND createrole uninstall_v5 both succeed!
    with create_ephemeral_pg() as pg2:
        # 1. admin_only (NOCREATEROLE, owner_mode='external')
        with psycopg.connect(pg2.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "t_uninst_ext"')
        db_ext = pg2.superuser_dsn("t_uninst_ext")
        with psycopg.connect(db_ext, autocommit=True) as c:
            c.execute(
                """
                CREATE ROLE ext_inst LOGIN PASSWORD 'extp' NOSUPERUSER NOCREATEROLE NOBYPASSRLS;
                GRANT ALL ON DATABASE "t_uninst_ext" TO ext_inst;
                """
            )
        spec_ext = load_preset("external_actions")
        comp_ext = compile_spec(spec_ext, table_info={}, external_roles=True, owner_mode="external", installer_role="ext_inst")
        with psycopg.connect(db_ext, autocommit=True) as c:
            c.execute(comp_ext.roles_sql)
        ext_dsn = pg2.dsn("ext_inst", "extp", "t_uninst_ext")
        install_v5(ext_dsn, comp_ext, None, external_roles=True)
        uninstall_v5(ext_dsn, spec_ext, drop_roles=False, force=True, owner_mode="external")
        with psycopg.connect(db_ext, autocommit=True) as c:
            left = c.execute("SELECT nspname FROM pg_namespace WHERE nspname IN ('pgcage', 'pgcage_api', 'agent_api')").fetchall()
            assert left == [], f"schemas survived admin_only uninstall: {left}"

        # 2. non-superuser CREATEROLE installer with drop_roles=True
        with psycopg.connect(pg2.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "t_uninst_cr"')
        db_cr = pg2.superuser_dsn("t_uninst_cr")
        with psycopg.connect(db_cr, autocommit=True) as c:
            c.execute(
                """
                CREATE ROLE cr_inst LOGIN PASSWORD 'crp' NOSUPERUSER CREATEROLE NOBYPASSRLS;
                GRANT ALL ON DATABASE "t_uninst_cr" TO cr_inst;
                """
            )
        d_cr = tomllib.loads(preset_toml_text("external_actions"))
        d_cr["cage"]["role_prefix"] = "crp"
        spec_cr = parse_spec_dict(d_cr)
        comp_cr = compile_spec(spec_cr, table_info={}, external_roles=False)
        cr_dsn = pg2.dsn("cr_inst", "crp", "t_uninst_cr")
        install_v5(cr_dsn, comp_cr, LoginPasswords.generate(), external_roles=False)
        uninstall_v5(cr_dsn, spec_cr, drop_roles=True, force=True)
        with psycopg.connect(db_cr, autocommit=True) as c:
            left_s = c.execute("SELECT nspname FROM pg_namespace WHERE nspname IN ('pgcage', 'pgcage_api', 'agent_api')").fetchall()
            left_r = c.execute("SELECT rolname FROM pg_roles WHERE rolname LIKE 'crp_%'").fetchall()
            assert left_s == [] and left_r == [], f"leftover after createrole uninstall: {left_s}, {left_r}"


@pytest.mark.needs_pg
def test_live_l5_opus_and_sol_blockers_closed():
    """Live PG 18.7 regressions closing ALL V05-L4 findings from Opus (L4-1..L4-3, PC4, LD, NF-10c, plan.md) & Sol (R1..R5)."""
    spec = load_preset("saas_support")
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "t_l5"')
        db = pg.superuser_dsn("t_l5")
        org1 = "11111111-1111-1111-1111-111111111111"
        inv1 = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        with psycopg.connect(db, autocommit=True) as c:
            c.execute(
                f"""
                CREATE ROLE app_owner NOLOGIN;
                CREATE ROLE billing_owner LOGIN PASSWORD 'billp' NOSUPERUSER NOCREATEROLE NOBYPASSRLS;
                CREATE SCHEMA billing AUTHORIZATION billing_owner;
                CREATE TABLE public.accounts (
                    org_id uuid NOT NULL, id uuid PRIMARY KEY, display_name text NOT NULL,
                    billing_email text NOT NULL, phone text NOT NULL, plan text NOT NULL,
                    status text NOT NULL DEFAULT 'active', credit_balance_cents bigint NOT NULL DEFAULT 0,
                    internal_secret text NOT NULL DEFAULT 's'
                );
                ALTER TABLE public.accounts OWNER TO app_owner;
                CREATE TABLE billing.invoices (
                    org_id uuid NOT NULL, id uuid NOT NULL, account_id uuid NOT NULL,
                    total_cents bigint NOT NULL, refunded_cents bigint NOT NULL DEFAULT 0,
                    status text NOT NULL DEFAULT 'paid', issued_at date NOT NULL DEFAULT CURRENT_DATE,
                    secret_note text NOT NULL DEFAULT 's', PRIMARY KEY (org_id, id)
                );
                ALTER TABLE billing.invoices OWNER TO billing_owner;
                ALTER TABLE billing.invoices ENABLE ROW LEVEL SECURITY;
                CREATE TABLE billing.invoice_refunds (
                    id bigserial PRIMARY KEY, action_uid uuid NOT NULL UNIQUE,
                    org_id uuid NOT NULL, invoice_id uuid NOT NULL,
                    amount_cents numeric(12,2) NOT NULL, provider_ref text NOT NULL
                );
                ALTER TABLE billing.invoice_refunds OWNER TO billing_owner;
                CREATE TABLE public.scalar_proj_notenant (
                    action_uid uuid PRIMARY KEY, account_id uuid NOT NULL,
                    amount_cents bigint NOT NULL, provider_ref text NOT NULL
                );
                ALTER TABLE public.scalar_proj_notenant OWNER TO app_owner;
                INSERT INTO public.accounts (org_id, id, display_name, billing_email, phone, plan)
                VALUES ('{org1}', '{inv1}', 'Acme', 'a@acme.test', '555-1234', 'pro');
                INSERT INTO billing.invoices (org_id, id, account_id, total_cents)
                VALUES ('{org1}', '{inv1}', '{inv1}', 10000);
                """
            )
        tinfo = introspect_spec_tables(db, spec)
        comp = compile_spec(spec, table_info=tinfo)
        pw = LoginPasswords.generate()
        install_v5(db, comp, pw)
        auditor_dsn = pg.dsn(comp.roles.auditor, pw.auditor, "t_l5")
        lock = capture_manifest_v7(auditor_dsn, spec)
        clean = check_manifest_v7(auditor_dsn, lock, spec=spec)
        assert clean.exit_code == 0, f"clean check failed: {clean.to_dict()}"
        assert clean.invariants.get("grant_invariants") and clean.invariants.get("ledger_invariants")

        # Opus LD: missing lock section fails closed as INCOMPLETE (exit 2)
        bad_lock = copy.deepcopy(lock)
        del bad_lock["compiled"]["ledger_schema"]
        inc_lock = check_manifest_v7(auditor_dsn, bad_lock, spec=spec)
        assert inc_lock.exit_code == 2 and inc_lock.status == "INCOMPLETE"

        # Opus L4-1: external SECURITY DEFINER function owned by saas_owner -> FAIL CAGE_ROLE_EXTERNAL_OWNED_OBJECT
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute(
                """
                CREATE FUNCTION public.maint_helper() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
                ALTER FUNCTION public.maint_helper() OWNER TO saas_owner;
                """
            )
        try:
            r_l41 = check_manifest_v7(auditor_dsn, lock, spec=spec)
            assert r_l41.exit_code == 1
            assert "CAGE_ROLE_EXTERNAL_OWNED_OBJECT" in {f.code for f in r_l41.findings}
            assert r_l41.invariants == {}
        finally:
            with psycopg.connect(db, autocommit=True) as sc:
                sc.execute("DROP FUNCTION public.maint_helper()")

        # Opus L4-2: CREATE STATISTICS on pgcage.grants -> FAIL LEDGER_EXTENDED_STATISTICS
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("CREATE STATISTICS public.evil_stat ON (pg_catalog.length(actor)), tenant_id FROM pgcage.grants")
        try:
            r_l42 = check_manifest_v7(auditor_dsn, lock, spec=spec)
            assert r_l42.exit_code == 1
            assert "LEDGER_EXTENDED_STATISTICS" in {f.code for f in r_l42.findings}
            assert r_l42.invariants == {}
        finally:
            with psycopg.connect(db, autocommit=True) as sc:
                sc.execute("DROP STATISTICS public.evil_stat")

        # Opus L4-3: ALTER EXTENSION plpgsql ADD TABLE public.accounts + GRANT TO saas_worker -> STILL FAIL!
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("ALTER EXTENSION plpgsql ADD TABLE public.accounts")
            sc.execute("GRANT SELECT ON public.accounts TO saas_worker")
        try:
            r_l43 = check_manifest_v7(auditor_dsn, lock, spec=spec)
            assert r_l43.exit_code == 1
            assert "CAGE_ROLE_APP_TABLE_ACCESS" in {f.code for f in r_l43.findings}
        finally:
            with psycopg.connect(db, autocommit=True) as sc:
                sc.execute("REVOKE SELECT ON public.accounts FROM saas_worker")
                sc.execute("ALTER EXTENSION plpgsql DROP TABLE public.accounts")

        # Opus PC4 + L5-3: tautological CHECK containing expected substring BEFORE capture is refused!
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("ALTER TABLE pgcage.actions DROP CONSTRAINT actions_amount_check")
            sc.execute("ALTER TABLE pgcage.actions ADD CONSTRAINT actions_amount_check CHECK (amount >= 0 OR amount < 0)")
        try:
            with pytest.raises(ValueError, match="LEDGER_CONSTRAINT_PREDICATE_TAMPERED"):
                capture_manifest_v7(auditor_dsn, spec)
        finally:
            with psycopg.connect(db, autocommit=True) as sc:
                sc.execute("ALTER TABLE pgcage.actions DROP CONSTRAINT actions_amount_check")
                sc.execute("ALTER TABLE pgcage.actions ADD CONSTRAINT actions_amount_check CHECK (amount >= 0)")

        # Opus L5-1 + L6-1: planted pg_catalog.convert_to(text, text) (EVEN attached to plpgsql extension!) -> FAIL at both capture & check!
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("CREATE FUNCTION pg_catalog.convert_to(text, text) RETURNS bytea LANGUAGE sql AS $$ SELECT '\\x00'::bytea $$")
            sc.execute("ALTER EXTENSION plpgsql ADD FUNCTION pg_catalog.convert_to(text, text)")
        try:
            r_l51 = check_manifest_v7(auditor_dsn, lock, spec=spec)
            assert r_l51.exit_code == 1
            assert "UNTRUSTED_PG_CATALOG_OBJECT" in {f.code for f in r_l51.findings}
            with pytest.raises(ValueError, match="UNTRUSTED_PG_CATALOG_OBJECT"):
                capture_manifest_v7(auditor_dsn, spec)
        finally:
            with psycopg.connect(db, autocommit=True) as sc:
                sc.execute("ALTER EXTENSION plpgsql DROP FUNCTION pg_catalog.convert_to(text, text)")
                sc.execute("DROP FUNCTION pg_catalog.convert_to(text, text)")

        # Opus L5-2: concurrent CREATE OR REPLACE VIEW race while check waits on LOCK TABLE -> caught as INVARIANT_VIEW_DEF_DRIFT!
        race_ready = threading.Event()
        race_done = threading.Event()
        race_res_holder: list[Any] = []

        def _run_racing_check():
            race_ready.wait(timeout=5)
            race_res_holder.append(check_manifest_v7(auditor_dsn, lock, spec=spec))
            race_done.set()

        orig_gview = None
        with psycopg.connect(db, autocommit=True) as sc:
            orig_gview = sc.execute("SELECT pg_get_viewdef('pgcage.v_grant_invariants'::regclass, true)").fetchone()[0]
        t_race = threading.Thread(target=_run_racing_check)
        t_race.start()
        try:
            with psycopg.connect(db, autocommit=False) as blocker:
                blocker.execute("SET LOCAL ROLE saas_owner")
                blocker.execute("CREATE OR REPLACE VIEW pgcage.v_grant_invariants WITH (security_barrier = true) AS SELECT '{}'::jsonb AS invariants")
                race_ready.set()
                import time
                time.sleep(0.3)
                blocker.commit()
            t_race.join(timeout=15)
            assert race_done.is_set() and race_res_holder
            assert race_res_holder[0].exit_code == 1
            assert "INVARIANT_VIEW_DEF_DRIFT" in {f.code for f in race_res_holder[0].findings}
        finally:
            with psycopg.connect(db, autocommit=True) as sc:
                sc.execute("SET ROLE saas_owner")
                sc.execute(f"CREATE OR REPLACE VIEW pgcage.v_grant_invariants WITH (security_barrier = true) AS {orig_gview}")
                sc.execute("RESET ROLE")

        # Opus NF-10c: transaction_timeout='1ms' returns INCOMPLETE (exit 2) cleanly instead of crashing!
        if pg.server_version_num >= 170000:
            with psycopg.connect(db, autocommit=True) as sc:
                sc.execute('ALTER ROLE saas_auditor IN DATABASE "t_l5" SET transaction_timeout = \'1ms\'')
            try:
                r_tt = check_manifest_v7(auditor_dsn, lock, spec=spec)
                assert r_tt.exit_code in (1, 2)  # either caught as ROLE_SETTING_DRIFT or INCOMPLETE, NEVER unhandled exception
            finally:
                with psycopg.connect(db, autocommit=True) as sc:
                    sc.execute('ALTER ROLE saas_auditor IN DATABASE "t_l5" RESET transaction_timeout')

        # Sol R5: scan_projection_tuple rejects fractional numeric amount (1000.40 != 1000) AND missing tenant column!
        act_uid = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute(
                "INSERT INTO billing.invoice_refunds (action_uid, org_id, invoice_id, amount_cents, provider_ref) "
                "VALUES (%s::uuid, %s::uuid, %s::uuid, 1000.40, 're_frac')",
                (act_uid, org1, inv1),
            )
            sc.execute(
                "INSERT INTO public.scalar_proj_notenant (action_uid, account_id, amount_cents, provider_ref) "
                "VALUES (%s::uuid, %s::uuid, 500, 're_noten')",
                (act_uid, inv1),
            )
        from pgcage.v5_runtime import scan_projection_tuple
        frac_res = scan_projection_tuple(
            db,
            spec,
            {
                "action_uid": act_uid,
                "verb": "refund_invoice",
                "binding": "invoices",
                "tenant_id": org1,
                "subject_key": f"1|u:36:{org1}|u:36:{inv1}",
                "amount": 1000,
                "external_ref": "re_frac",
                "spec_rev": 1,
                "verb_created_rev": 1,
            },
        )
        assert frac_res["found"] is True and frac_res["matched"] is False and frac_res["checks"]["amount_ok"] is False

        d_noten = tomllib.loads(preset_toml_text("saas_support"))
        d_noten["verbs"]["issue_account_credit"]["projection"] = {
            "schema": "public", "table": "scalar_proj_notenant",
            "uid_column": "action_uid", "subject_column": "account_id",
            "amount_column": "amount_cents", "ref_column": "provider_ref",
        }
        spec_noten = parse_spec_dict(d_noten)
        noten_res = scan_projection_tuple(
            db,
            spec_noten,
            {
                "action_uid": act_uid,
                "verb": "issue_account_credit",
                "binding": "accounts",
                "tenant_id": org1,
                "subject_key": f"1|u:36:{inv1}",
                "amount": 500,
                "external_ref": "re_noten",
                "spec_rev": 1,
                "verb_created_rev": 1,
            },
        )
        assert noten_res["matched"] is False and noten_res["reason"] == "MISSING_PROJECTION_TENANT_COLUMN"

        # Sol R3: retiring verb settles AWAITING_APPROVAL -> FAILED AND allows minting fresh reconcile:<retired_verb> to settle RECONCILE_REQUIRED!
        iss_dsn = pg.dsn(comp.roles.agent_issuer, pw.agent_issuer, "t_l5")
        app_iss_dsn = pg.dsn(comp.roles.approver_issuer, pw.approver_issuer, "t_l5")
        exec_dsn = pg.dsn(comp.roles.exec, pw.exec, "t_l5")
        wk_dsn = pg.dsn(comp.roles.worker, pw.worker, "t_l5")
        app_dsn = pg.dsn(comp.roles.approver, pw.approver, "t_l5")
        tok = generate_token()
        PgCageV1Client(iss_dsn).mint_agent_grant(
            tok, org1, "bot-r3", ["verb:notify_partner", "verb:issue_account_credit"], 600, on_behalf_of="usr-1",
        )
        ex = PgCageV1Client(exec_dsn)
        wk = PgCageV1Client(wk_dsn)
        # 1) Create an uncertain claimed/reconcile-bound action on notify_partner
        s1 = ex.submit(tok, "notify_partner", "op_r3_unc_000001", args={"endpoint": "crm_sync", "event": "refund_requested"})
        uid_unc = s1["action_uid"]
        c1 = wk.claim("notify_partner", lease_seconds=30)
        assert c1 and c1["action_uid"] == uid_unc
        assert wk.fail(uid_unc, c1["claim_generation"], "net timeout", permanent=False, uncertain=True) == "APPROVED"
        # 2) Create an AWAITING_APPROVAL action on issue_account_credit
        s2 = ex.submit(tok, "issue_account_credit", "op_r3_wait_00001", subject={"id": inv1}, args={"amount_cents": 5000, "reason_code": "goodwill"})
        assert s2["status"] == "AWAITING_APPROVAL"
        uid_wait = s2["action_uid"]
        # 3) Retire BOTH verbs in rev 2 -> uid_unc moves to RECONCILE_REQUIRED, uid_wait moves to FAILED!
        d_ret = tomllib.loads(preset_toml_text("saas_support"))
        del d_ret["verbs"]["notify_partner"]
        del d_ret["verbs"]["issue_account_credit"]
        spec_ret = parse_spec_dict(d_ret)
        mig_ret = plan_spec_migration(spec, spec_ret, from_rev=1, table_info=tinfo, reason="retire\n\n## FAKE <!--")
        assert "<!--" not in mig_ret.plan_markdown and "\n## FAKE" not in mig_ret.plan_markdown
        with psycopg.connect(db, autocommit=True) as sc:
            sc.execute("SET search_path = pg_catalog, pg_temp")
            sc.execute(mig_ret.sql)
            st_unc = sc.execute("SELECT status FROM pgcage.actions WHERE action_uid = %s::uuid", (uid_unc,)).fetchone()[0]
            st_wait = sc.execute("SELECT status FROM pgcage.actions WHERE action_uid = %s::uuid", (uid_wait,)).fetchone()[0]
            assert st_unc == "RECONCILE_REQUIRED" and st_wait == "FAILED"
        # 4) Mint a BRAND-NEW reconcile:notify_partner grant AFTER retirement and settle uid_unc!
        rec_tok = generate_token()
        PgCageV1Client(app_iss_dsn).mint_approver_grant(rec_tok, org1, "ops-r3", ["reconcile:notify_partner"], 600)
        act_info = PgCageV1Client(app_dsn).get_reconcile_action(rec_tok, uid_unc)
        assert act_info["spec_rev"] == 1 and act_info["verb_retired_rev"] == 2
        res_rec = PgCageV1Client(app_dsn).resolve_reconcile(
            rec_tok, uid_unc, c1["claim_generation"], "FAILED", None, "confirmed no partner webhook sent",
        )
        assert res_rec["status"] == "FAILED"

    # Sol R2: REAL admin_only (--external-roles --owner-mode external) migration adding a brand-new bound table + reader role!
    with create_ephemeral_pg() as pg2:
        with psycopg.connect(pg2.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "t_r2_ext"')
        db2 = pg2.superuser_dsn("t_r2_ext")
        with psycopg.connect(db2, autocommit=True) as c:
            c.execute(
                """
                CREATE ROLE ext_inst LOGIN PASSWORD 'extp' NOSUPERUSER NOCREATEROLE NOBYPASSRLS;
                CREATE ROLE app_owner LOGIN PASSWORD 'appp' NOSUPERUSER NOCREATEROLE NOBYPASSRLS;
                GRANT ALL ON DATABASE "t_r2_ext" TO ext_inst;
                CREATE TABLE public.widgets (id bigint PRIMARY KEY, name text NOT NULL, secret text NOT NULL DEFAULT 's');
                ALTER TABLE public.widgets OWNER TO app_owner;
                """
            )
        spec_v1 = load_preset("external_actions")
        comp_v1 = compile_spec(spec_v1, table_info={}, external_roles=True, owner_mode="external", installer_role="ext_inst")
        with psycopg.connect(db2, autocommit=True) as c:
            c.execute(comp_v1.roles_sql)
        ext_dsn = pg2.dsn("ext_inst", "extp", "t_r2_ext")
        install_v5(ext_dsn, comp_v1, None, external_roles=True)

        # Now add bound table `widgets` in rev 2 under external_roles=True, owner_mode="external"!
        d_v2 = tomllib.loads(preset_toml_text("external_actions"))
        d_v2["tables"] = {
            "widgets": {
                "schema": "public", "table": "widgets", "owner": "app_owner",
                "key": ["id"],
                "columns": {"id": "plain", "name": "plain"},
                "readers": {"get_widget": {"mode": "get", "description": "Get widget."}},
            }
        }
        spec_v2 = parse_spec_dict(d_v2)
        tinfo_v2 = introspect_spec_tables(db2, spec_v2)
        mig_v2 = plan_spec_migration(
            spec_v1, spec_v2, from_rev=1, table_info=tinfo_v2,
            external_roles=True, owner_mode="external", installer_role="ext_inst",
        )
        assert mig_v2.new_roles_sql and "app_owner" in mig_v2.new_owner_grants_sql
        # DBA provisions new reader role, app_owner applies owner grants, ext_inst applies migration!
        with psycopg.connect(db2, autocommit=True) as c:
            c.execute(mig_v2.new_roles_sql)
        with psycopg.connect(pg2.dsn("app_owner", "appp", "t_r2_ext"), autocommit=True) as ac:
            ac.execute(mig_v2.new_owner_grants_sql["app_owner"])
        with psycopg.connect(ext_dsn, autocommit=True) as ic:
            ic.execute("SET search_path = pg_catalog, pg_temp")
            ic.execute(mig_v2.sql)
        with psycopg.connect(db2, autocommit=True) as c:
            rev_now = c.execute("SELECT max(rev) FROM pgcage.spec_revisions").fetchone()[0]
            assert rev_now == 2, f"Sol R2: expected rev 2, got {rev_now}"

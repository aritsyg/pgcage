"""Live PostgreSQL 18.7 proofs for transactional spec cutovers and recovery."""

from __future__ import annotations

import subprocess
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import mkdtemp
from uuid import UUID, uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.types.json import Jsonb

from pgcage.compiler import advisory_lock_key, compile_spec, infer_default_table_info, introspect_spec_tables
from pgcage.installer import LoginPasswords, install_v5
from pgcage.migrator import (
    MigrationError,
    diff_specs,
    plan_spec_migration,
    render_disarm_sql,
    render_rebind_sql,
)
from pgcage.pg_harness import EphemeralPostgres, find_pg_bin
from pgcage.roles import V5RoleRegistry
from pgcage.spec import SpecError, load_preset, parse_spec_dict, preset_toml_text
from pgcage.tokens import new_token, token_sha256
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7

pytestmark = pytest.mark.needs_pg

TENANT = "11111111-1111-1111-1111-111111111111"
PAUSED_TENANT = "22222222-2222-2222-2222-222222222222"
AGENT_SCOPES = ["verb:refund_invoice", "read:get_invoice"]
JOURNAL_INSERT = "INSERT INTO postings.refunds VALUES (%s, %s, %s, %s, %s, %s)"


def _cluster():
    bin_dir, env = find_pg_bin()
    return EphemeralPostgres(Path(mkdtemp(prefix="w2_migrate_", dir="/tmp")), bin_dir, env)


@pytest.fixture
def pg():
    with _cluster() as cluster:
        assert cluster.server_version_num == 180007
        yield cluster


def _spec(rev=1, *, journal_schema="postings"):
    data = tomllib.loads(preset_toml_text("saas_support"))
    if rev >= 2:
        data["delegation"] = {
            "enabled": True,
            "max_depth": 3 if rev == 2 else 1,
            "max_children_per_grant": 5 if rev == 2 else 2,
        }
    if rev >= 3:
        data["pools"]["money_out"]["override_max"] = 60000
    if rev >= 4:
        data["tables"]["invoices"]["journal"] = {
            "schema": journal_schema, "table": "refunds", "owner": "journal_owner",
            "amount_col": "amount_cents",
        }
    return parse_spec_dict(data)


def _setup(pg, spec, *, external_owner=False, spec_rev=1, installer=None):
    """`installer`: a non-superuser CREATEROLE role that owns the database and holds ADMIN on the app roles."""
    pw = LoginPasswords.generate()
    with psycopg.connect(pg.superuser_dsn(), autocommit=True) as admin:
        if installer:
            admin.execute(f"CREATE ROLE {installer} LOGIN PASSWORD 'installer-test' CREATEROLE NOINHERIT")
        admin.execute("CREATE DATABASE cage" + (f" OWNER {installer}" if installer else ""))
    db = pg.superuser_dsn("cage")
    with psycopg.connect(db, autocommit=True) as admin:
        admin.execute("""
            CREATE ROLE app_owner NOLOGIN;
            CREATE ROLE billing_owner LOGIN PASSWORD 'billing-test';
            CREATE ROLE journal_owner NOLOGIN;
            CREATE SCHEMA billing AUTHORIZATION billing_owner;
            CREATE SCHEMA postings AUTHORIZATION journal_owner;
            GRANT USAGE ON SCHEMA postings TO billing_owner;
            CREATE TABLE public.accounts (
              id bigint PRIMARY KEY, org_id uuid NOT NULL, display_name text,
              billing_email text, phone text, plan text, status text, credit_balance_cents bigint
            );
            ALTER TABLE public.accounts OWNER TO app_owner;
            ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;
            CREATE TABLE billing.invoices (
              org_id uuid NOT NULL, id bigint NOT NULL, account_id bigint NOT NULL, total_cents bigint NOT NULL,
              refunded_cents bigint NOT NULL DEFAULT 0, status text NOT NULL, issued_at timestamptz,
              PRIMARY KEY (org_id, id)
            );
            ALTER TABLE billing.invoices OWNER TO billing_owner;
            CREATE TABLE postings.refunds (
              action_uid uuid PRIMARY KEY, tenant_id text COLLATE "C" NOT NULL,
              subject_key text COLLATE "POSIX" NOT NULL, amount_cents bigint NOT NULL,
              claim_generation integer NOT NULL, provider_ref text COLLATE "C" NOT NULL
            );
            ALTER TABLE postings.refunds OWNER TO journal_owner;
            GRANT INSERT ON postings.refunds TO billing_owner;
        """)
        admin.execute(
            "INSERT INTO billing.invoices (org_id, id, account_id, total_cents, status) "
            "SELECT %s, id, 1, 100000, 'paid' FROM generate_series(1, 12) id", (TENANT,),
        )
        if installer:
            admin.execute(f"GRANT app_owner, billing_owner, journal_owner TO {installer} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE")
    info = introspect_spec_tables(db, spec)
    comp = compile_spec(spec, table_info=info, owner_mode="external" if external_owner else "set_role", spec_rev=spec_rev)
    if external_owner:
        with psycopg.connect(db, autocommit=True) as admin:
            admin.execute("BEGIN")
            admin.execute(comp.roles_sql)
            for owner, grants in comp.owner_grants_sql.items():
                admin.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(owner)))
                admin.execute(grants)
                admin.execute("RESET ROLE")
            admin.execute("COMMIT")
        install_v5(db, comp, external_roles=True)
    else:
        install_v5(pg.dsn(installer, "installer-test", "cage") if installer else db, comp, passwords=pw)
    return db, pw


def _connect(pg, pw, role, *, db="cage", autocommit=True):
    roles = V5RoleRegistry.from_spec(_spec())
    return psycopg.connect(pg.dsn(getattr(roles, role), getattr(pw, role), db), autocommit=autocommit)


def _projector(pg, *, db="cage", autocommit=True):
    return psycopg.connect(pg.dsn("billing_owner", "billing-test", db), autocommit=autocommit)


def _check(pg, pw, spec, rev, *, db="cage", lock=None, portable=False):
    auditor = pg.dsn("saas_auditor", pw.auditor, db)
    if lock is None:
        lock = capture_manifest_v7(auditor, spec)
    assert lock["compiled"]["spec_rev"] == rev
    result = check_manifest_v7(auditor, lock, spec=spec, portable_lock=portable)
    assert (result.status, result.exit_code) == ("PASS", 0), result.findings
    return lock


def _plan(db, before, after, **kwargs):
    return plan_spec_migration(
        _spec(before), _spec(after), from_rev=before, table_info=introspect_spec_tables(db, _spec(after)), **kwargs,
    )


def _execute(db, statement):
    with psycopg.connect(db, autocommit=True) as admin:
        admin.execute(statement)


def _rows(db, statement, params=None):
    with psycopg.connect(db, autocommit=True) as admin:
        admin.execute("SET search_path = pg_catalog, pg_temp")
        return admin.execute(statement, params).fetchall()


def _mint(issuer, *, depth=None, tenant=TENANT):
    token = new_token()
    args = (token_sha256(token), tenant, AGENT_SCOPES)
    if depth is None:
        issuer.execute(
            "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'migration-agent', %s, 600, NULL, 'customer', 'root')", args,
        )
    else:
        issuer.execute(
            "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'migration-agent', %s, 600, NULL, 'customer', 'root', true, %s)",
            (*args, depth),
        )
    return token


def _mint_approver(issuer):
    token = new_token()
    issuer.execute(
        "SELECT pgcage_api.mint_approver_grant_v1(%s, %s, 'reviewer', ARRAY['approve:refund_invoice'], 600, 'review')",
        (token_sha256(token), TENANT),
    )
    return token


def _delegate(agent, token, *, delegable=False):
    child = new_token()
    agent.execute(
        "SELECT pgcage_api.delegate_v1(%s, %s, %s)",
        (token, token_sha256(child), Jsonb({"scopes": AGENT_SCOPES, "delegable": delegable})),
    )
    return child


def _submit(agent, token, operation, *, invoice=1, amount=100):
    return agent.execute(
        "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', %s, %s)",
        (token, operation, Jsonb({"subject": {"id": str(invoice)}, "args": {"amount_cents": amount}})),
    ).fetchone()[0]


def _claim(worker, action):
    claim = worker.execute("SELECT pgcage_api.claim_v1('refund_invoice', 60)").fetchone()[0]
    assert claim["action_uid"] == action["action_uid"]
    return claim


def _receipt(projector, claim, ref):
    recorded = projector.execute(
        "SELECT pgcage_api.record_projection_v1(%s::uuid, %s, %s)",
        (claim["action_uid"], claim["claim_generation"], ref),
    ).fetchone()[0]
    assert recorded["status"] == "RECORDED"


def _posting(claim, ref):
    return (claim["action_uid"], TENANT, claim["subject_key"], claim["amount"], claim["claim_generation"], ref)


def _finish(worker, claim, ref):
    assert worker.execute(
        "SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)",
        (claim["action_uid"], claim["claim_generation"], ref),
    ).fetchone()[0] is True


CATALOG_SECTIONS = {
    "relations": """
        SELECT n.nspname, c.relname, c.relkind::text, c.relpersistence::text, c.relrowsecurity, c.relforcerowsecurity,
               pg_get_userbyid(c.relowner), c.reloptions,
               ARRAY(SELECT x::text FROM unnest(COALESCE(c.relacl, acldefault(
                   CASE WHEN c.relkind = 'S' THEN 's'::"char" ELSE 'r'::"char" END, c.relowner))) x ORDER BY x::text)
          FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api', 'billing', 'postings')
            OR (n.nspname, c.relname) = ('public', 'accounts')
         ORDER BY 1, 2
    """,
    "attributes": """
        SELECT c.oid::regclass::text, a.attnum, a.attname, format_type(a.atttypid, a.atttypmod),
               a.attcollation::regcollation::text, a.attnotnull, a.attgenerated::text, a.attidentity::text,
               pg_get_expr(ad.adbin, ad.adrelid),
               ARRAY(SELECT x::text FROM unnest(a.attacl) x ORDER BY x::text)
          FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
          JOIN pg_namespace n ON n.oid = c.relnamespace
          LEFT JOIN pg_attrdef ad ON (ad.adrelid, ad.adnum) = (a.attrelid, a.attnum)
         WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r', 'v')
           AND (n.nspname IN ('pgcage', 'billing', 'postings') OR (n.nspname, c.relname) = ('public', 'accounts'))
         ORDER BY 1, 2
    """,
    "constraints": """
        SELECT c.oid::regclass::text, k.conname, k.contype::text, k.convalidated, k.conenforced,
               k.condeferrable, k.condeferred, pg_get_constraintdef(k.oid)
          FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname IN ('pgcage', 'billing', 'postings') OR (n.nspname, c.relname) = ('public', 'accounts')
         ORDER BY 1, 2
    """,
    "indexes": """
        SELECT idx.oid::regclass::text, pg_get_indexdef(idx.oid), i.indisvalid, i.indisready
          FROM pg_index i JOIN pg_class idx ON idx.oid = i.indexrelid
          JOIN pg_namespace n ON n.oid = idx.relnamespace
         WHERE n.nspname IN ('pgcage', 'billing', 'postings') OR i.indrelid = 'public.accounts'::regclass
         ORDER BY 1
    """,
    "routines": """
        SELECT n.nspname, p.proname, pg_get_function_identity_arguments(p.oid), pg_get_functiondef(p.oid),
               pg_get_userbyid(p.proowner), p.proconfig, p.proleakproof, p.prosupport::text,
               ARRAY(SELECT x::text FROM unnest(p.proacl) x ORDER BY x::text)
          FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api') ORDER BY 1, 2, 3
    """,
    "views": """
        SELECT c.oid::regclass::text, pg_get_viewdef(c.oid) FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'pgcage' AND c.relkind = 'v' ORDER BY 1
    """,
    "triggers": """
        SELECT c.oid::regclass::text, CASE WHEN t.tgisinternal THEN k.conname ELSE t.tgname END,
               t.tgfoid::regprocedure::text, t.tgisinternal, t.tgtype, t.tgenabled::text,
               t.tgdeferrable, t.tginitdeferred
          FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
          JOIN pg_namespace n ON n.oid = c.relnamespace
          LEFT JOIN pg_constraint k ON k.oid = t.tgconstraint
         WHERE n.nspname IN ('pgcage', 'billing', 'postings') OR (n.nspname, c.relname) = ('public', 'accounts')
         ORDER BY 1, 2, 3
    """,
    "schemas": """
        SELECT nspname, pg_get_userbyid(nspowner), ARRAY(SELECT x::text FROM unnest(nspacl) x ORDER BY x::text)
          FROM pg_namespace WHERE nspname IN ('pgcage', 'pgcage_api', 'agent_api', 'public', 'billing', 'postings')
         ORDER BY 1
    """,
    "memberships": """
        SELECT pg_get_userbyid(roleid), pg_get_userbyid(member), pg_get_userbyid(grantor),
               admin_option, inherit_option, set_option
          FROM pg_auth_members
         WHERE starts_with(pg_get_userbyid(roleid), 'saas_') OR starts_with(pg_get_userbyid(member), 'saas_')
         ORDER BY 1, 2, 3
    """,
    "roles": """
        SELECT rolname, rolcanlogin, rolinherit, rolsuper, rolcreatedb, rolcreaterole,
               rolreplication, rolbypassrls, rolconnlimit, rolconfig
          FROM pg_roles WHERE starts_with(rolname, 'saas_') ORDER BY 1
    """,
    "policies": """
        SELECT schemaname, tablename, policyname, permissive, roles, cmd, qual, with_check
          FROM pg_policies
         WHERE schemaname IN ('pgcage', 'billing', 'postings') OR (schemaname, tablename) = ('public', 'accounts')
         ORDER BY 1, 2, 3
    """,
}


def _catalog(db):
    with psycopg.connect(db, autocommit=True) as admin:
        admin.execute("SET search_path = pg_catalog, pg_temp")
        return {section: admin.execute(query).fetchall() for section, query in CATALOG_SECTIONS.items()}


@pytest.mark.parametrize("historical_receipt", [False, True], ids=["empty", "reconciled"])
def test_live_lifecycle_and_fresh_catalog_parity(pg, historical_receipt):
    db, pw = _setup(pg, _spec())
    _check(pg, pw, _spec(), 1)
    with _connect(pg, pw, "agent_issuer") as issuer, _connect(pg, pw, "exec") as agent:
        legacy = _mint(issuer)
        revoked = _mint(issuer)
        issuer.execute("SELECT pgcage_api.revoke_agent_grant_v1(%s)", (token_sha256(revoked),))
        done = _submit(agent, legacy, "legacy_complete")
        assert _submit(agent, legacy, "legacy_pending", invoice=2, amount=6000)["status"] == "AWAITING_APPROVAL"
    with _connect(pg, pw, "approver_issuer") as issuer:
        approver = _mint_approver(issuer)
    with _connect(pg, pw, "worker") as worker, _projector(pg) as projector:
        done_claim = _claim(worker, done)
        if historical_receipt:
            _receipt(projector, done_claim, "legacy-reference")
            _finish(worker, done_claim, "legacy-reference")
        else:
            assert worker.execute(
                "SELECT pgcage_api.fail_v1(%s::uuid, %s, 'test finish', true, false)",
                (done_claim["action_uid"], done_claim["claim_generation"]),
            ).fetchone()[0] == "FAILED"
    with _connect(pg, pw, "admin") as admin:
        admin.execute("SELECT pgcage_api.set_tenant_limits_v1(%s, 'money_out', 80000, NULL, false, 'legacy', false)", (TENANT,))
        admin.execute("SELECT pgcage_api.set_tenant_limits_v1(%s, 'money_out', NULL, 90000, true, 'legacy', false)", (PAUSED_TENANT,))

    with pytest.raises(MigrationError, match="enable delegation"):
        _plan(db, 1, 2)
    m2 = _plan(db, 1, 2, allow_loosening=True, reason="enroll delegation")
    _execute(db, m2.sql)
    assert set(_rows(db, "SELECT descendant_sha256, ancestor_sha256, depth_offset FROM pgcage.grant_lineage")) == {
        (token_sha256(token), token_sha256(token), 0) for token in (legacy, revoked)
    }
    assert _rows(db, "SELECT DISTINCT delegation_depth, delegable, max_delegation_depth FROM pgcage.grants") == [(0, False, 0)]
    assert _rows(db, "SELECT root_grant_sha256 FROM pgcage.grants WHERE token_sha256 = %s", (token_sha256(approver),)) == [(None,)]
    assert _rows(db, "SELECT oidvectortypes(proargtypes), pronargdefaults FROM pg_proc WHERE proname='mint_agent_grant_v1'") == [
        ("bytea, text, text, text[], integer, jsonb, text, text, boolean, integer", 5),
    ]
    with _connect(pg, pw, "agent_issuer") as issuer, _connect(pg, pw, "exec") as agent:
        assert agent.execute("SELECT agent_api.describe_v1(%s)", (legacy,)).fetchone()[0]["delegation_depth"] == 0
        _mint(issuer)  # Eight-value call uses the new signature's defaults.
        root = _mint(issuer, depth=3)
        child = _delegate(agent, root, delegable=True)
        grandchild = _delegate(agent, child)
        assert _submit(agent, grandchild, "at_depth_two", invoice=3, amount=7000)["status"] == "AWAITING_APPROVAL"
    assert _rows(db, "SELECT (invariants->>'agent_grants_without_lineage')::int FROM pgcage.v_grant_invariants") == [(0,)]
    _check(pg, pw, _spec(2), 2)

    assert diff_specs(_spec(2), _spec(3)).max_severity == "TIGHTENING"
    assert diff_specs(_spec(3), _spec(2)).max_severity == "LOOSENING"
    with pytest.raises(MigrationError, match="delegation.max_depth"):
        _plan(db, 3, 2)
    with pytest.raises(MigrationError, match="cannot disable delegation"):
        _plan(db, 2, 1)
    pre_v3 = _catalog(db)
    with pytest.raises(psycopg.errors.CheckViolation, match="OVERRIDE_MAX_VIOLATION:money_out:2"):
        _execute(db, _plan(db, 2, 3).sql)
    assert _catalog(db) == pre_v3
    _check(pg, pw, _spec(2), 2)
    _execute(db, _plan(db, 2, 3, clamp_overrides=True, reason="bounded tenant exceptions").sql)
    assert _rows(db, "SELECT tenant_id, cap_units, cap_count, paused FROM pgcage.tenant_limits ORDER BY tenant_id") == [
        (TENANT, 60000, None, False), (PAUSED_TENANT, None, 60000, True),
    ]
    assert _rows(db, """
        SELECT tenant_id, target, detail->>'previous_cap_units', detail->>'previous_cap_count',
               detail->>'cap_units', detail->>'cap_count', detail->>'migration_rev', detail->>'reason'
          FROM pgcage.admin_events WHERE op = 'clamp_tenant_limits' ORDER BY tenant_id
    """) == [
        (TENANT, "money_out", "80000", None, "60000", None, "3", "bounded tenant exceptions"),
        (PAUSED_TENANT, "money_out", None, "90000", None, "60000", "3", "bounded tenant exceptions"),
    ]
    assert _rows(db, """
        SELECT detail->>'delegation_depth', detail->>'max_depth' FROM pgcage.admin_events
         WHERE op = 'tighten_delegation_depth'
    """) == [("2", "1")]
    assert _rows(db, "SELECT status, error_message FROM pgcage.actions WHERE operation_id = 'at_depth_two'") == [
        ("FAILED", "GRANT_REVOKED"),
    ]
    with _connect(pg, pw, "exec") as agent, _connect(pg, pw, "admin") as admin:
        with pytest.raises(psycopg.Error, match="GRANT_INVALID") as err:
            _submit(agent, grandchild, "blocked_depth", invoice=4)
        assert err.value.sqlstate == "28000"
        assert agent.execute("SELECT agent_api.describe_v1(%s)", (child,)).fetchone()[0]["delegation_depth"] == 1
        _delegate(agent, root)
        with pytest.raises(psycopg.Error, match="DELEGATION_LIMIT_EXCEEDED"):
            _delegate(agent, root)
        with pytest.raises(psycopg.errors.InvalidParameterValue, match="OVERRIDE_MAX"):
            admin.execute("SELECT pgcage_api.set_tenant_limits_v1(%s, 'money_out', 60001, NULL, false, 'test', false)", (TENANT,))
    _check(pg, pw, _spec(3), 3)

    m4 = _plan(db, 3, 4)
    assert m4.diff.max_severity == "TIGHTENING"
    with pytest.raises(MigrationError, match="cannot remove or change an active journal"):
        _plan(db, 4, 3)
    pre_v4 = _catalog(db)
    if historical_receipt:
        with pytest.raises(psycopg.errors.ForeignKeyViolation, match="receipt_only=1:journal_only=0"):
            _execute(db, m4.sql)
        assert _catalog(db) == pre_v4
        with _projector(pg) as projector:
            projector.execute(JOURNAL_INSERT, _posting(done_claim, "wrong-reference"))
        with pytest.raises(psycopg.errors.ForeignKeyViolation, match="receipt_only=1:journal_only=1"):
            _execute(db, m4.sql)
        assert _catalog(db) == pre_v4
        _execute(db, "UPDATE postings.refunds SET provider_ref = 'legacy-reference'")
    else:
        with _projector(pg) as projector:
            projector.execute(JOURNAL_INSERT, (uuid4(), TENANT, "orphan", 1, 1, "orphan"))
        with pytest.raises(psycopg.errors.ForeignKeyViolation, match="receipt_only=0:journal_only=1"):
            _execute(db, m4.sql)
        assert _catalog(db) == pre_v4
        _execute(db, "TRUNCATE postings.refunds")
    _check(pg, pw, _spec(3), 3)
    _execute(db, m4.sql)
    _check(pg, pw, _spec(4), 4)

    with _connect(pg, pw, "exec") as agent, _connect(pg, pw, "worker") as worker:
        posted = _claim(worker, _submit(agent, legacy, "paired_posting", invoice=5))
        with _projector(pg, autocommit=False) as projector:
            _receipt(projector, posted, "paired-reference")
            with pytest.raises(psycopg.errors.ForeignKeyViolation):
                projector.commit()
            projector.rollback()
            projector.execute(JOURNAL_INSERT, _posting(posted, "paired-reference"))
            with pytest.raises(psycopg.errors.ForeignKeyViolation):
                projector.commit()
            projector.rollback()
            _receipt(projector, posted, "paired-reference")
            projector.execute(JOURNAL_INSERT, _posting(posted, "paired-reference"))
        _finish(worker, posted, "paired-reference")
    _check(pg, pw, _spec(4), 4)

    if historical_receipt:
        with _cluster() as fresh:
            fresh_db, fresh_pw = _setup(fresh, _spec(4), spec_rev=4)
            fresh_lock = _check(fresh, fresh_pw, _spec(4), 4)
            assert fresh_lock["compiled"]["compiled_sha256"] == m4.new_compiled_sha256
            fresh_catalog = _catalog(fresh_db)
            migrated_catalog = _catalog(db)
            for section in CATALOG_SECTIONS:
                assert migrated_catalog[section] == fresh_catalog[section], section


def _standalone_body(statement):
    _, begin, body = statement.partition("BEGIN ISOLATION LEVEL READ COMMITTED;\n")
    assert begin and body.endswith("COMMIT;\n")
    return body.removesuffix("COMMIT;\n")


def _assert_requires_read_committed(db, statement, isolation):
    with psycopg.connect(db, autocommit=True) as admin:
        admin.execute(f"BEGIN ISOLATION LEVEL {isolation}")
        with pytest.raises(psycopg.Error, match="MIGRATION_REQUIRES_READ_COMMITTED") as err:
            admin.execute(statement)
        assert err.value.sqlstate == "25001"
        admin.execute("ROLLBACK")


def test_transaction_wrappers_and_new_reader_role_hygiene(pg):
    db, pw = _setup(pg, _spec())
    old = _spec()
    raw = tomllib.loads(preset_toml_text("saas_support"))
    raw["tables"]["archive"] = {
        "schema": "billing", "table": "archive", "owner": "billing_owner",
        "tenant": "org_id", "key": ["id"], "columns": {"id": "plain"},
        "readers": {"get_archive": {"mode": "get"}},
    }
    _execute(db, """
        CREATE TABLE billing.archive (org_id uuid NOT NULL, id bigint PRIMARY KEY);
        ALTER TABLE billing.archive OWNER TO billing_owner;
    """)
    new = parse_spec_dict(raw)
    info = introspect_spec_tables(db, new)
    # W5 (Fable B-10): pinning a role_creator trust root is a loosening (gated, reasoned, audited).
    plain = plan_spec_migration(old, new, from_rev=1, table_info=info, role_creator="rollout_creator",
                                allow_loosening=True, reason="pin the rollout role creator")
    before = _catalog(db)
    for fmt in ("plain", "flyway", "goose", "dbmate"):
        plan = plan_spec_migration(old, new, from_rev=1, table_info=info, fmt=fmt)
        body = _standalone_body(plan.sql) if fmt == "plain" else plan.sql
        for isolation in ("REPEATABLE READ", "SERIALIZABLE"):
            _assert_requires_read_committed(db, body, isolation)
    for sql_body in (render_disarm_sql(old), render_rebind_sql(old)):
        _assert_requires_read_committed(db, _standalone_body(sql_body), "SERIALIZABLE")
    owner_sql = next(iter(plain.new_owner_grants_sql.values()))
    _assert_requires_read_committed(db, _standalone_body(owner_sql), "SERIALIZABLE")
    _assert_requires_read_committed(db, _standalone_body(plain.new_roles_sql), "REPEATABLE READ")
    assert _catalog(db) == before

    assert "SET LOCAL createrole_self_grant = '';" in plain.new_roles_sql
    assert "NOREPLICATION NOBYPASSRLS" in plain.new_roles_sql
    with psycopg.connect(db, autocommit=True) as admin:
        admin.execute("SET default_transaction_isolation = 'serializable'")
        admin.execute("CREATE ROLE rollout_creator CREATEROLE NOINHERIT")
        admin.execute("SET SESSION AUTHORIZATION rollout_creator")
        admin.execute("SET createrole_self_grant = 'set, inherit'")
        admin.execute(plain.new_roles_sql)
        admin.execute("RESET SESSION AUTHORIZATION")
        ungated = plan_spec_migration(old, new, from_rev=1, table_info=info, role_creator="rollout_creator")
        with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState, match="LOOSENING_LAUNDERING_REFUSED:role_creator"):
            _execute(db, ungated.sql)
        admin.execute(plain.sql)
    assert _rows(db, """
        SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolinherit
          FROM pg_roles WHERE rolname = 'saas_r_archive'
    """) == [(False,) * 7]
    assert _rows(db, """
        SELECT admin_option, inherit_option, set_option FROM pg_auth_members
         WHERE member = 'rollout_creator'::regrole AND roleid = 'saas_r_archive'::regrole
    """) == [(True, False, False)]
    assert _rows(db, """
        SELECT rolname, has_schema_privilege(rolname, 'agent_api', 'USAGE, CREATE')
          FROM pg_roles WHERE rolname LIKE 'saas_r_%' ORDER BY rolname
    """) == [("saas_r_accounts", False), ("saas_r_archive", False), ("saas_r_invoices", False)]
    assert _rows(db, "SELECT target, detail->>'previous', detail->>'reason' FROM pgcage.admin_events "
                     "WHERE op = 'set_role_creator'") == [("rollout_creator", None, "pin the rollout role creator")]
    _check(pg, pw, new, 2)


@pytest.mark.parametrize("external_owner", [False, True], ids=["managed-owner", "external-owner"])
def test_retired_reader_cleanup_and_external_post_unbind_verification(pg, external_owner):
    db, pw = _setup(pg, _spec(), external_owner=external_owner)
    raw = tomllib.loads(preset_toml_text("saas_support"))
    del raw["tables"]["accounts"]
    del raw["verbs"]["send_customer_email"]
    del raw["verbs"]["issue_account_credit"]
    new = parse_spec_dict(raw)
    plan = plan_spec_migration(
        _spec(), new, from_rev=1, table_info=introspect_spec_tables(db, new),
        owner_mode="external" if external_owner else "set_role",
    )
    if external_owner:
        before = _catalog(db)
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="STALE_OWNER_BINDING:accounts"):
            _execute(db, plan.sql)
        assert _catalog(db) == before
        _execute(db, plan.new_owner_grants_sql["app_owner"])
        _execute(db, """
            CREATE FUNCTION public.test_binding_trigger() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
            CREATE TRIGGER saas_stale_binding BEFORE INSERT ON public.accounts
            FOR EACH ROW EXECUTE FUNCTION public.test_binding_trigger();
        """)
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="STALE_OWNER_BINDING:accounts"):
            _execute(db, plan.sql)
        _execute(db, "DROP TRIGGER saas_stale_binding ON public.accounts")
    else:
        _execute(db, "CREATE FUNCTION public.reader_owned() RETURNS int LANGUAGE sql AS 'SELECT 1'")
        _execute(db, "ALTER FUNCTION public.reader_owned() OWNER TO saas_r_accounts")
        before = _catalog(db)
        with pytest.raises(psycopg.errors.DependentObjectsStillExist, match="RETIRED_READER_OWNS_OBJECTS:saas_r_accounts"):
            _execute(db, plan.sql)
        assert _catalog(db) == before
        _execute(db, "DROP FUNCTION public.reader_owned()")
    _execute(db, plan.sql)
    assert _rows(db, "SELECT rolname FROM pg_roles WHERE rolname = 'saas_r_accounts'") == []
    assert _rows(db, "SELECT 1 FROM pg_policies WHERE tablename = 'accounts' AND policyname = 'saas_cage_read_accounts'") == []
    assert _rows(db, "SELECT unbound_rev FROM pgcage.bound_tables WHERE table_key = 'accounts'") == [(2,)]
    if not external_owner:
        _check(pg, pw, new, 2)


def _until(predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "database synchronization condition timed out"
        time.sleep(0.01)


def test_straddling_calls_are_fenced_at_spec_revision_cutover(pg):
    db, pw = _setup(pg, _spec())
    plan = _plan(db, 1, 2, allow_loosening=True, reason="cutover", fmt="flyway")
    with _connect(pg, pw, "agent_issuer") as issuer:
        root = _mint(issuer)
    with (
        psycopg.connect(db, autocommit=True) as watcher,
        psycopg.connect(db, autocommit=False) as migration,
        _connect(pg, pw, "exec", autocommit=False) as holding_agent,
        _connect(pg, pw, "exec") as late_agent,
        _connect(pg, pw, "worker") as late_worker,
        ThreadPoolExecutor(max_workers=3) as pool,
    ):
        late_agent.execute("SET lock_timeout = '8s'; SET statement_timeout = '10s'")
        late_worker.execute("SET lock_timeout = '8s'; SET statement_timeout = '10s'")
        assert _submit(holding_agent, root, "before_cutover")["status"] == "APPROVED"
        migrate = pool.submit(migration.execute, plan.sql)
        _until(lambda: watcher.execute(
            "SELECT wait_event = 'PgSleep' FROM pg_stat_activity WHERE pid = %s",
            (migration.info.backend_pid,),
        ).fetchone()[0])
        assert watcher.execute("""
            SELECT count(*) FROM pg_locks WHERE relation = 'pgcage.coord_lock'::regclass
              AND mode = 'AccessExclusiveLock' AND NOT granted
        """).fetchone() == (0,)
        holding_agent.commit()
        migrate.result(timeout=5)
        assert watcher.execute("SELECT max(rev) FROM pgcage.spec_revisions").fetchone() == (1,)
        assert watcher.execute("""
            SELECT mode FROM pg_locks WHERE relation = 'pgcage.coord_lock'::regclass AND pid = %s AND granted
              AND mode = 'AccessExclusiveLock'
        """, (migration.info.backend_pid,)).fetchone() == ("AccessExclusiveLock",)

        agent_call = pool.submit(_submit, late_agent, root, "straddling_agent")
        worker_call = pool.submit(late_worker.execute, "SELECT pgcage_api.claim_v1('refund_invoice', 60)")
        _until(lambda: watcher.execute("""
            SELECT count(*) FROM pg_locks
             WHERE relation = 'pgcage.coord_lock'::regclass AND mode = 'AccessShareLock' AND NOT granted
               AND pid IN (%s, %s)
        """, (late_agent.info.backend_pid, late_worker.info.backend_pid)).fetchone() == (2,))
        migration.commit()
        for call in (agent_call, worker_call):
            with pytest.raises(psycopg.errors.SerializationFailure, match="SPEC_REVISION_CHANGED") as err:
                call.result(timeout=5)
            assert err.value.sqlstate == "40001"

        assert watcher.execute("SELECT operation_id, status, attempts, spec_rev FROM pgcage.actions").fetchall() == [
            ("before_cutover", "APPROVED", 0, 1),
        ]
        assert _submit(late_agent, root, "retried_agent", invoice=2)["status"] == "APPROVED"
        assert late_worker.execute("SELECT pgcage_api.claim_v1('refund_invoice', 60)").fetchone()[0]
    _check(pg, pw, _spec(2), 2)


def _advance_to_v3(db):
    _execute(db, _plan(db, 1, 2, allow_loosening=True, reason="enroll delegation").sql)
    _execute(db, _plan(db, 2, 3).sql)


def test_backup_restore_preserves_live_delegation_and_journal(pg, tmp_path):
    db, pw = _setup(pg, _spec())
    _advance_to_v3(db)
    _execute(db, _plan(db, 3, 4).sql)
    with _connect(pg, pw, "approver_issuer") as issuer:
        reviewer = _mint_approver(issuer)
    with _connect(pg, pw, "agent_issuer") as issuer, _connect(pg, pw, "exec") as agent, _connect(pg, pw, "worker") as worker:
        root = _mint(issuer, depth=1)
        child = _delegate(agent, root)
        completed = _claim(worker, _submit(agent, child, "before_backup"))
        with _projector(pg, autocommit=False) as projector:
            _receipt(projector, completed, "backup-ref")
            projector.execute(JOURNAL_INSERT, _posting(completed, "backup-ref"))
        _finish(worker, completed, "backup-ref")
        pending = _submit(agent, root, "pending_at_backup", invoice=2, amount=6000)
        assert pending["status"] == "AWAITING_APPROVAL"
    lock = _check(pg, pw, _spec(4), 4)
    archive = str(tmp_path / "cage.dump")
    pg._run("pg_dump", "-Fc", "--dbname", db, "--file", archive)
    _execute(pg.superuser_dsn(), "CREATE DATABASE restored TEMPLATE template0")
    restored = pg.superuser_dsn("restored")
    pg._run("pg_restore", "--single-transaction", "--exit-on-error", "--dbname", restored, archive)
    source_catalog = _catalog(db)
    restored_catalog = _catalog(restored)
    for section in CATALOG_SECTIONS:
        assert restored_catalog[section] == source_catalog[section], (
            section,
            [row for row in restored_catalog[section] if row not in source_catalog[section]],
            [row for row in source_catalog[section] if row not in restored_catalog[section]],
        )
    restored_auditor = pg.dsn("saas_auditor", pw.auditor, "restored")
    mismatch = check_manifest_v7(restored_auditor, lock, spec=_spec(4), portable_lock=True)
    assert any(item.code == "ENVIRONMENT_IDENTITY_MISMATCH" for item in mismatch.findings)
    _execute(restored, render_rebind_sql(_spec(4), reason="verified archive restore"))
    _check(pg, pw, _spec(4), 4, db="restored", lock=lock, portable=True)
    assert _rows(restored, "SELECT action_uid FROM pgcage.projection_receipts JOIN postings.refunds USING (action_uid)") == [
        (UUID(completed["action_uid"]),),
    ]
    with (
        _connect(pg, pw, "exec", db="restored") as agent,
        _connect(pg, pw, "worker", db="restored") as worker,
        _connect(pg, pw, "admin", db="restored") as admin,
        _connect(pg, pw, "approver", db="restored") as approver,
    ):
        assert agent.execute("SELECT agent_api.describe_v1(%s)", (child,)).fetchone()[0]["delegation_depth"] == 1
        assert agent.execute("SELECT pgcage_api.list_delegations_v1(%s)", (root,)).fetchone()[0]["count"] == 2
        completed_status = agent.execute(
            "SELECT agent_api.action_status_by_uid_v1(%s, %s::uuid)", (child, completed["action_uid"]),
        ).fetchone()[0]
        assert completed_status["status"] == "EXECUTED"
        assert admin.execute(
            "SELECT pgcage_api.set_tenant_limits_v1(%s, 'money_out', 60000, NULL, false, 'restore test', false)", (TENANT,),
        ).fetchone()[0]
        after_restore = _claim(worker, _submit(agent, child, "after_restore", invoice=3))
        with _projector(pg, db="restored", autocommit=False) as projector:
            assert projector.execute(
                "SELECT pgcage_api.projection_tuple_v1(%s::uuid)", (after_restore["action_uid"],),
            ).fetchone()[0]["binding"] == "invoices"
            _receipt(projector, after_restore, "restored-ref")
            projector.execute(JOURNAL_INSERT, _posting(after_restore, "restored-ref"))
        _finish(worker, after_restore, "restored-ref")
        assert agent.execute(
            "SELECT pgcage_api.revoke_subtree_v1(%s, %s)", (root, token_sha256(child)),
        ).fetchone()[0]["target_revoked"] is True
        assert approver.execute(
            "SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED', 'recovery test', NULL)",
            (reviewer, pending["action_uid"]),
        ).fetchone()[0]["decision"] == "APPROVED"
    _check(pg, pw, _spec(4), 4, db="restored")


def _crash_and_restart(pg):
    pg._run("pg_ctl", "-D", str(pg.data_dir), "-m", "immediate", "-w", "stop")
    pg.postmaster_pid = None
    pg._run("pg_ctl", "-D", str(pg.data_dir), "-l", str(pg.log_file), "-w", "start")
    pg.postmaster_pid = pg._read_pid_file()


def test_immediate_crash_rolls_back_cutover_and_in_flight_features(pg):
    db, pw = _setup(pg, _spec())
    _advance_to_v3(db)
    lock3 = _check(pg, pw, _spec(3), 3)
    catalog3 = _catalog(db)
    _execute(db, "CHECKPOINT")
    journal = _plan(db, 3, 4, fmt="flyway")
    with closing(psycopg.connect(db, autocommit=True)) as migration:
        migration.execute("BEGIN")
        migration.execute(journal.sql)
        assert migration.execute("SELECT max(rev) FROM pgcage.spec_revisions").fetchone() == (4,)
        _crash_and_restart(pg)
    assert _catalog(db) == catalog3
    _check(pg, pw, _spec(3), 3, lock=lock3)
    _execute(db, _plan(db, 3, 4).sql)
    with _connect(pg, pw, "agent_issuer") as issuer, _connect(pg, pw, "exec") as agent, _connect(pg, pw, "worker") as worker:
        root = _mint(issuer, depth=1)
        independent_root = _mint(issuer, depth=1, tenant=PAUSED_TENANT)
        claim = _claim(worker, _submit(agent, root, "before_crash"))
    lock4 = _check(pg, pw, _spec(4), 4)
    catalog4 = _catalog(db)
    _execute(db, "CHECKPOINT")
    with closing(_projector(pg)) as projector, closing(_connect(pg, pw, "exec")) as agent:
        projector.execute("BEGIN")
        _receipt(projector, claim, "crash-uncommitted")
        projector.execute(JOURNAL_INSERT, _posting(claim, "crash-uncommitted"))
        agent.execute("BEGIN")
        lost_child = _delegate(agent, independent_root)
        _crash_and_restart(pg)
    assert _catalog(db) == catalog4
    assert _rows(db, "SELECT count(*) FROM postings.refunds") == [(0,)]
    assert _rows(db, "SELECT count(*) FROM pgcage.projection_receipts") == [(0,)]
    assert _rows(db, "SELECT count(*) FROM pgcage.grants WHERE token_sha256 = %s", (token_sha256(lost_child),)) == [(0,)]
    assert _rows(db, "SELECT count(*) FROM pgcage.grant_lineage WHERE descendant_sha256 = %s", (token_sha256(lost_child),)) == [(0,)]
    assert _rows(db, "SELECT status, attempts FROM pgcage.actions") == [("CLAIMED", 1)]
    _check(pg, pw, _spec(4), 4, lock=lock4)
    with _projector(pg, autocommit=False) as projector:
        _receipt(projector, claim, "crash-retried")
        projector.execute(JOURNAL_INSERT, _posting(claim, "crash-retried"))
    with _connect(pg, pw, "worker") as worker, _connect(pg, pw, "exec") as agent:
        _finish(worker, claim, "crash-retried")
        _delegate(agent, root)
    _check(pg, pw, _spec(4), 4)


@pytest.mark.parametrize("kind", ["stored", "virtual", "schema_owner", "external_view", "rls", "trigger"])
def test_journal_preflight_and_view_dependency_refuse_atomically(pg, kind):
    db, pw = _setup(pg, _spec(3), spec_rev=3)
    migration = _plan(db, 3, 4)
    if kind in ("stored", "virtual"):
        _execute(db, f"""
            ALTER TABLE postings.refunds DROP COLUMN amount_cents,
                ADD COLUMN amount_cents bigint GENERATED ALWAYS AS (1) {kind.upper()} NOT NULL;
        """)
        error = psycopg.errors.InvalidParameterValue
        message = "invalid evidence column amount_cents"
    elif kind == "schema_owner":
        _execute(db, """
            ALTER SCHEMA postings OWNER TO billing_owner;
            GRANT USAGE ON SCHEMA postings TO journal_owner;
        """)
        error = psycopg.errors.InvalidParameterValue
        message = "must not be owned by a bound-table owner or projector"
    elif kind == "external_view":
        _execute(db, "CREATE VIEW public.external_ledger AS SELECT * FROM pgcage.v_ledger_invariants")
        error = psycopg.errors.DependentObjectsStillExist
        message = "other objects depend on it"
    else:
        _execute(db, "ALTER TABLE postings.refunds ENABLE ROW LEVEL SECURITY" if kind == "rls" else """
            CREATE FUNCTION postings.noop() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
            CREATE TRIGGER noop BEFORE INSERT ON postings.refunds FOR EACH ROW EXECUTE FUNCTION postings.noop();
        """)
        error = psycopg.errors.ObjectNotInPrerequisiteState
        message = "JOURNAL_CONTRACT_DRIFT:postings.refunds"
    before = _catalog(db)
    with pytest.raises(error, match=message):
        _execute(db, migration.sql)
    assert _catalog(db) == before
    if kind == "external_view":
        assert _rows(db, "SELECT to_regclass('public.external_ledger')::text") == [("public.external_ledger",)]
        _execute(db, "DROP VIEW public.external_ledger")
    _check(pg, pw, _spec(3), 3)


def test_override_max_lowering_and_runtime_post_merge_guard(pg):
    db, pw = _setup(pg, _spec(3), spec_rev=3)
    current = _spec(3)
    original = current.pools["money_out"]
    lowered = replace(current, pools={**current.pools, "money_out": replace(original, override_max=50000)})
    raised = replace(current, pools={**current.pools, "money_out": replace(original, override_max=65000)})
    removed = replace(current, pools={**current.pools, "money_out": replace(original, override_max=None)})
    table_info = introspect_spec_tables(db, current)
    for spec in (raised, removed):
        assert diff_specs(current, spec).max_severity == "LOOSENING"
        with pytest.raises(MigrationError, match="pools.money_out.override_max"):
            plan_spec_migration(current, spec, from_rev=3, table_info=table_info)

    with _connect(pg, pw, "agent_issuer") as issuer, _connect(pg, pw, "exec") as agent:
        root = _mint(issuer)
        assert _submit(agent, root, "prior_reservation", amount=15000)["status"] == "AWAITING_APPROVAL"
    with _connect(pg, pw, "admin") as admin:
        admin.execute("SELECT pgcage_api.set_tenant_limits_v1(%s, 'money_out', 60000, NULL, false, 'limit', false)", (TENANT,))
    default = plan_spec_migration(current, lowered, from_rev=3, table_info=table_info)
    with pytest.raises(psycopg.errors.CheckViolation, match="OVERRIDE_MAX_VIOLATION:money_out:1"):
        _execute(db, default.sql)
    clamping = plan_spec_migration(current, lowered, from_rev=3, table_info=table_info, clamp_overrides=True)
    _execute(db, clamping.sql)
    lock = _check(pg, pw, lowered, 4)

    # Inject a stored violation to isolate the runtime LEAST and merged-row validation paths.
    _execute(db, "UPDATE ONLY pgcage.tenant_limits SET cap_units = 80000 WHERE pool = 'money_out'")
    with _connect(pg, pw, "exec") as agent, _connect(pg, pw, "admin") as admin:
        with pytest.raises(psycopg.Error, match="BUDGET_EXCEEDED:POOL") as err:
            _submit(agent, root, "blocked_by_override", invoice=2, amount=40000)
        assert err.value.sqlstate == "P0402"
        # W6 (Neon A-03): a pure emergency pause is never refused over a legacy row (the runtime clamps it).
        assert admin.execute("SELECT pgcage_api.set_tenant_limits_v1(%s, 'money_out', NULL, NULL, true, 'pause', false)",
                             (TENANT,)).fetchone()[0]["paused"] is True
        with pytest.raises(psycopg.errors.InvalidParameterValue, match="OVERRIDE_MAX"):
            admin.execute("SELECT pgcage_api.set_tenant_limits_v1(%s, 'money_out', NULL, NULL, false, 'resume', false)", (TENANT,))
        admin.execute("SELECT pgcage_api.set_tenant_limits_v1(%s, 'money_out', 50000, NULL, false, 'repair', false)", (TENANT,))
    _check(pg, pw, lowered, 4, lock=lock)


def test_enrollment_refuses_journal_owner_as_projector(pg):
    db, _ = _setup(pg, _spec(3), spec_rev=3)
    spec = _spec(4)
    projector = replace(spec.projectors["billing_owner"], role="journal_owner")
    invalid = replace(spec, projectors={**spec.projectors, "journal_owner": projector})
    with pytest.raises(SpecError, match="journal owner cannot also be an enrolled projector"):
        plan_spec_migration(
            _spec(3), invalid, from_rev=3, table_info=introspect_spec_tables(db, spec),
            allow_loosening=True, reason="exercise journal preflight",
        )


# ---------------------------------------------------------------------------------------------------------------
# Wave 4 Stage 4B
# ---------------------------------------------------------------------------------------------------------------

ORDERS_SEED = """
    CREATE ROLE app_owner LOGIN;
    CREATE TABLE public.orders (
      id bigint PRIMARY KEY, tenant_id text NOT NULL, customer_email text NOT NULL, customer_ssn text NOT NULL,
      total_cents bigint NOT NULL, refunded_cents bigint NOT NULL DEFAULT 0, status text NOT NULL DEFAULT 'shipped',
      updated_at timestamptz NOT NULL DEFAULT now());
    ALTER TABLE public.orders OWNER TO app_owner;
    INSERT INTO public.orders VALUES (1, 'acme', 'a@acme.test', '111-11-1111', 50000, 0, 'shipped', now());
"""


def _orders_db(pg):
    _execute(pg.superuser_dsn(), "CREATE DATABASE orders")
    db = pg.superuser_dsn("orders")
    _execute(db, ORDERS_SEED)
    return db


def _as_released_engine(db):
    """Strip what a released engine (v0.5-v0.7) never installed: coord_lock, claim_cursors, the deciding-grant trigger
    and its function, and the W4 pinned-binding CHECK."""
    _execute(db, """
        DROP TABLE pgcage.coord_lock, pgcage.claim_cursors;
        DROP TRIGGER pgcage_verify_deciding_grant ON pgcage.action_events;
        DROP FUNCTION pgcage._check_deciding_grant_at_commit();
        ALTER TABLE pgcage.grants DROP CONSTRAINT grants_pinned_binding_check,
          ADD CONSTRAINT grants_pinned_binding_check
          CHECK (pinned_binding IS NULL OR (pinned_subject_key IS NOT NULL AND pinned_binding ~ '^[a-z][a-z0-9_]{0,39}$'));
    """)


def test_released_engine_cage_rebinds_disarms_and_migrates_to_fresh_parity(pg):
    """Fable B-03: migrate / disarm / rebind fence a pre-coord_lock cage through the legacy key (no 42P01), and the
    migration lands every Stage 4A object exactly as a fresh install would."""
    db, pw = _setup(pg, _spec(2), spec_rev=2)
    _as_released_engine(db)
    key = advisory_lock_key("saas")
    _execute(db, render_rebind_sql(_spec(2), reason="released engine"))
    _execute(db, render_disarm_sql(_spec(2), force_on_live=True))
    assert _rows(db, "SELECT to_regclass('pgcage.coord_lock')") == [(None,)]
    busy = _plan(db, 2, 3, lock_budget_seconds=1)
    with psycopg.connect(db, autocommit=True) as old_runtime:
        old_runtime.execute("SELECT pg_advisory_lock(%s)", (key,))
        with pytest.raises(psycopg.errors.LockNotAvailable, match="MIGRATION_LOCK_BUSY"):
            _execute(db, busy.sql)
    _execute(db, _plan(db, 2, 3).sql)
    assert _rows(db, "SELECT verb, last_id FROM pgcage.claim_cursors ORDER BY verb") == sorted(
        (name, 0) for name, verb in _spec(3).verbs.items() if verb.kind == "outbox")
    _check(pg, pw, _spec(3), 3)
    with _cluster() as fresh:
        fresh_db, _ = _setup(fresh, _spec(3), spec_rev=3)
        fresh_catalog = _catalog(fresh_db)
    migrated_catalog = _catalog(db)
    for section in CATALOG_SECTIONS:
        assert migrated_catalog[section] == fresh_catalog[section], section
    # On a coord_lock cage the legacy key is never taken: a foreign holder cannot stall coordination (W4 Fable F6).
    with psycopg.connect(db, autocommit=True) as hog:
        hog.execute("SELECT pg_advisory_lock(%s)", (key,))
        _execute(db, render_rebind_sql(_spec(3)))


def test_tool_formats_refuse_statement_by_statement_application(pg, tmp_path):
    """Opus B-2 / Fable B-08: Flyway, Goose and dbmate bodies applied outside one transaction change nothing."""
    db, pw = _setup(pg, _spec())
    bin_dir, env = find_pg_bin()

    def psql(path, *flags):
        return subprocess.run([str(bin_dir / "psql"), "-X", "-v", "ON_ERROR_STOP=1", *flags, "-d", db, "-f", str(path)],
                              capture_output=True, text=True, env=env, check=False)

    for fmt in ("flyway", "goose", "dbmate"):
        path = tmp_path / f"{fmt}.sql"
        path.write_text(_plan(db, 1, 2, allow_loosening=True, reason="tool format", fmt=fmt).sql, encoding="utf-8")
        run = psql(path)
        assert run.returncode != 0 and "MIGRATION_REQUIRES_SINGLE_TRANSACTION" in run.stderr, run.stderr
        assert _rows(db, "SELECT max(rev) FROM pgcage.spec_revisions") == [(1,)]
    run = psql(tmp_path / "flyway.sql", "--single-transaction")
    assert run.returncode == 0, run.stderr
    _check(pg, pw, _spec(2), 2)


def test_added_binding_preflights_and_preexisting_reader_refusal(pg):
    """Fable B-04: the installer's managed-cloud preflights refuse the migration atomically; Sol B1: a managed reader
    role that already exists must be as pristine as an external one before it is granted anything."""
    db, pw = _setup(pg, _spec())
    raw = tomllib.loads(preset_toml_text("saas_support"))
    raw["tables"]["archive"] = {
        "schema": "billing", "table": "archive", "owner": "billing_owner",
        "tenant": "org_id", "key": ["id"], "columns": {"id": "plain"},
        "readers": {"get_archive": {"mode": "get"}},
    }
    _execute(db, "CREATE TABLE billing.archive (org_id uuid NOT NULL, id bigint PRIMARY KEY); "
                 "ALTER TABLE billing.archive OWNER TO billing_owner;")
    new = parse_spec_dict(raw)
    plan = plan_spec_migration(_spec(), new, from_rev=1, table_info=introspect_spec_tables(db, new))
    before = _catalog(db)
    # Neon P2-5: a plan rendered for another install posture is refused before it changes anything.
    posture = plan_spec_migration(_spec(), _spec(), from_rev=1, table_info=introspect_spec_tables(db, _spec()), external_roles=True)
    with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState, match="INSTALL_POSTURE_MISMATCH"):
        _execute(db, posture.sql)
    assert _catalog(db) == before
    for sabotage, revert, error, code in (
        ("ALTER TABLE billing.archive FORCE ROW LEVEL SECURITY", "ALTER TABLE billing.archive NO FORCE ROW LEVEL SECURITY",
         psycopg.errors.ObjectNotInPrerequisiteState, "BOUND_TABLE_FORCE_RLS:billing.archive"),
        ("CREATE POLICY hide ON billing.archive AS RESTRICTIVE FOR SELECT TO PUBLIC USING (false)",
         "DROP POLICY hide ON billing.archive",
         psycopg.errors.ObjectNotInPrerequisiteState, "BOUND_TABLE_RESTRICTIVE_POLICY:billing.archive:hide"),
        ("CREATE PUBLICATION w4_everything FOR ALL TABLES", "DROP PUBLICATION w4_everything",
         psycopg.errors.ObjectNotInPrerequisiteState, "PUBLICATION_FOR_ALL_TABLES:w4_everything"),
        ("CREATE ROLE saas_r_archive LOGIN", "DROP ROLE saas_r_archive",
         psycopg.errors.UndefinedObject, "EXTERNAL_ROLE_INVALID:saas_r_archive"),
    ):
        _execute(db, sabotage)
        with pytest.raises(error, match=code):
            _execute(db, plan.sql)
        _execute(db, revert)
        assert _catalog(db) == before, code
    _execute(db, plan.sql)
    _check(pg, pw, new, 2)


def test_tightened_flags_revoke_violating_grants_and_fail_their_pending_actions(pg):
    """Neon P2-3: tightening require_on_behalf_of / allow_global_approver attests at once instead of FAILing for 8h."""
    data = tomllib.loads(preset_toml_text("saas_support"))
    data["cage"].update(require_on_behalf_of=False, allow_global_approver=True)
    loose = parse_spec_dict(data)
    db, pw = _setup(pg, loose)
    with _connect(pg, pw, "agent_issuer") as issuer, _connect(pg, pw, "exec") as agent:
        anonymous = new_token()
        issuer.execute("SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'migration-agent', %s, 600, NULL, NULL, 'no-obo')",
                       (token_sha256(anonymous), TENANT, AGENT_SCOPES))
        assert _submit(agent, anonymous, "obo_less", amount=6000)["status"] == "AWAITING_APPROVAL"
        kept = _mint(issuer)
    with _connect(pg, pw, "approver_issuer") as issuer:
        everywhere = new_token()
        issuer.execute("SELECT pgcage_api.mint_approver_grant_v1(%s, NULL, 'reviewer', ARRAY['approve_all:refund_invoice'], "
                       "600, 'global')", (token_sha256(everywhere),))
    plan = plan_spec_migration(loose, _spec(), from_rev=1, table_info=introspect_spec_tables(db, _spec()))
    assert plan.diff.max_severity == "TIGHTENING"
    _execute(db, plan.sql)
    assert dict(_rows(db, "SELECT token_sha256, revoked_at IS NOT NULL FROM pgcage.grants")) == {
        token_sha256(anonymous): True, token_sha256(kept): False, token_sha256(everywhere): True}
    assert _rows(db, "SELECT op, detail->>'flag', detail->>'migration_rev' FROM pgcage.admin_events "
                     "WHERE op LIKE 'tighten%' ORDER BY op") == [
        ("tighten_allow_global_approver", "allow_global_approver", "2"),
        ("tighten_require_on_behalf_of", "require_on_behalf_of", "2"),
    ]
    assert _rows(db, "SELECT status, error_message FROM pgcage.actions WHERE operation_id = 'obo_less'") == [
        ("FAILED", "GRANT_REVOKED")]
    _check(pg, pw, _spec(), 2)


def test_journal_enrollment_fails_fast_on_a_busy_journal(pg):
    """Sol B11: a projector already writing the journal waits on coord_lock; enrollment must not wait on it."""
    db, pw = _setup(pg, _spec(3), spec_rev=3)
    migration = _plan(db, 3, 4)
    with _projector(pg, autocommit=False) as projector:
        projector.execute("LOCK TABLE postings.refunds IN ROW EXCLUSIVE MODE")
        started = time.monotonic()
        with pytest.raises(psycopg.errors.LockNotAvailable):
            _execute(db, migration.sql)
        assert time.monotonic() - started < 4, "enrollment queued behind the projector instead of failing fast"
    _execute(db, migration.sql)
    _check(pg, pw, _spec(4), 4)


def test_non_superuser_database_owner_enrolls_a_journal_in_public(pg):
    """Neon P1-6: `public` belongs to pg_database_owner, which can never be granted to anyone, only used."""
    db, pw = _setup(pg, _spec(3), spec_rev=3, installer="cage_installer")
    _execute(db, """
        CREATE TABLE public.refunds (LIKE postings.refunds INCLUDING ALL);
        ALTER TABLE public.refunds OWNER TO journal_owner;
        GRANT CREATE ON SCHEMA public TO journal_owner;
    """)
    new = _spec(4, journal_schema="public")
    plan = plan_spec_migration(_spec(3), new, from_rev=3, table_info=introspect_spec_tables(db, new))
    _execute(pg.dsn("cage_installer", "installer-test", "cage"), plan.sql)
    _check(pg, pw, new, 4)


def test_unbinding_orders_drops_the_compat_shims_even_with_compat_v04_kept(pg):
    """Neon P1-5: the compiler renders the v0.4 shims iff compat_v04 AND an 'orders' binding; so must migrate."""
    db = _orders_db(pg)
    old = load_preset("orders_refunds")
    pw = LoginPasswords.generate()
    install_v5(db, compile_spec(old, table_info=introspect_spec_tables(db, old)), passwords=pw)
    raw = tomllib.loads(preset_toml_text("orders_refunds"))
    actions = tomllib.loads(preset_toml_text("external_actions"))
    del raw["tables"]["orders"]
    raw["projectors"], raw["verbs"] = {}, actions["verbs"]
    raw["pools"].update(actions["pools"])
    new = parse_spec_dict(raw)
    assert new.compat_v04 and not new.tables
    _execute(db, plan_spec_migration(old, new, from_rev=1, table_info={}).sql)
    assert _rows(db, "SELECT count(*) FROM pg_proc WHERE proname IN ('get_order', 'list_orders', 'request_refund', 'hold_order')") == [
        (0,)]
    auditor = pg.dsn("pgcage_auditor", pw.auditor, "orders")
    result = check_manifest_v7(auditor, capture_manifest_v7(auditor, new), spec=new)
    assert result.exit_code == 0, result.findings




def test_diff_specs_classifies_trust_lists_field_by_field():
    """Neon P1-4 / Sol B12: widening an attestation trust list is LOOSENING, and never rides on another change."""
    base = tomllib.loads(preset_toml_text("saas_support"))
    plain = parse_spec_dict(base)
    trusted = parse_spec_dict({**base, "environment": {"platform_admin_roles": ["rds_superuser"]},
                               "roles": {"auth_marker_roles": ["rds_iam"]}})

    def classes(old, new):
        return {(c.category, c.target) for c in diff_specs(old, new).changes}

    assert classes(plain, trusted) == {("LOOSENING", "environment.platform_admin_roles"), ("LOOSENING", "roles.auth_marker_roles")}
    assert classes(trusted, plain) == {("TIGHTENING", "environment.platform_admin_roles"), ("TIGHTENING", "roles.auth_marker_roles")}
    limited = parse_spec_dict({**base, "roles": {"limits": {"max_password_validity": "30d"}}})
    both = parse_spec_dict({**base, "roles": {"limits": {"max_password_validity": "30d"}, "auth_marker_roles": ["rds_iam"]}})
    assert classes(limited, both) == {("LOOSENING", "roles.auth_marker_roles")}
    with pytest.raises(MigrationError, match="environment.platform_admin_roles"):
        plan_spec_migration(plain, trusted, from_rev=1, table_info=infer_default_table_info(plain))


# ---------------------------------------------------------------------------
# W5 Round 2 (Track 1, Domain B)
# ---------------------------------------------------------------------------

_ARCHIVE = {"schema": "billing", "table": "archive", "owner": "billing_owner", "tenant": "org_id", "key": ["id"],
            "columns": {"id": "plain"}, "readers": {"get_archive": {"mode": "get"}}}
_ARCHIVE_DDL = ("CREATE TABLE billing.archive (org_id uuid NOT NULL, id bigint PRIMARY KEY); "
                "ALTER TABLE billing.archive OWNER TO billing_owner;")


def _with_tables(**extra):
    raw = tomllib.loads(preset_toml_text("saas_support"))
    raw["tables"].update(extra)
    return parse_spec_dict(raw)


def test_w5_key_types_dead_binding_unbind_without_usage_rekey_and_secondary_superuser(pg):
    """Fable B-01 (a kept binding's key types are immutable), B-07 / B-08 (an installer without schema USAGE retires
    a binding whose table was dropped), B-09 (that table binds again under a new key), B-05 (`$` in --reason) and
    B-06 (a superuser that is not the bootstrap superuser runs migrate and rebind)."""
    db, pw = _setup(pg, _spec(), installer="w5_inst")
    inst = pg.dsn("w5_inst", "installer-test", "cage")
    _execute(db, "ALTER TABLE public.accounts ALTER COLUMN id TYPE integer")
    retyped = plan_spec_migration(_spec(), _spec(), from_rev=1, table_info=introspect_spec_tables(db, _spec()))
    assert retyped.diff.max_severity == "NOOP"
    with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState, match="IMMUTABLE_BINDING_KEY_TYPE:accounts"):
        _execute(inst, retyped.sql)
    _execute(db, "ALTER TABLE public.accounts ALTER COLUMN id TYPE bigint")
    for render in (lambda: plan_spec_migration(_spec(), _spec(), from_rev=1, table_info={}, reason="x $tighten$ y"),
                   lambda: render_rebind_sql(_spec(), reason="$pgcage_rebind$"),
                   lambda: render_disarm_sql(_spec(), reason="a$b", force_on_live=True)):
        with pytest.raises(MigrationError, match="must not contain"):
            render()

    _execute(db, _ARCHIVE_DDL)
    archived = _with_tables(archive=_ARCHIVE)
    _execute(inst, plan_spec_migration(_spec(), archived, from_rev=1, table_info=introspect_spec_tables(db, archived)).sql)
    assert _rows(db, "SELECT has_schema_privilege('w5_inst', 'billing', 'USAGE')") == [(False,)]
    _execute(db, "DROP TABLE billing.archive")
    _execute(inst, plan_spec_migration(archived, _spec(), from_rev=2, table_info=introspect_spec_tables(db, _spec())).sql)
    assert _rows(db, "SELECT rolname FROM pg_roles WHERE rolname = 'saas_r_archive'") == []

    _execute(db, _ARCHIVE_DDL)
    rekeyed = _with_tables(archive_v2={**_ARCHIVE, "readers": {"get_archive_v2": {"mode": "get"}}})
    _execute(inst, plan_spec_migration(_spec(), rekeyed, from_rev=3, table_info=introspect_spec_tables(db, rekeyed)).sql)
    assert _rows(db, "SELECT table_key, unbound_rev IS NULL FROM pgcage.bound_tables WHERE table_name = 'archive' "
                     "ORDER BY 1") == [("archive", False), ("archive_v2", True)]
    _check(pg, pw, rekeyed, 4)

    _execute(db, "CREATE ROLE w5_dba2 LOGIN SUPERUSER PASSWORD 'pw'")
    dba2 = pg.dsn("w5_dba2", "pw", "cage")
    _execute(dba2, render_rebind_sql(rekeyed, reason="dba2 rebind"))
    _execute(dba2, plan_spec_migration(rekeyed, rekeyed, from_rev=4, table_info=introspect_spec_tables(db, rekeyed)).sql)
    assert _rows(db, "SELECT count(*) FROM pg_auth_members WHERE member = 'w5_dba2'::regrole") == [(0,)]
    _check(pg, pw, rekeyed, 5)


def test_w5_released_delegation_cage_and_journal_owner_separation(pg):
    """Fable B-02: a released v0.7.0 [delegation] cage (no `pinned_binding`, the 8-argument `_deleg_admit`, the pre-W5
    `_tc_journal` guard name) migrates and attests; Neon B-02 / Sol B-13: a projector reaching the journal owner
    through a SET -> INHERIT chain is refused at enrollment, and later for an already journaled binding."""
    db, pw = _setup(pg, _spec(2), spec_rev=2)
    _execute(db, """
        ALTER TABLE pgcage.grants DROP COLUMN pinned_binding;
        CREATE FUNCTION pgcage._deleg_admit(bytea, text, text, text, text, bytea, bigint, timestamptz)
          RETURNS jsonb LANGUAGE sql AS 'SELECT NULL::jsonb';
        ALTER FUNCTION pgcage._deleg_admit(bytea, text, text, text, text, bytea, bigint, timestamptz) OWNER TO saas_owner;
        CREATE FUNCTION pgcage._tc_journal() RETURNS boolean LANGUAGE sql AS 'SELECT true';
        ALTER FUNCTION pgcage._tc_journal() OWNER TO saas_owner;
    """)
    _execute(db, _plan(db, 2, 3).sql)
    assert _rows(db, "SELECT to_regprocedure('pgcage._tc_journal()'), to_regprocedure("
                     "'pgcage._deleg_admit(bytea,text,text,text,text,bytea,bigint,timestamp with time zone)')") == [(None, None)]
    _check(pg, pw, _spec(3), 3)

    chain = ("CREATE ROLE w5_mid NOLOGIN NOINHERIT; GRANT journal_owner TO w5_mid WITH INHERIT TRUE, SET FALSE; "
             "GRANT w5_mid TO billing_owner WITH INHERIT FALSE, SET TRUE")
    unchain = "DROP ROLE w5_mid"
    _execute(db, chain)
    enroll = _plan(db, 3, 4)
    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="JOURNAL_OWNER_SEPARATION:billing_owner -> journal_owner"):
        _execute(db, enroll.sql)
    _execute(db, unchain)
    _execute(db, enroll.sql)
    _check(pg, pw, _spec(4), 4)
    _execute(db, chain)
    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="JOURNAL_OWNER_SEPARATION"):
        _execute(db, _plan(db, 4, 4).sql)
    _execute(db, unchain)




def test_w5_compat_tightening_revokes_delegated_children_external_reader_preflight_and_masks(pg):
    """Neon B-07 (a tightening revokes a matched grant's delegated descendants and fails their pending work),
    Neon B-05 / Sol B-11 (an externally provisioned reader of an added binding holds nothing else), Sol B-4."""
    db = _orders_db(pg)
    raw = tomllib.loads(preset_toml_text("orders_refunds"))
    raw["delegation"] = {"enabled": True, "max_depth": 3, "max_children_per_grant": 5}
    loose = parse_spec_dict(raw)
    pw = LoginPasswords.generate()
    install_v5(db, compile_spec(loose, table_info=introspect_spec_tables(db, loose)), passwords=pw)
    root, child = new_token(), new_token()
    with psycopg.connect(pg.dsn("pgcage_agent_issuer", pw.agent_issuer, "orders"), autocommit=True) as issuer:
        issuer.execute("SELECT pgcage_api.mint_agent_grant_v1(%s, 'acme', 'agent-1', ARRAY['refund:request', 'verb:request_refund'], "
                       "600, NULL, NULL, 'root', true, 2)", (token_sha256(root),))
    with psycopg.connect(pg.dsn("pgcage_exec", pw.exec, "orders"), autocommit=True) as agent:
        agent.execute("SELECT pgcage_api.delegate_v1(%s, %s, %s)",
                      (root, token_sha256(child), Jsonb({"scopes": ["verb:request_refund"]})))
        pending = agent.execute("SELECT pgcage_api.submit_v1(%s, 'request_refund', 'op-w5-child', %s)",
                                (child, Jsonb({"subject": {"id": "1"}, "args": {"amount_cents": 6000}}))).fetchone()[0]
    assert pending["status"] == "AWAITING_APPROVAL"
    raw["cage"]["compat_v04"] = False
    tight = parse_spec_dict(raw)
    _execute(db, plan_spec_migration(loose, tight, from_rev=1, table_info=introspect_spec_tables(db, tight)).sql)
    assert dict(_rows(db, "SELECT token_sha256, revoked_at IS NOT NULL FROM pgcage.grants")) == {
        token_sha256(root): True, token_sha256(child): True}
    assert _rows(db, "SELECT status, error_message FROM pgcage.actions WHERE operation_id = 'op-w5-child'") == [
        ("FAILED", "GRANT_REVOKED")]
    auditor = pg.dsn("pgcage_auditor", pw.auditor, "orders")
    assert check_manifest_v7(auditor, capture_manifest_v7(auditor, tight), spec=tight).exit_code == 0

    def mask(m):
        data = tomllib.loads(preset_toml_text("saas_support"))
        data["tables"]["invoices"]["columns"]["issued_at"] = m
        return parse_spec_dict(data)

    assert {c.category for c in diff_specs(mask("last4"), mask("year")).changes} == {"LOOSENING"}
    assert {c.category for c in diff_specs(mask("year"), mask("email")).changes} == {"LOOSENING"}
    assert {c.category for c in diff_specs(mask("plain"), mask("year")).changes} == {"TIGHTENING"}
    assert {c.category for c in diff_specs(mask("year"), mask("redact")).changes} == {"TIGHTENING"}

    with _cluster() as ext:
        edb, _ = _setup(ext, _spec(), external_owner=True)
        _execute(edb, _ARCHIVE_DDL)
        archived = _with_tables(archive=_ARCHIVE)
        plan = plan_spec_migration(_spec(), archived, from_rev=1, table_info=introspect_spec_tables(edb, archived),
                                   owner_mode="external")
        _execute(edb, plan.new_roles_sql)
        _execute(edb, plan.new_owner_grants_sql["billing_owner"])
        for sabotage, revert in (("GRANT SELECT ON public.accounts TO saas_r_archive", "REVOKE SELECT ON public.accounts FROM saas_r_archive"),
                                 ("GRANT CREATE ON SCHEMA billing TO saas_r_archive", "REVOKE CREATE ON SCHEMA billing FROM saas_r_archive")):
            _execute(edb, sabotage)
            with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState, match="EXTERNAL_READER_"):
                _execute(edb, plan.sql)
            _execute(edb, revert)
        _execute(edb, plan.sql)
        assert _rows(edb, "SELECT max(rev) FROM pgcage.spec_revisions") == [(2,)]
        assert _rows(edb, "SELECT owner_grant_mode FROM pgcage.bound_tables WHERE table_key = 'archive'") == [("external",)]

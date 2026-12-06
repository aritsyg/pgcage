"""S29 / S30: `pgcage audit` (src/pgcage/audit.py) on synthetic hostile shapes AND, live, on the four
real unmodified upstream OSS schemas replayed by oss_schemas/load_schema.py (PostgreSQL 18.7)."""

from __future__ import annotations

import inspect
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Iterator

import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict

import pgcage.audit as audit
import pgcage.cli as cli
from pgcage.audit import run_audit
from pgcage.catalog import CatalogContext, snapshot
from pgcage.pg_harness import EphemeralPostgres, create_ephemeral_pg, discover_pg_bin
from pgcage.spec import preset_toml_text

OSS = Path(__file__).resolve().parents[2] / "oss_schemas"


class _BareDb:
    def __init__(self, pg: EphemeralPostgres, dbname: str) -> None:
        self.pg = pg
        self.dbname = dbname
        self.admin_dsn = pg.dsn("cloud_admin", "audit_admin_pw", dbname)


@pytest.fixture(scope="module")
def bare() -> Iterator:
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as su:
            su.execute("CREATE ROLE cloud_admin LOGIN PASSWORD 'audit_admin_pw' CREATEROLE")
            su.execute("CREATE ROLE app_owner LOGIN PASSWORD 'app_owner_pw'")
            su.execute("CREATE ROLE dbt LOGIN PASSWORD 'dbt_pw'")
            su.execute("GRANT app_owner TO cloud_admin WITH SET TRUE")
        counter = iter(range(100))

        def make() -> _BareDb:
            dbname = f"audit{next(counter)}"
            with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as su:
                su.execute(f"CREATE DATABASE {dbname} OWNER cloud_admin")
            return _BareDb(pg, dbname)

        yield pg, make


def su(sb: _BareDb, *statements: str) -> None:
    with psycopg.connect(sb.pg.superuser_dsn(sb.dbname), autocommit=True) as c:
        for st in statements:
            c.execute(st)


def test_audit_module_has_zero_sql_of_its_own():
    """One engine: audit.py only consumes catalog.snapshot() and the shared definer_path_issues."""
    src = inspect.getsource(audit)
    assert "cur.execute" not in src and "psycopg" not in src and " FROM pg_" not in src
    assert "definer_path_issues" in src and "snapshot(dsn, ctx, " in src


# ---- R6C1-3 ---------------------------------------------------------------------------------------

def test_coincidental_pgcage_tables_never_crash_audit_or_check_capture(bare, tmp_path: Path):
    """v0.3.1 treated any readable `pgcage.grants` as the cage's and ran the invariant aggregate: 42703."""
    _pg, make = bare
    sb = make()
    spec_path = tmp_path / "external.toml"
    spec_path.write_text(preset_toml_text("external_actions"), encoding="utf-8")
    su(sb, "CREATE SCHEMA pgcage",
       "CREATE TABLE pgcage.install_meta (x int)", "INSERT INTO pgcage.install_meta VALUES (1)",
       "CREATE TABLE pgcage.grants (y int)", "CREATE TABLE pgcage.verbs (z int)",
       "CREATE TABLE pgcage.transitions (z int)", "CREATE TABLE pgcage.action_states (z int)",
       "CREATE TABLE pgcage.tenant_limits (z int)",
       "GRANT USAGE ON SCHEMA pgcage TO PUBLIC", "GRANT SELECT ON ALL TABLES IN SCHEMA pgcage TO PUBLIC")
    rep = run_audit(sb.admin_dsn)
    assert rep.meta["xid_assigned"] is False and rep.meta["mode"] == "audit"
    proc = subprocess.run([sys.executable, "-m", "pgcage.cli", "lock", "--spec", str(spec_path),
                           "--dsn", sb.admin_dsn, "-o", os.devnull],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 1 and "Traceback" not in proc.stderr, proc.stderr
    for ctx in (CatalogContext(), CatalogContext(mode="audit")):     # cage mode: shape-gated, no crash either
        snap, _ = snapshot(sb.admin_dsn, ctx)
        assert snap.state["install_meta"] is None and snap.state["grant_invariants"] is None
        assert snap.state["policy_data"] is None
    # Audit mode never runs a cage data query; cage mode only reads grant_invariants via pgcage.grant_invariants().
    su(sb, "DROP TABLE pgcage.grants",
       "CREATE TABLE pgcage.grants (token_sha256 bytea, tenant_id text, actor text, scopes text[], "
       "spend_cap_cents bigint, minted_by text, minted_at timestamptz, expires_at timestamptz, revoked_at timestamptz)",
       "GRANT SELECT ON pgcage.grants TO PUBLIC")
    assert snapshot(sb.admin_dsn, CatalogContext())[0].state["grant_invariants"] is None, "no cage function -> None"
    assert snapshot(sb.admin_dsn, CatalogContext(mode="audit"))[0].state["grant_invariants"] is None, "audit never"


def test_nonexistent_role_is_warned_not_silently_ignored(bare, capsys):
    _pg, make = bare
    sb = make()
    rep = run_audit(sb.admin_dsn, roles=("dbt", "anonn"))
    assert rep.meta["audited_principals"] == ["PUBLIC", "dbt"] and rep.meta["missing_roles"] == ["anonn"]
    assert any("'anonn' does not exist" in w for w in rep.warnings)
    with pytest.raises(SystemExit) as exc:
        cli.main(["audit", "--dsn", sb.admin_dsn, "--role", "anonn"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "warning:" in out and "anonn" in out


def test_all_user_schemas_mode_populates_schema_owners_and_acls(bare):
    """R6C3-2: v0.3.1 captured only the cage schemas, so PUBLIC CREATE on `public` was invisible."""
    _pg, make = bare
    sb = make()
    su(sb, "CREATE SCHEMA auth", "GRANT CREATE ON SCHEMA public TO PUBLIC", SUPABASE_SHAPE[0],
       "GRANT USAGE ON SCHEMA auth TO anon")
    snap, _ = snapshot(sb.admin_dsn, CatalogContext(mode="audit", all_user_schemas=True, audit_roles=("anon",)))
    schemas = snap.state["schemas"]
    assert {"public", "auth"} <= set(schemas) and "pg_catalog" not in schemas and "information_schema" not in schemas
    assert any(e.startswith("PUBLIC:CREATE") for e in schemas["public"]["acl"])
    assert any(e.startswith("anon:USAGE") for e in schemas["auth"]["acl"])
    rep = run_audit(sb.admin_dsn, roles=("anon",))
    assert "public" in rep.rule("A2_GRANT_EXPOSURE").findings["PUBLIC"]["schema_create"]
    assert "public" not in rep.inventory["trusted_schemas"], "writable by PUBLIC: never trusted in a definer path"


def test_extension_owned_definers_are_excluded_by_default(bare):
    _pg, make = bare
    sb = make()
    su(sb, "CREATE EXTENSION citext",
       "CREATE FUNCTION public.ext_secdef() RETURNS int LANGUAGE sql SECURITY DEFINER AS $fn$ SELECT 1 $fn$",
       "ALTER EXTENSION citext ADD FUNCTION public.ext_secdef()",
       "CREATE FUNCTION public.app_secdef() RETURNS int LANGUAGE sql SECURITY DEFINER "
       "SET search_path = pg_catalog AS $fn$ SELECT 1 $fn$")
    a3 = run_audit(sb.admin_dsn).rule("A3_SECDEF_HYGIENE")
    assert [r["routine"] for r in a3.findings["unsafe_definers"]] == ["public.app_secdef()"]
    assert a3.findings["unsafe_definers"][0]["reason"][0].startswith("missing trailing pg_temp")
    assert a3.summary["extension_definers_skipped"] == 1
    full = run_audit(sb.admin_dsn, include_extensions=True).rule("A3_SECDEF_HYGIENE")
    assert {r["routine"] for r in full.findings["unsafe_definers"]} == {"public.app_secdef()", "public.ext_secdef()"}


SUPABASE_SHAPE = [
    "DO $r$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN CREATE ROLE anon NOLOGIN NOINHERIT; "
    "END IF; IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN "
    "CREATE ROLE authenticated NOLOGIN NOINHERIT; END IF; END $r$",
    "CREATE SCHEMA auth", "CREATE TABLE auth.users (id uuid PRIMARY KEY, email text)",
    "CREATE TABLE public.customers (id uuid PRIMARY KEY, stripe_customer_id text)",
    "CREATE TABLE public.products (id text PRIMARY KEY, name text)",
    "CREATE TABLE public.profiles (id uuid PRIMARY KEY, email text)",
    "ALTER TABLE public.customers ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE public.products ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY",
    'CREATE POLICY "Allow public read-only access." ON public.products FOR SELECT USING (true)',
    "CREATE POLICY self_read ON public.profiles FOR SELECT TO authenticated USING (id IS NOT NULL)",
    "GRANT ALL ON public.customers, public.products, public.profiles TO anon, authenticated",
    "CREATE FUNCTION public.handle_new_user() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER "
    "AS $fn$ BEGIN INSERT INTO public.profiles (id, email) VALUES (NEW.id, NEW.email); RETURN NEW; END $fn$",
    "CREATE TRIGGER on_auth_user_created AFTER INSERT ON auth.users FOR EACH ROW EXECUTE FUNCTION public.handle_new_user()",
]


def test_supabase_style_truncate_zero_policy_rls_and_handle_new_user_are_called_out(bare):
    _pg, make = bare
    sb = make()
    su(sb, *SUPABASE_SHAPE)
    rep = run_audit(sb.admin_dsn, roles=("anon", "authenticated"))
    a1 = rep.rule("A1_RLS_POSTURE").findings
    assert a1["rls_enabled_zero_policies"] == ["public.customers"]
    assert [p["relation"] for p in a1["unconditional_policies"]] == ["public.products"]
    a2 = rep.rule("A2_GRANT_EXPOSURE").findings
    for role in ("anon", "authenticated"):
        bypass = {b["relation"]: b["privileges"] for b in a2[role]["rls_bypassing_privileges"]}
        assert set(bypass) == {"public.customers", "public.products", "public.profiles"}
        assert all("TRUNCATE" in privs for privs in bypass.values()), bypass
    assert a2["PUBLIC"]["rls_bypassing_privileges"] == []
    a3 = rep.rule("A3_SECDEF_HYGIENE").findings["unsafe_definers"]
    hnu = next(r for r in a3 if r["routine"] == "public.handle_new_user()")
    # W16 CD-2: attachable by PUBLIC (EXECUTE + database TEMPORARY), so not trigger-only and PUBLIC-reachable.
    assert hnu["reason"] == ["missing search_path"] and not hnu["trigger_only"] and hnu["public_execute"]
    assert hnu["public_reachable"]
    a4 = rep.rule("A4_CASCADE_AND_TRIGGERS").summary
    assert a4["user_triggers"] == 1 and a4["security_definer_triggers"] == 1
    assert rep.meta["xid_assigned"] is False


def test_cli_audit_uses_the_libpq_environment_and_writes_the_full_json(bare, tmp_path, monkeypatch):
    _pg, make = bare
    sb = make()
    su(sb, *SUPABASE_SHAPE)
    params = conninfo_to_dict(sb.admin_dsn)
    monkeypatch.delenv("PGCAGE_ADMIN_DSN", raising=False)
    for var, key in (("PGHOST", "host"), ("PGPORT", "port"), ("PGUSER", "user"), ("PGPASSWORD", "password"),
                     ("PGDATABASE", "dbname")):
        monkeypatch.setenv(var, str(params[key]))
    out = tmp_path / "audit.json"
    with pytest.raises(SystemExit) as exc:
        cli.main(["audit", "--role", "anon", "--role", "authenticated", "--json-out", str(out)])
    assert exc.value.code == 0
    doc = json.loads(out.read_text())
    assert doc["meta"]["database"] == sb.dbname and [r["code"] for r in doc["rules"]] == [
        "A1_RLS_POSTURE", "A2_GRANT_EXPOSURE", "A3_SECDEF_HYGIENE", "A4_CASCADE_AND_TRIGGERS"]
    assert len(doc["rules"][0]["findings"]["tables_without_rls"]) == doc["rules"][0]["summary"]["without_rls"]
    for var in ("PGHOST", "PGPORT", "PGUSER", "PGPASSWORD", "PGDATABASE"):
        monkeypatch.delenv(var, raising=False)
    with pytest.raises(SystemExit) as exc:
        cli.main(["audit"])
    assert "PG*" in str(exc.value.code) or "PGHOST" in str(exc.value.code)


# ---- S30: the four real upstream schemas, live ------------------------------------------------------

OSS_EXPECT = {
    "documenso": (), "calcom": (), "basejump": ("anon", "authenticated"), "supabase-starter": ("anon", "authenticated"),
}


def run_oss_audit(fixture: str, roles: tuple[str, ...], out: Path) -> dict:
    pg_bin = discover_pg_bin().bin_dir
    pg_bin_args = ["--pg-bin", str(pg_bin)] if pg_bin is not None else []
    cmd = [sys.executable, "-I", str(OSS / "load_schema.py"), *pg_bin_args, fixture, "--exec", sys.executable, "-m", "pgcage.cli",
           "audit", *[x for r in roles for x in ("--role", r)], "--json-out", str(out)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "Traceback" not in proc.stderr
    return json.loads(out.read_text())


oss = pytest.mark.skipif(not (OSS / "load_schema.py").is_file() or discover_pg_bin().bin_dir is None,
                         reason="oss_schemas corpus or a PostgreSQL 16+ runtime is not available")


def rules(doc: dict) -> dict[str, dict]:
    return {r["code"]: r for r in doc["rules"]}


@pytest.mark.needs_pg
@oss
def test_live_audit_documenso(tmp_path):
    doc = run_oss_audit("documenso", (), tmp_path / "documenso.json")
    r = rules(doc)
    assert doc["meta"]["xid_assigned"] is False and doc["warnings"] == []
    assert doc["inventory"]["tables_by_schema"] == {"public": 58}
    assert r["A1_RLS_POSTURE"]["summary"]["without_rls"] == 58 and r["A1_RLS_POSTURE"]["summary"]["policies"] == 0
    assert '"Account"' in " ".join(r["A1_RLS_POSTURE"]["findings"]["tables_without_rls"])
    assert r["A2_GRANT_EXPOSURE"]["summary"]["PUBLIC"]["write_tables"] == 0
    assert r["A3_SECDEF_HYGIENE"]["summary"]["security_definer_routines"] == 0
    assert r["A4_CASCADE_AND_TRIGGERS"]["summary"]["on_delete_cascade"] == 55
    assert r["A4_CASCADE_AND_TRIGGERS"]["summary"]["user_triggers"] == 0


@pytest.mark.needs_pg
@oss
def test_live_audit_calcom(tmp_path):
    doc = run_oss_audit("calcom", (), tmp_path / "calcom.json")
    r = rules(doc)
    assert doc["meta"]["xid_assigned"] is False
    assert doc["inventory"]["tables_by_schema"] == {"public": 102}
    assert r["A1_RLS_POSTURE"]["summary"]["without_rls"] == 102
    assert r["A2_GRANT_EXPOSURE"]["summary"]["PUBLIC"]["write_tables"] == 0
    assert r["A3_SECDEF_HYGIENE"]["summary"]["security_definer_routines"] == 0
    a4 = r["A4_CASCADE_AND_TRIGGERS"]["summary"]
    assert a4["on_delete_cascade"] == 134 and a4["user_triggers"] == 7 and a4["invoker_triggers"] == 7


@pytest.mark.needs_pg
@oss
def test_live_audit_basejump(tmp_path):
    doc = run_oss_audit("basejump", ("anon", "authenticated"), tmp_path / "basejump.json")
    r = rules(doc)
    assert doc["meta"]["xid_assigned"] is False and doc["warnings"] == []
    assert doc["inventory"]["tables_by_schema"]["basejump"] == 6
    assert r["A1_RLS_POSTURE"]["summary"]["policies"] == 13
    assert [t for t in r["A1_RLS_POSTURE"]["findings"]["tables_without_rls"] if t.startswith("basejump.")] == []
    a3 = r["A3_SECDEF_HYGIENE"]["summary"]
    assert a3["security_definer_routines"] == 9 and a3["unsafe"] == 9 and a3["missing_trailing_pg_temp"] == 9
    assert a3["missing_search_path"] == 0 and a3["extension_definers_skipped"] == 0
    a4 = r["A4_CASCADE_AND_TRIGGERS"]["summary"]
    assert a4["on_delete_cascade"] == 6 and a4["user_triggers"] == 8 and a4["security_definer_triggers"] == 2


@pytest.mark.needs_pg
@oss
def test_live_audit_supabase_stripe_starter(tmp_path):
    doc = run_oss_audit("supabase-starter", ("anon", "authenticated"), tmp_path / "supabase-starter.json")
    r = rules(doc)
    assert doc["meta"]["xid_assigned"] is False and doc["warnings"] == []
    assert doc["inventory"]["tables_by_schema"]["public"] == 5
    a1 = r["A1_RLS_POSTURE"]["findings"]
    assert a1["rls_enabled_zero_policies"] == ["public.customers"]
    assert sorted(p["relation"] for p in a1["unconditional_policies"]) == ["public.prices", "public.products"]
    a2 = r["A2_GRANT_EXPOSURE"]["findings"]
    for role in ("anon", "authenticated"):
        bypass = {b["relation"]: b["privileges"] for b in a2[role]["rls_bypassing_privileges"]}
        assert len(bypass) == 5 and all("TRUNCATE" in p for p in bypass.values()), bypass
    unsafe = r["A3_SECDEF_HYGIENE"]["findings"]["unsafe_definers"]
    assert [(u["routine"], u["reason"], u["trigger_only"]) for u in unsafe] == [
        ("public.handle_new_user()", ["missing search_path"], False)]  # W16 CD-2: PUBLIC can attach it
    assert r["A4_CASCADE_AND_TRIGGERS"]["summary"]["security_definer_triggers"] == 1

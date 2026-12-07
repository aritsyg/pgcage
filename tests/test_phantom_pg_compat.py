"""PostgreSQL 15/16/17/18 compatibility & normal-traffic capture fast-path tests for `pgcage phantom`."""
from __future__ import annotations

import tomllib

import psycopg
import pytest

from pgcage.compiler import compile_spec
from pgcage.installer import LoginPasswords, install_v5, uninstall_v5
from pgcage.phantom_compiler import (
    PHANTOM_CANONICAL_EXTRA_GUCS,
    PhantomPgCompat,
    introspect_phantom_tables,
    phantom_pg_compat,
    render_phantom_s4_hardening_sql,
)
from pgcage.phantom_runtime import (
    PhantomApprover,
    PhantomClient,
    PhantomDraftSession,
    PhantomWorker,
)
from pgcage.roles import V5RoleRegistry
from pgcage.spec import SpecError, parse_spec_dict
from pgcage.tokens import new_token, token_sha256
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7
from pgcage.verifier import logical_verify_cluster

COMPAT_SPEC_TOML = """
spec = 1

[cage]
role_prefix = "phcmp"
tenancy = "column"
tenant_type = "text"

[phantom]
enabled = true
topology = "self_hosted"
max_rows = 500
max_capture_rows = 2000
max_diff_bytes = 524288
max_row_bytes = 32768

[phantom.session]
transaction_timeout_ms = 90000
reaper = true

[phantom.logins.agent_a]
actor = "agent:compat"
tenants = ["acme"]
tables = ["orders"]

[phantom.tables.orders]
schema = "app"
table = "orders"
owner = "app_owner"
pk = ["id"]
tenant_column = "tenant_id"
allow_ops = ["insert", "update", "delete"]
volatile = ["updated_at"]
masks = { customer_email = "email" }
"""

NON_PHANTOM_SPEC_TOML = """
spec = 1

[cage]
role_prefix = "nphc"
tenancy = "single"

[pools.p]
kind = "outbox"
unit = "count"
window = "1h"
cap = 10
count = 10

[verbs.v]
kind = "outbox"
pool = "p"
subject_arg = "s"

[verbs.v.approval]
mode = "auto"

[verbs.v.args.s]
type = "uuid"
"""


def test_phantom_pg_compat_profiles() -> None:
    """Verify exact version capability profiles across None (adaptive 16+), 15, 16, 17, 18 and invalid values."""
    p_none = phantom_pg_compat(None)
    assert isinstance(p_none, PhantomPgCompat)
    assert p_none.min_server_version_num == 160000
    assert p_none.has_role_membership_options is True
    assert p_none.has_maintain_priv is None
    assert p_none.has_transaction_timeout is None
    assert p_none.has_emit_message_flush is None

    p15 = phantom_pg_compat(15)
    assert p15.min_server_version_num == 150000
    assert p15.has_role_membership_options is False
    assert p15.has_maintain_priv is False
    assert p15.has_transaction_timeout is False
    assert p15.has_emit_message_flush is False
    assert p15.has_merge_returning is False
    assert p15.has_not_enforced_fk is False

    p16 = phantom_pg_compat(16)
    assert p16.min_server_version_num == 160000
    assert p16.has_role_membership_options is True
    assert p16.has_maintain_priv is False
    assert p16.has_transaction_timeout is False
    assert p16.has_emit_message_flush is False
    assert p16.has_merge_returning is False
    assert p16.has_not_enforced_fk is False

    p17 = phantom_pg_compat(17)
    assert p17.min_server_version_num == 170000
    assert p17.has_role_membership_options is True
    assert p17.has_maintain_priv is True
    assert p17.has_transaction_timeout is True
    assert p17.has_emit_message_flush is True
    assert p17.has_merge_returning is True
    assert p17.has_not_enforced_fk is False

    p18 = phantom_pg_compat(18)
    assert p18.min_server_version_num == 180000
    assert p18.has_not_enforced_fk is True

    for bad in (14, 13, 0, -1, True):
        with pytest.raises(SpecError, match="pg_major"):
            phantom_pg_compat(bad)  # type: ignore[arg-type]


def test_compile_spec_pg15_pg16_pg17_pg18_sql_matrix() -> None:
    """Verify generated SQL for PG 15, PG 16, PG 17, PG 18, and runtime-adaptive (None) targets."""
    spec = parse_spec_dict(tomllib.loads(COMPAT_SPEC_TOML))
    roles = V5RoleRegistry.from_spec(spec)

    # 1. Runtime-adaptive default (pg_major=None): targets PG 16+ dynamically
    c_adapt = compile_spec(spec, installer_role="ci_inst")
    assert "current_setting('server_version_num')::integer < 160000" in c_adapt.schema_sql
    assert "createrole_self_grant" in c_adapt.roles_sql
    assert "WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;" in c_adapt.roles_sql
    assert "server_version_num')::pg_catalog.int4 >= 170000" in c_adapt.roles_sql
    assert "server_version_num')::pg_catalog.int4 >= 170000" in c_adapt.phantom_owner_grants_sql["app_owner"]
    assert "pg_logical_emit_message(boolean,text,text,boolean)" in c_adapt.phantom_s4_sql
    assert "ELSIF pg_catalog.to_regprocedure('pg_catalog.pg_logical_emit_message(boolean,text,text)')" in c_adapt.phantom_s4_sql
    assert 'GRANT pg_signal_backend TO "phcmp_phantom_reaper" WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;' in c_adapt.phantom_s4_sql
    # Fast-path & GUC attestation contract
    cap_meta = c_adapt.routine_meta["pgcage._ph_cap_orders_ins()"]
    pre_meta = c_adapt.routine_meta["pgcage._ph_pre_orders()"]
    mode_meta = c_adapt.routine_meta["pgcage._ph_mode()"]
    for guc_k in PHANTOM_CANONICAL_EXTRA_GUCS:
        assert any(c.startswith(f"{guc_k}=") for c in cap_meta["config"]), f"missing {guc_k} on _ph_cap"
        assert not any(c.startswith(f"{guc_k}=") for c in pre_meta["config"]), f"unexpected {guc_k} on _ph_pre"
        assert not any(c.startswith(f"{guc_k}=") for c in mode_meta["config"]), f"unexpected {guc_k} on _ph_mode"
    assert "to_regrole(pg_catalog.quote_ident(session_user" in c_adapt.schema_sql

    # 2. PG 15 explicit target: 150000 floor, no createrole_self_grant, no MAINTAIN, no transaction_timeout, 3-arg emit
    c15 = compile_spec(spec, installer_role="ci_inst", pg_major=15)
    assert "current_setting('server_version_num')::integer < 150000" in c15.schema_sql
    assert "set_config('createrole_self_grant'" not in c15.full_install_sql
    assert "WITH ADMIN TRUE, INHERIT FALSE, SET FALSE" not in c15.roles_sql
    assert "WITH ADMIN OPTION;" in c15.roles_sql
    assert "SET transaction_timeout" not in c15.roles_sql
    assert "MAINTAIN" not in c15.phantom_owner_grants_sql["app_owner"]
    assert "pg_has_role(current_user, v_r, 'SET')" not in c15.schema_sql
    assert "pg_has_role(current_user, v_r, 'MEMBER')" in c15.schema_sql
    assert "pg_logical_emit_message(\n                false,\n                'pgcage.refused'," in c15.schema_sql
    assert ",\n                true\n              );" not in c15.schema_sql
    s4_15 = render_phantom_s4_hardening_sql(spec, roles, pg_major=15)
    assert "GRANT EXECUTE ON FUNCTION pg_catalog.pg_logical_emit_message(boolean,text,text) TO" in s4_15
    assert "GRANT EXECUTE ON FUNCTION pg_catalog.pg_logical_emit_message(boolean,text,text,boolean)" not in s4_15
    assert 'GRANT pg_signal_backend TO "phcmp_phantom_reaper";' in s4_15
    assert "WITH INHERIT TRUE" not in s4_15

    # 3. PG 16 explicit target: 160000 floor, PG 16 role options, no MAINTAIN, no transaction_timeout, 3-arg emit
    c16 = compile_spec(spec, installer_role="ci_inst", pg_major=16)
    assert "current_setting('server_version_num')::integer < 160000" in c16.schema_sql
    assert "set_config('createrole_self_grant', '', true);" in c16.roles_sql
    assert "WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;" in c16.roles_sql
    assert "SET transaction_timeout" not in c16.roles_sql
    assert "MAINTAIN" not in c16.phantom_owner_grants_sql["app_owner"]
    assert ",\n                true\n              );" not in c16.schema_sql
    s4_16 = render_phantom_s4_hardening_sql(spec, roles, pg_major=16)
    assert "GRANT EXECUTE ON FUNCTION pg_catalog.pg_logical_emit_message(boolean,text,text) TO" in s4_16
    assert 'GRANT pg_signal_backend TO "phcmp_phantom_reaper" WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;' in s4_16

    # 4. PG 17 explicit target: 170000 floor, direct transaction_timeout, MAINTAIN, 4-arg flush emit
    c17 = compile_spec(spec, installer_role="ci_inst", pg_major=17)
    assert "current_setting('server_version_num')::integer < 170000" in c17.schema_sql
    assert 'ALTER ROLE "phcmp_phantom_agent_a" SET transaction_timeout = \'90000ms\';' in c17.roles_sql
    assert 'ALTER ROLE "phcmp_exec" SET transaction_timeout = \'15s\';' in c17.roles_sql
    assert "SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN" in c17.phantom_owner_grants_sql["app_owner"]
    assert ",\n                true\n              );" in c17.schema_sql
    s4_17 = render_phantom_s4_hardening_sql(spec, roles, pg_major=17)
    assert "GRANT EXECUTE ON FUNCTION pg_catalog.pg_logical_emit_message(boolean,text,text,boolean) TO" in s4_17

    # 5. PG 18 explicit target: 180000 floor, full PG 17+ features
    c18 = compile_spec(spec, installer_role="ci_inst", pg_major=18)
    assert "current_setting('server_version_num')::integer < 180000" in c18.schema_sql
    assert "SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN" in c18.phantom_owner_grants_sql["app_owner"]
    assert ",\n                true\n              );" in c18.schema_sql


def test_pg15_honest_guardrails() -> None:
    """PG 15 refuses non-phantom governance specs and external_roles=True (requires PG 16 role options)."""
    non_ph = parse_spec_dict(tomllib.loads(NON_PHANTOM_SPEC_TOML))
    with pytest.raises(SpecError, match="PostgreSQL 16"):
        compile_spec(non_ph, pg_major=15)

    ph = parse_spec_dict(tomllib.loads(COMPAT_SPEC_TOML))
    with pytest.raises(SpecError, match="external_roles=True requires PostgreSQL 16"):
        compile_spec(ph, external_roles=True, pg_major=15)


@pytest.mark.needs_pg
def test_live_pg16_target_and_fast_path_security_invariants() -> None:
    """Live PG 18.7 verification of:
    1. Explicit `pg_major=16` compilation installing cleanly and completing full draft -> 25P99 ->
       masked diff -> propose -> approve -> apply -> drift-safe Undo lifecycle (incl. MERGE!).
    2. Normal-traffic capture fast-path security invariants:
       - Normal app writes (including mixed-case/punctuation role names) commit cleanly with zero
         rows in `phantom_cap` / `phantom_tx_gate`.
       - `ALTER ROLE <phantom> RENAME TO <stealth>` STILL captures & refuses with `25P99`.
       - `SET LOCAL ROLE <phantom>` from a normal role STILL captures & refuses with `25P99`.
       - Emptying `pgcage.phantom_logins` STILL raises `PHANTOM_GATE_UNAVAILABLE` even on normal app writes.
       - Dropped & recreated phantom login name with drifted OID STILL raises `PHANTOM_LOGIN_OID_DRIFT`.
       - `capture_manifest_v7` + `check_manifest_v7` passes with `exit_code == 0` (`tgqual IS NULL`).
    """
    spec = parse_spec_dict(tomllib.loads(COMPAT_SPEC_TOML))

    with logical_verify_cluster() as pg:
        with psycopg.connect(pg.dsn(dbname="postgres"), autocommit=True) as su:
            su.execute("CREATE DATABASE ph_compat_live")
            su.execute("CREATE ROLE app_owner NOLOGIN")
            su.execute("CREATE ROLE app_user LOGIN PASSWORD 'app_pw'")
            su.execute('CREATE ROLE "App.Mixed Role" LOGIN PASSWORD \'mix_pw\'')
            su.execute("CREATE ROLE pooler_role LOGIN PASSWORD 'pool_pw'")
        dsn = pg.dsn(dbname="ph_compat_live")
        with psycopg.connect(dsn, autocommit=True) as su:
            su.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            su.execute("""
                CREATE TABLE app.orders (
                    id bigint PRIMARY KEY,
                    tenant_id text NOT NULL,
                    status text NOT NULL DEFAULT 'open',
                    amount_cents bigint NOT NULL DEFAULT 0,
                    customer_email text,
                    updated_at timestamptz NOT NULL DEFAULT now()
                )
            """)
            su.execute("ALTER TABLE app.orders OWNER TO app_owner")
            su.execute("ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY")
            su.execute(
                "INSERT INTO app.orders (id, tenant_id, status, amount_cents, customer_email) "
                "VALUES (1, 'acme', 'open', 1000, 'alice@example.com'), "
                "       (2, 'acme', 'open', 2000, 'bob@example.com')"
            )
            for r in ("app_user", '"App.Mixed Role"', "pooler_role"):
                su.execute(f"GRANT USAGE ON SCHEMA app TO {r}")
                su.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON app.orders TO {r}")
            su.execute(
                'CREATE POLICY app_normal_all ON app.orders FOR ALL TO app_user, "App.Mixed Role" '
                "USING (true) WITH CHECK (true)"
            )

        # Part A: Compile explicitly for pg_major=16 and run full lifecycle LIVE!
        with psycopg.connect(dsn) as c:
            pcat = introspect_phantom_tables(c, spec)
        comp16 = compile_spec(spec, phantom_catalog=pcat, pg_major=16)
        pw = LoginPasswords.generate(phantom_login_keys=("agent_a",))
        install_v5(dsn, comp16, pw)
        with psycopg.connect(dsn, autocommit=True) as su:
            # Apply runtime-adaptive S4 SQL (works on PG 18.7 AND PG 16)
            su.execute(render_phantom_s4_hardening_sql(spec, comp16.roles))

        # Note: capture_manifest_v7 compares against default compile_spec (pg_major=None),
        # so check_manifest_v7 is verified on the default runtime-adaptive build below;
        # here verify PG 16 compiled target executes end-to-end (incl. 3-arg pg_logical_emit_message + MERGE + Undo)!
        agent_tok, appr_tok = new_token(), new_token()
        with psycopg.connect(pg.dsn(comp16.roles.agent_issuer, pw.agent_issuer, "ph_compat_live"), autocommit=False) as c:
            c.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, 'acme', 'agent:compat', %s, 600, NULL, NULL, 't')",
                (token_sha256(agent_tok), ["verb:phantom_apply", "verb:phantom_undo"]),
            )
            c.commit()
        with psycopg.connect(pg.dsn(comp16.roles.approver_issuer, pw.approver_issuer, "ph_compat_live"), autocommit=False) as c:
            c.execute(
                "SELECT pgcage_api.mint_approver_grant_v1(%s, 'acme', 'human:compat', %s, 600, 't')",
                (token_sha256(appr_tok), ["approve:phantom_apply", "approve:phantom_undo"]),
            )
            c.commit()

        # 1. Normal app writes (plain + mixed-case role) take fast-path & commit cleanly with 0 phantom rows!
        for u, p, new_id in (("app_user", "app_pw", 10), ("App.Mixed Role", "mix_pw", 11)):
            with psycopg.connect(pg.dsn(u, p, "ph_compat_live"), autocommit=False) as c:
                c.execute(
                    "INSERT INTO app.orders (id, tenant_id, status, amount_cents, customer_email) "
                    "VALUES (%s, 'acme', 'open', 500, 'n@example.com')",
                    (new_id,),
                )
                c.execute("UPDATE app.orders SET amount_cents = 550 WHERE id = %s", (new_id,))
                c.execute("DELETE FROM app.orders WHERE id = %s", (new_id,))
                c.commit()
        with psycopg.connect(dsn, autocommit=True) as su:
            assert su.execute("SELECT count(*) FROM pgcage.phantom_cap").fetchone()[0] == 0
            assert su.execute("SELECT count(*) FROM pgcage.phantom_tx_gate").fetchone()[0] == 0

        # 2. Full phantom draft (including MERGE!) -> masked preview -> 25P99 refusal -> apply -> Undo
        ph_role = comp16.roles.phantom_login_role("agent_a")
        ph_dsn = pg.dsn(ph_role, pw.phantom["agent_a"], "ph_compat_live")
        with PhantomDraftSession(ph_dsn, tenant="acme") as sess:
            r_m = sess.execute(
                "MERGE INTO app.orders t "
                "USING (VALUES (1, 'merged', 1250), (3, 'inserted', 3000)) AS s(id, st, amt) "
                "ON t.id = s.id "
                "WHEN MATCHED THEN UPDATE SET status = s.st, amount_cents = s.amt "
                "WHEN NOT MATCHED THEN INSERT (id, tenant_id, status, amount_cents) "
                "VALUES (s.id, 'acme', s.st, s.amt)"
            )
            assert r_m["ok"], r_m
            prev = sess.preview()
            assert prev["row_count"] == 2
            ref = sess.try_commit()
            assert ref["refused"] and ref["sqlstate"] == "25P99", ref

        client = PhantomClient(pg.dsn(comp16.roles.exec, pw.exec, "ph_compat_live"))
        approver = PhantomApprover(pg.dsn(comp16.roles.approver, pw.approver, "ph_compat_live"))
        worker = PhantomWorker(pg.dsn(comp16.roles.worker, pw.worker, "ph_compat_live"))

        prop = client.propose(agent_tok, prev["envelope"], operation_id="pg16-compat-apply-1")
        draft = approver.draft(appr_tok, prop["draft_uid"], limit=10, offset=0)
        assert any(
            row.get("after", {}).get("customer_email") == "a***@example.com"
            for row in draft["page"]["rows"]
        )
        approver.decide(
            appr_tok,
            prop["action_uid"],
            "APPROVED",
            draft_uid=prop["draft_uid"],
            expected_display_digest=draft["display_digest"],
            reason="ok",
        )
        done = worker.run_once()
        assert done and done["ok"] is True, done

        with psycopg.connect(dsn, autocommit=True) as su:
            assert su.execute("SELECT status, amount_cents FROM app.orders WHERE id = 1").fetchone() == ("merged", 1250)
            assert su.execute("SELECT status, amount_cents FROM app.orders WHERE id = 3").fetchone() == ("inserted", 3000)

        # Undo restores original state cleanly
        u_prop = client.propose_undo(agent_tok, prop["action_uid"], operation_id="pg16-compat-undo-1")
        u_draft = approver.draft(appr_tok, u_prop["draft_uid"], limit=10, offset=0)
        approver.decide(
            appr_tok,
            u_prop["action_uid"],
            "APPROVED",
            draft_uid=u_prop["draft_uid"],
            expected_display_digest=u_draft["display_digest"],
            reason="undo merge",
        )
        u_done = worker.run_once()
        assert u_done and u_done["ok"] is True and u_done["verb"] == "phantom_undo", u_done
        with psycopg.connect(dsn, autocommit=True) as su:
            assert su.execute("SELECT status, amount_cents FROM app.orders WHERE id = 1").fetchone() == ("open", 1000)
            assert su.execute("SELECT count(*) FROM app.orders WHERE id = 3").fetchone()[0] == 0

        # 3. Security invariant: ALTER ROLE <phantom> RENAME TO <stealth> CANNOT bypass fast-path!
        stealth = "stealth_renamed_agent"
        with psycopg.connect(dsn, autocommit=True) as su:
            su.execute(f"ALTER ROLE {ph_role} RENAME TO {stealth}")
        try:
            with psycopg.connect(pg.dsn(stealth, pw.phantom["agent_a"], "ph_compat_live"), autocommit=False) as c:
                c.execute("SELECT pgcage_api.phantom_begin_v1('acme')")
                c.execute("UPDATE app.orders SET status = 'sneaky' WHERE id = 1")
                with pytest.raises(psycopg.Error) as exc_info:
                    c.commit()
                assert exc_info.value.sqlstate == "25P99"
                c.rollback()
        finally:
            with psycopg.connect(dsn, autocommit=True) as su:
                su.execute(f"ALTER ROLE {stealth} RENAME TO {ph_role}")

        # 4. Security invariant: SET LOCAL ROLE <phantom> from non-phantom connection CANNOT bypass fast-path!
        with psycopg.connect(dsn, autocommit=True) as su:
            su.execute(f"GRANT {ph_role} TO pooler_role WITH INHERIT FALSE, SET TRUE")
        try:
            with psycopg.connect(pg.dsn("pooler_role", "pool_pw", "ph_compat_live"), autocommit=False) as c:
                c.execute(f"SET LOCAL ROLE {ph_role}")
                c.execute("SELECT pgcage_api.phantom_begin_v1('acme')")
                c.execute("UPDATE app.orders SET status = 'via_set_role' WHERE id = 1")
                with pytest.raises(psycopg.Error) as exc_info:
                    c.commit()
                assert exc_info.value.sqlstate == "25P99"
                c.rollback()
        finally:
            with psycopg.connect(dsn, autocommit=True) as su:
                su.execute(f"REVOKE {ph_role} FROM pooler_role")

        # 5. Security invariant: Emptying pgcage.phantom_logins fails closed (PHANTOM_GATE_UNAVAILABLE) even for normal app!
        with psycopg.connect(dsn, autocommit=False) as su:
            su.execute("DELETE FROM pgcage.phantom_logins")
            su.execute("SET LOCAL ROLE app_user")
            with pytest.raises(psycopg.Error, match="PHANTOM_GATE_UNAVAILABLE"):
                su.execute("UPDATE app.orders SET amount_cents = 999 WHERE id = 1")
            su.rollback()

        # 6. Security invariant: Dropped/recreated phantom login name (OID drift) raises PHANTOM_LOGIN_OID_DRIFT!
        with psycopg.connect(dsn, autocommit=False) as su:
            # Simulate OID drift by pointing phantom_logins.role_oid to a nonexistent OID while keeping rolname
            su.execute("UPDATE pgcage.phantom_logins SET role_oid = 999999999 WHERE rolname = %s", (ph_role,))
            su.execute(f"SET LOCAL ROLE {ph_role}")
            with pytest.raises(psycopg.Error, match="PHANTOM_LOGIN_OID_DRIFT"):
                su.execute("UPDATE app.orders SET status = 'oid_drift' WHERE id = 1")
            su.rollback()

        # Clean uninstall + verify default adaptive compile passes strict capture_manifest_v7 + check_manifest_v7!
        uninstall_v5(dsn, spec, drop_roles=True, force=True)
        with psycopg.connect(dsn) as c:
            pcat2 = introspect_phantom_tables(c, spec)
        comp_adapt = compile_spec(spec, phantom_catalog=pcat2)
        pw2 = LoginPasswords.generate(phantom_login_keys=("agent_a",))
        install_v5(dsn, comp_adapt, pw2)
        with psycopg.connect(dsn, autocommit=True) as su:
            su.execute(comp_adapt.phantom_s4_sql)
        aud_dsn2 = pg.dsn(comp_adapt.roles.auditor, pw2.auditor, "ph_compat_live")
        lock2 = capture_manifest_v7(aud_dsn2, spec)
        chk2 = check_manifest_v7(aud_dsn2, lock2, spec=spec)
        assert chk2.exit_code == 0, [(f.code, f.severity, f.message) for f in chk2.findings]
        uninstall_v5(dsn, spec, drop_roles=True, force=True)

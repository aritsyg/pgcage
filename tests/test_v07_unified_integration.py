"""Live PostgreSQL 18.7 unified integration & Stage 4 engine bug-fix proofs (`pgcage v0.7.0`).

Proves empirically:
1. Joint 3-breakthrough composition on ONE spec (`override_max` + `[delegation] enabled = true`
   + `[tables.<key>.journal]` commit-time bijection): full lifecycle from `pgcage try` X-ray and
   `Worst-Case Card`, to `delegate_v1` poisoned-ticket pinning, to commit-time mutual-FK bijection
   enforcement, owner tamper refusal, and `pgcage check` (`exit 0`).
2. Same-grant concurrent `submit_v1` vs `revoke_grant_v1` / `revoke_agent_grant_v1` serialization
   fix (closing the v0.6.0 race discovered by Sol's multi-seed WAL oracle): 30 barrier-synchronized
   concurrent races decoded in exact PostgreSQL LSN order through `CommitOrderOracle` with ZERO
   `INV6_ADMIT_AFTER_REVOKE` and ZERO `INV6_REVOKE_CASCADE_MISSED` violations.
"""

from __future__ import annotations

import concurrent.futures
import json
import threading
import tomllib
from pathlib import Path

import psycopg
import pytest

from pgcage.compiler import compile_spec, introspect_spec_tables
from pgcage.delegation import args_sha256_hex
from pgcage.installer import LoginPasswords, install_v5
from pgcage.leak_test import build_worst_case_card, read_live_tenant_limits, run_try
from pgcage.spec import load_preset, parse_spec_dict
from pgcage.tokens import new_token, token_sha256
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7
from pgcage.verifier import CommitOrderOracle, logical_verify_cluster, verify_spec

pytestmark = pytest.mark.needs_pg

ORG_ACME = "11111111-1111-1111-1111-111111111111"

UNIFIED_SPEC_TOML = """
spec = 1

[cage]
role_prefix = "uni"
tenancy = "column"
tenant_type = "uuid"

[delegation]
enabled = true
max_depth = 4
max_children_per_grant = 16

[tables.invoices]
schema = "billing"
table = "invoices"
owner = "billing_owner"
tenant = "org_id"
key = ["org_id", "id"]

[tables.invoices.columns]
org_id = "plain"
id = "plain"
total_cents = "plain"
refunded_cents = "plain"
status = "plain"

[tables.invoices.readers.get_invoice]
mode = "get"

[tables.invoices.journal]
schema = "ledger"
table = "refund_postings"
owner = "journal_owner"
action_uid_col = "action_uid"
tenant_col = "tenant_id"
subject_key_col = "subject_key"
amount_col = "amount_cents"
claim_generation_col = "claim_generation"
provider_ref_col = "provider_ref"

[pools.money_out]
kind = "outbox"
unit = "cents"
window = "24h"
cap = 50000
count = 20
override_max = 100000

[verbs.refund_invoice]
kind = "outbox"
table = "invoices"
pool = "money_out"
amount_arg = "amount_cents"
requires_projection = true

[verbs.refund_invoice.require.status]
in = ["paid", "partially_refunded"]

[verbs.refund_invoice.approval]
mode = "threshold"
auto_max = 5000
max_single = 20000
ttl = "15m"

[verbs.refund_invoice.args.amount_cents]
type = "int"
min = 1
max = 20000

[verbs.refund_invoice.args.reason]
type = "text"
max_len = 120

[projectors.projector_app]
bindings = ["invoices"]
"""


def test_v07_joint_composition_delegation_bijection_and_override_max() -> None:
    """All three Stage 3 breakthroughs operating together in one live PostgreSQL 18.7 installation."""
    spec = parse_spec_dict(tomllib.loads(UNIFIED_SPEC_TOML))
    with logical_verify_cluster() as cl:
        with psycopg.connect(cl.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE unidb")
            for role in ("billing_owner", "journal_owner", "projector_app"):
                c.execute(f"CREATE ROLE {role} LOGIN PASSWORD '{role}_pw'")
        admin_dsn = cl.dsn(dbname="unidb")
        with psycopg.connect(admin_dsn, autocommit=True) as c:
            c.execute("CREATE SCHEMA billing AUTHORIZATION billing_owner")
            # W2: the journal lives in a schema owned by the journal owner (a bound-table owner or projector owning
            # the journal's schema could DROP the journal out from under the commit-time bijection).
            c.execute("CREATE SCHEMA ledger AUTHORIZATION journal_owner")
            c.execute("GRANT USAGE ON SCHEMA billing TO projector_app")
            c.execute("GRANT USAGE ON SCHEMA ledger TO projector_app")
            c.execute(
                f"""
                CREATE TABLE billing.invoices (
                  org_id uuid NOT NULL,
                  id bigint NOT NULL,
                  total_cents bigint NOT NULL,
                  refunded_cents bigint NOT NULL DEFAULT 0,
                  status text NOT NULL,
                  PRIMARY KEY (org_id, id)
                );
                ALTER TABLE billing.invoices OWNER TO billing_owner;
                INSERT INTO billing.invoices (org_id, id, total_cents, refunded_cents, status)
                VALUES ('{ORG_ACME}', 1001, 20000, 0, 'paid'),
                       ('{ORG_ACME}', 1002, 20000, 0, 'paid');

                CREATE TABLE ledger.refund_postings (
                  action_uid uuid PRIMARY KEY,
                  tenant_id text COLLATE "C" NOT NULL,
                  subject_key text COLLATE "C" NOT NULL,
                  amount_cents bigint NOT NULL,
                  claim_generation integer NOT NULL,
                  provider_ref text COLLATE "C" NOT NULL
                );
                ALTER TABLE ledger.refund_postings OWNER TO journal_owner;
                GRANT INSERT, SELECT ON ledger.refund_postings TO projector_app;
                """
            )

        # 1. Read-only `pgcage try` X-ray on the live schema before install (xid_assigned = false)
        xray = run_try(admin_dsn, rehearse_mode=False)
        assert xray["transaction"]["xid_assigned"] is False

        # 2. Compile & install unified spec (override_max + delegation + commit-time bijection!)
        pw = LoginPasswords.generate()
        tinfo = introspect_spec_tables(admin_dsn, spec)
        comp = compile_spec(spec, table_info=tinfo)
        install_v5(admin_dsn, comp, passwords=pw)

        lock = capture_manifest_v7(cl.dsn(comp.roles.auditor, pw.auditor, "unidb"), spec)
        chk0 = check_manifest_v7(cl.dsn(comp.roles.auditor, pw.auditor, "unidb"), lock, spec=spec)
        assert chk0.status == "PASS" and chk0.exit_code == 0, [f.__dict__ for f in chk0.findings]

        # 3. `override_max` enforced in SQL (100001 -> 22023; 80000 -> OK) + Worst-Case Card sees live 80000!
        with psycopg.connect(cl.dsn(comp.roles.admin, pw.admin, "unidb"), autocommit=True) as adc:
            with pytest.raises(psycopg.errors.InvalidParameterValue, match="OVERRIDE_MAX"):
                adc.execute(
                    "SELECT pgcage_api.set_tenant_limits_v1(%s, 'money_out', 100001, NULL, false, 'too_high', false)",
                    (ORG_ACME,),
                )
            adc.execute(
                "SELECT pgcage_api.set_tenant_limits_v1(%s, 'money_out', 80000, NULL, false, 'within_max', false)",
                (ORG_ACME,),
            )
        live_limits = read_live_tenant_limits(cl.dsn(comp.roles.auditor, pw.auditor, "unidb"))
        card = build_worst_case_card(spec, table_info=tinfo, tenant=ORG_ACME, tenant_limits=live_limits)
        money_pool = next(m for m in card["money_out"] if m["pool"] == "money_out")
        assert money_pool["effective_cap_units"] == 80000
        assert money_pool["override_max"] == 100000

        # 4. Mint delegable root grant -> delegate one-shot exact-intent child key -> poisoned-ticket blocked!
        tok_root = new_token()
        tok_child = new_token()
        with psycopg.connect(cl.dsn(comp.roles.agent_issuer, pw.agent_issuer, "unidb"), autocommit=True) as ic:
            ic.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'orch', ARRAY['verb:refund_invoice','read:get_invoice'], 600, %s::pg_catalog.jsonb, NULL, 'root', true, 4)",
                (token_sha256(tok_root), ORG_ACME, json.dumps({"money_out": 10000})),
            )
        exact_args = {"amount_cents": 3000, "reason": "damaged item"}
        args_pin = args_sha256_hex(spec, "refund_invoice", exact_args)
        with psycopg.connect(cl.dsn(comp.roles.exec, pw.exec, "unidb"), autocommit=True) as ec:
            # Opus B2: table-bound args_sha256 WITHOUT a subject pin MUST be refused (22023)!
            with pytest.raises(psycopg.errors.InvalidParameterValue, match="args_pin_requires_subject"):
                ec.execute(
                    "SELECT pgcage_api.delegate_v1(%s, %s, %s::pg_catalog.jsonb)",
                    (
                        tok_root,
                        token_sha256(new_token()),
                        json.dumps({
                            "scopes": ["verb:refund_invoice"],
                            "args_sha256": args_pin,
                        }),
                    ),
                )
            # Proper exact-intent delegation pins BOTH subject row AND canonical args!
            ec.execute(
                "SELECT pgcage_api.delegate_v1(%s, %s, %s::pg_catalog.jsonb)",
                (
                    tok_root,
                    token_sha256(tok_child),
                    json.dumps({
                        "scopes": ["verb:refund_invoice"],
                        "max_uses": 1,
                        "verb": "refund_invoice",
                        "subject": {"id": "1001"},
                        "args_sha256": args_pin,
                        "pool_caps": {"money_out": 3000},
                        "label": "ticket-reader",
                    }),
                ),
            )
            # Prompt-injected attempt on a DIFFERENT invoice 1002 -> CAP_SUBJECT_PINNED!
            with pytest.raises(psycopg.Error) as exc_subj:
                ec.execute(
                    "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_other_001', %s::pg_catalog.jsonb)",
                    (tok_child, json.dumps({"subject": {"id": "1002"}, "args": exact_args})),
                )
            assert exc_subj.value.sqlstate == "P0403" and "CAP_SUBJECT_PINNED" in str(exc_subj.value)
            # Prompt-injected attempt for $50 on invoice 1001 -> CAP_ARGS_PINNED!
            with pytest.raises(psycopg.Error) as exc_pin:
                ec.execute(
                    "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_bad_0001', %s::pg_catalog.jsonb)",
                    (tok_child, json.dumps({"subject": {"id": "1001"}, "args": {"amount_cents": 5000, "reason": "damaged item"}})),
                )
            assert exc_pin.value.sqlstate == "P0403", f"got {exc_pin.value.sqlstate}: {exc_pin.value}"
            # Valid pinned $30 refund -> APPROVED!
            sub = ec.execute(
                "SELECT pgcage_api.submit_v1(%s, 'refund_invoice', 'op_ok_0001', %s::pg_catalog.jsonb)",
                (tok_child, json.dumps({"subject": {"id": "1001"}, "args": exact_args})),
            ).fetchone()[0]
            assert sub["status"] == "APPROVED"

        # 5. Claim -> orphan receipt fails at COMMIT (23503) -> atomic receipt + journal pair COMMITs cleanly!
        with psycopg.connect(cl.dsn(comp.roles.worker, pw.worker, "unidb"), autocommit=True) as wc:
            claim = wc.execute("SELECT pgcage_api.claim_v1('refund_invoice', 60)").fetchone()[0]
        uid, gen = claim["action_uid"], int(claim["claim_generation"])
        subj = claim["subject_key"]

        # Orphan receipt without journal posting MUST fail at COMMIT with 23503!
        with psycopg.connect(cl.dsn("projector_app", "projector_app_pw", "unidb"), autocommit=False) as pc:
            pc.execute("SELECT pgcage_api.record_projection_v1(%s::uuid, %s::int4, 'prov_uni_1')", (uid, gen))
            with pytest.raises(psycopg.errors.ForeignKeyViolation):
                pc.commit()
            pc.rollback()

        # Exact matching receipt + journal posting commits cleanly!
        with psycopg.connect(cl.dsn("projector_app", "projector_app_pw", "unidb"), autocommit=False) as pc:
            rec = pc.execute("SELECT pgcage_api.record_projection_v1(%s::uuid, %s::int4, 'prov_uni_1')", (uid, gen)).fetchone()[0]
            assert rec["status"] == "RECORDED"
            pc.execute(
                "INSERT INTO ledger.refund_postings (action_uid, tenant_id, subject_key, amount_cents, claim_generation, provider_ref) "
                "VALUES (%s::uuid, %s, %s, %s, %s, %s)",
                (uid, ORG_ACME, subj, 3000, gen, "prov_uni_1"),
            )
            pc.commit()

        # Post-commit tamper by journal_owner MUST fail with 23503!
        with psycopg.connect(cl.dsn("journal_owner", "journal_owner_pw", "unidb"), autocommit=True) as jc:
            with pytest.raises(psycopg.errors.ForeignKeyViolation):
                jc.execute("UPDATE ledger.refund_postings SET amount_cents = 1 WHERE action_uid = %s::uuid", (uid,))

        with psycopg.connect(cl.dsn(comp.roles.worker, pw.worker, "unidb"), autocommit=True) as wc:
            assert wc.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s::int4, 'prov_uni_1')", (uid, gen)).fetchone()[0] is True

        # Lock captured BEFORE the raised 80000 override detects RAISED_TENANT_LIMIT_DRIFT; re-locking passes!
        chk_drift = check_manifest_v7(cl.dsn(comp.roles.auditor, pw.auditor, "unidb"), lock, spec=spec)
        assert any(f.code == "RAISED_TENANT_LIMIT_DRIFT" for f in chk_drift.findings)
        lock2 = capture_manifest_v7(cl.dsn(comp.roles.auditor, pw.auditor, "unidb"), spec)
        chk1 = check_manifest_v7(cl.dsn(comp.roles.auditor, pw.auditor, "unidb"), lock2, spec=spec)
        assert chk1.status == "PASS" and chk1.exit_code == 0, [f.__dict__ for f in chk1.findings]

        # Sol B3: deleting an ancestor edge from pgcage.grant_lineage fails BOTH runtime auth (28000) AND pgcage check!
        tok_child2 = new_token()
        with psycopg.connect(cl.dsn(comp.roles.exec, pw.exec, "unidb"), autocommit=True) as ec:
            ec.execute(
                "SELECT pgcage_api.delegate_v1(%s, %s, %s::pg_catalog.jsonb)",
                (tok_root, token_sha256(tok_child2), json.dumps({"scopes": ["read:get_invoice", "verb:refund_invoice"], "label": "c2"})),
            )
            assert ec.execute("SELECT agent_api.describe_v1(%s)", (tok_child2,)).fetchone()[0]["wire_version"] == 1
        with psycopg.connect(admin_dsn, autocommit=True) as sc:
            sc.execute(
                "DELETE FROM pgcage.grant_lineage WHERE descendant_sha256 = %s AND depth_offset = 1",
                (token_sha256(tok_child2),),
            )
        with psycopg.connect(cl.dsn(comp.roles.exec, pw.exec, "unidb"), autocommit=True) as ec:
            with pytest.raises(psycopg.Error) as exc_inc:
                ec.execute("SELECT agent_api.describe_v1(%s)", (tok_child2,))
            assert exc_inc.value.sqlstate == "28000"
        chk_lin = check_manifest_v7(cl.dsn(comp.roles.auditor, pw.auditor, "unidb"), lock2, spec=spec)
        assert chk_lin.status == "FAIL" and any("bad_lineage_closure" in f.code.lower() or "bad_lineage_closure" in f.message.lower() for f in chk_lin.findings), [f.__dict__ for f in chk_lin.findings]
        # Restore lineage edge, then verify Sol B4 (unrelated non-superuser SET + ALTER ROLE SET replica)!
        with psycopg.connect(admin_dsn, autocommit=True) as sc:
            sc.execute(
                "INSERT INTO pgcage.grant_lineage (descendant_sha256, ancestor_sha256, depth_offset) VALUES (%s, %s, 1)",
                (token_sha256(tok_child2), token_sha256(tok_root)),
            )
            sc.execute("CREATE ROLE rogue_app LOGIN PASSWORD 'rogue_pw'")
            sc.execute("GRANT SET ON PARAMETER session_replication_role TO rogue_app")
        chk_srr1 = check_manifest_v7(cl.dsn(comp.roles.auditor, pw.auditor, "unidb"), lock2, spec=spec)
        assert any(f.code == "SESSION_REPLICATION_ROLE_GRANTED" and "rogue_app" in f.message for f in chk_srr1.findings)
        with psycopg.connect(admin_dsn, autocommit=True) as sc:
            sc.execute("REVOKE SET ON PARAMETER session_replication_role FROM rogue_app")
            sc.execute("ALTER ROLE rogue_app SET session_replication_role = 'replica'")
        chk_srr2 = check_manifest_v7(cl.dsn(comp.roles.auditor, pw.auditor, "unidb"), lock2, spec=spec)
        assert any(f.code == "SESSION_REPLICATION_ROLE_GRANTED" and "rogue_app" in f.message for f in chk_srr2.findings)
        with psycopg.connect(admin_dsn, autocommit=True) as sc:
            sc.execute("ALTER ROLE rogue_app RESET session_replication_role")
            sc.execute("DROP ROLE rogue_app")
        # Opus describe_v1 liveness: revoking root invalidates child's describe_v1 immediately!
        with psycopg.connect(cl.dsn(comp.roles.agent_issuer, pw.agent_issuer, "unidb"), autocommit=True) as ic:
            assert ic.execute("SELECT pgcage_api.revoke_agent_grant_v1(%s)", (token_sha256(tok_root),)).fetchone()[0] is True
        with psycopg.connect(cl.dsn(comp.roles.exec, pw.exec, "unidb"), autocommit=True) as ec:
            with pytest.raises(psycopg.Error) as exc_desc:
                ec.execute("SELECT agent_api.describe_v1(%s)", (tok_child2,))
            assert exc_desc.value.sqlstate == "28000"


def test_v07_audit_hardening_delegation_verify_override_max() -> None:
    """Proves verify --self-test on unified delegation + journal + tight override_max kills 10/10 mutants."""
    uni_dict = tomllib.loads(UNIFIED_SPEC_TOML)
    uni_dict["tables"]["invoices"]["journal"]["schema"] = "postings"
    uni_dict["pools"]["money_out"]["override_max"] = 1000  # tight ceiling forces verifier headroom clamping!
    uni_dict["pools"]["money_out"]["cap"] = 1000
    uni_dict["verbs"]["refund_invoice"]["approval"]["auto_max"] = 200
    uni_dict["verbs"]["refund_invoice"]["approval"]["max_single"] = 500
    uni_dict["verbs"]["refund_invoice"]["args"]["amount_cents"]["max"] = 500
    uni_spec = parse_spec_dict(uni_dict)
    rep = verify_spec(uni_spec, seed=42, self_test=True)
    assert rep["passed"] is True, rep
    assert rep["self_test"]["killed"] == rep["self_test"]["tested"] == 10, rep["self_test"]


def test_v07_same_grant_concurrent_submit_and_revoke_strictly_serialized_in_wal() -> None:
    """Regression proof for the v0.6.0 same-grant submit/revoke race discovered by Sol's WAL oracle."""
    spec = load_preset("external_actions")
    with logical_verify_cluster() as cl:
        with psycopg.connect(cl.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("CREATE DATABASE racedb")
        admin_dsn = cl.dsn(dbname="racedb")
        pw = LoginPasswords.generate()
        comp = compile_spec(spec)
        install_v5(admin_dsn, comp, passwords=pw)

        slot = "pgc_rev_race_slot"
        with psycopg.connect(admin_dsn, autocommit=True) as c:
            for tbl in ("pgcage.grants", "pgcage.actions", "pgcage.action_events", "pgcage.projection_receipts", "pgcage.tenant_limits"):
                c.execute(f"ALTER TABLE {tbl} REPLICA IDENTITY FULL")
            c.execute("SELECT pg_create_logical_replication_slot(%s, 'test_decoding')", (slot,))

        oracle = CommitOrderOracle(spec)
        admitted_then_canceled = 0
        rejected_revoked = 0

        try:
            with psycopg.connect(cl.dsn(comp.roles.admin, pw.admin, "racedb"), autocommit=True) as adc:
                adc.execute("SELECT pgcage_api.set_tenant_limits_v1(NULL, 'deploys', NULL, 100, false, 'race_cap', false)")
            for round_i in range(30):
                tok = new_token()
                tsha = token_sha256(tok)
                with psycopg.connect(cl.dsn(comp.roles.agent_issuer, pw.agent_issuer, "racedb"), autocommit=True) as ic:
                    ic.execute(
                        "SELECT pgcage_api.mint_agent_grant_v1(%s, NULL, %s, ARRAY['verb:trigger_prod_deploy'], 600, NULL, NULL, %s)",
                        (tsha, f"bot_{round_i}", f"r_{round_i}"),
                    )
                barrier = threading.Barrier(2)
                use_admin = (round_i % 2 == 0)

                def _do_submit() -> str:
                    with psycopg.connect(cl.dsn(comp.roles.exec, pw.exec, "racedb"), autocommit=True) as ec:
                        barrier.wait(timeout=5.0)
                        try:
                            ec.execute(
                                "SELECT pgcage_api.submit_v1(%s, 'trigger_prod_deploy', %s, %s::pg_catalog.jsonb)",
                                (tok, f"op_race_{round_i:04d}", json.dumps({"args": {"service": "api", "git_sha": "abcdef1"}})),
                            )
                            return "ADMITTED"
                        except psycopg.Error as exc:
                            return f"ERR:{exc.sqlstate}"

                def _do_revoke() -> bool:
                    role_name = comp.roles.admin if use_admin else comp.roles.agent_issuer
                    role_pw = pw.admin if use_admin else pw.agent_issuer
                    with psycopg.connect(cl.dsn(role_name, role_pw, "racedb"), autocommit=True) as rc:
                        barrier.wait(timeout=5.0)
                        if use_admin:
                            return bool(rc.execute("SELECT pgcage_api.revoke_grant_v1(%s, 'race')", (tsha,)).fetchone()[0])
                        return bool(rc.execute("SELECT pgcage_api.revoke_agent_grant_v1(%s)", (tsha,)).fetchone()[0])

                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    fs = pool.submit(_do_submit)
                    fr = pool.submit(_do_revoke)
                    sub_res = fs.result()
                    rev_res = fr.result()
                assert rev_res is True
                if sub_res == "ADMITTED":
                    admitted_then_canceled += 1
                else:
                    assert sub_res == "ERR:28000", sub_res
                    rejected_revoked += 1

            with psycopg.connect(admin_dsn, autocommit=True) as c:
                rows = c.execute("SELECT lsn::text, xid::text, data FROM pg_logical_slot_get_changes(%s, NULL, NULL)", (slot,)).fetchall()
                # Confirm zero live uncancelled actions remain for ANY revoked grant!
                live_stragglers = c.execute(
                    "SELECT count(*) FROM pgcage.actions WHERE status IN ('AWAITING_APPROVAL', 'APPROVED')"
                ).fetchone()[0]
            oracle.ingest_wal_changes([(r[0], int(r[1]), r[2]) for r in rows])

            assert live_stragglers == 0
            assert oracle.violations == [], [v.to_dict() for v in oracle.violations]
            assert admitted_then_canceled + rejected_revoked == 30
        finally:
            try:
                with psycopg.connect(admin_dsn, autocommit=True) as c:
                    c.execute("SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = %s", (slot,))
            except Exception:
                pass

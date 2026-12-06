"""Stage 3 falsification gates on a disposable PostgreSQL 18.7 cluster."""

from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from pathlib import Path
from uuid import UUID

import psycopg
import pytest
from psycopg import sql

from pgcage.compiler import compile_spec, introspect_spec_tables, journal_constraint_names
from pgcage.installer import LoginPasswords, install_v5, uninstall_v5
from pgcage.spec import (
    JOURNAL_EVIDENCE, SpecError, load_preset, parse_canonical_spec, parse_spec_dict, preset_toml_text,
)
from pgcage.tokens import new_token, token_sha256
from pgcage.verifier import _bootstrap_spec_tables, _sample_args, logical_verify_cluster, verify_spec


JOURNAL_TOML = """
[tables.invoices.journal]
schema = "postings"
table = "Charge:Journal"
owner = "posting_owner"
action_uid_col = "action id"
tenant_col = "tenant"
amount_col = "minor_units"
provider_ref_col = "provider:ref"
"""
SPEC_TEXT = preset_toml_text("saas_support").replace(
    '[projectors.billing_owner]\nbindings = ["invoices"]',
    '[projectors.billing_owner]\nbindings = ["accounts", "invoices"]',
) + JOURNAL_TOML
ORPHAN_UID = "22222222-2222-2222-2222-222222222222"


@pytest.fixture
def spec():
    return parse_spec_dict(tomllib.loads(SPEC_TEXT))


@pytest.fixture
def installed(spec):
    with logical_verify_cluster() as cluster:
        dsn = cluster.dsn(dbname="postgres")
        app_password = "fixture-projector"
        owner_password = "fixture-journal-owner"
        with psycopg.connect(dsn, autocommit=True) as conn:
            assert conn.execute("SHOW server_version_num").fetchone()[0] == "180007"
            subjects = _bootstrap_spec_tables(conn, spec)
            conn.execute('ALTER TABLE postings."Charge:Journal" ALTER COLUMN minor_units TYPE integer')
            conn.execute('ALTER TABLE postings."Charge:Journal" ALTER COLUMN tenant TYPE text COLLATE "POSIX"')
            conn.execute("ALTER ROLE billing_owner LOGIN PASSWORD 'fixture-projector'")
            conn.execute("ALTER ROLE posting_owner LOGIN PASSWORD 'fixture-journal-owner'")
        comp = compile_spec(spec, table_info=introspect_spec_tables(dsn, spec))
        pw = LoginPasswords.generate()
        install_v5(dsn, comp, pw)
        yield cluster, spec, subjects, comp.roles, pw, app_password, owner_password


def _dsn(cluster, role="postgres", password=None, *, dbname="postgres"):
    return cluster.dsn(role, password, dbname)


def _make_claim(installed, verb_name, operation):
    cluster, spec, subjects, roles, pw, _, _ = installed
    verb = spec.verbs[verb_name]
    tenant = "11111111-1111-1111-1111-111111111111"
    token = new_token()
    with psycopg.connect(_dsn(cluster, roles.agent_issuer, pw.agent_issuer), autocommit=True) as issuer:
        issuer.execute(
            "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'fixture_bot', %s, 600, NULL, 'fixture_user', 'test')",
            (token_sha256(token), tenant, [verb.agent_scope]),
        )
    with psycopg.connect(_dsn(cluster, roles.exec, pw.exec), autocommit=True) as agent:
        request = json.dumps({
            "subject": subjects[verb.table_key]["primary_subject"],
            "args": _sample_args(verb, amount_override=100),
        })
        action = agent.execute(
            "SELECT pgcage_api.submit_v1(%s, %s, %s, %s::jsonb)",
            (token, verb_name, operation, request),
        ).fetchone()[0]
    assert action["status"] == "APPROVED", action
    with psycopg.connect(_dsn(cluster, roles.worker, pw.worker), autocommit=True) as worker:
        claim = worker.execute("SELECT pgcage_api.claim_v1(%s, 60)", (verb_name,)).fetchone()[0]
    assert claim["action_uid"] == action["action_uid"]
    return claim


def _evidence(conn, claim):
    return conn.execute("SELECT pgcage_api.projection_tuple_v1(%s::uuid)", (claim["action_uid"],)).fetchone()[0]


def _receipt(conn, claim, provider_ref):
    return conn.execute(
        "SELECT pgcage_api.record_projection_v1(%s::uuid, %s::integer, %s)",
        (claim["action_uid"], claim["claim_generation"], provider_ref),
    ).fetchone()[0]


def _posting(conn, spec, evidence, **overrides):
    journal = spec.journal_binding[1]
    row = {**evidence, **overrides}
    conn.execute(
        sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
            sql.Identifier(journal.schema, journal.table),
            sql.SQL(", ").join(map(sql.Identifier, journal.columns)),
            sql.SQL(", ").join(sql.Placeholder() for _ in journal.columns),
        ),
        [row[col] for col in JOURNAL_EVIDENCE],
    )


def _assert_commit_fk_violation(conn):
    with pytest.raises(psycopg.errors.ForeignKeyViolation) as exc:
        conn.commit()
    assert exc.value.sqlstate == "23503"


def _record_pair(installed, operation, *, posting_first):
    cluster, spec, _, _, _, app_password, _ = installed
    claim = _make_claim(installed, "refund_invoice", operation)
    with psycopg.connect(_dsn(cluster, "billing_owner", app_password)) as projector:
        evidence = _evidence(projector, claim)
        if posting_first:
            _posting(projector, spec, evidence, provider_ref=operation)
        assert _receipt(projector, claim, operation)["status"] == "RECORDED"
        if not posting_first:
            _posting(projector, spec, evidence, provider_ref=operation)
        projector.commit()
    return claim


def _cli(cluster, *args, expected=0):
    executable = Path(sys.executable).with_name("pgcage")
    run = subprocess.run([str(executable), *args], capture_output=True, text=True, env=cluster.pg_env)
    assert run.returncode == expected, (run.returncode, run.stdout, run.stderr)
    return run.stdout + run.stderr


def test_journal_grammar_and_catalog_rejections(installed):
    cluster, spec, _, _, _, _, _ = installed
    assert parse_canonical_spec(spec.to_canonical()) == spec
    raw = tomllib.loads(SPEC_TEXT)
    raw["tables"]["accounts"]["journal"] = dict(raw["tables"]["invoices"]["journal"], table="other")
    with pytest.raises(SpecError, match="at most one journaled binding"):
        parse_spec_dict(raw)
    cases = (
        ('ALTER COLUMN minor_units TYPE numeric', "minor_units"),
        ('ALTER COLUMN minor_units TYPE double precision', "minor_units"),
        ('ALTER COLUMN claim_generation TYPE bigint', "claim_generation"),
        ('ALTER COLUMN tenant DROP NOT NULL', "tenant"),
        ('ALTER COLUMN tenant TYPE text COLLATE "default"', "tenant"),
        ('ALTER COLUMN tenant TYPE text COLLATE postings.case_insensitive', "tenant"),
        ('OWNER TO billing_owner', "owned by posting_owner"),
    )
    dsn = _dsn(cluster)
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("CREATE COLLATION postings.case_insensitive (provider=icu, locale='und-u-ks-level2', deterministic=false)")
        # Use a second no-data table so the installed FKs cannot veto the catalog changes themselves.
        for ddl, witness in cases:
            conn.execute('CREATE TABLE postings.candidate (LIKE postings."Charge:Journal")')
            conn.execute("ALTER TABLE postings.candidate OWNER TO posting_owner")
            conn.execute("ALTER TABLE postings.candidate " + ddl)
            candidate = parse_spec_dict(tomllib.loads(SPEC_TEXT.replace('table = "Charge:Journal"', 'table = "candidate"')))
            with pytest.raises(SpecError, match=witness):
                introspect_spec_tables(dsn, candidate)
            conn.execute("DROP TABLE postings.candidate")


def test_g31_commit_refusals_matching_orders_and_unenrolled_sibling(installed):
    cluster, spec, _, _, _, app_password, owner_password = installed
    projector_dsn = _dsn(cluster, "billing_owner", app_password)
    owner_dsn = _dsn(cluster, "posting_owner", owner_password)
    claim = _make_claim(installed, "refund_invoice", "receipt_only")
    with psycopg.connect(projector_dsn) as projector:
        assert _receipt(projector, claim, "receipt_only")["status"] == "RECORDED"
        _assert_commit_fk_violation(projector)

    with psycopg.connect(owner_dsn) as owner:
        _posting(owner, spec, {
            "action_uid": ORPHAN_UID, "tenant_id": "tenant", "subject_key": "subject",
            "amount": 100, "claim_generation": 1, "provider_ref": "posting_only",
        })
        _assert_commit_fk_violation(owner)

    for field, wrong in (
        ("amount", 101),
        ("tenant_id", "wrong-tenant"),
        ("provider_ref", "wrong-reference"),
        ("subject_key", "wrong-subject"),
        ("claim_generation", 2),
    ):
        claim = _make_claim(installed, "refund_invoice", f"mismatch_{field}")
        with psycopg.connect(projector_dsn) as projector:
            evidence = {**_evidence(projector, claim), "provider_ref": "expected"}
            assert _receipt(projector, claim, "expected")["status"] == "RECORDED"
            _posting(projector, spec, evidence, **{field: wrong})
            _assert_commit_fk_violation(projector)

    pairs = [_record_pair(installed, f"matching_{i}", posting_first=bool(i)) for i in range(2)]
    sibling = _make_claim(installed, "send_customer_email", "unenrolled_sibling")
    with psycopg.connect(projector_dsn) as projector:
        assert _receipt(projector, sibling, "sibling")["status"] == "RECORDED"
        projector.commit()
    with psycopg.connect(_dsn(cluster)) as admin:
        postings = admin.execute('SELECT "action id" FROM postings."Charge:Journal"').fetchall()
        assert {r[0] for r in postings} == {UUID(c["action_uid"]) for c in pairs}
        assert admin.execute(
            "SELECT binding, journal_action_uid FROM pgcage.projection_receipts WHERE action_uid = %s",
            (sibling["action_uid"],),
        ).fetchone() == ("accounts", None)


def test_g32_owner_tamper_rolls_back(installed):
    cluster, _, _, _, _, _, owner_password = installed
    _record_pair(installed, "owner_tamper", posting_first=False)
    with psycopg.connect(_dsn(cluster, "posting_owner", owner_password)) as owner:
        assert owner.execute('UPDATE postings."Charge:Journal" SET minor_units = minor_units + 1').rowcount == 1
        _assert_commit_fk_violation(owner)
        assert owner.execute('DELETE FROM postings."Charge:Journal"').rowcount == 1
        _assert_commit_fk_violation(owner)
        assert owner.execute('SELECT minor_units FROM postings."Charge:Journal"').fetchall() == [(100,)]


def test_g33_check_catches_replication_role_and_unenforced_fk(installed, tmp_path):
    cluster, _, _, roles, pw, _, owner_password = installed
    spec_path, lock_path = tmp_path / "cage.toml", tmp_path / "cage.lock.json"
    spec_path.write_text(SPEC_TEXT)
    auditor = _dsn(cluster, roles.auditor, pw.auditor)
    _cli(cluster, "lock", "--dsn", auditor, "--spec", str(spec_path), "--output", str(lock_path))
    _cli(cluster, "check", "--dsn", auditor, "--lock", str(lock_path))
    with psycopg.connect(_dsn(cluster), autocommit=True) as admin:
        admin.execute("GRANT SET ON PARAMETER session_replication_role TO billing_owner")
        assert "SESSION_REPLICATION_ROLE_GRANTED" in _cli(
            cluster, "check", "--dsn", auditor, "--lock", str(lock_path), expected=1,
        )
        assert "SESSION_REPLICATION_ROLE_GRANTED" in _cli(
            cluster, "lock", "--dsn", auditor, "--spec", str(spec_path), "--output", str(lock_path), expected=1,
        )
        admin.execute("REVOKE SET ON PARAMETER session_replication_role FROM billing_owner")
        # Also test a role reachable through SET ROLE even though its privileges are not inherited.
        admin.execute("CREATE ROLE verifier_parameter_role NOLOGIN")
        admin.execute("GRANT SET ON PARAMETER session_replication_role TO verifier_parameter_role")
        admin.execute("GRANT verifier_parameter_role TO posting_owner WITH INHERIT FALSE, SET TRUE")
        assert "SESSION_REPLICATION_ROLE_GRANTED" in _cli(
            cluster, "check", "--dsn", auditor, "--lock", str(lock_path), expected=1,
        )
        admin.execute("REVOKE verifier_parameter_role FROM posting_owner")
        # Sol B4: check catches ANY non-superuser role holding SET on session_replication_role!
        assert "SESSION_REPLICATION_ROLE_GRANTED" in _cli(
            cluster, "check", "--dsn", auditor, "--lock", str(lock_path), expected=1,
        )
        admin.execute("REVOKE SET ON PARAMETER session_replication_role FROM verifier_parameter_role")
        admin.execute("DROP ROLE verifier_parameter_role")
    _cli(cluster, "check", "--dsn", auditor, "--lock", str(lock_path))
    with psycopg.connect(_dsn(cluster, "posting_owner", owner_password), autocommit=True) as owner:
        owner.execute(sql.SQL('ALTER TABLE postings."Charge:Journal" ALTER CONSTRAINT {} NOT ENFORCED').format(
            sql.Identifier(journal_constraint_names("invoices")[1]),
        ))
    assert "BIJECTION_FK_NOT_ENFORCED" in _cli(
        cluster, "check", "--dsn", auditor, "--lock", str(lock_path), expected=1,
    )
    assert "BIJECTION_FK_NOT_ENFORCED" in _cli(
        cluster, "lock", "--dsn", auditor, "--spec", str(spec_path), "--output", str(lock_path), expected=1,
    )


def test_g34_dump_restore_disarm_lock_check_and_uninstall(installed, tmp_path):
    cluster, spec, _, roles, pw, _, _ = installed
    _record_pair(installed, "dump_receipt_first", posting_first=False)
    _record_pair(installed, "dump_posting_first", posting_first=True)
    archive, spec_path, lock_path = (tmp_path / name for name in ("cage.dump", "cage.toml", "restored.lock.json"))
    spec_path.write_text(SPEC_TEXT)
    src, dest = _dsn(cluster), _dsn(cluster, dbname="spike_restore")
    subprocess.run(
        [str(cluster.pg_bin / "pg_dump"), "-Fc", "--dbname", src, "--file", str(archive)],
        env=cluster.pg_env, capture_output=True, text=True, check=True,
    )
    with psycopg.connect(src, autocommit=True) as admin:
        admin.execute("CREATE DATABASE spike_restore TEMPLATE template0")
    subprocess.run(
        [str(cluster.pg_bin / "pg_restore"), "--exit-on-error", "--dbname", dest, str(archive)],
        env=cluster.pg_env, capture_output=True, text=True, check=True,
    )
    fks = journal_constraint_names("invoices")[:2]
    with psycopg.connect(dest) as admin:
        restored = admin.execute(
            """
            SELECT conname, convalidated, conenforced, confmatchtype, condeferrable, condeferred
            FROM pg_constraint WHERE conname = ANY (%s) ORDER BY conname
            """,
            (list(fks),),
        ).fetchall()
        assert restored == [(name, True, True, "f", True, True) for name in sorted(fks)]
        assert admin.execute('SELECT count(*) FROM postings."Charge:Journal"').fetchone() == (2,)
        assert admin.execute("SELECT count(*) FROM pgcage.projection_receipts").fetchone() == (2,)
        assert admin.execute("""
            SELECT tgrelid::regclass::text, tgname FROM pg_trigger
            WHERE NOT tgisinternal AND tgrelid IN
                ('pgcage.projection_receipts'::regclass, 'postings."Charge:Journal"'::regclass)
            ORDER BY 1, 2
        """).fetchall() == [("pgcage.projection_receipts", "pgcage_verify_receipt_durability")]
    _cli(cluster, "disarm", "--dsn", dest, "--spec", str(spec_path), "--apply")
    auditor = _dsn(cluster, roles.auditor, pw.auditor, dbname="spike_restore")
    _cli(cluster, "lock", "--dsn", auditor, "--spec", str(spec_path), "--output", str(lock_path))
    _cli(cluster, "check", "--dsn", auditor, "--lock", str(lock_path))
    (tmp_path / "restore-evidence.json").write_text(json.dumps({
        "archive_bytes": archive.stat().st_size, "constraints": restored,
        "postings": 2, "receipts": 2, "user_triggers": 0,
    }))
    uninstall_v5(dest, spec, force=True)
    with psycopg.connect(dest) as admin:
        assert admin.execute('SELECT count(*) FROM postings."Charge:Journal"').fetchone() == (2,)
        assert admin.execute("SELECT count(*) FROM pg_constraint WHERE conname = ANY (%s)", (list(fks),)).fetchone() == (0,)
        assert not admin.execute("""
            SELECT has_any_column_privilege(%s, 'postings."Charge:Journal"', 'REFERENCES')
        """, (roles.owner,)).fetchone()[0]


@pytest.mark.parametrize("journaled", [False, True], ids=["saas_support", "journaled"])
def test_g35_five_seed_verification_and_mutants(spec, journaled, tmp_path):
    report = verify_spec(spec if journaled else load_preset("saas_support"), seeds=5, self_test=True)
    (tmp_path / "verify-evidence.json").write_text(json.dumps(report, indent=2))
    assert report["passed"], [(b["seed"], b["probe_failures"], b["wal_violations"]) for b in report["baselines"]]
    assert [b["seed"] for b in report["baselines"]] == list(range(42, 47))
    schedules = set()
    for baseline in report["baselines"]:
        assert baseline["commits_checked"] > 20
        assert baseline["wal_violations"] == [] and baseline["probe_failures"] == []
        assert baseline["crash_recovery_ms"] > 0
        assert baseline["final_check"]["exit_code"] == 0
        rows = baseline["chaos_schedule"]
        schedule = {row["operation"]: row["result"] for row in rows}
        schedules.add(tuple((row["operation"], row["delay_ms"]) for row in rows))
        assert schedule["approve"] == "APPROVED"
        assert schedule["deny"] == "DENIED"
        assert schedule["hold"] == "ACTIVE"
        assert schedule["claim"] == "CLAIMED"
        assert schedule["expire"] > 0
        assert schedule["revoke"] is True
        assert schedule["projection"] == "RECORDED"
        assert schedule["submit"] in {"APPROVED", "AWAITING_APPROVAL"}
        if journaled:
            assert all(baseline["negative_attacks"][name] == {
                "blocked": True, "sqlstate": "23503", "phase": "commit",
            } for name in ("orphan_receipt", "orphan_posting"))
    assert len(schedules) == 5
    self_test = report["self_test"]
    assert self_test["killed"] == self_test["tested"] == (10 if journaled else 8)
    assert all(m["matched_expected"] and m["first_witness"] for m in self_test["mutants"])
    if journaled:
        m9, m10 = self_test["mutants"][-2:]
        assert m9["id"] == "M9_DROP_RECEIPT_TO_JOURNAL_FK"
        assert m10["id"] == "M10_UNENFORCED_JOURNAL_FK"
        for mutant, side in ((m9, "receipt_only"), (m10, "journal_only")):
            witness = mutant["first_witness"]
            assert witness["invariant_id"] == "INV8_BIJECTION_PAIR_MISMATCH"
            assert witness["lsn"] and witness["xid"]
            assert len(witness["detail"][side]) == 1
            assert len(witness["detail"][side][0]) == len(JOURNAL_EVIDENCE)
        assert "BIJECTION_FK_NOT_ENFORCED" in m10["killed_by"]

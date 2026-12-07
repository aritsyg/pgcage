"""Tests for Stage 2 `[phantom]` schema migration drift detection and transactional sync (`pgcage phantom sync`)."""
from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import psycopg
import pytest

from pgcage import cli as pgcage_cli
from pgcage.phantom_mcp import PhantomMcpServer
from pgcage.phantom_quickstart import load_connection_file, quickstart_up
from pgcage.phantom_runtime import PhantomApprover, PhantomWorker
from pgcage.phantom_sync import _diff_table_catalog, inspect_phantom_drift, sync_phantom_schema
from pgcage.spec import load_spec
from pgcage.v5_manifest import capture_manifest_v7
from pgcage.verifier import logical_verify_cluster


def test_sync_cli_missing_dsn_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as ei:
        pgcage_cli.main(["phantom", "sync", "--ci", "--json"])
    assert ei.value.code == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["exit_code"] == 2


def test_diff_table_catalog_detects_all_drift_kinds_offline() -> None:
    tbl = SimpleNamespace(schema="billing", table="accounts", owner="app_owner", key_columns=("id",))
    installed = {
        "owner": "app_owner",
        "pk_constraint": "accounts_pkey",
        "pk_columns": ["id"],
        "leaf_relids": [1001],
        "col_meta": [
            {"name": "id", "attnum": 1, "format_type": "bigint", "typname": "int8", "type_fingerprint": "fp_i8", "typoutput": "int8out", "typinput": "int8in", "not_null": True, "identity": "d", "has_default": False},
            {"name": "old_notes", "attnum": 2, "format_type": "text", "typname": "text", "type_fingerprint": "fp_txt", "typoutput": "textout", "typinput": "textin", "not_null": False, "identity": "", "has_default": False},
            {"name": "legacy_col", "attnum": 3, "format_type": "boolean", "typname": "bool", "type_fingerprint": "fp_b", "typoutput": "boolout", "typinput": "boolin", "not_null": False, "identity": "", "has_default": False},
            {"name": "credit_cents", "attnum": 4, "format_type": "bigint", "typname": "int8", "type_fingerprint": "fp_i8", "typoutput": "int8out", "typinput": "int8in", "not_null": True, "identity": "", "has_default": False},
        ],
    }
    live = {
        "exists": True,
        "relid": 1001,
        "relkind": "r",
        "relpersistence": "p",
        "owner": "app_owner",
        "rls_enabled": False,
        "force_rls": False,
        "is_partition": False,
        "leaf_relids": [1001],
        "pk": {"constraint": "accounts_pkey", "validated": True, "deferrable": False, "columns": ["id", "tenant_id"]},
        "columns": [
            {"name": "id", "attnum": 1, "format_type": "bigint", "typname": "int8", "type_fingerprint": "fp_i8", "typoutput": "int8out", "typinput": "int8in", "not_null": True, "identity": "d", "has_default": False, "default_expr": None, "collation": None, "owned_sequence": None},
            {"name": "memo", "attnum": 2, "format_type": "text", "typname": "text", "type_fingerprint": "fp_txt", "typoutput": "textout", "typinput": "textin", "not_null": False, "identity": "", "has_default": False, "default_expr": None, "collation": None, "owned_sequence": None},
            {"name": "credit_cents", "attnum": 4, "format_type": "numeric(12,2)", "typname": "numeric", "type_fingerprint": "fp_num", "typoutput": "numeric_out", "typinput": "numeric_in", "not_null": True, "identity": "", "has_default": False, "default_expr": None, "collation": None, "owned_sequence": None},
            {"name": "loyalty_tier", "attnum": 5, "format_type": "text", "typname": "text", "type_fingerprint": "fp_txt", "typoutput": "textout", "typinput": "textin", "not_null": False, "identity": "", "has_default": True, "default_expr": "'std'::text", "collation": None, "owned_sequence": None},
        ],
        "unsupported_columns": [
            {"column": "raw_xml", "attnum": 6, "format_type": "xml", "typname": "xml", "detail": "unsupported base type pg_catalog.xml"},
        ],
    }

    drifts = _diff_table_catalog("accounts", tbl, installed, live)
    kinds = {d["kind"] for d in drifts}
    assert "column_added" in kinds
    assert "column_dropped" in kinds
    assert "column_renamed" in kinds
    assert "column_retyped" in kinds
    assert "unsupported_column_type" in kinds
    assert "pk_changed" in kinds

    ren = next(d for d in drifts if d["kind"] == "column_renamed")
    assert ren["old_column"] == "old_notes" and ren["new_column"] == "memo"
    pkd = next(d for d in drifts if d["kind"] == "pk_changed")
    assert pkd["blocking"] is True
    ucd = next(d for d in drifts if d["kind"] == "unsupported_column_type")
    assert ucd["blocking"] is True and ucd["column"] == "raw_xml"


@pytest.mark.needs_pg
def test_phantom_sync_live_alter_add_retype_apply_and_roundtrip(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Live PG 18.7: enroll -> ALTER ADD COLUMN & ALTER COLUMN TYPE -> sync --ci (1) -> sync --apply (0)
    -> sync --ci (0) -> phantom_draft + approve + apply + undo cleanly with the new column."""
    with logical_verify_cluster() as pg:
        admin_dsn = pg.dsn(dbname="postgres")
        with psycopg.connect(admin_dsn, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA billing AUTHORIZATION app_owner")
            c.execute("""
                CREATE TABLE billing.accounts (
                    id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                    name text NOT NULL,
                    email text NOT NULL,
                    credit_cents bigint NOT NULL,
                    notes text,
                    legacy_flag boolean DEFAULT false
                )
            """)
            c.execute("ALTER TABLE billing.accounts OWNER TO app_owner")
            c.execute("""
                INSERT INTO billing.accounts (id, name, email, credit_cents, notes, legacy_flag) VALUES
                  (1, 'Acme Corp', 'billing@acme.io', 25000, 'vip', false),
                  (2, 'Globex Inc', 'ap@globex.io', 12000, 'std', true)
            """)

        agent_dir = tmp_path / "agent"
        human_dir = tmp_path / "human"
        handle = quickstart_up(
            admin_dsn=admin_dsn,
            state_dir=agent_dir,
            human_state_dir=human_dir,
            tables=["billing.accounts"],
            role_prefix="phsy",
            serve=False,
        )
        try:
            # 1. Baseline: sync --ci exits 0 (in-sync)
            with pytest.raises(SystemExit) as ei0:
                pgcage_cli.main([
                    "phantom", "sync",
                    "--dsn", admin_dsn,
                    "--state-dir", str(agent_dir),
                    "--ci",
                    "--json",
                ])
            assert ei0.value.code == 0
            r0 = json.loads(capsys.readouterr().out)
            assert r0["in_sync"] is True and r0["status"] == "in_sync"

            # 2. Routine Alembic/Prisma-style DDL migration: ADD COLUMN + ALTER COLUMN TYPE + RENAME + DROP
            with psycopg.connect(admin_dsn, autocommit=True) as c:
                c.execute("ALTER TABLE billing.accounts ADD COLUMN loyalty_tier text NOT NULL DEFAULT 'standard'")
                c.execute("ALTER TABLE billing.accounts ALTER COLUMN credit_cents TYPE numeric(12,2)")
                c.execute("ALTER TABLE billing.accounts RENAME COLUMN notes TO memo")
                c.execute("ALTER TABLE billing.accounts DROP COLUMN legacy_flag")

            # 3. Verify `sync --ci --json` detects all 4 drifts and exits 1 with a deterministic SQL plan
            sql_plan_file = tmp_path / "sync_plan.sql"
            with pytest.raises(SystemExit) as ei1:
                pgcage_cli.main([
                    "phantom", "sync",
                    "--dsn", admin_dsn,
                    "--state-dir", str(agent_dir),
                    "--ci",
                    "--sql-out", str(sql_plan_file),
                    "--json",
                ])
            assert ei1.value.code == 1
            r1 = json.loads(capsys.readouterr().out)
            assert r1["drifted"] is True and r1["applyable"] is True and r1["status"] == "drifted"
            kinds = {d["kind"] for d in r1["drifts"]}
            assert {"column_added", "column_retyped", "column_renamed", "column_dropped"} <= kinds
            assert sql_plan_file.exists()

            # Determinism check: inspecting twice yields byte-identical SQL update plans
            rep_a = inspect_phantom_drift(admin_dsn, state_dir=agent_dir)
            rep_b = inspect_phantom_drift(admin_dsn, state_dir=agent_dir)
            assert rep_a["sql_plan"] == rep_b["sql_plan"]
            assert rep_a["sql_plan"] == sql_plan_file.read_text(encoding="utf-8")

            # 4. Run `sync --apply` via CLI -> exits 0
            with pytest.raises(SystemExit) as ei_apply:
                pgcage_cli.main([
                    "phantom", "sync",
                    "--dsn", admin_dsn,
                    "--state-dir", str(agent_dir),
                    "--apply",
                    "--json",
                ])
            assert ei_apply.value.code == 0
            r_apply = json.loads(capsys.readouterr().out)
            assert r_apply["applied"] is True and r_apply["in_sync"] is True
            assert r_apply["lock_refreshed"] is True

            # 5. Re-run `sync --ci` -> exits 0 (back in sync!)
            with pytest.raises(SystemExit) as ei_post:
                pgcage_cli.main([
                    "phantom", "sync",
                    "--dsn", admin_dsn,
                    "--state-dir", str(agent_dir),
                    "--ci",
                    "--json",
                ])
            assert ei_post.value.code == 0
            r_post = json.loads(capsys.readouterr().out)
            assert r_post["in_sync"] is True and r_post["drift_count"] == 0

            # 6. Full v7 manifest attestation passes cleanly post-sync!
            hc = json.loads(handle.human_conn_file.read_text(encoding="utf-8"))
            aud_dsn = str(hc["auditor_dsn"])
            appr_dsn = str(hc["approver_dsn"])
            wrk_dsn = str(hc["worker_dsn"])
            appr_tok = handle.approver_token_file.read_text(encoding="utf-8").strip()
            lock_post = capture_manifest_v7(aud_dsn, load_spec(handle.spec_path))
            assert lock_post["compiled"]["spec_rev"] == r_apply["current_rev"]

            # 7. Prove full phantom_draft -> propose -> approve -> apply -> undo works on NEW + RETYPED + RENAMED columns!
            ph_dsn, exec_dsn = load_connection_file(handle.agent_conn_file)
            mcp = PhantomMcpServer(phantom_dsn=ph_dsn, exec_dsn=exec_dsn, token_file=handle.agent_token_file)
            try:
                rd = mcp._dispatch(
                    "tools/call",
                    {
                        "name": "phantom_draft",
                        "arguments": {
                            "sql": (
                                "UPDATE billing.accounts "
                                "SET loyalty_tier = 'platinum', credit_cents = credit_cents + 123.45, memo = 'upgraded' "
                                "WHERE id = 1"
                            ),
                        },
                    },
                )
                assert rd["isError"] is False, rd
                draft_obj = json.loads(rd["content"][0]["text"])
                page_obj = draft_obj.get("page") or (draft_obj.get("preview") or {}).get("page") or {}
                row_diff = page_obj["rows"][0]
                assert row_diff["before"]["loyalty_tier"] == "standard"
                assert row_diff["after"]["loyalty_tier"] == "platinum"
                assert row_diff["before"]["memo"] == "vip"
                assert row_diff["after"]["memo"] == "upgraded"
                assert row_diff["after"]["credit_cents"] == "25123.45"
                assert row_diff["after"]["email"] == "b***@acme.io"

                rp = mcp._dispatch(
                    "tools/call",
                    {
                        "name": "phantom_propose",
                        "arguments": {
                            "draft_ref": draft_obj["draft_ref"],
                            "summary": "Upgrade Acme loyalty tier and adjust credit after schema sync",
                        },
                    },
                )
                assert rp["isError"] is False, rp
                prop = json.loads(rp["content"][0]["text"])
            finally:
                mcp.close()

            approver = PhantomApprover(appr_dsn)
            worker = PhantomWorker(wrk_dsn)
            approver.decide(
                appr_tok,
                prop["action_uid"],
                "APPROVED",
                draft_uid=prop["draft_uid"],
                reason="Verified after schema migration sync",
            )
            applied = worker.run_once(lease_seconds=60)
            assert applied is not None and applied["status"] == "EXECUTED"

            with psycopg.connect(admin_dsn, autocommit=True) as c:
                row = c.execute(
                    "SELECT loyalty_tier, credit_cents, memo FROM billing.accounts WHERE id = 1"
                ).fetchone()
                assert row == ("platinum", Decimal("25123.45"), "upgraded")

            # Propose & execute drift-safe atomic UNDO with the new column!
            with pytest.raises(SystemExit) as ei_undo:
                pgcage_cli.main([
                    "undo",
                    "--dsn", exec_dsn,
                    "--token-file", str(handle.agent_token_file),
                    "--action-uid", prop["action_uid"],
                    "--json",
                ])
            assert ei_undo.value.code == 0
            undo_prop = json.loads(capsys.readouterr().out)
            approver.decide(
                appr_tok,
                undo_prop["action_uid"],
                "APPROVED",
                draft_uid=undo_prop["draft_uid"],
                reason="Approve post-sync atomic undo",
            )
            undone = worker.run_once(lease_seconds=60)
            assert undone is not None and undone["status"] == "EXECUTED"

            with psycopg.connect(admin_dsn, autocommit=True) as c:
                row_after_undo = c.execute(
                    "SELECT loyalty_tier, credit_cents, memo FROM billing.accounts WHERE id = 1"
                ).fetchone()
                assert row_after_undo == ("standard", Decimal("25000.00"), "vip")
        finally:
            handle.stop()


@pytest.mark.needs_pg
def test_phantom_sync_blocks_unsupported_type_and_handles_pk_change(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Live PG 18.7: unsupported column type (`xml`) exits 2 and blocks --apply;
    PK change exits 2 until spec pk is updated, then exits 1 and syncs cleanly on --apply."""
    with logical_verify_cluster() as pg:
        admin_dsn = pg.dsn(dbname="postgres")
        with psycopg.connect(admin_dsn, autocommit=True) as c:
            c.execute("CREATE ROLE app_owner NOLOGIN")
            c.execute("CREATE SCHEMA app AUTHORIZATION app_owner")
            c.execute("""
                CREATE TABLE app.items (
                    id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                    sku text NOT NULL,
                    price_cents bigint NOT NULL
                )
            """)
            c.execute("ALTER TABLE app.items OWNER TO app_owner")
            c.execute("INSERT INTO app.items (id, sku, price_cents) VALUES (1, 'SKU-1', 999)")

        agent_dir = tmp_path / "agent"
        human_dir = tmp_path / "human"
        handle = quickstart_up(
            admin_dsn=admin_dsn,
            state_dir=agent_dir,
            human_state_dir=human_dir,
            tables=["app.items"],
            role_prefix="phbk",
            serve=False,
        )
        try:
            # 1. Add unsupported `tsvector` column -> sync --ci exits 2, sync --apply refuses (exit 2)
            with psycopg.connect(admin_dsn, autocommit=True) as c:
                c.execute("ALTER TABLE app.items ADD COLUMN search_vec tsvector")

            res_bad = sync_phantom_schema(admin_dsn, state_dir=agent_dir, ci=True)
            assert res_bad["exit_code"] == 2
            assert res_bad["applyable"] is False
            assert any(d["kind"] == "unsupported_column_type" and d["column"] == "search_vec" for d in res_bad["drifts"])

            res_bad_apply = sync_phantom_schema(admin_dsn, state_dir=agent_dir, apply=True)
            assert res_bad_apply["exit_code"] == 2
            assert res_bad_apply["applied"] is False

            # Clean up unsupported column -> back in sync (exit 0)
            with psycopg.connect(admin_dsn, autocommit=True) as c:
                c.execute("ALTER TABLE app.items DROP COLUMN search_vec")
            assert sync_phantom_schema(admin_dsn, state_dir=agent_dir, ci=True)["exit_code"] == 0

            # 2. Change PRIMARY KEY from (id) to (sku) without updating spec -> blocking exit 2
            with psycopg.connect(admin_dsn, autocommit=True) as c:
                c.execute("ALTER TABLE app.items DROP CONSTRAINT items_pkey")
                c.execute("ALTER TABLE app.items ADD CONSTRAINT items_sku_pkey PRIMARY KEY (sku)")

            res_pk_block = sync_phantom_schema(admin_dsn, state_dir=agent_dir, ci=True)
            assert res_pk_block["exit_code"] == 2
            assert res_pk_block["applyable"] is False
            pk_ev = next(d for d in res_pk_block["drifts"] if d["kind"] == "pk_changed")
            assert pk_ev["blocking"] is True
            assert pk_ev["old_pk_columns"] == ["id"]
            assert pk_ev["new_pk_columns"] == ["sku"]

            # 3. Update spec to declare `pk = ["sku"]` -> sync --ci exits 1 (applyable!), sync --apply exits 0!
            updated_spec = tmp_path / "updated_phantom.toml"
            updated_spec.write_text(
                handle.spec_path.read_text(encoding="utf-8").replace('pk = ["id"]', 'pk = ["sku"]'),
                encoding="utf-8",
            )
            res_pk_ready = sync_phantom_schema(admin_dsn, spec_path=updated_spec, ci=True)
            assert res_pk_ready["exit_code"] == 1
            assert res_pk_ready["applyable"] is True

            res_pk_apply = sync_phantom_schema(admin_dsn, spec_path=updated_spec, apply=True)
            assert res_pk_apply["exit_code"] == 0
            assert res_pk_apply["applied"] is True

            # Verify post-apply sync --ci is exit 0 (also works without --spec by reading pgcage.spec_revisions!)
            res_no_spec = sync_phantom_schema(admin_dsn, ci=True)
            assert res_no_spec["exit_code"] == 0
            assert res_no_spec["in_sync"] is True
            assert res_no_spec["spec_source"] == "db:spec_revisions"
        finally:
            handle.stop()

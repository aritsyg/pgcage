"""Round 8 surgical closure regression tests (audit & harness)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import psycopg
import pytest

from pgcage.audit import run_audit
from pgcage.cli import main as cli_main
from pgcage.pg_harness import create_ephemeral_pg, find_pg_bin


def test_r8c1_6_audit_catches_inherited_group_rls_and_with_check_true() -> None:
    """R8C1-6: A1 detects USING(true) via inherited group membership AND independent WITH CHECK(true)."""
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as su:
            su.execute("CREATE DATABASE audit_r8")
            su.execute("CREATE ROLE grp_readers NOLOGIN")
            su.execute("CREATE ROLE mem_user LOGIN INHERIT")
            su.execute("GRANT grp_readers TO mem_user WITH INHERIT TRUE")
        dsn = pg.superuser_dsn("audit_r8")
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute("CREATE TABLE public.docs (id int, owner text)")
            conn.execute("ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY")
            conn.execute("CREATE POLICY grp_open ON public.docs FOR SELECT TO grp_readers USING (true)")
            conn.execute("CREATE POLICY wc_open ON public.docs FOR UPDATE TO mem_user USING (owner = current_user) WITH CHECK (true)")

        rep = run_audit(dsn, roles=("mem_user", "mem_user"))
        assert rep.meta["audited_principals"] == ["PUBLIC", "mem_user"]  # deduped
        a1 = rep.rule("A1_RLS_POSTURE")
        names = {p["name"]: p for p in a1.findings["unconditional_policies"]}
        assert "grp_open" in names and "mem_user" in names["grp_open"]["applies_to"]
        assert "wc_open" in names and "WITH CHECK (true)" in names["wc_open"]["clauses"]


def test_r8c1_7_rich_markup_schema_name_does_not_crash_audit_cli(tmp_path: Path) -> None:
    """R8C1-7: A schema containing Rich closing tags (e.g. `a[/bold]b`) renders cleanly and writes JSON."""
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as su:
            su.execute("CREATE DATABASE audit_markup")
        dsn = pg.superuser_dsn("audit_markup")
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute('CREATE SCHEMA "a[/bold]b"')
            conn.execute('CREATE TABLE "a[/bold]b".items (id int)')
        out_json = tmp_path / "audit.json"
        with pytest.raises(SystemExit) as se:
            cli_main(["audit", "--dsn", dsn, "--json-out", str(out_json)])
        assert se.value.code == 0
        data = json.loads(out_json.read_text())
        assert "a[/bold]b" in data["inventory"]["tables_by_schema"]


def test_r8c1_3_find_pg_bin_returns_canonical_resolved_path() -> None:
    """R8C1-3: find_pg_bin returns canonical resolved paths."""
    bin_dir, _env = find_pg_bin()
    assert str(bin_dir) == os.path.realpath(bin_dir)


def test_r9_closure_cli_with_check_label(capsys) -> None:
    """Audit CLI labels WITH CHECK (true)-only policies accurately."""
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as su:
            su.execute("CREATE DATABASE audit_wc_label")
        dsn = pg.superuser_dsn("audit_wc_label")
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute("CREATE TABLE public.docs (id int, owner text)")
            conn.execute("ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY")
            conn.execute("CREATE POLICY wc_only ON public.docs FOR UPDATE USING (owner = current_user) WITH CHECK (true)")
        capsys.readouterr()
        with pytest.raises(SystemExit) as se:
            cli_main(["audit", "--dsn", dsn])
        assert se.value.code == 0
        out = capsys.readouterr().out
        assert "WITH CHECK (true)" in out
        assert "USING (true)" not in out

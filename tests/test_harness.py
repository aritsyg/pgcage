"""S10 / D25: trusted binary discovery, private socket, conf quoting, partial-start shutdown, PID tracking."""

from __future__ import annotations

import inspect
import os
import stat
import tempfile
from pathlib import Path

import psycopg
import pytest

import pgcage.pg_harness as harness
from pgcage.pg_harness import (EphemeralPostgres, _pid_alive, binary_version, conf_quote, create_ephemeral_pg,
                               find_pg_bin, live_cluster_pids, pg_bin_candidates, postgres_pids)


def test_discovery_never_searches_tmp_or_developer_paths():
    assert "/tmp/w7seat2runtime" not in inspect.getsource(harness)
    cands = list(pg_bin_candidates({"PATH": "/nonexistent"}))
    assert all(s == "system" for s, _ in cands)
    paths = [str(p) for _, p in cands]
    assert not any(p.startswith("/tmp/") or p.startswith("/var/tmp/") for p in paths)
    for v in (18, 17, 16):
        assert f"/usr/lib/postgresql/{v}/bin" in paths
    explicit = list(pg_bin_candidates({"PATH": "/nonexistent", "PGCAGE_PG_BIN": "/opt/pg/bin"}))
    assert explicit[0] == ("PGCAGE_PG_BIN", Path("/opt/pg/bin")), "explicit configuration comes first"


def _fake_bin(d: Path) -> None:
    d.mkdir()
    for name in ("postgres", "initdb", "pg_ctl"):
        (d / name).write_text("#!/bin/sh\nexit 1\n")
        os.chmod(d / name, 0o755)


def test_world_writable_binary_directory_is_refused(tmp_path, monkeypatch):
    d = tmp_path / "bin"
    _fake_bin(d)
    os.chmod(d, 0o777)
    monkeypatch.setenv("PGCAGE_PG_BIN", str(d))
    with pytest.raises(RuntimeError, match="world-writable"):
        find_pg_bin()


def test_explicit_bin_without_binaries_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setenv("PGCAGE_PG_BIN", str(tmp_path))
    with pytest.raises(RuntimeError, match="missing postgres"):
        find_pg_bin()


def test_conf_quote_escapes_quotes_and_backslashes():
    assert conf_quote("/tmp/it's") == "'/tmp/it''s'"
    assert conf_quote("a\\b") == "'a\\\\b'"
    with pytest.raises(ValueError):
        conf_quote("bad\nvalue")


@pytest.mark.needs_pg
def test_cluster_starts_under_a_path_with_a_single_quote():
    bin_dir, env = find_pg_bin()
    root = Path(tempfile.mkdtemp(prefix="pgcage_it's_"))
    with EphemeralPostgres(root=root, bin_dir=bin_dir, env=env) as pg:
        with psycopg.connect(pg.superuser_dsn(), autocommit=True) as c:
            assert c.execute("SHOW unix_socket_directories").fetchone()[0] == str(pg.socket_dir)
    assert not root.exists()


@pytest.mark.needs_pg
def test_private_socket_no_tcp_and_real_version():
    with create_ephemeral_pg() as pg:
        assert stat.S_IMODE(os.stat(pg.socket_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(pg.root).st_mode) == 0o700
        with psycopg.connect(pg.superuser_dsn(), autocommit=True) as c:
            assert c.execute("SHOW listen_addresses").fetchone()[0] == ""
            assert c.execute("SHOW unix_socket_permissions").fetchone()[0] == "0700"
            assert c.execute("SHOW password_encryption").fetchone()[0] == "scram-sha-256"
        bin_dir, env = find_pg_bin()
        assert pg.server_version == binary_version(bin_dir, env) == pg.binary_version
        assert pg.server_version_num >= 160000
        with pytest.raises(psycopg.OperationalError):
            psycopg.connect(pg.dsn("postgres", "wrong-password", "postgres")).close()


@pytest.mark.needs_pg
def test_stop_waits_for_this_clusters_postmaster_and_children():
    pg = create_ephemeral_pg().start()
    pids = live_cluster_pids()[str(pg.root)]
    assert pids[0] == pg.postmaster_pid and len(pids) >= 2, "postmaster + auxiliary processes tracked by PID"
    pg.stop()
    assert not any(_pid_alive(p) for p in pids) and not pg.root.exists()
    assert str(pg.root) not in live_cluster_pids()


@pytest.mark.needs_pg
def test_partial_start_is_shut_down_not_orphaned(monkeypatch):
    """pg_ctl spawned a postmaster, then the start fails: stop() must still kill it before deleting the tree."""
    pg = create_ephemeral_pg()
    bin_dir = pg.bin_dir
    before = set(postgres_pids(bin_dir))
    real_connect = psycopg.connect

    def failing_connect(*a, **kw):
        raise psycopg.OperationalError("simulated readiness failure")

    monkeypatch.setattr(harness.psycopg, "connect", failing_connect)
    with pytest.raises(psycopg.OperationalError):
        pg.start()
    monkeypatch.setattr(harness.psycopg, "connect", real_connect)
    assert set(postgres_pids(bin_dir)) - before == set(), "no orphaned postmaster"
    assert not pg.root.exists() and pg.postmaster_pid is None


def test_malformed_dsn_never_leaks_password_in_cli_or_ci(tmp_path: Path, capsys) -> None:
    """Malformed URI with embedded password never leaks password in `pgcage ci` or `pgcage.cli`."""
    import json
    import subprocess
    import sys

    from pgcage.gha_runner import run_ci

    secret = "UltraSecret_M15_Pass_42!"
    bad_dsn = f"postgresql://user:{secret}@127.0.0.1:1/nodb?connect_timeout=1"
    lock_p = tmp_path / "lock.json"
    lock_p.write_text(json.dumps({"format": "pgcage.lock/v7", "compiled": {}}), encoding="utf-8")

    rc = run_ci(mode="audit", dsn=bad_dsn, json_out=str(tmp_path / "ci.json"))
    out_ci = capsys.readouterr()
    assert rc == 2
    assert secret not in out_ci.out and secret not in out_ci.err

    for argv in (
        ["audit", "--dsn", bad_dsn],
        ["check", "--dsn", bad_dsn, "--lock", str(lock_p)],
    ):
        proc = subprocess.run(
            [sys.executable, "-I", "-m", "pgcage.cli", *argv],
            capture_output=True, text=True, timeout=15, check=False,
        )
        assert proc.returncode != 0
        assert secret not in proc.stdout and secret not in proc.stderr
        assert "Traceback" not in proc.stderr


def test_group_writable_dir_refused_and_auto_discovery_excludes_tmp(tmp_path: Path, monkeypatch) -> None:
    from pgcage.pg_harness import discover_pg_bin

    d = tmp_path / "pgbin"
    d.mkdir(mode=0o775)
    for name in ("postgres", "initdb", "pg_ctl"):
        p = d / name
        p.write_text("#!/bin/sh\necho 'postgres (PostgreSQL) 18.7'\n")
        os.chmod(p, 0o755)
    os.chmod(d, 0o775)
    monkeypatch.setenv("PGCAGE_PG_BIN", str(d))
    with pytest.raises(RuntimeError, match="group-writable"):
        find_pg_bin()

    os.chmod(d, 0o755)
    monkeypatch.delenv("PGCAGE_PG_BIN", raising=False)
    monkeypatch.setattr(harness, "SYSTEM_BIN_DIRS", ())
    res = discover_pg_bin(env={"PATH": str(d)})
    assert res.bin_dir is None
    assert any("excluded" in c.reason for c in res.trace), res.trace


def test_cli_version_and_doctor_json(capsys) -> None:
    import json

    import pgcage
    import pgcage.cli as cli

    with pytest.raises(SystemExit) as se:
        cli.main(["--version"])
    assert se.value.code == 0
    assert pgcage.__version__ in capsys.readouterr().out

    with pytest.raises(SystemExit) as se_doc:
        cli.main(["doctor", "--json"])
    assert se_doc.value.code in (0, 1)
    doc = json.loads(capsys.readouterr().out)
    assert doc["pgcage_version"] == pgcage.__version__
    assert "found" in doc and "candidates" in doc and isinstance(doc["candidates"], list)

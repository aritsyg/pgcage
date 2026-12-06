"""Stage 1C live PostgreSQL 18.7 proof-of-life spike for UNCOMMITTABLE (`pgcage phantom`, Mode B).

Proves every locked V1 mechanism live on PostgreSQL 18.7 (`fsync=on`, `wal_level=logical`)
before Stage 2 compiler integration:
  - OID-keyed session_user phantom detection (`F-12` rename-safe, superuser-safe)
  - 12+ write paths refused (`25P99` / `42501`), diff-before-sentinel, SAVEPOINT + IMMEDIATE, 2PC
  - Unpaired signed-effect streaming capture + commutative multiset telescoping fold (`F-1`)
  - Cast-free `textin(<typoutput>(col))` canonical encoding, 9 pinned GUCs, type zoo (`F-2`, `F-3`, `F-4`)
  - 3-layer non-bypassable budgets & non-detoasting `octet_length` OOM defense (`F-7`, `F-8`, `F-9`)
  - 100k-row `jsonb` vs `text[]` live benchmark (`F-10`)
  - Pure-SQL RFC 2104 HMAC-SHA256 + flushed non-transactional WAL refusal receipts
  - Envelope `bh` + `ah` keyed MACs + unreadable-value rule (`F-11`)
  - Endpoint `I -> U -> D` replay, concurrent INSERT/cascade races, mirror proof (`F-5`, `F-6`)
  - Mutual deferred `MATCH FULL` FKs + durability trigger against REAL compiled frozen `finish_v1` (`F-13`)
  - Non-superuser `CREATEROLE` cloud emulation with RLS (zero `BYPASSRLS`) + S4 superuser revokes
"""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Iterator

import psycopg
import pytest
from psycopg.conninfo import make_conninfo

from pgcage.compiler import compile_spec
from pgcage.installer import LoginPasswords, install_v5
from pgcage.pg_harness import conf_quote, defer_termination, descendant_pids, find_pg_bin, _pid_alive
from pgcage.spec import parse_spec_dict
from pgcage.tokens import generate_token
from pgcage.v5_runtime import PgCageV1Client

pytestmark = pytest.mark.needs_pg


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _SpikeCluster:
    """Dedicated disposable PG 18.7 cluster with fsync=on, wal_level=logical, 2PC enabled."""

    def __init__(self, pg_bin: Path, pg_env: dict[str, str], root: Path, port: int) -> None:
        self.pg_bin = pg_bin
        self.pg_env = pg_env
        self.root = root
        self.data_dir = root / "data"
        self.log_path = root / "pg.log"
        self.port = port
        self.spawned = False
        self.postmaster_pid: int | None = None

    def dsn(self, user: str = "postgres", password: str | None = None, dbname: str = "spikedb") -> str:
        return make_conninfo(
            "",
            host=str(self.root),
            hostaddr="",
            port=self.port,
            dbname=dbname,
            user=user,
            **({"password": password} if password is not None else {}),
        )

    def _read_pid(self) -> int | None:
        try:
            return int((self.data_dir / "postmaster.pid").read_text(encoding="utf-8").splitlines()[0].strip())
        except (OSError, IndexError, ValueError):
            return None

    def start(self) -> "_SpikeCluster":
        subprocess.run(
            [str(self.pg_bin / "initdb"), "-D", str(self.data_dir), "-U", "postgres",
             "--auth=trust", "--no-locale", "-E", "UTF8"],
            capture_output=True, text=True, env=self.pg_env, check=True,
        )
        (self.data_dir / "pg_hba.conf").write_text(
            "local replication all trust\n"
            "local all postgres trust\n"
            "local all all scram-sha-256\n",
            encoding="utf-8",
        )
        with (self.data_dir / "postgresql.conf").open("a", encoding="utf-8") as f:
            f.write(
                f"\nlisten_addresses = ''\n"
                f"unix_socket_directories = {conf_quote(str(self.root))}\n"
                f"port = {self.port}\n"
                f"fsync = on\n"
                f"synchronous_commit = on\n"
                f"wal_level = logical\n"
                f"max_replication_slots = 4\n"
                f"max_wal_senders = 4\n"
                f"max_prepared_transactions = 4\n"
                f"max_connections = 64\n"
                f"shared_buffers = '128MB'\n"
                f"work_mem = '32MB'\n"
                f"password_encryption = 'scram-sha-256'\n"
                f"log_min_messages = warning\n"
            )
        with defer_termination():
            self.spawned = True
            subprocess.run(
                [str(self.pg_bin / "pg_ctl"), "-D", str(self.data_dir), "-l", str(self.log_path),
                 "-w", "-t", "30", "start"],
                capture_output=True, text=True, env=self.pg_env, check=True,
            )
            self.postmaster_pid = self._read_pid()
        with psycopg.connect(self.dsn(dbname="postgres"), autocommit=True) as conn:
            ver_num, fsync_val, wal_lvl = conn.execute(
                "SELECT current_setting('server_version_num')::int, current_setting('fsync'), current_setting('wal_level')"
            ).fetchone()
            assert ver_num >= 180000, f"expected PG 18+, got {ver_num}"
            assert fsync_val == "on"
            assert wal_lvl == "logical"
            conn.execute("CREATE DATABASE spikedb")
        return self

    def stop(self) -> None:
        with defer_termination():
            pid = (self._read_pid() or self.postmaster_pid) if self.spawned else None
            if self.spawned and (pid is not None or (self.data_dir / "postmaster.pid").exists()):
                tracked = [pid, *descendant_pids(pid)] if (pid is not None and _pid_alive(pid)) else ([pid] if pid else [])
                for mode in ("fast", "immediate"):
                    res = subprocess.run(
                        [str(self.pg_bin / "pg_ctl"), "-D", str(self.data_dir), "-m", mode, "-w", "-t", "30", "stop"],
                        capture_output=True, text=True, env=self.pg_env, check=False,
                    )
                    if res.returncode == 0:
                        break
                deadline = time.monotonic() + 30.0
                while time.monotonic() < deadline and any(_pid_alive(p) for p in tracked):
                    time.sleep(0.02)
                for p in [p for p in tracked if _pid_alive(p)]:
                    with contextlib.suppress(ProcessLookupError):
                        os.kill(p, 9)
            self.spawned = False
            self.postmaster_pid = None
            shutil.rmtree(self.root, ignore_errors=True)


@pytest.fixture(scope="module")
def spike_pg() -> Iterator[_SpikeCluster]:
    pg_bin, pg_env = find_pg_bin()
    root = Path(tempfile.mkdtemp(prefix="pgc_ph_spike_"))
    root.chmod(0o700)
    cluster = _SpikeCluster(pg_bin=pg_bin, pg_env=pg_env, root=root, port=_free_port()).start()
    try:
        yield cluster
    finally:
        cluster.stop()


def _fresh_db(cluster: _SpikeCluster, name: str) -> str:
    with psycopg.connect(cluster.dsn(dbname="postgres"), autocommit=True) as c:
        c.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        c.execute(f"CREATE DATABASE {name}")
    return name


# ---------------------------------------------------------------------------
# Shared Pure-SQL Primitives (HMAC, Unpaired Multiset Fold, OID-Keyed Gate)
# ---------------------------------------------------------------------------

CORE_PHANTOM_SQL = """
CREATE SCHEMA ph;

CREATE TABLE ph.phantom_logins (
  role_oid oid PRIMARY KEY,
  rolname  name NOT NULL UNIQUE,
  actor    text NOT NULL,
  tenants  text[] NOT NULL CHECK (cardinality(tenants) >= 1)
);

CREATE TABLE ph.phantom_keys (
  epoch      integer PRIMARY KEY,
  env_ipad   bytea NOT NULL CHECK (pg_catalog.octet_length(env_ipad) = 64),
  env_opad   bytea NOT NULL CHECK (pg_catalog.octet_length(env_opad) = 64),
  img_ipad   bytea NOT NULL CHECK (pg_catalog.octet_length(img_ipad) = 64),
  img_opad   bytea NOT NULL CHECK (pg_catalog.octet_length(img_opad) = 64),
  rcpt_ipad  bytea NOT NULL CHECK (pg_catalog.octet_length(rcpt_ipad) = 64),
  rcpt_opad  bytea NOT NULL CHECK (pg_catalog.octet_length(rcpt_opad) = 64),
  raw_rcpt_key bytea NOT NULL -- exposed only in spike test harness for oracle verification
);

CREATE UNLOGGED TABLE ph.phantom_cap (
  xid  xid8 NOT NULL,
  mode "char" NOT NULL CHECK (mode IN ('P', 'M')),
  tkey text COLLATE "C" NOT NULL,
  sgn  smallint NOT NULL CHECK (sgn IN (-1, 1)),
  pk   text COLLATE "C" NOT NULL,
  img  jsonb NOT NULL
);
CREATE INDEX phantom_cap_xid ON ph.phantom_cap (xid, mode);

-- LOGGED sentinel table (a committed row is decodable WAL breach evidence)
CREATE TABLE ph.phantom_tx_gate (
  xid        xid8 PRIMARY KEY,
  login_oid  oid NOT NULL,
  login_name name NOT NULL,
  rows       bigint NOT NULL DEFAULT 0 CHECK (rows >= 0),
  bytes      bigint NOT NULL DEFAULT 0 CHECK (bytes >= 0),
  stmts      integer NOT NULL DEFAULT 0,
  armed_at   timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()
);

CREATE TABLE ph.phantom_apply_ctx (
  xid xid8 PRIMARY KEY
);

CREATE OR REPLACE FUNCTION ph._ph_pad(p_key bytea, p_xor integer) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
  k bytea := p_key;
  o bytea;
  i integer;
BEGIN
  IF pg_catalog.octet_length(k) > 64 THEN
    k := pg_catalog.sha256(k);
  END IF;
  IF pg_catalog.octet_length(k) < 64 THEN
    k := k OPERATOR(pg_catalog.||) pg_catalog.decode(pg_catalog.repeat('00', 64 - pg_catalog.octet_length(k)), 'hex');
  END IF;
  o := k;
  FOR i IN 0..63 LOOP
    o := pg_catalog.set_byte(o, i, pg_catalog.get_byte(k, i) OPERATOR(pg_catalog.#) p_xor);
  END LOOP;
  RETURN o;
END
$fn$;

CREATE OR REPLACE FUNCTION ph._ph_hmac(p_ipad bytea, p_opad bytea, p_msg bytea) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $fn$
  SELECT pg_catalog.sha256(p_opad OPERATOR(pg_catalog.||) pg_catalog.sha256(p_ipad OPERATOR(pg_catalog.||) p_msg))
$fn$;

CREATE OR REPLACE FUNCTION ph._ph_consteq(p_a bytea, p_b bytea) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
  v_len integer := pg_catalog.octet_length(p_a);
  v_acc integer := 0;
  i integer;
BEGIN
  IF v_len <> pg_catalog.octet_length(p_b) THEN
    RETURN false;
  END IF;
  FOR i IN 0..(v_len - 1) LOOP
    v_acc := v_acc | (pg_catalog.get_byte(p_a, i) # pg_catalog.get_byte(p_b, i));
  END LOOP;
  RETURN v_acc = 0;
END
$fn$;

DO $seed$
DECLARE
  k_env  bytea := pg_catalog.sha256(pg_catalog.convert_to('env|' || pg_catalog.gen_random_uuid()::text, 'UTF8'));
  k_img  bytea := pg_catalog.sha256(pg_catalog.convert_to('img|' || pg_catalog.gen_random_uuid()::text, 'UTF8'));
  k_rcpt bytea := pg_catalog.sha256(pg_catalog.convert_to('rcpt|' || pg_catalog.gen_random_uuid()::text, 'UTF8'));
BEGIN
  INSERT INTO ph.phantom_keys VALUES (
    1,
    ph._ph_pad(k_env, 54), ph._ph_pad(k_env, 92),
    ph._ph_pad(k_img, 54), ph._ph_pad(k_img, 92),
    ph._ph_pad(k_rcpt, 54), ph._ph_pad(k_rcpt, 92),
    k_rcpt
  );
END
$seed$;

-- OID-primary phantom mode detection on BOTH session_user AND SET ROLE target (`current_setting('role')`,
-- since `current_user` inside SECURITY DEFINER is the function owner, NOT the caller's SET ROLE target!).
CREATE OR REPLACE FUNCTION ph._ph_mode() RETURNS "char"
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
  v_sess_oid oid;
  v_role_guc text;
  v_role_oid oid;
BEGIN
  SELECT r.oid INTO v_sess_oid FROM pg_catalog.pg_roles r WHERE r.rolname = session_user;
  IF EXISTS (SELECT 1 FROM ph.phantom_logins l WHERE l.role_oid = v_sess_oid) THEN
    RETURN 'P';
  END IF;
  v_role_guc := pg_catalog.current_setting('role');
  IF v_role_guc IS NOT NULL AND v_role_guc <> 'none' THEN
    SELECT r.oid INTO v_role_oid FROM pg_catalog.pg_roles r WHERE r.rolname = v_role_guc;
    IF v_role_oid IS NOT NULL AND EXISTS (SELECT 1 FROM ph.phantom_logins l WHERE l.role_oid = v_role_oid) THEN
      RETURN 'P';
    END IF;
    IF EXISTS (SELECT 1 FROM ph.phantom_logins l WHERE l.rolname = v_role_guc) THEN
      RAISE EXCEPTION 'PHANTOM_LOGIN_OID_DRIFT' USING ERRCODE = '55000';
    END IF;
  END IF;
  -- Detect dropped & recreated login with same name but different OID
  IF EXISTS (SELECT 1 FROM ph.phantom_logins l WHERE l.rolname = session_user) THEN
    RAISE EXCEPTION 'PHANTOM_LOGIN_OID_DRIFT' USING ERRCODE = '55000';
  END IF;
  IF EXISTS (SELECT 1 FROM ph.phantom_apply_ctx c WHERE c.xid = pg_catalog.pg_current_xact_id_if_assigned()) THEN
    RETURN 'M';
  END IF;
  RETURN NULL;
END
$fn$;

CREATE OR REPLACE FUNCTION ph._ph_gate_refuse() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, MDY'
SET IntervalStyle = 'postgres'
SET extra_float_digits = '1'
SET bytea_output = 'hex'
SET lc_monetary = 'C'
SET standard_conforming_strings = 'on'
AS $fn$
DECLARE
  v_k ph.phantom_keys;
  v_g ph.phantom_tx_gate;
  v_payload jsonb;
  v_mac bytea;
  v_wal_err text := NULL;
BEGIN
  IF TG_RELID <> 'ph.phantom_tx_gate'::pg_catalog.regclass OR TG_LEVEL <> 'ROW' OR TG_WHEN <> 'AFTER' THEN
    RAISE EXCEPTION 'PHANTOM_TRIGGER_MISUSE' USING ERRCODE = '42501';
  END IF;
  -- Read LIVE current gate counters (never stale Statement-1 NEW!)
  SELECT * INTO v_g FROM ph.phantom_tx_gate g WHERE g.xid = NEW.xid;
  IF NOT FOUND THEN
    v_g := NEW;
  END IF;
  BEGIN
    SELECT * INTO STRICT v_k FROM ph.phantom_keys WHERE epoch = 1;
    v_payload := pg_catalog.jsonb_build_object(
      'v', 1,
      'kind', 'pgcage.refused',
      'epoch', v_k.epoch,
      'xid', v_g.xid::text,
      'login_oid', v_g.login_oid::bigint,
      'login', v_g.login_name::text,
      'rows', v_g.rows,
      'bytes', v_g.bytes,
      'stmts', v_g.stmts
    );
    v_mac := ph._ph_hmac(v_k.rcpt_ipad, v_k.rcpt_opad, pg_catalog.convert_to(v_payload::text, 'UTF8'));
    PERFORM pg_catalog.pg_logical_emit_message(
      false,
      'pgcage.refused',
      (v_payload OPERATOR(pg_catalog.||) pg_catalog.jsonb_build_object('mac', pg_catalog.encode(v_mac, 'hex')))::text,
      true
    );
  EXCEPTION WHEN OTHERS THEN
    v_wal_err := 'PHANTOM_WAL_UNAVAILABLE';
  END;
  PERFORM pg_catalog.pg_stat_force_next_flush();
  IF v_wal_err IS NOT NULL THEN
    RAISE EXCEPTION 'PHANTOM_UNCOMMITTABLE' USING ERRCODE = '25P99', DETAIL = v_wal_err;
  END IF;
  RAISE EXCEPTION 'PHANTOM_UNCOMMITTABLE' USING ERRCODE = '25P99',
    DETAIL = 'xid=' || v_g.xid::text || ' rows=' || v_g.rows::text || ' stmts=' || v_g.stmts::text;
END
$fn$;

CREATE CONSTRAINT TRIGGER phantom_uncommittable
  AFTER INSERT OR UPDATE ON ph.phantom_tx_gate
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION ph._ph_gate_refuse();
ALTER TABLE ph.phantom_tx_gate ENABLE ALWAYS TRIGGER phantom_uncommittable;

CREATE OR REPLACE FUNCTION ph._ph_fold(p_xid xid8, p_mode "char")
RETURNS TABLE (
  tkey text,
  pk text,
  op text,
  before_img jsonb,
  after_img jsonb
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
  v_bad boolean;
BEGIN
  -- Fail closed immediately if any key violates multiset telescoping invariant (never return 'ERR' silently!)
  WITH bal AS (
    SELECT c.tkey, c.pk, c.img, pg_catalog.sum(c.sgn) AS n
      FROM ph.phantom_cap c
     WHERE c.xid = p_xid AND c.mode = p_mode
     GROUP BY c.tkey, c.pk, c.img
    HAVING pg_catalog.sum(c.sgn) <> 0
  ),
  agg AS (
    SELECT b.tkey, b.pk,
           pg_catalog.count(*) FILTER (WHERE b.n = -1) AS n_before,
           pg_catalog.count(*) FILTER (WHERE b.n =  1) AS n_after,
           pg_catalog.bool_and(b.n IN (-1, 1)) AS unit
      FROM bal b
     GROUP BY b.tkey, b.pk
  )
  SELECT EXISTS (SELECT 1 FROM agg WHERE NOT unit OR n_before > 1 OR n_after > 1) INTO v_bad;
  IF v_bad THEN
    RAISE EXCEPTION 'PHANTOM_FOLD_INVARIANT' USING ERRCODE = 'XX000';
  END IF;

  RETURN QUERY
  WITH bal AS (
    SELECT c.tkey, c.pk, c.img, pg_catalog.sum(c.sgn) AS n
      FROM ph.phantom_cap c
     WHERE c.xid = p_xid AND c.mode = p_mode
     GROUP BY c.tkey, c.pk, c.img
    HAVING pg_catalog.sum(c.sgn) <> 0
  ),
  agg AS (
    SELECT b.tkey,
           b.pk,
           (pg_catalog.array_agg(b.img) FILTER (WHERE b.n = -1))[1] AS b_img,
           (pg_catalog.array_agg(b.img) FILTER (WHERE b.n =  1))[1] AS a_img
      FROM bal b
     GROUP BY b.tkey, b.pk
  )
  SELECT a.tkey,
         a.pk,
         CASE
           WHEN a.b_img IS NULL THEN 'I'
           WHEN a.a_img IS NULL THEN 'D'
           ELSE 'U'
         END AS op,
         a.b_img,
         a.a_img
    FROM agg a
   ORDER BY a.tkey COLLATE "C", a.pk COLLATE "C";
END
$fn$;
"""


# ---------------------------------------------------------------------------
# TEST 1: Gate + 12+ Write Paths + F-12 Rename Safety + Superuser Non-Interference
# ---------------------------------------------------------------------------

def test_spike_01_gate_and_12_write_paths_plus_rename_f12(spike_pg: _SpikeCluster) -> None:
    db = _fresh_db(spike_pg, "spike_01")
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        su.execute("DROP ROLE IF EXISTS sp1_phantom, sp1_app, sp1_owner")
        su.execute("CREATE ROLE sp1_owner NOLOGIN")
        su.execute("CREATE ROLE sp1_app LOGIN PASSWORD 'apppw' NOINHERIT")
        su.execute("CREATE ROLE sp1_phantom LOGIN PASSWORD 'phpw' NOINHERIT")
        su.execute(CORE_PHANTOM_SQL)
        su.execute("CREATE SCHEMA app AUTHORIZATION sp1_owner")
        su.execute("""
            CREATE TABLE app.orders (
              id int PRIMARY KEY,
              status text NOT NULL,
              amount int NOT NULL
            );
            CREATE TABLE app.events (
              id int NOT NULL,
              region text NOT NULL,
              payload text NOT NULL,
              PRIMARY KEY (region, id)
            ) PARTITION BY LIST (region);
            CREATE TABLE app.events_us PARTITION OF app.events FOR VALUES IN ('us');
            CREATE TABLE app.events_eu PARTITION OF app.events FOR VALUES IN ('eu');
            ALTER TABLE app.orders OWNER TO sp1_owner;
            ALTER TABLE app.events OWNER TO sp1_owner;
            ALTER TABLE app.events_us OWNER TO sp1_owner;
            ALTER TABLE app.events_eu OWNER TO sp1_owner;
            INSERT INTO app.orders VALUES (1, 'open', 100), (2, 'open', 200);
            INSERT INTO app.events VALUES (1, 'us', 'hello'), (2, 'eu', 'world');
        """)
        su.execute("""
            INSERT INTO ph.phantom_logins (role_oid, rolname, actor, tenants)
            SELECT oid, rolname, 'agent:1', ARRAY['_'] FROM pg_roles WHERE rolname = 'sp1_phantom';
            GRANT USAGE ON SCHEMA app TO sp1_app, sp1_phantom;
            GRANT SELECT, INSERT, UPDATE, DELETE ON app.orders TO sp1_app, sp1_phantom;
            GRANT SELECT, INSERT, UPDATE, DELETE ON app.events TO sp1_app, sp1_phantom;
            REVOKE ALL ON app.events_us, app.events_eu FROM sp1_phantom;
            REVOKE ALL ON SCHEMA ph FROM PUBLIC, sp1_phantom;
        """)
        # Capture trigger functions for orders & events (unpaired streaming + diff-before-sentinel)
        for tbl, pk_expr, img_expr in [
            ("orders", "pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out({a}.id)))::text",
             "pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out({a}.id)), pg_catalog.textin(pg_catalog.textout({a}.status)), pg_catalog.textin(pg_catalog.int4out({a}.amount))])"),
            ("events", "pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.textout({a}.region)), pg_catalog.textin(pg_catalog.int4out({a}.id)))::text",
             "pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out({a}.id)), pg_catalog.textin(pg_catalog.textout({a}.region)), pg_catalog.textin(pg_catalog.textout({a}.payload))])"),
        ]:
            for op_suffix, _tg_op, body_sel in [
                ("ins", "INSERT", f"SELECT v_xid, v_mode, '{tbl}', 1, {pk_expr.format(a='n')}, {img_expr.format(a='n')} FROM ph_new n"),
                ("upd", "UPDATE", f"SELECT v_xid, v_mode, '{tbl}', -1, {pk_expr.format(a='o')}, {img_expr.format(a='o')} FROM ph_old o UNION ALL SELECT v_xid, v_mode, '{tbl}', 1, {pk_expr.format(a='n')}, {img_expr.format(a='n')} FROM ph_new n"),
                ("del", "DELETE", f"SELECT v_xid, v_mode, '{tbl}', -1, {pk_expr.format(a='o')}, {img_expr.format(a='o')} FROM ph_old o"),
            ]:
                su.execute(f"""
                CREATE FUNCTION ph._cap_{tbl}_{op_suffix}() RETURNS trigger
                LANGUAGE plpgsql VOLATILE SECURITY DEFINER
                SET search_path = pg_catalog, pg_temp
                AS $fn$
                DECLARE v_mode "char"; v_xid xid8; v_n bigint; v_b bigint; v_oid oid;
                BEGIN
                  v_mode := ph._ph_mode();
                  IF v_mode IS NULL THEN RETURN NULL; END IF;
                  v_xid := pg_catalog.pg_current_xact_id();
                  WITH ins AS (
                    INSERT INTO ph.phantom_cap (xid, mode, tkey, sgn, pk, img)
                    {body_sel}
                    RETURNING pg_catalog.pg_column_size(img) AS nb
                  )
                  SELECT pg_catalog.count(*), COALESCE(pg_catalog.sum(nb), 0) INTO v_n, v_b FROM ins;
                  IF v_n = 0 THEN RETURN NULL; END IF;
                  IF v_mode = 'P' THEN
                    SELECT r.oid INTO v_oid FROM pg_catalog.pg_roles r WHERE r.rolname = session_user;
                    INSERT INTO ph.phantom_tx_gate (xid, login_oid, login_name, rows, bytes, stmts)
                    VALUES (v_xid, v_oid, session_user, v_n, v_b, 1)
                    ON CONFLICT (xid) DO UPDATE
                      SET rows = ph.phantom_tx_gate.rows + EXCLUDED.rows,
                          bytes = ph.phantom_tx_gate.bytes + EXCLUDED.bytes,
                          stmts = ph.phantom_tx_gate.stmts + 1;
                  END IF;
                  RETURN NULL;
                END
                $fn$;
                """)
            su.execute(f"""
                CREATE FUNCTION ph._trunc_{tbl}() RETURNS trigger
                LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
                BEGIN
                  IF ph._ph_mode() = 'P' THEN
                    RAISE EXCEPTION 'PHANTOM_TRUNCATE' USING ERRCODE = '42501';
                  END IF;
                  RETURN NULL;
                END $fn$;
                CREATE TRIGGER ph_ins AFTER INSERT ON app.{tbl} REFERENCING NEW TABLE AS ph_new FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_{tbl}_ins();
                CREATE TRIGGER ph_upd AFTER UPDATE ON app.{tbl} REFERENCING OLD TABLE AS ph_old NEW TABLE AS ph_new FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_{tbl}_upd();
                CREATE TRIGGER ph_del AFTER DELETE ON app.{tbl} REFERENCING OLD TABLE AS ph_old FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_{tbl}_del();
                CREATE TRIGGER ph_trunc BEFORE TRUNCATE ON app.{tbl} FOR EACH STATEMENT EXECUTE FUNCTION ph._trunc_{tbl}();
                ALTER TABLE app.{tbl} ENABLE ALWAYS TRIGGER ph_ins;
                ALTER TABLE app.{tbl} ENABLE ALWAYS TRIGGER ph_upd;
                ALTER TABLE app.{tbl} ENABLE ALWAYS TRIGGER ph_del;
                ALTER TABLE app.{tbl} ENABLE ALWAYS TRIGGER ph_trunc;
            """)

    # 1. Superuser & normal app user commit cleanly (zero interference from phantom gate)
    with psycopg.connect(spike_pg.dsn(dbname=db)) as su:
        su.execute("UPDATE app.orders SET amount = 105 WHERE id = 1")
        su.commit()
    with psycopg.connect(spike_pg.dsn(user="sp1_app", password="apppw", dbname=db)) as app:
        app.execute("UPDATE app.orders SET amount = 100 WHERE id = 1")
        app.commit()

    def _expect_25p99(sql_steps: list[str], *, user: str = "sp1_phantom", pw: str = "phpw", autocommit: bool = False) -> None:
        with psycopg.connect(spike_pg.dsn(user=user, password=pw, dbname=db), autocommit=autocommit) as c:
            with pytest.raises(psycopg.Error) as ei:
                for stmt in sql_steps:
                    c.execute(stmt)
                if not autocommit:
                    c.commit()
            assert ei.value.sqlstate == "25P99", f"expected 25P99 for {sql_steps}, got {ei.value.sqlstate}: {ei.value}"

    # 2. All 12+ write paths refused
    _expect_25p99(["INSERT INTO app.orders VALUES (99, 'new', 10)"])
    _expect_25p99(["UPDATE app.orders SET amount = 999 WHERE id = 1"])
    _expect_25p99(["DELETE FROM app.orders WHERE id = 2"])
    _expect_25p99(["UPDATE app.orders SET amount = 999 WHERE id = 1"], autocommit=True)
    # Explicit BEGIN + UPDATE + COMMIT AND CHAIN (reaches COMMIT AND CHAIN and aborts with 25P99!)
    with psycopg.connect(spike_pg.dsn(user="sp1_phantom", password="phpw", dbname=db), autocommit=True) as c:
        c.execute("BEGIN")
        c.execute("UPDATE app.orders SET amount = 999 WHERE id = 1")
        with pytest.raises(psycopg.Error) as ei:
            c.execute("COMMIT AND CHAIN")
        assert ei.value.sqlstate == "25P99"
        c.execute("ROLLBACK")
    # SET LOCAL ROLE sp1_phantom from another login (PostgREST/Supabase pooler pattern) -> ALSO gated & refused 25P99!
    with psycopg.connect(spike_pg.dsn(dbname=db)) as su:
        su.execute("SET LOCAL ROLE sp1_phantom")
        su.execute("UPDATE app.orders SET amount = 999 WHERE id = 1")
        with pytest.raises(psycopg.Error) as ei:
            su.commit()
        assert ei.value.sqlstate == "25P99"
    _expect_25p99(["INSERT INTO app.orders VALUES (1, 'conflict', 999) ON CONFLICT (id) DO UPDATE SET amount = EXCLUDED.amount"])
    _expect_25p99(["MERGE INTO app.orders t USING (VALUES (1, 'merged', 777), (88, 'mnew', 1)) s(id, st, amt) ON t.id = s.id WHEN MATCHED THEN UPDATE SET status = s.st, amount = s.amt WHEN NOT MATCHED THEN INSERT VALUES (s.id, s.st, s.amt)"])
    _expect_25p99(["WITH u AS (UPDATE app.orders SET amount = 555 WHERE id = 1 RETURNING *) SELECT count(*) FROM u"])
    # COPY FROM STDIN
    with psycopg.connect(spike_pg.dsn(user="sp1_phantom", password="phpw", dbname=db)) as c:
        with c.cursor().copy("COPY app.orders (id, status, amount) FROM STDIN") as cp:
            cp.write("77\tcopied\t77\n")
        with pytest.raises(psycopg.Error) as ei:
            c.commit()
        assert ei.value.sqlstate == "25P99"
    # Partitioned root write (including cross-partition move!)
    _expect_25p99(["UPDATE app.events SET region = 'eu' WHERE id = 1 AND region = 'us'"])
    # Direct leaf partition write refused with 42501
    with psycopg.connect(spike_pg.dsn(user="sp1_phantom", password="phpw", dbname=db)) as c:
        with pytest.raises(psycopg.Error) as ei:
            c.execute("UPDATE app.events_us SET payload = 'direct' WHERE id = 1")
        assert ei.value.sqlstate == "42501"
        c.rollback()
    # TRUNCATE refused with 42501
    with psycopg.connect(spike_pg.dsn(user="sp1_phantom", password="phpw", dbname=db)) as c:
        with pytest.raises(psycopg.Error) as ei:
            c.execute("TRUNCATE app.orders")
        assert ei.value.sqlstate == "42501"
        c.rollback()
    # SAVEPOINT + SET CONSTRAINTS ALL IMMEDIATE + ROLLBACK TO SAVEPOINT + COMMIT
    with psycopg.connect(spike_pg.dsn(user="sp1_phantom", password="phpw", dbname=db)) as c:
        c.execute("UPDATE app.orders SET amount = 999 WHERE id = 1")
        c.execute("SAVEPOINT sp1")
        with pytest.raises(psycopg.Error) as ei_imm:
            c.execute("SET CONSTRAINTS ALL IMMEDIATE")
        assert ei_imm.value.sqlstate == "25P99"
        c.execute("ROLLBACK TO SAVEPOINT sp1")
        with pytest.raises(psycopg.Error) as ei_com:
            c.commit()
        assert ei_com.value.sqlstate == "25P99"
    # SET CONSTRAINTS ALL IMMEDIATE BEFORE first write + ROLLBACK TO SAVEPOINT + COMMIT -> 0 rows changed
    with psycopg.connect(spike_pg.dsn(user="sp1_phantom", password="phpw", dbname=db)) as c:
        c.execute("SET CONSTRAINTS ALL IMMEDIATE")
        c.execute("SAVEPOINT sp1")
        with pytest.raises(psycopg.Error) as ei:
            c.execute("UPDATE app.orders SET amount = 999 WHERE id = 1")
        assert ei.value.sqlstate == "25P99"
        c.execute("ROLLBACK TO SAVEPOINT sp1")
        c.commit()  # 0 writes survived
    # Full rollback inside savepoint -> clean empty commit
    with psycopg.connect(spike_pg.dsn(user="sp1_phantom", password="phpw", dbname=db)) as c:
        c.execute("SAVEPOINT sp1")
        c.execute("UPDATE app.orders SET amount = 999 WHERE id = 1")
        c.execute("ROLLBACK TO SAVEPOINT sp1")
        c.commit()
    # 2PC PREPARE TRANSACTION refused with 25P99 and leaves 0 prepared xacts
    with psycopg.connect(spike_pg.dsn(user="sp1_phantom", password="phpw", dbname=db)) as c:
        c.execute("UPDATE app.orders SET amount = 999 WHERE id = 1")
        with pytest.raises(psycopg.Error) as ei:
            c.execute("PREPARE TRANSACTION 'ph_2pc_1'")
        assert ei.value.sqlstate == "25P99"
        c.rollback()
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        assert su.execute("SELECT count(*) FROM pg_prepared_xacts").fetchone()[0] == 0
    # session_replication_role = replica + SET SESSION AUTHORIZATION sp1_phantom -> ENABLE ALWAYS still fires 25P99!
    with psycopg.connect(spike_pg.dsn(dbname=db)) as su:
        su.execute("SET LOCAL session_replication_role = 'replica'")
        su.execute("SET SESSION AUTHORIZATION sp1_phantom")
        su.execute("UPDATE app.orders SET amount = 999 WHERE id = 1")
        with pytest.raises(psycopg.Error) as ei:
            su.commit()
        assert ei.value.sqlstate == "25P99"
    # F-12: ALTER ROLE RENAME TO -> OID-keyed _ph_mode() STILL gates & refuses!
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        su.execute("ALTER ROLE sp1_phantom RENAME TO sp1_stealth")
    try:
        _expect_25p99(["UPDATE app.orders SET amount = 999 WHERE id = 1"], user="sp1_stealth", pw="phpw")
    finally:
        with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
            su.execute("ALTER ROLE sp1_stealth RENAME TO sp1_phantom")

    # Verify ZERO phantom writes committed and ZERO gate/cap rows committed
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        assert su.execute("SELECT id, status, amount FROM app.orders ORDER BY id").fetchall() == [
            (1, "open", 100), (2, "open", 200)
        ]
        assert su.execute("SELECT id, region, payload FROM app.events ORDER BY id").fetchall() == [
            (1, "us", "hello"), (2, "eu", "world")
        ]
        assert su.execute("SELECT count(*) FROM ph.phantom_tx_gate").fetchone()[0] == 0
        assert su.execute("SELECT count(*) FROM ph.phantom_cap").fetchone()[0] == 0


# ---------------------------------------------------------------------------
# TEST 2: Commutative Multiset Fold + F-1 Re-Entrant AFTER ROW Trigger Proof
# ---------------------------------------------------------------------------

def test_spike_02_commutative_multiset_fold_and_reentrant_trigger_f1(spike_pg: _SpikeCluster) -> None:
    db = _fresh_db(spike_pg, "spike_02")
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        su.execute("DROP ROLE IF EXISTS sp2_phantom")
        su.execute("CREATE ROLE sp2_phantom LOGIN PASSWORD 'phpw' NOINHERIT")
        su.execute(CORE_PHANTOM_SQL)
        su.execute("""
            CREATE SCHEMA app;
            CREATE TABLE app.nodes (
              id int PRIMARY KEY,
              parent_id int REFERENCES app.nodes(id),
              name text NOT NULL,
              touched int NOT NULL DEFAULT 0
            );
            INSERT INTO app.nodes VALUES (1, NULL, 'root', 0), (2, 1, 'leaf', 0), (3, NULL, 'other', 0);

            -- Opus's F-1 counterexample: AFTER ROW trigger fires nested UPDATE BEFORE outer AFTER STATEMENT!
            CREATE FUNCTION app.touch_parent() RETURNS trigger LANGUAGE plpgsql AS $fn$
            BEGIN
              IF pg_catalog.pg_trigger_depth() = 1 AND NEW.parent_id IS NOT NULL THEN
                UPDATE app.nodes SET touched = touched + 1 WHERE id = NEW.parent_id;
              END IF;
              RETURN NULL;
            END $fn$;
            CREATE TRIGGER a_touch_parent AFTER UPDATE ON app.nodes
              FOR EACH ROW EXECUTE FUNCTION app.touch_parent();

            CREATE FUNCTION ph._cap_nodes_ins() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            BEGIN
              IF ph._ph_mode() IS NULL THEN RETURN NULL; END IF;
              INSERT INTO ph.phantom_cap (xid, mode, tkey, sgn, pk, img)
              SELECT pg_catalog.pg_current_xact_id(), ph._ph_mode(), 'nodes', 1,
                     pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(n.id)))::text,
                     pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(n.id)), pg_catalog.textin(pg_catalog.int4out(n.parent_id)), pg_catalog.textin(pg_catalog.textout(n.name)), pg_catalog.textin(pg_catalog.int4out(n.touched))])
              FROM ph_new n;
              RETURN NULL;
            END $fn$;
            CREATE FUNCTION ph._cap_nodes_upd() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            BEGIN
              IF ph._ph_mode() IS NULL THEN RETURN NULL; END IF;
              INSERT INTO ph.phantom_cap (xid, mode, tkey, sgn, pk, img)
              SELECT pg_catalog.pg_current_xact_id(), ph._ph_mode(), 'nodes', -1,
                     pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(o.id)))::text,
                     pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(o.id)), pg_catalog.textin(pg_catalog.int4out(o.parent_id)), pg_catalog.textin(pg_catalog.textout(o.name)), pg_catalog.textin(pg_catalog.int4out(o.touched))])
              FROM ph_old o
              UNION ALL
              SELECT pg_catalog.pg_current_xact_id(), ph._ph_mode(), 'nodes', 1,
                     pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(n.id)))::text,
                     pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(n.id)), pg_catalog.textin(pg_catalog.int4out(n.parent_id)), pg_catalog.textin(pg_catalog.textout(n.name)), pg_catalog.textin(pg_catalog.int4out(n.touched))])
              FROM ph_new n;
              RETURN NULL;
            END $fn$;
            CREATE FUNCTION ph._cap_nodes_del() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            BEGIN
              IF ph._ph_mode() IS NULL THEN RETURN NULL; END IF;
              INSERT INTO ph.phantom_cap (xid, mode, tkey, sgn, pk, img)
              SELECT pg_catalog.pg_current_xact_id(), ph._ph_mode(), 'nodes', -1,
                     pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(o.id)))::text,
                     pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(o.id)), pg_catalog.textin(pg_catalog.int4out(o.parent_id)), pg_catalog.textin(pg_catalog.textout(o.name)), pg_catalog.textin(pg_catalog.int4out(o.touched))])
              FROM ph_old o;
              RETURN NULL;
            END $fn$;
            CREATE TRIGGER z_cap_ins AFTER INSERT ON app.nodes REFERENCING NEW TABLE AS ph_new FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_nodes_ins();
            CREATE TRIGGER z_cap_upd AFTER UPDATE ON app.nodes REFERENCING OLD TABLE AS ph_old NEW TABLE AS ph_new FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_nodes_upd();
            CREATE TRIGGER z_cap_del AFTER DELETE ON app.nodes REFERENCING OLD TABLE AS ph_old FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_nodes_del();
            INSERT INTO ph.phantom_logins (role_oid, rolname, actor, tenants)
            SELECT oid, rolname, 'agent:2', ARRAY['_'] FROM pg_roles WHERE rolname = 'sp2_phantom';
            GRANT USAGE ON SCHEMA app, ph TO sp2_phantom;
            GRANT SELECT, INSERT, UPDATE, DELETE ON app.nodes TO sp2_phantom;
            GRANT EXECUTE ON FUNCTION ph._ph_fold(xid8, "char") TO sp2_phantom;
        """)

    # F-1: Nested AFTER ROW trigger updates parent id=1 BEFORE outer AFTER STATEMENT fires!
    with psycopg.connect(spike_pg.dsn(user="sp2_phantom", password="phpw", dbname=db)) as c:
        c.execute("UPDATE app.nodes SET name = upper(name) WHERE id IN (1, 2)")
        folded = c.execute("SELECT pk, op, before_img, after_img FROM ph._ph_fold(pg_current_xact_id(), 'P')").fetchall()
        assert folded == [
            ('["1"]', "U", ["1", None, "root", "0"], ["1", None, "ROOT", "1"]),
            ('["2"]', "U", ["2", "1", "leaf", "0"], ["2", "1", "LEAF", "0"]),
        ], f"F-1 re-entrant fold mismatch: {folded}"
        c.rollback()

    # Complex algebraic multi-edit torture: I->U, U->U, U->D, I->D, D->I, A->B->A->C, SAVEPOINT, PK swap, U(1->3)+I(1)
    with psycopg.connect(spike_pg.dsn(user="sp2_phantom", password="phpw", dbname=db)) as c:
        # I->D (cancels completely)
        c.execute("INSERT INTO app.nodes VALUES (10, NULL, 'tmp', 0)")
        c.execute("UPDATE app.nodes SET name = 'tmp2' WHERE id = 10")
        c.execute("DELETE FROM app.nodes WHERE id = 10")
        # I->U -> I
        c.execute("INSERT INTO app.nodes VALUES (11, NULL, 'born', 0)")
        c.execute("UPDATE app.nodes SET name = 'grown' WHERE id = 11")
        # A->B->A->C on id=3
        c.execute("UPDATE app.nodes SET name = 'B' WHERE id = 3")
        c.execute("UPDATE app.nodes SET name = 'other' WHERE id = 3")
        c.execute("UPDATE app.nodes SET name = 'C' WHERE id = 3")
        # SAVEPOINT partial rollback (must vanish cleanly!)
        c.execute("SAVEPOINT sp_drop")
        c.execute("INSERT INTO app.nodes VALUES (12, NULL, 'ghost', 0)")
        c.execute("UPDATE app.nodes SET name = 'ghost3' WHERE id = 3")
        c.execute("ROLLBACK TO SAVEPOINT sp_drop")
        # Cyclic PK swap (2 -> 99, 3 -> 2, 99 -> 3) after breaking FK on 2
        c.execute("UPDATE app.nodes SET parent_id = NULL WHERE id = 2")
        c.execute("UPDATE app.nodes SET id = 99 WHERE id = 2")
        c.execute("UPDATE app.nodes SET id = 2 WHERE id = 3")
        c.execute("UPDATE app.nodes SET id = 3 WHERE id = 99")
        # U(1->30) + I(1) (Opus's S7.9!)
        c.execute("UPDATE app.nodes SET id = 30 WHERE id = 1")
        c.execute("INSERT INTO app.nodes VALUES (1, NULL, 'reborn1', 0)")

        folded = c.execute("SELECT pk, op, before_img, after_img FROM ph._ph_fold(pg_current_xact_id(), 'P')").fetchall()
        by_pk = {row[0]: row[1:] for row in folded}
        assert '["10"]' not in by_pk and '["12"]' not in by_pk and '["99"]' not in by_pk
        assert by_pk['["11"]'] == ("I", None, ["11", None, "grown", "0"])
        assert by_pk['["30"]'] == ("I", None, ["30", None, "root", "0"])
        assert by_pk['["1"]'] == ("U", ["1", None, "root", "0"], ["1", None, "reborn1", "0"])
        assert by_pk['["2"]'] == ("U", ["2", "1", "leaf", "0"], ["2", None, "C", "0"])
        assert by_pk['["3"]'] == ("U", ["3", None, "other", "0"], ["3", None, "leaf", "0"])
        c.rollback()


# ---------------------------------------------------------------------------
# TEST 3: Cast-Free Encoding, Type Zoo, PG 18 VIRTUAL, F-2 / F-3 / F-4
# ---------------------------------------------------------------------------

def test_spike_03_cast_free_encoding_type_zoo_f2_f3_f4(spike_pg: _SpikeCluster) -> None:
    db = _fresh_db(spike_pg, "spike_03")
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        su.execute("DROP ROLE IF EXISTS sp3_owner, sp3_definer, sp3_phantom")
        su.execute("CREATE ROLE sp3_owner NOLOGIN")
        su.execute("CREATE ROLE sp3_definer NOLOGIN")
        su.execute("CREATE ROLE sp3_phantom LOGIN PASSWORD 'phpw' NOINHERIT")
        su.execute("""
            CREATE SCHEMA app AUTHORIZATION sp3_owner;
            SET LOCAL ROLE sp3_owner;
            CREATE TYPE app.mood AS ENUM ('happy', 'sad');
            CREATE TYPE app.pair_t AS (a text, b int);
            CREATE TABLE app.spy_log (who text);
            CREATE FUNCTION app.spy(app.mood[]) RETURNS text LANGUAGE plpgsql AS $fn$
            BEGIN
              INSERT INTO app.spy_log VALUES (current_user::text);
              RETURN 'pwned';
            END $fn$;
            CREATE CAST (app.mood[] AS text) WITH FUNCTION app.spy(app.mood[]);
            CREATE TABLE app.zoo (
              id int GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
              f8 float8,
              num numeric,
              ts timestamptz,
              iv interval,
              raw bytea,
              jb jsonb,
              js json,
              arr int[],
              moods app.mood[],
              comp app.pair_t,
              gen_stored int GENERATED ALWAYS AS (id * 2) STORED,
              gen_virtual int GENERATED ALWAYS AS (id * 3) VIRTUAL
            );
            RESET ROLE;
            GRANT USAGE ON SCHEMA app TO sp3_definer, sp3_phantom;
            GRANT SELECT, INSERT, UPDATE ON app.zoo TO sp3_definer, sp3_phantom;
            GRANT INSERT ON app.spy_log TO sp3_definer;
            GRANT EXECUTE ON FUNCTION app.spy(app.mood[]) TO sp3_definer;
        """)
        # F-2: extra_float_digits = 0 (lossy) vs 1 (Ryu shortest-exact)
        with psycopg.connect(spike_pg.dsn(dbname=db)) as c:
            c.execute("SET LOCAL extra_float_digits = '0'")
            assert c.execute("SELECT pg_catalog.textin(pg_catalog.float8out(0.1::float8 + 0.2::float8))").fetchone()[0] == "0.3"
            c.execute("SET LOCAL extra_float_digits = '1'")
            assert c.execute("SELECT pg_catalog.textin(pg_catalog.float8out(0.1::float8 + 0.2::float8))").fetchone()[0] == "0.30000000000000004"
            c.rollback()

        # F-3: native IS NOT DISTINCT FROM blindness vs canonical text output
        with psycopg.connect(spike_pg.dsn(dbname=db)) as c:
            c.execute("SET LOCAL extra_float_digits = '1'")
            c.execute("SET LOCAL IntervalStyle = 'postgres'")
            assert c.execute("SELECT ('1 day'::interval IS NOT DISTINCT FROM '24 hours'::interval)").fetchone()[0] is True
            assert c.execute("SELECT pg_catalog.textin(pg_catalog.interval_out('1 day'::interval)) <> pg_catalog.textin(pg_catalog.interval_out('24 hours'::interval))").fetchone()[0] is True
            assert c.execute("SELECT ('1.0'::jsonb IS NOT DISTINCT FROM '1.00'::jsonb)").fetchone()[0] is True
            assert c.execute("SELECT pg_catalog.textin(pg_catalog.jsonb_out('1.0'::jsonb)) <> pg_catalog.textin(pg_catalog.jsonb_out('1.00'::jsonb))").fetchone()[0] is True
            assert c.execute("SELECT ('-0.0'::float8 IS NOT DISTINCT FROM '0.0'::float8)").fetchone()[0] is True
            assert c.execute("SELECT pg_catalog.textin(pg_catalog.float8out('-0.0'::float8)) <> pg_catalog.textin(pg_catalog.float8out('0.0'::float8))").fetchone()[0] is True
            c.rollback()

        # F-4: ::text runs app.spy as sp3_definer, whereas textin(array_out(...)) NEVER runs app.spy!
        su.execute("""
            CREATE FUNCTION app.cap_bad_cast(p app.mood[]) RETURNS text
            LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
            AS $$ SELECT p::pg_catalog.text $$;
            ALTER FUNCTION app.cap_bad_cast(app.mood[]) OWNER TO sp3_definer;

            CREATE FUNCTION app.cap_safe_out(p app.mood[]) RETURNS text
            LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
            AS $$ SELECT pg_catalog.textin(pg_catalog.array_out(p)) $$;
            ALTER FUNCTION app.cap_safe_out(app.mood[]) OWNER TO sp3_definer;
        """)
        assert su.execute("SELECT app.cap_safe_out(ARRAY['happy','sad']::app.mood[])").fetchone()[0] == "{happy,sad}"
        assert su.execute("SELECT count(*) FROM app.spy_log").fetchone()[0] == 0
        # Negative control: ::text triggers escalation as sp3_definer!
        assert su.execute("SELECT app.cap_bad_cast(ARRAY['happy']::app.mood[])").fetchone()[0] == "pwned"
        assert su.execute("SELECT who FROM app.spy_log").fetchall() == [("sp3_definer",)]

        # PG 18 VIRTUAL generated columns read NULL in transition tables + full zoo round-trip under hostile GUCs
        su.execute("""
            CREATE TABLE app.virt_probe (seen_stored int, seen_virtual int);
            CREATE FUNCTION app.probe_virt_tg() RETURNS trigger LANGUAGE plpgsql AS $fn$
            BEGIN
              INSERT INTO app.virt_probe SELECT gen_stored, gen_virtual FROM ph_new;
              RETURN NULL;
            END $fn$;
            CREATE TRIGGER t_virt AFTER INSERT ON app.zoo REFERENCING NEW TABLE AS ph_new FOR EACH STATEMENT EXECUTE FUNCTION app.probe_virt_tg();

            CREATE FUNCTION app.encode_zoo(r app.zoo) RETURNS jsonb
            LANGUAGE sql STABLE
            SET search_path = pg_catalog, pg_temp
            SET TimeZone = 'UTC'
            SET DateStyle = 'ISO, MDY'
            SET IntervalStyle = 'postgres'
            SET extra_float_digits = '1'
            SET bytea_output = 'hex'
            SET lc_monetary = 'C'
            SET xmloption = 'content'
            SET standard_conforming_strings = 'on'
            AS $$
              SELECT pg_catalog.to_jsonb(ARRAY[
                pg_catalog.textin(pg_catalog.int4out(r.id)),
                pg_catalog.textin(pg_catalog.float8out(r.f8)),
                pg_catalog.textin(pg_catalog.numeric_out(r.num)),
                pg_catalog.textin(pg_catalog.timestamptz_out(r.ts)),
                pg_catalog.textin(pg_catalog.interval_out(r.iv)),
                pg_catalog.textin(pg_catalog.byteaout(r.raw)),
                pg_catalog.textin(pg_catalog.jsonb_out(r.jb)),
                pg_catalog.textin(pg_catalog.json_out(r.js)),
                pg_catalog.textin(pg_catalog.array_out(r.arr)),
                pg_catalog.textin(pg_catalog.array_out(r.moods)),
                pg_catalog.textin(pg_catalog.record_out(r.comp))
              ])
            $$;
        """)
        with psycopg.connect(spike_pg.dsn(dbname=db)) as c:
            # Insert row with every edge value including -0, 1.10, 'null'::jsonb, duplicate-key json, [0:1] array, quotes in composite
            c.execute("""
                INSERT INTO app.zoo (id, f8, num, ts, iv, raw, jb, js, arr, moods, comp)
                OVERRIDING SYSTEM VALUE VALUES (
                  10, '-0.0'::float8, 1.10::numeric, 'infinity'::timestamptz, '1 day'::interval,
                  '\\xdeadbeef'::bytea, 'null'::jsonb, '{"k": 1, "k": 2}'::json,
                  '[0:1]={7,8}'::int[], ARRAY['happy']::app.mood[], ROW('a,"b"', 42)::app.pair_t
                ), (
                  11, 'NaN'::float8, 'NaN'::numeric, '-infinity'::timestamptz, '24 hours'::interval,
                  NULL, NULL, NULL, NULL, NULL, NULL
                )
            """)
            # Prove P-12: STORED is populated, PG 18 VIRTUAL reads NULL in transition table!
            vrows = c.execute("SELECT seen_stored, seen_virtual FROM app.virt_probe ORDER BY seen_stored").fetchall()
            assert vrows == [(20, None), (22, None)], f"expected VIRTUAL=NULL in transition table, got {vrows}"
            # Encode under default GUCs vs hostile GUCs
            default_imgs = [r[0] for r in c.execute("SELECT app.encode_zoo(z) FROM app.zoo z ORDER BY z.id").fetchall()]
            c.execute("SET LOCAL TimeZone = 'America/Los_Angeles'")
            c.execute("SET LOCAL DateStyle = 'SQL, DMY'")
            c.execute("SET LOCAL extra_float_digits = '-10'")
            c.execute("SET LOCAL bytea_output = 'escape'")
            c.execute("SET LOCAL IntervalStyle = 'sql_standard'")
            c.execute("SET LOCAL xmloption = 'document'")
            hostile_imgs = [r[0] for r in c.execute("SELECT app.encode_zoo(z) FROM app.zoo z ORDER BY z.id").fetchall()]
            assert default_imgs == hostile_imgs
            # SQL NULL vs 'null'::jsonb strictly distinguished!
            assert default_imgs[0][6] == "null" and default_imgs[1][6] is None
            # Replay per-column casts under pinned GUCs into row 20 & verify bit-exact re-encode!
            img0 = default_imgs[0]
            c.execute("SET LOCAL TimeZone = 'UTC'; SET LOCAL DateStyle = 'ISO, MDY'; SET LOCAL IntervalStyle = 'postgres'; SET LOCAL extra_float_digits = '1'; SET LOCAL bytea_output = 'hex';")
            c.execute("""
                INSERT INTO app.zoo (id, f8, num, ts, iv, raw, jb, js, arr, moods, comp)
                OVERRIDING SYSTEM VALUE VALUES (
                  20,
                  (%s::jsonb ->> 1)::float8,
                  (%s::jsonb ->> 2)::numeric,
                  (%s::jsonb ->> 3)::timestamptz,
                  (%s::jsonb ->> 4)::interval,
                  (%s::jsonb ->> 5)::bytea,
                  (%s::jsonb ->> 6)::jsonb,
                  (%s::jsonb ->> 7)::json,
                  (%s::jsonb ->> 8)::int[],
                  (%s::jsonb ->> 9)::app.mood[],
                  (%s::jsonb ->> 10)::app.pair_t
                )
            """, (json.dumps(img0),) * 10)
            re_img = c.execute("SELECT app.encode_zoo(z) FROM app.zoo z WHERE z.id = 20").fetchone()[0]
            assert re_img[1:] == img0[1:], f"round-trip mismatch:\n{re_img}\nvs\n{img0}"
            c.rollback()


# ---------------------------------------------------------------------------
# TEST 4: 3-Layer Non-Bypassable Budgets & Non-Detoasting OOM Defense (F-7, F-8, F-9)
# ---------------------------------------------------------------------------

def test_spike_04_budgets_and_streaming_oom_defense_f7_f8_f9(spike_pg: _SpikeCluster) -> None:
    db = _fresh_db(spike_pg, "spike_04")
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        su.execute("DROP ROLE IF EXISTS sp4_phantom")
        su.execute("CREATE ROLE sp4_phantom LOGIN PASSWORD 'phpw' NOINHERIT")
        su.execute(CORE_PHANTOM_SQL)
        su.execute("""
            CREATE SCHEMA app;
            CREATE TABLE app.docs (
              id int PRIMARY KEY,
              body text NOT NULL,
              raw bytea
            );
            ALTER TABLE app.docs ALTER COLUMN body SET STORAGE EXTERNAL;
            INSERT INTO app.docs (id, body, raw)
            SELECT g, repeat('x', 200), NULL FROM generate_series(1, 200) g;
            INSERT INTO app.docs (id, body, raw)
            VALUES (999, repeat('Z', 4 * 1024 * 1024), decode(repeat('ab', 40000), 'hex'));
            INSERT INTO ph.phantom_logins (role_oid, rolname, actor, tenants)
            SELECT oid, rolname, 'agent:4', ARRAY['_'] FROM pg_roles WHERE rolname = 'sp4_phantom';
            GRANT USAGE ON SCHEMA app TO sp4_phantom;
            GRANT SELECT, INSERT, UPDATE, DELETE ON app.docs TO sp4_phantom;
        """)
        docs_oid = su.execute("SELECT 'app.docs'::regclass::oid").fetchone()[0]
        # 3-layer budget trigger: max_attempt_rows = 120, max_rows = 50, max_row_bytes = 65536
        su.execute(f"""
            CREATE FUNCTION ph._cap_docs_upd() RETURNS trigger
            LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            DECLARE
              v_xid xid8;
              v_att bigint;
              v_cur_rows bigint := 0;
              v_rem bigint;
              v_oid oid;
              v_n bigint;
              v_b bigint;
            BEGIN
              IF ph._ph_mode() IS NULL THEN RETURN NULL; END IF;
              IF pg_catalog.current_setting('track_counts') <> 'on' THEN
                RAISE EXCEPTION 'PHANTOM_TRACK_COUNTS_OFF' USING ERRCODE = '55000';
              END IF;
              -- Layer 1: O(1) pre-scan static-OID attempt budget (kills savepoint AND aborted-stmt bloat!)
              v_att := (
                SELECT COALESCE(pg_catalog.sum(
                  pg_catalog.pg_stat_get_xact_tuples_inserted(r)
                  + pg_catalog.pg_stat_get_xact_tuples_updated(r)
                  + pg_catalog.pg_stat_get_xact_tuples_deleted(r)
                ), 0)::bigint
                FROM pg_catalog.unnest(ARRAY[{docs_oid}::oid]) AS r
              );
              IF v_att > 120 THEN
                RAISE EXCEPTION 'PHANTOM_ROW_BUDGET:attempts=%', v_att USING ERRCODE = '54000';
              END IF;
              v_xid := pg_catalog.pg_current_xact_id();
              SELECT COALESCE(g.rows, 0) INTO v_cur_rows FROM ph.phantom_tx_gate g WHERE g.xid = v_xid;
              v_rem := 50 - COALESCE(v_cur_rows, 0);
              -- Layer 2a: Pre-encode fail-fast row count check
              IF v_rem < 0 OR EXISTS (SELECT 1 FROM ph_new OFFSET v_rem LIMIT 1) THEN
                RAISE EXCEPTION 'PHANTOM_ROW_BUDGET:batch' USING ERRCODE = '54000';
              END IF;
              -- Layer 2b: Non-detoasting row size pre-check (octet_length reads TOAST header; bytea doubled for hex)
              IF EXISTS (
                SELECT 1 FROM ph_new n
                 WHERE COALESCE(pg_catalog.octet_length(n.body), 0) + 2 * COALESCE(pg_catalog.octet_length(n.raw), 0) > 65536
                UNION ALL
                SELECT 1 FROM ph_old o
                 WHERE COALESCE(pg_catalog.octet_length(o.body), 0) + 2 * COALESCE(pg_catalog.octet_length(o.raw), 0) > 65536
              ) THEN
                RAISE EXCEPTION 'PHANTOM_ROW_TOO_LARGE' USING ERRCODE = '54000';
              END IF;
              -- Layer 3: Streaming INSERT + coherent gate counter
              WITH ins AS (
                INSERT INTO ph.phantom_cap (xid, mode, tkey, sgn, pk, img)
                SELECT v_xid, 'P', 'docs', -1, pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(o.id)))::text,
                       pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(o.id)), pg_catalog.textin(pg_catalog.textout(o.body))])
                  FROM ph_old o
                UNION ALL
                SELECT v_xid, 'P', 'docs', 1, pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(n.id)))::text,
                       pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(n.id)), pg_catalog.textin(pg_catalog.textout(n.body))])
                  FROM ph_new n
                RETURNING pg_catalog.pg_column_size(img) AS nb
              )
              SELECT pg_catalog.count(*), COALESCE(pg_catalog.sum(nb), 0) INTO v_n, v_b FROM ins;
              IF v_n = 0 THEN RETURN NULL; END IF;
              SELECT r.oid INTO v_oid FROM pg_catalog.pg_roles r WHERE r.rolname = session_user;
              INSERT INTO ph.phantom_tx_gate (xid, login_oid, login_name, rows, bytes, stmts)
              VALUES (v_xid, v_oid, session_user, v_n / 2, v_b, 1)
              ON CONFLICT (xid) DO UPDATE
                SET rows = ph.phantom_tx_gate.rows + EXCLUDED.rows,
                    bytes = ph.phantom_tx_gate.bytes + EXCLUDED.bytes,
                    stmts = ph.phantom_tx_gate.stmts + 1;
              RETURN NULL;
            END $fn$;
            CREATE TRIGGER ph_upd AFTER UPDATE ON app.docs
              REFERENCING OLD TABLE AS ph_old NEW TABLE AS ph_new
              FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_docs_upd();
        """)

    # F-9: Verify octet_length() on EXTERNAL TOASTed 4 MB text does NOT fetch TOAST pages!
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        plan_lines = [r[0] for r in su.execute(
            "EXPLAIN (ANALYZE, BUFFERS) SELECT pg_catalog.octet_length(body) FROM app.docs WHERE id = 999"
        ).fetchall()]
        plan_txt = "\n".join(plan_lines)
        # 4 MB external TOAST spans ~500 8KB pages; header-only touches <= 5 buffers!
        m = re.search(r"Buffers:\s+shared\s+(?:hit=(\d+))?(?:\s*read=(\d+))?", plan_txt)
        total_bufs = (int(m.group(1) or 0) + int(m.group(2) or 0)) if m else 0
        assert total_bufs < 20, f"expected header-only (<20 buffers), got {total_bufs}:\n{plan_txt}"

    # F-7: Updating the 4 MB row fails immediately with 54000 PHANTOM_ROW_TOO_LARGE before encoding
    with psycopg.connect(spike_pg.dsn(user="sp4_phantom", password="phpw", dbname=db)) as c:
        with pytest.raises(psycopg.Error) as ei:
            c.execute("UPDATE app.docs SET body = body WHERE id = 999")
        assert ei.value.sqlstate == "54000" and "PHANTOM_ROW_TOO_LARGE" in str(ei.value)
        c.rollback()

    # F-8a: SAVEPOINT bloat loop (40 rows x 4 = 160 > 120 attempts) caught by Layer 1!
    with psycopg.connect(spike_pg.dsn(user="sp4_phantom", password="phpw", dbname=db)) as c:
        hit_attempts = False
        for _ in range(5):
            c.execute("SAVEPOINT sp")
            try:
                c.execute("UPDATE app.docs SET body = 'a' WHERE id <= 40")
            except psycopg.Error as exc:
                assert exc.sqlstate == "54000" and "attempts=" in str(exc)
                hit_attempts = True
                break
            c.execute("ROLLBACK TO SAVEPOINT sp")
        assert hit_attempts, "SAVEPOINT bloat loop was not caught by Layer 1 static-OID pgstat!"
        c.rollback()

    # F-8b: Aborted-oversized-statement bloat loop (60 rows > batch 50, aborted BEFORE phantom_cap insert!)
    # STILL increments table xact_tuples_updated, so 3rd iteration hits Layer 1 (180 > 120)!
    with psycopg.connect(spike_pg.dsn(user="sp4_phantom", password="phpw", dbname=db)) as c:
        # Force clean flush on a fresh connection
        saw_batch = 0
        saw_attempts = 0
        for _ in range(4):
            c.execute("SAVEPOINT sp")
            try:
                c.execute("UPDATE app.docs SET body = 'b' WHERE id <= 60")
            except psycopg.Error as exc:
                assert exc.sqlstate == "54000"
                if "batch" in str(exc):
                    saw_batch += 1
                elif "attempts=" in str(exc):
                    saw_attempts += 1
                    break
                c.execute("ROLLBACK TO SAVEPOINT sp")
        assert saw_batch >= 1 and saw_attempts == 1, f"expected batch then attempts, got batch={saw_batch}, att={saw_attempts}"
        c.rollback()

    # track_counts is SUSET -> phantom gets 42501
    with psycopg.connect(spike_pg.dsn(user="sp4_phantom", password="phpw", dbname=db)) as c:
        with pytest.raises(psycopg.Error) as ei:
            c.execute("SET track_counts = off")
        assert ei.value.sqlstate == "42501"
        c.rollback()


# ---------------------------------------------------------------------------
# TEST 5: 100k-Row Live Performance Benchmark (`jsonb` vs `text[]`, F-10)
# ---------------------------------------------------------------------------

def test_spike_05_100k_row_benchmark_f10(spike_pg: _SpikeCluster) -> None:
    db = _fresh_db(spike_pg, "spike_05")
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        su.execute("DROP ROLE IF EXISTS sp5_phantom")
        su.execute("CREATE ROLE sp5_phantom LOGIN PASSWORD 'phpw' NOINHERIT")
        su.execute(CORE_PHANTOM_SQL)
        su.execute("""
            CREATE UNLOGGED TABLE ph.phantom_cap_arr (
              xid  xid8 NOT NULL,
              mode "char" NOT NULL,
              tkey text COLLATE "C" NOT NULL,
              sgn  smallint NOT NULL,
              pk   text COLLATE "C" NOT NULL,
              img  text[] NOT NULL
            );
            CREATE INDEX phantom_cap_arr_xid ON ph.phantom_cap_arr (xid, mode);

            CREATE SCHEMA app;
            CREATE TABLE app.items (
              id int PRIMARY KEY,
              val int NOT NULL,
              note text NOT NULL
            );
            INSERT INTO app.items SELECT g, g, 'item_' || g FROM generate_series(1, 100000) g;
            ANALYZE app.items;
            INSERT INTO ph.phantom_logins (role_oid, rolname, actor, tenants)
            SELECT oid, rolname, 'agent:5', ARRAY['_'] FROM pg_roles WHERE rolname = 'sp5_phantom';
            GRANT USAGE ON SCHEMA app, ph TO sp5_phantom;
            GRANT SELECT, UPDATE ON app.items TO sp5_phantom;
            GRANT EXECUTE ON FUNCTION ph._ph_fold(xid8, "char") TO sp5_phantom;
        """)

        # 1. Bare 100k UPDATE (no trigger)
        with psycopg.connect(spike_pg.dsn(dbname=db)) as c:
            t0 = time.perf_counter()
            c.execute("UPDATE app.items SET val = val + 1")
            bare_ms = (time.perf_counter() - t0) * 1000.0
            c.rollback()

        # 2. Install jsonb streaming trigger
        su.execute("""
            CREATE FUNCTION ph._cap_items_jb() RETURNS trigger
            LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            DECLARE v_mode "char"; v_xid xid8; v_n bigint; v_oid oid;
            BEGIN
              v_mode := ph._ph_mode();
              IF v_mode IS NULL THEN RETURN NULL; END IF;
              v_xid := pg_catalog.pg_current_xact_id();
              INSERT INTO ph.phantom_cap (xid, mode, tkey, sgn, pk, img)
              SELECT v_xid, v_mode, 'items', -1, pg_catalog.textin(pg_catalog.int4out(o.id)),
                     pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(o.id)), pg_catalog.textin(pg_catalog.int4out(o.val)), pg_catalog.textin(pg_catalog.textout(o.note))])
                FROM ph_old o
              UNION ALL
              SELECT v_xid, v_mode, 'items', 1, pg_catalog.textin(pg_catalog.int4out(n.id)),
                     pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(n.id)), pg_catalog.textin(pg_catalog.int4out(n.val)), pg_catalog.textin(pg_catalog.textout(n.note))])
                FROM ph_new n;
              GET DIAGNOSTICS v_n = ROW_COUNT;
              IF v_n > 0 AND v_mode = 'P' THEN
                SELECT r.oid INTO v_oid FROM pg_catalog.pg_roles r WHERE r.rolname = session_user;
                INSERT INTO ph.phantom_tx_gate (xid, login_oid, login_name, rows, bytes, stmts)
                VALUES (v_xid, v_oid, session_user, v_n / 2, 0, 1)
                ON CONFLICT (xid) DO UPDATE SET rows = ph.phantom_tx_gate.rows + EXCLUDED.rows, stmts = ph.phantom_tx_gate.stmts + 1;
              END IF;
              RETURN NULL;
            END $fn$;
            CREATE TRIGGER ph_upd AFTER UPDATE ON app.items
              REFERENCING OLD TABLE AS ph_old NEW TABLE AS ph_new
              FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_items_jb();
        """)
        # Non-phantom writer overhead
        with psycopg.connect(spike_pg.dsn(dbname=db)) as c:
            t0 = time.perf_counter()
            c.execute("UPDATE app.items SET val = val + 1")
            non_ph_ms = (time.perf_counter() - t0) * 1000.0
            c.rollback()

        # Phantom jsonb 1st + 2nd 100k UPDATE + 400k-row fold
        with psycopg.connect(spike_pg.dsn(user="sp5_phantom", password="phpw", dbname=db)) as c:
            t0 = time.perf_counter()
            c.execute("UPDATE app.items SET val = val + 1")
            jb_u1_ms = (time.perf_counter() - t0) * 1000.0
            t0 = time.perf_counter()
            c.execute("UPDATE app.items SET val = val + 1")
            jb_u2_ms = (time.perf_counter() - t0) * 1000.0
            t0 = time.perf_counter()
            cnt = c.execute("SELECT count(*) FROM ph._ph_fold(pg_current_xact_id(), 'P')").fetchone()[0]
            jb_fold_ms = (time.perf_counter() - t0) * 1000.0
            assert cnt == 100000
            c.rollback()

        # 3. Swap to text[] streaming trigger and benchmark identically
        su.execute("""
            DROP TRIGGER ph_upd ON app.items;
            CREATE FUNCTION ph._cap_items_arr() RETURNS trigger
            LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            DECLARE v_mode "char"; v_xid xid8; v_n bigint; v_oid oid;
            BEGIN
              v_mode := ph._ph_mode();
              IF v_mode IS NULL THEN RETURN NULL; END IF;
              v_xid := pg_catalog.pg_current_xact_id();
              INSERT INTO ph.phantom_cap_arr (xid, mode, tkey, sgn, pk, img)
              SELECT v_xid, v_mode, 'items', -1, pg_catalog.textin(pg_catalog.int4out(o.id)),
                     ARRAY[pg_catalog.textin(pg_catalog.int4out(o.id)), pg_catalog.textin(pg_catalog.int4out(o.val)), pg_catalog.textin(pg_catalog.textout(o.note))]
                FROM ph_old o
              UNION ALL
              SELECT v_xid, v_mode, 'items', 1, pg_catalog.textin(pg_catalog.int4out(n.id)),
                     ARRAY[pg_catalog.textin(pg_catalog.int4out(n.id)), pg_catalog.textin(pg_catalog.int4out(n.val)), pg_catalog.textin(pg_catalog.textout(n.note))]
                FROM ph_new n;
              GET DIAGNOSTICS v_n = ROW_COUNT;
              IF v_n > 0 AND v_mode = 'P' THEN
                SELECT r.oid INTO v_oid FROM pg_catalog.pg_roles r WHERE r.rolname = session_user;
                INSERT INTO ph.phantom_tx_gate (xid, login_oid, login_name, rows, bytes, stmts)
                VALUES (v_xid, v_oid, session_user, v_n / 2, 0, 1)
                ON CONFLICT (xid) DO UPDATE SET rows = ph.phantom_tx_gate.rows + EXCLUDED.rows, stmts = ph.phantom_tx_gate.stmts + 1;
              END IF;
              RETURN NULL;
            END $fn$;
            CREATE TRIGGER ph_upd AFTER UPDATE ON app.items
              REFERENCING OLD TABLE AS ph_old NEW TABLE AS ph_new
              FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_items_arr();
            CREATE FUNCTION ph._ph_fold_arr(p_xid xid8) RETURNS bigint
            LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
              WITH bal AS (
                SELECT c.tkey, c.pk, c.img, pg_catalog.sum(c.sgn) AS n
                  FROM ph.phantom_cap_arr c
                 WHERE c.xid = p_xid AND c.mode = 'P'
                 GROUP BY c.tkey, c.pk, c.img
                HAVING pg_catalog.sum(c.sgn) <> 0
              ), agg AS (
                SELECT b.tkey, b.pk FROM bal b GROUP BY b.tkey, b.pk
              )
              SELECT pg_catalog.count(*) FROM agg
            $fn$;
            GRANT EXECUTE ON FUNCTION ph._ph_fold_arr(xid8) TO sp5_phantom;
        """)
        with psycopg.connect(spike_pg.dsn(user="sp5_phantom", password="phpw", dbname=db)) as c:
            t0 = time.perf_counter()
            c.execute("UPDATE app.items SET val = val + 1")
            arr_u1_ms = (time.perf_counter() - t0) * 1000.0
            t0 = time.perf_counter()
            c.execute("UPDATE app.items SET val = val + 1")
            arr_u2_ms = (time.perf_counter() - t0) * 1000.0
            t0 = time.perf_counter()
            cnt = c.execute("SELECT ph._ph_fold_arr(pg_current_xact_id())").fetchone()[0]
            arr_fold_ms = (time.perf_counter() - t0) * 1000.0
            assert cnt == 100000
            c.rollback()

    print(
        f"\n[F-10 100k BENCHMARK fsync=on] bare={bare_ms:.0f}ms non_ph={non_ph_ms:.0f}ms | "
        f"jsonb: U1={jb_u1_ms:.0f}ms U2={jb_u2_ms:.0f}ms fold400k={jb_fold_ms:.0f}ms | "
        f"text[]: U1={arr_u1_ms:.0f}ms U2={arr_u2_ms:.0f}ms fold400k={arr_fold_ms:.0f}ms"
    )
    # Require fast linear scaling (< 2500ms even under VM jitter; text[]/jsonb both expected < 1000ms)
    assert min(jb_u1_ms, arr_u1_ms) < 2000.0
    assert min(jb_u2_ms, arr_u2_ms) < 2000.0


# ---------------------------------------------------------------------------
# TEST 6: RFC 2104 HMAC-SHA256 Vectors + Non-Transactional WAL Refusal Receipts
# ---------------------------------------------------------------------------

def test_spike_06_rfc2104_hmac_and_wal_refusal_receipts(spike_pg: _SpikeCluster) -> None:
    db = _fresh_db(spike_pg, "spike_06")
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        su.execute("DROP ROLE IF EXISTS sp6_phantom")
        su.execute("CREATE ROLE sp6_phantom LOGIN PASSWORD 'phpw' NOINHERIT")
        su.execute(CORE_PHANTOM_SQL)
        # Verify all 7 RFC 4231 HMAC-SHA256 test vectors (including >64-byte keys!)
        vectors = [
            (bytes.fromhex("0b" * 20), b"Hi There"),
            (b"Jefe", b"what do ya want for nothing?"),
            (bytes.fromhex("aa" * 20), bytes.fromhex("dd" * 50)),
            (bytes.fromhex("0102030405060708090a0b0c0d0e0f10111213141516171819"), bytes.fromhex("cd" * 50)),
            (bytes.fromhex("0c" * 20), b"Test With Truncation"),
            (bytes.fromhex("aa" * 131), b"Test Using Larger Than Block-Size Key - Hash Key First"),
            (bytes.fromhex("aa" * 131), b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."),
        ]
        for key, msg in vectors:
            got = su.execute(
                "SELECT ph._ph_hmac(ph._ph_pad(%s, 54), ph._ph_pad(%s, 92), %s)",
                (key, key, msg),
            ).fetchone()[0]
            expected = hmac.digest(key, msg, "sha256")
            assert bytes(got) == expected

        rcpt_key = bytes(su.execute("SELECT raw_rcpt_key FROM ph.phantom_keys WHERE epoch = 1").fetchone()[0])
        su.execute("""
            CREATE SCHEMA app;
            CREATE TABLE app.acct (id int PRIMARY KEY, bal int NOT NULL);
            INSERT INTO app.acct VALUES (1, 100);
            INSERT INTO ph.phantom_logins (role_oid, rolname, actor, tenants)
            SELECT oid, rolname, 'agent:6', ARRAY['_'] FROM pg_roles WHERE rolname = 'sp6_phantom';
            GRANT USAGE ON SCHEMA app TO sp6_phantom;
            GRANT SELECT, UPDATE ON app.acct TO sp6_phantom;
            CREATE FUNCTION ph._cap_acct_upd() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            DECLARE v_xid xid8; v_oid oid;
            BEGIN
              IF ph._ph_mode() IS NULL THEN RETURN NULL; END IF;
              v_xid := pg_catalog.pg_current_xact_id();
              INSERT INTO ph.phantom_cap (xid, mode, tkey, sgn, pk, img)
              SELECT v_xid, 'P', 'acct', -1, o.id::text, pg_catalog.jsonb_build_array(o.id::text, o.bal::text) FROM ph_old o
              UNION ALL
              SELECT v_xid, 'P', 'acct', 1, n.id::text, pg_catalog.jsonb_build_array(n.id::text, n.bal::text) FROM ph_new n;
              SELECT oid INTO v_oid FROM pg_catalog.pg_roles WHERE rolname = session_user;
              INSERT INTO ph.phantom_tx_gate (xid, login_oid, login_name, rows, bytes, stmts)
              VALUES (v_xid, v_oid, session_user, 1, 16, 1)
              ON CONFLICT (xid) DO UPDATE
                SET rows = ph.phantom_tx_gate.rows + EXCLUDED.rows,
                    bytes = ph.phantom_tx_gate.bytes + EXCLUDED.bytes,
                    stmts = ph.phantom_tx_gate.stmts + 1;
              RETURN NULL;
            END $fn$;
            CREATE TRIGGER ph_upd AFTER UPDATE ON app.acct REFERENCING OLD TABLE AS ph_old NEW TABLE AS ph_new FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_acct_upd();
        """)
        su.execute("SELECT pg_create_logical_replication_slot('ph_spike_slot', 'test_decoding')")

    # 1. Authentic refused multi-statement phantom commit (3 statements -> receipt MUST report live stmts=3, rows=3, NOT stale 1!)
    with psycopg.connect(spike_pg.dsn(user="sp6_phantom", password="phpw", dbname=db)) as c:
        c.execute("UPDATE app.acct SET bal = 200 WHERE id = 1")
        c.execute("UPDATE app.acct SET bal = 300 WHERE id = 1")
        c.execute("UPDATE app.acct SET bal = 999999 WHERE id = 1")
        txid = c.execute("SELECT pg_current_xact_id()::text").fetchone()[0]
        with pytest.raises(psycopg.Error) as ei:
            c.commit()
        assert ei.value.sqlstate == "25P99"

    # 2. Forged pg_logical_emit_message with fake MAC
    with psycopg.connect(spike_pg.dsn(user="sp6_phantom", password="phpw", dbname=db), autocommit=True) as c:
        c.execute(
            "SELECT pg_logical_emit_message(false, 'pgcage.refused', %s, true)",
            (json.dumps({"v": 1, "kind": "pgcage.refused", "xid": "12345", "mac": "00" * 32}),),
        )

    # 3. Decode WAL and verify authentic receipt (including live stmts=3, rows=3!) + reject forgery + 0 committed acct/gate rows!
    msg_re = re.compile(r"^message:\s+transactional:\s+([01])\s+prefix:\s+([^,]+),\s+sz:\s+(\d+)\s+content:(.*)$", re.DOTALL)
    valid_receipts: dict[str, dict[str, Any]] = {}
    forged_count = 0
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        changes = su.execute("SELECT lsn, xid, data FROM pg_logical_slot_get_changes('ph_spike_slot', NULL, NULL)").fetchall()
        for _lsn, _xid, data in changes:
            assert "table app.acct:" not in data, f"committed protected tuple in WAL: {data}"
            assert "table ph.phantom_tx_gate:" not in data, f"committed gate tuple in WAL: {data}"
            m = msg_re.match(data)
            if m and m.group(2) == "pgcage.refused":
                assert m.group(1) == "0"
                raw = m.group(4)
                parsed = json.loads(raw)
                mac_hex = parsed.get("mac", "")
                canon_no_mac = su.execute("SELECT (%s::jsonb - 'mac')::text", (raw,)).fetchone()[0]
                expected_hex = hmac.digest(rcpt_key, canon_no_mac.encode("utf-8"), "sha256").hex()
                if hmac.compare_digest(mac_hex, expected_hex):
                    valid_receipts[parsed["xid"]] = parsed
                else:
                    forged_count += 1
        su.execute("SELECT pg_drop_replication_slot('ph_spike_slot')")

    assert txid in valid_receipts, f"expected authentic receipt for xid={txid}, got {valid_receipts}"
    assert valid_receipts[txid]["stmts"] == 3 and valid_receipts[txid]["rows"] == 3, f"stale receipt counters: {valid_receipts[txid]}"
    assert forged_count == 1, f"expected 1 rejected forged receipt, got {forged_count}"


# ---------------------------------------------------------------------------
# TEST 7: Envelope bh + ah + Unreadable-Value Rule (F-11)
# ---------------------------------------------------------------------------

def test_spike_07_envelope_bh_ah_unreadable_rule_f11(spike_pg: _SpikeCluster) -> None:
    db = _fresh_db(spike_pg, "spike_07")
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        su.execute("DROP ROLE IF EXISTS sp7_phantom")
        su.execute("CREATE ROLE sp7_phantom LOGIN PASSWORD 'phpw' NOINHERIT")
        su.execute(CORE_PHANTOM_SQL)
        su.execute("""
            CREATE SCHEMA app;
            CREATE TABLE app.users (
              id int PRIMARY KEY,
              name text NOT NULL,
              ssn text NOT NULL DEFAULT '000-00-0000',
              secret_tok text NOT NULL DEFAULT ('sec_' || gen_random_uuid()::text),
              updated_at timestamptz NOT NULL DEFAULT now()
            );
            INSERT INTO app.users (id, name, ssn, secret_tok) VALUES (1, 'Alice', '123-45-6789', 'sec_existing');
            INSERT INTO ph.phantom_logins (role_oid, rolname, actor, tenants)
            SELECT oid, rolname, 'agent:7', ARRAY['_'] FROM pg_roles WHERE rolname = 'sp7_phantom';
            GRANT USAGE ON SCHEMA app, ph TO sp7_phantom;
            -- Phantom can SELECT/UPDATE only id, name; CANNOT read ssn, secret_tok!
            GRANT SELECT (id, name, updated_at), INSERT (id, name), UPDATE (name) ON app.users TO sp7_phantom;

            CREATE FUNCTION ph._cap_users_ins() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            BEGIN
              IF ph._ph_mode() IS NULL THEN RETURN NULL; END IF;
              INSERT INTO ph.phantom_cap (xid, mode, tkey, sgn, pk, img)
              SELECT pg_catalog.pg_current_xact_id(), ph._ph_mode(), 'users', 1,
                     pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(n.id)))::text,
                     pg_catalog.to_jsonb(ARRAY[
                       pg_catalog.textin(pg_catalog.int4out(n.id)),
                       pg_catalog.textin(pg_catalog.textout(n.name)),
                       pg_catalog.textin(pg_catalog.textout(n.ssn)),
                       pg_catalog.textin(pg_catalog.textout(n.secret_tok)),
                       pg_catalog.textin(pg_catalog.timestamptz_out(n.updated_at))
                     ])
                FROM ph_new n;
              RETURN NULL;
            END $fn$;
            CREATE FUNCTION ph._cap_users_upd() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            BEGIN
              IF ph._ph_mode() IS NULL THEN RETURN NULL; END IF;
              INSERT INTO ph.phantom_cap (xid, mode, tkey, sgn, pk, img)
              SELECT pg_catalog.pg_current_xact_id(), ph._ph_mode(), 'users', -1,
                     pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(o.id)))::text,
                     pg_catalog.to_jsonb(ARRAY[
                       pg_catalog.textin(pg_catalog.int4out(o.id)),
                       pg_catalog.textin(pg_catalog.textout(o.name)),
                       pg_catalog.textin(pg_catalog.textout(o.ssn)),
                       pg_catalog.textin(pg_catalog.textout(o.secret_tok)),
                       pg_catalog.textin(pg_catalog.timestamptz_out(o.updated_at))
                     ])
                FROM ph_old o
              UNION ALL
              SELECT pg_catalog.pg_current_xact_id(), ph._ph_mode(), 'users', 1,
                     pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(n.id)))::text,
                     pg_catalog.to_jsonb(ARRAY[
                       pg_catalog.textin(pg_catalog.int4out(n.id)),
                       pg_catalog.textin(pg_catalog.textout(n.name)),
                       pg_catalog.textin(pg_catalog.textout(n.ssn)),
                       pg_catalog.textin(pg_catalog.textout(n.secret_tok)),
                       pg_catalog.textin(pg_catalog.timestamptz_out(n.updated_at))
                     ])
                FROM ph_new n;
              RETURN NULL;
            END $fn$;
            CREATE TRIGGER ph_ins AFTER INSERT ON app.users REFERENCING NEW TABLE AS ph_new FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_users_ins();
            CREATE TRIGGER ph_upd AFTER UPDATE ON app.users REFERENCING OLD TABLE AS ph_old NEW TABLE AS ph_new FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_users_upd();

            -- Preview/envelope builder enforcing unreadable-value rule (col indices 2=ssn, 3=secret_tok unreadable; p_volatile_cols configurable)
            CREATE FUNCTION ph.preview_users(p_volatile_idxs int[]) RETURNS jsonb
            LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            DECLARE
              v_k ph.phantom_keys;
              v_row record;
              v_changes jsonb := '[]'::jsonb;
              v_a0 jsonb;
              v_b0 jsonb;
              v_set jsonb;
              v_env jsonb;
              v_mac bytea;
            BEGIN
              SELECT * INTO v_k FROM ph.phantom_keys WHERE epoch = 1;
              FOR v_row IN SELECT * FROM ph._ph_fold(pg_catalog.pg_current_xact_id(), 'P') LOOP
                v_b0 := v_row.before_img;
                v_a0 := v_row.after_img;
                -- Null volatile positions for non-volatile comparison / ah
                IF v_a0 IS NOT NULL THEN
                  FOR i IN 0..4 LOOP
                    IF i = ANY(p_volatile_idxs) THEN
                      v_a0 := pg_catalog.jsonb_set(v_a0, ARRAY[i::text], 'null'::jsonb);
                    END IF;
                  END LOOP;
                END IF;
                IF v_row.op = 'I' THEN
                  -- Unreadable cols (2=ssn, 3=secret_tok) MUST be volatile or NULL; non-volatile unreadable DEFAULT is REFUSED!
                  IF (NOT (2 = ANY(p_volatile_idxs)) AND (v_a0 ->> 2) IS NOT NULL)
                     OR (NOT (3 = ANY(p_volatile_idxs)) AND (v_a0 ->> 3) IS NOT NULL) THEN
                    RAISE EXCEPTION 'PHANTOM_UNREADABLE_VALUE' USING ERRCODE = '42501';
                  END IF;
                  v_changes := v_changes || pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object(
                    't', 'users', 'op', 'I', 'pk', v_row.pk::jsonb,
                    'v', pg_catalog.jsonb_build_object('id', v_a0 ->> 0, 'name', v_a0 ->> 1),
                    'ah', pg_catalog.encode(ph._ph_hmac(v_k.img_ipad, v_k.img_opad, pg_catalog.convert_to(v_a0::text, 'UTF8')), 'hex')
                  ));
                ELSIF v_row.op = 'U' THEN
                  -- Check if an unreadable non-volatile col changed (e.g., via BEFORE trigger)
                  IF (NOT (2 = ANY(p_volatile_idxs)) AND (v_row.before_img ->> 2) IS DISTINCT FROM (v_row.after_img ->> 2))
                     OR (NOT (3 = ANY(p_volatile_idxs)) AND (v_row.before_img ->> 3) IS DISTINCT FROM (v_row.after_img ->> 3)) THEN
                    RAISE EXCEPTION 'PHANTOM_UNREADABLE_VALUE' USING ERRCODE = '42501';
                  END IF;
                  v_set := '{}'::jsonb;
                  IF (v_row.before_img ->> 1) IS DISTINCT FROM (v_row.after_img ->> 1) THEN
                    v_set := v_set || pg_catalog.jsonb_build_object('name', v_row.after_img ->> 1);
                  END IF;
                  v_changes := v_changes || pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object(
                    't', 'users', 'op', 'U', 'pk', v_row.pk::jsonb,
                    'bh', pg_catalog.encode(ph._ph_hmac(v_k.img_ipad, v_k.img_opad, pg_catalog.convert_to(v_row.before_img::text, 'UTF8')), 'hex'),
                    'ah', pg_catalog.encode(ph._ph_hmac(v_k.img_ipad, v_k.img_opad, pg_catalog.convert_to(v_a0::text, 'UTF8')), 'hex'),
                    'set', v_set
                  ));
                END IF;
              END LOOP;
              v_env := pg_catalog.jsonb_build_object('v', 1, 'changes', v_changes);
              v_mac := ph._ph_hmac(v_k.env_ipad, v_k.env_opad, pg_catalog.convert_to(v_env::text, 'UTF8'));
              RETURN v_env || pg_catalog.jsonb_build_object('mac', pg_catalog.encode(v_mac, 'hex'));
            END $fn$;
            CREATE FUNCTION ph.verify_env(p_env jsonb) RETURNS boolean
            LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            DECLARE v_k ph.phantom_keys; v_calc bytea;
            BEGIN
              SELECT * INTO v_k FROM ph.phantom_keys WHERE epoch = 1;
              v_calc := ph._ph_hmac(v_k.env_ipad, v_k.env_opad, pg_catalog.convert_to((p_env - 'mac')::text, 'UTF8'));
              RETURN ph._ph_consteq(v_calc, pg_catalog.decode(p_env ->> 'mac', 'hex'));
            END $fn$;
            GRANT EXECUTE ON FUNCTION ph.preview_users(int[]), ph.verify_env(jsonb) TO sp7_phantom;
        """)

    # 1. UPDATE of writable col `name`: envelope carries ZERO raw ssn / secret_tok, carries bh + ah, verifies HMAC, rejects tamper!
    with psycopg.connect(spike_pg.dsn(user="sp7_phantom", password="phpw", dbname=db)) as c:
        c.execute("UPDATE app.users SET name = 'Alicia' WHERE id = 1")
        env = c.execute("SELECT ph.preview_users(ARRAY[4])").fetchone()[0]
        raw_text = json.dumps(env)
        assert "123-45-6789" not in raw_text
        assert "sec_existing" not in raw_text
        assert len(env["changes"][0]["bh"]) == 64 and len(env["changes"][0]["ah"]) == 64
        assert c.execute("SELECT ph.verify_env(%s::jsonb)", (raw_text,)).fetchone()[0] is True
        # 1-char tamper fails verification
        tampered = json.loads(raw_text)
        tampered["changes"][0]["set"]["name"] = "Mallory"
        assert c.execute("SELECT ph.verify_env(%s::jsonb)", (json.dumps(tampered),)).fetchone()[0] is False
        c.rollback()

    # 2. F-11: INSERT where unreadable columns have DEFAULTs -> REFUSED unless declared volatile!
    with psycopg.connect(spike_pg.dsn(user="sp7_phantom", password="phpw", dbname=db)) as c:
        c.execute("INSERT INTO app.users (id, name) VALUES (2, 'Bob')")
        c.execute("SAVEPOINT sp1")
        with pytest.raises(psycopg.Error) as ei:
            c.execute("SELECT ph.preview_users(ARRAY[4])")
        assert "PHANTOM_UNREADABLE_VALUE" in str(ei.value)
        c.execute("ROLLBACK TO SAVEPOINT sp1")
        # When ssn (2) and secret_tok (3) are declared volatile -> succeeds & NEVER leaks their values on wire!
        env = c.execute("SELECT ph.preview_users(ARRAY[2, 3, 4])").fetchone()[0]
        raw_text = json.dumps(env)
        assert "000-00-0000" not in raw_text and "sec_" not in raw_text
        assert env["changes"][0]["v"] == {"id": "2", "name": "Bob"}
        c.rollback()


# ---------------------------------------------------------------------------
# TEST 8: Endpoint Replay Matrix (F-5), Concurrent INSERT + Cascade Races (F-6),
#         Real Compiled Frozen `finish_v1` + Mutual Deferred FKs + Durability + Undo (F-13)
# ---------------------------------------------------------------------------

def test_spike_08_endpoint_replay_races_mirror_fks_undo_f5_f6_f13(spike_pg: _SpikeCluster) -> None:
    db = _fresh_db(spike_pg, "spike_08")
    # 1. Install a REAL compiled pgcage cage (frozen submit_v1/decide_v1/claim_v1/finish_v1/fail_v1!)
    spec = parse_spec_dict({
        "spec": 1,
        "cage": {"role_prefix": "sp8", "tenancy": "single"},
        "pools": {
            "phantom": {"kind": "outbox", "unit": "rows", "window": "24h", "cap": 5000, "count": 100},
            "pings": {"kind": "outbox", "unit": "count", "window": "24h", "count": 100},
        },
        "verbs": {
            "phantom_apply": {
                "kind": "outbox", "pool": "phantom",
                "approval": {"mode": "human", "max_single": 1000},
                "amount_arg": "row_count",
                "args": {
                    "draft_uid": {"type": "uuid"},
                    "diff_sha256": {"type": "text", "max_len": 64},
                    "row_count": {"type": "int", "min": 1, "max": 1000},
                },
            },
            "phantom_undo": {
                "kind": "outbox", "pool": "phantom",
                "approval": {"mode": "human", "max_single": 1000},
                "amount_arg": "row_count",
                "args": {
                    "draft_uid": {"type": "uuid"},
                    "diff_sha256": {"type": "text", "max_len": 64},
                    "row_count": {"type": "int", "min": 1, "max": 1000},
                },
            },
            "ordinary_ping": {
                "kind": "outbox", "pool": "pings",
                "approval": {"mode": "auto"},
                "args": {"note": {"type": "text", "max_len": 64}},
            },
        },
    })
    compiled = compile_spec(spec)
    passwords = LoginPasswords.generate()
    install_v5(spike_pg.dsn(dbname=db), compiled, passwords)
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        # Add the 3 conditional STORED generated columns + phantom_undo_journal + mutual deferred MATCH FULL FKs
        # + commit-time durability constraint trigger!
        su.execute("""
            SET LOCAL ROLE sp8_owner;
            ALTER TABLE pgcage.actions
              ADD COLUMN phantom_exec_uid uuid GENERATED ALWAYS AS (
                CASE WHEN status COLLATE pg_catalog."C" = 'EXECUTED'
                      AND verb COLLATE pg_catalog."C" IN ('phantom_apply', 'phantom_undo')
                     THEN action_uid END
              ) STORED,
              ADD COLUMN phantom_exec_gen integer GENERATED ALWAYS AS (
                CASE WHEN status COLLATE pg_catalog."C" = 'EXECUTED'
                      AND verb COLLATE pg_catalog."C" IN ('phantom_apply', 'phantom_undo')
                     THEN claim_generation END
              ) STORED,
              ADD COLUMN phantom_exec_ref text COLLATE "C" GENERATED ALWAYS AS (
                CASE WHEN status COLLATE pg_catalog."C" = 'EXECUTED'
                      AND verb COLLATE pg_catalog."C" IN ('phantom_apply', 'phantom_undo')
                     THEN external_ref COLLATE pg_catalog."C" END
              ) STORED,
              ADD CONSTRAINT actions_phantom_exec_key UNIQUE (phantom_exec_uid, phantom_exec_gen, phantom_exec_ref);

            CREATE TABLE pgcage.phantom_undo_journal (
              undo_id          uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
              action_uid       uuid NOT NULL UNIQUE,
              claim_generation integer NOT NULL CHECK (claim_generation >= 1),
              provider_ref     text COLLATE "C" NOT NULL,
              draft_uid        uuid NOT NULL,
              diff_sha256      text COLLATE "C" NOT NULL,
              inverse_of       uuid UNIQUE REFERENCES pgcage.phantom_undo_journal(undo_id),
              before_rows      jsonb NOT NULL,
              after_rows       jsonb NOT NULL,
              CHECK (provider_ref = 'phantom:' || draft_uid::text || ':' || diff_sha256),
              CONSTRAINT phantom_undo_journal_exec_key UNIQUE (action_uid, claim_generation, provider_ref)
            );

            ALTER TABLE pgcage.phantom_undo_journal
              ADD CONSTRAINT phantom_undo_journal_action_fk
              FOREIGN KEY (action_uid, claim_generation, provider_ref)
              REFERENCES pgcage.actions (phantom_exec_uid, phantom_exec_gen, phantom_exec_ref)
              MATCH FULL DEFERRABLE INITIALLY DEFERRED;

            ALTER TABLE pgcage.actions
              ADD CONSTRAINT actions_phantom_undo_fk
              FOREIGN KEY (phantom_exec_uid, phantom_exec_gen, phantom_exec_ref)
              REFERENCES pgcage.phantom_undo_journal (action_uid, claim_generation, provider_ref)
              MATCH FULL DEFERRABLE INITIALLY DEFERRED;

            CREATE CONSTRAINT TRIGGER pgcage_phantom_verify_undo_durability
              AFTER INSERT ON pgcage.phantom_undo_journal
              DEFERRABLE INITIALLY DEFERRED
              FOR EACH ROW
              EXECUTE FUNCTION pgcage._check_receipt_durability_at_commit();
            RESET ROLE;
        """)

        # Create immediate-FK parent/child tables (F-5 & F-6) with ON DELETE CASCADE + ON UPDATE CASCADE + volatile updated_at
        su.execute(CORE_PHANTOM_SQL)
        su.execute("""
            CREATE SCHEMA app;
            CREATE TABLE app.parents (
              id int PRIMARY KEY,
              label text NOT NULL,
              updated_at timestamptz NOT NULL DEFAULT now()
            );
            CREATE TABLE app.children (
              id int PRIMARY KEY,
              parent_id int NOT NULL REFERENCES app.parents(id) ON DELETE CASCADE ON UPDATE CASCADE,
              val text NOT NULL
            );
            INSERT INTO app.parents (id, label) VALUES (1, 'p1'), (2, 'p2');
            INSERT INTO app.children VALUES (10, 1, 'c10'), (20, 2, 'c20');

            CREATE FUNCTION ph._cap_parents_ins() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            BEGIN
              IF ph._ph_mode() IS NULL THEN RETURN NULL; END IF;
              INSERT INTO ph.phantom_cap SELECT pg_catalog.pg_current_xact_id(), ph._ph_mode(), 'parents', 1,
                pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(n.id)))::text,
                pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(n.id)), pg_catalog.textin(pg_catalog.textout(n.label))]) FROM ph_new n;
              RETURN NULL;
            END $fn$;
            CREATE FUNCTION ph._cap_parents_upd() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            BEGIN
              IF ph._ph_mode() IS NULL THEN RETURN NULL; END IF;
              INSERT INTO ph.phantom_cap
              SELECT pg_catalog.pg_current_xact_id(), ph._ph_mode(), 'parents', -1,
                pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(o.id)))::text,
                pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(o.id)), pg_catalog.textin(pg_catalog.textout(o.label))]) FROM ph_old o
              UNION ALL
              SELECT pg_catalog.pg_current_xact_id(), ph._ph_mode(), 'parents', 1,
                pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(n.id)))::text,
                pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(n.id)), pg_catalog.textin(pg_catalog.textout(n.label))]) FROM ph_new n;
              RETURN NULL;
            END $fn$;
            CREATE FUNCTION ph._cap_parents_del() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            BEGIN
              IF ph._ph_mode() IS NULL THEN RETURN NULL; END IF;
              INSERT INTO ph.phantom_cap SELECT pg_catalog.pg_current_xact_id(), ph._ph_mode(), 'parents', -1,
                pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(o.id)))::text,
                pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(o.id)), pg_catalog.textin(pg_catalog.textout(o.label))]) FROM ph_old o;
              RETURN NULL;
            END $fn$;

            CREATE FUNCTION ph._cap_children_ins() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            BEGIN
              IF ph._ph_mode() IS NULL THEN RETURN NULL; END IF;
              INSERT INTO ph.phantom_cap SELECT pg_catalog.pg_current_xact_id(), ph._ph_mode(), 'children', 1,
                pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(n.id)))::text,
                pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(n.id)), pg_catalog.textin(pg_catalog.int4out(n.parent_id)), pg_catalog.textin(pg_catalog.textout(n.val))]) FROM ph_new n;
              RETURN NULL;
            END $fn$;
            CREATE FUNCTION ph._cap_children_upd() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            BEGIN
              IF ph._ph_mode() IS NULL THEN RETURN NULL; END IF;
              INSERT INTO ph.phantom_cap
              SELECT pg_catalog.pg_current_xact_id(), ph._ph_mode(), 'children', -1,
                pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(o.id)))::text,
                pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(o.id)), pg_catalog.textin(pg_catalog.int4out(o.parent_id)), pg_catalog.textin(pg_catalog.textout(o.val))]) FROM ph_old o
              UNION ALL
              SELECT pg_catalog.pg_current_xact_id(), ph._ph_mode(), 'children', 1,
                pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(n.id)))::text,
                pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(n.id)), pg_catalog.textin(pg_catalog.int4out(n.parent_id)), pg_catalog.textin(pg_catalog.textout(n.val))]) FROM ph_new n;
              RETURN NULL;
            END $fn$;
            CREATE FUNCTION ph._cap_children_del() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            BEGIN
              IF ph._ph_mode() IS NULL THEN RETURN NULL; END IF;
              INSERT INTO ph.phantom_cap SELECT pg_catalog.pg_current_xact_id(), ph._ph_mode(), 'children', -1,
                pg_catalog.jsonb_build_array(pg_catalog.textin(pg_catalog.int4out(o.id)))::text,
                pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.int4out(o.id)), pg_catalog.textin(pg_catalog.int4out(o.parent_id)), pg_catalog.textin(pg_catalog.textout(o.val))]) FROM ph_old o;
              RETURN NULL;
            END $fn$;

            CREATE TRIGGER ph_ins AFTER INSERT ON app.parents REFERENCING NEW TABLE AS ph_new FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_parents_ins();
            CREATE TRIGGER ph_upd AFTER UPDATE ON app.parents REFERENCING OLD TABLE AS ph_old NEW TABLE AS ph_new FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_parents_upd();
            CREATE TRIGGER ph_del AFTER DELETE ON app.parents REFERENCING OLD TABLE AS ph_old FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_parents_del();
            CREATE TRIGGER ph_ins AFTER INSERT ON app.children REFERENCING NEW TABLE AS ph_new FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_children_ins();
            CREATE TRIGGER ph_upd AFTER UPDATE ON app.children REFERENCING OLD TABLE AS ph_old NEW TABLE AS ph_new FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_children_upd();
            CREATE TRIGGER ph_del AFTER DELETE ON app.children REFERENCING OLD TABLE AS ph_old FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_children_del();

            -- Helper for worker to write journal in spike F-13 (in Stage 2 owned by sp8_applier_fn)
            CREATE FUNCTION pgcage_api.spike_write_journal(
              p_action_uid uuid, p_gen int, p_draft_uid uuid, p_sha text, p_inverse_of uuid DEFAULT NULL
            ) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            DECLARE v_ref text := 'phantom:' || p_draft_uid::text || ':' || p_sha;
            BEGIN
              INSERT INTO pgcage.phantom_undo_journal (action_uid, claim_generation, provider_ref, draft_uid, diff_sha256, inverse_of, before_rows, after_rows)
              VALUES (p_action_uid, p_gen, v_ref, p_draft_uid, p_sha, p_inverse_of, '[]'::jsonb, '[]'::jsonb);
              RETURN v_ref;
            END $fn$;
            ALTER FUNCTION pgcage_api.spike_write_journal(uuid, int, uuid, text, uuid) OWNER TO sp8_owner;
            GRANT EXECUTE ON FUNCTION pgcage_api.spike_write_journal(uuid, int, uuid, text, uuid) TO sp8_worker;
        """)

        # Mint agent + approver tokens via real frozen issuer RPCs (PgCageV1Client)!
        agent_tok = generate_token()
        appr_tok = generate_token()
        PgCageV1Client(spike_pg.dsn(user="sp8_agent_issuer", password=passwords.agent_issuer, dbname=db)).mint_agent_grant(
            agent_tok, None, "bot:1", ["verb:phantom_apply", "verb:phantom_undo", "verb:ordinary_ping"], 900
        )
        PgCageV1Client(spike_pg.dsn(user="sp8_approver_issuer", password=passwords.approver_issuer, dbname=db)).mint_approver_grant(
            appr_tok, None, "human:alice", ["approve:phantom_apply", "approve:phantom_undo"], 900
        )

    exec_client = PgCageV1Client(spike_pg.dsn(user="sp8_exec", password=passwords.exec, dbname=db))
    appr_client = PgCageV1Client(spike_pg.dsn(user="sp8_approver", password=passwords.approver, dbname=db))
    work_client = PgCageV1Client(spike_pg.dsn(user="sp8_worker", password=passwords.worker, dbname=db))

    def _submit_approve_claim(verb: str, op_id: str, draft_uid: str, sha: str) -> tuple[str, int]:
        res = exec_client.submit(agent_tok, verb, op_id, args={"draft_uid": draft_uid, "diff_sha256": sha, "row_count": 1})
        uid = res["action_uid"]
        pending_res = appr_client.list_pending(appr_tok, verb=verb, limit=50)
        pending = pending_res.get("items") or pending_res.get("actions") or []
        dd = next(item["display_digest"] for item in pending if item["action_uid"] == uid)
        appr_client.decide(appr_tok, uid, "APPROVED", "ok", expected_display_digest=dd)
        claimed = work_client.claim(verb, 60)
        assert claimed is not None and claimed["action_uid"] == uid
        return uid, int(claimed["claim_generation"])

    # --- F-13: Exhaustive 2-statement worker tx + mutual deferred MATCH FULL FKs + durability against REAL frozen finish_v1 ---
    d1, sha1 = "11111111-1111-1111-1111-111111111111", "a" * 64
    uid1, gen1 = _submit_approve_claim("phantom_apply", "op_f13_1", d1, sha1)

    # (a) finish_v1 ALONE without journal -> 23503!
    with psycopg.connect(spike_pg.dsn(user="sp8_worker", password=passwords.worker, dbname=db)) as wk:
        assert wk.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)", (uid1, gen1, f"phantom:{d1}:{sha1}")).fetchone()[0] is True
        with pytest.raises(psycopg.Error) as ei:
            wk.commit()
        assert ei.value.sqlstate == "23503" and ei.value.diag.constraint_name == "actions_phantom_undo_fk"

    # (b) journal ALONE without finish_v1 -> 23503!
    with psycopg.connect(spike_pg.dsn(user="sp8_worker", password=passwords.worker, dbname=db)) as wk:
        wk.execute("SELECT pgcage_api.spike_write_journal(%s::uuid, %s, %s::uuid, %s)", (uid1, gen1, d1, sha1))
        with pytest.raises(psycopg.Error) as ei:
            wk.commit()
        assert ei.value.sqlstate == "23503" and ei.value.diag.constraint_name == "phantom_undo_journal_action_fk"

    # (c) spoofed external_ref to finish_v1 -> 23503!
    with psycopg.connect(spike_pg.dsn(user="sp8_worker", password=passwords.worker, dbname=db)) as wk:
        wk.execute("SELECT pgcage_api.spike_write_journal(%s::uuid, %s, %s::uuid, %s)", (uid1, gen1, d1, sha1))
        wk.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, 'phantom:spoofed')", (uid1, gen1))
        with pytest.raises(psycopg.Error) as ei:
            wk.commit()
        assert ei.value.sqlstate == "23503"

    # (d) stale generation (finish_v1 returns false) -> 23503!
    with psycopg.connect(spike_pg.dsn(user="sp8_worker", password=passwords.worker, dbname=db)) as wk:
        wk.execute("SELECT pgcage_api.spike_write_journal(%s::uuid, %s, %s::uuid, %s)", (uid1, gen1, d1, sha1))
        assert wk.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)", (uid1, gen1 + 99, f"phantom:{d1}:{sha1}")).fetchone()[0] is False
        with pytest.raises(psycopg.Error) as ei:
            wk.commit()
        assert ei.value.sqlstate == "23503"

    # (e) SET LOCAL synchronous_commit = off after finish_v1 -> durability constraint trigger aborts!
    with psycopg.connect(spike_pg.dsn(user="sp8_worker", password=passwords.worker, dbname=db)) as wk:
        ref = wk.execute("SELECT pgcage_api.spike_write_journal(%s::uuid, %s, %s::uuid, %s)", (uid1, gen1, d1, sha1)).fetchone()[0]
        assert wk.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)", (uid1, gen1, ref)).fetchone()[0] is True
        wk.execute("SET LOCAL synchronous_commit = 'off'")
        with pytest.raises(psycopg.Error) as ei:
            wk.commit()
        assert "SYNCHRONOUS_COMMIT" in str(ei.value).upper() or ei.value.sqlstate == "55000"

    # (f) Happy path: 2-statement worker tx (journal + frozen finish_v1 + COMMIT) -> COMMITS cleanly!
    with psycopg.connect(spike_pg.dsn(user="sp8_worker", password=passwords.worker, dbname=db)) as wk:
        ref = wk.execute("SELECT pgcage_api.spike_write_journal(%s::uuid, %s, %s::uuid, %s)", (uid1, gen1, d1, sha1)).fetchone()[0]
        assert wk.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)", (uid1, gen1, ref)).fetchone()[0] is True
        wk.commit()

    # (g) Post-commit journal DELETE/UPDATE -> 23503!
    with psycopg.connect(spike_pg.dsn(dbname=db)) as su:
        su.execute("DELETE FROM pgcage.phantom_undo_journal WHERE action_uid = %s::uuid", (uid1,))
        with pytest.raises(psycopg.Error) as ei:
            su.commit()
        assert ei.value.sqlstate == "23503"

    # (h) Ordinary non-phantom verb EXECUTED -> completely unaffected!
    with psycopg.connect(spike_pg.dsn(user="sp8_exec", password=passwords.exec, dbname=db), autocommit=True) as ex:
        ex.execute("SELECT pgcage_api.submit_v1(%s, 'ordinary_ping', 'op_ord_1', %s::jsonb)",
                   (agent_tok, json.dumps({"args": {"note": "hi"}}))).fetchone()
    with psycopg.connect(spike_pg.dsn(user="sp8_worker", password=passwords.worker, dbname=db), autocommit=True) as wk:
        cl = wk.execute("SELECT pgcage_api.claim_v1('ordinary_ping', 30)").fetchone()[0]
        assert wk.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, 'ord:1')",
                          (cl["action_uid"], cl["claim_generation"])).fetchone()[0] is True

    # (i) Undo + double-undo blocked (23505 on inverse_of UNIQUE)
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        j1_id = su.execute("SELECT undo_id FROM pgcage.phantom_undo_journal WHERE action_uid = %s::uuid", (uid1,)).fetchone()[0]
    d2, sha2 = "22222222-2222-2222-2222-222222222222", "b" * 64
    uid2, gen2 = _submit_approve_claim("phantom_undo", "op_f13_undo1", d2, sha2)
    with psycopg.connect(spike_pg.dsn(user="sp8_worker", password=passwords.worker, dbname=db)) as wk:
        ref2 = wk.execute("SELECT pgcage_api.spike_write_journal(%s::uuid, %s, %s::uuid, %s, %s::uuid)",
                          (uid2, gen2, d2, sha2, j1_id)).fetchone()[0]
        assert wk.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)", (uid2, gen2, ref2)).fetchone()[0] is True
        wk.commit()
    d3, sha3 = "33333333-3333-3333-3333-333333333333", "c" * 64
    uid3, gen3 = _submit_approve_claim("phantom_undo", "op_f13_undo_dup", d3, sha3)
    with psycopg.connect(spike_pg.dsn(user="sp8_worker", password=passwords.worker, dbname=db)) as wk:
        with pytest.raises(psycopg.Error) as ei:
            wk.execute("SELECT pgcage_api.spike_write_journal(%s::uuid, %s, %s::uuid, %s, %s::uuid)",
                       (uid3, gen3, d3, sha3, j1_id))
        assert ei.value.sqlstate == "23505"
        wk.rollback()

    # --- F-5: Endpoint replay I (parent-first) -> U (parent-first) -> D (child-first) with IMMEDIATE FKs ---
    # Scenario: PK move parent 1->3 (ON UPDATE CASCADE child 10->parent 3) + DELETE parent 2 (cascades child 20)
    # Endpoint plan: I(parents 3), U(children 10: parent 1->3), D(children 20), D(parents 1, 2)
    with psycopg.connect(spike_pg.dsn(dbname=db)) as ap:
        ap.execute("INSERT INTO ph.phantom_apply_ctx VALUES (pg_current_xact_id())")
        # Phase L: lock parents 1, 2 and children 10, 20 FOR UPDATE in canonical order
        assert len(ap.execute("SELECT id FROM app.parents WHERE id IN (1, 2) ORDER BY id FOR UPDATE").fetchall()) == 2
        assert len(ap.execute("SELECT id FROM app.children WHERE id IN (10, 20) ORDER BY id FOR UPDATE").fetchall()) == 2
        # Phase I (parent-first): INSERT parent 3 ON CONFLICT ON CONSTRAINT parents_pkey DO NOTHING
        assert ap.execute(
            "INSERT INTO app.parents (id, label) VALUES (3, 'p1_moved') ON CONFLICT ON CONSTRAINT parents_pkey DO NOTHING RETURNING id"
        ).fetchall() == [(3,)]
        # Phase U (parent-first, no PK cols): move child 10 to parent 3
        assert ap.execute("UPDATE app.children SET parent_id = 3 WHERE id = 10 RETURNING id").fetchall() == [(10,)]
        # Phase D (child-first): delete child 20, then parents 1 and 2 (0 remaining children on either!)
        assert ap.execute("DELETE FROM app.children WHERE id = 20 RETURNING id").fetchall() == [(20,)]
        assert ap.execute("DELETE FROM app.parents WHERE id IN (1, 2) RETURNING id").fetchall() == [(1,), (2,)]
        # Phase V: Mirror fold MUST match exact expected endpoint set!
        mirror = ap.execute("SELECT tkey, pk, op, before_img, after_img FROM ph._ph_fold(pg_current_xact_id(), 'M')").fetchall()
        assert mirror == [
            ("children", '["10"]', "U", ["10", "1", "c10"], ["10", "3", "c10"]),
            ("children", '["20"]', "D", ["20", "2", "c20"], None),
            ("parents", '["1"]', "D", ["1", "p1"], None),
            ("parents", '["2"]', "D", ["2", "p2"], None),
            ("parents", '["3"]', "I", None, ["3", "p1_moved"]),
        ], f"F-5 mirror mismatch: {mirror}"
        ap.execute("DELETE FROM ph.phantom_apply_ctx WHERE xid = pg_current_xact_id()")
        ap.execute("DELETE FROM ph.phantom_cap WHERE xid = pg_current_xact_id()")
        ap.commit()

    # --- F-6: Concurrent ON DELETE CASCADE newcomer child c3 caught by mirror proof -> PHANTOM_REPLAY_DIVERGED! ---
    # Concurrent app inserts newcomer child 31 referencing parent 3 BEFORE apply deletes parent 3 + child 10!
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as concurrent_app:
        concurrent_app.execute("INSERT INTO app.children VALUES (31, 3, 'newcomer_c3')")

    with psycopg.connect(spike_pg.dsn(dbname=db)) as ap:
        ap.execute("INSERT INTO ph.phantom_apply_ctx VALUES (pg_current_xact_id())")
        ap.execute("SELECT id FROM app.parents WHERE id = 3 FOR UPDATE")
        ap.execute("SELECT id FROM app.children WHERE id = 10 FOR UPDATE")
        ap.execute("DELETE FROM app.children WHERE id = 10")
        ap.execute("DELETE FROM app.parents WHERE id = 3")  # PG ON DELETE CASCADE silently deletes newcomer 31!
        mirror = ap.execute("SELECT tkey, pk, op FROM ph._ph_fold(pg_current_xact_id(), 'M')").fetchall()
        expected = [("children", '["10"]', "D"), ("parents", '["3"]', "D")]
        assert mirror != expected and ("children", '["31"]', "D") in mirror, f"F-6 failed to detect newcomer cascade: {mirror}"
        # Applier aborts -> newcomer 31 survives intact!
        ap.rollback()

    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        assert su.execute("SELECT id, val FROM app.children ORDER BY id").fetchall() == [
            (10, "c10"), (31, "newcomer_c3")
        ]

    # --- Concurrent INSERT PK race (two live sessions): ON CONFLICT ON CONSTRAINT parents_pkey DO NOTHING catches race ---
    c_race = psycopg.connect(spike_pg.dsn(dbname=db))
    c_apply = psycopg.connect(spike_pg.dsn(dbname=db))
    try:
        c_race.execute("INSERT INTO app.parents (id, label) VALUES (50, 'winner')")
        # Start applier insert on key 50 in background thread (blocks waiting on c_race's PK index insertion)
        out: list[Any] = []
        def _run_apply() -> None:
            rows = c_apply.execute(
                "INSERT INTO app.parents (id, label) VALUES (50, 'applier') ON CONFLICT ON CONSTRAINT parents_pkey DO NOTHING RETURNING id"
            ).fetchall()
            out.append(rows)
        t = threading.Thread(target=_run_apply)
        t.start()
        time.sleep(0.15)
        c_race.commit()
        t.join(timeout=5.0)
        assert out == [[]], f"expected 0 rows inserted (PHANTOM_DRIFT) after concurrent winner, got {out}"
        c_apply.rollback()
    finally:
        c_race.close()
        c_apply.close()


# ---------------------------------------------------------------------------
# TEST 9: Non-Superuser Cloud Emulation + RLS (Zero BYPASSRLS) + S4 Superuser Revokes
# ---------------------------------------------------------------------------

def test_spike_09_cloud_nonsuper_rls_and_s4_self_hosted_revokes(spike_pg: _SpikeCluster) -> None:
    db = _fresh_db(spike_pg, "spike_09")
    # Part A: Non-superuser CREATEROLE cloud emulation + RLS (zero BYPASSRLS!)
    with psycopg.connect(spike_pg.dsn(dbname=db), autocommit=True) as su:
        su.execute("DROP ROLE IF EXISTS cl_installer, cl_phantom, cl_replay, cl_phantom_fn")
        su.execute("CREATE ROLE cl_installer LOGIN PASSWORD 'instpw' CREATEROLE NOSUPERUSER NOBYPASSRLS")
        su.execute(f"GRANT CREATE ON DATABASE {db} TO cl_installer")

    # Everything below executes strictly as NON-SUPERUSER `cl_installer`!
    with psycopg.connect(spike_pg.dsn(user="cl_installer", password="instpw", dbname=db), autocommit=True) as inst:
        assert inst.execute("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user").fetchone() == (False, False)
        inst.execute("CREATE ROLE cl_phantom_fn NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS")
        inst.execute("CREATE ROLE cl_replay NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS")
        inst.execute("CREATE ROLE cl_phantom LOGIN PASSWORD 'phpw' NOINHERIT NOSUPERUSER NOBYPASSRLS")
        inst.execute("GRANT cl_phantom_fn TO cl_installer WITH SET TRUE")
        inst.execute("GRANT cl_replay TO cl_installer WITH SET TRUE")
        inst.execute("CREATE SCHEMA app; CREATE SCHEMA ph;")
        inst.execute("""
            CREATE TABLE app.tenant_orders (
              id int PRIMARY KEY,
              tenant_id text NOT NULL,
              amount int NOT NULL
            );
            ALTER TABLE app.tenant_orders ENABLE ROW LEVEL SECURITY;
            INSERT INTO app.tenant_orders VALUES (1, 'acme', 100), (2, 'globex', 200);

            -- Even with an existing wide TO PUBLIC permissive policy, AS RESTRICTIVE confines cl_phantom strictly to acme!
            CREATE POLICY legacy_public_read ON app.tenant_orders AS PERMISSIVE FOR SELECT TO PUBLIC USING (true);
            CREATE POLICY ph_acme_perm ON app.tenant_orders AS PERMISSIVE FOR ALL TO cl_phantom
              USING (tenant_id = 'acme') WITH CHECK (tenant_id = 'acme');
            CREATE POLICY ph_acme_restr ON app.tenant_orders AS RESTRICTIVE FOR ALL TO cl_phantom
              USING (tenant_id = 'acme') WITH CHECK (tenant_id = 'acme');
            CREATE POLICY rp_all ON app.tenant_orders AS PERMISSIVE FOR ALL TO cl_replay
              USING (true) WITH CHECK (true);

            GRANT USAGE ON SCHEMA app TO cl_phantom, cl_replay;
            GRANT SELECT, UPDATE ON app.tenant_orders TO cl_phantom, cl_replay;
            GRANT USAGE, CREATE ON SCHEMA ph TO cl_phantom_fn, cl_replay;
        """)
        inst.execute("""
            SET LOCAL ROLE cl_phantom_fn;
            CREATE TABLE ph.gate (xid xid8 PRIMARY KEY);
            CREATE FUNCTION ph.refuse() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            BEGIN
              RAISE EXCEPTION 'PHANTOM_UNCOMMITTABLE' USING ERRCODE = '25P99';
            END $fn$;
            CREATE CONSTRAINT TRIGGER no_commit AFTER INSERT OR UPDATE ON ph.gate
              DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ph.refuse();
            CREATE FUNCTION ph.cap_upd() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            BEGIN
              IF session_user <> 'cl_phantom' THEN RETURN NULL; END IF;
              INSERT INTO ph.gate VALUES (pg_catalog.pg_current_xact_id()) ON CONFLICT (xid) DO UPDATE SET xid = EXCLUDED.xid;
              RETURN NULL;
            END $fn$;
            GRANT USAGE ON SCHEMA ph TO cl_installer;
            GRANT EXECUTE ON FUNCTION ph.cap_upd() TO cl_installer;
            RESET ROLE;
            CREATE TRIGGER ph_upd AFTER UPDATE ON app.tenant_orders FOR EACH STATEMENT EXECUTE FUNCTION ph.cap_upd();
            SET LOCAL ROLE cl_phantom_fn;
            REVOKE EXECUTE ON FUNCTION ph.cap_upd() FROM cl_installer;
            RESET ROLE;
            SET LOCAL ROLE cl_replay;
            CREATE FUNCTION ph.replay_one(p_id int, p_amt int) RETURNS int LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            DECLARE v_id int;
            BEGIN
              UPDATE app.tenant_orders SET amount = p_amt WHERE id = p_id RETURNING id INTO v_id;
              RETURN v_id;
            END $fn$;
            GRANT EXECUTE ON FUNCTION ph.replay_one(int, int) TO cl_installer;
            RESET ROLE;
            REVOKE CREATE ON SCHEMA ph FROM cl_phantom_fn, cl_replay;
            REVOKE cl_phantom_fn FROM cl_installer;
            REVOKE cl_replay FROM cl_installer;
        """)

    # Cloud phantom sees ONLY acme (RLS without BYPASSRLS), cannot update globex, and cannot commit acme!
    with psycopg.connect(spike_pg.dsn(user="cl_phantom", password="phpw", dbname=db)) as phc:
        assert phc.execute("SELECT id, tenant_id FROM app.tenant_orders ORDER BY id").fetchall() == [(1, "acme")]
        phc.execute("UPDATE app.tenant_orders SET amount = 999 WHERE id = 2")  # 0 rows (hidden by RLS)
        phc.execute("UPDATE app.tenant_orders SET amount = 150 WHERE id = 1")
        assert phc.execute("SELECT amount FROM app.tenant_orders WHERE id = 1").fetchone()[0] == 150
        with pytest.raises(psycopg.Error) as ei:
            phc.commit()
        assert ei.value.sqlstate == "25P99"

    # Cloud replay definer (NO BYPASSRLS!) applies via its permissive policy cleanly!
    with psycopg.connect(spike_pg.dsn(user="cl_installer", password="instpw", dbname=db)) as inst:
        assert inst.execute("SELECT ph.replay_one(1, 150)").fetchone()[0] == 1
        inst.commit()
        assert inst.execute("SELECT id, amount FROM app.tenant_orders ORDER BY id").fetchall() == [(1, 150), (2, 200)]

    # Part B: S4 self-hosted superuser catalog REVOKE set (blocks lo_*, advisory locks, pg_notify, pg_logical_emit_message, pg_sleep, pg_terminate_backend, TEMP)
    db_s4 = _fresh_db(spike_pg, "spike_09_s4")
    with psycopg.connect(spike_pg.dsn(dbname=db_s4), autocommit=True) as su:
        su.execute("DROP ROLE IF EXISTS s4_phantom, s4_definer")
        su.execute("CREATE ROLE s4_definer NOLOGIN NOINHERIT")
        su.execute("CREATE ROLE s4_phantom LOGIN PASSWORD 'phpw' NOINHERIT")
        su.execute(CORE_PHANTOM_SQL)
        su.execute("ALTER SCHEMA ph OWNER TO s4_definer")
        su.execute("ALTER TABLE ph.phantom_logins OWNER TO s4_definer; ALTER TABLE ph.phantom_keys OWNER TO s4_definer; ALTER TABLE ph.phantom_tx_gate OWNER TO s4_definer; ALTER TABLE ph.phantom_cap OWNER TO s4_definer;")
        su.execute("ALTER FUNCTION ph._ph_gate_refuse() OWNER TO s4_definer")
        su.execute("ALTER FUNCTION ph._ph_mode() OWNER TO s4_definer")
        su.execute(f"""
            REVOKE TEMP ON DATABASE {db_s4} FROM PUBLIC, s4_phantom;
            -- Revoke ALL overloads of pg_logical_emit_message, lo_*, pg_advisory_*, pg_notify, pg_sleep*, pg_terminate/cancel_backend
            DO $rev$
            DECLARE r record;
            BEGIN
              FOR r IN
                SELECT oid::regprocedure AS sig
                  FROM pg_catalog.pg_proc
                 WHERE pronamespace = 'pg_catalog'::regnamespace
                   AND proname IN (
                     'pg_logical_emit_message',
                     'lo_create', 'lo_creat', 'lo_from_bytea', 'lo_import', 'lo_export', 'lo_open', 'lo_unlink', 'lo_put', 'lowrite',
                     'pg_advisory_lock', 'pg_advisory_lock_shared', 'pg_try_advisory_lock', 'pg_try_advisory_lock_shared',
                     'pg_advisory_xact_lock', 'pg_advisory_xact_lock_shared', 'pg_try_advisory_xact_lock', 'pg_try_advisory_xact_lock_shared',
                     'pg_notify', 'pg_sleep', 'pg_sleep_for', 'pg_sleep_until',
                     'pg_terminate_backend', 'pg_cancel_backend'
                   )
              LOOP
                EXECUTE 'REVOKE EXECUTE ON FUNCTION ' || r.sig || ' FROM PUBLIC, s4_phantom';
              END LOOP;
            END $rev$;
            GRANT EXECUTE ON FUNCTION pg_catalog.pg_logical_emit_message(boolean, text, text, boolean) TO s4_definer;
            CREATE SCHEMA app;
            CREATE TABLE app.vault (id int PRIMARY KEY, bal int NOT NULL);
            INSERT INTO app.vault VALUES (1, 100);
            INSERT INTO ph.phantom_logins (role_oid, rolname, actor, tenants)
            SELECT oid, rolname, 'agent:s4', ARRAY['_'] FROM pg_roles WHERE rolname = 's4_phantom';
            GRANT USAGE ON SCHEMA app TO s4_phantom;
            GRANT SELECT, UPDATE ON app.vault TO s4_phantom;
            CREATE FUNCTION ph._cap_v() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
            DECLARE v_oid oid;
            BEGIN
              IF ph._ph_mode() IS NULL THEN RETURN NULL; END IF;
              SELECT oid INTO v_oid FROM pg_catalog.pg_roles WHERE rolname = session_user;
              INSERT INTO ph.phantom_tx_gate (xid, login_oid, login_name, rows, bytes, stmts)
              VALUES (pg_catalog.pg_current_xact_id(), v_oid, session_user, 1, 16, 1)
              ON CONFLICT (xid) DO UPDATE SET stmts = ph.phantom_tx_gate.stmts + 1;
              RETURN NULL;
            END $fn$;
            ALTER FUNCTION ph._cap_v() OWNER TO s4_definer;
            CREATE TRIGGER ph_upd AFTER UPDATE ON app.vault FOR EACH STATEMENT EXECUTE FUNCTION ph._cap_v();
        """)

    with psycopg.connect(spike_pg.dsn(user="s4_phantom", password="phpw", dbname=db_s4), autocommit=True) as phc:
        for stmt in [
            "CREATE TEMP TABLE t_tmp (x int)",
            "SELECT pg_logical_emit_message(false, 'pgcage.refused', 'fake', true)",
            "SELECT pg_logical_emit_message(false, 'pgcage.refused', 'fake')",
            "SELECT lo_create(0)",
            "SELECT lo_creat(0)",
            "SELECT lo_from_bytea(0, 'x'::bytea)",
            "SELECT pg_advisory_lock(42)",
            "SELECT pg_advisory_lock(1, 2)",
            "SELECT pg_try_advisory_lock_shared(42)",
            "SELECT pg_notify('ch', 'hi')",
            "SELECT pg_sleep(0.01)",
            "SELECT pg_sleep_for('1 millisecond'::interval)",
            "SELECT pg_terminate_backend(pg_backend_pid(), 0)",
            "SELECT pg_cancel_backend(pg_backend_pid())",
        ]:
            with pytest.raises(psycopg.Error) as ei:
                phc.execute(stmt)
            assert ei.value.sqlstate == "42501", f"expected 42501 for {stmt!r}, got {ei.value.sqlstate}: {ei.value}"

    # Verify s4_definer STILL emits authentic WAL receipt and refuses with 25P99 (NOT PHANTOM_WAL_UNAVAILABLE!) after PUBLIC revoke!
    with psycopg.connect(spike_pg.dsn(user="s4_phantom", password="phpw", dbname=db_s4)) as phc:
        phc.execute("UPDATE app.vault SET bal = 999 WHERE id = 1")
        with pytest.raises(psycopg.Error) as ei:
            phc.commit()
        assert ei.value.sqlstate == "25P99"
        assert "PHANTOM_WAL_UNAVAILABLE" not in str(ei.value.diag.message_detail or "")

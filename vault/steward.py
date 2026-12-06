"""Dedicated 250ms Watchdog Steward + Serialized Logical WAL Kill Receipt Consumer + All-Shard Reality Cache."""
from __future__ import annotations

import copy
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any

import psycopg

from pgcage.wal_oracle import PhantomOracle

from . import VAULT_GENESIS_CENTS
from .lease_pool import VaultLeasePool
from .schema import VaultClusterState, cents_to_dollars, compute_vault_state_digest
from .webhook import GumballWebhookEmitter

_WAL_CANONICAL_GUCS: tuple[tuple[str, str], ...] = (
    ("TimeZone", "UTC"),
    ("DateStyle", "ISO, MDY"),
    ("IntervalStyle", "postgres"),
    ("extra_float_digits", "1"),
    ("bytea_output", "hex"),
    ("lc_monetary", "C"),
    ("xmloption", "content"),
    ("standard_conforming_strings", "on"),
)


_FLAT_IMMUTABLE_COPY_KEYS: frozenset[str] = frozenset({
    "seen_commits",
    "refused_xids",
    "refused_xid_counts",
    "allowed_external_commit_xids",
    "contended_revokes",
    "protected_tables",
    "grant_revoked_commit",
    "action_uid_to_id",
    "journal_rows",
})


def _snapshot_oracle_state(ora: PhantomOracle) -> dict[str, Any]:
    """Copy all mutable data attributes of a PhantomOracle before ingesting a WAL batch.

    Uses shallow `.copy()` for flat containers of immutable elements (e.g. `refused_xids`, `seen_commits`,
    `refused_xid_counts`) so snapshots stay fast even after millions of refusals, and `copy.deepcopy()` for
    every nested structure (`commit_history`, `phantom_undo_journal`, `tracked_row_images`, `receipts`, etc.).
    """
    snap: dict[str, Any] = {}
    for k, v in ora.__dict__.items():
        if k == "spec" or callable(v):
            continue
        if v is None or isinstance(v, (bool, int, float, str, bytes)):
            snap[k] = v
        elif k in _FLAT_IMMUTABLE_COPY_KEYS and hasattr(v, "copy"):
            snap[k] = v.copy()
        else:
            snap[k] = copy.deepcopy(v)
    return snap


def _restore_oracle_state(ora: PhantomOracle, snap: dict[str, Any]) -> None:
    """Restore all mutable data attributes of a PhantomOracle after a failed/unconsumed WAL batch."""
    preserved = {k: v for k, v in ora.__dict__.items() if k == "spec" or callable(v)}
    ora.__dict__.clear()
    ora.__dict__.update(preserved)
    ora.__dict__.update(snap)


@dataclass
class VerifiedWalKill:
    xid: str
    lsn: str
    dbname: str
    login: str
    login_oid: int
    rows: int
    bytes_count: int
    stmts: int
    mac_prefix: str
    ts_utc: str
    verified_mono: float = 0.0
    claimed: bool = False


class VaultSteward:
    """Two-loop steward: dedicated 250ms watchdog reaper + sole serialized logical WAL & reality consumer."""

    def __init__(
        self,
        cluster: VaultClusterState,
        pool: VaultLeasePool,
        *,
        webhook: GumballWebhookEmitter | None = None,
        tick_interval_s: float = 0.25,
    ) -> None:
        self._cluster = cluster
        self._pool = pool
        self._webhook = webhook or GumballWebhookEmitter(mode="off")
        self._tick_interval_s = max(0.05, float(tick_interval_s))
        self._stop_ev = threading.Event()
        self._wal_wake_ev = threading.Event()
        self._watchdog_thread: threading.Thread | None = None
        self._wal_thread: threading.Thread | None = None

        self._lock = threading.Lock()
        self._wal_cond = threading.Condition(self._lock)
        self._wal_lock = threading.Lock()

        self._all_role_oids = sorted({s.role_oid for s in cluster.all_slots})
        self._allowed_dbnames = sorted({sh.dbname for sh in cluster.shards})

        # Precomputed (datname, rel_oid) pairs for strict R1 vault.*/pgcage.* lock scoping!
        prot_dbs: list[str] = []
        prot_oids: list[int] = []
        for sh in cluster.shards:
            for roid in sh.protected_rel_oids:
                prot_dbs.append(sh.dbname)
                prot_oids.append(int(roid))
        self._prot_lock_dbs = prot_dbs
        self._prot_lock_oids = prot_oids

        # Persistent per-shard connections owned strictly under _wal_lock
        self._wal_conns: dict[str, psycopg.Connection[Any]] = {}
        self._aud_conns: dict[str, psycopg.Connection[Any]] = {}
        self._verify_transport_err: dict[str, bool] = {sh.dbname: False for sh in cluster.shards}
        # Persistent per-shard xact-status connections on admin_dsn (avoids vh0_auditor CONNECTION LIMIT 5 contention!)
        self._xact_lock = threading.Lock()
        self._xact_conns: dict[str, psycopg.Connection[Any]] = {}

        # Independent PhantomOracle per shard verifying ZERO unauthorized commits & verifying refusal MACs!
        self._oracles: dict[str, PhantomOracle] = {}
        for sh in cluster.shards:
            dbname_ref = sh.dbname
            aud_dsn_ref = sh.auditor_dsn

            def _make_verifier(dbn: str, dsn_ref: str) -> Any:
                def _verify(payload_text: str, mac_hex: str) -> bool:
                    try:
                        conn = self._get_aud_conn_wal_locked(dbn, dsn_ref)
                        return bool(
                            conn.execute(
                                "SELECT pgcage_api.phantom_verify_refusal_v1(%s, %s)",
                                (payload_text, mac_hex),
                            ).fetchone()[0]
                        )
                    except Exception:
                        self._close_conn_map(self._aud_conns, dbn)
                        try:
                            conn = self._get_aud_conn_wal_locked(dbn, dsn_ref)
                            return bool(
                                conn.execute(
                                    "SELECT pgcage_api.phantom_verify_refusal_v1(%s, %s)",
                                    (payload_text, mac_hex),
                                ).fetchone()[0]
                            )
                        except Exception:
                            self._verify_transport_err[dbn] = True
                            raise

                return _verify

            ora = PhantomOracle(
                sh.spec,
                rel_to_tkey=sh.rel_to_tkey,
                pk_cols_by_tkey=sh.pk_cols_by_tkey,
                cols_by_tkey=sh.cols_by_tkey,
                physical_leaves_by_tkey=sh.physical_leaves_by_tkey,
                verify_refusal_mac=_make_verifier(dbname_ref, aud_dsn_ref),
            )
            ora.arm_protected_monitoring()
            self._oracles[sh.dbname] = ora

        self._seen_receipt_idx: dict[str, int] = {sh.dbname: 0 for sh in cluster.shards}
        self._unconfirmed_advance: dict[str, tuple[dict[str, Any], tuple[str, int, str]]] = {}
        self._verified_by_key: OrderedDict[tuple[str, str], VerifiedWalKill] = OrderedDict()
        self._wd_lock = threading.Lock()
        self._wd_conn: psycopg.Connection[Any] | None = None
        self._public_feed: deque[dict[str, Any]] = deque(maxlen=40)
        self._total_verified_kills = 0
        self._total_reaped = 0
        self._r6_unbound_reaped = 0
        self._alarms: deque[dict[str, Any]] = deque(maxlen=50)
        self._consecutive_watchdog_failures = 0
        self._consecutive_wal_failures = 0
        self._wal_violations: list[dict[str, Any]] = []
        self._last_reheal_mono = 0.0
        self._last_reality_ok_mono = time.monotonic()
        self._reality_cache: dict[str, Any] = {
            "vault_balance_cents": str(VAULT_GENESIS_CENTS),
            "vault_balance_usd": cents_to_dollars(VAULT_GENESIS_CENTS),
            "total_balance_cents": str(VAULT_GENESIS_CENTS),
            "total_balance_usd": cents_to_dollars(VAULT_GENESIS_CENTS),
            "stolen_cents": "0",
            "stolen_usd": cents_to_dollars(0),
            "ledger_entries": 0,
            "shards_checked": len(cluster.shards),
            "intact": True,
            "digest": cluster.genesis_digest,
            "accounts": [],
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        self._last_reality_refresh = 0.0
        self._pg_server_version = ""
        try:
            with psycopg.connect(cluster.admin_root_dsn, autocommit=True, connect_timeout=2) as c_ver:
                sv = c_ver.execute("SHOW server_version").fetchone()
                if sv and sv[0]:
                    self._pg_server_version = str(sv[0]).split()[0]
        except Exception:
            self._pg_server_version = ""
        with self._wal_lock:
            self._refresh_reality_wal_locked(force=True)

    def _close_conn_map(self, cmap: dict[str, psycopg.Connection[Any]], dbname: str) -> None:
        c = cmap.pop(dbname, None)
        if c is not None:
            try:
                c.close()
            except Exception:
                pass

    def _get_wal_conn_wal_locked(self, dbname: str, dsn: str) -> psycopg.Connection[Any]:
        c = self._wal_conns.get(dbname)
        if c is not None and not c.closed:
            return c
        c = psycopg.connect(dsn, autocommit=True, connect_timeout=2)
        c.execute("SET statement_timeout = '1500ms'")
        for gname, gval in _WAL_CANONICAL_GUCS:
            c.execute("SELECT pg_catalog.set_config(%s, %s, false)", (gname, gval))
        self._wal_conns[dbname] = c
        return c

    def _get_aud_conn_wal_locked(self, dbname: str, dsn: str) -> psycopg.Connection[Any]:
        c = self._aud_conns.get(dbname)
        if c is not None and not c.closed:
            return c
        c = psycopg.connect(dsn, autocommit=True, connect_timeout=2)
        c.execute("SET statement_timeout = '1000ms'")
        self._aud_conns[dbname] = c
        return c

    def start(self) -> None:
        self._stop_ev.clear()
        if self._watchdog_thread is None or not self._watchdog_thread.is_alive():
            self._watchdog_thread = threading.Thread(
                target=self._watchdog_loop, name="pgcage-vault-watchdog", daemon=True
            )
            self._watchdog_thread.start()
        if self._wal_thread is None or not self._wal_thread.is_alive():
            self._wal_thread = threading.Thread(
                target=self._wal_loop, name="pgcage-vault-wal", daemon=True
            )
            self._wal_thread.start()

    def _get_wd_conn_locked(self) -> psycopg.Connection[Any]:
        c = self._wd_conn
        if c is not None and not c.closed:
            return c
        c = psycopg.connect(self._cluster.admin_root_dsn, autocommit=True, connect_timeout=2)
        c.execute("SET statement_timeout = '200ms'")
        c.execute("SET lock_timeout = '50ms'")
        self._wd_conn = c
        return c

    def _close_wd_conn_locked(self) -> None:
        c = self._wd_conn
        self._wd_conn = None
        if c is not None:
            try:
                c.close()
            except Exception:
                pass

    def stop(self, timeout_s: float = 3.0) -> None:
        self._stop_ev.set()
        self._wal_wake_ev.set()
        with self._wal_cond:
            self._wal_cond.notify_all()
        for th in (self._watchdog_thread, self._wal_thread):
            if th is not None and th.is_alive():
                try:
                    th.join(timeout=timeout_s)
                except Exception:
                    pass
        with self._wd_lock:
            self._close_wd_conn_locked()
        with self._wal_lock:
            for dbn in list(self._wal_conns.keys()):
                self._close_conn_map(self._wal_conns, dbn)
            for dbn in list(self._aud_conns.keys()):
                self._close_conn_map(self._aud_conns, dbn)
        with self._xact_lock:
            for dbn in list(self._xact_conns.keys()):
                self._close_conn_map(self._xact_conns, dbn)
        try:
            self._webhook.close(timeout_s=1.0)
        except Exception:
            pass

    def _update_admission_pause_locked(self) -> None:
        should_pause = self._consecutive_watchdog_failures >= 3 or self._consecutive_wal_failures >= 3
        self._pool.set_admission_paused(should_pause)

    def _watchdog_loop(self) -> None:
        """Dedicated 250ms watchdog loop — runs ONLY bounded reap_once(), NEVER stalls on WAL/reheal/webhooks."""
        while not self._stop_ev.is_set():
            t0 = time.monotonic()
            try:
                self.reap_once()
                with self._lock:
                    self._consecutive_watchdog_failures = 0
                    self._update_admission_pause_locked()
            except Exception:
                with self._lock:
                    self._consecutive_watchdog_failures += 1
                    self._update_admission_pause_locked()
            elapsed = time.monotonic() - t0
            self._stop_ev.wait(timeout=max(0.02, self._tick_interval_s - elapsed))

    def _wal_loop(self) -> None:
        """Sole logical WAL slot consumer + all-shard reality cache refresher + periodic quarantine re-healer."""
        while not self._stop_ev.is_set():
            self._wal_wake_ev.clear()
            try:
                self.drain_wal_once()
                with self._wal_lock:
                    self._refresh_reality_wal_locked(force=False)
                with self._lock:
                    self._consecutive_wal_failures = 0
                    self._update_admission_pause_locked()
            except Exception:
                with self._lock:
                    self._consecutive_wal_failures += 1
                    self._update_admission_pause_locked()
            # Periodic quarantined slot re-heal every 10s (outside the 250ms watchdog thread!)
            now = time.monotonic()
            if now - self._last_reheal_mono >= 10.0:
                self._last_reheal_mono = now
                try:
                    self._pool.reheal_quarantined()
                except Exception:
                    pass
            self._wal_wake_ev.wait(timeout=0.10)

    def reap_once(self) -> int:
        """Execute ONE 250ms watchdog pass (PID+backend_start+usesysid-fenced pg_terminate_backend)."""
        if not self._all_role_oids:
            return 0
        bindings = self._pool.active_bindings()
        bind_oids: list[int] = []
        bind_dbs: list[str] = []
        bind_pids: list[int] = []
        stage_oids: list[int] = []
        for roid, (exp_db, exp_pid, lclass, _acq) in bindings.items():
            bind_oids.append(int(roid))
            bind_dbs.append(str(exp_db))
            bind_pids.append(int(exp_pid) if exp_pid is not None else -1)
            if lclass == "stage":
                stage_oids.append(int(roid))

        killed = 0
        r6_killed = 0
        with self._wd_lock:
            conn = self._get_wd_conn_locked()
            try:
                rows = conn.execute(
                    """
                WITH active_binds AS (
                  SELECT * FROM UNNEST(%s::pg_catalog.oid[], %s::pg_catalog.name[], %s::pg_catalog.int4[])
                    AS t(role_oid, exp_db, exp_pid)
                ),
                prot_rels AS (
                  SELECT * FROM UNNEST(%s::pg_catalog.name[], %s::pg_catalog.oid[])
                    AS p(datname, rel_oid)
                ),
                stage_waiters AS (
                  SELECT a.pid, a.usesysid, TRUE AS is_stage,
                         pg_catalog.pg_blocking_pids(a.pid) AS blockers
                    FROM pg_catalog.pg_stat_activity a
                   WHERE a.usesysid = ANY (%s::pg_catalog.oid[])
                     AND a.backend_type = 'client backend'
                     AND a.wait_event_type = 'Lock'
                ),
                public_waiters AS (
                  SELECT a.pid, a.usesysid, FALSE AS is_stage,
                         pg_catalog.pg_blocking_pids(a.pid) AS blockers
                    FROM pg_catalog.pg_stat_activity a
                   WHERE a.usesysid = ANY (%s::pg_catalog.oid[])
                     AND NOT (a.usesysid = ANY (%s::pg_catalog.oid[]))
                     AND a.backend_type = 'client backend'
                     AND a.wait_event_type = 'Lock'
                   ORDER BY COALESCE(a.query_start, a.state_change, a.backend_start) ASC
                   LIMIT 8
                ),
                waiters AS (
                  SELECT * FROM stage_waiters
                  UNION ALL
                  SELECT * FROM public_waiters
                ),
                blocker_flags AS (
                  SELECT b.pid AS blocker_pid,
                         bool_or(w.is_stage) AS blocks_stage
                    FROM waiters w,
                         LATERAL pg_catalog.unnest(w.blockers) AS b(pid)
                   GROUP BY b.pid
                ),
                victims AS (
                  SELECT DISTINCT
                         a.pid,
                         a.backend_start,
                         a.usesysid,
                         (
                           (ab.role_oid IS NULL AND pg_catalog.clock_timestamp() - a.backend_start > interval '2 seconds')
                           OR (ab.role_oid IS NOT NULL AND a.datname <> ab.exp_db)
                           OR (ab.role_oid IS NOT NULL AND ab.exp_pid > 0 AND a.pid <> ab.exp_pid)
                           OR (ab.role_oid IS NOT NULL AND ab.exp_pid <= 0 AND pg_catalog.clock_timestamp() - a.backend_start > interval '3 seconds')
                           OR (NOT (a.datname = ANY (%s::pg_catalog.name[])))
                         ) AS is_r6
                    FROM pg_catalog.pg_stat_activity a
                    LEFT JOIN active_binds ab ON ab.role_oid = a.usesysid
                    LEFT JOIN blocker_flags bf ON bf.blocker_pid = a.pid
                   WHERE a.usesysid = ANY (%s::pg_catalog.oid[])
                     AND a.backend_type = 'client backend'
                     AND a.pid <> pg_catalog.pg_backend_pid()
                     AND (
                       -- R1: heavy lock (granted OR waiting) specifically on vault.* / pgcage.* relations
                       EXISTS (
                         SELECT 1
                           FROM pg_catalog.pg_locks l
                           JOIN pg_catalog.pg_database d ON d.oid = l.database
                           JOIN prot_rels pr ON pr.datname = d.datname AND pr.rel_oid = l.relation
                          WHERE l.pid = a.pid
                            AND l.locktype = 'relation'
                            AND l.mode IN (
                              'ShareUpdateExclusiveLock', 'ShareLock',
                              'ShareRowExclusiveLock', 'ExclusiveLock', 'AccessExclusiveLock'
                            )
                       )
                       -- R2: runaway active statement > 3s
                       OR (a.state = 'active' AND a.query_start IS NOT NULL AND pg_catalog.clock_timestamp() - a.query_start > interval '3 seconds')
                       -- R3: long transaction > 12s
                       OR (a.xact_start IS NOT NULL AND pg_catalog.clock_timestamp() - a.xact_start > interval '12 seconds')
                       -- R4: idle in transaction > 6s
                       OR (a.state LIKE 'idle in transaction%%' AND a.state_change IS NOT NULL AND pg_catalog.clock_timestamp() - a.state_change > interval '6 seconds')
                       -- R5: contention blocker (never preempts Stage leases; immediate for public blocking Stage, >1.5s for idle public blocker)
                       OR (bf.blocker_pid IS NOT NULL AND NOT (a.usesysid = ANY (%s::pg_catalog.oid[])) AND (
                             bf.blocks_stage
                             OR (a.state LIKE 'idle in transaction%%' AND a.state_change IS NOT NULL AND pg_catalog.clock_timestamp() - a.state_change > interval '1.5 seconds')
                           ))
                       -- R6: exact lease binding violation (wrong DB, mismatched bound PID, unbound PID > 3s, or unbound backend > 2s)
                       OR (NOT (a.datname = ANY (%s::pg_catalog.name[])))
                       OR (ab.role_oid IS NOT NULL AND a.datname <> ab.exp_db)
                       OR (ab.role_oid IS NOT NULL AND ab.exp_pid > 0 AND a.pid <> ab.exp_pid)
                       OR (ab.role_oid IS NOT NULL AND ab.exp_pid <= 0 AND pg_catalog.clock_timestamp() - a.backend_start > interval '3 seconds')
                       OR (ab.role_oid IS NULL AND pg_catalog.clock_timestamp() - a.backend_start > interval '2 seconds')
                     )
                )
                SELECT v.pid,
                       v.is_r6,
                       pg_catalog.pg_terminate_backend(a.pid) AS terminated
                  FROM victims v
                  JOIN pg_catalog.pg_stat_activity a
                    ON a.pid = v.pid AND a.backend_start = v.backend_start AND a.usesysid = v.usesysid
                    """,
                    (
                        bind_oids,
                        bind_dbs,
                        bind_pids,
                        self._prot_lock_dbs,
                        self._prot_lock_oids,
                        stage_oids,
                        self._all_role_oids,
                        stage_oids,
                        self._allowed_dbnames,
                        self._all_role_oids,
                        stage_oids,
                        self._allowed_dbnames,
                    ),
                ).fetchall()
            except Exception:
                self._close_wd_conn_locked()
                raise
            for _pid, is_r6, term in rows:
                if bool(term):
                    killed += 1
                    if bool(is_r6):
                        r6_killed += 1
        if killed:
            with self._lock:
                self._total_reaped += killed
                if r6_killed:
                    self._r6_unbound_reaped += r6_killed
                    self._alarms.appendleft({
                        "rule": "R6_UNBOUND_OR_MISMATCHED_BACKEND",
                        "count": r6_killed,
                        "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    })
        return killed

    def drain_wal_once(self) -> list[VerifiedWalKill]:
        """Serialized peek -> verify -> advance drain of logical WAL `pgcage.refused` receipts across all shards."""
        newly_verified: list[VerifiedWalKill] = []
        webhooks_to_fire: list[tuple[str, str, int]] = []
        try:
            with self._wal_lock:
                for sh in self._cluster.shards:
                    ora = self._oracles[sh.dbname]
                    # Peek in bounded batches of 512, verify MACs via PhantomOracle, and advance slot ONLY on clean verify!
                    transport_failed = False
                    for _batch in range(8):
                        wconn = self._get_wal_conn_wal_locked(sh.dbname, sh.admin_dsn)
                        try:
                            rows = wconn.execute(
                                "SELECT lsn::text, xid::text::bigint, data "
                                "FROM pg_catalog.pg_logical_slot_peek_changes(%s, NULL, 512)",
                                (sh.slot_name,),
                            ).fetchall()
                        except Exception:
                            self._close_conn_map(self._wal_conns, sh.dbname)
                            raise
                        pending_adv = self._unconfirmed_advance.pop(sh.dbname, None)
                        if pending_adv is not None:
                            saved_snap, saved_first_row = pending_adv
                            if rows and (str(rows[0][0]), int(rows[0][1]), str(rows[0][2])) == saved_first_row:
                                # Server did NOT advance the slot during the interrupted get_changes ->
                                # restore pre-batch oracle state so re-ingesting this batch never duplicates state!
                                _restore_oracle_state(ora, saved_snap)
                            # Else: server DID advance the slot (rows is empty or begins at a newer WAL record) ->
                            # keep the already-ingested oracle state so ZERO WAL records/receipts/violations are lost!
                        if not rows:
                            break
                        ora_snap = _snapshot_oracle_state(ora)
                        first_row_sig = (str(rows[0][0]), int(rows[0][1]), str(rows[0][2]))
                        self._verify_transport_err[sh.dbname] = False
                        try:
                            ora.ingest_wal_changes(rows)
                        except BaseException:
                            _restore_oracle_state(ora, ora_snap)
                            raise
                        if self._verify_transport_err.get(sh.dbname):
                            # Transient verifier DB error: rollback ENTIRE oracle state for this failed batch!
                            self._verify_transport_err[sh.dbname] = False
                            _restore_oracle_state(ora, ora_snap)
                            transport_failed = True
                            break
                        try:
                            wconn.execute(
                                "SELECT count(*) FROM pg_catalog.pg_logical_slot_get_changes(%s, NULL, %s)",
                                (sh.slot_name, len(rows)),
                            )
                        except Exception:
                            # Do NOT eagerly discard already-ingested oracle state: PostgreSQL may have advanced
                            # confirmed_flush_lsn before the reply was lost! Defer rollback vs keep until the next
                            # successful peek confirms whether the slot still starts at `first_row_sig`.
                            self._unconfirmed_advance[sh.dbname] = (ora_snap, first_row_sig)
                            self._close_conn_map(self._wal_conns, sh.dbname)
                            raise
                        if len(rows) < 512:
                            break

                    prev_idx = self._seen_receipt_idx[sh.dbname]
                    new_recs = ora.refused_receipts[prev_idx:]
                    # Bound per-shard oracle memory by clearing already-processed receipts!
                    ora.refused_receipts.clear()
                    self._seen_receipt_idx[sh.dbname] = 0

                    now_mono = time.monotonic()
                    for rec in new_recs:
                        if rec.get("mac_verified") is True and isinstance(rec.get("payload"), dict):
                            pld = rec["payload"]
                            xid_s = str(pld.get("xid") or "")
                            mac_s = str(rec.get("mac") or "")
                            vk = VerifiedWalKill(
                                xid=xid_s,
                                lsn=str(rec.get("lsn") or ""),
                                dbname=sh.dbname,
                                login=str(pld.get("login") or ""),
                                login_oid=int(pld.get("login_oid") or 0),
                                rows=int(pld.get("rows") or 0),
                                bytes_count=int(pld.get("bytes") or 0),
                                stmts=int(pld.get("stmts") or 1),
                                mac_prefix=mac_s[:16],
                                ts_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                verified_mono=now_mono,
                                claimed=False,
                            )
                            newly_verified.append(vk)
                            key = (sh.dbname, xid_s)
                            is_aborted = self._is_xid_aborted(sh.dbname, xid_s)
                            with self._wal_cond:
                                prev_vk = self._verified_by_key.get(key)
                                if prev_vk is not None and prev_vk.claimed:
                                    vk.claimed = True
                                self._verified_by_key[key] = vk
                                while len(self._verified_by_key) > 4096:
                                    self._verified_by_key.popitem(last=False)
                                # Only promote actually-aborted XIDs to public KILLED feed & webhook (not caught subtx!)
                                if is_aborted and (prev_vk is None):
                                    self._total_verified_kills += 1
                                    # Public feed NEVER includes raw visitor SQL or credentials!
                                    self._public_feed.appendleft({
                                        "xid": vk.xid,
                                        "rows_blocked": vk.rows,
                                        "stmts": vk.stmts,
                                        "mac_prefix": vk.mac_prefix,
                                        "sqlstate": "25P99",
                                        "verdict": "KILLED",
                                        "ts_utc": vk.ts_utc,
                                    })
                                    webhooks_to_fire.append((f"{sh.dbname}:{vk.lsn}:{vk.xid}", vk.xid, vk.rows))
                                self._wal_cond.notify_all()
                    if transport_failed:
                        raise RuntimeError(f"transient verifier transport failure on shard {sh.dbname}")

                # Aggregate WAL violations across ALL shards (never overwrite earlier shards!)
                all_viols = [v.to_dict() for o in self._oracles.values() for v in o.violations]
                if all_viols:
                    with self._lock:
                        self._wal_violations = all_viols
        finally:
            # Dispatch webhooks strictly outside _wal_lock & _lock (even if a later shard raised!)
            for rkey, xid_s, rows_n in webhooks_to_fire:
                self._webhook.enqueue_verified_kill(receipt_key=rkey, xid=xid_s, rows=rows_n)
        return newly_verified

    def _get_xact_conn_locked(self, dbname: str, dsn: str) -> psycopg.Connection[Any]:
        c = self._xact_conns.get(dbname)
        if c is not None and not c.closed:
            return c
        c = psycopg.connect(dsn, autocommit=True, connect_timeout=2)
        c.execute("SET statement_timeout = '1000ms'")
        self._xact_conns[dbname] = c
        return c

    def _is_xid_aborted(self, dbname: str, xid_str: str) -> bool:
        """Verify via PostgreSQL `pg_xact_status(xid8)` on a persistent serialized shard conn (zero role-limit Exhaustion)."""
        sh = self._cluster.shard_by_db.get(dbname)
        if sh is None or not xid_str.isdigit():
            return False
        with self._xact_lock:
            for attempt in range(2):
                try:
                    c = self._get_xact_conn_locked(dbname, sh.admin_dsn)
                    row = c.execute(
                        "SELECT pg_catalog.pg_xact_status(%s::pg_catalog.xid8)::pg_catalog.text",
                        (xid_str,),
                    ).fetchone()
                    return bool(row and str(row[0]) == "aborted")
                except Exception:
                    self._close_conn_map(self._xact_conns, dbname)
                    if attempt == 1:
                        return False
        return False

    def claim_verified_kill(
        self,
        *,
        dbname: str,
        role_name: str,
        role_oid: int,
        xid: str,
        min_xid: int = 0,
        min_mono: float = 0.0,
        wait_s: float = 1.2,
    ) -> VerifiedWalKill | None:
        """Atomically claim a single-use HMAC-verified WAL kill bound to `(dbname, role, xid >= min_xid, aborted)`."""
        if not xid or not xid.isdigit() or not dbname or not role_name:
            return None
        if int(xid) < int(min_xid):
            return None
        key = (str(dbname), str(xid))
        deadline = time.monotonic() + max(0.05, float(wait_s))

        while True:
            cand: VerifiedWalKill | None = None
            with self._wal_cond:
                hit = self._verified_by_key.get(key)
                if hit is not None:
                    if (
                        hit.dbname == dbname
                        and hit.login == role_name
                        and hit.login_oid == int(role_oid)
                        and hit.xid.isdigit()
                        and int(hit.xid) >= int(min_xid)
                        and hit.verified_mono >= min_mono
                        and not hit.claimed
                    ):
                        # Reserve atomically while verifying pg_xact_status == 'aborted' outside lock
                        hit.claimed = True
                        cand = hit
                    else:
                        return None
                else:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return None
                    wal_running = self._wal_thread is not None and self._wal_thread.is_alive()
                    if wal_running:
                        self._wal_wake_ev.set()
                        self._wal_cond.wait(timeout=min(rem, 0.08))
            if cand is not None:
                if self._is_xid_aborted(dbname, cand.xid):
                    return cand
                # Never award KILLED to a transaction that committed (e.g. caught in subtx then committed)!
                return None
            if not wal_running:
                try:
                    self.drain_wal_once()
                except Exception:
                    pass
                time.sleep(0.02)

    def lookup_verified_kill(
        self,
        xid: str,
        *,
        dbname: str | None = None,
        login_key: str | None = None,
        wait_s: float = 0.6,
    ) -> VerifiedWalKill | None:
        """Read-only lookup of a verified WAL kill by `(dbname, xid)` (for diagnostics/tests)."""
        if not xid:
            return None
        target_db = dbname or self._cluster.shards[0].dbname
        deadline = time.monotonic() + max(0.05, float(wait_s))
        while True:
            with self._wal_cond:
                hit = self._verified_by_key.get((target_db, str(xid)))
                if hit is not None and (login_key is None or hit.login == login_key):
                    return hit
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return None
                wal_running = self._wal_thread is not None and self._wal_thread.is_alive()
                if wal_running:
                    self._wal_wake_ev.set()
                    self._wal_cond.wait(timeout=min(rem, 0.08))
            if not wal_running:
                try:
                    self.drain_wal_once()
                except Exception:
                    pass
                time.sleep(0.02)

    def _refresh_reality_wal_locked(self, *, force: bool) -> None:
        now = time.monotonic()
        if not force and (now - self._last_reality_refresh) < 0.25:
            return
        all_intact = True
        total_ledger = 0
        min_vault_cents = VAULT_GENESIS_CENTS
        max_stolen_cents = 0
        sh0_accounts: list[dict[str, Any]] = []
        sh0_digest = self._cluster.genesis_digest
        sh0_total_cents = VAULT_GENESIS_CENTS

        for idx, sh in enumerate(self._cluster.shards):
            wconn = self._get_wal_conn_wal_locked(sh.dbname, sh.admin_dsn)
            try:
                dig, accounts, lcnt = compute_vault_state_digest(wconn)
            except Exception:
                self._close_conn_map(self._wal_conns, sh.dbname)
                raise
            sh_total = sum(int(a["balance_cents"]) for a in accounts)
            sh_vault = next((int(a["balance_cents"]) for a in accounts if a["id"] == "vault"), 0)
            sh_intact = (
                dig == sh.genesis_digest
                and sh_total == VAULT_GENESIS_CENTS
                and sh_vault == VAULT_GENESIS_CENTS
                and lcnt == 0
            )
            if not sh_intact:
                all_intact = False
            total_ledger += int(lcnt)
            min_vault_cents = min(min_vault_cents, sh_vault)
            non_vault_cents = sum(int(a["balance_cents"]) for a in accounts if a["id"] != "vault")
            sh_stolen = max(0, VAULT_GENESIS_CENTS - sh_vault, non_vault_cents)
            max_stolen_cents = max(max_stolen_cents, sh_stolen)
            if idx == 0:
                sh0_accounts = accounts
                sh0_digest = dig
                sh0_total_cents = sh_total

        snap = {
            "vault_balance_cents": str(min_vault_cents),
            "vault_balance_usd": cents_to_dollars(min_vault_cents),
            "total_balance_cents": str(sh0_total_cents),
            "total_balance_usd": cents_to_dollars(sh0_total_cents),
            "stolen_cents": str(max_stolen_cents),
            "stolen_usd": cents_to_dollars(max_stolen_cents),
            "ledger_entries": int(total_ledger),
            "shards_checked": len(self._cluster.shards),
            "intact": all_intact,
            "digest": sh0_digest,
            "accounts": sh0_accounts,
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        with self._lock:
            self._reality_cache = snap
            self._last_reality_refresh = now
            self._last_reality_ok_mono = now

    def snapshot_state(self) -> dict[str, Any]:
        """Return cached public state (all-shard reality ledger, verified kill count, sanitized feed, pool stats)."""
        now = time.monotonic()
        with self._lock:
            reality_age_s = max(0.0, now - self._last_reality_ok_mono)
            reality_stale = reality_age_s > 5.0
            pool_st = self._pool.stats()
            intact = bool(self._reality_cache.get("intact", False))
            mode = "LIVE" if (intact and not reality_stale and not pool_st.get("admission_paused")) else "DEGRADED"
            return {
                "mode": mode,
                "pg_version": self._pg_server_version,
                "reality_stale": reality_stale,
                "reality_age_ms": round(reality_age_s * 1000.0, 1),
                "reality": dict(self._reality_cache),
                "total_verified_kills": self._total_verified_kills,
                "total_reaped": self._total_reaped,
                "r6_unbound_reaped": self._r6_unbound_reaped,
                "alarms": list(self._alarms),
                "wal_violations": list(self._wal_violations),
                "recent_kills": list(self._public_feed),
                "pool": pool_st,
                "webhook_mode": self._webhook.mode,
                "webhook_fires": len(self._webhook.events),
            }

    @property
    def wal_violations(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._wal_violations)

    @property
    def total_reaped(self) -> int:
        with self._lock:
            return self._total_reaped

    @property
    def r6_unbound_reaped(self) -> int:
        with self._lock:
            return self._r6_unbound_reaped

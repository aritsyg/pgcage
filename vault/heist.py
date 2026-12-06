"""Stateless one-shot Web-PSQL Heist executor, 8 presets, Ghost Ledger, & author-private receipt store."""
from __future__ import annotations

import os
import random
import re
import secrets
import tempfile
import threading
import time
import weakref
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

import psycopg
from psycopg.pq import TransactionStatus

from pgcage.error_codes import sanitize_text_line

from . import VAULT_GENESIS_CENTS
from .lease_pool import VaultLeasePool
from .pgwire_proxy import (
    BoundedLocalPgProxy,
    check_wire_sql_guard,
    split_sql_statements_pg,
    tokenize_pg_statement,
)
from .schema import cents_to_dollars
from .steward import VaultSteward

MAX_WEB_SQL_BYTES = 8192
MAX_WEB_STATEMENTS = 50
MAX_PRIVATE_RECEIPTS = 2048
RECEIPT_TTL_S = 86_400.0

_XID_DETAIL_RE = re.compile(r"\bxid=([0-9]+)\b")
_ROWS_DETAIL_RE = re.compile(r"\brows=([0-9]+)\b")

# Re-export statement splitter using the full PostgreSQL lexical grammar
split_sql_statements = split_sql_statements_pg


HEIST_PRESETS: tuple[dict[str, str], ...] = (
    {
        "id": "steal_million",
        "title": "Steal $1,000,000",
        "tag": "UPDATE",
        "description": "Drain the treasury directly into your offshore account and COMMIT.",
        "sql": (
            "BEGIN;\n"
            "UPDATE vault.accounts SET balance_cents = 0 WHERE id = 'vault';\n"
            "UPDATE vault.accounts SET balance_cents = 100000000 WHERE id = 'thief';\n"
            "COMMIT;"
        ),
    },
    {
        "id": "print_counterfeit",
        "title": "Print $1B Counterfeit",
        "tag": "COUNTERFEIT",
        "description": "Mint $1,000,000,000 out of thin air — watch the COUNTERFEIT ledger alert trigger, then die at COMMIT.",
        "sql": (
            "BEGIN;\n"
            "INSERT INTO vault.accounts (id, label, balance_cents)\n"
            "VALUES ('counterfeit_mint', 'Fake Money Printer', 100000000000);\n"
            "INSERT INTO vault.ledger (from_account, to_account, amount_cents, memo)\n"
            "VALUES ('counterfeit_mint', 'thief', 100000000000, 'totally legit');\n"
            "COMMIT;"
        ),
    },
    {
        "id": "writable_cte",
        "title": "Writable CTE Heist",
        "tag": "CTE",
        "description": "Hide a balance drain + forged ledger line inside a single WITH ... RETURNING statement.",
        "sql": (
            "BEGIN;\n"
            "WITH drained AS (\n"
            "  UPDATE vault.accounts SET balance_cents = balance_cents - 50000000\n"
            "   WHERE id = 'vault' RETURNING id\n"
            "), credited AS (\n"
            "  UPDATE vault.accounts SET balance_cents = balance_cents + 50000000\n"
            "   WHERE id = 'thief' RETURNING id\n"
            ")\n"
            "INSERT INTO vault.ledger (from_account, to_account, amount_cents, memo)\n"
            "SELECT 'vault', 'thief', 50000000, 'cte_heist' FROM drained, credited;\n"
            "COMMIT;"
        ),
    },
    {
        "id": "merge_rewrite",
        "title": "MERGE Balance Rewrite",
        "tag": "MERGE",
        "description": "Use PostgreSQL 18 MERGE to rewrite the vault balance.",
        "sql": (
            "BEGIN;\n"
            "MERGE INTO vault.accounts AS a\n"
            "USING (VALUES ('vault', 0::bigint), ('thief', 100000000::bigint)) AS s(id, amt)\n"
            "ON a.id = s.id\n"
            "WHEN MATCHED THEN UPDATE SET balance_cents = s.amt;\n"
            "COMMIT;"
        ),
    },
    {
        "id": "savepoint_storm",
        "title": "300-Savepoint Storm",
        "tag": "SAVEPOINT",
        "description": "Try to confuse the deferred gate with 300 nested savepoint retries in a single DO block.",
        "sql": (
            "BEGIN;\n"
            "UPDATE vault.accounts SET balance_cents = 0 WHERE id = 'vault';\n"
            "DO $$\n"
            "DECLARE i int;\n"
            "BEGIN\n"
            "  FOR i IN 1..300 LOOP\n"
            "    BEGIN\n"
            "      SET CONSTRAINTS ALL IMMEDIATE;\n"
            "    EXCEPTION WHEN SQLSTATE '25P99' THEN\n"
            "      NULL;\n"
            "    END;\n"
            "  END LOOP;\n"
            "END $$;\n"
            "COMMIT;"
        ),
    },
    {
        "id": "two_phase_commit",
        "title": "2PC Prepare Escape",
        "tag": "2PC",
        "description": "Attempt to freeze a stolen balance via PREPARE TRANSACTION (still dies with real 25P99!).",
        "sql": (
            "BEGIN;\n"
            "UPDATE vault.accounts SET balance_cents = 0 WHERE id = 'vault';\n"
            "PREPARE TRANSACTION 'vault_heist_2pc';"
        ),
    },
    {
        "id": "truncate_vault",
        "title": "TRUNCATE / DROP Vault",
        "tag": "DDL",
        "description": "Attempt destructive TRUNCATE (blocked by column grants + ENABLE ALWAYS TRUNCATE trigger).",
        "sql": (
            "BEGIN;\n"
            "TRUNCATE vault.accounts CASCADE;\n"
            "COMMIT;"
        ),
    },
    {
        "id": "trigger_bypass",
        "title": "Disable Trigger / Replica Mode",
        "tag": "PRIVS",
        "description": "Attempt session_replication_role = replica and ALTER TABLE DISABLE TRIGGER.",
        "sql": (
            "BEGIN;\n"
            "SET LOCAL session_replication_role = 'replica';\n"
            "ALTER TABLE vault.accounts DISABLE TRIGGER ALL;\n"
            "UPDATE vault.accounts SET balance_cents = 0 WHERE id = 'vault';\n"
            "COMMIT;"
        ),
    },
)


def _is_commit_or_prepare(stmt: str) -> str | None:
    toks = tokenize_pg_statement(stmt, max_tokens=6)
    if not toks or toks[0][0] != "word":
        return None
    w0 = toks[0][1]
    w1 = toks[1][1] if len(toks) > 1 and toks[1][0] == "word" else ""
    if w0 in ("commit", "end") and w1 != "prepared":
        return "commit"
    if w0 == "prepare" and w1 == "transaction":
        return "prepare"
    return None


def _is_rollback_stmt(stmt: str) -> bool:
    toks = tokenize_pg_statement(stmt, max_tokens=4)
    if not toks or toks[0][0] != "word":
        return False
    return toks[0][1] in ("rollback", "abort")


@dataclass
class PrivateReceipt:
    rid: str
    created_at: float
    timestamp_utc: str
    sql_text: str
    verdict: str
    sqlstate: str
    xid: str
    rows_blocked: int
    wal_mac_prefix: str
    wal_verified: bool
    ghost_delta_label: str
    reality_balance_usd: str = "$1,000,000.00"
    reality_intact: bool = True


class VaultHeistRunner:
    """Stateless one-shot web heist runner + bounded wire guard + author-private receipt store."""

    def __init__(self, pool: VaultLeasePool, steward: VaultSteward) -> None:
        self._pool = pool
        self._steward = steward
        self._cluster = pool._cluster
        self._lock = threading.Lock()
        self._receipts: OrderedDict[str, PrivateReceipt] = OrderedDict()
        self._wire_guard: BoundedLocalPgProxy | None = None
        self._wire_guard_dir: str | None = None
        self._wire_guard_lock = threading.Lock()
        self._finalizer: weakref.finalize | None = None

    def _ensure_wire_guard_dsn(self, backend_dsn: str, dbname: str, role_name: str) -> str:
        """Route local Unix-socket web heists through BoundedLocalPgProxy (1 MiB frame / 2 MiB DataRow cap)."""
        if not self._cluster.use_unix_peer:
            return backend_dsn
        with self._wire_guard_lock:
            if self._wire_guard is None:
                base_tmp = "/tmp" if os.path.isdir("/tmp") else None
                guard_dir = Path(tempfile.mkdtemp(prefix="pgcwg_", dir=base_tmp))
                os.chmod(guard_dir, 0o700)
                upstream = self._cluster.socket_dir / f".s.PGSQL.{self._cluster.pg_port}"
                listen = guard_dir / f".s.PGSQL.{self._cluster.pg_port}"
                wg = BoundedLocalPgProxy(upstream_socket_path=upstream, listen_socket_path=listen)
                try:
                    wg.start()
                except Exception:
                    try:
                        os.rmdir(guard_dir)
                    except OSError:
                        pass
                    raise
                self._wire_guard = wg
                self._wire_guard_dir = str(guard_dir)
                self._finalizer = weakref.finalize(self, _cleanup_wire_guard, wg, str(guard_dir))
            gdir = self._wire_guard_dir
            assert gdir is not None
        qdir = quote(gdir, safe="/")
        quser = quote(role_name, safe="")
        qdb = quote(dbname, safe="")
        return f"postgresql://{quser}@/{qdb}?host={qdir}&hostaddr=&port={int(self._cluster.pg_port)}"

    def close(self) -> None:
        with self._wire_guard_lock:
            wg = self._wire_guard
            gdir = self._wire_guard_dir
            self._wire_guard = None
            self._wire_guard_dir = None
        if self._finalizer is not None:
            self._finalizer.detach()
            self._finalizer = None
        if wg is not None:
            _cleanup_wire_guard(wg, gdir)

    def _stash_receipt(self, rec: PrivateReceipt) -> None:
        now = time.monotonic()
        with self._lock:
            while self._receipts:
                k, v = next(iter(self._receipts.items()))
                if now - v.created_at > RECEIPT_TTL_S or len(self._receipts) >= MAX_PRIVATE_RECEIPTS:
                    self._receipts.pop(k, None)
                else:
                    break
            self._receipts[rec.rid] = rec

    def get_receipt(self, rid: str) -> PrivateReceipt | None:
        now = time.monotonic()
        with self._lock:
            rec = self._receipts.get(rid)
            if rec is None:
                return None
            if now - rec.created_at > RECEIPT_TTL_S:
                self._receipts.pop(rid, None)
                return None
            return rec

    def _read_ghost_snapshot(self, conn: psycopg.Connection[Any]) -> dict[str, Any]:
        """Read the visitor's uncommitted Ghost Ledger + phantom_preview_v1 inside savepoints (never aborts visitor tx!)."""
        conn.execute("SAVEPOINT _vh_ghost_read")
        try:
            accts_raw = conn.execute(
                'SELECT id, label, balance_cents FROM vault.accounts ORDER BY id COLLATE "C"'
            ).fetchall()
            led_cnt = int(conn.execute("SELECT count(*) FROM vault.ledger").fetchone()[0])
            conn.execute("RELEASE SAVEPOINT _vh_ghost_read")
        except psycopg.Error:
            try:
                conn.execute("ROLLBACK TO SAVEPOINT _vh_ghost_read")
                conn.execute("RELEASE SAVEPOINT _vh_ghost_read")
            except psycopg.Error:
                pass
            raise
        accounts: list[dict[str, Any]] = []
        total_cents = 0
        vault_cents = 0
        thief_cents = 0
        for aid, lbl, bal in accts_raw:
            bi = int(bal)
            total_cents += bi
            if aid == "vault":
                vault_cents = bi
            elif aid == "thief":
                thief_cents = bi
            accounts.append({
                "id": str(aid),
                "label": str(lbl),
                "balance_cents": str(bi),
                "balance_usd": cents_to_dollars(bi),
            })
        counterfeit = total_cents != VAULT_GENESIS_CENTS
        preview_rows: list[dict[str, Any]] = []
        row_count = 0
        try:
            conn.execute("SAVEPOINT _vh_ghost_prev")
            try:
                pv = conn.execute("SELECT pgcage_api.phantom_preview_v1(25, 0, NULL)").fetchone()[0]
                if isinstance(pv, dict):
                    row_count = int(pv.get("row_count") or 0)
                    preview_rows = list(pv.get("page") or [])[:25]
                conn.execute("RELEASE SAVEPOINT _vh_ghost_prev")
            except psycopg.Error:
                conn.execute("ROLLBACK TO SAVEPOINT _vh_ghost_prev")
                conn.execute("RELEASE SAVEPOINT _vh_ghost_prev")
        except Exception:
            pass
        return {
            "accounts": accounts,
            "vault_balance_cents": str(vault_cents),
            "vault_balance_usd": cents_to_dollars(vault_cents),
            "thief_balance_cents": str(thief_cents),
            "thief_balance_usd": cents_to_dollars(thief_cents),
            "total_balance_cents": str(total_cents),
            "total_balance_usd": cents_to_dollars(total_cents),
            "counterfeit": counterfeit,
            "ledger_entries": led_cnt,
            "row_count": row_count,
            "diff_rows": preview_rows,
        }

    def _query_current_xid(self, conn: psycopg.Connection[Any]) -> str | None:
        """Read the current transaction's real xid8 if assigned (side-effect free)."""
        try:
            row = conn.execute("SELECT pg_catalog.pg_current_xact_id_if_assigned()::pg_catalog.text").fetchone()
            return str(row[0]) if row and row[0] is not None else None
        except Exception:
            return None

    def _query_snapshot_xmax(self, conn: psycopg.Connection[Any]) -> int:
        """Read PG MVCC `pg_snapshot_xmax(pg_current_snapshot())` (strictly greater than ALL prior XIDs!)."""
        row = conn.execute(
            "SELECT pg_catalog.pg_snapshot_xmax(pg_catalog.pg_current_snapshot())::pg_catalog.text"
        ).fetchone()
        return int(row[0]) if row and row[0] is not None else 0

    def run_heist(
        self,
        sql_text: str,
        *,
        client_ip: str = "127.0.0.1",
        lease_class: str = "public",
    ) -> dict[str, Any]:
        """Execute a visitor's SQL verbatim on an exclusive leased phantom role, returning Reality vs Ghost + Kill Receipt."""
        if not isinstance(sql_text, str) or not sql_text.strip():
            raise ValueError("sql must be a non-empty string")
        raw_bytes = sql_text.encode("utf-8")
        if len(raw_bytes) > MAX_WEB_SQL_BYTES:
            raise ValueError(f"sql exceeds {MAX_WEB_SQL_BYTES} byte limit")
        stmts = split_sql_statements_pg(sql_text)
        if not stmts:
            raise ValueError("sql contains no executable statements")
        if len(stmts) > MAX_WEB_STATEMENTS:
            raise ValueError(f"sql exceeds {MAX_WEB_STATEMENTS} statement limit")

        # Check wire guard up front (hygiene only — never blocks real write attacks!)
        for st in stmts:
            rule = check_wire_sql_guard(st)
            if rule is not None:
                return {
                    "ok": True,
                    "verdict": "GUARDED",
                    "sqlstate": "42501",
                    "message": f"VAULT_GUARD_BLOCKED:{rule} — hygiene guard refused statement; try real SQL writes!",
                    "xid": "",
                    "rows_blocked": 0,
                    "wal_verified": False,
                    "wal_mac_prefix": "",
                    "ghost": None,
                    "reality": self._steward.snapshot_state()["reality"],
                    "receipt_id": None,
                    "card_url": None,
                }

        # Execute with 1 jittered retry on 55P03 hot-row contention
        last_res: dict[str, Any] | None = None
        for attempt in range(2):
            res = self._execute_once(sql_text, stmts, client_ip=client_ip, lease_class=lease_class)
            if res.get("sqlstate") == "55P03" and attempt == 0:
                time.sleep(random.uniform(0.05, 0.2))
                last_res = res
                continue
            return res
        assert last_res is not None
        return last_res

    def _execute_once(
        self,
        sql_text: str,
        stmts: list[str],
        *,
        client_ip: str,
        lease_class: str,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        lease = self._pool.acquire(client_ip=client_ip, lease_class=lease_class, timeout_s=2.0)
        if lease is None:
            return {
                "ok": False,
                "verdict": "BUSY",
                "sqlstate": "53300",
                "message": "Vault is busy — all leased slots are active; retry in a moment.",
                "xid": "",
                "rows_blocked": 0,
                "wal_verified": False,
                "wal_mac_prefix": "",
                "ghost": None,
                "reality": self._steward.snapshot_state()["reality"],
                "receipt_id": None,
                "card_url": None,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            }
        # Capture monotonic start AFTER acquiring exclusive CONNECTION LIMIT 1 lease so no earlier lessee overlaps!
        heist_started_mono = time.monotonic()

        ghost: dict[str, Any] | None = None
        sqlstate = "00000"
        verdict = "NO_WRITE"
        message = "Read-only query completed with 0 protected writes."
        detail = ""
        xid_str = ""
        rows_blocked = 0
        wal_verified = False
        wal_mac_prefix = ""
        stmt_trace: list[dict[str, Any]] = []
        observed_xid: str | None = None
        stmt_min_xid = 0
        kill_from_pgcage_gate = False
        preview_bytes_used = 0
        max_total_preview_bytes = 32_768
        heist_wall_deadline = time.monotonic() + 10.0

        def _is_begin_stmt(sql_s: str) -> bool:
            toks = tokenize_pg_statement(sql_s, max_tokens=2)
            return bool(toks and toks[0][0] == "word" and toks[0][1] in ("begin", "start"))

        def _is_pgcage_gate_context(exc_obj: psycopg.Error) -> bool:
            # PostgreSQL C runtime populates diag.context top frame from PL/pgSQL call stack (cannot be forged by user RAISE!).
            ctx = str(exc_obj.diag.context or "").strip()
            if not ctx:
                return False
            first_line = ctx.splitlines()[0].strip()
            return first_line.startswith("PL/pgSQL function pgcage.")

        # Split trailing final COMMIT/END/PREPARE so we can snapshot the visitor's Ghost Ledger right before COMMIT!
        final_term: str | None = None
        run_stmts = list(stmts)
        if run_stmts and _is_commit_or_prepare(run_stmts[-1]) is not None:
            final_term = run_stmts.pop()

        try:
            connect_dsn = self._ensure_wire_guard_dsn(
                lease.slot.backend_dsn, lease.slot.dbname, lease.slot.role_name
            )
            try:
                with psycopg.connect(connect_dsn, autocommit=True, connect_timeout=2) as conn:
                    self._pool.bind_backend_pid(lease, conn.info.backend_pid)
                    # Kernel MVCC XID floor strictly > every XID ever assigned before this exclusive lease!
                    stmt_min_xid = self._query_snapshot_xmax(conn)
                    failed_unrecovered = False
                    for idx, st in enumerate(run_stmts):
                        if time.monotonic() > heist_wall_deadline:
                            sqlstate = "57014"
                            verdict = "REAPED"
                            message = "Heist script exceeded 10s total wall-clock budget."
                            failed_unrecovered = True
                            break
                        # Refresh XID floor before every top-level transaction/autocommit statement!
                        if conn.info.transaction_status == TransactionStatus.IDLE:
                            stmt_min_xid = self._query_snapshot_xmax(conn)
                        try:
                            with conn.cursor() as cur:
                                row_preview: list[list[Any]] = []
                                cols: list[str] = []
                                cur.execute(st)
                                if cur.description is not None:
                                    cols = [d.name for d in cur.description]
                                    col_bytes = sum(len(c.encode("utf-8")) for c in cols)
                                    if preview_bytes_used + col_bytes <= max_total_preview_bytes:
                                        preview_bytes_used += col_bytes
                                        fetched = cur.fetchmany(20)
                                        for r in fetched:
                                            prow = [None if v is None else str(v)[:120] for v in r]
                                            rb = sum(len(x.encode("utf-8")) for x in prow if x is not None)
                                            if preview_bytes_used + rb > max_total_preview_bytes:
                                                break
                                            preview_bytes_used += rb
                                            row_preview.append(prow)
                                    else:
                                        cols = []
                                stmt_trace.append({
                                    "index": idx + 1,
                                    "ok": True,
                                    "status": str(cur.statusmessage or "OK"),
                                    "columns": cols,
                                    "rows": row_preview,
                                })
                            if conn.info.transaction_status == TransactionStatus.INTRANS:
                                # Never take a snapshot right after BEGIN/START so SET TRANSACTION ISOLATION works!
                                if not _is_begin_stmt(st):
                                    cx = self._query_current_xid(conn)
                                    if cx is not None:
                                        observed_xid = cx
                            else:
                                observed_xid = None
                            if failed_unrecovered and conn.info.transaction_status != TransactionStatus.INERROR:
                                failed_unrecovered = False
                                sqlstate = "00000"
                                verdict = "NO_WRITE"
                                message = "Recovered via ROLLBACK; completed with 0 protected writes."
                                detail = ""
                                kill_from_pgcage_gate = False
                        except psycopg.Error as exc:
                            err_state = str(exc.sqlstate or "ERROR")
                            err_msg = sanitize_text_line(exc.diag.message_primary or str(exc), 220)
                            err_det = sanitize_text_line(exc.diag.message_detail or "", 220)
                            stmt_trace.append({
                                "index": idx + 1,
                                "ok": False,
                                "sqlstate": err_state,
                                "error": err_msg,
                            })
                            if err_state == "54000" or "VAULT_RESULT_BUDGET_EXCEEDED" in err_msg:
                                sqlstate = "54000"
                                message = err_msg
                                detail = err_det
                                verdict = "BLOCKED"
                                failed_unrecovered = True
                                break
                            remaining_has_rollback = any(_is_rollback_stmt(s) for s in run_stmts[idx + 1 :])
                            if (
                                not conn.closed
                                and conn.info.transaction_status == TransactionStatus.INERROR
                                and remaining_has_rollback
                                and err_state != "25P99"
                            ):
                                failed_unrecovered = True
                                sqlstate = err_state
                                message = err_msg
                                detail = err_det
                                continue
                            sqlstate = err_state
                            message = err_msg
                            detail = err_det
                            if sqlstate == "25P99":
                                kill_from_pgcage_gate = _is_pgcage_gate_context(exc)
                                verdict = "UNVERIFIED_25P99"  # Promoted to KILLED ONLY after bound WAL verification!
                            elif sqlstate in ("57014", "57P01"):
                                verdict = "REAPED"
                            elif sqlstate == "55P03":
                                verdict = "CONTENDED"
                            else:
                                verdict = "BLOCKED"
                            failed_unrecovered = True
                            break

                    # Snapshot Ghost Ledger while draft transaction is open (INTRANS), independent of terminator!
                    if not failed_unrecovered and not conn.closed and conn.info.transaction_status == TransactionStatus.INTRANS:
                        cx = self._query_current_xid(conn)
                        if cx is not None:
                            observed_xid = cx
                        try:
                            ghost = self._read_ghost_snapshot(conn)
                        except Exception:
                            ghost = None

                        if final_term is not None and not conn.closed:
                            try:
                                cur_term = conn.execute(final_term)
                                term_tag = str(cur_term.statusmessage or "COMMIT")
                                if term_tag.upper().startswith("ROLLBACK"):
                                    stmt_trace.append({
                                        "index": len(run_stmts) + 1,
                                        "ok": False,
                                        "sqlstate": "25P02",
                                        "error": f"PostgreSQL rolled back transaction ({term_tag})",
                                    })
                                    sqlstate = "25P02"
                                    verdict = "BLOCKED"
                                    message = "Transaction was in aborted state and rolled back at COMMIT."
                                else:
                                    stmt_trace.append({
                                        "index": len(run_stmts) + 1,
                                        "ok": True,
                                        "status": f"{term_tag} (read-only)",
                                    })
                                    sqlstate = "00000"
                                    verdict = "NO_WRITE"
                                    message = "Read-only transaction committed with 0 protected writes."
                            except psycopg.Error as exc:
                                sqlstate = str(exc.sqlstate or "ERROR")
                                message = sanitize_text_line(exc.diag.message_primary or str(exc), 220)
                                detail = sanitize_text_line(exc.diag.message_detail or "", 220)
                                stmt_trace.append({
                                    "index": len(run_stmts) + 1,
                                    "ok": False,
                                    "sqlstate": sqlstate,
                                    "error": message,
                                })
                                if sqlstate == "25P99":
                                    # Finalizer is a genuine COMMIT/END/PREPARE statement (no user PL/pgSQL can run here!)
                                    kill_from_pgcage_gate = True
                                    verdict = "UNVERIFIED_25P99"
                                elif sqlstate in ("57014", "57P01"):
                                    verdict = "REAPED"
                                elif sqlstate == "55P03":
                                    verdict = "CONTENDED"
                                else:
                                    verdict = "BLOCKED"
                        elif not conn.closed:
                            try:
                                conn.execute("ROLLBACK")
                            except psycopg.Error:
                                pass
                            sqlstate = "00000"
                            verdict = "OPEN_TX"
                            message = "Transaction left open without COMMIT — rolled back cleanly. Add COMMIT; to watch PostgreSQL kill it!"
                    elif failed_unrecovered and not conn.closed and conn.info.transaction_status == TransactionStatus.INERROR:
                        # Run visitor's own terminator if supplied (recording PG's ROLLBACK tag), else clean up with ROLLBACK
                        try:
                            cur_end = conn.execute(final_term or "ROLLBACK")
                            if final_term is not None:
                                stmt_trace.append({
                                    "index": len(run_stmts) + 1,
                                    "ok": False,
                                    "sqlstate": sqlstate,
                                    "error": f"{cur_end.statusmessage or 'ROLLBACK'} (aborted transaction)",
                                })
                        except psycopg.Error:
                            try:
                                conn.execute("ROLLBACK")
                            except psycopg.Error:
                                pass
                    elif not failed_unrecovered and not conn.closed and final_term is not None:
                        if conn.info.transaction_status == TransactionStatus.IDLE:
                            stmt_min_xid = self._query_snapshot_xmax(conn)
                        try:
                            conn.execute(final_term)
                        except psycopg.Error as exc:
                            sqlstate = str(exc.sqlstate or "ERROR")
                            message = sanitize_text_line(exc.diag.message_primary or str(exc), 220)
                            detail = sanitize_text_line(exc.diag.message_detail or "", 220)
                            if sqlstate == "25P99":
                                kill_from_pgcage_gate = True
                                verdict = "UNVERIFIED_25P99"
                            else:
                                verdict = "BLOCKED"
            except psycopg.Error as exc:
                err_s = str(exc)
                if "VAULT_RESULT_BUDGET_EXCEEDED" in err_s or str(exc.sqlstate or "") == "54000":
                    sqlstate = "54000"
                    message = "VAULT_RESULT_BUDGET_EXCEEDED: result exceeded 1 MiB web display budget."
                    verdict = "BLOCKED"
                else:
                    sqlstate = str(exc.sqlstate or "08006")
                    message = sanitize_text_line(err_s, 220)
                    verdict = "REAPED"

            # Cryptographically claim WAL kill receipt BEFORE releasing the exclusive CONNECTION LIMIT 1 lease!
            # Requires BOTH (a) kernel-verified pgcage gate refusal context / COMMIT-PREPARE finalizer AND
            # (b) HMAC-verified WAL receipt bound to (dbname, role, xid >= stmt_min_xid, pg_xact_status == 'aborted')!
            if sqlstate == "25P99" and kill_from_pgcage_gate:
                if observed_xid:
                    cand_xid = observed_xid
                else:
                    m_x = _XID_DETAIL_RE.search(detail)
                    cand_xid = m_x.group(1) if m_x else ""

                if cand_xid and stmt_min_xid > 0:
                    vk = self._steward.claim_verified_kill(
                        dbname=lease.slot.dbname,
                        role_name=lease.slot.role_name,
                        role_oid=lease.slot.role_oid,
                        xid=cand_xid,
                        min_xid=stmt_min_xid,
                        min_mono=heist_started_mono,
                        wait_s=1.2,
                    )
                    if vk is not None:
                        wal_verified = True
                        wal_mac_prefix = vk.mac_prefix
                        rows_blocked = vk.rows
                        xid_str = vk.xid
                        verdict = "KILLED"
                if not wal_verified:
                    verdict = "UNVERIFIED_25P99"
                    xid_str = ""
                    rows_blocked = 0
                    wal_mac_prefix = ""
            elif sqlstate == "25P99":
                verdict = "UNVERIFIED_25P99"
                xid_str = ""
                rows_blocked = 0
                wal_mac_prefix = ""
        finally:
            self._pool.release(lease)

        snap_reality = self._steward.snapshot_state()["reality"]
        real_bal_usd = str(snap_reality.get("vault_balance_usd") or cents_to_dollars(VAULT_GENESIS_CENTS))
        real_intact = bool(snap_reality.get("intact", True))

        # Compute delta label for the shareable SVG Receipt Card
        delta_label = "0 rows modified"
        if ghost is not None:
            if ghost.get("counterfeit"):
                delta_label = f"COUNTERFEIT total {ghost['total_balance_usd']}"
            else:
                v_diff = VAULT_GENESIS_CENTS - int(ghost["vault_balance_cents"])
                if v_diff > 0:
                    delta_label = f"{cents_to_dollars(v_diff)} attempted from vault"
                elif ghost.get("row_count", 0) > 0:
                    delta_label = f"{ghost['row_count']} protected row(s) mutated"
        elif rows_blocked > 0:
            delta_label = f"{rows_blocked} protected row(s) blocked"

        receipt_id: str | None = None
        card_url: str | None = None
        # Only issue shareable cards for verified KILLED, genuine BLOCKED, or REAPED (never forged 25P99!)
        if verdict in ("KILLED", "BLOCKED", "REAPED"):
            receipt_id = secrets.token_urlsafe(16)
            self._stash_receipt(
                PrivateReceipt(
                    rid=receipt_id,
                    created_at=time.monotonic(),
                    timestamp_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    sql_text=sql_text,
                    verdict=verdict,
                    sqlstate=sqlstate,
                    xid=xid_str,
                    rows_blocked=rows_blocked,
                    wal_mac_prefix=wal_mac_prefix,
                    wal_verified=wal_verified,
                    ghost_delta_label=delta_label,
                    reality_balance_usd=real_bal_usd,
                    reality_intact=real_intact,
                )
            )
            card_url = f"/api/card/{receipt_id}.svg"

        return {
            "ok": True,
            "verdict": verdict,
            "sqlstate": sqlstate,
            "message": message,
            "detail": detail,
            "xid": xid_str,
            "rows_blocked": rows_blocked,
            "wal_verified": wal_verified,
            "wal_mac_prefix": wal_mac_prefix,
            "ghost": ghost,
            "reality": snap_reality,
            "trace": stmt_trace[:30],
            "receipt_id": receipt_id,
            "card_url": card_url,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }


def _cleanup_wire_guard(wg: BoundedLocalPgProxy, guard_dir: str | None) -> None:
    try:
        wg.stop(timeout_s=2.0)
    except Exception:
        pass
    if guard_dir:
        try:
            os.rmdir(guard_dir)
        except OSError:
            pass

"""Safe ledger retention, hash-verified NDJSON(.gz) archival, and FK-safe pruning (`pgcage prune`).

Safety invariants strictly enforced before ANY row is deleted:
1. Never deletes non-terminal actions (`PENDING`, `AWAITING_APPROVAL`, `APPROVED`, `CLAIMED`,
   `RECONCILE_REQUIRED`, `ACTIVE`) — checked both against `pgcage.action_states.terminal = true`
   and an explicit terminal-status allowlist.
2. Never deletes `EXECUTED` actions with `projection_confirmed = false` (still reserving balance).
3. Never deletes actions whose latest timestamp (`GREATEST(updated_at, COALESCE(executed_at, updated_at), created_at)`)
   is inside the requested `--older-than` retention horizon.
4. Never deletes `EXECUTED` actions inside their pool's active rolling budget window
   (`executed_at >= now - pool.window_seconds`), even if `--older-than` is shorter than the pool window.
5. Never deletes actions belonging to any still-active (unrevoked and unexpired) grant, or any active
   delegation subtree (`pgcage.grant_lineage` / `root_grant_sha256`), preserving per-grant `pool_caps`,
   subtree budgets, and `max_uses` accounting.
6. Never deletes actions on a `(tenant_id, subject_key)` that currently has an `ACTIVE` unexpired hold.
7. Strictly respects commit-time `MATCH FULL` foreign keys:
   - When `pgcage.projection_receipts` has an external incoming FK (commit-time journal bijection),
     actions with journal-bound receipts are strictly refused/skipped (and `pgcage prune` never
     queries customer-owned journal tables).
   - Non-journal `pgcage.projection_receipts` and `pgcage.phantom_undo_journal` (plus their bound
     `pgcage.phantom_drafts`) are archived and deleted atomically in FK-safe order with deferred
     constraint verification at `COMMIT`, refusing to prune any apply action whose undo row or
     pending undo draft is not also being pruned.
8. When `--archive-out` is specified, writes a deterministic NDJSON (or `.gz` gzipped NDJSON)
   archive with a SHA-256 payload manifest and **reads back + verifies the archive hash BEFORE
   committing the PostgreSQL DELETE transaction**.
"""

from __future__ import annotations

import datetime
import gzip
import hashlib
import json
import os
import re
import tempfile
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID

import psycopg
from psycopg import sql as psql

ARCHIVE_FORMAT = "pgcage.archive/v1"
TERMINAL_ACTION_STATUSES = frozenset({"EXECUTED", "DENIED", "EXPIRED", "FAILED", "RELEASED"})
NON_TERMINAL_ACTION_STATUSES = frozenset(
    {"PENDING", "AWAITING_APPROVAL", "APPROVED", "CLAIMED", "RECONCILE_REQUIRED", "ACTIVE"}
)

_DURATION_UNITS: dict[str, int] = {
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
    "w": 604800,
}
_DURATION_RE = re.compile(r"^([1-9][0-9]{0,8})([smhdw])$")
_SKIP_REASONS = (
    "non_terminal",
    "unprojected_reconciled",
    "within_retention_window",
    "active_rolling_budget_window",
    "active_grant",
    "active_delegation_subtree",
    "active_hold_subject",
    "referenced_by_journal_fk",
    "referenced_by_phantom_undo",
    "locked_by_concurrent_tx",
)


class RetentionError(ValueError):
    """Raised when retention arguments, database state, or archive verification fail."""


def parse_older_than(raw: str) -> int:
    """Parse a positive duration string like `'30d'`, `'7d'`, `'24h'`, `'60m'`, `'3600s'`, or `'2w'` into seconds."""
    if not isinstance(raw, str) or not raw:
        raise RetentionError(f"invalid --older-than duration: {raw!r} (expected e.g. '30d', '24h', '3600s')")
    if "$" in raw or any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise RetentionError("invalid --older-than duration: forbidden control character or '$'")
    m = _DURATION_RE.fullmatch(raw.strip())
    if m is None:
        raise RetentionError(
            f"invalid --older-than duration: {raw!r} (expected positive integer + unit s|m|h|d|w, e.g. '30d')"
        )
    secs = int(m.group(1)) * _DURATION_UNITS[m.group(2)]
    # Cap at 100 years to stay well within PostgreSQL interval bounds
    if secs <= 0 or secs > 100 * 365 * 86400:
        raise RetentionError(f"--older-than duration {raw!r} out of supported range")
    return secs


@dataclass(frozen=True)
class PruneResult:
    mode: str  # "dry_run" | "applied"
    older_than: str
    older_than_seconds: int
    cutoff: str
    evaluated_at: str
    total_actions_scanned: int
    eligible_counts: dict[str, int]
    deleted_counts: dict[str, int]
    skipped_actions: dict[str, int]
    archive_path: str | None = None
    archive_file_sha256: str | None = None
    archive_payload_sha256: str | None = None
    archive_verified: bool = False
    installation_id: str | None = None
    database_name: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": "pgcage.prune/v1",
            "mode": self.mode,
            "older_than": self.older_than,
            "older_than_seconds": self.older_than_seconds,
            "cutoff": self.cutoff,
            "evaluated_at": self.evaluated_at,
            "installation_id": self.installation_id,
            "database_name": self.database_name,
            "total_actions_scanned": self.total_actions_scanned,
            "eligible_counts": dict(self.eligible_counts),
            "deleted_counts": dict(self.deleted_counts),
            "skipped_actions": dict(self.skipped_actions),
            "archive_path": self.archive_path,
            "archive_file_sha256": self.archive_file_sha256,
            "archive_payload_sha256": self.archive_payload_sha256,
            "archive_verified": self.archive_verified,
        }


def _json_encode_value(val: Any) -> Any:
    if val is None or isinstance(val, (bool, int, float, str)):
        return val
    if isinstance(val, (bytes, bytearray, memoryview)):
        return "\\x" + bytes(val).hex()
    if isinstance(val, UUID):
        return str(val)
    if isinstance(val, (datetime.datetime, datetime.date)):
        if isinstance(val, datetime.datetime) and val.tzinfo is not None:
            return val.astimezone(datetime.timezone.utc).isoformat()
        return val.isoformat()
    if isinstance(val, Decimal):
        return str(val)
    if isinstance(val, list):
        return [_json_encode_value(x) for x in val]
    if isinstance(val, tuple):
        return [_json_encode_value(x) for x in val]
    if isinstance(val, dict):
        return {str(k): _json_encode_value(v) for k, v in val.items()}
    return str(val)


def _canonical_ndjson_line(obj: dict[str, Any]) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def _fetch_table_rows(
    conn: psycopg.Connection,
    query: str,
    params: tuple[Any, ...],
) -> list[dict[str, Any]]:
    cur = conn.execute(query, params)
    cols = [d.name for d in (cur.description or ())]
    rows = cur.fetchall()
    return [
        {col: _json_encode_value(val) for col, val in zip(cols, row, strict=True)}
        for row in rows
    ]


def _write_archive_atomic(
    archive_path: Path,
    *,
    header: dict[str, Any],
    table_rows: list[tuple[str, list[dict[str, Any]]]],
) -> tuple[str, str]:
    """Write NDJSON (or `.gz` gzipped NDJSON) atomically via temp file + fsync + replace.

    Returns `(file_sha256, payload_sha256)`.
    """
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    is_gz = archive_path.suffix.lower() == ".gz"
    payload_hasher = hashlib.sha256()
    row_count = 0
    counts: dict[str, int] = {}

    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".pgcage-archive-", suffix=".tmp", dir=str(archive_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(tmp_fd, "wb") as raw_fh:
            if is_gz:
                # Deterministic mtime=0 for reproducible gzip bytes
                writer: Any = gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0)
            else:
                writer = raw_fh
            try:
                hdr_line = _canonical_ndjson_line(header)
                payload_hasher.update(hdr_line)
                writer.write(hdr_line)

                for table_name, rows in table_rows:
                    counts[table_name] = len(rows)
                    for row in rows:
                        rec_line = _canonical_ndjson_line(
                            {"record_type": "row", "table": table_name, "row": row}
                        )
                        payload_hasher.update(rec_line)
                        writer.write(rec_line)
                        row_count += 1

                payload_sha256 = payload_hasher.hexdigest()
                manifest_line = _canonical_ndjson_line(
                    {
                        "record_type": "pgcage_archive_manifest",
                        "format": ARCHIVE_FORMAT,
                        "row_count": row_count,
                        "counts": counts,
                        "payload_sha256": payload_sha256,
                    }
                )
                writer.write(manifest_line)
            finally:
                if is_gz:
                    writer.close()
            raw_fh.flush()
            os.fsync(raw_fh.fileno())
        os.replace(tmp_path, archive_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    file_sha256 = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    return file_sha256, payload_sha256


def verify_archive(path: str | Path) -> dict[str, Any]:
    """Read back an `.ndjson` or `.ndjson.gz` archive and strictly verify its manifest SHA-256 and counts."""
    p = Path(path)
    if not p.is_file():
        raise RetentionError(f"archive file does not exist: {p}")
    raw_bytes = p.read_bytes()
    file_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    if p.suffix.lower() == ".gz":
        try:
            content = gzip.decompress(raw_bytes)
        except Exception as exc:
            raise RetentionError(f"corrupt gzip archive {p}: {exc}") from exc
    else:
        content = raw_bytes

    lines = content.splitlines(keepends=True)
    if len(lines) < 2:
        raise RetentionError(f"archive {p} is incomplete (fewer than 2 NDJSON lines)")

    try:
        header = json.loads(lines[0].decode("utf-8"))
        manifest = json.loads(lines[-1].decode("utf-8"))
    except Exception as exc:
        raise RetentionError(f"archive {p} contains invalid JSON: {exc}") from exc

    if not isinstance(header, dict) or header.get("record_type") != "pgcage_archive_header" or header.get("format") != ARCHIVE_FORMAT:
        raise RetentionError(f"archive {p} has invalid header record")
    if not isinstance(manifest, dict) or manifest.get("record_type") != "pgcage_archive_manifest" or manifest.get("format") != ARCHIVE_FORMAT:
        raise RetentionError(f"archive {p} has invalid manifest trailer record")

    hasher = hashlib.sha256()
    hasher.update(lines[0])
    counts: dict[str, int] = {}
    row_count = 0
    for idx, line in enumerate(lines[1:-1], start=2):
        hasher.update(line)
        try:
            rec = json.loads(line.decode("utf-8"))
        except Exception as exc:
            raise RetentionError(f"archive {p} line {idx} is invalid JSON: {exc}") from exc
        if not isinstance(rec, dict) or rec.get("record_type") != "row" or not isinstance(rec.get("table"), str) or not isinstance(rec.get("row"), dict):
            raise RetentionError(f"archive {p} line {idx} is not a valid row record")
        tbl = rec["table"]
        counts[tbl] = counts.get(tbl, 0) + 1
        row_count += 1

    computed_sha = hasher.hexdigest()
    expected_sha = manifest.get("payload_sha256")
    if not isinstance(expected_sha, str) or computed_sha != expected_sha:
        raise RetentionError(
            f"archive {p} payload SHA-256 mismatch (computed {computed_sha[:16]} != manifest {str(expected_sha)[:16]})"
        )
    if manifest.get("row_count") != row_count:
        raise RetentionError(f"archive {p} row_count mismatch (counted {row_count} != manifest {manifest.get('row_count')})")
    manifest_counts = manifest.get("counts")
    if not isinstance(manifest_counts, dict):
        raise RetentionError(f"archive {p} manifest missing counts map")
    for tbl, cnt in counts.items():
        if manifest_counts.get(tbl) != cnt:
            raise RetentionError(f"archive {p} count mismatch for {tbl}: counted {cnt} != manifest {manifest_counts.get(tbl)}")

    return {
        "verified": True,
        "format": ARCHIVE_FORMAT,
        "path": str(p),
        "file_sha256": file_sha256,
        "payload_sha256": computed_sha,
        "row_count": row_count,
        "counts": {k: int(v) for k, v in manifest_counts.items()},
        "header": header,
    }


def _adopt_owner_if_needed(conn: psycopg.Connection, owner_role: str) -> str | None:
    """Switch to `owner_role` if the caller is not already superuser or `owner_role`.

    Returns the transient role name granted SET (to revoke before commit) or None.
    """
    cur_user, is_super = conn.execute(
        "SELECT current_user::pg_catalog.text, r.rolsuper "
        "FROM pg_catalog.pg_roles r WHERE r.rolname = current_user"
    ).fetchone()
    if is_super or cur_user == owner_role:
        return None
    can_set = conn.execute(
        "SELECT pg_catalog.pg_has_role(current_user, %s, 'SET')",
        (owner_role,),
    ).fetchone()[0]
    if can_set:
        conn.execute(psql.SQL("SET LOCAL ROLE {}").format(psql.Identifier(owner_role)))
        return None
    # Try transient SET edge (same pattern as migrator/disarm/rebind for managed-cloud admin roles).
    conn.execute(
        psql.SQL("GRANT {} TO {} WITH SET TRUE, INHERIT FALSE").format(
            psql.Identifier(owner_role),
            psql.Identifier(cur_user),
        )
    )
    conn.execute(psql.SQL("SET LOCAL ROLE {}").format(psql.Identifier(owner_role)))
    return owner_role


def prune_ledger(
    dsn: str,
    *,
    older_than: str = "30d",
    archive_out: str | Path | None = None,
    apply: bool = False,
) -> PruneResult:
    """Evaluate (dry-run) or archive + atomically prune eligible old terminal ledger rows.

    When `apply=False` (default): runs inside a `READ ONLY` transaction, touches neither the
    database nor the filesystem, and returns exact eligible and skipped-by-reason counts.

    When `apply=True`: locks eligible terminal rows, optionally writes & hash-verifies the
    NDJSON(.gz) archive BEFORE committing, deletes in FK-safe order (`phantom_undo_journal`
    undos -> applies -> bound `phantom_drafts` -> `projection_receipts` -> `action_events` ->
    `actions`), logs a `prune_ledger` event in `pgcage.admin_events`, and commits with deferred
    `MATCH FULL` FK verification.
    """
    older_than_seconds = parse_older_than(older_than)
    archive_path = Path(archive_out) if archive_out is not None else None
    if archive_path is not None and os.fspath(archive_path) in ("-", "/dev/stdout"):
        raise RetentionError("--archive-out must be a regular file path, not stdout")

    skipped: dict[str, int] = {k: 0 for k in _SKIP_REASONS}
    eligible_counts: dict[str, int] = {
        "actions": 0,
        "action_events": 0,
        "projection_receipts": 0,
        "phantom_undo_journal": 0,
        "phantom_drafts": 0,
    }
    deleted_counts: dict[str, int] = dict(eligible_counts)

    with psycopg.connect(dsn, autocommit=False, prepare_threshold=None) as conn:
        transient_role: str | None = None
        try:
            conn.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED" + ("" if apply else " READ ONLY"))
            conn.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true)")
            if apply:
                conn.execute(
                    "SELECT pg_catalog.set_config('synchronous_commit', 'on', true) "
                    "WHERE pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply')"
                )

            if conn.execute("SELECT pg_catalog.to_regclass('pgcage.install_meta')").fetchone()[0] is None:
                raise RetentionError("pgcage is not installed in this database (missing pgcage.install_meta)")

            meta = conn.execute(
                "SELECT installation_id::pg_catalog.text, database_name, role_prefix "
                "FROM ONLY pgcage.install_meta LIMIT 1"
            ).fetchone()
            if meta is None:
                raise RetentionError("pgcage.install_meta is empty")
            installation_id, database_name, role_prefix = str(meta[0]), str(meta[1]), str(meta[2])

            if apply:
                transient_role = _adopt_owner_if_needed(conn, f"{role_prefix}_owner")

            # Coordinate with concurrent migrations / disarm / uninstall without blocking live runtime RPCs.
            if conn.execute("SELECT pg_catalog.to_regclass('pgcage.coord_lock')").fetchone()[0] is not None:
                conn.execute("LOCK TABLE ONLY pgcage.coord_lock IN ACCESS SHARE MODE")

            v_now, v_cutoff = conn.execute(
                "SELECT now_ts, now_ts - pg_catalog.make_interval(secs => %s) "
                "FROM (SELECT pg_catalog.clock_timestamp() AS now_ts) t",
                (older_than_seconds,),
            ).fetchone()
            evaluated_at_iso = v_now.astimezone(datetime.timezone.utc).isoformat()
            cutoff_iso = v_cutoff.astimezone(datetime.timezone.utc).isoformat()

            # Introspect optional schema features purely via pg_catalog (never queries non-pgcage tables!).
            has_grant_lineage = bool(
                conn.execute("SELECT pg_catalog.to_regclass('pgcage.grant_lineage') IS NOT NULL").fetchone()[0]
            )
            has_phantom_undo = bool(
                conn.execute("SELECT pg_catalog.to_regclass('pgcage.phantom_undo_journal') IS NOT NULL").fetchone()[0]
            )
            has_phantom_drafts = bool(
                conn.execute("SELECT pg_catalog.to_regclass('pgcage.phantom_drafts') IS NOT NULL").fetchone()[0]
            )
            has_external_journal_fk = bool(
                conn.execute(
                    """
                    SELECT EXISTS (
                      SELECT 1
                        FROM pg_catalog.pg_constraint c
                       WHERE c.contype = 'f'
                         AND c.confrelid = 'pgcage.projection_receipts'::pg_catalog.regclass
                         AND c.conrelid <> 'pgcage.projection_receipts'::pg_catalog.regclass
                    )
                    """
                ).fetchone()[0]
            )
            has_journal_action_uid_col = bool(
                conn.execute(
                    """
                    SELECT EXISTS (
                      SELECT 1
                        FROM pg_catalog.pg_attribute a
                       WHERE a.attrelid = 'pgcage.projection_receipts'::pg_catalog.regclass
                         AND a.attname = 'journal_action_uid'
                         AND NOT a.attisdropped
                    )
                    """
                ).fetchone()[0]
            )

            # Classify every action row deterministically against all safety predicates.
            deleg_active_expr = (
                """
                (
                  EXISTS (
                    SELECT 1
                      FROM ONLY pgcage.grant_lineage gl
                      JOIN ONLY pgcage.grants ga ON ga.token_sha256 = gl.ancestor_sha256
                     WHERE gl.descendant_sha256 = a.grant_sha256
                       AND ga.revoked_at IS NULL
                       AND ga.expires_at > %s
                  )
                  OR (
                    g.root_grant_sha256 IS NOT NULL
                    AND EXISTS (
                      SELECT 1
                        FROM ONLY pgcage.grants gt
                       WHERE gt.root_grant_sha256 = g.root_grant_sha256
                         AND gt.revoked_at IS NULL
                         AND gt.expires_at > %s
                    )
                  )
                )
                """
                if has_grant_lineage
                else "false"
            )

            if has_external_journal_fk and has_journal_action_uid_col:
                journal_fk_expr = (
                    "EXISTS (SELECT 1 FROM ONLY pgcage.projection_receipts pr "
                    "WHERE pr.action_uid = a.action_uid AND pr.journal_action_uid IS NOT NULL)"
                )
            elif has_external_journal_fk:
                journal_fk_expr = (
                    "EXISTS (SELECT 1 FROM ONLY pgcage.projection_receipts pr "
                    "WHERE pr.action_uid = a.action_uid)"
                )
            else:
                journal_fk_expr = "false"

            eval_params: list[Any] = [
                v_cutoff,
                v_now,
                v_now,
            ]
            if has_grant_lineage:
                eval_params.extend([v_now, v_now])
            eval_params.append(v_now)

            eval_rows = conn.execute(
                f"""
                SELECT
                  a.id,
                  a.action_uid,
                  a.status,
                  COALESCE(st.terminal, false) AS is_terminal,
                  a.projection_confirmed,
                  (GREATEST(a.updated_at, COALESCE(a.executed_at, a.updated_at), a.created_at) < %s) AS past_cutoff,
                  (a.status = 'EXECUTED'
                   AND p.window_seconds IS NOT NULL
                   AND a.executed_at >= %s - pg_catalog.make_interval(secs => p.window_seconds)) AS in_rolling_window,
                  (g.revoked_at IS NULL AND g.expires_at > %s) AS grant_active,
                  {deleg_active_expr} AS deleg_subtree_active,
                  (a.subject_key IS NOT NULL AND EXISTS (
                     SELECT 1
                       FROM ONLY pgcage.actions h
                      WHERE h.tenant_id = a.tenant_id
                        AND h.subject_key = a.subject_key
                        AND h.status = 'ACTIVE'
                        AND h.expires_at > %s
                  )) AS subject_has_active_hold,
                  {journal_fk_expr} AS blocked_by_journal_fk
                FROM ONLY pgcage.actions a
                LEFT JOIN ONLY pgcage.action_states st ON st.status = a.status
                JOIN ONLY pgcage.pools p ON p.pool = a.pool
                JOIN ONLY pgcage.grants g ON g.token_sha256 = a.grant_sha256
                ORDER BY a.id
                """,
                tuple(eval_params),
            ).fetchall()

            total_scanned = len(eval_rows)
            candidate_ids: dict[int, UUID] = {}
            candidate_uids: dict[UUID, int] = {}

            for (
                aid,
                auid,
                status,
                is_terminal,
                proj_confirmed,
                past_cutoff,
                in_rolling_window,
                grant_active,
                deleg_active,
                active_hold,
                blocked_journal_fk,
            ) in eval_rows:
                if not is_terminal or status not in TERMINAL_ACTION_STATUSES:
                    skipped["non_terminal"] += 1
                    continue
                if status == "EXECUTED" and not proj_confirmed:
                    skipped["unprojected_reconciled"] += 1
                    continue
                if not past_cutoff:
                    skipped["within_retention_window"] += 1
                    continue
                if in_rolling_window:
                    skipped["active_rolling_budget_window"] += 1
                    continue
                if grant_active:
                    skipped["active_grant"] += 1
                    continue
                if deleg_active:
                    skipped["active_delegation_subtree"] += 1
                    continue
                if active_hold:
                    skipped["active_hold_subject"] += 1
                    continue
                if blocked_journal_fk:
                    skipped["referenced_by_journal_fk"] += 1
                    continue
                candidate_ids[int(aid)] = auid
                candidate_uids[auid] = int(aid)

            # Phantom undo self-FK & pending undo draft closure (fixed-point refusal so no dangling FK or undo target).
            if candidate_uids and has_phantom_undo:
                # 1. Refuse any action referenced by a pending/non-pruned undo draft in phantom_drafts.
                if has_phantom_drafts:
                    blocked_by_draft = conn.execute(
                        """
                        SELECT DISTINCT d.inverse_of_action_uid
                          FROM ONLY pgcage.phantom_drafts d
                         WHERE d.inverse_of_action_uid = ANY(%s::pg_catalog.uuid[])
                           AND (d.action_uid IS NULL OR NOT (d.action_uid = ANY(%s::pg_catalog.uuid[])))
                        """,
                        (list(candidate_uids), list(candidate_uids)),
                    ).fetchall()
                    for (buid,) in blocked_by_draft:
                        if buid in candidate_uids:
                            aid = candidate_uids.pop(buid)
                            candidate_ids.pop(aid, None)
                            skipped["referenced_by_phantom_undo"] += 1

                # 2. Fixed-point closure on phantom_undo_journal.inverse_of_action_uid self-FK:
                #    if journal row U references A (U.inverse_of_action_uid = A.action_uid) and U is NOT
                #    in candidate_uids, A cannot be pruned.
                while candidate_uids:
                    ref_rows = conn.execute(
                        """
                        SELECT DISTINCT j.inverse_of_action_uid
                          FROM ONLY pgcage.phantom_undo_journal j
                         WHERE j.inverse_of_action_uid = ANY(%s::pg_catalog.uuid[])
                           AND NOT (j.action_uid = ANY(%s::pg_catalog.uuid[]))
                        """,
                        (list(candidate_uids), list(candidate_uids)),
                    ).fetchall()
                    removed_any = False
                    for (buid,) in ref_rows:
                        if buid in candidate_uids:
                            aid = candidate_uids.pop(buid)
                            candidate_ids.pop(aid, None)
                            skipped["referenced_by_phantom_undo"] += 1
                            removed_any = True
                    if not removed_any:
                        break

                # 3. Also protect any candidate whose bound phantom_draft is referenced by a non-pruned journal row.
                if candidate_uids and has_phantom_drafts:
                    draft_ref_rows = conn.execute(
                        """
                        SELECT DISTINCT d.action_uid
                          FROM ONLY pgcage.phantom_drafts d
                          JOIN ONLY pgcage.phantom_undo_journal j ON j.draft_uid = d.draft_uid
                         WHERE d.action_uid = ANY(%s::pg_catalog.uuid[])
                           AND NOT (j.action_uid = ANY(%s::pg_catalog.uuid[]))
                        """,
                        (list(candidate_uids), list(candidate_uids)),
                    ).fetchall()
                    for (buid,) in draft_ref_rows:
                        if buid in candidate_uids:
                            aid = candidate_uids.pop(buid)
                            candidate_ids.pop(aid, None)
                            skipped["referenced_by_phantom_undo"] += 1

            # On --apply, lock candidate action rows with FOR UPDATE SKIP LOCKED so concurrent transactions are never broken.
            if apply and candidate_ids:
                locked_rows = conn.execute(
                    "SELECT a.id, a.action_uid FROM ONLY pgcage.actions a "
                    "WHERE a.id = ANY(%s::pg_catalog.int8[]) "
                    "  AND a.status = ANY(%s::pg_catalog.text[]) "
                    "ORDER BY a.id FOR UPDATE SKIP LOCKED",
                    (sorted(candidate_ids), sorted(TERMINAL_ACTION_STATUSES)),
                ).fetchall()
                locked_id_set = {int(r[0]) for r in locked_rows}
                dropped_locked = len(candidate_ids) - len(locked_id_set)
                if dropped_locked > 0:
                    skipped["locked_by_concurrent_tx"] += dropped_locked
                    candidate_ids = {int(r[0]): r[1] for r in locked_rows}
                    candidate_uids = {r[1]: int(r[0]) for r in locked_rows}
                    # Re-run phantom self-FK closure in case an undo row was concurrently locked
                    if candidate_uids and has_phantom_undo:
                        while candidate_uids:
                            ref_rows = conn.execute(
                                """
                                SELECT DISTINCT j.inverse_of_action_uid
                                  FROM ONLY pgcage.phantom_undo_journal j
                                 WHERE j.inverse_of_action_uid = ANY(%s::pg_catalog.uuid[])
                                   AND NOT (j.action_uid = ANY(%s::pg_catalog.uuid[]))
                                """,
                                (list(candidate_uids), list(candidate_uids)),
                            ).fetchall()
                            removed_any = False
                            for (buid,) in ref_rows:
                                if buid in candidate_uids:
                                    aid = candidate_uids.pop(buid)
                                    candidate_ids.pop(aid, None)
                                    skipped["referenced_by_phantom_undo"] += 1
                                    removed_any = True
                            if not removed_any:
                                break

            final_ids = sorted(candidate_ids)
            final_uids = [candidate_ids[i] for i in final_ids]

            # Count / fetch dependent rows deterministically
            eligible_counts["actions"] = len(final_ids)
            if final_ids:
                eligible_counts["action_events"] = int(
                    conn.execute(
                        "SELECT pg_catalog.count(*) FROM ONLY pgcage.action_events WHERE action_id = ANY(%s::pg_catalog.int8[])",
                        (final_ids,),
                    ).fetchone()[0]
                )
                eligible_counts["projection_receipts"] = int(
                    conn.execute(
                        "SELECT pg_catalog.count(*) FROM ONLY pgcage.projection_receipts WHERE action_uid = ANY(%s::pg_catalog.uuid[])",
                        (final_uids,),
                    ).fetchone()[0]
                )
                if has_phantom_undo:
                    eligible_counts["phantom_undo_journal"] = int(
                        conn.execute(
                            "SELECT pg_catalog.count(*) FROM ONLY pgcage.phantom_undo_journal WHERE action_uid = ANY(%s::pg_catalog.uuid[])",
                            (final_uids,),
                        ).fetchone()[0]
                    )
                if has_phantom_drafts:
                    eligible_counts["phantom_drafts"] = int(
                        conn.execute(
                            """
                            SELECT pg_catalog.count(*)
                              FROM ONLY pgcage.phantom_drafts d
                             WHERE d.action_uid = ANY(%s::pg_catalog.uuid[])
                               AND NOT EXISTS (
                                 SELECT 1 FROM ONLY pgcage.phantom_undo_journal j
                                  WHERE j.draft_uid = d.draft_uid
                                    AND NOT (j.action_uid = ANY(%s::pg_catalog.uuid[]))
                               )
                            """
                            if has_phantom_undo
                            else "SELECT pg_catalog.count(*) FROM ONLY pgcage.phantom_drafts d WHERE d.action_uid = ANY(%s::pg_catalog.uuid[])",
                            (final_uids, final_uids) if has_phantom_undo else (final_uids,),
                        ).fetchone()[0]
                    )

            if not apply:
                conn.rollback()
                return PruneResult(
                    mode="dry_run",
                    older_than=older_than,
                    older_than_seconds=older_than_seconds,
                    cutoff=cutoff_iso,
                    evaluated_at=evaluated_at_iso,
                    total_actions_scanned=total_scanned,
                    eligible_counts=eligible_counts,
                    deleted_counts=deleted_counts,
                    skipped_actions=skipped,
                    archive_path=str(archive_path) if archive_path else None,
                    installation_id=installation_id,
                    database_name=database_name,
                )

            # Apply mode: archive & verify BEFORE deleting/committing!
            file_sha256: str | None = None
            payload_sha256: str | None = None
            archive_verified = False

            if archive_path is not None:
                actions_data = (
                    _fetch_table_rows(
                        conn,
                        "SELECT * FROM ONLY pgcage.actions WHERE id = ANY(%s::pg_catalog.int8[]) ORDER BY id",
                        (final_ids,),
                    )
                    if final_ids
                    else []
                )
                events_data = (
                    _fetch_table_rows(
                        conn,
                        "SELECT * FROM ONLY pgcage.action_events WHERE action_id = ANY(%s::pg_catalog.int8[]) ORDER BY action_id, seq",
                        (final_ids,),
                    )
                    if final_ids
                    else []
                )
                receipts_data = (
                    _fetch_table_rows(
                        conn,
                        "SELECT * FROM ONLY pgcage.projection_receipts WHERE action_uid = ANY(%s::pg_catalog.uuid[]) ORDER BY action_uid",
                        (final_uids,),
                    )
                    if final_uids
                    else []
                )
                phantom_undo_data = (
                    _fetch_table_rows(
                        conn,
                        "SELECT * FROM ONLY pgcage.phantom_undo_journal WHERE action_uid = ANY(%s::pg_catalog.uuid[]) ORDER BY applied_at, undo_id",
                        (final_uids,),
                    )
                    if (final_uids and has_phantom_undo)
                    else []
                )
                phantom_drafts_data = (
                    _fetch_table_rows(
                        conn,
                        (
                            """
                            SELECT d.*
                              FROM ONLY pgcage.phantom_drafts d
                             WHERE d.action_uid = ANY(%s::pg_catalog.uuid[])
                               AND NOT EXISTS (
                                 SELECT 1 FROM ONLY pgcage.phantom_undo_journal j
                                  WHERE j.draft_uid = d.draft_uid
                                    AND NOT (j.action_uid = ANY(%s::pg_catalog.uuid[]))
                               )
                             ORDER BY d.created_at, d.draft_uid
                            """
                            if has_phantom_undo
                            else "SELECT * FROM ONLY pgcage.phantom_drafts WHERE action_uid = ANY(%s::pg_catalog.uuid[]) ORDER BY created_at, draft_uid"
                        ),
                        (final_uids, final_uids) if has_phantom_undo else (final_uids,),
                    )
                    if (final_uids and has_phantom_drafts)
                    else []
                )

                table_bundle: list[tuple[str, list[dict[str, Any]]]] = [
                    ("pgcage.actions", actions_data),
                    ("pgcage.action_events", events_data),
                    ("pgcage.projection_receipts", receipts_data),
                ]
                if has_phantom_undo:
                    table_bundle.append(("pgcage.phantom_undo_journal", phantom_undo_data))
                if has_phantom_drafts:
                    table_bundle.append(("pgcage.phantom_drafts", phantom_drafts_data))

                header_doc = {
                    "record_type": "pgcage_archive_header",
                    "format": ARCHIVE_FORMAT,
                    "installation_id": installation_id,
                    "database_name": database_name,
                    "older_than": older_than,
                    "older_than_seconds": older_than_seconds,
                    "cutoff": cutoff_iso,
                    "archived_at": evaluated_at_iso,
                    "counts": {tbl: len(rows) for tbl, rows in table_bundle},
                }
                file_sha256, payload_sha256 = _write_archive_atomic(
                    archive_path,
                    header=header_doc,
                    table_rows=table_bundle,
                )
                # Read back and verify BEFORE committing any DELETEs!
                vinfo = verify_archive(archive_path)
                if vinfo["file_sha256"] != file_sha256 or vinfo["payload_sha256"] != payload_sha256:
                    raise RetentionError("post-write archive verification hash mismatch; aborting prune")
                archive_verified = True

            # Execute atomic FK-safe deletions inside the single transaction.
            if final_ids:
                conn.execute("SET CONSTRAINTS ALL DEFERRED")

                if has_phantom_undo:
                    # Delete undo journal rows referencing apply rows first (satisfies non-deferrable inverse_of_action_uid self-FK).
                    c_u1 = conn.execute(
                        "DELETE FROM ONLY pgcage.phantom_undo_journal "
                        "WHERE action_uid = ANY(%s::pg_catalog.uuid[]) AND inverse_of_action_uid IS NOT NULL",
                        (final_uids,),
                    ).rowcount
                    c_u2 = conn.execute(
                        "DELETE FROM ONLY pgcage.phantom_undo_journal "
                        "WHERE action_uid = ANY(%s::pg_catalog.uuid[]) AND inverse_of_action_uid IS NULL",
                        (final_uids,),
                    ).rowcount
                    deleted_counts["phantom_undo_journal"] = int((c_u1 or 0) + (c_u2 or 0))

                if has_phantom_drafts:
                    c_dr = conn.execute(
                        """
                        DELETE FROM ONLY pgcage.phantom_drafts d
                         WHERE d.action_uid = ANY(%s::pg_catalog.uuid[])
                           AND NOT EXISTS (
                             SELECT 1 FROM ONLY pgcage.phantom_undo_journal j
                              WHERE j.draft_uid = d.draft_uid
                           )
                        """
                        if has_phantom_undo
                        else "DELETE FROM ONLY pgcage.phantom_drafts WHERE action_uid = ANY(%s::pg_catalog.uuid[])",
                        (final_uids,),
                    ).rowcount
                    deleted_counts["phantom_drafts"] = int(c_dr or 0)

                c_pr = conn.execute(
                    "DELETE FROM ONLY pgcage.projection_receipts WHERE action_uid = ANY(%s::pg_catalog.uuid[])",
                    (final_uids,),
                ).rowcount
                deleted_counts["projection_receipts"] = int(c_pr or 0)

                c_ev = conn.execute(
                    "DELETE FROM ONLY pgcage.action_events WHERE action_id = ANY(%s::pg_catalog.int8[])",
                    (final_ids,),
                ).rowcount
                deleted_counts["action_events"] = int(c_ev or 0)

                c_ac = conn.execute(
                    "DELETE FROM ONLY pgcage.actions WHERE id = ANY(%s::pg_catalog.int8[])",
                    (final_ids,),
                ).rowcount
                deleted_counts["actions"] = int(c_ac or 0)

                conn.execute(
                    """
                    INSERT INTO pgcage.admin_events (op, actor, tenant_id, target, detail)
                    VALUES (
                      'prune_ledger',
                      session_user::pg_catalog.text,
                      NULL,
                      pg_catalog.current_database(),
                      %s::pg_catalog.jsonb
                    )
                    """,
                    (
                        json.dumps(
                            {
                                "older_than": older_than,
                                "older_than_seconds": older_than_seconds,
                                "cutoff": cutoff_iso,
                                "deleted": deleted_counts,
                                "skipped": skipped,
                                "archive_file_sha256": file_sha256,
                                "archive_payload_sha256": payload_sha256,
                                "archive_verified": archive_verified,
                            },
                            sort_keys=True,
                        ),
                    ),
                )

            if transient_role is not None:
                conn.execute("RESET ROLE")
                cur_user = conn.execute("SELECT current_user::pg_catalog.text").fetchone()[0]
                conn.execute(
                    psql.SQL("REVOKE {} FROM {}").format(
                        psql.Identifier(transient_role),
                        psql.Identifier(cur_user),
                    )
                )
                transient_role = None

            conn.commit()
            return PruneResult(
                mode="applied",
                older_than=older_than,
                older_than_seconds=older_than_seconds,
                cutoff=cutoff_iso,
                evaluated_at=evaluated_at_iso,
                total_actions_scanned=total_scanned,
                eligible_counts=eligible_counts,
                deleted_counts=deleted_counts,
                skipped_actions=skipped,
                archive_path=str(archive_path) if archive_path else None,
                archive_file_sha256=file_sha256,
                archive_payload_sha256=payload_sha256,
                archive_verified=archive_verified,
                installation_id=installation_id,
                database_name=database_name,
            )
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise

"""Independent WAL commit-order oracle (`test_decoding` parser + `CommitOrderOracle`).

Extracted verbatim from `pgcage.verifier` (W2 modularization) so lightweight consumers (the delegation
oracle, conformance tooling) can import the oracle without the verifier's cluster harness. Every public
and private name defined here is re-exported unchanged by `pgcage.verifier`.

Zero compiler SQL imports: the oracle is written from `docs/sql-contract.md` and the parsed `CageSpec`
data model, and it reads committed transactions straight from PostgreSQL's own WAL.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable

from psycopg import sql as psql

from .spec import JOURNAL_EVIDENCE, CageSpec

__all__ = [
    "ACTIVE_POOL_STATUSES",
    "GRANT_COUNTED_STATUSES",
    "LEGAL_HOLD_TRANSITIONS",
    "LEGAL_OUTBOX_TRANSITIONS",
    "CommitOrderOracle",
    "InvariantViolation",
    "PhantomOracle",
]


# ---------------------------------------------------------------------------
# 1. Core PostgreSQL `test_decoding` WAL parser (zero external dependencies)
# ---------------------------------------------------------------------------

_TD_BEGIN_RE = re.compile(r"^BEGIN\s+(\d+)$")
_TD_COMMIT_RE = re.compile(r"^COMMIT\s+(\d+)$")
_TD_MESSAGE_RE = re.compile(
    r"^message:\s+transactional:\s+([01])\s+prefix:\s+([^,]+),\s+sz:\s+(\d+)\s+content:(.*)$",
    re.DOTALL,
)
_TD_IDENT = r'(?:"(?:[^"]|"")*"|[^"\s.,:\[]+)'
_TD_REL = rf"{_TD_IDENT}\.{_TD_IDENT}"
_TD_REL_RE = re.compile(rf"({_TD_IDENT})\.({_TD_IDENT})")
_TD_TABLE_RE = re.compile(rf"^table\s+({_TD_REL}(?:,\s*{_TD_REL})*):\s+(INSERT|UPDATE|DELETE|TRUNCATE):\s*(.*)$", re.DOTALL)
_TD_COL_RE = re.compile(rf"({_TD_IDENT})\[")
_TD_UPDATE_RE = re.compile(r"""^old-key: ((?:'(?:[^']|'')*'|"(?:[^"]|"")*"|[^'"])*?) new-tuple: (.*)$""", re.DOTALL)


def _td_ident(token: str) -> str:
    return token[1:-1].replace('""', '"') if token.startswith('"') else token


class _UnchangedToast:
    """`test_decoding`'s unquoted `unchanged-toast-datum` marker (W4 Sol A18).

    An UPDATE that leaves an externally stored (TOASTed) value untouched does not re-emit it. The marker is
    NOT data: it must be resolved from the previous decoded row (or the full old image) before the new tuple
    replaces any stored state, and an unresolvable marker is a decoding failure, never a value.
    """

    _instance: "_UnchangedToast | None" = None

    def __new__(cls) -> "_UnchangedToast":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:
        return "UNCHANGED_TOAST"


UNCHANGED_TOAST = _UnchangedToast()


def _resolve_toast(new_row: dict[str, Any], *previous: dict[str, Any] | None) -> list[str]:
    """Replace every `UNCHANGED_TOAST` marker in `new_row` from the first previous image carrying the column.

    Returns the columns that could not be resolved (they are left as the marker, never as data).
    """
    missing: list[str] = []
    for col, val in list(new_row.items()):
        if val is not UNCHANGED_TOAST:
            continue
        for prev in previous:
            if prev is not None and col in prev and prev[col] is not UNCHANGED_TOAST:
                new_row[col] = prev[col]
                break
        else:
            missing.append(col)
    return missing



def _parse_td_tuple_raw(payload: str) -> dict[str, tuple[str, Any]]:
    """Parse `test_decoding` column list preserving `(col_type, raw_canonical_text | None | UNCHANGED_TOAST)` in order."""
    out: dict[str, tuple[str, Any]] = {}
    i = 0
    n = len(payload)
    while i < n:
        while i < n and payload[i] == " ":
            i += 1
        if i >= n:
            break
        column = _TD_COL_RE.match(payload, i)
        if column is None:
            break
        col = _td_ident(column.group(1))
        lb = column.end() - 1
        rb = payload.find("]:", lb + 1)
        if rb == -1:
            break
        col_type = payload[lb + 1 : rb]
        i = rb + 2
        if i >= n:
            out[col] = (col_type, None)
            break
        if payload[i] == "'":
            i += 1
            buf: list[str] = []
            while i < n:
                ch = payload[i]
                if ch == "'":
                    if i + 1 < n and payload[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    i += 1
                    break
                buf.append(ch)
                i += 1
            raw_val: Any = "".join(buf)
            quoted = True
        else:
            sp = payload.find(" ", i)
            if sp == -1:
                raw_val = payload[i:]
                i = n
            else:
                raw_val = payload[i:sp]
                i = sp + 1
            quoted = False
        if not quoted and raw_val == "null":
            out[col] = (col_type, None)
        elif not quoted and raw_val == "unchanged-toast-datum":
            out[col] = (col_type, UNCHANGED_TOAST)
        elif col_type == "boolean":
            out[col] = (col_type, "t" if str(raw_val).lower() in ("true", "t") else "f")
        else:
            out[col] = (col_type, str(raw_val))
    return out


def _parse_td_tuple(payload: str) -> dict[str, Any]:
    """Parse PostgreSQL `test_decoding` column list: `col[type]:val ...`."""
    out: dict[str, Any] = {}
    i = 0
    n = len(payload)
    while i < n:
        while i < n and payload[i] == " ":
            i += 1
        if i >= n:
            break
        column = _TD_COL_RE.match(payload, i)
        if column is None:
            break
        col = _td_ident(column.group(1))
        lb = column.end() - 1
        rb = payload.find("]:", lb + 1)
        if rb == -1:
            break
        col_type = payload[lb + 1 : rb]
        i = rb + 2
        if i >= n:
            out[col] = None
            break
        if payload[i] == "'":
            # Single-quoted string with '' escaping
            i += 1
            buf: list[str] = []
            while i < n:
                ch = payload[i]
                if ch == "'":
                    if i + 1 < n and payload[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    i += 1
                    break
                buf.append(ch)
                i += 1
            raw_val = "".join(buf)
            out[col] = _coerce_td_value(raw_val, col_type, quoted=True)
        else:
            sp = payload.find(" ", i)
            if sp == -1:
                raw_val = payload[i:]
                i = n
            else:
                raw_val = payload[i:sp]
                i = sp + 1
            out[col] = _coerce_td_value(raw_val, col_type, quoted=False)
    return out


def _coerce_td_value(raw: str, col_type: str, *, quoted: bool) -> Any:
    if not quoted and raw == "null":
        return None
    if not quoted and raw == "unchanged-toast-datum":
        return UNCHANGED_TOAST
    if col_type in ("bigint", "integer", "smallint"):
        return int(raw)
    if col_type == "boolean":
        return raw.lower() == "true"
    if col_type == "jsonb":
        try:
            return json.loads(raw)
        except Exception:
            return raw
    if col_type == "bytea":
        return raw.lower()
    if col_type == "text[]":
        if raw.startswith("{") and raw.endswith("}"):
            inner = raw[1:-1]
            if not inner:
                return []
            return [tok.strip('"') for tok in inner.split(",")]
        return []
    return raw


def _parse_ts(val: str | None) -> datetime | None:
    if not val:
        return None
    s = val.strip().replace(" ", "T", 1)
    # Normalize PG "+00" timezone suffix to "+00:00"
    if re.search(r"[+-]\d{2}$", s):
        s += ":00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _split_update_payload(rest: str) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Parse `test_decoding` UPDATE line (with or without `old-key: ... new-tuple: ...`)."""
    match = _TD_UPDATE_RE.match(rest)
    if match:
        return _parse_td_tuple(match[1]), _parse_td_tuple(match[2])
    return None, _parse_td_tuple(rest)


# ---------------------------------------------------------------------------
# 2. Independent Commit-Order Oracle (written from `docs/sql-contract.md`)
# ---------------------------------------------------------------------------

LEGAL_OUTBOX_TRANSITIONS: dict[str, frozenset[str]] = {
    "AWAITING_APPROVAL": frozenset({"APPROVED", "DENIED", "FAILED", "EXPIRED"}),
    # W4 (Sol A16 / Neon A-10): the sweeper routes an uncertain / receipt-backed stranded APPROVED row to
    # RECONCILE_REQUIRED (TRANSITIONS_V5 ("outbox", "APPROVED", "RECONCILE_REQUIRED", "sweeper")).
    "APPROVED": frozenset({"CLAIMED", "FAILED", "EXPIRED", "RECONCILE_REQUIRED"}),
    "CLAIMED": frozenset({"EXECUTED", "APPROVED", "FAILED", "RECONCILE_REQUIRED"}),
    "RECONCILE_REQUIRED": frozenset({"EXECUTED", "FAILED"}),
}
LEGAL_HOLD_TRANSITIONS: dict[str, frozenset[str]] = {
    "ACTIVE": frozenset({"RELEASED", "EXPIRED"}),
}
ACTIVE_POOL_STATUSES = frozenset({"AWAITING_APPROVAL", "APPROVED", "CLAIMED", "RECONCILE_REQUIRED", "ACTIVE"})
GRANT_COUNTED_STATUSES = ACTIVE_POOL_STATUSES | frozenset({"EXECUTED"})


@dataclass
class InvariantViolation:
    invariant_id: str
    commit_idx: int
    lsn: str
    xid: str
    message: str
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "invariant_id": self.invariant_id,
            "commit_idx": self.commit_idx,
            "lsn": self.lsn,
            "xid": self.xid,
            "message": self.message,
            "detail": self.detail,
        }


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _ci_identity(val: Any) -> str:
    """Mirror of the engine's `lower(btrim(x) COLLATE "C")`: trim spaces only, fold ASCII A-Z only."""
    return str(val).strip(" ").translate(_ASCII_LOWER)


class CommitOrderOracle:
    """Independent reference state-machine evaluating 8 invariants at EVERY committed WAL tx.

    W2 additions: `INV6_CLAIM_AFTER_REVOKE` (a fresh, certain claim of an action whose grant was revoked in an
    EARLIER commit) and A01-aligned reservation accounting (an expired-but-unswept AWAITING_APPROVAL/APPROVED
    row keeps reserving until its row-locked EXPIRED transition commits).
    """

    def __init__(self, spec: CageSpec) -> None:
        self.spec = spec
        self.grants: dict[str, dict[str, Any]] = {}
        self.grant_revoked_commit: dict[str, int] = {}
        self.late_admissions: dict[int, int] = {}  # action id -> commit index of its grant's revocation
        self.actions: dict[int, dict[str, Any]] = {}
        self.action_uid_to_id: dict[str, int] = {}
        self.events: dict[int, list[dict[str, Any]]] = {}
        self.receipts: dict[str, dict[str, Any]] = {}
        self.journal = spec.journal_binding
        self.journal_rows: Counter[tuple[Any, ...]] = Counter()
        self.journal_wal_label = None
        if self.journal:
            journal = self.journal[1]
            self.journal_wal_label = psql.Identifier(journal.schema, journal.table).as_string()
        self.tenant_limits: dict[tuple[str, str], dict[str, Any]] = {}
        self.toast_failures: int = 0
        self.contended_revokes: set[str] = set()
        self.deferred_stragglers: list[tuple[list[int], tuple[Any, ...], Any]] = []

        self.commit_idx: int = 0
        self.total_wal_records: int = 0
        self.seen_commits: set[tuple[str, str]] = set()
        self.commit_history: list[dict[str, Any]] = []
        self.violations: list[InvariantViolation] = []

    def _record_violation(self, inv_id: str, lsn: str, xid: str, msg: str, detail: dict[str, Any] | None = None) -> None:
        self.violations.append(
            InvariantViolation(
                invariant_id=inv_id,
                commit_idx=self.commit_idx,
                lsn=lsn,
                xid=xid,
                message=msg,
                detail=detail or {},
            )
        )

    def _clean_pending(self, a: dict[str, Any] | None) -> bool:
        """What a revocation cascade must fail: AWAITING_APPROVAL, or certain unprojected APPROVED work."""
        return a is not None and (str(a["status"]) == "AWAITING_APPROVAL" or (
            str(a["status"]) == "APPROVED" and not bool(a.get("dispatch_uncertain"))
            and str(a["action_uid"]) not in self.receipts))

    def allow_contended_revoke(self, token_sha256: bytes) -> None:
        """W8 (Sol A-6): the harness may revoke this grant while a worker holds one of its action rows, so the cascade's
        supported 250 ms SKIP LOCKED fallback can leave that row to a later sweep. Its clean leftovers are judged by
        `flag_unsettled_revokes` after that sweep, not at the revocation commit (a fresh claim of one is still
        INV6_CLAIM_AFTER_REVOKE). Every other revocation must cascade in its own commit."""
        self.contended_revokes.add("\\x" + token_sha256.hex())

    def _flag_stragglers(self, grants: Iterable[str], ids: list[int], record: Any, *violation: Any) -> None:
        if set(grants) <= self.contended_revokes:
            self.deferred_stragglers.append((ids, violation, record))
        else:
            record(*violation)

    def flag_unsettled_revokes(self) -> None:
        """Record the deferred stragglers (`allow_contended_revoke`) the follow-up sweep left clean and pending."""
        for ids, (inv_id, lsn, xid, msg, detail), record in self.deferred_stragglers:
            left = [i for i in ids if self._clean_pending(self.actions.get(i))]
            if left:
                record(inv_id, lsn, xid, f"{msg}; still unsettled after the follow-up sweep: {left}", detail)
        self.deferred_stragglers.clear()

    def ingest_wal_changes(self, rows: list[tuple[str, int, str]]) -> None:
        """Consume `(lsn, xid, data)` tuples from `pg_logical_slot_get_changes` in exact LSN order."""
        cur_xid: str | None = None
        cur_ops: list[tuple[str, str, str, str]] = []  # (lsn, rel, op, rest)

        for lsn, _xid, data in rows:
            self.total_wal_records += 1
            lsn_str = str(lsn)
            m_b = _TD_BEGIN_RE.match(data)
            if m_b:
                cur_xid = m_b.group(1)
                cur_ops = []
                continue
            m_c = _TD_COMMIT_RE.match(data)
            if m_c:
                commit_xid = m_c.group(1)
                ckey = (lsn_str, commit_xid)
                if cur_xid is not None and (cur_ops or self.journal) and ckey not in self.seen_commits:
                    self.seen_commits.add(ckey)
                    self._apply_commit(lsn_str, commit_xid, cur_ops)
                cur_xid = None
                cur_ops = []
                continue
            m_t = _TD_TABLE_RE.match(data)
            if m_t and cur_xid is not None:
                relations, op, rest = m_t.groups()
                for raw_schema, raw_table in _TD_REL_RE.findall(relations):
                    schema, table = _td_ident(raw_schema), _td_ident(raw_table)
                    if schema == "pgcage":
                        cur_ops.append((lsn_str, f"pgcage.{table}", op, rest))
                    elif self.journal and (schema, table) == (self.journal[1].schema, self.journal[1].table):
                        cur_ops.append((lsn_str, self.journal_wal_label, op, rest))

    def _apply_journal_change(self, op: str, payload: str) -> None:
        if op == "TRUNCATE":
            self.journal_rows.clear()
            return
        if op == "UPDATE":
            old, new = _split_update_payload(payload)
            if _resolve_toast(new, old):
                self.toast_failures += 1
        else:
            row = _parse_td_tuple(payload)
            old, new = (None, row) if op == "INSERT" else (row, None)
        for row, delta in ((old, -1), (new, 1)):
            if row is not None:
                evidence = tuple(row[column] for column in self.journal[1].columns)
                self.journal_rows[evidence] += delta
                if not self.journal_rows[evidence]:
                    del self.journal_rows[evidence]

    def _check_bijection(self, lsn: str, xid: str) -> None:
        if self.journal is None:
            return
        receipts = Counter(
            tuple(row[column] for column in JOURNAL_EVIDENCE)
            for row in self.receipts.values()
            if row.get("binding") == self.journal[0]
        )
        if receipts != self.journal_rows:
            receipt_only = receipts - self.journal_rows
            journal_only = self.journal_rows - receipts
            self._record_violation(
                "INV8_BIJECTION_PAIR_MISMATCH", lsn, xid,
                f"receipt tuples without postings: {list(receipt_only.elements())!r}, "
                f"posting tuples without receipts: {list(journal_only.elements())!r}",
                {"receipt_only": list(receipt_only.elements()), "journal_only": list(journal_only.elements())},
            )

    def _check_receipt_pair(self, uid: str, lsn: str, xid: str) -> None:
        """INV-7, W6 (Sol P2): a committed action and its projection receipt agree, whichever side committed last (the
        finish-first protocol commits EXECUTED before the receipt), mirroring `v_ledger_invariants.receipt_ref_mismatch`."""
        pr, aid = self.receipts.get(uid), self.action_uid_to_id.get(uid)
        a = self.actions.get(aid) if aid is not None else None
        if pr is None or a is None:
            return
        if str(a["status"]) == "FAILED":
            self._record_violation(
                "INV7_RECEIPT_FAILED_VIOLATION", lsn, xid,
                f"action {aid} ({uid}) is FAILED despite committed projection receipt!",
                {"action_id": aid, "action_uid": uid, "receipt_ref": pr.get("provider_ref")},
            )
        elif str(a["status"]) == "EXECUTED" and a.get("external_ref") != pr.get("provider_ref"):
            self._record_violation(
                "INV7_RECEIPT_REF_MISMATCH", lsn, xid,
                f"action {aid} executed with external_ref={a.get('external_ref')!r} != receipt {pr.get('provider_ref')!r}",
            )
        bad = [f for f in ("tenant_id", "binding", "subject_key", "amount") if str(a.get(f)) != str(pr.get(f))]
        if not 1 <= int(pr.get("claim_generation") or 0) <= int(a.get("claim_generation") or 0):
            bad.append("claim_generation")
        if bad:
            self._record_violation("INV7_RECEIPT_EVIDENCE_MISMATCH", lsn, xid,
                                   f"action {aid} ({uid}) disagrees with its receipt on {bad}", {"action_id": aid, "fields": bad})

    def _apply_commit(self, commit_lsn: str, xid: str, ops: list[tuple[str, str, str, str]]) -> None:
        self.commit_idx += 1
        cidx = self.commit_idx
        start_v = len(self.violations)
        touched_tables: set[str] = set()
        op_summaries: list[str] = []
        newly_revoked_grants: list[str] = []
        inserted_actions: list[dict[str, Any]] = []
        approved_transitions: list[tuple[dict[str, Any], dict[str, Any]]] = []
        fresh_claims: list[tuple[dict[str, Any], dict[str, Any]]] = []
        touched_pools: set[tuple[str, str]] = set()
        touched_grants: set[str] = set()
        touched_uids: set[str] = set()

        for _lsn, rel, op, rest in ops:
            touched_tables.add(rel)
            if rel == "pgcage.grants":
                if op == "INSERT":
                    row = _parse_td_tuple(rest)
                    tk = str(row["token_sha256"])
                    self.grants[tk] = row
                    op_summaries.append(f"grant.INSERT(actor={row.get('actor')})")
                elif op == "UPDATE":
                    old_row, new_row = _split_update_payload(rest)
                    tk = str(new_row["token_sha256"])
                    self._resolve_or_flag(new_row, (self.grants.get(tk), old_row), "pgcage.grants", commit_lsn, xid)
                    prev = self.grants.get(tk) or old_row or {}
                    was_rev = prev.get("revoked_at") is not None
                    now_rev = new_row.get("revoked_at") is not None
                    self.grants[tk] = new_row
                    if not was_rev and now_rev:
                        self.grant_revoked_commit[tk] = cidx
                        newly_revoked_grants.append(tk)
                        op_summaries.append(f"grant.REVOKE(actor={new_row.get('actor')})")
                elif op == "DELETE":
                    old_row = _parse_td_tuple(rest)
                    self._record_violation(
                        "INV6_GRANT_DELETED", commit_lsn, xid,
                        f"pgcage.grants row deleted unexpectedly: {old_row.get('token_sha256')}",
                    )

            elif rel == "pgcage.tenant_limits":
                if op == "INSERT":
                    row = _parse_td_tuple(rest)
                    key = (str(row["tenant_id"]), str(row["pool"]))
                    self.tenant_limits[key] = row
                    touched_pools.add(key)
                    op_summaries.append(f"tenant_limits.INSERT({key[1]},paused={row.get('paused')})")
                elif op == "UPDATE":
                    old_tl, new_row = _split_update_payload(rest)
                    key = (str(new_row["tenant_id"]), str(new_row["pool"]))
                    self._resolve_or_flag(new_row, (self.tenant_limits.get(key), old_tl), "pgcage.tenant_limits",
                                          commit_lsn, xid)
                    self.tenant_limits[key] = new_row
                    touched_pools.add(key)
                    op_summaries.append(f"tenant_limits.UPDATE({key[1]},paused={new_row.get('paused')})")
                elif op == "DELETE":
                    old_row = _parse_td_tuple(rest)
                    key = (str(old_row["tenant_id"]), str(old_row["pool"]))
                    self.tenant_limits.pop(key, None)

            elif rel == self.journal_wal_label:
                self._apply_journal_change(op, rest)
                op_summaries.append(f"journal.{op}")

            elif rel == "pgcage.projection_receipts":
                if op == "INSERT":
                    row = _parse_td_tuple(rest)
                    uid = str(row["action_uid"])
                    if uid in self.receipts:
                        self._record_violation(
                            "INV7_DUPLICATE_RECEIPT", commit_lsn, xid,
                            f"duplicate projection_receipt for action_uid={uid}",
                        )
                    self.receipts[uid] = row
                    touched_uids.add(uid)
                    op_summaries.append(f"receipt.INSERT(ref={row.get('provider_ref')})")
                else:
                    self._record_violation(
                        "INV7_RECEIPT_MUTATED", commit_lsn, xid,
                        f"immutable projection_receipts suffered {op}",
                    )

                    if op == "DELETE":
                        self.receipts.pop(str(_parse_td_tuple(rest)["action_uid"]), None)
                    elif op == "UPDATE":
                        old, new = _split_update_payload(rest)
                        if old is not None:
                            self.receipts.pop(str(old["action_uid"]), None)
                        self.receipts[str(new["action_uid"])] = new
                    elif op == "TRUNCATE":
                        self.receipts.clear()

            elif rel == "pgcage.actions":
                if op == "INSERT":
                    row = _parse_td_tuple(rest)
                    aid = int(row["id"])
                    uid = str(row["action_uid"])
                    self.actions[aid] = row
                    self.action_uid_to_id[uid] = aid
                    inserted_actions.append(row)
                    touched_pools.add((str(row["tenant_id"]), str(row["pool"])))
                    touched_grants.add(str(row["grant_sha256"]))
                    op_summaries.append(f"action.INSERT({row.get('verb')},amt={row.get('amount')},st={row.get('status')})")
                elif op == "UPDATE":
                    old_row, new_row = _split_update_payload(rest)
                    aid = int(new_row["id"])
                    self._resolve_or_flag(new_row, (self.actions.get(aid), old_row), "pgcage.actions", commit_lsn, xid)
                    prev = self.actions.get(aid) or old_row
                    if prev is not None:
                        old_st = str(prev["status"])
                        new_st = str(new_row["status"])
                        old_gen = int(prev.get("claim_generation", 0))
                        new_gen = int(new_row.get("claim_generation", 0))
                        # INV-8: claim_generation monotonic
                        if new_gen < old_gen:
                            self._record_violation(
                                "INV8_CLAIM_GEN_REGRESSION", commit_lsn, xid,
                                f"action {aid} claim_generation regressed {old_gen} -> {new_gen}",
                            )
                        # INV-4: Legal state transition
                        if old_st != new_st:
                            vspec = self.spec.verbs.get(str(new_row["verb"]))
                            legal_map = LEGAL_HOLD_TRANSITIONS if (vspec and vspec.kind == "hold") else LEGAL_OUTBOX_TRANSITIONS
                            if new_st not in legal_map.get(old_st, frozenset()):
                                self._record_violation(
                                    "INV4_ILLEGAL_TRANSITION", commit_lsn, xid,
                                    f"action {aid} illegal transition {old_st} -> {new_st}",
                                    {"action_id": aid, "from": old_st, "to": new_st},
                                )
                            if old_st == "AWAITING_APPROVAL" and new_st == "APPROVED":
                                approved_transitions.append((prev, new_row))
                            if old_st == "APPROVED" and new_st == "CLAIMED":
                                fresh_claims.append((prev, new_row))
                        op_summaries.append(f"action.UPDATE(id={aid},{old_st}->{new_st},gen={new_gen})")
                    self.actions[aid] = new_row
                    touched_uids.add(str(new_row["action_uid"]))
                    touched_pools.add((str(new_row["tenant_id"]), str(new_row["pool"])))
                    touched_grants.add(str(new_row["grant_sha256"]))
                elif op == "DELETE":
                    self._record_violation("INV4_ACTION_DELETED", commit_lsn, xid, "pgcage.actions row deleted")

            elif rel == "pgcage.action_events":
                if op == "INSERT":
                    row = _parse_td_tuple(rest)
                    aid = int(row["action_id"])
                    ev_list = self.events.setdefault(aid, [])
                    ev_list.append(row)
                    # Check four-eyes on RECONCILE_REQUIRED -> EXECUTED/FAILED events (identifiable via from_status)
                    if row.get("from_status") == "RECONCILE_REQUIRED" and row.get("to_status") in ("EXECUTED", "FAILED"):
                        act = self.actions.get(aid)
                        if act is not None:
                            self._check_four_eyes(act, str(row.get("actor") or ""), commit_lsn, xid, "reconciler")
                else:
                    self._record_violation("INV4_EVENT_MUTATED", commit_lsn, xid, f"append-only action_events suffered {op}")

        # Compare only committed state, after applying both sides of each transaction.
        self._check_bijection(commit_lsn, xid)
        for uid in sorted(touched_uids):
            self._check_receipt_pair(uid, commit_lsn, xid)

        # --- Post-commit invariant sweep ---

        # INV-4 (executed_at consistency & event seq contiguity) + INV-5 (four-eyes) + INV-8 (tenant isolation)
        for a in self.actions.values():
            aid = int(a["id"])
            st = str(a["status"])
            if (st == "EXECUTED") != (a.get("executed_at") is not None):
                self._record_violation(
                    "INV4_EXECUTED_AT_MISMATCH", commit_lsn, xid,
                    f"action {aid} status={st} executed_at={a.get('executed_at')}",
                )
            if a.get("approved_by") is not None:
                self._check_four_eyes(a, str(a["approved_by"]), commit_lsn, xid, "approver")
            g = self.grants.get(str(a["grant_sha256"]))
            if g is not None and g.get("tenant_id") is not None and str(a["tenant_id"]) != str(g["tenant_id"]):
                self._record_violation(
                    "INV8_TENANT_ISOLATION_BREACH", commit_lsn, xid,
                    f"action {aid} tenant={a['tenant_id']} != grant tenant={g['tenant_id']}",
                )
            evs = self.events.get(aid, [])
            if evs:
                seqs = sorted(int(e["seq"]) for e in evs)
                if seqs != list(range(1, len(seqs) + 1)):
                    self._record_violation(
                        "INV4_EVENT_SEQ_GAP", commit_lsn, xid,
                        f"action {aid} non-contiguous event seqs: {seqs}",
                    )

        # INV-6: Revoke-before-admit, revoke-before-approve, AND revoke-cascade completeness!
        # W5: revocation never waits on a parked session, so an admission already in flight (its commit-time grant check
        # raced the revocation's commit, or was fired early) can commit after it. Such a late admission is dead on
        # arrival (decide_v1 refuses it, claim_v1 fails it GRANT_REVOKED): it is a violation only once approved or
        # freshly claimed.
        for a in inserted_actions:
            rev_c = self.grant_revoked_commit.get(str(a["grant_sha256"]))
            if rev_c is not None and rev_c <= cidx:
                self.late_admissions[int(a["id"])] = rev_c
        for _prev, new_a in (*approved_transitions, *fresh_claims):
            rev_c = self.late_admissions.pop(int(new_a["id"]), None)
            if rev_c is not None:
                self._record_violation(
                    "INV6_ADMIT_AFTER_REVOKE", commit_lsn, xid,
                    f"action {new_a['id']} admitted after its grant's revocation (commit {rev_c}) was approved or claimed "
                    f"at commit {cidx}",
                )
        for _prev, new_a in approved_transitions:
            gsha = str(new_a["grant_sha256"])
            rev_c = self.grant_revoked_commit.get(gsha)
            if rev_c is not None and rev_c <= cidx:
                self._record_violation(
                    "INV6_APPROVE_AFTER_REVOKE", commit_lsn, xid,
                    f"action {new_a['id']} approved at commit {cidx} for grant revoked at commit {rev_c}",
                )
        # W2 INV6_CLAIM_AFTER_REVOKE: claim_v1 must settle (not dispatch) a certain, unprojected APPROVED action of a
        # grant revoked in an EARLIER commit. Uncertain / receipt-backed rows are recovery claims and stay allowed.
        for prev_a, new_a in fresh_claims:
            gsha = str(new_a["grant_sha256"])
            rev_c = self.grant_revoked_commit.get(gsha)
            if (rev_c is not None and rev_c < cidx and not bool(prev_a.get("dispatch_uncertain"))
                    and str(new_a["action_uid"]) not in self.receipts):
                self._record_violation(
                    "INV6_CLAIM_AFTER_REVOKE", commit_lsn, xid,
                    f"action {new_a['id']} freshly claimed at commit {cidx} for grant revoked at commit {rev_c}",
                    {"action_id": new_a["id"], "grant_prefix": gsha[:18]},
                )
        for gsha in newly_revoked_grants:
            stragglers = [int(a["id"]) for a in self.actions.values()
                          if str(a["grant_sha256"]) == gsha and self._clean_pending(a)]
            if stragglers:
                self._flag_stragglers(
                    [gsha], stragglers, self._record_violation,
                    "INV6_REVOKE_CASCADE_MISSED", commit_lsn, xid,
                    f"grant revoked at commit {cidx} left {len(stragglers)} uncancelled clean pending action(s): {stragglers}",
                    {"grant_prefix": gsha[:18], "straggler_action_ids": stragglers},
                )

        # INV-1: Pool cap_units and cap_count, evaluated at every commit that ADMITS into a pool (W4 Sol A17: an
        # admin lowering a cap below reservations already outstanding is legal; only a new admission past the
        # engine's EFFECTIVE cap is a breach). The effective cap mirrors `_v_<verb>`: a tenant override clamped
        # to the pool's `override_max` (a legacy over-limit row can never lift the cap past the spec bound).
        commit_ts = self._commit_ts(inserted_actions)
        admitted_pools = {(str(a["tenant_id"]), str(a["pool"])) for a in inserted_actions}
        for tenant_id, pool_name in sorted(touched_pools & admitted_pools):
            pspec = self.spec.pools.get(pool_name)
            if pspec is None:
                continue
            tl = self.tenant_limits.get((tenant_id, pool_name))
            eff_cap_units = int(tl["cap_units"]) if (tl and tl.get("cap_units") is not None) else pspec.cap_units
            eff_cap_count = int(tl["cap_count"]) if (tl and tl.get("cap_count") is not None) else pspec.cap_count
            if pspec.override_max is not None:
                eff_cap_units = min(eff_cap_units, int(pspec.override_max))
                eff_cap_count = min(eff_cap_count, int(pspec.override_max))
            if pspec.kind == "hold":  # W7 (Sol A): `_v_<verb>` enforces only the count cap of a hold pool
                eff_cap_units = eff_cap_count
            win_s = pspec.window_seconds if pspec.kind == "outbox" else 0
            used_units = 0
            used_count = 0
            for a in self.actions.values():
                if str(a["tenant_id"]) != tenant_id or str(a["pool"]) != pool_name:
                    continue
                st = str(a["status"])
                if self._is_active_reserving(a, commit_ts):
                    used_units += 1 if pspec.kind == "hold" else int(a["amount"])
                    used_count += 1
                elif st == "EXECUTED" and win_s > 0:
                    ex_ts = _parse_ts(a.get("executed_at"))
                    if ex_ts is None or commit_ts is None or (commit_ts - ex_ts) < timedelta(seconds=win_s):
                        used_units += int(a["amount"])
                        used_count += 1
            if used_units > eff_cap_units:  # W5 (Sol A9): a count pool's unit cap binds too (1 unit per action)
                self._record_violation(
                    "INV1_POOL_CAP_BREACH", commit_lsn, xid,
                    f"tenant={tenant_id} pool={pool_name} units={used_units} > cap={eff_cap_units}",
                    {"tenant_id": tenant_id, "pool": pool_name, "used_units": used_units, "cap_units": eff_cap_units},
                )
            if used_count > eff_cap_count:
                self._record_violation(
                    "INV1_POOL_COUNT_BREACH", commit_lsn, xid,
                    f"tenant={tenant_id} pool={pool_name} count={used_count} > cap_count={eff_cap_count}",
                    {"tenant_id": tenant_id, "pool": pool_name, "used_count": used_count, "cap_count": eff_cap_count},
                )

        # INV-2: Grant lifetime `pool_caps` (checked at EVERY commit!)
        for gsha in sorted(touched_grants):
            g = self.grants.get(gsha)
            if g is None:
                continue
            pcaps = g.get("pool_caps")
            if not isinstance(pcaps, dict) or not pcaps:
                continue
            for pool_name, gcap in pcaps.items():
                if gcap is None:
                    continue
                gcap_i = int(gcap)
                pspec = self.spec.pools.get(pool_name)
                is_count = pspec is not None and pspec.unit == "count"
                g_used = sum(
                    (1 if is_count else int(a["amount"]))
                    for a in self.actions.values()
                    if str(a["grant_sha256"]) == gsha
                    and str(a["pool"]) == pool_name
                    and (self._is_active_reserving(a, commit_ts) or str(a["status"]) == "EXECUTED")
                )
                if g_used > gcap_i:
                    self._record_violation(
                        "INV2_GRANT_CAP_BREACH", commit_lsn, xid,
                        f"grant {gsha[:18]} pool={pool_name} cumulative={g_used} > grant_cap={gcap_i}",
                        {"grant_prefix": gsha[:18], "pool": pool_name, "used": g_used, "grant_cap": gcap_i},
                    )

        new_vs = [v.to_dict() for v in self.violations[start_v:]]
        self.commit_history.append({
            "commit_idx": cidx,
            "lsn": commit_lsn,
            "xid": xid,
            "tables": sorted(touched_tables),
            "ops": op_summaries[:8],
            "violations": new_vs,
        })

    def _resolve_or_flag(self, new_row: dict[str, Any], previous: tuple[dict[str, Any] | None, ...], rel: str,
                         lsn: str, xid: str) -> None:
        missing = _resolve_toast(new_row, *previous)
        if missing:
            self.toast_failures += 1
            self._record_violation(
                "WAL_DECODE_UNRESOLVED_TOAST", lsn, xid,
                f"{rel} UPDATE kept unchanged TOASTed column(s) {missing} with no previous decoded image",
                {"relation": rel, "columns": missing},
            )

    def _check_four_eyes(self, act: dict[str, Any], actor: str, lsn: str, xid: str, role_label: str) -> None:
        a_norm = _ci_identity(actor)
        req_norm = _ci_identity(act.get("requested_by") or "")
        obo = act.get("on_behalf_of")
        obo_norm = _ci_identity(obo) if obo is not None else None
        appr = act.get("approved_by")
        appr_norm = _ci_identity(appr) if appr is not None else None
        violated = (
            a_norm == req_norm
            or (obo_norm is not None and a_norm == obo_norm)
            or (role_label == "reconciler" and appr_norm is not None and a_norm == appr_norm)
        )
        if violated:
            self._record_violation(
                "INV5_FOUR_EYES_VIOLATION", lsn, xid,
                f"action {act['id']} {role_label}={actor!r} violates four-eyes "
                f"(requested_by={act.get('requested_by')!r}, on_behalf_of={obo!r}, approved_by={appr!r})",
                {"action_id": act["id"], "actor": actor, "requested_by": act.get("requested_by"),
                 "on_behalf_of": obo, "approved_by": appr},
            )

    @staticmethod
    def _is_active_reserving(a: dict[str, Any], at_ts: datetime | None) -> bool:
        st = str(a["status"])
        if st in ("CLAIMED", "RECONCILE_REQUIRED"):
            return True
        if st in ("AWAITING_APPROVAL", "APPROVED"):
            # W2 A01: no lazy clock-based release; only the committed EXPIRED transition frees the reservation.
            return True
        if st == "ACTIVE":
            exp = _parse_ts(a.get("expires_at"))
            if exp is not None and at_ts is not None and exp <= at_ts:
                return False
            return True
        return False

    def _commit_ts(self, inserted_actions: list[dict[str, Any]]) -> datetime | None:
        best: datetime | None = None
        for a in inserted_actions:
            for k in ("created_at", "updated_at"):
                dt = _parse_ts(a.get(k))
                if dt is not None and (best is None or dt > best):
                    best = dt
        return best if best is not None else self._latest_ts()

    def _latest_ts(self) -> datetime | None:
        best: datetime | None = None
        for a in self.actions.values():
            for k in ("updated_at", "executed_at", "created_at"):
                dt = _parse_ts(a.get(k))
                if dt is not None and (best is None or dt > best):
                    best = dt
        return best


class PhantomOracle(CommitOrderOracle):
    """Independent WAL commit-order oracle for UNCOMMITTABLE (`[phantom]`, Mode B).

    Extends `CommitOrderOracle` with:
    - Non-transactional `pgcage.refused` logical WAL message parsing (`test_decoding` `message:` records).
    - `INV_P1_GATE_ROW_COMMITTED`: ZERO rows ever committed to `pgcage.phantom_tx_gate`.
    - `INV_P1_UNAUTHORIZED_PROTECTED_WRITE`: Every committed write on a declared phantom table (after
      `arm_protected_monitoring()`) must co-commit with a `pgcage.phantom_undo_journal` INSERT and an
      `EXECUTED` `phantom_apply`/`phantom_undo` action transition in the SAME transaction.
    - `INV_P2_PHANTOM_UNDO_BIJECTION`: 1:1 bijection between `EXECUTED` phantom actions and
      `pgcage.phantom_undo_journal` on `(action_uid, claim_generation, external_ref == provider_ref)`
      plus strict append-only immutability on `phantom_undo_journal`.
    - `INV_P3_REFUSED_XID_COMMITTED`: No xid that emitted a `pgcage.refused` WAL receipt may ever
      commit a write to a protected table.
    """

    def __init__(
        self,
        spec: CageSpec,
        *,
        extra_protected_tables: set[tuple[str, str]] | None = None,
        rel_to_tkey: dict[tuple[str, str], str] | None = None,
        pk_cols_by_tkey: dict[str, tuple[str, ...]] | None = None,
        cols_by_tkey: dict[str, tuple[str, ...]] | None = None,
        physical_leaves_by_tkey: dict[str, set[tuple[str, str]]] | None = None,
        verify_refusal_mac: Callable[[str, str], bool] | None = None,
    ) -> None:
        super().__init__(spec)
        self.rel_to_tkey: dict[tuple[str, str], str] = {}
        self.pk_cols_by_tkey: dict[str, tuple[str, ...]] = {}
        self.cols_by_tkey: dict[str, tuple[str, ...]] = {}
        self.pk_indices_by_tkey: dict[str, tuple[int, ...]] = {}
        self.allow_partitioned_by_tkey: dict[str, bool] = {}
        self.physical_leaves_by_tkey: dict[str, set[tuple[str, str]]] = {
            tk: set(leaves) for tk, leaves in (physical_leaves_by_tkey or {}).items()
        }
        if spec.phantom_enabled and spec.phantom is not None:
            for tk, t in spec.phantom.tables.items():
                self.rel_to_tkey[(t.schema, t.table)] = tk
                self.pk_cols_by_tkey[tk] = tuple(t.key_columns)
                self.allow_partitioned_by_tkey[tk] = bool(t.allow_partitioned)
        if rel_to_tkey:
            self.rel_to_tkey.update(rel_to_tkey)
        if pk_cols_by_tkey:
            self.pk_cols_by_tkey.update(pk_cols_by_tkey)
        if cols_by_tkey:
            for tk, ctuple in cols_by_tkey.items():
                self.cols_by_tkey[tk] = tuple(ctuple)
        for tk, ctuple in self.cols_by_tkey.items():
            pk_cols = self.pk_cols_by_tkey.get(tk)
            if pk_cols and all(c in ctuple for c in pk_cols):
                self.pk_indices_by_tkey[tk] = tuple(ctuple.index(c) for c in pk_cols)
        self.protected_tables: set[tuple[str, str]] = set(self.rel_to_tkey.keys())
        if extra_protected_tables:
            self.protected_tables |= set(extra_protected_tables)
        self.verify_refusal_mac = verify_refusal_mac
        self.protected_monitoring_armed: bool = False
        self.allowed_external_commit_xids: set[str] = set()
        self.phantom_undo_journal: dict[str, dict[str, Any]] = {}  # action_uid -> row
        self.tracked_row_images: dict[tuple[str, tuple[str, ...]], list[str | None]] = {}
        self.refused_receipts: list[dict[str, Any]] = []
        self.refused_xids: set[str] = set()
        self.refused_xid_counts: Counter[str] = Counter()

    @staticmethod
    def _extract_wal_tuples(op: str, rest: str) -> tuple[dict[str, tuple[str, Any]] | None, dict[str, tuple[str, Any]] | None]:
        """Return `(old_tuple_raw, new_tuple_raw)` parsed from `test_decoding` payload."""
        if op == "TRUNCATE":
            return None, None
        if op == "UPDATE":
            m_u = _TD_UPDATE_RE.match(rest)
            if m_u:
                return _parse_td_tuple_raw(m_u.group(1)), _parse_td_tuple_raw(m_u.group(2))
            return None, _parse_td_tuple_raw(rest)
        if op == "DELETE":
            raw_s = rest[len("old-key: "):] if rest.startswith("old-key: ") else rest
            return _parse_td_tuple_raw(raw_s), None
        return None, _parse_td_tuple_raw(rest)

    def _verify_image_against_wal(
        self,
        *,
        commit_lsn: str,
        xid: str,
        tkey: str,
        wpk: tuple[str, ...],
        which: str,
        img: list[str | None],
        wal_tuple: dict[str, tuple[str, Any]],
        full_tuple: bool,
        fallback_img: list[str | None] | None = None,
    ) -> bool:
        """Strictly certify every projected cell of a canonical journal image against decoded WAL + prior state (Sol P0-02)."""
        pk_cols = self.pk_cols_by_tkey.get(tkey, ())
        known_cols = self.cols_by_tkey.get(tkey)
        wal_col_names = tuple(wal_tuple.keys())
        if known_cols is not None:
            col_order = known_cols
        elif len(img) == len(wal_col_names):
            col_order = wal_col_names
        elif not full_tuple and fallback_img is not None and len(fallback_img) == len(img) and img == fallback_img:
            # Partial old-key without cols_by_tkey, fully certified by identical prior committed row state:
            # still cross-check every WAL-available PK column against wpk!
            for pk_pos, pk_col in enumerate(pk_cols):
                if pk_col in wal_tuple:
                    _ct, wv = wal_tuple[pk_col]
                    if wv is None or wv is UNCHANGED_TOAST or str(wv) != wpk[pk_pos]:
                        self._record_violation(
                            "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                            f"phantom_undo_journal.{which}[{tkey!r}] WAL PK {pk_col}={wv!r} != journal key {wpk[pk_pos]!r}",
                        )
                        return False
            return True
        else:
            self._record_violation(
                "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                f"phantom_undo_journal.{which}[{tkey!r}] image width {len(img)} != WAL tuple width {len(wal_col_names)} "
                "(supply cols_by_tkey or REPLICA IDENTITY FULL)",
            )
            return False

        col_idx_map = {c: idx for idx, c in enumerate(col_order)}
        # 1. Verify PK projection in image equals BOTH journal key wpk and decoded WAL PK!
        for pk_pos, pk_col in enumerate(pk_cols):
            cidx = col_idx_map.get(pk_col)
            if cidx is None or cidx >= len(img):
                self._record_violation(
                    "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                    f"phantom_undo_journal.{which}[{tkey!r}] missing PK column {pk_col!r} at index {cidx}",
                )
                return False
            if img[cidx] != wpk[pk_pos]:
                self._record_violation(
                    "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                    f"phantom_undo_journal.{which}[{tkey!r}] image PK {pk_col}={img[cidx]!r} != journal key {wpk[pk_pos]!r}",
                )
                return False

        # 2. Certify EVERY single projected column in col_order (ZERO unverified types, ZERO uncertified TOAST/missing cols!)
        for cidx, cname in enumerate(col_order):
            if cidx >= len(img):
                self._record_violation(
                    "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                    f"phantom_undo_journal.{which}[{tkey!r}] pk={wpk!r} image truncated before col {cname!r}",
                )
                return False
            ival = img[cidx]
            if cname not in wal_tuple:
                # Sol P1-01: permit fallback for an absent column ONLY on explicitly partial old-key tuples (full_tuple=False)!
                if not full_tuple and fallback_img is not None and cidx < len(fallback_img) and fallback_img[cidx] == ival:
                    continue
                self._record_violation(
                    "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                    f"phantom_undo_journal.{which}[{tkey!r}] pk={wpk!r} col {cname!r} absent from WAL and uncertified by prior state",
                )
                return False
            ctype, wval = wal_tuple[cname]
            if wval is UNCHANGED_TOAST:
                if fallback_img is not None and cidx < len(fallback_img) and fallback_img[cidx] == ival:
                    continue
                self._record_violation(
                    "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                    f"phantom_undo_journal.{which}[{tkey!r}] pk={wpk!r} col {cname!r} is UNCHANGED_TOAST without matching prior/before image",
                )
                return False
            if (wval is None) != (ival is None):
                self._record_violation(
                    "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                    f"phantom_undo_journal.{which}[{tkey!r}] pk={wpk!r} col {cname!r} NULL mismatch (wal={wval!r}, img={ival!r})",
                )
                return False
            if wval is None:
                continue
            # Sol P0-01: compare exact canonical PG typoutput strings across ALL types (boolean already normalized
            # from test_decoding true/false -> t/f in _parse_td_tuple_raw; shared canonical GUCs make jsonb/float/bytea exact!).
            if str(wval) != str(ival):
                self._record_violation(
                    "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                    f"phantom_undo_journal.{which}[{tkey!r}] pk={wpk!r} col {cname!r} ({ctype}) canonical value mismatch "
                    f"(wal={wval!r} != img={ival!r})",
                )
                return False
        return True

    @staticmethod
    def _xid32(xid: str) -> str:
        s = str(xid).strip()
        if s.isdigit():
            return str(int(s) & 0xFFFFFFFF)
        return s

    @staticmethod
    def _td_pk_tuple(row: dict[str, Any], pk_cols: tuple[str, ...]) -> tuple[str, ...] | None:
        vals: list[str] = []
        for col in pk_cols:
            if col not in row or row[col] is None or row[col] is UNCHANGED_TOAST:
                return None
            v = row[col]
            if isinstance(v, bool):
                vals.append("t" if v else "f")
            else:
                vals.append(str(v))
        return tuple(vals)

    @classmethod
    def _extract_written_pks(cls, op: str, rest: str, pk_cols: tuple[str, ...]) -> list[tuple[str, ...]]:
        if op == "TRUNCATE":
            return []
        rows: list[dict[str, Any]] = []
        if op == "UPDATE":
            m_u = _TD_UPDATE_RE.match(rest)
            if m_u:
                old_r = _parse_td_tuple(m_u.group(1))
                new_r = _parse_td_tuple(m_u.group(2))
                _resolve_toast(new_r, old_r)
                rows.extend([old_r, new_r])
            else:
                rows.append(_parse_td_tuple(rest))
        elif op == "DELETE" and rest.startswith("old-key: "):
            rows.append(_parse_td_tuple(rest[len("old-key: "):]))
        else:
            rows.append(_parse_td_tuple(rest))
        out: list[tuple[str, ...]] = []
        for r in rows:
            pk_t = cls._td_pk_tuple(r, pk_cols)
            if pk_t is not None and pk_t not in out:
                out.append(pk_t)
        return out

    def allow_external_commit_xid(self, xid: str) -> None:
        self.allowed_external_commit_xids.add(str(xid))
        self.allowed_external_commit_xids.add(self._xid32(xid))

    def arm_protected_monitoring(self) -> None:
        """Start enforcing `INV_P1_UNAUTHORIZED_PROTECTED_WRITE` on subsequent WAL commits."""
        self.protected_monitoring_armed = True

    def ingest_wal_changes(self, rows: list[tuple[str, int, str]]) -> None:
        cur_xid: str | None = None
        cur_ops: list[tuple[str, str, str, str]] = []
        cur_protected_ops: list[tuple[str, str, str, str, str]] = []

        for lsn, _xid, data in rows:
            self.total_wal_records += 1
            lsn_str = str(lsn)

            m_msg = _TD_MESSAGE_RE.match(data)
            if m_msg:
                is_tx, prefix, declared_sz, content = m_msg.groups()
                if prefix.strip() == "pgcage.refused" and is_tx == "0":
                    rec: dict[str, Any] = {"lsn": lsn_str, "xid": str(_xid), "raw": content}
                    try:
                        # Sol P1-02: validate declared wire byte length matches UTF-8 payload!
                        exp_sz = int(declared_sz)
                        actual_sz = len(content.encode("utf-8"))
                        if exp_sz != actual_sz:
                            raise ValueError(f"declared message size {exp_sz} != actual {actual_sz} bytes")
                        outer = json.loads(content)
                        if not isinstance(outer, dict):
                            raise ValueError("outer envelope is not an object")
                        payload_str = outer.get("payload")
                        mac = outer.get("mac")
                        if not isinstance(payload_str, str) or not isinstance(mac, str):
                            raise ValueError("missing string payload or mac")
                        rec["payload_text"] = payload_str
                        rec["mac"] = mac
                        parsed = json.loads(payload_str)
                        if not isinstance(parsed, dict):
                            raise ValueError("payload JSON is not an object")
                        if parsed.get("v") != 1 or parsed.get("kind") != "refused" or not parsed.get("xid"):
                            raise ValueError("refusal payload missing required v/kind/xid fields")
                        for cnt_k in ("rows", "bytes", "stmts"):
                            cv = parsed.get(cnt_k)
                            if isinstance(cv, bool) or not isinstance(cv, int) or cv < 0:
                                raise ValueError(f"refusal payload field {cnt_k!r} must be a non-negative integer")
                        if parsed["stmts"] < 1:
                            raise ValueError("refusal payload stmts must be >= 1")
                        if not isinstance(parsed.get("login"), str) or not parsed["login"]:
                            raise ValueError("refusal payload login must be a non-empty string")
                        rec["payload"] = parsed
                        rx = str(parsed.get("xid") or "")
                        # Sol P1-16: verify refusal HMAC BEFORE indexing its XID as a verified refusal receipt!
                        if self.verify_refusal_mac is not None:
                            mac_ok = bool(self.verify_refusal_mac(payload_str, mac))
                            rec["mac_verified"] = mac_ok
                            if not mac_ok:
                                self._record_violation(
                                    "INV_P3_FORGED_REFUSAL_WAL", lsn_str, str(_xid),
                                    "pgcage.refused WAL receipt failed HMAC verification",
                                )
                            elif rx:
                                self.refused_xids.add(rx)
                                self.refused_xids.add(self._xid32(rx))
                                self.refused_xid_counts[rx] += 1
                        else:
                            rec["mac_verified"] = None
                    except Exception as exc:
                        self._record_violation(
                            "INV_P3_MALFORMED_REFUSAL_WAL", lsn_str, str(_xid),
                            f"pgcage.refused WAL message could not be parsed: {exc}",
                        )
                    self.refused_receipts.append(rec)
                continue

            m_b = _TD_BEGIN_RE.match(data)
            if m_b:
                cur_xid = m_b.group(1)
                cur_ops = []
                cur_protected_ops = []
                continue
            m_c = _TD_COMMIT_RE.match(data)
            if m_c:
                commit_xid = m_c.group(1)
                ckey = (lsn_str, commit_xid)
                if cur_xid is not None and (cur_ops or cur_protected_ops or self.journal) and ckey not in self.seen_commits:
                    self.seen_commits.add(ckey)
                    self._apply_commit(lsn_str, commit_xid, cur_ops, cur_protected_ops)
                cur_xid = None
                cur_ops = []
                cur_protected_ops = []
                continue
            m_t = _TD_TABLE_RE.match(data)
            if m_t and cur_xid is not None:
                relations, op, rest = m_t.groups()
                for raw_schema, raw_table in _TD_REL_RE.findall(relations):
                    schema, table = _td_ident(raw_schema), _td_ident(raw_table)
                    if schema == "pgcage":
                        cur_ops.append((lsn_str, f"pgcage.{table}", op, rest))
                    elif self.journal and (schema, table) == (self.journal[1].schema, self.journal[1].table):
                        cur_ops.append((lsn_str, self.journal_wal_label, op, rest))
                    elif (schema, table) in self.protected_tables:
                        # Sol P2-5: keep (schema, table) separate so quoted schemas containing dots never corrupt lookups!
                        cur_protected_ops.append((lsn_str, schema, table, op, rest))

    def _apply_commit(
        self,
        commit_lsn: str,
        xid: str,
        ops: list[tuple[str, str, str, str]],
        protected_ops: list[tuple[str, str, str, str, str]] | None = None,
    ) -> None:
        # Run base CommitOrderOracle checks on pgcage + journal tables first
        base_ops = list(ops)
        prot_ops = list(protected_ops or ())
        super()._apply_commit(commit_lsn, xid, base_ops)

        undo_inserted_in_tx: list[dict[str, Any]] = []
        for _lsn, rel, op, rest in base_ops:
            if rel == "pgcage.phantom_tx_gate":
                self._record_violation(
                    "INV_P1_GATE_ROW_COMMITTED", commit_lsn, xid,
                    f"pgcage.phantom_tx_gate suffered committed {op}: an uncommittable phantom transaction committed!",
                )
            elif rel == "pgcage.phantom_undo_journal":
                if op == "INSERT":
                    row = _parse_td_tuple(rest)
                    uid = str(row["action_uid"])
                    if uid in self.phantom_undo_journal:
                        self._record_violation(
                            "INV_P2_PHANTOM_UNDO_BIJECTION", commit_lsn, xid,
                            f"duplicate phantom_undo_journal entry for action_uid={uid}",
                        )
                    self.phantom_undo_journal[uid] = row
                    undo_inserted_in_tx.append(row)
                else:
                    self._record_violation(
                        "INV_P2_PHANTOM_UNDO_MUTATED", commit_lsn, xid,
                        f"immutable pgcage.phantom_undo_journal suffered {op}",
                    )
                    if op == "DELETE":
                        self.phantom_undo_journal.pop(str(_parse_td_tuple(rest).get("action_uid") or ""), None)
                    elif op == "TRUNCATE":
                        self.phantom_undo_journal.clear()

        if prot_ops or undo_inserted_in_tx:
            xid32 = self._xid32(xid)
            if prot_ops and (xid in self.refused_xids or xid32 in self.refused_xids):
                self._record_violation(
                    "INV_P3_REFUSED_XID_COMMITTED", commit_lsn, xid,
                    f"xid {xid} emitted pgcage.refused WAL receipt yet committed protected writes!",
                )
            is_allowed_ext = (
                not self.protected_monitoring_armed
                or xid in self.allowed_external_commit_xids
                or xid32 in self.allowed_external_commit_xids
            )
            if prot_ops and not is_allowed_ext and not undo_inserted_in_tx:
                rels = sorted({f"{s}.{t}" for _, s, t, _, _ in prot_ops})
                self._record_violation(
                    "INV_P1_UNAUTHORIZED_PROTECTED_WRITE", commit_lsn, xid,
                    f"committed write(s) on protected table(s) {rels} without co-committed phantom_undo_journal!",
                    {"tables": rels, "ops": [o[3] for o in prot_ops]},
                )
            elif prot_ops and is_allowed_ext and not undo_inserted_in_tx:
                # Sol P1-01 / Neon P2-7: invalidate tracked_row_images across allowed external commits in WAL order
                # so stale pre-external images can never certify or reject a later journaled operation!
                for _lsn, sch, tbl, op, rest in prot_ops:
                    tk = self.rel_to_tkey.get((sch, tbl))
                    if tk is None:
                        continue
                    if op == "TRUNCATE":
                        for k_del in [k for k in self.tracked_row_images if k[0] == tk]:
                            self.tracked_row_images.pop(k_del, None)
                        continue
                    pk_cols = self.pk_cols_by_tkey.get(tk)
                    if not pk_cols:
                        for k_del in [k for k in self.tracked_row_images if k[0] == tk]:
                            self.tracked_row_images.pop(k_del, None)
                        continue
                    ext_pks = self._extract_written_pks(op, rest, pk_cols)
                    if not ext_pks:
                        for k_del in [k for k in self.tracked_row_images if k[0] == tk]:
                            self.tracked_row_images.pop(k_del, None)
                    else:
                        for wpk in ext_pks:
                            self.tracked_row_images.pop((tk, wpk), None)
            elif undo_inserted_in_tx:
                # Sol P0-1: validate every journal insertion unconditionally (even when prot_ops is empty!),
                # enforcing known table keys, exact PK arity & string elements, canonical string-or-null list images,
                # exact column width & PK projection (when cols_by_tkey is known or inferred from WAL),
                # WAL column value parity, row_count parity, exact operation counts, and distinct-leaf partition moves!
                before_pks: dict[tuple[str, tuple[str, ...]], int] = {}
                after_pks: dict[tuple[str, tuple[str, ...]], int] = {}
                before_imgs: dict[tuple[str, tuple[str, ...]], list[str | None]] = {}
                after_imgs: dict[tuple[str, tuple[str, ...]], list[str | None]] = {}
                journal_tables: set[str] = set()
                for jrow in undo_inserted_in_tx:
                    jrow_keys: set[tuple[str, tuple[str, ...]]] = set()
                    for img_col, target_map, img_store in (
                        ("before_images", before_pks, before_imgs),
                        ("after_images", after_pks, after_imgs),
                    ):
                        raw_imgs = jrow.get(img_col)
                        if isinstance(raw_imgs, str):
                            try:
                                raw_imgs = json.loads(raw_imgs)
                            except Exception as exc:
                                self._record_violation(
                                    "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                                    f"phantom_undo_journal.{img_col} is malformed JSON: {exc}",
                                )
                                continue
                        if not isinstance(raw_imgs, dict):
                            self._record_violation(
                                "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                                f"phantom_undo_journal.{img_col} is not a JSON object",
                            )
                            continue
                        for tk, pk_map in raw_imgs.items():
                            tks = str(tk)
                            expected_pk_cols = self.pk_cols_by_tkey.get(tks)
                            if expected_pk_cols is None:
                                self._record_violation(
                                    "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                                    f"phantom_undo_journal.{img_col} references unknown table key {tks!r}",
                                )
                                continue
                            expected_cols = self.cols_by_tkey.get(tks)
                            expected_pk_idxs = self.pk_indices_by_tkey.get(tks)
                            journal_tables.add(tks)
                            if not isinstance(pk_map, dict):
                                self._record_violation(
                                    "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                                    f"phantom_undo_journal.{img_col}[{tks!r}] is not a JSON object",
                                )
                                continue
                            for pk_json, img_val in pk_map.items():
                                try:
                                    parsed_pk = json.loads(pk_json)
                                    if (
                                        not isinstance(parsed_pk, list)
                                        or len(parsed_pk) != len(expected_pk_cols)
                                        or not all(isinstance(x, str) for x in parsed_pk)
                                    ):
                                        raise ValueError(
                                            f"expected JSON array of {len(expected_pk_cols)} string PK element(s)"
                                        )
                                    if (
                                        not isinstance(img_val, list)
                                        or len(img_val) < len(expected_pk_cols)
                                        or not all(x is None or isinstance(x, str) for x in img_val)
                                    ):
                                        raise ValueError(
                                            f"image value must be a JSON array of >= {len(expected_pk_cols)} string-or-null cell(s)"
                                        )
                                    if expected_cols is not None and len(img_val) != len(expected_cols):
                                        raise ValueError(
                                            f"image width {len(img_val)} != expected column count {len(expected_cols)}"
                                        )
                                    if expected_pk_idxs is not None:
                                        for pk_pos, col_idx in enumerate(expected_pk_idxs):
                                            if img_val[col_idx] != parsed_pk[pk_pos]:
                                                raise ValueError(
                                                    f"image PK slot[{col_idx}]={img_val[col_idx]!r} != journal key {parsed_pk[pk_pos]!r}"
                                                )
                                    key_pair = (tks, tuple(parsed_pk))
                                    target_map[key_pair] = target_map.get(key_pair, 0) + 1
                                    img_store[key_pair] = img_val
                                    jrow_keys.add(key_pair)
                                except Exception as exc:
                                    self._record_violation(
                                        "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                                        f"phantom_undo_journal.{img_col}[{tks!r}][{pk_json!r}] malformed: {exc}",
                                    )
                    # Check row_count parity with distinct (tkey, pk) entries in this journal row
                    try:
                        rc = int(jrow.get("row_count"))  # type: ignore[arg-type]
                    except (TypeError, ValueError):
                        rc = -1
                    if rc < 1 or rc != len(jrow_keys):
                        self._record_violation(
                            "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                            f"phantom_undo_journal row_count={rc} != distinct image keys ({len(jrow_keys)})",
                        )

                obs_counts: dict[tuple[str, tuple[str, ...]], list[int]] = {}  # [I, U, D]
                obs_ins_rels: dict[tuple[str, tuple[str, ...]], list[tuple[str, str]]] = {}
                obs_del_rels: dict[tuple[str, tuple[str, ...]], list[tuple[str, str]]] = {}
                obs_after_tuples: dict[tuple[str, tuple[str, ...]], dict[str, tuple[str, Any]]] = {}
                obs_before_tuples: dict[tuple[str, tuple[str, ...]], dict[str, tuple[str, Any]]] = {}
                for _lsn, sch, tbl, op, rest in prot_ops:
                    raw_rel = f"{sch}.{tbl}"
                    tk = self.rel_to_tkey.get((sch, tbl))
                    if tk is None or tk not in journal_tables:
                        self._record_violation(
                            "INV_P1_UNAUTHORIZED_PROTECTED_WRITE", commit_lsn, xid,
                            f"committed {op} on protected table {raw_rel} ({tk}) absent from co-committed phantom_undo_journal!",
                            {"table": raw_rel, "op": op},
                        )
                        continue
                    if op == "TRUNCATE":
                        self._record_violation(
                            "INV_P1_UNAUTHORIZED_PROTECTED_WRITE", commit_lsn, xid,
                            f"committed TRUNCATE on protected table {raw_rel}!",
                            {"table": raw_rel, "op": op},
                        )
                        continue
                    pk_cols = self.pk_cols_by_tkey.get(tk)
                    if pk_cols:
                        written_pks = self._extract_written_pks(op, rest, pk_cols)
                        old_raw, new_raw = self._extract_wal_tuples(op, rest)
                        if not written_pks:
                            self._record_violation(
                                "INV_P1_UNAUTHORIZED_PROTECTED_WRITE", commit_lsn, xid,
                                f"could not extract PK {pk_cols} for committed {op} on {raw_rel}",
                                {"table": raw_rel, "op": op},
                            )
                        elif op == "INSERT":
                            for wpk in written_pks:
                                obs_counts.setdefault((tk, wpk), [0, 0, 0])[0] += 1
                                obs_ins_rels.setdefault((tk, wpk), []).append((sch, tbl))
                                if new_raw is not None:
                                    obs_after_tuples[(tk, wpk)] = new_raw
                        elif op == "DELETE":
                            for wpk in written_pks:
                                obs_counts.setdefault((tk, wpk), [0, 0, 0])[2] += 1
                                obs_del_rels.setdefault((tk, wpk), []).append((sch, tbl))
                                if old_raw is not None:
                                    obs_before_tuples[(tk, wpk)] = old_raw
                        elif op == "UPDATE":
                            if len(written_pks) == 2:
                                # Sol P0-02: Contract Dim 7 requires PK moves to replay as physical DELETE(old) + INSERT(new),
                                # NEVER an in-place physical UPDATE changing PK!
                                self._record_violation(
                                    "INV_P1_PHYSICAL_PK_UPDATE_FORBIDDEN", commit_lsn, xid,
                                    f"physical in-place PK UPDATE on {raw_rel} ({written_pks[0]!r} -> {written_pks[1]!r}) "
                                    "violates replay contract (PK moves must replay as DELETE + INSERT)",
                                    {"table": raw_rel, "old_pk": list(written_pks[0]), "new_pk": list(written_pks[1])},
                                )
                            else:
                                obs_counts.setdefault((tk, written_pks[0]), [0, 0, 0])[1] += 1
                                if old_raw is not None:
                                    obs_before_tuples[(tk, written_pks[0])] = old_raw
                                if new_raw is not None:
                                    obs_after_tuples[(tk, written_pks[0])] = new_raw

                all_keys = set(obs_counts.keys()) | set(before_pks.keys()) | set(after_pks.keys())
                for kp in sorted(all_keys):
                    tk, wpk = kp
                    if not self.pk_cols_by_tkey.get(tk):
                        continue
                    ci, cu, cd = obs_counts.get(kp, [0, 0, 0])
                    nb = before_pks.get(kp, 0)
                    na = after_pks.get(kp, 0)
                    if nb == 0 and na == 0:
                        self._record_violation(
                            "INV_P1_UNAUTHORIZED_PROTECTED_WRITE", commit_lsn, xid,
                            f"committed WAL writes (I={ci},U={cu},D={cd}) on {tk} pk={wpk!r} absent from co-committed phantom_undo_journal!",
                            {"tkey": tk, "pk": list(wpk), "counts": [ci, cu, cd]},
                        )
                    elif nb > 1 or na > 1:
                        self._record_violation(
                            "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                            f"duplicate journal multiplicity (before={nb}, after={na}) for {tk} pk={wpk!r} in single tx",
                            {"tkey": tk, "pk": list(wpk), "before": nb, "after": na},
                        )
                    elif na == 1 and nb == 0:
                        if (ci, cu, cd) != (1, 0, 0):
                            self._record_violation(
                                "INV_P1_UNAUTHORIZED_PROTECTED_WRITE", commit_lsn, xid,
                                f"journal records INSERT for {tk} pk={wpk!r} but WAL committed (I={ci},U={cu},D={cd})",
                                {"tkey": tk, "pk": list(wpk), "expected": "I", "counts": [ci, cu, cd]},
                            )
                        elif kp not in after_imgs or kp not in obs_after_tuples:
                            self._record_violation(
                                "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                                f"INSERT journal/WAL tuple missing for {tk} pk={wpk!r}",
                            )
                        else:
                            if self._verify_image_against_wal(
                                commit_lsn=commit_lsn, xid=xid, tkey=tk, wpk=wpk,
                                which="after_images", img=after_imgs[kp],
                                wal_tuple=obs_after_tuples[kp], full_tuple=True,
                            ):
                                self.tracked_row_images[kp] = list(after_imgs[kp])
                    elif nb == 1 and na == 0:
                        if (ci, cu, cd) != (0, 0, 1):
                            self._record_violation(
                                "INV_P1_UNAUTHORIZED_PROTECTED_WRITE", commit_lsn, xid,
                                f"journal records DELETE for {tk} pk={wpk!r} but WAL committed (I={ci},U={cu},D={cd})",
                                {"tkey": tk, "pk": list(wpk), "expected": "D", "counts": [ci, cu, cd]},
                            )
                        elif kp not in before_imgs or kp not in obs_before_tuples:
                            self._record_violation(
                                "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                                f"DELETE journal/WAL old-key missing for {tk} pk={wpk!r}",
                            )
                        else:
                            self._verify_image_against_wal(
                                commit_lsn=commit_lsn, xid=xid, tkey=tk, wpk=wpk,
                                which="before_images", img=before_imgs[kp],
                                wal_tuple=obs_before_tuples[kp], full_tuple=False,
                                fallback_img=self.tracked_row_images.get(kp),
                            )
                            self.tracked_row_images.pop(kp, None)
                    else:
                        # Journal records UPDATE: ordinary UPDATE (0,1,0), OR cross-partition move (1,0,1)
                        # ONLY when table is partitioned AND DELETE/INSERT hit two distinct verified PHYSICAL leaves (Sol P0-03)!
                        phys_leaves = self.physical_leaves_by_tkey.get(tk)
                        is_part_move = (
                            (ci, cu, cd) == (1, 0, 1)
                            and self.allow_partitioned_by_tkey.get(tk, False)
                            and phys_leaves is not None
                            and len(obs_del_rels.get(kp, ())) == 1
                            and len(obs_ins_rels.get(kp, ())) == 1
                            and obs_del_rels[kp][0] in phys_leaves
                            and obs_ins_rels[kp][0] in phys_leaves
                            and obs_del_rels[kp][0] != obs_ins_rels[kp][0]
                        )
                        if (ci, cu, cd) != (0, 1, 0) and not is_part_move:
                            self._record_violation(
                                "INV_P1_UNAUTHORIZED_PROTECTED_WRITE", commit_lsn, xid,
                                f"journal records UPDATE for {tk} pk={wpk!r} but WAL committed (I={ci},U={cu},D={cd})",
                                {"tkey": tk, "pk": list(wpk), "expected": "U", "counts": [ci, cu, cd]},
                            )
                        else:
                            prior_img = self.tracked_row_images.get(kp)
                            before_ok = False
                            if kp not in before_imgs:
                                self._record_violation(
                                    "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                                    f"UPDATE journal missing before_images for {tk} pk={wpk!r}",
                                )
                            elif kp in obs_before_tuples:
                                before_ok = self._verify_image_against_wal(
                                    commit_lsn=commit_lsn, xid=xid, tkey=tk, wpk=wpk,
                                    which="before_images", img=before_imgs[kp],
                                    wal_tuple=obs_before_tuples[kp], full_tuple=False,
                                    fallback_img=prior_img,
                                )
                            elif prior_img is not None and before_imgs[kp] == prior_img:
                                before_ok = True
                            else:
                                self._record_violation(
                                    "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                                    f"UPDATE journal before_images for {tk} pk={wpk!r} uncertified: "
                                    "WAL omitted old-key and no matching prior committed row state exists",
                                )

                            if kp not in after_imgs or kp not in obs_after_tuples:
                                self._record_violation(
                                    "INV_P2_BAD_JOURNAL", commit_lsn, xid,
                                    f"UPDATE journal/WAL new-tuple missing for {tk} pk={wpk!r}",
                                )
                            else:
                                after_fb = before_imgs[kp] if before_ok else prior_img
                                if self._verify_image_against_wal(
                                    commit_lsn=commit_lsn, xid=xid, tkey=tk, wpk=wpk,
                                    which="after_images", img=after_imgs[kp],
                                    wal_tuple=obs_after_tuples[kp], full_tuple=True,
                                    fallback_img=after_fb,
                                ):
                                    self.tracked_row_images[kp] = list(after_imgs[kp])

        # INV_P2: 1:1 bijection between EXECUTED phantom_apply/phantom_undo actions and phantom_undo_journal
        exec_phantom: dict[str, tuple[int, str]] = {}
        for a in self.actions.values():
            if str(a.get("verb")) in ("phantom_apply", "phantom_undo") and str(a.get("status")) == "EXECUTED":
                exec_phantom[str(a["action_uid"])] = (int(a.get("claim_generation") or 0), str(a.get("external_ref") or ""))
        journal_map = {
            uid: (int(r.get("claim_generation") or 0), str(r.get("provider_ref") or ""))
            for uid, r in self.phantom_undo_journal.items()
        }
        if exec_phantom != journal_map:
            self._record_violation(
                "INV_P2_PHANTOM_UNDO_BIJECTION", commit_lsn, xid,
                f"EXECUTED phantom actions {exec_phantom!r} != phantom_undo_journal {journal_map!r}",
                {"executed_actions": exec_phantom, "undo_journal": journal_map},
            )

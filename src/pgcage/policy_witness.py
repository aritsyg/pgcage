"""Advisory exact semantic migration witness (`pgcage.policy_witness/v1`).

Compares what two revisions of one table-bound outbox verb admit, and what they approve without a
human, as sets — and when the sets differ, names one concrete request that tells them apart.

The exact fragment
------------------
A verb is inside the fragment when its admission is a product of independent factors:

* one factor per guarded row column: a conjunction of `eq / ne / lt / lte / gt / gte / in / not_in /
  is_null / not_null` predicates on an ordinary (non-key, non-tenant) `smallint`, `integer` or
  `bigint` column, and
* one factor for the amount: a required, non-default integer `amount_arg`, bounded by the arg's
  `[min, max]`, by `max_single`, and for automatic approval by `auto_max`.

Each column factor is a sorted list of disjoint closed integer intervals clipped to the column's
PostgreSQL type bounds, plus an explicit `allow_null` bit: NULL is a member in its own right, because
the compiled guards admit it only under `is_null` or when the column is unguarded and nullable.

For products, `A ⊆ B` holds exactly when `A` is empty or every factor of `A` is inside the matching
factor of `B`. Building the factors sorts each predicate's literals once, so the whole comparison is
`O(k log k)` in the number of literals `k`.

What it is not
--------------
* **Advisory only.** Nothing here is consulted by `migrator.diff_specs` or by the loosening gate in
  `plan_spec_migration`. Work admitted before a revision is re-checked against the *current* row
  guards when it is decided or claimed, so a revision whose fresh admission is empty can still
  release in-flight work. That is why a widened guard stays `LOOSENING` whatever this report says.
* **A domain witness.** A witness row satisfies the column types and NOT NULL constraints. CHECK
  constraints, foreign keys, triggers or RLS on the real table may make it unreachable; replaying it
  on a fixture (`replay_witness`) is what promotes it to a live observation.
* **Never a guess.** Anything outside the fragment is reported `UNSUPPORTED` with the reason. That
  includes an edit to a gate the comparison holds fixed (TTL, retry budget, projection requirement,
  subject, delegation, a cage-level setting): the admission sets may be equal while the policy is not,
  so such a revision is never reported `EXACT_EQUAL`.

Factor keys are namespaced: a row column is `("col", name)`, the amount argument is `("arg", name)`.
A table column that shares its name with the verb's `amount_arg` (`invoices.amount_cents` guarded by
`[verbs.refund.require]` next to `amount_arg = "amount_cents"`) is therefore still its own factor.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

import psycopg
from psycopg.rows import tuple_row

from .spec import FORMAT_REGEXES, ArgSpec, CageSpec, PredicateSpec, VerbSpec

FORMAT = "pgcage.policy_witness/v1"

INT_TYPE_BOUNDS: dict[str, tuple[int, int]] = {
    "smallint": (-(1 << 15), (1 << 15) - 1),
    "integer": (-(1 << 31), (1 << 31) - 1),
    "bigint": (-(1 << 63), (1 << 63) - 1),
}

ADVISORY_NOTE = (
    "Advisory evidence. It never changes migration authorization: the fieldwise classifier and "
    "--allow-loosening decide, because decide/claim re-check current row guards for work admitted "
    "under the previous revision."
)

Interval = tuple[int, int]
FactorKey = tuple[str, str]  # ("col", <column name>) or ("arg", <amount argument name>)
# Keys a witness object always carries. The amount is repeated under its argument name for
# readability only when that name is not one of these.
WITNESS_META_KEYS = frozenset({"set", "subject_row_values", "args", "amount", "old_status", "new_status",
                               "direction", "evidence", "args_complete", "synthesized_args",
                               "missing_required_args"})
SAVEPOINT_NAME = "pgcage_witness_replay"


class Unsupported(Exception):
    """The verb, or the edit, is outside the exact fragment. The message is the reason."""


def _normalize(intervals: Iterable[Interval]) -> tuple[Interval, ...]:
    """Sort, drop empties, and merge overlapping or adjacent closed integer intervals."""
    out: list[list[int]] = []
    for lo, hi in sorted(iv for iv in intervals if iv[0] <= iv[1]):
        if out and lo <= out[-1][1] + 1:
            if hi > out[-1][1]:
                out[-1][1] = hi
        else:
            out.append([lo, hi])
    return tuple((lo, hi) for lo, hi in out)


@dataclass(frozen=True)
class IntDomain:
    """A set of integers (sorted disjoint closed intervals) that may also contain NULL."""

    intervals: tuple[Interval, ...] = ()
    allow_null: bool = False

    @classmethod
    def of(cls, intervals: Iterable[Interval], allow_null: bool = False) -> "IntDomain":
        return cls(_normalize(intervals), bool(allow_null))

    @property
    def is_empty(self) -> bool:
        return not self.intervals and not self.allow_null

    def contains(self, value: int | None) -> bool:
        if value is None:
            return self.allow_null
        lo_i, hi_i = 0, len(self.intervals) - 1
        while lo_i <= hi_i:  # binary search over the sorted intervals
            mid = (lo_i + hi_i) // 2
            lo, hi = self.intervals[mid]
            if value < lo:
                hi_i = mid - 1
            elif value > hi:
                lo_i = mid + 1
            else:
                return True
        return False

    def intersect(self, other: "IntDomain") -> "IntDomain":
        out: list[Interval] = []
        i = j = 0
        a, b = self.intervals, other.intervals
        while i < len(a) and j < len(b):
            lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
            if lo <= hi:
                out.append((lo, hi))
            if a[i][1] < b[j][1]:
                i += 1
            else:
                j += 1
        return IntDomain(tuple(out), self.allow_null and other.allow_null)

    def subtract(self, other: "IntDomain") -> "IntDomain":
        """Members of `self` that are not members of `other`."""
        out: list[Interval] = []
        j = 0
        b = other.intervals
        for lo, hi in self.intervals:
            cur = lo
            while j < len(b) and b[j][1] < cur:
                j += 1
            k = j
            while k < len(b) and b[k][0] <= hi:
                if b[k][0] > cur:
                    out.append((cur, b[k][0] - 1))
                cur = max(cur, b[k][1] + 1)
                k += 1
            if cur <= hi:
                out.append((cur, hi))
        return IntDomain(tuple(out), self.allow_null and not other.allow_null)

    def issubset(self, other: "IntDomain") -> bool:
        return self.subtract(other).is_empty

    def nearest_zero(self) -> int | None:
        """The member closest to zero (ties go to the non-negative one); NULL only if no integer is a member.

        Callers check `is_empty` first: an empty domain has no member to return.
        """
        best: int | None = None
        for lo, hi in self.intervals:
            cand = 0 if lo <= 0 <= hi else (lo if lo > 0 else hi)
            if best is None or (abs(cand), cand < 0) < (abs(best), best < 0):
                best = cand
        return best

    def to_json(self) -> dict[str, Any]:
        return {"intervals": [[lo, hi] for lo, hi in self.intervals], "allow_null": self.allow_null}


EMPTY = IntDomain()


def predicate_domain(pred: PredicateSpec, lo: int, hi: int) -> IntDomain:
    """The members of `[lo, hi] ∪ {NULL}` that one compiled predicate admits.

    Mirrors the compiled guard exactly: every comparison, `IN` and `NOT IN` is written as
    `value IS NOT NULL AND ...`, so NULL is admitted by `is_null` and by nothing else.
    """
    op = pred.op
    if op == "is_null":
        return IntDomain((), True)
    if op == "not_null":
        return IntDomain(((lo, hi),), False)
    literals = pred.values if op in ("in", "not_in") else (pred.value,)
    for v in literals:
        if isinstance(v, bool) or not isinstance(v, int):
            raise Unsupported(f"predicate on {pred.column!r} compares against a non-integer literal {v!r}")
        if not (lo <= v <= hi):
            # The compiled guard casts the literal to the column type and would raise 22003 at run time.
            raise Unsupported(f"literal {v} on {pred.column!r} is outside the column type range [{lo}, {hi}]")
    if op == "in":
        return IntDomain.of((v, v) for v in literals)
    if op == "not_in":
        return IntDomain(((lo, hi),), False).subtract(IntDomain.of((v, v) for v in literals))
    v = pred.value
    if op == "eq":
        return IntDomain(((v, v),), False)
    if op == "ne":
        return IntDomain.of([(lo, v - 1), (v + 1, hi)])
    if op == "lt":
        return IntDomain.of([(lo, v - 1)])
    if op == "lte":
        return IntDomain.of([(lo, v)])
    if op == "gt":
        return IntDomain.of([(v + 1, hi)])
    if op == "gte":
        return IntDomain.of([(v, hi)])
    raise Unsupported(f"unsupported predicate operator {op!r}")


def column_domain(preds: Iterable[PredicateSpec], col_type: str, nullable: bool) -> IntDomain:
    """Admissible values of one column under a conjunction of predicates (no predicate = whole type)."""
    if col_type not in INT_TYPE_BOUNDS:
        raise Unsupported(f"column type {col_type!r} is not smallint/integer/bigint")
    lo, hi = INT_TYPE_BOUNDS[col_type]
    dom = IntDomain(((lo, hi),), bool(nullable))
    for pred in preds:
        dom = dom.intersect(predicate_domain(pred, lo, hi))
    return dom


@dataclass(frozen=True)
class VerbFragment:
    """One verb revision reduced to its independent factors."""

    verb: str
    amount_arg: str
    arg_range: Interval
    max_single: int
    approval_mode: str
    auto_max: int
    predicates: tuple[PredicateSpec, ...]
    col_types: dict[str, str]
    nullable: dict[str, bool]

    def column(self, col: str) -> IntDomain:
        return column_domain((p for p in self.predicates if p.column == col), self.col_types[col], self.nullable[col])

    @property
    def amount(self) -> IntDomain:
        """Amounts a fresh request may carry."""
        return IntDomain.of([(self.arg_range[0], min(self.arg_range[1], self.max_single))])

    @property
    def auto_amount(self) -> IntDomain:
        """Amounts approved at admission with no human."""
        if self.approval_mode == "human":
            return EMPTY
        cap = self.max_single if self.approval_mode == "auto" else min(self.max_single, self.auto_max)
        return IntDomain.of([(self.arg_range[0], min(self.arg_range[1], cap))])

    def predict(self, row: Mapping[str, int | None], amount: int) -> str:
        """Outcome of a fresh submit, in the compiled evaluation order.

        `22023` = the amount is rejected (arg range or `max_single`), `P0404` = a row guard refuses,
        otherwise the initial status. Budgets, grants and other gates are held fixed and ample.
        """
        if not (self.arg_range[0] <= amount <= self.arg_range[1]) or amount > self.max_single:
            return "22023"
        for col in self.col_types:
            if not self.column(col).contains(row.get(col)):
                return "P0404"
        return "APPROVED" if self.auto_amount.contains(amount) else "AWAITING_APPROVAL"


def _table_facts(table_info: Mapping[str, Any] | None, tkey: str) -> tuple[dict[str, str], frozenset[str]]:
    if table_info is None or tkey not in table_info:
        raise Unsupported("column types were not observed (no catalog introspection for this table)")
    ti = table_info[tkey]
    return dict(ti.col_types), frozenset(ti.not_null)


def extract_fragment(spec: CageSpec, vname: str, table_info: Mapping[str, Any] | None,
                     columns: Iterable[str] = ()) -> VerbFragment:
    """Reduce one verb to its factors, or raise `Unsupported` with the reason it is outside the fragment.

    `columns` adds unguarded columns (guarded by the other revision) so both sides share one index set.
    """
    v: VerbSpec = spec.verbs[vname]
    if v.kind != "outbox":
        raise Unsupported("hold verbs are outside the fragment (active-hold state is not a product factor)")
    if v.table_key is None:
        raise Unsupported("tableless verb: there is no bound row to guard")
    if v.amount_arg is None:
        raise Unsupported("count-only pool: the verb has no integer amount argument")
    arg = v.args[v.amount_arg]
    if arg.has_default:
        raise Unsupported(f"amount argument {v.amount_arg!r} has a default (must be required)")
    if v.balance is not None:
        raise Unsupported("balance guard (ceiling/floor) couples the amount to the row and to pending work")
    if v.blocked_by:
        raise Unsupported("hold interlock (blocked_by) depends on ledger state")
    pool = spec.pools[v.pool]
    if pool.override_max is not None and pool.override_max < min(int(arg.max_val), v.max_single):
        # Admission clamps the pool cap to override_max (no tenant override lifts it), so an amount above it
        # is refused with P0402 however ample the budget: the ample-budget model would predict APPROVED.
        raise Unsupported(f"pool {v.pool!r} override_max ({pool.override_max}) is below the verb's largest amount "
                          f"({min(int(arg.max_val), v.max_single)}): submit_v1 refuses the rest with P0402")
    tbl = spec.tables[v.table_key]
    col_types, not_null = _table_facts(table_info, v.table_key)
    wanted = sorted({p.column for p in v.require} | set(columns))
    types: dict[str, str] = {}
    nullable: dict[str, bool] = {}
    for col in wanted:
        if col in tbl.key_columns or col == tbl.tenant_column:
            raise Unsupported(f"predicate on key or tenant column {col!r} (the common key domain is held fixed)")
        ctype = col_types.get(col)
        if ctype is None:
            raise Unsupported(f"type of column {col!r} was not observed")
        enum_cols = getattr(table_info[v.table_key], "enum_cols", None) or {}
        if col in enum_cols or ctype not in INT_TYPE_BOUNDS:
            shown = "enum" if col in enum_cols else ctype
            raise Unsupported(f"predicate on non-integer column {col!r} ({shown})")
        types[col] = ctype
        nullable[col] = col not in not_null
    frag = VerbFragment(
        verb=vname, amount_arg=v.amount_arg, arg_range=(int(arg.min_val), int(arg.max_val)),
        max_single=v.max_single, approval_mode=v.approval_mode, auto_max=v.auto_max,
        predicates=tuple(v.require), col_types=types, nullable=nullable,
    )
    for col in wanted:  # surfaces out-of-range or non-integer literals as Unsupported
        frag.column(col)
    return frag


# Gates this comparison holds fixed. An edit to any of them is outside the exact fragment: it changes
# what the cage enforces without changing the two admission sets compared here.
_FIXED_CAGE_ATTRS = ("role_prefix", "tenancy", "tenant_type", "require_on_behalf_of", "compat_v04",
                     "allow_global_approver", "delegation")
_FIXED_VERB_ATTRS = ("kind", "pool", "table_key", "amount_arg", "subject_mode", "subject_arg",
                     "ttl_seconds", "max_attempts", "requires_projection", "projection")
_FIXED_TABLE_ATTRS = ("schema", "table", "owner", "tenant_column", "key_columns", "global_read_only", "journal")


def _held_fixed(old: CageSpec, new: CageSpec, vname: str) -> None:
    """Refuse edits that move a gate this comparison holds fixed."""
    for attr in _FIXED_CAGE_ATTRS:
        if getattr(old, attr) != getattr(new, attr):
            raise Unsupported(f"cage-level setting {attr!r} changed")
    ov, nv = old.verbs[vname], new.verbs[vname]
    for attr in _FIXED_VERB_ATTRS:
        if getattr(ov, attr) != getattr(nv, attr):
            raise Unsupported(f"verb {attr} changed ({getattr(ov, attr)!r} -> {getattr(nv, attr)!r})")
    if old.pools[ov.pool] != new.pools[nv.pool]:
        raise Unsupported(f"pool {ov.pool!r} changed: the budget gate is not held fixed")
    if ov.table_key is not None:
        ot, nt = old.tables[ov.table_key], new.tables[nv.table_key]
        for attr in _FIXED_TABLE_ATTRS:
            if getattr(ot, attr) != getattr(nt, attr):
                raise Unsupported(f"table binding {attr} changed")
    other_old = {k: a for k, a in ov.args.items() if k != ov.amount_arg}
    other_new = {k: a for k, a in nv.args.items() if k != nv.amount_arg}
    if other_old != other_new:
        raise Unsupported("non-amount arguments changed (an additional interacting edit)")


def _catalog_drift(old: CageSpec, new: CageSpec, vname: str,
                   old_table_info: Mapping[str, Any] | None, new_table_info: Mapping[str, Any] | None) -> str | None:
    """Why the two catalogs disagree about a column this verb's admission depends on, or None.

    Two kinds of column matter. The bound key and tenant columns define the subject domain: a subject
    JSON value that names a row under one type may be invalid, or name another row, under a different
    one. The guarded columns define the row factors. Both are compared by observed type; guarded
    columns also by nullability and by whether they are an enum.

    Only two OBSERVED catalogs can disagree: with either side missing there is nothing to compare, and
    the caller's own "not observed" handling applies.
    """
    ov, nv = old.verbs[vname], new.verbs[vname]
    if ov.table_key is None or nv.table_key is None or old_table_info is None or new_table_info is None:
        return None
    if ov.table_key not in old_table_info or nv.table_key not in new_table_info:
        return None
    o, n = old_table_info[ov.table_key], new_table_info[nv.table_key]
    if o is n:
        return None
    tbl = old.tables[ov.table_key]
    for col in tbl.key_columns:
        if o.col_types.get(col) != n.col_types.get(col):
            return (f"type of bound key column {col!r} differs between the two catalogs "
                    f"({o.col_types.get(col)} -> {n.col_types.get(col)}): there is no common subject domain")
    if tbl.tenant_column and o.col_types.get(tbl.tenant_column) != n.col_types.get(tbl.tenant_column):
        col = tbl.tenant_column
        return (f"type of bound tenant column {col!r} differs between the two catalogs "
                f"({o.col_types.get(col)} -> {n.col_types.get(col)}): there is no common subject domain")
    o_enum, n_enum = getattr(o, "enum_cols", None) or {}, getattr(n, "enum_cols", None) or {}
    for col in sorted({p.column for p in ov.require} | {p.column for p in nv.require}):
        if (o.col_types.get(col) != n.col_types.get(col) or (col in o.not_null) != (col in n.not_null)
                or (col in o_enum) != (col in n_enum)):
            return "a guarded column's type or nullability differs between the two catalogs"
    return None


# One valid value per argument type, for required arguments the comparison holds fixed. They are part
# of what makes a witness replayable: `submit_v1` validates every argument before it reaches a guard.
# For a format, the SHORTEST value its pattern accepts, so it fits whatever `max_len` the spec allows.
_REPRESENTATIVE_FORMATS = {"slug": "a", "e164": "+1000000", "ascii_token": "a"}


def _representative_arg(arg: ArgSpec) -> tuple[bool, Any]:
    """`(True, value)` with a value the compiled argument check accepts, or `(False, None)`."""
    if arg.type == "int" and arg.min_val is not None:
        return True, int(arg.min_val)
    if arg.type == "enum" and arg.values:  # the shortest label: the request-size check must not rule a member out
        return True, min(arg.values, key=lambda v: len(json.dumps(v, ensure_ascii=False).encode()))
    if arg.type == "bool":
        return True, False
    if arg.type == "uuid":
        return True, "00000000-0000-4000-8000-000000000000"
    if arg.type == "text" and (arg.max_len or 0) >= 1:
        return True, "x"
    if arg.type == "format":
        value = _REPRESENTATIVE_FORMATS.get(arg.fmt or "")
        pattern = FORMAT_REGEXES.get(arg.fmt or "")
        if value is not None and pattern is not None and pattern.fullmatch(value) and len(value) <= (arg.max_len or 0):
            return True, value
    return False, None


def _inclusion(a: dict[FactorKey, IntDomain], b: dict[FactorKey, IntDomain],
               amount_key: FactorKey) -> tuple[bool, dict[FactorKey, Any] | None]:
    """Exact `Π a ⊆ Π b`. On failure, return the tuple of `Π a \\ Π b` nearest to zero in every factor."""
    if a.keys() != b.keys():
        raise Unsupported("the two revisions do not share one factor index set")
    if any(d.is_empty for d in a.values()):
        return True, None
    order = sorted(k for k in a if k != amount_key) + [amount_key]
    failing = next((k for k in order if not a[k].issubset(b[k])), None)
    if failing is None:
        return True, None
    point: dict[FactorKey, Any] = {}
    for k in order:
        if k == failing:
            point[k] = a[k].subtract(b[k]).nearest_zero()
        else:
            shared = a[k].intersect(b[k])
            point[k] = (shared if not shared.is_empty else a[k]).nearest_zero()
    return False, point


def _relation(old_in_new: bool, new_in_old: bool) -> str:
    if old_in_new and new_in_old:
        return "EQUAL"
    if new_in_old:
        return "TIGHTENED"
    if old_in_new:
        return "LOOSENED"
    return "INCOMPARABLE"


def compare_verb(old: CageSpec, new: CageSpec, vname: str,
                 old_table_info: Mapping[str, Any] | None, new_table_info: Mapping[str, Any] | None) -> dict[str, Any]:
    """Exact comparison of one verb across two revisions, or an `UNSUPPORTED` entry naming the reason."""
    entry: dict[str, Any] = {"verb": vname}
    if vname not in old.verbs or vname not in new.verbs:
        side = "new" if vname in new.verbs else "old"
        return {**entry, "status": "UNSUPPORTED", "reason": f"verb exists only in the {side} spec"}
    try:
        _held_fixed(old, new, vname)
        # The comparison is exact only over ONE subject domain and ONE set of column types. When the two
        # catalogs disagree about a bound key / tenant column, or about a guarded column, there is no
        # such common domain: an inspector-visible edit could otherwise still come out EXACT_EQUAL.
        drift = _catalog_drift(old, new, vname, old_table_info, new_table_info)
        if drift is not None:
            raise Unsupported(drift)
        cols = {p.column for p in old.verbs[vname].require} | {p.column for p in new.verbs[vname].require}
        fo = extract_fragment(old, vname, old_table_info, cols)
        fn = extract_fragment(new, vname, new_table_info, cols)
        if fo.col_types != fn.col_types or fo.nullable != fn.nullable:
            raise Unsupported("a guarded column's type or nullability differs between the two catalogs")
        # A format whose shortest valid value does not fit `max_len` admits nothing: neither revision admits
        # any request, so there is no difference to witness (`_held_fixed` proved both sides share it).
        for aname, arg in sorted(new.verbs[vname].args.items()):
            if aname != fo.amount_arg and not arg.has_default and arg.type == "format" and not _representative_arg(arg)[0]:
                raise Unsupported(f"required argument {aname!r} admits no value: the shortest {arg.fmt} does not fit "
                                  f"max_len = {arg.max_len}, so neither revision admits any request")
    except Unsupported as exc:
        return {**entry, "status": "UNSUPPORTED", "reason": str(exc)}

    akey = fo.amount_arg
    arg_key: FactorKey = ("arg", akey)
    # How the amount factor is labelled in the JSON `factors` view. Columns keep their bare names; the
    # amount uses its argument name unless a guarded column already has it, then `arg:<name>`.
    amount_label = akey
    while amount_label in fo.col_types:
        amount_label = f"arg:{amount_label}"
    tbl = new.tables[new.verbs[vname].table_key]  # type: ignore[index]
    entry.update({
        "status": "EXACT", "reason": None, "table": tbl.rel_key, "amount_arg": akey,
        "amount_factor": amount_label,
        "column_types": dict(sorted(fo.col_types.items())),
        "nullable": dict(sorted(fo.nullable.items())),
    })

    def factors(frag: VerbFragment, amount: IntDomain) -> dict[FactorKey, IntDomain]:
        # One factor per guarded column and one for the amount argument, in separate namespaces: a
        # column named like the amount argument must stay a factor of its own. Merging both into one
        # name-keyed dict let the argument overwrite the column, and a loosened row guard on that
        # column then compared EQUAL.
        out: dict[FactorKey, IntDomain] = {("col", c): frag.column(c) for c in frag.col_types}
        out[arg_key] = amount
        return out

    def factors_json(f: dict[FactorKey, IntDomain]) -> dict[str, Any]:
        named = {(amount_label if kind == "arg" else name): d.to_json() for (kind, name), d in f.items()}
        return dict(sorted(named.items()))

    # Required arguments other than the amount. `_held_fixed` proved they are identical on both sides,
    # so they are no factor - but `submit_v1` validates them before any guard, and a request without
    # them is refused (22023) whatever the witness predicts. Each gets one representative valid value;
    # one that cannot be synthesized is named, and the witness says it is incomplete.
    fixed_args: dict[str, Any] = {}
    missing_args: list[str] = []
    for aname, arg in sorted(new.verbs[vname].args.items()):
        if aname == akey or arg.has_default:
            continue
        ok, value = _representative_arg(arg)
        if ok:
            fixed_args[aname] = value
        else:
            missing_args.append(aname)

    # `submit_v1` refuses a request whose `jsonb::text` exceeds REQUEST_MAX_OCTETS before any guard. Measured
    # with the shortest subject that is always valid (36 characters per key covers a uuid) and the widest
    # amount: when even that does not fit, no witness of this verb can be replayed.
    request = {"subject": {c: "0" * 36 for c in tbl.requester_key_columns}, "args": {**fixed_args, akey: -2**63}}
    if len(json.dumps(request, ensure_ascii=False).encode()) > REQUEST_MAX_OCTETS:
        return {"verb": vname, "status": "UNSUPPORTED",
                "reason": f"the required arguments, amount and subject exceed the {REQUEST_MAX_OCTETS}-byte request "
                          "envelope submit_v1 enforces before any guard: no request reaches the row predicate"}

    def witness(point: dict[FactorKey, Any], which: str) -> dict[str, Any]:
        row = {c: point[("col", c)] for c in sorted(fo.col_types)}
        amt = point[arg_key]
        o_st, n_st = fo.predict(row, amt), fn.predict(row, amt)
        out = {
            "set": which, "subject_row_values": row, "args": {**fixed_args, akey: amt}, "amount": amt,
            "old_status": o_st, "new_status": n_st, "direction": f"{o_st} -> {n_st}",
            "evidence": "POLICY_WITNESS",
            # True: `args` is a complete request; replaying it reaches the predicted outcome.
            "args_complete": not missing_args,
            "synthesized_args": sorted(fixed_args),
            "missing_required_args": list(missing_args),
        }
        if akey not in WITNESS_META_KEYS:  # an argument called `old_status` must not replace the verdict
            out[akey] = amt
        return out

    for name, a_old, a_new in (
        ("fresh_admission", fo.amount, fn.amount),
        ("auto_approval", fo.auto_amount, fn.auto_amount),
    ):
        f_old, f_new = factors(fo, a_old), factors(fn, a_new)
        o_in_n, w_on = _inclusion(f_old, f_new, arg_key)
        n_in_o, w_no = _inclusion(f_new, f_old, arg_key)
        section: dict[str, Any] = {
            "old_subset_new": o_in_n, "new_subset_old": n_in_o, "relation": _relation(o_in_n, n_in_o),
            "old_empty": any(d.is_empty for d in f_old.values()),
            "new_empty": any(d.is_empty for d in f_new.values()),
            "factors": {"old": factors_json(f_old), "new": factors_json(f_new)},
            "witnesses": [],
        }
        if w_no is not None:
            section["witnesses"].append(witness(w_no, "new_only"))
        if w_on is not None:
            section["witnesses"].append(witness(w_on, "old_only"))
        entry[name] = section
    changed = any(entry[s]["relation"] != "EQUAL" for s in ("fresh_admission", "auto_approval"))
    if not changed:
        entry["status"] = "EXACT_EQUAL"
    return entry


def witness_migration(old: CageSpec, new: CageSpec, *,
                      old_table_info: Mapping[str, Any] | None = None,
                      new_table_info: Mapping[str, Any] | None = None,
                      only_changed: bool = True) -> dict[str, Any]:
    """Build the advisory `pgcage.policy_witness/v1` report for a spec revision.

    With `only_changed`, a verb is left out only when NOTHING it depends on moved: its canonical spec
    and pool are identical on both sides, no gate held fixed changed, and - when both catalogs were
    supplied - the two catalogs agree on its bound key / tenant columns and on its guarded columns.
    """
    verbs: list[dict[str, Any]] = []
    for vname in sorted(set(old.verbs) | set(new.verbs)):
        if only_changed and vname in old.verbs and vname in new.verbs \
                and old.verbs[vname].to_canonical() == new.verbs[vname].to_canonical() \
                and old.pools.get(old.verbs[vname].pool) == new.pools.get(new.verbs[vname].pool):
            # The verb's own text is unchanged - but a gate held fixed may have moved under it (the
            # table's key, a cage-level setting, delegation). Then its admission DID change, and it is
            # listed as UNSUPPORTED with the reason instead of vanishing behind "No verb changed."
            try:
                _held_fixed(old, new, vname)
            except Unsupported as exc:
                verbs.append({"verb": vname, "status": "UNSUPPORTED", "reason": str(exc)})
                continue
            # Likewise the CATALOG may have moved under an unchanged verb: a guarded column altered from
            # `smallint NOT NULL` to a nullable `integer`, a key column retyped. `compare_verb` reports
            # that as UNSUPPORTED; skipping the verb here used to print "No verb changed." instead.
            if _catalog_drift(old, new, vname, old_table_info, new_table_info) is None:
                continue
        verbs.append(compare_verb(old, new, vname, old_table_info, new_table_info))
    n_wit = sum(len(v[s]["witnesses"]) for v in verbs if v["status"].startswith("EXACT")
                for s in ("fresh_admission", "auto_approval"))
    return {
        "format": FORMAT,
        "advisory": True,
        "note": ADVISORY_NOTE,
        "old_spec_sha256": old.spec_sha256,
        "new_spec_sha256": new.spec_sha256,
        "verbs": verbs,
        "summary": {
            "compared": len(verbs),
            "exact": sum(1 for v in verbs if v["status"].startswith("EXACT")),
            "unsupported": sum(1 for v in verbs if v["status"] == "UNSUPPORTED"),
            "witnesses": n_wit,
        },
    }


_STATUS_WORDS = {
    "P0404": "refused by a row guard (P0404)",
    "22023": "refused: amount out of range (22023)",
    "APPROVED": "approved with no human (APPROVED)",
    "AWAITING_APPROVAL": "waits for a human (AWAITING_APPROVAL)",
}


def witness_amount(w: Mapping[str, Any], amount_arg: str) -> Any:
    """The amount a witness carries (`args` is authoritative; older reports only had the flat key)."""
    args = w.get("args")
    return args[amount_arg] if isinstance(args, Mapping) and amount_arg in args else w[amount_arg]


def describe_witness(w: Mapping[str, Any], amount_arg: str) -> str:
    row = ", ".join(f"{c} = {'NULL' if v is None else v}" for c, v in w["subject_row_values"].items()) or "any row"
    text = (f"{{{amount_arg}: {witness_amount(w, amount_arg)}}} on a row with {row}: "
            f"old spec {_STATUS_WORDS[w['old_status']]}, new spec {_STATUS_WORDS[w['new_status']]}")
    missing = list(w.get("missing_required_args") or [])
    if missing:  # older reports carry neither key: they are read as complete
        text += (f" (args incomplete: supply a valid value for required argument(s) {', '.join(missing)} "
                 f"before replaying)")
    return text


def render_witness_markdown(report: Mapping[str, Any]) -> str:
    """Markdown section for a migration plan or a CI summary."""
    lines = ["## Semantic witness (advisory)", "", f"_{report['note']}_", ""]
    if not report["verbs"]:
        lines += ["No verb changed.", ""]
        return "\n".join(lines)
    lines += ["| Verb | Fresh admission | Automatic approval | Status |", "|---|---|---|---|"]
    for v in report["verbs"]:
        if v["status"] == "UNSUPPORTED":
            lines.append(f"| `{v['verb']}` | — | — | `UNSUPPORTED`: {v['reason']} |")
        else:
            lines.append(f"| `{v['verb']}` | `{v['fresh_admission']['relation']}` | "
                         f"`{v['auto_approval']['relation']}` | `{v['status']}` |")
    lines.append("")
    for v in report["verbs"]:
        if v["status"] == "UNSUPPORTED":
            continue
        for sect, label in (("fresh_admission", "fresh admission"), ("auto_approval", "automatic approval")):
            for w in v[sect]["witnesses"]:
                lines.append(f"- `{v['verb']}` · {label} · {describe_witness(w, v['amount_arg'])}")
    lines.append("")
    return "\n".join(lines)


def render_witness_text(report: Mapping[str, Any]) -> str:
    """Plain-text rendering for terminals and logs."""
    out = ["semantic witness (advisory — never changes the loosening gate)"]
    if not report["verbs"]:
        out.append("  no verb changed")
    for v in report["verbs"]:
        if v["status"] == "UNSUPPORTED":
            out.append(f"  {v['verb']}: UNSUPPORTED — {v['reason']}")
            continue
        out.append(f"  {v['verb']}: fresh admission {v['fresh_admission']['relation']}, "
                   f"automatic approval {v['auto_approval']['relation']}")
        for sect in ("fresh_admission", "auto_approval"):
            for w in v[sect]["witnesses"]:
                out.append(f"    witness: {describe_witness(w, v['amount_arg'])}")
    return "\n".join(out) + "\n"


def _forbid_client_cursor(conn: Any) -> None:
    """`psycopg.ClientCursor` merges parameters into the SQL text on the client, so the grant token
    would travel (and be logged) as part of the statement instead of as a bind parameter."""
    for holder in (conn, getattr(conn, "connection", None)):
        factory = getattr(holder, "cursor_factory", None)
        if isinstance(factory, type) and issubclass(factory, psycopg.ClientCursor):
            raise ValueError("psycopg.ClientCursor is forbidden by pgcage (client-side parameter interpolation "
                             "would put the grant token into the statement text)")
    if isinstance(conn, psycopg.ClientCursor):
        raise ValueError("psycopg.ClientCursor is forbidden by pgcage (client-side parameter interpolation "
                         "would put the grant token into the statement text)")


# `pgcage._args_shape`: a `submit_v1` request whose `jsonb::text` is longer is refused (22023 BAD_ARGS:shape).
REQUEST_MAX_OCTETS = 8192

REPLAY_SQL = ("SELECT pgcage_api.submit_v1(%s::pg_catalog.text, %s::pg_catalog.text, %s::pg_catalog.text, "
              "%s::pg_catalog.jsonb)")


def replay_witness(exec_conn: Any, token: str, verb: str, operation_id: str,
                   subject: Mapping[str, Any], args: Mapping[str, Any]) -> str:
    """Submit one witness through the real `submit_v1` RPC on an agent-lane connection.

    Returns the action status (`APPROVED`, `AWAITING_APPROVAL`) or the SQLSTATE PostgreSQL raised.
    The caller owns the fixture: the subject row must already hold the witness's column values.

    Call hygiene (docs/sql-contract.md): every argument is cast with a schema-qualified type, so the
    call resolves the same way under any `search_path`, and a `psycopg.ClientCursor` connection is
    refused - the token must reach the server as a bind parameter.

    Transactions. A refused witness is a normal result here, not an error - so it must not cost the
    caller its transaction. On an autocommit connection the call is its own transaction and nothing
    needs protecting. When the caller owns an open transaction (psycopg's default non-autocommit
    mode, or an explicit `BEGIN`), the submit runs under a `SAVEPOINT`: a refusal is rolled back to
    it and the savepoint released, so the next replay or fixture query runs normally instead of
    failing with `25P02` (in failed SQL transaction), and everything the caller did before is kept.
    The caller still decides when to commit or roll back.
    """
    _forbid_client_cursor(exec_conn)
    payload = json.dumps({"subject": dict(subject), "args": dict(args)})
    guarded = _caller_owns_transaction(exec_conn)
    if guarded:
        try:
            exec_conn.execute(f"SAVEPOINT {SAVEPOINT_NAME}")
        except psycopg.Error as exc:  # the transaction was already aborted, or the session is gone
            return exc.sqlstate or "?"
    conn = getattr(exec_conn, "connection", None) or exec_conn
    try:  # a tuple row whatever the caller's row factory (a dict_row connection keys it by column name)
        res = conn.cursor(row_factory=tuple_row).execute(REPLAY_SQL, (token, verb, operation_id, payload)).fetchone()[0]
    except BaseException as exc:
        if guarded:
            try:
                exec_conn.execute(f"ROLLBACK TO SAVEPOINT {SAVEPOINT_NAME}")
                exec_conn.execute(f"RELEASE SAVEPOINT {SAVEPOINT_NAME}")
            except psycopg.Error:
                pass  # the server ended the session itself: there is no transaction left to restore
        if isinstance(exc, psycopg.Error):
            return exc.sqlstate or "?"
        raise
    if guarded:
        exec_conn.execute(f"RELEASE SAVEPOINT {SAVEPOINT_NAME}")
    return str(res["status"])


def _caller_owns_transaction(exec_conn: Any) -> bool:
    """Whether a statement sent on `exec_conn` (a connection or one of its cursors) runs inside a
    transaction that outlives it: the connection is not in autocommit mode, or a block is open."""
    conn = getattr(exec_conn, "connection", None) or exec_conn
    if getattr(conn, "autocommit", None) is False:
        return True
    status = getattr(getattr(conn, "info", None), "transaction_status", None)
    return status is not None and status != psycopg.pq.TransactionStatus.IDLE

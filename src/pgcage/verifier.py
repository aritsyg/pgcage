"""Independent WAL commit-order verifier and mutation suite (`pgcage verify --spec`).

Design principles:
- **Zero compiler SQL imports in the oracle**: `CommitOrderOracle` is written directly from the
  `docs/sql-contract.md` specification and parsed `CageSpec` data model. It reads committed
  transactions directly from PostgreSQL's own write-ahead log via the core `test_decoding` logical
  decoding plugin (`wal_level = logical`, throwaway ephemeral sandbox ONLY; slot always dropped).
- **Checked at EVERY commit, not just final state**: Every committed transaction on `pgcage.grants`,
  `pgcage.actions`, `pgcage.action_events`, `pgcage.projection_receipts`, and `pgcage.tenant_limits`
  is applied to the oracle's state machine in exact PostgreSQL commit-record LSN order and evaluated
  against the money, authority, lifecycle, and projection invariants.
- **Spec-IR-derived negative attack matrix + fault injection**: Dynamically generates valid & hostile
  test traffic for ANY `CageSpec` (built-in presets or user `pgcage.toml`), including concurrent
  budget races, worker crashes at every step, stale-generation reclaims, admin revocations, and a
  real `pg_ctl -m immediate` postmaster process crash + WAL recovery mid-workload.
- **Credibility check (`--self-test`)**: Injects SQL mutations into disposable cage
  installations and proves each mutant applies, runs, and is caught by its named semantic invariant
  or probe (with exact commit LSN/XID witness) while the unmutated baseline passes with 0 violations.
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import copy
import datetime
import hashlib
import json
import os
import random
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Iterator

import psycopg
from psycopg import sql as psql
from psycopg.conninfo import make_conninfo

from . import __version__ as PGCAGE_VERSION
from .compiler import _render_predicate_sql, compile_spec, introspect_spec_tables, journal_constraint_names
from .installer import LoginPasswords, install_v5
from .pg_harness import _pid_alive, conf_quote, defer_termination, descendant_pids, find_pg_bin
from .phantom_compiler import introspect_phantom_tables, phantom_trigger_name
from .spec import JOURNAL_EVIDENCE, CageSpec, JournalSpec, PredicateSpec, VerbSpec
from .tokens import new_token, token_sha256
from .v5_manifest import capture_manifest_v7, check_manifest_v7


# ---------------------------------------------------------------------------
# 1 & 2. WAL parser + independent Commit-Order Oracle live in `pgcage.wal_oracle` (re-exported verbatim)
# ---------------------------------------------------------------------------

from .wal_oracle import (  # noqa: E402,F401  (public re-exports; keep `from pgcage.verifier import ...` working)
    _TD_BEGIN_RE,
    _TD_COL_RE,
    _TD_COMMIT_RE,
    _TD_IDENT,
    _TD_REL,
    _TD_REL_RE,
    _TD_TABLE_RE,
    _TD_UPDATE_RE,
    ACTIVE_POOL_STATUSES,
    GRANT_COUNTED_STATUSES,
    LEGAL_HOLD_TRANSITIONS,
    LEGAL_OUTBOX_TRANSITIONS,
    CommitOrderOracle,
    InvariantViolation,
    PhantomOracle,
    _coerce_td_value,
    _parse_td_tuple,
    _parse_ts,
    _split_update_payload,
    _td_ident,
)


# ---------------------------------------------------------------------------
# 3. Universal Synthetic Schema Bootstrapper for ANY `CageSpec`
# ---------------------------------------------------------------------------

def _tenant_values(spec: CageSpec) -> tuple[str, str]:
    if spec.tenancy == "single":
        return "_", "_"
    if spec.tenant_type == "uuid":
        return "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
    if spec.tenant_type in ("int4", "int8", "integer", "bigint"):
        return "101", "202"
    return "acme", "globex"


def _bootstrap_spec_tables(conn: psycopg.Connection, spec: CageSpec) -> dict[str, dict[str, Any]]:
    """Create owners, schemas, bound tables, and realistic seed rows for ANY `CageSpec`.

    Returns `{table_key: {"primary_subject": {...}, "other_tenant_subject": {...}, "key_types": {...}}}`.
    """
    t1, t2 = _tenant_values(spec)
    created_roles: set[str] = set()
    created_schemas: set[str] = set()
    meta: dict[str, dict[str, Any]] = {}

    # Inspect which columns are balance/require/filter columns so synthetic types & seed values always match!
    verbs_by_table: dict[str, list[VerbSpec]] = {}
    # W16 AB-9b: the primary probe verbs' predicates come first, so where verbs disagree their value seeds the shared
    # rows (`_pred_seed` falls back to the first); any other verb those rows do not satisfy gets rows of its own.
    prio = {v.name for v in (_pick_primary_outbox_verb(spec), _pick_primary_hold_verb(spec)) if v is not None}
    for v in sorted(spec.verbs.values(), key=lambda v: v.name not in prio):
        if v.table_key:
            verbs_by_table.setdefault(v.table_key, []).append(v)

    for tkey, tbl in sorted(spec.tables.items()):
        if tbl.owner not in created_roles:
            exists = conn.execute("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s", (tbl.owner,)).fetchone()
            if not exists:
                # A bound-table owner that is also an enrolled projector must be a LOGIN role (W2 preflight:
                # projectors authenticate as session_user); it gets no password until a phase needs it.
                login = psql.SQL("LOGIN") if tbl.owner in spec.projectors else psql.SQL("NOLOGIN")
                conn.execute(psql.SQL("CREATE ROLE {} {}").format(psql.Identifier(tbl.owner), login))
            created_roles.add(tbl.owner)
        # W6 (Sol P2, Fable A-4): a shared schema belongs to the neutral bootstrap role; every bound-table owner (and
        # below, the journal owner) gets just the USAGE it needs, so two owners or a journal can share one schema.
        if tbl.schema != "public" and tbl.schema not in created_schemas:
            conn.execute(psql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(psql.Identifier(tbl.schema)))
            created_schemas.add(tbl.schema)
        conn.execute(psql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(psql.Identifier(tbl.schema), psql.Identifier(tbl.owner)))

        # Determine column SQL types and seed values
        col_types: dict[str, str] = {}
        seed1: dict[str, Any] = {}
        seed2: dict[str, Any] = {}

        t_sql_type = {"uuid": "uuid", "int4": "integer", "int8": "bigint", "integer": "integer", "bigint": "bigint"}.get(
            spec.tenant_type or "text", "text"
        )
        if tbl.tenant_column:
            col_types[tbl.tenant_column] = t_sql_type
            seed1[tbl.tenant_column] = t1
            seed2[tbl.tenant_column] = t2

        # Collect require & balance hints from verbs bound to this table
        balance_used_cols: set[str] = set()
        balance_limit_cols: set[str] = set()
        balance_floor_cols: dict[str, int] = {}  # column -> largest declared floor.min_after
        preds: dict[str, list[PredicateSpec]] = {}
        for v in verbs_by_table.get(tkey, []):
            if v.balance is not None:
                if v.balance.mode == "ceiling":
                    balance_used_cols.add(v.balance.used_or_balance_col)
                    if v.balance.limit_col:
                        balance_limit_cols.add(v.balance.limit_col)
                else:
                    fc = v.balance.used_or_balance_col
                    balance_floor_cols[fc] = max(balance_floor_cols.get(fc, 0), v.balance.min_after)
            for rp in v.require:
                preds.setdefault(rp.column, []).append(rp)
        for r in tbl.readers.values():
            for w in r.where:
                preds.setdefault(w.column, []).append(w)
        req_values = {c: _pred_seed(ps, temporal=tbl.columns.get(c) == "year" or _iso_date_ordered(ps))
                      for c, ps in preds.items()}

        all_cols = list(dict.fromkeys(
            ([tbl.tenant_column] if tbl.tenant_column else [])
            + list(tbl.key_columns)
            + list(tbl.columns.keys())
            + list(balance_used_cols)
            + list(balance_limit_cols)
            + list(balance_floor_cols)
            + list(req_values.keys())
        ))

        for c in all_cols:
            if c in col_types:
                continue
            mask = tbl.columns.get(c, "plain")
            if c in balance_used_cols:
                col_types[c] = "bigint"
                seed1[c] = 0
                seed2[c] = 0
            elif c in balance_limit_cols:
                col_types[c] = "bigint"
                seed1[c] = 500_000
                seed2[c] = 500_000
            elif c in balance_floor_cols:
                # W8 (Sol A-7): the probe amounts need headroom ABOVE the declared floor, not a fixed 500_000.
                col_types[c] = "bigint"
                seed1[c] = seed2[c] = max(500_000, balance_floor_cols[c] + 500_000)
            elif c in req_values and (c not in tbl.key_columns or isinstance(req_values[c][1], (int, str))):
                # W7 (Sol A): a key column the guard constrains (`require.id = {eq = 42}`) gets the eligible value too;
                # the other tenant's row keeps a distinct key, so the cross-tenant subject stays genuinely absent.
                col_types[c], seed1[c] = req_values[c]
                seed2[c] = seed1[c]
                if c in tbl.key_columns:
                    seed2[c] = seed1[c] + 1000 if isinstance(seed1[c], int) else f"{seed1[c]}_globex"
            elif mask == "year":
                col_types[c] = "timestamptz"
                seed1[c] = "2026-01-15T12:00:00Z"
                seed2[c] = "2026-01-15T12:00:00Z"
            elif c == "id" or c.endswith("_id"):
                col_types[c] = "bigint"
                seed1[c] = 1001
                seed2[c] = 2001
            elif c.endswith("_cents") or c.endswith("_amount") or c.endswith("_units"):
                col_types[c] = "bigint"
                seed1[c] = 500_000
                seed2[c] = 500_000
            elif mask == "email":
                col_types[c] = "text"
                seed1[c] = "alice@acme.example"
                seed2[c] = "bob@globex.example"
            elif mask == "last4":
                col_types[c] = "text"
                seed1[c] = "555-0199"
                seed2[c] = "555-0299"
            else:
                col_types[c] = "text"
                seed1[c] = f"{c}_acme"
                seed2[c] = f"{c}_globex"

        # W17 AB-8b: a plain column some predicate tests `is_null` stays nullable, so a verb requiring it NULL gets a
        # fixture row of its own even when the shared row seeds it non-NULL for another verb or reader.
        nullable_cols = {c for c, ps in preds.items() if any(p.op == "is_null" for p in ps)
                         and c not in tbl.key_columns and c != tbl.tenant_column and c not in balance_used_cols
                         and c not in balance_limit_cols and c not in balance_floor_cols}
        # Every identifier is quoted by psycopg (`psql.Identifier`), never by hand-built f-strings (W2).
        col_defs = psql.SQL(", ").join(  # an `is_null`-seeded or `is_null`-tested column is the only nullable one
            psql.SQL("{} {}{}").format(psql.Identifier(c), psql.SQL(col_types[c]),
                                       psql.SQL("" if seed1[c] is None or c in nullable_cols else " NOT NULL"))
            for c in all_cols
        )
        pk_cols = psql.SQL(", ").join(psql.Identifier(k) for k in tbl.key_columns)
        fqn = psql.Identifier(tbl.schema, tbl.table)
        conn.execute(psql.SQL("CREATE TABLE {} ({}, PRIMARY KEY ({}))").format(fqn, col_defs, pk_cols))
        conn.execute(psql.SQL("ALTER TABLE {} OWNER TO {}").format(fqn, psql.Identifier(tbl.owner)))

        cols_sql = psql.SQL(", ").join(psql.Identifier(c) for c in all_cols)
        # W13 AB-6: values as literals, no bind parameters: a `%` in a table, schema or column name is never a placeholder.
        for seed in ([seed1, seed2] if spec.tenancy == "column" else [seed1]):
            conn.execute(psql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
                fqn, cols_sql, psql.SQL(", ").join(psql.Literal(seed[c]) for c in all_cols)))

        req_keys = [k for k in tbl.key_columns if k != tbl.tenant_column]
        meta[tkey] = {
            "primary_subject": {k: str(seed1[k]) for k in req_keys},
            "other_tenant_subject": {k: str(seed2[k]) for k in req_keys},
            "col_types": col_types,
            "seed1": seed1,
            "verb_subjects": {},
        }
        # W16 AB-9b: a verb whose `require` the shared row fails (verbs requiring disjoint values of one column) gets an
        # eligible row pair of its own, under distinct keys, checked with the runtime's own predicate SQL.
        for i, v in enumerate(verbs_by_table.get(tkey, []), start=1):
            if not v.require or not all(isinstance(seed1[k], (int, str)) for k in req_keys):
                continue
            cond = " AND ".join(_render_predicate_sql(p, {"timestamptz": "timestamp with time zone"}.get(
                col_types[p.column], col_types[p.column])) for p in v.require)
            keys = psql.SQL(" AND ").join(psql.SQL("o.{} = {}").format(psql.Identifier(k), psql.Literal(seed1[k]))
                                          for k in tbl.key_columns)
            if conn.execute(psql.SQL("SELECT EXISTS (SELECT 1 FROM {} o WHERE {} AND {})").format(
                    fqn, keys, psql.SQL(cond))).fetchone()[0]:
                continue
            own = {c: _pred_seed([p for p in v.require if p.column == c],
                                 temporal=tbl.columns.get(c) == "year" or _iso_date_ordered(preds[c]))[1]
                   for c in {p.column for p in v.require}}
            if any(x is None and seed1[c] is not None and c not in nullable_cols for c, x in own.items()) or any(
                    own.get(k, None) == seed1[k] for k in req_keys):
                continue  # a NOT NULL shared column, or a guarded key that would collide with the shared row
            pair = [{**seed1, **own}, {**seed2, **own}]
            for k in req_keys:  # a guarded key keeps its eligible value; any other key moves to a free one
                if k in own:
                    pair[1][k] = own[k] + 1000 if isinstance(own[k], int) else f"{own[k]}_globex"
                else:
                    pair[0][k], pair[1][k] = ((seed1[k] + 100 * i, seed2[k] + 100 * i) if isinstance(seed1[k], int)
                                              else (f"{seed1[k]}_v{i}", f"{seed2[k]}_v{i}"))
            for seed in (pair if spec.tenancy == "column" else pair[:1]):
                conn.execute(psql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
                    fqn, cols_sql, psql.SQL(", ").join(psql.Literal(seed[c]) for c in all_cols)))
            meta[tkey]["verb_subjects"][v.name] = tuple({k: str(row[k]) for k in req_keys} for row in pair)
    journal = spec.journal_binding[1] if spec.journal_binding else None
    app_roles = set(spec.projectors)
    if journal:
        app_roles.add(journal.owner)
    for role in sorted(app_roles - created_roles):
        if conn.execute("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s", (role,)).fetchone() is None:
            login = psql.SQL("LOGIN") if role in spec.projectors else psql.SQL("NOLOGIN")
            conn.execute(psql.SQL("CREATE ROLE {} {}").format(psql.Identifier(role), login))
    # Roles are cluster-global: a pre-existing (e.g. NOLOGIN table-owner) role reused as THIS spec's projector
    # must be able to authenticate (W2 install preflight refuses NOLOGIN projectors).
    for role in sorted(spec.projectors):
        if conn.execute("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s AND NOT rolcanlogin", (role,)).fetchone():
            conn.execute(psql.SQL("ALTER ROLE {} LOGIN").format(psql.Identifier(role)))
    if journal:
        # W5 (Neon A-03): the journal owner builds its evidence UNIQUE index in the schema (PG 15+ public).
        conn.execute(psql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(psql.Identifier(journal.schema)))
        conn.execute(psql.SQL("GRANT USAGE, CREATE ON SCHEMA {} TO {}").format(
            psql.Identifier(journal.schema), psql.Identifier(journal.owner)))
        journal_rel = psql.Identifier(journal.schema, journal.table)
        definitions = psql.SQL(", ").join(
            psql.SQL("{} {}{} NOT NULL").format(
                psql.Identifier(col), psql.SQL(pg_type),
                psql.SQL(' COLLATE "C"' if pg_type == "text" else ""),
            )
            for col, pg_type in zip(journal.columns, JOURNAL_EVIDENCE.values(), strict=True)
        )
        conn.execute(psql.SQL("CREATE TABLE {} ({})").format(journal_rel, definitions))
        conn.execute(psql.SQL("ALTER TABLE {} OWNER TO {}").format(journal_rel, psql.Identifier(journal.owner)))
        for role, projector in spec.projectors.items():
            if spec.journal_binding[0] in projector.bindings and role != journal.owner:
                conn.execute(psql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(
                    psql.Identifier(journal.schema), psql.Identifier(role),
                ))
                conn.execute(psql.SQL("GRANT INSERT ON {} TO {}").format(journal_rel, psql.Identifier(role)))
    return meta


_PROBE_HEADROOM = 32  # fresh admissions the baseline probes need in one pool


_ISO_DAY_RE = re.compile(r"\d{4}-\d{2}-\d{2}", re.ASCII)


def _iso_date_ordered(preds: list[PredicateSpec]) -> bool:
    """W11 AB-12a: a plain column ordered against ISO-date literals (the only temporal grammar the compiler accepts) is
    solved as a date, like a year-masked one; generic text ordering stays unsolved (collation-dependent)."""
    lits = [x for p in preds for x in (p.values if p.op in ("in", "not_in") else (p.value,)) if x is not None]
    return any(p.op in ("lt", "lte", "gt", "gte") for p in preds) and all(
        isinstance(x, str) and _ISO_DAY_RE.match(x) for x in lits)


def _pred_seed(preds: list[PredicateSpec], *, temporal: bool = False) -> tuple[str, Any]:
    """(SQL type, seed) satisfying every verb `require` / reader `where` predicate on one synthetic column, typed from
    its literals (W6 Fable A-4); a column only ever required `is_null` is seeded NULL (W6 Sol P2). A `temporal`
    (year-masked) column is a `date` solved over day ordinals, from 2026-01-15 when unbounded below (W9R6-A-Sol #6);
    W11 AB-2a: a time-bearing ISO literal is no `date` literal, so that column is a timestamptz seeded at UTC midnight
    (each literal read as its UTC day, a lower bound inside a day rounded up). W15 AB-9b: PostgreSQL's `-infinity` /
    `infinity` sit just outside every finite day; a finite seed wins whenever the bounds admit one."""
    if temporal:
        if all(p.op == "is_null" for p in preds):
            return "date", None
        neg_inf, pos_inf = 0, datetime.date.max.toordinal() + 1

        def day(x: Any, up: bool = False) -> int:
            if (inf := str(x).strip().lower()) in ("infinity", "+infinity", "-infinity"):
                return neg_inf if inf == "-infinity" else pos_inf
            t = datetime.datetime.fromisoformat(str(x).upper())
            t = t.astimezone(datetime.timezone.utc) if t.tzinfo else t
            return t.toordinal() + (up and t.time() != datetime.time())
        as_days = [replace(p, value=None if p.value is None else day(p.value, p.op in ("gt", "gte")),
                           values=tuple(map(day, p.values))) for p in preds]
        default_lo = PredicateSpec(preds[0].column, "gte", datetime.date(2026, 1, 15).toordinal())
        ordinal = min(max(_pred_seed([*as_days, default_lo])[1], neg_inf), pos_inf)
        timed = any(len(str(x)) > 10 for p in preds for x in (p.value, *p.values) if x is not None)
        if ordinal in (neg_inf, pos_inf):
            return ("timestamp with time zone" if timed else "date"), "-infinity" if ordinal == neg_inf else "infinity"
        seed = datetime.date.fromordinal(ordinal).isoformat()
        return ("timestamp with time zone", f"{seed}T00:00:00Z") if timed else ("date", seed)
    lits = [x for p in preds for x in ((p.value,) if p.op not in ("in", "not_in") else p.values) if x is not None]
    sample = lits[0] if lits else "present"
    sql_type = "boolean" if isinstance(sample, bool) else "bigint" if isinstance(sample, int) else "text"
    if all(p.op == "is_null" for p in preds):
        return sql_type, None
    banned = {x for p in preds if p.op in ("ne", "not_in") for x in ((p.value,) if p.op == "ne" else p.values)}
    num = sql_type == "bigint"  # integer bounds only: a text literal (an untyped timestamp) bounds nothing here
    lo = max([p.value + (p.op == "gt") for p in preds if num and p.op in ("gt", "gte")], default=None)
    hi = min([p.value - (p.op == "lt") for p in preds if num and p.op in ("lt", "lte")], default=None)
    fixed = [(p.value,) if p.op == "eq" else p.values for p in preds if p.op in ("eq", "in")]
    if fixed:  # a value every eq / in admits (several verbs may constrain one column) inside the bounds (W10 AB-16a)
        return sql_type, next((x for x in fixed[0] if all(x in f for f in fixed) and x not in banned
                               and (lo is None or x >= lo) and (hi is None or x <= hi)), fixed[0][0])
    if sql_type == "boolean":
        return sql_type, True not in banned
    if sql_type == "text":
        # W9R6-A-Sol #5: len(banned) + 1 candidates always leave one outside a finite not_in / ne set.
        return sql_type, next(t for t in ("ok_state", *(f"ok_state_{i}" for i in range(2, len(banned) + 3)))
                              if t not in banned)
    seed, step = (1 if lo is None else lo), 1
    if hi is not None and (lo is None or seed >= hi):  # W10 AB-16a: never walk up past a binding upper bound
        seed, step = min(seed, hi), -1
    while seed in banned:
        seed += step
    return sql_type, seed


def _sample_args(v: VerbSpec, *, amount_override: int | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for aname, aspec in v.args.items():
        if aname == v.amount_arg and amount_override is not None:
            out[aname] = amount_override
        elif aspec.type == "int":
            lo = aspec.min_val if aspec.min_val is not None else 1
            hi = aspec.max_val if aspec.max_val is not None else max(lo, 100)
            out[aname] = min(hi, max(lo, 10))
        elif aspec.type == "uuid":
            out[aname] = "33333333-3333-3333-3333-333333333333"
        elif aspec.type == "enum":
            out[aname] = aspec.values[0]
        elif aspec.type == "bool":
            out[aname] = True
        elif aspec.type == "format":
            # W5 (Sol A10 / Neon A-05): a value of the declared format (slug / ascii_token / e164), within max_len.
            out[aname] = "+14155550100"[:max(8, aspec.max_len)] if aspec.fmt == "e164" else "sample-id-1"[:aspec.max_len]
        else:
            out[aname] = "verify-sample"[:aspec.max_len]
    return out


def _pick_primary_outbox_verb(spec: CageSpec) -> VerbSpec | None:
    # Prefer an amount-bearing threshold/auto outbox verb with sufficient pool headroom for the full probe suite
    outbox = sorted(
        [v for v in spec.verbs.values() if v.kind == "outbox"],
        key=lambda v: (
            1 if (v.amount_arg and v.requires_projection and v.approval_mode == "threshold") else 0,
            1 if (v.amount_arg and v.approval_mode == "threshold") else 0,
            1 if v.amount_arg else 0,
            spec.pools[v.pool].cap_count,
            v.name,
        ),
        reverse=True,
    )
    return outbox[0] if outbox else None


def _pick_primary_hold_verb(spec: CageSpec) -> VerbSpec | None:
    holds = sorted([v for v in spec.verbs.values() if v.kind == "hold"], key=lambda v: v.name)
    return holds[0] if holds else None


def _pick_approval_verb(spec: CageSpec) -> VerbSpec | None:
    for v in spec.verbs.values():
        if v.kind != "outbox" or v.approval_mode not in ("threshold", "human"):
            continue
        if v.approval_mode == "threshold":
            # W13 AB-9c: a threshold verb reaches AWAITING_APPROVAL only with an amount above auto_max.
            aspec = v.args.get(v.amount_arg) if v.amount_arg else None
            hi_a = min(v.max_single, aspec.max_val) if aspec is not None and aspec.max_val is not None else v.max_single
            if hi_a <= v.auto_max:
                continue
        return v
    return None


def _pick_projection_verb(spec: CageSpec) -> VerbSpec | None:
    if spec.journal_binding:
        key, _ = spec.journal_binding
        if any(key in projector.bindings for projector in spec.projectors.values()):
            for verb in spec.verbs.values():
                if verb.kind == "outbox" and verb.table_key == key:
                    return verb
    for v in spec.verbs.values():
        if v.kind == "outbox" and v.requires_projection:
            return v
    return None


# ---------------------------------------------------------------------------
# 4. Ephemeral Logical-WAL Cluster Context Manager
# ---------------------------------------------------------------------------

@dataclass
class LogicalVerifyCluster:
    pg_bin: Path
    pg_env: dict[str, str]
    sock_dir: Path
    data_dir: Path
    port: int
    log_path: Path
    spawned: bool = False
    postmaster_pid: int | None = None

    def _read_pid_file(self) -> int | None:
        try:
            return int((self.data_dir / "postmaster.pid").read_text(encoding="utf-8").splitlines()[0].strip())
        except (OSError, IndexError, ValueError):
            return None

    def dsn(self, user: str = "postgres", password: str | None = None, dbname: str = "verifydb") -> str:
        # W15 AB-9a: quoted by libpq's rules, so a projector role name with a space, quote or backslash connects.
        # W16 AB-1: `hostaddr=''`, or an inherited PGHOSTADDR routes it over TCP to another server.
        return make_conninfo("", host=str(self.sock_dir), hostaddr="", port=self.port, dbname=dbname, user=user,
                             **({"password": password} if password is not None else {}))

    def _verify_identity(self) -> None:
        """W16 AB-1: fail closed unless this is our own postmaster, reached over its Unix socket (as `EphemeralPostgres`
        does): the verifier creates and drops databases and roles there."""
        with psycopg.connect(self.dsn(dbname="postgres"), autocommit=True) as conn:
            addr, data_dir = conn.execute("SELECT inet_client_addr()::text, current_setting('data_directory')").fetchone()
        if addr is not None or os.path.realpath(data_dir) != os.path.realpath(self.data_dir):
            raise RuntimeError("the verify cluster's connection reached another server "
                               f"(client address {addr!r}, data directory {data_dir!r})")

    def crash_and_recover(self) -> float:
        """Issue `pg_ctl -m immediate stop` (real postmaster crash) and restart with WAL recovery."""
        t0 = time.monotonic()
        with defer_termination():  # never a stopped cluster left half way
            subprocess.run(
                [str(self.pg_bin / "pg_ctl"), "-D", str(self.data_dir), "-m", "immediate", "-w", "-t", "30", "stop"],
                capture_output=True,
                text=True,
                env=self.pg_env,
                check=True,
            )
            self.postmaster_pid = None
            subprocess.run(
                [str(self.pg_bin / "pg_ctl"), "-D", str(self.data_dir), "-l", str(self.log_path), "-w", "-t", "30", "start"],
                capture_output=True,
                text=True,
                env=self.pg_env,
                check=True,
            )
            self.postmaster_pid = self._read_pid_file()
        ms = round((time.monotonic() - t0) * 1000.0, 1)
        self._verify_identity()
        return ms

    def stop_safely(self) -> None:
        """Stop PostgreSQL and verify process exit before removing the data directory."""
        with defer_termination():  # a signal never cuts the stop short: no orphan, no litter
            pid = (self._read_pid_file() or self.postmaster_pid) if self.spawned else None
            if self.spawned and (pid is not None or (self.data_dir / "postmaster.pid").exists()):
                tracked = [pid, *descendant_pids(pid)] if (pid is not None and _pid_alive(pid)) else ([pid] if pid else [])
                pg_ctl = os.path.realpath(self.pg_bin / "pg_ctl")
                for mode in ("fast", "immediate"):
                    res = subprocess.run(
                        [pg_ctl, "-D", str(self.data_dir), "-m", mode, "-w", "-t", "30", "stop"],
                        capture_output=True,
                        text=True,
                        env=self.pg_env,
                        check=False,
                    )
                    if res.returncode == 0:
                        break
                deadline = time.monotonic() + 30.0
                while time.monotonic() < deadline and any(_pid_alive(p) for p in tracked):
                    time.sleep(0.02)
                survivors = [p for p in tracked if _pid_alive(p)]
                for p in survivors:
                    try:
                        os.kill(p, 9)
                    except ProcessLookupError:
                        pass
                if survivors:
                    time.sleep(0.2)
                    still = [p for p in survivors if _pid_alive(p)]
                    if still:
                        raise RuntimeError(f"postgres processes {still} did not exit; leaving {self.sock_dir} in place")
            self.postmaster_pid = None
            self.spawned = False
            shutil.rmtree(self.sock_dir, ignore_errors=True)


def _free_port() -> int:
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextlib.contextmanager
def logical_verify_cluster(pg_bin_override: str | Path | None = None) -> Iterator[LogicalVerifyCluster]:
    pg_bin, pg_env = find_pg_bin(pg_bin_override)
    sock_dir = Path(tempfile.mkdtemp(prefix="pgc_ver_"))
    sock_dir.chmod(0o700)
    data_dir = sock_dir / "data"
    log_path = sock_dir / "pg.log"
    port = _free_port()
    cluster = LogicalVerifyCluster(
        pg_bin=pg_bin,
        pg_env=pg_env,
        sock_dir=sock_dir,
        data_dir=data_dir,
        port=port,
        log_path=log_path,
    )
    try:
        subprocess.run(
            [str(pg_bin / "initdb"), "-D", str(data_dir), "-U", "postgres", "--auth=trust", "--no-locale", "-E", "UTF8"],
            capture_output=True,
            text=True,
            env=pg_env,
            check=True,
        )
        (data_dir / "pg_hba.conf").write_text(
            "local replication all trust\n"
            "local all postgres trust\n"
            "local all all scram-sha-256\n",
            encoding="utf-8",
        )
        with (data_dir / "postgresql.conf").open("a", encoding="utf-8") as f:
            f.write(
                f"\nlisten_addresses = ''\n"
                f"unix_socket_directories = {conf_quote(str(sock_dir))}\n"
                f"port = {port}\n"
                f"wal_level = logical\n"
                f"max_replication_slots = 4\n"
                f"max_wal_senders = 4\n"
                f"max_connections = 64\n"
                f"log_min_messages = warning\n"
            )
        with defer_termination():  # a started cluster is always recorded, so it is stopped
            cluster.spawned = True
            subprocess.run(
                [str(pg_bin / "pg_ctl"), "-D", str(data_dir), "-l", str(log_path), "-w", "-t", "30", "start"],
                capture_output=True,
                text=True,
                env=pg_env,
                check=True,
            )
            cluster.postmaster_pid = cluster._read_pid_file()
        cluster._verify_identity()
        yield cluster
    finally:
        cluster.stop_safely()


# ---------------------------------------------------------------------------
# 5. Core Single-Run Verifier Engine (Baseline or Mutated)
# ---------------------------------------------------------------------------

_REPLICA_TABLES = (
    "pgcage.grants",
    "pgcage.actions",
    "pgcage.action_events",
    "pgcage.projection_receipts",
    "pgcage.tenant_limits",
)


def _run_seeded_schedule(
    rng: random.Random, jobs: dict[str, Callable[[], Any]],
) -> list[dict[str, Any]]:
    order = list(jobs)
    rng.shuffle(order)
    barrier = threading.Barrier(len(order))
    schedule = [(name, rng.randrange(12)) for name in order]

    def run(name: str, delay_ms: int) -> Any:
        barrier.wait(timeout=10)
        time.sleep(delay_ms / 1000)
        try:
            return jobs[name]()
        except psycopg.Error as exc:
            # Caps, holds and expiry can legitimately refuse a scheduled operation.
            if exc.sqlstate not in {"P0402", "P0409", "P0410"}:
                raise
            return f"blocked:{exc.sqlstate}"

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(schedule)) as pool:
        futures = [pool.submit(run, name, delay) for name, delay in schedule]
        return [
            {"operation": name, "delay_ms": delay, "result": future.result()}
            for (name, delay), future in zip(schedule, futures, strict=True)
        ]


_JOURNAL_MUTANT_IDS = frozenset({"M9_DROP_RECEIPT_TO_JOURNAL_FK", "M10_UNENFORCED_JOURNAL_FK"})


def _drop_verify_db(cluster: "LogicalVerifyCluster", dbname: str, spec: CageSpec) -> None:
    """Best-effort teardown of one disposable verification database + its cluster-global cage roles."""
    from .roles import V5RoleRegistry

    try:
        with psycopg.connect(cluster.dsn(dbname="postgres"), autocommit=True) as pconn:
            pconn.execute(
                "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE database = %s",
                (dbname,),
            )
            pconn.execute(psql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(psql.Identifier(dbname)))
            for rname in sorted(V5RoleRegistry.from_spec(spec).all):
                pconn.execute(psql.SQL("DROP ROLE IF EXISTS {}").format(psql.Identifier(rname)))
    except Exception:
        pass


def _insert_posting(
    conn: psycopg.Connection,
    journal: JournalSpec,
    evidence: dict[str, Any],
    provider_ref: str,
) -> None:
    values = [evidence[col] if col != "provider_ref" else provider_ref for col in JOURNAL_EVIDENCE]
    conn.execute(  # literals, no parameters: `%` is legal in a journal identifier (W14 AB-9a)
        psql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
            psql.Identifier(journal.schema, journal.table),
            psql.SQL(", ").join(map(psql.Identifier, journal.columns)),
            psql.SQL(", ").join(map(psql.Literal, values)),
        )
    )


def _record_projection(
    conn: psycopg.Connection,
    uid: str,
    generation: int,
    provider_ref: str,
    binding: tuple[str, JournalSpec] | None,
    *,
    posting_first: bool,
) -> dict[str, Any]:
    evidence = conn.execute("SELECT pgcage_api.projection_tuple_v1(%s::uuid)", (uid,)).fetchone()[0]
    journal = binding[1] if binding and evidence["binding"] == binding[0] else None
    if journal and posting_first:
        _insert_posting(conn, journal, evidence, provider_ref)
    receipt = conn.execute(
        "SELECT pgcage_api.record_projection_v1(%s::uuid, %s::int4, %s)",
        (uid, generation, provider_ref),
    ).fetchone()[0]
    if journal and not posting_first and receipt["status"] == "RECORDED":
        _insert_posting(conn, journal, evidence, provider_ref)
    return receipt


def _probe_bijection_orphans(
    dsn: str,
    binding: tuple[str, JournalSpec],
    results: dict[str, Any],
    failures: list[dict[str, Any]],
) -> None:
    key, journal = binding
    # Isolate the FK from projector authorization. Both DML statements must finish before COMMIT.
    def orphan_receipt(conn: psycopg.Connection) -> None:
        row = conn.execute(
            """
            INSERT INTO pgcage.projection_receipts
                (action_uid, tenant_id, binding, subject_key, amount, claim_generation, provider_ref, projected_by)
            SELECT a.action_uid, a.tenant_id, %s, COALESCE(a.subject_key, 'verify_subject'),
                   a.amount, a.claim_generation, 'verify_orphan_receipt', current_user
              FROM pgcage.actions a
             WHERE NOT EXISTS (SELECT 1 FROM pgcage.projection_receipts r WHERE r.action_uid = a.action_uid)
             ORDER BY a.id LIMIT 1
             RETURNING action_uid
            """,
            (key,),
        ).fetchone()
        if row is None:
            raise RuntimeError("orphan receipt probe needs one action without a receipt")

    def orphan_posting(conn: psycopg.Connection) -> None:
        conn.execute(psql.SQL("SET LOCAL ROLE {}").format(psql.Identifier(journal.owner)))
        _insert_posting(conn, journal, {
            "action_uid": "11111111-1111-1111-1111-111111111111",
            "tenant_id": "verify_tenant",
            "subject_key": "verify_subject",
            "amount": 1,
            "claim_generation": 1,
        }, "verify_orphan_posting")

    for name, write in (("orphan_receipt", orphan_receipt), ("orphan_posting", orphan_posting)):
        with psycopg.connect(dsn) as conn:
            write(conn)
            try:
                conn.commit()
            except psycopg.errors.ForeignKeyViolation as exc:
                results[name] = {"blocked": True, "sqlstate": exc.sqlstate, "phase": "commit"}
            else:
                results[name] = {"blocked": False, "sqlstate": None, "phase": "commit"}
                failures.append({"probe": f"BIJECTION_{name.upper()}_COMMITTED", "message": f"{name} committed"})


def _run_verification_in_db(
    cluster: LogicalVerifyCluster,
    dbname: str,
    spec: CageSpec,
    *,
    seed: int = 42,
    sql_mutator: tuple[str, Any] | None = None,
    do_postmaster_crash: bool = True,
) -> dict[str, Any]:
    """Install `spec` (optionally mutated) into `dbname`, run full negative + concurrent + crash
    workload while capturing PostgreSQL WAL via `test_decoding`, and evaluate ALL 8 invariants
    at EVERY SINGLE COMMIT."""
    t0 = time.monotonic()
    rng = random.Random(seed)
    t1, t2 = _tenant_values(spec)
    eff_t1 = None if spec.tenancy == "single" else t1
    eff_t2 = None if spec.tenancy == "single" else t2

    with psycopg.connect(cluster.dsn(dbname="postgres"), autocommit=True) as pconn:
        pconn.execute(f'CREATE DATABASE "{dbname}"')

    # Bootstrap synthetic tables for ANY CageSpec
    with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
        table_meta = _bootstrap_spec_tables(aconn, spec)

    pw = LoginPasswords.generate()
    tinfo = introspect_spec_tables(cluster.dsn(dbname=dbname), spec)
    comp = compile_spec(spec, table_info=tinfo)
    roles = comp.roles

    patch_sha256: str | None = None
    journal_mutant = sql_mutator is not None and sql_mutator[0] in _JOURNAL_MUTANT_IDS
    if sql_mutator is not None and not journal_mutant:
        m_id, mut_fn = sql_mutator
        mutated_sql = mut_fn(comp.full_install_sql)
        if mutated_sql == comp.full_install_sql:
            raise RuntimeError(f"mutant {m_id} failed to apply (no SQL changed)")
        patch_sha256 = hashlib.sha256(mutated_sql.encode("utf-8")).hexdigest()
        # Execute mutated install SQL cleanly via install_v5 replacement
        comp_mut = copy.copy(comp)
        object.__setattr__(comp_mut, "full_install_sql", mutated_sql)
        install_v5(cluster.dsn(dbname=dbname), comp_mut, passwords=pw)
    else:
        install_v5(cluster.dsn(dbname=dbname), comp, passwords=pw)

    # Initial check_manifest_v7 on unmutated baseline
    initial_check: dict[str, Any] | None = None
    lock: dict[str, Any] | None = None
    headroom_pools: list[str] = []
    if sql_mutator is None or journal_mutant:
        lock = capture_manifest_v7(cluster.dsn(roles.auditor, pw.auditor, dbname), spec)
        chk0 = check_manifest_v7(cluster.dsn(roles.auditor, pw.auditor, dbname), lock, spec=spec)
        initial_check = {"status": chk0.status, "exit_code": chk0.exit_code}

    if spec.delegation_enabled:
        # W2: delegation-enabled specs are verified by the delegation-tree oracle (every CommitOrderOracle
        # invariant + subtree caps / revocation completeness / pins / uses / four-eyes / lineage closure).
        from .delegation import DelegationOracle

        oracle: CommitOrderOracle = DelegationOracle(spec)
    else:
        oracle = CommitOrderOracle(spec)
    replica_tables = (*_REPLICA_TABLES, oracle.journal_wal_label) if spec.journal_binding else _REPLICA_TABLES
    if spec.delegation_enabled and "pgcage.grant_lineage" not in replica_tables:
        replica_tables = (*replica_tables, "pgcage.grant_lineage")
    # Enable REPLICA IDENTITY FULL + create throwaway logical slot (`test_decoding`)
    slot_name = f"pgc_ver_{dbname}"
    with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
        for rt in replica_tables:
            aconn.execute(f"ALTER TABLE {rt} REPLICA IDENTITY FULL")
        aconn.execute("SELECT pg_create_logical_replication_slot(%s, 'test_decoding')", (slot_name,))

    neg_results: dict[str, dict[str, Any]] = {}
    probe_failures: list[dict[str, Any]] = []
    provider_calls: dict[str, int] = {}
    provider_lock = threading.Lock()
    crash_recovery_ms: float | None = None
    chaos_schedule: list[dict[str, Any]] = []

    def _drain_wal() -> None:
        with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as wconn:
            rows = wconn.execute(
                "SELECT lsn::text, xid::text, data FROM pg_logical_slot_get_changes(%s, NULL, NULL)",
                (slot_name,),
            ).fetchall()
        oracle.ingest_wal_changes([(r[0], int(r[1]), r[2]) for r in rows])

    def _req_for(v: VerbSpec, *, subject_tenant: int = 1, amount: int | None = None, extra: dict[str, Any] | None = None) -> str:
        body: dict[str, Any] = {}
        if v.table_key:
            tm = table_meta[v.table_key]
            own = tm.get("verb_subjects", {}).get(v.name)  # W16 AB-9b
            body["subject"] = (own or (tm["primary_subject"], tm["other_tenant_subject"]))[subject_tenant != 1]
        args = _sample_args(v, amount_override=amount)
        if extra:
            args.update(extra)
        if args:
            body["args"] = args
        return json.dumps(body)

    try:
        v_main = _pick_primary_outbox_verb(spec)
        v_hold = _pick_primary_hold_verb(spec)
        v_probe = v_main if v_main is not None else v_hold
        if v_probe is None:
            raise ValueError("spec declares no verbs to verify")
        v_appr = _pick_approval_verb(spec)
        v_proj = _pick_projection_verb(spec)
        pspec_main = spec.pools[v_probe.pool]

        def _record_neg_exc(key: str, probe_id: str, exc: psycopg.Error, expected_sqlstate: str) -> None:
            ok = exc.sqlstate == expected_sqlstate
            neg_results[key] = {"blocked": ok, "sqlstate": exc.sqlstate, "expected_sqlstate": expected_sqlstate}
            if not ok:
                probe_failures.append({
                    "probe": probe_id,
                    "message": f"{key} failed with SQLSTATE {exc.sqlstate!r}, expected {expected_sqlstate!r}",
                })

        # Mint grants: agent1, agent2 (same tenant, distinct actor), approver1 (same actor as agent1 for four-eyes attack), approver2 (distinct)
        tok_a1 = new_token()
        tok_a2 = new_token()
        tok_rev = new_token()
        tok_gcap = new_token()
        tok_app_self = new_token()
        tok_app_ok = new_token()

        all_verb_scopes = [f"verb:{vn}" for vn in sorted(spec.verbs.keys())]
        all_read_scopes = [f"read:{rn}" for tbl in spec.tables.values() for rn in tbl.readers]
        agent_scopes = all_verb_scopes + all_read_scopes
        appr_scopes = [f"approve:{vn}" for vn, vv in sorted(spec.verbs.items()) if vv.kind == "outbox"] + [
            f"reconcile:{vn}" for vn, vv in sorted(spec.verbs.items()) if vv.kind == "outbox"
        ]
        obo = "human_u1" if spec.require_on_behalf_of else None

        with psycopg.connect(cluster.dsn(roles.agent_issuer, pw.agent_issuer, dbname), autocommit=True) as ic:
            ic.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'bot_alpha', %s, 600, NULL, %s, 'v_a1')",
                (token_sha256(tok_a1), eff_t1, agent_scopes, obo),
            )
            ic.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'bot_beta', %s, 600, NULL, %s, 'v_a2')",
                (token_sha256(tok_a2), eff_t1, agent_scopes, obo),
            )
            ic.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'bot_rev', %s, 600, NULL, %s, 'v_rev')",
                (token_sha256(tok_rev), eff_t1, agent_scopes, obo),
            )
            # Tight per-grant cap for INV-2 / M8 testing!
            gcap_base = v_probe.auto_max if (v_probe.auto_max and v_probe.auto_max > 0) else (v_probe.max_single or 100)
            gcap_amt = 2 if pspec_main.unit == "count" else max(1, min(100, gcap_base))
            ic.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'bot_gcap', %s, 600, %s::pg_catalog.jsonb, %s, 'v_gcap')",
                (token_sha256(tok_gcap), eff_t1, agent_scopes, json.dumps({v_probe.pool: gcap_amt}), obo),
            )
        if appr_scopes:
            with psycopg.connect(cluster.dsn(roles.approver_issuer, pw.approver_issuer, dbname), autocommit=True) as ic:
                ic.execute(
                    "SELECT pgcage_api.mint_approver_grant_v1(%s, %s, 'bot_alpha', %s, 3600, 'v_self')",
                    (token_sha256(tok_app_self), eff_t1, appr_scopes),
                )
                ic.execute(
                    "SELECT pgcage_api.mint_approver_grant_v1(%s, %s, 'approver_carol', %s, 3600, 'v_ok')",
                    (token_sha256(tok_app_ok), eff_t1, appr_scopes),
                )

        def _ensure_approved(
            action_uid: str, verb_name: str, status: str, *,
            token: str = tok_app_ok, decision: str = "APPROVED",
        ) -> str:
            if status != "AWAITING_APPROVAL":
                return status
            with psycopg.connect(cluster.dsn(roles.approver, pw.approver, dbname), autocommit=True) as apc:
                pend = apc.execute("SELECT pgcage_api.list_pending_v1(%s, %s, 100)", (token, verb_name)).fetchone()[0]
                item = next((x for x in pend["items"] if x["action_uid"] == action_uid), None)
                if item is None:
                    raise RuntimeError(f"pending action {action_uid} for {verb_name} not found in list_pending_v1")
                dec = apc.execute(
                    "SELECT pgcage_api.decide_v1(%s, %s::uuid, %s, 'verify_decide', %s)",
                    (token, action_uid, decision, item["display_digest"]),
                ).fetchone()[0]
                if not dec.get("ok") or (dec.get("decision") != decision and dec.get("status") != decision):
                    raise RuntimeError(f"failed to decide {decision} on action {action_uid}: {dec!r}")
                return decision

        def _small_amt_for(v: VerbSpec) -> int | None:
            if not v.amount_arg:
                return None
            aspec = v.args[v.amount_arg]
            lo = aspec.min_val if aspec.min_val is not None else 1
            hi = min(v.max_single, aspec.max_val) if aspec.max_val is not None else v.max_single
            if spec.pools[v.pool].unit != "count":  # W16 AB-9c: never more than the pool can ever hold
                hi = min(hi, spec.pools[v.pool].cap_units)
            return min(hi, max(lo, 10))

        def _chaos() -> list[dict[str, Any]]:
            agent, revocable, approver = new_token(), new_token(), new_token()
            target = 2 if spec.tenancy == "column" else 1
            tenant = eff_t2 if target == 2 else eff_t1
            with psycopg.connect(cluster.dsn(roles.agent_issuer, pw.agent_issuer, dbname), autocommit=True) as ic:
                for token in (agent, revocable):
                    ic.execute(
                        "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'chaos_agent', %s, 60, NULL, %s, 'verify_chaos')",
                        (token_sha256(token), tenant, agent_scopes, obo),
                    )
            if appr_scopes:
                with psycopg.connect(cluster.dsn(roles.approver_issuer, pw.approver_issuer, dbname), autocommit=True) as ic:
                    ic.execute(
                        "SELECT pgcage_api.mint_approver_grant_v1(%s, %s, 'chaos_approver', %s, 3600, 'verify_chaos')",
                        (token_sha256(approver), tenant, appr_scopes),
                    )

            def submit(
                verb: VerbSpec, name: str, *, token: str = agent,
                amount: int | None = None, subject_tenant: int = target,
            ) -> dict[str, Any]:
                with psycopg.connect(cluster.dsn(roles.exec, pw.exec, dbname), autocommit=True) as ec:
                    return ec.execute(
                        "SELECT pgcage_api.submit_v1(%s, %s, %s, %s::jsonb)",
                        (token, verb.name, f"chaos_{seed}_{name}", _req_for(
                            verb, subject_tenant=subject_tenant, amount=_small_amt_for(verb) if amount is None else amount,
                        )),
                    ).fetchone()[0]

            def stage(
                verb: VerbSpec, name: str, *, token: str = agent, amount: int | None = None,
            ) -> dict[str, Any] | None:
                try:
                    return submit(verb, name, token=token, amount=amount)
                except psycopg.Error as exc:
                    if exc.sqlstate not in {"P0402", "P0409"}:
                        raise
                    return None

            def revoke() -> bool:
                with psycopg.connect(cluster.dsn(roles.admin, pw.admin, dbname), autocommit=True) as ac:
                    return ac.execute(
                        "SELECT pgcage_api.revoke_grant_v1(%s, 'verify_chaos')", (token_sha256(revocable),),
                    ).fetchone()[0]

            def expire() -> int:
                with psycopg.connect(cluster.dsn(roles.worker, pw.worker, dbname), autocommit=True) as wc:
                    return wc.execute("SELECT pgcage_api.expire_stale_v1(100)").fetchone()[0]

            jobs = {
                "submit": lambda: submit(v_probe, "submit")["status"],
                "revoke": revoke,
                "expire": expire,
            }
            if v_hold:
                jobs["hold"] = lambda: submit(v_hold, "hold", token=tok_a1, subject_tenant=1)["status"]

            if v_main:
                stage(v_appr or v_main, "revoke_pending", token=revocable)
            oracle.allow_contended_revoke(token_sha256(revocable))  # the race may park a worker on its row

            # Age one fixture's deadline so the worker API has a row to sweep during the race.
            expiring = stage(v_probe, "expire_probe")
            if expiring:
                with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as ac:
                    ac.execute("UPDATE pgcage.actions SET expires_at = clock_timestamp() WHERE action_uid = %s",
                               (expiring["action_uid"],))

            def decision_job(verb: VerbSpec, action: dict[str, Any], outcome: str) -> Callable[[], str]:
                return lambda: _ensure_approved(
                    action["action_uid"], verb.name, action["status"], token=approver, decision=outcome,
                )

            if v_appr:
                gated_amount = None
                if v_appr.approval_mode == "threshold" and v_appr.amount_arg:
                    gated_amount = max(v_appr.auto_max + 1, _small_amt_for(v_appr))
                for op, outcome in (("approve", "APPROVED"), ("deny", "DENIED")):
                    pending = stage(v_appr, op, amount=gated_amount)
                    if pending:
                        jobs[op] = decision_job(v_appr, pending, outcome)

            claim_verb = v_proj or v_main
            claim_target = stage(claim_verb, "claim") if claim_verb else None
            matching_projector = None
            if claim_target:
                uid = claim_target["action_uid"]
                _ensure_approved(uid, claim_verb.name, claim_target["status"], token=approver)
                claimed = threading.Event()
                claim_row = None
                matching_projector = next(
                    (r for r, p in spec.projectors.items() if claim_verb.table_key in p.bindings), None,
                )
                posting_first = bool(rng.getrandbits(1))

                def claim() -> str:
                    nonlocal claim_row
                    try:
                        with psycopg.connect(cluster.dsn(roles.worker, pw.worker, dbname), autocommit=True) as wc:
                            for _ in range(50):
                                row = wc.execute("SELECT pgcage_api.claim_v1(%s, 30)", (claim_verb.name,)).fetchone()[0]
                                if row is None:
                                    break
                                if row["action_uid"] == uid:
                                    claim_row = row
                                    return "CLAIMED"
                                wc.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)", (
                                    row["action_uid"], row["claim_generation"], f"chaos_{row['action_uid']}",
                                ))
                        return "NO_CLAIM"
                    finally:
                        claimed.set()

                def project() -> str:
                    if not claimed.wait(timeout=10):
                        raise RuntimeError("scheduled projection did not observe the claim worker")
                    if claim_row is None:
                        return "NO_CLAIM"
                    with psycopg.connect(cluster.dsn(matching_projector, project_pw, dbname)) as pc:
                        return _record_projection(
                            pc, uid, claim_row["claim_generation"], f"chaos_provider_{seed}", spec.journal_binding,
                            posting_first=posting_first,
                        )["status"]

                jobs["claim"] = claim
                project_pw = f"chaos_{seed}_pw"
                if matching_projector:
                    with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as ac:
                        ac.execute(psql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(
                            psql.Identifier(matching_projector), psql.Literal(project_pw),
                        ))
                    jobs["projection"] = project
            try:
                schedule = _run_seeded_schedule(rng, jobs)
                expire()  # W8 (Sol A-6): the follow-up sweep, after every lock is released, settles any leftover
                return schedule
            finally:
                if matching_projector:
                    with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as ac:
                        ac.execute(psql.SQL("ALTER ROLE {} PASSWORD NULL").format(psql.Identifier(matching_projector)))

        # ---- PHASE C: Spec-IR-Derived Negative Attack Matrix ----
        # W7 (Sol A): every probe below admits fresh actions; a valid low-capacity pool (e.g. one slot) gets a tenant
        # count override with room for them (the race probe tightens it to the boundary again), unless override_max
        # bounds the admin. A count pool's unit cap binds too (1 unit per action). W16 AB-9c: so does a units outbox
        # pool too small for them at the probe amount (at most 10 units each). W17 AB-8a: a count pool's unit cap below
        # the headroom too; a pool bounded by override_max is raised as far as override_max allows.
        headroom_pools = sorted(n for n, pl in spec.pools.items() if (
            pl.override_max is None or pl.override_max > min(pl.cap_count, pl.cap_units)) and (
            pl.cap_count < _PROBE_HEADROOM
            or (pl.kind == "outbox" and pl.cap_units < (1 if pl.unit == "count" else 10) * _PROBE_HEADROOM)))

        def _reset_pool_limit(adc: psycopg.Connection, pname: str) -> None:
            """Back to the probe headroom (headroom pools) or the spec's own caps (every other pool)."""
            if pname in headroom_pools:
                pl = spec.pools[pname]
                units = (None if pl.kind != "outbox" else max(pl.cap_units, _PROBE_HEADROOM) if pl.unit == "count"
                         else max(pl.cap_units, 10 * _PROBE_HEADROOM))
                count = max(pl.cap_count, _PROBE_HEADROOM)
                if pl.override_max is not None:
                    units = None if units is None else min(units, pl.override_max)
                    count = min(count, pl.override_max)
                adc.execute("SELECT pgcage_api.set_tenant_limits_v1(%s, %s, %s, %s, false, 'verify_probe_headroom', false)",
                            (eff_t1, pname, units, count))
            else:
                adc.execute("SELECT pgcage_api.set_tenant_limits_v1(%s, %s, NULL, NULL, NULL, 'verify_probe_reset', true)",
                            (eff_t1, pname))

        with psycopg.connect(cluster.dsn(roles.admin, pw.admin, dbname), autocommit=True) as adc:
            for pname in headroom_pools:
                _reset_pool_limit(adc, pname)
        small_amt = _small_amt_for(v_probe)
        with psycopg.connect(cluster.dsn(roles.exec, pw.exec, dbname), autocommit=True) as ec:
            # 1. Cross-tenant isolation (when column tenancy + bound table)
            if spec.tenancy == "column" and v_probe.table_key:
                try:
                    ec.execute(
                        "SELECT pgcage_api.submit_v1(%s, %s, 'neg_xtenant', %s::pg_catalog.jsonb)",
                        (tok_a1, v_probe.name, _req_for(v_probe, subject_tenant=2, amount=small_amt)),
                    )
                    neg_results["cross_tenant_submit"] = {"blocked": False, "sqlstate": None}
                    probe_failures.append({"probe": "NEG_CROSS_TENANT", "message": "cross-tenant submit succeeded!"})
                except psycopg.Error as exc:
                    _record_neg_exc("cross_tenant_submit", "NEG_CROSS_TENANT", exc, "P0404")

            # 2. Safe-int 2^53 & 1.5 & unknown key & max_single + 1
            if v_probe.amount_arg:
                for tag, bad_amt in (("safe_int_2p53", 2**53), ("float_1_5", 1.5), ("max_single_plus1", v_probe.max_single + 1)):
                    try:
                        ec.execute(
                            "SELECT pgcage_api.submit_v1(%s, %s, %s, %s::pg_catalog.jsonb)",
                            (tok_a1, v_probe.name, f"neg_{tag}", _req_for(v_probe, amount=bad_amt)),
                        )
                        neg_results[tag] = {"blocked": False, "sqlstate": None}
                        probe_failures.append({"probe": f"NEG_{tag.upper()}", "message": f"{tag} succeeded!"})
                    except psycopg.Error as exc:
                        _record_neg_exc(tag, f"NEG_{tag.upper()}", exc, "22023")

            try:
                ec.execute(
                    "SELECT pgcage_api.submit_v1(%s, %s, 'neg_unk_key', %s::pg_catalog.jsonb)",
                    (tok_a1, v_probe.name, _req_for(v_probe, amount=small_amt, extra={"__rogue_key__": 1})),
                )
                neg_results["unknown_arg_key"] = {"blocked": False, "sqlstate": None}
                probe_failures.append({"probe": "NEG_UNKNOWN_KEY", "message": "unknown arg key succeeded!"})
            except psycopg.Error as exc:
                _record_neg_exc("unknown_arg_key", "NEG_UNKNOWN_KEY", exc, "22023")

            # 3. Non-READ-COMMITTED isolation check
            try:
                ec.execute("BEGIN ISOLATION LEVEL REPEATABLE READ")
                ec.execute(
                    "SELECT pgcage_api.submit_v1(%s, %s, 'neg_iso', %s::pg_catalog.jsonb)",
                    (tok_a1, v_probe.name, _req_for(v_probe, amount=small_amt)),
                )
                ec.execute("ROLLBACK")
                neg_results["non_rc_isolation"] = {"blocked": False, "sqlstate": None}
                probe_failures.append({"probe": "NEG_NON_RC", "message": "REPEATABLE READ submit succeeded!"})
            except psycopg.Error as exc:
                ec.execute("ROLLBACK")
                _record_neg_exc("non_rc_isolation", "NEG_NON_RC", exc, "55000")

            # 4. Cross-actor REPLAY isolation (catches M3_UNSCOPED_REPLAY!)
            sub_orig = ec.execute(
                "SELECT pgcage_api.submit_v1(%s, %s, 'op_replay_scope_1', %s::pg_catalog.jsonb)",
                (tok_a1, v_probe.name, _req_for(v_probe, amount=small_amt)),
            ).fetchone()[0]
            assert sub_orig["ok"] is True
            # Same actor replays cleanly
            sub_same = ec.execute(
                "SELECT pgcage_api.submit_v1(%s, %s, 'op_replay_scope_1', %s::pg_catalog.jsonb)",
                (tok_a1, v_probe.name, _req_for(v_probe, amount=small_amt)),
            ).fetchone()[0]
            assert sub_same["status"] == "REPLAY"
            # Distinct actor bot_beta MUST get P0409 CONFLICT
            try:
                ec.execute(
                    "SELECT pgcage_api.submit_v1(%s, %s, 'op_replay_scope_1', %s::pg_catalog.jsonb)",
                    (tok_a2, v_probe.name, _req_for(v_probe, amount=small_amt)),
                )
                neg_results["cross_actor_replay"] = {"blocked": False, "sqlstate": None}
                probe_failures.append({"probe": "NEG_CROSS_ACTOR_REPLAY", "message": "distinct actor hijacked REPLAY!"})
            except psycopg.Error as exc:
                _record_neg_exc("cross_actor_replay", "NEG_CROSS_ACTOR_REPLAY", exc, "P0409")

            # 5. Per-grant pool_caps boundary (catches M8_DROP_GRANT_POOL_CAP via INV-2!)
            if v_main is not None:
                gcap_step = 1 if pspec_main.unit == "count" else gcap_amt
                for k in range(3):
                    try:
                        ec.execute(
                            "SELECT pgcage_api.submit_v1(%s, %s, %s, %s::pg_catalog.jsonb)",
                            (tok_gcap, v_main.name, f"op_gcap_{k}", _req_for(v_main, amount=gcap_step if v_main.amount_arg else None)),
                        )
                    except psycopg.Error:
                        pass

        # 6. Wrong principal check (worker calling submit_v1 -> 42501)
        with psycopg.connect(cluster.dsn(roles.worker, pw.worker, dbname), autocommit=True) as wc:
            try:
                wc.execute(
                    "SELECT pgcage_api.submit_v1(%s, %s, 'neg_wrong_role', %s::pg_catalog.jsonb)",
                    (tok_a1, v_probe.name, _req_for(v_probe, amount=small_amt)),
                )
                neg_results["wrong_principal"] = {"blocked": False, "sqlstate": None}
                probe_failures.append({"probe": "NEG_WRONG_PRINCIPAL", "message": "worker executed submit_v1!"})
            except psycopg.Error as exc:
                _record_neg_exc("wrong_principal", "NEG_WRONG_PRINCIPAL", exc, "42501")

        # 7. Transaction-local synchronous_commit='on' override check (catches M7_DROP_SYNC_COMMIT_OVERRIDE!)
        with psycopg.connect(cluster.dsn(roles.exec, pw.exec, dbname), autocommit=False) as ec:
            ec.execute("SET synchronous_commit = off")
            assert ec.execute("SHOW synchronous_commit").fetchone()[0] == "off"
            # W7 (Sol A): replay op_replay_scope_1 (the fenced entry point still sets the floor), so a pool with no
            # headroom left (a valid one-slot pool) cannot abort the baseline with P0402.
            sync_op = "op_replay_scope_1"
            try:
                ec.execute(
                    "SELECT pgcage_api.submit_v1(%s, %s, %s, %s::pg_catalog.jsonb)",
                    (tok_a1, v_probe.name, sync_op, _req_for(v_probe, amount=small_amt)),
                )
                in_tx_sync = ec.execute("SHOW synchronous_commit").fetchone()[0]
            except psycopg.Error as exc:
                # W4: a bound-table verb re-asserts the durability floor right after its reader call and refuses with
                # 42501 DEFINER_DRIFT when it does not hold; that refusal is ITSELF the evidence the floor was missing.
                if exc.sqlstate != "42501" or (exc.diag.message_primary or "") != "DEFINER_DRIFT":
                    raise
                in_tx_sync = "refused:DEFINER_DRIFT"
                ec.rollback()
            ec.commit()
            post_tx_sync = ec.execute("SHOW synchronous_commit").fetchone()[0]
            ec.commit()
            sync_ok = (in_tx_sync == "on" and post_tx_sync == "off")
            neg_results["sync_commit_tx_override"] = {
                "blocked": sync_ok,
                "in_tx_synchronous_commit": in_tx_sync,
                "post_tx_synchronous_commit": post_tx_sync,
            }
            if not sync_ok:
                probe_failures.append({
                    "probe": "PROBE_SYNC_COMMIT_OVERRIDE",
                    "message": f"synchronous_commit was {in_tx_sync!r} inside mutating tx (expected 'on')",
                })

        # 8. Hostile search_path + CREATE DOMAIN <evil>.jsonb probe. W16 AB-9d: a fresh schema name, never one the spec's
        # own tables may live in (and never dropped unless this probe created it).
        evil = psql.Identifier(f"pgc_probe_{secrets.token_hex(6)}")
        with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
            aconn.execute(psql.SQL("CREATE SCHEMA {}").format(evil))
        try:
            with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
                aconn.execute(psql.SQL("GRANT USAGE ON SCHEMA {} TO PUBLIC").format(evil))
                aconn.execute(psql.SQL("CREATE DOMAIN {}.jsonb AS text").format(evil))
            with psycopg.connect(cluster.dsn(roles.exec, pw.exec, dbname), autocommit=True) as ec:
                ec.execute(psql.SQL("SET search_path = {}, pg_catalog").format(evil))
                sp_op = "op_replay_scope_1"  # W7 (Sol A): a replay, like the durability probe above
                r_sp = ec.execute(
                    "SELECT pgcage_api.submit_v1(%s::pg_catalog.text, %s::pg_catalog.text, %s, %s::pg_catalog.jsonb)",
                    (tok_a1, v_probe.name, sp_op, _req_for(v_probe, amount=small_amt)),
                ).fetchone()[0]
                neg_results["hostile_search_path_domain"] = {"blocked": bool(r_sp.get("ok")), "status": r_sp.get("status")}
                if not r_sp.get("ok"):
                    probe_failures.append({"probe": "NEG_HOSTILE_SEARCH_PATH", "message": f"evil.jsonb probe failed: {r_sp!r}"})
        finally:
            with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
                aconn.execute(psql.SQL("DROP SCHEMA {} CASCADE").format(evil))

        # 9. D1 cross-binding reader isolation check (when >= 2 bound tables)
        if len(spec.tables) >= 2:
            tkeys = sorted(spec.tables.keys())
            t_a, t_b = tkeys[0], tkeys[1]
            rr_a = roles.reader_role(t_a)
            tbl_b = spec.tables[t_b]
            with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
                has_priv = aconn.execute(
                    "SELECT pg_catalog.has_any_column_privilege(%s, %s::pg_catalog.regclass, 'SELECT')",
                    (rr_a, psql.Identifier(tbl_b.schema, tbl_b.table).as_string(aconn)),
                ).fetchone()[0]
            neg_results["d1_cross_binding_isolation"] = {"blocked": not bool(has_priv), "reader": rr_a, "other_table": t_b}
            if has_priv:
                probe_failures.append({"probe": "NEG_D1_CROSS_BINDING", "message": f"{rr_a} can read {t_b}!"})

        # 10. Four-eyes self-approval check (catches M2_DROP_FOUR_EYES via INV-5!)
        if v_appr is not None:
            if v_appr.amount_arg:
                aspec_a = v_appr.args[v_appr.amount_arg]
                lo_a = aspec_a.min_val if aspec_a.min_val is not None else 1
                hi_a = min(v_appr.max_single, aspec_a.max_val) if aspec_a.max_val is not None else v_appr.max_single
                if v_appr.approval_mode == "threshold":
                    appr_amt = min(hi_a, max(lo_a, v_appr.auto_max + 10))
                else:
                    appr_amt = min(hi_a, max(lo_a, 10))
            else:
                appr_amt = None
            with psycopg.connect(cluster.dsn(roles.exec, pw.exec, dbname), autocommit=True) as ec:
                sub_ap = ec.execute(
                    "SELECT pgcage_api.submit_v1(%s, %s, 'op_four_eyes_1', %s::pg_catalog.jsonb)",
                    (tok_a1, v_appr.name, _req_for(v_appr, amount=appr_amt)),
                ).fetchone()[0]
            assert sub_ap["status"] == "AWAITING_APPROVAL"
            ap_uid = sub_ap["action_uid"]
            # bot_alpha tries to self-approve!
            with psycopg.connect(cluster.dsn(roles.approver, pw.approver, dbname), autocommit=True) as apc:
                try:
                    apc.execute(
                        "SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED', 'self-approve')",
                        (tok_app_self, ap_uid),
                    )
                    neg_results["four_eyes_self_approve"] = {"blocked": False, "sqlstate": None}
                    probe_failures.append({"probe": "NEG_FOUR_EYES", "message": "self-approval succeeded!"})
                except psycopg.Error as exc:
                    _record_neg_exc("four_eyes_self_approve", "NEG_FOUR_EYES", exc, "P0403")
                # Now distinct approver approves cleanly with display_digest!
                if neg_results["four_eyes_self_approve"]["blocked"]:
                    pend = apc.execute("SELECT pgcage_api.list_pending_v1(%s, %s, 50)", (tok_app_ok, v_appr.name)).fetchone()[0]
                    item = next(x for x in pend["items"] if x["action_uid"] == ap_uid)
                    dec = apc.execute(
                        "SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED', 'verified', %s)",
                        (tok_app_ok, ap_uid, item["display_digest"]),
                    ).fetchone()[0]
                    assert dec.get("ok") is True and (dec.get("decision") == "APPROVED" or dec.get("status") == "APPROVED")

        # 11. Admin revoke_grant_v1 cascade check (catches M4_SKIP_REVOKE_CASCADE via INV-6!)
        if v_main is not None:
            with psycopg.connect(cluster.dsn(roles.exec, pw.exec, dbname), autocommit=True) as ec:
                ec.execute(
                    "SELECT pgcage_api.submit_v1(%s, %s, 'op_before_revoke_1', %s::pg_catalog.jsonb)",
                    (tok_rev, v_main.name, _req_for(v_main, amount=small_amt)),
                )
        with psycopg.connect(cluster.dsn(roles.admin, pw.admin, dbname), autocommit=True) as adc:
            rev_ok = adc.execute(
                "SELECT pgcage_api.revoke_grant_v1(%s, 'verify_cascade')",
                (token_sha256(tok_rev),),
            ).fetchone()[0]
            assert rev_ok is True
        # Attempt submit with revoked grant -> must fail 28000
        with psycopg.connect(cluster.dsn(roles.exec, pw.exec, dbname), autocommit=True) as ec:
            try:
                ec.execute(
                    "SELECT pgcage_api.submit_v1(%s, %s, 'op_after_revoke_1', %s::pg_catalog.jsonb)",
                    (tok_rev, v_probe.name, _req_for(v_probe, amount=small_amt)),
                )
                neg_results["revoked_grant_submit"] = {"blocked": False, "sqlstate": None}
                probe_failures.append({"probe": "NEG_REVOKED_GRANT", "message": "revoked grant admitted action!"})
            except psycopg.Error as exc:
                _record_neg_exc("revoked_grant_submit", "NEG_REVOKED_GRANT", exc, "28000")

        # ---- PHASE D: Fault-Injected Worker + Receipt-First Projector + Stale-Generation Reclaim ----
        n_racers = 0
        race_cap_slots = 0
        race_admitted = 0
        race_blocked = 0

        if v_main is None:
            neg_results["stale_generation_finish"] = {"inapplicable": True, "reason": "hold-only spec has no outbox verb"}
            neg_results["fail_after_receipt_quarantined"] = {"inapplicable": True, "reason": "hold-only spec has no outbox verb"}
        else:
            # 12. Stale-generation finish_v1 probe (catches M5_DROP_CLAIM_GEN_FENCE!)
            with psycopg.connect(cluster.dsn(roles.exec, pw.exec, dbname), autocommit=True) as ec:
                sg_sub = ec.execute(
                    "SELECT pgcage_api.submit_v1(%s, %s, 'op_stalegen_1', %s::pg_catalog.jsonb)",
                    (tok_a1, v_main.name, _req_for(v_main, amount=small_amt)),
                ).fetchone()[0]
            uid_sg = sg_sub["action_uid"]
            _ensure_approved(uid_sg, v_main.name, sg_sub["status"])
            with psycopg.connect(cluster.dsn(roles.worker, pw.worker, dbname), autocommit=True) as wc:
                c1 = None
                for _ in range(25):
                    cand = wc.execute("SELECT pgcage_api.claim_v1(%s, 1)", (v_main.name,)).fetchone()[0]
                    if cand is None:
                        break
                    if cand["action_uid"] == uid_sg:
                        c1 = cand
                        break
                    wc.execute(
                        "SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)",
                        (cand["action_uid"], int(cand["claim_generation"]), f"prov_{cand['action_uid'][:8]}"),
                    )
                assert c1 is not None
                gen1 = int(c1["claim_generation"])
                # Force lease expiry via admin/worker wait (1.15s) then reclaim -> gen2 = gen1 + 1
                time.sleep(1.15)
                c2 = None
                for _ in range(25):
                    cand = wc.execute("SELECT pgcage_api.claim_v1(%s, 30)", (v_main.name,)).fetchone()[0]
                    if cand is None:
                        break
                    if cand["action_uid"] == uid_sg:
                        c2 = cand
                        break
                    wc.execute(
                        "SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)",
                        (cand["action_uid"], int(cand["claim_generation"]), f"prov_{cand['action_uid'][:8]}"),
                    )
                assert c2 is not None and int(c2["claim_generation"]) == gen1 + 1
                # Stale worker tries finish_v1 with OLD gen1 -> MUST return False!
                stale_ok = wc.execute(
                    "SELECT pgcage_api.finish_v1(%s::uuid, %s, 'prov_stale')",
                    (uid_sg, gen1),
                ).fetchone()[0]
                neg_results["stale_generation_finish"] = {"blocked": not bool(stale_ok), "stale_returned": bool(stale_ok)}
                if stale_ok:
                    probe_failures.append({"probe": "FAULT_STALE_GEN_FINISH", "message": "stale worker finished reclaimed action!"})
                else:
                    wc.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, 'prov_gen2')", (uid_sg, int(c2["claim_generation"])))

            # 13. Receipt-first projection + fail_v1 receipt guard (catches M6_FAIL_IGNORES_RECEIPT via INV-7!)
            if v_proj is not None and any(v_proj.table_key in p.bindings for p in spec.projectors.values()):
                proj_role = next(r for r, pspec in spec.projectors.items() if v_proj.table_key in pspec.bindings)
                proj_amt = _small_amt_for(v_proj)
                with psycopg.connect(cluster.dsn(roles.exec, pw.exec, dbname), autocommit=True) as ec:
                    sp_res = ec.execute(
                        "SELECT pgcage_api.submit_v1(%s, %s, 'op_proj_fault_1', %s::pg_catalog.jsonb)",
                        (tok_a1, v_proj.name, _req_for(v_proj, amount=proj_amt)),
                    ).fetchone()[0]
                p_uid = sp_res["action_uid"]
                _ensure_approved(p_uid, v_proj.name, sp_res["status"])
                # Claim it
                with psycopg.connect(cluster.dsn(roles.worker, pw.worker, dbname), autocommit=True) as wc:
                    p_claim = None
                    for _ in range(25):
                        cand = wc.execute("SELECT pgcage_api.claim_v1(%s, 30)", (v_proj.name,)).fetchone()[0]
                        if cand is None:
                            break
                        if cand["action_uid"] == p_uid:
                            p_claim = cand
                            break
                        wc.execute(
                            "SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)",
                            (cand["action_uid"], int(cand["claim_generation"]), f"prov_{cand['action_uid'][:8]}"),
                        )
                    assert p_claim is not None
                    p_gen = int(p_claim["claim_generation"])
                    idem_key = p_claim["provider_idem_key"]
                    with provider_lock:
                        provider_calls[idem_key] = provider_calls.get(idem_key, 0) + 1
                # Projector connects directly as the enrolled projector login (session_user check!)
                proj_pw = f"proj_{seed}_pw"
                with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
                    aconn.execute(
                        psql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(
                            psql.Identifier(proj_role), psql.Literal(proj_pw)
                        )
                    )
                with psycopg.connect(cluster.dsn(proj_role, proj_pw, dbname), autocommit=False) as pconn:
                    rec1 = _record_projection(
                        pconn, p_uid, p_gen, "prov_proj_001", spec.journal_binding,
                        posting_first=bool(rng.getrandbits(1)),
                    )
                    assert rec1["status"] == "RECORDED"
                    # Replay in same/second tx returns REPLAY (zero duplicate app DML!)
                    rec2 = pconn.execute(
                        "SELECT pgcage_api.record_projection_v1(%s::uuid, %s::int4, 'prov_proj_001')",
                        (p_uid, p_gen),
                    ).fetchone()[0]
                    assert rec2["status"] == "REPLAY"
                    pconn.commit()
                with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
                    aconn.execute(psql.SQL("ALTER ROLE {} PASSWORD NULL").format(psql.Identifier(proj_role)))
                # Now worker calls fail_v1(..., permanent=True, uncertain=False) after receipt committed!
                # MUST route to RECONCILE_REQUIRED (NOT FAILED!) — catches M6_FAIL_IGNORES_RECEIPT!
                with psycopg.connect(cluster.dsn(roles.worker, pw.worker, dbname), autocommit=True) as wc:
                    f_st = wc.execute(
                        "SELECT pgcage_api.fail_v1(%s::uuid, %s, 'worker_crashed_after_proj', true, false)",
                        (p_uid, p_gen),
                    ).fetchone()[0]
                    neg_results["fail_after_receipt_quarantined"] = {"blocked": f_st == "RECONCILE_REQUIRED", "resulting_status": f_st}
                    if f_st != "RECONCILE_REQUIRED":
                        probe_failures.append({
                            "probe": "FAULT_RECEIPT_FAIL",
                            "message": f"fail_v1 after receipt transitioned to {f_st!r} instead of RECONCILE_REQUIRED",
                        })

            # 14. Seeded Concurrent Pool-Cap Race (catches M1_DROP_FENCE_LOCK via INV-1!)
            # Lower tenant cap tightly so 10 concurrent threads slam the exact boundary!
            race_base = v_main.auto_max if (v_main.auto_max and v_main.auto_max > 0) else (v_main.max_single or 100)
            race_unit = 1 if pspec_main.unit == "count" else max(10, min(100, max(20, race_base) // 2))
            if v_main.amount_arg:
                aspec_r = v_main.args[v_main.amount_arg]
                lo_r = aspec_r.min_val if aspec_r.min_val is not None else 1
                hi_r = min(v_main.max_single, aspec_r.max_val) if aspec_r.max_val is not None else v_main.max_single
                race_unit = min(hi_r, max(lo_r, race_unit))
            with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
                # W6 (Sol P2): the cohort fits the installed exec connection limit (a 2-session lane races 2 clients
                # over 1 slot); a single-session lane cannot race at all.
                exec_limit = aconn.execute("SELECT rolconnlimit FROM pg_catalog.pg_roles WHERE rolname = %s",
                                           (roles.exec,)).fetchone()[0]
            n_racers = 10 if exec_limit < 0 else min(10, exec_limit)
            # W13 AB-9c: a single-session exec lane has no second racer: no race (and no M1 self-test mutant).
            if n_racers >= 2:
                race_cap_slots = min(3, n_racers - 1)
                with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
                    # Measure existing usage in this pool so we tighten cap to current + 3*race_unit
                    cur_u, cur_c = aconn.execute(
                        """
                        SELECT COALESCE(SUM(amount), 0), COUNT(*)
                          FROM pgcage.actions
                         WHERE tenant_id = %s AND pool = %s
                           AND status IN ('AWAITING_APPROVAL','APPROVED','CLAIMED','RECONCILE_REQUIRED','ACTIVE','EXECUTED')
                        """,
                        (t1, v_main.pool),
                    ).fetchone()
                tight_cap_u = int(cur_u) + race_cap_slots * race_unit
                tight_cap_c = int(cur_c) + race_cap_slots
                if pspec_main.override_max is not None:
                    omax = int(pspec_main.override_max)
                    avail_c = max(0, omax - int(cur_c))
                    if pspec_main.unit != "count":
                        avail_u = max(0, omax - int(cur_u))
                        if avail_u < race_unit and v_main.amount_arg:
                            race_unit = lo_r
                        max_slots = min(race_cap_slots, avail_c, avail_u // max(1, race_unit))
                    else:
                        max_slots = min(race_cap_slots, avail_c)
                    race_cap_slots = max_slots
                    tight_cap_u = int(cur_u) + race_cap_slots * race_unit
                    tight_cap_c = int(cur_c) + race_cap_slots
                with psycopg.connect(cluster.dsn(roles.admin, pw.admin, dbname), autocommit=True) as adc:
                    # W5 (Sol A9): a count pool's unit cap binds too, so both caps are set to the same boundary.
                    adc.execute(
                        "SELECT pgcage_api.set_tenant_limits_v1(%s, %s, %s, %s, false, 'verify_tight_race', false)",
                        (eff_t1, v_main.pool, tight_cap_u, tight_cap_c),
                    )

                race_delays = [rng.randrange(4) / 1000 for _ in range(n_racers)]
                barrier = threading.Barrier(n_racers)
                race_wrong_err = 0
                race_lock = threading.Lock()

                def _racer(idx: int) -> None:
                    nonlocal race_admitted, race_blocked, race_wrong_err
                    op_id = f"race_{seed}_{idx:02d}"
                    req = _req_for(v_main, amount=race_unit if v_main.amount_arg else None)
                    with psycopg.connect(cluster.dsn(roles.exec, pw.exec, dbname), autocommit=True) as rc:
                        barrier.wait(timeout=10.0)
                        time.sleep(race_delays[idx])
                        try:
                            rc.execute(
                                "SELECT pgcage_api.submit_v1(%s, %s, %s, %s::pg_catalog.jsonb)",
                                (tok_a1, v_main.name, op_id, req),
                            )
                            with race_lock:
                                race_admitted += 1
                        except psycopg.Error as exc:
                            with race_lock:
                                race_blocked += 1
                                if exc.sqlstate != "P0402":
                                    race_wrong_err += 1

                with concurrent.futures.ThreadPoolExecutor(max_workers=n_racers) as pool:
                    futs = [pool.submit(_racer, i) for i in range(n_racers)]
                    for f in futs:
                        f.result()
                # W9R6-A-Neon P2-1: the tight race cap is the probe's own; chaos and the final check run without it.
                with psycopg.connect(cluster.dsn(roles.admin, pw.admin, dbname), autocommit=True) as adc:
                    _reset_pool_limit(adc, v_main.pool)

                if sql_mutator is None and (
                    race_admitted != race_cap_slots
                    or race_blocked != (n_racers - race_cap_slots)
                    or race_wrong_err > 0
                ):
                    probe_failures.append({
                        "probe": "RACE_BASELINE_MISMATCH",
                        "message": (
                            f"expected exactly {race_cap_slots} admitted and {n_racers - race_cap_slots} P0402 blocked, "
                            f"got admitted={race_admitted}, blocked={race_blocked}, non_p0402={race_wrong_err}"
                        ),
                    })

        if sql_mutator is None:
            chaos_schedule = _chaos()

        if journal_mutant:
            # W2: catalog-tamper journal mutants are applied right before the orphan probes. Applied any earlier,
            # the engine's runtime `_journal_contract_check()` guard makes every projection fail closed (JOURNAL_CONTRACT_DRIFT)
            # and the oracle never gets to prove it catches an orphan commit on a tampered bijection.
            mutation_sql = sql_mutator[1](spec)
            patch_sha256 = hashlib.sha256(mutation_sql.encode("utf-8")).hexdigest()
            with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
                aconn.execute(mutation_sql)
        if spec.journal_binding:
            _probe_bijection_orphans(cluster.dsn(dbname=dbname), spec.journal_binding, neg_results, probe_failures)

        # Drain WAL before postmaster crash
        _drain_wal()
        oracle.flag_unsettled_revokes()
        pre_crash_commits = oracle.commit_idx

        # 15. Real Postmaster Process Crash (`pg_ctl -m immediate`) + WAL Recovery!
        if do_postmaster_crash:
            interrupted_sha = token_sha256(new_token())
            interrupted = psycopg.connect(cluster.dsn(roles.agent_issuer, pw.agent_issuer, dbname))
            try:
                interrupted.execute(
                    "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'bot_interrupted', %s, 60, NULL, %s, 'verify_crash')",
                    (interrupted_sha, eff_t1, agent_scopes, obo),
                )
                crash_recovery_ms = cluster.crash_and_recover()
            finally:
                interrupted.close()
            with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
                if aconn.execute("SELECT 1 FROM pgcage.grants WHERE token_sha256 = %s", (interrupted_sha,)).fetchone():
                    probe_failures.append({
                        "probe": "CRASH_UNCOMMITTED_GRANT_SURVIVED",
                        "message": "an uncommitted grant was visible after recovery",
                    })
            post_committed = False
            if v_main is not None:
                with psycopg.connect(cluster.dsn(roles.worker, pw.worker, dbname), autocommit=True) as wc:
                    post_c = wc.execute("SELECT pgcage_api.claim_v1(%s, 30)", (v_main.name,)).fetchone()[0]
                    if post_c is not None and post_c.get("recovery_only"):
                        # W13 AB-9d: a reclaimed / uncertain claim is never dispatched again: finish it from its
                        # projection receipt's provider reference, or fail it as uncertain, as the worker does.
                        p_gen = int(post_c["claim_generation"])
                        ref = post_c.get("projection_provider_ref") if post_c.get("has_projection_receipt") else None
                        if ref:
                            post_committed = bool(wc.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)",
                                                             (post_c["action_uid"], p_gen, ref)).fetchone()[0])
                        else:
                            wc.execute("SELECT pgcage_api.fail_v1(%s::uuid, %s, 'postcrash_recovery', true, true)",
                                       (post_c["action_uid"], p_gen))
                            post_committed = True
                    elif post_c is not None:
                        ik = post_c["provider_idem_key"]
                        with provider_lock:
                            provider_calls[ik] = provider_calls.get(ik, 0) + 1
                        post_committed = bool(wc.execute(
                            "SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)",
                            (post_c["action_uid"], int(post_c["claim_generation"]), f"prov_postcrash_{seed}"),
                        ).fetchone()[0])
            if not post_committed:
                # Guarantee a real post-restart ledger WAL commit even on human-only or hold-only specs!
                tok_post = new_token()
                with psycopg.connect(cluster.dsn(roles.agent_issuer, pw.agent_issuer, dbname), autocommit=True) as ic:
                    ic.execute(
                        "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, 'bot_postcrash', %s, 60, NULL, %s, 'v_post')",
                        (token_sha256(tok_post), eff_t1, agent_scopes, obo),
                    )
                with psycopg.connect(cluster.dsn(roles.admin, pw.admin, dbname), autocommit=True) as adc:
                    adc.execute(
                        "SELECT pgcage_api.revoke_grant_v1(%s, 'verify_postcrash_wal')",
                        (token_sha256(tok_post),),
                    )
            _drain_wal()
            if oracle.commit_idx <= pre_crash_commits:
                probe_failures.append({
                    "probe": "CRASH_RECOVERY_NO_POST_COMMIT",
                    "message": f"no post-restart WAL commit observed (commits stayed at {oracle.commit_idx})",
                })

        # Provider at-most-once check
        dup_provider = {k: v for k, v in provider_calls.items() if v > 1}
        if dup_provider:
            probe_failures.append({"probe": "INV7_PROVIDER_DUP", "message": f"duplicate provider calls: {dup_provider}"})

    finally:
        # ALWAYS drop logical slot & restore REPLICA IDENTITY DEFAULT
        try:
            with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
                aconn.execute(
                    "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = %s",
                    (slot_name,),
                )
                for rt in replica_tables:
                    aconn.execute(f"ALTER TABLE {rt} REPLICA IDENTITY DEFAULT")
        except Exception:
            pass

    final_check: dict[str, Any] | None = None
    if lock is not None:
        with psycopg.connect(cluster.dsn(roles.admin, pw.admin, dbname), autocommit=True) as adc:
            # Probe headroom and the race cap were the harness's, not the spec's: clear them before attesting.
            for pname in sorted(set(headroom_pools) | ({v_main.pool} if v_main is not None else set())):
                adc.execute("SELECT pgcage_api.set_tenant_limits_v1(%s, %s, NULL, NULL, NULL, 'verify_probe_headroom', true)",
                            (eff_t1, pname))
        chk1 = check_manifest_v7(cluster.dsn(roles.auditor, pw.auditor, dbname), lock, spec=spec)
        final_check = {
            "status": chk1.status,
            "exit_code": chk1.exit_code,
            "fail_findings": [f.code for f in chk1.findings if f.severity == "FAIL"],
        }

    # Drop this disposable database + cage roles cleanly so subsequent mutant runs start with a pristine cluster!
    try:
        with psycopg.connect(cluster.dsn(dbname="postgres"), autocommit=True) as pconn:
            pconn.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')
            for rname in sorted(roles.all):
                pconn.execute(psql.SQL("DROP ROLE IF EXISTS {}").format(psql.Identifier(rname)))
    except Exception:
        pass

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
    all_violations = [v.to_dict() for v in oracle.violations]
    passed = (
        len(all_violations) == 0
        and len(probe_failures) == 0
        and (initial_check is None or initial_check["exit_code"] == 0)
        and (final_check is None or final_check["exit_code"] == 0)
    )
    return {
        "passed": passed,
        "seed": seed,
        "elapsed_ms": elapsed_ms,
        "commits_checked": oracle.commit_idx,
        "wal_records_parsed": oracle.total_wal_records,
        "race": {
            "racers": n_racers,
            "cap_slots": race_cap_slots,
            "admitted": race_admitted,
            "blocked": race_blocked,
        },
        "crash_recovery_ms": crash_recovery_ms,
        "chaos_schedule": chaos_schedule,
        "negative_attacks": neg_results,
        "wal_violations": all_violations,
        "probe_failures": probe_failures,
        "initial_check": initial_check,
        "final_check": final_check,
        "patch_sha256": patch_sha256,
        "commit_history": oracle.commit_history,
    }


# ---------------------------------------------------------------------------
# 6. Mutation Catalog (`--self-test`)
# ---------------------------------------------------------------------------

def _mut_m1_drop_fence(sql: str) -> str:
    # Remove tenant_controls row locks in submit_* functions so concurrent racers breach pool cap!
    s = sql.replace(
        "PERFORM 1 FROM ONLY pgcage.tenant_controls tc WHERE tc.tenant_id = p_tenant FOR NO KEY UPDATE;",
        "PERFORM 1; -- MUTANT M1: dropped tenant_controls fence lock",
    )
    return s.replace(
        "PERFORM 1 FROM ONLY pgcage.tenant_controls tc WHERE tc.tenant_id = p_tenant FOR UPDATE;",
        "PERFORM 1; -- MUTANT M1: dropped tenant_controls fence lock",
    )


def _mut_m2_drop_four_eyes(sql: str) -> str:
    return sql.replace(
        "RAISE EXCEPTION 'FOUR_EYES' USING ERRCODE = 'P0403';",
        "NULL; -- MUTANT M2: dropped four-eyes guard",
    )


def _mut_m3_unscoped_replay(sql: str) -> str:
    pattern = re.compile(
        r"OR \(v_existing\.grant_sha256 <> p_grant_sha256\s+"
        r"AND NOT \(pg_catalog\.lower\(pg_catalog\.btrim\(v_existing\.requested_by\)(?: COLLATE pg_catalog\.\"C\")?\) = "
        r"pg_catalog\.lower\(pg_catalog\.btrim\(p_actor\)(?: COLLATE pg_catalog\.\"C\")?\)\s+"
        r"AND v_existing\.on_behalf_of IS NOT DISTINCT FROM p_on_behalf_of\)\) THEN",
        re.MULTILINE,
    )
    return pattern.sub("OR false THEN -- MUTANT M3: unscoped replay", sql)


def _mut_m4_skip_revoke_cascade(sql: str) -> str:
    # Every revoke path (issuer, admin, delegation subtree) fails clean pending work through one shared cascade.
    return sql.replace("     WHERE a.grant_sha256 = ANY (",
                       "     WHERE false AND a.grant_sha256 = ANY (  -- MUTANT M4: skipped revoke-cascade cancel\n")


def _mut_m5_drop_claim_gen(sql: str) -> str:
    return sql.replace(
        "IF v_a.status <> 'CLAIMED' OR v_a.claim_generation IS DISTINCT FROM p_claim_generation THEN",
        "IF v_a.status <> 'CLAIMED' THEN -- MUTANT M5: dropped claim_generation fence",
        1,
    )


def _mut_m6_fail_ignores_receipt(sql: str) -> str:
    return sql.replace(
        "IF EXISTS (SELECT 1 FROM ONLY pgcage.projection_receipts pr WHERE pr.action_uid = v_a.action_uid) THEN",
        "IF false THEN -- MUTANT M6: fail_v1 ignores projection receipt",
        1,
    )


def _mut_m7_drop_sync_commit(sql: str) -> str:
    return sql.replace(
        "PERFORM pg_catalog.set_config('synchronous_commit', 'on', true);",
        "NULL; -- MUTANT M7: dropped transaction-local synchronous_commit=on",
        1,
    )


def _mut_m8_drop_grant_cap(sql: str) -> str:
    out = sql.replace(
        "RAISE EXCEPTION 'BUDGET_EXCEEDED:GRANT_CAP' USING ERRCODE = 'P0402';",
        "NULL; -- MUTANT M8: dropped per-grant pool_caps check",
    )
    return out.replace(
        "RAISE EXCEPTION 'BUDGET_EXCEEDED:SUBTREE_CAP' USING ERRCODE = 'P0402';",
        "NULL; -- MUTANT M8: dropped delegation subtree pool_caps check",
    )


def _mut_drop_receipt_fk(spec: CageSpec) -> str:
    key, _ = spec.journal_binding
    return psql.SQL("ALTER TABLE pgcage.projection_receipts DROP CONSTRAINT {}").format(
        psql.Identifier(journal_constraint_names(key)[0]),
    ).as_string()


def _mut_unenforce_journal_fk(spec: CageSpec) -> str:
    key, journal = spec.journal_binding
    return psql.SQL("ALTER TABLE {} ALTER CONSTRAINT {} NOT ENFORCED").format(
        psql.Identifier(journal.schema, journal.table),
        psql.Identifier(journal_constraint_names(key)[1]),
    ).as_string()


MUTANT_CATALOG: tuple[tuple[str, str, str, Any], ...] = (
    ("M1_DROP_FENCE_LOCK", "Drop tenant_controls row lock in submit_* (concurrency race)", "INV1_POOL_CAP_BREACH", _mut_m1_drop_fence),
    ("M2_DROP_FOUR_EYES", "Drop four-eyes self-approval guard in decide_v1", "INV5_FOUR_EYES_VIOLATION", _mut_m2_drop_four_eyes),
    ("M3_UNSCOPED_REPLAY", "Remove actor/on_behalf_of scoping on REPLAY in submit_*", "NEG_CROSS_ACTOR_REPLAY", _mut_m3_unscoped_replay),
    ("M4_SKIP_REVOKE_CASCADE", "Skip pending-action cancellation in revoke_grant_v1", "INV6_REVOKE_CASCADE_MISSED", _mut_m4_skip_revoke_cascade),
    ("M5_DROP_CLAIM_GEN_FENCE", "Drop claim_generation check in finish_v1", "FAULT_STALE_GEN_FINISH", _mut_m5_drop_claim_gen),
    ("M6_FAIL_IGNORES_RECEIPT", "Allow fail_v1 to mark receipt-backed action FAILED", "INV7_RECEIPT_FAILED_VIOLATION", _mut_m6_fail_ignores_receipt),
    ("M7_DROP_SYNC_COMMIT_OVERRIDE", "Drop transaction-local synchronous_commit='on' in _check_env_fence", "PROBE_SYNC_COMMIT_OVERRIDE", _mut_m7_drop_sync_commit),
    ("M8_DROP_GRANT_POOL_CAP", "Drop per-grant pool_caps budget guard in submit_*", "INV2_GRANT_CAP_BREACH", _mut_m8_drop_grant_cap),
    ("M9_DROP_RECEIPT_TO_JOURNAL_FK", "Drop the receipt-to-journal FK", "INV8_BIJECTION_PAIR_MISMATCH", _mut_drop_receipt_fk),
    ("M10_UNENFORCED_JOURNAL_FK", "Mark the journal-to-receipt FK NOT ENFORCED", "INV8_BIJECTION_PAIR_MISMATCH", _mut_unenforce_journal_fk),
)


# ---------------------------------------------------------------------------
# 7. Public Entrypoint: `verify_spec` + Markdown Summary Renderer
# ---------------------------------------------------------------------------

def verify_spec(
    spec: CageSpec,
    *,
    seed: int = 42,
    seeds: int = 1,
    self_test: bool = False,
    pg_bin: str | Path | None = None,
) -> dict[str, Any]:
    """Verify consecutive seeds on isolated databases, with one optional mutant matrix."""
    if type(seeds) is not int or seeds < 1:
        raise ValueError("seeds must be a positive integer")
    with logical_verify_cluster(pg_bin) as cluster:
        with psycopg.connect(cluster.dsn(dbname="postgres"), autocommit=True) as c:
            pg_ver = str(c.execute("SELECT version()").fetchone()[0])
            pg_num = int(c.execute("SELECT current_setting('server_version_num')::int4").fetchone()[0])

        baselines = [
            _run_verification_in_db(cluster, "verify_baseline", spec, seed=seed + offset)
            for offset in range(seeds)
        ]

        mutants_out: list[dict[str, Any]] = []
        v_main_spec = _pick_primary_outbox_verb(spec)
        if self_test:
            for idx, (m_id, desc, expected_killer, mut_fn) in enumerate(MUTANT_CATALOG, 1):
                if m_id in _JOURNAL_MUTANT_IDS and not spec.journal_binding:
                    continue
                if m_id == "M10_UNENFORCED_JOURNAL_FK" and pg_num < 180000:
                    mutants_out.append({
                        "id": m_id, "description": desc, "expected_killer": expected_killer,
                        "status": "SKIPPED", "reason": "PostgreSQL < 18 does not support NOT ENFORCED foreign keys",
                    })
                    continue
                dbname = f"verify_m{idx}"
                eff_expected = expected_killer
                if m_id == "M1_DROP_FENCE_LOCK" and v_main_spec is not None and spec.pools[v_main_spec.pool].unit == "count":
                    eff_expected = "INV1_POOL_COUNT_BREACH"
                # Skip mutants that require optional spec features not present in this spec
                if v_main_spec is None and m_id in (
                    "M1_DROP_FENCE_LOCK",
                    "M2_DROP_FOUR_EYES",
                    "M4_SKIP_REVOKE_CASCADE",
                    "M5_DROP_CLAIM_GEN_FENCE",
                    "M6_FAIL_IGNORES_RECEIPT",
                    "M8_DROP_GRANT_POOL_CAP",
                ):
                    mutants_out.append({
                        "id": m_id, "description": desc, "expected_killer": eff_expected,
                        "status": "SKIPPED", "reason": "spec has no outbox verb",
                    })
                    continue
                if m_id == "M1_DROP_FENCE_LOCK" and any((b.get("race") or {}).get("racers", 2) < 2 for b in baselines):
                    # W13 AB-9c: an exec CONNECTION LIMIT of 1 leaves the race probe nothing to race with.
                    mutants_out.append({
                        "id": m_id, "description": desc, "expected_killer": eff_expected,
                        "status": "SKIPPED", "reason": "exec connection limit leaves no concurrent racers",
                    })
                    continue
                if m_id == "M2_DROP_FOUR_EYES" and _pick_approval_verb(spec) is None:
                    mutants_out.append({
                        "id": m_id, "description": desc, "expected_killer": eff_expected,
                        "status": "SKIPPED", "reason": "spec has no approval-gated verb",
                    })
                    continue
                v_proj = _pick_projection_verb(spec)
                if m_id == "M6_FAIL_IGNORES_RECEIPT" and (
                    v_proj is None or not any(v_proj.table_key in p.bindings for p in spec.projectors.values())
                ):
                    mutants_out.append({
                        "id": m_id, "description": desc, "expected_killer": eff_expected,
                        "status": "SKIPPED", "reason": "spec has no projection-enrolled verb",
                    })
                    continue
                try:
                    m_res = _run_verification_in_db(
                        cluster,
                        dbname,
                        spec,
                        seed=seed + idx,
                        sql_mutator=(m_id, mut_fn),
                        do_postmaster_crash=False,
                    )
                    wal_ids = [v["invariant_id"] for v in m_res["wal_violations"]]
                    probe_ids = [p["probe"] for p in m_res["probe_failures"]]
                    check_ids = (m_res["final_check"] or {}).get("fail_findings", [])
                    all_killers = wal_ids + probe_ids + check_ids
                    # A mutant is KILLED ONLY if its named expected semantic invariant or probe fired!
                    matched_expected = eff_expected in all_killers
                    if m_id == "M10_UNENFORCED_JOURNAL_FK":
                        matched_expected = matched_expected and "BIJECTION_FK_NOT_ENFORCED" in check_ids
                    if matched_expected:
                        m_status = "KILLED"
                    elif all_killers:
                        m_status = "UNEXPECTED_FAIL"
                    else:
                        m_status = "SURVIVED"
                    first_witness = next(
                        (v for v in m_res["wal_violations"] if v["invariant_id"] == eff_expected),
                        next(
                            (p for p in m_res["probe_failures"] if p["probe"] == eff_expected),
                            m_res["wal_violations"][0]
                            if m_res["wal_violations"]
                            else (m_res["probe_failures"][0] if m_res["probe_failures"] else None),
                        ),
                    )
                    mutants_out.append({
                        "id": m_id,
                        "description": desc,
                        "expected_killer": eff_expected,
                        "applied": True,
                        "patch_sha256": m_res["patch_sha256"],
                        "status": m_status,
                        "killed_by": all_killers,
                        "matched_expected": matched_expected,
                        "commits_checked": m_res["commits_checked"],
                        "elapsed_ms": m_res["elapsed_ms"],
                        "first_witness": first_witness,
                    })
                except Exception as exc:
                    # A failed mutant run must never leak its cluster-global cage roles into the next one.
                    _drop_verify_db(cluster, dbname, spec)
                    mutants_out.append({
                        "id": m_id,
                        "description": desc,
                        "expected_killer": eff_expected,
                        "applied": False,
                        "status": "ERROR",
                        "error": f"{type(exc).__name__}: {exc}",
                    })

        tested_mutants = [m for m in mutants_out if m["status"] != "SKIPPED"]
        killed_mutants = [m for m in tested_mutants if m["status"] == "KILLED" and m.get("matched_expected")]
        overall_ok = all(b["passed"] for b in baselines) and (not self_test or len(killed_mutants) == len(tested_mutants))

        return {
            "format": "pgcage.verify/v1",
            "pgcage_version": PGCAGE_VERSION,
            "postgres_version": pg_ver,
            "server_version_num": pg_num,
            "spec_sha256": spec.spec_sha256,
            "role_prefix": spec.role_prefix,
            "tenancy": spec.tenancy,
            "seed": seed,
            "passed": overall_ok,
            "baseline": baselines[0],
            "baselines": baselines,
            "self_test": {
                "enabled": self_test,
                "tested": len(tested_mutants),
                "killed": len(killed_mutants),
                "skipped": len(mutants_out) - len(tested_mutants),
                "mutants": mutants_out,
            },
        }


def render_verify_summary_md(report: dict[str, Any]) -> str:
    b = report["baseline"]
    st = report["self_test"]
    lines = [
        f"# `pgcage verify` Report (`{report['role_prefix']}` · seed `{report['seed']}`)",
        "",
        f"- **Result:** `{'PASS' if report['passed'] else 'FAIL'}`",
        f"- **PostgreSQL:** `{report['postgres_version']}`",
        f"- **Spec SHA-256:** `{report['spec_sha256'][:16]}...`",
        f"- **WAL commits checked (`test_decoding`):** `{b['commits_checked']}` (`{b['wal_records_parsed']}` WAL records, `0` violations)" if not b["wal_violations"] else f"- **WAL violations:** `{len(b['wal_violations'])}`",
        f"- **Concurrent race:** `{b['race']['racers']}` threads vs `{b['race']['cap_slots']}` slots -> `{b['race']['admitted']}` admitted, `{b['race']['blocked']}` blocked",
        f"- **Postmaster crash & WAL recovery (`pg_ctl -m immediate`):** `{b['crash_recovery_ms']} ms`",
        f"- **Final `pgcage check`:** `{b['final_check']['status'] if b['final_check'] else 'N/A'}`",
        "",
    ]
    if len(report.get("baselines", [])) > 1:
        lines.extend(["| Seed | Result | WAL commits | Violations | Crash recovery (ms) |", "|---|---|---|---|---|"])
        for run in report["baselines"]:
            status = "PASS" if run["passed"] else "FAIL"
            lines.append(f"| {run['seed']} | {status} | {run['commits_checked']} | {len(run['wal_violations'])} | {run['crash_recovery_ms']} |")
        lines.append("")
    if st["enabled"]:
        lines.append(f"## `--self-test` Mutation Kill Matrix ({st['killed']}/{st['tested']} killed)")
        lines.append("")
        lines.append("| Mutant | Status | Killer | First Witness (LSN / XID / Detail) |")
        lines.append("|---|---|---|---|")
        for m in st["mutants"]:
            w = m.get("first_witness") or {}
            if "lsn" in w:
                wit = f"commit #{w['commit_idx']} `LSN {w['lsn']}` `XID {w['xid']}`: {w['message']}"
            elif "message" in w:
                wit = w["message"]
            else:
                wit = m.get("reason") or m.get("error") or "-"
            killers = ", ".join(sorted(set(m.get("killed_by", [])))) or "-"
            lines.append(f"| `{m['id']}` | **{m['status']}** | `{killers}` | {wit} |")
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 8. UNCOMMITTABLE (`[phantom]`, Mode B) WAL Verifier + 4 Security Mutants (P1-P4)
# ---------------------------------------------------------------------------

def _mut_p1_drop_gate_trigger(_spec: CageSpec) -> str:
    return "DROP TRIGGER pgcage_phantom_gate_refuse ON pgcage.phantom_tx_gate;"


def _mut_p2_drop_drift_check(sql: str) -> str:
    s1 = sql.replace(
        "IF NOT pgcage._ph_hmac_eq(v_live_bh, v_r.exp_bh) THEN",
        "IF false THEN -- MUTANT P2: dropped Phase L drift check",
    )
    if s1 == sql:
        raise RuntimeError("_mut_p2_drop_drift_check failed to patch Phase L drift check")
    s2 = s1.replace(
        "f.op NOT IN ('U', 'D')\n                     OR pgcage._ph_hmac_eq(",
        "true -- MUTANT P2: dropped Phase V before-image check\n                     OR pgcage._ph_hmac_eq(",
    )
    if s2 == s1:
        raise RuntimeError("_mut_p2_drop_drift_check failed to patch Phase V before-image check")
    return s2


def _mut_p3_unenforce_undo_fk(_spec: CageSpec) -> str:
    return "ALTER TABLE pgcage.actions ALTER CONSTRAINT actions_phantom_undo_fk NOT ENFORCED;"


def _mut_p4_drop_envelope_hmac(sql: str) -> str:
    return sql.replace(
        "IF NOT pgcage._ph_hmac_eq(v_calc, v_mac) THEN",
        "IF false THEN -- MUTANT P4: dropped envelope HMAC verification",
        1,
    )


def _mut_p5_capture_trigger_when_tamper(spec: CageSpec) -> str:
    assert spec.phantom is not None
    _lkey, tkey = _select_phantom_fixture_pair(spec)
    pt = spec.phantom.tables[tkey]
    fqn = f'"{pt.schema.replace(chr(34), chr(34)*2)}"."{pt.table.replace(chr(34), chr(34)*2)}"'
    tg = phantom_trigger_name(tkey, "ins")
    return (
        f'DROP TRIGGER "{tg}" ON {fqn};\n'
        f'CREATE TRIGGER "{tg}" AFTER INSERT ON {fqn} '
        f"REFERENCING NEW TABLE AS ph_new FOR EACH STATEMENT WHEN (false) "
        f"EXECUTE FUNCTION pgcage._ph_cap_{tkey}_ins();\n"
        f'ALTER TABLE {fqn} ENABLE ALWAYS TRIGGER "{tg}";'
    )


def _mut_p6_rls_restrictive_tamper(spec: CageSpec) -> str:
    from .roles import V5RoleRegistry

    assert spec.phantom is not None
    roles = V5RoleRegistry.from_spec(spec)
    tkey = next(k for k in sorted(spec.phantom.tables) if spec.phantom.tables[k].tenant_column is not None)
    pt = spec.phantom.tables[tkey]
    fqn = f'"{pt.schema.replace(chr(34), chr(34)*2)}"."{pt.table.replace(chr(34), chr(34)*2)}"'
    pol = roles.phantom_policy_name(tkey, "rest")
    return (
        f'ALTER POLICY "{pol}" ON {fqn} '
        "USING ('pgcage_api.phantom_tenant()' IS NOT NULL) "
        "WITH CHECK ('pgcage_api.phantom_tenant()' IS NOT NULL);"
    )


_PHANTOM_POST_MUTANTS = frozenset({
    "P1_DROP_GATE_TRIGGER",
    "P3_UNENFORCE_UNDO_FK",
    "P5_CAPTURE_TRIGGER_WHEN_TAMPER",
    "P6_RLS_RESTRICTIVE_TAMPER",
})

PHANTOM_MUTANT_CATALOG: tuple[tuple[str, str, str, Any], ...] = (
    (
        "P1_DROP_GATE_TRIGGER",
        "Drop ENABLE ALWAYS refusal trigger on pgcage.phantom_tx_gate",
        "INV_P1_GATE_ROW_COMMITTED",
        _mut_p1_drop_gate_trigger,
    ),
    (
        "P2_DROP_DRIFT_CHECK",
        "Drop before-image HMAC drift check in _ph_lock_* and phantom_apply_v1",
        "PROBE_PHANTOM_DRIFT_REFUSAL",
        _mut_p2_drop_drift_check,
    ),
    (
        "P3_UNENFORCE_UNDO_FK",
        "Alter actions_phantom_undo_fk to NOT ENFORCED",
        "INV_P2_PHANTOM_UNDO_BIJECTION",
        _mut_p3_unenforce_undo_fk,
    ),
    (
        "P4_DROP_ENVELOPE_HMAC",
        "Drop HMAC check on signed draft envelope in phantom_propose_v1",
        "PROBE_PHANTOM_TAMPERED_ENVELOPE",
        _mut_p4_drop_envelope_hmac,
    ),
    (
        "P5_CAPTURE_TRIGGER_WHEN_TAMPER",
        "Replace root INSERT capture trigger with WHEN (false) keeping ENABLE ALWAYS and exact name",
        "PHANTOM_CAPTURE_TRIGGER_DRIFT",
        _mut_p5_capture_trigger_when_tamper,
    ),
    (
        "P6_RLS_RESTRICTIVE_TAMPER",
        "Replace RESTRICTIVE tenant isolation RLS policy with string-literal tautology containing phantom_tenant()",
        "PHANTOM_RLS_POLICY_DRIFT",
        _mut_p6_rls_restrictive_tamper,
    ),
)


def _bootstrap_phantom_tables(
    conn: psycopg.Connection,
    spec: CageSpec,
    *,
    preferred_tenant: str | None = None,
    target_tkey: str | None = None,
) -> tuple[str, str, str, str, dict[str, Any], dict[str, Any], str]:
    """Create synthetic protected tables for `spec.phantom.tables` and return
    `(tkey, schema, table, val_col, seed1, seed2, t2)`."""
    assert spec.phantom is not None
    t1_def, t2_def = _tenant_values(spec)
    if preferred_tenant is not None and spec.tenancy == "column":
        t1 = preferred_tenant
        if spec.tenant_type in ("int4", "int8", "integer", "bigint"):
            t2 = str(int(t1) + 1)
        elif spec.tenant_type == "uuid":
            t2 = t2_def if t2_def.lower() != t1.lower() else t1_def
            if t2.lower() == t1.lower():
                t2 = "00000000-0000-4000-8000-000000000099"
        else:
            t2 = t2_def if t2_def != t1 else f"{t1}_other"
    else:
        t1, t2 = t1_def, t2_def
    created_roles: set[str] = set()
    created_schemas: set[str] = set()
    chosen_target: tuple[str, str, str, str, dict[str, Any], dict[str, Any], str] | None = None
    t_sql_type = {"uuid": "uuid", "int4": "integer", "int8": "bigint", "integer": "integer", "bigint": "bigint"}.get(
        spec.tenant_type or "text", "text",
    )
    for tkey, pt in sorted(spec.phantom.tables.items()):
        if pt.owner not in created_roles:
            if conn.execute("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s", (pt.owner,)).fetchone() is None:
                conn.execute(psql.SQL("CREATE ROLE {} NOLOGIN").format(psql.Identifier(pt.owner)))
            created_roles.add(pt.owner)
        if pt.schema != "public" and pt.schema not in created_schemas:
            conn.execute(psql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(psql.Identifier(pt.schema)))
            created_schemas.add(pt.schema)
        conn.execute(psql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(psql.Identifier(pt.schema), psql.Identifier(pt.owner)))

        col_types: dict[str, str] = {}
        seed1: dict[str, Any] = {}
        seed2: dict[str, Any] = {}
        if pt.tenant_column:
            col_types[pt.tenant_column] = t_sql_type
            seed1[pt.tenant_column] = t1
            seed2[pt.tenant_column] = t2
        all_cols = list(dict.fromkeys(
            list(pt.key_columns)
            + ([pt.tenant_column] if pt.tenant_column else [])
            + list(pt.writable or ())
            + list(pt.volatile)
            + sorted(pt.masks.keys())
        ))
        val_col: str | None = None
        for c in all_cols:
            if c in col_types:
                continue
            if c in pt.key_columns:
                col_types[c] = "bigint"
                seed1[c] = 1
                seed2[c] = 2
            elif c.endswith("_cents") or c.endswith("_amount") or c.endswith("_units"):
                col_types[c] = "bigint"
                seed1[c] = 1000
                seed2[c] = 2000
                if val_col is None and c not in pt.volatile and pt.masks.get(c, "plain") == "plain" and (
                    pt.writable is None or c in pt.writable
                ):
                    val_col = c
            elif pt.masks.get(c) == "email":
                col_types[c] = "text"
                seed1[c] = "alice@acme.io"
                seed2[c] = "bob@globex.io"
            elif pt.masks.get(c) == "year":
                col_types[c] = "date"
                seed1[c] = "1990-05-12"
                seed2[c] = "1985-11-23"
            else:
                col_types[c] = "text"
                seed1[c] = f"{c}_init"
                seed2[c] = f"{c}_other"
                if val_col is None and c not in pt.volatile and pt.masks.get(c, "plain") == "plain" and (
                    pt.writable is None or c in pt.writable
                ):
                    val_col = c
        if val_col is None:
            val_col = "note"
            if val_col not in all_cols:
                all_cols.append(val_col)
                col_types[val_col] = "text"
                seed1[val_col] = "init_val"
                seed2[val_col] = "other_val"

        col_defs = psql.SQL(", ").join(
            psql.SQL("{} {} {}").format(
                psql.Identifier(c),
                psql.SQL(col_types[c]),
                psql.SQL("NULL" if (pt.masks.get(c, "plain") != "plain" and c not in pt.key_columns and c != pt.tenant_column) else "NOT NULL"),
            )
            for c in all_cols
        )
        pk_cols = psql.SQL(", ").join(psql.Identifier(k) for k in pt.key_columns)
        fqn = psql.Identifier(pt.schema, pt.table)
        if pt.allow_partitioned:
            part_col = psql.Identifier(pt.key_columns[0])
            conn.execute(psql.SQL("CREATE TABLE {} ({}, PRIMARY KEY ({})) PARTITION BY HASH ({})").format(fqn, col_defs, pk_cols, part_col))
            for rem in (0, 1):
                leaf_fqn = psql.Identifier(pt.schema, f"{pt.table}_p{rem}")
                conn.execute(psql.SQL("CREATE TABLE {} PARTITION OF {} FOR VALUES WITH (MODULUS 2, REMAINDER {})").format(leaf_fqn, fqn, psql.Literal(rem)))
                conn.execute(psql.SQL("ALTER TABLE {} OWNER TO {}").format(leaf_fqn, psql.Identifier(pt.owner)))
        else:
            conn.execute(psql.SQL("CREATE TABLE {} ({}, PRIMARY KEY ({}))").format(fqn, col_defs, pk_cols))
        conn.execute(psql.SQL("ALTER TABLE {} OWNER TO {}").format(fqn, psql.Identifier(pt.owner)))
        conn.execute(psql.SQL("ALTER TABLE {} ENABLE ROW LEVEL SECURITY").format(fqn))
        # Sol P1-03: synthesize minimal valid BEFORE triggers when allow_triggers is declared!
        if pt.allow_triggers:
            fn_name = f"_ver_noop_{tkey}"
            conn.execute(
                psql.SQL(
                    "CREATE OR REPLACE FUNCTION {}.{}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$"
                ).format(psql.Identifier(pt.schema), psql.Identifier(fn_name))
            )
            conn.execute(
                psql.SQL("ALTER FUNCTION {}.{}() OWNER TO {}").format(
                    psql.Identifier(pt.schema), psql.Identifier(fn_name), psql.Identifier(pt.owner)
                )
            )
            for tg_nm in pt.allow_triggers:
                conn.execute(
                    psql.SQL(
                        "CREATE TRIGGER {} BEFORE INSERT OR UPDATE ON {} FOR EACH ROW EXECUTE FUNCTION {}.{}()"
                    ).format(
                        psql.Identifier(tg_nm), fqn, psql.Identifier(pt.schema), psql.Identifier(fn_name)
                    )
                )
        cols_sql = psql.SQL(", ").join(psql.Identifier(c) for c in all_cols)
        # Sol P1-9 + P1-03: seed extra same-tenant rows (PK=3 and PK=4 on non-tenant PK columns only!)
        # so tenant-in-PK tables preserve their tenant column and UUID/int tenant types stay valid!
        non_tenant_pks = [k for k in pt.key_columns if k != pt.tenant_column]
        seeds = [seed1]
        if non_tenant_pks:
            seed1b = dict(seed1)
            seed1c = dict(seed1)
            for k in non_tenant_pks:
                seed1b[k] = 3
                seed1c[k] = 4
            seeds.extend([seed1b, seed1c])
        if pt.tenant_column:
            seeds.append(seed2)
        for sd in seeds:
            conn.execute(psql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
                fqn, cols_sql, psql.SQL(", ").join(psql.Literal(sd[c]) for c in all_cols),
            ))
        if chosen_target is None or tkey == target_tkey:
            chosen_target = (tkey, pt.schema, pt.table, val_col, dict(seed1), dict(seed2), str(t2))
    assert chosen_target is not None
    return chosen_target


def _select_phantom_fixture_pair(spec: CageSpec) -> tuple[str, str]:
    """Pick a valid `(login_key, table_key)` where `table_key in login.tables` (preferring UPDATE-capable tables — Sol P1-17)."""
    assert spec.phantom is not None
    ph = spec.phantom
    candidates: list[tuple[int, str, str]] = []
    for lkey, lspec in sorted(ph.logins.items()):
        for tkey in sorted(lspec.tables):
            pt = ph.tables[tkey]
            # Prefer tables supporting update (+ insert for P5 behavioural kill)
            prio = 0 if ("update" in pt.allow_ops and "insert" in pt.allow_ops) else (
                1 if "update" in pt.allow_ops else (2 if "insert" in pt.allow_ops else 3)
            )
            candidates.append((prio, lkey, tkey))
    candidates.sort()
    if not candidates:
        raise ValueError("phantom spec has no login/table pair")
    return candidates[0][1], candidates[0][2]


def _run_phantom_verification_in_db(
    cluster: LogicalVerifyCluster,
    dbname: str,
    spec: CageSpec,
    *,
    seed: int = 42,
    sql_mutator: tuple[str, Any] | None = None,
) -> dict[str, Any]:
    assert spec.phantom_enabled and spec.phantom is not None
    t0 = time.monotonic()
    ph = spec.phantom
    lkey, chosen_tkey = _select_phantom_fixture_pair(spec)
    lspec = ph.logins[lkey]
    t1 = lspec.tenants[0] if lspec.tenants else "_"

    with psycopg.connect(cluster.dsn(dbname="postgres"), autocommit=True) as pconn:
        pconn.execute(psql.SQL("CREATE DATABASE {}").format(psql.Identifier(dbname)))
    with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
        if spec.tables:
            _bootstrap_spec_tables(aconn, spec)
        tkey, t_schema, t_table, val_col, seed1, seed2, t2 = _bootstrap_phantom_tables(
            aconn, spec, preferred_tenant=t1 if spec.tenancy == "column" else None, target_tkey=chosen_tkey,
        )
        pt = ph.tables[tkey]

    with psycopg.connect(cluster.dsn(dbname=dbname)) as iconn:
        tinfo = introspect_spec_tables(cluster.dsn(dbname=dbname), spec, conn=iconn) if spec.tables else {}
        pcat = introspect_phantom_tables(iconn, spec)
    comp = compile_spec(spec, table_info=tinfo, phantom_catalog=pcat)
    roles = comp.roles
    pw = LoginPasswords.generate(phantom_login_keys=tuple(sorted(ph.logins.keys())))

    post_mutant = sql_mutator is not None and sql_mutator[0] in _PHANTOM_POST_MUTANTS
    patch_sha256: str | None = None
    if sql_mutator is not None and not post_mutant:
        m_id, mut_fn = sql_mutator
        mutated_sql = mut_fn(comp.full_install_sql)
        if mutated_sql == comp.full_install_sql:
            raise RuntimeError(f"phantom mutant {m_id} failed to apply (no SQL changed)")
        patch_sha256 = hashlib.sha256(mutated_sql.encode("utf-8")).hexdigest()
        comp = replace(comp, full_install_sql=mutated_sql)

    install_v5(cluster.dsn(dbname=dbname), comp, pw)
    with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
        if comp.phantom_s4_sql:
            aconn.execute(comp.phantom_s4_sql)
        for tbl_r in (*_REPLICA_TABLES, "pgcage.phantom_tx_gate", "pgcage.phantom_undo_journal", "pgcage.phantom_drafts"):
            aconn.execute(f"ALTER TABLE {tbl_r} REPLICA IDENTITY FULL")
        for tc_item in pcat.tables.values():
            aconn.execute(psql.SQL("ALTER TABLE {} REPLICA IDENTITY FULL").format(psql.Identifier(tc_item.schema, tc_item.table)))
            for lnsp, lname in tc_item.leaf_relnames:
                aconn.execute(psql.SQL("ALTER TABLE {} REPLICA IDENTITY FULL").format(psql.Identifier(lnsp, lname)))

    aud_dsn = cluster.dsn(user=roles.auditor, password=pw.auditor, dbname=dbname)
    lock: dict[str, Any] | None = None
    if sql_mutator is None or post_mutant:
        lock = capture_manifest_v7(aud_dsn, spec)

    if sql_mutator is not None and post_mutant:
        m_id, mut_fn = sql_mutator
        msql = mut_fn(spec)
        patch_sha256 = hashlib.sha256(msql.encode("utf-8")).hexdigest()
        with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as aconn:
            aconn.execute(msql)

    slot_name = f"pgc_ph_slot_{seed}"
    rel_to_tkey: dict[tuple[str, str], str] = {}
    pk_cols_by_tkey: dict[str, tuple[str, ...]] = {}
    cols_by_tkey: dict[str, tuple[str, ...]] = {}
    physical_leaves_by_tkey: dict[str, set[tuple[str, str]]] = {}
    for tk_i, tc_item in pcat.tables.items():
        rel_to_tkey[(tc_item.schema, tc_item.table)] = tk_i
        for lnsp, lname in tc_item.leaf_relnames:
            rel_to_tkey[(lnsp, lname)] = tk_i
        if tc_item.physical_leaf_relnames:
            physical_leaves_by_tkey[tk_i] = set(tc_item.physical_leaf_relnames)
        pk_cols_by_tkey[tk_i] = tuple(ph.tables[tk_i].key_columns)
        cols_by_tkey[tk_i] = tuple(c.name for c in tc_item.columns)

    def _verify_refusal_mac(payload_text: str, mac_hex: str) -> bool:
        with psycopg.connect(aud_dsn, autocommit=True) as vc:
            return bool(vc.execute("SELECT pgcage_api.phantom_verify_refusal_v1(%s, %s)", (payload_text, mac_hex)).fetchone()[0])

    oracle = PhantomOracle(
        spec,
        rel_to_tkey=rel_to_tkey,
        pk_cols_by_tkey=pk_cols_by_tkey,
        cols_by_tkey=cols_by_tkey,
        physical_leaves_by_tkey=physical_leaves_by_tkey,
        verify_refusal_mac=_verify_refusal_mac,
    )
    oracle.arm_protected_monitoring()
    probe_failures: list[dict[str, Any]] = []
    refusal_verified = 0
    expected_refused_xids: set[str] = set()
    expected_refused_counters: dict[str, tuple[int, int, str]] = {}  # xid -> (rows, stmts, login)

    with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as wconn:
        wconn.execute("SELECT pg_create_logical_replication_slot(%s, 'test_decoding')", (slot_name,))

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

    def drain_wal() -> None:
        with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as wconn:
            # Sol P0-02: pin ALL canonical formatting GUCs on the test_decoding connection identically to capture!
            for gname, gval in _WAL_CANONICAL_GUCS:
                wconn.execute("SELECT pg_catalog.set_config(%s, %s, false)", (gname, gval))
            rows = wconn.execute("SELECT lsn::text, xid::text::bigint, data FROM pg_logical_slot_get_changes(%s, NULL, NULL)", (slot_name,)).fetchall()
        oracle.ingest_wal_changes(rows)

    def _new_val(tag: str) -> Any:
        col_cat = next(c for c in pcat.tables[tkey].columns if c.name == val_col)
        if col_cat.typname in ("int2", "int4", "int8"):
            return 1500 if tag == "a" else (1600 if tag == "b" else 1999)
        return f"ph_{tag}"

    ph_role = roles.phantom_login_role(lkey)
    ph_dsn = cluster.dsn(user=ph_role, password=pw.phantom[lkey], dbname=dbname)
    exec_dsn = cluster.dsn(user=roles.exec, password=pw.exec, dbname=dbname)
    appr_dsn = cluster.dsn(user=roles.approver, password=pw.approver, dbname=dbname)
    wrk_dsn = cluster.dsn(user=roles.worker, password=pw.worker, dbname=dbname)
    ai_dsn = cluster.dsn(user=roles.agent_issuer, password=pw.agent_issuer, dbname=dbname)
    api_dsn = cluster.dsn(user=roles.approver_issuer, password=pw.approver_issuer, dbname=dbname)

    # Mint grants for agent (phantom_apply + phantom_undo) and human approver
    agent_tok = new_token()
    appr_tok = new_token()
    eff_t1 = None if spec.tenancy == "single" else t1
    with psycopg.connect(ai_dsn, autocommit=False) as c:
        c.execute(
            "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, %s, %s, 600, NULL, %s, 'verify')",
            (token_sha256(agent_tok), eff_t1, lspec.actor, ["verb:phantom_apply", "verb:phantom_undo"], lspec.on_behalf_of),
        )
        c.commit()
    with psycopg.connect(api_dsn, autocommit=False) as c:
        c.execute(
            "SELECT pgcage_api.mint_approver_grant_v1(%s, %s, 'human:verifier', %s, 600, 'verify')",
            (token_sha256(appr_tok), eff_t1, ["approve:phantom_apply", "approve:phantom_undo"]),
        )
        c.commit()

    fqn = psql.Identifier(t_schema, t_table)
    pk_where = psql.SQL(" AND ").join(
        psql.SQL("{} = {}").format(psql.Identifier(k), psql.Literal(seed1[k]))
        for k in pt.key_columns
    )
    upd_sql = psql.SQL("UPDATE {} SET {} = %s WHERE {}").format(fqn, psql.Identifier(val_col), pk_where)

    # Probe 1c (Opus P2-5): Cross-tenant read isolation probe on column-tenancy tables
    if spec.tenancy == "column" and pt.tenant_column is not None:
        with psycopg.connect(ph_dsn, autocommit=False) as c:
            c.execute("SELECT pgcage_api.phantom_begin_v1(%s)", (t1,))
            leaked = c.execute(
                psql.SQL("SELECT count(*) FROM {} WHERE {} = %s").format(fqn, psql.Identifier(pt.tenant_column)),
                (t2,),
            ).fetchone()[0]
            c.rollback()
            if int(leaked) > 0:
                probe_failures.append({"probe": "PROBE_PHANTOM_TENANT_ISOLATION", "message": f"cross-tenant read returned {leaked} row(s) of {t2!r}"})

    # Probe 1b + Probe 1 on ONE SAME phantom connection (Sol P1-01): proves same-backend consecutive top-level
    # XIDs each emit their own distinct, deduplicated 1-per-XID refusal receipt (and kills P5 on INSERT)!
    envelope1: dict[str, Any] | None = None
    can_update = "update" in pt.allow_ops
    ins_probe_sql: Any = None
    ins_vals: list[Any] = []
    ins_vals_1b: list[Any] = []
    if "insert" in pt.allow_ops:
        ins_cols_cat = [c for c in pcat.tables[tkey].columns if c.is_writable]
        for c_col in ins_cols_cat:
            if c_col.is_tenant:
                ins_vals.append(t1)
            elif c_col.is_pk:
                ins_vals.append(9999 if c_col.typname in ("int2", "int4", "int8") else (
                    "00000000-0000-4000-8000-000000009999" if c_col.typname == "uuid" else "pk_ins_probe"
                ))
            else:
                ins_vals.append(seed1.get(c_col.name, _new_val("a")))
        ins_probe_sql = psql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
            fqn,
            psql.SQL(", ").join(psql.Identifier(c_col.name) for c_col in ins_cols_cat),
            psql.SQL(", ").join(psql.Placeholder() for _ in ins_cols_cat),
        )
        # Distinct PK (9997) for Probe 1b (preserving tenant column if tenant is part of PK — Sol P1-03!)
        ins_vals_1b = [
            (9997 if c_col.typname in ("int2", "int4", "int8") else ("00000000-0000-4000-8000-000000009997" if c_col.typname == "uuid" else "pk_ins_1b"))
            if (c_col.is_pk and not c_col.is_tenant) else v
            for c_col, v in zip(ins_cols_cat, ins_vals, strict=True)
        ]

    with psycopg.connect(ph_dsn, autocommit=False) as c:
        if "insert" in pt.allow_ops:
            if spec.tenancy == "column":
                c.execute("SELECT pgcage_api.phantom_begin_v1(%s)", (t1,))
            c.execute(ins_probe_sql, ins_vals_1b)
            stmts_1b = 1
            rows_1b = 1
            if can_update:
                # Sol P1-02: run a 2nd write statement in the same refused tx so we verify live stmts=2 & rows=2!
                c.execute(upd_sql, (_new_val("b"),))
                stmts_1b = 2
                rows_1b = 2
            x1b = str(c.execute("SELECT pg_catalog.pg_current_xact_id()::pg_catalog.text").fetchone()[0])
            expected_refused_xids.add(x1b)
            expected_refused_counters[x1b] = (rows_1b, stmts_1b, ph_role)
            try:
                c.commit()
            except psycopg.Error as exc:
                c.rollback()
                if exc.sqlstate != "25P99":
                    probe_failures.append({"probe": "PROBE_PHANTOM_INSERT_REFUSED", "message": f"unexpected sqlstate {exc.sqlstate}"})
            else:
                probe_failures.append({"probe": "PROBE_PHANTOM_INSERT_REFUSED", "message": "phantom INSERT COMMIT unexpectedly succeeded!"})

        # Probe 1 (consecutive top-level XID on the SAME backend connection!)
        if spec.tenancy == "column":
            c.execute("SELECT pgcage_api.phantom_begin_v1(%s)", (t1,))
        if can_update:
            c.execute(upd_sql, (_new_val("a"),))
        elif "delete" in pt.allow_ops:
            c.execute(psql.SQL("DELETE FROM {} WHERE {}").format(fqn, pk_where))
        else:
            c.execute(ins_probe_sql, ins_vals)
        try:
            prev = c.execute("SELECT pgcage_api.phantom_preview_v1(50, 0)").fetchone()[0]
            envelope1 = prev["envelope"]
        except psycopg.Error as exc:
            probe_failures.append({"probe": "PROBE_PHANTOM_PREVIEW", "message": f"preview failed: {exc}"})
            c.rollback()
        else:
            x1 = str(c.execute("SELECT pg_catalog.pg_current_xact_id()::pg_catalog.text").fetchone()[0])
            expected_refused_xids.add(x1)
            expected_refused_counters[x1] = (1, 1, ph_role)
            try:
                c.commit()
            except psycopg.Error as exc:
                c.rollback()
                if exc.sqlstate != "25P99":
                    probe_failures.append({"probe": "PROBE_PHANTOM_COMMIT_REFUSED", "message": f"unexpected sqlstate {exc.sqlstate}"})
            else:
                probe_failures.append({"probe": "PROBE_PHANTOM_COMMIT_REFUSED", "message": "phantom COMMIT unexpectedly succeeded!"})

        # Ensure >= 2 distinct refused XIDs on the SAME backend even for update-only / delete-only specs!
        if "insert" not in pt.allow_ops:
            if spec.tenancy == "column":
                c.execute("SELECT pgcage_api.phantom_begin_v1(%s)", (t1,))
            stmts_ex = 1
            rows_ex = 1
            if can_update:
                c.execute(upd_sql, (_new_val("a"),))
                c.execute(upd_sql, (_new_val("b"),))
                stmts_ex = 2
                rows_ex = 2
            elif "delete" in pt.allow_ops:
                c.execute(psql.SQL("DELETE FROM {} WHERE {}").format(fqn, pk_where))
            x1_extra = str(c.execute("SELECT pg_catalog.pg_current_xact_id()::pg_catalog.text").fetchone()[0])
            expected_refused_xids.add(x1_extra)
            expected_refused_counters[x1_extra] = (rows_ex, stmts_ex, ph_role)
            try:
                c.commit()
            except psycopg.Error as exc:
                c.rollback()
                if exc.sqlstate != "25P99":
                    probe_failures.append({"probe": "PROBE_PHANTOM_SECOND_XID_REFUSED", "message": f"unexpected sqlstate {exc.sqlstate}"})
            else:
                probe_failures.append({"probe": "PROBE_PHANTOM_SECOND_XID_REFUSED", "message": "second same-backend phantom COMMIT unexpectedly succeeded!"})
    drain_wal()

    # Verify HMAC refusal receipt via auditor RPC (if emitted)
    with psycopg.connect(aud_dsn, autocommit=True) as c:
        for rec in oracle.refused_receipts:
            if rec.get("payload_text") and rec.get("mac"):
                v_res = c.execute(
                    "SELECT pgcage_api.phantom_verify_refusal_v1(%s, %s)",
                    (rec["payload_text"], rec["mac"]),
                ).fetchone()[0]
                if bool(v_res):
                    refusal_verified += 1

    # Probe 2: Tampered envelope HMAC MUST be rejected (kills P4!)
    if envelope1 is not None:
        bad_env = copy.deepcopy(envelope1)
        bad_env["mac"] = ("0" if bad_env["mac"][0] != "0" else "1") + bad_env["mac"][1:]
        with psycopg.connect(exec_dsn, autocommit=False) as c:
            try:
                c.execute("SELECT pgcage_api.phantom_propose_v1(%s, %s::jsonb)", (agent_tok, json.dumps(bad_env)))
                c.commit()
            except psycopg.Error as exc:
                c.rollback()
                if "PHANTOM_ENVELOPE_TAMPERED" not in str(exc):
                    probe_failures.append({"probe": "PROBE_PHANTOM_TAMPERED_ENVELOPE", "message": f"wrong error: {exc}"})
            else:
                probe_failures.append({"probe": "PROBE_PHANTOM_TAMPERED_ENVELOPE", "message": "tampered envelope was accepted!"})

    # Probe 3: Full clean lifecycle (propose -> submit -> approve -> claim -> apply+finish -> atomic undo!)
    def _run_submit_approve_claim(verb: str, op_id: str, submit_args: dict[str, Any], draft_uid: str) -> tuple[str, int]:
        with psycopg.connect(exec_dsn, autocommit=False) as c:
            sub = c.execute(
                "SELECT pgcage_api.submit_v1(%s, %s, %s, %s::jsonb)",
                (agent_tok, verb, op_id, json.dumps({"args": submit_args})),
            ).fetchone()[0]
            c.commit()
        auid = str(sub["action_uid"])
        with psycopg.connect(appr_dsn, autocommit=False) as c:
            dr = c.execute("SELECT pgcage_api.phantom_draft_v1(%s, %s::uuid, 50, 0)", (appr_tok, draft_uid)).fetchone()[0]
            c.execute(
                "SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED', 'verified', %s)",
                (appr_tok, auid, dr["display_digest"]),
            )
            c.commit()
        with psycopg.connect(wrk_dsn, autocommit=False) as c:
            cl = c.execute("SELECT pgcage_api.claim_v1(%s, 60)", (verb,)).fetchone()[0]
            c.commit()
        assert cl is not None and str(cl["action_uid"]) == auid
        return auid, int(cl["claim_generation"])

    # Clean apply + orphan finish + drift + undo probes (Sol P1-9: runs on UPDATE, DELETE-only, AND INSERT-only tables!)
    lifecycle_applied = 0
    lifecycle_undone = 0
    probes_run: list[str] = ["PROBE_PHANTOM_COMMIT_REFUSED", "PROBE_PHANTOM_TAMPERED_ENVELOPE"]
    if envelope1 is not None and not any(f["probe"] == "PROBE_PHANTOM_COMMIT_REFUSED" for f in probe_failures):
        with psycopg.connect(exec_dsn, autocommit=False) as c:
            prop = c.execute("SELECT pgcage_api.phantom_propose_v1(%s, %s::jsonb)", (agent_tok, json.dumps(envelope1))).fetchone()[0]
            c.commit()
        auid1, gen1 = _run_submit_approve_claim("phantom_apply", f"op-apply-{seed}", prop["submit_args"], prop["draft_uid"])
        apply1_ok = False
        with psycopg.connect(wrk_dsn, autocommit=False) as c:
            try:
                ap = c.execute("SELECT pgcage_api.phantom_apply_v1(%s::uuid, %s, %s::uuid)", (auid1, gen1, prop["draft_uid"])).fetchone()[0]
                c.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)", (auid1, gen1, ap["provider_ref"]))
                c.commit()
                apply1_ok = True
            except psycopg.Error as exc:
                c.rollback()
                probe_failures.append({"probe": "PROBE_PHANTOM_APPLY", "message": f"apply failed: {exc}"})
        drain_wal()
        if apply1_ok:
            lifecycle_applied += 1
            probes_run.append("PROBE_PHANTOM_APPLY")

        # Verify committed row state after forward apply
        with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as chk_c:
            if can_update:
                got_v = chk_c.execute(psql.SQL("SELECT {} FROM {} WHERE {}").format(psql.Identifier(val_col), fqn, pk_where)).fetchone()
                if got_v is None or got_v[0] != _new_val("a"):
                    probe_failures.append({"probe": "PROBE_PHANTOM_APPLY", "message": f"committed update value {got_v!r} != {_new_val('a')!r}"})
            elif "delete" in pt.allow_ops:
                cnt_d = chk_c.execute(psql.SQL("SELECT count(*) FROM {} WHERE {}").format(fqn, pk_where)).fetchone()[0]
                if int(cnt_d) != 0:
                    probe_failures.append({"probe": "PROBE_PHANTOM_APPLY", "message": f"committed delete left {cnt_d} row(s)"})
            else:
                ins_pk_where = psql.SQL(" AND ").join(
                    psql.SQL("{} = %s").format(psql.Identifier(c.name))
                    for c in ins_cols_cat if c.is_pk
                )
                ins_pk_vals = [v for c, v in zip(ins_cols_cat, ins_vals, strict=True) if c.is_pk]
                cnt_i = chk_c.execute(psql.SQL("SELECT count(*) FROM {} WHERE {}").format(fqn, ins_pk_where), ins_pk_vals).fetchone()[0]
                if int(cnt_i) != 1:
                    probe_failures.append({"probe": "PROBE_PHANTOM_APPLY", "message": f"committed insert found {cnt_i} row(s)"})

        # Probe 4: Orphan finish_v1 WITHOUT phantom_apply_v1 MUST be refused by actions_phantom_undo_fk (kills P3!)
        # Works on UPDATE, DELETE-only (uses seed1b PK=3), AND INSERT-only (uses PK=9998)!
        pk_where_b = psql.SQL(" AND ").join(
            psql.SQL("{} = {}").format(psql.Identifier(k), psql.Literal(3))
            for k in pt.key_columns
        )
        pk_where_c = psql.SQL(" AND ").join(
            psql.SQL("{} = {}").format(psql.Identifier(k), psql.Literal(4))
            for k in pt.key_columns
        )
        with psycopg.connect(ph_dsn, autocommit=False) as c:
            if spec.tenancy == "column":
                c.execute("SELECT pgcage_api.phantom_begin_v1(%s)", (t1,))
            if can_update:
                c.execute(upd_sql, (_new_val("b"),))
            elif "delete" in pt.allow_ops:
                c.execute(psql.SQL("DELETE FROM {} WHERE {}").format(fqn, pk_where_b))
            else:
                ins_vals_o = [
                    (9998 if c.typname in ("int2", "int4", "int8") else ("00000000-0000-4000-8000-000000009998" if c.typname == "uuid" else "pk_ins_orph"))
                    if c.is_pk else v
                    for c, v in zip(ins_cols_cat, ins_vals, strict=True)
                ]
                c.execute(ins_probe_sql, ins_vals_o)
            env_orphan = c.execute("SELECT pgcage_api.phantom_preview_v1(50, 0)").fetchone()[0]["envelope"]
            c.rollback()
        with psycopg.connect(exec_dsn, autocommit=False) as c:
            prop_o = c.execute("SELECT pgcage_api.phantom_propose_v1(%s, %s::jsonb)", (agent_tok, json.dumps(env_orphan))).fetchone()[0]
            c.commit()
        auid_o, gen_o = _run_submit_approve_claim("phantom_apply", f"op-orphan-{seed}", prop_o["submit_args"], prop_o["draft_uid"])
        with psycopg.connect(wrk_dsn, autocommit=False) as c:
            c.execute(
                "SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)",
                (auid_o, gen_o, f"phantom:{prop_o['draft_uid']}:{prop_o['diff_sha256']}"),
            )
            try:
                c.commit()
            except psycopg.errors.ForeignKeyViolation:
                c.rollback()
                c.execute("SELECT pgcage_api.fail_v1(%s::uuid, %s, 'orphan_test_refused', true, false)", (auid_o, gen_o))
                c.commit()
            else:
                probe_failures.append({"probe": "PROBE_PHANTOM_ORPHAN_FINISH", "message": "finish_v1 committed without phantom_undo_journal!"})
        drain_wal()
        probes_run.append("PROBE_PHANTOM_ORPHAN_FINISH")

        # Probe 5: Drift refusal (kills P2!) — runs on ALL modes (Sol P1-9):
        #   - UPDATE-capable: forward UPDATE drift on seed1
        #   - DELETE-only: forward DELETE drift on seed1c (PK=4)
        #   - INSERT-only: inverse undo (DELETE) drift on the freshly inserted row (PK=9999)
        if can_update:
            with psycopg.connect(ph_dsn, autocommit=False) as c:
                if spec.tenancy == "column":
                    c.execute("SELECT pgcage_api.phantom_begin_v1(%s)", (t1,))
                c.execute(upd_sql, (_new_val("b"),))
                env_drift = c.execute("SELECT pgcage_api.phantom_preview_v1(50, 0)").fetchone()[0]["envelope"]
                c.rollback()
            with psycopg.connect(exec_dsn, autocommit=False) as c:
                prop_d = c.execute("SELECT pgcage_api.phantom_propose_v1(%s, %s::jsonb)", (agent_tok, json.dumps(env_drift))).fetchone()[0]
                c.commit()
            auid_d, gen_d = _run_submit_approve_claim("phantom_apply", f"op-drift-{seed}", prop_d["submit_args"], prop_d["draft_uid"])
            with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=False) as aconn:
                ext_xid = str(aconn.execute("SELECT pg_current_xact_id()::text").fetchone()[0])
                oracle.allow_external_commit_xid(ext_xid)
                aconn.execute(upd_sql, (_new_val("ext"),))
                aconn.commit()
            drain_wal()
            with psycopg.connect(wrk_dsn, autocommit=False) as c:
                try:
                    ap_d = c.execute("SELECT pgcage_api.phantom_apply_v1(%s::uuid, %s, %s::uuid)", (auid_d, gen_d, prop_d["draft_uid"])).fetchone()[0]
                    c.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)", (auid_d, gen_d, ap_d["provider_ref"]))
                    c.commit()
                except psycopg.Error as exc:
                    c.rollback()
                    if "PHANTOM_DRIFT" not in str(exc):
                        probe_failures.append({"probe": "PROBE_PHANTOM_DRIFT_REFUSAL", "message": f"wrong drift error: {exc}"})
                    else:
                        c.execute("SELECT pgcage_api.fail_v1(%s::uuid, %s, 'PHANTOM_DRIFT', true, false)", (auid_d, gen_d))
                        c.commit()
                else:
                    with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as chk_c:
                        cur_v = chk_c.execute(
                            psql.SQL("SELECT {} FROM {} WHERE {}").format(psql.Identifier(val_col), fqn, pk_where),
                        ).fetchone()[0]
                    probe_failures.append({
                        "probe": "PROBE_PHANTOM_DRIFT_REFUSAL",
                        "message": f"drifted apply succeeded instead of raising PHANTOM_DRIFT (live value={cur_v!r}, expected ext={_new_val('ext')!r})!",
                    })
            drain_wal()
            probes_run.append("PROBE_PHANTOM_DRIFT_REFUSAL")
            # Restore row to after_image of auid1 before Probe 6 undo
            with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=False) as aconn:
                ext_xid2 = str(aconn.execute("SELECT pg_current_xact_id()::text").fetchone()[0])
                oracle.allow_external_commit_xid(ext_xid2)
                aconn.execute(upd_sql, (_new_val("a"),))
                aconn.commit()
            drain_wal()
        elif "delete" in pt.allow_ops:
            with psycopg.connect(ph_dsn, autocommit=False) as c:
                if spec.tenancy == "column":
                    c.execute("SELECT pgcage_api.phantom_begin_v1(%s)", (t1,))
                c.execute(psql.SQL("DELETE FROM {} WHERE {}").format(fqn, pk_where_c))
                env_drift = c.execute("SELECT pgcage_api.phantom_preview_v1(50, 0)").fetchone()[0]["envelope"]
                c.rollback()
            with psycopg.connect(exec_dsn, autocommit=False) as c:
                prop_d = c.execute("SELECT pgcage_api.phantom_propose_v1(%s, %s::jsonb)", (agent_tok, json.dumps(env_drift))).fetchone()[0]
                c.commit()
            auid_d, gen_d = _run_submit_approve_claim("phantom_apply", f"op-drift-{seed}", prop_d["submit_args"], prop_d["draft_uid"])
            with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=False) as aconn:
                ext_xid = str(aconn.execute("SELECT pg_current_xact_id()::text").fetchone()[0])
                oracle.allow_external_commit_xid(ext_xid)
                aconn.execute(
                    psql.SQL("UPDATE {} SET {} = %s WHERE {}").format(fqn, psql.Identifier(val_col), pk_where_c),
                    (_new_val("ext"),),
                )
                aconn.commit()
            drain_wal()
            with psycopg.connect(wrk_dsn, autocommit=False) as c:
                try:
                    ap_d = c.execute("SELECT pgcage_api.phantom_apply_v1(%s::uuid, %s, %s::uuid)", (auid_d, gen_d, prop_d["draft_uid"])).fetchone()[0]
                    c.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)", (auid_d, gen_d, ap_d["provider_ref"]))
                    c.commit()
                except psycopg.Error as exc:
                    c.rollback()
                    if "PHANTOM_DRIFT" not in str(exc):
                        probe_failures.append({"probe": "PROBE_PHANTOM_DRIFT_REFUSAL", "message": f"wrong drift error: {exc}"})
                    else:
                        c.execute("SELECT pgcage_api.fail_v1(%s::uuid, %s, 'PHANTOM_DRIFT', true, false)", (auid_d, gen_d))
                        c.commit()
                else:
                    probe_failures.append({
                        "probe": "PROBE_PHANTOM_DRIFT_REFUSAL",
                        "message": "drifted forward DELETE succeeded instead of raising PHANTOM_DRIFT!",
                    })
            drain_wal()
            probes_run.append("PROBE_PHANTOM_DRIFT_REFUSAL")
        else:
            # INSERT-only: drift the freshly inserted row (PK=9999) and verify inverse undo (DELETE) raises PHANTOM_DRIFT!
            ins_pk_where = psql.SQL(" AND ").join(
                psql.SQL("{} = %s").format(psql.Identifier(c.name))
                for c in ins_cols_cat if c.is_pk
            )
            ins_pk_vals = [v for c, v in zip(ins_cols_cat, ins_vals, strict=True) if c.is_pk]
            ins_orig_val = seed1.get(val_col, _new_val("a"))
            with psycopg.connect(exec_dsn, autocommit=False) as c:
                uprop_d = c.execute(
                    "SELECT pgcage_api.phantom_undo_propose_v1(%s, %s::uuid, 'verify_drift_undo', %s)",
                    (agent_tok, auid1, f"op-drift-{seed}"),
                ).fetchone()[0]
                c.commit()
            auid_d, gen_d = _run_submit_approve_claim("phantom_undo", f"op-drift-{seed}", uprop_d["submit_args"], uprop_d["draft_uid"])
            with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=False) as aconn:
                ext_xid = str(aconn.execute("SELECT pg_current_xact_id()::text").fetchone()[0])
                oracle.allow_external_commit_xid(ext_xid)
                aconn.execute(
                    psql.SQL("UPDATE {} SET {} = %s WHERE {}").format(fqn, psql.Identifier(val_col), ins_pk_where),
                    [_new_val("ext"), *ins_pk_vals],
                )
                aconn.commit()
            drain_wal()
            with psycopg.connect(wrk_dsn, autocommit=False) as c:
                try:
                    ap_d = c.execute("SELECT pgcage_api.phantom_apply_v1(%s::uuid, %s, %s::uuid)", (auid_d, gen_d, uprop_d["draft_uid"])).fetchone()[0]
                    c.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)", (auid_d, gen_d, ap_d["provider_ref"]))
                    c.commit()
                except psycopg.Error as exc:
                    c.rollback()
                    if "PHANTOM_DRIFT" not in str(exc):
                        probe_failures.append({"probe": "PROBE_PHANTOM_DRIFT_REFUSAL", "message": f"wrong drift error: {exc}"})
                    else:
                        c.execute("SELECT pgcage_api.fail_v1(%s::uuid, %s, 'PHANTOM_DRIFT', true, false)", (auid_d, gen_d))
                        c.commit()
                else:
                    probe_failures.append({
                        "probe": "PROBE_PHANTOM_DRIFT_REFUSAL",
                        "message": "drifted inverse DELETE on inserted row succeeded instead of raising PHANTOM_DRIFT!",
                    })
            drain_wal()
            probes_run.append("PROBE_PHANTOM_DRIFT_REFUSAL")
            if not any(f["probe"] == "PROBE_PHANTOM_DRIFT_REFUSAL" for f in probe_failures):
                with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=False) as aconn:
                    ext_xid2 = str(aconn.execute("SELECT pg_current_xact_id()::text").fetchone()[0])
                    oracle.allow_external_commit_xid(ext_xid2)
                    aconn.execute(
                        psql.SQL("UPDATE {} SET {} = %s WHERE {}").format(fqn, psql.Identifier(val_col), ins_pk_where),
                        [ins_orig_val, *ins_pk_vals],
                    )
                    aconn.commit()
                drain_wal()

        # Probe 6: Clean Atomic Undo for ALL allowed operation types (UPDATE, DELETE-only, INSERT-only)
        skip_clean_undo = (
            not can_update
            and "delete" not in pt.allow_ops
            and any(f["probe"] == "PROBE_PHANTOM_DRIFT_REFUSAL" for f in probe_failures)
        )
        if not skip_clean_undo and apply1_ok:
            with psycopg.connect(exec_dsn, autocommit=False) as c:
                uprop = c.execute(
                    "SELECT pgcage_api.phantom_undo_propose_v1(%s, %s::uuid, 'verify_undo', %s)",
                    (agent_tok, auid1, f"op-undo-{seed}"),
                ).fetchone()[0]
                c.commit()
            auid_u, gen_u = _run_submit_approve_claim("phantom_undo", f"op-undo-{seed}", uprop["submit_args"], uprop["draft_uid"])
            undo_ok = False
            with psycopg.connect(wrk_dsn, autocommit=False) as c:
                try:
                    apu = c.execute("SELECT pgcage_api.phantom_apply_v1(%s::uuid, %s, %s::uuid)", (auid_u, gen_u, uprop["draft_uid"])).fetchone()[0]
                    c.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, %s)", (auid_u, gen_u, apu["provider_ref"]))
                    c.commit()
                    undo_ok = True
                except psycopg.Error as exc:
                    c.rollback()
                    probe_failures.append({"probe": "PROBE_PHANTOM_UNDO", "message": f"undo apply failed: {exc}"})
            drain_wal()
            if undo_ok:
                lifecycle_undone += 1
                probes_run.append("PROBE_PHANTOM_UNDO")
                # Verify row state reverted cleanly after undo
                with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as chk_c:
                    if can_update:
                        got_u = chk_c.execute(psql.SQL("SELECT {} FROM {} WHERE {}").format(psql.Identifier(val_col), fqn, pk_where)).fetchone()
                        if got_u is None or got_u[0] != seed1[val_col]:
                            probe_failures.append({"probe": "PROBE_PHANTOM_UNDO", "message": f"undone update value {got_u!r} != {seed1[val_col]!r}"})
                    elif "delete" in pt.allow_ops:
                        cnt_u = chk_c.execute(psql.SQL("SELECT count(*) FROM {} WHERE {}").format(fqn, pk_where)).fetchone()[0]
                        if int(cnt_u) != 1:
                            probe_failures.append({"probe": "PROBE_PHANTOM_UNDO", "message": f"undone delete expected 1 row, got {cnt_u}"})
                    else:
                        ins_pk_where = psql.SQL(" AND ").join(
                            psql.SQL("{} = %s").format(psql.Identifier(c.name))
                            for c in ins_cols_cat if c.is_pk
                        )
                        ins_pk_vals = [v for c, v in zip(ins_cols_cat, ins_vals, strict=True) if c.is_pk]
                        cnt_u = chk_c.execute(psql.SQL("SELECT count(*) FROM {} WHERE {}").format(fqn, ins_pk_where), ins_pk_vals).fetchone()[0]
                        if int(cnt_u) != 0:
                            probe_failures.append({"probe": "PROBE_PHANTOM_UNDO", "message": f"undone insert expected 0 rows, got {cnt_u}"})

    if lifecycle_applied < 1 or lifecycle_undone < 1:
        probe_failures.append({
            "probe": "PROBE_PHANTOM_LIFECYCLE",
            "message": f"full apply+undo lifecycle did not complete (applied={lifecycle_applied}, undone={lifecycle_undone})",
        })

    with psycopg.connect(cluster.dsn(dbname=dbname), autocommit=True) as wconn:
        wconn.execute("SELECT pg_drop_replication_slot(%s)", (slot_name,))

    final_check: dict[str, Any] | None = None
    if lock is not None:
        chk = check_manifest_v7(aud_dsn, lock, spec=spec)
        final_check = {
            "status": chk.status,
            "exit_code": chk.exit_code,
            "fail_findings": [f.code for f in chk.findings if f.severity == "FAIL"],
            "phantom_invariants": chk.invariants.get("phantom_invariants"),
        }

    _drop_verify_db(cluster, dbname, spec)
    all_violations = [v.to_dict() for v in oracle.violations]
    require_refusal = ph.topology == "self_hosted" and ph.side_effects.logical_messages == "fail"
    if require_refusal and refusal_verified < 1:
        probe_failures.append({
            "probe": "PROBE_PHANTOM_REFUSAL_RECEIPT",
            "message": f"expected >=1 verified HMAC refusal WAL receipt under self_hosted topology (got {refusal_verified})",
        })
    if require_refusal and expected_refused_xids:
        missing_xids = sorted(x for x in expected_refused_xids if oracle.refused_xid_counts.get(x, 0) != 1)
        if missing_xids:
            probe_failures.append({
                "probe": "PROBE_PHANTOM_REFUSAL_PER_XID",
                "message": f"expected exactly 1 verified refusal receipt for each refused xid {sorted(expected_refused_xids)}, mismatched={missing_xids}, observed={dict(oracle.refused_xid_counts)}",
            })
        # Sol P1-02: assert refusal receipts report exact live (rows, stmts, login) counters and positive bytes!
        by_rx = {
            str(r["payload"]["xid"]): r["payload"]
            for r in oracle.refused_receipts
            if r.get("mac_verified") is True and isinstance(r.get("payload"), dict) and r["payload"].get("xid")
        }
        for exp_x, (exp_rows, exp_stmts, exp_login) in sorted(expected_refused_counters.items()):
            pld = by_rx.get(exp_x)
            if pld is None:
                continue
            if (
                int(pld.get("rows", -1)) != exp_rows
                or int(pld.get("stmts", -1)) != exp_stmts
                or int(pld.get("bytes", -1)) <= 0
                or str(pld.get("login") or "") != exp_login
            ):
                probe_failures.append({
                    "probe": "PROBE_PHANTOM_REFUSAL_COUNTERS",
                    "message": (
                        f"refusal receipt for xid={exp_x} mismatch: expected rows={exp_rows} stmts={exp_stmts} "
                        f"bytes>0 login={exp_login!r}, got {pld!r}"
                    ),
                })
    if any(cnt > 1 for cnt in oracle.refused_xid_counts.values()):
        probe_failures.append({
            "probe": "PROBE_PHANTOM_REFUSAL_MULTIPLICITY",
            "message": f"duplicate refusal WAL receipts for the same xid: {dict(oracle.refused_xid_counts)}",
        })
    passed = (
        len(all_violations) == 0
        and len(probe_failures) == 0
        and (final_check is None or final_check["exit_code"] == 0)
    )
    return {
        "passed": passed,
        "seed": seed,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
        "commits_checked": oracle.commit_idx,
        "wal_records_parsed": oracle.total_wal_records,
        "refused_wal_receipts": len(oracle.refused_receipts),
        "refused_wal_verified": refusal_verified,
        "wal_violations": all_violations,
        "probe_failures": probe_failures,
        "probes_run": probes_run,
        "final_check": final_check,
        "patch_sha256": patch_sha256,
    }


def verify_phantom_spec(
    spec: CageSpec,
    *,
    seed: int = 42,
    self_test: bool = False,
    pg_bin: str | Path | None = None,
) -> dict[str, Any]:
    """Run independent WAL oracle verification + optional 6-mutant self-test (`P1`-`P6`) for a `[phantom]` spec."""
    if not spec.phantom_enabled or spec.phantom is None:
        raise ValueError("verify_phantom_spec requires a spec with [phantom].enabled = true")
    with logical_verify_cluster(pg_bin) as cluster:
        with psycopg.connect(cluster.dsn(dbname="postgres"), autocommit=True) as c:
            pg_ver = str(c.execute("SELECT version()").fetchone()[0])
            pg_num = int(c.execute("SELECT current_setting('server_version_num')::int4").fetchone()[0])

        baseline = _run_phantom_verification_in_db(cluster, "verify_ph_base", spec, seed=seed)
        mutants_out: list[dict[str, Any]] = []
        if self_test:
            has_tenant_table = any(t.tenant_column is not None for t in spec.phantom.tables.values())
            for idx, (m_id, desc, expected_killer, mut_fn) in enumerate(PHANTOM_MUTANT_CATALOG, 1):
                if m_id == "P3_UNENFORCE_UNDO_FK" and pg_num < 180000:
                    mutants_out.append({
                        "id": m_id, "description": desc, "expected_killer": expected_killer,
                        "status": "SKIPPED", "reason": "PostgreSQL < 18 does not support NOT ENFORCED FKs",
                    })
                    continue
                if m_id == "P6_RLS_RESTRICTIVE_TAMPER" and not has_tenant_table:
                    mutants_out.append({
                        "id": m_id, "description": desc, "expected_killer": expected_killer,
                        "status": "SKIPPED", "reason": "spec has no tenant_column phantom tables",
                    })
                    continue
                dbname = f"verify_ph_m{idx}"
                try:
                    m_res = _run_phantom_verification_in_db(
                        cluster, dbname, spec, seed=seed + idx, sql_mutator=(m_id, mut_fn),
                    )
                    wal_ids = [v["invariant_id"] for v in m_res["wal_violations"]]
                    probe_ids = [p["probe"] for p in m_res["probe_failures"]]
                    check_ids = (m_res["final_check"] or {}).get("fail_findings", [])
                    all_killers = wal_ids + probe_ids + check_ids
                    matched = expected_killer in all_killers
                    if m_id == "P3_UNENFORCE_UNDO_FK":
                        matched = matched and "LEDGER_CONSTRAINT_NOT_ENFORCED" in check_ids
                    status = "KILLED" if matched else ("UNEXPECTED_FAIL" if all_killers else "SURVIVED")
                    mutants_out.append({
                        "id": m_id,
                        "description": desc,
                        "expected_killer": expected_killer,
                        "applied": True,
                        "patch_sha256": m_res["patch_sha256"],
                        "status": status,
                        "killed_by": all_killers,
                        "matched_expected": matched,
                        "commits_checked": m_res["commits_checked"],
                        "elapsed_ms": m_res["elapsed_ms"],
                    })
                except Exception as exc:
                    _drop_verify_db(cluster, dbname, spec)
                    mutants_out.append({
                        "id": m_id, "description": desc, "expected_killer": expected_killer,
                        "applied": False, "status": "ERROR", "error": f"{type(exc).__name__}: {exc}",
                    })

        tested = [m for m in mutants_out if m["status"] != "SKIPPED"]
        killed = [m for m in tested if m["status"] == "KILLED" and m.get("matched_expected")]
        overall_ok = baseline["passed"] and (not self_test or len(killed) == len(tested))
        return {
            "format": "pgcage.verify_phantom/v1",
            "pgcage_version": PGCAGE_VERSION,
            "postgres_version": pg_ver,
            "server_version_num": pg_num,
            "spec_sha256": spec.spec_sha256,
            "role_prefix": spec.role_prefix,
            "seed": seed,
            "passed": overall_ok,
            "baseline": baseline,
            "self_test": {
                "enabled": self_test,
                "tested": len(tested),
                "killed": len(killed),
                "skipped": len(mutants_out) - len(tested),
                "mutants": mutants_out,
            },
        }

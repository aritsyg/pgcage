"""UNCOMMITTABLE (`pgcage phantom`, Mode B) closed-grammar SQL compiler & live table introspector.

Locked V1 Architecture Contract:
- Zero arbitrary SQL, zero dynamic `EXECUTE format()` in runtime routines.
- Cast-free capture via `pg_catalog.to_jsonb(ARRAY[pg_catalog.textin(pg_catalog.<typoutput>(col)), ...])`.
- Cast-free replay via `pg_catalog.jsonb_populate_record` (+ `jsonb_in`/`json_in` for json/jsonb) AND
  symmetric zero-user-`pg_cast` attestation to/from `text` across all admitted types.
- Streaming unpaired signed-effect capture into `UNLOGGED pgcage.phantom_cap` + lazy commutative
  multiset telescoping fold (`_ph_fold`).
- Logged `pgcage.phantom_tx_gate` with `ENABLE ALWAYS` `DEFERRABLE INITIALLY DEFERRED` constraint
  trigger querying LIVE counters, emitting pure-SQL RFC 2104 HMAC-SHA256 non-transactional WAL
  refusal receipts (`pg_logical_emit_message(false, 'pgcage.refused', ..., true)`), and raising
  unconditional `25P99 PHANTOM_UNCOMMITTABLE`.
- 9 canonical GUCs pinned on every capture/fold/preview/propose/apply/replay routine.
- Mutual `DEFERRABLE INITIALLY DEFERRED MATCH FULL` FKs between `pgcage.actions` and
  `pgcage.phantom_undo_journal` keeping frozen `finish_v1` ACL strictly `<prefix>_worker` only.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

import psycopg
from psycopg import sql

from .roles import (
    V5_SIG_PHANTOM_APPLY,
    V5_SIG_PHANTOM_BEGIN,
    V5_SIG_PHANTOM_DRAFT,
    V5_SIG_PHANTOM_GC_DRAFTS,
    V5_SIG_PHANTOM_HISTORY,
    V5_SIG_PHANTOM_LOCK_PREVIEW,
    V5_SIG_PHANTOM_PREVIEW,
    V5_SIG_PHANTOM_PROPOSE,
    V5_SIG_PHANTOM_REAP,
    V5_SIG_PHANTOM_ROTATE_KEYS,
    V5_SIG_PHANTOM_STATUS,
    V5_SIG_PHANTOM_TENANT,
    V5_SIG_PHANTOM_UNDO_PROPOSE,
    V5_SIG_PHANTOM_VERIFY_REFUSAL,
    V5RoleRegistry,
)
from .schema_ir import PHANTOM_SCHEMA_VERSION, enforce_only_ledger_tables
from .spec import (
    SINGLE_TENANT_SENTINEL,
    CageSpec,
    PhantomTableSpec,
    SpecError,
)

# 5 extra canonical GUCs pinned on top of compiler._render_routine_with_meta's 4 defaults
# (search_path, TimeZone='UTC', DateStyle='ISO, MDY', standard_conforming_strings='on') -> 9 total.
PHANTOM_CANONICAL_EXTRA_GUCS: dict[str, str] = {
    "IntervalStyle": "postgres",
    "extra_float_digits": "1",
    "bytea_output": "hex",
    "lc_monetary": "C",
    "xmloption": "content",
}

# Explicit built-in pg_catalog base/range type allowlist (Stage 1C Addendum #2).
# Excludes reg*, pseudo/internal (pg_node_tree, etc.), custom ranges/multiranges, and extension types.
ALLOWED_BUILTIN_BASE_TYPES: frozenset[str] = frozenset({
    "bool", "int2", "int4", "int8", "float4", "float8", "numeric",
    "text", "varchar", "bpchar", "char", "name", "bytea", "uuid",
    "date", "time", "timetz", "timestamp", "timestamptz", "interval",
    "json", "jsonb", "inet", "cidr", "macaddr", "macaddr8",
    "bit", "varbit", "money", "xml", "oid",
    "int4range", "int8range", "numrange", "tsrange", "tstzrange", "daterange",
    "int4multirange", "int8multirange", "nummultirange", "tsmultirange", "tstzmultirange", "datemultirange",
})

# Deterministic PK base types (Stage 1C Addendum #3): exact locked allowlist excluding numeric/float/bpchar/bool/char/date/timestamp.
ALLOWED_PK_BASE_TYPES: frozenset[str] = frozenset({
    "int2", "int4", "int8", "text", "varchar", "bytea", "uuid", "timestamptz",
})

# Built-in pg_catalog dynamic-eval, I/O, GUC-mutating, and side-channel trampolines refused in ALL table/domain expressions
# (pinned built-ins emit zero pg_depend rows, so we scan stored pg_node_tree :funcid/:opfuncid/:aggfnoid/:winfnoid
# AND CoerceViaIO / ArrayCoerceExpr / Const type OIDs — Opus P1-1 / Neon P1-2 / Neon P1-3!).
_NODE_PROC_OID_RE = re.compile(r":(?:funcid|opfuncid|aggfnoid|winfnoid) ([0-9]+)")
_NODE_OPNO_RE = re.compile(r":opno ([0-9]+)")
_NODE_COERCE_RESULT_RE = re.compile(r":resulttype ([0-9]+)")
_NODE_CONST_TYPE_RE = re.compile(r":consttype ([0-9]+)")
_NODE_JSON_EXPR_RE = re.compile(r"\{JSON[A-Z_]*\b")
_REG_ALIAS_TYPES: frozenset[str] = frozenset({
    "regclass", "regtype", "regproc", "regprocedure", "regoper", "regoperator",
    "regrole", "regnamespace", "regconfig", "regdictionary", "regcollation",
})
_FORBIDDEN_PROC_ARG_RET_TYPES: frozenset[str] = _REG_ALIAS_TYPES | frozenset({
    "cstring", "internal", "opaque", "shell", "record", "pg_node_tree",
})
_FORBIDDEN_BUILTIN_PROCS: frozenset[str] = frozenset({
    # Dynamic SQL / relation / XML text executors (catalog.SQL_TEXT_EXECUTOR_NAMES + *schema variants)
    "query_to_xml", "query_to_xml_and_xmlschema", "query_to_xmlschema",
    "table_to_xml", "table_to_xml_and_xmlschema", "table_to_xmlschema",
    "schema_to_xml", "schema_to_xml_and_xmlschema", "schema_to_xmlschema",
    "database_to_xml", "database_to_xml_and_xmlschema", "database_to_xmlschema",
    "cursor_to_xml", "cursor_to_xmlschema",
    "ts_stat", "ts_rewrite",
    # Dynamic type/domain, I/O, record-population & catalog-name resolvers (zero pg_depend edges to referenced user objects!)
    "pg_input_is_valid", "pg_input_error_info",
    "record_in", "record_recv", "record_out", "record_send",
    "domain_in", "domain_recv", "array_in", "array_recv",
    "range_in", "range_recv", "multirange_in", "multirange_recv",
    "enum_in", "enum_recv", "anyarray_in",
    "cstring_in", "cstring_out", "textout", "varcharout", "bpcharout", "nameout",
    "json_populate_record", "json_populate_recordset",
    "jsonb_populate_record", "jsonb_populate_recordset",
    "json_to_record", "json_to_recordset",
    "jsonb_to_record", "jsonb_to_recordset",
    # Neon P0-1: JSON serializers dynamically resolve user-defined pg_cast(... AS json) with zero pg_depend edge!
    "to_json", "to_jsonb", "array_to_json", "row_to_json",
    "json_build_object", "jsonb_build_object", "json_build_array", "jsonb_build_array",
    "json_agg", "json_agg_strict", "jsonb_agg", "jsonb_agg_strict",
    "json_object_agg", "json_object_agg_strict", "json_object_agg_unique", "json_object_agg_unique_strict",
    "jsonb_object_agg", "jsonb_object_agg_strict", "jsonb_object_agg_unique", "jsonb_object_agg_unique_strict",
    "to_regtype", "to_regtypemod", "to_regproc", "to_regprocedure",
    "to_regoper", "to_regoperator", "to_regclass", "to_regnamespace",
    "to_regrole", "to_regcollation",
    "regclassin", "regprocin", "regprocedurein", "regoperin", "regoperatorin",
    "regtypein", "regnamespacein", "regrolein", "regconfigin", "regdictionaryin", "regcollationin",
    # GUC mutation, sequence mutation, signaling, sleep, and IPC/WAL channels
    "set_config", "setval", "pg_notify", "pg_logical_emit_message",
    "pg_sleep", "pg_sleep_for", "pg_sleep_until",
    "pg_terminate_backend", "pg_cancel_backend", "pg_reload_conf", "pg_rotate_logfile",
    "pg_export_snapshot", "pg_import_system_collations",
    "pg_start_backup", "pg_stop_backup",
})
_FORBIDDEN_BUILTIN_PREFIXES: tuple[str, ...] = (
    "pg_advisory_", "pg_try_advisory_", "lo_", "pg_read_", "pg_ls_", "pg_stat_",
    "pg_relation_", "pg_table_", "pg_indexes_", "pg_database_", "pg_tablespace_",
    "pg_create_", "pg_drop_", "pg_logical_", "pg_replication_", "pg_switch_",
    "pg_wal_", "pg_backup_", "pg_get_", "pg_current_xact_", "pg_snapshot_", "txid_",
)
_ALLOWED_DEFAULT_VOLATILE_PROCS: frozenset[str] = frozenset({
    "nextval", "gen_random_uuid", "uuidv4", "uuidv7",
    "clock_timestamp", "statement_timestamp", "transaction_timestamp",
    "now", "timeofday", "random", "random_normal",
})

_TENANT_BASE_TYPES_BY_SPEC: dict[str, frozenset[str]] = {
    "text": frozenset({"text", "varchar"}),
    "uuid": frozenset({"uuid"}),
    "bigint": frozenset({"int8"}),
    "integer": frozenset({"int4"}),
}

_OCTET_LEN_TYPES: frozenset[str] = frozenset({"text", "varchar", "bpchar", "bytea"})
_BIT_LEN_TYPES: frozenset[str] = frozenset({"bit", "varbit"})
_JSON_RAW_TYPES: frozenset[str] = frozenset({"json", "jsonb"})

_DEFAULT_OUT_BY_TYPE: dict[str, tuple[str, str, str, int]] = {
    "bigint": ("int8", "int8out", "int8in", 8),
    "integer": ("int4", "int4out", "int4in", 4),
    "smallint": ("int2", "int2out", "int2in", 2),
    "uuid": ("uuid", "uuid_out", "uuid_in", 16),
    "text": ("text", "textout", "textin", -1),
    "character varying": ("varchar", "varcharout", "varcharin", -1),
    "numeric": ("numeric", "numeric_out", "numeric_in", -1),
    "boolean": ("bool", "boolout", "boolin", 1),
    "timestamp with time zone": ("timestamptz", "timestamptz_out", "timestamptz_in", 8),
    "timestamp without time zone": ("timestamp", "timestamp_out", "timestamp_in", 8),
    "date": ("date", "date_out", "date_in", 4),
    "bytea": ("bytea", "byteaout", "byteain", -1),
    "jsonb": ("jsonb", "jsonb_out", "jsonb_in", -1),
    "json": ("json", "json_out", "json_in", -1),
}

PHANTOM_GATE_TRIGGER = "pgcage_phantom_gate_refuse"
PHANTOM_UNDO_DURABILITY_TRIGGER = "pgcage_verify_phantom_undo_durability"
PHANTOM_INVARIANT_VIEW = "pgcage.v_phantom_invariants"
PHANTOM_INVARIANT_KEYS: tuple[str, ...] = (
    "orphan_phantom_exec_actions",
    "orphan_undo_journal_rows",
    "bad_provider_ref",
    "multiple_signing_keys",
    "login_oid_drift",
    "bound_draft_mismatch",
    "lingering_tx_gate_rows",
)


@dataclass(frozen=True)
class PhantomPgCompat:
    """PostgreSQL major-version capability profile for `[phantom]` SQL compilation.

    - `pg_major=None` (default): runtime-adaptive PostgreSQL 16+ SQL (dynamically probes PG 16 vs
      PG 17+ features at execution time so one compiled bundle & lockfile works across PG 16, 17, 18).
    - `pg_major=15`: explicit PostgreSQL 15 compatibility target (3-arg `pg_logical_emit_message`,
      no `MAINTAIN`, no `transaction_timeout`, no `createrole_self_grant`, PG 15 `WITH ADMIN OPTION`
      grants — note PG 15 lacks PG 16 `INHERIT FALSE, SET FALSE` role-membership isolation).
    - `pg_major=16`: explicit PostgreSQL 16 target (full split-custody roles + 3-arg WAL emit, no
      `MAINTAIN` or `transaction_timeout`).
    - `pg_major>=17`: explicit PostgreSQL 17/18 target (4-arg `pg_logical_emit_message(..., flush => true)`,
      `MAINTAIN`, `transaction_timeout`, plus PG 18 `conenforced` NULL-safe checks).
    """

    pg_major: int | None
    min_server_version_num: int
    has_role_membership_options: bool
    has_maintain_priv: bool | None
    has_transaction_timeout: bool | None
    has_emit_message_flush: bool | None
    has_merge_returning: bool
    has_not_enforced_fk: bool


def phantom_pg_compat(pg_major: int | None = None) -> PhantomPgCompat:
    """Resolve and validate a `PhantomPgCompat` capability profile for `pg_major` (None or >= 15)."""
    if pg_major is None:
        return PhantomPgCompat(
            pg_major=None,
            min_server_version_num=160000,
            has_role_membership_options=True,
            has_maintain_priv=None,
            has_transaction_timeout=None,
            has_emit_message_flush=None,
            has_merge_returning=True,
            has_not_enforced_fk=True,
        )
    if isinstance(pg_major, bool) or not isinstance(pg_major, int) or pg_major < 15:
        raise SpecError(
            f"pg_major must be None or an integer >= 15 (got {pg_major!r}); "
            "PostgreSQL 15+ is required for [phantom] primitives (16+ for full split-custody roles)"
        )
    return PhantomPgCompat(
        pg_major=pg_major,
        min_server_version_num=pg_major * 10000,
        has_role_membership_options=pg_major >= 16,
        has_maintain_priv=pg_major >= 17,
        has_transaction_timeout=pg_major >= 17,
        has_emit_message_flush=pg_major >= 17,
        has_merge_returning=pg_major >= 17,
        has_not_enforced_fk=pg_major >= 18,
    )


def _q(name: str) -> str:
    return sql.Identifier(name).as_string(None)


def _lit(val: Any) -> str:
    return sql.Literal(val).as_string(None)


def _rel(schema: str, table: str) -> str:
    return f"{_q(schema)}.{_q(table)}"


def _ph_trig_name(tkey: str, suffix: str) -> str:
    name = f"pgcage_ph_{suffix}_{tkey}"
    if len(name.encode("utf-8")) <= 63:
        return name
    h = hashlib.sha256(f"{suffix}:{tkey}".encode("utf-8")).hexdigest()[:10]
    head = f"pgcage_ph_{suffix}_"
    return f"{head}{tkey[:max(63 - len(head) - 1 - len(h), 0)]}_{h}"


phantom_trigger_name = _ph_trig_name


def compute_allow_trigger_hash(
    *,
    tgenabled: str,
    triggerdef: str,
    proc_sig: str,
    lang: str,
    owner: str,
    secdef: bool,
    volatile: str,
    proconfig: list[str] | tuple[str, ...] | None,
    prosrc: str,
    probin: str | None,
    leaf_states: list[list[str]] | tuple[tuple[str, str, str], ...] = (),
) -> str:
    """Canonical SHA-256 hash pinning an allowlisted user trigger AND its backing function body & leaf clones."""
    payload = [
        str(tgenabled),
        str(triggerdef),
        str(proc_sig),
        str(lang),
        str(owner),
        bool(secdef),
        str(volatile),
        [str(x) for x in (proconfig or ())],
        str(prosrc),
        str(probin) if probin is not None else None,
        [[str(a), str(b), str(c)] for a, b, c in leaf_states],
    ]
    return hashlib.sha256(json.dumps(payload, separators=(",", ":")).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PhantomColumnCatalog:
    name: str
    attnum: int
    type_oid: int
    typname: str          # pg_type.typname (e.g. 'int8', 'text', '_mood', 'pair_t')
    format_type: str      # pg_catalog.format_type(atttypid, atttypmod)
    typoutput: str        # unqualified pg_catalog proc name, e.g. 'int8out', 'array_out'
    typinput: str         # unqualified pg_catalog proc name, e.g. 'int8in', 'array_in'
    typtype: str          # 'b' | 'e' | 'c' | 'd' | 'r' | 'm'
    typlen: int
    not_null: bool
    identity: str         # '' | 'a' | 'd'
    generated: str        # '' | 's' | 'v'
    has_default: bool
    is_pk: bool
    is_tenant: bool
    is_volatile: bool
    is_writable: bool
    mask: str
    is_readable_by_phantom: bool
    size_expr_kind: str   # 'fixed' | 'octet' | 'column_size'
    is_bytea: bool
    is_json_kind: str     # '' | 'json' | 'jsonb'
    owned_sequence: tuple[str, str] | None = None  # (schema, seqname) if serial/identity
    type_fingerprint: str = ""
    collation: str | None = None
    is_bit: bool = False
    default_expr: str | None = None

    def to_meta(self) -> dict[str, Any]:
        # Omit DB-local type_oid from portable compiled digest & phantom_tables.col_meta
        # (format_type + typname + type_fingerprint already pin exact schema-qualified type semantics).
        out: dict[str, Any] = {
            "name": self.name,
            "attnum": self.attnum,
            "typname": self.typname,
            "format_type": self.format_type,
            "typoutput": self.typoutput,
            "typinput": self.typinput,
            "typtype": self.typtype,
            "identity": self.identity,
            "not_null": self.not_null,
            "has_default": self.has_default,
            "is_pk": self.is_pk,
            "is_tenant": self.is_tenant,
            "is_volatile": self.is_volatile,
            "is_writable": self.is_writable,
            "mask": self.mask,
            "readable": self.is_readable_by_phantom,
        }
        if self.type_fingerprint:
            out["type_fingerprint"] = self.type_fingerprint
        if self.collation:
            out["collation"] = self.collation
        if self.default_expr is not None:
            out["default_expr"] = self.default_expr
        if self.owned_sequence is not None:
            out["owned_sequence"] = [self.owned_sequence[0], self.owned_sequence[1]]
        return out

    def to_lock_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "attnum": self.attnum,
            "type_oid": self.type_oid,
            "typname": self.typname,
            "format_type": self.format_type,
            "typoutput": self.typoutput,
            "typinput": self.typinput,
            "typtype": self.typtype,
            "typlen": self.typlen,
            "not_null": self.not_null,
            "identity": self.identity,
            "generated": self.generated,
            "has_default": self.has_default,
            "is_pk": self.is_pk,
            "is_tenant": self.is_tenant,
            "is_volatile": self.is_volatile,
            "is_writable": self.is_writable,
            "mask": self.mask,
            "is_readable_by_phantom": self.is_readable_by_phantom,
            "size_expr_kind": self.size_expr_kind,
            "is_bytea": self.is_bytea,
            "is_json_kind": self.is_json_kind,
            "owned_sequence": list(self.owned_sequence) if self.owned_sequence is not None else None,
            "type_fingerprint": self.type_fingerprint,
            "collation": self.collation,
            "is_bit": self.is_bit,
            "default_expr": self.default_expr,
        }

    @classmethod
    def from_lock_dict(cls, d: dict[str, Any]) -> "PhantomColumnCatalog":
        if not isinstance(d, dict):
            raise ValueError("column entry must be an object")

        def _req_str(k: str) -> str:
            v = d[k]
            if not isinstance(v, str):
                raise ValueError(f"column.{k} must be a string")
            return v

        def _req_int(k: str) -> int:
            v = d[k]
            if isinstance(v, bool) or not isinstance(v, int):
                raise ValueError(f"column.{k} must be an integer")
            return v

        def _req_bool(k: str) -> bool:
            v = d[k]
            if not isinstance(v, bool):
                raise ValueError(f"column.{k} must be a boolean")
            return v

        osq = d.get("owned_sequence")
        if osq is not None and not (
            isinstance(osq, list) and len(osq) == 2 and all(isinstance(x, str) for x in osq)
        ):
            raise ValueError("column.owned_sequence must be null or a 2-string array")
        coll = d.get("collation")
        if coll is not None and not isinstance(coll, str):
            raise ValueError("column.collation must be null or a string")
        def_expr = d.get("default_expr")
        if def_expr is not None and not isinstance(def_expr, str):
            raise ValueError("column.default_expr must be null or a string")
        is_bit = d.get("is_bit", False)
        if not isinstance(is_bit, bool):
            raise ValueError("column.is_bit must be a boolean")
        identity = d.get("identity", "")
        generated = d.get("generated", "")
        is_json_kind = d.get("is_json_kind", "")
        type_fp = d.get("type_fingerprint", "")
        for k, v in (("identity", identity), ("generated", generated), ("is_json_kind", is_json_kind), ("type_fingerprint", type_fp)):
            if not isinstance(v, str):
                raise ValueError(f"column.{k} must be a string")
        return cls(
            name=_req_str("name"),
            attnum=_req_int("attnum"),
            type_oid=_req_int("type_oid"),
            typname=_req_str("typname"),
            format_type=_req_str("format_type"),
            typoutput=_req_str("typoutput"),
            typinput=_req_str("typinput"),
            typtype=_req_str("typtype"),
            typlen=_req_int("typlen"),
            not_null=_req_bool("not_null"),
            identity=identity,
            generated=generated,
            has_default=_req_bool("has_default"),
            is_pk=_req_bool("is_pk"),
            is_tenant=_req_bool("is_tenant"),
            is_volatile=_req_bool("is_volatile"),
            is_writable=_req_bool("is_writable"),
            mask=_req_str("mask"),
            is_readable_by_phantom=_req_bool("is_readable_by_phantom"),
            size_expr_kind=_req_str("size_expr_kind"),
            is_bytea=_req_bool("is_bytea"),
            is_json_kind=is_json_kind,
            owned_sequence=(osq[0], osq[1]) if osq is not None else None,
            type_fingerprint=type_fp,
            collation=coll,
            is_bit=is_bit,
            default_expr=def_expr,
        )


@dataclass(frozen=True)
class PhantomTableCatalog:
    key: str
    schema: str
    table: str
    owner: str
    relid: int
    relkind: str
    pk_constraint: str
    rls_enabled: bool
    leaf_relids: tuple[int, ...]
    leaf_relnames: tuple[tuple[str, str], ...]
    columns: tuple[PhantomColumnCatalog, ...]
    excluded_generated_cols: tuple[str, ...]
    deferrable_constraints: tuple[str, ...]
    allow_trigger_hashes: dict[str, str]
    topo_rank: int
    fk_parents: tuple[str, ...]
    constraints_meta: tuple[dict[str, Any], ...] = ()
    indexes_meta: tuple[dict[str, Any], ...] = ()
    partition_meta: str = ""
    admitted_public_policies: tuple[dict[str, Any], ...] = ()
    nondef_in_fk_cols: tuple[str, ...] = ()
    nondef_fk_children: tuple[str, ...] = ()
    nondef_out_fk_cols: tuple[tuple[str, tuple[str, ...]], ...] = ()
    has_self_nondef_fk: bool = False
    nondef_sec_unique_cols: tuple[tuple[str, ...], ...] = ()
    nondef_sec_unique_nnd: tuple[bool, ...] = ()
    physical_leaf_relnames: tuple[tuple[str, str], ...] = ()

    @property
    def pk_indices(self) -> tuple[int, ...]:
        by_name = {c.name: idx for idx, c in enumerate(self.columns)}
        return tuple(by_name[c.name] for c in self.columns if c.is_pk)

    @property
    def tenant_col(self) -> PhantomColumnCatalog | None:
        for c in self.columns:
            if c.is_tenant:
                return c
        return None

    def to_lock_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "schema": self.schema,
            "table": self.table,
            "owner": self.owner,
            "relid": self.relid,
            "relkind": self.relkind,
            "pk_constraint": self.pk_constraint,
            "rls_enabled": self.rls_enabled,
            "leaf_relids": list(self.leaf_relids),
            "leaf_relnames": [list(x) for x in self.leaf_relnames],
            "columns": [c.to_lock_dict() for c in self.columns],
            "excluded_generated_cols": list(self.excluded_generated_cols),
            "deferrable_constraints": list(self.deferrable_constraints),
            "allow_trigger_hashes": dict(sorted(self.allow_trigger_hashes.items())),
            "topo_rank": self.topo_rank,
            "fk_parents": list(self.fk_parents),
            "constraints_meta": list(self.constraints_meta),
            "indexes_meta": list(self.indexes_meta),
            "partition_meta": self.partition_meta,
            "admitted_public_policies": list(self.admitted_public_policies),
            "nondef_in_fk_cols": list(self.nondef_in_fk_cols),
            "nondef_fk_children": list(self.nondef_fk_children),
            "nondef_out_fk_cols": [[p, list(cols)] for p, cols in self.nondef_out_fk_cols],
            "has_self_nondef_fk": self.has_self_nondef_fk,
            "nondef_sec_unique_cols": [list(cols) for cols in self.nondef_sec_unique_cols],
            "nondef_sec_unique_nnd": [bool(x) for x in self.nondef_sec_unique_nnd],
            "physical_leaf_relnames": [list(x) for x in self.physical_leaf_relnames],
        }

    @classmethod
    def from_lock_dict(cls, d: dict[str, Any]) -> "PhantomTableCatalog":
        if not isinstance(d, dict):
            raise ValueError("table entry must be an object")

        def _req_str(k: str) -> str:
            v = d[k]
            if not isinstance(v, str):
                raise ValueError(f"table.{k} must be a string")
            return v

        def _req_int(k: str) -> int:
            v = d[k]
            if isinstance(v, bool) or not isinstance(v, int):
                raise ValueError(f"table.{k} must be an integer")
            return v

        def _req_bool(k: str) -> bool:
            v = d[k]
            if not isinstance(v, bool):
                raise ValueError(f"table.{k} must be a boolean")
            return v

        def _str_list(k: str) -> tuple[str, ...]:
            v = d.get(k, [])
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise ValueError(f"table.{k} must be a list of strings")
            return tuple(v)

        def _pair_list(k: str) -> tuple[tuple[str, str], ...]:
            v = d.get(k, [])
            if not isinstance(v, list) or not all(isinstance(x, list) and len(x) == 2 and all(isinstance(s, str) for s in x) for x in v):
                raise ValueError(f"table.{k} must be a list of 2-string pairs")
            return tuple((x[0], x[1]) for x in v)

        raw_lids = d.get("leaf_relids", [])
        if not isinstance(raw_lids, list) or not all(not isinstance(x, bool) and isinstance(x, int) for x in raw_lids):
            raise ValueError("table.leaf_relids must be a list of integers")
        raw_cols = d["columns"]
        if not isinstance(raw_cols, list):
            raise ValueError("table.columns must be a list")
        raw_ath = d.get("allow_trigger_hashes", {})
        if not isinstance(raw_ath, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in raw_ath.items()):
            raise ValueError("table.allow_trigger_hashes must be a string map")
        has_self = d.get("has_self_nondef_fk", False)
        if not isinstance(has_self, bool):
            raise ValueError("table.has_self_nondef_fk must be a boolean")
        raw_nnd = d.get("nondef_sec_unique_nnd", [])
        if not isinstance(raw_nnd, list) or not all(isinstance(x, bool) for x in raw_nnd):
            raise ValueError("table.nondef_sec_unique_nnd must be a list of booleans")
        raw_pmeta = d.get("partition_meta", "")
        if not isinstance(raw_pmeta, str):
            raise ValueError("table.partition_meta must be a string")
        raw_out_fks = d.get("nondef_out_fk_cols", [])
        if not isinstance(raw_out_fks, list) or not all(
            isinstance(p, list) and len(p) == 2 and isinstance(p[0], str)
            and isinstance(p[1], list) and all(isinstance(c, str) for c in p[1])
            for p in raw_out_fks
        ):
            raise ValueError("table.nondef_out_fk_cols malformed")
        raw_sec_u = d.get("nondef_sec_unique_cols", [])
        if not isinstance(raw_sec_u, list) or not all(
            isinstance(cols, list) and all(isinstance(c, str) for c in cols)
            for cols in raw_sec_u
        ):
            raise ValueError("table.nondef_sec_unique_cols malformed")
        return cls(
            key=_req_str("key"),
            schema=_req_str("schema"),
            table=_req_str("table"),
            owner=_req_str("owner"),
            relid=_req_int("relid"),
            relkind=_req_str("relkind"),
            pk_constraint=_req_str("pk_constraint"),
            rls_enabled=_req_bool("rls_enabled"),
            leaf_relids=tuple(raw_lids),
            leaf_relnames=_pair_list("leaf_relnames"),
            columns=tuple(PhantomColumnCatalog.from_lock_dict(c) for c in raw_cols),
            excluded_generated_cols=_str_list("excluded_generated_cols"),
            deferrable_constraints=_str_list("deferrable_constraints"),
            allow_trigger_hashes=dict(raw_ath),
            topo_rank=_req_int("topo_rank"),
            fk_parents=_str_list("fk_parents"),
            constraints_meta=tuple(dict(x) for x in d.get("constraints_meta", [])),
            indexes_meta=tuple(dict(x) for x in d.get("indexes_meta", [])),
            partition_meta=raw_pmeta,
            admitted_public_policies=tuple(dict(x) for x in d.get("admitted_public_policies", [])),
            nondef_in_fk_cols=_str_list("nondef_in_fk_cols"),
            nondef_fk_children=_str_list("nondef_fk_children"),
            nondef_out_fk_cols=tuple((p[0], tuple(p[1])) for p in raw_out_fks),
            has_self_nondef_fk=has_self,
            nondef_sec_unique_cols=tuple(tuple(cols) for cols in raw_sec_u),
            nondef_sec_unique_nnd=tuple(raw_nnd),
            physical_leaf_relnames=_pair_list("physical_leaf_relnames"),
        )


@dataclass(frozen=True)
class PhantomCatalog:
    tables: dict[str, PhantomTableCatalog]
    topo_parent_first: tuple[str, ...]
    topo_child_first: tuple[str, ...]
    all_monitored_relids: tuple[int, ...]
    admitted_type_oids: tuple[int, ...] = ()
    admitted_type_names: tuple[tuple[str, str], ...] = ()
    admitted_type_fingerprints: tuple[tuple[str, str, str], ...] = ()

    def to_lock_dict(self) -> dict[str, Any]:
        return {
            "tables": {k: t.to_lock_dict() for k, t in sorted(self.tables.items())},
            "topo_parent_first": list(self.topo_parent_first),
            "topo_child_first": list(self.topo_child_first),
            "all_monitored_relids": list(self.all_monitored_relids),
            "admitted_type_oids": list(self.admitted_type_oids),
            "admitted_type_names": [list(x) for x in self.admitted_type_names],
            "admitted_type_fingerprints": [list(x) for x in self.admitted_type_fingerprints],
        }

    @classmethod
    def from_lock_dict(cls, d: dict[str, Any]) -> "PhantomCatalog":
        return cls(
            tables={str(k): PhantomTableCatalog.from_lock_dict(v) for k, v in d["tables"].items()},
            topo_parent_first=tuple(str(x) for x in d["topo_parent_first"]),
            topo_child_first=tuple(str(x) for x in d["topo_child_first"]),
            all_monitored_relids=tuple(int(x) for x in d.get("all_monitored_relids", [])),
            admitted_type_oids=tuple(int(x) for x in d.get("admitted_type_oids", [])),
            admitted_type_names=tuple((str(x[0]), str(x[1])) for x in d.get("admitted_type_names", [])),
            admitted_type_fingerprints=tuple(
                (str(x[0]), str(x[1]), str(x[2])) for x in d.get("admitted_type_fingerprints", [])
            ),
        )

    def digest_payload(self) -> dict[str, Any]:
        return {
            "topo_parent_first": list(self.topo_parent_first),
            "admitted_type_names": [[s, n] for s, n in sorted(self.admitted_type_names)],
            "admitted_type_fingerprints": [[s, n, fp] for s, n, fp in sorted(self.admitted_type_fingerprints)],
            "tables": {
                k: {
                    "schema": t.schema,
                    "table": t.table,
                    "owner": t.owner,
                    "relkind": t.relkind,
                    "pk_constraint": t.pk_constraint,
                    "rls_enabled": t.rls_enabled,
                    "columns": [c.to_meta() for c in t.columns],
                    "excluded_generated_cols": list(t.excluded_generated_cols),
                    "deferrable_constraints": list(t.deferrable_constraints),
                    "allow_trigger_hashes": dict(sorted(t.allow_trigger_hashes.items())),
                    "topo_rank": t.topo_rank,
                    "fk_parents": list(t.fk_parents),
                    "constraints_meta": list(t.constraints_meta),
                    "indexes_meta": list(t.indexes_meta),
                    "partition_meta": t.partition_meta,
                    "admitted_public_policies": list(t.admitted_public_policies),
                }
                for k, t in sorted(self.tables.items())
            },
        }


# ---------------------------------------------------------------------------
# Live Catalog Introspection & Static Validation
# ---------------------------------------------------------------------------


_ALLOW_TRIGGER_KEYWORDS: frozenset[str] = frozenset({
    "if", "elsif", "elseif", "while", "when", "not", "in", "and", "or", "values", "array",
    "exists", "coalesce", "nullif", "greatest", "least", "cast", "extract", "substring",
    "trim", "position", "overlay", "format", "using", "row", "set", "case", "return",
    "raise", "perform", "select", "into", "from", "where", "on", "as", "is", "any", "all",
    "some", "like", "ilike", "between", "similar", "distinct", "filter", "over", "within",
    "treat", "xmlparse", "xmlserialize", "xmlelement", "xmlforest", "xmlconcat", "xmlpi",
    "xmlroot", "xmlagg", "null", "true", "false", "then", "else", "end", "loop",
    "exit", "continue", "declare", "begin", "exception", "strict", "notice", "warning",
    "info", "log", "debug", "sqlstate", "message", "detail", "hint", "errcode", "insert",
    "update", "delete", "returning", "conflict", "nothing", "constraint", "columns",
    "varchar", "character", "char", "bpchar", "numeric", "decimal", "bit", "varbit",
    "time", "timestamp", "timestamptz", "interval",
})
_ALLOW_TRIGGER_FORBIDDEN_KW_RE = re.compile(
    r"\b(?:execute|alter|create|drop|grant|revoke|copy|do|call|truncate|vacuum|cluster|reindex|security|reset\s+role|set\s+(?:local\s+|session\s+)?role)\b",
    re.IGNORECASE,
)
_ALLOW_TRIGGER_QUAL_CALL_RE = re.compile(
    r'(?:(?:"([^"]+)")|([A-Za-z_][A-Za-z0-9_$]*))\s*\.\s*(?:(?:"([^"]+)")|([A-Za-z_][A-Za-z0-9_$]*))\s*\(',
)
_ALLOW_TRIGGER_UNQUAL_CALL_RE = re.compile(
    r'(?<![.\w$"])(?:(?:"([^"]+)")|([A-Za-z_][A-Za-z0-9_$]*))\s*\(',
)


def _strip_sql_comments_and_strings(src: str) -> str:
    """Replace SQL comments and string literals with spaces so static PL/pgSQL body checks see only code tokens."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        # Line comment --...\n
        if ch == "-" and i + 1 < n and src[i + 1] == "-":
            nl = src.find("\n", i + 2)
            out.append(" ")
            i = n if nl == -1 else nl + 1
            continue
        # Nested block comment /* ... */
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if i + 1 < n and src[i] == "/" and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif i + 1 < n and src[i] == "*" and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            out.append(" ")
            continue
        # Single-quoted string literal (including E'...')
        if ch == "'" or (ch in ("e", "E") and i + 1 < n and src[i + 1] == "'"):
            is_esc = ch in ("e", "E")
            i += 2 if is_esc else 1
            while i < n:
                if is_esc and src[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if src[i] == "'":
                    if i + 1 < n and src[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(" '' ")
            continue
        # Dollar-quoted string literal $tag$...$tag$
        if ch == "$":
            m = re.match(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$", src[i:])
            if m:
                tag = m.group(0)
                end_pos = src.find(tag, i + len(tag))
                out.append(" '' ")
                i = n if end_pos == -1 else end_pos + len(tag)
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _audit_allow_trigger_body(conn: psycopg.Connection, prosrc: str, ctx_label: str) -> None:
    """Audit allowlisted BEFORE trigger body: forbid dynamic SQL, DDL/DCL/role switches, and non-builtin callees (Opus P1-2 / P2-5)."""
    stripped = _strip_sql_comments_and_strings(prosrc)
    m_kw = _ALLOW_TRIGGER_FORBIDDEN_KW_RE.search(stripped)
    if m_kw is not None:
        raise SpecError(
            f"{ctx_label}: allowlisted trigger body contains forbidden statement/keyword {m_kw.group(0)!r}"
        )
    # 1. Qualified calls schema.fn(: only pg_catalog.<safe_builtin> allowed!
    for m in _ALLOW_TRIGGER_QUAL_CALL_RE.finditer(stripped):
        sch = (m.group(1) if m.group(1) is not None else m.group(2) or "").lower()
        fn = (m.group(3) if m.group(3) is not None else m.group(4) or "").lower()
        # Allow INSERT INTO schema.tbl(col1, col2) column lists (immediately preceded by INTO/UPDATE/DELETE)
        prefix = stripped[: m.start()].rstrip().lower()
        if prefix.endswith("into") or prefix.endswith("table"):
            continue
        if sch != "pg_catalog":
            raise SpecError(
                f"{ctx_label}: allowlisted trigger calls non-builtin function {sch}.{fn}() (unpinned callees refused)"
            )
        if fn in _FORBIDDEN_BUILTIN_PROCS or any(fn.startswith(p) for p in _FORBIDDEN_BUILTIN_PREFIXES):
            raise SpecError(
                f"{ctx_label}: allowlisted trigger calls forbidden built-in pg_catalog.{fn}()"
            )
    # 2. Unqualified calls fn(: must be a SQL/PLpgSQL keyword or safe pg_catalog builtin!
    unqual_candidates: set[str] = set()
    for m in _ALLOW_TRIGGER_UNQUAL_CALL_RE.finditer(stripped):
        fn_raw = m.group(1) if m.group(1) is not None else m.group(2) or ""
        fn = fn_raw.lower()
        if fn in _ALLOW_TRIGGER_KEYWORDS:
            continue
        prefix = stripped[: m.start()].rstrip().lower()
        if prefix.endswith("into") or prefix.endswith("table") or prefix.endswith("type"):
            continue
        if fn in _FORBIDDEN_BUILTIN_PROCS or any(fn.startswith(p) for p in _FORBIDDEN_BUILTIN_PREFIXES):
            raise SpecError(
                f"{ctx_label}: allowlisted trigger calls forbidden built-in {fn}()"
            )
        unqual_candidates.add(fn)
    if unqual_candidates:
        builtin_names = {
            str(r[0]).lower()
            for r in conn.execute(
                "SELECT p.proname::pg_catalog.text FROM pg_catalog.pg_proc p "
                "WHERE p.pronamespace = 'pg_catalog'::pg_catalog.regnamespace "
                "AND p.oid < 16384 AND p.proname = ANY (%s::pg_catalog.name[])",
                (sorted(unqual_candidates),),
            ).fetchall()
        }
        unknown_fns = sorted(unqual_candidates - builtin_names)
        if unknown_fns:
            raise SpecError(
                f"{ctx_label}: allowlisted trigger calls non-builtin/unpinned function(s) {unknown_fns}"
            )


def _audit_expr_trees(
    conn: psycopg.Connection,
    trees: list[str],
    ctx_label: str,
    *,
    allow_default_volatiles: bool = False,
    allow_nextval: bool = True,
) -> None:
    """Scan stored `pg_node_tree` text for pinned built-in dynamic-eval, I/O, CoerceViaIO, JSON constructor, cstring, or volatile trampolines (Neon P0-1 / Opus P1-1 / Neon P1-2 / Neon P2-3)."""
    proc_oids: set[int] = set()
    op_oids: set[int] = set()
    coerce_type_oids: set[int] = set()
    const_type_oids: set[int] = set()
    for tree in trees:
        if not tree:
            continue
        m_json = _NODE_JSON_EXPR_RE.search(tree)
        if m_json is not None:
            raise SpecError(
                f"{ctx_label}: expression contains forbidden SQL/JSON constructor node {m_json.group(0)[1:]}"
            )
        for m in _NODE_PROC_OID_RE.finditer(tree):
            oid_v = int(m.group(1))
            if oid_v > 0:
                proc_oids.add(oid_v)
        for m in _NODE_OPNO_RE.finditer(tree):
            oid_v = int(m.group(1))
            if oid_v > 0:
                op_oids.add(oid_v)
        for m in _NODE_COERCE_RESULT_RE.finditer(tree):
            oid_v = int(m.group(1))
            if oid_v > 0:
                coerce_type_oids.add(oid_v)
        for m in _NODE_CONST_TYPE_RE.finditer(tree):
            oid_v = int(m.group(1))
            if oid_v > 0:
                const_type_oids.add(oid_v)

    if op_oids:
        for (oprcode_oid,) in conn.execute(
            "SELECT op.oprcode::pg_catalog.int8 FROM pg_catalog.pg_operator op "
            "WHERE op.oid = ANY (%s::pg_catalog.oid[]) AND op.oprcode <> 0::pg_catalog.oid",
            (sorted(op_oids),),
        ).fetchall():
            if int(oprcode_oid) > 0:
                proc_oids.add(int(oprcode_oid))

    if coerce_type_oids:
        bad_coerce = conn.execute(
            """
            SELECT n.nspname::pg_catalog.text, t.typname::pg_catalog.text
              FROM pg_catalog.pg_type t
              JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
              LEFT JOIN pg_catalog.pg_type te ON te.oid = t.typelem
             WHERE t.oid = ANY (%s::pg_catalog.oid[])
               AND (t.typname = ANY (%s::pg_catalog.name[])
                    OR te.typname = ANY (%s::pg_catalog.name[]))
             LIMIT 1
            """,
            (sorted(coerce_type_oids), sorted(_FORBIDDEN_PROC_ARG_RET_TYPES), sorted(_FORBIDDEN_PROC_ARG_RET_TYPES)),
        ).fetchone()
        if bad_coerce is not None:
            raise SpecError(
                f"{ctx_label}: expression contains dynamic coercion (:resulttype) to forbidden type "
                f"{bad_coerce[0]}.{bad_coerce[1]}"
            )

    if const_type_oids:
        bad_const = conn.execute(
            """
            SELECT n.nspname::pg_catalog.text, t.typname::pg_catalog.text
              FROM pg_catalog.pg_type t
              JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
              LEFT JOIN pg_catalog.pg_type te ON te.oid = t.typelem
             WHERE t.oid = ANY (%s::pg_catalog.oid[])
               AND (t.typname IN ('cstring', 'internal', 'opaque', 'shell')
                    OR te.typname IN ('cstring', 'internal', 'opaque', 'shell'))
             LIMIT 1
            """,
            (sorted(const_type_oids),),
        ).fetchone()
        if bad_const is not None:
            raise SpecError(
                f"{ctx_label}: expression contains forbidden {bad_const[0]}.{bad_const[1]} constant"
            )

    if not proc_oids:
        return
    rows = conn.execute(
        """
        SELECT p.oid::pg_catalog.int8, n.nspname::pg_catalog.text, p.proname::pg_catalog.text,
               p.provolatile::pg_catalog.text,
               rt.typname::pg_catalog.text AS ret_typname,
               rte.typname::pg_catalog.text AS ret_elem_typname,
               ARRAY(
                 SELECT at.typname::pg_catalog.text
                   FROM pg_catalog.unnest(p.proargtypes::pg_catalog.oid[]) AS a(toid)
                   JOIN pg_catalog.pg_type at ON at.oid = a.toid
               ) AS arg_typnames,
               ARRAY(
                 SELECT ate.typname::pg_catalog.text
                   FROM pg_catalog.unnest(p.proargtypes::pg_catalog.oid[]) AS a(toid)
                   JOIN pg_catalog.pg_type at ON at.oid = a.toid
                   JOIN pg_catalog.pg_type ate ON ate.oid = at.typelem
               ) AS arg_elem_typnames
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
          JOIN pg_catalog.pg_type rt ON rt.oid = p.prorettype
          LEFT JOIN pg_catalog.pg_type rte ON rte.oid = rt.typelem
         WHERE p.oid = ANY (%s::pg_catalog.oid[])
         ORDER BY p.oid
        """,
        (sorted(proc_oids),),
    ).fetchall()
    for poid, pnsp, pname, pvol, ret_typ, ret_elem_typ, arg_typs, arg_elem_typs in rows:
        if int(poid) >= 16384 or pnsp != "pg_catalog":
            raise SpecError(f"{ctx_label}: expression references non-builtin function {pnsp}.{pname}")
        if pname in _FORBIDDEN_BUILTIN_PROCS or any(pname.startswith(pfx) for pfx in _FORBIDDEN_BUILTIN_PREFIXES):
            raise SpecError(f"{ctx_label}: expression references forbidden built-in trampoline pg_catalog.{pname}")
        is_allowed_nextval = (
            pname == "nextval" and allow_default_volatiles and allow_nextval
            and list(arg_typs or ()) == ["regclass"] and ret_typ == "int8"
        )
        if not is_allowed_nextval:
            sig_types = {str(ret_typ), *(str(t) for t in (arg_typs or ()))}
            if ret_elem_typ:
                sig_types.add(str(ret_elem_typ))
            sig_types.update(str(t) for t in (arg_elem_typs or ()) if t)
            bad_sig = sorted(sig_types & _FORBIDDEN_PROC_ARG_RET_TYPES)
            if bad_sig:
                raise SpecError(
                    f"{ctx_label}: expression references built-in pg_catalog.{pname} with forbidden signature type(s) {bad_sig}"
                )
        if pvol == "v":
            if not allow_default_volatiles or pname not in _ALLOWED_DEFAULT_VOLATILE_PROCS:
                raise SpecError(
                    f"{ctx_label}: expression references volatile built-in function pg_catalog.{pname} (refused)"
                )
            if pname == "nextval" and not allow_nextval:
                raise SpecError(
                    f"{ctx_label}: expression references pg_catalog.nextval while [phantom.side_effects].sequences = 'reject'"
                )


def _validate_type_recursive(
    conn: psycopg.Connection,
    type_oid: int,
    ctx: str,
    seen: set[int],
    admitted_oids: set[int],
    admitted_names: set[tuple[str, str]] | None = None,
    admitted_fps: dict[tuple[str, str], str] | None = None,
) -> tuple[str, str, str, str, int, str, str]:
    """Recursively validate a column's type tree against Stage 1C Addendum #2 rules.

    Returns `(typname, typtype, typoutput_proc, typinput_proc, typlen, base_typname, type_fingerprint)`.
    """
    if type_oid in seen:
        raise SpecError(f"{ctx}: cyclic type definition (oid={type_oid})")
    seen.add(type_oid)
    row = conn.execute(
        """
        SELECT t.oid, t.typname::pg_catalog.text, n.nspname::pg_catalog.text,
               t.typtype::pg_catalog.text, t.typcategory::pg_catalog.text,
               t.typlen, t.typelem, t.typbasetype, t.typrelid, t.typnotnull,
               po.oid, pno.nspname::pg_catalog.text, po.proname::pg_catalog.text,
               pi.oid, pni.nspname::pg_catalog.text, pi.proname::pg_catalog.text
          FROM pg_catalog.pg_type t
          JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
          JOIN pg_catalog.pg_proc po ON po.oid = t.typoutput
          JOIN pg_catalog.pg_namespace pno ON pno.oid = po.pronamespace
          JOIN pg_catalog.pg_proc pi ON pi.oid = t.typinput
          JOIN pg_catalog.pg_namespace pni ON pni.oid = pi.pronamespace
         WHERE t.oid = %s::pg_catalog.oid
        """,
        (type_oid,),
    ).fetchone()
    if row is None:
        raise SpecError(f"{ctx}: missing pg_type oid={type_oid}")
    (
        toid, typname, typnsp, typtype, typcat, typlen, typelem, typbasetype, typrelid, typnotnull,
        po_oid, po_nsp, po_name, pi_oid, pi_nsp, pi_name,
    ) = row

    if po_oid >= 16384 or po_nsp != "pg_catalog" or pi_oid >= 16384 or pi_nsp != "pg_catalog":
        raise SpecError(
            f"{ctx}: type {typnsp}.{typname} uses non-builtin I/O ({po_nsp}.{po_name}/{pi_nsp}.{pi_name})"
        )
    # Refuse extension-owned types (pg_depend deptype='e')
    ext = conn.execute(
        "SELECT 1 FROM pg_catalog.pg_depend WHERE classid = 'pg_catalog.pg_type'::pg_catalog.regclass "
        "AND objid = %s::pg_catalog.oid AND deptype = 'e' LIMIT 1",
        (toid,),
    ).fetchone()
    if ext is not None:
        raise SpecError(f"{ctx}: extension type {typnsp}.{typname} is refused in V1")

    # Neon P0-1: Refuse ALL user-defined pg_cast (oid >= 16384) sourcing or targeting any admitted type
    # (prevents dynamic cast-to-json and custom coercion trampolines with zero pg_depend edges!).
    bad_cast = conn.execute(
        """
        SELECT c.oid, s.typname::pg_catalog.text, t.typname::pg_catalog.text
          FROM pg_catalog.pg_cast c
          JOIN pg_catalog.pg_type s ON s.oid = c.castsource
          JOIN pg_catalog.pg_type t ON t.oid = c.casttarget
         WHERE c.oid >= 16384
           AND (c.castsource = %s::pg_catalog.oid OR c.casttarget = %s::pg_catalog.oid)
         LIMIT 1
        """,
        (toid, toid),
    ).fetchone()
    if bad_cast is not None:
        raise SpecError(
            f"{ctx}: custom pg_cast ({bad_cast[1]} -> {bad_cast[2]}) on admitted type {typnsp}.{typname} is forbidden"
        )

    base_typname = typname
    fp_parts: list[Any] = [typnsp, typname, typtype]

    if typtype == "p":
        raise SpecError(f"{ctx}: pseudo-type {typnsp}.{typname} is refused")
    if typtype in ("r", "m"):
        if toid >= 16384 or typnsp != "pg_catalog" or typname not in ALLOWED_BUILTIN_BASE_TYPES:
            raise SpecError(f"{ctx}: custom range/multirange type {typnsp}.{typname} is refused in V1")
    elif typtype == "b":
        if typelem != 0 and typcat == "A" and po_name == "array_out" and pi_name == "array_in":
            # Array type: recursively validate its element type!
            _et, _ety, _eo, _ei, _el, _eb, elem_fp = _validate_type_recursive(
                conn, typelem, f"{ctx}[]", set(seen), admitted_oids, admitted_names, admitted_fps
            )
            fp_parts.append(["array", elem_fp])
        else:
            if toid >= 16384 or typnsp != "pg_catalog" or typname not in ALLOWED_BUILTIN_BASE_TYPES:
                raise SpecError(f"{ctx}: unsupported base type {typnsp}.{typname}")
    elif typtype == "e":
        if po_name != "enum_out" or pi_name != "enum_in":
            raise SpecError(f"{ctx}: non-standard enum I/O on {typnsp}.{typname}")
        labels = [
            r[0]
            for r in conn.execute(
                "SELECT e.enumlabel::pg_catalog.text FROM pg_catalog.pg_enum e "
                "WHERE e.enumtypid = %s::pg_catalog.oid ORDER BY e.enumsortorder",
                (toid,),
            ).fetchall()
        ]
        fp_parts.append(["enum", labels])
    elif typtype == "d":
        # Domain: base type must pass AND full pg_depend closure over BOTH domain CHECK constraints
        # AND domain DEFAULT (typdefaultbin) must contain zero non-builtin procs/operators/casts/collations/relations;
        # any referenced pg_type (e.g. CoerceToDomain inside CHECK) is recursively validated & pinned!
        bad_dom_proc = conn.execute(
            """
            SELECT p.oid, n.nspname::pg_catalog.text, p.proname::pg_catalog.text
              FROM pg_catalog.pg_depend dep
              JOIN pg_catalog.pg_proc p
                ON dep.refclassid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND dep.refobjid = p.oid
              JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
             WHERE ((dep.classid = 'pg_catalog.pg_constraint'::pg_catalog.regclass
                     AND dep.objid IN (SELECT con.oid FROM pg_catalog.pg_constraint con WHERE con.contypid = %s::pg_catalog.oid))
                 OR (dep.classid = 'pg_catalog.pg_type'::pg_catalog.regclass AND dep.objid = %s::pg_catalog.oid))
               AND (p.oid >= 16384 OR n.nspname <> 'pg_catalog')
             LIMIT 1
            """,
            (toid, toid),
        ).fetchone()
        if bad_dom_proc is not None:
            raise SpecError(
                f"{ctx}: domain {typnsp}.{typname} references non-builtin function {bad_dom_proc[1]}.{bad_dom_proc[2]}"
            )
        bad_dom_op = conn.execute(
            """
            SELECT op.oid, n.nspname::pg_catalog.text, op.oprname::pg_catalog.text
              FROM pg_catalog.pg_depend dep
              JOIN pg_catalog.pg_operator op
                ON dep.refclassid = 'pg_catalog.pg_operator'::pg_catalog.regclass AND dep.refobjid = op.oid
              JOIN pg_catalog.pg_proc p ON p.oid = op.oprcode
              JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
             WHERE ((dep.classid = 'pg_catalog.pg_constraint'::pg_catalog.regclass
                     AND dep.objid IN (SELECT con.oid FROM pg_catalog.pg_constraint con WHERE con.contypid = %s::pg_catalog.oid))
                 OR (dep.classid = 'pg_catalog.pg_type'::pg_catalog.regclass AND dep.objid = %s::pg_catalog.oid))
               AND (op.oid >= 16384 OR p.oid >= 16384 OR n.nspname <> 'pg_catalog')
             LIMIT 1
            """,
            (toid, toid),
        ).fetchone()
        if bad_dom_op is not None:
            raise SpecError(
                f"{ctx}: domain {typnsp}.{typname} references non-builtin operator {bad_dom_op[1]}.{bad_dom_op[2]}"
            )
        # Walk ALL non-builtin pg_depend references from domain CHECK constraints and domain type/DEFAULT
        dep_rows = conn.execute(
            """
            SELECT DISTINCT rc.relname::pg_catalog.text AS ref_cls, dep.refobjid
              FROM pg_catalog.pg_depend dep
              JOIN pg_catalog.pg_class rc ON rc.oid = dep.refclassid
             WHERE ((dep.classid = 'pg_catalog.pg_constraint'::pg_catalog.regclass
                     AND dep.objid IN (SELECT con.oid FROM pg_catalog.pg_constraint con WHERE con.contypid = %s::pg_catalog.oid))
                 OR (dep.classid = 'pg_catalog.pg_type'::pg_catalog.regclass AND dep.objid = %s::pg_catalog.oid))
               AND dep.refobjid >= 16384
             ORDER BY 1, 2
            """,
            (toid, toid),
        ).fetchall()
        dep_type_fps: list[str] = []
        for ref_cls, ref_oid in dep_rows:
            ref_oid_int = int(ref_oid)
            if ref_cls == "pg_namespace":
                continue
            if ref_cls == "pg_type" and ref_oid_int in (int(toid), int(typbasetype)):
                continue
            if ref_cls == "pg_type":
                _, _, _, _, _, _, dfp = _validate_type_recursive(
                    conn, ref_oid_int, f"{ctx}(domain dep type)", set(seen), admitted_oids, admitted_names, admitted_fps
                )
                dep_type_fps.append(dfp)
            else:
                raise SpecError(
                    f"{ctx}: domain {typnsp}.{typname} references non-builtin {ref_cls} oid={ref_oid_int}"
                )
        dom_default, dom_def_tree = conn.execute(
            "SELECT pg_catalog.pg_get_expr(t.typdefaultbin, 0), t.typdefaultbin::pg_catalog.text "
            "FROM pg_catalog.pg_type t WHERE t.oid = %s::pg_catalog.oid",
            (toid,),
        ).fetchone()
        if dom_def_tree:
            _audit_expr_trees(
                conn, [dom_def_tree], f"{ctx}: domain {typnsp}.{typname} DEFAULT",
                allow_default_volatiles=True, allow_nextval=False,
            )
        dom_con_rows = conn.execute(
            "SELECT con.conname::pg_catalog.text, pg_catalog.pg_get_constraintdef(con.oid, true), "
            "con.conbin::pg_catalog.text "
            "FROM pg_catalog.pg_constraint con WHERE con.contypid = %s::pg_catalog.oid ORDER BY con.conname",
            (toid,),
        ).fetchall()
        dom_con_trees = [str(r[2]) for r in dom_con_rows if r[2] is not None]
        if dom_con_trees:
            _audit_expr_trees(
                conn, dom_con_trees, f"{ctx}: domain {typnsp}.{typname} CHECK",
                allow_default_volatiles=False,
            )
        dom_cons = [(r[0], r[1]) for r in dom_con_rows]
        _bt, _bty, _bo, _bi, _bl, base_typname, base_fp = _validate_type_recursive(
            conn, typbasetype, f"{ctx}(domain base)", set(seen), admitted_oids, admitted_names, admitted_fps
        )
        fp_parts.append(["domain", bool(typnotnull), base_fp, dom_default, dom_cons, sorted(dep_type_fps)])
    elif typtype == "c":
        if not typrelid:
            raise SpecError(f"{ctx}: composite type {typnsp}.{typname} has no backing relation")
        attrs = conn.execute(
            "SELECT a.attname::pg_catalog.text, a.atttypid, pg_catalog.format_type(a.atttypid, a.atttypmod) "
            "FROM pg_catalog.pg_attribute a "
            "WHERE a.attrelid = %s::pg_catalog.oid AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum",
            (typrelid,),
        ).fetchall()
        if not attrs:
            raise SpecError(f"{ctx}: composite type {typnsp}.{typname} has no attributes")
        attr_fps: list[list[str]] = []
        for aname, atid, afmt in attrs:
            _, _, _, _, _, _, afp = _validate_type_recursive(
                conn, atid, f"{ctx}.{aname}", set(seen), admitted_oids, admitted_names, admitted_fps
            )
            attr_fps.append([aname, afmt, afp])
        fp_parts.append(["composite", attr_fps])
    else:
        raise SpecError(f"{ctx}: unsupported typtype {typtype!r} on {typnsp}.{typname}")

    admitted_oids.add(int(toid))
    type_fp = hashlib.sha256(json.dumps(fp_parts, separators=(",", ":")).encode("utf-8")).hexdigest()[:24]
    if admitted_names is not None and int(toid) >= 16384:
        admitted_names.add((str(typnsp), str(typname)))
    if admitted_fps is not None and int(toid) >= 16384:
        admitted_fps[(str(typnsp), str(typname))] = type_fp
    return typname, typtype, po_name, pi_name, int(typlen), base_typname, type_fp


def _toposort_phantom_tables(
    tables_by_key: dict[str, PhantomTableSpec],
    edges: dict[str, set[str]],  # child_tkey -> set of parent_tkeys (excluding self)
) -> tuple[list[str], dict[str, int]]:
    """Deterministic Kahn topological sort (parents before children; ties broken lexicographically)."""
    in_deg = {k: len(edges.get(k, set())) for k in tables_by_key}
    children: dict[str, list[str]] = {k: [] for k in tables_by_key}
    for child, parents in edges.items():
        for parent in parents:
            children[parent].append(child)
    ready = sorted(k for k, d in in_deg.items() if d == 0)
    order: list[str] = []
    while ready:
        cur = ready.pop(0)
        order.append(cur)
        for ch in sorted(children[cur]):
            in_deg[ch] -= 1
            if in_deg[ch] == 0:
                ready.append(ch)
                ready.sort()
    if len(order) != len(tables_by_key):
        stuck = sorted(set(tables_by_key) - set(order))
        raise SpecError(f"phantom.tables: non-deferrable foreign-key cycle among {stuck}")
    return order, {k: idx for idx, k in enumerate(order)}


_INTROSPECT_CANONICAL_GUCS: tuple[tuple[str, str], ...] = (
    ("search_path", "pg_catalog, pg_temp"),
    ("TimeZone", "UTC"),
    ("DateStyle", "ISO, YMD"),
    ("IntervalStyle", "postgres"),
    ("quote_all_identifiers", "off"),
    ("extra_float_digits", "3"),
    ("bytea_output", "hex"),
    ("lc_monetary", "C"),
    ("standard_conforming_strings", "on"),
)


def _audit_object_depends(
    conn: psycopg.Connection,
    class_regclass: str,
    obj_oids: list[int],
    ctx_label: str,
    *,
    admitted_type_oids: set[int],
    admitted_type_names: set[tuple[str, str]],
    admitted_type_fps: dict[tuple[str, str], str] | None = None,
    allowed_relids: set[int] | None = None,
    forbid_foreign_relations: bool = False,
    allow_sequences: bool = False,
    objsubid_zero_only: bool = False,
    exclude_type_oids: set[int] | None = None,
) -> None:
    """Closed `pg_depend` owner-code audit for table expressions/constraints/indexes/policies (Neon P1-1)."""
    if not obj_oids:
        return
    sub_clause = "AND dep.objsubid = 0" if objsubid_zero_only else ""
    bad_fn = conn.execute(
        f"""
        SELECT n.nspname::pg_catalog.text, p.proname::pg_catalog.text
          FROM pg_catalog.pg_depend dep
          JOIN pg_catalog.pg_proc p
            ON dep.refclassid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND dep.refobjid = p.oid
          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
         WHERE dep.classid = %s::pg_catalog.regclass
           AND dep.objid = ANY (%s::pg_catalog.oid[])
           {sub_clause}
           AND (p.oid >= 16384 OR n.nspname <> 'pg_catalog')
         LIMIT 1
        """,
        (class_regclass, obj_oids),
    ).fetchone()
    if bad_fn is not None:
        raise SpecError(f"{ctx_label}: references non-builtin function {bad_fn[0]}.{bad_fn[1]}")

    bad_op = conn.execute(
        f"""
        SELECT n.nspname::pg_catalog.text, op.oprname::pg_catalog.text
          FROM pg_catalog.pg_depend dep
          JOIN pg_catalog.pg_operator op
            ON dep.refclassid = 'pg_catalog.pg_operator'::pg_catalog.regclass AND dep.refobjid = op.oid
          JOIN pg_catalog.pg_proc p ON p.oid = op.oprcode
          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
         WHERE dep.classid = %s::pg_catalog.regclass
           AND dep.objid = ANY (%s::pg_catalog.oid[])
           {sub_clause}
           AND (op.oid >= 16384 OR p.oid >= 16384 OR n.nspname <> 'pg_catalog')
         LIMIT 1
        """,
        (class_regclass, obj_oids),
    ).fetchone()
    if bad_op is not None:
        raise SpecError(f"{ctx_label}: references non-builtin operator {bad_op[0]}.{bad_op[1]}")

    bad_cast = conn.execute(
        f"""
        SELECT ca.oid::pg_catalog.int8
          FROM pg_catalog.pg_depend dep
          JOIN pg_catalog.pg_cast ca
            ON dep.refclassid = 'pg_catalog.pg_cast'::pg_catalog.regclass AND dep.refobjid = ca.oid
          LEFT JOIN pg_catalog.pg_proc p ON p.oid = ca.castfunc
          LEFT JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
         WHERE dep.classid = %s::pg_catalog.regclass
           AND dep.objid = ANY (%s::pg_catalog.oid[])
           {sub_clause}
           AND (ca.oid >= 16384 OR (ca.castfunc <> 0 AND (p.oid >= 16384 OR n.nspname <> 'pg_catalog')))
         LIMIT 1
        """,
        (class_regclass, obj_oids),
    ).fetchone()
    if bad_cast is not None:
        raise SpecError(f"{ctx_label}: references non-builtin cast oid={bad_cast[0]}")

    bad_opc = conn.execute(
        f"""
        SELECT oc.opcname::pg_catalog.text
          FROM pg_catalog.pg_depend dep
          JOIN pg_catalog.pg_opclass oc
            ON dep.refclassid = 'pg_catalog.pg_opclass'::pg_catalog.regclass AND dep.refobjid = oc.oid
         WHERE dep.classid = %s::pg_catalog.regclass
           AND dep.objid = ANY (%s::pg_catalog.oid[])
           {sub_clause}
           AND (oc.oid >= 16384 OR NOT oc.opcdefault)
         LIMIT 1
        """,
        (class_regclass, obj_oids),
    ).fetchone()
    if bad_opc is not None:
        raise SpecError(f"{ctx_label}: references non-default/custom opclass {bad_opc[0]!r}")

    bad_coll = conn.execute(
        f"""
        SELECT n.nspname::pg_catalog.text, co.collname::pg_catalog.text
          FROM pg_catalog.pg_depend dep
          JOIN pg_catalog.pg_collation co
            ON dep.refclassid = 'pg_catalog.pg_collation'::pg_catalog.regclass AND dep.refobjid = co.oid
          JOIN pg_catalog.pg_namespace n ON n.oid = co.collnamespace
         WHERE dep.classid = %s::pg_catalog.regclass
           AND dep.objid = ANY (%s::pg_catalog.oid[])
           {sub_clause}
           AND (co.oid >= 16384 OR n.nspname <> 'pg_catalog')
         LIMIT 1
        """,
        (class_regclass, obj_oids),
    ).fetchone()
    if bad_coll is not None:
        raise SpecError(f"{ctx_label}: references non-builtin collation {bad_coll[0]}.{bad_coll[1]}")

    dep_types = conn.execute(
        f"""
        SELECT DISTINCT dep.refobjid::pg_catalog.int8
          FROM pg_catalog.pg_depend dep
         WHERE dep.classid = %s::pg_catalog.regclass
           AND dep.objid = ANY (%s::pg_catalog.oid[])
           {sub_clause}
           AND dep.refclassid = 'pg_catalog.pg_type'::pg_catalog.regclass
           AND dep.refobjid >= 16384
         ORDER BY 1
        """,
        (class_regclass, obj_oids),
    ).fetchall()
    excl_t = exclude_type_oids or set()
    for (t_oid,) in dep_types:
        if int(t_oid) in excl_t:
            continue
        _validate_type_recursive(
            conn, int(t_oid), ctx_label, set(), admitted_type_oids, admitted_type_names, admitted_type_fps
        )

    if forbid_foreign_relations:
        allowed = allowed_relids or set()
        rel_deps = conn.execute(
            f"""
            SELECT DISTINCT c.oid::pg_catalog.int8, n.nspname::pg_catalog.text,
                            c.relname::pg_catalog.text, c.relkind::pg_catalog.text
              FROM pg_catalog.pg_depend dep
              JOIN pg_catalog.pg_class c
                ON dep.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass AND dep.refobjid = c.oid
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE dep.classid = %s::pg_catalog.regclass
               AND dep.objid = ANY (%s::pg_catalog.oid[])
               {sub_clause}
             ORDER BY 1
            """,
            (class_regclass, obj_oids),
        ).fetchall()
        for r_oid, r_nsp, r_name, r_kind in rel_deps:
            if int(r_oid) in allowed:
                continue
            if allow_sequences and r_kind == "S":
                continue
            raise SpecError(
                f"{ctx_label}: references external relation {r_nsp}.{r_name} (relkind={r_kind!r})"
            )


def introspect_phantom_tables(
    conn: psycopg.Connection,
    spec: CageSpec,
    *,
    allow_existing_managed: bool = False,
    allow_pg15: bool = False,
) -> PhantomCatalog:
    """Introspect and strictly validate all `[phantom.tables.*]` against a live PostgreSQL 16+ (or 15 with `allow_pg15=True`) database."""
    if not spec.phantom_enabled or spec.phantom is None:
        raise SpecError("introspect_phantom_tables called on a spec without [phantom].enabled = true")
    # Sol P1-2: pin ALL formatting GUCs identically to v5_manifest so deparsed defaults/checks/policies/bounds
    # are 100% session-independent across both transactional and autocommit callers!
    is_local = not conn.autocommit
    prev_gucs: list[tuple[str, str]] = []
    for gname, gval in _INTROSPECT_CANONICAL_GUCS:
        prev_val = conn.execute("SELECT pg_catalog.current_setting(%s)", (gname,)).fetchone()[0]
        prev_gucs.append((gname, str(prev_val)))
        conn.execute("SELECT pg_catalog.set_config(%s, %s, %s)", (gname, gval, is_local))
    try:
        return _introspect_phantom_tables_inner(
            conn, spec, allow_existing_managed=allow_existing_managed, allow_pg15=allow_pg15
        )
    finally:
        for gname, prev_val in reversed(prev_gucs):
            try:
                conn.execute("SELECT pg_catalog.set_config(%s, %s, %s)", (gname, prev_val, is_local))
            except Exception:
                break


def _introspect_phantom_tables_inner(
    conn: psycopg.Connection,
    spec: CageSpec,
    *,
    allow_existing_managed: bool = False,
    allow_pg15: bool = False,
) -> PhantomCatalog:
    assert spec.phantom is not None
    ph = spec.phantom
    roles = V5RoleRegistry.from_spec(spec)
    ver_num = int(conn.execute("SELECT pg_catalog.current_setting('server_version_num')::pg_catalog.int4").fetchone()[0])
    min_ver = 150000 if allow_pg15 else 160000
    if ver_num < min_ver:
        if ver_num >= 150000:
            raise SpecError(
                f"[phantom] full split-custody requires PostgreSQL 16+ (server_version_num={ver_num}); "
                "pass allow_pg15=True / pg_major=15 for PostgreSQL 15 compatibility compilation"
            )
        raise SpecError(
            f"[phantom] requires PostgreSQL 16+ (or 15+ with allow_pg15=True); "
            f"found server_version_num={ver_num}"
        )
    raw_meta: dict[str, dict[str, Any]] = {}
    relid_to_tkey: dict[int, str] = {}
    admitted_type_oids: set[int] = set()
    admitted_type_names: set[tuple[str, str]] = set()
    admitted_type_fps: dict[tuple[str, str], str] = {}
    all_monitored_relids: list[int] = []

    for tkey, tbl in sorted(ph.tables.items()):
        ctx = f"phantom.tables.{tkey} ({tbl.schema}.{tbl.table})"
        rel_row = conn.execute(
            """
            SELECT c.oid, c.relkind::pg_catalog.text, c.relpersistence::pg_catalog.text,
                   pg_catalog.pg_get_userbyid(c.relowner)::pg_catalog.text,
                   c.relrowsecurity, c.relforcerowsecurity, c.relispartition
              FROM pg_catalog.pg_class c
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = %s AND c.relname = %s
            """,
            (tbl.schema, tbl.table),
        ).fetchone()
        if rel_row is None:
            raise SpecError(f"{ctx}: table does not exist")
        relid, relkind, relpers, owner_actual, rls_en, force_rls, is_part = rel_row
        if relkind not in ("r", "p"):
            raise SpecError(f"{ctx}: relkind {relkind!r} unsupported (expected ordinary or partitioned table)")
        if relpers != "p":
            raise SpecError(f"{ctx}: unlogged or temporary table (relpersistence={relpers!r}) is refused")
        if relkind == "p" and not tbl.allow_partitioned:
            raise SpecError(f"{ctx}: partitioned table requires allow_partitioned = true")
        if is_part:
            raise SpecError(f"{ctx}: cannot enroll a partition child directly; enroll the partitioned root")
        if owner_actual != tbl.owner:
            raise SpecError(f"{ctx}: owner is {owner_actual!r}, spec declares {tbl.owner!r}")
        if force_rls:
            raise SpecError(f"{ctx}: FORCE ROW LEVEL SECURITY is refused on phantom-protected tables")
        if tbl.tenant_column is not None and not rls_en:
            raise SpecError(f"{ctx}: column-tenancy phantom table requires ENABLE ROW LEVEL SECURITY")

        # Refuse non-partition inheritance parents or children
        bad_inh = conn.execute(
            """
            SELECT 1 FROM pg_catalog.pg_inherits i
              JOIN pg_catalog.pg_class p ON p.oid = i.inhparent
             WHERE (i.inhrelid = %s::pg_catalog.oid AND p.relkind <> 'p')
                OR (i.inhparent = %s::pg_catalog.oid AND %s <> 'p')
             LIMIT 1
            """,
            (relid, relid, relkind),
        ).fetchone()
        if bad_inh is not None:
            raise SpecError(f"{ctx}: non-partition table inheritance is refused")

        # Refuse rewrite rules
        rule = conn.execute(
            "SELECT rulename::pg_catalog.text FROM pg_catalog.pg_rewrite WHERE ev_class = %s::pg_catalog.oid LIMIT 1",
            (relid,),
        ).fetchone()
        if rule is not None:
            raise SpecError(f"{ctx}: rewrite rule {rule[0]!r} is refused on phantom-protected tables")

        # Enumerate partitions (if partitioned) & check leaf-partition invariants
        leaf_relids: list[int] = [int(relid)]
        leaf_relnames: list[tuple[str, str]] = []
        physical_leaf_relnames: list[tuple[str, str]] = []
        if relkind == "p":
            part_rows = conn.execute(
                """
                WITH RECURSIVE pt AS (
                  SELECT i.inhrelid AS oid FROM pg_catalog.pg_inherits i WHERE i.inhparent = %s::pg_catalog.oid
                  UNION ALL
                  SELECT i.inhrelid FROM pg_catalog.pg_inherits i JOIN pt ON i.inhparent = pt.oid
                )
                SELECT c.oid, n.nspname::pg_catalog.text, c.relname::pg_catalog.text,
                       c.relkind::pg_catalog.text, c.relpersistence::pg_catalog.text, c.relforcerowsecurity
                  FROM pt
                  JOIN pg_catalog.pg_class c ON c.oid = pt.oid
                  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 ORDER BY n.nspname, c.relname
                """,
                (relid,),
            ).fetchall()
            leaf_relids = [int(relid)]
            for p_oid, p_nsp, p_name, p_kind, p_pers, p_force_rls in part_rows:
                if p_kind not in ("r", "p"):
                    raise SpecError(f"{ctx}: unsupported partition {p_nsp}.{p_name} relkind={p_kind!r} (foreign partitions refused)")
                if p_pers != "p":
                    raise SpecError(f"{ctx}: unlogged partition {p_nsp}.{p_name} is refused")
                if p_force_rls:
                    raise SpecError(f"{ctx}: partition {p_nsp}.{p_name} has FORCE ROW LEVEL SECURITY")
                p_rule = conn.execute(
                    "SELECT rulename::pg_catalog.text FROM pg_catalog.pg_rewrite WHERE ev_class = %s::pg_catalog.oid LIMIT 1",
                    (p_oid,),
                ).fetchone()
                if p_rule is not None:
                    raise SpecError(f"{ctx}: partition {p_nsp}.{p_name} has rewrite rule {p_rule[0]!r}")
                # Sol P0-01: Refuse pre-existing PUBLIC table/column grants on partition descendants (unprotected direct path!)
                pub_leaf_acl = conn.execute(
                    """
                    SELECT 1
                      FROM pg_catalog.pg_class c
                     WHERE c.oid = %s::pg_catalog.oid
                       AND c.relacl IS NOT NULL
                       AND EXISTS (
                         SELECT 1 FROM pg_catalog.aclexplode(c.relacl) a
                          WHERE a.grantee = 0::pg_catalog.oid
                       )
                    UNION ALL
                    SELECT 1
                      FROM pg_catalog.pg_attribute att
                     WHERE att.attrelid = %s::pg_catalog.oid AND att.attnum > 0 AND NOT att.attisdropped
                       AND att.attacl IS NOT NULL
                       AND EXISTS (
                         SELECT 1 FROM pg_catalog.aclexplode(att.attacl) a
                          WHERE a.grantee = 0::pg_catalog.oid
                       )
                     LIMIT 1
                    """,
                    (p_oid, p_oid),
                ).fetchone()
                if pub_leaf_acl is not None:
                    raise SpecError(
                        f"{ctx}: partition {p_nsp}.{p_name} grants table or column privileges to PUBLIC "
                        "(revoke PUBLIC privileges on partition descendants before installing)"
                    )
                leaf_relids.append(int(p_oid))
                leaf_relnames.append((p_nsp, p_name))
                if p_kind == "r":
                    physical_leaf_relnames.append((p_nsp, p_name))
                # Refuse independent local FKs on leaf partitions (Stage 1C Addendum #5)
                leaf_fk = conn.execute(
                    "SELECT conname::pg_catalog.text FROM pg_catalog.pg_constraint "
                    "WHERE conrelid = %s::pg_catalog.oid AND contype = 'f' AND conislocal LIMIT 1",
                    (p_oid,),
                ).fetchone()
                if leaf_fk is not None:
                    raise SpecError(f"{ctx}: leaf partition {p_nsp}.{p_name} has local FK {leaf_fk[0]!r}")
                # Sol P1-05: Refuse independent local UNIQUE / EXCLUDE constraints on partition descendants
                # (deferrable local partition constraints cannot be checked by root-scoped SET CONSTRAINTS probes).
                leaf_con = conn.execute(
                    "SELECT conname::pg_catalog.text, contype::pg_catalog.text FROM pg_catalog.pg_constraint "
                    "WHERE conrelid = %s::pg_catalog.oid AND contype IN ('u', 'x') AND conislocal LIMIT 1",
                    (p_oid,),
                ).fetchone()
                if leaf_con is not None:
                    raise SpecError(
                        f"{ctx}: partition {p_nsp}.{p_name} has independent local "
                        f"{'UNIQUE' if leaf_con[1] == 'u' else 'EXCLUDE'} constraint {leaf_con[0]!r} "
                        "(define constraints on the partitioned root)"
                    )
                # Refuse user triggers on partition children (excluding cloned root triggers)
                leaf_tg = conn.execute(
                    "SELECT tgname::pg_catalog.text FROM pg_catalog.pg_trigger "
                    "WHERE tgrelid = %s::pg_catalog.oid AND NOT tgisinternal AND tgparentid = 0 LIMIT 1",
                    (p_oid,),
                ).fetchone()
                if leaf_tg is not None:
                    raise SpecError(f"{ctx}: partition {p_nsp}.{p_name} has independent user trigger {leaf_tg[0]!r}")
        all_monitored_relids.extend(leaf_relids)

        # Neon P2-4b: Refuse pre-existing PUBLIC table/column grants on root relation too!
        pub_root_acl = conn.execute(
            """
            SELECT 1
              FROM pg_catalog.pg_class c
             WHERE c.oid = %s::pg_catalog.oid
               AND c.relacl IS NOT NULL
               AND EXISTS (
                 SELECT 1 FROM pg_catalog.aclexplode(c.relacl) a
                  WHERE a.grantee = 0::pg_catalog.oid
               )
            UNION ALL
            SELECT 1
              FROM pg_catalog.pg_attribute att
             WHERE att.attrelid = %s::pg_catalog.oid AND att.attnum > 0 AND NOT att.attisdropped
               AND att.attacl IS NOT NULL
               AND EXISTS (
                 SELECT 1 FROM pg_catalog.aclexplode(att.attacl) a
                  WHERE a.grantee = 0::pg_catalog.oid
               )
             LIMIT 1
            """,
            (relid, relid),
        ).fetchone()
        if pub_root_acl is not None:
            raise SpecError(
                f"{ctx}: table grants table or column privileges to PUBLIC "
                "(revoke PUBLIC privileges before installing)"
            )

        # Neon P0-1: Refuse ANY user-defined pg_cast sourcing or targeting any table/partition composite rowtype!
        bad_rowtype_cast = conn.execute(
            """
            SELECT c.oid, s.typname::pg_catalog.text, t.typname::pg_catalog.text
              FROM pg_catalog.pg_class cl
              JOIN pg_catalog.pg_cast c
                ON c.oid >= 16384 AND (c.castsource = cl.reltype OR c.casttarget = cl.reltype)
              JOIN pg_catalog.pg_type s ON s.oid = c.castsource
              JOIN pg_catalog.pg_type t ON t.oid = c.casttarget
             WHERE cl.oid = ANY (%s::pg_catalog.oid[])
             LIMIT 1
            """,
            (leaf_relids,),
        ).fetchone()
        if bad_rowtype_cast is not None:
            raise SpecError(
                f"{ctx}: custom pg_cast ({bad_rowtype_cast[1]} -> {bad_rowtype_cast[2]}) on table rowtype is forbidden"
            )

        # Validate PRIMARY KEY constraint matches tbl.key_columns in exact order, immediate, default btree opclass
        pk_row = conn.execute(
            """
            SELECT con.conname::pg_catalog.text, con.convalidated, con.condeferrable, con.conindid,
                   ARRAY(
                     SELECT a.attname::pg_catalog.text
                       FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                       JOIN pg_catalog.pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
                      ORDER BY k.ord
                   )
              FROM pg_catalog.pg_constraint con
             WHERE con.conrelid = %s::pg_catalog.oid AND con.contype = 'p'
            """,
            (relid,),
        ).fetchone()
        if pk_row is None:
            raise SpecError(f"{ctx}: table must have an explicit PRIMARY KEY")
        pk_conname, pk_valid, pk_deferrable, pk_indid, pk_actual = pk_row
        if not pk_valid:
            raise SpecError(f"{ctx}: PRIMARY KEY {pk_conname!r} is not validated")
        if pk_deferrable:
            raise SpecError(f"{ctx}: DEFERRABLE PRIMARY KEY {pk_conname!r} is unsupported (ON CONFLICT arbiter requires immediate PK)")
        if tuple(pk_actual) != tbl.key_columns:
            raise SpecError(f"{ctx}: PRIMARY KEY columns {tuple(pk_actual)!r} != spec pk {tbl.key_columns!r}")
        if pk_indid:
            bad_opc = conn.execute(
                """
                SELECT oc.opcname::pg_catalog.text
                  FROM pg_catalog.pg_index ix,
                       LATERAL pg_catalog.unnest(ix.indclass::pg_catalog.oid[]) WITH ORDINALITY AS c(opcoid, ord)
                  JOIN pg_catalog.pg_opclass oc ON oc.oid = c.opcoid
                 WHERE ix.indexrelid = %s::pg_catalog.oid
                   AND c.ord <= ix.indnkeyatts
                   AND (NOT oc.opcdefault OR oc.oid >= 16384)
                 LIMIT 1
                """,
                (pk_indid,),
            ).fetchone()
            if bad_opc is not None:
                raise SpecError(f"{ctx}: PRIMARY KEY uses non-default/custom opclass {bad_opc[0]!r}")

        # If allow_pk_update is enabled, refuse NOT DEFERRABLE non-PK unique indexes on root AND all partition leaves!
        if tbl.allow_pk_update:
            imm_uniq = conn.execute(
                """
                SELECT ic.relname::pg_catalog.text
                  FROM pg_catalog.pg_index ix
                  JOIN pg_catalog.pg_class ic ON ic.oid = ix.indexrelid
                  LEFT JOIN pg_catalog.pg_constraint con
                    ON con.conindid = ix.indexrelid AND con.contype IN ('u', 'p', 'x')
                 WHERE ix.indrelid = ANY (%s::pg_catalog.oid[])
                   AND ix.indisunique
                   AND NOT ix.indisprimary
                   AND (con.oid IS NULL OR NOT con.condeferrable)
                 LIMIT 1
                """,
                (leaf_relids,),
            ).fetchone()
            if imm_uniq is not None:
                raise SpecError(
                    f"{ctx}: allow_pk_update = true is unsupported with NOT DEFERRABLE unique index {imm_uniq[0]!r}"
                )

        # Validate user triggers (Stage 1C Addendum #5: exempt ONLY the exact 5 compiled trigger names!)
        expected_ph_trigs = {
            _ph_trig_name(tkey, "pre"),
            _ph_trig_name(tkey, "ins"),
            _ph_trig_name(tkey, "upd"),
            _ph_trig_name(tkey, "del"),
            _ph_trig_name(tkey, "trn"),
        }
        tg_rows = conn.execute(
            """
            SELECT t.oid, t.tgname::pg_catalog.text, t.tgtype, t.tgdeferrable, t.tgenabled::pg_catalog.text,
                   pg_catalog.pg_get_triggerdef(t.oid, true),
                   p.oid::pg_catalog.int8,
                   p.oid::pg_catalog.regprocedure::pg_catalog.text,
                   l.lanname::pg_catalog.text,
                   pg_catalog.pg_get_userbyid(p.proowner)::pg_catalog.text,
                   p.prosecdef,
                   p.provolatile::pg_catalog.text,
                   p.proconfig,
                   p.prosrc,
                   p.probin
              FROM pg_catalog.pg_trigger t
              JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
              JOIN pg_catalog.pg_language l ON l.oid = p.prolang
             WHERE t.tgrelid = %s::pg_catalog.oid AND NOT t.tgisinternal
             ORDER BY t.tgname
            """,
            (relid,),
        ).fetchall()
        allow_trigger_hashes: dict[str, str] = {}
        for (
            tg_oid, tgname, tgtype, tgdef, tgen, tgsrc,
            tg_proc_oid, proc_sig, proc_lang, proc_owner, proc_secdef, proc_vol, proc_cfg, proc_src, proc_bin,
        ) in tg_rows:
            if tgname in expected_ph_trigs:
                if not allow_existing_managed:
                    raise SpecError(
                        f"{ctx}: pre-existing trigger {tgname!r} collides with pgcage managed trigger name"
                    )
                continue
            if tgname not in tbl.allow_triggers:
                raise SpecError(f"{ctx}: unallowlisted user trigger {tgname!r} (declare in allow_triggers if BEFORE)")
            if tgdef:
                raise SpecError(f"{ctx}: deferrable trigger {tgname!r} is refused")
            is_row = bool(tgtype & 1)
            is_before = bool(tgtype & 2)
            if not (is_row and is_before):
                raise SpecError(f"{ctx}: trigger {tgname!r} must be a BEFORE FOR EACH ROW trigger in V1")
            if proc_secdef:
                raise SpecError(
                    f"{ctx}: allowlisted trigger {tgname!r} uses SECURITY DEFINER function {proc_sig} (refused in V1)"
                )
            if proc_lang not in ("plpgsql", "sql"):
                raise SpecError(
                    f"{ctx}: allowlisted trigger {tgname!r} uses unsupported language {proc_lang!r} (only plpgsql/sql admitted in V1)"
                )
            # Opus P1-2 / P2-5: Refuse allowlisted triggers that call unpinned user-defined functions,
            # dynamic SQL (EXECUTE), or DDL/DCL/role-switch statements inside the replay definer role!
            bad_tg_dep = conn.execute(
                """
                SELECT dep.refclassid::pg_catalog.regclass::pg_catalog.text, dep.refobjid::pg_catalog.int8
                  FROM pg_catalog.pg_depend dep
                 WHERE dep.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass
                   AND dep.objid = %s::pg_catalog.oid
                   AND dep.refclassid IN (
                     'pg_catalog.pg_proc'::pg_catalog.regclass,
                     'pg_catalog.pg_operator'::pg_catalog.regclass,
                     'pg_catalog.pg_cast'::pg_catalog.regclass
                   )
                   AND dep.refobjid >= 16384::pg_catalog.oid
                 LIMIT 1
                """,
                (int(tg_proc_oid),),
            ).fetchone()
            if bad_tg_dep is not None:
                raise SpecError(
                    f"{ctx}: allowlisted trigger {tgname!r} depends on non-builtin {bad_tg_dep[0]} oid={bad_tg_dep[1]}"
                )
            _audit_allow_trigger_body(conn, str(proc_src or ""), f"{ctx}: allowlisted trigger {tgname!r}")
            leaf_states: list[list[str]] = []
            if relkind == "p" and len(leaf_relids) > 1:
                # Sol P1-7: walk tgparentid recursively so nested sub-partition clones (root -> mid -> leaf) are
                # verified for presence and matching tgenabled across EVERY protected descendant!
                clones = conn.execute(
                    """
                    WITH RECURSIVE tg_chain AS (
                      SELECT t.oid, t.tgrelid, t.tgenabled::pg_catalog.text AS tgenabled, t.tgfoid
                        FROM pg_catalog.pg_trigger t
                       WHERE t.oid = %s::pg_catalog.oid
                      UNION ALL
                      SELECT ct.oid, ct.tgrelid, ct.tgenabled::pg_catalog.text AS tgenabled, ct.tgfoid
                        FROM pg_catalog.pg_trigger ct
                        JOIN tg_chain p ON ct.tgparentid = p.oid
                       WHERE NOT ct.tgisinternal
                    )
                    SELECT n.nspname::pg_catalog.text, c.relname::pg_catalog.text,
                           tc.tgenabled, tc.tgrelid::pg_catalog.int8
                      FROM tg_chain tc
                      JOIN pg_catalog.pg_class c ON c.oid = tc.tgrelid
                      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                     WHERE tc.tgrelid = ANY (%s::pg_catalog.oid[])
                       AND tc.tgrelid <> %s::pg_catalog.oid
                     ORDER BY n.nspname, c.relname
                    """,
                    (tg_oid, leaf_relids, relid),
                ).fetchall()
                cloned_relids: set[int] = set()
                for lnsp, lname, ltgen, lrelid in clones:
                    cloned_relids.add(int(lrelid))
                    if ltgen != tgen:
                        raise SpecError(
                            f"{ctx}: cloned trigger {tgname!r} on partition {lnsp}.{lname} has tgenabled={ltgen!r} != root {tgen!r}"
                        )
                    leaf_states.append([lnsp, lname, ltgen])
                expected_desc = {int(o) for o in leaf_relids if int(o) != int(relid)}
                missing_clones = sorted(expected_desc - cloned_relids)
                if missing_clones:
                    raise SpecError(
                        f"{ctx}: allowlisted trigger {tgname!r} missing cloned trigger on partition descendant(s) {missing_clones}"
                    )
            allow_trigger_hashes[tgname] = compute_allow_trigger_hash(
                tgenabled=tgen,
                triggerdef=tgsrc,
                proc_sig=proc_sig,
                lang=proc_lang,
                owner=proc_owner,
                secdef=bool(proc_secdef),
                volatile=proc_vol,
                proconfig=proc_cfg,
                prosrc=proc_src,
                probin=proc_bin,
                leaf_states=leaf_states,
            )
        missing_tg = set(tbl.allow_triggers) - set(allow_trigger_hashes)
        if missing_tg:
            raise SpecError(f"{ctx}: allow_triggers {sorted(missing_tg)} not found on table")

        # Collect deferrable app constraints for phantom_preview_v1 / _ph_check_deferred_<tkey> probes
        def_cons = tuple(
            r[0]
            for r in conn.execute(
                "SELECT conname::pg_catalog.text FROM pg_catalog.pg_constraint "
                "WHERE conrelid = %s::pg_catalog.oid AND condeferrable ORDER BY conname",
                (relid,),
            ).fetchall()
        )
        # Neon P2-6: refuse cross-schema partition children on tables with deferrable constraints
        # so root-qualified SET CONSTRAINTS <schema>.<conname> IMMEDIATE is always exhaustive.
        if def_cons and any(pnsp != tbl.schema for pnsp, _pname in leaf_relnames):
            raise SpecError(
                f"{ctx}: cross-schema partition children are unsupported on tables with deferrable constraints {list(def_cons)}"
            )

        # Neon P1-1: Closed owner-code audit across ALL constraints (CHECK, EXCLUDE, FK, UNIQUE, PK),
        # ALL indexes (including expression/partial indexes & custom opclasses), ALL pg_attrdef (root + leaves),
        # ALL partition key expressions/opclasses, and ALL extended statistics expressions on leaf_relids!
        all_con_rows = conn.execute(
            """
            SELECT con.oid::pg_catalog.int8, con.conname::pg_catalog.text, con.contype::pg_catalog.text,
                   con.conbin::pg_catalog.text
              FROM pg_catalog.pg_constraint con
             WHERE con.conrelid = ANY (%s::pg_catalog.oid[])
             ORDER BY con.oid
            """,
            (leaf_relids,),
        ).fetchall()
        all_con_oids = [int(r[0]) for r in all_con_rows]
        _audit_object_depends(
            conn, "pg_catalog.pg_constraint", all_con_oids,
            f"{ctx}: table constraint",
            admitted_type_oids=admitted_type_oids,
            admitted_type_names=admitted_type_names,
            admitted_type_fps=admitted_type_fps,
        )
        _audit_expr_trees(
            conn, [str(r[3]) for r in all_con_rows if r[3] is not None],
            f"{ctx}: table constraint",
            allow_default_volatiles=False,
        )
        # Refuse non-builtin exclusion or FK equality operators directly on pg_constraint arrays
        bad_con_op = conn.execute(
            """
            SELECT con.conname::pg_catalog.text, n.nspname::pg_catalog.text, op.oprname::pg_catalog.text
              FROM pg_catalog.pg_constraint con,
                   LATERAL pg_catalog.unnest(
                     COALESCE(con.conexclop, ARRAY[]::pg_catalog.oid[])
                     || COALESCE(con.conpfeqop, ARRAY[]::pg_catalog.oid[])
                     || COALESCE(con.conppeqop, ARRAY[]::pg_catalog.oid[])
                     || COALESCE(con.conffeqop, ARRAY[]::pg_catalog.oid[])
                   ) AS u(opoid)
              JOIN pg_catalog.pg_operator op ON op.oid = u.opoid
              JOIN pg_catalog.pg_proc p ON p.oid = op.oprcode
              JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
             WHERE con.conrelid = ANY (%s::pg_catalog.oid[])
               AND (op.oid >= 16384 OR p.oid >= 16384 OR n.nspname <> 'pg_catalog')
             LIMIT 1
            """,
            (leaf_relids,),
        ).fetchone()
        if bad_con_op is not None:
            raise SpecError(
                f"{ctx}: constraint {bad_con_op[0]!r} uses non-builtin operator {bad_con_op[1]}.{bad_con_op[2]}"
            )

        # Sol P1-2: Pin normalized definitions & enforcement state for ALL constraints, indexes, and partition routing
        con_meta_rows = conn.execute(
            """
            SELECT n.nspname::pg_catalog.text, c.relname::pg_catalog.text,
                   con.conname::pg_catalog.text, con.contype::pg_catalog.text,
                   con.condeferrable, con.condeferred, con.convalidated,
                   con.confupdtype::pg_catalog.text, con.confdeltype::pg_catalog.text,
                   pg_catalog.pg_get_constraintdef(con.oid, true)
              FROM pg_catalog.pg_constraint con
              JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE con.conrelid = ANY (%s::pg_catalog.oid[])
             ORDER BY n.nspname, c.relname, con.conname, con.contype
            """,
            (leaf_relids,),
        ).fetchall()
        constraints_meta: list[dict[str, Any]] = [
            {
                "rel": f"{rn}.{rt}",
                "name": cn,
                "type": ct,
                "deferrable": bool(cdef),
                "deferred": bool(cdfd),
                "validated": bool(cval),
                "upd": cupd,
                "del": cdel,
                "def": ctxt,
            }
            for rn, rt, cn, ct, cdef, cdfd, cval, cupd, cdel, ctxt in con_meta_rows
        ]
        idx_meta_rows = conn.execute(
            """
            SELECT ix.indexrelid::pg_catalog.int8, rn.nspname::pg_catalog.text, rc.relname::pg_catalog.text,
                   ic.relname::pg_catalog.text, ix.indisunique, ix.indisprimary,
                   ix.indisvalid, ix.indisready, pg_catalog.pg_get_indexdef(ix.indexrelid),
                   ix.indexprs::pg_catalog.text, ix.indpred::pg_catalog.text
              FROM pg_catalog.pg_index ix
              JOIN pg_catalog.pg_class rc ON rc.oid = ix.indrelid
              JOIN pg_catalog.pg_namespace rn ON rn.oid = rc.relnamespace
              JOIN pg_catalog.pg_class ic ON ic.oid = ix.indexrelid
             WHERE ix.indrelid = ANY (%s::pg_catalog.oid[])
             ORDER BY rn.nspname, rc.relname, ic.relname
            """,
            (leaf_relids,),
        ).fetchall()
        all_idx_oids = [int(r[0]) for r in idx_meta_rows]
        if all_idx_oids:
            bad_idx_opc = conn.execute(
                """
                SELECT ic.relname::pg_catalog.text, oc.opcname::pg_catalog.text
                  FROM pg_catalog.pg_index ix
                  JOIN pg_catalog.pg_class ic ON ic.oid = ix.indexrelid,
                       LATERAL pg_catalog.unnest(ix.indclass::pg_catalog.oid[]) WITH ORDINALITY AS c(opcoid, ord)
                  JOIN pg_catalog.pg_opclass oc ON oc.oid = c.opcoid
                 WHERE ix.indexrelid = ANY (%s::pg_catalog.oid[])
                   AND c.ord <= ix.indnkeyatts
                   AND (NOT oc.opcdefault OR oc.oid >= 16384)
                 LIMIT 1
                """,
                (all_idx_oids,),
            ).fetchone()
            if bad_idx_opc is not None:
                raise SpecError(
                    f"{ctx}: index {bad_idx_opc[0]!r} uses non-default/custom opclass {bad_idx_opc[1]!r}"
                )
            _audit_object_depends(
                conn, "pg_catalog.pg_class", all_idx_oids,
                f"{ctx}: table index",
                admitted_type_oids=admitted_type_oids,
                admitted_type_names=admitted_type_names,
                admitted_type_fps=admitted_type_fps,
            )
            idx_trees = [str(t) for r in idx_meta_rows for t in (r[9], r[10]) if t is not None]
            if idx_trees:
                _audit_expr_trees(conn, idx_trees, f"{ctx}: table index", allow_default_volatiles=False)
        indexes_meta: tuple[dict[str, Any], ...] = tuple(
            {
                "rel": f"{rn}.{rt}",
                "name": iname,
                "unique": bool(iu),
                "primary": bool(ip),
                "valid": bool(iv),
                "ready": bool(ir),
                "def": idef,
            }
            for _ioid, rn, rt, iname, iu, ip, iv, ir, idef, _ie, _ipr in idx_meta_rows
        )
        # Sol P1-3 + Opus P2-3: Refuse NOT DEFERRABLE secondary unique index forms that cannot be modeled statically
        # (independent leaf-local unique indexes, expression unique indexes, partial unique indexes),
        # and model ALL admitted root NOT DEFERRABLE column-based unique indexes WITH exact indnullsnotdistinct!
        bad_leaf_uniq = conn.execute(
            """
            SELECT rn.nspname::pg_catalog.text, rc.relname::pg_catalog.text, ic.relname::pg_catalog.text
              FROM pg_catalog.pg_index ix
              JOIN pg_catalog.pg_class rc ON rc.oid = ix.indrelid
              JOIN pg_catalog.pg_namespace rn ON rn.oid = rc.relnamespace
              JOIN pg_catalog.pg_class ic ON ic.oid = ix.indexrelid
              LEFT JOIN pg_catalog.pg_constraint con
                ON con.conindid = ix.indexrelid AND con.contype IN ('u', 'p', 'x')
             WHERE ix.indrelid = ANY (%s::pg_catalog.oid[])
               AND ix.indrelid <> %s::pg_catalog.oid
               AND ix.indisunique
               AND NOT ix.indisprimary
               AND (con.oid IS NULL OR NOT con.condeferrable)
               AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_inherits inh WHERE inh.inhrelid = ix.indexrelid)
             LIMIT 1
            """,
            (leaf_relids, relid),
        ).fetchone()
        if bad_leaf_uniq is not None:
            raise SpecError(
                f"{ctx}: partition {bad_leaf_uniq[0]}.{bad_leaf_uniq[1]} has independent NOT DEFERRABLE "
                f"unique index {bad_leaf_uniq[2]!r} (define unique indexes on the partitioned root)"
            )
        bad_expr_part_uniq = conn.execute(
            """
            SELECT ic.relname::pg_catalog.text,
                   (ix.indexprs IS NOT NULL) AS has_expr,
                   (ix.indpred IS NOT NULL) AS has_pred
              FROM pg_catalog.pg_index ix
              JOIN pg_catalog.pg_class ic ON ic.oid = ix.indexrelid
              LEFT JOIN pg_catalog.pg_constraint con
                ON con.conindid = ix.indexrelid AND con.contype IN ('u', 'p', 'x')
             WHERE ix.indrelid = %s::pg_catalog.oid
               AND ix.indisunique
               AND NOT ix.indisprimary
               AND (con.oid IS NULL OR NOT con.condeferrable)
               AND (ix.indexprs IS NOT NULL OR ix.indpred IS NOT NULL)
             LIMIT 1
            """,
            (relid,),
        ).fetchone()
        if bad_expr_part_uniq is not None:
            kind = "expression" if bad_expr_part_uniq[1] else "partial"
            raise SpecError(
                f"{ctx}: NOT DEFERRABLE {kind} secondary unique index {bad_expr_part_uniq[0]!r} is unsupported in V1 "
                f"(use a plain column-based unique index or DEFERRABLE unique constraint)"
            )
        sec_uniq_rows = conn.execute(
            """
            SELECT ic.relname::pg_catalog.text,
                   COALESCE(ix.indnullsnotdistinct, false),
                   ix.indisvalid,
                   ix.indisready,
                   ARRAY(
                     SELECT a.attname::pg_catalog.text
                       FROM pg_catalog.unnest(ix.indkey::pg_catalog.int2[]) WITH ORDINALITY AS k(attnum, ord)
                       LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = ix.indrelid AND a.attnum = k.attnum
                      WHERE k.ord <= ix.indnkeyatts
                      ORDER BY k.ord
                   ),
                   ARRAY(
                     SELECT CASE
                              WHEN a.attnum IS NULL THEN 'expr'
                              WHEN t.typtype = 'e' THEN 'enum'
                              WHEN t.typtype = 'b' AND t.oid < 16384 AND tn.nspname = 'pg_catalog' THEN t.typname::pg_catalog.text
                              ELSE 'other:' || t.typname::pg_catalog.text
                            END
                       FROM pg_catalog.unnest(ix.indkey::pg_catalog.int2[]) WITH ORDINALITY AS k(attnum, ord)
                       LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = ix.indrelid AND a.attnum = k.attnum
                       LEFT JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
                       LEFT JOIN pg_catalog.pg_namespace tn ON tn.oid = t.typnamespace
                      WHERE k.ord <= ix.indnkeyatts
                      ORDER BY k.ord
                   ),
                   ARRAY(
                     SELECT CASE
                              WHEN c.colloid = 0 THEN true
                              ELSE (co.oid IS NOT NULL AND co.oid < 16384 AND cn.nspname = 'pg_catalog' AND co.collisdeterministic)
                            END
                       FROM pg_catalog.unnest(ix.indcollation::pg_catalog.oid[]) WITH ORDINALITY AS c(colloid, ord)
                       LEFT JOIN pg_catalog.pg_collation co ON co.oid = c.colloid
                       LEFT JOIN pg_catalog.pg_namespace cn ON cn.oid = co.collnamespace
                      WHERE c.ord <= ix.indnkeyatts
                      ORDER BY c.ord
                   ),
                   ARRAY(
                     SELECT COALESCE(a.attgenerated::pg_catalog.text, '')
                       FROM pg_catalog.unnest(ix.indkey::pg_catalog.int2[]) WITH ORDINALITY AS k(attnum, ord)
                       LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = ix.indrelid AND a.attnum = k.attnum
                      WHERE k.ord <= ix.indnkeyatts
                      ORDER BY k.ord
                   )
              FROM pg_catalog.pg_index ix
              JOIN pg_catalog.pg_class ic ON ic.oid = ix.indexrelid
              LEFT JOIN pg_catalog.pg_constraint con
                ON con.conindid = ix.indexrelid AND con.contype IN ('u', 'p', 'x')
             WHERE ix.indrelid = %s::pg_catalog.oid
               AND ix.indisunique
               AND NOT ix.indisprimary
               AND (ix.indisvalid OR ix.indisready)
               AND (con.oid IS NULL OR NOT con.condeferrable)
             ORDER BY ix.indexrelid
            """,
            (relid,),
        ).fetchall()
        sec_uniq_pairs: list[tuple[tuple[str, ...], bool]] = []
        for idx_nm, nnd, is_valid, is_ready, ucols, utypes, udet, ugen in sec_uniq_rows:
            if not is_valid and is_ready:
                raise SpecError(
                    f"{ctx}: invalid-but-ready NOT DEFERRABLE secondary unique index {idx_nm!r} is unsupported "
                    "(drop or REINDEX the invalid unique index before installing)"
                )
            if not ucols or any(c is None for c in ucols):
                raise SpecError(
                    f"{ctx}: NOT DEFERRABLE secondary unique index {idx_nm!r} has non-column key element"
                )
            for c_nm, c_ty, c_det, c_gen in zip(ucols, utypes or (), udet or (), ugen or (), strict=False):
                if c_gen:
                    raise SpecError(
                        f"{ctx}: NOT DEFERRABLE secondary unique index {idx_nm!r} references generated column "
                        f"{c_nm!r} (generated columns cannot be modeled statically; declare constraint DEFERRABLE instead)"
                    )
                if c_ty != "enum" and c_ty not in ALLOWED_PK_BASE_TYPES:
                    raise SpecError(
                        f"{ctx}: NOT DEFERRABLE secondary unique index {idx_nm!r} column {c_nm!r} uses "
                        f"non-deterministic-equality type {c_ty!r} (declare constraint DEFERRABLE instead)"
                    )
                if not c_det:
                    raise SpecError(
                        f"{ctx}: NOT DEFERRABLE secondary unique index {idx_nm!r} column {c_nm!r} uses "
                        f"non-deterministic or non-builtin collation (declare constraint DEFERRABLE instead)"
                    )
            pair = (tuple(str(c) for c in ucols), bool(nnd))
            if pair not in sec_uniq_pairs:
                sec_uniq_pairs.append(pair)
        sec_uniq_pairs.sort()
        nondef_sec_unique_cols = [p[0] for p in sec_uniq_pairs]
        nondef_sec_unique_nnd = [p[1] for p in sec_uniq_pairs]

        # Neon P1-1: audit extended statistics expressions (pg_statistic_ext) on leaf_relids
        stx_rows = conn.execute(
            "SELECT s.oid::pg_catalog.int8, s.stxexprs::pg_catalog.text FROM pg_catalog.pg_statistic_ext s "
            "WHERE s.stxrelid = ANY (%s::pg_catalog.oid[]) AND s.stxexprs IS NOT NULL ORDER BY s.oid",
            (leaf_relids,),
        ).fetchall()
        stx_oids = [int(r[0]) for r in stx_rows]
        _audit_object_depends(
            conn, "pg_catalog.pg_statistic_ext", stx_oids,
            f"{ctx}: extended statistics expression",
            admitted_type_oids=admitted_type_oids,
            admitted_type_names=admitted_type_names,
            admitted_type_fps=admitted_type_fps,
        )
        _audit_expr_trees(
            conn, [str(r[1]) for r in stx_rows if r[1] is not None],
            f"{ctx}: extended statistics expression",
            allow_default_volatiles=False,
        )

        # Sol P0-2 + Neon P1-1: pin immediate-parent identity & internal partition keys for EVERY partitioned node,
        # and audit ALL partition key opclasses, collations, and expressions across leaf_relids!
        part_meta_parts: list[str] = []
        if relkind == "p":
            part_node_rows = conn.execute(
                """
                SELECT c.oid::pg_catalog.int8, c.reltype::pg_catalog.int8,
                       n.nspname::pg_catalog.text, c.relname::pg_catalog.text
                  FROM pg_catalog.pg_class c
                  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 WHERE c.oid = ANY (%s::pg_catalog.oid[]) AND c.relkind = 'p'
                 ORDER BY n.nspname, c.relname
                """,
                (leaf_relids,),
            ).fetchall()
            part_node_oids = [int(r[0]) for r in part_node_rows]
            part_rowtypes = {int(r[1]) for r in part_node_rows}
            if part_node_oids:
                bad_part_opc = conn.execute(
                    """
                    SELECT n.nspname::pg_catalog.text, c.relname::pg_catalog.text, oc.opcname::pg_catalog.text
                      FROM pg_catalog.pg_partitioned_table pt
                      JOIN pg_catalog.pg_class c ON c.oid = pt.partrelid
                      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace,
                           LATERAL pg_catalog.unnest(pt.partclass::pg_catalog.oid[]) AS pc(opcoid)
                      JOIN pg_catalog.pg_opclass oc ON oc.oid = pc.opcoid
                     WHERE pt.partrelid = ANY (%s::pg_catalog.oid[])
                       AND (NOT oc.opcdefault OR oc.oid >= 16384)
                     LIMIT 1
                    """,
                    (part_node_oids,),
                ).fetchone()
                if bad_part_opc is not None:
                    raise SpecError(
                        f"{ctx}: partitioned table {bad_part_opc[0]}.{bad_part_opc[1]} uses non-default/custom "
                        f"partition opclass {bad_part_opc[2]!r}"
                    )
                bad_part_coll = conn.execute(
                    """
                    SELECT n.nspname::pg_catalog.text, c.relname::pg_catalog.text,
                           cn.nspname::pg_catalog.text, co.collname::pg_catalog.text
                      FROM pg_catalog.pg_partitioned_table pt
                      JOIN pg_catalog.pg_class c ON c.oid = pt.partrelid
                      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace,
                           LATERAL pg_catalog.unnest(pt.partcollation::pg_catalog.oid[]) AS pc(coid)
                      JOIN pg_catalog.pg_collation co ON co.oid = pc.coid
                      JOIN pg_catalog.pg_namespace cn ON cn.oid = co.collnamespace
                     WHERE pt.partrelid = ANY (%s::pg_catalog.oid[])
                       AND pc.coid <> 0
                       AND (co.oid >= 16384 OR cn.nspname <> 'pg_catalog')
                     LIMIT 1
                    """,
                    (part_node_oids,),
                ).fetchone()
                if bad_part_coll is not None:
                    raise SpecError(
                        f"{ctx}: partitioned table {bad_part_coll[0]}.{bad_part_coll[1]} uses non-builtin "
                        f"partition collation {bad_part_coll[2]}.{bad_part_coll[3]}"
                    )
                _audit_object_depends(
                    conn, "pg_catalog.pg_class", part_node_oids,
                    f"{ctx}: partition key expression",
                    admitted_type_oids=admitted_type_oids,
                    admitted_type_names=admitted_type_names,
                    admitted_type_fps=admitted_type_fps,
                    objsubid_zero_only=True,
                    exclude_type_oids=part_rowtypes,
                )
                part_expr_trees = [
                    str(r[0])
                    for r in conn.execute(
                        "SELECT pt.partexprs::pg_catalog.text FROM pg_catalog.pg_partitioned_table pt "
                        "WHERE pt.partrelid = ANY (%s::pg_catalog.oid[]) AND pt.partexprs IS NOT NULL",
                        (part_node_oids,),
                    ).fetchall()
                    if r[0] is not None
                ]
                if part_expr_trees:
                    _audit_expr_trees(
                        conn, part_expr_trees, f"{ctx}: partition key expression", allow_default_volatiles=False
                    )
            pkdef = conn.execute("SELECT pg_catalog.pg_get_partkeydef(%s::pg_catalog.oid)", (relid,)).fetchone()[0]
            part_meta_parts.append(f"KEY:{pkdef}")
            for p_oid, p_nsp, p_name, p_kind, par_nsp, par_name in conn.execute(
                """
                SELECT c.oid, n.nspname::pg_catalog.text, c.relname::pg_catalog.text,
                       c.relkind::pg_catalog.text,
                       pn.nspname::pg_catalog.text, pc.relname::pg_catalog.text
                  FROM pg_catalog.pg_class c
                  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                  JOIN pg_catalog.pg_inherits inh ON inh.inhrelid = c.oid
                  JOIN pg_catalog.pg_class pc ON pc.oid = inh.inhparent
                  JOIN pg_catalog.pg_namespace pn ON pn.oid = pc.relnamespace
                 WHERE c.oid = ANY (%s::pg_catalog.oid[]) AND c.oid <> %s::pg_catalog.oid
                 ORDER BY n.nspname, c.relname
                """,
                (leaf_relids, relid),
            ).fetchall():
                pb = conn.execute(
                    "SELECT pg_catalog.pg_get_expr(c.relpartbound, c.oid) FROM pg_catalog.pg_class c WHERE c.oid = %s::pg_catalog.oid",
                    (p_oid,),
                ).fetchone()[0]
                if p_kind == "p":
                    sub_pk = conn.execute(
                        "SELECT pg_catalog.pg_get_partkeydef(%s::pg_catalog.oid)", (p_oid,)
                    ).fetchone()[0]
                    part_meta_parts.append(f"NODE:{p_nsp}.{p_name}:p:{par_nsp}.{par_name}:{pb}:KEY={sub_pk}")
                else:
                    part_meta_parts.append(f"LEAF:{p_nsp}.{p_name}:{par_nsp}.{par_name}:{pb}")
        partition_meta = "|".join(part_meta_parts)

        # Sol P1-5 + Sol P1-6: Check pre-existing RLS policies colliding with managed names OR targeting
        # pre-created replay / phantom-login roles (e.g. under --external-roles), even if RLS is not yet enabled!
        expected_ph_pols = [
            roles.phantom_policy_name(tkey, "rep"),
            roles.phantom_policy_name(tkey, "perm"),
            roles.phantom_policy_name(tkey, "rest"),
        ]
        managed_pol_set = set(expected_ph_pols)
        if not allow_existing_managed:
            coll_pol = conn.execute(
                """
                SELECT p.polname::pg_catalog.text
                  FROM pg_catalog.pg_policy p
                 WHERE p.polrelid = %s::pg_catalog.oid
                   AND p.polname = ANY (%s::pg_catalog.name[])
                 LIMIT 1
                """,
                (relid, expected_ph_pols),
            ).fetchone()
            if coll_pol is not None:
                raise SpecError(
                    f"{ctx}: pre-existing RLS policy {coll_pol[0]!r} collides with pgcage managed policy name"
                )
        cage_pol_target_names = [roles.phantom_replay_role(tkey), *roles.phantom_login_roles]
        cage_pol_target_oids = [
            int(r[0])
            for r in conn.execute(
                "SELECT oid::pg_catalog.int8 FROM pg_catalog.pg_roles WHERE rolname = ANY (%s::pg_catalog.name[])",
                (cage_pol_target_names,),
            ).fetchall()
        ]
        if cage_pol_target_oids:
            bad_role_pol = conn.execute(
                """
                SELECT p.polname::pg_catalog.text
                  FROM pg_catalog.pg_policy p
                 WHERE p.polrelid = %s::pg_catalog.oid
                   AND p.polname <> ALL (%s::pg_catalog.name[])
                   AND p.polroles && %s::pg_catalog.oid[]
                 LIMIT 1
                """,
                (relid, list(managed_pol_set), cage_pol_target_oids),
            ).fetchone()
            if bad_role_pol is not None:
                raise SpecError(
                    f"{ctx}: pre-existing RLS policy {bad_role_pol[0]!r} targets a pgcage replay or phantom-login role"
                )

        # Opus P2-3 + Neon P1-1: validate & pin pre-existing PERMISSIVE TO PUBLIC RLS policies (if any)
        admitted_pub_pols: list[dict[str, Any]] = []
        pub_pol_rows = conn.execute(
            """
            SELECT p.oid, p.polname::pg_catalog.text, p.polcmd::pg_catalog.text, p.polpermissive,
                   pg_catalog.pg_get_expr(p.polqual, p.polrelid),
                   pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid),
                   p.polqual::pg_catalog.text,
                   p.polwithcheck::pg_catalog.text
              FROM pg_catalog.pg_policy p
             WHERE p.polrelid = %s::pg_catalog.oid
               AND (p.polroles = ARRAY[0::pg_catalog.oid] OR 0::pg_catalog.oid = ANY (p.polroles))
             ORDER BY p.polname
            """,
            (relid,),
        ).fetchall()
        for p_oid, pname, pcmd, pperm, pqual, pwc, pqual_tree, pwc_tree in pub_pol_rows:
            if not pperm:
                raise SpecError(
                    f"{ctx}: RESTRICTIVE TO PUBLIC RLS policy {pname!r} is refused (would restrict phantom replay role)"
                )
            _audit_object_depends(
                conn, "pg_catalog.pg_policy", [int(p_oid)],
                f"{ctx}: TO PUBLIC RLS policy {pname!r}",
                admitted_type_oids=admitted_type_oids,
                admitted_type_names=admitted_type_names,
                admitted_type_fps=admitted_type_fps,
                allowed_relids=set(leaf_relids),
                forbid_foreign_relations=True,
                allow_sequences=False,
            )
            _audit_expr_trees(
                conn, [t for t in (pqual_tree, pwc_tree) if t is not None],
                f"{ctx}: TO PUBLIC RLS policy {pname!r}",
                allow_default_volatiles=False,
            )
            if rls_en:
                admitted_pub_pols.append({
                    "name": pname,
                    "cmd": pcmd,
                    "qual": pqual,
                    "with_check": pwc,
                })

        # Neon P1-1 + Sol P0-2 + Neon P2-4: Audit ALL pg_attrdef (DEFAULT & GENERATED) across root AND ALL partition leaves,
        # and pin leaf-level generated expressions & default overrides into constraints_meta!
        all_attrdef_rows = conn.execute(
            """
            SELECT ad.oid::pg_catalog.int8, c.oid::pg_catalog.int8,
                   n.nspname::pg_catalog.text, c.relname::pg_catalog.text,
                   a.attname::pg_catalog.text, a.attgenerated::pg_catalog.text,
                   pg_catalog.pg_get_expr(ad.adbin, ad.adrelid),
                   ad.adbin::pg_catalog.text
              FROM pg_catalog.pg_attrdef ad
              JOIN pg_catalog.pg_attribute a ON a.attrelid = ad.adrelid AND a.attnum = ad.adnum
              JOIN pg_catalog.pg_class c ON c.oid = ad.adrelid
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE ad.adrelid = ANY (%s::pg_catalog.oid[])
               AND a.attnum > 0
               AND NOT a.attisdropped
             ORDER BY n.nspname, c.relname, a.attname
            """,
            (leaf_relids,),
        ).fetchall()
        allow_seq_defaults = (ph.side_effects.sequences != "reject") or ("insert" not in tbl.allow_ops)
        _audit_object_depends(
            conn, "pg_catalog.pg_attrdef", [int(r[0]) for r in all_attrdef_rows],
            f"{ctx}: column DEFAULT/GENERATED expression",
            admitted_type_oids=admitted_type_oids,
            admitted_type_names=admitted_type_names,
            admitted_type_fps=admitted_type_fps,
            allowed_relids=set(leaf_relids),
            forbid_foreign_relations=True,
            allow_sequences=allow_seq_defaults,
        )
        gen_trees = [str(r[7]) for r in all_attrdef_rows if r[5] in ("s", "v") and r[7] is not None]
        def_trees = [str(r[7]) for r in all_attrdef_rows if r[5] not in ("s", "v") and r[7] is not None]
        if gen_trees:
            _audit_expr_trees(
                conn, gen_trees, f"{ctx}: column GENERATED expression", allow_default_volatiles=False
            )
        if def_trees:
            _audit_expr_trees(
                conn, def_trees, f"{ctx}: column DEFAULT expression",
                allow_default_volatiles=True, allow_nextval=allow_seq_defaults,
            )
        for _ad_oid, ad_relid, ad_nsp, ad_rel, ad_col, ad_gen, ad_expr, _ad_tree in all_attrdef_rows:
            if int(ad_relid) != int(relid):
                constraints_meta.append({
                    "rel": f"{ad_nsp}.{ad_rel}",
                    "name": (f"__generated__:{ad_col}" if ad_gen in ("s", "v") else f"__leaf_default__:{ad_col}"),
                    "type": (f"gen_{ad_gen}" if ad_gen in ("s", "v") else "leaf_def"),
                    "deferrable": False,
                    "deferred": False,
                    "validated": True,
                    "upd": "",
                    "del": "",
                    "def": str(ad_expr or ""),
                })

        # Introspect all live columns (pure pg_catalog queries: no USAGE required on app schema!)
        att_rows = conn.execute(
            """
            SELECT a.attnum, a.attname::pg_catalog.text, a.atttypid,
                   pg_catalog.format_type(a.atttypid, a.atttypmod),
                   a.attnotnull, a.attidentity::pg_catalog.text, a.attgenerated::pg_catalog.text, a.atthasdef,
                   pg_catalog.pg_get_expr(ad.adbin, ad.adrelid),
                   a.attcollation, co.oid, co.collisdeterministic, cn.nspname::pg_catalog.text,
                   co.collname::pg_catalog.text,
                   (SELECT ARRAY[sn.nspname::pg_catalog.text, sc.relname::pg_catalog.text]
                      FROM pg_catalog.pg_depend sd
                      JOIN pg_catalog.pg_class sc ON sc.oid = sd.objid AND sc.relkind = 'S'
                      JOIN pg_catalog.pg_namespace sn ON sn.oid = sc.relnamespace
                     WHERE sd.classid = 'pg_catalog.pg_class'::pg_catalog.regclass
                       AND sd.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass
                       AND sd.refobjid = a.attrelid
                       AND sd.refobjsubid = a.attnum
                       AND sd.deptype IN ('a', 'i')
                     ORDER BY sc.oid LIMIT 1)
              FROM pg_catalog.pg_attribute a
              LEFT JOIN pg_catalog.pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
              LEFT JOIN pg_catalog.pg_collation co ON co.oid = a.attcollation
              LEFT JOIN pg_catalog.pg_namespace cn ON cn.oid = co.collnamespace
             WHERE a.attrelid = %s::pg_catalog.oid AND a.attnum > 0 AND NOT a.attisdropped
             ORDER BY a.attnum
            """,
            (relid,),
        ).fetchall()
        col_list: list[PhantomColumnCatalog] = []
        excluded_gen: list[str] = []
        seen_cols: set[str] = set()
        for (
            attnum, cname, atttypid, fmt_type, attnotnull, attident, attgen, atthasdef,
            def_expr, attcoll, co_oid, co_det, co_nsp, co_name, ser_seq,
        ) in att_rows:
            seen_cols.add(cname)
            if attgen in ("s", "v"):
                if cname in tbl.key_columns or cname == tbl.tenant_column:
                    raise SpecError(f"{ctx}.{cname}: generated column cannot be a PK or tenant column")
                if tbl.writable and cname in tbl.writable:
                    raise SpecError(f"{ctx}.{cname}: generated column cannot be listed in writable")
                # Neon P2-4a: recursively validate generated column type too (no custom casts/types/domains escaping!)
                _validate_type_recursive(
                    conn, atttypid, f"{ctx}.{cname}", set(), admitted_type_oids, admitted_type_names, admitted_type_fps
                )
                excluded_gen.append(cname)
                constraints_meta.append({
                    "rel": f"{tbl.schema}.{tbl.table}",
                    "name": f"__generated__:{cname}",
                    "type": f"gen_{attgen}",
                    "deferrable": False,
                    "deferred": False,
                    "validated": True,
                    "upd": "",
                    "del": "",
                    "def": str(def_expr or ""),
                })
                continue

            typname, typtype, typout, typin, typlen, base_typname, type_fp = _validate_type_recursive(
                conn, atttypid, f"{ctx}.{cname}", set(), admitted_type_oids, admitted_type_names, admitted_type_fps
            )
            is_pk = cname in tbl.key_columns
            is_tenant = cname == tbl.tenant_column
            is_volatile = cname in tbl.volatile
            mask = tbl.masks.get(cname, "plain")
            if mask == "year" and base_typname not in ("date", "timestamp", "timestamptz"):
                raise SpecError(
                    f"{ctx}.{cname}: mask = 'year' is only supported on date/timestamp/timestamptz columns "
                    f"(got {base_typname!r})"
                )
            readable = mask == "plain"
            if tbl.writable is not None:
                is_writable = cname in tbl.writable
            else:
                # Default: all readable non-volatile columns are writable; masked PII columns are NEVER writable in V1
                is_writable = readable and not is_volatile

            if not readable and is_writable:
                raise SpecError(
                    f"{ctx}.{cname}: masked/unreadable column cannot be writable in V1"
                )

            if is_pk or is_tenant:
                if typtype == "b" and typname not in ALLOWED_PK_BASE_TYPES:
                    raise SpecError(f"{ctx}.{cname}: PK/tenant type {typname!r} is not deterministic-PK safe")
                if typtype not in ("b", "e"):
                    raise SpecError(f"{ctx}.{cname}: PK/tenant must be an admitted base type or native enum")
                if attcoll != 0 and (co_oid is None or co_oid >= 16384 or co_nsp != "pg_catalog" or not co_det):
                    raise SpecError(f"{ctx}.{cname}: PK/tenant column must use a deterministic built-in collation")
                if not attnotnull:
                    raise SpecError(f"{ctx}.{cname}: PK/tenant column must be NOT NULL")
                if not readable:
                    raise SpecError(f"{ctx}.{cname}: PK/tenant column must have mask = 'plain'")
            if is_tenant:
                allowed_t_types = _TENANT_BASE_TYPES_BY_SPEC.get(spec.tenant_type, frozenset())
                if typtype != "b" or typname not in allowed_t_types:
                    raise SpecError(
                        f"{ctx}.{cname}: tenant column type {typname!r} does not match [cage].tenant_type={spec.tenant_type!r}"
                    )

            is_bit = base_typname in _BIT_LEN_TYPES
            if typlen > 0:
                size_kind = "fixed"
            elif typtype in ("b", "d") and base_typname in _OCTET_LEN_TYPES:
                # octet_length() reads the varlena/TOAST header without detoasting (for both base & domain types).
                size_kind = "octet"
            else:
                # bit/varbit use pg_column_size (NOT bit_length, which detoasts varbit.c!) along with json/arrays/composites.
                size_kind = "column_size"

            owned_seq: tuple[str, str] | None = (
                (str(ser_seq[0]), str(ser_seq[1])) if isinstance(ser_seq, list) and len(ser_seq) == 2 else None
            )
            if ph.side_effects.sequences == "reject" and "insert" in tbl.allow_ops and owned_seq is not None:
                raise SpecError(
                    f"{ctx}.{cname}: owned sequence {owned_seq[0]}.{owned_seq[1]} is refused when "
                    f"[phantom.side_effects].sequences = 'reject' and insert is enabled "
                    f"(identity/serial defaults advance sequences non-transactionally)"
                )

            col_collation = (
                str(co_name)
                if (attcoll != 0 and co_name and str(co_name) != "default" and co_nsp == "pg_catalog")
                else None
            )

            col_list.append(
                PhantomColumnCatalog(
                    name=cname,
                    attnum=int(attnum),
                    type_oid=int(atttypid),
                    typname=typname,
                    format_type=fmt_type,
                    typoutput=typout,
                    typinput=typin,
                    typtype=typtype,
                    typlen=typlen,
                    not_null=bool(attnotnull),
                    identity=attident or "",
                    generated=attgen or "",
                    has_default=bool(atthasdef),
                    is_pk=is_pk,
                    is_tenant=is_tenant,
                    is_volatile=is_volatile,
                    is_writable=is_writable,
                    mask=mask,
                    is_readable_by_phantom=readable,
                    size_expr_kind=size_kind,
                    is_bytea=(base_typname == "bytea"),
                    is_json_kind=(base_typname if base_typname in _JSON_RAW_TYPES else ""),
                    owned_sequence=owned_seq,
                    type_fingerprint=type_fp,
                    collation=col_collation,
                    is_bit=is_bit,
                    default_expr=(str(def_expr) if def_expr is not None else None),
                )
            )

        # Verify all spec-referenced columns actually exist
        for c in (*tbl.key_columns, *tbl.volatile, *(tbl.writable or ()), *tbl.masks.keys()):
            if c not in seen_cols:
                raise SpecError(f"{ctx}: column {c!r} does not exist on table")
        if tbl.tenant_column is not None and tbl.tenant_column not in seen_cols:
            raise SpecError(f"{ctx}: tenant column {tbl.tenant_column!r} does not exist on table")

        relid_to_tkey[int(relid)] = tkey
        raw_meta[tkey] = {
            "tbl": tbl,
            "relid": int(relid),
            "relkind": relkind,
            "pk_constraint": pk_conname,
            "rls_enabled": bool(rls_en),
            "leaf_relids": tuple(leaf_relids),
            "leaf_relnames": tuple(leaf_relnames),
            "physical_leaf_relnames": tuple(physical_leaf_relnames),
            "columns": tuple(col_list),
            "excluded_generated_cols": tuple(excluded_gen),
            "deferrable_constraints": def_cons,
            "allow_trigger_hashes": allow_trigger_hashes,
            "constraints_meta": tuple(constraints_meta),
            "indexes_meta": indexes_meta,
            "partition_meta": partition_meta,
            "admitted_public_policies": tuple(admitted_pub_pols),
            "nondef_sec_unique_cols": tuple(nondef_sec_unique_cols),
            "nondef_sec_unique_nnd": tuple(nondef_sec_unique_nnd),
        }

    # Check FK graph across protected tables + refuse unprotected cascading children (root AND all partition leaves!)
    fk_parents_by_child: dict[str, set[str]] = {k: set() for k in ph.tables}
    nondef_fk_parents: dict[str, set[str]] = {k: set() for k in ph.tables}
    nondef_in_fk_cols_by_parent: dict[str, set[str]] = {k: set() for k in ph.tables}
    nondef_fk_children_by_parent: dict[str, set[str]] = {k: set() for k in ph.tables}
    nondef_out_fk_cols_by_child: dict[str, dict[str, set[str]]] = {k: {} for k in ph.tables}
    has_self_nondef_fk_by_tbl: dict[str, bool] = {k: False for k in ph.tables}
    protected_relids = {oid for m in raw_meta.values() for oid in m["leaf_relids"]}
    leaf_to_tkey = {oid: tk for tk, m in raw_meta.items() for oid in m["leaf_relids"]}

    for tkey, meta in sorted(raw_meta.items()):
        relid = meta["relid"]
        # Outbound FKs from this protected table (conrelid = relid)
        # Sol P1-04: query confdeltype too — PostgreSQL enforces ON DELETE RESTRICT ('r') IMMEDIATELY
        # even when condeferrable = true!
        out_fks = conn.execute(
            """
            SELECT con.conname::pg_catalog.text, con.confrelid, con.condeferrable, con.confdeltype::pg_catalog.text,
                   ARRAY(
                     SELECT la.attname::pg_catalog.text
                       FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                       JOIN pg_catalog.pg_attribute la ON la.attrelid = con.conrelid AND la.attnum = k.attnum
                      ORDER BY k.ord
                   ),
                   ARRAY(
                     SELECT pa.attname::pg_catalog.text
                       FROM pg_catalog.unnest(con.confkey) WITH ORDINALITY AS k(attnum, ord)
                       JOIN pg_catalog.pg_attribute pa ON pa.attrelid = con.confrelid AND pa.attnum = k.attnum
                      ORDER BY k.ord
                   )
              FROM pg_catalog.pg_constraint con
             WHERE con.conrelid = %s::pg_catalog.oid AND con.contype = 'f'
            """,
            (relid,),
        ).fetchall()
        for _cname, confrelid, condef, confdeltype, local_cols, conf_cols in out_fks:
            parent_tk = leaf_to_tkey.get(int(confrelid))
            is_imm_fk = (not condef) or (str(confdeltype) == "r")
            if parent_tk is not None:
                if parent_tk == tkey:
                    if is_imm_fk:
                        has_self_nondef_fk_by_tbl[tkey] = True
                        nondef_out_fk_cols_by_child[tkey].setdefault(tkey, set()).update(
                            str(lc) for lc in (local_cols or ())
                        )
                        for cc in (conf_cols or ()):
                            nondef_in_fk_cols_by_parent[tkey].add(str(cc))
                else:
                    fk_parents_by_child[tkey].add(parent_tk)
                    if is_imm_fk:
                        nondef_fk_parents[tkey].add(parent_tk)
                        nondef_fk_children_by_parent[parent_tk].add(tkey)
                        nondef_out_fk_cols_by_child[tkey].setdefault(parent_tk, set()).update(
                            str(lc) for lc in (local_cols or ())
                        )
                        for cc in (conf_cols or ()):
                            nondef_in_fk_cols_by_parent[parent_tk].add(str(cc))

        # Inbound FKs referencing root OR any leaf partition of this protected table from UNPROTECTED tables
        # (also refuse non-builtin FK equality operators on any inbound FK — Neon P1-1!)
        bad_in_fk_op = conn.execute(
            """
            SELECT con.conname::pg_catalog.text, n.nspname::pg_catalog.text, op.oprname::pg_catalog.text
              FROM pg_catalog.pg_constraint con,
                   LATERAL pg_catalog.unnest(
                     COALESCE(con.conpfeqop, ARRAY[]::pg_catalog.oid[])
                     || COALESCE(con.conppeqop, ARRAY[]::pg_catalog.oid[])
                     || COALESCE(con.conffeqop, ARRAY[]::pg_catalog.oid[])
                   ) AS u(opoid)
              JOIN pg_catalog.pg_operator op ON op.oid = u.opoid
              JOIN pg_catalog.pg_proc p ON p.oid = op.oprcode
              JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
             WHERE con.confrelid = ANY (%s::pg_catalog.oid[])
               AND con.contype = 'f'
               AND (op.oid >= 16384 OR p.oid >= 16384 OR n.nspname <> 'pg_catalog')
             LIMIT 1
            """,
            (list(meta["leaf_relids"]),),
        ).fetchone()
        if bad_in_fk_op is not None:
            raise SpecError(
                f"phantom.tables.{tkey}: inbound FK {bad_in_fk_op[0]!r} uses non-builtin operator "
                f"{bad_in_fk_op[1]}.{bad_in_fk_op[2]}"
            )
        in_fks = conn.execute(
            """
            SELECT con.conname::pg_catalog.text, con.conrelid, n.nspname::pg_catalog.text, c.relname::pg_catalog.text,
                   con.confdeltype::pg_catalog.text, con.confupdtype::pg_catalog.text, con.condeferrable
              FROM pg_catalog.pg_constraint con
              JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE con.confrelid = ANY (%s::pg_catalog.oid[]) AND con.contype = 'f'
            """,
            (list(meta["leaf_relids"]),),
        ).fetchall()
        for cname, child_oid, cnsp, crel, del_act, upd_act, condef in in_fks:
            if int(child_oid) not in protected_relids:
                if del_act in ("c", "n", "d") or upd_act in ("c", "n", "d"):
                    raise SpecError(
                        f"phantom.tables.{tkey}: unprotected table {cnsp}.{crel} has cascading/nullifying FK "
                        f"{cname!r} referencing protected table (enroll {cnsp}.{crel} or change FK action)"
                    )
                if condef:
                    raise SpecError(
                        f"phantom.tables.{tkey}: unprotected table {cnsp}.{crel} has DEFERRABLE inbound FK "
                        f"{cname!r} referencing protected table (enroll {cnsp}.{crel} or make FK NOT DEFERRABLE)"
                    )

    # First verify non-deferrable FKs are acyclic; then sort using all FKs if acyclic else non-deferrable FKs.
    _toposort_phantom_tables(ph.tables, nondef_fk_parents)
    try:
        topo_order, topo_ranks = _toposort_phantom_tables(ph.tables, fk_parents_by_child)
    except SpecError:
        topo_order, topo_ranks = _toposort_phantom_tables(ph.tables, nondef_fk_parents)

    tables_out: dict[str, PhantomTableCatalog] = {}
    for tkey, meta in sorted(raw_meta.items()):
        tbl = meta["tbl"]
        tables_out[tkey] = PhantomTableCatalog(
            key=tkey,
            schema=tbl.schema,
            table=tbl.table,
            owner=tbl.owner,
            relid=meta["relid"],
            relkind=meta["relkind"],
            pk_constraint=meta["pk_constraint"],
            rls_enabled=meta["rls_enabled"],
            leaf_relids=meta["leaf_relids"],
            leaf_relnames=meta["leaf_relnames"],
            physical_leaf_relnames=meta["physical_leaf_relnames"],
            columns=meta["columns"],
            excluded_generated_cols=meta["excluded_generated_cols"],
            deferrable_constraints=meta["deferrable_constraints"],
            allow_trigger_hashes=meta["allow_trigger_hashes"],
            topo_rank=topo_ranks[tkey],
            fk_parents=tuple(sorted(fk_parents_by_child[tkey])),
            constraints_meta=meta["constraints_meta"],
            indexes_meta=meta["indexes_meta"],
            partition_meta=meta["partition_meta"],
            admitted_public_policies=meta["admitted_public_policies"],
            nondef_in_fk_cols=tuple(sorted(nondef_in_fk_cols_by_parent[tkey])),
            nondef_fk_children=tuple(sorted(nondef_fk_children_by_parent[tkey])),
            nondef_out_fk_cols=tuple(
                (ptk, tuple(sorted(cols)))
                for ptk, cols in sorted(nondef_out_fk_cols_by_child[tkey].items())
            ),
            has_self_nondef_fk=has_self_nondef_fk_by_tbl[tkey],
            nondef_sec_unique_cols=meta["nondef_sec_unique_cols"],
            nondef_sec_unique_nnd=meta["nondef_sec_unique_nnd"],
        )

    return PhantomCatalog(
        tables=tables_out,
        topo_parent_first=tuple(topo_order),
        topo_child_first=tuple(reversed(topo_order)),
        all_monitored_relids=tuple(sorted(set(all_monitored_relids))),
        admitted_type_oids=tuple(sorted(admitted_type_oids)),
        admitted_type_names=tuple(sorted(admitted_type_names)),
        admitted_type_fingerprints=tuple(
            sorted((s, n, fp) for (s, n), fp in admitted_type_fps.items())
        ),
    )


def infer_default_phantom_catalog(spec: CageSpec) -> PhantomCatalog:
    """Deterministic offline fallback catalog for `pgcage plan` / offline tests when no live DB is inspected."""
    if not spec.phantom_enabled or spec.phantom is None:
        raise SpecError("infer_default_phantom_catalog called on a spec without [phantom].enabled = true")
    ph = spec.phantom
    tables_out: dict[str, PhantomTableCatalog] = {}
    keys_sorted = sorted(ph.tables.keys())
    for rank, tkey in enumerate(keys_sorted):
        tbl = ph.tables[tkey]
        col_names: list[str] = list(tbl.key_columns)
        if tbl.tenant_column and tbl.tenant_column not in col_names:
            col_names.append(tbl.tenant_column)
        for extra in (*(tbl.writable or ()), *tbl.volatile, *sorted(tbl.masks.keys())):
            if extra not in col_names:
                col_names.append(extra)
        cols: list[PhantomColumnCatalog] = []
        for idx, cname in enumerate(col_names, start=1):
            if cname == tbl.tenant_column:
                fmt = spec.tenant_type if spec.tenant_type in _DEFAULT_OUT_BY_TYPE else "text"
            elif cname.endswith("_at"):
                fmt = "timestamp with time zone"
            elif cname == "id" or cname.endswith("_id") or cname.endswith("_cents") or cname.endswith("_units"):
                fmt = "bigint"
            else:
                fmt = "text"
            typname, typout, typin, typlen = _DEFAULT_OUT_BY_TYPE[fmt]
            mask = tbl.masks.get(cname, "plain")
            readable = mask == "plain"
            is_vol = cname in tbl.volatile
            is_wr = (cname in tbl.writable) if tbl.writable is not None else (readable and not is_vol)
            cols.append(
                PhantomColumnCatalog(
                    name=cname,
                    attnum=idx,
                    type_oid=0,
                    typname=typname,
                    format_type=fmt,
                    typoutput=typout,
                    typinput=typin,
                    typtype="b",
                    typlen=typlen,
                    not_null=(cname in tbl.key_columns or cname == tbl.tenant_column),
                    identity="",
                    generated="",
                    has_default=False,
                    is_pk=(cname in tbl.key_columns),
                    is_tenant=(cname == tbl.tenant_column),
                    is_volatile=is_vol,
                    is_writable=is_wr,
                    mask=mask,
                    is_readable_by_phantom=readable,
                    size_expr_kind=("fixed" if typlen > 0 else "octet"),
                    is_bytea=(typname == "bytea"),
                    is_json_kind=(typname if typname in _JSON_RAW_TYPES else ""),
                )
            )
        tables_out[tkey] = PhantomTableCatalog(
            key=tkey,
            schema=tbl.schema,
            table=tbl.table,
            owner=tbl.owner,
            relid=0,
            relkind="r",
            pk_constraint=f"{tbl.table}_pkey",
            rls_enabled=False,
            leaf_relids=(),
            leaf_relnames=(),
            columns=tuple(cols),
            excluded_generated_cols=(),
            deferrable_constraints=(),
            allow_trigger_hashes={},
            topo_rank=rank,
            fk_parents=(),
        )
    return PhantomCatalog(
        tables=tables_out,
        topo_parent_first=tuple(keys_sorted),
        topo_child_first=tuple(reversed(keys_sorted)),
        all_monitored_relids=(),
        admitted_type_oids=(),
    )


# ---------------------------------------------------------------------------
# Code-Gen Helpers (Cast-Free Capture, Sizing, Masking, Volatile Nulling, Replay)
# ---------------------------------------------------------------------------


def _col_out_expr(alias: str, col: PhantomColumnCatalog) -> str:
    return f"pg_catalog.textin(pg_catalog.{_q(col.typoutput)}({alias}.{_q(col.name)}))"


def _pk_expr(alias: str, tcat: PhantomTableCatalog, tbl: PhantomTableSpec) -> str:
    by_name = {c.name: c for c in tcat.columns}
    parts = [_col_out_expr(alias, by_name[kc]) for kc in tbl.key_columns]
    return f"pg_catalog.to_jsonb(ARRAY[{', '.join(parts)}]::pg_catalog.text[])::pg_catalog.text"


def _img_expr(alias: str, tcat: PhantomTableCatalog) -> str:
    parts = [_col_out_expr(alias, c) for c in tcat.columns]
    return f"pg_catalog.to_jsonb(ARRAY[{', '.join(parts)}]::pg_catalog.text[])"


def _row_varlena_size_expr(alias: str, tcat: PhantomTableCatalog) -> str:
    """Non-detoasting O(1) pre-encode row size guard in bigint (covers LZ4/pglz TOAST ratios + bit expansion)."""
    terms: list[str] = []
    for c in tcat.columns:
        qcol = f"{alias}.{_q(c.name)}"
        if c.size_expr_kind == "octet":
            if c.is_bytea:
                terms.append(f"(COALESCE(pg_catalog.octet_length({qcol})::pg_catalog.int8, 0::pg_catalog.int8) * 2 + 2)")
            else:
                terms.append(f"COALESCE(pg_catalog.octet_length({qcol})::pg_catalog.int8, 0::pg_catalog.int8)")
        elif c.size_expr_kind == "column_size":
            # pg_column_compression() reads the TOAST header in O(1) without detoasting; penalize compressed datums 256x
            # (covers both pglz ~87x and LZ4 ~250x ratios) and uncompressed bit/varbit 8x (1 bit -> 1 text char).
            uncomp_mult = " * 8" if c.is_bit else ""
            terms.append(
                f"(CASE WHEN pg_catalog.pg_column_compression({qcol}) IS NOT NULL "
                f"THEN COALESCE(pg_catalog.pg_column_size({qcol})::pg_catalog.int8, 0::pg_catalog.int8) * 256 "
                f"ELSE COALESCE(pg_catalog.pg_column_size({qcol})::pg_catalog.int8, 0::pg_catalog.int8){uncomp_mult} END)"
            )
        else:
            terms.append("32::pg_catalog.int8")
    return " + ".join(terms) if terms else "0::pg_catalog.int8"


def _null_volatile_expr(img_var: str, tcat: PhantomTableCatalog) -> str:
    expr = img_var
    for idx, c in enumerate(tcat.columns):
        if c.is_volatile:
            expr = f"pg_catalog.jsonb_set({expr}, '{{{idx}}}'::pg_catalog.text[], 'null'::pg_catalog.jsonb, false)"
    return expr


def _wire_insert_obj_expr(img_var: str, tcat: PhantomTableCatalog, *, include_unreadable: bool = False) -> str:
    """Build `{col: val_or_null, ...}` jsonb object from canonical image array."""
    pairs: list[str] = []
    for idx, c in enumerate(tcat.columns):
        if c.is_volatile:
            continue
        if not include_unreadable and not c.is_readable_by_phantom:
            continue
        pairs.extend([_lit(c.name), f"({img_var} -> {idx})"])
    return _chunked_jsonb_obj(pairs)


def _wire_update_set_expr(b_var: str, a_var: str, tcat: PhantomTableCatalog, *, include_unreadable: bool = False) -> str:
    """Build minimal `{col: new_val}` jsonb object containing ONLY changed non-PK non-volatile columns."""
    parts: list[str] = []
    for idx, c in enumerate(tcat.columns):
        if c.is_pk or c.is_volatile or c.identity == "a":
            continue
        if not include_unreadable and (not c.is_readable_by_phantom or not c.is_writable):
            continue
        parts.append(
            f"(CASE WHEN ({b_var} -> {idx}) IS DISTINCT FROM ({a_var} -> {idx}) "
            f"THEN pg_catalog.jsonb_build_object({_lit(c.name)}, {a_var} -> {idx}) "
            f"ELSE '{{}}'::pg_catalog.jsonb END)"
        )
    return " || ".join(parts) if parts else "'{}'::pg_catalog.jsonb"


def _masked_row_obj_expr(img_var: str, tcat: PhantomTableCatalog) -> str:
    """Build human-reviewable masked `{col: masked_val}` object from canonical image array (omitting volatile cols)."""
    pairs: list[str] = []
    for idx, c in enumerate(tcat.columns):
        if c.is_volatile:
            continue
        if c.mask == "plain":
            val_expr = f"({img_var} -> {idx})"
        else:
            val_expr = f"pg_catalog.to_jsonb(pgcage._ph_mask_val({img_var} ->> {idx}, {_lit(c.mask)}))"
        pairs.extend([_lit(c.name), val_expr])
    return _chunked_jsonb_obj(pairs)


def _chunked_jsonb_obj(pairs: list[str]) -> str:
    if not pairs:
        return "'{}'::pg_catalog.jsonb"
    step = 100  # 50 pairs = 100 args (PG FUNC_MAX_ARGS)
    chunks = [pairs[i:i + step] for i in range(0, len(pairs), step)]
    built = [f"pg_catalog.jsonb_build_object({', '.join(c)})" for c in chunks]
    return built[0] if len(built) == 1 else "(" + " || ".join(built) + ")"


# ---------------------------------------------------------------------------
# Role Creation, Owner Grants, S4 Superuser Hardening, & Uninstall SQL
# ---------------------------------------------------------------------------


def render_phantom_roles_sql(
    spec: CageSpec,
    roles: V5RoleRegistry,
    *,
    installer_role: str | None = None,
    passwords: dict[str, str] | None = None,
    pg_major: int | None = None,
) -> tuple[list[str], dict[str, Any]]:
    """Emit CREATE ROLE / ALTER ROLE lines for phantom login roles (definers are already in roles.definers)."""
    assert spec.phantom is not None
    compat = phantom_pg_compat(pg_major)
    ph = spec.phantom
    lines: list[str] = []
    contract_roles: dict[str, Any] = {}
    sess = ph.session
    for lkey, _lspec in sorted(ph.logins.items()):
        rname = roles.phantom_login_role(lkey)
        pw_clause = f" PASSWORD {_lit(passwords[rname])}" if (passwords and rname in passwords) else ""
        cl = sess.connection_limit
        lines.append(
            f"CREATE ROLE {_q(rname)} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS "
            f"CONNECTION LIMIT {cl}{pw_clause};"
        )
        settings = {
            "statement_timeout": f"{sess.statement_timeout_ms}ms",
            "lock_timeout": f"{sess.lock_timeout_ms}ms",
            "idle_in_transaction_session_timeout": f"{sess.idle_in_transaction_ms}ms",
            "default_transaction_isolation": "read committed",
        }
        for k, v in settings.items():
            lines.append(f"ALTER ROLE {_q(rname)} SET {k} = {_lit(v)};")
        # PG 17+ transaction_timeout guard (omitted on explicit PG 15/16 targets; runtime-probed when pg_major is None)
        txto_stmt = f"ALTER ROLE {_q(rname)} SET transaction_timeout = {_lit(f'{sess.transaction_timeout_ms}ms')}"
        if compat.has_transaction_timeout is True:
            lines.append(f"{txto_stmt};")
        elif compat.has_transaction_timeout is None:
            lines.extend([
                f"DO $ph_txto_{lkey}$",
                "BEGIN",
                "  IF pg_catalog.current_setting('server_version_num')::pg_catalog.int4 >= 170000 THEN",
                f"    EXECUTE {_lit(txto_stmt)};",
                "  END IF;",
                f"END $ph_txto_{lkey}$;",
            ])
        else:
            lines.append(
                f"-- PostgreSQL {compat.pg_major} has no transaction_timeout GUC; bounded by statement_timeout, "
                "idle_in_transaction_session_timeout, and optional phantom reaper."
            )
        contract_roles[rname] = {
            "login": True,
            "phantom_login": True,
            "inherit": False,
            "bypassrls": False,
            "connection_limit": cl,
            "settings": settings,
        }
    return lines, contract_roles


def render_phantom_owner_grants_sql(
    spec: CageSpec,
    roles: V5RoleRegistry,
    pcat: PhantomCatalog,
    *,
    pg_major: int | None = None,
) -> dict[str, str]:
    """Emit per-table-owner grants, RLS policies (AS PERMISSIVE + AS RESTRICTIVE), and ENABLE ALWAYS triggers."""
    assert spec.phantom is not None
    compat = phantom_pg_compat(pg_major)
    ph = spec.phantom
    by_owner: dict[str, list[PhantomTableCatalog]] = {}
    for tkey in sorted(pcat.tables.keys()):
        tc = pcat.tables[tkey]
        by_owner.setdefault(tc.owner, []).append(tc)

    all_ph_login_list = ", ".join(_q(r) for r in roles.phantom_login_roles)
    out: dict[str, str] = {}
    for owner, tlist in sorted(by_owner.items()):
        lines: list[str] = [
            f"-- pgcage UNCOMMITTABLE phantom owner grants & ENABLE ALWAYS triggers for owner {_q(owner)}",
            "SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);",
        ]
        for tc in tlist:
            tbl = ph.tables[tc.key]
            rel_sql = _rel(tc.schema, tc.table)
            rep_role = roles.phantom_replay_role(tc.key)
            table_logins = [
                roles.phantom_login_role(lk)
                for lk, ls in sorted(ph.logins.items())
                if tc.key in ls.tables
            ]
            ph_login_list = ", ".join(_q(r) for r in table_logins)

            # 0. Mandatory pre-grant live posture + fresh-install object collision assertion
            # (Sol P0-01 + Sol P1-5: NEVER overwrite a pre-existing app policy/trigger matching managed names!)
            rep_pol = roles.phantom_policy_name(tc.key, "rep")
            perm_pol = roles.phantom_policy_name(tc.key, "perm")
            rest_pol = roles.phantom_policy_name(tc.key, "rest")
            t_pre = _ph_trig_name(tc.key, "pre")
            t_ins = _ph_trig_name(tc.key, "ins")
            t_upd = _ph_trig_name(tc.key, "upd")
            t_del = _ph_trig_name(tc.key, "del")
            t_trn = _ph_trig_name(tc.key, "trn")
            pol_arr_sql = (
                "ARRAY[" + ", ".join(_lit(p) for p in (rep_pol, perm_pol, rest_pol)) + "]::pg_catalog.name[]"
            )
            trg_arr_sql = (
                "ARRAY[" + ", ".join(_lit(t) for t in (t_pre, t_ins, t_upd, t_del, t_trn)) + "]::pg_catalog.name[]"
            )
            cage_pol_roles_sql = (
                "ARRAY[" + ", ".join(_lit(r) for r in (rep_role, *roles.phantom_login_roles)) + "]::pg_catalog.name[]"
            )
            rls_assert_sql = (
                "  IF NOT v_rls THEN\n"
                "    RAISE EXCEPTION 'PHANTOM_TENANT_RLS_DISABLED' USING ERRCODE = '55000';\n"
                "  END IF;\n"
                if tc.tenant_col is not None
                else ""
            )
            lines.extend([
                f"DO $ph_assert_{tc.key}$",
                "DECLARE v_relid oid; v_relkind \"char\"; v_rls boolean; v_force boolean;",
                "BEGIN",
                "  SELECT c.oid, c.relkind, c.relrowsecurity, c.relforcerowsecurity INTO v_relid, v_relkind, v_rls, v_force",
                "    FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace",
                f"   WHERE n.nspname = {_lit(tc.schema)} AND c.relname = {_lit(tc.table)};",
                "  IF NOT FOUND OR v_relkind NOT IN ('r', 'p') THEN",
                "    RAISE EXCEPTION 'PHANTOM_TABLE_MISSING' USING ERRCODE = '42P01';",
                "  END IF;",
                "  IF v_force THEN",
                "    RAISE EXCEPTION 'PHANTOM_FORCE_RLS_UNSUPPORTED' USING ERRCODE = '55000';",
                "  END IF;",
                *(rls_assert_sql.splitlines() if rls_assert_sql else []),
                f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid = v_relid AND p.polname = ANY ({pol_arr_sql})) THEN",
                "    RAISE EXCEPTION 'PHANTOM_OBJECT_COLLISION' USING ERRCODE = '42710';",
                "  END IF;",
                f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid = v_relid AND p.polroles && ARRAY(SELECT oid FROM pg_catalog.pg_roles WHERE rolname = ANY ({cage_pol_roles_sql}))) THEN",
                "    RAISE EXCEPTION 'PHANTOM_OBJECT_COLLISION' USING ERRCODE = '42710';",
                "  END IF;",
                "  IF EXISTS (SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid = v_relid AND NOT p.polpermissive AND (p.polroles = ARRAY[0::pg_catalog.oid] OR 0::pg_catalog.oid = ANY (p.polroles))) THEN",
                "    RAISE EXCEPTION 'PHANTOM_OBJECT_COLLISION' USING ERRCODE = '42710';",
                "  END IF;",
                f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid = v_relid AND NOT t.tgisinternal AND t.tgname = ANY ({trg_arr_sql})) THEN",
                "    RAISE EXCEPTION 'PHANTOM_OBJECT_COLLISION' USING ERRCODE = '42710';",
                "  END IF;",
                f"END $ph_assert_{tc.key}$;",
            ])

            # 1. Per-table isolated replay role (<prefix>_ph_<tkey>) — also owns _ph_check_deferred_<tkey>
            # (Neon P0-1: phantom_fn NEVER receives app schema USAGE or executes SET CONSTRAINTS on app tables!)
            lines.append(f"GRANT USAGE ON SCHEMA {_q(tc.schema)} TO {_q(rep_role)};")
            lines.append(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {rel_sql} TO {_q(rep_role)};")

            # 2. Per-login scoped least-privilege column grants + explicit TRUNCATE/MAINTAIN/leaf revokes
            readable_cols = [c.name for c in tc.columns if c.is_readable_by_phantom]
            ins_cols = [c.name for c in tc.columns if c.is_writable]
            upd_cols = [
                c.name for c in tc.columns
                if c.is_writable and not c.is_tenant and (tbl.allow_pk_update or not c.is_pk)
            ]
            read_sql = ", ".join(_q(c) for c in readable_cols)
            ins_sql = ", ".join(_q(c) for c in ins_cols)
            upd_sql = ", ".join(_q(c) for c in upd_cols)

            lines.append(f"REVOKE ALL ON {rel_sql} FROM {all_ph_login_list};")
            if table_logins:
                lines.append(f"GRANT USAGE ON SCHEMA {_q(tc.schema)} TO {ph_login_list};")
                if readable_cols:
                    lines.append(f"GRANT SELECT ({read_sql}) ON {rel_sql} TO {ph_login_list};")
                if "insert" in tbl.allow_ops and ins_cols:
                    lines.append(f"GRANT INSERT ({ins_sql}) ON {rel_sql} TO {ph_login_list};")
                if "update" in tbl.allow_ops and upd_cols:
                    lines.append(f"GRANT UPDATE ({upd_sql}) ON {rel_sql} TO {ph_login_list};")
                if "delete" in tbl.allow_ops:
                    lines.append(f"GRANT DELETE ON {rel_sql} TO {ph_login_list};")
                lines.append(f"REVOKE TRUNCATE, REFERENCES, TRIGGER ON {rel_sql} FROM {ph_login_list};")

            # Owned serial/identity sequences for INSERT convenience (sequences = allow_gaps)
            seqs = sorted({c.owned_sequence for c in tc.columns if c.owned_sequence is not None})
            for s_nsp, s_name in seqs:
                seq_sql = _rel(s_nsp, s_name)
                if s_nsp != tc.schema:
                    lines.extend([
                        f"DO $ph_seq_sch_{tc.key}$",
                        "BEGIN",
                        f"  BEGIN GRANT USAGE ON SCHEMA {_q(s_nsp)} TO {_q(rep_role)}; "
                        "EXCEPTION WHEN insufficient_privilege THEN NULL; END;",
                        *(
                            [
                                f"  BEGIN GRANT USAGE ON SCHEMA {_q(s_nsp)} TO {ph_login_list}; "
                                "EXCEPTION WHEN insufficient_privilege THEN NULL; END;"
                            ]
                            if (table_logins and "insert" in tbl.allow_ops and ph.side_effects.sequences == "allow_gaps")
                            else []
                        ),
                        f"END $ph_seq_sch_{tc.key}$;",
                    ])
                lines.append(f"GRANT USAGE, SELECT ON SEQUENCE {seq_sql} TO {_q(rep_role)};")
                lines.append(f"REVOKE ALL ON SEQUENCE {seq_sql} FROM {all_ph_login_list};")
                if table_logins and "insert" in tbl.allow_ops and ph.side_effects.sequences == "allow_gaps":
                    lines.append(f"GRANT USAGE, SELECT ON SEQUENCE {seq_sql} TO {ph_login_list};")

            # Partition leaves: REVOKE ALL from every phantom login AND assert zero effective leaf privileges
            # (including PUBLIC or inherited role grants, across ALL live pg_inherits descendants — Sol P0-01!)
            for lnsp, lname in tc.leaf_relnames:
                lines.append(f"REVOKE ALL ON {_rel(lnsp, lname)} FROM {all_ph_login_list};")
            all_ph_logins_arr_sql = (
                "ARRAY[" + ", ".join(_lit(r) for r in roles.phantom_login_roles) + "]::pg_catalog.name[]"
            )
            if compat.has_maintain_priv is True:
                leaf_privs_expr = "'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'"
            elif compat.has_maintain_priv is False:
                leaf_privs_expr = "'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'"
            else:
                leaf_privs_expr = (
                    "CASE WHEN pg_catalog.current_setting('server_version_num')::pg_catalog.int4 >= 170000 "
                    "THEN 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN' "
                    "ELSE 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER' END"
                )
            lines.extend([
                f"DO $ph_leaf_acl_{tc.key}$",
                "DECLARE v_root oid; v_d oid; v_pl name;",
                "BEGIN",
                "  SELECT c.oid INTO STRICT v_root",
                "    FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace",
                f"   WHERE n.nspname = {_lit(tc.schema)} AND c.relname = {_lit(tc.table)};",
                "  FOR v_d IN",
                "    WITH RECURSIVE pt AS (",
                "      SELECT i.inhrelid AS oid FROM pg_catalog.pg_inherits i WHERE i.inhparent = v_root",
                "      UNION ALL",
                "      SELECT i.inhrelid FROM pg_catalog.pg_inherits i JOIN pt ON i.inhparent = pt.oid",
                "    )",
                "    SELECT DISTINCT oid FROM pt",
                "  LOOP",
                f"    FOREACH v_pl IN ARRAY {all_ph_logins_arr_sql} LOOP",
                f"      IF pg_catalog.has_table_privilege(v_pl, v_d, {leaf_privs_expr})",
                "         OR pg_catalog.has_any_column_privilege(v_pl, v_d, 'SELECT,INSERT,UPDATE,REFERENCES') THEN",
                "        RAISE EXCEPTION 'PHANTOM_LEAF_PRIVILEGE_LEAK' USING ERRCODE = '42501';",
                "      END IF;",
                "    END LOOP;",
                "  END LOOP;",
                f"END $ph_leaf_acl_{tc.key}$;",
            ])

            # 3. RLS policies (BOTH AS PERMISSIVE AND AS RESTRICTIVE for table-scoped phantom logins — Stage 1C Addendum #4!)
            tcol = tc.tenant_col
            if tcol is not None:
                pred = (
                    f"(pg_catalog.textin(pg_catalog.{_q(tcol.typoutput)}({_q(tcol.name)})) "
                    f"OPERATOR(pg_catalog.=) pgcage_api.phantom_tenant())"
                )
            else:
                pred = "(true)"
            lines.extend([
                f"DO $ph_rls_{tc.key}$",
                "BEGIN",
                f"  IF (SELECT c.relrowsecurity FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                f"WHERE n.nspname = {_lit(tc.schema)} AND c.relname = {_lit(tc.table)}) THEN",
                f"    EXECUTE {_lit(f'CREATE POLICY {_q(rep_pol)} ON {rel_sql} AS PERMISSIVE FOR ALL TO {_q(rep_role)} USING (true) WITH CHECK (true)')};",
                *(
                    [
                        f"    EXECUTE {_lit(f'CREATE POLICY {_q(perm_pol)} ON {rel_sql} AS PERMISSIVE FOR ALL TO {ph_login_list} USING {pred} WITH CHECK {pred}')};",
                        *(
                            [
                                f"    EXECUTE {_lit(f'CREATE POLICY {_q(rest_pol)} ON {rel_sql} AS RESTRICTIVE FOR ALL TO {ph_login_list} USING {pred} WITH CHECK {pred}')};",
                            ]
                            if tcol is not None
                            else []
                        ),
                    ]
                    if table_logins
                    else []
                ),
                "  END IF;",
                f"END $ph_rls_{tc.key}$;",
            ])

            # 4. Attach ENABLE ALWAYS statement-level pre-check + capture + TRUNCATE triggers on table root ONLY
            lines.extend([
                f"CREATE TRIGGER {_q(t_pre)} BEFORE INSERT OR UPDATE OR DELETE ON {rel_sql} "
                f"FOR EACH STATEMENT EXECUTE FUNCTION pgcage._ph_pre_{tc.key}();",
                f"ALTER TABLE {rel_sql} ENABLE ALWAYS TRIGGER {_q(t_pre)};",
                f"CREATE TRIGGER {_q(t_ins)} AFTER INSERT ON {rel_sql} "
                f"REFERENCING NEW TABLE AS ph_new FOR EACH STATEMENT "
                f"EXECUTE FUNCTION pgcage._ph_cap_{tc.key}_ins();",
                f"ALTER TABLE {rel_sql} ENABLE ALWAYS TRIGGER {_q(t_ins)};",
                f"CREATE TRIGGER {_q(t_upd)} AFTER UPDATE ON {rel_sql} "
                f"REFERENCING OLD TABLE AS ph_old NEW TABLE AS ph_new FOR EACH STATEMENT "
                f"EXECUTE FUNCTION pgcage._ph_cap_{tc.key}_upd();",
                f"ALTER TABLE {rel_sql} ENABLE ALWAYS TRIGGER {_q(t_upd)};",
                f"CREATE TRIGGER {_q(t_del)} AFTER DELETE ON {rel_sql} "
                f"REFERENCING OLD TABLE AS ph_old FOR EACH STATEMENT "
                f"EXECUTE FUNCTION pgcage._ph_cap_{tc.key}_del();",
                f"ALTER TABLE {rel_sql} ENABLE ALWAYS TRIGGER {_q(t_del)};",
                f"CREATE TRIGGER {_q(t_trn)} BEFORE TRUNCATE ON {rel_sql} "
                f"FOR EACH STATEMENT EXECUTE FUNCTION pgcage._ph_trunc_{tc.key}();",
                f"ALTER TABLE {rel_sql} ENABLE ALWAYS TRIGGER {_q(t_trn)};",
            ])
        out[owner] = "\n".join(lines) + "\n"
    return out


# Full S4 catalog side-channel REVOKE list (Stage 1C Addendum #7).
# NOTE: PostgreSQL SQL `NOTIFY` / `LISTEN` are utility commands that cannot be revoked via function ACLs;
# `pg_notify(text,text)` is still revoked as hygiene in render_phantom_s4_hardening_sql but NOT certified as closing NOTIFY.
PHANTOM_S4_REVOKED_PROCS: tuple[str, ...] = (
    # All pg_logical_emit_message overloads (2/3/4 args, text/bytea)
    "pg_catalog.pg_logical_emit_message(boolean,text,text)",
    "pg_catalog.pg_logical_emit_message(boolean,text,bytea)",
    "pg_catalog.pg_logical_emit_message(boolean,text,text,boolean)",
    "pg_catalog.pg_logical_emit_message(boolean,text,bytea,boolean)",
    # Large objects (complete mutator + direct-OID access surface)
    "pg_catalog.lo_create(oid)",
    "pg_catalog.lo_creat(integer)",
    "pg_catalog.lo_from_bytea(oid,bytea)",
    "pg_catalog.lo_import(text)",
    "pg_catalog.lo_import(text,oid)",
    "pg_catalog.lo_open(oid,integer)",
    "pg_catalog.lo_unlink(oid)",
    "pg_catalog.lo_put(oid,bigint,bytea)",
    "pg_catalog.lo_get(oid)",
    "pg_catalog.lo_get(oid,bigint,integer)",
    "pg_catalog.lo_export(oid,text)",
    "pg_catalog.lo_truncate(integer,integer)",
    "pg_catalog.lo_truncate64(integer,bigint)",
    # All 16 advisory lock + all 5 advisory unlock overloads (Sol P1-3 + Neon P1-1)
    "pg_catalog.pg_advisory_lock(bigint)",
    "pg_catalog.pg_advisory_lock(integer,integer)",
    "pg_catalog.pg_advisory_lock_shared(bigint)",
    "pg_catalog.pg_advisory_lock_shared(integer,integer)",
    "pg_catalog.pg_try_advisory_lock(bigint)",
    "pg_catalog.pg_try_advisory_lock(integer,integer)",
    "pg_catalog.pg_try_advisory_lock_shared(bigint)",
    "pg_catalog.pg_try_advisory_lock_shared(integer,integer)",
    "pg_catalog.pg_advisory_xact_lock(bigint)",
    "pg_catalog.pg_advisory_xact_lock(integer,integer)",
    "pg_catalog.pg_advisory_xact_lock_shared(bigint)",
    "pg_catalog.pg_advisory_xact_lock_shared(integer,integer)",
    "pg_catalog.pg_try_advisory_xact_lock(bigint)",
    "pg_catalog.pg_try_advisory_xact_lock(integer,integer)",
    "pg_catalog.pg_try_advisory_xact_lock_shared(bigint)",
    "pg_catalog.pg_try_advisory_xact_lock_shared(integer,integer)",
    "pg_catalog.pg_advisory_unlock(bigint)",
    "pg_catalog.pg_advisory_unlock(integer,integer)",
    "pg_catalog.pg_advisory_unlock_shared(bigint)",
    "pg_catalog.pg_advisory_unlock_shared(integer,integer)",
    "pg_catalog.pg_advisory_unlock_all()",
    # Sleeps, backend signals, and pg_notify() function (SQL NOTIFY/LISTEN remain unrevocable utility commands)
    "pg_catalog.pg_sleep(double precision)",
    "pg_catalog.pg_sleep_for(interval)",
    "pg_catalog.pg_sleep_until(timestamp with time zone)",
    "pg_catalog.pg_terminate_backend(integer,bigint)",
    "pg_catalog.pg_cancel_backend(integer)",
    "pg_catalog.pg_notify(text,text)",
)


def render_phantom_s4_hardening_sql(
    spec: CageSpec,
    roles: V5RoleRegistry,
    *,
    pg_major: int | None = None,
) -> str:
    """Render superuser S4 catalog hardening script for `topology = 'self_hosted'` (Stage 1C Addendum #7)."""
    if not spec.phantom_enabled or spec.phantom is None:
        return ""
    compat = phantom_pg_compat(pg_major)
    lines = [
        f"-- pgcage UNCOMMITTABLE S4 Superuser Hardening Script (role_prefix={spec.role_prefix!r})",
        "-- Run once as a cluster superuser on self-hosted PostgreSQL.",
        "-- WARNING: REVOKE ... FROM PUBLIC on TEMP, pg_advisory_*, pg_notify, lo_*, and pg_sleep* applies database-wide.",
        "-- NOTE: PostgreSQL SQL NOTIFY/LISTEN commands require no privilege and cannot be revoked via SQL ACLs.",
        "-- Re-grant specific functions explicitly to any non-phantom application roles that require them.",
        "-- Grants pg_logical_emit_message and session advisory lock dedup helpers ONLY to the phantom gate definer.",
        "SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);",
        "DO $ph_s4$",
        "DECLARE v_sig text; v_db name := pg_catalog.current_database();",
        "BEGIN",
        "  EXECUTE pg_catalog.format('REVOKE TEMP ON DATABASE %I FROM PUBLIC', v_db);",
        f"  EXECUTE pg_catalog.format('GRANT TEMPORARY ON DATABASE %I TO %I', v_db, {_lit(roles.auditor)});",
    ]
    for r in roles.phantom_login_roles:
        lines.append(f"  EXECUTE pg_catalog.format('REVOKE TEMP, CREATE ON DATABASE %I FROM %I', v_db, {_lit(r)});")
    sig_arr = "ARRAY[" + ", ".join(_lit(p) for p in PHANTOM_S4_REVOKED_PROCS) + "]::pg_catalog.text[]"
    lines.extend([
        f"  FOREACH v_sig IN ARRAY {sig_arr} LOOP",
        "    IF pg_catalog.to_regprocedure(v_sig) IS NOT NULL THEN",
        "      EXECUTE 'REVOKE EXECUTE ON FUNCTION ' || v_sig || ' FROM PUBLIC';",
    ])
    for r in roles.phantom_login_roles:
        lines.append(f"      EXECUTE 'REVOKE EXECUTE ON FUNCTION ' || v_sig || ' FROM ' || pg_catalog.quote_ident({_lit(r)});")
    lines.extend([
        "    END IF;",
        "  END LOOP;",
        # Grant pg_sleep(double precision) back to cage owner so coord_lock NOWAIT retry loops work under S4 (Opus P2-2)!
        "  IF pg_catalog.to_regprocedure('pg_catalog.pg_sleep(double precision)') IS NOT NULL THEN",
        f"    GRANT EXECUTE ON FUNCTION pg_catalog.pg_sleep(double precision) TO {_q(roles.owner)};",
        "  END IF;",
    ])
    # Grant pg_logical_emit_message (4-arg PG 17+ flush overload, else 3-arg PG 15/16 overload) ONLY to phantom_fn!
    if compat.has_emit_message_flush is True:
        lines.extend([
            "  IF pg_catalog.to_regprocedure('pg_catalog.pg_logical_emit_message(boolean,text,text,boolean)') IS NOT NULL THEN",
            f"    GRANT EXECUTE ON FUNCTION pg_catalog.pg_logical_emit_message(boolean,text,text,boolean) TO {_q(roles.phantom_fn)};",
            "  END IF;",
        ])
    elif compat.has_emit_message_flush is False:
        lines.extend([
            "  IF pg_catalog.to_regprocedure('pg_catalog.pg_logical_emit_message(boolean,text,text)') IS NOT NULL THEN",
            f"    GRANT EXECUTE ON FUNCTION pg_catalog.pg_logical_emit_message(boolean,text,text) TO {_q(roles.phantom_fn)};",
            "  END IF;",
        ])
    else:
        lines.extend([
            "  IF pg_catalog.to_regprocedure('pg_catalog.pg_logical_emit_message(boolean,text,text,boolean)') IS NOT NULL THEN",
            f"    GRANT EXECUTE ON FUNCTION pg_catalog.pg_logical_emit_message(boolean,text,text,boolean) TO {_q(roles.phantom_fn)};",
            "  ELSIF pg_catalog.to_regprocedure('pg_catalog.pg_logical_emit_message(boolean,text,text)') IS NOT NULL THEN",
            f"    GRANT EXECUTE ON FUNCTION pg_catalog.pg_logical_emit_message(boolean,text,text) TO {_q(roles.phantom_fn)};",
            "  END IF;",
        ])
    lines.extend([
        "  IF pg_catalog.to_regprocedure('pg_catalog.pg_try_advisory_lock_shared(integer,integer)') IS NOT NULL THEN",
        f"    GRANT EXECUTE ON FUNCTION pg_catalog.pg_try_advisory_lock_shared(integer,integer) TO {_q(roles.phantom_fn)};",
        "  END IF;",
        "  IF pg_catalog.to_regprocedure('pg_catalog.pg_advisory_unlock_shared(integer,integer)') IS NOT NULL THEN",
        f"    GRANT EXECUTE ON FUNCTION pg_catalog.pg_advisory_unlock_shared(integer,integer) TO {_q(roles.phantom_fn)};",
        "  END IF;",
    ])
    if roles.phantom_reaper:
        rr = _q(roles.phantom_reaper_role)
        if compat.has_role_membership_options:
            lines.extend([
                f"  GRANT pg_signal_backend TO {rr} WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;",
                f"  GRANT pg_read_all_stats TO {rr} WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;",
            ])
        else:
            lines.extend([
                "  -- PostgreSQL 15 lacks WITH INHERIT/SET/ADMIN role-membership options; plain membership granted.",
                f"  GRANT pg_signal_backend TO {rr};",
                f"  GRANT pg_read_all_stats TO {rr};",
            ])
        lines.extend([
            f"  GRANT EXECUTE ON FUNCTION pg_catalog.pg_terminate_backend(integer,bigint) TO {rr};",
            f"  GRANT EXECUTE ON FUNCTION pg_catalog.pg_cancel_backend(integer) TO {rr};",
        ])
    lines.extend([
        "END $ph_s4$;",
    ])
    return "\n".join(lines) + "\n"


def render_phantom_uninstall_cleanup_sql(spec: CageSpec, roles: V5RoleRegistry) -> list[str]:
    """Emit table-owner teardown SQL for phantom triggers, RLS policies, and role grants during uninstall."""
    if not spec.phantom_enabled or spec.phantom is None:
        return []
    ph = spec.phantom
    out: list[str] = []
    for tkey, tbl in sorted(ph.tables.items()):
        rel_sql = _rel(tbl.schema, tbl.table)
        rep_role = roles.phantom_replay_role(tkey)
        rep_pol = roles.phantom_policy_name(tkey, "rep")
        perm_pol = roles.phantom_policy_name(tkey, "perm")
        rest_pol = roles.phantom_policy_name(tkey, "rest")
        t_pre = _ph_trig_name(tkey, "pre")
        t_ins = _ph_trig_name(tkey, "ins")
        t_upd = _ph_trig_name(tkey, "upd")
        t_del = _ph_trig_name(tkey, "del")
        t_trn = _ph_trig_name(tkey, "trn")
        ph_roles_arr_sql = (
            "ARRAY[" + ", ".join(_lit(r) for r in (rep_role, *roles.phantom_login_roles)) + "]::pg_catalog.name[]"
        )
        out.extend([
            f"DO $ph_uninst_{tkey}$",
            "DECLARE v_relid oid; v_seq record; v_rl name;",
            "BEGIN",
            "  SELECT c.oid INTO v_relid FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {_lit(tbl.schema)} AND c.relname = {_lit(tbl.table)};",
            f"  IF v_relid IS NOT NULL AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {_lit(tbl.owner)}) THEN",
            f"    SET LOCAL ROLE {_q(tbl.owner)};",
            f"    DROP TRIGGER IF EXISTS {_q(t_pre)} ON {rel_sql};",
            f"    DROP TRIGGER IF EXISTS {_q(t_ins)} ON {rel_sql};",
            f"    DROP TRIGGER IF EXISTS {_q(t_upd)} ON {rel_sql};",
            f"    DROP TRIGGER IF EXISTS {_q(t_del)} ON {rel_sql};",
            f"    DROP TRIGGER IF EXISTS {_q(t_trn)} ON {rel_sql};",
            f"    DROP POLICY IF EXISTS {_q(rep_pol)} ON {rel_sql};",
            f"    DROP POLICY IF EXISTS {_q(perm_pol)} ON {rel_sql};",
            f"    DROP POLICY IF EXISTS {_q(rest_pol)} ON {rel_sql};",
            # Neon P2-4: Revoke grants on ALL owned sequences (including cross-schema sequences) before DROP ROLE!
            "    FOR v_seq IN",
            "      SELECT DISTINCT sn.nspname::pg_catalog.text AS snsp, sc.relname::pg_catalog.text AS sname",
            "        FROM pg_catalog.pg_depend sd",
            "        JOIN pg_catalog.pg_class sc ON sc.oid = sd.objid AND sc.relkind = 'S'",
            "        JOIN pg_catalog.pg_namespace sn ON sn.oid = sc.relnamespace",
            "       WHERE sd.classid = 'pg_catalog.pg_class'::pg_catalog.regclass",
            "         AND sd.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass",
            "         AND sd.refobjid = v_relid",
            "         AND sd.deptype IN ('a', 'i')",
            "    LOOP",
            f"      FOREACH v_rl IN ARRAY {ph_roles_arr_sql} LOOP",
            "        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_rl) THEN",
            "          BEGIN",
            "            EXECUTE pg_catalog.format('REVOKE ALL ON SEQUENCE %I.%I FROM %I', v_seq.snsp, v_seq.sname, v_rl);",
            "          EXCEPTION WHEN insufficient_privilege THEN NULL; END;",
            "          IF v_seq.snsp <> " + _lit(tbl.schema) + " THEN",
            "            BEGIN",
            "              EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM %I', v_seq.snsp, v_rl);",
            "            EXCEPTION WHEN insufficient_privilege THEN NULL; END;",
            "          END IF;",
            "        END IF;",
            "      END LOOP;",
            "    END LOOP;",
            f"    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {_lit(rep_role)}) THEN",
            f"      REVOKE ALL ON {rel_sql} FROM {_q(rep_role)};",
            f"      REVOKE ALL ON ALL SEQUENCES IN SCHEMA {_q(tbl.schema)} FROM {_q(rep_role)};",
            f"      REVOKE USAGE ON SCHEMA {_q(tbl.schema)} FROM {_q(rep_role)};",
            "    END IF;",
            *(
                line
                for pl in roles.phantom_login_roles
                for line in (
                    f"    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {_lit(pl)}) THEN",
                    f"      REVOKE ALL ON {rel_sql} FROM {_q(pl)};",
                    f"      REVOKE ALL ON ALL SEQUENCES IN SCHEMA {_q(tbl.schema)} FROM {_q(pl)};",
                    f"      REVOKE USAGE ON SCHEMA {_q(tbl.schema)} FROM {_q(pl)};",
                    "    END IF;",
                )
            ),
            f"    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {_lit(roles.phantom_fn)}) THEN",
            f"      BEGIN REVOKE USAGE ON SCHEMA {_q(tbl.schema)} FROM {_q(roles.phantom_fn)}; "
            "EXCEPTION WHEN insufficient_privilege THEN NULL; END;",
            "    END IF;",
            "    RESET ROLE;",
            "  END IF;",
            f"END $ph_uninst_{tkey}$;",
        ])
    # Also clean up S4 catalog grants (pg_logical_emit_message + advisory helpers on phantom_fn, pg_sleep on owner, TEMP on auditor)
    out.extend([
        "DO $ph_uninst_s4$",
        "DECLARE v_db name := pg_catalog.current_database();",
        "BEGIN",
        f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {_lit(roles.owner)}) THEN",
        "    IF pg_catalog.to_regprocedure('pg_catalog.pg_sleep(double precision)') IS NOT NULL THEN",
        f"      BEGIN REVOKE EXECUTE ON FUNCTION pg_catalog.pg_sleep(double precision) FROM {_q(roles.owner)}; "
        "EXCEPTION WHEN insufficient_privilege THEN NULL; END;",
        "    END IF;",
        "  END IF;",
        f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {_lit(roles.phantom_fn)}) THEN",
        "    IF pg_catalog.to_regprocedure('pg_catalog.pg_logical_emit_message(boolean,text,text,boolean)') IS NOT NULL THEN",
        f"      BEGIN REVOKE EXECUTE ON FUNCTION pg_catalog.pg_logical_emit_message(boolean,text,text,boolean) FROM {_q(roles.phantom_fn)}; "
        "EXCEPTION WHEN insufficient_privilege THEN NULL; END;",
        "    END IF;",
        "    IF pg_catalog.to_regprocedure('pg_catalog.pg_logical_emit_message(boolean,text,text)') IS NOT NULL THEN",
        f"      BEGIN REVOKE EXECUTE ON FUNCTION pg_catalog.pg_logical_emit_message(boolean,text,text) FROM {_q(roles.phantom_fn)}; "
        "EXCEPTION WHEN insufficient_privilege THEN NULL; END;",
        "    END IF;",
        "    IF pg_catalog.to_regprocedure('pg_catalog.pg_try_advisory_lock_shared(integer,integer)') IS NOT NULL THEN",
        f"      BEGIN REVOKE EXECUTE ON FUNCTION pg_catalog.pg_try_advisory_lock_shared(integer,integer) FROM {_q(roles.phantom_fn)}; "
        "EXCEPTION WHEN insufficient_privilege THEN NULL; END;",
        "    END IF;",
        "    IF pg_catalog.to_regprocedure('pg_catalog.pg_advisory_unlock_shared(integer,integer)') IS NOT NULL THEN",
        f"      BEGIN REVOKE EXECUTE ON FUNCTION pg_catalog.pg_advisory_unlock_shared(integer,integer) FROM {_q(roles.phantom_fn)}; "
        "EXCEPTION WHEN insufficient_privilege THEN NULL; END;",
        "    END IF;",
        "  END IF;",
        f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {_lit(roles.auditor)}) THEN",
        f"    BEGIN EXECUTE pg_catalog.format('REVOKE TEMPORARY ON DATABASE %I FROM %I', v_db, {_lit(roles.auditor)}); "
        "EXCEPTION WHEN insufficient_privilege THEN NULL; END;",
        "  END IF;",
        *(
            [
                f"  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {_lit(roles.phantom_reaper_role)}) THEN",
                f"    BEGIN REVOKE EXECUTE ON FUNCTION pg_catalog.pg_terminate_backend(integer,bigint) FROM {_q(roles.phantom_reaper_role)}; "
                "EXCEPTION WHEN insufficient_privilege THEN NULL; END;",
                f"    BEGIN REVOKE EXECUTE ON FUNCTION pg_catalog.pg_cancel_backend(integer) FROM {_q(roles.phantom_reaper_role)}; "
                "EXCEPTION WHEN insufficient_privilege THEN NULL; END;",
                f"    BEGIN REVOKE pg_signal_backend FROM {_q(roles.phantom_reaper_role)}; "
                "EXCEPTION WHEN insufficient_privilege THEN NULL; END;",
                f"    BEGIN REVOKE pg_read_all_stats FROM {_q(roles.phantom_reaper_role)}; "
                "EXCEPTION WHEN insufficient_privilege THEN NULL; END;",
                "  END IF;",
            ]
            if roles.phantom_reaper
            else []
        ),
        "END $ph_uninst_s4$;",
    ])
    return out


# ---------------------------------------------------------------------------
# Phantom Schema DDL + All Routines (Owner, Phantom_fn, Replay, Applier, Reaper)
# ---------------------------------------------------------------------------


def render_phantom_actions_columns_ddl() -> str:
    """Extra STORED generated columns + UNIQUE constraint appended to `CREATE TABLE pgcage.actions`."""
    return (
        "  phantom_exec_uid uuid GENERATED ALWAYS AS ("
        "CASE WHEN status COLLATE \"C\" = 'EXECUTED' AND verb COLLATE \"C\" IN ('phantom_apply', 'phantom_undo') "
        "THEN action_uid ELSE NULL END) STORED,"
        "  phantom_exec_gen integer GENERATED ALWAYS AS ("
        "CASE WHEN status COLLATE \"C\" = 'EXECUTED' AND verb COLLATE \"C\" IN ('phantom_apply', 'phantom_undo') "
        "THEN claim_generation ELSE NULL END) STORED,"
        "  phantom_exec_ref text COLLATE \"C\" GENERATED ALWAYS AS ("
        "CASE WHEN status COLLATE \"C\" = 'EXECUTED' AND verb COLLATE \"C\" IN ('phantom_apply', 'phantom_undo') "
        "THEN external_ref COLLATE \"C\" ELSE NULL END) STORED,"
        "  CONSTRAINT actions_phantom_exec_key UNIQUE (phantom_exec_uid, phantom_exec_gen, phantom_exec_ref),"
    )


def render_phantom_tables_ddl(spec: CageSpec, roles: V5RoleRegistry, pcat: PhantomCatalog) -> list[str]:
    """Render all 10 phantom ledger tables, indexes, mutual deferred FKs, seeds, and invariant view (as `_owner`)."""
    assert spec.phantom is not None
    ph = spec.phantom
    out: list[str] = [
        "CREATE TABLE pgcage.phantom_meta ("
        "  singleton boolean PRIMARY KEY DEFAULT true CONSTRAINT phantom_meta_singleton_check CHECK (singleton),"
        f"  schema_version integer NOT NULL CONSTRAINT phantom_meta_schema_version_check CHECK (schema_version = {PHANTOM_SCHEMA_VERSION}),"
        "  topology text NOT NULL CONSTRAINT phantom_meta_topology_check CHECK (topology IN ('self_hosted', 'cloud')),"
        "  max_rows integer NOT NULL,"
        "  max_capture_rows integer NOT NULL,"
        "  max_diff_bytes integer NOT NULL,"
        "  max_row_bytes integer NOT NULL,"
        "  draft_ttl_seconds integer NOT NULL,"
        "  approval_ttl_seconds integer NOT NULL,"
        "  monitored_relids oid[] NOT NULL,"
        "  installed_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp());",
        "CREATE TABLE pgcage.phantom_logins ("
        "  role_oid oid PRIMARY KEY,"
        "  rolname name NOT NULL UNIQUE,"
        "  login_key text NOT NULL,"
        "  actor text NOT NULL,"
        "  on_behalf_of text,"
        "  tenants text[] NOT NULL CONSTRAINT phantom_logins_tenants_check CHECK (pg_catalog.cardinality(tenants) >= 1),"
        "  tables text[] NOT NULL CONSTRAINT phantom_logins_tables_check CHECK (pg_catalog.cardinality(tables) >= 1));",
        "CREATE TABLE pgcage.phantom_tables ("
        "  table_key text COLLATE \"C\" PRIMARY KEY,"
        "  relid oid NOT NULL UNIQUE,"
        "  schema_name text NOT NULL,"
        "  table_name text NOT NULL,"
        "  owner_role text NOT NULL,"
        "  replay_role text NOT NULL,"
        "  pk_constraint text NOT NULL,"
        "  pk_columns text[] NOT NULL,"
        "  tenant_column text,"
        "  allow_ops text[] NOT NULL,"
        "  allow_pk_update boolean NOT NULL,"
        "  allow_partitioned boolean NOT NULL,"
        "  volatile_columns text[] NOT NULL,"
        "  topo_rank integer NOT NULL,"
        "  col_meta jsonb NOT NULL,"
        "  leaf_relids oid[] NOT NULL);",
        "CREATE TABLE pgcage.phantom_keys ("
        "  epoch integer PRIMARY KEY CONSTRAINT phantom_keys_epoch_check CHECK (epoch >= 1),"
        "  env_ipad bytea NOT NULL,"
        "  env_opad bytea NOT NULL,"
        "  img_ipad bytea NOT NULL,"
        "  img_opad bytea NOT NULL,"
        "  wal_ipad bytea NOT NULL,"
        "  wal_opad bytea NOT NULL,"
        "  signing boolean NOT NULL DEFAULT false,"
        "  created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),"
        "  verify_until timestamptz);",
        "CREATE UNIQUE INDEX phantom_keys_one_signing ON pgcage.phantom_keys (signing) WHERE signing;",
        "CREATE UNLOGGED TABLE pgcage.phantom_bind ("
        "  xid xid8 PRIMARY KEY,"
        "  login_oid oid NOT NULL,"
        "  tenant_id text COLLATE \"C\","
        "  preview_secret_hash bytea,"
        "  bound_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp());",
        "CREATE INDEX phantom_bind_bound_at_idx ON pgcage.phantom_bind (bound_at, xid);",
        # LOGGED sentinel table (NEVER UNLOGGED!)
        "CREATE TABLE pgcage.phantom_tx_gate ("
        "  xid xid8 PRIMARY KEY,"
        "  login_oid oid NOT NULL,"
        "  login_name name NOT NULL,"
        "  tenant_id text COLLATE \"C\" NOT NULL,"
        "  rows bigint NOT NULL DEFAULT 0 CONSTRAINT phantom_tx_gate_rows_check CHECK (rows >= 0),"
        "  bytes bigint NOT NULL DEFAULT 0 CONSTRAINT phantom_tx_gate_bytes_check CHECK (bytes >= 0),"
        "  stmts integer NOT NULL DEFAULT 0,"
        "  armed_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp());",
        # UNLOGGED backend-local refusal dedup markers (never commit a row / zero WAL; survive savepoint rollback,
        # pg_advisory_unlock_all, decoy advisory locks, revoked lock helpers, AND distinguish consecutive top-level XIDs!)
        "CREATE UNLOGGED TABLE pgcage.phantom_refuse_once ("
        "  xid xid8 NOT NULL);",
        "CREATE UNLOGGED SEQUENCE pgcage.phantom_refuse_seq MINVALUE 1 NO MAXVALUE;",
        # UNLOGGED streaming signed-effect log
        "CREATE UNLOGGED TABLE pgcage.phantom_cap ("
        "  xid xid8 NOT NULL,"
        "  mode \"char\" NOT NULL CONSTRAINT phantom_cap_mode_check CHECK (mode IN ('D', 'M')),"
        "  tkey text COLLATE \"C\" NOT NULL,"
        "  sgn smallint NOT NULL CONSTRAINT phantom_cap_sgn_check CHECK (sgn IN (-1, 1)),"
        "  pk text COLLATE \"C\" NOT NULL,"
        "  img jsonb NOT NULL);",
        "CREATE INDEX phantom_cap_xid_mode_idx ON pgcage.phantom_cap (xid, mode);",
        "CREATE TABLE pgcage.phantom_apply_ctx ("
        "  xid xid8 PRIMARY KEY,"
        "  action_uid uuid NOT NULL,"
        "  tenant_id text COLLATE \"C\" NOT NULL,"
        "  started_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp());",
        "CREATE TABLE pgcage.phantom_drafts ("
        "  draft_uid uuid PRIMARY KEY,"
        "  tenant_id text COLLATE \"C\" NOT NULL,"
        "  direction text NOT NULL CONSTRAINT phantom_drafts_direction_check CHECK (direction IN ('apply', 'undo')),"
        "  inverse_of_action_uid uuid,"
        "  operation_id text,"
        "  key_epoch integer NOT NULL CONSTRAINT phantom_drafts_key_epoch_fkey REFERENCES pgcage.phantom_keys(epoch),"
        "  login_name name NOT NULL,"
        "  actor text NOT NULL,"
        "  on_behalf_of text,"
        "  source_xid text NOT NULL,"
        "  nonce uuid NOT NULL,"
        "  diff_sha256 bytea NOT NULL CONSTRAINT phantom_drafts_diff_sha256_check CHECK (pg_catalog.octet_length(diff_sha256) = 32),"
        "  row_count integer NOT NULL CONSTRAINT phantom_drafts_row_count_check CHECK (row_count > 0),"
        "  byte_count integer NOT NULL,"
        "  plan_byte_count bigint NOT NULL,"
        "  tables_touched text[] NOT NULL,"
        "  summary jsonb NOT NULL,"
        "  preview_rows jsonb NOT NULL,"
        "  plan jsonb NOT NULL,"
        "  action_uid uuid CONSTRAINT phantom_drafts_action_uid_key UNIQUE,"
        "  created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),"
        "  expires_at timestamptz NOT NULL);",
        "CREATE UNIQUE INDEX phantom_drafts_nonce_uidx ON pgcage.phantom_drafts (key_epoch, nonce);",
        "CREATE INDEX phantom_drafts_gc_idx ON pgcage.phantom_drafts (expires_at, draft_uid) WHERE action_uid IS NULL;",
        "CREATE UNIQUE INDEX phantom_drafts_undo_op_uidx ON pgcage.phantom_drafts (tenant_id, actor, inverse_of_action_uid, operation_id) WHERE direction = 'undo' AND operation_id IS NOT NULL;",
        "CREATE TABLE pgcage.phantom_undo_journal ("
        "  undo_id uuid PRIMARY KEY,"
        "  action_uid uuid NOT NULL CONSTRAINT phantom_undo_journal_action_uid_key UNIQUE,"
        "  claim_generation integer NOT NULL CONSTRAINT phantom_undo_journal_claim_generation_check CHECK (claim_generation > 0),"
        "  provider_ref text COLLATE \"C\" NOT NULL,"
        "  draft_uid uuid NOT NULL CONSTRAINT phantom_undo_journal_draft_uid_fkey REFERENCES pgcage.phantom_drafts(draft_uid),"
        "  tenant_id text COLLATE \"C\" NOT NULL,"
        "  direction text NOT NULL CONSTRAINT phantom_undo_journal_direction_check CHECK (direction IN ('apply', 'undo')),"
        "  inverse_of_action_uid uuid CONSTRAINT phantom_undo_journal_inverse_of_key UNIQUE "
        "    CONSTRAINT phantom_undo_journal_inverse_of_fkey REFERENCES pgcage.phantom_undo_journal(action_uid),"
        "  diff_sha256 bytea NOT NULL CONSTRAINT phantom_undo_journal_diff_sha256_check CHECK (pg_catalog.octet_length(diff_sha256) = 32),"
        "  row_count integer NOT NULL,"
        "  before_images jsonb NOT NULL,"
        "  after_images jsonb NOT NULL,"
        "  applied_by text NOT NULL,"
        "  applied_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),"
        "  CONSTRAINT phantom_undo_journal_exec_key UNIQUE (action_uid, claim_generation, provider_ref),"
        "  CONSTRAINT phantom_undo_journal_provider_ref_check CHECK (provider_ref = 'phantom:' || draft_uid::pg_catalog.text || ':' || pg_catalog.encode(diff_sha256, 'hex')),"
        "  CONSTRAINT phantom_undo_journal_action_fk FOREIGN KEY (action_uid, claim_generation, provider_ref) "
        "    REFERENCES pgcage.actions (phantom_exec_uid, phantom_exec_gen, phantom_exec_ref) "
        "    MATCH FULL DEFERRABLE INITIALLY DEFERRED);",
        # Mutual deferred MATCH FULL FK back from pgcage.actions -> pgcage.phantom_undo_journal
        "ALTER TABLE pgcage.actions ADD CONSTRAINT actions_phantom_undo_fk "
        "  FOREIGN KEY (phantom_exec_uid, phantom_exec_gen, phantom_exec_ref) "
        "  REFERENCES pgcage.phantom_undo_journal (action_uid, claim_generation, provider_ref) "
        "  MATCH FULL DEFERRABLE INITIALLY DEFERRED;",
    ]

    # Seed phantom_meta (monitored_relids dynamically resolved by schema.table + partitions at install time!)
    rel_lookup_parts = [
        f"(SELECT c.oid FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
        f"WHERE n.nspname = {_lit(tc.schema)} AND c.relname = {_lit(tc.table)})"
        for tc in sorted(pcat.tables.values(), key=lambda x: x.key)
    ]
    monitored_expr = (
        f"ARRAY(WITH RECURSIVE pt AS ("
        f"SELECT x.oid FROM (VALUES {', '.join(f'({p})' for p in rel_lookup_parts)}) AS x(oid) WHERE x.oid IS NOT NULL "
        f"UNION ALL "
        f"SELECT i.inhrelid FROM pg_catalog.pg_inherits i JOIN pt ON i.inhparent = pt.oid"
        f") SELECT DISTINCT oid FROM pt ORDER BY oid)"
    )
    out.append(
        f"INSERT INTO pgcage.phantom_meta (schema_version, topology, max_rows, max_capture_rows, "
        f"max_diff_bytes, max_row_bytes, draft_ttl_seconds, approval_ttl_seconds, monitored_relids) "
        f"VALUES ({PHANTOM_SCHEMA_VERSION}, {_lit(ph.topology)}, {ph.max_rows}, {ph.max_capture_rows}, "
        f"{ph.max_diff_bytes}, {ph.max_row_bytes}, {ph.draft_ttl_seconds}, {ph.approval_ttl_seconds}, {monitored_expr});"
    )

    # Seed phantom_logins (OID looked up live from pg_roles!)
    for lkey, lspec in sorted(ph.logins.items()):
        rname = roles.phantom_login_role(lkey)
        tenants_list = list(lspec.tenants) if lspec.tenants else [SINGLE_TENANT_SENTINEL]
        tenants_arr = "ARRAY[" + ", ".join(_lit(t) for t in tenants_list) + "]::pg_catalog.text[]"
        tables_list = list(lspec.tables) if lspec.tables else sorted(ph.tables.keys())
        tables_arr = "ARRAY[" + ", ".join(_lit(t) for t in tables_list) + "]::pg_catalog.text[]"
        out.append(
            f"INSERT INTO pgcage.phantom_logins (role_oid, rolname, login_key, actor, on_behalf_of, tenants, tables) "
            f"SELECT r.oid, r.rolname, {_lit(lkey)}, {_lit(lspec.actor)}, {_lit(lspec.on_behalf_of)}, {tenants_arr}, {tables_arr} "
            f"FROM pg_catalog.pg_roles r WHERE r.rolname = {_lit(rname)};"
        )

    # Seed phantom_tables
    for tkey in sorted(pcat.tables.keys()):
        tc = pcat.tables[tkey]
        tbl = ph.tables[tkey]
        pk_arr = "ARRAY[" + ", ".join(_lit(c) for c in tbl.key_columns) + "]::pg_catalog.text[]"
        ops_arr = "ARRAY[" + ", ".join(_lit(o) for o in tbl.allow_ops) + "]::pg_catalog.text[]"
        vol_arr = (
            "ARRAY[" + ", ".join(_lit(c) for c in tbl.volatile) + "]::pg_catalog.text[]"
            if tbl.volatile else "ARRAY[]::pg_catalog.text[]"
        )
        col_meta_json = json.dumps([c.to_meta() for c in tc.columns], sort_keys=True, separators=(",", ":"))
        leaf_expr = (
            f"ARRAY(WITH RECURSIVE pt AS ("
            f"SELECT c.oid FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {_lit(tc.schema)} AND c.relname = {_lit(tc.table)} "
            f"UNION ALL SELECT i.inhrelid FROM pg_catalog.pg_inherits i JOIN pt ON i.inhparent = pt.oid"
            f") SELECT DISTINCT oid FROM pt ORDER BY oid)"
        )
        out.append(
            f"INSERT INTO pgcage.phantom_tables (table_key, relid, schema_name, table_name, owner_role, replay_role, "
            f"pk_constraint, pk_columns, tenant_column, allow_ops, allow_pk_update, allow_partitioned, "
            f"volatile_columns, topo_rank, col_meta, leaf_relids) "
            f"SELECT {_lit(tkey)}, c.oid, {_lit(tc.schema)}, {_lit(tc.table)}, {_lit(tc.owner)}, "
            f"{_lit(roles.phantom_replay_role(tkey))}, {_lit(tc.pk_constraint)}, {pk_arr}, "
            f"{_lit(tbl.tenant_column)}, {ops_arr}, {_lit(tbl.allow_pk_update)}, {_lit(tbl.allow_partitioned)}, "
            f"{vol_arr}, {tc.topo_rank}, {_lit(col_meta_json)}::pg_catalog.jsonb, {leaf_expr} "
            f"FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {_lit(tc.schema)} AND c.relname = {_lit(tc.table)};"
        )

    # Counts-only security_barrier invariant view (owned by _owner, SELECT ONLY to _auditor)
    out.extend([
        render_phantom_invariant_view_sql(),
        "REVOKE ALL ON pgcage.v_phantom_invariants FROM PUBLIC;",
        f"GRANT SELECT ON pgcage.v_phantom_invariants TO {_q(roles.auditor)};",
    ])
    return out


def render_phantom_invariant_view_sql(*, view_name: str = "pgcage.v_phantom_invariants", temp: bool = False) -> str:
    """Render `CREATE [TEMP | OR REPLACE] VIEW ... v_phantom_invariants` (shared by compiler & v5_manifest)."""
    v_body = enforce_only_ledger_tables("""
      SELECT
        (SELECT pg_catalog.count(*)::pg_catalog.int8 FROM pgcage.actions a
          WHERE a.status = 'EXECUTED' AND a.verb IN ('phantom_apply', 'phantom_undo')
            AND NOT EXISTS (SELECT 1 FROM pgcage.phantom_undo_journal j
                             WHERE j.action_uid = a.action_uid
                               AND j.claim_generation = a.claim_generation
                               AND j.provider_ref = a.external_ref)) AS orphan_phantom_exec_actions,
        (SELECT pg_catalog.count(*)::pg_catalog.int8 FROM pgcage.phantom_undo_journal j
          WHERE NOT EXISTS (SELECT 1 FROM pgcage.actions a
                             WHERE a.action_uid = j.action_uid
                               AND a.status = 'EXECUTED'
                               AND a.verb IN ('phantom_apply', 'phantom_undo')
                               AND a.claim_generation = j.claim_generation
                               AND a.external_ref = j.provider_ref)) AS orphan_undo_journal_rows,
        (SELECT pg_catalog.count(*)::pg_catalog.int8 FROM pgcage.phantom_undo_journal j
          WHERE j.provider_ref IS DISTINCT FROM ('phantom:' || j.draft_uid::pg_catalog.text || ':' || pg_catalog.encode(j.diff_sha256, 'hex'))) AS bad_provider_ref,
        (CASE WHEN (SELECT pg_catalog.count(*) FROM pgcage.phantom_keys WHERE signing) = 1 THEN 0::pg_catalog.int8 ELSE 1::pg_catalog.int8 END) AS multiple_signing_keys,
        (SELECT pg_catalog.count(*)::pg_catalog.int8 FROM pgcage.phantom_logins pl
          WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.oid = pl.role_oid AND r.rolname = pl.rolname)) AS login_oid_drift,
        (SELECT pg_catalog.count(*)::pg_catalog.int8 FROM pgcage.phantom_drafts d
          WHERE d.action_uid IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM pgcage.actions a WHERE a.action_uid = d.action_uid)) AS bound_draft_mismatch,
        (SELECT pg_catalog.count(*)::pg_catalog.int8 FROM pgcage.phantom_tx_gate) AS lingering_tx_gate_rows
    """).strip()
    if temp:
        return f"CREATE TEMP VIEW {view_name} WITH (security_barrier = true) AS\n{v_body};"
    return f"CREATE OR REPLACE VIEW {view_name} WITH (security_barrier = true) AS\n{v_body};"


def render_phantom_routines(
    spec: CageSpec,
    roles: V5RoleRegistry,
    pcat: PhantomCatalog,
    *,
    render_routine_fn: Any,
    coord_preamble_sql: str,
    action_grants_revoked_sql: str,
    meta_out: dict[str, dict[str, Any]],
    pg_major: int | None = None,
) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Render all phantom SQL routines grouped by owner role, returning `(stmts_by_role, digests)`.

    Groups:
      - `owner`: HMAC helpers, `_ph_fold`, `_ph_admit`, `_ph_lock_claim`, `_ph_img_pads`, `phantom_verify_refusal_v1`, key seed
      - `phantom_fn`: `_ph_mode`, `phantom_tenant`, `_ph_check_attempt_budget`, `_ph_arm_gate`, `_ph_gate_refuse`,
                      per-table `_ph_cap_<tkey>_{ins,upd,del}` & `_ph_trunc_<tkey>`, `phantom_begin_v1`,
                      `phantom_status_v1`, `phantom_preview_v1`, `phantom_propose_v1`, `phantom_undo_propose_v1`,
                      `phantom_draft_v1`, `phantom_history_v1`, plus gate trigger attachment
      - `replay:<tkey>`: `_ph_lock_<tkey>`, `_ph_exec_ins_<tkey>`, `_ph_exec_upd_<tkey>`, `_ph_exec_del_<tkey>`
      - `applier_fn`: `phantom_apply_v1`
      - `reaper`: `phantom_reap_v1` (when `roles.phantom_reaper` is True)
    """
    assert spec.phantom is not None
    compat = phantom_pg_compat(pg_major)
    ph = spec.phantom
    stmts: dict[str, list[str]] = {"owner": [], "phantom_fn": [], "applier_fn": [], "reaper": []}
    digests: dict[str, str] = {}

    def add(
        group: str,
        sig_key: str,
        header: str,
        body: str,
        *,
        owner: str,
        tag: str,
        grantees: list[str],
        lang: str = "plpgsql",
        volatility: str = "VOLATILE",
        secdef: bool = True,
        lock_timeout: str | None = "2s",
        definer_guard: str | None = None,
        canonical_gucs: bool = True,
    ) -> None:
        s, d, m = render_routine_fn(
            header,
            body,
            owner=owner,
            tag=tag,
            lang=lang,
            volatility=volatility,
            secdef=secdef,
            lock_timeout=lock_timeout,
            definer_guard=definer_guard,
            extra_settings=PHANTOM_CANONICAL_EXTRA_GUCS if canonical_gucs else None,
        )
        stmts.setdefault(group, []).append(s)
        stmts[group].append(f"REVOKE ALL ON FUNCTION {sig_key} FROM PUBLIC;")
        if grantees:
            stmts[group].append(f"GRANT EXECUTE ON FUNCTION {sig_key} TO {', '.join(_q(g) for g in sorted(set(grantees)))};")
        digests[sig_key] = d
        m["execute_grantees"] = sorted(set(grantees))
        meta_out[sig_key] = m

    # ------------------------------------------------------------------
    # 1. OWNER-OWNED ROUTINES
    # ------------------------------------------------------------------
    add(
        "owner",
        "pgcage._ph_hmac_pads(bytea)",
        "pgcage._ph_hmac_pads(p_key bytea) RETURNS TABLE(ipad bytea, opad bytea)",
        """
        DECLARE
          v_k bytea;
          v_i bytea := ''::bytea;
          v_o bytea := ''::bytea;
          v_b integer;
          v_idx integer;
        BEGIN
          IF pg_catalog.octet_length(p_key) > 64 THEN
            v_k := pg_catalog.sha256(p_key);
          ELSE
            v_k := p_key;
          END IF;
          v_k := v_k || pg_catalog.decode(pg_catalog.repeat('00', 64 - pg_catalog.octet_length(v_k)), 'hex');
          FOR v_idx IN 0..63 LOOP
            v_b := pg_catalog.get_byte(v_k, v_idx);
            v_i := v_i || pg_catalog.set_byte('\\x00'::bytea, 0, v_b # 54);
            v_o := v_o || pg_catalog.set_byte('\\x00'::bytea, 0, v_b # 92);
          END LOOP;
          ipad := v_i;
          opad := v_o;
          RETURN NEXT;
        END
        """,
        owner=roles.owner, tag="ph_hmac_pads", grantees=[roles.phantom_fn, roles.applier_fn],
        volatility="IMMUTABLE", secdef=False, lock_timeout=None,
    )

    add(
        "owner",
        "pgcage._ph_hmac_hex(bytea,bytea,bytea)",
        "pgcage._ph_hmac_hex(p_ipad bytea, p_opad bytea, p_msg bytea) RETURNS text",
        "SELECT pg_catalog.encode(pg_catalog.sha256(p_opad || pg_catalog.sha256(p_ipad || p_msg)), 'hex')",
        owner=roles.owner, tag="ph_hmac_hex", grantees=[roles.phantom_fn, roles.applier_fn, *roles.phantom_replay_roles],
        lang="sql", volatility="IMMUTABLE", secdef=False, lock_timeout=None,
    )

    add(
        "owner",
        "pgcage._ph_hmac_eq(text,text)",
        "pgcage._ph_hmac_eq(p_a text, p_b text) RETURNS boolean",
        """
        DECLARE
          v_ba bytea;
          v_bb bytea;
          v_diff integer := 0;
          v_i integer;
        BEGIN
          IF p_a IS NULL OR p_b IS NULL OR p_a !~ '^[0-9a-f]{64}$' OR p_b !~ '^[0-9a-f]{64}$' THEN
            RETURN false;
          END IF;
          BEGIN
            v_ba := pg_catalog.decode(p_a, 'hex');
            v_bb := pg_catalog.decode(p_b, 'hex');
          EXCEPTION WHEN OTHERS THEN
            RETURN false;
          END;
          IF pg_catalog.octet_length(v_ba) <> 32 OR pg_catalog.octet_length(v_bb) <> 32 THEN
            RETURN false;
          END IF;
          FOR v_i IN 0..31 LOOP
            v_diff := v_diff | (pg_catalog.get_byte(v_ba, v_i) # pg_catalog.get_byte(v_bb, v_i));
          END LOOP;
          RETURN v_diff = 0;
        END
        """,
        owner=roles.owner, tag="ph_hmac_eq", grantees=[roles.phantom_fn, roles.applier_fn, *roles.phantom_replay_roles],
        volatility="IMMUTABLE", secdef=False, lock_timeout=None,
    )

    add(
        "owner",
        "pgcage._ph_mask_val(text,text)",
        "pgcage._ph_mask_val(p_val text, p_mask text) RETURNS text",
        """
        DECLARE
          v_at integer;
        BEGIN
          IF p_val IS NULL THEN
            RETURN NULL;
          END IF;
          IF p_mask = 'plain' THEN
            RETURN p_val;
          ELSIF p_mask = 'redact' THEN
            RETURN '***';
          ELSIF p_mask = 'last4' THEN
            IF pg_catalog.char_length(p_val) <= 4 THEN
              RETURN '***';
            END IF;
            RETURN '***' || pg_catalog.right(p_val, 4);
          ELSIF p_mask = 'email' THEN
            v_at := pg_catalog.strpos(p_val, '@');
            IF v_at > 1 THEN
              RETURN pg_catalog.left(p_val, 1) || '***' || pg_catalog.substr(p_val, v_at);
            END IF;
            RETURN '***';
          ELSIF p_mask = 'year' THEN
            IF p_val ~ '^[0-9]{4}-' THEN
              RETURN pg_catalog.left(p_val, 4);
            END IF;
            RETURN '***';
          END IF;
          RETURN '***';
        END
        """,
        owner=roles.owner, tag="ph_mask_val", grantees=[roles.phantom_fn],
        volatility="IMMUTABLE", secdef=False, lock_timeout=None,
    )

    # Seed epoch 1 HMAC pads using CSPRNG (gen_random_uuid) right after _ph_hmac_pads exists
    stmts["owner"].append(
        f"CREATE CONSTRAINT TRIGGER {PHANTOM_UNDO_DURABILITY_TRIGGER} "
        "  AFTER INSERT ON pgcage.phantom_undo_journal "
        "  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "  EXECUTE FUNCTION pgcage._check_receipt_durability_at_commit();"
    )
    stmts["owner"].append(
        "INSERT INTO pgcage.phantom_keys (epoch, env_ipad, env_opad, img_ipad, img_opad, wal_ipad, wal_opad, signing) "
        "SELECT 1, e.ipad, e.opad, i.ipad, i.opad, w.ipad, w.opad, true "
        "FROM pgcage._ph_hmac_pads(pg_catalog.sha256(pg_catalog.decode("
        "pg_catalog.replace(pg_catalog.gen_random_uuid()::text, '-', '') || "
        "pg_catalog.replace(pg_catalog.gen_random_uuid()::text, '-', ''), 'hex'))) e, "
        "pgcage._ph_hmac_pads(pg_catalog.sha256(pg_catalog.decode("
        "pg_catalog.replace(pg_catalog.gen_random_uuid()::text, '-', '') || "
        "pg_catalog.replace(pg_catalog.gen_random_uuid()::text, '-', ''), 'hex'))) i, "
        "pgcage._ph_hmac_pads(pg_catalog.sha256(pg_catalog.decode("
        "pg_catalog.replace(pg_catalog.gen_random_uuid()::text, '-', '') || "
        "pg_catalog.replace(pg_catalog.gen_random_uuid()::text, '-', ''), 'hex'))) w;"
    )

    # Commutative multiset telescoping fold (Stage 1C Addendum #6: raises XX000 PHANTOM_FOLD_INVARIANT on violation)
    add(
        "owner",
        'pgcage._ph_fold(xid8,"char")',
        'pgcage._ph_fold(p_xid xid8, p_mode "char") RETURNS TABLE(tkey text, pk text, op text, before_img jsonb, after_img jsonb)',
        """
        DECLARE
          v_bad boolean;
        BEGIN
          WITH net AS (
            SELECT c.tkey, c.pk, c.img, pg_catalog.sum(c.sgn)::pg_catalog.int8 AS n
              FROM pgcage.phantom_cap c
             WHERE c.xid = p_xid AND c.mode = p_mode
             GROUP BY c.tkey, c.pk, c.img
            HAVING pg_catalog.sum(c.sgn) <> 0
          ),
          per_key AS (
            SELECT net.tkey, net.pk,
                   pg_catalog.bool_and(net.n IN (-1, 1)) AS unit_ok,
                   pg_catalog.count(*) FILTER (WHERE net.n = -1) AS n_before,
                   pg_catalog.count(*) FILTER (WHERE net.n = 1) AS n_after
              FROM net
             GROUP BY net.tkey, net.pk
          )
          SELECT EXISTS (
            SELECT 1 FROM per_key WHERE NOT unit_ok OR n_before > 1 OR n_after > 1
          ) INTO v_bad;
          IF v_bad THEN
            RAISE EXCEPTION 'PHANTOM_FOLD_INVARIANT' USING ERRCODE = 'XX000';
          END IF;

          RETURN QUERY
          WITH net AS (
            SELECT c.tkey, c.pk, c.img, pg_catalog.sum(c.sgn)::pg_catalog.int8 AS n
              FROM pgcage.phantom_cap c
             WHERE c.xid = p_xid AND c.mode = p_mode
             GROUP BY c.tkey, c.pk, c.img
            HAVING pg_catalog.sum(c.sgn) <> 0
          ),
          collapsed AS (
            SELECT net.tkey, net.pk,
                   (pg_catalog.array_agg(net.img) FILTER (WHERE net.n = -1))[1] AS b_img,
                   (pg_catalog.array_agg(net.img) FILTER (WHERE net.n = 1))[1] AS a_img
              FROM net
             GROUP BY net.tkey, net.pk
          )
          SELECT col.tkey::pg_catalog.text,
                 col.pk::pg_catalog.text,
                 CASE
                   WHEN col.b_img IS NULL THEN 'I'
                   WHEN col.a_img IS NULL THEN 'D'
                   ELSE 'U'
                 END::pg_catalog.text,
                 col.b_img,
                 col.a_img
            FROM collapsed col
            JOIN pgcage.phantom_tables pt ON pt.table_key = col.tkey
           ORDER BY pt.topo_rank, col.tkey COLLATE "C", col.pk COLLATE "C";
        END
        """,
        owner=roles.owner, tag="ph_fold", grantees=[roles.phantom_fn, roles.applier_fn],
        volatility="STABLE", secdef=False, lock_timeout=None,
    )

    # _ph_img_pads: exposes ONLY img_ipad/img_opad to applier_fn (never env/wal keys!)
    add(
        "owner",
        "pgcage._ph_img_pads(integer)",
        "pgcage._ph_img_pads(p_epoch integer) RETURNS TABLE(img_ipad bytea, img_opad bytea)",
        """
        BEGIN
          RETURN QUERY
          SELECT k.img_ipad, k.img_opad
            FROM pgcage.phantom_keys k
           WHERE k.epoch = p_epoch
             AND (k.signing OR (k.verify_until IS NOT NULL AND k.verify_until > pg_catalog.clock_timestamp()));
        END
        """,
        owner=roles.owner, tag="ph_img_pads", grantees=[roles.applier_fn],
        volatility="STABLE", secdef=True,
    )

    # _ph_admit: called by _v_phantom_apply / _v_phantom_undo (writer_fn) to lock & bind draft_uid + actor/obo + target + row/byte bounds
    add(
        "owner",
        "pgcage._ph_admit(text,text,uuid,text,bigint,uuid,text,text,uuid)",
        "pgcage._ph_admit(p_verb text, p_tenant text, p_draft_uid uuid, p_diff_sha256_hex text, p_row_count bigint, "
        "p_action_uid uuid, p_actor text, p_on_behalf_of text, p_target_action_uid uuid) RETURNS void",
        f"""
        DECLARE
          v_d pgcage.phantom_drafts;
          v_exp_dir text;
        BEGIN
          IF p_verb = 'phantom_apply' THEN
            v_exp_dir := 'apply';
          ELSIF p_verb = 'phantom_undo' THEN
            v_exp_dir := 'undo';
          ELSE
            RAISE EXCEPTION 'PHANTOM_DRAFT_MISMATCH' USING ERRCODE = '22023';
          END IF;

          SELECT * INTO v_d FROM pgcage.phantom_drafts d WHERE d.draft_uid = p_draft_uid FOR UPDATE;
          IF NOT FOUND OR v_d.tenant_id <> p_tenant THEN
            RAISE EXCEPTION 'PHANTOM_DRAFT_NOT_FOUND' USING ERRCODE = 'P0404';
          END IF;
          IF v_d.actor IS DISTINCT FROM p_actor
             OR COALESCE(v_d.on_behalf_of, '') IS DISTINCT FROM COALESCE(p_on_behalf_of, '') THEN
            RAISE EXCEPTION 'PHANTOM_ACTOR_MISMATCH' USING ERRCODE = '42501';
          END IF;
          IF v_d.direction <> v_exp_dir
             OR pg_catalog.encode(v_d.diff_sha256, 'hex') <> p_diff_sha256_hex
             OR v_d.row_count::pg_catalog.int8 <> p_row_count THEN
            RAISE EXCEPTION 'PHANTOM_DRAFT_MISMATCH' USING ERRCODE = '22023';
          END IF;
          IF v_d.direction = 'apply' AND v_d.plan_byte_count > {ph.max_diff_bytes} THEN
            RAISE EXCEPTION 'PHANTOM_BYTE_BUDGET' USING ERRCODE = '54000';
          END IF;
          IF v_d.direction = 'undo' AND v_d.plan_byte_count > {min(max(ph.max_diff_bytes * 4 + 131072, ph.max_rows * ph.max_row_bytes * 2 + 131072), 67108864)} THEN
            RAISE EXCEPTION 'PHANTOM_BYTE_BUDGET' USING ERRCODE = '54000';
          END IF;
          IF v_d.expires_at <= pg_catalog.clock_timestamp() THEN
            RAISE EXCEPTION 'PHANTOM_DRAFT_EXPIRED' USING ERRCODE = 'P0410';
          END IF;
          IF v_d.action_uid IS NOT NULL THEN
            RAISE EXCEPTION 'PHANTOM_DRAFT_ALREADY_BOUND' USING ERRCODE = 'P0409';
          END IF;
          IF v_d.direction = 'undo' THEN
            IF p_target_action_uid IS NULL OR v_d.inverse_of_action_uid IS DISTINCT FROM p_target_action_uid THEN
              RAISE EXCEPTION 'PHANTOM_DRAFT_MISMATCH' USING ERRCODE = '22023';
            END IF;
            IF EXISTS (
              SELECT 1 FROM pgcage.phantom_undo_journal j
               WHERE j.inverse_of_action_uid = v_d.inverse_of_action_uid
            ) THEN
              RAISE EXCEPTION 'PHANTOM_ALREADY_UNDONE' USING ERRCODE = 'P0409';
            END IF;
          END IF;

          UPDATE pgcage.phantom_drafts
             SET action_uid = p_action_uid
           WHERE draft_uid = p_draft_uid;
        END
        """,
        owner=roles.owner, tag="ph_admit", grantees=[roles.writer_fn],
        volatility="VOLATILE", secdef=True,
    )

    # _ph_lock_claim: called by phantom_apply_v1 (applier_fn) to lock actions FOR UPDATE & validate claim/grant/pause/draft
    add(
        "owner",
        "pgcage._ph_lock_claim(uuid,integer,uuid)",
        "pgcage._ph_lock_claim(p_action_uid uuid, p_claim_generation integer, p_expected_draft_uid uuid) RETURNS jsonb",
        f"""
        DECLARE
          v_a pgcage.actions;
          v_d pgcage.phantom_drafts;
          v_j pgcage.phantom_undo_journal;
          v_now timestamptz;
        BEGIN
          IF p_action_uid IS NULL OR p_claim_generation IS NULL OR p_claim_generation < 1 OR p_expected_draft_uid IS NULL THEN
            RAISE EXCEPTION 'BAD_ARGS' USING ERRCODE = '22023';
          END IF;
          SELECT * INTO v_a FROM pgcage.actions a WHERE a.action_uid = p_action_uid FOR UPDATE;
          IF NOT FOUND OR v_a.verb NOT IN ('phantom_apply', 'phantom_undo') THEN
            RAISE EXCEPTION 'ACTION_NOT_FOUND' USING ERRCODE = 'P0404';
          END IF;
          -- Sample clock AFTER acquiring the blocking row lock (Sol P1-07)
          v_now := pg_catalog.clock_timestamp();

          -- Idempotent replay path if this exact generation already executed
          IF v_a.status = 'EXECUTED' AND v_a.claim_generation = p_claim_generation THEN
            SELECT * INTO v_j FROM pgcage.phantom_undo_journal j
             WHERE j.action_uid = p_action_uid AND j.claim_generation = p_claim_generation;
            IF NOT FOUND OR v_j.draft_uid <> p_expected_draft_uid THEN
              RAISE EXCEPTION 'PHANTOM_DRAFT_MISMATCH' USING ERRCODE = '22023';
            END IF;
            RETURN pg_catalog.jsonb_build_object(
              'ok', true, 'status', 'REPLAY', 'action_uid', v_j.action_uid,
              'draft_uid', v_j.draft_uid, 'undo_id', v_j.undo_id,
              'provider_ref', v_j.provider_ref, 'row_count', v_j.row_count
            );
          END IF;

          IF v_a.status <> 'CLAIMED'
             OR v_a.claim_generation IS DISTINCT FROM p_claim_generation
             OR v_a.claimed_until IS NULL
             OR v_a.claimed_until <= v_now THEN
            RAISE EXCEPTION 'PHANTOM_CLAIM_STALE' USING ERRCODE = 'P0409';
          END IF;

          IF EXISTS (
            SELECT 1 FROM pgcage.tenant_limits tl
             WHERE tl.tenant_id = v_a.tenant_id AND tl.pool = v_a.pool AND tl.paused
          ) THEN
            RAISE EXCEPTION 'PAUSED' USING ERRCODE = 'P0423';
          END IF;

          IF {action_grants_revoked_sql} THEN
            RAISE EXCEPTION 'PHANTOM_CLAIM_STALE' USING ERRCODE = 'P0409';
          END IF;

          IF (v_a.args ->> 'draft_uid')::pg_catalog.uuid IS DISTINCT FROM p_expected_draft_uid THEN
            RAISE EXCEPTION 'PHANTOM_DRAFT_MISMATCH' USING ERRCODE = '22023';
          END IF;

          SELECT * INTO v_d FROM pgcage.phantom_drafts d
           WHERE d.draft_uid = p_expected_draft_uid AND d.action_uid = p_action_uid FOR UPDATE;
          IF NOT FOUND OR v_d.tenant_id <> v_a.tenant_id
             OR v_d.actor IS DISTINCT FROM v_a.requested_by
             OR COALESCE(v_d.on_behalf_of, '') IS DISTINCT FROM COALESCE(v_a.on_behalf_of, '')
             OR pg_catalog.encode(v_d.diff_sha256, 'hex') <> (v_a.args ->> 'diff_sha256')
             OR v_d.row_count::pg_catalog.int8 <> v_a.amount THEN
            RAISE EXCEPTION 'PHANTOM_DRAFT_MISMATCH' USING ERRCODE = '22023';
          END IF;

          IF v_d.direction = 'undo' THEN
            IF v_d.inverse_of_action_uid IS NULL
               OR (v_a.args ->> 'target_action_uid')::pg_catalog.uuid IS DISTINCT FROM v_d.inverse_of_action_uid THEN
              RAISE EXCEPTION 'PHANTOM_DRAFT_MISMATCH' USING ERRCODE = '22023';
            END IF;
            -- Serialize concurrent undo attempts against the target journal row (Sol P1-14)
            PERFORM 1 FROM pgcage.phantom_undo_journal j0
             WHERE j0.action_uid = v_d.inverse_of_action_uid FOR UPDATE;
            IF EXISTS (
              SELECT 1 FROM pgcage.phantom_undo_journal j2
               WHERE j2.inverse_of_action_uid = v_d.inverse_of_action_uid
            ) THEN
              RAISE EXCEPTION 'PHANTOM_ALREADY_UNDONE' USING ERRCODE = 'P0409';
            END IF;
          END IF;

          RETURN pg_catalog.jsonb_build_object(
            'status', 'PROCEED',
            'tenant_id', v_a.tenant_id,
            'verb', v_a.verb,
            'direction', v_d.direction,
            'draft_uid', v_d.draft_uid,
            'key_epoch', v_d.key_epoch,
            'diff_sha256', pg_catalog.encode(v_d.diff_sha256, 'hex'),
            'row_count', v_d.row_count,
            'inverse_of_action_uid', v_d.inverse_of_action_uid,
            'requested_by', v_a.requested_by,
            'approved_by', v_a.approved_by,
            'plan', v_d.plan
          );
        END
        """,
        owner=roles.owner, tag="ph_lock_claim", grantees=[roles.applier_fn],
        volatility="VOLATILE", secdef=True,
    )

    # phantom_verify_refusal_v1 (auditor verifies WAL pgcage.refused HMAC receipt without ever reading keys!)
    add(
        "owner",
        V5_SIG_PHANTOM_VERIFY_REFUSAL,
        "pgcage_api.phantom_verify_refusal_v1(p_payload_text text, p_mac text) RETURNS boolean",
        f"""
        DECLARE
          v_obj jsonb;
          v_epoch integer;
          v_install text;
          v_k record;
          v_calc text;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.auditor)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          {coord_preamble_sql}
          IF p_payload_text IS NULL OR p_mac IS NULL THEN
            RETURN false;
          END IF;
          BEGIN
            v_obj := p_payload_text::pg_catalog.jsonb;
            v_epoch := (v_obj ->> 'epoch')::pg_catalog.int4;
          EXCEPTION WHEN OTHERS THEN
            RETURN false;
          END;
          SELECT installation_id::pg_catalog.text INTO v_install FROM pgcage.install_meta LIMIT 1;
          IF v_obj ->> 'install' IS DISTINCT FROM v_install OR v_obj ->> 'kind' IS DISTINCT FROM 'refused' THEN
            RETURN false;
          END IF;
          SELECT k.wal_ipad, k.wal_opad INTO v_k
            FROM pgcage.phantom_keys k
           WHERE k.epoch = v_epoch;
          IF NOT FOUND THEN
            RETURN false;
          END IF;
          v_calc := pgcage._ph_hmac_hex(v_k.wal_ipad, v_k.wal_opad, pg_catalog.convert_to(p_payload_text, 'UTF8'::pg_catalog.name));
          RETURN pgcage._ph_hmac_eq(v_calc, p_mac);
        END
        """,
        owner=roles.owner, tag="ph_verify_refusal", grantees=[roles.auditor],
        volatility="VOLATILE", secdef=True,
    )

    # ------------------------------------------------------------------
    # 2. PHANTOM_FN-OWNED ROUTINES (Gate, Capture Triggers, Session & Propose RPCs)
    # ------------------------------------------------------------------
    add(
        "phantom_fn",
        "pgcage._ph_mode()",
        'pgcage._ph_mode() RETURNS TABLE(mode "char", login_oid oid, login_name name, actor text, on_behalf_of text, tenants text[], tables text[])',
        """
        DECLARE
          v_xid xid8;
          v_sess_name name := session_user::pg_catalog.name;
          v_sess_oid oid;
          v_set_role text;
          v_set_oid oid;
          v_rec record;
        BEGIN
          IF NOT EXISTS (SELECT 1 FROM pgcage.phantom_logins) THEN
            RAISE EXCEPTION 'PHANTOM_GATE_UNAVAILABLE' USING ERRCODE = '55000';
          END IF;

          v_xid := pg_catalog.pg_current_xact_id_if_assigned();
          IF v_xid IS NOT NULL AND EXISTS (
            SELECT 1 FROM pgcage.phantom_apply_ctx ctx WHERE ctx.xid = v_xid
          ) THEN
            mode := 'M'; login_oid := 0::oid; login_name := ''::name; actor := ''; on_behalf_of := NULL; tenants := NULL; tables := NULL;
            RETURN NEXT;
            RETURN;
          END IF;

          v_sess_oid := pg_catalog.to_regrole(pg_catalog.quote_ident(v_sess_name::pg_catalog.text))::pg_catalog.oid;
          IF v_sess_oid IS NOT NULL THEN
            SELECT pl.role_oid, pl.rolname, pl.actor, pl.on_behalf_of, pl.tenants, pl.tables INTO v_rec
              FROM pgcage.phantom_logins pl WHERE pl.role_oid = v_sess_oid;
            IF FOUND THEN
              mode := 'D'; login_oid := v_rec.role_oid; login_name := v_rec.rolname;
              actor := v_rec.actor; on_behalf_of := v_rec.on_behalf_of; tenants := v_rec.tenants; tables := v_rec.tables;
              RETURN NEXT;
              RETURN;
            END IF;
          END IF;

          -- Stage 1C Addendum #4: also catch SET LOCAL ROLE <phantom> (PostgREST/pooler pattern)!
          v_set_role := pg_catalog.current_setting('role');
          IF v_set_role IS NOT NULL AND v_set_role <> 'none' THEN
            v_set_oid := pg_catalog.to_regrole(pg_catalog.quote_ident(v_set_role))::pg_catalog.oid;
            IF v_set_oid IS NOT NULL THEN
              SELECT pl.role_oid, pl.rolname, pl.actor, pl.on_behalf_of, pl.tenants, pl.tables INTO v_rec
                FROM pgcage.phantom_logins pl WHERE pl.role_oid = v_set_oid;
              IF FOUND THEN
                mode := 'D'; login_oid := v_rec.role_oid; login_name := v_rec.rolname;
                actor := v_rec.actor; on_behalf_of := v_rec.on_behalf_of; tenants := v_rec.tenants; tables := v_rec.tables;
                RETURN NEXT;
                RETURN;
              END IF;
            END IF;
            IF EXISTS (SELECT 1 FROM pgcage.phantom_logins pl WHERE pl.rolname = v_set_role::pg_catalog.name) THEN
              RAISE EXCEPTION 'PHANTOM_LOGIN_OID_DRIFT' USING ERRCODE = '55000';
            END IF;
          END IF;

          -- Dropped & recreated phantom login with same rolname -> fail closed!
          IF EXISTS (SELECT 1 FROM pgcage.phantom_logins pl WHERE pl.rolname = v_sess_name) THEN
            RAISE EXCEPTION 'PHANTOM_LOGIN_OID_DRIFT' USING ERRCODE = '55000';
          END IF;

          mode := 'N'; login_oid := 0::oid; login_name := ''::name; actor := ''; on_behalf_of := NULL; tenants := NULL; tables := NULL;
          RETURN NEXT;
        END
        """,
        owner=roles.phantom_fn, tag="ph_mode", grantees=[],
        volatility="STABLE", secdef=True, lock_timeout=None, canonical_gucs=False,
    )

    # pgcage_api.phantom_tenant() — used in RLS policies (ZERO xid burn on read-only SELECT for single-tenant!)
    add(
        "phantom_fn",
        V5_SIG_PHANTOM_TENANT,
        "pgcage_api.phantom_tenant() RETURNS text",
        """
        DECLARE
          v_m record;
          v_xid xid8;
          v_t text;
        BEGIN
          SELECT * INTO v_m FROM pgcage._ph_mode();
          IF v_m.mode <> 'D' THEN
            RETURN NULL;
          END IF;
          IF pg_catalog.cardinality(v_m.tenants) = 1 THEN
            RETURN v_m.tenants[1];
          END IF;
          v_xid := pg_catalog.pg_current_xact_id_if_assigned();
          IF v_xid IS NULL THEN
            RETURN NULL;
          END IF;
          SELECT b.tenant_id INTO v_t FROM pgcage.phantom_bind b
           WHERE b.xid = v_xid AND b.login_oid = v_m.login_oid AND b.tenant_id IS NOT NULL;
          RETURN v_t;
        END
        """,
        owner=roles.phantom_fn, tag="ph_tenant", grantees=list(roles.phantom_login_roles),
        volatility="STABLE", secdef=True, lock_timeout=None,
    )

    # Layer 1 O(1) non-bypassable monotone attempt cap
    add(
        "phantom_fn",
        "pgcage._ph_check_attempt_budget()",
        "pgcage._ph_check_attempt_budget() RETURNS void",
        f"""
        DECLARE
          v_rids oid[];
          v_tot bigint;
        BEGIN
          IF pg_catalog.current_setting('track_counts') <> 'on' THEN
            RAISE EXCEPTION 'PHANTOM_TRACK_COUNTS_OFF' USING ERRCODE = '55000';
          END IF;
          SELECT m.monitored_relids INTO STRICT v_rids FROM pgcage.phantom_meta m;
          SELECT COALESCE(pg_catalog.sum(
                   pg_catalog.pg_stat_get_xact_tuples_inserted(r)
                 + pg_catalog.pg_stat_get_xact_tuples_updated(r)
                 + pg_catalog.pg_stat_get_xact_tuples_deleted(r)), 0)::pg_catalog.int8
            INTO v_tot
            FROM pg_catalog.unnest(v_rids) AS r;
          IF v_tot > {ph.max_capture_rows}::pg_catalog.int8 THEN
            RAISE EXCEPTION 'PHANTOM_ROW_BUDGET' USING ERRCODE = '54000';
          END IF;
        END
        """,
        owner=roles.phantom_fn, tag="ph_attempt_budget", grantees=[],
        volatility="VOLATILE", secdef=False, lock_timeout=None,
    )

    # Coherent gate arming (called ONLY AFTER INSERT INTO phantom_cap — strict diff-before-sentinel!)
    add(
        "phantom_fn",
        "pgcage._ph_arm_gate(xid8,oid,name,text,bigint,bigint)",
        "pgcage._ph_arm_gate(p_xid xid8, p_login_oid oid, p_login_name name, p_tenant text, p_add_rows bigint, p_add_bytes bigint) RETURNS void",
        f"""
        DECLARE
          v_existing_login oid;
          v_existing_tenant text;
          v_rows bigint;
          v_bytes bigint;
          v_stmts integer;
        BEGIN
          {coord_preamble_sql}
          INSERT INTO pgcage.phantom_tx_gate (xid, login_oid, login_name, tenant_id, rows, bytes, stmts)
          VALUES (p_xid, p_login_oid, p_login_name, p_tenant, p_add_rows, p_add_bytes, 1)
          ON CONFLICT (xid) DO UPDATE
            SET rows = pgcage.phantom_tx_gate.rows + EXCLUDED.rows,
                bytes = pgcage.phantom_tx_gate.bytes + EXCLUDED.bytes,
                stmts = pgcage.phantom_tx_gate.stmts + 1
          RETURNING login_oid, tenant_id, rows, bytes, stmts
            INTO v_existing_login, v_existing_tenant, v_rows, v_bytes, v_stmts;
          IF v_existing_login IS DISTINCT FROM p_login_oid OR v_existing_tenant IS DISTINCT FROM p_tenant THEN
            RAISE EXCEPTION 'PHANTOM_ROLE_SWITCH' USING ERRCODE = '42501';
          END IF;
          IF v_rows > {ph.max_capture_rows}::pg_catalog.int8 OR v_stmts > {ph.max_capture_rows} THEN
            RAISE EXCEPTION 'PHANTOM_ROW_BUDGET' USING ERRCODE = '54000';
          END IF;
          IF v_bytes > ({ph.max_diff_bytes}::pg_catalog.int8 * 4) THEN
            RAISE EXCEPTION 'PHANTOM_BYTE_BUDGET' USING ERRCODE = '54000';
          END IF;
        END
        """,
        owner=roles.phantom_fn, tag="ph_arm_gate", grantees=[],
        volatility="VOLATILE", secdef=False, lock_timeout=None,
    )

    # Unconditional 25P99 refusal constraint trigger (exact once-per-top-level-XID dedup across savepoints AND pipelined simple-query xids!)
    if compat.has_emit_message_flush is True:
        emit_wal_sql = """              PERFORM pg_catalog.pg_logical_emit_message(
                false,
                'pgcage.refused',
                pg_catalog.jsonb_build_object('payload', v_payload, 'mac', v_mac)::pg_catalog.text,
                true
              );"""
    elif compat.has_emit_message_flush is False:
        emit_wal_sql = """              PERFORM pg_catalog.pg_logical_emit_message(
                false,
                'pgcage.refused',
                pg_catalog.jsonb_build_object('payload', v_payload, 'mac', v_mac)::pg_catalog.text
              );"""
    else:
        emit_wal_sql = """              IF pg_catalog.current_setting('server_version_num')::pg_catalog.int4 >= 170000 THEN
                PERFORM pg_catalog.pg_logical_emit_message(
                  false,
                  'pgcage.refused',
                  pg_catalog.jsonb_build_object('payload', v_payload, 'mac', v_mac)::pg_catalog.text,
                  true
                );
              ELSE
                PERFORM pg_catalog.pg_logical_emit_message(
                  false,
                  'pgcage.refused',
                  pg_catalog.jsonb_build_object('payload', v_payload, 'mac', v_mac)::pg_catalog.text
                );
              END IF;"""

    add(
        "phantom_fn",
        "pgcage._ph_gate_refuse()",
        "pgcage._ph_gate_refuse() RETURNS trigger",
        f"""
        DECLARE
          v_g pgcage.phantom_tx_gate;
          v_k record;
          v_k1 record;
          v_install text;
          v_payload text;
          v_mac text;
          v_detail text := '';
          v_already boolean := false;
          v_adv_checked boolean := false;
          v_can_unlock_adv boolean := false;
          v_seq_defined boolean := false;
          v_seq_last bigint := 0;
          v_xid_key bigint := 0;
          v_cls integer;
          v_obj integer;
          v_cls_tag bytea;
          v_tag bytea;
        BEGIN
          IF TG_RELID <> 'pgcage.phantom_tx_gate'::pg_catalog.regclass THEN
            RAISE EXCEPTION 'PHANTOM_TRIGGER_MISUSE' USING ERRCODE = '42501';
          END IF;
          SELECT * INTO v_g FROM pgcage.phantom_tx_gate g WHERE g.xid = NEW.xid;
          IF NOT FOUND THEN
            v_g := NEW;
          END IF;
          BEGIN
            SELECT k.epoch, k.wal_ipad, k.wal_opad INTO STRICT v_k
              FROM pgcage.phantom_keys k WHERE k.signing;
            -- Pin dedup lock class & object IDs to epoch=1 HMACs (Sol P1-3 + Neon P1-1 + Neon P1-3:
            -- rotation-independent, zero raw key bits exposed in pg_locks, strict ShareLock filter!)
            SELECT k1.wal_ipad, k1.wal_opad INTO STRICT v_k1
              FROM pgcage.phantom_keys k1 WHERE k1.epoch = 1;
            v_cls_tag := pg_catalog.decode(
              pgcage._ph_hmac_hex(
                v_k1.wal_ipad, v_k1.wal_opad,
                pg_catalog.convert_to('reflock-class', 'UTF8'::pg_catalog.name)
              ),
              'hex'
            );
            v_cls := (((pg_catalog.get_byte(v_cls_tag, 0)::pg_catalog.int4 << 24)
                     | (pg_catalog.get_byte(v_cls_tag, 1)::pg_catalog.int4 << 16)
                     | (pg_catalog.get_byte(v_cls_tag, 2)::pg_catalog.int4 << 8)
                     |  pg_catalog.get_byte(v_cls_tag, 3)::pg_catalog.int4) & 2147483647);
            IF v_cls = 0 THEN
              v_cls := 1;
            END IF;
            v_tag := pg_catalog.decode(
              pgcage._ph_hmac_hex(
                v_k1.wal_ipad, v_k1.wal_opad,
                pg_catalog.convert_to('reflock:' || v_g.xid::pg_catalog.text, 'UTF8'::pg_catalog.name)
              ),
              'hex'
            );
            v_obj := (((pg_catalog.get_byte(v_tag, 0)::pg_catalog.int4 << 24)
                     | (pg_catalog.get_byte(v_tag, 1)::pg_catalog.int4 << 16)
                     | (pg_catalog.get_byte(v_tag, 2)::pg_catalog.int4 << 8)
                     |  pg_catalog.get_byte(v_tag, 3)::pg_catalog.int4) & 2147483647);
            -- Layer 2 (checked FIRST — AUTHORITATIVE when defined, Sol P1-01): Private UNLOGGED SEQUENCE
            -- backend-local currval/setval (exact 63-bit per-XID even across DO-block/pipelined multi-XID,
            -- immune to 31-bit advisory hash collisions, pg_advisory_unlock_all, decoy locks, revoked lock
            -- helpers, and ROLLBACK TO SAVEPOINT; zero WAL!).
            v_xid_key := (
              (v_g.xid::pg_catalog.text::pg_catalog.numeric % 9223372036854775806::pg_catalog.numeric) + 1
            )::pg_catalog.int8;
            BEGIN
              v_seq_last := pg_catalog.currval('pgcage.phantom_refuse_seq'::pg_catalog.regclass);
              v_seq_defined := true;
            EXCEPTION WHEN object_not_in_prerequisite_state THEN
              v_seq_defined := false;
              v_seq_last := 0;
            END;
            IF v_seq_defined THEN
              v_already := (v_seq_last = v_xid_key);
            END IF;
            -- Layer 1: Exact per-XID shared session advisory lock (immune to DISCARD SEQUENCES & ROLLBACK TO SAVEPOINT;
            -- filtered strictly to mode = 'ShareLock'; consults for v_already ONLY when sequence currval is undefined!).
            BEGIN
              IF EXISTS (
                SELECT 1 FROM pg_catalog.pg_locks
                 WHERE pid = pg_catalog.pg_backend_pid()
                   AND locktype = 'advisory'
                   AND objsubid = 2
                   AND mode = 'ShareLock'
                   AND classid = v_cls::pg_catalog.oid
                   AND objid = v_obj::pg_catalog.oid
              ) THEN
                IF NOT v_seq_defined THEN
                  v_already := true;
                END IF;
                v_adv_checked := true;
              ELSE
                PERFORM pg_catalog.pg_advisory_unlock_shared(v_cls, objid::pg_catalog.int4)
                  FROM pg_catalog.pg_locks
                 WHERE pid = pg_catalog.pg_backend_pid()
                   AND locktype = 'advisory'
                   AND objsubid = 2
                   AND mode = 'ShareLock'
                   AND classid = v_cls::pg_catalog.oid
                   AND objid <> v_obj::pg_catalog.oid;
                PERFORM pg_catalog.pg_try_advisory_lock_shared(v_cls, v_obj);
                v_adv_checked := true;
              END IF;
            EXCEPTION WHEN insufficient_privilege THEN
              v_adv_checked := false;
            END;
            -- Layer 3 (Opus P1-2): Anti-amplification guard ONLY when BOTH sequence currval was cleared
            -- (DISCARD SEQUENCES) AND Layer 1 cannot be trusted alone (helper revoked OR caller can unlock advisory locks)!
            -- Under hardened self-hosted S4, v_adv_checked = true and v_can_unlock_adv = false, so Layer 1 stays exact!
            v_can_unlock_adv := (
              (pg_catalog.to_regprocedure('pg_catalog.pg_advisory_unlock_all()') IS NOT NULL
               AND pg_catalog.has_function_privilege(v_g.login_oid, 'pg_catalog.pg_advisory_unlock_all()', 'EXECUTE'))
              OR (pg_catalog.to_regprocedure('pg_catalog.pg_advisory_unlock_shared(integer,integer)') IS NOT NULL
                  AND pg_catalog.has_function_privilege(v_g.login_oid, 'pg_catalog.pg_advisory_unlock_shared(integer,integer)', 'EXECUTE'))
            );
            IF NOT v_already AND NOT v_seq_defined AND (NOT v_adv_checked OR v_can_unlock_adv) THEN
              IF pg_catalog.pg_stat_get_xact_tuples_inserted('pgcage.phantom_refuse_once'::pg_catalog.regclass) > 0 THEN
                v_already := true;
              END IF;
            END IF;

            IF NOT v_already THEN
              INSERT INTO pgcage.phantom_refuse_once (xid) VALUES (v_g.xid);
              SELECT m.installation_id::pg_catalog.text INTO STRICT v_install
                FROM pgcage.install_meta m LIMIT 1;
              v_payload := pg_catalog.jsonb_build_object(
                'v', 1,
                'kind', 'refused',
                'install', v_install,
                'epoch', v_k.epoch,
                'xid', v_g.xid::pg_catalog.text,
                'login_oid', v_g.login_oid::pg_catalog.int8,
                'login', v_g.login_name::pg_catalog.text,
                'tenant', v_g.tenant_id,
                'rows', v_g.rows,
                'bytes', v_g.bytes,
                'stmts', v_g.stmts
              )::pg_catalog.text;
              v_mac := pgcage._ph_hmac_hex(
                v_k.wal_ipad, v_k.wal_opad,
                pg_catalog.convert_to(v_payload, 'UTF8'::pg_catalog.name)
              );
{emit_wal_sql}
              -- Neon P2-5: stamp non-transactional sequence marker ONLY AFTER emit succeeds!
              PERFORM pg_catalog.setval('pgcage.phantom_refuse_seq'::pg_catalog.regclass, v_xid_key, true);
              v_detail := 'xid=' || v_g.xid::pg_catalog.text || ' rows=' || v_g.rows::pg_catalog.text;
            ELSE
              v_detail := 'xid=' || v_g.xid::pg_catalog.text || ' rows=' || v_g.rows::pg_catalog.text || ' (deduped)';
            END IF;
          EXCEPTION WHEN OTHERS THEN
            v_detail := 'PHANTOM_WAL_UNAVAILABLE';
          END;
          PERFORM pg_catalog.pg_stat_force_next_flush();
          RAISE EXCEPTION 'PHANTOM_UNCOMMITTABLE'
            USING ERRCODE = '25P99',
                  DETAIL = v_detail,
                  HINT = 'Call pgcage_api.phantom_preview_v1(), ROLLBACK, then propose via exec lane.';
        END
        """,
        owner=roles.phantom_fn, tag="ph_gate_refuse", grantees=[roles.owner],
        volatility="VOLATILE", secdef=True, lock_timeout=None,
    )

    # Attach gate trigger as _owner right after phantom_fn creates _ph_gate_refuse()
    stmts["owner_post_phantom_fn"] = [
        f"DROP TRIGGER IF EXISTS {PHANTOM_GATE_TRIGGER} ON pgcage.phantom_tx_gate;",
        f"CREATE CONSTRAINT TRIGGER {PHANTOM_GATE_TRIGGER} "
        "  AFTER INSERT OR UPDATE ON pgcage.phantom_tx_gate "
        "  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "  EXECUTE FUNCTION pgcage._ph_gate_refuse();",
        f"ALTER TABLE pgcage.phantom_tx_gate ENABLE ALWAYS TRIGGER {PHANTOM_GATE_TRIGGER};",
    ]

    # Per-table capture triggers (owned by phantom_fn, EXECUTE granted to table owner for CREATE TRIGGER)
    for tkey in sorted(pcat.tables.keys()):
        tc = pcat.tables[tkey]
        tbl = ph.tables[tkey]
        tcol = tc.tenant_col
        pk_new = _pk_expr("n", tc, tbl)
        pk_old = _pk_expr("o", tc, tbl)
        img_new = _img_expr("n", tc)
        img_old = _img_expr("o", tc)
        sz_new = _row_varlena_size_expr("n", tc)
        sz_old = _row_varlena_size_expr("o", tc)

        def _tenant_check(trans_tbl: str, alias: str, _tcol: PhantomColumnCatalog | None = tcol) -> str:
            if _tcol is None:
                return ""
            return (
                f"IF EXISTS (SELECT 1 FROM {trans_tbl} {alias} "
                f"WHERE {_col_out_expr(alias, _tcol)} IS DISTINCT FROM v_tenant) THEN\n"
                f"  RAISE EXCEPTION 'PHANTOM_TENANT_SCOPE' USING ERRCODE = '42501';\n"
                f"END IF;\n"
            )

        relid_guard = (
            f"IF TG_RELID <> (SELECT pt.relid FROM pgcage.phantom_tables pt WHERE pt.table_key = {_lit(tkey)}) THEN\n"
            f"  RAISE EXCEPTION 'PHANTOM_TRIGGER_MISUSE' USING ERRCODE = '42501';\n"
            f"END IF;"
        )

        resolve_tenant_sql = f"""
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          IF NOT ({_lit(tkey)} = ANY (v_m.tables)) THEN
            RAISE EXCEPTION 'PHANTOM_TABLE_FORBIDDEN' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.cardinality(v_m.tenants) = 1 THEN
            v_tenant := v_m.tenants[1];
          ELSE
            SELECT b.tenant_id INTO v_tenant FROM pgcage.phantom_bind b
             WHERE b.xid = v_xid AND b.login_oid = v_m.login_oid AND b.tenant_id IS NOT NULL;
            IF NOT FOUND THEN
              RAISE EXCEPTION 'PHANTOM_NOT_BEGUN' USING ERRCODE = '55000';
            END IF;
          END IF;
          SELECT GREATEST(0, {ph.max_capture_rows}::pg_catalog.int8 - COALESCE(g.rows, 0))
            INTO v_rem
            FROM (SELECT 1) _u
            LEFT JOIN pgcage.phantom_tx_gate g ON g.xid = v_xid;
        """

        # Normal-traffic (mode = 'N') inline fast-path (zero DECLARE initializers, zero Aggregate node):
        # avoids nested SECURITY DEFINER _ph_mode() call, SRF tuplestore allocation, pg_roles view scan,
        # and phantom_tables lookup on non-phantom app writes, while still failing closed on empty
        # phantom_logins, OID-keyed renamed logins, dropped/recreated phantom login names,
        # SET LOCAL ROLE <phantom>, and active mirror apply (phantom_apply_ctx).
        fast_exit_pre = """
              IF EXISTS (SELECT 1 FROM pgcage.phantom_logins)
                 AND NOT EXISTS (
                   SELECT 1 FROM pgcage.phantom_logins pl
                    WHERE pl.role_oid = pg_catalog.to_regrole(pg_catalog.quote_ident(session_user::pg_catalog.text))::pg_catalog.oid
                       OR pl.rolname = session_user::pg_catalog.name
                       OR (pg_catalog.current_setting('role') <> 'none'
                           AND (pl.role_oid = pg_catalog.to_regrole(pg_catalog.quote_ident(pg_catalog.current_setting('role')))::pg_catalog.oid
                                OR pl.rolname = pg_catalog.current_setting('role')::pg_catalog.name))
                 ) THEN
                RETURN NULL;
              END IF;"""
        fast_exit_cap = """
              IF EXISTS (SELECT 1 FROM pgcage.phantom_logins)
                 AND NOT EXISTS (
                   SELECT 1 FROM pgcage.phantom_logins pl
                    WHERE pl.role_oid = pg_catalog.to_regrole(pg_catalog.quote_ident(session_user::pg_catalog.text))::pg_catalog.oid
                       OR pl.rolname = session_user::pg_catalog.name
                       OR (pg_catalog.current_setting('role') <> 'none'
                           AND (pl.role_oid = pg_catalog.to_regrole(pg_catalog.quote_ident(pg_catalog.current_setting('role')))::pg_catalog.oid
                                OR pl.rolname = pg_catalog.current_setting('role')::pg_catalog.name))
                 )
                 AND NOT EXISTS (
                   SELECT 1 FROM pgcage.phantom_apply_ctx ctx
                    WHERE ctx.xid = pg_catalog.pg_current_xact_id_if_assigned()
                 ) THEN
                RETURN NULL;
              END IF;"""

        # BEFORE STATEMENT pre-check trigger (halts savepoint-loop oversized statements 2..N at 0 heap tuples / 0 WAL!)
        add(
            "phantom_fn",
            f"pgcage._ph_pre_{tkey}()",
            f"pgcage._ph_pre_{tkey}() RETURNS trigger",
            f"""
            DECLARE
              v_m record;
            BEGIN
              {fast_exit_pre}
              {relid_guard}
              SELECT * INTO v_m FROM pgcage._ph_mode();
              IF v_m.mode = 'D' THEN
                PERFORM pgcage._ph_check_attempt_budget();
              END IF;
              RETURN NULL;
            END
            """,
            owner=roles.phantom_fn, tag=f"ph_pre_{tkey}", grantees=[tc.owner],
            volatility="VOLATILE", secdef=True, lock_timeout=None, canonical_gucs=False,
        )

        # AFTER INSERT trigger
        ins_allowed = "insert" in tbl.allow_ops
        add(
            "phantom_fn",
            f"pgcage._ph_cap_{tkey}_ins()",
            f"pgcage._ph_cap_{tkey}_ins() RETURNS trigger",
            f"""
            DECLARE
              v_m record;
              v_xid xid8;
              v_tenant text;
              v_rem bigint;
              v_rows bigint;
              v_bytes bigint;
              v_maxb integer;
            BEGIN
              {fast_exit_cap}
              {relid_guard}
              SELECT * INTO v_m FROM pgcage._ph_mode();
              IF v_m.mode = 'N' THEN
                RETURN NULL;
              END IF;
              v_xid := pg_catalog.pg_current_xact_id();
              IF v_m.mode = 'M' THEN
                IF EXISTS (SELECT 1 FROM ph_new OFFSET {ph.max_capture_rows} LIMIT 1) THEN
                  RAISE EXCEPTION 'PHANTOM_ROW_BUDGET' USING ERRCODE = '54000';
                END IF;
                IF EXISTS (SELECT 1 FROM ph_new n WHERE ({sz_new}) > {ph.max_row_bytes}) THEN
                  RAISE EXCEPTION 'PHANTOM_ROW_TOO_LARGE' USING ERRCODE = '54000';
                END IF;
                WITH ins AS (
                  INSERT INTO pgcage.phantom_cap (xid, mode, tkey, sgn, pk, img)
                  SELECT v_xid, 'M'::"char", {_lit(tkey)}, 1::pg_catalog.int2, {pk_new}, {img_new}
                    FROM ph_new n
                  RETURNING pg_catalog.octet_length(img::pg_catalog.text) AS b
                )
                SELECT COALESCE(pg_catalog.max(b), 0)::pg_catalog.int4 INTO v_maxb FROM ins;
                IF v_maxb > {ph.max_row_bytes} THEN
                  RAISE EXCEPTION 'PHANTOM_ROW_TOO_LARGE' USING ERRCODE = '54000';
                END IF;
                RETURN NULL;
              END IF;
              {"" if ins_allowed else "RAISE EXCEPTION 'PHANTOM_OP_FORBIDDEN' USING ERRCODE = '42501';"}
              {resolve_tenant_sql}
              PERFORM pgcage._ph_check_attempt_budget();
              IF EXISTS (SELECT 1 FROM ph_new OFFSET v_rem LIMIT 1) THEN
                RAISE EXCEPTION 'PHANTOM_ROW_BUDGET' USING ERRCODE = '54000';
              END IF;
              IF EXISTS (SELECT 1 FROM ph_new n WHERE ({sz_new}) > {ph.max_row_bytes}) THEN
                RAISE EXCEPTION 'PHANTOM_ROW_TOO_LARGE' USING ERRCODE = '54000';
              END IF;
              {_tenant_check('ph_new', 'n')}
              WITH ins AS (
                INSERT INTO pgcage.phantom_cap (xid, mode, tkey, sgn, pk, img)
                SELECT v_xid, 'D'::"char", {_lit(tkey)}, 1::pg_catalog.int2, {pk_new}, {img_new}
                  FROM ph_new n
                RETURNING pg_catalog.octet_length(img::pg_catalog.text) AS b
              )
              SELECT pg_catalog.count(*)::pg_catalog.int8,
                     COALESCE(pg_catalog.sum(b), 0)::pg_catalog.int8,
                     COALESCE(pg_catalog.max(b), 0)::pg_catalog.int4
                INTO v_rows, v_bytes, v_maxb FROM ins;
              IF v_maxb > {ph.max_row_bytes} THEN
                RAISE EXCEPTION 'PHANTOM_ROW_TOO_LARGE' USING ERRCODE = '54000';
              END IF;
              -- Always arm gate on any protected DML statement (even v_rows = 0, e.g. BEFORE trigger returning NULL — Sol P0-02!)
              PERFORM pgcage._ph_arm_gate(v_xid, v_m.login_oid, v_m.login_name, v_tenant, v_rows, v_bytes);
              RETURN NULL;
            END
            """,
            owner=roles.phantom_fn, tag=f"ph_cap_{tkey}_ins", grantees=[tc.owner],
            volatility="VOLATILE", secdef=True, lock_timeout=None,
        )

        # AFTER UPDATE trigger
        upd_allowed = "update" in tbl.allow_ops
        pk_upd_guard = "" if tbl.allow_pk_update else (
            f"IF EXISTS (SELECT 1 FROM (SELECT {pk_old} AS pk FROM ph_old o EXCEPT ALL SELECT {pk_new} AS pk FROM ph_new n) d) THEN\n"
            f"  RAISE EXCEPTION 'PHANTOM_PK_UPDATE_FORBIDDEN' USING ERRCODE = '0A000';\n"
            f"END IF;"
        )
        add(
            "phantom_fn",
            f"pgcage._ph_cap_{tkey}_upd()",
            f"pgcage._ph_cap_{tkey}_upd() RETURNS trigger",
            f"""
            DECLARE
              v_m record;
              v_xid xid8;
              v_tenant text;
              v_rem bigint;
              v_rows bigint;
              v_bytes bigint;
              v_maxb integer;
            BEGIN
              {fast_exit_cap}
              {relid_guard}
              SELECT * INTO v_m FROM pgcage._ph_mode();
              IF v_m.mode = 'N' THEN
                RETURN NULL;
              END IF;
              v_xid := pg_catalog.pg_current_xact_id();
              IF v_m.mode = 'M' THEN
                IF EXISTS (SELECT 1 FROM ph_new OFFSET {ph.max_capture_rows} LIMIT 1) THEN
                  RAISE EXCEPTION 'PHANTOM_ROW_BUDGET' USING ERRCODE = '54000';
                END IF;
                IF EXISTS (SELECT 1 FROM ph_old o WHERE ({sz_old}) > {ph.max_row_bytes})
                   OR EXISTS (SELECT 1 FROM ph_new n WHERE ({sz_new}) > {ph.max_row_bytes}) THEN
                  RAISE EXCEPTION 'PHANTOM_ROW_TOO_LARGE' USING ERRCODE = '54000';
                END IF;
                WITH ins AS (
                  INSERT INTO pgcage.phantom_cap (xid, mode, tkey, sgn, pk, img)
                  SELECT v_xid, 'M'::"char", {_lit(tkey)}, -1::pg_catalog.int2, {pk_old}, {img_old} FROM ph_old o
                  UNION ALL
                  SELECT v_xid, 'M'::"char", {_lit(tkey)}, 1::pg_catalog.int2, {pk_new}, {img_new} FROM ph_new n
                  RETURNING pg_catalog.octet_length(img::pg_catalog.text) AS b
                )
                SELECT COALESCE(pg_catalog.max(b), 0)::pg_catalog.int4 INTO v_maxb FROM ins;
                IF v_maxb > {ph.max_row_bytes} THEN
                  RAISE EXCEPTION 'PHANTOM_ROW_TOO_LARGE' USING ERRCODE = '54000';
                END IF;
                RETURN NULL;
              END IF;
              {"" if upd_allowed else "RAISE EXCEPTION 'PHANTOM_OP_FORBIDDEN' USING ERRCODE = '42501';"}
              {resolve_tenant_sql}
              PERFORM pgcage._ph_check_attempt_budget();
              IF EXISTS (SELECT 1 FROM ph_new OFFSET v_rem LIMIT 1) THEN
                RAISE EXCEPTION 'PHANTOM_ROW_BUDGET' USING ERRCODE = '54000';
              END IF;
              IF EXISTS (SELECT 1 FROM ph_old o WHERE ({sz_old}) > {ph.max_row_bytes})
                 OR EXISTS (SELECT 1 FROM ph_new n WHERE ({sz_new}) > {ph.max_row_bytes}) THEN
                RAISE EXCEPTION 'PHANTOM_ROW_TOO_LARGE' USING ERRCODE = '54000';
              END IF;
              {_tenant_check('ph_old', 'o')}
              {_tenant_check('ph_new', 'n')}
              {pk_upd_guard}
              WITH ins AS (
                INSERT INTO pgcage.phantom_cap (xid, mode, tkey, sgn, pk, img)
                SELECT v_xid, 'D'::"char", {_lit(tkey)}, -1::pg_catalog.int2, {pk_old}, {img_old} FROM ph_old o
                UNION ALL
                SELECT v_xid, 'D'::"char", {_lit(tkey)}, 1::pg_catalog.int2, {pk_new}, {img_new} FROM ph_new n
                RETURNING sgn, pg_catalog.octet_length(img::pg_catalog.text) AS b
              )
              SELECT pg_catalog.count(*) FILTER (WHERE sgn = 1)::pg_catalog.int8,
                     COALESCE(pg_catalog.sum(b), 0)::pg_catalog.int8,
                     COALESCE(pg_catalog.max(b), 0)::pg_catalog.int4
                INTO v_rows, v_bytes, v_maxb FROM ins;
              IF v_maxb > {ph.max_row_bytes} THEN
                RAISE EXCEPTION 'PHANTOM_ROW_TOO_LARGE' USING ERRCODE = '54000';
              END IF;
              PERFORM pgcage._ph_arm_gate(v_xid, v_m.login_oid, v_m.login_name, v_tenant, v_rows, v_bytes);
              RETURN NULL;
            END
            """,
            owner=roles.phantom_fn, tag=f"ph_cap_{tkey}_upd", grantees=[tc.owner],
            volatility="VOLATILE", secdef=True, lock_timeout=None,
        )

        # AFTER DELETE trigger
        del_allowed = "delete" in tbl.allow_ops
        add(
            "phantom_fn",
            f"pgcage._ph_cap_{tkey}_del()",
            f"pgcage._ph_cap_{tkey}_del() RETURNS trigger",
            f"""
            DECLARE
              v_m record;
              v_xid xid8;
              v_tenant text;
              v_rem bigint;
              v_rows bigint;
              v_bytes bigint;
              v_maxb integer;
            BEGIN
              {fast_exit_cap}
              {relid_guard}
              SELECT * INTO v_m FROM pgcage._ph_mode();
              IF v_m.mode = 'N' THEN
                RETURN NULL;
              END IF;
              v_xid := pg_catalog.pg_current_xact_id();
              IF v_m.mode = 'M' THEN
                IF EXISTS (SELECT 1 FROM ph_old OFFSET {ph.max_capture_rows} LIMIT 1) THEN
                  RAISE EXCEPTION 'PHANTOM_ROW_BUDGET' USING ERRCODE = '54000';
                END IF;
                IF EXISTS (SELECT 1 FROM ph_old o WHERE ({sz_old}) > {ph.max_row_bytes}) THEN
                  RAISE EXCEPTION 'PHANTOM_ROW_TOO_LARGE' USING ERRCODE = '54000';
                END IF;
                WITH ins AS (
                  INSERT INTO pgcage.phantom_cap (xid, mode, tkey, sgn, pk, img)
                  SELECT v_xid, 'M'::"char", {_lit(tkey)}, -1::pg_catalog.int2, {pk_old}, {img_old}
                    FROM ph_old o
                  RETURNING pg_catalog.octet_length(img::pg_catalog.text) AS b
                )
                SELECT COALESCE(pg_catalog.max(b), 0)::pg_catalog.int4 INTO v_maxb FROM ins;
                IF v_maxb > {ph.max_row_bytes} THEN
                  RAISE EXCEPTION 'PHANTOM_ROW_TOO_LARGE' USING ERRCODE = '54000';
                END IF;
                RETURN NULL;
              END IF;
              {"" if del_allowed else "RAISE EXCEPTION 'PHANTOM_OP_FORBIDDEN' USING ERRCODE = '42501';"}
              {resolve_tenant_sql}
              PERFORM pgcage._ph_check_attempt_budget();
              IF EXISTS (SELECT 1 FROM ph_old OFFSET v_rem LIMIT 1) THEN
                RAISE EXCEPTION 'PHANTOM_ROW_BUDGET' USING ERRCODE = '54000';
              END IF;
              IF EXISTS (SELECT 1 FROM ph_old o WHERE ({sz_old}) > {ph.max_row_bytes}) THEN
                RAISE EXCEPTION 'PHANTOM_ROW_TOO_LARGE' USING ERRCODE = '54000';
              END IF;
              {_tenant_check('ph_old', 'o')}
              WITH ins AS (
                INSERT INTO pgcage.phantom_cap (xid, mode, tkey, sgn, pk, img)
                SELECT v_xid, 'D'::"char", {_lit(tkey)}, -1::pg_catalog.int2, {pk_old}, {img_old}
                  FROM ph_old o
                RETURNING pg_catalog.octet_length(img::pg_catalog.text) AS b
              )
              SELECT pg_catalog.count(*)::pg_catalog.int8,
                     COALESCE(pg_catalog.sum(b), 0)::pg_catalog.int8,
                     COALESCE(pg_catalog.max(b), 0)::pg_catalog.int4
                INTO v_rows, v_bytes, v_maxb FROM ins;
              IF v_maxb > {ph.max_row_bytes} THEN
                RAISE EXCEPTION 'PHANTOM_ROW_TOO_LARGE' USING ERRCODE = '54000';
              END IF;
              PERFORM pgcage._ph_arm_gate(v_xid, v_m.login_oid, v_m.login_name, v_tenant, v_rows, v_bytes);
              RETURN NULL;
            END
            """,
            owner=roles.phantom_fn, tag=f"ph_cap_{tkey}_del", grantees=[tc.owner],
            volatility="VOLATILE", secdef=True, lock_timeout=None,
        )

        # BEFORE TRUNCATE trigger
        add(
            "phantom_fn",
            f"pgcage._ph_trunc_{tkey}()",
            f"pgcage._ph_trunc_{tkey}() RETURNS trigger",
            f"""
            DECLARE
              v_m record;
            BEGIN
              {fast_exit_cap}
              {relid_guard}
              SELECT * INTO v_m FROM pgcage._ph_mode();
              IF v_m.mode <> 'N' THEN
                RAISE EXCEPTION 'PHANTOM_TRUNCATE' USING ERRCODE = '42501';
              END IF;
              RETURN NULL;
            END
            """,
            owner=roles.phantom_fn, tag=f"ph_trunc_{tkey}", grantees=[tc.owner],
            volatility="VOLATILE", secdef=True, lock_timeout=None, canonical_gucs=False,
        )

    # phantom_begin_v1(text)
    add(
        "phantom_fn",
        V5_SIG_PHANTOM_BEGIN,
        "pgcage_api.phantom_begin_v1(p_tenant text) RETURNS jsonb",
        f"""
        DECLARE
          v_m record;
          v_tenant text;
          v_xid xid8;
          v_existing text;
          v_existing_login oid;
        BEGIN
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord_preamble_sql}
          SELECT * INTO v_m FROM pgcage._ph_mode();
          IF v_m.mode <> 'D' THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          v_tenant := pgcage._norm_tenant(p_tenant);
          IF NOT (v_tenant = ANY (v_m.tenants)) THEN
            RAISE EXCEPTION 'PHANTOM_TENANT_SCOPE' USING ERRCODE = '42501';
          END IF;
          v_xid := pg_catalog.pg_current_xact_id();
          SELECT b.tenant_id, b.login_oid INTO v_existing, v_existing_login
            FROM pgcage.phantom_bind b WHERE b.xid = v_xid;
          IF FOUND THEN
            IF v_existing_login IS DISTINCT FROM v_m.login_oid THEN
              RAISE EXCEPTION 'PHANTOM_ROLE_SWITCH' USING ERRCODE = '42501';
            END IF;
            IF v_existing IS NULL THEN
              UPDATE pgcage.phantom_bind SET tenant_id = v_tenant WHERE xid = v_xid;
            ELSIF v_existing <> v_tenant THEN
              RAISE EXCEPTION 'CONFLICT' USING ERRCODE = 'P0409';
            END IF;
          ELSE
            INSERT INTO pgcage.phantom_bind (xid, login_oid, tenant_id)
            VALUES (v_xid, v_m.login_oid, v_tenant);
          END IF;
          -- Opus P2-2: bounded opportunistic cleanup of stale committed read-only bind rows via phantom_bind_bound_at_idx
          WITH stale_b AS (
            SELECT b2.xid FROM pgcage.phantom_bind b2
             WHERE b2.bound_at < pg_catalog.clock_timestamp() - interval '1 hour'
               AND b2.xid <> v_xid
             ORDER BY b2.bound_at, b2.xid
             LIMIT 25
               FOR UPDATE OF b2 SKIP LOCKED
          )
          DELETE FROM pgcage.phantom_bind b USING stale_b WHERE b.xid = stale_b.xid;
          RETURN pg_catalog.jsonb_build_object(
            'ok', true, 'tenant', v_tenant, 'login', v_m.login_name::pg_catalog.text,
            'xid', v_xid::pg_catalog.text
          );
        END
        """,
        owner=roles.phantom_fn, tag="ph_begin_v1", grantees=list(roles.phantom_login_roles),
        volatility="VOLATILE", secdef=True,
    )

    # phantom_lock_preview_v1(bytea) — Server-enforced MCP envelope isolation (Sol P1-10: defeats Unicode/dynamic SQL!)
    add(
        "phantom_fn",
        V5_SIG_PHANTOM_LOCK_PREVIEW,
        "pgcage_api.phantom_lock_preview_v1(p_secret_sha256 bytea) RETURNS jsonb",
        f"""
        DECLARE
          v_m record;
          v_xid xid8;
          v_existing_login oid;
          v_existing_hash bytea;
        BEGIN
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord_preamble_sql}
          SELECT * INTO v_m FROM pgcage._ph_mode();
          IF v_m.mode <> 'D' THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF p_secret_sha256 IS NULL OR pg_catalog.octet_length(p_secret_sha256) <> 32 THEN
            RAISE EXCEPTION 'BAD_ARGS:preview_secret_hash' USING ERRCODE = '22023';
          END IF;
          v_xid := pg_catalog.pg_current_xact_id();
          SELECT b.login_oid, b.preview_secret_hash INTO v_existing_login, v_existing_hash
            FROM pgcage.phantom_bind b WHERE b.xid = v_xid;
          IF FOUND THEN
            IF v_existing_login IS DISTINCT FROM v_m.login_oid THEN
              RAISE EXCEPTION 'PHANTOM_ROLE_SWITCH' USING ERRCODE = '42501';
            END IF;
            IF v_existing_hash IS NOT NULL THEN
              RAISE EXCEPTION 'PHANTOM_PREVIEW_LOCKED' USING ERRCODE = '42501';
            END IF;
            UPDATE pgcage.phantom_bind SET preview_secret_hash = p_secret_sha256 WHERE xid = v_xid;
          ELSE
            INSERT INTO pgcage.phantom_bind (xid, login_oid, tenant_id, preview_secret_hash)
            VALUES (
              v_xid,
              v_m.login_oid,
              CASE WHEN pg_catalog.cardinality(v_m.tenants) = 1 THEN v_m.tenants[1] ELSE NULL END,
              p_secret_sha256
            );
          END IF;
          WITH stale_b AS (
            SELECT b2.xid FROM pgcage.phantom_bind b2
             WHERE b2.bound_at < pg_catalog.clock_timestamp() - interval '1 hour'
               AND b2.xid <> v_xid
             ORDER BY b2.bound_at, b2.xid
             LIMIT 25
               FOR UPDATE OF b2 SKIP LOCKED
          )
          DELETE FROM pgcage.phantom_bind b USING stale_b WHERE b.xid = stale_b.xid;
          RETURN pg_catalog.jsonb_build_object(
            'ok', true, 'xid', v_xid::pg_catalog.text, 'login', v_m.login_name::pg_catalog.text
          );
        END
        """,
        owner=roles.phantom_fn, tag="ph_lock_preview_v1", grantees=list(roles.phantom_login_roles),
        volatility="VOLATILE", secdef=True,
    )

    # phantom_status_v1()
    add(
        "phantom_fn",
        V5_SIG_PHANTOM_STATUS,
        "pgcage_api.phantom_status_v1() RETURNS jsonb",
        f"""
        DECLARE
          v_m record;
          v_xid xid8;
          v_tenant text;
          v_g pgcage.phantom_tx_gate;
          v_armed boolean := false;
          v_effects bigint := 0;
        BEGIN
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord_preamble_sql}
          SELECT * INTO v_m FROM pgcage._ph_mode();
          IF v_m.mode <> 'D' THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          v_xid := pg_catalog.pg_current_xact_id_if_assigned();
          IF pg_catalog.cardinality(v_m.tenants) = 1 THEN
            v_tenant := v_m.tenants[1];
          ELSIF v_xid IS NOT NULL THEN
            SELECT b.tenant_id INTO v_tenant FROM pgcage.phantom_bind b
             WHERE b.xid = v_xid AND b.login_oid = v_m.login_oid AND b.tenant_id IS NOT NULL;
          END IF;
          IF v_xid IS NOT NULL THEN
            SELECT * INTO v_g FROM pgcage.phantom_tx_gate g WHERE g.xid = v_xid;
            v_armed := FOUND;
            IF v_armed AND v_g.login_oid IS DISTINCT FROM v_m.login_oid THEN
              RAISE EXCEPTION 'PHANTOM_ROLE_SWITCH' USING ERRCODE = '42501';
            END IF;
            SELECT pg_catalog.count(*)::pg_catalog.int8 INTO v_effects
              FROM pgcage.phantom_cap c WHERE c.xid = v_xid AND c.mode = 'D';
          END IF;
          RETURN pg_catalog.jsonb_build_object(
            'ok', true,
            'mode', 'D',
            'login', v_m.login_name::pg_catalog.text,
            'xid', v_xid::pg_catalog.text,
            'tenant', v_tenant,
            'armed', v_armed,
            'captured_effects', v_effects,
            'gate_rows', CASE WHEN v_armed THEN v_g.rows ELSE 0 END,
            'stmts', CASE WHEN v_armed THEN v_g.stmts ELSE 0 END
          );
        END
        """,
        owner=roles.phantom_fn, tag="ph_status_v1", grantees=list(roles.phantom_login_roles),
        volatility="VOLATILE", secdef=True,
    )

    # Compute transitive protected FK descendants + per-table D1 early-delete predicates ONCE,
    # shared identically across phantom_preview_v1, phantom_undo_propose_v1, and phantom_apply_v1 (Sol P1-1 + Opus P2-1/P2-2)!
    direct_children: dict[str, set[str]] = {k: set() for k in pcat.tables}
    for ck, ctc in pcat.tables.items():
        for pk_t in ctc.fk_parents:
            if pk_t in direct_children:
                direct_children[pk_t].add(ck)
    descendants: dict[str, list[str]] = {}
    for tk in pcat.tables:
        seen_d: set[str] = set()
        stack = list(direct_children[tk])
        while stack:
            cur = stack.pop()
            if cur not in seen_d:
                seen_d.add(cur)
                stack.extend(direct_children.get(cur, ()))
        descendants[tk] = sorted(seen_d)

    def _can_early_del_sql(tkey: str, plan_var: str) -> str:
        """Return SQL boolean expr: True iff neither tkey (self-FK) nor any descendant has a U mutating an FK col into tkey's subtree."""
        subtree = {tkey, *descendants[tkey]}
        preds: list[str] = []
        for d in sorted(subtree):
            dtc = pcat.tables[d]
            fk_cols: set[str] = set()
            for ptk, cols in dtc.nondef_out_fk_cols:
                if ptk in subtree:
                    fk_cols.update(cols)
            if fk_cols:
                cols_arr = "ARRAY[" + ", ".join(_lit(c) for c in sorted(fk_cols)) + "]::pg_catalog.text[]"
                preds.append(f"((e2 ->> 't') = {_lit(d)} AND ((e2 -> 'set') ?| {cols_arr}))")
        if not preds:
            return "true"
        return (
            f"NOT EXISTS (SELECT 1 FROM pg_catalog.jsonb_array_elements({plan_var}) e2 "
            f"WHERE (e2 ->> 'op') = 'U' AND ({' OR '.join(preds)}))"
        )

    def _uk_tuples_expr(img_var: str, tc: PhantomTableCatalog) -> str:
        by_name = {c.name: idx for idx, c in enumerate(tc.columns)}
        elems: list[str] = []
        for ui, ucols in enumerate(tc.nondef_sec_unique_cols):
            idxs = [by_name[cn] for cn in ucols if cn in by_name]
            if len(idxs) != len(ucols):
                raise SpecError(
                    f"phantom.tables.{tc.key}: secondary unique index columns {ucols!r} are not all present in row image"
                )
            arr_expr = "pg_catalog.jsonb_build_array(" + ", ".join(f"{img_var} -> {i}" for i in idxs) + ")"
            nnd = tc.nondef_sec_unique_nnd[ui] if ui < len(tc.nondef_sec_unique_nnd) else False
            if nnd:
                elems.append(arr_expr)
            else:
                null_cond = " OR ".join(f"pg_catalog.jsonb_typeof({img_var} -> {i}) = 'null'" for i in idxs)
                elems.append(f"CASE WHEN {null_cond} THEN 'null'::pg_catalog.jsonb ELSE {arr_expr} END")
        return "pg_catalog.to_jsonb(ARRAY[" + ", ".join(elems) + "]::pg_catalog.jsonb[])"

    def _render_feasibility_checks(items_var: str, *, check_inverse: bool) -> str:
        stmts_chk: list[str] = []
        # 1. Immediate parent (or self-FK!) referenced-key mutation colliding with:
        #    (a) a child/self U mutating its FK column,
        #    (b) a self-FK I (runs BEFORE U on self-FK tables; and D when check_inverse=True — Sol P1-04!),
        #    (c) a child/self D deferred to Phase D2 (runs AFTER parent U; and I when check_inverse=True — Neon P2-7b!).
        for ptk, ptc in sorted(pcat.tables.items()):
            fk_referrers = list(ptc.nondef_fk_children) + ([ptk] if ptc.has_self_nondef_fk else [])
            if not (ptc.nondef_in_fk_cols and fk_referrers):
                continue
            child_preds: list[str] = []
            for chk in fk_referrers:
                ctc = pcat.tables[chk]
                out_map = dict(ctc.nondef_out_fk_cols)
                fk_cols = out_map.get(ptk, ())
                if fk_cols:
                    cols_arr = "ARRAY[" + ", ".join(_lit(c) for c in fk_cols) + "]::pg_catalog.text[]"
                    child_preds.append(f"((e2 ->> 't') = {_lit(chk)} AND ((e2 -> 'set') ?| {cols_arr}))")
            if child_preds:
                stmts_chk.append(
                    f"IF {_lit(ptk)} = ANY (v_mut_fk_parents) AND EXISTS ("
                    f"SELECT 1 FROM pg_catalog.jsonb_array_elements({items_var}) e2 "
                    f"WHERE (e2 ->> 'op') = 'U' AND ({' OR '.join(child_preds)})"
                    f") THEN RAISE EXCEPTION 'PHANTOM_REPLAY_ORDER_UNSUPPORTED' USING ERRCODE = '0A000'; END IF;"
                )
            if ptc.has_self_nondef_fk:
                self_ops = "('I', 'D')" if check_inverse else "('I')"
                stmts_chk.append(
                    f"IF {_lit(ptk)} = ANY (v_mut_fk_parents) AND EXISTS ("
                    f"SELECT 1 FROM pg_catalog.jsonb_array_elements({items_var}) e2 "
                    f"WHERE (e2 ->> 't') = {_lit(ptk)} AND (e2 ->> 'op') IN {self_ops}"
                    f") THEN RAISE EXCEPTION 'PHANTOM_REPLAY_ORDER_UNSUPPORTED' USING ERRCODE = '0A000'; END IF;"
                )
            for chk in fk_referrers:
                chk_ced = _can_early_del_sql(chk, items_var)
                if chk_ced != "true":
                    del_ops = "('D', 'I')" if check_inverse else "('D')"
                    stmts_chk.append(
                        f"IF {_lit(ptk)} = ANY (v_mut_fk_parents) AND NOT ({chk_ced}) AND EXISTS ("
                        f"SELECT 1 FROM pg_catalog.jsonb_array_elements({items_var}) e2 "
                        f"WHERE (e2 ->> 't') = {_lit(chk)} AND (e2 ->> 'op') IN {del_ops}"
                        f") THEN RAISE EXCEPTION 'PHANTOM_REPLAY_ORDER_UNSUPPORTED' USING ERRCODE = '0A000'; END IF;"
                    )
        # 2. Same-table NOT DEFERRABLE secondary unique conflicts (checked for forward AND derived inverse!)
        for tk, tc in sorted(pcat.tables.items()):
            if not tc.nondef_sec_unique_cols:
                continue
            ced_expr = _can_early_del_sql(tk, items_var)
            for ui in range(len(tc.nondef_sec_unique_cols)):
                # 2a. Batch U vs U collision on secondary unique key (symmetric across forward & inverse)
                stmts_chk.append(f"""
                  IF EXISTS (
                    SELECT 1
                      FROM pg_catalog.unnest(v_uk_rows) AS a(r),
                           pg_catalog.unnest(v_uk_rows) AS b(r)
                     WHERE (a.r ->> 't') = {_lit(tk)} AND (b.r ->> 't') = {_lit(tk)}
                       AND (a.r ->> 'op') = 'U' AND (b.r ->> 'op') = 'U'
                       AND (a.r ->> 'pk') <> (b.r ->> 'pk')
                       AND pg_catalog.jsonb_typeof((a.r -> 'ua') -> {ui}) <> 'null'
                       AND ((a.r -> 'ua') -> {ui}) = ((b.r -> 'ub') -> {ui})
                  ) THEN
                    RAISE EXCEPTION 'PHANTOM_REPLAY_ORDER_UNSUPPORTED' USING ERRCODE = '0A000';
                  END IF;
                """)
                # 2b. Deferred D2 collision when D1 cannot run early for tk
                if ced_expr != "true":
                    stmts_chk.append(f"""
                      IF NOT ({ced_expr}) AND EXISTS (
                        SELECT 1
                          FROM pg_catalog.unnest(v_uk_rows) AS a(r),
                               pg_catalog.unnest(v_uk_rows) AS b(r)
                         WHERE (a.r ->> 't') = {_lit(tk)} AND (b.r ->> 't') = {_lit(tk)}
                           AND (a.r ->> 'op') IN ('I', 'U') AND (b.r ->> 'op') = 'D'
                           AND pg_catalog.jsonb_typeof((a.r -> 'ua') -> {ui}) <> 'null'
                           AND ((a.r -> 'ua') -> {ui}) = ((b.r -> 'ub') -> {ui})
                      ) THEN
                        RAISE EXCEPTION 'PHANTOM_REPLAY_ORDER_UNSUPPORTED' USING ERRCODE = '0A000';
                      END IF;
                    """)
                    if check_inverse:
                        stmts_chk.append(f"""
                          IF NOT ({ced_expr}) AND EXISTS (
                            SELECT 1
                              FROM pg_catalog.unnest(v_uk_rows) AS a(r),
                                   pg_catalog.unnest(v_uk_rows) AS b(r)
                             WHERE (a.r ->> 't') = {_lit(tk)} AND (b.r ->> 't') = {_lit(tk)}
                               AND (a.r ->> 'op') IN ('D', 'U') AND (b.r ->> 'op') = 'I'
                               AND pg_catalog.jsonb_typeof((a.r -> 'ub') -> {ui}) <> 'null'
                               AND ((a.r -> 'ub') -> {ui}) = ((b.r -> 'ua') -> {ui})
                          ) THEN
                            RAISE EXCEPTION 'PHANTOM_REPLAY_ORDER_UNSUPPORTED' USING ERRCODE = '0A000';
                          END IF;
                        """)
                # 2c. Self-referencing immediate-FK table runs I before U: refuse I reusing U's freed unique key
                if tc.has_self_nondef_fk:
                    stmts_chk.append(f"""
                      IF EXISTS (
                        SELECT 1
                          FROM pg_catalog.unnest(v_uk_rows) AS a(r),
                               pg_catalog.unnest(v_uk_rows) AS b(r)
                         WHERE (a.r ->> 't') = {_lit(tk)} AND (b.r ->> 't') = {_lit(tk)}
                           AND (a.r ->> 'op') = 'I' AND (b.r ->> 'op') = 'U'
                           AND pg_catalog.jsonb_typeof((a.r -> 'ua') -> {ui}) <> 'null'
                           AND ((a.r -> 'ua') -> {ui}) = ((b.r -> 'ub') -> {ui})
                      ) THEN
                        RAISE EXCEPTION 'PHANTOM_REPLAY_ORDER_UNSUPPORTED' USING ERRCODE = '0A000';
                      END IF;
                    """)
                    if check_inverse:
                        stmts_chk.append(f"""
                          IF EXISTS (
                            SELECT 1
                              FROM pg_catalog.unnest(v_uk_rows) AS a(r),
                                   pg_catalog.unnest(v_uk_rows) AS b(r)
                             WHERE (a.r ->> 't') = {_lit(tk)} AND (b.r ->> 't') = {_lit(tk)}
                               AND (a.r ->> 'op') = 'D' AND (b.r ->> 'op') = 'U'
                               AND pg_catalog.jsonb_typeof((a.r -> 'ub') -> {ui}) <> 'null'
                               AND ((a.r -> 'ub') -> {ui}) = ((b.r -> 'ua') -> {ui})
                          ) THEN
                            RAISE EXCEPTION 'PHANTOM_REPLAY_ORDER_UNSUPPORTED' USING ERRCODE = '0A000';
                          END IF;
                        """)
        return "\n".join(stmts_chk)

    # phantom_preview_v1(p_limit, p_offset): fold -> filter volatile-only -> check unreadable/identity -> probe deferred -> sign HMAC envelope
    preview_branches: list[str] = []
    for tkey in sorted(pcat.tables.keys()):
        tc = pcat.tables[tkey]
        b0_expr = _null_volatile_expr("v_r.before_img", tc)
        a0_expr = _null_volatile_expr("v_r.after_img", tc)
        v_obj = _wire_insert_obj_expr("v_r.after_img", tc, include_unreadable=False)
        set_obj = _wire_update_set_expr("v_r.before_img", "v_r.after_img", tc, include_unreadable=False)
        bm_obj = _masked_row_obj_expr("v_r.before_img", tc)
        am_obj = _masked_row_obj_expr("v_r.after_img", tc)

        unreadable_ins_checks: list[str] = []
        unreadable_upd_checks: list[str] = []
        nonwritable_upd_checks: list[str] = []
        ident_upd_checks: list[str] = []
        nondef_fk_upd_checks: list[str] = []
        tbl_spec = ph.tables[tkey]
        for idx, c in enumerate(tc.columns):
            if not c.is_readable_by_phantom and not c.is_volatile:
                unreadable_ins_checks.append(
                    f"IF pg_catalog.jsonb_typeof(v_r.after_img -> {idx}) <> 'null' THEN "
                    f"RAISE EXCEPTION 'PHANTOM_UNREADABLE_VALUE' USING ERRCODE = '42501'; END IF;"
                )
                unreadable_upd_checks.append(
                    f"IF (v_r.before_img -> {idx}) IS DISTINCT FROM (v_r.after_img -> {idx}) THEN "
                    f"RAISE EXCEPTION 'PHANTOM_UNREADABLE_VALUE' USING ERRCODE = '42501'; END IF;"
                )
            elif not c.is_pk and not c.is_volatile and c.identity != "a" and not c.is_writable:
                # Neon P2-1: folded DELETE+INSERT or RI trigger cannot mutate non-writable columns via op='U'!
                nonwritable_upd_checks.append(
                    f"IF (v_r.before_img -> {idx}) IS DISTINCT FROM (v_r.after_img -> {idx}) THEN "
                    f"RAISE EXCEPTION 'PHANTOM_OP_FORBIDDEN' USING ERRCODE = '42501'; END IF;"
                )
            if c.identity == "a":
                ident_upd_checks.append(
                    f"IF (v_r.before_img -> {idx}) IS DISTINCT FROM (v_r.after_img -> {idx}) THEN "
                    f"RAISE EXCEPTION 'PHANTOM_IDENTITY_ALWAYS_UPDATE' USING ERRCODE = '0A000'; END IF;"
                )
            if c.name in tc.nondef_in_fk_cols:
                nondef_fk_upd_checks.append(
                    f"IF (v_r.before_img -> {idx}) IS DISTINCT FROM (v_r.after_img -> {idx}) THEN "
                    f"v_mut_fk_parents := pg_catalog.array_append(v_mut_fk_parents, {_lit(tkey)}); END IF;"
                )

        uk_rec_u = (
            f"v_uk_rows := pg_catalog.array_append(v_uk_rows, pg_catalog.jsonb_build_object("
            f"'t', v_r.tkey, 'op', 'U', 'pk', v_r.pk, "
            f"'ub', {_uk_tuples_expr('v_r.before_img', tc)}, 'ua', {_uk_tuples_expr('v_r.after_img', tc)}));"
            if tc.nondef_sec_unique_cols else ""
        )
        uk_rec_i = (
            f"v_uk_rows := pg_catalog.array_append(v_uk_rows, pg_catalog.jsonb_build_object("
            f"'t', v_r.tkey, 'op', 'I', 'pk', v_r.pk, 'ub', NULL, 'ua', {_uk_tuples_expr('v_r.after_img', tc)}));"
            if tc.nondef_sec_unique_cols else ""
        )
        uk_rec_d = (
            f"v_uk_rows := pg_catalog.array_append(v_uk_rows, pg_catalog.jsonb_build_object("
            f"'t', v_r.tkey, 'op', 'D', 'pk', v_r.pk, 'ub', {_uk_tuples_expr('v_r.before_img', tc)}, 'ua', NULL));"
            if tc.nondef_sec_unique_cols else ""
        )

        allow_upd_guard = (
            ""
            if "update" in tbl_spec.allow_ops
            else "RAISE EXCEPTION 'PHANTOM_OP_FORBIDDEN' USING ERRCODE = '42501';"
        )
        preview_branches.append(f"""
          IF v_r.tkey = {_lit(tkey)} THEN
            IF v_r.op = 'U' THEN
              v_b0 := {b0_expr};
              v_a0 := {a0_expr};
              -- Stage 1C Addendum #5: drop volatile-only U rows BEFORE building set!
              IF v_b0 = v_a0 THEN
                CONTINUE;
              END IF;
              {allow_upd_guard}
              {chr(10).join(unreadable_upd_checks)}
              {chr(10).join(nonwritable_upd_checks)}
              {chr(10).join(ident_upd_checks)}
              {chr(10).join(nondef_fk_upd_checks)}
              v_bh := pgcage._ph_hmac_hex(v_k.img_ipad, v_k.img_opad, pg_catalog.convert_to(v_r.tkey || '|' || v_r.pk || '|' || v_r.before_img::pg_catalog.text, 'UTF8'::pg_catalog.name));
              v_ah := pgcage._ph_hmac_hex(v_k.img_ipad, v_k.img_opad, pg_catalog.convert_to(v_r.tkey || '|' || v_r.pk || '|' || v_a0::pg_catalog.text, 'UTF8'::pg_catalog.name));
              v_set := {set_obj};
              IF v_set = '{{}}'::pg_catalog.jsonb THEN
                CONTINUE;
              END IF;
              {uk_rec_u}
              v_item := pg_catalog.jsonb_build_object('t', v_r.tkey, 'op', 'U', 'pk', v_r.pk, 'bh', v_bh, 'ah', v_ah, 'set', v_set);
              v_prev := pg_catalog.jsonb_build_object('t', v_r.tkey, 'op', 'U', 'pk', v_r.pk, 'before', {bm_obj}, 'after', {am_obj});
            ELSIF v_r.op = 'I' THEN
              {chr(10).join(unreadable_ins_checks)}
              v_a0 := {a0_expr};
              v_ah := pgcage._ph_hmac_hex(v_k.img_ipad, v_k.img_opad, pg_catalog.convert_to(v_r.tkey || '|' || v_r.pk || '|' || v_a0::pg_catalog.text, 'UTF8'::pg_catalog.name));
              {uk_rec_i}
              v_item := pg_catalog.jsonb_build_object('t', v_r.tkey, 'op', 'I', 'pk', v_r.pk, 'v', {v_obj}, 'ah', v_ah);
              v_prev := pg_catalog.jsonb_build_object('t', v_r.tkey, 'op', 'I', 'pk', v_r.pk, 'before', NULL, 'after', {am_obj});
            ELSE
              v_bh := pgcage._ph_hmac_hex(v_k.img_ipad, v_k.img_opad, pg_catalog.convert_to(v_r.tkey || '|' || v_r.pk || '|' || v_r.before_img::pg_catalog.text, 'UTF8'::pg_catalog.name));
              {uk_rec_d}
              v_item := pg_catalog.jsonb_build_object('t', v_r.tkey, 'op', 'D', 'pk', v_r.pk, 'bh', v_bh);
              v_prev := pg_catalog.jsonb_build_object('t', v_r.tkey, 'op', 'D', 'pk', v_r.pk, 'before', {bm_obj}, 'after', NULL);
            END IF;
          END IF;
        """)

    # Neon P0-1: Isolate deferrable app constraint probes OUT of key-holding <prefix>_phantom_fn!
    # Delegate each table's SET CONSTRAINTS ... IMMEDIATE probe to per-table pgcage._ph_check_deferred_<tkey>(true)
    # owned by <prefix>_ph_<tkey> (which holds ZERO access to phantom_keys, phantom_tx_gate, or pg_logical_emit_message!).
    def_probe_calls: list[str] = []
    for tc in sorted(pcat.tables.values(), key=lambda x: x.key):
        if tc.deferrable_constraints:
            def_probe_calls.append(f"""
          IF v_deferred_ok THEN
            v_probe_res := pgcage._ph_check_deferred_{tc.key}(true);
            IF v_probe_res <> 'OK' THEN
              v_deferred_ok := false;
              v_deferred_err := v_probe_res;
            END IF;
          END IF;""")
    if def_probe_calls:
        def_probe_sql = "v_deferred_ok := true;" + "".join(def_probe_calls)
    else:
        def_probe_sql = "v_deferred_ok := true;"

    env_max_bytes = ph.max_diff_bytes * 4 + 131072
    add(
        "phantom_fn",
        V5_SIG_PHANTOM_PREVIEW,
        "pgcage_api.phantom_preview_v1(p_limit integer DEFAULT 50, p_offset integer DEFAULT 0, p_broker_secret text DEFAULT NULL) RETURNS jsonb",
        f"""
        DECLARE
          v_m record;
          v_xid xid8;
          v_tenant text;
          v_lock_hash bytea;
          v_k record;
          v_install text;
          v_r record;
          v_b0 jsonb;
          v_a0 jsonb;
          v_bh text;
          v_ah text;
          v_set jsonb;
          v_item jsonb;
          v_prev jsonb;
          v_items_arr jsonb[] := ARRAY[]::pg_catalog.jsonb[];
          v_previews_arr jsonb[] := ARRAY[]::pg_catalog.jsonb[];
          v_page_arr jsonb[] := ARRAY[]::pg_catalog.jsonb[];
          v_items jsonb;
          v_previews jsonb;
          v_page_rows jsonb;
          v_gate_login oid;
          v_summary jsonb := '{{}}'::pg_catalog.jsonb;
          v_t_sum jsonb;
          v_tables text[] := ARRAY[]::pg_catalog.text[];
          v_rows integer := 0;
          v_bytes integer := 0;
          v_diff_hex text;
          v_now timestamptz;
          v_exp timestamptz;
          v_nonce uuid;
          v_env_body jsonb;
          v_mac text;
          v_deferred_ok boolean := true;
          v_deferred_err text := NULL;
          v_probe_res text := NULL;
          v_mut_fk_parents text[] := ARRAY[]::pg_catalog.text[];
          v_uk_rows jsonb[] := ARRAY[]::pg_catalog.jsonb[];
        BEGIN
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord_preamble_sql}
          IF p_limit IS NULL OR p_limit < 1 OR p_limit > 200 OR p_offset IS NULL OR p_offset < 0 THEN
            RAISE EXCEPTION 'BAD_ARGS:pagination' USING ERRCODE = '22023';
          END IF;
          SELECT * INTO v_m FROM pgcage._ph_mode();
          IF v_m.mode <> 'D' THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          v_xid := pg_catalog.pg_current_xact_id_if_assigned();
          IF v_xid IS NULL THEN
            RAISE EXCEPTION 'PHANTOM_EMPTY_DIFF' USING ERRCODE = '22023';
          END IF;
          SELECT b.preview_secret_hash INTO v_lock_hash
            FROM pgcage.phantom_bind b
           WHERE b.xid = v_xid AND b.login_oid = v_m.login_oid;
          IF v_lock_hash IS NOT NULL THEN
            IF p_broker_secret IS NULL
               OR NOT pgcage._ph_hmac_eq(
                    pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p_broker_secret, 'UTF8'::pg_catalog.name)), 'hex'),
                    pg_catalog.encode(v_lock_hash, 'hex')
                  ) THEN
              RAISE EXCEPTION 'PHANTOM_PREVIEW_LOCKED' USING ERRCODE = '42501';
            END IF;
          END IF;
          SELECT g.login_oid INTO v_gate_login FROM pgcage.phantom_tx_gate g WHERE g.xid = v_xid;
          IF FOUND AND v_gate_login IS DISTINCT FROM v_m.login_oid THEN
            RAISE EXCEPTION 'PHANTOM_ROLE_SWITCH' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.cardinality(v_m.tenants) = 1 THEN
            v_tenant := v_m.tenants[1];
          ELSE
            SELECT b.tenant_id INTO v_tenant FROM pgcage.phantom_bind b
             WHERE b.xid = v_xid AND b.login_oid = v_m.login_oid AND b.tenant_id IS NOT NULL;
            IF NOT FOUND THEN
              RAISE EXCEPTION 'PHANTOM_NOT_BEGUN' USING ERRCODE = '55000';
            END IF;
          END IF;

          SELECT k.epoch, k.env_ipad, k.env_opad, k.img_ipad, k.img_opad INTO STRICT v_k
            FROM pgcage.phantom_keys k WHERE k.signing;
          SELECT m.installation_id::pg_catalog.text INTO STRICT v_install
            FROM pgcage.install_meta m LIMIT 1;

          FOR v_r IN SELECT * FROM pgcage._ph_fold(v_xid, 'D'::"char") LOOP
            v_item := NULL;
            v_prev := NULL;
            {chr(10).join(preview_branches)}
            IF v_item IS NULL THEN
              CONTINUE;
            END IF;
            v_rows := v_rows + 1;
            IF v_rows > {ph.max_rows} THEN
              RAISE EXCEPTION 'PHANTOM_ROW_BUDGET' USING ERRCODE = '54000';
            END IF;
            v_items_arr := pg_catalog.array_append(v_items_arr, v_item);
            v_previews_arr := pg_catalog.array_append(v_previews_arr, v_prev);
            IF v_rows > p_offset AND v_rows <= p_offset + p_limit THEN
              v_page_arr := pg_catalog.array_append(v_page_arr, v_prev);
            END IF;
            IF NOT (v_r.tkey = ANY (v_tables)) THEN
              v_tables := pg_catalog.array_append(v_tables, v_r.tkey);
            END IF;
            v_t_sum := COALESCE(v_summary -> v_r.tkey, pg_catalog.jsonb_build_object('I', 0, 'U', 0, 'D', 0));
            v_t_sum := pg_catalog.jsonb_set(
              v_t_sum,
              ARRAY[v_r.op],
              pg_catalog.to_jsonb((v_t_sum ->> v_r.op)::pg_catalog.int4 + 1),
              false
            );
            v_summary := pg_catalog.jsonb_set(v_summary, ARRAY[v_r.tkey], v_t_sum, true);
          END LOOP;

          IF v_rows = 0 THEN
            RAISE EXCEPTION 'PHANTOM_EMPTY_DIFF' USING ERRCODE = '22023';
          END IF;
          v_items := pg_catalog.to_jsonb(v_items_arr);
          v_previews := pg_catalog.to_jsonb(v_previews_arr);
          v_page_rows := pg_catalog.to_jsonb(v_page_arr);
          {_render_feasibility_checks("v_items", check_inverse=True)}

          v_bytes := pg_catalog.octet_length(v_items::pg_catalog.text);
          IF v_bytes > {ph.max_diff_bytes} THEN
            RAISE EXCEPTION 'PHANTOM_BYTE_BUDGET' USING ERRCODE = '54000';
          END IF;

          {def_probe_sql}

          v_diff_hex := pgcage._ph_hmac_hex(
            v_k.env_ipad, v_k.env_opad,
            pg_catalog.convert_to('diff:' || v_items::pg_catalog.text, 'UTF8'::pg_catalog.name)
          );
          v_now := pg_catalog.clock_timestamp();
          v_exp := v_now + pg_catalog.make_interval(secs => {ph.draft_ttl_seconds});
          v_nonce := pg_catalog.gen_random_uuid();

          v_env_body := pg_catalog.jsonb_build_object(
            'v', 1,
            'kind', 'phantom_draft',
            'install', v_install,
            'spec', {_lit(spec.spec_sha256)},
            'epoch', v_k.epoch,
            'tenant', v_tenant,
            'actor', v_m.actor,
            'obo', v_m.on_behalf_of,
            'login', v_m.login_name::pg_catalog.text,
            'xid', v_xid::pg_catalog.text,
            'nonce', v_nonce::pg_catalog.text,
            'iat', v_now,
            'exp', v_exp,
            'rows', v_rows,
            'bytes', v_bytes,
            'tables', pg_catalog.to_jsonb(v_tables),
            'digest', v_diff_hex,
            'summary', v_summary,
            'items', v_items,
            'preview', v_previews
          );
          -- Shared envelope byte cap with phantom_propose_v1 (kills Sol P1-07 / Neon P1-07 / Opus P2-2)
          IF pg_catalog.octet_length(v_env_body::pg_catalog.text) + 256 > {env_max_bytes} THEN
            RAISE EXCEPTION 'PHANTOM_BYTE_BUDGET' USING ERRCODE = '54000';
          END IF;
          v_mac := pgcage._ph_hmac_hex(
            v_k.env_ipad, v_k.env_opad,
            pg_catalog.convert_to(v_env_body::pg_catalog.text, 'UTF8'::pg_catalog.name)
          );
          PERFORM pg_catalog.pg_stat_force_next_flush();
          RETURN pg_catalog.jsonb_build_object(
            'ok', true,
            'tenant', v_tenant,
            'diff_sha256', v_diff_hex,
            'row_count', v_rows,
            'byte_count', v_bytes,
            'tables', pg_catalog.to_jsonb(v_tables),
            'summary', v_summary,
            'deferred_ok', v_deferred_ok,
            'deferred_error', v_deferred_err,
            'expires_at', v_exp,
            'page', pg_catalog.jsonb_build_object(
              'limit', p_limit, 'offset', p_offset, 'total', v_rows, 'rows', v_page_rows
            ),
            'envelope', pg_catalog.jsonb_build_object('payload', v_env_body, 'mac', v_mac)
          );
        END
        """,
        owner=roles.phantom_fn, tag="ph_preview_v1", grantees=list(roles.phantom_login_roles),
        volatility="VOLATILE", secdef=True,
    )

    # phantom_propose_v1(p_token, p_envelope) — EXEC lane; inline size/shape check (NEVER _args_shape's 8 KiB cap!)
    add(
        "phantom_fn",
        V5_SIG_PHANTOM_PROPOSE,
        "pgcage_api.phantom_propose_v1(p_token text, p_envelope jsonb) RETURNS jsonb",
        f"""
        DECLARE
          g record;
          v_payload jsonb;
          v_mac text;
          v_epoch integer;
          v_k record;
          v_calc text;
          v_install text;
          v_items jsonb;
          v_diff_hex text;
          v_diff_bytes bytea;
          v_rows integer;
          v_bytes integer;
          v_exp timestamptz;
          v_now timestamptz;
          v_nonce uuid;
          v_tables text[];
          v_draft_uid uuid;
          v_existing pgcage.phantom_drafts;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.exec)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          IF pg_catalog.current_setting('session_replication_role') <> 'origin' THEN
            RAISE EXCEPTION 'SESSION_REPLICATION_ROLE' USING ERRCODE = '55000';
          END IF;
          {coord_preamble_sql}
          PERFORM pgcage._check_env_fence();
          SELECT * INTO g FROM pgcage._verify_grant(p_token, VARIADIC ARRAY['verb:phantom_apply']::pg_catalog.text[]);

          IF p_envelope IS NULL OR pg_catalog.jsonb_typeof(p_envelope) <> 'object' THEN
            RAISE EXCEPTION 'PHANTOM_ENVELOPE_TAMPERED' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.octet_length(p_envelope::pg_catalog.text) > {env_max_bytes} THEN
            RAISE EXCEPTION 'PHANTOM_BYTE_BUDGET' USING ERRCODE = '54000';
          END IF;
          IF NOT (p_envelope ? 'payload') OR NOT (p_envelope ? 'mac')
             OR pg_catalog.jsonb_typeof(p_envelope -> 'payload') <> 'object'
             OR pg_catalog.jsonb_typeof(p_envelope -> 'mac') <> 'string' THEN
            RAISE EXCEPTION 'PHANTOM_ENVELOPE_TAMPERED' USING ERRCODE = '42501';
          END IF;

          v_payload := p_envelope -> 'payload';
          v_mac := p_envelope ->> 'mac';
          BEGIN
            v_epoch := (v_payload ->> 'epoch')::pg_catalog.int4;
            v_exp := (v_payload ->> 'exp')::pg_catalog.timestamptz;
            v_nonce := (v_payload ->> 'nonce')::pg_catalog.uuid;
          EXCEPTION WHEN OTHERS THEN
            RAISE EXCEPTION 'PHANTOM_ENVELOPE_TAMPERED' USING ERRCODE = '42501';
          END;

          SELECT k.env_ipad, k.env_opad INTO v_k
            FROM pgcage.phantom_keys k
           WHERE k.epoch = v_epoch
             AND (k.signing OR (k.verify_until IS NOT NULL AND k.verify_until > pg_catalog.clock_timestamp()));
          IF NOT FOUND THEN
            RAISE EXCEPTION 'PHANTOM_ENVELOPE_TAMPERED' USING ERRCODE = '42501';
          END IF;

          v_calc := pgcage._ph_hmac_hex(
            v_k.env_ipad, v_k.env_opad,
            pg_catalog.convert_to(v_payload::pg_catalog.text, 'UTF8'::pg_catalog.name)
          );
          IF NOT pgcage._ph_hmac_eq(v_calc, v_mac) THEN
            RAISE EXCEPTION 'PHANTOM_ENVELOPE_TAMPERED' USING ERRCODE = '42501';
          END IF;

          SELECT m.installation_id::pg_catalog.text INTO STRICT v_install FROM pgcage.install_meta m LIMIT 1;
          IF (v_payload ->> 'v') IS DISTINCT FROM '1'
             OR (v_payload ->> 'kind') IS DISTINCT FROM 'phantom_draft'
             OR (v_payload ->> 'install') IS DISTINCT FROM v_install
             OR (v_payload ->> 'spec') IS DISTINCT FROM {_lit(spec.spec_sha256)}
             OR (v_payload ->> 'tenant') IS DISTINCT FROM g.tenant_id THEN
            RAISE EXCEPTION 'PHANTOM_ENVELOPE_TAMPERED' USING ERRCODE = '42501';
          END IF;
          IF (v_payload ->> 'actor') IS DISTINCT FROM g.actor
             OR COALESCE(v_payload ->> 'obo', '') IS DISTINCT FROM COALESCE(g.on_behalf_of, '') THEN
            RAISE EXCEPTION 'PHANTOM_ACTOR_MISMATCH' USING ERRCODE = '42501';
          END IF;

          v_items := v_payload -> 'items';
          IF v_items IS NULL OR pg_catalog.jsonb_typeof(v_items) <> 'array' THEN
            RAISE EXCEPTION 'PHANTOM_ENVELOPE_TAMPERED' USING ERRCODE = '42501';
          END IF;
          v_rows := pg_catalog.jsonb_array_length(v_items);
          IF v_rows < 1 OR v_rows > {ph.max_rows} OR v_rows <> (v_payload ->> 'rows')::pg_catalog.int4 THEN
            RAISE EXCEPTION 'PHANTOM_ENVELOPE_TAMPERED' USING ERRCODE = '42501';
          END IF;
          v_bytes := pg_catalog.octet_length(v_items::pg_catalog.text);
          IF v_bytes > {ph.max_diff_bytes} THEN
            RAISE EXCEPTION 'PHANTOM_BYTE_BUDGET' USING ERRCODE = '54000';
          END IF;
          v_diff_hex := pgcage._ph_hmac_hex(
            v_k.env_ipad, v_k.env_opad,
            pg_catalog.convert_to('diff:' || v_items::pg_catalog.text, 'UTF8'::pg_catalog.name)
          );
          IF NOT pgcage._ph_hmac_eq(v_diff_hex, v_payload ->> 'digest') THEN
            RAISE EXCEPTION 'PHANTOM_ENVELOPE_TAMPERED' USING ERRCODE = '42501';
          END IF;
          v_diff_bytes := pg_catalog.decode(v_diff_hex, 'hex');
          SELECT COALESCE(pg_catalog.array_agg(x), ARRAY[]::pg_catalog.text[])
            INTO v_tables
            FROM pg_catalog.jsonb_array_elements_text(v_payload -> 'tables') AS x;

          -- Idempotent on retry of the exact same signed envelope (checked BEFORE expiry for boundary convergence)
          SELECT * INTO v_existing FROM pgcage.phantom_drafts d
           WHERE d.key_epoch = v_epoch AND d.nonce = v_nonce;
          IF FOUND THEN
            IF v_existing.tenant_id = g.tenant_id
               AND v_existing.actor = g.actor
               AND COALESCE(v_existing.on_behalf_of, '') = COALESCE(g.on_behalf_of, '')
               AND v_existing.diff_sha256 = v_diff_bytes THEN
              RETURN pg_catalog.jsonb_build_object(
                'ok', true, 'status', 'REPLAY', 'draft_uid', v_existing.draft_uid,
                'diff_sha256', v_diff_hex, 'row_count', v_existing.row_count,
                'byte_count', v_existing.byte_count, 'tables', pg_catalog.to_jsonb(v_existing.tables_touched),
                'summary', v_existing.summary, 'expires_at', v_existing.expires_at,
                'submit_args', pg_catalog.jsonb_build_object(
                  'draft_uid', v_existing.draft_uid::pg_catalog.text,
                  'diff_sha256', v_diff_hex,
                  'row_count', v_existing.row_count
                )
              );
            END IF;
            RAISE EXCEPTION 'CONFLICT' USING ERRCODE = 'P0409';
          END IF;

          v_now := pg_catalog.clock_timestamp();
          IF v_exp <= v_now THEN
            RAISE EXCEPTION 'PHANTOM_DRAFT_EXPIRED' USING ERRCODE = 'P0410';
          END IF;

          -- Read-Committed-safe bounded opportunistic GC (FOR UPDATE SKIP LOCKED + post-lock predicate recheck — Sol P1-08)
          WITH doomed AS (
            SELECT d2.draft_uid
              FROM pgcage.phantom_drafts d2
             WHERE d2.action_uid IS NULL AND d2.expires_at < v_now
             ORDER BY d2.expires_at, d2.draft_uid
             LIMIT 50
               FOR UPDATE OF d2 SKIP LOCKED
          )
          DELETE FROM pgcage.phantom_drafts d
           USING doomed
           WHERE d.draft_uid = doomed.draft_uid
             AND d.action_uid IS NULL
             AND d.expires_at < v_now;

          v_draft_uid := pg_catalog.gen_random_uuid();
          INSERT INTO pgcage.phantom_drafts (
            draft_uid, tenant_id, direction, inverse_of_action_uid, operation_id, key_epoch,
            login_name, actor, on_behalf_of, source_xid, nonce, diff_sha256,
            row_count, byte_count, plan_byte_count, tables_touched, summary, preview_rows, plan, expires_at
          ) VALUES (
            v_draft_uid, g.tenant_id, 'apply', NULL, NULL, v_epoch,
            (v_payload ->> 'login')::pg_catalog.name,
            g.actor, g.on_behalf_of,
            COALESCE(v_payload ->> 'xid', '0'),
            v_nonce, v_diff_bytes,
            v_rows, v_bytes, v_bytes::pg_catalog.int8, v_tables,
            COALESCE(v_payload -> 'summary', '{{}}'::pg_catalog.jsonb),
            COALESCE(v_payload -> 'preview', '[]'::pg_catalog.jsonb),
            v_items, v_exp
          )
          ON CONFLICT (key_epoch, nonce) DO NOTHING;

          IF NOT FOUND THEN
            SELECT * INTO v_existing FROM pgcage.phantom_drafts d
             WHERE d.key_epoch = v_epoch AND d.nonce = v_nonce;
            IF FOUND AND v_existing.tenant_id = g.tenant_id
               AND v_existing.actor = g.actor
               AND COALESCE(v_existing.on_behalf_of, '') = COALESCE(g.on_behalf_of, '')
               AND v_existing.diff_sha256 = v_diff_bytes THEN
              RETURN pg_catalog.jsonb_build_object(
                'ok', true, 'status', 'REPLAY', 'draft_uid', v_existing.draft_uid,
                'diff_sha256', v_diff_hex, 'row_count', v_existing.row_count,
                'byte_count', v_existing.byte_count, 'tables', pg_catalog.to_jsonb(v_existing.tables_touched),
                'summary', v_existing.summary, 'expires_at', v_existing.expires_at,
                'submit_args', pg_catalog.jsonb_build_object(
                  'draft_uid', v_existing.draft_uid::pg_catalog.text,
                  'diff_sha256', v_diff_hex,
                  'row_count', v_existing.row_count
                )
              );
            END IF;
            RAISE EXCEPTION 'CONFLICT' USING ERRCODE = 'P0409';
          END IF;

          RETURN pg_catalog.jsonb_build_object(
            'ok', true, 'status', 'STAGED', 'draft_uid', v_draft_uid,
            'diff_sha256', v_diff_hex, 'row_count', v_rows,
            'byte_count', v_bytes, 'tables', pg_catalog.to_jsonb(v_tables),
            'summary', COALESCE(v_payload -> 'summary', '{{}}'::pg_catalog.jsonb),
            'expires_at', v_exp,
            'submit_args', pg_catalog.jsonb_build_object(
              'draft_uid', v_draft_uid::pg_catalog.text,
              'diff_sha256', v_diff_hex,
              'row_count', v_rows
            )
          );
        END
        """,
        owner=roles.phantom_fn, tag="ph_propose_v1", grantees=[roles.exec],
        volatility="VOLATILE", secdef=True,
    )

    # phantom_undo_propose_v1(p_token, p_action_uid, p_reason) — builds exact inverse server-side from undo journal!
    undo_branches: list[str] = []
    for tkey in sorted(pcat.tables.keys()):
        tc = pcat.tables[tkey]
        b0_expr = _null_volatile_expr("v_before", tc)
        v_obj_undo = _wire_insert_obj_expr("v_before", tc, include_unreadable=True)
        set_obj_undo = _wire_update_set_expr("v_after", "v_before", tc, include_unreadable=True)
        bm_undo = _masked_row_obj_expr("v_after", tc)
        am_undo = _masked_row_obj_expr("v_before", tc)
        undo_fk_upd_checks = [
            f"IF (v_after -> {idx}) IS DISTINCT FROM (v_before -> {idx}) THEN "
            f"v_mut_fk_parents := pg_catalog.array_append(v_mut_fk_parents, {_lit(tkey)}); END IF;"
            for idx, c in enumerate(tc.columns)
            if c.name in tc.nondef_in_fk_cols
        ]
        undo_uk_d = (
            f"v_uk_rows := pg_catalog.array_append(v_uk_rows, pg_catalog.jsonb_build_object("
            f"'t', v_tkey, 'op', 'D', 'pk', v_pk, 'ub', {_uk_tuples_expr('v_after', tc)}, 'ua', NULL));"
            if tc.nondef_sec_unique_cols else ""
        )
        undo_uk_i = (
            f"v_uk_rows := pg_catalog.array_append(v_uk_rows, pg_catalog.jsonb_build_object("
            f"'t', v_tkey, 'op', 'I', 'pk', v_pk, 'ub', NULL, 'ua', {_uk_tuples_expr('v_before', tc)}));"
            if tc.nondef_sec_unique_cols else ""
        )
        undo_uk_u = (
            f"v_uk_rows := pg_catalog.array_append(v_uk_rows, pg_catalog.jsonb_build_object("
            f"'t', v_tkey, 'op', 'U', 'pk', v_pk, "
            f"'ub', {_uk_tuples_expr('v_after', tc)}, 'ua', {_uk_tuples_expr('v_before', tc)}));"
            if tc.nondef_sec_unique_cols else ""
        )
        undo_branches.append(f"""
          IF v_tkey = {_lit(tkey)} THEN
            IF v_fwd_op = 'I' THEN
              -- Inverse of INSERT is DELETE pinned to post-apply image (v_after)
              v_bh := pgcage._ph_hmac_hex(v_k.img_ipad, v_k.img_opad, pg_catalog.convert_to(v_tkey || '|' || v_pk || '|' || v_after::pg_catalog.text, 'UTF8'::pg_catalog.name));
              {undo_uk_d}
              v_item := pg_catalog.jsonb_build_object('t', v_tkey, 'op', 'D', 'pk', v_pk, 'bh', v_bh);
              v_prev := pg_catalog.jsonb_build_object('t', v_tkey, 'op', 'D', 'pk', v_pk, 'before', {bm_undo}, 'after', NULL);
              v_inv_op := 'D';
            ELSIF v_fwd_op = 'D' THEN
              -- Inverse of DELETE is INSERT restoring ALL non-generated non-volatile columns from before_images (incl. PII!)
              v_b0 := {b0_expr};
              v_ah := pgcage._ph_hmac_hex(v_k.img_ipad, v_k.img_opad, pg_catalog.convert_to(v_tkey || '|' || v_pk || '|' || v_b0::pg_catalog.text, 'UTF8'::pg_catalog.name));
              {undo_uk_i}
              v_item := pg_catalog.jsonb_build_object('t', v_tkey, 'op', 'I', 'pk', v_pk, 'v', {v_obj_undo}, 'ah', v_ah);
              v_prev := pg_catalog.jsonb_build_object('t', v_tkey, 'op', 'I', 'pk', v_pk, 'before', NULL, 'after', {am_undo});
              v_inv_op := 'I';
            ELSE
              -- Inverse of UPDATE is UPDATE pinned to v_after restoring non-volatile v_before columns
              v_b0 := {b0_expr};
              {chr(10).join(undo_fk_upd_checks)}
              v_bh := pgcage._ph_hmac_hex(v_k.img_ipad, v_k.img_opad, pg_catalog.convert_to(v_tkey || '|' || v_pk || '|' || v_after::pg_catalog.text, 'UTF8'::pg_catalog.name));
              v_ah := pgcage._ph_hmac_hex(v_k.img_ipad, v_k.img_opad, pg_catalog.convert_to(v_tkey || '|' || v_pk || '|' || v_b0::pg_catalog.text, 'UTF8'::pg_catalog.name));
              v_set := {set_obj_undo};
              {undo_uk_u}
              v_item := pg_catalog.jsonb_build_object('t', v_tkey, 'op', 'U', 'pk', v_pk, 'bh', v_bh, 'ah', v_ah, 'set', v_set);
              v_prev := pg_catalog.jsonb_build_object('t', v_tkey, 'op', 'U', 'pk', v_pk, 'before', {bm_undo}, 'after', {am_undo});
              v_inv_op := 'U';
            END IF;
          END IF;
        """)

    undo_max_bytes = min(max(env_max_bytes, ph.max_rows * ph.max_row_bytes * 2 + 131072), 67108864)
    add(
        "phantom_fn",
        V5_SIG_PHANTOM_UNDO_PROPOSE,
        "pgcage_api.phantom_undo_propose_v1(p_token text, p_action_uid uuid, p_reason text DEFAULT '', p_operation_id text DEFAULT NULL) RETURNS jsonb",
        f"""
        DECLARE
          g record;
          v_j pgcage.phantom_undo_journal;
          v_existing pgcage.phantom_drafts;
          v_k record;
          v_rec record;
          v_tkey text;
          v_pk text;
          v_fwd_op text;
          v_inv_op text;
          v_before jsonb;
          v_after jsonb;
          v_b0 jsonb;
          v_bh text;
          v_ah text;
          v_set jsonb;
          v_item jsonb;
          v_prev jsonb;
          v_items_arr jsonb[] := ARRAY[]::pg_catalog.jsonb[];
          v_previews_arr jsonb[] := ARRAY[]::pg_catalog.jsonb[];
          v_items jsonb;
          v_previews jsonb;
          v_summary jsonb := '{{}}'::pg_catalog.jsonb;
          v_t_sum jsonb;
          v_tables text[] := ARRAY[]::pg_catalog.text[];
          v_rows integer := 0;
          v_plan_bytes bigint := 2;
          v_bytes integer;
          v_diff_hex text;
          v_draft_uid uuid;
          v_exp timestamptz;
          v_op_id text := p_operation_id;
          v_mut_fk_parents text[] := ARRAY[]::pg_catalog.text[];
          v_uk_rows jsonb[] := ARRAY[]::pg_catalog.jsonb[];
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.exec)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          IF pg_catalog.current_setting('session_replication_role') <> 'origin' THEN
            RAISE EXCEPTION 'SESSION_REPLICATION_ROLE' USING ERRCODE = '55000';
          END IF;
          {coord_preamble_sql}
          PERFORM pgcage._check_env_fence();
          SELECT * INTO g FROM pgcage._verify_grant(p_token, VARIADIC ARRAY['verb:phantom_undo']::pg_catalog.text[]);
          IF p_action_uid IS NULL THEN
            RAISE EXCEPTION 'BAD_ARGS:action_uid' USING ERRCODE = '22023';
          END IF;
          IF v_op_id IS NOT NULL AND v_op_id !~ '^[A-Za-z0-9_-]{{8,64}}$' THEN
            RAISE EXCEPTION 'BAD_ARGS:operation_id' USING ERRCODE = '22023';
          END IF;

          SELECT * INTO v_j FROM pgcage.phantom_undo_journal j
           WHERE j.action_uid = p_action_uid AND j.tenant_id = g.tenant_id;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'PHANTOM_NOT_APPLIED' USING ERRCODE = 'P0404';
          END IF;

          -- Sol P1-5: idempotent lookup on (tenant, actor, target_action_uid, operation_id) BEFORE PHANTOM_ALREADY_UNDONE!
          IF v_op_id IS NOT NULL THEN
            SELECT * INTO v_existing FROM pgcage.phantom_drafts d
             WHERE d.direction = 'undo'
               AND d.tenant_id = g.tenant_id
               AND d.actor = g.actor
               AND d.inverse_of_action_uid = p_action_uid
               AND d.operation_id = v_op_id;
            IF FOUND THEN
              IF COALESCE(v_existing.on_behalf_of, '') IS DISTINCT FROM COALESCE(g.on_behalf_of, '') THEN
                RAISE EXCEPTION 'CONFLICT' USING ERRCODE = 'P0409';
              END IF;
              v_diff_hex := pg_catalog.encode(v_existing.diff_sha256, 'hex');
              RETURN pg_catalog.jsonb_build_object(
                'ok', true, 'status', 'REPLAY', 'draft_uid', v_existing.draft_uid,
                'direction', 'undo', 'inverse_of_action_uid', p_action_uid,
                'diff_sha256', v_diff_hex, 'row_count', v_existing.row_count,
                'byte_count', v_existing.byte_count, 'tables', pg_catalog.to_jsonb(v_existing.tables_touched),
                'summary', v_existing.summary, 'expires_at', v_existing.expires_at,
                'submit_args', pg_catalog.jsonb_build_object(
                  'draft_uid', v_existing.draft_uid::pg_catalog.text,
                  'target_action_uid', p_action_uid::pg_catalog.text,
                  'diff_sha256', v_diff_hex,
                  'row_count', v_existing.row_count,
                  'reason', COALESCE(p_reason, '')
                )
              );
            END IF;
          END IF;

          IF EXISTS (
            SELECT 1 FROM pgcage.phantom_undo_journal j2 WHERE j2.inverse_of_action_uid = p_action_uid
          ) THEN
            RAISE EXCEPTION 'PHANTOM_ALREADY_UNDONE' USING ERRCODE = 'P0409';
          END IF;

          SELECT k.epoch, k.env_ipad, k.env_opad, k.img_ipad, k.img_opad INTO STRICT v_k
            FROM pgcage.phantom_keys k WHERE k.signing;

          -- Reconstruct inverse plan across every (tkey, pk) touched by the forward action
          FOR v_rec IN
            WITH keys AS (
              SELECT e.key AS tk, b.key AS pk, b.value AS b_img, (v_j.after_images -> e.key) -> b.key AS a_img
                FROM pg_catalog.jsonb_each(v_j.before_images) e,
                     LATERAL pg_catalog.jsonb_each(e.value) b
              UNION
              SELECT e.key AS tk, a.key AS pk, (v_j.before_images -> e.key) -> a.key AS b_img, a.value AS a_img
                FROM pg_catalog.jsonb_each(v_j.after_images) e,
                     LATERAL pg_catalog.jsonb_each(e.value) a
            )
            SELECT k.tk, k.pk, k.b_img, k.a_img
              FROM keys k
              JOIN pgcage.phantom_tables pt ON pt.table_key = k.tk
             ORDER BY pt.topo_rank, k.tk COLLATE "C", k.pk COLLATE "C"
          LOOP
            v_tkey := v_rec.tk;
            v_pk := v_rec.pk;
            v_before := v_rec.b_img;
            v_after := v_rec.a_img;
            IF v_before IS NULL AND v_after IS NOT NULL THEN
              v_fwd_op := 'I';
            ELSIF v_before IS NOT NULL AND v_after IS NULL THEN
              v_fwd_op := 'D';
            ELSE
              v_fwd_op := 'U';
            END IF;
            v_item := NULL;
            v_prev := NULL;
            {chr(10).join(undo_branches)}
            IF v_item IS NULL THEN
              CONTINUE;
            END IF;
            v_rows := v_rows + 1;
            IF v_rows > {ph.max_rows} THEN
              RAISE EXCEPTION 'PHANTOM_ROW_BUDGET' USING ERRCODE = '54000';
            END IF;
            v_plan_bytes := v_plan_bytes + pg_catalog.octet_length(v_item::pg_catalog.text)::pg_catalog.int8 + 2;
            IF v_plan_bytes > {undo_max_bytes} THEN
              RAISE EXCEPTION 'PHANTOM_BYTE_BUDGET' USING ERRCODE = '54000';
            END IF;
            v_items_arr := pg_catalog.array_append(v_items_arr, v_item);
            v_previews_arr := pg_catalog.array_append(v_previews_arr, v_prev);
            IF NOT (v_tkey = ANY (v_tables)) THEN
              v_tables := pg_catalog.array_append(v_tables, v_tkey);
            END IF;
            v_t_sum := COALESCE(v_summary -> v_tkey, pg_catalog.jsonb_build_object('I', 0, 'U', 0, 'D', 0));
            v_t_sum := pg_catalog.jsonb_set(
              v_t_sum, ARRAY[v_inv_op],
              pg_catalog.to_jsonb((v_t_sum ->> v_inv_op)::pg_catalog.int4 + 1), false
            );
            v_summary := pg_catalog.jsonb_set(v_summary, ARRAY[v_tkey], v_t_sum, true);
          END LOOP;

          IF v_rows = 0 THEN
            RAISE EXCEPTION 'PHANTOM_EMPTY_DIFF' USING ERRCODE = '22023';
          END IF;
          v_items := pg_catalog.to_jsonb(v_items_arr);
          v_previews := pg_catalog.to_jsonb(v_previews_arr);
          {_render_feasibility_checks("v_items", check_inverse=False)}
          -- Sol P1-4 + Neon P1-2: keep private plan_byte_count separate from public masked preview byte_count,
          -- and bound server-generated undo plans against undo_max_bytes so wide-row UPDATE/DELETE can ALWAYS be undone!
          v_plan_bytes := pg_catalog.octet_length(v_items::pg_catalog.text)::pg_catalog.int8;
          IF v_plan_bytes > {undo_max_bytes} THEN
            RAISE EXCEPTION 'PHANTOM_BYTE_BUDGET' USING ERRCODE = '54000';
          END IF;
          v_bytes := pg_catalog.octet_length(v_previews::pg_catalog.text);
          v_draft_uid := pg_catalog.gen_random_uuid();
          -- Keyed HMAC digest (Opus P0-2 / Dim 6): NEVER an unkeyed SHA-256 over server-side unreadable PII!
          v_diff_hex := pgcage._ph_hmac_hex(
            v_k.env_ipad, v_k.env_opad,
            pg_catalog.convert_to('undo:' || v_draft_uid::pg_catalog.text || ':' || v_items::pg_catalog.text, 'UTF8'::pg_catalog.name)
          );
          v_exp := pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => {ph.draft_ttl_seconds});

          INSERT INTO pgcage.phantom_drafts (
            draft_uid, tenant_id, direction, inverse_of_action_uid, operation_id, key_epoch,
            login_name, actor, on_behalf_of, source_xid, nonce, diff_sha256,
            row_count, byte_count, plan_byte_count, tables_touched, summary, preview_rows, plan, expires_at
          ) VALUES (
            v_draft_uid, g.tenant_id, 'undo', p_action_uid, v_op_id, v_k.epoch,
            'server_undo'::pg_catalog.name, g.actor, g.on_behalf_of,
            '0', pg_catalog.gen_random_uuid(), pg_catalog.decode(v_diff_hex, 'hex'),
            v_rows, v_bytes, v_plan_bytes, v_tables, v_summary, v_previews, v_items, v_exp
          )
          ON CONFLICT (tenant_id, actor, inverse_of_action_uid, operation_id)
            WHERE direction = 'undo' AND operation_id IS NOT NULL DO NOTHING;

          IF NOT FOUND AND v_op_id IS NOT NULL THEN
            SELECT * INTO STRICT v_existing FROM pgcage.phantom_drafts d
             WHERE d.direction = 'undo'
               AND d.tenant_id = g.tenant_id
               AND d.actor = g.actor
               AND d.inverse_of_action_uid = p_action_uid
               AND d.operation_id = v_op_id;
            IF COALESCE(v_existing.on_behalf_of, '') IS DISTINCT FROM COALESCE(g.on_behalf_of, '') THEN
              RAISE EXCEPTION 'CONFLICT' USING ERRCODE = 'P0409';
            END IF;
            v_diff_hex := pg_catalog.encode(v_existing.diff_sha256, 'hex');
            RETURN pg_catalog.jsonb_build_object(
              'ok', true, 'status', 'REPLAY', 'draft_uid', v_existing.draft_uid,
              'direction', 'undo', 'inverse_of_action_uid', p_action_uid,
              'diff_sha256', v_diff_hex, 'row_count', v_existing.row_count,
              'byte_count', v_existing.byte_count, 'tables', pg_catalog.to_jsonb(v_existing.tables_touched),
              'summary', v_existing.summary, 'expires_at', v_existing.expires_at,
              'submit_args', pg_catalog.jsonb_build_object(
                'draft_uid', v_existing.draft_uid::pg_catalog.text,
                'target_action_uid', p_action_uid::pg_catalog.text,
                'diff_sha256', v_diff_hex,
                'row_count', v_existing.row_count,
                'reason', COALESCE(p_reason, '')
              )
            );
          END IF;

          RETURN pg_catalog.jsonb_build_object(
            'ok', true, 'status', 'STAGED', 'draft_uid', v_draft_uid,
            'direction', 'undo', 'inverse_of_action_uid', p_action_uid,
            'diff_sha256', v_diff_hex, 'row_count', v_rows,
            'byte_count', v_bytes, 'tables', pg_catalog.to_jsonb(v_tables),
            'summary', v_summary, 'expires_at', v_exp,
            'submit_args', pg_catalog.jsonb_build_object(
              'draft_uid', v_draft_uid::pg_catalog.text,
              'target_action_uid', p_action_uid::pg_catalog.text,
              'diff_sha256', v_diff_hex,
              'row_count', v_rows,
              'reason', COALESCE(p_reason, '')
            )
          );
        END
        """,
        owner=roles.phantom_fn, tag="ph_undo_propose_v1", grantees=[roles.exec],
        volatility="VOLATILE", secdef=True,
    )

    # phantom_draft_v1(p_token, p_draft_uid, p_limit, p_offset) — APPROVER read lane (masked preview + exact decide_v1 display_digest!)
    add(
        "phantom_fn",
        V5_SIG_PHANTOM_DRAFT,
        "pgcage_api.phantom_draft_v1(p_token text, p_draft_uid uuid, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0) RETURNS jsonb",
        f"""
        DECLARE
          g record;
          v_d pgcage.phantom_drafts;
          v_a pgcage.actions;
          v_verb text;
          v_digest text := NULL;
          v_page jsonb;
          v_total integer;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.approver)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          {coord_preamble_sql}
          PERFORM pgcage._check_env_fence();
          IF p_draft_uid IS NULL OR p_limit IS NULL OR p_limit < 1 OR p_limit > 200 OR p_offset IS NULL OR p_offset < 0 THEN
            RAISE EXCEPTION 'BAD_ARGS' USING ERRCODE = '22023';
          END IF;
          SELECT * INTO g FROM pgcage._verify_grant(
            p_token,
            VARIADIC ARRAY['approve:phantom_apply', 'approve:phantom_undo', 'approve_all:phantom_apply', 'approve_all:phantom_undo']::pg_catalog.text[]
          );
          SELECT * INTO v_d FROM pgcage.phantom_drafts d WHERE d.draft_uid = p_draft_uid;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'PHANTOM_DRAFT_NOT_FOUND' USING ERRCODE = 'P0404';
          END IF;
          v_verb := CASE WHEN v_d.direction = 'undo' THEN 'phantom_undo' ELSE 'phantom_apply' END;
          IF NOT (
            ('approve_all:' || v_verb) = ANY (g.scopes)
            OR (('approve:' || v_verb) = ANY (g.scopes) AND g.tenant_id IS NOT NULL AND v_d.tenant_id = g.tenant_id)
          ) THEN
            RAISE EXCEPTION 'PHANTOM_DRAFT_NOT_FOUND' USING ERRCODE = 'P0404';
          END IF;

          IF v_d.action_uid IS NOT NULL THEN
            SELECT * INTO v_a FROM pgcage.actions a WHERE a.action_uid = v_d.action_uid;
            IF FOUND THEN
              v_digest := pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
                v_a.action_uid::pg_catalog.text || '|' || v_a.tenant_id || '|' || v_a.verb || '|'
                || COALESCE(v_a.subject_key, '') || '|' || v_a.amount::pg_catalog.text || '|' || v_a.args::pg_catalog.text,
                'UTF8'::pg_catalog.name
              )), 'hex');
            END IF;
          END IF;

          v_total := v_d.row_count;
          SELECT COALESCE(pg_catalog.jsonb_agg(e.val ORDER BY e.ord), '[]'::pg_catalog.jsonb)
            INTO v_page
            FROM pg_catalog.jsonb_array_elements(v_d.preview_rows) WITH ORDINALITY AS e(val, ord)
           WHERE e.ord > p_offset AND e.ord <= p_offset + p_limit;

          RETURN pg_catalog.jsonb_build_object(
            'ok', true,
            'draft_uid', v_d.draft_uid,
            'direction', v_d.direction,
            'inverse_of_action_uid', v_d.inverse_of_action_uid,
            'action_uid', v_d.action_uid,
            'action_status', CASE WHEN v_d.action_uid IS NOT NULL THEN v_a.status ELSE NULL END,
            'tenant_id', v_d.tenant_id,
            'actor', v_d.actor,
            'on_behalf_of', v_d.on_behalf_of,
            'diff_sha256', pg_catalog.encode(v_d.diff_sha256, 'hex'),
            'row_count', v_d.row_count,
            'byte_count', v_d.byte_count,
            'tables', pg_catalog.to_jsonb(v_d.tables_touched),
            'summary', v_d.summary,
            'expires_at', v_d.expires_at,
            'display_digest', v_digest,
            'page', pg_catalog.jsonb_build_object(
              'limit', p_limit, 'offset', p_offset, 'total', v_total, 'rows', v_page
            )
          );
        END
        """,
        owner=roles.phantom_fn, tag="ph_draft_v1", grantees=[roles.approver],
        volatility="VOLATILE", secdef=True,
    )

    # phantom_history_v1(p_token, p_limit) — APPROVER read lane (recent applied/undone history)
    add(
        "phantom_fn",
        V5_SIG_PHANTOM_HISTORY,
        "pgcage_api.phantom_history_v1(p_token text, p_limit integer DEFAULT 50) RETURNS jsonb",
        f"""
        DECLARE
          g record;
          v_lim integer := GREATEST(1, LEAST(COALESCE(p_limit, 50), 200));
          v_items jsonb;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.approver)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          {coord_preamble_sql}
          PERFORM pgcage._check_env_fence();
          SELECT * INTO g FROM pgcage._verify_grant(
            p_token,
            VARIADIC ARRAY['approve:phantom_apply', 'approve:phantom_undo', 'approve_all:phantom_apply', 'approve_all:phantom_undo']::pg_catalog.text[]
          );
          SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
            'undo_id', sub.undo_id,
            'action_uid', sub.action_uid,
            'draft_uid', sub.draft_uid,
            'tenant_id', sub.tenant_id,
            'direction', sub.direction,
            'inverse_of_action_uid', sub.inverse_of_action_uid,
            'undone_by_action_uid', sub.undone_by_action_uid,
            'diff_sha256', pg_catalog.encode(sub.diff_sha256, 'hex'),
            'row_count', sub.row_count,
            'applied_by', sub.applied_by,
            'applied_at', sub.applied_at
          ) ORDER BY sub.applied_at DESC), '[]'::pg_catalog.jsonb)
          INTO v_items
          FROM (
            SELECT j.*, u.action_uid AS undone_by_action_uid
              FROM pgcage.phantom_undo_journal j
              LEFT JOIN pgcage.phantom_undo_journal u ON u.inverse_of_action_uid = j.action_uid
             WHERE (
               ('approve_all:' || CASE WHEN j.direction = 'undo' THEN 'phantom_undo' ELSE 'phantom_apply' END) = ANY (g.scopes)
               OR (
                 ('approve:' || CASE WHEN j.direction = 'undo' THEN 'phantom_undo' ELSE 'phantom_apply' END) = ANY (g.scopes)
                 AND g.tenant_id IS NOT NULL AND j.tenant_id = g.tenant_id
               )
             )
             ORDER BY j.applied_at DESC
             LIMIT v_lim
          ) sub;
          RETURN pg_catalog.jsonb_build_object('ok', true, 'items', v_items, 'count', pg_catalog.jsonb_array_length(v_items));
        END
        """,
        owner=roles.phantom_fn, tag="ph_history_v1", grantees=[roles.approver],
        volatility="VOLATILE", secdef=True,
    )

    # Admin key-rotation RPC (Dim 6: sets verify_until = now() + DRAFT_TTL + 2 * APPROVAL_TTL!)
    grace_secs = ph.draft_ttl_seconds + 2 * ph.approval_ttl_seconds
    add(
        "phantom_fn",
        V5_SIG_PHANTOM_ROTATE_KEYS,
        "pgcage_api.phantom_rotate_keys_v1() RETURNS jsonb",
        f"""
        DECLARE
          v_old_epoch integer;
          v_new_epoch integer;
          v_until timestamptz;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.admin)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord_preamble_sql}
          PERFORM pgcage._check_env_fence();
          SELECT k.epoch INTO STRICT v_old_epoch FROM pgcage.phantom_keys k WHERE k.signing FOR UPDATE;
          v_until := pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => {grace_secs});
          UPDATE pgcage.phantom_keys
             SET signing = false,
                 verify_until = v_until
           WHERE epoch = v_old_epoch;
          v_new_epoch := v_old_epoch + 1;
          INSERT INTO pgcage.phantom_keys (epoch, env_ipad, env_opad, img_ipad, img_opad, wal_ipad, wal_opad, signing)
          SELECT v_new_epoch, e.ipad, e.opad, i.ipad, i.opad, w.ipad, w.opad, true
            FROM pgcage._ph_hmac_pads(pg_catalog.sha256(pg_catalog.decode(
              pg_catalog.replace(pg_catalog.gen_random_uuid()::pg_catalog.text, '-', '') ||
              pg_catalog.replace(pg_catalog.gen_random_uuid()::pg_catalog.text, '-', ''), 'hex'))) e,
                 pgcage._ph_hmac_pads(pg_catalog.sha256(pg_catalog.decode(
              pg_catalog.replace(pg_catalog.gen_random_uuid()::pg_catalog.text, '-', '') ||
              pg_catalog.replace(pg_catalog.gen_random_uuid()::pg_catalog.text, '-', ''), 'hex'))) i,
                 pgcage._ph_hmac_pads(pg_catalog.sha256(pg_catalog.decode(
              pg_catalog.replace(pg_catalog.gen_random_uuid()::pg_catalog.text, '-', '') ||
              pg_catalog.replace(pg_catalog.gen_random_uuid()::pg_catalog.text, '-', ''), 'hex'))) w;
          RETURN pg_catalog.jsonb_build_object(
            'ok', true, 'old_epoch', v_old_epoch, 'new_epoch', v_new_epoch, 'old_verify_until', v_until
          );
        END
        """,
        owner=roles.phantom_fn, tag="ph_rotate_keys_v1", grantees=[roles.admin],
        volatility="VOLATILE", secdef=True,
    )

    # Admin expired-draft & stale-bind garbage collector
    add(
        "phantom_fn",
        V5_SIG_PHANTOM_GC_DRAFTS,
        "pgcage_api.phantom_gc_drafts_v1(p_limit integer DEFAULT 500) RETURNS jsonb",
        f"""
        DECLARE
          v_lim integer := GREATEST(1, LEAST(COALESCE(p_limit, 500), 5000));
          v_now timestamptz := pg_catalog.clock_timestamp();
          v_drafts integer := 0;
          v_binds integer := 0;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.admin)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          {coord_preamble_sql}
          -- Read-Committed-safe indexed GC using phantom_drafts_gc_idx & phantom_bind_bound_at_idx (Sol P1-6)
          WITH doomed AS (
            SELECT d2.draft_uid
              FROM pgcage.phantom_drafts d2
             WHERE d2.action_uid IS NULL AND d2.expires_at < v_now
             ORDER BY d2.expires_at, d2.draft_uid
             LIMIT v_lim
               FOR UPDATE OF d2 SKIP LOCKED
          )
          DELETE FROM pgcage.phantom_drafts d
           USING doomed
           WHERE d.draft_uid = doomed.draft_uid
             AND d.action_uid IS NULL
             AND d.expires_at < v_now;
          GET DIAGNOSTICS v_drafts = ROW_COUNT;
          WITH stale_b AS (
            SELECT b2.xid
              FROM pgcage.phantom_bind b2
             WHERE b2.bound_at < v_now - interval '1 hour'
             ORDER BY b2.bound_at, b2.xid
             LIMIT v_lim
               FOR UPDATE OF b2 SKIP LOCKED
          )
          DELETE FROM pgcage.phantom_bind b
           USING stale_b
           WHERE b.xid = stale_b.xid;
          GET DIAGNOSTICS v_binds = ROW_COUNT;
          RETURN pg_catalog.jsonb_build_object('ok', true, 'deleted_drafts', v_drafts, 'deleted_binds', v_binds);
        END
        """,
        owner=roles.phantom_fn, tag="ph_gc_drafts_v1", grantees=[roles.admin],
        volatility="VOLATILE", secdef=True,
    )

    # ------------------------------------------------------------------
    # 3. PER-TABLE ISOLATED REPLAY HELPERS (`owner = roles.phantom_replay_role(tkey)`)
    # ------------------------------------------------------------------
    for tkey in sorted(pcat.tables.keys()):
        tc = pcat.tables[tkey]
        tbl = ph.tables[tkey]
        rep_role = roles.phantom_replay_role(tkey)
        rel_sql = _rel(tc.schema, tc.table)
        tcol = tc.tenant_col
        by_name = {c.name: c for c in tc.columns}
        pk_cols = [by_name[kc] for kc in tbl.key_columns]

        # Cast-free PK-only jsonb_to_record (never touches non-PK NOT NULL domains; preserves explicit PK collation — Neon P1-06!)
        pk_obj_pairs: list[str] = []
        pk_rec_defs: list[str] = []
        pk_join_conds: list[str] = []
        for pidx, pkc in enumerate(pk_cols):
            pk_obj_pairs.extend([_lit(pkc.name), f"(k.pk_arr -> {pidx})"])
            coll_clause = f" COLLATE pg_catalog.{_q(pkc.collation)}" if pkc.collation else ""
            pk_rec_defs.append(f"{_q(pkc.name)} {pkc.format_type}{coll_clause}")
            pk_join_conds.append(f"t.{_q(pkc.name)} OPERATOR(pg_catalog.=) kr.{_q(pkc.name)}")
        pk_obj_sql = _chunked_jsonb_obj(pk_obj_pairs)
        pk_rec_sql = ", ".join(pk_rec_defs)
        sz_t = _row_varlena_size_expr("t", tc)
        tenant_where_t = (
            f" AND {_col_out_expr('t', tcol)} OPERATOR(pg_catalog.=) p_tenant"
            if tcol is not None else ""
        )

        # 3a. _ph_lock_<tkey>(p_tenant, p_items, p_img_ipad, p_img_opad) -> {pk: live_before_img} (O(N) — Opus P1-1!)
        add(
            f"replay:{tkey}",
            f"pgcage._ph_lock_{tkey}(text,jsonb,bytea,bytea)",
            f"pgcage._ph_lock_{tkey}(p_tenant text, p_items jsonb, p_img_ipad bytea, p_img_opad bytea) RETURNS jsonb",
            f"""
            DECLARE
              v_expected integer := pg_catalog.jsonb_array_length(p_items);
              v_found integer := 0;
              v_pks text[] := ARRAY[]::pg_catalog.text[];
              v_imgs jsonb[] := ARRAY[]::pg_catalog.jsonb[];
              v_out jsonb := '{{}}'::pg_catalog.jsonb;
              v_r record;
              v_live_bh text;
            BEGIN
              IF v_expected = 0 THEN
                RETURN v_out;
              END IF;
              -- Lock in deterministic PK COLLATE "C" order to guarantee deadlock-free acquisition!
              -- Pre-encode non-detoasting row size check prevents detoasting drifted oversized rows (Sol P0-11).
              FOR v_r IN
                SELECT k.pk_txt, k.exp_bh,
                       CASE WHEN ({sz_t}) > {ph.max_row_bytes} THEN NULL::pg_catalog.jsonb
                            ELSE {_img_expr('t', tc)} END AS live_img
                  FROM (
                    SELECT (e ->> 'pk') AS pk_txt,
                           (e ->> 'bh') AS exp_bh,
                           (e ->> 'pk')::pg_catalog.jsonb AS pk_arr
                      FROM pg_catalog.jsonb_array_elements(p_items) AS e
                  ) k
                  CROSS JOIN LATERAL pg_catalog.jsonb_to_record({pk_obj_sql}) AS kr({pk_rec_sql})
                  JOIN {rel_sql} t ON {' AND '.join(pk_join_conds)}{tenant_where_t}
                 ORDER BY k.pk_txt COLLATE "C"
                   FOR UPDATE OF t
              LOOP
                IF v_r.live_img IS NULL THEN
                  RAISE EXCEPTION 'PHANTOM_DRIFT' USING ERRCODE = 'P0422';
                END IF;
                v_found := v_found + 1;
                v_live_bh := pgcage._ph_hmac_hex(
                  p_img_ipad, p_img_opad,
                  pg_catalog.convert_to({_lit(tkey)} || '|' || v_r.pk_txt || '|' || v_r.live_img::pg_catalog.text, 'UTF8'::pg_catalog.name)
                );
                IF NOT pgcage._ph_hmac_eq(v_live_bh, v_r.exp_bh) THEN
                  RAISE EXCEPTION 'PHANTOM_DRIFT' USING ERRCODE = 'P0422';
                END IF;
                v_pks := pg_catalog.array_append(v_pks, v_r.pk_txt);
                v_imgs := pg_catalog.array_append(v_imgs, v_r.live_img);
              END LOOP;
              IF v_found <> v_expected THEN
                RAISE EXCEPTION 'PHANTOM_DRIFT' USING ERRCODE = 'P0422';
              END IF;
              SELECT COALESCE(pg_catalog.jsonb_object_agg(p.k, im.v), '{{}}'::pg_catalog.jsonb)
                INTO v_out
                FROM pg_catalog.unnest(v_pks) WITH ORDINALITY AS p(k, ord)
                JOIN pg_catalog.unnest(v_imgs) WITH ORDINALITY AS im(v, ord) USING (ord);
              RETURN v_out;
            END
            """,
            owner=rep_role, tag=f"ph_lock_{tkey}", grantees=[roles.applier_fn],
            volatility="VOLATILE", secdef=True, definer_guard=rep_role,
        )

        # 3b. _ph_exec_ins_<tkey>(p_tenant, p_items, p_is_undo) -> integer
        apply_ins_cols = [c for c in tc.columns if not c.is_volatile and c.is_readable_by_phantom]
        undo_ins_cols = [c for c in tc.columns if not c.is_volatile]
        json_cols = [c.name for c in tc.columns if c.is_json_kind]
        strip_json_sql = (
            " - ARRAY[" + ", ".join(_lit(cn) for cn in json_cols) + "]::pg_catalog.text[]"
            if json_cols else ""
        )

        def _json_decode_expr(c: PhantomColumnCatalog, src_obj: str) -> str:
            lit_c = _lit(c.name)
            if c.is_json_kind == "jsonb":
                raw = (
                    f"(CASE WHEN NOT ({src_obj} ? {lit_c}) OR pg_catalog.jsonb_typeof({src_obj} -> {lit_c}) = 'null' "
                    f"THEN NULL::pg_catalog.jsonb ELSE pg_catalog.jsonb_in(pg_catalog.textout({src_obj} ->> {lit_c})) END)"
                )
            else:
                raw = (
                    f"(CASE WHEN NOT ({src_obj} ? {lit_c}) OR pg_catalog.jsonb_typeof({src_obj} -> {lit_c}) = 'null' "
                    f"THEN NULL::pg_catalog.json ELSE pg_catalog.json_in(pg_catalog.textout({src_obj} ->> {lit_c})) END)"
                )
            if c.typtype == "d":
                # Native CoerceToDomain preserves JSON 'null' vs SQL NULL AND raw json whitespace;
                # PostgreSQL forbids user CREATE CAST involving domains so this is cast-escalation-safe (Sol P1-03 / Neon P1-05).
                return f"CAST({raw} AS {c.format_type})"
            return raw

        def _render_ins_stmt(
            cols: list[PhantomColumnCatalog],
            *,
            _tcol: PhantomColumnCatalog | None = tcol,
            _rel_sql: str = rel_sql,
            _strip_json_sql: str = strip_json_sql,
            _pk_con: str = tc.pk_constraint,
        ) -> str:
            if not cols:
                return "v_cnt := 0;"
            col_names = ", ".join(_q(c.name) for c in cols)
            ov = " OVERRIDING SYSTEM VALUE" if any(c.identity == "a" for c in cols) else ""
            non_json_cols = [c for c in cols if not c.is_json_kind]
            rec_defs = ", ".join(f"{_q(c.name)} {c.format_type}" for c in non_json_cols)
            rec_join = (
                f"CROSS JOIN LATERAL pg_catalog.jsonb_to_record((e -> 'v'){_strip_json_sql}) AS r({rec_defs})"
                if non_json_cols else ""
            )
            sel_exprs: list[str] = []
            for c in cols:
                if c.is_json_kind:
                    sel_exprs.append(_json_decode_expr(c, "(e -> 'v')"))
                else:
                    sel_exprs.append(f"r.{_q(c.name)}")
            tenant_check_ins = ""
            if _tcol is not None:
                tenant_check_ins = (
                    f"IF EXISTS (SELECT 1 FROM pg_catalog.jsonb_array_elements(p_items) e "
                    f"WHERE ((e -> 'v') ->> {_lit(_tcol.name)}) IS DISTINCT FROM p_tenant) THEN "
                    f"RAISE EXCEPTION 'PHANTOM_TENANT_SCOPE' USING ERRCODE = '42501'; END IF;\n"
                )
            return f"""
              {tenant_check_ins}
              BEGIN
                INSERT INTO {_rel_sql} ({col_names}){ov}
                SELECT {', '.join(sel_exprs)}
                  FROM pg_catalog.jsonb_array_elements(p_items) AS e
                  {rec_join}
                ON CONFLICT ON CONSTRAINT {_q(_pk_con)} DO NOTHING;
              EXCEPTION WHEN unique_violation OR foreign_key_violation OR exclusion_violation OR check_violation OR not_null_violation THEN
                RAISE EXCEPTION 'PHANTOM_REPLAY_CONFLICT' USING ERRCODE = 'P0409';
              END;
              GET DIAGNOSTICS v_cnt = ROW_COUNT;
            """

        add(
            f"replay:{tkey}",
            f"pgcage._ph_exec_ins_{tkey}(text,jsonb,boolean)",
            f"pgcage._ph_exec_ins_{tkey}(p_tenant text, p_items jsonb, p_is_undo boolean) RETURNS integer",
            f"""
            DECLARE
              v_expected integer := pg_catalog.jsonb_array_length(p_items);
              v_cnt integer := 0;
            BEGIN
              IF v_expected = 0 THEN
                RETURN 0;
              END IF;
              IF p_is_undo THEN
                {_render_ins_stmt(undo_ins_cols)}
              ELSE
                {_render_ins_stmt(apply_ins_cols)}
              END IF;
              IF v_cnt <> v_expected THEN
                RAISE EXCEPTION 'PHANTOM_DRIFT' USING ERRCODE = 'P0422';
              END IF;
              RETURN v_cnt;
            END
            """,
            owner=rep_role, tag=f"ph_ins_{tkey}", grantees=[roles.applier_fn],
            volatility="VOLATILE", secdef=True, definer_guard=rep_role,
        )

        # 3c. _ph_exec_upd_<tkey>(p_tenant, p_items, p_is_undo) -> integer (O(C) single jsonb_populate_record per row!)
        apply_upd_cols = [
            c for c in tc.columns
            if not c.is_pk and not c.is_volatile and c.identity != "a" and c.is_readable_by_phantom and c.is_writable
        ]
        undo_upd_cols = [
            c for c in tc.columns
            if not c.is_pk and not c.is_volatile and c.identity != "a"
        ]

        def _render_upd_stmt(
            cols: list[PhantomColumnCatalog],
            *,
            _tcol: PhantomColumnCatalog | None = tcol,
            _rel_sql: str = rel_sql,
            _strip_json_sql: str = strip_json_sql,
            _pk_obj_sql: str = pk_obj_sql,
            _pk_rec_sql: str = pk_rec_sql,
            _pk_join_conds: list[str] = pk_join_conds,
            _tenant_where_t: str = tenant_where_t,
        ) -> str:
            if not cols:
                return "v_cnt := v_expected;"
            target_cols = ", ".join(_q(c.name) for c in cols)
            val_exprs: list[str] = []
            for c in cols:
                if c.is_json_kind:
                    val_exprs.append(
                        f"CASE WHEN (u.s ? {_lit(c.name)}) THEN {_json_decode_expr(c, 'u.s')} ELSE t.{_q(c.name)} END"
                    )
                else:
                    val_exprs.append(
                        f"CASE WHEN (u.s ? {_lit(c.name)}) THEN rec.{_q(c.name)} ELSE t.{_q(c.name)} END"
                    )
            if len(cols) == 1:
                set_sql = (
                    f"{target_cols} = (SELECT {val_exprs[0]} "
                    f"FROM pg_catalog.jsonb_populate_record(t, u.s{_strip_json_sql}) AS rec)"
                )
            else:
                set_sql = (
                    f"({target_cols}) = (SELECT {', '.join(val_exprs)} "
                    f"FROM pg_catalog.jsonb_populate_record(t, u.s{_strip_json_sql}) AS rec)"
                )
            tenant_check_upd = ""
            if _tcol is not None:
                tenant_check_upd = (
                    f"IF EXISTS (SELECT 1 FROM pg_catalog.jsonb_array_elements(p_items) e "
                    f"WHERE ((e -> 'set') ? {_lit(_tcol.name)}) AND ((e -> 'set') ->> {_lit(_tcol.name)}) IS DISTINCT FROM p_tenant) THEN "
                    f"RAISE EXCEPTION 'PHANTOM_TENANT_SCOPE' USING ERRCODE = '42501'; END IF;\n"
                )
            return f"""
              {tenant_check_upd}
              BEGIN
                UPDATE {_rel_sql} t
                   SET {set_sql}
                  FROM (
                    SELECT (e -> 'set') AS s, (e ->> 'pk')::pg_catalog.jsonb AS pk_arr
                      FROM pg_catalog.jsonb_array_elements(p_items) AS e
                  ) u
                  CROSS JOIN LATERAL pg_catalog.jsonb_to_record({_pk_obj_sql.replace('k.pk_arr', 'u.pk_arr')}) AS kr({_pk_rec_sql})
                 WHERE {' AND '.join(_pk_join_conds)}{_tenant_where_t};
              EXCEPTION WHEN unique_violation OR foreign_key_violation OR exclusion_violation OR check_violation OR not_null_violation THEN
                RAISE EXCEPTION 'PHANTOM_REPLAY_CONFLICT' USING ERRCODE = 'P0409';
              END;
              GET DIAGNOSTICS v_cnt = ROW_COUNT;
            """

        add(
            f"replay:{tkey}",
            f"pgcage._ph_exec_upd_{tkey}(text,jsonb,boolean)",
            f"pgcage._ph_exec_upd_{tkey}(p_tenant text, p_items jsonb, p_is_undo boolean) RETURNS integer",
            f"""
            DECLARE
              v_expected integer := pg_catalog.jsonb_array_length(p_items);
              v_cnt integer := 0;
            BEGIN
              IF v_expected = 0 THEN
                RETURN 0;
              END IF;
              IF p_is_undo THEN
                {_render_upd_stmt(undo_upd_cols)}
              ELSE
                {_render_upd_stmt(apply_upd_cols)}
              END IF;
              IF v_cnt <> v_expected THEN
                RAISE EXCEPTION 'PHANTOM_DRIFT' USING ERRCODE = 'P0422';
              END IF;
              RETURN v_cnt;
            END
            """,
            owner=rep_role, tag=f"ph_upd_{tkey}", grantees=[roles.applier_fn],
            volatility="VOLATILE", secdef=True, definer_guard=rep_role,
        )

        # 3d. _ph_exec_del_<tkey>(p_tenant, p_items) -> integer
        add(
            f"replay:{tkey}",
            f"pgcage._ph_exec_del_{tkey}(text,jsonb)",
            f"pgcage._ph_exec_del_{tkey}(p_tenant text, p_items jsonb) RETURNS integer",
            f"""
            DECLARE
              v_expected integer := pg_catalog.jsonb_array_length(p_items);
              v_cnt integer := 0;
            BEGIN
              IF v_expected = 0 THEN
                RETURN 0;
              END IF;
              BEGIN
                DELETE FROM {rel_sql} t
                 USING (
                   SELECT (e ->> 'pk')::pg_catalog.jsonb AS pk_arr
                     FROM pg_catalog.jsonb_array_elements(p_items) AS e
                 ) k
                 CROSS JOIN LATERAL pg_catalog.jsonb_to_record({pk_obj_sql}) AS kr({pk_rec_sql})
                 WHERE {' AND '.join(pk_join_conds)}{tenant_where_t};
              EXCEPTION WHEN unique_violation OR foreign_key_violation OR check_violation OR not_null_violation THEN
                RAISE EXCEPTION 'PHANTOM_REPLAY_CONFLICT' USING ERRCODE = 'P0409';
              END;
              GET DIAGNOSTICS v_cnt = ROW_COUNT;
              IF v_cnt <> v_expected THEN
                RAISE EXCEPTION 'PHANTOM_DRIFT' USING ERRCODE = 'P0422';
              END IF;
              RETURN v_cnt;
            END
            """,
            owner=rep_role, tag=f"ph_del_{tkey}", grantees=[roles.applier_fn],
            volatility="VOLATILE", secdef=True, definer_guard=rep_role,
        )

        # 3e. _ph_check_deferred_<tkey>(p_probe_only boolean): verify scoped deferrable app constraints
        # owned by <prefix>_ph_<tkey> (zero access to phantom_keys/phantom_tx_gate/pg_logical_emit_message — Neon P0-1!).
        # Called with p_probe_only=true by phantom_preview_v1 (rolls back SET CONSTRAINTS inside subtransaction)
        # and p_probe_only=false by phantom_apply_v1 (maps violations to P0409 while ledger bijection FKs stay deferred).
        if tc.deferrable_constraints:
            con_list_sql = ", ".join(f"{_q(tc.schema)}.{_q(cn)}" for cn in tc.deferrable_constraints)
            add(
                f"replay:{tkey}",
                f"pgcage._ph_check_deferred_{tkey}(boolean)",
                f"pgcage._ph_check_deferred_{tkey}(p_probe_only boolean DEFAULT false) RETURNS text",
                f"""
                BEGIN
                  IF p_probe_only THEN
                    BEGIN
                      SET CONSTRAINTS {con_list_sql} IMMEDIATE;
                      RAISE EXCEPTION '__pgcage_probe_ok__' USING ERRCODE = 'P0998';
                    EXCEPTION
                      WHEN SQLSTATE 'P0998' THEN RETURN 'OK';
                      WHEN OTHERS THEN RETURN SQLSTATE;
                    END;
                  ELSE
                    BEGIN
                      SET CONSTRAINTS {con_list_sql} IMMEDIATE;
                    EXCEPTION WHEN unique_violation OR foreign_key_violation OR exclusion_violation OR check_violation OR not_null_violation THEN
                      RAISE EXCEPTION 'PHANTOM_REPLAY_CONFLICT' USING ERRCODE = 'P0409';
                    END;
                    RETURN 'OK';
                  END IF;
                END
                """,
                owner=rep_role, tag=f"ph_defchk_{tkey}", grantees=[roles.applier_fn, roles.phantom_fn],
                volatility="VOLATILE", secdef=True, definer_guard=rep_role,
            )

    # ------------------------------------------------------------------
    # 4. APPLIER_FN-OWNED ENTRYPOINT (`phantom_apply_v1`)
    # ------------------------------------------------------------------
    # Phase D1 (child-first D when neither tkey nor any descendant U mutates an FK column into tkey's subtree)
    # -> Phase IU (parent-first per-table U then I, or I then U on self-referencing immediate-FK tables)
    # -> Phase D2 (remaining child-first D) -> scoped deferrable app constraint checks -> Phase V (mirror proof).
    phase_l_calls: list[str] = []
    phase_d1_calls: list[str] = []
    phase_iu_calls: list[str] = []
    phase_d2_calls: list[str] = []
    phase_defchk_calls: list[str] = []
    mirror_a0_cases: list[str] = []

    for tkey in pcat.topo_parent_first:
        tc = pcat.tables[tkey]
        if tc.deferrable_constraints:
            phase_defchk_calls.append(f"PERFORM pgcage._ph_check_deferred_{tkey}(false);")
        phase_l_calls.append(f"""
          SELECT COALESCE(pg_catalog.jsonb_agg(e), '[]'::pg_catalog.jsonb) INTO v_sub
            FROM pg_catalog.jsonb_array_elements(v_plan) AS e
           WHERE (e ->> 't') = {_lit(tkey)} AND (e ->> 'op') IN ('U', 'D');
          IF pg_catalog.jsonb_array_length(v_sub) > 0 THEN
            v_tbl_imgs := pgcage._ph_lock_{tkey}(v_tenant, v_sub, v_pads.img_ipad, v_pads.img_opad);
            v_before_imgs := pg_catalog.jsonb_set(v_before_imgs, ARRAY[{_lit(tkey)}], v_tbl_imgs, true);
          END IF;
        """)
        ins_block = f"""
          SELECT COALESCE(pg_catalog.jsonb_agg(e), '[]'::pg_catalog.jsonb) INTO v_sub
            FROM pg_catalog.jsonb_array_elements(v_plan) AS e
           WHERE (e ->> 't') = {_lit(tkey)} AND (e ->> 'op') = 'I';
          IF pg_catalog.jsonb_array_length(v_sub) > 0 THEN
            PERFORM pgcage._ph_exec_ins_{tkey}(v_tenant, v_sub, v_is_undo);
          END IF;
        """
        upd_block = f"""
          SELECT COALESCE(pg_catalog.jsonb_agg(e), '[]'::pg_catalog.jsonb) INTO v_sub
            FROM pg_catalog.jsonb_array_elements(v_plan) AS e
           WHERE (e ->> 't') = {_lit(tkey)} AND (e ->> 'op') = 'U';
          IF pg_catalog.jsonb_array_length(v_sub) > 0 THEN
            PERFORM pgcage._ph_exec_upd_{tkey}(v_tenant, v_sub, v_is_undo);
          END IF;
        """
        # Parent-first per-table U then I (so U freeing a secondary unique key precedes I reusing it),
        # or I then U when the table has a self-referencing immediate FK!
        phase_iu_calls.append((ins_block + upd_block) if tc.has_self_nondef_fk else (upd_block + ins_block))
        mirror_a0_cases.append(f"WHEN {_lit(tkey)} THEN {_null_volatile_expr('f.after_img', tc)}")

    for tkey in pcat.topo_child_first:
        can_early_del = _can_early_del_sql(tkey, "v_plan")
        phase_d1_calls.append(f"""
          IF {can_early_del} THEN
            SELECT COALESCE(pg_catalog.jsonb_agg(e), '[]'::pg_catalog.jsonb) INTO v_sub
              FROM pg_catalog.jsonb_array_elements(v_plan) AS e
             WHERE (e ->> 't') = {_lit(tkey)} AND (e ->> 'op') = 'D';
            IF pg_catalog.jsonb_array_length(v_sub) > 0 THEN
              PERFORM pgcage._ph_exec_del_{tkey}(v_tenant, v_sub);
            END IF;
            v_del_done := pg_catalog.array_append(v_del_done, {_lit(tkey)});
          END IF;
        """)
        phase_d2_calls.append(f"""
          IF NOT ({_lit(tkey)} = ANY (v_del_done)) THEN
            SELECT COALESCE(pg_catalog.jsonb_agg(e), '[]'::pg_catalog.jsonb) INTO v_sub
              FROM pg_catalog.jsonb_array_elements(v_plan) AS e
             WHERE (e ->> 't') = {_lit(tkey)} AND (e ->> 'op') = 'D';
            IF pg_catalog.jsonb_array_length(v_sub) > 0 THEN
              PERFORM pgcage._ph_exec_del_{tkey}(v_tenant, v_sub);
            END IF;
          END IF;
        """)

    add(
        "applier_fn",
        V5_SIG_PHANTOM_APPLY,
        "pgcage_api.phantom_apply_v1(p_action_uid uuid, p_claim_generation integer, p_expected_draft_uid uuid) RETURNS jsonb",
        f"""
        DECLARE
          v_ctx jsonb;
          v_tenant text;
          v_plan jsonb;
          v_is_undo boolean;
          v_epoch integer;
          v_pads record;
          v_xid xid8;
          v_sub jsonb;
          v_tbl_imgs jsonb;
          v_before_imgs jsonb := '{{}}'::pg_catalog.jsonb;
          v_after_imgs jsonb := '{{}}'::pg_catalog.jsonb;
          v_del_done text[] := ARRAY[]::pg_catalog.text[];
          v_m_cnt integer := 0;
          v_m_ok boolean := false;
          v_plan_cnt integer;
          v_undo_id uuid;
          v_draft_uid uuid;
          v_diff_hex text;
          v_provider_ref text;
          v_extra_raw boolean;
        BEGIN
          IF session_user::pg_catalog.text <> {_lit(roles.worker)} THEN
            RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
          END IF;
          IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'ISOLATION' USING ERRCODE = '55000';
          END IF;
          IF pg_catalog.current_setting('session_replication_role') <> 'origin' THEN
            RAISE EXCEPTION 'SESSION_REPLICATION_ROLE' USING ERRCODE = '55000';
          END IF;
          {coord_preamble_sql}
          PERFORM pgcage._check_env_fence();

          v_ctx := pgcage._ph_lock_claim(p_action_uid, p_claim_generation, p_expected_draft_uid);
          IF (v_ctx ->> 'status') = 'REPLAY' THEN
            RETURN v_ctx;
          END IF;

          v_tenant := v_ctx ->> 'tenant_id';
          v_plan := v_ctx -> 'plan';
          v_is_undo := (v_ctx ->> 'direction') = 'undo';
          v_epoch := (v_ctx ->> 'key_epoch')::pg_catalog.int4;
          v_draft_uid := (v_ctx ->> 'draft_uid')::pg_catalog.uuid;
          v_diff_hex := v_ctx ->> 'diff_sha256';
          v_plan_cnt := pg_catalog.jsonb_array_length(v_plan);

          SELECT p.img_ipad, p.img_opad INTO v_pads FROM pgcage._ph_img_pads(v_epoch) p;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'PHANTOM_DRAFT_EXPIRED' USING ERRCODE = 'P0410';
          END IF;

          -- Phase L: Global key-ordered row FOR UPDATE + drift check (bh verification)
          {chr(10).join(phase_l_calls)}

          -- Phase M: Enter Mirror mode + defer constraints
          v_xid := pg_catalog.pg_current_xact_id();
          DELETE FROM pgcage.phantom_cap WHERE xid = v_xid AND mode = 'M';
          DELETE FROM pgcage.phantom_apply_ctx WHERE xid = v_xid;
          INSERT INTO pgcage.phantom_apply_ctx (xid, action_uid, tenant_id)
          VALUES (v_xid, p_action_uid, v_tenant);
          SET CONSTRAINTS ALL DEFERRED;

          -- Phase D1 (early child-first D), Phase IU (parent-first U/I), Phase D2 (remaining D), scoped deferred app checks
          {chr(10).join(phase_d1_calls)}
          {chr(10).join(phase_iu_calls)}
          {chr(10).join(phase_d2_calls)}
          {chr(10).join(phase_defchk_calls)}

          DELETE FROM pgcage.phantom_apply_ctx WHERE xid = v_xid;

          -- Phase V: O(N) Strict Mirror Proof (Opus P1-1 + Sol P0-05 + Neon P1-3:
          -- BOTH exact raw pre-fold signed contribution multiset (tkey, pk, sgn, cnt) AND hash-joined folded endpoints!)
          WITH raw_m AS (
            SELECT c.tkey, c.pk, c.sgn, pg_catalog.count(*)::pg_catalog.int8 AS cnt
              FROM pgcage.phantom_cap c
             WHERE c.xid = v_xid AND c.mode = 'M'
             GROUP BY c.tkey, c.pk, c.sgn
          ),
          exp_m AS (
            SELECT x.tkey, x.pk, x.sgn, pg_catalog.count(*)::pg_catalog.int8 AS cnt
              FROM (
                SELECT (e ->> 't') AS tkey, (e ->> 'pk') AS pk, 1::pg_catalog.int2 AS sgn
                  FROM pg_catalog.jsonb_array_elements(v_plan) e
                 WHERE (e ->> 'op') IN ('I', 'U')
                UNION ALL
                SELECT (e ->> 't') AS tkey, (e ->> 'pk') AS pk, -1::pg_catalog.int2 AS sgn
                  FROM pg_catalog.jsonb_array_elements(v_plan) e
                 WHERE (e ->> 'op') IN ('U', 'D')
              ) x
             GROUP BY x.tkey, x.pk, x.sgn
          )
          SELECT EXISTS (
            SELECT 1
              FROM raw_m r
              FULL OUTER JOIN exp_m ex
                ON ex.tkey = r.tkey AND ex.pk = r.pk AND ex.sgn = r.sgn
             WHERE r.cnt IS DISTINCT FROM ex.cnt
          ) INTO v_extra_raw;
          IF v_extra_raw THEN
            RAISE EXCEPTION 'PHANTOM_REPLAY_DIVERGED' USING ERRCODE = 'P0409';
          END IF;

          WITH folded AS MATERIALIZED (
            SELECT f.tkey, f.pk, f.op, f.before_img, f.after_img,
                   CASE f.tkey {' '.join(mirror_a0_cases)} ELSE f.after_img END AS a0_img
              FROM pgcage._ph_fold(v_xid, 'M'::"char") f
          ),
          plan AS MATERIALIZED (
            SELECT (e ->> 't') AS tkey, (e ->> 'pk') AS pk, e
              FROM pg_catalog.jsonb_array_elements(v_plan) e
          )
          SELECT pg_catalog.count(*)::pg_catalog.int4,
                 COALESCE(pg_catalog.bool_and(
                   f.tkey IS NOT NULL
                   AND p.tkey IS NOT NULL
                   AND (p.e ->> 'op') = f.op
                   AND (
                     f.op NOT IN ('U', 'D')
                     OR pgcage._ph_hmac_eq(
                          pgcage._ph_hmac_hex(
                            v_pads.img_ipad, v_pads.img_opad,
                            pg_catalog.convert_to(f.tkey || '|' || f.pk || '|' || f.before_img::pg_catalog.text, 'UTF8'::pg_catalog.name)
                          ),
                          p.e ->> 'bh'
                        )
                   )
                   AND (
                     f.op NOT IN ('I', 'U')
                     OR pgcage._ph_hmac_eq(
                          pgcage._ph_hmac_hex(
                            v_pads.img_ipad, v_pads.img_opad,
                            pg_catalog.convert_to(f.tkey || '|' || f.pk || '|' || f.a0_img::pg_catalog.text, 'UTF8'::pg_catalog.name)
                          ),
                          p.e ->> 'ah'
                        )
                   )
                 ), false)
            INTO v_m_cnt, v_m_ok
            FROM folded f
            FULL OUTER JOIN plan p ON p.tkey = f.tkey AND p.pk = f.pk;

          IF NOT v_m_ok OR v_m_cnt <> v_plan_cnt THEN
            RAISE EXCEPTION 'PHANTOM_REPLAY_DIVERGED' USING ERRCODE = 'P0409';
          END IF;

          SELECT COALESCE(pg_catalog.jsonb_object_agg(sub.tkey, sub.pk_map), '{{}}'::pg_catalog.jsonb)
            INTO v_after_imgs
            FROM (
              SELECT f.tkey, pg_catalog.jsonb_object_agg(f.pk, f.after_img) AS pk_map
                FROM pgcage._ph_fold(v_xid, 'M'::"char") f
               WHERE f.op IN ('I', 'U') AND f.after_img IS NOT NULL
               GROUP BY f.tkey
            ) sub;

          DELETE FROM pgcage.phantom_cap WHERE xid = v_xid AND mode = 'M';

          -- Phase J: Insert undo journal (mutual deferred FK enforces frozen finish_v1 in this SAME tx!)
          v_undo_id := pg_catalog.gen_random_uuid();
          v_provider_ref := 'phantom:' || v_draft_uid::pg_catalog.text || ':' || v_diff_hex;
          SET CONSTRAINTS pgcage.{PHANTOM_UNDO_DURABILITY_TRIGGER} DEFERRED;
          BEGIN
            INSERT INTO pgcage.phantom_undo_journal (
              undo_id, action_uid, claim_generation, provider_ref, draft_uid, tenant_id,
              direction, inverse_of_action_uid, diff_sha256, row_count,
              before_images, after_images, applied_by
            ) VALUES (
              v_undo_id, p_action_uid, p_claim_generation, v_provider_ref, v_draft_uid, v_tenant,
              v_ctx ->> 'direction',
              CASE WHEN v_ctx ->> 'inverse_of_action_uid' IS NOT NULL THEN (v_ctx ->> 'inverse_of_action_uid')::pg_catalog.uuid ELSE NULL END,
              pg_catalog.decode(v_diff_hex, 'hex'),
              (v_ctx ->> 'row_count')::pg_catalog.int4,
              v_before_imgs, v_after_imgs,
              COALESCE(v_ctx ->> 'approved_by', session_user::pg_catalog.text)
            );
          EXCEPTION WHEN unique_violation THEN
            RAISE EXCEPTION 'PHANTOM_ALREADY_UNDONE' USING ERRCODE = 'P0409';
          END;

          RETURN pg_catalog.jsonb_build_object(
            'ok', true,
            'status', 'APPLIED',
            'action_uid', p_action_uid,
            'draft_uid', v_draft_uid,
            'undo_id', v_undo_id,
            'provider_ref', v_provider_ref,
            'row_count', (v_ctx ->> 'row_count')::pg_catalog.int4
          );
        END
        """,
        owner=roles.applier_fn, tag="ph_apply_v1", grantees=[roles.worker],
        volatility="VOLATILE", secdef=True,
    )

    # ------------------------------------------------------------------
    # 5. OPTIONAL REAPER (`owner = roles.phantom_reaper_role`, granted ONLY to `roles.admin`)
    # ------------------------------------------------------------------
    if roles.phantom_reaper:
        add(
            "reaper",
            V5_SIG_PHANTOM_REAP,
            "pgcage_api.phantom_reap_v1(p_terminate boolean DEFAULT true) RETURNS jsonb",
            f"""
            DECLARE
              v_r record;
              v_ok boolean;
              v_cnt integer := 0;
              v_pids integer[] := ARRAY[]::pg_catalog.int4[];
            BEGIN
              IF session_user::pg_catalog.text <> {_lit(roles.admin)} THEN
                RAISE EXCEPTION 'WRONG_PRINCIPAL' USING ERRCODE = '42501';
              END IF;
              {coord_preamble_sql}
              FOR v_r IN
                SELECT sa.pid
                  FROM pg_catalog.pg_stat_activity sa
                  JOIN pgcage.phantom_logins pl ON pl.role_oid = sa.usesysid
                 WHERE sa.datname = pg_catalog.current_database()
                   AND sa.pid <> pg_catalog.pg_backend_pid()
                   AND sa.xact_start IS NOT NULL
                   AND sa.xact_start < pg_catalog.clock_timestamp() - pg_catalog.make_interval(secs => {max(1, ph.session.transaction_timeout_ms // 1000)})
              LOOP
                IF COALESCE(p_terminate, true) THEN
                  v_ok := pg_catalog.pg_terminate_backend(v_r.pid);
                ELSE
                  v_ok := pg_catalog.pg_cancel_backend(v_r.pid);
                END IF;
                IF COALESCE(v_ok, false) THEN
                  v_cnt := v_cnt + 1;
                  v_pids := pg_catalog.array_append(v_pids, v_r.pid);
                END IF;
              END LOOP;
              RETURN pg_catalog.jsonb_build_object('ok', true, 'reaped', v_cnt, 'pids', pg_catalog.to_jsonb(v_pids));
            END
            """,
            owner=roles.phantom_reaper_role, tag="ph_reap_v1", grantees=[roles.admin],
            volatility="VOLATILE", secdef=True,
        )

    return stmts, digests

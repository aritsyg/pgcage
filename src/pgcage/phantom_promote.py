"""Promote an approved Stage 2 (`pgcage phantom`) workflow into a Stage 3 (`pgcage.toml`) autonomous policy spec.

Bridges speculative drafts (`pgcage phantom`) to deterministic, DB-enforced autonomy (`pgcage.toml` Core):
- Zero-table outbox mode (default): inspects an optional approved/executed phantom draft and synthesizes
  a closed-grammar, schema-validated `pgcage.toml` with rolling budget pools, threshold auto-approvals,
  hard `override_max` ceilings, and optional attenuated sub-agent delegation trees.
- Table-bound mode (`--bind-tables --dsn <dsn>`): introspects enrolled tables' real owners, primary keys,
  Stage 3-compatible columns, auto-masked PII policies (`email`, `last4`, `redact`), status columns
  (`require`), and numeric ceiling pairs (`ceiling`) directly from a live PostgreSQL database to emit
  a complete table-bound Stage 3 `pgcage.toml` (`[tables.<key>]` + `[tables.<key>.columns]` +
  `[tables.<key>.readers.*]` + `[verbs.<name>]` bound to `table = ...`) ready for `pgcage plan`,
  `install`, `check`, and `verify`.
"""
from __future__ import annotations

import json
import os
import re
import tomllib
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql as psql

from .error_codes import sanitize_text_line
from .phantom_runtime import PhantomApprover
from .spec import (
    ALLOWED_BALANCE_COL_TYPES,
    ALLOWED_BOUND_COL_TYPES,
    ALLOWED_KEY_TYPES,
    ALLOWED_MASKS,
    ALLOWED_TENANT_TYPES,
    LOGICAL_KEY_RE,
    PHYS_IDENT_BAD_RE,
    RESERVED_LIST_WIRE_KEYS,
    load_spec,
    parse_spec_dict,
)

_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

_EMAIL_COL_PATTERNS = ("email", "e_mail")
_LAST4_COL_PATTERNS = (
    "phone",
    "mobile",
    "tel_num",
    "ssn",
    "social_security",
    "tax_id",
    "tin",
    "card_num",
    "card_number",
    "pan",
    "iban",
    "routing_num",
    "account_num",
    "acct_num",
    "last4",
    "passport",
    "drivers_license",
    "license_num",
)
_REDACT_COL_PATTERNS = (
    "password",
    "passwd",
    "secret",
    "api_key",
    "access_token",
    "refresh_token",
    "private_key",
)
_STATUS_COL_NAMES = frozenset({"status", "state"})
_STATUS_COL_SUFFIXES = ("_status", "_state")
_TERMINAL_STATUS_VALUES = frozenset({
    "cancelled",
    "canceled",
    "void",
    "voided",
    "deleted",
    "archived",
    "closed",
    "failed",
    "refunded",
    "suspended",
    "revoked",
    "rejected",
    "expired",
})
_CEILING_USED_TOKENS = (
    "refunded",
    "spent",
    "used",
    "credited",
    "disbursed",
    "drawn",
    "consumed",
    "claimed",
    "paid_out",
    "applied",
    "deducted",
    "settled",
)
_CEILING_LIMIT_TOKENS = (
    "total",
    "limit",
    "cap",
    "max",
    "budget",
    "allowance",
    "gross",
    "principal",
    "amount",
    "authorized",
    "ceiling",
    "quota",
)
_FILTER_PREFERRED_NAMES = frozenset({"status", "state", "plan", "tier", "currency", "kind", "type", "category"})


def _tq(val: str) -> str:
    """Render a TOML basic double-quoted string safely."""
    return json.dumps(val, ensure_ascii=False)


def _to_int(val: Any) -> int | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str) and re.fullmatch(r"-?\d+", val.strip()):
        return int(val.strip())
    return None


def _norm_pg_type(fmt: str) -> str:
    """Normalize PostgreSQL `format_type(atttypid, atttypmod)` to Stage 3 `ALLOWED_BOUND_COL_TYPES` names."""
    s = fmt.strip().lower()
    s = re.sub(r"\([^)]*\)", "", s).strip()
    aliases = {
        "int2": "smallint",
        "int4": "integer",
        "int": "integer",
        "int8": "bigint",
        "varchar": "character varying",
        "bool": "boolean",
        "decimal": "numeric",
        "timestamptz": "timestamp with time zone",
        "timestamp": "timestamp without time zone",
    }
    return aliases.get(s, s)


def _make_logical_key(raw: str, used: set[str]) -> str:
    """Build a unique `LOGICAL_KEY_RE`-compliant key from a physical table name."""
    base = re.sub(r"[^a-z0-9_]", "_", raw.lower()).strip("_") or "tbl"
    if not ("a" <= base[0] <= "z"):
        base = f"t_{base}"
    base = base[:32]
    cand = base
    n = 2
    while cand in used or not LOGICAL_KEY_RE.fullmatch(cand):
        suffix = f"_{n}"
        cand = f"{base[: 40 - len(suffix)]}{suffix}"
        n += 1
    used.add(cand)
    return cand


def _singularize(key: str) -> str:
    if len(key) > 3 and key.endswith("ies"):
        return key[:-3] + "y"
    if len(key) > 2 and key.endswith("s") and not key.endswith("ss"):
        return key[:-1]
    return key


def _detect_column_mask(
    col_name: str,
    norm_type: str,
    *,
    is_pk: bool,
    is_tenant: bool,
    existing_mask: str | None = None,
) -> str:
    """Infer Stage 3 column mask policy (`plain`, `email`, `last4`, `redact`, `year`)."""
    if is_pk or is_tenant:
        return "plain"
    if existing_mask in ALLOWED_MASKS and existing_mask != "plain":
        if existing_mask == "year" and norm_type not in (
            "date",
            "timestamp without time zone",
            "timestamp with time zone",
        ):
            return "plain"
        return existing_mask
    low = col_name.lower()
    if norm_type in ("text", "character varying"):
        if any(pat in low for pat in _EMAIL_COL_PATTERNS):
            return "email"
        if any(pat in low for pat in _LAST4_COL_PATTERNS):
            return "last4"
        if any(pat in low for pat in _REDACT_COL_PATTERNS):
            return "redact"
    return "plain"


def _detect_ceiling_pair(
    numeric_cols: list[str],
    *,
    explicit_used: str | None = None,
    explicit_limit: str | None = None,
) -> tuple[str, str] | None:
    """Detect a `(used, limit)` NOT NULL numeric column pair for `[verbs.<name>.ceiling]`."""
    if explicit_used or explicit_limit:
        if not (explicit_used and explicit_limit):
            raise ValueError("pass both --ceiling-used and --ceiling-limit together")
        if explicit_used == explicit_limit:
            raise ValueError("ceiling used and limit columns must be distinct")
        if explicit_used not in numeric_cols or explicit_limit not in numeric_cols:
            raise ValueError(
                f"ceiling columns ({explicit_used!r}, {explicit_limit!r}) must be NOT NULL plain numeric columns "
                f"on the target table (eligible: {numeric_cols!r})"
            )
        return (explicit_used, explicit_limit)

    def _suffix(name: str) -> str:
        for suf in ("_cents", "_amount", "_usd", "_units", "_qty", "_count", "_minor"):
            if name.lower().endswith(suf):
                return suf
        return ""

    best: tuple[int, str, str] | None = None
    for ucol in numeric_cols:
        ul = ucol.lower()
        u_hit = any(tok in ul for tok in _CEILING_USED_TOKENS)
        if not u_hit:
            continue
        for lcol in numeric_cols:
            if lcol == ucol:
                continue
            ll = lcol.lower()
            l_hit = any(tok in ll for tok in _CEILING_LIMIT_TOKENS)
            if not l_hit:
                continue
            score = 10
            if _suffix(ucol) and _suffix(ucol) == _suffix(lcol):
                score += 10
            if "refund" in ul and "total" in ll:
                score += 5
            if "spent" in ul and ("limit" in ll or "budget" in ll or "cap" in ll):
                score += 5
            if "used" in ul and ("limit" in ll or "cap" in ll or "total" in ll):
                score += 5
            if best is None or score > best[0]:
                best = (score, ucol, lcol)
    return (best[1], best[2]) if best is not None else None


def _detect_status_requirement(
    conn: psycopg.Connection[Any],
    *,
    schema: str,
    table: str,
    columns: list[dict[str, Any]],
    explicit_statuses: list[str] | None = None,
) -> tuple[str, list[str]] | None:
    """Detect a plain status/state column and allowed values for `[verbs.<name>.require.<col>]`."""
    candidates: list[dict[str, Any]] = []
    for col in columns:
        if col["mask"] != "plain":
            continue
        if col["norm_type"] not in ("text", "character varying") and not col.get("is_enum"):
            continue
        low = col["name"].lower()
        if low in _STATUS_COL_NAMES:
            candidates.insert(0, col)
        elif any(low.endswith(suf) for suf in _STATUS_COL_SUFFIXES):
            candidates.append(col)

    if not candidates:
        if explicit_statuses:
            raise ValueError(f"no plain status/state column found on {schema}.{table} for --require-status")
        return None

    chosen = candidates[0]
    cname = str(chosen["name"])

    def _clean_vals(raw_vals: list[str]) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for v in raw_vals:
            s = str(v)
            if not s or len(s) > 64 or "$" in s or PHYS_IDENT_BAD_RE.search(s):
                continue
            if s not in seen:
                seen.add(s)
                out.append(s)
        return out[:16]

    if explicit_statuses:
        cleaned = _clean_vals(explicit_statuses)
        if not cleaned:
            raise ValueError("explicit --require-status contained no valid status values")
        return (cname, cleaned)

    raw_vals: list[str]
    if chosen.get("is_enum") and chosen.get("enum_labels"):
        raw_vals = [str(x) for x in chosen["enum_labels"]]
    else:
        q = psql.SQL(
            "SELECT DISTINCT {}::pg_catalog.text FROM {}.{} WHERE {} IS NOT NULL ORDER BY 1 LIMIT 32"
        ).format(
            psql.Identifier(cname),
            psql.Identifier(schema),
            psql.Identifier(table),
            psql.Identifier(cname),
        )
        rows = conn.execute(q).fetchall()
        raw_vals = [str(r[0]) for r in rows if r and r[0] is not None]

    cleaned = _clean_vals(raw_vals)
    if not cleaned:
        return None
    non_terminal = [v for v in cleaned if v.lower() not in _TERMINAL_STATUS_VALUES]
    selected = non_terminal if non_terminal else cleaned
    return (cname, selected[:16])


def _introspect_tables_for_promotion(
    dsn: str,
    *,
    requested_tables: list[str] | None = None,
    state_dir: str | Path | None = None,
    spec_path: str | Path | None = None,
    tenancy_override: str | None = None,
    tenant_column_override: str | None = None,
    provenance_tables: list[str] | None = None,
) -> dict[str, Any]:
    """Introspect live PostgreSQL tables for full table-bound Stage 3 `pgcage.toml` generation."""
    with psycopg.connect(dsn, autocommit=True, connect_timeout=10) as conn:
        # 1. Check enrolled Stage 2 `pgcage.phantom_tables` metadata if present
        enrolled_by_rel: dict[tuple[str, str], dict[str, Any]] = {}
        enrolled_ordered: list[dict[str, Any]] = []
        has_pt = conn.execute("SELECT pg_catalog.to_regclass('pgcage.phantom_tables') IS NOT NULL").fetchone()
        if has_pt and has_pt[0]:
            pt_rows = conn.execute(
                "SELECT table_key, schema_name, table_name, tenant_column, col_meta "
                "FROM ONLY pgcage.phantom_tables ORDER BY table_key"
            ).fetchall()
            for tkey, sn, tn, tcol, col_meta in pt_rows:
                masks_map: dict[str, str] = {}
                if isinstance(col_meta, list):
                    for cm in col_meta:
                        if isinstance(cm, dict) and cm.get("name") and cm.get("mask"):
                            masks_map[str(cm["name"])] = str(cm["mask"])
                info = {
                    "key": str(tkey),
                    "schema": str(sn),
                    "table": str(tn),
                    "tenant_column": str(tcol) if tcol is not None else None,
                    "masks": masks_map,
                }
                enrolled_by_rel[(str(sn), str(tn))] = info
                enrolled_ordered.append(info)

        # 2. Resolve list of target tables to bind
        targets: list[dict[str, Any]] = []
        used_keys: set[str] = set()
        if requested_tables:
            for item in requested_tables:
                s = item.strip()
                if not s:
                    continue
                if "." in s:
                    sn, tn = (p.strip() for p in s.split(".", 1))
                else:
                    sn, tn = "public", s
                enr = enrolled_by_rel.get((sn, tn))
                tkey = enr["key"] if (enr and enr["key"] not in used_keys and LOGICAL_KEY_RE.fullmatch(enr["key"])) else _make_logical_key(tn, used_keys)
                used_keys.add(tkey)
                targets.append({
                    "key": tkey,
                    "schema": sn,
                    "table": tn,
                    "tenant_column": enr["tenant_column"] if enr else None,
                    "masks": dict(enr["masks"]) if enr else {},
                })
        elif enrolled_ordered:
            for enr in enrolled_ordered:
                tkey = enr["key"] if (enr["key"] not in used_keys and LOGICAL_KEY_RE.fullmatch(enr["key"])) else _make_logical_key(enr["table"], used_keys)
                used_keys.add(tkey)
                targets.append({**enr, "key": tkey})
        elif spec_path is not None or (state_dir is not None and (Path(state_dir) / "phantom.toml").exists()):
            sp = Path(spec_path) if spec_path is not None else (Path(state_dir) / "phantom.toml")
            loaded = load_spec(sp)
            if loaded.phantom_enabled and loaded.phantom is not None:
                for tk, ptbl in sorted(loaded.phantom.tables.items()):
                    tkey = tk if (tk not in used_keys and LOGICAL_KEY_RE.fullmatch(tk)) else _make_logical_key(ptbl.table, used_keys)
                    used_keys.add(tkey)
                    targets.append({
                        "key": tkey,
                        "schema": ptbl.schema,
                        "table": ptbl.table,
                        "tenant_column": ptbl.tenant_column,
                        "masks": dict(ptbl.masks),
                    })
        else:
            disc_rows = conn.execute(
                """
                SELECT n.nspname::pg_catalog.text, c.relname::pg_catalog.text
                  FROM pg_catalog.pg_class c
                  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                  JOIN pg_catalog.pg_constraint con ON con.conrelid = c.oid AND con.contype = 'p'
                 WHERE c.relkind IN ('r', 'p')
                   AND NOT c.relispartition
                   AND c.relpersistence = 'p'
                   AND con.convalidated
                   AND NOT con.condeferrable
                   AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pgcage', 'pgcage_api', 'agent_api')
                   AND n.nspname NOT LIKE 'pg_%%'
                 ORDER BY n.nspname, c.relname
                 LIMIT 16
                """
            ).fetchall()
            for sn, tn in disc_rows:
                tkey = _make_logical_key(str(tn), used_keys)
                targets.append({
                    "key": tkey,
                    "schema": str(sn),
                    "table": str(tn),
                    "tenant_column": None,
                    "masks": {},
                })

        if not targets:
            raise ValueError("no eligible tables found in live database to bind (pass --tables schema.table)")

        # 3. Introspect each table's owner, PK, Stage 3-compatible columns, masks, status, and numeric balance cols
        bound_tables: list[dict[str, Any]] = []
        for item in targets:
            sn, tn, tkey = item["schema"], item["table"], item["key"]
            rel_row = conn.execute(
                """
                SELECT c.oid::pg_catalog.int8, c.relkind::pg_catalog.text,
                       pg_catalog.pg_get_userbyid(c.relowner)::pg_catalog.text,
                       c.relrowsecurity
                  FROM pg_catalog.pg_class c
                  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = %s AND c.relname = %s
                """,
                (sn, tn),
            ).fetchone()
            if rel_row is None:
                raise ValueError(f"table {sn}.{tn} not found in live database")
            relid, relkind, owner, rls_enabled = int(rel_row[0]), str(rel_row[1]), str(rel_row[2]), bool(rel_row[3])
            if relkind not in ("r", "p"):
                raise ValueError(f"table {sn}.{tn} has unsupported relkind {relkind!r}")

            pk_row = conn.execute(
                """
                SELECT con.conname::pg_catalog.text, con.convalidated, con.condeferrable,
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
            if pk_row is None or not pk_row[1] or pk_row[2] or not pk_row[3]:
                raise ValueError(f"table {sn}.{tn} requires a validated, NOT DEFERRABLE PRIMARY KEY for Stage 3 binding")
            pk_cols = [str(k) for k in pk_row[3]]
            if len(pk_cols) > 4:
                raise ValueError(f"table {sn}.{tn} has {len(pk_cols)} PK columns (Stage 3 supports at most 4)")
            pk_set = set(pk_cols)

            eff_tenant_col = tenant_column_override or item.get("tenant_column")

            att_rows = conn.execute(
                """
                SELECT a.attname::pg_catalog.text,
                       a.atttypid::pg_catalog.int8,
                       pg_catalog.format_type(a.atttypid, a.atttypmod),
                       t.typname::pg_catalog.text,
                       t.typtype::pg_catalog.text,
                       tn.nspname::pg_catalog.text,
                       pg_catalog.pg_get_userbyid(t.typowner)::pg_catalog.text,
                       a.attnotnull,
                       (a.attcollation = 0 OR COALESCE(col.collisdeterministic, true)) AS is_det,
                       (a.attcollation = 0 OR (
                         col.oid IS NOT NULL AND col.oid < 16384
                         AND cn.nspname = 'pg_catalog' AND COALESCE(col.collisdeterministic, false)
                       )) AS builtin_coll
                  FROM pg_catalog.pg_attribute a
                  JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
                  JOIN pg_catalog.pg_namespace tn ON tn.oid = t.typnamespace
                  LEFT JOIN pg_catalog.pg_collation col ON col.oid = a.attcollation
                  LEFT JOIN pg_catalog.pg_namespace cn ON cn.oid = col.collnamespace
                 WHERE a.attrelid = %s::pg_catalog.oid
                   AND a.attnum > 0
                   AND NOT a.attisdropped
                 ORDER BY a.attnum
                """,
                (relid,),
            ).fetchall()

            cols_out: list[dict[str, Any]] = []
            skipped_cols: list[dict[str, str]] = []
            existing_masks: dict[str, str] = item.get("masks") or {}
            tenant_col_type: str | None = None

            for (
                attname, type_oid, fmt_type, _typname, typtype, type_schema,
                typ_owner, not_null, is_det, builtin_coll,
            ) in att_rows:
                cname = str(attname)
                if PHYS_IDENT_BAD_RE.search(cname):
                    skipped_cols.append({"name": cname, "reason": "forbidden_ident_char"})
                    continue

                is_enum = False
                enum_labels: list[str] = []
                if str(typtype) == "e":
                    # Stage 3 allows enums owned by table owner or superuser/pg_catalog with no custom cast/operator
                    owner_ok = conn.execute(
                        "SELECT (%s = %s OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s AND rolsuper))",
                        (str(typ_owner), owner, str(typ_owner)),
                    ).fetchone()[0]
                    bad_cast_op = conn.execute(
                        """
                        SELECT EXISTS (
                          SELECT 1 FROM pg_catalog.pg_cast pc
                           WHERE pc.oid >= 16384 AND (pc.castsource = %s::pg_catalog.oid OR pc.casttarget = %s::pg_catalog.oid)
                        ) OR EXISTS (
                          SELECT 1 FROM pg_catalog.pg_operator po
                           WHERE po.oid >= 16384 AND (po.oprleft = %s::pg_catalog.oid OR po.oprright = %s::pg_catalog.oid)
                        )
                        """,
                        (int(type_oid), int(type_oid), int(type_oid), int(type_oid)),
                    ).fetchone()[0]
                    if owner_ok and not bad_cast_op:
                        enum_labels = [
                            str(r[0])
                            for r in conn.execute(
                                "SELECT enumlabel::pg_catalog.text FROM pg_catalog.pg_enum "
                                "WHERE enumtypid = %s::pg_catalog.oid ORDER BY enumsortorder",
                                (int(type_oid),),
                            ).fetchall()
                        ]
                        if enum_labels and not any(PHYS_IDENT_BAD_RE.search(lb.replace("$", "")) for lb in enum_labels):
                            is_enum = True
                            norm_t = "text"
                        else:
                            skipped_cols.append({"name": cname, "reason": f"unsupported_enum:{fmt_type}"})
                            continue
                    else:
                        skipped_cols.append({"name": cname, "reason": f"unsupported_enum:{fmt_type}"})
                        continue
                else:
                    norm_t = _norm_pg_type(str(fmt_type))
                    if str(typtype) != "b" or str(type_schema) != "pg_catalog" or norm_t not in ALLOWED_BOUND_COL_TYPES:
                        if cname in pk_set:
                            raise ValueError(f"{sn}.{tn}.{cname}: PK type {fmt_type!r} is unsupported in Stage 3")
                        skipped_cols.append({"name": cname, "reason": f"unsupported_type:{fmt_type}"})
                        continue
                    if norm_t in ("text", "character varying") and not bool(is_det):
                        if cname in pk_set:
                            raise ValueError(f"{sn}.{tn}.{cname}: PK has nondeterministic collation")
                        skipped_cols.append({"name": cname, "reason": "nondeterministic_collation"})
                        continue

                if cname in pk_set:
                    if not bool(not_null):
                        raise ValueError(f"{sn}.{tn}.{cname}: PK column must be NOT NULL")
                    if norm_t not in ALLOWED_KEY_TYPES or not bool(builtin_coll):
                        raise ValueError(f"{sn}.{tn}.{cname}: PK type/collation ({norm_t!r}) unsupported in Stage 3")

                is_tcol = (eff_tenant_col is not None and cname == eff_tenant_col)
                if is_tcol:
                    mapped_t = "text" if norm_t == "character varying" else norm_t
                    if bool(not_null) and mapped_t in ALLOWED_TENANT_TYPES and bool(builtin_coll):
                        tenant_col_type = mapped_t

                mask = _detect_column_mask(
                    cname,
                    norm_t,
                    is_pk=(cname in pk_set),
                    is_tenant=is_tcol,
                    existing_mask=existing_masks.get(cname),
                )
                cols_out.append({
                    "name": cname,
                    "format_type": str(fmt_type),
                    "norm_type": norm_t,
                    "not_null": bool(not_null),
                    "is_pk": cname in pk_set,
                    "is_tenant": is_tcol,
                    "is_enum": is_enum,
                    "enum_labels": enum_labels,
                    "mask": mask,
                })

            if not cols_out:
                raise ValueError(f"table {sn}.{tn} has no Stage 3-compatible columns")

            # Identify NOT NULL plain numeric columns eligible for ceiling guards
            numeric_balance_cols = [
                c["name"]
                for c in cols_out
                if c["mask"] == "plain"
                and not c["is_pk"]
                and not c["is_tenant"]
                and c["not_null"]
                and c["norm_type"] in ALLOWED_BALANCE_COL_TYPES
            ]

            # Identify up to 3 clean equality filter columns for list_<tkey>
            filter_cols: list[str] = []
            for c in cols_out:
                if len(filter_cols) >= 3:
                    break
                cn = c["name"]
                if c["mask"] != "plain" or c["is_tenant"] or cn in RESERVED_LIST_WIRE_KEYS:
                    continue
                if len(pk_cols) == 1 and cn == pk_cols[0]:
                    continue
                low = cn.lower()
                if low in _FILTER_PREFERRED_NAMES or low.endswith("_status") or low.endswith("_state") or low.endswith("_id"):
                    filter_cols.append(cn)

            bound_tables.append({
                "key": tkey,
                "schema": sn,
                "table": tn,
                "owner": owner,
                "rls_enabled": rls_enabled,
                "pk": pk_cols,
                "tenant_column": eff_tenant_col if tenant_col_type is not None else None,
                "tenant_col_type": tenant_col_type,
                "columns": cols_out,
                "skipped_columns": skipped_cols,
                "numeric_balance_cols": numeric_balance_cols,
                "filter_cols": filter_cols,
            })

        # 4. Determine cage tenancy
        if tenancy_override == "column":
            missing_t = [t["key"] for t in bound_tables if not t["tenant_column"]]
            if missing_t:
                raise ValueError(f"tenancy='column' requested but table(s) lack a valid NOT NULL tenant column: {missing_t}")
            ttypes = {t["tenant_col_type"] for t in bound_tables}
            if len(ttypes) != 1:
                raise ValueError(f"bound tables have mixed tenant column types: {sorted(ttypes)}")
            resolved_tenancy = "column"
            resolved_tenant_type = next(iter(ttypes))
        elif tenancy_override == "single":
            resolved_tenancy = "single"
            resolved_tenant_type = None
        else:
            if all(t["tenant_column"] and t["tenant_col_type"] for t in bound_tables):
                ttypes = {t["tenant_col_type"] for t in bound_tables}
                if len(ttypes) == 1:
                    resolved_tenancy = "column"
                    resolved_tenant_type = next(iter(ttypes))
                else:
                    resolved_tenancy = "single"
                    resolved_tenant_type = None
            else:
                resolved_tenancy = "single"
                resolved_tenant_type = None

        # Precompute status requirements per table while connection is open
        for t in bound_tables:
            t["detected_status"] = _detect_status_requirement(
                conn,
                schema=t["schema"],
                table=t["table"],
                columns=t["columns"],
            )

    return {
        "tenancy": resolved_tenancy,
        "tenant_type": resolved_tenant_type,
        "tables": bound_tables,
        "provenance_tables": list(provenance_tables or []),
    }


def _inspect_live_draft(
    *,
    approver_dsn: str,
    approver_token: str,
    draft_uid: str | None = None,
    action_uid: str | None = None,
) -> dict[str, Any]:
    """Read a real draft or history item from Postgres via `<prefix>_approver` (read-only)."""
    appr = PhantomApprover(approver_dsn)
    resolved_draft_uid = draft_uid
    resolved_action_uid = action_uid
    if resolved_draft_uid is None:
        hist = appr.history(approver_token, limit=50)
        items = hist.get("items") or []
        chosen: dict[str, Any] | None = None
        if action_uid:
            for it in items:
                if str(it.get("action_uid") or "") == action_uid:
                    chosen = it
                    break
        elif items:
            for it in items:
                if str(it.get("direction") or "apply") != "undo":
                    chosen = it
                    break
            if chosen is None:
                chosen = items[0]
        if chosen is None:
            pend = appr.pending(approver_token, limit=25)
            p_items = pend.get("items") or []
            if action_uid:
                for it in p_items:
                    if str(it.get("action_uid") or "") == action_uid:
                        chosen = it
                        break
            elif p_items:
                chosen = p_items[0]
        if chosen is None:
            raise ValueError("no phantom draft or executed history item found to promote")
        resolved_action_uid = str(chosen.get("action_uid") or "") or resolved_action_uid
        args_obj = chosen.get("args") if isinstance(chosen.get("args"), dict) else {}
        resolved_draft_uid = str(chosen.get("draft_uid") or args_obj.get("draft_uid") or "")
    if not resolved_draft_uid or not _UUID_RE.match(resolved_draft_uid):
        raise ValueError(f"invalid or missing draft_uid: {resolved_draft_uid!r}")

    draft = appr.draft(approver_token, resolved_draft_uid, limit=200, offset=0)
    rows = (draft.get("page") or {}).get("rows") or []
    tables = list(draft.get("tables") or [])
    row_count = int(draft.get("row_count") or len(rows) or 1)

    # Detect total absolute numeric delta on *_cents columns to suggest realistic safe ceilings.
    cents_delta = 0
    detected_cents_col: str | None = None
    for r in rows:
        bef = r.get("before") if isinstance(r.get("before"), dict) else {}
        aft = r.get("after") if isinstance(r.get("after"), dict) else {}
        for col in sorted(set(bef.keys()) | set(aft.keys())):
            if not col.endswith("_cents"):
                continue
            bv = _to_int(bef.get(col))
            av = _to_int(aft.get(col))
            if bv is not None or av is not None:
                diff = abs((av or 0) - (bv or 0))
                if diff > 0:
                    cents_delta += diff
                    if detected_cents_col is None:
                        detected_cents_col = col

    return {
        "draft_uid": resolved_draft_uid,
        "action_uid": resolved_action_uid,
        "diff_sha256": str(draft.get("diff_sha256") or ""),
        "tables": tables,
        "row_count": row_count,
        "observed_cents_delta": cents_delta,
        "detected_cents_col": detected_cents_col,
    }


def _load_quickstart_approver(state_dir: str | Path) -> tuple[str, str]:
    """Load `(approver_dsn, approver_token)` from a Quickstart state directory cleanly."""
    agent_dir = Path(state_dir)
    qs_path = agent_dir / "quickstart.json"
    if not qs_path.exists():
        raise ValueError(f"missing {qs_path} (pass --approver-dsn/--approver-token-file or valid --state-dir)")
    qs = json.loads(qs_path.read_text(encoding="utf-8"))
    h_dir = Path(str(qs["human_state_dir"]))
    hc = json.loads((h_dir / "human-conn.json").read_text(encoding="utf-8"))
    appr_dsn = str(hc["approver_dsn"])
    appr_tok = (h_dir / "approver.token").read_text(encoding="utf-8").strip()
    return appr_dsn, appr_tok


def _alloc_reader_name(preferred: str, used: set[str], fallback_prefix: str) -> str:
    cand = preferred[:40]
    if LOGICAL_KEY_RE.fullmatch(cand) and cand not in used:
        used.add(cand)
        return cand
    base = re.sub(r"[^a-z0-9_]", "_", f"{fallback_prefix}_{preferred}".lower()).strip("_")[:34] or "read_row"
    if not ("a" <= base[0] <= "z"):
        base = f"r_{base}"
    cand = base
    n = 2
    while cand in used or not LOGICAL_KEY_RE.fullmatch(cand):
        suffix = f"_{n}"
        cand = f"{base[: 40 - len(suffix)]}{suffix}"
        n += 1
    used.add(cand)
    return cand


def promote_phantom_to_spec(
    *,
    verb: str,
    pool: str = "money_out",
    role_prefix: str = "cage",
    unit: str = "cents",
    window: str = "24h",
    cap: int | None = None,
    override_max: int | None = None,
    count: int = 40,
    auto_max: int | None = None,
    max_single: int | None = None,
    ttl: str = "15m",
    enable_delegation: bool = False,
    subject_arg: str = "subject_id",
    amount_arg: str = "amount_cents",
    description: str | None = None,
    approver_dsn: str | None = None,
    approver_token: str | None = None,
    state_dir: str | Path | None = None,
    draft_uid: str | None = None,
    action_uid: str | None = None,
    out_path: str | Path | None = None,
    bind_tables: bool = False,
    dsn: str | None = None,
    tables: list[str] | None = None,
    target_table: str | None = None,
    tenancy: str | None = None,
    tenant_column: str | None = None,
    require_statuses: list[str] | None = None,
    ceiling_used: str | None = None,
    ceiling_limit: str | None = None,
    spec_path: str | Path | None = None,
) -> dict[str, Any]:
    """Compile a Stage 2 (`pgcage phantom`) workflow into a validated Stage 3 `pgcage.toml` policy spec."""
    for label, val in (
        ("verb", verb),
        ("pool", pool),
        ("role_prefix", role_prefix),
        ("subject_arg", subject_arg),
        ("amount_arg", amount_arg),
    ):
        if not isinstance(val, str) or not _IDENT_RE.fullmatch(val):
            raise ValueError(f"{label} must match {_IDENT_RE.pattern!r}, got {val!r}")
    if unit not in ("cents", "count"):
        raise ValueError("unit must be 'cents' or 'count'")
    if count < 1 or count > 100_000:
        raise ValueError("count must be in [1, 100000]")
    if tenancy is not None and tenancy not in ("single", "column"):
        raise ValueError("tenancy must be 'single' or 'column'")
    if bind_tables and not dsn:
        raise ValueError("--bind-tables requires --dsn <postgres_dsn> (or PGCAGE_ADMIN_DSN / PGCAGE_DSN)")

    provenance: dict[str, Any] | None = None
    eff_dsn = approver_dsn
    eff_tok = approver_token
    if eff_dsn is None and state_dir is not None:
        qs_file = Path(state_dir) / "quickstart.json"
        if qs_file.exists() or not bind_tables:
            eff_dsn, eff_tok = _load_quickstart_approver(state_dir)
    if eff_dsn and eff_tok:
        try:
            provenance = _inspect_live_draft(
                approver_dsn=eff_dsn,
                approver_token=eff_tok,
                draft_uid=draft_uid,
                action_uid=action_uid,
            )
        except ValueError:
            if not (bind_tables and approver_dsn is None and draft_uid is None and action_uid is None):
                raise
            provenance = None

    observed_cents = int((provenance or {}).get("observed_cents_delta") or 0)
    if unit == "cents":
        eff_cap = cap if cap is not None else max(50_000, observed_cents * 5)
        eff_max_single = max_single if max_single is not None else min(eff_cap, max(10_000, observed_cents * 2))
        eff_auto_max = auto_max if auto_max is not None else min(eff_max_single, max(5_000, observed_cents))
        eff_override_max = override_max if override_max is not None else eff_cap * 2
        if eff_cap < 1 or eff_max_single < 1 or eff_max_single > eff_cap:
            raise ValueError("require 1 <= max_single <= cap")
        if eff_auto_max < 0 or eff_auto_max > eff_max_single:
            raise ValueError("require 0 <= auto_max <= max_single")
        if eff_override_max < eff_cap:
            raise ValueError("override_max must be >= cap")
    else:
        eff_cap = None
        eff_max_single = None
        eff_auto_max = 0
        eff_override_max = None

    bound_info: dict[str, Any] | None = None
    chosen_table: dict[str, Any] | None = None
    detected_require: dict[str, list[str]] | None = None
    detected_ceiling: dict[str, str] | None = None
    detected_masks: dict[str, dict[str, str]] = {}

    if bind_tables and dsn is not None:
        bound_info = _introspect_tables_for_promotion(
            dsn,
            requested_tables=tables,
            state_dir=state_dir,
            spec_path=spec_path,
            tenancy_override=tenancy,
            tenant_column_override=tenant_column,
            provenance_tables=list((provenance or {}).get("tables") or []),
        )
        bt_list: list[dict[str, Any]] = bound_info["tables"]
        by_key = {t["key"]: t for t in bt_list}
        if target_table is not None:
            if target_table not in by_key:
                raise ValueError(f"--target-table {target_table!r} not in bound tables {sorted(by_key)!r}")
            chosen_table = by_key[target_table]
        else:
            prov_tables = list((provenance or {}).get("tables") or [])
            for pt in prov_tables:
                if pt in by_key:
                    chosen_table = by_key[pt]
                    break
            if chosen_table is None:
                for t in bt_list:
                    if unit != "count" and _detect_ceiling_pair(t["numeric_balance_cols"]) is not None:
                        chosen_table = t
                        break
            if chosen_table is None:
                for t in bt_list:
                    if t.get("detected_status") is not None:
                        chosen_table = t
                        break
            if chosen_table is None:
                chosen_table = bt_list[0]

        # Status requirement on target table
        if require_statuses is not None:
            with psycopg.connect(dsn, autocommit=True, connect_timeout=10) as conn:
                st_res = _detect_status_requirement(
                    conn,
                    schema=chosen_table["schema"],
                    table=chosen_table["table"],
                    columns=chosen_table["columns"],
                    explicit_statuses=require_statuses,
                )
        else:
            st_res = chosen_table.get("detected_status")
        if st_res is not None:
            detected_require = {st_res[0]: st_res[1]}

        # Numeric ceiling pair on target table
        if unit != "count":
            ceil_pair = _detect_ceiling_pair(
                chosen_table["numeric_balance_cols"],
                explicit_used=ceiling_used,
                explicit_limit=ceiling_limit,
            )
            if ceil_pair is not None:
                detected_ceiling = {"used": ceil_pair[0], "limit": ceil_pair[1]}
        elif ceiling_used or ceiling_limit:
            raise ValueError("--ceiling-used/--ceiling-limit require unit='cents' (cannot bind ceiling to count pool)")

        for t in bt_list:
            detected_masks[t["key"]] = {
                c["name"]: c["mask"] for c in t["columns"] if c["mask"] != "plain"
            }

    tables_comment = ""
    if provenance and provenance.get("tables"):
        tables_comment = f"# Observed Stage 2 tables: {', '.join(provenance['tables'])}\n"
    draft_comment = ""
    if provenance and provenance.get("draft_uid"):
        draft_comment = (
            f"# Promoted from phantom draft_uid={provenance['draft_uid']} "
            f"(rows={provenance['row_count']}, diff_sha256={provenance['diff_sha256'][:16]})\n"
        )

    clean_desc = sanitize_text_line(
        description
        or (
            f"Promoted table-bound custody verb `{verb}` on `{chosen_table['schema']}.{chosen_table['table']}` "
            "with DB-enforced budget & threshold approval."
            if chosen_table is not None
            else f"Promoted autonomous custody verb `{verb}` with DB-enforced budget & threshold approval."
        ),
        200,
    ).replace('"', "'")

    eff_tenancy = bound_info["tenancy"] if bound_info is not None else "single"
    eff_tenant_type = bound_info["tenant_type"] if bound_info is not None else None

    lines: list[str] = [
        "# Generated by `pgcage phantom promote` — Stage 2 speculative draft -> Stage 3 autonomous custody",
    ]
    if draft_comment:
        lines.append(draft_comment.rstrip())
    if tables_comment:
        lines.append(tables_comment.rstrip())
    lines.extend([
        "spec = 1",
        "",
        "[cage]",
        f'role_prefix = "{role_prefix}"',
        f'tenancy = "{eff_tenancy}"',
    ])
    if eff_tenancy == "column" and eff_tenant_type:
        lines.append(f'tenant_type = "{eff_tenant_type}"')
    lines.extend([
        "allow_global_approver = false",
        "require_on_behalf_of = false",
        "",
    ])
    if enable_delegation:
        lines.extend([
            "[delegation]",
            "enabled = true",
            "max_depth = 3",
            "",
        ])

    # Emit introspected [tables.<key>], [tables.<key>.columns], and [tables.<key>.readers.*]
    emitted_readers: dict[str, list[str]] = {}
    if bound_info is not None:
        used_reader_names: set[str] = {verb}
        for t in bound_info["tables"]:
            tkey = t["key"]
            lines.extend([
                f"[tables.{tkey}]",
                f"schema = {_tq(t['schema'])}",
                f"table = {_tq(t['table'])}",
                f"owner = {_tq(t['owner'])}",
            ])
            if eff_tenancy == "column" and t["tenant_column"]:
                lines.append(f"tenant = {_tq(t['tenant_column'])}")
            lines.append(f"key = [{', '.join(_tq(k) for k in t['pk'])}]")
            lines.append("")

            lines.append(f"[tables.{tkey}.columns]")
            for c in t["columns"]:
                lines.append(f"{_tq(c['name'])} = {_tq(c['mask'])}")
            lines.append("")

            get_name = _alloc_reader_name(f"get_{_singularize(tkey)}", used_reader_names, "read_get")
            list_name = _alloc_reader_name(f"list_{tkey}", used_reader_names, "read_list")
            emitted_readers[tkey] = [get_name, list_name]
            rel_label = f"{t['schema']}.{t['table']}"

            lines.extend([
                f"[tables.{tkey}.readers.{get_name}]",
                'mode = "get"',
                f"description = {_tq(f'Fetch one masked row from {rel_label}.')}",
                "",
                f"[tables.{tkey}.readers.{list_name}]",
                'mode = "list"',
                "max_limit = 50",
            ])
            if t["filter_cols"]:
                lines.append(f"filters = [{', '.join(_tq(fc) for fc in t['filter_cols'])}]")
            lines.extend([
                f"description = {_tq(f'List masked rows from {rel_label}.')}",
                "",
            ])

    lines.extend([
        f"[pools.{pool}]",
        'kind = "outbox"',
        f'unit = "{unit}"',
        f'window = "{window}"',
    ])
    if eff_cap is not None:
        lines.append(f"cap = {eff_cap}")
    lines.append(f"count = {count}")
    if eff_override_max is not None:
        lines.append(f"override_max = {eff_override_max}")
    lines.append("")

    lines.extend([
        f"[verbs.{verb}]",
        'kind = "outbox"',
    ])
    if chosen_table is not None:
        lines.append(f"table = {_tq(chosen_table['key'])}")
    lines.append(f'pool = "{pool}"')
    if chosen_table is None:
        lines.append(f'subject_arg = "{subject_arg}"')
    if unit == "cents":
        lines.append(f'amount_arg = "{amount_arg}"')
    lines.extend([
        f'description = "{clean_desc}"',
        "",
    ])

    if chosen_table is None:
        lines.extend([
            f"[verbs.{verb}.args.{subject_arg}]",
            'type = "format"',
            'format = "ascii_token"',
            "max_len = 64",
            "",
        ])
    if unit == "cents":
        lines.extend([
            f"[verbs.{verb}.args.{amount_arg}]",
            'type = "int"',
            "min = 1",
            f"max = {eff_max_single}",
            "",
        ])
    lines.extend([
        f"[verbs.{verb}.args.reason]",
        'type = "text"',
        "max_len = 200",
        'default = ""',
        "",
    ])

    if detected_require:
        for req_col, req_vals in sorted(detected_require.items()):
            lines.extend([
                f"[verbs.{verb}.require.{_tq(req_col) if not LOGICAL_KEY_RE.fullmatch(req_col) else req_col}]",
                f"in = [{', '.join(_tq(v) for v in req_vals)}]",
                "",
            ])

    if detected_ceiling:
        lines.extend([
            f"[verbs.{verb}.ceiling]",
            f"used = {_tq(detected_ceiling['used'])}",
            f"limit = {_tq(detected_ceiling['limit'])}",
            "",
        ])

    lines.append(f"[verbs.{verb}.approval]")
    if unit == "cents" and eff_auto_max > 0:
        lines.extend([
            'mode = "threshold"',
            f"auto_max = {eff_auto_max}",
            f"max_single = {eff_max_single}",
            f'ttl = "{ttl}"',
        ])
    else:
        lines.extend([
            'mode = "human"',
            f'ttl = "{ttl}"',
        ])
    lines.extend([
        "",
        f"[verbs.{verb}.worker]",
        "max_attempts = 3",
        "",
    ])

    toml_text = "\n".join(lines)
    # Fail closed: validate generated TOML through the real spec parser before writing or returning!
    parsed = parse_spec_dict(tomllib.loads(toml_text))
    assert verb in parsed.verbs

    written_path: str | None = None
    if out_path is not None:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}")
        tmp.write_text(toml_text, encoding="utf-8")
        os.replace(tmp, dest)
        written_path = str(dest)

    return {
        "ok": True,
        "verb": verb,
        "pool": pool,
        "role_prefix": role_prefix,
        "tenancy": eff_tenancy,
        "tenant_type": eff_tenant_type,
        "unit": unit,
        "cap": eff_cap,
        "override_max": eff_override_max,
        "auto_max": eff_auto_max,
        "max_single": eff_max_single,
        "delegation_enabled": bool(enable_delegation),
        "bind_tables": bool(bind_tables),
        "bound_tables": [t["key"] for t in bound_info["tables"]] if bound_info is not None else [],
        "target_table": chosen_table["key"] if chosen_table is not None else None,
        "readers": emitted_readers,
        "detected_masks": detected_masks,
        "detected_require": detected_require,
        "detected_ceiling": detected_ceiling,
        "provenance": provenance,
        "out_path": written_path,
        "toml": toml_text,
    }

"""Catalog drift inspection and transactional schema migration sync for `[phantom]` cages.

Supports routine `ALTER TABLE` / Alembic / Prisma migrations on phantom-enrolled PostgreSQL tables:
- Detects added columns, dropped columns, renamed columns (via `pg_attribute.attnum`), retyped columns,
  column metadata changes (nullability/defaults/collation/sequences), unsupported column types,
  primary-key changes, partition leaf changes, and compiled routine/catalog digest drift.
- Emits a structured drift report + deterministic transactional SQL update plan.
- In `--ci` mode returns exit code `0` (in-sync), `1` (drifted / migration needed), or `2` (error / invalid).
- In `--apply` mode safely updates compiled phantom capture/replay/view/grant definitions and metadata
  inside a single PostgreSQL transaction protected by `pgcage.coord_lock`.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import psycopg

from . import __version__ as PGCAGE_VERSION
from .compiler import (
    _action_grants_revoked_sql,
    _as_schema_owner,
    _coord_preamble,
    _render_routine_with_meta,
    _role_list_sql,
    advisory_lock_key,
    compile_spec,
    render_coord_trylock_block,
    render_transient_set_edges,
    render_transient_set_revoke,
)
from .phantom_compiler import (
    _INTROSPECT_CANONICAL_GUCS,
    PhantomCatalog,
    PhantomTableCatalog,
    _lit,
    _ph_trig_name,
    _q,
    _rel,
    _validate_type_recursive,
    introspect_phantom_tables,
    render_phantom_invariant_view_sql,
    render_phantom_routines,
)
from .roles import V5RoleRegistry
from .spec import CageSpec, SpecError, load_spec, parse_canonical_spec


class PhantomSyncError(RuntimeError):
    """Raised when phantom schema sync cannot inspect or apply safely."""


def _load_spec_from_args(
    conn: psycopg.Connection[Any],
    *,
    spec: CageSpec | None = None,
    spec_path: str | Path | None = None,
    state_dir: str | Path | None = None,
) -> tuple[CageSpec, str]:
    """Resolve the authoritative `CageSpec` from explicit object, `--spec`, `--state-dir`, or `pgcage.spec_revisions`."""
    if spec is not None:
        resolved = spec
        source = "spec_object"
    elif spec_path is not None:
        p = Path(spec_path)
        if not p.exists():
            raise PhantomSyncError(f"spec file not found: {p}")
        resolved = load_spec(p)
        source = f"spec:{p}"
    elif state_dir is not None:
        p = Path(state_dir) / "phantom.toml"
        if not p.exists():
            raise PhantomSyncError(f"missing {p} (pass --spec <pgcage.toml> or a valid --state-dir)")
        resolved = load_spec(p)
        source = f"state_dir:{p}"
    else:
        row = conn.execute(
            "SELECT spec FROM ONLY pgcage.spec_revisions ORDER BY rev DESC LIMIT 1"
        ).fetchone()
        if row is None or not isinstance(row[0], dict):
            raise PhantomSyncError("pgcage.spec_revisions is empty; pass --spec or --state-dir")
        resolved = parse_canonical_spec(row[0])
        source = "db:spec_revisions"

    if not resolved.phantom_enabled or resolved.phantom is None:
        raise PhantomSyncError("spec does not enable [phantom] (set [phantom].enabled = true)")
    return resolved, source


def _read_installed_phantom_state(conn: psycopg.Connection[Any]) -> dict[str, Any]:
    """Read enrolled baseline metadata from `pgcage.phantom_tables`, `pgcage.phantom_meta`, and `pgcage.spec_revisions`."""
    has_pt = conn.execute(
        "SELECT pg_catalog.to_regclass('pgcage.phantom_tables') IS NOT NULL "
        "AND pg_catalog.to_regclass('pgcage.phantom_meta') IS NOT NULL "
        "AND pg_catalog.to_regclass('pgcage.spec_revisions') IS NOT NULL"
    ).fetchone()
    if not has_pt or not has_pt[0]:
        raise PhantomSyncError(
            "pgcage [phantom] is not installed in the target database (missing pgcage.phantom_tables)"
        )

    rev_row = conn.execute(
        "SELECT rev, pg_catalog.encode(spec_sha256, 'hex'), pg_catalog.encode(compiled_sha256, 'hex'), engine_version "
        "FROM ONLY pgcage.spec_revisions ORDER BY rev DESC LIMIT 1"
    ).fetchone()
    if rev_row is None:
        raise PhantomSyncError("pgcage.spec_revisions is empty")

    meta_row = conn.execute(
        "SELECT schema_version, topology, monitored_relids::pg_catalog.int8[] FROM ONLY pgcage.phantom_meta LIMIT 1"
    ).fetchone()
    if meta_row is None:
        raise PhantomSyncError("pgcage.phantom_meta is empty")

    pt_rows = conn.execute(
        """
        SELECT table_key, relid::pg_catalog.int8, schema_name, table_name, owner_role, replay_role,
               pk_constraint, pk_columns, tenant_column, allow_ops, allow_pk_update, allow_partitioned,
               volatile_columns, topo_rank, col_meta, leaf_relids::pg_catalog.int8[]
          FROM ONLY pgcage.phantom_tables
         ORDER BY table_key
        """
    ).fetchall()

    tables: dict[str, dict[str, Any]] = {}
    for row in pt_rows:
        (
            tkey, relid, sn, tn, own, rep, pkc, pk_cols, tcol, allow_ops,
            allow_pk_upd, allow_part, vol_cols, topo_rank, col_meta, leaf_relids,
        ) = row
        tables[str(tkey)] = {
            "table_key": str(tkey),
            "relid": int(relid),
            "schema": str(sn),
            "table": str(tn),
            "owner": str(own),
            "replay_role": str(rep),
            "pk_constraint": str(pkc),
            "pk_columns": [str(x) for x in (pk_cols or [])],
            "tenant_column": str(tcol) if tcol is not None else None,
            "allow_ops": [str(x) for x in (allow_ops or [])],
            "allow_pk_update": bool(allow_pk_upd),
            "allow_partitioned": bool(allow_part),
            "volatile_columns": [str(x) for x in (vol_cols or [])],
            "topo_rank": int(topo_rank),
            "col_meta": list(col_meta) if isinstance(col_meta, list) else [],
            "leaf_relids": sorted(int(x) for x in (leaf_relids or [])),
        }

    return {
        "head_rev": int(rev_row[0]),
        "head_spec_sha256": str(rev_row[1]),
        "head_compiled_sha256": str(rev_row[2]),
        "head_engine_version": str(rev_row[3]),
        "schema_version": int(meta_row[0]),
        "topology": str(meta_row[1]),
        "monitored_relids": sorted(int(x) for x in (meta_row[2] or [])),
        "tables": tables,
    }


def _inspect_live_table_raw(
    conn: psycopg.Connection[Any],
    *,
    tkey: str,
    schema: str,
    table: str,
) -> dict[str, Any]:
    """Read live pg_catalog structure for one table without aborting on the first type/PK violation."""
    rel_row = conn.execute(
        """
        SELECT c.oid::pg_catalog.int8, c.relkind::pg_catalog.text, c.relpersistence::pg_catalog.text,
               pg_catalog.pg_get_userbyid(c.relowner)::pg_catalog.text,
               c.relrowsecurity, c.relforcerowsecurity, c.relispartition
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = %s AND c.relname = %s
        """,
        (schema, table),
    ).fetchone()
    if rel_row is None:
        return {"exists": False}

    relid, relkind, relpers, owner_actual, rls_en, force_rls, is_part = rel_row
    relid_int = int(relid)

    leaf_relids = [relid_int]
    if str(relkind) == "p":
        part_rows = conn.execute(
            """
            WITH RECURSIVE pt AS (
              SELECT i.inhrelid AS oid FROM pg_catalog.pg_inherits i WHERE i.inhparent = %s::pg_catalog.oid
              UNION ALL
              SELECT i.inhrelid FROM pg_catalog.pg_inherits i JOIN pt ON i.inhparent = pt.oid
            )
            SELECT DISTINCT oid::pg_catalog.int8 FROM pt ORDER BY 1
            """,
            (relid_int,),
        ).fetchall()
        leaf_relids.extend(int(r[0]) for r in part_rows)
    leaf_relids = sorted(set(leaf_relids))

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
        (relid_int,),
    ).fetchone()
    pk_info: dict[str, Any] | None = None
    if pk_row is not None:
        pk_info = {
            "constraint": str(pk_row[0]),
            "validated": bool(pk_row[1]),
            "deferrable": bool(pk_row[2]),
            "columns": [str(x) for x in (pk_row[3] or [])],
        }

    att_rows = conn.execute(
        """
        SELECT a.attnum, a.attname::pg_catalog.text, a.atttypid::pg_catalog.int8,
               pg_catalog.format_type(a.atttypid, a.atttypmod),
               t.typname::pg_catalog.text, t.typtype::pg_catalog.text,
               a.attnotnull, a.attidentity::pg_catalog.text, a.attgenerated::pg_catalog.text,
               a.atthasdef,
               pg_catalog.pg_get_expr(d.adbin, d.adrelid),
               a.attcollation,
               cn.nspname::pg_catalog.text,
               col.collname::pg_catalog.text,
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
          JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
          LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
          LEFT JOIN pg_catalog.pg_collation col ON col.oid = a.attcollation
          LEFT JOIN pg_catalog.pg_namespace cn ON cn.oid = col.collnamespace
         WHERE a.attrelid = %s::pg_catalog.oid
           AND a.attnum > 0
           AND NOT a.attisdropped
         ORDER BY a.attnum
        """,
        (relid_int,),
    ).fetchall()

    columns: list[dict[str, Any]] = []
    unsupported_columns: list[dict[str, Any]] = []
    for (
        attnum, attname, type_oid, fmt_type, typname, typtype,
        not_null, identity, generated, has_def, def_expr, attcoll, coll_nsp, collname, ser_seq,
    ) in att_rows:
        gen_s = str(generated or "")
        if gen_s in ("s", "v"):
            continue
        owned_seq: list[str] | None = (
            [str(ser_seq[0]), str(ser_seq[1])]
            if isinstance(ser_seq, list) and len(ser_seq) == 2
            else None
        )
        col_collation = (
            str(collname)
            if (int(attcoll or 0) != 0 and collname and str(collname) != "default" and coll_nsp == "pg_catalog")
            else None
        )

        typoutput = ""
        typinput = ""
        type_fp = ""
        try:
            _tn, _tty, po_name, pi_name, _tl, _bt, tfp = _validate_type_recursive(
                conn,
                int(type_oid),
                f"{tkey}.{attname}",
                set(),
                set(),
            )
            typoutput = po_name
            typinput = pi_name
            type_fp = tfp
        except SpecError as exc:
            unsupported_columns.append({
                "column": str(attname),
                "attnum": int(attnum),
                "format_type": str(fmt_type),
                "typname": str(typname),
                "detail": str(exc),
            })

        columns.append({
            "name": str(attname),
            "attnum": int(attnum),
            "format_type": str(fmt_type),
            "typname": str(typname),
            "typtype": str(typtype),
            "typoutput": typoutput,
            "typinput": typinput,
            "type_fingerprint": type_fp,
            "not_null": bool(not_null),
            "identity": str(identity or ""),
            "has_default": bool(has_def),
            "default_expr": str(def_expr) if def_expr is not None else None,
            "collation": col_collation,
            "owned_sequence": owned_seq,
        })

    return {
        "exists": True,
        "relid": relid_int,
        "relkind": str(relkind),
        "relpersistence": str(relpers),
        "owner": str(owner_actual),
        "rls_enabled": bool(rls_en),
        "force_rls": bool(force_rls),
        "is_partition": bool(is_part),
        "leaf_relids": leaf_relids,
        "pk": pk_info,
        "columns": columns,
        "unsupported_columns": unsupported_columns,
    }


def _diff_table_catalog(
    tkey: str,
    tbl: Any,
    installed: dict[str, Any] | None,
    live: dict[str, Any],
) -> list[dict[str, Any]]:
    """Compute structured per-table drift events comparing installed `pgcage.phantom_tables` vs live `pg_catalog`."""
    drifts: list[dict[str, Any]] = []
    if installed is None:
        drifts.append({
            "table_key": tkey,
            "schema": tbl.schema,
            "table": tbl.table,
            "kind": "table_not_enrolled",
            "blocking": True,
            "detail": f"table {tkey!r} ({tbl.schema}.{tbl.table}) is declared in spec but not enrolled in pgcage.phantom_tables",
        })
        return drifts

    if not live.get("exists"):
        drifts.append({
            "table_key": tkey,
            "schema": tbl.schema,
            "table": tbl.table,
            "kind": "table_missing",
            "blocking": True,
            "detail": f"enrolled table {tbl.schema}.{tbl.table} no longer exists in live catalog",
        })
        return drifts

    if live["relkind"] not in ("r", "p") or live["relpersistence"] != "p" or live["is_partition"]:
        drifts.append({
            "table_key": tkey,
            "schema": tbl.schema,
            "table": tbl.table,
            "kind": "table_kind_invalid",
            "blocking": True,
            "detail": (
                f"enrolled table {tbl.schema}.{tbl.table} has unsupported relation state "
                f"(relkind={live['relkind']!r}, persistence={live['relpersistence']!r}, is_partition={live['is_partition']})"
            ),
        })

    if live["force_rls"]:
        drifts.append({
            "table_key": tkey,
            "schema": tbl.schema,
            "table": tbl.table,
            "kind": "force_rls_enabled",
            "blocking": True,
            "detail": f"enrolled table {tbl.schema}.{tbl.table} has FORCE ROW LEVEL SECURITY enabled (refused by phantom)",
        })

    if live["owner"] != tbl.owner:
        drifts.append({
            "table_key": tkey,
            "schema": tbl.schema,
            "table": tbl.table,
            "kind": "owner_changed",
            "old_owner": installed["owner"],
            "new_owner": live["owner"],
            "spec_owner": tbl.owner,
            "blocking": True,
            "detail": f"table owner is {live['owner']!r}, spec declares {tbl.owner!r}",
        })
    elif live["owner"] != installed["owner"]:
        drifts.append({
            "table_key": tkey,
            "schema": tbl.schema,
            "table": tbl.table,
            "kind": "owner_changed",
            "old_owner": installed["owner"],
            "new_owner": live["owner"],
            "spec_owner": tbl.owner,
            "blocking": False,
            "detail": f"table owner updated from {installed['owner']!r} to {live['owner']!r} (matches spec)",
        })

    # Unsupported column types (always blocking)
    for uc in live["unsupported_columns"]:
        drifts.append({
            "table_key": tkey,
            "schema": tbl.schema,
            "table": tbl.table,
            "kind": "unsupported_column_type",
            "column": uc["column"],
            "attnum": uc["attnum"],
            "format_type": uc["format_type"],
            "typname": uc["typname"],
            "blocking": True,
            "detail": uc["detail"],
        })

    # Primary key checks
    pk_info = live.get("pk")
    spec_pk = list(tbl.key_columns)
    base_pk = list(installed["pk_columns"])
    base_pk_con = str(installed["pk_constraint"])
    if pk_info is None:
        drifts.append({
            "table_key": tkey,
            "schema": tbl.schema,
            "table": tbl.table,
            "kind": "pk_missing",
            "old_pk_columns": base_pk,
            "spec_pk_columns": spec_pk,
            "blocking": True,
            "detail": f"enrolled table {tbl.schema}.{tbl.table} no longer has a PRIMARY KEY",
        })
    else:
        if not pk_info["validated"] or pk_info["deferrable"]:
            drifts.append({
                "table_key": tkey,
                "schema": tbl.schema,
                "table": tbl.table,
                "kind": "pk_invalid",
                "pk_constraint": pk_info["constraint"],
                "pk_columns": pk_info["columns"],
                "blocking": True,
                "detail": (
                    f"PRIMARY KEY {pk_info['constraint']!r} must be validated and NOT DEFERRABLE "
                    f"(validated={pk_info['validated']}, deferrable={pk_info['deferrable']})"
                ),
            })
        live_pk = list(pk_info["columns"])
        live_pk_con = str(pk_info["constraint"])
        if live_pk != base_pk or live_pk_con != base_pk_con:
            pk_matches_spec = live_pk == spec_pk
            drifts.append({
                "table_key": tkey,
                "schema": tbl.schema,
                "table": tbl.table,
                "kind": "pk_changed",
                "old_pk_constraint": base_pk_con,
                "new_pk_constraint": live_pk_con,
                "old_pk_columns": base_pk,
                "new_pk_columns": live_pk,
                "spec_pk_columns": spec_pk,
                "blocking": not pk_matches_spec,
                "detail": (
                    f"PRIMARY KEY changed from {base_pk_con}({', '.join(base_pk)}) "
                    f"to {live_pk_con}({', '.join(live_pk)})"
                    + (
                        ""
                        if pk_matches_spec
                        else f"; update [phantom.tables.{tkey}].pk = {live_pk!r} in spec before --apply"
                    )
                ),
            })
        elif live_pk != spec_pk:
            drifts.append({
                "table_key": tkey,
                "schema": tbl.schema,
                "table": tbl.table,
                "kind": "pk_changed",
                "old_pk_constraint": base_pk_con,
                "new_pk_constraint": live_pk_con,
                "old_pk_columns": base_pk,
                "new_pk_columns": live_pk,
                "spec_pk_columns": spec_pk,
                "blocking": True,
                "detail": f"live PRIMARY KEY {live_pk!r} disagrees with spec pk {spec_pk!r}",
            })

    # Column diffing (added / dropped / renamed via attnum / retyped / attribute drift)
    base_cols: list[dict[str, Any]] = list(installed["col_meta"])
    live_cols: list[dict[str, Any]] = list(live["columns"])
    base_by_name = {str(c["name"]): c for c in base_cols}
    live_by_name = {str(c["name"]): c for c in live_cols}
    base_by_att = {int(c["attnum"]): c for c in base_cols}
    live_by_att = {int(c["attnum"]): c for c in live_cols}

    renamed_old: set[str] = set()
    renamed_new: set[str] = set()
    for attnum in sorted(set(base_by_att) & set(live_by_att)):
        b = base_by_att[attnum]
        l = live_by_att[attnum]
        bname, lname = str(b["name"]), str(l["name"])
        if bname != lname and bname not in live_by_name and lname not in base_by_name:
            renamed_old.add(bname)
            renamed_new.add(lname)
            drifts.append({
                "table_key": tkey,
                "schema": tbl.schema,
                "table": tbl.table,
                "kind": "column_renamed",
                "attnum": attnum,
                "old_column": bname,
                "new_column": lname,
                "old_type": str(b.get("format_type", "")),
                "new_type": str(l["format_type"]),
                "blocking": False,
                "detail": f"column {bname!r} renamed to {lname!r} (attnum={attnum})",
            })
            if (
                str(b.get("format_type", "")) != str(l["format_type"])
                or str(b.get("typname", "")) != str(l["typname"])
                or (l["type_fingerprint"] and str(b.get("type_fingerprint", "")) != str(l["type_fingerprint"]))
            ):
                drifts.append({
                    "table_key": tkey,
                    "schema": tbl.schema,
                    "table": tbl.table,
                    "kind": "column_retyped",
                    "column": lname,
                    "attnum": attnum,
                    "old_type": str(b.get("format_type", "")),
                    "new_type": str(l["format_type"]),
                    "old_typname": str(b.get("typname", "")),
                    "new_typname": str(l["typname"]),
                    "blocking": False,
                    "detail": (
                        f"column {lname!r} type changed from {b.get('format_type')!r} to {l['format_type']!r}"
                    ),
                })

    for l in live_cols:
        lname = str(l["name"])
        if lname not in base_by_name and lname not in renamed_new:
            drifts.append({
                "table_key": tkey,
                "schema": tbl.schema,
                "table": tbl.table,
                "kind": "column_added",
                "column": lname,
                "attnum": int(l["attnum"]),
                "format_type": str(l["format_type"]),
                "not_null": bool(l["not_null"]),
                "blocking": False,
                "detail": f"column {lname!r} ({l['format_type']}) added",
            })

    for b in base_cols:
        bname = str(b["name"])
        if bname not in live_by_name and bname not in renamed_old:
            drifts.append({
                "table_key": tkey,
                "schema": tbl.schema,
                "table": tbl.table,
                "kind": "column_dropped",
                "column": bname,
                "attnum": int(b["attnum"]),
                "format_type": str(b.get("format_type", "")),
                "blocking": False,
                "detail": f"column {bname!r} ({b.get('format_type', '')}) dropped",
            })

    for cname in sorted(set(base_by_name) & set(live_by_name)):
        b = base_by_name[cname]
        l = live_by_name[cname]
        type_changed = (
            str(b.get("format_type", "")) != str(l["format_type"])
            or str(b.get("typname", "")) != str(l["typname"])
            or (l["type_fingerprint"] and str(b.get("type_fingerprint", "")) != str(l["type_fingerprint"]))
            or (l["typoutput"] and str(b.get("typoutput", "")) != str(l["typoutput"]))
            or (l["typinput"] and str(b.get("typinput", "")) != str(l["typinput"]))
        )
        if type_changed:
            drifts.append({
                "table_key": tkey,
                "schema": tbl.schema,
                "table": tbl.table,
                "kind": "column_retyped",
                "column": cname,
                "attnum": int(l["attnum"]),
                "old_type": str(b.get("format_type", "")),
                "new_type": str(l["format_type"]),
                "old_typname": str(b.get("typname", "")),
                "new_typname": str(l["typname"]),
                "blocking": False,
                "detail": f"column {cname!r} type changed from {b.get('format_type')!r} to {l['format_type']!r}",
            })
        attr_changes: dict[str, dict[str, Any]] = {}
        for field_name in ("not_null", "identity", "has_default", "default_expr", "collation", "owned_sequence"):
            bv = b.get(field_name)
            lv = l.get(field_name)
            if bv != lv:
                attr_changes[field_name] = {"old": bv, "new": lv}
        if attr_changes:
            drifts.append({
                "table_key": tkey,
                "schema": tbl.schema,
                "table": tbl.table,
                "kind": "column_attr_changed",
                "column": cname,
                "attnum": int(l["attnum"]),
                "changes": attr_changes,
                "blocking": False,
                "detail": f"column {cname!r} metadata changed: {', '.join(sorted(attr_changes))}",
            })

    if live["leaf_relids"] != installed["leaf_relids"]:
        drifts.append({
            "table_key": tkey,
            "schema": tbl.schema,
            "table": tbl.table,
            "kind": "partitions_changed",
            "old_leaf_relids": installed["leaf_relids"],
            "new_leaf_relids": live["leaf_relids"],
            "blocking": False,
            "detail": f"monitored relation/partition OIDs changed for {tbl.schema}.{tbl.table}",
        })

    return drifts


def _render_owner_grants_sync_sql(
    spec: CageSpec,
    roles: V5RoleRegistry,
    pcat: PhantomCatalog,
) -> dict[str, str]:
    """Render idempotent per-table-owner column grants, sequence grants, leaf revokes, and trigger checks."""
    assert spec.phantom is not None
    ph = spec.phantom
    by_owner: dict[str, list[PhantomTableCatalog]] = {}
    for tkey in sorted(pcat.tables.keys()):
        tc = pcat.tables[tkey]
        by_owner.setdefault(tc.owner, []).append(tc)

    all_ph_login_list = ", ".join(_q(r) for r in roles.phantom_login_roles)
    out: dict[str, str] = {}
    for owner, tlist in sorted(by_owner.items()):
        lines: list[str] = [
            f"-- pgcage phantom sync owner grants & triggers for {_q(owner)}",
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

            # 1. Per-table isolated replay role
            lines.append(f"GRANT USAGE ON SCHEMA {_q(tc.schema)} TO {_q(rep_role)};")
            lines.append(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {rel_sql} TO {_q(rep_role)};")

            # 2. Per-login least-privilege column grants (re-syncs added/dropped/renamed columns!)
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

            # 3. Owned serial/identity sequences
            seqs = sorted({c.owned_sequence for c in tc.columns if c.owned_sequence is not None})
            for s_nsp, s_name in seqs:
                seq_sql = _rel(s_nsp, s_name)
                if s_nsp != tc.schema:
                    lines.extend([
                        f"DO $ph_sync_seq_{tc.key}$",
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
                        f"END $ph_sync_seq_{tc.key}$;",
                    ])
                lines.append(f"GRANT USAGE, SELECT ON SEQUENCE {seq_sql} TO {_q(rep_role)};")
                lines.append(f"REVOKE ALL ON SEQUENCE {seq_sql} FROM {all_ph_login_list};")
                if table_logins and "insert" in tbl.allow_ops and ph.side_effects.sequences == "allow_gaps":
                    lines.append(f"GRANT USAGE, SELECT ON SEQUENCE {seq_sql} TO {ph_login_list};")

            # 4. Partition leaf revokes
            for lnsp, lname in tc.leaf_relnames:
                lines.append(f"REVOKE ALL ON {_rel(lnsp, lname)} FROM {all_ph_login_list};")

            # 5. Ensure all 5 managed ENABLE ALWAYS triggers remain attached (re-create only if absent)
            trig_defs = [
                (
                    _ph_trig_name(tc.key, "pre"),
                    f"CREATE TRIGGER {_q(_ph_trig_name(tc.key, 'pre'))} BEFORE INSERT OR UPDATE OR DELETE ON {rel_sql} "
                    f"FOR EACH STATEMENT EXECUTE FUNCTION pgcage._ph_pre_{tc.key}()",
                ),
                (
                    _ph_trig_name(tc.key, "ins"),
                    f"CREATE TRIGGER {_q(_ph_trig_name(tc.key, 'ins'))} AFTER INSERT ON {rel_sql} "
                    f"REFERENCING NEW TABLE AS ph_new FOR EACH STATEMENT "
                    f"EXECUTE FUNCTION pgcage._ph_cap_{tc.key}_ins()",
                ),
                (
                    _ph_trig_name(tc.key, "upd"),
                    f"CREATE TRIGGER {_q(_ph_trig_name(tc.key, 'upd'))} AFTER UPDATE ON {rel_sql} "
                    f"REFERENCING OLD TABLE AS ph_old NEW TABLE AS ph_new FOR EACH STATEMENT "
                    f"EXECUTE FUNCTION pgcage._ph_cap_{tc.key}_upd()",
                ),
                (
                    _ph_trig_name(tc.key, "del"),
                    f"CREATE TRIGGER {_q(_ph_trig_name(tc.key, 'del'))} AFTER DELETE ON {rel_sql} "
                    f"REFERENCING OLD TABLE AS ph_old FOR EACH STATEMENT "
                    f"EXECUTE FUNCTION pgcage._ph_cap_{tc.key}_del()",
                ),
                (
                    _ph_trig_name(tc.key, "trn"),
                    f"CREATE TRIGGER {_q(_ph_trig_name(tc.key, 'trn'))} BEFORE TRUNCATE ON {rel_sql} "
                    f"FOR EACH STATEMENT EXECUTE FUNCTION pgcage._ph_trunc_{tc.key}()",
                ),
            ]
            lines.append(f"DO $ph_sync_trg_{tc.key}$")
            lines.append("DECLARE v_relid oid;")
            lines.append("BEGIN")
            lines.append(
                "  SELECT c.oid INTO STRICT v_relid FROM pg_catalog.pg_class c "
                "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                f"WHERE n.nspname = {_lit(tc.schema)} AND c.relname = {_lit(tc.table)};"
            )
            for tname, tcreate in trig_defs:
                lines.append(
                    f"  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid = v_relid AND tgname = {_lit(tname)} AND NOT tgisinternal) THEN"
                )
                lines.append(f"    EXECUTE {_lit(tcreate)};")
                lines.append("  END IF;")
                lines.append(f"  EXECUTE {_lit(f'ALTER TABLE {rel_sql} ENABLE ALWAYS TRIGGER {_q(tname)}')};")
            lines.append(f"END $ph_sync_trg_{tc.key}$;")

        out[owner] = "\n".join(lines) + "\n"
    return out


def render_phantom_sync_sql(
    spec: CageSpec,
    pcat: PhantomCatalog,
    *,
    next_rev: int,
    plan_summary: dict[str, Any] | None = None,
) -> tuple[str, list[str], str]:
    """Render a deterministic, single-transaction SQL update plan for a drifted `[phantom]` cage.

    Returns `(full_sql_script, statements, compiled_sha256)`.
    """
    if not spec.phantom_enabled or spec.phantom is None:
        raise PhantomSyncError("render_phantom_sync_sql requires a [phantom]-enabled spec")
    ph = spec.phantom
    roles = V5RoleRegistry.from_spec(spec)
    coord_key = advisory_lock_key(spec.role_prefix)

    # Compile full spec against live PhantomCatalog to obtain authoritative compiled_sha256
    comp = compile_spec(spec, phantom_catalog=pcat, spec_rev=next_rev)
    all_meta: dict[str, dict[str, Any]] = {}
    ph_stmts, _ph_dig = render_phantom_routines(
        spec,
        roles,
        pcat,
        render_routine_fn=_render_routine_with_meta,
        coord_preamble_sql=_coord_preamble(spec),
        action_grants_revoked_sql=_action_grants_revoked_sql(spec, "v_a.id", "v_a.grant_sha256"),
        meta_out=all_meta,
    )
    owner_grants_sync = _render_owner_grants_sync_sql(spec, roles, pcat)
    ph_owners = sorted({tc.owner for tc in pcat.tables.values()})

    transient_roles = [
        roles.owner,
        roles.phantom_fn,
        roles.applier_fn,
        *roles.phantom_replay_roles,
        *([roles.phantom_reaper_role] if roles.phantom_reaper else []),
        *ph_owners,
    ]

    stmts: list[str] = [
        "SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);",
        "SELECT pg_catalog.set_config('createrole_self_grant', '', true);",
        "SELECT pg_catalog.set_config('lock_timeout', '5s', true);",
        "SELECT pg_catalog.set_config('standard_conforming_strings', 'on', true);",
        render_transient_set_edges(_role_list_sql(transient_roles)),
        *render_coord_trylock_block(
            roles.owner,
            coord_key,
            budget_seconds=15,
            tag="ph_sync_trylock",
            busy_code="PHANTOM_SYNC_LOCK_BUSY",
        ),
    ]

    # 1. Grant temporary schema CREATE/USAGE privileges for routine updates (revoked before COMMIT)
    ph_pgcage_creators = [roles.phantom_fn, roles.applier_fn, *roles.phantom_replay_roles]
    ph_api_creators = [roles.phantom_fn, roles.applier_fn] + ([roles.phantom_reaper_role] if roles.phantom_reaper else [])
    stmts.append(f"SET LOCAL ROLE {_q(roles.owner)};")
    stmts.append(f"GRANT CREATE ON SCHEMA pgcage TO {', '.join(_q(r) for r in ph_pgcage_creators)};")
    stmts.append(f"GRANT CREATE ON SCHEMA pgcage_api TO {', '.join(_q(r) for r in ph_api_creators)};")
    if ph_owners:
        stmts.append(f"GRANT USAGE ON SCHEMA pgcage, pgcage_api TO {', '.join(_q(o) for o in ph_owners)};")

    # 2. Update owner-owned phantom routines (skip install-only constraint trigger & phantom_keys seed!)
    for st in ph_stmts["owner"]:
        stripped = st.lstrip()
        if stripped.startswith("CREATE CONSTRAINT TRIGGER ") or stripped.startswith("INSERT INTO pgcage.phantom_keys"):
            continue
        stmts.append(st)
    stmts.append("RESET ROLE;")

    # 3. Update phantom_fn capture, preview, propose, undo, draft, and history routines
    stmts.append(f"SET LOCAL ROLE {_q(roles.phantom_fn)};")
    stmts.extend(ph_stmts["phantom_fn"])
    stmts.append("RESET ROLE;")

    # 4. Update per-table owner column grants, sequence grants, leaf revokes, and trigger attachment
    for owner_role, og_sql in sorted(owner_grants_sync.items()):
        stmts.append(f"SET LOCAL ROLE {_q(owner_role)};")
        stmts.append(og_sql.strip())
        stmts.append("RESET ROLE;")

    # Ensure schema USAGE fallback for cross-schema owned sequences or separate schema owners
    ph_su_checks: list[str] = []
    for tkey, tc in sorted(pcat.tables.items()):
        tbl_logins = [
            roles.phantom_login_role(lk)
            for lk, ls in sorted(ph.logins.items())
            if tkey in ls.tables
        ]
        targets = [roles.phantom_replay_role(tkey), *tbl_logins]
        req_schema_pairs: list[tuple[str, str]] = [(target_r, tc.schema) for target_r in targets]
        for c_item in tc.columns:
            if c_item.owned_sequence is not None and c_item.owned_sequence[0] != tc.schema:
                s_nsp = c_item.owned_sequence[0]
                req_schema_pairs.append((roles.phantom_replay_role(tkey), s_nsp))
                if "insert" in ph.tables[tkey].allow_ops and ph.side_effects.sequences == "allow_gaps":
                    for pl in tbl_logins:
                        req_schema_pairs.append((pl, s_nsp))
        seen_sp: set[tuple[str, str]] = set()
        for target_r, target_nsp in req_schema_pairs:
            if (target_r, target_nsp) in seen_sp:
                continue
            seen_sp.add((target_r, target_nsp))
            ph_su_checks.append(
                f"  IF NOT pg_catalog.has_schema_privilege({_lit(target_r)}, {_lit(target_nsp)}, 'USAGE') THEN\n"
                f"    SELECT pg_catalog.pg_get_userbyid(n.nspowner) INTO v_sowner\n"
                f"      FROM pg_catalog.pg_namespace n WHERE n.nspname = {_lit(target_nsp)};\n"
                f"    IF v_sowner IS NOT NULL THEN\n"
                + _as_schema_owner(f"GRANT USAGE ON SCHEMA {_q(target_nsp)} TO {_q(target_r)}", "      ")
                + "    END IF;\n"
                "  END IF;\n"
                f"  IF NOT pg_catalog.has_schema_privilege({_lit(target_r)}, {_lit(target_nsp)}, 'USAGE') THEN\n"
                f"    RAISE EXCEPTION 'PHANTOM_SCHEMA_USAGE_MISSING:%:%', {_lit(target_r)}, {_lit(target_nsp)} USING ERRCODE = '42501';\n"
                "  END IF;"
            )
    if ph_su_checks:
        stmts.append(
            f"DO $ph_sync_usage$\nDECLARE v_sowner text; v_temp boolean;\nBEGIN\n{chr(10).join(ph_su_checks)}\nEND $ph_sync_usage$;"
        )

    # 5. Update per-table isolated replay helpers (`_ph_lock_*`, `_ph_exec_*`, `_ph_check_deferred_*`)
    for tkey in sorted(pcat.tables.keys()):
        tc = pcat.tables[tkey]
        rep_role = roles.phantom_replay_role(tkey)
        stmts.append(f"SET LOCAL ROLE {_q(rep_role)};")
        stmts.extend(ph_stmts[f"replay:{tkey}"])
        if not tc.deferrable_constraints:
            stmts.append(f"DROP FUNCTION IF EXISTS pgcage._ph_check_deferred_{tkey}(boolean);")
        stmts.append("RESET ROLE;")

    # 6. Update applier_fn (`phantom_apply_v1`) and optional reaper (`phantom_reap_v1`)
    stmts.append(f"SET LOCAL ROLE {_q(roles.applier_fn)};")
    stmts.extend(ph_stmts["applier_fn"])
    stmts.append("RESET ROLE;")
    if roles.phantom_reaper:
        stmts.append(f"SET LOCAL ROLE {_q(roles.phantom_reaper_role)};")
        stmts.extend(ph_stmts["reaper"])
        stmts.append("RESET ROLE;")

    # 7. Update phantom_meta, phantom_tables, v_phantom_invariants view, spec_revisions & revoke temp grants
    stmts.append(f"SET LOCAL ROLE {_q(roles.owner)};")
    rel_lookup_parts = [
        f"(SELECT c.oid FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
        f"WHERE n.nspname = {_lit(tc.schema)} AND c.relname = {_lit(tc.table)})"
        for tc in sorted(pcat.tables.values(), key=lambda x: x.key)
    ]
    monitored_expr = (
        "ARRAY(WITH RECURSIVE pt AS ("
        f"SELECT x.oid FROM (VALUES {', '.join(f'({p})' for p in rel_lookup_parts)}) AS x(oid) WHERE x.oid IS NOT NULL "
        "UNION ALL "
        "SELECT i.inhrelid FROM pg_catalog.pg_inherits i JOIN pt ON i.inhparent = pt.oid"
        ") SELECT DISTINCT oid FROM pt ORDER BY oid)"
    )
    stmts.append(f"UPDATE pgcage.phantom_meta SET monitored_relids = {monitored_expr};")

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
            "ARRAY(WITH RECURSIVE pt AS ("
            "SELECT c.oid FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {_lit(tc.schema)} AND c.relname = {_lit(tc.table)} "
            "UNION ALL SELECT i.inhrelid FROM pg_catalog.pg_inherits i JOIN pt ON i.inhparent = pt.oid"
            ") SELECT DISTINCT oid FROM pt ORDER BY oid)"
        )
        stmts.append(
            f"UPDATE pgcage.phantom_tables SET "
            f"relid = (SELECT c.oid FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE n.nspname = {_lit(tc.schema)} AND c.relname = {_lit(tc.table)}), "
            f"owner_role = {_lit(tc.owner)}, "
            f"pk_constraint = {_lit(tc.pk_constraint)}, "
            f"pk_columns = {pk_arr}, "
            f"tenant_column = {_lit(tbl.tenant_column)}, "
            f"allow_ops = {ops_arr}, "
            f"allow_pk_update = {_lit(tbl.allow_pk_update)}, "
            f"allow_partitioned = {_lit(tbl.allow_partitioned)}, "
            f"volatile_columns = {vol_arr}, "
            f"topo_rank = {tc.topo_rank}, "
            f"col_meta = {_lit(col_meta_json)}::pg_catalog.jsonb, "
            f"leaf_relids = {leaf_expr} "
            f"WHERE table_key = {_lit(tkey)};"
        )

    stmts.extend([
        render_phantom_invariant_view_sql(),
        "REVOKE ALL ON pgcage.v_phantom_invariants FROM PUBLIC;",
        f"GRANT SELECT ON pgcage.v_phantom_invariants TO {_q(roles.auditor)};",
    ])

    summary_json = json.dumps(
        plan_summary or {"op": "phantom_sync", "tables": sorted(pcat.tables.keys())},
        sort_keys=True,
        separators=(",", ":"),
    )
    stmts.append(
        f"INSERT INTO pgcage.spec_revisions (rev, spec_sha256, compiled_sha256, engine_version, spec, plan_summary, applied_by) "
        f"VALUES ({next_rev}, pg_catalog.decode({_lit(spec.spec_sha256)}, 'hex'), "
        f"pg_catalog.decode({_lit(comp.compiled_sha256)}, 'hex'), {_lit(PGCAGE_VERSION)}, "
        f"{_lit(spec.canonical_json())}::pg_catalog.jsonb, {_lit(summary_json)}::pg_catalog.jsonb, "
        f"session_user::pg_catalog.text);"
    )

    # Restore exact post-install least-privilege schema ACLs & revoke transient SET edges
    stmts.append(f"REVOKE CREATE ON SCHEMA pgcage FROM {', '.join(_q(r) for r in ph_pgcage_creators)};")
    stmts.append(f"REVOKE CREATE ON SCHEMA pgcage_api FROM {', '.join(_q(r) for r in ph_api_creators)};")
    if ph_owners:
        stmts.append(f"REVOKE USAGE ON SCHEMA pgcage FROM {', '.join(_q(o) for o in ph_owners)};")
        non_proj_owners = sorted(set(ph_owners) - set(roles.projectors))
        if non_proj_owners:
            stmts.append(f"REVOKE USAGE ON SCHEMA pgcage_api FROM {', '.join(_q(o) for o in non_proj_owners)};")
    stmts.append("RESET ROLE;")
    stmts.append(render_transient_set_revoke())

    header = [
        f"-- pgcage {PGCAGE_VERSION} · phantom schema sync plan (rev {next_rev})",
        f"-- spec_sha256={spec.spec_sha256} · compiled_sha256={comp.compiled_sha256}",
        "BEGIN;",
    ]
    full_sql = "\n".join([*header, *stmts, "COMMIT;", ""])
    return full_sql, stmts, comp.compiled_sha256


def _maybe_refresh_quickstart_lock(state_dir: str | Path | None, spec: CageSpec) -> bool:
    """Refresh `human_state_dir/lock.json` after `--apply` when Quickstart state is present."""
    if state_dir is None:
        return False
    qs_path = Path(state_dir) / "quickstart.json"
    if not qs_path.exists():
        return False
    try:
        qs = json.loads(qs_path.read_text(encoding="utf-8"))
        h_dir = Path(str(qs["human_state_dir"]))
        hc_path = h_dir / "human-conn.json"
        lock_path = h_dir / "lock.json"
        if not hc_path.exists() or not lock_path.exists():
            return False
        hc = json.loads(hc_path.read_text(encoding="utf-8"))
        aud_dsn = str(hc.get("auditor_dsn") or "").strip()
        if not aud_dsn:
            return False
        from .v5_manifest import capture_manifest_v7

        lock = capture_manifest_v7(aud_dsn, spec)
        tmp = lock_path.with_name(f".{lock_path.name}.tmp.{os.getpid()}")
        tmp.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, lock_path)
        return True
    except Exception:
        return False


def inspect_phantom_drift(
    dsn: str,
    *,
    spec: CageSpec | None = None,
    spec_path: str | Path | None = None,
    state_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Inspect enrolled `[phantom]` tables for catalog drift and emit a structured report + deterministic SQL plan."""
    with psycopg.connect(dsn, autocommit=True, connect_timeout=10) as conn:
        installed = _read_installed_phantom_state(conn)
        resolved_spec, spec_source = _load_spec_from_args(
            conn, spec=spec, spec_path=spec_path, state_dir=state_dir
        )
        assert resolved_spec.phantom is not None
        ph = resolved_spec.phantom

        prev_gucs: list[tuple[str, str]] = []
        for gname, gval in _INTROSPECT_CANONICAL_GUCS:
            prev_val = conn.execute("SELECT pg_catalog.current_setting(%s)", (gname,)).fetchone()[0]
            prev_gucs.append((gname, str(prev_val)))
            conn.execute("SELECT pg_catalog.set_config(%s, %s, false)", (gname, gval))
        try:
            drifts: list[dict[str, Any]] = []
            table_reports: dict[str, dict[str, Any]] = {}
            for tkey, tbl in sorted(ph.tables.items()):
                base_row = installed["tables"].get(tkey)
                live_raw = _inspect_live_table_raw(conn, tkey=tkey, schema=tbl.schema, table=tbl.table)
                t_drifts = _diff_table_catalog(tkey, tbl, base_row, live_raw)
                drifts.extend(t_drifts)
                table_reports[tkey] = {
                    "schema": tbl.schema,
                    "table": tbl.table,
                    "drifted": bool(t_drifts),
                    "blocking": any(d.get("blocking") for d in t_drifts),
                    "drift_count": len(t_drifts),
                    "drifts": t_drifts,
                }

            # Detect extra tables enrolled in DB but removed from spec
            for extra_key in sorted(set(installed["tables"]) - set(ph.tables)):
                row = installed["tables"][extra_key]
                ev = {
                    "table_key": extra_key,
                    "schema": row["schema"],
                    "table": row["table"],
                    "kind": "table_removed_from_spec",
                    "blocking": True,
                    "detail": f"enrolled table {extra_key!r} is missing from spec; reinstall cleanly to unenroll tables",
                }
                drifts.append(ev)
                table_reports[extra_key] = {
                    "schema": row["schema"],
                    "table": row["table"],
                    "drifted": True,
                    "blocking": True,
                    "drift_count": 1,
                    "drifts": [ev],
                }

            # Full compiler catalog validation (catches custom casts, triggers, rules, masks referencing dropped cols, etc.)
            live_pcat: PhantomCatalog | None = None
            validation_error: str | None = None
            try:
                live_pcat = introspect_phantom_tables(conn, resolved_spec, allow_existing_managed=True)
            except SpecError as exc:
                validation_error = str(exc)
                if not any(d.get("blocking") for d in drifts):
                    drifts.append({
                        "table_key": None,
                        "kind": "catalog_validation_error",
                        "blocking": True,
                        "detail": validation_error,
                    })
        finally:
            for gname, prev_val in reversed(prev_gucs):
                try:
                    conn.execute("SELECT pg_catalog.set_config(%s, %s, false)", (gname, prev_val))
                except Exception:
                    break

    blocking_drifts = [d for d in drifts if d.get("blocking")]
    next_rev = int(installed["head_rev"]) + 1
    sql_plan = ""
    sql_statements: list[str] = []
    new_compiled_sha256: str | None = None

    if live_pcat is not None and not blocking_drifts:
        # Also detect non-column drift (e.g., col_meta mask/writable changes, deferrable constraints, FKs, monitored_relids)
        exp_mrels = sorted(live_pcat.all_monitored_relids)
        if exp_mrels != installed["monitored_relids"]:
            drifts.append({
                "table_key": None,
                "kind": "monitored_relids_changed",
                "old_monitored_relids": installed["monitored_relids"],
                "new_monitored_relids": exp_mrels,
                "blocking": False,
                "detail": "pgcage.phantom_meta.monitored_relids disagrees with live catalog",
            })
        for tkey, tc in sorted(live_pcat.tables.items()):
            base_row = installed["tables"].get(tkey)
            if base_row is None:
                continue
            exp_meta = [c.to_meta() for c in tc.columns]
            if base_row["col_meta"] != exp_meta and not table_reports[tkey]["drifted"]:
                ev = {
                    "table_key": tkey,
                    "schema": tc.schema,
                    "table": tc.table,
                    "kind": "col_meta_changed",
                    "blocking": False,
                    "detail": f"pgcage.phantom_tables.col_meta for {tkey!r} disagrees with live catalog/spec",
                }
                drifts.append(ev)
                table_reports[tkey]["drifted"] = True
                table_reports[tkey]["drifts"].append(ev)
                table_reports[tkey]["drift_count"] += 1

        comp_check = compile_spec(resolved_spec, phantom_catalog=live_pcat, spec_rev=next_rev)
        new_compiled_sha256 = comp_check.compiled_sha256
        if new_compiled_sha256 != installed["head_compiled_sha256"] and not drifts:
            drifts.append({
                "table_key": None,
                "kind": "compiled_drift",
                "old_compiled_sha256": installed["head_compiled_sha256"],
                "new_compiled_sha256": new_compiled_sha256,
                "blocking": False,
                "detail": "compiled phantom definitions differ from installed spec_revisions.compiled_sha256",
            })

        if drifts:
            summary_payload = {
                "op": "phantom_sync",
                "tables": sorted({d["table_key"] for d in drifts if d.get("table_key")}),
                "drift_kinds": sorted({str(d["kind"]) for d in drifts}),
            }
            sql_plan, sql_statements, new_compiled_sha256 = render_phantom_sync_sql(
                resolved_spec,
                live_pcat,
                next_rev=next_rev,
                plan_summary=summary_payload,
            )

    in_sync = (len(drifts) == 0 and validation_error is None)
    applyable = (len(blocking_drifts) == 0 and validation_error is None)
    status = "in_sync" if in_sync else ("drifted" if applyable else "invalid")

    return {
        "ok": applyable,
        "status": status,
        "in_sync": in_sync,
        "drifted": not in_sync,
        "applyable": applyable,
        "spec_source": spec_source,
        "role_prefix": resolved_spec.role_prefix,
        "current_rev": installed["head_rev"],
        "next_rev": next_rev if (not in_sync and applyable) else installed["head_rev"],
        "current_compiled_sha256": installed["head_compiled_sha256"],
        "target_compiled_sha256": new_compiled_sha256,
        "validation_error": validation_error,
        "drift_count": len(drifts),
        "blocking_count": len(blocking_drifts),
        "drifts": drifts,
        "tables": table_reports,
        "sql_plan": sql_plan,
        "sql_statement_count": len(sql_statements),
        "_sql_statements": sql_statements,
        "_spec": resolved_spec,
    }


def sync_phantom_schema(
    dsn: str,
    *,
    spec: CageSpec | None = None,
    spec_path: str | Path | None = None,
    state_dir: str | Path | None = None,
    apply: bool = False,
    ci: bool = False,
    sql_out: str | Path | None = None,
) -> dict[str, Any]:
    """Inspect and optionally apply a transactional phantom schema sync.

    Exit code contract:
      - `0`: in-sync (or `--apply` succeeded cleanly, or non-CI inspection with valid plan)
      - `1`: drifted / migration needed (when `ci=True` and `apply=False` and `applyable=True`)
      - `2`: error / invalid (blocking catalog violation, unsupported column type, PK mismatch, DB/spec error)
    """
    report = inspect_phantom_drift(dsn, spec=spec, spec_path=spec_path, state_dir=state_dir)
    sql_statements: list[str] = list(report.pop("_sql_statements", []))
    resolved_spec: CageSpec = report.pop("_spec")

    sql_written: str | None = None
    if sql_out is not None and report["sql_plan"]:
        dest = Path(sql_out)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}")
        tmp.write_text(report["sql_plan"], encoding="utf-8")
        os.replace(tmp, dest)
        sql_written = str(dest)

    report["sql_out"] = sql_written
    report["applied"] = False
    report["lock_refreshed"] = False

    if not report["applyable"]:
        report["exit_code"] = 2
        return report

    if apply and report["drifted"]:
        with psycopg.connect(dsn, autocommit=True, connect_timeout=10) as conn:
            conn.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', false)")
            conn.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
            try:
                conn.execute("\n".join(sql_statements))
                conn.execute("COMMIT")
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
        report["applied"] = True
        report["in_sync"] = True
        report["drifted"] = False
        report["status"] = "synced"
        report["current_rev"] = report["next_rev"]
        report["current_compiled_sha256"] = report["target_compiled_sha256"]
        report["lock_refreshed"] = _maybe_refresh_quickstart_lock(state_dir, resolved_spec)
        report["exit_code"] = 0
        return report

    if report["in_sync"]:
        report["exit_code"] = 0
    elif ci:
        report["exit_code"] = 1
    else:
        report["exit_code"] = 0
    return report

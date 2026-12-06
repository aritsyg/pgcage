"""Exclusive `(dbname, role)` lease manager with Public/Stage classes, role-reset hygiene & quarantine."""
from __future__ import annotations

import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any

import psycopg
from psycopg import sql as psql

from .schema import VaultClusterState, VaultSlot, read_role_fingerprint


@dataclass
class ActiveLease:
    lease_id: str
    generation: int
    slot: VaultSlot
    client_ip: str
    lease_class: str  # "public" | "stage"
    acquired_at: float
    backend_pid: int | None = None
    released: bool = False


_DEFAULT_ACL_OBJ_KW: dict[str, str] = {
    "r": "TABLES",
    "S": "SEQUENCES",
    "f": "FUNCTIONS",
    "T": "TYPES",
    "n": "SCHEMAS",
    "L": "LARGE OBJECTS",
}


def _format_guc_name(gkey: str) -> psql.Composed:
    parts = [p for p in gkey.split(".") if p]
    if not parts:
        raise ValueError(f"empty GUC name: {gkey!r}")
    return psql.SQL(".").join(psql.Identifier(p) for p in parts)


def _apply_scoped_setting(conn: psycopg.Connection, qrole: psql.Identifier, entry: str) -> None:
    """Re-apply one `scope:key=val` entry from `read_role_fingerprint()['settings']` safely."""
    if ":" in entry:
        scope, kv = entry.split(":", 1)
    else:
        scope, kv = "*", entry
    if "=" not in kv:
        return
    gkey, gval = kv.split("=", 1)
    qkey = _format_guc_name(gkey)
    in_db = psql.SQL(" IN DATABASE {}").format(psql.Identifier(scope)) if scope != "*" else psql.SQL("")
    # pg_db_role_setting stores an empty search_path as `""`.
    if gkey == "search_path" and gval in ('""', "''", ""):
        conn.execute(psql.SQL("ALTER ROLE {}{} SET search_path = ''").format(qrole, in_db))
        return
    # Strip matching outer double-quotes only for simple quoted values stored by PG GUC formatting
    val_to_set = gval
    if len(val_to_set) >= 2 and val_to_set[0] == '"' and val_to_set[-1] == '"' and '","' not in val_to_set:
        val_to_set = val_to_set[1:-1].replace('""', '"')
    conn.execute(
        psql.SQL("ALTER ROLE {}{} SET {} = {}").format(
            qrole, in_db, qkey, psql.Literal(val_to_set)
        )
    )


def heal_and_verify_slot(admin_dsn: str, slot: VaultSlot) -> bool:
    """Terminate any lingering backend for `slot`, confirm exit, restore genesis role state & pg_default_acl, and verify."""
    with psycopg.connect(admin_dsn, autocommit=True, connect_timeout=3) as conn:
        conn.execute("SET statement_timeout = '2000ms'")
        # 1. Terminate any active backend belonging to this exclusive role (CONNECTION LIMIT 1)
        conn.execute(
            """
            SELECT pg_catalog.pg_terminate_backend(a.pid)
              FROM pg_catalog.pg_stat_activity a
             WHERE a.usesysid = %s::pg_catalog.oid
               AND a.pid <> pg_catalog.pg_backend_pid()
            """,
            (slot.role_oid,),
        )
        # Confirm backend exit (<= 1.5s) before re-admitting; never return True if still occupied!
        deadline = time.monotonic() + 1.5
        backend_gone = False
        while time.monotonic() < deadline:
            still = conn.execute(
                "SELECT 1 FROM pg_catalog.pg_stat_activity WHERE usesysid = %s::pg_catalog.oid AND pid <> pg_catalog.pg_backend_pid() LIMIT 1",
                (slot.role_oid,),
            ).fetchone()
            if still is None:
                backend_gone = True
                break
            time.sleep(0.02)
        if not backend_gone:
            # Final re-terminate attempt before refusing to re-admit
            conn.execute(
                "SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE usesysid = %s::pg_catalog.oid AND pid <> pg_catalog.pg_backend_pid()",
                (slot.role_oid,),
            )
            return False

        # 2. Fast-path check: if fingerprint ALREADY matches genesis, skip unnecessary DDL!
        cur_fp = read_role_fingerprint(conn, slot.role_name)
        if cur_fp == slot.genesis_fp:
            return True

        # 3. Heal any drifted rolconfig / rolvaliduntil / pg_default_acl back to exact genesis snapshot!
        qrole = psql.Identifier(slot.role_name)
        conn.execute(psql.SQL("ALTER ROLE {} RESET ALL").format(qrole))
        if cur_fp.get("rolvaliduntil") != slot.genesis_fp.get("rolvaliduntil"):
            target_vu = slot.genesis_fp.get("rolvaliduntil") or "infinity"
            conn.execute(
                psql.SQL("ALTER ROLE {} VALID UNTIL {}").format(
                    qrole, psql.Literal(str(target_vu))
                )
            )
        # Reset any per-database settings on this role across all databases
        for (dbnm,) in conn.execute(
            """
            SELECT d.datname::pg_catalog.text
              FROM pg_catalog.pg_db_role_setting ds
              JOIN pg_catalog.pg_database d ON d.oid = ds.setdatabase
             WHERE ds.setrole = %s::pg_catalog.oid
            """,
            (slot.role_oid,),
        ).fetchall():
            conn.execute(
                psql.SQL("ALTER ROLE {} IN DATABASE {} RESET ALL").format(qrole, psql.Identifier(dbnm))
            )
        # Re-apply exact scoped genesis role settings (statement_timeout, lock_timeout, etc.)
        for entry in slot.genesis_fp.get("settings") or ():
            _apply_scoped_setting(conn, qrole, str(entry))

        # Restore ALL altered pg_default_acl entries via pure DDL (named roles, PUBLIC, and owner self-revokes!)
        dacl_rows = conn.execute(
            """
            SELECT da.defaclnamespace,
                   n.nspname::pg_catalog.text,
                   da.defaclobjtype::pg_catalog.text,
                   COALESCE(
                     array_agg(DISTINCT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE r.rolname::pg_catalog.text END)
                       FILTER (WHERE a.grantee IS NOT NULL),
                     ARRAY[]::pg_catalog.text[]
                   ) AS grantees
              FROM pg_catalog.pg_default_acl da
              LEFT JOIN pg_catalog.pg_namespace n ON n.oid = da.defaclnamespace
              LEFT JOIN LATERAL pg_catalog.aclexplode(da.defaclacl) a ON true
              LEFT JOIN pg_catalog.pg_roles r ON r.oid = a.grantee
             WHERE da.defaclrole = %s::pg_catalog.oid
             GROUP BY 1, 2, 3
            """,
            (slot.role_oid,),
        ).fetchall()
        for nsp_oid, nsp_name, objtype, grantees in dacl_rows:
            obj_kw = _DEFAULT_ACL_OBJ_KW.get(str(objtype))
            if obj_kw is None:
                continue
            is_global = int(nsp_oid) == 0
            in_schema = (
                psql.SQL(" IN SCHEMA {}").format(psql.Identifier(nsp_name))
                if (not is_global and nsp_name)
                else psql.SQL("")
            )
            if not is_global:
                # Per-schema default ACLs start empty ({}): revoke EVERY grantee (including PUBLIC & owner) so PG deletes the row!
                for grantee in (grantees or ()):
                    if grantee == "PUBLIC":
                        conn.execute(
                            psql.SQL("ALTER DEFAULT PRIVILEGES FOR ROLE {}{} REVOKE ALL ON " + obj_kw + " FROM PUBLIC").format(
                                qrole, in_schema
                            )
                        )
                    else:
                        conn.execute(
                            psql.SQL("ALTER DEFAULT PRIVILEGES FOR ROLE {}{} REVOKE ALL ON " + obj_kw + " FROM {}").format(
                                qrole, in_schema, psql.Identifier(grantee)
                            )
                        )
            else:
                # Global default ACLs start from acldefault(): revoke non-owner grantees, clear self GRANT OPTION, restore owner & PUBLIC defaults!
                for grantee in (grantees or ()):
                    if grantee == "PUBLIC":
                        conn.execute(
                            psql.SQL("ALTER DEFAULT PRIVILEGES FOR ROLE {} REVOKE ALL ON " + obj_kw + " FROM PUBLIC").format(
                                qrole
                            )
                        )
                    elif grantee != slot.role_name:
                        conn.execute(
                            psql.SQL("ALTER DEFAULT PRIVILEGES FOR ROLE {} REVOKE ALL ON " + obj_kw + " FROM {}").format(
                                qrole, psql.Identifier(grantee)
                            )
                        )
                # Clear WITH GRANT OPTION bits on owner before restoring built-in owner defaults
                conn.execute(
                    psql.SQL("ALTER DEFAULT PRIVILEGES FOR ROLE {} REVOKE GRANT OPTION FOR ALL ON " + obj_kw + " FROM {}").format(
                        qrole, qrole
                    )
                )
                conn.execute(
                    psql.SQL("ALTER DEFAULT PRIVILEGES FOR ROLE {} GRANT ALL ON " + obj_kw + " TO {}").format(
                        qrole, qrole
                    )
                )
                # Restore PostgreSQL built-in PUBLIC defaults on FUNCTIONS and TYPES so PG drops the custom pg_default_acl row
                if objtype == "f":
                    conn.execute(
                        psql.SQL("ALTER DEFAULT PRIVILEGES FOR ROLE {} GRANT EXECUTE ON FUNCTIONS TO PUBLIC").format(qrole)
                    )
                elif objtype == "T":
                    conn.execute(
                        psql.SQL("ALTER DEFAULT PRIVILEGES FOR ROLE {} GRANT USAGE ON TYPES TO PUBLIC").format(qrole)
                    )

        # 4. Re-verify exact match against genesis fingerprint!
        after_fp = read_role_fingerprint(conn, slot.role_name)
        return after_fp == slot.genesis_fp


class VaultLeasePool:
    """Thread-safe exclusive leased-slot pool supporting Public & Stage classes and fail-closed admission."""

    def __init__(
        self,
        cluster: VaultClusterState,
        *,
        max_per_ip_public: int = 8,
    ) -> None:
        self._cluster = cluster
        self._shard_by_db = cluster.shard_by_db
        self._max_per_ip_public = max(1, int(max_per_ip_public))
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._idle_public: deque[VaultSlot] = deque(s for s in cluster.all_slots if s.slot_class == "public")
        self._idle_stage: deque[VaultSlot] = deque(s for s in cluster.all_slots if s.slot_class == "stage")
        self._active_by_slot: dict[int, ActiveLease] = {}
        self._active_by_role_oid: dict[int, ActiveLease] = {}
        self._ip_counts: dict[str, int] = {}
        self._quarantined: dict[int, VaultSlot] = {}
        self._gen_counter = 0
        self._admission_paused = False
        self._total_acquired = 0
        self._total_released = 0
        self._total_healed = 0
        self._total_rehealed_quarantine = 0
        self._total_public_slots = len(self._idle_public)
        self._total_stage_slots = len(self._idle_stage)

    def set_admission_paused(self, paused: bool) -> None:
        with self._lock:
            self._admission_paused = bool(paused)
            if not paused:
                self._cond.notify_all()

    def acquire(
        self,
        *,
        client_ip: str,
        lease_class: str = "public",
        timeout_s: float = 2.0,
    ) -> ActiveLease | None:
        """Acquire an exclusive `(dbname, role)` slot, or return `None` if paused/saturated/rate-limited."""
        if lease_class not in ("public", "stage"):
            raise ValueError(f"invalid lease_class: {lease_class!r}")
        deadline = time.monotonic() + max(0.05, float(timeout_s))
        with self._cond:
            while True:
                if self._admission_paused and lease_class != "stage":
                    return None
                if lease_class == "public":
                    if self._ip_counts.get(client_ip, 0) >= self._max_per_ip_public:
                        return None
                    slot = self._idle_public.popleft() if self._idle_public else None
                else:
                    slot = (
                        self._idle_stage.popleft()
                        if self._idle_stage
                        else (self._idle_public.popleft() if self._idle_public else None)
                    )
                if slot is not None:
                    self._gen_counter += 1
                    lease = ActiveLease(
                        lease_id=secrets.token_urlsafe(12),
                        generation=self._gen_counter,
                        slot=slot,
                        client_ip=client_ip,
                        lease_class=lease_class,
                        acquired_at=time.monotonic(),
                    )
                    self._active_by_slot[slot.slot_id] = lease
                    self._active_by_role_oid[slot.role_oid] = lease
                    if lease_class == "public":
                        self._ip_counts[client_ip] = self._ip_counts.get(client_ip, 0) + 1
                    self._total_acquired += 1
                    return lease
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return None
                self._cond.wait(timeout=min(rem, 0.05))

    def bind_backend_pid(self, lease: ActiveLease, pid: int) -> None:
        with self._lock:
            if not lease.released and self._active_by_slot.get(lease.slot.slot_id) is lease:
                lease.backend_pid = int(pid)

    def release(self, lease: ActiveLease) -> bool:
        """Release a lease, heal & verify its role fingerprint, and return to idle (or quarantine on drift)."""
        with self._lock:
            if lease.released:
                return True
            lease.released = True
            if self._active_by_slot.get(lease.slot.slot_id) is lease:
                self._active_by_slot.pop(lease.slot.slot_id, None)
            if self._active_by_role_oid.get(lease.slot.role_oid) is lease:
                self._active_by_role_oid.pop(lease.slot.role_oid, None)
            if lease.lease_class == "public":
                cur_ip = self._ip_counts.get(lease.client_ip, 0)
                if cur_ip <= 1:
                    self._ip_counts.pop(lease.client_ip, None)
                else:
                    self._ip_counts[lease.client_ip] = cur_ip - 1
            self._total_released += 1

        # Heal & verify outside the pool lock so concurrent acquires never stall!
        shard = self._shard_by_db[lease.slot.dbname]
        healthy = False
        try:
            healthy = heal_and_verify_slot(shard.admin_dsn, lease.slot)
        except Exception:
            healthy = False

        with self._cond:
            if healthy:
                self._total_healed += 1
                if lease.slot.slot_class == "stage":
                    self._idle_stage.append(lease.slot)
                else:
                    self._idle_public.append(lease.slot)
            else:
                self._quarantined[lease.slot.slot_id] = lease.slot
            self._cond.notify_all()
        return healthy

    def reheal_quarantined(self) -> int:
        """Attempt to re-heal quarantined slots and return recovered slots to idle."""
        with self._lock:
            if not self._quarantined:
                return 0
            candidates = list(self._quarantined.values())
        recovered = 0
        for slot in candidates:
            shard = self._shard_by_db[slot.dbname]
            healthy = False
            try:
                healthy = heal_and_verify_slot(shard.admin_dsn, slot)
            except Exception:
                healthy = False
            if healthy:
                with self._cond:
                    if self._quarantined.pop(slot.slot_id, None) is not None:
                        if slot.slot_class == "stage":
                            self._idle_stage.append(slot)
                        else:
                            self._idle_public.append(slot)
                        self._total_rehealed_quarantine += 1
                        recovered += 1
                        self._cond.notify_all()
        return recovered

    def active_role_oids(self) -> set[int]:
        with self._lock:
            return set(self._active_by_role_oid.keys())

    def active_bindings(self) -> dict[int, tuple[str, int | None, str, float]]:
        """Return `{role_oid: (expected_dbname, bound_backend_pid_or_None, lease_class, acquired_mono)}`."""
        with self._lock:
            return {
                role_oid: (lease.slot.dbname, lease.backend_pid, lease.lease_class, lease.acquired_at)
                for role_oid, lease in self._active_by_role_oid.items()
            }

    def stage_role_oids(self) -> set[int]:
        with self._lock:
            return {
                lease.slot.role_oid
                for lease in self._active_by_role_oid.values()
                if lease.lease_class == "stage"
            }

    def stats(self) -> dict[str, Any]:
        with self._lock:
            active_public = sum(1 for le in self._active_by_slot.values() if le.lease_class == "public")
            active_stage = sum(1 for le in self._active_by_slot.values() if le.lease_class == "stage")
            return {
                "total_slots": len(self._cluster.all_slots),
                "total_public": self._total_public_slots,
                "total_stage": self._total_stage_slots,
                "idle_public": len(self._idle_public),
                "idle_stage": len(self._idle_stage),
                "active": len(self._active_by_slot),
                "active_public": active_public,
                "active_stage": active_stage,
                "quarantined": len(self._quarantined),
                "admission_paused": self._admission_paused,
                "total_acquired": self._total_acquired,
                "total_released": self._total_released,
                "total_healed": self._total_healed,
                "total_rehealed_quarantine": self._total_rehealed_quarantine,
            }

"""Isolated Single-Cluster Mutant Roulette engine (P1–P6 live fault injection, zero vault credentials)."""
from __future__ import annotations

import os
import secrets
import threading
import time
from pathlib import Path
from typing import Any

import psycopg

from pgcage.spec import CageSpec, parse_spec_dict
from pgcage.verifier import (
    PHANTOM_MUTANT_CATALOG,
    LogicalVerifyCluster,
    _drop_verify_db,
    _run_phantom_verification_in_db,
    logical_verify_cluster,
)

MAX_ROULETTE_QUEUE = 4
MAX_ROULETTE_PER_IP_HOUR = 10


def _build_roulette_spec() -> CageSpec:
    """Self-contained multi-tenant phantom spec exercising ALL 6 real mutants (P1–P6)."""
    return parse_spec_dict({
        "spec": 1,
        "cage": {"role_prefix": "vrlt", "tenancy": "column", "tenant_type": "text"},
        "phantom": {
            "enabled": True,
            "topology": "self_hosted",
            "logins": {
                "agent_a": {"actor": "agent:roulette", "tenants": ["acme"], "tables": ["accounts"]},
            },
            "tables": {
                "accounts": {
                    "schema": "app",
                    "table": "accounts",
                    "owner": "app_owner",
                    "pk": ["id"],
                    "tenant_column": "tenant_id",
                    "allow_ops": ["insert", "update", "delete"],
                },
            },
        },
    })


def _cleanup_failed_verify_db(cluster: LogicalVerifyCluster, dbname: str, spec: CageSpec) -> None:
    """Drop any leftover replication slots for `dbname` before dropping the scratch verification DB."""
    try:
        with psycopg.connect(cluster.dsn("postgres"), autocommit=True, connect_timeout=3) as c:
            slots = c.execute(
                "SELECT slot_name FROM pg_catalog.pg_replication_slots WHERE database = %s",
                (dbname,),
            ).fetchall()
            for (sname,) in slots:
                try:
                    c.execute("SELECT pg_catalog.pg_drop_replication_slot(%s)", (str(sname),))
                except psycopg.Error:
                    pass
    except Exception:
        pass
    try:
        _drop_verify_db(cluster, dbname, spec)
    except Exception:
        pass


class MutantRouletteEngine:
    """Pre-booted isolated scratch PG cluster running serialized live P1–P6 mutant kills (zero fork-bombs)."""

    def __init__(
        self,
        *,
        vault_port: int | None = None,
        vault_data_dir: Path | str | None = None,
        enabled: bool = True,
        require_certified: bool = False,
    ) -> None:
        self._vault_port = vault_port
        self._vault_data_dir = os.path.realpath(str(vault_data_dir)) if vault_data_dir is not None else None
        self._enabled = enabled
        self._require_certified = bool(require_certified)
        self._spec = _build_roulette_spec()
        self._cm: Any = None
        self._cluster: LogicalVerifyCluster | None = None
        self._exec_lock = threading.Lock()
        self._meta_lock = threading.Lock()
        self._stopping = False
        self._queued = 0
        self._spin_seq = 0
        self._ip_window: dict[str, list[float]] = {}
        self._last_ip_prune = time.monotonic()
        self._cached_results: dict[str, dict[str, Any]] = {}
        self._boot_certified_at: str | None = None
        self._boot_cert_summary: dict[str, Any] | None = None

    @property
    def catalog(self) -> list[dict[str, str]]:
        return [
            {
                "id": m_id,
                "description": desc,
                "expected_killer": exp,
            }
            for m_id, desc, exp, _fn in PHANTOM_MUTANT_CATALOG
        ]

    def start(self, *, run_boot_cert: bool = False) -> None:
        if not self._enabled:
            return
        with self._exec_lock:
            if self._cluster is not None:
                return
            self._stopping = False
            cm = logical_verify_cluster()
            cluster = cm.__enter__()
            try:
                if self._vault_port is not None and cluster.port == self._vault_port:
                    raise RuntimeError("Mutant Roulette cluster collided with vault port")
                scratch_dd = os.path.realpath(str(cluster.data_dir))
                if self._vault_data_dir is not None and scratch_dd == self._vault_data_dir:
                    raise RuntimeError("Mutant Roulette cluster collided with vault data_dir")
                self._cm = cm
                self._cluster = cluster
            except BaseException:
                cm.__exit__(None, None, None)
                raise

        if run_boot_cert:
            try:
                self._run_boot_certification()
            except BaseException:
                self.stop()
                raise

    def _run_boot_certification(self) -> None:
        """Run clean unmutated baseline + ALL P1–P6 mutants; fail startup if baseline fails or any mutant survives."""
        with self._exec_lock:
            cluster = self._cluster
            if cluster is None or self._stopping:
                raise RuntimeError("Mutant Roulette cluster unavailable for boot certification")
            # 1. Clean unmutated baseline must pass with passed=True, 0 WAL violations, 0 probe failures, 0 check fails!
            base_db = "vrlt_boot_baseline"
            try:
                base_res = _run_phantom_verification_in_db(cluster, base_db, self._spec, seed=7)
            except Exception:
                _cleanup_failed_verify_db(cluster, base_db, self._spec)
                raise
            base_fail = (
                base_res.get("passed") is not True
                or bool(base_res.get("wal_violations"))
                or bool(base_res.get("probe_failures"))
                or bool((base_res.get("final_check") or {}).get("fail_findings"))
            )
            if base_fail:
                raise RuntimeError(f"Mutant Roulette clean baseline failed: {base_res}")

        # 2. All P1–P6 mutants must be KILLED!
        killed_mutants: list[str] = []
        for m_id, _desc, _exp, _fn in PHANTOM_MUTANT_CATALOG:
            res = self.spin(mutant_id=m_id, client_ip="127.0.0.1", bypass_rate_limit=True, _boot_cert_call=True)
            if res.get("status") != "KILLED":
                raise RuntimeError(f"Mutant Roulette boot certification failed: {m_id} SURVIVED ({res})")
            killed_mutants.append(m_id)

        with self._meta_lock:
            self._boot_certified_at = time.strftime("%H:%M:%S UTC", time.gmtime())
            self._boot_cert_summary = {
                "baseline_passed": True,
                "mutants_killed": killed_mutants,
                "total_mutants": len(PHANTOM_MUTANT_CATALOG),
                "certified_at": self._boot_certified_at,
            }

    def stop(self) -> None:
        with self._meta_lock:
            self._stopping = True
            self._boot_certified_at = None
            self._boot_cert_summary = None
        with self._exec_lock:
            if self._cm is not None:
                try:
                    self._cm.__exit__(None, None, None)
                finally:
                    self._cm = None
                    self._cluster = None

    def status(self) -> dict[str, Any]:
        with self._meta_lock:
            return {
                "enabled": self._enabled and self._cluster is not None and not self._stopping,
                "queued": self._queued,
                "catalog": self.catalog,
                "boot_certified_at": self._boot_certified_at,
                "boot_cert": dict(self._boot_cert_summary) if self._boot_cert_summary else None,
                "cached_mutants": sorted(self._cached_results.keys()),
            }

    def spin(
        self,
        *,
        mutant_id: str | None = None,
        client_ip: str = "127.0.0.1",
        bypass_rate_limit: bool = False,
        _boot_cert_call: bool = False,
    ) -> dict[str, Any]:
        """Inject a real structural mutant into a fresh isolated scratch DB and prove pgcage kills it live."""
        by_id = {m[0]: m for m in PHANTOM_MUTANT_CATALOG}
        if mutant_id is None or mutant_id == "random":
            chosen = secrets.choice(PHANTOM_MUTANT_CATALOG)
        else:
            if mutant_id not in by_id:
                raise ValueError(f"unknown mutant_id {mutant_id!r}; valid: {sorted(by_id)}")
            chosen = by_id[mutant_id]
        m_id, desc, expected_killer, mut_fn = chosen

        now = time.monotonic()
        with self._meta_lock:
            if not self._enabled or self._cluster is None or self._stopping:
                raise RuntimeError("Mutant Roulette sandbox is not started")
            if self._require_certified and not _boot_cert_call and self._boot_certified_at is None:
                raise RuntimeError("Mutant Roulette sandbox has not passed boot certification")
            # Prune expired IP windows and hard-cap key count to keep memory bounded
            if now - self._last_ip_prune > 300.0 or len(self._ip_window) >= 4096:
                for ip in list(self._ip_window.keys()):
                    kept = [t for t in self._ip_window[ip] if now - t < 3600.0]
                    if kept:
                        self._ip_window[ip] = kept
                    else:
                        self._ip_window.pop(ip, None)
                while len(self._ip_window) >= 3584:
                    self._ip_window.pop(next(iter(self._ip_window)), None)
                self._last_ip_prune = now

            # Check queue fullness BEFORE consuming caller's hourly IP quota!
            if self._queued >= MAX_ROULETTE_QUEUE:
                cached = self._cached_results.get(m_id)
                if cached is not None:
                    return {**cached, "source": "cached_queue_full"}
                raise RuntimeError("Mutant Roulette queue full; retry in a few seconds")

            if not bypass_rate_limit:
                hist = [t for t in self._ip_window.get(client_ip, []) if now - t < 3600.0]
                if len(hist) >= MAX_ROULETTE_PER_IP_HOUR:
                    self._ip_window[client_ip] = hist
                    cached = self._cached_results.get(m_id)
                    if cached is not None:
                        return {**cached, "source": "cached_rate_limited"}
                    raise RuntimeError("Mutant Roulette per-IP hourly limit reached; try again later")
                hist.append(now)
                self._ip_window[client_ip] = hist

            self._queued += 1

        try:
            with self._exec_lock:
                cluster = self._cluster
                if cluster is None or self._stopping:
                    raise RuntimeError("Mutant Roulette sandbox is stopping")
                self._spin_seq += 1
                dbname = f"vrlt_spin_{self._spin_seq}"
                t0 = time.perf_counter()
                try:
                    m_res = _run_phantom_verification_in_db(
                        cluster,
                        dbname,
                        self._spec,
                        seed=100 + self._spin_seq,
                        sql_mutator=(m_id, mut_fn),
                    )
                except Exception:
                    _cleanup_failed_verify_db(cluster, dbname, self._spec)
                    raise
                wal_ids = [v["invariant_id"] for v in m_res["wal_violations"]]
                probe_ids = [p["probe"] for p in m_res["probe_failures"]]
                check_ids = (m_res["final_check"] or {}).get("fail_findings", [])
                all_killers = wal_ids + probe_ids + check_ids
                matched = expected_killer in all_killers
                if m_id == "P3_UNENFORCE_UNDO_FK":
                    matched = matched and "LEDGER_CONSTRAINT_NOT_ENFORCED" in check_ids
                result = {
                    "ok": True,
                    "source": "live",
                    "mutant_id": m_id,
                    "description": desc,
                    "expected_killer": expected_killer,
                    "status": "KILLED" if matched else "SURVIVED",
                    "killed_by": all_killers,
                    "wal_violations": wal_ids,
                    "probe_failures": probe_ids,
                    "check_findings": check_ids,
                    "commits_checked": int(m_res["commits_checked"]),
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                    "certified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                }
                with self._meta_lock:
                    self._cached_results[m_id] = dict(result)
                return result
        finally:
            with self._meta_lock:
                self._queued = max(0, self._queued - 1)

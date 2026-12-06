"""Moonshot Stage 3 · Spike 2 — hierarchical attenuated delegation trees (`delegate_v1`), live on PG 18.7.

Binary gates:
  G2.1  zero regression when `[delegation]` is omitted / disabled (byte-identical compile vs v0.6.0)
  G2.2  monotone attenuation attack table + poisoned-ticket exact-intent pinning
  G2.3  96-thread oversubscribed 3-level tree conservation + `pg_ctl -m immediate` crash, WAL oracle at EVERY commit
  G2.4  atomic subtree guillotine (revoke by grant_sha256, one transaction) + list_delegations_v1 hygiene
  G2.5  pg_dump backup hygiene (zero plaintext tokens) + 3/3 delegation mutants KILLED by the WAL oracle
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import subprocess
import threading
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

import psycopg
import pytest
from psycopg import sql as psql

from pgcage.compiler import compile_spec
from pgcage.delegation import DELEGATION_MUTANTS, DelegationOracle, args_sha256_hex, canonical_args_json, delegate
from pgcage.installer import LoginPasswords, install_v5
from pgcage.roles import V5RoleRegistry
from pgcage.schema_ir import schema_ir_digest
from pgcage.spec import load_preset, parse_spec_dict
from pgcage.tokens import new_token, token_sha256
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7
from pgcage.verifier import LogicalVerifyCluster, logical_verify_cluster

pytestmark = pytest.mark.needs_pg

FIXTURE = Path(__file__).parent / "fixtures" / "delegation_refunds.toml"
REPORT_JSON = os.environ.get("PGCAGE_S3_SPIKE2_REPORT")  # optional: dump empirical evidence for the proof report
EVIDENCE: dict[str, Any] = {}

# W2 baseline golden compile digests (with delegation disabled/omitted; regenerated for the W2 core
# hardening SQL: coord_lock epoch fence, definer guards, agent_api._row_, Day-90 indexes; W5: revocation cascade,
# proconfig pins, live-binding index; W7: journal owner-code hygiene, revoked-grant sweep, list cursor framing;
# W8: journal outbound FK, 1100-byte subject_key frame, sweeper reconcile arm, external owner-grant check;
# W9: receipt durability trigger, projector trigger-context refusal, PUBLIC-aware external owner-grant check;
# W16: install-time RLS SELECT policy check, completion-time requires_projection in EXECUTED events and
# v_ledger_invariants, 1-D p_scopes guard and starts_with('approve_all:') in the issuer mints).
GOLDEN_V060 = {
    "external_actions:cr": ("fed74b529e5600bd305f64f6c4b03668fe69d627c0069433a369f83e6ec54f9e",
                            "e74806c0ba7d152e16658b7a1be3284966030e23d527c9f3121758e013f4cfb0",
                            "ba45daced4a81abb16a4762e3e4b4f509e962061e1658aae9d64b79bf517654f",
                            "90f11d80c1ad612c407a0cf359e68a97cdc34b5a43a3458bd1c94443d8a4e79c"),
    "external_actions:ext": ("fed74b529e5600bd305f64f6c4b03668fe69d627c0069433a369f83e6ec54f9e",
                             "778bdcd07258afebfc603514553a24a468377c6074d8d6cbdcd2e3716dd264a4",
                             "ba45daced4a81abb16a4762e3e4b4f509e962061e1658aae9d64b79bf517654f",
                             "90f11d80c1ad612c407a0cf359e68a97cdc34b5a43a3458bd1c94443d8a4e79c"),
    "orders_refunds:cr": ("325a9972a855296267011dfec2a790a7fcd578ae0a465a8ff46e1f83b29fa356",
                          "973ddc347955dc87c5a491329a50603a24add60264611e5c6386750d0e1aff6c",
                          "2b6654ea97c42e7b182921c15123bfc3895243ae1b91cf79d4eb2728c59a00b9",
                          "c145368c4a10fc04907e1956fed93a6dfc7346c07e82be77b53f317b021a1ecf"),
    "orders_refunds:ext": ("325a9972a855296267011dfec2a790a7fcd578ae0a465a8ff46e1f83b29fa356",
                           "3078eb3f85782eb1a3fc9b130583436cba2ff2c1b5dd4dc504aeb87591074c31",
                           "2b6654ea97c42e7b182921c15123bfc3895243ae1b91cf79d4eb2728c59a00b9",
                           "c145368c4a10fc04907e1956fed93a6dfc7346c07e82be77b53f317b021a1ecf"),
    "saas_support:cr": ("05bd9609bdc4b3be84963582265b686147da9bbd847d1fdca6fba634a4e0007c",
                        "9feeabcd83103c130098954cabcfb3c32547fc159b08e5d9589c51e26c2983ec",
                        "7f9544abcdccc0a4d50db4d052d7c85e1a71f1e23ede45fe71480e034e1ac71a",
                        "70fe77fcb10db212e7d6ea7d2d9b929282da37675e668a0f5979b7df00e426ac"),
    "saas_support:ext": ("05bd9609bdc4b3be84963582265b686147da9bbd847d1fdca6fba634a4e0007c",
                         "570d12300b405d1d3e94a5e48ecacdcbeaa1a69123031143aea0504b063bce47",
                         "7f9544abcdccc0a4d50db4d052d7c85e1a71f1e23ede45fe71480e034e1ac71a",
                         "70fe77fcb10db212e7d6ea7d2d9b929282da37675e668a0f5979b7df00e426ac"),
}


def _fixture_spec(prefix: str = "dlg", *, max_children: int | None = None):
    raw = tomllib.loads(FIXTURE.read_text(encoding="utf-8"))
    raw["cage"]["role_prefix"] = prefix
    if max_children is not None:
        raw["delegation"]["max_children_per_grant"] = max_children
    return parse_spec_dict(raw)


def _req(customer: str, amount: int, reason: str | None = None) -> str:
    args: dict[str, Any] = {"customer": customer, "amount_cents": amount}
    if reason is not None:
        args["reason"] = reason
    return json.dumps({"args": args})


def _err(fn: Callable[[], Any]) -> tuple[str, str]:
    try:
        fn()
    except psycopg.Error as exc:
        return exc.sqlstate or "?", exc.diag.message_primary or ""
    return "OK", ""


# ---------------------------------------------------------------------------
# Live harness: one logical-decoding PG 18.7 cluster per module, one database + role prefix per run
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def cluster() -> Iterator[LogicalVerifyCluster]:
    with logical_verify_cluster(os.environ.get("PGCAGE_PG_BIN")) as cl:
        with psycopg.connect(cl.dsn(dbname="postgres"), autocommit=True) as c:
            c.execute("ALTER SYSTEM SET max_connections = 240")
            c.execute("ALTER SYSTEM SET max_replication_slots = 16")
        cl.crash_and_recover()  # fresh, empty cluster: restart to apply max_connections
        yield cl


@dataclass
class Cage:
    cl: LogicalVerifyCluster
    spec: Any
    db: str
    pw: LoginPasswords
    roles: V5RoleRegistry
    slot: str
    oracle: DelegationOracle
    lock: dict[str, Any] | None = None
    comp: Any = None
    tokens: list[str] = field(default_factory=list)

    def dsn(self, role: str | None = None) -> str:
        if role is None:
            return self.cl.dsn(dbname=self.db)
        return self.cl.dsn(role, getattr(self.pw, role[len(self.roles.prefix) + 1:]), self.db)

    def ex(self) -> psycopg.Connection:
        return psycopg.connect(self.dsn(self.roles.exec), autocommit=True)

    def su(self, q: str, params: tuple = ()) -> list[tuple]:
        with psycopg.connect(self.dsn(), autocommit=True) as c:
            cur = c.execute(q, params)
            return cur.fetchall() if cur.description is not None else []

    def drain(self) -> None:
        with psycopg.connect(self.dsn(), autocommit=True) as c:
            rows = c.execute("SELECT lsn::text, xid::text, data FROM pg_logical_slot_get_changes(%s, NULL, NULL)",
                             (self.slot,)).fetchall()
        self.oracle.ingest_wal_changes([(r[0], int(r[1]), r[2]) for r in rows])

    def mint_root(self, actor: str, *, caps: dict[str, int] | None = None, delegable: bool = True,
                  max_depth: int = 3, ttl: int = 600, tenant: str = "t1", obo: str | None = None) -> str:
        tok = new_token()
        with psycopg.connect(self.dsn(self.roles.agent_issuer), autocommit=True) as ic:
            ic.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, %s, %s, ARRAY['verb:refund'], %s, %s::jsonb, %s, 'root', %s, %s)",
                (token_sha256(tok), tenant, actor, ttl, json.dumps(caps) if caps else None, obo, delegable,
                 max_depth if delegable else 0),
            )
        self.tokens.append(tok)
        return tok

    def child(self, parent: str, **caveats: Any) -> tuple[str, dict[str, Any]]:
        with self.ex() as c:
            tok, reply = delegate(c, parent, caveats)
        self.tokens.append(tok)
        return tok, reply

    def submit(self, tok: str, op: str, req: str, conn: psycopg.Connection | None = None) -> dict[str, Any]:
        if conn is not None:
            return conn.execute("SELECT pgcage_api.submit_v1(%s, 'refund', %s, %s::jsonb)", (tok, op, req)).fetchone()[0]
        with self.ex() as c:
            return c.execute("SELECT pgcage_api.submit_v1(%s, 'refund', %s, %s::jsonb)", (tok, op, req)).fetchone()[0]


def _install(cl: LogicalVerifyCluster, prefix: str, *, mutator: Callable[[str], str] | None = None,
             max_children: int | None = None) -> Cage:
    spec = _fixture_spec(prefix, max_children=max_children)
    db = f"db_{prefix}"
    with psycopg.connect(cl.dsn(dbname="postgres"), autocommit=True) as c:
        c.execute(psql.SQL("CREATE DATABASE {}").format(psql.Identifier(db)))
    comp = compile_spec(spec)
    if mutator is not None:
        mutated = mutator(comp.full_install_sql)
        assert mutated != comp.full_install_sql
        object.__setattr__(comp, "full_install_sql", mutated)
    pw = LoginPasswords.generate()
    install_v5(cl.dsn(dbname=db), comp, passwords=pw)
    roles = comp.roles
    cage = Cage(cl=cl, spec=spec, db=db, pw=pw, roles=roles, slot=f"slot_{prefix}", oracle=DelegationOracle(spec), comp=comp)
    cage.su(psql.SQL("ALTER ROLE {} CONNECTION LIMIT 120").format(psql.Identifier(roles.exec)).as_string(None))
    if mutator is None:
        cage.lock = capture_manifest_v7(cage.dsn(roles.auditor), spec)
        chk = check_manifest_v7(cage.dsn(roles.auditor), cage.lock, spec=spec)
        assert chk.exit_code == 0, [f for f in chk.findings if f.severity == "FAIL"]
    with psycopg.connect(cage.dsn(), autocommit=True) as c:
        for t in ("pgcage.grants", "pgcage.actions", "pgcage.action_events", "pgcage.projection_receipts",
                  "pgcage.tenant_limits", "pgcage.grant_lineage"):
            c.execute(f"ALTER TABLE {t} REPLICA IDENTITY FULL")
        c.execute("SELECT pg_create_logical_replication_slot(%s, 'test_decoding')", (cage.slot,))
    return cage


def _teardown(cage: Cage) -> None:
    with psycopg.connect(cage.cl.dsn(dbname="postgres"), autocommit=True) as c:
        c.execute("SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = %s", (cage.slot,))
        c.execute(psql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(psql.Identifier(cage.db)))
        for r in sorted(cage.roles.all):
            c.execute(psql.SQL("DROP ROLE IF EXISTS {}").format(psql.Identifier(r)))


def _final_check(cage: Cage) -> int:
    assert cage.lock is not None
    chk = check_manifest_v7(cage.dsn(cage.roles.auditor), cage.lock, spec=cage.spec)
    assert chk.exit_code == 0, [f for f in chk.findings if f.severity == "FAIL"]
    return chk.exit_code


# ---------------------------------------------------------------------------
# Reusable workloads (shared by baseline gates AND mutant runs; they never assert, they report)
# ---------------------------------------------------------------------------

def wl_tree(cage: Cage, *, branches: int = 8, root_cap: int = 10_000, child_cap: int = 3_000,
            gc_cap: int = 2_000) -> dict[str, Any]:
    root = cage.mint_root("orch", caps={"money": root_cap}, max_depth=3)
    tree: dict[str, Any] = {"root": root, "children": [], "grandchildren": [], "caps": {}}
    tree["caps"][token_sha256(root).hex()] = ("root", root_cap)
    for i in range(branches):
        c, _ = cage.child(root, pool_caps={"money": child_cap}, delegable=True, label=f"child-{i}")
        tree["children"].append(c)
        tree["caps"][token_sha256(c).hex()] = ("intermediate", child_cap)
        for j in range(2):
            g, _ = cage.child(c, pool_caps={"money": gc_cap}, label=f"gc-{i}-{j}")
            tree["grandchildren"].append(g)
            tree["caps"][token_sha256(g).hex()] = ("leaf", gc_cap)
    return tree


def wl_race(cage: Cage, tree: dict[str, Any], *, n: int = 96, seed: int = 7, crash_after: int | None = None,
            targets: list[str] | None = None) -> dict[str, Any]:
    """`n` concurrent submits (default: across every branch); optional real postmaster crash mid-flight."""
    rng = random.Random(seed)
    plan = []
    for k in range(n):
        if targets is not None:
            tok = targets[k % len(targets)]
        else:
            br = (k // 12) % len(tree["children"])
            pick = k % 3
            tok = tree["children"][br] if pick == 0 else tree["grandchildren"][2 * br + pick - 1]
        plan.append((tok, f"race_{seed}_{k:04d}", rng.randint(400, 900)))
    outcomes: dict[int, str] = {}
    lock = threading.Lock()
    done_ev = threading.Event()
    barrier = threading.Barrier(n + (1 if crash_after is not None else 0))
    crash_ms: list[float] = []

    def run(k: int) -> None:
        tok, op, amt = plan[k]
        try:
            conn = cage.ex()
        except psycopg.Error:
            barrier.wait()
            with lock:
                outcomes[k] = "interrupted"
            return
        try:
            barrier.wait()
            try:
                cage.submit(tok, op, _req("cust-race", amt), conn)
                res = "admitted"
            except psycopg.OperationalError:
                res = "interrupted"
            except psycopg.Error as exc:
                res = "interrupted" if exc.sqlstate in (None, "57P01", "57P02", "57P03", "08006", "08003") else \
                    f"blocked:{exc.sqlstate}:{exc.diag.message_primary}"
        finally:
            try:
                conn.close()
            except Exception:
                pass
        with lock:
            outcomes[k] = res
            if crash_after is not None and len(outcomes) >= crash_after:
                done_ev.set()

    def crasher() -> None:
        barrier.wait()
        done_ev.wait(timeout=60)
        crash_ms.append(cage.cl.crash_and_recover())

    threads = [threading.Thread(target=run, args=(k,)) for k in range(n)]
    if crash_after is not None:
        threads.append(threading.Thread(target=crasher))
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=180)
    first_wave = dict(outcomes)
    redriven: dict[int, str] = {}
    interrupted = sorted(k for k, v in first_wave.items() if v == "interrupted")
    if interrupted:
        # Re-drive interrupted submits with the SAME operation_id (idempotency => no double admission).
        def rerun(k: int) -> None:
            tok, op, amt = plan[k]
            try:
                r = cage.submit(tok, op, _req("cust-race", amt))
                res = "replay" if r.get("status") == "REPLAY" else "admitted"
            except psycopg.Error as exc:
                res = f"blocked:{exc.sqlstate}:{exc.diag.message_primary}"
            with lock:
                redriven[k] = res
        rts = [threading.Thread(target=rerun, args=(k,)) for k in interrupted]
        for t in rts:
            t.start()
        for t in rts:
            t.join(timeout=120)
    final = {k: redriven.get(k, v) for k, v in first_wave.items()}
    summary: dict[str, int] = {}
    for v in final.values():
        key = "blocked:SUBTREE_CAP" if "SUBTREE_CAP" in v else v
        summary[key] = summary.get(key, 0) + 1
    return {"n": n, "first_wave": first_wave, "redriven": redriven, "final": final, "summary": summary,
            "interrupted_first_wave": len(interrupted), "crash_recovery_ms": crash_ms[0] if crash_ms else None,
            "plan": plan}


def db_subtree_usage(cage: Cage) -> list[dict[str, Any]]:
    rows = cage.su(
        """
        SELECT pg_catalog.encode(g.token_sha256, 'hex'), g.delegation_depth, (g.pool_caps ->> 'money')::bigint,
               (SELECT COALESCE(sum(x.amount), 0)
                  FROM pgcage.grant_lineage d JOIN pgcage.actions x ON x.grant_sha256 = d.descendant_sha256
                 WHERE d.ancestor_sha256 = g.token_sha256 AND x.pool = 'money'
                   AND x.status IN ('AWAITING_APPROVAL','APPROVED','CLAIMED','RECONCILE_REQUIRED','EXECUTED')
                   AND NOT (x.status IN ('AWAITING_APPROVAL','APPROVED') AND x.attempts = 0
                            AND x.expires_at <= pg_catalog.clock_timestamp()))::bigint,
               (SELECT count(*) FROM pgcage.grants c WHERE c.parent_grant_sha256 = g.token_sha256)
          FROM pgcage.grants g WHERE g.pool_caps ? 'money' ORDER BY 2, 1
        """
    )
    return [{"grant": r[0], "depth": r[1], "cap": r[2], "used": r[3], "children": r[4]} for r in rows]


def wl_guillotine(cage: Cage) -> dict[str, Any]:
    """3-level tree; revoke mid-tree parent A by grant_sha256 using ONLY the root token."""
    out: dict[str, Any] = {}
    root = cage.mint_root("orch-g", caps={"money": 5_000_000}, max_depth=4)
    a, _ = cage.child(root, delegable=True, label="A")
    b, _ = cage.child(root, delegable=True, label="B")
    a1, _ = cage.child(a, delegable=True, label="A1")
    a2, _ = cage.child(a, label="A2")
    a1a, _ = cage.child(a1, label="A1a")
    toks = {"root": root, "A": a, "B": b, "A1": a1, "A2": a2, "A1a": a1a}
    out["tokens"] = toks
    # In-flight (CLAIMED) action under A2 must NOT be cancelled (uncertain dispatch stays for reconcile).
    r_claim = cage.submit(a2, "g_a2_claimed", _req("cust-g", 300))
    with psycopg.connect(cage.dsn(cage.roles.worker), autocommit=True) as wc:
        claimed = wc.execute("SELECT pgcage_api.claim_v1('refund', 30)").fetchone()[0]
    out["claimed_uid"] = str(r_claim["action_uid"])
    out["claimed_by_worker"] = claimed
    pend = {
        "A_await": cage.submit(a, "g_a_await", _req("cust-g", 150_000)),
        "A1_await": cage.submit(a1, "g_a1_await", _req("cust-g", 160_000)),
        "A1a_approved": cage.submit(a1a, "g_a1a_appr", _req("cust-g", 200)),
        "A2_approved": cage.submit(a2, "g_a2_appr", _req("cust-g", 250)),
        "B_await": cage.submit(b, "g_b_await", _req("cust-g", 170_000)),
        "B_approved": cage.submit(b, "g_b_appr", _req("cust-g", 100)),
    }
    out["pending"] = {k: {"uid": str(v["action_uid"]), "status": v["status"]} for k, v in pend.items()}
    with cage.ex() as c:
        out["revoke_reply"] = c.execute("SELECT pgcage_api.revoke_subtree_v1(%s, %s)", (root, token_sha256(a))).fetchone()[0]
        out["outsider_revoke"] = _err(lambda: c.execute("SELECT pgcage_api.revoke_subtree_v1(%s, %s)", (b, token_sha256(a1))))
        out["listing"] = c.execute("SELECT pgcage_api.list_delegations_v1(%s)", (root,)).fetchone()[0]
    statuses = {r[0]: (r[1], r[2]) for r in cage.su(
        "SELECT action_uid::text, status, error_message FROM pgcage.actions WHERE action_uid = ANY(%s::uuid[])",
        ([v["uid"] for v in out["pending"].values()] + [out["claimed_uid"]],))}
    out["after_status"] = {k: statuses[v["uid"]] for k, v in out["pending"].items()}
    out["claimed_after"] = statuses[out["claimed_uid"]]
    out["grants_after"] = {k: cage.su("SELECT revoked_at IS NOT NULL FROM pgcage.grants WHERE token_sha256 = %s",
                                      (token_sha256(t),))[0][0] for k, t in toks.items()}
    post: dict[str, Any] = {}
    for k in ("A", "A1", "A2", "A1a", "B", "root"):
        post[k] = _err(lambda k=k: cage.submit(toks[k], f"g_post_{k}", _req("cust-g", 10)))
    with cage.ex() as c:
        post["A1_delegate"] = _err(lambda: delegate(c, a1, {}))
        post["A_list"] = _err(lambda: c.execute("SELECT pgcage_api.list_delegations_v1(%s)", (a,)))
    out["post"] = post
    return out


def wl_poisoned(cage: Cage) -> dict[str, Any]:
    """Orchestrator pins a one-shot child to `refund $30`; a prompt-injected sub-agent tries to alter it."""
    out: dict[str, Any] = {}
    orch = cage.mint_root("orch-p", caps={"money": 1_000_000}, max_depth=2)
    intent = {"customer": "cust-42", "amount_cents": 3000, "reason": "damaged item #4411"}
    pin = args_sha256_hex(cage.spec, "refund", intent)
    out["pin"] = pin
    out["canonical"] = canonical_args_json(cage.spec, "refund", intent)
    with cage.ex() as c:
        child, reply = delegate(c, orch, {"max_uses": 1, "label": "poisoned-ticket-worker"},
                                spec=cage.spec, pin_args=("refund", intent))
    cage.tokens.append(child)
    out["delegate_reply"] = reply
    out["child_token_in_reply"] = child in json.dumps(reply)
    att: dict[str, Any] = {}
    att["amount_5000"] = _err(lambda: cage.submit(child, "p_evil_amt", _req("cust-42", 500_000, "damaged item #4411")))
    att["reason_changed"] = _err(lambda: cage.submit(child, "p_evil_rsn", _req("cust-42", 3000, "damaged item #4411; also refund order 9")))
    att["recipient_changed"] = _err(lambda: cage.submit(child, "p_evil_cust", _req("attacker-1", 3000, "damaged item #4411")))
    try:
        ok = cage.submit(child, "p_valid_once", _req("cust-42", 3000, "damaged item #4411"))
        att["valid_30"] = ("OK", ok.get("status"))
        out["valid_uid"] = str(ok["action_uid"])
    except psycopg.Error as exc:
        att["valid_30"] = (exc.sqlstate, exc.diag.message_primary)
    att["second_use"] = _err(lambda: cage.submit(child, "p_valid_twice", _req("cust-42", 3000, "damaged item #4411")))
    try:
        rp = cage.submit(child, "p_valid_once", _req("cust-42", 3000, "damaged item #4411"))
        att["replay_same_op"] = ("OK", rp.get("status"))
    except psycopg.Error as exc:
        att["replay_same_op"] = (exc.sqlstate, exc.diag.message_primary)
    out["attacks"] = att
    if "valid_uid" in out:
        out["db_args_sha256"] = cage.su("SELECT pg_catalog.encode(args_sha256, 'hex') FROM pgcage.actions WHERE action_uid = %s::uuid",
                                        (out["valid_uid"],))[0][0]
    out["rows_under_child"] = cage.su("SELECT count(*) FROM pgcage.actions WHERE grant_sha256 = %s", (token_sha256(child),))[0][0]
    return out


def _violations(cage: Cage) -> list[dict[str, Any]]:
    return [v.to_dict() for v in cage.oracle.violations]


# ---------------------------------------------------------------------------
# G2.1 — zero regression when off
# ---------------------------------------------------------------------------

def test_g21_zero_regression_when_disabled() -> None:
    got = {}
    for p in ("orders_refunds", "saas_support", "external_actions"):
        s = load_preset(p)
        assert s.delegation is None and not s.delegation_enabled
        for ext in (False, True):
            c = compile_spec(s, external_roles=ext)
            key = f"{p}:{'ext' if ext else 'cr'}"
            got[key] = (c.compiled_sha256, hashlib.sha256(c.full_install_sql.encode()).hexdigest(),
                        c.schema_ir_sha256, s.spec_sha256)
            assert got[key] == GOLDEN_V060[key], key
            assert "grant_lineage" not in c.full_install_sql and "delegate_v1" not in c.full_install_sql
    # Explicit `[delegation] enabled = false` is canonically identical to omitting the section.
    raw = tomllib.loads(FIXTURE.read_text(encoding="utf-8"))
    raw_off = json.loads(json.dumps(raw))
    raw_off["delegation"] = {"enabled": False, "max_depth": 3, "max_children_per_grant": 5}
    raw_none = json.loads(json.dumps(raw))
    del raw_none["delegation"]
    s_off, s_none, s_on = parse_spec_dict(raw_off), parse_spec_dict(raw_none), parse_spec_dict(raw)
    c_off, c_none, c_on = compile_spec(s_off), compile_spec(s_none), compile_spec(s_on)
    assert s_off.spec_sha256 == s_none.spec_sha256 != s_on.spec_sha256
    assert c_off.full_install_sql == c_none.full_install_sql
    assert c_off.compiled_sha256 == c_none.compiled_sha256 != c_on.compiled_sha256
    assert schema_ir_digest(s_off, c_off.roles) == schema_ir_digest(s_none, c_none.roles) != schema_ir_digest(s_on, c_on.roles)
    assert "delegation" not in s_off.to_canonical()
    # Bounds are validated even when off; hard caps enforced.
    for bad in ({"enabled": True, "max_depth": 9}, {"enabled": True, "max_depth": 0},
                {"enabled": True, "max_children_per_grant": 1025}, {"enabled": "yes"}, {"enabled": True, "gin": True}):
        r = json.loads(json.dumps(raw))
        r["delegation"] = bad
        with pytest.raises(Exception):
            parse_spec_dict(r)
    # The 8-arg mint signature + all existing wire signatures remain when disabled (conformance vectors untouched).
    vectors = json.loads((Path(__file__).parents[1] / "conformance" / "vectors.json").read_text(encoding="utf-8"))
    off_meta = compile_spec(load_preset("saas_support")).routine_meta
    assert "pgcage_api.mint_agent_grant_v1(bytea,text,text,text[],integer,jsonb,text,text)" in off_meta
    assert not any("delegat" in k or "subtree" in k for k in off_meta)
    EVIDENCE["G2.1"] = {"presets_byte_identical": sorted(got), "conformance_vector_count": len(vectors.get("vectors", vectors)),
                        "enabled_compiled_sha256": c_on.compiled_sha256}


# ---------------------------------------------------------------------------
# G2.2 — monotone attenuation & poisoned-document pinning
# ---------------------------------------------------------------------------

def test_g22_monotone_attenuation_and_poisoned_ticket(cluster: LogicalVerifyCluster) -> None:
    cage = _install(cluster, "dlga", max_children=64)
    try:
        table: dict[str, tuple[str, str]] = {}
        nondeleg = cage.mint_root("plain-bot", delegable=False)
        root = cage.mint_root("orch", caps={"money": 10_000}, max_depth=8, ttl=300)
        with cage.ex() as c:
            def d(parent: str, cav: dict[str, Any]) -> tuple[str, str]:
                # Raw wire call (bypasses the client-side caveat pre-check: the SERVER must refuse).
                return _err(lambda: c.execute("SELECT pgcage_api.delegate_v1(%s, %s, %s::jsonb)",
                                              (parent, token_sha256(new_token()), json.dumps(cav))))
            table["delegate_from_non_delegable"] = d(nondeleg, {})
            table["widen_scopes_approve"] = d(root, {"scopes": ["verb:refund", "approve:refund"]})
            table["extend_ttl"] = d(root, {"ttl_seconds": 900})
            table["raise_pool_caps"] = d(root, {"pool_caps": {"money": 10_001}})
            table["unknown_caveat_key"] = d(root, {"scopes": ["verb:refund"], "gin_index": True})
            table["forged_actor_caveat"] = d(root, {"actor": "impersonated-agent"})
            table["bad_args_sha256"] = d(root, {"args_sha256": "ZZ"})
            mid, mreply = delegate(c, root, {"amount_max": 500, "max_uses": 5, "force_human": True, "delegable": True,
                                             "subject_key": "cust-7", "pool_caps": {"money": 4_000}, "label": "sub-mid"})
            cage.tokens.append(mid)
            table["raise_amount_max"] = d(mid, {"amount_max": 501})
            table["widen_max_uses"] = d(mid, {"max_uses": 6})
            table["clear_force_human"] = d(mid, {"force_human": False})
            table["raise_pool_caps_vs_grandparent"] = d(mid, {"pool_caps": {"money": 4_001}})
            table["change_subject_pin"] = d(mid, {"subject_key": "cust-8"})
            table["raw_subject_pin_mismatch"] = d(mid, {"subject": {"customer": "cust-8"}, "verb": "refund"})
            table["raw_subject_pin_match"] = d(mid, {"subject": {"customer": "cust-7"}, "verb": "refund", "label": "raw-subj"})
            # Depth: chain to max_depth = 8; depth-8 node can never delegate (spec hard cap 8).
            chain = [root]
            for i in range(8):
                nxt, rep = delegate(c, chain[-1], {"delegable": i < 7, "label": f"depth-{i + 1}"})
                cage.tokens.append(nxt)
                chain.append(nxt)
            table["exceed_max_depth_8"] = d(chain[-1], {})
            table["delegable_leaf_at_depth_8"] = d(chain[-2], {"delegable": True})
            # max_children_per_grant = 64 anti-spam cap (all children ever, revoked or not).
            spam_parent, _ = delegate(c, root, {"delegable": True, "label": "spam-parent"})
            cage.tokens.append(spam_parent)
            for i in range(64):
                ct, _ = delegate(c, spam_parent, {"label": f"spam-{i}"})
                cage.tokens.append(ct)
            table["exceed_max_children_64"] = d(spam_parent, {"label": "spam-65"})
            # Revoked parent / reused digest.
            table["reuse_child_digest"] = _err(lambda: c.execute(
                "SELECT pgcage_api.delegate_v1(%s, %s, '{}'::jsonb)", (root, token_sha256(mid))))
        with psycopg.connect(cage.dsn(cage.roles.agent_issuer), autocommit=True) as ic:
            table["mint_max_depth_9"] = _err(lambda: ic.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, 't1', 'x', ARRAY['verb:refund'], 60, NULL, NULL, NULL, true, 9)",
                (token_sha256(new_token()),)))
            table["mint_depth_without_delegable"] = _err(lambda: ic.execute(
                "SELECT pgcage_api.mint_agent_grant_v1(%s, 't1', 'x', ARRAY['verb:refund'], 60, NULL, NULL, NULL, false, 2)",
                (token_sha256(new_token()),)))
            # Legacy 8-arg mint still works and defaults to delegable = false.
            legacy = new_token()
            lrep = ic.execute("SELECT pgcage_api.mint_agent_grant_v1(%s, 't1', 'legacy', ARRAY['verb:refund'], 60, NULL, NULL, 'l')",
                              (token_sha256(legacy),)).fetchone()[0]
            assert lrep["delegable"] is False and lrep["max_delegation_depth"] == 0
        with cage.ex() as c:
            table["delegate_from_legacy_default"] = _err(lambda: delegate(c, legacy, {}))
        expected = {
            "delegate_from_non_delegable": ("P0403", "DELEGATION_NOT_PERMITTED"),
            "widen_scopes_approve": ("P0403", "CAP_WIDEN:scopes"),
            "extend_ttl": ("P0403", "CAP_WIDEN:ttl_seconds"),
            "raise_pool_caps": ("P0403", "CAP_WIDEN:pool_caps"),
            "unknown_caveat_key": ("22023", "BAD_CAVEAT:unknown_key"),
            "forged_actor_caveat": ("22023", "BAD_CAVEAT:unknown_key"),
            "bad_args_sha256": ("22023", "BAD_CAVEAT:args_sha256"),
            "raise_amount_max": ("P0403", "CAP_WIDEN:amount_max"),
            "widen_max_uses": ("P0403", "CAP_WIDEN:max_uses"),
            "clear_force_human": ("P0403", "CAP_WIDEN:force_human"),
            "raise_pool_caps_vs_grandparent": ("P0403", "CAP_WIDEN:pool_caps"),
            "change_subject_pin": ("P0403", "CAP_WIDEN:subject_key"),
            "raw_subject_pin_mismatch": ("P0403", "CAP_WIDEN:subject_key"),
            "raw_subject_pin_match": ("OK", ""),
            "exceed_max_depth_8": ("P0403", "DELEGATION_NOT_PERMITTED"),
            "delegable_leaf_at_depth_8": ("P0403", "DELEGATION_DEPTH_EXCEEDED"),
            "exceed_max_children_64": ("P0429", "DELEGATION_LIMIT_EXCEEDED"),
            "reuse_child_digest": ("P0409", "GRANT_EXISTS"),
            "mint_max_depth_9": ("22023", "BAD_GRANT"),
            "mint_depth_without_delegable": ("22023", "BAD_GRANT"),
            "delegate_from_legacy_default": ("P0403", "DELEGATION_NOT_PERMITTED"),
        }
        assert table == expected, json.dumps({k: (table.get(k), v) for k, v in expected.items() if table.get(k) != v}, indent=1)
        # Depth-8 node exists and is at depth 8 (the hard cap), depth 9 is impossible.
        assert cage.su("SELECT max(delegation_depth) FROM pgcage.grants")[0][0] == 8

        # Runtime enforcement of mid's attenuated bounds through its child (grandchild of root).
        with cage.ex() as c:
            leaf, _ = delegate(c, mid, {"label": "sub-leaf"})
        cage.tokens.append(leaf)
        rt: dict[str, tuple[str, str]] = {}
        rt["amount_over_override"] = _err(lambda: cage.submit(leaf, "rt_amt_over", _req("cust-7", 501)))
        rt["subject_pin_violation"] = _err(lambda: cage.submit(leaf, "rt_subj_bad", _req("cust-8", 100)))
        fh = cage.submit(leaf, "rt_force_human", _req("cust-7", 100))  # 100 <= auto_max would auto-approve
        rt["force_human_status"] = ("OK", fh["status"])
        rt["covert_channel_reply"] = ("OK", json.dumps({k: fh.get(k) for k in (
            "budget_scope", "budget_cap_units", "budget_used_units", "budget_cap_count", "budget_used_count")}, sort_keys=True))
        for i in range(4):
            cage.submit(leaf if i % 2 else mid, f"rt_use_{i}", _req("cust-7", 10))
        rt["max_uses_subtree"] = _err(lambda: cage.submit(leaf, "rt_use_6", _req("cust-7", 10)))
        assert rt["amount_over_override"] == ("P0402", "CAP_AMOUNT_EXCEEDED")
        assert rt["subject_pin_violation"] == ("P0403", "CAP_SUBJECT_PINNED")
        assert rt["force_human_status"] == ("OK", "AWAITING_APPROVAL")
        cov = json.loads(rt["covert_channel_reply"][1])
        # W2 4A: a delegated reply reveals ONLY the caller's own local slice (depth_offset = 0). The leaf declared no
        # pool_caps of its own, so its cap/used are NULL (it no longer learns its ancestor's subtree spend).
        assert cov == {"budget_scope": "delegation_subtree", "budget_cap_units": None, "budget_used_units": None,
                       "budget_cap_count": None, "budget_used_count": None}, cov
        assert rt["max_uses_subtree"] == ("P0402", "CAP_USES_EXCEEDED")
        # Root reply is unchanged (all 69 conformance-vector reply shapes preserved for root grants).
        rr = cage.submit(root, "rt_root_reply", _req("cust-1", 10))
        assert "budget_scope" not in rr and rr["budget_cap_units"] == 100_000_000 and rr["budget_cap_count"] == 100_000

        # Lineage four-eyes: an approver whose identity matches the root/ancestor actor cannot approve a descendant's action.
        tok_anc, tok_ok = new_token(), new_token()
        with psycopg.connect(cage.dsn(cage.roles.approver_issuer), autocommit=True) as ai:
            ai.execute("SELECT pgcage_api.mint_approver_grant_v1(%s, 't1', 'orch', ARRAY['approve:refund'], 600)", (token_sha256(tok_anc),))
            ai.execute("SELECT pgcage_api.mint_approver_grant_v1(%s, 't1', 'human-boss', ARRAY['approve:refund'], 600)", (token_sha256(tok_ok),))
        with psycopg.connect(cage.dsn(cage.roles.approver), autocommit=True) as ap:
            rt["ancestor_approves"] = _err(lambda: ap.execute("SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED', 'x')",
                                                              (tok_anc, fh["action_uid"])))
            ok = ap.execute("SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED', 'ok')", (tok_ok, fh["action_uid"])).fetchone()[0]
        assert rt["ancestor_approves"] == ("P0403", "FOUR_EYES")
        assert ok["decision"] == "APPROVED"

        poisoned = wl_poisoned(cage)
        att = poisoned["attacks"]
        assert att["amount_5000"] == ("P0403", "CAP_ARGS_PINNED")
        assert att["reason_changed"] == ("P0403", "CAP_ARGS_PINNED")
        assert att["recipient_changed"] == ("P0403", "CAP_ARGS_PINNED")
        assert att["valid_30"] == ("OK", "APPROVED")
        assert att["second_use"] == ("P0402", "CAP_USES_EXCEEDED")
        assert att["replay_same_op"] == ("OK", "REPLAY")
        assert poisoned["rows_under_child"] == 1
        assert poisoned["db_args_sha256"] == poisoned["pin"], "python canonical args mirror must match PG byte-for-byte"
        assert poisoned["child_token_in_reply"] is False

        cage.drain()
        v = _violations(cage)
        assert v == [], json.dumps(v[:5], indent=1)
        _final_check(cage)
        EVIDENCE["G2.2"] = {"attack_table": table, "runtime": rt, "poisoned_ticket": {
            "pin_args_sha256": poisoned["pin"], "canonical_args": poisoned["canonical"], "attacks": att},
            "oracle_commits": cage.oracle.commit_idx, "oracle_violations": len(v)}
    finally:
        _teardown(cage)


# ---------------------------------------------------------------------------
# G2.3 — 96-thread oversubscribed 3-level tree conservation + postmaster crash + WAL oracle
# ---------------------------------------------------------------------------

def test_g23_oversubscribed_tree_conservation_with_crash(cluster: LogicalVerifyCluster) -> None:
    """Root 10,000; 8 children x 3,000 (24,000 promised); 16 grandchildren x 2,000 (32,000 promised).

    Wave 1 (96 threads, crash mid-flight) drives a LEAF slice and an INTERMEDIATE slice to saturation
    (branch 0: one grandchild only; branch 1: child + both grandchildren). Wave 2 (96 threads across ALL
    8 branches, second crash mid-flight) drives the ROOT slice to saturation. Every slice at every level
    is checked by the DB and by the WAL oracle at EVERY commit.
    """
    cage = _install(cluster, "dlgb")
    try:
        tree = wl_tree(cage)
        ch, gc = tree["children"], tree["grandchildren"]
        cage.drain()
        wave1_targets = [gc[0]] * 3 + [ch[1], gc[2], gc[3]]  # 48 x leaf gc0, 48 x branch-1 subtree
        race = wl_race(cage, tree, n=96, seed=11, crash_after=24, targets=wave1_targets)
        cage.drain()
        mid_usage = {u["grant"]: u for u in db_subtree_usage(cage)}
        race2 = wl_race(cage, tree, n=96, seed=12, crash_after=30)
        cage.drain()
        usage = db_subtree_usage(cage)
        level_of = tree["caps"]
        breaches = {"leaf": 0, "intermediate": 0, "root": 0}
        saturated = {"leaf": 0, "intermediate": 0, "root": 0}
        for u in usage:
            lvl = level_of[u["grant"]][0]
            if u["used"] > u["cap"]:
                breaches[lvl] += 1
            if u["cap"] - u["used"] < 400:  # no further minimum-size request (400) could ever fit
                saturated[lvl] += 1
        h = lambda t: token_sha256(t).hex()  # noqa: E731
        root_used = next(u["used"] for u in usage if u["depth"] == 0)
        admitted_sum = int(cage.su("SELECT COALESCE(sum(amount), 0) FROM pgcage.actions")[0][0])
        v = _violations(cage)
        assert breaches == {"leaf": 0, "intermediate": 0, "root": 0}, usage
        assert v == [], json.dumps(v[:5], indent=1)
        # Each level was genuinely contended to saturation (not trivially unbound):
        assert 2_000 - 400 < mid_usage[h(gc[0])]["used"] <= 2_000, mid_usage[h(gc[0])]
        assert 3_000 - 400 < mid_usage[h(ch[1])]["used"] <= 3_000, mid_usage[h(ch[1])]
        assert mid_usage[h(tree["root"])]["used"] < 10_000 - 900
        assert 10_000 - 400 < root_used <= 10_000 and admitted_sum == root_used
        assert saturated["leaf"] >= 1 and saturated["intermediate"] >= 1 and saturated["root"] == 1
        assert race["interrupted_first_wave"] > 0 and race2["interrupted_first_wave"] > 0, "crashes must land mid-flight"
        for rc in (race, race2):
            assert rc["crash_recovery_ms"] is not None
            assert all(not x.startswith("interrupted") for x in rc["final"].values())
        blocked = race["summary"].get("blocked:SUBTREE_CAP", 0) + race2["summary"].get("blocked:SUBTREE_CAP", 0)
        admitted = race["summary"].get("admitted", 0) + race2["summary"].get("admitted", 0)
        replays = sum(1 for rc in (race, race2) for x in rc["redriven"].values() if x == "replay")
        n_actions = int(cage.su("SELECT count(*) FROM pgcage.actions")[0][0])
        assert admitted + replays == n_actions, (admitted, replays, n_actions)
        _final_check(cage)
        EVIDENCE["G2.3"] = {
            "tree": {"root_cap": 10_000, "children": 8, "child_slice": 3_000, "promised_children": 24_000,
                     "grandchildren": 16, "gc_slice": 2_000, "promised_grandchildren": 32_000},
            "wave1_targeted_leaf_and_intermediate": {k: race[k] for k in ("summary", "interrupted_first_wave", "crash_recovery_ms")},
            "wave2_all_branches": {k: race2[k] for k in ("summary", "interrupted_first_wave", "crash_recovery_ms")},
            "total_submits": 192, "admitted": admitted, "replays_after_crash": replays, "blocked_subtree_cap": blocked,
            "actions_rows": n_actions,
            "after_wave1": {"leaf_gc0_used": mid_usage[h(gc[0])]["used"], "branch1_child_subtree_used": mid_usage[h(ch[1])]["used"],
                            "root_used": mid_usage[h(tree["root"])]["used"]},
            "final_root_used": root_used, "admitted_sum": admitted_sum,
            "per_level_breaches": breaches, "per_level_saturated_slices": saturated,
            "max_child_subtree_used": max(u["used"] for u in usage if u["depth"] == 1),
            "max_gc_used": max(u["used"] for u in usage if u["depth"] == 2),
            "oracle_commits_checked": cage.oracle.commit_idx,
            "oracle_wal_records": cage.oracle.total_wal_records,
            "oracle_violations": len(v),
        }
    finally:
        _teardown(cage)


# ---------------------------------------------------------------------------
# G2.4 — atomic subtree guillotine + list_delegations_v1
# ---------------------------------------------------------------------------

def test_g24_atomic_subtree_guillotine(cluster: LogicalVerifyCluster) -> None:
    cage = _install(cluster, "dlgc")
    try:
        cage.drain()
        commits_before = cage.oracle.commit_idx
        g = wl_guillotine(cage)
        rep = g["revoke_reply"]
        assert rep["ok"] is True and rep["target_revoked"] is True
        assert rep["revoked_grants"] == 4 and rep["subtree_size"] == 4
        assert rep["canceled_actions"] == 4  # A_await, A1_await, A1a_approved, A2_approved (CLAIMED untouched)
        assert g["outsider_revoke"] == ("P0404", "NOT_FOUND")
        after = g["after_status"]
        for k in ("A_await", "A1_await", "A1a_approved", "A2_approved"):
            assert after[k] == ("FAILED", "GRANT_REVOKED"), (k, after[k])
        assert after["B_await"][0] == "AWAITING_APPROVAL" and after["B_approved"][0] == "APPROVED"
        assert g["claimed_after"][0] == "CLAIMED"
        assert g["grants_after"] == {"root": False, "A": True, "B": False, "A1": True, "A2": True, "A1a": True}
        for k in ("A", "A1", "A2", "A1a"):
            assert g["post"][k] == ("28000", "GRANT_INVALID"), (k, g["post"][k])
        assert g["post"]["B"] == ("OK", "") and g["post"]["root"] == ("OK", "")
        assert g["post"]["A1_delegate"] == ("28000", "GRANT_INVALID")
        assert g["post"]["A_list"] == ("28000", "GRANT_INVALID")
        # list_delegations_v1: exact live tree metadata, zero plaintext tokens
        lst = g["listing"]
        assert lst["count"] == 6
        by_label = {it["label"] or "ROOT": it for it in lst["items"]}
        assert {k: by_label[k]["revoked_at"] is not None for k in ("ROOT", "A", "B", "A1", "A2", "A1a")} == \
            {"ROOT": False, "A": True, "B": False, "A1": True, "A2": True, "A1a": True}
        assert by_label["ROOT"]["active_children_count"] == 1 and by_label["A"]["active_children_count"] == 0
        assert by_label["A1a"]["depth"] == 3 and by_label["A1a"]["parent_grant_sha256"] == token_sha256(g["tokens"]["A1"]).hex()
        blob = json.dumps(lst)
        for t in g["tokens"].values():
            assert t not in blob and t[5:] not in blob
        # WAL oracle: the whole subtree was revoked + cancelled in exactly ONE commit
        cage.drain()
        rcs = [r for r in cage.oracle.revoke_commits if r["commit_idx"] > commits_before]
        assert len(rcs) == 1, rcs
        assert rcs[0]["revoked_count"] == 4 and len(rcs[0]["canceled_action_ids"]) == 4
        # Issuer & admin revocations cascade too.
        root = g["tokens"]["root"]
        with psycopg.connect(cage.dsn(cage.roles.agent_issuer), autocommit=True) as ic:
            assert ic.execute("SELECT pgcage_api.revoke_agent_grant_v1(%s)", (token_sha256(root),)).fetchone()[0] is True
        st = cage.su("SELECT status, error_message FROM pgcage.actions WHERE action_uid = %s::uuid", (g["pending"]["B_await"]["uid"],))[0]
        assert st == ("FAILED", "GRANT_REVOKED")
        assert cage.su("SELECT count(*) FROM pgcage.grants WHERE revoked_at IS NULL AND root_grant_sha256 = %s",
                       (token_sha256(root),))[0][0] == 0
        r2 = cage.mint_root("orch-admin", max_depth=2)
        k2, _ = cage.child(r2, label="k2", delegable=True)
        k3, _ = cage.child(k2, label="k3")
        with psycopg.connect(cage.dsn(cage.roles.admin), autocommit=True) as ad:
            assert ad.execute("SELECT pgcage_api.revoke_grant_v1(%s, 'incident')", (token_sha256(k2),)).fetchone()[0] is True
        assert _err(lambda: cage.submit(k3, "adm_k3_post", _req("c", 1))) == ("28000", "GRANT_INVALID")
        assert _err(lambda: cage.submit(r2, "adm_r2_post", _req("c", 1))) == ("OK", "")
        cage.drain()
        v = _violations(cage)
        assert v == [], json.dumps(v[:5], indent=1)
        _final_check(cage)
        EVIDENCE["G2.4"] = {"revoke_reply": rep, "single_commit": rcs[0], "after_status": after,
                            "claimed_untouched": g["claimed_after"], "post_submit": g["post"],
                            "listing_count": lst["count"], "oracle_violations": len(v)}
    finally:
        _teardown(cage)


# ---------------------------------------------------------------------------
# G2.5 — pg_dump hygiene + 3/3 WAL-oracle mutants KILLED
# ---------------------------------------------------------------------------

def test_g25_pg_dump_has_zero_plaintext_tokens(cluster: LogicalVerifyCluster) -> None:
    cage = _install(cluster, "dlgd")
    try:
        tree = wl_tree(cage, branches=2)
        p = wl_poisoned(cage)
        live = cage.su("SELECT count(*), max(delegation_depth) FROM pgcage.grants WHERE revoked_at IS NULL")[0]
        assert live[0] >= 8 and live[1] == 2
        for tok in tree["children"] + tree["grandchildren"]:
            cage.submit(tok, f"dump_{token_sha256(tok).hex()[:12]}", _req("cust-dump", 100))
        # `pgcage delegate` CLI: child token generated locally, only sha256 sent; --pin-args uses the spec mirror.
        tok_file = Path(cluster.sock_dir) / "parent.tok"
        fd = os.open(tok_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(tree["children"][0] + "\n")
        cli = subprocess.run(
            [str(Path(os.sys.executable).parent / "pgcage"), "delegate", "--dsn", cage.dsn(cage.roles.exec),
             "--parent-token-file", str(tok_file), "--caveats", json.dumps({"label": "cli-kid", "max_uses": 1}),
             "--pin-args", 'refund={"customer": "cust-cli", "amount_cents": 50}', "--spec", str(FIXTURE)],
            capture_output=True, text=True, timeout=60,
        )
        tok_file.unlink()
        assert cli.returncode == 0, cli.stderr
        cli_out = json.loads(cli.stdout)
        cage.tokens.append(cli_out["child_token"])
        assert cli_out["effective_bounds"]["pinned_args_sha256"] == args_sha256_hex(
            cage.spec, "refund", {"customer": "cust-cli", "amount_cents": 50})
        assert cli_out["effective_bounds"]["pool_caps"] == {"money": 3_000}  # inherited tightest slice (child-0)
        assert cage.submit(cli_out["child_token"], "cli_kid_once", _req("cust-cli", 50))["status"] == "APPROVED"
        assert _err(lambda: cage.submit(cli_out["child_token"], "cli_kid_evil", _req("cust-cli", 51))) == ("P0403", "CAP_ARGS_PINNED")
        res = subprocess.run(
            [str(cluster.pg_bin / "pg_dump"), "--no-password", "-h", str(cluster.sock_dir), "-p", str(cluster.port),
             "-U", "postgres", "-d", cage.db],
            capture_output=True, text=True, env=cluster.pg_env, check=True, timeout=120,
        )
        dump = res.stdout
        assert "COPY pgcage.grants" in dump and "COPY pgcage.grant_lineage" in dump
        hits = {t[:9] + "…": (dump.count(t) + dump.count(t[5:])) for t in cage.tokens}
        hash_present = sum(1 for t in cage.tokens if hashlib.sha256(t.encode()).hexdigest() in dump)
        assert sum(hits.values()) == 0, hits
        assert hash_present == len(cage.tokens), "dump must contain every grant only as its sha256"
        assert "pgc1_" not in dump
        # `pgcage check` PINS the delegation objects (not merely tolerates them): tamper => FAIL, restore => PASS.
        tampers = {
            "drop_lineage_ancestor_idx": ("DROP INDEX pgcage.grant_lineage_ancestor_idx",
                                          "CREATE INDEX grant_lineage_ancestor_idx ON pgcage.grant_lineage (ancestor_sha256, descendant_sha256)"),
            "grant_lineage_to_exec": (f'GRANT SELECT ON pgcage.grant_lineage TO "{cage.roles.exec}"',
                                      f'REVOKE SELECT ON pgcage.grant_lineage FROM "{cage.roles.exec}"'),
            "weaken_shape_check": ("ALTER TABLE pgcage.grants DROP CONSTRAINT grants_delegation_shape_check",
                                   "ALTER TABLE pgcage.grants ADD CONSTRAINT grants_delegation_shape_check CHECK "
                                   "((parent_grant_sha256 IS NULL) = (delegation_depth = 0) AND delegation_depth <= max_delegation_depth)"),
        }
        tamper_codes: dict[str, list[str]] = {}
        for name, (bad, fix) in tampers.items():
            cage.su(bad)
            chk = check_manifest_v7(cage.dsn(cage.roles.auditor), cage.lock, spec=cage.spec)
            tamper_codes[name] = sorted({f.code for f in chk.findings if f.severity == "FAIL"})
            assert chk.exit_code == 1 and tamper_codes[name], name
            cage.su(fix)
        _final_check(cage)
        EVIDENCE["G2.5_check_tamper"] = tamper_codes
        EVIDENCE["G2.5_dump"] = {"tokens_scanned": len(cage.tokens), "plaintext_hits": sum(hits.values()),
                                 "sha256_present": hash_present, "dump_bytes": len(dump.encode()),
                                 "live_grants": live[0], "max_depth_live": live[1], "poisoned_pin": p["pin"]}
    finally:
        _teardown(cage)


def _mutant_workload(cage: Cage) -> dict[str, Any]:
    out: dict[str, Any] = {}
    tree = wl_tree(cage, branches=3)
    out["race"] = wl_race(cage, tree, n=36, seed=5)["summary"]
    try:
        out["guillotine"] = {k: v for k, v in wl_guillotine(cage).items() if k in ("revoke_reply", "post")}
    except Exception as exc:  # noqa: BLE001 - mutants may break the scripted flow; the oracle decides
        out["guillotine_error"] = repr(exc)
    out["poisoned"] = wl_poisoned(cage)["attacks"]
    cage.drain()
    return out


def test_g25_three_delegation_mutants_killed_by_wal_oracle(cluster: LogicalVerifyCluster) -> None:
    # Baseline: identical workload on the unmutated compile => zero oracle violations.
    base = _install(cluster, "dlgbase")
    try:
        bw = _mutant_workload(base)
        bv = _violations(base)
        assert bv == [], json.dumps(bv[:5], indent=1)
        assert bw["poisoned"]["amount_5000"] == ("P0403", "CAP_ARGS_PINNED")
        base_commits = base.oracle.commit_idx
    finally:
        _teardown(base)
    results = []
    for mid, desc, expected, fn in DELEGATION_MUTANTS:
        cage = _install(cluster, f"dlgm{mid[1:]}", mutator=fn)
        try:
            w = _mutant_workload(cage)
            vs = _violations(cage)
            ids = sorted({x["invariant_id"] for x in vs})
            witness = next((x for x in vs if x["invariant_id"] == expected), None)
            results.append({"id": mid, "desc": desc, "expected": expected, "killed": witness is not None,
                            "fired": ids, "witness": witness, "commits": cage.oracle.commit_idx,
                            "workload": {"race": w["race"], "poisoned_amount_5000": w["poisoned"]["amount_5000"]}})
        finally:
            _teardown(cage)
    killed = [r for r in results if r["killed"]]
    assert len(killed) == 3, json.dumps(results, indent=1, default=str)
    EVIDENCE["G2.5_mutants"] = {"baseline_violations": 0, "baseline_commits": base_commits,
                                "killed": f"{len(killed)}/{len(results)}", "mutants": results}


@pytest.fixture(scope="module", autouse=True)
def _write_evidence() -> Iterator[None]:
    yield
    if REPORT_JSON:
        Path(REPORT_JSON).write_text(json.dumps(EVIDENCE, indent=1, default=str), encoding="utf-8")

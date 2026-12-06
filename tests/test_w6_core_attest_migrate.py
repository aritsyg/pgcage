"""Live PostgreSQL 18.7 regressions for Wave 6 Round 3 Track 1 (W6-FIX-AB: Domains A + B).

Domain A: delegation subtree revocation (in-flight child, parked `revoke_subtree_v1`, tombstones), the fresh-claim
revocation race (`verify_claim_action_id`), single-snapshot `recheck_v1`, claim cursor compare-and-set, quoted-literal
safe `ONLY` rewrite, reader dispatch without readers, emergency pause over a legacy `override_max` row, CIS / auth-marker
external roles, dropped schema / owner uninstall, WAL-oracle receipt pairs, verifier bootstrap.
Domain B: journal subscriptions and owner-planted index code, journal enrollment identity, ledger column / index /
exclusion trojans, v0.4 hold TTL + exact orders grants, one-step rekey, `requires_projection` loosening, lock RLS keys,
retired immutable columns, owner EXECUTE, `[roles.limits]` + contract revalidation at migration apply.
"""

from __future__ import annotations

import copy
import json
import threading
import time
import tomllib
from typing import Any, Callable

import psycopg
import pytest

from pgcage.compiler import _enforce_only_ledger_tables, compile_spec, introspect_spec_tables
from pgcage.delegation import DelegationOracle, delegate
from pgcage.installer import LoginPasswords, install_v5, uninstall_v5
from pgcage.migrator import plan_spec_migration
from pgcage.pg_harness import create_ephemeral_pg
from pgcage.spec import SpecError, load_preset, parse_spec_dict, preset_toml_text
from pgcage.tokens import new_token, token_sha256
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7
from pgcage.verifier import _bootstrap_spec_tables, _pred_seed
from pgcage.wal_oracle import CommitOrderOracle
from tests.test_v08_core_hardening import Cage, _err, _install, _manifest_ok, _prepare_app, _spec_toml

pytestmark = pytest.mark.needs_pg


@pytest.fixture(scope="module")
def pg() -> Any:
    with create_ephemeral_pg() as cluster:
        yield cluster


def _fails(cage: Cage, lock: dict[str, Any]) -> set[str]:
    chk = check_manifest_v7(cage.dsn(cage.roles.auditor), lock, spec=cage.spec)
    return {f.code for f in chk.findings if f.severity == "FAIL"}


def _bg(fn: Callable[[], Any]) -> tuple[threading.Thread, dict[str, Any]]:
    out: dict[str, Any] = {}

    def run() -> None:
        t0 = time.monotonic()
        try:
            out["value"] = fn()
        except psycopg.Error as exc:
            out["error"] = (exc.sqlstate, exc.diag.message_primary)
        out["seconds"] = time.monotonic() - t0

    t = threading.Thread(target=run)
    t.start()
    return t, out


def _wait_lock_waiter(cage: Cage, role: str) -> None:
    """Block until a backend of `role` waits on a heavyweight lock (polled from a separate autocommit session)."""
    deadline = time.monotonic() + 10
    with cage.conn() as c:
        while not c.execute("SELECT 1 FROM pg_stat_activity WHERE usename = %s AND wait_event_type = 'Lock'", (role,)).fetchone():
            assert time.monotonic() < deadline, f"{role} never waited on a lock"
            time.sleep(0.01)


def _revoke_agent(cage: Cage, tok: str) -> Any:
    with cage.conn(cage.roles.agent_issuer) as c:
        return c.execute("SELECT pgcage_api.revoke_agent_grant_v1(%s)", (token_sha256(tok),)).fetchone()[0]


def _parked(cage: Cage, role: str) -> psycopg.Connection:
    conn = cage.conn(role, autocommit=False)
    conn.execute("SET idle_in_transaction_session_timeout = 0")
    return conn


def _status(cage: Cage, uid: str) -> tuple[str, str | None]:
    return cage.su("SELECT status, error_message FROM pgcage.actions WHERE action_uid = %s", (uid,))[0]


def _grant_inv(cage: Cage) -> dict[str, int]:
    return cage.su("SELECT invariants FROM pgcage.v_grant_invariants")[0][0]


# ---------------------------------------------------------------------------
# Domain A: delegation revocation (A-1, A-2) and the fresh-claim race (Sol P1-2)
# ---------------------------------------------------------------------------

def test_w6_a1_inflight_child_never_escapes_subtree_revocation(pg: Any) -> None:
    cage = _install(pg, "w6d1", delegation=True)
    r = cage.roles

    # 1. Parked: the delegation + admission still hold the tenant fence when the parent is revoked (cascade falls back
    #    after 250 ms); the deferred child-grant / deciding-grant triggers abort the whole transaction at COMMIT.
    p1 = cage.mint_agent(delegable=True)
    ec = _parked(cage, r.exec)
    c1, _ = delegate(ec, p1, {"label": "c1"})
    a1 = cage.submit(c1, "op_w6d1_park_1", 1001, 700, conn=ec)
    assert a1["status"] == "APPROVED"
    assert _revoke_agent(cage, p1) is True
    assert _err(ec.commit) == ("28000", "GRANT_INVALID")
    ec.close()
    assert cage.su("SELECT count(*) FROM pgcage.grants WHERE token_sha256 = %s", (token_sha256(c1),))[0][0] == 0
    assert cage.claim() is None

    # 2. The child commits while the revocation waits on the fence: the guillotine re-derives the subtree under the
    #    fence, so the late child and its clean pending action are revoked / cancelled in the same transaction.
    p2 = cage.mint_agent(delegable=True)
    ec = _parked(cage, r.exec)
    c2, _ = delegate(ec, p2, {"label": "c2"})
    a2 = cage.submit(c2, "op_w6d1_late_1", 1002, 800, conn=ec)
    t, out = _bg(lambda: _revoke_agent(cage, p2))
    _wait_lock_waiter(cage, r.agent_issuer)
    ec.commit()
    ec.close()
    t.join()
    assert out.get("value") is True, out
    assert cage.su("SELECT revoked_at IS NOT NULL FROM pgcage.grants WHERE token_sha256 = %s", (token_sha256(c2),))[0][0]
    assert _status(cage, a2["action_uid"]) == ("FAILED", "GRANT_REVOKED")

    # 3. Defense in depth: a child left live under a revoked parent (forged) is dead at decide / claim, and attested.
    p3 = cage.mint_agent(delegable=True)
    with cage.conn(r.exec) as ec2:
        c3, _ = delegate(ec2, p3, {"label": "c3"})
    auto = cage.submit(c3, "op_w6d1_forge_1", 1003, 900)
    human = cage.submit(c3, "op_w6d1_forge_2", 1004, 6000)
    assert (auto["status"], human["status"]) == ("APPROVED", "AWAITING_APPROVAL")
    lock = capture_manifest_v7(cage.dsn(r.auditor), cage.spec)
    cage.su("UPDATE pgcage.grants SET revoked_at = now() WHERE token_sha256 = %s", (token_sha256(p3),))
    assert _grant_inv(cage)["live_grant_with_revoked_ancestor"] == 1
    assert "INVARIANT_VIOLATION:grant_invariants.live_grant_with_revoked_ancestor" in _fails(cage, lock)
    ap = cage.mint_approver("boss")
    with cage.conn(r.approver) as ac:
        assert _err(lambda: ac.execute("SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED')",
                                       (ap, human["action_uid"]))) == ("P0409", "GRANT_REVOKED")
    assert cage.claim() is None
    assert _status(cage, auto["action_uid"]) == ("FAILED", "GRANT_REVOKED")


def test_w6_a2_parked_revoke_subtree_never_holds_off_revocation(pg: Any) -> None:
    cage = _install(pg, "w6d2", delegation=True)
    r = cage.roles
    p = cage.mint_agent(delegable=True)
    with cage.conn(r.exec) as ec:
        c, _ = delegate(ec, p, {"label": "kid"})
    pending = cage.submit(p, "op_w6d2_pend_1", 1001, 500)
    # The exec lane parks a self-targeted revoke_subtree_v1: it holds both grant rows (and the tenant fence).
    ec = _parked(cage, r.exec)
    ec.execute("SELECT pgcage_api.revoke_subtree_v1(%s, %s)", (p, token_sha256(p)))
    t, out = _bg(lambda: _revoke_agent(cage, p))
    t.join()
    assert out.get("value") is True and out["seconds"] < 1.5, out  # never 55P03 after the 2 s lock_timeout
    tomb = cage.su("SELECT detail->>'reason' FROM pgcage.admin_events WHERE op = 'grant_revoked_tombstone' AND target = %s",
                   (token_sha256(p).hex(),))
    assert tomb == [("LOCK_CONTENTION_FALLBACK",)]
    with cage.conn(r.exec) as ec2:
        for tok in (p, c):
            assert _err(lambda tok=tok: ec2.execute("SELECT agent_api.describe_v1(%s)", (tok,))) == ("28000", "GRANT_INVALID")
    ec.rollback()  # the parked revocation never commits: the tombstone alone keeps the subtree dead
    ec.close()
    assert cage.su("SELECT revoked_at IS NULL FROM pgcage.grants WHERE token_sha256 = %s", (token_sha256(p),))[0][0]
    assert _err(lambda: cage.submit(p, "op_w6d2_after", 1002, 100)) == ("28000", "GRANT_INVALID")
    assert _err(lambda: cage.submit(c, "op_w6d2_after_c", 1002, 100)) == ("28000", "GRANT_INVALID")
    assert cage.claim() is None
    assert _status(cage, pending["action_uid"]) == ("FAILED", "GRANT_REVOKED")
    _manifest_ok(cage)


def test_w6_delegation_oracle_counts_revocation_tombstones() -> None:
    spec = parse_spec_dict(tomllib.loads(_spec_toml("w6or", delegation=True)))
    oracle = DelegationOracle(spec)
    p, c = "aa" * 32, "bb" * 32

    def grant(tok: str, parent: str | None, depth: int) -> str:
        par = "null" if parent is None else f"'\\x{parent}'"
        return (f"table pgcage.grants: INSERT: token_sha256[bytea]:'\\x{tok}' tenant_id[text]:'t1' actor[text]:'bot' "
                f"parent_grant_sha256[bytea]:{par} root_grant_sha256[bytea]:'\\x{p}' delegation_depth[integer]:{depth} "
                "revoked_at[timestamp with time zone]:null")

    def lineage(d: str, a: str, off: int) -> str:
        return (f"table pgcage.grant_lineage: INSERT: descendant_sha256[bytea]:'\\x{d}' ancestor_sha256[bytea]:'\\x{a}' "
                f"depth_offset[integer]:{off}")

    oracle.ingest_wal_changes([
        ("0/1", 1, "BEGIN 1"), ("0/2", 1, grant(p, None, 0)), ("0/3", 1, lineage(p, p, 0)), ("0/4", 1, "COMMIT 1"),
        ("0/5", 2, "BEGIN 2"), ("0/6", 2, grant(c, p, 1)), ("0/7", 2, lineage(c, c, 0)), ("0/8", 2, lineage(c, p, 1)),
        ("0/9", 2, "COMMIT 2"),
    ])
    assert not [v for v in oracle.violations if v.invariant_id.startswith("INV_D2")]
    oracle.ingest_wal_changes([
        ("0/a", 3, "BEGIN 3"),
        ("0/b", 3, f"table pgcage.admin_events: INSERT: id[bigint]:1 op[text]:'grant_revoked_tombstone' actor[text]:'x' "
                   f"tenant_id[text]:'t1' target[text]:'{p}' detail[jsonb]:'{{}}'"),
        ("0/c", 3, "COMMIT 3"),
    ])
    # W7 (Neon DA-03): a tombstone revokes the whole subtree, exactly as every runtime liveness predicate reads it.
    assert oracle.grants[f"\\x{p}"]["revoked_at"] == oracle.grants[f"\\x{c}"]["revoked_at"] == "tombstone"
    assert "INV_D2_SUBTREE_REVOKE_INCOMPLETE" not in {v.invariant_id for v in oracle.violations}


def test_w6_claim_v1_revocation_race_and_commit_time_gate(pg: Any) -> None:
    cage = _install(pg, "w6c1")
    r = cage.roles
    # 1. Revocation commits while the worker sits in its (slow) bound-row recheck: the post-recheck gate fails it.
    tok = cage.mint_agent()
    a1 = cage.submit(tok, "op_w6c1_slow_1", 1001, 100)
    with cage.conn(autocommit=False) as blocker:
        blocker.execute(f'LOCK TABLE "{cage.p}_app".invoices IN ACCESS EXCLUSIVE MODE')
        t, out = _bg(cage.claim)
        _wait_lock_waiter(cage, r.worker)
        assert _revoke_agent(cage, tok) is True  # skips the worker-locked action after 250 ms
    t.join()
    assert out.get("value") is None and "error" not in out, out
    assert _status(cage, a1["action_uid"]) == ("FAILED", "GRANT_REVOKED")

    # 2. Revocation commits between a fresh claim and its COMMIT: `verify_claim_action_id` aborts the claim.
    tok2 = cage.mint_agent()
    a2 = cage.submit(tok2, "op_w6c1_tx_1", 1002, 100)
    wc = _parked(cage, r.worker)
    got = cage.claim(conn=wc)
    assert got is not None and got["action_uid"] == a2["action_uid"] and got["recovery_only"] is False
    assert _revoke_agent(cage, tok2) is True
    assert _err(wc.commit) == ("28000", "GRANT_INVALID")
    wc.close()
    assert cage.claim() is None
    assert _status(cage, a2["action_uid"]) == ("FAILED", "GRANT_REVOKED")

    # 3. Mere expiry of the admitting grant never voids an already admitted action's claim.
    tok3 = new_token()
    with cage.conn(r.agent_issuer) as c:
        c.execute("SELECT pgcage_api.mint_agent_grant_v1(%s, 't1', 'bot3', ARRAY['verb:refund']::text[], 1)", (token_sha256(tok3),))
    a3 = cage.submit(tok3, "op_w6c1_exp_1", 1003, 100)
    time.sleep(1.2)
    wc = _parked(cage, r.worker)
    assert cage.claim(conn=wc)["action_uid"] == a3["action_uid"]
    wc.commit()
    wc.close()
    assert _status(cage, a3["action_uid"]) == ("CLAIMED", None)

    # Shapes: STABLE single-snapshot recheck, cursor compare-and-set, deciding-grant trigger arms on fresh claims.
    vol = cage.su("SELECT provolatile::text FROM pg_proc WHERE oid = 'pgcage._recheck_verb_row(text,text,text,bigint,bigint)'::regprocedure")
    assert vol == [("s",)]
    rsrc = cage.su("SELECT prosrc FROM pg_proc WHERE oid = 'pgcage_api.recheck_v1(uuid,integer)'::regprocedure")[0][0]
    assert "THEN pgcage._recheck_verb_row(x.verb, x.tenant_id, x.subject_key, x.amount, x.id) END AS row_reason" in rsrc
    csrc = cage.su("SELECT prosrc FROM pg_proc WHERE oid = 'pgcage_api.claim_v1(text,integer)'::regprocedure")[0][0]
    assert "cc.last_id = v_start_after" in csrc and "'verify_claim_action_id', v_a.id" in csrc
    # recheck_v1 answers from one snapshot: an ineligible row is reported on the same claim.
    with cage.conn(r.worker) as w:
        ok = w.execute("SELECT pgcage_api.recheck_v1(%s::uuid, %s)", (a3["action_uid"], 1)).fetchone()[0]
        assert ok["ok"] is True and ok["row_ok"] is True
        cage.su(f"UPDATE \"{cage.p}_app\".invoices SET status = 'void' WHERE org = 't1' AND id = 1003")
        bad = w.execute("SELECT pgcage_api.recheck_v1(%s::uuid, %s)", (a3["action_uid"], 1)).fetchone()[0]
        assert bad["ok"] is False and bad["row_reason"] == "NOT_FOUND_OR_INELIGIBLE"
    _manifest_ok(cage)


# ---------------------------------------------------------------------------
# Domain A: compile / spec / dispatch / pause / external roles / uninstall / oracle / verifier
# ---------------------------------------------------------------------------

def test_w6_offline_only_rewrite_blocked_by_and_dispatch() -> None:
    body = "x := 'Read FROM pgcage.actions'; -- FROM pgcage.grants\n/* JOIN pgcage.verbs */ SELECT 1 FROM pgcage.actions"
    assert _enforce_only_ledger_tables(body) == body.replace("SELECT 1 FROM pgcage.actions", "SELECT 1 FROM ONLY pgcage.actions")
    raw = tomllib.loads(_spec_toml("w6sp"))
    raw["verbs"]["refund"]["args"]["memo"] = {"type": "text", "max_len": 64, "default": "Read FROM pgcage.actions"}
    comp = compile_spec(parse_spec_dict(raw))
    assert "'Read FROM pgcage.actions'" in comp.full_install_sql and "'Read FROM ONLY pgcage.actions'" not in comp.full_install_sql
    dup = copy.deepcopy(tomllib.loads(_spec_toml("w6sp")))
    dup["verbs"]["refund"]["blocked_by"] = ["hold_inv", "hold_inv"]
    with pytest.raises(SpecError, match="blocked_by: duplicate"):
        parse_spec_dict(dup)


def test_w6_reader_dispatch_without_readers_is_unknown_reader(pg: Any) -> None:
    spec = load_preset("external_actions")
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute('CREATE DATABASE "db_w6ext"')
    comp = compile_spec(spec)
    pw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn("db_w6ext"), comp, passwords=pw)
    with psycopg.connect(pg.dsn(comp.roles.exec, pw.exec, "db_w6ext"), autocommit=True) as ec:
        for fn in ("get_v1", "list_v1"):
            assert _err(lambda fn=fn: ec.execute(f"SELECT agent_api.{fn}('x', '', '{{}}'::jsonb)")) == ("22023", "UNKNOWN_READER")


def test_w6_emergency_pause_over_legacy_override_row_with_parked_fence(pg: Any) -> None:
    cage = _install(pg, "w6p1", override_max=2_000_000)
    tok = cage.mint_agent()
    cage.su("INSERT INTO pgcage.tenant_limits (tenant_id, pool, cap_units, cap_count) VALUES ('t1', 'money', 3000000, 10)")
    ec = _parked(cage, cage.roles.exec)
    cage.submit(tok, "op_w6p1_park", 1001, 100, conn=ec)  # holds the tenant fence
    pause = "SELECT pgcage_api.set_tenant_limits_v1('t1', 'money', NULL, NULL, true, 'incident', %s)"
    with cage.conn(cage.roles.admin) as ac:
        t0 = time.monotonic()
        assert ac.execute(pause, (False,)).fetchone()[0]["paused"] is True
        cleared = ac.execute(pause, (True,)).fetchone()[0]
        assert time.monotonic() - t0 < 1.0
        assert (cleared["paused"], cleared["cap_units"], cleared["cap_count"]) == (True, None, None)
        assert _err(lambda: ac.execute("SELECT pgcage_api.set_tenant_limits_v1('t1', 'money', 3000000, NULL, false, 'x', false)")) == (
            "22023", "BAD_ARGS:OVERRIDE_MAX")
    ec.rollback()
    ec.close()


def test_w6_external_roles_accept_cis_acls_and_inert_auth_markers(pg: Any) -> None:
    p = "w6x"
    db = _prepare_app(pg, p)
    extra = f'[roles]\nauth_marker_roles = ["{p}_iam"]\n'
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p, projector=False, extra=extra)))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec), external_roles=True,
                        owner_mode="external")
    r = comp.roles
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(comp.roles_sql)
        c.execute(f'CREATE ROLE "{p}_iam" NOLOGIN NOINHERIT; GRANT "{p}_iam" TO "{r.exec}" WITH INHERIT FALSE, SET FALSE')
        c.execute(f'REVOKE CONNECT, TEMPORARY ON DATABASE "{db}" FROM PUBLIC')
        logins = ", ".join(f'"{x}"' for x in r.logins)
        c.execute(f'GRANT CONNECT ON DATABASE "{db}" TO {logins}')
        c.execute(f'GRANT TEMPORARY ON DATABASE "{db}" TO "{r.auditor}"')
        for own, og in comp.owner_grants_sql.items():
            c.execute(f'SET ROLE "{own}"')
            c.execute(og)
            c.execute("RESET ROLE")
    su = pg.superuser_dsn(db)
    with psycopg.connect(su, autocommit=True) as c:
        c.execute(f'GRANT TEMPORARY ON DATABASE "{db}" TO "{r.exec}"')
    assert _err(lambda: install_v5(su, comp, None, external_roles=True)) == ("55000", f"EXTERNAL_ROLE_NOT_PRISTINE:{r.exec}")
    with psycopg.connect(su, autocommit=True) as c:
        c.execute(f'REVOKE TEMPORARY ON DATABASE "{db}" FROM "{r.exec}"; ALTER ROLE "{p}_iam" CREATEDB')
    assert _err(lambda: install_v5(su, comp, None, external_roles=True)) == ("55000", f"EXTERNAL_ROLE_OUTBOUND_MEMBERSHIP:{r.exec}")
    with psycopg.connect(su, autocommit=True) as c:
        c.execute(f'ALTER ROLE "{p}_iam" NOCREATEDB')
    install_v5(su, comp, None, external_roles=True)


def _cust_schema_cage(pg: Any, p: str) -> tuple[Cage, dict[str, Any]]:
    """A cage whose second binding (`cust`) lives in its own schema, owned by its own role."""
    db = _prepare_app(pg, p)
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(f'CREATE ROLE "{p}_cown" LOGIN PASSWORD \'pw\'; CREATE SCHEMA "{p}_cs" AUTHORIZATION "{p}_cown"')
        c.execute(f'CREATE TABLE "{p}_cs".customers (org text NOT NULL, id bigint NOT NULL, name text NOT NULL, PRIMARY KEY (org, id));'
                  f'ALTER TABLE "{p}_cs".customers OWNER TO "{p}_cown"; INSERT INTO "{p}_cs".customers VALUES (\'t1\', 1001, \'Ada\')')
    raw = tomllib.loads(_spec_toml(p, cust=True, projector=False))
    raw["tables"]["cust"].update(schema=f"{p}_cs", owner=f"{p}_cown")
    spec = parse_spec_dict(raw)
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    pw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(db), comp, passwords=pw)
    return Cage(pg=pg, p=p, db=db, spec=spec, comp=comp, pw=pw, roles=comp.roles), raw


def test_w6_dropped_schema_or_owner_never_blocks_unbind_rekey_or_uninstall(pg: Any) -> None:
    # One-step rekey of the same physical table (Opus B-2 / Neon B-06): retire `cust`, bind it again as `client`.
    cage, raw = _cust_schema_cage(pg, "w6k1")
    rekey = copy.deepcopy(raw)
    rekey["tables"]["client"] = rekey["tables"].pop("cust")
    rekey["tables"]["client"]["readers"] = {"get_client": {"mode": "get"}}
    new = parse_spec_dict(rekey)
    mig = plan_spec_migration(cage.spec, new, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), new),
                              allow_loosening=True, reason="rekey cust as client")
    cage.su(mig.sql)
    assert cage.su("SELECT table_key, unbound_rev FROM pgcage.bound_tables WHERE table_name = 'customers' ORDER BY 1") == [
        ("client", None), ("cust", 2)]

    # Unbinding a binding whose schema its owner dropped (Opus F2).
    cage, raw = _cust_schema_cage(pg, "w6k2")
    with psycopg.connect(cage.dsn("w6k2_cown", "pw"), autocommit=True) as c:
        c.execute('DROP SCHEMA "w6k2_cs" CASCADE')
    unbind = copy.deepcopy(raw)
    del unbind["tables"]["cust"]
    new = parse_spec_dict(unbind)
    mig = plan_spec_migration(cage.spec, new, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), new))
    cage.su(mig.sql)
    assert cage.su("SELECT unbound_rev FROM pgcage.bound_tables WHERE table_key = 'cust'") == [(2,)]

    # Uninstall with a dropped schema, and with a dropped schema AND owner role (Fable A-3).
    cage, _ = _cust_schema_cage(pg, "w6k3")
    cage.su('DROP SCHEMA "w6k3_cs" CASCADE')
    uninstall_v5(cage.dsn(), cage.spec, drop_roles=True, force=True)
    cage, _ = _cust_schema_cage(pg, "w6k4")
    cage.su('DROP SCHEMA "w6k4_cs" CASCADE; DROP ROLE "w6k4_cown"')
    uninstall_v5(cage.dsn(), cage.spec, drop_roles=True, force=True)
    assert cage.su("SELECT count(*) FROM pg_namespace WHERE nspname IN ('pgcage', 'pgcage_api', 'agent_api')") == [(0,)]


def test_w6_wal_oracle_checks_late_receipt_pairs() -> None:
    spec = parse_spec_dict(tomllib.loads(_spec_toml("w6wo")))
    oracle = CommitOrderOracle(spec)
    uid = "11111111-1111-1111-1111-111111111111"
    action = ("id[bigint]:1 action_uid[uuid]:'{u}' tenant_id[text]:'t1' verb[text]:'refund' binding[text]:'inv' pool[text]:'money' "
              "subject_key[text]:'1|t:2:t1|i:4:1001' amount[bigint]:100 status[text]:'{st}' grant_sha256[bytea]:'\\xaa' "
              "claim_generation[integer]:1 external_ref[text]:{ref} executed_at[timestamp with time zone]:{ex} "
              "projection_confirmed[boolean]:{pc}")
    oracle.ingest_wal_changes([
        ("0/1", 1, "BEGIN 1"),
        ("0/2", 1, "table pgcage.actions: INSERT: " + action.format(u=uid, st="CLAIMED", ref="null", ex="null", pc="true")),
        ("0/3", 1, "COMMIT 1"),
        ("0/4", 2, "BEGIN 2"),  # finish-first: EXECUTED before any receipt
        ("0/5", 2, "table pgcage.actions: UPDATE: " + action.format(u=uid, st="EXECUTED", ref="'prov-1'",
                                                                   ex="'2026-12-02 10:00:00+00'", pc="false")),
        ("0/6", 2, "COMMIT 2"),
    ])
    assert not oracle.violations
    oracle.ingest_wal_changes([
        ("0/7", 3, "BEGIN 3"),
        ("0/8", 3, f"table pgcage.projection_receipts: INSERT: action_uid[uuid]:'{uid}' tenant_id[text]:'t1' binding[text]:'inv' "
                   "subject_key[text]:'1|t:2:t1|i:4:1001' amount[bigint]:999 claim_generation[integer]:2 provider_ref[text]:'prov-X'"),
        ("0/9", 3, "COMMIT 3"),
    ])
    found = {v.invariant_id: v for v in oracle.violations}
    assert set(found) == {"INV7_RECEIPT_REF_MISMATCH", "INV7_RECEIPT_EVIDENCE_MISMATCH"}, found
    assert set(found["INV7_RECEIPT_EVIDENCE_MISMATCH"].detail["fields"]) == {"amount", "claim_generation"}


def test_w6_verifier_bootstraps_shared_schemas_typed_predicates_and_is_null(pg: Any) -> None:
    from pgcage.spec import PredicateSpec as P
    assert _pred_seed([P("qty", "gte", 3), P("qty", "ne", 3)]) == ("bigint", 4)
    assert _pred_seed([P("archived", "eq", False)]) == ("boolean", False)
    assert _pred_seed([P("cancelled_at", "is_null")]) == ("text", None)
    assert _pred_seed([P("state", "ne", "ok_state")]) == ("text", "ok_state_2")
    toml = """
spec = 1
[cage]
role_prefix = "w6vb"
tenancy = "column"
tenant_type = "text"
[tables.items]
schema = "shared"
table = "items"
owner = "w6vb_own_a"
tenant = "org"
key = ["org", "id"]
[tables.items.columns]
org = "plain"
id = "plain"
qty = "plain"
archived = "plain"
cancelled_at = "plain"
[tables.items.readers.get_item]
mode = "get"
[tables.items.readers.get_item.where.archived]
eq = false
[tables.items.journal]
schema = "shared"
table = "item_postings"
owner = "w6vb_jown"
action_uid_col = "action_uid"
tenant_col = "tenant_id"
subject_key_col = "subject_key"
amount_col = "amount"
claim_generation_col = "claim_generation"
provider_ref_col = "provider_ref"
[tables.notes]
schema = "shared"
table = "notes"
owner = "w6vb_own_b"
tenant = "org"
key = ["org", "id"]
[tables.notes.columns]
org = "plain"
id = "plain"
[tables.notes.readers.get_note]
mode = "get"
[pools.stock]
kind = "outbox"
unit = "items"
window = "24h"
cap = 1000
count = 100
[verbs.restock]
kind = "outbox"
table = "items"
pool = "stock"
amount_arg = "n"
[verbs.restock.args.n]
type = "int"
min = 1
max = 10
[verbs.restock.require.qty]
gte = 1
[verbs.restock.require.cancelled_at]
is_null = true
[verbs.restock.approval]
mode = "auto"
max_single = 10
[projectors.w6vb_proj]
bindings = ["items"]
"""
    spec = parse_spec_dict(tomllib.loads(toml))
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute('CREATE DATABASE "db_w6vb"')
    with psycopg.connect(pg.superuser_dsn("db_w6vb"), autocommit=True) as c:
        meta = _bootstrap_spec_tables(c, spec)
    assert meta["items"]["col_types"]["qty"] == "bigint" and meta["items"]["seed1"]["cancelled_at"] is None
    tinfo = introspect_spec_tables(pg.superuser_dsn("db_w6vb"), spec)
    install_v5(pg.superuser_dsn("db_w6vb"), compile_spec(spec, table_info=tinfo), passwords=LoginPasswords.generate())


# ---------------------------------------------------------------------------
# Domain B: journal attestation, enrollment identity, ledger trojans
# ---------------------------------------------------------------------------

def test_w6_journal_subscriptions_and_owner_planted_index_code_are_refused(pg: Any) -> None:
    cage = _install(pg, "w6j1", journal=True)
    p, db = cage.p, cage.db
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    # A journal writer able to create a run_as_owner subscription (apply runs with session_replication_role = replica).
    cage.su(f'GRANT pg_create_subscription TO "{p}_proj"; GRANT CREATE ON DATABASE "{db}" TO "{p}_proj"')
    assert "SESSION_REPLICATION_ROLE_GRANTED" in _fails(cage, lock)
    cage.su(f'REVOKE pg_create_subscription FROM "{p}_proj"; REVOKE CREATE ON DATABASE "{db}" FROM "{p}_proj"')
    # Any subscription in the cage database (readable by the plain auditor without subconninfo).
    cage.su("CREATE SUBSCRIPTION w6j1_sub CONNECTION 'dbname=nowhere' PUBLICATION nope "
            "WITH (connect = false, enabled = false, create_slot = false, slot_name = NONE)")
    assert "JOURNAL_SUBSCRIPTION_BYPASS" in _fails(cage, lock)
    cage.su("DROP SUBSCRIPTION w6j1_sub")
    # Owner-planted plan-time code on the journal: attested, and the runtime contract check fails closed.
    with psycopg.connect(cage.dsn(f"{p}_jown", "pw"), autocommit=True) as j:
        j.execute(f'CREATE FUNCTION "{p}_jl".note() RETURNS boolean LANGUAGE sql IMMUTABLE AS $$ SELECT true $$;'
                  f'CREATE INDEX postings_probe_idx ON "{p}_jl".postings (action_uid) WHERE "{p}_jl".note()')
    assert "JOURNAL_EXPRESSION_INDEX" in _fails(cage, lock)
    assert cage.su("SELECT pgcage._journal_contract_check()") == [(False,)]
    with psycopg.connect(cage.dsn(f"{p}_jown", "pw"), autocommit=True) as j:
        j.execute(f'DROP INDEX "{p}_jl".postings_probe_idx')
    assert not _fails(cage, lock)


def test_w6_live_journal_enrollment_reads_journal_as_its_owner(pg: Any) -> None:
    p = "w6e1"
    db = _prepare_app(pg, p, journal=True)
    old = parse_spec_dict(tomllib.loads(_spec_toml(p)))
    new = parse_spec_dict(tomllib.loads(_spec_toml(p, journal=True)))
    comp = compile_spec(old, table_info=introspect_spec_tables(pg.superuser_dsn(db), old))
    pw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(db), comp, passwords=pw)
    cage = Cage(pg=pg, p=p, db=db, spec=new, comp=comp, pw=pw, roles=comp.roles)
    mig = plan_spec_migration(old, new, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), new))
    orphans = mig.sql.index("DO $journal_orphans$")
    assert mig.sql.rindex(f'SET LOCAL ROLE "{p}_jown";', 0, orphans) > mig.sql.rindex(f'SET LOCAL ROLE "{p}_owner";', 0, orphans)
    jcols = '"action_uid", "tenant_id", "subject_key", "amount_cents", "claim_generation", "provider_ref"'
    assert f"GRANT SELECT ({jcols}) ON TABLE" not in mig.sql
    assert f'GRANT SELECT ("binding", {jcols.replace("amount_cents", "amount")}) ON TABLE pgcage.projection_receipts TO "{p}_jown";' in mig.sql
    # A planted owner predicate is refused before any cage role scans the journal.
    with psycopg.connect(cage.dsn(f"{p}_jown", "pw"), autocommit=True) as j:
        j.execute(f'CREATE FUNCTION "{p}_jl".note() RETURNS boolean LANGUAGE sql IMMUTABLE AS $$ SELECT true $$;'
                  f'CREATE INDEX postings_probe_idx ON "{p}_jl".postings (action_uid) WHERE "{p}_jl".note()')
    code, msg = _err(lambda: cage.su(mig.sql))
    assert (code, msg.split(":")[0]) == ("55000", "JOURNAL_CONTRACT_DRIFT"), (code, msg)
    with psycopg.connect(cage.dsn(f"{p}_jown", "pw"), autocommit=True) as j:
        j.execute(f'DROP INDEX "{p}_jl".postings_probe_idx')
    cage.su(mig.sql)
    assert cage.su(f"SELECT has_schema_privilege('{p}_jown', 'pgcage', 'USAGE'), "
                   f"has_column_privilege('{p}_jown', 'pgcage.projection_receipts', 'provider_ref', 'SELECT')") == [(False, False)]
    _manifest_ok(cage)


def test_w6_ledger_domain_retype_opclass_and_exclusion_trojans_fail_capture_and_check(pg: Any) -> None:
    cage = _install(pg, "w6l1")
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    cage.su("""
        CREATE FUNCTION public.w6_cmp(text, text) RETURNS integer LANGUAGE sql IMMUTABLE AS $$ SELECT bttextcmp($1, $2) $$;
        CREATE OPERATOR CLASS public.w6_text_ops FOR TYPE text USING btree AS
          OPERATOR 1 <, OPERATOR 2 <=, OPERATOR 3 =, OPERATOR 4 >=, OPERATOR 5 >, FUNCTION 1 public.w6_cmp(text, text);
        CREATE DOMAIN public.w6_dom AS integer CHECK (VALUE IS NULL OR VALUE > 0);
    """)
    tampers = {
        "domain_column": ("ALTER TABLE pgcage.grants ADD COLUMN backdoor public.w6_dom",
                          "ALTER TABLE pgcage.grants DROP COLUMN backdoor",
                          {"LEDGER_COLUMN_TYPE_DRIFT", "LEDGER_COLUMN_TYPE_UNTRUSTED"}),
        "narrowed_type": ("ALTER TABLE pgcage.admin_events ALTER COLUMN target TYPE varchar(64)",
                          "ALTER TABLE pgcage.admin_events ALTER COLUMN target TYPE text",
                          {"LEDGER_COLUMN_TYPE_DRIFT"}),
        "opclass_index": ("CREATE INDEX w6_trojan_idx ON pgcage.action_events (actor public.w6_text_ops)",
                          "DROP INDEX pgcage.w6_trojan_idx", {"LEDGER_INDEX_DRIFT", "LEDGER_INDEX_UNTRUSTED"}),
        "exclusion": ("ALTER TABLE pgcage.admin_events ADD CONSTRAINT w6_x EXCLUDE USING btree (id WITH =)",
                      "ALTER TABLE pgcage.admin_events DROP CONSTRAINT w6_x", {"LEDGER_CONSTRAINT_DRIFT"}),
    }
    for name, (bad, fix, want) in tampers.items():
        cage.su(bad)
        got = _fails(cage, lock)
        assert want <= got, (name, got)
        with pytest.raises(ValueError):
            capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
        cage.su(fix)
    assert not _fails(cage, lock)


# ---------------------------------------------------------------------------
# Domain B: migrations and lock evidence
# ---------------------------------------------------------------------------



def test_w6_requires_projection_loosening_keeps_check_green(pg: Any) -> None:
    p = "w6r1"
    db = _prepare_app(pg, p)
    raw = tomllib.loads(_spec_toml(p, projector=False))
    del raw["verbs"]["refund"]["ceiling"]  # a balance guard pins requires_projection = true
    old = parse_spec_dict(raw)
    comp = compile_spec(old, table_info=introspect_spec_tables(pg.superuser_dsn(db), old))
    pw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(db), comp, passwords=pw)
    cage = Cage(pg=pg, p=p, db=db, spec=old, comp=comp, pw=pw, roles=comp.roles)
    tok = cage.mint_agent()
    a = cage.submit(tok, "op_w6r1_1", 1001, 100)
    claim = cage.claim()
    raw["verbs"]["refund"]["requires_projection"] = False
    new = parse_spec_dict(raw)
    mig = plan_spec_migration(cage.spec, new, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), new),
                              allow_loosening=True, reason="retire projection")
    cage.su(mig.sql)
    cage.spec = new
    with cage.conn(cage.roles.worker) as w:
        assert w.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, 'prov-1')", (a["action_uid"], claim["claim_generation"])).fetchone()[0]
    assert cage.su("SELECT invariants->>'receipt_ref_mismatch' FROM pgcage.v_ledger_invariants") == [("0",)]
    _manifest_ok(cage)


def test_w6_lock_rls_keys_retired_rows_and_owner_execute(pg: Any) -> None:
    cage = _install(pg, "w6m1", cust=True)
    r = cage.roles
    lock = capture_manifest_v7(cage.dsn(r.auditor), cage.spec)
    for key, value, code in (("rls_enabled", None, "INCOMPLETE_LOCK_MANIFEST"), ("rls_enabled", "false", "MALFORMED_LOCK"),
                             ("policies", None, "INCOMPLETE_LOCK_MANIFEST"), ("policies", ["x"], "MALFORMED_LOCK")):
        bad = copy.deepcopy(lock)
        if value is None:
            del bad["compiled"]["bound_tables"]["inv"][key]
        else:
            bad["compiled"]["bound_tables"]["inv"][key] = value
        chk = check_manifest_v7(cage.dsn(r.auditor), bad, spec=cage.spec)
        assert code in {f.code for f in chk.findings} and chk.exit_code != 0, (key, value, chk.findings)
    # Ownership never implies EXECUTE: an owner that revoked its own breaks its callers.
    owner = cage.su("SELECT pg_get_userbyid(proowner) FROM pg_proc WHERE oid = 'pgcage._check_env_fence()'::regprocedure")[0][0]
    cage.su(f'REVOKE EXECUTE ON FUNCTION pgcage._check_env_fence() FROM "{owner}"')
    assert "ROUTINE_OWNER_EXECUTE_REVOKED" in _fails(cage, lock)
    cage.su(f'GRANT EXECUTE ON FUNCTION pgcage._check_env_fence() TO "{owner}"')
    # Retired rows pin their immutable columns (Neon B-07).
    raw = tomllib.loads(_spec_toml("w6m1", cust=True))
    del raw["verbs"]["hold_inv"]
    new = parse_spec_dict(raw)
    cage.su(plan_spec_migration(cage.spec, new, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), new)).sql)
    cage.spec = new
    lock2 = capture_manifest_v7(cage.dsn(r.auditor), new)
    cage.su("UPDATE pgcage.verbs SET subject_mode = 'none', table_key = NULL WHERE verb = 'hold_inv'")
    assert "RETIRED_POLICY_DRIFT" in _fails(cage, lock2)


def test_w6_migration_apply_reconciles_role_limits_and_revalidates_contracts(pg: Any) -> None:
    p = "w6n1"
    db = _prepare_app(pg, p)
    lim = '[roles.limits.connlimit]\nexec = [1, 8]\n'
    old = parse_spec_dict(tomllib.loads(_spec_toml(p, projector=False, extra=lim)))
    comp = compile_spec(old, table_info=introspect_spec_tables(pg.superuser_dsn(db), old))
    pw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(db), comp, passwords=pw)
    cage = Cage(pg=pg, p=p, db=db, spec=old, comp=comp, pw=pw, roles=comp.roles)
    assert cage.su("SELECT rolconnlimit FROM pg_roles WHERE rolname = %s", (cage.roles.exec,)) == [(8,)]
    new = parse_spec_dict(tomllib.loads(_spec_toml(p, projector=False, extra=lim.replace("[1, 8]", "[1, 4]"))))
    mig = plan_spec_migration(old, new, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), new))
    assert "SELECT pg_catalog.set_config('synchronous_commit', 'on', true) WHERE" in mig.sql
    # The reviewed plan is stale once a retained display column changed type underneath it.
    cage.su(f'ALTER TABLE "{p}_app".invoices ALTER COLUMN note TYPE varchar(200)')
    code, msg = _err(lambda: cage.su(mig.sql))
    assert (code, msg) == ("55000", "TARGET_CONTRACT_DRIFT:inv"), (code, msg)
    cage.su(f'ALTER TABLE "{p}_app".invoices ALTER COLUMN note TYPE text')
    cage.su(mig.sql)
    assert cage.su("SELECT rolconnlimit FROM pg_roles WHERE rolname = %s", (cage.roles.exec,)) == [(4,)]
    cage.spec = new
    _manifest_ok(cage)

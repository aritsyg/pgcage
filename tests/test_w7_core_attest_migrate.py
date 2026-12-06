"""Live PostgreSQL 18.7 regressions for Wave 7 Round 4 Track 1 (W7-FIX-AB: Domains A + B).

Domain A: journal owner code (CHECK / DEFAULT / domain / generated), bounded delegation trees and a fast guillotine,
revoked-grant pending cleanup (retry, sweeper, approver queue), tombstone healing + oracle parity, CIS `public` schema
USAGE, parked `exec` sessions (replay before the fence, KEY SHARE settlement lanes, transaction_timeout), E.164 bounds,
hold-pool unit overrides, expiry fairness, verifier one-slot pools and key-column guards, list cursor framing.
Domain B: disarm / rebind durability floor + STRICT anchor, ledger subscriptions on every cage, transitive subscription
privileges, tombstone index / sequence / nullability attestation, unique-key `indimmediate`, journal contract at
migrate, expired passwords, v0.4 upgrade parity, `diff_specs` hold TTL and new arguments.
"""

from __future__ import annotations

import json
import re
import time
import tomllib
from typing import Any, Callable

import psycopg
import pytest

from pgcage.compiler import (
    compile_spec,
    introspect_spec_tables,
    render_role_limit_checks,
)
from pgcage.delegation import delegate
from pgcage.installer import LoginPasswords, install_v5, uninstall_v5
from pgcage.migrator import (
    _DURABILITY_FLOOR,
    diff_specs,
    plan_spec_migration,
    render_disarm_sql,
    render_rebind_sql,
)
from pgcage.pg_harness import create_ephemeral_pg
from pgcage.schema_ir import DELEGATION_INDEXES, LEDGER_INDEXES_V5
from pgcage.spec import SpecError, load_preset, parse_spec_dict, preset_toml_text
from pgcage.tokens import token_sha256
from pgcage.v5_manifest import _DELEGATION_INDEX_EXACT, _EXPECTED_LEDGER_INDEX_EXACT, capture_manifest_v7, check_manifest_v7
from pgcage.verifier import verify_spec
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


def _tamper(cage: Cage, lock: dict[str, Any], apply_sql: str, revert_sql: str, code: str, *, as_role: str | None = None) -> None:
    """Apply a tamper: `pgcage check` and a fresh `pgcage lock` both name `code`; revert: the cage is clean again."""
    run: Callable[[str], Any] = (lambda q: cage.su(q)) if as_role is None else (
        lambda q: psycopg.connect(cage.dsn(as_role, "pw"), autocommit=True).execute(q))
    run(apply_sql)
    try:
        assert code in _fails(cage, lock), code
        with pytest.raises(ValueError, match="refusing to capture lock") as refused:
            capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
        assert code in str(refused.value), str(refused.value)[:400]
    finally:
        run(revert_sql)
    assert not _fails(cage, lock), code


def _parked(cage: Cage, role: str) -> psycopg.Connection:
    conn = cage.conn(role, autocommit=False)
    conn.execute("SET idle_in_transaction_session_timeout = 0")
    return conn


def _timed(fn: Callable[[], Any]) -> tuple[Any, float]:
    t0 = time.monotonic()
    try:
        out = fn()
    except psycopg.Error as exc:
        out = (exc.sqlstate, exc.diag.message_primary)
    return out, time.monotonic() - t0


def _status(cage: Cage, uid: str) -> tuple[str, str | None]:
    return cage.su("SELECT status, error_message FROM pgcage.actions WHERE action_uid = %s", (uid,))[0]


def _custom(pg: Any, p: str, mutate: Callable[[dict[str, Any]], None], **spec_kw: Any) -> Cage:
    db = _prepare_app(pg, p, journal=spec_kw.get("journal", False))
    raw = tomllib.loads(_spec_toml(p, **spec_kw))
    mutate(raw)
    spec = parse_spec_dict(raw)
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    pw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(db), comp, passwords=pw)
    return Cage(pg=pg, p=p, db=db, spec=spec, comp=comp, pw=pw, roles=comp.roles)


# ---------------------------------------------------------------------------
# Domain A
# ---------------------------------------------------------------------------

def test_w7_journal_owner_code_is_refused_at_check_runtime_and_migrate(pg: Any) -> None:
    cage = _install(pg, "w7j1", journal=True)
    p, r = cage.p, cage.roles
    jown = f"{p}_jown"
    j = f'"{p}_jl".postings'
    lock = capture_manifest_v7(cage.dsn(r.auditor), cage.spec)
    # Benign owner DDL: a time default and a CHECK on built-in immutable operators stay accepted.
    _tamper_ok = (f"ALTER TABLE {j} ADD COLUMN noted_at timestamptz DEFAULT now(), "
                  f"ADD CONSTRAINT postings_pos CHECK (amount_cents > 0)")
    with psycopg.connect(cage.dsn(jown, "pw"), autocommit=True) as c:
        c.execute(_tamper_ok)
    assert not _fails(cage, lock) and cage.su("SELECT pgcage._journal_contract_check()") == [(True,)]
    hostile = (
        # A validated CHECK calling owner code that downgrades the projector's durability floor (Neon DA-01).
        (f'CREATE FUNCTION "{p}_jl".ok(bigint) RETURNS boolean LANGUAGE plpgsql VOLATILE AS $f$ BEGIN '
         f"PERFORM pg_catalog.set_config('synchronous_commit', 'off', true); RETURN true; END $f$; "
         f'ALTER TABLE {j} ADD CONSTRAINT j_ok CHECK ("{p}_jl".ok(amount_cents))',
         f'ALTER TABLE {j} DROP CONSTRAINT j_ok; DROP FUNCTION "{p}_jl".ok(bigint)', "JOURNAL_OWNER_CODE"),
        # The same through a built-in alone (no pg_depend edge to find).
        (f"ALTER TABLE {j} ADD COLUMN sc text DEFAULT pg_catalog.set_config('synchronous_commit', 'off', true)",
         f"ALTER TABLE {j} DROP COLUMN sc", "JOURNAL_OWNER_CODE"),
        (f"ALTER TABLE {j} ADD CONSTRAINT j_sql CHECK (pg_catalog.query_to_xml('select 1', true, true, '') IS NOT NULL)",
         f"ALTER TABLE {j} DROP CONSTRAINT j_sql", "JOURNAL_OWNER_CODE"),
        # A domain column: its CHECK runs on every INSERT, even for NULL.
        (f'CREATE DOMAIN "{p}_jl".pos AS integer CHECK (VALUE > 0); ALTER TABLE {j} ADD COLUMN d "{p}_jl".pos',
         f'ALTER TABLE {j} DROP COLUMN d; DROP DOMAIN "{p}_jl".pos', "JOURNAL_OWNER_CODE"),
        (f"ALTER TABLE {j} ADD COLUMN g bigint GENERATED ALWAYS AS (amount_cents * 2) STORED",
         f"ALTER TABLE {j} DROP COLUMN g", "JOURNAL_GENERATED_COLUMN"),
    )
    for apply_sql, revert_sql, code in hostile:
        _tamper(cage, lock, apply_sql, revert_sql, code, as_role=jown)
        assert cage.su("SELECT pgcage._journal_contract_check()") == [(True,)]
    # Neon B-04: a migration of an already-journaled cage re-proves the newly compiled journal contract before COMMIT.
    raw = tomllib.loads(_spec_toml(p, journal=True))
    raw["pools"]["money"]["cap"] = 2_000_000
    new = parse_spec_dict(raw)
    mig = plan_spec_migration(cage.spec, new, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), new),
                              allow_loosening=True, reason="raise cap")
    apply_sql, revert_sql, _ = hostile[1]
    with psycopg.connect(cage.dsn(jown, "pw"), autocommit=True) as c:
        c.execute(apply_sql)
        assert cage.su("SELECT pgcage._journal_contract_check()") == [(False,)]
        code, msg = _err(lambda: cage.su(mig.sql))
        assert (code, msg.split(":")[0]) == ("55000", "JOURNAL_CONTRACT_DRIFT"), (code, msg)
        c.execute(revert_sql)
    cage.su(mig.sql)
    cage.spec = new
    _manifest_ok(cage)


def test_w7_delegation_tree_is_bounded_per_root_and_revoked_fast(pg: Any) -> None:
    cage = _install(pg, "w7d1", delegation=True)
    assert cage.spec.delegation.max_grants_per_root == 1024
    root = cage.mint_agent(delegable=True, max_depth=3)
    made, frontier, level = 0, [root], 0
    with cage.conn(cage.roles.exec) as ec:
        while made < 1023:  # breadth-first: 16 + 256 + 751 grants (depth 3 = the root's max_depth)
            level, parents, frontier = level + 1, frontier, []
            for tok in parents:
                for _ in range(16):
                    if made == 1023:
                        break
                    frontier.append(delegate(ec, tok, {"delegable": level < 3})[0])
                    made += 1
        # Fable F1: the tree under one root (root included) is bounded, so its revocation stays one fast statement.
        assert _err(lambda: delegate(ec, parents[-1], {})) == ("P0402", "CAP_DELEGATION_ROOT_LIMIT")
    assert cage.su("SELECT count(*) FROM pgcage.grant_lineage l JOIN pgcage.grants g ON g.token_sha256 = l.ancestor_sha256 "
                   "WHERE l.ancestor_sha256 = %s", (token_sha256(root),)) == [(1024,)]
    with cage.conn(cage.roles.agent_issuer) as ic:
        ok, secs = _timed(lambda: ic.execute("SELECT pgcage_api.revoke_agent_grant_v1(%s)", (token_sha256(root),)).fetchone()[0])
    assert ok is True and secs < 1.0, (ok, secs)
    assert cage.su("SELECT count(*) FROM pgcage.grants WHERE revoked_at IS NULL AND root_grant_sha256 = %s",
                   (token_sha256(root),)) == [(0,)]
    _manifest_ok(cage)


def test_w7_revoked_grant_pending_actions_are_cancelled_by_retry_sweeper_and_hidden(pg: Any) -> None:
    cage = _install(pg, "w7r1")
    r = cage.roles
    ap = cage.mint_approver("boss")

    def missed(tok: str, ids: tuple[int, ...], revoke: Callable[[], Any]) -> list[str]:
        """Revoke while another session holds the pending rows (the 250 ms SKIP LOCKED fallback skips them)."""
        uids = [cage.submit(tok, f"op_w7r1_{i}", i, 6000)["action_uid"] for i in ids]
        with cage.conn(autocommit=False) as holder:
            holder.execute("SELECT 1 FROM pgcage.actions WHERE action_uid = ANY (%s::uuid[]) FOR UPDATE", (uids,))
            assert revoke() is True
        assert [_status(cage, u)[0] for u in uids] == ["AWAITING_APPROVAL"] * len(uids)
        return uids

    def pending() -> list[str]:
        with cage.conn(r.approver) as ac:
            items = ac.execute("SELECT pgcage_api.list_pending_v1(%s, NULL, 50)", (ap,)).fetchone()[0]["items"]
        return [i["action_uid"] for i in items]

    def admin_revoke(tok: str) -> Any:
        with cage.conn(r.admin) as c:
            return c.execute("SELECT pgcage_api.revoke_grant_v1(%s, 'incident')", (token_sha256(tok),)).fetchone()[0]

    def issuer_revoke(tok: str) -> Any:
        with cage.conn(r.agent_issuer) as c:
            return c.execute("SELECT pgcage_api.revoke_agent_grant_v1(%s)", (token_sha256(tok),)).fetchone()[0]

    # 1. Admin retry: the approver queue hides them at once, and the retry (n = 0) still runs the cascade.
    t1 = cage.mint_agent()
    u1 = missed(t1, (1001, 1002), lambda: admin_revoke(t1))
    assert not set(u1) & set(pending())
    assert admin_revoke(t1) is False
    assert [_status(cage, u) for u in u1] == [("FAILED", "GRANT_REVOKED")] * 2
    # 2. Issuer retry.
    t2 = cage.mint_agent(actor="bot2")
    u2 = missed(t2, (1003,), lambda: issuer_revoke(t2))
    assert issuer_revoke(t2) is False and _status(cage, u2[0]) == ("FAILED", "GRANT_REVOKED")
    # 3. Nobody retries: the sweeper fails them (they would otherwise reserve capacity until their TTL).
    t3 = cage.mint_agent(actor="bot3")
    u3 = missed(t3, (1004,), lambda: admin_revoke(t3))
    with cage.conn(r.worker) as w:
        assert w.execute("SELECT pgcage_api.expire_stale_v1(10)").fetchone()[0] == 1
    assert _status(cage, u3[0]) == ("FAILED", "GRANT_REVOKED")
    _manifest_ok(cage)


def test_w7_tombstoned_or_skipped_descendants_heal_and_list_as_revoked(pg: Any) -> None:
    cage = _install(pg, "w7t1", delegation=True)
    r = cage.roles
    root = cage.mint_agent(delegable=True, max_depth=3)
    with cage.conn(r.exec) as ec:
        mid, _ = delegate(ec, root, {"delegable": True, "label": "mid"})
        leaf, _ = delegate(ec, mid, {"label": "leaf"})
        twin, _ = delegate(ec, root, {"label": "twin"})
    # A descendant a revocation skipped (forged here) and a grant that only got a tombstone (lock contention).
    cage.su("UPDATE pgcage.grants SET revoked_at = now() WHERE token_sha256 = %s", (token_sha256(mid),))
    cage.su("INSERT INTO pgcage.admin_events (op, actor, tenant_id, target, detail) VALUES "
            "('grant_revoked_tombstone', 'test', 't1', %s, '{}')", (token_sha256(twin).hex(),))
    assert cage.su("SELECT invariants FROM pgcage.v_grant_invariants")[0][0]["live_grant_with_revoked_ancestor"] == 1
    with cage.conn(r.exec) as ec:
        rows = ec.execute("SELECT pgcage_api.list_delegations_v1(%s)", (root,)).fetchone()[0]["items"]
    items = {bytes.fromhex(i["grant_sha256"]): i for i in rows}
    assert items[token_sha256(leaf)]["revoked_at"] is not None and items[token_sha256(twin)]["revoked_at"] is not None
    assert items[token_sha256(mid)]["active_children_count"] == 0 and items[token_sha256(root)]["active_children_count"] == 0
    with cage.conn(r.worker) as w:
        w.execute("SELECT pgcage_api.expire_stale_v1(10)")
    healed = cage.su("SELECT count(*) FROM pgcage.grants WHERE token_sha256 = ANY (%s) AND revoked_at IS NOT NULL",
                     ([token_sha256(leaf), token_sha256(twin)],))
    assert healed == [(2,)]
    assert cage.su("SELECT invariants FROM pgcage.v_grant_invariants")[0][0]["live_grant_with_revoked_ancestor"] == 0
    assert cage.su("SELECT revoked_at IS NULL FROM pgcage.grants WHERE token_sha256 = %s", (token_sha256(root),)) == [(True,)]


def test_w7_cis_public_schema_owned_by_pg_database_owner_installs_and_uninstalls(pg: Any) -> None:
    p = "w7c1"
    db = f"db_{p}"
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute(f"CREATE ROLE {p}_dba LOGIN CREATEROLE PASSWORD 'pw'; CREATE ROLE {p}_tbl NOLOGIN; "
                  f"GRANT {p}_tbl TO {p}_dba WITH ADMIN TRUE, INHERIT FALSE, SET TRUE")
        c.execute(f"CREATE DATABASE {db} OWNER {p}_dba")
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(f"""
            REVOKE USAGE ON SCHEMA public FROM PUBLIC;
            GRANT USAGE, CREATE ON SCHEMA public TO {p}_tbl;
            SET ROLE {p}_tbl;
            CREATE TABLE public.invoices (org text NOT NULL, id bigint NOT NULL, total_cents bigint NOT NULL,
              refunded_cents bigint NOT NULL DEFAULT 0, status text NOT NULL, note text NOT NULL DEFAULT '',
              issued_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (org, id));
            INSERT INTO public.invoices (org, id, total_cents, status) VALUES ('t1', 1001, 100000, 'paid');
            RESET ROLE;
        """)
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p, projector=False).replace(f'"{p}_app"', '"public"')))
    dba = pg.dsn(f"{p}_dba", "pw", db)
    comp = compile_spec(spec, table_info=introspect_spec_tables(dba, spec))
    install_v5(dba, comp, passwords=LoginPasswords.generate())  # Neon DA-04: was 42501 MISSING_OWNER_GRANTS
    rrole = comp.roles.reader_role("inv")
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        assert c.execute("SELECT has_schema_privilege(%s, 'public', 'USAGE')", (rrole,)).fetchone()[0]
    uninstall_v5(dba, spec, drop_roles=True)  # was 55000 UNINSTALL_SCHEMA_USAGE_REMAINS
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        assert c.execute("SELECT count(*) FROM pg_roles WHERE rolname = %s", (rrole,)).fetchone()[0] == 0


def test_w7_parked_exec_never_holds_off_settlement_lanes(pg: Any) -> None:
    lim = "[roles.limits]\nmax_password_validity_seconds = 2592000\n"
    cage = _install(pg, "w7x1", extra=lim)
    r = cage.roles
    tok = cage.mint_agent()
    ap = cage.mint_approver("boss")
    done = cage.submit(tok, "op_w7x1_done", 1001, 100)
    to_fail = cage.submit(tok, "op_w7x1_fail", 1002, 100)
    pend = cage.submit(tok, "op_w7x1_pend", 1003, 6000)
    with cage.conn(r.worker) as w:
        c1 = w.execute("SELECT pgcage_api.claim_v1('refund', 30)").fetchone()[0]
        c2 = w.execute("SELECT pgcage_api.claim_v1('refund', 30)").fetchone()[0]
    claims = {c1["action_uid"]: c1, c2["action_uid"]: c2}
    # 1. A parked admission holds the tenant fence FOR NO KEY UPDATE: settlement lanes take it FOR KEY SHARE.
    ec = _parked(cage, r.exec)
    cage.submit(tok, "op_w7x1_park", 1004, 100, conn=ec)
    with cage.conn(r.worker) as w:
        c = claims[done["action_uid"]]
        out, secs = _timed(lambda: w.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, 'prov-1')",
                                             (c["action_uid"], c["claim_generation"])).fetchone()[0])
        assert out is True and secs < 1.5, (out, secs)
        c = claims[to_fail["action_uid"]]
        out, secs = _timed(lambda: w.execute("SELECT pgcage_api.fail_v1(%s::uuid, %s, 'boom', true, false)",
                                             (c["action_uid"], c["claim_generation"])).fetchone()[0])
        assert out == "FAILED" and secs < 1.5, (out, secs)
    with cage.conn(r.approver) as ac:
        out, secs = _timed(lambda: ac.execute("SELECT pgcage_api.decide_v1(%s, %s::uuid, 'DENIED')",
                                              (ap, pend["action_uid"])).fetchone()[0])
        assert out["decision"] == "DENIED" and secs < 1.5, (out, secs)
    ec.rollback()
    # 2. A replay resolves before the fence: a parked replay holds nothing an honest admission needs.
    ec.execute("SET idle_in_transaction_session_timeout = 0")
    assert cage.submit(tok, "op_w7x1_done", 1001, 100, conn=ec)["status"] == "REPLAY"
    honest = cage.mint_agent(actor="bot2")
    out, secs = _timed(lambda: cage.submit(honest, "op_w7x1_honest", 1005, 100))
    assert out["status"] == "APPROVED" and secs < 1.5, (out, secs)
    ec.rollback()
    # A mismatched replay still fails cleanly.
    assert _err(lambda: cage.submit(tok, "op_w7x1_done", 1001, 101)) == ("P0409", "CONFLICT")
    ec.close()
    # 3. PG 17+: the exec login's transactions are bounded by a role-default transaction_timeout.
    cfg = cage.su("SELECT setconfig FROM pg_db_role_setting WHERE setrole = %s::regrole AND setdatabase = 0", (r.exec,))
    assert "transaction_timeout=15s" in cfg[0][0], cfg
    # Neon B-05: an expired (finite) VALID UNTIL fails the shared [roles.limits] check like fresh capture does.
    cage.su(f"ALTER ROLE {r.worker} VALID UNTIL '2020-01-01 00:00:00+00'")
    block = "DO $w7lim$ DECLARE v_bad text; BEGIN\n" + "\n".join(
        render_role_limit_checks(cage.spec, r, "ROLE_LIMIT_DRIFT")) + "\nEND $w7lim$;"
    code, msg = _err(lambda: cage.su(block))
    assert (code, msg) == ("55000", f"ROLE_LIMIT_DRIFT:{r.worker}:valid_until"), (code, msg)


def test_w7_hold_unit_override_expiry_fairness_and_cursor_framing(pg: Any) -> None:
    extra = """
[tables.tag]
schema = "w7h1_app"
table = "tags"
owner = "w7h1_tbl"
tenant = "org"
key = ["org", "id"]

[tables.tag.columns]
org = "plain"
id = "plain"

[tables.tag.readers.list_tag]
mode = "list"
"""
    db = _prepare_app(pg, "w7h1")
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute("""
            CREATE TABLE w7h1_app.tags (org text NOT NULL, id text COLLATE "C" NOT NULL, PRIMARY KEY (org, id));
            ALTER TABLE w7h1_app.tags OWNER TO w7h1_tbl;
            INSERT INTO w7h1_app.tags VALUES ('t1', repeat(chr(1), 600)), ('t1', 'z');
        """)
    spec = parse_spec_dict(tomllib.loads(_spec_toml("w7h1", extra=extra)))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    pw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(db), comp, passwords=pw)
    cage = Cage(pg=pg, p="w7h1", db=db, spec=spec, comp=comp, pw=pw, roles=comp.roles)
    r = cage.roles
    # Sol A: a hold pool enforces only its count cap, so a unit override is refused instead of silently ignored.
    with cage.conn(r.admin) as a:
        assert _err(lambda: a.execute("SELECT pgcage_api.set_tenant_limits_v1('t1', 'holds', 5)")) == ("22023", "BAD_ARGS")
        a.execute("SELECT pgcage_api.set_tenant_limits_v1('t1', 'holds', NULL, 8)")
    # Sol A: a list key of 600 control characters yields a cursor that list_v1 accepts back (JSON escapes grew it 6x).
    tok = cage.mint_agent(scopes=("verb:refund", "verb:hold_inv", "read:list_tag"))
    with cage.conn(r.exec) as ec:
        page = ec.execute("SELECT agent_api.list_v1(%s, 'list_tag', '{\"limit\": 1}'::jsonb)", (tok,)).fetchone()[0]
        cursor = page["next_after"]
        assert len(cursor["_cursor"]) < 4096, len(cursor["_cursor"])
        nxt = ec.execute("SELECT agent_api.list_v1(%s, 'list_tag', %s::jsonb)",
                         (tok, json.dumps({"limit": 1, "after": cursor}))).fetchone()[0]
        assert [row["id"] for row in nxt["rows"]] == ["z"], nxt
        assert _err(lambda: ec.execute("SELECT agent_api.list_v1(%s, 'list_tag', %s::jsonb)",
                                       (tok, json.dumps({"after": {"_cursor": "AAAA"}})))) == ("22023", "BAD_ARGS:after")
    # Sol A: expire_stale_v1(1) under a stream of expired holds still reaches the expired outbox action.
    pending = cage.submit(tok, "op_w7h1_pend", 1001, 6000)
    for sid in range(1002, 1008):
        cage.submit(tok, f"op_w7h1_hold_{sid}", sid, 0, verb="hold_inv")
    cage.su("UPDATE pgcage.actions SET expires_at = clock_timestamp() - interval '1 minute'")
    with cage.conn(r.worker) as w:
        for _ in range(4):
            w.execute("SELECT pgcage_api.expire_stale_v1(1)")
            if _status(cage, pending["action_uid"])[0] == "EXPIRED":
                break
    assert _status(cage, pending["action_uid"])[0] == "EXPIRED"
    assert cage.su("SELECT count(*) FROM pgcage.actions WHERE status = 'ACTIVE'")[0][0] >= 2
    _manifest_ok(cage)


def test_w7_offline_spec_diff_and_oracle_bounds() -> None:
    base = tomllib.loads(_spec_toml("w7o1", delegation=True))
    # Sol A: an E.164 argument needs room for '+' and 7 digits.
    bad = json.loads(json.dumps(base))
    bad["verbs"]["refund"]["args"]["phone"] = {"type": "format", "format": "e164", "max_len": 7}
    with pytest.raises(SpecError, match="max_len"):
        parse_spec_dict(bad)
    bad["verbs"]["refund"]["args"]["phone"]["max_len"] = 8
    parse_spec_dict(bad)
    for v in (0, 65537):
        bad = json.loads(json.dumps(base))
        bad["delegation"]["max_grants_per_root"] = v
        with pytest.raises(SpecError, match="max_grants_per_root"):
            parse_spec_dict(bad)
    old = parse_spec_dict(base)
    assert "max_grants_per_root" not in old.to_canonical()["delegation"]  # default omitted: digests unchanged

    def cats(mutate: Callable[[dict[str, Any]], None]) -> set[tuple[str, str]]:
        raw = json.loads(json.dumps(base))
        mutate(raw)
        return {(c.category, c.target) for c in diff_specs(old, parse_spec_dict(raw)).changes}

    # Sol B-08 / Fable B-2: a shorter hold TTL lapses its interlock sooner (loosening); a longer one tightens.
    assert ("LOOSENING", "verbs.hold_inv.approval.ttl") in cats(lambda r: r["verbs"]["hold_inv"]["approval"].update(ttl="5m"))
    assert ("TIGHTENING", "verbs.hold_inv.approval.ttl") in cats(lambda r: r["verbs"]["hold_inv"]["approval"].update(ttl="30m"))
    assert ("LOOSENING", "verbs.refund.approval.ttl") in cats(lambda r: r["verbs"]["refund"]["approval"].update(ttl="30m"))
    # Opus B-1: a new argument on an existing verb widens what existing grants may send.
    got = cats(lambda r: r["verbs"]["refund"]["args"].update(memo={"type": "text", "max_len": 50, "default": ""}))
    assert got == {("LOOSENING", "verbs.refund.args.memo")}
    got = cats(lambda r: r["verbs"]["refund"]["args"].update(memo={"type": "text", "max_len": 50}))
    assert got == {("LOOSENING", "verbs.refund.args.memo"), ("TIGHTENING", "verbs.refund.args.memo")}
    assert cats(lambda r: r["delegation"].update(max_grants_per_root=2048)) == {("LOOSENING", "delegation.max_grants_per_root")}
    assert cats(lambda r: r["delegation"].update(max_grants_per_root=10)) == {("TIGHTENING", "delegation.max_grants_per_root")}
    # Sol A: the WAL oracle reads a hold pool's unit cap exactly as admission does (its count cap).
    spec = load_preset("orders_refunds")
    hold_pool = next(n for n, pl in spec.pools.items() if pl.kind == "hold")
    oracle = CommitOrderOracle(spec)
    oracle.tenant_limits[("acme", hold_pool)] = {"cap_units": 0, "cap_count": 2}
    oracle.ingest_wal_changes([
        ("0/1", 1, "BEGIN 1"),
        ("0/2", 1, f"table pgcage.actions: INSERT: id[bigint]:1 action_uid[uuid]:'00000000-0000-0000-0000-000000000001' "
                   f"tenant_id[text]:'acme' operation_id[text]:'op_h1' verb[text]:'hold_order' pool[text]:'{hold_pool}' "
                   "subject_key[text]:'1|i8:4:1001' amount[bigint]:0 status[text]:'ACTIVE' "
                   "expires_at[timestamp with time zone]:'2999-01-01 00:00:00+00' dispatch_uncertain[boolean]:false "
                   "claim_generation[integer]:0 attempts[integer]:0 grant_sha256[bytea]:'\\x00'"),
        ("0/3", 1, "COMMIT 1"),
    ])
    assert not [v for v in oracle.violations if v.invariant_id.startswith("INV1")], oracle.violations


def test_w7_verifier_one_slot_pool_and_key_column_guard() -> None:
    spec = parse_spec_dict(tomllib.loads("""
spec = 1
[cage]
role_prefix = "w7v"
tenancy = "single"
[tables.acct]
schema = "app"
table = "accounts"
owner = "w7v_tbl"
key = ["id"]
[tables.acct.columns]
id = "plain"
status = "plain"
[pools.ops]
kind = "outbox"
unit = "count"
window = "1h"
count = 1
[verbs.ping]
kind = "outbox"
table = "acct"
pool = "ops"
[verbs.ping.require.id]
eq = 42
[verbs.ping.approval]
mode = "auto"
ttl = "15m"
"""))
    report = verify_spec(spec, seed=7, self_test=False)
    assert report["passed"] is True, json.dumps(report, indent=2, default=str)[:3000]
    assert report["baseline"]["probe_failures"] == []


# ---------------------------------------------------------------------------
# Domain B
# ---------------------------------------------------------------------------

def test_w7_ledger_index_exact_set_matches_compiler() -> None:
    """Neon B-02: every compiler-rendered ledger index is pinned by an exact definition at capture AND check."""
    for spec in (load_preset("saas_support"), parse_spec_dict(tomllib.loads(_spec_toml("w7i1", delegation=True)))):
        comp = compile_spec(spec)
        rendered = {(f"pgcage.{t}", n) for n, t in re.findall(
            r"CREATE (?:UNIQUE )?INDEX (?:IF NOT EXISTS )?(\w+) ON (?:ONLY )?pgcage\.(\w+)", comp.full_install_sql)}
        exact = set(_EXPECTED_LEDGER_INDEX_EXACT) | (set(_DELEGATION_INDEX_EXACT) if spec.delegation_enabled else set())
        ir = {(ix.table, ix.name) for ix in (*LEDGER_INDEXES_V5, *(DELEGATION_INDEXES if spec.delegation_enabled else ()))}
        assert rendered == exact and ir <= exact, (rendered ^ exact, ir - exact)


def test_w7_ledger_attestation_subscriptions_sequences_nullability_and_unique_keys(pg: Any) -> None:
    cage = _install(pg, "w7l1")
    p, r = cage.p, cage.roles
    lock = capture_manifest_v7(cage.dsn(r.auditor), cage.spec)
    # Neon B-02: a same-name UNIQUE tombstone index would make every second tombstone fail.
    _tamper(cage, lock,
            "DROP INDEX pgcage.admin_events_revoke_tombstone_idx; "
            "CREATE UNIQUE INDEX admin_events_revoke_tombstone_idx ON pgcage.admin_events (id)",
            "DROP INDEX pgcage.admin_events_revoke_tombstone_idx; CREATE INDEX admin_events_revoke_tombstone_idx "
            "ON pgcage.admin_events (target) WHERE op = 'grant_revoked_tombstone'", "LEDGER_INDEX_DEF_DRIFT")
    # Sol B-04 / Fable B-3: sequence definition and persistence.
    _tamper(cage, lock, "ALTER SEQUENCE pgcage.admin_events_id_seq MAXVALUE 1000000",
            "ALTER SEQUENCE pgcage.admin_events_id_seq NO MAXVALUE", "LEDGER_SEQUENCE_DEF_DRIFT")
    _tamper(cage, lock, "ALTER SEQUENCE pgcage.actions_id_seq SET UNLOGGED",
            "ALTER SEQUENCE pgcage.actions_id_seq SET LOGGED", "LEDGER_SEQUENCE_DEF_DRIFT")
    # Sol B-05: exact compiler nullability in both directions.
    _tamper(cage, lock, "ALTER TABLE pgcage.tenant_limits ALTER COLUMN paused DROP NOT NULL",
            "ALTER TABLE pgcage.tenant_limits ALTER COLUMN paused SET NOT NULL", "LEDGER_COLUMN_NULLABLE")
    _tamper(cage, lock, "ALTER TABLE pgcage.tenant_limits ALTER COLUMN cap_units SET NOT NULL",
            "ALTER TABLE pgcage.tenant_limits ALTER COLUMN cap_units DROP NOT NULL", "LEDGER_COLUMN_DRIFT")
    # Sol B-02: a subscription mapping a ledger relation on a cage WITHOUT a journal (enabled or not).
    _tamper(cage, lock,
            "CREATE SUBSCRIPTION w7l1_sub CONNECTION 'dbname=nowhere' PUBLICATION nope "
            "WITH (connect = false, enabled = false, create_slot = false, slot_name = NONE); "
            "INSERT INTO pg_subscription_rel (srsubid, srrelid, srsubstate, srsublsn) "
            "SELECT oid, 'pgcage.tenant_limits'::regclass, 'r', NULL FROM pg_subscription WHERE subname = 'w7l1_sub'",
            "DROP SUBSCRIPTION w7l1_sub", "LEDGER_SUBSCRIPTION_TARGET")
    # Sol B-03: a DEFERRABLE (non-immediate) unique key proves nothing at cutover or at introspection.
    swap = (f'ALTER TABLE "{p}_app".invoices DROP CONSTRAINT invoices_pkey, '
            "ADD CONSTRAINT invoices_pkey UNIQUE (org, id) DEFERRABLE")
    cage.su(swap)
    assert cage.su("SELECT pgcage._tc_inv()") == [(False,)]
    with pytest.raises(SpecError, match="immediate"):
        introspect_spec_tables(cage.dsn(), cage.spec)
    cage.su(f'ALTER TABLE "{p}_app".invoices DROP CONSTRAINT invoices_pkey, ADD PRIMARY KEY (org, id)')
    assert cage.su("SELECT pgcage._tc_inv()") == [(True,)]
    # Sol B-01 / B-07: disarm and rebind take the durability floor after the coordination lock and need the anchor.
    for sql_text in (render_disarm_sql(cage.spec, force_on_live=True), render_rebind_sql(cage.spec)):
        body = re.search(r"DO \$pgcage_(disarm|rebind)\$", sql_text)
        assert body and sql_text.index("mig_trylock") < sql_text.index(_DURABILITY_FLOOR) < body.start()
        assert "set_config('standard_conforming_strings', 'on', true)" in sql_text
        assert "INTO STRICT v_" in sql_text and "install_meta LIMIT 1" not in sql_text
    with cage.conn() as c:
        c.execute("CREATE TEMP TABLE meta AS SELECT * FROM pgcage.install_meta; DELETE FROM pgcage.install_meta")
        with pytest.raises(psycopg.errors.NoDataFound):
            c.execute(render_rebind_sql(cage.spec))
        c.execute("ROLLBACK")
        c.execute("INSERT INTO pgcage.install_meta SELECT * FROM meta")
    cage.su(render_rebind_sql(cage.spec))
    assert cage.su("SELECT count(*) FROM pgcage.admin_events WHERE op = 'rebind'") == [(1,)]
    _manifest_ok(cage)


def test_w7_journal_subscription_route_through_admin_only_memberships(pg: Any) -> None:
    cage = _install(pg, "w7s1", journal=True)
    p, db = cage.p, cage.db
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    # Neon B-01: ADMIN-only edges (self-grantable INHERIT at attack time) reach DATABASE CREATE and journal INSERT.
    _tamper(cage, lock,
            f"CREATE ROLE {p}_dbc NOLOGIN; GRANT CREATE ON DATABASE {db} TO {p}_dbc; "
            f"CREATE ROLE {p}_sub LOGIN NOINHERIT; GRANT pg_create_subscription TO {p}_sub; "
            f"GRANT {p}_dbc TO {p}_sub WITH INHERIT FALSE, SET FALSE, ADMIN TRUE; "
            f"GRANT {p}_proj TO {p}_sub WITH INHERIT FALSE, SET FALSE, ADMIN TRUE",
            f"DROP ROLE {p}_sub; REVOKE CREATE ON DATABASE {db} FROM {p}_dbc; DROP ROLE {p}_dbc",
            "SESSION_REPLICATION_ROLE_GRANTED")



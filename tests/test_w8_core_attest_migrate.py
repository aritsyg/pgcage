"""Live PostgreSQL 18.7 regressions for Wave 8 Round 5 Track 1 (W8-FIX-AB: Domains A + B).

Domain A: NULL-safe journal built-in allowlist (PG 16/17), outbound journal FKs, list cursors of control and
MCP-forbidden characters, PG 18 `NOT NULL NOT VALID` on bound columns, uncertain work behind a pause or hold, the
revoked deciding grant sweep, 4 x 256-byte composite subject keys, verifier floor seeds, contended-revoke oracle.
Domain B: the v0.4 upgrade loosening gate and external reader grants, ledger identity / sequence binding, role and
database setting scopes, the journal lock at migrate, starter introspection of a deferrable key.
"""

from __future__ import annotations

import json
import tomllib
from typing import Any, Callable

import psycopg
import pytest

from pgcage.compiler import compile_spec, introspect_spec_tables, journal_owner_code_sql
from pgcage.installer import LoginPasswords, install_v5
from pgcage.migrator import MigrationError, diff_specs, plan_spec_migration
from pgcage.pg_harness import create_ephemeral_pg
from pgcage.spec import SpecError, decode_subject_key, encode_subject_key, parse_spec_dict, preset_toml_text
from pgcage.tokens import token_sha256
from pgcage.v5_manifest import capture_manifest_v7
from pgcage.v5_runtime import _has_forbidden_text, introspect_init_toml
from pgcage.verifier import verify_spec
from pgcage.wal_oracle import CommitOrderOracle
from tests.test_v08_core_hardening import Cage, _err, _install, _manifest_ok, _prepare_app, _spec_toml
from tests.test_w7_core_attest_migrate import _custom, _fails, _status, _tamper

pytestmark = pytest.mark.needs_pg


@pytest.fixture(scope="module")
def pg() -> Any:
    with create_ephemeral_pg() as cluster:
        yield cluster


def _as(cage: Cage, role: str, sql_text: str) -> None:
    with psycopg.connect(cage.dsn(role, "pw"), autocommit=True) as c:
        c.execute(sql_text)


# ---------------------------------------------------------------------------
# Domain A
# ---------------------------------------------------------------------------

def test_w8_journal_allowlist_is_null_safe_and_outbound_fks_are_owner_code(pg: Any) -> None:
    cage = _install(pg, "w8j1", journal=True)
    p, jown, j = cage.p, f"{cage.p}_jown", f'"{cage.p}_jl".postings'
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    # Neon A-01 / B-01: on PG 16/17 `to_regprocedure('pg_catalog.uuidv7()')` is NULL; a NULL allowlist element must not
    # turn the non-immutable built-in check UNKNOWN (simulated on PG 18 with a routine no server has).
    _as(cage, jown, f"ALTER TABLE {j} ADD COLUMN sc text DEFAULT pg_catalog.set_config('synchronous_commit', 'off', true)")
    j_oid = cage.su(f"SELECT '{j}'::regclass::oid")[0][0]
    sql_text = journal_owner_code_sql(str(j_oid))
    absent = sql_text.replace("to_regprocedure('pg_catalog.uuidv7()')", "to_regprocedure('pg_catalog.uuidv7_absent()')")
    assert absent != sql_text and cage.su("SELECT pg_catalog.to_regprocedure('pg_catalog.uuidv7_absent()')") == [(None,)]
    assert [code for code, _ in cage.su(absent)] == ["JOURNAL_OWNER_CODE"]
    _as(cage, jown, f"ALTER TABLE {j} DROP COLUMN sc")
    assert cage.su(absent) == []
    # Opus A-1 / Fable: an outbound FK runs the referenced table's planner-folded predicates as the journal owner inside
    # the projector's INSERT; only the bijection FK to the receipts may leave the journal.
    plant = (f'CREATE TABLE "{p}_jl".refs (id integer PRIMARY KEY); INSERT INTO "{p}_jl".refs VALUES (1); '
             f'ALTER TABLE {j} ADD COLUMN ref integer REFERENCES "{p}_jl".refs (id)')
    unplant = f'ALTER TABLE {j} DROP COLUMN ref; DROP TABLE "{p}_jl".refs'
    _as(cage, jown, plant)
    assert cage.su("SELECT pgcage._journal_contract_check()") == [(False,)]
    _as(cage, jown, unplant)
    _tamper(cage, lock, plant, unplant, "JOURNAL_OWNER_CODE", as_role=jown)
    assert cage.su("SELECT pgcage._journal_contract_check()") == [(True,)]
    # Install refuses a journal that carries one already.
    db = _prepare_app(pg, "w8j2", journal=True)
    with psycopg.connect(pg.dsn("w8j2_jown", "pw", db), autocommit=True) as c:
        c.execute(plant.replace(p, "w8j2"))
    spec = parse_spec_dict(tomllib.loads(_spec_toml("w8j2", journal=True)))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    with pytest.raises(psycopg.Error, match="JOURNAL_CONTRACT_DRIFT"):
        install_v5(pg.superuser_dsn(db), comp, passwords=LoginPasswords.generate())


_TAG = """
[tables.tag]
schema = "w8c1_app"
table = "tags"
owner = "w8c1_tbl"
tenant = "org"
key = ["org", "id"]

[tables.tag.columns]
org = "plain"
id = "plain"

[tables.tag.readers.list_tag]
mode = "list"

[verbs.hold_tag]
kind = "hold"
table = "tag"
pool = "holds"

[verbs.hold_tag.approval]
mode = "auto"
ttl = "15m"
"""


def test_w8_list_cursors_round_trip_and_composite_subject_keys_fit(pg: Any) -> None:
    db = _prepare_app(pg, "w8c1")
    wide_org, wide_id = "o" * 256, "k" * 256
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute("CREATE TABLE w8c1_app.tags (org text NOT NULL, id text COLLATE \"C\" NOT NULL, PRIMARY KEY (org, id)); "
                  "ALTER TABLE w8c1_app.tags OWNER TO w8c1_tbl")
        c.execute("INSERT INTO w8c1_app.tags VALUES ('t1', repeat(chr(1), 1400)), ('t1', 'inv' || chr(8232) || '01'), "
                  "('t1', 'z'), (%s, %s)", (wide_org, wide_id))
    spec = parse_spec_dict(tomllib.loads(_spec_toml("w8c1", extra=_TAG)))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    pw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(db), comp, passwords=pw)
    cage = Cage(pg=pg, p="w8c1", db=db, spec=spec, comp=comp, pw=pw, roles=comp.roles)
    # Neon A-02: a 1,400-control-character key (1,872-octet cursor, 8,410 bytes once JSON-escaped) pages on.
    # Sol D-5 / Neon D-06: a key with U+2028 is emitted opaque, so the MCP edge (no U+2028 in arguments) can echo it.
    tok = cage.mint_agent(scopes=("verb:refund", "read:list_tag"))
    seen, after = [], None
    with cage.conn(cage.roles.exec) as ec:
        for i in range(3):
            args = {"limit": 1, **({"after": after} if after else {})}
            page = ec.execute("SELECT agent_api.list_v1(%s, 'list_tag', %s::jsonb)", (tok, json.dumps(args))).fetchone()[0]
            seen += [row["id"] for row in page["rows"]]
            after = page["next_after"]
            assert i == 2 or set(after) == {"_cursor"} and len(after["_cursor"]) <= 4096, after
            assert not _has_forbidden_text(after), after
    assert seen == [chr(1) * 1400, "inv" + chr(8232) + "01", "z"], [s[:8] for s in seen]
    # Sol A-5: two 256-byte text key components (527-byte frame) fit the ledger, and four (1,053 bytes) the codec.
    wide = cage.mint_agent(actor="wide", tenant=wide_org, scopes=("verb:hold_tag",))
    held = cage.submit(wide, "op_w8c1_wide", wide_id, 0, verb="hold_tag")
    assert held["status"] == "ACTIVE", held
    assert cage.su("SELECT octet_length(subject_key) FROM pgcage.actions WHERE action_uid = %s", (held["action_uid"],)) == [(527,)]
    four = [("text", "x" * 256)] * 4
    framed = encode_subject_key(four)
    assert len(framed) == 1053 and decode_subject_key(framed) == [("t", "x" * 256)] * 4
    with pytest.raises(ValueError, match="1100"):
        decode_subject_key("1|" + "|".join(["t:256:" + "x" * 256] * 3 + ["t:400:" + "x" * 400]))
    _manifest_ok(cage)


def test_w8_unvalidated_not_null_and_deferrable_starter_keys_are_refused(pg: Any) -> None:
    cage = _install(pg, "w8n1")
    inv = f'"{cage.p}_app".invoices'
    # Neon A-03 / Sol B-4: PG 18 `NOT NULL NOT VALID` sets attnotnull but historical NULLs may remain.
    cage.su(f"ALTER TABLE {inv} ALTER COLUMN refunded_cents DROP NOT NULL; "
            f"ALTER TABLE {inv} ADD CONSTRAINT inv_ref_nn NOT NULL refunded_cents NOT VALID")
    assert cage.su("SELECT attnotnull FROM pg_attribute WHERE attrelid = %s::regclass AND attname = 'refunded_cents'",
                   (inv,)) == [(True,)]
    assert cage.su("SELECT pgcage._tc_inv()") == [(False,)]
    with pytest.raises(SpecError, match="must be NOT NULL"):
        introspect_spec_tables(cage.dsn(), cage.spec)
    cage.su(f"ALTER TABLE {inv} VALIDATE CONSTRAINT inv_ref_nn")
    assert cage.su("SELECT pgcage._tc_inv()") == [(True,)]
    introspect_spec_tables(cage.dsn(), cage.spec)
    # Sol B-6: `pgcage init` never proposes a key that install refuses (a lone DEFERRABLE primary key).
    cage.su(f'CREATE TABLE "{cage.p}_app".dpk (tenant_id text NOT NULL, id bigint NOT NULL, PRIMARY KEY (id) DEFERRABLE)')
    with pytest.raises(SpecError, match="immediate UNIQUE index"):
        introspect_init_toml(cage.dsn(), [f"{cage.p}_app.dpk"])
    cage.su(f'CREATE UNIQUE INDEX dpk_id ON "{cage.p}_app".dpk (id)')
    assert 'key = ["id"]' in introspect_init_toml(cage.dsn(), [f"{cage.p}_app.dpk"])


def test_w8_sweeper_reconciles_blocked_uncertain_work_and_revoked_deciding_grants(pg: Any) -> None:
    cage = _custom(pg, "w8s1", lambda raw: raw["verbs"]["refund"].update(blocked_by=["hold_inv"]))
    r = cage.roles
    tok = cage.mint_agent(scopes=("verb:refund", "verb:hold_inv", "read:get_inv"))
    ap = cage.mint_approver("boss")

    def sweep() -> None:
        with cage.conn(r.worker) as w:
            w.execute("SELECT pgcage_api.expire_stale_v1(10)")

    # Sol A-2: approved by B, B revoked, a live hold keeps it from any claim: the sweep settles it (not its TTL).
    z = cage.submit(tok, "op_w8s1_z", 1001, 6000)
    with cage.conn(r.approver) as ac:
        item = next(i for i in ac.execute("SELECT pgcage_api.list_pending_v1(%s, NULL, 50)", (ap,)).fetchone()[0]["items"]
                    if i["action_uid"] == z["action_uid"])
        ac.execute("SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED', 'ok', %s)", (ap, z["action_uid"], item["display_digest"]))
    assert cage.submit(tok, "op_w8s1_h1", 1001, 0, verb="hold_inv")["status"] == "ACTIVE"
    with cage.conn(r.approver_issuer) as c:
        assert c.execute("SELECT pgcage_api.revoke_approver_grant_v1(%s)", (token_sha256(ap),)).fetchone()[0] is True
    assert _status(cage, z["action_uid"]) == ("APPROVED", None)
    sweep()
    assert _status(cage, z["action_uid"]) == ("FAILED", "GRANT_REVOKED")
    # Sol A-1: uncertain APPROVED work behind a live hold, then behind a paused pool, reaches RECONCILE_REQUIRED.
    x, y = (cage.submit(tok, f"op_w8s1_{n}", sid, 100) for n, sid in (("x", 1002), ("y", 1003)))
    with cage.conn(r.worker) as w:
        for _ in range(2):
            c = cage.claim(w)
            assert w.execute("SELECT pgcage_api.fail_v1(%s::uuid, %s, 'timeout', false, true)",
                             (c["action_uid"], c["claim_generation"])).fetchone()[0] == "APPROVED"
    clean = cage.submit(tok, "op_w8s1_w", 1004, 100)
    uncertain = cage.su("SELECT action_uid::text FROM pgcage.actions WHERE dispatch_uncertain AND status = 'APPROVED'")
    assert {u for (u,) in uncertain} == {x["action_uid"], y["action_uid"]}
    assert cage.submit(tok, "op_w8s1_h3", 1003, 0, verb="hold_inv")["status"] == "ACTIVE"
    sweep()
    assert [_status(cage, a["action_uid"])[0] for a in (x, y, clean)] == ["APPROVED", "RECONCILE_REQUIRED", "APPROVED"]
    with cage.conn(r.admin) as a:
        a.execute("SELECT pgcage_api.set_tenant_limits_v1('t1', 'money', NULL, NULL, true, 'incident')")
    sweep()
    assert [_status(cage, a["action_uid"])[0] for a in (x, y, clean)] == ["RECONCILE_REQUIRED", "RECONCILE_REQUIRED", "APPROVED"]
    assert cage.su("SELECT bool_and(dispatch_uncertain) FROM pgcage.actions WHERE status = 'RECONCILE_REQUIRED'") == [(True,)]


def test_w8_verifier_seeds_floor_above_min_after_and_oracle_defers_contended_revokes() -> None:
    # Sol A-7: a floor above the fixed 500,000 seed made the positive baseline probe impossible.
    spec = parse_spec_dict(tomllib.loads("""
spec = 1
[cage]
role_prefix = "w8f"
tenancy = "single"
[tables.acct]
schema = "app"
table = "accounts"
owner = "w8f_tbl"
key = ["id"]
[tables.acct.columns]
id = "plain"
balance = "plain"
[pools.money]
kind = "outbox"
unit = "cents"
window = "1h"
cap = 1000000
count = 100
[verbs.debit]
kind = "outbox"
table = "acct"
pool = "money"
amount_arg = "amount_cents"
[verbs.debit.args.amount_cents]
type = "int"
min = 1
max = 1000
[verbs.debit.floor]
balance = "balance"
min_after = 750000
[verbs.debit.approval]
mode = "auto"
max_single = 1000
ttl = "15m"
"""))
    report = verify_spec(spec, seed=7, self_test=False)
    assert report["passed"] is True, json.dumps(report, indent=2, default=str)[:3000]
    # Sol A-6: a revocation the harness marks contended may leave a locked row to the follow-up sweep; any other
    # revocation must cascade in its own commit, and an unsettled leftover is still flagged.
    ospec = parse_spec_dict(tomllib.loads(_spec_toml("w8or")))
    row = ("id[bigint]:1 action_uid[uuid]:'11111111-1111-1111-1111-111111111111' tenant_id[text]:'t1' verb[text]:'refund' "
           "pool[text]:'money' amount[bigint]:10 status[text]:'{st}' attempts[integer]:0 claim_generation[integer]:0 "
           "grant_sha256[bytea]:'\\xab' requested_by[text]:'bot1' on_behalf_of[text]:null approved_by[text]:null "
           "dispatch_uncertain[boolean]:false created_at[timestamp with time zone]:'2026-12-01 10:00:00+00' "
           "updated_at[timestamp with time zone]:'2026-12-01 10:00:00+00' "
           "expires_at[timestamp with time zone]:'2026-12-01 10:15:00+00' executed_at[timestamp with time zone]:null")
    g = ("token_sha256[bytea]:'\\xab' tenant_id[text]:'t1' actor[text]:'bot1' on_behalf_of[text]:null "
         "scopes[text[]]:'{{verb:refund}}' pool_caps[jsonb]:null revoked_at[timestamp with time zone]:{rev}")
    admit_revoke = [
        ("0/1", 1, "BEGIN 1"), ("0/2", 1, "table pgcage.grants: INSERT: " + g.format(rev="null")),
        ("0/3", 1, "table pgcage.actions: INSERT: " + row.format(st="APPROVED")), ("0/4", 1, "COMMIT 1"),
        ("0/5", 2, "BEGIN 2"), ("0/6", 2, "table pgcage.grants: UPDATE: old-key: " + g.format(rev="null")
                                + " new-tuple: " + g.format(rev="'2026-12-01 10:01:00+00'")), ("0/7", 2, "COMMIT 2"),
    ]
    settle = [("0/8", 3, "BEGIN 3"), ("0/9", 3, "table pgcage.actions: UPDATE: old-key: " + row.format(st="APPROVED")
                                       + " new-tuple: " + row.format(st="FAILED")), ("0/10", 3, "COMMIT 3")]

    def run(contended: bool, tail: list[tuple[str, int, str]]) -> set[str]:
        o = CommitOrderOracle(ospec)
        if contended:
            o.allow_contended_revoke(bytes.fromhex("ab"))
        o.ingest_wal_changes(admit_revoke + tail)
        o.flag_unsettled_revokes()
        return {v.invariant_id for v in o.violations}

    assert run(False, settle) == {"INV6_REVOKE_CASCADE_MISSED"}
    assert run(True, settle) == set()
    assert run(True, []) == {"INV6_REVOKE_CASCADE_MISSED"}


# ---------------------------------------------------------------------------
# Domain B
# ---------------------------------------------------------------------------



def _orders_raw(**orders: Any) -> dict[str, Any]:
    raw = tomllib.loads(preset_toml_text("orders_refunds"))
    raw["tables"]["orders"].update(orders)
    return raw






def test_w8_ledger_identity_and_role_setting_scopes_are_attested(pg: Any) -> None:
    cage = _install(pg, "w8l1")
    r, db = cage.roles, cage.db
    lock = capture_manifest_v7(cage.dsn(r.auditor), cage.spec)
    # Sol B-2 / Neon B-02: a detached identity with a same-name standalone sequence, then a cross-wired nextval.
    detach = (f"ALTER TABLE pgcage.admin_events ALTER COLUMN id DROP IDENTITY; CREATE SEQUENCE pgcage.admin_events_id_seq AS bigint; "
              f'ALTER SEQUENCE pgcage.admin_events_id_seq OWNER TO "{r.owner}"; '
              f'GRANT SELECT, USAGE ON SEQUENCE pgcage.admin_events_id_seq TO "{r.ops_fn}"')
    reattach = ("DROP SEQUENCE pgcage.admin_events_id_seq; "
                "ALTER TABLE pgcage.admin_events ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY; "
                "SELECT setval('pgcage.admin_events_id_seq', GREATEST((SELECT max(id) FROM pgcage.admin_events), 1)); "
                f'GRANT SELECT, USAGE ON SEQUENCE pgcage.admin_events_id_seq TO "{r.ops_fn}"')
    _tamper(cage, lock, detach, reattach, "LEDGER_IDENTITY_DRIFT")
    _tamper(cage, lock, detach, reattach, "LEDGER_SEQUENCE_UNBOUND")
    _tamper(cage, lock, detach + "; ALTER TABLE pgcage.admin_events ALTER COLUMN id SET DEFAULT nextval('pgcage.actions_id_seq')",
            "ALTER TABLE pgcage.admin_events ALTER COLUMN id DROP DEFAULT; " + reattach, "LEDGER_UNEXPECTED_DEFAULT")
    # Sol B-3: swapping a value between the cluster-wide and the per-database scope changes the effective setting.
    w = r.worker
    cage.su(f'ALTER ROLE "{w}" SET work_mem = \'4MB\'; ALTER ROLE "{w}" IN DATABASE "{db}" SET work_mem = \'8MB\'; '
            f"ALTER ROLE ALL SET work_mem = '2MB'; ALTER DATABASE \"{db}\" SET work_mem = '16MB'")
    try:
        lock2 = capture_manifest_v7(cage.dsn(r.auditor), cage.spec)
        cage.su(f'ALTER ROLE "{w}" SET work_mem = \'8MB\'; ALTER ROLE "{w}" IN DATABASE "{db}" SET work_mem = \'4MB\'; '
                f"ALTER ROLE ALL SET work_mem = '16MB'; ALTER DATABASE \"{db}\" SET work_mem = '2MB'")
        assert {"ROLE_SETTING_DRIFT", "DB_SETTING_DRIFT"} <= _fails(cage, lock2)
        cage.su(f'ALTER ROLE "{w}" SET work_mem = \'4MB\'; ALTER ROLE "{w}" IN DATABASE "{db}" SET work_mem = \'8MB\'; '
                f"ALTER ROLE ALL SET work_mem = '2MB'; ALTER DATABASE \"{db}\" SET work_mem = '16MB'")
        assert not _fails(cage, lock2)
    finally:
        cage.su(f'ALTER ROLE "{w}" RESET work_mem; ALTER ROLE "{w}" IN DATABASE "{db}" RESET work_mem; '
                f'ALTER ROLE ALL RESET work_mem; ALTER DATABASE "{db}" RESET work_mem')
    assert not _fails(cage, lock)


def test_w8_migrate_pins_an_enrolled_journal_before_its_final_contract_read(pg: Any) -> None:
    """Sol B-5: the journal owner's ACCESS SHARE lock (NOWAIT) covers the final contract read through COMMIT."""
    cage = _install(pg, "w8m1", journal=True)
    raw = tomllib.loads(_spec_toml(cage.p, journal=True))
    raw["pools"]["money"]["cap"] = 2_000_000
    new = parse_spec_dict(raw)
    mig = plan_spec_migration(cage.spec, new, from_rev=1, table_info=introspect_spec_tables(cage.dsn(), new),
                              allow_loosening=True, reason="raise cap")
    assert mig.sql.index("$mig_journal_lock$") < mig.sql.index("$mig_journal$")
    with psycopg.connect(cage.dsn(f"{cage.p}_jown", "pw")) as ddl:  # contract-changing DDL in flight
        ddl.execute(f'LOCK TABLE "{cage.p}_jl".postings IN ACCESS EXCLUSIVE MODE')
        assert _err(lambda: cage.su(mig.sql)) == ("55P03", f'could not obtain lock on relation "{cage.p}_jl.postings"')
        ddl.rollback()
    cage.su(mig.sql)
    cage.spec = new
    _manifest_ok(cage)

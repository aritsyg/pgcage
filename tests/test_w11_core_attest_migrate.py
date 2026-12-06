"""Live PostgreSQL 18.7 regressions for Wave 11 Round 8 Track 1 (W11-FIX-AB: Domains A + B).

AB-1 approvals abort at COMMIT once the admitting grant is revoked; AB-2a strict ISO-8601 temporal predicate literals;
AB-3 FK-peer CHECK constraints and expression partition keys run projector-side owner code; AB-4a definer routines over
bound views and PUBLIC journal views; AB-5 upgraded in-flight v0.4 refunds keep reserving the ceiling; AB-9 empty enums
in `pgcage init`; AB-10 subject-key component bounds; AB-12a the verifier solves ISO-date bounds on plain columns.
"""

from __future__ import annotations

import json
import tomllib
from typing import Any

import psycopg
import pytest

from pgcage.compiler import _validate_predicate_literal_type, compile_spec, introspect_spec_tables
from pgcage.installer import LoginPasswords, install_v5
from pgcage.pg_harness import create_ephemeral_pg
from pgcage.spec import PredicateSpec, SpecError, decode_subject_key, encode_subject_key, parse_spec_dict
from pgcage.tokens import AGENT_SCOPES, new_token, token_sha256
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7
from pgcage.v5_runtime import introspect_init_toml
from pgcage.verifier import _REPLICA_TABLES, _iso_date_ordered, _pred_seed, logical_verify_cluster, verify_spec
from pgcage.wal_oracle import CommitOrderOracle
from tests.test_v08_core_hardening import Cage, _err, _install, _prepare_app, _spec_toml, _status
from tests.test_w7_core_attest_migrate import _fails, _tamper
from tests.test_w8_core_attest_migrate import _orders_raw
from tests.test_w10_core_attest_migrate import _as, _install_err

pytestmark = pytest.mark.needs_pg

CODE = "PROJECTOR_RUNS_OWNER_CODE"


@pytest.fixture(scope="module")
def pg() -> Any:
    with create_ephemeral_pg() as cluster:
        yield cluster


class _LogicalPG:
    """`Cage` adapter over a throwaway `wal_level = logical` cluster (the verifier's own)."""

    def __init__(self, cluster: Any) -> None:
        self.c = cluster

    def superuser_dsn(self, db: str = "postgres") -> str:
        return self.c.dsn(dbname=db)

    def dsn(self, user: str, password: str, db: str = "postgres") -> str:
        return self.c.dsn(user, password, db)


# ---------------------------------------------------------------------------
# Domain A
# ---------------------------------------------------------------------------

def test_w11_approval_aborts_at_commit_when_the_admitting_grant_was_revoked_meanwhile() -> None:
    """AB-1: an approver transaction open across the requester grant's revocation aborts at COMMIT (P0409
    GRANT_REVOKED), so WAL never shows INV6_APPROVE_AFTER_REVOKE; DENIED and an expired-but-unrevoked grant are
    unaffected. Positive control: firing the deferred check early still lets the oracle see the late approval."""
    with logical_verify_cluster() as lc:
        cage = _install(_LogicalPG(lc), "w11a", check=False)
        r = cage.roles
        cage.su("; ".join(f"ALTER TABLE {t} REPLICA IDENTITY FULL" for t in _REPLICA_TABLES))
        cage.su("SELECT pg_create_logical_replication_slot('w11a', 'test_decoding')")
        decide = "SELECT pgcage_api.decide_v1(%s, %s::uuid, %s)"
        ap = cage.mint_approver("carol")

        def revoke(tok: str) -> None:
            with cage.conn(r.agent_issuer) as ic:
                assert ic.execute("SELECT pgcage_api.revoke_agent_grant_v1(%s)", (token_sha256(tok),)).fetchone()[0] is True

        def approve_across_revocation(tok: str, uid: str, *, early: bool) -> tuple[str, str]:
            with cage.conn(r.approver, autocommit=False) as ac:
                assert ac.execute(decide, (ap, uid, "APPROVED")).fetchone()[0]["decision"] == "APPROVED"
                if early:
                    ac.execute("SET CONSTRAINTS ALL IMMEDIATE")
                revoke(tok)  # parks on the approver's row lock for 250 ms, then commits
                return _err(ac.commit)

        tok = cage.mint_agent()
        a1, a2 = (cage.submit(tok, f"op_w11a_{i:04d}", 1001 + i, 20000) for i in range(2))
        assert approve_across_revocation(tok, a1["action_uid"], early=False) == ("P0409", "GRANT_REVOKED")
        assert _status(cage, a1["action_uid"]) == ("AWAITING_APPROVAL", None)  # parked: the revocation skipped it
        assert _status(cage, a2["action_uid"])[0] == "FAILED"
        with cage.conn(r.approver) as ac:
            assert _err(lambda: ac.execute(decide, (ap, a1["action_uid"], "APPROVED"))) == ("P0409", "GRANT_REVOKED")
            assert ac.execute(decide, (ap, a1["action_uid"], "DENIED")).fetchone()[0]["decision"] == "DENIED"

        # Expiry alone never voids an admitted action: approving under an expired, unrevoked grant still commits.
        tok2 = cage.mint_agent(actor="bot2")
        b1 = cage.submit(tok2, "op_w11a_b001", 1010, 20000)
        cage.su("UPDATE pgcage.grants SET minted_at = minted_at - interval '2 hours', "
                "expires_at = clock_timestamp() - interval '1 second' WHERE token_sha256 = %s", (token_sha256(tok2),))
        with cage.conn(r.approver, autocommit=False) as ac:
            assert ac.execute(decide, (ap, b1["action_uid"], "APPROVED")).fetchone()[0]["decision"] == "APPROVED"
        assert _status(cage, b1["action_uid"]) == ("APPROVED", None)

        tok3 = cage.mint_agent(actor="bot3")
        c1 = cage.submit(tok3, "op_w11a_c001", 1020, 20000)
        assert approve_across_revocation(tok3, c1["action_uid"], early=True) == ("OK", "")
        assert _status(cage, c1["action_uid"]) == ("APPROVED", None)

        oracle = CommitOrderOracle(cage.spec)
        for t in (tok, tok3):
            oracle.allow_contended_revoke(token_sha256(t))
        rows = cage.su("SELECT lsn::text, xid::text, data FROM pg_logical_slot_get_changes('w11a', NULL, NULL)")
        oracle.ingest_wal_changes([(lsn, int(xid), data) for lsn, xid, data in rows])
        late = [v for v in oracle.violations if v.invariant_id == "INV6_APPROVE_AFTER_REVOKE"]
        assert [v.message.split()[1] for v in late] == [str(c1["action_id"])], [v.to_dict() for v in oracle.violations]


def _plant_probe(p: str, name: str) -> tuple[str, str, str]:
    """(plant as the table owner, revert, what the refusal names) for the W11R8 live probes."""
    s, inv = f'"{p}_app"', f'"{p}_app".invoices'
    return {
        # Probe A: an outbound FK to a partitioned peer; the RI check plans it and folds a partition's CHECK.
        "partition_check": (
            f"CREATE FUNCTION {s}.g(bigint) RETURNS boolean IMMUTABLE LANGUAGE sql AS 'SELECT true'; "
            f"CREATE TABLE {s}.cu (id bigint PRIMARY KEY) PARTITION BY RANGE (id); "
            f"CREATE TABLE {s}.cu1 PARTITION OF {s}.cu FOR VALUES FROM (0) TO (1000000); "
            f"ALTER TABLE {s}.cu1 ADD CONSTRAINT cu1_g CHECK ({s}.g(id)); "
            f"ALTER TABLE {inv} ADD COLUMN cu_id bigint REFERENCES {s}.cu",
            f"ALTER TABLE {inv} DROP COLUMN cu_id; DROP TABLE {s}.cu; DROP FUNCTION {s}.g(bigint)",
            f"constraint cu1_g on {p}_app.cu1"),
        # Probe B3: an inbound FK from a child partitioned on an owner-code expression.
        "partition_key": (
            f"CREATE FUNCTION {s}.k(text) RETURNS text IMMUTABLE LANGUAGE sql AS 'SELECT $1'; "
            f"CREATE TABLE {s}.li (org text, inv_id bigint, tag text, FOREIGN KEY (org, inv_id) REFERENCES {inv}) "
            f"PARTITION BY LIST (({s}.k(tag))); CREATE TABLE {s}.li1 PARTITION OF {s}.li DEFAULT",
            f"DROP TABLE {s}.li; DROP FUNCTION {s}.k(text)", f"partition key on {p}_app.li"),
    }[name]


def test_w11_projector_owner_code_covers_fk_peer_checks_and_partition_keys(pg: Any) -> None:
    """AB-3: install, lock and check refuse a peer CHECK or partition key on owner code; built-in CHECKs, a plain-enum
    CHECK and a built-in expression partition key (`lower(status)`) on FK peers stay allowed."""
    p = "w11f"
    db = _prepare_app(pg, p)
    s, inv = f'"{p}_app"', f'"{p}_app".invoices'
    with psycopg.connect(pg.dsn(f"{p}_tbl", "pw", db), autocommit=True) as c:
        c.execute(f"""
            CREATE TYPE {s}.st AS ENUM ('a', 'b');
            CREATE TABLE {s}.acct (org text, id bigint, amount bigint CHECK (amount > 0), st {s}.st CHECK (st <> 'b'),
                                   PRIMARY KEY (org, id));
            ALTER TABLE {inv} ADD COLUMN acct_id bigint, ADD FOREIGN KEY (org, acct_id) REFERENCES {s}.acct;
            CREATE TABLE {s}.ev (org text, inv_id bigint, status text, FOREIGN KEY (org, inv_id) REFERENCES {inv})
              PARTITION BY LIST (lower(status));
            CREATE TABLE {s}.ev1 PARTITION OF {s}.ev DEFAULT;
        """)
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p)))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    pw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(db), comp, passwords=pw)
    cage = Cage(pg=pg, p=p, db=db, spec=spec, comp=comp, pw=pw, roles=comp.roles)
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), spec)
    assert not _fails(cage, lock)
    for name in ("partition_check", "partition_key"):
        plant, revert, what = _plant_probe(p, name)
        _as(cage, f"{p}_tbl", plant)
        try:
            hits = [f.message for f in check_manifest_v7(cage.dsn(cage.roles.auditor), lock, spec=spec).findings
                    if f.code == CODE]
            assert any(what in m for m in hits), (name, hits)
        finally:
            _as(cage, f"{p}_tbl", revert)
        _tamper(cage, lock, plant, revert, CODE, as_role=f"{p}_tbl")
    for i, name in enumerate(("partition_check", "partition_key")):
        q = f"w11g{i}"
        code, msg = _install_err(pg, q, _plant_probe(q, name)[0])
        assert (code, msg) == ("55000", f"{CODE}:inv:{_plant_probe(q, name)[2]}"), (name, code, msg)


def test_w11_definer_routines_over_bound_views_and_public_journal_views_fail(pg: Any) -> None:
    """AB-4a: a SECURITY DEFINER routine `exec` can run, owned by a role that only reads a definer view over a bound
    table, fails FOREIGN_SECDEF_CALLABLE; a PUBLIC view over the journal fails JOURNAL_PUBLIC_GRANT. Control: a
    projector-owned definer wrapper gains nothing (the projector routines gate on session_user) and is flagged anyway."""
    cage = _install(pg, "w11v", journal=True)
    p, s, inv, jl = cage.p, f'"{cage.p}_app"', f'"{cage.p}_app".invoices', f'"{cage.p}_jl"'
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    _tamper(cage, lock,
            f"CREATE ROLE {p}_vx NOLOGIN; CREATE VIEW {s}.dv AS SELECT org, id FROM {inv}; "
            f"GRANT USAGE ON SCHEMA {s} TO {p}_vx; GRANT SELECT ON {s}.dv TO {p}_vx; "
            f"CREATE FUNCTION public.w11_peek() RETURNS bigint SECURITY DEFINER LANGUAGE sql AS 'SELECT count(*) FROM {s}.dv'; "
            f"ALTER FUNCTION public.w11_peek() OWNER TO {p}_vx",
            f"DROP FUNCTION public.w11_peek(); DROP VIEW {s}.dv; REVOKE USAGE ON SCHEMA {s} FROM {p}_vx; DROP ROLE {p}_vx",
            "FOREIGN_SECDEF_CALLABLE")
    view = f"CREATE VIEW {jl}.jv AS SELECT action_uid FROM {jl}.postings; GRANT SELECT ON {jl}.jv TO PUBLIC"
    _tamper(cage, lock, view, f"DROP VIEW {jl}.jv", "JOURNAL_PUBLIC_GRANT", as_role=f"{p}_jown")
    _as(cage, f"{p}_jown", view)
    try:
        (msg,) = [f.message for f in check_manifest_v7(cage.dsn(cage.roles.auditor), lock, spec=cage.spec).findings
                  if f.code == "JOURNAL_PUBLIC_GRANT"]
        assert msg.endswith(f"on {p}_jl.jv, a PUBLIC-accessible view or materialized view over the journal"), msg
    finally:
        _as(cage, f"{p}_jown", f"DROP VIEW {jl}.jv")

    uid = cage.submit(cage.mint_agent(), "op_w11v_0001", 1001, 100)["action_uid"]
    cage.su(f"CREATE SCHEMA {p}_pw; GRANT USAGE ON SCHEMA {p}_pw TO PUBLIC; "
            f"CREATE FUNCTION {p}_pw.tup(uuid) RETURNS jsonb SECURITY DEFINER LANGUAGE sql "
            f"AS 'SELECT pgcage_api.projection_tuple_v1($1)'; ALTER FUNCTION {p}_pw.tup(uuid) OWNER TO {p}_proj")
    try:
        with cage.conn(cage.roles.exec) as ec:
            assert _err(lambda: ec.execute(f"SELECT {p}_pw.tup(%s::uuid)", (uid,))) == ("42501", "WRONG_PRINCIPAL")
        with psycopg.connect(cage.dsn(f"{p}_proj", "pw"), autocommit=True) as pc:
            assert pc.execute(f"SELECT {p}_pw.tup(%s::uuid)", (uid,)).fetchone()[0]["action_uid"] == uid
        assert "FOREIGN_SECDEF_CALLABLE" in _fails(cage, lock)
    finally:
        cage.su(f"DROP SCHEMA {p}_pw CASCADE")
    assert not _fails(cage, lock)


# ---------------------------------------------------------------------------
# Domain B
# ---------------------------------------------------------------------------

_TEMPORAL_OK = {
    "date": ("2026-06-01", "infinity", "-INFINITY", "+infinity"),
    "timestamp without time zone": ("2026-06-01", "2026-06-01T10:00", "2026-06-01 10:00:00.123456", "-infinity"),
    "timestamp with time zone": ("2026-06-01", "2026-06-01T10:00:00Z", "2026-06-01 10:00z", "2026-06-01 10:00:00.5+05:30",
                                 "2026-06-01T10:00-03", "2026-06-01 10:00+15:59", "Infinity"),
}
_TEMPORAL_BAD = {
    "date": ("2026-02-30", "now", "today", "Jan 1 2027", "2026-06-01 10:00", "20260601", "2026-6-1"),
    "timestamp without time zone": ("2026-06-01 10:00 EST", "2026-06-01T10:00Z", "2026-06-01 10:00+05", "tomorrow",
                                    "2026-06-01 25:00", "2026-02-29"),
    "timestamp with time zone": ("2026-06-01 10:00 IST", "2026-06-01 10:00 EST", "yesterday", "now", "2026-13-01",
                                 "2026-06-01 10:00+16:00", "Jan 1 2027", "2026-06-01 10:00 Europe/Paris", "epoch"),
}


def test_w11_temporal_predicate_literals_are_strict_iso_8601(pg: Any) -> None:
    """AB-2a: date/timestamp predicate literals are ISO-8601 calendar values or +-infinity; zone abbreviations,
    relative keywords, locale month names and impossible dates are refused at compile time. Every accepted literal
    also casts in PostgreSQL under the routines' pinned TimeZone = 'UTC'."""
    for col_type, lits in _TEMPORAL_OK.items():
        for lit in lits:
            _validate_predicate_literal_type(PredicateSpec("c", "lte", lit), col_type, "ctx")
    for col_type, lits in _TEMPORAL_BAD.items():
        for lit in lits:
            with pytest.raises(SpecError, match="must be an ISO-8601 calendar value"):
                _validate_predicate_literal_type(PredicateSpec("c", "in", values=("2026-06-01", lit)), col_type, "ctx")
    p = "w11t"
    db = _prepare_app(pg, p)
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute("SET TimeZone = 'UTC'")
        for col_type, lits in _TEMPORAL_OK.items():
            for lit in lits:
                c.execute(f"SELECT %s::text::{col_type}", (lit,))
        c.execute(f"""ALTER TABLE "{p}_app".invoices ADD COLUMN local_at timestamp NOT NULL DEFAULT '2026-01-01'""")
    cols = {"paid_on": "date", "local_at": "timestamp without time zone", "settled_at": "timestamp with time zone"}

    def compile_with(**require: str) -> None:
        raw = tomllib.loads(_spec_toml(p, inv_cols_extra="".join(f'{c} = "plain"\n' for c in cols)))
        raw["verbs"]["refund"]["require"].update({c: {"lte": v} for c, v in require.items()})
        spec = parse_spec_dict(raw)
        compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))

    compile_with(paid_on="2026-06-01", local_at="2026-06-01 10:00", settled_at="2026-06-01T10:00:00+02:00")
    for col, bad in (("paid_on", "today"), ("local_at", "2026-02-30 10:00"), ("settled_at", "2026-06-01 10:00 EST")):
        with pytest.raises(SpecError, match=f"verbs.refund.require].{col}: '{cols[col]}' literal"):
            compile_with(**{col: bad})




def test_w11_init_skips_empty_enums_and_subject_key_components_fit_the_decoder(pg: Any) -> None:
    """AB-9: `pgcage init` skips a 0-label enum column (install refuses it). AB-10: `encode_subject_key` refuses a
    component its decoder (and the SQL) would refuse."""
    p = "w11n"
    db = _prepare_app(pg, p)
    with psycopg.connect(pg.dsn(f"{p}_tbl", "pw", db), autocommit=True) as c:
        c.execute(f'CREATE TYPE "{p}_app".e0 AS ENUM (); CREATE TYPE "{p}_app".e1 AS ENUM (\'a\'); '
                  f'ALTER TABLE "{p}_app".invoices ADD COLUMN k0 "{p}_app".e0, ADD COLUMN k1 "{p}_app".e1')
    out = introspect_init_toml(pg.superuser_dsn(db), [f"{p}_app.invoices"], role_prefix="w11ninit", tenant_column="org")
    (cols,) = [t["columns"] for t in tomllib.loads(out)["tables"].values()]
    assert "k0" not in cols and cols["k1"] == "plain" and "# SKIPPED unsupported column type: k0 (" in out

    for tag, cap in (("text", 256), ("bigint", 999)):
        val = "7" * cap
        assert decode_subject_key(encode_subject_key([(tag, val)]))[0][1] == val
        with pytest.raises(ValueError, match=f"component exceeds {cap} bytes"):
            encode_subject_key([(tag, val + "7")])


def test_w11_verify_solves_iso_date_bounds_on_plain_columns() -> None:
    """AB-12a: a plain column ordered against ISO-date literals is seeded as a date inside its bounds; generic text
    ordering and equality-only date literals keep the generic seed. A time-bearing literal (no valid `date` literal
    under AB-2a) seeds a timestamptz at UTC midnight; `pgcage verify` passes end to end on both shapes."""
    def ps(*preds: tuple[str, Any]) -> list[PredicateSpec]:
        return [PredicateSpec("c", op, v) for op, v in preds]

    assert _iso_date_ordered(ps(("lte", "2026-06-01")))
    assert _iso_date_ordered(ps(("gt", "2026-01-01"), ("ne", "2026-03-01 00:00:00")))
    assert not _iso_date_ordered(ps(("lt", "m"))) and not _iso_date_ordered(ps(("eq", "2026-06-01")))
    assert not _iso_date_ordered(ps(("lt", "2026-06-01"), ("ne", "x")))
    assert _pred_seed(ps(("lte", "2026-06-01")), temporal=True) == ("date", "2026-01-15")
    assert _pred_seed(ps(("lt", "2025-01-01")), temporal=True) == ("date", "2024-12-31")
    assert _pred_seed(ps(("gt", "2026-05-01"), ("lt", "2026-05-03")), temporal=True) == ("date", "2026-05-02")
    assert _iso_date_ordered(ps(("lt", "2026-06-01 00:00:00")))
    # 2026-05-01T22:00-05:00 is 05-02 03:00Z, so the first UTC midnight at or after it is 05-03.
    assert _pred_seed(ps(("gte", "2026-05-01T22:00:00-05:00"), ("lte", "2026-05-04 00:00")), temporal=True) == (
        "timestamp with time zone", "2026-05-03T00:00:00Z")

    raw = tomllib.loads(_spec_toml("w11vs", inv_cols_extra='paid_on = "plain"\nsettled_at = "plain"\n'))
    raw["verbs"]["refund"]["require"].update({"paid_on": {"lte": "2026-06-01"},
                                              "settled_at": {"gte": "2025-12-31T20:00:00-05:00"}})
    report = verify_spec(parse_spec_dict(raw), seed=11, self_test=False)
    assert report["passed"] is True, json.dumps(report, default=str)[:3000]

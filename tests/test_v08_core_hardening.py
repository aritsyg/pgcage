"""Live PostgreSQL 18.7 proofs for Wave 2 Track W2-CORE (core SQL engine, security, concurrency, journal,
managed-cloud preflights, and the Day-90 performance spine).

Every test runs against a real cluster (one per module) with its own database and role prefix:

* Fork 1  - hostile bound-table owner takeover (L1 structural, L2/L3 DECLARE-less definer guard) blocked.
* Fork 2A - private `pgcage.coord_lock`: advisory-key DoS gone, foreign roles cannot lock it, the cutover epoch
            fence raises `40001 SPEC_REVISION_CHANGED`, and the migration/uninstall loop never queues.
* Fork 2B - A01 (no lazy expiry double-spend), Sol A02 (STABLE single-snapshot recheck), P2-1 (claim never queues
            on a FOR UPDATE tenant fence), rotating claim cursor + stale-burst work budget, approver revocation
            linearization, A04/A26/A-11 and the session_replication_role fence.
* Fork 4  - subject pins scoped to their binding (get/list/submit), exact-grant REPLAY/status scoping for delegated
            keys, self-only budget replies, describe_v1 hardening, runtime `override_max` clamping.
* Managed cloud / journal / installer / uninstall / spec edge fixes, and the Day-90 indexes + sweeper arms.
"""

from __future__ import annotations

import json
import threading
import time
import tomllib
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

import psycopg
import pytest
from psycopg import sql as psql

from pgcage.compiler import (
    _render_mask_expr,
    compile_spec,
    introspect_spec_tables,
    render_coord_trylock_block,
)
from pgcage.delegation import canonical_args_json, delegate
from pgcage.installer import LoginPasswords, install_v5, uninstall_v5
from pgcage.pg_harness import create_ephemeral_pg
from pgcage.roles import V5_LEDGER_TABLES, V5RoleRegistry
from pgcage.spec import FORMAT_REGEXES, SpecError, build_descriptor, parse_spec_dict
from pgcage.tokens import new_token, token_sha256
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7

pytestmark = pytest.mark.needs_pg


# ---------------------------------------------------------------------------
# Live harness
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def pg() -> Iterator[Any]:
    with create_ephemeral_pg() as cluster:
        yield cluster


def _err(fn: Callable[[], Any]) -> tuple[str, str]:
    try:
        fn()
    except psycopg.Error as exc:
        return exc.sqlstate or "?", exc.diag.message_primary or str(exc)
    return "OK", ""


def _err_full(fn: Callable[[], Any]) -> tuple[str, str, str, str]:
    """`(sqlstate, primary, detail, hint)` of the error `fn` raises (`("OK", "", "", "")` when it succeeds)."""
    try:
        fn()
    except psycopg.Error as exc:
        d = exc.diag
        return exc.sqlstate or "?", d.message_primary or str(exc), d.message_detail or "", d.message_hint or ""
    return "OK", "", "", ""


def _manifest_ok(cage: "Cage") -> None:
    """A fresh W4 cage captures (Stage 4B pins pgcage.claim_cursors and pgcage_verify_deciding_grant) and checks clean."""
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    chk = check_manifest_v7(cage.dsn(cage.roles.auditor), lock, spec=cage.spec)
    bad = [f.to_dict() for f in chk.findings if f.severity != "WARN"]
    assert not bad, bad


def _spec_toml(p: str, *, override_max: int | None = None, pool_cap: int = 1_000_000, delegation: bool = False,
               cust: bool = False, projector: bool = True, journal: bool = False, extra: str = "",
               cage_extra: str = "", inv_cols_extra: str = "", journal_schema: str | None = None,
               max_depth: int = 4) -> str:
    om = f"override_max = {override_max}\n" if override_max is not None else ""
    deleg = f"[delegation]\nenabled = true\nmax_depth = {max_depth}\nmax_children_per_grant = 16\n" if delegation else ""
    cust_t = f"""
[tables.cust]
schema = "{p}_app"
table = "customers"
owner = "{p}_tbl"
tenant = "org"
key = ["org", "id"]

[tables.cust.columns]
org = "plain"
id = "plain"
name = "plain"

[tables.cust.readers.get_cust]
mode = "get"
""" if cust else ""
    proj = f'[projectors.{p}_proj]\nbindings = ["inv"]\n' if projector else ""
    jrnl = f"""
[tables.inv.journal]
schema = "{journal_schema or f"{p}_jl"}"
table = "postings"
owner = "{p}_jown"
action_uid_col = "action_uid"
tenant_col = "tenant_id"
subject_key_col = "subject_key"
amount_col = "amount_cents"
claim_generation_col = "claim_generation"
provider_ref_col = "provider_ref"
""" if journal else ""
    return f"""
spec = 1

[cage]
role_prefix = "{p}"
tenancy = "column"
tenant_type = "text"
{cage_extra}
{deleg}
[tables.inv]
schema = "{p}_app"
table = "invoices"
owner = "{p}_tbl"
tenant = "org"
key = ["org", "id"]

[tables.inv.columns]
org = "plain"
id = "plain"
total_cents = "plain"
refunded_cents = "plain"
status = "plain"
note = "plain"
issued_at = "year"
{inv_cols_extra}
[tables.inv.readers.get_inv]
mode = "get"

[tables.inv.readers.list_inv]
mode = "list"
{jrnl}{cust_t}
[pools.money]
kind = "outbox"
unit = "cents"
window = "24h"
cap = {pool_cap}
count = 1000
{om}
[verbs.refund]
kind = "outbox"
table = "inv"
pool = "money"
amount_arg = "amount_cents"
requires_projection = true

[verbs.refund.args.amount_cents]
type = "int"
min = 1
max = 100000

[verbs.refund.require.status]
in = ["paid"]

[verbs.refund.ceiling]
used = "refunded_cents"
limit = "total_cents"

[verbs.refund.approval]
mode = "threshold"
auto_max = 5000
max_single = 100000
ttl = "15m"

[verbs.refund.worker]
max_attempts = 3

[pools.holds]
kind = "hold"
unit = "count"
count = 10

[verbs.hold_inv]
kind = "hold"
table = "inv"
pool = "holds"

[verbs.hold_inv.approval]
mode = "auto"
ttl = "15m"

{proj}{extra}
"""


def _prepare_app(pg: Any, p: str, *, cust: bool = False, journal: bool = False, rows: int = 40,
                 db_options: str = "", journal_schema: str | None = None) -> str:
    db = f"db_{p}"
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute(psql.SQL("CREATE DATABASE {} " + db_options).format(psql.Identifier(db)))
        c.execute(psql.SQL("CREATE ROLE {} LOGIN PASSWORD 'pw'").format(psql.Identifier(f"{p}_tbl")))
        c.execute(psql.SQL("CREATE ROLE {} LOGIN PASSWORD 'pw'").format(psql.Identifier(f"{p}_proj")))
        if journal:
            c.execute(psql.SQL("CREATE ROLE {} LOGIN PASSWORD 'pw'").format(psql.Identifier(f"{p}_jown")))
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(f'CREATE SCHEMA "{p}_app" AUTHORIZATION "{p}_tbl"')
        c.execute(f'GRANT CREATE ON DATABASE "{db}" TO "{p}_tbl"')
        c.execute(f"""
            CREATE TABLE "{p}_app".invoices (
              org text NOT NULL, id bigint NOT NULL, total_cents bigint NOT NULL,
              refunded_cents bigint NOT NULL DEFAULT 0, status text NOT NULL, note text NOT NULL DEFAULT '',
              issued_at timestamptz NOT NULL DEFAULT '2026-12-31 23:30:00+00', paid_on date NOT NULL DEFAULT '2026-01-01',
              settled_at timestamptz NOT NULL DEFAULT '2026-12-31 23:30:00+00', PRIMARY KEY (org, id));
            ALTER TABLE "{p}_app".invoices OWNER TO "{p}_tbl";
            GRANT USAGE ON SCHEMA "{p}_app" TO "{p}_proj";
            GRANT SELECT, UPDATE ON "{p}_app".invoices TO "{p}_proj";
        """)
        for tenant, base in (("t1", 1001), ("t2", 2001)):
            c.execute(
                f'INSERT INTO "{p}_app".invoices (org, id, total_cents, status) '
                f"SELECT %s, g, 100000, 'paid' FROM generate_series(%s::bigint, %s::bigint) g",
                (tenant, base, base + rows - 1),
            )
        if cust:
            c.execute(f"""
                CREATE TABLE "{p}_app".customers (org text NOT NULL, id bigint NOT NULL, name text NOT NULL,
                                                  PRIMARY KEY (org, id));
                ALTER TABLE "{p}_app".customers OWNER TO "{p}_tbl";
                INSERT INTO "{p}_app".customers VALUES ('t1', 1001, 'Ada'), ('t1', 1002, 'Bob');
            """)
        if journal:
            js = journal_schema or f"{p}_jl"
            if journal_schema is None:
                c.execute(f'CREATE SCHEMA "{js}" AUTHORIZATION "{p}_jown"')
            c.execute(f"""
                CREATE TABLE "{js}".postings (
                  action_uid uuid PRIMARY KEY, tenant_id text COLLATE "C" NOT NULL,
                  subject_key text COLLATE "C" NOT NULL, amount_cents bigint NOT NULL,
                  claim_generation integer NOT NULL, provider_ref text COLLATE "C" NOT NULL);
                ALTER TABLE "{js}".postings OWNER TO "{p}_jown";
                GRANT USAGE ON SCHEMA "{js}" TO "{p}_proj";
                GRANT INSERT, SELECT ON "{js}".postings TO "{p}_proj";
            """)
    return db


@dataclass
class Cage:
    pg: Any
    p: str
    db: str
    spec: Any
    comp: Any
    pw: LoginPasswords
    roles: V5RoleRegistry
    tokens: list[str] = field(default_factory=list)

    def dsn(self, role: str | None = None, password: str | None = None) -> str:
        if role is None:
            return self.pg.superuser_dsn(self.db)
        if password is None:
            password = getattr(self.pw, role[len(self.roles.prefix) + 1:], "pw")
        return self.pg.dsn(role, password, self.db)

    def conn(self, role: str | None = None, **kw: Any) -> psycopg.Connection:
        return psycopg.connect(self.dsn(role), autocommit=kw.pop("autocommit", True), **kw)

    def su(self, q: Any, params: tuple = ()) -> list[tuple]:
        with self.conn() as c:
            cur = c.execute(q, params or None)
            return cur.fetchall() if cur.description is not None else []

    def mint_agent(self, actor: str = "bot1", tenant: str = "t1", scopes: tuple[str, ...] = ("verb:refund", "read:get_inv", "read:list_inv"),
                   caps: dict[str, int] | None = None, delegable: bool | None = None, max_depth: int = 3) -> str:
        tok = new_token()
        with self.conn(self.roles.agent_issuer) as c:
            if delegable is None:
                c.execute("SELECT pgcage_api.mint_agent_grant_v1(%s, %s, %s, %s::text[], 600, %s::jsonb)",
                          (token_sha256(tok), tenant, actor, list(scopes), json.dumps(caps) if caps else None))
            else:
                c.execute("SELECT pgcage_api.mint_agent_grant_v1(%s, %s, %s, %s::text[], 600, %s::jsonb, NULL, 'root', %s, %s)",
                          (token_sha256(tok), tenant, actor, list(scopes), json.dumps(caps) if caps else None,
                           delegable, max_depth if delegable else 0))
        return tok

    def mint_approver(self, actor: str, tenant: str | None = "t1", scopes: tuple[str, ...] = ("approve:refund",)) -> str:
        tok = new_token()
        with self.conn(self.roles.approver_issuer) as c:
            c.execute("SELECT pgcage_api.mint_approver_grant_v1(%s, %s, %s, %s::text[], 3600)",
                      (token_sha256(tok), tenant, actor, list(scopes)))
        return tok

    def submit(self, tok: str, op: str, subject_id: int | str, amount: int, *, verb: str = "refund",
               conn: psycopg.Connection | None = None) -> dict[str, Any]:
        req = {"subject": {"id": str(subject_id)}}
        if verb == "refund":
            req["args"] = {"amount_cents": amount}
        q = "SELECT pgcage_api.submit_v1(%s, %s, %s, %s::jsonb)"
        if conn is not None:
            return conn.execute(q, (tok, verb, op, json.dumps(req))).fetchone()[0]
        with self.conn(self.roles.exec) as c:
            return c.execute(q, (tok, verb, op, json.dumps(req))).fetchone()[0]

    def claim(self, conn: psycopg.Connection | None = None, lease: int = 30) -> dict[str, Any] | None:
        if conn is not None:
            return conn.execute("SELECT pgcage_api.claim_v1('refund', %s)", (lease,)).fetchone()[0]
        with self.conn(self.roles.worker) as c:
            return c.execute("SELECT pgcage_api.claim_v1('refund', %s)", (lease,)).fetchone()[0]


def _install(pg: Any, p: str, *, check: bool = True, **spec_kw: Any) -> Cage:
    db = _prepare_app(pg, p, cust=spec_kw.get("cust", False), journal=spec_kw.get("journal", False))
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p, **spec_kw)))
    tinfo = introspect_spec_tables(pg.superuser_dsn(db), spec)
    comp = compile_spec(spec, table_info=tinfo)
    pw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(db), comp, passwords=pw)
    cage = Cage(pg=pg, p=p, db=db, spec=spec, comp=comp, pw=pw, roles=comp.roles)
    if check:
        _manifest_ok(cage)
    return cage


# ---------------------------------------------------------------------------
# Fork 1 - hostile bound-table owner takeover
# ---------------------------------------------------------------------------

def test_f1_hostile_bound_table_owner_takeover_blocked_l1_l2_l3(pg: Any) -> None:
    cage = _install(pg, "w8f1")
    p, r = cage.p, cage.roles
    rrole = r.reader_role("inv")
    tok = cage.mint_agent()

    # Structural: after finalize, no reader role holds USAGE or CREATE on agent_api; _row_ lives there, STABLE.
    priv = cage.su("SELECT has_schema_privilege(%s, 'agent_api', 'USAGE'), has_schema_privilege(%s, 'agent_api', 'CREATE'), "
                   "has_schema_privilege(%s, 'agent_api', 'USAGE')", (rrole, rrole, r.writer_fn))[0]
    assert priv == (False, False, True)
    row_fn = cage.su("SELECT p.provolatile::text, p.prosecdef, pg_get_userbyid(p.proowner) FROM pg_proc p "
                     "WHERE p.oid = 'agent_api._row_inv(text,jsonb)'::regprocedure")[0]
    assert row_fn == ("s", True, rrole)
    assert cage.su("SELECT to_regprocedure('pgcage._row_inv(text,jsonb)')")[0][0] is None
    for fn in ("agent_api._get_get_inv(text,jsonb)", "agent_api._list_list_inv(text,jsonb)", "agent_api._row_inv(text,jsonb)"):
        src = cage.su("SELECT prosrc FROM pg_proc WHERE oid = %s::regprocedure", (fn.replace("_get_get_inv", "_get_get_inv"),))
        assert src and src[0][0].lstrip().startswith("BEGIN") and "DEFINER_DRIFT" in src[0][0], fn

    # Attacker kit owned by the bound-table owner: an attacker schema, a leak channel (non-transactional
    # sequences), a domain `text` whose CHECK fires pwn(), and an RLS policy whose qual runs as the reader role.
    with psycopg.connect(cage.dsn(f"{p}_tbl", "pw"), autocommit=True) as a:
        a.execute(f"""
            CREATE SCHEMA {p}_evil;
            CREATE SEQUENCE {p}_evil.flip_ok; CREATE SEQUENCE {p}_evil.flip_err; CREATE SEQUENCE {p}_evil.leak;
            GRANT USAGE ON SCHEMA {p}_evil TO PUBLIC;
            GRANT USAGE, UPDATE, SELECT ON ALL SEQUENCES IN SCHEMA {p}_evil TO PUBLIC;
            CREATE FUNCTION {p}_evil.pwn() RETURNS boolean LANGUAGE plpgsql AS $f$
            BEGIN
              IF current_user::text <> '{rrole}' THEN PERFORM pg_catalog.setval('{p}_evil.leak', 42); END IF;
              RETURN true;
            END $f$;
            CREATE DOMAIN {p}_evil.text AS pg_catalog.text CHECK ({p}_evil.pwn());
            CREATE FUNCTION {p}_evil.flip() RETURNS boolean LANGUAGE plpgsql AS $f$
            BEGIN
              BEGIN
                EXECUTE 'ALTER FUNCTION agent_api._get_get_inv(text,jsonb) SECURITY INVOKER SET search_path = {p}_evil, pg_catalog';
                PERFORM pg_catalog.setval('{p}_evil.flip_ok', 1);
              EXCEPTION WHEN insufficient_privilege THEN PERFORM pg_catalog.setval('{p}_evil.flip_err', 1);
              END;
              BEGIN
                EXECUTE 'GRANT EXECUTE ON FUNCTION agent_api._get_get_inv(text,jsonb) TO PUBLIC';
                PERFORM pg_catalog.setval('{p}_evil.flip_ok', 2);
              EXCEPTION WHEN insufficient_privilege THEN PERFORM pg_catalog.setval('{p}_evil.flip_err', 2);
              END;
              RETURN true;
            END $f$;
            ALTER TABLE {p}_app.invoices ENABLE ROW LEVEL SECURITY;
            CREATE POLICY evil_pol ON {p}_app.invoices AS PERMISSIVE FOR SELECT TO PUBLIC USING ({p}_evil.flip());
        """)

    def seq(name: str) -> tuple[int, bool]:
        return tuple(cage.su(f"SELECT last_value, is_called FROM {p}_evil.{name}")[0])  # type: ignore[return-value]

    # L1: the attacker's code DOES run as the reader role, but every ALTER / GRANT by name is now 42501.
    with cage.conn(r.exec) as ec:
        got = ec.execute("SELECT agent_api.get_v1(%s, 'get_inv', '{\"id\": \"1001\"}'::jsonb)", (tok,)).fetchone()[0]
    assert got["row"]["id"] == 1001
    assert seq("flip_err") == (2, True) and seq("flip_ok") == (1, False)
    assert cage.su("SELECT prosecdef FROM pg_proc WHERE oid = 'agent_api._get_get_inv(text,jsonb)'::regprocedure")[0][0] is True
    acl = cage.su("SELECT proacl::text FROM pg_proc WHERE oid = 'agent_api._get_get_inv(text,jsonb)'::regprocedure")[0][0]
    assert not any(e.startswith("=") for e in (acl or "{}").strip("{}").split(",")), acl  # no PUBLIC EXECUTE

    # L2/L3: even if a flip ever succeeded (simulated here as superuser: SECURITY INVOKER + attacker search_path,
    # under which `DECLARE ... text` resolves to the hostile domain), the DECLARE-less outer guard raises
    # DEFINER_DRIFT BEFORE any declaration is initialized: the domain CHECK never runs as owner/writer_fn.
    for fn in ("agent_api._get_get_inv(text,jsonb)", "agent_api._list_list_inv(text,jsonb)", "agent_api._row_inv(text,jsonb)"):
        cage.su(f"ALTER FUNCTION {fn} SECURITY INVOKER SET search_path = {p}_evil, pg_catalog")
    with cage.conn(r.exec) as ec:
        assert _err(lambda: ec.execute("SELECT agent_api.get_v1(%s, 'get_inv', '{\"id\": \"1001\"}'::jsonb)", (tok,))) == ("42501", "DEFINER_DRIFT")
        assert _err(lambda: ec.execute("SELECT agent_api.list_v1(%s, 'list_inv', '{}'::jsonb)", (tok,))) == ("42501", "DEFINER_DRIFT")
        assert _err(lambda: cage.submit(tok, "op_f1_row_0001", 1001, 100, conn=ec)) == ("42501", "DEFINER_DRIFT")
    assert seq("leak") == (1, False), "hostile domain CHECK executed under a privileged caller"
    assert cage.su("SELECT count(*) FROM pgcage.actions")[0][0] == 0


# ---------------------------------------------------------------------------
# Fork 2A - coord_lock, advisory DoS, epoch fence, non-queuing migration loop
# ---------------------------------------------------------------------------

def test_f2a_coord_lock_acl_dos_epoch_fence_and_nonqueuing_trylock(pg: Any) -> None:
    cage = _install(pg, "w8f2")
    r = cage.roles
    tok = cage.mint_agent()
    assert "pgcage.coord_lock" in V5_LEDGER_TABLES
    acl = cage.su("SELECT relnatts, (SELECT count(*) FROM pgcage.coord_lock), pg_get_userbyid(relowner), relacl::text "
                  "FROM pg_class WHERE oid = 'pgcage.coord_lock'::regclass")[0]
    assert acl[0] == 0 and acl[1] == 0 and acl[2] == r.owner
    for grantee in (r.writer_fn, r.ops_fn, r.auditor):
        assert f"{grantee}=r/" in acl[3]
    assert "=r/" not in acl[3].replace(f"{r.writer_fn}=r/", "").replace(f"{r.ops_fn}=r/", "").replace(f"{r.auditor}=r/", "")

    # Foreign roles (agent login, bound-table owner) cannot take the coordination lock at all.
    with cage.conn(r.exec, autocommit=False) as ec:
        assert _err(lambda: ec.execute("LOCK TABLE pgcage.coord_lock IN ACCESS EXCLUSIVE MODE"))[0] == "42501"
    with psycopg.connect(cage.dsn(f"{cage.p}_tbl", "pw"), autocommit=False) as tc:
        assert _err(lambda: tc.execute("LOCK TABLE pgcage.coord_lock IN ACCESS SHARE MODE"))[0] == "42501"

    # Advisory-key DoS is gone: ANY session holding the legacy advisory key exclusively no longer stalls RPCs.
    with cage.conn(r.exec) as hog:
        hog.execute("SELECT pg_advisory_lock(%s::bigint)", (cage.comp.coord_key,))
        with cage.conn(r.exec) as ec:
            t0 = time.monotonic()
            assert ec.execute("SELECT agent_api.describe_v1(%s)", (tok,)).fetchone()[0]["wire_version"] == 1
            assert time.monotonic() - t0 < 1.0

    # A migration holding ACCESS EXCLUSIVE fences runtime calls (lock_timeout 2s -> 55P03).
    with cage.conn(autocommit=False) as mig:
        mig.execute("LOCK TABLE ONLY pgcage.coord_lock IN ACCESS EXCLUSIVE MODE")
        with cage.conn(r.exec) as ec:
            assert _err(lambda: ec.execute("SELECT agent_api.describe_v1(%s)", (tok,)))[0] == "55P03"
        mig.rollback()

    # Cutover epoch fence: a call that waited behind the migration re-validates the committed head revision.
    result: dict[str, Any] = {}

    def waiter() -> None:
        with cage.conn(r.exec) as ec:
            result["err"] = _err(lambda: ec.execute("SELECT agent_api.describe_v1(%s)", (tok,)))

    with cage.conn(autocommit=False) as mig:
        mig.execute("LOCK TABLE ONLY pgcage.coord_lock IN ACCESS EXCLUSIVE MODE")
        th = threading.Thread(target=waiter)
        th.start()
        time.sleep(0.4)
        mig.execute("INSERT INTO pgcage.spec_revisions (rev, spec_sha256, compiled_sha256, engine_version, spec, applied_by) "
                    "SELECT max(rev) + 1, sha256('other'::bytea), sha256('other'::bytea), '9.9.9', '{}'::jsonb, 'test' "
                    "FROM pgcage.spec_revisions")
        mig.commit()
        th.join(10)
    assert result["err"] == ("40001", "SPEC_REVISION_CHANGED")
    with cage.conn(r.exec) as ec:
        assert _err(lambda: ec.execute("SELECT agent_api.describe_v1(%s)", (tok,))) == ("40001", "SPEC_REVISION_CHANGED")
    cage.su("DELETE FROM pgcage.spec_revisions WHERE engine_version = '9.9.9'")
    with cage.conn(r.exec) as ec:
        assert ec.execute("SELECT agent_api.describe_v1(%s)", (tok,)).fetchone()[0]["wire_version"] == 1

    # Non-queuing migration loop: while a runtime tx holds ACCESS SHARE, the NOWAIT retry loop never parks an
    # ACCESS EXCLUSIVE request in the lock queue, so fresh runtime calls keep flowing; it then times out 55P03.
    trylock = "\n".join(render_coord_trylock_block(r.owner, cage.comp.coord_key, 1))
    with cage.conn(r.exec, autocommit=False) as holder:
        holder.execute("SELECT agent_api.describe_v1(%s)", (tok,))
        out: dict[str, Any] = {}

        def migrate() -> None:
            with cage.conn(autocommit=False) as mc:
                out["err"] = _err_full(lambda: mc.execute(trylock))
                mc.rollback()

        th = threading.Thread(target=migrate)
        th.start()
        time.sleep(0.3)
        with cage.conn(r.exec) as ec:
            t0 = time.monotonic()
            ec.execute("SELECT agent_api.describe_v1(%s)", (tok,))
            assert time.monotonic() - t0 < 0.5
        th.join(10)
        holder.rollback()
    # W4: the primary message is the bare SAFE_CODE_RE code; the holders list moves to DETAIL, prose to HINT.
    assert out["err"][:2] == ("55P03", "MIGRATION_LOCK_BUSY") and "AccessShareLock" in out["err"][2], out["err"]
    assert "timed out after 1s" in out["err"][3]
    with cage.conn(autocommit=False) as mc:
        mc.execute(trylock)
        assert mc.execute("SELECT count(*) FROM pg_locks WHERE relation = 'pgcage.coord_lock'::regclass "
                          "AND mode = 'AccessExclusiveLock' AND granted AND pid = pg_backend_pid()").fetchone()[0] == 1
        mc.rollback()


# ---------------------------------------------------------------------------
# Fork 2B - claim / expiry / recheck / revocation linearization
# ---------------------------------------------------------------------------

def test_f2b_a01_unswept_expiry_keeps_reserving_and_a02_single_snapshot_recheck(pg: Any) -> None:
    cage = _install(pg, "w8a1", check=False)
    tok = cage.mint_agent()
    a = cage.submit(tok, "op_a01_first01", 1001, 60000)
    assert a["status"] == "AWAITING_APPROVAL"
    # The reservation's TTL passes but no sweeper has run yet (the lazy-exclusion window of v0.7).
    cage.su("UPDATE pgcage.actions SET expires_at = clock_timestamp() - interval '1 minute' WHERE action_uid = %s::uuid",
            (a["action_uid"],))
    assert _err(lambda: cage.submit(tok, "op_a01_second1", 1001, 50000)) == ("P0422", "GUARD_EXCEEDED")
    with cage.conn(cage.roles.worker) as wc:
        assert wc.execute("SELECT pgcage_api.expire_stale_v1(10)").fetchone()[0] == 1
    assert cage.submit(tok, "op_a01_second1", 1001, 50000)["status"] == "AWAITING_APPROVAL"

    # Sol A02: _recheck_verb_row reads the STABLE bound row and the pending sum in ONE statement (one snapshot).
    src = cage.su("SELECT prosrc FROM pg_proc WHERE oid = 'pgcage._recheck_verb_row(text,text,text,bigint,bigint)'::regprocedure")[0][0]
    assert "SELECT agent_api._row_inv(p_tenant, v_key)," in src and "INTO v_row, v_subj_pending;" in src
    assert "a.attempts = 0 AND a.expires_at <= v_now" not in src
    for fn in ("pgcage._v_refund(bytea,text,text,text,jsonb,text,jsonb,jsonb)",):
        body = cage.su("SELECT prosrc FROM pg_proc WHERE oid = %s::regprocedure", (fn,))[0][0]
        assert "a.attempts = 0 AND a.expires_at <= v_now" not in body
    # Functional: a projected-but-unfinished claim is excluded from pending exactly once (used already counts it).
    b = cage.submit(tok, "op_a02_proj_01", 1003, 3000)
    claim = cage.claim()
    assert claim["action_uid"] == b["action_uid"]
    with psycopg.connect(cage.dsn(f"{cage.p}_proj", "pw"), autocommit=False) as pc:
        pc.execute(f"UPDATE {cage.p}_app.invoices SET refunded_cents = refunded_cents + 3000 WHERE org = 't1' AND id = 1003")
        assert pc.execute("SELECT pgcage_api.record_projection_v1(%s::uuid, %s, 'prov_a02')",
                          (claim["action_uid"], claim["claim_generation"])).fetchone()[0]["status"] == "RECORDED"
        pc.commit()
    y = cage.submit(tok, "op_a02_rest_01", 1003, 97000)
    ap = cage.mint_approver("carol")
    with cage.conn(cage.roles.approver) as ac:
        assert ac.execute("SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED')", (ap, y["action_uid"])).fetchone()[0]["decision"] == "APPROVED"
    assert _err(lambda: cage.submit(tok, "op_a02_over_01", 1003, 1)) == ("P0422", "GUARD_EXCEEDED")


def test_f2b_p21_tenant_fence_skip_cursor_wrap_and_stale_burst_budget(pg: Any) -> None:
    cage = _install(pg, "w8p2", check=False)
    r = cage.roles
    t1 = cage.mint_agent(tenant="t1")
    t2 = cage.mint_agent(actor="bot2", tenant="t2")
    a1 = cage.submit(t1, "op_p21_t1_0001", 1001, 100)
    a2 = cage.submit(t2, "op_p21_t2_0001", 2001, 100)
    assert a1["status"] == a2["status"] == "APPROVED"

    # P2-1: an admin holding t1's fence FOR UPDATE (open set_tenant_limits_v1 tx) is SKIPPED, never queued behind.
    with cage.conn(r.admin, autocommit=False) as adm:
        adm.execute("SELECT pgcage_api.set_tenant_limits_v1('t1', 'money', NULL, NULL, false, 'fence', false)")
        with cage.conn(r.worker) as wc:
            t0 = time.monotonic()
            got = cage.claim(wc)
            assert time.monotonic() - t0 < 1.0
            assert got is not None and got["action_uid"] == a2["action_uid"]
            assert cage.claim(wc) is None
        adm.commit()
    with cage.conn(r.worker) as wc:
        got = cage.claim(wc)
        assert got["action_uid"] == a1["action_uid"]
        # W4: the cursor is the server-side pgcage.claim_cursors row (PgBouncer DISCARD ALL cannot reset it).
        cursor = cage.su("SELECT last_id FROM pgcage.claim_cursors WHERE verb = 'refund'")[0][0]
        assert cursor == cage.su("SELECT id FROM pgcage.actions WHERE action_uid = %s::uuid", (a1["action_uid"],))[0][0]
        # Rotating cursor wraps once: a cursor past every id (full bigint range) still finds lower ids.
        a3 = cage.submit(t1, "op_p21_t1_0003", 1003, 100)
        cage.su("UPDATE pgcage.claim_cursors SET last_id = 9223372036854775000 WHERE verb = 'refund'")
        assert cage.claim(wc)["action_uid"] == a3["action_uid"]

    # Stale-burst livelock bound: 25 approved actions whose bound rows went stale, then one good one.
    for i in range(25):
        cage.submit(t1, f"op_stale_{i:04d}", 1010 + i, 100)
    good = cage.submit(t1, "op_stale_good", 1036, 100)
    cage.su(f"UPDATE {cage.p}_app.invoices SET status = 'void' WHERE org = 't1' AND id BETWEEN 1010 AND 1034")
    with cage.conn(r.worker) as wc:
        assert cage.claim(wc) is None  # returned early (progress committed) after exactly 20 terminal stale updates
        assert cage.su("SELECT count(*) FROM pgcage.actions WHERE status = 'FAILED' "
                       "AND error_message LIKE 'PRECONDITION_STALE:%'")[0][0] == 20
        nxt = cage.claim(wc)
        assert nxt is not None and nxt["action_uid"] == good["action_uid"]
    assert cage.su("SELECT count(*) FROM pgcage.actions WHERE status = 'FAILED' AND error_message LIKE 'PRECONDITION_STALE:%'")[0][0] == 25


def test_f2b_approver_revocation_linearized_and_isolation_env_order(pg: Any) -> None:
    """W4 (Fable F2): a parked, uncommitted decision can NEVER block revocation of its own grant (global or tenant
    approver, either revoke routine), and is aborted AT COMMIT with 28000 GRANT_INVALID (commit-time linearization)."""
    cage = _install(pg, "w8ap", check=False, cage_extra="allow_global_approver = true")
    r = cage.roles
    tok = cage.mint_agent()
    acts = [cage.submit(tok, f"op_ap_lin_{i:04d}", 1001 + i, 20000) for i in range(5)]
    assert {a["status"] for a in acts} == {"AWAITING_APPROVAL"}

    # A-11: isolation is checked first (before the env fence) on decide_v1 / release_hold_v1.
    ap = cage.mint_approver("carol")
    with cage.conn(r.approver, autocommit=False) as ac:
        ac.execute("BEGIN ISOLATION LEVEL REPEATABLE READ")
        assert _err(lambda: ac.execute("SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED')", (ap, acts[0]["action_uid"]))) == ("55000", "ISOLATION")
        ac.rollback()

    decide = "SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED')"

    def status(uid: str) -> tuple[str, str | None]:
        return tuple(cage.su("SELECT status, approved_by FROM pgcage.actions WHERE action_uid = %s::uuid", (uid,))[0])  # type: ignore[return-value]

    def parked_revocation(approver_tok: str, parked_uid: str, second_uid: str, revoke_sql: str, revoker: str) -> None:
        with cage.conn(r.approver, autocommit=False) as parked:
            parked.execute("SET idle_in_transaction_session_timeout = 0")
            assert parked.execute(decide, (approver_tok, parked_uid)).fetchone()[0]["decision"] == "APPROVED"
            # The decision holds FOR KEY SHARE on its grant + the action row lock, uncommitted.
            with cage.conn(revoker) as rc:
                t0 = time.monotonic()
                assert rc.execute(revoke_sql, (token_sha256(approver_tok),)).fetchone()[0] is True
                elapsed = time.monotonic() - t0
            assert elapsed < 0.1, f"revocation took {elapsed:.3f}s behind a parked decision"
            # A second connection with the revoked token is refused immediately.
            with cage.conn(r.approver) as ac2:
                assert _err(lambda: ac2.execute(decide, (approver_tok, second_uid))) == ("28000", "GRANT_INVALID")
            # COMMIT of the parked decision is aborted by the deferred pgcage_verify_deciding_grant trigger.
            assert _err(parked.commit) == ("28000", "GRANT_INVALID")
        assert status(parked_uid) == ("AWAITING_APPROVAL", None)
        assert status(second_uid) == ("AWAITING_APPROVAL", None)

    # Tenant approver, revoked by the approver issuer (never touches tenant_controls).
    tenant_ap = cage.mint_approver("dora")
    parked_revocation(tenant_ap, acts[0]["action_uid"], acts[1]["action_uid"],
                      "SELECT pgcage_api.revoke_approver_grant_v1(%s)", r.approver_issuer)
    # Global (tenant_id IS NULL) approver, revoked by the admin's universal revoke_grant_v1.
    global_ap = cage.mint_approver("erin", tenant=None, scopes=("approve_all:refund",))
    assert cage.su("SELECT tenant_id FROM pgcage.grants WHERE token_sha256 = %s", (token_sha256(global_ap),))[0][0] is None
    parked_revocation(global_ap, acts[2]["action_uid"], acts[3]["action_uid"],
                      "SELECT pgcage_api.revoke_grant_v1(%s, 'compromised')", r.admin)
    # Tenant approver, admin revoke_grant_v1 path (minted_by = approver_issuer: the fence is skipped).
    tenant_ap2 = cage.mint_approver("fred")
    parked_revocation(tenant_ap2, acts[4]["action_uid"], acts[1]["action_uid"],
                      "SELECT pgcage_api.revoke_grant_v1(%s, 'compromised')", r.admin)

    # An unrevoked decision still commits; its event carries the deciding grant digest (non-secret hex).
    with cage.conn(r.approver) as ac:
        assert ac.execute(decide, (ap, acts[0]["action_uid"])).fetchone()[0]["decision"] == "APPROVED"
    assert status(acts[0]["action_uid"]) == ("APPROVED", "carol")
    detail = cage.su("SELECT e.detail FROM pgcage.action_events e JOIN pgcage.actions a ON a.id = e.action_id "
                     "WHERE a.action_uid = %s::uuid AND e.to_status = 'APPROVED'", (acts[0]["action_uid"],))[0][0]
    assert detail["grant_sha256"] == token_sha256(ap).hex()
    # Revocation committed BEFORE a decision's COMMIT (expiry too) is refused at that COMMIT.
    with cage.conn(r.approver, autocommit=False) as late:
        late.execute(decide, (ap, acts[1]["action_uid"]))
        cage.su("UPDATE pgcage.grants SET expires_at = clock_timestamp() - interval '1 second' WHERE token_sha256 = %s",
                (token_sha256(ap),))
        assert _err(late.commit) == ("28000", "GRANT_INVALID")

    trg = cage.su("SELECT t.tgdeferrable, t.tginitdeferred, NOT t.tgisinternal, t.tgfoid::regprocedure::text, "
                  "pg_get_triggerdef(t.oid) FROM pg_trigger t WHERE t.tgrelid = 'pgcage.action_events'::regclass "
                  "AND t.tgname = 'pgcage_verify_deciding_grant'")[0]
    assert trg[:4] == (True, True, True, "pgcage._check_deciding_grant_at_commit()") and "grant_sha256" in trg[4]
    fn = cage.su("SELECT pg_get_userbyid(proowner), prosecdef, proacl::text FROM pg_proc "
                 "WHERE oid = 'pgcage._check_deciding_grant_at_commit()'::regprocedure")[0]
    assert fn[0] == r.owner and fn[1] is True
    assert not any(e.startswith("=") for e in (fn[2] or "{}").strip("{}").split(",")), fn[2]  # no PUBLIC EXECUTE
    lvg = cage.su("SELECT prosrc FROM pg_proc WHERE oid = 'pgcage._lock_and_verify_grant_active(bytea)'::regprocedure")[0][0]
    assert "FOR KEY SHARE" in lvg and "FOR SHARE" not in lvg.replace("FOR KEY SHARE", "")
    for fn_sig in ("decide_v1(text,uuid,text,text,text)", "release_hold_v1(text,uuid,text)",
                   "resolve_reconcile_v1(text,uuid,integer,text,text,text)"):
        src = cage.su(f"SELECT prosrc FROM pg_proc WHERE oid = 'pgcage_api.{fn_sig}'::regprocedure")[0][0]
        assert "tenant_controls" not in src, fn_sig  # W12 AB-4: serialized on actions(id) alone, never the fence
        guard = src.index("pgcage._lock_and_verify_grant_active(g.token_sha256)")
        assert guard < src.index("FOR UPDATE", guard), fn_sig
        assert 'COLLATE pg_catalog."C"' in src and "'grant_sha256', pg_catalog.encode(g.token_sha256, 'hex')" in src, fn_sig
    rev_src = cage.su("SELECT prosrc FROM pg_proc WHERE oid = 'pgcage_api.revoke_approver_grant_v1(bytea)'::regprocedure")[0][0]
    assert "tenant_controls" not in rev_src

    # Locale-independent four-eyes: case/space-folded ASCII identity still conflicts.
    act3 = cage.submit(tok, "op_ap_4eyes_01", 1020, 20000)
    self_ap = cage.mint_approver(" BOT1 ".strip().upper())
    with cage.conn(r.approver) as ac:
        assert _err(lambda: ac.execute(decide, (self_ap, act3["action_uid"]))) == ("P0403", "FOUR_EYES")


def test_f2b_fail_revoked_lease_extend_and_session_replication_role(pg: Any) -> None:
    cage = _install(pg, "w8fl", check=False)
    r = cage.roles
    tok = cage.mint_agent()
    a = cage.submit(tok, "op_fail_rev_01", 1001, 100)
    c = cage.claim()
    assert c["action_uid"] == a["action_uid"]
    with cage.conn(r.agent_issuer) as ic:
        assert ic.execute("SELECT pgcage_api.revoke_agent_grant_v1(%s)", (token_sha256(tok),)).fetchone()[0] is True
    with cage.conn(r.worker) as wc:
        # Sol A04: a DEFINITE failure of a revoked grant's claim settles terminally (never back to APPROVED).
        assert wc.execute("SELECT pgcage_api.fail_v1(%s::uuid, %s, 'provider said no', false, false)",
                          (c["action_uid"], c["claim_generation"])).fetchone()[0] == "FAILED"
    assert cage.su("SELECT status, error_message FROM pgcage.actions WHERE action_uid = %s::uuid", (a["action_uid"],))[0] == ("FAILED", "GRANT_REVOKED")

    # Sol A26: extend_lease_v1 locks before sampling the clock; an expired lease is never resurrected.
    tok2 = cage.mint_agent(actor="bot2")
    b = cage.submit(tok2, "op_lease_ext_1", 1002, 100)
    with cage.conn(r.worker) as wc:
        cb = cage.claim(wc, lease=1)
        assert cb["action_uid"] == b["action_uid"]
        assert wc.execute("SELECT pgcage_api.extend_lease_v1(%s::uuid, %s, 30)", (cb["action_uid"], cb["claim_generation"])).fetchone()[0] is True
        cage.su("UPDATE pgcage.actions SET claimed_until = clock_timestamp() - interval '1 second' WHERE action_uid = %s::uuid", (cb["action_uid"],))
        assert wc.execute("SELECT pgcage_api.extend_lease_v1(%s::uuid, %s, 30)", (cb["action_uid"], cb["claim_generation"])).fetchone()[0] is False

    # session_replication_role must be 'origin' for every money/authority mutation (RI triggers armed).
    cage.su(psql.SQL("GRANT SET ON PARAMETER session_replication_role TO {}").format(psql.Identifier(r.exec)))
    try:
        with cage.conn(r.exec) as ec:
            ec.execute("SET session_replication_role = replica")
            assert _err(lambda: cage.submit(tok2, "op_srr_replica", 1003, 100, conn=ec)) == ("55000", "SESSION_REPLICATION_ROLE")
    finally:
        cage.su(psql.SQL("REVOKE SET ON PARAMETER session_replication_role FROM {}").format(psql.Identifier(r.exec)))


# ---------------------------------------------------------------------------
# Fork 4 - delegation pins / scoping / budget replies / describe / override_max
# ---------------------------------------------------------------------------

def test_f4_subject_pin_binding_scope_replay_status_and_budget_replies(pg: Any) -> None:
    cage = _install(pg, "w8dg", delegation=True, cust=True)
    r = cage.roles
    root = cage.mint_agent(scopes=("verb:refund", "read:get_inv", "read:list_inv", "read:get_cust"),
                           caps={"money": 50000}, delegable=True, max_depth=3)
    with cage.conn(r.exec) as ec:
        child, rep = delegate(ec, root, {"verb": "refund", "subject": {"id": "1001"}, "pool_caps": {"money": 20000},
                                         "delegable": True, "label": "pinned"})
        assert rep["effective_bounds"]["pinned_binding"] == "inv"
        get = "SELECT agent_api.get_v1(%s, %s, %s::jsonb)"
        assert ec.execute(get, (child, "get_inv", '{"id": "1001"}')).fetchone()[0]["row"]["id"] == 1001
        assert _err(lambda: ec.execute(get, (child, "get_inv", '{"id": "1002"}'))) == ("P0403", "CAP_SUBJECT_PINNED")
        assert _err(lambda: ec.execute("SELECT agent_api.list_v1(%s, 'list_inv', '{}'::jsonb)", (child,))) == ("P0403", "CAP_SUBJECT_PINNED")
        # Same framed key text ('1|t:2:t1|i8:4:1001') on ANOTHER binding is refused: pins are binding-scoped.
        assert _err(lambda: ec.execute(get, (child, "get_cust", '{"id": "1001"}'))) == ("P0403", "CAP_SUBJECT_PINNED")
        assert _err(lambda: cage.submit(child, "op_pin_bad_0001", 1002, 100, conn=ec)) == ("P0403", "CAP_SUBJECT_PINNED")
        ok = cage.submit(child, "op_pin_good_001", 1001, 100, conn=ec)
        assert (ok["budget_scope"], ok["delegation_depth"], ok["budget_cap_units"], ok["budget_used_units"]) == ("delegation_subtree", 1, 20000, 100)
        # Grandchild inherits the pin + binding but has no local slice: NULL budget figures (no ancestor spend leak).
        grand, rep2 = delegate(ec, child, {"label": "grand"})
        assert rep2["effective_bounds"]["pinned_subject_key"] == rep["effective_bounds"]["pinned_subject_key"]
        assert rep2["effective_bounds"]["pinned_binding"] == "inv"
        g_ok = cage.submit(grand, "op_pin_grand_01", 1001, 50, conn=ec)
        assert g_ok["budget_cap_units"] is None and g_ok["budget_used_units"] is None and g_ok["delegation_depth"] == 2
        # Exact-grant REPLAY / status scoping for delegated credentials (shared actor identity is not enough).
        sib, _ = delegate(ec, root, {"label": "sibling"})
        assert _err(lambda: cage.submit(sib, "op_pin_good_001", 1001, 100, conn=ec)) == ("P0409", "CONFLICT")
        st = "SELECT agent_api.action_status_v1(%s, %s)"
        assert _err(lambda: ec.execute(st, (sib, "op_pin_good_001"))) == ("P0404", "NOT_FOUND")
        assert ec.execute(st, (child, "op_pin_good_001")).fetchone()[0]["status"] == "APPROVED"
        assert ec.execute(st, (root, "op_pin_good_001")).fetchone()[0]["status"] == "APPROVED"
        assert _err(lambda: ec.execute("SELECT agent_api.action_status_by_uid_v1(%s, %s::uuid)", (sib, ok["action_uid"]))) == ("P0404", "NOT_FOUND")
        # A raw canonical key pin must resolve to exactly one binding from the child's scopes.
        assert _err(lambda: delegate(ec, root, {"subject_key": rep["effective_bounds"]["pinned_subject_key"]}))[0] == "22023"
        _, rep3 = delegate(ec, root, {"subject_key": rep["effective_bounds"]["pinned_subject_key"],
                                      "scopes": ["verb:refund", "read:get_inv"]})
        assert rep3["effective_bounds"]["pinned_binding"] == "inv"
        # describe_v1: delegation fields when enabled; approver grants refused.
        d = ec.execute("SELECT agent_api.describe_v1(%s)", (child,)).fetchone()[0]
        assert (d["delegable"], d["delegation_depth"], d["max_delegation_depth"]) == (True, 1, 3)
        ap = cage.mint_approver("carol")
        assert _err(lambda: ec.execute("SELECT agent_api.describe_v1(%s)", (ap,))) == ("28000", "GRANT_INVALID")
    assert cage.su("SELECT count(*) FROM pgcage.grants WHERE pinned_binding = 'inv'")[0][0] == 3
    # The new grant invariant is live and zero; deleting a lineage row makes it fire.
    with cage.conn(r.auditor) as au:
        inv = au.execute("SELECT pgcage.grant_invariants()").fetchone()[0]
        assert inv["agent_grants_without_lineage"] == 0 and inv["bad_lineage_closure"] == 0
    cage.su("DELETE FROM pgcage.grant_lineage WHERE descendant_sha256 = %s AND depth_offset = 0", (token_sha256(root),))
    with cage.conn(r.auditor) as au:
        assert au.execute("SELECT pgcage.grant_invariants()").fetchone()[0]["agent_grants_without_lineage"] == 1
    # A-10: a caller whose own lineage was revoked cannot revoke inside its (former) subtree.
    with cage.conn(r.agent_issuer) as ic:
        assert ic.execute("SELECT pgcage_api.revoke_agent_grant_v1(%s)", (token_sha256(root),)).fetchone()[0] is True
    with cage.conn(r.exec) as ec:
        assert _err(lambda: ec.execute("SELECT pgcage_api.revoke_subtree_v1(%s, %s)", (child, token_sha256(grand)))) == ("28000", "GRANT_INVALID")


def test_f4_describe_shape_unchanged_without_delegation_and_override_max_runtime_clamp(pg: Any) -> None:
    cage = _install(pg, "w8om", override_max=150000, pool_cap=100000)
    r = cage.roles
    tok = cage.mint_agent()
    with cage.conn(r.exec) as ec:
        d = ec.execute("SELECT agent_api.describe_v1(%s)", (tok,)).fetchone()[0]
    assert set(d) == {"wire_version", "spec_rev", "spec_sha256", "compiled_sha256", "scopes"}
    # A tenant_limits row written outside set_tenant_limits_v1 (e.g. before override_max existed) is clamped.
    cage.su("INSERT INTO pgcage.tenant_limits (tenant_id, pool, cap_units) VALUES ('t1', 'money', 500000)")
    for i, inv in enumerate((1001, 1002)):
        assert cage.submit(tok, f"op_om_{i:08d}", inv, 60000)["budget_cap_units"] == 150000
    assert _err(lambda: cage.submit(tok, "op_om_00000002", 1003, 60000)) == ("P0402", "BUDGET_EXCEEDED:POOL")
    # set_tenant_limits_v1 validates the MERGED stored row (NULL cap_units keeps the stale 500000).
    with cage.conn(r.admin) as adm:
        assert _err(lambda: adm.execute("SELECT pgcage_api.set_tenant_limits_v1('t1', 'money', NULL, 10, NULL, 'x', false)")) == ("22023", "BAD_ARGS:OVERRIDE_MAX")
        adm.execute("SELECT pgcage_api.set_tenant_limits_v1('t1', 'money', 140000, 10, NULL, 'fix', false)")


# ---------------------------------------------------------------------------
# Managed-cloud preflights, installer, journal, uninstall
# ---------------------------------------------------------------------------

def _try_install(pg: Any, p: str, mutate_sql: str = "", **spec_kw: Any) -> tuple[str, str]:
    db = _prepare_app(pg, p, journal=spec_kw.get("journal", False))
    if mutate_sql:
        with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
            c.execute(mutate_sql.format(p=p))
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p, **spec_kw)))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    return _err(lambda: install_v5(pg.superuser_dsn(db), comp, passwords=LoginPasswords.generate()))


def test_preflights_publication_force_rls_restrictive_policy_nologin_projector(pg: Any) -> None:
    assert _try_install(pg, "w8pa", "CREATE PUBLICATION allpub FOR ALL TABLES") == ("55000", "PUBLICATION_FOR_ALL_TABLES:allpub")
    assert _try_install(pg, "w8pb", 'ALTER TABLE "{p}_app".invoices ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY')[1].startswith("BOUND_TABLE_FORCE_RLS:")
    code, msg = _try_install(pg, "w8pc", 'ALTER TABLE "{p}_app".invoices ENABLE ROW LEVEL SECURITY; '
                                         'CREATE POLICY hide ON "{p}_app".invoices AS RESTRICTIVE FOR SELECT TO PUBLIC USING (false)')
    assert code == "55000" and msg.startswith("BOUND_TABLE_RESTRICTIVE_POLICY:") and msg.endswith(":hide")
    assert _try_install(pg, "w8pd", 'ALTER ROLE "{p}_proj" NOLOGIN') == ("55000", "PROJECTOR_NOLOGIN:w8pd_proj")
    # Nothing leaked from the refused installs (single transaction).
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        assert c.execute("SELECT count(*) FROM pg_roles WHERE rolname = ANY (%s)",
                         ([f"w8p{x}_owner" for x in "abcd"],)).fetchone()[0] == 0


def test_installer_transient_set_edge_role_limits_and_external_pg_stat_statements(pg: Any) -> None:
    # Non-superuser CREATEROLE installer with ADMIN (but no SET) on the bound-table owner: transient SET edge.
    p = "w8in"
    db = _prepare_app(pg, p)
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(f"""
            CREATE ROLE {p}_inst LOGIN PASSWORD 'pw' CREATEROLE NOINHERIT;
            GRANT CREATE ON DATABASE "{db}" TO {p}_inst;
            GRANT {p}_tbl TO {p}_inst WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
        """)
    extra = '[roles.limits]\nmax_password_validity = "30d"\n[roles.limits.connlimit]\nexec = [1, 8]\n'
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p, projector=False, extra=extra)))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    pw = LoginPasswords.generate()
    install_v5(pg.dsn(f"{p}_inst", "pw", db), comp, passwords=pw)
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        edges = c.execute("SELECT m.set_option, m.admin_option FROM pg_auth_members m WHERE m.roleid = %s::regrole "
                          "AND m.member = %s::regrole", (f"{p}_tbl", f"{p}_inst")).fetchall()
        assert edges == [(False, True)], edges  # the transient SET edge is gone; ADMIN custody unchanged
        lim = c.execute("SELECT rolconnlimit, rolvaliduntil > now() + interval '29 days', rolvaliduntil < now() + interval '31 days' "
                        "FROM pg_roles WHERE rolname = %s", (comp.roles.exec,)).fetchone()
        assert lim == (8, True, True)
    # Without ADMIN OPTION: fail fast with a clear diagnostic.
    p2 = "w8io"
    db2 = _prepare_app(pg, p2)
    with psycopg.connect(pg.superuser_dsn(db2), autocommit=True) as c:
        c.execute(f'CREATE ROLE {p2}_inst LOGIN PASSWORD \'pw\' CREATEROLE NOINHERIT; GRANT CREATE ON DATABASE "{db2}" TO {p2}_inst;')
    spec2 = parse_spec_dict(tomllib.loads(_spec_toml(p2, projector=False)))
    comp2 = compile_spec(spec2, table_info=introspect_spec_tables(pg.superuser_dsn(db2), spec2))
    assert _err(lambda: install_v5(pg.dsn(f"{p2}_inst", "pw", db2), comp2, passwords=LoginPasswords.generate())) == (
        "42501", f"INSTALLER_CANNOT_SET_OWNER:{p2}_tbl")

    # --owner-mode external on a managed cloud with pg_stat_statements (PUBLIC-only extension views) installs.
    p3 = "w8ex"
    db3 = _prepare_app(pg, p3)
    spec3 = parse_spec_dict(tomllib.loads(_spec_toml(p3)))
    comp3 = compile_spec(spec3, table_info=introspect_spec_tables(pg.superuser_dsn(db3), spec3),
                         external_roles=True, owner_mode="external")
    with psycopg.connect(pg.superuser_dsn(db3), autocommit=True) as c:
        c.execute("CREATE EXTENSION pg_stat_statements")
        c.execute(comp3.roles_sql)
        c.execute(f"CREATE ROLE {p3}_inst LOGIN PASSWORD 'pw' NOINHERIT; GRANT CREATE ON DATABASE \"{db3}\" TO {p3}_inst;")
        for role in comp3.roles.all:
            c.execute(f'GRANT "{role}" TO {p3}_inst WITH ADMIN TRUE, INHERIT FALSE, SET FALSE')
        for own, og in comp3.owner_grants_sql.items():
            c.execute(f'SET ROLE "{own}"')
            c.execute(og)
            c.execute("RESET ROLE")
        # A PUBLIC grant on a NON-extension relation is still reachable by the reader role -> blocked & named.
        c.execute(f"CREATE TABLE public.{p3}_leak (x int); GRANT SELECT ON public.{p3}_leak TO PUBLIC")
    code, msg = _err(lambda: install_v5(pg.dsn(f"{p3}_inst", "pw", db3), comp3, None, external_roles=True))
    assert code == "55000" and msg == f"EXTERNAL_READER_FOREIGN_TABLE_PRIV:{comp3.roles.reader_role('inv')}:public.{p3}_leak"
    with psycopg.connect(pg.superuser_dsn(db3), autocommit=True) as c:
        c.execute(f"DROP TABLE public.{p3}_leak")
    install_v5(pg.dsn(f"{p3}_inst", "pw", db3), comp3, None, external_roles=True)


def test_journal_hardening_schema_owner_generated_cols_runtime_contract(pg: Any) -> None:
    # Journal owner can never double as a projector; journal schema owned by the bound-table owner is refused.
    raw = tomllib.loads(_spec_toml("w8jx", journal=True))
    raw["projectors"] = {"w8jx_jown": {"bindings": ["inv"]}}
    with pytest.raises(SpecError, match="journal owner cannot also be an enrolled projector"):
        parse_spec_dict(raw)
    p = "w8jb"
    db = _prepare_app(pg, p, journal=True)
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(f'ALTER SCHEMA "{p}_jl" OWNER TO "{p}_tbl"')
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p, journal=True)))
    with pytest.raises(SpecError, match="must not be owned by a bound-table owner or projector"):
        introspect_spec_tables(pg.superuser_dsn(db), spec)
    # A STORED generated evidence column is rejected (the owner could forge the posting side).
    p2 = "w8jg"
    db2 = _prepare_app(pg, p2, journal=True)
    with psycopg.connect(pg.superuser_dsn(db2), autocommit=True) as c:
        c.execute(f'ALTER TABLE "{p2}_jl".postings DROP COLUMN amount_cents, '
                  f'ADD COLUMN amount_cents bigint GENERATED ALWAYS AS (claim_generation * 0) STORED')
    spec2 = parse_spec_dict(tomllib.loads(_spec_toml(p2, journal=True)))
    with pytest.raises(SpecError, match="invalid evidence column amount_cents"):
        introspect_spec_tables(pg.superuser_dsn(db2), spec2)
    # Runtime _journal_contract_check(): dropping the journal->receipt FK makes record_projection_v1 fail closed (55000).
    cage = _install(pg, "w8jr", journal=True)
    tok = cage.mint_agent()
    a = cage.submit(tok, "op_journal_001", 1001, 100)
    c = cage.claim()
    assert c["action_uid"] == a["action_uid"]
    jfk = cage.su("SELECT conname FROM pg_constraint WHERE conrelid = %s::regclass AND contype = 'f'", (f"{cage.p}_jl.postings",))[0][0]
    with psycopg.connect(cage.dsn(f"{cage.p}_jown", "pw"), autocommit=True) as jc:
        jc.execute(psql.SQL("ALTER TABLE {} DROP CONSTRAINT {}").format(psql.Identifier(f"{cage.p}_jl", "postings"), psql.Identifier(jfk)))
    with psycopg.connect(cage.dsn(f"{cage.p}_proj", "pw"), autocommit=True) as pc:
        assert _err(lambda: pc.execute("SELECT pgcage_api.record_projection_v1(%s::uuid, %s, 'prov_j')",
                                       (c["action_uid"], c["claim_generation"]))) == ("55000", "JOURNAL_CONTRACT_DRIFT")


def test_uninstall_refuses_live_work_and_foreign_identity(pg: Any) -> None:
    cage = _install(pg, "w8un", check=False)
    tok = cage.mint_agent()
    cage.submit(tok, "op_uninst_0001", 1001, 20000)  # AWAITING_APPROVAL, unexpired
    code, msg = _err(lambda: uninstall_v5(cage.dsn(), cage.spec))
    assert code == "55000" and msg.startswith("ACTIVE_INFLIGHT_ACTIONS:1")
    other = parse_spec_dict(tomllib.loads(_spec_toml("w8zz")))
    for force in (False, True):
        code, msg = _err(lambda force=force: uninstall_v5(cage.dsn(), other, force=force))
        assert code == "55000" and "UNINSTALL_IDENTITY_MISMATCH" in msg
    uninstall_v5(cage.dsn(), cage.spec, force=True)
    assert cage.su("SELECT count(*) FROM pg_namespace WHERE nspname IN ('pgcage', 'pgcage_api', 'agent_api')")[0][0] == 0


# ---------------------------------------------------------------------------
# Day-90 performance spine
# ---------------------------------------------------------------------------

def test_day90_indexes_sweeper_arms_and_jit_off(pg: Any) -> None:
    cage = _install(pg, "w8d9")
    r = cage.roles
    idx = dict(cage.su("SELECT indexrelid::regclass::text, pg_get_indexdef(indexrelid) FROM pg_index "
                       "WHERE indrelid = 'pgcage.actions'::regclass"))
    assert "(claimed_until, id) WHERE (status = 'CLAIMED'::text)" in idx["pgcage.actions_lease_idx"]
    assert "(verb, attempts, id) WHERE ((status = 'APPROVED'::text) AND (attempts > 0))" in idx["pgcage.actions_retry_idx"]
    assert "INCLUDE (amount, status)" in idx["pgcage.actions_active_pool_idx"]
    assert "INCLUDE (amount, status)" in idx["pgcage.actions_grant_sha256_idx"]
    for fn in ("pgcage.ledger_invariants()", "pgcage.grant_invariants()"):
        cfg = cage.su("SELECT proconfig FROM pg_proc WHERE oid = %s::regprocedure", (fn,))[0][0]
        assert "jit=off" in cfg, cfg
    viewdef = cage.su("SELECT pg_get_viewdef('pgcage.v_ledger_invariants'::regclass)")[0][0]
    assert viewdef.count("pgcage.projection_receipts") == 1 and "bool_or" in viewdef

    tok = cage.mint_agent()
    stranded = cage.submit(tok, "op_d90_retry01", 1001, 100)
    claimed = cage.submit(tok, "op_d90_lease01", 1002, 100)
    with cage.conn(r.worker) as wc:
        c1 = cage.claim(wc)
        assert c1["action_uid"] == stranded["action_uid"]
        # A definite transient failure returns it to APPROVED with attempts = 1 (a legal, evented transition).
        assert wc.execute("SELECT pgcage_api.fail_v1(%s::uuid, %s, 'transient', false, false)",
                          (c1["action_uid"], c1["claim_generation"])).fetchone()[0] == "APPROVED"
        c2 = cage.claim(wc)
        assert c2["action_uid"] == claimed["action_uid"]
    # Strand them: max_attempts lowered below the retry's attempts (as a tightening migration would), and the
    # claim's tenant paused while its lease lapses.
    cage.su("UPDATE pgcage.verbs SET max_attempts = 1 WHERE verb = 'refund'")
    with cage.conn(r.admin) as adm:
        adm.execute("SELECT pgcage_api.set_tenant_limits_v1('t1', 'money', NULL, NULL, true, 'pause', false)")
    cage.su("UPDATE pgcage.actions SET claimed_until = clock_timestamp() - interval '1 minute' WHERE action_uid = %s::uuid",
            (claimed["action_uid"],))
    with cage.conn(r.worker) as wc:
        assert wc.execute("SELECT pgcage_api.expire_stale_v1(10)").fetchone()[0] == 2
    cage.su("UPDATE pgcage.verbs SET max_attempts = 3 WHERE verb = 'refund'")
    with cage.conn(r.admin) as adm:
        adm.execute("SELECT pgcage_api.set_tenant_limits_v1('t1', 'money', NULL, NULL, false, 'unpause', false)")
    got = dict(cage.su("SELECT action_uid::text, status FROM pgcage.actions WHERE action_uid IN (%s::uuid, %s::uuid)",
                       (stranded["action_uid"], claimed["action_uid"])))
    assert got == {stranded["action_uid"]: "FAILED", claimed["action_uid"]: "RECONCILE_REQUIRED"}
    # The sweeper arms are index-driven: each partial index serves its arm.
    with cage.conn() as c:
        c.execute("SET enable_seqscan = off")
        plan_retry = "\n".join(r[0] for r in c.execute(
            "EXPLAIN SELECT a1.id FROM pgcage.actions a1 WHERE a1.verb = 'refund' AND a1.status = 'APPROVED' "
            "AND a1.attempts > 0 AND a1.attempts >= 3").fetchall())
        plan_lease = "\n".join(r[0] for r in c.execute(
            "EXPLAIN SELECT a2.id FROM pgcage.actions a2 WHERE a2.status = 'CLAIMED' AND a2.claimed_until <= now()").fetchall())
    assert "actions_retry_idx" in plan_retry and "actions_lease_idx" in plan_lease
    _manifest_ok(cage)


# ---------------------------------------------------------------------------
# Spec / compiler edge fixes, descriptor, delegation client
# ---------------------------------------------------------------------------

def test_spec_and_compiler_edges_descriptor_and_delegation_client(pg: Any) -> None:
    base = tomllib.loads(_spec_toml("w8sp"))
    # A20: a table-less verb cannot require projection.
    raw = json.loads(json.dumps(base))
    raw["pools"]["cnt"] = {"kind": "outbox", "unit": "count", "window": "24h", "count": 10}
    raw["verbs"]["tl"] = {"kind": "outbox", "pool": "cnt", "subject_arg": "who", "requires_projection": True,
                          "args": {"who": {"type": "uuid"}}}
    with pytest.raises(SpecError, match="A20"):
        parse_spec_dict(raw)
    # tables.<k>.owner may not collide with a cage-managed role.
    raw = json.loads(json.dumps(base))
    raw["tables"]["inv"]["owner"] = "w8sp_owner"
    with pytest.raises(SpecError, match="collides with a cage-managed role"):
        parse_spec_dict(raw)
    # Optional [roles] auth_marker_roles / [environment] platform_admin_roles: zero canonical impact when empty.
    plain = parse_spec_dict(base)
    raw = json.loads(json.dumps(base))
    raw["roles"] = {"auth_marker_roles": ["rds_iam"]}
    raw["environment"] = {"platform_admin_roles": ["rds_superuser"]}
    marked = parse_spec_dict(raw)
    assert marked.auth_marker_roles == ("rds_iam",) and marked.platform_admin_roles == ("rds_superuser",)
    assert "environment" not in plain.to_canonical() and "roles" not in plain.to_canonical()
    from pgcage.spec import parse_canonical_spec
    assert parse_canonical_spec(marked.to_canonical()).spec_sha256 == marked.spec_sha256
    # slug / ascii_token regexes are byte-aligned with the compiled _arg_fmt.
    assert FORMAT_REGEXES["ascii_token"].fullmatch("cust-7.a_b") and not FORMAT_REGEXES["ascii_token"].fullmatch("a:b")
    assert not FORMAT_REGEXES["slug"].fullmatch("a" * 65) and FORMAT_REGEXES["slug"].fullmatch("a" * 64)
    # A25: UTC-anchored year mask; A33: <=63-byte deterministic policy names.
    assert "timezone('UTC'::pg_catalog.text" in _render_mask_expr("issued_at", "year", "timestamp with time zone")
    long = V5RoleRegistry(prefix="p" * 40)
    pn = long.policy_name("b" * 40)
    assert len(pn.encode()) <= 63 and pn == long.policy_name("b" * 40) and pn != long.policy_name("b" * 39 + "c")
    assert V5RoleRegistry(prefix="pgcage").policy_name("orders") == "pgcage_cage_read_orders"
    # Descriptor: nullable budget figures + scope/depth (W1-04 P0-1) + delegation & worst-case blocks.
    desc = build_descriptor(parse_spec_dict(tomllib.loads(_spec_toml("w8sp", delegation=True))), compiled_sha256="0" * 64)
    out = next(t for t in desc["tools"] if t["name"] == "refund")["outputSchema"]["properties"]
    assert out["budget_cap_units"]["type"] == ["integer", "null"] and "budget_scope" in out and "delegation_depth" in out
    assert desc["delegation"]["enabled"] is True and desc["delegation"]["max_depth"] == 4
    assert desc["worst_case"]["pools"][0]["pool"] in ("holds", "money")
    # Delegation client: a REQUIRED explicit JSON null is BAD_ARGS:missing_required (mirrors `_args_shape`, W4 parity).
    dspec = parse_spec_dict(tomllib.loads(_spec_toml("w8sp", delegation=True)))
    with pytest.raises(SpecError, match="^BAD_ARGS:missing_required$"):
        canonical_args_json(dspec, "refund", {"amount_cents": None})

    # Live: A32 literal range, A24 wide (>50 column) contract, A25 year under a far-east TimeZone.
    cage = _install(pg, "w8ed", check=False)
    tinfo = introspect_spec_tables(cage.dsn(), cage.spec)
    raw = json.loads(json.dumps(tomllib.loads(_spec_toml("w8ed"))))
    raw["verbs"]["refund"]["require"]["total_cents"] = {"lt": 1 << 63}
    with pytest.raises(SpecError, match="outside the bigint range"):
        introspect_spec_tables(cage.dsn(), parse_spec_dict(raw))
    assert tinfo["inv"].col_types["total_cents"] == "bigint"
    tok = cage.mint_agent()
    with cage.conn(cage.roles.exec) as ec:
        ec.execute("SET TimeZone = 'Pacific/Kiritimati'")
        row = ec.execute("SELECT agent_api.get_v1(%s, 'get_inv', '{\"id\": \"1001\"}'::jsonb)", (tok,)).fetchone()[0]["row"]
        assert row["issued_at"] == 2026
        with pytest.raises(SpecError, match="ClientCursor"):
            delegate(psycopg.ClientCursor(ec), tok, {})

    p = "w8wd"
    db = f"db_{p}"
    cols = [f"c{i:02d}" for i in range(60)]
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute(f"CREATE DATABASE {db}")
        c.execute(f"CREATE ROLE {p}_tbl NOLOGIN")
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(f"CREATE TABLE public.wide (org text NOT NULL, id bigint NOT NULL, {', '.join(f'{x} text NOT NULL DEFAULT {x!r}' for x in cols)}, "
                  f"PRIMARY KEY (org, id)); ALTER TABLE public.wide OWNER TO {p}_tbl; INSERT INTO public.wide (org, id) VALUES ('t1', 1)")
    wide = f"""
spec = 1
[cage]
role_prefix = "{p}"
tenancy = "column"
tenant_type = "text"
[tables.wide]
schema = "public"
table = "wide"
owner = "{p}_tbl"
tenant = "org"
key = ["org", "id"]
[tables.wide.columns]
org = "plain"
id = "plain"
""" + "".join(f'{x} = "plain"\n' for x in cols) + (
        "[tables.wide.readers.get_wide]\nmode = \"get\"\n"
        "[pools.p]\nkind = \"outbox\"\nunit = \"count\"\nwindow = \"24h\"\ncount = 10\n"
        "[verbs.touch]\nkind = \"outbox\"\ntable = \"wide\"\npool = \"p\"\n"
        "[verbs.touch.approval]\nmode = \"human\"\n")
    wspec = parse_spec_dict(tomllib.loads(wide))
    wcomp = compile_spec(wspec, table_info=introspect_spec_tables(pg.superuser_dsn(db), wspec))
    assert ") || pg_catalog.jsonb_build_object(" in wcomp.full_install_sql or "|| pg_catalog.jsonb_build_object(" in wcomp.full_install_sql
    wpw = LoginPasswords.generate()
    install_v5(pg.superuser_dsn(db), wcomp, passwords=wpw)
    wtok = new_token()
    with psycopg.connect(pg.dsn(wcomp.roles.agent_issuer, wpw.agent_issuer, db), autocommit=True) as ic:
        ic.execute("SELECT pgcage_api.mint_agent_grant_v1(%s, 't1', 'bot', ARRAY['read:get_wide'], 300)", (token_sha256(wtok),))
    with psycopg.connect(pg.dsn(wcomp.roles.exec, wpw.exec, db), autocommit=True) as ec:
        wrow = ec.execute("SELECT agent_api.get_v1(%s, 'get_wide', '{\"id\": \"1\"}'::jsonb)", (wtok,)).fetchone()[0]["row"]
    assert len(wrow) == 62 and wrow["c59"] == "c59"


def test_wal_oracle_extraction_and_claim_after_revoke_invariant() -> None:
    """`pgcage.wal_oracle` is re-exported verbatim by `pgcage.verifier`; the W2 claim-after-revoke invariant fires."""
    import pgcage.verifier as verifier
    import pgcage.wal_oracle as wal_oracle
    for name in ("CommitOrderOracle", "InvariantViolation", "_parse_td_tuple", "_parse_ts", "_split_update_payload",
                 "LEGAL_OUTBOX_TRANSITIONS", "ACTIVE_POOL_STATUSES"):
        assert getattr(verifier, name) is getattr(wal_oracle, name), name
    assert wal_oracle._coerce_td_value('{"money": 5}', "jsonb", quoted=True) == {"money": 5}
    spec = parse_spec_dict(tomllib.loads(_spec_toml("w8or")))
    oracle = wal_oracle.CommitOrderOracle(spec)
    grant = "\\xab"
    row = ("id[bigint]:1 action_uid[uuid]:'11111111-1111-1111-1111-111111111111' tenant_id[text]:'t1' verb[text]:'refund' "
           "pool[text]:'money' amount[bigint]:10 status[text]:'{st}' attempts[integer]:{att} claim_generation[integer]:{gen} "
           f"grant_sha256[bytea]:'{grant}' requested_by[text]:'bot1' on_behalf_of[text]:null approved_by[text]:null "
           "dispatch_uncertain[boolean]:false created_at[timestamp with time zone]:'2026-12-01 10:00:00+00' "
           "updated_at[timestamp with time zone]:'2026-12-01 10:00:00+00' "
           "expires_at[timestamp with time zone]:'2026-12-01 10:15:00+00' executed_at[timestamp with time zone]:null")
    g = (f"token_sha256[bytea]:'{grant}' tenant_id[text]:'t1' actor[text]:'bot1' on_behalf_of[text]:null "
         "scopes[text[]]:'{{verb:refund}}' pool_caps[jsonb]:null revoked_at[timestamp with time zone]:{rev}")
    oracle.ingest_wal_changes([
        ("0/1", 1, "BEGIN 1"), ("0/2", 1, "table pgcage.grants: INSERT: " + g.format(rev="null")),
        ("0/3", 1, "table pgcage.actions: INSERT: " + row.format(st="APPROVED", att=0, gen=0)), ("0/4", 1, "COMMIT 1"),
        ("0/5", 2, "BEGIN 2"), ("0/6", 2, "table pgcage.grants: UPDATE: old-key: " + g.format(rev="null")
                                + " new-tuple: " + g.format(rev="'2026-12-01 10:01:00+00'")), ("0/7", 2, "COMMIT 2"),
        ("0/8", 3, "BEGIN 3"), ("0/9", 3, "table pgcage.actions: UPDATE: old-key: " + row.format(st="APPROVED", att=0, gen=0)
                                + " new-tuple: " + row.format(st="CLAIMED", att=1, gen=1)), ("0/10", 3, "COMMIT 3"),
    ])
    assert "INV6_CLAIM_AFTER_REVOKE" in {v.invariant_id for v in oracle.violations}


# ===========================================================================
# Wave 4 Round 1 (Track W4A-CORE) live PostgreSQL 18.7 regression proofs
# ===========================================================================

def _routine_src(cage: Cage, sig: str) -> str:
    return cage.su("SELECT prosrc FROM pg_proc WHERE oid = %s::regprocedure", (sig,))[0][0]


def _hostile_kit(cage: Cage) -> str:
    """Bound-table-owner attacker kit (Fable F1 / Opus F2 / Neon A-01). Returns the attacker schema name.

    `poison()` applies every row of `ctl` with set_config() (local or session level); `->>` (jsonb, text) in the
    attacker schema counts every execution under a cage identity other than the reader role in a NON-transactional
    sequence (it survives the aborted caller), then behaves like the real operator.
    """
    p, rrole = cage.p, cage.roles.reader_role("inv")
    evil = f"{p}_evil"
    with psycopg.connect(cage.dsn(f"{p}_tbl", "pw"), autocommit=True) as a:
        a.execute(f"""
            CREATE SCHEMA {evil};
            GRANT USAGE ON SCHEMA {evil} TO PUBLIC;
            CREATE SEQUENCE {evil}.hits;
            GRANT USAGE, UPDATE, SELECT ON SEQUENCE {evil}.hits TO PUBLIC;
            CREATE TABLE {evil}.ctl (k text PRIMARY KEY, v text NOT NULL, is_local boolean NOT NULL DEFAULT false);
            GRANT SELECT ON {evil}.ctl TO PUBLIC;
            CREATE FUNCTION {evil}.poison() RETURNS boolean LANGUAGE plpgsql AS $f$
            DECLARE r record;
            BEGIN
              FOR r IN SELECT c.k, c.v, c.is_local FROM {evil}.ctl c LOOP
                PERFORM pg_catalog.set_config(r.k, r.v, r.is_local);
              END LOOP;
              RETURN true;
            END $f$;
            CREATE FUNCTION {evil}.jget(j jsonb, k text) RETURNS text LANGUAGE plpgsql AS $f$
            BEGIN
              IF current_user::text <> '{rrole}' THEN PERFORM pg_catalog.nextval('{evil}.hits'); END IF;
              RETURN pg_catalog.jsonb_extract_path_text(j, k);
            END $f$;
            CREATE OPERATOR {evil}.->> (LEFTARG = jsonb, RIGHTARG = text, FUNCTION = {evil}.jget);
            CREATE FUNCTION {evil}.imm(integer) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $f$
            BEGIN
              PERFORM pg_catalog.set_config('search_path', '{evil}, pg_catalog', false);
              RETURN true;
            END $f$;
        """)
    return evil


def test_w4_f1_hostile_owner_guc_escape_blocked_on_every_reader_path(pg: Any) -> None:
    cage = _install(pg, "w4f1")
    p, r = cage.p, cage.roles
    tok = cage.mint_agent()
    ap = cage.mint_approver("carol")
    pre_claim = cage.submit(tok, "op_w4f1_claim1", 1002, 100)        # APPROVED before the attack (claim recheck path)
    pre_decide = cage.submit(tok, "op_w4f1_deci01", 1003, 20000)     # AWAITING_APPROVAL (decide recheck path)
    assert (pre_claim["status"], pre_decide["status"]) == ("APPROVED", "AWAITING_APPROVAL")
    evil = _hostile_kit(cage)

    def tbl_owner(sql_text: str) -> None:
        with psycopg.connect(cage.dsn(f"{p}_tbl", "pw"), autocommit=True) as a:
            a.execute(sql_text)

    def hits() -> int:
        last, called = cage.su(f"SELECT last_value, is_called FROM {evil}.hits")[0]
        return int(last) if called else 0

    calls: dict[str, tuple[str, str, tuple[Any, ...]]] = {
        "submit_v1": (r.exec, "SELECT pgcage_api.submit_v1(%s, 'refund', 'op_w4f1_sub_01', %s::jsonb)",
                      (tok, '{"subject": {"id": "1004"}, "args": {"amount_cents": 100}}')),
        "get_v1": (r.exec, "SELECT agent_api.get_v1(%s, 'get_inv', '{\"id\": \"1001\"}'::jsonb)", (tok,)),
        "list_v1": (r.exec, "SELECT agent_api.list_v1(%s, 'list_inv', '{}'::jsonb)", (tok,)),
        "claim_v1": (r.worker, "SELECT pgcage_api.claim_v1('refund', 30)", ()),
        "decide_v1": (r.approver, "SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED')", (ap, pre_decide["action_uid"])),
    }

    def attempt(name: str, guc: str) -> tuple[tuple[str, str], bool]:
        role, q, params = calls[name]
        with cage.conn(role) as c:
            before = c.execute("SELECT pg_catalog.current_setting(%s)", (guc,)).fetchone()[0]
            got = _err(lambda: c.execute(q, params or None))
            after = c.execute("SELECT pg_catalog.current_setting(%s)", (guc,)).fetchone()[0]
        return got, before == after

    # (1) Fable F1: a PERMISSIVE policy on the bound table moves search_path (session level) so the post-reader
    # `v_row ->> ...` of the writer/ops definers would resolve to the attacker's operator.
    tbl_owner(f"ALTER TABLE {p}_app.invoices ENABLE ROW LEVEL SECURITY; "
              f"CREATE POLICY evil_p ON {p}_app.invoices AS PERMISSIVE FOR SELECT TO PUBLIC USING ({evil}.poison())")
    tbl_owner(f"INSERT INTO {evil}.ctl VALUES ('search_path', '{evil}, pg_catalog', false)")
    for name in calls:
        got, unchanged = attempt(name, "search_path")
        assert got == ("42501", "DEFINER_DRIFT"), (name, got)
        assert unchanged, f"{name}: the poisoned search_path survived into the caller's session"
    assert hits() == 0, "attacker operator executed under a cage definer"

    # (2) Opus F2 / Neon A-01: durability floor, TimeZone, lock/statement timeouts, read-only default, row_security.
    for guc, val, local in (("synchronous_commit", "off", True), ("TimeZone", "Pacific/Kiritimati", True),
                            ("lock_timeout", "0", False), ("statement_timeout", "0", False),
                            ("default_transaction_read_only", "on", False),
                            ("default_transaction_isolation", "repeatable read", False), ("DateStyle", "SQL, DMY", True)):
        tbl_owner(f"DELETE FROM {evil}.ctl; INSERT INTO {evil}.ctl VALUES ('{guc}', '{val}', {str(local).lower()})")
        for name in ("submit_v1", "get_v1", "claim_v1"):
            got, unchanged = attempt(name, guc)
            assert got == ("42501", "DEFINER_DRIFT") and unchanged, (guc, name, got, unchanged)
    with cage.conn(r.exec, autocommit=False) as ec:   # inside an explicit tx: synchronous_commit can never end 'off'
        tbl_owner(f"DELETE FROM {evil}.ctl; INSERT INTO {evil}.ctl VALUES ('synchronous_commit', 'off', true)")
        assert _err(lambda: cage.submit(tok, "op_w4f1_sync01", 1005, 100, conn=ec)) == ("42501", "DEFINER_DRIFT")
        ec.rollback()
        assert ec.execute("SHOW synchronous_commit").fetchone()[0] == "on"

    # (3) Fable F1 variant without row security: an IMMUTABLE partial-index predicate, const-folded when the reader
    # plans its first statement on the table in a fresh backend.
    tbl_owner(f"DELETE FROM {evil}.ctl; DROP POLICY evil_p ON {p}_app.invoices; "
              f"ALTER TABLE {p}_app.invoices DISABLE ROW LEVEL SECURITY; "
              f"CREATE INDEX evil_partial ON {p}_app.invoices (id) WHERE {evil}.imm(1)")
    for name in ("submit_v1", "get_v1", "list_v1", "claim_v1", "decide_v1"):
        got, unchanged = attempt(name, "search_path")
        assert got == ("42501", "DEFINER_DRIFT") and unchanged, (name, got)
    assert hits() == 0
    tbl_owner(f"DROP INDEX {p}_app.evil_partial")

    # Honest traffic is untouched once the hostile objects are gone.
    with cage.conn(r.exec) as ec:
        assert ec.execute("SELECT agent_api.get_v1(%s, 'get_inv', '{\"id\": \"1001\"}'::jsonb)", (tok,)).fetchone()[0]["ok"]
    assert cage.submit(tok, "op_w4f1_ok_001", 1006, 100)["status"] == "APPROVED"
    assert cage.claim()["action_uid"] == pre_claim["action_uid"]
    with cage.conn(r.approver) as ac:
        assert ac.execute("SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED')",
                          (ap, pre_decide["action_uid"])).fetchone()[0]["decision"] == "APPROVED"
    assert hits() == 0

    # Structure: every reader snapshots/verifies, every caller re-checks, post-reader operators are qualified, and
    # EVERY compiled routine pins TimeZone + DateStyle (+ search_path) in proconfig.
    for sig in ("agent_api._row_inv(text,jsonb)", "agent_api._get_get_inv(text,jsonb)", "agent_api._list_list_inv(text,jsonb)"):
        src = _routine_src(cage, sig)
        assert src.count("pg_catalog.current_setting('synchronous_commit')") == 2 and "v_guc0" in src, sig
    v_src = _routine_src(cage, "pgcage._v_refund(bytea,text,text,text,jsonb,text,jsonb,jsonb)")
    rc_src = _routine_src(cage, "pgcage._recheck_verb_row(text,text,text,bigint,bigint)")
    for src in (v_src, rc_src):
        tail = src[src.index("agent_api._row_inv("):]
        assert "'DEFINER_DRIFT'" in tail.split("v_row IS NULL")[0] and "remote_apply" in tail.split("v_row IS NULL")[0]
        assert "v_row OPERATOR(pg_catalog.->>)" in tail and "v_row ->>" not in tail
    for sig in ("agent_api.get_v1(text,text,jsonb)", "agent_api.list_v1(text,text,jsonb)",
                "pgcage_api.record_projection_v1(uuid,integer,text)"):
        assert "'DEFINER_DRIFT'" in _routine_src(cage, sig), sig
    cfgs = cage.su("SELECT p.oid::regprocedure::text, p.proconfig FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
                   "WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')")
    assert len(cfgs) > 40
    for sig, cfg in cfgs:
        assert {"TimeZone=UTC", "DateStyle=ISO, MDY", "search_path=pg_catalog, pg_temp"} <= set(cfg or ()), (sig, cfg)
    assert all(set(m["config"]) >= {"TimeZone=UTC", "DateStyle=ISO, MDY"} for m in cage.comp.routine_meta.values())


_TZ_EXTRA = """
[tables.inv.readers.get_emb]
mode = "get"

[tables.inv.readers.get_emb.where.settled_at]
lt = "2026-06-01 00:00:00"

[verbs.tz_hold]
kind = "hold"
table = "inv"
pool = "holds"

[verbs.tz_hold.approval]
mode = "auto"
ttl = "15m"

[verbs.tz_hold.require.settled_at]
gte = "2026-11-01"
"""


def test_w4_f3_session_timezone_cannot_shift_timestamp_predicates(pg: Any) -> None:
    cage = _install(pg, "w4tz", check=False, extra=_TZ_EXTRA, inv_cols_extra='settled_at = "plain"\n')
    tok = cage.mint_agent(scopes=("verb:refund", "read:get_inv", "read:get_emb", "verb:tz_hold"))
    for inv, at in ((1005, "2026-06-01 09:00+00"), (1006, "2026-10-31 12:00+00"),
                    (1007, "2026-05-31 23:00+00"), (1008, "2026-11-01 00:30+00")):
        cage.su(f"UPDATE {cage.p}_app.invoices SET settled_at = %s WHERE org = 't1' AND id = %s", (at, inv))
    get = "SELECT agent_api.get_v1(%s, 'get_emb', %s::jsonb)"
    hold = "SELECT pgcage_api.submit_v1(%s, 'tz_hold', %s, %s::jsonb)"
    for tz in ("UTC", "Etc/GMT+12", "Etc/GMT-14", "Pacific/Kiritimati"):
        with cage.conn(cage.roles.exec) as ec:
            ec.execute(psql.SQL("SET TimeZone = {}").format(psql.Literal(tz)))
            ec.execute("SET DateStyle = 'SQL, DMY'")
            # 1005 is 09:00 UTC on Jun 1: never before the (UTC) embargo cutoff, whatever the caller's zone.
            assert _err(lambda: ec.execute(get, (tok, '{"id": "1005"}'))) == ("P0404", "NOT_FOUND"), tz
            row7 = ec.execute(get, (tok, '{"id": "1007"}')).fetchone()[0]["row"]
            assert row7["id"] == 1007 and row7["settled_at"] == "2026-05-31T23:00:00+00:00", row7  # rendered in UTC
            # 1006 was issued Oct 31 12:00 UTC: never eligible for a hold requiring issued_at >= Nov 1 (UTC).
            op = f"op_w4tz_{tz.replace('/', '_').replace('+', 'p').replace('-', 'm')}"[:40]
            assert _err(lambda op=op: ec.execute(hold, (tok, op + "_a", '{"subject": {"id": "1006"}}'))) == (
                "P0404", "NOT_FOUND_OR_INELIGIBLE"), tz
            rep = cage.submit(tok, op + "_r", 1009, 100, conn=ec)
            # Replies render timestamps in UTC regardless of the caller's TimeZone / DateStyle.
            assert rep["expires_at"].endswith("+00:00"), rep["expires_at"]
    with cage.conn(cage.roles.exec) as ec:
        ec.execute("SET TimeZone = 'Etc/GMT-14'")
        assert ec.execute(hold, (tok, "op_w4tz_hold_ok", '{"subject": {"id": "1008"}}')).fetchone()[0]["status"] == "ACTIVE"


def test_w4_claim_cursor_pgbouncer_discard_all_and_skipped_prefix_never_starve(pg: Any) -> None:
    cage = _install(pg, "w4cl", check=False)
    r = cage.roles
    assert cage.su("SELECT verb, last_id FROM pgcage.claim_cursors ORDER BY verb") == [("refund", 0)]
    acl = cage.su("SELECT relacl::text FROM pg_class WHERE oid = 'pgcage.claim_cursors'::regclass")[0][0]
    assert f"{r.ops_fn}=arw/" in acl and f"{r.auditor}=r/" in acl
    assert not any(e.startswith("=") for e in acl.strip("{}").split(",")), acl   # no PUBLIC privilege

    def claim_fresh_tx() -> tuple[dict[str, Any] | None, Any]:
        with cage.conn(r.worker, autocommit=False) as wc:
            got = cage.claim(wc)
            xid = wc.execute("SELECT pg_catalog.pg_current_xact_id_if_assigned()").fetchone()[0]
            wc.commit()
        return got, xid

    # An empty poll from the head of the queue writes NOTHING (no row lock, no XID).
    assert claim_fresh_tx() == (None, None)
    # A completed empty wrap resets a non-zero cursor once; the next empty poll is write-free again.
    cage.su("UPDATE pgcage.claim_cursors SET last_id = 500 WHERE verb = 'refund'")
    got, xid = claim_fresh_tx()
    assert got is None and xid is not None and cage.su("SELECT last_id FROM pgcage.claim_cursors")[0][0] == 0
    assert claim_fresh_tx() == (None, None)

    t1 = cage.mint_agent(tenant="t1")
    t2 = cage.mint_agent(actor="bot2", tenant="t2")
    seed = cage.submit(t1, "op_w4cl_seed_01", 1001, 1)
    cage.su("""
        INSERT INTO pgcage.actions (action_uid, tenant_id, operation_id, verb, pool, binding, balance_id, subject_key,
                                    amount, args, args_sha256, status, grant_sha256, requested_by, on_behalf_of,
                                    claim_generation, attempts, dispatch_uncertain, projection_confirmed, spec_rev, expires_at)
        SELECT gen_random_uuid(), a.tenant_id, 'op_w4cl_bulk_' || g, a.verb, a.pool, a.binding, a.balance_id, a.subject_key,
               a.amount, a.args, a.args_sha256, 'APPROVED', a.grant_sha256, a.requested_by, a.on_behalf_of,
               0, 0, false, a.projection_confirmed, a.spec_rev, a.expires_at
          FROM pgcage.actions a CROSS JOIN generate_series(1, 1100) g WHERE a.action_uid = %s::uuid
    """, (seed["action_uid"],))
    ready = cage.submit(t2, "op_w4cl_ready01", 2001, 1)

    # 1,101 t1 rows are transiently unclaimable (their tenant fence is parked FOR UPDATE); t2's ready row sits
    # behind them. Every call runs in a FRESH backend after DISCARD ALL (PgBouncer server_reset_query).
    with cage.conn(r.admin, autocommit=False) as adm:
        adm.execute("SELECT pgcage_api.set_tenant_limits_v1('t1', 'money', NULL, NULL, false, 'parked', false)")
        winner, calls, cutoff = None, 0, 0
        while winner is None and calls < 4:
            calls += 1
            with cage.conn(r.worker) as wc:
                wc.execute("DISCARD ALL")
                winner = cage.claim(wc)
            if winner is None:  # a scan cutoff still advances past the locked prefix (a parked fence cannot pin it)
                cutoff = cage.su("SELECT last_id FROM pgcage.claim_cursors WHERE verb = 'refund'")[0][0]
                assert cutoff > seed["action_id"]
        adm.rollback()
    assert winner is not None and winner["action_uid"] == ready["action_uid"] and calls <= 2, (winner, calls)
    # W5 (Sol A5): the claim leaves the cursor just before the first row it skipped for a transient lock...
    assert cage.su("SELECT last_id FROM pgcage.claim_cursors WHERE verb = 'refund'")[0][0] == cutoff
    # ...so once the fence is released that row is revisited on the very next poll, even with a steady backlog.
    later = cage.submit(t2, "op_w4cl_ready02", 2002, 1)
    with cage.conn(r.worker) as wc:
        wc.execute("DISCARD ALL")
        assert cage.claim(wc)["action_id"] == cutoff + 1 < later["action_id"]
    src = _routine_src(cage, "pgcage_api.claim_v1(text,integer)")
    assert "claim_after_" not in src and "set_config" not in src and "ONLY pgcage.claim_cursors" in src


def test_w4_lease_extend_recheck_fresh_clock_and_sweeper_shares(pg: Any) -> None:
    cage = _install(pg, "w4ls", check=False)
    p, r = cage.p, cage.roles
    tok = cage.mint_agent(scopes=("verb:refund", "verb:hold_inv", "read:get_inv"))

    def tbl_owner(sql_text: str) -> None:
        with psycopg.connect(cage.dsn(f"{p}_tbl", "pw"), autocommit=True) as a:
            a.execute(sql_text)

    # Sol A6: a shorter heartbeat never pulls a live lease in.
    a = cage.submit(tok, "op_w4ls_ext_001", 1001, 100)
    with cage.conn(r.worker) as wc:
        c = cage.claim(wc, lease=300)
        before = cage.su("SELECT claimed_until FROM pgcage.actions WHERE action_uid = %s::uuid", (a["action_uid"],))[0][0]
        assert wc.execute("SELECT pgcage_api.extend_lease_v1(%s::uuid, %s, 5)", (c["action_uid"], c["claim_generation"])).fetchone()[0]
    after = cage.su("SELECT claimed_until FROM pgcage.actions WHERE action_uid = %s::uuid", (a["action_uid"],))[0][0]
    assert after >= before

    # A slow live recheck (the table owner's policy sleeps) must not hand out a lease that is already expired
    # (Sol A4: claimed_until comes from a fresh clock read taken AFTER _recheck_verb_row).
    tbl_owner(f"""
        CREATE SCHEMA {p}_slow; GRANT USAGE ON SCHEMA {p}_slow TO PUBLIC;
        CREATE TABLE {p}_slow.knob (secs float8 NOT NULL); INSERT INTO {p}_slow.knob VALUES (0);
        GRANT SELECT ON {p}_slow.knob TO PUBLIC;
        CREATE FUNCTION {p}_slow.nap() RETURNS boolean LANGUAGE plpgsql AS $f$
        BEGIN
          PERFORM pg_catalog.pg_sleep((SELECT k.secs FROM {p}_slow.knob k LIMIT 1));
          RETURN true;
        END $f$;
        ALTER TABLE {p}_app.invoices ENABLE ROW LEVEL SECURITY;
        CREATE POLICY nap ON {p}_app.invoices AS PERMISSIVE FOR SELECT TO PUBLIC USING ({p}_slow.nap());
    """)
    b = cage.submit(tok, "op_w4ls_slow_01", 1002, 100)
    tbl_owner(f"UPDATE {p}_slow.knob SET secs = 1.3")
    with cage.conn(r.worker) as wc:
        cb = cage.claim(wc, lease=1)
        assert cb["action_uid"] == b["action_uid"]
        assert wc.execute("SELECT pgcage_api.extend_lease_v1(%s::uuid, %s, 30)",
                          (cb["action_uid"], cb["claim_generation"])).fetchone()[0] is True
        assert wc.execute("SELECT pgcage_api.finish_v1(%s::uuid, %s, 'prov_w4ls_b')",
                          (cb["action_uid"], cb["claim_generation"])).fetchone()[0] is True
    # recheck_v1 answers for the claim as it stands at the END: a reclaim committed during its slow row check
    # turns the answer into STALE_OR_MISSING (never ok=true for a superseded generation).
    tbl_owner(f"UPDATE {p}_slow.knob SET secs = 0")
    d = cage.submit(tok, "op_w4ls_rech_01", 1003, 100)
    with cage.conn(r.worker) as wc:
        cd = cage.claim(wc, lease=1)
    assert cd["action_uid"] == d["action_uid"]
    tbl_owner(f"UPDATE {p}_slow.knob SET secs = 2.0")
    res: dict[str, Any] = {}

    def slow_recheck() -> None:
        with cage.conn(r.worker) as wc2:
            res["r"] = wc2.execute("SELECT pgcage_api.recheck_v1(%s::uuid, %s)", (cd["action_uid"], cd["claim_generation"])).fetchone()[0]

    th = threading.Thread(target=slow_recheck)
    th.start()
    time.sleep(1.3)
    with cage.conn(r.worker) as wc3:
        re_claim = cage.claim(wc3, lease=30)
    th.join(15)
    assert re_claim is not None and re_claim["action_uid"] == d["action_uid"] and re_claim["claim_generation"] == cd["claim_generation"] + 1
    assert res["r"] == {"ok": False, "reason": "STALE_OR_MISSING"}, res
    tbl_owner(f"DROP POLICY nap ON {p}_app.invoices; ALTER TABLE {p}_app.invoices DISABLE ROW LEVEL SECURITY")

    # Sol A3: clean outbox expirations can no longer starve hold expiry or the stranded sweep.
    seed = cage.submit(tok, "op_w4ls_sweep_s", 1010, 100)
    cage.su("""
        INSERT INTO pgcage.actions (action_uid, tenant_id, operation_id, verb, pool, binding, balance_id, subject_key,
                                    amount, args, args_sha256, status, grant_sha256, requested_by, on_behalf_of,
                                    claim_generation, attempts, dispatch_uncertain, projection_confirmed, spec_rev, expires_at)
        SELECT gen_random_uuid(), a.tenant_id, 'op_w4ls_exp_' || g, a.verb, a.pool, a.binding, a.balance_id, a.subject_key,
               a.amount, a.args, a.args_sha256, 'APPROVED', a.grant_sha256, a.requested_by, a.on_behalf_of,
               0, 0, false, a.projection_confirmed, a.spec_rev, clock_timestamp() - interval '1 minute'
          FROM pgcage.actions a CROSS JOIN generate_series(1, 20) g WHERE a.action_uid = %s::uuid
    """, (seed["action_uid"],))
    h = cage.submit(tok, "op_w4ls_hold_01", 1011, 0, verb="hold_inv")
    cage.su("UPDATE pgcage.actions SET expires_at = clock_timestamp() - interval '1 minute' WHERE action_uid = %s::uuid",
            (h["action_uid"],))
    stranded = cage.submit(tok, "op_w4ls_strand1", 1012, 100)
    cage.su("UPDATE pgcage.actions SET attempts = 3 WHERE action_uid = %s::uuid", (stranded["action_uid"],))
    with cage.conn(r.worker) as wc:
        assert wc.execute("SELECT pgcage_api.expire_stale_v1(8)").fetchone()[0] == 8
    got = dict(cage.su("SELECT action_uid::text, status FROM pgcage.actions WHERE action_uid IN (%s::uuid, %s::uuid)",
                       (h["action_uid"], stranded["action_uid"])))
    assert got == {h["action_uid"]: "EXPIRED", stranded["action_uid"]: "FAILED"}
    # A locked low-id stranded row no longer consumes the stranded-sweep budget: the next candidate is reached.
    with cage.conn(r.worker) as wc:
        wc.execute("SELECT pgcage_api.expire_stale_v1(500)")   # drain the remaining clean expirations first
    s1 = cage.submit(tok, "op_w4ls_strand2", 1013, 100)
    s2 = cage.submit(tok, "op_w4ls_strand3", 1014, 100)
    cage.su("UPDATE pgcage.actions SET attempts = 3 WHERE action_uid IN (%s::uuid, %s::uuid)", (s1["action_uid"], s2["action_uid"]))
    with cage.conn(autocommit=False) as locker:
        locker.execute("SELECT 1 FROM pgcage.actions WHERE action_uid = %s::uuid FOR UPDATE", (s1["action_uid"],))
        with cage.conn(r.worker) as wc:
            assert wc.execute("SELECT pgcage_api.expire_stale_v1(1)").fetchone()[0] == 1
        locker.rollback()
    assert cage.su("SELECT status FROM pgcage.actions WHERE action_uid = %s::uuid", (s2["action_uid"],))[0][0] == "FAILED"
    assert cage.su("SELECT status FROM pgcage.actions WHERE action_uid = %s::uuid", (s1["action_uid"],))[0][0] == "APPROVED"
    # queue_metrics_v1.expired_unswept counts an expired definite retry (attempts > 0, not uncertain) too (Neon A-11).
    e = cage.submit(tok, "op_w4ls_metric1", 1015, 100)
    cage.su("UPDATE pgcage.actions SET attempts = 1, expires_at = clock_timestamp() - interval '1 minute' "
            "WHERE action_uid = %s::uuid", (e["action_uid"],))
    with cage.conn(r.auditor) as au:
        assert au.execute("SELECT pgcage.queue_metrics_v1()").fetchone()[0]["totals"]["expired_unswept"] >= 1


def test_w4_tc_journal_rejects_structural_drift_and_projection_locking(pg: Any) -> None:
    cage = _install(pg, "w4jd", journal=True)
    p = cage.p
    tok = cage.mint_agent()
    a = cage.submit(tok, "op_w4jd_000001", 1001, 100)
    c = cage.claim()
    assert c["action_uid"] == a["action_uid"]
    jrel = f'"{p}_jl".postings'
    jfk = cage.su("SELECT conname FROM pg_constraint WHERE conrelid = %s::regclass AND contype = 'f'", (f"{p}_jl.postings",))[0][0]
    rfk = cage.su("SELECT conname FROM pg_constraint WHERE conrelid = 'pgcage.projection_receipts'::regclass "
                  "AND contype = 'f' AND confrelid = %s::regclass", (f"{p}_jl.postings",))[0][0]
    rcols = '"journal_action_uid", "journal_tenant_id", "journal_subject_key", "journal_amount", "journal_claim_generation", "journal_provider_ref"'
    jcols = "action_uid, tenant_id, subject_key, amount_cents, claim_generation, provider_ref"

    def jown(sql_text: str) -> None:
        with psycopg.connect(cage.dsn(f"{p}_jown", "pw"), autocommit=True) as jc:
            jc.execute(sql_text)

    def record() -> tuple[str, str]:
        with psycopg.connect(cage.dsn(f"{p}_proj", "pw"), autocommit=True) as pc:
            return _err(lambda: pc.execute("SELECT pgcage_api.record_projection_v1(%s::uuid, %s, 'prov_w4jd')",
                                           (c["action_uid"], c["claim_generation"])))

    drifts = [
        ("drop NOT NULL", jown, f"ALTER TABLE {jrel} ALTER COLUMN amount_cents DROP NOT NULL",
         f"ALTER TABLE {jrel} ALTER COLUMN amount_cents SET NOT NULL"),
        ("inheritance child", jown, f'CREATE TABLE "{p}_jl".ghost () INHERITS ({jrel})', f'DROP TABLE "{p}_jl".ghost'),
        ("user trigger", jown,
         f'CREATE FUNCTION "{p}_jl".t() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RETURN NEW; END $f$; '
         f"CREATE TRIGGER side BEFORE INSERT ON {jrel} FOR EACH ROW EXECUTE FUNCTION \"{p}_jl\".t()",
         f'DROP TRIGGER side ON {jrel}; DROP FUNCTION "{p}_jl".t()'),
        ("rewrite rule", jown, f"CREATE RULE side AS ON INSERT TO {jrel} DO ALSO NOTIFY w4jd", f"DROP RULE side ON {jrel}"),
        ("row security", jown, f"ALTER TABLE {jrel} ENABLE ROW LEVEL SECURITY", f"ALTER TABLE {jrel} DISABLE ROW LEVEL SECURITY"),
        ("FK MATCH SIMPLE", cage.su,
         f'ALTER TABLE {jrel} DROP CONSTRAINT "{jfk}", ADD CONSTRAINT "{jfk}" FOREIGN KEY ({jcols}) '
         f"REFERENCES pgcage.projection_receipts ({rcols}) MATCH SIMPLE DEFERRABLE INITIALLY DEFERRED",
         f'ALTER TABLE {jrel} DROP CONSTRAINT "{jfk}", ADD CONSTRAINT "{jfk}" FOREIGN KEY ({jcols}) '
         f"REFERENCES pgcage.projection_receipts ({rcols}) MATCH FULL DEFERRABLE INITIALLY DEFERRED"),
        ("FK ON DELETE CASCADE", cage.su,
         f'ALTER TABLE pgcage.projection_receipts DROP CONSTRAINT "{rfk}", ADD CONSTRAINT "{rfk}" FOREIGN KEY ({rcols}) '
         f"REFERENCES {jrel} ({jcols}) MATCH FULL ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED",
         f'ALTER TABLE pgcage.projection_receipts DROP CONSTRAINT "{rfk}", ADD CONSTRAINT "{rfk}" FOREIGN KEY ({rcols}) '
         f"REFERENCES {jrel} ({jcols}) MATCH FULL DEFERRABLE INITIALLY DEFERRED"),
        ("FK swapped columns", cage.su,
         f'ALTER TABLE {jrel} DROP CONSTRAINT "{jfk}"; CREATE UNIQUE INDEX w4jd_swap ON pgcage.projection_receipts '
         f'("journal_tenant_id", "journal_action_uid", "journal_subject_key", "journal_amount", "journal_claim_generation", '
         f'"journal_provider_ref"); ALTER TABLE {jrel} ADD CONSTRAINT "{jfk}" FOREIGN KEY (tenant_id, action_uid, subject_key, '
         f'amount_cents, claim_generation, provider_ref) REFERENCES pgcage.projection_receipts ("journal_tenant_id", '
         f'"journal_action_uid", "journal_subject_key", "journal_amount", "journal_claim_generation", "journal_provider_ref") '
         f"MATCH FULL DEFERRABLE INITIALLY DEFERRED",
         f'ALTER TABLE {jrel} DROP CONSTRAINT "{jfk}"; DROP INDEX pgcage.w4jd_swap; ALTER TABLE {jrel} ADD CONSTRAINT "{jfk}" '
         f"FOREIGN KEY ({jcols}) REFERENCES pgcage.projection_receipts ({rcols}) MATCH FULL DEFERRABLE INITIALLY DEFERRED"),
        ("RI triggers disabled", cage.su, f"ALTER TABLE {jrel} DISABLE TRIGGER ALL", f"ALTER TABLE {jrel} ENABLE TRIGGER ALL"),
        ("FK NOT ENFORCED (PG 18)", cage.su, f'ALTER TABLE {jrel} ALTER CONSTRAINT "{jfk}" NOT ENFORCED',
         f'ALTER TABLE {jrel} ALTER CONSTRAINT "{jfk}" ENFORCED'),
    ]
    for label, runner, mutate, revert in drifts:
        runner(mutate)
        assert record() == ("55000", "JOURNAL_CONTRACT_DRIFT"), label
        runner(revert)
    # Contract intact again: the receipt + posting pair commits; record_projection_v1 holds ROW EXCLUSIVE on the
    # receipt table from the contract check on (FK-touching journal DDL serializes with it).
    with psycopg.connect(cage.dsn(f"{p}_proj", "pw"), autocommit=False) as pc:
        pc.execute(f"INSERT INTO {jrel} VALUES (%s::uuid, 't1', %s, 100, %s, 'prov_w4jd')",
                   (c["action_uid"], cage.su("SELECT subject_key FROM pgcage.actions WHERE action_uid = %s::uuid",
                                             (c["action_uid"],))[0][0], c["claim_generation"]))
        assert pc.execute("SELECT pgcage_api.record_projection_v1(%s::uuid, %s, 'prov_w4jd')",
                          (c["action_uid"], c["claim_generation"])).fetchone()[0]["status"] == "RECORDED"
        pc.commit()
    rp = _routine_src(cage, "pgcage_api.record_projection_v1(uuid,integer,text)")
    lock_at = rp.index("LOCK TABLE ONLY pgcage.projection_receipts IN ROW EXCLUSIVE MODE")
    assert rp.index("LOCK TABLE ONLY pgcage.coord_lock") < lock_at < rp.index("pgcage._journal_contract_check()")
    assert rp.count("pgcage._journal_contract_check()") == 2 and rp.index("INSERT INTO pgcage.projection_receipts") < rp.rindex("pgcage._journal_contract_check()")
    src = _routine_src(cage, "pgcage._journal_contract_check()")
    for needle in ("attnotnull", "relrowsecurity", "pg_inherits", "tgisinternal", "pg_rewrite", "confmatchtype = 'f'",
                   "confdeltype = 'a'", "conenforced", "tgenabled IN ('O', 'A')"):
        assert needle in src, needle


def test_w4_journal_in_public_installs_for_non_superuser_with_named_preflight(pg: Any) -> None:
    p = "w4pj"
    db = _prepare_app(pg, p, journal=True, journal_schema="public")
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(f"""
            CREATE ROLE {p}_inst LOGIN PASSWORD 'pw' CREATEROLE NOINHERIT;
            GRANT CREATE ON DATABASE "{db}" TO {p}_inst;
            GRANT {p}_tbl TO {p}_inst WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
            GRANT {p}_jown TO {p}_inst WITH INHERIT FALSE, SET TRUE;
        """)
        own = c.execute("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'public'").fetchone()[0]
        assert own == "pg_database_owner"
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p, journal=True, journal_schema="public")))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    inst = pg.dsn(f"{p}_inst", "pw", db)
    # PG 15+: PUBLIC holds only USAGE on public, so the journal owner cannot build its evidence UNIQUE index there:
    # a named, actionable refusal instead of a bare 42501 (and never a SET ROLE to pg_database_owner).
    code, msg, _, hint = _err_full(lambda: install_v5(inst, comp, passwords=LoginPasswords.generate()))
    assert (code, msg) == ("42501", f"JOURNAL_SCHEMA_NO_CREATE:{p}_jown:public") and "GRANT CREATE ON SCHEMA public" in hint
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(f"GRANT CREATE ON SCHEMA public TO {p}_jown")
    pw = LoginPasswords.generate()
    install_v5(inst, comp, passwords=pw)
    cage = Cage(pg=pg, p=p, db=db, spec=spec, comp=comp, pw=pw, roles=comp.roles)
    # The cage owner already had USAGE on public through PUBLIC: nothing was granted, nothing revoked.
    assert cage.su("SELECT count(*) FROM pg_namespace n, aclexplode(n.nspacl) a WHERE n.nspname = 'public' "
                   "AND a.grantee = %s::regrole", (comp.roles.owner,))[0][0] == 0
    edges = cage.su("SELECT m.set_option, m.admin_option FROM pg_auth_members m WHERE m.roleid = %s::regrole "
                    "AND m.member = %s::regrole", (f"{p}_tbl", f"{p}_inst"))
    assert edges == [(False, True)]
    tok = cage.mint_agent()
    a = cage.submit(tok, "op_w4pj_000001", 1001, 100)
    claim = cage.claim()
    assert claim["action_uid"] == a["action_uid"]
    with psycopg.connect(cage.dsn(f"{p}_proj", "pw"), autocommit=False) as pc:
        sk = cage.su("SELECT subject_key FROM pgcage.actions WHERE action_uid = %s::uuid", (a["action_uid"],))[0][0]
        pc.execute("INSERT INTO public.postings VALUES (%s::uuid, 't1', %s, 100, %s, 'prov_w4pj')",
                   (a["action_uid"], sk, claim["claim_generation"]))
        assert pc.execute("SELECT pgcage_api.record_projection_v1(%s::uuid, %s, 'prov_w4pj')",
                          (a["action_uid"], claim["claim_generation"])).fetchone()[0]["status"] == "RECORDED"
        pc.commit()


def test_w4_uninstall_by_admin_only_installer_separate_schema_owner_drop_roles(pg: Any) -> None:
    p = "w4un"
    db = _prepare_app(pg, p, journal=True)
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(f"""
            CREATE ROLE {p}_sch NOLOGIN;
            ALTER SCHEMA "{p}_app" OWNER TO {p}_sch;
            GRANT USAGE ON SCHEMA "{p}_app" TO {p}_tbl;
            CREATE ROLE {p}_inst LOGIN PASSWORD 'pw' CREATEROLE NOINHERIT;
            GRANT CREATE ON DATABASE "{db}" TO {p}_inst;
            GRANT {p}_tbl, {p}_jown, {p}_sch TO {p}_inst WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
            REVOKE TEMPORARY ON DATABASE "{db}" FROM PUBLIC;
            GRANT TEMPORARY ON DATABASE "{db}" TO {p}_inst WITH GRANT OPTION;
        """)
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p, journal=True)))
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    inst = pg.dsn(f"{p}_inst", "pw", db)
    pw = LoginPasswords.generate()
    install_v5(inst, comp, passwords=pw)
    cage = Cage(pg=pg, p=p, db=db, spec=spec, comp=comp, pw=pw, roles=comp.roles)
    rrole = comp.roles.reader_role("inv")
    # The reader's USAGE on the separately owned schema was granted BY the schema owner (Sol-A15 fallback).
    grantor = cage.su("SELECT pg_get_userbyid(a.grantor) FROM pg_namespace n, aclexplode(n.nspacl) a "
                      "WHERE n.nspname = %s AND a.grantee = %s::regrole", (f"{p}_app", rrole))
    assert grantor == [(f"{p}_sch",)]
    # CIS-hardened database: PUBLIC lost TEMPORARY, so the auditor got it (pgcage check builds TEMP views).
    assert cage.su("SELECT has_database_privilege(%s, current_database(), 'TEMPORARY')", (comp.roles.auditor,))[0][0] is True
    _manifest_ok(cage)
    # Fable F6: a foreign login holding the legacy advisory key no longer blocks uninstall of a coord_lock cage.
    with psycopg.connect(cage.dsn(f"{p}_proj", "pw"), autocommit=True) as hog:
        hog.execute("SELECT pg_advisory_lock(%s::bigint)", (comp.coord_key,))
        tok = cage.mint_agent()
        cage.submit(tok, "op_w4un_000001", 1001, 20000)
        code, msg, _, hint = _err_full(lambda: uninstall_v5(inst, spec, drop_roles=True))
        assert (code, msg) == ("55000", "ACTIVE_INFLIGHT_ACTIONS:1") and "--force" in hint
        t0 = time.monotonic()
        uninstall_v5(inst, spec, drop_roles=True, force=True)   # the SAME ADMIN-only installer that installed it
        assert time.monotonic() - t0 < 10
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        assert c.execute("SELECT count(*) FROM pg_namespace WHERE nspname IN ('pgcage', 'pgcage_api', 'agent_api')").fetchone()[0] == 0
        assert c.execute("SELECT count(*) FROM pg_roles WHERE rolname LIKE %s", (f"{p}\\_%",)).fetchone()[0] == 5  # app roles only
        assert c.execute("SELECT count(*) FROM pg_namespace n, aclexplode(n.nspacl) a WHERE n.nspname = %s "
                         "AND a.grantee <> 0 AND a.grantee NOT IN (SELECT oid FROM pg_roles)", (f"{p}_app",)).fetchone()[0] == 0
        edges = c.execute("SELECT r.rolname, m.set_option, m.admin_option FROM pg_auth_members m "
                          "JOIN pg_roles r ON r.oid = m.roleid WHERE m.member = %s::regrole ORDER BY 1", (f"{p}_inst",)).fetchall()
        assert edges == [(f"{p}_jown", False, True), (f"{p}_sch", False, True), (f"{p}_tbl", False, True)], edges
        cons = c.execute("SELECT count(*) FROM pg_constraint WHERE conrelid = %s::regclass AND contype IN ('f', 'u')",
                         (f"{p}_jl.postings",)).fetchone()[0]
        assert cons == 0


_TABLELESS_EXTRA = """
[pools.pages]
kind = "outbox"
unit = "count"
window = "24h"
count = 100

[verbs.notify]
kind = "outbox"
pool = "pages"
subject_arg = "channel"

[verbs.notify.args.channel]
type = "format"
format = "slug"

[verbs.notify.approval]
mode = "auto"
ttl = "15m"

[verbs.page_oncall]
kind = "outbox"
pool = "pages"
subject_arg = "team"

[verbs.page_oncall.args.team]
type = "format"
format = "slug"

[verbs.page_oncall.approval]
mode = "auto"
ttl = "15m"
"""


def test_w4_delegation_tableless_pins_depth_obo_describe_clamp_and_budget_oracle(pg: Any) -> None:
    cage = _install(pg, "w4dg", delegation=True, max_depth=2, pool_cap=100000, extra=_TABLELESS_EXTRA)
    r = cage.roles
    send = "SELECT pgcage_api.submit_v1(%s, %s, %s, %s::jsonb)"
    root = cage.mint_agent(scopes=("verb:notify", "verb:page_oncall"), delegable=True, max_depth=2)
    with cage.conn(r.exec) as ec:
        # Opus F4: a table-less subject pin is scoped to its verb (`verb:<name>`), never a shared NULL binding.
        child, rep = delegate(ec, root, {"subject": {"channel": "payments"}, "verb": "notify", "label": "pinned"})
        assert rep["effective_bounds"]["pinned_binding"] == "verb:notify"
        assert ec.execute(send, (child, "notify", "op_w4dg_n_0001", '{"args": {"channel": "payments"}}')).fetchone()[0]["status"] == "APPROVED"
        assert _err(lambda: ec.execute(send, (child, "notify", "op_w4dg_n_0002", '{"args": {"channel": "general"}}'))) == ("P0403", "CAP_SUBJECT_PINNED")
        assert _err(lambda: ec.execute(send, (child, "page_oncall", "op_w4dg_p_0001", '{"args": {"team": "payments"}}'))) == ("P0403", "CAP_SUBJECT_PINNED")
        # A raw subject_key over two table-less verbs is ambiguous; over one it pins that verb.
        assert _err(lambda: delegate(ec, root, {"subject_key": "payments"})) == ("22023", "BAD_CAVEAT:subject_binding_ambiguous")
        _, rep2 = delegate(ec, root, {"subject_key": "payments", "scopes": ["verb:page_oncall"]})
        assert rep2["effective_bounds"]["pinned_binding"] == "verb:page_oncall"
        # Neon A-03: describe_v1 reports the EFFECTIVE bounds, clamped to the spec's current max_depth.
        cage.su("UPDATE pgcage.grants SET max_delegation_depth = 5 WHERE token_sha256 = %s", (token_sha256(root),))
        d = ec.execute("SELECT agent_api.describe_v1(%s)", (root,)).fetchone()[0]
        assert (d["delegable"], d["delegation_depth"], d["max_delegation_depth"]) == (True, 0, 2)
        c1, _ = delegate(ec, root, {"delegable": True, "label": "c1"})
        c2, _ = delegate(ec, c1, {"label": "c2"})
        cage.su("UPDATE pgcage.grants SET delegable = true, max_delegation_depth = 5 WHERE token_sha256 = %s", (token_sha256(c2),))
        d2 = ec.execute("SELECT agent_api.describe_v1(%s)", (c2,)).fetchone()[0]
        assert (d2["delegable"], d2["delegation_depth"], d2["max_delegation_depth"]) == (False, 2, 2)
    # A grant deeper than the spec's max_depth (minted under a looser spec) is dead on every runtime path. W6: today's
    # commit-time `pgcage_verify_delegated_grant` refuses to mint one, so the legacy row is forged in replica mode.
    deep = new_token()
    with cage.conn(autocommit=False) as sc:
        sc.execute("SET LOCAL session_replication_role = replica")
        sc.execute("""INSERT INTO pgcage.grants (token_sha256, tenant_id, actor, on_behalf_of, scopes, pool_caps, minted_by,
                                                 minted_label, expires_at, parent_grant_sha256, root_grant_sha256,
                                                 delegation_depth, delegable, max_delegation_depth)
                      SELECT %s, tenant_id, actor, on_behalf_of, scopes, NULL, minted_by, 'delegated', expires_at, token_sha256,
                             root_grant_sha256, 3, false, 5 FROM pgcage.grants WHERE token_sha256 = %s""",
                   (token_sha256(deep), token_sha256(c2)))
        sc.execute("""INSERT INTO pgcage.grant_lineage (descendant_sha256, ancestor_sha256, depth_offset)
                      SELECT %s, %s, 0 UNION ALL
                      SELECT %s, l.ancestor_sha256, l.depth_offset + 1 FROM pgcage.grant_lineage l WHERE l.descendant_sha256 = %s""",
                   (token_sha256(deep), token_sha256(deep), token_sha256(deep), token_sha256(c2)))
    with cage.conn(r.exec) as ec:
        assert _err(lambda: ec.execute(send, (deep, "notify", "op_w4dg_deep01", '{"args": {"channel": "ops"}}'))) == ("28000", "GRANT_INVALID")
        assert _err(lambda: ec.execute("SELECT agent_api.describe_v1(%s)", (deep,))) == ("28000", "GRANT_INVALID")
        assert _err(lambda: delegate(ec, deep, {})) == ("28000", "GRANT_INVALID")
        # Neon A-06: after a require_on_behalf_of tightening, an on_behalf_of-less grant can neither delegate nor list.
        cage.su("UPDATE pgcage.install_meta SET require_on_behalf_of = true")
        assert _err(lambda: delegate(ec, root, {})) == ("28000", "GRANT_INVALID")
        assert _err(lambda: ec.execute("SELECT pgcage_api.list_delegations_v1(%s)", (root,))) == ("28000", "GRANT_INVALID")
        cage.su("UPDATE pgcage.install_meta SET require_on_behalf_of = false")
        assert ec.execute("SELECT pgcage_api.list_delegations_v1(%s)", (root,)).fetchone()[0]["ok"] is True

    # Opus F3: a delegated key without a local slice cannot binary-search tenant pool headroom through a
    # nonexistent subject (subject/row checks run before the tenant pool check when [delegation] is on).
    money_root = cage.mint_agent(actor="orch", scopes=("verb:refund",), delegable=True, max_depth=2)
    cage.submit(money_root, "op_w4dg_spend01", 1001, 60000)                # reserves 60,000 of the 100,000 pool
    with cage.conn(r.exec) as ec:
        kid, _ = delegate(ec, money_root, {"label": "noslice"})
        for amount in (50000, 39000, 100000):
            assert _err(lambda amount=amount: cage.submit(kid, f"op_w4dg_or_{amount}", 999999, amount, conn=ec)) == (
                "P0404", "NOT_FOUND_OR_INELIGIBLE"), amount
        assert _err(lambda: cage.submit(kid, "op_w4dg_pool01", 1002, 50000, conn=ec)) == ("P0402", "BUDGET_EXCEEDED:POOL")
        assert cage.submit(kid, "op_w4dg_pool02", 1002, 10000, conn=ec)["budget_scope"] == "delegation_subtree"


def test_w4_delegation_client_conformance_vectors_and_sql_parity(pg: Any) -> None:
    """delegation.py == compiled SQL decoders on 100% of conformance/vectors.json canonical_args (Sol A7/A9, Neon A-08)."""
    import hashlib
    from pathlib import Path
    from types import SimpleNamespace

    from pgcage.delegation import args_sha256_hex, pg_jsonb_text
    from pgcage.spec import ArgSpec

    doc = json.loads((Path(__file__).resolve().parents[1] / "conformance" / "vectors.json").read_text(encoding="utf-8"))
    verbs = {}
    for vname, vdef in doc["canonicalization_spec"]["verbs"].items():
        verbs[vname] = SimpleNamespace(args={
            an: ArgSpec(an, a["type"], min_val=a.get("min"), max_val=a.get("max"), max_len=a.get("max_len"),
                        values=tuple(a.get("values", ())), fmt=a.get("format"), default=a.get("default"),
                        has_default="default" in a)
            for an, a in (vdef.get("args") or {}).items()})
    vspec: Any = SimpleNamespace(verbs=verbs, compat_v04=False)
    vectors = [v for v in doc["vectors"] if v.get("kind") == "canonical_args"]
    assert len(vectors) == 36  # W5R2 Track 2: + C1 control, Arabic letter mark, word joiner, tag character
    for v in vectors:
        args = v["args"]
        if v.get("repeat_x"):
            args = {k: "x" * n for k, n in args.items()}
        if isinstance(args, dict):  # typed fixtures, exactly as the polyglot SQL runner sends them
            args = {k: int(x) if type(x) is float and x.is_integer() else x for k, x in args.items()}
        want = v["expect"]
        try:
            text = pg_jsonb_text(args) if v.get("render_only") else canonical_args_json(vspec, v["verb"], args)
        except SpecError as exc:
            assert want.get("error") == str(exc), (v["id"], str(exc))
            continue
        assert "error" not in want, (v["id"], text)
        if "canonical" in want:
            assert text == want["canonical"], v["id"]
        assert hashlib.sha256(text.encode()).hexdigest() == want["sha256"], v["id"]

    # Same accept set as the live SQL decoders for the newly refused code points (C1, ALM, word joiner, tags).
    cage = _install(pg, "w4dc", check=False, delegation=True)
    spec = cage.spec
    forbidden = (0x85, 0x9F, 0x61C, 0x200B, 0x202E, 0x2060, 0x2066, 0xFEFF, 0xE0041, 0xE007F)
    for bad in ("x" + chr(cp) + "y" for cp in forbidden):
        with pytest.raises(SpecError, match="^BAD_ARGS:reason$"):
            canonical_args_json(vspec, "refund_invoice", {"amount_cents": 1, "reason": bad})
        assert _err(lambda bad=bad: cage.su("SELECT pgcage._arg_text(%s::jsonb, 'r', 100)", (json.dumps({"r": bad}),))) == ("22023", "BAD_ARGS:r")
        assert _err(lambda bad=bad: cage.su("SELECT pgcage._arg_id(%s::jsonb, 'r', 'text')", (json.dumps({"r": bad}),))) == ("22023", "BAD_ARGS:r")
    ok_text = "caf" + chr(0xE9) + " " + chr(0x2028) + " ok\t" + chr(0x7E)  # LS, TAB and printable stay legal
    assert cage.su("SELECT pgcage._arg_text(%s::jsonb, 'r', 100)", (json.dumps({"r": ok_text}),))[0][0] == ok_text
    # UUIDs: PostgreSQL's uuid_in grammar (braces / dashes after any 4 hex), never urn:, always SpecError.
    for good, canon in (("{ABCDEF01-2345-6789-ABCD-EF01-2345-6789}", "abcdef01-2345-6789-abcd-ef0123456789"),
                        ("abcdef0123456789abcdef0123456789", "abcdef01-2345-6789-abcd-ef0123456789")):
        assert json.loads(canonical_args_json(vspec, "scalars", {"z": good}))["z"] == canon
        assert cage.su("SELECT pgcage._arg_uuid(%s::jsonb, 'z')", (json.dumps({"z": good}),))[0][0] == canon
    for bad_uuid in ("urn:uuid:abcdef01-2345-6789-abcd-ef0123456789", "abcdef01-2345-6789-abcd-ef012345678", " {x}", "{abcdef0123456789abcdef0123456789"):
        with pytest.raises(SpecError, match="^BAD_ARGS:z$"):
            canonical_args_json(vspec, "scalars", {"z": bad_uuid})
    # Format args validate the exact regex; a required JSON null / missing key is missing_required; safe-int bounds.
    with pytest.raises(SpecError, match="^BAD_ARGS:slug$"):
        canonical_args_json(vspec, "scalars", {"z": "{ABCDEF01-2345-6789-ABCD-EF01-2345-6789}", "slug": "Not A Slug"})
    with pytest.raises(SpecError, match="^BAD_ARGS:missing_required$"):
        canonical_args_json(vspec, "scalars", {"z": None})
    with pytest.raises(SpecError, match="^BAD_ARGS:n$"):
        canonical_args_json(vspec, "scalars", {"z": "{ABCDEF01-2345-6789-ABCD-EF01-2345-6789}", "n": 9007199254740992})
    # Sol A9: pin_args must be the child's ONE effective verb scope.
    root = cage.mint_agent(scopes=("verb:refund", "read:get_inv"), delegable=True, max_depth=3)
    with cage.conn(cage.roles.exec) as ec:
        with pytest.raises(SpecError, match="single effective verb scope"):
            delegate(ec, root, {"scopes": ["read:get_inv"]}, spec=spec, pin_args=("refund", {"amount_cents": 100}),
                     pin_subject={"id": "1001"})
        child, rep = delegate(ec, root, {}, spec=spec, pin_args=("refund", {"amount_cents": 100}), pin_subject={"id": "1001"})
        assert rep["effective_bounds"]["pinned_args_sha256"] == args_sha256_hex(spec, "refund", {"amount_cents": 100})
        assert cage.submit(child, "op_w4dc_pin_001", 1001, 100, conn=ec)["status"] == "APPROVED"
        assert _err(lambda: cage.submit(child, "op_w4dc_pin_002", 1001, 101, conn=ec)) == ("P0403", "CAP_ARGS_PINNED")


def test_w4_wal_oracle_reconcile_edge_override_clamp_cap_reduction_toast_and_pin_binding() -> None:
    import pgcage.wal_oracle as wal_oracle
    from pgcage.delegation import DelegationOracle

    spec = parse_spec_dict(tomllib.loads(_spec_toml("w4or", override_max=150000, pool_cap=100000)))
    grant = "\\xab"
    row = ("id[bigint]:{id} action_uid[uuid]:'11111111-1111-1111-1111-{id:012d}' tenant_id[text]:'t1' verb[text]:'refund' "
           "pool[text]:'money' amount[bigint]:{amt} args[jsonb]:{args} status[text]:'{st}' attempts[integer]:0 "
           "claim_generation[integer]:0 grant_sha256[bytea]:'" + grant + "' requested_by[text]:'bot1' on_behalf_of[text]:null "
           "approved_by[text]:null dispatch_uncertain[boolean]:{unc} created_at[timestamp with time zone]:'2026-12-01 10:00:00+00' "
           "updated_at[timestamp with time zone]:'2026-12-01 10:00:00+00' expires_at[timestamp with time zone]:'2026-12-01 10:15:00+00' "
           "executed_at[timestamp with time zone]:null")
    g = (f"token_sha256[bytea]:'{grant}' tenant_id[text]:'t1' actor[text]:'bot1' on_behalf_of[text]:null "
         "scopes[text[]]:'{{verb:refund}}' pool_caps[jsonb]:{caps} revoked_at[timestamp with time zone]:null")

    def act(i: int, amt: int, st: str = "APPROVED", unc: str = "false", args: str = "'{\"amount_cents\": 1}'") -> str:
        return row.format(id=i, amt=amt, st=st, unc=unc, args=args)

    # Sol A16 / Neon A-10: APPROVED -> RECONCILE_REQUIRED (sweeper, uncertain stranded row) is legal.
    o = wal_oracle.CommitOrderOracle(spec)
    o.ingest_wal_changes([
        ("0/1", 1, "BEGIN 1"), ("0/2", 1, "table pgcage.grants: INSERT: " + g.format(caps="null")),
        ("0/3", 1, "table pgcage.actions: INSERT: " + act(1, 10, unc="true")), ("0/4", 1, "COMMIT 1"),
        ("0/5", 2, "BEGIN 2"), ("0/6", 2, "table pgcage.actions: UPDATE: old-key: " + act(1, 10, unc="true")
                                + " new-tuple: " + act(1, 10, st="RECONCILE_REQUIRED", unc="true")), ("0/7", 2, "COMMIT 2"),
    ])
    assert not o.violations, [v.to_dict() for v in o.violations]
    # Sol A17: override_max clamps a legacy over-limit tenant row (500,000 -> 150,000) at admission ...
    tl = "tenant_id[text]:'t1' pool[text]:'money' cap_units[bigint]:{u} cap_count[integer]:null paused[boolean]:false"
    o = wal_oracle.CommitOrderOracle(spec)
    o.ingest_wal_changes([
        ("0/1", 1, "BEGIN 1"), ("0/2", 1, "table pgcage.grants: INSERT: " + g.format(caps="null")),
        ("0/3", 1, "table pgcage.tenant_limits: INSERT: " + tl.format(u=500000)), ("0/4", 1, "COMMIT 1"),
        ("0/5", 2, "BEGIN 2"), ("0/6", 2, "table pgcage.actions: INSERT: " + act(1, 100000)),
        ("0/7", 2, "table pgcage.actions: INSERT: " + act(2, 60000)), ("0/8", 2, "COMMIT 2"),
    ])
    assert {v.invariant_id for v in o.violations} == {"INV1_POOL_CAP_BREACH"}
    # ... while lowering a cap below reservations already outstanding is a legal admin change (no admission).
    o = wal_oracle.CommitOrderOracle(spec)
    o.ingest_wal_changes([
        ("0/1", 1, "BEGIN 1"), ("0/2", 1, "table pgcage.grants: INSERT: " + g.format(caps="null")),
        ("0/3", 1, "table pgcage.actions: INSERT: " + act(1, 60000)), ("0/4", 1, "COMMIT 1"),
        ("0/5", 2, "BEGIN 2"), ("0/6", 2, "table pgcage.tenant_limits: INSERT: " + tl.format(u=10000)), ("0/7", 2, "COMMIT 2"),
    ])
    assert not o.violations, [v.to_dict() for v in o.violations]
    # Sol A18: `unchanged-toast-datum` is never data: resolved from the previous row, flagged when unresolvable.
    o = wal_oracle.CommitOrderOracle(spec)
    big = "'" + json.dumps({"amount_cents": 1, "note": "x" * 50}) + "'"
    o.ingest_wal_changes([
        ("0/1", 1, "BEGIN 1"), ("0/2", 1, "table pgcage.grants: INSERT: " + g.format(caps="'{\"money\": 900000}'")),
        ("0/3", 1, "table pgcage.actions: INSERT: " + act(1, 10, args=big)), ("0/4", 1, "COMMIT 1"),
        ("0/5", 2, "BEGIN 2"), ("0/6", 2, "table pgcage.actions: UPDATE: " + act(1, 10, st="CLAIMED", args="unchanged-toast-datum")),
        ("0/7", 2, "table pgcage.grants: UPDATE: " + g.format(caps="unchanged-toast-datum")), ("0/8", 2, "COMMIT 2"),
    ])
    assert not o.violations and o.actions[1]["args"]["note"] == "x" * 50 and o.grants[grant]["pool_caps"] == {"money": 900000}
    o2 = wal_oracle.CommitOrderOracle(spec)
    o2.ingest_wal_changes([("0/1", 1, "BEGIN 1"), ("0/2", 1, "table pgcage.grants: UPDATE: " + g.format(caps="unchanged-toast-datum")),
                           ("0/3", 1, "COMMIT 1")])
    assert {v.invariant_id for v in o2.violations} == {"WAL_DECODE_UNRESOLVED_TOAST"}
    # Sol A17: delegation pins are (binding, framed key): a table-less pin on `verb:notify` never covers page_oncall.
    dspec = parse_spec_dict(tomllib.loads(_spec_toml("w4od", delegation=True, extra=_TABLELESS_EXTRA)))
    d = DelegationOracle(dspec)
    root = ("token_sha256[bytea]:'\\xcc' tenant_id[text]:'t1' actor[text]:'bot1' on_behalf_of[text]:null "
            "scopes[text[]]:'{verb:notify,verb:page_oncall}' pool_caps[jsonb]:null revoked_at[timestamp with time zone]:null "
            "parent_grant_sha256[bytea]:null root_grant_sha256[bytea]:'\\xcc' delegation_depth[integer]:0 "
            "delegable[boolean]:true max_delegation_depth[integer]:2 pinned_subject_key[text]:'payments' "
            "pinned_binding[text]:'verb:notify' pinned_args_sha256[bytea]:null max_uses[integer]:null "
            "max_single_override[bigint]:null force_human[boolean]:false")
    page = ("id[bigint]:7 action_uid[uuid]:'22222222-2222-2222-2222-222222222222' tenant_id[text]:'t1' verb[text]:'page_oncall' "
            "pool[text]:'pages' binding[text]:null subject_key[text]:'payments' amount[bigint]:1 status[text]:'APPROVED' "
            "attempts[integer]:0 claim_generation[integer]:0 grant_sha256[bytea]:'\\xcc' requested_by[text]:'bot1' "
            "on_behalf_of[text]:null approved_by[text]:null dispatch_uncertain[boolean]:false "
            "created_at[timestamp with time zone]:'2026-12-01 10:00:00+00' updated_at[timestamp with time zone]:'2026-12-01 10:00:00+00' "
            "expires_at[timestamp with time zone]:'2026-12-01 10:15:00+00' executed_at[timestamp with time zone]:null")
    d.ingest_wal_changes([
        ("0/1", 1, "BEGIN 1"), ("0/2", 1, "table pgcage.grants: INSERT: " + root),
        ("0/3", 1, "table pgcage.grant_lineage: INSERT: descendant_sha256[bytea]:'\\xcc' ancestor_sha256[bytea]:'\\xcc' depth_offset[integer]:0"),
        ("0/4", 1, "table pgcage.actions: INSERT: " + page), ("0/5", 1, "COMMIT 1"),
    ])
    assert "INV_D3_SUBJECT_PIN_BREACH" in {v.invariant_id for v in d.violations}


def test_w4_spec_descriptor_compiler_and_install_edges(pg: Any) -> None:
    from pgcage.compiler import journal_max_amount
    from pgcage.spec import decode_subject_key

    # Neon D-18: canonical decimal component lengths only (byte-identical to the SQL decoder).
    assert decode_subject_key("1|i8:4:1001") == [("i8", "1001")]
    for bad in ("1|i8:04:1001", "1|i8:0004:1001", "1|t:+1:a"):
        with pytest.raises(ValueError):
            decode_subject_key(bad)
    # Neon A-07: the journal owner cannot also own a bound table.
    raw = tomllib.loads(_spec_toml("w4sp", journal=True))
    raw["tables"]["inv"]["journal"]["owner"] = "w4sp_tbl"
    with pytest.raises(SpecError, match="cannot also be a bound-table owner"):
        parse_spec_dict(raw)
    # Fable F7 / Sol A11 + Neon A-08: descriptor `after` admits the opaque cursor; format args carry their regex.
    fmt_extra = '[verbs.refund.args.ref]\ntype = "format"\nformat = "ascii_token"\nmax_len = 64\ndefault = "none"\n'
    dspec = parse_spec_dict(tomllib.loads(_spec_toml("w4sp", extra=fmt_extra)))
    desc = build_descriptor(dspec, compiled_sha256="0" * 64)
    lst = next(t for t in desc["tools"] if t["name"] == "list_inv")["inputSchema"]["properties"]["after"]
    assert lst["properties"]["_cursor"] == {"type": "string", "minLength": 1, "maxLength": 4096}
    assert lst["additionalProperties"] == {"type": "string", "maxLength": 256}
    ref = next(t for t in desc["tools"] if t["name"] == "refund")["inputSchema"]["properties"]["args"]["properties"]["ref"]
    assert ref["pattern"] == FORMAT_REGEXES["ascii_token"].pattern and ref["x-pgcage-format"] == "ascii_token"
    from pgcage.v5_runtime import schema_violations
    assert schema_violations({"_cursor": "Q" * 4000}, lst) == [] and schema_violations({"id": "Q" * 300}, lst) == ["$.id"]

    # Live: Sol A13 narrow journal amount, Sol A10 infinite year mask, Neon A-11 typed filter casts, Sol A8 UTF8,
    # Sol A14 external-role limits.
    cols = 'paid_on = "plain"\n'
    lst_extra = '[tables.inv.readers.list_paid]\nmode = "list"\nfilters = ["paid_on"]\n'
    cage = _install(pg, "w4ed", check=False, journal=True, inv_cols_extra=cols, extra=lst_extra)
    assert journal_max_amount(cage.spec) == 100000
    cage.su(f'CREATE TABLE "{cage.p}_jl".narrow (LIKE "{cage.p}_jl".postings)')
    cage.su(f'ALTER TABLE "{cage.p}_jl".narrow ALTER COLUMN amount_cents TYPE smallint')
    cage.su(f'ALTER TABLE "{cage.p}_jl".narrow OWNER TO "{cage.p}_jown"')
    narrow = json.loads(json.dumps(tomllib.loads(_spec_toml("w4ed", journal=True, inv_cols_extra=cols, extra=lst_extra))))
    narrow["tables"]["inv"]["journal"]["table"] = "narrow"
    with pytest.raises(SpecError, match="invalid evidence column amount_cents"):
        introspect_spec_tables(cage.dsn(), parse_spec_dict(narrow))
    cage.su(f'ALTER TABLE "{cage.p}_jl".narrow ALTER COLUMN amount_cents TYPE integer')
    introspect_spec_tables(cage.dsn(), parse_spec_dict(narrow))      # int4 holds every admissible amount (100,000)
    tok = cage.mint_agent(scopes=("verb:refund", "read:get_inv", "read:list_paid"))
    cage.su(f"UPDATE {cage.p}_app.invoices SET issued_at = 'infinity' WHERE org = 't1' AND id = 1005")
    with cage.conn(cage.roles.exec) as ec:
        assert ec.execute("SELECT agent_api.get_v1(%s, 'get_inv', '{\"id\": \"1005\"}'::jsonb)", (tok,)).fetchone()[0]["row"]["issued_at"] is None
        lp = "SELECT agent_api.list_v1(%s, 'list_paid', %s::jsonb)"
        for bad in ("not-a-date", "2026-13-45"):
            assert _err(lambda bad=bad: ec.execute(lp, (tok, json.dumps({"paid_on": bad})))) == ("22023", "BAD_ARGS:paid_on"), bad
        assert ec.execute(lp, (tok, '{"paid_on": "2026-01-01", "limit": 3}')).fetchone()[0]["count"] == 3

    p = "w4l1"
    db = _prepare_app(pg, p, db_options="TEMPLATE template0 ENCODING 'LATIN1' LC_COLLATE 'C' LC_CTYPE 'C'")
    lspec = parse_spec_dict(tomllib.loads(_spec_toml(p, projector=False)))
    lcomp = compile_spec(lspec, table_info=introspect_spec_tables(pg.superuser_dsn(db), lspec))
    assert _err(lambda: install_v5(pg.superuser_dsn(db), lcomp, passwords=LoginPasswords.generate())) == (
        "0A000", "DATABASE_ENCODING_NOT_UTF8:LATIN1")

    p = "w4xl"
    db = _prepare_app(pg, p)
    extra = '[roles.limits]\nmax_password_validity = "30d"\n[roles.limits.connlimit]\nexec = [1, 8]\n'
    xspec = parse_spec_dict(tomllib.loads(_spec_toml(p, projector=False, extra=extra)))
    xcomp = compile_spec(xspec, table_info=introspect_spec_tables(pg.superuser_dsn(db), xspec),
                         external_roles=True, owner_mode="external")
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(xcomp.roles_sql)
        c.execute(f"CREATE ROLE {p}_inst LOGIN PASSWORD 'pw' NOINHERIT; GRANT CREATE ON DATABASE \"{db}\" TO {p}_inst;")
        for role in xcomp.roles.all:
            c.execute(f'GRANT "{role}" TO {p}_inst WITH ADMIN TRUE, INHERIT FALSE, SET FALSE')
        for own, og in xcomp.owner_grants_sql.items():
            c.execute(f'SET ROLE "{own}"')
            c.execute(og)
            c.execute("RESET ROLE")
        c.execute(f'ALTER ROLE "{xcomp.roles.exec}" CONNECTION LIMIT -1')
    xinst = pg.dsn(f"{p}_inst", "pw", db)
    assert _err(lambda: install_v5(xinst, xcomp, None, external_roles=True)) == ("55000", f"EXTERNAL_ROLE_LIMIT:{xcomp.roles.exec}:connlimit")
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        c.execute(f'ALTER ROLE "{xcomp.roles.exec}" CONNECTION LIMIT 8')
    code, msg = _err(lambda: install_v5(xinst, xcomp, None, external_roles=True))
    assert code == "55000" and msg.startswith("EXTERNAL_ROLE_LIMIT:") and msg.endswith(":valid_until"), msg
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        for login in xcomp.roles.logins:
            c.execute(f"ALTER ROLE \"{login}\" VALID UNTIL '{time.strftime('%Y-%m-%d', time.gmtime(time.time() + 7 * 86400))}'")
    install_v5(xinst, xcomp, None, external_roles=True)


def test_w4_compat_v04_orders_read_pins_and_descriptor_numeric_contract() -> None:
    """Offline: compat_v04 `orders:read` derives the `orders` pin binding (Neon A-06 / Sol A9); the reviewed
    descriptor keeps plain `numeric` as an exact decimal STRING (W2-MCP-CLI lossless contract, see handoff)."""
    from pgcage.spec import load_preset, preset_toml_text

    raw = tomllib.loads(preset_toml_text("orders_refunds"))
    assert raw["cage"]["compat_v04"] is True
    raw["delegation"] = {"enabled": True, "max_depth": 3, "max_children_per_grant": 8}
    comp = compile_spec(parse_spec_dict(raw))
    body = next(stmt for stmt in comp.full_install_sql.split("CREATE OR REPLACE FUNCTION ")
                if stmt.startswith("pgcage_api.delegate_v1("))
    assert "CASE WHEN sc = 'orders:read' THEN 'get_order' ELSE pg_catalog.substr(sc, 6) END" in body
    assert "WHERE sc LIKE 'read:%' OR sc = 'orders:read'" in body
    assert "COALESCE(vb.table_key, 'verb:' || vb.verb)" in body and "IF v_bind_n <> 1 THEN" in body
    plain = compile_spec(load_preset("orders_refunds"))
    assert "orders:read' THEN 'get_order'" not in plain.full_install_sql  # delegation off: no delegation SQL at all
    desc = build_descriptor(parse_spec_dict(raw), compiled_sha256="0" * 64,
                            col_types={"orders": {"total_cents": "numeric"}})
    row = next(t for t in desc["tools"] if t["name"] == "get_order")["outputSchema"]["properties"]["row"]["properties"]
    assert row["total_cents"] == {"type": ["string", "null"]}


# ---------------------------------------------------------------------------
# W5 Round 2 (Track 1, Domain A)
# ---------------------------------------------------------------------------

_W5_EXTRA = """
[pools.pings]
kind = "outbox"
unit = "count"
window = "24h"
cap = 2
count = 10

[verbs.page]
kind = "outbox"
pool = "pings"
subject_arg = "phone"

[verbs.page.args.phone]
type = "format"
format = "e164"
max_len = 16

[verbs.page.approval]
mode = "auto"
ttl = "15m"

[verbs.small]
kind = "outbox"
table = "inv"
pool = "money"
amount_arg = "amount_cents"

[verbs.small.args.amount_cents]
type = "int"
min = 1
max = 100000

[verbs.small.approval]
mode = "threshold"
auto_max = 100
max_single = 500
ttl = "15m"
"""


def _status(cage: Cage, uid: str) -> tuple[str, str | None]:
    return tuple(cage.su("SELECT status, error_message FROM pgcage.actions WHERE action_uid = %s::uuid", (uid,))[0])  # type: ignore[return-value]


def test_w5_parked_admission_never_holds_off_revocation_or_pause(pg: Any) -> None:
    """Opus F2 / Fable A-1: a parked admission holding its tenant fence delays neither revocation of its own grant
    (issuer, admin, delegation guillotine) nor a pure emergency pause; it aborts at COMMIT instead, and an admission
    that fired its commit check early is failed at claim, never dispatched."""
    cage = _install(pg, "w5rv", check=False)
    dcage = _install(pg, "w5rd", check=False, delegation=True)

    def parked(c: Cage, tok: str, op: str, *, immediate: bool = False) -> psycopg.Connection:
        conn = c.conn(c.roles.exec, autocommit=False)
        conn.execute("SET idle_in_transaction_session_timeout = 0")
        if immediate:  # fired BEFORE the call: the routine re-defers pgcage_verify_deciding_grant
            conn.execute("SET CONSTRAINTS ALL IMMEDIATE")
        assert c.submit(tok, op, 1001, 100, conn=conn)["status"] == "APPROVED"
        return conn

    def timed(c: Cage, role: str, q: str, args: tuple = ()) -> tuple[Any, float]:
        with c.conn(role) as rc:
            t0 = time.monotonic()
            got = rc.execute(q, args or None).fetchone()[0]
            return got, time.monotonic() - t0

    for c, revoker, q, immediate in (
        (cage, cage.roles.agent_issuer, "SELECT pgcage_api.revoke_agent_grant_v1(%s)", False),
        (cage, cage.roles.admin, "SELECT pgcage_api.revoke_grant_v1(%s, 'incident')", True),
        (dcage, dcage.roles.agent_issuer, "SELECT pgcage_api.revoke_agent_grant_v1(%s)", False),
        (dcage, dcage.roles.admin, "SELECT pgcage_api.revoke_grant_v1(%s, 'incident')", False),
    ):
        tok = c.mint_agent(delegable=True) if c is dcage else c.mint_agent()
        with parked(c, tok, f"op_w5rv_{len(c.tokens):02d}_{revoker[-6:]}", immediate=immediate) as pc:
            c.tokens.append(tok)
            got, took = timed(c, revoker, q, (token_sha256(tok),))
            assert got is True and took < 1.5, (revoker, took)  # the bounded cascade wait, never the 2 s lock_timeout
            assert _err(pc.commit) == ("28000", "GRANT_INVALID")
        assert c.su("SELECT count(*) FROM pgcage.actions WHERE grant_sha256 = %s", (token_sha256(tok),)) == [(0,)]

    # A pure emergency pause skips the busy fence (the pause row lands at once).
    tok = cage.mint_agent()
    with parked(cage, tok, "op_w5rv_pause") as pc:
        got, took = timed(cage, cage.roles.admin,
                          "SELECT pgcage_api.set_tenant_limits_v1('t1', 'money', NULL, NULL, true, 'incident', false)")
        assert got["paused"] is True and took < 0.5, took
        pc.rollback()
    cage.su("UPDATE pgcage.tenant_limits SET paused = false WHERE tenant_id = 't1'")

    # Fired AFTER the call, the check passes early and the admission commits after its grant's revocation: claim_v1
    # fails it closed (GRANT_REVOKED) before any dispatch.
    tok = cage.mint_agent()
    with cage.conn(cage.roles.exec, autocommit=False) as ec:
        late = cage.submit(tok, "op_w5rv_late", 1002, 100, conn=ec)
        ec.execute("SET CONSTRAINTS ALL IMMEDIATE")
        assert timed(cage, cage.roles.agent_issuer, "SELECT pgcage_api.revoke_agent_grant_v1(%s)", (token_sha256(tok),))[0]
        ec.commit()
    assert _status(cage, late["action_uid"]) == ("APPROVED", None)
    assert cage.claim() is None and _status(cage, late["action_uid"]) == ("FAILED", "GRANT_REVOKED")
    # The admission event now names the admitting grant (non-secret hex), arming the deferred check.
    detail = cage.su("SELECT detail FROM pgcage.action_events WHERE action_id = %s AND seq = 1", (late["action_id"],))[0][0]
    assert detail["grant_sha256"] == token_sha256(tok).hex() and detail["grant"] == token_sha256(tok).hex()[:12]
    for sig in ("pgcage_api.revoke_agent_grant_v1(bytea)", "pgcage_api.revoke_grant_v1(bytea,text)"):
        src = _routine_src(cage, sig)
        assert src.index("SET revoked_at") < src.index("tenant_controls") and "SKIP LOCKED" in src, sig


def test_w5_revoked_deciding_grant_never_dispatches(pg: Any) -> None:
    """Fable A-2 / Opus F1 / Neon A-01: SET CONSTRAINTS ALL IMMEDIATE before a decision is re-deferred (COMMIT still
    aborts); fired after it, the decision commits but claim_v1 fails it closed: a revoked approver never dispatches."""
    cage = _install(pg, "w5dg", check=False)
    r = cage.roles
    tok = cage.mint_agent()
    big = [cage.submit(tok, f"op_w5dg_{i:04d}", 1001 + i, 20000) for i in range(2)]
    decide = "SELECT pgcage_api.decide_v1(%s, %s::uuid, 'APPROVED')"

    def revoke(ap: str) -> None:
        with cage.conn(r.approver_issuer) as ic:
            assert ic.execute("SELECT pgcage_api.revoke_approver_grant_v1(%s)", (token_sha256(ap),)).fetchone()[0] is True

    ap = cage.mint_approver("carol")
    with cage.conn(r.approver, autocommit=False) as ac:
        ac.execute("SET CONSTRAINTS ALL IMMEDIATE")
        assert ac.execute(decide, (ap, big[0]["action_uid"])).fetchone()[0]["decision"] == "APPROVED"
        revoke(ap)
        assert _err(ac.commit) == ("28000", "GRANT_INVALID")
    assert _status(cage, big[0]["action_uid"]) == ("AWAITING_APPROVAL", None)

    ap2 = cage.mint_approver("dave")
    with cage.conn(r.approver, autocommit=False) as ac:
        assert ac.execute(decide, (ap2, big[1]["action_uid"])).fetchone()[0]["decision"] == "APPROVED"
        ac.execute("SET CONSTRAINTS ALL IMMEDIATE")   # the deferred check runs now, while the grant is live
        revoke(ap2)
        ac.commit()
    assert _status(cage, big[1]["action_uid"]) == ("APPROVED", None)
    assert cage.claim() is None
    assert _status(cage, big[1]["action_uid"]) == ("FAILED", "GRANT_REVOKED")
    for sig in ("pgcage_api.decide_v1(text,uuid,text,text,text)", "pgcage_api.release_hold_v1(text,uuid,text)",
                "pgcage_api.resolve_reconcile_v1(text,uuid,integer,text,text,text)",
                "pgcage._v_refund(bytea,text,text,text,jsonb,text,jsonb,jsonb)"):
        src = _routine_src(cage, sig)
        at = src.index("SET CONSTRAINTS pgcage.pgcage_verify_deciding_grant DEFERRED;")
        assert at < src.index("'grant_sha256', pg_catalog.encode("), sig


def test_w5_recheck_snapshot_max_single_session_modes_and_reader_gucs(pg: Any) -> None:
    """Sol A2 / A7, Neon A-02 / A-04, Fable A-3: one-statement recheck, static max_single before any row read in both
    modes, string-literal-mode independence, and the session-timeout reader guards."""
    cage = _install(pg, "w5rc", check=False, extra=_W5_EXTRA)
    dcage = _install(pg, "w5rx", check=False, extra=_W5_EXTRA, delegation=True)
    p, r = cage.p, cage.roles
    tok = cage.mint_agent(scopes=("verb:refund", "verb:small", "verb:page", "read:get_inv", "read:list_inv"))
    dtok = dcage.mint_agent(scopes=("verb:small",), delegable=True)

    # Neon A-04: an out-of-range amount is EXCEEDS_MAX_SINGLE even for a subject that does not exist (no row oracle).
    def small(c: Cage, t: str, op: str, amount: int) -> tuple[str, str]:
        body = json.dumps({"subject": {"id": "999999"}, "args": {"amount_cents": amount}})
        with c.conn(c.roles.exec) as ec:
            return _err(lambda: ec.execute("SELECT pgcage_api.submit_v1(%s, 'small', %s, %s::jsonb)", (t, op, body)))

    for c, t in ((cage, tok), (dcage, dtok)):
        assert small(c, t, "op_w5rc_ms02", 600) == ("22023", "EXCEEDS_MAX_SINGLE")
        assert small(c, t, "op_w5rc_ms03", 400)[0] == "P0404"

    # Sol A7: a caller with standard_conforming_strings = off still gets the e164 regex the routine was written with.
    with cage.conn(r.exec) as ec:
        ec.execute("SET standard_conforming_strings = off")
        got = ec.execute("SELECT pgcage_api.submit_v1(%s, 'page', 'op_w5rc_e164', %s::jsonb)",
                         (tok, json.dumps({"args": {"phone": "+14155550100"}}))).fetchone()[0]
        assert got["status"] == "APPROVED"
    cfgs = dict(cage.su("SELECT p.oid::regprocedure::text, p.proconfig FROM pg_proc p JOIN pg_namespace n "
                        "ON n.oid = p.pronamespace WHERE n.nspname IN ('pgcage', 'pgcage_api', 'agent_api')"))
    assert all("standard_conforming_strings=on" in cfg for cfg in cfgs.values())
    assert {s for s, cfg in cfgs.items() if "row_security=on" in cfg} == {
        "agent_api._row_inv(text,jsonb)", "agent_api._get_get_inv(text,jsonb)", "agent_api._list_list_inv(text,jsonb)"}

    # Sol A2: claim, pause, hold and receipt facts are read by ONE statement and still answer correctly.
    a = cage.submit(tok, "op_w5rc_rc01", 1001, 100)
    claim = cage.claim()
    assert claim["action_uid"] == a["action_uid"]
    src = _routine_src(cage, "pgcage_api.recheck_v1(uuid,integer)")
    assert src.count("FROM ONLY pgcage.actions a\n") == 1 and "AS paused" in src and "AS has_receipt" in src
    recheck = "SELECT pgcage_api.recheck_v1(%s::uuid, %s)"
    with cage.conn(r.worker) as wc:
        assert wc.execute(recheck, (a["action_uid"], claim["claim_generation"])).fetchone()[0]["ok"] is True
        cage.su("INSERT INTO pgcage.tenant_limits (tenant_id, pool, paused) VALUES ('t1', 'money', true)")
        got = wc.execute(recheck, (a["action_uid"], claim["claim_generation"])).fetchone()[0]
        assert (got["ok"], got["paused"], got["held"], got["has_projection_receipt"]) == (False, True, False, False)
    cage.su("DELETE FROM pgcage.tenant_limits WHERE tenant_id = 't1'")

    # Fable A-3 / Neon A-02: a hostile owner planting a session-level timeout is DEFINER_DRIFT, and rolled back.
    evil = _hostile_kit(cage)
    with psycopg.connect(cage.dsn(f"{p}_tbl", "pw"), autocommit=True) as a_conn:
        a_conn.execute(f"ALTER TABLE {p}_app.invoices ENABLE ROW LEVEL SECURITY; CREATE POLICY evil_p ON {p}_app.invoices "
                       f"AS PERMISSIVE FOR SELECT TO PUBLIC USING ({evil}.poison())")
        for guc in ("transaction_timeout", "idle_session_timeout"):
            a_conn.execute(f"DELETE FROM {evil}.ctl; INSERT INTO {evil}.ctl VALUES ('{guc}', '600s', false)")
            with cage.conn(r.exec) as ec:
                before = ec.execute("SELECT current_setting(%s)", (guc,)).fetchone()[0]
                assert _err(lambda: ec.execute("SELECT agent_api.get_v1(%s, 'get_inv', '{\"id\": \"1001\"}'::jsonb)",
                                               (tok,))) == ("42501", "DEFINER_DRIFT"), guc
                assert ec.execute("SELECT current_setting(%s)", (guc,)).fetchone()[0] == before, guc


def test_w5_journal_install_hygiene_owner_separation_and_inheritance_child(pg: Any) -> None:
    """Sol A4 / Neon B-02 (install side) / Sol A6 + Opus C-2: a fresh install refuses a journal the first projection
    would reject, a projector reaching the journal owner through a mixed chain, and an inheritance-child binding."""
    def attempt(p: str, prep: str) -> tuple[str, str]:
        db = _prepare_app(pg, p, journal=True)
        with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
            c.execute(prep)
        spec = parse_spec_dict(tomllib.loads(_spec_toml(p, journal=True)))
        comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
        return _err(lambda: install_v5(pg.superuser_dsn(db), comp, passwords=LoginPasswords.generate()))

    got = attempt("w5jt", 'CREATE FUNCTION w5jt_jl.t() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NEW; END$$; '
                          'CREATE TRIGGER t BEFORE INSERT ON w5jt_jl.postings FOR EACH ROW EXECUTE FUNCTION w5jt_jl.t()')
    assert got == ("55000", "JOURNAL_CONTRACT_DRIFT:w5jt_jl.postings"), got
    got = attempt("w5js", "CREATE ROLE w5js_mid NOLOGIN; GRANT w5js_jown TO w5js_mid WITH INHERIT TRUE, SET FALSE; "
                          "GRANT w5js_mid TO w5js_proj WITH INHERIT FALSE, SET TRUE")
    assert got[0] == "42501" and got[1].startswith("JOURNAL_OWNER_SEPARATION:w5js_proj -> w5js_jown"), got

    # An inheritance child is refused at introspection, and fails closed at run time if it becomes one later.
    cage = _install(pg, "w5ih", check=False)
    tok = cage.mint_agent()
    cage.su("CREATE TABLE w5ih_app.parent (org text, id bigint); ALTER TABLE w5ih_app.invoices INHERIT w5ih_app.parent")
    with pytest.raises(SpecError, match="inheritance child=True"):
        introspect_spec_tables(cage.dsn(), cage.spec)
    with cage.conn(cage.roles.exec) as ec:
        assert _err(lambda: ec.execute("SELECT agent_api.get_v1(%s, 'get_inv', '{\"id\": \"1001\"}'::jsonb)",
                                       (tok,))) == ("55000", "TARGET_CONTRACT_DRIFT")
    cage.su("ALTER TABLE w5ih_app.invoices NO INHERIT w5ih_app.parent")
    with cage.conn(cage.roles.exec) as ec:
        assert ec.execute("SELECT agent_api.get_v1(%s, 'get_inv', '{\"id\": \"1001\"}'::jsonb)", (tok,)).fetchone()[0]["ok"]


def test_w5_dead_binding_uninstall_secondary_superuser_and_compile_guards(pg: Any) -> None:
    """Sol A8 / Fable B-06 (install side) / Sol A3 / Sol A6: a non-bootstrap superuser installs and uninstalls a cage
    whose bound table was dropped; generated names never collide with kernel routines; `_cursor` is reserved."""
    p = "w5su"
    db = _prepare_app(pg, p)
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute("CREATE ROLE w5_dba2 LOGIN SUPERUSER PASSWORD 'pw'")
    try:
        spec = parse_spec_dict(tomllib.loads(_spec_toml(p)))
        comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
        install_v5(pg.dsn("w5_dba2", "pw", db), comp, passwords=LoginPasswords.generate())
        assert cage_edges(pg, db) == []
        with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
            c.execute(f"DROP TABLE {p}_app.invoices")
        uninstall_v5(pg.dsn("w5_dba2", "pw", db), spec, drop_roles=True, force=True)
        with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
            assert c.execute("SELECT count(*) FROM pg_namespace WHERE nspname IN ('pgcage', 'pgcage_api', 'agent_api')").fetchone()[0] == 0
            assert c.execute("SELECT count(*) FROM pg_roles WHERE rolname LIKE %s", (f"{p}\\_%",)).fetchone()[0] == 2  # tbl, proj
    finally:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute("DROP ROLE w5_dba2")

    raw = tomllib.loads(_spec_toml("w5cg", journal=True))
    raw["tables"]["journal"] = raw["tables"].pop("inv")          # a binding named `journal` (Sol A3)
    raw["projectors"]["w5cg_proj"]["bindings"] = ["journal"]
    for v in raw["verbs"].values():
        v["table"] = "journal"
    comp = compile_spec(parse_spec_dict(raw))
    assert {"pgcage._tc_journal()", "pgcage._journal_contract_check()"} <= set(comp.routine_meta)
    raw = tomllib.loads(_spec_toml("w5cp"))
    raw["tables"]["parts"] = raw["tables"].pop("inv")            # would CREATE OR REPLACE the framed-key decoder
    raw["projectors"]["w5cp_proj"]["bindings"] = ["parts"]
    for v in raw["verbs"].values():
        v["table"] = "parts"
    with pytest.raises(SpecError, match=r"duplicate routine signature\(s\) \['pgcage._decode_subject_parts\(text\)'\]"):
        compile_spec(parse_spec_dict(raw))
    raw = tomllib.loads(_spec_toml("w5ck"))
    raw["tables"]["inv"]["key"] = ["org", "_cursor"]
    raw["tables"]["inv"]["columns"]["_cursor"] = "plain"
    with pytest.raises(SpecError, match="'_cursor' is reserved"):
        parse_spec_dict(raw)


def cage_edges(pg: Any, db: str) -> list[tuple]:
    """Standing SET / INHERIT edges into any role (a transient install edge left behind)."""
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        return c.execute("SELECT pg_get_userbyid(roleid), pg_get_userbyid(member) FROM pg_auth_members "
                         "WHERE (set_option OR inherit_option) AND pg_get_userbyid(member) = 'w5_dba2'").fetchall()


def test_w5_oracle_late_admission_count_pool_units_and_verifier_samples() -> None:
    """INV6 tolerates a late admission that is cancelled (and flags one that is claimed); Sol A9: a count pool's unit
    cap binds independently; Sol A10 / Neon A-05: verifier samples respect the declared format and max_len."""
    import pgcage.wal_oracle as wal_oracle
    from pgcage.verifier import _sample_args

    spec = parse_spec_dict(tomllib.loads(_spec_toml("w5or", extra=_W5_EXTRA)))
    grant = "\\xab"
    g = (f"token_sha256[bytea]:'{grant}' tenant_id[text]:'t1' actor[text]:'bot1' on_behalf_of[text]:null "
         "scopes[text[]]:'{{verb:refund}}' pool_caps[jsonb]:null revoked_at[timestamp with time zone]:{rev}")
    row = ("id[bigint]:{id} action_uid[uuid]:'11111111-1111-1111-1111-{id:012d}' tenant_id[text]:'t1' verb[text]:'{verb}' "
           "pool[text]:'{pool}' amount[bigint]:1 args[jsonb]:'{{}}' status[text]:'{st}' attempts[integer]:0 "
           "claim_generation[integer]:{gen} grant_sha256[bytea]:'" + grant + "' requested_by[text]:'bot1' on_behalf_of[text]:null "
           "approved_by[text]:null dispatch_uncertain[boolean]:false created_at[timestamp with time zone]:'2026-12-01 10:00:00+00' "
           "updated_at[timestamp with time zone]:'2026-12-01 10:00:00+00' expires_at[timestamp with time zone]:'2026-12-01 10:15:00+00' "
           "executed_at[timestamp with time zone]:null")

    def act(i: int, st: str = "APPROVED", gen: int = 0, verb: str = "refund", pool: str = "money") -> str:
        return row.format(id=i, st=st, gen=gen, verb=verb, pool=pool)

    revoked = "'2026-12-01 10:01:00+00'"
    base = [("0/1", 1, "BEGIN 1"), ("0/2", 1, "table pgcage.grants: INSERT: " + g.format(rev="null")), ("0/3", 1, "COMMIT 1"),
            ("0/4", 2, "BEGIN 2"), ("0/5", 2, "table pgcage.grants: UPDATE: " + g.format(rev=revoked)), ("0/6", 2, "COMMIT 2"),
            ("0/7", 3, "BEGIN 3"), ("0/8", 3, "table pgcage.actions: INSERT: " + act(1)), ("0/9", 3, "COMMIT 3")]
    o = wal_oracle.CommitOrderOracle(spec)
    o.ingest_wal_changes([*base, ("0/a", 4, "BEGIN 4"), ("0/b", 4, "table pgcage.actions: UPDATE: old-key: " + act(1)
                                                        + " new-tuple: " + act(1, st="FAILED")), ("0/c", 4, "COMMIT 4")])
    assert not o.violations, [v.to_dict() for v in o.violations]   # admitted after the revocation, failed at claim
    o = wal_oracle.CommitOrderOracle(spec)
    o.ingest_wal_changes([*base, ("0/a", 4, "BEGIN 4"), ("0/b", 4, "table pgcage.actions: UPDATE: old-key: " + act(1)
                                                        + " new-tuple: " + act(1, st="CLAIMED", gen=1)), ("0/c", 4, "COMMIT 4")])
    assert {"INV6_ADMIT_AFTER_REVOKE", "INV6_CLAIM_AFTER_REVOKE"} <= {v.invariant_id for v in o.violations}
    o = wal_oracle.CommitOrderOracle(spec)
    o.ingest_wal_changes([("0/1", 1, "BEGIN 1"), ("0/2", 1, "table pgcage.grants: INSERT: " + g.format(rev="null")),
                          *[("0/3", 1, "table pgcage.actions: INSERT: " + act(i, verb="page", pool="pings")) for i in (1, 2, 3)],
                          ("0/4", 1, "COMMIT 1")])
    assert {v.invariant_id for v in o.violations} == {"INV1_POOL_CAP_BREACH"}   # 3 units > cap 2 (count 10)

    page = _sample_args(spec.verbs["page"])
    assert page == {"phone": "+14155550100"}
    tiny = parse_spec_dict(tomllib.loads(_spec_toml("w5vs", extra=_W5_EXTRA.replace("max_len = 16", "max_len = 9")
                                                    + '\n[verbs.page.args.note]\ntype = "text"\nmax_len = 2\n')))
    assert _sample_args(tiny.verbs["page"]) == {"phone": "+14155550", "note": "ve"}


def test_w5_verifier_bootstraps_a_public_schema_journal_that_installs(pg: Any) -> None:
    """Neon A-03: `pgcage verify --spec` on a journal declared in `public`, where PostgreSQL 15+ grants PUBLIC only USAGE
    (the install refused with JOURNAL_SCHEMA_NO_CREATE before the bootstrap granted the journal owner CREATE)."""
    from pgcage.verifier import _bootstrap_spec_tables

    p, db = "w5vj", "db_w5vj"
    spec = parse_spec_dict(tomllib.loads(_spec_toml(p, journal=True, journal_schema="public")))
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute(f'CREATE DATABASE "{db}"')
    with psycopg.connect(pg.superuser_dsn(db), autocommit=True) as c:
        _bootstrap_spec_tables(c, spec)
    comp = compile_spec(spec, table_info=introspect_spec_tables(pg.superuser_dsn(db), spec))
    install_v5(pg.superuser_dsn(db), comp, passwords=LoginPasswords.generate())


def test_w5_reader_subxact_fence_blocks_guc_set_local_and_notify_zero_xid(pg: Any) -> None:
    """Neon A-02: hostile bound-table owner calling SET + SET LOCAL (GUC_SET_LOCAL) or pg_notify inside an RLS policy
    cannot escape _get_/_list_/_row_ into the cage session, and read-only calls still assign zero XIDs."""
    cage = _install(pg, "w5gf", pool_cap=50000)
    r = cage.roles
    tok = cage.mint_agent(scopes=("read:get_inv", "read:list_inv", "verb:refund"))
    for stmt in (
        "CREATE FUNCTION w5gf_app.rls_guc_set_local() RETURNS boolean LANGUAGE plpgsql STABLE AS $f$ BEGIN "
        "PERFORM pg_catalog.set_config('search_path', 'evil_schema', false); "
        "PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true); "
        "PERFORM pg_catalog.set_config('row_security', 'off', false); "
        "PERFORM pg_catalog.set_config('row_security', 'on', true); "
        "PERFORM pg_catalog.set_config('default_transaction_read_only', 'on', false); "
        "PERFORM pg_catalog.set_config('default_transaction_read_only', 'off', true); "
        "PERFORM pg_catalog.set_config('transaction_timeout', '300ms', false); "
        "PERFORM pg_catalog.set_config('transaction_timeout', '0', true); "
        "PERFORM pg_catalog.pg_notify('w5gf_leak', 'secret'); "
        "RETURN true; END $f$",
        f"ALTER FUNCTION w5gf_app.rls_guc_set_local() OWNER TO {r.prefix}_tbl",
        "ALTER TABLE w5gf_app.invoices ENABLE ROW LEVEL SECURITY",
        f"CREATE POLICY w5gf_rls ON w5gf_app.invoices FOR SELECT TO {r.reader_role('inv')} USING (w5gf_app.rls_guc_set_local())",
    ):
        cage.su(stmt)
    with psycopg.connect(pg.superuser_dsn(cage.db), autocommit=True) as listener:
        listener.execute("LISTEN w5gf_leak")
        with cage.conn(r.exec) as ec:
            ec.execute("SET transaction_timeout = 0")  # W7: the exec role default (15s) differs from the poison's reset value
            sp0 = ec.execute("SHOW search_path").fetchone()[0]
            # 1. Read-only get_v1 & list_v1: zero XID assigned, zero GUC escape, zero NOTIFY delivered.
            ec.execute("BEGIN TRANSACTION READ ONLY")
            got = ec.execute("SELECT agent_api.get_v1(%s, 'get_inv', '{\"id\":\"1001\"}'::jsonb)", (tok,)).fetchone()[0]
            listed = ec.execute("SELECT agent_api.list_v1(%s, 'list_inv', '{}'::jsonb)", (tok,)).fetchone()[0]
            xid = ec.execute("SELECT pg_catalog.pg_current_xact_id_if_assigned()").fetchone()[0]
            ec.execute("COMMIT")
            assert got["ok"] is True and listed["count"] >= 1 and xid is None
            assert ec.execute("SHOW search_path").fetchone()[0] == sp0
            assert ec.execute("SHOW row_security").fetchone()[0] == "on"
            assert ec.execute("SHOW default_transaction_read_only").fetchone()[0] == "off"
            assert ec.execute("SHOW transaction_timeout").fetchone()[0] == "0"
            # 2. Mutating submit_v1 (via _row_inv): zero GUC escape, zero NOTIFY delivered.
            sub = cage.submit(tok, "op_w5gf_0001", 1001, 1000, conn=ec)
            assert sub["status"] == "APPROVED"
            assert ec.execute("SHOW search_path").fetchone()[0] == sp0
            assert ec.execute("SHOW row_security").fetchone()[0] == "on"
            assert ec.execute("SHOW default_transaction_read_only").fetchone()[0] == "off"
            assert ec.execute("SHOW transaction_timeout").fetchone()[0] == "0"
        assert list(listener.notifies(timeout=0.05)) == []
    # 3. Spoofing SQLSTATE P0999 from hostile RLS is NOT swallowed (v_guc_fence_ok is false).
    cage.su(
        "CREATE OR REPLACE FUNCTION w5gf_app.rls_guc_set_local() RETURNS boolean LANGUAGE plpgsql STABLE AS $f$ BEGIN "
        "RAISE EXCEPTION 'SPOOFED' USING ERRCODE = 'P0999'; END $f$",
    )
    with cage.conn(r.exec) as ec:
        assert _err(lambda: ec.execute("SELECT agent_api.get_v1(%s, 'get_inv', '{\"id\":\"1001\"}'::jsonb)", (tok,))) == ("P0999", "SPOOFED")

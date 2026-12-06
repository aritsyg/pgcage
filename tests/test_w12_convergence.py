"""Live PostgreSQL 18.7 regressions for Wave 12 Round 9 (W12-FIX).

AB-1 partition ancestors of projector-written tables; AB-2 definer routines over the projection journal; AB-3 the
reconcile scan reads partitioned projection tables; AB-4 approver/worker lanes never wait on a parked hold placement;
CD-1 `try` follows foreign-key actions into child-owner code. Plus AB-13, CD-3, CD-4, CD-11 and CD-14.3.
"""
from __future__ import annotations

import errno
import io
import json
import os
import stat
from pathlib import Path
from typing import Any, Iterator

import psycopg
import pytest
from rich.console import Console

from pgcage import cli
from pgcage.gha_runner import _markdown_safe
from pgcage.leak_test import EXIT_ERROR, render_card_markdown, run_try, try_exit_code
from pgcage.pg_harness import EphemeralPostgres, create_ephemeral_pg
from pgcage.spec import SpecError, load_spec
from pgcage.tokens import new_token, write_secret_file_atomic
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7
from pgcage.v5_runtime import introspect_init_toml, scan_projection_tuple
from tests.test_v08_core_hardening import _install, _prepare_app
from tests.test_v08_mcp_cli_parity import run_cli
from tests.test_v08_try_witness_audit import SHOP, caged_attempts, newdb, su
from tests.test_w7_core_attest_migrate import _fails, _parked, _tamper, _timed
from tests.test_w10_core_attest_migrate import _install_err

pytestmark = pytest.mark.needs_pg

CODE = "PROJECTOR_RUNS_OWNER_CODE"


@pytest.fixture(scope="module")
def pg() -> Iterator[EphemeralPostgres]:
    with create_ephemeral_pg() as cluster:
        yield cluster


# ---------------------------------------------------------------------------
# Domain A + B
# ---------------------------------------------------------------------------

def _leaf_fk(p: str, key: str) -> tuple[str, str]:
    """An inbound ON UPDATE CASCADE foreign key on a leaf partition only; `key` is the parent's partition key."""
    s, inv = f'"{p}_app"', f'"{p}_app".invoices'
    return (f"CREATE FUNCTION {s}.k(text) RETURNS text IMMUTABLE LANGUAGE sql AS 'SELECT $1'; "
            f"CREATE TABLE {s}.li (org text, inv_id bigint, tag text) PARTITION BY LIST ({key}); "
            f"CREATE TABLE {s}.li1 PARTITION OF {s}.li DEFAULT; "
            f"ALTER TABLE {s}.li1 ADD FOREIGN KEY (org, inv_id) REFERENCES {inv} ON UPDATE CASCADE",
            f"DROP TABLE {s}.li; DROP FUNCTION {s}.k(text)")


def test_w12_projector_owner_code_covers_partition_ancestors(pg: EphemeralPostgres) -> None:
    """AB-1: a leaf partition's ON UPDATE CASCADE makes the projector's UPDATE route the cascaded row through the
    parent's expression partition key (ExecPartitionCheck), as the projector. Install, lock and check refuse it;
    a plain-column partition key on the same ancestor stays allowed."""
    cage = _install(pg, "w12a")
    p = cage.p
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    plant, revert = _leaf_fk(p, f'(("{p}_app".k(tag)))')
    _tamper(cage, lock, plant, revert, CODE, as_role=f"{p}_tbl")
    with psycopg.connect(cage.dsn(f"{p}_tbl", "pw"), autocommit=True) as c:
        c.execute(plant)
        try:
            chk = [f.message for f in check_manifest_v7(cage.dsn(cage.roles.auditor), lock, spec=cage.spec).findings
                   if f.code == CODE]
            assert any(f"partition key on {p}_app.li" in m for m in chk), chk
        finally:
            c.execute(revert)
    plain, revert_plain = _leaf_fk(p, "tag")
    with psycopg.connect(cage.dsn(f"{p}_tbl", "pw"), autocommit=True) as c:
        c.execute(plain)
        try:
            assert CODE not in _fails(cage, lock), "a plain partition key runs no owner code"
        finally:
            c.execute(revert_plain)
    q = "w12ai"
    assert _install_err(pg, q, _leaf_fk(q, f'(("{q}_app".k(tag)))')[0]) == ("55000", f"{CODE}:inv:partition key on {q}_app.li")


def test_w12_definer_routine_owned_by_the_journal_owner_fails(pg: EphemeralPostgres) -> None:
    """AB-2: a PUBLIC-executable SECURITY DEFINER routine owned by the journal owner reads and writes the projection
    journal for the `exec` login; `pgcage check` fails FOREIGN_SECDEF_CALLABLE until EXECUTE is revoked from PUBLIC."""
    cage = _install(pg, "w12j", journal=True)
    p = cage.p
    lock = capture_manifest_v7(cage.dsn(cage.roles.auditor), cage.spec)
    plant = (f"CREATE FUNCTION public.w12_jdoor() RETURNS bigint SECURITY DEFINER LANGUAGE sql AS 'SELECT 1'; "
             f"ALTER FUNCTION public.w12_jdoor() OWNER TO {p}_jown")
    _tamper(cage, lock, plant, "DROP FUNCTION public.w12_jdoor()", "FOREIGN_SECDEF_CALLABLE")
    cage.su(plant + "; REVOKE EXECUTE ON FUNCTION public.w12_jdoor() FROM PUBLIC")
    try:
        assert "FOREIGN_SECDEF_CALLABLE" not in _fails(cage, lock)
    finally:
        cage.su("DROP FUNCTION public.w12_jdoor()")


_PROJ_SPEC = """spec = 1
[cage]
role_prefix = "w12pj"
tenancy = "single"

[tables.invoices]
schema = "public"
table = "w12_invoices"
owner = "w12_owner"
key = ["id"]
[tables.invoices.columns]
id = "plain"
[tables.invoices.readers.get_invoice]
mode = "get"

[pools.refunds]
kind = "outbox"
unit = "cents"
window = "24h"
cap = 1000
count = 10

[verbs.refund]
kind = "outbox"
table = "invoices"
pool = "refunds"
amount_arg = "amount_cents"
[verbs.refund.args.amount_cents]
type = "int"
min = 1
max = 100
[verbs.refund.approval]
mode = "auto"
max_single = 100
[verbs.refund.projection]
schema = "public"
table = "w12_refunds"
subject_column = "subject_key"
amount_column = "amount_cents"
"""


def test_w12_reconcile_scan_reads_a_partitioned_projection_table(
        pg: EphemeralPostgres, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    """AB-3: `FROM ONLY` on a range-partitioned projection table read the empty parent: the scan said not found and
    `reconcile --outcome FAILED --app-dsn` released a reservation whose projection had committed."""
    spec_path = tmp_path / "pgcage.toml"
    spec_path.write_text(_PROJ_SPEC, encoding="utf-8")
    spec = load_spec(spec_path)
    with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
        c.execute("CREATE DATABASE w12_proj")
        c.execute("CREATE ROLE w12_proj_app LOGIN PASSWORD 'w12_proj_pw'")
    uid = "7a2c8a3e-0d4b-4c2a-9e7f-3b5d1a2c4e6f"
    su(pg.superuser_dsn("w12_proj"),
       "CREATE TABLE public.w12_refunds (action_uid uuid NOT NULL, subject_key text NOT NULL, amount_cents bigint NOT NULL, "
       "provider_ref text NOT NULL) PARTITION BY RANGE (amount_cents)",
       "CREATE TABLE public.w12_refunds_lo PARTITION OF public.w12_refunds FOR VALUES FROM (0) TO (1000)",
       "ALTER TABLE public.w12_refunds OWNER TO w12_proj_app", "ALTER TABLE public.w12_refunds_lo OWNER TO w12_proj_app",
       f"INSERT INTO public.w12_refunds VALUES ('{uid}', '1|i8:1:7', 100, 'pr_1')")
    app = pg.dsn("w12_proj_app", "w12_proj_pw", "w12_proj")
    action = {"verb": "refund", "action_uid": uid, "amount": 100, "subject_key": "1|i8:1:7", "external_ref": "pr_1"}
    res = scan_projection_tuple(app, spec, action)
    assert res["found"] is True and res["matched"] is True, res

    resolved: list[Any] = []

    class _Client:
        def __init__(self, dsn: str) -> None:
            pass

        def get_reconcile_action(self, tok: str, uid: str) -> dict[str, Any]:
            return dict(action)

        def resolve_reconcile(self, *a: Any, **kw: Any) -> dict[str, Any]:
            resolved.append(a)
            return {"ok": True}

    monkeypatch.setattr(cli, "PgCageV1Client", _Client)
    tok = tmp_path / "approver.token"
    write_secret_file_atomic(tok, new_token() + "\n")
    code, _, _ = run_cli(capsys, "reconcile", "--dsn", pg.superuser_dsn("w12_proj"), "--token-file", tok,
                         "--spec", spec_path, "--app-dsn", app, "--action-uid", uid, "--generation", "1",
                         "--outcome", "FAILED", "--evidence", "provider says never charged")
    assert str(code).startswith("error: refusing FAILED reconciliation because an app projection row already exists")
    assert resolved == []


def test_w12_parked_hold_placement_never_holds_off_approver_and_worker_lanes(pg: EphemeralPostgres) -> None:
    """AB-4: a parked hold `submit_v1` holds its tenant's fence FOR UPDATE. Decisions, hold releases,
    reconciliations, completions and failures no longer take the fence, so they finish at once; claims still skip
    the locked tenant (hold placement vs claim stays serialized) and resume once the hold commits or aborts."""
    cage = _install(pg, "w12h")
    r = cage.roles
    tok = cage.mint_agent(scopes=("verb:refund", "verb:hold_inv"))
    ap = cage.mint_approver("boss", scopes=("approve:refund", "release:hold_inv", "reconcile:refund"))
    done, to_fail, rec = (cage.submit(tok, f"op_w12h_{n}", 1001 + i, 100) for i, n in enumerate(("done", "fail", "rec")))
    pend = cage.submit(tok, "op_w12h_pend", 1004, 6000)
    held = cage.submit(tok, "op_w12h_held", 1005, 0, verb="hold_inv")
    claims = {}
    with cage.conn(r.worker) as w:
        for _ in range(3):
            c = cage.claim(conn=w)
            claims[c["action_uid"]] = c
        c = claims[rec["action_uid"]]
        assert w.execute("SELECT pgcage_api.fail_v1(%s::uuid, %s, 'timeout', true, true)",
                         (c["action_uid"], c["claim_generation"])).fetchone()[0] == "RECONCILE_REQUIRED"
    queued = cage.submit(tok, "op_w12h_queued", 1006, 100)
    ec = _parked(cage, r.exec)
    assert cage.submit(tok, "op_w12h_park", 1007, 0, verb="hold_inv", conn=ec)["status"] == "ACTIVE"
    try:
        lanes = {
            r.worker: [
                ("SELECT pgcage_api.finish_v1(%s::uuid, %s, 'prov-1')",
                 (done["action_uid"], claims[done["action_uid"]]["claim_generation"]), lambda o: o is True),
                ("SELECT pgcage_api.fail_v1(%s::uuid, %s, 'boom', true, false)",
                 (to_fail["action_uid"], claims[to_fail["action_uid"]]["claim_generation"]), lambda o: o == "FAILED")],
            r.approver: [
                ("SELECT pgcage_api.decide_v1(%s, %s::uuid, 'DENIED')", (ap, pend["action_uid"]),
                 lambda o: o["decision"] == "DENIED"),
                ("SELECT pgcage_api.release_hold_v1(%s, %s::uuid, 'done')", (ap, held["action_uid"]), lambda o: bool(o)),
                ("SELECT pgcage_api.resolve_reconcile_v1(%s, %s::uuid, %s, 'FAILED', NULL, 'provider: never charged')",
                 (ap, rec["action_uid"], claims[rec["action_uid"]]["claim_generation"]), lambda o: bool(o))],
        }
        for role, calls in lanes.items():
            with cage.conn(role) as lc:
                lc.execute("SET lock_timeout = '1s'")
                for q, params, ok in calls:
                    out, secs = _timed(lambda q=q, params=params: lc.execute(q, params).fetchone()[0])
                    assert not isinstance(out, tuple) and ok(out) and secs < 1.0, (q, out, secs)
        with cage.conn(r.worker) as w:
            out, secs = _timed(lambda: cage.claim(conn=w))
            assert out is None and secs < 1.0, ("the claim skips the tenant a hold placement holds", out, secs)
    finally:
        ec.rollback()
        ec.close()
    assert cage.claim()["action_uid"] == queued["action_uid"]
    assert {u: cage.su("SELECT status FROM pgcage.actions WHERE action_uid = %s", (u,))[0][0]
            for u in (done["action_uid"], to_fail["action_uid"], pend["action_uid"], rec["action_uid"])} == {
        done["action_uid"]: "EXECUTED", to_fail["action_uid"]: "FAILED", pend["action_uid"]: "DENIED",
        rec["action_uid"]: "FAILED"}


def test_w12_init_refuses_force_row_level_security(pg: EphemeralPostgres) -> None:
    """AB-13: `pgcage init` drafted a binding on a FORCE ROW LEVEL SECURITY table that every call then refuses."""
    p = "w12r"
    db = _prepare_app(pg, p)
    su(pg.superuser_dsn(db), f'ALTER TABLE "{p}_app".invoices FORCE ROW LEVEL SECURITY')
    with pytest.raises(SpecError, match="has FORCE ROW LEVEL SECURITY"):
        introspect_init_toml(pg.superuser_dsn(db), [f"{p}_app.invoices"], role_prefix="w12rinit", tenant_column="org")
    su(pg.superuser_dsn(db), f'ALTER TABLE "{p}_app".invoices NO FORCE ROW LEVEL SECURITY')
    assert "[tables." in introspect_init_toml(pg.superuser_dsn(db), [f"{p}_app.invoices"], role_prefix="w12rinit",
                                              tenant_column="org")


# ---------------------------------------------------------------------------
# Domain C + D
# ---------------------------------------------------------------------------

_CASCADES = (
    *SHOP, "INSERT INTO shop.orders VALUES ('00000000-0000-0000-0000-000000000001', 1, 'paid', 'secret')",
    "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
    "CREATE FUNCTION app.touch() RETURNS trigger LANGUAGE plpgsql AS "
    "$$ BEGIN UPDATE shop.orders SET note = 'cascade'; RETURN NULL; END $$",
    "CREATE FUNCTION app.touch_new() RETURNS trigger LANGUAGE plpgsql AS "
    "$$ BEGIN UPDATE shop.orders SET note = 'cascade'; RETURN NEW; END $$",
    "CREATE FUNCTION app.dflt() RETURNS int LANGUAGE plpgsql AS $$ BEGIN UPDATE shop.orders SET note = 'dflt'; "
    "RETURN NULL; END $$",
    # ON DELETE CASCADE -> AFTER DELETE invoker trigger on the child
    "CREATE TABLE app.p_del (id int PRIMARY KEY)", "CREATE TABLE app.c_del (pid int REFERENCES app.p_del ON DELETE CASCADE)",
    "CREATE TRIGGER t AFTER DELETE ON app.c_del FOR EACH ROW EXECUTE FUNCTION app.touch()",
    # ON UPDATE CASCADE -> BEFORE UPDATE invoker trigger on the child
    "CREATE TABLE app.p_upd (id int PRIMARY KEY)", "CREATE TABLE app.c_upd (pid int REFERENCES app.p_upd ON UPDATE CASCADE)",
    "CREATE TRIGGER t BEFORE UPDATE ON app.c_upd FOR EACH ROW EXECUTE FUNCTION app.touch_new()",
    # ON DELETE SET DEFAULT -> the child's column DEFAULT function
    "CREATE TABLE app.p_def (id int PRIMARY KEY)",
    "CREATE TABLE app.c_def (pid int DEFAULT app.dflt() REFERENCES app.p_def ON DELETE SET DEFAULT)",
    *(f"INSERT INTO app.{t} VALUES (1)" for t in ("p_del", "c_del", "p_upd", "c_upd", "p_def", "c_def")),
)
_CASCADE_STMTS = {"DELETE FROM app.p_del": "app.p_del", "UPDATE app.p_upd SET id = 2": "app.p_upd",
                  "DELETE FROM app.p_def": "app.p_def"}


def test_w12_try_follows_foreign_key_actions_into_child_owner_code(pg: EphemeralPostgres) -> None:
    """CD-1: an FK action runs the child's invoker triggers and column defaults as the child's owner. `try` anchored
    only SECURITY DEFINER triggers, so a PUBLIC DELETE / UPDATE on the parent reached the bound table unreported."""
    dsn = newdb(pg, "w12cd1", *_CASCADES, "GRANT DELETE ON app.p_del, app.p_def TO PUBLIC",
                "GRANT UPDATE ON app.p_upd TO PUBLIC", "GRANT SELECT ON app.p_del, app.p_upd, app.p_def TO PUBLIC")
    hook = caged_attempts("w12c_exec", *_CASCADE_STMTS, "UPDATE shop.orders SET note = 'x'")
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w12c", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == {**dict.fromkeys(_CASCADE_STMTS, "OK"), "UPDATE shop.orders SET note = 'x'": "42501"}
    routes = {r["relation"]: r for r in rep["rehearsal"]["privilege_check"]["relation_routes"]}
    assert routes["app.p_del"]["via"] == "foreign key action running app.touch()", routes
    assert routes["app.p_upd"]["via"] == "foreign key action running app.touch_new()", routes
    assert routes["app.p_def"]["via"] == "foreign key action running app.dflt()", routes
    assert not {"app.c_del", "app.c_upd", "app.c_def"} & routes.keys()
    assert rep["rehearsal"]["outcome"] == "FAILED" and try_exit_code(rep) == EXIT_ERROR
    assert rep["worst_case"]["direct_table_access"]["confined"] is False
    ro = run_try(dsn, role_prefix="w12c", tables=("shop.orders",))["worst_case"]["direct_table_access"]
    assert {r["relation"] for r in ro["relation_routes"]} >= set(_CASCADE_STMTS.values())
    # Operation specificity: an ON DELETE action is no route for UPDATE, ON UPDATE CASCADE none for DELETE.
    su(dsn, "REVOKE DELETE ON app.p_del, app.p_def FROM PUBLIC", "REVOKE UPDATE ON app.p_upd FROM PUBLIC",
       "GRANT UPDATE ON app.p_del, app.p_def TO PUBLIC", "GRANT DELETE ON app.p_upd TO PUBLIC")
    ro = run_try(dsn, role_prefix="w12c", tables=("shop.orders",))["worst_case"]["direct_table_access"]
    assert not ro.get("relation_routes"), ro


def test_w12_direct_write_to_a_table_with_an_invoker_trigger_stays_clean(pg: EphemeralPostgres) -> None:
    """CD-1 negative control: writing a table whose INVOKER trigger touches the bound table runs it as the writer
    (42501), so no foreign-key action means no route."""
    dsn = newdb(pg, "w12cd1n", *_CASCADES, "GRANT INSERT, UPDATE, DELETE, SELECT ON app.c_del, app.c_upd TO PUBLIC")
    stmts = ("DELETE FROM app.c_del", "UPDATE app.c_upd SET pid = pid")
    hook = caged_attempts("w12n_exec", *stmts)
    rep = run_try(dsn, rehearse_mode=True, role_prefix="w12n", tables=("shop.orders",), _after_install=hook)
    assert hook.seen == dict.fromkeys(stmts, "42501")
    assert rep["rehearsal"]["privilege_check"]["relation_routes"] == []
    assert rep["rehearsal"]["outcome"] == "ROLLED_BACK"


def test_w12_try_markdown_out_escapes_html_once(
        pg: EphemeralPostgres, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """CD-14.3: `try --markdown-out` wrote relation names raw (`<img ...>`); the CI summary escapes the same card
    once, so both now carry `&lt;img` and neither `&amp;lt;`."""
    name = "<img src=x onerror=alert(1)>"
    dsn = newdb(pg, "w12md", *SHOP, "CREATE SCHEMA app", "GRANT USAGE ON SCHEMA app TO PUBLIC",
                f'CREATE VIEW app."{name}" AS SELECT * FROM shop.orders', f'GRANT SELECT ON app."{name}" TO PUBLIC')
    md, js = tmp_path / "card.md", tmp_path / "rep.json"
    run_cli(capsys, "try", "--dsn", dsn, "--tables", "shop.orders", "--role-prefix", "w12m", "--markdown-out", md,
            "--json-out", js)
    text = md.read_text(encoding="utf-8")
    assert "&lt;img src=x onerror=alert(1)&gt;" in text and "<img" not in text and "&amp;lt;" not in text, text
    summary = _markdown_safe(render_card_markdown(json.loads(js.read_text(encoding="utf-8"))["worst_case"]))
    assert summary == text




def test_w12_lock_diff_escapes_markup_and_control_characters() -> None:
    """CD-4: lock fields were interpolated into Rich markup raw: `[link=...]` rendered and ESC reached the terminal."""
    evil = "\x1b]8;;http://evil\x1b\\[red]x[/red][link=http://evil]y[/link]"
    old = {"compiled": {"spec_rev": evil, "spec_sha256": "[b]a", "routine_digests": {"r": "1"}}}
    new = {"compiled": {"spec_rev": 2, "routine_digests": {"r": "2", f"[bold]{evil}": "3"}}}
    con = Console(file=io.StringIO(), width=1000, color_system=None, force_terminal=False)
    cli._diff_v7_locks(old, new, con)
    out = con.file.getvalue()
    assert "\x1b" not in out and "[red]x[/red]" in out and "[link=http://evil]y[/link]" in out and "[bold]" in out, out


def test_w12_publish_secret_files_without_hard_links(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """CD-11: on a filesystem without hard links (`link(2)` -> EPERM) staging succeeded but publishing after the
    COMMIT failed. It now publishes by exclusive create: mode 0600, never over an existing file."""
    d = tmp_path / "secrets"
    d.mkdir(mode=0o700)

    def no_link(*a: Any, **kw: Any) -> None:
        raise OSError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(os, "link", no_link)
    staged = {}
    for kind in ("exec", "worker"):
        staged[kind] = d / f".w12_{kind}.json.staged"
        staged[kind].write_text(f'{{"role": "{kind}"}}', encoding="utf-8")
        staged[kind].chmod(0o600)
    final = {kind: d / f"w12_{kind}.json" for kind in staged}
    cli.publish_secret_files({"exec": staged["exec"]}, {"exec": final["exec"]})
    assert final["exec"].read_text(encoding="utf-8") == '{"role": "exec"}' and not staged["exec"].exists()
    assert stat.S_IMODE(final["exec"].stat().st_mode) == 0o600
    final["worker"].write_text("keep", encoding="utf-8")
    with pytest.raises(FileExistsError):
        cli.publish_secret_files({"worker": staged["worker"]}, {"worker": final["worker"]})
    assert final["worker"].read_text(encoding="utf-8") == "keep" and staged["worker"].exists()

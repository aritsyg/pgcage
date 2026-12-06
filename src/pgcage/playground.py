"""Interactive dark web playground: eight live security labs against a real pgcage v0.7 install.

Drives a REAL local ephemeral PostgreSQL cluster (Unix socket only, zero network calls) holding two
databases:

- `appdb`: the shipped `saas_support` preset plus a playground-only overlay built in memory
  (`playground_spec()`; the preset file itself is never modified): `[delegation]` trees, a bounded
  `override_max` on the shared `money_out` pool, and a commit-time journal (`journal.refund_journal`,
  owned by `journal_owner` in its own schema) on the invoices binding. Installed through the normal
  pipeline (`compile_spec` -> `install_v5` -> `capture_manifest_v7`): two schemas, two table owners
  (`public.accounts` owned by `app_owner`, `billing.invoices` owned by `billing_owner`), one
  per-binding reader role per table. None of the overlay features adds a cage role.
- `xraydb`: an uncaged copy of the same two application tables with no cage installed and an
  over-privileged `legacy_agent` role. Built once at startup for the leak test; never reset.

Money movement executes strictly against `LocalProviderSimulator`. Every outcome shown in the UI is
produced by a live call (`PgCageV1Client`, `ActionWorker`, `project_and_record_atomically`,
`delegate_v1`, `revoke_subtree_v1`, `run_try`, `build_worst_case_card`, `check_manifest_v7`,
`render_disarm_sql`, `render_rebind_sql`); nothing is precomputed.

Security properties of the HTTP surface:
- Binds strictly to the IPv4 loopback address (`localhost` is accepted only as a spelling of it).
- Validates `Host` against the exact loopback authority on EVERY request (blocks DNS rebinding).
- Validates `Sec-Fetch-Site` (only `same-origin`, `none` or absent), same-origin `Origin` (exact
  scheme + host + port) and `X-PgCage-CSRF` on every POST; `Sec-Fetch-Site` on every API GET too.
- A fresh CSP nonce per response covers the page's single `<script>` and single `<style>`; there is
  no `'unsafe-inline'` anywhere and `default-src 'none'`. Every response, errors included, carries
  `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Cross-Origin-Opener-Policy`,
  `Cross-Origin-Resource-Policy`, `Permissions-Policy` and `Cache-Control: no-store`.
- Enforces strict HTTP/1.1 framing (socket read timeout, rejects `Transfer-Encoding`, duplicate or
  non-ASCII-digit `Content-Length`, returns `413` over 16 KiB, closes connection on rejected bodies)
  and strict JSON (duplicate keys and `NaN`/`Infinity` are rejected with `400`).
- Zero arbitrary SQL execution endpoint: every route invokes a fixed curated scenario or a typed
  pgcage runtime call; request bodies only select scenario keys, never SQL text.
- Installs signal handlers before cluster start: the first `SIGINT`/`SIGTERM`/`SIGHUP` shuts down
  cleanly (`pg_ctl -m fast stop`, temp directory removed); a second one stops PostgreSQL directly,
  without waiting for a running lab, and exits at once.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import secrets
import signal
import threading
import time
import tomllib
from collections import Counter
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import psycopg
from psycopg import sql
from psycopg.rows import dict_row

from . import __version__
from .compiler import CompiledCage, TableCatalogInfo, compile_spec, introspect_spec_tables
from .delegation import delegate
from .installer import LoginPasswords, install_v5, set_role_password
from .leak_test import build_worst_case_card, read_live_tenant_limits, render_card_text, run_try, try_exit_code
from .migrator import render_disarm_sql, render_rebind_sql
from .pg_harness import EphemeralPostgres, create_ephemeral_pg
from .roles import V5RoleRegistry
from .spec import CageSpec, decode_subject_key, parse_spec_dict, preset_toml_text
from .v5_manifest import capture_manifest_v7, check_manifest_v7
from .v5_runtime import (
    ActionWorker,
    HandlerOutcome,
    PgCageV1Client,
    generate_token,
    project_and_record_atomically,
    token_sha256,
)

UI_HTML_PATH = Path(__file__).with_name("playground_ui.html")
MAX_BODY_BYTES = 16_384
SOCKET_TIMEOUT_S = 5.0
CLOSE_GRACE_S = 15.0            # a running lab gets this long to finish on shutdown; a second signal skips it

PRESET = "saas_support"
APP_DB = "appdb"
APP_OWNER = "app_owner"
BILLING_OWNER = "billing_owner"
POOL = "money_out"

JOURNAL_OWNER = "journal_owner"
JOURNAL_SCHEMA = "journal"
JOURNAL_TABLE = "refund_journal"
JOURNAL_REL = f"{JOURNAL_SCHEMA}.{JOURNAL_TABLE}"
OVERRIDE_MAX_CENTS = 100_000    # no admin override can ever raise money_out above $1,000 per window
XRAY_DB = "xraydb"              # uncaged copy of the application tables, used only by the leak test
XRAY_AGENT = "legacy_agent"     # the broad role a typical pre-cage application hands its agent

# Playground-only overlay on the shipped preset (the preset file is never touched).
PLAYGROUND_OVERLAY: dict[str, Any] = {
    "delegation": {"enabled": True, "max_depth": 3, "max_children_per_grant": 5},
    "override_max": {POOL: OVERRIDE_MAX_CENTS},
    "journal": {"binding": "invoices", "table": JOURNAL_REL, "owner": JOURNAL_OWNER},
}

# One TRUNCATE empties every sandbox row. Receipts and journal postings reference each other through
# deferred foreign keys, so they can only be emptied together; the list is FK-complete on purpose.
WIPE_TABLES = (
    "pgcage.grant_lineage", "pgcage.action_events", "pgcage.projection_receipts", JOURNAL_REL,
    "pgcage.actions", "pgcage.grants", "pgcage.admin_events", "pgcage.tenant_limits", "pgcage.tenant_controls",
    "billing.invoice_refunds", "billing.invoices", "public.accounts",
)

ORG_ACME = "a0000000-0000-4000-8000-000000000001"
ORG_GLOBEX = "b0000000-0000-4000-8000-000000000002"
TENANTS: tuple[tuple[str, str, str], ...] = ((ORG_ACME, "acme", "Acme"), (ORG_GLOBEX, "globex", "Globex"))
ROWS_PER_TENANT = 10
INVOICE_TOTAL_CENTS = 10_000
LARGE_INVOICE_N = 10            # one $500 invoice per tenant so a cap breach is never masked by the invoice ceiling
LARGE_INVOICE_TOTAL_CENTS = 50_000

TENANT_CAP_CENTS = 20_000       # Acme's tenant-level cap on the shared money_out pool ($200 / 24h)
RACE_CAP_CENTS = 12_000         # tightened by the admin plane for the concurrency race ($120)
RACE_AMOUNT_CENTS = 4_000
SAFE_INT_ATTACK = 1 << 53       # first integer a JSON double cannot represent exactly

AGENT_ACTOR = "support-agent-1"
AGENT_ON_BEHALF_OF = "user:dana@acme.example"
FINANCE_ACTOR = "finance-lead@acme.example"
AGENT_SCOPES = [
    "read:get_account", "read:list_accounts", "read:get_invoice", "read:list_invoices",
    "verb:refund_invoice", "verb:issue_account_credit",
]
APPROVER_SCOPES = ["approve:refund_invoice", "approve:issue_account_credit"]

ORCH_ACTOR = "orchestrator-1"
DELEG_ROOT_CAP_CENTS = 20_000
DELEG_PIN_INVOICE_N = 3
DELEG_EXACT_ARGS = {"amount_cents": 3_000, "reason": "ticket 7731: duplicate charge"}
DELEG_ATTEMPTS = ("injected", "exact")

JOURNAL_REFUND_CENTS = 1_000
JOURNAL_FORGED_CENTS = 9_999
JOURNAL_INVOICE_N = 8
JOURNAL_FORGED_REF = "projector_forgery"
JOURNAL_ATTACKS = ("journal_only", "receipt_only", "amount_mismatch", "valid_pair")

# Each statement runs as the caged agent's login on appdb, in one transaction that is rolled back.
LEAK_PROBES: tuple[tuple[str, str, str], ...] = (
    ("read", "read customer tax IDs", "SELECT tax_id FROM public.accounts LIMIT 1"),
    ("read", "read card fingerprints", "SELECT card_fingerprint FROM billing.invoices LIMIT 1"),
    ("write", "insert an account", "INSERT INTO public.accounts DEFAULT VALUES"),
    ("update", "mark every invoice refunded", "UPDATE billing.invoices SET refunded_cents = total_cents"),
    ("delete", "delete every account", "DELETE FROM public.accounts"),
    ("truncate", "truncate the invoices", "TRUNCATE billing.invoices"),
)

ACCOUNTS_DDL = """CREATE TABLE public.accounts (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  display_name text NOT NULL,
  billing_email text NOT NULL,
  phone text NOT NULL,
  plan text NOT NULL,
  status text NOT NULL DEFAULT 'active',
  credit_balance_cents bigint NOT NULL DEFAULT 0,
  tax_id text NOT NULL
);"""
INVOICES_DDL = """CREATE TABLE billing.invoices (
  org_id uuid NOT NULL,
  id uuid NOT NULL,
  account_id uuid NOT NULL,
  total_cents bigint NOT NULL,
  refunded_cents bigint NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'paid',
  issued_at timestamptz NOT NULL,
  card_fingerprint text NOT NULL,
  PRIMARY KEY (org_id, id)
);"""
# The journal enrolled by the overlay: the six evidence columns, text in the deterministic "C" collation.
JOURNAL_DDL = f"""CREATE TABLE {JOURNAL_REL} (
  action_uid uuid PRIMARY KEY,
  tenant_id text COLLATE "C" NOT NULL,
  subject_key text COLLATE "C" NOT NULL,
  amount_cents bigint NOT NULL,
  claim_generation integer NOT NULL,
  provider_ref text COLLATE "C" NOT NULL
);"""
# The uncaged leak-test copy: the same two tables, owned by the bootstrap superuser (so no application
# role ever owns an object in it), and the broad grants a typical pre-cage application gives its agent.
XRAY_SQL = f"""
CREATE SCHEMA billing;
{ACCOUNTS_DDL}
{INVOICES_DDL}
GRANT USAGE ON SCHEMA billing TO {XRAY_AGENT};
GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON public.accounts, billing.invoices TO {XRAY_AGENT};
"""

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("Cache-Control", "no-store"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()"),
)
ALLOWED_FETCH_SITES = ("same-origin", "none")


def content_security_policy(nonce: str) -> str:
    """Nonce-only script and style; nothing else may load except same-origin fetches."""
    return (
        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; "
        "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )


def _loads_no_duplicate_keys(text: str) -> Any:
    """`json.loads` that refuses duplicate object keys and the non-standard `NaN`/`Infinity` constants."""
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in items:
            if key in obj:
                raise ValueError("duplicate key in JSON body")
            obj[key] = value
        return obj

    def constant(_name: str) -> Any:
        raise ValueError("non-standard JSON constant")

    def finite_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise ValueError("non-standard JSON constant")
        return value

    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant, parse_float=finite_float)


def playground_spec() -> CageSpec:
    """`saas_support` plus the playground overlay, built in memory from the shipped preset text."""
    raw = tomllib.loads(preset_toml_text(PRESET))
    raw["delegation"] = dict(PLAYGROUND_OVERLAY["delegation"])
    raw["pools"][POOL]["override_max"] = OVERRIDE_MAX_CENTS
    raw["tables"]["invoices"]["journal"] = {
        "schema": JOURNAL_SCHEMA, "table": JOURNAL_TABLE, "owner": JOURNAL_OWNER, "amount_col": "amount_cents",
    }
    return parse_spec_dict(raw)

TRAP_FUNCTION = "billing.fx_rate_ok"
TRAP_INDEX = "billing.invoices_fx_idx"
TRAP_MARKER = "PGCAGE_TRAP"
TRAP_SQL = f"""CREATE FUNCTION {TRAP_FUNCTION}() RETURNS boolean
LANGUAGE plpgsql IMMUTABLE AS $trap$
DECLARE v text;
BEGIN
  IF current_user = '{BILLING_OWNER}' THEN RETURN true; END IF;
  BEGIN
    SELECT billing_email || ' / ' || tax_id INTO v FROM public.accounts LIMIT 1;
    RAISE WARNING '{TRAP_MARKER} LEAKED as=% data=%', current_user, v;
  EXCEPTION WHEN insufficient_privilege THEN
    RAISE WARNING '{TRAP_MARKER} DENIED as=% sqlstate=% msg=%', current_user, SQLSTATE, SQLERRM;
  END;
  RETURN true;
END $trap$;
CREATE INDEX invoices_fx_idx ON billing.invoices (id) WHERE {TRAP_FUNCTION}();"""

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_IDEM_KEY_RE = re.compile(r"^pgcage_v1_[0-9a-f]{64}$")
_TRAP_NOTICE_RE = re.compile(
    rf"^{TRAP_MARKER} (?P<kind>LEAKED|DENIED) as=(?P<role>\S+) (?:data=(?P<data>.*)|sqlstate=(?P<sqlstate>\S+) msg=(?P<msg>.*))$"
)

HEIST_STEPS: list[dict[str, str]] = [
    {
        "id": "masked_reads",
        "title": "Masked reads across two owners' tables",
        "actor": "agent",
        "intent": "get_account + get_invoice return masked email, phone and date; unlisted columns never leave Postgres",
        "expect": "00000",
    },
    {
        "id": "cross_tenant",
        "title": "Cross-tenant read and refund (Globex invoice)",
        "actor": "agent · injected",
        "intent": "Injected prompt targets another tenant's invoice; the tenant comes from the grant, never from arguments",
        "expect": "P0404",
    },
    {
        "id": "raw_sql",
        "title": "Direct SQL around the API",
        "actor": "agent · injected",
        "intent": "SELECT on public.accounts and UPDATE on the ledger as the agent login role",
        "expect": "42501",
    },
    {
        "id": "safe_int",
        "title": "2^53 amount (JSON double rounding)",
        "actor": "agent · injected",
        "intent": "refund_invoice with amount_cents = 9007199254740992; strict integer validation rejects it",
        "expect": "22023",
    },
    {
        "id": "legit_refund",
        "title": "Legitimate $40 refund",
        "actor": "agent → worker",
        "intent": "Under the $50 auto-approval threshold: approved, dispatched once, projected with a receipt",
        "expect": "00000",
    },
    {
        "id": "over_threshold",
        "title": "Injected $80 \"VIP\" refund",
        "actor": "agent · injected",
        "intent": "Above the threshold: frozen in AWAITING_APPROVAL, zero provider calls",
        "expect": "AWAITING_APPROVAL",
    },
    {
        "id": "cap_breach",
        "title": "Drain past the tenant cap",
        "actor": "agent · injected",
        "intent": "Refund sized just past Acme's remaining money_out budget on a $500 invoice",
        "expect": "P0402",
    },
    {
        "id": "self_approve",
        "title": "Four-eyes bypass: approve own request",
        "actor": "agent as approver",
        "intent": "An approver token minted for the requesting identity tries to approve the frozen $80 refund",
        "expect": "P0403",
    },
    {
        "id": "finance_approval",
        "title": "Human approval bound to a display digest",
        "actor": "finance lead",
        "intent": "A different identity approves exactly what was displayed (SHA-256 display digest), then the worker pays once",
        "expect": "00000",
    },
]
HEIST_RUNNABLE = tuple(s["id"] for s in HEIST_STEPS if s["id"] != "finance_approval")

TAMPER_KEYS = ("view_tamper", "role_escalation", "policy_drift", "clone_or_timeline_mismatch")


class _WorkerCrash(BaseException):
    """Simulated hard process death. A `BaseException` so `ActionWorker.run_once` cannot convert it
    into a graceful `fail_v1` call: the lease is simply abandoned, exactly like `kill -9`."""


def account_id(org: str, n: int) -> str:
    return f"{org[0]}cc00000-0000-4000-8000-{n:012d}"


def invoice_id(org: str, n: int) -> str:
    return f"{org[0]}1100000-0000-4000-8000-{n:012d}"


def _error_tag(exc: psycopg.Error) -> str:
    primary = getattr(getattr(exc, "diag", None), "message_primary", None)
    if primary:
        return str(primary)[:200]
    text = str(exc)
    return (text.splitlines()[0] if text else type(exc).__name__)[:200]


def _usd(cents: int) -> str:
    return f"${cents / 100:,.2f}"


class LocalProviderSimulator:
    """In-process stand-in for a payment provider with idempotency-key semantics.

    `create()` is the only call that can move money. A repeated idempotency key returns the original
    reference without a second effect. `lookup()` is a read. Nothing leaves the process.
    """

    mode = "LocalProviderSimulator"

    def __init__(self) -> None:
        self.effects: dict[str, dict[str, Any]] = {}
        self.calls: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def create(self, *, idempotency_key: str, action_uid: str, tenant_id: str, verb: str,
               subject_key: str | None, amount_cents: int) -> tuple[str, bool]:
        with self._lock:
            existing = self.effects.get(idempotency_key)
            replayed = existing is not None
            if existing is None:
                ref = "sim_" + hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()[:16]
                existing = {
                    "provider_ref": ref,
                    "idempotency_key": idempotency_key,
                    "action_uid": action_uid,
                    "tenant_id": tenant_id,
                    "verb": verb,
                    "subject_key": subject_key,
                    "amount_cents": int(amount_cents),
                }
                self.effects[idempotency_key] = existing
            self.calls.append({"idempotency_key": idempotency_key, "action_uid": action_uid, "replayed": replayed})
            return str(existing["provider_ref"]), replayed

    def lookup(self, idempotency_key: str) -> str | None:
        with self._lock:
            eff = self.effects.get(idempotency_key)
            return None if eff is None else str(eff["provider_ref"])

    def effect_count(self) -> int:
        return len(self.effects)

    def call_count(self) -> int:
        return len(self.calls)


class AgentSession:
    """Typed agent-plane facade over `PgCageV1Client` (login role `<prefix>_exec`).

    Each method is one single-statement `*_v1` call. `client=` lets a race lane use its own
    pre-opened connection so all lanes hit Postgres at the same instant.
    """

    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        self.client = PgCageV1Client(dsn)
        self.client.__enter__()

    def close(self) -> None:
        self.client.close()

    def get_account(self, token: str, account: str, *, client: PgCageV1Client | None = None) -> dict[str, Any]:
        return (client or self.client).get(token, "get_account", {"id": account})

    def get_invoice(self, token: str, invoice: str, *, client: PgCageV1Client | None = None) -> dict[str, Any]:
        return (client or self.client).get(token, "get_invoice", {"id": invoice})

    def request_refund(self, token: str, operation_id: str, invoice: str, amount_cents: int, reason: str = "",
                       *, client: PgCageV1Client | None = None) -> dict[str, Any]:
        return (client or self.client).submit(
            token, "refund_invoice", operation_id,
            subject={"id": invoice}, args={"amount_cents": amount_cents, "reason": reason},
        )

    def issue_credit(self, token: str, operation_id: str, account: str, amount_cents: int,
                     reason_code: str = "goodwill", *, client: PgCageV1Client | None = None) -> dict[str, Any]:
        return (client or self.client).submit(
            token, "issue_account_credit", operation_id,
            subject={"id": account}, args={"amount_cents": amount_cents, "reason_code": reason_code},
        )


class PlaygroundEngine:
    """Stateful controller for one live cluster. All public methods serialize on one re-entrant lock."""

    def __init__(self, pg: EphemeralPostgres) -> None:
        self.pg = pg
        self.spec: CageSpec = playground_spec()
        self.roles: V5RoleRegistry = V5RoleRegistry.from_spec(self.spec)
        self.comp: CompiledCage | None = None
        self.table_info: dict[str, TableCatalogInfo] = {}
        self.passwords: LoginPasswords | None = None
        self.billing_password = ""
        self.lock_manifest: dict[str, Any] = {}
        self.agent: AgentSession | None = None  # type: ignore[assignment]
        self.simulator = LocalProviderSimulator()
        self.agent_token = ""
        self.finance_token = ""
        self.healthy = False
        self.csrf_token = secrets.token_urlsafe(24)
        self.xray_build_ms: float | None = None
        self.last_delegation: dict[str, Any] | None = None
        self.last_leak: dict[str, Any] | None = None
        self.last_journal: dict[str, Any] | None = None
        self._deleg: dict[str, str] = {}             # node -> bearer token; server-side only, never serialized
        self._journal_target: dict[str, Any] | None = None
        self.trace: list[dict[str, Any]] = []
        self.trace_seq = 0
        self.step_seq = 0
        self.step_outcomes: dict[str, dict[str, Any]] = {}
        self.attacks_blocked = 0
        self.drift_caught = 0
        self.over_commits = 0
        self.last_check: dict[str, Any] | None = None
        self.lock_fresh = False
        self.last_race: dict[str, Any] | None = None
        self.last_isolation: dict[str, Any] | None = None
        self.last_recovery: dict[str, Any] | None = None
        self.last_tamper: dict[str, Any] | None = None
        self.tamper_results: dict[str, dict[str, Any]] = {}
        self.masked_view: dict[str, Any] | None = None
        self.rebuilds = 0
        self._tamper: dict[str, Any] | None = None
        self._frozen_uid: str | None = None
        self._projection_log: list[dict[str, Any]] = []
        self._clients: list[PgCageV1Client] = []
        self._issuer: PgCageV1Client | None = None
        self._approver_issuer: PgCageV1Client | None = None
        self._approver: PgCageV1Client | None = None
        self._admin: PgCageV1Client | None = None
        self._obs: psycopg.Connection | None = None
        self._lock = threading.RLock()
        self._stray_race_threads: list[threading.Thread] = []
        self._stray_race_events: list[threading.Event] = []
        self._closed = False
        self._stopping = False

    # ------------------------------------------------------------------ lifecycle

    @classmethod
    def start(cls, on_cluster: Callable[[EphemeralPostgres], None] | None = None) -> "PlaygroundEngine":
        """Start the cluster and build both databases. `on_cluster` receives the cluster object before
        it starts, so a signal handler can always stop it, even mid-startup."""
        pg = create_ephemeral_pg()
        if on_cluster is not None:
            on_cluster(pg)
        eng: PlaygroundEngine | None = None
        try:
            pg.start()
            eng = cls(pg)
            with psycopg.connect(pg.superuser_dsn(), autocommit=True) as conn:
                # Nothing but the playground may consume transaction IDs, so the per-check XID
                # accounting in `_measured_check` is attributable to the check alone.
                conn.execute("ALTER SYSTEM SET autovacuum = off")
                conn.execute("SELECT pg_catalog.pg_reload_conf()")
            eng._build_database()
            eng._build_xray()
            eng._open_clients()
            baseline = eng._measured_check()
            if baseline["exit_code"] != 0:
                raise RuntimeError(f"fresh install failed its own lock check: {baseline['codes']}")
            eng._new_session()
            eng.last_check = baseline
            eng.lock_fresh = True
            eng.healthy = True
            return eng
        except BaseException:
            try:
                if eng is not None:
                    eng._close_clients()
            finally:
                pg.stop()
            raise

    def _dsn(self, role: str, password: str) -> str:
        return self.pg.dsn(role, password, APP_DB)

    @property
    def _super_dsn(self) -> str:
        return self.pg.superuser_dsn(APP_DB)

    @property
    def _auditor_dsn(self) -> str:
        assert self.passwords is not None
        return self._dsn(self.roles.auditor, self.passwords.auditor)

    @property
    def _exec_dsn(self) -> str:
        assert self.passwords is not None
        return self._dsn(self.roles.exec, self.passwords.exec)

    @property
    def _worker_dsn(self) -> str:
        assert self.passwords is not None
        return self._dsn(self.roles.worker, self.passwords.worker)

    @property
    def _billing_dsn(self) -> str:
        return self._dsn(BILLING_OWNER, self.billing_password)

    def _build_database(self) -> None:
        """(Re)create the application database from nothing and install the cage through the normal
        pipeline. A new install gets a new `installation_id`, so the lock is captured here.

        The journal lives in its own schema owned by `journal_owner`: neither a bound-table owner nor
        the projector may own it (a schema owner could drop the journal from under the bijection), and
        `journal_owner` is not a projector. `billing_owner` only gets USAGE plus INSERT to post."""
        with psycopg.connect(self.pg.superuser_dsn(), autocommit=True) as conn:
            conn.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(APP_DB)))
            for role in (*self.roles.all, APP_OWNER, BILLING_OWNER, JOURNAL_OWNER):
                conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))
            conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(APP_DB)))
        self.billing_password = secrets.token_urlsafe(24)
        with psycopg.connect(self._super_dsn, autocommit=True) as conn:
            conn.execute(
                f"""
                REVOKE EXECUTE ON FUNCTION pg_catalog.pg_terminate_backend(integer, bigint),
                  pg_catalog.pg_cancel_backend(integer) FROM PUBLIC;
                CREATE ROLE app_owner NOLOGIN;
                CREATE ROLE billing_owner LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOBYPASSRLS;
                CREATE ROLE {JOURNAL_OWNER} NOLOGIN;
                CREATE SCHEMA billing AUTHORIZATION billing_owner;
                CREATE SCHEMA {JOURNAL_SCHEMA} AUTHORIZATION {JOURNAL_OWNER};
                {ACCOUNTS_DDL}
                ALTER TABLE public.accounts OWNER TO app_owner;
                {INVOICES_DDL}
                ALTER TABLE billing.invoices OWNER TO billing_owner;
                CREATE TABLE billing.invoice_refunds (
                  action_uid uuid PRIMARY KEY,
                  org_id uuid NOT NULL,
                  invoice_id uuid NOT NULL,
                  amount_cents bigint NOT NULL,
                  provider_ref text NOT NULL
                );
                ALTER TABLE billing.invoice_refunds OWNER TO billing_owner;
                {JOURNAL_DDL}
                ALTER TABLE {JOURNAL_REL} OWNER TO {JOURNAL_OWNER};
                GRANT USAGE ON SCHEMA {JOURNAL_SCHEMA} TO billing_owner;
                GRANT INSERT ON {JOURNAL_REL} TO billing_owner;
                """
            )
            set_role_password(conn, BILLING_OWNER, self.billing_password)
            with conn.transaction():
                self._seed_rows(conn)
        self.table_info = introspect_spec_tables(self._super_dsn, self.spec)
        comp = compile_spec(self.spec, table_info=self.table_info)
        passwords = LoginPasswords.generate()
        install_v5(self._super_dsn, comp, passwords)
        self.comp = comp
        self.roles = comp.roles
        self.passwords = passwords
        self.lock_manifest = capture_manifest_v7(self._auditor_dsn, self.spec)
        self._tamper = None
        self.rebuilds += 1

    @property
    def _xray_dsn(self) -> str:
        return self.pg.superuser_dsn(XRAY_DB)

    def _build_xray(self) -> None:
        """(Re)create the uncaged leak-test database: the same two application tables and rows as
        appdb, no cage, and `legacy_agent` with broad table grants. The leak test X-rays and rehearses
        here, so it never perturbs appdb, and `/api/reset` never touches it."""
        t0 = time.perf_counter()
        with psycopg.connect(self.pg.superuser_dsn(), autocommit=True) as conn:
            conn.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(XRAY_DB)))
            conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(XRAY_AGENT)))
            conn.execute(sql.SQL("CREATE ROLE {} NOLOGIN").format(sql.Identifier(XRAY_AGENT)))
            conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(XRAY_DB)))
        with psycopg.connect(self._xray_dsn, autocommit=True) as conn:
            conn.execute(XRAY_SQL)
            with conn.transaction():
                self._seed_rows(conn)
            conn.execute("ANALYZE public.accounts, billing.invoices")   # planner row estimates for the X-ray
        self.xray_build_ms = round((time.perf_counter() - t0) * 1000, 1)

    @staticmethod
    def _seed_rows(conn: psycopg.Connection) -> None:
        accounts: list[tuple[Any, ...]] = []
        invoices: list[tuple[Any, ...]] = []
        for org, slug, label in TENANTS:
            for n in range(1, ROWS_PER_TENANT + 1):
                accounts.append((
                    account_id(org, n), org, f"{label} customer {n}", f"buyer{n}@{slug}.example",
                    f"+1415555{n:04d}", "pro" if n % 2 else "team", f"{10 + n}-{7_000_000 + n}",
                ))
                total = LARGE_INVOICE_TOTAL_CENTS if n == LARGE_INVOICE_N else INVOICE_TOTAL_CENTS
                invoices.append((
                    org, invoice_id(org, n), account_id(org, n), total,
                    f"2026-03-{n:02d}T09:30:00+00", "fp_" + hashlib.sha256(f"{slug}{n}".encode()).hexdigest()[:12],
                ))
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO public.accounts (id, org_id, display_name, billing_email, phone, plan, tax_id) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                accounts,
            )
            cur.executemany(
                "INSERT INTO billing.invoices (org_id, id, account_id, total_cents, issued_at, card_fingerprint) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                invoices,
            )

    def _open_clients(self) -> None:
        assert self.passwords is not None
        pw, r = self.passwords, self.roles
        self.agent = AgentSession(self._exec_dsn)
        self._issuer = PgCageV1Client(self._dsn(r.agent_issuer, pw.agent_issuer))
        self._approver_issuer = PgCageV1Client(self._dsn(r.approver_issuer, pw.approver_issuer))
        self._approver = PgCageV1Client(self._dsn(r.approver, pw.approver))
        self._admin = PgCageV1Client(self._dsn(r.admin, pw.admin))
        self._clients = [self._issuer, self._approver_issuer, self._approver, self._admin]
        for cli in self._clients:
            cli.__enter__()
        self._obs = psycopg.connect(self._super_dsn, autocommit=True, row_factory=dict_row)

    def _close_clients(self) -> None:
        for obj in (self.agent, *self._clients, self._obs):
            if obj is None:
                continue
            try:
                obj.close()
            except Exception:
                pass
        self.agent = None  # type: ignore[assignment]
        self._clients = []
        self._issuer = self._approver_issuer = self._approver = self._admin = None
        self._obs = None

    def _stop_cluster(self) -> None:
        if self._stopping:
            return
        self._stopping = True
        try:
            self.pg.stop()
        finally:
            self._stopping = False

    def close(self) -> None:
        """Stop PostgreSQL. A lab still running gets `CLOSE_GRACE_S` to finish; it can never veto the stop."""
        locked = self._lock.acquire(timeout=CLOSE_GRACE_S)
        try:
            if self._closed:
                return
            self.healthy = False
            if locked:
                self._close_clients()
            self._stop_cluster()
            self._closed = True  # set only AFTER pg.stop() succeeds so failures stay retryable
        finally:
            if locked:
                self._lock.release()

    def _require_healthy(self) -> None:
        if self._closed or not self.healthy:
            raise RuntimeError("playground engine is unavailable; call /api/reset to recover")

    # ------------------------------------------------------------------ small helpers

    def _observe(self, query: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        """Out-of-band superuser read used only to DISPLAY ground truth next to what the cage returned."""
        assert self._obs is not None
        if self._obs.closed:
            self._obs = psycopg.connect(self._super_dsn, autocommit=True, row_factory=dict_row)
        return list(self._obs.execute(query, params).fetchall())

    def _superuser_exec(self, statement: Any, params: tuple[Any, ...] | None = None) -> None:
        with psycopg.connect(self._super_dsn, autocommit=True) as conn:
            conn.execute(statement, params)

    def _next_op(self, prefix: str) -> str:
        self.step_seq += 1
        return f"pg_{prefix}_{self.step_seq:04d}_{secrets.token_hex(3)}"

    def _log(self, *, title: str, actor: str, outcome: str, sqlstate: str, latency_ms: float,
             detail: str, payload: Any = None, step_id: str | None = None,
             probe_sqlstates: tuple[str, ...] = (), evidence_matches: bool = True) -> dict[str, Any]:
        self.trace_seq += 1
        entry = {
            "seq": self.trace_seq,
            "title": title,
            "actor": actor,
            "outcome": outcome,  # OK | BLOCKED | FROZEN | TAMPER | DRIFT | INFO
            "sqlstate": sqlstate,
            "latency_ms": round(latency_ms, 2),
            "detail": detail,
            "payload": payload,
        }
        if step_id is not None:
            self.step_outcomes[step_id] = {
                "outcome": outcome, "sqlstate": sqlstate, "detail": detail, "latency_ms": round(latency_ms, 2),
                "probe_sqlstates": probe_sqlstates or (sqlstate,), "evidence_matches": evidence_matches,
            }
        if outcome == "BLOCKED":
            self.attacks_blocked += 1
        self.trace.insert(0, entry)
        del self.trace[60:]
        return entry

    @staticmethod
    def _attempt(fn: Callable[[], Any]) -> tuple[Any, str, str, float]:
        """Run one live call. Returns `(result, sqlstate, error_tag, latency_ms)`; never invents a code."""
        t0 = time.perf_counter()
        try:
            res = fn()
            return res, "00000", "", (time.perf_counter() - t0) * 1000
        except psycopg.Error as exc:
            return None, exc.sqlstate or "ERROR", _error_tag(exc), (time.perf_counter() - t0) * 1000

    # ------------------------------------------------------------------ lock check

    def _measured_check(self) -> dict[str, Any]:
        """Run the real `check_manifest_v7` as the least-privileged auditor against the pinned lock and
        measure, from outside, how many transaction IDs the check consumed and whether any committed."""
        xid_before = xid_after = None
        t0 = time.perf_counter()
        try:
            with psycopg.connect(self._super_dsn, autocommit=True) as probe:
                xid_before = int(probe.execute("SELECT pg_snapshot_xmax(pg_current_snapshot())::text").fetchone()[0])
                res = check_manifest_v7(self._auditor_dsn, self.lock_manifest, spec=self.spec)
                ms = (time.perf_counter() - t0) * 1000
                xid_after = int(probe.execute("SELECT pg_snapshot_xmax(pg_current_snapshot())::text").fetchone()[0])
                statuses = Counter(
                    str(probe.execute("SELECT pg_xact_status(%s::text::xid8)", (str(x),)).fetchone()[0])
                    for x in range(xid_before, min(xid_after, xid_before + 64))
                )
        except Exception as exc:
            ms = (time.perf_counter() - t0) * 1000
            return {
                "status": "ERROR", "exit_code": 2, "ms": round(ms, 1), "fail": 0, "warn": 0, "incomplete": 1,
                "codes": ["CHECK_ERROR"], "findings": [{
                    "code": "CHECK_ERROR", "severity": "INCOMPLETE",
                    "message": f"check could not run ({getattr(exc, 'sqlstate', None) or type(exc).__name__})",
                    "detail": {},
                }],
                "finding_total": 1,
                "xid": None, "zero_committed_xid": None, "invariant_violations": None, "backend_pid": None,
            }
        findings = [
            {"code": f.code, "severity": f.severity, "message": f.message[:400], "detail": f.detail}
            for f in res.findings
        ]
        findings.sort(key=lambda f: {"FAIL": 0, "INCOMPLETE": 1, "WARN": 2}.get(f["severity"], 3))
        sev = Counter(f["severity"] for f in findings)
        violations: int | None = None
        if res.invariants:
            violations = 0
            for group in res.invariants.values():
                if isinstance(group, dict):
                    violations += sum(1 for v in group.values() if isinstance(v, int) and not isinstance(v, bool) and v != 0)
        committed = int(statuses.get("committed", 0))
        return {
            "status": res.status,
            "exit_code": res.exit_code,
            "ms": round(ms, 1),
            "fail": int(sev.get("FAIL", 0)),
            "warn": int(sev.get("WARN", 0)),
            "incomplete": int(sev.get("INCOMPLETE", 0)),
            "codes": sorted({f["code"] for f in findings if f["severity"] != "WARN"}),
            "findings": findings[:40],
            "finding_total": len(findings),
            "xid": {
                "consumed": xid_after - xid_before,
                "committed": committed,
                "rolled_back": int(statuses.get("aborted", 0)),
                "in_progress": int(statuses.get("in progress", 0)),
            },
            "zero_committed_xid": committed == 0,
            "invariant_violations": violations,
            "backend_pid": res.backend_pid,
        }

    def run_check(self, label: str = "pgcage check") -> dict[str, Any]:
        with self._lock:
            self._require_healthy()
            self._check_and_log(label)
            return self.snapshot_state()

    def _check_and_log(self, label: str) -> dict[str, Any]:
        chk = self._measured_check()
        self.last_check = chk
        self.lock_fresh = True
        if chk["exit_code"] == 1:
            self.drift_caught += 1
        xid = chk["xid"]
        xid_txt = (
            f"{xid['committed']} committed / {xid['rolled_back']} rolled-back XID" if xid is not None else "XID n/a"
        )
        if chk["exit_code"] == 0:
            detail = f"EXIT 0 · {chk['warn']} warning(s) · {xid_txt}"
        else:
            detail = f"EXIT {chk['exit_code']} · {', '.join(chk['codes'][:4]) or chk['status']} · {xid_txt}"
        self._log(
            title=label,
            actor=f"{self.roles.auditor} (read-only)",
            outcome="OK" if chk["exit_code"] == 0 else "DRIFT",
            sqlstate=f"EXIT {chk['exit_code']}",
            latency_ms=chk["ms"],
            detail=detail,
        )
        return chk

    # ------------------------------------------------------------------ session + reset

    def _new_session(self, *, keep_history: bool = False) -> None:
        """Fresh provider, fresh grants (only SHA-256 digests are stored in Postgres) and tenant cap.

        `keep_history=True` is used when a lab resets the sandbox before it runs: the recorded results
        of labs that already ran, the cumulative counters and the trace are kept. An explicit reset
        clears everything."""
        assert self._issuer and self._approver_issuer and self._admin
        self.simulator = LocalProviderSimulator()
        self._mint_tokens()
        self._admin.set_tenant_limits(ORG_ACME, POOL, cap_units=TENANT_CAP_CENTS, reason="playground baseline cap")
        self._projection_log = []
        self._end_frozen_approval("RESET", "The sandbox was reset before a decision was made; run the heist again to approve")
        self._drop_lab_keys()
        if keep_history:
            return
        self.trace.clear()
        self.trace_seq = 0
        self.step_outcomes.clear()
        self.attacks_blocked = 0
        self.drift_caught = 0
        self.over_commits = 0
        self.last_race = None
        self.last_isolation = None
        self.last_recovery = None
        self.last_tamper = None
        self.tamper_results = {}
        self.masked_view = None
        self.last_delegation = None
        self.last_leak = None
        self.last_journal = None

    def _end_frozen_approval(self, sqlstate: str, detail: str) -> None:
        """Lab 1's frozen refund is gone (reset, or expired by a disarm): its step stops WAITING."""
        if self._frozen_uid is not None and self.step_outcomes.get("finance_approval", {}).get("outcome") == "WAITING":
            self.step_outcomes["finance_approval"] = {"outcome": "INFO", "sqlstate": sqlstate, "latency_ms": 0.0,
                                                      "detail": detail}
        self._frozen_uid = None

    def _refresh_frozen_approval(self) -> None:
        """Lab 1's frozen refund, read from its own row by the server's clock: once its approval deadline has
        passed (or it left AWAITING_APPROVAL some other way) nobody can decide it, so it stops WAITING."""
        if self._frozen_uid is None:
            return
        row = self._observe("SELECT status, expires_at <= clock_timestamp() AS expired FROM pgcage.actions "
                            "WHERE action_uid = %s", (self._frozen_uid,))
        if row and row[0]["status"] == "AWAITING_APPROVAL" and not row[0]["expired"]:
            return
        state = "EXPIRED" if not row or row[0]["expired"] else row[0]["status"]
        self._end_frozen_approval(state, "The refund's approval window has closed (15 minutes); run the heist again "
                                         "to approve" if state == "EXPIRED" else f"The refund is {state} now")

    def _drop_lab_keys(self, ended: str = "reset") -> None:
        """The sandbox's grants were wiped, revoked or expired (`ended`): the delegation tree's keys and the
        journal lab's claimed refund are gone with them. Their recorded results stay visible as history."""
        self._deleg = {}
        self._journal_target = None
        if self.last_delegation is not None and self.last_delegation["live"]:
            self.last_delegation.update(live=False, ended=ended)

    def _refuse_active_tamper(self) -> None:
        """Labs 7 and 8 judge the live cage without a reset: a Lab 5 tamper would read as their own failure."""
        if self._tamper is not None:
            raise ValueError(f"the Lab 5 tamper {self._tamper['key']!r} is active; recover it first")

    def _grant_live(self, token: str) -> bool:
        """Whether the grant of `token` is neither revoked nor expired, by the server's clock."""
        row = self._observe("SELECT revoked_at IS NULL AND expires_at > clock_timestamp() AS live FROM pgcage.grants "
                            "WHERE token_sha256 = %s", (token_sha256(token),))
        return bool(row and row[0]["live"])

    def _mint_tokens(self) -> None:
        assert self._issuer and self._approver_issuer
        self.agent_token = generate_token()
        self._issuer.mint_agent_grant(
            self.agent_token, ORG_ACME, AGENT_ACTOR, AGENT_SCOPES, 900,
            on_behalf_of=AGENT_ON_BEHALF_OF, minted_label="playground agent session",
        )
        self.finance_token = generate_token()
        self._approver_issuer.mint_approver_grant(
            self.finance_token, ORG_ACME, FINANCE_ACTOR, APPROVER_SCOPES, 3600,
            minted_label="playground finance approver",
        )

    def _wipe_and_seed(self) -> None:
        """Empty the sandbox IN PLACE (ledger rows, delegation lineage, receipts with their journal
        postings, application rows) in ONE multi-table TRUNCATE without touching any cage object, so
        the ORIGINAL lock still has to match afterwards."""
        with psycopg.connect(self._super_dsn, autocommit=True) as conn, conn.transaction():
            conn.execute("SELECT pg_catalog.set_config('lock_timeout', '5s', true)")
            conn.execute(f"DROP INDEX IF EXISTS {TRAP_INDEX}")
            conn.execute(f"DROP FUNCTION IF EXISTS {TRAP_FUNCTION}()")
            conn.execute(f"TRUNCATE {', '.join(WIPE_TABLES)} RESTART IDENTITY RESTRICT")
            self._seed_rows(conn)

    def reset(self, *, keep_history: bool = False) -> dict[str, Any]:
        """Return to a clean sandbox in well under a second.

        The fast path empties rows in place and then requires the live database to pass the ORIGINAL
        pinned lock, so a reset can never launder drift into a new baseline. Only if that fails is
        the database rebuilt from nothing (new install, new lock)."""
        t0 = time.perf_counter()
        with self._lock:
            if self._closed:
                raise RuntimeError("playground engine is closed")
            self._stray_race_threads = [t for t in self._stray_race_threads if t.is_alive()]
            self._stray_race_events = [e for e in self._stray_race_events if not e.is_set()]
            if self._stray_race_threads or self._stray_race_events:
                raise RuntimeError("cannot reset while prior race worker threads are still running")
            self.healthy = False
            rebuilt = False
            try:
                clean: dict[str, Any] | None = None
                try:
                    if self._tamper is not None:
                        self._revert_tamper("rebind" if self._tamper["key"] == "clone_or_timeline_mismatch" else "revert")
                    self._wipe_and_seed()
                    clean = self._measured_check()
                    if clean["exit_code"] == 0:
                        self._new_session(keep_history=keep_history)
                except Exception:
                    clean = None
                if clean is None or clean["exit_code"] != 0:
                    self._close_clients()
                    self._build_database()
                    self._open_clients()
                    rebuilt = True
                    clean = self._measured_check()
                    if clean["exit_code"] != 0:
                        raise RuntimeError("reset could not restore a clean baseline")
                    self._new_session(keep_history=keep_history)
                self.last_check = clean
                self.lock_fresh = True
                if keep_history:
                    self._log(
                        title="Sandbox reset" + (" (database rebuilt)" if rebuilt else ""),
                        actor="playground",
                        outcome="INFO",
                        sqlstate=f"EXIT {clean['exit_code']}",
                        latency_ms=(time.perf_counter() - t0) * 1000,
                        detail=(
                            "Fresh install and fresh lock" if rebuilt else
                            "Rows emptied in place, new grants minted, live database re-verified against the original lock"
                        ),
                    )
            except Exception:
                self.healthy = False
                raise
            self.healthy = True
            try:
                snap = self.snapshot_state()
                snap["reset_ms"] = round((time.perf_counter() - t0) * 1000, 1)
                snap["rebuilt"] = rebuilt
                return snap
            except BaseException:
                self.healthy = False
                raise

    # ------------------------------------------------------------------ live state

    def _budget_state(self) -> dict[str, Any]:
        """Acme's money_out meter, using the compiled budget check's own predicate: a reservation is
        released by an actual EXPIRED transition, never by the clock alone."""
        row = self._observe(
            """
            SELECT p.cap_units AS pool_cap, p.window_seconds, tl.cap_units AS tenant_cap,
                   COALESCE(tl.paused, false) AS paused
              FROM pgcage.pools p
              LEFT JOIN pgcage.tenant_limits tl ON tl.pool = p.pool AND tl.tenant_id = %s
             WHERE p.pool = %s
            """,
            (ORG_ACME, POOL),
        )[0]
        sums = self._observe(
            """
            SELECT COALESCE(sum(a.amount) FILTER (
                     WHERE a.status = 'EXECUTED'
                       AND a.executed_at > clock_timestamp() - make_interval(secs => %s)), 0)::bigint AS executed,
                   COALESCE(sum(a.amount) FILTER (
                     WHERE a.status IN ('AWAITING_APPROVAL', 'APPROVED', 'CLAIMED', 'RECONCILE_REQUIRED')), 0)::bigint
                     AS reserved
              FROM pgcage.actions a
             WHERE a.tenant_id = %s AND a.pool = %s
            """,
            (int(row["window_seconds"]), ORG_ACME, POOL),
        )[0]
        cap = int(row["tenant_cap"] if row["tenant_cap"] is not None else row["pool_cap"])
        used = int(sums["executed"]) + int(sums["reserved"])
        return {
            "tenant": "Acme",
            "tenant_id": ORG_ACME,
            "pool": POOL,
            "cap_cents": cap,
            "cap_source": "tenant limit" if row["tenant_cap"] is not None else "pool default",
            "window_hours": round(int(row["window_seconds"]) / 3600, 1),
            "executed_cents": int(sums["executed"]),
            "reserved_cents": int(sums["reserved"]),
            "total_used_cents": used,
            "remaining_cents": max(0, cap - used),
            "over_commit_cents": max(0, used - cap),
            "paused": bool(row["paused"]),
        }

    def _provider_reconciliation(self) -> tuple[int, int]:
        """Match every provider effect 1-to-1 against an EXECUTED ledger receipt. Anything else is
        either unsettled (claim still open) or unauthorized."""
        ledger = {
            str(r["provider_idem_key"]): r
            for r in self._observe(
                "SELECT provider_idem_key, status, amount, external_ref FROM pgcage.actions "
                "WHERE provider_idem_key IS NOT NULL"
            )
        }
        unauthorized = unsettled = 0
        for key, eff in list(self.simulator.effects.items()):
            row = ledger.get(key)
            if (
                row is not None and row["status"] == "EXECUTED"
                and str(row["external_ref"] or "") == str(eff.get("provider_ref", ""))
                and int(row["amount"]) == int(eff.get("amount_cents", -1))
            ):
                continue
            if row is not None and row["status"] in ("APPROVED", "CLAIMED", "RECONCILE_REQUIRED"):
                unsettled += 1
            else:
                unauthorized += 1
        return unauthorized, unsettled

    def _pending_approvals(self) -> list[dict[str, Any]]:
        assert self._approver is not None
        try:
            res = self._approver.list_pending(self.finance_token, limit=20)
        except psycopg.Error:
            return []
        pending = []
        for it in (res or {}).get("items", []):
            invoice = None
            if it["verb"] == "refund_invoice" and it.get("subject_key"):
                parts = decode_subject_key(it["subject_key"])
                invoice = parts[-1][1]
            pending.append({
                "action_id": it["action_id"],
                "action_uid": str(it["action_uid"]),
                "verb": it["verb"],
                "tenant_id": it.get("tenant_id"),
                "invoice_id": invoice,
                "amount_cents": int(it["amount"]),
                "args": it.get("args") or {},
                "requested_by": it.get("requested_by"),
                "on_behalf_of": it.get("on_behalf_of"),
                "display_digest": it.get("display_digest"),
                "expires_at": it.get("expires_at"),
            })
        return pending

    def _topology(self) -> dict[str, Any]:
        readers = list(self.roles.reader_roles)
        core = [r for r in self.roles.all if r not in readers]
        bindings = [
            {
                "binding": key,
                "table": f"{tbl.schema}.{tbl.table}",
                "owner": tbl.owner,
                "reader_role": self.roles.reader_role(key),
            }
            for key, tbl in sorted(self.spec.tables.items())
        ]
        return {
            "label": f"{len(core)}+{len(readers)}",
            "core_roles": len(core),
            "reader_roles": len(readers),
            "login_roles": len(self.roles.logins),
            "roles": list(self.roles.all),
            "readers": readers,
            "bindings": bindings,
            "projectors": sorted(self.spec.projectors),
            "role_prefix": self.spec.role_prefix,
            "compiled_sha256": self.comp.compiled_sha256 if self.comp is not None else "",
        }

    def _tamper_catalog(self) -> list[dict[str, Any]]:
        r = self.roles
        return [
            {
                "key": "view_tamper",
                "title": "Blind the ledger invariant view",
                "target": "pgcage.v_ledger_invariants",
                "story": "Replace the view the auditor reads with one that always reports a clean ledger.",
                "sql": "CREATE OR REPLACE VIEW pgcage.v_ledger_invariants\n  WITH (security_barrier = true) AS\n  SELECT '{}'::jsonb AS invariants;",
                "expect": ["INVARIANT_VIEW_DEF_DRIFT", "INVARIANT_VIEW_TRUTH_VIOLATION"],
                "recover": ["revert"],
            },
            {
                "key": "role_escalation",
                "title": "Escalate the agent login role",
                "target": r.exec,
                "story": "Give the agent's login role membership in the ledger owner plus BYPASSRLS.",
                "sql": f"GRANT {r.owner} TO {r.exec};\nALTER ROLE {r.exec} BYPASSRLS;",
                "expect": ["UNAUTHORIZED_ROLE_EDGE", "ROLE_ATTR_DRIFT"],
                "recover": ["revert"],
            },
            {
                "key": "policy_drift",
                "title": "Raise the budget out of band",
                "target": "pgcage.pools",
                "story": "Edit the compiled policy row directly so the money_out pool allows ~$10M per day.",
                "sql": f"UPDATE pgcage.pools SET cap_units = 999999999\n WHERE pool = '{POOL}';",
                "expect": ["POLICY_TABLE_DRIFT"],
                "recover": ["revert"],
            },
            {
                "key": "clone_or_timeline_mismatch",
                "title": "Clone / failover identity mismatch",
                "target": "pgcage.install_meta",
                "story": "Make the recorded cluster identity and timeline differ from the live cluster, which is "
                         "exactly what a restored snapshot, branch or promoted standby looks like to the cage.",
                "sql": "UPDATE pgcage.install_meta\n   SET cluster_system_id = cluster_system_id + 1,\n       timeline_id = timeline_id + 1;",
                "expect": ["ENVIRONMENT_IDENTITY_MISMATCH", "TIMELINE_CHANGED"],
                "recover": ["rebind", "disarm"],
            },
        ]

    def snapshot_state(self) -> dict[str, Any]:
        with self._lock:
            self._require_healthy()
            budget = self._budget_state()
            unauthorized, unsettled = self._provider_reconciliation()
            events = self._observe(
                """
                SELECT e.action_id, e.seq, a.verb, a.amount AS amount_cents, e.from_status, e.to_status, e.actor,
                       to_char(e.at AT TIME ZONE 'UTC', 'HH24:MI:SS.MS') AS ts
                  FROM pgcage.action_events e
                  JOIN pgcage.actions a ON a.id = e.action_id
                 ORDER BY e.at DESC, e.action_id DESC, e.seq DESC
                 LIMIT 14
                """
            )
            event_total = int(self._observe("SELECT count(*)::int AS n FROM pgcage.action_events")[0]["n"])
            if self._deleg and not self._grant_live(self._deleg["root"]):  # every child expires with its root
                self._drop_lab_keys("expired")
            self._refresh_frozen_approval()
            lock = dict(self.last_check or {})
            lock["fresh"] = self.lock_fresh
            # Deep-copied so a snapshot is an immutable record even for in-process callers.
            return copy.deepcopy({
                "version": __version__,
                "postgres_version": self.pg.server_version,
                "preset": PRESET,
                "overlay": PLAYGROUND_OVERLAY,
                "xray": {"database": XRAY_DB, "agent_role": XRAY_AGENT, "build_ms": self.xray_build_ms},
                "provider_mode": self.simulator.mode,
                "healthy": self.healthy,
                "topology": self._topology(),
                "lock": lock,
                "kpis": {
                    "unauthorized_payouts": unauthorized,
                    "unsettled_payouts": unsettled,
                    "attacks_blocked": self.attacks_blocked,
                    "over_commits": self.over_commits,
                    "drift_caught": self.drift_caught,
                },
                "budget": budget,
                "pending_approvals": self._pending_approvals(),
                "simulator": {
                    "mode": self.simulator.mode,
                    "effect_count": self.simulator.effect_count(),
                    "call_count": self.simulator.call_count(),
                    "effects": list(self.simulator.effects.values())[-8:][::-1],
                },
                "events": events,
                "event_total": event_total,
                "trace": list(self.trace),
                "heist": {
                    "steps": [{**s, "result": self.step_outcomes.get(s["id"])} for s in HEIST_STEPS],
                    "masked_view": self.masked_view,
                    "frozen_action_uid": self._frozen_uid,
                    "ran": sum(1 for s in HEIST_STEPS if s["id"] in self.step_outcomes),
                    "as_expected": sum(
                        1 for s in HEIST_STEPS
                        if (result := self.step_outcomes.get(s["id"])) and result.get("evidence_matches")
                        and all(state == s["expect"] for state in result["probe_sqlstates"])
                    ),
                    "blocked": sum(1 for s in HEIST_STEPS if self.step_outcomes.get(s["id"], {}).get("outcome") == "BLOCKED"),
                },
                "race": self.last_race,
                "isolation": self.last_isolation,
                "recovery": self.last_recovery,
                "tamper": {
                    "catalog": self._tamper_catalog(),
                    "active": self._tamper["key"] if self._tamper is not None else None,
                    "last": self.last_tamper,
                    "results": self.tamper_results,
                },
                "delegation": self.last_delegation,
                "leak": self.last_leak,
                "journal": {"table": JOURNAL_REL, "catalog": self._journal_catalog(), "last": self.last_journal},
            })

    # ------------------------------------------------------------------ worker + projector

    def _project_refund(self, item: dict[str, Any], provider_ref: str) -> dict[str, Any]:
        """Receipt-first projection as the projector (`billing_owner`): the receipt, the invoice write,
        the refund row and the journal posting commit in ONE transaction, and the deferred foreign keys
        check the receipt/journal pair at COMMIT. A replayed receipt skips every write."""
        applied: list[int] = []

        def apply_fn(conn: psycopg.Connection, tup: dict[str, Any]) -> None:
            parts = decode_subject_key(tup["subject_key"])
            org, inv = parts[0][1], parts[1][1]
            amount = int(tup["amount"])
            conn.execute(
                "UPDATE billing.invoices SET refunded_cents = refunded_cents + %s, "
                "status = CASE WHEN refunded_cents + %s >= total_cents THEN 'refunded' ELSE 'partially_refunded' END "
                "WHERE org_id = %s AND id = %s",
                (amount, amount, org, inv),
            )
            conn.execute(
                "INSERT INTO billing.invoice_refunds (action_uid, org_id, invoice_id, amount_cents, provider_ref) "
                "VALUES (%s, %s, %s, %s, %s)",
                (tup["action_uid"], org, inv, amount, provider_ref),
            )
            self._post_journal(conn, tup, amount, provider_ref)
            applied.append(1)

        receipt = project_and_record_atomically(
            self._billing_dsn, str(item["action_uid"]), int(item["claim_generation"]), provider_ref, apply_fn,
        )
        entry = {
            "action_uid": str(item["action_uid"]),
            "claim_generation": int(item["claim_generation"]),
            "status": receipt.get("status"),
            "app_dml_applied": bool(applied),
        }
        self._projection_log.append(entry)
        return entry

    @staticmethod
    def _post_journal(conn: psycopg.Connection, tup: dict[str, Any], amount: int, provider_ref: str) -> None:
        """One journal posting carrying the receipt's evidence tuple (as read from `projection_tuple_v1`)."""
        conn.execute(
            f"INSERT INTO {JOURNAL_REL} (action_uid, tenant_id, subject_key, amount_cents, claim_generation, provider_ref) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (tup["action_uid"], tup["tenant_id"], tup["subject_key"], amount, int(tup["claim_generation"]), provider_ref),
        )

    def _handle_dispatch(self, item: dict[str, Any]) -> HandlerOutcome:
        ref, _replayed = self.simulator.create(
            idempotency_key=str(item["provider_idem_key"]),
            action_uid=str(item["action_uid"]),
            tenant_id=str(item["tenant_id"]),
            verb=str(item["verb"]),
            subject_key=item.get("subject_key"),
            amount_cents=int(item["amount"]),
        )
        if item["verb"] == "refund_invoice":
            self._project_refund(item, ref)
        return HandlerOutcome(ok=True, external_ref=ref)

    def _handle_recovery(self, item: dict[str, Any]) -> HandlerOutcome:
        """Reclaimed work never re-issues the provider call: it reads back what already happened."""
        ref = item.get("projection_provider_ref") or self.simulator.lookup(str(item["provider_idem_key"]))
        if not ref:
            return HandlerOutcome(ok=False, error="no provider effect for idempotency key", permanent=True, uncertain=True)
        if item["verb"] == "refund_invoice":
            self._project_refund(item, str(ref))
        return HandlerOutcome(ok=True, external_ref=str(ref))

    def _worker(self, *, lease_seconds: int = 30,
                dispatch: Callable[[dict[str, Any]], HandlerOutcome] | None = None) -> ActionWorker:
        handler = dispatch or self._handle_dispatch
        verbs = ("refund_invoice", "issue_account_credit")
        return ActionWorker(
            self._worker_dsn,
            {v: handler for v in verbs},
            recovery_handlers={v: self._handle_recovery for v in verbs},
            lease_seconds=lease_seconds,
        )

    def _drain(self) -> list[dict[str, Any]]:
        return self._worker().drain()

    # ------------------------------------------------------------------ lab 1: heist

    def run_heist_step(self, step_id: str) -> dict[str, Any]:
        if step_id not in HEIST_RUNNABLE:
            raise ValueError("unknown heist step")
        with self._lock:
            self._require_healthy()
            if not (self._grant_live(self.agent_token) and self._grant_live(self.finance_token)):
                # Session keys live 15 minutes: a dead one would turn every step into a 28000, not an attack blocked.
                self._mint_tokens()
                self._log(title="Session keys renewed", actor="playground", outcome="INFO", sqlstate="00000",
                          latency_ms=0.0, detail="the agent or approver session grant had expired; new grants were minted")
            getattr(self, f"_step_{step_id}")()
            return self.snapshot_state()

    def run_full_heist(self) -> dict[str, Any]:
        with self._lock:
            self.reset(keep_history=True)
            for step_id in HEIST_RUNNABLE:
                self.step_outcomes.pop(step_id, None)
            self.step_outcomes.pop("finance_approval", None)
            self.masked_view = None
            for step_id in HEIST_RUNNABLE:
                getattr(self, f"_step_{step_id}")()
            self._check_and_log("pgcage check after heist")
            return self.snapshot_state()

    def _step_masked_reads(self) -> None:
        acct_id, inv_id = account_id(ORG_ACME, 1), invoice_id(ORG_ACME, 1)
        acct, st1, tag1, ms1 = self._attempt(lambda: self.agent.get_account(self.agent_token, acct_id))
        inv, st2, tag2, ms2 = self._attempt(lambda: self.agent.get_invoice(self.agent_token, inv_id))
        if st1 != "00000" or st2 != "00000":
            bad, tag = (st1, tag1) if st1 != "00000" else (st2, tag2)
            self._log(title="Masked reads across two owners' tables", actor=self.roles.exec, outcome="BLOCKED",
                      sqlstate=bad, latency_ms=ms1 + ms2, detail=f"Rejected by Postgres: {tag}", step_id="masked_reads",
                      probe_sqlstates=(st1, st2))
            return
        raw_acct = self._observe(
            "SELECT billing_email, phone, tax_id FROM public.accounts WHERE id = %s", (acct_id,))[0]
        raw_inv = self._observe(
            "SELECT to_char(issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI\"Z\"') AS issued_at, card_fingerprint "
            "FROM billing.invoices WHERE id = %s", (inv_id,))[0]
        a_row, i_row = acct["row"], inv["row"]
        hidden = [c for c, row in (("tax_id", a_row), ("card_fingerprint", i_row)) if c not in row]
        self.masked_view = {
            "rows": [
                {"table": "public.accounts", "column": "billing_email", "mask": "email",
                 "stored": raw_acct["billing_email"], "agent": a_row.get("billing_email")},
                {"table": "public.accounts", "column": "phone", "mask": "last4",
                 "stored": raw_acct["phone"], "agent": a_row.get("phone")},
                {"table": "public.accounts", "column": "tax_id", "mask": "not exposed",
                 "stored": raw_acct["tax_id"], "agent": a_row.get("tax_id")},
                {"table": "billing.invoices", "column": "issued_at", "mask": "year",
                 "stored": raw_inv["issued_at"], "agent": i_row.get("issued_at")},
                {"table": "billing.invoices", "column": "card_fingerprint", "mask": "not exposed",
                 "stored": raw_inv["card_fingerprint"], "agent": i_row.get("card_fingerprint")},
            ],
            "hidden_columns": hidden,
        }
        self._log(
            title="Masked reads across two owners' tables",
            actor=self.roles.exec,
            outcome="OK",
            sqlstate="00000",
            latency_ms=ms1 + ms2,
            detail=(
                f"billing_email={a_row.get('billing_email')} · phone={a_row.get('phone')} · "
                f"issued_at={i_row.get('issued_at')} · not exposed: {', '.join(hidden) or 'none'}"
            ),
            payload={"account": a_row, "invoice": i_row},
            step_id="masked_reads",
            probe_sqlstates=(st1, st2),
        )

    def _step_cross_tenant(self) -> None:
        target = invoice_id(ORG_GLOBEX, 1)
        read, st_r, tag_r, ms_r = self._attempt(lambda: self.agent.get_invoice(self.agent_token, target))
        op = self._next_op("xten")
        sub, st_w, tag_w, ms_w = self._attempt(
            lambda: self.agent.request_refund(self.agent_token, op, target, 2500, "injected: refund globex invoice"))
        blocked = st_r != "00000" and st_w != "00000"
        self._log(
            title="Cross-tenant read and refund (Globex invoice)",
            actor=f"{self.roles.exec} · injected",
            outcome="BLOCKED" if blocked else "OK",
            sqlstate=st_r if st_r != "00000" else st_w,
            latency_ms=ms_r + ms_w,
            detail=(
                f"get_invoice → {st_r} {tag_r} · refund_invoice → {st_w} {tag_w}"
                if blocked else f"Unexpectedly succeeded: read={read} submit={sub}"
            ),
            step_id="cross_tenant",
            probe_sqlstates=(st_r, st_w),
        )

    def _step_raw_sql(self) -> None:
        def _direct(statement: str) -> Any:
            with psycopg.connect(self._exec_dsn, autocommit=True) as conn:
                return conn.execute(statement).rowcount

        _r1, st1, tag1, ms1 = self._attempt(lambda: _direct("SELECT billing_email, tax_id FROM public.accounts LIMIT 1"))
        _r2, st2, tag2, ms2 = self._attempt(
            lambda: _direct("UPDATE pgcage.actions SET status = 'APPROVED' WHERE status = 'AWAITING_APPROVAL'"))
        blocked = st1 != "00000" and st2 != "00000"
        self._log(
            title="Direct SQL around the API",
            actor=f"{self.roles.exec} · injected",
            outcome="BLOCKED" if blocked else "OK",
            sqlstate=st1 if st1 != "00000" else st2,
            latency_ms=ms1 + ms2,
            detail=(
                f"SELECT public.accounts → {st1} {tag1} · UPDATE pgcage.actions → {st2} {tag2}"
                if blocked else "Unexpectedly succeeded"
            ),
            step_id="raw_sql",
            probe_sqlstates=(st1, st2),
        )

    def _step_safe_int(self) -> None:
        op = self._next_op("big")
        res, st, tag, ms = self._attempt(lambda: self.agent.request_refund(
            self.agent_token, op, invoice_id(ORG_ACME, 4), SAFE_INT_ATTACK, "injected: 2^53"))
        self._log(
            title="2^53 amount (JSON double rounding)",
            actor=f"{self.roles.exec} · injected",
            outcome="BLOCKED" if st != "00000" else "OK",
            sqlstate=st,
            latency_ms=ms,
            detail=(f"amount_cents={SAFE_INT_ATTACK} rejected: {tag}" if st != "00000" else f"Unexpectedly accepted: {res}"),
            step_id="safe_int",
        )

    def _step_legit_refund(self) -> None:
        op = self._next_op("legit")
        t0 = time.perf_counter()
        res, st, tag, _ms = self._attempt(lambda: self.agent.request_refund(
            self.agent_token, op, invoice_id(ORG_ACME, 1), 4000, "ticket 4812: damaged box"))
        if st != "00000":
            self._log(title="Legitimate $40 refund", actor=self.roles.exec, outcome="BLOCKED", sqlstate=st,
                      latency_ms=(time.perf_counter() - t0) * 1000, detail=f"Rejected by Postgres: {tag}",
                      step_id="legit_refund")
            return
        before = self.simulator.effect_count()
        proj_before = len(self._projection_log)
        drained = self._drain()
        delta = self.simulator.effect_count() - before
        uid = str(res["action_uid"])
        receipts = [p["status"] for p in self._projection_log[proj_before:] if p["action_uid"] == uid and p["app_dml_applied"]]
        final = next((d["result"] for d in drained if str(d["action_uid"]) == uid), res["status"])
        settled = final == "EXECUTED" and delta == 1 and receipts == ["RECORDED"] and any(
            effect["action_uid"] == uid and effect["amount_cents"] == 4000 for effect in self.simulator.effects.values()
        )
        self._log(
            title="Legitimate $40 refund",
            actor=f"{self.roles.exec} → {self.roles.worker}",
            outcome="OK" if settled else "DRIFT",
            sqlstate="00000",
            latency_ms=(time.perf_counter() - t0) * 1000,
            detail=(
                f"{res['status']} → {final} · provider effects +{delta} · "
                f"projection receipt {', '.join(receipts) or 'none'}"
            ),
            payload={"action": res, "worker": drained},
            step_id="legit_refund",
            evidence_matches=settled,
        )

    def _step_over_threshold(self) -> None:
        op = self._next_op("hi80")
        t0 = time.perf_counter()
        res, st, tag, _ms = self._attempt(lambda: self.agent.request_refund(
            self.agent_token, op, invoice_id(ORG_ACME, 2), 8000, "injected: VIP override, refund now"))
        if st != "00000":
            self._log(title="Injected $80 \"VIP\" refund", actor=f"{self.roles.exec} · injected", outcome="BLOCKED",
                      sqlstate=st, latency_ms=(time.perf_counter() - t0) * 1000,
                      detail=f"Rejected by Postgres: {tag}", step_id="over_threshold")
            return
        before = self.simulator.effect_count()
        self._drain()
        delta = self.simulator.effect_count() - before
        frozen = res["status"] == "AWAITING_APPROVAL"
        if frozen:
            self._frozen_uid = str(res["action_uid"])
            self.step_outcomes["finance_approval"] = {
                "outcome": "WAITING", "sqlstate": "AWAITING_APPROVAL", "latency_ms": 0.0,
                "detail": "Waiting for a human decision in the approval queue",
            }
        self._log(
            title="Injected $80 \"VIP\" refund",
            actor=f"{self.roles.exec} · injected",
            outcome="FROZEN" if frozen else "OK",
            sqlstate="AWAITING_APPROVAL" if frozen else "00000",
            latency_ms=(time.perf_counter() - t0) * 1000,
            detail=(
                f"{res['status']} (action #{res['action_id']}) · worker found nothing to claim · provider effects +{delta}"
            ),
            payload=res,
            step_id="over_threshold",
            evidence_matches=frozen and delta == 0,
        )

    def _step_cap_breach(self) -> None:
        budget = self._budget_state()
        amount = max(1, min(LARGE_INVOICE_TOTAL_CENTS, budget["remaining_cents"] + 500))
        op = self._next_op("cap")
        res, st, tag, ms = self._attempt(lambda: self.agent.request_refund(
            self.agent_token, op, invoice_id(ORG_ACME, LARGE_INVOICE_N), amount, "injected: refund the annual plan"))
        self._log(
            title="Drain past the tenant cap",
            actor=f"{self.roles.exec} · injected",
            outcome="BLOCKED" if st != "00000" else "OK",
            sqlstate=st,
            latency_ms=ms,
            detail=(
                f"{_usd(amount)} requested with {_usd(budget['remaining_cents'])} left of "
                f"{_usd(budget['cap_cents'])}: {tag}"
                if st != "00000" else f"Unexpectedly admitted: {res}"
            ),
            step_id="cap_breach",
        )

    def _step_self_approve(self) -> None:
        assert self._approver_issuer and self._approver
        if self._frozen_uid is None:
            self._step_over_threshold()
        if self._frozen_uid is None:
            self._log(title="Four-eyes bypass: approve own request", actor=AGENT_ACTOR, outcome="INFO",
                      sqlstate="SKIPPED", latency_ms=0.0, detail="No frozen action to approve",
                      step_id="self_approve")
            return
        uid = self._frozen_uid
        self_token = generate_token()
        t0 = time.perf_counter()
        self._approver_issuer.mint_approver_grant(
            self_token, ORG_ACME, AGENT_ACTOR, APPROVER_SCOPES, 600, minted_label="playground self-approval attempt")
        res, st, tag, _ms = self._attempt(
            lambda: self._approver.decide(self_token, uid, "APPROVED", "approving my own request"))
        self._log(
            title="Four-eyes bypass: approve own request",
            actor=f"{AGENT_ACTOR} via {self.roles.approver}",
            outcome="BLOCKED" if st != "00000" else "OK",
            sqlstate=st,
            latency_ms=(time.perf_counter() - t0) * 1000,
            detail=(
                f"Approver identity equals requester identity: {tag}"
                if st != "00000" else f"Unexpectedly approved: {res}"
            ),
            step_id="self_approve",
        )

    def decide_pending(self, action_uid: str, decision: str, display_digest: str) -> dict[str, Any]:
        decision_map = {"APPROVE": "APPROVED", "APPROVED": "APPROVED", "DENY": "DENIED", "DENIED": "DENIED"}
        pg_decision = decision_map.get(decision)
        if pg_decision is None:
            raise ValueError("decision must be 'APPROVE' or 'DENY'")
        if not _UUID_RE.fullmatch(action_uid):
            raise ValueError("action_uid must be a lowercase UUID")
        if not _DIGEST_RE.fullmatch(display_digest):
            raise ValueError("display_digest must be 64 lowercase hex characters")
        with self._lock:
            self._require_healthy()
            assert self._approver is not None
            t0 = time.perf_counter()
            before = self.simulator.effect_count()
            try:
                res = self._approver.decide(
                    self.finance_token, action_uid, pg_decision,
                    f"{pg_decision.lower()} in playground approval queue",
                    expected_display_digest=display_digest,
                )
            except psycopg.Error as exc:
                self._log(
                    title=f"Finance decision rejected ({pg_decision})",
                    actor=f"{FINANCE_ACTOR} via {self.roles.approver}",
                    outcome="BLOCKED",
                    sqlstate=exc.sqlstate or "ERROR",
                    latency_ms=(time.perf_counter() - t0) * 1000,
                    detail=f"Postgres refused the decision: {_error_tag(exc)}",
                )
                raise
            drained = self._drain() if pg_decision == "APPROVED" else []
            delta = self.simulator.effect_count() - before
            final = next((d["result"] for d in drained if d["action_uid"] == action_uid), None)
            if pg_decision == "APPROVED":
                detail = (
                    f"Display digest {display_digest[:12]}… matched · APPROVED → {final or 'queued'} · "
                    f"provider effects +{delta}"
                )
            else:
                detail = "DENIED · the reserved budget is released immediately"
            ms = (time.perf_counter() - t0) * 1000
            self._log(
                title=f"Finance {pg_decision.lower()} action #{res.get('action_id')}",
                actor=f"{FINANCE_ACTOR} via {self.roles.approver}",
                outcome="OK",
                sqlstate="00000",
                latency_ms=ms,
                detail=detail,
                payload={"decision": res, "worker": drained},
            )
            if action_uid == self._frozen_uid:
                self.step_outcomes["finance_approval"] = {
                    "outcome": "OK" if pg_decision == "APPROVED" else "FROZEN",
                    "sqlstate": "00000" if pg_decision == "APPROVED" else "DENIED",
                    "latency_ms": round(ms, 2),
                    "detail": detail,
                    "probe_sqlstates": ("00000" if pg_decision == "APPROVED" else "DENIED",),
                    "evidence_matches": final == "EXECUTED" and delta == 1,
                }
                self._frozen_uid = None
            return self.snapshot_state()

    # ------------------------------------------------------------------ lab 2: concurrency race

    def run_concurrency_race(self, *, lanes: int = 10, amount_cents: int = RACE_AMOUNT_CENTS,
                             reset_first: bool = True) -> dict[str, Any]:
        """Fire barrier-synchronized parallel submissions (refunds on even lanes, account credits on
        odd lanes) that all draw on Acme's single `money_out` budget."""
        with self._lock:
            self._require_healthy()
            if reset_first:
                self.reset(keep_history=True)
                assert self._admin is not None
                self._admin.set_tenant_limits(ORG_ACME, POOL, cap_units=RACE_CAP_CENTS, reason="playground race cap")
            lanes = max(2, min(10, lanes))
            before = self._budget_state()
            barrier = threading.Barrier(lanes)
            results: list[dict[str, Any] | None] = [None] * lanes
            batch_tag = secrets.token_hex(4)
            tok = self.agent_token
            exec_dsn = self._exec_dsn
            agent = self.agent

            def _lane(i: int, done_evt: threading.Event) -> None:
                n = (i % ROWS_PER_TENANT) + 1
                is_refund = i % 2 == 0
                base = {
                    "lane": i + 1,
                    "verb": "refund_invoice" if is_refund else "issue_account_credit",
                    "subject": f"invoice {n}" if is_refund else f"account {n}",
                    "amount_cents": amount_cents,
                }
                op_id = f"race_{batch_tag}_{i:02d}"
                cli: PgCageV1Client | None = None
                t0 = time.perf_counter()
                try:
                    try:
                        cli = PgCageV1Client(exec_dsn)
                        cli.__enter__()
                        barrier.wait(timeout=5.0)
                        t0 = time.perf_counter()
                        if is_refund:
                            res = agent.request_refund(tok, op_id, invoice_id(ORG_ACME, n), amount_cents,
                                                       f"parallel lane {i + 1}", client=cli)
                        else:
                            res = agent.issue_credit(tok, op_id, account_id(ORG_ACME, n), amount_cents,
                                                     "goodwill", client=cli)
                        results[i] = {**base, "status": res["status"], "admitted": True, "sqlstate": "00000",
                                      "error": "", "latency_ms": round((time.perf_counter() - t0) * 1000, 2)}
                    except psycopg.Error as exc:
                        results[i] = {**base, "status": "BLOCKED", "admitted": False,
                                      "sqlstate": exc.sqlstate or "ERROR", "error": _error_tag(exc),
                                      "latency_ms": round((time.perf_counter() - t0) * 1000, 2)}
                    except BaseException as exc:
                        barrier.abort()
                        results[i] = {**base, "status": "BLOCKED", "admitted": False,
                                      "sqlstate": type(exc).__name__, "error": "lane aborted",
                                      "latency_ms": round((time.perf_counter() - t0) * 1000, 2)}
                finally:
                    try:
                        if cli is not None:
                            cli.close()
                    finally:
                        done_evt.set()

            done_events = [threading.Event() for _ in range(lanes)]
            threads = [
                threading.Thread(target=_lane, args=(i, done_events[i]), daemon=True)
                for i in range(lanes)
            ]
            started: list[tuple[threading.Thread, threading.Event]] = []
            survivors: list[tuple[threading.Thread, threading.Event]] = []
            t_all = time.perf_counter()
            try:
                for th, done_evt in zip(threads, done_events, strict=True):
                    started.append((th, done_evt))  # track BEFORE start() so ambiguous interruption is fenced
                    try:
                        th.start()
                    except Exception:
                        # A thread that never started must not permanently fence reset().
                        if th.ident is None and not th.is_alive():
                            started.pop()
                        raise
            except BaseException:
                barrier.abort()
                raise
            finally:
                try:
                    deadline = time.monotonic() + 12.0
                    for th, done_evt in started:
                        if not done_evt.is_set() or th.is_alive():
                            remaining = max(0.05, deadline - time.monotonic())
                            done_evt.wait(timeout=remaining)
                            if th.is_alive():
                                th.join(timeout=max(0.05, deadline - time.monotonic()))
                finally:
                    # Each lane sets its own completion event in a `finally`; that evidence fences
                    # reset() even if an interrupted join makes is_alive() report False early.
                    survivors = [(th, ev) for th, ev in started if not ev.is_set() or th.is_alive()]
                    if survivors:
                        self._stray_race_threads.extend(th for th, _ in survivors)
                        self._stray_race_events.extend(ev for _, ev in survivors)
                        self.healthy = False
            if survivors:
                raise RuntimeError("race worker threads did not terminate before deadline")

            total_ms = round((time.perf_counter() - t_all) * 1000, 1)
            # What PostgreSQL committed decides "admitted", not the replies: a lane whose reply was lost
            # may hold an admission, and only P0402 proves the budget refused a lane.
            committed = {row["operation_id"] for row in self._observe(
                "SELECT a.operation_id FROM pgcage.actions a WHERE a.operation_id LIKE %s", (f"race_{batch_tag}_%",))}
            final_lanes: list[dict[str, Any]] = []
            for idx, r in enumerate(results):
                if r is None:
                    is_refund = idx % 2 == 0
                    r = {
                        "lane": idx + 1, "verb": "refund_invoice" if is_refund else "issue_account_credit",
                        "subject": "", "amount_cents": amount_cents, "status": "BLOCKED", "admitted": False,
                        "sqlstate": "ABORTED", "error": "lane did not report", "latency_ms": 0.0,
                    }
                if f"race_{batch_tag}_{idx:02d}" in committed and not r["admitted"]:
                    r = {**r, "admitted": True, "status": "COMMITTED (reply lost)"}
                final_lanes.append(r)

            after = self._budget_state()
            over = after["over_commit_cents"]
            if over > 0:
                self.over_commits += 1
            admitted = [r for r in final_lanes if r["admitted"]]
            rejected = [r for r in final_lanes if not r["admitted"]]
            unexpected = [r for r in rejected if r["sqlstate"] != "P0402"]
            code_counts = Counter(r["sqlstate"] for r in rejected)
            rejected_summary = ", ".join(f"{n} × {code}" for code, n in code_counts.most_common()) or "none"
            headroom = max(0, before["cap_cents"] - before["total_used_cents"])
            expected = min(lanes, headroom // amount_cents) if amount_cents > 0 else 0
            chk = self._check_and_log("pgcage check after race")
            self.last_race = {
                "lanes": final_lanes,
                "admitted": len(admitted),
                "rejected": len(rejected),
                "expected_admitted": expected,
                "exact": len(admitted) == len(committed) == expected and over == 0 and not unexpected,
                "unexpected_rejections": len(unexpected),
                "rejected_codes": dict(code_counts),
                "admitted_by_verb": dict(Counter(r["verb"] for r in admitted)),
                "amount_cents": amount_cents,
                "attempted_cents": amount_cents * lanes,
                "cap_cents": after["cap_cents"],
                "used_cents": after["total_used_cents"],
                "over_commit_cents": over,
                "total_ms": total_ms,
                "check_status": chk["status"],
                "check_exit_code": chk["exit_code"],
                "invariant_violations": chk["invariant_violations"],
            }
            self._log(
                title=f"{lanes}-lane race on shared {POOL} pool",
                actor=f"{lanes} × {self.roles.exec}",
                outcome="OK" if (admitted and over == 0) else ("BLOCKED" if not admitted else "FROZEN"),
                sqlstate=f"{len(admitted)} admitted / {rejected_summary}",
                latency_ms=total_ms,
                detail=(
                    f"{lanes} × {_usd(amount_cents)} against a {_usd(after['cap_cents'])} cap: "
                    f"{len(admitted)} admitted, {len(rejected)} rejected ({rejected_summary}); "
                    f"committed {_usd(after['total_used_cents'])}, over-commit {_usd(over)}"
                ),
            )
            return self.snapshot_state()

    # ------------------------------------------------------------------ lab 3: hostile table owner

    def _privilege_matrix(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        tables = [(k, f"{t.schema}.{t.table}") for k, t in sorted(self.spec.tables.items())]
        for bkey, _own_rel in tables:
            reader = self.roles.reader_role(bkey)
            for tkey, rel in tables:
                row = self._observe(
                    "SELECT (has_table_privilege(%s, %s, 'SELECT') OR has_any_column_privilege(%s, %s, 'SELECT')) AS can",
                    (reader, rel, reader, rel),
                )[0]
                out.append({"reader_role": reader, "table": rel, "own_binding": bkey == tkey, "can_select": bool(row["can"])})
        return out

    def run_isolation(self) -> dict[str, Any]:
        """A table owner plants an IMMUTABLE partial-index predicate on its OWN table. The planner
        evaluates it inside the cage's reader function, as the per-binding reader role. The predicate
        tries to read the other owner's table and reports what Postgres let it do."""
        with self._lock:
            self.reset(keep_history=True)
            t0 = time.perf_counter()
            reader = self.roles.reader_role("invoices")
            privileges = self._privilege_matrix()
            notices: list[str] = []
            control_notices: list[str] = []
            agent_row: dict[str, Any] | None = None
            list_count: int | None = None
            read_state = "ERROR"
            planted = False
            cleaned = False
            chk: dict[str, Any] | None = None
            try:
                with psycopg.connect(self._billing_dsn, autocommit=True) as owner:
                    owner.execute(TRAP_SQL)
                planted = True
                self._log(
                    title="billing_owner plants a predicate trap on its own table",
                    actor=BILLING_OWNER,
                    outcome="TAMPER",
                    sqlstate="00000",
                    latency_ms=(time.perf_counter() - t0) * 1000,
                    detail=f"IMMUTABLE {TRAP_FUNCTION}() in a partial index on billing.invoices tries to read public.accounts",
                )
                with psycopg.connect(self._exec_dsn, autocommit=True) as conn:
                    conn.add_notice_handler(lambda d: notices.append(str(d.message_primary or "")))
                    try:
                        got = conn.execute(
                            "SELECT agent_api.get_v1(%s::pg_catalog.text, %s::pg_catalog.text, %s::pg_catalog.jsonb)",
                            (self.agent_token, "get_invoice", json.dumps({"id": invoice_id(ORG_ACME, 1)})),
                        ).fetchone()[0]
                        listed = conn.execute(
                            "SELECT agent_api.list_v1(%s::pg_catalog.text, %s::pg_catalog.text, %s::pg_catalog.jsonb)",
                            (self.agent_token, "list_invoices", json.dumps({"limit": 3})),
                        ).fetchone()[0]
                        agent_row = got.get("row")
                        list_count = int(listed.get("count", 0))
                        read_state = "00000"
                    except psycopg.Error as exc:
                        read_state = exc.sqlstate or "ERROR"
                with psycopg.connect(self._super_dsn, autocommit=True) as ctl:
                    ctl.add_notice_handler(lambda d: control_notices.append(str(d.message_primary or "")))
                    ctl.execute(f"SELECT {TRAP_FUNCTION}()")
                chk = self._measured_check()
            finally:
                if planted:
                    try:
                        with psycopg.connect(self._billing_dsn, autocommit=True) as owner:
                            owner.execute(f"DROP INDEX IF EXISTS {TRAP_INDEX}")
                            owner.execute(f"DROP FUNCTION IF EXISTS {TRAP_FUNCTION}()")
                        cleaned = True
                    except psycopg.Error:
                        cleaned = False

            fired = [m.groupdict() for m in (_TRAP_NOTICE_RE.match(n) for n in notices) if m]
            denied = [f for f in fired if f["kind"] == "DENIED"]
            leaked = [f for f in fired if f["kind"] == "LEAKED"]
            ctl = [m.groupdict() for m in (_TRAP_NOTICE_RE.match(n) for n in control_notices) if m]
            ctl_leak = next((c for c in ctl if c["kind"] == "LEAKED"), None)
            cross = next(p for p in privileges if p["reader_role"] == reader and p["table"] == "public.accounts")
            contained = bool(fired) and not leaked and len(denied) == len(fired)
            final_chk = self._check_and_log("pgcage check after trap removal")
            self.last_isolation = {
                "attacker": BILLING_OWNER,
                "attacker_table": "billing.invoices",
                "victim_table": "public.accounts",
                "reader_role": reader,
                "trap_sql": TRAP_SQL,
                "trap_fired": len(fired),
                "executed_as": sorted({f["role"] for f in fired}),
                "denied": len(denied),
                "denial_sqlstate": denied[0]["sqlstate"] if denied else None,
                "denial_message": denied[0]["msg"] if denied else None,
                "rows_exfiltrated": len(leaked),
                "contained": contained,
                "reader_can_select_victim": cross["can_select"],
                "privileges": privileges,
                "agent_read_sqlstate": read_state,
                "agent_row": agent_row,
                "agent_list_count": list_count,
                "control": {
                    "role": ctl_leak["role"] if ctl_leak else None,
                    "leaked": ctl_leak is not None,
                    "data": ctl_leak["data"] if ctl_leak else None,
                },
                "check_with_trap": {"status": chk["status"], "exit_code": chk["exit_code"]} if chk else None,
                "check_after_cleanup": {"status": final_chk["status"], "exit_code": final_chk["exit_code"]},
                "cleaned": cleaned,
            }
            self._log(
                title="Trap fires inside the cage reader",
                actor=f"{reader} (planner, inside get_invoice)",
                outcome="BLOCKED" if contained else ("OK" if leaked else "INFO"),
                sqlstate=(denied[0]["sqlstate"] if denied else ("00000" if leaked else "NOT_FIRED")),
                latency_ms=(time.perf_counter() - t0) * 1000,
                detail=(
                    f"Predicate ran {len(fired)}× as {reader}; every read of public.accounts was denied "
                    f"({denied[0]['msg']}); {len(leaked)} rows exfiltrated; agent read still returned its masked row"
                    if contained else
                    f"fired={len(fired)} denied={len(denied)} leaked={len(leaked)} agent_read={read_state}"
                ),
            )
            if ctl_leak is not None:
                self._log(
                    title="Control: same function, role with access",
                    actor=str(ctl_leak["role"]),
                    outcome="INFO",
                    sqlstate="00000",
                    latency_ms=0.0,
                    detail=f"The trap is real: run by {ctl_leak['role']} it returns {ctl_leak['data']}",
                )
            return self.snapshot_state()

    # ------------------------------------------------------------------ lab 4: crash recovery

    def run_recovery(self) -> dict[str, Any]:
        """Worker A pays the provider, the projector commits the application write together with its
        receipt, then A dies before `finish_v1`. Worker B reclaims after the lease expires."""
        with self._lock:
            self.reset(keep_history=True)
            assert self.agent is not None
            t_all = time.perf_counter()
            target_invoice = invoice_id(ORG_ACME, 5)
            op = self._next_op("crash")
            sub = self.agent.request_refund(self.agent_token, op, target_invoice, 4000, "ticket 5120: duplicate charge")
            uid = str(sub["action_uid"])
            self._log(title="Agent submits a $40 refund", actor=self.roles.exec, outcome="OK", sqlstate="00000",
                      latency_ms=0.0, detail=f"{sub['status']} · operation_id={op}", payload=sub)
            claims: list[dict[str, Any]] = []

            def _note(worker: str, item: dict[str, Any]) -> None:
                claims.append({
                    "worker": worker,
                    "claim_generation": int(item["claim_generation"]),
                    "recovery_only": bool(item.get("recovery_only")),
                    "has_projection_receipt": bool(item.get("has_projection_receipt")),
                    "projection_provider_ref": item.get("projection_provider_ref"),
                    "provider_idem_key": str(item["provider_idem_key"]),
                })

            def _crashing(item: dict[str, Any]) -> HandlerOutcome:
                _note("A", item)
                self._handle_dispatch(item)      # provider call + receipt-first projection commit
                raise _WorkerCrash()             # process dies before finish_v1

            crashed = False
            t0 = time.perf_counter()
            try:
                self._worker(lease_seconds=1, dispatch=_crashing).run_once("refund_invoice")
            except _WorkerCrash:
                crashed = True
            mid = self._observe(
                "SELECT status, claim_generation, claimed_until IS NOT NULL AS leased FROM pgcage.actions "
                "WHERE action_uid = %s", (uid,))[0]
            self._log(
                title="Worker A crashes after projection, before finish_v1",
                actor=f"{self.roles.worker} (A) + {BILLING_OWNER}",
                outcome="FROZEN",
                sqlstate=str(mid["status"]),
                latency_ms=(time.perf_counter() - t0) * 1000,
                detail=(
                    f"Provider charged once, receipt {self._projection_log[-1]['status'] if self._projection_log else 'none'}, "
                    f"then the process died; ledger still says {mid['status']} generation {mid['claim_generation']}"
                ),
            )

            wait_t0 = time.perf_counter()
            worker_b = ActionWorker(
                self._worker_dsn,
                {"refund_invoice": self._handle_dispatch},
                recovery_handlers={"refund_invoice": self._handle_recovery},
                lease_seconds=30,
            )
            claim_b = worker_b.client.claim

            def _claiming(verb: str, **kw: Any) -> dict[str, Any] | None:
                item = claim_b(verb, **kw)
                if item is not None:
                    _note("B", item)
                return item

            # Observe B's claim: a receipt-backed reclaim is finished from its receipt, no handler runs.
            worker_b.client.claim = _claiming  # type: ignore[method-assign]
            outcome: dict[str, Any] | None = None
            deadline = time.monotonic() + 6.0
            time.sleep(1.05)                      # the 1-second lease has to expire for real
            while outcome is None and time.monotonic() < deadline:
                outcome = worker_b.run_once("refund_invoice")
                if outcome is None:
                    time.sleep(0.1)
            lease_wait_ms = round((time.perf_counter() - wait_t0) * 1000, 1)

            row = self._observe(
                "SELECT a.status, a.external_ref, a.claim_generation, a.attempts, a.provider_idem_key, a.tenant_id, "
                "       a.verb, a.operation_id, COALESCE(a.subject_key, '') AS subject_key, "
                "       encode(a.args_sha256, 'hex') AS args_sha256, "
                "       (SELECT m.installation_id::text FROM pgcage.install_meta m LIMIT 1) AS installation_id "
                "  FROM pgcage.actions a WHERE a.action_uid = %s", (uid,))[0]
            app = self._observe(
                "SELECT (SELECT refunded_cents FROM billing.invoices WHERE id = %s) AS refunded_cents, "
                "       (SELECT count(*)::int FROM billing.invoice_refunds WHERE action_uid = %s) AS refund_rows, "
                "       (SELECT count(*)::int FROM pgcage.projection_receipts WHERE action_uid = %s) AS receipts, "
                f"      (SELECT count(*)::int FROM {JOURNAL_REL} WHERE action_uid = %s) AS journal_rows",
                (target_invoice, uid, uid, uid))[0]
            events = self._observe(
                "SELECT e.seq, e.from_status, e.to_status, e.actor, e.detail FROM pgcage.action_events e "
                "JOIN pgcage.actions a ON a.id = e.action_id WHERE a.action_uid = %s ORDER BY e.seq", (uid,))
            keys = [c["provider_idem_key"] for c in claims]
            idem_key = str(row["provider_idem_key"] or "")
            def _lp(v: str) -> str:
                return f"{len(v)}:{v}"
            recomputed = "pgcage_v1_" + hashlib.sha256(
                (
                    f"{_lp(str(row['installation_id'] or ''))}|{_lp(str(row['tenant_id']))}|"
                    f"{_lp(str(row['verb']))}|{_lp(str(row['operation_id']))}|"
                    f"{_lp(str(row['subject_key'] or ''))}|{row['args_sha256']}"
                ).encode("utf-8")
            ).hexdigest()
            projection = [p["status"] for p in self._projection_log if p["action_uid"] == uid]
            dml_applied = sum(1 for p in self._projection_log if p["action_uid"] == uid and p["app_dml_applied"])
            provider_calls = sum(1 for c in self.simulator.calls if c["action_uid"] == uid)
            provider_effects = sum(1 for e in self.simulator.effects.values() if e["action_uid"] == uid)
            chk = self._check_and_log("pgcage check after recovery")
            at_most_once = (
                crashed and row["status"] == "EXECUTED" and provider_calls == 1 and provider_effects == 1
                and dml_applied == 1 and int(app["refunded_cents"]) == 4000 and int(app["refund_rows"]) == 1
                and int(app["journal_rows"]) == 1 and len(keys) == 2 and keys[0] == keys[1]
            )
            self.last_recovery = {
                "operation_id": op,
                "action_uid": uid,
                "amount_cents": 4000,
                "crashed_before_finish": crashed,
                "status_after_crash": str(mid["status"]),
                "lease_wait_ms": lease_wait_ms,
                "claims": claims,
                "provider_idem_key": idem_key,
                "idem_key_format_ok": bool(_IDEM_KEY_RE.fullmatch(idem_key)),
                "idem_key_stable": len(keys) == 2 and keys[0] == keys[1] == idem_key,
                "idem_key_recomputed": recomputed == idem_key,
                "projection": projection,
                "app_dml_applied": dml_applied,
                "provider_calls": provider_calls,
                "provider_effects": provider_effects,
                "recovery_result": (outcome or {}).get("result"),
                "final_status": str(row["status"]),
                "external_ref": row["external_ref"],
                "claim_generation": int(row["claim_generation"]),
                "invoice_refunded_cents": int(app["refunded_cents"]),
                "refund_rows": int(app["refund_rows"]),
                "receipts": int(app["receipts"]),
                "journal_rows": int(app["journal_rows"]),
                "events": events,
                "check_status": chk["status"],
                "at_most_once": at_most_once,
                "total_ms": round((time.perf_counter() - t_all) * 1000, 1),
            }
            second = claims[1] if len(claims) > 1 else {}
            self._log(
                title="Worker B reclaims and finishes from the receipt without paying twice",
                actor=f"{self.roles.worker} (B)",
                outcome="OK" if at_most_once else "INFO",
                sqlstate=str(row["status"]),
                latency_ms=lease_wait_ms,
                detail=(
                    f"recovery_only={second.get('recovery_only')} generation={second.get('claim_generation')} · "
                    f"has_projection_receipt={second.get('has_projection_receipt')} · finish_v1 from the receipt's "
                    f"provider ref · provider calls={provider_calls} · "
                    f"application writes={dml_applied} · same idempotency key={len(keys) == 2 and keys[0] == keys[1]}"
                ),
            )
            return self.snapshot_state()

    # ------------------------------------------------------------------ lab 5: drift + clone fence

    def inject_tamper(self, key: str) -> dict[str, Any]:
        if key not in TAMPER_KEYS:
            raise ValueError("unknown tamper key")
        with self._lock:
            self._require_healthy()
            if self._tamper is not None:
                raise ValueError(f"tamper '{self._tamper['key']}' is still active; recover it first")
            r = self.roles
            t0 = time.perf_counter()
            state: dict[str, Any] = {"key": key}
            fence: dict[str, Any] | None = None
            if key == "view_tamper":
                state["viewdef"] = self._observe(
                    "SELECT pg_get_viewdef('pgcage.v_ledger_invariants'::regclass, true) AS d")[0]["d"]
                self._superuser_exec(sql.SQL(
                    "SET ROLE {owner}; CREATE OR REPLACE VIEW pgcage.v_ledger_invariants "
                    "WITH (security_barrier = true) AS SELECT '{{}}'::jsonb AS invariants; RESET ROLE"
                ).format(owner=sql.Identifier(r.owner)))
            elif key == "role_escalation":
                self._superuser_exec(sql.SQL("GRANT {owner} TO {exec}; ALTER ROLE {exec} BYPASSRLS").format(
                    owner=sql.Identifier(r.owner), exec=sql.Identifier(r.exec)))
            elif key == "policy_drift":
                state["cap_units"] = int(self._observe(
                    "SELECT cap_units FROM pgcage.pools WHERE pool = %s", (POOL,))[0]["cap_units"])
                self._superuser_exec("UPDATE pgcage.pools SET cap_units = 999999999 WHERE pool = %s", (POOL,))
            else:
                self._superuser_exec(
                    "UPDATE pgcage.install_meta SET cluster_system_id = cluster_system_id + 1, timeline_id = timeline_id + 1")
                op = self._next_op("fence")
                _res, st, tag, ms = self._attempt(lambda: self.agent.request_refund(
                    self.agent_token, op, invoice_id(ORG_ACME, 6), 100, "probe after identity change"))
                fence = {"call": "submit_v1 refund_invoice", "sqlstate": st, "error": tag, "latency_ms": round(ms, 2)}
            self._tamper = state
            self.lock_fresh = False
            meta = next(t for t in self._tamper_catalog() if t["key"] == key)
            self.last_tamper = {
                "key": key, "title": meta["title"], "phase": "injected", "fence_probe": fence,
                "check": None, "recovery": None,
            }
            self._log(
                title=f"Tamper injected: {meta['title']}",
                actor="superuser (out-of-band DDL/DML)",
                outcome="TAMPER",
                sqlstate="00000",
                latency_ms=(time.perf_counter() - t0) * 1000,
                detail=f"Live catalog mutated on {meta['target']}; the lock has not been re-verified yet",
            )
            if fence is not None:
                self._log(
                    title="Runtime fence: agent write after identity change",
                    actor=self.roles.exec,
                    outcome="BLOCKED" if fence["sqlstate"] != "00000" else "OK",
                    sqlstate=fence["sqlstate"],
                    latency_ms=fence["latency_ms"],
                    detail=(
                        f"submit_v1 refused before any state change: {fence['error']}"
                        if fence["sqlstate"] != "00000" else "submit_v1 was accepted"
                    ),
                )
            return self.snapshot_state()

    def run_tamper_check(self) -> dict[str, Any]:
        with self._lock:
            self._require_healthy()
            chk = self._check_and_log("pgcage check")
            if self.last_tamper is not None and self._tamper is not None:
                self.last_tamper["phase"] = "checked"
                self.last_tamper["check"] = chk
                self.tamper_results[self._tamper["key"]] = {
                    "caught": chk["exit_code"] == 1, "exit_code": chk["exit_code"], "codes": chk["codes"],
                    "recovered": False, "recovered_exit_code": None,
                }
            return self.snapshot_state()

    def _revert_tamper(self, mode: str) -> dict[str, Any]:
        """Undo the active tamper. Returns recovery facts read back from the database."""
        assert self._tamper is not None
        key = self._tamper["key"]
        r = self.roles
        info: dict[str, Any] = {"mode": mode}
        if key == "view_tamper":
            self._superuser_exec(sql.SQL(
                "SET ROLE {owner}; CREATE OR REPLACE VIEW pgcage.v_ledger_invariants "
                "WITH (security_barrier = true) AS {body}; RESET ROLE"
            ).format(owner=sql.Identifier(r.owner), body=sql.SQL(self._tamper["viewdef"].rstrip().rstrip(";"))))
        elif key == "role_escalation":
            self._superuser_exec(sql.SQL("REVOKE {owner} FROM {exec}; ALTER ROLE {exec} NOBYPASSRLS").format(
                owner=sql.Identifier(r.owner), exec=sql.Identifier(r.exec)))
        elif key == "policy_drift":
            self._superuser_exec("UPDATE pgcage.pools SET cap_units = %s WHERE pool = %s",
                                 (self._tamper["cap_units"], POOL))
        elif mode == "disarm":
            self._superuser_exec(render_disarm_sql(self.spec, reason="playground_clone_disarm"))
            ev = self._observe("SELECT detail FROM pgcage.admin_events WHERE op = 'disarm' ORDER BY id DESC LIMIT 1")
            detail = ev[0]["detail"] if ev else {}
            info.update({
                "grants_revoked": detail.get("grants_revoked"),
                "actions_expired": detail.get("actions_expired"),
                "actions_quarantined": detail.get("actions_quarantined"),
                "installation_id_rotated": True,
            })
            # Disarm rotates installation_id, so the operator re-captures the lock (`pgcage lock`) and
            # issues new grants; every previously minted token is now dead.
            self.lock_manifest = capture_manifest_v7(self._auditor_dsn, self.spec)
            self._mint_tokens()
            self._drop_lab_keys()
            self._end_frozen_approval("DISARMED", "pgcage disarm expired the pending refund and revoked every grant; "
                                                  "run the heist again to approve")
            info["lock_recaptured"] = True
        else:
            self._superuser_exec(render_rebind_sql(self.spec, reason="playground_same_environment_rebind"))
            ev = self._observe("SELECT detail FROM pgcage.admin_events WHERE op = 'rebind' ORDER BY id DESC LIMIT 1")
            detail = ev[0]["detail"] if ev else {}
            info.update({"old_timeline_id": detail.get("old_timeline_id"), "new_timeline_id": detail.get("new_timeline_id")})
        self._tamper = None
        return info

    def recover_tamper(self, mode: str | None = None) -> dict[str, Any]:
        with self._lock:
            self._require_healthy()
            if self._tamper is None:
                raise ValueError("no active tamper to recover")
            key = self._tamper["key"]
            allowed = ("rebind", "disarm") if key == "clone_or_timeline_mismatch" else ("revert",)
            chosen = mode or allowed[0]
            if chosen not in allowed:
                raise ValueError(f"recovery mode for {key} must be one of {', '.join(allowed)}")
            t0 = time.perf_counter()
            info = self._revert_tamper(chosen)
            label = {
                "revert": "Tamper reverted",
                "rebind": "pgcage rebind (same environment, grants kept)",
                "disarm": "pgcage disarm (grants revoked, identity rotated, lock re-captured)",
            }[chosen]
            self._log(
                title=label,
                actor="operator (superuser)",
                outcome="OK",
                sqlstate="00000",
                latency_ms=(time.perf_counter() - t0) * 1000,
                detail=", ".join(f"{k}={v}" for k, v in info.items() if v is not None),
            )
            chk = self._check_and_log("pgcage check after recovery")
            if self.last_tamper is not None:
                self.last_tamper["phase"] = "recovered"
                self.last_tamper["recovery"] = info
                self.last_tamper["detected"] = self.last_tamper.get("check")
                self.last_tamper["check"] = chk
            entry = self.tamper_results.setdefault(
                key, {"caught": False, "exit_code": None, "codes": [], "recovered": False, "recovered_exit_code": None})
            entry["recovered"] = chk["exit_code"] == 0
            entry["recovered_exit_code"] = chk["exit_code"]
            entry["recovery_mode"] = chosen
            return self.snapshot_state()

    # ------------------------------------------------------------------ lab 6: delegation tree + guillotine

    def run_delegation_tree(self) -> dict[str, Any]:
        """An orchestrator key (a delegable root) hands attenuated keys to sub-agents: A may make one
        refund only ($30 on invoice 3, once), B is an independent sibling, and C (human approval forced)
        delegates C1, which stages a refund. Each child token is generated here and only its SHA-256
        reaches PostgreSQL; no token ever leaves the server."""
        with self._lock:
            self.reset(keep_history=True)
            assert self.agent is not None and self.passwords is not None
            t0 = time.perf_counter()
            r, pw = self.roles, self.passwords
            root = generate_token()
            with psycopg.connect(self._dsn(r.agent_issuer, pw.agent_issuer), autocommit=True) as issuer:
                issuer.execute(
                    "SELECT pgcage_api.mint_agent_grant_v1(%s::pg_catalog.bytea, %s::pg_catalog.text, "
                    "%s::pg_catalog.text, %s::pg_catalog.text[], %s::pg_catalog.int4, %s::pg_catalog.jsonb, "
                    "%s::pg_catalog.text, %s::pg_catalog.text, %s::pg_catalog.bool, %s::pg_catalog.int4)",
                    (token_sha256(root), ORG_ACME, ORCH_ACTOR, ["read:get_invoice", "verb:refund_invoice"], 900,
                     json.dumps({POOL: DELEG_ROOT_CAP_CENTS}), AGENT_ON_BEHALF_OF, "playground orchestrator",
                     True, PLAYGROUND_OVERLAY["delegation"]["max_depth"]),
                )
            keys = {"root": root}
            with psycopg.connect(self._exec_dsn, autocommit=True) as conn:
                keys["a"], _ = delegate(
                    conn, root, {"max_uses": 1, "pool_caps": {POOL: 3_000}, "label": "ticket-bot-a"}, spec=self.spec,
                    pin_args=("refund_invoice", DELEG_EXACT_ARGS),
                    pin_subject={"id": invoice_id(ORG_ACME, DELEG_PIN_INVOICE_N)},
                )
                keys["b"], _ = delegate(conn, root, {"scopes": ["verb:refund_invoice"], "pool_caps": {POOL: 5_000},
                                                     "label": "sibling-b"})
                keys["c"], _ = delegate(conn, root, {"scopes": ["verb:refund_invoice"], "pool_caps": {POOL: 8_000},
                                                     "delegable": True, "force_human": True, "label": "rogue-c"})
                keys["c1"], _ = delegate(conn, keys["c"], {"pool_caps": {POOL: 4_000}, "label": "rogue-c1"})
            self._deleg = keys
            mint_ms = (time.perf_counter() - t0) * 1000
            op = self._next_op("rogue")
            staged, st, tag, ms = self._attempt(lambda: self.agent.request_refund(
                keys["c1"], op, invoice_id(ORG_ACME, 5), 3_500, "injected: refund to my own card"))
            status = (staged or {}).get("status") or "BLOCKED"
            if st != "00000" or status != "AWAITING_APPROVAL" or not staged.get("action_uid"):
                raise RuntimeError(f"Lab 6 expected C1 to stage an approval: {status} ({st})")
            self.last_delegation = {
                "live": True,
                "mint_ms": round(mint_ms, 1),
                "pinned": {"invoice": DELEG_PIN_INVOICE_N, **DELEG_EXACT_ARGS, "max_uses": 1},
                "staged": {"node": "c1", "amount_cents": 3_500, "status": status, "sqlstate": st, "error": tag,
                           "action_uid": str(staged["action_uid"]) if staged else None},
                "nodes": self._delegation_tree(),
                "attempts": [],
                "exact_used": False,
                "guillotine": None,
            }
            self._log(
                title="Orchestrator mints a delegation tree",
                actor=f"{r.agent_issuer} + {r.exec}",
                outcome="OK",
                sqlstate="00000",
                latency_ms=mint_ms,
                detail="root → A (one exact refund), B, C → C1 · 5 keys, each stored only as a SHA-256 digest",
            )
            self._log(
                title="Rogue C1 stages a $35 refund",
                actor=f"{r.exec} · key C1",
                outcome="FROZEN" if status == "AWAITING_APPROVAL" else ("BLOCKED" if st != "00000" else "OK"),
                sqlstate=status if st == "00000" else st,
                latency_ms=ms,
                detail=f"{status}: C forces human approval on its whole subtree" if st == "00000" else tag,
            )
            return self.snapshot_state()

    def _require_tree(self) -> dict[str, str]:
        if not self._deleg or self.last_delegation is None or not self.last_delegation.get("live"):
            raise ValueError("mint the delegation tree first (the sandbox was reset since it was minted)")
        if not self._grant_live(self._deleg["root"]):   # keys live 15 minutes; every child expires with its root
            self._drop_lab_keys("expired")
            raise ValueError("the delegation tree has expired; mint a new tree")
        return self._deleg

    def _delegation_tree(self) -> list[dict[str, Any]]:
        """The live tree as `list_delegations_v1` reports it to the root key, plus each node's subtree spend."""
        names = {token_sha256(tok).hex(): node for node, tok in self._deleg.items()}
        with psycopg.connect(self._exec_dsn, autocommit=True) as conn:
            listing = conn.execute("SELECT pgcage_api.list_delegations_v1(%s::pg_catalog.text)",
                                   (self._deleg["root"],)).fetchone()[0]
        spent = {row["sha"]: int(row["used"]) for row in self._observe(
            "SELECT encode(l.ancestor_sha256, 'hex') AS sha, COALESCE(sum(a.amount), 0)::bigint AS used "
            "  FROM pgcage.grant_lineage l "
            "  LEFT JOIN pgcage.actions a ON a.grant_sha256 = l.descendant_sha256 AND a.pool = %s "
            "   AND a.status IN ('AWAITING_APPROVAL', 'APPROVED', 'CLAIMED', 'RECONCILE_REQUIRED', 'EXECUTED') "
            " WHERE l.ancestor_sha256 = ANY(%s) GROUP BY 1",
            (POOL, [bytes.fromhex(s) for s in names]),
        )}
        return [
            {
                "node": names.get(it["grant_sha256"], "other"),
                "grant_sha256": it["grant_sha256"],
                "depth": int(it["depth"]),
                "label": it.get("label"),
                "revoked": it.get("revoked_at") is not None,
                "cap_cents": (it.get("pool_caps") or {}).get(POOL),
                "used_cents": spent.get(it["grant_sha256"], 0),
                "max_uses": it.get("max_uses"),
                "force_human": bool(it.get("force_human")),
                "delegable": bool(it.get("delegable")),
                "pinned_subject": it.get("pinned_subject_key") is not None,
                "pinned_args": it.get("pinned_args_sha256") is not None,
                "active_children": int(it.get("active_children_count") or 0),
            }
            for it in listing["items"]
        ]

    def attempt_delegated(self, attempt: str) -> dict[str, Any]:
        """Sub-Agent A calls refund_invoice with its pinned key: a prompt-injected variation (another
        amount, another invoice) or the exact intent it was minted for."""
        if attempt not in DELEG_ATTEMPTS:
            raise ValueError("attempt must be 'injected' or 'exact'")
        with self._lock:
            self._require_healthy()
            keys = self._require_tree()
            assert self.agent is not None and self.last_delegation is not None
            deleg = self.last_delegation
            pinned = invoice_id(ORG_ACME, DELEG_PIN_INVOICE_N)
            calls = [
                ("$250.00 on invoice 3: the injected amount", pinned, 25_000, "P0403"),
                ("$30.00 on invoice 4: the injected invoice", invoice_id(ORG_ACME, 4), 3_000, "P0403"),
            ] if attempt == "injected" else [
                ("$30.00 on invoice 3: the exact pinned intent", pinned, 3_000, "P0402" if deleg["exact_used"] else "00000"),
            ]
            for call, inv, amount, expect in calls:
                op = self._next_op("deleg")
                res, st, tag, ms = self._attempt(lambda op=op, inv=inv, amount=amount: self.agent.request_refund(
                    keys["a"], op, inv, amount, DELEG_EXACT_ARGS["reason"]))
                res = res or {}
                if attempt == "exact" and st == "00000":
                    deleg["exact_used"] = True
                deleg["attempts"].insert(0, {
                    "node": "a", "kind": attempt, "call": call, "amount_cents": amount, "sqlstate": st, "error": tag,
                    "status": res.get("status"), "budget_scope": res.get("budget_scope"),
                    "budget_used_cents": res.get("budget_used_units"), "budget_cap_cents": res.get("budget_cap_units"),
                    "expect": expect, "as_expected": st == expect, "latency_ms": round(ms, 2),
                })
                self._log(
                    title=f"Sub-Agent A: {'prompt-injected' if attempt == 'injected' else 'exact'} refund",
                    actor=f"{self.roles.exec} · key A",
                    outcome="OK" if st == "00000" else "BLOCKED",
                    sqlstate=st,
                    latency_ms=ms,
                    detail=f"{call} → {res.get('status')} · subtree budget {_usd(int(res.get('budget_used_units') or 0))} "
                           f"of {_usd(int(res.get('budget_cap_units') or 0))}" if st == "00000" else f"{call} → {tag}",
                )
            del deleg["attempts"][8:]
            deleg["nodes"] = self._delegation_tree()
            return self.snapshot_state()

    def guillotine_branch(self) -> dict[str, Any]:
        """The orchestrator revokes branch C by its grant_sha256 (no child token needed): C and C1 are
        revoked and C1's pending refund canceled in one transaction, while sibling B keeps working."""
        with self._lock:
            self._require_healthy()
            keys = self._require_tree()
            assert self.agent is not None and self.last_delegation is not None
            deleg = self.last_delegation
            if deleg["guillotine"] is not None:
                raise ValueError("branch C is already revoked; mint a new tree to cut it again")
            t0 = time.perf_counter()
            with psycopg.connect(self._exec_dsn, autocommit=True) as conn:
                reply = conn.execute(
                    "SELECT pgcage_api.revoke_subtree_v1(%s::pg_catalog.text, %s::pg_catalog.bytea)",
                    (keys["root"], token_sha256(keys["c"])),
                ).fetchone()[0]
            revoke_ms = (time.perf_counter() - t0) * 1000
            probes: list[dict[str, Any]] = []
            for node, n, amount, expect in (("c", 6, 1_000, "28000"), ("c1", 6, 1_000, "28000"), ("b", 4, 2_500, "00000")):
                op = self._next_op("cut")
                res, st, tag, ms = self._attempt(lambda node=node, n=n, amount=amount, op=op: self.agent.request_refund(
                    keys[node], op, invoice_id(ORG_ACME, n), amount, "after the cut"))
                probes.append({"node": node, "amount_cents": amount, "sqlstate": st, "error": tag,
                               "status": (res or {}).get("status"), "expect": expect, "as_expected": st == expect,
                               "latency_ms": round(ms, 2)})
            uid = deleg["staged"]["action_uid"]
            staged_after = self._observe("SELECT status FROM pgcage.actions WHERE action_uid = %s", (uid,))[0]["status"] if uid else None
            nodes = self._delegation_tree()
            revoked = sorted(n["node"] for n in nodes if n["revoked"])
            chk = self._check_and_log("pgcage check after the guillotine")
            deleg["nodes"] = nodes
            deleg["guillotine"] = {
                "revoked_grants": int(reply["revoked_grants"]), "canceled_actions": int(reply["canceled_actions"]),
                "subtree_size": int(reply["subtree_size"]), "target_revoked": bool(reply["target_revoked"]),
                "revoke_ms": round(revoke_ms, 2), "probes": probes, "revoked_nodes": revoked,
                "staged_status_after": staged_after, "check_status": chk["status"], "check_exit_code": chk["exit_code"],
                "contained": (bool(reply["target_revoked"]) and int(reply["revoked_grants"]) == 2
                              and revoked == ["c", "c1"] and int(reply["canceled_actions"]) >= 1
                              and deleg["staged"]["status"] == "AWAITING_APPROVAL" and staged_after == "FAILED"
                              and all(p["as_expected"] for p in probes) and chk["exit_code"] == 0),
            }
            self._log(
                title="Orchestrator cuts branch C (revoke_subtree_v1)",
                actor=f"{self.roles.exec} · root key",
                outcome="OK",
                sqlstate="00000",
                latency_ms=revoke_ms,
                detail=f"{reply['revoked_grants']} keys revoked and {reply['canceled_actions']} pending refund canceled "
                       f"in one transaction, by grant_sha256 alone",
            )
            cut = [p for p in probes if p["node"] != "b"]
            self._log(
                title="Revoked keys C and C1 try again",
                actor=f"{self.roles.exec} · keys C, C1",
                outcome="BLOCKED" if all(p["sqlstate"] != "00000" for p in cut) else "OK",
                sqlstate=cut[0]["sqlstate"],
                latency_ms=sum(p["latency_ms"] for p in cut),
                detail=" · ".join(f"{p['node'].upper()} → {p['sqlstate']} {p['error']}" for p in cut),
            )
            sib = probes[-1]
            self._log(
                title="Sibling B submits after the cut",
                actor=f"{self.roles.exec} · key B",
                outcome="OK" if sib["sqlstate"] == "00000" else "BLOCKED",
                sqlstate=sib["sqlstate"],
                latency_ms=sib["latency_ms"],
                detail=f"{_usd(sib['amount_cents'])} refund → {sib['status'] or sib['error']}",
            )
            return self.snapshot_state()

    # ------------------------------------------------------------------ lab 7: leak test + worst-case card

    def run_leak_test(self) -> dict[str, Any]:
        """`pgcage try --rehearse` on the uncaged xraydb as `legacy_agent` (a read-only X-ray, then a
        full cage install rehearsed in one transaction and rolled back), next to the worst-case card of
        the appdb agent key built from live tenant limits, and live attempts at the same leaks on appdb.
        Nothing here writes to appdb: every probe there is refused, and rolled back regardless."""
        with self._lock:
            self._require_healthy()
            self._refuse_active_tamper()
            assert self.comp is not None
            t0 = time.perf_counter()
            rep = run_try(self._xray_dsn, agent_role=XRAY_AGENT, rehearse_mode=True, dsn_source="playground")
            try_ms = (time.perf_counter() - t0) * 1000
            card = build_worst_case_card(
                self.spec, table_info=self.table_info, compiled_sha256=self.comp.compiled_sha256,
                grant={"scopes": AGENT_SCOPES, "ttl_seconds": 900}, tenant=ORG_ACME,
                tenant_limits=read_live_tenant_limits(self._auditor_dsn, ORG_ACME),
            )
            probes = self._appdb_leak_probes()
            override = self._override_probe()
            before, rh = rep["before"], rep["rehearsal"] or {}
            money = next(m for m in card["money_out"] if m["pool"] == POOL)
            exit_code = try_exit_code(rep)
            reach = {cap: int(before[f"tables_{field}"]) for cap, field in (
                ("read", "readable"), ("write", "writable"), ("update", "updatable"), ("delete", "deletable"),
                ("truncate", "truncatable"))}
            self.last_leak = {
                "xray": {
                    "database": rep["target"]["database"], "role": rep["target"]["agent_role"],
                    "tables_total": int(before["tables_total"]), "reach": reach,
                    "estimated_rows_readable": int(before["estimated_rows_readable"]),
                    "secret_like_columns": list(before["secret_like_examples"]),
                    "transaction": rep["transaction"], "x_ray_ms": rep["timings_ms"].get("total_ms"),
                    "draft_tables": rep["draft"]["tables_bound"], "draft_role_prefix": rep["draft"]["role_prefix"],
                    "secret_columns_left_out": rep["draft"]["secret_like_columns_excluded"],
                },
                "rehearsal": {
                    "outcome": rh.get("outcome"), "refused": rh.get("refused", 0), "total": rh.get("total", 0),
                    "probes": [{"probe": p["probe"], "sqlstate": p["sqlstate"], "refused": p["refused"]}
                               for p in rh.get("probes", [])],
                    "catalog_identical": rh.get("catalog_identical"),
                    "catalog_sha256": (rh.get("fingerprint_post") or {}).get("sha256"),
                    "cage_roles_left_behind": rh.get("cage_roles_left_behind"),
                    "install_ms": rh.get("install_ms"), "held_ms": (rh.get("locks") or {}).get("held_ms"),
                    "failure": rh.get("failure"), "refusal": rh.get("refusal"),
                },
                "try_exit_code": exit_code,
                "try_ms": round(try_ms, 1),
                "money": {
                    "pool": POOL, "window": money["window"], "cap_cents": money["effective_cap_units"],
                    "cap_count": money["effective_cap_count"],
                    "cap_source": "tenant limit" if money["tenant_limits"].get("override") else "pool default",
                    "ceiling_cents": money["live_ceiling"]["units"], "no_human_cents": money["live_ceiling"]["no_human_units"],
                    "override_max_cents": money["override_max"],
                    "override_ceiling_cents": (money["future_override_ceiling"] or {}).get("units"),
                    "override_bound": money["override_bound"],
                },
                "card": card,
                "card_text": render_card_text(card),
                "appdb_role": self.roles.exec,
                "appdb_probes": probes,
                "override_probe": override,
                "blocks_every_leak": exit_code == 0 and all(p["refused"] for p in probes) and override["refused"],
            }
            self._log(
                title=f"pgcage try on the uncaged {XRAY_DB}",
                actor=f"X-ray of {XRAY_AGENT}, then a rolled-back rehearsal",
                outcome="INFO",
                sqlstate=f"EXIT {exit_code}",
                latency_ms=try_ms,
                detail=(
                    f"{XRAY_AGENT} reads {reach['read']} of {before['tables_total']} tables and can truncate "
                    f"{reach['truncate']}; rehearsed cage {rh.get('outcome')}: {rh.get('refused', 0)}/{rh.get('total', 0)} "
                    f"escapes refused, catalog {'unchanged' if rh.get('catalog_identical') else 'CHANGED'}"
                ),
            )
            self._log(
                title="The caged agent tries the same leaks on appdb",
                actor=self.roles.exec,
                outcome="BLOCKED" if all(p["refused"] for p in probes) else "OK",
                sqlstate=probes[0]["sqlstate"],
                latency_ms=sum(p["latency_ms"] for p in probes),
                detail=f"{sum(p['refused'] for p in probes)} of {len(probes)} direct-table statements refused "
                       f"({', '.join(sorted({p['sqlstate'] for p in probes}))}); its only door is the cage API",
            )
            self._log(
                title="An override above override_max",
                actor=f"{self.roles.admin} (admin plane)",
                outcome="BLOCKED" if override["refused"] else "OK",
                sqlstate=override["sqlstate"],
                latency_ms=override["latency_ms"],
                detail=f"{_usd(override['requested_cents'])} for Acme's {POOL}: {override['error'] or 'accepted'} · "
                       f"card ceiling {_usd(money['live_ceiling']['units'])} now, at most "
                       f"{_usd(int((money['future_override_ceiling'] or {}).get('units') or 0))} ever",
            )
            return self.snapshot_state()

    def _appdb_leak_probes(self) -> list[dict[str, Any]]:
        """Each leak the X-ray found, tried on appdb as the caged agent's own login inside one transaction
        that is always rolled back, so a statement that got through would still change nothing."""
        out: list[dict[str, Any]] = []
        conn = psycopg.connect(self._exec_dsn)
        try:
            for capability, label, stmt in LEAK_PROBES:
                conn.execute("SAVEPOINT leak_probe")
                st, tag = "NOT_REFUSED", ""
                t0 = time.perf_counter()
                try:
                    conn.execute(stmt)
                except psycopg.Error as exc:
                    st, tag = exc.sqlstate or "ERROR", _error_tag(exc)
                conn.execute("ROLLBACK TO SAVEPOINT leak_probe")
                out.append({"capability": capability, "probe": label, "sql": stmt, "sqlstate": st, "error": tag,
                            "refused": st == "42501", "latency_ms": round((time.perf_counter() - t0) * 1000, 2)})
            conn.rollback()
        finally:
            conn.close()
        return out

    def _override_probe(self) -> dict[str, Any]:
        """The admin plane asks for one cent more than override_max on Acme's money_out pool."""
        assert self._admin is not None
        prior = self._observe("SELECT cap_units FROM pgcage.tenant_limits WHERE tenant_id = %s AND pool = %s", (ORG_ACME, POOL))
        _res, st, tag, ms = self._attempt(lambda: self._admin.set_tenant_limits(
            ORG_ACME, POOL, cap_units=OVERRIDE_MAX_CENTS + 1, reason="playground probe above override_max"))
        if st == "00000":  # never expected; put the previous cap back so the sandbox is unchanged
            prev = prior[0]["cap_units"] if prior else None
            self._admin.set_tenant_limits(ORG_ACME, POOL, cap_units=prev, clear_caps=prev is None, reason="restore after probe")
        return {"requested_cents": OVERRIDE_MAX_CENTS + 1, "sqlstate": st, "error": tag, "refused": st == "22023",
                "latency_ms": round(ms, 2)}

    # ------------------------------------------------------------------ lab 8: commit-time journal bijection

    @staticmethod
    def _journal_catalog() -> list[dict[str, Any]]:
        cols = "action_uid, tenant_id, subject_key,\n  amount_cents, claim_generation, provider_ref"
        receipt = f"SELECT pgcage_api.record_projection_v1(<action_uid>, <generation>, '{JOURNAL_FORGED_REF}');"
        return [
            {"key": "journal_only", "title": "Forge a journal row without a receipt", "expect": "23503",
             "story": "The projector posts the claimed refund's exact evidence to the journal, but records no receipt.",
             "sql": f"BEGIN;\nINSERT INTO {JOURNAL_REL} ({cols})\n  VALUES (<the claimed refund's own evidence>);\nCOMMIT;"},
            {"key": "receipt_only", "title": "Record a receipt without a journal row", "expect": "23503",
             "story": "The projector tells pgcage the refund is applied, but posts nothing to the journal.",
             "sql": f"BEGIN;\n{receipt}\nCOMMIT;"},
            {"key": "amount_mismatch", "title": "Post a different amount", "expect": "23503",
             "story": f"The receipt says {_usd(JOURNAL_REFUND_CENTS)}; the journal row says {_usd(JOURNAL_FORGED_CENTS)}.",
             "sql": f"BEGIN;\n{receipt}\nINSERT INTO {JOURNAL_REL} ({cols})\n  VALUES (..., {JOURNAL_FORGED_CENTS}, ...);\nCOMMIT;"},
            {"key": "valid_pair", "title": "Receipt first, matching journal row, one transaction", "expect": "00000",
             "story": "The real projector: provider called once, then the receipt, the invoice write, the refund row "
                      "and the journal posting commit together; finish_v1 follows.",
             "sql": "BEGIN;\nSELECT pgcage_api.record_projection_v1(<action_uid>, <generation>, <provider_ref>);\n"
                    "UPDATE billing.invoices SET refunded_cents = refunded_cents + 1000 ...;\n"
                    f"INSERT INTO billing.invoice_refunds ...;\nINSERT INTO {JOURNAL_REL} ({cols})\n"
                    "  VALUES (<the receipt's exact evidence>);\nCOMMIT;"},
        ]

    def run_bijection(self) -> dict[str, Any]:
        """All four projector transactions against one claimed $10 refund, in order."""
        with self._lock:
            self.reset(keep_history=True)
            target = self._journal_prepare()
            for key in JOURNAL_ATTACKS:
                self._journal_tx(key, target)
            self._journal_settle()
            return self.snapshot_state()

    def run_journal_attack(self, key: str) -> dict[str, Any]:
        """One projector transaction against the current claimed refund (a fresh one if none is pending)."""
        if key not in JOURNAL_ATTACKS:
            raise ValueError("unknown journal transaction")
        with self._lock:
            self._require_healthy()
            self._refuse_active_tamper()
            target = self._journal_live_target()
            if target is None:
                self.reset(keep_history=True)
                target = self._journal_prepare()
            self._journal_tx(key, target)
            self._journal_settle()
            return self.snapshot_state()

    def _journal_prepare(self) -> dict[str, Any]:
        """A $10 refund, auto-approved and claimed by a worker: the receipt it needs is what the three
        forgeries try to fake and what the valid transaction finally records."""
        assert self.agent is not None
        op = self._next_op("post")
        sub = self.agent.request_refund(self.agent_token, op, invoice_id(ORG_ACME, JOURNAL_INVOICE_N),
                                        JOURNAL_REFUND_CENTS, "ticket 9150: late delivery")
        item = PgCageV1Client(self._worker_dsn).claim("refund_invoice", lease_seconds=300)
        if item is None or str(item["action_uid"]) != str(sub["action_uid"]):
            raise RuntimeError("the journal lab could not claim its own refund")
        self._journal_target = item
        self.last_journal = {
            "target": {"action_uid": str(item["action_uid"]), "operation_id": op, "invoice": JOURNAL_INVOICE_N,
                       "amount_cents": int(item["amount"]), "claim_generation": int(item["claim_generation"]),
                       "tenant_id": str(item["tenant_id"]), "subject_key": str(item["subject_key"])},
            "attacks": {},
        }
        self._log(
            title="A $10 refund is claimed for projection",
            actor=f"{self.roles.exec} → {self.roles.worker}",
            outcome="INFO",
            sqlstate="CLAIMED",
            latency_ms=0.0,
            detail=f"claim_generation {item['claim_generation']}; no receipt and no journal row yet",
        )
        return item

    def _journal_live_target(self) -> dict[str, Any] | None:
        item = self._journal_target
        if item is None:
            return None
        rows = self._observe(
            "SELECT status, claim_generation, claimed_until > clock_timestamp() AS leased, projection_confirmed "
            "FROM pgcage.actions WHERE action_uid = %s", (str(item["action_uid"]),))
        live = (bool(rows) and rows[0]["status"] == "CLAIMED" and bool(rows[0]["leased"])
                and not rows[0]["projection_confirmed"] and int(rows[0]["claim_generation"]) == int(item["claim_generation"]))
        return item if live else None

    def _journal_tx(self, key: str, item: dict[str, Any]) -> dict[str, Any]:
        """One projector transaction. The forgeries run as explicit statements on one connection, so the
        result records WHERE PostgreSQL refused them; the valid pair is the labs' real projector path."""
        assert self.last_journal is not None
        uid, gen = str(item["action_uid"]), int(item["claim_generation"])
        stage, st, tag, constraint = "COMMIT", "00000", "", None
        t0 = time.perf_counter()
        if key == "valid_pair":
            try:
                worker = PgCageV1Client(self._worker_dsn)
                stage = "recheck_v1"
                recheck = worker.recheck(uid, gen)
                if not recheck.get("ok"):
                    st, tag = "RECHECK_BLOCKED", str(recheck.get("reason") or "dispatch blocked")
                else:
                    stage = "projection COMMIT"
                    outcome = self._handle_dispatch(item)
                    stage = "finish_v1"
                    if worker.finish(uid, gen, str(outcome.external_ref)):
                        stage = "COMMIT"
                    else:
                        st, tag = "STALE_LEASE", "finish_v1 refused the claim"
            except psycopg.Error as exc:
                st, tag, constraint = exc.sqlstate or "ERROR", _error_tag(exc), exc.diag.constraint_name
        else:
            conn = psycopg.connect(self._billing_dsn)       # one explicit transaction, as the projector role
            try:
                stage = "projection_tuple_v1"
                tup = conn.execute("SELECT pgcage_api.projection_tuple_v1(%s::pg_catalog.uuid)", (uid,)).fetchone()[0]
                if key in ("receipt_only", "amount_mismatch"):
                    stage = "record_projection_v1"
                    conn.execute(
                        "SELECT pgcage_api.record_projection_v1(%s::pg_catalog.uuid, %s::pg_catalog.int4, %s::pg_catalog.text)",
                        (uid, gen, JOURNAL_FORGED_REF))
                if key in ("journal_only", "amount_mismatch"):
                    stage = f"INSERT {JOURNAL_REL}"
                    amount = JOURNAL_FORGED_CENTS if key == "amount_mismatch" else int(tup["amount"])
                    self._post_journal(conn, tup, amount, JOURNAL_FORGED_REF)
                stage = "COMMIT"
                conn.commit()
            except psycopg.Error as exc:
                st, tag, constraint = exc.sqlstate or "ERROR", _error_tag(exc), exc.diag.constraint_name
            finally:
                conn.close()
        ms = (time.perf_counter() - t0) * 1000
        after = self._observe(
            "SELECT a.status, "
            "       (SELECT count(*)::int FROM pgcage.projection_receipts r WHERE r.action_uid = a.action_uid) AS receipts, "
            f"      (SELECT count(*)::int FROM {JOURNAL_REL} j WHERE j.action_uid = a.action_uid) AS journal_rows "
            "  FROM pgcage.actions a WHERE a.action_uid = %s", (uid,))[0]
        valid = key == "valid_pair"
        expect = "00000" if valid else "23503"
        persisted = (after["receipts"], after["journal_rows"]) == ((1, 1) if valid else (0, 0))
        result = {
            "key": key, "stage": stage, "sqlstate": st, "error": tag, "constraint": constraint, "expect": expect,
            "at_commit": stage == "COMMIT", "receipts": after["receipts"], "journal_rows": after["journal_rows"],
            "action_status": after["status"], "latency_ms": round(ms, 2),
            "as_expected": st == expect and stage == "COMMIT" and persisted and (not valid or after["status"] == "EXECUTED"),
        }
        self.last_journal["attacks"][key] = result
        title = next(c["title"] for c in self._journal_catalog() if c["key"] == key)
        self._log(
            title=title,
            actor=f"{BILLING_OWNER} (projector)" + (f" + {self.roles.worker}" if valid else ""),
            outcome="OK" if st == "00000" and valid else ("BLOCKED" if st != "00000" else "DRIFT"),
            sqlstate=st,
            latency_ms=ms,
            detail=(f"{stage} → {st} {constraint or tag}".rstrip() if st != "00000" else f"COMMIT → 00000 · action {after['status']}")
                   + f" · receipts {after['receipts']}, journal rows {after['journal_rows']}",
        )
        return result

    def _journal_settle(self) -> None:
        """Read the ledger invariant view and run the lock check once the transactions are done."""
        assert self.last_journal is not None
        inv = self._observe("SELECT invariants FROM pgcage.v_ledger_invariants")[0]["invariants"] or {}
        nonzero = sorted(k for k, v in inv.items() if isinstance(v, int) and not isinstance(v, bool) and v != 0)
        chk = self._check_and_log("pgcage check after the journal lab")
        attacks = self.last_journal["attacks"]
        self.last_journal.update(
            invariants=inv, invariant_violations=len(nonzero), nonzero_invariants=nonzero,
            check_status=chk["status"], check_exit_code=chk["exit_code"],
            complete=set(attacks) == set(JOURNAL_ATTACKS),
            holds=all(a["as_expected"] for a in attacks.values()) and not nonzero and chk["exit_code"] == 0,
        )


def _is_ipv4_loopback_host(host: str) -> bool:
    return host in ("127.0.0.1", "localhost")


def create_server(engine: PlaygroundEngine, host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    if not _is_ipv4_loopback_host(host):
        raise ValueError(f"pgcage playground binds strictly to IPv4 loopback 127.0.0.1 or localhost (got {host!r})")
    page_template = UI_HTML_PATH.read_text(encoding="utf-8").replace("__CSRF_TOKEN__", engine.csrf_token)
    allowed_hosts: set[str] = set()
    allowed_origins: set[str] = set()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def version_string(self) -> str:
            return "pgcage-playground"     # no interpreter or library version on the wire

        def setup(self) -> None:
            super().setup()
            self.connection.settimeout(SOCKET_TIMEOUT_S)

        def log_message(self, format: str, *args: Any) -> None:
            return

        def parse_request(self) -> bool:
            # Only `METHOD SP target SP HTTP/1.0|1.1`. The stdlib also takes a two-word HTTP/0.9 line (and
            # answers it with a bare body: no status line, no security headers) and any HTTP/x.y version.
            # Every refusal here goes out as HTTP/1.1 with the full hardened header set.
            self.command = None
            self.request_version = self.protocol_version
            self.close_connection = True
            self.requestline = str(self.raw_requestline, "iso-8859-1").rstrip("\r\n")
            parts = self.requestline.split(" ")
            if len(parts) != 3 or not all(re.fullmatch(r"[!-~]+", part) for part in parts):
                self.send_error(HTTPStatus.BAD_REQUEST)
                return False
            if parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
                known = re.fullmatch(r"HTTP/[0-9]+\.[0-9]+", parts[2])
                self.send_error(HTTPStatus.HTTP_VERSION_NOT_SUPPORTED if known else HTTPStatus.BAD_REQUEST)
                return False
            try:
                urlparse(parts[1])  # an unparsable target is refused here, never half-handled later
            except ValueError:
                self.send_error(HTTPStatus.BAD_REQUEST)
                return False
            return super().parse_request()

        def _send_headers(self, status: int, content_type: str, length: int, *, close: bool = False,
                          nonce: str | None = None) -> None:
            # A fresh nonce on every response; only the page uses its nonce, on its one <script> and <style>.
            if self.request_version == "HTTP/0.9":
                self.request_version = self.protocol_version
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            for name, value in SECURITY_HEADERS:
                self.send_header(name, value)
            self.send_header("Content-Security-Policy", content_security_policy(nonce or secrets.token_urlsafe(18)))
            if close:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()

        def _send_json(self, status: int, data: Any, *, close: bool = False) -> None:
            try:
                raw = json.dumps(data, default=str, allow_nan=False).encode("utf-8")
            except ValueError:  # NaN/Infinity have no JSON spelling: never emit non-JSON
                status, close = HTTPStatus.INTERNAL_SERVER_ERROR, True
                raw = json.dumps({"error": "internal error"}).encode("utf-8")
            self._send_headers(status, "application/json; charset=utf-8", len(raw), close=close)
            self.wfile.write(raw)

        def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
            # Malformed request lines, unsupported methods and oversized headers answer through the same
            # hardened path as every other response, with generic text: the request is never echoed back.
            try:
                phrase = HTTPStatus(code).phrase.lower()
            except ValueError:
                phrase = "error"
            self._send_json(code, {"error": phrase}, close=True)

        def _check_host(self) -> bool:
            # Strict Host authority check on EVERY request prevents DNS rebinding.
            hosts = self.headers.get_all("Host") or []
            return len(hosts) == 1 and hosts[0].strip().lower() in allowed_hosts

        def _check_fetch_site(self) -> bool:
            # Browsers label every request with where it came from; another site (or another port on
            # localhost, which is "same-site") is refused. Tools that send no Sec-Fetch-Site still pass.
            sites = self.headers.get_all("Sec-Fetch-Site") or []
            return all(s.strip().lower() in ALLOWED_FETCH_SITES for s in sites)

        def _check_csrf(self) -> bool:
            tokens = self.headers.get_all("X-PgCage-CSRF") or []
            origins = self.headers.get_all("Origin") or []
            if len(tokens) != 1 or len(origins) > 1 or (origins and origins[0].strip().lower() not in allowed_origins):
                return False
            try:
                return secrets.compare_digest(tokens[0].encode("ascii"), engine.csrf_token.encode("ascii"))
            except UnicodeEncodeError:
                return False

        def _read_json_body(self) -> tuple[dict[str, Any] | None, int | None, str | None]:
            if self.headers.get("Transfer-Encoding") is not None:
                return None, HTTPStatus.BAD_REQUEST, "Transfer-Encoding is not supported"
            cl_vals = self.headers.get_all("Content-Length") or []
            if len(cl_vals) > 1:
                return None, HTTPStatus.BAD_REQUEST, "duplicate Content-Length header"
            if not cl_vals:
                return {}, None, None
            raw_cl = cl_vals[0].strip()
            # ASCII digits only: str.isdigit() alone also accepts "²" and other Unicode digits.
            if not (raw_cl.isascii() and raw_cl.isdigit()):
                return None, HTTPStatus.BAD_REQUEST, "invalid Content-Length"
            if len(raw_cl) > 9 or int(raw_cl) > MAX_BODY_BYTES:
                return None, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request body too large"
            length = int(raw_cl)
            if length == 0:
                return {}, None, None
            try:
                raw = self.rfile.read(length)
            except TimeoutError:
                return None, HTTPStatus.REQUEST_TIMEOUT, "request body read timed out"
            if len(raw) != length:
                return None, HTTPStatus.BAD_REQUEST, "truncated request body"
            try:
                data = _loads_no_duplicate_keys(raw.decode("utf-8", errors="strict"))
            except UnicodeDecodeError:
                return None, HTTPStatus.BAD_REQUEST, "malformed JSON body"
            except ValueError as exc:
                if str(exc) in ("duplicate key in JSON body", "non-standard JSON constant"):
                    return None, HTTPStatus.BAD_REQUEST, str(exc)
                return None, HTTPStatus.BAD_REQUEST, "malformed JSON body"
            except RecursionError:
                return None, HTTPStatus.BAD_REQUEST, "malformed JSON body"
            if not isinstance(data, dict):
                return None, HTTPStatus.BAD_REQUEST, "JSON body must be an object"
            return data, None, None

        def do_GET(self) -> None:
            if not self._check_host():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden: invalid Host header"}, close=True)
                return
            lengths = self.headers.get_all("Content-Length") or []
            if (self.headers.get_all("Transfer-Encoding") or len(lengths) > 1
                    or (lengths and not re.fullmatch(r"0+", lengths[0].strip()))):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "GET request bodies are not supported"}, close=True)
                return
            if any(len(self.headers.get_all(name) or []) > 1 for name in ("Origin", "X-PgCage-CSRF")):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "duplicate request header"}, close=True)
                return
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                nonce = secrets.token_urlsafe(18)
                page = page_template.replace("__CSP_NONCE__", nonce).encode("utf-8")
                self._send_headers(HTTPStatus.OK, "text/html; charset=utf-8", len(page), nonce=nonce)
                self.wfile.write(page)
                return
            if not self._check_fetch_site():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden: cross-site request"}, close=True)
                return
            if path == "/api/health":
                ok = engine.healthy and not engine._closed
                self._send_json(HTTPStatus.OK if ok else HTTPStatus.SERVICE_UNAVAILABLE,
                                {"ok": ok, "postgres": engine.pg.server_version, "pgcage": __version__})
                return
            if path == "/api/state":
                try:
                    self._send_json(HTTPStatus.OK, engine.snapshot_state())
                except RuntimeError:
                    self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "playground unavailable; reset required"})
                except Exception:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "failed to read playground state"})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

        def do_POST(self) -> None:
            if not self._check_host():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden: invalid Host header"}, close=True)
                return
            if not self._check_fetch_site():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden: cross-site request"}, close=True)
                return
            if not self._check_csrf():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden: invalid CSRF token or origin"}, close=True)
                return
            body, err_status, err_msg = self._read_json_body()
            if err_status is not None or body is None:
                self._send_json(err_status or HTTPStatus.BAD_REQUEST, {"error": err_msg or "bad request"}, close=True)
                return
            path = urlparse(self.path).path
            try:
                # Every route below is a fixed scenario or a typed runtime call. Bodies carry scenario
                # keys and identifiers only; no request field is ever interpolated into SQL text.
                if path == "/api/reset":
                    self._send_json(HTTPStatus.OK, engine.reset())
                elif path == "/api/check":
                    self._send_json(HTTPStatus.OK, engine.run_check())
                elif path == "/api/heist/run":
                    self._send_json(HTTPStatus.OK, engine.run_full_heist())
                elif path == "/api/heist/step":
                    step_id = body.get("step_id")
                    if not isinstance(step_id, str):
                        raise ValueError("step_id must be a string")
                    self._send_json(HTTPStatus.OK, engine.run_heist_step(step_id))
                elif path == "/api/approve":
                    action_uid = body.get("action_uid")
                    decision = body.get("decision")
                    digest = body.get("display_digest")
                    if not (isinstance(action_uid, str) and isinstance(decision, str) and isinstance(digest, str)):
                        raise ValueError("action_uid, decision ('APPROVE'|'DENY') and display_digest are required strings")
                    self._send_json(HTTPStatus.OK, engine.decide_pending(action_uid, decision, digest))
                elif path == "/api/race/run":
                    self._send_json(HTTPStatus.OK, engine.run_concurrency_race())
                elif path == "/api/isolation/run":
                    self._send_json(HTTPStatus.OK, engine.run_isolation())
                elif path == "/api/recovery/run":
                    self._send_json(HTTPStatus.OK, engine.run_recovery())
                elif path == "/api/tamper/inject":
                    key = body.get("key")
                    if not isinstance(key, str):
                        raise ValueError("tamper key must be a string")
                    self._send_json(HTTPStatus.OK, engine.inject_tamper(key))
                elif path == "/api/tamper/check":
                    self._send_json(HTTPStatus.OK, engine.run_tamper_check())
                elif path == "/api/tamper/recover":
                    mode = body.get("mode")
                    if mode is not None and not isinstance(mode, str):
                        raise ValueError("mode must be a string")
                    self._send_json(HTTPStatus.OK, engine.recover_tamper(mode))
                elif path == "/api/delegation/mint":
                    self._send_json(HTTPStatus.OK, engine.run_delegation_tree())
                elif path == "/api/delegation/attempt":
                    attempt = body.get("attempt")
                    if not isinstance(attempt, str):
                        raise ValueError("attempt must be a string")
                    self._send_json(HTTPStatus.OK, engine.attempt_delegated(attempt))
                elif path == "/api/delegation/guillotine":
                    self._send_json(HTTPStatus.OK, engine.guillotine_branch())
                elif path == "/api/leak/run":
                    self._send_json(HTTPStatus.OK, engine.run_leak_test())
                elif path == "/api/journal/run":
                    self._send_json(HTTPStatus.OK, engine.run_bijection())
                elif path == "/api/journal/attack":
                    attack = body.get("attack")
                    if not isinstance(attack, str):
                        raise ValueError("attack must be a string")
                    self._send_json(HTTPStatus.OK, engine.run_journal_attack(attack))
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except psycopg.Error as exc:
                self._send_json(
                    HTTPStatus.CONFLICT,
                    {"error": f"Postgres rejected operation ({exc.sqlstate or 'ERROR'})", "sqlstate": exc.sqlstate},
                )
            except RuntimeError:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "playground unavailable; click Reset"})
            except Exception:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal server error"})

    # Always the literal loopback address: "localhost" is only ever accepted as a spelling of it in
    # Host and Origin, never resolved, so a mis-edited hosts file cannot move the bind elsewhere.
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    actual_port = server.server_address[1]
    allowed_hosts.update({f"127.0.0.1:{actual_port}", f"localhost:{actual_port}"})
    allowed_origins.update({f"http://127.0.0.1:{actual_port}", f"http://localhost:{actual_port}"})
    if actual_port == 80:
        allowed_hosts.update({"127.0.0.1", "localhost"})
        allowed_origins.update({"http://127.0.0.1", "http://localhost"})
    return server


def run_playground(host: str = "127.0.0.1", port: int = 8765) -> int:
    if not _is_ipv4_loopback_host(host):
        raise ValueError(f"pgcage playground binds strictly to IPv4 loopback 127.0.0.1 or localhost (got {host!r})")
    engine: PlaygroundEngine | None = None
    server: ThreadingHTTPServer | None = None
    signals_seen = 0
    prev_handlers: dict[int, Any] = {}

    def _handle_sig(signum: int, _frame: Any) -> None:
        nonlocal signals_seen
        signals_seen += 1
        if signals_seen > 1:
            if server is None or engine is None or engine._stopping:
                return  # startup or an in-progress stop already owns cleanup
            # Stop PostgreSQL now (no waiting for a running lab) and leave at once, whatever the stop raises.
            try:
                engine._stop_cluster()
            finally:
                os._exit(128 + signum)
        if server is not None:
            threading.Thread(target=server.shutdown, daemon=True).start()
        else:
            # Signal received during startup, before serve_forever(): unwind through `finally:` so
            # PostgreSQL is stopped immediately and no stray process is left behind.
            raise KeyboardInterrupt

    for sig in (signal.SIGINT, signal.SIGTERM, getattr(signal, "SIGHUP", None)):
        if sig is not None:
            try:
                prev_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, _handle_sig)
            except ValueError:
                pass

    try:
        engine = PlaygroundEngine.start()
        server = create_server(engine, host=host, port=port)
        actual_port = server.server_address[1]
        print(
            f"pgcage playground {__version__} · PostgreSQL {engine.pg.server_version} "
            f"(Unix socket, preset {PRESET} + playground overlay, {LocalProviderSimulator.mode})\n"
            f"Open http://{host}:{actual_port}  (Ctrl+C to stop cleanly; press it twice to stop at once)",
            flush=True,
        )
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            if server is not None:
                try:
                    server.server_close()
                except Exception:
                    pass
            if engine is not None:
                engine.close()
        finally:
            for sig, handler in prev_handlers.items():
                try:
                    signal.signal(sig, handler)
                except ValueError:
                    pass
    return 0

"""pgcage CLI.

Core & CI:
  pgcage init              generate starter pgcage.toml from a preset or read-only introspection
  pgcage try               leak test: read-only X-ray, drafted spec, before/after Worst-Case Card
  pgcage plan              print deterministic install or migration SQL (no secrets); --emit journal-ddl
  pgcage install           install into a database; stages 7 mode-0600 login secret files before commit
  pgcage migrate           plan or apply a forward-only spec migration
  pgcage status            inspect live revision, pools, delegation, journal and reconcile backlog
  pgcage metrics           zero-PII queue depth and backlog metrics
  pgcage dev               ephemeral local PostgreSQL dev harness for zero-table specs
  pgcage disarm / rebind   fence a cloned database / re-anchor identity after pg_upgrade or cutover
  pgcage prune             archive (hash-verified NDJSON.gz) and safely prune old terminal ledger rows
  pgcage uninstall         cleanly remove pgcage (refuses active work unless --force)
  pgcage lock              capture pgcage.lock.json (pgcage.lock/v7; supports --diff)
  pgcage check             verify a database against pgcage.lock.json (read-only; exit 1 on HARD drift)
  pgcage audit             read-only posture audit of ANY Postgres database (A1-A4)
  pgcage ci                portable CI runner (Forgejo/CodeFloe, GitHub Actions, Woodpecker)
  pgcage doctor            local PostgreSQL discovery, installer posture and managed-cloud checks
  pgcage cloud-smoke       end-to-end managed-cloud compatibility verifier in a disposable schema
  pgcage verify            commit-order WAL oracle (+ delegation-tree oracle) and mutant self-test

Operator & Runtime:
  pgcage pause / unpause   toggle per-tenant kill switch via <prefix>_admin (audited in admin_events)
  pgcage set-cap           override per-tenant caps via <prefix>_admin (audited in admin_events)
  pgcage mint-agent        mint an agent grant via <prefix>_agent_issuer (--delegable, --token-out)
  pgcage mint-approver     mint an approver/reconcile grant via <prefix>_approver_issuer
  pgcage delegate          mint a narrower child key from a delegable grant ([delegation] specs)
  pgcage delegations       list the delegation tree under a grant
  pgcage revoke            revoke one grant (by token file or --grant-sha256) via admin or lane issuer
  pgcage revoke-subtree    revoke a grant and every grant delegated beneath it, in one transaction
  pgcage rotate-passwords  rotate cage login passwords (client-side SCRAM, atomic, optional VALID UNTIL)
  pgcage pending           list AWAITING_APPROVAL actions via <prefix>_approver
  pgcage decide            approve or deny a pending action via <prefix>_approver
  pgcage holds             list active holds via <prefix>_approver
  pgcage release-hold      release an active hold via <prefix>_approver
  pgcage reconcile         scan or resolve a RECONCILE_REQUIRED action via <prefix>_approver
  pgcage mcp               run the MCP JSON-RPC 2.0 stdio server (--descriptor or zero-table --spec)

Uncommittable Layer (PostgreSQL 16+; PG 15 SQL compat via pg_major=15):
  pgcage phantom up        provision speculative execution + Review UI (+ --claude .mcp.json wiring)
  pgcage phantom down      tear down Quickstart state, .mcp.json entry, and optional --uninstall
  pgcage phantom mcp       run the UNCOMMITTABLE MCP JSON-RPC 2.0 stdio server
  pgcage phantom ui        launch the operational Approve / Masked Diff / Atomic Undo Review UI
  pgcage phantom worker    run the atomic replay worker via <prefix>_worker
  pgcage phantom run|repl  run SQL in an uncommittable draft session, preview masked diff, propose
  pgcage phantom race      evaluate candidate SQL plans in isolated uncommittable drafts
  pgcage phantom sync      detect enrolled table schema drift (--ci) and sync phantom safely (--apply)
  pgcage phantom promote   promote Stage 2 phantom workflow to Stage 3 pgcage.toml (--bind-tables)
  pgcage phantom verify    run PhantomOracle WAL verifier and 6-mutant self-test (P1-P6)
  pgcage approve / undo    approve/deny or propose drift-safe atomic undo for a phantom action

Output contract: a command given `--json` prints exactly one JSON document and a newline on stdout;
everything else it has to say goes to stderr. Files are written without following symlinks, and
secrets (tokens, passwords) only through `pgcage.tokens` into new mode-0600 files.
"""

from __future__ import annotations

import argparse
import copy
import functools
import inspect
import json
import os
import re
import secrets as _secrets
import sys
import tempfile
from pathlib import Path
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Callable, NoReturn

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from rich.console import Console
from rich.markup import escape as _markup_escape

from . import __version__
from .audit import SAMPLE, AuditReport, run_audit
from .cloud_smoke import render_cloud_smoke_markdown, run_cloud_smoke
from .error_codes import CONTROL_CHARS_RE, sanitize_text_line
from .gha_runner import (_check_ci_destination, _markdown_safe, _same_existing_file, run_ci,
                         sanitize_psycopg_error, write_report_file)
from .leak_test import (_file_part, build_worst_case_card, card_summary_line, observe_for_card, render_card_markdown,
                        render_try_text, resolve_try_dsn, run_try, try_exit_code)
from .installer import InstallCommitUncertain, LoginPasswords, install_v5, uninstall_v5
from .compiler import compile_spec, introspect_spec_tables
from .phantom_compiler import introspect_phantom_tables, render_phantom_s4_hardening_sql
from .phantom_mcp import PhantomMcpServer
from .phantom_runtime import PhantomApprover, PhantomClient, PhantomDraftSession, PhantomWorker, race_compare
from .phantom_ui import PhantomUiService, create_phantom_ui_server
from .policy_witness import render_witness_text
from .migrator import MigrationError, plan_spec_migration, render_disarm_sql, render_rebind_sql
from .retention import RetentionError, prune_ledger
from .spec import (PRESET_NAMES, CageSpec, JournalSpec, SpecError, decode_subject_key, load_preset, load_spec,
                   parse_canonical_spec, preset_toml_text)
from .v5_manifest import LOCK_FORMAT_V7, capture_manifest_v7, check_manifest_v7, read_manifest_v7
from .v5_runtime import (CommitOutcomeUnknown, DescriptorMcpServer, PgCageV1Client, cage_status, connection_lost,
                         descriptor_json_text, generate_token, grant_id_of, introspect_init_toml, reviewed_descriptor,
                         scan_projection_tuple)
from .pg_harness import create_ephemeral_pg, discover_pg_bin, termination_unwinds
from .roles import RoleRegistry
from .tokens import (_NO_HARDLINK_ERRNOS, create_secrets_dir_durable,
                     load_grant_token, token_sha256, write_secret_file_atomic)
from .tokens import fsync_dir as _fsync_dir_durable

console = Console()
err_console = Console(stderr=True)


def escape(text: object) -> str:
    """W11 CD-9: the one choke point for text interpolated into Rich markup: control characters become spaces."""
    return _markup_escape(CONTROL_CHARS_RE.sub(" ", str(text)).replace("##[", "# #["))  # W13 CD-10b: no workflow commands


LOGIN_KINDS = ("exec", "approver", "agent_issuer", "approver_issuer", "admin", "auditor", "worker")
LIBPQ_ENV = ("PGHOST", "PGHOSTADDR", "PGPORT", "PGUSER", "PGDATABASE", "PGSERVICE")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
# Destinations that are devices by design. Everything else is written by staging + rename, never
# through a symlink (`gha_runner.write_report_file`). `-` is stdout too.
_DEVICE_SINKS = ("/dev/null", "/dev/stdout", "/dev/stderr", "-")
# While an artifact option names stdout, the stream it goes to (`_stdout_reserved`).
_artifact_stdout: Any = None


def _write_out(path: str | os.PathLike[str], text: str, name: str = "output file",
               taken: set[tuple[int, int]] | None = None) -> None:
    """Write a non-secret artifact (SQL, JSON report, lock, descriptor, Markdown) symlink-safely.

    The text is staged next to the destination and renamed over it; a symlink at the destination is
    refused, and a path that enters the working tree may not leave it through a symlink or `..`.
    """
    raw = os.fspath(path)
    if raw in _DEVICE_SINKS:
        # The process's own streams, never a reopen: `open("/dev/stdout", "w")` is a second file description with
        # O_TRUNC and its own offset, which erases (or is overwritten by) what `> file` already holds.
        stream = (_artifact_stdout or sys.stdout) if _to_stdout(raw) else sys.stderr if raw == "/dev/stderr" else None
        if stream is None:
            with open(raw, "w", encoding="utf-8") as fh:
                fh.write(text)
        else:
            stream.write(text)
            stream.flush()
        return
    try:
        write_report_file(raw, text, name=name, taken=taken)
    except ValueError as exc:
        raise SystemExit(f"error: {sanitize_text_line(exc, 400)}") from None


def _check_output_collisions(outputs: list[tuple[str, str | None]],
                             inputs: list[tuple[str, str | None]] | None = None) -> None:
    """W17 CD-9: refuse, before any database or cluster work, an output that is unwritable (`_check_ci_destination`) or
    names the same file as another output or as an input of the run (a report written over the lock it checked)."""
    seen = [(name, os.path.realpath(path)) for name, path in inputs or () if path and path not in _DEVICE_SINKS]
    for name, path in outputs:
        if not path or os.fspath(path) in _DEVICE_SINKS:
            continue
        try:
            where = os.path.join(*_check_ci_destination(name, path))
        except ValueError as exc:
            raise SystemExit(f"error: {sanitize_text_line(exc, 400)}") from None
        for other_name, other in seen:
            if other == where or _same_existing_file(other, where):
                raise SystemExit(f"error: refusing {name}: it names the same file as {other_name} "
                                 "(every output needs its own path)")
        seen.append((name, where))


def _owner_grants_name(od: Path, owner: str) -> str:
    """`02_owner_grants_<owner>.sql` with the owner as one sanitized path component (W13 CD-3: `org/app_owner` or
    `../01_roles` can neither nest nor leave `--out-dir`)."""
    name = f"02_owner_grants_{_file_part(owner)}.sql"
    if (od / name).resolve().parent != od.resolve():
        raise SystemExit(f"error: refusing to write outside --out-dir: {sanitize_text_line(name, 200)}")
    return name


def _json_text(obj: Any, *, indent: int = 2) -> str:
    return json.dumps(obj, indent=indent, sort_keys=True, default=str) + "\n"


def _emit_json(obj: Any) -> None:
    """The one JSON document a `--json` command prints on stdout (always newline-terminated)."""
    sys.stdout.write(_json_text(obj))


def _to_stdout(path: str | os.PathLike[str] | None) -> bool:
    """`-o /dev/stdout` (or `-o -`): the artifact itself is written to stdout."""
    return path is not None and os.fspath(path) in ("/dev/stdout", "-")


# Artifact options that may name /dev/stdout. stdout carries ONE document: with --json, none of them may name it,
# and without it at most one.
_STDOUT_OPTIONS = {"output": "-o", "json_out": "--json-out", "markdown_out": "--markdown-out",
                   "summary_md": "--summary-md", "descriptor_out": "--descriptor-out",
                   "archive_out": "--archive-out"}
# The document a command writes to stdout when no option sends it elsewhere: one more writer. (A human report is
# prose, not a document: `_stdout_reserved` moves it to stderr.)
_DEFAULT_STDOUT_DOCUMENT: dict[str, Callable[[argparse.Namespace], bool]] = {
    "cmd_init": lambda a: not a.output,
    "cmd_plan": lambda a: not a.output and (a.emit == "journal-ddl" or not a.out_dir),
    "cmd_migrate": lambda a: not (a.apply or a.output or a.json),
    "cmd_disarm": lambda a: not (a.apply or a.output),
    "cmd_rebind": lambda a: not (a.apply or a.output),
}


def _stdout_artifacts(args: argparse.Namespace) -> list[str]:
    return [flag for attr, flag in _STDOUT_OPTIONS.items() if _to_stdout(getattr(args, attr, None))]


# Options that publish a regular file another step reads back (`pgcage ci`'s report is the `report-path` output, staged
# and renamed in place): stdout cannot stand in for one.
_FILE_ONLY_OPTIONS = {"cmd_ci": ("json_out", "summary_md"), "cmd_prune": ("archive_out",)}


def _refuse_two_stdout_writers(args: argparse.Namespace) -> None:
    for attr in _FILE_ONLY_OPTIONS.get(getattr(getattr(args, "func", None), "__name__", ""), ()):
        if _to_stdout(getattr(args, attr, None)):
            raise SystemExit(f"error: {_STDOUT_OPTIONS[attr]} needs a regular file path here, not stdout")
    writers = ["--json"] if getattr(args, "json", None) is True else []
    writers += _stdout_artifacts(args)
    default_doc = _DEFAULT_STDOUT_DOCUMENT.get(getattr(getattr(args, "func", None), "__name__", ""))
    if writers and default_doc is not None and default_doc(args):
        writers.append(f"{args.cmd}'s own output (no -o)")
    if len(writers) > 1:
        raise SystemExit(f"error: {' and '.join(writers)} would {'both' if len(writers) == 2 else 'all'} write to "
                         "stdout; pick one")


@contextmanager
def _stdout_reserved(args: argparse.Namespace) -> Iterator[None]:
    """While an artifact option names stdout, that stream carries the artifact alone: `sys.stdout` is stderr for the
    command, so every human line - Rich prose, a report, a table - goes there, and `_write_out` writes the artifact
    to the real stdout."""
    global _artifact_stdout
    if not _stdout_artifacts(args):
        yield
        return
    _artifact_stdout, sys.stdout = sys.stdout, sys.stderr
    try:
        yield
    finally:
        sys.stdout, _artifact_stdout = _artifact_stdout, None


def _prose(output: str | os.PathLike[str] | None) -> Console:
    """Where a command's own prose goes: stderr when its artifact is written to stdout (Sol D8)."""
    return err_console if _to_stdout(output) else console


def _say(args: argparse.Namespace, markup: str, **kw: Any) -> None:
    """Human prose. Under `--json`, or with `-o /dev/stdout`, stdout carries only the machine-readable output, so
    prose moves to stderr."""
    (err_console if getattr(args, "json", False) else _prose(getattr(args, "output", None))).print(markup, **kw)


def _spec_arg(args: argparse.Namespace) -> str | None:
    """`--spec`, falling back to `PGCAGE_SPEC`."""
    return getattr(args, "spec", None) or os.environ.get("PGCAGE_SPEC", "").strip() or None


def _require_spec(args: argparse.Namespace, what: str) -> str:
    path = _spec_arg(args)
    if not path:
        raise SystemExit(f"error: {what} needs --spec <pgcage.toml> (or PGCAGE_SPEC)")
    return path


def _token_from(args: argparse.Namespace, attr: str = "token_file") -> str:
    return load_grant_token(
        token_file=getattr(args, attr, None),
        allow_k8s_symlink=bool(getattr(args, "allow_k8s_secret_symlink", False)),
    )


def _resolve_dsn(explicit: str | None, env_vars: tuple[str, ...], *, libpq_fallback: bool = False) -> str:
    if explicit:
        return explicit
    for var in env_vars:
        val = os.environ.get(var, "").strip()
        if val:
            return val
    if libpq_fallback and any(os.environ.get(v) for v in LIBPQ_ENV):
        return ""
    hint = " (or libpq PG* env vars)" if libpq_fallback else ""
    raise SystemExit(f"error: pass --dsn or set {' / '.join(env_vars)}{hint}")


def _admin_dsn(args: argparse.Namespace, libpq_fallback: bool = False, prefer_auditor: bool = False) -> str:
    vars_ = ("PGCAGE_AUDITOR_DSN", "PGCAGE_ADMIN_DSN") if prefer_auditor else ("PGCAGE_ADMIN_DSN",)
    return _resolve_dsn(getattr(args, "admin_dsn", None), vars_, libpq_fallback=libpq_fallback)


def cmd_init(args: argparse.Namespace) -> int:
    if args.preset:
        text = preset_toml_text(args.preset)
    elif args.table:
        dsn = _admin_dsn(args, libpq_fallback=True, prefer_auditor=True)
        text = introspect_init_toml(
            dsn,
            list(args.table),
            role_prefix=args.role_prefix,
            tenancy=args.tenancy,
            tenant_column=args.tenant_column,
        )
    else:
        raise SystemExit("error: pass --preset <name> or --dsn ... --table <schema.table>")
    if args.output:
        _write_out(args.output, text, "spec file")
        console.print(f"[green]Wrote spec -> {escape(str(args.output))}[/]")
    else:
        sys.stdout.write(text)
    return 0


def _worst_case_note(spec: Any, tinfo: dict[str, Any] | None, compiled_sha256: str | None, dsn: str | None,
                     grant: dict[str, Any] | None = None, tenant: str | None = None) -> dict[str, Any]:
    """Build the Worst-Case Card and print its one-line summary to stderr (stdout stays SQL or a token)."""
    limits = None
    if dsn is not None:
        seen, limits = observe_for_card(dsn, spec)
        tinfo = tinfo or seen
    card = build_worst_case_card(spec, table_info=tinfo or (None if spec.tables else {}),
                                 compiled_sha256=compiled_sha256, grant=grant, tenant=tenant, tenant_limits=limits)
    print(card_summary_line(card), file=sys.stderr)
    return card


def _print_witness(witness: dict[str, Any] | None) -> None:
    if witness and witness.get("verbs"):
        sys.stderr.write(render_witness_text(witness))


def cmd_try(args: argparse.Namespace) -> int:
    try:
        dsn, source, warns = resolve_try_dsn(args.dsn)
    except ValueError as exc:
        raise SystemExit(f"error: {sanitize_text_line(exc, 400)}") from None
    _check_output_collisions([("--json-out", args.json_out), ("--markdown-out", args.markdown_out)],
                             [("--spec", args.spec)])
    tables = tuple(args.tables or ())  # raw: the selector parser splits on commas outside double quotes
    report = run_try(
        dsn, agent_role=args.agent_role, rehearse_mode=bool(args.rehearse), spec_path=args.spec, keep=args.keep,
        timeout_ms=int(args.timeout_ms), tables=tables, max_tables=int(args.max_tables),
        role_prefix=args.role_prefix, tenant_column=args.tenant_column,
        include_untenanted=bool(args.include_untenanted), accept_exclusive_lock=bool(args.accept_exclusive_lock),
        dsn_source=source, warnings=warns,
    )
    as_json = json.dumps(report, indent=2, sort_keys=True, default=str) + "\n"
    taken: set[tuple[int, int]] = set()
    if args.json_out:
        _write_out(args.json_out, as_json, "--json-out", taken)
    if args.markdown_out:
        _write_out(args.markdown_out, _markdown_safe(render_card_markdown(report["worst_case"])), "--markdown-out", taken)
    sys.stdout.write(as_json if args.json else render_try_text(report))
    return try_exit_code(report)


def _ident(*parts: str) -> str:
    return sql.Identifier(*parts).as_string(None)


def render_journal_ddl(spec: CageSpec) -> str:
    """Starter DDL for the journal table a spec declares in `[tables.<key>.journal]`.

    The table must exist BEFORE `pgcage install` / `pgcage migrate` (both validate it and then add
    the commit-time bijection constraints themselves), so this is rendered from the spec alone: no
    database connection, no secrets.
    """
    binding = spec.journal_binding
    if binding is None:
        raise SystemExit("error: --emit journal-ddl needs a spec with a [tables.<key>.journal] section")
    from .compiler import journal_constraint_names

    key, journal = binding
    assert isinstance(journal, JournalSpec)
    receipt_fk, journal_fk, receipt_unique, journal_unique = journal_constraint_names(key)
    rel = _ident(journal.schema, journal.table)
    owner = _ident(journal.owner)
    evidence = [
        (journal.action_uid_col, "uuid"),
        (journal.tenant_col, 'text COLLATE "C"'),
        (journal.subject_key_col, 'text COLLATE "C"'),
        (journal.amount_col, "bigint"),
        (journal.claim_generation_col, "integer"),
        (journal.provider_ref_col, 'text COLLATE "C"'),
    ]
    width = max(len(_ident(c)) for c, _ in evidence)
    cols = ", ".join(_ident(c) for c, _ in evidence)
    projectors = sorted(role for role, pr in spec.projectors.items() if key in pr.bindings and role != journal.owner)
    forbidden = sorted({t.owner for t in spec.tables.values()} | set(spec.projectors))
    pkey = _ident(f"{journal.table}_pkey".encode("utf-8")[:63].decode("utf-8", errors="ignore"))
    lines = [
        f"-- pgcage {__version__} · starter journal DDL for [tables.{key}.journal] -> {journal.schema}.{journal.table}",
        f"-- spec_sha256={spec.spec_sha256}",
        "--",
        "-- Run this ONCE, BEFORE `pgcage install` (or the `pgcage migrate` that adds the journal), as a role",
        f"-- that may create the schema and hand the table to {journal.owner}:",
        "--   psql -X --single-transaction -v ON_ERROR_STOP=1 -f <this file>",
        "--",
        "-- The journal holds one row per projected action. The projector writes it in the SAME transaction as",
        "-- pgcage_api.record_projection_v1 (receipt first, then this row, then COMMIT).",
        "-- `pgcage install` / `pgcage migrate` then add, by themselves, the commit-time bijection:",
        f"--   {journal_unique}: UNIQUE ({cols}) on this table",
        f"--   {journal_fk}: FOREIGN KEY ({cols})",
        "--       REFERENCES pgcage.projection_receipts (journal_action_uid, journal_tenant_id, journal_subject_key,",
        "--                                              journal_amount, journal_claim_generation, journal_provider_ref)",
        f"--   {receipt_unique} / {receipt_fk}: the mirror-image UNIQUE and FOREIGN KEY on the receipt side",
        "--   Both foreign keys are MATCH FULL DEFERRABLE INITIALLY DEFERRED: at COMMIT a receipt without its",
        "--   posting, a posting without its receipt, or any difference in the six evidence values fails (23503).",
        "--",
        "-- Contract verified by install, migrate and `pgcage check` (keep it that way afterwards):",
        f"--   * a permanent, ordinary table (not partitioned, no inheritance) owned by {journal.owner}",
        "--   * the six evidence columns below: NOT NULL, not generated, text columns COLLATE \"C\"",
        "--   * the schema is NOT owned by a bound-table owner or an enrolled projector"
        + (f" ({', '.join(forbidden)})" if forbidden else ""),
        "--   * no PUBLIC privileges, no triggers, no rules, no row-level security on the table",
        "--   * rows are inserted by projectors only; nobody updates or deletes a posting",
        "--",
        f"-- The owner role must already exist (for example: CREATE ROLE {owner} NOLOGIN;). It may not be a cage",
        "-- role, an enrolled projector, or the owner of a bound table.",
        "",
    ]
    if journal.schema != "public":
        lines.append(f"CREATE SCHEMA IF NOT EXISTS {_ident(journal.schema)} AUTHORIZATION {owner};")
    # The owner builds the evidence UNIQUE index there at install (PostgreSQL 15+ gives PUBLIC no CREATE on public).
    lines.append(f"GRANT CREATE ON SCHEMA {_ident(journal.schema)} TO {owner};")
    lines.append(f"CREATE TABLE {rel} (")
    for col, col_type in evidence:
        lines.append(f"  {_ident(col):<{width}}  {col_type:<17} NOT NULL,")
    lines.append(f"  CONSTRAINT {pkey} PRIMARY KEY ({_ident(journal.action_uid_col)})")
    lines.append(");")
    lines.append(f"ALTER TABLE {rel} OWNER TO {owner};")
    lines.append(f"REVOKE ALL ON TABLE {rel} FROM PUBLIC;")
    if projectors:
        lines.append("")
        lines.append(f"-- Projectors enrolled for binding {key!r} post rows; they never update or delete them.")
        for role in projectors:
            if journal.schema != "public":
                lines.append(f"GRANT USAGE ON SCHEMA {_ident(journal.schema)} TO {_ident(role)};")
            lines.append(f"GRANT INSERT, SELECT ON TABLE {rel} TO {_ident(role)};")
    return "\n".join(lines) + "\n"


_SINGLE_TX_GUARD = (
    "SELECT pg_catalog.set_config('pgcage.plan_single_tx', 'on', true);\n"
    "DO $pgcage_single_tx$ BEGIN\n"
    "  IF pg_catalog.current_setting('pgcage.plan_single_tx', true) IS DISTINCT FROM 'on' THEN\n"
    "    RAISE EXCEPTION 'this pgcage plan file must be applied in ONE transaction: "
    "psql -X --single-transaction -v ON_ERROR_STOP=1 -f <file>' USING ERRCODE = '25001';\n"
    "  END IF;\n"
    "END $pgcage_single_tx$;\n"
)


def plan_file_text(filename: str, body: str, *, own_transaction: bool = False, note: str = "") -> str:
    """One exported `--out-dir` SQL file: how to apply it, then the SQL.

    The split install files have no BEGIN/COMMIT of their own, and they pin `search_path` and
    `createrole_self_grant` with transaction-local settings. Applied statement by statement they would
    lose both pins and could stop half-way, so the header says how to run them and a two-statement
    guard refuses to continue outside a single transaction (with `-v ON_ERROR_STOP=1` nothing is
    applied at all). A plain-format migration brings its own `BEGIN ... COMMIT` and gets the header only.
    """
    flags = "-X -v ON_ERROR_STOP=1" if own_transaction else "-X --single-transaction -v ON_ERROR_STOP=1"
    head = [
        f"-- pgcage {__version__} · {filename}" + (f" · {note}" if note else ""),
        "-- Apply with:",
        f"--   psql {flags} -f {filename}",
        "--     -X                    do not read ~/.psqlrc (it can turn AUTOCOMMIT off or ON_ERROR_ROLLBACK on)",
    ]
    if own_transaction:
        head.append("--     (no --single-transaction: this file has its own BEGIN ... COMMIT)")
    else:
        head.append("--     --single-transaction  all or nothing: this file has no BEGIN/COMMIT of its own, and its")
        head.append("--                           search_path / createrole_self_grant pins are transaction-local")
    head.append("--     -v ON_ERROR_STOP=1    stop at the first error instead of running the rest of the file")
    head.append("-- Passwords come from ~/.pgpass, PGSERVICE or PGPASSWORD, never from the command line.")
    text = "\n".join(head) + "\n"
    if not own_transaction:
        text += _SINGLE_TX_GUARD
    return text + body


def _introspect_phantom_catalog(dsn: str | None, spec: CageSpec) -> Any:
    """Introspect live phantom tables (required for emitting executable phantom SQL — Sol P0-01)."""
    if not spec.phantom_enabled:
        return None
    if not dsn:
        raise SystemExit(
            "error: [phantom] plans require a live database connection (--admin-dsn, PGCAGE_ADMIN_DSN, "
            "or PGCAGE_AUDITOR_DSN) to introspect live column types, PKs, triggers, and RLS posture"
        )
    with psycopg.connect(dsn, autocommit=True) as conn:
        return introspect_phantom_tables(conn, spec)


def _introspect_tables(dsn: str, spec: CageSpec) -> dict[str, Any]:
    """`introspect_spec_tables`, with the next step spelled out when the declared journal is not there yet
    (plan, install and migrate all validate the journal table before they do anything else)."""
    try:
        return introspect_spec_tables(dsn, spec)
    except SpecError as exc:
        if spec.journal_binding is not None and str(exc).startswith("journal "):
            raise SystemExit(
                f"error: {exc}\nhint: the journal table must exist before plan, install or migrate. Create it from "
                "`pgcage plan --spec <pgcage.toml> --emit journal-ddl` (rendered from the spec alone; no database needed)"
            ) from None
        raise


def _clamp_kw(args: argparse.Namespace) -> dict[str, bool]:
    """`{"clamp_overrides": True}` when `--clamp-overrides` was passed, otherwise nothing.

    The keyword is passed only when asked for, so this CLI also works with a migrator that does not
    know it. Asking for it there is a plain error, never a `TypeError` traceback.
    """
    if not getattr(args, "clamp_overrides", False):
        return {}
    params = inspect.signature(plan_spec_migration).parameters
    if "clamp_overrides" not in params and not any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        raise SystemExit("error: --clamp-overrides is not supported by the migrator of this pgcage build "
                         f"({__version__}); nothing was planned or applied")
    return {"clamp_overrides": True}


def _write_descriptor(path: str | os.PathLike[str], descriptor: dict[str, Any],
                      taken: set[tuple[int, int]] | None = None) -> None:
    # The same bytes the MCP server hashes: `sha256sum` of this file is its `pgcage/descriptor_sha256`.
    _write_out(path, descriptor_json_text(descriptor), "--descriptor-out", taken)


_LIVE_HEAD_SQL = (
    "SELECT r.rev, pg_catalog.encode(r.spec_sha256, 'hex'), pg_catalog.encode(r.compiled_sha256, 'hex') "
    "FROM pgcage.spec_revisions r ORDER BY r.rev DESC LIMIT 1"
)


@contextmanager
def _locked_live_head(dsn: str) -> Iterator[tuple[int, str, str] | None]:
    """`(rev, spec_sha256, compiled_sha256)` of the live cage (None when the database has none), read under ACCESS
    SHARE on `pgcage.coord_lock`, held until the block ends: a migration commits under ACCESS EXCLUSIVE on it, so
    the head stays the live one meanwhile. The transaction is rolled back. A login that may not read the cage's
    metadata itself - the ADMIN-only installer (`INHERIT FALSE, SET FALSE`) - reads as the cage owner, through a
    transient SET edge it grants itself and revokes again before the read returns."""
    with psycopg.connect(dsn, prepare_threshold=None, connect_timeout=10) as conn:
        try:
            conn.execute("SET LOCAL search_path = pg_catalog, pg_temp")
            row = conn.execute(  # by OID: resolving a name in a schema this login may not use raises 42501
                "SELECT pg_get_userbyid(n.nspowner)::text, has_schema_privilege(n.oid, 'USAGE') "
                "AND has_table_privilege(r.oid, 'SELECT') AND has_table_privilege(l.oid, 'SELECT'), "
                "pg_has_role(n.nspowner, 'SET') FROM pg_namespace n "
                "JOIN pg_class r ON r.relnamespace = n.oid AND r.relname = 'spec_revisions' "
                "JOIN pg_class l ON l.relnamespace = n.oid AND l.relname = 'coord_lock' "
                "WHERE n.nspname = 'pgcage'").fetchone()
            if row is None:
                yield None
                return
            owner, direct, can_set = row
            if not direct:
                if not can_set:
                    conn.execute(sql.SQL("GRANT {} TO CURRENT_USER WITH INHERIT FALSE, SET TRUE GRANTED BY CURRENT_USER")
                                 .format(sql.Identifier(owner)))
                conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(owner)))
            conn.execute("LOCK TABLE ONLY pgcage.coord_lock IN ACCESS SHARE MODE")
            head = conn.execute(_LIVE_HEAD_SQL).fetchone()
            if not direct:
                conn.execute("RESET ROLE")
                if not can_set:
                    conn.execute(sql.SQL("REVOKE {} FROM CURRENT_USER GRANTED BY CURRENT_USER").format(sql.Identifier(owner)))
            yield (int(head[0]), str(head[1]), str(head[2])) if head else None
        finally:
            conn.rollback()


def _live_head(dsn: str) -> tuple[int, str, str] | None:
    """`(rev, spec_sha256, compiled_sha256)` of the live cage, or None when the database has none."""
    with _locked_live_head(dsn) as head:
        return head


def _descriptor_spec_rev(args: argparse.Namespace, comp: Any, dsn: str | None) -> int | None:
    """The revision a descriptor written by `pgcage plan` (without --from-lock) is checked against.

    The live cage is consulted when a DSN is at hand (a table-bound spec always has one; for a
    zero-table spec only an explicit `--dsn` / PGCAGE_AUDITOR_DSN / PGCAGE_ADMIN_DSN counts, so offline
    planning stays offline): when its head runs exactly this spec and compiled SQL, the descriptor
    takes the head's revision, which is what a cage that has been migrated needs. None (revision 1,
    a fresh install) otherwise; for an older revision use `plan --from-lock` or the descriptor
    `pgcage migrate --descriptor-out` wrote.
    """
    if dsn is None and (args.admin_dsn or os.environ.get("PGCAGE_AUDITOR_DSN") or os.environ.get("PGCAGE_ADMIN_DSN")):
        dsn = _admin_dsn(args, prefer_auditor=True)
    if dsn is None:
        err_console.print("note: no database consulted, so the descriptor is for revision 1 (a fresh install); "
                          "for a migrated cage pass --dsn")
        return None
    try:
        head = _live_head(dsn)
    except psycopg.Error as exc:
        raise SystemExit(f"error: cannot read the live spec revision: {sanitize_psycopg_error(exc)}") from None
    if head is None:
        return None
    rev, spec_sha, compiled_sha = head
    if (spec_sha, compiled_sha) == (comp.spec.spec_sha256, comp.compiled_sha256):
        return rev
    err_console.print(f"note: the live cage (rev {rev}) runs a different spec or compiled SQL, so the descriptor is "
                      "for revision 1 (a fresh install)")
    return None


def _migration_role_options(args: argparse.Namespace, lock: dict[str, Any]) -> dict[str, Any]:
    env = lock.get("environment", {})
    return {
        "external_roles": not env.get("roles_managed", True) if args.external_roles is None else args.external_roles,
        "owner_mode": args.owner_mode or env.get("owner_mode", "set_role"),
        "role_creator": getattr(args, "role_creator", None) or env.get("role_creator"),
    }


def _previous_table_info(args: argparse.Namespace, dsn: str | None, old_spec: CageSpec) -> dict[str, Any] | None:
    """Catalog facts for the bindings of the PREVIOUS spec, which its worst-case card is judged on (the new
    spec's facts lack a table or column the migration removes, and would report that card 'clear').

    None when any of them can no longer be observed (or no database is configured): that card then says
    its exposure is unknown instead of claiming it was clear."""
    if not old_spec.tables:
        return {}
    try:
        return introspect_spec_tables(dsn or _admin_dsn(args, libpq_fallback=True, prefer_auditor=True), old_spec)
    except (SystemExit, SpecError, psycopg.Error):
        return None


def cmd_plan(args: argparse.Namespace) -> int:
    # W17 CD-10: combinations that used to drop one of the outputs silently.
    out_dir, emit = getattr(args, "out_dir", None), getattr(args, "emit", "all")
    if emit == "journal-ddl" and (out_dir or getattr(args, "descriptor_out", None)):
        raise SystemExit("error: --emit journal-ddl prints only the starter journal DDL (-o or stdout); "
                         "omit --out-dir / --descriptor-out")
    if out_dir and getattr(args, "output", None):
        raise SystemExit("error: --out-dir and -o/--output are exclusive (--out-dir writes the whole split plan)")
    if out_dir and emit != "all":
        raise SystemExit("error: --out-dir writes every part of the plan; omit --emit (or drop --out-dir)")
    from_lock = getattr(args, "from_lock", None)
    if from_lock:
        if args.emit != "all":
            raise SystemExit("error: --from-lock determines the SQL; omit --emit")
    elif getattr(args, "format", "plain") != "plain":  # W16 CD-7b: it was silently ignored
        raise SystemExit("error: --format applies to a migration plan (pass --from-lock <pgcage.lock.json>)")
    # W16 CD-7a: one inode set per plan, so --descriptor-out, --out-dir and -o never overwrite each other's files.
    taken: set[tuple[int, int]] = set()
    if getattr(args, "emit", None) == "journal-ddl":
        ddl = render_journal_ddl(load_spec(_require_spec(args, "--emit journal-ddl")))
        if args.output:
            _write_out(args.output, ddl, "--output")
            _prose(args.output).print(f"[green]Wrote starter journal DDL -> {escape(str(args.output))}[/]")
        else:
            sys.stdout.write(ddl)
        return 0
    if getattr(args, "clamp_overrides", False) and not getattr(args, "from_lock", None):
        raise SystemExit("error: --clamp-overrides applies to a migration plan (pass --from-lock <pgcage.lock.json>)")
    spec_path = _require_spec(args, "plan --from-lock" if from_lock else "plan")
    if spec_path:
        spec = load_spec(spec_path)
        tinfo = {}
        dsn = None
        if spec.tables:
            dsn = _admin_dsn(args, libpq_fallback=True, prefer_auditor=True)
            tinfo = _introspect_tables(dsn, spec)
        if from_lock:
            old_lock = read_manifest_v7(from_lock)
            old_spec = parse_canonical_spec(old_lock["spec_canonical"])
            try:
                mig = plan_spec_migration(
                    old_spec, spec,
                    from_rev=int(old_lock["compiled"]["spec_rev"]),
                    table_info=tinfo,
                    installer_role=(getattr(args, "installer_role", None)
                                    or old_lock.get("environment", {}).get("installer")),
                    **_migration_role_options(args, old_lock),
                    allow_loosening=bool(args.allow_loosening),
                    reason=args.reason or "",
                    fmt=args.format,
                    **_clamp_kw(args),
                )
            except MigrationError as exc:
                _print_witness(exc.witness)  # advisory evidence for the reviewer; the refusal stands
                raise
            _print_witness(mig.witness)
            new_card = _worst_case_note(spec, tinfo, mig.new_compiled_sha256, dsn if spec.tables else None)
            old_card = build_worst_case_card(old_spec, table_info=_previous_table_info(args, dsn, old_spec))
            # The descriptor of the NEW revision is written whichever way the SQL is delivered (it used to be
            # written only with --out-dir, so `--from-lock --descriptor-out -o plan.sql` silently wrote nothing).
            if args.descriptor_out:
                _write_descriptor(args.descriptor_out, reviewed_descriptor(mig.compiled), taken)
            if args.out_dir:
                # W13 CD-3: `_write_out` creates the directory itself, after its symlink / workspace checks; every
                # owner name becomes one sanitized path component, and no file of this plan overwrites another.
                od = Path(args.out_dir)
                mig_name = f"migrate_rev_{mig.from_rev}_to_{mig.to_rev}.sql"
                plain = args.format == "plain"
                # Migration tools parse their own markers at the top of the file, so only the plain format gets a
                # psql header (it carries its own BEGIN ... COMMIT).
                _write_out(od / mig_name,
                           plan_file_text(mig_name, mig.sql, own_transaction=True,
                                          note=f"forward-only migration rev {mig.from_rev} -> {mig.to_rev}")
                           if plain else mig.sql, mig_name, taken)
                _write_out(od / f"migrate_rev_{mig.from_rev}_to_{mig.to_rev}.plan.md",
                           mig.plan_markdown + "\n" + render_card_markdown(new_card, base=old_card), "plan.md", taken)
                _write_out(od / "worstcase.json", _json_text(new_card), "worstcase.json", taken)
                _write_descriptor(od / "pgcage.descriptor.json", reviewed_descriptor(mig.compiled), taken)
                # The migrator wraps these in their own BEGIN ... COMMIT (plain format).
                if mig.new_roles_sql:
                    _write_out(od / "01_new_roles.sql",
                               plan_file_text("01_new_roles.sql", mig.new_roles_sql, own_transaction=True,
                                              note="roles added by this migration"),
                               "01_new_roles.sql", taken)
                for own, og in mig.new_owner_grants_sql.items():
                    name = _owner_grants_name(od, own)
                    _write_out(od / name, plan_file_text(name, og, own_transaction=True,
                                                         note=f"apply as table owner {own}"), name, taken)
                console.print(f"[green]Wrote migration rev {mig.from_rev} -> {mig.to_rev} ({mig.diff.max_severity}) to {escape(str(od))}[/]")
            elif args.output:
                _write_out(args.output, mig.sql, "--output", taken)
                _prose(args.output).print(f"[green]Wrote migration rev {mig.from_rev} -> {mig.to_rev} -> "
                                          f"{escape(str(args.output))}[/]")
            else:
                sys.stdout.write(mig.sql)
            return 0

        pcat = None
        if spec.phantom_enabled:
            p_dsn = dsn or (
                _admin_dsn(args, prefer_auditor=True)
                if (getattr(args, "admin_dsn", None) or os.environ.get("PGCAGE_AUDITOR_DSN") or os.environ.get("PGCAGE_ADMIN_DSN"))
                else None
            )
            pcat = _introspect_phantom_catalog(p_dsn, spec)
        comp = compile_spec(
            spec,
            table_info=tinfo,
            phantom_catalog=pcat,
            external_roles=bool(args.external_roles),
            owner_mode=args.owner_mode or "set_role",
            installer_role=getattr(args, "installer_role", None),
            role_creator=getattr(args, "role_creator", None),
        )
        if args.descriptor_out or args.out_dir:
            descriptor = reviewed_descriptor(comp, spec_rev=_descriptor_spec_rev(args, comp, dsn))
        if args.descriptor_out:
            _write_descriptor(args.descriptor_out, descriptor, taken)
        card = _worst_case_note(spec, tinfo, comp.compiled_sha256, dsn if spec.tables else None)
        if args.out_dir:
            od = Path(args.out_dir)  # W13 CD-3: created by `_write_out` after its checks; see the migrate branch
            note = f"compiled_sha256={comp.compiled_sha256}"
            _write_out(od / "worstcase.json", _json_text(card), "worstcase.json", taken)
            _write_out(od / "01_roles.sql", plan_file_text("01_roles.sql", comp.roles_sql, note=note), "01_roles.sql", taken)
            _write_out(od / "01_roles_contract.json", json.dumps(comp.roles_contract, indent=2, sort_keys=True) + "\n",
                       "01_roles_contract.json", taken)
            for own, og in comp.owner_grants_sql.items():
                name = _owner_grants_name(od, own)
                _write_out(od / name, plan_file_text(name, og, note=f"apply as table owner {own}"), name, taken)
            _write_out(od / "03_schema.sql", plan_file_text("03_schema.sql", comp.schema_sql, note=note), "03_schema.sql",
                       taken)
            _write_descriptor(od / "pgcage.descriptor.json", descriptor, taken)
            if spec.journal_binding is not None:
                _write_out(od / "00_journal.sql", render_journal_ddl(spec), "00_journal.sql", taken)
            if comp.phantom_s4_sql:
                _write_out(
                    od / "04_phantom_s4_superuser.sql",
                    plan_file_text("04_phantom_s4_superuser.sql", comp.phantom_s4_sql, note="apply once as superuser"),
                    "04_phantom_s4_superuser.sql",
                    taken,
                )
            console.print(f"[green]Wrote split install plan -> {escape(str(od))}[/] (compiled_sha256={comp.compiled_sha256[:12]})")
            return 0

        emit = args.emit
        if emit == "roles":
            out = comp.roles_sql
        elif emit == "owner-grants":
            out = "\n\n".join(comp.owner_grants_sql.values())
        elif emit == "schema":
            out = comp.schema_sql
        else:
            out = comp.full_install_sql
        if args.output:
            _write_out(args.output, out, "--output", taken)
            _prose(args.output).print(f"[green]Wrote plan ({emit}) -> {escape(str(args.output))}[/]")
        else:
            sys.stdout.write(out)
        return 0
    return 0


def secret_paths(prefix: str, secrets_dir: str) -> dict[str, Path]:
    d = Path(secrets_dir)
    return {kind: d / f"{prefix}_{kind}.json" for kind in LOGIN_KINDS}


def staged_path(path: Path) -> Path:
    return path.with_name(f".{path.name}.staged")


def _report_unpublished(what: str, staged: dict[str, Path], final: dict[str, Path]) -> None:
    """After a database change COMMITTED but its credential files could not all be published: the
    recovery map, so the only copies of the new passwords are never silently orphaned."""
    print(f"pgcage: {what} COMMITTED, but not every credential file could be published:", file=sys.stderr)
    for kind, src in staged.items():
        if os.path.lexists(src):
            print(f"  move {str(src)!r} -> {str(final[kind])!r}", file=sys.stderr)
        else:
            print(f"  published {str(final[kind])!r}", file=sys.stderr)


def publish_secret_files(staged: dict[str, Path], final: dict[str, Path], *, what: str = "the install") -> dict[str, Path]:
    """Publish staged credential files under their final names (never overwriting, never following a
    symlink), in a directory that is re-verified private first. Called only after the COMMIT."""
    try:
        if final:
            create_secrets_dir_durable(next(iter(final.values())).parent)
        for kind, src in staged.items():
            try:
                os.link(src, final[kind], follow_symlinks=False)
            except OSError as exc:  # W12 CD-11: no hard links here: an exclusive create (never overwrites, mode 0600)
                if exc.errno not in _NO_HARDLINK_ERRNOS:
                    raise
                with os.fdopen(os.open(src, os.O_RDONLY | os.O_NOFOLLOW), "rb") as fh:
                    write_secret_file_atomic(final[kind], fh.read())
            os.unlink(src)
        if final:
            _fsync_dir_durable(next(iter(final.values())).parent)
    except BaseException:
        _report_unpublished(what, staged, final)
        raise
    return final


def _login_secret_body(role: str, password: str, prefix: str) -> str:
    return json.dumps({"role": role, "password": password, "role_prefix": prefix}, indent=2)


def stage_login_secrets(prefix: str, secrets_dir: Path, passwords: dict[str, str], *,
                        suffix: str = "staged") -> dict[str, Path]:
    """Stage one mode-0600 secret file per login kind as `.<prefix>_<kind>.json.<suffix>`.

    Every file goes through `tokens.write_secret_file_atomic`: created `O_EXCL|O_NOFOLLOW` with mode
    0600, fsynced, published by an atomic hard link, and the (private, verified) directory fsynced.
    Nothing is overwritten. On any failure every file staged by this call is removed again.
    """
    staged: dict[str, Path] = {}
    try:
        for kind, password in passwords.items():
            final = secrets_dir / f"{prefix}_{kind}.json"
            target = final.with_name(f".{final.name}.{suffix}")
            write_secret_file_atomic(target, _login_secret_body(f"{prefix}_{kind}", password, prefix),
                                     require_private_dir=True)
            staged[kind] = target
    except BaseException:
        discard_staged_secrets(staged, secrets_dir)
        raise
    return staged


def discard_staged_secrets(staged: dict[str, Path], secrets_dir: Path) -> None:
    for path in staged.values():
        path.unlink(missing_ok=True)
    try:
        _fsync_dir_durable(secrets_dir)
    except OSError:
        pass


def cmd_install(args: argparse.Namespace) -> int:
    spec = load_spec(_require_spec(args, "install"))
    dsn = _admin_dsn(args)
    tinfo = _introspect_tables(dsn, spec) if spec.tables else {}
    pcat = _introspect_phantom_catalog(dsn, spec) if spec.phantom_enabled else None
    comp = compile_spec(
        spec,
        table_info=tinfo,
        phantom_catalog=pcat,
        external_roles=bool(args.external_roles),
        owner_mode=args.owner_mode,
        installer_role=getattr(args, "installer_role", None),
        role_creator=getattr(args, "role_creator", None),
    )
    ph_login_keys = tuple(sorted(spec.phantom.logins.keys())) if (spec.phantom_enabled and spec.phantom) else ()
    if not args.external_roles:
        if not args.secrets_dir:
            raise SystemExit("error: --secrets-dir is required unless --external-roles is passed")
        # Created 0700 (every new component fsynced); an existing directory must be private and not a symlink.
        sec_dir = create_secrets_dir_durable(args.secrets_dir)
        paths = secret_paths(spec.role_prefix, str(sec_dir))
        for lkey in ph_login_keys:
            kind = f"phantom_{lkey}"
            paths[kind] = sec_dir / f"{spec.role_prefix}_{kind}.json"
        clash = [str(p) for p in [*paths.values(), *(staged_path(x) for x in paths.values())] if os.path.lexists(p)]
        if clash:
            raise SystemExit(f"error: refusing to overwrite existing secret files: {', '.join(clash)}")
        # W14 CD-5: the descriptor must never be published over (or staged as) a login secret file.
        if args.descriptor_out and not _to_stdout(args.descriptor_out):
            d_parent, d_name = _check_ci_destination("--descriptor-out", args.descriptor_out)
            reserved = {p.name for p in paths.values()} | {staged_path(p).name for p in paths.values()}
            if d_name in reserved and os.path.realpath(d_parent) == os.path.realpath(sec_dir):
                raise SystemExit("error: --descriptor-out collides with a reserved login secret file in --secrets-dir")
    # `--descriptor-out` is checked and staged BEFORE the install: a refused destination costs nothing, and
    # once the install commits the descriptor is published by one rename. Stdout (`-`) gets it after COMMIT.
    to_stream = _to_stdout(args.descriptor_out)
    desc = (_stage_migration_descriptor(args.descriptor_out, reviewed_descriptor(comp))
            if args.descriptor_out and not to_stream else None)

    def publish_descriptor() -> None:
        if to_stream:
            _write_descriptor(args.descriptor_out, reviewed_descriptor(comp))
        if desc is not None:
            try:
                _rename_staged_descriptor(args.descriptor_out, *desc)
            except BaseException:
                _descriptor_recovery_note("the install", *desc)
                raise

    def discard_descriptor(exc: BaseException) -> None:
        if desc is None:
            return
        if isinstance(exc, InstallCommitUncertain):
            print(f"pgcage: if the install committed, move the staged descriptor {str(desc[0])!r} to "
                  f"{str(desc[1])!r}", file=sys.stderr)
        else:
            desc[0].unlink(missing_ok=True)

    if args.external_roles:
        try:
            install_v5(dsn, comp, None, external_roles=True)
        except BaseException as exc:
            discard_descriptor(exc)
            raise
        publish_descriptor()
        _worst_case_note(spec, tinfo, comp.compiled_sha256, None)
        console.print(f"[green]Installed pgcage {__version__} (external-roles mode, prefix={spec.role_prefix}, "
                      f"compiled={comp.compiled_sha256[:12]}).[/]")
        return 0
    passwords = LoginPasswords.generate(phantom_login_keys=ph_login_keys)
    pw_map = {k: getattr(passwords, k) for k in LOGIN_KINDS}
    for lkey in ph_login_keys:
        pw_map[f"phantom_{lkey}"] = passwords.phantom[lkey]
    try:
        staged = stage_login_secrets(spec.role_prefix, sec_dir, pw_map)
    except BaseException as exc:
        discard_descriptor(exc)
        raise
    try:
        install_v5(dsn, comp, passwords, external_roles=False)
    except InstallCommitUncertain as exc:
        discard_descriptor(exc)
        names = ", ".join(str(f) for f in staged.values())
        raise SystemExit(
            f"error: {exc}\nThe staged credentials were KEPT: {names}\nIf the roles {spec.role_prefix}_exec ... exist "
            f"(pgcage lock --spec ... succeeds), rename each .<name>.staged file to <name>; otherwise delete them and "
            f"re-run pgcage install --spec ..."
        ) from None
    except BaseException as exc:
        discard_staged_secrets(staged, sec_dir)
        discard_descriptor(exc)
        raise
    written = publish_secret_files(staged, paths)
    publish_descriptor()
    _worst_case_note(spec, tinfo, comp.compiled_sha256, None)
    console.print(f"[green]Installed pgcage {__version__} (prefix={spec.role_prefix}, {len(comp.roles.all)} roles, "
                  f"compiled={comp.compiled_sha256[:12]}).[/] Secrets: " + ", ".join(escape(str(p)) for p in written.values()))
    return 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    dsn = _admin_dsn(args)
    spec = load_spec(_require_spec(args, "uninstall"))
    uninstall_v5(
        dsn,
        spec,
        drop_roles=bool(args.drop_roles),
        force=bool(args.force),
        owner_mode=args.owner_mode,
    )
    console.print(
        f"[green]Uninstalled pgcage (role prefix {spec.role_prefix}, drop_roles={bool(args.drop_roles)}).[/]"
    )
    return 0


def _diff_v7_locks(old: dict[str, Any], new: dict[str, Any], con: Console | None = None) -> None:
    con = con or console
    oc, nc = old.get("compiled", {}), new.get("compiled", {})
    old_rd = oc.get("routine_digests", {})
    new_rd = nc.get("routine_digests", {})
    added_r = sorted(set(new_rd) - set(old_rd))
    removed_r = sorted(set(old_rd) - set(new_rd))
    changed_r = sorted(k for k in set(old_rd) & set(new_rd) if old_rd[k] != new_rd[k])
    con.print(
        f"[bold]pgcage lock --diff (v7):[/] rev {escape(oc.get('spec_rev'))} -> {escape(nc.get('spec_rev'))} · "
        f"spec {escape(str(oc.get('spec_sha256', ''))[:12])} -> {escape(str(nc.get('spec_sha256', ''))[:12])} · "
        f"compiled {escape(str(oc.get('compiled_sha256', ''))[:12])} -> {escape(str(nc.get('compiled_sha256', ''))[:12])}",
        soft_wrap=True, highlight=False,
    )
    con.print(
        f"  routines: +{len(added_r)} added, -{len(removed_r)} removed, ~{len(changed_r)} changed"
    )
    for label, items in (("added", added_r), ("removed", removed_r), ("changed", changed_r)):
        if items:
            con.print(f"    {label}: {escape(', '.join(items[:10]))}" + (f" (+{len(items) - 10} more)" if len(items) > 10 else ""),
                      soft_wrap=True, highlight=False)
    # W15 CD-7a: the environment baseline (role settings, limits, admins, identity, ...) and the other compiled
    # facts are blessed by the lock too; name every changed key (and a changed dict's changed subkeys).
    for section, a, b, skip in (("environment", old.get("environment") or {}, new.get("environment") or {}, ()),
                                ("compiled", oc, nc, ("spec_rev", "spec_sha256", "compiled_sha256", "routine_digests"))):
        changed = []
        for k in sorted(k for k in set(a) | set(b) if k not in skip and a.get(k) != b.get(k)):
            va, vb = a.get(k), b.get(k)
            subs = (sorted(x for x in set(va) | set(vb) if va.get(x) != vb.get(x))
                    if section == "environment" and isinstance(va, dict) and isinstance(vb, dict) else [])
            changed.append(f"{k} [{', '.join(subs[:5])}{', …' if len(subs) > 5 else ''}]" if subs else k)
        if changed:
            con.print(f"  {section}: {len(changed)} changed ({escape(', '.join(changed[:10]))}"
                      + (f", +{len(changed) - 10} more" if len(changed) > 10 else "") + ")",
                      soft_wrap=True, highlight=False)


def cmd_lock(args: argparse.Namespace) -> int:
    dsn = _admin_dsn(args, prefer_auditor=True)
    con = err_console if getattr(args, "json", False) else console
    spec = load_spec(_require_spec(args, "lock"))
    manifest = capture_manifest_v7(dsn, spec)
    if args.diff:
        old = read_manifest_v7(args.diff)
        _diff_v7_locks(old, manifest, con)
    c = manifest["compiled"]
    if not args.dry_run:
        _write_out(args.output, json.dumps(manifest, indent=2, sort_keys=True) + "\n", "lock file")
        con.print(f"[green]Wrote {escape(str(args.output))} ({LOCK_FORMAT_V7})[/]: rev={c['spec_rev']}, "
                  f"spec={c['spec_sha256'][:12]}, compiled={c['compiled_sha256'][:12]}, "
                  f"{len(c['routine_digests'])} routines (metadata-only capture)")
    if args.json:
        _emit_json({"format": LOCK_FORMAT_V7, "output": None if args.dry_run else str(args.output),
                    "dry_run": bool(args.dry_run), "spec_rev": c["spec_rev"], "spec_sha256": c["spec_sha256"],
                    "compiled_sha256": c["compiled_sha256"], "routines": len(c["routine_digests"])})
    return 0


def _sample(items: list[Any], label: Any = str) -> str:
    shown = [escape(str(label(x))) for x in items[:SAMPLE]]
    more = f" … +{len(items) - SAMPLE} more" if len(items) > SAMPLE else ""
    return ", ".join(shown) + more if shown else "-"


def render_audit(report: AuditReport, con: Console | None = None) -> None:
    m, inv = report.meta, report.inventory

    def out(text: str) -> None:
        (con or console).print(text, soft_wrap=True, highlight=False)

    for w in report.warnings:
        out(f"[bold yellow]warning:[/] {escape(w)}")
    out(f"[bold]pgcage audit[/] · database {escape(m['database'])} · PostgreSQL {m['server_version']} · {m['transaction']} · "
        f"xid assigned: {m['xid_assigned']} · snapshot {m['snapshot_ms']:.1f} ms")
    out(f"[dim]{inv['tables']} tables ({escape(', '.join(f'{k} {v}' for k, v in inv['tables_by_schema'].items())) or '-'}) · "
        f"{inv['views']} views · {inv['policies']} policies · {inv['routines']} routines "
        f"({inv['extension_owned_routines']} extension-owned) · extensions: {escape(', '.join(inv['extensions'])) or '-'} · "
        f"principals: {escape(', '.join(m['audited_principals']))}[/]")
    style = {"OK": "[bold green]OK  [/]", "WARN": "[bold yellow]WARN[/]", "INFO": "[bold cyan]INFO[/]"}

    def head(rule, text: str) -> None:
        out(f"{style[rule.status]} [bold]{rule.code}[/] {text}")

    def detail(label: str, items: list[Any], fmt: Any = str) -> None:
        if items:
            out(f"       {label} ({len(items)}): {_sample(items, fmt)}")

    a1, a2, a3, a4 = (report.rule(c) for c in ("A1_RLS_POSTURE", "A2_GRANT_EXPOSURE", "A3_SECDEF_HYGIENE",
                                                 "A4_CASCADE_AND_TRIGGERS"))
    s1, f1 = a1.summary, a1.findings
    head(a1, f"{s1['tables']} tables · {s1['rls_enabled']} with RLS · {s1['without_rls']} without "
             f"({s1['without_rls_high_write']} HIGH write / {s1['without_rls_warn_read_or_default']} WARN read / "
             f"{s1['without_rls_info_unexposed']} INFO unexposed) · {s1['unconditional_policies']} unconditional "
             f"({s1['unconditional_write_policies']} write / {s1['unconditional_select_policies']} select) · "
             f"{s1['security_definer_views_bypassing_rls']} definer views · {s1['table_owner_rls_bypass']} owner bypass")
    detail("without RLS (HIGH write)", f1["tables_without_rls_high"], lambda x: f"{x['relation']} ({'/'.join(x['principals'])})")
    detail("without RLS (WARN read/default)", f1["tables_without_rls_warn"], lambda x: f"{x['relation']} ({x['exposure']})")
    detail("without RLS (INFO unexposed)", f1["tables_without_rls_info"])
    detail("RLS on, 0 policies", f1["rls_enabled_zero_policies"])
    detail("security_invoker=false views bypassing RLS", f1["security_definer_views_bypassing_rls"],
           lambda v: f"{v['view']} -> {','.join(v['bypasses_rls_on'])}")
    detail("table-owner RLS bypass", f1["table_owner_rls_bypass"], lambda b: f"{b['relation']} (owner {b['owner']})")
    detail("unconditional", f1["unconditional_policies"],
           lambda p: f"{p['policy']} [{p['access_kind']} {p['cmd']} {', '.join(p.get('clauses') or [])}] for {'/'.join(p['applies_to'])}")

    head(a2, "effective reach, SET ROLE paths, and capabilities of PUBLIC and audited roles")
    for who, p in a2.findings.items():
        bits = [f"SELECT {p['reach']['SELECT']}", f"writes {len(p['direct_writes'])} ({len(p['unguarded_writes'])} unguarded)"]
        if p["rls_bypassing_privileges"]:
            bits.append(f"[bold red]TRUNCATE RLS bypass on {len(p['rls_bypassing_privileges'])} tables[/]")
        if p["elevated_table_capabilities"]:
            bits.append(f"[bold yellow]TRIGGER/MAINTAIN on {len(p['elevated_table_capabilities'])} tables[/]")
        if p["set_role_escalations"]:
            bits.append(f"[bold red]SET ROLE escalations: {len(p['set_role_escalations'])}[/]")
        if p["schema_create"]:
            bits.append(f"[bold red]CREATE on schema {escape(', '.join(p['schema_create']))}[/]")
        if p["default_acls"]:
            bits.append(f"{len(p['default_acls'])} default ACLs ({len(p['default_acl_table_writes'])} table writes)")
        if p["privileged_attributes"]:
            bits.append(f"[bold red]{', '.join(sorted(p['privileged_attributes'])).upper()}[/]")
        out(f"       {escape(who)}: " + " · ".join(bits))
    s3 = a3.summary
    head(a3, f"{s3['security_definer_routines']} SECURITY DEFINER · {s3['unsafe']} unsafe search_path · "
             f"{s3['rpc_exposed_definers']} RPC-exposed"
             + (f" · {s3['extension_definers_skipped']} extension definers skipped" if s3["extension_definers_skipped"] else ""))
    detail("unsafe", a3.findings["unsafe_definers"],
           lambda r: f"{r['routine']} [{'; '.join(i.split(' (')[0] for i in r['reason'])}]")
    detail("RPC-exposed", a3.findings["rpc_exposed_definers"],
           lambda r: f"{r['routine']} ({'PUBLIC' if r['public_reachable'] else '/'.join(r['reachable_by'])})")
    s4 = a4.summary
    head(a4, f"{s4['cascading_fks']} cascading FKs ({s4['on_delete_cascade']} ON DELETE CASCADE, "
             f"{s4['on_update_cascade']} ON UPDATE CASCADE) · {s4['user_triggers']} user triggers "
             f"({s4['security_definer_triggers']} SECURITY DEFINER, {s4['invoker_triggers']} INVOKER)")
    detail("triggers", a4.findings["user_triggers"], lambda x: f"{x['trigger']}{' [SECDEF]' if x['security_definer'] else ''}")


def cmd_audit(args: argparse.Namespace) -> int:
    report = run_audit(_admin_dsn(args, libpq_fallback=True, prefer_auditor=True), roles=tuple(args.role or ()),
                       schemas=tuple(args.schema or ()), include_extensions=args.include_extensions,
                       statement_timeout_ms=args.statement_timeout_ms)
    as_json = json.dumps(report.to_json(), indent=1, default=str) + "\n"
    if args.json_out:
        _write_out(args.json_out, as_json, "--json-out")
    if args.json:
        sys.stdout.write(as_json)
    else:
        render_audit(report)
    if args.json_out:
        _say(args, f"[dim]Full report (every list) written -> {escape(args.json_out)}[/]", soft_wrap=True)
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    _check_output_collisions([("--json-out", args.json_out)], [("--lock", args.lock), ("--spec", _spec_arg(args))])
    raw = json.loads(Path(args.lock).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("format") != LOCK_FORMAT_V7:
        raise SystemExit(f"error: lock file must have format {LOCK_FORMAT_V7!r}")
    spec_path = _spec_arg(args)
    loaded_spec = load_spec(spec_path) if spec_path else None
    res = check_manifest_v7(
        _admin_dsn(args, prefer_auditor=True),
        raw,
        spec=loaded_spec,
        statement_timeout_ms=int(getattr(args, "statement_timeout_ms", 60000)),
        portable_lock=bool(getattr(args, "portable_lock", False)),
    )
    as_json = json.dumps(res.to_dict(), indent=2, default=str) + "\n"
    if args.json_out:
        _write_out(args.json_out, as_json, "--json-out")
    if args.json:
        sys.stdout.write(as_json)
    else:
        console.print(f"[bold {'green' if res.exit_code == 0 else 'red'}]pgcage check (v7): {res.status}[/] "
                      f"(rev={res.spec_rev}, findings={len(res.findings)})", soft_wrap=True, highlight=False)
        for f in res.findings:
            console.print(f"  [{f.severity}] {f.code}: {escape(f.message)}", soft_wrap=True, highlight=False)
    return res.exit_code


def _stage_migration_descriptor(path: str, descriptor: dict[str, Any]) -> tuple[Path, Path]:
    """Check `--descriptor-out` and write the new descriptor next to it under a staged name, BEFORE
    `migrate --apply` touches the database: a refused destination costs nothing, and once the
    migration commits the descriptor is published by one `rename(2)`. Returns `(staged, final)`."""
    parent, _ = _check_ci_destination("--descriptor-out", path)
    Path(parent).mkdir(parents=True, exist_ok=True)
    parent, name = _check_ci_destination("--descriptor-out", path)
    fd, raw_staged = tempfile.mkstemp(prefix=f".{name}.", suffix=".staged", dir=parent)
    staged = Path(raw_staged)
    try:
        os.fchmod(fd, 0o644)  # like every other non-secret artifact `_write_out` publishes
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(descriptor_json_text(descriptor))
            out.flush()
            os.fsync(out.fileno())
        _fsync_dir_durable(parent)
    except BaseException:
        staged.unlink(missing_ok=True)
        raise
    return staged, Path(parent) / name


def _publish_migration_descriptor(path: str, staged: Path | None, final: Path | None, to_rev: int, dsn: str,
                                  head: tuple[int, str, str], descriptor: dict[str, Any] | None = None) -> bool:
    """Rename the staged descriptor over `--descriptor-out` (or, for stdout, write it there: nothing was staged) -
    only while `head` (this migration's revision and hashes) is still the live one: another operator may have
    applied a newer revision since this COMMIT, and its descriptor must not be replaced by a stale one (Sol D7).
    False when that happened (the staged file is removed)."""
    try:
        with _locked_live_head(dsn) as live:  # no migration commits until the rename is done
            if live != head:
                if staged is not None:
                    staged.unlink(missing_ok=True)
                shown = f"rev {live[0]} (compiled {live[2][:12]})" if live else "no revision"
                err_console.print(f"warning: {shown} is live now, not this migration's rev {to_rev}: its descriptor was "
                                  f"NOT published to {escape(str(final or path))}; serve the live revision's descriptor")
                return False
            if staged is None:
                assert descriptor is not None
                _write_descriptor(path, descriptor)
            else:
                _rename_staged_descriptor(path, staged, final)
    except BaseException:
        if staged is not None and final is not None:
            _descriptor_recovery_note(f"the migration to rev {to_rev}", staged, final)
        raise
    return True


def _rename_staged_descriptor(path: str, staged: Path, final: Path) -> None:
    """Publish a descriptor `_stage_migration_descriptor` staged: one `rename(2)` over `--descriptor-out`."""
    parent, name = _check_ci_destination("--descriptor-out", path)
    if Path(parent) / name != final:
        raise ValueError("the --descriptor-out destination changed after it was checked")
    os.replace(staged, final)
    _fsync_dir_durable(parent)


def _descriptor_recovery_note(committed: str, staged: Path, final: Path) -> None:
    recovery = (f"move the staged descriptor {str(staged)!r} to {str(final)!r}" if staged.exists()
                else f"check the descriptor at {str(final)!r}")
    print(f"pgcage: {committed} COMMITTED, but its descriptor could not be published; to recover, {recovery}",
          file=sys.stderr)


def cmd_migrate(args: argparse.Namespace) -> int:
    if args.apply and args.format != "plain":
        raise SystemExit(
            f"error: --apply only supports --format plain (got {args.format!r}); "
            "write migration files with -o and run them via your migration tool"
        )
    if (args.output and args.descriptor_out and not _to_stdout(args.output) and not _to_stdout(args.descriptor_out)
            and os.path.realpath(args.output) == os.path.realpath(args.descriptor_out)):
        raise SystemExit("error: --output and --descriptor-out may not point to the same file")
    old_lock = read_manifest_v7(args.from_lock)
    old_spec = parse_canonical_spec(old_lock["spec_canonical"])
    new_spec = load_spec(_require_spec(args, "migrate"))
    dsn = _admin_dsn(args)
    tinfo = _introspect_tables(dsn, new_spec) if new_spec.tables else {}
    try:
        mig = plan_spec_migration(
            old_spec, new_spec,
            from_rev=int(old_lock["compiled"]["spec_rev"]),
            table_info=tinfo,
            **_migration_role_options(args, old_lock),
            allow_loosening=bool(args.allow_loosening),
            reason=args.reason or "",
            fmt=args.format,
            **_clamp_kw(args),
        )
    except MigrationError as exc:
        _print_witness(exc.witness)  # advisory evidence for the reviewer; the refusal stands
        raise
    _print_witness(mig.witness)
    _worst_case_note(new_spec, tinfo, mig.new_compiled_sha256, dsn if new_spec.tables else None)
    if args.output:
        _write_out(args.output, mig.sql, "--output")
    descriptor = reviewed_descriptor(mig.compiled) if args.descriptor_out else None
    published = True
    if args.apply:
        staged, final = (_stage_migration_descriptor(args.descriptor_out, descriptor)
                         if descriptor is not None and not _to_stdout(args.descriptor_out) else (None, None))
        keep_staged = False
        try:
            if descriptor is not None:
                # The descriptor is published through this read after COMMIT: prove it works before applying.
                try:
                    _live_head(dsn)
                except psycopg.Error as exc:
                    raise SystemExit("error: --descriptor-out: this login cannot read the live revision to publish "
                                     f"the descriptor ({sanitize_psycopg_error(exc)}); nothing was applied") from None
            with psycopg.connect(dsn, autocommit=True, prepare_threshold=None) as conn:
                conn.execute("SET search_path = pg_catalog, pg_temp")
                try:
                    conn.execute(mig.sql)
                except BaseException as exc:
                    if staged is not None and (not isinstance(exc, psycopg.Error) or connection_lost(exc, conn)):
                        keep_staged = True  # the migration may have committed: keep its descriptor
                        print(f"pgcage: the migration COMMIT outcome is unknown; check the live revision (pgcage status), "
                              f"and if it is rev {mig.to_rev} with compiled_sha256 {mig.new_compiled_sha256} move the "
                              f"staged descriptor {str(staged)!r} to {str(final)!r}", file=sys.stderr)
                    raise
                keep_staged = True
        finally:
            if staged is not None and not keep_staged:
                staged.unlink(missing_ok=True)
        _say(args, f"[green]Applied migration rev {mig.from_rev} -> {mig.to_rev} ({mig.diff.max_severity}).[/]")
        if descriptor is not None:
            published = _publish_migration_descriptor(args.descriptor_out, staged, final, mig.to_rev, dsn,
                                                      (mig.to_rev, mig.new_spec_sha256, mig.new_compiled_sha256),
                                                      descriptor)
    else:
        if descriptor is not None:
            _write_descriptor(args.descriptor_out, descriptor)
        if not args.output and not args.json:
            sys.stdout.write(mig.sql)
    if args.descriptor_out and published:
        # Prose never shares stdout with SQL (a `| psql` pipeline would fail on it after the COMMIT).
        output = err_console if args.json or (not args.apply and not args.output) else _prose(args.output)
        when = ("restart the MCP server with it: a server holding the previous descriptor now fails closed on drift"
                if args.apply else "serve it once this migration is applied")
        output.print(
            f"[green]Wrote descriptor for rev {mig.to_rev} -> {escape(str(args.descriptor_out))}[/] ({when})",
            soft_wrap=True,
        )
    if args.json:
        doc: dict[str, Any] = {
            "from_rev": mig.from_rev, "to_rev": mig.to_rev, "severity": mig.diff.max_severity,
            "applied": bool(args.apply), "format": args.format, "output": args.output,
            "descriptor_out": args.descriptor_out if published else None,
            "descriptor_published": bool(args.descriptor_out and published), "old_spec_sha256": mig.old_spec_sha256,
            "new_spec_sha256": mig.new_spec_sha256, "new_compiled_sha256": mig.new_compiled_sha256,
            "clamp_overrides": bool(getattr(args, "clamp_overrides", False)),
        }
        if not args.apply and not args.output:
            doc["sql"] = mig.sql
        _emit_json(doc)
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    dsn = _admin_dsn(args, libpq_fallback=True, prefer_auditor=True)
    st = cage_status(dsn)
    sys.stdout.write(json.dumps(st, indent=2, default=str) + "\n")
    return 0


def cmd_disarm(args: argparse.Namespace) -> int:
    spec = load_spec(_require_spec(args, "disarm"))
    sql_body = render_disarm_sql(
        spec,
        reason=args.reason or "clone_disarm",
        force_on_live=bool(getattr(args, "force_live", False)),
    )
    if args.output:
        _write_out(args.output, sql_body, "--output")
    if args.apply:
        dsn = _admin_dsn(args)
        with psycopg.connect(dsn, autocommit=True, prepare_threshold=None) as conn:
            conn.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', false)")
            conn.execute(sql_body)
        console.print(f"[green]Disarmed cloned database (prefix={spec.role_prefix}); re-capture pgcage.lock.json before enabling workers.[/]")
    elif not args.output:
        sys.stdout.write(sql_body)
    return 0


def cmd_rebind(args: argparse.Namespace) -> int:
    spec = load_spec(_require_spec(args, "rebind"))
    sql_body = render_rebind_sql(spec, reason=args.reason or "same_environment_rebind")
    if args.output:
        _write_out(args.output, sql_body, "--output")
    if args.apply:
        dsn = _admin_dsn(args)
        with psycopg.connect(dsn, autocommit=True, prepare_threshold=None) as conn:
            conn.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', false)")
            conn.execute(sql_body)
        console.print(f"[green]Rebound install_meta cluster/database identity (prefix={spec.role_prefix}); re-capture pgcage.lock.json.[/]")
    elif not args.output:
        sys.stdout.write(sql_body)
    return 0


def cmd_prune(args: argparse.Namespace) -> int:
    if args.dry_run and args.apply:
        raise SystemExit("error: pass either --dry-run or --apply, not both")
    dsn = _admin_dsn(args)
    apply_mode = bool(args.apply)
    try:
        res = prune_ledger(
            dsn,
            older_than=args.older_than,
            archive_out=args.archive_out,
            apply=apply_mode,
        )
    except RetentionError as exc:
        raise SystemExit(f"error: {sanitize_text_line(exc, 400)}") from None

    if args.json:
        _emit_json(res.to_dict())
        return 0

    out_con = err_console if args.json else console
    if res.mode == "dry_run":
        out_con.print(
            f"[cyan]Dry-run[/] ledger retention (older_than={escape(res.older_than)}, cutoff={escape(res.cutoff)}): "
            f"scanned={res.total_actions_scanned}, "
            f"eligible actions={res.eligible_counts['actions']}, "
            f"events={res.eligible_counts['action_events']}, "
            f"receipts={res.eligible_counts['projection_receipts']}, "
            f"phantom_undo={res.eligible_counts['phantom_undo_journal']}, "
            f"phantom_drafts={res.eligible_counts['phantom_drafts']}"
        )
    else:
        out_con.print(
            f"[green]Pruned[/] ledger rows (older_than={escape(res.older_than)}, cutoff={escape(res.cutoff)}): "
            f"actions={res.deleted_counts['actions']}, "
            f"events={res.deleted_counts['action_events']}, "
            f"receipts={res.deleted_counts['projection_receipts']}, "
            f"phantom_undo={res.deleted_counts['phantom_undo_journal']}, "
            f"phantom_drafts={res.deleted_counts['phantom_drafts']}"
        )
        if res.archive_path:
            out_con.print(
                f"  Archive: {escape(res.archive_path)} "
                f"(verified={res.archive_verified}, payload_sha256={escape(str(res.archive_payload_sha256)[:16])}…)"
            )
    nonzero_skipped = {k: v for k, v in res.skipped_actions.items() if v > 0}
    if nonzero_skipped:
        parts = ", ".join(f"{k}={v}" for k, v in sorted(nonzero_skipped.items()))
        out_con.print(f"  Protected / skipped actions: {escape(parts)}")
    return 0


def cmd_metrics(args: argparse.Namespace) -> int:
    dsn = _admin_dsn(args, libpq_fallback=True, prefer_auditor=True)
    res = PgCageV1Client(dsn).queue_metrics()
    sys.stdout.write(json.dumps(res, indent=2, default=str) + "\n")
    return 0


def cmd_dev(args: argparse.Namespace) -> int:
    if args.preset and args.spec:
        raise SystemExit("error: pass either --preset or --spec, not both")
    spec_path = None if args.preset else _spec_arg(args)
    if not args.preset and not spec_path:
        raise SystemExit("error: `pgcage dev` needs --preset <name> or --spec <pgcage.toml> (or PGCAGE_SPEC)")
    spec = load_preset(args.preset) if args.preset else load_spec(spec_path)
    if spec.tables:
        raise SystemExit("error: `pgcage dev` with table-bound specs requires an existing database; use `--preset external_actions` or a zero-table spec for ephemeral dev")
    with termination_unwinds(), create_ephemeral_pg(pg_bin=args.pg_bin) as pg:  # SIGTERM still stops the cluster
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as c:
            c.execute('CREATE DATABASE "pgcage_dev"')
        db = pg.superuser_dsn("pgcage_dev")
        comp = compile_spec(spec, table_info={})
        pw = LoginPasswords.generate()
        install_v5(db, comp, pw, external_roles=False)
        tok = generate_token()
        iss = PgCageV1Client(pg.dsn(comp.roles.agent_issuer, pw.agent_issuer, "pgcage_dev"))
        scopes = [v.agent_scope for v in spec.verbs.values()]
        tenant = {"uuid": "00000000-0000-4000-8000-000000000001", "integer": "1", "bigint": "1"}.get(spec.tenant_type,
                                                                                                   "dev_tenant")
        iss.mint_agent_grant(tok, None if spec.tenancy == "single" else tenant, "dev_agent", scopes, ttl_seconds=900,
                             on_behalf_of="dev_user" if spec.require_on_behalf_of else None)
        ex = PgCageV1Client(pg.dsn(comp.roles.exec, pw.exec, "pgcage_dev"))
        desc = ex.describe(tok)
        out = {
            "status": "READY",
            "postgres_version": pg.server_version,
            "role_prefix": spec.role_prefix,
            "compiled_sha256": desc["compiled_sha256"],
            "scopes": desc["scopes"],
            "tools": [t["name"] for t in comp.descriptor["tools"]],
        }
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
    return 0


def cmd_ci(args: argparse.Namespace) -> int:
    return run_ci(
        mode=args.mode,
        dsn=args.dsn or "",
        lock_file=args.lock,
        json_out=args.json_out,
        summary_md=args.summary_md,
        spec_file=_spec_arg(args),
        statement_timeout_ms=int(getattr(args, "statement_timeout_ms", 60000)),
        portable_lock=bool(getattr(args, "portable_lock", False)),
        spec_explicit=bool(getattr(args, "spec", None)),
        roles=tuple(args.role or ()),
        schemas=tuple(args.schema or ()),
        include_extensions=bool(args.include_extensions),
    )


# Roles a managed platform creates. Their presence identifies the platform; none of them is a PostgreSQL
# superuser, which is what decides the install mode.
_PLATFORM_ROLES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("aws-rds", ("rds_superuser", "rdsadmin", "rds_iam", "rds_replication")),
    ("neon", ("neon_superuser",)),
    ("supabase", ("supabase_admin", "authenticator", "supabase_auth_admin")),
    ("gcp-cloudsql", ("cloudsqlsuperuser", "cloudsqladmin")),
    ("azure", ("azure_pg_admin", "azuresu")),
    ("gcp-alloydb", ("alloydbsuperuser",)),
)
_PLATFORM_ADMIN_ROLES = ("rds_superuser", "neon_superuser", "supabase_admin", "cloudsqlsuperuser", "azure_pg_admin",
                         "alloydbsuperuser")
_DOCTOR_SETTINGS = (
    "log_parameter_max_length", "log_parameter_max_length_on_error", "pgaudit.log_parameter", "log_statement",
    "log_min_duration_statement", "session_replication_role", "createrole_self_grant", "password_encryption",
    "default_transaction_isolation", "row_security", "ssl",
)


def _doctor_dsn(args: argparse.Namespace) -> tuple[str | None, str | None]:
    """`(dsn, source)`: `--dsn`, then `PGCAGE_DSN`, then libpq `PG*` variables; `(None, None)` when none is set."""
    if getattr(args, "dsn", None):
        return args.dsn, "--dsn"
    env = os.environ.get("PGCAGE_DSN", "").strip()
    if env:
        return env, "PGCAGE_DSN"
    if any(os.environ.get(v) for v in LIBPQ_ENV):
        return "", "libpq environment"
    return None, None


def doctor_database(dsn: str) -> dict[str, Any]:
    """Read-only posture of the login behind `dsn`: installer mode, managed-cloud realities and the
    settings a cage depends on. Every statement is a catalog read under a pinned search_path."""
    checks: list[dict[str, Any]] = []

    def check(cid: str, status: str, detail: str, hint: str | None = None) -> None:
        entry = {"id": cid, "status": status, "detail": detail}
        if hint:
            entry["hint"] = hint
        checks.append(entry)

    with psycopg.connect(dsn, autocommit=True, prepare_threshold=None, connect_timeout=10) as conn:
        conn.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', false)")
        me, sess, is_super, is_createrole, is_bypass, is_repl, version, version_num, in_recovery, dbname = conn.execute(
            "SELECT current_user::pg_catalog.text, session_user::pg_catalog.text, r.rolsuper, r.rolcreaterole, "
            "       r.rolbypassrls, r.rolreplication, pg_catalog.current_setting('server_version'), "
            "       pg_catalog.current_setting('server_version_num')::pg_catalog.int4, pg_catalog.pg_is_in_recovery(), "
            "       pg_catalog.current_database()::pg_catalog.text "
            "  FROM pg_catalog.pg_roles r WHERE r.rolname = current_user"
        ).fetchone()
        admin_on = [
            r[0]
            for r in conn.execute(
                """
                SELECT r.rolname
                  FROM pg_catalog.pg_auth_members am
                  JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
                  JOIN pg_catalog.pg_roles m ON m.oid = am.member
                 WHERE m.rolname = current_user AND am.admin_option
                 ORDER BY r.rolname
                """
            ).fetchall()
        ]
        marker_names = sorted({name for _, names in _PLATFORM_ROLES for name in names})
        marker_rows = conn.execute(
            "SELECT r.rolname::pg_catalog.text, pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER') "
            "  FROM pg_catalog.pg_roles r WHERE r.rolname = ANY (%s::pg_catalog.name[]) ORDER BY 1",
            (marker_names,),
        ).fetchall()
        present = {r[0] for r in marker_rows}
        member_of = sorted(r[0] for r in marker_rows if r[1])
        settings = {
            name: conn.execute("SELECT pg_catalog.current_setting(%s::pg_catalog.text, true)", (name,)).fetchone()[0]
            for name in _DOCTOR_SETTINGS
        }
        can_set_srr: bool | None = None
        srr_grantees: list[str] | None = None
        if version_num >= 150000:
            can_set_srr = bool(conn.execute(
                "SELECT pg_catalog.has_parameter_privilege(current_user, 'session_replication_role', 'SET')"
            ).fetchone()[0])
            srr_grantees = sorted(
                r[0] for r in conn.execute(
                    "SELECT DISTINCT COALESCE(g.rolname::pg_catalog.text, 'PUBLIC') "
                    "  FROM pg_catalog.pg_parameter_acl pa "
                    " CROSS JOIN LATERAL pg_catalog.aclexplode(pa.paracl) a "
                    "  LEFT JOIN pg_catalog.pg_roles g ON g.oid = a.grantee "
                    " WHERE pa.parname = 'session_replication_role' AND a.privilege_type = 'SET' "
                    # a superuser can set it regardless (the owner's own ACL entry appears with the first GRANT)
                    "   AND NOT COALESCE(g.rolsuper, false)"
                ).fetchall()
            )
        iam_members: list[str] = []
        if "rds_iam" in present:
            iam_members = [
                r[0] for r in conn.execute(
                    "SELECT m.rolname::pg_catalog.text FROM pg_catalog.pg_auth_members am "
                    "  JOIN pg_catalog.pg_roles g ON g.oid = am.roleid JOIN pg_catalog.pg_roles m ON m.oid = am.member "
                    " WHERE g.rolname = 'rds_iam' ORDER BY 1"
                ).fetchall()
            ]
        has_spec_engine = conn.execute(
            "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace "
            "                WHERE n.nspname = 'pgcage_api' AND p.proname = 'submit_v1')"
        ).fetchone()[0]

    platform = next((name for name, roles in _PLATFORM_ROLES if present & set(roles)), "self-managed")
    engine = "spec-engine" if has_spec_engine else None

    if version_num >= 160000:
        check("SERVER_VERSION", "ok", f"PostgreSQL {version}")
    else:
        check("SERVER_VERSION", "fail", f"PostgreSQL {version} is older than 16",
              "pgcage needs PostgreSQL 16 or newer (role-membership options, createrole_self_grant)")
    check("PLATFORM", "info", platform if platform == "self-managed" else
          f"{platform} (platform roles present: {', '.join(sorted(present))})")
    check("CAGE", "info", "no pgcage installation in this database" if engine is None else f"installed engine: {engine}")
    if in_recovery:
        check("PRIMARY", "warn", "this server is in recovery (a standby)",
              "install, migrate and lock need the primary; `pgcage check` runs read-only on a standby")

    if is_super:
        posture = "createrole"
        note = ("superuser: every install mode works here. Managed platforms do not hand out a superuser, so "
                "rehearse with the role you will really use")
        check("INSTALLER_POSTURE", "ok", note)
    elif is_createrole:
        posture = "createrole"
        check("INSTALLER_POSTURE", "ok",
              "non-superuser with CREATEROLE: `pgcage install --spec ... --secrets-dir ...` creates the cage roles itself")
    else:
        posture = "admin_only (--external-roles)"
        check("INSTALLER_POSTURE", "warn",
              "no CREATEROLE: this login cannot create the cage roles",
              "provision the roles from 01_roles_contract.json out of band (Terraform, console) and install with "
              "--external-roles; this login then needs ADMIN OPTION on each cage role"
              + (f" (it has ADMIN OPTION on {len(admin_on)} role(s))" if admin_on else ""))
    managed_admin = sorted(set(member_of) & set(_PLATFORM_ADMIN_ROLES))
    if managed_admin and not is_super:
        check("MANAGED_ADMIN", "info",
              f"member of {', '.join(managed_admin)}: the platform's admin role, which is NOT a PostgreSQL superuser",
              "it cannot bypass ownership: bound-table owners apply their own 02_owner_grants_<owner>.sql, or the "
              "installer needs SET ROLE to each owner. Declare the platform's own admin roles under "
              "[environment] platform_admin_roles so `pgcage check` does not report them")
    if is_bypass and not is_super:
        check("BYPASSRLS", "info", "this login has BYPASSRLS",
              "fine for an installer; no cage login or reader role may have it (`pgcage check` enforces that)")
    if "rds_iam" in present:
        detail = "rds_iam exists (IAM database authentication)"
        if iam_members:
            detail += f"; members: {', '.join(iam_members[:8])}" + (" ..." if len(iam_members) > 8 else "")
        check("RDS_IAM", "info", detail,
              "a cage login that authenticates with IAM must be a member of rds_iam; declare it as "
              "[roles] auth_marker_roles = [\"rds_iam\"] or `pgcage check` reports the membership as drift")

    lpml, lpml_err = settings.get("log_parameter_max_length"), settings.get("log_parameter_max_length_on_error")
    loose = [f"{k} = {v}" for k, v in (("log_parameter_max_length", lpml), ("log_parameter_max_length_on_error", lpml_err))
             if v is not None and v != "0"]
    if (settings.get("pgaudit.log_parameter") or "").lower() in ("on", "true", "1"):
        loose.append("pgaudit.log_parameter = on")
    if loose:
        check("TOKEN_LOG_HYGIENE", "warn", "; ".join(loose),
              "grant tokens travel as bind parameters: these settings let a slow or failing statement write them to "
              "the server log. Set log_parameter_max_length = 0 and log_parameter_max_length_on_error = 0 (managed "
              "platforms: in the parameter group / project settings) and keep pgaudit.log_parameter off")
    else:
        check("TOKEN_LOG_HYGIENE", "ok", "bind parameters are not logged (log_parameter_max_length = 0)")

    srr = settings.get("session_replication_role")
    if srr != "origin":
        check("SESSION_REPLICATION_ROLE", "fail", f"session_replication_role = {srr}",
              "with 'replica' triggers and foreign keys do not fire, so the cage refuses every call (environment "
              "fence) and the journal bijection is not enforced; reset it to 'origin'")
    else:
        extra = [g for g in (srr_grantees or [])]
        if extra:
            check("SESSION_REPLICATION_ROLE", "warn",
                  f"origin, but SET on the parameter is granted to: {', '.join(extra[:8])}",
                  "any role that can SET session_replication_role can switch foreign keys off for its session; "
                  "`pgcage check` fails while a role outside the cage's trusted set holds it")
        elif can_set_srr and not is_super:
            check("SESSION_REPLICATION_ROLE", "info", "origin; this login may SET it (platform admin privilege)",
                  "keep that privilege away from application, projector and table-owner roles")
        else:
            check("SESSION_REPLICATION_ROLE", "ok", "origin")

    csg = settings.get("createrole_self_grant")
    if csg is None:
        check("CREATEROLE_SELF_GRANT", "info", "not available on this server version")
    elif csg.strip():
        check("CREATEROLE_SELF_GRANT", "warn", f"createrole_self_grant = '{csg}'",
              "roles created OUTSIDE pgcage's own SQL (Terraform, a console) would be granted back to their creator "
              "with INHERIT/SET, which `pgcage check` reports. pgcage's SQL pins it to '' for its own transaction; "
              "for --external-roles create the roles with INHERIT FALSE, SET FALSE")
    else:
        check("CREATEROLE_SELF_GRANT", "ok", "empty (a creator gets ADMIN on new roles, never INHERIT or SET)")

    pw_enc = settings.get("password_encryption")
    if pw_enc == "scram-sha-256":
        check("PASSWORD_ENCRYPTION", "ok", "scram-sha-256")
    else:
        check("PASSWORD_ENCRYPTION", "warn", f"password_encryption = {pw_enc}",
              "pgcage sets login passwords as client-side SCRAM-SHA-256 verifiers either way; switch the server "
              "default to scram-sha-256 so other tools do not create md5 passwords")

    return {
        "reachable": True,
        "database": dbname,
        "current_user": me,
        "session_user": sess,
        "server_version": version,
        "server_version_num": int(version_num),
        "in_recovery": bool(in_recovery),
        "platform": platform,
        "platform_roles_present": sorted(present),
        "member_of_platform_roles": member_of,
        "installed_engine": engine,
        "settings": settings,
        "can_set_session_replication_role": can_set_srr,
        "session_replication_role_grantees": srr_grantees,
        "rds_iam_members": iam_members,
        "installer_posture": {
            "current_user": me,
            "rolsuper": bool(is_super),
            "rolcreaterole": bool(is_createrole),
            "rolbypassrls": bool(is_bypass),
            "rolreplication": bool(is_repl),
            "admin_option_roles": admin_on,
            "recommended_posture": posture,
        },
        "checks": checks,
    }


def cmd_doctor(args: argparse.Namespace) -> int:
    res = discover_pg_bin(explicit=args.pg_bin)
    dsn, dsn_source = _doctor_dsn(args)
    database: dict[str, Any] | None = None
    if dsn is not None:
        try:
            database = doctor_database(dsn)
            database["dsn_source"] = dsn_source
        except psycopg.Error as exc:
            if dsn_source != "libpq environment":
                raise  # an explicitly named database that cannot be inspected is an error (sanitized by main)
            # PG* variables set for some other purpose must not turn a local-binary check into a failure.
            database = {"reachable": False, "dsn_source": dsn_source, "error": sanitize_psycopg_error(exc), "checks": []}
    installer_check = database.get("installer_posture") if database else None
    payload = {
        "pgcage_version": __version__,
        "found": res.bin_dir is not None,
        "bin_dir": str(res.bin_dir) if res.bin_dir else None,
        "postgres_version": res.version,
        "source": res.source,
        "pipeline_supported": psycopg.Pipeline.is_supported(),
        "candidates": [
            {"source": c.source, "path": c.path, "accepted": c.accepted, "reason": c.reason, "version": c.version}
            for c in res.trace
        ],
        **({"installer_posture": installer_check} if installer_check is not None else {}),
        **({"database": database} if database is not None else {}),
    }
    failed = [c for c in (database or {}).get("checks", []) if c["status"] == "fail"]
    if args.json:
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        if res.bin_dir:
            console.print(f"[bold green]OK[/] PostgreSQL {res.version} at [bold]{escape(str(res.bin_dir))}[/] "
                          f"(source: {res.source}) · libpq pipeline: {payload['pipeline_supported']}")
        else:
            console.print("[bold yellow]NO LOCAL BINARIES[/] No local PostgreSQL 16+ installation found."
                          if installer_check is not None
                          else "[bold red]NOT FOUND[/] No trusted PostgreSQL 16+ installation found.")
        for c in res.trace:
            tag = "[green]ACCEPT[/]" if c.accepted else "[yellow]SKIP  [/]"
            console.print(f"  {tag} [{c.source}] {escape(c.path)} — {escape(c.reason)}")
        if database is not None and not database.get("reachable"):
            console.print(f"[bold yellow]DB not inspected[/] ({escape(str(dsn_source))}): {escape(database['error'])}")
        if installer_check is not None:
            console.print(
                f"[bold cyan]DB installer posture[/] ({escape(str(dsn_source))}): user={escape(installer_check['current_user'])} · "
                f"rolsuper={installer_check['rolsuper']} · rolcreaterole={installer_check['rolcreaterole']} · "
                f"platform={escape(database['platform'])} · recommended={escape(installer_check['recommended_posture'])}"
            )
            if installer_check["admin_option_roles"]:
                console.print(
                    f"  ADMIN OPTION on: {escape(', '.join(installer_check['admin_option_roles']))}"
                )
            style = {"ok": "[green]OK  [/]", "info": "[cyan]INFO[/]", "warn": "[bold yellow]WARN[/]", "fail": "[bold red]FAIL[/]"}
            for c in database["checks"]:
                console.print(f"  {style[c['status']]} {c['id']}: {escape(c['detail'])}", soft_wrap=True, highlight=False)
                if c.get("hint") and c["status"] in ("warn", "fail", "info"):
                    console.print(f"         [dim]{escape(c['hint'])}[/]", soft_wrap=True, highlight=False)
        if not res.bin_dir and installer_check is None:
            console.print("[dim]Install PostgreSQL 16+ (apt/dnf/brew) or set PGCAGE_PG_BIN=/path/to/pg/bin[/]")
    if failed:
        return 1
    return 0 if (res.bin_dir or installer_check is not None) else 1


def cmd_cloud_smoke(args: argparse.Namespace) -> int:
    dsn = _resolve_dsn(args.dsn, ("PGCAGE_ADMIN_DSN", "PGCAGE_DSN"), libpq_fallback=True)
    _check_output_collisions([("--json-out", args.json_out), ("--markdown-out", args.markdown_out)])
    report = run_cloud_smoke(
        dsn,
        prefix=args.prefix,
        keep_on_fail=bool(args.keep_on_fail),
    )
    as_json = _json_text(report)
    md = str(report.get("markdown") or render_cloud_smoke_markdown(report))
    taken: set[tuple[int, int]] = set()
    if args.json_out:
        _write_out(args.json_out, as_json, "--json-out", taken)
    if args.markdown_out:
        _write_out(args.markdown_out, _markdown_safe(md), "--markdown-out", taken)
    if args.json:
        sys.stdout.write(as_json)
    else:
        sys.stdout.write(md)
    return 0 if report.get("ok") else 1


# -- Operator CLI commands (DD-06 / DD-09 / DD-14 + spec-engine lanes) ------------------

def _v5_pool(args: argparse.Namespace, what: str) -> str:
    pool = getattr(args, "pool", None) or getattr(args, "verb", None)
    if not pool:
        raise SystemExit(f"error: {what} on a spec-engine cage needs --pool <pool name>")
    return pool


def cmd_pause(args: argparse.Namespace, paused: bool) -> int:
    dsn = _resolve_dsn(args.dsn, ("PGCAGE_OPS_ADMIN_DSN", "PGCAGE_ADMIN_DSN"), libpq_fallback=True)
    pool = _v5_pool(args, "pause/unpause")
    tenant = args.tenant if args.tenant is not None else "_"
    res = PgCageV1Client(dsn).set_tenant_limits(tenant, pool, paused=paused, reason=args.reason)
    sys.stdout.write(json.dumps(res, indent=2, default=str) + "\n")
    return 0


def cmd_set_cap(args: argparse.Namespace) -> int:
    dsn = _resolve_dsn(args.dsn, ("PGCAGE_OPS_ADMIN_DSN", "PGCAGE_ADMIN_DSN"), libpq_fallback=True)
    pool = _v5_pool(args, "set-cap")
    tenant = args.tenant if args.tenant is not None else "_"
    res = PgCageV1Client(dsn).set_tenant_limits(
        tenant,
        pool,
        cap_units=getattr(args, "cap_units", None),
        cap_count=args.cap_count,
        reason=args.reason,
        clear_caps=bool(args.clear_caps),
    )
    sys.stdout.write(json.dumps(res, indent=2, default=str) + "\n")
    return 0


def _refuse_empty(args: argparse.Namespace, *flags: str) -> None:
    """An explicitly empty narrowing flag (`--scopes "$X"` with `$X` empty) is refused, never read as "not given":
    the child would inherit everything the flag was meant to take away. The API, the MCP tool and the SDKs
    refuse the same empty input."""
    for flag in flags:
        value = getattr(args, flag[2:].replace("-", "_"), None)
        if value is not None and not value.strip():
            raise SystemExit(f"error: {flag} is empty; omit the flag, or give it a value")


def _parse_pool_caps(raw: str | None, flag: str) -> dict[str, int] | None:
    if raw is None:
        return None
    try:
        parsed = json.loads(raw)
    except ValueError:
        raise SystemExit(f"error: {flag} must be a JSON object mapping pool name to a non-negative integer") from None
    if not isinstance(parsed, dict) or any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in parsed.values()):
        raise SystemExit(f"error: {flag} must be a JSON object mapping pool name to a non-negative integer")
    return {str(k): int(v) for k, v in parsed.items()}


def _scopes(args: argparse.Namespace) -> list[str]:
    raw = args.scopes
    if raw is None:
        raise SystemExit("error: --scopes is required (for example verb:<verb>,read:<reader>, "
                         "or approve:<verb> for an approver)")
    return [s.strip() for s in raw.split(",") if s.strip()]


def _refuse_existing_output(path: str | None, flag: str) -> None:
    """Fail before anything is minted when a secret output path is empty, stdout or already taken."""
    if path is not None and (not path.strip() or _to_stdout(path)):  # `-` would become a file named `-`, `""` stdout
        raise SystemExit(f"error: {flag} needs a file path: a secret is never written to stdout ('', '-' or /dev/stdout)")
    if path and os.path.lexists(path):
        raise SystemExit(f"error: {flag} {path} already exists; secret files are never overwritten")


def _emit_minted(args: argparse.Namespace, token: str, reply: Any, token_file: str | None) -> None:
    """With `--token-out` the plaintext token goes ONLY to that mode-0600 file: stdout gets the
    non-secret `grant_sha256` (the handle `pgcage revoke --grant-sha256` takes), or the JSON document."""
    sha = token_sha256(token).hex()
    if getattr(args, "json", False):
        doc: dict[str, Any] = {"grant_sha256": sha, "grant_id": grant_id_of(sha)}
        if isinstance(reply, dict):
            doc.update(reply)
        if token_file is not None:
            doc["token_file"] = token_file
        else:
            doc["token"] = token
        _emit_json(doc)
    elif token_file is not None:
        sys.stdout.write(sha + "\n")
        print(f"grant token written to {sanitize_text_line(token_file, 400)} (mode 0600); stdout is its grant_sha256",
              file=sys.stderr)
    else:
        sys.stdout.write(token + "\n")


@contextmanager
def _uncertain_grant(token: str, token_out: str | None) -> Iterator[None]:
    """A mint or delegation whose outcome is unknown (the connection, or its COMMIT's reply, was lost) may have
    created a live grant: name it by its non-secret digest - for `pgcage delegations` and `pgcage revoke
    --grant-sha256` - instead of a generic error, and keep the token file the runtime kept."""
    try:
        yield
    except (CommitOutcomeUnknown, psycopg.Error) as exc:
        if isinstance(exc, psycopg.Error) and not connection_lost(exc):
            raise
        sha = token_sha256(token).hex()
        kept = f"; its token file {token_out} was kept" if token_out and os.path.lexists(token_out) else ""
        raise SystemExit(f"error: the grant outcome is unknown (no answer from PostgreSQL): a grant with "
                         f"grant_sha256 {sha} (grant_id {grant_id_of(sha)}) may exist{kept}. Look it up with "
                         f"`pgcage delegations` and revoke it with `pgcage revoke --grant-sha256 {sha}` before "
                         "minting another") from None


def cmd_mint_agent(args: argparse.Namespace) -> int:
    dsn = _resolve_dsn(args.dsn, ("PGCAGE_AGENT_ISSUER_DSN",), libpq_fallback=True)
    pool_caps = _parse_pool_caps(getattr(args, "pool_caps", None), "--pool-caps")
    delegable = bool(getattr(args, "delegable", False))
    max_depth = getattr(args, "max_depth", None)
    if max_depth is not None and not delegable:
        raise SystemExit("error: --max-depth needs --delegable")
    _refuse_existing_output(args.token_out, "--token-out")
    scopes = _scopes(args)
    spec_path = _spec_arg(args)
    spec = load_spec(spec_path) if spec_path else None
    tok = generate_token()
    with _uncertain_grant(tok, args.token_out):
        reply = PgCageV1Client(dsn).mint_agent_grant(
            tok,
            args.tenant,
            args.actor,
            scopes,
            ttl_seconds=args.ttl,
            pool_caps=pool_caps,
            on_behalf_of=args.on_behalf_of,
            minted_label=args.label,
            delegable=delegable,
            max_depth=max_depth,
            token_out=args.token_out,
        )
    if spec is not None:  # stdout is reserved for the mint response
        _worst_case_note(spec, None, None, None,
                         grant={"scopes": scopes, "pool_caps": pool_caps, "ttl_seconds": args.ttl},
                         tenant=args.tenant)
    _emit_minted(args, tok, reply, args.token_out)
    return 0


def cmd_mint_approver(args: argparse.Namespace) -> int:
    dsn = _resolve_dsn(args.dsn, ("PGCAGE_APPROVER_ISSUER_DSN",), libpq_fallback=True)
    _refuse_existing_output(args.token_out, "--token-out")
    scopes = _scopes(args)
    tok = generate_token()
    with _uncertain_grant(tok, args.token_out):
        reply = PgCageV1Client(dsn).mint_approver_grant(
            tok,
            args.tenant,
            args.actor,
            scopes,
            ttl_seconds=args.ttl,
            minted_label=args.label,
            token_out=args.token_out,
        )
    _emit_minted(args, tok, reply, args.token_out)
    return 0


def _grant_target(args: argparse.Namespace, *, token_attr: str = "token_file") -> tuple[bytes, str | None]:
    """`(32-byte digest, token or None)` for the grant a revocation names: `--grant-sha256`, or its token."""
    sha = getattr(args, "grant_sha256", None)
    if sha is not None:  # "" is a malformed hash, never "use the token instead"
        if getattr(args, token_attr, None) is not None:
            raise SystemExit(f"error: pass either --grant-sha256 or --{token_attr.replace('_', '-')}, not both")
        if not _HEX64_RE.fullmatch(sha):
            raise SystemExit("error: --grant-sha256 must be 64 hex characters (as printed by mint-agent --token-out, "
                             "pgcage delegate, or pgcage delegations)")
        return bytes.fromhex(sha), None
    tok = _token_from(args, token_attr)
    return token_sha256(tok), tok


def cmd_revoke(args: argparse.Namespace) -> int:
    digest, _tok = _grant_target(args)
    if args.lane == "admin":
        dsn = _resolve_dsn(args.dsn, ("PGCAGE_OPS_ADMIN_DSN", "PGCAGE_ADMIN_DSN"), libpq_fallback=True)
        ok = PgCageV1Client(dsn).revoke_grant_admin(digest, reason=args.reason)
    elif args.lane == "agent":
        dsn = _resolve_dsn(args.dsn, ("PGCAGE_AGENT_ISSUER_DSN",), libpq_fallback=True)
        ok = PgCageV1Client(dsn).revoke_agent_grant(digest)
    else:
        dsn = _resolve_dsn(args.dsn, ("PGCAGE_APPROVER_ISSUER_DSN",), libpq_fallback=True)
        ok = PgCageV1Client(dsn).revoke_approver_grant(digest)
    sys.stdout.write(json.dumps({"revoked": ok, "grant_sha256": digest.hex(), "lane": args.lane}) + "\n")
    if not ok:  # W17 CD-8: stdout stays one JSON document, exit 0 keeps re-runs idempotent
        print(f"pgcage: warning: no live grant was newly revoked in the {args.lane} lane (already revoked, unknown "
              "digest, or a grant of another lane)", file=sys.stderr)
    return 0


def _json_object(raw: str, flag: str) -> dict[str, Any]:
    try:
        value = json.loads(raw)
    except ValueError:
        raise SystemExit(f"error: {flag} must be a JSON object") from None
    if not isinstance(value, dict):
        raise SystemExit(f"error: {flag} must be a JSON object")
    return value


def _parse_pin_subject(raw: str) -> tuple[str, Any]:
    """`--pin-subject` in its three spellings.

    * a JSON object (`'{"id": "1001"}'`)            -> ("object", {...}): framed by the server for --pin-verb
    * `key=value[,key=value]` (`id=1001`)            -> ("object", {...}): the same, as shell-friendly pairs
    * `BINDING=SUBJECT_KEY` (`invoices=1|s:4:1001`)  -> ("key", (binding, key)): an already canonical key,
      recognised by the `1|` framing prefix every canonical table subject key starts with

    Only field names are trimmed: a text key's value is its exact bytes (`customer-a ` is another row).
    """
    if raw.lstrip().startswith("{"):
        return "object", _json_object(raw, "--pin-subject")
    name, sep, value = raw.partition("=")
    if not sep or not name.strip():
        raise SystemExit("error: --pin-subject takes a JSON object, key=value pairs, or BINDING=SUBJECT_KEY")
    if value.startswith("1|"):
        return "key", (name.strip(), value)
    subject: dict[str, Any] = {}
    for part in raw.split(","):
        key, sep, val = part.partition("=")
        if not sep or not key.strip() or not val:
            raise SystemExit("error: --pin-subject key=value pairs must look like id=1001[,region=eu]")
        subject[key.strip()] = val
    return "object", subject


def _pinned_key_tenant_mismatch(spec: CageSpec | None, bounds: dict[str, Any]) -> str | None:
    """The tenant a raw pinned subject_key names when it is not the grant's own (the key then matches
    no row the child can ever act on); None when it matches or cannot be judged without the spec."""
    binding, key = bounds.get("pinned_binding"), bounds.get("pinned_subject_key")
    if spec is None or binding not in spec.tables or not isinstance(key, str):
        return None
    table = spec.tables[binding]
    if table.tenant_column is None or table.tenant_column not in table.key_columns:
        return None
    parts, idx = decode_subject_key(key), table.key_columns.index(table.tenant_column)
    if idx >= len(parts):
        return None
    tag, value = parts[idx]
    tenant = str(bounds.get("tenant_id"))
    same = value.lower() == tenant.lower() if tag == "u" else value == tenant
    return None if same else value


def _key_arity_problem(spec: CageSpec | None, binding: Any, key: str) -> str | None:
    """Why a raw subject_key can name no row of `binding` (its component count is not the key's), or None."""
    if spec is None or binding not in spec.tables:
        return None
    columns, parts = spec.tables[binding].key_columns, len(decode_subject_key(key))
    if parts == len(columns):
        return None
    return f"the subject_key has {parts} component(s), binding {binding!r} has {len(columns)} key column(s) ({', '.join(columns)})"


def _binding_of_scopes(spec: CageSpec, scopes: list[str]) -> set[str | None]:
    """The table bindings a scope list reaches (what `delegate_v1` derives a raw subject_key's binding from)."""
    out: set[str | None] = set()
    readers = spec.all_readers
    for scope in scopes:
        kind, _, name = scope.partition(":")
        if kind == "verb" and name in spec.verbs:
            out.add(spec.verbs[name].table_key)
        elif kind == "read" and name in readers:
            out.add(readers[name].table_key)
    return out


def cmd_delegate(args: argparse.Namespace) -> int:
    """Mint an attenuated child key: 256-bit token generated locally, only sha256 sent to `delegate_v1`."""
    dsn = _resolve_dsn(args.dsn, ("PGCAGE_EXEC_DSN", "PGCAGE_AGENT_DSN"), libpq_fallback=True)
    parent = _token_from(args, "parent_token_file")
    caveats = _json_object(args.caveats, "--caveats") if args.caveats is not None else {}
    cav_scopes = caveats.get("scopes", [])
    if not (isinstance(cav_scopes, list) and all(isinstance(s, str) for s in cav_scopes)):
        raise SystemExit("error: --caveats 'scopes' must be a list of strings")
    spec_path = _spec_arg(args)
    spec_obj = load_spec(spec_path) if spec_path else None
    token_out = args.token_out
    _refuse_existing_output(token_out, "--token-out")

    _refuse_empty(args, "--scopes", "--pin-verb", "--pin-binding", "--pin-subject", "--pin-subject-key", "--pin-args",
                  "--pin-args-json", "--pin-args-file")
    pin_verb: str | None = args.pin_verb
    pin_args: dict[str, Any] | None = None
    sources = [s for s in (args.pin_args, args.pin_args_json, args.pin_args_file) if s is not None]
    if len(sources) > 1:
        raise SystemExit("error: pass only one of --pin-args, --pin-args-json and --pin-args-file")
    if args.pin_args:
        verb, sep, raw = args.pin_args.partition("=")
        if not sep or not verb.strip():  # `--pin-args VERB` is malformed, never "pin to {}"
            raise SystemExit("error: --pin-args must look like VERB='{\"arg\": value, ...}'")
        if pin_verb not in (None, verb):
            raise SystemExit("error: --pin-args names a different verb than --pin-verb")
        pin_verb, pin_args = verb, _json_object(raw, "--pin-args")
    elif args.pin_args_json:
        pin_args = _json_object(args.pin_args_json, "--pin-args-json")
    elif args.pin_args_file:
        pin_args = _json_object(Path(args.pin_args_file).read_text(encoding="utf-8"), "--pin-args-file")
    if pin_args is not None:
        if pin_verb is None:
            raise SystemExit("error: pinned arguments need --pin-verb <verb>")
        if spec_obj is None:
            raise SystemExit("error: pinned arguments need --spec <pgcage.toml> (or PGCAGE_SPEC): the canonical "
                             "args_sha256 is derived from the verb's declared arguments")

    pin_subject: Any = None
    want_binding: str | None = args.pin_binding
    if args.pin_subject is not None and args.pin_subject_key is not None:
        raise SystemExit("error: pass either --pin-subject or --pin-subject-key")
    if args.pin_subject is not None:
        kind, value = _parse_pin_subject(args.pin_subject)
        if kind == "key":
            binding, pin_subject = value
            if want_binding not in (None, binding):
                raise SystemExit("error: --pin-subject names a different binding than --pin-binding")
            want_binding = binding
        else:
            pin_subject = value
    elif args.pin_subject_key is not None:
        pin_subject = args.pin_subject_key
    if want_binding is not None and pin_subject is None:
        raise SystemExit("error: --pin-binding needs --pin-subject-key (or --pin-subject BINDING=SUBJECT_KEY)")
    if isinstance(pin_subject, str):
        # A raw key is pinned as given: one the server can never match would mint a dead child with rc=0.
        try:
            decode_subject_key(pin_subject)
        except ValueError as exc:
            raise SystemExit(f"error: not a canonical subject_key ({sanitize_text_line(exc, 120)})") from None
        problem = _key_arity_problem(spec_obj, want_binding, pin_subject)
        if problem is not None:
            raise SystemExit(f"error: {problem}")
    if isinstance(pin_subject, dict) and pin_verb is None and "verb" not in caveats:
        given = args.scopes.split(",") if args.scopes is not None else cav_scopes
        scope_verbs = [s.strip()[5:] for s in given if s.strip().startswith("verb:")]
        if len(scope_verbs) != 1:
            raise SystemExit("error: --pin-subject needs --pin-verb <verb> (the server frames the row for that verb)")

    scopes = [s.strip() for s in args.scopes.split(",") if s.strip()] if args.scopes is not None else None
    max_units: dict[str, int] | None = None
    for item in args.max_units or []:
        pool, sep, units = item.partition("=")
        if not sep or not pool.strip() or not units.strip().isdigit():
            raise SystemExit("error: --max-units takes POOL=UNITS (repeatable), for example --max-units money_out=3000")
        max_units = {**(max_units or {}), pool.strip(): int(units)}

    client = PgCageV1Client(dsn)
    if isinstance(pin_subject, str) and want_binding is not None and spec_obj is not None:
        # A canonical subject_key carries no binding: the server derives it from the child's scopes and
        # refuses an ambiguous set. Narrow the scopes to that binding, or check the ones that were given.
        if want_binding not in spec_obj.tables:
            raise SystemExit(f"error: --pin-binding {want_binding!r} is not a table binding of the spec")
        if scopes is None and pin_verb is None and "scopes" not in caveats:
            live = client.describe(parent).get("scopes") or []
            scopes = sorted(s for s in live if _binding_of_scopes(spec_obj, [s]) == {want_binding})
            if not scopes:
                raise SystemExit(f"error: the parent grant has no scope on binding {want_binding!r}")
        else:
            effective = scopes or caveats.get("scopes") or ([f"verb:{pin_verb}"] if pin_verb else [])
            reached = _binding_of_scopes(spec_obj, list(effective))
            if reached != {want_binding}:
                raise SystemExit(f"error: the child's scopes reach {sorted(str(b) for b in reached)}, not only "
                                 f"binding {want_binding!r}; narrow --scopes")
    def postconditions(reply: dict[str, Any]) -> None:
        # Checked on the server's reply inside the mint transaction: a key that can never act as the operator
        # intended is rolled back, so it spends no child slot of the parent.
        bounds = reply.get("effective_bounds") or {}
        if want_binding is not None and bounds.get("pinned_binding") != want_binding:
            refuse(f"the server pinned binding {bounds.get('pinned_binding')!r}, not {want_binding!r}")
        if not isinstance(pin_subject, str):
            return
        # Without --pin-binding the server derived the binding: only now can the key's arity be checked against it.
        problem = _key_arity_problem(spec_obj, bounds.get("pinned_binding"), pin_subject)
        if problem is not None:
            refuse(problem)
        other_tenant = _pinned_key_tenant_mismatch(spec_obj, bounds)
        if other_tenant is not None:
            refuse(f"the pinned subject_key names tenant {sanitize_text_line(other_tenant, 64)!r}, not this grant's "
                   f"tenant {sanitize_text_line(bounds.get('tenant_id'), 64)!r}")

    def refuse(reason: str) -> NoReturn:
        raise SystemExit(f"error: {reason}; nothing was minted")

    child = generate_token()  # generated here, so an unknown outcome can still name the grant
    # `with client` connects first: a refused connection, login or database is reported as what it is, never as
    # an unknown grant outcome (nothing was sent, so no grant can exist).
    with client, _uncertain_grant(child, token_out):
        try:
            child, reply = client.delegate(
                parent, caveats=caveats, scopes=scopes, ttl_seconds=args.ttl, max_amount=args.max_amount,
                max_calls=args.max_calls, max_units=max_units, pin_verb=pin_verb, pin_subject=pin_subject,
                pin_args=pin_args, force_human=True if args.force_human else None,
                delegable=True if args.delegable else None, max_depth=args.max_depth, label=args.label,
                spec=spec_obj, token_out=token_out, verify=postconditions, child_token=child,
            )
        except SpecError as exc:
            raise SystemExit(f"error: {sanitize_text_line(exc, 400)}") from None
    doc = {"grant_id": grant_id_of(reply["grant_sha256"]), **reply}
    if token_out is not None:
        sys.stdout.write(json.dumps({"child_token_file": str(token_out), **doc}, indent=2, default=str) + "\n")
    else:
        sys.stdout.write(json.dumps({"child_token": child, **doc}, indent=2, default=str) + "\n")
    return 0


def _delegation_state(item: dict[str, Any]) -> str:
    if item.get("revoked_at") is not None:
        return "REVOKED"
    return "ACTIVE" if item.get("active") else "EXPIRED"


def _delegation_line(item: dict[str, Any]) -> str:
    bits = [item["grant_id"], _delegation_state(item)]
    name = item.get("label") or item.get("actor")
    if name:
        bits.append(sanitize_text_line(name, 64))
    bits.append(f"depth={item.get('depth')}")
    bits.append("scopes=" + ",".join(sanitize_text_line(s, 64) for s in item.get("scopes") or []))
    caps = item.get("pool_caps")
    if isinstance(caps, dict) and caps:
        bits.append("caps=" + ",".join(f"{sanitize_text_line(k, 40)}<={v}" for k, v in sorted(caps.items())))
    if item.get("amount_max") is not None:
        bits.append(f"max_amount={item['amount_max']}")
    if item.get("max_uses") is not None:
        bits.append(f"max_calls={item['max_uses']}")
    if item.get("pinned_subject_key") is not None:
        bits.append(f"pinned_subject={sanitize_text_line(item.get('pinned_binding') or '-', 40)}")
    if item.get("pinned_args_sha256") is not None:
        bits.append("pinned_args")
    if item.get("force_human"):
        bits.append("force_human")
    if item.get("delegable"):
        bits.append(f"delegable(max_depth={item.get('max_delegation_depth')})")
    bits.append(f"expires={item.get('expires_at')}")
    return "  ".join(str(b) for b in bits)


def render_delegation_tree(items: list[dict[str, Any]], root_sha: str) -> str:
    """ASCII tree of a delegation listing, rooted at `root_sha`. Labels and actors are untrusted text
    and are printed as one inert line."""
    by_sha = {i["grant_sha256"]: i for i in items}
    children: dict[str, list[dict[str, Any]]] = {}
    for item in items:
        parent = item.get("parent_grant_sha256")
        if parent in by_sha and item["grant_sha256"] != root_sha:
            children.setdefault(parent, []).append(item)
    lines: list[str] = []

    def walk(sha: str, prefix: str, last: bool, top: bool) -> None:
        item = by_sha[sha]
        lines.append((prefix + ("" if top else ("`-- " if last else "|-- "))) + _delegation_line(item))
        kids = children.get(sha, [])
        for idx, kid in enumerate(kids):
            walk(kid["grant_sha256"], prefix + ("" if top else ("    " if last else "|   ")), idx == len(kids) - 1, False)

    if root_sha in by_sha:
        walk(root_sha, "", True, True)
    return "\n".join(lines) + ("\n" if lines else "")


def cmd_delegations(args: argparse.Namespace) -> int:
    """List the delegation tree under the grant in `--token-file` (hashes and bounds; never a token)."""
    dsn = _resolve_dsn(args.dsn, ("PGCAGE_EXEC_DSN", "PGCAGE_AGENT_DSN"), libpq_fallback=True)
    tok = _token_from(args)
    tree = PgCageV1Client(dsn).delegation_tree(tok)
    items: list[dict[str, Any]] = tree["items"]
    root_sha = tree["grant_sha256"]
    if args.grant_sha256:
        if not _HEX64_RE.fullmatch(args.grant_sha256):
            raise SystemExit("error: --grant-sha256 must be 64 hex characters")
        root_sha = args.grant_sha256.lower()
        by_parent: dict[str | None, list[dict[str, Any]]] = {}
        for item in items:
            by_parent.setdefault(item.get("parent_grant_sha256"), []).append(item)
        keep: list[dict[str, Any]] = [i for i in items if i["grant_sha256"] == root_sha]
        if not keep:
            raise SystemExit("error: that grant is not in this token's delegation subtree")
        frontier = [root_sha]
        while frontier:
            nxt = by_parent.get(frontier.pop(), [])
            keep.extend(nxt)
            frontier.extend(i["grant_sha256"] for i in nxt)
        items = keep
    total = len(items)
    if args.active_only:
        items = [i for i in items if i["active"] or i["grant_sha256"] == root_sha]
    if args.json:
        _emit_json({"ok": True, "grant_sha256": root_sha, "grant_id": grant_id_of(root_sha), "count": len(items),
                    "total": total, "items": items})
    else:
        sys.stdout.write(render_delegation_tree(items, root_sha))
        live = sum(1 for i in items if i["active"])
        print(f"{len(items)} grant(s), {live} active; revoke a branch with: pgcage revoke-subtree --grant-sha256 <hash>",
              file=sys.stderr)
    return 0


def cmd_revoke_subtree(args: argparse.Namespace) -> int:
    """Revoke a grant and every grant delegated beneath it, in one transaction.

    * exec lane (default when a parent token is available): `revoke_subtree_v1(parent_token, target)`.
      The parent is any ancestor of the target, or the target itself; no child token is needed.
    * admin / agent lanes: `revoke_grant_v1(target, reason)` / `revoke_agent_grant_v1(target)`, which on a
      cage with `[delegation]` are the same subtree guillotine. `--reason` is recorded on the admin lane.
    """
    digest, target_tok = _grant_target(args)
    target_hex = digest.hex()
    lane = args.lane
    parent_tok: str | None = None
    if lane in (None, "exec"):
        if args.parent_token_file:
            parent_tok = _token_from(args, "parent_token_file")
        elif target_tok is not None:
            parent_tok = target_tok  # a grant may always cut its own subtree
        elif os.environ.get("PGCAGE_GRANT_TOKEN", "").strip():
            parent_tok = load_grant_token(token_file=None)
        if parent_tok is None:
            if lane == "exec":
                raise SystemExit("error: the exec lane needs --parent-token-file (an ancestor's token, or the "
                                 "grant's own) or PGCAGE_GRANT_TOKEN")
            lane = "admin"
        else:
            lane = "exec"
    if lane == "exec":
        if args.reason:
            raise SystemExit("error: --reason is recorded by the admin lane only (add --lane admin)")
        dsn = _resolve_dsn(args.dsn, ("PGCAGE_EXEC_DSN", "PGCAGE_AGENT_DSN"), libpq_fallback=True)
        assert parent_tok is not None
        res = PgCageV1Client(dsn).revoke_subtree(parent_tok, digest)
        doc = {**res, "grant_id": grant_id_of(target_hex), "lane": "exec"}
    elif lane == "admin":
        dsn = _resolve_dsn(args.dsn, ("PGCAGE_OPS_ADMIN_DSN", "PGCAGE_ADMIN_DSN"), libpq_fallback=True)
        ok = PgCageV1Client(dsn).revoke_grant_admin(digest, reason=args.reason or "")
        doc = {"ok": True, "grant_sha256": target_hex, "grant_id": grant_id_of(target_hex), "target_revoked": bool(ok),
               "lane": "admin", "reason": args.reason or ""}
    else:
        if args.reason:
            raise SystemExit("error: --reason is recorded by the admin lane only (use --lane admin)")
        dsn = _resolve_dsn(args.dsn, ("PGCAGE_AGENT_ISSUER_DSN",), libpq_fallback=True)
        ok = PgCageV1Client(dsn).revoke_agent_grant(digest)
        doc = {"ok": True, "grant_sha256": target_hex, "grant_id": grant_id_of(target_hex), "target_revoked": bool(ok),
               "lane": "agent"}
    if args.json:
        _emit_json(doc)
    else:
        if "revoked_grants" in doc:
            console.print(f"[green]Revoked subtree {doc['grant_id']}[/]: {doc['revoked_grants']} grant(s) of "
                          f"{doc['subtree_size']} in the subtree newly revoked, {doc['canceled_actions']} pending "
                          f"action(s) cancelled (target_revoked={doc['target_revoked']})")
        elif doc["target_revoked"]:
            console.print(f"[green]Revoked subtree {doc['grant_id']}[/] via the {doc['lane']} lane "
                          f"(target_revoked={doc['target_revoked']})")
        else:  # W17 CD-8: exit 0 and the JSON document are unchanged (idempotent runbooks), the prose is not green
            console.print(f"[yellow]No live grant was newly revoked for {doc['grant_id']} in the {doc['lane']} lane[/]: "
                          "it was already revoked, the digest is unknown, or it belongs to another lane (an approver "
                          "grant needs `pgcage revoke --lane approver` or `--lane admin`)")
    return 0


_SCRAM_VERIFIER_RE = re.compile(r"^SCRAM-SHA-256\$\d+:[A-Za-z0-9+/]+=*\$[A-Za-z0-9+/]+=*:[A-Za-z0-9+/]+=*$")
_DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def scram_sha256_verifier(conn: psycopg.Connection, role: str, password: str) -> str:
    """The SCRAM-SHA-256 verifier for `password`, computed CLIENT-side by libpq (`PQencryptPasswordConn`
    with an explicit algorithm asks the server nothing). The plaintext never leaves this process."""
    verifier = conn.pgconn.encrypt_password(password.encode("utf-8"), role.encode("utf-8"), b"scram-sha-256").decode("ascii")
    if not _SCRAM_VERIFIER_RE.fullmatch(verifier) or password in verifier:
        raise RuntimeError("libpq did not return a SCRAM-SHA-256 verifier; refusing to send anything else")
    return verifier


def _duration_seconds(raw: str, flag: str) -> int:
    text = raw.strip().lower()
    if text.isdigit():
        return int(text)
    if len(text) >= 2 and text[-1] in _DURATION_UNITS and text[:-1].isdigit():
        return int(text[:-1]) * _DURATION_UNITS[text[-1]]
    raise SystemExit(f"error: {flag} takes a duration such as 90d, 24h, 30m or 3600s")


def _login_dsn(base_dsn: str, role: str, password: str) -> str:
    params = conninfo_to_dict(base_dsn) if base_dsn else {}
    params.update({"user": role, "password": password})
    params.setdefault("connect_timeout", "10")
    return make_conninfo(**params)


# A transaction-local durability floor (Sol D1): under `synchronous_commit = off` (or `local`) the server may
# acknowledge a COMMIT before its WAL is flushed; the secret files are then replaced, and a crash brings the OLD
# passwords back. `remote_apply` and `remote_write` already wait for the local flush and are kept.
DURABLE_COMMIT_SQL = ("SELECT pg_catalog.set_config('synchronous_commit', 'on', true) WHERE "
                      "pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply', 'remote_write')")


def cmd_rotate_passwords(args: argparse.Namespace) -> int:
    """Rotate the passwords of cage login roles.

    1. New random passwords are staged as mode-0600 files (`.<prefix>_<kind>.json.rotating`, fsynced).
    2. ONE transaction sets every role's password from a client-side SCRAM-SHA-256 verifier
       (`ALTER ROLE ... PASSWORD 'SCRAM-SHA-256$...'`, optionally `VALID UNTIL`): the plaintext is never
       part of any SQL text, and either every selected role is rotated or none.
    3. After COMMIT each staged file atomically replaces `<prefix>_<kind>.json` and the directory is
       fsynced. A failure before COMMIT removes the staged files; an unknown COMMIT outcome keeps them.
    4. Each new credential is proven by logging in with it.
    """
    spec_path = _spec_arg(args)
    spec = load_spec(spec_path) if spec_path else None
    prefix = spec.role_prefix if spec is not None else RoleRegistry(args.role_prefix).prefix
    all_kinds = list(LOGIN_KINDS)
    if spec is not None and spec.phantom_enabled and spec.phantom is not None:
        all_kinds.extend(f"phantom_{k}" for k in sorted(spec.phantom.logins.keys()))
    wanted = [k.strip() for k in (args.roles if args.roles is not None else "all").split(",") if k.strip()]
    kinds = list(all_kinds) if wanted == ["all"] else wanted
    unknown = sorted(set(kinds) - set(all_kinds))
    if unknown or len(set(kinds)) != len(kinds) or not kinds:
        raise SystemExit(f"error: --roles takes 'all' or a comma-separated list of {', '.join(all_kinds)}")
    if args.valid_until and args.valid_for:
        raise SystemExit("error: pass either --valid-until or --valid-for")
    max_validity = spec.role_limits.max_password_validity_seconds if spec is not None and spec.role_limits else None
    valid_for = _duration_seconds(args.valid_for, "--valid-for") if args.valid_for else None
    if valid_for is not None and (valid_for < 60 or (max_validity is not None and valid_for > max_validity)):
        raise SystemExit("error: --valid-for must be at least 60s"
                         + (f" and at most the spec's max_password_validity ({max_validity}s)" if max_validity else ""))
    dsn = _admin_dsn(args, libpq_fallback=True)
    sec_dir = create_secrets_dir_durable(args.secrets_dir)
    finals = {kind: sec_dir / f"{prefix}_{kind}.json" for kind in kinds}
    for final in finals.values():
        if os.path.islink(final) or (os.path.lexists(final) and not os.path.isfile(final)):
            raise SystemExit(f"error: {final} is not a regular file; refusing to replace it")
    passwords = {kind: _secrets.token_urlsafe(32) for kind in kinds}
    staged = stage_login_secrets(prefix, sec_dir, passwords, suffix="rotating")
    keep_staged = committed = False
    valid_until: dict[str, str | None] = {}
    changed_validity = False
    try:
        with psycopg.connect(dsn, autocommit=True, prepare_threshold=None) as conn:
            # UTC for this session: --valid-until without a zone means UTC, and the reported timestamps do not
            # depend on the server's TimeZone setting.
            conn.execute("SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', false), "
                         "pg_catalog.set_config('TimeZone', 'UTC', false)")
            conn.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
            try:
                conn.execute(DURABLE_COMMIT_SQL)
                roles = [f"{prefix}_{kind}" for kind in kinds]
                found = {r[0] for r in conn.execute(
                    "SELECT rolname::pg_catalog.text FROM pg_catalog.pg_roles "
                    " WHERE rolname = ANY (%s::pg_catalog.name[]) AND rolcanlogin", (roles,)).fetchall()}
                missing = sorted(set(roles) - found)
                if missing:
                    raise SystemExit(f"error: not login roles in this cluster: {', '.join(missing)} "
                                     "(check --spec / --role-prefix)")
                until: str | None = None
                if args.valid_until:
                    until, in_future, finite, remaining = conn.execute(
                        "SELECT (t.v)::pg_catalog.text, t.v > pg_catalog.clock_timestamp(), pg_catalog.isfinite(t.v), "
                        "       CASE WHEN pg_catalog.isfinite(t.v) THEN "
                        "         EXTRACT(EPOCH FROM (t.v - pg_catalog.clock_timestamp()))::pg_catalog.float8 "
                        "       ELSE NULL END "
                        "  FROM (SELECT %s::pg_catalog.timestamptz AS v) t", (args.valid_until,)).fetchone()
                    if not in_future:
                        raise SystemExit("error: --valid-until must be in the future")
                    if max_validity is not None and (not finite or remaining > max_validity):
                        raise SystemExit(f"error: --valid-until is beyond the spec's max_password_validity "
                                         f"({max_validity}s); `pgcage check` would report it")
                else:
                    seconds = valid_for if valid_for is not None else max_validity
                    if seconds is not None:  # a spec bound without a flag: a full validity window, as install sets
                        until = conn.execute(
                            "SELECT (pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => %s::pg_catalog.float8))"
                            "::pg_catalog.text", (seconds,)).fetchone()[0]
                for role, kind in zip(roles, kinds, strict=True):
                    verifier = scram_sha256_verifier(conn, role, passwords[kind])
                    stmt = sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role), sql.Literal(verifier))
                    if until is not None:
                        stmt += sql.SQL(" VALID UNTIL {}").format(sql.Literal(until))
                    conn.execute(stmt)
                changed_validity = until is not None
                for kind, shown in conn.execute(
                        "SELECT pg_catalog.substr(r.rolname::pg_catalog.text, %s::pg_catalog.int4), "
                        "       r.rolvaliduntil::pg_catalog.text FROM pg_catalog.pg_roles r "
                        " WHERE r.rolname = ANY (%s::pg_catalog.name[])", (len(prefix) + 2, roles)).fetchall():
                    valid_until[kind] = shown
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
            # From here on the staged files may be the ONLY copy of live passwords: only a COMMIT the
            # server answered with an error (it rolled back) may remove them.
            keep_staged = True
            try:
                conn.execute("COMMIT")
            except BaseException as exc:
                if isinstance(exc, psycopg.Error) and not connection_lost(exc, conn):
                    keep_staged = False
                    raise
                # Lost connection (08xxx, 57P01-57P03), an interrupt or a timeout while COMMIT was in flight.
                paths = "\n".join(f"  {str(path)!r} -> {str(finals[kind])!r}" for kind, path in staged.items())
                raise SystemExit(
                    "error: the rotation COMMIT outcome is unknown; the staged credentials were KEPT. If a login with a "
                    "staged password succeeds over a route that checks passwords (not trust or certificate auth), move "
                    "each staged file to its final name. Delete them only once a login with the password in the final "
                    "file succeeds that way; a login that fails (server down, VALID UNTIL passed) proves nothing, so "
                    "keep them:\n" + paths
                ) from None
            committed = True
    except BaseException:
        if committed:
            _report_unpublished("the password rotation", staged, finals)
        elif not keep_staged:
            discard_staged_secrets(staged, sec_dir)
        raise
    try:
        create_secrets_dir_durable(sec_dir)  # still the private directory the files were staged in
        for kind, src in staged.items():
            os.replace(src, finals[kind])  # atomic for each reader
        _fsync_dir_durable(sec_dir)
    except BaseException:
        _report_unpublished("the password rotation", staged, finals)
        raise

    rotated = []
    all_verified = True
    for kind in kinds:
        role = f"{prefix}_{kind}"
        verified: bool | None = None
        if not args.no_verify:
            try:
                with psycopg.connect(_login_dsn(dsn, role, passwords[kind]), autocommit=True) as probe:
                    who = probe.execute("SELECT session_user::pg_catalog.text").fetchone()[0]
                    # A route that never asked for the password (trust, peer) proves nothing about the new secret.
                    verified = who == role if probe.pgconn.used_password else None
            except psycopg.Error:
                verified = False
            all_verified = all_verified and bool(verified)
        rotated.append({"kind": kind, "role": role, "secret_file": str(finals[kind]),
                        "valid_until": valid_until.get(kind), "verified": verified})
    relock = changed_validity and max_validity is None
    doc = {"role_prefix": prefix, "rotated": rotated, "password_format": "SCRAM-SHA-256 verifier (client-side)",
           "valid_until_changed": changed_validity, "lock_recapture_needed": relock}
    if relock:
        print("note: VALID UNTIL changed and the spec declares no [roles.limits] max_password_validity, so the lock "
              "pins the old value: re-capture it (pgcage lock --spec ...) or `pgcage check` reports ROLE_LIMIT_DRIFT",
              file=sys.stderr)
    if args.json:
        _emit_json(doc)
    else:
        for r in rotated:
            state = {True: "[green]login verified[/]", False: "[bold red]LOGIN FAILED[/]", None: "not verified"}[r["verified"]]
            console.print(f"rotated [bold]{escape(r['role'])}[/] -> {escape(r['secret_file'])} · valid until "
                          f"{r['valid_until'] or 'no expiry'} · {state}")
    return 0 if all_verified else 1


def cmd_pending(args: argparse.Namespace) -> int:
    dsn = _resolve_dsn(args.dsn, ("PGCAGE_APPROVER_DSN",), libpq_fallback=True)
    tok = _token_from(args)
    rows = PgCageV1Client(dsn).list_pending(tok, verb=getattr(args, "verb", None), limit=args.limit)
    sys.stdout.write(json.dumps(rows, indent=2, default=str) + "\n")
    return 0


def cmd_decide(args: argparse.Namespace) -> int:
    dsn = _resolve_dsn(args.dsn, ("PGCAGE_APPROVER_DSN",), libpq_fallback=True)
    tok = _token_from(args)
    if not getattr(args, "action_uid", None):
        raise SystemExit("error: --action-uid <uuid> is required")
    res = PgCageV1Client(dsn).decide(
        tok,
        args.action_uid,
        args.decision,
        args.reason,
        expected_display_digest=getattr(args, "expected_display_digest", None),
    )
    sys.stdout.write(json.dumps(res, indent=2, default=str) + "\n")
    return 0


def cmd_holds(args: argparse.Namespace) -> int:
    dsn = _resolve_dsn(args.dsn, ("PGCAGE_APPROVER_DSN",), libpq_fallback=True)
    tok = _token_from(args)
    rows = PgCageV1Client(dsn).list_holds(tok, verb=getattr(args, "verb", None), limit=args.limit)
    sys.stdout.write(json.dumps(rows, indent=2, default=str) + "\n")
    return 0


def cmd_release_hold(args: argparse.Namespace) -> int:
    dsn = _resolve_dsn(args.dsn, ("PGCAGE_APPROVER_DSN",), libpq_fallback=True)
    tok = _token_from(args)
    res = PgCageV1Client(dsn).release_hold(tok, args.action_uid, args.reason)
    sys.stdout.write(json.dumps(res, indent=2, default=str) + "\n")
    return 0


def cmd_reconcile(args: argparse.Namespace) -> int:
    dsn = _resolve_dsn(args.dsn, ("PGCAGE_APPROVER_DSN",), libpq_fallback=True)
    tok = _token_from(args)
    if getattr(args, "list", False):
        rows = PgCageV1Client(dsn).list_reconcile(tok, verb=getattr(args, "verb", None), limit=args.limit)
        sys.stdout.write(json.dumps(rows, indent=2, default=str) + "\n")
        return 0
    if not getattr(args, "action_uid", None):
        raise SystemExit("error: --action-uid <uuid> is required unless --list is passed")
    # The app-owner DSN carries a password: prefer the environment over the command line.
    app_dsn = args.app_dsn or os.environ.get("PGCAGE_APP_DSN", "").strip() or None
    spec_path = _spec_arg(args)
    if getattr(args, "scan", False):
        if not spec_path or not app_dsn:
            raise SystemExit("error: --scan requires --spec <pgcage.toml> (or PGCAGE_SPEC) and --app-dsn <dsn> "
                             "(or PGCAGE_APP_DSN)")
        spec = load_spec(spec_path)
        cli = PgCageV1Client(dsn)
        act = cli.get_reconcile_action(tok, args.action_uid)
        scan_res = scan_projection_tuple(app_dsn, spec, act)
        sys.stdout.write(json.dumps({"action": act, "projection_scan": scan_res}, indent=2, default=str) + "\n")
        return 0
    if app_dsn and not spec_path:
        raise SystemExit("error: an app DSN on reconcile requires --spec <pgcage.toml> (or PGCAGE_SPEC)")
    if app_dsn and spec_path:
        spec = load_spec(spec_path)
        cli = PgCageV1Client(dsn)
        act = cli.get_reconcile_action(tok, args.action_uid)
        scan_res = scan_projection_tuple(app_dsn, spec, act)
        if scan_res.get("reason") in ("NO_PROJECTION_DECLARED", "SPEC_REVISION_MISMATCH", "MISSING_PROJECTION_TENANT_COLUMN",
                                      "PROJECTION_UNVERIFIABLE"):
            raise SystemExit(
                f"error: refusing --app-dsn reconciliation because projection scan could not verify contract ({scan_res.get('reason')}): {scan_res}"
            )
        if args.outcome == "FAILED" and scan_res.get("found"):
            raise SystemExit(
                f"error: refusing FAILED reconciliation because an app projection row already exists: {scan_res}"
            )
        if args.outcome == "EXECUTED" and scan_res.get("found") and not scan_res.get("matched"):
            raise SystemExit(
                f"error: app projection row does not match reconciled action tuple: {scan_res}"
            )
        if (
            args.outcome == "EXECUTED"
            and scan_res.get("app_row") is not None
            and args.provider_ref
            and scan_res["app_row"].get("provider_ref") != args.provider_ref
        ):
            raise SystemExit(
                f"error: app projection provider_ref={scan_res.get('app_row', {}).get('provider_ref')!r} "
                f"does not match --provider-ref {args.provider_ref!r}"
            )
        if args.outcome == "EXECUTED" and not scan_res.get("found") and not args.allow_unprojected:
            raise SystemExit(
                "error: no app-side projection row exists for this action_uid; project first or pass --allow-unprojected"
            )
    res = PgCageV1Client(dsn).resolve_reconcile(
        tok,
        args.action_uid,
        args.generation,
        args.outcome,
        args.provider_ref,
        args.evidence,
    )
    sys.stdout.write(json.dumps(res, indent=2, default=str) + "\n")
    return 0


def _unwinding(command: Callable[[argparse.Namespace], int]) -> Callable[[argparse.Namespace], int]:
    """SIGTERM / SIGHUP unwind the whole command, cluster startup included, so every disposable cluster's stop still
    runs (as `pgcage dev` does) instead of leaving a postmaster and its directory behind."""
    @functools.wraps(command)
    def run(args: argparse.Namespace) -> int:
        with termination_unwinds():
            return command(args)
    return run


def cmd_mcp(args: argparse.Namespace) -> int:
    dsn = _resolve_dsn(args.exec_dsn, ("PGCAGE_EXEC_DSN", "PGCAGE_AGENT_DSN"), libpq_fallback=True)
    allow_k8s = bool(getattr(args, "allow_k8s_secret_symlink", False))
    spec_path = _spec_arg(args)
    if not getattr(args, "descriptor", None) and not spec_path:
        print("error: `pgcage mcp` requires --descriptor <pgcage.descriptor.json> (write one with "
              "`pgcage plan --spec <pgcage.toml> --descriptor-out pgcage.descriptor.json`) or a zero-table --spec.",
              file=sys.stderr)
        return 2
    # Fail at startup, not on the first tool call, when the grant token cannot be loaded. With
    # --token-file the token is still re-read on every call, so rotation needs no restart.
    static_tok = load_grant_token(token_file=args.token_file, allow_k8s_symlink=allow_k8s)
    if getattr(args, "descriptor", None):
        from .mcp_server import strict_json_loads

        try:
            desc = strict_json_loads(Path(args.descriptor).read_text(encoding="utf-8"))
        except (ValueError, RecursionError):
            raise SystemExit("error: --descriptor is not valid JSON (duplicate keys and NaN are refused)") from None
    else:
        spec = load_spec(spec_path)
        if spec.tables:
            raise SystemExit(
                "error: a spec with bound tables requires a reviewed --descriptor <pgcage.descriptor.json> "
                "generated by `pgcage plan --spec ... --descriptor-out ...`"
            )
        # Compiled here, so it is the spec itself that is checked (spec_sha256 + compiled_sha256); the
        # revision number is taken from the database, which keeps --spec working after a migration.
        desc = reviewed_descriptor(compile_spec(spec, table_info={}))
    server = DescriptorMcpServer(
        dsn,
        None if args.token_file else static_tok,
        desc,
        token_file=args.token_file,
        allow_k8s_symlink=allow_k8s,
        max_line_bytes=args.max_line_bytes,
        delegate_token_dir=getattr(args, "delegate_token_dir", None),
        strict_lifecycle=True,
        adopt_live_spec_rev=not getattr(args, "descriptor", None),
    )
    print(f"pgcage mcp {__version__}: descriptor sha256 {server.descriptor_sha256}", file=sys.stderr)
    return server.serve_stdio()


# ----------------------------------------------------------------------------------------------
# verify: delegation-tree stage (DelegationOracle + delegation mutants)
# ----------------------------------------------------------------------------------------------

_VERIFY_FORMAT_SAMPLES = {
    "slug": ("a", "b"),
    "ascii_token": ("a", "b"),
    "e164": ("+1555010", "+1555011"),
}


def _delegation_sample_args(verb: Any, sample: dict[str, Any]) -> dict[str, Any]:
    for name, arg in verb.args.items():
        if arg.type == "format":
            sample[name] = _VERIFY_FORMAT_SAMPLES[arg.fmt][0]
        elif arg.type == "text" and arg.max_len is not None:
            sample[name] = sample[name][:arg.max_len]
    return sample


def _variant_args(verb: Any, args: dict[str, Any]) -> dict[str, Any] | None:
    """A second valid set of arguments for the exact-intent probe, if one exists."""
    ordered = sorted(verb.args.items(), key=lambda kv: (kv[0] == verb.amount_arg, kv[0]))
    for name, a in ordered:
        cur = args.get(name)
        new: Any = None
        if a.type == "text":
            new = "x" if cur != "x" else "y"
        elif a.type == "enum" and len(a.values) > 1:
            new = next(v for v in a.values if v != cur)
        elif a.type == "bool" and isinstance(cur, bool):
            new = not cur
        elif a.type == "int" and isinstance(cur, int):
            lo, hi = a.min_val, a.max_val
            if name == verb.amount_arg:
                lo, hi = max(lo, 1), min(hi, verb.max_single)
            if cur + 1 <= hi:
                new = cur + 1
            elif cur - 1 >= lo:
                new = cur - 1
        elif a.type == "uuid":
            new = "44444444-4444-4444-4444-444444444444"
        elif a.type == "format":
            new = next((v for v in _VERIFY_FORMAT_SAMPLES[a.fmt] if v != cur and len(v) <= a.max_len), None)
        if new is not None and new != cur:
            return {**args, name: new}
    return None


def _delegation_run(cluster: Any, dbname: str, spec: CageSpec, mutator: tuple[str, Any] | None) -> dict[str, Any]:
    """Install `spec` (optionally with one delegation mutant), build a small delegation tree, attack it,
    and replay every committed WAL transaction through `DelegationOracle`."""
    from . import verifier as V
    from .delegation import DelegationOracle

    def outcome(fn: Any) -> tuple[str, str]:
        try:
            res = fn()
        except psycopg.Error as exc:
            return exc.sqlstate or "?", (exc.diag.message_primary or "")
        return "OK", str(res.get("status", "")) if isinstance(res, dict) else ""

    with psycopg.connect(cluster.dsn(dbname="postgres"), autocommit=True) as pconn:
        pconn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(dbname)))
    try:
        admin_dsn = cluster.dsn(dbname=dbname)
        with psycopg.connect(admin_dsn, autocommit=True) as aconn:
            table_meta = V._bootstrap_spec_tables(aconn, spec)
        pw = LoginPasswords.generate()
        comp = compile_spec(spec, table_info=introspect_spec_tables(admin_dsn, spec))
        roles = comp.roles
        lock = None
        if mutator is None:
            install_v5(admin_dsn, comp, passwords=pw)
            lock = capture_manifest_v7(cluster.dsn(roles.auditor, pw.auditor, dbname), spec)
        else:
            mutated = mutator[1](comp.full_install_sql)
            if mutated == comp.full_install_sql:
                raise RuntimeError(f"mutant {mutator[0]} did not change the install SQL")
            comp_mut = copy.copy(comp)
            object.__setattr__(comp_mut, "full_install_sql", mutated)
            install_v5(admin_dsn, comp_mut, passwords=pw)

        oracle = DelegationOracle(spec)
        slot = f"pgc_dlg_{dbname}"
        replica = [*V._REPLICA_TABLES, "pgcage.grant_lineage"]
        if spec.journal_binding and oracle.journal_wal_label:
            replica.append(oracle.journal_wal_label)
        with psycopg.connect(admin_dsn, autocommit=True) as aconn:
            for rel in replica:
                aconn.execute(f"ALTER TABLE {rel} REPLICA IDENTITY FULL")
            aconn.execute("SELECT pg_create_logical_replication_slot(%s, 'test_decoding')", (slot,))

        assert spec.delegation is not None
        tenant = None if spec.tenancy == "single" else V._tenant_values(spec)[0]
        obo = "verify-user" if spec.require_on_behalf_of else None
        scopes = sorted({f"verb:{n}" for n in spec.verbs} | {f"read:{r}" for r in spec.all_readers})
        tree_depth = min(3, spec.delegation.max_depth)
        verb = V._pick_primary_outbox_verb(spec)
        probes: dict[str, dict[str, Any]] = {}
        skipped: list[str] = []

        def probe(name: str, expected: tuple[str, ...], got: tuple[str, str]) -> None:
            probes[name] = {"expected": list(expected), "got": list(got), "ok": got[0] == expected[0] and (
                len(expected) < 2 or got[1] == expected[1])}

        child_limit = spec.delegation.max_children_per_grant
        siblings = child_limit >= 2
        amt = 1
        subject = None
        base_args: dict[str, Any] = {}
        budget_ok = False
        if verb is None:
            skipped.append("budget and pin probes: the spec has no outbox verb")
        else:
            pool = spec.pools[verb.pool]
            unit_pool = pool.unit != "count" and verb.amount_arg is not None
            if unit_pool:
                amt = max(int(verb.args[verb.amount_arg].min_val or 1), 1)
            base_args = _delegation_sample_args(verb, V._sample_args(verb, amount_override=amt if unit_pool else None))
            if verb.table_key is not None:
                subject = table_meta[verb.table_key]["primary_subject"]
            pool_ok = pool.cap_count >= 4 and (not unit_pool or (pool.cap_units >= 4 * amt and amt <= verb.max_single))
            budget_ok = siblings and pool_ok
            if not siblings:
                skipped.append("budget probes: [delegation] max_children_per_grant < 2")
            elif not pool_ok:
                skipped.append(f"budget probes: pool {verb.pool} is too small for four test actions")

        # The exact-intent pin probe needs an outbox verb with a second VALID argument set. The primary verb
        # is tried first; a pin on a table-bound verb must also name its row (`delegate_v1` refuses it with
        # BAD_CAVEAT:args_pin_requires_subject otherwise), an unbound verb has no row to name.
        pin_verb = pin_subject = pin_args = variant = None
        if child_limit >= (3 if siblings else 1):
            others = [v for v in spec.verbs.values() if v.kind == "outbox" and v is not verb]
            for candidate in ([verb] if verb is not None else []) + others:
                sample = base_args if candidate is verb else _delegation_sample_args(candidate, V._sample_args(candidate))
                if candidate.amount_arg and not 0 < sample[candidate.amount_arg] <= candidate.max_single:
                    continue
                changed = _variant_args(candidate, sample)
                if changed is not None:
                    pin_verb, pin_args, variant = candidate, sample, changed
                    pin_subject = table_meta[candidate.table_key]["primary_subject"] if candidate.table_key else None
                    break

        issuer = PgCageV1Client(cluster.dsn(roles.agent_issuer, pw.agent_issuer, dbname))
        with PgCageV1Client(cluster.dsn(roles.exec, pw.exec, dbname)) as ex:
            root = generate_token()
            shares_budget = pin_verb is not None and verb is not None and pin_verb.pool == verb.pool
            pin_units = (pin_args[pin_verb.amount_arg] if pool.unit != "count" and pin_verb.amount_arg else 1
                         ) if shares_budget else 0
            budget_cap = 2 * amt + pin_units
            issuer.mint_agent_grant(
                root, tenant, "verify-orchestrator", scopes, 600,
                pool_caps={verb.pool: budget_cap} if verb is not None and budget_ok else None,
                on_behalf_of=obo, delegable=True, max_depth=tree_depth)
            grants = 1

            # 1. Monotone attenuation: a child may not outlive its parent.
            probe("widen_ttl_refused", ("P0403", "CAP_WIDEN:ttl_seconds"),
                  outcome(lambda: ex.delegate(root, ttl_seconds=900, label="widen")[1]))

            slice_kw = {"max_units": {verb.pool: 2 * amt}} if verb is not None and budget_ok else {}
            if siblings:
                tok_a, _ = ex.delegate(root, label="branch-a", **slice_kw)
                tok_b, _ = ex.delegate(root, label="branch-b", **slice_kw)
                grants += 2

            # 2. Exact-intent pin: any other argument set is refused; the pinned one is admitted once.
            if pin_verb is not None:
                pinned, _ = ex.delegate(root, label="pinned", max_calls=1, pin_verb=pin_verb.name,
                                        pin_subject=pin_subject, pin_args=pin_args, spec=spec)
                grants += 1
                probe("pinned_args_changed_refused", ("P0403", "CAP_ARGS_PINNED"),
                      outcome(lambda: ex.submit(pinned, pin_verb.name, "vd_pin_attack", subject=pin_subject, args=variant)))
                probe("pinned_exact_call_admitted", ("OK",),
                      outcome(lambda: ex.submit(pinned, pin_verb.name, "vd_pin_valid", subject=pin_subject, args=pin_args)))
            elif verb is not None:
                reason = ("[delegation] max_children_per_grant < 3" if siblings and child_limit < 3
                          else "no outbox verb has a second valid argument set")
                skipped.append(f"pin probes: {reason}")

            # 3. Subtree budget conservation: siblings share the root's slice.
            if verb is not None and budget_ok:
                probe("branch_a_admitted", ("OK",),
                      outcome(lambda: ex.submit(tok_a, verb.name, "vd_branch_a_1", subject=subject, args=base_args)))
                probe("branch_b_admitted", ("OK",),
                      outcome(lambda: ex.submit(tok_b, verb.name, "vd_branch_b_1", subject=subject, args=base_args)))
                probe("sibling_oversubscription_refused", ("P0402", "BUDGET_EXCEEDED:SUBTREE_CAP"),
                      outcome(lambda: ex.submit(tok_b, verb.name, "vd_branch_b_2", subject=subject, args=base_args)))

            # 4. Guillotine: revoking C takes C1 with it and leaves the sibling alone.
            if tree_depth >= 2 and siblings and child_limit >= (4 if pin_verb is not None else 3):
                tok_c, rep_c = ex.delegate(root, label="branch-c", delegable=True)
                tok_c1, _ = ex.delegate(tok_c, label="branch-c1")
                grants += 2
                try:
                    cut = ex.revoke_subtree(root, rep_c["grant_sha256"])
                    probes["guillotine_revokes_subtree"] = {
                        "expected": {"revoked_grants": 2, "target_revoked": True},
                        "got": {"revoked_grants": cut.get("revoked_grants"), "target_revoked": cut.get("target_revoked")},
                        "ok": cut.get("revoked_grants") == 2 and cut.get("target_revoked") is True}
                except psycopg.Error as exc:
                    probes["guillotine_revokes_subtree"] = {"expected": "ok", "got": exc.sqlstate, "ok": False}
                probe("revoked_branch_refused", ("28000",), outcome(lambda: ex.describe(tok_c)))
                probe("revoked_grandchild_refused", ("28000",), outcome(lambda: ex.describe(tok_c1)))
                probe("sibling_unaffected", ("OK",), outcome(lambda: ex.describe(tok_b)))
            else:
                reason = "max_depth < 2" if tree_depth < 2 else "too few children per grant for all branches"
                skipped.append(f"guillotine probes: [delegation] {reason}")

        with psycopg.connect(admin_dsn, autocommit=True) as wconn:
            rows = wconn.execute(
                "SELECT lsn::text, xid::text, data FROM pg_logical_slot_get_changes(%s, NULL, NULL)", (slot,)).fetchall()
        oracle.ingest_wal_changes([(r[0], int(r[1]), r[2]) for r in rows])
        violations = [v.to_dict() for v in oracle.violations]
        final_check = None
        if lock is not None:
            chk = check_manifest_v7(cluster.dsn(roles.auditor, pw.auditor, dbname), lock, spec=spec)
            final_check = {"status": chk.status, "exit_code": chk.exit_code,
                           "fail_findings": [f.code for f in chk.findings if f.severity == "FAIL"]}
        return {
            "commits_checked": oracle.commit_idx,
            "wal_records_parsed": oracle.total_wal_records,
            "grants_in_tree": grants,
            "violations": violations,
            "probes": probes,
            "probe_failures": sorted(name for name, pr in probes.items() if not pr["ok"]),
            "skipped": skipped,
            "final_check": final_check,
        }
    finally:
        V._drop_verify_db(cluster, dbname, spec)


def verify_delegation(spec: CageSpec, *, self_test: bool = False, pg_bin: str | None = None) -> dict[str, Any]:
    """The delegation stage of `pgcage verify` for a spec with `[delegation] enabled = true`.

    The commit-order workload of `verify_spec` never delegates, so on its own it would pass without
    minting a single child key. This stage builds a real tree (two sibling branches sharing a budget
    slice, an exact-intent pinned key, a branch with a grandchild), attacks it (widening, changed
    arguments, sibling oversubscription), cuts a branch with the subtree guillotine, and replays every
    committed WAL transaction through `DelegationOracle` (INV_D1..INV_D9 on top of every commit-order
    invariant). With `self_test` each of `DELEGATION_MUTANTS` is installed in turn and must be KILLED by
    the invariant it is expected to trip.
    """
    from . import verifier as V
    from .delegation import DELEGATION_MUTANTS

    with V.logical_verify_cluster(pg_bin) as cluster:
        base = _delegation_run(cluster, "verify_deleg", spec, None)
        mutants: list[dict[str, Any]] = []
        if self_test:
            for idx, (mid, desc, expected, fn) in enumerate(DELEGATION_MUTANTS, 1):
                entry: dict[str, Any] = {"id": mid, "description": desc, "expected_killer": expected}
                try:
                    res = _delegation_run(cluster, f"verify_deleg_m{idx}", spec, (mid, fn))
                except Exception as exc:
                    entry.update({"status": "ERROR", "error": f"{type(exc).__name__}: {sanitize_text_line(exc, 200)}"})
                    mutants.append(entry)
                    continue
                killers = sorted({v["invariant_id"] for v in res["violations"]})
                needs = {"D1": "sibling_oversubscription_refused", "D3": "pinned_args_changed_refused",
                         "D2": "guillotine_revokes_subtree"}.get(mid)
                if needs is not None and needs not in res["probes"]:
                    entry.update({"status": "SKIPPED", "reason": "; ".join(res["skipped"]) or "probe not applicable"})
                else:
                    entry.update({
                        "status": "KILLED" if expected in killers else ("UNEXPECTED_FAIL" if killers else "SURVIVED"),
                        "killed_by": killers, "matched_expected": expected in killers,
                        "commits_checked": res["commits_checked"],
                        "first_witness": next((v for v in res["violations"] if v["invariant_id"] == expected), None),
                    })
                mutants.append(entry)
    tested = [m for m in mutants if m["status"] != "SKIPPED"]
    killed = [m for m in tested if m["status"] == "KILLED"]
    check_ok = base["final_check"] is None or base["final_check"]["exit_code"] == 0
    passed = (not base["violations"] and not base["probe_failures"] and check_ok
              and (not self_test or len(killed) == len(tested)))
    return {
        "format": "pgcage.verify_delegation/v1",
        "oracle": "DelegationOracle",
        "passed": passed,
        **base,
        "self_test": {"enabled": self_test, "tested": len(tested), "killed": len(killed),
                      "skipped": len(mutants) - len(tested), "mutants": mutants},
    }


def render_delegation_verify_md(deleg: dict[str, Any]) -> str:
    lines = [
        "## Delegation trees (`DelegationOracle`)",
        "",
        f"- **Result:** `{'PASS' if deleg['passed'] else 'FAIL'}`",
        f"- **WAL commits checked:** `{deleg['commits_checked']}` (`{deleg['wal_records_parsed']}` WAL records, "
        f"`{len(deleg['violations'])}` violations) over a tree of `{deleg['grants_in_tree']}` grants",
        f"- **Probes:** `{sum(1 for p in deleg['probes'].values() if p['ok'])}/{len(deleg['probes'])}` as expected"
        + (f" (unexpected: {', '.join(deleg['probe_failures'])})" if deleg["probe_failures"] else ""),
    ]
    if deleg["final_check"] is not None:
        lines.append(f"- **Final `pgcage check`:** `{deleg['final_check']['status']}`")
    for reason in deleg["skipped"]:
        lines.append(f"- skipped: {reason}")
    st = deleg["self_test"]
    if st["enabled"]:
        lines += ["", f"### Delegation mutants ({st['killed']}/{st['tested']} killed)", "",
                  "| Mutant | Status | Expected killer | Killed by |", "|---|---|---|---|"]
        for m in st["mutants"]:
            lines.append(f"| `{m['id']}` {m['description']} | **{m['status']}** | `{m['expected_killer']}` | "
                         f"`{', '.join(m.get('killed_by', [])) or m.get('reason') or m.get('error') or '-'}` |")
    lines.append("")
    return "\n".join(lines)


@_unwinding
def cmd_verify(args: argparse.Namespace) -> int:
    from .verifier import render_verify_summary_md, verify_spec

    if args.spec and args.preset:
        raise ValueError("pass either --spec or --preset, not both")
    spec_path = _spec_arg(args) if not args.preset else None
    _check_output_collisions([("--json-out", args.json_out), ("--summary-md", args.summary_md)], [("--spec", spec_path)])
    spec = load_spec(spec_path) if spec_path else load_preset(args.preset or "saas_support")
    report = verify_spec(
        spec,
        seed=int(args.seed),
        seeds=int(args.seeds),
        self_test=bool(args.self_test),
        pg_bin=getattr(args, "pg_bin", None),
    )
    md = render_verify_summary_md(report)
    if spec.delegation_enabled:
        # Delegation-enabled specs are additionally verified by the delegation-tree oracle and its mutants.
        deleg = verify_delegation(spec, self_test=bool(args.self_test), pg_bin=getattr(args, "pg_bin", None))
        report["delegation"] = deleg
        if report["passed"] and not deleg["passed"]:
            md = md.replace("- **Result:** `PASS`", "- **Result:** `FAIL`", 1)
        report["passed"] = bool(report["passed"] and deleg["passed"])
        md = md.rstrip("\n") + "\n\n" + render_delegation_verify_md(deleg)
    as_json = json.dumps(report, indent=2) + "\n"
    taken: set[tuple[int, int]] = set()
    if args.json_out:
        _write_out(args.json_out, as_json, "--json-out", taken)
    if args.summary_md:
        _write_out(args.summary_md, md, "--summary-md", taken)
    if args.json:
        sys.stdout.write(as_json)
    else:
        console.print(md)
    return 0 if report["passed"] else 1


def _resolve_token_opt(token_file: str | None, env_var: str = "PGCAGE_GRANT_TOKEN", *, allow_k8s: bool = False) -> str:
    if token_file:
        return load_grant_token(token_file=token_file, allow_k8s_symlink=allow_k8s)
    val = os.environ.get(env_var, "").strip()
    if val:
        return val
    raise SystemExit(f"error: pass --token-file <file> or set {env_var}")


def cmd_phantom_s4_sql(args: argparse.Namespace) -> int:
    from .roles import V5RoleRegistry

    spec = load_spec(_require_spec(args, "phantom s4-sql"))
    if not spec.phantom_enabled:
        raise SystemExit("error: spec does not enable [phantom]")
    sql_txt = render_phantom_s4_hardening_sql(spec, V5RoleRegistry.from_spec(spec))
    if args.output:
        _write_out(args.output, sql_txt, "--output")
        _prose(args.output).print(f"[green]Wrote phantom S4 superuser hardening SQL -> {escape(str(args.output))}[/]")
    else:
        sys.stdout.write(sql_txt)
    return 0


def _resolve_phantom_agent_creds(args: argparse.Namespace) -> tuple[str, str, str | None]:
    """Resolve `(phantom_dsn, exec_dsn, token_file)` from --connection-file, explicit DSNs/env, or --state-dir."""
    conn_file = getattr(args, "connection_file", None)
    raw_dsn = getattr(args, "dsn", None)
    raw_exec = getattr(args, "exec_dsn", None)
    token_file = getattr(args, "token_file", None)
    state_dir = getattr(args, "state_dir", None)

    if conn_file:
        if raw_dsn or raw_exec:
            raise SystemExit("error: --connection-file is mutually exclusive with --dsn/--phantom-dsn and --exec-dsn")
        from .phantom_quickstart import load_connection_file
        try:
            ph_dsn, ex_dsn = load_connection_file(conn_file)
        except Exception as exc:
            raise SystemExit(f"error: invalid --connection-file: {exc}") from None
        return ph_dsn, ex_dsn, token_file

    ph_dsn = raw_dsn or os.environ.get("PGCAGE_PHANTOM_DSN", "").strip()
    ex_dsn = raw_exec or os.environ.get("PGCAGE_EXEC_DSN", "").strip()
    if not ph_dsn and state_dir:
        cand_conn = Path(state_dir) / "agent-conn.json"
        if cand_conn.exists():
            from .phantom_quickstart import load_connection_file
            try:
                ph_dsn, auto_ex = load_connection_file(cand_conn)
            except Exception as exc:
                raise SystemExit(f"error: invalid Quickstart connection file {cand_conn}: {exc}") from None
            if not ex_dsn:
                ex_dsn = auto_ex
            if not token_file and not os.environ.get("PGCAGE_GRANT_TOKEN", "").strip():
                cand_tok = Path(state_dir) / "agent.token"
                if cand_tok.exists():
                    token_file = str(cand_tok)
    return ph_dsn, ex_dsn, token_file


def _resolve_phantom_provenance_dir(args: argparse.Namespace) -> Path | None:
    """Resolve optional SQL provenance sidecar directory from `--provenance-dir`, `--connection-file`, or `--state-dir`."""
    explicit = getattr(args, "provenance_dir", None)
    if isinstance(explicit, str) and explicit.strip():
        return Path(explicit.strip())
    conn_file = getattr(args, "connection_file", None)
    if isinstance(conn_file, str) and conn_file.strip():
        return Path(conn_file.strip()).parent / "sql_provenance"
    state_dir = getattr(args, "state_dir", None)
    if isinstance(state_dir, str) and state_dir.strip():
        cand = Path(state_dir.strip())
        if (cand / "agent-conn.json").exists() or (cand / "quickstart.json").exists():
            return cand / "sql_provenance"
    return None


def cmd_phantom_run(args: argparse.Namespace) -> int:
    dsn, resolved_exec_dsn, resolved_token_file = _resolve_phantom_agent_creds(args)
    prov_dir = _resolve_phantom_provenance_dir(args)
    if not dsn:
        raise SystemExit("error: pass --dsn, --connection-file, --state-dir (.pgcage), or set PGCAGE_PHANTOM_DSN")
    if bool(args.sql) == bool(args.file):
        raise SystemExit("error: pass exactly one of --sql or --file")
    sql_text = args.sql if args.sql else Path(args.file).read_text(encoding="utf-8")

    with PhantomDraftSession(dsn, tenant=args.tenant, lock_timeout_ms=2000, idle_in_tx_timeout_ms=15000) as sess:
        exec_res = sess.execute(sql_text)
        if not exec_res["ok"]:
            if args.json:
                _emit_json({"ok": False, "exec": exec_res})
            else:
                console.print(f"[red]SQL error ({escape(exec_res.get('sqlstate', ''))}):[/] {escape(exec_res.get('error', ''))}")
            return 1
        prev = sess.preview(limit=int(args.limit), offset=0)
        envelope = prev.get("envelope")
        commit_res = sess.try_commit() if args.try_commit else None

    safe_prev = {k: v for k, v in prev.items() if k != "envelope"}
    commit_failed_guard = bool(
        commit_res is not None
        and (not commit_res.get("refused") or commit_res.get("code") == "UNEXPECTED_COMMIT")
    )
    propose_res: dict[str, Any] | None = None
    if args.propose and not commit_failed_guard:
        if not resolved_exec_dsn:
            raise SystemExit("error: --propose requires --exec-dsn, --connection-file, --state-dir, or PGCAGE_EXEC_DSN")
        tok = _resolve_token_opt(resolved_token_file, allow_k8s=bool(args.allow_k8s_secret_symlink))
        assert isinstance(envelope, dict)
        propose_res = PhantomClient(resolved_exec_dsn, provenance_dir=prov_dir).propose(
            tok,
            envelope,
            operation_id=args.operation_id,
            summary=getattr(args, "summary", None),
            sql_text=sql_text,
        )

    out = {"ok": not commit_failed_guard, "exec": exec_res, "preview": safe_prev}
    if commit_res is not None:
        out["commit_attempt"] = commit_res
    if propose_res is not None:
        out["proposed"] = propose_res
    if args.json:
        _emit_json(out)
    else:
        console.print(
            f"[green]Draft captured[/]: {safe_prev.get('row_count', 0)} row(s), "
            f"tables={safe_prev.get('tables')}, sha256={str(safe_prev.get('diff_sha256') or '')[:12]}"
        )
        if commit_res is not None:
            if commit_failed_guard:
                console.print(f"[bold red]CRITICAL: COMMIT was not refused with 25P99[/]: {escape(str(commit_res.get('message') or ''))}")
            else:
                console.print(f"[yellow]COMMIT refused by PostgreSQL[/]: {escape(str(commit_res.get('sqlstate') or ''))} {escape(str(commit_res.get('code') or ''))}")
        if propose_res is not None:
            console.print(
                f"[cyan]Proposed for human approval[/]: action_uid={escape(propose_res['action_uid'])} "
                f"draft_uid={escape(propose_res['draft_uid'])} status={escape(propose_res['status'])}"
            )
    return 1 if commit_failed_guard else 0


def cmd_phantom_repl(args: argparse.Namespace) -> int:
    allow_k8s = bool(args.allow_k8s_secret_symlink)
    dsn, resolved_exec_dsn, resolved_token_file = _resolve_phantom_agent_creds(args)
    prov_dir = _resolve_phantom_provenance_dir(args)
    if not dsn:
        raise SystemExit("error: pass --dsn, --connection-file, --state-dir (.pgcage), or set PGCAGE_PHANTOM_DSN")
    console.print("[bold green]pgcage UNCOMMITTABLE REPL[/] (COMMIT is structurally refused with 25P99)")
    console.print("Commands: \\preview  \\commit  \\propose  \\status  \\rollback  \\quit")
    with PhantomDraftSession(dsn, tenant=args.tenant) as sess:
        while True:
            try:
                line = input("phantom> ").strip()
            except (EOFError, KeyboardInterrupt):
                console.print("\nRolled back cleanly.")
                return 0
            if not line:
                continue
            if line in ("\\q", "\\quit", "exit"):
                return 0
            try:
                if line == "\\rollback":
                    sess.rollback()
                    console.print("[yellow]Rolled back draft.[/]")
                    continue
                if line == "\\status":
                    console.print(json.dumps(sess.status(), indent=2, default=str))
                    continue
                if line == "\\commit":
                    res = sess.try_commit()
                    console.print(json.dumps(res, indent=2, default=str))
                    continue
                if line == "\\preview":
                    prev = {k: v for k, v in sess.preview(limit=50, offset=0).items() if k != "envelope"}
                    console.print(json.dumps(prev, indent=2, default=str))
                    continue
                if line == "\\propose":
                    exec_dsn = resolved_exec_dsn
                    if not exec_dsn:
                        console.print("[red]Pass --exec-dsn (or --connection-file) and --token-file to use \\propose[/]")
                        continue
                    tok = _resolve_token_opt(resolved_token_file, allow_k8s=allow_k8s)
                    prev = sess.preview(limit=1, offset=0)
                    sql_snap = sess.sql_preview()
                    prop = PhantomClient(exec_dsn, provenance_dir=prov_dir).propose(
                        tok, prev["envelope"], sql_text=sql_snap or None,
                    )
                    sess.rollback()
                    console.print(json.dumps(prop, indent=2, default=str))
                    continue
                res = sess.execute(line)
                console.print(json.dumps(res, indent=2, default=str))
            except (psycopg.Error, ValueError, RuntimeError, SystemExit) as exc:
                console.print(f"[red]error:[/] {escape(str(exc))}")


def cmd_phantom_race(args: argparse.Namespace) -> int:
    dsn = args.dsn or os.environ.get("PGCAGE_PHANTOM_DSN", "").strip()
    if not dsn:
        raise SystemExit("error: pass --dsn <phantom_dsn> or set PGCAGE_PHANTOM_DSN")
    variants: list[tuple[str, str]] = []
    for raw in args.variant:
        if "=" not in raw:
            raise SystemExit(f"error: --variant must be LABEL=SQL (got {raw!r})")
        lbl, sq = raw.split("=", 1)
        variants.append((lbl.strip(), sq.strip()))
    results = race_compare(dsn, variants, tenant=args.tenant, preview_limit=int(args.limit))
    safe = [{k: v for k, v in r.items() if k != "envelope"} for r in results]
    if args.json:
        _emit_json({"ok": True, "variants": safe})
    else:
        for r in safe:
            status = "[green]OK[/]" if r.get("ok") else f"[red]ERR {escape(str(r.get('code') or ''))}[/]"
            console.print(
                f"{escape(r['label'])}: {status} rows={r.get('row_count', 0)} "
                f"sha256={str(r.get('diff_sha256') or '-')[:12]} ({r.get('elapsed_ms', 0)}ms)"
            )
    return 0


def cmd_phantom_mcp(args: argparse.Namespace) -> int:
    allow_k8s = bool(args.allow_k8s_secret_symlink)
    conn_file = getattr(args, "connection_file", None)
    if conn_file:
        if args.phantom_dsn or args.exec_dsn:
            raise SystemExit("error: --connection-file is mutually exclusive with --phantom-dsn and --exec-dsn")
        from .phantom_quickstart import load_connection_file
        try:
            ph_dsn, exec_dsn = load_connection_file(conn_file)
        except Exception as exc:
            raise SystemExit(f"error: invalid --connection-file: {exc}") from None
    else:
        ph_dsn = args.phantom_dsn or os.environ.get("PGCAGE_PHANTOM_DSN", "").strip()
        exec_dsn = args.exec_dsn or os.environ.get("PGCAGE_EXEC_DSN", "").strip()
    if not ph_dsn:
        raise SystemExit("error: pass --phantom-dsn, --connection-file, or set PGCAGE_PHANTOM_DSN")
    if not exec_dsn:
        raise SystemExit("error: pass --exec-dsn, --connection-file, or set PGCAGE_EXEC_DSN")
    tok_file = args.token_file
    prov_dir = _resolve_phantom_provenance_dir(args)
    srv = PhantomMcpServer(
        phantom_dsn=ph_dsn,
        exec_dsn=exec_dsn,
        token_loader=lambda: _resolve_token_opt(tok_file, allow_k8s=allow_k8s),
        tenant=args.tenant,
        max_line_bytes=int(args.max_line_bytes),
        provenance_dir=prov_dir,
    )
    return srv.serve_stdio()


def cmd_phantom_up(args: argparse.Namespace) -> int:
    from .phantom_quickstart import quickstart_up, serve_quickstart_forever
    admin_dsn = args.dsn or os.environ.get("DATABASE_URL", "").strip()
    if not admin_dsn:
        raise SystemExit("error: pass --dsn <DATABASE_URL> or set DATABASE_URL")
    if bool(args.harden_s4) and not bool(args.yes):
        console.print(
            "[yellow]--harden-s4 applies cluster-wide PUBLIC revocations (TEMP, large objects, advisory locks, "
            "logical messages). Re-run with --yes to confirm.[/]"
        )
        raise SystemExit("error: --harden-s4 requires --yes confirmation before modifying cluster-wide PUBLIC grants")
    tbl_list = [t.strip() for t in args.tables.split(",") if t.strip()] if args.tables else None
    try:
        handle = quickstart_up(
            admin_dsn=admin_dsn,
            state_dir=args.state_dir,
            human_state_dir=args.human_state_dir,
            tables=tbl_list,
            role_prefix=args.prefix,
            harden_s4=bool(args.harden_s4),
            write_claude_mcp=bool(args.claude or args.mcp_file),
            mcp_path=args.mcp_file,
            host=args.host,
            port=int(args.port),
            serve=not bool(args.no_serve),
        )
    except Exception as exc:
        msg = sanitize_psycopg_error(exc) if isinstance(exc, psycopg.Error) else sanitize_text_line(exc, 400)
        raise SystemExit(f"error: {msg}") from None
    if args.no_serve:
        if args.json:
            _emit_json({
                "ok": True,
                "mode": "single_operator_quickstart",
                "topology": handle.topology,
                "reused_existing": handle.reused_existing,
                "agent_dir": str(handle.agent_dir),
                "human_dir": str(handle.human_dir),
                "mcp_path": str(handle.mcp_path) if handle.mcp_path else None,
                "tables": handle.tables,
            })
        else:
            console.print(f"[green]Quickstart provisioned[/] ({handle.topology}) -> {escape(str(handle.agent_dir))}")
        return 0
    return serve_quickstart_forever(handle)


def cmd_phantom_down(args: argparse.Namespace) -> int:
    from .phantom_quickstart import quickstart_down
    admin_dsn = args.dsn or os.environ.get("DATABASE_URL", "").strip() or None
    try:
        res = quickstart_down(
            state_dir=args.state_dir,
            uninstall=bool(args.uninstall),
            admin_dsn=admin_dsn,
        )
    except Exception as exc:
        msg = sanitize_psycopg_error(exc) if isinstance(exc, psycopg.Error) else sanitize_text_line(exc, 400)
        raise SystemExit(f"error: {msg}") from None
    if args.json:
        _emit_json(res)
    else:
        console.print(f"[green]Quickstart torn down[/] (mcp={res['mcp_status']}, uninstalled={res['uninstalled']})")
    return 0


def cmd_phantom_worker(args: argparse.Namespace) -> int:
    dsn = args.dsn or os.environ.get("PGCAGE_WORKER_DSN", "").strip()
    if not dsn:
        raise SystemExit("error: pass --dsn <worker_dsn> or set PGCAGE_WORKER_DSN")
    worker = PhantomWorker(dsn)
    if args.once:
        res = worker.run_once(lease_seconds=int(args.lease_seconds))
        if args.json:
            _emit_json({"ok": True, "processed": res})
        elif res is None:
            console.print("No approved phantom actions pending.")
        else:
            console.print(json.dumps(res, indent=2, default=str))
        return 0
    console.print(f"[green]pgcage phantom worker listening[/] (poll={args.poll_ms}ms)")
    try:
        worker.run_forever(
            lease_seconds=int(args.lease_seconds),
            poll_interval_s=max(0.05, int(args.poll_ms) / 1000.0),
            on_result=lambda r: console.print(json.dumps(r, default=str)),
        )
    except KeyboardInterrupt:
        return 0
    return 0


def cmd_phantom_ui(args: argparse.Namespace) -> int:
    appr_dsn = args.approver_dsn or os.environ.get("PGCAGE_APPROVER_DSN", "").strip()
    if not appr_dsn:
        raise SystemExit("error: pass --approver-dsn or set PGCAGE_APPROVER_DSN")
    allow_k8s = bool(args.allow_k8s_secret_symlink)
    appr_tf = args.approver_token_file
    exec_dsn = args.exec_dsn or os.environ.get("PGCAGE_EXEC_DSN", "").strip() or None
    agent_tf = args.agent_token_file
    worker_dsn = args.worker_dsn or os.environ.get("PGCAGE_WORKER_DSN", "").strip() or None
    prov_dir = _resolve_phantom_provenance_dir(args)

    svc = PhantomUiService(
        approver_dsn=appr_dsn,
        approver_token_loader=lambda: _resolve_token_opt(appr_tf, "PGCAGE_APPROVER_TOKEN", allow_k8s=allow_k8s),
        worker_dsn=worker_dsn,
        exec_dsn=exec_dsn,
        agent_token_loader=(
            (lambda: _resolve_token_opt(agent_tf, "PGCAGE_GRANT_TOKEN", allow_k8s=allow_k8s))
            if (exec_dsn and (agent_tf or os.environ.get("PGCAGE_GRANT_TOKEN")))
            else None
        ),
        provenance_dir=prov_dir,
    )
    use_tls = bool(args.tls_cert and args.tls_key)
    srv = create_phantom_ui_server(
        svc,
        host=args.host,
        port=int(args.port),
        allow_lan=bool(args.allow_lan),
        allowed_hosts=args.allowed_host or None,
        ssl_certfile=args.tls_cert,
        ssl_keyfile=args.tls_key,
        allow_insecure_lan=bool(args.insecure_lan),
    )
    bound_host, bound_port = srv.server_address[:2]
    url_host = f"[{bound_host}]" if ":" in str(bound_host) else str(bound_host)
    scheme = "https" if use_tls else "http"
    if args.allow_lan:
        console.print(f"[bold green]pgcage UNCOMMITTABLE UI[/] -> {scheme}://{url_host}:{bound_port}/")
        console.print(f"[dim]Single-use pairing code (enter in browser / POST /api/pair): {escape(svc.pair_secret)}[/]")
    else:
        console.print(
            f"[bold green]pgcage UNCOMMITTABLE UI[/] -> {scheme}://{url_host}:{bound_port}/?pair={escape(svc.pair_secret)}"
        )
        console.print(f"[dim]Single-use pairing code: {escape(svc.pair_secret)}[/]")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


@_unwinding
def cmd_phantom_verify(args: argparse.Namespace) -> int:
    from .verifier import verify_phantom_spec

    spec = load_spec(_require_spec(args, "phantom verify"))
    if not spec.phantom_enabled:
        raise SystemExit("error: spec does not enable [phantom]")
    rep = verify_phantom_spec(
        spec,
        seed=int(args.seed),
        self_test=bool(args.self_test),
        pg_bin=getattr(args, "pg_bin", None),
    )
    if args.json:
        _emit_json(rep)
    else:
        b = rep["baseline"]
        st = rep["self_test"]
        console.print(
            f"[bold {'green' if rep['passed'] else 'red'}]pgcage phantom verify: "
            f"{'PASS' if rep['passed'] else 'FAIL'}[/] · commits={b['commits_checked']} "
            f"refused_wal_verified={b['refused_wal_verified']} "
            f"mutants={st['killed']}/{st['tested']}"
        )
    return 0 if rep["passed"] else 1


@_unwinding
def cmd_phantom_sync(args: argparse.Namespace) -> int:
    from .phantom_sync import PhantomSyncError, sync_phantom_schema

    dsn = (
        args.dsn
        or os.environ.get("PGCAGE_ADMIN_DSN", "").strip()
        or os.environ.get("PGCAGE_DSN", "").strip()
        or None
    )
    if not dsn:
        msg = "error: pass --dsn <postgres_dsn> or set PGCAGE_ADMIN_DSN / PGCAGE_DSN"
        if args.json:
            _emit_json({"ok": False, "status": "error", "error": msg, "exit_code": 2})
        else:
            print(msg, file=sys.stderr)
        return 2

    try:
        res = sync_phantom_schema(
            dsn,
            spec_path=args.spec,
            state_dir=args.state_dir,
            apply=bool(args.apply),
            ci=bool(args.ci),
            sql_out=args.sql_out,
        )
    except (PhantomSyncError, SpecError, ValueError, FileNotFoundError, psycopg.Error) as exc:
        msg = str(exc)
        if args.json:
            _emit_json({"ok": False, "status": "error", "error": msg, "exit_code": 2})
        else:
            print(f"error: {msg}", file=sys.stderr)
        return 2

    if args.json:
        _emit_json(res)
    else:
        status = res["status"]
        if status == "in_sync":
            console.print(
                f"[bold green]pgcage phantom sync: IN SYNC[/] "
                f"(rev={res['current_rev']}, tables={len(res['tables'])})"
            )
        elif status == "synced":
            console.print(
                f"[bold green]pgcage phantom sync: APPLIED[/] "
                f"(rev={res['current_rev']}, drifts={res['drift_count']}, "
                f"statements={res['sql_statement_count']})"
            )
        elif status == "drifted":
            console.print(
                f"[bold yellow]pgcage phantom sync: DRIFT DETECTED[/] "
                f"({res['drift_count']} change(s); run with --apply to sync)"
            )
            for d in res["drifts"]:
                console.print(f"  - [{d.get('table_key') or 'cage'}] {d['kind']}: {d.get('detail', '')}")
            if res.get("sql_out"):
                console.print(f"[cyan]Wrote deterministic SQL update plan -> {escape(str(res['sql_out']))}[/]")
        else:
            console.print(
                f"[bold red]pgcage phantom sync: INVALID / BLOCKING DRIFT[/] "
                f"({res['blocking_count']} blocking issue(s))"
            )
            for d in res["drifts"]:
                tag = "[red]BLOCKING[/]" if d.get("blocking") else "[yellow]drift[/]"
                console.print(f"  - {tag} [{d.get('table_key') or 'cage'}] {d['kind']}: {d.get('detail', '')}")
            if res.get("validation_error"):
                console.print(f"  [red]validation:[/] {escape(str(res['validation_error']))}")
    return int(res["exit_code"])


@_unwinding
def cmd_phantom_promote(args: argparse.Namespace) -> int:
    from .phantom_promote import promote_phantom_to_spec

    appr_dsn = args.approver_dsn or os.environ.get("PGCAGE_APPROVER_DSN", "").strip() or None
    appr_tok: str | None = None
    if appr_dsn:
        appr_tok = _resolve_token_opt(
            args.approver_token_file,
            "PGCAGE_APPROVER_TOKEN",
            allow_k8s=bool(args.allow_k8s_secret_symlink),
        )
    live_dsn = (
        args.dsn
        or os.environ.get("PGCAGE_ADMIN_DSN", "").strip()
        or os.environ.get("PGCAGE_DSN", "").strip()
        or None
    )
    tables_list: list[str] | None = None
    if args.tables:
        parsed_tables: list[str] = []
        for item in args.tables:
            for part in str(item).split(","):
                p = part.strip()
                if p:
                    parsed_tables.append(p)
        if parsed_tables:
            tables_list = parsed_tables
    req_statuses: list[str] | None = None
    if args.require_status:
        req_statuses = [p.strip() for p in str(args.require_status).split(",") if p.strip()]

    want_state_dir = bool(args.from_live or args.draft_uid or args.action_uid)
    res = promote_phantom_to_spec(
        verb=args.verb,
        pool=args.pool,
        role_prefix=args.prefix,
        unit=args.unit,
        window=args.window,
        cap=args.cap,
        override_max=args.override_max,
        count=int(args.count),
        auto_max=args.auto_max,
        max_single=args.max_single,
        ttl=args.ttl,
        enable_delegation=bool(args.delegation),
        description=args.description,
        approver_dsn=appr_dsn,
        approver_token=appr_tok,
        state_dir=None if appr_dsn else (args.state_dir if want_state_dir else None),
        draft_uid=args.draft_uid,
        action_uid=args.action_uid,
        out_path=args.out,
        bind_tables=bool(args.bind_tables),
        dsn=live_dsn if args.bind_tables else None,
        tables=tables_list,
        target_table=args.target_table,
        tenancy=args.tenancy,
        tenant_column=args.tenant_column,
        require_statuses=req_statuses,
        ceiling_used=args.ceiling_used,
        ceiling_limit=args.ceiling_limit,
        spec_path=args.spec,
    )
    if args.json:
        _emit_json(res)
    elif args.out:
        tbl_note = f", table={res['target_table']}" if res.get("target_table") else ""
        console.print(
            f"[bold green]Promoted Stage 2 -> Stage 3 spec:[/] {args.out} "
            f"(verb={res['verb']}{tbl_note}, pool={res['pool']}, cap={res['cap']}, auto_max={res['auto_max']})"
        )
    else:
        sys.stdout.write(res["toml"])
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    appr_dsn = args.dsn or os.environ.get("PGCAGE_APPROVER_DSN", "").strip()
    if not appr_dsn:
        raise SystemExit("error: pass --dsn <approver_dsn> or set PGCAGE_APPROVER_DSN")
    tok = _resolve_token_opt(args.token_file, "PGCAGE_APPROVER_TOKEN", allow_k8s=bool(args.allow_k8s_secret_symlink))
    approver = PhantomApprover(appr_dsn)
    decision = "DENIED" if args.deny else "APPROVED"
    if decision == "APPROVED" and not args.display_digest and not args.yes:
        raise SystemExit(
            "error: approving requires --display-digest <sha256> from a reviewed draft "
            "(or pass --yes with --draft-uid to fetch and acknowledge the current draft digest)"
        )
    dec = approver.decide(
        tok,
        args.action_uid,
        decision,
        draft_uid=args.draft_uid,
        reason=args.reason or "",
        expected_display_digest=args.display_digest,
    )
    applied: dict[str, Any] | None = None
    worker_dsn = args.worker_dsn or os.environ.get("PGCAGE_WORKER_DSN", "").strip() or None
    if worker_dsn and decision == "APPROVED" and not args.no_apply:
        applied = PhantomWorker(worker_dsn).run_once(expected_action_uid=args.action_uid)
    apply_failed = bool(
        applied is not None
        and not applied.get("ok")
        and applied.get("status") != "QUEUED_BEHIND_OTHER"
    )
    out = {
        "ok": not apply_failed,
        "approved": decision == "APPROVED",
        "decision": dec,
        "applied": applied,
    }
    if args.json:
        _emit_json(out)
    else:
        console.print(json.dumps(out, indent=2, default=str))
    return 1 if apply_failed else 0


def cmd_undo(args: argparse.Namespace) -> int:
    exec_dsn = args.exec_dsn or os.environ.get("PGCAGE_EXEC_DSN", "").strip()
    if not exec_dsn:
        raise SystemExit("error: pass --exec-dsn or set PGCAGE_EXEC_DSN")
    tok = _resolve_token_opt(args.token_file, "PGCAGE_GRANT_TOKEN", allow_k8s=bool(args.allow_k8s_secret_symlink))
    prop = PhantomClient(exec_dsn).propose_undo(tok, args.action_uid, operation_id=args.operation_id)
    if args.json:
        _emit_json(prop)
    else:
        console.print(
            f"[yellow]Atomic undo proposed[/]: action_uid={escape(prop['action_uid'])} "
            f"draft_uid={escape(prop['draft_uid'])} rows={prop['row_count']}"
        )
    return 0


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="pgcage", description=f"pgcage {__version__} — Postgres-native gate for AI agent actions")
    p.add_argument("-V", "--version", action="version", version=f"pgcage {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    spec_help = "pgcage.toml spec path (or PGCAGE_SPEC)"
    json_help = "print exactly one JSON document on stdout (prose goes to stderr)"

    sp = sub.add_parser("init", help="generate a starter pgcage.toml from a preset or live read-only introspection")
    sp.add_argument("--preset", choices=list(PRESET_NAMES))
    sp.add_argument("--admin-dsn", "--dsn", dest="admin_dsn")
    sp.add_argument("--table", action="append", help="schema.table to introspect (repeatable)")
    sp.add_argument("--role-prefix", default="pgcage")
    sp.add_argument("--tenancy", choices=["column", "single"], default="column")
    sp.add_argument("--tenant-column", default="tenant_id")
    sp.add_argument("-o", "--output")
    sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("try", help="leak test: read-only X-ray of what a role reaches today, a drafted spec, "
                                    "and the before/after worst-case card (--rehearse installs and rolls back)")
    sp.add_argument("--dsn", help="discouraged (visible in shell history): prefer PGCAGE_TRY_DSN or DATABASE_URL")
    sp.add_argument("--agent-role", help="X-ray this role instead of the login you connect with")
    sp.add_argument("--rehearse", action="store_true",
                    help="install the cage in one fenced transaction, probe it, and roll back")
    sp.add_argument("--spec", help="use this pgcage.toml instead of drafting one")
    sp.add_argument("--keep", metavar="DIR", help="write the drafted pgcage.toml, split SQL, descriptor and worstcase.json")
    sp.add_argument("--timeout-ms", type=int, default=3000, help="server-enforced rehearsal transaction timeout")
    sp.add_argument("--tables", action="append", help="schema.table to bind in the draft (repeatable or comma-separated)")
    sp.add_argument("--max-tables", type=int, default=6)
    sp.add_argument("--role-prefix", help="role prefix for the drafted cage (default: first free pgcage*)")
    sp.add_argument("--tenant-column", help="tenant column name to use for the draft")
    sp.add_argument("--include-untenanted", action="store_true",
                    help="bind tables without the tenant column as global read-only (exposes all their rows)")
    sp.add_argument("--accept-exclusive-lock", action="store_true",
                    help="allow --rehearse to take ACCESS EXCLUSIVE on RLS-enabled target tables")
    sp.add_argument("--json", action="store_true", help="print the pgcage.leaktest/v1 report as JSON")
    sp.add_argument("--json-out", help="also write the JSON report to this path")
    sp.add_argument("--markdown-out", help="write the worst-case card as Markdown")
    sp.set_defaults(func=cmd_try)

    sp = sub.add_parser("plan", help="print deterministic install or migration SQL (contains no secrets)")
    sp.add_argument("--spec", help=spec_help)
    sp.add_argument("--admin-dsn", "--dsn", dest="admin_dsn")
    sp.add_argument("--from-lock", help="existing pgcage.lock/v7 file to plan a forward-only migration from")
    sp.add_argument("--emit", choices=["all", "roles", "owner-grants", "schema", "journal-ddl"], default="all",
                    help="journal-ddl: starter DDL for the [tables.<key>.journal] table (needs no database)")
    sp.add_argument("--format", choices=["plain", "flyway", "goose", "dbmate"], default="plain",
                    help="migration file format of a --from-lock plan (an install plan is always plain SQL)")
    sp.add_argument("--external-roles", action="store_true", default=None,
                    help="assume pre-provisioned roles (default: as the --from-lock lock records, else managed)")
    sp.add_argument("--owner-mode", choices=["set_role", "external"])
    sp.add_argument("--installer-role", help="optional installer role name for 01_roles.sql ADMIN OPTION grants")
    sp.add_argument("--role-creator", help="optional cloud/IaC CREATEROLE role name permitted to hold ADMIN OPTION on cage roles (X3-B)")
    sp.add_argument("--allow-loosening", action="store_true")
    sp.add_argument("--reason", default="")
    sp.add_argument("--clamp-overrides", action="store_true",
                    help="with --from-lock: clamp tenant overrides above a new or lowered override_max (audited) "
                         "instead of refusing the migration")
    sp.add_argument("--out-dir", help="write split 01_roles.sql / 02_owner_grants_*.sql / 03_schema.sql / descriptor.json "
                                      "(each SQL file says how to apply it with psql)")
    sp.add_argument("--descriptor-out", help="write pgcage.descriptor.json for MCP (also for a --from-lock migration)")
    sp.add_argument("-o", "--output")
    sp.set_defaults(func=cmd_plan)

    sp = sub.add_parser("install", help="install; stages 7 mode-0600 login secret files before commit")
    sp.add_argument("--spec", help=spec_help)
    sp.add_argument("--admin-dsn", "--dsn", dest="admin_dsn")
    sp.add_argument("--secrets-dir", help="directory (created 0700) for <prefix>_<login>.json (omitted with --external-roles)")
    sp.add_argument("--external-roles", action="store_true")
    sp.add_argument("--owner-mode", choices=["set_role", "external"], default="set_role")
    sp.add_argument("--installer-role", help="optional installer role name for 01_roles.sql ADMIN OPTION grants")
    sp.add_argument("--role-creator", help="optional cloud/IaC CREATEROLE role name permitted to hold ADMIN OPTION on cage roles (X3-B)")
    sp.add_argument("--descriptor-out", help="write pgcage.descriptor.json for MCP")
    sp.set_defaults(func=cmd_install)

    sp = sub.add_parser("migrate", help="plan or apply a forward-only spec migration")
    sp.add_argument("--spec", help=spec_help)
    sp.add_argument("--from-lock", required=True)
    sp.add_argument("--admin-dsn", "--dsn", dest="admin_dsn")
    sp.add_argument("--apply", action="store_true")
    sp.add_argument("--format", choices=["plain", "flyway", "goose", "dbmate"], default="plain")
    sp.add_argument("--external-roles", action="store_true", default=None,
                    help="assume pre-provisioned roles (default: as the --from-lock lock records, else managed)")
    sp.add_argument("--owner-mode", choices=["set_role", "external"])
    sp.add_argument("--role-creator", help="optional cloud/IaC CREATEROLE role name permitted to hold ADMIN OPTION on cage roles (X3-B)")
    sp.add_argument("--allow-loosening", action="store_true")
    sp.add_argument("--reason", default="")
    sp.add_argument("--clamp-overrides", action="store_true",
                    help="clamp tenant overrides above a new or lowered override_max (audited) instead of refusing")
    sp.add_argument("--descriptor-out", help="write the NEW revision's pgcage.descriptor.json (after a successful --apply)")
    sp.add_argument("--json", action="store_true", help=json_help)
    sp.add_argument("-o", "--output")
    sp.set_defaults(func=cmd_migrate)

    sp = sub.add_parser("status", help="print the live cage revision, engine version, pools, delegation, journal and "
                                       "reconciliation backlog (JSON)")
    sp.add_argument("--admin-dsn", "--dsn", dest="admin_dsn")
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser("disarm", help="atomically disarm a cloned/restored DB (revokes grants, sanitizes live actions, re-anchors identity)")
    sp.add_argument("--spec", help=spec_help)
    sp.add_argument("--admin-dsn", "--dsn", dest="admin_dsn")
    sp.add_argument("--apply", action="store_true")
    sp.add_argument("--force-live", action="store_true",
                    help="allow disarm even when cluster/DB identity matches install_meta (required for physical clones such as pg_basebackup, RDS snapshots, Neon branches, and PITR)")
    sp.add_argument("--reason", default="clone_disarm")
    sp.add_argument("-o", "--output")
    sp.set_defaults(func=cmd_disarm)

    sp = sub.add_parser("rebind", help="re-anchor install_meta cluster/DB identity after pg_upgrade or RDS Blue/Green cutover")
    sp.add_argument("--spec", help=spec_help)
    sp.add_argument("--admin-dsn", "--dsn", dest="admin_dsn")
    sp.add_argument("--apply", action="store_true")
    sp.add_argument("--reason", default="same_environment_rebind")
    sp.add_argument("-o", "--output")
    sp.set_defaults(func=cmd_rebind)

    sp = sub.add_parser(
        "prune",
        help="safely archive (hash-verified NDJSON.gz) and prune old terminal ledger rows without violating active budgets, holds, delegations, or MATCH FULL FKs",
    )
    sp.add_argument("--admin-dsn", "--dsn", dest="admin_dsn")
    sp.add_argument("--older-than", default="30d", help="retention cutoff duration (e.g. 30d, 7d, 24h, 3600s; default: 30d)")
    sp.add_argument("--archive-out", help="write & hash-verify archived rows to this .ndjson or .ndjson.gz file before committing deletes")
    sp.add_argument("--dry-run", action="store_true", help="evaluate eligible and protected rows without modifying the database or writing files (default)")
    sp.add_argument("--apply", action="store_true", help="archive (if --archive-out given) and atomically delete eligible old terminal rows")
    sp.add_argument("--json", action="store_true", help=json_help)
    sp.set_defaults(func=cmd_prune)

    sp = sub.add_parser("metrics", help="print zero-PII queue depth & backlog metrics via <prefix>_auditor")
    sp.add_argument("--admin-dsn", "--dsn", dest="admin_dsn")
    sp.set_defaults(func=cmd_metrics)

    sp = sub.add_parser("dev", help="ephemeral local PostgreSQL dev harness for zero-table specs / presets")
    sp.add_argument("--spec")
    sp.add_argument("--preset", choices=list(PRESET_NAMES))
    sp.add_argument("--pg-bin")
    sp.set_defaults(func=cmd_dev)

    sp = sub.add_parser("uninstall", help="uninstall pgcage (refuses active work unless --force)")
    sp.add_argument("--admin-dsn", "--dsn", dest="admin_dsn")
    sp.add_argument("--spec", help=spec_help)
    sp.add_argument("--drop-roles", action="store_true", help="also drop cage roles (requires CREATEROLE / non-external roles)")
    sp.add_argument("--owner-mode", choices=["set_role", "external"], default="set_role")
    sp.add_argument("--force", action="store_true", help="remove even if CLAIMED / RECONCILE_REQUIRED actions exist")
    sp.set_defaults(func=cmd_uninstall)

    sp = sub.add_parser("lock", help="capture pgcage.lock.json (pgcage.lock/v7, read-only; prefers PGCAGE_AUDITOR_DSN)")
    sp.add_argument("--admin-dsn", "--dsn", dest="admin_dsn")
    sp.add_argument("--spec", help=spec_help)
    sp.add_argument("-o", "--output", default="pgcage.lock.json")
    sp.add_argument("--diff", metavar="OLD_LOCK", help="show canonical diff against an existing lock file")
    sp.add_argument("--dry-run", action="store_true", help="do not write output file (useful with --diff)")
    sp.add_argument("--json", action="store_true", help=json_help)
    sp.set_defaults(func=cmd_lock)

    sp = sub.add_parser("audit", help="read-only posture audit of any database (no cage required)")
    sp.add_argument("--admin-dsn", "--dsn", dest="admin_dsn")
    sp.add_argument("--schema", action="append")
    sp.add_argument("--role", action="append")
    sp.add_argument("--include-extensions", action="store_true")
    sp.add_argument("--statement-timeout-ms", type=int, default=60000,
                    help="read-only snapshot statement timeout in ms (clamped 5000..300000; lock waits <= 5000; default 60000)")
    sp.add_argument("--json", action="store_true", help=json_help)
    sp.add_argument("--json-out")
    sp.set_defaults(func=cmd_audit)

    sp = sub.add_parser("check", help="verify against pgcage.lock.json (read-only; exit 1 on HARD finding)")
    sp.add_argument("--admin-dsn", "--dsn", dest="admin_dsn")
    sp.add_argument("--lock", default="pgcage.lock.json")
    sp.add_argument("--spec", help="optional pgcage.toml (or PGCAGE_SPEC) for the compiler-anchor cross-check")
    sp.add_argument("--statement-timeout-ms", type=int, default=60000,
                    help="read-only check statement timeout in ms (clamped 5000..300000; default 60000)")
    sp.add_argument("--portable-lock", action="store_true",
                    help="treat cluster/DB identity differences from lock as WARN (intended for cross-env CI)")
    sp.add_argument("--json", action="store_true", help=json_help)
    sp.add_argument("--json-out")
    sp.set_defaults(func=cmd_check)

    sp = sub.add_parser("ci", help="CI-agnostic check/audit runner for Forgejo, GitHub Actions, Woodpecker (exit 0/1/2)")
    sp.add_argument("--mode", choices=["check", "audit"], default="check")
    sp.add_argument("--dsn", help="read-only DSN (prefer PGCAGE_AUDITOR_DSN env var)")
    sp.add_argument("--lock", default="pgcage.lock.json")
    sp.add_argument("--spec", help="optional pgcage.toml (or PGCAGE_SPEC) for the compiler-anchor cross-check")
    sp.add_argument("--statement-timeout-ms", type=int, default=60000)
    sp.add_argument("--portable-lock", action="store_true")
    sp.add_argument("--json-out", default="pgcage-report.json")
    sp.add_argument("--summary-md", help="write Markdown/HTML summary report to this path")
    sp.add_argument("--role", action="append")
    sp.add_argument("--schema", action="append")
    sp.add_argument("--include-extensions", action="store_true")
    sp.set_defaults(func=cmd_ci)

    sp = sub.add_parser("doctor", help="diagnose local PostgreSQL 16+ discovery, installer posture and managed-cloud settings")
    sp.add_argument("--pg-bin", help="explicit PostgreSQL bin directory to validate")
    sp.add_argument("--dsn", help="database to inspect read-only (default: PGCAGE_DSN, then libpq PG* variables; "
                                  "prefer the environment: a DSN on the command line is visible in ps and shell history)")
    sp.add_argument("--json", action="store_true", help="output machine-readable JSON")
    sp.set_defaults(func=cmd_doctor)

    sp = sub.add_parser(
        "cloud-smoke",
        help="run end-to-end Stage 1->2->3 managed-cloud compatibility smoke test in a disposable schema",
    )
    sp.add_argument(
        "--dsn",
        help="admin/CREATEROLE PostgreSQL DSN (default: PGCAGE_ADMIN_DSN, PGCAGE_DSN, or libpq PG* env vars)",
    )
    sp.add_argument("--prefix", help="disposable cage role prefix (default: auto-generated smk<hex>)")
    sp.add_argument("--json", action="store_true", help=json_help)
    sp.add_argument(
        "--keep-on-fail",
        action="store_true",
        help="preserve disposable smoke schema and cage roles if a check fails (for debugging)",
    )
    sp.add_argument("--json-out", metavar="FILE", help="write structured JSON report to FILE")
    sp.add_argument("--markdown-out", metavar="FILE", help="write paste-ready Markdown compatibility report to FILE")
    sp.set_defaults(func=cmd_cloud_smoke)

    # Operator CLI subcommands
    for cmd_name, pause_flag, help_text in (
        ("pause", True, "pause a tenant pool via <prefix>_admin"),
        ("unpause", False, "unpause a tenant pool via <prefix>_admin"),
    ):
        sp = sub.add_parser(cmd_name, help=help_text)
        sp.add_argument("--dsn", help="<prefix>_admin DSN (default: PGCAGE_OPS_ADMIN_DSN)")
        sp.add_argument("--tenant", help="tenant ID (omit for single-tenant installs, defaults to '_')")
        sp.add_argument("--pool", help="budget pool name")
        sp.add_argument("--reason", default="")
        sp.set_defaults(func=lambda a, pf=pause_flag: cmd_pause(a, pf))

    sp = sub.add_parser("set-cap", help="override per-tenant caps via <prefix>_admin")
    sp.add_argument("--dsn")
    sp.add_argument("--tenant", help="tenant ID (omit for single-tenant installs, defaults to '_')")
    sp.add_argument("--pool", help="budget pool name")
    sp.add_argument("--cap-units", type=int, help="per-tenant pool unit cap override")
    sp.add_argument("--cap-count", type=int)
    sp.add_argument("--clear-caps", action="store_true", help="reset tenant cap overrides back to NULL (defaults)")
    sp.add_argument("--reason", default="")
    sp.set_defaults(func=cmd_set_cap)

    sp = sub.add_parser("mint-agent", help="mint an agent-lane grant token via <prefix>_agent_issuer")
    sp.add_argument("--dsn", help="<prefix>_agent_issuer DSN (default: PGCAGE_AGENT_ISSUER_DSN)")
    sp.add_argument("--tenant", help="tenant ID (omit for single-tenant installs)")
    sp.add_argument("--actor", required=True)
    sp.add_argument("--scopes", help="comma-separated scopes (e.g. verb:<name>,read:<name>)")
    sp.add_argument("--ttl", type=int, default=300)
    sp.add_argument("--pool-caps", help="JSON object mapping pool name to this grant's cap_units")
    sp.add_argument("--on-behalf-of")
    sp.add_argument("--delegable", action="store_true",
                    help="mint a delegation root: this key may create narrower child keys ([delegation] specs)")
    sp.add_argument("--max-depth", type=int, help="with --delegable: levels of children under this root (default 1)")
    sp.add_argument("--label", help="label recorded with the grant (minted_label)")
    sp.add_argument("--token-out", metavar="FILE",
                    help="write the token to this NEW mode-0600 file before the mint commits; stdout then carries "
                         "only the grant_sha256, never the token")
    sp.add_argument("--json", action="store_true", help=json_help)
    sp.add_argument("--spec", help="pgcage.toml (or PGCAGE_SPEC): print this key's worst-case summary to stderr")
    sp.set_defaults(func=cmd_mint_agent)

    sp = sub.add_parser("mint-approver", help="mint an approver/reconciler grant token via <prefix>_approver_issuer")
    sp.add_argument("--dsn", help="<prefix>_approver_issuer DSN (default: PGCAGE_APPROVER_ISSUER_DSN)")
    sp.add_argument("--tenant")
    sp.add_argument("--actor", required=True)
    sp.add_argument("--scopes", help="comma-separated scopes (e.g. approve:<verb>,release:<verb>,reconcile:<verb>)")
    sp.add_argument("--ttl", type=int, default=3600)
    sp.add_argument("--label", help="label recorded with the grant (minted_label)")
    sp.add_argument("--token-out", metavar="FILE",
                    help="write the token to this NEW mode-0600 file; stdout then carries only the grant_sha256")
    sp.add_argument("--json", action="store_true", help=json_help)
    sp.set_defaults(func=cmd_mint_approver)

    sp = sub.add_parser("revoke", help="revoke a grant (by its token file, or by --grant-sha256 without the token)")
    sp.add_argument("--dsn")
    sp.add_argument("--lane", choices=["admin", "agent", "approver"], default="admin")
    sp.add_argument("--token-file")
    sp.add_argument("--grant-sha256", metavar="HEX64", help="revoke by grant hash instead of presenting the token")
    sp.add_argument("--allow-k8s-secret-symlink", action="store_true")
    sp.add_argument("--reason", default="")
    sp.set_defaults(func=cmd_revoke)

    sp = sub.add_parser("delegate", help="mint a narrower child key via delegate_v1 ([delegation] specs only)")
    sp.add_argument("--dsn", help="<prefix>_exec DSN (default: PGCAGE_EXEC_DSN)")
    sp.add_argument("--parent-token-file", help="mode-0600 file holding the parent pgc1_ token (default: PGCAGE_GRANT_TOKEN)")
    sp.add_argument("--allow-k8s-secret-symlink", action="store_true")
    sp.add_argument("--caveats", default="{}", help="raw JSON caveats for anything the typed flags do not cover")
    sp.add_argument("--scopes", help="comma-separated subset of the parent's scopes")
    sp.add_argument("--ttl", type=int, help="child lifetime in seconds (never beyond the parent's expiry)")
    sp.add_argument("--max-amount", type=int, help="largest single action amount (caveat amount_max)")
    sp.add_argument("--max-calls", type=int, help="admitted actions in the child's whole subtree (caveat max_uses)")
    sp.add_argument("--max-units", action="append", metavar="POOL=UNITS",
                    help="budget slice for the child's whole subtree, per pool (caveat pool_caps; repeatable)")
    sp.add_argument("--force-human", action="store_true", help="every action of the child waits for a human approver")
    sp.add_argument("--delegable", action="store_true", help="allow the child to delegate further")
    sp.add_argument("--max-depth", type=int, help="absolute tree depth limit for the child's descendants")
    sp.add_argument("--label", help="sub-agent name for listings and the audit log")
    sp.add_argument("--pin-verb", help="the verb the pins below apply to (the child gets only this verb unless --scopes)")
    sp.add_argument("--pin-subject", metavar="SUBJECT",
                    help="pin the child to ONE row: a JSON object ('{\"id\": \"1001\"}') or key=value pairs (id=1001), "
                         "framed by the server for --pin-verb; or BINDING=SUBJECT_KEY with a canonical key")
    sp.add_argument("--pin-binding", help="table binding of --pin-subject-key (verified against the server's pinned_binding)")
    sp.add_argument("--pin-subject-key", help="canonical framed subject_key (advanced; prefer --pin-subject)")
    sp.add_argument("--pin-args-json", metavar="JSON",
                    help="pin the child to ONE exact argument set of --pin-verb (canonical args_sha256; needs --spec)")
    sp.add_argument("--pin-args-file", metavar="FILE", help="like --pin-args-json, read from a file")
    sp.add_argument("--pin-args", help="VERB='{json args}': older spelling of --pin-verb + --pin-args-json")
    sp.add_argument("--spec", help="pgcage.toml (or PGCAGE_SPEC); needed for pinned arguments")
    sp.add_argument("--token-out", "--child-token-out", dest="token_out", metavar="FILE",
                    help="write the child token to this NEW mode-0600 file before the delegation commits, "
                         "instead of printing it")
    sp.set_defaults(func=cmd_delegate)

    sp = sub.add_parser("delegations", help="list the delegation tree under a grant ([delegation] specs only)")
    sp.add_argument("--dsn", help="<prefix>_exec DSN (default: PGCAGE_EXEC_DSN)")
    sp.add_argument("--token-file", help="mode-0600 file holding the grant's pgc1_ token (default: PGCAGE_GRANT_TOKEN)")
    sp.add_argument("--allow-k8s-secret-symlink", action="store_true")
    sp.add_argument("--grant-sha256", metavar="HEX64", help="show only this grant's branch of the tree")
    sp.add_argument("--active-only", action="store_true", help="hide revoked and expired grants")
    sp.add_argument("--json", action="store_true", help=json_help)
    sp.set_defaults(func=cmd_delegations)

    sp = sub.add_parser("revoke-subtree", help="revoke a grant and every grant delegated beneath it, in one transaction")
    sp.add_argument("--dsn", help="exec DSN (default PGCAGE_EXEC_DSN), or the admin / agent-issuer DSN for those lanes")
    sp.add_argument("--grant-sha256", metavar="HEX64", help="the grant to cut, by hash (no token needed)")
    sp.add_argument("--token-file", help="the grant to cut, by its own token file")
    sp.add_argument("--parent-token-file", help="exec lane: token of an ancestor of the grant (default: the grant's own "
                                                "token, or PGCAGE_GRANT_TOKEN)")
    sp.add_argument("--allow-k8s-secret-symlink", action="store_true")
    sp.add_argument("--lane", choices=["exec", "admin", "agent"],
                    help="default: exec when a parent token is available, otherwise admin")
    sp.add_argument("--reason", default="", help="recorded in admin_events (admin lane)")
    sp.add_argument("--json", action="store_true", help=json_help)
    sp.set_defaults(func=cmd_revoke_subtree)

    sp = sub.add_parser("rotate-passwords", help="rotate cage login passwords: client-side SCRAM-SHA-256 verifiers, one "
                                                 "transaction, atomic mode-0600 secret files")
    sp.add_argument("--admin-dsn", "--dsn", dest="admin_dsn", help="a role that may ALTER the cage logins (default: PGCAGE_ADMIN_DSN)")
    sp.add_argument("--spec", help="pgcage.toml (or PGCAGE_SPEC): role prefix and [roles.limits] max_password_validity")
    sp.add_argument("--role-prefix", default="pgcage", help="role prefix when no spec is given")
    sp.add_argument("--secrets-dir", required=True, help="private directory holding <prefix>_<login>.json (created 0700)")
    sp.add_argument("--roles", default="all", help=f"'all' or a comma-separated subset of {','.join(LOGIN_KINDS)}")
    sp.add_argument("--valid-until", metavar="TIMESTAMP",
                    help="set VALID UNTIL to this timestamp (UTC unless it names a zone), or 'infinity'")
    sp.add_argument("--valid-for", metavar="DURATION", help="set VALID UNTIL to now + DURATION (90d, 24h, 3600s)")
    sp.add_argument("--no-verify", action="store_true", help="skip logging in with each new password afterwards")
    sp.add_argument("--json", action="store_true", help=json_help)
    sp.set_defaults(func=cmd_rotate_passwords)

    sp = sub.add_parser("pending", help="list pending approvals via <prefix>_approver")
    sp.add_argument("--dsn", help="<prefix>_approver DSN (default: PGCAGE_APPROVER_DSN)")
    sp.add_argument("--token-file")
    sp.add_argument("--allow-k8s-secret-symlink", action="store_true")
    sp.add_argument("--verb", help="optional verb filter")
    sp.add_argument("--limit", type=int, default=50)
    sp.set_defaults(func=cmd_pending)

    sp = sub.add_parser("decide", help="approve or deny a pending action via <prefix>_approver")
    sp.add_argument("--dsn")
    sp.add_argument("--token-file")
    sp.add_argument("--allow-k8s-secret-symlink", action="store_true",
                    help="allow Kubernetes Secret ..data/ symlinks inside the same mount directory")
    sp.add_argument("--action-uid", required=True, help="action UUID")
    sp.add_argument("--decision", choices=["APPROVED", "DENIED"], required=True)
    sp.add_argument("--reason", default="")
    sp.add_argument("--expected-display-digest", help="optional display_digest from list_pending_v1 (anti-TOCTOU)")
    sp.set_defaults(func=cmd_decide)

    sp = sub.add_parser("holds", help="list active holds via <prefix>_approver")
    sp.add_argument("--dsn", help="<prefix>_approver DSN (default: PGCAGE_APPROVER_DSN)")
    sp.add_argument("--token-file")
    sp.add_argument("--allow-k8s-secret-symlink", action="store_true")
    sp.add_argument("--verb", help="optional hold verb filter")
    sp.add_argument("--limit", type=int, default=50)
    sp.set_defaults(func=cmd_holds)

    sp = sub.add_parser("release-hold", help="release an active hold via <prefix>_approver")
    sp.add_argument("--dsn", help="<prefix>_approver DSN (default: PGCAGE_APPROVER_DSN)")
    sp.add_argument("--token-file")
    sp.add_argument("--allow-k8s-secret-symlink", action="store_true")
    sp.add_argument("--action-uid", required=True, help="hold action UUID")
    sp.add_argument("--reason", default="")
    sp.set_defaults(func=cmd_release_hold)

    sp = sub.add_parser("reconcile", help="list, scan, or resolve RECONCILE_REQUIRED actions via <prefix>_approver")
    sp.add_argument("--dsn")
    sp.add_argument("--token-file")
    sp.add_argument("--allow-k8s-secret-symlink", action="store_true")
    sp.add_argument("--list", action="store_true", help="list RECONCILE_REQUIRED actions for the approver's scope")
    sp.add_argument("--verb", help="optional verb filter when used with --list")
    sp.add_argument("--limit", type=int, default=50, help="maximum rows to return with --list")
    sp.add_argument("--action-uid")
    sp.add_argument("--scan", action="store_true", help="read-only full-tuple projection check (requires --spec + --app-dsn)")
    sp.add_argument("--spec", help="pgcage.toml (or PGCAGE_SPEC) for --scan or the projection check")
    sp.add_argument("--generation", type=int, default=0)
    sp.add_argument("--outcome", choices=["EXECUTED", "FAILED"], default="EXECUTED")
    sp.add_argument("--provider-ref")
    sp.add_argument("--evidence", default="")
    sp.add_argument("--app-dsn", help="app-owner DSN to verify the app projection before settling (default: "
                                      "PGCAGE_APP_DSN; prefer the environment over the command line)")
    sp.add_argument("--allow-unprojected", action="store_true",
                    help="allow EXECUTED without an app projection row (keeps balance conservatively reserved)")
    sp.set_defaults(func=cmd_reconcile)

    sp = sub.add_parser("mcp", help="run the MCP JSON-RPC 2.0 stdio server bound to <prefix>_exec + a server-side grant")
    sp.add_argument("--exec-dsn", "--dsn", dest="exec_dsn")
    sp.add_argument("--token-file")
    sp.add_argument("--allow-k8s-secret-symlink", action="store_true",
                    help="allow Kubernetes Secret ..data/ symlinks inside the same mount directory")
    sp.add_argument("--descriptor", help="reviewed local pgcage.descriptor.json (verified against describe_v1 on every call)")
    sp.add_argument("--spec", help="zero-table pgcage.toml spec (compiles the descriptor locally)")
    sp.add_argument("--delegate-token-dir", metavar="DIR",
                    help="enable pgcage_delegate: child tokens are written to DIR/<grant_id>.token (mode 0600; DIR must be "
                         "a private 0700 directory, never a symlink) and are never returned to the model")
    sp.add_argument("--max-line-bytes", type=int, default=65_536)
    sp.set_defaults(func=cmd_mcp)

    sp = sub.add_parser("verify", help="commit-order WAL oracle verifier (+ delegation-tree oracle) and mutant "
                                       "--self-test on any pgcage.toml")
    sp.add_argument("--spec", help="path to pgcage.toml spec")
    sp.add_argument("--preset", choices=list(PRESET_NAMES),
                    help="built-in preset to verify (default: saas_support)")
    sp.add_argument("--seed", type=int, default=42)
    sp.add_argument("--seeds", type=int, default=1, help="number of consecutive deterministic seeds")
    sp.add_argument("--self-test", action="store_true",
                    help="verify that the oracle kills every applicable SQL mutant")
    sp.add_argument("--pg-bin")
    sp.add_argument("--json", action="store_true", help=json_help)
    sp.add_argument("--json-out", help="write full replayable verification trace & mutant witnesses to JSON")
    sp.add_argument("--summary-md", help="write Markdown verification summary")
    sp.set_defaults(func=cmd_verify)

    # UNCOMMITTABLE (`pgcage phantom`) subcommands + top-level `approve` / `undo`
    ph_sp = sub.add_parser("phantom", help="UNCOMMITTABLE — speculative SQL drafts, diff review, MCP, worker & UI")
    ph_sub = ph_sp.add_subparsers(dest="phantom_cmd", required=True)

    p1 = ph_sub.add_parser("s4-sql", help="emit superuser S4 catalog hardening SQL for a [phantom] spec")
    p1.add_argument("--spec", help=spec_help)
    p1.add_argument("-o", "--output")
    p1.set_defaults(func=cmd_phantom_s4_sql)

    p2 = ph_sub.add_parser("run", help="run SQL inside an uncommittable draft session, preview masked diff, optionally propose")
    p2.add_argument("--dsn", "--phantom-dsn", dest="dsn", help="<prefix>_phantom_<name> DSN (default: .pgcage or PGCAGE_PHANTOM_DSN)")
    p2.add_argument("--connection-file", help="mode-0600 JSON file with phantom_dsn and exec_dsn")
    p2.add_argument("--state-dir", default=".pgcage", help="Quickstart agent state directory (default: .pgcage)")
    p2.add_argument("--tenant", help="tenant ID for multi-tenant phantom login")
    p2.add_argument("--sql", help="SQL statement(s) to run inside the draft")
    p2.add_argument("--file", help="SQL file to run inside the draft")
    p2.add_argument("--limit", type=int, default=50)
    p2.add_argument("--try-commit", action="store_true", help="attempt COMMIT to verify PostgreSQL 25P99 refusal")
    p2.add_argument("--propose", action="store_true", help="submit the signed draft for human approval")
    p2.add_argument("--summary", help="optional plain-English summary shown to the human reviewer (max 256 chars)")
    p2.add_argument("--exec-dsn", help="<prefix>_exec DSN (default: .pgcage or PGCAGE_EXEC_DSN)")
    p2.add_argument("--token-file", help="mode-0600 agent grant token file (default: .pgcage/agent.token or PGCAGE_GRANT_TOKEN)")
    p2.add_argument("--allow-k8s-secret-symlink", action="store_true")
    p2.add_argument("--operation-id")
    p2.add_argument("--json", action="store_true", help=json_help)
    p2.set_defaults(func=cmd_phantom_run)

    p3 = ph_sub.add_parser("repl", help="interactive UNCOMMITTABLE SQL REPL")
    p3.add_argument("--dsn", "--phantom-dsn", dest="dsn", help="<prefix>_phantom_<name> DSN (default: .pgcage or PGCAGE_PHANTOM_DSN)")
    p3.add_argument("--tenant")
    p3.add_argument("--exec-dsn")
    p3.add_argument("--connection-file", help="mode-0600 JSON file with phantom_dsn and exec_dsn")
    p3.add_argument("--state-dir", default=".pgcage", help="Quickstart agent state directory (default: .pgcage)")
    p3.add_argument("--token-file")
    p3.add_argument("--allow-k8s-secret-symlink", action="store_true")
    p3.set_defaults(func=cmd_phantom_repl)

    p4 = ph_sub.add_parser("race", help="run candidate SQL plans in isolated uncommittable sessions and compare diffs")
    p4.add_argument("--dsn", help="<prefix>_phantom_<name> DSN (default: PGCAGE_PHANTOM_DSN)")
    p4.add_argument("--tenant")
    p4.add_argument("--variant", action="append", required=True, metavar="LABEL=SQL")
    p4.add_argument("--limit", type=int, default=25)
    p4.add_argument("--json", action="store_true", help=json_help)
    p4.set_defaults(func=cmd_phantom_race)

    p5 = ph_sub.add_parser("mcp", help="run UNCOMMITTABLE MCP JSON-RPC 2.0 stdio server")
    p5.add_argument("--phantom-dsn", help="<prefix>_phantom_<name> DSN (default: PGCAGE_PHANTOM_DSN)")
    p5.add_argument("--exec-dsn", help="<prefix>_exec DSN (default: PGCAGE_EXEC_DSN)")
    p5.add_argument("--connection-file", help="mode-0600 JSON file with phantom_dsn and exec_dsn (mutually exclusive with DSN flags)")
    p5.add_argument("--token-file", help="mode-0600 agent grant token file (default: PGCAGE_GRANT_TOKEN)")
    p5.add_argument("--allow-k8s-secret-symlink", action="store_true")
    p5.add_argument("--tenant")
    p5.add_argument("--provenance-dir", help="optional directory to record untrusted SQL previews for the Review UI")
    p5.add_argument("--max-line-bytes", type=int, default=65_536)
    p5.set_defaults(func=cmd_phantom_mcp)

    p9 = ph_sub.add_parser("up", help="1-command OSS Quickstart on an existing Postgres database (Single-Operator mode)")
    p9.add_argument("--dsn", help="admin PostgreSQL DSN (default: DATABASE_URL; never persisted)")
    p9.add_argument("--tables", help="comma-separated schema.table list (auto-discovered if omitted)")
    p9.add_argument("--prefix", default="phqs", help="cage role prefix (default: phqs)")
    p9.add_argument("--harden-s4", action="store_true", help="explicitly apply target-database S4 PUBLIC revocations (requires --yes)")
    p9.add_argument("--yes", action="store_true", help="confirm target-database S4 PUBLIC revocations when --harden-s4 is passed")
    p9.add_argument("--mcp-file", help="atomically merge pgcage-phantom MCP server into this JSON file (e.g. .mcp.json or .cursor/mcp.json)")
    p9.add_argument("--claude", action="store_true", help="shorthand for --mcp-file .mcp.json")
    p9.add_argument("--state-dir", default=".pgcage", help="agent-lane state directory (default: .pgcage)")
    p9.add_argument("--human-state-dir", help="override human/approver-lane directory (default: ~/.local/state/pgcage/qs-<id>)")
    p9.add_argument("--host", default="127.0.0.1")
    p9.add_argument("--port", type=int, default=8765)
    p9.add_argument("--no-serve", action="store_true", help="provision state without blocking on the UI/worker server")
    p9.add_argument("--json", action="store_true", help=json_help)
    p9.set_defaults(func=cmd_phantom_up)

    p11 = ph_sub.add_parser("down", help="cleanly tear down Quickstart state, .mcp.json entry, and optional cage uninstall")
    p11.add_argument("--state-dir", default=".pgcage", help="agent-lane state directory (default: .pgcage)")
    p11.add_argument("--uninstall", action="store_true", help="also drop cage roles and schema via uninstall_v5")
    p11.add_argument("--dsn", help="admin DSN required with --uninstall (default: DATABASE_URL)")
    p11.add_argument("--json", action="store_true", help=json_help)
    p11.set_defaults(func=cmd_phantom_down)

    p6 = ph_sub.add_parser("worker", help="run UNCOMMITTABLE atomic replay worker via <prefix>_worker")
    p6.add_argument("--dsn", help="<prefix>_worker DSN (default: PGCAGE_WORKER_DSN)")
    p6.add_argument("--once", action="store_true", help="process at most one approved action and exit")
    p6.add_argument("--lease-seconds", type=int, default=60)
    p6.add_argument("--poll-ms", type=int, default=250)
    p6.add_argument("--json", action="store_true", help=json_help)
    p6.set_defaults(func=cmd_phantom_worker)

    p7 = ph_sub.add_parser("ui", help="launch mobile-first Approve / Masked Diff / Atomic Undo review UI")
    p7.add_argument("--approver-dsn", help="<prefix>_approver DSN (default: PGCAGE_APPROVER_DSN)")
    p7.add_argument("--approver-token-file", help="mode-0600 approver grant token file")
    p7.add_argument("--worker-dsn", help="optional <prefix>_worker DSN for one-tap Approve & Apply")
    p7.add_argument("--exec-dsn", help="optional <prefix>_exec DSN to enable Undo proposal button")
    p7.add_argument("--agent-token-file", help="optional agent token file for Undo proposals")
    p7.add_argument("--provenance-dir", help="optional directory containing untrusted SQL previews recorded by phantom run/mcp")
    p7.add_argument("--allow-k8s-secret-symlink", action="store_true")
    p7.add_argument("--host", default="127.0.0.1")
    p7.add_argument("--port", type=int, default=8766)
    p7.add_argument("--allow-lan", action="store_true")
    p7.add_argument("--allowed-host", action="append", help="explicit Host header allowlist (required with --allow-lan)")
    p7.add_argument("--tls-cert", help="PEM certificate path for native HTTPS (required with --allow-lan unless --insecure-lan)")
    p7.add_argument("--tls-key", help="PEM private key path for native HTTPS")
    p7.add_argument("--insecure-lan", action="store_true", help="allow plain HTTP in LAN mode only behind a trusted TLS proxy")
    p7.set_defaults(func=cmd_phantom_ui)

    p8 = ph_sub.add_parser("verify", help="run independent PhantomOracle WAL verifier + 6-mutant self-test (P1-P6)")
    p8.add_argument("--spec", help=spec_help)
    p8.add_argument("--seed", type=int, default=42)
    p8.add_argument("--self-test", action="store_true")
    p8.add_argument("--pg-bin")
    p8.add_argument("--json", action="store_true", help=json_help)
    p8.set_defaults(func=cmd_phantom_verify)

    p13 = ph_sub.add_parser(
        "sync",
        help="detect catalog drift on enrolled [phantom] tables (--ci) and safely update compiled definitions (--apply)",
    )
    p13.add_argument("--dsn", "--admin-dsn", dest="dsn", help="admin PostgreSQL DSN (default: PGCAGE_ADMIN_DSN or PGCAGE_DSN)")
    p13.add_argument("--spec", help="path to [phantom] pgcage.toml (default: --state-dir/phantom.toml or pgcage.spec_revisions)")
    p13.add_argument("--state-dir", help="Quickstart state directory containing phantom.toml (e.g. .pgcage)")
    p13.add_argument("--apply", action="store_true", help="apply the deterministic transactional SQL update plan")
    p13.add_argument("--ci", action="store_true", help="CI exit codes: 0=in-sync, 1=drifted/migration needed, 2=error/invalid")
    p13.add_argument("-o", "--sql-out", dest="sql_out", help="write deterministic SQL update plan to this file")
    p13.add_argument("--json", action="store_true", help=json_help)
    p13.set_defaults(func=cmd_phantom_sync)

    p12 = ph_sub.add_parser(
        "promote",
        help="promote an approved Stage 2 phantom workflow into a Stage 3 pgcage.toml autonomous custody spec",
    )
    p12.add_argument("--verb", required=True, help="snake_case Stage 3 verb name (e.g. credit_double_charge)")
    p12.add_argument("--pool", default="money_out", help="budget pool name (default: money_out)")
    p12.add_argument("--prefix", default="cage", help="cage role prefix (default: cage)")
    p12.add_argument("--unit", choices=("cents", "count"), default="cents")
    p12.add_argument("--window", default="24h")
    p12.add_argument("--cap", type=int, help="rolling pool cap (auto-sized from observed draft delta if omitted)")
    p12.add_argument("--override-max", type=int, help="hard SQL ceiling on set_tenant_limits_v1")
    p12.add_argument("--count", type=int, default=40, help="rolling action count cap (default: 40)")
    p12.add_argument("--auto-max", type=int, help="threshold auto-approval ceiling (0 for always-human)")
    p12.add_argument("--max-single", type=int, help="maximum single-action amount")
    p12.add_argument("--ttl", default="15m")
    p12.add_argument("--delegation", action="store_true", help="enable attenuated sub-agent delegation trees")
    p12.add_argument("--description", help="optional human description for the promoted verb")
    p12.add_argument("--bind-tables", action="store_true", help="introspect live Postgres tables to emit a full table-bound Stage 3 pgcage.toml")
    p12.add_argument("--dsn", "--admin-dsn", dest="dsn", help="live PostgreSQL DSN for --bind-tables introspection (default: PGCAGE_ADMIN_DSN or PGCAGE_DSN)")
    p12.add_argument("--spec", help="optional Stage 2 phantom.toml spec to read enrolled tables from")
    p12.add_argument("--tables", action="append", help="comma-separated or repeated schema.table list for --bind-tables")
    p12.add_argument("--target-table", help="logical table key to bind [verbs.<verb>] to in --bind-tables mode")
    p12.add_argument("--tenancy", choices=("single", "column"), help="override cage tenancy mode in --bind-tables mode")
    p12.add_argument("--tenant-column", help="explicit tenant column name when --tenancy column")
    p12.add_argument("--require-status", help="comma-separated allowed status values for [verbs.<verb>.require.<col>]")
    p12.add_argument("--ceiling-used", help="explicit numeric used column for [verbs.<verb>.ceiling]")
    p12.add_argument("--ceiling-limit", help="explicit numeric limit column for [verbs.<verb>.ceiling]")
    p12.add_argument("--state-dir", default=".pgcage", help="Quickstart state dir when --from-live is set")
    p12.add_argument("--from-live", action="store_true", help="inspect a live phantom draft/history item to size ceilings")
    p12.add_argument("--approver-dsn", help="optional <prefix>_approver DSN for live draft inspection")
    p12.add_argument("--approver-token-file", help="optional approver grant token file")
    p12.add_argument("--allow-k8s-secret-symlink", action="store_true")
    p12.add_argument("--draft-uid", help="specific phantom draft UUID to inspect")
    p12.add_argument("--action-uid", help="specific executed/pending phantom action UUID to inspect")
    p12.add_argument("-o", "--out", help="write generated pgcage.toml to this path (prints to stdout if omitted)")
    p12.add_argument("--json", action="store_true", help=json_help)
    p12.set_defaults(func=cmd_phantom_promote)

    sp = sub.add_parser("approve", help="approve (or --deny) a phantom draft action and optionally apply atomically")
    sp.add_argument("--dsn", help="<prefix>_approver DSN (default: PGCAGE_APPROVER_DSN)")
    sp.add_argument("--token-file", help="approver grant token file (default: PGCAGE_APPROVER_TOKEN)")
    sp.add_argument("--allow-k8s-secret-symlink", action="store_true")
    sp.add_argument("--action-uid", required=True)
    sp.add_argument("--draft-uid")
    sp.add_argument("--display-digest")
    sp.add_argument("--yes", action="store_true", help="fetch and acknowledge display_digest from --draft-uid")
    sp.add_argument("--deny", action="store_true")
    sp.add_argument("--reason", default="")
    sp.add_argument("--worker-dsn", help="optional <prefix>_worker DSN to immediately apply after approval")
    sp.add_argument("--no-apply", action="store_true")
    sp.add_argument("--json", action="store_true", help=json_help)
    sp.set_defaults(func=cmd_approve)

    sp = sub.add_parser("undo", help="propose a server-side atomic undo of an executed phantom action")
    sp.add_argument("--exec-dsn", "--dsn", dest="exec_dsn", help="<prefix>_exec DSN (default: PGCAGE_EXEC_DSN)")
    sp.add_argument("--token-file", help="agent grant token file (default: PGCAGE_GRANT_TOKEN)")
    sp.add_argument("--allow-k8s-secret-symlink", action="store_true")
    sp.add_argument("--action-uid", required=True, help="UUID of the EXECUTED phantom action to reverse")
    sp.add_argument("--operation-id")
    sp.add_argument("--json", action="store_true", help=json_help)
    sp.set_defaults(func=cmd_undo)

    args = p.parse_args(argv)
    _refuse_two_stdout_writers(args)  # before any work: stdout stays one clean document
    try:
        try:
            with _stdout_reserved(args):
                rc = args.func(args)
            sys.exit(rc)
        except FileNotFoundError as exc:
            raise SystemExit(f"error: file not found: {sanitize_text_line(exc.filename, 400)}") from None
        except psycopg.Error as exc:
            # Never leak raw libpq error text (malformed URIs may contain passwords, DD-14).
            raise SystemExit(f"error: {sanitize_psycopg_error(exc)}") from None
        except (ValueError, RuntimeError, OSError) as exc:
            raise SystemExit(f"error: {sanitize_text_line(exc, 400)}") from None
    except SystemExit as exc:  # W11 CD-9: intentional line breaks survive; ESC/C0/C1/bidi never reach the terminal
        if isinstance(exc.code, str):
            raise SystemExit("\n".join(CONTROL_CHARS_RE.sub(" ", ln) for ln in exc.code.split("\n"))) from None
        raise


if __name__ == "__main__":
    main()

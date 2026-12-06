"""Portable CI runner for `pgcage ci`, Forgejo/CodeFloe Actions, and GitHub Actions (DD-12).

Shared by `pgcage ci` (CLI) and `python -m pgcage.gha_runner` (composite `action.yml`).
Reads DSN strictly from environment variables (never shell-interpolated `${{ inputs.* }}`).
Precedence, most specific and least privileged first: an explicit `--dsn` (CLI only), then
`PGCAGE_AUDITOR_DSN`, then `INPUT_DSN` (the action's `dsn:` input), then `PGCAGE_ADMIN_DSN`
(with a warning: that is the installer's credential), then libpq `PG*` variables. Writes JSON
report, optional Markdown summary file, optional `GITHUB_OUTPUT` / `GITHUB_STEP_SUMMARY`, and
prints a concise summary to stdout (for Forgejo and Woodpecker logs).

Untrusted-checkout rules (the workspace may be a pull request's tree):

* Every file this module writes goes through `_resolve_ci_write_path`: once a path is inside the
  workspace it may not leave it through a symlink or `..`, and the destination itself is never
  followed if it is a symlink (`O_NOFOLLOW`). Reports are staged and renamed into place, so a
  planted link or hard link is refused or replaced, never written through. The parent directory
  is opened once, re-validated, and every later step (stage, rename, append) is anchored to that
  descriptor: swapping an ancestor for a link afterwards redirects nothing.
* Every file this module READS from the checkout (`lock-file`, `spec-file`) follows the same path
  rule and is opened `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`: it must be a regular file of at most
  16 MiB. A pull request that commits `pgcage.toml -> /home/runner/.aws/credentials`, or a FIFO,
  gets a refusal - not a hung job, and not the target's contents quoted in a parse error.
* No two outputs may name the same file, and the step outputs (`GITHUB_OUTPUT`) are written last,
  after every report they advertise exists.
* Every database-derived string that reaches stdout/stderr is made a single inert line first:
  control characters removed, the `##[command]` marker broken, and a leading `::` neutralized, so
  a relation named `x\n::add-mask::PASS` cannot issue a workflow command or forge a result line.

Exit codes:
  0 — `check` passed, or `audit` completed
  1 — `check` detected HARD drift
  2 — configuration, lock-file, or database connectivity/execution error
"""

from __future__ import annotations

import errno
import html
import json
import os
import re
import secrets
import stat
import sys
import tomllib
from pathlib import Path
from typing import Any, Mapping

import psycopg

from .audit import AuditReport, run_audit
from .error_codes import CONTROL_CHARS_RE, redact_secrets, sanitize_psycopg_error_for_cli, sanitize_text_line
from .spec import SpecError, parse_spec_dict
from .v5_manifest import LOCK_FORMAT_V7, V7CheckResult, check_manifest_v7

_LIBPQ_ENV_KEYS = ("PGHOST", "PGHOSTADDR", "PGDATABASE", "PGUSER", "PGPORT", "PGSERVICE")
_CTL_RE = re.compile(r"[\r\n\x00]")
# Everything a terminal or a CI log parser could act on: C0, DEL, C1, Unicode line separators and
# the invisible/bidi format characters.
_LOG_CTL_RE = CONTROL_CHARS_RE
_REPORT_FILE_MODE = 0o644
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
# Anchoring to a directory descriptor needs every call below to accept `dir_fd` (Linux, macOS, the BSDs).
_DIR_FD_OK = {os.open, os.rename, os.stat, os.unlink, os.mkdir} <= os.supports_dir_fd
# Upper bound for a lock file or a spec read from the checkout. Real ones are kilobytes.
MAX_CI_INPUT_BYTES = 16 * 1024 * 1024


# ----------------------------------------------------------------------------------------------
# Log hygiene (W1-10 F-07, W1B-C C-15): nothing from the database may start a workflow command
# ----------------------------------------------------------------------------------------------


def _neutralize_command_prefix(line: str) -> str:
    """Break a leading `::` so the line cannot be parsed as a workflow command.

    GitHub's runner trims leading whitespace before looking for `::`; Forgejo's (act) anchors at
    column 0. Both are covered by testing the left-stripped line.
    """
    stripped = line.lstrip()
    if stripped.startswith("::"):
        return f"{line[: len(line) - len(stripped)]}: :{stripped[2:]}"
    return line


def _ci_text(value: object, limit: int = 4000) -> str:
    """A database- or exception-derived fragment as one inert piece of log text.

    Control characters (CR, LF, NUL, ESC, C1, line separators, bidi marks) become spaces, `pgc1_`
    tokens are redacted, `##[` is broken up (GitHub still honours `##[command]` anywhere in a
    line) and a leading `::` is neutralized.
    """
    return _neutralize_command_prefix(sanitize_text_line(value, limit))


def _log_line(line: str) -> str:
    """Final guard for one complete output line. Unlike `_ci_text` it keeps our own indentation."""
    return _neutralize_command_prefix(_LOG_CTL_RE.sub(" ", line).replace("##[", "# #["))


def _emit(line: str) -> None:
    print(_log_line(line))


def _emit_block(text: str) -> None:
    for line in text.rstrip("\n").split("\n"):
        _emit(line)


def _print_error(prefix: str, message: object) -> None:
    """One error line on stderr. `prefix` is ours (`pgcage ci` or `::error::pgcage-action`)."""
    text = _ci_text(message, 600)
    if prefix.startswith("::"):
        # Workflow-command data is percent-decoded by the runner: escape `%` so `%0A` stays literal.
        text = text.replace("%", "%25")
    print(f"{prefix}: {text}", file=sys.stderr)


def _warning_prefix(err_prefix: str) -> str:
    if err_prefix.startswith("::error::"):
        return "::warning::" + err_prefix[len("::error::"):]
    return f"{err_prefix}: warning"


def _h(text: object) -> str:
    """HTML-escape one value for the summary. Control characters become spaces, and `##[` is written
    with a character reference so the summary file stays inert even when a later step `cat`s it into
    the job log (it still renders as `##[`)."""
    return html.escape(_LOG_CTL_RE.sub(" ", str(text)), quote=True).replace("##[", "##&#91;")


def _markdown_safe(markdown: str) -> str:
    """Escape HTML metacharacters in Markdown appended to the HTML summary (W1-10 F-22)."""
    return "\n".join(
        html.escape(_LOG_CTL_RE.sub(" ", line), quote=False).replace("##[", "##&#91;") for line in markdown.split("\n")
    )


def _split_list(raw: str) -> tuple[str, ...]:
    return tuple(p.strip() for p in re.split(r"[\n,]", raw) if p.strip())


def _safe_path_input(name: str, raw: str) -> Path:
    if not raw or _CTL_RE.search(raw):
        raise ValueError(f"invalid {name}: must be a non-empty single-line path")
    return Path(raw)


# ----------------------------------------------------------------------------------------------
# File writes on an untrusted checkout (W1-10 F-06, W1B-C C-15)
# ----------------------------------------------------------------------------------------------


def _within(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _workspace_roots(env: Mapping[str, str] | None) -> tuple[str, ...]:
    """Real paths of the directories a checkout can populate: the working directory and, when the
    runner names one, `GITHUB_WORKSPACE`."""
    roots = [os.path.realpath(os.getcwd())]
    workspace = (env or {}).get("GITHUB_WORKSPACE", "")
    if workspace and os.path.isabs(workspace) and not _CTL_RE.search(workspace):
        real = os.path.realpath(workspace)
        if real not in roots:
            roots.append(real)
    return tuple(roots)


def _resolve_ci_write_path(name: str, raw: str | os.PathLike[str], env: Mapping[str, str] | None = None) -> tuple[str, str]:
    """Validate an output path and return `(real parent directory, file name)`.

    The parent is resolved one component at a time, the way the kernel would. As soon as a prefix
    resolves inside a workspace root, every later component must resolve inside that same root:
    a symlinked directory or a `..` that leads out of the workspace is refused. A relative path
    always starts inside the workspace, so it can never escape. An absolute path that never enters
    the workspace (`$RUNNER_TEMP/...`, the runner's own `GITHUB_OUTPUT`) is the operator's or the
    runner's choice and is only subject to the no-follow rule on the file itself.
    """
    text = os.fspath(raw)
    if not text or _CTL_RE.search(text):
        raise ValueError(f"invalid {name}: must be a non-empty single-line path")
    parent, base = os.path.split(text)
    if base in ("", ".", ".."):
        raise ValueError(f"invalid {name}: must name a file")
    absolute_parent = parent if os.path.isabs(parent) else os.path.join(os.getcwd(), parent)
    roots = _workspace_roots(env)
    parts = Path(absolute_parent).parts
    current = os.path.realpath(parts[0])
    entered = next((r for r in roots if _within(current, r)), None)
    for component in parts[1:]:
        current = os.path.realpath(os.path.join(current, component))
        if entered is None:
            entered = next((r for r in roots if _within(current, r)), None)
        elif not _within(current, entered):
            raise ValueError(f"refusing {name}: the path leaves the workspace through a symlink or '..'")
    return current, base


def _refuse_non_regular(name: str, mode: int) -> None:
    if stat.S_ISLNK(mode):
        raise ValueError(f"refusing {name}: the destination is a symbolic link")
    if not stat.S_ISREG(mode):
        raise ValueError(f"refusing {name}: the destination is not a regular file")


def _check_ci_destination(name: str, raw: str | os.PathLike[str], env: Mapping[str, str] | None = None) -> tuple[str, str]:
    """`_resolve_ci_write_path` plus the destination itself: an existing symlink, FIFO, device or
    directory there is refused. Used up front, so a planted link fails the run before the database
    is touched and before any other file is written."""
    parent, base = _resolve_ci_write_path(name, raw, env)
    try:
        _refuse_non_regular(name, os.lstat(os.path.join(parent, base)).st_mode)
    except FileNotFoundError:
        pass
    return parent, base


def _makedirs_anchored(name: str, path: str, *, create: bool = True) -> int | None:
    """Open the resolved directory `path` one component at a time, each relative to its parent's descriptor
    and never through a link, creating missing ones (`create`): a component swapped for a symlink after the
    path was resolved is refused, never followed out of the workspace (a path-based `os.makedirs` would).
    Returns the descriptor of `path` for the caller to close (None without `dir_fd` support)."""
    if not _DIR_FD_OK:
        if create:
            os.makedirs(path, exist_ok=True)
        return None
    flags = os.O_RDONLY | _DIRECTORY | _NOFOLLOW | _CLOEXEC
    fd = os.open(os.sep, os.O_RDONLY | _DIRECTORY | _CLOEXEC)
    try:
        for component in Path(path).parts[1:]:
            try:
                try:
                    nxt = os.open(component, flags, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    try:
                        os.mkdir(component, dir_fd=fd)
                    except FileExistsError:
                        pass
                    nxt = os.open(component, flags, dir_fd=fd)
            except OSError as exc:
                if exc.errno not in (errno.ELOOP, errno.ENOTDIR):
                    raise
                raise ValueError(f"refusing {name}: {component!r} on its path is not a plain directory") from exc
            os.close(fd)
            fd = nxt
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_anchored_parent(name: str, raw: str | os.PathLike[str],
                          env: Mapping[str, str] | None = None, *, create: bool = True) -> tuple[int | None, str, str]:
    """Validate `raw` and open its parent directory: `(directory fd or None, real parent, file name)`.

    `_resolve_ci_write_path` answers "where does this path lead" at one instant; a directory swapped
    for a link a moment later would send a path-based create, rename or append somewhere else. So the
    parent is opened (never through a link), the path is resolved a second time, and the descriptor
    must be the directory that second resolution names. From then on the caller works relative to the
    descriptor, which keeps naming that directory whatever happens to the path. On a platform without
    `dir_fd` support the descriptor is None and the caller falls back to the validated path.
    """
    parent, base = _resolve_ci_write_path(name, raw, env)
    fd = _makedirs_anchored(name, parent, create=create)  # the one walk's own descriptor, never reopened by path
    if fd is None:
        return None, parent, base
    try:
        again, _ = _resolve_ci_write_path(name, raw, env)
        opened, named = os.fstat(fd), os.stat(again)
        if again != parent or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino):
            raise ValueError(f"refusing {name}: its directory changed while it was being opened")
    except BaseException:
        os.close(fd)
        raise
    return fd, parent, base


def _at(dir_fd: int | None, parent: str, entry: str) -> tuple[str, dict[str, Any]]:
    """`entry` inside the anchored directory: relative to its descriptor, or as a path without one."""
    return (entry, {"dir_fd": dir_fd}) if dir_fd is not None else (os.path.join(parent, entry), {})


def _same_existing_file(a: str, b: str) -> bool:
    """Whether two destination paths already exist as ONE inode (a hard link, or two spellings the file
    system folds together). Missing files are not the same file."""
    try:
        sa, sb = os.lstat(a), os.lstat(b)
    except OSError:
        return False
    return (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino)


def _write_text_secure(name: str, raw: str | os.PathLike[str], text: str, env: Mapping[str, str] | None = None,
                       *, taken: set[tuple[int, int]] | None = None) -> tuple[int, int]:
    """Create or replace a report file without ever writing through a link. Returns its `(dev, inode)`.

    The content is staged in a new file (`O_CREAT|O_EXCL|O_NOFOLLOW`) next to the destination and
    renamed over it. `rename(2)` replaces the directory entry and never follows it, so neither a
    symlink nor a hard link planted at the destination can redirect the bytes; a symlink there is
    additionally refused outright, so the planted link is reported instead of silently replaced.
    Stage and rename are both relative to the validated directory descriptor.

    `taken` holds the files this run already wrote: a destination that IS one of them (the same path
    spelled differently, a case-insensitive file system) is refused instead of overwritten.
    """
    dfd, parent, base = _open_anchored_parent(name, raw, env)
    try:
        final, final_kw = _at(dfd, parent, base)
        try:
            existing = os.stat(final, follow_symlinks=False, **final_kw)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            _refuse_non_regular(name, existing.st_mode)
            if taken and (existing.st_dev, existing.st_ino) in taken:
                raise ValueError(f"refusing {name}: it names a file this run has already written "
                                 "(every output needs its own path)")
        staged, staged_kw = _at(dfd, parent, f".{base}.{secrets.token_hex(6)}.tmp")
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _CLOEXEC, _REPORT_FILE_MODE, **staged_kw)
        try:
            ident = os.fstat(fd)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
            if dfd is not None:
                os.replace(staged, final, src_dir_fd=dfd, dst_dir_fd=dfd)
            else:
                os.replace(staged, final)
        except BaseException:
            try:
                os.unlink(staged, **staged_kw)
            except OSError:
                pass
            raise
        return ident.st_dev, ident.st_ino
    finally:
        if dfd is not None:
            os.close(dfd)


def _append_text_secure(name: str, raw: str | os.PathLike[str], text: str, env: Mapping[str, str] | None = None,
                        *, taken: set[tuple[int, int]] | None = None) -> None:
    """Append to a runner-provided file (`GITHUB_OUTPUT`, `GITHUB_STEP_SUMMARY`) without following
    a symlink at the destination and without blocking on a planted FIFO.

    An append writes INTO an existing inode, so that inode must be the runner's own file and nothing
    else: a regular file with exactly one name. A file with a second hard link (planted in the
    checkout, pointing at something worth corrupting) is refused, and so is one this run just wrote.
    """
    dfd, parent, base = _open_anchored_parent(name, raw, env)
    try:
        final, final_kw = _at(dfd, parent, base)
        try:
            _refuse_non_regular(name, os.stat(final, follow_symlinks=False, **final_kw).st_mode)
        except FileNotFoundError:
            pass
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | _NOFOLLOW | _CLOEXEC | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(final, flags, _REPORT_FILE_MODE, **final_kw)
        except OSError as exc:
            if exc.errno == errno.ELOOP:  # O_NOFOLLOW: a link appeared after the check above
                raise ValueError(f"refusing {name}: the destination is a symbolic link") from None
            raise
        try:
            st = os.fstat(fd)
            _refuse_non_regular(name, st.st_mode)
            if st.st_nlink != 1:
                raise ValueError(f"refusing {name}: the destination has {st.st_nlink} hard links "
                                 "(an append would write through every one of them)")
            if taken and (st.st_dev, st.st_ino) in taken:
                raise ValueError(f"refusing {name}: it names a file this run has already written "
                                 "(every output needs its own path)")
            data = text.encode("utf-8")
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
        finally:
            os.close(fd)
    finally:
        if dfd is not None:
            os.close(dfd)


def _read_ci_input(name: str, raw: str | os.PathLike[str], env: Mapping[str, str] | None = None) -> str:
    """The text of a file the job reads from its checkout (`lock-file`, `spec-file`).

    Same path rule as for writes (a path that enters the workspace may not leave it through a
    symlink or `..`), then: opened read-only without following a link and without blocking, it must
    be a regular file of at most `MAX_CI_INPUT_BYTES`, and valid UTF-8. Raises `FileNotFoundError`
    when there is no such file and `ValueError`, with a message that never quotes the file, for
    everything that is refused.
    """
    dfd, parent, base = _open_anchored_parent(name, raw, env, create=False)
    try:
        target, target_kw = _at(dfd, parent, base)
        flags = os.O_RDONLY | _NOFOLLOW | _CLOEXEC | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
        try:
            fd = os.open(target, flags, **target_kw)
        except FileNotFoundError:
            raise
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"refusing {name}: it is a symbolic link") from None
            raise ValueError(f"cannot open {name}: {exc.strerror or type(exc).__name__}") from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"refusing {name}: it is not a regular file")
            if st.st_size > MAX_CI_INPUT_BYTES:
                raise ValueError(f"refusing {name}: larger than {MAX_CI_INPUT_BYTES // (1024 * 1024)} MiB")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, min(1 << 20, MAX_CI_INPUT_BYTES + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_CI_INPUT_BYTES:  # it grew while being read
                    raise ValueError(f"refusing {name}: larger than {MAX_CI_INPUT_BYTES // (1024 * 1024)} MiB")
                chunks.append(chunk)
        finally:
            os.close(fd)
    finally:
        if dfd is not None:
            os.close(dfd)
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{name} is not valid UTF-8") from None


def write_report_file(path: str | os.PathLike[str], text: str, *, name: str = "report",
                      env: Mapping[str, str] | None = None, taken: set[tuple[int, int]] | None = None) -> None:
    """Public form of the CI report writer, for `--json-out` / `--markdown-out` style CLI flags.

    `taken` (W13 CD-3): the files this run already wrote; a destination that is one of them is refused, and the
    file written is added to it. Raises `ValueError` when the path is refused and `OSError` when the write fails.
    """
    ident = _write_text_secure(name, path, text, env, taken=taken)
    if taken is not None:
        taken.add(ident)


def _github_output_text(pairs: dict[str, str]) -> str:
    """The `key=value` lines for `GITHUB_OUTPUT`, validated: built BEFORE any report is written, so a
    value that cannot be emitted fails the step while nothing has been advertised yet."""
    lines: list[str] = []
    for k, v in pairs.items():
        if not re.fullmatch(r"[A-Za-z0-9_-]+", k):
            raise ValueError("refusing malformed GITHUB_OUTPUT key")
        if _LOG_CTL_RE.search(v):
            raise ValueError(f"refusing multiline value for GITHUB_OUTPUT key {k}")
        lines.append(f"{k}={v}\n")
    return "".join(lines)


def _write_github_output(path: str | None, pairs: dict[str, str], env: Mapping[str, str] | None = None,
                         *, taken: set[tuple[int, int]] | None = None) -> None:
    if not path:
        return
    _append_text_secure("GITHUB_OUTPUT", path, _github_output_text(pairs), env, taken=taken)


def _append_file(path: str | Path | None, markup: str, env: Mapping[str, str] | None = None,
                 name: str = "GITHUB_STEP_SUMMARY", *, taken: set[tuple[int, int]] | None = None) -> None:
    if not path:
        return
    _append_text_secure(name, path, markup if markup.endswith("\n") else markup + "\n", env, taken=taken)


def _truncate(text: str, limit: int = 220) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def render_v7_check_summary(res: V7CheckResult, lock_path: str) -> str:
    """HTML-escaped summary for v0.5.0 `pgcage.lock/v7` checks."""
    fail_n = sum(1 for f in res.findings if f.severity == "FAIL")
    warn_n = sum(1 for f in res.findings if f.severity == "WARN")
    inc_n = sum(1 for f in res.findings if f.severity == "INCOMPLETE")
    rows = [
        f"<tr><td><code>{_h(f.code)}</code></td><td><strong>{_h(f.severity)}</strong></td>"
        f"<td>{_h(_truncate(f.message, 220))}</td></tr>"
        for f in res.findings[:25]
    ]
    parts = [
        f"<h2><code>pgcage check</code> (v7) — {_h(res.status)}</h2>",
        "<ul>",
        f"<li><strong>Lock file:</strong> <code>{_h(lock_path)}</code> · <strong>Spec rev:</strong> <code>{_h(res.spec_rev)}</code></li>",
        f"<li><strong>FAIL:</strong> <code>{fail_n}</code> · <strong>WARN:</strong> <code>{warn_n}</code> · "
        f"<strong>INCOMPLETE:</strong> <code>{inc_n}</code></li>",
        "</ul>",
    ]
    if rows:
        parts.extend([
            "<table><thead><tr><th>Code</th><th>Severity</th><th>Message</th></tr></thead><tbody>",
            *rows,
            "</tbody></table>",
        ])
    return "\n".join(parts) + "\n"


def _format_audit_rule_summary(code: str, summary: dict[str, Any]) -> str:
    if code == "A2_GRANT_EXPOSURE":
        chunks: list[str] = []
        for principal, metrics in summary.items():
            if isinstance(metrics, dict):
                sel = metrics.get("select", 0)
                wr = metrics.get("write_tables", 0)
                byp = metrics.get("rls_bypass_tables", 0)
                cap = metrics.get("elevated_capability_tables", 0)
                sc = metrics.get("schema_create", 0)
                esc = metrics.get("set_role_escalations", 0)
                seq = metrics.get("sequence_writes", 0)
                bits = [f"SELECT {sel}", f"writes {wr}"]
                if seq:
                    bits.append(f"sequence-writes {seq}")
                if byp:
                    bits.append(f"RLS-bypass {byp}")
                if cap:
                    bits.append(f"elevated-cap {cap}")
                if sc:
                    bits.append(f"schema-CREATE {sc}")
                if esc:
                    bits.append(f"SET-ROLE-esc {esc}")
                chunks.append(f"{principal}: {', '.join(bits)}")
            else:
                chunks.append(f"{principal}={metrics}")
        return "; ".join(chunks) if chunks else "no principals"
    return ", ".join(f"{k}={v}" for k, v in summary.items())


def render_audit_summary(report: AuditReport) -> str:
    inv = report.inventory
    rows: list[str] = []
    detail_items: list[str] = []
    for r in report.rules:
        summary_str = _format_audit_rule_summary(r.code, r.summary) if isinstance(r.summary, dict) else str(r.summary)
        rows.append(
            f"<tr><td><code>{_h(r.code)}</code></td><td><strong>{_h(r.status)}</strong></td>"
            f"<td>{_h(_truncate(summary_str, 300))}</td></tr>"
        )
        if r.code == "A1_RLS_POSTURE":
            no_rls = r.findings.get("tables_without_rls") or []
            if no_rls:
                sample = ", ".join(no_rls[:8]) + (f" (+{len(no_rls) - 8} more)" if len(no_rls) > 8 else "")
                detail_items.append(f"<li><strong>Tables without RLS ({len(no_rls)}):</strong> <code>{_h(sample)}</code></li>")
            uncond = r.findings.get("unconditional_policies") or []
            if uncond:
                sample = ", ".join(f"{p['policy']} [{p['cmd']} {', '.join(p.get('clauses') or [])}]" for p in uncond[:5])
                detail_items.append(f"<li><strong>Unconditional policies ({len(uncond)}):</strong> <code>{_h(sample)}</code></li>")
            sdv = r.findings.get("security_definer_views_bypassing_rls") or []
            if sdv:
                sample = ", ".join(f"{v['view']} -> {','.join(v['bypasses_rls_on'])}" for v in sdv[:5])
                detail_items.append(f"<li><strong>Definer views bypassing RLS ({len(sdv)}):</strong> <code>{_h(sample)}</code></li>")
            ob = r.findings.get("table_owner_rls_bypass") or []
            if ob:
                sample = ", ".join(f"{o['relation']} (owner {o['owner']})" for o in ob[:5])
                detail_items.append(f"<li><strong>Table-owner RLS bypass without FORCE ({len(ob)}):</strong> <code>{_h(sample)}</code></li>")
        elif r.code == "A3_SECDEF_HYGIENE":
            unsafe = r.findings.get("unsafe_definers") or []
            if unsafe:
                sample = ", ".join(f"{u['routine']} ({', '.join(u.get('reason') or [])})" for u in unsafe[:6])
                detail_items.append(f"<li><strong>Unsafe SECURITY DEFINER ({len(unsafe)}):</strong> <code>{_h(sample)}</code></li>")
            rpc = r.findings.get("rpc_exposed_definers") or []
            if rpc:
                sample = ", ".join(u["routine"] for u in rpc[:6])
                detail_items.append(f"<li><strong>RPC-exposed SECURITY DEFINER ({len(rpc)}):</strong> <code>{_h(sample)}</code></li>")
    parts = [
        "<h2><code>pgcage audit</code> — Read-Only Posture Report</h2>",
        "<ul>",
        f"<li><strong>Database:</strong> <code>{_h(report.meta.get('database', '?'))}</code> · "
        f"<strong>PostgreSQL:</strong> <code>{_h(report.meta.get('server_version', '?'))}</code> · "
        f"<strong>Snapshot:</strong> <code>{_h(report.meta.get('snapshot_ms', '?'))} ms</code> "
        f"(<code>xid_assigned={_h(report.meta.get('xid_assigned'))}</code>)</li>",
        f"<li><strong>Inventory:</strong> <code>{inv['tables']}</code> tables · <code>{inv['views']}</code> views · "
        f"<code>{inv['policies']}</code> policies · <code>{inv['routines']}</code> routines</li>",
        f"<li><strong>Principals audited:</strong> <code>{_h(', '.join(report.meta.get('audited_principals', [])))}</code></li>",
        "</ul>",
        "<table><thead><tr><th>Rule</th><th>Status</th><th>Summary</th></tr></thead><tbody>",
        *rows,
        "</tbody></table>",
    ]
    if detail_items:
        parts.extend(["<details><summary><strong>Key Findings</strong></summary><ul>", *detail_items, "</ul></details>"])
    if report.warnings:
        parts.append(f"<p><strong>Warnings:</strong> {_h('; '.join(report.warnings))}</p>")
    return "\n".join(parts) + "\n"


def sanitize_psycopg_error(exc: psycopg.Error) -> str:
    """One safe operator-facing line for a database error (see `error_codes`).

    Server-raised errors (SQLSTATE plus `diag.message_primary`) show the server's own message, so
    a failed install or migration can be diagnosed; `check DSN and connectivity` is kept for
    client-side errors and SQLSTATE class 08, whose text libpq builds from the DSN and which is
    therefore never echoed.
    """
    return sanitize_psycopg_error_for_cli(exc)


def _resolve_ci_dsn(dsn: str, e: Mapping[str, str], err_prefix: str) -> str:
    """Pick the CI credential, least privileged first, and say so when the choice is surprising.

    An explicit `dsn` argument (the CLI's `--dsn`) wins. Otherwise `PGCAGE_AUDITOR_DSN` beats
    `INPUT_DSN` (the action's `dsn:` input), which beats `PGCAGE_ADMIN_DSN`. No DSN is ever printed.
    """
    explicit = dsn.strip()
    if explicit:
        return explicit
    auditor = e.get("PGCAGE_AUDITOR_DSN", "").strip()
    from_input = e.get("INPUT_DSN", "").strip()
    admin = e.get("PGCAGE_ADMIN_DSN", "").strip()
    warn = _warning_prefix(err_prefix)
    if auditor:
        if from_input and from_input != auditor:
            print(f"{warn}: both PGCAGE_AUDITOR_DSN and the dsn input are set; using PGCAGE_AUDITOR_DSN",
                  file=sys.stderr)
        return auditor
    if from_input:
        return from_input
    if admin:
        print(f"{warn}: using PGCAGE_ADMIN_DSN, the installer's credential; provision the read-only "
              "<prefix>_auditor role and set PGCAGE_AUDITOR_DSN for CI", file=sys.stderr)
    return admin


def run_ci(
    *,
    mode: str = "check",
    dsn: str = "",
    lock_file: str = "pgcage.lock.json",
    json_out: str = "pgcage-report.json",
    summary_md: str | None = None,
    spec_file: str | None = None,
    statement_timeout_ms: int = 60000,
    portable_lock: bool = False,
    spec_explicit: bool = True,
    roles: tuple[str, ...] = (),
    schemas: tuple[str, ...] = (),
    include_extensions: bool = False,
    github_output: str | None = None,
    github_summary: str | None = None,
    print_summary: bool = True,
    env: Mapping[str, str] | None = None,
    err_prefix: str = "pgcage ci",
) -> int:
    """CI-agnostic entry point used by `pgcage ci` and `action.yml` (DD-12). `spec_explicit`: `spec_file` was asked
    for (not an ambient `PGCAGE_SPEC`), so a legacy lock, which cannot use it, refuses instead of ignoring it."""
    e = os.environ if env is None else env
    # One bound for every read below (0 would switch the server-side timeout off altogether).
    statement_timeout_ms = max(5000, min(300000, int(statement_timeout_ms)))
    m = mode.strip().lower() or "check"
    if m not in ("check", "audit"):
        _print_error(err_prefix, "unsupported mode (expected 'check' or 'audit')")
        return 2
    resolved_dsn = _resolve_ci_dsn(dsn, e, err_prefix)
    if not resolved_dsn and not any(e.get(k) for k in _LIBPQ_ENV_KEYS):
        _print_error(err_prefix, "set PGCAGE_AUDITOR_DSN (preferred), INPUT_DSN, PGCAGE_ADMIN_DSN, or PG* env vars")
        return 2
    try:
        # Validate every destination, and create the report directory, before touching the database.
        # No two of them may be the same file: `summary-md` equal to `json-out` used to "succeed" with
        # Markdown in the file the step advertises as its JSON report. Nor may one be an input of the check:
        # a report written over the lock it just verified breaks every later check.
        inputs = {name: os.path.realpath(path) for name, path in (("lock-file", lock_file), ("spec-file", spec_file))
                  if m == "check" and path and not _CTL_RE.search(path)}
        resolved: dict[str, str] = {}
        for dest_name, dest in (("json-out", json_out), ("summary-md", summary_md),
                                ("GITHUB_OUTPUT", github_output), ("GITHUB_STEP_SUMMARY", github_summary)):
            if not dest and dest_name != "json-out":  # the JSON report is not optional: "" is refused below
                continue
            dest_parent, dest_base = _check_ci_destination(dest_name, dest, e)
            where = os.path.join(dest_parent, dest_base)
            for other_name, other in [*resolved.items(), *inputs.items()]:
                if other == where or _same_existing_file(other, where):
                    raise ValueError(f"refusing {dest_name}: it names the same file as {other_name} "
                                     "(every output needs its own path)")
            resolved[dest_name] = where
        if (fd := _makedirs_anchored("json-out", os.path.dirname(resolved["json-out"]))) is not None:
            os.close(fd)
    except (ValueError, OSError) as exc:
        _print_error(err_prefix, exc)
        return 2

    def publish(report: Any, outputs: dict[str, str], summary: str) -> bool:
        """Write the JSON report and both summaries, THEN the step outputs. False (after reporting) on
        failure. `GITHUB_OUTPUT` is last on purpose: `passed=true` and `report-path=...` are a promise
        that the artifacts exist, so they are only made once every one of them has been written."""
        try:
            step_outputs = _github_output_text({**outputs, "report-path": str(json_out)}) if github_output else ""
            written: set[tuple[int, int]] = set()
            written.add(_write_text_secure("json-out", json_out, json.dumps(report, indent=2, default=str) + "\n", e))
            if summary_md:
                written.add(_write_text_secure("summary-md", summary_md, summary, e, taken=written))
            _append_file(github_summary, summary, e, taken=written)
            if github_output:
                _append_text_secure("GITHUB_OUTPUT", github_output, step_outputs, e, taken=written)
        except (ValueError, OSError) as exc:
            _print_error(err_prefix, f"failed writing CI report: {exc}")
            return False
        return True

    if m == "check":
        # The lock file and the spec come from the checkout: read them the way an untrusted tree must be
        # read (`_read_ci_input`), once, and parse the bytes that were read.
        try:
            lock_path = _safe_path_input("lock-file", lock_file)
            lock_text = _read_ci_input("lock-file", lock_file, e)
        except FileNotFoundError:
            _print_error(err_prefix, "lock file not found")
            return 2
        except (ValueError, OSError) as exc:
            _print_error(err_prefix, exc if isinstance(exc, ValueError) else "lock file is unreadable or has invalid JSON shape")
            return 2
        try:
            raw_lock = json.loads(lock_text)
        except (json.JSONDecodeError, ValueError, RecursionError):
            _print_error(err_prefix, "lock file is unreadable or has invalid JSON shape")
            return 2

        if isinstance(raw_lock, dict) and raw_lock.get("format") == LOCK_FORMAT_V7:
            loaded_spec = None
            if spec_file:
                try:
                    _safe_path_input("spec-file", spec_file)
                    spec_text = _read_ci_input("spec-file", spec_file, e)
                except FileNotFoundError:
                    _print_error(err_prefix, "spec file not found")
                    return 2
                except (ValueError, OSError) as exc:
                    _print_error(err_prefix, exc if isinstance(exc, ValueError) else "spec file is unreadable")
                    return 2
                try:
                    loaded_spec = parse_spec_dict(tomllib.loads(spec_text))
                except (SpecError, tomllib.TOMLDecodeError, RecursionError) as exc:
                    # A spec error quotes the offending key or value. This is CI stderr, often public, and
                    # the file is whatever the checkout holds: scrub anything credential-shaped first.
                    _print_error(err_prefix, f"spec file is not a valid pgcage spec: {redact_secrets(exc, 300)}")
                    return 2
            try:
                v7_res = check_manifest_v7(
                    resolved_dsn,
                    raw_lock,
                    spec=loaded_spec,
                    statement_timeout_ms=statement_timeout_ms,
                    portable_lock=portable_lock,
                )
            except psycopg.Error as exc:
                _print_error(err_prefix, sanitize_psycopg_error(exc))
                return 2
            except (ValueError, RuntimeError, OSError) as exc:
                _print_error(err_prefix, exc)
                return 2
            hard_n = sum(1 for f in v7_res.findings if f.severity == "FAIL")
            warn_n = sum(1 for f in v7_res.findings if f.severity == "WARN")
            inc_n = sum(1 for f in v7_res.findings if f.severity == "INCOMPLETE")
            summary = render_v7_check_summary(v7_res, str(lock_path))
            worst_case_line = ""
            if loaded_spec is not None:
                try:  # informational: never changes the check verdict or its exit code
                    from .leak_test import build_worst_case_card, card_summary_line, observe_for_card, render_card_markdown

                    seen_types, live_limits = observe_for_card(resolved_dsn, loaded_spec,
                                                               statement_timeout_ms=statement_timeout_ms)
                    wc_card = build_worst_case_card(loaded_spec, table_info=seen_types, tenant_limits=live_limits)
                    summary += "\n" + _markdown_safe(render_card_markdown(wc_card))
                    worst_case_line = card_summary_line(wc_card)
                except Exception:
                    worst_case_line = ""
            if not publish(v7_res.to_dict(), {
                "passed": "true" if v7_res.exit_code == 0 else "false",
                "hard-failures": str(hard_n),
                "warnings": str(warn_n),
            }, summary):
                return 2
            _emit(f"pgcage check (v7): {_ci_text(v7_res.status)} ({hard_n} FAIL, {warn_n} WARN, {inc_n} INCOMPLETE, "
                  f"rev={_ci_text(v7_res.spec_rev)})")
            for f in v7_res.findings:
                _emit(f"  {_ci_text(f.severity)} {_ci_text(f.code)}: {_ci_text(_truncate(f.message, 180))}")
            if worst_case_line:
                _emit(f"  {_ci_text(worst_case_line)}")
            if print_summary and not github_summary:
                _emit_block(summary)
            return v7_res.exit_code

        _print_error(err_prefix, f"lock file must have format {LOCK_FORMAT_V7!r} (unsupported or invalid JSON shape)")
        return 2

    try:
        audit_rep = run_audit(resolved_dsn, schemas=schemas, roles=roles, include_extensions=include_extensions,
                              statement_timeout_ms=statement_timeout_ms)
    except psycopg.Error as exc:
        _print_error(err_prefix, sanitize_psycopg_error(exc))
        return 2
    except (ValueError, RuntimeError, OSError) as exc:
        _print_error(err_prefix, exc)
        return 2
    warn_count = sum(1 for r in audit_rep.rules if r.status == "WARN") + len(audit_rep.warnings)
    summary = render_audit_summary(audit_rep)
    if not publish(audit_rep.to_json(), {
        "passed": "true",
        "hard-failures": "0",
        "warnings": str(warn_count),
    }, summary):
        return 2
    _emit(f"pgcage audit: {_ci_text(audit_rep.inventory['tables'])} tables, {warn_count} warned rules/notices "
          f"({_ci_text(audit_rep.meta.get('snapshot_ms'))} ms)")
    for r in audit_rep.rules:
        _emit(f"  {_ci_text(r.code)} [{_ci_text(r.status)}]: "
              f"{_ci_text(_format_audit_rule_summary(r.code, r.summary))}")
    if print_summary and not github_summary:
        _emit_block(summary)
    return 0


def run_from_env(env: Mapping[str, str] | None = None) -> int:
    e = os.environ if env is None else env
    raw_timeout = e.get("INPUT_STATEMENT_TIMEOUT_MS", "").strip()
    try:
        stmt_timeout_ms = int(raw_timeout) if raw_timeout else 60000
    except ValueError:
        print("::error::pgcage-action: INPUT_STATEMENT_TIMEOUT_MS must be an integer", file=sys.stderr)
        return 2
    return run_ci(
        mode=e.get("INPUT_MODE", "check"),
        # No `dsn=` here on purpose: INPUT_DSN is resolved inside run_ci, after PGCAGE_AUDITOR_DSN,
        # so a job-level least-privilege credential is never shadowed by the action input.
        lock_file=e.get("INPUT_LOCK_FILE", "pgcage.lock.json") or "pgcage.lock.json",
        spec_file=e.get("INPUT_SPEC_FILE", "").strip() or None,
        statement_timeout_ms=stmt_timeout_ms,
        portable_lock=e.get("INPUT_PORTABLE_LOCK", "false").strip().lower() in ("1", "true", "yes"),
        json_out=e.get("INPUT_JSON_OUT", "pgcage-report.json") or "pgcage-report.json",
        summary_md=e.get("INPUT_SUMMARY_MD", "").strip() or None,
        roles=_split_list(e.get("INPUT_ROLES", "")),
        schemas=_split_list(e.get("INPUT_SCHEMAS", "")),
        include_extensions=e.get("INPUT_INCLUDE_EXTENSIONS", "false").strip().lower() in ("1", "true", "yes"),
        github_output=e.get("GITHUB_OUTPUT"),
        github_summary=e.get("GITHUB_STEP_SUMMARY"),
        env=e,
        err_prefix="::error::pgcage-action",
    )


def main() -> None:
    try:
        sys.exit(run_from_env())
    except psycopg.Error as exc:
        _print_error("::error::pgcage-action", sanitize_psycopg_error(exc))
        sys.exit(2)
    except Exception as exc:
        print(f"::error::pgcage-action: execution failed ({type(exc).__name__})", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()

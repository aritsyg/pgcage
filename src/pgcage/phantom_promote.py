"""Promote an approved Stage 2 (`pgcage phantom`) workflow into a Stage 3 (`pgcage.toml`) autonomous policy spec.

Bridges speculative drafts (`pgcage phantom`) to deterministic, DB-enforced autonomy (`pgcage.toml` Core):
inspects an approved/executed phantom draft (optional) and synthesizes a closed-grammar, schema-validated
`pgcage.toml` with rolling budget pools, threshold auto-approvals, hard `override_max` ceilings, and
optional attenuated sub-agent delegation trees — ready for `pgcage plan`, `install`, `verify`, and `ci`.
"""
from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path
from typing import Any

from .error_codes import sanitize_text_line
from .phantom_runtime import PhantomApprover
from .spec import parse_spec_dict

_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _to_int(val: Any) -> int | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str) and re.fullmatch(r"-?\d+", val.strip()):
        return int(val.strip())
    return None


def _inspect_live_draft(
    *,
    approver_dsn: str,
    approver_token: str,
    draft_uid: str | None = None,
    action_uid: str | None = None,
) -> dict[str, Any]:
    """Read a real draft or history item from Postgres via `<prefix>_approver` (read-only)."""
    appr = PhantomApprover(approver_dsn)
    resolved_draft_uid = draft_uid
    resolved_action_uid = action_uid
    if resolved_draft_uid is None:
        hist = appr.history(approver_token, limit=50)
        items = hist.get("items") or []
        chosen: dict[str, Any] | None = None
        if action_uid:
            for it in items:
                if str(it.get("action_uid") or "") == action_uid:
                    chosen = it
                    break
        elif items:
            for it in items:
                if str(it.get("direction") or "apply") != "undo":
                    chosen = it
                    break
            if chosen is None:
                chosen = items[0]
        if chosen is None:
            pend = appr.pending(approver_token, limit=25)
            p_items = pend.get("items") or []
            if action_uid:
                for it in p_items:
                    if str(it.get("action_uid") or "") == action_uid:
                        chosen = it
                        break
            elif p_items:
                chosen = p_items[0]
        if chosen is None:
            raise ValueError("no phantom draft or executed history item found to promote")
        resolved_action_uid = str(chosen.get("action_uid") or "") or resolved_action_uid
        args_obj = chosen.get("args") if isinstance(chosen.get("args"), dict) else {}
        resolved_draft_uid = str(chosen.get("draft_uid") or args_obj.get("draft_uid") or "")
    if not resolved_draft_uid or not _UUID_RE.match(resolved_draft_uid):
        raise ValueError(f"invalid or missing draft_uid: {resolved_draft_uid!r}")

    draft = appr.draft(approver_token, resolved_draft_uid, limit=200, offset=0)
    rows = (draft.get("page") or {}).get("rows") or []
    tables = list(draft.get("tables") or [])
    row_count = int(draft.get("row_count") or len(rows) or 1)

    # Detect total absolute numeric delta on *_cents columns to suggest realistic safe ceilings.
    cents_delta = 0
    detected_cents_col: str | None = None
    for r in rows:
        bef = r.get("before") if isinstance(r.get("before"), dict) else {}
        aft = r.get("after") if isinstance(r.get("after"), dict) else {}
        for col in sorted(set(bef.keys()) | set(aft.keys())):
            if not col.endswith("_cents"):
                continue
            bv = _to_int(bef.get(col))
            av = _to_int(aft.get(col))
            if bv is not None or av is not None:
                diff = abs((av or 0) - (bv or 0))
                if diff > 0:
                    cents_delta += diff
                    if detected_cents_col is None:
                        detected_cents_col = col

    return {
        "draft_uid": resolved_draft_uid,
        "action_uid": resolved_action_uid,
        "diff_sha256": str(draft.get("diff_sha256") or ""),
        "tables": tables,
        "row_count": row_count,
        "observed_cents_delta": cents_delta,
        "detected_cents_col": detected_cents_col,
    }


def _load_quickstart_approver(state_dir: str | Path) -> tuple[str, str]:
    """Load `(approver_dsn, approver_token)` from a Quickstart state directory cleanly."""
    import json

    agent_dir = Path(state_dir)
    qs_path = agent_dir / "quickstart.json"
    if not qs_path.exists():
        raise ValueError(f"missing {qs_path} (pass --approver-dsn/--approver-token-file or valid --state-dir)")
    qs = json.loads(qs_path.read_text(encoding="utf-8"))
    h_dir = Path(str(qs["human_state_dir"]))
    hc = json.loads((h_dir / "human-conn.json").read_text(encoding="utf-8"))
    appr_dsn = str(hc["approver_dsn"])
    appr_tok = (h_dir / "approver.token").read_text(encoding="utf-8").strip()
    return appr_dsn, appr_tok


def promote_phantom_to_spec(
    *,
    verb: str,
    pool: str = "money_out",
    role_prefix: str = "cage",
    unit: str = "cents",
    window: str = "24h",
    cap: int | None = None,
    override_max: int | None = None,
    count: int = 40,
    auto_max: int | None = None,
    max_single: int | None = None,
    ttl: str = "15m",
    enable_delegation: bool = False,
    subject_arg: str = "subject_id",
    amount_arg: str = "amount_cents",
    description: str | None = None,
    approver_dsn: str | None = None,
    approver_token: str | None = None,
    state_dir: str | Path | None = None,
    draft_uid: str | None = None,
    action_uid: str | None = None,
    out_path: str | Path | None = None,
) -> dict[str, Any]:
    """Compile a Stage 2 (`pgcage phantom`) workflow into a validated Stage 3 `pgcage.toml` policy spec."""
    for label, val in (
        ("verb", verb),
        ("pool", pool),
        ("role_prefix", role_prefix),
        ("subject_arg", subject_arg),
        ("amount_arg", amount_arg),
    ):
        if not isinstance(val, str) or not _IDENT_RE.fullmatch(val):
            raise ValueError(f"{label} must match {_IDENT_RE.pattern!r}, got {val!r}")
    if unit not in ("cents", "count"):
        raise ValueError("unit must be 'cents' or 'count'")
    if count < 1 or count > 100_000:
        raise ValueError("count must be in [1, 100000]")

    provenance: dict[str, Any] | None = None
    eff_dsn = approver_dsn
    eff_tok = approver_token
    if eff_dsn is None and state_dir is not None:
        eff_dsn, eff_tok = _load_quickstart_approver(state_dir)
    if eff_dsn and eff_tok:
        provenance = _inspect_live_draft(
            approver_dsn=eff_dsn,
            approver_token=eff_tok,
            draft_uid=draft_uid,
            action_uid=action_uid,
        )

    observed_cents = int((provenance or {}).get("observed_cents_delta") or 0)
    if unit == "cents":
        eff_cap = cap if cap is not None else max(50_000, observed_cents * 5)
        eff_max_single = max_single if max_single is not None else min(eff_cap, max(10_000, observed_cents * 2))
        eff_auto_max = auto_max if auto_max is not None else min(eff_max_single, max(5_000, observed_cents))
        eff_override_max = override_max if override_max is not None else eff_cap * 2
        if eff_cap < 1 or eff_max_single < 1 or eff_max_single > eff_cap:
            raise ValueError("require 1 <= max_single <= cap")
        if eff_auto_max < 0 or eff_auto_max > eff_max_single:
            raise ValueError("require 0 <= auto_max <= max_single")
        if eff_override_max < eff_cap:
            raise ValueError("override_max must be >= cap")
    else:
        eff_cap = None
        eff_max_single = None
        eff_auto_max = 0
        eff_override_max = None

    tables_comment = ""
    if provenance and provenance.get("tables"):
        tables_comment = f"# Observed Stage 2 tables: {', '.join(provenance['tables'])}\n"
    draft_comment = ""
    if provenance and provenance.get("draft_uid"):
        draft_comment = (
            f"# Promoted from phantom draft_uid={provenance['draft_uid']} "
            f"(rows={provenance['row_count']}, diff_sha256={provenance['diff_sha256'][:16]})\n"
        )

    clean_desc = sanitize_text_line(
        description
        or f"Promoted autonomous custody verb `{verb}` with DB-enforced budget & threshold approval.",
        200,
    ).replace('"', "'")

    lines: list[str] = [
        "# Generated by `pgcage phantom promote` — Stage 2 speculative draft -> Stage 3 autonomous custody",
    ]
    if draft_comment:
        lines.append(draft_comment.rstrip())
    if tables_comment:
        lines.append(tables_comment.rstrip())
    lines.extend([
        "spec = 1",
        "",
        "[cage]",
        f'role_prefix = "{role_prefix}"',
        'tenancy = "single"',
        "allow_global_approver = false",
        "require_on_behalf_of = false",
        "",
    ])
    if enable_delegation:
        lines.extend([
            "[delegation]",
            "enabled = true",
            "max_depth = 3",
            "",
        ])

    lines.extend([
        f"[pools.{pool}]",
        'kind = "outbox"',
        f'unit = "{unit}"',
        f'window = "{window}"',
    ])
    if eff_cap is not None:
        lines.append(f"cap = {eff_cap}")
    lines.append(f"count = {count}")
    if eff_override_max is not None:
        lines.append(f"override_max = {eff_override_max}")
    lines.append("")

    lines.extend([
        f"[verbs.{verb}]",
        'kind = "outbox"',
        f'pool = "{pool}"',
        f'subject_arg = "{subject_arg}"',
    ])
    if unit == "cents":
        lines.append(f'amount_arg = "{amount_arg}"')
    lines.extend([
        f'description = "{clean_desc}"',
        "",
        f"[verbs.{verb}.args.{subject_arg}]",
        'type = "format"',
        'format = "ascii_token"',
        "max_len = 64",
        "",
    ])
    if unit == "cents":
        lines.extend([
            f"[verbs.{verb}.args.{amount_arg}]",
            'type = "int"',
            "min = 1",
            f"max = {eff_max_single}",
            "",
        ])
    lines.extend([
        f"[verbs.{verb}.args.reason]",
        'type = "text"',
        "max_len = 200",
        'default = ""',
        "",
        f"[verbs.{verb}.approval]",
    ])
    if unit == "cents" and eff_auto_max > 0:
        lines.extend([
            'mode = "threshold"',
            f"auto_max = {eff_auto_max}",
            f"max_single = {eff_max_single}",
            f'ttl = "{ttl}"',
        ])
    else:
        lines.extend([
            'mode = "human"',
            f'ttl = "{ttl}"',
        ])
    lines.extend([
        "",
        f"[verbs.{verb}.worker]",
        "max_attempts = 3",
        "",
    ])

    toml_text = "\n".join(lines)
    # Fail closed: validate generated TOML through the real spec parser before writing or returning!
    parsed = parse_spec_dict(tomllib.loads(toml_text))
    assert verb in parsed.verbs

    written_path: str | None = None
    if out_path is not None:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}")
        tmp.write_text(toml_text, encoding="utf-8")
        os.replace(tmp, dest)
        written_path = str(dest)

    return {
        "ok": True,
        "verb": verb,
        "pool": pool,
        "role_prefix": role_prefix,
        "unit": unit,
        "cap": eff_cap,
        "override_max": eff_override_max,
        "auto_max": eff_auto_max,
        "max_single": eff_max_single,
        "delegation_enabled": bool(enable_delegation),
        "provenance": provenance,
        "out_path": written_path,
        "toml": toml_text,
    }

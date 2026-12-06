"""Hierarchical attenuated delegation trees (`delegate_v1`) — client helper, WAL oracle, and mutants.

Opt-in via `[delegation] enabled = true` in `pgcage.toml`. Design (Stage 2 synthesis, Spike 2):

* **Zero custom SQL crypto, zero new token format.** A delegated child token is an ordinary 256-bit
  ``pgc1_`` bearer secret generated *locally by the client*. Only ``sha256(child)`` is sent to
  `pgcage_api.delegate_v1`, so Postgres never sees the child plaintext — not in bind parameters,
  not in return values, not in server logs, not in `pg_dump`.
* **Online attenuation, offline nothing.** Postgres is both minter and verifier, so every caveat
  (`scopes`, `ttl_seconds`, `amount_max`, `subject_key`, `args_sha256`, `max_uses`, `pool_caps`,
  `force_human`, `delegable`, `max_depth`, `label`, `actor`) is a typed column checked monotonically
  at delegation time and re-checked across the whole (bounded, depth <= 8) ancestor chain under the
  tenant fence at every `submit_v1`.
* **Subtree budget conservation.** Siblings may be oversubscribed; every ancestor's `pool_caps`
  slice is enforced over its entire descendant subtree, so no interleaving can exceed any slice.
* **Guillotine revocation.** Revoking any grant revokes its whole subtree by `grant_sha256` (no
  child token needed) and cancels every clean pending action in the same transaction.

This module provides:

* :func:`canonical_args_json` / :func:`args_sha256_hex` — byte-exact Python mirror of the compiled
  canonical args (``jsonb_build_object(...)::text``) used for exact-intent pinning.
* :func:`delegate` — generate a child token locally, call `delegate_v1`, return token + bounds.
* :class:`DelegationOracle` — WAL `test_decoding` commit-order oracle extending
  :class:`pgcage.verifier.CommitOrderOracle` with delegation-tree invariants (checked at EVERY commit).
* :data:`DELEGATION_MUTANTS` — surgical SQL mutants used to prove the oracle has teeth.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime
from decimal import Decimal
from typing import Any

import psycopg
from psycopg.rows import tuple_row

from .spec import FORMAT_REGEXES, MAX_SAFE_INT, MIN_SAFE_INT, CageSpec, SpecError, VerbSpec
from .tokens import new_token, token_sha256
from .wal_oracle import CommitOrderOracle, _parse_td_tuple, _parse_ts, _split_update_payload

CAVEAT_KEYS = frozenset({
    "scopes", "ttl_seconds", "amount_max", "subject_key", "subject", "verb", "args_sha256",
    "max_uses", "pool_caps", "force_human", "delegable", "max_depth", "label",
})


# ---------------------------------------------------------------------------
# 1. Canonical args (byte-exact mirror of PostgreSQL `jsonb::text` output)
# ---------------------------------------------------------------------------

def _pg_json_string(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20:
            out.append(f"\\u{o:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _pg_jsonb_value(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return _pg_json_string(v)
    raise SpecError(f"unsupported canonical arg value {v!r}")


def _pg_jsonb_number(v: float | Decimal) -> str:
    """PostgreSQL `numeric` output of a JSON number: plain decimal notation, never an exponent."""
    if isinstance(v, float) and not math.isfinite(v):
        raise SpecError("BAD_ARGS:shape")
    d = Decimal(repr(v)) if isinstance(v, float) else v
    if not d.is_finite():
        raise SpecError("BAD_ARGS:shape")
    text = format(d, "f")
    return text[1:] if d == 0 and text.startswith("-") else text  # numeric has no negative zero


def pg_jsonb_text(value: Any) -> str:
    """Byte-exact mirror of PostgreSQL `jsonb::text` for an arbitrary parsed JSON value.

    Objects order keys by UTF-8 byte length, then bytewise, and render with `", "` / `": "` separators; strings
    escape only `"`, `\\` and C0 controls. Used for the `_args_shape` 8192-octet bound (measured on the RAW args
    exactly as the server measures `p_args::text`) and for render-only conformance vectors.
    """
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: (len(str(k).encode("utf-8")), str(k).encode("utf-8")))
        return "{" + ", ".join(f"{_pg_json_string(str(k))}: {pg_jsonb_text(value[k])}" for k in keys) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(pg_jsonb_text(x) for x in value) + "]"
    if isinstance(value, (float, Decimal)) and not isinstance(value, bool):
        return _pg_jsonb_number(value)
    return _pg_jsonb_value(value)


# W4 (Sol A7 / Neon A-08): exactly what the compiled `pgcage._arg_text` / `pgcage._arg_id` refuse: C0 controls other
# than TAB/LF/CR, DEL + C1 controls, ALM, zero-width / bidi / word-joiner / BOM format characters, and Unicode tag
# characters. Lone surrogates can never be sent as UTF-8 at all, so they are refused here too.
_FORBIDDEN_TEXT_RE = re.compile(
    "[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f-\\x9f\\u061c\\u200b-\\u200f\\u202a-\\u202e\\u2060\\u2066-\\u2069\\ufeff"
    "\\ud800-\\udfff\\U000e0000-\\U000e007f]"
)
# PostgreSQL `uuid_in` grammar: optional braces around 32 hex digits, an optional '-' after any group of four.
_PG_UUID_RE = re.compile(r"\{?([0-9A-Fa-f]{4}(?:-?[0-9A-Fa-f]{4}){7})\}?")
_ARGS_SHAPE_MAX_OCTETS = 8192


def _pg_uuid(raw: str, name: str) -> str:
    m = _PG_UUID_RE.fullmatch(raw)
    if m is None or raw.startswith("{") != raw.endswith("}"):
        raise SpecError(f"BAD_ARGS:{name}")
    h = m.group(1).replace("-", "").lower()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def _decode_arg(vs: VerbSpec, name: str, raw: Any) -> Any:
    """Mirror of the compiled `_arg_<type>` decoders: same accept set, same `BAD_ARGS:<name>` refusals."""
    a = vs.args[name]
    if a.type == "int":
        if (not isinstance(raw, int) or isinstance(raw, bool) or not (MIN_SAFE_INT <= raw <= MAX_SAFE_INT)
                or (a.min_val is not None and raw < a.min_val) or (a.max_val is not None and raw > a.max_val)):
            raise SpecError(f"BAD_ARGS:{name}")
        return raw
    if a.type == "bool":
        if not isinstance(raw, bool):
            raise SpecError(f"BAD_ARGS:{name}")
        return raw
    if not isinstance(raw, str):
        raise SpecError(f"BAD_ARGS:{name}")
    if a.type == "uuid":
        return _pg_uuid(raw, name)
    if a.type == "enum":
        if raw not in a.values:
            raise SpecError(f"BAD_ARGS:{name}")
        return raw
    if a.type == "format":
        rx = FORMAT_REGEXES.get(a.fmt or "")
        if raw == "" or (a.max_len is not None and len(raw) > a.max_len) or rx is None or not rx.fullmatch(raw):
            raise SpecError(f"BAD_ARGS:{name}")
        return raw
    # text
    if (a.max_len is not None and len(raw) > a.max_len) or _FORBIDDEN_TEXT_RE.search(raw):
        raise SpecError(f"BAD_ARGS:{name}")
    return raw


def canonical_args_json(spec: CageSpec, verb: str, args: dict[str, Any]) -> str:
    """Return the exact text PostgreSQL produces for the compiled canonical args of `verb`.

    Mirrors `_v_<verb>` step for step (W4: 100% `conformance/vectors.json` parity): `_args_shape` (object, raw
    `jsonb::text` <= 8192 octets, unknown keys, required keys present and non-null), then every declared arg in
    sorted name order (defaults applied), rendered by `jsonb::text` (keys ordered by byte length, then bytewise).
    """
    vs = spec.verbs.get(verb)
    if vs is None:
        raise SpecError(f"unknown verb {verb!r}")
    if not isinstance(args, dict) or len(pg_jsonb_text(args).encode("utf-8")) > _ARGS_SHAPE_MAX_OCTETS:
        raise SpecError("BAD_ARGS:shape")
    if set(args) - set(vs.args):
        raise SpecError("BAD_ARGS:unknown_key")
    for name, a in vs.args.items():
        if not a.has_default and args.get(name) is None:
            raise SpecError("BAD_ARGS:missing_required")
    vals: dict[str, Any] = {}
    for name, a in sorted(vs.args.items()):
        # Strict presence (W2): `_v_<verb>` decodes ANY present key (`v_in_args ? name`), so an explicit JSON
        # null of an OPTIONAL arg is a BAD_ARGS error there, never "use the default"; mirror that exactly.
        vals[name] = _decode_arg(vs, name, args[name]) if name in args else a.default
    keys = sorted(vals, key=lambda k: (len(k.encode("utf-8")), k.encode("utf-8")))
    return "{" + ", ".join(f"{_pg_json_string(k)}: {_pg_jsonb_value(vals[k])}" for k in keys) + "}"


def args_sha256_hex(spec: CageSpec, verb: str, args: dict[str, Any]) -> str:
    """64-hex `args_sha256` caveat value pinning a child key to ONE exact action intent."""
    return hashlib.sha256(canonical_args_json(spec, verb, args).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# 2. Client helper
# ---------------------------------------------------------------------------

def delegate(
    conn: Any,
    parent_token: str,
    caveats: dict[str, Any] | None = None,
    *,
    spec: CageSpec | None = None,
    pin_args: tuple[str, dict[str, Any]] | None = None,
    pin_subject: dict[str, Any] | str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Mint an attenuated child of `parent_token` via `pgcage_api.delegate_v1`.

    The 256-bit child token is generated HERE; only its sha256 crosses the wire. Returns
    `(child_token, server_reply)`; the reply carries `grant_sha256` + `effective_bounds`, never a secret.
    """
    # The parent bearer secret is a bind parameter: a client-side-binding cursor would interpolate it into the
    # statement text (server logs, pg_stat_statements, pg_stat_activity). Refuse it outright (W2).
    if isinstance(conn, psycopg.ClientCursor) or (
        isinstance(getattr(conn, "cursor_factory", None), type) and issubclass(conn.cursor_factory, psycopg.ClientCursor)
    ):
        raise SpecError("delegate() refuses client-side parameter binding (psycopg.ClientCursor) for bearer secrets")
    cav = dict(caveats or {})
    unknown = set(cav) - CAVEAT_KEYS
    if unknown:
        raise SpecError(f"unknown caveat keys: {sorted(unknown)}")
    if pin_subject is not None and ({"subject", "subject_key"} & set(cav)):
        raise SpecError("pin_subject conflicts with an explicit subject/subject_key caveat")
    pin_verb: str | None = None
    if pin_args is not None:
        if spec is None:
            raise SpecError("pin_args requires the CageSpec (canonical args are spec-derived)")
        pin_verb, args = pin_args
        cav["args_sha256"] = args_sha256_hex(spec, pin_verb, args)
        cav.setdefault("scopes", [f"verb:{pin_verb}"])
        # W4 (Sol A9): the digest carries no verb identifier, so the child's ONE effective verb scope must be the very
        # verb the digest was computed for (an explicit scope list naming another table-less verb with identical
        # canonical args would otherwise mint a working pin for that other verb).
        aliases = {"refund:request": "request_refund", "order:hold": "hold_order"} if spec.compat_v04 else {}
        scopes = cav.get("scopes")
        verb_scopes = [
            aliases.get(sc, sc[5:]) for sc in (scopes if isinstance(scopes, list) else [])
            if isinstance(sc, str) and (sc.startswith("verb:") or sc in aliases)
        ]
        if verb_scopes != [pin_verb]:
            raise SpecError(f"pin_args verb {pin_verb!r} must be the child's single effective verb scope (got {verb_scopes!r})")
        if "verb" in cav and cav["verb"] != pin_verb:
            raise SpecError("pin_args verb conflicts with the explicit 'verb' caveat")
    if pin_subject is not None:
        if isinstance(pin_subject, str):
            cav["subject_key"] = pin_subject
        elif isinstance(pin_subject, dict):
            # A raw subject object is framed server-side per verb: it needs exactly one verb (from pin_args,
            # an explicit `verb` caveat, or the child's single `verb:` scope).
            verb = pin_verb or cav.get("verb")
            if verb is None:
                verb_scopes = [sc[5:] for sc in cav.get("scopes", []) if isinstance(sc, str) and sc.startswith("verb:")]
                if len(verb_scopes) != 1:
                    raise SpecError("pin_subject as an object needs one verb: pass pin_args, caveats['verb'], "
                                    "or exactly one 'verb:<name>' scope")
                verb = verb_scopes[0]
            cav["subject"] = pin_subject
            cav["verb"] = verb
        else:
            raise SpecError("pin_subject must be a canonical subject_key string or a subject object")
    child = new_token()
    row = conn.cursor(row_factory=tuple_row).execute(  # whatever row factory the caller's connection has
        "SELECT pgcage_api.delegate_v1(%s::pg_catalog.text, %s::pg_catalog.bytea, %s::pg_catalog.jsonb)",
        (parent_token, token_sha256(child), json.dumps(cav, sort_keys=True)),
    ).fetchone()
    return child, row[0]


# ---------------------------------------------------------------------------
# 3. WAL commit-order oracle for delegation trees
# ---------------------------------------------------------------------------

class DelegationOracle(CommitOrderOracle):
    """`CommitOrderOracle` + delegation-tree invariants, evaluated at EVERY committed WAL transaction.

    INV_D1_SUBTREE_CAP_BREACH         any ancestor's pool_caps exceeded by its whole subtree (leaf/intermediate/root)
    INV_D2_SUBTREE_REVOKE_INCOMPLETE  a revoked ancestor has an unrevoked descendant after a commit
    INV_D2_REVOKE_STRAGGLER           a revoked subtree keeps a clean pending action after the revoking commit
    INV_D2_ADMIT_UNDER_REVOKED        an action admitted under a revoked ancestor
    INV_D3_ARGS_PIN_BREACH            admitted action args_sha256 != some ancestor's pinned_args_sha256
    INV_D3_SUBJECT_PIN_BREACH         admitted action (binding, subject_key) != some ancestor's (pinned_binding, pinned_subject_key)
    INV_D4_USES_BREACH                admitted rows in a subtree exceed the ancestor's max_uses
    INV_D5_AMOUNT_OVERRIDE_BREACH     admitted amount > some ancestor's max_single_override
    INV_D6_FORCE_HUMAN_BREACH         action under force_human admitted without AWAITING_APPROVAL
    INV_D7_ATTENUATION_BREACH         a delegated grant widened any bound of its ancestors
    INV_D8_LINEAGE_FOUR_EYES          an ancestor actor / on_behalf_of approved a descendant's action
    INV_D9_LINEAGE_MALFORMED          grant_lineage closure is not exactly parent's lineage + self (or mutated)
    """

    def __init__(self, spec: CageSpec) -> None:
        super().__init__(spec)
        self.lineage: dict[str, dict[str, int]] = {}
        self.subtree: dict[str, set[str]] = {}
        self.revoke_commits: list[dict[str, Any]] = []
        self.delegation_violation_count = 0

    # -- helpers ------------------------------------------------------------------------------
    def _anc(self, gk: str) -> dict[str, int]:
        return self.lineage.get(gk, {})

    def _subtree_actions(self, ak: str) -> list[dict[str, Any]]:
        sub = self.subtree.get(ak, {ak})
        return [a for a in self.actions.values() if str(a["grant_sha256"]) in sub]

    def _dv(self, inv: str, lsn: str, xid: str, msg: str, detail: dict[str, Any] | None = None) -> None:
        self.delegation_violation_count += 1
        self._record_violation(inv, lsn, xid, msg, detail)

    @staticmethod
    def _ts(v: Any) -> datetime | None:
        return _parse_ts(v) if isinstance(v, str) else None

    @staticmethod
    def _action_pin_binding(a: dict[str, Any]) -> str | None:
        """The pin domain an admitted action belongs to: its bound table, or `verb:<name>` for a table-less verb."""
        binding = a.get("binding")
        return str(binding) if binding is not None else f"verb:{a.get('verb')}"

    # -- commit application -------------------------------------------------------------------
    def _apply_commit(self, commit_lsn: str, xid: str, ops: list[tuple[str, str, str, str]]) -> None:
        lineage_ops = [o for o in ops if o[1] == "pgcage.grant_lineage"]
        other_ops = [o for o in ops if o[1] != "pgcage.grant_lineage"]
        pre_revoked = {k for k, g in self.grants.items() if g.get("revoked_at") is not None}
        inserted_grants: list[str] = []
        touched_action_ids: set[int] = set()
        inserted_action_ids: list[int] = []
        canceled_ids: list[int] = []
        lineage_bad: list[str] = []
        for _lsn, rel, op, rest in other_ops:
            if rel == "pgcage.grants" and op == "INSERT":
                inserted_grants.append(str(_parse_td_tuple(rest)["token_sha256"]))
            elif rel == "pgcage.actions" and op in ("INSERT", "UPDATE"):
                row = _parse_td_tuple(rest) if op == "INSERT" else _split_update_payload(rest)[1]
                aid = int(row["id"])
                touched_action_ids.add(aid)
                if op == "INSERT":
                    inserted_action_ids.append(aid)
                elif str(row.get("status")) == "FAILED" and row.get("error_message") == "GRANT_REVOKED":
                    canceled_ids.append(aid)
        for _lsn, _rel, op, rest in lineage_ops:
            if op != "INSERT":
                lineage_bad.append(f"grant_lineage suffered {op}")
                continue
            row = _parse_td_tuple(rest)
            d, a, off = str(row["descendant_sha256"]), str(row["ancestor_sha256"]), int(row["depth_offset"])
            self.lineage.setdefault(d, {})[a] = off
            self.subtree.setdefault(a, set()).add(d)

        start_v = len(self.violations)
        super()._apply_commit(commit_lsn, xid, other_ops)
        cidx = self.commit_idx
        # W6 (Fable A-2): `_revoke_subtree` records a target it could not lock as an append-only tombstone (full hex
        # digest), which revokes that grant and (W7 Neon DA-03) its whole subtree exactly like `revoked_at`.
        for _lsn, rel, op, rest in other_ops:
            row = _parse_td_tuple(rest) if (rel, op) == ("pgcage.admin_events", "INSERT") else {}
            tk = f"\\x{row.get('target')}"
            if row.get("op") != "grant_revoked_tombstone" or tk not in self.grants:
                continue
            for dk in self.subtree.get(tk, {tk}) | {tk}:
                if dk in self.grants and self.grants[dk].get("revoked_at") is None:
                    self.grants[dk] = {**self.grants[dk], "revoked_at": "tombstone"}
                    self.grant_revoked_commit.setdefault(dk, cidx)
        for msg in lineage_bad:
            self._dv("INV_D9_LINEAGE_MALFORMED", commit_lsn, xid, msg)
        dmax = self.spec.delegation.max_depth if self.spec.delegation else 8
        dkids = self.spec.delegation.max_children_per_grant if self.spec.delegation else 64

        # D7 / D9: attenuation + closure shape of every newly inserted grant
        for tk in inserted_grants:
            g = self.grants.get(tk) or {}
            parent = g.get("parent_grant_sha256")
            if parent is None:
                if g.get("root_grant_sha256") is not None and self._anc(tk) != {tk: 0}:
                    self._dv("INV_D9_LINEAGE_MALFORMED", commit_lsn, xid, f"root {tk[:18]} lineage {self._anc(tk)} != self",
                             {"grant_prefix": tk[:18]})
                continue
            parent = str(parent)
            p = self.grants.get(parent) or {}
            want = {tk: 0} | {a: o + 1 for a, o in self._anc(parent).items()}
            if self._anc(tk) != want:
                self._dv("INV_D9_LINEAGE_MALFORMED", commit_lsn, xid, f"child {tk[:18]} lineage is not parent lineage + self",
                         {"grant_prefix": tk[:18]})
            bad: list[str] = []
            if not p.get("delegable"):
                bad.append("parent_not_delegable")
            pdepth, cdepth = int(p.get("delegation_depth") or 0), int(g.get("delegation_depth") or 0)
            if cdepth != pdepth + 1 or cdepth > dmax or cdepth > int(p.get("max_delegation_depth") or 0):
                bad.append("depth")
            if str(g.get("tenant_id")) != str(p.get("tenant_id")) or g.get("root_grant_sha256") != p.get("root_grant_sha256"):
                bad.append("tenant_or_root")
            if not set(g.get("scopes") or []) <= set(p.get("scopes") or []):
                bad.append("scopes")
            ce, pe = self._ts(g.get("expires_at")), self._ts(p.get("expires_at"))
            if ce is None or pe is None or ce > pe:
                bad.append("expires_at")
            if sum(1 for x in self.grants.values() if x.get("parent_grant_sha256") == parent) > dkids:
                bad.append("max_children")
            for ak in self._anc(parent):
                ag = self.grants.get(ak) or {}
                if (ag.get("max_single_override") is not None and g.get("max_single_override") is not None
                        and int(g["max_single_override"]) > int(ag["max_single_override"])):
                    bad.append("amount_max")
                if ag.get("max_uses") is not None and g.get("max_uses") is not None and int(g["max_uses"]) > int(ag["max_uses"]):
                    bad.append("max_uses")
                apc, cpc = ag.get("pool_caps"), g.get("pool_caps")
                if isinstance(apc, dict) and isinstance(cpc, dict):
                    for pk, pv in cpc.items():
                        if pk in apc and int(pv) > int(apc[pk]):
                            bad.append(f"pool_caps:{pk}")
                if ag.get("force_human") and not g.get("force_human"):
                    bad.append("force_human")
                if ag.get("pinned_args_sha256") is not None and g.get("pinned_args_sha256") != ag.get("pinned_args_sha256"):
                    bad.append("args_pin")
                if ag.get("pinned_subject_key") is not None and g.get("pinned_subject_key") != ag.get("pinned_subject_key"):
                    bad.append("subject_pin")
                # W4 (Sol A17): a pin is (binding, framed key); re-pinning the same key to another binding widens it.
                if ag.get("pinned_subject_key") is not None and g.get("pinned_binding") != ag.get("pinned_binding"):
                    bad.append("subject_pin_binding")
            if bad:
                self._dv("INV_D7_ATTENUATION_BREACH", commit_lsn, xid,
                         f"delegated grant {tk[:18]} widened {sorted(set(bad))}", {"grant_prefix": tk[:18], "bad": sorted(set(bad))})

        # D2 / D3 / D5 / D6: admission under the full ancestor chain
        for aid in inserted_action_ids:
            a = self.actions.get(aid) or {}
            gk = str(a.get("grant_sha256"))
            for ak in self._anc(gk):
                ag = self.grants.get(ak) or {}
                rc = self.grant_revoked_commit.get(ak)
                if ak != gk and rc is not None and rc <= cidx:
                    self._dv("INV_D2_ADMIT_UNDER_REVOKED", commit_lsn, xid,
                             f"action {aid} admitted under ancestor {ak[:18]} revoked at commit {rc}", {"action_id": aid})
                if ag.get("pinned_args_sha256") is not None and a.get("args_sha256") != ag["pinned_args_sha256"]:
                    self._dv("INV_D3_ARGS_PIN_BREACH", commit_lsn, xid,
                             f"action {aid} args_sha256 != ancestor {ak[:18]} pinned_args_sha256",
                             {"action_id": aid, "amount": a.get("amount"), "ancestor_prefix": ak[:18]})
                if ag.get("pinned_subject_key") is not None and (
                        a.get("subject_key") != ag["pinned_subject_key"]
                        or ag.get("pinned_binding") != self._action_pin_binding(a)):
                    self._dv("INV_D3_SUBJECT_PIN_BREACH", commit_lsn, xid,
                             f"action {aid} (binding, subject_key) != ancestor {ak[:18]} (pinned_binding, pinned_subject_key)",
                             {"action_id": aid})
                if ag.get("max_single_override") is not None and int(a.get("amount") or 0) > int(ag["max_single_override"]):
                    self._dv("INV_D5_AMOUNT_OVERRIDE_BREACH", commit_lsn, xid,
                             f"action {aid} amount {a.get('amount')} > ancestor override {ag['max_single_override']}",
                             {"action_id": aid})
                vs = self.spec.verbs.get(str(a.get("verb")))
                if ag.get("force_human") and vs is not None and vs.kind == "outbox" and a.get("status") != "AWAITING_APPROVAL":
                    self._dv("INV_D6_FORCE_HUMAN_BREACH", commit_lsn, xid,
                             f"action {aid} admitted as {a.get('status')} under force_human ancestor {ak[:18]}", {"action_id": aid})

        # D8: lineage four-eyes on every touched action carrying approved_by
        for aid in touched_action_ids:
            a = self.actions.get(aid) or {}
            appr = a.get("approved_by")
            if appr is None:
                continue
            an = str(appr).strip().lower()
            for ak in self._anc(str(a.get("grant_sha256"))):
                ag = self.grants.get(ak) or {}
                if str(ag.get("actor") or "").strip().lower() == an or (
                        ag.get("on_behalf_of") is not None and str(ag["on_behalf_of"]).strip().lower() == an):
                    self._dv("INV_D8_LINEAGE_FOUR_EYES", commit_lsn, xid,
                             f"action {aid} approved by ancestor identity {appr!r}", {"action_id": aid})

        # Ancestors whose subtree changed this commit
        touched_anc: set[str] = set()
        for aid in touched_action_ids:
            gk = str((self.actions.get(aid) or {}).get("grant_sha256"))
            touched_anc |= set(self._anc(gk)) | {gk}
        commit_ts = self._commit_ts([self.actions[i] for i in inserted_action_ids if i in self.actions])

        # D4: max_uses over the whole subtree (every admitted row, any status)
        for ak in sorted(touched_anc):
            ag = self.grants.get(ak) or {}
            if ag.get("max_uses") is not None:
                n = len(self._subtree_actions(ak))
                if n > int(ag["max_uses"]):
                    self._dv("INV_D4_USES_BREACH", commit_lsn, xid, f"grant {ak[:18]} subtree uses {n} > max_uses {ag['max_uses']}",
                             {"grant_prefix": ak[:18], "uses": n, "max_uses": int(ag["max_uses"])})

        # D1: subtree pool_caps conservation at EVERY ancestor level
        for ak in sorted(touched_anc):
            ag = self.grants.get(ak) or {}
            pcaps = ag.get("pool_caps")
            if not isinstance(pcaps, dict):
                continue
            sub_acts = self._subtree_actions(ak)
            for pool_name, cap in pcaps.items():
                if cap is None:
                    continue
                pspec = self.spec.pools.get(pool_name)
                is_count = pspec is not None and pspec.unit == "count"
                used = sum(
                    (1 if is_count else int(a["amount"]))
                    for a in sub_acts
                    if str(a["pool"]) == pool_name
                    and (self._is_active_reserving(a, commit_ts) or str(a["status"]) == "EXECUTED")
                )
                if used > int(cap):
                    depth = int(ag.get("delegation_depth") or 0)
                    level = "root" if depth == 0 else ("leaf" if not self.subtree.get(ak, {ak}) - {ak} else "intermediate")
                    self._dv("INV_D1_SUBTREE_CAP_BREACH", commit_lsn, xid,
                             f"{level} grant {ak[:18]} pool={pool_name} subtree={used} > slice={cap}",
                             {"grant_prefix": ak[:18], "level": level, "pool": pool_name, "used": used, "cap": int(cap)})

        # D2: revocation closure + stragglers
        now_revoked = {k for k, g in self.grants.items() if g.get("revoked_at") is not None}
        newly = now_revoked - pre_revoked
        if newly or lineage_ops:
            for d, ancs in self.lineage.items():
                if d in now_revoked:
                    continue
                dead = [a for a in ancs if a != d and a in now_revoked]
                if dead:
                    self._dv("INV_D2_SUBTREE_REVOKE_INCOMPLETE", commit_lsn, xid,
                             f"grant {d[:18]} unrevoked under revoked ancestor {dead[0][:18]}",
                             {"grant_prefix": d[:18], "revoked_ancestor_prefix": dead[0][:18]})
        if newly:
            stragglers = sorted({int(a["id"]) for rk in newly for a in self._subtree_actions(rk) if self._clean_pending(a)})
            if stragglers:
                # W8 (Sol A-6): a revoked root the harness marked contended counts for its whole revoked subtree.
                roots = {rk for rk in newly if not set(self._anc(rk)) & (newly - {rk})}
                self._flag_stragglers(roots, stragglers, self._dv, "INV_D2_REVOKE_STRAGGLER", commit_lsn, xid,
                                      f"revoked subtree left clean pending actions {stragglers}",
                                      {"straggler_action_ids": stragglers})
            self.revoke_commits.append({
                "commit_idx": cidx, "lsn": commit_lsn, "xid": xid,
                "revoked_grant_prefixes": sorted(k[:18] for k in newly),
                "revoked_count": len(newly), "canceled_action_ids": sorted(canceled_ids),
            })

        new_vs = [v.to_dict() for v in self.violations[start_v:]]
        if self.commit_history and self.commit_history[-1]["commit_idx"] == cidx:
            self.commit_history[-1]["violations"] = new_vs
            if lineage_ops:
                self.commit_history[-1]["tables"] = sorted(set(self.commit_history[-1]["tables"]) | {"pgcage.grant_lineage"})


# ---------------------------------------------------------------------------
# 4. Surgical SQL mutants (credibility: the oracle must KILL each one)
# ---------------------------------------------------------------------------

def _mutate_once(sql: str, old: str, new: str, mid: str) -> str:
    if sql.count(old) != 1:
        raise RuntimeError(f"mutant {mid} anchor matched {sql.count(old)} times (expected 1)")
    return sql.replace(old, new, 1)


def mut_d1_drop_subtree_cap(sql: str) -> str:
    return _mutate_once(
        sql, "              IF v_sub_used + v_incr > v_cap THEN\n",
        "              IF false THEN -- MUTANT D1: dropped ancestor subtree pool_caps check\n", "D1")


def mut_d2_skip_subtree_cascade(sql: str) -> str:
    # W6/W7: the guillotine derives the subtree under and past the tenant fence (the fallback): blind both.
    for old, new in (("JOIN ONLY pgcage.grants c ON c.parent_grant_sha256 = s.sha\n",
                      "JOIN ONLY pgcage.grants c ON false -- MUTANT D2: skipped subtree revoke cascade\n"),
                     ("FROM ONLY pgcage.grant_lineage l WHERE l.ancestor_sha256 = p_target\n",
                      "FROM ONLY pgcage.grant_lineage l WHERE false\n")):
        if sql.count(old) != 2:
            raise RuntimeError(f"mutant D2 anchor matched {sql.count(old)} times (expected 2)")
        sql = sql.replace(old, new)
    return sql


def mut_d3_drop_args_pin(sql: str) -> str:
    return _mutate_once(
        sql, "IF v_anc.pinned_args_sha256 IS NOT NULL AND v_anc.pinned_args_sha256 <> p_args_sha256 THEN",
        "IF false THEN -- MUTANT D3: dropped pinned_args_sha256 check", "D3")


DELEGATION_MUTANTS: tuple[tuple[str, str, str, Any], ...] = (
    ("D1", "drop ancestor subtree pool_caps check", "INV_D1_SUBTREE_CAP_BREACH", mut_d1_drop_subtree_cap),
    ("D2", "skip subtree revoke cascade", "INV_D2_SUBTREE_REVOKE_INCOMPLETE", mut_d2_skip_subtree_cascade),
    ("D3", "drop pinned_args_sha256 check", "INV_D3_ARGS_PIN_BREACH", mut_d3_drop_args_pin),
)

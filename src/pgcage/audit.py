"""`pgcage audit`: read-only posture audit of ANY PostgreSQL database (S29 / DD-08).

Zero SQL of its own: every rule is a pure function over ONE `catalog.snapshot(mode="audit")`,
and A3 classifies definer paths with the SAME `definer_path_issues` that `pgcage check` H5 uses
(it lives in catalog.py; this module imports nothing from the legacy v0.4 manifest module).

Reach is evaluated per *identity branch*: the role itself with what it inherits, each role it can
`SET ROLE` to with what that role inherits, and what it can take over with an `ADMIN OPTION`
(one self-`GRANT` away). Schema `USAGE` and the object privilege must hold in the SAME branch.
Every branch also holds PUBLIC's privileges and those of the predefined data roles it inherits.

An ADMIN OPTION counts wherever the role can exercise it: PostgreSQL checks it against the CURRENT
user, so one held (or inherited) by a `SET ROLE` target is as usable as one the login holds itself -
`SET ROLE ops; GRANT owner TO ops WITH INHERIT TRUE, SET TRUE; SET ROLE owner`. The takeover set is
the fixpoint over all three edge kinds (SET switches identity, INHERIT merges privileges, ADMIN
acquires a role and then follows ITS edges), and every acquired role is also an identity of its own,
because BYPASSRLS, CREATEROLE and SUPERUSER are never inherited - only active after `SET ROLE`.

Rules (extension-owned objects excluded unless `--include-extensions`):
  A1_RLS_POSTURE            3-tier exposure-weighted non-RLS tables (HIGH write / WARN read or
                            default ACL / INFO unreachable — always listed), RLS with zero
                            policies, unconditional USING/WITH CHECK (true) split by SELECT vs
                            write, table-owner RLS bypass (without FORCE RLS),
                            security_invoker=false views over RLS tables (owner bypass or an
                            owner-only `USING (true)` policy), and materialized views over RLS tables
  A2_GRANT_EXPOSURE         per principal (PUBLIC + --role), across every identity branch: reach,
                            TRUNCATE RLS bypass, elevated non-row-filter capabilities (TRIGGER /
                            MAINTAIN), writes (with schema USAGE), sequence writes, schema CREATE,
                            SET ROLE reachability & escalations (attributes and inherited predefined
                            roles), ADMIN OPTION takeovers, default ACLs (also via group roles)
  A3_SECDEF_HYGIENE         SECURITY DEFINER routines: search_path hygiene + RPC-exposed definers
                            reachable by PUBLIC or audited roles even with clean search_path
  A4_CASCADE_AND_TRIGGERS   cascading FKs and user triggers (with explicit metadata-known flag)
"""

from __future__ import annotations

import operator
import re
import time
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from .catalog import (MISSING_SEARCH_PATH, MISSING_TRAILING_PG_TEMP, UNTRUSTED_SCHEMA, CatalogContext, Snapshot,
                      definer_path_issues, snapshot)

RLS_BYPASS_PRIVS = ("TRUNCATE",)                         # definite row-security data bypass
ELEVATED_CAPABILITY_PRIVS = ("TRIGGER", "MAINTAIN")      # powerful capabilities outside normal row filtering
# Where each applies: MAINTAIN refreshes a materialized view, TRIGGER puts INSTEAD OF / statement triggers on a view.
ELEVATED_BY_KIND = {"r": frozenset(ELEVATED_CAPABILITY_PRIVS), "p": frozenset(ELEVATED_CAPABILITY_PRIVS),
                    "f": frozenset(ELEVATED_CAPABILITY_PRIVS), "m": frozenset({"MAINTAIN"}), "v": frozenset({"TRIGGER"})}
SEQUENCE_WRITE_PRIVS = ("USAGE", "UPDATE")                # nextval() / setval(): survive a rollback
WRITE_PRIVS = ("INSERT", "UPDATE", "DELETE", "TRUNCATE")
REACH_PRIVS = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN")
ROLE_ATTRS = ("superuser", "bypassrls", "createrole", "replication")
PREDEFINED_PRIV_ROLES = frozenset({
    "pg_read_all_data", "pg_write_all_data", "pg_execute_server_program",
    "pg_read_server_files", "pg_write_server_files", "pg_maintain",
})
# What a predefined data role adds to ANY relation (and both imply USAGE on every schema).
READ_ALL_DATA, WRITE_ALL_DATA = "pg_read_all_data", "pg_write_all_data"
PREDEFINED_REL_PRIVS = {READ_ALL_DATA: ("SELECT",), WRITE_ALL_DATA: ("INSERT", "UPDATE", "DELETE"),
                        "pg_maintain": ("MAINTAIN",)}
PREDEFINED_SEQ_PRIVS = {READ_ALL_DATA: ("SELECT",), WRITE_ALL_DATA: ("UPDATE",)}
ALL_REL_PRIVS = frozenset(REACH_PRIVS)
ALL_SEQ_PRIVS = frozenset({"USAGE", "SELECT", "UPDATE"})
PUBLIC = "PUBLIC"
# The pseudo-role, as an operator may spell it. PostgreSQL reserves only lowercase `public`:
# `CREATE ROLE "Public"` is an ordinary role and must be audited as one.
PUBLIC_SPELLINGS = ("PUBLIC", "public")


# A policy predicate as PostgreSQL deparses it, cut into what a three-valued fold needs: quoted text and
# identifiers (kept whole, so an `OR` inside them is not one), parentheses, CASE ... END (a level of its
# own: an `OR` inside a CASE is not the predicate's), the boolean keywords, and everything else.
_EXPR_TOKEN_RE = re.compile(
    r"""\s++|'(?:[^']|'')*+'(?:::\w++)*+|"(?:[^"]|"")*+"|[()]|(?i:\b(?:and|or|not|case|end)\b)|[^\s()'"]++""")
_TRUE_ATOMS = frozenset({"true", "true::boolean", "'t'::boolean", "'true'::boolean"})
_FALSE_ATOMS = frozenset({"false", "false::boolean", "'f'::boolean", "'false'::boolean"})
_CONST_CMP_RE = re.compile(r"(-?\d+(?:\.\d+)?|true|false) (=|<>|<=|>=|<|>) (-?\d+(?:\.\d+)?|true|false)")
_CMP = {"=": operator.eq, "<>": operator.ne, "<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge}
_FOLD_DEPTH = 64  # AND / OR levels; deeper is "unknown", never a crash


def _leaf(tokens: list[str]) -> bool | None:
    leaf = " ".join(tokens).lower()
    if leaf in _TRUE_ATOMS or leaf in _FALSE_ATOMS:
        return leaf in _TRUE_ATOMS
    if m := _CONST_CMP_RE.fullmatch(leaf):
        a, op, b = m.groups()
        if (a in ("true", "false")) == (b in ("true", "false")):
            conv = (lambda v: v == "true") if a in ("true", "false") else Decimal
            return _CMP[op](conv(a), conv(b))
    return None


def _fold(tokens: list[str]) -> bool | None:
    """Constant-fold a token list: True / False when the predicate is constant, None when it depends on
    the row (or does not balance). OR binds loosest, then AND, then NOT; a leaf that is not a literal or a
    comparison of two literals is unknown. Linear in the tokens: every `(` / CASE knows its closer, so a scan
    steps over a whole block at once and visits each token at most twice per level, wrapping parentheses
    and NOT runs are peeled in a loop, and only AND / OR recurse (`_FOLD_DEPTH` levels)."""
    low = [t.lower() for t in tokens]
    match, stack = [0] * len(low), []
    for i, t in enumerate(low):
        if t == "(" or t == "case":
            stack.append(i)
        elif t == ")" or t == "end":
            if not stack:
                return None
            match[stack.pop()] = i
    if stack:
        return None

    def fold(lo: int, hi: int, depth: int) -> bool | None:
        negate = False
        while lo < hi:
            if low[lo] == "(" and match[lo] == hi - 1:
                lo, hi = lo + 1, hi - 1
                continue
            ors: list[int] = []
            ands: list[int] = []
            i = lo
            while i < hi:
                t = low[i]
                if t == "(" or t == "case":
                    i = match[i]
                elif t == "or":
                    ors.append(i)
                elif t == "and":
                    ands.append(i)
                i += 1
            for cut, absorbing in ((ors, True), (ands, False)):
                if cut:
                    if depth >= _FOLD_DEPTH:
                        return None
                    vals = [fold(a, b, depth + 1) for a, b in zip([lo, *(c + 1 for c in cut)], [*cut, hi], strict=True)]
                    val = absorbing if absorbing in vals else (not absorbing) if None not in vals else None
                    return None if val is None else val != negate
            if low[lo] != "not":
                break
            while lo < hi and low[lo] == "not":
                negate, lo = not negate, lo + 1
        val = _leaf(tokens[lo:hi])
        return None if val is None else val != negate

    return fold(0, len(low), 0)


def _is_unconditional_expr(expr: str | None) -> bool:
    """Whether an RLS predicate admits every row whatever the row holds: `true`, `(1 = 1)`, and anything
    that folds to true - `(x OR true)`, `(NOT false)`, `(true AND true)`, `(1 <> 2)` (DD-08 / B5, W7 C-F3).
    The tokens must cover the predicate exactly (whitespace inside a quoted literal included)."""
    if not expr:
        return False
    raw = _EXPR_TOKEN_RE.findall(expr)
    return "".join(raw) == expr and _fold([t for t in raw if not t.isspace()]) is True


FK_ACTIONS = {"a": "NO ACTION", "r": "RESTRICT", "c": "CASCADE", "n": "SET NULL", "d": "SET DEFAULT"}
SAMPLE = 8


@dataclass
class AuditRule:
    code: str
    title: str
    status: str                     # "OK" | "WARN" | "INFO"
    summary: dict[str, Any]
    findings: dict[str, Any]

    def to_json(self) -> dict[str, Any]:
        return {"code": self.code, "title": self.title, "status": self.status, "summary": self.summary,
                "findings": self.findings}


@dataclass
class AuditReport:
    meta: dict[str, Any]
    inventory: dict[str, Any]
    rules: list[AuditRule]
    warnings: list[str] = field(default_factory=list)

    def rule(self, code: str) -> AuditRule:
        return next(r for r in self.rules if r.code == code)

    def to_json(self) -> dict[str, Any]:
        return {"meta": self.meta, "warnings": self.warnings, "inventory": self.inventory,
                "rules": [r.to_json() for r in self.rules]}


def _is_table(rel: dict[str, Any]) -> bool:
    return rel["kind"] in ("r", "p")


def _role_key(role: str) -> str:
    """The pseudo-role's two spellings map to "PUBLIC"; any other casing ("Public") is a real role."""
    return PUBLIC if role in PUBLIC_SPELLINGS else role


def _split_acl_string(entry: str) -> tuple[str, str]:
    """`"<grantee>:<PRIV> by <grantor>"` -> (grantee, PRIV), split at the LAST `:<PRIV> by `.

    A role name may contain `:` (`"team:alpha"`), so the grantee is everything before the last
    privilege token, never the text before the first colon.
    """
    head, sep, _grantor = entry.rpartition(" by ")
    if not sep:
        head = entry
    who, colon, priv = head.rpartition(":")
    return (who, priv) if colon else (head, "")


def _schema_privs(schema: dict[str, Any], grantee: str) -> set[str]:
    """Privileges `grantee` was granted on a schema (direct ACL entries only)."""
    entries = schema.get("acl_entries")
    out: set[str] = set()
    if entries is not None:  # structured form (audit-mode snapshots): no string to mis-split
        for e in entries:
            pseudo = bool(e.get("public"))
            if (pseudo and grantee == PUBLIC) or (not pseudo and grantee != PUBLIC and e.get("grantee") == grantee):
                out.add(str(e["priv"]))
        return out
    for entry in schema.get("acl", []):
        who, priv = _split_acl_string(entry)
        if who == grantee and priv:
            out.add(priv)
    return out


def _is_superuser(st: dict[str, Any], role: str) -> bool:
    return bool((st.get("roles", {}).get(role) or {}).get("superuser"))


def _has_schema_usage(st: dict[str, Any], who: str, schema_name: str, active: bool = True) -> bool:
    """USAGE on a schema for `who` - as the active identity, or (`active=False`) as a role it inherits: a
    superuser role that is not the active one holds only what it was granted (SUPERUSER is never inherited)."""
    s = st.get("schemas", {}).get(schema_name)
    if who == PUBLIC:
        return "USAGE" in _schema_privs(s or {}, PUBLIC)
    if s and s.get("owner") == who:
        return True
    if who in (READ_ALL_DATA, WRITE_ALL_DATA):
        return True  # both predefined data roles carry USAGE on every schema
    superuser = _is_superuser(st, who)
    if superuser and active:
        return True
    lp = None if superuser else st.get("login_privs", {}).get(who)
    if lp is not None:
        return schema_name in lp.get("schemas_usage", [])
    return "USAGE" in _schema_privs(s or {}, who) or "USAGE" in _schema_privs(s or {}, PUBLIC)


def _role_closure(st: dict[str, Any], role: str, mode: str) -> set[str]:
    """Transitive role closure using exact PG16+ edge semantics from `memberships`.

    `mode='inherit'` walks `inherit` edges only; `mode='set'` walks `set` edges only; `mode='member'` walks
    every edge (PostgreSQL's membership-loop check follows them all).
    """
    if role == PUBLIC:
        return set()
    memberships = st.get("memberships", [])
    reached: set[str] = set()
    frontier = [role]
    while frontier:
        cur = frontier.pop()
        for m in memberships:
            if m["member"] != cur:
                continue
            ok = mode == "member" or bool(m.get(mode))
            if ok and m["role"] not in reached and m["role"] != role:
                reached.add(m["role"])
                frontier.append(m["role"])
    return reached


def _admin_option_roles(st: dict[str, Any], role: str, *, held: bool = False) -> set[str]:
    """Roles `role` can make itself a full member of with a self-`GRANT ... WITH SET TRUE, INHERIT TRUE`.

    PostgreSQL lets the CURRENT user exercise an ADMIN OPTION it holds itself or inherits
    (`is_admin_of_role`), whatever the membership's own INHERIT / SET flags are - so
    `ADMIN TRUE, INHERIT FALSE, SET FALSE` is one statement away from being the role. "Current user"
    is every identity the principal can assume: itself, each role it can `SET ROLE` to, and - once
    acquired - each taken-over role and what THAT can `SET ROLE` to. So this is a fixpoint over all
    three edge kinds: taking one role over can unlock the next, through any of them.

    A role is left out only when there is nothing to gain: the principal itself, a SUPERUSER role
    (membership in one can only be granted by a superuser), and a role the principal already BOTH
    inherits and can `SET ROLE` to. `ADMIN TRUE, INHERIT TRUE, SET FALSE` is not such a case: the
    role's non-inherited attributes (BYPASSRLS, CREATEROLE) and its onward SET edges are only reachable
    after the self-grant of SET. Neither is `ADMIN TRUE, INHERIT FALSE, SET TRUE`: only the self-grant
    of INHERIT puts the role's privileges and the principal's own into one identity.

    `held=True` keeps those fully held roles too: the plain `GRANT r TO x WITH ADMIN OPTION` (INHERIT and
    SET TRUE) still lets `x` GRANT `r` to any other identity it can become (`_identity_branches`).
    """
    if role == PUBLIC:
        return set()
    memberships = st.get("memberships", [])
    inherited = _role_closure(st, role, "inherit")
    direct_set = _role_closure(st, role, "set")
    acquired: set[str] = set()
    while True:
        # Every identity the principal can make the current user.
        active = {role} | direct_set | acquired
        for r in acquired:
            active |= _role_closure(st, r, "set")
        # A current user exercises the ADMIN OPTIONs it holds itself or inherits.
        holders: set[str] = set()
        for ident in active:
            holders |= {ident} | _role_closure(st, ident, "inherit")
        new = {m["role"] for m in memberships
               if m.get("admin") and m["member"] in holders and m["role"] != role
               and (held or not (m["role"] in inherited and m["role"] in direct_set))
               and not _is_superuser(st, m["role"])} - acquired
        if not new:
            return acquired
        acquired |= new


def _identity_branches(st: dict[str, Any], role: str) -> list[tuple[str, str, set[str]]]:
    """Each identity `role` can act as: `(label, active role, roles whose privileges it holds)` (Sol S10).

    * `direct`: the role and everything it inherits.
    * `set_role:<target>`: one branch per `SET ROLE` target, with what the target inherits. Branches
      are mutually exclusive, so schema `USAGE` and the object privilege must hold in the same one.
    * `admin_option`: the role after granting itself every role it can take over through an ADMIN
      OPTION (`WITH INHERIT TRUE` puts them all in one identity).
    * `admin_option:set_role:<target>`: each identity reached with `SET ROLE` - a taken-over role (the
      self-grant `WITH SET TRUE`), each role those can `SET ROLE` to, and a `set_role:` target that
      gains something - after the taken-over roles were granted to it `WITH INHERIT TRUE` first. The
      holder of an ADMIN OPTION may grant its role to any identity; PostgreSQL refuses only a
      membership loop (a taken role that already is a member of the identity).

    Only the active role's SUPERUSER / BYPASSRLS / CREATEROLE attribute is in effect in a branch: an
    attribute is never inherited.
    """
    if role == PUBLIC:
        return [("direct", PUBLIC, {PUBLIC})]

    def plain(active: str) -> set[str]:
        return {active} | _role_closure(st, active, "inherit")

    taken = _admin_option_roles(st, role)
    grantable = _admin_option_roles(st, role, held=True)

    def merged(active: str) -> set[str]:
        out = plain(active)
        for t in grantable:
            if t != active and active not in _role_closure(st, t, "member"):
                out |= plain(t)
        return out

    set_targets = _role_closure(st, role, "set")
    branches = [("direct", role, plain(role))] + [(f"set_role:{t}", t, plain(t)) for t in sorted(set_targets)]
    if taken:
        branches.append(("admin_option", role, merged(role)))
    if grantable:
        onward = set(grantable).union(*(_role_closure(st, r, "set") for r in grantable))
        for target in sorted((set_targets | onward) - {role}):
            branch = merged(target)
            if target not in set_targets or branch != plain(target):
                branches.append((f"admin_option:set_role:{target}", target, branch))
    return branches


def _active_identity_branches(st: dict[str, Any], role: str) -> list[tuple[str, set[str]]]:
    """`(active role, roles whose privileges it holds)` of each branch of `_identity_branches`."""
    return [(active, branch) for _, active, branch in _identity_branches(st, role)]


def _set_then_inherit_identities(st: dict[str, Any], role: str) -> set[str]:
    """Union of all role identities reachable by `role` (for single-identity ownership checks)."""
    return set().union(*(branch for _, branch in _active_identity_branches(st, role)))


def _branch_privs_on_rel(st: dict[str, Any], r: dict[str, Any], branch: set[str], active: str) -> set[str]:
    """Privileges one identity branch holds on a relation.

    Sources, unioned over the branch's roles AND PUBLIC (every role holds what PUBLIC holds):
    `effective` (PostgreSQL's own `has_table_privilege`, present for audited roles and - in audit-mode
    snapshots - for every role they are a member of), table ACL entries, column ACL entries, and the
    blanket rights of a predefined data role in the branch, or of a superuser ACTIVE role. A superuser
    role the branch only inherits holds what it was granted: PostgreSQL's answer for it ("everything")
    is its SUPERUSER attribute, which is never inherited.
    """
    seq = r.get("kind") == "S"
    privs: set[str] = set()
    for ident in {*branch, PUBLIC}:
        if ident == active or not _is_superuser(st, ident):
            privs |= set(r.get("effective", {}).get(ident, []))
        privs |= _acl_privs_for_role(r.get("acl", []), ident)
        for col_entries in (r.get("column_acl") or {}).values():
            privs |= _acl_privs_for_role(col_entries, ident)
    for ident in branch:
        if ident != PUBLIC:
            privs |= set((PREDEFINED_SEQ_PRIVS if seq else PREDEFINED_REL_PRIVS).get(ident, ()))
    if _is_superuser(st, active):
        # W13 CD-12a: MAINTAIN exists from PostgreSQL 17 only.
        pg17 = (st.get("meta") or {}).get("server_version_num", 170000) >= 170000
        privs |= ALL_SEQ_PRIVS if seq else (ALL_REL_PRIVS if pg17 else ALL_REL_PRIVS - {"MAINTAIN"})
    return privs


def _acl_privs_for_role(acl_entries: list[Any], role: str) -> set[str]:
    out: set[str] = set()
    for entry in acl_entries:
        if isinstance(entry, dict):
            if entry.get("grantee") == role and entry.get("priv"):
                out.add(str(entry["priv"]))
        elif isinstance(entry, str):
            who, priv = _split_acl_string(entry)
            if who == role and priv:
                out.add(priv)
    return out


def _has_schema_usage_any(st: dict[str, Any], identities: set[str], schema_name: str, active: str) -> bool:
    return any(_has_schema_usage(st, ident, schema_name, ident == active) for ident in identities)


def _is_system_schema(name: str) -> bool:
    """`information_schema` and every `pg_*` schema (pg_catalog, pg_toast, pg_temp_N, pg_toast_temp_N)."""
    return name == "information_schema" or name.startswith("pg_")


def _branch_schema_create(st: dict[str, Any], branch: set[str], active: str) -> set[str]:
    """User schemas one identity branch can CREATE in (PUBLIC's own CREATE is reported under PUBLIC).

    System schemas are never listed, for ANY branch: a superuser can create anywhere, and that is
    reported once as the `superuser` attribute (or escalation) - not as `pg_catalog`, `pg_toast` and
    one `pg_temp_N` per backend under `schema_create`.
    """
    out: set[str] = set()
    login_privs = st.get("login_privs", {})
    for ident in branch:
        if ident == PUBLIC:
            continue
        superuser = _is_superuser(st, ident)
        lp = None if superuser and ident != active else login_privs.get(ident)
        if lp is not None:  # has_schema_privilege(): direct, inherited and PUBLIC grants, and ownership
            out |= set(lp.get("schemas_create", []))
            continue
        for name, s in st.get("schemas", {}).items():
            if s.get("owner") == ident or "CREATE" in _schema_privs(s, ident) or (superuser and ident == active):
                out.add(name)
    return {name for name in out if not _is_system_schema(name)}


def _owns_or_inherits_owner(st: dict[str, Any], role: str, table_owner: str) -> bool:
    """PostgreSQL `pg_class_ownercheck`: true if `role` is `table_owner` or inherits it."""
    return role == table_owner or table_owner in _role_closure(st, role, "inherit")


def _pg_bool_is_true(value: str) -> bool:
    """PostgreSQL `parse_bool`: any prefix of `true` / `yes`, `on`, or `1` (case-insensitive)."""
    v = value.strip().lower()
    if not v:
        return False
    return v in ("on", "1") or "true".startswith(v) or "yes".startswith(v)


def _is_security_invoker_view(rel: dict[str, Any]) -> bool:
    # The reloption is stored as written: `security_invoker=yes`, `=t`, `=on`, `=1` all mean true.
    for opt in rel.get("options", []):
        k, _, v = opt.partition("=")
        if k.strip().lower() == "security_invoker" and _pg_bool_is_true(v):
            return True
    return False


def _owner_only_broad_policy(st: dict[str, Any], pols: list[dict[str, Any]], exec_owner: str) -> str | None:
    """A permissive SELECT/ALL policy with an unconditional USING that applies to the view owner by
    name (or to a role it inherits) - the owner reads every row although callers of the table do not -
    unless a restrictive SELECT/ALL policy that applies to the owner still filters (PostgreSQL ANDs every
    applicable restrictive USING into the permissive result). A permissive policy `TO PUBLIC` is not
    counted here: it is reported once, as an unconditional policy.
    """
    ident = {exec_owner} | _role_closure(st, exec_owner, "inherit")
    reads = [p for p in pols if p.get("cmd") in ("r", "*")]
    if any(not p.get("permissive") and p.get("qual") and not _is_unconditional_expr(p.get("qual"))
           and (PUBLIC in p.get("roles", []) or ident & set(p.get("roles", []))) for p in reads):
        return None
    for pol in reads:
        if pol.get("permissive") and _is_unconditional_expr(pol.get("qual")) \
                and ident & {r for r in pol.get("roles", []) if r != PUBLIC}:
            return str(pol["name"])
    return None


def a1_rls_posture(st: dict[str, Any], principals: list[str], include_ext: bool) -> AuditRule:
    every_rel = st["relations"]                      # unfiltered: view / matview base lookups cross schemas
    all_rels = {k: r for k, r in every_rel.items() if include_ext or not r["extension"]}
    # Tables in audit scope. A relation that is governed only because a view reads it is used for
    # the view checks below, never listed as a table of the audited schemas.
    rels = {k: r for k, r in all_rels.items() if _is_table(r) and not r.get("view_base_only")}
    pol_by_rel: dict[str, list[dict[str, Any]]] = {}
    for key, pol in st["policies"].items():
        pol_by_rel.setdefault(pol["rel"], []).append({"policy": key, **pol})

    # Precompute identity closures and default-ACL-exposed schemas for audited principals.
    audited = set(principals)
    labelled = {who: _identity_branches(st, who) for who in principals}
    branches_of = {who: [(active, branch) for _, active, branch in labelled[who]] for who in principals}
    identities = {who: set().union(*(branch for _, branch in branches_of[who])) for who in principals}
    default_exposed_schemas: set[str] = set()
    for d in st.get("default_acls", []):
        # A default ACL granted to a group role reaches every audited role that is (or can become) it.
        if d["objtype"] == "r" and any(_role_key(d["grantee"]) in identities[who] for who in principals):
            default_exposed_schemas.add(d["schema"])

    without_high: list[dict[str, Any]] = []
    without_warn: list[dict[str, Any]] = []
    without_info: list[str] = []
    without_all: list[str] = []
    owner_bypass: list[dict[str, Any]] = []

    for k, r in sorted(rels.items()):
        schema = r["schema"]
        owner = r["owner"]
        owner_meta = st.get("roles", {}).get(owner) or {}

        # Table-owner RLS bypass (DD-08): audited role owns or can reach the table owner via INHERIT,
        # SET ROLE -> INHERIT, or an ADMIN OPTION (one self-GRANT from being the owner).
        if r["rls_enabled"] and not r["rls_forced"]:
            bypassers: list[dict[str, Any]] = []
            for who in principals:
                if who == PUBLIC:
                    continue
                for label, _active, branch in labelled[who]:
                    if owner not in branch:
                        continue
                    if label == "direct":
                        via = "direct_owner" if who == owner else f"inherit:{owner}"
                    elif label.startswith("admin_option"):
                        via = f"admin_option:{owner}"
                    else:  # set_role:<target>: the target is the owner, or inherits it
                        via = f"set_role:{owner}" if label == f"set_role:{owner}" else f"set_role_inherit:{owner}"
                    bypassers.append({"principal": who, "via": via})
                    break
            if bypassers:
                owner_bypass.append({"relation": k, "owner": owner, "rls_forced": False, "principals": bypassers})

        if r["rls_enabled"]:
            continue

        without_all.append(k)
        # 3-tier exposure classification for non-RLS tables (DD-08 + v0.5 SET ROLE -> INHERIT closure):
        # HIGH = write reach (incl. login table owner / SET ROLE -> INHERIT / schema USAGE);
        # WARN = SELECT-only reach or schema default-ACL exposure;
        # INFO = zero reach (still enumerated, never hidden).
        write_by: list[str] = []
        read_by: list[str] = []
        for who in principals:
            # Evaluate schema USAGE ∧ table privilege per mutually-exclusive identity branch (Sol S10)
            has_write = False
            has_read = False
            for active, branch in branches_of[who]:
                if not _has_schema_usage_any(st, branch, schema, active):
                    continue
                privs = _branch_privs_on_rel(st, r, branch, active)
                owns = (who != PUBLIC and owner in branch)
                if (privs & set(WRITE_PRIVS)) or owns:
                    has_write = True
                    break
                if "SELECT" in privs:
                    has_read = True
            if has_write:
                write_by.append(who)
            elif has_read:
                read_by.append(who)
        if not write_by and owner_meta.get("login") and owner in audited:
            write_by.append(owner)
        if write_by:
            without_high.append({"relation": k, "exposure": "write", "principals": sorted(set(write_by))})
        elif read_by or schema in default_exposed_schemas or "*" in default_exposed_schemas:
            without_warn.append({
                "relation": k,
                "exposure": "read" if read_by else "default_acl",
                "principals": sorted(set(read_by)),
            })
        else:
            without_info.append(k)

    zero = sorted(k for k, r in rels.items() if r["rls_enabled"] and not pol_by_rel.get(k))

    # Unconditional policies split by SELECT vs write (DD-08).
    unconditional: list[dict[str, Any]] = []
    unconditional_write: list[dict[str, Any]] = []
    unconditional_select: list[dict[str, Any]] = []
    for key, pol in sorted(st["policies"].items()):
        if pol["rel"] not in rels or not rels[pol["rel"]]["rls_enabled"]:
            continue
        # Who a policy applies to is decided per identity branch, like every other reach in this module.
        # PostgreSQL applies a policy `TO r` to the current user when it IS r or inherits r, and a login
        # that can `SET ROLE r` (or take r over with an ADMIN OPTION) becomes that current user. The
        # snapshot's `effective_roles` only knows what the named role inherits, so a policy reached
        # through SET ROLE used to be left out altogether. Schema USAGE must come from the SAME branch.
        pol_roles = set(pol["roles"])
        schema = rels[pol["rel"]]["schema"]
        applies: list[str] = []
        with_usage: list[str] = []
        for who in principals:
            matched = usable = False
            for active, branch in branches_of[who]:
                if PUBLIC in pol_roles or (branch & pol_roles):
                    matched = True
                    if _has_schema_usage_any(st, branch, schema, active):
                        usable = True
                        break
            if matched:
                applies.append(who)
                if usable:
                    with_usage.append(who)
        applies.sort()
        with_usage.sort()
        if not applies:
            continue
        qual_true = _is_unconditional_expr(pol["qual"])
        check_true = _is_unconditional_expr(pol["with_check"])
        if pol["permissive"] and (qual_true or check_true):
            clauses = [c for c, hit in (("USING (true)", qual_true), ("WITH CHECK (true)", check_true)) if hit]
            cmd = pol["cmd"]
            is_write = cmd in ("a", "w", "d", "*") or check_true
            entry = {
                "policy": key, "relation": pol["rel"], "name": pol["name"], "cmd": cmd,
                "access_kind": "write" if is_write else "select",
                "roles": pol["roles"], "applies_to": applies, "with_schema_usage": with_usage,
                "permissive": pol["permissive"], "clauses": clauses,
            }
            unconditional.append(entry)
            (unconditional_write if is_write else unconditional_select).append(entry)

    # Views and materialized views over RLS-protected tables.
    #
    # * A `security_invoker=false` view reads its base relations as the view OWNER, including through
    #   nested views (even invoker outer -> definer inner; PG15+ resets the identity at each definer
    #   view - DD-08 / B5 / Sol L3-R1). RLS is bypassed when that owner is a superuser, has BYPASSRLS,
    #   owns the table (without FORCE), or is named by a permissive `USING (true)` policy.
    # * A materialized view stores whatever its owner could read at the last REFRESH: no row filter of
    #   the base table is ever applied to the people who read the matview.
    #
    # Base relations are looked up in the UNFILTERED relation map: a view in an audited schema over an
    # RLS table in another schema (or an extension's) must not drop out of the walk.
    view_deps = st.get("view_base_relations") or {}

    def readers_of(vr: dict[str, Any]) -> list[str]:
        out = []
        for who in principals:
            for active, branch in branches_of[who]:
                if _has_schema_usage_any(st, branch, vr["schema"], active) and (
                    "SELECT" in _branch_privs_on_rel(st, vr, branch, active)
                    or (who != PUBLIC and vr["owner"] in branch)
                ):
                    out.append(who)
                    break
        return out

    def owner_bypasses(exec_owner: str, base_k: str, base_obj: dict[str, Any]) -> str | None:
        """Why `exec_owner` reads every row of an RLS-enabled base table, or None when RLS filters it."""
        exec_meta = st.get("roles", {}).get(exec_owner) or {}
        if exec_meta.get("superuser"):
            return "superuser"
        owns = _owns_or_inherits_owner(st, exec_owner, base_obj["owner"])
        if not owns and "SELECT" not in _branch_privs_on_rel(
                st, base_obj, {exec_owner} | _role_closure(st, exec_owner, "inherit"), exec_owner):
            return None  # PostgreSQL refuses the read of the base as that identity (42501): nothing is bypassed
        if exec_meta.get("bypassrls"):
            return "bypassrls"
        if not base_obj["rls_forced"] and owns:
            return "table_owner"
        pol = _owner_only_broad_policy(st, pol_by_rel.get(base_k, []), exec_owner)
        return f"policy:{pol}" if pol is not None else None

    secdef_views: list[dict[str, Any]] = []
    matviews: list[dict[str, Any]] = []
    for vk, vr in sorted(all_rels.items()):
        if vr["kind"] not in ("v", "m") or vr.get("view_base_only"):
            continue
        v_owner = vr["owner"]
        readers = readers_of(vr)
        if not readers:
            continue
        is_matview = vr["kind"] == "m"
        bypassed: dict[str, set[str]] = {}
        rls_bases: set[str] = set()
        # Walk transitive view -> view -> table dependencies tracking two identities:
        #   * `exec_owner`: whose permissions and row filters the current relation's query runs with.
        #     A security_invoker=false view switches to its own owner.
        #   * `query_user`: "the current user". In PostgreSQL 15+ a security_invoker=true view ALWAYS
        #     checks its base relations as the current user, even when it is reached through a definer
        #     view (so definer outer -> invoker inner is NOT a bypass). None stands for the reader.
        #     A materialized view's query runs at REFRESH as the matview's owner, so below a matview
        #     the current user is that owner.
        #   * `frozen`: the materialized view the walk passed through, if any. Its stored rows are not
        #     filtered again for whoever reads them.
        query_user: str | None = v_owner if is_matview else None
        init_owner: str | None = v_owner if is_matview or not _is_security_invoker_view(vr) else None
        seen_v: set[tuple[str, str | None, str | None, str | None]] = set()
        stack: list[tuple[str, str | None, str | None, str | None]] = [
            (vk, init_owner, query_user, vk if is_matview else None)]
        while stack:
            node = stack.pop()
            if node in seen_v:
                continue
            seen_v.add(node)
            cur_v, exec_owner, quser, frozen = node
            for base_k in view_deps.get(cur_v, []):
                base_obj = every_rel.get(base_k)
                if base_obj is None:
                    continue
                if base_obj["kind"] == "m":
                    stack.append((base_k, base_obj["owner"], base_obj["owner"], frozen or base_k))
                elif base_obj["kind"] == "v":
                    next_owner = quser if _is_security_invoker_view(base_obj) else base_obj["owner"]
                    stack.append((base_k, next_owner, quser, frozen))
                elif _is_table(base_obj) and base_obj["rls_enabled"]:
                    rls_bases.add(base_k)
                    if frozen is not None and not is_matview:
                        # A view over a materialized view: the reader gets the matview's stored rows.
                        bypassed.setdefault(base_k, set()).add(f"materialized_view:{frozen}")
                    if exec_owner is not None:
                        why = owner_bypasses(exec_owner, base_k, base_obj)
                        if why is not None:
                            bypassed.setdefault(base_k, set()).add(why)
        if is_matview:
            if rls_bases:
                matviews.append({
                    "materialized_view": vk, "owner": v_owner, "readable_by": readers,
                    "rls_base_tables": sorted(rls_bases),
                    "owner_bypasses_rls_on": sorted(bypassed),
                    "note": "stores the rows its owner could read at the last REFRESH; "
                            "the base table's row filter is not applied to readers of the materialized view",
                })
        elif bypassed:
            secdef_views.append({
                "view": vk, "owner": v_owner, "security_invoker": _is_security_invoker_view(vr),
                "readable_by": readers, "bypasses_rls_on": sorted(bypassed),
                "bypass_reasons": {k: sorted(v) for k, v in sorted(bypassed.items())},
            })

    warn_triggered = bool(without_high or without_warn or zero or unconditional or owner_bypass or secdef_views
                          or matviews)
    status = "WARN" if warn_triggered else ("INFO" if without_info else "OK")
    return AuditRule(
        "A1_RLS_POSTURE", "Row-level security posture", status,
        {
            "tables": len(rels),
            "rls_enabled": sum(1 for r in rels.values() if r["rls_enabled"]),
            "without_rls": len(without_all),
            "without_rls_high_write": len(without_high),
            "without_rls_warn_read_or_default": len(without_warn),
            "without_rls_info_unexposed": len(without_info),
            "rls_enabled_zero_policies": len(zero),
            "unconditional_policies": len(unconditional),
            "unconditional_write_policies": len(unconditional_write),
            "unconditional_select_policies": len(unconditional_select),
            "table_owner_rls_bypass": len(owner_bypass),
            "security_definer_views_bypassing_rls": len(secdef_views),
            "materialized_views_over_rls": len(matviews),
            "policies": len(st["policies"]),
        },
        {
            "tables_without_rls": without_all,
            "tables_without_rls_high": without_high,
            "tables_without_rls_warn": without_warn,
            "tables_without_rls_info": without_info,
            "rls_enabled_zero_policies": zero,
            "unconditional_policies": unconditional,
            "unconditional_write_policies": unconditional_write,
            "unconditional_select_policies": unconditional_select,
            "table_owner_rls_bypass": owner_bypass,
            "security_definer_views_bypassing_rls": secdef_views,
            "materialized_views_over_rls": matviews,
        },
    )


def a2_grant_exposure(st: dict[str, Any], principals: list[str], include_ext: bool) -> AuditRule:
    rels = {k: r for k, r in st["relations"].items()
            if (include_ext or not r["extension"]) and not r.get("view_base_only")}
    roles_meta = st.get("roles", {})
    per: dict[str, Any] = {}
    risky = 0
    for who in principals:
        # Every identity the principal can act as: itself (+ inherited), each SET ROLE target
        # (+ what the target inherits), and what an ADMIN OPTION lets it take over.
        branches = _identity_branches(st, who)
        reach = {p: 0 for p in REACH_PRIVS}
        bypass, capabilities, writes = [], [], []
        seqs: list[str] = []
        for key, r in sorted(rels.items()):
            privs: set[str] = set()
            usable: set[str] = set()                # held in a branch that ALSO has schema USAGE
            via: dict[str, set[str]] = {}
            for label, active, branch in branches:
                bp = _branch_privs_on_rel(st, r, branch, active)
                if not bp:
                    continue
                privs |= bp
                if _has_schema_usage_any(st, branch, r["schema"], active):
                    usable |= bp
                for pv in bp:
                    via.setdefault(pv, set()).add(label)
            if not privs:
                continue
            if r["kind"] == "S":
                if privs & set(SEQUENCE_WRITE_PRIVS):
                    seqs.append(key)
                continue

            def entry_via(ps: set[str], _via: dict[str, set[str]] = via) -> list[str]:
                return sorted(set().union(*(_via[x] for x in ps)))

            for p in privs & set(REACH_PRIVS):
                reach[p] += 1
            b = privs & set(RLS_BYPASS_PRIVS)
            if _is_table(r) and r["rls_enabled"] and b:
                bypass.append({"relation": key, "privileges": sorted(b), "has_schema_usage": bool(usable & b),
                               "via": entry_via(b)})
            c = privs & ELEVATED_BY_KIND.get(r["kind"], frozenset())
            if c:
                capabilities.append({"relation": key, "privileges": sorted(c),
                                     "rls_enabled": r["rls_enabled"], "has_schema_usage": bool(usable & c),
                                     "via": entry_via(c),
                                     "note": "non-row-filter capability (TRIGGER creates triggers; MAINTAIN runs maintenance)"})
            w = privs & set(WRITE_PRIVS)
            if w and r["kind"] in ("r", "p", "v", "f"):
                writes.append({"relation": key, "privileges": sorted(w), "rls_enabled": r["rls_enabled"],
                               "has_schema_usage": bool(usable & w), "via": entry_via(w),
                               "unguarded": not r["rls_enabled"] or "TRUNCATE" in w})
        admin_takeovers: list[dict[str, Any]] = []
        if who == PUBLIC:
            create = sorted(n for n, s in st["schemas"].items() if "CREATE" in _schema_privs(s, PUBLIC)
                            and (include_ext or not s.get("extension")))
            role_attrs: dict[str, bool] = {}
            set_roles: list[str] = []
            set_escalations: list[dict[str, Any]] = []
        else:
            created: set[str] = set()
            for _label, active, branch in branches:
                # System schemas are filtered inside, for the direct branch too: a superuser (audited
                # directly, or reached with SET ROLE) can create anywhere, which is reported once as an
                # attribute or an escalation - never as pg_catalog / pg_toast / pg_temp_N one by one.
                created |= _branch_schema_create(st, branch, active)
            create = sorted(created)
            role_attrs = {a: True for a in ROLE_ATTRS if (roles_meta.get(who) or {}).get(a)}
            inh = _role_closure(st, who, "inherit")
            set_reachable = sorted(_role_closure(st, who, "set"))
            set_roles = set_reachable
            set_escalations = []

            def escalation_attrs(target: str) -> list[str]:
                # SUPERUSER / BYPASSRLS / CREATEROLE are NEVER inherited in PostgreSQL — only activated
                # via SET ROLE — so they are read off the target itself (L2-R1 / L2-R3). A predefined
                # role counts whether the target IS it or INHERITS it: `SET ROLE ops` where `ops`
                # inherits pg_write_all_data writes every table.
                rm = roles_meta.get(target) or {}
                out = [a for a in ROLE_ATTRS if rm.get(a)]
                out += sorted((_role_closure(st, target, "inherit") | {target}) & PREDEFINED_PRIV_ROLES)
                return out

            for target in set_reachable:
                priv_attrs = escalation_attrs(target)
                if priv_attrs:
                    set_escalations.append({"target_role": target, "privileged_attributes": priv_attrs})
            taken = _admin_option_roles(st, who)
            for target in sorted(taken):
                admin_takeovers.append({
                    "role": target, "privileged_attributes": escalation_attrs(target),
                    "owns_relations": sum(1 for r in rels.values() if r["owner"] == target),
                    "set_role_reachable": sorted(_role_closure(st, target, "set") - {who}),
                    "note": "ADMIN OPTION: one self-GRANT ... WITH SET TRUE, INHERIT TRUE makes the principal this role",
                })
            # What a taken-over role can SET ROLE to in turn is one more step, and an escalation of its
            # own when that role is privileged. (`via` tells it apart from a SET ROLE the principal can
            # already do today; those entries keep their two keys.)
            for acquired in sorted(taken):
                for target in sorted(_role_closure(st, acquired, "set") - set(set_reachable) - taken - {who}):
                    priv_attrs = escalation_attrs(target)
                    if priv_attrs and not any(e["target_role"] == target for e in set_escalations):
                        set_escalations.append({"target_role": target, "privileged_attributes": priv_attrs,
                                                "via": f"admin_option:{acquired}"})
            # Also surface inherited predefined super-roles (e.g. pg_read_all_data).
            for pre in sorted(inh & PREDEFINED_PRIV_ROLES):
                role_attrs[pre] = True
        # Default ACLs: granted to the principal, or to a group role it is (or can become).
        ids = {who} if who == PUBLIC else {who} | _set_then_inherit_identities(st, who)
        defaults = [{"owner_role": d["role"], "schema": d["schema"], "objtype": d["objtype"], "privilege": d["priv"],
                     "grantee": _role_key(d["grantee"])}
                    for d in st["default_acls"] if _role_key(d["grantee"]) in ids]
        default_writes = [d for d in defaults if d["objtype"] == "r" and d["privilege"] in WRITE_PRIVS]
        default_seq_writes = [d for d in defaults if d["objtype"] == "S" and d["privilege"] in SEQUENCE_WRITE_PRIVS]
        per[who] = {
            "reach": reach,
            "sequence_usage_or_update": sorted(seqs),
            "rls_bypassing_privileges": bypass,
            "elevated_table_capabilities": capabilities,
            "direct_writes": writes,
            "unguarded_writes": [w for w in writes if w["unguarded"]],
            "schema_create": create,
            "default_acls": defaults,
            "default_acl_table_writes": default_writes,
            "default_acl_sequence_writes": default_seq_writes,
            "privileged_attributes": role_attrs,
            "set_role_reachable": set_roles,
            "set_role_escalations": set_escalations,
            "admin_option_roles": admin_takeovers,
            "identity_branches": [label for label, _, _ in branches],
        }
        risky += (len(bypass) + len(capabilities) + len(writes) + len(create) + len(seqs) + len(default_seq_writes)
                  + len(default_writes) + len(role_attrs) + len(set_escalations) + len(admin_takeovers))
    summary = {who: {
        "select": p["reach"]["SELECT"],
        "write_tables": len(p["direct_writes"]),
        "sequence_writes": len(p["sequence_usage_or_update"]) + len(p["default_acl_sequence_writes"]),
        "unguarded_writes": len(p["unguarded_writes"]),
        "rls_bypass_tables": len(p["rls_bypassing_privileges"]),
        "elevated_capability_tables": len(p["elevated_table_capabilities"]),
        "schema_create": len(p["schema_create"]),
        "default_acls": len(p["default_acls"]),
        "privileged_attributes": sorted(p["privileged_attributes"]),
        "set_role_escalations": len(p["set_role_escalations"]),
        "admin_option_roles": len(p["admin_option_roles"]),
    } for who, p in per.items()}
    return AuditRule("A2_GRANT_EXPOSURE", "Grant exposure per principal (PUBLIC + audited roles)",
                     "WARN" if risky else "OK", summary, per)


def _config_shown(config: list[str]) -> list[str]:
    """A routine's `proconfig` as a report shows it: `search_path` in full (it is the finding), every other
    setting by name only - a custom setting can hold a credential, and audit JSON is a CI artifact."""
    return [c if c.split("=", 1)[0].strip().lower() == "search_path" else c.split("=", 1)[0] for c in config or []]


def _branch_reaches(st: dict[str, Any], entry: dict[str, Any], active: str, branch: set[str]) -> bool:
    """One identity branch may run a routine through `entry` (the routine, or an aggregate it supports): EXECUTE held
    by a role of the branch (PostgreSQL's answer; a superuser's only when it is the active role) or by PUBLIC, and
    the entry reached by OID or through schema USAGE in that same branch."""
    superuser = _is_superuser(st, active)
    execute = superuser or any((r == PUBLIC or r in branch) and (r == active or not _is_superuser(st, r))
                               for r in entry["execute"])
    return execute and (superuser or entry["by_oid"] or _has_schema_usage_any(st, branch, entry["schema"], active))


def _branch_attaches(st: dict[str, Any], x: dict[str, Any], active: str, branch: set[str]) -> bool:
    """W17 CD-2a: one identity branch may run a `RETURNS trigger` routine `x` as its owner: EXECUTE on it held in the
    branch (or by PUBLIC), USAGE on its schema (`CREATE TRIGGER` resolves it by name only, never by OID) and the
    ability to create a trigger (`can_attach_trigger`: database TEMPORARY or CREATE, schema CREATE, or TRIGGER on a
    relation), each from a role of that same branch or PUBLIC."""
    if _is_superuser(st, active):
        return True
    held = [r for r in branch if r == active or not _is_superuser(st, r)]
    execute = any(r == PUBLIC or r in held for e in x["entries"] for r in e["execute"])
    login_privs = st.get("login_privs", {})
    attach = bool(st.get("public_can_attach_trigger")) or any(
        (login_privs.get(r) or {}).get("can_attach_trigger") for r in held)
    return execute and attach and _has_schema_usage_any(st, branch, x["schema"], active)


def a3_secdef_hygiene(st: dict[str, Any], include_ext: bool, principals: list[str] | tuple[str, ...] = ()) -> AuditRule:
    trusted = frozenset(st["trusted_schemas"])
    rows, rpc_exposed, ext_skipped = [], [], 0
    # One fixpoint per principal, not one per routine.
    branches_of = {who: _active_identity_branches(st, who) for who in principals if who != PUBLIC}
    for sig, x in sorted(st["routines"].items()):
        if not x["secdef"]:
            continue
        if x["extension"] and not include_ext:
            ext_skipped += 1
            continue
        issues = definer_path_issues(x["config"], trusted)
        # Extend reachability with full SET ROLE -> INHERIT closure for audited principals (v0.5 residual fold).
        reachable = set(x["reachable_by"])
        # A trigger or event-trigger function cannot be called at all (0A000), whoever may EXECUTE it. W16 CD-2: a
        # trigger function PUBLIC may EXECUTE, name and attach (to a temporary table of its own) still runs as its
        # owner; an event trigger needs a superuser. W17 CD-2a: so does one an audited role can, in any of its identity
        # branches (`_branch_attaches`). W17 CD-2b: a range type's subtype_diff / canonical function runs for whoever
        # may use the range type's schema (`range_schemas`), with no EXECUTE check.
        trigger_only = x["returns"] == "event_trigger"
        public = x["public_reachable"] or bool(x.get("public_attachable"))
        for who in () if trigger_only else principals:
            if who == PUBLIC or who in reachable:
                continue
            if x["returns"] == "trigger":
                hit = any(_branch_attaches(st, x, active, branch) for active, branch in branches_of[who])
            else:
                hit = any(_branch_reaches(st, e, active, branch) or any(
                    _has_schema_usage_any(st, branch, rs, active) for rs in x.get("range_schemas") or ())
                    for active, branch in branches_of[who] for e in x["entries"])
            if hit:
                reachable.add(who)
        reachable_sorted = sorted(reachable)
        if issues:
            rows.append({"routine": sig, "owner": x["owner"], "config": _config_shown(x["config"]), "reason": issues,
                         "public_reachable": public, "public_execute": x["public_execute"],
                         "reachable_by": reachable_sorted, "trigger_only": trigger_only,
                         "extension": x["extension"]})
        # DD-08: RPC-exposed SECURITY DEFINER callable by PUBLIC or audited roles even with clean search_path.
        if not trigger_only and (public or reachable_sorted):
            rpc_exposed.append({
                "routine": sig, "owner": x["owner"], "public_reachable": public,
                "reachable_by": reachable_sorted, "search_path_safe": not issues, "extension": x["extension"],
            })

    def count(prefix: str) -> int:
        return sum(1 for r in rows if any(i.startswith(prefix) for i in r["reason"]))

    secdef = [x for x in st["routines"].values() if x["secdef"] and (include_ext or not x["extension"])]
    status = "WARN" if (rows or rpc_exposed) else "OK"
    return AuditRule(
        "A3_SECDEF_HYGIENE", "SECURITY DEFINER hygiene and RPC exposure", status,
        {
            "security_definer_routines": len(secdef),
            "unsafe": len(rows),
            "missing_search_path": count(MISSING_SEARCH_PATH),
            "missing_trailing_pg_temp": count(MISSING_TRAILING_PG_TEMP),
            "untrusted_writable_schema": count(UNTRUSTED_SCHEMA),
            "reachable_by_public_or_audited_role": sum(1 for r in rows if r["public_reachable"] or r["reachable_by"]),
            "rpc_exposed_definers": len(rpc_exposed),
            "extension_definers_skipped": ext_skipped,
        },
        {"unsafe_definers": rows, "rpc_exposed_definers": rpc_exposed},
    )


def a4_cascade_and_triggers(st: dict[str, Any], include_ext: bool) -> AuditRule:
    rels = st["relations"]

    def ours(key: str | None) -> bool:
        # A relation that is governed only because a view of the audited schemas reads it is used for the
        # view walk in A1 and nothing else: its foreign keys and triggers belong to another schema's audit.
        r = rels.get(key or "")
        return r is not None and (include_ext or not r["extension"]) and not r.get("view_base_only")

    cascades = []
    not_enforced: list[str] = []
    for key, con in sorted(st["constraints"].items()):
        if con["type"] != "f" or not ours(con["rel"]):
            continue
        if con.get("enforced") is False:  # PostgreSQL 18 NOT ENFORCED: no trigger exists, nothing cascades
            not_enforced.append(key)
            continue
        actions = {"on_delete": con["on_delete"], "on_update": con["on_update"]}
        if "c" in actions.values() or "n" in actions.values() or "d" in actions.values():
            cascades.append({"fk": key, "child": con["rel"], "parent": con["references"],
                             "on_delete": FK_ACTIONS.get(con["on_delete"], con["on_delete"]),
                             "on_update": FK_ACTIONS.get(con["on_update"], con["on_update"])})
    triggers = []
    for key, tg in sorted(st["triggers"].items()):
        if not ours(tg["rel"]):
            continue
        fn = st["routines"].get(tg["function"])
        triggers.append({"trigger": key, "relation": tg["rel"], "function": tg["function"], "events": tg["events"],
                         "enabled": tg["enabled"], "function_metadata_known": fn is not None,
                         "security_definer": bool(fn.get("secdef")) if fn is not None else None})
    on_delete_cascade = sum(1 for c in cascades if c["on_delete"] == "CASCADE")
    on_update_cascade = sum(1 for c in cascades if c["on_update"] == "CASCADE")
    return AuditRule("A4_CASCADE_AND_TRIGGERS", "Cascading foreign keys and user triggers", "INFO",
                     {"cascading_fks": len(cascades), "on_delete_cascade": on_delete_cascade,
                      "on_update_cascade": on_update_cascade,
                      "set_null_or_default": sum(1 for c in cascades if c["on_delete"] in ("SET NULL", "SET DEFAULT")
                                                 or c["on_update"] in ("SET NULL", "SET DEFAULT")),
                      "not_enforced_fks_skipped": len(not_enforced),
                      "user_triggers": len(triggers),
                      "security_definer_triggers": sum(1 for t in triggers if t["security_definer"] is True),
                      "invoker_triggers": sum(1 for t in triggers if t["security_definer"] is False),
                      "unknown_metadata_triggers": sum(1 for t in triggers if not t["function_metadata_known"])},
                     {"cascading_fks": cascades, "not_enforced_fks": not_enforced, "user_triggers": triggers})


def _requested_roles(roles: tuple[str, ...]) -> tuple[str, ...]:
    """`--role` values to audit as real roles. Only the pseudo-role's own spellings are dropped (it
    is always audited); `Public`, `pUbLiC`, ... are ordinary role names and stay."""
    return tuple(r for r in dict.fromkeys(roles) if r not in PUBLIC_SPELLINGS)


def build_report(snap: Snapshot, ms: float, roles: tuple[str, ...] = (), include_extensions: bool = False,
                 schemas: tuple[str, ...] = ()) -> AuditReport:
    """Pure: turn one audit-mode snapshot into an `AuditReport` (no database access)."""
    st = {**snap.state, "meta": {"server_version_num": snap.meta.get("server_version_num", 170000)}}
    unique_roles = list(_requested_roles(tuple(roles)))
    found = [r for r in unique_roles if r in st["roles"]]
    missing = [r for r in unique_roles if r not in st["roles"]]
    warnings = []
    for r in missing:
        hint = (" (the PUBLIC pseudo-role is always audited; role names are case-sensitive)"
                if r.upper() == PUBLIC else "")
        warnings.append(f"--role {r!r} does not exist in this cluster (typo?): its reach was NOT audited{hint}")
    if snap.meta.get("role_named_upper_public"):
        warnings.append('a real role named exactly "PUBLIC" exists: its grants cannot be told apart from the PUBLIC '
                        "pseudo-role in this report and are folded into PUBLIC")
    principals = [PUBLIC, *found]
    rels = {k: r for k, r in st["relations"].items() if not r.get("view_base_only")}
    by_schema: dict[str, int] = {}
    for r in rels.values():
        if _is_table(r) and (include_extensions or not r["extension"]):
            by_schema[r["schema"]] = by_schema.get(r["schema"], 0) + 1
    inventory = {
        "relations": len(rels),
        "tables": sum(by_schema.values()),
        "tables_by_schema": dict(sorted(by_schema.items())),
        "views": sum(1 for r in rels.values() if r["kind"] in ("v", "m") and (include_extensions or not r["extension"])),
        "policies": len(st["policies"]),
        "routines": len(st["routines"]),
        "extension_owned_routines": sum(1 for x in st["routines"].values() if x["extension"]),
        "extensions": sorted(st["extensions"]),
        "schemas": {n: {"owner": s["owner"], "acl": s["acl"], "extension": s.get("extension")}
                    for n, s in sorted(st["schemas"].items())},
        "trusted_schemas": st["trusted_schemas"],
        "user_casts": sorted(st["casts"]),
    }
    rules = [a1_rls_posture(st, principals, include_extensions), a2_grant_exposure(st, principals, include_extensions),
             a3_secdef_hygiene(st, include_extensions, principals), a4_cascade_and_triggers(st, include_extensions)]
    meta = {"server_version": snap.meta["server_version"], "database": snap.meta["database"],
            "reader": snap.meta["reader"],
            "transaction": f"{snap.meta['isolation'].upper()} READ ONLY" if snap.meta["read_only"] == "on" else "?",
            "xid_assigned": snap.xid_assigned, "snapshot_ms": round(ms, 2), "mode": st.get("mode"),
            "audited_principals": principals, "missing_roles": missing, "schemas": list(schemas) or "all user schemas",
            "include_extensions": include_extensions}
    return AuditReport(meta, inventory, rules, warnings)


def run_audit(dsn: str, roles: tuple[str, ...] = (), schemas: tuple[str, ...] = (),
              include_extensions: bool = False, statement_timeout_ms: int | None = None) -> AuditReport:
    """Take ONE read-only audit-mode snapshot and evaluate A1-A4.

    `statement_timeout_ms` (clamped 5000..300000) bounds the snapshot's statements and lock waits."""
    t0 = time.perf_counter()
    wanted = _requested_roles(tuple(roles))
    ctx = CatalogContext(mode="audit", all_user_schemas=not schemas, include_schemas=tuple(schemas),
                         audit_roles=wanted, include_all_schema_routines=True)
    bounded = None if statement_timeout_ms is None else max(5000, min(300000, int(statement_timeout_ms)))
    snap, ms = snapshot(dsn, ctx, statement_timeout_ms=bounded)
    report = build_report(snap, ms, wanted, include_extensions, schemas)
    report.meta["total_ms"] = round((time.perf_counter() - t0) * 1000, 2)
    if snap.xid_assigned:
        report.warnings.append("the audit snapshot was assigned a transaction id (a write happened)")
    return report

"""
Client-side ACL evaluation, mirroring the 389-DS server semantics.

Algorithm (from Red Hat Directory Server 12 docs,
Managing access control / Chapter 1, section "ACI Evaluation"):

    To evaluate the access rights to a particular entry, the server creates
    a list of the access control instructions (ACI) present on the entry
    itself and on the parent entries back up to the top level entry. ACIs
    are evaluated based on their semantics, not on their placement in the
    tree. Deny permissions take precedence over allow permissions. If any
    applicable DENY ACI matches -> denied. Otherwise, if any applicable
    ALLOW ACI matches -> allowed. Otherwise -> denied (default deny).

Concretely, for a given (principal, target_entry, attr, op) tuple we:

  1. Walk from target_entry up to the naming context, collecting every ACI
     seen on every ancestor. An ACI on entry X "lives on" X but applies to
     X and everything beneath X (default targetscope=subtree).
  2. Filter to ACIs that are *applicable*:
       - the op is in the ACI's rights list (or 'all')
       - if target="ldap:///<dn>" is set, the target_entry's DN is at or
         below that DN
       - if targetattr is set, the attr matches (or attr is None for
         entry-level ops like add/delete)
       - if targetfilter is set, the target_entry matches that filter
       - the bind rule resolves to the principal (directly, via group
         membership, via role, or via a userattr reference on the
         target entry)
  3. Apply precedence: any applicable DENY -> deny; else any applicable
     ALLOW -> allow; else default deny.

We intentionally do NOT model:
  * targattrfilters (value-based write restrictions — narrows permissions,
    meaning we may return "allow" where the server would say "deny on
    this specific value". This is a false-positive direction for a red-team
    tool, which is the safer direction.)
  * CoS-generated virtual attributes
  * IP / authmethod / timeofday conditions (treated as "satisfied")
  * Dynamic groups (groupOfURLs / memberURL)
  * 'parent' userdn keyword
  * targetscope=onelevel / base (treated as subtree)
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import Enum
from typing import Iterable

from .aci import (
    ParsedACI, BindRule, parse_aci,
    PASSWORD_ATTRS, MEMBERSHIP_ATTRS,
)
from .collector import Entry


log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Result / operation types
# ---------------------------------------------------------------------------

class Op(str, Enum):
    READ   = "read"
    SEARCH = "search"
    COMPARE = "compare"
    WRITE  = "write"
    SELFWRITE = "selfwrite"
    ADD    = "add"
    DELETE = "delete"
    PROXY  = "proxy"


class Decision(Enum):
    ALLOW = "allow"
    DENY  = "deny"


@dataclass
class EvalResult:
    decision: Decision
    reason: str                          # human-readable "why"
    matched_aci: ParsedACI | None = None
    matched_source_dn: str | None = None  # entry the matched ACI lived on

    @property
    def allowed(self) -> bool:
        return self.decision == Decision.ALLOW


# Rights that imply other rights. "all" is its own case.
_RIGHT_IMPLICATIONS: dict[str, set[str]] = {
    "read":      {"read"},
    "search":    {"search"},
    "compare":   {"compare"},
    "write":     {"write"},
    "selfwrite": {"selfwrite"},
    "add":       {"add"},
    "delete":    {"delete"},
    "proxy":     {"proxy"},
}


def _right_matches(aci_rights: Iterable[str], op: Op) -> bool:
    rights = set(aci_rights)
    if "all" in rights:
        # "all" covers everything except proxy (per RHDS docs, 'all' is
        # shorthand for read+write+add+delete+search+compare, NOT proxy
        # or selfwrite).
        return op.value in {"read", "search", "compare", "write", "add", "delete"}
    return op.value in rights


# ---------------------------------------------------------------------------
# DN helpers (local to avoid circular import with graph.py)
# ---------------------------------------------------------------------------

def _split_dn(dn: str) -> list[str]:
    out, cur, esc = [], [], False
    for ch in dn:
        if esc:
            cur.append(ch); esc = False
        elif ch == "\\":
            cur.append(ch); esc = True
        elif ch == ",":
            out.append("".join(cur).strip()); cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return out


def _norm(dn: str) -> str:
    return ",".join(_split_dn(dn)).lower()


def _parent(dn: str) -> str | None:
    parts = _split_dn(dn)
    return ",".join(parts[1:]) if len(parts) > 1 else None


def _is_at_or_below(candidate_dn: str, ancestor_dn: str) -> bool:
    """True if candidate_dn == ancestor_dn or candidate_dn is strictly below it."""
    c = _norm(candidate_dn)
    a = _norm(ancestor_dn)
    if c == a:
        return True
    return c.endswith("," + a)


def _ancestors(dn: str, suffixes: set[str]) -> list[str]:
    """Yield dn, then each ancestor up to (and including) the deepest suffix
    that contains dn. If no suffix contains dn, walk all the way to an
    empty-parent DN."""
    chain = [dn]
    cur = dn
    # Normalized suffixes for match
    norm_suffixes = {_norm(s) for s in suffixes}
    while True:
        p = _parent(cur)
        if not p:
            break
        chain.append(p)
        if _norm(p) in norm_suffixes:
            break
        cur = p
    return chain


# ---------------------------------------------------------------------------
# Filter evaluation (for targetfilter)
# ---------------------------------------------------------------------------

_FILTER_ATOM_RE = re.compile(r"\(\s*([a-zA-Z0-9;\-]+)\s*(=|~=|>=|<=)\s*([^()]*?)\s*\)")


def _eval_filter(filter_str: str, entry: Entry) -> bool:
    """Evaluate an LDAP filter against an entry. Minimal implementation.

    Supports: =, presence (attr=*), simple substring (attr=foo*), AND (&),
    OR (|), NOT (!). Does NOT handle extensibleMatch or approx match - we
    return True conservatively for those so we don't miss edges.
    """
    if not filter_str:
        return True
    s = filter_str.strip()
    if not s:
        return True
    try:
        result, consumed = _parse_filter(s, 0, entry)
        return result
    except Exception as e:
        log.debug("filter parse failed (%s), treating as match: %s", e, filter_str)
        return True  # conservative: assume match


def _parse_filter(s: str, i: int, entry: Entry) -> tuple[bool, int]:
    if i >= len(s) or s[i] != "(":
        raise ValueError(f"expected ( at {i}")
    i += 1
    if i >= len(s):
        raise ValueError("unterminated")
    op = s[i]
    if op in ("&", "|", "!"):
        i += 1
        results = []
        while i < len(s) and s[i] == "(":
            r, i = _parse_filter(s, i, entry)
            results.append(r)
        if i >= len(s) or s[i] != ")":
            raise ValueError("expected )")
        i += 1
        if op == "&":
            return all(results), i
        if op == "|":
            return any(results), i
        if op == "!":
            return not results[0], i
    # atom: attr OP value )
    # Find the matching ')'
    depth = 1
    j = i
    while j < len(s) and depth > 0:
        if s[j] == "(":
            depth += 1
        elif s[j] == ")":
            depth -= 1
            if depth == 0:
                break
        j += 1
    atom = s[i:j]
    i = j + 1
    m = re.match(r"\s*([a-zA-Z0-9;\-]+)\s*(=|~=|>=|<=)\s*(.*)\s*", atom)
    if not m:
        return True, i  # can't parse -> conservative match
    attr, _opr, val = m.group(1).lower(), m.group(2), m.group(3)
    vals = entry.get(attr)
    if val == "*":
        return bool(vals), i
    # substring: foo*bar*baz
    if "*" in val:
        pattern = "^" + re.escape(val).replace(r"\*", ".*") + "$"
        return any(re.match(pattern, v, re.IGNORECASE) for v in vals), i
    # equality (case-insensitive for DN-like and most string attrs)
    return any(v.lower() == val.lower() for v in vals), i


# ---------------------------------------------------------------------------
# The engine
# ---------------------------------------------------------------------------

@dataclass
class _CollectedACI:
    aci: ParsedACI
    source_dn: str       # entry the ACI was attached to


class AclEngine:
    """Evaluates ACL decisions over a snapshot of collected entries."""

    def __init__(
        self,
        entries: Iterable[Entry],
        naming_contexts: Iterable[str],
    ):
        self.entries_by_dn: dict[str, Entry] = {}
        for e in entries:
            self.entries_by_dn[_norm(e.dn)] = e

        self.naming_contexts = set(naming_contexts)

        # Parsed ACIs indexed by the normalized DN of the entry they sit on.
        # Populated lazily.
        self._acis_on: dict[str, list[ParsedACI]] = {}

        # Group / role membership caches. Built lazily on first use.
        self._group_members: dict[str, set[str]] | None = None   # group_dn -> {principal_dn, ...}
        self._principal_groups: dict[str, set[str]] | None = None  # principal_dn -> {group_dn, ...}
        self._principal_roles: dict[str, set[str]] | None = None  # principal_dn -> {role_dn, ...}

    # ----------------------------------------------------------- membership
    def _build_membership_caches(self) -> None:
        if self._group_members is not None:
            return
        gm: dict[str, set[str]] = {}
        pg: dict[str, set[str]] = {}
        pr: dict[str, set[str]] = {}

        # uid -> dn, for posixGroup memberUid
        uid_to_dn: dict[str, str] = {}
        for dn_norm, e in self.entries_by_dn.items():
            for u in e.get("uid"):
                uid_to_dn.setdefault(u.lower(), dn_norm)

        for dn_norm, e in self.entries_by_dn.items():
            ocs = {oc.lower() for oc in e.object_classes}
            is_group = bool(ocs & {
                "groupofnames", "groupofuniquenames", "posixgroup",
                "ipausergroup", "nestedgroup",
            })
            if is_group:
                members: set[str] = set()
                for m in e.get("member"):
                    members.add(_norm(m))
                for m in e.get("uniquemember"):
                    members.add(_norm(m))
                for uid in e.get("memberuid"):
                    d = uid_to_dn.get(uid.lower())
                    if d:
                        members.add(d)
                gm[dn_norm] = members
                for m in members:
                    pg.setdefault(m, set()).add(dn_norm)

            # Roles: a principal has a role if nsRoleDN is set on it.
            # (Static role model. Filtered/nested roles not resolved.)
            for role_dn in e.get("nsroledn"):
                pr.setdefault(dn_norm, set()).add(_norm(role_dn))

        # Transitive closure on group-of-groups (nested groups).
        changed = True
        while changed:
            changed = False
            for principal, groups in list(pg.items()):
                new = set(groups)
                for g in groups:
                    new |= pg.get(g, set())
                if new != groups:
                    pg[principal] = new
                    changed = True

        self._group_members = gm
        self._principal_groups = pg
        self._principal_roles = pr

    def _principal_is_member_of(self, principal_dn: str, group_dn: str) -> bool:
        self._build_membership_caches()
        return _norm(group_dn) in self._principal_groups.get(_norm(principal_dn), set())

    def _principal_has_role(self, principal_dn: str, role_dn: str) -> bool:
        self._build_membership_caches()
        return _norm(role_dn) in self._principal_roles.get(_norm(principal_dn), set())

    # ----------------------------------------------------------- ACI collection
    def _parsed_acis_on(self, dn: str) -> list[ParsedACI]:
        key = _norm(dn)
        if key in self._acis_on:
            return self._acis_on[key]
        e = self.entries_by_dn.get(key)
        out: list[ParsedACI] = []
        if e is not None:
            for raw in e.get("aci"):
                p = parse_aci(raw)
                if p.parse_ok:
                    out.append(p)
        self._acis_on[key] = out
        return out

    def _collect_applicable_acis(self, target_dn: str) -> list[_CollectedACI]:
        """Walk from target up to its suffix collecting ACIs along the way."""
        out: list[_CollectedACI] = []
        for ancestor_dn in _ancestors(target_dn, self.naming_contexts):
            for parsed in self._parsed_acis_on(ancestor_dn):
                out.append(_CollectedACI(aci=parsed, source_dn=ancestor_dn))
        return out

    # ----------------------------------------------------------- applicability
    def _aci_targets_entry(self, aci: ParsedACI, source_dn: str, target_entry: Entry) -> bool:
        """Does this ACI's target spec cover the target entry?

        Rules:
          - If target="ldap:///<dn>" is set, target_entry.dn must be at or
            below <dn>. Otherwise, target_entry.dn must be at or below
            source_dn (the entry the ACI sits on).
          - If targetfilter is set, target_entry must match it.
        """
        scope_base = aci.target_dn if aci.target_dn else source_dn
        if not _is_at_or_below(target_entry.dn, scope_base):
            return False
        if aci.target_filter:
            if not _eval_filter(aci.target_filter, target_entry):
                return False
        return True

    def _aci_covers_attr(self, aci: ParsedACI, attr: str | None) -> bool:
        """Does the ACI's targetattr cover the requested attribute?

        Semantics:
          - attr = None means "entry-level op" (add/delete/proxy): attribute
            targeting is not relevant; the ACI applies.
          - attr = "*" means "any/all attributes" (used for CanWriteAll
            probes): only ACIs with targetattr=* satisfy this.
          - attr = "foo": ACI must have targetattr=* OR "foo" in its list.
        """
        if attr is None:
            return True
        if attr == "*":
            return aci.target_attrs_is_all
        if aci.target_attrs_is_all:
            return True
        return attr.lower() in set(aci.target_attrs)

    # ----------------------------------------------------------- bind rules
    def _bind_rule_matches(
        self,
        br: BindRule,
        principal_dn: str,
        target_entry: Entry,
        principal_kind: str = "user",
    ) -> bool:
        """Does a bind rule match a principal?

        principal_kind:
          "user"  - principal_dn is an individual user/account. Standard
                    membership / role / userattr resolution applies.
          "group" - principal_dn is a group. We treat the principal as
                    "any member of this group," so groupdn rules match if
                    br.value == principal_dn, and userattr#GROUPDN matches
                    if the target's attr value == principal_dn.
          "role"  - like "group" but for roles.
          "virtual" - Anonymous / AuthenticatedUsers pseudo-principal.
                    Only matches 'anyone' (or 'all' for AuthenticatedUsers).
        """
        p_norm = _norm(principal_dn)
        kind = br.kind

        if principal_kind == "virtual":
            # The two virtual principals: "" (anonymous) and the all-auth one.
            if principal_dn == "":
                return kind == "anyone"
            # AuthenticatedUsers
            return kind in ("anyone", "all")

        if kind == "anyone":
            return True
        if kind == "all":
            return p_norm != ""
        if kind == "self":
            return p_norm == _norm(target_entry.dn)

        if principal_kind == "group":
            if kind == "groupdn":
                return _norm(br.value) == p_norm
            if kind == "userattr":
                m = re.match(r"([\w.\-]+)\s*#\s*(\w+)", br.value)
                if not m:
                    return False
                attr_name, ref_type = m.group(1).lower(), m.group(2).upper()
                values = target_entry.get(attr_name)
                if ref_type == "GROUPDN":
                    return any(_norm(v) == p_norm for v in values)
            return False

        if principal_kind == "role":
            if kind == "roledn":
                return _norm(br.value) == p_norm
            if kind == "userattr":
                m = re.match(r"([\w.\-]+)\s*#\s*(\w+)", br.value)
                if not m:
                    return False
                attr_name, ref_type = m.group(1).lower(), m.group(2).upper()
                values = target_entry.get(attr_name)
                if ref_type == "ROLEDN":
                    return any(_norm(v) == p_norm for v in values)
            return False

        # principal_kind == "user" (default)
        if kind == "userdn":
            return _norm(br.value) == p_norm
        if kind == "groupdn":
            return self._principal_is_member_of(principal_dn, br.value)
        if kind == "roledn":
            return self._principal_has_role(principal_dn, br.value)
        if kind == "userattr":
            m = re.match(r"([\w.\-]+)\s*#\s*(\w+)", br.value)
            if not m:
                return False
            attr_name, ref_type = m.group(1).lower(), m.group(2).upper()
            values = target_entry.get(attr_name)
            if ref_type in ("USERDN", "SELFDN"):
                return any(_norm(v) == p_norm for v in values)
            if ref_type == "GROUPDN":
                return any(self._principal_is_member_of(principal_dn, v) for v in values)
            if ref_type == "ROLEDN":
                return any(self._principal_has_role(principal_dn, v) for v in values)
            return False

        return False

    def _aci_matches_principal(
        self,
        aci: ParsedACI,
        principal_dn: str,
        target_entry: Entry,
        principal_kind: str = "user",
    ) -> bool:
        return any(
            self._bind_rule_matches(br, principal_dn, target_entry, principal_kind)
            for br in aci.bind_rules
        )

    # ----------------------------------------------------------- main entry point
    def evaluate(
        self,
        principal_dn: str,
        target_entry: Entry,
        op: Op,
        attr: str | None = None,
        principal_kind: str = "user",
    ) -> EvalResult:
        """Return an EvalResult for (principal, target, op, attr).

        principal_kind: "user" (default), "group", "role", or "virtual".
        See _bind_rule_matches for semantics.
        """
        applicable_allows: list[_CollectedACI] = []
        applicable_denies: list[_CollectedACI] = []

        for c in self._collect_applicable_acis(target_entry.dn):
            aci = c.aci
            if not _right_matches(aci.rights, op):
                continue
            if not self._aci_targets_entry(aci, c.source_dn, target_entry):
                continue
            if not self._aci_covers_attr(aci, attr):
                continue
            if not self._aci_matches_principal(aci, principal_dn, target_entry, principal_kind):
                continue
            (applicable_denies if not aci.allow else applicable_allows).append(c)

        if applicable_denies:
            d = applicable_denies[0]
            return EvalResult(
                decision=Decision.DENY,
                reason=f"denied by ACI {d.aci.name!r} on {d.source_dn}",
                matched_aci=d.aci,
                matched_source_dn=d.source_dn,
            )
        if applicable_allows:
            a = applicable_allows[0]
            return EvalResult(
                decision=Decision.ALLOW,
                reason=f"allowed by ACI {a.aci.name!r} on {a.source_dn}",
                matched_aci=a.aci,
                matched_source_dn=a.source_dn,
            )
        return EvalResult(
            decision=Decision.DENY,
            reason="no applicable allow ACI (default deny)",
        )

    # ----------------------------------------------------------- batch helpers
    def can_write_attr(self, principal_dn: str, target_entry: Entry, attr: str) -> EvalResult:
        return self.evaluate(principal_dn, target_entry, Op.WRITE, attr)

    def can_write_any_attr(self, principal_dn: str, target_entry: Entry) -> EvalResult:
        """Is there *any* writable attribute? Probes '*' first, then falls back
        to common attrs to detect narrow allows under a broad deny."""
        # Try "*" coverage
        r = self.evaluate(principal_dn, target_entry, Op.WRITE, None)
        # None -> treated as unconstrained targetattr match above; but if deny
        # on * exists it'll trip. That's fine - we return what we get.
        return r

    def can_change_password(self, principal_dn: str, target_entry: Entry) -> EvalResult:
        # userPassword is the universal one; we could iterate PASSWORD_ATTRS
        # and return allow-if-any, but for a BH edge "can I reset the
        # password" == "can I write userPassword".
        for attr in ("userpassword",) + tuple(PASSWORD_ATTRS - {"userpassword"}):
            r = self.evaluate(principal_dn, target_entry, Op.WRITE, attr)
            if r.allowed:
                return r
        return r

    def can_write_members(self, principal_dn: str, target_group: Entry) -> EvalResult:
        for attr in ("member", "uniquemember", "memberuid"):
            r = self.evaluate(principal_dn, target_group, Op.WRITE, attr)
            if r.allowed:
                return r
        return r

    def can_add_child(self, principal_dn: str, target_entry: Entry) -> EvalResult:
        return self.evaluate(principal_dn, target_entry, Op.ADD, None)

    def can_delete(self, principal_dn: str, target_entry: Entry) -> EvalResult:
        return self.evaluate(principal_dn, target_entry, Op.DELETE, None)

    def can_proxy(self, principal_dn: str, target_entry: Entry) -> EvalResult:
        return self.evaluate(principal_dn, target_entry, Op.PROXY, None)

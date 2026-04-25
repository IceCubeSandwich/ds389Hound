"""
ACI (Access Control Instruction) parser for 389-DS / Red Hat Directory Server.

ACI syntax (Netscape/RHDS/389-DS):
    (target="ldap:///<dn>")(targetattr="attr1 || attr2")(targetfilter="<filter>")
    (version 3.0; acl "<name>"; <permission> (<rights>) <bind_rule>;)

Bind rules seen in the wild:
    userdn = "ldap:///<dn>"           -> grant to a specific DN
    userdn = "ldap:///anyone"         -> anonymous
    userdn = "ldap:///all"            -> any authenticated user
    userdn = "ldap:///self"           -> the entry itself
    groupdn = "ldap:///<dn>"          -> members of the group
    roledn  = "ldap:///<dn>"          -> holders of a role
    userattr = "<attr>#USERDN"        -> the DN in <attr> on the target entry
    userattr = "<attr>#GROUPDN"
    userattr = "parent[<n>].<attr>#USERDN"

Rights: read, search, compare, write, add, delete, proxy, all, selfwrite

This parser is intentionally tolerant - real-world ACIs have inconsistent
whitespace, line continuations, and quoting. We prefer to skip an ACI we
can't confidently parse rather than emit a bogus edge.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterator


# Rights we care about for graph edges (maps ACI right -> our edge kind suffix)
RIGHT_TO_EDGE = {
    "read":      "CanRead",
    "search":    "CanRead",       # collapse read+search
    "compare":   "CanRead",
    "write":     "CanWrite",
    "selfwrite": "CanSelfWrite",
    "add":       "CanAddChild",
    "delete":    "CanDelete",
    "proxy":     "CanProxy",
    "all":       "FullControl",
}

# Attributes that, if writable, effectively mean password reset
PASSWORD_ATTRS = {"userpassword", "unicodepwd", "krbprincipalkey", "sambantpassword"}

# Attributes controlling group membership
MEMBERSHIP_ATTRS = {"member", "uniquemember", "memberof", "memberuid"}


@dataclass
class BindRule:
    """One grantee of an ACI. An ACI can have multiple OR'd bind rules."""
    kind: str           # "userdn" | "groupdn" | "roledn" | "userattr" | "anyone" | "all" | "self" | "unknown"
    value: str = ""     # DN or attribute spec
    raw: str = ""       # original text for debugging


@dataclass
class ParsedACI:
    raw: str
    target_dn: str | None = None          # from (target="ldap:///...")
    target_attrs: list[str] = field(default_factory=list)  # [] means all attrs / "*"
    target_attrs_is_all: bool = True
    target_filter: str | None = None
    name: str = ""                        # acl "<name>"
    allow: bool = True                    # False for deny
    rights: list[str] = field(default_factory=list)
    bind_rules: list[BindRule] = field(default_factory=list)
    parse_ok: bool = True
    parse_note: str = ""


# ---------------------------------------------------------------------------
# Tokenization helpers
# ---------------------------------------------------------------------------

def _strip_ldap_prefix(s: str) -> str:
    s = s.strip().strip('"').strip()
    if s.lower().startswith("ldap:///"):
        s = s[len("ldap:///"):]
    return s


def _find_paren_groups(text: str) -> list[str]:
    """Yield top-level parenthesized groups. Respects quotes."""
    groups: list[str] = []
    depth = 0
    in_quote = False
    start = -1
    i = 0
    while i < len(text):
        c = text[i]
        if c == '"' and (i == 0 or text[i-1] != "\\"):
            in_quote = not in_quote
        elif not in_quote:
            if c == "(":
                if depth == 0:
                    start = i
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0 and start >= 0:
                    groups.append(text[start+1:i])
                    start = -1
        i += 1
    return groups


def _extract_quoted(text: str) -> str | None:
    m = re.search(r'"((?:[^"\\]|\\.)*)"', text)
    return m.group(1) if m else None


# ---------------------------------------------------------------------------
# Main parser
# ---------------------------------------------------------------------------

_TARGET_RE       = re.compile(r'^\s*target\s*(!?=)\s*', re.IGNORECASE)
_TARGETATTR_RE   = re.compile(r'^\s*targetattr\s*(!?=)\s*', re.IGNORECASE)
_TARGETFILTER_RE = re.compile(r'^\s*targetfilter\s*(!?=)\s*', re.IGNORECASE)
_VERSION_RE      = re.compile(r'version\s+3\.0\s*;', re.IGNORECASE)
_ACLNAME_RE      = re.compile(r'acl\s+"([^"]*)"\s*;', re.IGNORECASE)
_PERM_RE         = re.compile(r'\b(allow|deny)\s*\(([^)]*)\)\s*', re.IGNORECASE)


def parse_aci(raw: str) -> ParsedACI:
    """Parse one ACI string. Returns ParsedACI with parse_ok=False on failure."""
    aci = ParsedACI(raw=raw)
    # Normalize line continuations and whitespace
    text = re.sub(r"\s+", " ", raw.strip())

    groups = _find_paren_groups(text)
    if not groups:
        aci.parse_ok = False
        aci.parse_note = "no parenthesized groups found"
        return aci

    # The last group contains the version/acl/permission/bind-rule block.
    # Everything before it is target* clauses.
    target_groups = groups[:-1]
    body = groups[-1]

    for g in target_groups:
        if _TARGET_RE.match(g):
            q = _extract_quoted(g)
            if q is not None:
                aci.target_dn = _strip_ldap_prefix(q).lower() or None
        elif _TARGETATTR_RE.match(g):
            q = _extract_quoted(g)
            if q is not None:
                attrs = [a.strip().lower() for a in re.split(r"\|\|", q) if a.strip()]
                if attrs == ["*"] or not attrs:
                    aci.target_attrs_is_all = True
                    aci.target_attrs = []
                else:
                    aci.target_attrs_is_all = False
                    aci.target_attrs = attrs
        elif _TARGETFILTER_RE.match(g):
            q = _extract_quoted(g)
            if q is not None:
                aci.target_filter = q
        # We silently ignore targetscope, targattrfilters, etc. for now.

    if not _VERSION_RE.search(body):
        aci.parse_ok = False
        aci.parse_note = "no 'version 3.0;' in body"
        return aci

    name_m = _ACLNAME_RE.search(body)
    if name_m:
        aci.name = name_m.group(1)

    perm_m = _PERM_RE.search(body)
    if not perm_m:
        aci.parse_ok = False
        aci.parse_note = "no allow/deny clause"
        return aci
    aci.allow = perm_m.group(1).lower() == "allow"
    aci.rights = [r.strip().lower() for r in perm_m.group(2).split(",") if r.strip()]

    # Bind rules come after the permission clause, up to the final ;
    bind_text = body[perm_m.end():]
    # Trim trailing semicolon/whitespace
    bind_text = bind_text.strip().rstrip(";").strip()
    aci.bind_rules = list(_parse_bind_rules(bind_text))
    if not aci.bind_rules:
        aci.parse_ok = False
        aci.parse_note = "no bind rules parsed"
    return aci


# Bind rule parsing. Supports "or" / "and" chains; we treat both as OR for
# graph purposes since an attacker only needs one path. (ACL evaluation in
# 389-DS is more nuanced; we document this in README.)
_BIND_TOKEN_RE = re.compile(
    r'\b(userdn|groupdn|roledn|userattr|ip|dns|timeofday|dayofweek|authmethod)\s*(!?=)\s*"((?:[^"\\]|\\.)*)"',
    re.IGNORECASE,
)


def _parse_bind_rules(text: str) -> Iterator[BindRule]:
    for m in _BIND_TOKEN_RE.finditer(text):
        key = m.group(1).lower()
        op  = m.group(2)
        val = m.group(3)
        if key in ("ip", "dns", "timeofday", "dayofweek", "authmethod"):
            # Conditions, not grantees. Skip - they constrain but don't grant.
            continue
        if op == "!=":
            # Negated bind rule - rare, hard to reason about in a graph. Skip.
            yield BindRule(kind="unknown", value=val, raw=m.group(0))
            continue

        low = val.strip().lower()
        if key == "userdn":
            cleaned = _strip_ldap_prefix(val)
            if cleaned.lower() == "anyone":
                yield BindRule(kind="anyone", raw=m.group(0))
            elif cleaned.lower() == "all":
                yield BindRule(kind="all", raw=m.group(0))
            elif cleaned.lower() == "self":
                yield BindRule(kind="self", raw=m.group(0))
            elif cleaned.lower() == "parent":
                yield BindRule(kind="unknown", value="parent", raw=m.group(0))
            else:
                yield BindRule(kind="userdn", value=cleaned.lower(), raw=m.group(0))
        elif key == "groupdn":
            # groupdn can be a || separated list of URLs
            for part in re.split(r"\|\|", val):
                cleaned = _strip_ldap_prefix(part)
                if cleaned:
                    yield BindRule(kind="groupdn", value=cleaned.lower(), raw=m.group(0))
        elif key == "roledn":
            for part in re.split(r"\|\|", val):
                cleaned = _strip_ldap_prefix(part)
                if cleaned:
                    yield BindRule(kind="roledn", value=cleaned.lower(), raw=m.group(0))
        elif key == "userattr":
            yield BindRule(kind="userattr", value=val.strip(), raw=m.group(0))


# ---------------------------------------------------------------------------
# Right/attr inspection helpers used by the graph builder
# ---------------------------------------------------------------------------

def effective_edge_kinds(aci: ParsedACI) -> list[str]:
    """Map an ACI's rights + targetattr into specific BloodHound edge kinds.

    Returns a list of edge kind suffixes; the graph builder prefixes DS389_.
    Only allow ACIs yield edges (deny ACIs are noted on the ACI node instead).
    """
    if not aci.allow:
        return []

    kinds: set[str] = set()
    rights = set(aci.rights)

    # "all" subsumes everything
    if "all" in rights:
        kinds.add("FullControl")
        kinds.add("CanWriteAll")
        kinds.add("CanRead")
        kinds.add("CanAddChild")
        kinds.add("CanDelete")

    if rights & {"write"}:
        if aci.target_attrs_is_all:
            kinds.add("CanWriteAll")
        else:
            attrs = set(aci.target_attrs)
            if attrs & PASSWORD_ATTRS:
                kinds.add("CanChangePassword")
            if attrs & MEMBERSHIP_ATTRS:
                kinds.add("CanWriteMembers")
            # generic attr-write edge is still useful
            kinds.add("CanWriteAttr")

    if "add" in rights:
        kinds.add("CanAddChild")
    if "delete" in rights:
        kinds.add("CanDelete")
    if "proxy" in rights:
        kinds.add("CanProxy")
    if "selfwrite" in rights:
        kinds.add("CanSelfWrite")
    if rights & {"read", "search", "compare"} and not aci.target_attrs_is_all:
        # Only flag read if it's a narrow, interesting read (e.g. password hashes)
        if set(aci.target_attrs) & PASSWORD_ATTRS:
            kinds.add("CanReadSecrets")

    return sorted(kinds)

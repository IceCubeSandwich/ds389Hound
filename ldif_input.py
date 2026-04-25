"""
Build a BloodHound OpenGraph payload from collected 389-DS entries.

Unlike the naive "one edge per allow-ACI" approach, this builder uses the
ACL engine (see acl_engine.py) to produce edges that reflect the server's
actual ACL decision — deny ACIs are honored, target/targetfilter scoping
is enforced, and group/role/userattr bind rules are resolved transitively.

Edge generation strategy
------------------------
For each allow-ACI discovered in the directory, we derive candidate
(principal, target) pairs from the ACI's bind rules and target scope,
then run each through the engine — which may return DENY if a deny ACI
higher or narrower contradicts the grant. Only ALLOW results become edges.

This is O(A * P * T) in the worst case where A is ACIs, P is principals
named in a single ACI, T is targets under its scope. In practice A is
small (hundreds), P is tiny (1-3), and T is bounded by the subtree under
the ACI's scope base. On a directory under a few thousand entries this
finishes in well under a second.
"""
from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from .aci import ParsedACI, parse_aci, PASSWORD_ATTRS, MEMBERSHIP_ATTRS
from .acl_engine import AclEngine, Op, _norm as norm_dn, _split_dn as split_dn_components
from .collector import CollectedData, Entry


log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

USER_OCS = {
    "person", "inetorgperson", "organizationalperson",
    "posixaccount", "account", "ipauser", "nsperson",
}
GROUP_OCS = {
    "groupofnames", "groupofuniquenames", "posixgroup",
    "groupofurls", "nestedgroup", "ipausergroup",
}
ROLE_OCS = {
    "nsroledefinition", "nssimpleroledefinition",
    "nscomplexroledefinition", "nsmanagedroledefinition",
    "nsfilteredroledefinition", "nsnestedroledefinition",
}
OU_OCS = {"organizationalunit", "organization", "domain", "dcobject", "container"}


def classify(entry: Entry) -> str:
    ocs = {oc.lower() for oc in entry.object_classes}
    if ocs & (GROUP_OCS | ROLE_OCS):
        return "Group"
    if ocs & USER_OCS:
        return "User"
    if ocs & OU_OCS:
        return "OU"
    return "Other"


def parent_dn(dn: str) -> str | None:
    parts = split_dn_components(dn)
    return ",".join(parts[1:]) if len(parts) > 1 else None


# ---------------------------------------------------------------------------
# OpenGraph primitives
# ---------------------------------------------------------------------------

@dataclass
class OGNode:
    id: str
    kinds: list[str]
    properties: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        props = {k: v for k, v in self.properties.items() if k != "objectid"}
        return {"id": self.id, "kinds": self.kinds[:3], "properties": props}


@dataclass
class OGEdge:
    start_id: str
    end_id: str
    kind: str
    properties: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "start": {"match_by": "id", "value": self.start_id},
            "end":   {"match_by": "id", "value": self.end_id},
            "properties": self.properties or {},
        }


# ---------------------------------------------------------------------------
# Capability probes. Each runs one engine.evaluate() call; a single ALLOW
# result produces one edge. The list is deliberately small — these are
# operations that have attack-graph value.
#
#     (probe_name,          op,         attr_or_None)
# ---------------------------------------------------------------------------

CAPABILITY_PROBES: list[tuple[str, Op, str | None]] = [
    # Attribute-scoped write probes
    ("change_password", Op.WRITE,  "userpassword"),
    ("write_member",    Op.WRITE,  "member"),
    ("write_unique",    Op.WRITE,  "uniquemember"),
    ("write_memberuid", Op.WRITE,  "memberuid"),
    # "write on every attribute" — only ACIs with targetattr=* satisfy this
    ("write_all",       Op.WRITE,  "*"),
    # Entry-level ops; attribute targeting doesn't apply
    ("add_child",       Op.ADD,    None),
    ("delete",          Op.DELETE, None),
    ("proxy",           Op.PROXY,  None),
    # NOTE: we intentionally do NOT probe "read userpassword". 389-DS
    # applies password policy restrictions that block password-hash reads
    # independent of the ACL — a * read ACI does not actually grant hash
    # access. Emitting CanReadSecrets based on ACI alone would be a
    # false positive. If you want to surface explicit password-read ACIs,
    # use --no-acl-engine.
]


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class GraphBuilder:
    def __init__(
        self,
        data: CollectedData,
        *,
        use_acl_engine: bool = True,
        max_targets_per_aci: int = 500,
    ):
        self.data = data
        self.use_acl_engine = use_acl_engine
        self.max_targets_per_aci = max_targets_per_aci

        self.nodes: dict[str, OGNode] = {}
        self.edges: list[OGEdge] = []
        self.dn_to_id: dict[str, str] = {}
        self.uid_to_id: dict[str, str] = {}

        self._edge_seen: set[tuple[str, str, str]] = set()
        self._engine: AclEngine | None = None

    # ------------------------------------------------------------ ids
    def _server_id(self) -> str:
        return f"ds389_server::{self.data.server_name.lower()}"

    def _node_id_for_dn(self, dn: str) -> str:
        return f"ds389::{norm_dn(dn)}"

    def _aci_node_id(self, owning_dn: str, aci_raw: str) -> str:
        h = hashlib.sha1(aci_raw.encode("utf-8", "replace")).hexdigest()[:12]
        return f"ds389_aci::{norm_dn(owning_dn)}::{h}"

    # ------------------------------------------------------------ engine
    def engine(self) -> AclEngine:
        if self._engine is None:
            self._engine = AclEngine(
                entries=self.data.entries,
                naming_contexts=self.data.naming_contexts,
            )
        return self._engine

    # ------------------------------------------------------------ edges
    def _add_edge(self, start_id: str, end_id: str, kind: str,
                  properties: dict[str, Any] | None = None) -> None:
        key = (start_id, end_id, kind)
        if key in self._edge_seen:
            return
        self._edge_seen.add(key)
        self.edges.append(OGEdge(
            start_id=start_id, end_id=end_id, kind=kind,
            properties=properties or {},
        ))

    # ------------------------------------------------------------ build
    def build(self) -> dict[str, Any]:
        self._server_node()
        for entry in self.data.entries:
            self._make_entry_node(entry)

        for entry in self.data.entries:
            self._make_structural_edges(entry)
            self._make_membership_edges(entry)
            self._emit_aci_forensic_nodes(entry)

        if self.use_acl_engine:
            self._emit_capability_edges_via_engine()
        else:
            log.warning("Engine disabled; capability edges reflect raw ACIs only")
            for entry in self.data.entries:
                self._emit_capability_edges_naive(entry)

        self._make_server_role_edges()

        return {
            "metadata": {"source_kind": "DS389"},
            "graph": {
                "nodes": [n.to_json() for n in self.nodes.values()],
                "edges": [e.to_json() for e in self.edges],
            },
        }

    # ------------------------------------------------------------ nodes
    def _server_node(self) -> None:
        sid = self._server_id()
        if sid in self.nodes:
            return
        self.nodes[sid] = OGNode(
            id=sid,
            kinds=["DS389_Server", "DS389_Base"],
            properties={
                "name": self.data.server_name,
                "displayname": self.data.server_name,
                "uri": self.data.server_uri,
                "vendor": self.data.vendor_name or "",
                "version": self.data.vendor_version or "",
            },
        )

    def _make_entry_node(self, entry: Entry) -> None:
        cls = classify(entry)
        nid = self._node_id_for_dn(entry.dn)
        self.dn_to_id[norm_dn(entry.dn)] = nid

        for uid in entry.get("uid"):
            self.uid_to_id.setdefault(uid.lower(), nid)

        if cls == "User":
            kinds = ["DS389_User", "DS389_Base"]
        elif cls == "Group":
            kinds = ["DS389_Group", "DS389_Base"]
        elif cls == "OU":
            if norm_dn(entry.dn) in {norm_dn(s) for s in self.data.naming_contexts}:
                kinds = ["DS389_Suffix", "DS389_Base"]
            else:
                kinds = ["DS389_OU", "DS389_Base"]
        else:
            kinds = ["DS389_Entry", "DS389_Base"]

        name = entry.first("cn") or entry.first("uid") or entry.first("ou") or entry.dn
        props: dict[str, Any] = {
            "name": name,
            "displayname": entry.first("displayname") or name,
            "distinguishedname": entry.dn,
            "objectclasses": entry.object_classes,
        }
        if cls == "User":
            props["uid"] = entry.first("uid") or ""
            props["mail"] = entry.first("mail") or ""
            props["uidnumber"] = entry.first("uidnumber") or ""
            lock = entry.first("nsaccountlock")
            props["enabled"] = not (lock and lock.lower() == "true")
            props["has_userpassword"] = bool(entry.get("userpassword"))
        if cls == "Group":
            props["gidnumber"] = entry.first("gidnumber") or ""
            props["membercount"] = (
                len(entry.get("member"))
                + len(entry.get("uniquemember"))
                + len(entry.get("memberuid"))
            )

        props = {k: v for k, v in props.items() if v not in ("", None)}
        self.nodes[nid] = OGNode(id=nid, kinds=kinds, properties=props)

        if "DS389_Suffix" in kinds:
            self._add_edge(nid, self._server_id(), "HostedOn")

    def _ensure_stub(self, dn: str, kinds: list[str]) -> str:
        nid = self.dn_to_id.get(norm_dn(dn))
        if nid is not None:
            return nid
        nid = self._node_id_for_dn(dn)
        self.nodes.setdefault(nid, OGNode(
            id=nid,
            kinds=kinds,
            properties={
                "name": dn,
                "distinguishedname": dn,
                "stub": True,
            },
        ))
        self.dn_to_id[norm_dn(dn)] = nid
        return nid

    def _virtual_principal(self, kind: str) -> str:
        vid = f"ds389_virtual::{kind}"
        if vid not in self.nodes:
            label = "Anonymous" if kind == "anyone" else "AuthenticatedUsers"
            self.nodes[vid] = OGNode(
                id=vid,
                kinds=["DS389_VirtualPrincipal", "DS389_Base"],
                properties={"name": label, "displayname": label},
            )
        return vid

    # ------------------------------------------------------------ structural
    def _make_structural_edges(self, entry: Entry) -> None:
        p = parent_dn(entry.dn)
        if not p:
            return
        parent_id = self.dn_to_id.get(norm_dn(p))
        child_id = self.dn_to_id.get(norm_dn(entry.dn))
        if parent_id and child_id:
            self._add_edge(parent_id, child_id, "Contains")

    def _make_membership_edges(self, entry: Entry) -> None:
        if classify(entry) != "Group":
            return
        group_id = self.dn_to_id[norm_dn(entry.dn)]
        for attr in ("member", "uniquemember"):
            for member_dn in entry.get(attr):
                mid = self.dn_to_id.get(norm_dn(member_dn))
                if mid is None:
                    mid = self._ensure_stub(member_dn, ["DS389_Entry", "DS389_Base"])
                self._add_edge(mid, group_id, "MemberOf")
        for uid in entry.get("memberuid"):
            mid = self.uid_to_id.get(uid.lower())
            if mid:
                self._add_edge(mid, group_id, "MemberOf")
        for role_dn in entry.get("nsrole"):
            mid = self.dn_to_id.get(norm_dn(role_dn))
            if mid:
                self._add_edge(mid, group_id, "MemberOf")

    # ------------------------------------------------------------ ACI nodes
    def _emit_aci_forensic_nodes(self, entry: Entry) -> None:
        for raw in entry.get("aci"):
            parsed = parse_aci(raw)
            if not parsed.parse_ok:
                continue
            aci_id = self._aci_node_id(entry.dn, raw)
            self.nodes[aci_id] = OGNode(
                id=aci_id,
                kinds=["DS389_ACI", "DS389_Base"],
                properties={
                    "name": parsed.name or f"aci on {entry.dn}",
                    "rights": parsed.rights,
                    "allow": parsed.allow,
                    "target_attrs": parsed.target_attrs or ["*"],
                    "target_filter": parsed.target_filter or "",
                    "raw": raw[:1000],
                    "owning_dn": entry.dn,
                },
            )
            entry_id = self.dn_to_id[norm_dn(entry.dn)]
            self._add_edge(entry_id, aci_id, "HasACI")

    # ------------------------------------------------------------ capabilities (engine)
    def _emit_capability_edges_via_engine(self) -> None:
        engine = self.engine()
        entries_by_norm: dict[str, Entry] = {norm_dn(e.dn): e for e in self.data.entries}

        n_probes = 0
        for owning_entry in self.data.entries:
            owning_dn_norm = norm_dn(owning_entry.dn)
            for raw in owning_entry.get("aci"):
                parsed = parse_aci(raw)
                if not parsed.parse_ok or not parsed.allow:
                    continue

                scope_base_norm = (
                    norm_dn(parsed.target_dn) if parsed.target_dn
                    else owning_dn_norm
                )
                candidate_targets = [
                    e for dn_norm, e in entries_by_norm.items()
                    if dn_norm == scope_base_norm
                    or dn_norm.endswith("," + scope_base_norm)
                ]
                if len(candidate_targets) > self.max_targets_per_aci:
                    log.info(
                        "ACI %r scope too broad (%d targets); truncating to %d",
                        parsed.name, len(candidate_targets), self.max_targets_per_aci,
                    )
                    candidate_targets = candidate_targets[: self.max_targets_per_aci]

                principals = list(self._candidate_principals(parsed, owning_entry))
                if not principals:
                    continue
                aci_fingerprint = parsed.name or f"aci@{owning_entry.dn}"

                for principal_dn, principal_node_id, principal_kind in principals:
                    for target_entry in candidate_targets:
                        target_id = self.dn_to_id.get(norm_dn(target_entry.dn))
                        if target_id is None or target_id == principal_node_id:
                            continue
                        self._probe_pair(
                            engine, principal_dn, principal_node_id, principal_kind,
                            target_entry, target_id, aci_fingerprint,
                        )
                        n_probes += 1

        log.info("Ran %d engine probes", n_probes)

    def _candidate_principals(
        self,
        aci: ParsedACI,
        owning_entry: Entry,
    ) -> Iterable[tuple[str, str, str]]:
        """Yield (principal_dn, principal_node_id, principal_kind) triples.

        principal_kind is the string the engine expects: "user", "group",
        "role", or "virtual".
        """
        for br in aci.bind_rules:
            if br.kind == "anyone":
                yield ("", self._virtual_principal("anyone"), "virtual")
            elif br.kind == "all":
                yield ("cn=authenticatedusers", self._virtual_principal("all"), "virtual")
            elif br.kind == "self":
                continue
            elif br.kind == "userdn":
                nid = self._ensure_stub(br.value, ["DS389_User", "DS389_Base"])
                yield (br.value, nid, "user")
            elif br.kind == "groupdn":
                nid = self._ensure_stub(br.value, ["DS389_Group", "DS389_Base"])
                yield (br.value, nid, "group")
            elif br.kind == "roledn":
                nid = self._ensure_stub(br.value, ["DS389_Group", "DS389_Base"])
                yield (br.value, nid, "role")
            elif br.kind == "userattr":
                m = re.match(r"([\w.\-]+)\s*#\s*(\w+)", br.value)
                if not m:
                    continue
                attr_name, ref_type = m.group(1).lower(), m.group(2).upper()
                if ref_type not in ("USERDN", "SELFDN", "GROUPDN", "ROLEDN"):
                    continue
                kind_map = {
                    "USERDN": "user", "SELFDN": "user",
                    "GROUPDN": "group", "ROLEDN": "role",
                }
                for v in owning_entry.get(attr_name):
                    nid = self.dn_to_id.get(norm_dn(v))
                    if nid:
                        yield (v, nid, kind_map[ref_type])

    def _probe_pair(
        self,
        engine: AclEngine,
        principal_dn: str,
        principal_node_id: str,
        principal_kind: str,
        target_entry: Entry,
        target_id: str,
        aci_name: str,
    ) -> None:
        results: dict[str, bool] = {}
        for probe_name, op, attr in CAPABILITY_PROBES:
            r = engine.evaluate(principal_dn, target_entry, op, attr, principal_kind)
            results[probe_name] = r.allowed

        if (results.get("write_all")
                and results.get("add_child")
                and results.get("delete")):
            self._add_edge(
                principal_node_id, target_id, "DS389_FullControl",
                {"via": aci_name},
            )

        if results.get("write_all"):
            self._add_edge(principal_node_id, target_id, "DS389_CanWriteAll",
                           {"via": aci_name})
        if results.get("change_password"):
            self._add_edge(principal_node_id, target_id, "DS389_CanChangePassword",
                           {"via": aci_name})
        if any(results.get(k) for k in ("write_member", "write_unique", "write_memberuid")):
            self._add_edge(principal_node_id, target_id, "DS389_CanWriteMembers",
                           {"via": aci_name})
        if results.get("add_child"):
            self._add_edge(principal_node_id, target_id, "DS389_CanAddChild",
                           {"via": aci_name})
        if results.get("delete"):
            self._add_edge(principal_node_id, target_id, "DS389_CanDelete",
                           {"via": aci_name})
        if results.get("proxy"):
            self._add_edge(principal_node_id, target_id, "DS389_CanProxy",
                           {"via": aci_name})

    # ------------------------------------------------------------ capabilities (naive fallback)
    def _emit_capability_edges_naive(self, entry: Entry) -> None:
        from .aci import effective_edge_kinds
        acis = entry.get("aci")
        if not acis:
            return
        target_entry_id = self.dn_to_id[norm_dn(entry.dn)]
        for raw in acis:
            parsed = parse_aci(raw)
            if not parsed.parse_ok or not parsed.allow:
                continue
            edge_kinds = effective_edge_kinds(parsed)
            if not edge_kinds:
                continue
            end_id = target_entry_id
            if parsed.target_dn:
                scoped = self.dn_to_id.get(norm_dn(parsed.target_dn))
                if scoped:
                    end_id = scoped
            for principal_dn, grantee_id, _kind in self._candidate_principals(parsed, entry):
                for ek in edge_kinds:
                    self._add_edge(grantee_id, end_id, f"DS389_{ek}",
                                   {"via": parsed.name or ""})

    # ------------------------------------------------------------ server roles
    def _make_server_role_edges(self) -> None:
        server_id = self._server_id()
        for entry in self.data.entries:
            dn_lower = entry.dn.lower()
            if dn_lower == "cn=config":
                root = entry.first("nsslapd-rootdn")
                if root:
                    rid = self.dn_to_id.get(norm_dn(root))
                    if rid is None:
                        rid = self._ensure_stub(root, ["DS389_User", "DS389_Base"])
                    self.nodes[rid].properties["is_directory_manager"] = True
                    self._add_edge(rid, server_id, "DS389_DirectoryManager")
            if "nsds5replicationagreement" in (oc.lower() for oc in entry.object_classes):
                bind_dn = entry.first("nsds5replicabinddn")
                if bind_dn:
                    bid = self.dn_to_id.get(norm_dn(bind_dn))
                    if bid is None:
                        bid = self._ensure_stub(bind_dn, ["DS389_User", "DS389_Base"])
                    self.nodes[bid].properties["is_replication_manager"] = True
                    self._add_edge(bid, server_id, "DS389_ReplicationBind",
                                   {"agreement_dn": entry.dn})

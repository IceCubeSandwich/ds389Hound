"""
LDAP collection from a 389 Directory Server instance.

Key 389-DS specifics this module handles:

* ACIs live in the ``aci`` attribute, which is OPERATIONAL. It is NOT returned
  by default - you must request it explicitly (or use the ``+`` all-ops marker).
  Per the 389-DS docs (howto-operationalattributes.html), operational attrs
  are only returned when asked for.

* Naming contexts (suffixes) are discovered from the Root DSE under
  ``namingContexts``. 389-DS also exposes ``cn=config``, ``cn=schema``, and
  ``o=NetscapeRoot`` as separate suffixes on most installs - we collect from
  each discoverable suffix the bind DN can read.

* Password attributes worth flagging: ``userPassword`` (389-DS native),
  ``krbPrincipalKey`` (FreeIPA layered on top of 389-DS), ``sambaNTPassword``.

* Group object classes: ``groupOfNames`` (uses ``member``),
  ``groupOfUniqueNames`` (uses ``uniqueMember``), ``posixGroup`` (uses
  ``memberUid``, which is a *username string*, not a DN - we resolve these).
  Nested roles via ``nsRoleDefinition`` are also surfaced.
"""
from __future__ import annotations

import logging
import ssl
from dataclasses import dataclass, field
from typing import Iterable

try:
    import ldap3
    from ldap3 import Server, Connection, ALL, SUBTREE, BASE, Tls
    from ldap3.core.exceptions import LDAPException
except ImportError:  # pragma: no cover - we want a friendly error at runtime
    ldap3 = None


log = logging.getLogger(__name__)


# Attributes we always want. '+' pulls operational attrs including `aci`, but
# not every 389-DS deployment honors '+' for non-Directory Manager binds, so
# we also list `aci`, `nsRoleDN`, and friends explicitly.
DEFAULT_ATTRS = [
    "*",
    "+",
    "aci",
    "nsRoleDN",
    "nsAccountLock",
    "creatorsName",
    "modifiersName",
    "createTimestamp",
    "modifyTimestamp",
    "entryUUID",
]


@dataclass
class Entry:
    """One LDAP entry, normalized."""
    dn: str
    object_classes: list[str] = field(default_factory=list)
    attrs: dict[str, list[str]] = field(default_factory=dict)

    def get(self, attr: str) -> list[str]:
        return self.attrs.get(attr.lower(), [])

    def first(self, attr: str) -> str | None:
        vals = self.get(attr)
        return vals[0] if vals else None


@dataclass
class CollectedData:
    server_uri: str
    server_name: str               # extracted from URI for the DS389_Server node id
    vendor_name: str | None = None
    vendor_version: str | None = None
    naming_contexts: list[str] = field(default_factory=list)
    entries: list[Entry] = field(default_factory=list)


class LDAPCollector:
    def __init__(
        self,
        uri: str,
        bind_dn: str | None = None,
        bind_password: str | None = None,
        use_starttls: bool = False,
        validate_cert: bool = True,
        page_size: int = 500,
        search_base: str | None = None,
    ):
        if ldap3 is None:
            raise RuntimeError("ldap3 is required: pip install ldap3")
        self.uri = uri
        self.bind_dn = bind_dn
        self.bind_password = bind_password
        self.use_starttls = use_starttls
        self.validate_cert = validate_cert
        self.page_size = page_size
        self.search_base_override = search_base
        self._conn: Connection | None = None

    # ------------------------------------------------------------------ conn
    def connect(self) -> None:
        tls = None
        if self.uri.lower().startswith("ldaps://") or self.use_starttls:
            tls = Tls(
                validate=ssl.CERT_REQUIRED if self.validate_cert else ssl.CERT_NONE
            )
        server = Server(self.uri, get_info=ALL, tls=tls)
        conn = Connection(
            server,
            user=self.bind_dn,
            password=self.bind_password,
            auto_bind=False,
            raise_exceptions=True,
            receive_timeout=30,
        )
        if self.use_starttls and not self.uri.lower().startswith("ldaps://"):
            conn.open()
            conn.start_tls()
        conn.bind()
        log.info("Bound to %s as %s", self.uri, self.bind_dn or "(anonymous)")
        self._conn = conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.unbind()
            except LDAPException:
                pass
            self._conn = None

    # ------------------------------------------------------------------ rootDSE
    def read_root_dse(self) -> dict[str, list[str]]:
        assert self._conn is not None
        self._conn.search(
            search_base="",
            search_filter="(objectClass=*)",
            search_scope=BASE,
            attributes=[
                "namingContexts", "vendorName", "vendorVersion",
                "supportedLDAPVersion", "supportedControl",
                "defaultnamingcontext",
            ],
        )
        if not self._conn.entries:
            return {}
        e = self._conn.entries[0]
        out: dict[str, list[str]] = {}
        for a in e.entry_attributes:
            try:
                out[a.lower()] = [str(v) for v in e[a].values]
            except Exception:
                pass
        return out

    # ------------------------------------------------------------------ search
    def search_suffix(self, base_dn: str, attrs: list[str] | None = None) -> Iterable[Entry]:
        assert self._conn is not None
        attrs = attrs or DEFAULT_ATTRS
        # Use paged search to handle large trees
        generator = self._conn.extend.standard.paged_search(
            search_base=base_dn,
            search_filter="(objectClass=*)",
            search_scope=SUBTREE,
            attributes=attrs,
            paged_size=self.page_size,
            generator=True,
        )
        for rec in generator:
            if rec.get("type") != "searchResEntry":
                continue
            dn = rec.get("dn") or ""
            raw = rec.get("attributes", {}) or {}
            # Normalize: ldap3 gives us mixed-case keys, lists of str/bytes
            norm: dict[str, list[str]] = {}
            for k, v in raw.items():
                key = k.lower()
                if not isinstance(v, list):
                    v = [v]
                norm[key] = [
                    val.decode("utf-8", "replace") if isinstance(val, bytes) else str(val)
                    for val in v
                ]
            ocs = norm.get("objectclass", [])
            yield Entry(dn=dn, object_classes=ocs, attrs=norm)

    # ------------------------------------------------------------------ driver
    def collect(self) -> CollectedData:
        self.connect()
        try:
            rdse = self.read_root_dse()
            naming = rdse.get("namingcontexts", [])
            if self.search_base_override:
                naming = [self.search_base_override]

            from urllib.parse import urlparse
            parsed = urlparse(self.uri)
            server_host = parsed.hostname or self.uri

            data = CollectedData(
                server_uri=self.uri,
                server_name=server_host,
                vendor_name=(rdse.get("vendorname") or [None])[0],
                vendor_version=(rdse.get("vendorversion") or [None])[0],
                naming_contexts=list(naming),
            )

            # Always try cn=config too - it holds root DN config and replication
            # manager accounts, which are very high-value. If we can't read it,
            # no harm done.
            suffixes = list(naming)
            if "cn=config" not in [s.lower() for s in suffixes]:
                suffixes.append("cn=config")

            seen_dns: set[str] = set()
            for suffix in suffixes:
                try:
                    log.info("Enumerating suffix: %s", suffix)
                    for entry in self.search_suffix(suffix):
                        key = entry.dn.lower()
                        if key in seen_dns:
                            continue
                        seen_dns.add(key)
                        data.entries.append(entry)
                except LDAPException as e:
                    log.warning("Suffix %s failed: %s", suffix, e)

            log.info("Collected %d entries across %d suffixes",
                     len(data.entries), len(suffixes))
            return data
        finally:
            self.close()

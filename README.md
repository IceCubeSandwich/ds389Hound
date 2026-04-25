# ds389hound

A [BloodHound OpenGraph](https://bloodhound.specterops.io/opengraph/developer/schema)
collector for [389 Directory Server](https://www.port389.org/) (also the LDAP
backend behind FreeIPA, Red Hat IDM, and Red Hat Directory Server).

Enumerates users, groups, OUs, replication agreements, and — most usefully —
parses Netscape/RHDS-style **ACIs** into capability edges you can actually
Cypher over in BloodHound CE.

## ACL evaluation (what makes the edges trustworthy)

By default ds389hound evaluates ACL decisions **client-side** using the
same algorithm the 389-DS server uses, ported to Python from the Red Hat
Directory Server documentation:

1. For each candidate `(principal, target_entry, attr, op)` tuple, walk
   from the target up to the naming context, collecting every ACI along
   the way.
2. Filter to ACIs where: the right is in the ACI's rights list (or `all`);
   the target DN is at-or-below the ACI's `target=` scope; the attr
   matches `targetattr=`; the target matches `targetfilter=`; and at
   least one bind rule resolves to the principal (with transitive group
   and role membership expansion).
3. Apply precedence: **any applicable DENY → denied**, else any applicable
   ALLOW → allowed, else default deny.

The upshot: if a deny ACI on a specific VIP entry contradicts a broad
helpdesk-allow at the suffix, no graph edge is emitted for that VIP.
Contrast SharpHound, which emits every matching ACE and relies on the
analyst to think about inherited denies.

Pass `--no-acl-engine` to fall back to naive "one edge per allow ACI"
behavior (helpful for debugging which ACIs are being parsed).

## Install

```bash
pip install -e .
```

## Usage

### Live LDAP

```bash
# Authenticated - usual collection mode
ds389hound --uri ldaps://ds.example.com:636 \
           -D "cn=Directory Manager" -W \
           -o out.json --zip

# StartTLS on port 389 with an unprivileged bind
ds389hound --uri ldap://ds.example.com \
           -D "uid=recon,ou=people,dc=example,dc=com" -W \
           --starttls \
           -o out.json

# Anonymous (many 389-DS installs allow anon read of the DIT)
ds389hound --uri ldap://ds.example.com --starttls -o out.json
```

### Offline LDIF (from `db2ldif`, `dsconf backup`, or a captured dump)

```bash
ds389hound --ldif /path/to/backup.ldif -o out.json --zip
```

Then upload the `.json` or `.zip` in BloodHound via **Administration → File
Ingest**.

## Graph model

### Nodes

| Kind | Source |
|---|---|
| `DS389_Server` | One per collection (from the connection URI) |
| `DS389_Suffix` | Each entry in RootDSE `namingContexts` |
| `DS389_OU` | `organizationalUnit` / `organization` / `domain` / container entries |
| `DS389_User` | `person` / `inetOrgPerson` / `posixAccount` / `account` / `ipaUser` |
| `DS389_Group` | `groupOfNames` / `groupOfUniqueNames` / `posixGroup` / `nsRoleDefinition` |
| `DS389_ACI` | Synthetic node per non-trivial ACI (for forensics / audit) |
| `DS389_VirtualPrincipal` | `Anonymous` and `AuthenticatedUsers` pseudo-principals |

All nodes also carry the secondary kind `DS389_Base` so you can query "all
389-DS objects" with `MATCH (n:DS389_Base)`.

### Edges

Structural:

| Kind | Meaning |
|---|---|
| `Contains` | parent → child in the DIT |
| `HostedOn` | Suffix → Server |
| `MemberOf` | User/Group → Group (resolves `member`, `uniqueMember`, `memberUid`, `nsRole`) |
| `HasACI` | Entry → synthetic ACI node |

Capability edges (derived from `allow`-rule ACIs):

| Kind | Triggered by |
|---|---|
| `DS389_FullControl` | `allow (all)` with `targetattr="*"` |
| `DS389_CanWriteAll` | `allow (write)` with `targetattr="*"` |
| `DS389_CanWriteAttr` | `allow (write)` with scoped `targetattr` |
| `DS389_CanChangePassword` | write on `userPassword`, `krbPrincipalKey`, `sambaNTPassword`, `unicodePwd` |
| `DS389_CanWriteMembers` | write on `member` / `uniqueMember` / `memberUid` / `memberOf` |
| `DS389_CanAddChild` | `allow (add)` |
| `DS389_CanDelete` | `allow (delete)` |
| `DS389_CanProxy` | `allow (proxy)` — proxied-auth capability |
| `DS389_CanSelfWrite` | `allow (selfwrite)` on group membership attrs |
| `DS389_DirectoryManager` | Principal matches `nsslapd-rootdn` on `cn=config` |
| `DS389_ReplicationBind` | Principal is in `nsDS5ReplicaBindDN` of a replication agreement — the 389-DS analog of DCSync |

`CanReadSecrets` (read of password hashes) is intentionally NOT emitted:
389-DS applies password-policy restrictions that block hash readback
independent of the ACL, so an ACI that would otherwise grant read on
`userPassword` doesn't actually expose the hash. Use `--no-acl-engine`
if you specifically want to surface ACIs that grant this right for audit
purposes.

Broad `allow (read)` on `targetattr="*"` is intentionally **not** emitted —
most 389-DS installs default to anonymous read of the DIT, so those edges
would dominate the graph to no useful end.

## What this collector does *not* model (limitations)

The ACL engine honors 389-DS semantics for: target / targetattr / targetfilter
scoping, subtree inheritance, `userdn` / `groupdn` / `roledn` / `userattr`
bind rules with transitive nested-group resolution, the precedence rule
(deny-beats-allow then default-deny), and group-principal mode (edges
landing on groups are evaluated as if the principal were "any member of
this group"). What it still doesn't model:

* **`targattrfilters`.** Per-value write restrictions (e.g. "can set
  `nsRoleDN` but only to certain values") are ignored — the engine may
  return ALLOW where the server would DENY a specific value. This is a
  false-positive direction, which is the safer way to err for an attack
  graph (a defender reviewing the edge finds it over-broad; a red-teamer
  attempting to use it hits the targattrfilter and backs off).
* **`targetscope=onelevel` / `base`.** Treated as subtree (the default).
* **IP / authmethod / timeofday / dayofweek** bind conditions are parsed
  but not evaluated — we don't know the client context at collection time.
* **Dynamic groups (`groupOfURLs` / `memberURL`).** Static membership only.
* **CoS (Class of Service).** Virtual-attribute generation is not simulated.
* **Negated bind rules (`!=`).** Dropped conservatively.
* **Boolean bind rule expressions** with AND/OR/NOT across multiple
  keywords: treated as OR (permissive). Real directories almost never
  combine bind rules with `and`; when they do, the edge may show as
  reachable when it isn't.

## Operational notes

* **`aci` is an operational attribute.** Per the
  [389-DS operational attributes howto](https://www.port389.org/docs/389ds/howto/howto-operationalattributes.html),
  it is not returned by a default search. This collector requests `*`, `+`,
  and `aci` explicitly on every search.
* **Reading `cn=config` requires privilege.** Most of the juicy findings
  (the rootdn, replication manager creds) come from there. If the bind DN
  can't read it, you still get the DIT — just without the server-role
  edges.
* **Suffix discovery.** We read `namingContexts` from the RootDSE and
  enumerate each one, plus `cn=config`. Override with `-b <base>` to scope.
* **FreeIPA / Red Hat IDM.** Works, but IPA layers its own ACIs on top of
  389-DS; the graph you get reflects the 389-DS view, not IPA's
  permission-and-privilege abstraction.

## Example Cypher

After ingest:

```cypher
// Every principal that can reset someone's password
MATCH p = (src)-[:DS389_CanChangePassword|DS389_CanWriteAll|DS389_FullControl]->(tgt)
RETURN p

// Shortest path from any 389-DS user to the Directory Manager role
MATCH p = shortestPath(
  (u:DS389_User)-[*1..8]->(s:DS389_Server)
)
WHERE ANY(r IN relationships(p) WHERE type(r) = 'DS389_DirectoryManager')
RETURN p

// Who can pull the replication changelog (DCSync-equivalent)
MATCH (p)-[:DS389_ReplicationBind]->(s:DS389_Server)
RETURN p, s

// Groups writable by low-privilege users
MATCH (low:DS389_User)-[:MemberOf*1..3]->(:DS389_Group)
     -[:DS389_CanWriteMembers|DS389_CanWriteAll]->(g:DS389_Group)
RETURN low.name, g.name
```

## Testing

```bash
python tests/test_basic.py              # 15 unit + integration tests
python tests/validate_schema.py out.json  # validate against OpenGraph schema
```

## License

MIT.

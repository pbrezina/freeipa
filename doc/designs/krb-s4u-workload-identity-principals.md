# Ephemeral Kerberos S4U Workload Identity Principals

## Overview

Agentic AI workloads need to access resources on behalf of users without losing
the identity of the service performing the work. This design introduces
ephemeral Kerberos workload identity principals to preserve both identities
when crossing from OAuth2 into a Kerberized environment.

A workload identity principal represents a workload acting on behalf of an
existing IPA user. It has a distinct Kerberos name but inherits the user's
authorization identity and permissions. The initial goal is **auditing, not
privilege separation**. OAuth2-like scopes that restrict a workload identity's
permissions will be considered later.

This design builds on [S4U2Self X.509 service attestation](krb-s4u-x509-assertion.md)
and [Kerberos constrained delegation](rbcd.md). Companion work in
[SSSD PR #9104](https://github.com/SSSD/sssd/pull/9104) enables workload identity
resolution and SSH session integration.

## Use Cases

### Agentic AI workload accessing a Kerberized resource

Alice asks an AI agent to investigate a problem on a server. The agent invokes
an MCP server, which needs to connect to that server over SSH.

In the OAuth2 environment:

- The MCP server may use SPIFFE/SPIRE to establish its workload identity.
- An OAuth2 on-behalf-of (OBO) token represents the MCP server acting for Alice.

The SSH server accepts Kerberos, not OAuth2. The available Kerberos identities
otherwise lose one side of that relationship:

| Authentication choice | What the target can identify |
| --- | --- |
| MCP service principal | The MCP server, but not the user it acts for |
| Ordinary S4U ticket for Alice | Alice, but not the full originating workload context |
| Workload identity principal | A distinct workload session, its acting service, and Alice |

The MCP server obtains a workload identity ticket and uses it to access SSH.
Alice retains her normal permissions, while audit records can distinguish this
workload's activity from her own sessions and from other workloads acting for
her.

### Following the activity across services

The workload may access more than one Kerberized resource, including services
reached from the SSH host. Its workload identity and originating context must
remain available so that these operations can be correlated with the original
request. The mechanism for propagating context into newly acquired tickets
remains TODO.

## How to Use

The proposed workflow is:

1. An administrator enables the MCP service to request workload identity
   tickets, configures trusted OAuth2 token validation, and grants the necessary
   constrained delegation permissions.
2. For SSH targets, the administrator enables workload identity support in SSSD.
3. The MCP service obtains an OBO token identifying the user and acting workload.
4. The service presents the token in an MCP X.509 attestation through S4U2Self.
   The request identifies the original user, not a preselected workload identity
   principal.
5. FreeIPA validates the attestation and OBO token, resolves the user, and issues
   a ticket to the requesting service under a newly generated workload identity
   principal.
6. The service uses S4U2Proxy to obtain a ticket for an allowed target, such as
   SSH, and authenticates using the workload identity.

For an SSH session, SSSD resolves the workload identity to the user's UID, GID,
and supplementary groups while preserving the workload identity username. It
substitutes `sss-confined-shell` for the user's normal shell. This provides an
integration point for recording commands and, later, authorizing individual
commands.

Exact administration commands and OAuth2 configuration are TODO.

### Python service API

Applications use `ipalib.workload_identity` to acquire and use a workload
identity without handling attestation certificates, GSSAPI credentials, or
credential caches themselves:

```python
from ipalib.workload_identity import acquire_kerberos_workload_identity

with acquire_kerberos_workload_identity(
    user="alice@EXAMPLE.COM",
    service_pubkey="/certs/mcp.crt",
    keytab_path="/certs/mcp.keytab",
    oauth2_token=token,
    service_request_id="request-123",
    metadata={"agent": "assistant", "session_id": "123"},
) as identity:
    ssh.connect(
        hostname="server.example.com",
        username=identity.principal,
        gss_auth=True,
    )
```

The API is:

```python
def acquire_kerberos_workload_identity(
    user: str,
    service_pubkey,
    *,
    oauth2_token: str,
    service_request_id: str,
    metadata: Mapping[str, str] | None = None,
    keytab_path: str | None = None,
) -> IPAWorkloadIdentity:
    ...
```

- The service must already have acquired its TGT. Its principal is inferred
  from those credentials; this API does not perform a separate `kinit`.
- `user` is the realm-qualified original user principal.
- `service_pubkey` accepts a cryptography public-key object or a path to a PEM
  public-key or certificate file.
- `oauth2_token` is a required, non-empty raw OAuth2 user or OBO token string,
  not an HTTP `Bearer ` header. Its contents are carried without modification.
- `service_request_id` is a required non-empty string identifying the
  originating service request. It is authenticated and encrypted alongside
  the token, independently of customer metadata.
- `metadata` is an optional string-to-string mapping. Keys are non-empty and
  case-sensitive; values may be empty. Keys and values preserve their exact
  Unicode spelling, without normalization. NUL characters and invalid UTF-8
  are rejected. Characters such as `=` and newlines need no escaping.
  `None` and an empty mapping both omit metadata.
- Construction snapshots metadata and checks inputs and the complete encoded
  size without acquiring credentials or accessing files. The object releases
  its token and metadata references after certificate construction, including
  failures. Python does not guarantee erasure of immutable strings or bytes.
- `keytab_path` identifies the service keytab used for attestation signing.
  When omitted, the default keytab is used.
- Entering the context obtains S4U2Self credentials and makes them available to
  Kerberos-aware clients for the duration of the block.
- `acquire_kerberos_workload_identity` is a factory for the single-use
  `IPAWorkloadIdentity` context manager. Its constructor performs no acquisition;
  `__enter__` acquires credentials and returns the identity itself, and
  `__exit__` cleans up owned resources.
- `IPAWorkloadIdentity` initially exposes only `principal`, the actual principal
  string returned by the KDC, as a read-only property after successful entry.
  Callers do not construct the workload identity principal name.

On exit, the context restores the previous credential-cache selection, destroys
its temporary cache and the S4U tickets stored there, releases its owned GSSAPI
credentials, and removes temporary files. Cleanup runs on normal exit,
exceptions, and partial acquisition failure. The service's original TGT and
cache are left intact. Local credential destruction does not revoke copies
elsewhere or terminate already-established authenticated sessions.

A separate temporary cache is an internal development workaround for an MIT
Kerberos issue, not part of the public API. During development it is selected
through the process-wide `KRB5CCNAME` environment variable, so impersonation
contexts must not overlap across threads or asynchronous tasks. The workaround
will be removed before production without changing the application-facing API.

## Design

### Scope

- Only users in the local IPA realm are supported.
- A workload identity is a virtual Kerberos identity, not a persistent LDAP
  account.
- Workload identity tickets are obtained through validated protocol transition,
  not by giving the workload identity a password or keytab.
- Workload identities initially receive the same permissions and privileges as
  their users.
- Scope-based restrictions are future work.

Trusted AD users are not supported. Their S4U tickets are issued by their home
realm's KDC, and Active Directory does not implement this extension.

SPIFFE/SPIRE is background workload infrastructure, not a replacement for
Kerberos service authentication in this design.

### Certificate extension OID

FreeIPA allocates `2.16.840.1.113730.3.8.15.3.7` to
`id-ce-workloadIdentityContext` under its Kerberos certificate-extension
namespace. The extension carries an encrypted envelope for workload identity
context. Its metadata is public; the context payload is encrypted. This is
distinct from the existing service issuer binding, which identifies the
attesting principal and Kerberos key.

### Encryption key derivation

The selected service keytab key is input to HKDF-SHA256:

```
salt   = UTF8("workload_identity-encryption-v1")
info   = UTF8(issuerPrincipal) || NUL || uint32_be(enctype) || uint32_be(kvno)
length = 32 bytes
```

`issuerPrincipal` is the exact escaped principal string in the issuer-binding
extension, not a re-serialized name. The result is an AES-256-GCM key. The
distinct salt separates encryption from attestation signing. Python and the
KDB use the same derivation regardless of the signing algorithm.

Existing key selection is unchanged. AES-128 source keys remain supported
outside FIPS mode; expanding them to 32 bytes does not increase their entropy
or provide the conservative AES-256 post-quantum confidentiality margin.
Compromise of a source key permits decryption of recorded contexts using that
key version: this mechanism does not provide forward secrecy.

### Encrypted context format and processing

The DER value of `id-ce-workloadIdentityContext` is:

```asn1
EncryptedWorkloadContext ::= SEQUENCE {
    version              INTEGER (0),
    encryptionAlgorithm  AlgorithmIdentifier,
    encryptedData        OCTET STRING
}
```

Version 0 supports only RFC 5084 `id-aes256-GCM`
(`2.16.840.1.101.3.4.1.46`). Its AlgorithmIdentifier parameters are
`GCMParameters`, containing a fresh cryptographically random 12-byte nonce and
an explicitly encoded `aes-ICVlen` of 16 bytes. The RFC's default 12-byte ICV
is not accepted. `encryptedData` contains the ciphertext immediately followed
by the 16-byte authentication tag. No secret key is included in the certificate.

The key identifiers come from the existing issuer-binding extension. Algorithm
selection is an allowlist, not an instruction to instantiate an arbitrary
cipher named by a certificate.

Additional authenticated data (AAD) is the DER encoding of:

```asn1
WorkloadContextAAD ::= SEQUENCE {
    version              INTEGER (0),
    encryptionAlgorithm  AlgorithmIdentifier,
    issuerBinding        OCTET STRING,
    serialNumber         INTEGER,
    validity             SEQUENCE {
        notBefore        Time,
        notAfter         Time
    },
    subject              Name,
    subjectAltName       OCTET STRING
}
```

The algorithm identifier is copied from the encrypted envelope, including its
parameters. `issuerBinding` and `subjectAltName` contain the DER extension
values, without the outer X.509 Extension wrapper. For legacy certificates
without a SAN, `subjectAltName` is an empty OCTET STRING; the subject name is
still authenticated. Serial, validity, and subject are copied from the
certificate, using the X.509 UTC/GeneralizedTime encoding at second precision.
These rules bind the encrypted payload to its issuer, user, and certificate.

The Python workload builder always includes the extension before signing.
After verifying certificate validity, signature, registered service key, and
issuer binding, the KDB decrypts and authenticates the context before resolving
the user and issuing a workload identity. Missing or duplicate extensions,
unsupported versions or algorithms, non-DER/trailing data, invalid parameters,
and authentication failures reject issuance. SSH and OIDC context handling is
unchanged. This strict path applies to the TGS attestation exchange, not the
existing AS realm-discovery path.

The plaintext is DER-encoded separately from the encrypted envelope:

```asn1
WorkloadMetadataEntry ::= SEQUENCE {
    key                  UTF8String,
    value                UTF8String
}

WorkloadMetadata ::= SEQUENCE OF WorkloadMetadataEntry

WorkloadIdentityContext ::= SEQUENCE {
    version              INTEGER (1),
    oauth2Token          OCTET STRING,
    serviceRequestId     UTF8String,
    metadata             [0] EXPLICIT WorkloadMetadata OPTIONAL
}
```

The plaintext version is independent of the envelope version. The token is
encoded as UTF-8 bytes and treated as opaque text, without requiring JWT
format. It must be non-empty and NUL-free; HTTP `Bearer ` prefixes are
rejected case-insensitively. Metadata uses the input rules described above.
The request identifier is non-empty, NUL-free UTF-8 text. Plaintext version 1
requires it; version 0 attestations without a request identifier are rejected.
The Python encoder sorts metadata entries by UTF-8 key bytes for deterministic
output and omits empty metadata. The KDB accepts entries in any order, but
rejects duplicate keys. Metadata is a standalone ASN.1 type, independent of
the token-bearing context.

The entire encoded plaintext, including DER overhead, is limited to 16 KiB.
No fields are truncated. The KDB rejects empty legacy plaintext, missing or
empty tokens or request identifiers, unsupported plaintext versions,
invalid UTF-8, NUL characters,
empty metadata keys, duplicate keys, and non-DER or trailing data. Parsing
occurs only after GCM authentication succeeds.

Decrypted context and derived keys are not logged. The KDB clears temporary
plaintext, DER re-encoding buffers, parsed token and metadata storage, and
derived encryption-key buffers on cleanup, including partial decoding errors.

Random GCM nonces must not repeat under one derived key. Rotate the service
key before reaching the GCM random-nonce invocation limit (at most 2^32
encryptions per key, aggregated across all holders); deployments should stay
well below that limit. This foundation adds neither a distributed invocation
counter nor replay detection. The normal request and certificate freshness
checks remain necessary.

Updated producers and KDB plugins must be deployed together: the new KDB
rejects legacy workload attestations without the extension. Older KDB plugins
do not enforce its meaning and must not be used for exchanges that rely on it.
The version-1 plaintext also requires coordinated producer/consumer updates:
neither side accepts the other's earlier plaintext format.

### Trust model and OAuth2 validation

**FreeIPA must validate the OAuth2 OBO token. A service's assertion that it has
authenticated the user is not sufficient.**

Before issuing a workload identity ticket, the KDC must establish that:

- The requesting service is authenticated, authorized to request workload
  identity tickets, and has supplied a valid service attestation.
- The token comes from a configured, trusted issuer, is currently valid, and is
  intended for this exchange.
- The token represents the acting workload on behalf of the specified user.
  The acting identity must be consistent with the authenticated MCP service.
- The token's user maps to an existing, eligible local IPA user and matches the
  user identified in the attestation.

Missing or invalid tokens, identity mismatches, and token validation failures
must reject issuance. There is no fallback to trusting the MCP service.

Token submission must protect the bearer token's confidentiality; signing an
attestation does not encrypt its contents. The token and metadata are carried
inside the encrypted workload-context extension.

The token validation method, accepted token profile, subject-to-IPA-user mapping,
and mapping between workload identities and service principals are TODO.
SPIFFE identities and descriptive agent names must not be accepted as proof
merely because the MCP service includes them in a request.

### Workload identity and user mapping

The current principal encoding is a low-level implementation detail, not part
of the public API. Callers must use the KDC-returned principal without
constructing or parsing its name. For now, the PoC's encoding is retained:

```text
BOT-<uidNumber>-<random>@REALM
```

`uidNumber` identifies the underlying IPA user. The random component
distinguishes workload sessions for that user. The KDC chooses the workload
identity principal name after validating the request. The name component,
excluding `@REALM`, must fit within 32 characters for compatibility with local
account consumers.

When a workload identity principal is resolved, FreeIPA locates the original
user while preserving the workload identity principal as the ticket's client
identity. The workload identity inherits the user's UID, primary GID,
supplementary groups, SID, and associated authorization information.

A workload identity principal name is a lookup hint, not a credential. The
realm and name must be validated before mapping to a user. Knowing a user's UID
or inventing a workload identity principal name must not allow a caller to
obtain workload identity credentials or authenticate as that user. Ordinary
user authentication must not become an alternative workload identity issuance
path.

TODO: finalize the random component and collision handling, and define behavior
when a user is renamed, removed, or its UID reused. The initial namespace
reservation and handling of existing stored entries are described below.

### Authorization and auditing

The IPA API reserves local names matching
`BOT-[0-9]+-[a-zA-Z0-9]+@REALM`, including case variants, in user and host
management commands. This follows existing Python principal-namespace
validation; it is not a directory-level constraint. Stage-user activation,
migration, direct LDAP writes, replication, and offline restore can introduce
conflicts. Existing stored conflicts remain maintainable and removable, and
runtime resolution must give stored accounts and aliases precedence over
virtual names.

Existing resource access controls and constrained delegation policy continue to
apply. Workload identity issuance does not grant an MCP service unrestricted
delegation.

The workload identity principal name distinguishes a workload session, while
its context identifies the user, acting service, and originating request.
Optional agent name, model, and tool identifiers provide additional audit
context; they are descriptive service-supplied information, not independently
authenticated identities.

Because workload identity processes share the user's UID and groups, this
design does not provide operating-system isolation from that user. The
companion `sss-confined-shell` work is intended to consume the session context
for command auditing and future command-level authorization. Its enforcement
policy is outside this design.

### Ticket context

Workload identity context uses `PAC_CLIENT_CLAIMS_INFO` (PAC buffer 13),
containing standard, uncompressed `CLAIMS_SET_METADATA` and `CLAIMS_SET`
serialization. PAC signatures protect the claims and ticket encryption provides
confidentiality; no additional CAMMAC is needed.

The IPA profile defines five mandatory, single-valued claims:

| Identifier | Type | Meaning |
| --- | --- | --- |
| `ipa://claim_version` | UINT64 | IPA claims profile version, currently 1 |
| `ipa://obo_principal` | STRING | Original user's resolved Kerberos principal |
| `ipa://obo_username` | STRING | Original user's IPA login |
| `ipa://service_principal` | STRING | Verified originating attestation issuer |
| `ipa://service_request_id` | STRING | Service-supplied originating request ID |

The first four are directory/constructed claims (`CLAIMS_SOURCE_TYPE_AD`);
the request ID is certificate-sourced (`CLAIMS_SOURCE_TYPE_CERTIFICATE`).
The KDC captures the user identity before replacing its principal with the
BOT name. User and service identities are not arbitrary metadata inputs.
The request ID describes the acquisition, not every use of a reusable ticket.

Each metadata entry becomes a single-valued STRING claim named
`ipa://service_data/<key>`, with certificate source. The suffix is the exact
input key: it is opaque text, not a URI path to normalize or percent-decode.
Case, Unicode spelling, slashes and percent signs are preserved. Prefixing all
customer keys prevents them from overriding the fixed identity claims.
Empty values are preserved; omitted or empty metadata adds no claims.
Metadata is descriptive service input, not an independently verified identity
or an authorization grant. Additional content/policy validation is future work;
the existing UTF-8, uniqueness and plaintext-size checks remain in force.

The `ipa://` prefix is an IPA-defined identifier convention, not a registered
URI scheme or Microsoft claim namespace. The profile version is independent
of the certificate context version. S4U2Proxy preserves the entire verified
client-claims buffer byte-for-byte during PAC rebuilding, including across
multiple delegation hops. It does not replace the original service or request
with the delegating service's identity. SSSD consumer support and context
recovery for fresh S4U2Self acquisition remain separate integration work.

Workload issuance fails closed when mandatory claims are missing, malformed,
duplicated, multivalued, empty, incorrectly sourced, or use an unsupported
profile version. The uncompressed claims buffer is limited to 1 MiB and 4096
entries, with bounded decoder allocations. These are structural safeguards,
not metadata-content policy.

The KDB TGS-policy callback rejects workload requests when PACs are disabled
by the realm or target, or when the subject ticket has no PAC. Ambiguous
duplicate `disable_pac` settings are rejected for workload requests. Initial
S4U2Self requires a PAC in the service's TGT so MIT invokes PAC issuance;
S4U2Proxy additionally requires valid IPA claims in the evidence PAC.
The PAC hook rejects generation failures and verifies the outgoing PAC has
both logon information and the complete claims profile. Ordinary ticket
issuance retains its existing behavior.

The OAuth2 bearer token is used for validation at issuance. It must not be
included in downstream workload identity context or audit logs.

### Lifetime

Workload identity credentials are expected to be short-lived.

**TODO:** define maximum lifetime, configuration, renewal, revocation, and the
relationship between OBO token validity and the lifetime of initial and
subsequent Kerberos tickets.

## Implementation

### Incremental implementation status

The `workload_identity` S4U2Self handler verifies the service attestation,
resolves an eligible local IPA user, and returns that user's KDB entry with
its principal replaced by `BOT-<uidNumber>-<random>@REALM`. The random suffix
contains 16 cryptographically random ASCII characters from `[0-9a-zA-Z]`,
selected without modulo bias. The username is at most 31 characters,
including for the largest supported POSIX UID.

Only the principal is replaced; the original user's account and authorization
identity remain unchanged. Certificate-based AS realm discovery and ordinary
attestation handlers do not create workload identities.

Workload issuance requires certificate-only S4U2Self: the separate requested
user name has zero components, while the certificate identifies the original
user. MIT adopts the returned workload identity name only in this case.
Named workload requests are rejected rather than silently issuing ordinary
user credentials. The public acquisition API still requires the original
user's realm-qualified principal.

Workload identity resolution searches active local IPA users by the UID
embedded in a strictly parsed workload identity principal name and loads the
original user's KDB entry. It preserves the complete requested workload identity
principal, including its random suffix. Resolution alone does not recover
the workload's originating claims and cannot authorize fresh issuance.

This resolution is available to the certificate-attestation lookup and to
constrained-delegation client lookups. Ordinary AS/password, server-principal,
and certificate-less S4U2Self lookups do not resolve virtual workload identities.

The current MIT KDC passes the same `CLIENT` lookup flag for ordinary AS/password
and certificate-less S4U2Self requests, without passing `PROTOCOL_TRANSITION` at
that lookup. Resolving all `CLIENT` requests would also expose the original
user's account and key data to AS lookups under the workload name.
Certificate-based S4U2Self has a separate callback, but SSH reacquisition is
currently rejected because it cannot supply the originating claims.
A workload identity certificate's AS realm-discovery request receives
`PREAUTH_REQUIRED` without an original-user account entry, so discovery cannot
expose the user's login credentials.

IPA API commands reserve the complete local workload name encoding for new
principals and aliases, including case variants that ordinary lookup equates.
Existing stored principals and aliases nevertheless take precedence over virtual
resolution, including legacy collisions. Directory errors are not treated as
missing entries. Unrelated names beginning with `BOT-` retain ordinary behavior.

Traditional constrained-delegation rules with `ipaAllowToImpersonate` first match
the actual ticket client. If no rule authorizes a virtual workload identity,
the same rules may match its eligible original user's canonical principal.
Stored principals and aliases are not treated as virtual workload identities,
and lookup failures cannot grant access. The ticket client remains the workload
identity. Requesting-service and target restrictions, ANY-client rules, and
resource-based delegation retain their existing behavior. This is the initial
policy; future workload-specific restrictions may make original-user permission
insufficient.

SSH authenticates the incoming workload identity ticket, then uses its own
service credentials to submit an attestation naming that workload identity. The
new S4U2Self request does not automatically carry the incoming ticket as
evidence. Workload identity parsing and user mapping do not prove prior
issuance or expiry. Such fresh S4U2Self requests are now rejected rather than
issuing a workload ticket without its mandatory claims. Context recovery,
issuance/expiry proof and UID reuse remain unresolved, and no process-local
workload identity registry is introduced.

Encrypted workload context carries the required token and service request ID,
and optional metadata. The KDC puts only the token-free context into PAC claims.
This intermediate implementation trusts the existing service attestation and
is not the production token exchange described above. Workload identity
lifetime and collision handling remain TODO.

### Production implementation

The feature extends the existing X.509 S4U attestation mechanism with an MCP
authentication context carrying the OBO token and request metadata. The KDC
validates this evidence before creating a workload identity.

SSSD supplies local identity mapping and SSH session integration. Applications
that require detailed workload attribution must be able to consume workload
identity context; applications using only the inherited user identity retain
the user's normal authorization behavior.

- **Dependencies:** existing Kerberos attestation support and, for SSH, SSSD
  workload identity support. Additional OAuth2 validation dependencies are TODO.
- **Backup and Restore:** no per-identity LDAP account is created. Backup
  requirements for issuer configuration and any new persistent settings are TODO.

## Feature Management

### UI

No per-identity account management is needed. UI support for configuring
authorized services and token validation is TODO.

### CLI

Service enrollment and constrained delegation use the existing administration
interfaces. Additional commands or options for workload identity issuance
permissions and OAuth2 validation are TODO.

### Configuration

Administrators need to control which services may request workload identity
tickets and which OAuth2 issuers and identities are accepted. These trust
settings must not be chosen by an untrusted request.

SSSD workload identity support is enabled per domain. Lifetime settings and the
FreeIPA configuration interface remain TODO.

## Upgrade

Existing users, ordinary S4U requests, and service identities must retain their
existing behavior. Enabling workload identity support does not convert any
existing accounts.

Workload identity issuance requires a supporting IPA KDC. A request for a
workload identity must not silently fall back to an ordinary user ticket on an
unsupported server. SSH targets need compatible SSSD support for workload
identity name mapping and session handling.

TODO: define rollout in mixed-version deployments, capability detection, and any
schema or domain-level requirements.

## Test plan

| Scenario | Expected result |
| --- | --- |
| Authorized MCP service, valid OBO token, eligible IPA user | A workload identity ticket is issued and identifies the correct user and acting service |
| Missing, expired, invalid, or untrusted token; wrong audience | Issuance is rejected |
| Token user differs from attested user, or acting identity differs from the requesting service | Issuance is rejected |
| Unknown, disabled, or otherwise ineligible user | Issuance is rejected |
| Valid attestation from a service not authorized for workload identity issuance | Issuance is rejected |
| Fabricated workload identity name, malformed name, or foreign realm | No unauthorized workload identity issuance or user authentication |
| Several workload identity sessions for one user | Distinct workload identity names with the same underlying user authorization identity |
| Delegation to an allowed or disallowed target | Existing constrained delegation policy is enforced |
| SSH login as a workload identity | User UID, GID, and groups are retained; workload identity username and substituted shell are used |
| Direct user login or ordinary S4U use | Existing behavior is unchanged |
| Token handling and diagnostics | Bearer tokens do not appear in downstream context or logs |
| Python API with an existing service TGT and either public-key input form | Acquisition uses the service identity and returns the KDC-issued principal |
| Normal exit or exception inside the Python API context | Prior cache selection is restored; temporary S4U tickets, cache, and owned credential handles are destroyed or released |
| Partial Python API acquisition failure | Temporary resources are cleaned up and the service's original TGT/cache remain intact |
| Required token and optional metadata in encrypted context | Python and KDB recover identical strings, including Unicode and empty metadata values |
| Empty plaintext/token, duplicate metadata keys, invalid UTF-8, malformed or non-DER plaintext | Issuance is rejected even when GCM authentication succeeds |
| Encoded workload plaintext at or above the size limit | Exactly 16 KiB is accepted; larger inputs are rejected without truncation |
| Metadata changed by the caller after context construction | The acquisition uses the original snapshot |
| S4U2Proxy across multiple hops | The original client-claims buffer is preserved byte-for-byte |
| Missing or malformed mandatory PAC claims | Workload issuance is rejected |
| Realm or target suppresses PACs, or service TGT has no PAC | Workload issuance is rejected |
| Fresh SSH S4U2Self without originating workload context | Issuance is rejected |

Context propagation, lifetime, and mixed-version scenarios will be added when
their TODOs are resolved.

## Troubleshooting and debugging

Diagnostics should distinguish service authentication, attestation verification,
OBO token validation, user mapping, and delegation policy failures.

Operators should be able to correlate the workload identity principal, original
user, acting service, target resource, and request identifier without exposing
bearer tokens. For SSH, SSSD diagnostics should show workload identity
resolution and selection of `sss-confined-shell`.

TODO: document configuration inspection, log locations, and commands for
inspecting workload identity ticket context once those interfaces are defined.

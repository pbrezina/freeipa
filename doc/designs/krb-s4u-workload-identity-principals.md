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
) as identity:
    ssh.connect(
        hostname="server.example.com",
        username=identity.principal,
        gss_auth=True,
    )
```

The initial API is:

```python
def acquire_kerberos_workload_identity(
    user: str,
    service_pubkey,
    *,
    keytab_path: str | None = None,
) -> IPAWorkloadIdentity:
    ...
```

- The service must already have acquired its TGT. Its principal is inferred
  from those credentials; this API does not perform a separate `kinit`.
- `user` is the realm-qualified original user principal.
- `service_pubkey` accepts a cryptography public-key object or a path to a PEM
  public-key or certificate file.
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

TODO: extend the API with the OBO token and workload metadata required by the
production workflow. The initial API alone is not a production-ready workload
identity exchange.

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
attestation does not encrypt its contents. The protection mechanism is TODO.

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

Workload identity context will use custom Kerberos authorization data inside an
`AD-IF-RELEVANT` container.

**TODO:** define the format, integrity requirements, consumer behavior, and how
the context is preserved across delegation and newly acquired tickets. This
document does not specify that mechanism yet.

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
principal, including its random suffix. Thus an SSH attestation naming a
workload identity obtains credentials for the same workload identity rather
than the original user or a newly generated workload identity.

This resolution is available to the certificate-attestation lookup and to
constrained-delegation client lookups. Ordinary AS/password, server-principal,
and certificate-less S4U2Self lookups do not resolve virtual workload identities.

The current MIT KDC passes the same `CLIENT` lookup flag for ordinary AS/password
and certificate-less S4U2Self requests, without passing `PROTOCOL_TRANSITION` at
that lookup. Resolving all `CLIENT` requests would also expose the original
user's account and key data to AS lookups under the workload name.
Certificate-based S4U2Self has a separate callback and supports SSH reacquisition.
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
issuance or expiry; this intermediate implementation relies on the existing
attestation trust model. Issuance/expiry proof and UID reuse remain unresolved,
and no process-local workload identity registry is introduced.

OAuth2 validation and workload metadata are not implemented. This intermediate
implementation trusts the existing service attestation and is not the
production token exchange described above. Workload identity lifetime and
collision handling remain TODO.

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

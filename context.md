# Objectives

- Bring the S4U workload-identity proof of concept toward production quality
  while preserving workload attribution and the original user's
  authorization identity.
- Review each implementation commit independently, document actionable
  findings, and resolve the remaining ticket-lifetime issue: tickets were
  expected to last five minutes but reportedly last more than a day.

# Requirements

## Identity and authorization

- Use “workload identity principal,” `wi` internally, and “original user.”
  Keep `BOT-<uid>-<random>` an internal encoding detail.
- Support arbitrary two-component issuer principals, including `mcp`,
  `httpd`, and `HTTP`, preserving escaped components.
- Initially inherit the original user's UID, GID, groups, permissions, and
  authorization identity. Future workload policy may tighten restrictions.
- Keep issuance separate from resolution. SSH S4U2Self must preserve the
  exact existing workload principal.
- Production must validate OAuth2 on-behalf-of evidence at the KDC and
  resolve an eligible local IPA user. Trusted AD users are outside issuance
  scope.
- Production metadata belongs in custom authorization data inside
  `AD-IF-RELEVANT`. Its format and propagation remain TODO; do not retain the
  proof-of-concept metadata cache.

## Scope and verification

- Current implementation scope excludes OAuth2 validation, metadata,
  fabricated authentication indicators, additional workload restrictions,
  and per-service allowed-attestation-type enforcement.
- Keep manual verification readable, idempotent, container-native, and
  committed under `DO NOT MERGE`. Exercise public acquisition followed by
  direct GSSAPI reacquisition.
- Review each branch commit individually, excluding `doc` and
  `DO NOT MERGE` commits, and write the consolidated report to `report.md`.
- Distinguish newly introduced defects from inherited defects in direct
  dependencies. Do not count planned issuance → delegation → resolution
  staging or explicitly deferred features as bugs.

## Change management

- Squash fixes into their introducing commits, except for standalone
  keytab, namespace-reservation, and delegation fixes. Place those before
  design, immediately after design, and immediately after issuance,
  respectively.
- Include MCP → SSH and SSH → downstream examples, plus reproducible
  CLI/JSON-RPC/LDAP configuration, in the delegation commit message.
- Preserve untracked files. Do not push.
- Review findings do not authorize implementation changes or history
  rewrites. Deployment requires authorization.

# Decisions

## Public acquisition API

- Keep the public API
  `acquire_kerberos_workload_identity(user, service_pubkey, *, keytab_path=None) -> IPAWorkloadIdentity`.
  Do not expose a public `request_...` API.
- `IPAWorkloadIdentity` is single-use. Construction performs no I/O;
  entering the context consumes service credentials; `principal` reports
  the actual KDC-returned name.
- Accept a cryptography public-key object or a PEM public-key/certificate
  file as `service_pubkey`.
- Encode issued names as
  `BOT-<uidNumber>-<16 lowercase hex characters>@REALM`, using eight
  cryptographically random bytes.
- Issue through certificate-only S4U2Self: MIT adopts the returned principal
  only when the requested username is empty.

## Resolution and namespace

- Resolve stored principals and aliases before virtual workload names.
  Never interpret directory errors as absence.
- Reserve newly introduced full-pattern local principals, including
  case-equivalent variants, while preserving existing conflicts,
  replication, and offline restore.
- Resolve existing workload identities without issuing replacement names,
  preserving exact ticket attribution.

## Delegation

- Traditional restricted delegation may match the eligible original user
  after matching the ticket client.
- Preserve the ticket identity, service/target restrictions, ANY-client
  rules, resource-based constrained delegation, and ordinary-client
  behavior.

## Accepted limitations and lifetime policy

- Temporary per-request credential caches and process-wide `KRB5CCNAME`
  switching remain accepted development workarounds. They are unsafe for
  overlapping contexts.
- Certificate validity is not a Kerberos ticket-lifetime cap. The existing
  300-second value limits attestation certificates, not issued tickets.
- Prefer existing lifetime-policy machinery over fabricated authentication
  indicators. The intended short ticket lifetime still needs to be
  enforced and verified, distinguishing issuer-service TGTs from workload
  service tickets.

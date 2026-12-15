#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
X.509 attestation certificate assembly for S4U2Self protocol transition.

Provides a shared builder (_build_cert_core) and four public entry points:

  build_attestation_cert()         — SSH-specific wrapper
  build_oidc_attestation_cert()    — OIDC-specific wrapper
  build_workload_identity_attestation_cert()
                                  — workload identity wrapper
  build_service_attestation_cert() — generic, any service type

Design: doc/designs/krb-s4u-x509-assertion.md
"""

import os
from collections.abc import Mapping
from datetime import datetime, timezone, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from ipapython.kerberos import parse_principal

from .asn1 import (
    OID_KERBEROS_SERVICE_ISSUER_BINDING,
    OID_SSH_AUTHN_CONTEXT, OID_OIDC_AUTHN_CONTEXT,
    OID_WORKLOAD_IDENTITY_CONTEXT, WORKLOAD_GCM_NONCE_LEN,
    OID_PKINIT_SAN, OID_PKINIT_KP_CLIENTAUTH,
    encode_issuer_binding,
    encode_authn_context, encode_oidc_authn_context,
    encode_pkinit_san_value,
    encode_workload_identity_context, encode_workload_encryption_algorithm,
    encode_workload_context_aad, encode_encrypted_workload_context,
)
from .crypto import (
    derive_signing_key, signing_key_is_fips,
    compute_binding_signature, generate_ephemeral_subject_key,
    derive_encryption_key, encrypt_workload_context,
)
from .keytab import KeytabEntry

# Mirrors SSH_S4U_CERT_LIFETIME_MAX in gss-s4u-x509-internal.h
CERT_LIFETIME_MAX = 300  # seconds
OID_X520_NAME = x509.ObjectIdentifier("2.5.4.41")


def _build_cert_core(
    user: str,
    service_type: str,
    host_pubkey,
    keytab_entry: KeytabEntry,
    *,
    realm: str | None = None,
    subject_pubkey=None,
    authn_context_ext: tuple[str, bytes] | None = None,
    workload_context: bytes | None = None,
    cert_lifetime: int = 300,
) -> bytes:
    """
    Build a DER-encoded S4U2Self attestation certificate.

    Parameters
    ----------
    user:              Single-component Kerberos principal, optionally
                       realm-qualified.
    realm:             User realm. Required when user has no realm.
                       Must match the realm in user if both are supplied.
    service_type:      Service identifier: "ssh", "oidc", "pam", etc.
                       Used as HKDF salt prefix and stored in the
                       id-ce-kerberosServiceIssuerBinding extension.
    host_pubkey:       Service host public key (cryptography public key).
    keytab_entry:      Best keytab entry from get_principal_keytab_key().
    subject_pubkey:    Subject public key; None generates an ephemeral key.
    authn_context_ext: Optional (OID_string, DER_bytes) tuple for a
                       service-specific authentication context extension.
                       Pass None to omit the extension entirely.
    cert_lifetime:     Validity window in seconds (capped at 300).
    workload_context:  Optional plaintext to encrypt as workload context.
                       None omits it; b"" encrypts an empty payload.

    Returns
    -------
    DER-encoded X.509 certificate bytes.
    """
    client = parse_principal(user)
    if not client.is_user or not client.username:
        raise ValueError("Expected a single-component user principal")
    if realm is not None and (not realm or "\0" in realm):
        raise ValueError("Invalid user realm")
    if client.realm is not None and realm is not None and client.realm != realm:
        raise ValueError("User principal realm does not match the realm "
                         "argument")
    user_realm = client.realm if realm is None else realm
    if user_realm is None:
        raise ValueError("User realm is required for an unqualified user")

    issuer = parse_principal(keytab_entry.principal)
    if (len(issuer.components) != 2 or not all(issuer.components)
            or not issuer.realm):
        raise ValueError("Expected an issuer principal of the form "
                         "service/host@REALM")
    issuer_name = keytab_entry.principal

    if cert_lifetime > CERT_LIFETIME_MAX:
        cert_lifetime = CERT_LIFETIME_MAX

    fips_mode = _is_fips_mode()

    # In FIPS mode, Ed25519 subject keys cannot appear in a SPKI.
    if fips_mode and isinstance(subject_pubkey, ed25519.Ed25519PublicKey):
        raise ValueError(
            "Ed25519 subject keys are not usable in FIPS mode; "
            "pass subject_pubkey=None to use an ephemeral P-256 key"
        )

    # Derive the signing key from the issuer's identity, not the user's.
    signing_key = derive_signing_key(
        keytab_entry.key, issuer.hostname, issuer.realm,
        keytab_entry.kvno, fips_mode, service_type,
    )
    fips = signing_key_is_fips(signing_key)

    # Get the SPKI DER of the host key for the binding digest.
    host_spki_der = host_pubkey.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Compute the issuer binding signature.
    binding_sig = compute_binding_signature(
        signing_key, host_spki_der, issuer_name,
        keytab_entry.kvno, service_type,
    )

    # Build the issuer binding extension.
    issuer_binding_der = encode_issuer_binding(
        service_type=service_type,
        principal=issuer_name,
        enctype=keytab_entry.enctype,
        kvno=keytab_entry.kvno,
        fips_mode=fips,
        host_spki_der=host_spki_der,
        binding_sig=binding_sig,
    )

    # Choose the subject public key.
    if subject_pubkey is not None:
        actual_subject_key = subject_pubkey
    else:
        actual_subject_key = generate_ephemeral_subject_key(fips_mode)

    now = datetime.now(tz=timezone.utc).replace(microsecond=0)
    expires = now + timedelta(seconds=cert_lifetime)
    serial = x509.random_serial_number()
    subject = x509.Name([x509.NameAttribute(OID_X520_NAME, client.username)])
    san = x509.SubjectAlternativeName([
        x509.OtherName(
            type_id=x509.ObjectIdentifier(OID_PKINIT_SAN),
            value=encode_pkinit_san_value(client.username, user_realm),
        ),
    ])

    builder = (
        x509.CertificateBuilder()
        .serial_number(serial)
        .not_valid_before(now)
        .not_valid_after(expires)
        .issuer_name(x509.Name([
            x509.NameAttribute(x509.NameOID.COMMON_NAME, issuer_name),
        ]))
        .subject_name(subject)
        .public_key(actual_subject_key)
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            # id-pkinit-KPClientAuth: required by RFC 4556
            x509.ExtendedKeyUsage([
                x509.ObjectIdentifier(OID_PKINIT_KP_CLIENTAUTH),
            ]),
            critical=False,
        )
        .add_extension(
            # id-pkinit-san: critical — KDC identifies the principal by this
            san,
            critical=True,
        )
        .add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(
                    OID_KERBEROS_SERVICE_ISSUER_BINDING
                ),
                issuer_binding_der,
            ),
            critical=False,
        )
    )

    if workload_context is not None:
        nonce = os.urandom(WORKLOAD_GCM_NONCE_LEN)
        algorithm = encode_workload_encryption_algorithm(nonce)
        aad = encode_workload_context_aad(
            algorithm, issuer_binding_der, serial, now, expires,
            subject.public_bytes(), san.public_bytes(),
        )
        encryption_key = derive_encryption_key(
            keytab_entry.key, issuer_name, keytab_entry.enctype,
            keytab_entry.kvno,
        )
        encrypted = encrypt_workload_context(
            encryption_key, workload_context, nonce, aad,
        )
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(OID_WORKLOAD_IDENTITY_CONTEXT),
                encode_encrypted_workload_context(algorithm, encrypted),
            ),
            critical=False,
        )

    if authn_context_ext is not None:
        oid_str, ext_der = authn_context_ext
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(oid_str),
                ext_der,
            ),
            critical=False,
        )

    cert = builder.sign(
        signing_key,
        # Ed25519 does not accept a separate hash algorithm parameter.
        algorithm=(
            None
            if isinstance(signing_key, ed25519.Ed25519PrivateKey)
            else hashes.SHA256()
        ),
    )

    return cert.public_bytes(serialization.Encoding.DER)


def build_attestation_cert(
    user: str,
    auth_method: str,
    session_id: bytes,
    host_pubkey,                       # cryptography public key object
    keytab_entry: KeytabEntry,
    *,
    realm: str | None = None,
    subject_pubkey=None,         # user's public key (pubkey auth) or None
    key_fingerprint: str | None = None,
    client_address: str | None = None,
    cert_lifetime: int = 300,
) -> bytes:
    """
    Build a DER-encoded SSH S4U2Self attestation X.509 certificate.

    Parameters
    ----------
    user:            Single-component Kerberos principal, optionally qualified.
    realm:           User realm if not present in user; must agree if both
                     are supplied.
    auth_method:     "publickey", "password", or "keyboard-interactive".
    session_id:      SSH session ID bytes (random 32 bytes for non-SSH use).
    host_pubkey:     SSH host public key as a cryptography public key object.
    keytab_entry:    Best keytab entry from get_principal_keytab_key().
    subject_pubkey:  User's public key for publickey auth; None → ephemeral.
    key_fingerprint: "SHA256:…" key fingerprint string, or None.
    client_address:  "ip:port" string, or None.
    cert_lifetime:   Validity window in seconds (capped at 300).

    Returns
    -------
    DER-encoded X.509 certificate bytes.
    """
    authn_context_der = encode_authn_context(
        auth_method=auth_method,
        session_id=session_id,
        key_fingerprint=key_fingerprint,
        client_address=client_address,
    )
    return _build_cert_core(
        user=user,
        realm=realm,
        service_type="ssh",
        host_pubkey=host_pubkey,
        keytab_entry=keytab_entry,
        subject_pubkey=subject_pubkey,
        authn_context_ext=(OID_SSH_AUTHN_CONTEXT, authn_context_der),
        cert_lifetime=cert_lifetime,
    )


def build_oidc_attestation_cert(
    user: str,
    issuer: str,
    access_token_hash: bytes,
    host_pubkey,                    # cryptography public key object
    keytab_entry: KeytabEntry,
    *,
    realm: str | None = None,
    amr: list[str] | None = None,
    client_id: str | None = None,
    client_address: str | None = None,
    cert_lifetime: int = 300,
) -> bytes:
    """
    Build a DER-encoded OIDC S4U2Self attestation X.509 certificate.

    Parameters
    ----------
    user:               Single-component Kerberos principal, optionally
                        realm-qualified.
    realm:              User realm if not present in user; must agree if both
                        are supplied.
    issuer:             OIDC issuer URL (e.g. "https://idp.example.com").
    access_token_hash:  SHA-256 digest of the OIDC access token (32 bytes).
    host_pubkey:        Service host public key (cryptography public key).
    keytab_entry:       Best keytab entry from get_principal_keytab_key().
    amr:                List of RFC 8176 authentication method references
                        (e.g. ["mfa", "otp"]), or None to omit.
    client_id:          OAuth 2.0 client ID string, or None to omit.
    client_address:     "ip:port" string of the OIDC client, or None.
    cert_lifetime:      Validity window in seconds (capped at 300).

    Returns
    -------
    DER-encoded X.509 certificate bytes.
    """
    authn_context_der = encode_oidc_authn_context(
        issuer=issuer,
        access_token_hash=access_token_hash,
        amr=amr,
        client_id=client_id,
        client_address=client_address,
    )
    return _build_cert_core(
        user=user,
        realm=realm,
        service_type="oidc",
        host_pubkey=host_pubkey,
        keytab_entry=keytab_entry,
        authn_context_ext=(OID_OIDC_AUTHN_CONTEXT, authn_context_der),
        cert_lifetime=cert_lifetime,
    )


def build_workload_identity_attestation_cert(
    user: str,
    service_pubkey,
    keytab_entry: KeytabEntry,
    *,
    oauth2_token: str,
    service_request_id: str,
    metadata: Mapping[str, str] | None = None,
) -> bytes:
    """
    Build a DER-encoded workload identity S4U2Self attestation certificate.

    Parameters
    ----------
    user:            Realm-qualified, single-component user principal.
    service_pubkey:  Registered service attestation public key as a
                     cryptography public key object.
    keytab_entry:    Signing-key material and issuer principal of the form
                     service/host@REALM.
    oauth2_token:    Required raw OAuth2 user or OBO token.
    service_request_id: Required originating service request identifier.
    metadata:        Optional string-to-string workload metadata mapping.

    Returns
    -------
    DER-encoded X.509 certificate bytes, valid for 300 seconds, with an
    ephemeral subject public key and encrypted token and workload metadata.
    """
    return _build_cert_core(
        user=user,
        service_type="workload_identity",
        host_pubkey=service_pubkey,
        keytab_entry=keytab_entry,
        workload_context=encode_workload_identity_context(
            oauth2_token, metadata, service_request_id=service_request_id,
        ),
    )


def build_service_attestation_cert(
    user: str,
    service_type: str,
    host_pubkey,
    keytab_entry: KeytabEntry,
    *,
    realm: str | None = None,
    subject_pubkey=None,
    authn_context_ext: tuple[str, bytes] | None = None,
    cert_lifetime: int = 300,
) -> bytes:
    """
    Build a DER-encoded S4U2Self attestation certificate for any service.

    This is the generic entry point for service types without a dedicated
    builder (PAM, etc.).  The service_type string is stored in the
    id-ce-kerberosServiceIssuerBinding extension and used by the IPA KDB
    plugin to select the appropriate handler and auth indicator prefix.

    Parameters
    ----------
    user:              Single-component Kerberos principal, optionally
                       realm-qualified.
    realm:             User realm if not present in user; must agree if both
                       are supplied.
    service_type:      Service identifier, e.g. "pam".
                       Determines the HKDF salt, binding label, and the
                       serviceType field in the issuer binding extension.
    host_pubkey:       Service host public key (cryptography public key).
    keytab_entry:      Best keytab entry from get_principal_keytab_key().
    subject_pubkey:    Subject public key; None generates an ephemeral key.
    authn_context_ext: Optional (OID_string, DER_bytes) for a
                       service-specific authentication context extension.
                       Callers are responsible for encoding the value.
                       Pass None to omit the extension.
    cert_lifetime:     Validity window in seconds (capped at 300).

    Returns
    -------
    DER-encoded X.509 certificate bytes.
    """
    return _build_cert_core(
        user=user,
        realm=realm,
        service_type=service_type,
        host_pubkey=host_pubkey,
        keytab_entry=keytab_entry,
        subject_pubkey=subject_pubkey,
        authn_context_ext=authn_context_ext,
        cert_lifetime=cert_lifetime,
    )


def _is_fips_mode() -> bool:
    """
    Detect whether the system is running in FIPS mode.

    Checks the Linux kernel sysctl first; falls back to the ssl module's
    EVP_default_properties_is_fips_enabled() wrapper.
    """
    try:
        with open('/proc/sys/crypto/fips_enabled') as f:
            return f.read().strip() == '1'
    except OSError:
        pass
    try:
        import ssl
        return bool(ssl.FIPS_mode())
    except AttributeError:
        return False

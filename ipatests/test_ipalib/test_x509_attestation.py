#
# Copyright (C) 2026 FreeIPA Contributors see COPYING for license
#

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ipalib.x509_attestation import (
    KeytabEntry,
    build_attestation_cert,
    build_oidc_attestation_cert,
    build_service_attestation_cert,
)
from ipalib.x509_attestation.asn1 import OID_PKINIT_SAN, encode_pkinit_san_value
from ipalib.x509_attestation.crypto import (
    derive_encryption_key, derive_signing_key,
)

pytestmark = pytest.mark.tier0

SUBJECT_NAME = x509.ObjectIdentifier("2.5.4.41")
ISSUER_REALM = "IPA.TEST"
ISSUER_HOST = "host.ipa.test"
USER_REALM = "AD.TEST"


@pytest.mark.parametrize("enctype,length,expected", [
    (17, 16, "ab638cc5bb883d878e704a6b45863ede5"
             "f176ba9e6e844b69cb65c47bafb78a9"),
    (18, 32, "7d3fdb4981adf99ecd6467231f301afb7"
             "d5753c70a7e12f0109f6c8a7898a1d3"),
    (19, 16, "8e995cb7368f8b618d6ae1666480a463e"
             "ba23cf9a792cb96daba330f2a9f16e5"),
    (20, 32, "769e9e0e536d8024f06972cdc099cff57"
             "939016b8e2c3f2677865a74737d814b"),
])
def test_encryption_key_vectors(enctype, length, expected):
    # Independent RFC 5869 extract/expand vectors, shared with the C tests.
    args = (b"K" * length, "mcp/mcp.example.com@EXAMPLE.COM", enctype, 1)
    assert derive_encryption_key(*args) == bytes.fromhex(expected)
    assert derive_encryption_key(*args) == derive_encryption_key(*args)


def test_encryption_key_separation():
    principal = "mcp/mcp.example.com@EXAMPLE.COM"
    args = (b"K" * 32, principal, 18, 1)
    key = derive_encryption_key(*args)
    for other in [
        (b"L" * 32, principal, 18, 1),
        (b"K" * 32, "HTTP/mcp.example.com@EXAMPLE.COM", 18, 1),
        (b"K" * 32, principal, 20, 1),
        (b"K" * 32, principal, 18, 2),
    ]:
        assert derive_encryption_key(*other) != key
    signing = derive_signing_key(
        args[0], "mcp.example.com", "EXAMPLE.COM", 1, False,
        "workload_identity",
    )
    assert signing.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    ) != key


@pytest.mark.parametrize("ikm,principal,enctype,kvno", [
    (b"K" * 16, "mcp/host@REALM", 18, 1),
    (b"K" * 32, "mcp/host@REALM", 19, 1),
    (b"K" * 32, "mcp/host@REALM", 23, 1),
    (b"K" * 32, "", 18, 1),
    (b"K" * 32, "mcp/host@REALM\0other", 18, 1),
    (b"K" * 32, "mcp/host@REALM", 18, 0),
    (b"K" * 32, "mcp/host@REALM", 18, 2**32),
])
def test_encryption_key_invalid_inputs(ikm, principal, enctype, kvno):
    with pytest.raises(ValueError):
        derive_encryption_key(ikm, principal, enctype, kvno)


@pytest.fixture
def keytab_entry():
    return KeytabEntry(f"host/{ISSUER_HOST}@{ISSUER_REALM}", 1, 18, b"K" * 32)


@pytest.fixture
def host_pubkey():
    return ec.generate_private_key(ec.SECP256R1()).public_key()


def assert_user(cert, username):
    assert [(attr.oid, attr.value) for attr in cert.subject] == [
        (SUBJECT_NAME, username),
    ]
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert san.value.get_values_for_type(x509.OtherName) == [
        x509.OtherName(x509.ObjectIdentifier(OID_PKINIT_SAN),
                       encode_pkinit_san_value(username, USER_REALM)),
    ]


@pytest.mark.parametrize(
    "args,username",
    [
        ({"user": "alice", "realm": USER_REALM}, "alice"),
        ({"user": f"alice@{USER_REALM}"}, "alice"),
        ({"user": f"alice@{USER_REALM}", "realm": USER_REALM}, "alice"),
        ({"user": rf"alice\/ops\@team\\@{USER_REALM}"}, "alice/ops@team\\"),
        ({"user": f"{'u' * 300}@{USER_REALM}"}, "u" * 300),
    ],
)
def test_attestation_user_forms(args, username, host_pubkey, keytab_entry):
    der = build_service_attestation_cert(
        **args, service_type="pam", host_pubkey=host_pubkey,
        keytab_entry=keytab_entry,
    )
    assert_user(x509.load_der_x509_certificate(der), username)


@pytest.mark.parametrize(
    "args,error",
    [
        ({"user": "alice"}, "User realm is required"),
        ({"user": f"alice@{USER_REALM}", "realm": ISSUER_REALM},
         "realm does not match"),
        ({"user": "alice", "realm": ""}, "Invalid user realm"),
        ({"user": "alice@", "realm": USER_REALM}, "Invalid Kerberos principal"),
        ({"user": f"host/alice@{USER_REALM}"}, "single-component"),
        ({"user": "", "realm": USER_REALM}, "single-component"),
        ({"user": rf"alice\0ops@{USER_REALM}"}, "contains a NUL"),
    ],
)
def test_attestation_invalid_user(args, error, host_pubkey, keytab_entry):
    with pytest.raises(ValueError, match=error):
        build_service_attestation_cert(
            **args, service_type="pam", host_pubkey=host_pubkey,
            keytab_entry=keytab_entry,
        )


@pytest.mark.parametrize(
    "builder,service_type,extra",
    [
        (build_attestation_cert, "ssh",
         {"auth_method": "password", "session_id": b"S" * 32}),
        (build_oidc_attestation_cert, "oidc",
         {"issuer": "https://idp.ipa.test", "access_token_hash": b"H" * 32}),
        (build_service_attestation_cert, "pam", {"service_type": "pam"}),
    ],
)
def test_cross_realm_attestation_signature(
    builder, service_type, extra, host_pubkey, keytab_entry,
):
    der = builder(
        user=f"alice@{USER_REALM}", host_pubkey=host_pubkey,
        keytab_entry=keytab_entry, **extra,
    )
    cert = x509.load_der_x509_certificate(der)
    assert_user(cert, "alice")
    assert [(attr.oid, attr.value) for attr in cert.issuer] == [
        (x509.NameOID.COMMON_NAME, keytab_entry.principal),
    ]

    # Match the KDB: derive the verifying key using the issuer's realm.
    fips = cert.signature_hash_algorithm is not None
    pubkey = derive_signing_key(
        keytab_entry.key, ISSUER_HOST, ISSUER_REALM, keytab_entry.kvno, fips,
        service_type,
    ).public_key()
    if isinstance(pubkey, ec.EllipticCurvePublicKey):
        pubkey.verify(cert.signature, cert.tbs_certificate_bytes,
                      ec.ECDSA(hashes.SHA256()))
    else:
        pubkey.verify(cert.signature, cert.tbs_certificate_bytes)

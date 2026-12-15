#
# Copyright (C) 2026 FreeIPA Contributors see COPYING for license
#

from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pyasn1.codec.der import decoder, encoder

from ipalib.x509_attestation import (
    KeytabEntry,
    build_attestation_cert,
    build_oidc_attestation_cert,
    build_service_attestation_cert,
    build_workload_identity_attestation_cert,
)
from ipalib.x509_attestation.asn1 import (
    OID_PKINIT_SAN, OID_KERBEROS_SERVICE_ISSUER_BINDING,
    OID_WORKLOAD_IDENTITY_CONTEXT, WORKLOAD_CONTEXT_MAX_PLAINTEXT,
    encode_pkinit_san_value, encode_workload_identity_context,
    encode_workload_encryption_algorithm, encode_workload_context_aad,
    encode_encrypted_workload_context, encode_workload_metadata,
)
from ipalib.x509_attestation.crypto import (
    derive_encryption_key, derive_signing_key, encrypt_workload_context,
)

pytestmark = pytest.mark.tier0

SUBJECT_NAME = x509.ObjectIdentifier("2.5.4.41")
ISSUER_REALM = "IPA.TEST"
ISSUER_HOST = "host.ipa.test"
USER_REALM = "AD.TEST"
REQUEST_ID = "req-1"

WORKLOAD_ENVELOPE_NO_SAN = (
    "306e020100301e060960864801650304012e3011040c000102030405060708090a0b"
    "0201100449740ce498d126d15c01f60eb0bf85d897c126fb2f2bb1621c66e5817dd8"
    "4b1a1e461fad089b8a7d6ba44db432961075835fb6387381420106535776c7683daa"
    "795496d3cb615374ee64"
)
WORKLOAD_ENVELOPE_SAN = (
    "306e020100301e060960864801650304012e3011040c000102030405060708090a0b"
    "0201100449740ce498d126d15c01f60eb0bf85d897c126fb2f2bb1621c66e5817dd8"
    "4b1a1e461fad089b8a7d6ba44db432961075835fb638738142010653d127dc5707ace"
    "47d35f4a4fccbbae6eb"
)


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


def test_workload_metadata_encoding():
    metadata = {"z": "", "agent": "héllo=\nworld", "Agent": "different"}
    encoded = encode_workload_metadata(metadata)
    assert encoded == encode_workload_metadata(dict(reversed(
        list(metadata.items()),
    )))
    decoded, rest = decoder.decode(encoded)
    assert not rest
    assert [(str(entry[0]), str(entry[1])) for entry in decoded] == [
        ("Agent", "different"), ("agent", "héllo=\nworld"), ("z", ""),
    ]
    assert encode_workload_metadata(None) == b"\x30\x00"
    assert encode_workload_metadata({}) == b"\x30\x00"
    # Shared with test_workload_metadata in the KDB suite.
    assert encode_workload_metadata({"agent": "a=b\nx"}).hex() == (
        "3010300e0c056167656e740c05613d620a78"
    )


@pytest.mark.parametrize("metadata,error", [
    ([("key", "value")], TypeError),
    ({1: "value"}, TypeError),
    ({"key": 1}, TypeError),
    ({"": "value"}, ValueError),
    ({"key\0": "value"}, ValueError),
    ({"key": "value\0"}, ValueError),
    ({"\ud800": "value"}, ValueError),
    ({"key": "\udfff"}, ValueError),
    ({"key": "x" * WORKLOAD_CONTEXT_MAX_PLAINTEXT}, ValueError),
])
def test_workload_metadata_invalid(metadata, error):
    with pytest.raises(error):
        encode_workload_metadata(metadata)


@pytest.mark.parametrize("token,metadata,expected", [
    ("opaque-token", None,
     "3018020101040c6f70617175652d746f6b656e0c057265712d31"),
    ("opaque-token", {"agent": "a=b\nx", "empty": ""},
     "3037020101040c6f70617175652d746f6b656e0c057265712d31"
     "a01d301b300e0c056167656e740c05613d620a7830090c05656d7074790c00"),
    ("opaque-🔒", {"clé": "héllo 🌍", "empty": ""},
     "303b020101040b6f70617175652df09f94920c057265712d31"
     "a022302030130c04636cc3a90c0b68c3a96c6c6f20f09f8c8d"
     "30090c05656d7074790c00"),
])
def test_workload_context_codec(token, metadata, expected):
    # Shared with test_workload_context_codec in the KDB suite.
    encoded = encode_workload_identity_context(
        token, metadata, service_request_id=REQUEST_ID,
    )
    assert encoded.hex() == expected
    assert encode_workload_identity_context(
        "opaque-token", {}, service_request_id=REQUEST_ID,
    ) == (
        encode_workload_identity_context(
            "opaque-token", None, service_request_id=REQUEST_ID,
        )
    )


@pytest.mark.parametrize("token,error", [
    (None, TypeError), (b"token", TypeError), (1, TypeError),
    ("", ValueError), ("token\0value", ValueError),
    ("\ud800", ValueError), ("Bearer token", ValueError),
    ("bEaReR token", ValueError),
    ("x" * WORKLOAD_CONTEXT_MAX_PLAINTEXT, ValueError),
])
def test_workload_context_invalid_token(token, error):
    with pytest.raises(error):
        encode_workload_identity_context(token, service_request_id=REQUEST_ID)


def encrypted_context(cert):
    raw = cert.extensions.get_extension_for_oid(
        x509.ObjectIdentifier(OID_WORKLOAD_IDENTITY_CONTEXT),
    ).value.value
    envelope, rest = decoder.decode(raw)
    assert not rest
    assert int(envelope[0]) == 0
    algorithm = envelope[1]
    assert str(algorithm[0]) == "2.16.840.1.101.3.4.1.46"
    nonce = bytes(algorithm[1][0])
    assert len(nonce) == 12
    assert int(algorithm[1][1]) == 16
    return encoder.encode(algorithm), nonce, bytes(envelope[2])


def certificate_aad(cert, algorithm):
    binding = cert.extensions.get_extension_for_oid(
        x509.ObjectIdentifier(OID_KERBEROS_SERVICE_ISSUER_BINDING),
    ).value.value
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    return encode_workload_context_aad(
        algorithm, binding, cert.serial_number,
        cert.not_valid_before_utc, cert.not_valid_after_utc,
        cert.subject.public_bytes(), san.value.public_bytes(),
    )


@pytest.mark.parametrize("enctype,length,fips", [
    (17, 16, False), (18, 32, False), (19, 16, False), (20, 32, False),
    (18, 32, True), (20, 32, True),
])
@pytest.mark.parametrize("service", ["mcp", "HTTP", r"mcp\/ops\@team\\"])
@pytest.mark.parametrize("metadata", [
    None, {"agent": "a=b\nx", "empty": ""},
    {"Agent": "case-sensitive", "agent": "héllo 🌍", "empty": ""},
])
def test_workload_encrypted_context(
    monkeypatch, host_pubkey, enctype, length, fips, service, metadata,
):
    monkeypatch.setattr("ipalib.x509_attestation.cert._is_fips_mode",
                        lambda: fips)
    entry = KeytabEntry(f"{service}/{ISSUER_HOST}@{ISSUER_REALM}",
                        1, enctype, b"K" * length)
    der = build_workload_identity_attestation_cert(
        f"alice@{USER_REALM}", host_pubkey, entry,
        oauth2_token="opaque-token", metadata=metadata,
        service_request_id=REQUEST_ID,
    )
    cert = x509.load_der_x509_certificate(der)
    algorithm, nonce, encrypted = encrypted_context(cert)
    plaintext = encode_workload_identity_context(
        "opaque-token", metadata,
        service_request_id=REQUEST_ID,
    )
    assert len(encrypted) == len(plaintext) + 16
    key = derive_encryption_key(entry.key, entry.principal, enctype, 1)
    aad = certificate_aad(cert, algorithm)
    assert AESGCM(key).decrypt(nonce, encrypted, aad) == plaintext
    assert b"opaque-token" not in der
    assert b"a=b\nx" not in der
    assert_user(cert, "alice")
    signing = derive_signing_key(
        entry.key, ISSUER_HOST, ISSUER_REALM, 1, fips, "workload_identity",
    ).public_key()
    if fips:
        signing.verify(cert.signature, cert.tbs_certificate_bytes,
                       ec.ECDSA(hashes.SHA256()))
    else:
        signing.verify(cert.signature, cert.tbs_certificate_bytes)
    other = x509.load_der_x509_certificate(
        build_workload_identity_attestation_cert(
            f"alice@{USER_REALM}", host_pubkey, entry,
            oauth2_token="opaque-token",
            service_request_id=REQUEST_ID,
        ),
    )
    assert encrypted_context(other)[1] != nonce
    with pytest.raises(InvalidTag):
        AESGCM(key).decrypt(nonce, encrypted[:-1] + bytes([encrypted[-1] ^ 1]),
                            aad)
    with pytest.raises(InvalidTag):
        AESGCM(key).decrypt(nonce, encrypted, aad + b"changed")


def test_workload_encryption_payload():
    key, nonce, aad = b"K" * 32, bytes(range(12)), b"authenticated context"
    for plaintext in [b"", b"future sensitive fields",
                      b"x" * WORKLOAD_CONTEXT_MAX_PLAINTEXT]:
        encrypted = encrypt_workload_context(key, plaintext, nonce, aad)
        assert AESGCM(key).decrypt(nonce, encrypted, aad) == plaintext
    for bad_key, data, bad_nonce in [
        (b"K" * 16, b"", nonce),
        (key, b"", b"short"),
        (key, b"x" * (WORKLOAD_CONTEXT_MAX_PLAINTEXT + 1), nonce),
    ]:
        with pytest.raises(ValueError):
            encrypt_workload_context(bad_key, data, bad_nonce, aad)
    with pytest.raises(ValueError):
        encode_workload_encryption_algorithm(b"short")
    with pytest.raises(ValueError):
        encode_encrypted_workload_context(
            encode_workload_encryption_algorithm(nonce), b"",
        )


def test_workload_aad_binding():
    key, nonce = b"K" * 32, bytes(range(12))
    subject = x509.Name([x509.NameAttribute(SUBJECT_NAME, "alice")])
    args = [
        encode_workload_encryption_algorithm(nonce), b"issuer-binding", 7,
        datetime(2030, 1, 1, tzinfo=timezone.utc),
        datetime(2050, 1, 1, tzinfo=timezone.utc),
        subject.public_bytes(), b"subject-alt-name",
    ]
    encrypted = encrypt_workload_context(
        key, b"", nonce, encode_workload_context_aad(*args),
    )
    for index, value in enumerate(args):
        changed = args.copy()
        if isinstance(value, bytes):
            changed[index] = value + b"changed"
        elif isinstance(value, int):
            changed[index] = value + 1
        else:
            changed[index] = value + timedelta(seconds=1)
        with pytest.raises(InvalidTag):
            AESGCM(key).decrypt(
                nonce, encrypted, encode_workload_context_aad(*changed),
            )


@pytest.mark.parametrize("with_san", [False, True])
def test_workload_envelope_vector(with_san):
    # Shared with test_workload_context_vector in the KDB tests. Cover both
    # UTC and GeneralizedTime and a certificate with the legacy missing SAN.
    nonce = bytes(range(12))
    algorithm = encode_workload_encryption_algorithm(nonce)
    subject = x509.Name([x509.NameAttribute(SUBJECT_NAME, "alice")])
    san = x509.SubjectAlternativeName([
        x509.OtherName(x509.ObjectIdentifier(OID_PKINIT_SAN),
                       encode_pkinit_san_value("alice", "EXAMPLE.COM")),
    ]).public_bytes() if with_san else b""
    aad = encode_workload_context_aad(
        algorithm, b"binding", 7,
        datetime(2030, 1, 1, tzinfo=timezone.utc),
        datetime(2050, 1, 1, tzinfo=timezone.utc),
        subject.public_bytes(), san,
    )
    expected_aad = (
        "3065020100301e060960864801650304012e3011040c000102030405060708090a0b"
        "020110040762696e64696e670201073020170d3330303130313030303030305a180f"
        "32303530303130313030303030305a3010310e300c06035504290c05616c6963650400"
    )
    if with_san:
        expected_aad = (
            "308198020100301e060960864801650304012e3011040c00010203040506"
            "0708090a0b020110040762696e64696e670201073020170d333030313031"
            "3030303030305a180f32303530303130313030303030305a3010310e300c"
            "06035504290c05616c69636504333031a02f06062b0601050202a0253023"
            "a00d1b0b4558414d504c452e434f4da1123010a003020101a10930071b05"
            "616c696365"
        )
    assert aad.hex() == expected_aad
    key = derive_encryption_key(
        b"K" * 32, "mcp/mcp.example.com@EXAMPLE.COM", 18, 1,
    )
    plaintext = encode_workload_identity_context(
        "opaque-token", {"agent": "a=b\nx", "empty": ""},
        service_request_id=REQUEST_ID,
    )
    encrypted = encrypt_workload_context(key, plaintext, nonce, aad)
    expected = WORKLOAD_ENVELOPE_SAN if with_san else WORKLOAD_ENVELOPE_NO_SAN
    assert encode_encrypted_workload_context(algorithm, encrypted).hex() == (
        expected
    )


@pytest.mark.parametrize("multibyte", [False, True])
def test_workload_context_token_size_boundary(multibyte):
    # SEQUENCE, version, token header, and the seven-byte request ID field.
    token_len = WORKLOAD_CONTEXT_MAX_PLAINTEXT - 18
    token = "é" * (token_len // 2) if multibyte else "x" * token_len
    assert len(encode_workload_identity_context(
        token, service_request_id=REQUEST_ID,
    )) == (
        WORKLOAD_CONTEXT_MAX_PLAINTEXT
    )
    with pytest.raises(ValueError, match="plaintext limit"):
        encode_workload_identity_context(
            token + "x", service_request_id=REQUEST_ID,
        )


def test_workload_context_metadata_size_boundary():
    # At these lengths, all nested DER lengths use the same long form.
    overhead = len(encode_workload_identity_context(
        "token", {"key": "v" * 256},
        service_request_id=REQUEST_ID,
    )) - 256
    value_len = WORKLOAD_CONTEXT_MAX_PLAINTEXT - overhead
    assert len(encode_workload_identity_context(
        "token", {"key": "v" * value_len},
        service_request_id=REQUEST_ID,
    )) == WORKLOAD_CONTEXT_MAX_PLAINTEXT
    with pytest.raises(ValueError, match="plaintext limit"):
        encode_workload_identity_context(
            "token", {"key": "v" * (value_len + 1)},
            service_request_id=REQUEST_ID,
        )


@pytest.mark.parametrize("token,metadata", [
    ("private-token\0end", None),
    ("private-token\ud800", None),
    ("private-token", {"key": "private-metadata\0end"}),
])
def test_workload_input_errors_do_not_expose_contents(token, metadata):
    with pytest.raises(ValueError) as raised:
        encode_workload_identity_context(
            token, metadata, service_request_id=REQUEST_ID,
        )
    assert "private-token" not in str(raised.value)
    assert "private-metadata" not in str(raised.value)
    assert raised.value.__suppress_context__ or raised.value.__context__ is None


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
    with pytest.raises(x509.ExtensionNotFound):
        cert.extensions.get_extension_for_oid(
            x509.ObjectIdentifier(OID_WORKLOAD_IDENTITY_CONTEXT),
        )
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

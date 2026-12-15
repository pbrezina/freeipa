# Authors:
#   Pavel Březina <pbrezina@redhat.com>
#
# Copyright (C) 2026  Red Hat
# see file 'COPYING' for use and warranty information
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import os
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, PropertyMock, call

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pyasn1.codec.der import decoder, encoder

from ipalib import workload_identity as wi
from ipalib.x509_attestation import KeytabEntry
from ipalib.x509_attestation.asn1 import (
    OID_KERBEROS_SERVICE_ISSUER_BINDING, OID_WORKLOAD_IDENTITY_CONTEXT,
    encode_workload_context_aad,
)
from ipalib.x509_attestation.crypto import derive_encryption_key
from ipalib.x509_attestation.cert import (
    build_workload_identity_attestation_cert,
)

pytestmark = pytest.mark.tier0

SERVICE = "mcp/mcp.example.com@EXAMPLE.COM"
USER = "alice@EXAMPLE.COM"
WI_PRINCIPAL = "BOT-123456-abcd1234@EXAMPLE.COM"
TOKEN = "opaque-token"
REQUEST_ID = "req-1"


@pytest.fixture
def acquisition(monkeypatch, tmp_path):
    source = tmp_path / "service.ccache"
    source.write_bytes(b"original service credentials")
    monkeypatch.setenv("KRB5CCNAME", f"FILE:{source}")

    private_key = ec.generate_private_key(ec.SECP256R1())
    state = SimpleNamespace(
        source=source,
        expected_env=f"FILE:{source}",
        private_key=private_key,
        public_key=private_key.public_key(),
        entry=KeytabEntry(SERVICE, 1, 18, b"K" * 32),
        service=Mock(),
        workload=Mock(),
        paths=[],
        store_environments=[],
    )
    state.service.name = SERVICE
    state.workload.name = WI_PRINCIPAL
    state.service.impersonate.return_value = state.workload
    state.credentials = Mock(return_value=state.service)
    state.name = Mock()
    state.release = Mock()
    state.keytab = Mock(return_value=state.entry)
    state.builder = Mock(return_value=b"attestation")
    state.fips = Mock(return_value=False)
    state.close = Mock(wraps=wi.krb5.krb5_cc_close)
    destroy = wi.krb5.krb5_cc_destroy

    def destroy_cache(context, cache):
        assert os.environ.get("KRB5CCNAME") == state.expected_env

        return destroy(context, cache)

    state.destroy = Mock(side_effect=destroy_cache)

    def store(destination, **kwargs):
        name = destination["ccache"]
        assert name.startswith("FILE:")

        path = Path(name.removeprefix("FILE:"))
        state.paths.append(path)
        state.store_environments.append(os.environ.get("KRB5CCNAME"))
        path.write_bytes(b"temporary workload credentials")

    state.store = store
    state.workload.store.side_effect = store

    monkeypatch.setattr(wi.gssapi, "Credentials", state.credentials)
    monkeypatch.setattr(wi.gssapi, "Name", state.name)
    monkeypatch.setattr(wi.gssapi.raw, "release_cred", state.release)
    monkeypatch.setattr(wi, "get_principal_keytab_key", state.keytab)
    monkeypatch.setattr(
        wi, "build_workload_identity_attestation_cert", state.builder
    )
    monkeypatch.setattr(wi, "_is_fips_mode", state.fips)
    monkeypatch.setattr(wi.krb5, "krb5_cc_destroy", state.destroy)
    monkeypatch.setattr(wi.krb5, "krb5_cc_close", state.close)
    monkeypatch.setattr(
        wi, "TemporaryDirectory", partial(TemporaryDirectory, dir=tmp_path),
    )

    return state


def assert_clean(state):
    assert os.environ.get("KRB5CCNAME") == state.expected_env
    assert state.source.read_bytes() == b"original service credentials"
    assert not list(state.source.parent.glob("ipa-workload-*"))


def test_identity_context(acquisition):
    state = acquisition

    identity = wi.IPAWorkloadIdentity(
        USER, state.public_key, oauth2_token=TOKEN,
        service_request_id=REQUEST_ID,
    )

    state.credentials.assert_not_called()
    state.keytab.assert_not_called()
    with pytest.raises(RuntimeError, match="has not been acquired"):
        _ = identity.principal

    with identity as acquired:
        assert acquired is identity
        assert identity.principal == WI_PRINCIPAL

        with pytest.raises(AttributeError):
            identity.principal = USER

    assert identity.principal == WI_PRINCIPAL
    assert_clean(state)


def test_construction_does_not_load_public_key(acquisition, tmp_path):
    state = acquisition

    identity = wi.IPAWorkloadIdentity(
        USER, tmp_path / "missing.crt", oauth2_token=TOKEN,
        service_request_id=REQUEST_ID,
    )

    state.credentials.assert_not_called()
    state.keytab.assert_not_called()
    state.builder.assert_not_called()
    with pytest.raises(RuntimeError, match="has not been acquired"):
        _ = identity.principal

    assert_clean(state)


def test_context_is_single_use(acquisition):
    state = acquisition
    identity = wi.acquire_kerberos_workload_identity(
        USER, state.public_key, oauth2_token=TOKEN,
        service_request_id=REQUEST_ID,
    )

    with identity:
        selected = os.environ["KRB5CCNAME"]

        with pytest.raises(RuntimeError, match="single-use"):
            with identity:
                pytest.fail("Nested entry was accepted")

        assert os.environ["KRB5CCNAME"] == selected
        state.release.assert_not_called()

    with pytest.raises(RuntimeError, match="single-use"):
        with identity:
            pytest.fail("Repeated entry was accepted")

    state.credentials.assert_called_once()
    state.destroy.assert_called_once()
    assert state.release.call_args_list == [
        call(state.workload), call(state.service),
    ]
    assert_clean(state)


def test_failed_entry_is_single_use(acquisition):
    state = acquisition
    state.workload.store.side_effect = RuntimeError("store failed")
    identity = wi.acquire_kerberos_workload_identity(
        USER, state.public_key, oauth2_token=TOKEN,
        service_request_id=REQUEST_ID,
    )

    with pytest.raises(RuntimeError, match="store failed"):
        with identity:
            pytest.fail("Failed acquisition yielded an identity")

    with pytest.raises(RuntimeError, match="has not been acquired"):
        _ = identity.principal

    with pytest.raises(RuntimeError, match="single-use"):
        with identity:
            pytest.fail("Failed context was reused")

    state.credentials.assert_called_once()
    state.close.assert_called_once()
    assert state.release.call_args_list == [
        call(state.workload), call(state.service),
    ]
    assert_clean(state)


@pytest.mark.parametrize("written", [False, True])
def test_interrupted_entry(acquisition, written):
    state = acquisition
    error = KeyboardInterrupt()

    def store_and_interrupt(destination, **kwargs):
        if written:
            state.store(destination, **kwargs)

        raise error

    state.workload.store.side_effect = store_and_interrupt
    identity = wi.acquire_kerberos_workload_identity(
        USER, state.public_key, oauth2_token=TOKEN,
        service_request_id=REQUEST_ID,
    )

    with pytest.raises(KeyboardInterrupt) as raised:
        with identity:
            pytest.fail("Interrupted acquisition yielded an identity")

    assert raised.value is error

    with pytest.raises(RuntimeError, match="has not been acquired"):
        _ = identity.principal

    with pytest.raises(RuntimeError, match="single-use"):
        with identity:
            pytest.fail("Interrupted context was reused")

    assert state.release.call_args_list == [
        call(state.workload), call(state.service),
    ]

    if written:
        state.destroy.assert_called_once()
        state.close.assert_not_called()
    else:
        state.destroy.assert_not_called()
        state.close.assert_called_once()

    assert_clean(state)


@pytest.mark.parametrize("service", [
    "mcp", "httpd", "HTTP", r"mcp\@prod", r"mcp\/prod", r"mcp\\prod",
])
@pytest.mark.parametrize("fips_mode", [False, True])
def test_acquire_workload_identity(acquisition, service, fips_mode):
    state = acquisition
    state.service.name = f"{service}/mcp.example.com@EXAMPLE.COM"
    state.entry.principal = state.service.name
    state.fips.return_value = fips_mode

    manager = wi.acquire_kerberos_workload_identity(
        USER, state.public_key, keytab_path="/service.keytab",
        oauth2_token=TOKEN, metadata={"agent": "a=b\nx"},
        service_request_id=REQUEST_ID,
    )

    assert isinstance(manager, wi.IPAWorkloadIdentity)
    # Acquisition and cache selection happen only on entering the context.
    state.credentials.assert_not_called()

    with manager as identity:
        assert identity is manager
        assert identity.principal == WI_PRINCIPAL

        state.credentials.assert_called_once_with(
            usage="initiate", mechs=[wi.gssapi.MechType.kerberos],
        )
        state.keytab.assert_called_once_with(
            state.service.name,
            keytab_path="/service.keytab",
            fips_mode=fips_mode,
        )
        state.builder.assert_called_once_with(
            USER, state.public_key, state.entry,
            oauth2_token=TOKEN, metadata={"agent": "a=b\nx"},
            service_request_id=REQUEST_ID,
        )
        state.name.assert_called_once_with(
            b"attestation", name_type=wi.GSS_KRB5_NT_X509_CERT,
        )
        state.service.impersonate.assert_called_once_with(
            state.name.return_value,
            mechs=[wi.gssapi.MechType.kerberos],
            usage="initiate",
        )

        cache_name = os.environ["KRB5CCNAME"]
        state.workload.store.assert_called_once_with(
            {"ccache": cache_name},
            usage="initiate",
            mech=wi.gssapi.MechType.kerberos,
            overwrite=True,
            set_default=False,
        )
        assert state.store_environments == [state.expected_env]
        assert state.paths[0].read_bytes() == b"temporary workload credentials"
        assert state.paths[0].parent.stat().st_mode & 0o777 == 0o700
        state.release.assert_not_called()

    assert_clean(state)
    state.destroy.assert_called_once()
    assert state.release.call_args_list == [
        call(state.workload), call(state.service),
    ]


@pytest.mark.parametrize("source", [
    "object", "public-key-file", "certificate",
])
def test_public_key_sources(acquisition, tmp_path, source):
    state = acquisition
    state.builder.side_effect = build_workload_identity_attestation_cert

    if source == "object":
        public_key = state.public_key
    elif source == "public-key-file":
        path = tmp_path / "service.pem"
        path.write_bytes(state.public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
        public_key = str(path)
    else:
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "mcp")])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(state.public_key)
            .serial_number(1)
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=1))
            .sign(state.private_key, hashes.SHA256())
        )
        public_key = tmp_path / "service.crt"
        public_key.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    with wi.acquire_kerberos_workload_identity(
        USER, public_key, oauth2_token=TOKEN, metadata={"agent": "test"},
        service_request_id=REQUEST_ID,
    ):
        actual_key = state.builder.call_args.args[1]
        assert actual_key.public_numbers() == state.public_key.public_numbers()
        assert state.keytab.call_args.kwargs["keytab_path"] is None

        cert = x509.load_der_x509_certificate(state.name.call_args.args[0])
        issuer = cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        assert issuer[0].value == SERVICE
        context = cert.extensions.get_extension_for_oid(
            x509.ObjectIdentifier(OID_WORKLOAD_IDENTITY_CONTEXT),
        )
        envelope, rest = decoder.decode(context.value.value)
        assert not rest
        algorithm = envelope[1]
        binding = cert.extensions.get_extension_for_oid(
            x509.ObjectIdentifier(OID_KERBEROS_SERVICE_ISSUER_BINDING),
        ).value.value
        aad = encode_workload_context_aad(
            encoder.encode(algorithm), binding, cert.serial_number,
            cert.not_valid_before_utc, cert.not_valid_after_utc,
            cert.subject.public_bytes(),
            cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName,
            ).value.public_bytes(),
        )
        key = derive_encryption_key(
            state.entry.key, SERVICE, state.entry.enctype, state.entry.kvno,
        )
        plaintext = AESGCM(key).decrypt(
            bytes(algorithm[1][0]), bytes(envelope[2]), aad,
        )
        payload, rest = decoder.decode(plaintext)
        assert not rest
        assert int(payload[0]) == 1
        assert bytes(payload[1]) == TOKEN.encode()
        assert str(payload[2]) == REQUEST_ID
        assert [(str(pair[0]), str(pair[1])) for pair in payload[3]] == [
            ("agent", "test"),
        ]

    assert_clean(state)


@pytest.mark.parametrize("principal", [
    "alice@EXAMPLE.COM",
    "mcp/mcp.example.com",
    "mcp/extra/mcp.example.com@EXAMPLE.COM",
])
def test_attestation_rejects_invalid_issuer(acquisition, principal):
    state = acquisition
    state.service.name = principal
    state.entry.principal = principal
    state.builder.side_effect = build_workload_identity_attestation_cert

    with pytest.raises(ValueError, match="service/host@REALM"):
        with wi.acquire_kerberos_workload_identity(
            USER, state.public_key, oauth2_token=TOKEN,
            service_request_id=REQUEST_ID,
        ):
            pytest.fail("Invalid attestation issuer was accepted")

    state.keytab.assert_called_once()
    state.builder.assert_called_once()
    state.release.assert_called_once_with(state.service)
    assert_clean(state)


def test_no_service_credentials(acquisition):
    state = acquisition
    state.credentials.side_effect = RuntimeError("No service credentials")

    with pytest.raises(RuntimeError, match="No service credentials"):
        with wi.acquire_kerberos_workload_identity(
            USER, state.public_key, oauth2_token=TOKEN,
            service_request_id=REQUEST_ID,
        ):
            pytest.fail("Missing service credentials were accepted")

    state.keytab.assert_not_called()
    state.release.assert_not_called()
    assert_clean(state)


@pytest.mark.parametrize("exists", [False, True])
def test_public_key_file_failure(acquisition, tmp_path, exists):
    state = acquisition
    path = tmp_path / "invalid.pem"
    if exists:
        path.write_bytes(b"not a public key or certificate")
    error = ValueError if exists else FileNotFoundError

    with pytest.raises(error):
        with wi.acquire_kerberos_workload_identity(
            USER, path, oauth2_token=TOKEN,
            service_request_id=REQUEST_ID,
        ):
            pytest.fail("Invalid public-key file was accepted")

    state.builder.assert_not_called()
    state.release.assert_called_once_with(state.service)
    assert_clean(state)


@pytest.mark.parametrize("stage", [
    "keytab", "builder", "name", "impersonate", "store", "empty-store",
])
def test_acquisition_failure(acquisition, stage):
    state = acquisition
    error = RuntimeError(f"{stage} failed")

    if stage == "impersonate":
        state.service.impersonate.side_effect = error
    elif stage == "store":
        def store_and_fail(destination, **kwargs):
            state.store(destination, **kwargs)
            raise error

        state.workload.store.side_effect = store_and_fail
    elif stage == "empty-store":
        state.workload.store.side_effect = error
    else:
        getattr(state, stage).side_effect = error

    with pytest.raises(RuntimeError, match=f"{stage} failed"):
        with wi.acquire_kerberos_workload_identity(
            USER, state.public_key, oauth2_token=TOKEN,
            service_request_id=REQUEST_ID,
        ):
            pytest.fail("Failed acquisition yielded an identity")

    assert_clean(state)
    if stage in ("store", "empty-store"):
        assert state.release.call_args_list == [
            call(state.workload), call(state.service),
        ]
        if stage == "store":
            state.destroy.assert_called_once()
        else:
            state.destroy.assert_not_called()
            state.close.assert_called_once()
    else:
        state.release.assert_called_once_with(state.service)


@pytest.mark.parametrize("credential", ["service", "workload"])
def test_credential_name_failure(acquisition, credential):
    state = acquisition
    type(getattr(state, credential)).name = PropertyMock(
        side_effect=RuntimeError("credential name failed"),
    )

    with pytest.raises(RuntimeError, match="credential name failed"):
        with wi.acquire_kerberos_workload_identity(
            USER, state.public_key, oauth2_token=TOKEN,
            service_request_id=REQUEST_ID,
        ):
            pytest.fail("Failed credential inquiry yielded an identity")

    expected = [call(state.service)]
    if credential == "workload":
        expected.insert(0, call(state.workload))

    assert state.release.call_args_list == expected
    state.destroy.assert_not_called()
    assert_clean(state)


@pytest.mark.parametrize("error", [
    RuntimeError("body failed"), KeyboardInterrupt(),
])
def test_body_failure(acquisition, error):
    state = acquisition

    with pytest.raises(type(error)) as raised:
        with wi.acquire_kerberos_workload_identity(
            USER, state.public_key, oauth2_token=TOKEN,
            service_request_id=REQUEST_ID,
        ):
            raise error

    assert raised.value is error
    assert_clean(state)
    state.destroy.assert_called_once()
    assert state.release.call_args_list == [
        call(state.workload), call(state.service),
    ]


def test_previously_unset_cache(acquisition, monkeypatch):
    state = acquisition
    monkeypatch.delenv("KRB5CCNAME")
    state.expected_env = None

    with wi.acquire_kerberos_workload_identity(
        USER, state.public_key, oauth2_token=TOKEN,
        service_request_id=REQUEST_ID,
    ):
        assert "KRB5CCNAME" in os.environ

    assert_clean(state)


def test_unique_caches(acquisition):
    state = acquisition

    for _ in range(2):
        with wi.acquire_kerberos_workload_identity(
            USER, state.public_key, oauth2_token=TOKEN,
            service_request_id=REQUEST_ID,
        ):
            pass

    assert state.paths[0] != state.paths[1]
    assert state.destroy.call_count == 2
    assert_clean(state)


def test_cache_resolution_failure(acquisition, monkeypatch):
    state = acquisition
    monkeypatch.setattr(
        wi.krb5, "krb5_cc_resolve",
        Mock(side_effect=RuntimeError("resolve failed")),
    )

    with pytest.raises(RuntimeError, match="resolve failed"):
        with wi.acquire_kerberos_workload_identity(
            USER, state.public_key, oauth2_token=TOKEN,
            service_request_id=REQUEST_ID,
        ):
            pytest.fail("Failed cache resolution yielded an identity")

    assert_clean(state)
    assert state.release.call_args_list == [
        call(state.workload), call(state.service),
    ]


def test_cache_destruction_failure(acquisition, monkeypatch):
    state = acquisition
    destroy = wi.krb5.krb5_cc_destroy

    def destroy_and_fail(context, cache):
        destroy(context, cache)
        raise RuntimeError("destroy failed")

    monkeypatch.setattr(wi.krb5, "krb5_cc_destroy", destroy_and_fail)

    with pytest.raises(RuntimeError, match="destroy failed"):
        with wi.acquire_kerberos_workload_identity(
            USER, state.public_key, oauth2_token=TOKEN,
            service_request_id=REQUEST_ID,
        ):
            pass

    assert_clean(state)
    assert state.release.call_args_list == [
        call(state.workload), call(state.service),
    ]


def test_credential_release_failure(acquisition):
    state = acquisition

    def release(creds):
        if creds is state.workload:
            raise RuntimeError("release failed")

    state.release.side_effect = release

    with pytest.raises(RuntimeError, match="release failed"):
        with wi.acquire_kerberos_workload_identity(
            USER, state.public_key, oauth2_token=TOKEN,
            service_request_id=REQUEST_ID,
        ):
            pass

    assert_clean(state)
    state.destroy.assert_called_once()
    assert state.release.call_args_list == [
        call(state.workload), call(state.service),
    ]


def test_unwritten_cache(acquisition):
    state = acquisition

    with wi._temporary_ccache() as name:
        assert name.startswith("FILE:")

    state.destroy.assert_not_called()
    state.close.assert_called_once()
    assert_clean(state)


@pytest.mark.parametrize("factory", [
    wi.acquire_kerberos_workload_identity, wi.IPAWorkloadIdentity,
])
def test_token_required(acquisition, factory):
    with pytest.raises(TypeError, match="oauth2_token"):
        factory(USER, acquisition.public_key, service_request_id=REQUEST_ID)
    acquisition.credentials.assert_not_called()


def test_builder_token_required(acquisition):
    with pytest.raises(TypeError, match="oauth2_token"):
        build_workload_identity_attestation_cert(
            USER, acquisition.public_key, acquisition.entry,
            service_request_id=REQUEST_ID,
        )
    assert_clean(acquisition)


@pytest.mark.parametrize("factory", [
    wi.acquire_kerberos_workload_identity, wi.IPAWorkloadIdentity,
])
def test_service_request_id_required(acquisition, factory):
    with pytest.raises(TypeError, match="service_request_id"):
        factory(USER, acquisition.public_key, oauth2_token=TOKEN)
    acquisition.credentials.assert_not_called()


def test_builder_service_request_id_required(acquisition):
    with pytest.raises(TypeError, match="service_request_id"):
        build_workload_identity_attestation_cert(
            USER, acquisition.public_key, acquisition.entry, oauth2_token=TOKEN,
        )
    assert_clean(acquisition)


@pytest.mark.parametrize("request_id,error", [
    (None, TypeError), (b"request", TypeError), (1, TypeError),
    ("", ValueError), ("request\0id", ValueError), ("\ud800", ValueError),
    ("x" * 16384, ValueError),
])
def test_invalid_service_request_id(acquisition, request_id, error):
    with pytest.raises(error):
        wi.acquire_kerberos_workload_identity(
            USER, acquisition.public_key, oauth2_token=TOKEN,
            service_request_id=request_id,
        )
    acquisition.credentials.assert_not_called()
    acquisition.builder.assert_not_called()
    assert_clean(acquisition)


@pytest.mark.parametrize("token,metadata,error", [
    (None, None, TypeError), ("", None, ValueError),
    ("secret\0token", None, ValueError),
    ("Bearer secret", None, ValueError),
    ("\ud800-secret", None, ValueError),
    (TOKEN, [("key", "value")], TypeError),
    (TOKEN, {"": "secret"}, ValueError),
    (TOKEN, {"key": None}, TypeError),
    (TOKEN, {"key": "secret\0value"}, ValueError),
    ("x" * 16384, None, ValueError),
])
def test_invalid_context_before_acquisition(
    acquisition, token, metadata, error,
):
    with pytest.raises(error):
        wi.acquire_kerberos_workload_identity(
            USER, acquisition.public_key, oauth2_token=token, metadata=metadata,
            service_request_id=REQUEST_ID,
        )
    acquisition.credentials.assert_not_called()
    acquisition.keytab.assert_not_called()
    acquisition.builder.assert_not_called()
    assert_clean(acquisition)


def test_metadata_snapshot_and_reference_cleanup(acquisition):
    state = acquisition
    metadata = {"agent": "original"}
    identity = wi.acquire_kerberos_workload_identity(
        USER, state.public_key, oauth2_token=TOKEN, metadata=metadata,
        service_request_id=REQUEST_ID,
    )
    metadata["agent"] = "changed"
    metadata["new"] = "not included"

    def import_certificate(*args, **kwargs):
        assert identity._oauth2_token is None
        assert identity._metadata is None
        return Mock()

    state.name.side_effect = import_certificate
    with identity:
        state.builder.assert_called_once_with(
            USER, state.public_key, state.entry,
            oauth2_token=TOKEN, metadata={"agent": "original"},
            service_request_id=REQUEST_ID,
        )
    assert identity._oauth2_token is None
    assert identity._metadata is None
    assert_clean(state)


@pytest.mark.parametrize("stage", [
    "credentials", "keytab", "builder", "name", "impersonate", "store",
    "release",
])
def test_sensitive_references_on_failure(acquisition, stage):
    state = acquisition
    target = (state.service.impersonate if stage == "impersonate"
              else state.workload.store if stage == "store"
              else getattr(state, stage))
    target.side_effect = RuntimeError("injected failure")
    identity = wi.acquire_kerberos_workload_identity(
        USER, state.public_key, oauth2_token=TOKEN,
        service_request_id=REQUEST_ID,
        metadata={"agent": "secret"},
    )
    with pytest.raises(RuntimeError, match="injected failure"):
        with identity:
            pass
    assert identity._oauth2_token is None
    assert identity._metadata is None
    assert_clean(state)

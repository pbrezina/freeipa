#
# Copyright (C) 2026 FreeIPA Contributors see COPYING for license
#

import os
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ipalib import workload_identity as wi
from ipalib.x509_attestation import KeytabEntry

pytestmark = pytest.mark.tier0

SERVICE = "mcp/mcp.example.com@EXAMPLE.COM"
USER = "alice@EXAMPLE.COM"
WI_PRINCIPAL = "BOT-123456-abcd1234@EXAMPLE.COM"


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
    monkeypatch.setattr(wi, "get_host_keytab_key", state.keytab)
    monkeypatch.setattr(wi, "build_workload_identity_attestation_cert",
                        state.builder)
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
    identity = wi.IPAWorkloadIdentity(USER, state.public_key)
    state.credentials.assert_not_called()
    with pytest.raises(RuntimeError, match="has not been acquired"):
        _ = identity.principal

    with identity as acquired:
        assert acquired is identity
        assert identity.principal == WI_PRINCIPAL
        with pytest.raises(AttributeError):
            identity.principal = USER

    assert identity.principal == WI_PRINCIPAL
    assert_clean(state)


def test_context_is_single_use(acquisition):
    state = acquisition
    identity = wi.acquire_kerberos_workload_identity(USER, state.public_key)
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
    identity = wi.acquire_kerberos_workload_identity(USER, state.public_key)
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


@pytest.mark.parametrize("service", ["mcp", "httpd", "HTTP"])
@pytest.mark.parametrize("fips_mode", [False, True])
def test_acquire_workload_identity(acquisition, service, fips_mode):
    state = acquisition
    state.service.name = f"{service}/mcp.example.com@EXAMPLE.COM"
    state.entry.principal = state.service.name
    state.fips.return_value = fips_mode
    manager = wi.acquire_kerberos_workload_identity(
        USER, state.public_key, keytab_path="/service.keytab",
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
            hostname="mcp.example.com",
            realm="EXAMPLE.COM",
            keytab_path="/service.keytab",
            fips_mode=fips_mode,
            service_type=service,
        )
        state.builder.assert_called_once_with(
            USER, state.public_key, state.entry,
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


@pytest.mark.parametrize("source", ["object", "public-key-file", "certificate"])
def test_public_key_sources(acquisition, tmp_path, source):
    state = acquisition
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

    with wi.acquire_kerberos_workload_identity(USER, public_key):
        actual_key = state.builder.call_args.args[1]
        assert actual_key.public_numbers() == state.public_key.public_numbers()
        assert state.keytab.call_args.kwargs["keytab_path"] is None
    assert_clean(state)


@pytest.mark.parametrize("principal", [
    "alice@EXAMPLE.COM",
    "mcp/mcp.example.com",
    "mcp/extra/mcp.example.com@EXAMPLE.COM",
])
def test_invalid_service_identity(acquisition, principal):
    state = acquisition
    state.service.name = principal
    with pytest.raises(ValueError, match="service/host@REALM"):
        with wi.acquire_kerberos_workload_identity(USER, state.public_key):
            pytest.fail("Invalid service identity was accepted")
    state.keytab.assert_not_called()
    state.release.assert_called_once_with(state.service)
    assert_clean(state)


def test_no_service_credentials(acquisition):
    state = acquisition
    state.credentials.side_effect = RuntimeError("No service credentials")
    with pytest.raises(RuntimeError, match="No service credentials"):
        with wi.acquire_kerberos_workload_identity(USER, state.public_key):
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
        with wi.acquire_kerberos_workload_identity(USER, path):
            pytest.fail("Invalid public-key file was accepted")
    state.builder.assert_not_called()
    state.release.assert_called_once_with(state.service)
    assert_clean(state)


@pytest.mark.parametrize("stage", [
    "keytab", "builder", "impersonate", "store", "empty-store",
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
        with wi.acquire_kerberos_workload_identity(USER, state.public_key):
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


@pytest.mark.parametrize("error", [
    RuntimeError("body failed"), KeyboardInterrupt(),
])
def test_body_failure(acquisition, error):
    state = acquisition
    with pytest.raises(type(error)) as raised:
        with wi.acquire_kerberos_workload_identity(USER, state.public_key):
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
    with wi.acquire_kerberos_workload_identity(USER, state.public_key):
        assert "KRB5CCNAME" in os.environ
    assert_clean(state)


def test_unique_caches(acquisition):
    state = acquisition
    for _ in range(2):
        with wi.acquire_kerberos_workload_identity(USER, state.public_key):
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
        with wi.acquire_kerberos_workload_identity(USER, state.public_key):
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
        with wi.acquire_kerberos_workload_identity(USER, state.public_key):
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
        with wi.acquire_kerberos_workload_identity(USER, state.public_key):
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

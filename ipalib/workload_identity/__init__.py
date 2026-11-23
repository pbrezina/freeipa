#
# Copyright (C) 2026 FreeIPA Contributors see COPYING for license
#
"""Acquire a Kerberos workload identity for use within a with block.

The service must already have a TGT in its current credential cache. The
temporary KRB5CCNAME override is a development workaround and is not safe
for overlapping impersonation contexts in threads or asynchronous tasks.

BOT issuance, OAuth2 tokens, and workload metadata are not implemented yet.
The result always reports the principal actually returned by the KDC.
"""

import ctypes
import os
from contextlib import ExitStack, contextmanager
from tempfile import TemporaryDirectory

import gssapi
from cryptography.hazmat.primitives.serialization import load_der_public_key

from ipalib import x509
from ipalib.x509_attestation import (
    build_workload_identity_attestation_cert,
    get_host_keytab_key,
)
from ipalib.x509_attestation.cert import _is_fips_mode
from ipalib.x509_attestation.gss import GSS_KRB5_NT_X509_CERT
from ipapython import kerberos as krb5

__all__ = ["IPAWorkloadIdentity", "acquire_kerberos_workload_identity"]


@contextmanager
def _temporary_ccache():
    with TemporaryDirectory(prefix="ipa-workload-") as directory:
        path = os.path.join(directory, "ccache")
        name = f"FILE:{path}"
        context = krb5.krb5_context()
        cache = krb5.krb5_ccache()
        try:
            krb5.krb5_init_context(ctypes.byref(context))
            krb5.krb5_cc_resolve(context, os.fsencode(name),
                                 ctypes.byref(cache))
            yield name
        finally:
            try:
                if cache:
                    if os.path.exists(path):
                        # Destroy closes the handle as well as the cache.
                        krb5.krb5_cc_destroy(context, cache)
                    else:
                        # Acquisition may have failed before storing anything.
                        krb5.krb5_cc_close(context, cache)
            finally:
                if context:
                    krb5.krb5_free_context(context)


@contextmanager
def _use_ccache(name):
    previous = os.environ.get("KRB5CCNAME")
    os.environ["KRB5CCNAME"] = name
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("KRB5CCNAME", None)
        else:
            os.environ["KRB5CCNAME"] = previous


class IPAWorkloadIdentity:
    """Acquire and temporarily select S4U2Self credentials.

    Construction stores the configuration without acquiring credentials.
    Entering this single-use context acquires the identity and returns self.

    Parameters
    ----------
    user:            Realm-qualified, single-component user principal.
    service_pubkey:  Cryptography public-key object or a path to a PEM
                     public-key or certificate file.
    keytab_path:     Service keytab used for attestation signing; None uses
                     the default keytab. The service TGT must already exist.

    This context changes process-wide KRB5CCNAME. Do not overlap it with
    other threads or asynchronous tasks using Kerberos. Cleanup does not
    revoke credential copies or terminate established security contexts.
    """
    def __init__(
        self,
        user: str,
        service_pubkey,
        *,
        keytab_path: str | None = None,
    ):
        self._user = user
        self._service_pubkey = service_pubkey
        self._keytab_path = keytab_path
        self._principal: str | None = None
        self._stack: ExitStack | None = None

    @property
    def principal(self) -> str:
        """The KDC-issued principal, available after successful entry."""
        if self._principal is None:
            raise RuntimeError("Workload identity has not been acquired")
        return self._principal

    def __enter__(self) -> "IPAWorkloadIdentity":
        if self._stack is not None:
            raise RuntimeError("Workload identity context is single-use")

        self._stack = ExitStack()
        # Python does not call __exit__ when __enter__ fails. Keep ownership
        # here until every acquisition step has succeeded.
        with self._stack as stack:
            service_creds = gssapi.Credentials(
                usage="initiate", mechs=[gssapi.MechType.kerberos],
            )
            stack.callback(gssapi.raw.release_cred, service_creds)
            issuer = krb5.parse_principal(str(service_creds.name))
            if (len(issuer.components) != 2 or not all(issuer.components)
                    or not issuer.realm):
                raise ValueError("Expected service/host@REALM credentials")

            entry = get_host_keytab_key(
                hostname=issuer.hostname,
                realm=issuer.realm,
                keytab_path=self._keytab_path,
                fips_mode=_is_fips_mode(),
                service_type=issuer.service_name,
            )
            service_pubkey = self._service_pubkey
            if isinstance(service_pubkey, (str, os.PathLike)):
                service_pubkey = load_der_public_key(
                    x509.load_public_key_from_file(service_pubkey),
                )
            cert_der = build_workload_identity_attestation_cert(
                self._user, service_pubkey, entry,
            )
            cert_name = gssapi.Name(cert_der, name_type=GSS_KRB5_NT_X509_CERT)
            workload_creds = service_creds.impersonate(
                cert_name, mechs=[gssapi.MechType.kerberos], usage="initiate",
            )
            stack.callback(gssapi.raw.release_cred, workload_creds)
            principal = str(workload_creds.name)

            cache_name = stack.enter_context(_temporary_ccache())
            workload_creds.store(
                {"ccache": cache_name},
                usage="initiate",
                mech=gssapi.MechType.kerberos,
                overwrite=True,
                set_default=False,
            )
            stack.enter_context(_use_ccache(cache_name))
            self._stack = stack.pop_all()
            self._principal = principal
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        if self._stack is None:
            return False
        return self._stack.__exit__(exc_type, exc_value, traceback)


def acquire_kerberos_workload_identity(
    user: str,
    service_pubkey,
    *,
    keytab_path: str | None = None,
) -> IPAWorkloadIdentity:
    """Create an IPAWorkloadIdentity context without acquiring credentials.

    See IPAWorkloadIdentity for parameters and credential lifetime.
    """
    return IPAWorkloadIdentity(
        user, service_pubkey, keytab_path=keytab_path,
    )

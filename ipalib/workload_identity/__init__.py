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

"""Acquire a Kerberos workload identity for use within a with block.

The service must already have a TGT in its current credential cache. The
temporary KRB5CCNAME override is a development workaround and is not safe
for overlapping impersonation contexts in threads or asynchronous tasks.

OAuth2 tokens and optional workload metadata are sent in encrypted context.
The result always reports the principal actually returned by the KDC.
"""

import ctypes
import os
from collections.abc import Mapping
from contextlib import AbstractContextManager, contextmanager
from tempfile import TemporaryDirectory

import gssapi
from cryptography.hazmat.primitives.serialization import load_der_public_key

from ipalib import x509
from ipalib.x509_attestation import (
    build_workload_identity_attestation_cert,
    get_principal_keytab_key,
)
from ipalib.x509_attestation.cert import _is_fips_mode
from ipalib.x509_attestation.asn1 import encode_workload_identity_context
from ipalib.x509_attestation.gss import GSS_KRB5_NT_X509_CERT
from ipapython import kerberos as krb5

__all__ = ["IPAWorkloadIdentity", "acquire_kerberos_workload_identity"]


def _load_public_key(service_pubkey):
    """Accept a public-key object or load a PEM public key or certificate."""
    if isinstance(service_pubkey, (str, os.PathLike)):
        return load_der_public_key(
            x509.load_public_key_from_file(service_pubkey),
        )

    return service_pubkey


@contextmanager
def _temporary_ccache():
    with TemporaryDirectory(prefix="ipa-workload-") as directory:
        path = os.path.join(directory, "ccache")
        name = f"FILE:{path}"
        context = krb5.krb5_context()
        cache = krb5.krb5_ccache()

        try:
            krb5.krb5_init_context(ctypes.byref(context))
            krb5.krb5_cc_resolve(
                context, os.fsencode(name), ctypes.byref(cache)
            )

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
    oauth2_token:    Required raw OAuth2 user or OBO token.
    service_request_id: Required originating service request identifier.
    metadata:        Optional string-to-string mapping, copied at construction.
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
        oauth2_token: str,
        service_request_id: str,
        metadata: Mapping[str, str] | None = None,
        keytab_path: str | None = None,
    ):
        if metadata is not None:
            if not isinstance(metadata, Mapping):
                raise TypeError("Workload metadata must be a mapping")
            metadata = dict(metadata)
        # Check the complete encoded size before acquiring any credentials.
        encode_workload_identity_context(
            oauth2_token, metadata, service_request_id=service_request_id,
        )
        self._user = user
        self._service_pubkey = service_pubkey
        self._keytab_path = keytab_path
        self._oauth2_token: str | None = oauth2_token
        self._metadata = metadata
        self._service_request_id = service_request_id
        self._principal: str | None = None
        self._entered = False
        self._service_creds = None
        self._workload_creds = None
        self._cache_context: AbstractContextManager[str] | None = None
        self._cache_selection: AbstractContextManager[None] | None = None

    @property
    def principal(self) -> str:
        """The KDC-issued principal, available after successful entry."""
        if self._principal is None:
            raise RuntimeError("Workload identity has not been acquired")

        return self._principal

    def __enter__(self) -> "IPAWorkloadIdentity":
        if self._entered:
            raise RuntimeError("Workload identity context is single-use")

        self._entered = True

        try:
            service_creds = self._service_creds = gssapi.Credentials(
                usage="initiate", mechs=[gssapi.MechType.kerberos],
            )

            try:
                cert_der = self._build_attestation(str(service_creds.name))
            finally:
                self._oauth2_token = None
                self._metadata = None
            cert_name = gssapi.Name(cert_der, name_type=GSS_KRB5_NT_X509_CERT)

            workload_creds = self._workload_creds = service_creds.impersonate(
                cert_name, mechs=[gssapi.MechType.kerberos], usage="initiate",
            )
            principal = str(workload_creds.name)

            cache_context = _temporary_ccache()
            cache_name = cache_context.__enter__()
            self._cache_context = cache_context

            workload_creds.store(
                {"ccache": cache_name},
                usage="initiate",
                mech=gssapi.MechType.kerberos,
                overwrite=True,
                set_default=False,
            )

            cache_selection = _use_ccache(cache_name)
            cache_selection.__enter__()
            self._cache_selection = cache_selection
            self._principal = principal
        except BaseException:
            self._cleanup()
            raise

        return self

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        self._cleanup()

        return False

    def _cleanup(self):
        self._oauth2_token = None
        self._metadata = None
        cache_selection, self._cache_selection = self._cache_selection, None
        cache_context, self._cache_context = self._cache_context, None
        workload_creds, self._workload_creds = self._workload_creds, None
        service_creds, self._service_creds = self._service_creds, None

        try:
            if cache_selection is not None:
                cache_selection.__exit__(None, None, None)
        finally:
            try:
                if cache_context is not None:
                    cache_context.__exit__(None, None, None)
            finally:
                try:
                    if workload_creds is not None:
                        gssapi.raw.release_cred(workload_creds)
                finally:
                    if service_creds is not None:
                        gssapi.raw.release_cred(service_creds)

    def _build_attestation(self, service_principal: str) -> bytes:
        entry = get_principal_keytab_key(
            service_principal,
            keytab_path=self._keytab_path,
            fips_mode=_is_fips_mode(),
        )

        return build_workload_identity_attestation_cert(
            self._user, _load_public_key(self._service_pubkey), entry,
            oauth2_token=self._oauth2_token, metadata=self._metadata,
            service_request_id=self._service_request_id,
        )


def acquire_kerberos_workload_identity(
    user: str,
    service_pubkey,
    *,
    oauth2_token: str,
    service_request_id: str,
    metadata: Mapping[str, str] | None = None,
    keytab_path: str | None = None,
) -> IPAWorkloadIdentity:
    """Create an IPAWorkloadIdentity context without acquiring credentials.

    See IPAWorkloadIdentity for parameters and credential lifetime.
    """
    return IPAWorkloadIdentity(
        user, service_pubkey, oauth2_token=oauth2_token, metadata=metadata,
        service_request_id=service_request_id,
        keytab_path=keytab_path,
    )

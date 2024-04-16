#
# Copyright (C) 2017  FreeIPA Contributors see COPYING for license
#

"""
Test the `session_storage.py` module.
"""
import ctypes

import pytest

from ipapython import session_storage
from ipapython.kerberos import KRB5Error


def test_session_storage_file_cache(tmp_path, monkeypatch):
    """Exercise the native ABI without a KDC or an existing user's cache."""
    storage = session_storage
    krb5 = storage.krb5
    monkeypatch.setenv('KRB5CCNAME', 'FILE:{}'.format(tmp_path / 'ccache'))
    principal_name = 'testuser@IPA.TEST'
    context = krb5.krb5_context()
    principal = krb5.krb5_principal()
    ccache = krb5.krb5_ccache()
    initialize = krb5.LIBKRB5.krb5_cc_initialize
    initialize.argtypes = (
        krb5.krb5_context, krb5.krb5_ccache, krb5.krb5_principal,
    )
    initialize.restype = krb5.krb5_error_code
    initialize.errcheck = krb5.krb5_errcheck
    try:
        krb5.krb5_init_context(ctypes.byref(context))
        krb5.krb5_parse_name(
            context, principal_name.encode('ascii'), ctypes.byref(principal),
        )
        krb5.krb5_cc_default(context, ctypes.byref(ccache))
        initialize(context, ccache, principal)
    finally:
        if ccache:
            krb5.krb5_cc_close(context, ccache)
        if principal:
            krb5.krb5_free_principal(context, principal)
        if context:
            krb5.krb5_free_context(context)

    storage.store_data(principal_name, 'test-key', b'synthetic-value')
    assert storage.get_data(principal_name, 'test-key') == b'synthetic-value'
    storage.remove_data(principal_name, 'test-key')
    assert storage.get_data(principal_name, 'test-key') is None


@pytest.mark.skip_ipaclient_unittest
@pytest.mark.needs_ipaapi
class test_session_storage:
    """
    Test the session storage interface
    """

    @pytest.fixture(autouse=True)
    def session_storage_setup(self):
        # TODO: set up test user and kinit to it
        # tmpdir = tempfile.mkdtemp(prefix = "tmp-")
        # os.environ['KRB5CCNAME'] = 'FILE:%s/ccache' % tmpdir
        self.principal = 'admin'
        self.key = 'X-IPA-test-session-storage'
        self.data = b'Test Data'

    def test_01(self):
        session_storage.store_data(self.principal, self.key, self.data)

    def test_02(self):
        data = session_storage.get_data(self.principal, self.key)
        assert(data == self.data)

    def test_03(self):
        session_storage.remove_data(self.principal, self.key)
        try:
            session_storage.get_data(self.principal, self.key)
        except KRB5Error:
            pass

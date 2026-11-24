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

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ipalib import errors
from ipalib.util import check_principal_namespace
from ipapython import kerberos
from ipapython.dn import DN
from ipaserver.plugins.baseuser import (
    baseuser_add, baseuser_add_principal, baseuser_mod,
)
from ipaserver.plugins.host import host_add_principal, host_mod

pytestmark = pytest.mark.tier0

REALM = "EXAMPLE.COM"
NAME = "BOT-123456-0123456789abcdef@EXAMPLE.COM"
USER_DN = DN('uid=ordinary,cn=users,cn=accounts,dc=example,dc=com')


@pytest.fixture
def api():
    return SimpleNamespace(env=SimpleNamespace(realm=REALM))


@pytest.mark.parametrize("principal,reserved", [
    (NAME, True),
    (NAME.lower(), True),
    ("BOT-000-Z9@EXAMPLE.COM", True),
    ("BOT-4294967296000000000000-a@EXAMPLE.COM", True),
    ("BOT-operator@EXAMPLE.COM", False),
    ("BOT--a@EXAMPLE.COM", False),
    ("BOT-1-@EXAMPLE.COM", False),
    ("BOT-1-a/b@EXAMPLE.COM", False),
    ("host/" + NAME, False),
    ("BOT-1-a-b@EXAMPLE.COM", False),
    ("BOT-1-a_b@EXAMPLE.COM", False),
    ("BOT-1-\u017f@EXAMPLE.COM", False),
    ("BOT-\u0661-a@EXAMPLE.COM", False),
    (NAME.replace(REALM, "OTHER.COM"), False),
    (NAME.replace(REALM, "EXAMPLExCOM"), False),
    (NAME.split('@')[0], False),
    (NAME + '\n', False),
])
def test_reserved_pattern(api, principal, reserved):
    attrs = {'krbprincipalname': [principal]}

    if reserved:
        with pytest.raises(errors.ValidationError, match="reserved"):
            check_principal_namespace(api, attrs)
    else:
        check_principal_namespace(api, attrs)


@pytest.mark.parametrize("attr,values,adding", [
    ('krbprincipalname', [NAME], True),
    ('krbprincipalname', NAME, False),
    ('krbcanonicalname', kerberos.Principal(NAME), False),
])
def test_new_reserved_principal(api, attr, values, adding):
    ldap = Mock()
    ldap.get_entry.return_value = {'krbprincipalname': ['ordinary@' + REALM]}

    with pytest.raises(errors.ValidationError, match="reserved") as caught:
        check_principal_namespace(
            api, {attr: values}, ldap=ldap,
            dn=None if adding else USER_DN,
        )

    assert caught.value.name == attr
    assert ldap.get_entry.call_count == (0 if adding else 1)


def test_existing_collision_is_maintainable(api):
    ldap = Mock()
    ldap.get_entry.return_value = {'krbprincipalname': [NAME.lower()]}

    check_principal_namespace(
        api, {'krbprincipalname': [NAME, 'ordinary@' + REALM]},
        ldap=ldap, dn=USER_DN,
    )

    check_principal_namespace(
        api, {'krbprincipalname': []}, ldap=ldap, dn=USER_DN,
    )

    check_principal_namespace(
        api, {'description': ['changed']}, ldap=ldap, dn=USER_DN,
    )

    ldap.get_entry.assert_called_once()


@pytest.mark.parametrize("attrs", [
    {'description': ['changed']},
    {'krbprincipalname': ['ordinary@' + REALM]},
])
def test_ordinary_update_does_not_read_principals(api, attrs):
    ldap = Mock()

    check_principal_namespace(api, attrs, ldap=ldap, dn=USER_DN)

    ldap.get_entry.assert_not_called()


@pytest.mark.parametrize("command", [
    baseuser_add_principal, host_add_principal, host_mod,
])
def test_plugin_callbacks_reject_reserved_values(api, command):
    ldap = Mock()
    ldap.get_entry.return_value = {'krbprincipalname': ['ordinary@' + REALM]}

    with pytest.raises(errors.ValidationError, match="reserved"):
        command.pre_callback(
            SimpleNamespace(api=api), ldap, USER_DN,
            {'krbprincipalname': [NAME]}, [], 'ordinary',
        )

    ldap.add_entry.assert_not_called()
    ldap.update_entry.assert_not_called()
    ldap.move_entry.assert_not_called()


def test_user_creation_checks_principal(api):
    with pytest.raises(errors.ValidationError, match="reserved"):
        baseuser_add.pre_common_callback(
            SimpleNamespace(api=api), Mock(), USER_DN,
            {'objectclass': ['krbprincipalaux'], 'krbprincipalname': [NAME]},
            [], 'ordinary',
        )


@pytest.mark.parametrize("attrs,options", [
    ({}, {'rename': NAME.split('@')[0].lower()}),
    ({'uid': [NAME.split('@')[0].lower()]}, {}),
    ({'krbprincipalname': [NAME]}, {}),
])
def test_user_modification_checks_before_rename(api, attrs, options):
    ldap = Mock()
    ldap.get_entry.return_value = {'krbprincipalname': ['ordinary@' + REALM]}
    command = SimpleNamespace(
        api=api, context=SimpleNamespace(),
        check_namelength=Mock(), check_name=Mock(),
    )

    with pytest.raises(errors.ValidationError, match="reserved"):
        baseuser_mod.pre_common_callback(
            command, ldap, USER_DN, attrs, [], 'ordinary', **options,
        )

    ldap.move_entry.assert_not_called()
    ldap.update_entry.assert_not_called()

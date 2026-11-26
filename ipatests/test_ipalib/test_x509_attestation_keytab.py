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

import ctypes

import pytest

from ipalib.x509_attestation import keytab

pytestmark = pytest.mark.tier0

PRINCIPAL = "mcp/app.example.com@EXAMPLE.COM"


@pytest.fixture
def entries(monkeypatch):
    """Mock enumeration only; exercise real native principal operations."""
    records = []
    buffers = []
    krb5 = keytab.krb5lib

    monkeypatch.setattr(krb5, "krb5_kt_resolve", lambda *args: None)
    monkeypatch.setattr(krb5, "krb5_kt_default", lambda *args: None)
    monkeypatch.setattr(krb5, "krb5_kt_start_seq_get", lambda *args: None)
    monkeypatch.setattr(krb5, "krb5_kt_end_seq_get", lambda *args: None)

    def next_entry(context, handle, result, cursor):
        if not records:
            return krb5.KRB5_KT_END

        principal, version, enctype = records.pop(0)
        entry = result._obj
        krb5.krb5_parse_name(
            context, principal.encode(), ctypes.byref(entry.principal),
        )
        entry.vno = version
        entry.key.enctype = enctype

        data = (ctypes.c_uint8 * 32)(*([version] * 32))
        buffers.append(data)
        entry.key.length = len(data)
        entry.key.contents = data

        return 0

    def free_entry(context, entry):
        # The principal is native; the key buffer belongs to Python.
        krb5.krb5_free_principal(context, entry._obj.principal)

    monkeypatch.setattr(krb5, "krb5_kt_next_entry", next_entry)
    monkeypatch.setattr(krb5, "krb5_free_keytab_entry_contents", free_entry)

    return records


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("old_enctype,new_enctype", [(18, 18), (20, 18)])
def test_newest_version(entries, reverse, old_enctype, new_enctype):
    entries.extend([
        (PRINCIPAL, 3, old_enctype), (PRINCIPAL, 4, new_enctype),
    ][::(-1 if reverse else 1)])

    entry = keytab.get_principal_keytab_key(PRINCIPAL)

    assert (entry.kvno, entry.enctype, entry.key) == (
        4, new_enctype, b"\x04" * 32,
    )


def test_enctype_preference_within_version(entries):
    entries.extend([(PRINCIPAL, 4, 17), (PRINCIPAL, 4, 20)])

    entry = keytab.get_principal_keytab_key(PRINCIPAL)

    assert (entry.kvno, entry.enctype) == (4, 20)


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("enctype,fips", [(19, True), (23, False)])
def test_no_obsolete_key_fallback(entries, reverse, enctype, fips):
    entries.extend([
        (PRINCIPAL, 3, 18), (PRINCIPAL, 4, enctype),
    ][::(-1 if reverse else 1)])

    with pytest.raises(LookupError):
        keytab.get_principal_keytab_key(PRINCIPAL, fips_mode=fips)


def test_unrelated_principal_version(entries):
    entries.extend([
        ("HTTP/other.example.com@EXAMPLE.COM", 99, 20),
        (PRINCIPAL, 4, 18),
    ])

    entry = keytab.get_principal_keytab_key(PRINCIPAL)

    assert (entry.principal, entry.kvno) == (PRINCIPAL, 4)


@pytest.mark.parametrize("realm", ["EXAMPLE.COM", "OTHER.COM"])
def test_exact_realm_match(entries, realm):
    other = "mcp/app.example.com@OTHER.COM"
    entries.extend([
        (PRINCIPAL, 20, 18), (other, 1, 20), (other, 2, 17),
    ])

    principal = f"mcp/app.example.com@{realm}"
    entry = keytab.get_principal_keytab_key(principal)

    assert entry.principal == principal
    assert entry.kvno == (20 if realm == "EXAMPLE.COM" else 2)


@pytest.mark.parametrize("principal", [
    "alice@EXAMPLE.COM",
    "mcp/extra/app.example.com@EXAMPLE.COM",
    r"mcp\@prod/app.example.com@EXAMPLE.COM",
    r"mcp\/prod/app.example.com@EXAMPLE.COM",
    r"mcp/app\@prod.example.com@EXAMPLE.COM",
    r"mcp/app.example.com@EXAMPLE\@COM",
    r"mcp\\prod/app.example.com@EXAMPLE.COM",
])
def test_principal_lookup(entries, principal):
    entries.extend([
        ("HTTP/app.example.com@EXAMPLE.COM", 99, 20),
        (principal, 4, 18),
    ])

    entry = keytab.get_principal_keytab_key(principal)

    assert entry.principal == principal
    assert (entry.kvno, entry.enctype) == (4, 18)


def test_missing_principal(entries):
    entries.extend([
        ("mcp/app.example.com@OTHER.COM", 4, 18),
        ("HTTP/app.example.com@EXAMPLE.COM", 99, 20),
    ])

    with pytest.raises(LookupError, match=PRINCIPAL):
        keytab.get_principal_keytab_key(PRINCIPAL)


def test_returns_keytab_principal(entries):
    entries.append((PRINCIPAL, 4, 18))

    entry = keytab.get_principal_keytab_key(
        r"\mcp/app.example.com@EXAMPLE.COM",
    )

    assert entry.principal == PRINCIPAL

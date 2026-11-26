#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Keytab enumeration and entry selection via direct libkrb5 ctypes bindings.

Uses the current key version before applying encryption-type preferences.
"""

import ctypes
from dataclasses import dataclass

import ipapython.kerberos as krb5lib


# Preference score for each AES enctype (higher = more preferred; 0 = reject).
_ENCTYPE_PREF: dict[int, int] = {
    20: 4,   # AES256-CTS-HMAC-SHA384-192  (RFC 8009)
    19: 3,   # AES128-CTS-HMAC-SHA256-128  (RFC 8009)
    18: 2,   # AES256-CTS-HMAC-SHA1-96     (RFC 3962)
    17: 1,   # AES128-CTS-HMAC-SHA1-96     (RFC 3962)
}

# AES-128 enctypes rejected in FIPS mode: their IKM provides only ~64-bit
# post-quantum security (Grover's algorithm halves AES-128 key length).
_FIPS_REJECT: frozenset[int] = frozenset({17, 19})


@dataclass
class KeytabEntry:
    principal: str      # escaped Kerberos principal from the keytab
    kvno: int
    enctype: int
    key: bytes          # raw key material — used as HKDF IKM


def get_principal_keytab_key(
    principal: str,
    keytab_path: str | None = None,
    fips_mode: bool = False,
) -> KeytabEntry:
    """
    Open the keytab and return the best entry for the supplied principal.

    Pass the full escaped Kerberos principal name. Matching uses libkrb5
    principal comparison; the returned principal is taken from the keytab.

    Selection rules:
      - use the newest KVNO of the matching principal
      - enctype must be 17–20 (AES variants only)
      - in FIPS mode enctypes 17 and 19 (AES-128) are skipped
      - highest preference score wins; ties broken by first-seen
      - never fall back to an older KVNO without a permitted current key

    Raises LookupError when no suitable entry is found.
    Raises ipapython.kerberos.KRB5Error on any libkrb5 failure.
    """
    context = krb5lib.krb5_context()
    keytab = krb5lib.krb5_keytab()
    want = krb5lib.krb5_principal()

    version = -1
    best_pref = 0
    selected: KeytabEntry | None = None

    try:
        krb5lib.krb5_init_context(ctypes.byref(context))

        if keytab_path is not None:
            krb5lib.krb5_kt_resolve(context, keytab_path.encode(),
                                    ctypes.byref(keytab))
        else:
            krb5lib.krb5_kt_default(context, ctypes.byref(keytab))

        krb5lib.krb5_parse_name(
            context, principal.encode(), ctypes.byref(want),
        )

        cursor = krb5lib.krb5_kt_cursor()
        krb5lib.krb5_kt_start_seq_get(context, keytab, ctypes.byref(cursor))
        try:
            while True:
                entry = krb5lib.krb5_keytab_entry()
                rc = krb5lib.krb5_kt_next_entry(context, keytab,
                                                ctypes.byref(entry),
                                                ctypes.byref(cursor))
                if rc == krb5lib.KRB5_KT_END:
                    break
                if rc != 0:
                    raise krb5lib.KRB5Error(rc, 'krb5_kt_next_entry', ())

                try:
                    if krb5lib.krb5_principal_compare(
                            context, want, entry.principal) != 1:
                        continue

                    if entry.vno < version:
                        continue

                    if entry.vno > version:
                        # A newer version invalidates even a stronger old key.
                        version = entry.vno
                        best_pref = 0
                        selected = None

                    enctype = entry.key.enctype
                    pref = _ENCTYPE_PREF.get(enctype, 0)
                    if pref == 0 or (fips_mode and enctype in _FIPS_REJECT):
                        continue

                    if pref > best_pref:
                        name_ptr = ctypes.c_char_p()
                        try:
                            krb5lib.krb5_unparse_name(
                                context, entry.principal,
                                ctypes.byref(name_ptr),
                            )
                            entry_principal = name_ptr.value.decode()
                        finally:
                            if name_ptr.value is not None:
                                krb5lib.krb5_free_unparsed_name(
                                    context, name_ptr,
                                )

                        selected = KeytabEntry(
                            entry_principal, entry.vno, enctype,
                            bytes(entry.key.contents[:entry.key.length]),
                        )
                        best_pref = pref
                finally:
                    krb5lib.krb5_free_keytab_entry_contents(
                        context, ctypes.byref(entry)
                    )
        finally:
            krb5lib.krb5_kt_end_seq_get(context, keytab, ctypes.byref(cursor))

    finally:
        if want:
            krb5lib.krb5_free_principal(context, want)
        if keytab:
            krb5lib.krb5_kt_close(context, keytab)
        if context:
            krb5lib.krb5_free_context(context)

    if selected is None:
        msg = f"No suitable keytab entry for {principal}"
        if fips_mode:
            msg += " in FIPS mode (AES-128 enctypes 17 and 19 are rejected)"
        raise LookupError(msg)

    return selected

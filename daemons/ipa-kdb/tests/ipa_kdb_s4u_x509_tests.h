/*
    Authors:
        Pavel Březina <pbrezina@redhat.com>

    Copyright (C) 2026 Red Hat

    Shared S4U X.509 unit test support.

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#ifndef IPA_KDB_S4U_X509_TESTS_H
#define IPA_KDB_S4U_X509_TESTS_H

#include "ipa_kdb.h"

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>

#include "ipa_kdb_s4u_x509.h"

extern struct ipadb_context g_fake_ctx;

size_t tder_wrap(unsigned char *out, int tag,
                 const unsigned char *content, size_t clen);
size_t tder_sequence(unsigned char *out,
                     const unsigned char *content, size_t clen);
size_t tder_integer(unsigned char *out, long val);
size_t tder_utf8string(unsigned char *out, const char *str);
size_t tder_octet_string(unsigned char *out,
                         const unsigned char *data, size_t dlen);
size_t tder_explicit(unsigned char *out, int tag_num,
                     const unsigned char *content, size_t clen);
size_t build_issuer_binding_der(unsigned char *out,
                                long version,
                                const char *service_type,
                                const char *principal,
                                long enctype, long kvno,
                                const unsigned char *spki_der,
                                size_t spki_len,
                                const unsigned char *binding,
                                size_t binding_len);

int set_cert_name(X509 *cert, bool issuer, const char *value);
void add_pkinit_san(X509 *cert, const char *realm,
                    const krb5_data *components, size_t count);
ASN1_OCTET_STRING *sign_binding(EVP_PKEY *privkey, X509_PUBKEY *spki,
                                const char *binding_label,
                                const char *principal, uint32_t kvno);
int add_raw_extension(X509 *cert, const char *oid_str, int critical,
                      const unsigned char *der, int der_len);

/* Register the SSH cases by returning their static descriptors and count. */
const struct CMUnitTest *s4u_x509_ssh_tests(size_t *count);

#endif /* IPA_KDB_S4U_X509_TESTS_H */

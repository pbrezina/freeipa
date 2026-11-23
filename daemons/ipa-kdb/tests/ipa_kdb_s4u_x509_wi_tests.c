/*
    Authors:
        Pavel Březina <pbrezina@redhat.com>

    Copyright (C) 2026 Red Hat

    Workload identity unit tests for ipa_kdb_s4u_x509.c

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

#include "ipa_kdb_s4u_x509_tests.h"

#include <string.h>
#include <stdlib.h>

/*
 * WI certificates carry a service issuer binding and an ephemeral subject key,
 * with no authentication context. The service's registered key is DER SPKI.
 * Returns malloc'd DER and its length, or NULL on failure.
 */
static unsigned char *
build_workload_identity_cert(const unsigned char *ikm, size_t ikm_len,
                             krb5_enctype enctype, uint32_t kvno,
                             const char *service, const char *hostname,
                             const char *realm, const char *user,
                             EVP_PKEY *service_key, int fips_mode,
                             int *cert_der_len_out)
{
    EVP_PKEY *derived_key = NULL;
    X509 *cert = NULL;
    unsigned char *cert_der = NULL;
    char *principal = NULL;

    *cert_der_len_out = 0;

    if (asprintf(&principal, "%s/%s@%s", service, hostname, realm) < 0) {
        goto done;
    }

    if (derive_attestation_key(
            ikm, ikm_len, "workload_identity-attestation-v1",
            hostname, realm, kvno, fips_mode, &derived_key) != 0) {
        goto done;
    }

    cert = s4u_x509_cert_new(principal, user, NULL, fips_mode);
    if (!cert) {
        goto done;
    }

    if (s4u_x509_cert_add_issuer_binding(
            cert, derived_key, service_key, "workload_identity", principal,
            enctype, kvno, "workload_identity-attestation-binding-v1",
            fips_mode) != 0) {
        goto done;
    }

    cert_der = s4u_x509_cert_sign_and_encode(cert, derived_key, fips_mode,
                                             cert_der_len_out);

done:
    free(principal);
    EVP_PKEY_free(derived_key);
    X509_free(cert);
    return cert_der;
}

static void run_workload_identity_pipeline(const char *service, int fips_mode)
{
    unsigned char ikm[32];
    const char *hostname = "testhost.example.com";
    const char *realm = "EXAMPLE.COM";
    const krb5_enctype enctype = ENCTYPE_AES256_CTS_HMAC_SHA1_96;
    const uint32_t kvno = 1;
    char user[301];
    krb5_context kctx = NULL;
    krb5_principal hint_princ = NULL;
    krb5_principal user_princ = NULL;
    EVP_PKEY *service_key = NULL;
    unsigned char *service_spki_der = NULL;
    unsigned char *cert_der = NULL;
    int cert_der_len = 0;
    int spki_len;
    krb5_db_entry *entry_out = NULL;

    memset(ikm, 0xAA, sizeof(ikm));

    /* Preserve the long, no-SAN Subject-name truncation regression coverage. */
    memset(user, 'u', sizeof(user) - 1);
    user[sizeof(user) - 1] = '\0';

    service_key = fips_mode
        ? EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256")
        : EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    assert_non_null(service_key);

    cert_der = build_workload_identity_cert(
        ikm, sizeof(ikm), enctype, kvno, service, hostname, realm, user,
        service_key, fips_mode, &cert_der_len);
    assert_non_null(cert_der);
    assert_true(cert_der_len > 0);

    spki_len = i2d_PUBKEY(service_key, &service_spki_der);
    assert_true(spki_len > 0);

    krb5_data service_key_data = {
        .magic = KV5M_DATA,
        .data = (char *)service_spki_der,
        .length = (unsigned int)spki_len,
    };

    struct ipadb_s4u_data service_s4u = {
        .keys = &service_key_data,
        .n_keys = 1,
    };

    struct ipadb_e_data service_ied = {
        .magic = IPA_E_DATA_MAGIC,
        .s4u = &service_s4u,
    };

    krb5_key_data service_key_data_entry = {
        .key_data_type = { (krb5_int16)enctype, 0 },
        .key_data_kvno = (krb5_ui_2)kvno,
    };

    krb5_db_entry service_entry = {
        .n_key_data = 1,
        .key_data = &service_key_data_entry,
        .e_data = (krb5_octet *)&service_ied,
    };

    krb5_keyblock test_keyblock = {
        .magic = KV5M_KEYBLOCK,
        .enctype = enctype,
        .length = (unsigned int)sizeof(ikm),
        .contents = ikm, /* The decryption stub returns a fresh copy. */
    };

    struct ipadb_s4u_data user_s4u = { 0 };

    struct ipadb_e_data user_ied = {
        .magic = IPA_E_DATA_MAGIC,
        .s4u = &user_s4u,
    };

    krb5_db_entry user_entry = {
        .e_data = (krb5_octet *)&user_ied,
    };

    assert_int_equal(krb5_init_context(&kctx), 0);
    assert_int_equal(
        krb5_build_principal(kctx, &hint_princ,
                             (unsigned int)strlen(realm), realm,
                             user, (char *)NULL), 0);
    assert_int_equal(krb5_copy_principal(kctx, hint_princ, &user_princ), 0);
    user_entry.princ = user_princ;

    will_return(ipadb_get_context, &g_fake_ctx);
    will_return(ipadb_get_principal, &service_entry);
    will_return(krb5_dbe_decrypt_key_data, &test_keyblock);
    will_return(ipadb_get_principal, &user_entry);

    krb5_data cert_data = { 0, (unsigned int)cert_der_len, (char *)cert_der };
    krb5_error_code ret = ipadb_get_s4u_x509_principal_impl(
        kctx, &cert_data, hint_princ, KRB5_KDB_FLAG_CLIENT,
        &entry_out, fips_mode);

    assert_int_equal(ret, 0);
    assert_ptr_equal(entry_out, &user_entry);
    assert_ptr_equal(entry_out->princ, user_princ);
    assert_true(krb5_principal_compare(kctx, entry_out->princ, hint_princ));
    assert_ptr_equal(entry_out->e_data, &user_ied);
    assert_int_equal(user_ied.magic, IPA_E_DATA_MAGIC);
    assert_ptr_equal(user_ied.s4u, &user_s4u);
    assert_false(user_s4u.attested);
    assert_null(user_s4u.service_type);
    assert_null(user_s4u.auth_methods);
    assert_null(user_s4u.ssh_key_fingerprint);
    assert_null(user_s4u.ssh_client_address);

    OPENSSL_free(service_spki_der);
    free(cert_der);
    EVP_PKEY_free(service_key);
    krb5_free_principal(kctx, user_princ);
    krb5_free_principal(kctx, hint_princ);
    krb5_free_context(kctx);
}

static void test_workload_identity_mcp(void **state)
{
    (void)state;

    run_workload_identity_pipeline("mcp", 0);
}

static void test_workload_identity_http(void **state)
{
    (void)state;

    run_workload_identity_pipeline("HTTP", 0);
}

static void test_workload_identity_fips(void **state)
{
    (void)state;

    run_workload_identity_pipeline("mcp", 1);
}

static void test_workload_identity_mismatch(void **state)
{
    (void)state;

    krb5_context kctx = NULL;
    krb5_principal hint = NULL;
    krb5_db_entry *entry_out = NULL;
    const struct ipa_s4u_cert_handler *handler =
        find_handler("workload_identity");
    X509 *cert = X509_new();

    assert_non_null(cert);
    assert_int_equal(set_cert_name(cert, false, "alice"), 1);
    assert_int_equal(krb5_init_context(&kctx), 0);
    assert_int_equal(krb5_parse_name(kctx, "bob@EXAMPLE.COM", &hint), 0);

    assert_int_equal(handler->verify_context(kctx, handler, cert, hint,
                                             KRB5_KDB_FLAG_CLIENT,
                                             NULL, &entry_out),
                     KRB5KDC_ERR_CLIENT_NAME_MISMATCH);
    assert_null(entry_out);

    X509_free(cert);
    krb5_free_principal(kctx, hint);
    krb5_free_context(kctx);
}

static void test_workload_identity_user_not_found(void **state)
{
    (void)state;

    krb5_context kctx = NULL;
    krb5_principal hint = NULL;
    krb5_db_entry *entry_out = NULL;
    const struct ipa_s4u_cert_handler *handler =
        find_handler("workload_identity");
    X509 *cert = X509_new();

    assert_non_null(cert);
    assert_int_equal(set_cert_name(cert, false, "alice"), 1);
    assert_int_equal(krb5_init_context(&kctx), 0);
    assert_int_equal(krb5_parse_name(kctx, "alice@EXAMPLE.COM", &hint), 0);

    will_return(ipadb_get_principal, NULL);

    /* Do not enter the Default Trust View fallback. */
    will_return(ipadb_get_context, NULL);

    assert_int_equal(handler->verify_context(kctx, handler, cert, hint,
                                             KRB5_KDB_FLAG_CLIENT,
                                             NULL, &entry_out),
                     KRB5_KDB_NOENTRY);
    assert_null(entry_out);

    X509_free(cert);
    krb5_free_principal(kctx, hint);
    krb5_free_context(kctx);
}

const struct CMUnitTest *
s4u_x509_wi_tests(size_t *count)
{
    static const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_workload_identity_mcp),
        cmocka_unit_test(test_workload_identity_http),
        cmocka_unit_test(test_workload_identity_fips),
        cmocka_unit_test(test_workload_identity_mismatch),
        cmocka_unit_test(test_workload_identity_user_not_found),
    };

    *count = sizeof(tests) / sizeof(tests[0]);
    return tests;
}

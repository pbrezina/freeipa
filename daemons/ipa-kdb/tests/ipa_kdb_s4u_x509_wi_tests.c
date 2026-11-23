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

static bool wi_mock_random;

krb5_error_code __real_krb5_c_random_make_octets(krb5_context context,
                                                 krb5_data *data);

krb5_error_code __wrap_krb5_c_random_make_octets(krb5_context context,
                                                 krb5_data *data);

krb5_error_code
__wrap_krb5_c_random_make_octets(krb5_context context, krb5_data *data)
{
    const unsigned char *bytes;
    krb5_error_code ret;

    if (!wi_mock_random) {
        return __real_krb5_c_random_make_octets(context, data);
    }

    ret = mock_type(krb5_error_code);
    if (ret) {
        return ret;
    }

    bytes = mock_ptr_type(const unsigned char *);
    assert_int_equal(data->length, 16);

    memcpy(data->data, bytes, data->length);

    return 0;
}

static int reset_wi_random(void **state)
{
    (void)state;

    wi_mock_random = false;

    return 0;
}

static void mock_wi_search(struct ipadb_e_data *ied, int count,
                           krb5_error_code ret)
{
    will_return(ipadb_get_context, &g_fake_ctx);
    expect_string(ipadb_simple_search, basedn, ied->entry_dn);
    expect_string(ipadb_simple_search, filter, "(objectClass=posixAccount)");
    will_return(ipadb_simple_search, ret ? NULL : (LDAPMessage *)1);
    will_return(ipadb_simple_search, ret);

    if (!ret) {
        will_return(ldap_count_entries, count);
    }
}

static void mock_wi_uid(struct ipadb_e_data *ied, struct berval **values)
{
    mock_wi_search(ied, 1, 0);
    will_return(ldap_first_entry, (LDAPMessage *)1);
    will_return(ldap_get_values_len, values);
}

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
        .ipa_user = true,
        .entry_dn = "uid=testuser,cn=users,cn=accounts,dc=example,dc=com",
    };

    krb5_db_entry user_entry = {
        .e_data = (krb5_octet *)&user_ied,
    };

    assert_int_equal(krb5_init_context(&kctx), 0);
    assert_int_equal(
        krb5_build_principal(kctx, &user_entry.princ,
                             (unsigned int)strlen(realm), realm,
                             user, (char *)NULL), 0);
    assert_int_equal(
        krb5_build_principal(kctx, &hint_princ, (unsigned int)strlen(realm),
                             realm, (char *)NULL), 0);

    will_return(ipadb_get_context, &g_fake_ctx);
    will_return(ipadb_get_principal, &service_entry);
    will_return(krb5_dbe_decrypt_key_data, &test_keyblock);
    will_return(ipadb_get_principal, &user_entry);

    struct berval uid = { .bv_len = 6, .bv_val = "123456" };
    struct berval *uid_values[] = { &uid, NULL };

    mock_wi_uid(&user_ied, uid_values);

    krb5_data cert_data = { 0, (unsigned int)cert_der_len, (char *)cert_der };
    krb5_error_code ret = ipadb_get_s4u_x509_principal_impl(
        kctx, &cert_data, hint_princ, KRB5_KDB_FLAG_CLIENT,
        &entry_out, fips_mode);

    assert_int_equal(ret, 0);
    assert_ptr_equal(entry_out, &user_entry);
    assert_true(ipadb_is_workload_identity_principal(kctx, entry_out->princ));

    const krb5_data *name = krb5_princ_component(kctx, entry_out->princ, 0);

    assert_int_equal(name->length, strlen("BOT-123456-") + 16);
    assert_memory_equal(name->data, "BOT-123456-", strlen("BOT-123456-"));
    assert_true(krb5_realm_compare(kctx, entry_out->princ, hint_princ));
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
    krb5_free_principal(kctx, user_entry.princ);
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

static void test_workload_identity_httpd(void **state)
{
    (void)state;

    run_workload_identity_pipeline("httpd", 0);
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

static void test_workload_identity_named_hint(void **state)
{
    (void)state;

    krb5_context context = NULL;
    krb5_principal hint = NULL;
    krb5_db_entry *entry = NULL;
    X509 *cert = X509_new();
    const struct ipa_s4u_cert_handler *handler =
        find_handler("workload_identity");

    assert_non_null(cert);
    assert_int_equal(set_cert_name(cert, false, "alice"), 1);
    assert_int_equal(krb5_init_context(&context), 0);
    assert_int_equal(krb5_parse_name(context, "alice@EXAMPLE.COM", &hint), 0);

    /* Even a matching explicit user name cannot select the issued WI name. */
    assert_int_equal(handler->verify_context(context, handler, cert, hint,
                                             KRB5_KDB_FLAG_CLIENT,
                                             NULL, &entry),
                     KRB5KDC_ERR_CLIENT_NAME_MISMATCH);
    assert_null(entry);

    X509_free(cert);
    krb5_free_principal(context, hint);
    krb5_free_context(context);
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
    assert_int_equal(krb5_build_principal(kctx, &hint, 11U, "EXAMPLE.COM",
                                          (char *)NULL), 0);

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

static void test_wi_principal_encoding(void **state)
{
    (void)state;

    const struct {
        const char *principal;
        bool valid;
    } cases[] = {
        { "BOT-1-0123456789abcdef@EXAMPLE.COM", true },
        { "BOT-4294967294-aZ8m2Q7vR0xK9bNc@EXAMPLE.COM", true },
        { "BOT-1-0123456789ABCDEF@EXAMPLE.COM", true },
        { "BOT-1-ghijklmnopqrstuv@EXAMPLE.COM", true },
        { "bot-1-0123456789abcdef@EXAMPLE.COM", false },
        { "BOT-0-0123456789abcdef@EXAMPLE.COM", false },
        { "BOT-01-0123456789abcdef@EXAMPLE.COM", false },
        { "BOT-4294967295-0123456789abcdef@EXAMPLE.COM", false },
        { "BOT-4294967296-0123456789abcdef@EXAMPLE.COM", false },
        { "BOT-1-0123456789abcde@EXAMPLE.COM", false },
        { "BOT-1-0123456789abcdefg@EXAMPLE.COM", false },
        { "BOT-1-0123456789abcde_@EXAMPLE.COM", false },
        { "BOT-1-0123456789abcde-@EXAMPLE.COM", false },
        { "BOT-1-0123456789abcde\\0@EXAMPLE.COM", false },
        { "BOT-operator@EXAMPLE.COM", false },
        { "host/BOT-1-0123456789abcdef@EXAMPLE.COM", false },
        { "\\BOT-1-0123456789abcdef@EXAMPLE.COM", true },
    };
    krb5_context context = NULL;

    assert_int_equal(krb5_init_context(&context), 0);
    assert_false(ipadb_is_workload_identity_principal(context, NULL));

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        krb5_principal principal = NULL;

        assert_int_equal(krb5_parse_name(context, cases[i].principal,
                                         &principal), 0);
        assert_int_equal(ipadb_is_workload_identity_principal(context,
                                                              principal),
                         cases[i].valid);

        krb5_free_principal(context, principal);
    }

    krb5_free_context(context);
}

static void test_make_wi_principal(void **state)
{
    (void)state;

    krb5_context context = NULL;
    struct ipadb_e_data ied = {
        .magic = IPA_E_DATA_MAGIC,
        .ipa_user = true,
        .entry_dn = "uid=alice,cn=users,cn=accounts,dc=example,dc=com",
    };

    krb5_key_data key = { 0 };
    krb5_db_entry entry = {
        .e_data = (krb5_octet *)&ied,
        .max_life = 600,
        .n_key_data = 1,
        .key_data = &key,
    };
    struct berval uid = { .bv_len = 10, .bv_val = "4294967294" };
    struct berval *values[] = { &uid, NULL };
    krb5_principal first = NULL;
    const char *users[] = { "alice@EXAMPLE.COM", "BOT-operator@EXAMPLE.COM" };

    assert_int_equal(krb5_init_context(&context), 0);

    for (size_t i = 0; i < sizeof(users) / sizeof(users[0]); i++) {
        assert_int_equal(krb5_parse_name(context, users[i], &entry.princ), 0);
        assert_false(ipadb_is_workload_identity_principal(context, entry.princ));

        mock_wi_uid(&ied, values);

        assert_int_equal(ipadb_make_workload_identity_principal(context,
                                                                &entry), 0);
        assert_true(ipadb_is_workload_identity_principal(context, entry.princ));

        const krb5_data *name = krb5_princ_component(context, entry.princ, 0);

        assert_int_equal(name->length, 31);
        assert_memory_equal(name->data, "BOT-4294967294-", 15);
        assert_ptr_equal(entry.e_data, &ied);
        assert_ptr_equal(entry.key_data, &key);
        assert_int_equal(entry.n_key_data, 1);
        assert_int_equal(entry.max_life, 600);

        if (i == 0) {
            first = entry.princ;
        } else {
            assert_false(krb5_principal_compare(context, first, entry.princ));
            krb5_free_principal(context, entry.princ);
        }
    }

    krb5_free_principal(context, first);
    krb5_free_context(context);
}

static void test_make_wi_random_alphabet(void **state)
{
    (void)state;

    const char alphabet[] =
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    krb5_context context = NULL;
    struct ipadb_e_data ied = {
        .magic = IPA_E_DATA_MAGIC,
        .ipa_user = true,
        .entry_dn = "uid=alice,cn=users,cn=accounts,dc=example,dc=com",
    };
    krb5_db_entry entry = { .e_data = (krb5_octet *)&ied };
    struct berval uid = { .bv_len = 1, .bv_val = "1" };
    struct berval *values[] = { &uid, NULL };

    assert_int_equal(krb5_init_context(&context), 0);
    wi_mock_random = true;

    /* Exercise every alphabet character, including both cases and non-hex. */
    for (size_t offset = 0; offset < 64; offset += 16) {
        unsigned char bytes[16];
        char expected[16];

        for (size_t i = 0; i < sizeof(bytes); i++) {
            bytes[i] = offset + i;
            expected[i] = alphabet[bytes[i] % 62];
        }

        assert_int_equal(krb5_parse_name(context, "alice@EXAMPLE.COM",
                                         &entry.princ), 0);

        mock_wi_uid(&ied, values);
        will_return(__wrap_krb5_c_random_make_octets, 0);
        will_return(__wrap_krb5_c_random_make_octets, bytes);

        assert_int_equal(ipadb_make_workload_identity_principal(context,
                                                                &entry), 0);

        const krb5_data *name = krb5_princ_component(context, entry.princ, 0);

        assert_int_equal(name->length, strlen("BOT-1-") + sizeof(expected));
        assert_memory_equal(name->data + strlen("BOT-1-"),
                            expected, sizeof(expected));
        assert_true(ipadb_is_workload_identity_principal(context, entry.princ));

        krb5_free_principal(context, entry.princ);
    }

    krb5_free_context(context);
}

static void test_make_wi_random_rejection(void **state)
{
    (void)state;

    const unsigned char first[] = {
        0, 9, 10, 35, 36, 61, 62, 247,
        248, 249, 250, 251, 252, 253, 254, 255,
    };
    unsigned char second[16];
    krb5_context context = NULL;
    struct ipadb_e_data ied = {
        .magic = IPA_E_DATA_MAGIC,
        .ipa_user = true,
        .entry_dn = "uid=alice,cn=users,cn=accounts,dc=example,dc=com",
    };
    krb5_db_entry entry = { .e_data = (krb5_octet *)&ied };
    struct berval uid = { .bv_len = 1, .bv_val = "1" };
    struct berval *values[] = { &uid, NULL };

    memset(second, 36, sizeof(second));
    assert_int_equal(krb5_init_context(&context), 0);
    assert_int_equal(krb5_parse_name(context, "alice@EXAMPLE.COM",
                                     &entry.princ), 0);

    mock_wi_uid(&ied, values);
    wi_mock_random = true;
    will_return(__wrap_krb5_c_random_make_octets, 0);
    will_return(__wrap_krb5_c_random_make_octets, first);
    will_return(__wrap_krb5_c_random_make_octets, 0);
    will_return(__wrap_krb5_c_random_make_octets, second);

    assert_int_equal(ipadb_make_workload_identity_principal(context, &entry), 0);

    const krb5_data *name = krb5_princ_component(context, entry.princ, 0);

    assert_int_equal(name->length, strlen("BOT-1-09azAZ0ZAAAAAAAA"));
    assert_memory_equal(name->data, "BOT-1-09azAZ0ZAAAAAAAA", name->length);

    krb5_free_principal(context, entry.princ);
    krb5_free_context(context);
}

static void test_make_wi_random_failure(void **state)
{
    (void)state;

    unsigned char rejected[16];
    krb5_context context = NULL;
    struct ipadb_e_data ied = {
        .magic = IPA_E_DATA_MAGIC,
        .ipa_user = true,
        .entry_dn = "uid=alice,cn=users,cn=accounts,dc=example,dc=com",
    };
    krb5_db_entry entry = { .e_data = (krb5_octet *)&ied };
    struct berval uid = { .bv_len = 1, .bv_val = "1" };
    struct berval *values[] = { &uid, NULL };

    memset(rejected, 255, sizeof(rejected));
    assert_int_equal(krb5_init_context(&context), 0);
    assert_int_equal(krb5_parse_name(context, "alice@EXAMPLE.COM",
                                     &entry.princ), 0);

    krb5_principal original = entry.princ;

    wi_mock_random = true;

    for (int i = 0; i < 2; i++) {
        mock_wi_uid(&ied, values);

        if (i == 1) {
            will_return(__wrap_krb5_c_random_make_octets, 0);
            will_return(__wrap_krb5_c_random_make_octets, rejected);
        }

        will_return(__wrap_krb5_c_random_make_octets, KRB5_CRYPTO_INTERNAL);

        assert_int_equal(
            ipadb_make_workload_identity_principal(context, &entry),
            KRB5_CRYPTO_INTERNAL);
        assert_ptr_equal(entry.princ, original);
    }

    krb5_free_principal(context, entry.princ);
    krb5_free_context(context);
}

static void test_make_wi_invalid_uid(void **state)
{
    (void)state;

    const char *invalid[] = {
        "", "0", "01", "-1", "+1", " 1", "1 ", "12x", "4294967295",
        "4294967296", "12345678901",
    };
    krb5_context context = NULL;
    struct ipadb_e_data ied = {
        .magic = IPA_E_DATA_MAGIC,
        .ipa_user = true,
        .entry_dn = "uid=alice,cn=users,cn=accounts,dc=example,dc=com",
    };
    krb5_db_entry entry = { .e_data = (krb5_octet *)&ied };

    assert_int_equal(krb5_init_context(&context), 0);
    assert_int_equal(krb5_parse_name(context, "alice@EXAMPLE.COM",
                                     &entry.princ), 0);

    krb5_principal original = entry.princ;

    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        struct berval uid = {
            .bv_len = strlen(invalid[i]), .bv_val = (char *)invalid[i],
        };
        struct berval *values[] = { &uid, NULL };

        mock_wi_uid(&ied, values);

        assert_int_equal(
            ipadb_make_workload_identity_principal(context, &entry),
            KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN);
        assert_ptr_equal(entry.princ, original);
    }

    /* Missing, multiple, and embedded-NUL UID values also fail closed. */
    struct berval uid = { .bv_len = 3, .bv_val = "1\0002" };
    struct berval *nul_values[] = { &uid, NULL };
    struct berval *multiple[] = { &uid, &uid, NULL };
    struct berval *empty[] = { NULL };
    struct berval **invalid_values[] = { NULL, empty, multiple, nul_values };

    for (size_t i = 0; i < sizeof(invalid_values) / sizeof(invalid_values[0]); i++) {
        mock_wi_uid(&ied, invalid_values[i]);

        assert_int_equal(
            ipadb_make_workload_identity_principal(context, &entry),
            KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN);
        assert_ptr_equal(entry.princ, original);
    }

    krb5_free_principal(context, entry.princ);
    krb5_free_context(context);
}

static void test_make_wi_ineligible_user(void **state)
{
    (void)state;

    krb5_context context = NULL;
    struct ipadb_e_data ied = {
        .magic = IPA_E_DATA_MAGIC,
        .ipa_user = true,
        .entry_dn = "uid=alice,cn=users,cn=accounts,dc=example,dc=com",
    };
    krb5_db_entry entry = { .e_data = (krb5_octet *)&ied };
    const char *invalid[] = {
        "alice@FOREIGN.COM", "HTTP/host@EXAMPLE.COM",
        "BOT-123456-aZ8m2Q7vR0xK9bNc@EXAMPLE.COM",
    };

    assert_int_equal(krb5_init_context(&context), 0);

    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        assert_int_equal(krb5_parse_name(context, invalid[i], &entry.princ), 0);

        krb5_principal original = entry.princ;

        will_return(ipadb_get_context, &g_fake_ctx);

        assert_int_equal(
            ipadb_make_workload_identity_principal(context, &entry),
            KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN);
        assert_ptr_equal(entry.princ, original);

        krb5_free_principal(context, entry.princ);
    }

    assert_int_equal(krb5_parse_name(context, "alice@EXAMPLE.COM",
                                     &entry.princ), 0);
    ied.ipa_user = false;
    will_return(ipadb_get_context, &g_fake_ctx);

    assert_int_equal(ipadb_make_workload_identity_principal(context, &entry),
                     KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN);

    ied.ipa_user = true;
    char *entry_dn = ied.entry_dn;
    ied.entry_dn = NULL;
    will_return(ipadb_get_context, &g_fake_ctx);

    assert_int_equal(ipadb_make_workload_identity_principal(context, &entry),
                     KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN);

    ied.entry_dn = entry_dn;
    entry.e_data = NULL;
    will_return(ipadb_get_context, &g_fake_ctx);

    assert_int_equal(ipadb_make_workload_identity_principal(context, &entry),
                     KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN);

    entry.e_data = (krb5_octet *)&ied;
    entry.attributes = KRB5_KDB_DISALLOW_ALL_TIX;
    will_return(ipadb_get_context, &g_fake_ctx);

    assert_int_equal(ipadb_make_workload_identity_principal(context, &entry),
                     KRB5KDC_ERR_CLIENT_REVOKED);

    entry.attributes = 0;
    entry.expiration = 1;
    will_return(ipadb_get_context, &g_fake_ctx);

    assert_int_equal(ipadb_make_workload_identity_principal(context, &entry),
                     KRB5KDC_ERR_NAME_EXP);

    krb5_free_principal(context, entry.princ);
    krb5_free_context(context);
}

static void test_make_wi_lookup_failure(void **state)
{
    (void)state;

    krb5_context context = NULL;
    struct ipadb_e_data ied = {
        .magic = IPA_E_DATA_MAGIC, .ipa_user = true, .entry_dn = "uid=alice",
    };
    krb5_db_entry entry = { .e_data = (krb5_octet *)&ied };
    const struct {
        krb5_error_code search_ret;
        int count;
        krb5_error_code expected;
    } cases[] = {
        { KRB5_KDB_SERVER_INTERNAL_ERR, 0, KRB5_KDB_SERVER_INTERNAL_ERR },
        { 0, 0, KRB5_KDB_NOENTRY },
        { 0, 2, KRB5_KDB_NOENTRY },
    };

    assert_int_equal(krb5_init_context(&context), 0);
    assert_int_equal(krb5_parse_name(context, "alice@EXAMPLE.COM",
                                     &entry.princ), 0);

    krb5_principal original = entry.princ;

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        mock_wi_search(&ied, cases[i].count, cases[i].search_ret);

        assert_int_equal(
            ipadb_make_workload_identity_principal(context, &entry),
            cases[i].expected);
        assert_ptr_equal(entry.princ, original);
    }

    will_return(ipadb_get_context, NULL);

    assert_int_equal(ipadb_make_workload_identity_principal(context, &entry),
                     KRB5_KDB_DBNOTINITED);
    assert_ptr_equal(entry.princ, original);

    krb5_free_principal(context, entry.princ);
    krb5_free_context(context);
}

static void test_workload_identity_realm_discovery(void **state)
{
    (void)state;

    krb5_context context = NULL;
    krb5_db_entry user = { 0 };
    struct ipadb_e_data ied = { .magic = IPA_E_DATA_MAGIC };
    krb5_db_entry *out = NULL;
    unsigned char ikm[32] = { 0 };
    EVP_PKEY *service_key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    int der_len = 0;

    assert_non_null(service_key);

    unsigned char *der = build_workload_identity_cert(
        ikm, sizeof(ikm), ENCTYPE_AES256_CTS_HMAC_SHA1_96, 1,
        "mcp", "host.example.com", "EXAMPLE.COM", "alice",
        service_key, 0, &der_len);
    assert_non_null(der);
    assert_int_equal(krb5_init_context(&context), 0);
    assert_int_equal(krb5_parse_name(context, "alice@EXAMPLE.COM",
                                     &user.princ), 0);
    user.e_data = (krb5_octet *)&ied;
    assert_true(der_len > 0);

    krb5_data cert_data = { 0, (unsigned int)der_len, (char *)der };

    will_return(ipadb_get_context, &g_fake_ctx);
    will_return(ipadb_get_principal, &user);

    /* The AS realm-discovery path must bypass workload issuance entirely. */
    assert_int_equal(
        ipadb_get_s4u_x509_principal_impl(
            context, &cert_data, user.princ,
            KRB5_KDB_FLAG_CLIENT | KRB5_KDB_FLAG_REFERRAL_OK, &out, 0),
        0);
    assert_ptr_equal(out, &user);
    assert_false(ipadb_is_workload_identity_principal(context, out->princ));
    assert_ptr_equal(out->e_data, &ied);

    free(der);
    EVP_PKEY_free(service_key);
    krb5_free_principal(context, user.princ);
    krb5_free_context(context);
}

const struct CMUnitTest *
s4u_x509_wi_tests(size_t *count)
{
    static const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_workload_identity_mcp),
        cmocka_unit_test(test_workload_identity_http),
        cmocka_unit_test(test_workload_identity_httpd),
        cmocka_unit_test(test_workload_identity_fips),
        cmocka_unit_test(test_workload_identity_mismatch),
        cmocka_unit_test(test_workload_identity_named_hint),
        cmocka_unit_test(test_workload_identity_user_not_found),

        cmocka_unit_test(test_wi_principal_encoding),
        cmocka_unit_test(test_make_wi_principal),

        cmocka_unit_test_teardown(test_make_wi_random_alphabet, reset_wi_random),
        cmocka_unit_test_teardown(test_make_wi_random_rejection, reset_wi_random),
        cmocka_unit_test_teardown(test_make_wi_random_failure, reset_wi_random),

        cmocka_unit_test(test_make_wi_invalid_uid),
        cmocka_unit_test(test_make_wi_ineligible_user),
        cmocka_unit_test(test_make_wi_lookup_failure),

        cmocka_unit_test(test_workload_identity_realm_discovery),
    };

    *count = sizeof(tests) / sizeof(tests[0]);
    return tests;
}

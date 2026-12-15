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
#include "ipa_kdb_claims.h"

#include <string.h>
#include <stdlib.h>

#ifdef TEST_IPA_KDCPOLICY
#include <krb5/kdcpolicy_plugin.h>

krb5_error_code kdcpolicy_ipakdb_initvt(krb5_context context,
                                        int maj_ver, int min_ver,
                                        krb5_plugin_vtable vtable);
#endif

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

static void replace_workload_context(
    X509 *cert, const unsigned char key[WORKLOAD_ENCRYPTION_KEY_LEN],
    const unsigned char *plaintext, size_t len)
{
    ASN1_OBJECT *oid = OBJ_txt2obj(OID_WORKLOAD_IDENTITY_CONTEXT, 1);
    int idx = X509_get_ext_by_OBJ(cert, oid, -1);

    ASN1_OBJECT_free(oid);
    if (idx >= 0)
        X509_EXTENSION_free(X509_delete_ext(cert, idx));
    assert_int_equal(s4u_x509_cert_add_workload_context(
        cert, key, plaintext, len), 0);
}

/*
 * WI certificates carry an issuer binding, an ephemeral subject key, and
 * encrypted token and metadata. The service's registered key is DER SPKI.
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
    unsigned char encryption_key[WORKLOAD_ENCRYPTION_KEY_LEN] = { 0 };
    long plaintext_len = 0;
    unsigned char *plaintext = OPENSSL_hexstr2buf(
        strcmp(service, "mcp") == 0
            ? "308186020101040c6f70617175652d746f6b656e0c057265712d31"
              "a06c306a300e0c056167656e740c05613d620a78"
              "30130c04636cc3a90c0b68c3a96c6c6f20f09f8c8d"
              "30090c05656d7074790c00"
              "30220c126970613a2f2f6f626f5f757365726e616d65"
              "0c0c6e6f742d7468652d75736572"
              "30140c09706174682f252f2e2e0c076c69746572616c"
            : "3018020101040c6f70617175652d746f6b656e0c057265712d31",
        &plaintext_len);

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

    if (!plaintext ||
        derive_encryption_key(ikm, ikm_len, principal, enctype, kvno,
                                encryption_key) != 0 ||
        s4u_x509_cert_add_workload_context(
            cert, encryption_key, plaintext, plaintext_len) != 0)
        goto done;

    cert_der = s4u_x509_cert_sign_and_encode(cert, derived_key, fips_mode,
                                             cert_der_len_out);

done:
    OPENSSL_clear_free(plaintext, plaintext_len);
    OPENSSL_cleanse(encryption_key, sizeof(encryption_key));
    free(principal);
    EVP_PKEY_free(derived_key);
    X509_free(cert);
    return cert_der;
}

enum workload_context_mutation {
    WI_CONTEXT_VALID,
    WI_CONTEXT_MISSING,
    WI_CONTEXT_DUPLICATE,
    WI_CONTEXT_VERSION,
    WI_CONTEXT_ALGORITHM,
    WI_CONTEXT_NO_PARAMETERS,
    WI_CONTEXT_NONCE,
    WI_CONTEXT_SHORT_NONCE,
    WI_CONTEXT_TAG_LENGTH,
    WI_CONTEXT_DEFAULT_TAG_LENGTH,
    WI_CONTEXT_TAG,
    WI_CONTEXT_SHORT_TAG,
    WI_CONTEXT_CIPHERTEXT,
    WI_CONTEXT_OVERSIZED,
    WI_CONTEXT_TRAILING,
    WI_CONTEXT_NON_DER,
    WI_CONTEXT_MALFORMED,
    WI_CONTEXT_SERIAL,
    WI_CONTEXT_SUBJECT,
    WI_CONTEXT_VALIDITY,
    WI_CONTEXT_SAN,
    WI_CONTEXT_EMPTY_PLAINTEXT,
    WI_CONTEXT_MISSING_TOKEN,
    WI_CONTEXT_DUPLICATE_METADATA,
    WI_CONTEXT_MUTATION_END,
};

static void
mutate_workload_context(X509 *cert, enum workload_context_mutation mutation)
{
    ASN1_OBJECT *oid = OBJ_txt2obj(OID_WORKLOAD_IDENTITY_CONTEXT, 1);
    int idx = X509_get_ext_by_OBJ(cert, oid, -1);
    const X509_EXTENSION *extension = X509_get_ext(cert, idx);
    ASN1_OCTET_STRING *value =
        (ASN1_OCTET_STRING *)X509_EXTENSION_get_data(extension);
    const unsigned char *p = ASN1_STRING_get0_data(value);
    ENCRYPTED_WORKLOAD_CONTEXT *envelope =
        d2i_ENCRYPTED_WORKLOAD_CONTEXT(NULL, &p, ASN1_STRING_length(value));
    unsigned char *der = NULL;
    int len;

    assert_non_null(envelope);
    ASN1_OBJECT_free(oid);
    switch (mutation) {
    case WI_CONTEXT_MISSING:
        X509_EXTENSION_free(X509_delete_ext(cert, idx));
        break;
    case WI_CONTEXT_DUPLICATE:
        assert_int_equal(X509_add_ext(cert, extension, -1), 1);
        break;
    case WI_CONTEXT_SERIAL:
        assert_int_equal(ASN1_INTEGER_set(X509_get_serialNumber(cert), 2), 1);
        break;
    case WI_CONTEXT_SUBJECT:
        assert_int_equal(set_cert_name(cert, false, "mallory"), 1);
        break;
    case WI_CONTEXT_VALIDITY:
        assert_non_null(X509_gmtime_adj(X509_getm_notAfter(cert), 7200));
        break;
    case WI_CONTEXT_SAN: {
        krb5_data user = { .data = "alice", .length = 5 };
        add_pkinit_san(cert, "EXAMPLE.COM", &user, 1);
        break;
    }
    default:
        if (mutation == WI_CONTEXT_VERSION) {
            assert_int_equal(ASN1_INTEGER_set(envelope->version, 1), 1);
        } else if (mutation == WI_CONTEXT_ALGORITHM) {
            ASN1_OBJECT_free(envelope->algorithm->algorithm);
            envelope->algorithm->algorithm =
                OBJ_dup(OBJ_nid2obj(NID_aes_128_gcm));
        } else if (mutation == WI_CONTEXT_NO_PARAMETERS) {
            assert_int_equal(X509_ALGOR_set0(
                envelope->algorithm, OBJ_nid2obj(NID_aes_256_gcm),
                V_ASN1_NULL, NULL), 1);
        } else if (mutation >= WI_CONTEXT_NONCE &&
                   mutation <= WI_CONTEXT_DEFAULT_TAG_LENGTH) {
            ASN1_STRING *params = envelope->algorithm->parameter->value.sequence;
            const unsigned char *params_p = ASN1_STRING_get0_data(params);
            WORKLOAD_GCM_PARAMETERS *gcm = d2i_WORKLOAD_GCM_PARAMETERS(
                NULL, &params_p, ASN1_STRING_length(params));
            unsigned char nonce[WORKLOAD_GCM_NONCE_LEN];

            assert_non_null(gcm);
            memcpy(nonce, ASN1_STRING_get0_data(gcm->nonce), sizeof(nonce));
            if (mutation == WI_CONTEXT_NONCE) {
                nonce[0] ^= 1;
                assert_int_equal(ASN1_OCTET_STRING_set(
                    gcm->nonce, nonce, sizeof(nonce)), 1);
            } else if (mutation == WI_CONTEXT_SHORT_NONCE) {
                assert_int_equal(ASN1_OCTET_STRING_set(
                    gcm->nonce, nonce, sizeof(nonce) - 1), 1);
            } else if (mutation == WI_CONTEXT_TAG_LENGTH) {
                assert_int_equal(ASN1_INTEGER_set(gcm->icv_len, 12), 1);
            } else {
                ASN1_INTEGER_free(gcm->icv_len);
                gcm->icv_len = NULL;
            }
            len = i2d_WORKLOAD_GCM_PARAMETERS(gcm, &der);
            assert_true(len > 0);
            assert_int_equal(ASN1_STRING_set(params, der, len), 1);
            OPENSSL_free(der);
            der = NULL;
            WORKLOAD_GCM_PARAMETERS_free(gcm);
        } else if (mutation >= WI_CONTEXT_TAG &&
                   mutation <= WI_CONTEXT_CIPHERTEXT) {
            len = ASN1_STRING_length(envelope->encrypted_data);
            unsigned char *data = OPENSSL_malloc(len);
            assert_non_null(data);
            memcpy(data, ASN1_STRING_get0_data(envelope->encrypted_data),
                     len);
            if (mutation == WI_CONTEXT_TAG)
                data[len - 1] ^= 1;
            else if (mutation == WI_CONTEXT_SHORT_TAG)
                len = WORKLOAD_GCM_TAG_LEN - 1;
            else
                data[0] ^= 1;
            assert_int_equal(ASN1_OCTET_STRING_set(
                envelope->encrypted_data, data, len), 1);
            OPENSSL_free(data);
        }
        if (mutation == WI_CONTEXT_OVERSIZED) {
            size_t size = WORKLOAD_CONTEXT_MAX_PLAINTEXT +
                          WORKLOAD_GCM_TAG_LEN + 1;
            unsigned char *data = OPENSSL_zalloc(size);

            assert_non_null(data);
            assert_int_equal(ASN1_OCTET_STRING_set(
                envelope->encrypted_data, data, size), 1);
            OPENSSL_free(data);
        }
        len = i2d_ENCRYPTED_WORKLOAD_CONTEXT(envelope, &der);
        assert_true(len > 0);
        if (mutation == WI_CONTEXT_TRAILING) {
            unsigned char *extended = OPENSSL_realloc(der, len + 1);
            assert_non_null(extended);
            der = extended;
            der[len++] = 0;
        } else if (mutation == WI_CONTEXT_NON_DER) {
            /* Add a redundant length octet, valid BER but never valid DER. */
            unsigned char length = der[1];
            unsigned char *extended = OPENSSL_realloc(der, len + 1);
            assert_non_null(extended);
            der = extended;
            memmove(der + 3, der + 2, len - 2);
            der[2] = length < 128 ? length : 0;
            der[1] = length < 128 ? 0x81 : length + 1;
            len++;
        } else if (mutation == WI_CONTEXT_MALFORMED) {
            der[0] = 0xff;
        }
        assert_int_equal(ASN1_OCTET_STRING_set(value, der, len), 1);
        break;
    }
    OPENSSL_free(der);
    ENCRYPTED_WORKLOAD_CONTEXT_free(envelope);
}

static void assert_wi_claim(struct CLAIMS_SET *claims, const char *id,
                           enum CLAIMS_SOURCE_TYPE source, const char *value)
{
    assert_non_null(claims);
    for (uint32_t i = 0; i < claims->claims_array_count; i++) {
        struct CLAIMS_ARRAY *array = &claims->claims_arrays[i];

        for (uint32_t j = 0; j < array->claims_count; j++) {
            struct CLAIM_ENTRY *entry = &array->claim_entries[j];

            if (strcmp(entry->id, id) != 0)
                continue;
            assert_int_equal(array->claims_source_type, source);
            if (value == NULL) {
                assert_int_equal(entry->type, CLAIM_TYPE_UINT64);
                assert_int_equal(entry->values.claim_uint64.value_count, 1);
                assert_int_equal(entry->values.claim_uint64.values[0],
                                 IPA_WI_CLAIMS_VERSION);
            } else {
                assert_int_equal(entry->type, CLAIM_TYPE_STRING);
                assert_int_equal(entry->values.claim_string.value_count, 1);
                assert_string_equal(entry->values.claim_string.values[0],
                                    value);
            }
            return;
        }
    }
    fail_msg("Missing claim %s", id);
}

static void run_workload_identity_pipeline(
    const char *service, int fips_mode, enum workload_context_mutation mutation)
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
    char *original_principal = NULL;
    char *service_principal = NULL;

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

    if (mutation != WI_CONTEXT_VALID) {
        const unsigned char *p = cert_der;
        X509 *cert = d2i_X509(NULL, &p, cert_der_len);
        EVP_PKEY *signing = NULL;

        assert_non_null(cert);
        if (mutation >= WI_CONTEXT_EMPTY_PLAINTEXT) {
            unsigned char key[WORKLOAD_ENCRYPTION_KEY_LEN];
            const char *hex = mutation == WI_CONTEXT_MISSING_TOKEN
                ? "3003020100"
                : "301f0201010401740c057265712d31a010300e"
                  "30050c016b0c0030050c016b0c00";
            long len;
            unsigned char *plaintext = OPENSSL_hexstr2buf(hex, &len);

            assert_non_null(plaintext);
            assert_int_equal(derive_encryption_key(
                ikm, sizeof(ikm), "mcp/testhost.example.com@EXAMPLE.COM",
                enctype, kvno, key), 0);
            replace_workload_context(
                cert, key, plaintext,
                mutation == WI_CONTEXT_EMPTY_PLAINTEXT ? 0 : len);
            OPENSSL_clear_free(plaintext, len);
            OPENSSL_cleanse(key, sizeof(key));
        } else {
            mutate_workload_context(cert, mutation);
        }
        assert_int_equal(derive_attestation_key(
            ikm, sizeof(ikm), "workload_identity-attestation-v1",
            hostname, realm, kvno, fips_mode, &signing), 0);
        free(cert_der);
        cert_der = s4u_x509_cert_sign_and_encode(
            cert, signing, fips_mode, &cert_der_len);
        assert_non_null(cert_der);
        /* Re-sign to ensure rejection is not merely an outer-signature error. */
        assert_int_equal(X509_verify(cert, signing), 1);
        EVP_PKEY_free(signing);
        X509_free(cert);
    }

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
        .user = "testuser",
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
    assert_int_equal(krb5_unparse_name(kctx, user_entry.princ,
                                      &original_principal), 0);
    assert_true(asprintf(&service_principal, "%s/%s@%s",
                         service, hostname, realm) >= 0);

    will_return(ipadb_get_context, &g_fake_ctx);
    will_return(ipadb_get_principal, &service_entry);
    will_return(krb5_dbe_decrypt_key_data, &test_keyblock);
    struct berval uid = { .bv_len = 6, .bv_val = "123456" };
    struct berval *uid_values[] = { &uid, NULL };

    if (mutation == WI_CONTEXT_VALID) {
        will_return(ipadb_get_principal, &user_entry);
        mock_wi_uid(&user_ied, uid_values);
    }

    krb5_data cert_data = { 0, (unsigned int)cert_der_len, (char *)cert_der };
    krb5_error_code ret = ipadb_get_s4u_x509_principal_impl(
        kctx, &cert_data, hint_princ, KRB5_KDB_FLAG_CLIENT,
        &entry_out, fips_mode);

    if (mutation != WI_CONTEXT_VALID) {
        assert_int_not_equal(ret, 0);
        assert_null(entry_out);
        goto cleanup;
    }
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
    assert_int_equal(user_ied.wi_claims->claims_array_count, 2);
    assert_wi_claim(user_ied.wi_claims, IPA_WI_CLAIM_VERSION,
                    CLAIMS_SOURCE_TYPE_AD, NULL);
    assert_wi_claim(user_ied.wi_claims, IPA_WI_CLAIM_OBO_PRINCIPAL,
                    CLAIMS_SOURCE_TYPE_AD, original_principal);
    assert_wi_claim(user_ied.wi_claims, IPA_WI_CLAIM_OBO_USERNAME,
                    CLAIMS_SOURCE_TYPE_AD, "testuser");
    assert_wi_claim(user_ied.wi_claims, IPA_WI_CLAIM_SERVICE_PRINCIPAL,
                    CLAIMS_SOURCE_TYPE_AD, service_principal);
    assert_wi_claim(user_ied.wi_claims, IPA_WI_CLAIM_SERVICE_REQUEST_ID,
                    CLAIMS_SOURCE_TYPE_CERTIFICATE, "req-1");
    assert_int_equal(user_ied.wi_claims->claims_arrays[0].claims_count, 4);
    if (strcmp(service, "mcp") == 0) {
        assert_wi_claim(user_ied.wi_claims, "ipa://service_data/agent",
                        CLAIMS_SOURCE_TYPE_CERTIFICATE, "a=b\nx");
        assert_wi_claim(user_ied.wi_claims, "ipa://service_data/empty",
                        CLAIMS_SOURCE_TYPE_CERTIFICATE, "");
        assert_wi_claim(user_ied.wi_claims, "ipa://service_data/cl\xc3\xa9",
                        CLAIMS_SOURCE_TYPE_CERTIFICATE,
                        "h\xc3\xa9llo \xf0\x9f\x8c\x8d");
        assert_wi_claim(user_ied.wi_claims,
                        "ipa://service_data/ipa://obo_username",
                        CLAIMS_SOURCE_TYPE_CERTIFICATE, "not-the-user");
        assert_wi_claim(user_ied.wi_claims, "ipa://service_data/path/%/..",
                        CLAIMS_SOURCE_TYPE_CERTIFICATE, "literal");
        assert_int_equal(user_ied.wi_claims->claims_arrays[1].claims_count, 6);
    } else {
        assert_int_equal(user_ied.wi_claims->claims_arrays[1].claims_count, 1);
    }

    /* Fresh SSH acquisition without originating claims must be rejected. */
    s4u_x509_test_ssh_reuse(entry_out->princ, fips_mode);

cleanup:
    talloc_free(user_ied.wi_claims);
    krb5_free_unparsed_name(kctx, original_principal);
    free(service_principal);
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

    run_workload_identity_pipeline("mcp", 0, WI_CONTEXT_VALID);
}

static void test_workload_identity_http(void **state)
{
    (void)state;

    run_workload_identity_pipeline("HTTP", 0, WI_CONTEXT_VALID);
}

static void test_workload_identity_httpd(void **state)
{
    (void)state;

    run_workload_identity_pipeline("httpd", 0, WI_CONTEXT_VALID);
}

static void test_workload_identity_fips(void **state)
{
    (void)state;

    run_workload_identity_pipeline("mcp", 1, WI_CONTEXT_VALID);
}

static void test_workload_identity_invalid_context(void **state)
{
    (void)state;
    for (int mutation = WI_CONTEXT_MISSING;
         mutation < WI_CONTEXT_MUTATION_END; mutation++) {
        run_workload_identity_pipeline("mcp", 0, mutation);
        run_workload_identity_pipeline("mcp", 1, mutation);
    }
}

static void check_workload_plaintext(
    X509 *cert, const unsigned char key[WORKLOAD_ENCRYPTION_KEY_LEN],
    const unsigned char *plaintext, size_t len, bool valid)
{
    WORKLOAD_IDENTITY_CONTEXT *context =
        decode_workload_identity_context(plaintext, len);

    assert_int_equal(context != NULL, valid);
    WORKLOAD_IDENTITY_CONTEXT_free(context);
    context = NULL;
    replace_workload_context(cert, key, plaintext, len);
    krb5_error_code ret = decrypt_workload_identity_context(cert, key, &context);
    if (valid) {
        assert_int_equal(ret, 0);
        assert_non_null(context);
    } else {
        assert_int_not_equal(ret, 0);
        assert_null(context);
    }
    WORKLOAD_IDENTITY_CONTEXT_free(context);
}

static void test_workload_plaintext_validation(void **state)
{
    static const char *invalid[] = {
        "3003020100",                       /* Missing token */
        "300c02010104000c057265712d31",         /* Empty token */
        "300f02010204036162630c057265712d31",   /* Unknown version */
        "300f0201ff04036162630c057265712d31",   /* Negative version */
        "300f02010104036100620c057265712d31",   /* Embedded NUL */
        "300e0201010402c0800c057265712d31",     /* Overlong UTF-8 */
        "300f0201010403eda0800c057265712d31",   /* UTF-8 surrogate */
        "30100201010404f49080800c057265712d31", /* Beyond Unicode */
        "300e0201010402c2610c057265712d31",     /* Invalid continuation */
        "300f0201010c036162630c057265712d31",   /* Wrong token tag */
        "301002010104036162630c057265712d3100", /* Unknown field */
        "300f02010104036162630c057265712d3100", /* Trailing data */
        "30810f02010104036162630c057265712d31", /* Non-DER length */
        "30100202000104036162630c057265712d31", /* Non-DER INTEGER */
        /* Empty key and duplicate key. */
        "301902010104036162630c057265712d31a008300630040c000c00",
        "301f0201010401740c057265712d31a010300e30050c016b0c0030050c016b0c00",
        "30080201010403616263",               /* Missing request ID */
        "300a02010104036162630c00",           /* Empty request ID */
        "300d02010104036162630c03610062",     /* NUL request ID */
        "300c02010104036162630c02c080",       /* Invalid UTF-8 request ID */
        "3011020100040c6f70617175652d746f6b656e", /* Legacy version */
    };
    unsigned char key[WORKLOAD_ENCRYPTION_KEY_LEN] = { 0 };
    X509 *cert = s4u_x509_cert_new("issuer", "alice", NULL, 0);
    WORKLOAD_IDENTITY_CONTEXT *context;
    unsigned char *der = NULL;
    long vector_len;
    unsigned char *vector = OPENSSL_hexstr2buf(
        "3037020101040c6f70617175652d746f6b656e0c057265712d31"
        "a01d301b300e0c056167656e740c05613d620a7830090c05656d7074790c00",
        &vector_len);
    int len;

    (void)state;
    assert_non_null(cert);
    assert_non_null(vector);
    assert_int_equal(add_raw_extension(
        cert, OID_KERBEROS_SERVICE_ISSUER_BINDING, 0,
        (const unsigned char *)"binding", 7), 0);
    check_workload_plaintext(cert, key, vector, vector_len, true);
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        long size;
        unsigned char *data = OPENSSL_hexstr2buf(invalid[i], &size);

        assert_non_null(data);
        check_workload_plaintext(cert, key, data, size, false);
        OPENSSL_clear_free(data, size);
    }
    /* Every partial decode must reject cleanly, including after string
     * allocation in the token and nested metadata fields. */
    for (size_t size = 0; size < (size_t)vector_len; size++)
        check_workload_plaintext(cert, key, vector, size, false);

    context = decode_workload_identity_context(vector, vector_len);
    assert_non_null(context);
    WORKLOAD_METADATA_ENTRY *first =
        sk_WORKLOAD_METADATA_ENTRY_shift(context->metadata);
    assert_true(sk_WORKLOAD_METADATA_ENTRY_push(context->metadata, first) > 0);
    len = i2d_WORKLOAD_IDENTITY_CONTEXT(context, &der);
    assert_true(len > 0);
    check_workload_plaintext(cert, key, der, len, true); /* Unsorted unique keys */
    OPENSSL_clear_free(der, len);
    der = NULL;

    WORKLOAD_METADATA_ENTRY *entry =
        sk_WORKLOAD_METADATA_ENTRY_value(context->metadata, 0);
    const char *bad_text[] = { "a\0b", "\xed\xa0\x80", "\xf4\x90\x80\x80" };
    const int sizes[] = { 3, 3, 4 };
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        assert_int_equal(ASN1_STRING_set(entry->value, bad_text[i], sizes[i]), 1);
        len = i2d_WORKLOAD_IDENTITY_CONTEXT(context, &der);
        assert_true(len > 0);
        check_workload_plaintext(cert, key, der, len, false);
        OPENSSL_clear_free(der, len);
        der = NULL;
    }
    assert_int_equal(ASN1_STRING_set(entry->value, "", 0), 1);
    assert_int_equal(ASN1_STRING_set(entry->key, "a\0b", 3), 1);
    len = i2d_WORKLOAD_IDENTITY_CONTEXT(context, &der);
    assert_true(len > 0);
    check_workload_plaintext(cert, key, der, len, false);
    OPENSSL_clear_free(der, len);
    der = NULL;
    WORKLOAD_METADATA_free(context->metadata);
    context->metadata = NULL;

    unsigned char *token = OPENSSL_malloc(WORKLOAD_CONTEXT_MAX_PLAINTEXT);
    assert_non_null(token);
    memset(token, 'x', WORKLOAD_CONTEXT_MAX_PLAINTEXT);
    assert_int_equal(ASN1_STRING_set(context->oauth2_token, token,
                                    WORKLOAD_CONTEXT_MAX_PLAINTEXT - 18), 1);
    len = i2d_WORKLOAD_IDENTITY_CONTEXT(context, &der);
    assert_int_equal(len, WORKLOAD_CONTEXT_MAX_PLAINTEXT);
    check_workload_plaintext(cert, key, der, len, true);
    OPENSSL_clear_free(der, len);
    der = NULL;
    assert_int_equal(ASN1_STRING_set(context->oauth2_token, token,
                                    WORKLOAD_CONTEXT_MAX_PLAINTEXT - 17), 1);
    len = i2d_WORKLOAD_IDENTITY_CONTEXT(context, &der);
    assert_int_equal(len, WORKLOAD_CONTEXT_MAX_PLAINTEXT + 1);
    assert_null(decode_workload_identity_context(der, len));
    OPENSSL_clear_free(der, len);
    OPENSSL_clear_free(token, WORKLOAD_CONTEXT_MAX_PLAINTEXT);
    WORKLOAD_IDENTITY_CONTEXT_free(context);
    OPENSSL_clear_free(vector, vector_len);
    X509_free(cert);
}

static void test_workload_context_codec(void **state)
{
    static const char *vectors[] = {
        "3018020101040c6f70617175652d746f6b656e0c057265712d31",
        "3037020101040c6f70617175652d746f6b656e0c057265712d31"
        "a01d301b300e0c056167656e740c05613d620a7830090c05656d7074790c00",
        "303b020101040b6f70617175652df09f94920c057265712d31"
        "a022302030130c04636cc3a90c0b68c3a96c6c6f20f09f8c8d"
        "30090c05656d7074790c00",
    };

    (void)state;
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        long len;
        unsigned char *der = OPENSSL_hexstr2buf(vectors[i], &len);
        WORKLOAD_IDENTITY_CONTEXT *context;
        const char *token = i == 2 ? "opaque-\xf0\x9f\x94\x92" : "opaque-token";

        assert_non_null(der);
        context = decode_workload_identity_context(der, len);
        assert_non_null(context);
        assert_true(workload_identity_context_valid(context));
        assert_int_equal(ASN1_STRING_length(context->service_request_id), 5);
        assert_memory_equal(ASN1_STRING_get0_data(context->service_request_id),
                            "req-1", 5);
        assert_int_equal(ASN1_STRING_length(context->oauth2_token), strlen(token));
        assert_memory_equal(ASN1_STRING_get0_data(context->oauth2_token),
                             token, strlen(token));
        if (i == 0) {
            assert_null(context->metadata);
        } else {
            WORKLOAD_METADATA_ENTRY *entry =
                sk_WORKLOAD_METADATA_ENTRY_value(context->metadata, 0);
            assert_int_equal(sk_WORKLOAD_METADATA_ENTRY_num(context->metadata),
                             2);
            const char *key = i == 2 ? "cl\xc3\xa9" : "agent";
            const char *value = i == 2 ? "h\xc3\xa9llo \xf0\x9f\x8c\x8d"
                                       : "a=b\nx";
            assert_int_equal(ASN1_STRING_length(entry->key), strlen(key));
            assert_int_equal(ASN1_STRING_length(entry->value), strlen(value));
            assert_memory_equal(ASN1_STRING_get0_data(entry->key),
                                 key, strlen(key));
            assert_memory_equal(ASN1_STRING_get0_data(entry->value),
                                 value, strlen(value));
        }
        WORKLOAD_IDENTITY_CONTEXT_free(context);
        der[0] = 0x31;
        assert_null(decode_workload_identity_context(der, len));
        OPENSSL_clear_free(der, len);
    }
    assert_null(decode_workload_identity_context(NULL, 0));
    assert_null(decode_workload_identity_context(
        (const unsigned char *)"", 0));
}

static void test_workload_context_parse(void **state)
{
    static const struct {
        const char *hex;
        const char *token;
        const char *key;
        const char *value;
    } vectors[] = {
        {
            "3037020101040c6f70617175652d746f6b656e0c057265712d31"
            "a01d301b300e0c056167656e740c05613d620a7830090c05656d7074790c00",
            "opaque-token", "agent", "a=b\nx",
        },
        {
            "303b020101040b6f70617175652df09f94920c057265712d31"
            "a022302030130c04636cc3a90c0b68c3a96c6c6f20f09f8c8d"
            "30090c05656d7074790c00",
            "opaque-\xf0\x9f\x94\x92", "cl\xc3\xa9",
            "h\xc3\xa9llo \xf0\x9f\x8c\x8d",
        },
    };

    (void)state;
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        for (int reverse = 0; reverse < 2; reverse++) {
            long len;
            unsigned char *der = OPENSSL_hexstr2buf(vectors[i].hex, &len);
            WORKLOAD_IDENTITY_CONTEXT *asn1_context;
            struct ipadb_workload_identity_context *context = NULL;
            size_t value_index = reverse ? 1 : 0;
            size_t empty_index = reverse ? 0 : 1;

            assert_non_null(der);
            asn1_context = decode_workload_identity_context(der, len);
            assert_non_null(asn1_context);
            if (reverse) {
                WORKLOAD_METADATA_ENTRY *first =
                    sk_WORKLOAD_METADATA_ENTRY_shift(asn1_context->metadata);

                assert_true(sk_WORKLOAD_METADATA_ENTRY_push(
                    asn1_context->metadata, first) > 0);
            }
            assert_int_equal(
                workload_identity_context_parse(asn1_context, &context), 0);
            assert_non_null(context);
            assert_true((const unsigned char *)context->oauth2_token !=
                        ASN1_STRING_get0_data(asn1_context->oauth2_token));
            assert_int_equal(context->metadata_count, 2);
            assert_non_null(context->metadata);
            for (size_t j = 0; j < context->metadata_count; j++) {
                const WORKLOAD_METADATA_ENTRY *entry =
                    sk_WORKLOAD_METADATA_ENTRY_value(asn1_context->metadata, j);
                const struct ipadb_workload_metadata_entry *native_entry =
                    context->metadata[j];

                assert_non_null(native_entry);
                assert_true((const unsigned char *)native_entry->key !=
                            ASN1_STRING_get0_data(entry->key));
                assert_true((const unsigned char *)native_entry->value !=
                            ASN1_STRING_get0_data(entry->value));
            }
            /* Native strings remain valid after the ASN.1 input is freed. */
            WORKLOAD_IDENTITY_CONTEXT_free(asn1_context);
            OPENSSL_clear_free(der, len);

            assert_string_equal(context->oauth2_token, vectors[i].token);
            assert_string_equal(context->service_request_id, "req-1");
            assert_string_equal(context->metadata[value_index]->key,
                                vectors[i].key);
            assert_string_equal(context->metadata[value_index]->value,
                                vectors[i].value);
            assert_string_equal(context->metadata[empty_index]->key, "empty");
            assert_string_equal(context->metadata[empty_index]->value, "");
            assert_null(context->metadata[context->metadata_count]);
            workload_identity_context_free(context);
        }
    }
}

static void test_workload_context_parse_empty_metadata(void **state)
{
    static const char *vectors[] = {
        "3018020101040c6f70617175652d746f6b656e0c057265712d31",
        "301c020101040c6f70617175652d746f6b656e0c057265712d31a0023000",
    };

    (void)state;
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        long len;
        unsigned char *der = OPENSSL_hexstr2buf(vectors[i], &len);
        WORKLOAD_IDENTITY_CONTEXT *asn1_context;
        struct ipadb_workload_identity_context *context = NULL;

        assert_non_null(der);
        asn1_context = decode_workload_identity_context(der, len);
        assert_non_null(asn1_context);
        assert_int_equal(
            workload_identity_context_parse(asn1_context, &context), 0);
        assert_non_null(context);
        assert_string_equal(context->oauth2_token, "opaque-token");
        assert_int_equal(context->metadata_count, 0);
        assert_non_null(context->metadata);
        assert_null(context->metadata[0]);
        workload_identity_context_free(context);
        WORKLOAD_IDENTITY_CONTEXT_free(asn1_context);
        OPENSSL_clear_free(der, len);
    }
}

static void test_workload_context_parse_invalid(void **state)
{
    static const char *vectors[] = {
        "300c02010104000c057265712d31",       /* Empty token */
        "300f02010204036162630c057265712d31", /* Unknown version */
        "300f0201ff04036162630c057265712d31", /* Negative version */
        "300f02010104036100620c057265712d31", /* Embedded NUL */
        "300e0201010402c0800c057265712d31",   /* Invalid UTF-8 */
        "30130201010407426561726572200c057265712d31", /* Bearer prefix */
        /* Empty key and duplicate key. */
        "301902010104036162630c057265712d31a008300630040c000c00",
        "301f0201010401740c057265712d31a010300e30050c016b0c0030050c016b0c00",
        "300a02010104036162630c00",           /* Empty request ID */
        "300d02010104036162630c03610062",     /* NUL request ID */
        "300c02010104036162630c02c080",       /* Invalid UTF-8 request ID */
    };
    struct ipadb_workload_identity_context sentinel = { 0 };
    struct ipadb_workload_identity_context *context = &sentinel;
    WORKLOAD_IDENTITY_CONTEXT *asn1_context = WORKLOAD_IDENTITY_CONTEXT_new();

    (void)state;
    assert_int_equal(workload_identity_context_parse(NULL, &context),
                     KRB5KDC_ERR_PREAUTH_FAILED);
    assert_null(context);
    assert_non_null(asn1_context);
    context = &sentinel;
    assert_int_equal(workload_identity_context_parse(asn1_context, &context),
                     KRB5KDC_ERR_PREAUTH_FAILED);
    assert_null(context);
    WORKLOAD_IDENTITY_CONTEXT_free(asn1_context);

    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        long len;
        unsigned char *der = OPENSSL_hexstr2buf(vectors[i], &len);
        const unsigned char *p = der;

        assert_non_null(der);
        /* Bypass the validating decoder to exercise the parser's checks. */
        asn1_context = d2i_WORKLOAD_IDENTITY_CONTEXT(NULL, &p, len);
        assert_non_null(asn1_context);
        assert_ptr_equal(p, der + len);
        context = &sentinel;
        assert_int_equal(
            workload_identity_context_parse(asn1_context, &context),
            KRB5KDC_ERR_PREAUTH_FAILED);
        assert_null(context);
        WORKLOAD_IDENTITY_CONTEXT_free(asn1_context);
        OPENSSL_clear_free(der, len);
    }
}

static void test_workload_context_free(void **state)
{
    struct ipadb_workload_identity_context *context;

    (void)state;
    workload_identity_context_free(NULL);

    context = calloc(1, sizeof(*context));
    assert_non_null(context);
    workload_identity_context_free(context);

    context = calloc(1, sizeof(*context));
    assert_non_null(context);
    context->oauth2_token = strdup("opaque-token");
    assert_non_null(context->oauth2_token);
    context->metadata_count = 2;
    context->metadata = calloc(context->metadata_count + 1,
                                sizeof(*context->metadata));
    assert_non_null(context->metadata);
    context->metadata[0] = calloc(1, sizeof(*context->metadata[0]));
    assert_non_null(context->metadata[0]);
    context->metadata[0]->key = strdup("agent");
    assert_non_null(context->metadata[0]->key);
    /* An entry whose value allocation failed, followed by unallocated slots. */
    workload_identity_context_free(context);
}

static void test_workload_metadata(void **state)
{
    /* SEQUENCE { SEQUENCE { UTF8String "agent", UTF8String "a=b" } } */
    static const unsigned char vector[] = {
        0x30, 0x10, 0x30, 0x0e, 0x0c, 0x05, 'a', 'g', 'e', 'n', 't',
        0x0c, 0x05, 'a', '=', 'b', '\n', 'x',
    };
    const unsigned char *p = vector;
    WORKLOAD_METADATA *metadata = d2i_WORKLOAD_METADATA(NULL, &p, sizeof(vector));
    WORKLOAD_METADATA_ENTRY *entry, *duplicate;
    unsigned char *encoded = NULL;

    (void)state;
    assert_non_null(metadata);
    assert_ptr_equal(p, vector + sizeof(vector));
    assert_true(workload_metadata_valid(metadata));
    assert_int_equal(i2d_WORKLOAD_METADATA(metadata, &encoded), sizeof(vector));
    assert_memory_equal(encoded, vector, sizeof(vector));
    OPENSSL_clear_free(encoded, sizeof(vector));
    entry = sk_WORKLOAD_METADATA_ENTRY_value(metadata, 0);
    duplicate = WORKLOAD_METADATA_ENTRY_new();
    assert_non_null(duplicate);
    assert_int_equal(ASN1_STRING_set(duplicate->key, "agent", 5), 1);
    assert_int_equal(ASN1_STRING_set(duplicate->value, "", 0), 1);
    assert_true(sk_WORKLOAD_METADATA_ENTRY_push(metadata, duplicate) > 0);
    assert_false(workload_metadata_valid(metadata));
    assert_int_equal(ASN1_STRING_set(duplicate->key, "Agent", 5), 1);
    assert_true(workload_metadata_valid(metadata));
    assert_int_equal(ASN1_STRING_set(entry->key, "", 0), 1);
    assert_false(workload_metadata_valid(metadata));
    assert_int_equal(ASN1_STRING_set(entry->key, "a", 1), 1);
    assert_int_equal(ASN1_STRING_set(entry->value, "", 0), 1);
    assert_true(workload_metadata_valid(metadata));
    assert_int_equal(ASN1_STRING_set(entry->value, "a\0b", 3), 1);
    assert_false(workload_metadata_valid(metadata));
    assert_int_equal(ASN1_STRING_set(entry->value, "\xed\xa0\x80", 3), 1);
    assert_false(workload_metadata_valid(metadata));
    WORKLOAD_METADATA_free(metadata);
    assert_true(workload_metadata_valid(NULL));
}

static void test_workload_context_vector(void **state)
{
    static const char envelope_hex[] =
        "306e020100301e060960864801650304012e3011040c000102030405060708090a0b"
        "0201100449740ce498d126d15c01f60eb0bf85d897c126fb2f2bb1621c66e5817dd8"
        "4b1a1e461fad089b8a7d6ba44db432961075835fb6387381420106535776c7683daa"
        "795496d3cb615374ee64";
    static const char aad_hex[] =
        "3065020100301e060960864801650304012e3011040c000102030405060708090a0b"
        "020110040762696e64696e670201073020170d3330303130313030303030305a180f"
        "32303530303130313030303030305a3010310e300c06035504290c05616c6963650400";
    X509 *cert = X509_new();
    unsigned char ikm[32], key[WORKLOAD_ENCRYPTION_KEY_LEN];
    long envelope_len, expected_aad_len;
    unsigned char *der = OPENSSL_hexstr2buf(envelope_hex, &envelope_len);
    unsigned char *expected_aad = OPENSSL_hexstr2buf(aad_hex, &expected_aad_len);
    unsigned char *aad = NULL;
    const unsigned char *p = der;
    ENCRYPTED_WORKLOAD_CONTEXT *envelope = NULL;
    WORKLOAD_IDENTITY_CONTEXT *context = NULL;
    const struct ipa_s4u_cert_handler *handler = find_handler("workload_identity");

    (void)state;
    assert_non_null(cert);
    assert_non_null(der);
    assert_non_null(expected_aad);
    assert_int_equal(ASN1_INTEGER_set(X509_get_serialNumber(cert), 7), 1);
    assert_int_equal(ASN1_TIME_set_string(
        X509_getm_notBefore(cert), "300101000000Z"), 1);
    assert_int_equal(ASN1_TIME_set_string(
        X509_getm_notAfter(cert), "20500101000000Z"), 1);
    assert_int_equal(set_cert_name(cert, false, "alice"), 1);
    assert_int_equal(add_raw_extension(
        cert, OID_KERBEROS_SERVICE_ISSUER_BINDING, 0,
        (const unsigned char *)"binding", 7), 0);
    assert_int_equal(add_raw_extension(
        cert, OID_WORKLOAD_IDENTITY_CONTEXT, 0, der, envelope_len), 0);
    envelope = d2i_ENCRYPTED_WORKLOAD_CONTEXT(NULL, &p, envelope_len);
    assert_non_null(envelope);
    assert_int_equal(encode_workload_context_aad(cert, envelope, &aad),
                     expected_aad_len);
    assert_memory_equal(aad, expected_aad, expected_aad_len);
    memset(ikm, 'K', sizeof(ikm));
    assert_int_equal(derive_encryption_key(
        ikm, sizeof(ikm), "mcp/mcp.example.com@EXAMPLE.COM", 18, 1, key), 0);
    assert_int_equal(decrypt_workload_identity_context(cert, key, &context), 0);
    assert_non_null(context);
    assert_int_equal(ASN1_INTEGER_get(context->version), 1);
    assert_int_equal(ASN1_STRING_length(context->service_request_id), 5);
    assert_memory_equal(ASN1_STRING_get0_data(context->service_request_id),
                        "req-1", 5);
    assert_int_equal(ASN1_STRING_length(context->oauth2_token), 12);
    assert_memory_equal(ASN1_STRING_get0_data(context->oauth2_token),
                         "opaque-token", 12);
    assert_int_equal(sk_WORKLOAD_METADATA_ENTRY_num(context->metadata), 2);
    handler->free_context(context);
    context = NULL;

    key[0] ^= 1;
    assert_int_not_equal(decrypt_workload_identity_context(cert, key, &context), 0);
    assert_null(context);
    key[0] ^= 1;

    /* Python's second vector includes the PKINIT SAN used by the real
     * workload builder, not just the legacy Subject-name fallback. */
    const char san_envelope_hex[] =
        "306e020100301e060960864801650304012e3011040c000102030405060708090a0b"
        "0201100449740ce498d126d15c01f60eb0bf85d897c126fb2f2bb1621c66e5817dd8"
        "4b1a1e461fad089b8a7d6ba44db432961075835fb638738142010653d127dc5707ace"
        "47d35f4a4fccbbae6eb";
    krb5_data user = { .data = "alice", .length = 5 };
    ASN1_OBJECT *oid = OBJ_txt2obj(OID_WORKLOAD_IDENTITY_CONTEXT, 1);
    int idx = X509_get_ext_by_OBJ(cert, oid, -1);

    add_pkinit_san(cert, "EXAMPLE.COM", &user, 1);
    X509_EXTENSION_free(X509_delete_ext(cert, idx));
    OPENSSL_free(der);
    der = OPENSSL_hexstr2buf(san_envelope_hex, &envelope_len);
    assert_non_null(der);
    assert_int_equal(add_raw_extension(
        cert, OID_WORKLOAD_IDENTITY_CONTEXT, 0, der, envelope_len), 0);
    assert_int_equal(decrypt_workload_identity_context(cert, key, &context), 0);
    handler->free_context(context);
    context = NULL;

    /* Authenticated empty or malformed plaintext cannot satisfy the schema. */
    unsigned char *plaintext = OPENSSL_zalloc(WORKLOAD_CONTEXT_MAX_PLAINTEXT);
    assert_non_null(plaintext);
    const size_t lengths[] = { 0, 1, WORKLOAD_CONTEXT_MAX_PLAINTEXT };
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        idx = X509_get_ext_by_OBJ(cert, oid, -1);
        X509_EXTENSION_free(X509_delete_ext(cert, idx));
        assert_int_equal(s4u_x509_cert_add_workload_context(
            cert, key, plaintext, lengths[i]), 0);
        assert_int_not_equal(decrypt_workload_identity_context(
            cert, key, &context), 0);
        assert_null(context);
    }
    ASN1_OBJECT_free(oid);
    OPENSSL_clear_free(plaintext, WORKLOAD_CONTEXT_MAX_PLAINTEXT);
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_free(aad);
    OPENSSL_free(expected_aad);
    OPENSSL_free(der);
    ENCRYPTED_WORKLOAD_CONTEXT_free(envelope);
    X509_free(cert);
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
    WORKLOAD_IDENTITY_CONTEXT *context = WORKLOAD_IDENTITY_CONTEXT_new();

    assert_non_null(cert);
    assert_non_null(context);
    assert_int_equal(ASN1_INTEGER_set(context->version, 1), 1);
    assert_int_equal(ASN1_OCTET_STRING_set(context->oauth2_token,
                                          (const unsigned char *)"token", 5), 1);
    assert_int_equal(ASN1_STRING_set(context->service_request_id,
                                    "req-1", 5), 1);
    assert_int_equal(set_cert_name(cert, false, "alice"), 1);
    assert_int_equal(krb5_init_context(&kctx), 0);
    assert_int_equal(krb5_build_principal(kctx, &hint, 11U, "EXAMPLE.COM",
                                          (char *)NULL), 0);

    /* The issuance callback must not accept a missing parsed context even
     * when invoked separately from the certificate-processing pipeline. */
    assert_int_equal(handler->verify_context(kctx, handler, cert, hint,
                                             KRB5_KDB_FLAG_CLIENT,
                                             NULL, &entry_out),
                      KRB5KDC_ERR_PREAUTH_FAILED);
    assert_null(entry_out);

    will_return(ipadb_get_principal, NULL);

    /* Do not enter the Default Trust View fallback. */
    will_return(ipadb_get_context, NULL);

    assert_int_equal(handler->verify_context(kctx, handler, cert, hint,
                                             KRB5_KDB_FLAG_CLIENT,
                                             context, &entry_out),
                     KRB5_KDB_NOENTRY);
    assert_null(entry_out);

    WORKLOAD_IDENTITY_CONTEXT_free(context);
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
        .n_key_data = 1,
        .key_data = &key,
    };
    struct berval uid = { .bv_len = 10, .bv_val = "4294967294" };
    struct berval *values[] = { &uid, NULL };
    krb5_principal first = NULL;
    const struct {
        const char *user;
        krb5_deltat max_life;
        krb5_deltat expected;
    } cases[] = {
        { "alice@EXAMPLE.COM", 0, 300 },
        { "BOT-operator@EXAMPLE.COM", 120, 120 },
        { "alice@EXAMPLE.COM", 600, 300 },
    };

    assert_int_equal(krb5_init_context(&context), 0);

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        entry.max_life = cases[i].max_life;
        assert_int_equal(krb5_parse_name(context, cases[i].user,
                                         &entry.princ), 0);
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
        assert_int_equal(entry.max_life, cases[i].expected);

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

#define WI_TEST_NAME "BOT-123456-aZ8m2Q7vR0xK9bNc"

struct wi_test_state {
    krb5_context context;
    krb5_principal wi_princ;
    krb5_db_entry user;
    struct ipadb_e_data ied;
    struct ipadb_s4u_data s4u;
};

static int wi_test_setup(void **state)
{
    struct wi_test_state *test = calloc(1, sizeof(*test));

    assert_non_null(test);
    assert_int_equal(krb5_init_context(&test->context), 0);
    assert_int_equal(
        krb5_parse_name(test->context, WI_TEST_NAME "@EXAMPLE.COM",
                        &test->wi_princ), 0);
    assert_int_equal(krb5_parse_name(test->context, "alice@EXAMPLE.COM",
                                     &test->user.princ), 0);

    test->ied.magic = IPA_E_DATA_MAGIC;
    test->ied.ipa_user = true;
    test->ied.entry_dn = "uid=alice,cn=users,cn=accounts,dc=example,dc=com";
    test->ied.user = "alice";
    test->ied.s4u = &test->s4u;
    test->user.e_data = (krb5_octet *)&test->ied;
    test->user.max_life = 600;

    g_last_freed_entry = NULL;
    g_expected_principal = NULL;
    g_expected_workload_flags = 0;
    *state = test;

    return 0;
}

static int wi_test_teardown(void **state)
{
    struct wi_test_state *test = *state;

    assert_null(g_expected_principal);
    assert_int_equal(g_expected_workload_flags, 0);

    krb5_free_principal(test->context, test->wi_princ);
    krb5_free_principal(test->context, test->user.princ);
    krb5_free_context(test->context);
    free(test);

    return 0;
}

static void test_wi_owner_resolution(void **state)
{
    struct wi_test_state *test = *state;
    const unsigned int flags = KRB5_KDB_FLAG_CLIENT;
    krb5_db_entry *out = NULL;

    mock_wi_owner(&test->user, "alice@EXAMPLE.COM", flags, true);

    assert_int_equal(
        ipadb_resolve_workload_identity(test->context, test->wi_princ,
                                        flags, &out), 0);
    assert_ptr_equal(out, &test->user);
    assert_true(krb5_principal_compare(test->context, out->princ,
                                       test->wi_princ));
    assert_ptr_equal(out->e_data, &test->ied);
    assert_string_equal(test->ied.user, "alice");
    assert_int_equal(out->max_life, 300);
    assert_null(g_last_freed_entry);
}

static void test_wi_s4u2proxy_resolution(void **state)
{
    struct wi_test_state *test = *state;
    const unsigned int flags = KRB5_KDB_FLAG_CLIENT |
                               KRB5_KDB_FLAG_CONSTRAINED_DELEGATION |
                               KRB5_KDB_FLAG_MAP_PRINCIPALS;
    krb5_db_entry *out = NULL;

    mock_wi_owner(&test->user, "alice@EXAMPLE.COM", flags, true);

    assert_int_equal(
        ipadb_resolve_workload_identity_for_s4u2proxy(
            test->context, test->wi_princ, flags, &out),
        0);

    assert_ptr_equal(out, &test->user);
    assert_true(
        krb5_principal_compare(test->context, out->princ, test->wi_princ));
    assert_ptr_equal(out->e_data, &test->ied);
    assert_string_equal(test->ied.user, "alice");
    assert_int_equal(out->max_life, 300);
}

static void mock_wi_policy_user(struct wi_test_state *test)
{
    will_return(ipadb_get_principal, NULL);
    will_return(ipadb_get_principal, KRB5_KDB_NOENTRY);
    mock_wi_owner(&test->user, "alice@EXAMPLE.COM",
                  KRB5_KDB_FLAG_CLIENT, true);
    g_expected_workload_flags = KRB5_KDB_FLAG_CLIENT;
}

static void test_wi_policy_user(void **state)
{
    struct wi_test_state *test = *state;
    krb5_principal user = NULL;

    mock_wi_policy_user(test);
    assert_int_equal(ipadb_get_workload_identity_user(
                        test->context, test->wi_princ, &user), 0);
    assert_true(krb5_principal_compare(test->context, user, test->user.princ));
    assert_false(krb5_principal_compare(test->context, user, test->wi_princ));
    assert_ptr_equal(g_last_freed_entry, &test->user);
    krb5_free_principal(test->context, user);
}

static void test_wi_policy_lifetime(void **state)
{
    struct wi_test_state *test = *state;
    const struct {
        krb5_deltat max_life;
        krb5_deltat expected;
    } cases[] = { { 600, 300 }, { 120, 120 } };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        krb5_deltat lifetime = 0;

        test->user.max_life = cases[i].max_life;
        mock_wi_policy_user(test);

        assert_int_equal(
            ipadb_get_workload_identity_lifetime(
                test->context, test->wi_princ, &lifetime), 0);
        assert_int_equal(lifetime, cases[i].expected);
        assert_ptr_equal(g_last_freed_entry, &test->user);
    }
}

#ifdef TEST_IPA_KDCPOLICY
struct wi_policy_test_state {
    struct wi_test_state *wi;
    struct krb5_kdcpolicy_vtable_st vt;
    krb5_kdc_req request;
    krb5_db_entry server;
    struct ipadb_e_data ied;
    krb5_ticket header;
    krb5_enc_tkt_part header_enc;
    krb5_ticket evidence;
    krb5_enc_tkt_part evidence_enc;
    krb5_ticket *second_ticket[2];
};

static int wi_policy_setup(void **state)
{
    struct wi_policy_test_state *test = calloc(1, sizeof(*test));
    void *wi = NULL;

    assert_non_null(test);
    assert_int_equal(wi_test_setup(&wi), 0);
    test->wi = wi;
    assert_int_equal(
        krb5_parse_name(test->wi->context, "krbtgt/EXAMPLE.COM@EXAMPLE.COM",
                        &test->header.server), 0);
    assert_int_equal(
        krb5_parse_name(test->wi->context, "mcp/issuer@EXAMPLE.COM",
                        &test->header_enc.client), 0);
    assert_int_equal(
        krb5_parse_name(test->wi->context, "nfs/target@EXAMPLE.COM",
                        &test->server.princ), 0);
    assert_int_equal(
        kdcpolicy_ipakdb_initvt(test->wi->context, 1, 1,
                                (krb5_plugin_vtable)&test->vt), 0);

    g_fake_ctx.local_tgs = test->header.server;
    test->header.enc_part2 = &test->header_enc;
    test->evidence.server = test->header_enc.client;
    test->evidence.enc_part2 = &test->evidence_enc;
    test->evidence_enc.client = test->wi->wi_princ;
    test->second_ticket[0] = &test->evidence;
    test->request.second_ticket = test->second_ticket;
    test->request.kdc_options = KDC_OPT_CNAME_IN_ADDL_TKT;
    test->ied.magic = IPA_E_DATA_MAGIC;
    *state = test;
    return 0;
}

static int wi_policy_teardown(void **state)
{
    struct wi_policy_test_state *test = *state;
    void *wi = test->wi;

    g_fake_ctx.local_tgs = NULL;
    krb5_free_principal(test->wi->context, test->header.server);
    krb5_free_principal(test->wi->context, test->header_enc.client);
    krb5_free_principal(test->wi->context, test->server.princ);
    free(test);
    return wi_test_teardown(&wi);
}

static void check_wi_policy(struct wi_policy_test_state *test,
                             krb5_deltat expected,
                             krb5_error_code expected_ret)
{
    const char *indicators[] = { "ssh-authn:gssapi", NULL };
    const char *status = NULL;
    krb5_deltat lifetime = -1, renewable = -1;
    krb5_flags attributes = test->server.attributes;

    /* The outer TGS policy check reads the context before WI resolution. */
    will_return(ipadb_get_context, &g_fake_ctx);
    assert_int_equal(
        test->vt.check_tgs(test->wi->context, NULL, &test->request,
                           &test->server, &test->header, indicators, &status,
                           &lifetime, &renewable),
        expected_ret);
    if (expected_ret) {
        assert_non_null(status);
    } else {
        assert_null(status);
        assert_int_equal(lifetime, expected);
        assert_int_equal(renewable, 0);
    }
    assert_int_equal(test->server.attributes, attributes);
}

static void test_wi_tgs_limits(void **state)
{
    struct wi_policy_test_state *test = *state;
    struct ipadb_s4u_ind_limit indicator = {
        .indicator = "ssh-authn:gssapi",
    };
    const struct {
        krb5_flags flags;
        bool metadata;
        bool wi_client;
        krb5_deltat max_life;
        krb5_deltat indicator_limit;
        krb5_deltat expected;
    } cases[] = {
        { 0, true, false, 600, 600, 600 },
        { KRB5_KDB_NO_AUTH_DATA_REQUIRED, false, true, 600, 0, 300 },
        { 0, true, true, 600, 600, 300 },
        { KRB5_KDB_NO_AUTH_DATA_REQUIRED, true, true, 600, 120, 120 },
        { KRB5_KDB_NO_AUTH_DATA_REQUIRED, true, true, 120, 600, 120 },
    };

    test->ied.s4u_ind_limits = &indicator;
    test->ied.n_s4u_ind_limits = 1;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        test->server.attributes = cases[i].flags;
        test->server.e_data = cases[i].metadata
            ? (krb5_octet *)&test->ied : NULL;
        indicator.limits.max_life = cases[i].indicator_limit;
        if (cases[i].wi_client) {
            test->wi->user.max_life = cases[i].max_life;
            test->evidence_enc.client = test->wi->wi_princ;
            mock_wi_policy_user(test->wi);
        } else {
            test->evidence_enc.client = test->wi->user.princ;
            will_return(ipadb_get_context, &g_fake_ctx);
        }
        check_wi_policy(test, cases[i].expected, 0);
    }
}

static void test_wi_tgs_policy_errors(void **state)
{
    struct wi_policy_test_state *test = *state;

    test->server.attributes = KRB5_KDB_NO_AUTH_DATA_REQUIRED;
    test->request.second_ticket = NULL;
    check_wi_policy(test, 0, KRB5KDC_ERR_POLICY);

    test->request.second_ticket = test->second_ticket;
    test->evidence.enc_part2 = NULL;
    check_wi_policy(test, 0, KRB5KDC_ERR_POLICY);

    test->evidence.enc_part2 = &test->evidence_enc;
    will_return(ipadb_get_context, &g_fake_ctx);
    g_expected_workload_flags = KRB5_KDB_FLAG_CLIENT;
    will_return(ipadb_get_principal, NULL);
    will_return(ipadb_get_principal, KRB5_KDB_SERVER_INTERNAL_ERR);
    check_wi_policy(test, 0, KRB5_KDB_SERVER_INTERNAL_ERR);
}

static void test_wi_tgs_policy_non_workload(void **state)
{
    struct wi_policy_test_state *test = *state;
    krb5_principal target = test->server.princ;

    test->request.kdc_options = 0;
    check_wi_policy(test, 0, 0);

    test->request.kdc_options = KDC_OPT_CNAME_IN_ADDL_TKT;
    test->server.princ = test->header.server;
    check_wi_policy(test, 0, 0);
    test->server.princ = target;

    test->evidence.server = test->header.server;
    check_wi_policy(test, 0, 0);
    test->evidence.server = test->header_enc.client;

    /* A WI-shaped stored principal or alias has no virtual-WI limit. */
    will_return(ipadb_get_context, &g_fake_ctx);
    g_expected_workload_flags = KRB5_KDB_FLAG_CLIENT;
    will_return(ipadb_get_principal, &test->wi->user);
    check_wi_policy(test, 0, 0);

    test->evidence_enc.client = test->wi->user.princ;
    will_return(ipadb_get_context, &g_fake_ctx);
    check_wi_policy(test, 0, 0);
}
#endif

static void test_wi_policy_stored_precedence(void **state)
{
    struct wi_test_state *test = *state;
    krb5_principal user = NULL;

    /* A stored workload-shaped name may be an alias of an ordinary user. */
    will_return(ipadb_get_context, &g_fake_ctx);
    g_expected_workload_flags = KRB5_KDB_FLAG_CLIENT;
    will_return(ipadb_get_principal, &test->user);

    assert_int_equal(ipadb_get_workload_identity_user(
                        test->context, test->wi_princ, &user), 0);
    assert_null(user);
    assert_ptr_equal(g_last_freed_entry, &test->user);
}

static void test_wi_policy_directory_error(void **state)
{
    struct wi_test_state *test = *state;
    krb5_principal user = NULL;

    will_return(ipadb_get_context, &g_fake_ctx);
    g_expected_workload_flags = KRB5_KDB_FLAG_CLIENT;
    will_return(ipadb_get_principal, NULL);
    will_return(ipadb_get_principal, KRB5_KDB_SERVER_INTERNAL_ERR);

    assert_int_equal(ipadb_get_workload_identity_user(
                        test->context, test->wi_princ, &user),
                     KRB5_KDB_SERVER_INTERNAL_ERR);
    assert_null(user);
}

static void test_wi_policy_non_workload(void **state)
{
    struct wi_test_state *test = *state;
    const char *names[] = {
        "alice@EXAMPLE.COM", "BOT-operator@EXAMPLE.COM",
        WI_TEST_NAME "@FOREIGN.COM",
    };

    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        krb5_principal principal = NULL, user = NULL;

        assert_int_equal(krb5_parse_name(test->context, names[i],
                                         &principal), 0);
        will_return(ipadb_get_context, &g_fake_ctx);
        assert_int_equal(ipadb_get_workload_identity_user(
                            test->context, principal, &user), 0);
        assert_null(user);
        krb5_free_principal(test->context, principal);
    }
}

static void test_wi_owner_principal_fallback(void **state)
{
    struct wi_test_state *test = *state;
    krb5_db_entry *out = NULL;

    mock_wi_owner(&test->user, "alice@EXAMPLE.COM",
                  KRB5_KDB_FLAG_CLIENT, false);

    assert_int_equal(
        ipadb_resolve_workload_identity(test->context, test->wi_princ,
                                        KRB5_KDB_FLAG_CLIENT, &out), 0);
    assert_ptr_equal(out, &test->user);
    assert_true(krb5_principal_compare(test->context, out->princ,
                                       test->wi_princ));
}

static void test_wi_invalid_names(void **state)
{
    struct wi_test_state *test = *state;
    const char *invalid[] = {
        "alice@EXAMPLE.COM",
        WI_TEST_NAME "@FOREIGN.COM",
        WI_TEST_NAME "/extra@EXAMPLE.COM",
        "BOT-@EXAMPLE.COM",
        "BOT-123456@EXAMPLE.COM",
        "BOT-123456-@EXAMPLE.COM",
        "BOT-123456-0123456789abcde@EXAMPLE.COM",
        "BOT-123456-0123456789abcdef0@EXAMPLE.COM",
        "BOT-123456-0123456789abcde_@EXAMPLE.COM",
        "BOT-123456-0123456789abcde-@EXAMPLE.COM",
        "BOT-0-0123456789abcdef@EXAMPLE.COM",
        "BOT-01-0123456789abcdef@EXAMPLE.COM",
        "BOT--1-0123456789abcdef@EXAMPLE.COM",
        "BOT-+1-0123456789abcdef@EXAMPLE.COM",
        "BOT- 1-0123456789abcdef@EXAMPLE.COM",
        "BOT-1x-0123456789abcdef@EXAMPLE.COM",
        "BOT-4294967295-0123456789abcdef@EXAMPLE.COM",
        "BOT-4294967296-0123456789abcdef@EXAMPLE.COM",
        "BOT-12345678901-0123456789abcdef@EXAMPLE.COM",
    };
    krb5_db_entry *out = NULL;

    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        krb5_principal principal = NULL;

        assert_int_equal(krb5_parse_name(test->context, invalid[i],
                                         &principal), 0);

        will_return(ipadb_get_context, &g_fake_ctx);

        assert_int_equal(
            ipadb_resolve_workload_identity(
                test->context, principal, KRB5_KDB_FLAG_CLIENT, &out),
            KRB5_KDB_NOENTRY);
        assert_null(out);

        krb5_free_principal(test->context, principal);
    }

    /* Principal components are length-counted, not C strings. */
    krb5_principal principal = NULL;
    const char name[] = "BOT-123456-0123456789abcde\0";

    assert_int_equal(
        krb5_build_principal_ext(test->context, &principal, 11U, "EXAMPLE.COM",
                                 (unsigned int)sizeof(name) - 1, name, 0U), 0);

    will_return(ipadb_get_context, &g_fake_ctx);

    assert_int_equal(
        ipadb_resolve_workload_identity(test->context, principal,
                                        KRB5_KDB_FLAG_CLIENT, &out),
        KRB5_KDB_NOENTRY);
    assert_null(out);

    krb5_free_principal(test->context, principal);
}

static void test_wi_missing_or_ambiguous_owner(void **state)
{
    struct wi_test_state *test = *state;
    krb5_db_entry *out = NULL;

    for (int count = 0; count <= 2; count += 2) {
        mock_wi_owner_search(count);

        assert_int_equal(
            ipadb_resolve_workload_identity(test->context, test->wi_princ,
                                            KRB5_KDB_FLAG_CLIENT, &out),
            KRB5_KDB_NOENTRY);
        assert_null(out);
    }
}

static void test_wi_lookup_failure(void **state)
{
    struct wi_test_state *test = *state;
    krb5_db_entry *out = NULL;

    will_return(ipadb_get_context, &g_fake_ctx);
    expect_string(ipadb_simple_search, basedn,
                  "cn=users,cn=accounts,dc=example,dc=com");
    expect_string(ipadb_simple_search, filter,
                  "(&(objectClass=posixAccount)(uidNumber=123456))");
    will_return(ipadb_simple_search, NULL);
    will_return(ipadb_simple_search, KRB5_KDB_SERVER_INTERNAL_ERR);

    assert_int_equal(
        ipadb_resolve_workload_identity(test->context, test->wi_princ,
                                        KRB5_KDB_FLAG_CLIENT, &out),
        KRB5_KDB_SERVER_INTERNAL_ERR);
    assert_null(out);
}

static void test_wi_invalid_owner_principal(void **state)
{
    struct wi_test_state *test = *state;
    const char *invalid[] = {
        "alice@FOREIGN.COM", "HTTP/host@EXAMPLE.COM",
        WI_TEST_NAME "@EXAMPLE.COM",
    };
    krb5_db_entry *out = NULL;

    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        mock_wi_owner_search(1);
        will_return(ldap_first_entry, (LDAPMessage *)1);
        will_return(ldap_get_dn, test->ied.entry_dn);
        expect_string(ipadb_ldap_attr_to_str, attrname, "krbCanonicalName");
        will_return(ipadb_ldap_attr_to_str, invalid[i]);

        assert_int_equal(
            ipadb_resolve_workload_identity(test->context, test->wi_princ,
                                            KRB5_KDB_FLAG_CLIENT, &out),
            KRB5_KDB_NOENTRY);
        assert_null(out);
    }
}

static void test_wi_ineligible_owner(void **state)
{
    struct wi_test_state *test = *state;
    const krb5_error_code errors[] = {
        KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN, KRB5KDC_ERR_CLIENT_REVOKED,
        KRB5KDC_ERR_NAME_EXP, KRB5_KDB_NOENTRY,
    };

    for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
        krb5_db_entry *out = NULL;

        mock_wi_owner(&test->user, "alice@EXAMPLE.COM",
                      KRB5_KDB_FLAG_CLIENT, true);
        test->ied.ipa_user = i != 0;
        test->user.attributes = i == 1 ? KRB5_KDB_DISALLOW_ALL_TIX : 0;
        test->user.expiration = i == 2 ? 1 : 0;
        if (i == 3) {
            test->ied.entry_dn = "uid=bob,cn=users,cn=accounts,dc=example,dc=com";
        }

        assert_int_equal(
            ipadb_resolve_workload_identity(test->context, test->wi_princ,
                                            KRB5_KDB_FLAG_CLIENT, &out),
            errors[i]);
        assert_null(out);
        assert_ptr_equal(g_last_freed_entry, &test->user);
    }
}

static void test_wi_realm_discovery(void **state)
{
    struct wi_test_state *test = *state;
    X509 *cert = X509_new();
    krb5_db_entry *out = NULL;
    struct ipadb_e_data *ied = NULL;

    assert_non_null(cert);
    assert_int_equal(set_cert_name(cert, false, WI_TEST_NAME), 1);

    will_return(ipadb_get_principal, NULL);
    will_return(ipadb_get_principal, KRB5_KDB_NOENTRY);
    will_return(ipadb_get_context, &g_fake_ctx);
    will_return(ipadb_get_context, &g_fake_ctx);

    assert_int_equal(
        s4u_lookup_cert_user(
            test->context, cert, test->wi_princ,
            KRB5_KDB_FLAG_CLIENT | KRB5_KDB_FLAG_REFERRAL_OK, &out, &ied),
        KRB5KDC_ERR_PREAUTH_REQUIRED);
    assert_null(out);
    assert_null(ied);

    X509_free(cert);
}

static void test_wi_hint_mismatch(void **state)
{
    struct wi_test_state *test = *state;
    X509 *cert = X509_new();
    krb5_db_entry *out = NULL;
    struct ipadb_e_data *ied = NULL;
    krb5_principal other_wi_princ = NULL;

    assert_non_null(cert);
    assert_int_equal(set_cert_name(cert, false, WI_TEST_NAME), 1);
    assert_int_equal(
        krb5_parse_name(test->context,
                        "BOT-123456-abcdef0123456789@EXAMPLE.COM",
                        &other_wi_princ), 0);

    krb5_principal hints[] = { test->user.princ, other_wi_princ };

    for (size_t i = 0; i < sizeof(hints) / sizeof(hints[0]); i++) {
        assert_int_equal(
            s4u_lookup_cert_user(test->context, cert, hints[i],
                                 KRB5_KDB_FLAG_CLIENT, &out, &ied),
            KRB5KDC_ERR_CLIENT_NAME_MISMATCH);
        assert_null(out);
    }

    krb5_free_principal(test->context, other_wi_princ);
    X509_free(cert);
}

static void test_wi_stored_alias_precedence(void **state)
{
    struct wi_test_state *test = *state;
    X509 *cert = X509_new();
    krb5_db_entry *out = NULL;
    struct ipadb_e_data *ied = NULL;

    assert_non_null(cert);
    assert_int_equal(set_cert_name(cert, false, WI_TEST_NAME), 1);

    will_return(ipadb_get_principal, &test->user);

    assert_int_equal(
        s4u_lookup_cert_user(test->context, cert, test->wi_princ,
                             KRB5_KDB_FLAG_CLIENT, &out, &ied), 0);
    assert_ptr_equal(out, &test->user);
    assert_ptr_equal(ied, &test->ied);
    assert_false(krb5_principal_compare(test->context, out->princ,
                                        test->wi_princ));

    X509_free(cert);
}

static void test_wi_stored_directory_error(void **state)
{
    struct wi_test_state *test = *state;
    X509 *cert = X509_new();
    krb5_db_entry *out = NULL;
    struct ipadb_e_data *ied = NULL;

    assert_non_null(cert);
    assert_int_equal(set_cert_name(cert, false, WI_TEST_NAME), 1);

    will_return(ipadb_get_principal, NULL);
    will_return(ipadb_get_principal, KRB5_KDB_SERVER_INTERNAL_ERR);

    assert_int_equal(
        s4u_lookup_cert_user(test->context, cert, test->wi_princ,
                             KRB5_KDB_FLAG_CLIENT, &out, &ied),
        KRB5_KDB_SERVER_INTERNAL_ERR);
    assert_null(out);

    X509_free(cert);
}

static void test_wi_ordinary_prefix(void **state)
{
    struct wi_test_state *test = *state;
    X509 *cert = X509_new();
    krb5_principal hint = NULL;
    krb5_db_entry *out = NULL;
    struct ipadb_e_data *ied = NULL;

    assert_non_null(cert);
    assert_int_equal(set_cert_name(cert, false, "BOT-operator"), 1);
    assert_int_equal(krb5_parse_name(test->context, "BOT-operator@EXAMPLE.COM",
                                     &hint), 0);

    will_return(ipadb_get_principal, &test->user);

    assert_int_equal(s4u_lookup_cert_user(test->context, cert, hint,
                                          KRB5_KDB_FLAG_CLIENT,
                                          &out, &ied), 0);
    assert_ptr_equal(out, &test->user);

    krb5_free_principal(test->context, hint);
    X509_free(cert);
}

static void test_wi_foreign_referral(void **state)
{
    struct wi_test_state *test = *state;
    X509 *cert = X509_new();
    krb5_db_entry *out = NULL;
    struct ipadb_e_data *ied = NULL;
    krb5_data component = {
        .data = WI_TEST_NAME, .length = sizeof(WI_TEST_NAME) - 1,
    };

    assert_non_null(cert);
    add_pkinit_san(cert, "FOREIGN.COM", &component, 1);
    krb5_free_principal(test->context, test->user.princ);
    assert_int_equal(
        krb5_parse_name(test->context, WI_TEST_NAME "@FOREIGN.COM",
                        &test->user.princ), 0);
    test->user.e_data = NULL; /* Ordinary thin referral, not virtual mapping. */

    will_return(ipadb_get_principal, &test->user);

    assert_int_equal(
        s4u_lookup_cert_user(
            test->context, cert, test->wi_princ,
            KRB5_KDB_FLAG_CLIENT | KRB5_KDB_FLAG_REFERRAL_OK, &out, &ied),
        0);
    assert_ptr_equal(out, &test->user);
    assert_null(ied);

    X509_free(cert);
}

static void test_wi_missing_original_no_dtv(void **state)
{
    struct wi_test_state *test = *state;
    X509 *cert = X509_new();
    krb5_db_entry *out = NULL;
    struct ipadb_e_data *ied = NULL;

    assert_non_null(cert);
    assert_int_equal(set_cert_name(cert, false, WI_TEST_NAME), 1);

    will_return(ipadb_get_principal, NULL);
    will_return(ipadb_get_principal, KRB5_KDB_NOENTRY);
    will_return(ipadb_get_context, &g_fake_ctx);
    mock_wi_owner_search(0);

    assert_int_equal(
        s4u_lookup_cert_user(test->context, cert, test->wi_princ,
                             KRB5_KDB_FLAG_CLIENT, &out, &ied),
        KRB5_KDB_NOENTRY);
    assert_null(out);

    X509_free(cert);
}

const struct CMUnitTest *
s4u_x509_wi_tests(size_t *count)
{
    static const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_workload_identity_mcp),
        cmocka_unit_test(test_workload_identity_http),
        cmocka_unit_test(test_workload_identity_httpd),
        cmocka_unit_test(test_workload_identity_fips),
        cmocka_unit_test(test_workload_identity_invalid_context),
        cmocka_unit_test(test_workload_context_vector),
        cmocka_unit_test(test_workload_metadata),
        cmocka_unit_test(test_workload_context_codec),
        cmocka_unit_test(test_workload_context_parse),
        cmocka_unit_test(test_workload_context_parse_empty_metadata),
        cmocka_unit_test(test_workload_context_parse_invalid),
        cmocka_unit_test(test_workload_context_free),
        cmocka_unit_test(test_workload_plaintext_validation),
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
        cmocka_unit_test_setup_teardown(test_wi_owner_resolution,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_s4u2proxy_resolution,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_policy_user,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_policy_lifetime,
                                        wi_test_setup, wi_test_teardown),
#ifdef TEST_IPA_KDCPOLICY
        cmocka_unit_test_setup_teardown(test_wi_tgs_limits,
                                        wi_policy_setup, wi_policy_teardown),
        cmocka_unit_test_setup_teardown(test_wi_tgs_policy_errors,
                                        wi_policy_setup, wi_policy_teardown),
        cmocka_unit_test_setup_teardown(test_wi_tgs_policy_non_workload,
                                        wi_policy_setup, wi_policy_teardown),
#endif
        cmocka_unit_test_setup_teardown(test_wi_policy_stored_precedence,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_policy_directory_error,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_policy_non_workload,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_owner_principal_fallback,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_invalid_names,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_missing_or_ambiguous_owner,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_lookup_failure,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_invalid_owner_principal,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_ineligible_owner,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_realm_discovery,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_hint_mismatch,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_stored_alias_precedence,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_stored_directory_error,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_ordinary_prefix,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_foreign_referral,
                                        wi_test_setup, wi_test_teardown),
        cmocka_unit_test_setup_teardown(test_wi_missing_original_no_dtv,
                                        wi_test_setup, wi_test_teardown),
    };

    *count = sizeof(tests) / sizeof(tests[0]);
    return tests;
}

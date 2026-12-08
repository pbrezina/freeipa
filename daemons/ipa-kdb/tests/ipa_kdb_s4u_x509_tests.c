/*
    Authors:
        Alexander Bokovoy <abokovoy@redhat.com>

    Copyright (C) 2026 Red Hat

    Unit tests for ipa_kdb_s4u_x509.c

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

/* ------------------------------------------------------------------ *
 * Tests for d2i_KERBEROS_SERVICE_ISSUER_BINDING()                       *
 * ------------------------------------------------------------------ */

static void test_parse_issuer_binding_valid(void **state)
{
    /* Generate an Ed25519 key so we have a real SPKI */
    unsigned char seed[32];
    memset(seed, 0xAB, sizeof(seed));
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL,
                                                   seed, 32);
    assert_non_null(pkey);

    unsigned char *spki_der = NULL;
    int spki_len = i2d_PUBKEY(pkey, &spki_der);
    assert_true(spki_len > 0);
    EVP_PKEY_free(pkey);

    unsigned char binding[32];
    memset(binding, 0, sizeof(binding));

    unsigned char ext_der[4096];
    size_t ext_len = build_issuer_binding_der(ext_der,
                         0,     /* version */
                         "ssh", /* serviceType */
                         "host/testhost.example.com@EXAMPLE.COM",
                         18,    /* enctype: AES256-CTS-HMAC-SHA1-96 */
                         1,     /* kvno */
                         spki_der, (size_t)spki_len,
                         binding, sizeof(binding));
    OPENSSL_free(spki_der);
    assert_true(ext_len > 0);

    const unsigned char *p = ext_der;
    KERBEROS_SERVICE_ISSUER_BINDING *ib =
        d2i_KERBEROS_SERVICE_ISSUER_BINDING(NULL, &p, (long)ext_len);
    assert_non_null(ib);

    assert_int_equal(ASN1_INTEGER_get(ib->version), 0);
    assert_string_equal(
        (const char *)ASN1_STRING_get0_data(ib->service_type), "ssh");
    assert_string_equal(
        (const char *)ASN1_STRING_get0_data(ib->principal),
        "host/testhost.example.com@EXAMPLE.COM");
    assert_int_equal(ASN1_INTEGER_get(ib->enctype), 18);
    assert_int_equal(ASN1_INTEGER_get(ib->kvno), 1);
    assert_int_equal(OBJ_obj2nid(ib->sig_alg->algorithm), NID_ED25519);
    assert_non_null(X509_PUBKEY_get0(ib->service_key));
    assert_non_null(ib->binding);
    assert_int_equal(ASN1_STRING_length(ib->binding), 32);
    assert_memory_equal(ASN1_STRING_get0_data(ib->binding), binding, 32);

    KERBEROS_SERVICE_ISSUER_BINDING_free(ib);
}

static void test_parse_issuer_binding_bad_version(void **state)
{
    unsigned char seed[32];
    memset(seed, 0xCD, sizeof(seed));
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL,
                                                   seed, 32);
    assert_non_null(pkey);
    unsigned char *spki_der = NULL;
    int spki_len = i2d_PUBKEY(pkey, &spki_der);
    assert_true(spki_len > 0);
    EVP_PKEY_free(pkey);

    unsigned char binding[32] = { 0 };
    unsigned char ext_der[4096];
    size_t ext_len = build_issuer_binding_der(ext_der,
                         99,    /* bad version */
                         "ssh", /* serviceType */
                         "host/h@REALM",
                         18, 1,
                         spki_der, (size_t)spki_len,
                         binding, sizeof(binding));
    OPENSSL_free(spki_der);

    /*
     * d2i_KERBEROS_SERVICE_ISSUER_BINDING parses successfully — version is
     * just an INTEGER field.  The caller (ipadb_get_s4u_x509_principal) is
     * responsible for rejecting non-zero versions.
     */
    const unsigned char *p = ext_der;
    KERBEROS_SERVICE_ISSUER_BINDING *ib =
        d2i_KERBEROS_SERVICE_ISSUER_BINDING(NULL, &p, (long)ext_len);
    assert_non_null(ib);
    assert_int_not_equal(ASN1_INTEGER_get(ib->version), 0);
    KERBEROS_SERVICE_ISSUER_BINDING_free(ib);
}

static void test_parse_issuer_binding_truncated(void **state)
{
    /* Feed a SEQUENCE tag with a declared length longer than the buffer. */
    unsigned char ext_der[] = { 0x30, 0x40, 0x02, 0x01, 0x00 };
    const unsigned char *p = ext_der;
    KERBEROS_SERVICE_ISSUER_BINDING *ib =
        d2i_KERBEROS_SERVICE_ISSUER_BINDING(NULL, &p, (long)sizeof(ext_der));
    assert_null(ib);
}

/* ------------------------------------------------------------------ *
 * Tests for hkdf_sha256()                                             *
 * ------------------------------------------------------------------ */

static void test_hkdf_sha256_deterministic(void **state)
{
    unsigned char ikm[32];
    unsigned char out1[32], out2[32];
    const char *salt = "test-salt";
    const unsigned char info[] = "test-info";

    memset(ikm, 0x5A, sizeof(ikm));

    krb5_error_code ret;
    ret = hkdf_sha256(ikm, sizeof(ikm),
                      salt, strlen(salt),
                      info, sizeof(info) - 1,
                      out1, sizeof(out1));
    assert_int_equal(ret, 0);

    ret = hkdf_sha256(ikm, sizeof(ikm),
                      salt, strlen(salt),
                      info, sizeof(info) - 1,
                      out2, sizeof(out2));
    assert_int_equal(ret, 0);

    assert_memory_equal(out1, out2, sizeof(out1));
    assert_memory_not_equal(out1, ikm, sizeof(out1));
}

static void test_hkdf_sha256_different_info(void **state)
{
    unsigned char ikm[32];
    unsigned char out1[32], out2[32];
    const char *salt = "test-salt";

    memset(ikm, 0x3C, sizeof(ikm));

    krb5_error_code ret;
    ret = hkdf_sha256(ikm, sizeof(ikm), salt, strlen(salt),
                      (const unsigned char *)"infoA", 5, out1, sizeof(out1));
    assert_int_equal(ret, 0);

    ret = hkdf_sha256(ikm, sizeof(ikm), salt, strlen(salt),
                      (const unsigned char *)"infoB", 5, out2, sizeof(out2));
    assert_int_equal(ret, 0);

    assert_memory_not_equal(out1, out2, sizeof(out1));
}

/* ------------------------------------------------------------------ *
 * Tests for derive_attestation_key()                                  *
 * ------------------------------------------------------------------ */

static void test_derive_attestation_key_ed25519(void **state)
{
    unsigned char ikm[32];
    memset(ikm, 0xDE, sizeof(ikm));

    EVP_PKEY *pkey = NULL;
    krb5_error_code ret = derive_attestation_key(
        ikm, sizeof(ikm),
        "ssh-attestation-v1",
        "testhost.example.com", "EXAMPLE.COM",
        1,  /* kvno */
        0,  /* non-FIPS: Ed25519 */
        &pkey);

    assert_int_equal(ret, 0);
    assert_non_null(pkey);
    assert_int_equal(EVP_PKEY_base_id(pkey), EVP_PKEY_ED25519);

    /* Same inputs produce the same key (deterministic) */
    EVP_PKEY *pkey2 = NULL;
    ret = derive_attestation_key(
        ikm, sizeof(ikm),
        "ssh-attestation-v1",
        "testhost.example.com", "EXAMPLE.COM",
        1, 0, &pkey2);
    assert_int_equal(ret, 0);
    assert_non_null(pkey2);
    assert_int_equal(EVP_PKEY_eq(pkey, pkey2), 1);

    /* Different kvno → different key */
    EVP_PKEY *pkey3 = NULL;
    ret = derive_attestation_key(
        ikm, sizeof(ikm),
        "ssh-attestation-v1",
        "testhost.example.com", "EXAMPLE.COM",
        2, 0, &pkey3);
    assert_int_equal(ret, 0);
    assert_non_null(pkey3);
    assert_int_not_equal(EVP_PKEY_eq(pkey, pkey3), 1);

    EVP_PKEY_free(pkey);
    EVP_PKEY_free(pkey2);
    EVP_PKEY_free(pkey3);
}

static void test_derive_attestation_key_p256(void **state)
{
    unsigned char ikm[32];
    memset(ikm, 0xDE, sizeof(ikm));

    EVP_PKEY *pkey = NULL;
    krb5_error_code ret = derive_attestation_key(
        ikm, sizeof(ikm),
        "ssh-attestation-v1",
        "testhost.example.com", "EXAMPLE.COM",
        1,  /* kvno */
        1,  /* FIPS: P-256 */
        &pkey);

    assert_int_equal(ret, 0);
    assert_non_null(pkey);
    assert_int_equal(EVP_PKEY_base_id(pkey), EVP_PKEY_EC);

    /* Same inputs produce the same key (deterministic) */
    EVP_PKEY *pkey2 = NULL;
    ret = derive_attestation_key(
        ikm, sizeof(ikm),
        "ssh-attestation-v1",
        "testhost.example.com", "EXAMPLE.COM",
        1, 1, &pkey2);
    assert_int_equal(ret, 0);
    assert_non_null(pkey2);
    assert_int_equal(EVP_PKEY_eq(pkey, pkey2), 1);

    /* Different kvno → different key */
    EVP_PKEY *pkey3 = NULL;
    ret = derive_attestation_key(
        ikm, sizeof(ikm),
        "ssh-attestation-v1",
        "testhost.example.com", "EXAMPLE.COM",
        2, 1, &pkey3);
    assert_int_equal(ret, 0);
    assert_non_null(pkey3);
    assert_int_not_equal(EVP_PKEY_eq(pkey, pkey3), 1);

    /* P-256 and Ed25519 keys derived from the same IKM must differ */
    EVP_PKEY *pkey_ed = NULL;
    ret = derive_attestation_key(
        ikm, sizeof(ikm),
        "ssh-attestation-v1",
        "testhost.example.com", "EXAMPLE.COM",
        1, 0, &pkey_ed);
    assert_int_equal(ret, 0);
    assert_non_null(pkey_ed);
    assert_int_not_equal(EVP_PKEY_eq(pkey, pkey_ed), 1);

    EVP_PKEY_free(pkey);
    EVP_PKEY_free(pkey2);
    EVP_PKEY_free(pkey3);
    EVP_PKEY_free(pkey_ed);
}

static void test_derive_encryption_key(void **state)
{
    static const char principal[] = "mcp/mcp.example.com@EXAMPLE.COM";
    static const struct {
        krb5_enctype enctype;
        size_t key_len;
        const char *expected;
    } vectors[] = {
        { 17, 16, "ab638cc5bb883d878e704a6b45863ede5"
                  "f176ba9e6e844b69cb65c47bafb78a9" },
        { 18, 32, "7d3fdb4981adf99ecd6467231f301afb7"
                  "d5753c70a7e12f0109f6c8a7898a1d3" },
        { 19, 16, "8e995cb7368f8b618d6ae1666480a463e"
                  "ba23cf9a792cb96daba330f2a9f16e5" },
        { 20, 32, "769e9e0e536d8024f06972cdc099cff57"
                  "939016b8e2c3f2677865a74737d814b" },
    };
    unsigned char ikm[32], key[WORKLOAD_ENCRYPTION_KEY_LEN];
    unsigned char other[WORKLOAD_ENCRYPTION_KEY_LEN];

    (void)state;
    memset(ikm, 'K', sizeof(ikm));
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        long expected_len;
        unsigned char *expected =
            OPENSSL_hexstr2buf(vectors[i].expected, &expected_len);

        assert_non_null(expected);
        assert_int_equal(expected_len, sizeof(key));
        assert_int_equal(derive_encryption_key(
            ikm, vectors[i].key_len, principal, vectors[i].enctype, 1, key), 0);
        assert_memory_equal(key, expected, sizeof(key));
        assert_int_equal(derive_encryption_key(
            ikm, vectors[i].key_len, principal, vectors[i].enctype, 1, other), 0);
        assert_memory_equal(key, other, sizeof(key));
        OPENSSL_free(expected);
    }
    assert_int_equal(derive_encryption_key(
        ikm, sizeof(ikm), principal, 18, 1, key), 0);
    assert_int_equal(derive_encryption_key(
        ikm, sizeof(ikm), principal, 18, 2, other), 0);
    assert_memory_not_equal(key, other, sizeof(key));
    assert_int_equal(derive_encryption_key(
        ikm, sizeof(ikm), "HTTP/mcp.example.com@EXAMPLE.COM", 18, 1, other), 0);
    assert_memory_not_equal(key, other, sizeof(key));
    ikm[0] ^= 1;
    assert_int_equal(derive_encryption_key(
        ikm, sizeof(ikm), principal, 18, 1, other), 0);
    assert_memory_not_equal(key, other, sizeof(key));

    assert_int_equal(derive_encryption_key(
        ikm, 16, principal, 18, 1, other), EINVAL);
    assert_int_equal(derive_encryption_key(
        ikm, 32, principal, 19, 1, other), EINVAL);
    assert_int_equal(derive_encryption_key(
        ikm, 32, principal, 23, 1, other), EINVAL);
    assert_int_equal(derive_encryption_key(
        ikm, 32, "", 18, 1, other), EINVAL);
    assert_int_equal(derive_encryption_key(
        ikm, 32, principal, 18, 0, other), EINVAL);
    const unsigned char zero[WORKLOAD_ENCRYPTION_KEY_LEN] = { 0 };
    assert_memory_equal(other, zero, sizeof(other));
}

static void test_pkinit_san_principal(void **state)
{
    const char *realm = "TRUSTED.TEST";
    krb5_data components[] = {
        { .data = "alice/ops@TRUSTED.TEST",
          .length = sizeof("alice/ops@TRUSTED.TEST") - 1 },
        { .data = "with\\slash", .length = sizeof("with\\slash") - 1 },
    };
    krb5_context kctx = NULL;
    krb5_principal actual = NULL, expected = NULL;
    X509 *cert = X509_new();

    assert_non_null(cert);
    assert_int_equal(krb5_init_context(&kctx), 0);
    add_pkinit_san(cert, realm, components, 2);
    assert_int_equal(krb5_build_principal(kctx, &expected, strlen(realm), realm,
                                          components[0].data, components[1].data,
                                          (char *)NULL), 0);
    assert_int_equal(cert_get_pkinit_san_principal(kctx, cert, &actual), 0);
    assert_true(krb5_principal_compare(kctx, actual, expected));

    krb5_free_principal(kctx, expected);
    krb5_free_principal(kctx, actual);
    krb5_free_context(kctx);
    X509_free(cert);
}

static void test_invalid_pkinit_san_no_subject_fallback(void **state)
{
    const char *realm = "EXAMPLE.TEST";
    krb5_data component = {
        .data = "alice\0suffix", .length = sizeof("alice\0suffix") - 1,
    };
    krb5_context kctx = NULL;
    krb5_principal hint = NULL;
    krb5_db_entry *entry = NULL;
    struct ipadb_e_data *ied = NULL;
    X509 *cert = X509_new();

    assert_non_null(cert);
    assert_int_equal(krb5_init_context(&kctx), 0);
    assert_int_equal(krb5_parse_name(kctx, "alice@EXAMPLE.TEST", &hint), 0);
    assert_int_equal(set_cert_name(cert, false, "alice"), 1);
    add_pkinit_san(cert, realm, &component, 1);
    assert_int_equal(s4u_lookup_cert_user(kctx, cert, hint, KRB5_KDB_FLAG_CLIENT,
                                          &entry, &ied),
                     KRB5KDC_ERR_PREAUTH_FAILED);
    assert_null(entry);

    krb5_free_principal(kctx, hint);
    krb5_free_context(kctx);
    X509_free(cert);
}

/* Smoke-test: create a fresh P-256 key (as the SSH server would), sign a
 * minimal X.509 certificate with it, then verify the signature. */
static void test_p256_sign_verify(void **state)
{
    (void)state;

    /* Create a fresh ECDSA P-256 signing key (simulating the SSH server key) */
    EVP_PKEY *sign_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    assert_non_null(sign_key);

    /* Build a minimal X.509 certificate */
    X509 *cert = X509_new();
    assert_non_null(cert);
    X509_set_version(cert, X509_VERSION_3);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
    assert_int_equal(set_cert_name(cert, false, "test"), 1);
    assert_int_equal(set_cert_name(cert, true, "test"), 1);

    /* Set an ephemeral P-256 subject public key (distinct from signing key) */
    EVP_PKEY *subject_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    assert_non_null(subject_key);
    assert_int_equal(X509_set_pubkey(cert, subject_key), 1);
    EVP_PKEY_free(subject_key);

    /* Sign with the SSH P-256 key */
    assert_true(X509_sign(cert, sign_key, EVP_sha256()) > 0);

    /* Verify with the same P-256 key */
    assert_int_equal(X509_verify(cert, sign_key), 1);

    X509_free(cert);
    EVP_PKEY_free(sign_key);
}

/* ------------------------------------------------------------------ *
 * Tests for verify_binding_signature()                                *
 * ------------------------------------------------------------------ */

static void test_verify_binding_signature_valid(void **state)
{
    unsigned char ikm[32];
    memset(ikm, 0xBE, sizeof(ikm));

    const char *hostname = "myhost.example.com";
    const char *realm    = "EXAMPLE.COM";
    const char *princ    = "host/myhost.example.com@EXAMPLE.COM";
    const char *label    = "ssh-attestation-binding-v1";
    uint32_t kvno = 2;

    EVP_PKEY *pkey = NULL;
    krb5_error_code ret = derive_attestation_key(
        ikm, sizeof(ikm), "ssh-attestation-v1", hostname, realm, kvno, 0, &pkey);
    assert_int_equal(ret, 0);

    /* Wrap the public key as X509_PUBKEY (what the binding extension carries) */
    X509_PUBKEY *xpk = NULL;
    assert_int_equal(X509_PUBKEY_set(&xpk, pkey), 1);

    ASN1_OCTET_STRING *binding = sign_binding(pkey, xpk, label, princ, kvno);
    assert_non_null(binding);

    ret = verify_binding_signature(pkey, xpk, princ, kvno, label, binding);
    assert_int_equal(ret, 0);

    ASN1_OCTET_STRING_free(binding);
    X509_PUBKEY_free(xpk);
    EVP_PKEY_free(pkey);
}

static void test_verify_binding_signature_bad_sig(void **state)
{
    unsigned char ikm[32];
    memset(ikm, 0xCA, sizeof(ikm));

    const char *label = "ssh-attestation-binding-v1";

    EVP_PKEY *pkey = NULL;
    krb5_error_code ret = derive_attestation_key(
        ikm, sizeof(ikm), "ssh-attestation-v1",
        "host.example.com", "EXAMPLE.COM", 1, 0, &pkey);
    assert_int_equal(ret, 0);

    X509_PUBKEY *xpk = NULL;
    assert_int_equal(X509_PUBKEY_set(&xpk, pkey), 1);

    ASN1_OCTET_STRING *binding = sign_binding(
        pkey, xpk, label, "host/host.example.com@EXAMPLE.COM", 1);
    assert_non_null(binding);

    /* Corrupt one byte of the signature */
    int sig_len = ASN1_STRING_length(binding);
    assert_true(sig_len > 0);
    unsigned char *sig = OPENSSL_memdup(ASN1_STRING_get0_data(binding),
                                       (size_t)sig_len);
    assert_non_null(sig);
    sig[0] ^= 0xFF;
    assert_int_equal(ASN1_OCTET_STRING_set(binding, sig, sig_len), 1);
    OPENSSL_free(sig);

    ret = verify_binding_signature(pkey, xpk,
                                   "host/host.example.com@EXAMPLE.COM",
                                   1, label, binding);
    assert_int_not_equal(ret, 0);

    ASN1_OCTET_STRING_free(binding);
    X509_PUBKEY_free(xpk);
    EVP_PKEY_free(pkey);
}

static void test_verify_binding_signature_wrong_kvno(void **state)
{
    unsigned char ikm[32];
    memset(ikm, 0xEF, sizeof(ikm));

    const char *label = "ssh-attestation-binding-v1";

    EVP_PKEY *pkey = NULL;
    krb5_error_code ret = derive_attestation_key(
        ikm, sizeof(ikm), "ssh-attestation-v1",
        "host.example.com", "EXAMPLE.COM", 1, 0, &pkey);
    assert_int_equal(ret, 0);

    X509_PUBKEY *xpk = NULL;
    assert_int_equal(X509_PUBKEY_set(&xpk, pkey), 1);

    const char *princ = "host/host.example.com@EXAMPLE.COM";

    /* Sign with kvno=1 */
    ASN1_OCTET_STRING *binding = sign_binding(pkey, xpk, label, princ, 1);
    assert_non_null(binding);

    /* Verify with kvno=2 — digest mismatch */
    ret = verify_binding_signature(pkey, xpk, princ, 2, label, binding);
    assert_int_not_equal(ret, 0);

    ASN1_OCTET_STRING_free(binding);
    X509_PUBKEY_free(xpk);
    EVP_PKEY_free(pkey);
}

/* ------------------------------------------------------------------ *
 * Tests for ipadb_get_s4u_x509_principal()                              *
 * ------------------------------------------------------------------ */

static void test_get_s4u_x509_principal_as_req_path(void **state)
{
    /*
     * CLIENT_REFERRALS_FLAGS (KRB5_KDB_FLAG_REFERRAL_OK) marks the AS-REQ
     * KANAME realm-identification exchange ([MS-SFU] §3.1.5.1.1.1).
     * The function must NOT return KRB5_PLUGIN_NO_HANDLE for this case —
     * it must proceed into normal processing.  With a NULL krb5_context the
     * first thing it does after the flag check is call ipadb_get_context(),
     * so we expect KRB5_KDB_DBNOTINITED, not KRB5_PLUGIN_NO_HANDLE.
     */
    will_return(ipadb_get_context, NULL);

    unsigned char dummy_cert[] = { 0x30, 0x00 };
    krb5_data cert = { 0, sizeof(dummy_cert), (char *)dummy_cert };
    krb5_db_entry *entry = NULL;

    krb5_error_code ret =
        ipadb_get_s4u_x509_principal(NULL,
                                     &cert,
                                     NULL,
                                     CLIENT_REFERRALS_FLAGS,
                                     &entry);
    assert_int_equal(ret, KRB5_KDB_DBNOTINITED);
    assert_null(entry);
}

static void test_get_s4u_x509_principal_null_context(void **state)
{
    /*
     * When ipadb_get_context() returns NULL the function must fail
     * with KRB5_KDB_DBNOTINITED.
     */
    will_return(ipadb_get_context, NULL);

    unsigned char dummy_cert[] = { 0x30, 0x00 };
    krb5_data cert = { 0, sizeof(dummy_cert), (char *)dummy_cert };
    krb5_db_entry *entry = NULL;

    krb5_error_code ret =
        ipadb_get_s4u_x509_principal(NULL,
                                     &cert,
                                     NULL,
                                     0,
                                     &entry);
    assert_int_equal(ret, KRB5_KDB_DBNOTINITED);
    assert_null(entry);
}

static void test_get_s4u_x509_principal_bad_cert_der(void **state)
{
    /*
     * A cert buffer that is not valid DER must fail with PREAUTH_FAILED
     * before any LDAP or KDB calls are made.
     */
    will_return(ipadb_get_context, &g_fake_ctx);

    unsigned char garbage[] = { 0xDE, 0xAD, 0xBE, 0xEF };
    krb5_data cert = { 0, sizeof(garbage), (char *)garbage };
    krb5_db_entry *entry = NULL;

    krb5_error_code ret =
        ipadb_get_s4u_x509_principal(NULL,
                                     &cert,
                                     NULL,
                                     0,
                                     &entry);
    assert_int_equal(ret, KRB5KDC_ERR_PREAUTH_FAILED);
    assert_null(entry);
}

static void test_cert_is_current(void **state)
{
    (void)state;
    const time_t start = 1700000000;
    const time_t end = start + 60;
    X509 *cert = X509_new();
    assert_non_null(cert);

    assert_non_null(ASN1_TIME_set(X509_getm_notBefore(cert), start));
    assert_non_null(ASN1_TIME_set(X509_getm_notAfter(cert), end));
    assert_false(cert_is_current(cert, start - 1));
    assert_true(cert_is_current(cert, start));
    assert_true(cert_is_current(cert, end - 1));
    assert_false(cert_is_current(cert, end));

    /* ASN.1 permits offsets, but RFC 5280 requires UTC with a Z suffix. */
    assert_int_equal(ASN1_STRING_set(X509_getm_notAfter(cert),
                                     "231114221420+0000", -1), 1);
    assert_false(cert_is_current(cert, start));
    X509_free(cert);
}

static void test_get_s4u_x509_principal_missing_extension(void **state)
{
    /*
     * A valid self-signed X.509 cert without the sshKerberosIssuerBinding
     * extension must fail with PREAUTH_FAILED.
     */
    will_return(ipadb_get_context, &g_fake_ctx);

    unsigned char seed[32];
    memset(seed, 0x11, sizeof(seed));
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL,
                                                   seed, 32);
    assert_non_null(pkey);

    X509 *cert = X509_new();
    assert_non_null(cert);
    X509_set_version(cert, X509_VERSION_3);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600);

    assert_int_equal(set_cert_name(cert, false, "testhost"), 1);
    assert_int_equal(set_cert_name(cert, true, "testhost"), 1);
    X509_set_pubkey(cert, pkey);
    X509_sign(cert, pkey, NULL);  /* Ed25519 ignores the md arg */

    unsigned char *cert_der = NULL;
    int cert_len = i2d_X509(cert, &cert_der);
    assert_true(cert_len > 0);
    X509_free(cert);
    EVP_PKEY_free(pkey);

    krb5_data cert_data = { 0, (unsigned int)cert_len, (char *)cert_der };
    krb5_db_entry *entry = NULL;

    krb5_error_code ret =
        ipadb_get_s4u_x509_principal(NULL,
                                     &cert_data,
                                     NULL,
                                     0,
                                     &entry);
    OPENSSL_free(cert_der);

    assert_int_equal(ret, KRB5KDC_ERR_PREAUTH_FAILED);
    assert_null(entry);
}

/* ------------------------------------------------------------------ *
 * main                                                               *
 * ------------------------------------------------------------------ */

int main(void)
{
    const struct CMUnitTest generic_tests[] = {
        /* d2i_KERBEROS_SERVICE_ISSUER_BINDING */
        cmocka_unit_test(test_parse_issuer_binding_valid),
        cmocka_unit_test(test_parse_issuer_binding_bad_version),
        cmocka_unit_test(test_parse_issuer_binding_truncated),
        /* hkdf_sha256 */
        cmocka_unit_test(test_hkdf_sha256_deterministic),
        cmocka_unit_test(test_hkdf_sha256_different_info),
        /* derive_attestation_key */
        cmocka_unit_test(test_derive_attestation_key_ed25519),
        cmocka_unit_test(test_derive_attestation_key_p256),
        cmocka_unit_test(test_derive_encryption_key),
        cmocka_unit_test(test_p256_sign_verify),
        cmocka_unit_test(test_pkinit_san_principal),
        cmocka_unit_test(test_invalid_pkinit_san_no_subject_fallback),
        /* verify_binding_signature */
        cmocka_unit_test(test_verify_binding_signature_valid),
        cmocka_unit_test(test_verify_binding_signature_bad_sig),
        cmocka_unit_test(test_verify_binding_signature_wrong_kvno),
        cmocka_unit_test(test_cert_is_current),
        /* ipadb_get_s4u_x509_principal */
        cmocka_unit_test(test_get_s4u_x509_principal_as_req_path),
        cmocka_unit_test(test_get_s4u_x509_principal_null_context),
        cmocka_unit_test(test_get_s4u_x509_principal_bad_cert_der),
        cmocka_unit_test(test_get_s4u_x509_principal_missing_extension),
    };
    const size_t generic_count =
        sizeof(generic_tests) / sizeof(generic_tests[0]);
    size_t ssh_count, wi_count;
    const struct CMUnitTest *ssh_tests = s4u_x509_ssh_tests(&ssh_count);
    const struct CMUnitTest *wi_tests = s4u_x509_wi_tests(&wi_count);
    size_t count = generic_count + ssh_count + wi_count;
    struct CMUnitTest *tests = calloc(count, sizeof(*tests));
    int ret;

    if (!tests) {
        fputs("Cannot allocate S4U X.509 test descriptors\n", stderr);
        return EXIT_FAILURE;
    }

    memcpy(tests, generic_tests, sizeof(generic_tests));
    memcpy(tests + generic_count, ssh_tests, ssh_count * sizeof(*tests));
    memcpy(tests + generic_count + ssh_count, wi_tests,
           wi_count * sizeof(*tests));

    ret = _cmocka_run_group_tests("tests", tests, count, NULL, NULL);

    free(tests);

    return ret;
}

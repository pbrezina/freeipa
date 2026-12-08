/*
    Authors:
        Pavel Březina <pbrezina@redhat.com>

    Copyright (C) 2026 Red Hat

    Shared mocks and utilities for S4U X.509 unit tests.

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
#include <arpa/inet.h>
#include <openssl/sha.h>
#include <openssl/x509v3.h>
#include <openssl/rand.h>

/* ------------------------------------------------------------------ *
 * Stubs for external IPA-KDB functions used by ipa_kdb_s4u_x509.c      *
 * ------------------------------------------------------------------ */

/* Fake context used across tests */
struct ipadb_context g_fake_ctx = {
    .magic = IPA_CONTEXT_MAGIC,
    .realm = "EXAMPLE.COM",
    .base = "dc=example,dc=com",
};

const char *g_expected_principal;
unsigned int g_expected_flags;
unsigned int g_expected_workload_flags;
krb5_db_entry *g_last_freed_entry;

int krb5_klog_syslog(int l, const char *format, ...)
{
    va_list ap;
    char *s = NULL;
    int ret;

    va_start(ap, format);
    ret = vasprintf(&s, format, ap);
    va_end(ap);

    if (ret >= 0) {
        fprintf(stderr, "%s\n", s);
        free(s);
    }

    return 0;
}

struct ipadb_context *ipadb_get_context(krb5_context kcontext)
{
    return (struct ipadb_context *)mock();
}

krb5_error_code ipadb_get_principal(krb5_context kcontext,
                                    krb5_const_principal search_for,
                                    unsigned int flags,
                                    krb5_db_entry **entry)
{
    if (ipadb_is_workload_identity_principal(kcontext, search_for)) {
        if (g_expected_workload_flags) {
            assert_int_equal(flags, g_expected_workload_flags);
            g_expected_workload_flags = 0;
        }
        *entry = mock_ptr_type(krb5_db_entry *);
        return *entry ? 0 : mock_type(krb5_error_code);
    }

    if (g_expected_principal && (flags & KRB5_KDB_FLAG_CLIENT)) {
        char *name = NULL;

        assert_int_equal(krb5_unparse_name(kcontext, search_for, &name), 0);
        assert_string_equal(name, g_expected_principal);
        assert_int_equal(flags, g_expected_flags);

        krb5_free_unparsed_name(kcontext, name);
        g_expected_principal = NULL;
    }

    krb5_db_entry *e = (krb5_db_entry *)mock();

    if (!e) {
        *entry = NULL;
        return KRB5_KDB_NOENTRY;
    }

    *entry = e;

    return 0;
}

void ipadb_free_principal(krb5_context kcontext, krb5_db_entry *entry)
{
    /* In tests the entries are stack/heap allocated and freed by the test. */
    g_last_freed_entry = entry;
}

krb5_error_code ipadb_simple_search(struct ipadb_context *ipactx,
                                    char *basedn, int scope,
                                    char *filter, char **attrs,
                                    LDAPMessage **res)
{
    if (scope == LDAP_SCOPE_BASE) {
        check_expected_ptr(basedn);
        check_expected_ptr(filter);
        assert_string_equal(attrs[0], "uidNumber");
        assert_null(attrs[1]);
    } else if (scope == LDAP_SCOPE_ONELEVEL &&
               strcmp(attrs[0], "krbCanonicalName") == 0) {
        check_expected_ptr(basedn);
        check_expected_ptr(filter);
        assert_string_equal(attrs[1], "krbPrincipalName");
        assert_null(attrs[2]);
    }

    *res = (LDAPMessage *)mock();

    return (krb5_error_code)(uintptr_t)mock();
}

/*
 * krb5_dbe_decrypt_key_data: return a fresh copy of the keyblock supplied
 * via will_return().  The copy is malloc'd so krb5_free_keyblock_contents()
 * can free it normally.
 */
krb5_error_code
krb5_dbe_decrypt_key_data(krb5_context context,
                          const krb5_keyblock *mkey,
                          const krb5_key_data *key_data,
                          krb5_keyblock *dbkey,
                          krb5_keysalt *keysalt)
{
    const krb5_keyblock *src = (const krb5_keyblock *)mock();

    if (!src) {
        return KRB5KDC_ERR_PREAUTH_FAILED;
    }

    dbkey->magic    = KV5M_KEYBLOCK;
    dbkey->enctype  = src->enctype;
    dbkey->length   = src->length;
    dbkey->contents = malloc(src->length);
    if (!dbkey->contents) {
        return ENOMEM;
    }

    memcpy(dbkey->contents, src->contents, src->length);

    return 0;
}

/* LDAP stubs shared by attestation and workload issuance tests. */

int ldap_count_entries(LDAP *ld, LDAPMessage *chain)
{
    return (int)mock();
}

LDAPMessage *ldap_first_entry(LDAP *ld, LDAPMessage *chain)
{
    return (LDAPMessage *)mock();
}

struct berval **ldap_get_values_len(LDAP *ld, LDAPMessage *entry,
                                    const char *attr)
{
    return (struct berval **)mock();
}

/* Test berval arrays are stack-allocated in the test — nothing to free. */
void ldap_value_free_len(struct berval **vals)
{
}

int ldap_msgfree(LDAPMessage *msg)
{
    return 0;
}

char *ldap_get_dn(LDAP *ld, LDAPMessage *entry)
{
    const char *dn = mock_ptr_type(const char *);

    return dn ? strdup(dn) : NULL;
}

int ipadb_ldap_attr_to_str(LDAP *lcontext, LDAPMessage *le,
                           char *attrname, char **result)
{
    const char *value;

    check_expected_ptr(attrname);
    value = mock_ptr_type(const char *);
    *result = value ? strdup(value) : NULL;

    return value ? 0 : ENOENT;
}

void mock_wi_owner_search(int count)
{
    will_return(ipadb_get_context, &g_fake_ctx);
    expect_string(ipadb_simple_search, basedn,
                  "cn=users,cn=accounts,dc=example,dc=com");
    expect_string(ipadb_simple_search, filter,
                  "(&(objectClass=posixAccount)(uidNumber=123456))");
    will_return(ipadb_simple_search, (LDAPMessage *)1);
    will_return(ipadb_simple_search, 0);
    will_return(ldap_count_entries, count);
}

void mock_wi_owner(krb5_db_entry *owner, const char *principal,
                   unsigned int flags, bool canonical)
{
    struct ipadb_e_data *ied = NULL;

    assert_int_equal(ipadb_get_edata(owner, &ied), 0);

    mock_wi_owner_search(1);
    will_return(ldap_first_entry, (LDAPMessage *)1);
    will_return(ldap_get_dn, ied->entry_dn);
    expect_string(ipadb_ldap_attr_to_str, attrname, "krbCanonicalName");

    if (!canonical) {
        will_return(ipadb_ldap_attr_to_str, NULL);
        expect_string(ipadb_ldap_attr_to_str, attrname, "krbPrincipalName");
    }

    will_return(ipadb_ldap_attr_to_str, principal);

    g_expected_principal = principal;
    g_expected_flags = flags;
    will_return(ipadb_get_principal, owner);
}

/*
 * Stubs for cross-realm trust helpers (defined in ipa_kdb_mspac*.c).
 * In unit tests we never exercise the referral path, so these simply
 * return KRB5_KDB_NOENTRY (no trusted realm found) and do nothing.
 */
krb5_error_code ipadb_reinit_mspac(struct ipadb_context *ipactx,
                                   bool force_reinit,
                                   const char **stmsg)
{
    return KRB5_KDB_NOENTRY;
}

krb5_error_code ipadb_is_princ_from_trusted_realm(krb5_context kcontext,
                                                  const char *test_realm,
                                                  size_t size,
                                                  char **trusted_realm)
{
    return KRB5_KDB_NOENTRY;
}

#ifdef TEST_IPA_KDCPOLICY
bool ipadb_is_tgs_princ(krb5_context context, krb5_const_principal principal)
{
    return principal->length == 2 && principal->data[0].length == 6 &&
           memcmp(principal->data[0].data, "krbtgt", 6) == 0;
}

bool ipadb_is_cross_realm_krbtgt(krb5_const_principal principal)
{
    /* WI policy tests use a local header TGT, with no PAC generator. */
    return false;
}

krb5_error_code ipadb_find_and_parse_pac(krb5_context context,
                                         krb5_authdata **authdata,
                                         krb5_pac *pac_out,
                                         const char **status)
{
    fail_msg("Unexpected PAC lookup");
    return KRB5KDC_ERR_POLICY;
}

krb5_error_code ipadb_check_trust_pac_content(
    krb5_context context, const krb5_kdc_req *request,
    const krb5_ticket *ticket, const krb5_pac pac, const char **status)
{
    fail_msg("Unexpected cross-realm PAC check");
    return KRB5KDC_ERR_POLICY;
}
#endif

/* ------------------------------------------------------------------ *
 * DER building helpers                                               *
 *                                                                     *
 * Construct raw DER bytes to exercise parse error paths without       *
 * relying on the production i2d_* functions to create the input.       *
 * ------------------------------------------------------------------ */

static int tder_write_length(unsigned char *out, size_t len)
{
    if (len < 128) {
        out[0] = (unsigned char)len;
        return 1;
    } else if (len < 256) {
        out[0] = 0x81;
        out[1] = (unsigned char)len;
        return 2;
    } else {
        out[0] = 0x82;
        out[1] = (unsigned char)(len >> 8);
        out[2] = (unsigned char)(len & 0xFF);
        return 3;
    }
}

size_t tder_wrap(unsigned char *out, int tag,
                 const unsigned char *content, size_t clen)
{
    out[0] = (unsigned char)tag;

    int ll = tder_write_length(out + 1, clen);

    memcpy(out + 1 + ll, content, clen);

    return (size_t)(1 + ll + clen);
}

size_t tder_sequence(unsigned char *out,
                     const unsigned char *content, size_t clen)
{
    return tder_wrap(out, 0x30, content, clen);
}

size_t tder_integer(unsigned char *out, long val)
{
    unsigned char tmp[sizeof(long) + 1];
    size_t n = 0;

    if (val == 0) {
        tmp[0] = 0;
        n = 1;
    } else {
        long v = val;

        while (v > 0) {
            tmp[n++] = (unsigned char)(v & 0xFF);
            v >>= 8;
        }

        /* reverse bytes to big-endian */
        for (size_t i = 0; i < n / 2; i++) {
            unsigned char t = tmp[i];

            tmp[i] = tmp[n - 1 - i];
            tmp[n - 1 - i] = t;
        }

        /* prepend 0x00 if the high bit is set (avoid sign misinterpretation) */
        if (tmp[0] & 0x80) {
            memmove(tmp + 1, tmp, n);
            tmp[0] = 0;
            n++;
        }
    }

    return tder_wrap(out, 0x02, tmp, n);
}

size_t tder_utf8string(unsigned char *out, const char *str)
{
    return tder_wrap(out, 0x0C,
                     (const unsigned char *)str, strlen(str));
}

size_t tder_octet_string(unsigned char *out,
                         const unsigned char *data, size_t dlen)
{
    return tder_wrap(out, 0x04, data, dlen);
}

/* [N] EXPLICIT CONSTRUCTED */
size_t tder_explicit(unsigned char *out, int tag_num,
                     const unsigned char *content, size_t clen)
{
    return tder_wrap(out, 0xA0 | tag_num, content, clen);
}

/*
 * Build the DER value bytes for id-ce-kerberosServiceIssuerBinding.
 * Returns the number of bytes written into out[].
 * out must be at least 4096 bytes.
 *
 * sigAlg is always id-Ed25519 (OID 1.3.101.112).
 */
size_t build_issuer_binding_der(unsigned char *out,
                                long version,
                                const char *service_type,
                                const char *principal,
                                long enctype, long kvno,
                                const unsigned char *spki_der,
                                size_t spki_len,
                                const unsigned char *binding,
                                size_t binding_len)
{
    unsigned char body[4096];
    size_t blen = 0;

    /* version INTEGER */
    blen += tder_integer(body + blen, version);
    /* serviceType UTF8String */
    blen += tder_utf8string(body + blen, service_type);
    /* principal UTF8String */
    blen += tder_utf8string(body + blen, principal);
    /* enctype INTEGER */
    blen += tder_integer(body + blen, enctype);
    /* kvno INTEGER */
    blen += tder_integer(body + blen, kvno);
    /* sigAlg: SEQUENCE { OID id-Ed25519 }; OID bytes: 06 03 2B 65 70 */
    {
        unsigned char oid_tlv[] = { 0x06, 0x03, 0x2B, 0x65, 0x70 };

        blen += tder_sequence(body + blen, oid_tlv, sizeof(oid_tlv));
    }
    /* serviceKey SubjectPublicKeyInfo (raw SPKI DER) */
    memcpy(body + blen, spki_der, spki_len);
    blen += spki_len;
    /* binding OCTET STRING */
    blen += tder_octet_string(body + blen, binding, binding_len);

    return tder_sequence(out, body, blen);
}

int set_cert_name(X509 *cert, bool issuer, const char *value)
{
    X509_NAME *name = X509_NAME_new();
    int nid = issuer ? NID_commonName : NID_name;
    int ok = 0;

    if (name && X509_NAME_add_entry_by_NID(name, nid, MBSTRING_UTF8,
                                           (const unsigned char *)value,
                                           -1, -1, 0)) {
        ok = issuer ? X509_set_issuer_name(cert, name)
                    : X509_set_subject_name(cert, name);
    }

    X509_NAME_free(name);

    return ok;
}

void add_pkinit_san(X509 *cert, const char *realm,
                    const krb5_data *components, size_t count)
{
    unsigned char fields[256], principal[128], names[96], seq[256];
    size_t len, plen, nlen = 0;
    size_t realm_len = strlen(realm);

    if (realm_len > 64) {
        fail_msg("Test realm is too long");
        return;
    }

    len = tder_wrap(seq, V_ASN1_GENERALSTRING, (const unsigned char *)realm,
                    realm_len);
    len = tder_explicit(fields, 0, seq, len);
    plen = tder_integer(seq, KRB5_NT_PRINCIPAL);
    plen = tder_explicit(principal, 0, seq, plen);
    for (size_t i = 0; i < count; i++) {
        assert_true(components[i].length + 4 <= sizeof(names) - nlen);
        nlen += tder_wrap(names + nlen, V_ASN1_GENERALSTRING,
                          (const unsigned char *)components[i].data,
                          components[i].length);
    }
    nlen = tder_sequence(seq, names, nlen);
    plen += tder_explicit(principal + plen, 1, seq, nlen);
    plen = tder_sequence(seq, principal, plen);
    len += tder_explicit(fields + len, 1, seq, plen);
    len = tder_sequence(seq, fields, len);

    ASN1_OBJECT *oid = OBJ_txt2obj(OID_PKINIT_SAN, 1);
    ASN1_TYPE *value = ASN1_TYPE_new();
    ASN1_STRING *der = ASN1_STRING_type_new(V_ASN1_SEQUENCE);
    GENERAL_NAME *name = GENERAL_NAME_new();
    GENERAL_NAMES *sans = sk_GENERAL_NAME_new_null();

    assert_non_null(oid);
    assert_non_null(value);
    assert_non_null(der);
    assert_non_null(name);
    assert_non_null(sans);

    assert_int_equal(ASN1_STRING_set(der, seq, (int)len), 1);
    ASN1_TYPE_set(value, V_ASN1_SEQUENCE, der);
    assert_int_equal(GENERAL_NAME_set0_othername(name, oid, value), 1);
    assert_int_equal(sk_GENERAL_NAME_push(sans, name), 1);
    assert_int_equal(X509_add1_ext_i2d(cert, NID_subject_alt_name, sans, 1,
                                       X509V3_ADD_DEFAULT), 1);

    GENERAL_NAMES_free(sans);
}

/*
 * Mirror verify_binding_signature()'s digest construction and return a
 * signature suitable for passing to the production verifier.
 */
ASN1_OCTET_STRING *sign_binding(EVP_PKEY *privkey,
                                X509_PUBKEY *spki,
                                const char *binding_label,
                                const char *principal,
                                uint32_t kvno)
{
    unsigned char  digest[SHA256_DIGEST_LENGTH];
    unsigned int   digest_len = SHA256_DIGEST_LENGTH;
    uint32_t       kvno_be = htonl(kvno);
    unsigned char *spki_der = NULL;
    int            spki_len;
    ASN1_OCTET_STRING *result = NULL;

    /* Re-encode SPKI the same way verify_binding_signature() does */
    spki_len = i2d_X509_PUBKEY(spki, &spki_der);
    if (spki_len <= 0) {
        return NULL;
    }

    /* Build the binding digest */
    EVP_MD_CTX *sha_ctx = EVP_MD_CTX_new();

    if (!sha_ctx) {
        goto out;
    }

    if (EVP_DigestInit_ex(sha_ctx, EVP_sha256(), NULL) <= 0 ||
        EVP_DigestUpdate(sha_ctx, spki_der, (size_t)spki_len) <= 0 ||
        EVP_DigestUpdate(sha_ctx, binding_label,
                         strlen(binding_label)) <= 0 ||
        EVP_DigestUpdate(sha_ctx, principal, strlen(principal)) <= 0 ||
        EVP_DigestUpdate(sha_ctx, &kvno_be, 4) <= 0 ||
        EVP_DigestFinal_ex(sha_ctx, digest, &digest_len) <= 0) {
        EVP_MD_CTX_free(sha_ctx);
        goto out;
    }

    EVP_MD_CTX_free(sha_ctx);

    /* Sign the digest */
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();

    if (!mdctx) {
        goto out;
    }

    int key_id = EVP_PKEY_base_id(privkey);
    const EVP_MD *md = (key_id == EVP_PKEY_ED25519) ? NULL : EVP_sha256();

    if (EVP_DigestSignInit(mdctx, NULL, md, NULL, privkey) <= 0) {
        EVP_MD_CTX_free(mdctx);
        goto out;
    }

    size_t sig_len = (size_t)EVP_PKEY_size(privkey);
    unsigned char *sig = malloc(sig_len);

    if (sig && EVP_DigestSign(mdctx, sig, &sig_len,
                              digest, SHA256_DIGEST_LENGTH) > 0) {
        result = ASN1_OCTET_STRING_new();
        if (result) {
            ASN1_OCTET_STRING_set(result, sig, (int)sig_len);
        }
    }

    free(sig);
    EVP_MD_CTX_free(mdctx);

out:
    OPENSSL_free(spki_der);

    return result;
}

/*
 * Add a custom X.509 extension with a raw DER-encoded value.
 * Mirrors add_raw_extension() in gss-s4u-x509.c exactly.
 */
int
add_raw_extension(X509 *cert, const char *oid_str, int critical,
                  const unsigned char *der, int der_len)
{
    ASN1_OBJECT       *obj = OBJ_txt2obj(oid_str, 1);
    ASN1_OCTET_STRING *val = ASN1_OCTET_STRING_new();
    X509_EXTENSION    *ext = NULL;
    int                ret = -1;

    if (!obj || !val) {
        goto done;
    }
    if (!ASN1_STRING_set(val, der, der_len)) {
        goto done;
    }

    ext = X509_EXTENSION_create_by_OBJ(NULL, obj, critical, val);
    if (!ext) {
        goto done;
    }
    if (X509_add_ext(cert, ext, -1)) {
        ret = 0;
    }

done:
    ASN1_OBJECT_free(obj);
    ASN1_OCTET_STRING_free(val);
    X509_EXTENSION_free(ext);

    return ret;
}

X509 *
s4u_x509_cert_new(const char *issuer, const char *user,
                  EVP_PKEY *subject_key, int fips_mode)
{
    X509 *cert = X509_new();
    EVP_PKEY *epkey = NULL;

    if (!cert) {
        return NULL;
    }

    X509_set_version(cert, X509_VERSION_3);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600);

    /* Issuer CN = service principal, Subject name = user (no SAN). */
    if (!set_cert_name(cert, true, issuer) ||
        !set_cert_name(cert, false, user)) {
        goto fail;
    }

    /* Use the supplied subject key or generate an ephemeral key. */
    if (!subject_key) {
        epkey = fips_mode
            ? EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256")
            : EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
        subject_key = epkey;
    }

    if (!subject_key) {
        goto fail;
    }

    X509_set_pubkey(cert, subject_key);
    EVP_PKEY_free(epkey);
    return cert;

fail:
    EVP_PKEY_free(epkey);
    X509_free(cert);
    return NULL;
}

int
s4u_x509_cert_add_issuer_binding(X509 *cert,
                                 EVP_PKEY *derived_key,
                                 EVP_PKEY *service_key,
                                 const char *service_type,
                                 const char *principal,
                                 krb5_enctype enctype, uint32_t kvno,
                                 const char *binding_label, int fips_mode)
{
    KERBEROS_SERVICE_ISSUER_BINDING *ib = NULL;
    X509_PUBKEY *spki = NULL;
    ASN1_OCTET_STRING *binding = NULL;
    unsigned char *ib_der = NULL;
    int ib_len;
    int ret = -1;

    if (X509_PUBKEY_set(&spki, service_key) != 1) {
        goto done;
    }

    ib = KERBEROS_SERVICE_ISSUER_BINDING_new();
    if (!ib ||
        !ASN1_INTEGER_set(ib->version, 0) ||
        !ASN1_STRING_set(ib->service_type, service_type,
                         (int)strlen(service_type)) ||
        !ASN1_STRING_set(ib->principal, principal, (int)strlen(principal)) ||
        !ASN1_INTEGER_set(ib->enctype, (long)enctype) ||
        !ASN1_INTEGER_set(ib->kvno, (long)kvno)) {
        goto done;
    }

    X509_ALGOR_set0(ib->sig_alg,
                    OBJ_nid2obj(fips_mode ? NID_ecdsa_with_SHA256
                                          : NID_ED25519),
                    V_ASN1_UNDEF, NULL);

    X509_PUBKEY_free(ib->service_key);
    ib->service_key = spki;
    spki = NULL;

    binding = sign_binding(derived_key, ib->service_key,
                           binding_label, principal, kvno);
    if (!binding) {
        goto done;
    }

    ASN1_OCTET_STRING_free(ib->binding);
    ib->binding = binding;
    binding = NULL;

    ib_len = i2d_KERBEROS_SERVICE_ISSUER_BINDING(ib, &ib_der);
    if (!ib_der || ib_len <= 0) {
        goto done;
    }

    ret = add_raw_extension(cert, OID_KERBEROS_SERVICE_ISSUER_BINDING, 0,
                            ib_der, ib_len);

done:
    OPENSSL_free(ib_der);
    X509_PUBKEY_free(spki);
    KERBEROS_SERVICE_ISSUER_BINDING_free(ib);
    ASN1_OCTET_STRING_free(binding);
    return ret;
}

/* Test-only writer: the production KDB only decrypts this extension. */
int
s4u_x509_cert_add_workload_context(
    X509 *cert, const unsigned char key[WORKLOAD_ENCRYPTION_KEY_LEN],
    const unsigned char *plaintext, size_t plaintext_len)
{
    ENCRYPTED_WORKLOAD_CONTEXT *envelope = ENCRYPTED_WORKLOAD_CONTEXT_new();
    WORKLOAD_GCM_PARAMETERS *gcm = WORKLOAD_GCM_PARAMETERS_new();
    EVP_CIPHER_CTX *cipher = EVP_CIPHER_CTX_new();
    ASN1_STRING *parameters = NULL;
    unsigned char nonce[WORKLOAD_GCM_NONCE_LEN];
    unsigned char *params_der = NULL, *aad = NULL, *der = NULL;
    unsigned char *encrypted = NULL;
    int params_len, aad_len, out_len = 0, final_len = 0, len;
    int ret = -1;

    if (!envelope || !gcm || !cipher ||
        plaintext_len > WORKLOAD_CONTEXT_MAX_PLAINTEXT)
        goto done;
    encrypted = OPENSSL_malloc(plaintext_len + WORKLOAD_GCM_TAG_LEN);
    parameters = ASN1_STRING_type_new(V_ASN1_SEQUENCE);
    gcm->icv_len = ASN1_INTEGER_new();
    if (!encrypted || !parameters || !gcm->icv_len ||
        RAND_bytes(nonce, sizeof(nonce)) != 1 ||
        !ASN1_OCTET_STRING_set(gcm->nonce, nonce, sizeof(nonce)) ||
        !ASN1_INTEGER_set(gcm->icv_len, WORKLOAD_GCM_TAG_LEN))
        goto done;
    params_len = i2d_WORKLOAD_GCM_PARAMETERS(gcm, &params_der);
    if (params_len <= 0 || !ASN1_STRING_set(parameters, params_der, params_len) ||
        !ASN1_INTEGER_set(envelope->version, 0))
        goto done;
    if (!X509_ALGOR_set0(envelope->algorithm, OBJ_nid2obj(NID_aes_256_gcm),
                          V_ASN1_SEQUENCE, parameters))
        goto done;
    parameters = NULL; /* owned by envelope */
    aad_len = encode_workload_context_aad(cert, envelope, &aad);
    if (aad_len <= 0 ||
        EVP_EncryptInit_ex(cipher, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(cipher, EVP_CTRL_GCM_SET_IVLEN,
                             WORKLOAD_GCM_NONCE_LEN, NULL) != 1 ||
        EVP_EncryptInit_ex(cipher, NULL, NULL, key, nonce) != 1 ||
        EVP_EncryptUpdate(cipher, NULL, &out_len, aad, aad_len) != 1)
        goto done;
    out_len = 0;
    if (plaintext_len &&
        EVP_EncryptUpdate(cipher, encrypted, &out_len,
                            plaintext, (int)plaintext_len) != 1)
        goto done;
    if (EVP_EncryptFinal_ex(cipher, encrypted + out_len, &final_len) != 1 ||
        out_len + final_len != (int)plaintext_len ||
        EVP_CIPHER_CTX_ctrl(cipher, EVP_CTRL_GCM_GET_TAG, WORKLOAD_GCM_TAG_LEN,
                             encrypted + plaintext_len) != 1 ||
        !ASN1_OCTET_STRING_set(envelope->encrypted_data, encrypted,
                                plaintext_len + WORKLOAD_GCM_TAG_LEN))
        goto done;
    len = i2d_ENCRYPTED_WORKLOAD_CONTEXT(envelope, &der);
    if (len > 0)
        ret = add_raw_extension(cert, OID_WORKLOAD_IDENTITY_CONTEXT, 0, der, len);
done:
    OPENSSL_free(encrypted);
    OPENSSL_free(params_der);
    OPENSSL_free(aad);
    OPENSSL_free(der);
    ASN1_STRING_free(parameters);
    EVP_CIPHER_CTX_free(cipher);
    WORKLOAD_GCM_PARAMETERS_free(gcm);
    ENCRYPTED_WORKLOAD_CONTEXT_free(envelope);
    return ret;
}

unsigned char *
s4u_x509_cert_sign_and_encode(X509 *cert, EVP_PKEY *key,
                              int fips_mode, int *der_len_out)
{
    unsigned char *der;
    unsigned char *p;
    int len;

    *der_len_out = 0;

    /* Ed25519 uses an implicit digest; P-256 requires SHA-256. */
    if (X509_sign(cert, key, fips_mode ? EVP_sha256() : NULL) <= 0) {
        return NULL;
    }

    len = i2d_X509(cert, NULL);
    if (len <= 0) {
        return NULL;
    }

    der = malloc((size_t)len);
    if (!der) {
        return NULL;
    }

    p = der;
    i2d_X509(cert, &p);
    *der_len_out = len;
    return der;
}

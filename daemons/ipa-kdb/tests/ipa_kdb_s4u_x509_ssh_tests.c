/*
    Authors:
        Pavel Březina <pbrezina@redhat.com>

    Copyright (C) 2026 Red Hat

    SSH attestation tests for ipa_kdb_s4u_x509.c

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

/*
 * Build the DER value bytes for id-ce-sshAuthnInfo.
 * key_fingerprint and client_address may be NULL (optional fields).
 */
static size_t build_authn_info_der(unsigned char *out,
                                   long version,
                                   const char *auth_method,
                                   const unsigned char *session_id,
                                   size_t sid_len,
                                   const char *key_fingerprint,
                                   const char *client_address)
{
    unsigned char body[1024];
    size_t blen = 0;

    blen += tder_integer(body + blen, version);
    blen += tder_utf8string(body + blen, auth_method);
    blen += tder_octet_string(body + blen, session_id, sid_len);

    if (key_fingerprint) {
        unsigned char inner[256];
        size_t ilen = tder_utf8string(inner, key_fingerprint);

        blen += tder_explicit(body + blen, 0, inner, ilen);
    }
    if (client_address) {
        unsigned char inner[256];
        size_t ilen = tder_utf8string(inner, client_address);

        blen += tder_explicit(body + blen, 1, inner, ilen);
    }

    return tder_sequence(out, body, blen);
}

/*
 * Encode an EVP_PKEY as an OpenSSH authorized_keys line ("type base64 comment").
 * Returns a heap-allocated string.  Only supports Ed25519.
 */
static char *pkey_to_ssh_pubkey_line(EVP_PKEY *pkey)
{
    unsigned char raw[32];
    size_t rawlen = sizeof(raw);

    if (EVP_PKEY_get_raw_public_key(pkey, raw, &rawlen) <= 0 ||
        rawlen != 32) {
        return NULL;
    }

    /* SSH wire format: uint32(len) || "ssh-ed25519" || uint32(32) || raw */
    unsigned char blob[4 + 11 + 4 + 32];
    unsigned char *p = blob;
    uint32_t slen;

    slen = htonl(11);
    memcpy(p, &slen, 4);
    p += 4;
    memcpy(p, "ssh-ed25519", 11);
    p += 11;
    slen = htonl(32);
    memcpy(p, &slen, 4);
    p += 4;
    memcpy(p, raw, 32);
    p += 32;

    size_t bloblen = (size_t)(p - blob);
    size_t b64max = (bloblen / 3 + 1) * 4 + 4;
    char *b64 = malloc(b64max);

    if (!b64) {
        return NULL;
    }

    int n = EVP_EncodeBlock((unsigned char *)b64, blob, (int)bloblen);

    b64[n] = '\0';

    char *line = NULL;

    if (asprintf(&line, "ssh-ed25519 %s test-key", b64) < 0) {
        line = NULL;
    }

    free(b64);

    return line;
}

/* ------------------------------------------------------------------ *
 * Tests for d2i_SSH_AUTHN_CONTEXT()                                    *
 * ------------------------------------------------------------------ */

static void test_parse_authn_info_full(void **state)
{
    unsigned char session_id[16];

    memset(session_id, 0x42, sizeof(session_id));

    unsigned char ext_der[1024];
    size_t ext_len = build_authn_info_der(
        ext_der,
        0, /* version */
        "publickey",
        session_id, sizeof(session_id),
        "SHA256:AAABBBCCC=",
        "192.168.1.100:22");

    assert_true(ext_len > 0);

    const unsigned char *p = ext_der;
    SSH_AUTHN_CONTEXT *ai = d2i_SSH_AUTHN_CONTEXT(NULL, &p, (long)ext_len);

    assert_non_null(ai);

    assert_int_equal(ASN1_INTEGER_get(ai->version), 0);
    assert_string_equal(
        (const char *)ASN1_STRING_get0_data(ai->auth_method), "publickey");
    assert_non_null(ai->key_fingerprint);
    assert_string_equal(
        (const char *)ASN1_STRING_get0_data(ai->key_fingerprint),
        "SHA256:AAABBBCCC=");
    assert_non_null(ai->client_address);
    assert_string_equal(
        (const char *)ASN1_STRING_get0_data(ai->client_address),
        "192.168.1.100:22");

    SSH_AUTHN_CONTEXT_free(ai);
}

static void test_parse_authn_info_no_optionals(void **state)
{
    unsigned char session_id[16];

    memset(session_id, 0x00, sizeof(session_id));

    unsigned char ext_der[1024];
    size_t ext_len = build_authn_info_der(
        ext_der,
        0, /* version */
        "password",
        session_id, sizeof(session_id),
        NULL,  /* no keyFingerprint */
        NULL); /* no clientAddress */

    assert_true(ext_len > 0);

    const unsigned char *p = ext_der;
    SSH_AUTHN_CONTEXT *ai = d2i_SSH_AUTHN_CONTEXT(NULL, &p, (long)ext_len);

    assert_non_null(ai);
    assert_string_equal(
        (const char *)ASN1_STRING_get0_data(ai->auth_method), "password");
    assert_null(ai->key_fingerprint);
    assert_null(ai->client_address);

    SSH_AUTHN_CONTEXT_free(ai);
}

static void test_parse_authn_info_bad_version(void **state)
{
    unsigned char session_id[4] = { 0 };
    unsigned char ext_der[256];
    size_t ext_len = build_authn_info_der(
        ext_der,
        5, /* bad version */
        "publickey",
        session_id, sizeof(session_id),
        NULL, NULL);

    /*
     * Parse succeeds; version rejection is the caller's responsibility.
     */
    const unsigned char *p = ext_der;
    SSH_AUTHN_CONTEXT *ai = d2i_SSH_AUTHN_CONTEXT(NULL, &p, (long)ext_len);

    assert_non_null(ai);
    assert_int_not_equal(ASN1_INTEGER_get(ai->version), 0);

    SSH_AUTHN_CONTEXT_free(ai);
}

/* ------------------------------------------------------------------ *
 * Tests for parse_openssh_pubkey()                                    *
 * ------------------------------------------------------------------ */

static void test_parse_openssh_pubkey_ed25519(void **state)
{
    /* Generate a known Ed25519 key, encode as SSH pubkey line, round-trip. */
    unsigned char seed[32];

    memset(seed, 0x77, sizeof(seed));

    EVP_PKEY *orig = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL,
                                                  seed, 32);

    assert_non_null(orig);

    char *line = pkey_to_ssh_pubkey_line(orig);

    assert_non_null(line);

    EVP_PKEY *parsed = parse_openssh_pubkey((const unsigned char *)line,
                                            strlen(line));

    free(line);

    assert_non_null(parsed);

    assert_int_equal(EVP_PKEY_eq(orig, parsed), 1);

    EVP_PKEY_free(orig);
    EVP_PKEY_free(parsed);
}

static void test_parse_openssh_pubkey_bad_type(void **state)
{
    const char *bad = "ssh-unknown AAAAB3NzaC1yc2E= comment";
    EVP_PKEY *parsed = parse_openssh_pubkey((const unsigned char *)bad,
                                            strlen(bad));

    assert_null(parsed);
}

static void test_parse_openssh_pubkey_no_space(void **state)
{
    EVP_PKEY *parsed = parse_openssh_pubkey(
        (const unsigned char *)"noseparator", strlen("noseparator"));

    assert_null(parsed);
}

/*
 * Build a DER-encoded attestation certificate that mirrors what
 * ssh_gssapi_s4u_x509_build_cert() produces, without OpenSSH library
 * dependencies (no sshbuf, no sshkey).
 *
 * host_ed25519_seed: 32-byte private-key seed for the SSH host key.
 *
 * On success, returns a malloc'd DER buffer and sets *cert_der_len_out.
 * On failure, returns NULL.
 */
static unsigned char *
build_test_attestation_cert(const unsigned char *ikm, size_t ikm_len,
                            krb5_enctype enctype, uint32_t kvno,
                            const char *hostname, const char *realm,
                            const char *user,
                            const char *auth_method,
                            const unsigned char *session_id,
                            size_t session_id_len,
                            const char *key_fingerprint,
                            const char *client_address,
                            const unsigned char *host_ed25519_seed,
                            EVP_PKEY *user_pubkey,  /* subject key; NULL = ephemeral */
                            int fips_mode,
                            int *cert_der_len_out)
{
    EVP_PKEY                        *derived_key  = NULL;
    EVP_PKEY                        *host_privkey = NULL;
    X509_PUBKEY                     *host_spki    = NULL;
    KERBEROS_SERVICE_ISSUER_BINDING *ib           = NULL;
    SSH_AUTHN_CONTEXT               *ai           = NULL;
    ASN1_OCTET_STRING  *binding      = NULL;
    X509               *cert         = NULL;
    unsigned char      *ib_der       = NULL;
    unsigned char      *ai_der       = NULL;
    int                 ib_len       = 0;
    int                 ai_len       = 0;
    unsigned char      *cert_der     = NULL;
    char               *principal    = NULL;

    *cert_der_len_out = 0;

    if (asprintf(&principal, "host/%s@%s", hostname, realm) < 0) {
        goto done;
    }

    /* Derive the attestation signing key — same derivation as the KDC */
    if (derive_attestation_key(ikm, ikm_len, "ssh-attestation-v1",
                               hostname, realm, kvno, fips_mode,
                               &derived_key) != 0) {
        goto done;
    }

    /* Build the SSH host key SPKI from its Ed25519 private-key seed */
    host_privkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL,
                                                host_ed25519_seed, 32);
    if (!host_privkey || X509_PUBKEY_set(&host_spki, host_privkey) != 1) {
        goto done;
    }

    /* ---- Build id-ce-kerberosServiceIssuerBinding ---- */
    ib = KERBEROS_SERVICE_ISSUER_BINDING_new();
    if (!ib ||
        !ASN1_INTEGER_set(ib->version, 0) ||
        !ASN1_STRING_set(ib->service_type, "ssh", 3) ||
        !ASN1_STRING_set(ib->principal, principal, (int)strlen(principal)) ||
        !ASN1_INTEGER_set(ib->enctype, (long)enctype) ||
        !ASN1_INTEGER_set(ib->kvno, (long)kvno)) {
        goto done;
    }

    X509_ALGOR_set0(ib->sig_alg,
                    OBJ_nid2obj(fips_mode ? NID_ecdsa_with_SHA256
                                          : NID_ED25519),
                    V_ASN1_UNDEF, NULL);

    /* Transfer host SPKI ownership into ib (mirrors the SSH client) */
    X509_PUBKEY_free(ib->service_key);
    ib->service_key = host_spki;
    host_spki = NULL;

    /*
     * Compute the binding signature using the shared sign_binding() helper.
     * This produces the same digest as verify_binding_signature() on the KDC.
     */
    binding = sign_binding(derived_key, ib->service_key,
                           "ssh-attestation-binding-v1", principal, kvno);
    if (!binding) {
        goto done;
    }

    ASN1_OCTET_STRING_free(ib->binding);
    ib->binding = binding;
    binding = NULL;

    ib_len = i2d_KERBEROS_SERVICE_ISSUER_BINDING(ib, &ib_der);
    KERBEROS_SERVICE_ISSUER_BINDING_free(ib);
    ib = NULL;
    if (!ib_der || ib_len <= 0) {
        goto done;
    }

    /* ---- Build id-ce-sshAuthnContext ---- */
    ai = SSH_AUTHN_CONTEXT_new();
    if (!ai ||
        !ASN1_INTEGER_set(ai->version, 0) ||
        !ASN1_STRING_set(ai->auth_method, auth_method,
                         (int)strlen(auth_method)) ||
        !ASN1_STRING_set(ai->session_id, session_id, (int)session_id_len)) {
        goto done;
    }

    if (key_fingerprint) {
        if (!ai->key_fingerprint) {
            ai->key_fingerprint = ASN1_UTF8STRING_new();
        }

        if (!ai->key_fingerprint ||
            !ASN1_STRING_set(ai->key_fingerprint, key_fingerprint,
                             (int)strlen(key_fingerprint))) {
            goto done;
        }
    }
    if (client_address) {
        if (!ai->client_address) {
            ai->client_address = ASN1_UTF8STRING_new();
        }

        if (!ai->client_address ||
            !ASN1_STRING_set(ai->client_address, client_address,
                             (int)strlen(client_address))) {
            goto done;
        }
    }

    ai_len = i2d_SSH_AUTHN_CONTEXT(ai, &ai_der);
    SSH_AUTHN_CONTEXT_free(ai);
    ai = NULL;
    if (!ai_der || ai_len <= 0) {
        goto done;
    }

    /* ---- Assemble X.509 certificate ---- */
    cert = X509_new();
    if (!cert) {
        goto done;
    }

    X509_set_version(cert, X509_VERSION_3);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600);

    /* Issuer CN = host principal, Subject name = user (no SAN). */
    if (!set_cert_name(cert, true, principal) ||
        !set_cert_name(cert, false, user)) {
        goto done;
    }

    /* Subject SPKI: user's registered public key (publickey auth) or ephemeral */
    {
        EVP_PKEY *epkey = NULL;
        EVP_PKEY *spkey = user_pubkey;

        if (!spkey) {
            epkey = fips_mode
                ? EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256")
                : EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
            spkey = epkey;
        }
        if (!spkey) {
            goto done;
        }

        X509_set_pubkey(cert, spkey);
        EVP_PKEY_free(epkey);
    }

    if (add_raw_extension(cert, OID_KERBEROS_SERVICE_ISSUER_BINDING, 0,
                          ib_der, ib_len) != 0) {
        goto done;
    }
    if (add_raw_extension(cert, OID_SSH_AUTHN_CONTEXT, 0,
                          ai_der, ai_len) != 0) {
        goto done;
    }

    /* Sign with the derived key; Ed25519 uses implicit digest (NULL),
     * ECDSA P-256 requires an explicit hash (SHA-256). */
    if (X509_sign(cert, derived_key,
                  fips_mode ? EVP_sha256() : NULL) <= 0) {
        goto done;
    }

    {
        int len = i2d_X509(cert, NULL);

        if (len <= 0) {
            goto done;
        }

        cert_der = malloc((size_t)len);
        if (!cert_der) {
            goto done;
        }

        unsigned char *p = cert_der;

        i2d_X509(cert, &p);
        *cert_der_len_out = len;
    }

done:
    free(principal);
    OPENSSL_free(ib_der);
    OPENSSL_free(ai_der);
    EVP_PKEY_free(derived_key);
    EVP_PKEY_free(host_privkey);
    X509_PUBKEY_free(host_spki);
    X509_free(cert);
    KERBEROS_SERVICE_ISSUER_BINDING_free(ib);
    SSH_AUTHN_CONTEXT_free(ai);
    ASN1_OCTET_STRING_free(binding);

    return cert_der;
}

static void run_full_pipeline_test(int fips_mode,
                                   krb5_const_principal workload)
{
    /*
     * Fixed test vectors — all deterministic so the test is reproducible.
     */
    static const unsigned char ikm[32] = {
        0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
        0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
        0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
        0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
    };
    static const unsigned char host_seed[32] = {
        0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB,
        0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB,
        0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB,
        0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB,
    };
    static const unsigned char session_id[16] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
    };

    const char *hostname  = "testhost.example.com";
    const char *realm     = "EXAMPLE.COM";
    char user[301];
    const krb5_enctype enctype = 18;  /* AES256-CTS-HMAC-SHA1-96 */
    const uint32_t kvno = 1;
    const char *auth_method = workload ? "gssapi" : "publickey";

    static const unsigned char user_seed[32] = {
        0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
        0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
        0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
        0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    };

    krb5_context kctx = NULL;
    krb5_principal hint_princ = NULL;
    unsigned char *cert_der = NULL;
    int cert_der_len = 0;
    EVP_PKEY *host_privkey = NULL;
    EVP_PKEY *user_privkey = NULL;
    char *pubkey_line = NULL;
    char *user_pubkey_line = NULL;
    krb5_data user_ssh_key_data = { 0 };
    krb5_db_entry *entry_out = NULL;

    assert_int_equal(krb5_init_context(&kctx), 0);

    if (workload) {
        const krb5_data *name = krb5_princ_component(kctx, workload, 0);

        assert_true(name->length < sizeof(user));

        memcpy(user, name->data, name->length);
        user[name->length] = '\0';
    } else {
        /* Long enough to detect any truncation in the no-SAN fallback. */
        memset(user, 'u', sizeof(user) - 1);
        user[sizeof(user) - 1] = '\0';
    }

    /*
     * Generate the user's Ed25519 SSH key (deterministic seed) so the cert's
     * subject SPKI can be set to the user's actual SSH public key.
     * We encode it as an OpenSSH authorized_keys line and later (after user_s4u
     * is declared) wire it into user_s4u.ssh_pubkeys so ssh_s4u_verify_context()
     * can perform the strong-assertion key comparison without a second LDAP call.
     */
    user_privkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL,
                                                user_seed, sizeof(user_seed));

    assert_non_null(user_privkey);

    user_pubkey_line = pkey_to_ssh_pubkey_line(user_privkey);

    assert_non_null(user_pubkey_line);

    /* ---- Build the attestation certificate ---- */

    cert_der = build_test_attestation_cert(
        ikm, sizeof(ikm),
        enctype, kvno,
        hostname, realm,
        user,
        auth_method,
        session_id, sizeof(session_id),
        "SHA256:AAABBBCCC=",
        "192.168.1.100:22",
        host_seed,
        user_privkey,  /* user's SSH public key as cert subject SPKI */
        fips_mode,
        &cert_der_len);

    assert_non_null(cert_der);
    assert_true(cert_der_len > 0);

    /* ---- Prepare mock data ---- */

    /* keyblock the KDC will see after decrypting the host key entry */
    krb5_keyblock test_keyblock;

    memset(&test_keyblock, 0, sizeof(test_keyblock));
    test_keyblock.magic    = KV5M_KEYBLOCK;
    test_keyblock.enctype  = enctype;
    test_keyblock.length   = (unsigned int)sizeof(ikm);
    test_keyblock.contents = (krb5_octet *)ikm;  /* stub copies it */

    /* key_data entry in the fake host KDB entry */
    krb5_key_data host_key_data;

    memset(&host_key_data, 0, sizeof(host_key_data));
    host_key_data.key_data_type[0] = (krb5_int16)enctype;
    host_key_data.key_data_kvno    = (krb5_ui_2)kvno;

    /*
     * Build the SSH authorized_keys line for the host's public key.
     * This is stored in host_s4u.ssh_pubkeys[] — pre-fetched from LDAP
     * by ipadb_parse_s4u_data() at get_principal() time, just as for
     * user entries.  No separate LDAP search is needed.
     */
    host_privkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL,
                                                host_seed, 32);

    assert_non_null(host_privkey);

    pubkey_line = pkey_to_ssh_pubkey_line(host_privkey);

    assert_non_null(pubkey_line);

    /* s4u block for the host principal (ipasshpubkey pre-fetched from LDAP) */
    struct ipadb_s4u_data host_s4u;

    memset(&host_s4u, 0, sizeof(host_s4u));

    krb5_data host_ssh_key_data = {
        .magic  = KV5M_DATA,
        .data   = pubkey_line,
        .length = (unsigned int)strlen(pubkey_line),
    };

    host_s4u.ssh_pubkeys   = &host_ssh_key_data;
    host_s4u.n_ssh_pubkeys = 1;

    /* ipadb_e_data for the host principal */
    struct ipadb_e_data host_ied;

    memset(&host_ied, 0, sizeof(host_ied));
    host_ied.magic = IPA_E_DATA_MAGIC;
    host_ied.s4u   = &host_s4u;

    /* fake host KDB entry */
    krb5_db_entry fake_host_entry;

    memset(&fake_host_entry, 0, sizeof(fake_host_entry));
    fake_host_entry.n_key_data = 1;
    fake_host_entry.key_data   = &host_key_data;
    fake_host_entry.e_data     = (krb5_octet *)&host_ied;

    /* s4u block for the user principal (ipasshpubkey pre-fetched from LDAP) */
    struct ipadb_s4u_data user_s4u;

    memset(&user_s4u, 0, sizeof(user_s4u));

    /* Wire the user's registered SSH public key into s4u */
    user_ssh_key_data.magic  = KV5M_DATA;
    user_ssh_key_data.data   = user_pubkey_line;
    user_ssh_key_data.length = (unsigned int)strlen(user_pubkey_line);
    user_s4u.ssh_pubkeys     = &user_ssh_key_data;
    user_s4u.n_ssh_pubkeys   = 1;

    /* ipadb_e_data for the user principal */
    struct ipadb_e_data user_ied;

    memset(&user_ied, 0, sizeof(user_ied));
    user_ied.magic = IPA_E_DATA_MAGIC;
    user_ied.s4u   = &user_s4u;

    /* fake user KDB entry */
    krb5_db_entry fake_user_entry;

    memset(&fake_user_entry, 0, sizeof(fake_user_entry));
    fake_user_entry.e_data = (krb5_octet *)&user_ied;

    if (workload) {
        /* Simulate a fresh LDAP entry, not the previously issued WI entry. */
        user_ied.ipa_user = true;
        user_ied.entry_dn =
            "uid=alice,cn=users,cn=accounts,dc=example,dc=com";

        assert_int_equal(krb5_parse_name(kctx, "alice@EXAMPLE.COM",
                                         &fake_user_entry.princ), 0);
    }

    /* ---- Set up cmocka mock return values (in call order) ---- */

    will_return(ipadb_get_context, &g_fake_ctx);
    /* host principal lookup */
    will_return(ipadb_get_principal, &fake_host_entry);
    /* key decryption */
    will_return(krb5_dbe_decrypt_key_data, &test_keyblock);
    /* user principal lookup */
    if (workload) {
        will_return(ipadb_get_principal, NULL);
        will_return(ipadb_get_principal, KRB5_KDB_NOENTRY);
        will_return(ipadb_get_context, &g_fake_ctx);
        mock_wi_owner(&fake_user_entry, "alice@EXAMPLE.COM",
                      KRB5_KDB_FLAG_CLIENT, true);
    } else {
        will_return(ipadb_get_principal, &fake_user_entry);
    }

    /* The TGS request hint must match the whole Subject name. */
    assert_int_equal(
        krb5_build_principal(kctx, &hint_princ,
                             (unsigned int)strlen(realm), realm,
                             user, (char *)NULL),
        0);

    /* ---- Call the function under test ---- */

    krb5_data cert_data = { 0, (unsigned int)cert_der_len, (char *)cert_der };

    krb5_error_code ret =
        ipadb_get_s4u_x509_principal_impl(kctx, &cert_data, hint_princ,
                                          KRB5_KDB_FLAG_CLIENT,
                                          &entry_out, fips_mode);

    /* ---- Verify results ---- */

    struct ipadb_e_data *ied = &user_ied;

    if (workload) {
        /* The fresh attestation cannot recover the originating WI claims. */
        assert_int_equal(ret, KRB5KDC_ERR_POLICY);
        assert_null(entry_out);
    } else {
        assert_int_equal(ret, 0);
        assert_non_null(entry_out);
        assert_ptr_equal(entry_out->e_data, ied);
    }
    assert_non_null(ied);
    assert_int_equal(ied->magic, IPA_E_DATA_MAGIC);
    assert_non_null(ied->s4u);
    assert_true(ied->s4u->attested);
    assert_non_null(ied->s4u->service_type);
    assert_string_equal(ied->s4u->service_type, "ssh");
    assert_non_null(ied->s4u->auth_methods);
    assert_non_null(ied->s4u->auth_methods[0]);
    assert_string_equal(ied->s4u->auth_methods[0], auth_method);
    assert_null(ied->s4u->auth_methods[1]);
    assert_non_null(ied->s4u->ssh_key_fingerprint);
    assert_string_equal(ied->s4u->ssh_key_fingerprint, "SHA256:AAABBBCCC=");
    assert_non_null(ied->s4u->ssh_client_address);
    assert_string_equal(ied->s4u->ssh_client_address, "192.168.1.100:22");

    if (workload) {
        assert_true(krb5_principal_compare(kctx, workload,
                                           fake_user_entry.princ));
        assert_string_equal(user_ied.entry_dn,
                            "uid=alice,cn=users,cn=accounts,dc=example,dc=com");
        assert_null(g_expected_principal);
    }

    /* ---- Cleanup ---- */

    free(ied->s4u->service_type);
    for (int i = 0; ied->s4u->auth_methods && ied->s4u->auth_methods[i]; i++)
        free(ied->s4u->auth_methods[i]);
    free(ied->s4u->auth_methods);
    free(ied->s4u->ssh_key_fingerprint);
    free(ied->s4u->ssh_client_address);
    /* ied->s4u is stack-allocated (user_s4u) in this test; do not free */
    free(pubkey_line);
    free(user_pubkey_line);  /* user_ssh_key_data.data; zeroed by freeing here */
    free(cert_der);
    EVP_PKEY_free(host_privkey);
    EVP_PKEY_free(user_privkey);
    krb5_free_principal(kctx, fake_user_entry.princ);
    krb5_free_principal(kctx, hint_princ);
    krb5_free_context(kctx);
}

static void test_get_s4u_x509_principal_full_pipeline(void **state)
{
    (void)state;

    run_full_pipeline_test(0, NULL);
}

static void test_get_s4u_x509_principal_full_pipeline_fips(void **state)
{
    (void)state;

    run_full_pipeline_test(1, NULL);
}

void s4u_x509_test_ssh_reuse(krb5_const_principal principal, int fips_mode)
{
    run_full_pipeline_test(fips_mode, principal);
}

/* ------------------------------------------------------------------ *
 * Test: ssh_s4u_verify_context() mismatch path                         *
 *                                                                     *
 * Verifies that supplying a cert whose Subject name differs from the  *
 * S4U2Self hint principal is rejected with                            *
 * KRB5KDC_ERR_CLIENT_NAME_MISMATCH — the core anti-substitution gate.   *
 * ------------------------------------------------------------------ */
static void test_ssh_s4u_verify_context_mismatch(void **state)
{
    (void)state;

    krb5_context kctx = NULL;

    assert_int_equal(krb5_init_context(&kctx), 0);

    /* Build a minimal cert whose Subject name is "alice". */
    X509 *cert = X509_new();

    assert_non_null(cert);
    assert_int_equal(set_cert_name(cert, false, "alice"), 1);

    /* Hint principal is "bob@EXAMPLE.COM" — different from the Subject. */
    krb5_principal hint = NULL;

    assert_int_equal(krb5_parse_name(kctx, "bob@EXAMPLE.COM", &hint), 0);

    krb5_db_entry *entry_out = NULL;
    const struct ipa_s4u_cert_handler *handler = find_handler("ssh");
    krb5_error_code ret = handler->verify_context(kctx, handler, cert, hint,
                                                  KRB5_KDB_FLAG_CLIENT,
                                                  NULL, &entry_out);

    assert_int_equal(ret, KRB5KDC_ERR_CLIENT_NAME_MISMATCH);
    assert_null(entry_out);

    X509_free(cert);
    krb5_free_principal(kctx, hint);
    krb5_free_context(kctx);
}

const struct CMUnitTest *
s4u_x509_ssh_tests(size_t *count)
{
    static const struct CMUnitTest tests[] = {
        /* d2i_SSH_AUTHN_CONTEXT */
        cmocka_unit_test(test_parse_authn_info_full),
        cmocka_unit_test(test_parse_authn_info_no_optionals),
        cmocka_unit_test(test_parse_authn_info_bad_version),
        /* parse_openssh_pubkey */
        cmocka_unit_test(test_parse_openssh_pubkey_ed25519),
        cmocka_unit_test(test_parse_openssh_pubkey_bad_type),
        cmocka_unit_test(test_parse_openssh_pubkey_no_space),
        /* ssh_s4u_verify_context */
        cmocka_unit_test(test_ssh_s4u_verify_context_mismatch),
        /* ipadb_get_s4u_x509_principal */
        cmocka_unit_test(test_get_s4u_x509_principal_full_pipeline),
        cmocka_unit_test(test_get_s4u_x509_principal_full_pipeline_fips),
    };

    *count = sizeof(tests) / sizeof(tests[0]);
    return tests;
}

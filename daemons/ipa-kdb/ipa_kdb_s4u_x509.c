/*
 * MIT Kerberos KDC database backend for FreeIPA
 *
 * S4U2Self X.509 attestation certificate verification.
 *
 * Authors: Alexander Bokovoy <abokovoy@redhat.com>
 *
 * Copyright (C) 2026  Red Hat, Inc.
 * see file 'COPYING' for use and warranty information
 *
 * This program is free software you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "config.h"

#ifdef BUILD_IPA_S4U_X509

#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <time.h>
#include <arpa/inet.h>

#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>
#include <openssl/bn.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>
#include <openssl/asn1.h>
#include <openssl/asn1t.h>
#include <openssl/ec.h>
#include <openssl/param_build.h>

#include "ipa_kdb.h"
#include "ipa_kdb_claims.h"
#include "ipa_kdb_s4u_x509.h"

ASN1_SEQUENCE(KERBEROS_SERVICE_ISSUER_BINDING) = {
    ASN1_SIMPLE(KERBEROS_SERVICE_ISSUER_BINDING, version,      ASN1_INTEGER),
    ASN1_SIMPLE(KERBEROS_SERVICE_ISSUER_BINDING, service_type, ASN1_UTF8STRING),
    ASN1_SIMPLE(KERBEROS_SERVICE_ISSUER_BINDING, principal,    ASN1_UTF8STRING),
    ASN1_SIMPLE(KERBEROS_SERVICE_ISSUER_BINDING, enctype,      ASN1_INTEGER),
    ASN1_SIMPLE(KERBEROS_SERVICE_ISSUER_BINDING, kvno,         ASN1_INTEGER),
    ASN1_SIMPLE(KERBEROS_SERVICE_ISSUER_BINDING, sig_alg,      X509_ALGOR),
    ASN1_SIMPLE(KERBEROS_SERVICE_ISSUER_BINDING, service_key,  X509_PUBKEY),
    ASN1_SIMPLE(KERBEROS_SERVICE_ISSUER_BINDING, binding,      ASN1_OCTET_STRING),
} ASN1_SEQUENCE_END(KERBEROS_SERVICE_ISSUER_BINDING)

IMPLEMENT_ASN1_FUNCTIONS(KERBEROS_SERVICE_ISSUER_BINDING)

ASN1_SEQUENCE(SSH_AUTHN_CONTEXT) = {
    ASN1_SIMPLE(SSH_AUTHN_CONTEXT, version,          ASN1_INTEGER),
    ASN1_SIMPLE(SSH_AUTHN_CONTEXT, auth_method,      ASN1_UTF8STRING),
    ASN1_SIMPLE(SSH_AUTHN_CONTEXT, session_id,       ASN1_OCTET_STRING),
    ASN1_EXP_OPT(SSH_AUTHN_CONTEXT, key_fingerprint, ASN1_UTF8STRING, 0),
    ASN1_EXP_OPT(SSH_AUTHN_CONTEXT, client_address,  ASN1_UTF8STRING, 1),
} ASN1_SEQUENCE_END(SSH_AUTHN_CONTEXT)

IMPLEMENT_ASN1_FUNCTIONS(SSH_AUTHN_CONTEXT)

ASN1_SEQUENCE(OIDC_AUTHN_CONTEXT) = {
    ASN1_SIMPLE(OIDC_AUTHN_CONTEXT, version,           ASN1_INTEGER),
    ASN1_SIMPLE(OIDC_AUTHN_CONTEXT, issuer,            ASN1_UTF8STRING),
    ASN1_OPT(OIDC_AUTHN_CONTEXT,   client_id,          ASN1_UTF8STRING),
    ASN1_SIMPLE(OIDC_AUTHN_CONTEXT, access_token_hash, ASN1_OCTET_STRING),
    /* ASN1_SEQUENCE_OF_OPT sets ASN1_TFLG_SEQUENCE_OF|ASN1_TFLG_OPTIONAL so
     * the template decoder builds a STACK_OF(ASN1_UTF8STRING).  Using plain
     * ASN1_OPT(*, ASN1_SEQUENCE_ANY) would omit the SEQUENCE_OF flag and
     * cause d2i_OIDC_AUTHN_CONTEXT() to return NULL when amr_values is
     * present.  ASN1_TYPE_it is not exposed by OpenSSL, so the element type
     * must be the concrete ASN1_UTF8STRING. */
    ASN1_SEQUENCE_OF_OPT(OIDC_AUTHN_CONTEXT, amr_values, ASN1_UTF8STRING),
    ASN1_EXP_OPT(OIDC_AUTHN_CONTEXT, client_address,  ASN1_UTF8STRING, 0),
} ASN1_SEQUENCE_END(OIDC_AUTHN_CONTEXT)

IMPLEMENT_ASN1_FUNCTIONS(OIDC_AUTHN_CONTEXT)

/* Clear string storage before the ASN.1 allocator releases it, including
 * recursive cleanup after a partially decoded object fails. */
static void
clear_workload_string(ASN1_STRING *value)
{
    if (value && ASN1_STRING_length(value) > 0)
        OPENSSL_cleanse((void *)ASN1_STRING_get0_data(value),
                        ASN1_STRING_length(value));
}

static int
workload_metadata_entry_cb(int operation, ASN1_VALUE **value,
                           const ASN1_ITEM *item, void *arg)
{
    if (operation == ASN1_OP_FREE_PRE && *value) {
        WORKLOAD_METADATA_ENTRY *entry = (WORKLOAD_METADATA_ENTRY *)*value;

        clear_workload_string(entry->key);
        clear_workload_string(entry->value);
    }
    return 1;
}

ASN1_SEQUENCE_cb(WORKLOAD_METADATA_ENTRY, workload_metadata_entry_cb) = {
    ASN1_SIMPLE(WORKLOAD_METADATA_ENTRY, key, ASN1_UTF8STRING),
    ASN1_SIMPLE(WORKLOAD_METADATA_ENTRY, value, ASN1_UTF8STRING),
} ASN1_SEQUENCE_END_cb(WORKLOAD_METADATA_ENTRY, WORKLOAD_METADATA_ENTRY)

IMPLEMENT_ASN1_FUNCTIONS(WORKLOAD_METADATA_ENTRY)

ASN1_ITEM_TEMPLATE(WORKLOAD_METADATA) =
    ASN1_EX_TEMPLATE_TYPE(ASN1_TFLG_SEQUENCE_OF, 0, WORKLOAD_METADATA,
                          WORKLOAD_METADATA_ENTRY)
ASN1_ITEM_TEMPLATE_END(WORKLOAD_METADATA)

IMPLEMENT_ASN1_FUNCTIONS(WORKLOAD_METADATA)

static int
workload_identity_context_cb(int operation, ASN1_VALUE **value,
                             const ASN1_ITEM *item, void *arg)
{
    if (operation == ASN1_OP_FREE_PRE && *value) {
        WORKLOAD_IDENTITY_CONTEXT *context =
            (WORKLOAD_IDENTITY_CONTEXT *)*value;

        clear_workload_string(context->oauth2_token);
    }
    return 1;
}

ASN1_SEQUENCE_cb(WORKLOAD_IDENTITY_CONTEXT, workload_identity_context_cb) = {
    ASN1_SIMPLE(WORKLOAD_IDENTITY_CONTEXT, version, ASN1_INTEGER),
    ASN1_SIMPLE(WORKLOAD_IDENTITY_CONTEXT, oauth2_token, ASN1_OCTET_STRING),
    ASN1_SIMPLE(WORKLOAD_IDENTITY_CONTEXT, service_request_id, ASN1_UTF8STRING),
    ASN1_EXP_OPT(WORKLOAD_IDENTITY_CONTEXT, metadata, WORKLOAD_METADATA, 0),
} ASN1_SEQUENCE_END_cb(WORKLOAD_IDENTITY_CONTEXT, WORKLOAD_IDENTITY_CONTEXT)

IMPLEMENT_ASN1_FUNCTIONS(WORKLOAD_IDENTITY_CONTEXT)

static bool
workload_text_valid(const ASN1_STRING *value, bool allow_empty)
{
    const unsigned char *data;
    int len, offset = 0;

    if (!value)
        return false;
    len = ASN1_STRING_length(value);
    if (len < 0 || len > WORKLOAD_CONTEXT_MAX_PLAINTEXT ||
        (!allow_empty && len == 0))
        return false;
    data = ASN1_STRING_get0_data(value);
    while (offset < len) {
        unsigned long character;
        int consumed = UTF8_getc(data + offset, len - offset, &character);

        if (consumed <= 0 || character == 0 || character > 0x10ffff ||
            (character >= 0xd800 && character <= 0xdfff))
            return false;
        offset += consumed;
    }
    return true;
}

static int
workload_metadata_key_cmp(const void *left, const void *right)
{
    const WORKLOAD_METADATA_ENTRY *a = *(WORKLOAD_METADATA_ENTRY *const *)left;
    const WORKLOAD_METADATA_ENTRY *b = *(WORKLOAD_METADATA_ENTRY *const *)right;

    return ASN1_STRING_cmp(a->key, b->key);
}

bool
workload_metadata_valid(const WORKLOAD_METADATA *metadata)
{
    WORKLOAD_METADATA_ENTRY **entries;
    int count, encoded_len;
    bool valid = false;

    if (!metadata)
        return true;
    count = sk_WORKLOAD_METADATA_ENTRY_num(metadata);
    /* An entry with a one-byte key and empty value takes seven DER bytes. */
    if (count < 0 || count > WORKLOAD_CONTEXT_MAX_PLAINTEXT / 7)
        return false;
    encoded_len = i2d_WORKLOAD_METADATA(metadata, NULL);
    if (encoded_len <= 0 || encoded_len > WORKLOAD_CONTEXT_MAX_PLAINTEXT)
        return false;
    if (count == 0)
        return true;
    entries = calloc(count, sizeof(*entries));
    if (!entries)
        return false;
    for (int i = 0; i < count; i++) {
        entries[i] = sk_WORKLOAD_METADATA_ENTRY_value(metadata, i);
        if (!entries[i] ||
            !workload_text_valid(entries[i]->key, false) ||
            !workload_text_valid(entries[i]->value, true))
            goto done;
    }
    qsort(entries, count, sizeof(*entries), workload_metadata_key_cmp);
    for (int i = 1; i < count; i++) {
        if (workload_metadata_key_cmp(&entries[i - 1], &entries[i]) == 0)
            goto done;
    }
    valid = true;
done:
    free(entries);
    return valid;
}

ASN1_SEQUENCE(WORKLOAD_GCM_PARAMETERS) = {
    ASN1_SIMPLE(WORKLOAD_GCM_PARAMETERS, nonce, ASN1_OCTET_STRING),
    /* RFC 5084 defaults to 12 bytes if absent; our profile requires 16. */
    ASN1_OPT(WORKLOAD_GCM_PARAMETERS, icv_len, ASN1_INTEGER),
} ASN1_SEQUENCE_END(WORKLOAD_GCM_PARAMETERS)

IMPLEMENT_ASN1_FUNCTIONS(WORKLOAD_GCM_PARAMETERS)

ASN1_SEQUENCE(ENCRYPTED_WORKLOAD_CONTEXT) = {
    ASN1_SIMPLE(ENCRYPTED_WORKLOAD_CONTEXT, version, ASN1_INTEGER),
    ASN1_SIMPLE(ENCRYPTED_WORKLOAD_CONTEXT, algorithm, X509_ALGOR),
    ASN1_SIMPLE(ENCRYPTED_WORKLOAD_CONTEXT, encrypted_data, ASN1_OCTET_STRING),
} ASN1_SEQUENCE_END(ENCRYPTED_WORKLOAD_CONTEXT)

IMPLEMENT_ASN1_FUNCTIONS(ENCRYPTED_WORKLOAD_CONTEXT)

bool
workload_identity_context_valid(const WORKLOAD_IDENTITY_CONTEXT *context)
{
    uint64_t version;
    const unsigned char *token;
    int token_len, encoded_len;

    if (!context || !context->version ||
        !ASN1_INTEGER_get_uint64(&version, context->version) || version != 1 ||
        !workload_text_valid(context->oauth2_token, false) ||
        !workload_text_valid(context->service_request_id, false) ||
        !workload_metadata_valid(context->metadata))
        return false;
    token = ASN1_STRING_get0_data(context->oauth2_token);
    token_len = ASN1_STRING_length(context->oauth2_token);
    if (token_len >= 7 && strncasecmp((const char *)token, "Bearer ", 7) == 0)
        return false;
    encoded_len = i2d_WORKLOAD_IDENTITY_CONTEXT(context, NULL);
    return encoded_len > 0 && encoded_len <= WORKLOAD_CONTEXT_MAX_PLAINTEXT;
}

WORKLOAD_IDENTITY_CONTEXT *
decode_workload_identity_context(const unsigned char *data, size_t len)
{
    const unsigned char *p = data;
    WORKLOAD_IDENTITY_CONTEXT *context = NULL;
    unsigned char *canonical = NULL;
    int canonical_len = 0;

    if (!data || len == 0 || len > WORKLOAD_CONTEXT_MAX_PLAINTEXT)
        return NULL;
    context = d2i_WORKLOAD_IDENTITY_CONTEXT(NULL, &p, len);
    if (!context || p != data + len || !workload_identity_context_valid(context))
        goto invalid;
    canonical_len = i2d_WORKLOAD_IDENTITY_CONTEXT(context, &canonical);
    if (canonical_len <= 0 || (size_t)canonical_len != len ||
        memcmp(data, canonical, len) != 0)
        goto invalid;
    OPENSSL_clear_free(canonical, canonical_len);
    return context;

invalid:
    OPENSSL_clear_free(canonical, canonical_len > 0 ? canonical_len : 0);
    WORKLOAD_IDENTITY_CONTEXT_free(context);
    return NULL;
}

/* Only copy strings that have passed workload_text_valid(). */
static char *
workload_text_copy(const ASN1_STRING *value)
{
    size_t len = ASN1_STRING_length(value);
    char *copy = malloc(len + 1);

    if (!copy)
        return NULL;
    if (len > 0)
        memcpy(copy, ASN1_STRING_get0_data(value), len);
    copy[len] = '\0';
    return copy;
}

static void
workload_text_free(char *value)
{
    if (!value)
        return;
    OPENSSL_cleanse(value, strlen(value) + 1);
    free(value);
}

void
workload_identity_context_free(struct ipadb_workload_identity_context *context)
{
    if (!context)
        return;

    workload_text_free(context->oauth2_token);
    free(context->service_request_id);
    for (size_t i = 0; context->metadata && context->metadata[i]; i++) {
        struct ipadb_workload_metadata_entry *entry = context->metadata[i];

        workload_text_free(entry->key);
        workload_text_free(entry->value);
        free(entry);
    }
    free(context->metadata);
    free(context);
}

krb5_error_code
workload_identity_context_parse(
    const WORKLOAD_IDENTITY_CONTEXT *asn1_context,
    struct ipadb_workload_identity_context **context_out)
{
    struct ipadb_workload_identity_context *context;

    *context_out = NULL;
    if (!workload_identity_context_valid(asn1_context))
        return KRB5KDC_ERR_PREAUTH_FAILED;

    context = calloc(1, sizeof(*context));
    if (!context)
        return ENOMEM;
    context->oauth2_token = workload_text_copy(asn1_context->oauth2_token);
    if (!context->oauth2_token)
        goto nomem;
    context->service_request_id =
        workload_text_copy(asn1_context->service_request_id);
    if (!context->service_request_id)
        goto nomem;

    if (asn1_context->metadata)
        context->metadata_count =
            sk_WORKLOAD_METADATA_ENTRY_num(asn1_context->metadata);
    context->metadata = calloc(context->metadata_count + 1,
                                sizeof(*context->metadata));
    if (!context->metadata)
        goto nomem;
    for (size_t i = 0; i < context->metadata_count; i++) {
        const WORKLOAD_METADATA_ENTRY *asn1_entry =
            sk_WORKLOAD_METADATA_ENTRY_value(asn1_context->metadata, i);
        struct ipadb_workload_metadata_entry *entry = calloc(1, sizeof(*entry));

        if (!entry)
            goto nomem;
        context->metadata[i] = entry;
        entry->key = workload_text_copy(asn1_entry->key);
        if (!entry->key)
            goto nomem;
        entry->value = workload_text_copy(asn1_entry->value);
        if (!entry->value)
            goto nomem;
    }

    *context_out = context;
    return 0;

nomem:
    workload_identity_context_free(context);
    return ENOMEM;
}

typedef struct {
    ASN1_TIME *not_before;
    ASN1_TIME *not_after;
} WORKLOAD_CONTEXT_VALIDITY;

ASN1_SEQUENCE(WORKLOAD_CONTEXT_VALIDITY) = {
    ASN1_SIMPLE(WORKLOAD_CONTEXT_VALIDITY, not_before, ASN1_TIME),
    ASN1_SIMPLE(WORKLOAD_CONTEXT_VALIDITY, not_after, ASN1_TIME),
} static_ASN1_SEQUENCE_END(WORKLOAD_CONTEXT_VALIDITY)

typedef struct {
    ASN1_INTEGER *version;
    X509_ALGOR *algorithm;
    ASN1_OCTET_STRING *issuer_binding;
    ASN1_INTEGER *serial;
    WORKLOAD_CONTEXT_VALIDITY *validity;
    X509_NAME *subject;
    ASN1_OCTET_STRING *san;
} WORKLOAD_CONTEXT_AAD;

ASN1_SEQUENCE(WORKLOAD_CONTEXT_AAD) = {
    ASN1_SIMPLE(WORKLOAD_CONTEXT_AAD, version, ASN1_INTEGER),
    ASN1_SIMPLE(WORKLOAD_CONTEXT_AAD, algorithm, X509_ALGOR),
    ASN1_SIMPLE(WORKLOAD_CONTEXT_AAD, issuer_binding, ASN1_OCTET_STRING),
    ASN1_SIMPLE(WORKLOAD_CONTEXT_AAD, serial, ASN1_INTEGER),
    ASN1_SIMPLE(WORKLOAD_CONTEXT_AAD, validity, WORKLOAD_CONTEXT_VALIDITY),
    ASN1_SIMPLE(WORKLOAD_CONTEXT_AAD, subject, X509_NAME),
    ASN1_SIMPLE(WORKLOAD_CONTEXT_AAD, san, ASN1_OCTET_STRING),
} static_ASN1_SEQUENCE_END(WORKLOAD_CONTEXT_AAD)

/* ------------------------------------------------------------------ *
 * id-pkinit-san (1.3.6.1.5.2.2) PKINIT Subject Alternative Name     *
 *                                                                      *
 * KRB5PrincipalName ::= SEQUENCE {                                    *
 *     realm [0] EXPLICIT GeneralString,                               *
 *     principalName [1] EXPLICIT PrincipalName                        *
 * }                                                                   *
 * PrincipalName ::= SEQUENCE {                                        *
 *     name-type   [0] EXPLICIT INTEGER,                               *
 *     name-string [1] EXPLICIT SEQUENCE OF GeneralString              *
 * }                                                                   *
 * ------------------------------------------------------------------ */
typedef struct {
    ASN1_INTEGER *type;
    STACK_OF(ASN1_GENERALSTRING) *components;
} S4U_PRINCIPAL_NAME;

ASN1_SEQUENCE(S4U_PRINCIPAL_NAME) = {
    ASN1_EXP(S4U_PRINCIPAL_NAME, type, ASN1_INTEGER, 0),
    ASN1_EXP_SEQUENCE_OF(S4U_PRINCIPAL_NAME, components, ASN1_GENERALSTRING, 1),
} static_ASN1_SEQUENCE_END(S4U_PRINCIPAL_NAME)

typedef struct {
    ASN1_GENERALSTRING *realm;
    S4U_PRINCIPAL_NAME *name;
} S4U_KRB5_PRINCIPAL_NAME;

ASN1_SEQUENCE(S4U_KRB5_PRINCIPAL_NAME) = {
    ASN1_EXP(S4U_KRB5_PRINCIPAL_NAME, realm, ASN1_GENERALSTRING, 0),
    ASN1_EXP(S4U_KRB5_PRINCIPAL_NAME, name, S4U_PRINCIPAL_NAME, 1),
} static_ASN1_SEQUENCE_END(S4U_KRB5_PRINCIPAL_NAME)

/* Set a length-counted view borrowed from the decoded SAN. */
static bool
san_string_to_krb5_data(const ASN1_GENERALSTRING *str, krb5_data *data)
{
    const unsigned char *bytes = ASN1_STRING_get0_data(str);
    int len = ASN1_STRING_length(str);

    if (!bytes || len <= 0 || memchr(bytes, '\0', (size_t)len))
        return false;

    data->magic = KV5M_DATA;
    data->length = (unsigned int)len;
    data->data = (char *)bytes;
    return true;
}

static krb5_error_code
parse_krb5_principal_name(krb5_context kcontext, const ASN1_STRING *seq,
                          krb5_principal *princ_out)
{
    const unsigned char *der = ASN1_STRING_get0_data(seq);
    const unsigned char *p = der;
    const ASN1_ITEM *item = ASN1_ITEM_rptr(S4U_KRB5_PRINCIPAL_NAME);
    int len = ASN1_STRING_length(seq);
    S4U_KRB5_PRINCIPAL_NAME *san = NULL;
    /* As before, look up the name as an ordinary Kerberos principal. */
    krb5_principal_data principal = {
        .magic = KV5M_PRINCIPAL,
        .type = KRB5_NT_PRINCIPAL,
    };
    krb5_error_code ret = KRB5KDC_ERR_PREAUTH_FAILED;

    if (!der || len <= 0)
        goto out;

    san = (S4U_KRB5_PRINCIPAL_NAME *)ASN1_item_d2i(NULL, &p, len, item);
    if (!san || p != der + len ||
        !san_string_to_krb5_data(san->realm, &principal.realm))
        goto out;

    principal.length = sk_ASN1_GENERALSTRING_num(san->name->components);
    if (principal.length <= 0)
        goto out;

    principal.data = calloc(principal.length, sizeof(*principal.data));
    if (!principal.data) {
        ret = ENOMEM;
        goto out;
    }

    for (int i = 0; i < principal.length; i++) {
        const ASN1_GENERALSTRING *comp =
            sk_ASN1_GENERALSTRING_value(san->name->components, i);
        if (!san_string_to_krb5_data(comp, &principal.data[i]))
            goto out;
    }

    /* Copy the fields directly: '@', '/' and '\\' are not syntax here. */
    ret = krb5_copy_principal(kcontext, &principal, princ_out);

out:
    free(principal.data);
    ASN1_item_free((ASN1_VALUE *)san, item);
    return ret;
}

/*
 * Extract the Kerberos principal from the id-pkinit-san OtherName in the
 * cert's SubjectAltName extension.
 *
 * Returns 0 and sets *princ_out on success; caller must free with
 * krb5_free_principal().  Returns KRB5_KDB_NOENTRY if absent, or an error
 * if the SAN cannot be read.
 */
krb5_error_code
cert_get_pkinit_san_principal(krb5_context kcontext, X509 *cert,
                              krb5_principal *princ_out)
{
    STACK_OF(GENERAL_NAME) *sans = NULL;
    ASN1_OBJECT *oid = NULL;
    const ASN1_STRING *seq = NULL;
    krb5_error_code ret = KRB5_KDB_NOENTRY;
    int status;

    sans = X509_get_ext_d2i(cert, NID_subject_alt_name, &status, NULL);
    if (!sans)
        return status == -1 ? KRB5_KDB_NOENTRY : KRB5KDC_ERR_PREAUTH_FAILED;

    oid = OBJ_txt2obj(OID_PKINIT_SAN, 1);
    if (!oid) {
        ret = KRB5KDC_ERR_PREAUTH_FAILED;
        goto out;
    }

    for (int i = 0; i < sk_GENERAL_NAME_num(sans); i++) {
        GENERAL_NAME *gn = sk_GENERAL_NAME_value(sans, i);
        if (gn->type != GEN_OTHERNAME)
            continue;

        OTHERNAME *oname = gn->d.otherName;
        if (OBJ_cmp(oname->type_id, oid) != 0)
            continue;

        /* oname->value->value.sequence contains KRB5PrincipalName DER */
        if (seq || oname->value->type != V_ASN1_SEQUENCE ||
            !oname->value->value.sequence) {
            ret = KRB5KDC_ERR_PREAUTH_FAILED;
            goto out;
        }
        seq = oname->value->value.sequence;
    }

    if (seq)
        ret = parse_krb5_principal_name(kcontext, seq, princ_out);

out:
    ASN1_OBJECT_free(oid);
    sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);
    return ret;
}

/* ------------------------------------------------------------------ *
 * Locate a named extension in an X.509 cert and return its value bytes.
 * The returned pointer is into the cert's internal storage (not allocated).
 * ------------------------------------------------------------------ */
static int cert_get_extension(const X509 *cert, const char *oid_str,
                              const unsigned char **data_out, size_t *len_out)
{
    ASN1_OBJECT *obj = OBJ_txt2obj(oid_str, 1 /* require dotted form */);
    if (!obj)
        return -1;

    int idx = X509_get_ext_by_OBJ(cert, obj, -1);
    ASN1_OBJECT_free(obj);
    if (idx < 0)
        return -1;

    const STACK_OF(X509_EXTENSION) *exts = X509_get0_extensions(cert);
    X509_EXTENSION *ext = sk_X509_EXTENSION_value(exts, idx);
    if (!ext)
        return -1;

    const ASN1_OCTET_STRING *val = X509_EXTENSION_get_data(ext);
    if (!val)
        return -1;

    *data_out = ASN1_STRING_get0_data(val);
    *len_out  = (size_t)ASN1_STRING_length(val);
    return 0;
}

/* Strict lookup for the encrypted context and its authenticated metadata. */
static const ASN1_OCTET_STRING *
cert_get_unique_extension(X509 *cert, const char *oid)
{
    ASN1_OBJECT *obj = OBJ_txt2obj(oid, 1);
    int idx;

    if (!obj)
        return NULL;
    idx = X509_get_ext_by_OBJ(cert, obj, -1);
    if (idx >= 0 && X509_get_ext_by_OBJ(cert, obj, idx) >= 0)
        idx = -1;
    ASN1_OBJECT_free(obj);
    return idx < 0 ? NULL : X509_EXTENSION_get_data(X509_get_ext(cert, idx));
}

int
encode_workload_context_aad(X509 *cert, ENCRYPTED_WORKLOAD_CONTEXT *envelope,
                            unsigned char **out)
{
    const ASN1_OCTET_STRING *issuer_binding =
        cert_get_unique_extension(cert, OID_KERBEROS_SERVICE_ISSUER_BINDING);
    const ASN1_OCTET_STRING *san =
        cert_get_unique_extension(cert, "2.5.29.17");
    ASN1_OCTET_STRING *empty_san = NULL;
    int len = -1;

    *out = NULL;
    if (!issuer_binding)
        return -1;
    if (!san) {
        /* A missing SAN is supported by the existing Subject-name fallback,
         * but duplicate SAN extensions must not be mistaken for absence. */
        if (X509_get_ext_by_NID(cert, NID_subject_alt_name, -1) >= 0)
            return -1;
        empty_san = ASN1_OCTET_STRING_new();
        if (!empty_san)
            return -1;
        san = empty_san;
    }
    WORKLOAD_CONTEXT_VALIDITY validity = {
        .not_before = (ASN1_TIME *)X509_get0_notBefore(cert),
        .not_after = (ASN1_TIME *)X509_get0_notAfter(cert),
    };
    WORKLOAD_CONTEXT_AAD aad = {
        .version = envelope->version,
        .algorithm = envelope->algorithm,
        .issuer_binding = (ASN1_OCTET_STRING *)issuer_binding,
        .serial = X509_get_serialNumber(cert),
        .validity = &validity,
        .subject = (X509_NAME *)X509_get_subject_name(cert),
        .san = (ASN1_OCTET_STRING *)san,
    };
    len = ASN1_item_i2d((const ASN1_VALUE *)&aad, out,
                         ASN1_ITEM_rptr(WORKLOAD_CONTEXT_AAD));
    ASN1_OCTET_STRING_free(empty_san);
    return len;
}

static void
free_workload_identity_context(void *context)
{
    WORKLOAD_IDENTITY_CONTEXT_free(context);
}

krb5_error_code
decrypt_workload_identity_context(
    X509 *cert, const unsigned char key[WORKLOAD_ENCRYPTION_KEY_LEN],
    WORKLOAD_IDENTITY_CONTEXT **context_out)
{
    const ASN1_OCTET_STRING *extension =
        cert_get_unique_extension(cert, OID_WORKLOAD_IDENTITY_CONTEXT);
    const ASN1_OBJECT *algorithm = NULL;
    const void *parameters = NULL;
    const unsigned char *der, *p, *params_der, *encrypted;
    ENCRYPTED_WORKLOAD_CONTEXT *envelope = NULL;
    WORKLOAD_GCM_PARAMETERS *gcm = NULL;
    EVP_CIPHER_CTX *cipher = NULL;
    unsigned char *canonical = NULL, *canonical_params = NULL;
    unsigned char *aad = NULL, *plaintext = NULL;
    int len, canonical_len, params_len, params_type, ciphertext_len;
    int aad_len, out_len = 0, final_len = 0;
    size_t plaintext_size = 0;
    krb5_error_code ret = KRB5KDC_ERR_PREAUTH_FAILED;

    *context_out = NULL;
    if (!extension)
        goto done;
    len = ASN1_STRING_length(extension);
    if (len <= 0 || len > WORKLOAD_CONTEXT_MAX_PLAINTEXT + 256)
        goto done;
    der = ASN1_STRING_get0_data(extension);
    p = der;
    envelope = d2i_ENCRYPTED_WORKLOAD_CONTEXT(NULL, &p, len);
    if (!envelope || p != der + len ||
        ASN1_INTEGER_get(envelope->version) != 0)
        goto done;
    canonical_len = i2d_ENCRYPTED_WORKLOAD_CONTEXT(envelope, &canonical);
    if (canonical_len != len || memcmp(der, canonical, len) != 0)
        goto done;
    X509_ALGOR_get0(&algorithm, &params_type, &parameters, envelope->algorithm);
    if (OBJ_obj2nid(algorithm) != NID_aes_256_gcm ||
        params_type != V_ASN1_SEQUENCE || !parameters)
        goto done;
    params_len = ASN1_STRING_length(parameters);
    params_der = ASN1_STRING_get0_data(parameters);
    p = params_der;
    gcm = d2i_WORKLOAD_GCM_PARAMETERS(NULL, &p, params_len);
    if (!gcm || p != params_der + params_len || !gcm->icv_len ||
        ASN1_INTEGER_get(gcm->icv_len) != WORKLOAD_GCM_TAG_LEN ||
        ASN1_STRING_length(gcm->nonce) != WORKLOAD_GCM_NONCE_LEN)
        goto done;
    canonical_len = i2d_WORKLOAD_GCM_PARAMETERS(gcm, &canonical_params);
    if (canonical_len != params_len ||
        memcmp(params_der, canonical_params, params_len) != 0)
        goto done;

    len = ASN1_STRING_length(envelope->encrypted_data);
    if (len < WORKLOAD_GCM_TAG_LEN ||
        len > WORKLOAD_CONTEXT_MAX_PLAINTEXT + WORKLOAD_GCM_TAG_LEN)
        goto done;
    ciphertext_len = len - WORKLOAD_GCM_TAG_LEN;
    encrypted = ASN1_STRING_get0_data(envelope->encrypted_data);
    aad_len = encode_workload_context_aad(cert, envelope, &aad);
    if (aad_len <= 0)
        goto done;
    /* Allocate even for empty plaintext: GCM finalization still needs a
     * writable buffer, and authentication must never be skipped. */
    plaintext_size = ciphertext_len ? (size_t)ciphertext_len : 1;
    plaintext = OPENSSL_zalloc(plaintext_size);
    cipher = EVP_CIPHER_CTX_new();
    if (!plaintext || !cipher) {
        ret = ENOMEM;
        goto done;
    }
    if (EVP_DecryptInit_ex(cipher, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(cipher, EVP_CTRL_GCM_SET_IVLEN,
                             WORKLOAD_GCM_NONCE_LEN, NULL) != 1 ||
        EVP_DecryptInit_ex(cipher, NULL, NULL, key,
                            ASN1_STRING_get0_data(gcm->nonce)) != 1 ||
        EVP_DecryptUpdate(cipher, NULL, &out_len, aad, aad_len) != 1)
        goto done;
    out_len = 0;
    if (ciphertext_len &&
        EVP_DecryptUpdate(cipher, plaintext, &out_len,
                            encrypted, ciphertext_len) != 1)
        goto done;
    if (EVP_CIPHER_CTX_ctrl(cipher, EVP_CTRL_GCM_SET_TAG, WORKLOAD_GCM_TAG_LEN,
                             (void *)(encrypted + ciphertext_len)) != 1 ||
        EVP_DecryptFinal_ex(cipher, plaintext + out_len, &final_len) != 1 ||
        out_len + final_len != ciphertext_len)
        goto done;

    *context_out = decode_workload_identity_context(plaintext, ciphertext_len);
    if (*context_out)
        ret = 0;
done:
    OPENSSL_clear_free(plaintext, plaintext_size);
    OPENSSL_free(aad);
    OPENSSL_free(canonical);
    OPENSSL_free(canonical_params);
    EVP_CIPHER_CTX_free(cipher);
    WORKLOAD_GCM_PARAMETERS_free(gcm);
    ENCRYPTED_WORKLOAD_CONTEXT_free(envelope);
    return ret;
}

static int cert_time_cmp(const ASN1_TIME *value, time_t now)
{
    /* Match the RFC 5280 format required by X509_cmp_current_time(). */
    if (!value)
        return -2;

    int type = ASN1_STRING_type(value);
    int len = ASN1_STRING_length(value);
    const unsigned char *data = ASN1_STRING_get0_data(value);

    if (!data ||
        !((type == V_ASN1_UTCTIME && len == 13) ||
          (type == V_ASN1_GENERALIZEDTIME && len == 15)) ||
        data[len - 1] != 'Z')
        return -2;

    for (int i = 0; i < len - 1; i++) {
        if (data[i] < '0' || data[i] > '9')
            return -2;
    }

    return ASN1_TIME_cmp_time_t(value, now);
}

bool cert_is_current(const X509 *cert, time_t now)
{
    if (now == (time_t)-1)
        return false;

    int start = cert_time_cmp(X509_get0_notBefore(cert), now);
    int end = cert_time_cmp(X509_get0_notAfter(cert), now);

    /* -2 means malformed time. Accept notBefore but exclude notAfter. */
    return (start == -1 || start == 0) && end == 1;
}

/* ------------------------------------------------------------------ *
 * HKDF-SHA256 via OpenSSL 3.x EVP_KDF
 * ------------------------------------------------------------------ */
krb5_error_code
hkdf_sha256(const unsigned char *ikm, size_t ikm_len,
            const char *salt, size_t salt_len,
            const unsigned char *info, size_t info_len,
            unsigned char *out, size_t out_len)
{
    EVP_KDF     *kdf  = NULL;
    EVP_KDF_CTX *kctx = NULL;
    krb5_error_code ret = KRB5KDC_ERR_PREAUTH_FAILED;

    kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf)
        goto done;

    kctx = EVP_KDF_CTX_new(kdf);
    if (!kctx)
        goto done;

    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
                                         "SHA256", 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                          (void *)ikm, ikm_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                          (void *)salt, salt_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                                          (void *)info, info_len),
        OSSL_PARAM_construct_end()
    };

    if (EVP_KDF_derive(kctx, out, out_len, params) <= 0)
        goto done;

    ret = 0;
done:
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    return ret;
}

/*
 * Workload encryption is independent of the signing algorithm. Match
 * crypto.py: principal_UTF8 || NUL || enctype_be32 || kvno_be32.
 */
krb5_error_code
derive_encryption_key(const unsigned char *ikm, size_t ikm_len,
                       const char *principal, krb5_enctype enctype,
                       uint32_t kvno,
                       unsigned char out[WORKLOAD_ENCRYPTION_KEY_LEN])
{
    static const char salt[] = "workload_identity-encryption-v1";
    unsigned char *info = NULL;
    uint32_t enctype_be = htonl((uint32_t)enctype);
    uint32_t kvno_be = htonl(kvno);
    size_t plen, info_len, key_len;
    krb5_error_code ret;

    if (!out)
        return EINVAL;
    OPENSSL_cleanse(out, WORKLOAD_ENCRYPTION_KEY_LEN);
    if (!ikm || !principal || !principal[0] || !kvno)
        return EINVAL;
    switch (enctype) {
    case 17:
    case 19:
        key_len = 16;
        break;
    case 18:
    case 20:
        key_len = 32;
        break;
    default:
        return EINVAL;
    }
    if (ikm_len != key_len)
        return EINVAL;

    plen = strlen(principal);
    if (plen > SIZE_MAX - 9)
        return EINVAL;
    info_len = plen + 9;
    info = malloc(info_len);
    if (!info)
        return ENOMEM;
    memcpy(info, principal, plen + 1);
    memcpy(info + plen + 1, &enctype_be, 4);
    memcpy(info + plen + 5, &kvno_be, 4);
    ret = hkdf_sha256(ikm, ikm_len, salt, sizeof(salt) - 1,
                      info, info_len, out, WORKLOAD_ENCRYPTION_KEY_LEN);
    free(info);
    if (ret)
        OPENSSL_cleanse(out, WORKLOAD_ENCRYPTION_KEY_LEN);
    return ret;
}

/* ------------------------------------------------------------------ *
 * Build the HKDF info field: hostname || '\0' || realm || '\0' || kvno_be32
 * ------------------------------------------------------------------ */
static unsigned char *
build_hkdf_info(const char *hostname, const char *realm, uint32_t kvno,
                size_t *info_len_out)
{
    size_t hlen = strlen(hostname);
    size_t rlen = strlen(realm);
    size_t total = hlen + 1 + rlen + 1 + 4;
    unsigned char *buf = malloc(total);
    if (!buf)
        return NULL;

    unsigned char *p = buf;
    memcpy(p, hostname, hlen); p += hlen;
    *p++ = '\0';
    memcpy(p, realm, rlen);   p += rlen;
    *p++ = '\0';
    uint32_t kvno_be = htonl(kvno);
    memcpy(p, &kvno_be, 4);

    *info_len_out = total;
    return buf;
}

/*
 * NIST P-256 group order n (FIPS 186-4 §D.1.2.3 / SEC2 §2.4.2).
 * Hardcoded to avoid a round-trip through EVP_PKEY_fromdata for parameters.
 * The constant is defined by the curve spec and will never change.
 */
static const unsigned char P256_ORDER[32] = {
    0xFF,0xFF,0xFF,0xFF, 0x00,0x00,0x00,0x00,
    0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,
    0xBC,0xE6,0xFA,0xAD, 0xA7,0x17,0x9E,0x84,
    0xF3,0xB9,0xCA,0xC2, 0xFC,0x63,0x25,0x51
};

/* ------------------------------------------------------------------ *
 * Derive ECDSA P-256 attestation key from a 48-byte HKDF seed.
 *
 * NIST SP 800-56A Rev 3 §5.6.1.2.2: scalar = (raw mod (n_P256 - 1)) + 1
 * ------------------------------------------------------------------ */
static krb5_error_code
derive_p256_attestation_key(const unsigned char *seed, EVP_PKEY **pkey_out)
{
    BN_CTX         *ctx    = NULL;
    BIGNUM         *raw_bn = NULL;
    BIGNUM         *n      = NULL;
    BIGNUM         *nm1    = NULL;
    BIGNUM         *scalar = NULL;
    EC_GROUP       *group  = NULL;
    EC_POINT       *pub_pt = NULL;
    EVP_PKEY       *pkey   = NULL;
    unsigned char   kbytes[32] = { 0 };
    unsigned char   pub_buf[65];
    krb5_error_code ret = KRB5KDC_ERR_PREAUTH_FAILED;

    ctx    = BN_CTX_new();
    raw_bn = BN_bin2bn(seed, 48, NULL);
    n      = BN_bin2bn(P256_ORDER, sizeof(P256_ORDER), NULL);
    nm1    = BN_new();
    scalar = BN_new();
    group  = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);

    if (!ctx || !raw_bn || !n || !nm1 || !scalar || !group) {
        ret = ENOMEM;
        goto cleanup;
    }

    /*
     * raw_bn is derived from a keytab secret via HKDF.  BN_FLG_CONSTTIME
     * requests constant-time arithmetic paths where available (best effort;
     * BN_mod is not guaranteed constant-time in all OpenSSL versions).
     */
    BN_set_flags(raw_bn, BN_FLG_CONSTTIME);

    pub_pt = EC_POINT_new(group);
    if (!pub_pt) {
        ret = ENOMEM;
        goto cleanup;
    }

    /* NIST SP 800-56A Rev 3 §5.6.1.2.2: scalar = (raw mod (n-1)) + 1 */
    if (!BN_copy(nm1, n) ||
        !BN_sub_word(nm1, 1) ||
        !BN_mod(scalar, raw_bn, nm1, ctx) ||
        !BN_add_word(scalar, 1) ||
        BN_bn2binpad(scalar, kbytes, 32) != 32) {
        krb5_klog_syslog(LOG_ERR,
                         "S4U X.509: P-256 scalar reduction failed");
        goto cleanup;
    }

    /* EVP_PKEY_fromdata with only the private key does not auto-derive the
     * public key in OpenSSL 3.x (provider behaviour differs from docs).
     * Compute Q = scalar * G explicitly, then supply both components to
     * EVP_PKEY_fromdata so the pairwise consistency check passes and
     * X509_verify() can use the resulting key.
     */
    {
        BIGNUM         *priv_bn = BN_secure_new();
        OSSL_PARAM_BLD *bld     = NULL;
        OSSL_PARAM     *params  = NULL;
        EVP_PKEY_CTX   *kpctx  = NULL;

        if (priv_bn && BN_bin2bn(kbytes, 32, priv_bn) &&
            EC_POINT_mul(group, pub_pt, priv_bn, NULL, NULL, NULL) &&
            EC_POINT_point2oct(group, pub_pt, POINT_CONVERSION_UNCOMPRESSED,
                               pub_buf, sizeof(pub_buf), NULL) == sizeof(pub_buf) &&
            (bld = OSSL_PARAM_BLD_new()) != NULL &&
            OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                                            "P-256", 0) &&
            OSSL_PARAM_BLD_push_BN_pad(bld, OSSL_PKEY_PARAM_PRIV_KEY,
                                       priv_bn, 32) &&
            OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY,
                                             pub_buf, sizeof(pub_buf)) &&
            (params = OSSL_PARAM_BLD_to_param(bld)) != NULL &&
            (kpctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL)) != NULL &&
            EVP_PKEY_fromdata_init(kpctx) > 0 &&
            EVP_PKEY_fromdata(kpctx, &pkey, EVP_PKEY_KEYPAIR, params) > 0)
            ret = 0;
        else
            krb5_klog_syslog(LOG_ERR,
                             "S4U X.509: P-256 key construction from scalar failed");

        BN_clear_free(priv_bn);
        OSSL_PARAM_BLD_free(bld);
        OSSL_PARAM_free(params);
        EVP_PKEY_CTX_free(kpctx);
    }

cleanup:
    OPENSSL_cleanse(kbytes, sizeof(kbytes));
    OPENSSL_cleanse(pub_buf, sizeof(pub_buf));
    EC_POINT_free(pub_pt);
    EC_GROUP_free(group);
    BN_CTX_free(ctx);
    BN_clear_free(raw_bn);
    BN_clear_free(n);
    BN_clear_free(nm1);
    BN_clear_free(scalar);
    if (ret == 0)
        *pkey_out = pkey;
    else
        EVP_PKEY_free(pkey);
    return ret;
}

/* ------------------------------------------------------------------ *
 * Derive the attestation signing key from the keytab key material.
 *
 * Non-FIPS: Ed25519 from 32-byte HKDF seed
 * FIPS:     ECDSA P-256 using NIST SP 800-56A Rev 3 §5.6.1.2.2
 *           (48-byte HKDF output, reduce mod (n_P256 - 1) + 1)
 * ------------------------------------------------------------------ */
krb5_error_code
derive_attestation_key(const unsigned char *ikm, size_t ikm_len,
                       const char *hkdf_salt,
                       const char *hostname, const char *realm,
                       uint32_t kvno, int fips_mode,
                       EVP_PKEY **pkey_out)
{
    krb5_error_code ret = KRB5KDC_ERR_PREAUTH_FAILED;
    unsigned char   seed[48];
    unsigned char  *info = NULL;
    size_t          info_len = 0;
    EVP_PKEY       *pkey = NULL;

    info = build_hkdf_info(hostname, realm, kvno, &info_len);
    if (!info) {
        ret = ENOMEM;
        goto done;
    }

    ret = hkdf_sha256(ikm, ikm_len,
                      hkdf_salt, strlen(hkdf_salt),
                      info, info_len,
                      seed, fips_mode ? 48 : 32);
    if (ret)
        goto done;

    if (!fips_mode) {
        pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL,
                                             seed, 32);
        if (!pkey) {
            ret = KRB5KDC_ERR_PREAUTH_FAILED;
            goto done;
        }
        ret = 0;
    } else {
        ret = derive_p256_attestation_key(seed, &pkey);
    }

    if (ret == 0)
        *pkey_out = pkey;
    else
        EVP_PKEY_free(pkey);

done:
    free(info);
    OPENSSL_cleanse(seed, sizeof(seed));
    return ret;
}

/* ------------------------------------------------------------------ *
 * Parse one OpenSSH authorized_keys format key into an EVP_PKEY.
 *
 * Format: "<type> <base64-blob> [comment]"
 * The blob is a sequence of uint32-length-prefixed strings.
 *
 * Supported: ecdsa-sha2-nistp256, ssh-ed25519, ssh-rsa
 * ------------------------------------------------------------------ */

static uint32_t read_u32be(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] <<  8) |  (uint32_t)p[3];
}

static const unsigned char *ssh_read_string(const unsigned char *buf,
                                            size_t buflen,
                                            size_t *pos, size_t *slen_out)
{
    if (*pos + 4 > buflen)
        return NULL;
    uint32_t slen = read_u32be(buf + *pos);
    *pos += 4;
    if ((size_t)slen > buflen - *pos)
        return NULL;
    const unsigned char *s = buf + *pos;
    *pos += slen;
    if (slen_out)
        *slen_out = slen;
    return s;
}

static EVP_PKEY *parse_der_spki_pubkey(const unsigned char *data, size_t len)
{
    return d2i_PUBKEY(NULL, &data, (long)len);
}

EVP_PKEY *parse_openssh_pubkey(const unsigned char *data, size_t len)
{
    /*
     * OpenSSH authorized_keys format is text; make a NUL-terminated copy
     * so that strchr() and strlen() work safely on the LDAP berval bytes.
     */
    char *line = strndup((const char *)data, len);
    if (!line)
        return NULL;

    const char *sp = strchr(line, ' ');
    if (!sp) {
        free(line);
        return NULL;
    }

    size_t type_len = (size_t)(sp - line);
    int is_ecdsa_nistp256 = (type_len == 19 &&
                              strncmp(line, "ecdsa-sha2-nistp256", 19) == 0);
    int is_ed25519        = (type_len == 11 &&
                              strncmp(line, "ssh-ed25519", 11) == 0);
    int is_rsa            = (type_len == 7 &&
                              strncmp(line, "ssh-rsa", 7) == 0);

    if (!is_ecdsa_nistp256 && !is_ed25519 && !is_rsa) {
        free(line);
        return NULL;
    }

    const char *b64_start = sp + 1;
    const char *b64_end   = strchr(b64_start, ' ');
    if (!b64_end)
        b64_end = b64_start + strlen(b64_start);
    while (b64_end > b64_start &&
           (b64_end[-1] == '\n' || b64_end[-1] == '\r'))
        b64_end--;

    size_t b64_len = (size_t)(b64_end - b64_start);
    if (!b64_len)
        return NULL;

    /* Upper bound on decoded size */
    size_t blob_alloc = (b64_len / 4 + 1) * 3;
    unsigned char *blob = malloc(blob_alloc);
    if (!blob)
        return NULL;

    int n = EVP_DecodeBlock(blob, (const unsigned char *)b64_start, (int)b64_len);
    if (n < 0) {
        free(blob);
        return NULL;
    }
    int pad = (b64_len > 0 && b64_start[b64_len-1] == '=') +
              (b64_len > 1 && b64_start[b64_len-2] == '=');
    if (n < pad) {
        free(blob);
        return NULL;
    }
    size_t blob_len = (size_t)(n - pad);

    EVP_PKEY *pkey = NULL;
    size_t pos = 0;

    /* Skip the key-type string at the start of the blob */
    if (!ssh_read_string(blob, blob_len, &pos, NULL))
        goto out;

    if (is_ed25519) {
        size_t raw_len = 0;
        const unsigned char *raw = ssh_read_string(blob, blob_len,
                                                    &pos, &raw_len);
        if (!raw || raw_len != 32)
            goto out;
        pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL,
                                            raw, raw_len);
    } else if (is_ecdsa_nistp256) {
        /* Skip curve id ("nistp256") */
        if (!ssh_read_string(blob, blob_len, &pos, NULL))
            goto out;
        size_t pt_len = 0;
        const unsigned char *pt = ssh_read_string(blob, blob_len,
                                                   &pos, &pt_len);
        /* SSH carries the uncompressed EC point (0x04 || x || y) directly */
        if (!pt || !pt_len || pt[0] != 0x04)
            goto out;

        EVP_PKEY_CTX *ec_pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        if (!ec_pctx)
            goto out;

        OSSL_PARAM ec_params[] = {
            OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                             "P-256", 0),
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                              (void *)pt, pt_len),
            OSSL_PARAM_construct_end()
        };

        if (EVP_PKEY_fromdata_init(ec_pctx) <= 0 ||
            EVP_PKEY_fromdata(ec_pctx, &pkey, EVP_PKEY_PUBLIC_KEY,
                              ec_params) <= 0) {
            krb5_klog_syslog(LOG_WARNING,
                             "S4U X.509: failed to construct ECDSA P-256 "
                             "public key from LDAP value");
            pkey = NULL;
        }
        EVP_PKEY_CTX_free(ec_pctx);
    } else if (is_rsa) {
        size_t e_len = 0, n_len = 0;
        const unsigned char *e_bytes = ssh_read_string(blob, blob_len,
                                                        &pos, &e_len);
        const unsigned char *n_bytes = ssh_read_string(blob, blob_len,
                                                        &pos, &n_len);
        if (!e_bytes || !n_bytes)
            goto out;

        BIGNUM *e_bn = BN_bin2bn(e_bytes, (int)e_len, NULL);
        BIGNUM *n_bn = BN_bin2bn(n_bytes, (int)n_len, NULL);
        if (!e_bn || !n_bn) {
            BN_free(e_bn);
            BN_free(n_bn);
            goto out;
        }

        OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
        if (!bld ||
            !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n_bn) ||
            !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e_bn)) {
            OSSL_PARAM_BLD_free(bld);
            BN_free(e_bn);
            BN_free(n_bn);
            goto out;
        }
        OSSL_PARAM *rsa_params = OSSL_PARAM_BLD_to_param(bld);
        OSSL_PARAM_BLD_free(bld);
        BN_free(e_bn);
        BN_free(n_bn);
        if (!rsa_params)
            goto out;

        EVP_PKEY_CTX *rsa_pctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
        if (!rsa_pctx) {
            OSSL_PARAM_free(rsa_params);
            goto out;
        }
        if (EVP_PKEY_fromdata_init(rsa_pctx) <= 0 ||
            EVP_PKEY_fromdata(rsa_pctx, &pkey, EVP_PKEY_PUBLIC_KEY,
                              rsa_params) <= 0) {
            krb5_klog_syslog(LOG_WARNING,
                             "S4U X.509: failed to construct RSA public key "
                             "from LDAP value");
            pkey = NULL;
        }
        EVP_PKEY_CTX_free(rsa_pctx);
        OSSL_PARAM_free(rsa_params);
    }

out:
    free(blob);
    free(line);
    return pkey;
}


/* ------------------------------------------------------------------ *
 * Verify the binding signature.
 *
 * binding_digest = SHA256(serviceKey_SPKI_DER || binding_label ||
 *                         principal_utf8        || uint32be(kvno))
 *
 * For Ed25519 the service signs the raw digest bytes (no inner hash).
 * For ECDSA P-256 the service signs the digest bytes and the verifier
 * hashes them again via EVP_sha256(); both sides must use the same convention.
 * ------------------------------------------------------------------ */
krb5_error_code
verify_binding_signature(EVP_PKEY *derived_key,
                         X509_PUBKEY *spki,
                         const char *principal_str,
                         uint32_t kvno,
                         const char *binding_label,
                         const ASN1_OCTET_STRING *binding)
{
    unsigned char    digest[SHA256_DIGEST_LENGTH];
    unsigned int     digest_len = SHA256_DIGEST_LENGTH;
    uint32_t         kvno_be = htonl(kvno);
    unsigned char   *spki_der = NULL;
    int              spki_len;
    EVP_MD_CTX      *sha_ctx = NULL;
    EVP_MD_CTX      *mdctx = NULL;
    krb5_error_code  ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;

    /* Re-encode the SPKI to get canonical DER for the digest */
    spki_len = i2d_X509_PUBKEY(spki, &spki_der);
    if (spki_len <= 0)
        return KRB5KDC_ERR_CERTIFICATE_MISMATCH;

    sha_ctx = EVP_MD_CTX_new();
    if (!sha_ctx) {
        ret = ENOMEM;
        goto done;
    }
    if (EVP_DigestInit_ex(sha_ctx, EVP_sha256(), NULL) <= 0 ||
        EVP_DigestUpdate(sha_ctx, spki_der, (size_t)spki_len) <= 0 ||
        EVP_DigestUpdate(sha_ctx, binding_label,
                         strlen(binding_label)) <= 0 ||
        EVP_DigestUpdate(sha_ctx, principal_str,
                         strlen(principal_str)) <= 0 ||
        EVP_DigestUpdate(sha_ctx, &kvno_be, 4) <= 0 ||
        EVP_DigestFinal_ex(sha_ctx, digest, &digest_len) <= 0) {
        ret = KRB5KDC_ERR_PREAUTH_FAILED;
        goto done;
    }

    mdctx = EVP_MD_CTX_new();
    if (!mdctx) {
        ret = ENOMEM;
        goto done;
    }

    {
        int key_id = EVP_PKEY_base_id(derived_key);
        const EVP_MD *md = (key_id == EVP_PKEY_ED25519) ? NULL : EVP_sha256();

        if (EVP_DigestVerifyInit(mdctx, NULL, md, NULL, derived_key) <= 0)
            goto done;

        if (EVP_DigestVerify(mdctx,
                              ASN1_STRING_get0_data(binding),
                              (size_t)ASN1_STRING_length(binding),
                              digest, SHA256_DIGEST_LENGTH) == 1)
            ret = 0;
        else
            krb5_klog_syslog(LOG_WARNING,
                             "S4U X.509: binding signature verification failed");
    }

done:
    EVP_MD_CTX_free(sha_ctx);
    EVP_MD_CTX_free(mdctx);
    OPENSSL_free(spki_der);
    return ret;
}

/* ------------------------------------------------------------------ *
 * Service type handler table                                          *
 *                                                                     *
 * Each handler bundles the per-service-type constants and callbacks   *
 * so the common verification pipeline can dispatch without knowing    *
 * the service type at compile time.                                   *
 *                                                                     *
 * Generic handler (service_type = NULL):                              *
 *   Matches any service type not explicitly registered.  hkdf_salt    *
 *   and binding_label are derived at runtime as                       *
 *   "<serviceType>-attestation-v1" and                                *
 *   "<serviceType>-attestation-binding-v1".                           *
 *   Uses ipaKrbServiceAttestationKey (DER-encoded SPKI, binary).      *
 * ------------------------------------------------------------------ */

/* Forward declarations */
static krb5_error_code ssh_s4u_verify_context(krb5_context,
                                               const struct ipa_s4u_cert_handler *,
                                               X509 *,
                                               krb5_const_principal,
                                               unsigned int,
                                               const void *,
                                               krb5_db_entry **);
static krb5_error_code oidc_s4u_verify_context(krb5_context,
                                                const struct ipa_s4u_cert_handler *,
                                                X509 *,
                                                krb5_const_principal,
                                                unsigned int,
                                                const void *,
                                                krb5_db_entry **);

static krb5_error_code workload_identity_s4u_verify_context(
    krb5_context,
    const struct ipa_s4u_cert_handler *,
    X509 *,
    krb5_const_principal,
    unsigned int,
    const void *,
    krb5_db_entry **);

static krb5_error_code svc_s4u_verify_context(krb5_context,
                                               const struct ipa_s4u_cert_handler *,
                                               X509 *,
                                               krb5_const_principal,
                                               unsigned int,
                                               const void *,
                                               krb5_db_entry **);
static EVP_PKEY *parse_der_spki_pubkey(const unsigned char *data, size_t len);

/* Context parse/free wrappers: DER-decode the extension and check version. */
static void *
parse_ssh_context(const unsigned char *data, size_t len)
{
    SSH_AUTHN_CONTEXT *ctx = d2i_SSH_AUTHN_CONTEXT(NULL, &data, (long)len);
    if (!ctx || ASN1_INTEGER_get(ctx->version) != 0) {
        SSH_AUTHN_CONTEXT_free(ctx);
        return NULL;
    }
    return ctx;
}

static void *
parse_oidc_context(const unsigned char *data, size_t len)
{
    OIDC_AUTHN_CONTEXT *ctx = d2i_OIDC_AUTHN_CONTEXT(NULL, &data, (long)len);
    if (!ctx || ASN1_INTEGER_get(ctx->version) != 0) {
        OIDC_AUTHN_CONTEXT_free(ctx);
        return NULL;
    }
    return ctx;
}

static const struct ipa_s4u_cert_handler s4u_handlers[] = {
    {
        .service_type     = "ssh",
        .key_store        = S4U_KEY_STORE_SSH,
        .hkdf_salt        = "ssh-attestation-v1",
        .binding_label    = "ssh-attestation-binding-v1",
        .context_ext_oid  = OID_SSH_AUTHN_CONTEXT,
        .ldap_pubkey_attr = "ipaSshPubKey",
        .parse_pubkey     = parse_openssh_pubkey,
        .parse_context    = parse_ssh_context,
        .free_context     = (s4u_free_context_fn)SSH_AUTHN_CONTEXT_free,
        .verify_context   = ssh_s4u_verify_context,
    },
    {
        .service_type     = "oidc",
        .key_store        = S4U_KEY_STORE_ATTESTATION,
        .hkdf_salt        = "oidc-attestation-v1",
        .binding_label    = "oidc-attestation-binding-v1",
        .context_ext_oid  = OID_OIDC_AUTHN_CONTEXT,
        .ldap_pubkey_attr = "ipaKrbServiceAttestationKey",
        .parse_pubkey     = parse_der_spki_pubkey,
        .parse_context    = parse_oidc_context,
        .free_context     = (s4u_free_context_fn)OIDC_AUTHN_CONTEXT_free,
        .verify_context   = oidc_s4u_verify_context,
    },
    {
        .service_type     = "workload_identity",
        .key_store        = S4U_KEY_STORE_ATTESTATION,
        .hkdf_salt        = "workload_identity-attestation-v1",
        .binding_label    = "workload_identity-attestation-binding-v1",
        .context_ext_oid  = OID_WORKLOAD_IDENTITY_CONTEXT,
        .encrypted_context = true,
        .ldap_pubkey_attr = "ipaKrbServiceAttestationKey",
        .parse_pubkey     = parse_der_spki_pubkey,
        .free_context     = free_workload_identity_context,
        .verify_context   = workload_identity_s4u_verify_context,
    },
};

#define N_S4U_HANDLERS (sizeof(s4u_handlers) / sizeof(s4u_handlers[0]))

/* Generic fallback: any service type registered via ipaKrbServiceAttestationKey */
static const struct ipa_s4u_cert_handler generic_s4u_handler = {
    .service_type     = NULL,
    .key_store        = S4U_KEY_STORE_ATTESTATION,
    .hkdf_salt        = NULL,   /* derived as "<stype>-attestation-v1" */
    .binding_label    = NULL,   /* derived as "<stype>-attestation-binding-v1" */
    .context_ext_oid  = NULL,   /* no context extension for generic types */
    .ldap_pubkey_attr = "ipaKrbServiceAttestationKey",
    .parse_pubkey     = parse_der_spki_pubkey,
    .verify_context   = svc_s4u_verify_context,
};

const struct ipa_s4u_cert_handler *
find_handler(const char *service_type)
{
    for (size_t i = 0; i < N_S4U_HANDLERS; i++) {
        if (strcmp(service_type, s4u_handlers[i].service_type) == 0)
            return &s4u_handlers[i];
    }
    return &generic_s4u_handler;
}

/*
 * s4u_lookup_cert_user — resolve the client principal from the cert and
 * look it up in the KDB.  Returns the user entry and its ipadb_e_data;
 * caller owns the entry.
 *
 * flags semantics (kdb.h:1393):
 *   KRB5_KDB_FLAG_REFERRAL_OK set  → AS-REQ context (do_as_req.c:145).
 *     princ->realm is the request realm; data components must be ignored.
 *     ipadb_get_principal() is called with flags including REFERRAL_OK so
 *     it can return a thin out-of-realm referral entry (only ->princ set)
 *     for cross-realm users.  No Default Trust View fallback in this context.
 *   KRB5_KDB_FLAG_CLIENT set, KRB5_KDB_FLAG_REFERRAL_OK clear →
 *     TGS/S4U2Self context (kdc_util.c:1592).  Note: CLIENT is set in
 *     both AS-REQ and TGS calls; REFERRAL_OK distinguishes them.
 *     If princ has data components, verify they match the cert-resolved
 *     principal.  Two-pass lookup:
 *       Pass 1: stored IPA Kerberos principal, then virtual workload lookup.
 *       Pass 2: if Pass 1 returns KRB5_KDB_NOENTRY, search Default Trust
 *               View (ipaOriginalUid=<username>).  Phase 1 returns
 *               KRB5_KDB_NOENTRY for this case pending Phase 2 design work
 *               (see doc/designs/krb-s4u-x509-assertion.md Open Questions).
 */
krb5_error_code
s4u_lookup_cert_user(krb5_context kcontext,
                     X509 *cert,
                     krb5_const_principal hint_princ,
                     unsigned int flags,
                     krb5_db_entry **entry_out,
                     struct ipadb_e_data **ied_out)
{
    krb5_principal user_princ = NULL;
    krb5_db_entry *user_entry = NULL;
    krb5_error_code ret;

    /* Prefer id-pkinit-san OtherName (RFC 4556 §3.1) */
    ret = cert_get_pkinit_san_principal(kcontext, cert, &user_princ);
    if (ret != 0 && ret != KRB5_KDB_NOENTRY) {
        krb5_klog_syslog(LOG_ERR, "S4U X.509: cannot read PKINIT SAN");
        return ret;
    }
    if (ret == KRB5_KDB_NOENTRY) {
        /* Fall back to the X.520 name attribute in the Subject. */
        const X509_NAME *subj = X509_get_subject_name(cert);
        unsigned char *name = NULL;

        if (!subj) {
            krb5_klog_syslog(LOG_ERR, "S4U X.509: cert has no Subject");
            return KRB5KDC_ERR_PREAUTH_FAILED;
        }
        int idx = X509_NAME_get_index_by_NID(subj, NID_name, -1);
        const X509_NAME_ENTRY *entry = X509_NAME_get_entry(subj, idx);
        const ASN1_STRING *value = entry ? X509_NAME_ENTRY_get_data(entry)
                                         : NULL;
        int name_len = value ? ASN1_STRING_to_UTF8(&name, value) : 0;

        if (name_len <= 0 || memchr(name, '\0', (size_t)name_len)) {
            OPENSSL_free(name);
            krb5_klog_syslog(LOG_ERR,
                             "S4U X.509: no PKINIT SAN and no valid "
                             "Subject name");
            return KRB5KDC_ERR_PREAUTH_FAILED;
        }

        const krb5_data *realm = krb5_princ_realm(kcontext, hint_princ);
        ret = krb5_build_principal_ext(kcontext, &user_princ,
                                       realm->length, realm->data,
                                       (unsigned int)name_len,
                                       (const char *)name, 0U);
        OPENSSL_free(name);
        if (ret) {
            krb5_klog_syslog(LOG_ERR,
                             "S4U X.509: cannot build principal from "
                             "Subject name");
            return ret;
        }
    }

    /*
     * TGS/S4U2Self context: KRB5_KDB_FLAG_CLIENT set AND
     * KRB5_KDB_FLAG_REFERRAL_OK clear (kdc_util.c:1592).
     * princ may have data components; if so, verify they match the principal
     * resolved from the cert.
     *
     * AS-REQ context: KRB5_KDB_FLAG_REFERRAL_OK set (do_as_req.c:145).
     * KRB5_KDB_FLAG_CLIENT is also set in AS-REQ — it is NOT the
     * discriminator.  Only the realm is meaningful; data components must not
     * be compared.
     */
    if ((flags & KRB5_KDB_FLAG_CLIENT) &&
        !(flags & KRB5_KDB_FLAG_REFERRAL_OK) &&
        hint_princ->length > 0) {
        if (!krb5_principal_compare(kcontext, user_princ, hint_princ)) {
            char *princ_str = NULL;
            krb5_unparse_name(kcontext, user_princ, &princ_str);
            krb5_klog_syslog(LOG_ERR,
                             "S4U X.509: cert principal '%s' does not match "
                             "S4U2Self hint principal",
                             princ_str ? princ_str : "(unknown)");
            krb5_free_unparsed_name(kcontext, princ_str);
            krb5_free_principal(kcontext, user_princ);
            return KRB5KDC_ERR_CLIENT_NAME_MISMATCH;
        }
    }

    /*
     * Save the fully qualified principal name (user@REALM) before freeing
     * user_princ.  ipaOriginalUid in the Default Trust View uses this form
     * (e.g. "alice@AD.DOMAIN.COM"), so Pass 2 needs the full string.
     */
    char *fq_username = NULL;
    krb5_unparse_name(kcontext, user_princ, &fq_username);

    /* Pass 1: IPA Kerberos principal lookup.
     * Forward flags unchanged so ipadb_get_principal() can return a
     * cross-realm referral entry in the AS-REQ context (REFERRAL_OK set). */
    ret = ipadb_get_principal(kcontext, user_princ, flags, &user_entry);

    /*
     * Only a confirmed directory miss may become virtual. Keep real accounts,
     * aliases, foreign realms and directory errors on their ordinary path.
     * The certificate/hint comparison above precedes original-user mapping.
     * ipadb_get_principal() does not resolve virtual names with the CLIENT-only
     * flags of S4U2Self; the certificate callback permits this separate path.
     */
    if (ret == KRB5_KDB_NOENTRY &&
        ipadb_is_workload_identity_principal(kcontext, user_princ)) {
        struct ipadb_context *ipactx = ipadb_get_context(kcontext);

        if (!ipactx) {
            krb5_free_principal(kcontext, user_princ);
            krb5_free_unparsed_name(kcontext, fq_username);
            return KRB5_KDB_DBNOTINITED;
        }

        if (ipactx->realm &&
            user_princ->realm.length == strlen(ipactx->realm) &&
            memcmp(user_princ->realm.data, ipactx->realm,
                   user_princ->realm.length) == 0) {
            ret = ipadb_resolve_workload_identity(kcontext, user_princ,
                                                  flags, &user_entry);
            if (ret) {
                krb5_free_principal(kcontext, user_princ);
                krb5_free_unparsed_name(kcontext, fq_username);
                return ret;
            }
        }
    }

    krb5_free_principal(kcontext, user_princ);

    if (ret == 0 && user_entry) {
        struct ipadb_e_data *ied = NULL;
        if (ipadb_get_edata(user_entry, &ied) != 0) {
            /*
             * No IPA e_data on the returned entry.  In the AS-REQ context
             * (KRB5_KDB_FLAG_REFERRAL_OK set by the KDC for realm
             * discovery), ipadb_get_principal() may return a thin referral
             * entry for a user in a trusted realm.  Return it without
             * attestation indicators so the KDC can issue the cross-realm
             * referral TGT and the S4U2Self chain can continue.
             */
            if ((flags & KRB5_KDB_FLAG_REFERRAL_OK) &&
                !krb5_realm_compare(kcontext, user_entry->princ, hint_princ)) {
                krb5_klog_syslog(LOG_INFO,
                                 "S4U X.509: '%s' is in a trusted realm; "
                                 "returning referral without attestation",
                                 fq_username ? fq_username : "(unknown)");
                *entry_out = user_entry;
                *ied_out   = NULL;
                krb5_free_unparsed_name(kcontext, fq_username);
                return 0;
            }
            ipadb_free_principal(kcontext, user_entry);
            krb5_free_unparsed_name(kcontext, fq_username);
            return KRB5KDC_ERR_PREAUTH_FAILED;
        }
        *entry_out = user_entry;
        *ied_out   = ied;
        krb5_free_unparsed_name(kcontext, fq_username);
        return 0;
    }

    /*
     * Pass 2: Default Trust View fallback — TGS/S4U2Self context only.
     *
     * Search cn=Default Trust View,cn=views,cn=accounts,<base> for an ID
     * override entry matching (ipaOriginalUid=<user@REALM>).  When found,
     * build a minimal krb5_db_entry for the AD user and populate
     * ipadb_s4u_data with the override's ipaSshPubKey values for SSH
     * publickey strong assertion.  MIT Kerberos will issue a cross-realm
     * referral TGT if the user's realm differs from the KDC realm.
     */
    if (ret == KRB5_KDB_NOENTRY &&
        (flags & KRB5_KDB_FLAG_CLIENT) &&
        !(flags & KRB5_KDB_FLAG_REFERRAL_OK) &&
        fq_username) {
        struct ipadb_context *ipactx = ipadb_get_context(kcontext);
        if (ipactx) {
            char *dtv_dn = NULL;
            char *filter = NULL;

            if (asprintf(&dtv_dn,
                         "cn=Default Trust View,cn=views,cn=accounts,%s",
                         ipactx->base) < 0)
                dtv_dn = NULL;

            if (dtv_dn &&
                asprintf(&filter, "(ipaOriginalUid=%s)", fq_username) < 0)
                filter = NULL;

            if (dtv_dn && filter) {
                char *dtv_attrs[] = {
                    "ipaSshPubKey", "userCertificate;binary", NULL
                };
                LDAPMessage *result = NULL;
                krb5_error_code sret = ipadb_simple_search(
                    ipactx, dtv_dn, LDAP_SCOPE_ONELEVEL,
                    filter, dtv_attrs, &result);
                if (sret == 0) {
                    LDAPMessage *lent = ldap_first_entry(ipactx->lcontext,
                                                         result);
                    if (lent) {
                        krb5_klog_syslog(LOG_INFO,
                                         "S4U X.509: user '%s' found in "
                                         "Default Trust View; building "
                                         "entry for attestation",
                                         fq_username);

                        krb5_principal      dtv_princ = NULL;
                        krb5_db_entry      *dtv_entry = NULL;
                        struct ipadb_e_data *dtv_ied  = NULL;

                        do {
                            if (krb5_parse_name(kcontext, fq_username,
                                                &dtv_princ) != 0) {
                                krb5_klog_syslog(LOG_WARNING,
                                                 "S4U X.509: cannot parse "
                                                 "principal '%s'",
                                                 fq_username);
                                break;
                            }

                            dtv_entry = calloc(1, sizeof(*dtv_entry));
                            if (!dtv_entry)
                                break;
                            dtv_entry->princ = dtv_princ;
                            dtv_princ = NULL; /* owned by dtv_entry */

                            dtv_ied = calloc(1, sizeof(*dtv_ied));
                            if (!dtv_ied)
                                break;
                            dtv_ied->magic = IPA_E_DATA_MAGIC;

                            dtv_ied->s4u = calloc(1, sizeof(*dtv_ied->s4u));
                            if (!dtv_ied->s4u)
                                break;

                            /*
                             * Populate ssh_pubkeys[] from the DTV override's
                             * ipaSshPubKey attribute for SSH publickey strong
                             * assertion.  Replicates the pattern used in
                             * ipadb_parse_s4u_data() for regular principals.
                             */
                            struct berval **ssh_vals = ldap_get_values_len(
                                ipactx->lcontext, lent, "ipaSshPubKey");
                            if (ssh_vals && ssh_vals[0]) {
                                int n;
                                for (n = 0; ssh_vals[n]; n++) ;
                                krb5_data *arr = calloc(n, sizeof(krb5_data));
                                if (arr) {
                                    int j, k;
                                    for (j = 0; j < n; j++) {
                                        arr[j].magic  = KV5M_DATA;
                                        arr[j].length =
                                            (unsigned int)ssh_vals[j]->bv_len;
                                        arr[j].data =
                                            malloc(ssh_vals[j]->bv_len);
                                        if (!arr[j].data) {
                                            for (k = 0; k < j; k++)
                                                free(arr[k].data);
                                            free(arr);
                                            arr = NULL;
                                            break;
                                        }
                                        memcpy(arr[j].data,
                                               ssh_vals[j]->bv_val,
                                               ssh_vals[j]->bv_len);
                                    }
                                    if (arr) {
                                        dtv_ied->s4u->ssh_pubkeys = arr;
                                        dtv_ied->s4u->n_ssh_pubkeys = n;
                                    }
                                }
                            }
                            ldap_value_free_len(ssh_vals);

                            /* Attach e_data; ownership transferred. */
                            dtv_entry->e_data = (krb5_octet *)dtv_ied;
                            dtv_ied = NULL;

                            *entry_out = dtv_entry;
                            *ied_out   = (struct ipadb_e_data *)
                                         dtv_entry->e_data;

                            ldap_msgfree(result);
                            free(dtv_dn);
                            free(filter);
                            krb5_free_unparsed_name(kcontext, fq_username);
                            return 0;
                        } while (0);

                        /* Entry construction failed; clean up.
                         * dtv_princ may be non-NULL only when dtv_entry
                         * calloc failed (it is set to NULL after being
                         * stored in dtv_entry->princ).  dtv_ied, when
                         * non-NULL, was never stored in dtv_entry->e_data
                         * so ipadb_free_principal() will not touch it. */
                        krb5_free_principal(kcontext, dtv_princ);
                        if (dtv_ied) {
                            if (dtv_ied->s4u) free(dtv_ied->s4u);
                            free(dtv_ied);
                        }
                        if (dtv_entry)
                            ipadb_free_principal(kcontext, dtv_entry);
                    }
                    ldap_msgfree(result);
                }
            }
            free(dtv_dn);
            free(filter);
        }
    }

    /*
     * AS-REQ thin referral (KRB5_KDB_FLAG_REFERRAL_OK set).
     *
     * MIT Kerberos performs AS-REQ realm discovery for S4U2Self X.509
     * requests when the user's realm is unknown.  The KDC calls
     * get_s4u_x509_principal() with KRB5_KDB_FLAG_REFERRAL_OK set in
     * that AS-REQ context.  ipadb_get_principal() returned NOENTRY because
     * the cert's realm is not an IPA realm (is_request_for_us() rejects the
     * principal immediately).  Validate the realm against the trusted-domain
     * list and return a minimal krb5_db_entry whose ->princ carries only the
     * canonical realm (@TRUSTED-REALM, no name component) so that MIT KDC
     * issues a cross-realm referral AS-REP and the S4U2Self chain continues
     * to the AD DC.  Encoding only the realm — not the full user principal —
     * is sufficient: MIT KDC needs only entry->princ->realm to build the
     * krbtgt/REALM@IPA referral; NetBIOS / alias lookups are handled by the
     * canonical form returned by ipadb_is_princ_from_trusted_realm().
     */
    if (ret == KRB5_KDB_NOENTRY &&
        (flags & KRB5_KDB_FLAG_REFERRAL_OK) &&
        fq_username) {
        struct ipadb_context *ipactx = ipadb_get_context(kcontext);
        const char *at = strrchr(fq_username, '@');
        if (at && ipactx) {
            const char *user_realm = at + 1;
            char *trusted_realm = NULL;
            krb5_error_code tret;

            tret = ipadb_is_princ_from_trusted_realm(kcontext,
                                                      user_realm,
                                                      strlen(user_realm),
                                                      &trusted_realm);
            if (tret == KRB5_KDB_NOENTRY) {
                /* Freshly-added trust?  Refresh and retry once. */
                const char *stmsg = NULL;
                if (ipadb_reinit_mspac(ipactx, false, &stmsg) == 0) {
                    free(trusted_realm);
                    trusted_realm = NULL;
                    tret = ipadb_is_princ_from_trusted_realm(
                                             kcontext,
                                             user_realm, strlen(user_realm),
                                             &trusted_realm);
                }
            }

            if (tret == 0 && trusted_realm) {
                krb5_principal ref_princ = NULL;
                krb5_db_entry *ref_entry = NULL;
                /* Build @TRUSTED-REALM: realm only, no name component. */
                if (krb5_build_principal(kcontext, &ref_princ,
                                         strlen(trusted_realm), trusted_realm,
                                         (char *)NULL) == 0) {
                    ref_entry = calloc(1, sizeof(*ref_entry));
                    if (ref_entry) {
                        ref_entry->princ = ref_princ;
                        krb5_klog_syslog(LOG_INFO,
                                         "S4U X.509: '%s' is in trusted "
                                         "realm '%s'; returning thin "
                                         "referral",
                                         fq_username, trusted_realm);
                        free(trusted_realm);
                        *entry_out = ref_entry;
                        *ied_out = NULL;
                        krb5_free_unparsed_name(kcontext, fq_username);
                        return 0;
                    }
                }
                krb5_free_principal(kcontext, ref_princ);
            }
            free(trusted_realm);
        }
    }

    krb5_klog_syslog(LOG_ERR, "S4U X.509: user '%s' not found in KDB",
                     fq_username ? fq_username : "(unknown)");
    krb5_free_unparsed_name(kcontext, fq_username);
    return ret ? ret : KRB5_KDB_NOENTRY;
}

/* ------------------------------------------------------------------ *
 * SSH service context verification callback.                          *
 *                                                                     *
 * Resolves the client principal using s4u_lookup_cert_user() and
 * populates the user entry's e_data with SSH attestation fields.
 * See s4u_lookup_cert_user() for the forwarded flag semantics.
 * ------------------------------------------------------------------ */
static krb5_error_code
ssh_s4u_verify_context(krb5_context kcontext,
                        const struct ipa_s4u_cert_handler *h,
                        X509 *cert,
                        krb5_const_principal hint_princ,
                        unsigned int flags,
                        const void *svc_context,
                        krb5_db_entry **entry_out)
{
    const SSH_AUTHN_CONTEXT *authn = (const SSH_AUTHN_CONTEXT *)svc_context;
    krb5_db_entry *user_entry = NULL;
    struct ipadb_e_data *ied = NULL;
    krb5_error_code ret;

    ret = s4u_lookup_cert_user(kcontext, cert, hint_princ, flags,
                               &user_entry, &ied);
    if (ret)
        return ret;

    /* Cross-realm referral: no IPA e_data, no indicators to set. */
    if (!ied) {
        *entry_out = user_entry;
        return 0;
    }

    if (!ied->s4u) {
        ipadb_free_principal(kcontext, user_entry);
        return ENOMEM;
    }

    ied->s4u->service_type = strdup(h->service_type);
    if (!ied->s4u->service_type)
        krb5_klog_syslog(LOG_WARNING,
                         "S4U X.509: OOM copying service type");

    if (authn) {
        if (authn->auth_method) {
            char *m = strndup(
                (const char *)ASN1_STRING_get0_data(authn->auth_method),
                (size_t)ASN1_STRING_length(authn->auth_method));
            if (m) {
                char **am = calloc(2, sizeof(char *));
                if (am) {
                    am[0] = m;
                    ied->s4u->auth_methods = am;
                } else {
                    free(m);
                    krb5_klog_syslog(LOG_WARNING,
                                     "S4U X.509: OOM allocating auth_methods; "
                                     "audit record will show 'unknown'");
                }
            } else {
                krb5_klog_syslog(LOG_WARNING,
                                 "S4U X.509: OOM copying auth_method; "
                                 "audit record will show 'unknown'");
            }
        }
        if (authn->key_fingerprint) {
            ied->s4u->ssh_key_fingerprint =
                strndup(
                    (const char *)ASN1_STRING_get0_data(authn->key_fingerprint),
                    (size_t)ASN1_STRING_length(authn->key_fingerprint));
            if (!ied->s4u->ssh_key_fingerprint)
                krb5_klog_syslog(LOG_WARNING,
                                 "S4U X.509: OOM copying key_fingerprint");
        }
        if (authn->client_address) {
            ied->s4u->ssh_client_address =
                strndup(
                    (const char *)ASN1_STRING_get0_data(authn->client_address),
                    (size_t)ASN1_STRING_length(authn->client_address));
            if (!ied->s4u->ssh_client_address)
                krb5_klog_syslog(LOG_WARNING,
                                 "S4U X.509: OOM copying client_address");
        }
    }

    /*
     * For publickey auth the cert's SubjectPublicKeyInfo is the user's SSH
     * public key (not an ephemeral key).  Emit the strong attestation
     * indicator only when that key is registered in the user's LDAP entry
     * (ipasshpubkey).  For all other auth methods (password, mfa, …) the
     * cert's subject identity is sufficient — set attested unconditionally.
     */
    if (ied->s4u->auth_methods && ied->s4u->auth_methods[0] &&
        strcmp(ied->s4u->auth_methods[0], "publickey") == 0) {
        EVP_PKEY *subject_key = X509_get_pubkey(cert);
        bool key_matched = false;

        if (subject_key) {
            for (int i = 0; i < ied->s4u->n_ssh_pubkeys && !key_matched; i++) {
                EVP_PKEY *ldap_key = parse_openssh_pubkey(
                    (const unsigned char *)ied->s4u->ssh_pubkeys[i].data,
                    (size_t)ied->s4u->ssh_pubkeys[i].length);
                if (!ldap_key)
                    continue;
                if (EVP_PKEY_eq(subject_key, ldap_key) == 1)
                    key_matched = true;
                EVP_PKEY_free(ldap_key);
            }
            EVP_PKEY_free(subject_key);
        }

        if (key_matched) {
            ied->s4u->attested = true;
        } else {
            krb5_klog_syslog(LOG_INFO,
                             "S4U X.509: SSH public key not registered for "
                             "user; no attestation indicator emitted");
        }
    } else {
        ied->s4u->attested = true;
    }

    *entry_out = user_entry;
    return 0;
}

/* ------------------------------------------------------------------ *
 * OIDC service context verification callback.                         *
 *                                                                     *
 * Extracts amrValues from the decoded OidcAuthnContext and produces   *
 * one auth indicator per RFC 8176 §2 AMR value (e.g. "pwd", "otp",  *
 * "mfa").  Falls back to a single "sso" entry when amrValues is      *
 * absent or the context extension was not present.                    *
 * ------------------------------------------------------------------ */

static krb5_error_code
oidc_s4u_verify_context(krb5_context kcontext,
                         const struct ipa_s4u_cert_handler *h,
                         X509 *cert,
                         krb5_const_principal hint_princ,
                         unsigned int flags,
                         const void *svc_context,
                         krb5_db_entry **entry_out)
{
    const OIDC_AUTHN_CONTEXT *authn = (const OIDC_AUTHN_CONTEXT *)svc_context;
    krb5_db_entry *user_entry = NULL;
    struct ipadb_e_data *ied = NULL;
    krb5_error_code ret;

    ret = s4u_lookup_cert_user(kcontext, cert, hint_princ, flags,
                               &user_entry, &ied);
    if (ret)
        return ret;

    /* Cross-realm referral: no IPA e_data, no indicators to set. */
    if (!ied) {
        *entry_out = user_entry;
        return 0;
    }

    if (!ied->s4u) {
        ipadb_free_principal(kcontext, user_entry);
        return ENOMEM;
    }

    ied->s4u->service_type = strdup(h->service_type);
    if (!ied->s4u->service_type)
        krb5_klog_syslog(LOG_WARNING,
                         "S4U X.509: OOM copying service type");

    /*
     * Build auth_methods from every amrValues entry (RFC 8176 §2):
     * one auth indicator per AMR value, e.g. "pwd", "otp", "mfa".
     * Fall back to a single "sso" entry when amrValues is absent or
     * the OIDC context extension was not present.
     */
    if (authn && authn->amr_values &&
        sk_ASN1_UTF8STRING_num(authn->amr_values) > 0) {
        int n = sk_ASN1_UTF8STRING_num(authn->amr_values);
        char **am = calloc((size_t)(n + 1), sizeof(char *));
        if (am) {
            int j = 0;
            for (int i = 0; i < n; i++) {
                const ASN1_UTF8STRING *s =
                    sk_ASN1_UTF8STRING_value(authn->amr_values, i);
                if (!s)
                    continue;
                char *v = strndup((const char *)ASN1_STRING_get0_data(s),
                                 (size_t)ASN1_STRING_length(s));
                if (v)
                    am[j++] = v;
            }
            am[j] = NULL;
            if (j > 0)
                ied->s4u->auth_methods = am;
            else
                free(am);
        }
    }
    if (!ied->s4u->auth_methods) {
        /* amrValues absent or empty — fall back to "sso" */
        char **am = calloc(2, sizeof(char *));
        if (am) {
            am[0] = strdup("sso");
            if (am[0])
                ied->s4u->auth_methods = am;
            else
                free(am);
        }
        if (!ied->s4u->auth_methods)
            krb5_klog_syslog(LOG_WARNING,
                             "S4U X.509: OOM setting auth_methods; "
                             "audit record will show 'unknown'");
    }

    ied->s4u->attested = true;

    *entry_out = user_entry;
    return 0;
}

static krb5_error_code
workload_identity_set_claims(krb5_context kcontext, krb5_db_entry *entry,
                            const struct ipadb_workload_identity_context *context)
{
    struct ipadb_e_data *ied = NULL;
    struct CLAIMS_SET *claims = NULL;
    char *principal = NULL;
    krb5_error_code ret;

    ret = ipadb_get_edata(entry, &ied);
    if (ret)
        return ret;
    if (ied->user == NULL || ied->user[0] == '\0')
        return KRB5KDC_ERR_POLICY;
    ret = krb5_unparse_name(kcontext, entry->princ, &principal);
    if (ret)
        return ret;
    claims = ipadb_claims_new();
    if (claims == NULL) {
        ret = ENOMEM;
        goto done;
    }

    ret = ipadb_claims_add_uint64(claims, CLAIMS_SOURCE_TYPE_AD,
                                  IPA_WI_CLAIM_VERSION, IPA_WI_CLAIMS_VERSION);
    if (ret)
        goto done;
    ret = ipadb_claims_add_string(claims, CLAIMS_SOURCE_TYPE_AD,
                                  IPA_WI_CLAIM_OBO_PRINCIPAL, principal);
    if (ret)
        goto done;
    ret = ipadb_claims_add_string(claims, CLAIMS_SOURCE_TYPE_AD,
                                  IPA_WI_CLAIM_OBO_USERNAME, ied->user);
    if (ret)
        goto done;
    ret = ipadb_claims_add_string(claims, CLAIMS_SOURCE_TYPE_CERTIFICATE,
                                  IPA_WI_CLAIM_SERVICE_REQUEST_ID,
                                  context->service_request_id);
    if (ret)
        goto done;

    for (size_t i = 0; i < context->metadata_count; i++) {
        const struct ipadb_workload_metadata_entry *item = context->metadata[i];
        char *id = talloc_asprintf(claims, "%s%s",
                                   IPA_WI_CLAIM_SERVICE_DATA, item->key);

        if (id == NULL) {
            ret = ENOMEM;
            goto done;
        }
        ret = ipadb_claims_add_string(claims, CLAIMS_SOURCE_TYPE_CERTIFICATE,
                                      id, item->value);
        talloc_free(id);
        if (ret)
            goto done;
    }

    talloc_free(ied->wi_claims);
    ied->wi_claims = claims;
    claims = NULL;

done:
    krb5_free_unparsed_name(kcontext, principal);
    talloc_free(claims);
    return ret;
}

/* Issue a workload identity without asserting authentication details. */
static krb5_error_code
workload_identity_s4u_verify_context(
    krb5_context kcontext,
    const struct ipa_s4u_cert_handler *h,
    X509 *cert,
    krb5_const_principal hint_princ,
    unsigned int flags,
    const void *svc_context,
    krb5_db_entry **entry_out)
{
    const WORKLOAD_IDENTITY_CONTEXT *asn1_context = svc_context;
    struct ipadb_workload_identity_context *context = NULL;
    krb5_db_entry *user_entry = NULL;
    struct ipadb_e_data *ied = NULL;
    krb5_error_code ret;

    (void)h;

    /*
     * MIT adopts the returned principal only when the S4U request has no
     * user-name components. The certificate still identifies the original
     * user. Reject named requests rather than issue ordinary user tickets.
     */
    if (hint_princ->length != 0) {
        return KRB5KDC_ERR_CLIENT_NAME_MISMATCH;
    }

    ret = workload_identity_context_parse(asn1_context, &context);
    if (ret)
        return ret;

    ret = s4u_lookup_cert_user(kcontext, cert, hint_princ, flags,
                               &user_entry, &ied);
    if (ret) {
        goto done;
    }

    ret = workload_identity_set_claims(kcontext, user_entry, context);
    if (ret == 0)
        ret = ipadb_make_workload_identity_principal(kcontext, user_entry);
    if (ret) {
        ipadb_free_principal(kcontext, user_entry);
        goto done;
    }

    *entry_out = user_entry;

done:
    workload_identity_context_free(context);
    return ret;
}

/* ------------------------------------------------------------------ *
 * Generic service context verification callback.                      *
 *                                                                     *
 * Used for any service type registered via ipaKrbServiceAttestationKey*
 * (PAM, and future service types).  No service-specific              *
 * context extension is parsed; auth detail is "unknown" until the     *
 * per-type context extensions are defined.                            *
 * ------------------------------------------------------------------ */
static krb5_error_code
svc_s4u_verify_context(krb5_context kcontext,
                        const struct ipa_s4u_cert_handler *h,
                        X509 *cert,
                        krb5_const_principal hint_princ,
                        unsigned int flags,
                        const void *svc_context,
                        krb5_db_entry **entry_out)
{
    (void)h;           /* service type stored via stype in pipeline */
    (void)svc_context; /* no context extension for generic types */

    krb5_db_entry *user_entry = NULL;
    struct ipadb_e_data *ied = NULL;
    krb5_error_code ret;

    ret = s4u_lookup_cert_user(kcontext, cert, hint_princ, flags,
                               &user_entry, &ied);
    if (ret)
        return ret;

    /* Cross-realm referral: no IPA e_data, no indicators to set. */
    if (!ied) {
        *entry_out = user_entry;
        return 0;
    }

    if (!ied->s4u) {
        ipadb_free_principal(kcontext, user_entry);
        return ENOMEM;
    }

    ied->s4u->attested = true;
    /* s4u->service_type and s4u->auth_methods are set by the pipeline after
     * this callback returns, because the service type string lives in
     * transient ASN.1 memory that is freed in the pipeline's done: block. */

    *entry_out = user_entry;
    return 0;
}

/* ------------------------------------------------------------------ *
 * Main attestation pipeline — separated from the vtable entry point  *
 * so that unit tests can call it with an explicit fips_mode without   *
 * relying on the system's FIPS state.                                 *
 * ------------------------------------------------------------------ */
krb5_error_code
ipadb_get_s4u_x509_principal_impl(krb5_context kcontext,
                                   const krb5_data *client_cert,
                                   krb5_const_principal princ,
                                   unsigned int flags,
                                   krb5_db_entry **entry_out,
                                   int fips_mode)
{
    krb5_error_code                    ret = KRB5KDC_ERR_PREAUTH_FAILED;
    struct ipadb_context              *ipactx = NULL;
    X509                              *cert = NULL;
    KERBEROS_SERVICE_ISSUER_BINDING   *ib = NULL;
    void                              *svc_ctx = NULL; /* opaque parsed context */
    const struct ipa_s4u_cert_handler *h = NULL;
    krb5_db_entry                     *host_entry = NULL;
    krb5_principal                     host_princ = NULL;
    EVP_PKEY                          *derived_key = NULL;
    unsigned char encryption_key[WORKLOAD_ENCRYPTION_KEY_LEN] = { 0 };
    const char                        *stype = NULL; /* service type, owned by ib */

    *entry_out = NULL;

    /*
     * Two calling contexts (kdb.h:1393):
     *
     * AS-REQ (KRB5_KDB_FLAG_REFERRAL_OK set, do_as_req.c:145):
     *   The cert arrived in an AS-REQ.  princ->realm is the request realm;
     *   data components must be ignored.  We may return a thin out-of-realm
     *   client referral (krb5_db_entry with only ->princ set, other fields
     *   NULL) so the KDC can steer the client to the correct realm.
     *
     * TGS/S4U2Self (KRB5_KDB_FLAG_CLIENT set, KRB5_KDB_FLAG_REFERRAL_OK
     * clear, kdc_util.c:1592): the cert arrived in a TGS-REQ via
     * PA-FOR-X509-USER.  No referral must be returned.  If princ has data
     * components, verify that the principal resolved from the cert matches.
     * Note: CLIENT is also set in AS-REQ; REFERRAL_OK being absent is the
     * discriminator for the TGS path.
     *
     * These flags do NOT indicate PKINIT.  get_s4u_x509_principal is never
     * called for PKINIT AS-REQ pre-authentication (that path goes through
     * get_principal() and the pkinit kdcpreauth plugin exclusively).
     */

    ipactx = ipadb_get_context(kcontext);
    if (!ipactx || ipactx->magic != IPA_CONTEXT_MAGIC)
        return KRB5_KDB_DBNOTINITED;

    /*
     * AS-REQ realm identification fast path (KRB5_KDB_FLAG_REFERRAL_OK set).
     *
     * The KDC is performing realm discovery: it has no TGT for the client yet
     * and calls get_s4u_x509_principal to identify the user's realm from the
     * cert so that it can issue a referral or NEEDED_PREAUTH response.
     * No signature verification or keytab access is required here — the
     * security check happens on the subsequent TGS-REQ.
     *
     * Just parse the cert to extract the user principal and pass it to
     * ipadb_get_principal() (with REFERRAL_OK set) so it can return a thin
     * cross-realm referral entry if needed.
     */
    if (flags & KRB5_KDB_FLAG_REFERRAL_OK) {
        const unsigned char *as_cert_p =
            (const unsigned char *)client_cert->data;
        X509 *as_cert = d2i_X509(NULL, &as_cert_p, (long)client_cert->length);
        if (!as_cert)
            return KRB5KDC_ERR_PREAUTH_FAILED;
        struct ipadb_e_data *ied_unused = NULL;
        krb5_error_code as_ret = s4u_lookup_cert_user(kcontext, as_cert,
                                                      princ, flags,
                                                      entry_out,
                                                      &ied_unused);
        X509_free(as_cert);
        return as_ret;
    }

    /* Parse DER attestation cert */
    const unsigned char *cert_p = (const unsigned char *)client_cert->data;
    cert = d2i_X509(NULL, &cert_p, (long)client_cert->length);
    if (!cert) {
        krb5_klog_syslog(LOG_ERR,
                         "S4U X.509: failed to parse attestation cert");
        return KRB5KDC_ERR_PREAUTH_FAILED;
    }

    /* Reject expired or not-yet-valid certificates */
    if (!cert_is_current(cert, time(NULL))) {
        krb5_klog_syslog(LOG_ERR,
                         "S4U X.509: attestation cert is outside validity period");
        ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
        goto done;
    }

    /* Locate and parse id-ce-kerberosServiceIssuerBinding */
    {
        const unsigned char *ext_data = NULL;
        size_t ext_len = 0;
        if (cert_get_extension(cert, OID_KERBEROS_SERVICE_ISSUER_BINDING,
                               &ext_data, &ext_len) != 0) {
            krb5_klog_syslog(LOG_ERR,
                             "S4U X.509: cert missing "
                             "kerberosServiceIssuerBinding extension");
            ret = KRB5KDC_ERR_PREAUTH_FAILED;
            goto done;
        }
        ib = d2i_KERBEROS_SERVICE_ISSUER_BINDING(NULL, &ext_data, (long)ext_len);
        if (!ib || ASN1_INTEGER_get(ib->version) != 0) {
            krb5_klog_syslog(LOG_ERR,
                             "S4U X.509: malformed kerberosServiceIssuerBinding");
            ret = KRB5KDC_ERR_PREAUTH_FAILED;
            goto done;
        }
    }

    /* Select the per-service handler from the serviceType field */
    {
        stype = (const char *)ASN1_STRING_get0_data(ib->service_type);
        /* Reject embedded NUL bytes to prevent type confusion */
        if (!stype ||
            ASN1_STRING_length(ib->service_type) != (int)strlen(stype)) {
            krb5_klog_syslog(LOG_ERR,
                             "S4U X.509: serviceType contains embedded NUL");
            ret = KRB5KDC_ERR_PREAUTH_FAILED;
            goto done;
        }
        h = find_handler(stype);
        /* find_handler() always returns at least the generic fallback */
    }

    /* Extract fields needed for the rest of the pipeline */
    long sig_nid = OBJ_obj2nid(ib->sig_alg->algorithm);
    long enctype = ASN1_INTEGER_get(ib->enctype);
    long kvno    = ASN1_INTEGER_get(ib->kvno);

    /* ASN1_INTEGER_get() returns -1 on overflow; also reject implausible values */
    if (enctype <= 0 || enctype > 65535) {
        krb5_klog_syslog(LOG_ERR,
                         "S4U X.509: enctype %ld out of valid range", enctype);
        ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
        goto done;
    }
    if (kvno <= 0 || (unsigned long)kvno > UINT32_MAX) {
        krb5_klog_syslog(LOG_ERR,
                         "S4U X.509: kvno %ld out of valid range", kvno);
        ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
        goto done;
    }

    /* principal data is null-terminated by OpenSSL; safe to use as C string */
    const char *principal_str =
        (const char *)ASN1_STRING_get0_data(ib->principal);
    /* Reject embedded NUL bytes: they cause principal name confusion because
     * krb5_parse_name() and strlen() both stop at the first NUL, allowing a
     * cert with binding over "host/foo@REALM\0evil" to authenticate as
     * "host/foo@REALM". */
    if (ASN1_STRING_length(ib->principal) != (int)strlen(principal_str)) {
        krb5_klog_syslog(LOG_ERR,
                         "S4U X.509: principal string contains embedded NUL");
        ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
        goto done;
    }
    /* cert_service_key is a borrowed reference owned by ib */
    EVP_PKEY *cert_service_key = X509_PUBKEY_get0(ib->service_key);
    if (!cert_service_key) {
        krb5_klog_syslog(LOG_ERR,
                         "S4U X.509: failed to decode service public key");
        ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
        goto done;
    }

    /* FIPS mode: reject Ed25519-signed certs */
    if (fips_mode && sig_nid == NID_ED25519) {
        krb5_klog_syslog(LOG_ERR,
                         "S4U X.509: Ed25519 cert rejected in FIPS mode");
        ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
        goto done;
    }

    /* Reject weak enctypes as HKDF input */
    if (enctype < 17) {
        krb5_klog_syslog(LOG_ERR,
                         "S4U X.509: enctype %ld too weak for key derivation",
                         enctype);
        ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
        goto done;
    }
    if (fips_mode && (enctype == 17 || enctype == 19)) {
        krb5_klog_syslog(LOG_ERR,
                         "S4U X.509: AES-128 enctype %ld rejected in FIPS mode",
                         enctype);
        ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
        goto done;
    }

    /* Look up the host principal named in the issuer binding */
    ret = krb5_parse_name(kcontext, principal_str, &host_princ);
    if (ret) {
        krb5_klog_syslog(LOG_ERR,
                         "S4U X.509: cannot parse host principal '%s'",
                         principal_str);
        ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
        goto done;
    }

    ret = ipadb_get_principal(kcontext, host_princ, 0, &host_entry);
    if (ret || !host_entry) {
        krb5_klog_syslog(LOG_ERR,
                         "S4U X.509: host principal '%s' not found",
                         principal_str);
        ret = KRB5_KDB_NOENTRY;
        goto done;
    }

    /* Host e_data: pre-fetched attestation keys, types, and ipasshpubkey values */
    struct ipadb_e_data *hed_s4u = NULL;
    ipadb_get_edata(host_entry, &hed_s4u); /* error handled per-path below */

    /* Find and decrypt the keytab key matching (enctype, kvno) */
    {
        krb5_boolean found = FALSE;

        for (int i = 0; i < host_entry->n_key_data; i++) {
            krb5_key_data *kd = &host_entry->key_data[i];
            if ((krb5_enctype)kd->key_data_type[0] != enctype)
                continue;
            if ((krb5_kvno)kd->key_data_kvno != (krb5_kvno)kvno)
                continue;

            krb5_keyblock keyblock = { 0 };
            krb5_error_code kerr = krb5_dbe_decrypt_key_data(kcontext,
                                                              NULL, kd,
                                                              &keyblock, NULL);
            if (kerr) {
                krb5_klog_syslog(LOG_ERR,
                                 "S4U X.509: key decrypt failed "
                                 "(enctype=%ld kvno=%ld): %d",
                                 enctype, kvno, kerr);
                ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
                goto done;
            }

            /* host/component[0]/hostname[1]@REALM */
            const char *hostname = NULL;
            const char *realm_str = NULL;
            if (krb5_princ_size(kcontext, host_princ) >= 2)
                hostname = krb5_princ_component(kcontext,
                                                host_princ, 1)->data;
            realm_str = krb5_princ_realm(kcontext, host_princ)->data;

            if (!hostname || !realm_str) {
                krb5_free_keyblock_contents(kcontext, &keyblock);
                ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
                goto done;
            }

            /* For the generic handler, derive salt from service type */
            char hkdf_salt_buf[128];
            const char *effective_salt = h->hkdf_salt;
            if (!effective_salt) {
                snprintf(hkdf_salt_buf, sizeof(hkdf_salt_buf),
                         "%s-attestation-v1", stype);
                effective_salt = hkdf_salt_buf;
            }

            ret = derive_attestation_key(keyblock.contents,
                                          (size_t)keyblock.length,
                                          effective_salt,
                                          hostname, realm_str,
                                          (uint32_t)kvno,
                                          fips_mode, &derived_key);
            if (!ret && h->encrypted_context) {
                ret = derive_encryption_key(
                    keyblock.contents, (size_t)keyblock.length,
                    principal_str, (krb5_enctype)enctype, (uint32_t)kvno,
                    encryption_key);
            }
            krb5_free_keyblock_contents(kcontext, &keyblock);

            if (ret) {
                krb5_klog_syslog(LOG_ERR,
                                 "S4U X.509: key derivation failed: %d", ret);
                goto done;
            }
            found = TRUE;
            break;
        }

        if (!found) {
            krb5_klog_syslog(LOG_ERR,
                             "S4U X.509: no key for '%s' "
                             "enctype=%ld kvno=%ld",
                             principal_str, enctype, kvno);
            ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
            goto done;
        }
    }

    /* Verify outer cert signature with derived public key */
    if (X509_verify(cert, derived_key) != 1) {
        krb5_klog_syslog(LOG_ERR,
                         "S4U X.509: cert signature invalid for host '%s'",
                         principal_str);
        ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
        goto done;
    }

    /*
     * Verify that the cert's serviceKey is registered in the host's LDAP entry.
     *
     * Both the generic and SSH handlers use keys pre-fetched by
     * ipadb_get_principal() into hed_s4u->s4u at parse time — no second
     * LDAP round-trip is needed for either path.
     *
     * Generic handler: cert service key (DER SPKI) vs s4u->keys[]
     *                  (ipaKrbServiceAttestationKey, binary)
     * SSH handler:     cert service key (OpenSSH) vs s4u->ssh_pubkeys[]
     *                  (ipasshpubkey, text)
     */
    if (!hed_s4u || !hed_s4u->s4u) {
        krb5_klog_syslog(LOG_WARNING,
                         "S4U X.509: no s4u data for host '%s'",
                         principal_str);
        ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
        goto done;
    }
    if (h->key_store == S4U_KEY_STORE_ATTESTATION) {
        /* DER SPKI path: generic fallback and dedicated handlers (OIDC, …) */
        if (hed_s4u->s4u->n_keys == 0) {
            krb5_klog_syslog(LOG_WARNING,
                             "S4U X.509: no attestation keys registered "
                             "for '%s'", principal_str);
            ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
            goto done;
        }
        /* Generic fallback only: verify the service type is whitelisted.
         * Dedicated handlers (OIDC etc.) have a fixed service_type baked
         * into the handler, so no allowlist check is needed for them. */
        if (h == &generic_s4u_handler) {
            bool type_ok = false;
            char **types = hed_s4u->s4u->types;
            for (int i = 0; types && types[i]; i++) {
                if (strcmp(types[i], stype) == 0) {
                    type_ok = true;
                    break;
                }
            }
            if (!type_ok) {
                krb5_klog_syslog(LOG_WARNING,
                                 "S4U X.509: service type '%s' not "
                                 "registered for '%s'",
                                 stype, principal_str);
                ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
                goto done;
            }
        }
        /* Match the cert's service key against registered DER SPKI values */
        ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
        for (int i = 0; i < hed_s4u->s4u->n_keys; i++) {
            EVP_PKEY *ldap_key = h->parse_pubkey(
                (const unsigned char *)hed_s4u->s4u->keys[i].data,
                (size_t)hed_s4u->s4u->keys[i].length);
            if (!ldap_key)
                continue;
            if (EVP_PKEY_eq(cert_service_key, ldap_key) == 1) {
                EVP_PKEY_free(ldap_key);
                ret = 0;
                break;
            }
            EVP_PKEY_free(ldap_key);
        }
    } else {
        /* SSH: match cert service key against ipasshpubkey values (OpenSSH) */
        if (hed_s4u->s4u->n_ssh_pubkeys == 0) {
            krb5_klog_syslog(LOG_WARNING,
                             "S4U X.509: no SSH public keys registered "
                             "for '%s'", principal_str);
            ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
            goto done;
        }
        ret = KRB5KDC_ERR_CERTIFICATE_MISMATCH;
        for (int i = 0; i < hed_s4u->s4u->n_ssh_pubkeys; i++) {
            EVP_PKEY *ldap_key = h->parse_pubkey(
                (const unsigned char *)hed_s4u->s4u->ssh_pubkeys[i].data,
                (size_t)hed_s4u->s4u->ssh_pubkeys[i].length);
            if (!ldap_key)
                continue;
            if (EVP_PKEY_eq(cert_service_key, ldap_key) == 1) {
                EVP_PKEY_free(ldap_key);
                ret = 0;
                break;
            }
            EVP_PKEY_free(ldap_key);
        }
    }
    if (ret) {
        krb5_klog_syslog(LOG_ERR,
                         "S4U X.509: service key not registered for '%s'",
                         principal_str);
        goto done;
    }

    /* Verify the binding signature */
    {
        char binding_label_buf[128];
        const char *effective_label = h->binding_label;
        if (!effective_label) {
            snprintf(binding_label_buf, sizeof(binding_label_buf),
                     "%s-attestation-binding-v1", stype);
            effective_label = binding_label_buf;
        }
        ret = verify_binding_signature(derived_key,
                                        ib->service_key,
                                        principal_str,
                                        (uint32_t)kvno,
                                        effective_label,
                                        ib->binding);
    }
    if (ret) {
        krb5_klog_syslog(LOG_ERR,
                         "S4U X.509: binding signature invalid for '%s'",
                         principal_str);
        goto done;
    }

    /* Workload context is required and authenticated, unlike the advisory
     * authentication details used by the existing SSH and OIDC handlers. */
    if (h->encrypted_context) {
        WORKLOAD_IDENTITY_CONTEXT *context = NULL;

        ret = decrypt_workload_identity_context(cert, encryption_key, &context);
        if (ret) {
            krb5_klog_syslog(LOG_ERR,
                             "S4U X.509: invalid encrypted workload context");
            goto done;
        }
        svc_ctx = context;
    } else if (h->context_ext_oid && h->parse_context) {
        const unsigned char *ext_data = NULL;
        size_t ext_len = 0;
        if (cert_get_extension(cert, h->context_ext_oid,
                               &ext_data, &ext_len) == 0) {
            svc_ctx = h->parse_context(ext_data, ext_len);
            if (!svc_ctx)
                krb5_klog_syslog(LOG_WARNING,
                                 "S4U X.509: malformed service context "
                                 "extension; proceeding without auth details");
        } else {
            krb5_klog_syslog(LOG_WARNING,
                             "S4U X.509: cert missing service context "
                             "extension; proceeding without auth details");
        }
    }

    /* Resolve user principal and populate e_data via service handler */
    ret = h->verify_context(kcontext, h, cert, princ, flags, svc_ctx, entry_out);
    if (ret == 0 && *entry_out != NULL && !h->encrypted_context &&
        ipadb_is_workload_identity_principal(kcontext, (*entry_out)->princ)) {
        /* A fresh SSH/other attestation proves the BOT name, not its
         * originating workload context. Never invent replacement claims. */
        ipadb_free_principal(kcontext, *entry_out);
        *entry_out = NULL;
        ret = KRB5KDC_ERR_POLICY;
        goto done;
    }
    if (ret == 0 && h->encrypted_context) {
        struct ipadb_e_data *ied = NULL;

        ret = ipadb_get_edata(*entry_out, &ied);
        if (ret == 0) {
            ret = ipadb_claims_add_string(
                ied->wi_claims, CLAIMS_SOURCE_TYPE_AD,
                IPA_WI_CLAIM_SERVICE_PRINCIPAL, principal_str);
        }
        if (ret == 0)
            ret = ipadb_wi_claims_validate(ied->wi_claims);
        if (ret) {
            ipadb_free_principal(kcontext, *entry_out);
            *entry_out = NULL;
            goto done;
        }
    }
    if (ret == 0) {
        /*
         * For the generic handler, set s4u->service_type and s4u->auth_methods
         * here where stype is still valid (it's owned by ib, freed below).
         * SSH and OIDC handlers set these fields themselves from the parsed
         * context; the generic handler has no context to draw from.
         */
        struct ipadb_e_data *ied = NULL;
        if (h == &generic_s4u_handler && *entry_out &&
            ipadb_get_edata(*entry_out, &ied) == 0 && ied->s4u) {
            if (!ied->s4u->service_type)
                ied->s4u->service_type = strdup(stype);
            if (!ied->s4u->auth_methods) {
                char **am = calloc(2, sizeof(char *));
                if (am) {
                    am[0] = strdup("unknown");
                    if (am[0])
                        ied->s4u->auth_methods = am;
                    else
                        free(am);
                }
            }
        }

        const char *log_method = "unknown";
        if (*entry_out &&
            (ied || ipadb_get_edata(*entry_out, &ied) == 0) && ied->s4u)
            log_method = (ied->s4u->auth_methods && ied->s4u->auth_methods[0])
                         ? ied->s4u->auth_methods[0] : "unknown";
        krb5_klog_syslog(LOG_INFO,
                         "S4U X.509: attested S4U2Self type='%s' "
                         "method='%s' host='%s'",
                         stype, log_method, principal_str);

        /*
         * Apply the server's per-indicator ticket lifetime limit to the
         * returned client entry so the KDC caps the S4U2Self ticket at
         * issuance.
         *
         * ipa_kdcpolicy_check_tgs() runs with the service's TGT indicators
         * (empty for keytab-authenticated services) rather than the indicators
         * being added by ipadb_v9_issue_pac() for this S4U2Self ticket.
         * Setting entry->max_life here is the only way to enforce the
         * krbAuthIndMaxTicketLife;{svc}-authn--{method} limit on the initial
         * S4U2Self ticket.  The check_tgs path remains responsible for
         * delegated (S4U2Proxy) tickets whose incoming ticket already carries
         * the indicators.
         *
         * Apply the tightest limit across all auth_methods for this stype.
         */
        if (*entry_out && hed_s4u && hed_s4u->n_s4u_ind_limits > 0 &&
            ied && ied->s4u && ied->s4u->service_type) {
            char **methods = ied->s4u->auth_methods;
            for (int mi = 0; methods && methods[mi]; mi++) {
                char *ind = NULL;
                if (asprintf(&ind, "%s-authn:%s",
                             ied->s4u->service_type, methods[mi]) < 0)
                    continue;
                for (int k = 0; k < hed_s4u->n_s4u_ind_limits; k++) {
                    if (strcmp(hed_s4u->s4u_ind_limits[k].indicator, ind) != 0)
                        continue;
                    krb5_deltat lim =
                        hed_s4u->s4u_ind_limits[k].limits.max_life;
                    if (lim > 0 &&
                        ((*entry_out)->max_life == 0 ||
                         lim < (*entry_out)->max_life)) {
                        (*entry_out)->max_life = lim;
                        krb5_klog_syslog(LOG_INFO,
                                         "S4U X.509: capping S4U2Self "
                                         "lifetime to %ld s (indicator '%s')",
                                         (long)lim, ind);
                    }
                    break;
                }
                free(ind);
            }
        }
    }

done:
    KERBEROS_SERVICE_ISSUER_BINDING_free(ib);
    if (svc_ctx && h && h->free_context)
        h->free_context(svc_ctx);
    X509_free(cert);
    EVP_PKEY_free(derived_key);
    OPENSSL_cleanse(encryption_key, sizeof(encryption_key));
    krb5_free_principal(kcontext, host_princ);
    if (host_entry)
        ipadb_free_principal(kcontext, host_entry);
    return ret;
}

/* ------------------------------------------------------------------ *
 * Vtable entry point — detects FIPS mode and delegates to the impl.  *
 * ------------------------------------------------------------------ */
krb5_error_code
ipadb_get_s4u_x509_principal(krb5_context kcontext,
                              const krb5_data *client_cert,
                              krb5_const_principal princ,
                              unsigned int flags,
                              krb5_db_entry **entry_out)
{
    return ipadb_get_s4u_x509_principal_impl(
        kcontext, client_cert, princ, flags, entry_out,
        EVP_default_properties_is_fips_enabled(NULL));
}

#endif /* BUILD_IPA_S4U_X509 */

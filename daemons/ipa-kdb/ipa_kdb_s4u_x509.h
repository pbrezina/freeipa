/*
 * MIT Kerberos KDC database backend for FreeIPA
 *
 * S4U2Self X.509 attestation certificate verification.
 *
 * Authors: Pavel Březina <pbrezina@redhat.com>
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

#ifndef IPA_KDB_S4U_X509_H
#define IPA_KDB_S4U_X509_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include <kdb.h>
#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

/*
 * OID strings for the custom X.509 extensions.
 * Placed under the IPA Kerberos certificate extensions sub-arc.
 */
#define OID_KERBEROS_SERVICE_ISSUER_BINDING "2.16.840.1.113730.3.8.15.3.1"
#define OID_SSH_AUTHN_CONTEXT               "2.16.840.1.113730.3.8.15.3.2"
#define OID_OIDC_AUTHN_CONTEXT              "2.16.840.1.113730.3.8.15.3.3"
#define OID_WORKLOAD_IDENTITY_CONTEXT       "2.16.840.1.113730.3.8.15.3.7"

#define OID_PKINIT_SAN "1.3.6.1.5.2.2"

#define WORKLOAD_ENCRYPTION_KEY_LEN 32
#define WORKLOAD_GCM_NONCE_LEN 12
#define WORKLOAD_GCM_TAG_LEN 16
#define WORKLOAD_CONTEXT_MAX_PLAINTEXT 16384

typedef struct workload_metadata_entry_st {
    ASN1_UTF8STRING *key;
    ASN1_UTF8STRING *value;
} WORKLOAD_METADATA_ENTRY;

DEFINE_STACK_OF(WORKLOAD_METADATA_ENTRY)
DECLARE_ASN1_FUNCTIONS(WORKLOAD_METADATA_ENTRY)

typedef STACK_OF(WORKLOAD_METADATA_ENTRY) WORKLOAD_METADATA;
DECLARE_ASN1_FUNCTIONS(WORKLOAD_METADATA)

/* Validate bounded UTF-8 text and unique, non-empty keys. */
bool workload_metadata_valid(const WORKLOAD_METADATA *metadata);

/* RFC 5084 GCMParameters; only an explicit 16-byte ICV is supported. */
typedef struct workload_gcm_parameters_st {
    ASN1_OCTET_STRING *nonce;
    ASN1_INTEGER *icv_len;
} WORKLOAD_GCM_PARAMETERS;

DECLARE_ASN1_FUNCTIONS(WORKLOAD_GCM_PARAMETERS)

typedef struct encrypted_workload_context_st {
    ASN1_INTEGER *version;
    X509_ALGOR *algorithm;
    ASN1_OCTET_STRING *encrypted_data; /* ciphertext || authentication tag */
} ENCRYPTED_WORKLOAD_CONTEXT;

DECLARE_ASN1_FUNCTIONS(ENCRYPTED_WORKLOAD_CONTEXT)

typedef struct workload_identity_context_st {
    ASN1_INTEGER *version;
    ASN1_OCTET_STRING *oauth2_token;
    ASN1_UTF8STRING *service_request_id;
    WORKLOAD_METADATA *metadata; /* [0] EXPLICIT OPTIONAL */
} WORKLOAD_IDENTITY_CONTEXT;

DECLARE_ASN1_FUNCTIONS(WORKLOAD_IDENTITY_CONTEXT)

/* These helpers borrow their inputs. The decoder returns owned context whose
 * ASN.1 free function clears token and metadata storage, including on errors. */
bool workload_identity_context_valid(const WORKLOAD_IDENTITY_CONTEXT *context);
WORKLOAD_IDENTITY_CONTEXT *decode_workload_identity_context(
    const unsigned char *data, size_t len);

struct ipadb_workload_metadata_entry {
    char *key;
    char *value;
};

/* Owns all strings and entries. metadata is always NULL-terminated, including
 * for absent or empty metadata. metadata_count excludes the terminating NULL.
 */
struct ipadb_workload_identity_context {
    char *oauth2_token;
    char *service_request_id;
    size_t metadata_count;
    struct ipadb_workload_metadata_entry **metadata;
};

/* Borrow an ASN.1-decoded context and return independent, NUL-terminated UTF-8
 * copies in metadata order. Return KRB5KDC_ERR_PREAUTH_FAILED on validation
 * failure or ENOMEM on conversion allocation failure; leave *context_out NULL
 * on error. Free the result with workload_identity_context_free(). */
krb5_error_code workload_identity_context_parse(
    const WORKLOAD_IDENTITY_CONTEXT *asn1_context,
    struct ipadb_workload_identity_context **context_out);

/* Securely clear strings and free a native context, including partially
 * constructed contexts. NULL is accepted. */
void workload_identity_context_free(
    struct ipadb_workload_identity_context *context);

/* ------------------------------------------------------------------ *
 * ASN.1 type definitions for the custom X.509 extensions.
 *
 * id-ce-kerberosServiceIssuerBinding:
 *   SEQUENCE {
 *     version     INTEGER (0),
 *     serviceType UTF8String,        -- "ssh", "oidc", "pam", ...
 *     principal   UTF8String,
 *     enctype     INTEGER,
 *     kvno        INTEGER,
 *     sigAlg      AlgorithmIdentifier,
 *     serviceKey  SubjectPublicKeyInfo,
 *     binding     OCTET STRING
 *   }
 *
 * id-ce-sshAuthnContext (OID ...3.2):
 *   SEQUENCE {
 *     version         INTEGER (0),
 *     authMethod      UTF8String,
 *     sessionId       OCTET STRING,
 *     keyFingerprint  [0] EXPLICIT UTF8String OPTIONAL,
 *     clientAddress   [1] EXPLICIT UTF8String OPTIONAL
 *   }
 *
 * id-ce-oidcAuthnContext (OID ...3.3):
 *   SEQUENCE {
 *     version         INTEGER (0),
 *     issuer          UTF8String,
 *     clientId        UTF8String OPTIONAL,
 *     accessTokenHash OCTET STRING,
 *     amrValues       SEQUENCE OF UTF8String OPTIONAL,
 *     clientAddress   [0] EXPLICIT UTF8String OPTIONAL
 *   }
 *   clientId (0x0C) and accessTokenHash (0x04) carry distinct tags so the
 *   optional clientId is unambiguous to decoders.  amrValues is decoded as
 *   STACK_OF(ASN1_UTF8STRING) via ASN1_SEQUENCE_OF_OPT.
 * ------------------------------------------------------------------ */

typedef struct kerberos_service_issuer_binding_st {
    ASN1_INTEGER      *version;
    ASN1_UTF8STRING   *service_type;   /* "ssh", "oidc", "pam", ... */
    ASN1_UTF8STRING   *principal;
    ASN1_INTEGER      *enctype;
    ASN1_INTEGER      *kvno;
    X509_ALGOR        *sig_alg;
    X509_PUBKEY       *service_key;
    ASN1_OCTET_STRING *binding;
} KERBEROS_SERVICE_ISSUER_BINDING;

DECLARE_ASN1_FUNCTIONS(KERBEROS_SERVICE_ISSUER_BINDING)

typedef struct ssh_authn_context_st {
    ASN1_INTEGER      *version;
    ASN1_UTF8STRING   *auth_method;
    ASN1_OCTET_STRING *session_id;
    ASN1_UTF8STRING   *key_fingerprint;  /* [0] EXPLICIT OPTIONAL */
    ASN1_UTF8STRING   *client_address;   /* [1] EXPLICIT OPTIONAL */
} SSH_AUTHN_CONTEXT;

DECLARE_ASN1_FUNCTIONS(SSH_AUTHN_CONTEXT)

typedef struct oidc_authn_context_st {
    ASN1_INTEGER              *version;
    ASN1_UTF8STRING           *issuer;
    ASN1_UTF8STRING           *client_id;     /* OPTIONAL, no explicit tag */
    ASN1_OCTET_STRING         *access_token_hash;
    STACK_OF(ASN1_UTF8STRING) *amr_values;    /* OPTIONAL SEQUENCE OF UTF8String */
    ASN1_UTF8STRING           *client_address; /* [0] EXPLICIT OPTIONAL */
} OIDC_AUTHN_CONTEXT;

DECLARE_ASN1_FUNCTIONS(OIDC_AUTHN_CONTEXT)

/* Service type handler callbacks and metadata. */
typedef EVP_PKEY *(*s4u_parse_pubkey_fn)(const unsigned char *data,
                                         size_t len);

struct ipa_s4u_cert_handler;

typedef krb5_error_code (*s4u_verify_context_fn)(
    krb5_context kcontext,
    const struct ipa_s4u_cert_handler *h,
    X509 *cert,
    krb5_const_principal hint_princ,
    unsigned int flags,
    const void *svc_context,
    krb5_db_entry **entry_out);

/* Parse a service context extension from DER bytes; return opaque pointer or
 * NULL on parse / version failure.  Caller must free via free_context_fn. */
typedef void *(*s4u_parse_context_fn)(const unsigned char *data, size_t len);

typedef void  (*s4u_free_context_fn)(void *ctx);

/* Which LDAP key store the handler's pubkey matching uses. */
enum s4u_key_store {
    S4U_KEY_STORE_ATTESTATION, /* ipaKrbServiceAttestationKey → keys[]   */
    S4U_KEY_STORE_SSH,         /* ipasshpubkey            → ssh_pubkeys[] */
};

struct ipa_s4u_cert_handler {
    const char             *service_type;    /* NULL = generic fallback */
    enum s4u_key_store      key_store;
    const char             *hkdf_salt;       /* NULL = derive from service type */
    const char             *binding_label;   /* NULL = derive from service type */
    const char             *context_ext_oid; /* NULL = no context extension */
    bool                    encrypted_context; /* required, not advisory */
    const char             *ldap_pubkey_attr;
    s4u_parse_pubkey_fn     parse_pubkey;
    s4u_parse_context_fn    parse_context;   /* NULL = no context extension */
    s4u_free_context_fn     free_context;    /* NULL = no context extension */
    s4u_verify_context_fn   verify_context;
};

/*
 * Test-only interfaces
 *
 * Internal implementation helpers with external linkage so unit tests can
 * link the production source as a separate translation unit.  These are not
 * part of the IPA-KDB plugin API; callbacks and handler tables remain private.
 */
struct ipadb_e_data;

krb5_error_code hkdf_sha256(const unsigned char *ikm, size_t ikm_len,
                            const char *salt, size_t salt_len,
                            const unsigned char *info, size_t info_len,
                            unsigned char *out, size_t out_len);

krb5_error_code derive_encryption_key(
    const unsigned char *ikm, size_t ikm_len, const char *principal,
    krb5_enctype enctype, uint32_t kvno,
    unsigned char out[WORKLOAD_ENCRYPTION_KEY_LEN]);

/* Return the DER length and an OPENSSL_free()-owned AAD buffer, or <= 0. */
int encode_workload_context_aad(X509 *cert, ENCRYPTED_WORKLOAD_CONTEXT *envelope,
                                unsigned char **out);

/* Authenticate before parsing. On success the workload handler's
 * free_context callback owns cleanup of *context_out; errors leave it NULL. */
krb5_error_code decrypt_workload_identity_context(
    X509 *cert, const unsigned char key[WORKLOAD_ENCRYPTION_KEY_LEN],
    WORKLOAD_IDENTITY_CONTEXT **context_out);

krb5_error_code derive_attestation_key(const unsigned char *ikm, size_t ikm_len,
                                       const char *hkdf_salt,
                                       const char *hostname, const char *realm,
                                       uint32_t kvno, int fips_mode,
                                       EVP_PKEY **pkey_out);

krb5_error_code verify_binding_signature(EVP_PKEY *derived_key,
                                         X509_PUBKEY *spki,
                                         const char *principal_str,
                                         uint32_t kvno,
                                         const char *binding_label,
                                         const ASN1_OCTET_STRING *binding);

EVP_PKEY *parse_openssh_pubkey(const unsigned char *data, size_t len);

krb5_error_code cert_get_pkinit_san_principal(krb5_context kcontext, X509 *cert,
                                              krb5_principal *princ_out);

krb5_error_code s4u_lookup_cert_user(krb5_context kcontext,
                                     X509 *cert,
                                     krb5_const_principal hint_princ,
                                     unsigned int flags,
                                     krb5_db_entry **entry_out,
                                     struct ipadb_e_data **ied_out);

bool cert_is_current(const X509 *cert, time_t now);

krb5_error_code ipadb_get_s4u_x509_principal_impl(krb5_context kcontext,
                                                  const krb5_data *client_cert,
                                                  krb5_const_principal princ,
                                                  unsigned int flags,
                                                  krb5_db_entry **entry_out,
                                                  int fips_mode);

const struct ipa_s4u_cert_handler *find_handler(const char *service_type);

#endif /* IPA_KDB_S4U_X509_H */

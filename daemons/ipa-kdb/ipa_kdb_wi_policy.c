/*
 * Fail-closed PAC policy for workload identity tickets.
 * Copyright (C) 2026 Red Hat
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "config.h"

#include <profile.h>
#include <openssl/asn1t.h>

#include "ipa_kdb.h"
#include "ipa_kdb_claims.h"
#include <gen_ndr/krb5pac.h>
#include "ipa_kdb_s4u_x509.h"
#include "ipa_kdb_mspac_private.h"

/*
 * Only certificate extraction is needed here. MIT has already authenticated
 * and processed PA-S4U-X509-USER before calling the KDB's TGS policy hook.
 * Describe the wire format rather than depending on private libkrb5 structs.
 */
typedef struct {
    ASN1_INTEGER *nonce;
    ASN1_TYPE *name;
    ASN1_GENERALSTRING *realm;
    ASN1_OCTET_STRING *certificate;
    ASN1_BIT_STRING *options;
} IPA_S4U_USER_ID;

typedef struct {
    IPA_S4U_USER_ID *user;
    ASN1_TYPE *checksum;
} IPA_S4U_X509_USER;

DECLARE_ASN1_ITEM(IPA_S4U_USER_ID)
DECLARE_ASN1_ITEM(IPA_S4U_X509_USER)

ASN1_SEQUENCE(IPA_S4U_USER_ID) = {
    ASN1_EXP(IPA_S4U_USER_ID, nonce, ASN1_INTEGER, 0),
    ASN1_EXP_OPT(IPA_S4U_USER_ID, name, ASN1_ANY, 1),
    ASN1_EXP(IPA_S4U_USER_ID, realm, ASN1_GENERALSTRING, 2),
    ASN1_EXP_OPT(IPA_S4U_USER_ID, certificate, ASN1_OCTET_STRING, 3),
    ASN1_EXP_OPT(IPA_S4U_USER_ID, options, ASN1_BIT_STRING, 4),
} ASN1_SEQUENCE_END(IPA_S4U_USER_ID)

ASN1_SEQUENCE(IPA_S4U_X509_USER) = {
    ASN1_EXP(IPA_S4U_X509_USER, user, IPA_S4U_USER_ID, 0),
    ASN1_EXP(IPA_S4U_X509_USER, checksum, ASN1_ANY, 1),
} ASN1_SEQUENCE_END(IPA_S4U_X509_USER)

static krb5_error_code
workload_request(const krb5_kdc_req *request, bool *workload)
{
    krb5_error_code ret = 0;

    *workload = false;
    for (size_t i = 0;
         request->padata != NULL && request->padata[i] != NULL; i++) {
        const krb5_pa_data *pa = request->padata[i];
        const unsigned char *p;
        IPA_S4U_X509_USER *s4u;
        X509 *cert = NULL;
        ASN1_OBJECT *oid = NULL;

        if (pa->pa_type != KRB5_PADATA_S4U_X509_USER)
            continue;
        p = pa->contents;
        s4u = (IPA_S4U_X509_USER *)ASN1_item_d2i(
            NULL, &p, pa->length, ASN1_ITEM_rptr(IPA_S4U_X509_USER));
        if (s4u == NULL || p != pa->contents + pa->length) {
            ASN1_item_free((ASN1_VALUE *)s4u,
                           ASN1_ITEM_rptr(IPA_S4U_X509_USER));
            return KRB5KDC_ERR_POLICY;
        }
        if (s4u->user->certificate != NULL) {
            const ASN1_STRING *encoded = s4u->user->certificate;
            const unsigned char *start = ASN1_STRING_get0_data(encoded);

            p = start;
            cert = d2i_X509(NULL, &p, ASN1_STRING_length(encoded));
            oid = OBJ_txt2obj(OID_WORKLOAD_IDENTITY_CONTEXT, 1);
            if (cert == NULL || oid == NULL ||
                p != start + ASN1_STRING_length(encoded)) {
                ret = KRB5KDC_ERR_POLICY;
            } else if (X509_get_ext_by_OBJ(cert, oid, -1) >= 0) {
                *workload = true;
            }
        }
        ASN1_OBJECT_free(oid);
        X509_free(cert);
        ASN1_item_free((ASN1_VALUE *)s4u,
                       ASN1_ITEM_rptr(IPA_S4U_X509_USER));
        if (ret || *workload)
            return ret;
    }
    return 0;
}

static krb5_error_code pac_enabled(krb5_context context,
                                    krb5_db_entry *server)
{
    profile_t profile = NULL;
    char *realm = NULL;
    bool with_pac, with_pad;
    const char *names[] = { "realms", NULL, "disable_pac", NULL };
    char **values = NULL;
    int disabled = 0;
    krb5_error_code ret;

    if (server->attributes & KRB5_KDB_NO_AUTH_DATA_REQUIRED)
        return KRB5KDC_ERR_POLICY;
    get_authz_data_types(context, server, &with_pac, &with_pad);
    if (!with_pac)
        return KRB5KDC_ERR_POLICY;
    ret = krb5_get_default_realm(context, &realm);
    if (ret)
        return ret;
    ret = krb5_get_profile(context, &profile);
    if (ret == 0) {
        /* KDC contexts include kdc.conf in this profile. */
        names[1] = realm;
        ret = profile_get_values(profile, names, &values);
        if (ret == PROF_NO_RELATION || ret == PROF_NO_SECTION)
            ret = 0;
        if (ret == 0 && values != NULL && values[1] != NULL) {
            /* KDC and libkrb5 boolean readers differ on duplicate values. */
            ret = KRB5KDC_ERR_POLICY;
        }
        if (ret == 0) {
            ret = profile_get_boolean(profile, "realms", realm, "disable_pac",
                                       0, &disabled);
        }
        profile_free_list(values);
        profile_release(profile);
    }
    krb5_free_default_realm(context, realm);
    return ret ? ret : disabled ? KRB5KDC_ERR_POLICY : 0;
}

krb5_error_code
ipadb_wi_check_policy_tgs(krb5_context context, krb5_kdc_req *request,
                         krb5_db_entry *server, krb5_ticket *ticket,
                         const char **status, krb5_pa_data ***e_data)
{
    const krb5_ticket *subject = ticket;
    krb5_authdata **authdata = NULL;
    krb5_pac pac = NULL;
    bool initial = false;
    krb5_error_code ret;

    *status = NULL;
    *e_data = NULL;
    ret = workload_request(request, &initial);
    if (ret)
        goto done;
    if (!initial) {
        if (!(request->kdc_options & KDC_OPT_CNAME_IN_ADDL_TKT))
            return 0;
        if (request->second_ticket == NULL ||
            request->second_ticket[0] == NULL ||
            request->second_ticket[0]->enc_part2 == NULL) {
            ret = KRB5KDC_ERR_POLICY;
            goto done;
        }
        subject = request->second_ticket[0];
        if (!ipadb_is_workload_identity_principal(
                context, subject->enc_part2->client))
            return 0;
    }

    ret = pac_enabled(context, server);
    if (ret)
        goto done;
    /* Without a subject PAC MIT skips issue_pac(), even for S4U2Self. */
    if (subject == NULL || subject->enc_part2 == NULL ||
        (subject->enc_part2->flags & TKT_FLG_ANONYMOUS)) {
        ret = KRB5KDC_ERR_POLICY;
        goto done;
    }
    ret = krb5_find_authdata(context, subject->enc_part2->authorization_data,
                             NULL, KRB5_AUTHDATA_WIN2K_PAC, &authdata);
    if (ret)
        goto done;
    if (authdata == NULL || authdata[0] == NULL || authdata[1] != NULL) {
        ret = KRB5KDC_ERR_POLICY;
        goto done;
    }
    ret = krb5_pac_parse(context, authdata[0]->contents,
                         authdata[0]->length, &pac);
    if (ret == 0 && !initial)
        ret = ipadb_wi_claims_check_pac(context, pac);

done:
    if (ret)
        *status = "Workload identity requires a PAC with IPA client claims";
    krb5_free_authdata(context, authdata);
    krb5_pac_free(context, pac);
    return ret;
}

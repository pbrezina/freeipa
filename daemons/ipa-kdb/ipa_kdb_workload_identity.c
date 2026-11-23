/*
 * Copyright (C) 2026 FreeIPA Contributors see COPYING for license
 *
 * Virtual workload identity principals backed by local IPA users.
 */

#include "config.h"

#ifdef BUILD_IPA_S4U_X509

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ipa_kdb.h"

/* The current name encoding is a low-level implementation detail. */
#define WORKLOAD_IDENTITY_PREFIX "BOT-"
#define WORKLOAD_IDENTITY_RANDOM_BYTES 8
#define WORKLOAD_IDENTITY_NAME_MAX 32

bool
ipadb_is_workload_identity_principal(krb5_context context,
                                     krb5_const_principal principal)
{
    const krb5_data *name;

    if (krb5_princ_size(context, principal) != 1)
        return false;

    name = krb5_princ_component(context, principal, 0);
    return name->length >= sizeof(WORKLOAD_IDENTITY_PREFIX) - 1 &&
           memcmp(name->data, WORKLOAD_IDENTITY_PREFIX,
                  sizeof(WORKLOAD_IDENTITY_PREFIX) - 1) == 0;
}

static bool
wi_local_principal(struct ipadb_context *ipactx,
                    krb5_const_principal principal)
{
    return ipactx->realm != NULL &&
           principal->realm.length == strlen(ipactx->realm) &&
           memcmp(principal->realm.data, ipactx->realm,
                  principal->realm.length) == 0;
}

/* A canonical, nonzero POSIX UID. UINT32_MAX is the invalid UID sentinel. */
static bool
wi_parse_uid(const char *data, size_t length, uint32_t *uid)
{
    uint64_t value = 0;

    if (length == 0 || length > 10 || data[0] == '0')
        return false;

    for (size_t i = 0; i < length; i++) {
        if (data[i] < '0' || data[i] > '9')
            return false;
        value = value * 10 + (data[i] - '0');
    }
    if (value >= UINT32_MAX)
        return false;

    *uid = (uint32_t)value;
    return true;
}

static krb5_error_code
wi_check_user(krb5_context context, struct ipadb_context *ipactx,
              krb5_db_entry *entry, struct ipadb_e_data **ied)
{
    krb5_timestamp now;
    krb5_error_code ret;

    if (!entry || !entry->princ ||
        !wi_local_principal(ipactx, entry->princ) ||
        krb5_princ_size(context, entry->princ) != 1 ||
        ipadb_is_workload_identity_principal(context, entry->princ) ||
        ipadb_get_edata(entry, ied) != 0 ||
        !(*ied)->ipa_user || !(*ied)->entry_dn)
        return KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN;

    if (entry->attributes & KRB5_KDB_DISALLOW_ALL_TIX)
        return KRB5KDC_ERR_CLIENT_REVOKED;

    ret = krb5_timeofday(context, &now);
    if (ret)
        return ret;
    if (entry->expiration && entry->expiration <= now)
        return KRB5KDC_ERR_NAME_EXP;

    return 0;
}

krb5_error_code
ipadb_make_workload_identity_principal(krb5_context context,
                                       krb5_db_entry *entry)
{
    struct ipadb_context *ipactx = ipadb_get_context(context);
    struct ipadb_e_data *ied = NULL;
    LDAPMessage *result = NULL;
    LDAPMessage *user;
    struct berval **values = NULL;
    char *attrs[] = { "uidNumber", NULL };
    unsigned char random_bytes[WORKLOAD_IDENTITY_RANDOM_BYTES];
    char suffix[2 * WORKLOAD_IDENTITY_RANDOM_BYTES + 1];
    char name[WORKLOAD_IDENTITY_NAME_MAX + 1];
    krb5_data random_data = {
        .length = sizeof(random_bytes),
        .data = (char *)random_bytes,
    };
    krb5_principal wi_princ = NULL;
    uint32_t uid;
    int length;
    krb5_error_code ret;

    if (!ipactx)
        return KRB5_KDB_DBNOTINITED;

    ret = wi_check_user(context, ipactx, entry, &ied);
    if (ret)
        return ret;

    ret = ipadb_simple_search(ipactx, ied->entry_dn, LDAP_SCOPE_BASE,
                              "(objectClass=posixAccount)", attrs, &result);
    if (ret)
        goto done;

    if (ldap_count_entries(ipactx->lcontext, result) != 1) {
        ret = KRB5_KDB_NOENTRY;
        goto done;
    }
    user = ldap_first_entry(ipactx->lcontext, result);
    values = ldap_get_values_len(ipactx->lcontext, user, "uidNumber");
    if (!values || !values[0] || values[1] ||
        !wi_parse_uid(values[0]->bv_val, values[0]->bv_len, &uid)) {
        ret = KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN;
        goto done;
    }

    ret = krb5_c_random_make_octets(context, &random_data);
    if (ret)
        goto done;
    for (size_t i = 0; i < sizeof(random_bytes); i++)
        snprintf(suffix + 2 * i, 3, "%02x", random_bytes[i]);

    length = snprintf(name, sizeof(name),
                      WORKLOAD_IDENTITY_PREFIX "%" PRIu32 "-%s", uid, suffix);
    if (length < 0 || (size_t)length >= sizeof(name)) {
        ret = KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN;
        goto done;
    }

    ret = krb5_build_principal_ext(context, &wi_princ,
                                   entry->princ->realm.length,
                                   entry->princ->realm.data,
                                   (unsigned int)length, name, 0U);
    if (ret)
        goto done;

    /* Keep the backing account, policy, and authorization identity. */
    krb5_free_principal(context, entry->princ);
    entry->princ = wi_princ;

done:
    ldap_value_free_len(values);
    ldap_msgfree(result);
    return ret;
}

/*
 * Resolve a workload identity principal for an attestation or a
 * constrained-delegation client lookup.
 * The caller must not use this as an ordinary AS/password lookup.
 */
krb5_error_code
ipadb_get_workload_identity_principal(krb5_context context,
                                      krb5_const_principal principal,
                                      unsigned int flags,
                                      krb5_db_entry **entry_out)
{
    struct ipadb_context *ipactx = ipadb_get_context(context);
    struct ipadb_e_data *ied = NULL;
    const krb5_data *name;
    const size_t prefix_length = sizeof(WORKLOAD_IDENTITY_PREFIX) - 1;
    size_t uid_length;
    uint32_t uid;
    char *base = NULL;
    char *filter = NULL;
    char *user_name = NULL;
    char *user_dn = NULL;
    char *attrs[] = { "krbCanonicalName", "krbPrincipalName", NULL };
    LDAPMessage *result = NULL;
    LDAPMessage *user;
    krb5_principal user_principal = NULL;
    krb5_principal wi_princ = NULL;
    krb5_db_entry *entry = NULL;
    krb5_error_code ret;

    *entry_out = NULL;
    if (!ipactx)
        return KRB5_KDB_DBNOTINITED;
    if (!ipadb_is_workload_identity_principal(context, principal) ||
        !wi_local_principal(ipactx, principal))
        return KRB5_KDB_NOENTRY;

    name = krb5_princ_component(context, principal, 0);
    if (name->length > WORKLOAD_IDENTITY_NAME_MAX ||
        name->length <= prefix_length + 1 + 2 * WORKLOAD_IDENTITY_RANDOM_BYTES)
        return KRB5_KDB_NOENTRY;
    uid_length = name->length - prefix_length - 1 -
                 2 * WORKLOAD_IDENTITY_RANDOM_BYTES;
    if (name->data[prefix_length + uid_length] != '-' ||
        !wi_parse_uid(name->data + prefix_length, uid_length, &uid))
        return KRB5_KDB_NOENTRY;
    for (size_t i = prefix_length + uid_length + 1; i < name->length; i++) {
        if (!((name->data[i] >= '0' && name->data[i] <= '9') ||
              (name->data[i] >= 'a' && name->data[i] <= 'f')))
            return KRB5_KDB_NOENTRY;
    }

    /*
     * A local certificate-only S4U request first discovers the user's realm
     * through an AS exchange. PREAUTH_REQUIRED carries that realm in the
     * error's server name. Do not return the owner's keys or preauth data:
     * this unauthenticated path must never permit an AS workload identity
     * login.
     */
    if (flags & KRB5_KDB_FLAG_REFERRAL_OK)
        return KRB5KDC_ERR_PREAUTH_REQUIRED;

    if (asprintf(&base, "cn=users,cn=accounts,%s", ipactx->base) < 0 ||
        asprintf(&filter, "(&(objectClass=posixAccount)(uidNumber=%" PRIu32 "))",
                 uid) < 0) {
        ret = ENOMEM;
        goto done;
    }

    ret = ipadb_simple_search(ipactx, base, LDAP_SCOPE_ONELEVEL,
                              filter, attrs, &result);
    if (ret)
        goto done;
    if (ldap_count_entries(ipactx->lcontext, result) != 1) {
        ret = KRB5_KDB_NOENTRY;
        goto done;
    }
    user = ldap_first_entry(ipactx->lcontext, result);
    user_dn = ldap_get_dn(ipactx->lcontext, user);
    if (!user_dn) {
        ret = ENOMEM;
        goto done;
    }
    ret = ipadb_ldap_attr_to_str(ipactx->lcontext, user, "krbCanonicalName",
                                &user_name);
    if (ret == ENOENT)
        ret = ipadb_ldap_attr_to_str(ipactx->lcontext, user, "krbPrincipalName",
                                    &user_name);
    if (ret) {
        if (ret == ENOENT)
            ret = KRB5_KDB_NOENTRY;
        goto done;
    }

    ret = krb5_parse_name_flags(context, user_name,
                                KRB5_PRINCIPAL_PARSE_REQUIRE_REALM,
                                &user_principal);
    if (ret)
        goto done;
    if (!wi_local_principal(ipactx, user_principal) ||
        krb5_princ_size(context, user_principal) != 1 ||
        ipadb_is_workload_identity_principal(context, user_principal)) {
        ret = KRB5_KDB_NOENTRY;
        goto done;
    }

    ret = ipadb_get_principal(context, user_principal, flags, &entry);
    if (ret)
        goto done;
    ret = wi_check_user(context, ipactx, entry, &ied);
    if (ret)
        goto done;
    /* A directory alias must not redirect the lookup to another account. */
    if (strcmp(ied->entry_dn, user_dn) != 0) {
        ret = KRB5_KDB_NOENTRY;
        goto done;
    }

    ret = krb5_copy_principal(context, principal, &wi_princ);
    if (ret)
        goto done;
    krb5_free_principal(context, entry->princ);
    entry->princ = wi_princ;
    *entry_out = entry;
    entry = NULL;

done:
    if (entry)
        ipadb_free_principal(context, entry);
    krb5_free_principal(context, user_principal);
    ldap_memfree(user_dn);
    ldap_msgfree(result);
    free(base);
    free(filter);
    free(user_name);
    return ret;
}

#endif /* BUILD_IPA_S4U_X509 */

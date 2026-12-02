/*
    Authors:
        Pavel Březina <pbrezina@redhat.com>

    Copyright (C) 2026 Red Hat

    Virtual workload identity principals backed by local IPA users.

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

#include "config.h"

#ifdef BUILD_IPA_S4U_X509

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ipa_kdb.h"

/* The name encoding is an internal IPA-KDB implementation detail. */
#define WI_PREFIX "BOT-"
#define WI_SUFFIX_LENGTH 16
#define WI_NAME_MAX 32

#define WI_MAX_TICKET_LIFE (5 * 60)

static void
wi_apply_ticket_policy(krb5_db_entry *entry)
{
    /* Zero means no client-specific limit. Preserve tighter limits. */
    if (entry->max_life == 0 || entry->max_life > WI_MAX_TICKET_LIFE) {
        entry->max_life = WI_MAX_TICKET_LIFE;
    }
}

/* A canonical, nonzero POSIX UID. UINT32_MAX is the invalid UID sentinel. */
static bool
wi_parse_uid(const char *data, size_t length, uint32_t *uid)
{
    uint64_t value = 0;

    if (length == 0 || length > 10 || data[0] == '0') {
        return false;
    }

    for (size_t i = 0; i < length; i++) {
        if (data[i] < '0' || data[i] > '9') {
            return false;
        }

        value = value * 10 + (data[i] - '0');
    }

    if (value >= UINT32_MAX) {
        return false;
    }

    *uid = (uint32_t)value;

    return true;
}

/* Parse length-counted components, using the same encoding as issuance. */
static bool
wi_principal_uid(krb5_context context, krb5_const_principal principal,
                 uint32_t *uid_out)
{
    const size_t prefix_length = sizeof(WI_PREFIX) - 1;
    const krb5_data *name;
    size_t uid_length;
    uint32_t uid;

    if (!principal || krb5_princ_size(context, principal) != 1) {
        return false;
    }

    name = krb5_princ_component(context, principal, 0);

    /* Prefix, one to ten UID digits, '-', and sixteen alphanumeric bytes. */
    if (name->length < prefix_length + 1 + 1 + WI_SUFFIX_LENGTH ||
        name->length > prefix_length + 10 + 1 + WI_SUFFIX_LENGTH ||
        memcmp(name->data, WI_PREFIX, prefix_length) != 0) {
        return false;
    }

    uid_length = name->length - prefix_length - 1 - WI_SUFFIX_LENGTH;
    if (name->data[prefix_length + uid_length] != '-' ||
        !wi_parse_uid(name->data + prefix_length, uid_length, &uid)) {
        return false;
    }

    for (size_t i = name->length - WI_SUFFIX_LENGTH; i < name->length; i++) {
        char c = name->data[i];

        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z'))) {
            return false;
        }
    }

    if (uid_out) {
        *uid_out = uid;
    }

    return true;
}

/* Recognize the encoding; resolution separately requires the local realm. */
bool
ipadb_is_workload_identity_principal(krb5_context context,
                                     krb5_const_principal principal)
{
    return wi_principal_uid(context, principal, NULL);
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
        !(*ied)->ipa_user || !(*ied)->entry_dn) {
        return KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN;
    }

    if (entry->attributes & KRB5_KDB_DISALLOW_ALL_TIX) {
        return KRB5KDC_ERR_CLIENT_REVOKED;
    }

    ret = krb5_timeofday(context, &now);
    if (ret) {
        return ret;
    }

    if (entry->expiration && entry->expiration <= now) {
        return KRB5KDC_ERR_NAME_EXP;
    }

    return 0;
}

static krb5_error_code
wi_random_suffix(krb5_context context, char suffix[WI_SUFFIX_LENGTH + 1])
{
    static const char alphabet[] =
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const unsigned int alphabet_length = sizeof(alphabet) - 1;
    const unsigned int limit = 256 - 256 % alphabet_length;
    unsigned char bytes[WI_SUFFIX_LENGTH];
    krb5_data random_data = {
        .length = sizeof(bytes),
        .data = (char *)bytes,
    };
    size_t length = 0;
    krb5_error_code ret;

    while (length < WI_SUFFIX_LENGTH) {
        ret = krb5_c_random_make_octets(context, &random_data);
        if (ret) {
            return ret;
        }

        for (size_t i = 0; i < sizeof(bytes) && length < WI_SUFFIX_LENGTH; i++) {
            /* Reject 248..255 so all 62 characters are equally likely. */
            if (bytes[i] < limit) {
                suffix[length++] = alphabet[bytes[i] % alphabet_length];
            }
        }
    }

    suffix[length] = '\0';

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
    char suffix[WI_SUFFIX_LENGTH + 1];
    char name[WI_NAME_MAX + 1];
    krb5_principal wi_princ = NULL;
    uint32_t uid;
    int length;
    krb5_error_code ret;

    if (!ipactx) {
        return KRB5_KDB_DBNOTINITED;
    }

    ret = wi_check_user(context, ipactx, entry, &ied);
    if (ret) {
        return ret;
    }

    ret = ipadb_simple_search(ipactx, ied->entry_dn, LDAP_SCOPE_BASE,
                              "(objectClass=posixAccount)", attrs, &result);
    if (ret) {
        goto done;
    }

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

    ret = wi_random_suffix(context, suffix);
    if (ret) {
        goto done;
    }

    length = snprintf(name, sizeof(name), WI_PREFIX "%" PRIu32 "-%s",
                      uid, suffix);
    if (length < 0 || (size_t)length >= sizeof(name)) {
        ret = KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN;
        goto done;
    }

    ret = krb5_build_principal_ext(context, &wi_princ,
                                   entry->princ->realm.length,
                                   entry->princ->realm.data,
                                   (unsigned int)length, name, 0U);
    if (ret) {
        goto done;
    }

    /* Keep the backing account and authorization identity, but cap WI life. */
    krb5_free_principal(context, entry->princ);
    entry->princ = wi_princ;
    wi_apply_ticket_policy(entry);

done:
    ldap_value_free_len(values);
    ldap_msgfree(result);

    return ret;
}

/*
 * Return the eligible original user's unmodified KDB entry. Callers must first
 * exclude a stored principal of the requested name. This is not an AS lookup
 * and does not prove prior issuance of the workload identity.
 */
static krb5_error_code
wi_get_original_user(krb5_context context, struct ipadb_context *ipactx,
                     uint32_t uid, unsigned int flags,
                     krb5_db_entry **entry_out)
{
    struct ipadb_e_data *ied = NULL;
    char *base = NULL, *filter = NULL, *user_name = NULL, *user_dn = NULL;
    char *attrs[] = { "krbCanonicalName", "krbPrincipalName", NULL };
    LDAPMessage *result = NULL, *user;
    krb5_principal user_principal = NULL;
    krb5_db_entry *entry = NULL;
    krb5_error_code ret;

    *entry_out = NULL;

    if (asprintf(&base, "cn=users,cn=accounts,%s", ipactx->base) < 0 ||
        asprintf(&filter, "(&(objectClass=posixAccount)(uidNumber=%" PRIu32 "))",
                 uid) < 0) {
        ret = ENOMEM;
        goto done;
    }

    ret = ipadb_simple_search(ipactx, base, LDAP_SCOPE_ONELEVEL,
                              filter, attrs, &result);
    if (ret) {
        goto done;
    }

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
    if (ret == ENOENT) {
        ret = ipadb_ldap_attr_to_str(ipactx->lcontext, user, "krbPrincipalName",
                                     &user_name);
    }

    if (ret) {
        if (ret == ENOENT) {
            ret = KRB5_KDB_NOENTRY;
        }

        goto done;
    }

    ret = krb5_parse_name_flags(context, user_name,
                                KRB5_PRINCIPAL_PARSE_REQUIRE_REALM,
                                &user_principal);
    if (ret) {
        goto done;
    }

    /* A non-workload original principal cannot recurse into virtual lookup. */
    if (!wi_local_principal(ipactx, user_principal) ||
        krb5_princ_size(context, user_principal) != 1 ||
        ipadb_is_workload_identity_principal(context, user_principal)) {
        ret = KRB5_KDB_NOENTRY;
        goto done;
    }

    ret = ipadb_get_principal(context, user_principal, flags, &entry);
    if (ret) {
        goto done;
    }

    ret = wi_check_user(context, ipactx, entry, &ied);
    if (ret) {
        goto done;
    }

    /* A directory alias must not redirect the lookup to another account. */
    if (strcmp(ied->entry_dn, user_dn) != 0) {
        ret = KRB5_KDB_NOENTRY;
        goto done;
    }

    *entry_out = entry;
    entry = NULL;

done:
    if (entry) {
        ipadb_free_principal(context, entry);
    }

    krb5_free_principal(context, user_principal);
    ldap_memfree(user_dn);
    ldap_msgfree(result);
    free(base);
    free(filter);
    free(user_name);

    return ret;
}

/* Policy lookups must distinguish virtual WIs from stored names and aliases. */
static krb5_error_code
ipadb_get_workload_identity_user_entry(krb5_context context,
                                        krb5_const_principal principal,
                                        krb5_db_entry **entry_out)
{
    struct ipadb_context *ipactx = ipadb_get_context(context);
    krb5_db_entry *entry = NULL;
    uint32_t uid;
    krb5_error_code ret;

    *entry_out = NULL;

    if (!ipactx) {
        return KRB5_KDB_DBNOTINITED;
    }

    if (!wi_principal_uid(context, principal, &uid) ||
        !wi_local_principal(ipactx, principal)) {
        return 0;
    }

    /* CLIENT alone cannot resolve virtual names. Stored accounts and aliases
     * must win here just as they do during credential resolution. */
    ret = ipadb_get_principal(context, principal, KRB5_KDB_FLAG_CLIENT, &entry);
    if (ret != KRB5_KDB_NOENTRY) {
        goto done;
    }

    ret = wi_get_original_user(context, ipactx, uid, KRB5_KDB_FLAG_CLIENT,
                               &entry);
    if (ret) {
        goto done;
    }

    *entry_out = entry;
    entry = NULL;

done:
    if (entry) {
        ipadb_free_principal(context, entry);
    }

    return ret;
}

krb5_error_code
ipadb_get_workload_identity_user(krb5_context context,
                                 krb5_const_principal principal,
                                 krb5_principal *user_out)
{
    krb5_db_entry *entry = NULL;
    krb5_error_code ret;

    *user_out = NULL;
    ret = ipadb_get_workload_identity_user_entry(context, principal, &entry);
    if (ret || !entry) {
        return ret;
    }

    ret = krb5_copy_principal(context, entry->princ, user_out);
    ipadb_free_principal(context, entry);

    return ret;
}

krb5_error_code
ipadb_get_workload_identity_lifetime(krb5_context context,
                                     krb5_const_principal principal,
                                     krb5_deltat *lifetime_out)
{
    krb5_db_entry *entry = NULL;
    krb5_error_code ret;

    *lifetime_out = 0;
    ret = ipadb_get_workload_identity_user_entry(context, principal, &entry);
    if (ret || !entry) {
        return ret;
    }

    wi_apply_ticket_policy(entry);
    *lifetime_out = entry->max_life;
    ipadb_free_principal(context, entry);

    return 0;
}

/* Shared resolver; callers establish a stored miss and an allowed context. */
krb5_error_code
ipadb_resolve_workload_identity(krb5_context context,
                                krb5_const_principal principal,
                                unsigned int flags,
                                krb5_db_entry **entry_out)
{
    struct ipadb_context *ipactx = ipadb_get_context(context);
    krb5_db_entry *entry = NULL;
    krb5_principal wi_princ = NULL;
    uint32_t uid;
    krb5_error_code ret;

    *entry_out = NULL;

    if (!ipactx) {
        return KRB5_KDB_DBNOTINITED;
    }

    if (!wi_principal_uid(context, principal, &uid) ||
        !wi_local_principal(ipactx, principal)) {
        return KRB5_KDB_NOENTRY;
    }

    /* Discovery may reveal the realm, never the original user's credentials. */
    if (flags & KRB5_KDB_FLAG_REFERRAL_OK) {
        return KRB5KDC_ERR_PREAUTH_REQUIRED;
    }

    ret = wi_get_original_user(context, ipactx, uid, flags, &entry);
    if (ret) {
        return ret;
    }

    ret = krb5_copy_principal(context, principal, &wi_princ);
    if (ret) {
        ipadb_free_principal(context, entry);
        return ret;
    }

    krb5_free_principal(context, entry->princ);
    entry->princ = wi_princ;
    wi_apply_ticket_policy(entry);
    *entry_out = entry;

    return 0;
}

krb5_error_code
ipadb_resolve_workload_identity_for_s4u2proxy(
    krb5_context context, krb5_const_principal principal,
    unsigned int flags, krb5_db_entry **entry_out)
{
    *entry_out = NULL;

    if (!(flags & KRB5_KDB_FLAG_CLIENT) ||
        !(flags & KRB5_KDB_FLAG_CONSTRAINED_DELEGATION) ||
        (flags & KRB5_KDB_FLAG_REFERRAL_OK) ||
        !ipadb_is_workload_identity_principal(context, principal)) {
        return KRB5_KDB_NOENTRY;
    }

    return ipadb_resolve_workload_identity(context, principal, flags, entry_out);
}

#endif /* BUILD_IPA_S4U_X509 */

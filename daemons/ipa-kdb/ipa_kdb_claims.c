/*
 * IPA PAC client claims.
 * Copyright (C) 2026 Red Hat
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "config.h"

#include <errno.h>
#include <limits.h>
#include <string.h>

#include "ipa_kdb_claims.h"
#include <gen_ndr/krb5pac.h>

struct CLAIMS_SET *
ipadb_claims_new(void)
{
    return talloc_zero(NULL, struct CLAIMS_SET);
}

static krb5_error_code
add_entry(struct CLAIMS_SET *claims, enum CLAIMS_SOURCE_TYPE source,
          const char *id, struct CLAIM_ENTRY **entry)
{
    struct CLAIMS_ARRAY *array = NULL;
    struct CLAIM_ENTRY *entries;

    if (claims == NULL || id == NULL || id[0] == '\0' ||
        (source != CLAIMS_SOURCE_TYPE_AD &&
         source != CLAIMS_SOURCE_TYPE_CERTIFICATE)) {
        return EINVAL;
    }

    for (uint32_t i = 0; i < claims->claims_array_count; i++) {
        struct CLAIMS_ARRAY *candidate = &claims->claims_arrays[i];

        for (uint32_t j = 0; j < candidate->claims_count; j++) {
            if (strcmp(candidate->claim_entries[j].id, id) == 0)
                return EEXIST;
        }
        if (candidate->claims_source_type == source)
            array = candidate;
    }

    if (array == NULL) {
        struct CLAIMS_ARRAY *arrays = talloc_realloc(
            claims, claims->claims_arrays, struct CLAIMS_ARRAY,
            claims->claims_array_count + 1);

        if (arrays == NULL)
            return ENOMEM;
        claims->claims_arrays = arrays;
        array = &arrays[claims->claims_array_count++];
        *array = (struct CLAIMS_ARRAY) { .claims_source_type = source };
    }

    if (array->claims_count == UINT32_MAX)
        return EOVERFLOW;
    entries = talloc_realloc(claims, array->claim_entries,
                             struct CLAIM_ENTRY, array->claims_count + 1);
    if (entries == NULL)
        return ENOMEM;
    array->claim_entries = entries;
    *entry = &entries[array->claims_count];
    **entry = (struct CLAIM_ENTRY) {
        .id = talloc_strdup(claims, id),
    };
    if ((*entry)->id == NULL)
        return ENOMEM;
    array->claims_count++;
    return 0;
}

krb5_error_code
ipadb_claims_add_string(struct CLAIMS_SET *claims,
                        enum CLAIMS_SOURCE_TYPE source,
                        const char *id, const char *value)
{
    struct CLAIM_ENTRY *entry;
    const char **values;
    krb5_error_code ret;

    if (value == NULL)
        return EINVAL;
    values = talloc_array(claims, const char *, 1);
    if (values == NULL)
        return ENOMEM;
    values[0] = talloc_strdup(values, value);
    if (values[0] == NULL) {
        talloc_free(values);
        return ENOMEM;
    }
    ret = add_entry(claims, source, id, &entry);
    if (ret) {
        talloc_free(values);
        return ret;
    }
    entry->type = CLAIM_TYPE_STRING;
    entry->values.claim_string = (struct CLAIM_STRING) {
        .value_count = 1, .values = values,
    };
    return 0;
}

krb5_error_code
ipadb_claims_add_uint64(struct CLAIMS_SET *claims,
                        enum CLAIMS_SOURCE_TYPE source,
                        const char *id, uint64_t value)
{
    struct CLAIM_ENTRY *entry;
    uint64_t *values = talloc(claims, uint64_t);
    krb5_error_code ret;

    if (values == NULL)
        return ENOMEM;
    *values = value;
    ret = add_entry(claims, source, id, &entry);
    if (ret) {
        talloc_free(values);
        return ret;
    }
    entry->type = CLAIM_TYPE_UINT64;
    entry->values.claim_uint64 = (struct CLAIM_UINT64) {
        .value_count = 1, .values = values,
    };
    return 0;
}

krb5_error_code
ipadb_claims_add_pac(krb5_context context, krb5_pac pac,
                     struct CLAIMS_SET *claims)
{
    struct CLAIMS_SET_NDR set = { .claims.claims = claims };
    struct CLAIMS_SET_METADATA metadata = {
        .claims_set = &set,
        .compression_format = CLAIMS_COMPRESSION_FORMAT_NONE,
    };
    struct CLAIMS_SET_METADATA_NDR wrapper = { .claims.metadata = &metadata };
    DATA_BLOB blob = { 0 };
    krb5_data data;
    enum ndr_err_code err;
    krb5_error_code ret;
    TALLOC_CTX *tmpctx;

    if (claims == NULL || claims->claims_array_count == 0)
        return EINVAL;
    tmpctx = talloc_new(NULL);
    if (tmpctx == NULL)
        return ENOMEM;
    err = ndr_push_struct_blob(
        &blob, tmpctx, &wrapper,
        (ndr_push_flags_fn_t)ndr_push_CLAIMS_SET_METADATA_NDR);
    if (!NDR_ERR_CODE_IS_SUCCESS(err)) {
        ret = err == NDR_ERR_ALLOC ? ENOMEM : EINVAL;
        goto done;
    }
    if (blob.length > UINT_MAX) {
        ret = EOVERFLOW;
        goto done;
    }
    data = (krb5_data) {
        .magic = KV5M_DATA,
        .data = (char *)blob.data,
        .length = blob.length,
    };
    ret = krb5_pac_add_buffer(context, pac, PAC_TYPE_CLIENT_CLAIMS_INFO, &data);

done:
    talloc_free(tmpctx);
    return ret;
}

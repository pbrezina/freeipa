/*
 * IPA PAC client claims.
 * Copyright (C) 2026 Red Hat
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "config.h"

#include <errno.h>
#include <stdlib.h>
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
    if (blob.length > IPA_WI_CLAIMS_MAX_SIZE) {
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

static int compare_ids(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

krb5_error_code
ipadb_wi_claims_validate(const struct CLAIMS_SET *claims)
{
    static const struct {
        const char *id;
        enum CLAIM_TYPE type;
        enum CLAIMS_SOURCE_TYPE source;
    } required[] = {
        { IPA_WI_CLAIM_VERSION, CLAIM_TYPE_UINT64, CLAIMS_SOURCE_TYPE_AD },
        { IPA_WI_CLAIM_OBO_PRINCIPAL, CLAIM_TYPE_STRING,
          CLAIMS_SOURCE_TYPE_AD },
        { IPA_WI_CLAIM_OBO_USERNAME, CLAIM_TYPE_STRING, CLAIMS_SOURCE_TYPE_AD },
        { IPA_WI_CLAIM_SERVICE_PRINCIPAL, CLAIM_TYPE_STRING,
          CLAIMS_SOURCE_TYPE_AD },
        { IPA_WI_CLAIM_SERVICE_REQUEST_ID, CLAIM_TYPE_STRING,
          CLAIMS_SOURCE_TYPE_CERTIFICATE },
    };
    const size_t required_count = sizeof(required) / sizeof(required[0]);
    const char **ids = NULL;
    size_t count = 0, index = 0;
    unsigned int found = 0;
    krb5_error_code ret = KRB5KDC_ERR_POLICY;

    if (claims == NULL || claims->claims_array_count == 0 ||
        claims->claims_array_count > 2 || claims->claims_arrays == NULL ||
        claims->reserved_type != 0 || claims->reserved_field_size != 0)
        return ret;
    for (uint32_t i = 0; i < claims->claims_array_count; i++) {
        const struct CLAIMS_ARRAY *array = &claims->claims_arrays[i];

        if (array->claims_count > IPA_WI_CLAIMS_MAX_COUNT - count ||
            (array->claims_count != 0 && array->claim_entries == NULL))
            return ret;
        count += array->claims_count;
    }
    if (count < required_count)
        return ret;
    ids = calloc(count, sizeof(*ids));
    if (ids == NULL)
        return ENOMEM;
    for (uint32_t i = 0; i < claims->claims_array_count; i++) {
        const struct CLAIMS_ARRAY *array = &claims->claims_arrays[i];

        for (uint32_t j = 0; j < array->claims_count; j++) {
            const struct CLAIM_ENTRY *entry = &array->claim_entries[j];
            bool metadata;

            if (entry->id == NULL || entry->id[0] == '\0')
                goto done;
            ids[index++] = entry->id;
            metadata = strncmp(entry->id, IPA_WI_CLAIM_SERVICE_DATA,
                              strlen(IPA_WI_CLAIM_SERVICE_DATA)) == 0;
            if (metadata) {
                if (entry->id[strlen(IPA_WI_CLAIM_SERVICE_DATA)] == '\0' ||
                    array->claims_source_type !=
                        CLAIMS_SOURCE_TYPE_CERTIFICATE ||
                    entry->type != CLAIM_TYPE_STRING ||
                    entry->values.claim_string.value_count != 1 ||
                    entry->values.claim_string.values == NULL ||
                    entry->values.claim_string.values[0] == NULL)
                    goto done;
            }
            for (size_t k = 0; k < required_count; k++) {
                if (strcmp(entry->id, required[k].id) != 0)
                    continue;
                if ((found & (1U << k)) ||
                    entry->type != required[k].type ||
                    array->claims_source_type != required[k].source)
                    goto done;
                if (entry->type == CLAIM_TYPE_UINT64) {
                    if (entry->values.claim_uint64.value_count != 1 ||
                        entry->values.claim_uint64.values == NULL ||
                        entry->values.claim_uint64.values[0] !=
                            IPA_WI_CLAIMS_VERSION)
                        goto done;
                } else if (entry->values.claim_string.value_count != 1 ||
                           entry->values.claim_string.values == NULL ||
                           entry->values.claim_string.values[0] == NULL ||
                           entry->values.claim_string.values[0][0] == '\0') {
                    goto done;
                }
                found |= 1U << k;
            }
        }
    }
    if (found != (1U << required_count) - 1)
        goto done;
    qsort(ids, count, sizeof(*ids), compare_ids);
    for (size_t i = 1; i < count; i++) {
        if (strcmp(ids[i - 1], ids[i]) == 0)
            goto done;
    }
    ret = 0;

done:
    free(ids);
    return ret;
}

/* Bound allocations while decoding even a malformed, authenticated PAC.
 * Samba has not provided a replacement for talloc's deprecated limit API. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
static TALLOC_CTX *claims_decode_context(void)
{
    TALLOC_CTX *ctx = talloc_new(NULL);

    if (ctx != NULL &&
        talloc_set_memlimit(ctx, 8 * IPA_WI_CLAIMS_MAX_SIZE) != 0) {
        talloc_free(ctx);
        return NULL;
    }
    return ctx;
}
#pragma GCC diagnostic pop

krb5_error_code
ipadb_wi_claims_check_pac(krb5_context context, krb5_pac pac)
{
    struct CLAIMS_SET_METADATA_NDR decoded = { 0 };
    struct CLAIMS_SET_METADATA *metadata;
    TALLOC_CTX *tmpctx;
    krb5_data data = { 0 };
    DATA_BLOB blob;
    enum ndr_err_code err;
    krb5_error_code ret;

    if (pac == NULL)
        return KRB5KDC_ERR_POLICY;
    ret = krb5_pac_get_buffer(context, pac, PAC_TYPE_CLIENT_CLAIMS_INFO, &data);
    if (ret)
        return ret == ENOENT ? KRB5KDC_ERR_POLICY : ret;
    if (data.length == 0 || data.length > IPA_WI_CLAIMS_MAX_SIZE) {
        krb5_free_data_contents(context, &data);
        return KRB5KDC_ERR_POLICY;
    }
    tmpctx = claims_decode_context();
    if (tmpctx == NULL) {
        krb5_free_data_contents(context, &data);
        return ENOMEM;
    }
    blob = data_blob_const(data.data, data.length);
    err = ndr_pull_struct_blob_all(
        &blob, tmpctx, &decoded,
        (ndr_pull_flags_fn_t)ndr_pull_CLAIMS_SET_METADATA_NDR);
    ret = KRB5KDC_ERR_POLICY;
    if (!NDR_ERR_CODE_IS_SUCCESS(err))
        goto done;
    metadata = decoded.claims.metadata;
    if (metadata == NULL || metadata->claims_set == NULL ||
        metadata->compression_format != CLAIMS_COMPRESSION_FORMAT_NONE ||
        metadata->uncompressed_claims_set_size > IPA_WI_CLAIMS_MAX_SIZE ||
        metadata->claims_set_size != metadata->uncompressed_claims_set_size ||
        metadata->reserved_type != 0 || metadata->reserved_field_size != 0)
        goto done;
    ret = ipadb_wi_claims_validate(metadata->claims_set->claims.claims);

done:
    krb5_free_data_contents(context, &data);
    talloc_free(tmpctx);
    return ret;
}

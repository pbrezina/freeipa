/*
 * IPA PAC client claims tests.
 * Copyright (C) 2026 Red Hat
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "config.h"

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <errno.h>
#include <string.h>
#include "ipa_kdb_claims.h"
#include <gen_ndr/krb5pac.h>

static struct CLAIMS_SET *workload_claims(void)
{
    struct CLAIMS_SET *claims = ipadb_claims_new();

    assert_non_null(claims);
    assert_int_equal(ipadb_claims_add_uint64(
        claims, CLAIMS_SOURCE_TYPE_AD, IPA_WI_CLAIM_VERSION, 1), 0);
    assert_int_equal(ipadb_claims_add_string(
        claims, CLAIMS_SOURCE_TYPE_AD, IPA_WI_CLAIM_OBO_PRINCIPAL,
        "alice@EXAMPLE.COM"), 0);
    assert_int_equal(ipadb_claims_add_string(
        claims, CLAIMS_SOURCE_TYPE_AD, IPA_WI_CLAIM_OBO_USERNAME, "alice"), 0);
    assert_int_equal(ipadb_claims_add_string(
        claims, CLAIMS_SOURCE_TYPE_AD, IPA_WI_CLAIM_SERVICE_PRINCIPAL,
        "mcp/issuer@EXAMPLE.COM"), 0);
    assert_int_equal(ipadb_claims_add_string(
        claims, CLAIMS_SOURCE_TYPE_CERTIFICATE, IPA_WI_CLAIM_SERVICE_REQUEST_ID,
        "request"), 0);
    return claims;
}

static void test_claims_roundtrip(void **state)
{
    struct CLAIMS_SET *claims = ipadb_claims_new();
    struct CLAIMS_SET_METADATA_NDR decoded = { 0 };
    struct CLAIMS_SET *result;
    krb5_context context;
    krb5_pac pac;
    krb5_data data = { 0 };
    DATA_BLOB blob;
    enum ndr_err_code err;
    TALLOC_CTX *tmpctx = talloc_new(NULL);

    (void)state;
    assert_non_null(claims);
    assert_non_null(tmpctx);
    assert_int_equal(krb5_init_context(&context), 0);
    assert_int_equal(krb5_pac_init(context, &pac), 0);
    assert_int_equal(ipadb_claims_add_uint64(
        claims, CLAIMS_SOURCE_TYPE_AD, "ipa://claim_version", 1), 0);
    assert_int_equal(ipadb_claims_add_string(
        claims, CLAIMS_SOURCE_TYPE_CERTIFICATE, "ipa://test", "Příliš 😀"), 0);
    assert_int_equal(ipadb_claims_add_pac(context, pac, claims), 0);
    assert_int_equal(krb5_pac_get_buffer(
        context, pac, PAC_TYPE_CLIENT_CLAIMS_INFO, &data), 0);
    blob = data_blob_const(data.data, data.length);
    err = ndr_pull_struct_blob_all(
        &blob, tmpctx, &decoded,
        (ndr_pull_flags_fn_t)ndr_pull_CLAIMS_SET_METADATA_NDR);
    assert_int_equal(err, NDR_ERR_SUCCESS);
    assert_int_equal(decoded.claims.metadata->compression_format,
                     CLAIMS_COMPRESSION_FORMAT_NONE);
    result = decoded.claims.metadata->claims_set->claims.claims;
    assert_int_equal(result->claims_array_count, 2);
    assert_string_equal(result->claims_arrays[0].claim_entries[0].id,
                        "ipa://claim_version");
    assert_int_equal(result->claims_arrays[0].claim_entries[0]
                         .values.claim_uint64.values[0], 1);
    assert_string_equal(result->claims_arrays[1].claim_entries[0]
                            .values.claim_string.values[0], "Příliš 😀");
    /* Buffer insertion must not silently replace existing claims. */
    assert_int_not_equal(ipadb_claims_add_pac(context, pac, claims), 0);

    krb5_free_data_contents(context, &data);
    krb5_pac_free(context, pac);
    krb5_free_context(context);
    talloc_free(claims);
    talloc_free(tmpctx);
}

static void test_claims_duplicates(void **state)
{
    struct CLAIMS_SET *claims = ipadb_claims_new();

    (void)state;
    assert_non_null(claims);
    assert_int_equal(ipadb_claims_add_string(
        claims, CLAIMS_SOURCE_TYPE_AD, "ipa://test", ""), 0);
    assert_int_equal(ipadb_claims_add_string(
        claims, CLAIMS_SOURCE_TYPE_CERTIFICATE, "ipa://test", "other"),
        EEXIST);
    assert_int_equal(ipadb_claims_add_string(
        claims, CLAIMS_SOURCE_TYPE_AD, "", "value"), EINVAL);
    assert_int_equal(ipadb_claims_add_string(
        claims, CLAIMS_SOURCE_TYPE_AD, "ipa://null", NULL), EINVAL);
    assert_int_equal(claims->claims_arrays[0].claims_count, 1);
    talloc_free(claims);
}

static void test_workload_profile(void **state)
{
    struct CLAIMS_SET *claims = workload_claims();
    struct CLAIM_ENTRY *version = &claims->claims_arrays[0].claim_entries[0];

    (void)state;
    assert_int_equal(ipadb_wi_claims_validate(NULL), KRB5KDC_ERR_POLICY);
    assert_int_equal(ipadb_wi_claims_validate(claims), 0);
    for (uint32_t i = 0; i < claims->claims_array_count; i++) {
        struct CLAIMS_ARRAY *array = &claims->claims_arrays[i];

        for (uint32_t j = 0; j < array->claims_count; j++) {
            struct CLAIM_ENTRY *entry = &array->claim_entries[j];
            const char *id = entry->id;
            enum CLAIM_TYPE type = entry->type;

            entry->id = "unknown";
            assert_int_equal(ipadb_wi_claims_validate(claims),
                             KRB5KDC_ERR_POLICY);
            entry->id = id;
            entry->type = CLAIM_TYPE_BOOLEAN;
            assert_int_equal(ipadb_wi_claims_validate(claims),
                             KRB5KDC_ERR_POLICY);
            entry->type = type;
            if (type == CLAIM_TYPE_STRING) {
                const char *value = entry->values.claim_string.values[0];

                entry->values.claim_string.values[0] = "";
                assert_int_equal(ipadb_wi_claims_validate(claims),
                                 KRB5KDC_ERR_POLICY);
                entry->values.claim_string.values[0] = value;
                entry->values.claim_string.value_count = 2;
                assert_int_equal(ipadb_wi_claims_validate(claims),
                                 KRB5KDC_ERR_POLICY);
                entry->values.claim_string.value_count = 1;
            }
        }
    }
    version->values.claim_uint64.values[0] = 2;
    assert_int_equal(ipadb_wi_claims_validate(claims), KRB5KDC_ERR_POLICY);
    version->values.claim_uint64.values[0] = 1;
    claims->claims_arrays[0].claims_source_type =
        CLAIMS_SOURCE_TYPE_CERTIFICATE;
    assert_int_equal(ipadb_wi_claims_validate(claims), KRB5KDC_ERR_POLICY);
    claims->claims_arrays[0].claims_source_type = CLAIMS_SOURCE_TYPE_AD;
    assert_int_equal(ipadb_claims_add_string(
        claims, CLAIMS_SOURCE_TYPE_CERTIFICATE, "ipa://service_data/empty",
        ""), 0);
    assert_int_equal(ipadb_wi_claims_validate(claims), 0);
    claims->claims_arrays[1].claim_entries[1].id =
        IPA_WI_CLAIM_SERVICE_REQUEST_ID;
    assert_int_equal(ipadb_wi_claims_validate(claims), KRB5KDC_ERR_POLICY);
    talloc_free(claims);
}

static void test_workload_pac_validation(void **state)
{
    struct CLAIMS_SET *claims = workload_claims();
    krb5_context context;
    krb5_pac pac, malformed;
    krb5_data encoded = { 0 }, data;
    char *trailing;

    (void)state;
    assert_int_equal(krb5_init_context(&context), 0);
    assert_int_equal(ipadb_wi_claims_check_pac(context, NULL),
                     KRB5KDC_ERR_POLICY);
    assert_int_equal(krb5_pac_init(context, &pac), 0);
    assert_int_equal(ipadb_wi_claims_check_pac(context, pac),
                     KRB5KDC_ERR_POLICY);
    assert_int_equal(ipadb_claims_add_pac(context, pac, claims), 0);
    assert_int_equal(ipadb_wi_claims_check_pac(context, pac), 0);
    assert_int_equal(krb5_pac_get_buffer(
        context, pac, PAC_TYPE_CLIENT_CLAIMS_INFO, &encoded), 0);
    for (unsigned int i = 0; i < encoded.length; i++) {
        data = encoded;
        data.length = i;
        assert_int_equal(krb5_pac_init(context, &malformed), 0);
        assert_int_equal(krb5_pac_add_buffer(
            context, malformed, PAC_TYPE_CLIENT_CLAIMS_INFO, &data), 0);
        assert_int_not_equal(ipadb_wi_claims_check_pac(context, malformed), 0);
        krb5_pac_free(context, malformed);
    }
    trailing = talloc_array(claims, char, encoded.length + 1);
    assert_non_null(trailing);
    memcpy(trailing, encoded.data, encoded.length);
    trailing[encoded.length] = 0;
    data = (krb5_data) {
        .data = trailing, .length = encoded.length + 1,
    };
    assert_int_equal(krb5_pac_init(context, &malformed), 0);
    assert_int_equal(krb5_pac_add_buffer(
        context, malformed, PAC_TYPE_CLIENT_CLAIMS_INFO, &data), 0);
    assert_int_not_equal(ipadb_wi_claims_check_pac(context, malformed), 0);
    krb5_pac_free(context, malformed);
    data = (krb5_data) {
        .data = talloc_zero_array(claims, char, IPA_WI_CLAIMS_MAX_SIZE + 1),
        .length = IPA_WI_CLAIMS_MAX_SIZE + 1,
    };
    assert_non_null(data.data);
    assert_int_equal(krb5_pac_init(context, &malformed), 0);
    assert_int_equal(krb5_pac_add_buffer(
        context, malformed, PAC_TYPE_CLIENT_CLAIMS_INFO, &data), 0);
    assert_int_equal(ipadb_wi_claims_check_pac(context, malformed),
                     KRB5KDC_ERR_POLICY);
    krb5_pac_free(context, malformed);
    krb5_free_data_contents(context, &encoded);
    krb5_pac_free(context, pac);
    krb5_free_context(context);
    talloc_free(claims);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_claims_roundtrip),
        cmocka_unit_test(test_claims_duplicates),
        cmocka_unit_test(test_workload_profile),
        cmocka_unit_test(test_workload_pac_validation),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}

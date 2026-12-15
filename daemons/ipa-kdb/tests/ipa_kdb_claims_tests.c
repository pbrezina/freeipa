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
#include "ipa_kdb_claims.h"
#include <gen_ndr/krb5pac.h>

static void test_claims_roundtrip(void **state)
{
    struct CLAIMS_SET *claims = ipadb_claims_new();
    struct CLAIMS_SET_METADATA_NDR decoded = { 0 };
    struct CLAIMS_SET *result;
    krb5_context context;
    krb5_pac pac;
    krb5_data data = { 0 };
    DATA_BLOB blob;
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
    assert_int_equal(ndr_pull_struct_blob_all(
        &blob, tmpctx, &decoded,
        (ndr_pull_flags_fn_t)ndr_pull_CLAIMS_SET_METADATA_NDR), NDR_ERR_SUCCESS);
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

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_claims_roundtrip),
        cmocka_unit_test(test_claims_duplicates),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}

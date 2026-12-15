/*
 * IPA PAC client claims.
 * Copyright (C) 2026 Red Hat
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef IPA_KDB_CLAIMS_H
#define IPA_KDB_CLAIMS_H

#include <krb5.h>
#include <ndr.h>
#include <gen_ndr/claims.h>

#define IPA_WI_CLAIM_VERSION "ipa://claim_version"
#define IPA_WI_CLAIM_OBO_PRINCIPAL "ipa://obo_principal"
#define IPA_WI_CLAIM_OBO_USERNAME "ipa://obo_username"
#define IPA_WI_CLAIM_SERVICE_PRINCIPAL "ipa://service_principal"
#define IPA_WI_CLAIM_SERVICE_REQUEST_ID "ipa://service_request_id"
#define IPA_WI_CLAIM_SERVICE_DATA "ipa://service_data/"
#define IPA_WI_CLAIMS_VERSION UINT64_C(1)
#define IPA_WI_CLAIMS_MAX_SIZE (1024 * 1024)
#define IPA_WI_CLAIMS_MAX_COUNT 4096

/*
 * Samba exports these public NDR routines from libndr-krb5pac, but does not
 * install gen_ndr/ndr_claims.h. Keep their declarations here.
 */
enum ndr_err_code ndr_push_CLAIMS_SET_METADATA_NDR(
    struct ndr_push *ndr, ndr_flags_type flags,
    const struct CLAIMS_SET_METADATA_NDR *claims);
enum ndr_err_code ndr_pull_CLAIMS_SET_METADATA_NDR(
    struct ndr_pull *ndr, ndr_flags_type flags,
    struct CLAIMS_SET_METADATA_NDR *claims);

struct CLAIMS_SET *ipadb_claims_new(void);
krb5_error_code ipadb_claims_add_string(struct CLAIMS_SET *claims,
                                      enum CLAIMS_SOURCE_TYPE source,
                                      const char *id, const char *value);
krb5_error_code ipadb_claims_add_uint64(struct CLAIMS_SET *claims,
                                      enum CLAIMS_SOURCE_TYPE source,
                                      const char *id, uint64_t value);
krb5_error_code ipadb_claims_add_pac(krb5_context context, krb5_pac pac,
                                   struct CLAIMS_SET *claims);
krb5_error_code ipadb_wi_claims_validate(const struct CLAIMS_SET *claims);
krb5_error_code ipadb_wi_claims_check_pac(krb5_context context, krb5_pac pac);

#endif /* IPA_KDB_CLAIMS_H */

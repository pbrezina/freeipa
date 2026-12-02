/* Copyright (C) 2026 FreeIPA Contributors see COPYING for license */
#include "config.h"
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>

/* Access the real matcher; discard unused public DAL entry points at link. */
#include "../ipa_kdb_delegation.c"

#define WI "BOT-123456-0123456789abcdef@EXAMPLE.COM"
#define ALICE "alice@EXAMPLE.COM"
#define BOB "bob@EXAMPLE.COM"
#define TARGET "host/staging.example.com@EXAMPLE.COM"

static struct ipadb_context ipactx = { .realm = "EXAMPLE.COM" };
static const struct acl_case {
    const char *client, *allowed, *original, *target;
    int expected, reads;
    int rules;
    bool later_any, later_workload;
    krb5_error_code error;
} *test;
static int original_reads;

#define ACL_CASE(client_, allowed_, original_, target_, expected_, reads_, ...) \
    { .client = client_, .allowed = allowed_, .original = original_, \
      .target = target_, .expected = expected_, .reads = reads_, __VA_ARGS__ }

struct ipadb_context *ipadb_get_context(krb5_context context)
{
    return &ipactx;
}

krb5_error_code ipadb_get_workload_identity_user(
    krb5_context context, krb5_const_principal principal,
    krb5_principal *user_out)
{
    original_reads++;
    *user_out = NULL;
    if (test->error)
        return test->error;
    if (test->original)
        return krb5_parse_name(context, test->original, user_out);
    return 0;
}

LDAPMessage *ldap_first_entry(LDAP *ld, LDAPMessage *chain)
{
    return (LDAPMessage *)1;
}

LDAPMessage *ldap_next_entry(LDAP *ld, LDAPMessage *entry)
{
    uintptr_t index = (uintptr_t)entry;
    return index < (uintptr_t)test->rules ? (LDAPMessage *)(index + 1) : NULL;
}

int ipadb_ldap_deref_results(LDAP *ld, LDAPMessage *entry, LDAPDerefRes **out)
{
    static struct berval clients[2], targets[2];
    static LDAPDerefVal client_values, target_values;
    static LDAPDerefRes client_rule, target_rule;
    bool later = (uintptr_t)entry == 2;

    memset(clients, 0, sizeof(clients));
    memset(targets, 0, sizeof(targets));
    clients[0].bv_val = (char *)(later && test->later_workload ?
                                WI : test->allowed);
    clients[0].bv_len = strlen(clients[0].bv_val);
    targets[0].bv_val = (char *)(test->rules == 2 && !later ?
                                "HTTP/other@EXAMPLE.COM" : test->target);
    targets[0].bv_len = strlen(targets[0].bv_val);
    client_values = (LDAPDerefVal) {
        .type = "memberPrincipal", .vals = clients,
    };
    target_values = (LDAPDerefVal) {
        .type = "memberPrincipal", .vals = targets,
    };
    target_rule = (LDAPDerefRes) {
        .derefAttr = "ipaAllowedTarget", .attrVals = &target_values,
    };
    client_rule = (LDAPDerefRes) {
        .derefAttr = "ipaAllowToImpersonate", .attrVals = &client_values,
        .next = &target_rule,
    };
    *out = later && test->later_any ? &target_rule : &client_rule;
    return 0;
}

void ldap_derefresponse_free(LDAPDerefRes *res) {}

static void test_acl(void **state)
{
    static const struct acl_case cases[] = {
        ACL_CASE(WI, ALICE, ALICE, TARGET, 0, 1),
        ACL_CASE(WI, ALICE, BOB, TARGET, KRB5KDC_ERR_BADOPTION, 1),
        /* A successful helper call without an original user must not grant. */
        ACL_CASE(WI, ALICE, NULL, TARGET, KRB5KDC_ERR_BADOPTION, 1),
        ACL_CASE(WI, ALICE, NULL, TARGET, KRB5_KDB_SERVER_INTERNAL_ERR, 1,
                 .error = KRB5_KDB_SERVER_INTERNAL_ERR),
        ACL_CASE(WI, ALICE, ALICE, TARGET, 0, 1, .rules = 2),
        ACL_CASE(WI, "alice@EXAMPLE.CO", ALICE, TARGET,
                 KRB5KDC_ERR_BADOPTION, 1),
        ACL_CASE(WI, ALICE, ALICE, "host/staging.example.com@EXAMPLE.CO",
                 KRB5KDC_ERR_BADOPTION, 1),
        ACL_CASE(WI, "ALICE@example.com", ALICE,
                 "HOST/STAGING.EXAMPLE.COM@example.com", 0, 1),
        /* An earlier mismatch must not resolve a user before a later grant. */
        ACL_CASE(WI, ALICE, NULL, TARGET, 0, 0, .rules = 2, .later_any = true,
                 .error = KRB5KDC_ERR_CLIENT_REVOKED),
        ACL_CASE(WI, ALICE, NULL, TARGET, 0, 0, .rules = 2,
                 .later_workload = true,
                 .error = KRB5_KDB_SERVER_INTERNAL_ERR),
    };
    krb5_context context;

    assert_int_equal(krb5_init_context(&context), 0);
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        krb5_principal client, target;
        char *name = NULL;

        print_message("ACL case %zu\n", i + 1);
        test = &cases[i];
        original_reads = 0;
        assert_int_equal(krb5_parse_name(context, test->client, &client), 0);
        assert_int_equal(krb5_parse_name(context, TARGET, &target), 0);
        assert_int_equal(ipadb_match_acl(context, (LDAPMessage *)1,
                                         client, target), test->expected);
        assert_int_equal(original_reads, test->reads);
        assert_int_equal(krb5_unparse_name(context, client, &name), 0);
        assert_string_equal(name, test->client);
        krb5_free_unparsed_name(context, name);
        krb5_free_principal(context, client);
        krb5_free_principal(context, target);
    }
    krb5_free_context(context);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_acl),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

#include "account_select.h"

#include "../auth/accounts.h"
#include "../terminal/selector.h"
#include "../utils/util.h"

#include <stdio.h>

static void no_match_error(const char *query)
{
    gs_error_set("No Google account found matching \"%s\". Run 'gshell accounts list' to see available accounts.",
                 query ? query : "");
}

int account_find_by_email(const char *email, char **out_email)
{
    if (!email || !*email) return 0;
    Accounts *a = accounts_current();
    size_t idx = accounts_find_exact(a, email);
    if (idx == GS_ACCOUNTS_NPOS) return 0;
    if (out_email) *out_email = gs_strdup(a->items[idx]);
    return 1;
}

size_t account_find_by_prefix(const char *query, char ***out_emails)
{
    Accounts *a = accounts_current();
    if (!query || !*query || a->n == 0) {
        if (out_emails) *out_emails = NULL;
        return 0;
    }
    size_t *indices = gs_malloc(a->n * sizeof(*indices));
    size_t n = accounts_match_prefix(a, query, indices, a->n);
    char **emails = gs_malloc(n * sizeof(*emails));
    for (size_t i = 0; i < n; i++) emails[i] = gs_strdup(a->items[indices[i]]);
    free(indices);
    if (out_emails) *out_emails = emails;
    else account_free_emails(emails, n);
    return n;
}

void account_free_emails(char **emails, size_t n)
{
    if (!emails) return;
    for (size_t i = 0; i < n; i++) free(emails[i]);
    free(emails);
}

const char *account_get_default(void)
{
    Accounts *a = accounts_current();
    if (a->default_email && *a->default_email) return a->default_email;
    return a->n ? a->items[0] : NULL;
}

int account_pick(char **out_email)
{
    Accounts *a = accounts_current();
    if (a->n == 0 || a->load_err == GS_ERR_NO_CREDENTIALS) {
        gs_error_set("no Google accounts found");
        return GS_ERR_NO_ACCOUNTS;
    }
    if (a->load_err != 0) return -1;
    if (a->n == 1) {
        *out_email = gs_strdup(a->items[0]);
        return 0;
    }

    /* accounts_load() keeps the default at index 0; make that explicit here
     * as well, so callers with a hand-built registry behave identically. */
    char **items = gs_malloc(a->n * sizeof(*items));
    memcpy(items, a->items, a->n * sizeof(*items));
    const char *def = a->default_email;
    if (def) {
        for (size_t i = 0; i < a->n; i++) {
            if (gs_email_equal(items[i], def)) {
                char *tmp = items[0]; items[0] = items[i]; items[i] = tmp;
                break;
            }
        }
    }
    int idx = -1;
    int rc = ui_select("Choose Google account", items, a->n, def, &idx);
    if (rc == 0) *out_email = gs_strdup(items[idx]);
    free(items);
    return rc;
}

int account_resolve(const char *query, char **out_email)
{
    if (!query || !*query) {
        gs_error_set("account name cannot be empty");
        return -1;
    }
    Accounts *a = accounts_current();
    if (a->n == 0 || a->load_err == GS_ERR_NO_CREDENTIALS) {
        no_match_error(query);
        return -1;
    }
    if (a->load_err != 0) return -1;

    if (account_find_by_email(query, out_email)) return 0;

    char **matches = NULL;
    size_t nmatch = account_find_by_prefix(query, &matches);
    if (nmatch == 0) {
        no_match_error(query);
        account_free_emails(matches, nmatch);
        return -1;
    }
    if (nmatch == 1) {
        *out_email = matches[0];
        matches[0] = NULL;
        account_free_emails(matches, nmatch);
        return 0;
    }

    /* Several accounts share this prefix: they stay distinct, so ask. */
    const char *def = a->default_email;
    if (def) {
        for (size_t i = 0; i < nmatch; i++) {
            if (gs_email_equal(matches[i], def)) {
                char *tmp = matches[0]; matches[0] = matches[i]; matches[i] = tmp;
                break;
            }
        }
    }
    char *question = NULL;
    if (asprintf(&question, "Multiple accounts match \"%s\"", query) < 0) question = NULL;
    int idx = -1;
    int rc = ui_select(question ? question : "Multiple accounts match",
                       matches, nmatch, def, &idx);
    if (rc == 0) *out_email = gs_strdup(matches[idx]);
    free(question);
    account_free_emails(matches, nmatch);
    return rc;
}

int account_resolve_any(const char *query, char **out_email)
{
    if (query && *query) return account_resolve(query, out_email);
    return account_pick(out_email);
}

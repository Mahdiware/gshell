#include "cli.h"

#include <ctype.h>

#include "account_select.h"

#include "../auth/accounts.h"
#include "../utils/util.h"

int cmd_accounts_list(void)
{
    Accounts *a = accounts_current();
    if (a->load_err == GS_ERR_NO_CREDENTIALS || a->n == 0) {
        ui_printf(&cli_ctx.ui, "No Google accounts registered.\n");
        ui_printf(&cli_ctx.ui, "Add one with: gshell accounts add\n");
        return 0;
    }
    if (a->load_err != 0) return -1;

    size_t width = strlen("EMAIL");
    for (size_t i = 0; i < a->n; i++) {
        size_t len = strlen(a->items[i]);
        if (len > width) width = len;
    }
    ui_printf(&cli_ctx.ui, "Google Cloud Shell Accounts\n");
    ui_printf(&cli_ctx.ui, "%-*s  %s\n", (int)width, "EMAIL", "STATUS");
    for (size_t i = 0; i < a->n; i++) {
        const char *status = (a->default_email && gs_streq(a->items[i], a->default_email))
                             ? "Default" : "Available";
        ui_printf(&cli_ctx.ui, "%-*s  %s\n", (int)width, a->items[i], status);
    }
    ui_printf(&cli_ctx.ui, "\nTotal: %zu account%s\n", a->n, a->n == 1 ? "" : "s");
    return 0;
}

/* Optional argument lets us reject a duplicate before starting OAuth. */
int cmd_accounts_add(const char *hint)
{
    Accounts *a = accounts_current();
    if (a->load_err != 0 && a->load_err != GS_ERR_NO_CREDENTIALS) return -1;
    if (hint && *hint) {
        size_t exact = accounts_find_exact(a, hint);
        if (exact != GS_ACCOUNTS_NPOS) {
            gs_error_set("account %s is already registered", a->items[exact]);
            return -1;
        }
        size_t *matches = gs_malloc((a->n + 1) * sizeof(*matches));
        size_t nmatch = accounts_match_prefix(a, hint, matches, a->n);
        if (nmatch > 1) {
            gs_error_set("multiple accounts match \"%s\"; use a complete email address", hint);
            free(matches);
            return -1;
        }
        free(matches);
    }

    Token tok;
    token_init(&tok);
    char *email = NULL;
    int rc = auth_login_into(&cli_ctx.ui, &tok, &email);
    if (rc != 0) { token_free(&tok); free(email); return -1; }
    if (!email || !*email) {
        token_free(&tok);
        free(email);
        gs_error_set("Google did not return an email address for the account");
        return -1;
    }
    rc = accounts_add(a, &tok, email);
    if (rc != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("could not add account: %s", msg);
        free(msg);
    } else {
        ui_successf(&cli_ctx.ui, "Added account %s", email);
        if (a->n == 1) ui_infof(&cli_ctx.ui, "Set as the default account.");
    }
    token_free(&tok);
    free(email);
    return rc;
}

int cmd_accounts_default(const char *query)
{
    char *email = NULL;
    int rc = account_resolve(query, &email);
    if (rc != 0) return rc;
    rc = accounts_set_default(accounts_current(), email);
    if (rc == 0) ui_successf(&cli_ctx.ui, "Default account set to %s", email);
    free(email);
    return rc;
}

static int is_yes(const char *s)
{
    return s && (*s == 'y' || *s == 'Y') &&
           (!s[1] || (tolower((unsigned char)s[1]) == 'e' && !s[2]));
}

int cmd_accounts_remove(const char *query)
{
    char *email = NULL;
    int rc = account_resolve(query, &email);
    if (rc != 0) return rc;

    char *label = NULL;
    if (asprintf(&label, "Remove account %s? [y/N]: ", email) < 0) label = NULL;
    char *answer = NULL;
    rc = ui_prompt(&cli_ctx.ui, label ? label : "Remove account? [y/N]: ", &answer);
    if (rc != 0 || !is_yes(answer)) {
        ui_infof(&cli_ctx.ui, "Canceled.");
        free(label); free(answer); free(email);
        return 0;
    }
    free(label);
    free(answer);

    Accounts *a = accounts_current();
    rc = accounts_remove(a, email);
    if (rc == 0) {
        ui_successf(&cli_ctx.ui, "Removed account %s", email);
        if (a->n == 0)
            ui_infof(&cli_ctx.ui, "No accounts remain. Add one with: gshell accounts add");
    }
    free(email);
    return rc;
}

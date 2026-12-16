#include "cli.h"

#include "../auth/accounts.h"
#include "../cloud/cloud.h"

#include <string.h>

/* One authoritative, read-only diagnostic.  Every fact shown here comes from
 * the selected account's token, the Cloud Shell API response, or read-only
 * probes on a single reused SSH connection.  Nothing here changes the active
 * or default account, and no token/key material is ever printed. */
static const char *display_state(const char *state)
{
    if (!state || !*state || strcmp(state, "STATE_UNSPECIFIED") == 0) return "Unknown";
    if (strcmp(state, "RUNNING") == 0) return "Running";
    if (strcmp(state, "SUSPENDED") == 0) return "Suspended";
    if (strcmp(state, "PENDING") == 0) return "Starting";
    return state;
}

static void print_field(const char *label, const char *value)
{
    ui_printf(&cli_ctx.ui, "  %-22s %s\n", label, (value && *value) ? value : "not available");
}

static const char *verdict(int available, int match)
{
    if (!available) return "Not verifiable";
    return match ? "Match" : "Mismatch";
}

static int is_unset(const char *s)
{
    return !s || !*s || gs_streq(s, "(unset)");
}

/* A missing or failed probe is diagnostic evidence of "not verifiable", never
 * a reason to abort the whole report.  Clear gs_error() so a stale probe
 * failure cannot be mistaken for a later command failure. */
static int remote_probe(SSHClient *ssh, const char *command, char **out)
{
    *out = NULL;
    if (ssh_capture(ssh, command, out) != 0) {
        gs_error_clear();
        return -1;
    }
    char *trimmed = gs_trim(*out ? *out : "");
    free(*out);
    *out = trimmed;
    return *out && **out ? 0 : -1;
}

/* Respect the process selection made by the central selector.  auth_get_token()
 * uses exactly the same active -> default -> single-account order, so the
 * account whose token was loaded is the one the API request was made as. */
static const char *selected_account(const Accounts *a, const CloudClient *c)
{
    if (a && a->active_email && *a->active_email) return a->active_email;
    if (a && a->default_email && *a->default_email) return a->default_email;
    if (c && c->token.email && *c->token.email) return c->token.email;
    return NULL;
}

int cmd_status(void)
{
    /* The configured project is informational context, never identity proof. */
    char *project = NULL;
    if (resolve_project(&project) != 0) {
        gs_error_clear();
        project = NULL;
    }

    CloudClient client;
    int rc = cloud_client_init(&client);
    if (rc != 0) {
        free(project);
        return rc;
    }

    const char *selected = selected_account(accounts_current(), &client);

    Environment env;
    memset(&env, 0, sizeof(env));
    rc = cloud_get_environment(&client, &env);
    if (rc != 0) {
        free(project);
        cloud_client_free(&client);
        return rc;
    }

    /* The API resource name ("users/<email>/environments/default") is the
     * authoritative statement about who owns this environment. */
    char *api_account = environment_account(&env);
    int api_available = api_account && *api_account && selected && *selected;
    int api_match = api_available && gs_email_equal(api_account, selected);

    ui_printf(&cli_ctx.ui, "Cloud Shell Status\n\n");

    ui_printf(&cli_ctx.ui, "Account\n");
    print_field("Selected account", selected);
    print_field("Cloud Shell account", api_available ? api_account : "not available");
    print_field("Account verification", verdict(api_available, api_match));

    ui_printf(&cli_ctx.ui, "\nEnvironment\n");
    print_field("Project", project && *project ? project : "not set");
    print_field("State", display_state(env.state));

    ui_printf(&cli_ctx.ui, "\nSSH\n");
    if (env.ssh_host && *env.ssh_host && env.ssh_username && *env.ssh_username) {
        print_field("Login", env.ssh_username);
        print_field("Host", env.ssh_host);
        char port[16];
        snprintf(port, sizeof(port), "%d", env.ssh_port > 0 ? env.ssh_port : 22);
        print_field("Port", port);
    } else {
        print_field("Login", "not available");
        print_field("Host", "not available");
        print_field("Port", "not available");
    }
    char keys[32];
    snprintf(keys, sizeof(keys), "%zu registered", env.public_keys.n);
    print_field("Public keys", keys);

    int result = 0;
    if (api_available && !api_match) {
        /* A confirmed mismatch is a correctness failure: never fall back to
         * another registered account or claim a verified connection. */
        gs_error_set("Cloud Shell environment belongs to %s, but %s is selected",
                     api_account, selected);
        result = -1;
    }

    /* Query the remote host only when there is something to verify.  One SSH
     * connection is opened and reused for both read-only probes; a known API
     * mismatch avoids an unnecessary (and unsafe) remote command entirely. */
    char *linux_user = NULL, *gcloud_account = NULL;
    int have_linux = 0, have_account = 0;
    if (!result && env.ssh_host && *env.ssh_host) {
        SSHClient ssh;
        memset(&ssh, 0, sizeof(ssh));
        if (connect_cloud_shell(&ssh, 0) == 0) {
            have_linux = (remote_probe(&ssh, "whoami", &linux_user) == 0);
            have_account = (remote_probe(&ssh, "gcloud config get-value account",
                                        &gcloud_account) == 0);
            if (have_account && is_unset(gcloud_account)) have_account = 0;
            ssh_close(&ssh);
        }
        /* A connection failure leaves the remote section unverifiable but does
         * not discard the API facts already reported above. */
        gs_error_clear();
    }

    ui_printf(&cli_ctx.ui, "\nRemote Identity\n");
    print_field("Linux user", have_linux ? linux_user : "not available");
    int remote_available = have_account && selected && *selected;
    int remote_match = remote_available && gs_email_equal(gcloud_account, selected);
    if (have_account)
        print_field("Google account", gcloud_account);
    else
        print_field("Google account", "not available");
    print_field("Account verification", verdict(remote_available, remote_match));

    if (remote_available && !remote_match) {
        gs_error_set("active gcloud account %s does not match the selected account %s",
                     gcloud_account, selected);
        result = -1;
    }

    free(linux_user);
    free(gcloud_account);
    free(api_account);
    free(project);
    environment_free(&env);
    cloud_client_free(&client);
    return result;
}

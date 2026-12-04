#include "cli.h"

#include "config_store.h"

#include <unistd.h>

int resolve_project(char **project)
{
    const char *id = cli_ctx.project && *cli_ctx.project ? cli_ctx.project : getenv("GSHELL_PROJECT");
    if (!id || !*id) {
        char *saved = NULL;
        if (config_load(&saved) != 0) return -1;
        if (*saved) {
            *project = saved;
        } else {
            free(saved);
            *project = gs_strdup("");
        }
        id = *project;
    } else {
        *project = gs_strdup(id);
    }
    if (!**project) return 0;
    if (config_validate_project(*project) != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("%s", msg);
        free(msg);
        free(*project);
        *project = NULL;
        return -1;
    }
    return 0;
}

int prepare_cloud_shell(ConnectionInfo *out)
{
    CloudClient client;
    int rc = cloud_client_init(&client);
    if (rc != 0) return rc; /* preserve GS_ERR_NO_CREDENTIALS for the CLI hint */
    if (cloud_prepare(&client, &cli_ctx.ui, out) != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("failed to prepare cloud shell session: %s", msg);
        free(msg);
        cloud_client_free(&client);
        return -1;
    }
    cloud_client_free(&client);
    return 0;
}

int verify_ssh_connectivity(ConnectionInfo *info, UI *ui)
{
    for (int attempt = 1; attempt <= 3; attempt++) {
        SSHClient ssh;
        memset(&ssh, 0, sizeof(ssh));
        int rc = ssh_dial(info, &ssh);
        if (rc == 0) { ssh_close(&ssh); return 0; }

        char *reason = gs_strdup(gs_error());
        /* Authentication failures are permanent; do not burn attempts. */
        int permanent = strstr(reason, "authentication failed") != NULL ||
                        strstr(reason, "public key authentication failed") != NULL;
        if (permanent || attempt == 3) {
            gs_error_set("SSH connection failed after %d attempt(s): %s", attempt, reason);
            free(reason);
            return -1;
        }
        int delay = 1 << (attempt - 1);
        if (ui) ui_infof(ui, "SSH connection attempt %d failed: %s. Retrying in %d second%s...\n",
                        attempt, strstr(reason, "SSL") ? "SSL connection error" : "connection not ready",
                        delay, delay == 1 ? "" : "s");
        free(reason);
        usleep((useconds_t)delay * 1000000);
    }
    return -1;
}

int connect_cloud_shell(SSHClient *out)
{
    ConnectionInfo info;
    memset(&info, 0, sizeof(info));
    int rc = prepare_cloud_shell(&info);
    if (rc != 0) { connection_free(&info); return rc; }
    ui_infof(&cli_ctx.ui, "Checking SSH connectivity...\n");
    rc = verify_ssh_connectivity(&info, &cli_ctx.ui);
    if (rc != 0) { connection_free(&info); return rc; }
    ui_successf(&cli_ctx.ui, "Cloud Shell session established successfully.\n");
    rc = ssh_dial(&info, out); /* dial again for the interactive session */
    connection_free(&info);
    return rc;
}

static char *plural(int n, const char *word)
{
    char *out = NULL;
    if (n == 1) {
        if (asprintf(&out, "1 %s", word) < 0) return NULL;
    } else {
        if (asprintf(&out, "%d %ss", n, word) < 0) return NULL;
    }
    return out;
}

void report_transfer(const Result *res, int dry_run)
{
    if (dry_run) {
        for (size_t i = 0; i < res->n; i++)
            ui_printf(&cli_ctx.ui, "%s -> %s\n", res->actions[i].source, res->actions[i].dest);
        char *files = plural(res->files, "file");
        char *bytes = ui_bytes(res->bytes);
        ui_printf(&cli_ctx.ui, "%s would be copied (%s)\n", files, bytes);
        free(files); free(bytes);
        return;
    }
    for (size_t i = 0; i < res->n; i++) {
        if (res->actions[i].skipped)
            ui_verbosef(&cli_ctx.ui, "  unchanged %s", res->actions[i].dest);
        else
            ui_verbosef(&cli_ctx.ui, "  %s -> %s", res->actions[i].source, res->actions[i].dest);
    }
    char *files = plural(res->files, "file");
    char *bytes = ui_bytes(res->bytes);
    if (res->files == 0 && res->skipped == 0) {
        ui_successf(&cli_ctx.ui, "Nothing to copy");
    } else if (res->files == 0) {
        char *skipped = plural(res->skipped, "file");
        ui_successf(&cli_ctx.ui, "%s unchanged", skipped);
        free(skipped);
    } else if (res->skipped > 0) {
        ui_successf(&cli_ctx.ui, "Copied %s (%s), %d unchanged", files, bytes, res->skipped);
    } else {
        ui_successf(&cli_ctx.ui, "Copied %s (%s)", files, bytes);
    }
    free(files); free(bytes);
}

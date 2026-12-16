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
    client.retry = &cli_ctx.retry;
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

typedef struct {
    ConnectionInfo *info;
    SSHClient *out;
} SshAttemptCtx;

/* The VM can accept SSH slightly after the API reports RUNNING, so a failed
 * dial is retried with the same policy as every other transient failure.
 * Authentication and DNS errors are permanent and stop immediately. */
static int ssh_attempt(void *ctx, RetryEvent *event)
{
    SshAttemptCtx *a = ctx;
    SSHClient ssh;
    memset(&ssh, 0, sizeof(ssh));
    if (ssh_dial(a->info, &ssh) == 0) {
        *a->out = ssh;
        return 0;
    }

    char *reason = gs_strdup(gs_error());
    if (strstr(reason, "authentication failed") ||
        strstr(reason, "public key authentication failed") ||
        strstr(reason, "failed to resolve"))
        event->net_class = GS_NET_PERMANENT;
    else if (strstr(reason, "timed out") || strstr(reason, "timeout"))
        event->net_class = GS_NET_TIMEOUT;
    else
        event->net_class = GS_NET_CONNECT;
    snprintf(event->lowlevel, sizeof(event->lowlevel), "%s", reason);
    free(reason);
    return -1;
}

typedef struct {
    UI *ui;
    Step *step;
} SshProgressCtx;

static void ssh_retry_progress(int attempt, const RetryEvent *event,
                               long delay_ms, void *ctx)
{
    SshProgressCtx *p = ctx;
    if (!p || !p->ui) return;
    char status[128];
    gs_retry_status(status, sizeof(status), attempt, delay_ms);
    if (p->step) ui_step_update(p->step, status);
    else if (!p->ui->err_tty) ui_infof(p->ui, "%s - %s", gs_retry_reason(event), status);
}

int verify_ssh_connectivity(ConnectionInfo *info, UI *ui, RetryState *retry,
                            Step *step, SSHClient *out)
{
    RetryPolicy policy = gs_retry_default_policy();
    policy.max_attempts = 3;
    policy.base_delay_ms = 1000;
    policy.max_delay_ms = 2000;
    policy.jitter_percent = 0;

    RetryState local;
    RetryState *state = retry ? retry : &local;
    if (retry) gs_retry_state_set_policy(state, &policy);
    else gs_retry_state_init(&local, &policy);

    SshAttemptCtx actx = { info, out };
    SshProgressCtx pctx = { ui, step };
    RetryEvent last;
    if (gs_retry_run(state, ssh_attempt, &actx,
                     ui ? ssh_retry_progress : NULL, &pctx, &last) == 0)
        return 0;

    const char *detail = last.lowlevel[0] ? last.lowlevel : gs_retry_reason(&last);
    gs_error_set("SSH connection failed after %d attempt(s): %s", state->attempts, detail);
    return -1;
}

int connect_cloud_shell(SSHClient *out, int announce)
{
    ConnectionInfo info;
    memset(&info, 0, sizeof(info));
    int rc = prepare_cloud_shell(&info);
    if (rc != 0) { connection_free(&info); return rc; }

    Step *step = ui_step_start_static(&cli_ctx.ui, "Checking SSH connectivity");
    SSHClient ssh;
    memset(&ssh, 0, sizeof(ssh));
    rc = verify_ssh_connectivity(&info, &cli_ctx.ui, &cli_ctx.retry, step, &ssh);
    if (rc != 0) {
        ui_step_finish(step, 0, NULL);
        connection_free(&info);
        return rc;
    }
    /* Clear the in-place progress line before printing any permanent result.
     * The success banner is opt-in: only interactive, transfer and forwarding
     * commands announce the connection.  Diagnostics and `run` stay quiet so
     * their output is the data the user asked for. */
    if (cli_ctx.ui.quiet_ready)
        ui_step_finish_silent(step); /* no final text, no "done." on pipes */
    else
        ui_step_finish(step, 1, NULL);
    if (announce)
        ui_successf(&cli_ctx.ui, "Cloud Shell session established successfully.");
    connection_free(&info);

    if (!out) { ssh_close(&ssh); return -1; }
    *out = ssh;
    return 0;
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

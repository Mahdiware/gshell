#include "persistent.h"

#include "cli.h"

#include "../session/persistent.h"
#include "../session/ssh_client.h"
#include "../utils/util.h"

#include <errno.h>
#include <time.h>
#include <unistd.h>

#define GS_RUN_POLL_MS 250

typedef struct {
    int connected_once;
    FILE *out;
} ConnectCtx;

/* Every cycle calls the ordinary Cloud Shell preparation path: it refreshes
 * credentials, verifies the environment, starts a replacement VM when Google
 * has reclaimed the old one, authorizes the SSH key and dials SSH. */
static int persistent_connect(void *vctx, SSHClient *out)
{
    ConnectCtx *c = vctx;
    int rc = connect_cloud_shell(out, !c->connected_once);
    if (rc == 0) c->connected_once = 1;
    return rc;
}

static char *unique_name(const char *prefix)
{
    char *name = NULL;
    if (asprintf(&name, "gshell-%s-%ld-%ld", prefix, (long)getpid(), (long)time(NULL)) < 0)
        return NULL;
    /* tmux target names cannot contain '.' or ':'; pid/time are numeric. */
    return name;
}

static int ssh_capture_failed(void)
{
    return persistent_disconnect_error(gs_error());
}

/* 1 = tmux available, 0 = unavailable, -1 = SSH transport failure. */
static int remote_has_tmux(SSHClient *c)
{
    char *out = NULL;
    gs_error_clear();
    int rc = ssh_capture(c, "command -v tmux >/dev/null 2>&1 && printf yes", &out);
    int yes = rc == 0 && out && strstr(out, "yes") != NULL;
    free(out);
    if (rc != 0 && ssh_capture_failed()) return -1;
    return yes ? 1 : 0;
}

/* 1 = session exists, 0 = absent, -1 = SSH transport failure. */
static int remote_tmux_has_session(SSHClient *c, const char *name)
{
    char *q = gs_shell_quote(name);
    char *cmd = NULL;
    if (asprintf(&cmd, "tmux has-session -t %s >/dev/null 2>&1", q) < 0) cmd = NULL;
    free(q);
    if (!cmd) { gs_error_set("failed to build tmux check command"); return -1; }
    char *out = NULL;
    gs_error_clear();
    int rc = ssh_capture(c, cmd, &out);
    free(cmd);
    free(out);
    if (rc == 0) return 1;
    if (ssh_capture_failed()) return -1;
    return 0;
}

static int write_all_stdout(const char *data, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(STDOUT_FILENO, data + off, len - off);
        if (w > 0) { off += (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

/* ---------- interactive session ---------- */

typedef struct {
    ConnectCtx connect;
    const char *project;
    const KeepAliveSettings *keep_alive;
    int verbose;
    int tmux_checked;
    int have_tmux;
    char *tmux_name;
    int created_once;
    int recovered_once;
} InteractiveCtx;

static char *interactive_shell_command(const char *project)
{
    if (project && *project) {
        char *q = gs_shell_quote(project);
        char *cmd = NULL;
        if (asprintf(&cmd, "DEVSHELL_PROJECT_ID=%s bash -l", q) < 0) cmd = NULL;
        free(q);
        return cmd;
    }
    return gs_strdup("bash -l");
}

static int interactive_session(void *vctx, SSHClient *c)
{
    InteractiveCtx *x = vctx;
    if (!x->tmux_checked) {
        int have = remote_has_tmux(c);
        if (have < 0) return GS_PERSISTENT_RECONNECT;
        x->have_tmux = have;
        x->tmux_checked = 1;
        if (have) x->tmux_name = unique_name("shell");
        if (!x->tmux_name && have) {
            gs_error_set("failed to allocate persistent session name");
            return -1;
        }
    }

    if (!x->have_tmux) {
        if (x->recovered_once) {
            persistent_status(x->connect.out,
                              "tmux is unavailable on the remote environment; created a new shell "
                              "(previous session could not be restored).");
            x->recovered_once = 0;
        }
        int rc = ssh_interactive_ex(c, x->project, x->keep_alive, x->verbose);
        if (rc != 0 && persistent_disconnect_error(gs_error())) {
            x->recovered_once = 1;
            return GS_PERSISTENT_RECONNECT;
        }
        return rc;
    }

    int has = remote_tmux_has_session(c, x->tmux_name);
    if (has < 0) return GS_PERSISTENT_RECONNECT;

    char *qname = gs_shell_quote(x->tmux_name);
    char *cmd = NULL;
    if (has) {
        if (asprintf(&cmd, "tmux attach-session -t %s", qname) < 0) cmd = NULL;
        if (x->created_once)
            persistent_status(x->connect.out,
                              "Persistent session restored (remote tmux session %s).",
                              x->tmux_name);
    } else {
        char *shell = interactive_shell_command(x->project);
        char *qshell = gs_shell_quote(shell ? shell : "bash -l");
        if (asprintf(&cmd, "tmux new-session -s %s %s", qname, qshell) < 0) cmd = NULL;
        free(qshell);
        free(shell);
        if (x->created_once)
            persistent_status(x->connect.out,
                              "Previous remote session is gone; created a new shell (remote tmux session %s).",
                              x->tmux_name);
        x->created_once = 1;
    }
    free(qname);
    if (!cmd) { gs_error_set("failed to build persistent shell command"); return -1; }

    int rc = ssh_interactive_command(c, cmd, x->keep_alive, x->verbose);
    free(cmd);
    if (rc != 0 && persistent_disconnect_error(gs_error())) return GS_PERSISTENT_RECONNECT;
    return rc;
}

int run_persistent_session(const char *project, const KeepAliveSettings *keep_alive)
{
    InteractiveCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.connect.out = stderr;
    ctx.project = project;
    ctx.keep_alive = keep_alive;
    ctx.verbose = cli_ctx.verbose;

    PersistentCallbacks cb;
    memset(&cb, 0, sizeof(cb));
    cb.connect = persistent_connect;
    cb.run = interactive_session;
    cb.ctx = &ctx;
    cb.status_out = stderr;

    int rc = persistent_session_run(&cb);
    free(ctx.tmux_name);
    return rc;
}

/* ---------- persistent remote command ---------- */

typedef struct {
    ConnectCtx connect;
    char *command;
    const char *project;
    char *session;
    char *log_path;
    char *status_path;
    long long log_offset;
    int tmux_checked;
    int have_tmux;
    int started;
} RunCtx;

static char *project_prefix(const char *project)
{
    if (!project || !*project) return gs_strdup("");
    char *q = gs_shell_quote(project);
    char *out = NULL;
    if (asprintf(&out,
                 "export DEVSHELL_PROJECT_ID=%s GOOGLE_CLOUD_PROJECT=%s GOOGLE_CLOUD_QUOTA_PROJECT=%s CLOUDSDK_CORE_PROJECT=%s; ",
                 q, q, q, q) < 0) out = NULL;
    free(q);
    return out;
}

/* Start the command in a detached tmux session so an SSH disconnect does not
 * necessarily kill the remote process and never causes a duplicate launch. */
static int start_remote_command(SSHClient *c, RunCtx *x)
{
    char *qlog = gs_shell_quote(x->log_path);
    char *qstatus = gs_shell_quote(x->status_path);
    char *qname = gs_shell_quote(x->session);
    char *prefix = project_prefix(x->project);
    char *inner = NULL;
    if (asprintf(&inner, "%s(%s) > %s 2>&1; rc=$?; printf '%%s\\n' \"$rc\" > %s",
                 prefix ? prefix : "", x->command, qlog, qstatus) < 0) inner = NULL;
    char *qinner = inner ? gs_shell_quote(inner) : NULL;
    char *cmd = NULL;
    if (qinner && asprintf(&cmd, "rm -f %s %s; tmux new-session -d -s %s %s",
                           qlog, qstatus, qname, qinner) < 0) cmd = NULL;
    free(prefix); free(inner); free(qinner);
    free(qlog); free(qstatus); free(qname);
    if (!cmd) { gs_error_set("failed to build persistent command"); return -1; }
    int rc = ssh_run_command(c, cmd, NULL);
    free(cmd);
    if (rc == 0) x->started = 1;
    return rc;
}

/* Print any bytes appended to the remote log since the last read.  Returns
 * 0 on success, GS_PERSISTENT_RECONNECT on transport failure, -1 otherwise. */
static int drain_log(SSHClient *c, RunCtx *x)
{
    char *qlog = gs_shell_quote(x->log_path);
    char *cmd = NULL;
    if (asprintf(&cmd, "tail -c +%lld %s", x->log_offset + 1, qlog) < 0) cmd = NULL;
    free(qlog);
    if (!cmd) { gs_error_set("failed to build log command"); return -1; }
    char *out = NULL;
    gs_error_clear();
    int rc = ssh_capture(c, cmd, &out);
    free(cmd);
    if (rc != 0) {
        size_t n = out ? strlen(out) : 0;
        free(out);
        if (ssh_capture_failed()) return GS_PERSISTENT_RECONNECT;
        /* The log may not exist yet in the first milliseconds after launch. */
        (void)n;
        return 0;
    }
    size_t n = out ? strlen(out) : 0;
    int wrc = (n && write_all_stdout(out, n) != 0) ? -1 : 0;
    x->log_offset += (long long)n;
    free(out);
    if (wrc != 0) { gs_error_set("failed to write remote command output"); return -1; }
    return 0;
}

/* Returns 1 if the status file holds a completed exit status, 0 if not yet,
 * or GS_PERSISTENT_RECONNECT on transport failure. */
static int read_status(SSHClient *c, RunCtx *x, int *status_out)
{
    char *q = gs_shell_quote(x->status_path);
    char *cmd = NULL;
    if (asprintf(&cmd, "cat %s", q) < 0) cmd = NULL;
    free(q);
    if (!cmd) { gs_error_set("failed to build status command"); return -1; }
    char *out = NULL;
    gs_error_clear();
    int rc = ssh_capture(c, cmd, &out);
    free(cmd);
    if (rc != 0) {
        free(out);
        return ssh_capture_failed() ? GS_PERSISTENT_RECONNECT : 0;
    }
    char *text = gs_trim(out ? out : "");
    free(out);
    if (!text || !*text) { free(text); return 0; }
    char *end = NULL;
    errno = 0;
    long v = strtol(text, &end, 10);
    int ok = errno == 0 && end && *end == '\0' && v >= 0 && v <= 255;
    free(text);
    if (!ok) return 0;
    *status_out = (int)v;
    return 1;
}

static int wait_poll(long long ms)
{
    while (ms > 0) {
        if (persistent_is_interrupted()) return 1;
        long slice = ms > 100 ? 100 : ms;
        struct timespec req = { slice / 1000, (long)(slice % 1000) * 1000000L };
        struct timespec rem;
        if (nanosleep(&req, &rem) != 0) {
            if (errno == EINTR) {
                if (persistent_is_interrupted()) return 1;
                ms -= slice - (rem.tv_sec * 1000 + rem.tv_nsec / 1000000);
                continue;
            }
            return 0;
        }
        ms -= slice;
    }
    return persistent_is_interrupted();
}

static int run_session(void *vctx, SSHClient *c)
{
    RunCtx *x = vctx;
    if (!x->tmux_checked) {
        int have = remote_has_tmux(c);
        if (have < 0) return GS_PERSISTENT_RECONNECT;
        x->have_tmux = have;
        x->tmux_checked = 1;
        if (have) {
            x->session = unique_name("run");
            char *tmp = NULL;
            if (asprintf(&tmp, "/tmp/%s.log", x->session ? x->session : "gshell-run") < 0) tmp = NULL;
            x->log_path = tmp;
            tmp = NULL;
            if (asprintf(&tmp, "/tmp/%s.status", x->session ? x->session : "gshell-run") < 0) tmp = NULL;
            x->status_path = tmp;
            if (!x->session || !x->log_path || !x->status_path) {
                gs_error_set("failed to allocate persistent command paths");
                return -1;
            }
        }
    }

    /* Without tmux there is no way to preserve the remote process across an
     * SSH disconnect.  Execute once and never re-run it automatically. */
    if (!x->have_tmux) {
        int rc = ssh_run_command(c, x->command, x->project);
        if (rc != 0 && persistent_disconnect_error(gs_error())) {
            persistent_status(x->connect.out,
                              "Remote command was interrupted by SSH disconnection; "
                              "not re-running it to avoid duplicate execution.");
        }
        return rc;
    }

    if (!x->started) {
        int rc = start_remote_command(c, x);
        if (rc != 0) {
            if (persistent_disconnect_error(gs_error())) return GS_PERSISTENT_RECONNECT;
            return rc;
        }
    }

    persistent_status(x->connect.out,
                      "Reconnected to remote command session %s; resuming output without re-running the command.",
                      x->session);

    for (;;) {
        int drc = drain_log(c, x);
        if (drc != 0) return drc;
        int status = 0;
        int src = read_status(c, x, &status);
        if (src == GS_PERSISTENT_RECONNECT) return GS_PERSISTENT_RECONNECT;
        if (src == 1) {
            /* Drain any final output written just before the status marker. */
            drc = drain_log(c, x);
            if (drc != 0) return drc;
            gs_error_clear();
            return status;
        }
        int has = remote_tmux_has_session(c, x->session);
        if (has < 0) return GS_PERSISTENT_RECONNECT;
        if (has == 0) {
            gs_error_set("remote command session %s terminated before completion; "
                         "the command was not re-run to avoid duplicate execution", x->session);
            return -1;
        }
        if (wait_poll(GS_RUN_POLL_MS)) {
            gs_error_set("persistent session interrupted");
            return GS_ERR_CANCELLED;
        }
    }
}

int run_persistent_command(const char *command, const char *project)
{
    if (!command || !*command) { gs_error_set("remote command is required"); return -1; }
    RunCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.connect.out = stderr;
    ctx.command = gs_strdup(command);
    ctx.project = project;

    PersistentCallbacks cb;
    memset(&cb, 0, sizeof(cb));
    cb.connect = persistent_connect;
    cb.run = run_session;
    cb.ctx = &ctx;
    cb.status_out = stderr;

    int rc = persistent_session_run(&cb);
    free(ctx.command);
    free(ctx.session);
    free(ctx.log_path);
    free(ctx.status_path);
    return rc;
}

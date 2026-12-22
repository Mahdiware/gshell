#include "cli.h"

#include "config_store.h"
#include "persistent.h"

#include <stdio.h>

#include "../session/port_forward.h"
#include "../utils/duration.h"

/* Keep-alive is activated by config.json's enabled flag or by a transient CLI
 * interval.  The CLI interval overrides the configured one for this run only;
 * the configured remote command is always reused and nothing is persisted. */
int session_keep_alive_settings(KeepAliveSettings *out)
{
    KeepAliveSettings configured;
    keep_alive_settings_init(&configured);
    int have_config = (config_load_keep_alive_unvalidated(&configured) == 0);

    if (!have_config && !cli_ctx.keep_alive_cli) {
        keep_alive_settings_free(&configured);
        return -1;
    }
    if (have_config && !cli_ctx.keep_alive_cli && configured.enabled && !configured.valid) {
        gs_error_set("%s", configured.error ? configured.error : "invalid keep-alive configuration");
        keep_alive_settings_free(&configured);
        return -1;
    }
    /* A bad stored interval cannot block an explicit CLI request, but an
     * invalid stored command must never be executed: fall back to the
     * built-in command in that case. */
    if (have_config && cli_ctx.keep_alive_cli && !configured.valid &&
        keep_alive_validate_command(configured.command) != 0) {
        gs_error_clear();
        free(configured.command);
        configured.command = gs_strdup(GS_KA_DEFAULT_COMMAND);
    }
    int rc = keep_alive_resolve(have_config ? &configured : NULL,
                                cli_ctx.keep_alive_cli,
                                cli_ctx.keep_alive_cli_interval, out);
    keep_alive_settings_free(&configured);
    return rc;
}

int cmd_session(void)
{
    char *project = NULL;
    if (resolve_project(&project) != 0) return -1;

    KeepAliveSettings ka;
    int ka_rc = session_keep_alive_settings(&ka);
    if (ka_rc != 0) { free(project); return ka_rc; }

    SSHClient ssh;
    memset(&ssh, 0, sizeof(ssh));

    /* Opt-in timing starts immediately before the SSH connection is
     * established and covers the whole interactive session.  No timer is
     * armed without --time/-t, so the default path gains no output. */
    int timing = cli_ctx.time_session;
    if (timing) gs_session_timer_start();

    if (cli_ctx.persistent) {
        int prc = run_persistent_session(project, ka.enabled ? &ka : NULL);
        keep_alive_settings_free(&ka);
        free(project);
        if (timing) {
            fflush(stdout);
            gs_print_elapsed(stderr);
        }
        return prc;
    }

    int rc = connect_cloud_shell(&ssh, 1);
    if (rc != 0) {
        /* The connection was never established: this is not a completed
         * interactive session, so no banner and no elapsed time. */
        keep_alive_settings_free(&ka);
        free(project);
        return rc;
    }

    int irc = ssh_interactive_ex(&ssh, project, ka.enabled ? &ka : NULL, cli_ctx.verbose);
    ssh_close(&ssh);
    keep_alive_settings_free(&ka);
    free(project);

    if (timing) {
        /* Remote output may have left a partial line on a line-buffered
         * stdout; flush it before writing the summary to stderr. */
        fflush(stdout);
        gs_print_elapsed(stderr);
    }
    return irc;
}

/* `gshell forward 8000`, `gshell forward 3000:8000` and any number of
 * comma/space separated specifications open the normal interactive session
 * with all local listeners already attached.  More forwards can be added from
 * inside that session by typing the same command; all of them live on this
 * one SSH connection and die with it.  Parsing and validation happen before
 * any listener is opened, so a bad or busy port leaves no partial state. */
int cmd_forward(char **args, size_t n)
{
    PortForwardSpec specs[GS_PF_MAX_LISTENERS];
    size_t count = 0;
    char *text = gs_strjoin(args, n, " ");
    if (!text) return -1;
    int rc = port_forward_parse_specs(text, specs, GS_PF_MAX_LISTENERS, &count);
    free(text);
    if (rc != 0) return -1;

    char *project = NULL;
    if (resolve_project(&project) != 0) return -1;
    KeepAliveSettings ka;
    int ka_rc = session_keep_alive_settings(&ka);
    if (ka_rc != 0) { free(project); return ka_rc; }

    SSHClient ssh;
    memset(&ssh, 0, sizeof(ssh));
    rc = connect_cloud_shell(&ssh, 1);
    if (rc != 0) { keep_alive_settings_free(&ka); free(project); return rc; }

    PortForwardManager *pf = port_forward_manager_new(&ssh);
    rc = port_forward_add_many(pf, specs, count);
    if (rc != 0) goto done;
    for (size_t i = 0; i < count; i++) {
        printf("Forwarding localhost:%d -> remote:%d\n",
               specs[i].local_port, specs[i].remote_port);
    }
    fflush(stdout);
    rc = ssh_forward_interactive(&ssh, project, ka.enabled ? &ka : NULL, cli_ctx.verbose, pf);

done:
    port_forward_manager_free(pf);
    ssh_close(&ssh);
    keep_alive_settings_free(&ka);
    free(project);
    return rc;
}

int cmd_run(char **args, size_t n)
{
    char *project = NULL;
    if (resolve_project(&project) != 0) return -1;
    SSHClient ssh;
    memset(&ssh, 0, sizeof(ssh));
    /* No success banner, readiness line, elapsed time or decorative output
     * for ordinary remote command execution: stdout and stderr below are the
     * entire output, exactly as the remote command produced them.  This is
     * reset for every invocation by ui_init(). */
    cli_ctx.ui.quiet_ready = 1;
    if (cli_ctx.persistent) {
        char *command = gs_strjoin(args, n, " ");
        int prc = run_persistent_command(command, project);
        free(command);
        free(project);
        return prc;
    }
    int rc = connect_cloud_shell(&ssh, 0);
    if (rc != 0) { free(project); return rc; }
    char *command = gs_strjoin(args, n, " ");
    int trc = ssh_run_command(&ssh, command, project);
    free(command);
    ssh_close(&ssh);
    free(project);
    return trc;
}

int cmd_mount(const char *dir)
{
    ConnectionInfo info;
    memset(&info, 0, sizeof(info));
    if (prepare_cloud_shell(&info) != 0) return -1;
    ui_printf(&cli_ctx.ui, "sshfs %s@%s: %s -p %d -oIdentityFile=%s -oStrictHostKeyChecking=no\n",
              info.username, info.host, dir, info.port, info.key_path);
    connection_free(&info);
    return 0;
}

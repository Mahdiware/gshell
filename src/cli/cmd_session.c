#include "cli.h"

int cmd_session(void)
{
    char *project = NULL;
    if (resolve_project(&project) != 0) return -1;
    SSHClient ssh;
    memset(&ssh, 0, sizeof(ssh));
    int rc = connect_cloud_shell(&ssh);
    if (rc != 0) { free(project); return rc; }
    int irc = ssh_interactive(&ssh, project);
    ssh_close(&ssh);
    free(project);
    return irc;
}

int cmd_run(char **args, size_t n)
{
    char *project = NULL;
    if (resolve_project(&project) != 0) return -1;
    SSHClient ssh;
    memset(&ssh, 0, sizeof(ssh));
    int rc = connect_cloud_shell(&ssh);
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

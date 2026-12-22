#ifndef GS_CLI_H
#define GS_CLI_H

#include "../cloud/cloud.h"
#include "../session/ssh_client.h"
#include "../terminal/ui.h"
#include "../transfer/sftp_client.h"

typedef struct {
    int verbose;
    int no_color;
    char *project;
    UI ui;
    RetryState retry; /* one retry budget shared by HTTP and SSH stages */
    /* Root-command --keep-alive/-k: transient for this execution only. */
    int keep_alive_cli;
    long long keep_alive_cli_interval;
    /* Root-command --time/-t: report elapsed time for the interactive SSH
     * session only.  Never applies to non-interactive commands. */
    int time_session;
    /* -p/--persistent: recover SSH disconnections automatically.  Used by
     * interactive sessions and `gshell run`; independent of keep-alive. */
    int persistent;
} CliContext;

extern CliContext cli_ctx;

/* Command implementations; all return 0 on success, -1 (or GS_ERR_*) on error. */
int cmd_accounts_add(const char *hint);
int cmd_accounts_list(void);
int cmd_accounts_default(const char *query);
int cmd_accounts_remove(const char *query);
int cmd_config_set(const char *key, const char *value);
int cmd_config_show(void);
int cmd_status(void);
int cmd_run(char **args, size_t n);
int cmd_cp(char **args, size_t n, int recursive, int expand, int sync, int dry_run);
int cmd_mount(const char *dir);
int cmd_session(void);
int cmd_forward(char **args, size_t n);
int run_persistent_session(const char *project, const KeepAliveSettings *keep_alive);
int run_persistent_command(const char *command, const char *project);
int session_keep_alive_settings(KeepAliveSettings *out);
char *gshell_completion_script_nodesc(const char *shell);
int cmd_complete(char **args, size_t n, int no_desc);

/* Shared helpers used by the command implementations. */
int resolve_project(char **project);
int prepare_cloud_shell(ConnectionInfo *out);
/* Connect once and reuse the resulting session.  `announce` prints the
 * "session established" line for interactive/transfer commands only;
 * diagnostic and remote-command paths stay quiet. */
int connect_cloud_shell(SSHClient *out, int announce);
/* Verify SSH connectivity using the shared retry policy.  On success the
 * connected client is returned in `out` and reused for the session. */
int verify_ssh_connectivity(ConnectionInfo *info, UI *ui, RetryState *retry,
                            Step *step, SSHClient *out);
void report_transfer(const Result *res, int dry_run);

/* Command help text. */
void print_root_help(int include_help_flag);
void print_root_help_to(FILE *out, int include_help_flag);
void print_root_help_error_to(FILE *out);
void print_accounts_help(void);
void print_accounts_sub_help(const char *name);
void print_config_help(void);
void print_config_set_help(void);
void print_config_show_help(void);
void print_help_help(void);
void print_cp_help(void);
void print_run_help(void);
void print_status_help(void);
void print_mount_help(void);
void print_forward_help(void);
void print_completion_help(void);
void print_completion_shell_help(const char *shell);

int cli_main(int argc, char **argv);

#endif /* GS_CLI_H */

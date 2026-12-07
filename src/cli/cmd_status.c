#include "cli.h"

#include "../auth/accounts.h"
#include "../cloud/cloud.h"

static const char *display_state(const char *state)
{
    if (!state || !*state || strcmp(state, "STATE_UNSPECIFIED") == 0) return "Unknown";
    if (strcmp(state, "RUNNING") == 0) return "Running";
    if (strcmp(state, "SUSPENDED") == 0) return "Suspended";
    if (strcmp(state, "PENDING") == 0) return "Starting";
    return state;
}

int cmd_status(void)
{
    char *project = NULL;
    if (resolve_project(&project) != 0) return -1;

    CloudClient client;
    int init_rc = cloud_client_init(&client);
    if (init_rc != 0) { free(project); return init_rc; }
    Environment env;
    memset(&env, 0, sizeof(env));
    int rc = cloud_get_environment(&client, &env);
    if (rc != 0) { free(project); cloud_client_free(&client); return rc; }

    char *account = environment_account(&env);
    if (account && *account) ui_printf(&cli_ctx.ui, "  Account      %s\n", account);
    ui_printf(&cli_ctx.ui, "  Project      %s\n", *project ? project : "not set");
    ui_printf(&cli_ctx.ui, "  State        %s\n", display_state(env.state));
    if (env.ssh_host && *env.ssh_host)
        ui_printf(&cli_ctx.ui, "  SSH          %s@%s:%d\n", env.ssh_username, env.ssh_host, env.ssh_port);
    else
        ui_printf(&cli_ctx.ui, "  SSH          not assigned\n");
    ui_printf(&cli_ctx.ui, "  Public keys  %zu registered\n", env.public_keys.n);
    if (strcmp(env.state, "RUNNING") != 0)
        ui_printf(&cli_ctx.ui, "\nRun gshell to start the machine.\n");

    free(account);
    free(project);
    environment_free(&env);
    cloud_client_free(&client);
    return 0;
}

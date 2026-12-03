#include "cli.h"

#include "config_store.h"

int cmd_config_set(const char *key, const char *value)
{
    if (strcmp(key, "project") != 0) {
        gs_error_set("unknown setting \"%s\"; supported settings: project", key);
        return -1;
    }
    if (config_validate_project(value) != 0) return -1;
    if (config_save(value) != 0) return -1;
    ui_successf(&cli_ctx.ui, "Project set to %s", value);
    return 0;
}

int cmd_config_show(void)
{
    char *project = NULL;
    if (config_load(&project) != 0) return -1;
    if (!*project) {
        ui_printf(&cli_ctx.ui, "  Project      not set\n");
        ui_printf(&cli_ctx.ui, "\nSet one with: gshell config set project <project-id>\n");
    } else {
        ui_printf(&cli_ctx.ui, "  Project      %s\n", project);
    }
    free(project);
    return 0;
}

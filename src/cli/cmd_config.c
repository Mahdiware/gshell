#include "cli.h"

#include "config_store.h"

static int parse_enabled(const char *value, int *out)
{
    if (!value) { gs_error_set("keep_alive.enabled requires a value (true or false)"); return -1; }
    if (strcmp(value, "1") == 0 || strcmp(value, "t") == 0 ||
        strcmp(value, "true") == 0 || strcmp(value, "True") == 0 ||
        strcmp(value, "TRUE") == 0) { *out = 1; return 0; }
    if (strcmp(value, "0") == 0 || strcmp(value, "f") == 0 ||
        strcmp(value, "false") == 0 || strcmp(value, "False") == 0 ||
        strcmp(value, "FALSE") == 0) { *out = 0; return 0; }
    gs_error_set("invalid value \"%s\" for keep_alive.enabled: expected true or false", value);
    return -1;
}

int cmd_config_set(const char *key, const char *value)
{
    AppConfig c;
    app_config_init(&c);
    if (app_config_load(&c) != 0) { app_config_free(&c); return -1; }

    int rc = 0;
    if (strcmp(key, "project") == 0) {
        if (config_validate_project(value) != 0) { rc = -1; goto done; }
        free(c.project);
        c.project = gs_strdup(value);
    } else if (strcmp(key, "keep_alive.enabled") == 0) {
        int enabled = 0;
        if (parse_enabled(value, &enabled) != 0) { rc = -1; goto done; }
        c.keep_alive.enabled = enabled;
    } else if (strcmp(key, "keep_alive.command") == 0) {
        if (keep_alive_validate_command(value) != 0) { rc = -1; goto done; }
        free(c.keep_alive.command);
        c.keep_alive.command = gs_strdup(value);
    } else if (strcmp(key, "keep_alive.interval") == 0) {
        long long seconds = 0;
        if (keep_alive_parse_interval(value, &seconds) != 0) { rc = -1; goto done; }
        free(c.keep_alive.interval_text);
        c.keep_alive.interval_text = gs_strdup(value);
        c.keep_alive.interval = seconds;
    } else {
        gs_error_set("unknown setting \"%s\"; supported settings: project, "
                     "keep_alive.enabled, keep_alive.command, keep_alive.interval", key);
        rc = -1;
        goto done;
    }

    if (app_config_save(&c) != 0) rc = -1;
    else if (strcmp(key, "project") == 0) ui_successf(&cli_ctx.ui, "Project set to %s", value);
    else ui_successf(&cli_ctx.ui, "Setting '%s' updated", key);

done:
    app_config_free(&c);
    return rc;
}

int cmd_config_show(void)
{
    AppConfig c;
    app_config_init(&c);
    if (app_config_load(&c) != 0) { app_config_free(&c); return -1; }

    if (!*c.project) {
        ui_printf(&cli_ctx.ui, "  Project      not set\n");
        ui_printf(&cli_ctx.ui, "\nSet one with: gshell config set project <project-id>\n");
    } else {
        ui_printf(&cli_ctx.ui, "  Project      %s\n", c.project);
    }
    ui_printf(&cli_ctx.ui, "  Keep-alive   %s\n", c.keep_alive.enabled ? "enabled" : "disabled");
    ui_printf(&cli_ctx.ui, "  Command      %s\n", c.keep_alive.command);
    if (c.keep_alive.valid)
        ui_printf(&cli_ctx.ui, "  Interval     %s (%llds)\n",
                  c.keep_alive.interval_text, c.keep_alive.interval);
    else
        ui_printf(&cli_ctx.ui, "  Interval     %s (invalid: %s)\n",
                  c.keep_alive.interval_text,
                  c.keep_alive.error ? c.keep_alive.error : "unknown error");
    app_config_free(&c);
    return 0;
}

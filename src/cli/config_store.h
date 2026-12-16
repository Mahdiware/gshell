#ifndef GS_CONFIG_STORE_H
#define GS_CONFIG_STORE_H

#include "gshell.h"
#include "../session/keep_alive.h"

/* The complete on-disk configuration.  Unknown fields are preserved when the
 * file is rewritten; only the keys GShell owns are modified. */
typedef struct {
    char *project;
    KeepAliveSettings keep_alive;
} AppConfig;

void app_config_init(AppConfig *c);
void app_config_free(AppConfig *c);
/* Load config.json (missing file == defaults).  Keep-alive validation errors
 * are recorded in c->keep_alive.error and do not fail the whole load. */
int app_config_load(AppConfig *c);
int app_config_save(const AppConfig *c);

/* Load just the keep-alive section, keeping the settings even when they are
 * invalid.  Used when a CLI interval overrides the stored one: the configured
 * command must still be reused, while an invalid interval is discarded.
 * `out` must be initialized (or zeroed): any previous contents are released
 * before the loaded values replace them. */
int config_load_keep_alive_unvalidated(KeepAliveSettings *out);

/* Google Cloud project ID: 6-30 chars, starts lowercase, ends letter/digit. */
int config_validate_project(const char *id);
/* Loads the saved project into *project (malloc'd, empty string if unset). */
int config_load(char **project);

#endif /* GS_CONFIG_STORE_H */

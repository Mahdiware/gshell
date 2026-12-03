#ifndef GS_CONFIG_STORE_H
#define GS_CONFIG_STORE_H

#include "gshell.h"

/* Google Cloud project ID: 6-30 chars, starts lowercase, ends letter/digit. */
int config_validate_project(const char *id);
/* Loads the saved project into *project (malloc'd, empty string if unset). */
int config_load(char **project);
int config_save(const char *project);

#endif /* GS_CONFIG_STORE_H */

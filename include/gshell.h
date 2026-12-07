/*
 * gshell - native C client for Google Cloud Shell
 *
 * Common definitions shared by every module.
 */
#ifndef GSHELL_H
#define GSHELL_H

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define GS_VERSION "2.0.0"

#define GS_OK 0
#define GS_ERR (-1)
/* No credentials were found: the CLI prints the "accounts add" hint. */
#define GS_ERR_NO_CREDENTIALS (-2)
/* The interactive selector was cancelled (Ctrl+C / Esc / EOF). */
#define GS_ERR_CANCELLED (-3)
/* "No accounts" instructions were already printed; do not print Error:. */
#define GS_ERR_NO_ACCOUNTS (-4)

/* Last error message (lowercase, single line). */
void gs_error_set(const char *fmt, ...);
void gs_error_clear(void);
const char *gs_error(void);

/* Allocation helpers: abort with a diagnostic on out-of-memory. */
void *gs_malloc(size_t n);
void *gs_realloc(void *p, size_t n);
char *gs_strdup(const char *s);
char *gs_strndup(const char *s, size_t n);

/* Free a NULL-terminated array of strings. */
void gs_free_strv(char **v);

/* Join strings with a separator (malloc'd). */
char *gs_strjoin(char **parts, size_t n, const char *sep);

#endif /* GSHELL_H */

#ifndef GS_UTIL_H
#define GS_UTIL_H

#include "gshell.h"
#include <sys/types.h>

/* ---------- growable string ---------- */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
} Str;

void str_init(Str *s);
void str_free(Str *s);
/* Append formatted text. Returns 0 on success, -1 on allocation failure. */
int str_appendf(Str *s, const char *fmt, ...);
int str_append(Str *s, const char *text);
int str_appendn(Str *s, const char *text, size_t n);
/* Detach the buffer; the caller owns it. */
char *str_take(Str *s);

/* ---------- growable string vector ---------- */
typedef struct {
    char **items;
    size_t n;
    size_t cap;
} StrVec;

void sv_init(StrVec *v);
void sv_free(StrVec *v);
int sv_push(StrVec *v, const char *s); /* copies s */
int sv_push_owned(StrVec *v, char *s); /* takes ownership */

/* ---------- string helpers ---------- */
int gs_streq(const char *a, const char *b);
int gs_startswith(const char *s, const char *prefix);
int gs_endswith(const char *s, const char *suffix);
char *gs_trim(const char *s);                 /* malloc'd, trims ASCII space */

/* Case-insensitive, whitespace-tolerant account identity helpers.  Leading
 * and trailing ASCII whitespace is ignored so that a malformed registry entry
 * cannot appear twice in a selector.  These are shared by the account store,
 * the account resolver and the terminal selector. */
int gs_email_equal(const char *a, const char *b);
int gs_email_startswith(const char *s, const char *prefix);
int gs_email_contains(const char *s, const char *needle);
char *gs_email_key(const char *email);       /* malloc'd lowercase canonical key */
char *gs_dirname(const char *path);            /* malloc'd, POSIX dirname semantics */
char *gs_basename(const char *path);           /* malloc'd, POSIX basename semantics */
char *gs_join_path(const char *a, const char *b); /* malloc'd, '/' separated */
char *gs_path_relative(const char *base, const char *target);
char *gs_expand_user(const char *path);        /* leading ~/ expanded via HOME */
int gs_ensure_dir(const char *path, mode_t mode);
/* Like gs_ensure_dir(), but refuses a symlink in any existing component. */
int gs_ensure_dir_nofollow(const char *path, mode_t mode);
/* Credential files: the requested mode is forced even if the file existed,
 * and the final path component may not be a symlink. */
int gs_write_file_private(const char *path, const char *data, mode_t mode);
/* Write and fsync an already-open descriptor (e.g. from mkstemp).  The
 * descriptor remains owned by the caller. */
int gs_write_fd_private(int fd, const char *data, mode_t mode);
/* Ordinary files: the mode is filtered by the process umask. */
int gs_write_file(const char *path, const char *data, mode_t mode);
/* Remove a regular file using a directory descriptor, so the name cannot be
 * swapped between inspection and unlink.  A missing file is success. */
int gs_unlink_regular_file(const char *path);
/* Flush a directory entry (call after rename/unlink for crash durability). */
int gs_fsync_dir(const char *path);

/* Single-quote a string for a POSIX shell, escaping embedded quotes. */
char *gs_shell_quote(const char *s);

/* ---------- HTTP form / URL encoding ---------- */
char *gs_url_encode(const char *s);      /* application/x-www-form-urlencoded */
char *gs_url_query_encode(const char *s); /* RFC3986 query component (spaces as %20) */

/* ---------- time ---------- */
/* Parse RFC3339 / RFC3339Nano timestamps. */
time_t gs_parse_rfc3339(const char *s, int *has_value);
/* Format as UTC RFC3339Nano. */
char *gs_format_rfc3339(time_t t, long nanos);
/* Format RFC3339Nano in the local zone, trimming trailing fractional zeros.
 * Used for the OAuth token's Expiry field. */
char *gs_format_token_time(time_t t, long nanos);

#endif /* GS_UTIL_H */

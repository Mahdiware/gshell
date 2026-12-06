/*
 * Native keep-alive support for GShell.
 *
 * The scheduler is deliberately single-threaded.  libssh2 sessions are not
 * safe for concurrent use from multiple threads, so keep-alive commands are
 * driven from the same non-blocking I/O loop that pumps the interactive
 * shell.  Each execution uses a new channel on the *existing* authenticated
 * session; no second SSH connection is ever opened.
 */
#ifndef GS_KEEP_ALIVE_H
#define GS_KEEP_ALIVE_H

#include "gshell.h"

#define GS_KA_DEFAULT_COMMAND "uptime"
#define GS_KA_DEFAULT_INTERVAL "10m"
#define GS_KA_MAX_COMMAND 4096

/* Upper bound for one keep-alive stage.  Establishment (channel open + exec)
 * and execution/drain each use this same limit, so no single stage can hold
 * the interactive event loop indefinitely. */
#define GS_KA_STAGE_TIMEOUT_MS 30000LL

/* Parse "10", "10s", "5m", "2h" into seconds.  Rejects empty/zero values,
 * malformed input, unsupported units and integer overflow. */
int keep_alive_parse_interval(const char *text, long long *out_seconds);

/* A remote command is passed verbatim to the remote shell.  Reject empty,
 * control-character and oversized values so a malformed config cannot
 * smuggle extra commands or terminal escapes into an exec request. */
int keep_alive_validate_command(const char *command);

/* Persisted settings (owned strings).  `interval_text` is kept so config
 * saves are byte-stable; `interval` is the parsed value in seconds.  A
 * malformed value is recorded in `error` and leaves `valid == 0`. */
typedef struct {
    int enabled;
    char *command;
    char *interval_text;
    long long interval;
    int valid;
    char *error;
} KeepAliveSettings;

void keep_alive_settings_init(KeepAliveSettings *s);
void keep_alive_settings_free(KeepAliveSettings *s);
/* Validate command + interval.  On failure sets s->error and gs_error(). */
int keep_alive_settings_validate(KeepAliveSettings *s);

/* Apply CLI precedence: a supplied CLI interval enables keep-alive for this
 * execution and overrides the configured interval, but never changes `base`. */
int keep_alive_resolve(const KeepAliveSettings *base, int cli_set,
                       long long cli_interval, KeepAliveSettings *out);

/* ---------- scheduler ---------- */
typedef struct KeepAlive KeepAlive;

/* Transport callbacks.  All must be non-blocking (the real adapter maps
 * LIBSSH2_ERROR_EAGAIN to -2).  `now_ms` must return a monotonic clock. */
typedef struct {
    void *ctx;
    void *(*channel_open)(void *ctx);
    int (*channel_exec)(void *ctx, void *ch, const char *command);
    /* >0 bytes read; 0 no data/EOF; -1 error/EOF; -2 would block */
    long (*channel_read)(void *ctx, void *ch, int stream, char *buf, size_t len);
    int (*channel_eof)(void *ctx, void *ch);
    int (*channel_exit_status)(void *ctx, void *ch);
    void (*channel_free)(void *ctx, void *ch);
    long long (*now_ms)(void *ctx);
    /* Optional verbose diagnostics (only called when verbose is set). */
    void (*log)(void *ctx, const char *msg);
} KeepAliveIO;

/* Returns NULL only for invalid arguments or allocation failure. */
KeepAlive *keep_alive_new(const char *command, long long interval_seconds,
                          const KeepAliveIO *io, int verbose);
void keep_alive_free(KeepAlive *ka);
/* Advance the scheduler; call once per existing I/O loop iteration. */
void keep_alive_poll(KeepAlive *ka);
/* Cancel any in-flight command and prevent further executions. */
void keep_alive_stop(KeepAlive *ka);

/* Introspection used by tests and verbose diagnostics. */
int keep_alive_running(const KeepAlive *ka);
long long keep_alive_interval(const KeepAlive *ka);
const char *keep_alive_command(const KeepAlive *ka);

#endif /* GS_KEEP_ALIVE_H */

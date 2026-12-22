#ifndef GS_SESSION_PERSISTENT_H
#define GS_SESSION_PERSISTENT_H

#include "ssh_client.h"

/* Returned by a session callback when the SSH transport was lost unexpectedly.
 * The recovery loop then closes the old client and establishes a new one. */
#define GS_PERSISTENT_RECONNECT (-10)

typedef struct {
    /* Establish a fresh SSH connection.  Called sequentially, never twice at
     * the same time; the client is closed by the loop after `run` returns. */
    int (*connect)(void *ctx, SSHClient *out);
    /* Use the live connection.  Return 0 on normal completion, a positive
     * remote exit status, GS_PERSISTENT_RECONNECT on unexpected disconnect,
     * or -1 on a permanent error. */
    int (*run)(void *ctx, SSHClient *c);
    void *ctx;
    FILE *status_out; /* diagnostics stream, stderr when NULL */
} PersistentCallbacks;

/* Error classification for the recovery loop. */
int persistent_error_permanent(const char *msg);
int persistent_disconnect_error(const char *msg);

/* True while Ctrl+C / SIGTERM / SIGHUP interrupted a persistent session. */
int persistent_is_interrupted(void);

/* Print an informational line from the recovery loop. */
void persistent_status(FILE *out, const char *fmt, ...);

/* Run connect+run with exponential-backoff recovery until the session ends
 * normally, Ctrl+C stops it (GS_ERR_CANCELLED), or a permanent error occurs. */
int persistent_session_run(const PersistentCallbacks *cb);

#endif /* GS_SESSION_PERSISTENT_H */

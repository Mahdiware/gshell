#ifndef GS_SSH_CLIENT_H
#define GS_SSH_CLIENT_H

#include "../cloud/cloud.h"
#include "keep_alive.h"
#include <libssh2.h>
#include <libssh2_sftp.h>

typedef struct PortForwardManager PortForwardManager;

typedef struct {
    LIBSSH2_SESSION *session;
    libssh2_socket_t sock;
} SSHClient;

/* True for libssh2 errors that invalidate the whole SSH transport, not just
 * one channel.  Used by both the interactive loop and local forwarding. */
int ssh_fatal_error(int err);

int ssh_dial(const ConnectionInfo *info, SSHClient *out);
void ssh_close(SSHClient *c);
LIBSSH2_CHANNEL *ssh_new_channel(SSHClient *c);
/* Release a channel on the existing session, retrying EAGAIN with short
 * bounded waits.  Used by keep-alive and by local forwarding. */
void ssh_channel_release(SSHClient *c, LIBSSH2_CHANNEL *ch);
/* Like ssh_channel_release(), but bounded to a few hundred milliseconds for
 * cleanup after the SSH transport has failed. */
void ssh_channel_release_dead(SSHClient *c, LIBSSH2_CHANNEL *ch);

/* Execute a command and capture stdout (stderr discarded unless it fails). */
int ssh_capture(SSHClient *c, const char *command, char **stdout_text);

int ssh_run_command(SSHClient *c, const char *command, const char *project);
/* Interactive session with optional native keep-alive.  The scheduler uses
 * the same connection and is driven from the existing I/O loop; no threads
 * and no second SSH connection are involved. */
int ssh_interactive_ex(SSHClient *c, const char *project,
                       const KeepAliveSettings *keep_alive, int verbose);
/* Like ssh_interactive_ex(), but executes `command` in the PTY instead of
 * requesting the default login shell.  Used for persistent remote sessions. */
int ssh_interactive_command(SSHClient *c, const char *command,
                            const KeepAliveSettings *keep_alive, int verbose);
/* Interactive session that owns an already-configured set of local forwards.
 * The manager is borrowed until the session ends; forwarding is driven from
 * the same I/O loop and torn down before ssh_close(). */
int ssh_forward_interactive(SSHClient *c, const char *project,
                            const KeepAliveSettings *keep_alive, int verbose,
                            PortForwardManager *pf);

#endif /* GS_SSH_CLIENT_H */

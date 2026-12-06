#ifndef GS_SSH_CLIENT_H
#define GS_SSH_CLIENT_H

#include "../cloud/cloud.h"
#include "keep_alive.h"
#include <libssh2.h>
#include <libssh2_sftp.h>

typedef struct {
    LIBSSH2_SESSION *session;
    libssh2_socket_t sock;
} SSHClient;

int ssh_dial(const ConnectionInfo *info, SSHClient *out);
void ssh_close(SSHClient *c);
LIBSSH2_CHANNEL *ssh_new_channel(SSHClient *c);

/* Execute a command and capture stdout (stderr discarded unless it fails). */
int ssh_capture(SSHClient *c, const char *command, char **stdout_text);

int ssh_run_command(SSHClient *c, const char *command, const char *project);
/* Interactive session with optional native keep-alive.  The scheduler uses
 * the same connection and is driven from the existing I/O loop; no threads
 * and no second SSH connection are involved. */
int ssh_interactive_ex(SSHClient *c, const char *project,
                       const KeepAliveSettings *keep_alive, int verbose);
int ssh_interactive(SSHClient *c, const char *project);

#endif /* GS_SSH_CLIENT_H */

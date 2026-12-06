/*
 * SSH local port forwarding for GShell.
 *
 * Forwarding uses direct-tcpip channels on the *existing* authenticated
 * libssh2 session.  There are no threads and no second SSH connection: the
 * listeners and channels are advanced from the same non-blocking I/O loop
 * that pumps the interactive shell (and the keep-alive scheduler).
 */
#ifndef GS_PORT_FORWARD_H
#define GS_PORT_FORWARD_H

#include "ssh_client.h"

#include <poll.h>
#include <stddef.h>

#define GS_PF_MAX_LISTENERS 16
#define GS_PF_MAX_CONNECTIONS 64

typedef struct PortForwardManager PortForwardManager;

/* Parse "<local>" or "<local>:<remote>".  Both ports must be in 1..65535.
 * On success writes the ports and returns 0; otherwise sets gs_error(). */
int port_forward_parse_spec(const char *spec, int *local_port, int *remote_port);

/* The manager borrows the SSH client; it must be freed before ssh_close(). */
PortForwardManager *port_forward_manager_new(SSHClient *c);
void port_forward_manager_free(PortForwardManager *pf);

/* Start one listener bound to 127.0.0.1 only.  Returns 0 on success; a bad
 * port, a duplicate local port or a bind/listen failure sets gs_error(). */
int port_forward_add(PortForwardManager *pf, int local_port, int remote_port);

/* Number of active listeners (used for diagnostics and tests). */
size_t port_forward_count(const PortForwardManager *pf);

/* Called from the interactive I/O loop.  fill_pollfds() registers the
 * listener and client sockets in `fds` (up to `cap`), returning how many
 * entries were used; handle() advances the state machines using the revents
 * of those entries.  Both are safe to call with no active forwards. */
size_t port_forward_fill_pollfds(PortForwardManager *pf, struct pollfd *fds, size_t cap);
/* True when a tunnel has bytes waiting for the SSH socket (so the caller can
 * add POLLOUT to the socket's poll events for that iteration). */
int port_forward_pending_out(const PortForwardManager *pf);
void port_forward_handle(PortForwardManager *pf, const struct pollfd *fds, size_t nfds,
                         int verbose);

/* Close every listener/channel after an SSH disconnection.  Idempotent. */
void port_forward_shutdown(PortForwardManager *pf);

#endif /* GS_PORT_FORWARD_H */

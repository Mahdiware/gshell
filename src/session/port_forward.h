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

/* One local listener: <local_port> on 127.0.0.1 mapped to <remote_port>. */
typedef struct {
    int local_port;
    int remote_port;
} PortForwardSpec;

/* Parse "<local>" or "<local>:<remote>".  Both ports must be in 1..65535.
 * On success writes the ports and returns 0; otherwise sets gs_error(). */
int port_forward_parse_spec(const char *spec, int *local_port, int *remote_port);

/* Parse a whole command line: comma- and/or whitespace-separated specs, with
 * harmless whitespace around commas.  Validates every entry and rejects empty
 * fields, duplicates and more than GS_PF_MAX_LISTENERS specs before returning.
 * On success writes up to `cap` specs and sets *count. */
int port_forward_parse_specs(const char *text, PortForwardSpec *specs, size_t cap,
                             size_t *count);

/* The manager borrows the SSH client; it must be freed before ssh_close(). */
PortForwardManager *port_forward_manager_new(SSHClient *c);
void port_forward_manager_free(PortForwardManager *pf);

/* Start one listener bound to 127.0.0.1 only.  Returns 0 on success; a bad
 * port, a duplicate local port or a bind/listen failure sets gs_error(). */
int port_forward_add(PortForwardManager *pf, int local_port, int remote_port);

/* Prepare, validate and commit a whole set of listeners atomically.  On any
 * failure no listener is left behind and existing forwards are untouched. */
int port_forward_add_many(PortForwardManager *pf, const PortForwardSpec *specs,
                          size_t count);

/* Number of active listeners (used for diagnostics and tests). */
size_t port_forward_count(const PortForwardManager *pf);

/* Shutdown state: dead means resources are gone, transport_lost means the SSH
 * connection failed and the manager tore down all channels/listeners. */
int port_forward_is_dead(const PortForwardManager *pf);
int port_forward_transport_lost(const PortForwardManager *pf);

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

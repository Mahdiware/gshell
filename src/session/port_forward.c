#include "port_forward.h"

#include "../utils/util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define GS_PF_BUF 16384
#define GS_PF_BACKLOG 16
#define GS_PF_ACCEPTS_PER_POLL 8
#define GS_PF_IO_ROUNDS 8
#define GS_PF_OPEN_TIMEOUT_MS 15000LL

typedef struct {
    int fd;                 /* accepted local socket (non-blocking) */
    LIBSSH2_CHANNEL *ch;    /* NULL until the direct-tcpip channel opens */
    int opening;
    long long open_start_ms;

    char out[GS_PF_BUF];    /* local socket -> SSH channel */
    size_t out_len, out_off;
    char in[GS_PF_BUF];     /* SSH channel -> local socket */
    size_t in_len, in_off;

    int local_eof;
    int channel_eof;
    int eof_sent;
    int poll_index;         /* index in the last fill_pollfds() array */
} ForwardConn;

typedef struct {
    int listen_fd;
    int local_port;
    int remote_port;
    ForwardConn **conns;
    size_t nconns, capconns;
    int poll_index;
} ForwardListener;

struct PortForwardManager {
    SSHClient *ssh;
    ForwardListener *listeners;
    size_t nlisteners, caplisteners;
    int dead;
};

static long long pf_now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static void pf_log(int verbose, const char *fmt, ...)
{
    if (!verbose) return;
    static long long start = -1;
    long long now = pf_now_ms();
    if (start < 0) start = now;
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "[%5lldms] forward: ", now - start);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

static int parse_port(const char **cursor, int *out, const char *whole)
{
    const char *p = *cursor;
    if (*p < '0' || *p > '9') {
        gs_error_set("invalid port in forwarding spec \"%s\": expected a number between 1 and 65535", whole);
        return -1;
    }
    long value = 0;
    while (*p >= '0' && *p <= '9') {
        value = value * 10 + (*p - '0');
        if (value > 65535) {
            gs_error_set("invalid port in forwarding spec \"%s\": must be between 1 and 65535", whole);
            return -1;
        }
        p++;
    }
    if (value < 1) {
        gs_error_set("invalid port in forwarding spec \"%s\": must be between 1 and 65535", whole);
        return -1;
    }
    *cursor = p;
    *out = (int)value;
    return 0;
}

int port_forward_parse_spec(const char *spec, int *local_port, int *remote_port)
{
    if (!local_port || !remote_port) return -1;
    if (!spec || !*spec) {
        gs_error_set("forwarding spec must not be empty; expected <local-port>[:<remote-port>]");
        return -1;
    }
    const char *p = spec;
    int local = 0, remote = 0;
    if (parse_port(&p, &local, spec) != 0) return -1;
    if (*p == ':') {
        p++;
        if (parse_port(&p, &remote, spec) != 0) return -1;
    } else {
        remote = local;
    }
    if (*p != '\0') {
        gs_error_set("malformed forwarding spec \"%s\": expected <local-port>[:<remote-port>]", spec);
        return -1;
    }
    *local_port = local;
    *remote_port = remote;
    return 0;
}

PortForwardManager *port_forward_manager_new(SSHClient *c)
{
    if (!c || !c->session) return NULL;
    PortForwardManager *pf = gs_malloc(sizeof(*pf));
    memset(pf, 0, sizeof(*pf));
    pf->ssh = c;
    return pf;
}

static void conn_close(PortForwardManager *pf, ForwardListener *l, size_t index)
{
    ForwardConn *c = l->conns[index];
    if (!c) return;
    if (c->ch) {
        ssh_channel_release(pf->ssh, c->ch);
        c->ch = NULL;
    }
    close(c->fd);
    free(c);
    memmove(&l->conns[index], &l->conns[index + 1],
            (l->nconns - index - 1) * sizeof(*l->conns));
    l->nconns--;
}

void port_forward_shutdown(PortForwardManager *pf)
{
    if (!pf || pf->dead) return;
    for (size_t i = 0; i < pf->nlisteners; i++) {
        ForwardListener *l = &pf->listeners[i];
        while (l->nconns) conn_close(pf, l, l->nconns - 1);
        free(l->conns);
        l->conns = NULL;
        if (l->listen_fd >= 0) {
            close(l->listen_fd);
            l->listen_fd = -1;
        }
    }
    pf->dead = 1;
}

void port_forward_manager_free(PortForwardManager *pf)
{
    if (!pf) return;
    port_forward_shutdown(pf);
    free(pf->listeners);
    free(pf);
}

size_t port_forward_count(const PortForwardManager *pf)
{
    return pf ? pf->nlisteners : 0;
}

int port_forward_add(PortForwardManager *pf, int local_port, int remote_port)
{
    if (!pf || pf->dead) {
        gs_error_set("SSH session is no longer available for port forwarding");
        return -1;
    }
    if (local_port < 1 || local_port > 65535 || remote_port < 1 || remote_port > 65535) {
        gs_error_set("invalid port: must be between 1 and 65535");
        return -1;
    }
    if (pf->nlisteners >= GS_PF_MAX_LISTENERS) {
        gs_error_set("too many port forwards (maximum %d)", GS_PF_MAX_LISTENERS);
        return -1;
    }
    for (size_t i = 0; i < pf->nlisteners; i++) {
        if (pf->listeners[i].local_port == local_port) {
            gs_error_set("local port %d is already forwarded", local_port);
            return -1;
        }
    }

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        gs_error_set("failed to create listener for port %d: %s", local_port, strerror(errno));
        return -1;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)local_port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        gs_error_set("failed to bind 127.0.0.1:%d: %s", local_port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, GS_PF_BACKLOG) != 0) {
        gs_error_set("failed to listen on 127.0.0.1:%d: %s", local_port, strerror(errno));
        close(fd);
        return -1;
    }

    if (pf->nlisteners == pf->caplisteners) {
        size_t cap = pf->caplisteners ? pf->caplisteners * 2 : 4;
        pf->listeners = gs_realloc(pf->listeners, cap * sizeof(*pf->listeners));
        pf->caplisteners = cap;
    }
    ForwardListener *l = &pf->listeners[pf->nlisteners++];
    memset(l, 0, sizeof(*l));
    l->listen_fd = fd;
    l->local_port = local_port;
    l->remote_port = remote_port;
    l->poll_index = -1;
    return 0;
}

size_t port_forward_fill_pollfds(PortForwardManager *pf, struct pollfd *fds, size_t cap)
{
    if (!pf || pf->dead || !fds) return 0;
    size_t n = 0;
    for (size_t i = 0; i < pf->nlisteners && n < cap; i++) {
        ForwardListener *l = &pf->listeners[i];
        l->poll_index = (int)n;
        fds[n].fd = l->listen_fd;
        fds[n].events = POLLIN;
        fds[n].revents = 0;
        n++;
    }
    for (size_t i = 0; i < pf->nlisteners && n < cap; i++) {
        ForwardListener *l = &pf->listeners[i];
        for (size_t j = 0; j < l->nconns && n < cap; j++) {
            ForwardConn *c = l->conns[j];
            c->poll_index = (int)n;
            fds[n].fd = c->fd;
            fds[n].events = 0;
            if (!c->local_eof && c->out_len - c->out_off < sizeof(c->out))
                fds[n].events |= POLLIN;
            if (c->in_off < c->in_len)
                fds[n].events |= POLLOUT;
            fds[n].revents = 0;
            n++;
        }
    }
    return n;
}

/* A socket-send/recv failure means the SSH transport is gone.  All forwards
 * belong to that session, so tear them all down instead of retrying forever. */
static int fatal_ssh_error(int err)
{
    return err == LIBSSH2_ERROR_SOCKET_SEND ||
           err == LIBSSH2_ERROR_SOCKET_DISCONNECT ||
           err == LIBSSH2_ERROR_SOCKET_RECV ||
           err == LIBSSH2_ERROR_SOCKET_TIMEOUT ||
           err == LIBSSH2_ERROR_BAD_SOCKET;
}

static void compact(char *buf, size_t *len, size_t *off)
{
    if (*off == 0 || *off == *len) {
        if (*off == *len) *off = *len = 0;
        return;
    }
    memmove(buf, buf + *off, *len - *off);
    *len -= *off;
    *off = 0;
}

/* Service the SSH socket only when libssh2 says it is blocked, and only
 * briefly: the interactive loop must never wait on forwarding alone. */
static void pf_wait_socket(PortForwardManager *pf, int timeout_ms)
{
    int dir = libssh2_session_block_directions(pf->ssh->session);
    short events = 0;
    if (dir & LIBSSH2_SESSION_BLOCK_INBOUND) events |= POLLIN;
    if (dir & LIBSSH2_SESSION_BLOCK_OUTBOUND) events |= POLLOUT;
    if (!events) events = POLLIN | POLLOUT;
    struct pollfd p = { (int)pf->ssh->sock, events, 0 };
    poll(&p, 1, timeout_ms);
}

int port_forward_pending_out(const PortForwardManager *pf)
{
    if (!pf || pf->dead) return 0;
    for (size_t i = 0; i < pf->nlisteners; i++)
        for (size_t j = 0; j < pf->listeners[i].nconns; j++)
            if (pf->listeners[i].conns[j]->out_off < pf->listeners[i].conns[j]->out_len)
                return 1;
    return 0;
}

static void accept_connections(PortForwardManager *pf, ForwardListener *l)
{
    if (l->poll_index < 0) return;
    for (int i = 0; i < GS_PF_ACCEPTS_PER_POLL; i++) {
        int fd = accept4(l->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR) { i--; continue; }
            return; /* EAGAIN or a listener error: nothing more to accept */
        }
        size_t total = 0;
        for (size_t x = 0; x < pf->nlisteners; x++) total += pf->listeners[x].nconns;
        if (total >= GS_PF_MAX_CONNECTIONS) { close(fd); return; }
        if (l->nconns == l->capconns) {
            size_t cap = l->capconns ? l->capconns * 2 : 8;
            l->conns = gs_realloc(l->conns, cap * sizeof(*l->conns));
            l->capconns = cap;
        }
        ForwardConn *c = gs_malloc(sizeof(*c));
        memset(c, 0, sizeof(*c));
        c->fd = fd;
        c->opening = 1;
        c->open_start_ms = pf_now_ms();
        c->poll_index = -1;
        l->conns[l->nconns++] = c;
    }
}

/* Read from the local socket into the pending local->channel buffer. */
static void read_local(ForwardConn *c, int readable)
{
    if (!readable || c->local_eof) return;
    compact(c->out, &c->out_len, &c->out_off);
    for (int round = 0; round < GS_PF_IO_ROUNDS; round++) {
        if (c->out_len == sizeof(c->out)) break;
        ssize_t n = read(c->fd, c->out + c->out_len, sizeof(c->out) - c->out_len);
        if (n > 0) { c->out_len += (size_t)n; continue; }
        if (n == 0) { c->local_eof = 1; return; }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return;
        c->local_eof = 1; /* local peer error: stop reading, drain what we have */
        return;
    }
}

static void write_channel(PortForwardManager *pf, ForwardConn *c, int *closed)
{
    while (c->out_off < c->out_len) {
        ssize_t n = libssh2_channel_write(c->ch, c->out + c->out_off,
                                          c->out_len - c->out_off);
        if (n > 0) { c->out_off += (size_t)n; continue; }
        if (n == LIBSSH2_ERROR_EAGAIN) { pf_wait_socket(pf, 5); return; }
        if (fatal_ssh_error(libssh2_session_last_errno(pf->ssh->session)))
            port_forward_shutdown(pf);
        *closed = 1;
        return;
    }
    c->out_off = c->out_len = 0;
    if (c->local_eof && !c->eof_sent) {
        int rc;
        int rounds = 0;
        do {
            rc = libssh2_channel_send_eof(c->ch);
            if (rc == LIBSSH2_ERROR_EAGAIN && ++rounds < 32) {
                struct pollfd p = { (int)pf->ssh->sock, POLLOUT, 0 };
                poll(&p, 1, 20);
            }
        } while (rc == LIBSSH2_ERROR_EAGAIN && rounds < 32);
        c->eof_sent = 1;
    }
}

/* Drain channel data into the pending channel->local buffer, then write it to
 * the local socket.  Both stages are bounded so one busy tunnel cannot starve
 * the interactive terminal. */
static void pump_channel(PortForwardManager *pf, ForwardConn *c, int *closed)
{
    for (int round = 0; round < GS_PF_IO_ROUNDS; round++) {
        size_t room = sizeof(c->in) - c->in_len;
        if (!room) break;
        /* Read directly into the pending buffer: libssh2 returns at most the
         * room we offer, so a full buffer can never lose channel data. */
        ssize_t n = libssh2_channel_read_ex(c->ch, 0, c->in + c->in_len, room);
        if (n > 0) { c->in_len += (size_t)n; continue; }
        if (n == LIBSSH2_ERROR_EAGAIN) break;
        if (n == 0 || libssh2_channel_eof(c->ch)) c->channel_eof = 1;
        if (n < 0) {
            if (fatal_ssh_error(libssh2_session_last_errno(pf->ssh->session)))
                port_forward_shutdown(pf);
            c->channel_eof = 1;
        }
        break;
    }
    while (c->in_off < c->in_len) {
        ssize_t n = write(c->fd, c->in + c->in_off, c->in_len - c->in_off);
        if (n > 0) { c->in_off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        *closed = 1; /* local peer went away */
        return;
    }
    compact(c->in, &c->in_len, &c->in_off);
}

static void open_channel(PortForwardManager *pf, ForwardListener *l, ForwardConn *c,
                         int *closed, int verbose)
{
    LIBSSH2_SESSION *s = pf->ssh->session;
    if (c->ch) return;
    LIBSSH2_CHANNEL *ch = libssh2_channel_direct_tcpip_ex(s, "127.0.0.1", l->remote_port,
                                                          "127.0.0.1", l->local_port);
    if (ch) {
        c->ch = ch;
        c->opening = 0;
        pf_log(verbose, "channel open for remote port %d succeeded", l->remote_port);
        return;
    }
    int err = libssh2_session_last_errno(s);
    if (err == LIBSSH2_ERROR_EAGAIN) {
        /* libssh2 queues the open request and needs the socket to be serviced
         * for the queued packet to be flushed. */
        pf_wait_socket(pf, 5);
        if (pf_now_ms() - c->open_start_ms > GS_PF_OPEN_TIMEOUT_MS) {
            pf_log(verbose, "channel open timed out for remote port %d", l->remote_port);
            *closed = 1;
        }
        return;
    }
    pf_log(verbose, "channel open failed for remote port %d: %d", l->remote_port, err);
    if (fatal_ssh_error(err)) port_forward_shutdown(pf);
    else *closed = 1; /* remote refused the forward; drop only this connection */
}

void port_forward_handle(PortForwardManager *pf, const struct pollfd *fds, size_t nfds,
                         int verbose)
{
    if (!pf) return;
    if (pf->dead) { pf_log(verbose, "handle: manager is shut down"); return; }
    if (fatal_ssh_error(libssh2_session_last_errno(pf->ssh->session))) {
        pf_log(verbose, "handle: fatal SSH error %d", libssh2_session_last_errno(pf->ssh->session));
        port_forward_shutdown(pf);
        return;
    }

    for (size_t i = 0; i < pf->nlisteners && !pf->dead; i++) {
        ForwardListener *l = &pf->listeners[i];
        int readable = l->poll_index >= 0 && (size_t)l->poll_index < nfds &&
                       (fds[l->poll_index].revents & (POLLIN | POLLHUP));
        if (readable) accept_connections(pf, l);

        for (size_t j = 0; j < l->nconns && !pf->dead;) {
            ForwardConn *c = l->conns[j];
            int revents = c->poll_index >= 0 && (size_t)c->poll_index < nfds
                          ? fds[c->poll_index].revents : 0;
            int closed = 0;
            if (revents & POLLHUP) c->local_eof = 1;
            if (c->opening) open_channel(pf, l, c, &closed, verbose);
            if (!closed && c->ch) {
                read_local(c, revents & (POLLIN | POLLHUP));
                write_channel(pf, c, &closed);
                if (!closed) pump_channel(pf, c, &closed);
                if (!closed && c->channel_eof && c->in_off == c->in_len &&
                    (!c->eof_sent || c->out_off == c->out_len))
                    closed = 1;
            }
            if (closed || pf->dead) {
                pf_log(verbose, "closing connection fd=%d on local port %d", c->fd, l->local_port);
                conn_close(pf, l, j);
                continue;
            }
            j++;
        }
    }
}

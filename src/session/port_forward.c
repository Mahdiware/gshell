#include "port_forward.h"

#include "../utils/util.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdarg.h>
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
#define GS_PF_SPEC_MAX 32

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
    int dead;               /* resources are gone; the manager is inert */
    int transport_lost;     /* SSH transport failed; tear down on a safe boundary */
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

static int pf_is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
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

/* Parse one command line (argv joined with spaces, or an in-session line).
 * Commas and whitespace both separate specifications; whitespace around a
 * comma is harmless.  Empty fields ("8080,", "8080,,6077", ",8080") are
 * rejected instead of being silently ignored. */
int port_forward_parse_specs(const char *text, PortForwardSpec *specs, size_t cap, size_t *count)
{
    if (!count) return -1;
    *count = 0;
    if (!specs || cap == 0) {
        gs_error_set("no port forwarding specifications can be stored");
        return -1;
    }
    if (!text) {
        gs_error_set("no forwarding specifications provided");
        return -1;
    }

    size_t i = 0, n = 0;
    for (;;) {
        while (pf_is_space(text[i])) i++;
        if (!text[i]) break;
        if (text[i] == ',') {
            gs_error_set("malformed forwarding specification: unexpected ',' in \"%s\"", text);
            return -1;
        }
        size_t start = i;
        while (text[i] && !pf_is_space(text[i]) && text[i] != ',') i++;
        size_t len = i - start;
        if (len == 0 || len >= GS_PF_SPEC_MAX) {
            gs_error_set("malformed forwarding specification in \"%s\"", text);
            return -1;
        }
        char token[GS_PF_SPEC_MAX];
        memcpy(token, text + start, len);
        token[len] = '\0';

        int local = 0, remote = 0;
        if (port_forward_parse_spec(token, &local, &remote) != 0) return -1;
        if (n == cap) {
            gs_error_set("too many port forwards (maximum %d)", GS_PF_MAX_LISTENERS);
            return -1;
        }
        for (size_t j = 0; j < n; j++) {
            if (specs[j].local_port == local) {
                gs_error_set("duplicate local port %d in forwarding specifications", local);
                return -1;
            }
        }
        specs[n].local_port = local;
        specs[n].remote_port = remote;
        n++;

        while (pf_is_space(text[i])) i++;
        if (text[i] == ',') {
            i++;
            while (pf_is_space(text[i])) i++;
            if (!text[i] || text[i] == ',') {
                gs_error_set("malformed forwarding specification: empty entry in \"%s\"", text);
                return -1;
            }
        }
    }
    if (n == 0) {
        gs_error_set("no forwarding specifications provided");
        return -1;
    }
    *count = n;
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

/* A transport failure is recorded, not acted on immediately: helpers can be
 * in the middle of servicing a ForwardConn.  The manager is torn down at the
 * safe boundary at the end of port_forward_handle(). */
static void pf_mark_transport_lost(PortForwardManager *pf)
{
    if (pf) pf->transport_lost = 1;
}

/* A socket-send/recv failure means the SSH transport is gone. */
static int fatal_ssh_error(int err)
{
    return err == LIBSSH2_ERROR_SOCKET_NONE ||
           err == LIBSSH2_ERROR_SOCKET_SEND ||
           err == LIBSSH2_ERROR_SOCKET_DISCONNECT ||
           err == LIBSSH2_ERROR_SOCKET_RECV ||
           err == LIBSSH2_ERROR_SOCKET_TIMEOUT ||
           err == LIBSSH2_ERROR_TIMEOUT ||
           err == LIBSSH2_ERROR_BAD_SOCKET;
}

static int pf_session_fatal(PortForwardManager *pf)
{
    if (!pf || !pf->ssh || !pf->ssh->session || pf->dead || pf->transport_lost) return 0;
    return fatal_ssh_error(libssh2_session_last_errno(pf->ssh->session));
}

static void conn_close(PortForwardManager *pf, ForwardListener *l, size_t index)
{
    if (!l || !l->conns || index >= l->nconns) return;
    ForwardConn *c = l->conns[index];
    if (!c) return;
    if (c->ch) {
        /* Every channel belongs to the borrowed session.  Release it while
         * libssh2_session_free() has not been called; on a dead transport use
         * the short bounded release so cleanup cannot spin forever. */
        if (pf->ssh) {
            if (pf->transport_lost) ssh_channel_release_dead(pf->ssh, c->ch);
            else ssh_channel_release(pf->ssh, c->ch);
        }
        c->ch = NULL;
    }
    if (c->fd >= 0) close(c->fd);
    free(c);
    memmove(&l->conns[index], &l->conns[index + 1],
            (l->nconns - index - 1) * sizeof(*l->conns));
    l->nconns--;
}

void port_forward_shutdown(PortForwardManager *pf)
{
    if (!pf || pf->dead) return;
    pf->dead = 1; /* set first: makes re-entry through any path a no-op */
    for (size_t i = 0; i < pf->nlisteners; i++) {
        ForwardListener *l = &pf->listeners[i];
        while (l->nconns) conn_close(pf, l, l->nconns - 1);
        free(l->conns);
        l->conns = NULL;
        l->capconns = 0;
        if (l->listen_fd >= 0) {
            close(l->listen_fd);
            l->listen_fd = -1;
        }
        l->poll_index = -1;
    }
}

void port_forward_manager_free(PortForwardManager *pf)
{
    if (!pf) return;
    port_forward_shutdown(pf);
    free(pf->listeners);
    free(pf);
}

int port_forward_is_dead(const PortForwardManager *pf)
{
    return pf ? pf->dead : 1;
}

int port_forward_transport_lost(const PortForwardManager *pf)
{
    return pf ? pf->transport_lost : 0;
}

size_t port_forward_count(const PortForwardManager *pf)
{
    return pf ? pf->nlisteners : 0;
}

static int make_listener(int local_port, int remote_port, int *out_fd)
{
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
    (void)remote_port;
    *out_fd = fd;
    return 0;
}

int port_forward_add(PortForwardManager *pf, int local_port, int remote_port)
{
    PortForwardSpec spec;
    spec.local_port = local_port;
    spec.remote_port = remote_port;
    return port_forward_add_many(pf, &spec, 1);
}

/* Prepare and validate everything before changing the manager: a failure
 * leaves every already-active tunnel untouched and opens no new listener. */
int port_forward_add_many(PortForwardManager *pf, const PortForwardSpec *specs, size_t count)
{
    if (!pf || pf->dead || !pf->ssh || !pf->ssh->session) {
        gs_error_set("SSH session is no longer available for port forwarding");
        return -1;
    }
    if (!specs || count == 0) {
        gs_error_set("no forwarding specifications provided");
        return -1;
    }
    if (count > GS_PF_MAX_LISTENERS - pf->nlisteners) {
        gs_error_set("too many port forwards (maximum %d)", GS_PF_MAX_LISTENERS);
        return -1;
    }
    for (size_t i = 0; i < count; i++) {
        int lp = specs[i].local_port, rp = specs[i].remote_port;
        if (lp < 1 || lp > 65535 || rp < 1 || rp > 65535) {
            gs_error_set("invalid port: must be between 1 and 65535");
            return -1;
        }
        for (size_t j = 0; j < i; j++) {
            if (specs[j].local_port == lp) {
                gs_error_set("local port %d is already forwarded", lp);
                return -1;
            }
        }
        for (size_t j = 0; j < pf->nlisteners; j++) {
            if (pf->listeners[j].local_port == lp) {
                gs_error_set("local port %d is already forwarded", lp);
                return -1;
            }
        }
    }

    size_t need = pf->nlisteners + count;
    if (need > pf->caplisteners) {
        size_t cap = pf->caplisteners ? pf->caplisteners : 4;
        while (cap < need) cap *= 2;
        pf->listeners = gs_realloc(pf->listeners, cap * sizeof(*pf->listeners));
        pf->caplisteners = cap;
    }

    ForwardListener *prepared = gs_malloc(count * sizeof(*prepared));
    memset(prepared, 0, count * sizeof(*prepared));
    for (size_t i = 0; i < count; i++) {
        prepared[i].poll_index = -1;
        if (make_listener(specs[i].local_port, specs[i].remote_port, &prepared[i].listen_fd) != 0) {
            for (size_t j = 0; j < i; j++) close(prepared[j].listen_fd);
            free(prepared);
            return -1;
        }
        prepared[i].local_port = specs[i].local_port;
        prepared[i].remote_port = specs[i].remote_port;
    }
    memcpy(pf->listeners + pf->nlisteners, prepared, count * sizeof(*prepared));
    pf->nlisteners = need;
    free(prepared);
    return 0;
}

size_t port_forward_fill_pollfds(PortForwardManager *pf, struct pollfd *fds, size_t cap)
{
    if (!pf || pf->dead || !fds) return 0;
    /* Stale indices from an earlier, larger poll set must never be used. */
    for (size_t i = 0; i < pf->nlisteners; i++) {
        pf->listeners[i].poll_index = -1;
        for (size_t j = 0; j < pf->listeners[i].nconns; j++)
            pf->listeners[i].conns[j]->poll_index = -1;
    }
    size_t n = 0;
    for (size_t i = 0; i < pf->nlisteners && n < cap; i++) {
        ForwardListener *l = &pf->listeners[i];
        if (l->listen_fd < 0) continue;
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
            if (c->fd < 0) continue;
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
    if (!pf || pf->dead || pf->transport_lost || !pf->ssh || !pf->ssh->session) return;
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
    if (!pf || pf->dead || pf->transport_lost) return 0;
    for (size_t i = 0; i < pf->nlisteners; i++)
        for (size_t j = 0; j < pf->listeners[i].nconns; j++) {
            ForwardConn *c = pf->listeners[i].conns[j];
            if (c->out_off < c->out_len) return 1;
        }
    return 0;
}

/* Stop accepting new local connections as soon as the SSH transport fails. */
static void accept_connections(PortForwardManager *pf, ForwardListener *l)
{
    if (pf->dead || pf->transport_lost || l->poll_index < 0 || l->listen_fd < 0) return;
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
        if (n == 0) return; /* no progress; try again on the next poll */
        if (pf_session_fatal(pf) || fatal_ssh_error((int)n)) pf_mark_transport_lost(pf);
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
                pf_wait_socket(pf, 20);
            }
        } while (rc == LIBSSH2_ERROR_EAGAIN && rounds < 32);
        c->eof_sent = 1;
        if (rc < 0 && rc != LIBSSH2_ERROR_EAGAIN && fatal_ssh_error(rc))
            pf_mark_transport_lost(pf);
    }
}

/* Drain channel data into the pending channel->local buffer, then write it to
 * the local socket.  Both stages are bounded so one busy tunnel cannot starve
 * the interactive terminal. */
static void pump_channel(PortForwardManager *pf, ForwardConn *c, int *closed)
{
    if (pf->transport_lost) { *closed = 1; return; }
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
            if (pf_session_fatal(pf) || fatal_ssh_error((int)n)) pf_mark_transport_lost(pf);
            c->channel_eof = 1;
        }
        break;
    }
    while (c->in_off < c->in_len) {
        /* MSG_NOSIGNAL keeps a browser closing its tab from killing GShell. */
        ssize_t n = send(c->fd, c->in + c->in_off, c->in_len - c->in_off, MSG_NOSIGNAL);
        if (n > 0) { c->in_off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (n == 0) break;
        *closed = 1; /* local peer went away */
        return;
    }
    compact(c->in, &c->in_len, &c->in_off);
}

static void open_channel(PortForwardManager *pf, ForwardListener *l, ForwardConn *c,
                         int *closed, int verbose)
{
    if (c->ch) return;
    if (pf->transport_lost || !pf->ssh || !pf->ssh->session) { *closed = 1; return; }
    LIBSSH2_SESSION *s = pf->ssh->session;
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
    if (fatal_ssh_error(err)) pf_mark_transport_lost(pf);
    else *closed = 1; /* remote refused the forward; drop only this connection */
}

/* Detect a dead transport even when no tunnel currently has traffic: an idle
 * listener would otherwise keep running after the SSH socket has vanished. */
static int ssh_socket_dead(PortForwardManager *pf)
{
    if (!pf->ssh) return 1;
    libssh2_socket_t sock = pf->ssh->sock;
    if (sock < 0) return 1;
    struct pollfd p = { (int)sock, 0, 0 };
    poll(&p, 1, 0);
    return (p.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0;
}

void port_forward_handle(PortForwardManager *pf, const struct pollfd *fds, size_t nfds,
                         int verbose)
{
    if (!pf || pf->dead) return;
    /* A previous call may have recorded a transport failure after all of its
     * connections were serviced; tear down before touching any channel. */
    if (pf->transport_lost || pf_session_fatal(pf) || ssh_socket_dead(pf)) {
        pf_log(verbose, "handle: SSH transport lost, shutting down forwards");
        pf_mark_transport_lost(pf);
        port_forward_shutdown(pf);
        return;
    }

    for (size_t i = 0; i < pf->nlisteners && !pf->dead && !pf->transport_lost; i++) {
        ForwardListener *l = &pf->listeners[i];
        int readable = l->poll_index >= 0 && (size_t)l->poll_index < nfds &&
                       (fds[l->poll_index].revents & (POLLIN | POLLHUP));
        if (readable) accept_connections(pf, l);

        for (size_t j = 0; j < l->nconns && !pf->dead && !pf->transport_lost;) {
            ForwardConn *c = l->conns[j];
            int revents = c->poll_index >= 0 && (size_t)c->poll_index < nfds
                          ? fds[c->poll_index].revents : 0;
            int closed = 0;
            if (revents & POLLHUP) c->local_eof = 1;
            if (c->opening) open_channel(pf, l, c, &closed, verbose);
            /* None of these helpers frees `c`: a transport failure is only
             * recorded and acted upon at the end of this function. */
            if (!closed && !pf->transport_lost && c->ch) {
                read_local(c, revents & (POLLIN | POLLHUP));
                write_channel(pf, c, &closed);
                if (!closed && !pf->transport_lost) pump_channel(pf, c, &closed);
                if (!closed && c->channel_eof && c->in_off == c->in_len &&
                    (!c->eof_sent || c->out_off == c->out_len))
                    closed = 1;
            }
            if (closed || pf->transport_lost) {
                pf_log(verbose, "closing connection fd=%d on local port %d", c->fd, l->local_port);
                conn_close(pf, l, j);
                continue;
            }
            j++;
        }
    }
    /* Safe boundary: no ForwardConn pointer is live at this point. */
    if (pf->transport_lost) port_forward_shutdown(pf);
}

#include "ssh_client.h"
#include "port_forward.h"

#include "../terminal/tty.h"
#include "../utils/util.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t got_winch = 0;
static void on_winch(int sig) { (void)sig; got_winch = 1; }
static volatile sig_atomic_t got_signal = 0;
static void on_signal(int sig) { got_signal = (sig_atomic_t)sig; }

static const char *ssh_last_error(LIBSSH2_SESSION *session, const char *fallback)
{
    char *msg = NULL;
    if (session && libssh2_session_last_error(session, &msg, NULL, 0) && msg && *msg) return msg;
    return fallback;
}

/* libssh2 errors that mean the SSH transport itself is gone (not a channel
 * level refusal).  All channels and forwards on the session are then invalid. */
static int ssh_fatal_error(int err)
{
    return err == LIBSSH2_ERROR_SOCKET_NONE ||
           err == LIBSSH2_ERROR_SOCKET_SEND ||
           err == LIBSSH2_ERROR_SOCKET_DISCONNECT ||
           err == LIBSSH2_ERROR_SOCKET_RECV ||
           err == LIBSSH2_ERROR_SOCKET_TIMEOUT ||
           err == LIBSSH2_ERROR_TIMEOUT ||
           err == LIBSSH2_ERROR_BAD_SOCKET;
}

static int session_transport_failed(LIBSSH2_SESSION *s)
{
    return s && ssh_fatal_error(libssh2_session_last_errno(s));
}

static int wait_socket_fd(int fd, short events)
{
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = events;
    pfd.revents = 0;

    int rc = poll(&pfd, 1, 100);

    if (rc < 0) {
        if (errno == EINTR)
            return 0;

        return -1;
    }

    if (rc == 0)
        return 0;

    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
        int sock_error = 0;
        socklen_t len = sizeof(sock_error);

        if (getsockopt(fd, SOL_SOCKET, SO_ERROR,
                       &sock_error, &len) == 0 && sock_error != 0) {
            errno = sock_error;
        } else if (pfd.revents & POLLNVAL) {
            errno = EBADF;
        } else {
            errno = ECONNRESET;
        }

        return -1;
    }

    return 1;
}

static int wait_socket(SSHClient *c)
{
    if (!c || !c->session || c->sock < 0) {
        errno = EBADF;
        return -1;
    }

    int dir = libssh2_session_block_directions(c->session);
    short events = 0;

    if (dir & LIBSSH2_SESSION_BLOCK_INBOUND)
        events |= POLLIN;

    if (dir & LIBSSH2_SESSION_BLOCK_OUTBOUND)
        events |= POLLOUT;

    /*
     * Avoid waiting for POLLOUT when libssh2 has not specified
     * a direction: an already-writable socket could cause busy spinning.
     */
    return wait_socket_fd((int)c->sock, events);
}

/* A monotonic clock and a single deadline shared by the non-blocking channel
 * open + exec stages.  Every wait is still a short socket poll, so the pump
 * loop keeps serving terminal input; the deadline only stops an endless
 * EAGAIN retry sequence.  The attempt cap is only a fallback for the unlikely
 * case clock_gettime(CLOCK_MONOTONIC) fails; it must be generous enough not to
 * preempt the normal 30 s / 100 ms budget (about 300 waits). */
#define SSH_ESTABLISH_MAX_ATTEMPTS 100000

typedef struct {
    long long start_ms;
    unsigned attempts;
} EstablishBudget;

static long long ssh_now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static void budget_start(EstablishBudget *b)
{
    b->start_ms = ssh_now_ms();
    b->attempts = 0;
}

static int budget_expired(EstablishBudget *b)
{
    if (++b->attempts > SSH_ESTABLISH_MAX_ATTEMPTS) return 1;
    long long now = ssh_now_ms();
    /* Treat a backwards or unavailable clock as "no time elapsed" and let
     * the attempt cap provide the bound instead. */
    if (now <= b->start_ms) return 0;
    return now - b->start_ms >= GS_KA_STAGE_TIMEOUT_MS;
}

/* libssh2_channel_free() may itself return EAGAIN in non-blocking mode, in
 * which case the channel is still allocated.  Retry it with the same short
 * waits under a bounded deadline.  This only closes the channel; the
 * authenticated SSH session and socket stay intact. */
void ssh_channel_release(SSHClient *c, LIBSSH2_CHANNEL *ch)
{
    if (!c || !ch || !c->session) return;
    EstablishBudget b;
    budget_start(&b);
    for (;;) {
        int rc = libssh2_channel_free(ch);
        if (rc == 0 || rc != LIBSSH2_ERROR_EAGAIN) return;
        if (session_transport_failed(c->session)) return; /* transport is gone */
        if (budget_expired(&b)) return;   /* best effort; never spin forever */
        wait_socket(c);
    }
}

/* Cleanup after network loss must not spin for the normal 30 s stage budget:
 * a dead socket can report POLLOUT while libssh2 keeps returning EAGAIN. */
void ssh_channel_release_dead(SSHClient *c, LIBSSH2_CHANNEL *ch)
{
    if (!c || !ch || !c->session) return;
    long long start = ssh_now_ms();
    for (int i = 0; i < 32; i++) {
        int rc = libssh2_channel_free(ch);
        if (rc == 0 || rc != LIBSSH2_ERROR_EAGAIN) return;
        if (ssh_now_ms() - start > 200) return;
        wait_socket(c);
    }
}

static int connect_timeout(const char *host, int port, int timeout_ms)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);
    int rc = getaddrinfo(host, portstr, &hints, &res);
    if (rc != 0) {
        gs_error_set("failed to resolve %s: %s", host, gai_strerror(rc));
        return -1;
    }
    int sock = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) { sock = fd; break; }
        if (errno != EINPROGRESS && errno != EAGAIN) { close(fd); continue; }
        struct pollfd pfd = { fd, POLLOUT, 0 };
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr > 0) {
            int soerr = 0;
            socklen_t len = sizeof(soerr);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &len) == 0 && soerr == 0) {
                sock = fd;
                flags = fcntl(fd, F_GETFL, 0);
                fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
                break;
            }
        }
        close(fd);
    }
    freeaddrinfo(res);
    if (sock < 0) {
        gs_error_set("failed to connect to %s:%d", host, port);
        return -1;
    }
    return sock;
}

int ssh_dial(const ConnectionInfo *info, SSHClient *out)
{
    static int initialized = 0;
    if (!initialized) {
        int rc = libssh2_init(0);
        if (rc != 0) { gs_error_set("failed to initialize SSH library (%d)", rc); return -1; }
        initialized = 1;
    }
    int sock = connect_timeout(info->host, info->port, 30000);
    if (sock < 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("failed to connect to cloud shell at %s:%d: %s", info->host, info->port, msg);
        free(msg);
        return -1;
    }
    LIBSSH2_SESSION *session = libssh2_session_init();
    if (!session) { close(sock); gs_error_set("failed to create SSH session"); return -1; }
    libssh2_session_set_timeout(session, 30000);
    int rc;
    do {
        rc = libssh2_session_handshake(session, sock);
        if (rc == LIBSSH2_ERROR_EAGAIN) wait_socket_fd(sock, POLLIN | POLLOUT);
    } while (rc == LIBSSH2_ERROR_EAGAIN);
    if (rc != 0) {
        gs_error_set("failed to connect to cloud shell at %s:%d: %s", info->host, info->port,
                     ssh_last_error(session, "SSH handshake failed"));
        libssh2_session_free(session);
        close(sock);
        return -1;
    }
    /* InsecureIgnoreHostKey: Cloud Shell host keys rotate, so no verification. */
    do {
        rc = libssh2_userauth_publickey_fromfile(session, info->username, NULL, info->key_path, NULL);
        if (rc == LIBSSH2_ERROR_EAGAIN) wait_socket_fd(sock, POLLIN | POLLOUT);
    } while (rc == LIBSSH2_ERROR_EAGAIN);
    if (rc != 0) {
        gs_error_set("failed to connect to cloud shell at %s:%d: %s", info->host, info->port,
                     ssh_last_error(session, "public key authentication failed"));
        libssh2_session_disconnect(session, "authentication failed");
        libssh2_session_free(session);
        close(sock);
        return -1;
    }
    libssh2_session_set_blocking(session, 0);
    out->session = session;
    out->sock = (libssh2_socket_t)sock;
    return 0;
}

void ssh_close(SSHClient *c)
{
    if (!c) return;
    LIBSSH2_SESSION *session = c->session;
    libssh2_socket_t sock = c->sock;
    /* Invalidate the handle first: no cleanup path can re-enter with a
     * half-freed session, and the socket is closed exactly once. */
    c->session = NULL;
    c->sock = (libssh2_socket_t)-1;
    if (session) {
        libssh2_session_disconnect(session, "Client disconnect");
        libssh2_session_free(session);
    }
    if (sock >= 0) close((int)sock);
}

static LIBSSH2_CHANNEL *new_channel_budget(SSHClient *c, EstablishBudget *b)
{
    for (;;) {
        LIBSSH2_CHANNEL *ch = libssh2_channel_open_session(c->session);
        if (ch) return ch;
        if (libssh2_session_last_errno(c->session) != LIBSSH2_ERROR_EAGAIN) return NULL;
        if (budget_expired(b)) {
            gs_error_set("timed out opening SSH channel after %llds",
                         GS_KA_STAGE_TIMEOUT_MS / 1000);
            return NULL;
        }
        wait_socket(c);
    }
}

LIBSSH2_CHANNEL *ssh_new_channel(SSHClient *c)
{
    EstablishBudget b;
    budget_start(&b);
    return new_channel_budget(c, &b);
}

static int request_exec_budget(SSHClient *c, LIBSSH2_CHANNEL *ch,
                               const char *command, EstablishBudget *b)
{
    for (;;) {
        int rc = libssh2_channel_exec(ch, command);
        if (rc == 0) return 0;
        if (rc != LIBSSH2_ERROR_EAGAIN) return rc;
        if (budget_expired(b)) {
            gs_error_set("timed out executing remote command after %llds",
                         GS_KA_STAGE_TIMEOUT_MS / 1000);
            return LIBSSH2_ERROR_TIMEOUT;
        }
        wait_socket(c);
    }
}

static int request_exec(SSHClient *c, LIBSSH2_CHANNEL *ch, const char *command)
{
    EstablishBudget b;
    budget_start(&b);
    return request_exec_budget(c, ch, command, &b);
}

static int request_shell(SSHClient *c, LIBSSH2_CHANNEL *ch)
{
    EstablishBudget b;
    budget_start(&b);
    for (;;) {
        int rc = libssh2_channel_shell(ch);
        if (rc != LIBSSH2_ERROR_EAGAIN) return rc;
        if (session_transport_failed(c->session) || budget_expired(&b))
            return LIBSSH2_ERROR_SOCKET_DISCONNECT;
        wait_socket(c);
    }
}

/* Build the SSH terminal mode blob: ECHO=1, ispeed/ospeed=14400. */
static void pty_modes(unsigned char *buf, size_t *len)
{
    size_t o = 0;
    buf[o++] = 5; /* ECHO */
    uint32_t v = 1;
    for (int i = 3; i >= 0; i--) buf[o++] = (char)((v >> (8 * i)) & 0xFF);
    buf[o++] = 128; /* TTY_OP_ISPEED */
    v = 14400;
    for (int i = 3; i >= 0; i--) buf[o++] = (char)((v >> (8 * i)) & 0xFF);
    buf[o++] = 129; /* TTY_OP_OSPEED */
    for (int i = 3; i >= 0; i--) buf[o++] = (char)((v >> (8 * i)) & 0xFF);
    buf[o++] = 0;
    *len = o;
}

static int request_pty(SSHClient *c, LIBSSH2_CHANNEL *ch, const char *term, int cols, int rows)
{
    unsigned char modes[64];
    size_t mlen = 0;
    pty_modes(modes, &mlen);
    EstablishBudget b;
    budget_start(&b);
    for (;;) {
        int rc = libssh2_channel_request_pty_ex(ch, term, (unsigned int)strlen(term), (const char *)modes,
                                                (unsigned int)mlen, cols, rows, 0, 0);
        if (rc != LIBSSH2_ERROR_EAGAIN) return rc;
        if (session_transport_failed(c->session) || budget_expired(&b))
            return LIBSSH2_ERROR_SOCKET_DISCONNECT;
        wait_socket(c);
    }
}

/* Local commands typed at the interactive prompt are recognised before they
 * reach the remote shell.  Only a line that starts with the exact prefix is
 * captured; control bytes and keystrokes while a full-screen application owns
 * the terminal are passed through unchanged so normal shell, editor and
 * Ctrl+C behaviour is preserved. */
#define GS_FORWARD_PREFIX "gshell forward "
#define GS_FORWARD_LINE_MAX 512

typedef struct {
    int state;              /* 0 = passthrough, 1 = prefix candidate, 2 = line */
    size_t prefix_len;
    char prefix[sizeof(GS_FORWARD_PREFIX)];
    char line[GS_FORWARD_LINE_MAX];
    size_t line_len;
    int line_start;
    int raw;
    int passthrough;        /* a full-screen remote app owns the terminal */
    char tail[24];          /* rolling tail of remote output for mode detection */
    size_t tail_len;
    PortForwardManager *pf;
} InputScan;

static int write_channel_bytes(SSHClient *c, LIBSSH2_CHANNEL *ch,
                               const char *data, size_t len)
{
    size_t off = 0;
    EstablishBudget b;
    budget_start(&b);
    while (off < len) {
        ssize_t w = libssh2_channel_write(ch, data + off, len - off);
        if (w > 0) { off += (size_t)w; continue; }
        if (w == LIBSSH2_ERROR_EAGAIN) {
            if (session_transport_failed(c->session) || budget_expired(&b)) {
                gs_error_set("SSH connection lost while waiting to write channel data");
                return -1;
            }
            wait_socket(c);
            continue;
        }
        gs_error_set("failed to write to SSH channel: %s",
                     ssh_last_error(c->session, "write failed"));
        return -1;
    }
    return 0;
}

/* Give a partially captured line back to the remote shell unchanged.  This
 * is used when the user types a terminal control character (Ctrl+C, Ctrl+D,
 * Backspace, Tab, Escape/arrow keys) or when a full-screen application takes
 * over the display: those bytes must keep their normal remote meaning. */
static int abort_forward_capture(InputScan *scan, SSHClient *c, LIBSSH2_CHANNEL *ch,
                                 char b)
{
    if (write_channel_bytes(c, ch, GS_FORWARD_PREFIX, sizeof(GS_FORWARD_PREFIX) - 1) != 0) return -1;
    if (scan->line_len && write_channel_bytes(c, ch, scan->line, scan->line_len) != 0) return -1;
    if (write_channel_bytes(c, ch, &b, 1) != 0) return -1;
    scan->state = 0;
    scan->prefix_len = 0;
    scan->line_len = 0;
    scan->line_start = (b == '\r' || b == '\n');
    return 0;
}

/* Control bytes are interpreted by the remote terminal/shell, never by the
 * forwarding scanner.  CR/LF are excluded: they terminate a captured line. */
static int is_forward_control(unsigned char b)
{
    return (b < 0x20 && b != '\r' && b != '\n') || b == 0x7f;
}

/* vim, nano, top and similar programs switch the remote terminal to the
 * alternate screen.  While that screen is active every keystroke belongs to
 * the application, so in-band command interception must stand down.  This
 * keeps normal editor/interactive-application input intact; leaving the
 * alternate screen re-enables forwarding commands at the next prompt. */
static void scan_output(InputScan *scan, SSHClient *c, LIBSSH2_CHANNEL *ch,
                        const char *data, size_t len)
{
    if (!scan->pf || !len) return;
    static const char *const on[]  = { "\033[?1049h", "\033[?47h", "\033[?1047h" };
    static const char *const off[] = { "\033[?1049l", "\033[?47l", "\033[?1047l" };

    /* A pattern can be wholly inside this read or split across the previous
     * tail and the beginning of this one; check both. */
    char boundary[sizeof(scan->tail) + 24];
    size_t bn = scan->tail_len;
    memcpy(boundary, scan->tail, bn);
    size_t head = len < 24 ? len : 24;
    memcpy(boundary + bn, data, head);
    bn += head;

    /* Keep a bounded sliding window across reads so a mode sequence split
     * between two channel reads is still recognised. */
    if (scan->tail_len + len <= sizeof(scan->tail)) {
        memcpy(scan->tail + scan->tail_len, data, len);
        scan->tail_len += len;
    } else if (len >= sizeof(scan->tail)) {
        memcpy(scan->tail, data + len - sizeof(scan->tail), sizeof(scan->tail));
        scan->tail_len = sizeof(scan->tail);
    } else {
        size_t drop = scan->tail_len + len - sizeof(scan->tail);
        memmove(scan->tail, scan->tail + drop, scan->tail_len - drop);
        scan->tail_len -= drop;
        memcpy(scan->tail + scan->tail_len, data, len);
        scan->tail_len += len;
    }

    int enter = 0, leave = 0;
    for (size_t i = 0; i < sizeof(on) / sizeof(on[0]); i++) {
        size_t n = strlen(on[i]);
        if ((bn >= n && memmem(boundary, bn, on[i], n)) ||
            (len >= n && memmem(data, len, on[i], n))) enter = 1;
        n = strlen(off[i]);
        if ((bn >= n && memmem(boundary, bn, off[i], n)) ||
            (len >= n && memmem(data, len, off[i], n))) leave = 1;
    }
    if (enter && !scan->passthrough) {
        scan->passthrough = 1;
        if (scan->state == 1) {
            (void)write_channel_bytes(c, ch, scan->prefix, scan->prefix_len);
        } else if (scan->state == 2) {
            if (write_channel_bytes(c, ch, GS_FORWARD_PREFIX,
                                    sizeof(GS_FORWARD_PREFIX) - 1) == 0 && scan->line_len)
                (void)write_channel_bytes(c, ch, scan->line, scan->line_len);
        }
        scan->state = 0;
        scan->prefix_len = 0;
        scan->line_len = 0;
        scan->tail_len = 0;
    } else if (leave && scan->passthrough) {
        scan->passthrough = 0;
        scan->line_start = 1;
        scan->tail_len = 0;
    }
}

static void print_local(InputScan *scan, const char *text)
{
    fputs(text, stdout);
    fputs(scan->raw ? "\r\n" : "\n", stdout);
    fflush(stdout);
}

static void run_forward_line(InputScan *scan, PortForwardManager *pf)
{
    char spec[GS_FORWARD_LINE_MAX];
    size_t n = scan->line_len;
    while (n > 0 && (scan->line[n - 1] == ' ' || scan->line[n - 1] == '\t')) n--;
    memcpy(spec, scan->line, n);
    spec[n] = '\0';

    char echo[GS_FORWARD_LINE_MAX + sizeof(GS_FORWARD_PREFIX)];
    snprintf(echo, sizeof(echo), "%s%s", GS_FORWARD_PREFIX, spec);
    print_local(scan, echo);

    /* The CLI and the in-session command share one parser and one atomic
     * listener setup; there is no second SSH connection. */
    PortForwardSpec forwards[GS_PF_MAX_LISTENERS];
    size_t count = 0;
    if (port_forward_parse_specs(spec, forwards, GS_PF_MAX_LISTENERS, &count) != 0 ||
        port_forward_add_many(pf, forwards, count) != 0) {
        char msg[GS_FORWARD_LINE_MAX + 64];
        snprintf(msg, sizeof(msg), "forward: %s", gs_error());
        print_local(scan, msg);
        return;
    }
    for (size_t i = 0; i < count; i++) {
        char msg[128];
        snprintf(msg, sizeof(msg), "Forwarding localhost:%d -> remote:%d",
                 forwards[i].local_port, forwards[i].remote_port);
        print_local(scan, msg);
    }
}

static int scan_input(InputScan *scan, SSHClient *c, LIBSSH2_CHANNEL *ch,
                      const char *data, size_t len)
{
    static const char *prefix = GS_FORWARD_PREFIX;
    if (scan->passthrough) return write_channel_bytes(c, ch, data, len);
    for (size_t i = 0; i < len; i++) {
        char b = data[i];
        if (scan->state == 2) {
            if (is_forward_control((unsigned char)b)) {
                if (abort_forward_capture(scan, c, ch, b) != 0) return -1;
                continue;
            }
            if (b == '\r' || b == '\n') {
                if (scan->line_len > 0) {
                    run_forward_line(scan, scan->pf);
                    scan->state = 0;
                    scan->prefix_len = 0;
                    scan->line_len = 0;
                    scan->line_start = 1;
                } else if (abort_forward_capture(scan, c, ch, b) != 0) {
                    /* Not a command we handle: give the whole line back to
                     * the remote shell instead of swallowing it. */
                    return -1;
                }
                continue;
            }
            if (scan->line_len + 1 < sizeof(scan->line)) scan->line[scan->line_len++] = b;
            /* A line longer than the capture buffer is not ours to handle:
             * hand it back to the remote shell byte-for-byte instead of
             * silently dropping its tail. */
            else if (abort_forward_capture(scan, c, ch, b) != 0) return -1;
            continue;
        }
        if (scan->state == 1) {
            if (b == prefix[scan->prefix_len]) {
                scan->prefix[scan->prefix_len++] = b;
                if (scan->prefix_len == sizeof(GS_FORWARD_PREFIX) - 1) {
                    scan->state = 2;
                    scan->line_len = 0;
                }
                continue;
            }
            if (write_channel_bytes(c, ch, prefix, scan->prefix_len) != 0) return -1;
            scan->state = 0;
            scan->prefix_len = 0;
            scan->line_start = (b == '\r' || b == '\n');
            if (write_channel_bytes(c, ch, &b, 1) != 0) return -1;
            continue;
        }
        if (scan->line_start && b == prefix[0]) {
            scan->state = 1;
            scan->prefix_len = 1;
            scan->prefix[0] = b;
            scan->line_start = 0;
            continue;
        }
        if (write_channel_bytes(c, ch, &b, 1) != 0) return -1;
        scan->line_start = (b == '\r' || b == '\n');
    }
    return 0;
}

/* Copy data between local stdin/stdout/stderr and the SSH channel.  When a
 * keep-alive scheduler is active it is advanced from this same loop, so the
 * non-thread-safe libssh2 session is only ever touched by one thread.
 * Local forwards use the same poll set and are advanced here as well. */
static int pump(LIBSSH2_CHANNEL *ch, SSHClient *c, int interactive, KeepAlive *ka,
                PortForwardManager *pf, int raw, int verbose, int allow_intercept)
{
    LIBSSH2_SESSION *s = c->session;
    int sock = (int)c->sock;
    int stdin_open = 1;
    unsigned char buf[32768];
    int eof_sent = 0;
    InputScan scan;
    memset(&scan, 0, sizeof(scan));
    scan.raw = raw;
    /* Plain sessions must keep the remote shell untouched: in-band command
     * interception is only enabled when the session was started by `gshell
     * forward` (i.e. the caller supplied an already-configured manager). */
    scan.pf = (interactive && allow_intercept) ? pf : NULL;

    while (!libssh2_channel_eof(ch)) {
        if (got_signal) {
            gs_error_set("interrupted by signal %d", (int)got_signal);
            keep_alive_stop(ka);
            return -1;
        }
        if (!s || session_transport_failed(s)) {
            /* A dead SSH transport invalidates the shell channel as well as
             * every forwarding channel; leave the loop before touching it. */
            gs_error_set("SSH shell connection lost");
            keep_alive_stop(ka);
            return -1;
        }
        struct pollfd fds[3 + GS_PF_MAX_LISTENERS + GS_PF_MAX_CONNECTIONS + 8];
        size_t cap = sizeof(fds) / sizeof(fds[0]);
        fds[0].fd = sock;
        fds[0].events = POLLIN;
        /* Only ask for writability when a tunnel actually has queued data;
         * otherwise POLLOUT is always ready and would spin the loop. */
        if (interactive && pf && port_forward_pending_out(pf)) fds[0].events |= POLLOUT;
        fds[0].revents = 0;
        fds[1].fd = STDIN_FILENO;
        fds[1].events = stdin_open ? POLLIN : 0;
        fds[1].revents = 0;
        size_t nfds = 2;
        size_t pfn = interactive && pf ? port_forward_fill_pollfds(pf, fds + nfds, cap - nfds) : 0;
        int n = poll(fds, (nfds + pfn), 100);
        if (n < 0) {
            if (errno == EINTR) continue;
            gs_error_set("I/O error: %s", strerror(errno));
            keep_alive_stop(ka);
            return -1;
        }
        if (interactive && pf) port_forward_handle(pf, fds + nfds, pfn, verbose);
        if (interactive && pf && port_forward_transport_lost(pf)) {
            /* port_forward_handle() has already released every channel and
             * listener.  Stop the scheduler before it can open a channel on
             * the now-invalid session and unwind; interactive_impl() prints
             * the shutdown messages once for every disconnect path. */
            // keep_alive_stop(ka);
            // gs_error_set("SSH port forwarding connection lost");
            // return -1;
        }
        /* One non-blocking step of the keep-alive command (if due).  It never
         * waits on the socket alone, so terminal input is not starved. */
        keep_alive_poll(ka);
        if (stdin_open && (fds[1].revents & (POLLIN | POLLHUP))) {
            ssize_t r = read(STDIN_FILENO, buf, sizeof(buf));
            if (r > 0) {
                if (scan.pf) {
                    if (scan_input(&scan, c, ch, (const char *)buf, (size_t)r) != 0) {
                        keep_alive_stop(ka);
                        return -1;
                    }
                } else {
                    size_t off = 0;
                    EstablishBudget wb;
                    budget_start(&wb);
                    while (off < (size_t)r) {
                        ssize_t w = libssh2_channel_write(ch, (const char *)buf + off, (size_t)r - off);
                        if (w > 0) { off += (size_t)w; continue; }
                        if (w == LIBSSH2_ERROR_EAGAIN) {
                            if (session_transport_failed(s) || budget_expired(&wb)) {
                                gs_error_set("SSH shell write interrupted");
                                keep_alive_stop(ka);
                                return -1;
                            }
                            wait_socket(c);
                            continue;
                        }
                        gs_error_set("failed to write to SSH channel: %s", ssh_last_error(s, "write failed"));
                        keep_alive_stop(ka);
                        return -1;
                    }
                }
            } else if (r == 0 || (r < 0 && errno != EINTR)) {
                stdin_open = 0;
                /* An unfinished command line still belongs to the remote shell. */
                if (scan.state == 1) write_channel_bytes(c, ch, scan.prefix, scan.prefix_len);
                else if (scan.state == 2) {
                    write_channel_bytes(c, ch, scan.prefix, sizeof(GS_FORWARD_PREFIX) - 1);
                    write_channel_bytes(c, ch, scan.line, scan.line_len);
                }
                scan.state = 0;
                if (!eof_sent) {
                    EstablishBudget eb;
                    budget_start(&eb);
                    for (;;) {
                        int rc = libssh2_channel_send_eof(ch);
                        if (rc != LIBSSH2_ERROR_EAGAIN) break;
                        if (session_transport_failed(s) || budget_expired(&eb)) break;
                        wait_socket(c);
                    }
                    eof_sent = 1;
                }
            }
        }
        int read_any = 0;
        for (int stream = 0; stream < 2; stream++) {
            for (;;) {
                ssize_t r = libssh2_channel_read_ex(ch, stream, (char *)buf, sizeof(buf));
                if (r > 0) {
                    read_any = 1;
                    scan_output(&scan, c, ch, (const char *)buf, (size_t)r);
                    size_t off = 0;
                    int fd = stream == 0 ? STDOUT_FILENO : STDERR_FILENO;
                    while (off < (size_t)r) {
                        ssize_t w = write(fd, buf + off, (size_t)r - off);
                        if (w > 0) { off += (size_t)w; continue; }
                        if (w < 0 && errno == EINTR) continue;
                        break;
                    }
                    continue;
                }
                if (r == LIBSSH2_ERROR_EAGAIN) {
                    if (session_transport_failed(s)) {
                        gs_error_set("SSH connection lost while waiting for data");
                        keep_alive_stop(ka);
                        return -1;
                    }
                    wait_socket(c);
                    break;
                }
                if (r < 0 && session_transport_failed(s)) {
                    int saved_errno = errno;
                    int sock_error = 0;
                    socklen_t len = sizeof(sock_error);
                
                    if (getsockopt(sock, SOL_SOCKET, SO_ERROR,
                                   &sock_error, &len) != 0) {
                        sock_error = 0;
                    }
                
                    /* SO_ERROR may already have been cleared. */
                    if (sock_error == 0)
                        sock_error = saved_errno;
                
                    switch (sock_error) {
                        case ECONNRESET:
                            gs_error_set("SSH connection reset by remote host");
                            break;
                
                        case ETIMEDOUT:
                            gs_error_set("SSH connection timed out");
                            break;
                
                        case ECONNREFUSED:
                            gs_error_set("SSH connection refused");
                            break;
                
                        case ENETUNREACH:
                            gs_error_set("SSH network is unreachable");
                            break;
                
                        case EHOSTUNREACH:
                            gs_error_set("SSH remote host is unreachable");
                            break;
                
                        case ENETDOWN:
                            gs_error_set("SSH network interface is down");
                            break;
                
                        case EPIPE:
                            gs_error_set("SSH connection broken (broken pipe)");
                            break;
                        case ECONNABORTED:
                            gs_error_set("SSH connection aborted (network disconnected)");
                            break;
                
                        case EAGAIN:
                        #if EWOULDBLOCK != EAGAIN
                        case EWOULDBLOCK:
                        #endif
                            gs_error_set("SSH connection temporarily unavailable");
                            break;
                    
                        default:
                            gs_error_set("SSH transport failed while reading channel data (error %d)",
                                         sock_error);
                            break;
                    }
                    if (sock_error == ECONNABORTED) {
                        wait_socket(c);
                    } else {
                        keep_alive_stop(ka);
                        return -1;
                    }
                }
                break;
            }
        }
        if (interactive && got_winch) {
            got_winch = 0;
            int cols = 0, rows = 0;
            if (tty_size(STDIN_FILENO, &cols, &rows) == 0) {
                libssh2_channel_request_pty_size(ch, cols, rows);
            }
        }
        (void)read_any;
    }
    /* Drain anything buffered after EOF. */
    for (int stream = 0; stream < 2; stream++) {
        for (;;) {
            ssize_t r = libssh2_channel_read_ex(ch, stream, (char *)buf, sizeof(buf));
            if (r > 0) {
                scan_output(&scan, c, ch, (const char *)buf, (size_t)r);
                size_t off = 0;
                int fd = stream == 0 ? STDOUT_FILENO : STDERR_FILENO;
                while (off < (size_t)r) {
                    ssize_t w = write(fd, buf + off, (size_t)r - off);
                    if (w > 0) off += (size_t)w;
                    else break;
                }
                continue;
            }
            break;
        }
    }
    return 0;
}

static int finish_channel(SSHClient *c, LIBSSH2_CHANNEL *ch)
{
    int status = libssh2_channel_get_exit_status(ch);
    ssh_channel_release(c, ch);
    if (status < 0) {
        gs_error_set("wait: remote command exited without exit status or exit signal");
        return -1;
    }
    if (status > 0) {
        gs_error_set("Process exited with status %d", status);
        return -1;
    }
    return 0;
}

int ssh_capture(SSHClient *c, const char *command, char **stdout_text)
{
    LIBSSH2_CHANNEL *ch = ssh_new_channel(c);
    if (!ch) {
        gs_error_set("failed to open SSH session for expansion: %s", ssh_last_error(c->session, "open failed"));
        return -1;
    }
    int rc = request_exec(c, ch, command);
    if (rc != 0) {
        ssh_channel_release(c, ch);
        gs_error_set("failed to expand remote path: %s", ssh_last_error(c->session, "exec failed"));
        return -1;
    }
    Str out;
    str_init(&out);
    unsigned char buf[32768];
    EstablishBudget read_budget;
    budget_start(&read_budget);
    while (!libssh2_channel_eof(ch)) {
        ssize_t r = libssh2_channel_read_ex(ch, 0, (char *)buf, sizeof(buf));
        if (r > 0) { str_appendn(&out, (const char *)buf, (size_t)r); continue; }
        if (r == LIBSSH2_ERROR_EAGAIN) {
            if (session_transport_failed(c->session) || budget_expired(&read_budget)) break;
            wait_socket(c);
            continue;
        }
        break;
    }
    for (;;) {
        ssize_t r = libssh2_channel_read_ex(ch, 0, (char *)buf, sizeof(buf));
        if (r > 0) { str_appendn(&out, (const char *)buf, (size_t)r); continue; }
        break;
    }
    int status = libssh2_channel_get_exit_status(ch);
    ssh_channel_release(c, ch);
    if (status < 0) {
        str_free(&out);
        gs_error_set("wait: remote command exited without exit status or exit signal");
        return -1;
    }
    if (status != 0) {
        str_free(&out);
        gs_error_set("Process exited with status %d", status);
        return -1;
    }
    *stdout_text = str_take(&out);
    return 0;
}

int ssh_run_command(SSHClient *c, const char *command, const char *project)
{
    LIBSSH2_CHANNEL *ch = ssh_new_channel(c);
    if (!ch) {
        gs_error_set("failed to create SSH session: %s", ssh_last_error(c->session, "open failed"));
        return -1;
    }
    char *remote = gs_strdup(command);
    if (project && *project) {
        /* The project is a single value, not shell syntax: quote it so it
         * cannot alter the command even if validation rules ever change. */
        char *qproject = gs_shell_quote(project);
        char *joined = NULL;
        if (asprintf(&joined,
                     "export DEVSHELL_PROJECT_ID=%s GOOGLE_CLOUD_PROJECT=%s GOOGLE_CLOUD_QUOTA_PROJECT=%s CLOUDSDK_CORE_PROJECT=%s; %s",
                     qproject, qproject, qproject, qproject, command) < 0) joined = NULL;
        free(qproject);
        free(remote);
        remote = joined;
    }
    int rc = request_exec(c, ch, remote ? remote : "");
    if (rc == 0) rc = pump(ch, c, 0, NULL, NULL, 0, 0, 0);
    if (rc == 0) rc = finish_channel(c, ch);
    else ssh_channel_release(c, ch);
    free(remote);
    return rc;
}

/* ---------- keep-alive transport adapter ----------
 * Every callback runs on the thread that owns the SSH session.  Reads return
 * -2 on EAGAIN instead of polling the socket themselves: the pump loop polls
 * both stdin and the socket, which keeps the terminal responsive. */
typedef struct {
    SSHClient *c;
    /* One budget per keep-alive cycle: open + exec together get 30 s, the
     * same bound the scheduler applies to command execution afterwards. */
    EstablishBudget establish;
} KaAdapter;

static void *ka_channel_open(void *ctx)
{
    KaAdapter *a = (KaAdapter *)ctx;
    budget_start(&a->establish);
    return (void *)new_channel_budget(a->c, &a->establish);
}

static int ka_channel_exec(void *ctx, void *ch, const char *command)
{
    KaAdapter *a = (KaAdapter *)ctx;
    return request_exec_budget(a->c, (LIBSSH2_CHANNEL *)ch, command, &a->establish);
}

static long ka_channel_read(void *ctx, void *ch, int stream, char *buf, size_t len)
{
    (void)ctx;
    ssize_t r = libssh2_channel_read_ex((LIBSSH2_CHANNEL *)ch, stream, buf, len);
    if (r == LIBSSH2_ERROR_EAGAIN) return -2;
    if (r < 0) return -1;
    return (long)r;
}

static int ka_channel_eof(void *ctx, void *ch)
{
    (void)ctx;
    return libssh2_channel_eof((LIBSSH2_CHANNEL *)ch) ? 1 : 0;
}

static int ka_channel_exit_status(void *ctx, void *ch)
{
    (void)ctx;
    return libssh2_channel_get_exit_status((LIBSSH2_CHANNEL *)ch);
}

static void ka_channel_free(void *ctx, void *ch)
{
    KaAdapter *a = (KaAdapter *)ctx;
    ssh_channel_release(a->c, (LIBSSH2_CHANNEL *)ch);
}

static long long ka_now_ms(void *ctx)
{
    (void)ctx;
    return ssh_now_ms();
}

static void ka_log(void *ctx, const char *msg)
{
    (void)ctx;
    /* Reached only with --verbose; stderr matches ui_verbosef's channel. */
    fprintf(stderr, "%s\n", msg);
}

/* One implementation for a plain session and for a session started with
 * forwarding.  The manager is always released before ssh_close() so every
 * listener and direct-tcpip channel is closed while the session is alive. */
static int interactive_impl(SSHClient *c, const char *project,
                            const KeepAliveSettings *settings, int verbose,
                            PortForwardManager *pf)
{
    int own_pf = 0;
    if (!pf) {
        pf = port_forward_manager_new(c);
        own_pf = 1;
    }
    got_signal = 0;

    LIBSSH2_CHANNEL *ch = ssh_new_channel(c);
    if (!ch) {
        gs_error_set("failed to create SSH session: %s", ssh_last_error(c->session, "open failed"));
        if (own_pf) port_forward_manager_free(pf);
        return -1;
    }
    int cols = 80, rows = 24;
    struct termios old_state;
    int raw = 0;
    struct sigaction old_win, old_int, old_term, old_hup, old_pipe;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    /* Termination signals must run the same cleanup path as a normal exit,
     * regardless of whether stdin is a terminal. */
    sigaction(SIGINT, &sa, &old_int);
    sigaction(SIGTERM, &sa, &old_term);
    sigaction(SIGHUP, &sa, &old_hup);
    /* A browser closing a forwarded connection while we write to its local
     * socket must not kill the session with SIGPIPE.  Forwarding writes also
     * use MSG_NOSIGNAL; this covers stdout/stderr and stdin-to-channel writes. */
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGPIPE, &sa, &old_pipe);
    if (tty_isatty(STDIN_FILENO)) {
        if (tty_size(STDIN_FILENO, &cols, &rows) != 0) { cols = 80; rows = 24; }
        if (tty_make_raw(STDIN_FILENO, &old_state) != 0) {
            gs_error_set("failed to set raw terminal mode: %s", strerror(errno));
            ssh_channel_release(c, ch);
            sigaction(SIGINT, &old_int, NULL); sigaction(SIGTERM, &old_term, NULL);
            sigaction(SIGHUP, &old_hup, NULL); sigaction(SIGPIPE, &old_pipe, NULL);
            if (own_pf) port_forward_manager_free(pf);
            return -1;
        }
        raw = 1;
        sa.sa_handler = on_winch;
        sigaction(SIGWINCH, &sa, &old_win);
    }
    const char *term = getenv("TERM");
    if (!term || !*term) term = "xterm-256color";
    int rc = request_pty(c, ch, term, cols, rows);
    if (rc != 0) {
        gs_error_set("failed to allocate PTY: %s", ssh_last_error(c->session, "PTY request failed"));
        ssh_channel_release(c, ch);
        if (raw) sigaction(SIGWINCH, &old_win, NULL);
        sigaction(SIGINT, &old_int, NULL); sigaction(SIGTERM, &old_term, NULL);
        sigaction(SIGHUP, &old_hup, NULL); sigaction(SIGPIPE, &old_pipe, NULL);
        if (raw) tty_restore(STDIN_FILENO, &old_state);
        if (own_pf) port_forward_manager_free(pf);
        return -1;
    }
    if (project && *project) {
        char *qproject = gs_shell_quote(project);
        char *cmd = NULL;
        if (asprintf(&cmd, "DEVSHELL_PROJECT_ID=%s bash -l", qproject) < 0) cmd = NULL;
        free(qproject);
        rc = request_exec(c, ch, cmd ? cmd : "");
        free(cmd);
    } else {
        rc = request_shell(c, ch);
    }
    if (rc != 0) {
        gs_error_set("failed to start shell: %s", ssh_last_error(c->session, "shell request failed"));
        ssh_channel_release(c, ch);
        if (raw) sigaction(SIGWINCH, &old_win, NULL);
        sigaction(SIGINT, &old_int, NULL); sigaction(SIGTERM, &old_term, NULL);
        sigaction(SIGHUP, &old_hup, NULL); sigaction(SIGPIPE, &old_pipe, NULL);
        if (raw) tty_restore(STDIN_FILENO, &old_state);
        if (own_pf) port_forward_manager_free(pf);
        return -1;
    }
    /* Keep-alive starts only now: the SSH connection is authenticated and
     * the interactive shell is up.  No immediate execution on startup. */
    KeepAlive *ka = NULL;
    if (settings && settings->enabled) {
        KaAdapter adapter = { c, { 0 } };
        KeepAliveIO io;
        memset(&io, 0, sizeof(io));
        io.ctx = &adapter;
        io.channel_open = ka_channel_open;
        io.channel_exec = ka_channel_exec;
        io.channel_read = ka_channel_read;
        io.channel_eof = ka_channel_eof;
        io.channel_exit_status = ka_channel_exit_status;
        io.channel_free = ka_channel_free;
        io.now_ms = ka_now_ms;
        io.log = ka_log;
        ka = keep_alive_new(settings->command, settings->interval, &io, verbose);
        /* A failure to set up this auxiliary feature must not kill the
         * interactive session the user asked for. */
    }
    /* Only a session opened by `gshell forward` owns in-band forwarding
     * commands; a plain session must never intercept shell input. */
    rc = pump(ch, c, 1, ka, pf, raw, verbose, !own_pf);
    keep_alive_free(ka);
    int lost = (pf && port_forward_transport_lost(pf)) || session_transport_failed(c->session);
    int status = lost ? -1 : libssh2_channel_get_exit_status(ch);
    if (lost) ssh_channel_release_dead(c, ch);
    else ssh_channel_release(c, ch);
    if (raw) sigaction(SIGWINCH, &old_win, NULL);
    sigaction(SIGINT, &old_int, NULL); sigaction(SIGTERM, &old_term, NULL);
    sigaction(SIGHUP, &old_hup, NULL); sigaction(SIGPIPE, &old_pipe, NULL);
    if (raw) tty_restore(STDIN_FILENO, &old_state);
    if (own_pf) port_forward_manager_free(pf);
    if (lost) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("SSH connection disconnected (%s)", msg);
        return -1;
    }
    if (rc != 0) return rc;
    /* A real non-zero exit status is still an error, as is a shell exit
     * without any status. */
    if (status < 0) {
        gs_error_set("wait: remote command exited without exit status or exit signal");
        return -1;
    }
    if (status > 0) {
        gs_error_set("Process exited with status %d", status);
        return -1;
    }
    return 0;
}

int ssh_interactive_ex(SSHClient *c, const char *project,
                       const KeepAliveSettings *settings, int verbose)
{
    return interactive_impl(c, project, settings, verbose, NULL);
}

int ssh_forward_interactive(SSHClient *c, const char *project,
                            const KeepAliveSettings *settings, int verbose,
                            PortForwardManager *pf)
{
    return interactive_impl(c, project, settings, verbose, pf);
}

int ssh_interactive(SSHClient *c, const char *project)
{
    return ssh_interactive_ex(c, project, NULL, 0);
}

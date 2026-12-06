/* Real-SSH integration test for local port forwarding.
 *
 * The test connects with ssh_dial() to an sshd that accepts the GShell key and
 * forwards local ports to a TCP echo server.  It exercises actual direct-tcpip
 * channels on the authenticated connection (no mocks).  Set GS_TEST_SSH_HOST,
 * GS_TEST_SSH_PORT, GS_TEST_SSH_USER and GS_TEST_SSH_KEY to override the local
 * test sshd; the test is skipped when no such server is reachable.
 */
#include "gshell.h"
#include "../src/session/ssh_client.h"
#include "../src/session/port_forward.h"
#include "../src/session/keep_alive.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int failures = 0, checks = 0;
static SSHClient *g_ssh;
#define CHECK(cond, ...) do { \
    checks++; \
    if (!(cond)) { failures++; fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
                   fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); } \
} while (0)

static const char *env_or(const char *name, const char *fallback)
{
    const char *v = getenv(name);
    return v && *v ? v : fallback;
}

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static int find_free_port(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) { close(fd); return -1; }
    socklen_t len = sizeof(a);
    getsockname(fd, (struct sockaddr *)&a, &len);
    int port = ntohs(a.sin_port);
    close(fd);
    return port;
}

static int make_listener(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((unsigned short)port);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 16) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Minimal single-client echo backend representing the service inside SSH. */
typedef struct {
    int listen_fd;
    int client_fd;
    char buf[4096];
    size_t len, off;
} EchoServer;

static void echo_poll(EchoServer *e)
{
    if (e->client_fd < 0) {
        int fd = accept4(e->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd >= 0) {
            e->client_fd = fd;
        }
        return;
    }
    if (e->off < e->len) {
        ssize_t n = write(e->client_fd, e->buf + e->off, e->len - e->off);
        if (n > 0) { e->off += (size_t)n; if (e->off == e->len) e->off = e->len = 0; }
        else if (n < 0 && errno != EINTR && errno != EAGAIN) { close(e->client_fd); e->client_fd = -1; }
        return;
    }
    ssize_t n = read(e->client_fd, e->buf, sizeof(e->buf));
    if (n > 0) {
        e->len = (size_t)n; e->off = 0;
    }
    else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
        close(e->client_fd);
        e->client_fd = -1;
    }
}

static void pump_step(PortForwardManager *pf, EchoServer *e, int timeout_ms)
{
    struct pollfd fds[3 + GS_PF_MAX_LISTENERS + GS_PF_MAX_CONNECTIONS + 8];
    size_t cap = sizeof(fds) / sizeof(fds[0]);
    fds[0].fd = e->listen_fd; fds[0].events = POLLIN; fds[0].revents = 0;
    fds[1].fd = -1; fds[1].events = 0; fds[1].revents = 0;
    size_t n = port_forward_fill_pollfds(pf, fds + 2, cap - 2);
    struct pollfd sf = { (int)g_ssh->sock, POLLIN | POLLOUT, 0 };
    poll(&sf, 1, 0);
    poll(fds, (nfds_t)(n + 2), timeout_ms);
    echo_poll(e); /* non-blocking accept/read/write; poll() above only sleeps */
    port_forward_handle(pf, fds + 2, n, 0);
}

static int can_connect(PortForwardManager *pf, EchoServer *e, int port,
                       const char *expect, int timeout_ms)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((unsigned short)port);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0 &&
        errno != EINPROGRESS && errno != EAGAIN) { close(fd); return -1; }
    struct pollfd p = { fd, POLLOUT, 0 };
    if (poll(&p, 1, timeout_ms) <= 0) { close(fd); return -1; }
    char buf[128];
    ssize_t n = write(fd, expect, strlen(expect));
    if (n <= 0) { close(fd); return -1; }
    size_t got = 0;
    long long end = now_ms() + timeout_ms;
    while (got < strlen(expect) && now_ms() < end) {
        pump_step(pf, e, 10);
        struct pollfd rfd = { fd, POLLIN, 0 };
        if (poll(&rfd, 1, 10) <= 0) continue;
        ssize_t r = read(fd, buf + got, sizeof(buf) - got);
        if (r > 0) { got += (size_t)r; continue; }
        if (r < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        break;
    }
    close(fd);
    return got == strlen(expect) && memcmp(buf, expect, got) == 0 ? 0 : -1;
}

/* Keep-alive uses the same channel adapter as the interactive session.  This
 * tiny non-blocking adapter proves a scheduler can run while forwards move. */
typedef struct { SSHClient *c; int opened, done; } KaCtx;

static void *ka_open(void *ctx)
{
    KaCtx *k = ctx;
    for (int i = 0; i < 300; i++) {
        LIBSSH2_CHANNEL *ch = libssh2_channel_open_session(k->c->session);
        if (ch) { k->opened++; return ch; }
        if (libssh2_session_last_errno(k->c->session) != LIBSSH2_ERROR_EAGAIN) return NULL;
        struct pollfd p = { (int)k->c->sock, POLLIN | POLLOUT, 0 };
        poll(&p, 1, 10);
    }
    return NULL;
}
static int ka_exec(void *ctx, void *ch, const char *cmd)
{
    KaCtx *k = ctx;
    for (int i = 0; i < 300; i++) {
        int rc = libssh2_channel_exec((LIBSSH2_CHANNEL *)ch, cmd);
        if (rc == 0) return 0;
        if (rc != LIBSSH2_ERROR_EAGAIN) return rc;
        struct pollfd p = { (int)k->c->sock, POLLIN | POLLOUT, 0 };
        poll(&p, 1, 10);
    }
    (void)k;
    return -1;
}
static long ka_read(void *ctx, void *ch, int stream, char *buf, size_t len)
{
    (void)ctx;
    ssize_t r = libssh2_channel_read_ex((LIBSSH2_CHANNEL *)ch, stream, buf, len);
    if (r == LIBSSH2_ERROR_EAGAIN) return -2;
    return r < 0 ? -1 : (long)r;
}
static int ka_eof(void *ctx, void *ch) { (void)ctx; return libssh2_channel_eof((LIBSSH2_CHANNEL *)ch) ? 1 : 0; }
static int ka_status(void *ctx, void *ch) { (void)ctx; return libssh2_channel_get_exit_status((LIBSSH2_CHANNEL *)ch); }
static void ka_free(void *ctx, void *ch)
{
    SSHClient *c = ((KaCtx *)ctx)->c;
    for (int i = 0; i < 300; i++) {
        int rc = libssh2_channel_free((LIBSSH2_CHANNEL *)ch);
        if (rc == 0 || rc != LIBSSH2_ERROR_EAGAIN) return;
        struct pollfd p = { (int)c->sock, POLLIN | POLLOUT, 0 };
        poll(&p, 1, 10);
    }
}
static long long ka_now(void *ctx) { (void)ctx; return now_ms(); }

int main(void)
{
    const char *host = env_or("GS_TEST_SSH_HOST", "127.0.0.1");
    const char *port = env_or("GS_TEST_SSH_PORT", "2222");
    const char *user = env_or("GS_TEST_SSH_USER", "mahdiware");
    const char *key = env_or("GS_TEST_SSH_KEY", "/home/mahdiware/.config/gshell/id_rsa");

    int echo_port = find_free_port();
    int echo_fd = make_listener(echo_port);
    if (echo_port < 0 || echo_fd < 0) {
        printf("SKIP: cannot start local echo server\n");
        return 0;
    }
    EchoServer echo = { echo_fd, -1, { 0 }, 0, 0 };

    ConnectionInfo info;
    memset(&info, 0, sizeof(info));
    info.host = (char *)host;
    info.port = atoi(port);
    info.username = (char *)user;
    info.key_path = (char *)key;
    SSHClient ssh;
    memset(&ssh, 0, sizeof(ssh));
    if (ssh_dial(&info, &ssh) != 0) {
        printf("SKIP: no test SSH server at %s:%s (%s)\n", host, port, gs_error());
        close(echo_fd);
        return 0;
    }
    printf("SSH test server: %s:%s\n", host, port);
    g_ssh = &ssh;

    PortForwardManager *pf = port_forward_manager_new(&ssh);
    CHECK(pf != NULL, "manager created");

    /* 1/2: identical and different local/remote ports. */
    int local1 = find_free_port(), local2 = find_free_port();
    CHECK(local1 > 0 && local2 > 0 && local1 != local2, "free local ports");
    CHECK(port_forward_add(pf, local1, echo_port) == 0, "add first forward: %s", gs_error());
    CHECK(port_forward_count(pf) == 1, "one listener");
    CHECK(can_connect(pf, &echo, local1, "alpha", 12000) == 0, "identical-port forward echoed data");
    CHECK(port_forward_add(pf, local2, echo_port) == 0, "add second forward: %s", gs_error());
    CHECK(port_forward_count(pf) == 2, "two listeners");
    CHECK(can_connect(pf, &echo, local2, "beta", 12000) == 0, "different-port forward echoed data");
    CHECK(can_connect(pf, &echo, local1, "gamma", 12000) == 0, "first forward still works after second added");

    /* 3: invalid input and unavailable local port. */
    int lp = 0, rp = 0;
    CHECK(port_forward_parse_spec("8000", &lp, &rp) == 0 && lp == 8000 && rp == 8000, "parse single port");
    CHECK(port_forward_parse_spec("3000:8000", &lp, &rp) == 0 && lp == 3000 && rp == 8000, "parse pair");
    const char *bad[] = { "", "x", "0", "65536", "8000:", ":8000", "1:2:3", "-1", "80a", "8000:0" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        CHECK(port_forward_parse_spec(bad[i], &lp, &rp) != 0, "rejected bad spec \"%s\"", bad[i]);
    CHECK(port_forward_add(pf, local1, echo_port) != 0 &&
          strstr(gs_error(), "already forwarded") != NULL, "duplicate local port rejected");
    int busy = make_listener(0);
    struct sockaddr_in a;
    socklen_t alen = sizeof(a);
    getsockname(busy, (struct sockaddr *)&a, &alen);
    int busy_port = ntohs(a.sin_port);
    CHECK(port_forward_add(pf, busy_port, echo_port) != 0 &&
          strstr(gs_error(), "127.0.0.1") != NULL, "busy local port error: %s", gs_error());
    close(busy);

    /* 4: keep-alive scheduler on the same connection while forwarding. */
    KaCtx kctx = { &ssh, 0, 0 };
    KeepAliveIO io;
    memset(&io, 0, sizeof(io));
    io.ctx = &kctx;
    io.channel_open = ka_open;
    io.channel_exec = ka_exec;
    io.channel_read = ka_read;
    io.channel_eof = ka_eof;
    io.channel_exit_status = ka_status;
    io.channel_free = ka_free;
    io.now_ms = ka_now;
    KeepAlive *ka = keep_alive_new("true", 1, &io, 0);
    CHECK(ka != NULL, "keep-alive created");
    long long end = now_ms() + 3500;
    while (now_ms() < end && kctx.opened == 0) {
        keep_alive_poll(ka);
        pump_step(pf, &echo, 20);
    }
    CHECK(kctx.opened > 0, "keep-alive executed on same SSH connection");
    keep_alive_free(ka);
    CHECK(can_connect(pf, &echo, local1, "delta", 12000) == 0, "forward still works after keep-alive");

    /* 5: normal cleanup closes listeners and channels. */
    port_forward_manager_free(pf);
    CHECK(can_connect(NULL, &echo, local1, "x", 300) != 0, "listener closed after manager free");
    CHECK(can_connect(NULL, &echo, local2, "x", 300) != 0, "second listener closed after manager free");

    /* 6: abrupt SSH disconnect is handled without leaking listeners. */
    pf = port_forward_manager_new(&ssh);
    int local3 = find_free_port();
    CHECK(port_forward_add(pf, local3, echo_port) == 0, "forward before disconnect");
    close((int)ssh.sock);
    ssh.sock = (libssh2_socket_t)-1;
    for (int i = 0; i < 8; i++) {
        struct pollfd f[2];
        f[0].fd = echo_fd; f[0].events = POLLIN; f[0].revents = 0;
        size_t n = port_forward_fill_pollfds(pf, f + 1, 1);
        poll(f, (nfds_t)n + 1, 10);
        port_forward_handle(pf, f + 1, n, 0);
    }
    CHECK(can_connect(NULL, &echo, local3, "x", 300) != 0, "listener closed after SSH disconnect");
    port_forward_manager_free(pf);
    ssh_close(&ssh);
    close(echo_fd);

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}

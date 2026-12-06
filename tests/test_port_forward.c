/* Real-SSH integration tests for local port forwarding.
 *
 * The tests connect with ssh_dial() to an sshd that accepts the GShell key and
 * forwards local ports to TCP echo servers.  They exercise actual direct-tcpip
 * channels on the authenticated connection (no mocks).  Set GS_TEST_SSH_HOST,
 * GS_TEST_SSH_PORT, GS_TEST_SSH_USER and GS_TEST_SSH_KEY to override the local
 * test sshd; the whole suite is skipped when no such server is reachable.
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

/* Minimal multi-client echo backend representing a service inside SSH.
 * Several browser-like connections can be active at the same time. */
#define ECHO_CLIENTS 16
typedef struct {
    int listen_fd;
    int client_fd[ECHO_CLIENTS];
    char buf[ECHO_CLIENTS][4096];
    size_t len[ECHO_CLIENTS], off[ECHO_CLIENTS];
} EchoServer;

static void echo_poll(EchoServer *e)
{
    int fd = accept4(e->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd >= 0) {
        size_t slot = 0;
        while (slot < ECHO_CLIENTS && e->client_fd[slot] >= 0) slot++;
        if (slot < ECHO_CLIENTS) {
            e->client_fd[slot] = fd;
            e->len[slot] = e->off[slot] = 0;
        } else close(fd);
    }
    for (size_t i = 0; i < ECHO_CLIENTS; i++) {
        if (e->client_fd[i] < 0) continue;
        if (e->off[i] < e->len[i]) {
            ssize_t n = write(e->client_fd[i], e->buf[i] + e->off[i], e->len[i] - e->off[i]);
            if (n > 0) {
                e->off[i] += (size_t)n;
                if (e->off[i] == e->len[i]) e->off[i] = e->len[i] = 0;
            } else if (n < 0 && errno != EINTR && errno != EAGAIN) {
                close(e->client_fd[i]); e->client_fd[i] = -1;
            }
            continue;
        }
        ssize_t n = read(e->client_fd[i], e->buf[i], sizeof(e->buf[i]));
        if (n > 0) { e->len[i] = (size_t)n; e->off[i] = 0; }
        else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
            close(e->client_fd[i]);
            e->client_fd[i] = -1;
        }
    }
}

static void pump_step(PortForwardManager *pf, EchoServer *echo, int necho, int timeout_ms)
{
    struct pollfd fds[3 + GS_PF_MAX_LISTENERS + GS_PF_MAX_CONNECTIONS + 8];
    size_t cap = sizeof(fds) / sizeof(fds[0]);
    fds[0].fd = -1; fds[0].events = 0; fds[0].revents = 0;
    if (g_ssh && (int)g_ssh->sock >= 0) {
        fds[0].fd = (int)g_ssh->sock;
        fds[0].events = POLLIN | POLLOUT;
    }
    fds[1].fd = -1; fds[1].events = 0; fds[1].revents = 0;
    size_t n = port_forward_fill_pollfds(pf, fds + 2, cap - 2);
    poll(fds, (nfds_t)(n + 2), timeout_ms);
    for (int i = 0; i < necho; i++) echo_poll(&echo[i]); /* non-blocking backend */
    port_forward_handle(pf, fds + 2, n, getenv("GS_PF_VERBOSE") != NULL);
}

static int client_open(int port, const char *payload)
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
    size_t len = strlen(payload);
    ssize_t wrote = write(fd, payload, len);
    if (wrote != (ssize_t)len) { close(fd); return -1; }
    return fd;
}

/* Wait until an already-open local client receives `expect`. */
static int client_expect(PortForwardManager *pf, EchoServer *echo, int necho,
                         int fd, const char *expect, int timeout_ms)
{
    size_t want = strlen(expect), got = 0;
    char buf[256];
    long long end = now_ms() + timeout_ms;
    while (got < want && now_ms() < end) {
        pump_step(pf, echo, necho, 10);
        struct pollfd rfd = { fd, POLLIN, 0 };
        if (poll(&rfd, 1, 10) <= 0) continue;
        ssize_t r = read(fd, buf + got, sizeof(buf) - got);
        if (r > 0) { got += (size_t)r; continue; }
        if (r < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        break;
    }
    return got == want && memcmp(buf, expect, got) == 0 ? 0 : -1;
}

static int can_connect(PortForwardManager *pf, EchoServer *echo, int necho, int port,
                       const char *expect, int timeout_ms)
{
    int fd = client_open(port, expect);
    if (fd < 0) return -1;
    int rc = client_expect(pf, echo, necho, fd, expect, timeout_ms);
    close(fd);
    /* Let the forwarding side observe EOF and close its SSH channel so the
     * single-client echo backend can accept the next connection. */
    if (pf) for (int i = 0; i < 8; i++) pump_step(pf, echo, necho, 5);
    return rc;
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

static int dial_ssh(SSHClient *ssh)
{
    const char *host = env_or("GS_TEST_SSH_HOST", "127.0.0.1");
    const char *port = env_or("GS_TEST_SSH_PORT", "2222");
    const char *user = env_or("GS_TEST_SSH_USER", "mahdiware");
    const char *key = env_or("GS_TEST_SSH_KEY", "/home/mahdiware/.config/gshell/id_rsa");
    ConnectionInfo info;
    memset(&info, 0, sizeof(info));
    info.host = (char *)host;
    info.port = atoi(port);
    info.username = (char *)user;
    info.key_path = (char *)key;
    memset(ssh, 0, sizeof(*ssh));
    return ssh_dial(&info, ssh);
}

static void drop_transport(SSHClient *ssh)
{
    /* Termux-style abrupt network loss: the SSH transport disappears while
     * local clients/channels may still be active. */
    if ((int)ssh->sock >= 0) shutdown((int)ssh->sock, SHUT_RDWR);
    if ((int)ssh->sock >= 0) close((int)ssh->sock);
    ssh->sock = (libssh2_socket_t)-1;
}

/* Reproduce the production crash: an active forwarded client is downloading
 * when the SSH transport vanishes.  The old code freed the ForwardConn from
 * inside port_forward_shutdown() and then dereferenced it in
 * port_forward_handle(), segfaulting. */
static void test_disconnect_active(SSHClient *ssh, EchoServer *echo, int echo_port)
{
    PortForwardManager *pf = port_forward_manager_new(ssh);
    CHECK(pf != NULL, "active-disconnect manager");
    int local = find_free_port();
    CHECK(port_forward_add(pf, local, echo_port) == 0, "active-disconnect listener: %s", gs_error());
    int client = client_open(local, "active-download");
    CHECK(client >= 0, "active-disconnect client");
    for (int i = 0; i < 20; i++) pump_step(pf, echo, 1, 5);
    CHECK(client_expect(pf, echo, 1, client, "active-download", 3000) == 0,
          "data flowed before disconnect");
    drop_transport(ssh);
    for (int i = 0; i < 12; i++) pump_step(pf, echo, 1, 5);
    CHECK(port_forward_transport_lost(pf) == 1, "transport loss recorded with active client");
    CHECK(port_forward_is_dead(pf) == 1, "manager dead after active disconnect");
    CHECK(can_connect(NULL, echo, 2, local, "x", 300) != 0, "listener closed after active disconnect");
    /* Cleanup through the same path twice must be harmless. */
    port_forward_shutdown(pf);
    port_forward_manager_free(pf);
    close(client);
}

/* Disconnect while a direct-tcpip channel is still being opened. */
static void test_disconnect_opening(SSHClient *ssh, EchoServer *echo, int echo_port)
{
    PortForwardManager *pf = port_forward_manager_new(ssh);
    CHECK(pf != NULL, "opening-disconnect manager");
    int local = find_free_port();
    CHECK(port_forward_add(pf, local, echo_port) == 0, "opening-disconnect listener: %s", gs_error());
    CHECK(client_open(local, "x") >= 0, "opening-disconnect client");
    drop_transport(ssh); /* before the first channel-open step */
    for (int i = 0; i < 8; i++) pump_step(pf, echo, 1, 5);
    CHECK(port_forward_transport_lost(pf) == 1, "transport loss recorded during channel open");
    CHECK(can_connect(NULL, echo, 2, local, "x", 300) != 0, "listener closed during channel open");
    port_forward_manager_free(pf);
}

/* Disconnect with no local client at all: an idle listener must still close. */
static void test_disconnect_idle(SSHClient *ssh, EchoServer *echo, int echo_port)
{
    PortForwardManager *pf = port_forward_manager_new(ssh);
    CHECK(pf != NULL, "idle-disconnect manager");
    int local = find_free_port();
    CHECK(port_forward_add(pf, local, echo_port) == 0, "idle-disconnect listener: %s", gs_error());
    drop_transport(ssh);
    for (int i = 0; i < 8; i++) pump_step(pf, echo, 1, 5);
    CHECK(port_forward_transport_lost(pf) == 1, "idle listener detects transport loss");
    CHECK(port_forward_is_dead(pf) == 1, "idle manager shut down");
    CHECK(can_connect(NULL, echo, 2, local, "x", 300) != 0, "idle listener closed after disconnect");
    port_forward_manager_free(pf);
}

int main(void)
{
    const char *host = env_or("GS_TEST_SSH_HOST", "127.0.0.1");
    const char *port = env_or("GS_TEST_SSH_PORT", "2222");

    int echo_port1 = find_free_port(), echo_port2 = find_free_port();
    int echo_fd1 = make_listener(echo_port1), echo_fd2 = make_listener(echo_port2);
    if (echo_port1 < 0 || echo_fd1 < 0 || echo_port2 < 0 || echo_fd2 < 0) {
        printf("SKIP: cannot start local echo servers\n");
        return 0;
    }
    EchoServer echo[2];
    memset(echo, 0, sizeof(echo));
    echo[0].listen_fd = echo_fd1;
    echo[1].listen_fd = echo_fd2;
    for (size_t i = 0; i < ECHO_CLIENTS; i++) {
        echo[0].client_fd[i] = -1;
        echo[1].client_fd[i] = -1;
    }

    SSHClient ssh;
    if (dial_ssh(&ssh) != 0) {
        printf("SKIP: no test SSH server at %s:%s (%s)\n", host, port, gs_error());
        close(echo_fd1); close(echo_fd2);
        return 0;
    }
    printf("SSH test server: %s:%s\n", host, port);
    g_ssh = &ssh;

    PortForwardManager *pf = port_forward_manager_new(&ssh);
    CHECK(pf != NULL, "manager created");

    /* 1/2: identical and different local/remote ports. */
    int local1 = find_free_port(), local2 = find_free_port();
    CHECK(local1 > 0 && local2 > 0 && local1 != local2, "free local ports");
    CHECK(port_forward_add(pf, local1, echo_port1) == 0, "add first forward: %s", gs_error());
    CHECK(port_forward_count(pf) == 1, "one listener");
    CHECK(can_connect(pf, echo, 2, local1, "alpha", 12000) == 0, "identical-port forward echoed data");
    CHECK(port_forward_add(pf, local2, echo_port2) == 0, "add second forward: %s", gs_error());
    CHECK(port_forward_count(pf) == 2, "two listeners");
    CHECK(can_connect(pf, echo, 2, local2, "beta", 12000) == 0, "different-port forward echoed data");
    CHECK(can_connect(pf, echo, 2, local1, "gamma", 12000) == 0, "first forward still works after second added");

    /* 3: invalid input and unavailable local port. */
    int lp = 0, rp = 0;
    CHECK(port_forward_parse_spec("8000", &lp, &rp) == 0 && lp == 8000 && rp == 8000, "parse single port");
    CHECK(port_forward_parse_spec("3000:8000", &lp, &rp) == 0 && lp == 3000 && rp == 8000, "parse pair");
    const char *bad[] = { "", "x", "0", "65536", "8000:", ":8000", "1:2:3", "-1", "80a", "8000:0" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        CHECK(port_forward_parse_spec(bad[i], &lp, &rp) != 0, "rejected bad spec \"%s\"", bad[i]);

    PortForwardSpec multi[2];
    size_t nmulti = 0;
    CHECK(port_forward_parse_specs("8080:6077, 8081:6078", multi, 2, &nmulti) == 0 &&
          nmulti == 2 && multi[0].local_port == 8080 && multi[0].remote_port == 6077 &&
          multi[1].local_port == 8081 && multi[1].remote_port == 6078, "multi-spec parser");
    CHECK(port_forward_parse_specs("2244, 8080:6077, 2255 8081:6078", multi, 2, &nmulti) != 0,
          "mixed specs rejected when capacity too small");
    CHECK(port_forward_parse_specs("8080,,6077", multi, 2, &nmulti) != 0, "empty field rejected");

    CHECK(port_forward_add(pf, local1, echo_port1) != 0 &&
          strstr(gs_error(), "already forwarded") != NULL, "duplicate local port rejected");
    int busy = make_listener(0);
    struct sockaddr_in a;
    socklen_t alen = sizeof(a);
    getsockname(busy, (struct sockaddr *)&a, &alen);
    int busy_port = ntohs(a.sin_port);
    CHECK(port_forward_add(pf, busy_port, echo_port1) != 0 &&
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
        pump_step(pf, echo, 2, 20);
    }
    CHECK(kctx.opened > 0, "keep-alive executed on same SSH connection");
    keep_alive_free(ka);
    CHECK(can_connect(pf, echo, 2, local1, "delta", 12000) == 0, "forward still works after keep-alive");

    /* 5: multiple listeners committed in one atomic batch, with simultaneous
     * browser-like clients on both tunnels. */
    PortForwardManager *multi_pf = port_forward_manager_new(&ssh);
    CHECK(multi_pf != NULL, "multi-listener manager");
    int ml1 = find_free_port(), ml2 = find_free_port();
    PortForwardSpec batch[2] = { { ml1, echo_port1 }, { ml2, echo_port2 } };
    CHECK(port_forward_add_many(multi_pf, batch, 2) == 0 && port_forward_count(multi_pf) == 2,
          "batch added two listeners: %s", gs_error());
    int c1 = client_open(ml1, "tunnel-one");
    int c2 = client_open(ml2, "tunnel-two");
    CHECK(c1 >= 0 && c2 >= 0, "two simultaneous clients");
    CHECK(client_expect(multi_pf, echo, 2, c1, "tunnel-one", 12000) == 0,
          "data through first batch tunnel");
    CHECK(client_expect(multi_pf, echo, 2, c2, "tunnel-two", 12000) == 0,
          "data through second batch tunnel");
    CHECK(write(c1, "again-one", 9) == 9, "write to first tunnel again");
    CHECK(client_expect(multi_pf, echo, 2, c1, "again-one", 5000) == 0,
          "first tunnel still alive after second traffic");
    close(c1); close(c2);

    /* A failed batch must leave the existing two listeners running. */
    int held_busy = make_listener(busy_port);
    PortForwardSpec bad_batch[2] = { { find_free_port(), echo_port1 }, { busy_port, echo_port1 } };
    CHECK(port_forward_add_many(multi_pf, bad_batch, 2) != 0 &&
          port_forward_count(multi_pf) == 2, "failed batch left existing tunnels intact");
    CHECK(can_connect(multi_pf, echo, 2, ml1, "still-here", 12000) == 0,
          "existing tunnel works after failed batch");
    close(held_busy);

    /* 6: normal cleanup closes listeners and channels. */
    port_forward_manager_free(multi_pf);
    CHECK(can_connect(NULL, echo, 2, ml1, "x", 300) != 0, "batch listener closed after free");
    CHECK(can_connect(NULL, echo, 2, ml2, "x", 300) != 0, "second batch listener closed");
    port_forward_manager_free(pf);
    CHECK(can_connect(NULL, echo, 2, local1, "x", 300) != 0, "listener closed after manager free");
    CHECK(can_connect(NULL, echo, 2, local2, "x", 300) != 0, "second listener closed after manager free");
    ssh_close(&ssh);

    /* 7: Termux-style network-loss regressions, each on a fresh session. */
    if (dial_ssh(&ssh) == 0) {
        g_ssh = &ssh;
        test_disconnect_active(&ssh, echo, echo_port1);
        ssh_close(&ssh);
    }
    if (dial_ssh(&ssh) == 0) {
        g_ssh = &ssh;
        test_disconnect_opening(&ssh, echo, echo_port1);
        ssh_close(&ssh);
    }
    if (dial_ssh(&ssh) == 0) {
        g_ssh = &ssh;
        test_disconnect_idle(&ssh, echo, echo_port1);
        ssh_close(&ssh);
    }

    close(echo_fd1); close(echo_fd2);
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}

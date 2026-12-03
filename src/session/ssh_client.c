#include "ssh_client.h"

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

static const char *ssh_last_error(LIBSSH2_SESSION *session, const char *fallback)
{
    char *msg = NULL;
    if (session && libssh2_session_last_error(session, &msg, NULL, 0) && msg && *msg) return msg;
    return fallback;
}

static int wait_socket_fd(int fd)
{
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN | POLLOUT;
    pfd.revents = 0;
    int rc = poll(&pfd, 1, 100);
    if (rc < 0 && errno == EINTR) return 0;
    return 0;
}

static int wait_socket(SSHClient *c)
{
    return wait_socket_fd((int)c->sock);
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
        if (rc == LIBSSH2_ERROR_EAGAIN) wait_socket_fd(sock);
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
        if (rc == LIBSSH2_ERROR_EAGAIN) wait_socket_fd(sock);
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
    if (!c || !c->session) return;
    libssh2_session_disconnect(c->session, "Client disconnect");
    libssh2_session_free(c->session);
    close((int)c->sock);
    c->session = NULL;
    c->sock = 0;
}

LIBSSH2_CHANNEL *ssh_new_channel(SSHClient *c)
{
    LIBSSH2_CHANNEL *ch;
    do {
        ch = libssh2_channel_open_session(c->session);
        if (!ch && libssh2_session_last_error(c->session, NULL, NULL, 0) == LIBSSH2_ERROR_EAGAIN)
            wait_socket(c);
    } while (!ch && libssh2_session_last_error(c->session, NULL, NULL, 0) == LIBSSH2_ERROR_EAGAIN);
    return ch;
}

static int request_exec(SSHClient *c, LIBSSH2_CHANNEL *ch, const char *command)
{
    int rc;
    do {
        rc = libssh2_channel_exec(ch, command);
        if (rc == LIBSSH2_ERROR_EAGAIN) wait_socket(c);
    } while (rc == LIBSSH2_ERROR_EAGAIN);
    return rc;
}

static int request_shell(SSHClient *c, LIBSSH2_CHANNEL *ch)
{
    int rc;
    do {
        rc = libssh2_channel_shell(ch);
        if (rc == LIBSSH2_ERROR_EAGAIN) wait_socket(c);
    } while (rc == LIBSSH2_ERROR_EAGAIN);
    return rc;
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
    int rc;
    do {
        rc = libssh2_channel_request_pty_ex(ch, term, (unsigned int)strlen(term), (const char *)modes,
                                            (unsigned int)mlen, cols, rows, 0, 0);
        if (rc == LIBSSH2_ERROR_EAGAIN) wait_socket(c);
    } while (rc == LIBSSH2_ERROR_EAGAIN);
    return rc;
}

/* Copy data between local stdin/stdout/stderr and the SSH channel. */
static int pump(LIBSSH2_CHANNEL *ch, SSHClient *c, int interactive)
{
    LIBSSH2_SESSION *s = c->session;
    int sock = (int)c->sock;
    int stdin_open = 1;
    unsigned char buf[32768];
    int eof_sent = 0;

    while (!libssh2_channel_eof(ch)) {
        struct pollfd fds[2];
        fds[0].fd = sock;
        fds[0].events = POLLIN;
        fds[0].revents = 0;
        fds[1].fd = STDIN_FILENO;
        fds[1].events = stdin_open ? POLLIN : 0;
        fds[1].revents = 0;
        int n = poll(fds, stdin_open ? 2 : 1, 100);
        if (n < 0) {
            if (errno == EINTR) continue;
            gs_error_set("I/O error: %s", strerror(errno));
            return -1;
        }
        if (stdin_open && (fds[1].revents & (POLLIN | POLLHUP))) {
            ssize_t r = read(STDIN_FILENO, buf, sizeof(buf));
            if (r > 0) {
                size_t off = 0;
                while (off < (size_t)r) {
                    ssize_t w = libssh2_channel_write(ch, (const char *)buf + off, (size_t)r - off);
                    if (w > 0) { off += (size_t)w; continue; }
                    if (w == LIBSSH2_ERROR_EAGAIN) { wait_socket(c); continue; }
                    gs_error_set("failed to write to SSH channel: %s", ssh_last_error(s, "write failed"));
                    return -1;
                }
            } else if (r == 0 || (r < 0 && errno != EINTR)) {
                stdin_open = 0;
                if (!eof_sent) {
                    int rc;
                    do {
                        rc = libssh2_channel_send_eof(ch);
                        if (rc == LIBSSH2_ERROR_EAGAIN) wait_socket(c);
                    } while (rc == LIBSSH2_ERROR_EAGAIN);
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
                if (r == LIBSSH2_ERROR_EAGAIN) { wait_socket(c); break; }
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

static int finish_channel(LIBSSH2_CHANNEL *ch)
{
    int status = libssh2_channel_get_exit_status(ch);
    libssh2_channel_free(ch);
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
    if (rc != 0) { libssh2_channel_free(ch); gs_error_set("failed to expand remote path: %s", ssh_last_error(c->session, "exec failed")); return -1; }
    Str out;
    str_init(&out);
    unsigned char buf[32768];
    while (!libssh2_channel_eof(ch)) {
        ssize_t r = libssh2_channel_read_ex(ch, 0, (char *)buf, sizeof(buf));
        if (r > 0) str_appendn(&out, (const char *)buf, (size_t)r);
        else if (r == LIBSSH2_ERROR_EAGAIN) wait_socket(c);
        else if (r < 0) break;
    }
    for (;;) {
        ssize_t r = libssh2_channel_read_ex(ch, 0, (char *)buf, sizeof(buf));
        if (r > 0) str_appendn(&out, (const char *)buf, (size_t)r);
        else break;
    }
    int status = libssh2_channel_get_exit_status(ch);
    libssh2_channel_free(ch);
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
    if (rc == 0) rc = pump(ch, c, 0);
    if (rc == 0) rc = finish_channel(ch);
    else libssh2_channel_free(ch);
    free(remote);
    return rc;
}

int ssh_interactive(SSHClient *c, const char *project)
{
    LIBSSH2_CHANNEL *ch = ssh_new_channel(c);
    if (!ch) {
        gs_error_set("failed to create SSH session: %s", ssh_last_error(c->session, "open failed"));
        return -1;
    }
    int cols = 80, rows = 24;
    struct termios old_state;
    int raw = 0;
    if (tty_isatty(STDIN_FILENO)) {
        if (tty_size(STDIN_FILENO, &cols, &rows) != 0) { cols = 80; rows = 24; }
        if (tty_make_raw(STDIN_FILENO, &old_state) != 0) {
            gs_error_set("failed to set raw terminal mode: %s", strerror(errno));
            libssh2_channel_free(ch);
            return -1;
        }
        raw = 1;
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_winch;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGWINCH, &sa, NULL);
    }
    const char *term = getenv("TERM");
    if (!term || !*term) term = "xterm-256color";
    int rc = request_pty(c, ch, term, cols, rows);
    if (rc != 0) {
        gs_error_set("failed to allocate PTY: %s", ssh_last_error(c->session, "PTY request failed"));
        libssh2_channel_free(ch);
        if (raw) tty_restore(STDIN_FILENO, &old_state);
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
        libssh2_channel_free(ch);
        if (raw) tty_restore(STDIN_FILENO, &old_state);
        return -1;
    }
    rc = pump(ch, c, 1);
    int status = libssh2_channel_get_exit_status(ch);
    libssh2_channel_free(ch);
    if (raw) {
        signal(SIGWINCH, SIG_DFL);
        tty_restore(STDIN_FILENO, &old_state);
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

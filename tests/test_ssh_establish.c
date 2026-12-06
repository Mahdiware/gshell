/* Focused tests for SSH channel establishment timeout handling.
 *
 * libssh2 calls are replaced at link time (--wrap) so the real ssh_client.c
 * code runs against a scripted, non-blocking "server".  A fake monotonic
 * clock advances only when wait_socket_fd() polls, which makes the 30-second
 * establishment budget deterministic and fast to test. */
#include <errno.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../src/session/ssh_client.h"
#include "../src/utils/util.h"

static int failures = 0;
static int checks = 0;

#define CHECK(cond, ...) do { \
    checks++; \
    if (!(cond)) { \
        failures++; \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
    } \
} while (0)

typedef struct {
    long long now_ms;
    int open_eagain, open_fail;
    int exec_eagain, exec_fail;
    int last_errno;
    int open_calls, exec_calls, poll_calls, poll_events, block_directions;
    int free_attempts, free_success, free_eagain;
    int disconnect_calls, session_free_calls;
} Fake;

static Fake fx;
static char fake_session[64];
static char fake_channel[64];

static void fake_reset(void)
{
    memset(&fx, 0, sizeof(fx));
    fx.last_errno = LIBSSH2_ERROR_NONE;
    fx.block_directions = LIBSSH2_SESSION_BLOCK_INBOUND;
}

static SSHClient fake_client(void)
{
    SSHClient c;
    c.session = (LIBSSH2_SESSION *)(void *)fake_session;
    c.sock = (libssh2_socket_t)123;
    return c;
}

/* --- link-time fakes ------------------------------------------------- */

int __real_clock_gettime(clockid_t id, struct timespec *ts);
int __wrap_clock_gettime(clockid_t id, struct timespec *ts)
{
    if (id == CLOCK_MONOTONIC) {
        ts->tv_sec = (time_t)(fx.now_ms / 1000);
        ts->tv_nsec = (long)((fx.now_ms % 1000) * 1000000L);
        return 0;
    }
    return __real_clock_gettime(id, ts);
}

static int fake_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
    if (fds && nfds > 0) fx.poll_events = fds[0].events;
    fx.poll_calls++;
    if (timeout > 0) fx.now_ms += timeout;
    return 0;   /* server never becomes readable: every step is EAGAIN */
}

int __real_poll(struct pollfd *fds, nfds_t nfds, int timeout);
int __wrap_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
    return fake_poll(fds, nfds, timeout);
}

/* Optimized builds (including the sanitizer build) replace poll() with its
 * fortified variant, so that symbol needs the same fake. */
int __real___poll_chk(struct pollfd *fds, nfds_t nfds, int timeout,
                      size_t fdslen);
int __wrap___poll_chk(struct pollfd *fds, nfds_t nfds, int timeout,
                      size_t fdslen)
{
    (void)fdslen;
    return fake_poll(fds, nfds, timeout);
}

LIBSSH2_CHANNEL *__wrap_libssh2_channel_open_ex(LIBSSH2_SESSION *s,
                                                 const char *type,
                                                 unsigned int type_len,
                                                 unsigned int window_size,
                                                 unsigned int packet_size,
                                                 const char *msg,
                                                 unsigned int msg_len)
{
    (void)s; (void)type; (void)type_len; (void)window_size;
    (void)packet_size; (void)msg; (void)msg_len;
    fx.open_calls++;
    if (fx.open_eagain > 0) {
        fx.open_eagain--;
        fx.last_errno = LIBSSH2_ERROR_EAGAIN;
        return NULL;
    }
    if (fx.open_fail) {
        fx.last_errno = LIBSSH2_ERROR_CHANNEL_FAILURE;
        return NULL;
    }
    fx.last_errno = LIBSSH2_ERROR_NONE;
    return (LIBSSH2_CHANNEL *)(void *)fake_channel;
}

int __wrap_libssh2_session_block_directions(LIBSSH2_SESSION *s)
{
    (void)s;
    return fx.block_directions;
}

int __wrap_libssh2_session_last_errno(LIBSSH2_SESSION *s)
{
    (void)s;
    return fx.last_errno;
}

int __wrap_libssh2_session_last_error(LIBSSH2_SESSION *s, char **msg,
                                      int *len, int want_buf)
{
    (void)s; (void)want_buf;
    if (msg) *msg = (char *)"scripted libssh2 error";
    if (len) *len = (int)strlen("scripted libssh2 error");
    return fx.last_errno;
}

int __wrap_libssh2_channel_process_startup(LIBSSH2_CHANNEL *ch,
                                           const char *request,
                                           unsigned int request_len,
                                           const char *cmd,
                                           unsigned int cmd_len)
{
    (void)ch; (void)request; (void)request_len; (void)cmd; (void)cmd_len;
    fx.exec_calls++;
    if (fx.exec_eagain > 0) {
        fx.exec_eagain--;
        fx.last_errno = LIBSSH2_ERROR_EAGAIN;
        return LIBSSH2_ERROR_EAGAIN;
    }
    if (fx.exec_fail) {
        fx.last_errno = LIBSSH2_ERROR_CHANNEL_FAILURE;
        return LIBSSH2_ERROR_CHANNEL_FAILURE;
    }
    fx.last_errno = LIBSSH2_ERROR_NONE;
    return 0;
}

int __wrap_libssh2_channel_free(LIBSSH2_CHANNEL *ch)
{
    (void)ch;
    fx.free_attempts++;
    if (fx.free_eagain > 0) {
        fx.free_eagain--;
        return LIBSSH2_ERROR_EAGAIN;   /* channel is still allocated */
    }
    fx.free_success++;
    return 0;
}

ssize_t __wrap_libssh2_channel_read_ex(LIBSSH2_CHANNEL *ch, int stream,
                                       char *buf, size_t len)
{
    (void)ch; (void)stream; (void)buf; (void)len;
    return -1;   /* no output, immediate end of stream */
}

int __wrap_libssh2_channel_eof(LIBSSH2_CHANNEL *ch)
{
    (void)ch;
    return 1;
}

int __wrap_libssh2_channel_get_exit_status(LIBSSH2_CHANNEL *ch)
{
    (void)ch;
    return 0;
}

int __wrap_libssh2_session_disconnect_ex(LIBSSH2_SESSION *s, int reason,
                                         const char *msg, const char *lang)
{
    (void)s; (void)reason; (void)msg; (void)lang;
    fx.disconnect_calls++;
    return 0;
}

int __wrap_libssh2_session_free(LIBSSH2_SESSION *s)
{
    (void)s;
    fx.session_free_calls++;
    return 0;
}

/* --- cases ----------------------------------------------------------- */

static void test_channel_open(void)
{
    SSHClient c = fake_client();

    /* EAGAIN is retried with short polls, then succeeds. */
    fake_reset();
    fx.open_eagain = 3;
    CHECK(ssh_new_channel(&c) != NULL, "channel open succeeded after EAGAIN retries");
    CHECK(fx.open_calls == 4 && fx.poll_calls == 3,
          "open attempts/polls: %d/%d", fx.open_calls, fx.poll_calls);
    CHECK(fx.poll_events == POLLIN, "wait follows libssh2 blocked direction: %d",
          fx.poll_events);

    /* A blocked write waits for POLLOUT, not a writable-socket busy spin. */
    fake_reset();
    fx.block_directions = LIBSSH2_SESSION_BLOCK_OUTBOUND;
    fx.open_eagain = 1;
    CHECK(ssh_new_channel(&c) != NULL, "channel open after outbound wait");
    CHECK(fx.poll_events == POLLOUT, "outbound wait uses POLLOUT: %d", fx.poll_events);

    /* A real open failure is returned immediately; no pointless polling. */
    fake_reset();
    fx.open_fail = 1;
    CHECK(ssh_new_channel(&c) == NULL, "channel open failure");
    CHECK(fx.open_calls == 1 && fx.poll_calls == 0,
          "failure attempts/polls: %d/%d", fx.open_calls, fx.poll_calls);

    /* Endless EAGAIN is stopped by the establishment budget. */
    fake_reset();
    fx.open_eagain = 1000000;
    CHECK(ssh_new_channel(&c) == NULL, "channel open EAGAIN times out");
    CHECK(fx.open_calls == 301 && fx.poll_calls == 300,
          "bounded open attempts/polls: %d/%d", fx.open_calls, fx.poll_calls);
    CHECK(fx.now_ms == 30000, "open timeout used a 30s monotonic budget: %lld", fx.now_ms);
    CHECK(strstr(gs_error(), "timed out") != NULL, "open timeout reported: %s", gs_error());
    CHECK(fx.disconnect_calls == 0 && fx.session_free_calls == 0,
          "open timeout does not tear down the authenticated session");
}

static void test_exec_establishment(void)
{
    SSHClient c = fake_client();
    char *out = NULL;

    /* EAGAIN repetition before exec succeeds. */
    fake_reset();
    fx.exec_eagain = 5;
    CHECK(ssh_capture(&c, "uptime", &out) == 0, "exec succeeded after EAGAIN retries");
    CHECK(fx.exec_calls == 6 && fx.poll_calls == 5 && fx.free_success == 1,
          "exec retries/polls/release: %d/%d/%d",
          fx.exec_calls, fx.poll_calls, fx.free_success);
    free(out);
    out = NULL;

    /* A hard exec error releases the channel once, keeps the session. */
    fake_reset();
    fx.exec_fail = 1;
    CHECK(ssh_capture(&c, "uptime", &out) != 0, "exec failure reported");
    CHECK(fx.free_success == 1 && fx.free_attempts == 1,
          "exec failure releases the channel: %d/%d", fx.free_success, fx.free_attempts);
    CHECK(fx.disconnect_calls == 0 && fx.session_free_calls == 0,
          "exec failure does not tear down the session");
    free(out);
    out = NULL;

    /* Endless EAGAIN on exec: bounded, channel released, session intact. */
    fake_reset();
    fx.exec_eagain = 1000000;
    CHECK(ssh_capture(&c, "uptime", &out) != 0, "exec EAGAIN times out");
    CHECK(fx.exec_calls == 301 && fx.poll_calls == 300,
          "bounded exec attempts/polls: %d/%d", fx.exec_calls, fx.poll_calls);
    CHECK(fx.free_success == 1, "exec timeout releases the allocated channel");
    CHECK(fx.disconnect_calls == 0 && fx.session_free_calls == 0,
          "exec timeout does not disconnect or free the session");
    free(out);
    out = NULL;

    /* The same authenticated connection executes a keep-alive command
     * successfully after the establishment timeout. */
    fx.exec_eagain = 0;
    out = NULL;
    CHECK(ssh_capture(&c, "uptime", &out) == 0,
          "subsequent keep-alive command succeeds on the same session");
    CHECK(out != NULL && fx.free_success == 2,
          "subsequent command produced output and released its channel");
    CHECK(fx.disconnect_calls == 0 && fx.session_free_calls == 0,
          "session still usable after timeout");
    free(out);
    out = NULL;

    /* libssh2_channel_free() itself can return EAGAIN; cleanup retries. */
    fake_reset();
    fx.exec_eagain = 1000000;
    fx.free_eagain = 3;
    CHECK(ssh_capture(&c, "uptime", &out) != 0, "exec timeout with EAGAIN on free");
    CHECK(fx.free_attempts == 4 && fx.free_success == 1,
          "channel release retried EAGAIN until success: %d/%d",
          fx.free_attempts, fx.free_success);
    CHECK(fx.disconnect_calls == 0 && fx.session_free_calls == 0,
          "EAGAIN cleanup leaves the session intact");
    free(out);
}

int main(void)
{
    test_channel_open();
    test_exec_establishment();
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}

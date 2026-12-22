#include "persistent.h"

#include "../utils/util.h"

#include <errno.h>
#include <stdarg.h>
#include <time.h>
#include <unistd.h>

/* Retry delays are tunable for tests and slow networks without introducing a
 * new configuration file or format. */
#define GS_PERSIST_BASE_MS       2000
#define GS_PERSIST_MAX_MS        30000
#define GS_PERSIST_MIN_MS        1
#define GS_PERSIST_HARD_MAX_MS   600000

/* SIGINT/SIGTERM/SIGHUP are deliberately NOT intercepted here.  The CLI's
 * progress_signal handler (installed by ui_init()) clears the progress line
 * and re-raises with SIG_DFL so Ctrl+C terminates immediately with status 130
 * during connect, authentication, Cloud Shell startup or retry backoff --
 * identically to `gshell` without -p.  A deferred flag handler would be
 * ignored by the blocking HTTP/retry/sleep loops in cloud_prepare(). */
static int persist_in_progress = 0;

void persistent_status(FILE *out, const char *fmt, ...)
{
    if (!out || !fmt) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(out, fmt, ap);
    va_end(ap);
    fputc('\n', out);
    fflush(out);
}

static int contains_any(const char *msg, const char *const *needles, size_t n)
{
    if (!msg) return 0;
    char *lower = gs_lower_copy(msg);
    int hit = 0;
    for (size_t i = 0; i < n && !hit; i++) {
        if (needles[i] && strstr(lower, needles[i]) != NULL) hit = 1;
    }
    free(lower);
    return hit;
}

int persistent_error_permanent(const char *msg)
{
    static const char *const permanent[] = {
        "not authenticated", "authentication failed", "authentication expired",
        "public key authentication failed", "invalid_grant", "revoked",
        "account mismatch", "quota exceeded", "tls certificate verification failed",
        "permission denied", "no google accounts", "interrupted by signal",
        "unknown flag", "invalid project", "http 401", "http 403"
    };
    return contains_any(msg, permanent, sizeof(permanent) / sizeof(permanent[0]));
}

int persistent_disconnect_error(const char *msg)
{
    if (!msg || !*msg) return 0;
    static const char *const disconnect[] = {
        "ssh", "connection lost", "disconnected", "connection reset",
        "network", "timed out", "timeout", "i/o error", "broken pipe",
        "connection refused", "failed to open ssh session"
    };
    static const char *const local[] = {
        "interrupted by signal", "process exited with status",
        "invalid keep-alive", "authentication", "permission denied"
    };
    /* A clean local cancellation or a remote command's own exit status is not
     * an SSH transport failure, even when the message mentions "connection". */
    if (contains_any(msg, local, sizeof(local) / sizeof(local[0]))) return 0;
    return contains_any(msg, disconnect, sizeof(disconnect) / sizeof(disconnect[0]));
}

static long long env_ms(const char *name, long long def, long long lo, long long hi)
{
    const char *v = getenv(name);
    if (!v || !*v) return def;
    char *end = NULL;
    errno = 0;
    long long n = strtoll(v, &end, 10);
    if (errno != 0 || !end || *end != '\0' || n < lo || n > hi) return def;
    return n;
}

static long long backoff_ms(long long base, long long cap, int attempt)
{
    long long d = base;
    for (int i = 1; i < attempt && d < cap; i++) {
        if (d > cap / 2) { d = cap; break; }
        d *= 2;
    }
    return d > cap ? cap : d;
}

/* Sleep for the backoff delay.  SIGINT terminates the process via the CLI's
 * progress_signal handler instead of being swallowed as an EINTR here. */
static void sleep_retry(long long ms)
{
    while (ms > 0) {
        long long slice = ms > 200 ? 200 : ms;
        struct timespec req = { slice / 1000, (long)(slice % 1000) * 1000000L };
        struct timespec rem;
        if (nanosleep(&req, &rem) != 0) {
            if (errno == EINTR) {
                ms -= slice - (rem.tv_sec * 1000 + rem.tv_nsec / 1000000);
                continue;
            }
            return;
        }
        ms -= slice;
    }
}

int persistent_session_run(const PersistentCallbacks *cb)
{
    if (!cb || !cb->connect || !cb->run) {
        gs_error_set("invalid persistent session callbacks");
        return -1;
    }
    if (persist_in_progress) {
        gs_error_set("a persistent session is already active");
        return -1;
    }
    persist_in_progress = 1;

    long long base = env_ms("GSHELL_RECONNECT_BASE_MS", GS_PERSIST_BASE_MS,
                            GS_PERSIST_MIN_MS, GS_PERSIST_HARD_MAX_MS);
    long long cap = env_ms("GSHELL_RECONNECT_MAX_MS", GS_PERSIST_MAX_MS,
                           base, GS_PERSIST_HARD_MAX_MS);
    FILE *out = cb->status_out ? cb->status_out : stderr;
    int attempt = 0;
    int rc = -1;

    for (;;) {
        SSHClient ssh;
        memset(&ssh, 0, sizeof(ssh));
        int crc = cb->connect(cb->ctx, &ssh);
        char *reason = gs_strdup(gs_error());

        if (crc == 0) {
            /* Backoff resets whenever a fresh connection is established, so
             * long-lived sessions never accumulate a huge retry delay. */
            attempt = 0;
            int rrc = cb->run(cb->ctx, &ssh);
            ssh_close(&ssh);
            if (rrc == GS_PERSISTENT_RECONNECT) {
                free(reason);
                reason = gs_strdup(gs_error());
            } else {
                free(reason);
                rc = rrc;
                break;
            }
        } else {
            ssh_close(&ssh);
        }

        if (persistent_error_permanent(reason)) {
            gs_error_set("persistent connection stopped: %s", reason);
            free(reason);
            rc = -1;
            break;
        }

        attempt++;
        long long delay = backoff_ms(base, cap, attempt);
        long long secs = (delay + 999) / 1000;
        if (secs < 1) secs = 1;
        persistent_status(out,
                          "Persistent connection interrupted (%s); reconnecting in %llds (attempt %d)...",
                          reason && *reason ? reason : "SSH disconnection", secs, attempt);
        free(reason);
        sleep_retry(delay);
    }

    persist_in_progress = 0;
    return rc;
}

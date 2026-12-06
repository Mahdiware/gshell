#include "keep_alive.h"

#include <limits.h>
#include <stdint.h>

/* A stuck command must never hold the interactive loop hostage. */
#define KA_EXEC_TIMEOUT_MS GS_KA_STAGE_TIMEOUT_MS
/* Bound the work done for one channel per poll so the terminal stays live. */
#define KA_DRAIN_ROUNDS 32

struct KeepAlive {
    char *command;
    long long interval_ms;
    long long next_ms;
    long long start_ms;
    int active;
    void *ch;
    KeepAliveIO io;
    int verbose;
};

static long long sat_add(long long a, long long b)
{
    if (a > LLONG_MAX - b) return LLONG_MAX;
    return a + b;
}

static void ka_log(KeepAlive *ka, const char *msg)
{
    if (ka && ka->verbose && ka->io.log) ka->io.log(ka->io.ctx, msg);
}

int keep_alive_parse_interval(const char *text, long long *out_seconds)
{
    if (!out_seconds) return -1;
    if (!text || !*text) {
        gs_error_set("invalid interval \"%s\": expected a positive number with an optional s, m or h suffix",
                     text ? text : "");
        return -1;
    }

    size_t i = 0;
    int have_digit = 0;
    unsigned long long value = 0;
    while (text[i] >= '0' && text[i] <= '9') {
        have_digit = 1;
        unsigned digit = (unsigned)(text[i] - '0');
        if (value > (ULLONG_MAX - digit) / 10ULL) {
            gs_error_set("invalid interval \"%s\": value is too large", text);
            return -1;
        }
        value = value * 10ULL + digit;
        i++;
    }
    if (!have_digit) {
        gs_error_set("invalid interval \"%s\": expected a positive number with an optional s, m or h suffix",
                     text);
        return -1;
    }

    char unit = text[i];
    unsigned long long mult;
    if (unit == 's' || unit == '\0') mult = 1;
    else if (unit == 'm') mult = 60;
    else if (unit == 'h') mult = 3600;
    else {
        gs_error_set("invalid interval \"%s\": unit must be s, m or h", text);
        return -1;
    }
    if (unit != '\0') i++;
    if (text[i] != '\0') {
        gs_error_set("invalid interval \"%s\": unexpected characters after the unit", text);
        return -1;
    }
    if (value == 0) {
        gs_error_set("invalid interval \"%s\": interval must be greater than zero", text);
        return -1;
    }
    if (value > (unsigned long long)(LLONG_MAX / (long long)mult)) {
        gs_error_set("invalid interval \"%s\": value is too large", text);
        return -1;
    }

    *out_seconds = (long long)value * (long long)mult;
    return 0;
}

int keep_alive_validate_command(const char *command)
{
    if (!command || !*command) {
        gs_error_set("invalid keep-alive command: must not be empty");
        return -1;
    }
    size_t n = strlen(command);
    if (n > GS_KA_MAX_COMMAND) {
        gs_error_set("invalid keep-alive command: must be at most %d characters",
                     GS_KA_MAX_COMMAND);
        return -1;
    }
    int printable = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)command[i];
        if (c < 0x20 || c == 0x7f) {
            gs_error_set("invalid keep-alive command: control characters are not allowed");
            return -1;
        }
        if (c != ' ' && c != '\t') printable = 1;
    }
    if (!printable) {
        gs_error_set("invalid keep-alive command: must not be empty");
        return -1;
    }
    return 0;
}

void keep_alive_settings_init(KeepAliveSettings *s)
{
    memset(s, 0, sizeof(*s));
    s->command = gs_strdup(GS_KA_DEFAULT_COMMAND);
    s->interval_text = gs_strdup(GS_KA_DEFAULT_INTERVAL);
    s->interval = 600;
    s->valid = 1;
}

void keep_alive_settings_free(KeepAliveSettings *s)
{
    if (!s) return;
    free(s->command);
    free(s->interval_text);
    free(s->error);
    memset(s, 0, sizeof(*s));
}

int keep_alive_settings_validate(KeepAliveSettings *s)
{
    if (!s) return -1;
    free(s->error);
    s->error = NULL;
    s->valid = 0;
    s->interval = 0;

    if (keep_alive_validate_command(s->command) != 0) {
        s->error = gs_strdup(gs_error());
        return -1;
    }
    if (keep_alive_parse_interval(s->interval_text ? s->interval_text : "", &s->interval) != 0) {
        s->error = gs_strdup(gs_error());
        return -1;
    }
    s->valid = 1;
    return 0;
}

int keep_alive_resolve(const KeepAliveSettings *base, int cli_set,
                       long long cli_interval, KeepAliveSettings *out)
{
    if (!out) return -1;
    keep_alive_settings_init(out);
    if (base) {
        out->enabled = base->enabled;
        free(out->command);
        out->command = gs_strdup(base->command ? base->command : GS_KA_DEFAULT_COMMAND);
        free(out->interval_text);
        out->interval_text = gs_strdup(base->interval_text ? base->interval_text : GS_KA_DEFAULT_INTERVAL);
        out->interval = base->interval;
        out->valid = base->valid;
        if (base->error) out->error = gs_strdup(base->error);
    }
    if (cli_set) {
        /* A CLI interval wins for this run only; the stored JSON is untouched
         * and the configured command is still used. */
        char text[32];
        out->enabled = 1;
        out->interval = cli_interval;
        out->valid = 1;
        free(out->error);
        out->error = NULL;
        snprintf(text, sizeof(text), "%llds", cli_interval);
        free(out->interval_text);
        out->interval_text = gs_strdup(text);
    }
    return 0;
}

KeepAlive *keep_alive_new(const char *command, long long interval_seconds,
                          const KeepAliveIO *io, int verbose)
{
    if (!command || !*command || interval_seconds <= 0 || !io ||
        !io->channel_open || !io->channel_exec || !io->channel_read ||
        !io->channel_eof || !io->channel_exit_status || !io->channel_free ||
        !io->now_ms)
        return NULL;

    KeepAlive *ka = gs_malloc(sizeof(*ka));
    memset(ka, 0, sizeof(*ka));
    ka->command = gs_strdup(command);
    ka->io = *io;
    ka->verbose = verbose;
    ka->interval_ms = interval_seconds > LLONG_MAX / 1000LL
                        ? LLONG_MAX : interval_seconds * 1000LL;
    /* First execution happens one full interval after startup. */
    ka->next_ms = sat_add(io->now_ms(io->ctx), ka->interval_ms);
    ka->active = 1;
    return ka;
}

void keep_alive_stop(KeepAlive *ka)
{
    if (!ka) return;
    ka->active = 0;
    if (ka->ch) {
        ka->io.channel_free(ka->io.ctx, ka->ch);
        ka->ch = NULL;
    }
}

void keep_alive_free(KeepAlive *ka)
{
    if (!ka) return;
    keep_alive_stop(ka);
    free(ka->command);
    free(ka);
}

/* Drain one stream without ever waiting on a plain socket poll: the caller's
 * loop is polling both the SSH socket and stdin, so interactive input stays
 * responsive while a keep-alive command is finishing. */
static int ka_drain(KeepAlive *ka, int stream)
{
    char buf[4096];
    void *ch = ka->ch;
    for (int round = 0; round < KA_DRAIN_ROUNDS; round++) {
        long r = ka->io.channel_read(ka->io.ctx, ch, stream, buf, sizeof(buf));
        if (r > 0) continue;       /* output is intentionally discarded */
        if (r == -2) return 0;      /* would block: try again next poll */
        return 1;                   /* EOF or error */
    }
    return 0;
}

void keep_alive_poll(KeepAlive *ka)
{
    if (!ka || !ka->active) return;
    long long now = ka->io.now_ms(ka->io.ctx);

    if (ka->ch) {
        /* Drain first: libssh2 may still have the exit-status packet queued
         * behind data on either stream. */
        int done = ka_drain(ka, 0);
        if (!done) done = ka_drain(ka, 1);
        if (!done) done = ka->io.channel_eof(ka->io.ctx, ka->ch) ? 1 : 0;

        int timed_out = (now - ka->start_ms) >= KA_EXEC_TIMEOUT_MS;
        if (!done && !timed_out) return;

        int status = -1;
        if (done && !timed_out) status = ka->io.channel_exit_status(ka->io.ctx, ka->ch);
        if (ka->verbose) {
            char msg[160];
            if (timed_out) {
                snprintf(msg, sizeof(msg), "keep-alive: command timed out after %llds",
                         KA_EXEC_TIMEOUT_MS / 1000);
                ka_log(ka, msg);
            } else if (status == 0) {
                ka_log(ka, "keep-alive: command completed successfully");
            } else if (status > 0) {
                snprintf(msg, sizeof(msg), "keep-alive: command exited with status %d", status);
                ka_log(ka, msg);
            } else {
                ka_log(ka, "keep-alive: command failed (no exit status)");
            }
        }
        ka->io.channel_free(ka->io.ctx, ka->ch);
        ka->ch = NULL;
        /* Schedule from completion, not from the previous start, so a slow
         * command can never cause an immediate back-to-back execution. */
        long long end = ka->io.now_ms(ka->io.ctx);
        ka->next_ms = sat_add(end, ka->interval_ms);
        return;
    }

    if (now < ka->next_ms) return;

    void *ch = ka->io.channel_open(ka->io.ctx);
    if (!ch) {
        ka_log(ka, "keep-alive: failed to open remote channel");
        ka->next_ms = sat_add(now, ka->interval_ms);
        return;
    }
    if (ka->io.channel_exec(ka->io.ctx, ch, ka->command) != 0) {
        ka_log(ka, "keep-alive: failed to execute remote command");
        ka->io.channel_free(ka->io.ctx, ch);
        ka->next_ms = sat_add(now, ka->interval_ms);
        return;
    }
    ka->ch = ch;
    ka->start_ms = now;
    if (ka->verbose) {
        char msg[GS_KA_MAX_COMMAND + 64];
        snprintf(msg, sizeof(msg), "keep-alive: executing remote command: %s", ka->command);
        ka_log(ka, msg);
    }
}

int keep_alive_running(const KeepAlive *ka)
{
    return ka && ka->active && ka->ch ? 1 : 0;
}

long long keep_alive_interval(const KeepAlive *ka)
{
    return ka ? ka->interval_ms / 1000LL : 0;
}

const char *keep_alive_command(const KeepAlive *ka)
{
    return ka ? ka->command : NULL;
}

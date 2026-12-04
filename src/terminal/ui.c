#include "ui.h"

#include "tty.h"
#include "../utils/util.h"

#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <time.h>
#include <unistd.h>

static void fit_columns(const char *src, int max_cols, char *dst, size_t dstsz);

/* Signal-safe progress cleanup.  The handler only uses write(), then restores
 * the default disposition and re-raises so the exit status is unchanged. */
static volatile sig_atomic_t progress_active;
static volatile sig_atomic_t progress_tty;

static void progress_signal(int sig)
{
    if (progress_active && progress_tty) {
        static const char clear[] = "\r\033[K\033[?25h\n";
        ssize_t ignored = write(STDERR_FILENO, clear, sizeof(clear) - 1);
        (void)ignored;
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static struct sigaction old_int, old_term, old_hup;
static int signals_installed;

static void install_progress_signals(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = progress_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    if (sigaction(SIGINT, &sa, &old_int) == 0 &&
        sigaction(SIGTERM, &sa, &old_term) == 0 &&
        sigaction(SIGHUP, &sa, &old_hup) == 0)
        signals_installed = 1;
}

void ui_init(UI *u, int verbose, int no_color)
{
    memset(u, 0, sizeof(*u));
    u->verbose = verbose;
    u->no_color = no_color;
    const char *no_color_env = getenv("NO_COLOR");
    const char *term = getenv("TERM");
    u->color = !no_color && (!no_color_env || !*no_color_env) &&
               !(term && strcmp(term, "dumb") == 0);
    u->out_tty = isatty(STDOUT_FILENO);
    u->err_tty = isatty(STDERR_FILENO);
    pthread_mutex_init(&u->mu, NULL);
    if (!signals_installed) install_progress_signals();
}

void ui_destroy(UI *u)
{
    if (!u) return;
    progress_active = 0;
    if (signals_installed) {
        sigaction(SIGINT, &old_int, NULL);
        sigaction(SIGTERM, &old_term, NULL);
        sigaction(SIGHUP, &old_hup, NULL);
        signals_installed = 0;
    }
    pthread_mutex_destroy(&u->mu);
}

static void write_out(UI *u, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    pthread_mutex_lock(&u->mu);
    vfprintf(stdout, fmt, ap);
    pthread_mutex_unlock(&u->mu);
    va_end(ap);
    fflush(stdout);
}

static void write_err(UI *u, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    pthread_mutex_lock(&u->mu);
    vfprintf(stderr, fmt, ap);
    pthread_mutex_unlock(&u->mu);
    va_end(ap);
    fflush(stderr);
}

static const char *paint(UI *u, const char *code, const char *s, int tty)
{
    static __thread char buf[128];
    if (!u->color || !tty) return s;
    snprintf(buf, sizeof(buf), "\033[%sm%s\033[0m", code, s);
    return buf;
}

void ui_printf(UI *u, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    char *msg = NULL;
    if (vasprintf(&msg, fmt, ap) < 0) { va_end(ap); return; }
    va_end(ap);
    write_out(u, "%s", msg);
    free(msg);
}

void ui_successf(UI *u, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    char *msg = NULL;
    if (vasprintf(&msg, fmt, ap) < 0) { va_end(ap); return; }
    va_end(ap);

    char plain[4096], shown[4096];
    snprintf(plain, sizeof(plain), "✓ %s", msg);
    const char *line = plain;
    if (u->out_tty) {
        int cols = 80, rows = 24;
        if (tty_size(STDOUT_FILENO, &cols, &rows) == 0 && cols > 0) {
            fit_columns(plain, cols > 2 ? cols - 1 : 1, shown, sizeof(shown));
            line = shown;
        }
    }
    if (u->color && u->out_tty)
        write_out(u, "\033[32m%s\033[0m\n", line);
    else
        write_out(u, "%s\n", line);
    free(msg);
}

void ui_infof(UI *u, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    char *msg = NULL;
    if (vasprintf(&msg, fmt, ap) < 0) { va_end(ap); return; }
    va_end(ap);
    write_err(u, "%s\n", msg);
    free(msg);
}

void ui_verbosef(UI *u, const char *fmt, ...)
{
    if (!u || !u->verbose) return;
    va_list ap;
    va_start(ap, fmt);
    char *msg = NULL;
    if (vasprintf(&msg, fmt, ap) < 0) { va_end(ap); return; }
    va_end(ap);
    write_err(u, "%s\n", msg);
    free(msg);
}

void ui_warnf(UI *u, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    char *msg = NULL;
    if (vasprintf(&msg, fmt, ap) < 0) { va_end(ap); return; }
    va_end(ap);
    write_err(u, "%s %s\n", paint(u, "33", "!", u->err_tty), msg);
    free(msg);
}

void ui_errorf(UI *u, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    char *msg = NULL;
    if (vasprintf(&msg, fmt, ap) < 0) { va_end(ap); return; }
    va_end(ap);
    write_err(u, "%s %s\n", paint(u, "31", "✗", u->err_tty), msg);
    free(msg);
}

int ui_prompt(UI *u, const char *label, char **line)
{
    write_err(u, "%s", label);
    size_t cap = 256, n = 0;
    char *buf = gs_malloc(cap);
    int c, got = 0;
    while ((c = fgetc(stdin)) != EOF) {
        got = 1;
        if (c == '\n') break;
        if (n + 1 >= cap) { cap *= 2; buf = gs_realloc(buf, cap); }
        buf[n++] = (char)c;
    }
    if (!got && n == 0) { free(buf); return -1; }
    buf[n] = '\0';
    *line = gs_trim(buf);
    free(buf);
    (void)u;
    return 0;
}

/* ---------- single-owner progress line ---------- */
static const char *spin_frames[] = { "\342\240\217", "\342\240\233", "\342\240\271",
                                      "\342\240\274", "\342\240\266", "\342\240\247" };

static double elapsed(const Step *s)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)(now.tv_sec - s->start.tv_sec) +
           (double)(now.tv_nsec - s->start.tv_nsec) / 1e9;
}

/* Truncate to a number of terminal columns, counting UTF-8 characters (not
 * bytes) and appending an ellipsis when text does not fit.  The progress line
 * never wraps, even in a very narrow SSH terminal. */
static void fit_columns(const char *src, int max_cols, char *dst, size_t dstsz)
{
    if (max_cols < 1) max_cols = 1;
    size_t i = 0, o = 0;
    int cols = 0;
    while (src[i]) {
        unsigned char c = (unsigned char)src[i];
        size_t len = 1;
        if (c >= 0xF0) len = 4;
        else if (c >= 0xE0) len = 3;
        else if (c >= 0xC0) len = 2;
        size_t avail = strlen(src + i);
        if (len > avail) len = 1;
        if (cols + 1 >= max_cols && src[i + len]) {
            if (o + 4 < dstsz) {
                memcpy(dst + o, "\342\200\246", 3);
                o += 3;
            }
            break;
        }
        if (o + len + 4 >= dstsz) break;
        memcpy(dst + o, src + i, len);
        o += len;
        i += len;
        cols++;
    }
    dst[o] = '\0';
}

/* Called with s->mu held.  This and only this function writes the live line. */
static void render_step(Step *s)
{
    char raw[1024], shown[1024];
    int n;
    if (s->spinner)
        n = snprintf(raw, sizeof(raw), "%s %s...",
                     spin_frames[s->frame % 6], s->label);
    else
        n = snprintf(raw, sizeof(raw), "%s...", s->label);
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof(raw)) n = (int)sizeof(raw) - 1;
    if (s->status && *s->status)
        snprintf(raw + n, sizeof(raw) - (size_t)n, " %s", s->status);

    fit_columns(raw, s->cols > 2 ? s->cols - 1 : 1, shown, sizeof(shown));
    write_err(s->ui, "\r\033[K%s", shown);
}

static void *spin_thread(void *arg)
{
    Step *s = arg;
    for (;;) {
        struct timespec t = { 0, 100000000L };
        while (nanosleep(&t, &t) < 0 && errno == EINTR) { }
        pthread_mutex_lock(&s->mu);
        if (s->stop) { pthread_mutex_unlock(&s->mu); break; }
        s->frame++;
        render_step(s);
        pthread_mutex_unlock(&s->mu);
    }
    return NULL;
}

static Step *step_start(UI *u, const char *label, int spinner)
{
    Step *s = gs_malloc(sizeof(*s));
    memset(s, 0, sizeof(*s));
    s->ui = u;
    s->label = gs_strdup(label);
    clock_gettime(CLOCK_MONOTONIC, &s->start);
    s->active = 1;
    s->spinner = spinner;
    s->tty = u->err_tty;
    s->cols = 80;
    if (s->tty) {
        int cols = 80, rows = 24;
        if (tty_size(STDERR_FILENO, &cols, &rows) == 0 && cols > 0) s->cols = cols;
        if (s->spinner) {
            render_step(s);
            pthread_mutex_init(&s->mu, NULL);
            pthread_create(&s->thread, NULL, spin_thread, s);
        } else {
            pthread_mutex_init(&s->mu, NULL);
            render_step(s);
        }
    } else {
        pthread_mutex_init(&s->mu, NULL);
        write_err(u, "%s...\n", label);
    }
    if (s->tty) {
        progress_tty = 1;
        progress_active = 1;
    }
    return s;
}

Step *ui_step_start(UI *u, const char *label) { return step_start(u, label, 1); }
Step *ui_step_start_static(UI *u, const char *label) { return step_start(u, label, 0); }

void ui_step_update(Step *s, const char *status)
{
    if (!s) return;
    pthread_mutex_lock(&s->mu);
    if (!s->active) { pthread_mutex_unlock(&s->mu); return; }
    int changed = 1;
    if (status && s->status && strcmp(status, s->status) == 0) changed = 0;
    if (!s->tty) {
        /* Pipes and log files get ordinary line-based messages only. */
        if (changed && status && *status) write_err(s->ui, "%s\n", status);
    }
    if (changed) {
        free(s->status);
        s->status = status && *status ? gs_strdup(status) : NULL;
    }
    if (s->tty && changed) render_step(s);
    pthread_mutex_unlock(&s->mu);
}

void ui_step_clear_status(Step *s) { ui_step_update(s, NULL); }

void ui_step_finish(Step *s, int ok, const char *final_label)
{
    if (!s || !s->active) return;
    pthread_mutex_lock(&s->mu);
    s->active = 0;
    s->stop = 1;
    pthread_mutex_unlock(&s->mu);

    /* Join before the final write: the spinner can never draw afterwards. */
    if (s->tty && s->spinner) pthread_join(s->thread, NULL);
    progress_active = 0;
    progress_tty = 0;

    if (s->tty) {
        write_err(s->ui, "\r\033[K");
        if (final_label && *final_label) {
            char *d = ui_short_duration(elapsed(s));
            char plain[1024], shown[1024];
            snprintf(plain, sizeof(plain), "✓ %s (%s)", final_label, d);
            fit_columns(plain, s->cols > 2 ? s->cols - 1 : 1, shown, sizeof(shown));
            if (s->ui->color)
                write_err(s->ui, "\033[32m%s\033[0m\n", shown);
            else
                write_err(s->ui, "%s\n", shown);
            free(d);
        }
    } else {
        if (final_label && *final_label)
            write_err(s->ui, "%s\n", final_label);
        else
            write_err(s->ui, "%s\n", ok ? "done." : "failed.");
    }

    free(s->status);
    free(s->label);
    pthread_mutex_destroy(&s->mu);
    free(s);
}

void ui_step_done(Step *s)
{
    if (!s) return;
    /* Animated steps keep their familiar final line; static steps only clear
     * their line so the caller owns the permanent success message. */
    if (s->spinner) ui_step_finish(s, 1, s->label);
    else ui_step_finish(s, 1, NULL);
}

void ui_step_fail(Step *s) { ui_step_finish(s, 0, NULL); }

/* ---------- formatting ---------- */
char *ui_bytes(long long n)
{
    char buf[64];
    if (n < 1024) {
        snprintf(buf, sizeof(buf), "%lld B", n);
        return gs_strdup(buf);
    }
    double div = 1024.0;
    int exp = 0;
    for (double m = (double)n / 1024.0; m >= 1024.0; m /= 1024.0) { div *= 1024.0; exp++; }
    static const char units[] = "KMGTPE";
    snprintf(buf, sizeof(buf), "%.1f %cB", (double)n / div, units[exp]);
    return gs_strdup(buf);
}

char *ui_short_duration(double seconds)
{
    char buf[64];
    if (seconds < 1.0) return gs_strdup("<1s");
    if (seconds < 60.0) {
        snprintf(buf, sizeof(buf), "%.1fs", seconds);
        return gs_strdup(buf);
    }
    long minutes = (long)(seconds / 60.0);
    long sec = (long)((seconds - minutes * 60.0));
    if (minutes >= 60) {
        snprintf(buf, sizeof(buf), "%ldh%02ldm", minutes / 60, minutes % 60);
        return gs_strdup(buf);
    }
    snprintf(buf, sizeof(buf), "%ldm%02lds", minutes, sec);
    return gs_strdup(buf);
}

char *ui_human_duration(double seconds)
{
    char buf[64];
    if (seconds <= 0) return gs_strdup("expired");
    if (seconds < 60) return gs_strdup("less than a minute");
    if (seconds < 3600) {
        long m = (long)(seconds / 60.0);
        if (m == 1) return gs_strdup("1 minute");
        snprintf(buf, sizeof(buf), "%ld minutes", m);
        return gs_strdup(buf);
    }
    if (seconds < 48 * 3600) {
        long h = (long)(seconds / 3600.0);
        if (h == 1) return gs_strdup("1 hour");
        snprintf(buf, sizeof(buf), "%ld hours", h);
        return gs_strdup(buf);
    }
    long d = (long)(seconds / 86400.0);
    snprintf(buf, sizeof(buf), "%ld days", d);
    return gs_strdup(buf);
}

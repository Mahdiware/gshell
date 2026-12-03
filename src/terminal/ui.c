#include "ui.h"

#include "../utils/util.h"

#include <stdarg.h>
#include <time.h>
#include <unistd.h>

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
    write_out(u, "%s %s\n", paint(u, "32", "✓", u->out_tty), msg);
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

/* ---------- Step ---------- */
static const char *spin_frames[] = { "\342\240\217", "\342\240\233", "\342\240\271",
                                     "\342\240\274", "\342\240\266", "\342\240\247" };

static double elapsed(const Step *s)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)(now.tv_sec - s->start.tv_sec) +
           (double)(now.tv_nsec - s->start.tv_nsec) / 1e9;
}

static void *spin_thread(void *arg)
{
    Step *s = arg;
    for (int i = 1;; i++) {
        struct timespec t = { 0, 100000000L };
        nanosleep(&t, NULL);
        pthread_mutex_lock(&s->mu);
        if (s->stop) { pthread_mutex_unlock(&s->mu); break; }
        pthread_mutex_unlock(&s->mu);
        write_err(s->ui, "\r\033[K  %s %s...", spin_frames[i % 6], s->msg);
    }
    return NULL;
}

Step *ui_step_start(UI *u, const char *msg)
{
    Step *s = gs_malloc(sizeof(*s));
    memset(s, 0, sizeof(*s));
    s->ui = u;
    s->msg = gs_strdup(msg);
    clock_gettime(CLOCK_MONOTONIC, &s->start);
    s->active = 1;
    s->tty = u->err_tty;
    pthread_mutex_init(&s->mu, NULL);
    if (s->tty) {
        write_err(u, "  %s %s...", spin_frames[0], msg);
        pthread_create(&s->thread, NULL, spin_thread, s);
    } else {
        write_err(u, "%s...\n", msg);
    }
    return s;
}

static void step_finish(Step *s, int ok)
{
    if (!s || !s->active) return;
    s->active = 0;
    if (s->tty) {
        pthread_mutex_lock(&s->mu);
        s->stop = 1;
        pthread_mutex_unlock(&s->mu);
        pthread_join(s->thread, NULL);
        write_err(s->ui, "\r\033[K");
        if (ok) {
            char *d = ui_short_duration(elapsed(s));
            write_err(s->ui, "  \342\234\223 %s (%s)\n", s->msg, d);
            free(d);
        } else {
            char *d = ui_short_duration(elapsed(s));
            write_err(s->ui, "  %s %s (%s)\n", paint(s->ui, "31", "\342\234\227", 1), s->msg, d);
            free(d);
        }
    } else {
        write_err(s->ui, "%s\n", ok ? "done." : "failed.");
    }
    free(s->msg);
    pthread_mutex_destroy(&s->mu);
    free(s);
}

void ui_step_done(Step *s) { step_finish(s, 1); }
void ui_step_fail(Step *s) { step_finish(s, 0); }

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

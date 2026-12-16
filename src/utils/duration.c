#include "duration.h"

#include "util.h"

#include <time.h>

/* CLOCK_MONOTONIC is POSIX and available on Linux and Termux; unlike a
 * wall clock it is unaffected by NTP steps or timezone changes.  It needs no
 * service (systemd or otherwise) and no extra link-time dependency here. */
static struct timespec g_start;
static int g_started;
static int g_printed;

void gs_elapsed_start(void)
{
    if (g_started) return;
    if (clock_gettime(CLOCK_MONOTONIC, &g_start) != 0)
        memset(&g_start, 0, sizeof(g_start));
    g_started = 1;
}

void gs_session_timer_start(void)
{
    /* Always take a fresh timestamp: the session being timed starts now,
     * not when the process was launched.  Re-arming also makes the banner
     * available again for this session. */
    if (clock_gettime(CLOCK_MONOTONIC, &g_start) != 0)
        memset(&g_start, 0, sizeof(g_start));
    g_started = 1;
    g_printed = 0;
}

double gs_elapsed_seconds(void)
{
    struct timespec now;
    if (!g_started) gs_elapsed_start();
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0.0;

    time_t sec = now.tv_sec - g_start.tv_sec;
    long nanos = now.tv_nsec - g_start.tv_nsec;
    if (nanos < 0) { nanos += 1000000000L; sec--; }
    if (sec < 0) return 0.0;
    return (double)sec + (double)nanos / 1000000000.0;
}

static void append_unit(Str *s, long long value, const char *unit)
{
    if (s->len) str_append(s, " and ");
    str_appendf(s, "%lld %s%s", value, unit, value == 1 ? "" : "s");
}

char *gs_format_duration(double seconds)
{
    /* Whole seconds only: 0.9s is still "less than a second", and 1.0s is
     * exactly "1 second".  Clamp absurd values before converting to integer. */
    if (!(seconds >= 1.0)) return gs_strdup("Less than a second");
    if (seconds > 1e15) seconds = 1e15;
    long long total = (long long)seconds;

    long long days = total / 86400;
    total %= 86400;
    long long hours = total / 3600;
    total %= 3600;
    long long minutes = total / 60;
    long long secs = total % 60;

    Str s;
    str_init(&s);
    if (days) append_unit(&s, days, "day");
    if (hours) append_unit(&s, hours, "hour");
    if (minutes) append_unit(&s, minutes, "minute");
    if (secs) append_unit(&s, secs, "second");
    return str_take(&s);
}

void gs_print_elapsed(FILE *out)
{
    if (g_printed) return;
    g_printed = 1;
    if (!out) out = stderr;

    char *text = gs_format_duration(gs_elapsed_seconds());
    fprintf(out, "\342\234\224 GShell finished\nElapsed time: %s\n", text);
    fflush(out);
    free(text);
}

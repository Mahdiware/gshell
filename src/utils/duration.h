#ifndef GS_DURATION_H
#define GS_DURATION_H

#include "gshell.h"

/* Record a start time from a monotonic clock, if one is not set yet. */
void gs_elapsed_start(void);

/* Re-arm the timer for one interactive session.  This takes a fresh monotonic
 * timestamp and clears the one-shot completion banner, so each timed session
 * is measured on its own and reports exactly once. */
void gs_session_timer_start(void);

/* Seconds elapsed since the most recent start, clamped at zero. */
double gs_elapsed_seconds(void);

/* Human-readable duration (malloc'd): "Less than a second", "1 second",
 * "20 seconds", "2 minutes and 20 seconds", "1 day and 2 hours", ... */
char *gs_format_duration(double seconds);

/* Print the completion banner once.  A NULL stream means stderr; stderr keeps
 * machine-readable stdout (remote command output, completion scripts) clean. */
void gs_print_elapsed(FILE *out);

#endif /* GS_DURATION_H */

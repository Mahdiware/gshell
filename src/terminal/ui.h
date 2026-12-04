#ifndef GS_UI_H
#define GS_UI_H

#include "gshell.h"
#include <pthread.h>

typedef struct {
    int verbose;
    int no_color;
    int color;
    int out_tty;
    int err_tty;
    pthread_mutex_t mu;
} UI;

/*
 * A single progress line.  Exactly one component owns it: the Step (with its
 * spinner thread) is the only writer while it is active.  Retry status is
 * stored on the Step and rendered by that same owner, so retry text can never
 * be appended as a separate line or race with the spinner.
 */
typedef struct {
    UI *ui;
    char *label;
    char *status;
    struct timespec start;
    int active;
    int tty;
    int spinner;
    int cols;
    int frame;
    pthread_t thread;
    pthread_mutex_t mu;
    int stop;
} Step;

void ui_init(UI *u, int verbose, int no_color);
/* Release UI resources (including signal handlers installed by ui_init). */
void ui_destroy(UI *u);
void ui_printf(UI *u, const char *fmt, ...);
void ui_successf(UI *u, const char *fmt, ...);
void ui_infof(UI *u, const char *fmt, ...);
void ui_verbosef(UI *u, const char *fmt, ...);
void ui_warnf(UI *u, const char *fmt, ...);
void ui_errorf(UI *u, const char *fmt, ...);
/* Writes the label to stderr and reads one trimmed line from stdin. */
int ui_prompt(UI *u, const char *label, char **line);

/* Animated progress line (braille spinner). */
Step *ui_step_start(UI *u, const char *label);
/* Static progress line: label plus in-place status updates, no animation. */
Step *ui_step_start_static(UI *u, const char *label);
/* Replace the status suffix on the active line (NULL clears it). */
void ui_step_update(Step *s, const char *status);
void ui_step_clear_status(Step *s);
/* Stop the spinner, clear its line, then optionally print one final line. */
void ui_step_finish(Step *s, int ok, const char *final_label);
/* Convenience wrappers: animated steps print a final line, static steps only
 * clear their line so the caller can print the permanent result. */
void ui_step_done(Step *s);
void ui_step_fail(Step *s);

/* Formatting helpers (malloc'd results). */
char *ui_bytes(long long n);
char *ui_short_duration(double seconds);
char *ui_human_duration(double seconds);

#endif /* GS_UI_H */

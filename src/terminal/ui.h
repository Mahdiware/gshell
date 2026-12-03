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

typedef struct {
    UI *ui;
    char *msg;
    struct timespec start;
    int active;
    int tty;
    pthread_t thread;
    pthread_mutex_t mu;
    int stop;
} Step;

void ui_init(UI *u, int verbose, int no_color);
void ui_printf(UI *u, const char *fmt, ...);
void ui_successf(UI *u, const char *fmt, ...);
void ui_infof(UI *u, const char *fmt, ...);
void ui_verbosef(UI *u, const char *fmt, ...);
void ui_warnf(UI *u, const char *fmt, ...);
void ui_errorf(UI *u, const char *fmt, ...);
/* Writes the label to stderr and reads one trimmed line from stdin. */
int ui_prompt(UI *u, const char *label, char **line);

Step *ui_step_start(UI *u, const char *msg);
void ui_step_done(Step *s);
void ui_step_fail(Step *s);

/* Formatting helpers (malloc'd results). */
char *ui_bytes(long long n);
char *ui_short_duration(double seconds);
char *ui_human_duration(double seconds);

#endif /* GS_UI_H */

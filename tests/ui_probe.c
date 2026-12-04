/* Test-only driver for the single-owner progress renderer.
 *
 * It never touches the network or credentials.  PTY tests drive it at several
 * terminal widths to verify in-place retries, clearing, width limits and
 * non-TTY output.  This is not part of the gshell command interface.
 */
#include "../src/terminal/ui.h"
#include "../src/utils/util.h"

#include <stdlib.h>
#include <unistd.h>

static void usage(void)
{
    fprintf(stderr,
            "usage: ui_probe [--retries N] [--static] [--label TEXT] [--final TEXT] "
            "[--fail] [--signal] [--delay MS]\n");
}

int main(int argc, char **argv)
{
    int retries = 0, static_step = 0, fail = 0, wait_signal = 0, delay_ms = 120;
    const char *label = NULL, *final_label = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--retries") == 0 && i + 1 < argc) {
            retries = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--static") == 0) {
            static_step = 1;
        } else if (strcmp(argv[i], "--label") == 0 && i + 1 < argc) {
            label = argv[++i];
        } else if (strcmp(argv[i], "--final") == 0 && i + 1 < argc) {
            final_label = argv[++i];
        } else if (strcmp(argv[i], "--fail") == 0) {
            fail = 1;
        } else if (strcmp(argv[i], "--signal") == 0) {
            wait_signal = 1;
        } else if (strcmp(argv[i], "--delay") == 0 && i + 1 < argc) {
            delay_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--help") == 0) {
            usage();
            return 0;
        } else {
            usage();
            return 2;
        }
    }
    if (!label) label = static_step ? "Checking SSH connectivity" : "Starting Cloud Shell";

    UI ui;
    ui_init(&ui, 0, 0);
    Step *step = static_step ? ui_step_start_static(&ui, label) : ui_step_start(&ui, label);

    if (wait_signal) {
        for (;;) {
            struct timespec t = { 1, 0 };
            nanosleep(&t, NULL);
        }
    }

    for (int i = 1; i <= retries; i++) {
        char status[128];
        snprintf(status, sizeof(status), "retrying in %ds (attempt %d)", i, i + 1);
        ui_step_update(step, status);
        struct timespec t = { 0, (long)delay_ms * 1000000L };
        while (nanosleep(&t, &t) < 0) { }
    }

    if (fail) {
        ui_step_finish(step, 0, NULL);
    } else if (final_label) {
        ui_step_finish(step, 1, final_label);
    } else if (static_step) {
        ui_step_finish(step, 1, NULL);
        ui_successf(&ui, "Cloud Shell session established successfully.");
    } else {
        ui_step_done(step);
    }
    ui_destroy(&ui);
    return fail ? 1 : 0;
}

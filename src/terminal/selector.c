#include "selector.h"

#include "tty.h"

#include "../utils/util.h"

#include <errno.h>
#include <signal.h>
#include <sys/select.h>
#include <termios.h>
#include <unistd.h>

#define SELECTOR_FILTER_MAX 256
#define SELECTOR_KEY_TIMEOUT_MS 100
#define SELECTOR_ESC_TIMEOUT_MS 30
#define SELECTOR_DEFAULT_COLS 80
#define SELECTOR_DEFAULT_ROWS 24

/* Signal handlers only set flags: everything else (terminal restore, screen
 * cleanup) happens in the main loop, where it is safe to do I/O. */
static volatile sig_atomic_t selector_abort;
static volatile sig_atomic_t selector_resized;

static void selector_signal(int sig)
{
    if (sig == SIGWINCH) selector_resized = 1;
    else selector_abort = 1;
}

static int install_signals(struct sigaction *old_int, struct sigaction *old_term,
                           struct sigaction *old_hup, struct sigaction *old_winch)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = selector_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    return sigaction(SIGINT, &sa, old_int) == 0 &&
           sigaction(SIGTERM, &sa, old_term) == 0 &&
           sigaction(SIGHUP, &sa, old_hup) == 0 &&
           sigaction(SIGWINCH, &sa, old_winch) == 0 ? 0 : -1;
}

static void restore_signals(const struct sigaction *old_int,
                            const struct sigaction *old_term,
                            const struct sigaction *old_hup,
                            const struct sigaction *old_winch)
{
    sigaction(SIGINT, old_int, NULL);
    sigaction(SIGTERM, old_term, NULL);
    sigaction(SIGHUP, old_hup, NULL);
    sigaction(SIGWINCH, old_winch, NULL);
}

static int choose_default(char **items, size_t n, const char *default_email)
{
    if (default_email) {
        for (size_t i = 0; i < n; i++)
            if (gs_email_equal(items[i], default_email)) return (int)i;
    }
    return 0;
}

/* Read one byte, waiting at most timeout_ms. Returns 1 for a byte, 0 for a
 * timeout/EINTR, and -1 for EOF or a real read error. */
static int read_key(int timeout_ms, unsigned char *out)
{
    fd_set fds;
    struct timeval tv;
    FD_ZERO(&fds);
    FD_SET(STDIN_FILENO, &fds);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (long)(timeout_ms % 1000) * 1000;
    int ready = select(STDIN_FILENO + 1, &fds, NULL, NULL, &tv);
    if (ready < 0) return errno == EINTR ? 0 : -1;
    if (ready == 0) return 0;
    ssize_t got = read(STDIN_FILENO, out, 1);
    if (got == 1) return 1;
    if (got == 0) return -1;
    return errno == EINTR ? 0 : -1;
}

/* Rebuild the result list.  Results are the indices of *unique canonical*
 * identities that match the filter; the previously highlighted identity is
 * kept when it still matches, otherwise the first result is highlighted.
 * After this function there is either exactly one selected result or none. */
static void rebuild_results(char **items, size_t n, const char *filter,
                            size_t *filtered, size_t *nfiltered,
                            const char *keep, int *selected)
{
    const char *kept = (keep && *nfiltered && *selected >= 0 &&
                        *selected < (int)*nfiltered)
                           ? items[filtered[*selected]] : NULL;
    size_t count = 0;
    for (size_t i = 0; i < n; i++) {
        if (!gs_email_contains(items[i], filter)) continue;
        int duplicate = 0;
        for (size_t j = 0; j < count; j++) {
            if (gs_email_equal(items[filtered[j]], items[i])) { duplicate = 1; break; }
        }
        if (!duplicate) filtered[count++] = i;
    }
    *nfiltered = count;
    *selected = -1;
    if (kept) {
        for (size_t j = 0; j < count; j++) {
            if (gs_email_equal(items[filtered[j]], kept)) { *selected = (int)j; break; }
        }
    }
    if (*selected < 0 && count) *selected = 0;
}

/* Fit a line to the real terminal width, counting UTF-8 characters rather
 * than bytes so emails and prompts stay readable on narrow SSH terminals. */
static void fit_utf8(const char *src, int max_cols, char *dst, size_t dstsz)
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
            if (o + 4 < dstsz) { memcpy(dst + o, "\342\200\246", 3); o += 3; }
            break;
        }
        if (o + len + 4 >= dstsz) break;
        memcpy(dst + o, src + i, len);
        o += len; i += len; cols++;
    }
    dst[o] = '\0';
}

/* The chosen account is printed once, immediately above the next status line.
 * No indentation and no blank lines are left between selection and progress. */
static void print_answer(const char *question, const char *email)
{
    int cols = SELECTOR_DEFAULT_COLS, rows = SELECTOR_DEFAULT_ROWS;
    if (tty_size(STDOUT_FILENO, &cols, &rows) != 0) {
        cols = SELECTOR_DEFAULT_COLS;
    }
    char msg[1024], shown[1024];
    snprintf(msg, sizeof(msg), "? %s: %s", question, email);
    fit_utf8(msg, cols > 2 ? cols - 1 : 1, shown, sizeof(shown));
    printf("\r\033[2K%s\r\n", shown);
}

static void clear_previous_frame(int printed)
{
    if (printed <= 0) return;
    /* Move to the first line of the previous frame. */
    printf("\033[%dA", printed);

    /* Clear every line while keeping the cursor on the first line. */
    for (int i = 0; i < printed; i++) {
        printf("\r\033[2K");
        if (i + 1 < printed)
            printf("\033[1B");
    }
    /* Return to the first line and column zero. */
    printf("\033[%dA\r", printed - 1);
    fflush(stdout);
}

static void render_frame(const char *question, char **items, size_t *filtered,
                         size_t nfiltered, int selected, int start, int visible,
                         const char *filter, const char *default_email,
                         int cols, int *printed)
{
    clear_previous_frame(*printed);

    char *prompt = NULL;
    if (asprintf(&prompt, "? %s: %s  [Use arrows to move, type to filter]",
                 question, filter) < 0)
        prompt = gs_strdup("?");
    int limit = cols > 2 ? cols - 1 : 1;
    printf("\r\033[2K%.*s\n", limit, prompt);
    free(prompt);
    int lines = 1;

    for (int i = 0; i < visible; i++) {
        size_t idx = filtered[start + i];
        const char *mark = (start + i == selected) ? ">" : " ";
        const char *suffix = (default_email && gs_email_equal(items[idx], default_email))
                                 ? " (default)" : "";
        size_t suffix_len = strlen(suffix);
        int width = cols - 4 - (int)suffix_len; /* "> " + truncation marker */
        if (width < 1) width = 1;
        if (cols < 24) suffix_len = 0; /* very narrow terminal: omit suffix */
        size_t len = strlen(items[idx]);
        int take = len > (size_t)width ? width : (int)len;
        const char *ellipsis = len > (size_t)width ? "\342\200\246" : "";
        printf("\r\033[2K%s %.*s%.*s%s\n", mark, take, items[idx],
               (int)suffix_len, suffix, ellipsis);
        lines++;
    }
    if (nfiltered == 0) {
        const char *msg = "  No matching accounts - edit filter or press Ctrl+C";
        printf("\r\033[2K%.*s\n", limit, msg);
        lines++;
    }
    *printed = lines;
    fflush(stdout);
}

/* ---------- terminal picker ---------- */
static int terminal_select(const char *question, char **items, size_t n,
                           const char *default_email, int *out_index)
{
    struct termios old;
    struct sigaction old_int, old_term, old_hup, old_winch;
    int raw = 0, signals = 0;
    size_t *filtered = gs_malloc(n * sizeof(*filtered));
    size_t nfiltered = 0;
    char filter[SELECTOR_FILTER_MAX] = "";
    size_t filter_len = 0;
    int selected = -1, start = 0, printed = 0, rc = -1, dirty = 1;
    selector_abort = 0;
    selector_resized = 0;

    if (install_signals(&old_int, &old_term, &old_hup, &old_winch) == 0) signals = 1;
    if (tty_make_raw(STDIN_FILENO, &old) == 0) raw = 1;

    /* gh hides the cursor while it redraws the selector and shows it again
     * when it is done. This avoids a flashing caret inside the result list. */
    printf("\033[?25l\r");
    fflush(stdout);

    selected = choose_default(items, n, default_email);
    rebuild_results(items, n, filter, filtered, &nfiltered, items[selected], &selected);

    for (;;) {
        if (selector_abort) { rc = GS_ERR_CANCELLED; break; }
        if (selector_resized) { selector_resized = 0; dirty = 1; }

        if (dirty) {
            int cols = SELECTOR_DEFAULT_COLS, rows = SELECTOR_DEFAULT_ROWS;
            if (tty_size(STDIN_FILENO, &cols, &rows) != 0) {
                cols = SELECTOR_DEFAULT_COLS;
                rows = SELECTOR_DEFAULT_ROWS;
            }
            int max_visible = rows - 3;
            if (max_visible < 1) max_visible = 1;
            int visible = (int)nfiltered;
            if (visible > max_visible) visible = max_visible;
            if (selected < start) start = selected;
            if (selected >= start + visible) start = selected - visible + 1;
            if (start < 0) start = 0;
            selector_resized = 0;
            render_frame(question, items, filtered, nfiltered, selected, start,
                         visible, filter, default_email, cols, &printed);
            dirty = 0;
        }

        unsigned char c = 0;
        int got = read_key(SELECTOR_KEY_TIMEOUT_MS, &c);
        if (got < 0) { rc = GS_ERR_CANCELLED; break; }
        if (got == 0) continue; /* timeout: no output, no flicker */

        if (c == 3) { rc = GS_ERR_CANCELLED; break; }

        if (c == 27) {
            /* Arrow keys are ESC [ A/B (or ESC O A/B). A lone Escape cancels. */
            unsigned char next = 0, dir = 0;
            if (read_key(SELECTOR_ESC_TIMEOUT_MS, &next) == 1 &&
                (next == '[' || next == 'O')) {
                if (read_key(SELECTOR_ESC_TIMEOUT_MS, &dir) == 1) {
                    int old = selected;
                    if (dir == 'A' && selected > 0) selected--;
                    else if (dir == 'B' && selected + 1 < (int)nfiltered) selected++;
                    if (old != selected) dirty = 1;
                }
            } else {
                rc = GS_ERR_CANCELLED;
            }
            if (rc == GS_ERR_CANCELLED) break;
            continue;
        }

        if (c == '\r' || c == '\n') {
            if (nfiltered == 0) continue; /* let the user edit the filter */
            *out_index = (int)filtered[selected];
            rc = 0;
            break;
        }

        int changed = 0;
        if (c == 0x7f || c == 0x08) {
            if (filter_len) { filter[--filter_len] = '\0'; changed = 1; }
        } else if (c == 0x15) { /* Ctrl+U: clear the filter */
            if (filter_len) { filter_len = 0; filter[0] = '\0'; changed = 1; }
        } else if (c >= 0x20 && c < 0x7f) {
            if (filter_len + 1 < sizeof(filter)) {
                filter[filter_len++] = (char)c;
                filter[filter_len] = '\0';
                changed = 1;
            }
        }
        if (changed) {
            rebuild_results(items, n, filter, filtered, &nfiltered, NULL, &selected);
            start = 0;
            dirty = 1;
        }
    }

    /* Erase only the lines we own, then make the cursor visible again. */
    clear_previous_frame(printed);

    /* Restore terminal settings before printing the final message. */
    if (raw) {
        tty_restore(STDIN_FILENO, &old);
        raw = 0;
    }

    printf("\033[?25h\r");
    if (rc == 0)
        print_answer(question, items[*out_index]);
    else
        printf("Canceled.\r\n");

    fflush(stdout);
    free(filtered);

    if (signals)
        restore_signals(&old_int, &old_term, &old_hup, &old_winch);

    return rc;
}

/* ---------- non-interactive fallback (piped stdin) ---------- */
static int plain_select(const char *question, char **items, size_t n,
                        const char *default_email, int *out_index)
{
    printf("? %s:\n", question);
    int def = choose_default(items, n, default_email);
    size_t *unique = gs_malloc(n * sizeof(*unique));
    size_t nunique = 0;
    for (size_t i = 0; i < n; i++) {
        int dup = 0;
        for (size_t j = 0; j < nunique; j++)
            if (gs_email_equal(items[unique[j]], items[i])) { dup = 1; break; }
        if (!dup) unique[nunique++] = i;
    }
    for (size_t i = 0; i < nunique; i++)
        printf("  %zu) %s%s\n", i + 1, items[unique[i]],
               gs_email_equal(items[unique[i]], default_email) ? " (default)" : "");
    printf("Select [1-%zu]: ", nunique);
    fflush(stdout);

    char buf[256];
    if (!fgets(buf, sizeof(buf), stdin)) {
        fprintf(stderr, "Canceled.\n");
        free(unique);
        return GS_ERR_CANCELLED;
    }
    char *line = gs_trim(buf);
    int chosen = -1;
    if (!*line) {
        chosen = def;
    } else if (line[0] >= '0' && line[0] <= '9') {
        long num = strtol(line, NULL, 10);
        if (num >= 1 && num <= (long)nunique) chosen = (int)unique[num - 1];
    } else {
        for (size_t i = 0; i < nunique; i++) {
            if (gs_email_equal(items[unique[i]], line)) { chosen = (int)unique[i]; break; }
        }
    }
    free(line);
    free(unique);
    if (chosen < 0) {
        gs_error_set("invalid selection");
        return -1;
    }
    *out_index = chosen;
    printf("? %s: %s\n", question, items[chosen]);
    return 0;
}

int ui_select(const char *question, char **items, size_t n,
              const char *default_email, int *out_index)
{
    if (!items || n == 0 || !out_index) {
        gs_error_set("no accounts to choose from");
        return -1;
    }
    if (tty_isatty(STDIN_FILENO))
        return terminal_select(question, items, n, default_email, out_index);
    return plain_select(question, items, n, default_email, out_index);
}

#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static char error_buf[2048] = "";

void gs_error_set(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(error_buf, sizeof(error_buf), fmt, ap);
    va_end(ap);
}

void gs_error_clear(void) { error_buf[0] = '\0'; }
const char *gs_error(void) { return error_buf; }

void *gs_malloc(size_t n)
{
    void *p = malloc(n ? n : 1);
    if (!p) {
        fprintf(stderr, "gshell: out of memory\n");
        exit(1);
    }
    return p;
}

void *gs_realloc(void *p, size_t n)
{
    void *q = realloc(p, n ? n : 1);
    if (!q) {
        fprintf(stderr, "gshell: out of memory\n");
        exit(1);
    }
    return q;
}

char *gs_strdup(const char *s)
{
    if (!s) return NULL;
    size_t n = strlen(s);
    char *p = gs_malloc(n + 1);
    memcpy(p, s, n + 1);
    return p;
}

char *gs_strndup(const char *s, size_t n)
{
    char *p = gs_malloc(n + 1);
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

void gs_free_strv(char **v)
{
    if (!v) return;
    for (size_t i = 0; v[i]; i++) free(v[i]);
    free(v);
}

char *gs_strjoin(char **parts, size_t n, const char *sep)
{
    size_t total = 1, slen = strlen(sep);
    for (size_t i = 0; i < n; i++) total += strlen(parts[i]) + (i ? slen : 0);
    char *out = gs_malloc(total);
    out[0] = '\0';
    for (size_t i = 0; i < n; i++) {
        if (i) strcat(out, sep);
        strcat(out, parts[i]);
    }
    return out;
}

/* ---------- Str ---------- */
void str_init(Str *s) { s->data = NULL; s->len = 0; s->cap = 0; }
void str_free(Str *s) { free(s->data); s->data = NULL; s->len = s->cap = 0; }

static int str_grow(Str *s, size_t extra)
{
    if (s->cap - s->len > extra) return 0;
    size_t need = s->len + extra + 1;
    size_t cap = s->cap ? s->cap : 128;
    while (cap < need) cap *= 2;
    char *p = realloc(s->data, cap);
    if (!p) return -1;
    s->data = p;
    s->cap = cap;
    return 0;
}

int str_appendn(Str *s, const char *text, size_t n)
{
    if (str_grow(s, n) != 0) return -1;
    memcpy(s->data + s->len, text, n);
    s->len += n;
    s->data[s->len] = '\0';
    return 0;
}

int str_append(Str *s, const char *text)
{
    return str_appendn(s, text, strlen(text));
}

int str_appendf(Str *s, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    va_list copy;
    va_copy(copy, ap);
    int n = vsnprintf(NULL, 0, fmt, copy);
    va_end(copy);
    if (n < 0) { va_end(ap); return -1; }
    if (str_grow(s, (size_t)n) != 0) { va_end(ap); return -1; }
    vsnprintf(s->data + s->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    s->len += (size_t)n;
    return 0;
}

char *str_take(Str *s)
{
    if (!s->data) {
        char *empty = gs_strdup("");
        return empty;
    }
    char *p = s->data;
    s->data = NULL;
    s->len = s->cap = 0;
    return p;
}

/* ---------- StrVec ---------- */
void sv_init(StrVec *v) { v->items = NULL; v->n = 0; v->cap = 0; }
void sv_free(StrVec *v)
{
    for (size_t i = 0; i < v->n; i++) free(v->items[i]);
    free(v->items);
    v->items = NULL;
    v->n = v->cap = 0;
}

static int sv_grow(StrVec *v)
{
    if (v->n + 2 <= v->cap) return 0;
    size_t cap = v->cap ? v->cap * 2 : 8;
    char **p = realloc(v->items, cap * sizeof(*p));
    if (!p) return -1;
    v->items = p;
    v->cap = cap;
    return 0;
}

int sv_push_owned(StrVec *v, char *s)
{
    if (sv_grow(v) != 0) return -1;
    v->items[v->n++] = s;
    v->items[v->n] = NULL;
    return 0;
}

int sv_push(StrVec *v, const char *s) { return sv_push_owned(v, gs_strdup(s)); }

/* ---------- basic string helpers ---------- */
int gs_streq(const char *a, const char *b)
{
    if (!a || !b) return a == b;
    return strcmp(a, b) == 0;
}

int gs_startswith(const char *s, const char *prefix)
{
    return s && prefix && strncmp(s, prefix, strlen(prefix)) == 0;
}

int gs_endswith(const char *s, const char *suffix)
{
    if (!s || !suffix) return 0;
    size_t n = strlen(s), m = strlen(suffix);
    return n >= m && strcmp(s + n - m, suffix) == 0;
}

char *gs_trim(const char *s)
{
    if (!s) return NULL;
    const char *a = s;
    while (*a == ' ' || *a == '\t' || *a == '\n' || *a == '\r' || *a == '\v' || *a == '\f') a++;
    const char *b = a + strlen(a);
    while (b > a && (b[-1] == ' ' || b[-1] == '\t' || b[-1] == '\n' || b[-1] == '\r' ||
                     b[-1] == '\v' || b[-1] == '\f')) b--;
    return gs_strndup(a, (size_t)(b - a));
}

/* ---------- account identity helpers ---------- */
/* Email comparisons ignore case and surrounding whitespace.  The registry,
 * the resolver and the selector all use these, so a duplicated or badly
 * spelled entry can never be rendered twice as two "different" accounts. */
static const char *email_trim_begin(const char *s)
{
    if (!s) return NULL;
    while (isspace((unsigned char)*s)) s++;
    return s;
}

static size_t email_trim_len(const char *s)
{
    const char *end;
    if (!s) return 0;
    end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1])) end--;
    return (size_t)(end - s);
}

static int email_char_equal(char a, char b)
{
    return tolower((unsigned char)a) == tolower((unsigned char)b);
}

int gs_email_equal(const char *a, const char *b)
{
    a = email_trim_begin(a);
    b = email_trim_begin(b);
    if (!a || !b) return 0;
    size_t na = email_trim_len(a), nb = email_trim_len(b);
    if (na != nb) return 0;
    for (size_t i = 0; i < na; i++)
        if (!email_char_equal(a[i], b[i])) return 0;
    return 1;
}

int gs_email_startswith(const char *s, const char *prefix)
{
    s = email_trim_begin(s);
    prefix = email_trim_begin(prefix);
    if (!s || !prefix) return 0;
    size_t ns = email_trim_len(s), np = email_trim_len(prefix);
    if (np > ns) return 0;
    for (size_t i = 0; i < np; i++)
        if (!email_char_equal(s[i], prefix[i])) return 0;
    return 1;
}

int gs_email_contains(const char *s, const char *needle)
{
    s = email_trim_begin(s);
    needle = email_trim_begin(needle);
    if (!s || !needle) return 0;
    size_t ns = email_trim_len(s), np = email_trim_len(needle);
    if (np == 0) return 1;
    if (np > ns) return 0;
    for (size_t i = 0; i + np <= ns; i++) {
        size_t j = 0;
        while (j < np && email_char_equal(s[i + j], needle[j])) j++;
        if (j == np) return 1;
    }
    return 0;
}

char *gs_email_key(const char *email)
{
    email = email_trim_begin(email);
    size_t n = email_trim_len(email);
    char *key = gs_malloc(n + 1);
    for (size_t i = 0; i < n; i++) key[i] = (char)tolower((unsigned char)email[i]);
    key[n] = '\0';
    return key;
}

char *gs_dirname(const char *path)
{
    if (!path || !*path) return gs_strdup(".");
    const char *slash = strrchr(path, '/');
    if (!slash) return gs_strdup(".");
    if (slash == path) return gs_strdup("/");
    size_t end = (size_t)(slash - path);
    while (end > 1 && path[end - 1] == '/') end--;
    return gs_strndup(path, end);
}

char *gs_basename(const char *path)
{
    if (!path || !*path) return gs_strdup(".");
    size_t n = strlen(path);
    while (n > 1 && path[n - 1] == '/') n--;
    const char *slash = memrchr(path, '/', n);
    if (!slash) return gs_strndup(path, n);
    if (slash + 1 >= path + n) return gs_strdup("/");
    return gs_strndup(slash + 1, (size_t)(path + n - slash - 1));
}

char *gs_join_path(const char *a, const char *b)
{
    if (!a || !*a) return gs_strdup(b ? b : "");
    if (!b || !*b) return gs_strdup(a);
    size_t alen = strlen(a), blen = strlen(b);
    int slash_a = a[alen - 1] == '/', slash_b = b[0] == '/';
    if (slash_a && slash_b) {
        char *out = gs_malloc(alen + blen);
        memcpy(out, a, alen);
        memcpy(out + alen, b + 1, blen - 1);
        out[alen + blen - 1] = '\0';
        return out;
    }
    if (!slash_a && !slash_b) {
        char *out = gs_malloc(alen + blen + 2);
        memcpy(out, a, alen);
        out[alen] = '/';
        memcpy(out + alen + 1, b, blen + 1);
        return out;
    }
    char *out = gs_malloc(alen + blen + 1);
    memcpy(out, a, alen);
    memcpy(out + alen, b, blen + 1);
    return out;
}

/* Compute filepath.Rel(base, target) for cleaned, slash-separated paths. */
char *gs_path_relative(const char *base, const char *target)
{
    StrVec bp = {0}, tp = {0};
    sv_init(&bp); sv_init(&tp);
    const char *p = base;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *e = strchr(p, '/');
        size_t n = e ? (size_t)(e - p) : strlen(p);
        if (!(n == 1 && p[0] == '.')) {
            char *part = gs_strndup(p, n);
            sv_push_owned(&bp, part);
        }
        p = e ? e + 1 : p + n;
    }
    p = target;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *e = strchr(p, '/');
        size_t n = e ? (size_t)(e - p) : strlen(p);
        if (!(n == 1 && strncmp(p, ".", 1) == 0)) {
            char *part = gs_strndup(p, n);
            sv_push_owned(&tp, part);
        }
        p = e ? e + 1 : p + n;
    }
    size_t common = 0;
    while (common < bp.n && common < tp.n && strcmp(bp.items[common], tp.items[common]) == 0) common++;
    Str out;
    str_init(&out);
    for (size_t i = common; i < bp.n; i++) {
        if (out.len) str_append(&out, "/");
        str_append(&out, "..");
    }
    for (size_t i = common; i < tp.n; i++) {
        if (out.len) str_append(&out, "/");
        str_append(&out, tp.items[i]);
    }
    if (!out.len) str_append(&out, ".");
    sv_free(&bp); sv_free(&tp);
    return str_take(&out);
}

char *gs_expand_user(const char *path)
{
    if (!path) return NULL;
    if (strcmp(path, "~") == 0 || strcmp(path, "~/") == 0) return gs_strdup("");
    if (gs_startswith(path, "~/")) {
        const char *home = getenv("HOME");
        if (!home) home = "";
        return gs_join_path(home, path + 2);
    }
    return gs_strdup(path);
}

int gs_ensure_dir(const char *path, mode_t mode)
{
    if (!path || !*path) return 0;
    char *copy = gs_strdup(path);
    for (char *p = copy + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(copy, mode) != 0 && errno != EEXIST) {
                gs_error_set("failed to create directory %s: %s", copy, strerror(errno));
                free(copy);
                return -1;
            }
            *p = '/';
        }
    }
    if (mkdir(copy, mode) != 0 && errno != EEXIST) {
        gs_error_set("failed to create directory %s: %s", copy, strerror(errno));
        free(copy);
        return -1;
    }
    /* Only tighten the requested directory, not existing parent directories
     * that may legitimately have different permissions. */
    if (chmod(copy, mode) != 0) {
        gs_error_set("failed to set permissions on %s: %s", copy, strerror(errno));
        free(copy);
        return -1;
    }
    free(copy);
    return 0;
}

int gs_ensure_dir_nofollow(const char *path, mode_t mode)
{
    if (!path || !*path) return 0;
    char *copy = gs_strdup(path);
    for (char *p = copy + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            struct stat st;
            if (lstat(copy, &st) == 0) {
                if (!S_ISDIR(st.st_mode)) {
                    gs_error_set("refusing symlink/non-directory in path: %s", copy);
                    free(copy);
                    return -1;
                }
            } else if (errno != ENOENT) {
                gs_error_set("failed to inspect directory %s: %s", copy, strerror(errno));
                free(copy);
                return -1;
            } else if (mkdir(copy, mode) != 0) {
                gs_error_set("failed to create directory %s: %s", copy, strerror(errno));
                free(copy);
                return -1;
            }
            *p = '/';
        }
    }
    struct stat st;
    if (lstat(copy, &st) == 0) {
        if (!S_ISDIR(st.st_mode)) {
            gs_error_set("refusing symlink/non-directory in path: %s", copy);
            free(copy);
            return -1;
        }
    } else if (errno != ENOENT) {
        gs_error_set("failed to inspect directory %s: %s", copy, strerror(errno));
        free(copy);
        return -1;
    } else if (mkdir(copy, mode) != 0) {
        gs_error_set("failed to create directory %s: %s", copy, strerror(errno));
        free(copy);
        return -1;
    }
    /* chmod() follows symlinks, but lstat() above established that the final
     * component is a real directory. */
    if (chmod(copy, mode) != 0) {
        gs_error_set("failed to set permissions on %s: %s", copy, strerror(errno));
        free(copy);
        return -1;
    }
    free(copy);
    return 0;
}

#ifndef O_DIRECTORY
#define O_DIRECTORY 0
#endif

static int write_fd(int fd, const char *data, mode_t mode, int force_mode)
{
    if (fd < 0 || !data) {
        gs_error_set("invalid file descriptor or contents");
        return -1;
    }
    /* open() only applies mode to a newly created file. Re-apply it for
     * credentials so a previously loose file cannot keep its old permissions.
     * Ordinary files keep the mode filtered by the process umask. */
    if (force_mode && fchmod(fd, mode) != 0) {
        gs_error_set("failed to set permissions: %s", strerror(errno));
        return -1;
    }
    size_t left = strlen(data);
    while (left) {
        ssize_t n = write(fd, data, left);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            gs_error_set("failed to write file: %s", strerror(errno));
            return -1;
        }
        data += n;
        left -= (size_t)n;
    }
    /* Without this, a rename can be durable while its contents are not. */
    if (fsync(fd) != 0) {
        gs_error_set("failed to sync file: %s", strerror(errno));
        return -1;
    }
    return 0;
}

int gs_write_fd_private(int fd, const char *data, mode_t mode)
{
    return write_fd(fd, data, mode, 1);
}

static int write_file_mode(const char *path, const char *data, mode_t mode,
                           int force_mode, int nofollow)
{
    if (!path || !*path || !data) {
        gs_error_set("invalid file path or contents");
        return -1;
    }
    int flags = O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC;
    if (nofollow) flags |= O_NOFOLLOW;
    int fd = open(path, flags, mode);
    if (fd < 0) {
        if (errno == ELOOP)
            gs_error_set("refusing to write through a symlink: %s", path);
        else
            gs_error_set("failed to write file %s: %s", path, strerror(errno));
        return -1;
    }
    if (nofollow) {
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            gs_error_set("refusing to write to a non-regular file: %s", path);
            close(fd);
            return -1;
        }
    }
    int rc = write_fd(fd, data, mode, force_mode);
    if (close(fd) != 0 && rc == 0) {
        gs_error_set("failed to close %s: %s", path, strerror(errno));
        rc = -1;
    }
    return rc;
}

int gs_write_file_private(const char *path, const char *data, mode_t mode)
{
    return write_file_mode(path, data, mode, 1, 1);
}

int gs_write_file(const char *path, const char *data, mode_t mode)
{
    return write_file_mode(path, data, mode, 0, 0);
}

int gs_unlink_regular_file(const char *path)
{
    if (!path || !*path) {
        gs_error_set("invalid file path");
        return -1;
    }
    char *dir = gs_dirname(path);
    char *base = gs_basename(path);
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        int err = errno;
        free(dir);
        free(base);
        if (err == ENOENT) return 0;
        gs_error_set("failed to open directory for %s: %s", path, strerror(err));
        return -1;
    }
    struct stat st;
    int rc = 0;
    if (fstatat(dfd, base, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) {
            rc = 0;
        } else {
            gs_error_set("failed to inspect %s: %s", path, strerror(errno));
            rc = -1;
        }
    } else if (!S_ISREG(st.st_mode)) {
        gs_error_set("refusing to remove a non-regular file: %s", path);
        rc = -1;
    } else if (unlinkat(dfd, base, 0) != 0) {
        gs_error_set("failed to remove %s: %s", path, strerror(errno));
        rc = -1;
    }
    close(dfd);
    free(dir);
    free(base);
    return rc;
}

int gs_fsync_dir(const char *path)
{
    if (!path || !*path) { gs_error_set("invalid directory path"); return -1; }
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        gs_error_set("failed to open directory %s: %s", path, strerror(errno));
        return -1;
    }
    int rc = fsync(fd);
    int err = errno;
    close(fd);
    if (rc != 0) {
        gs_error_set("failed to sync directory %s: %s", path, strerror(err));
        return -1;
    }
    return 0;
}

/* Single-quote a string for a POSIX shell. An embedded quote is written as
 * the closing quote, an escaped literal quote, then a reopening quote. */
char *gs_shell_quote(const char *s)
{
    Str out;
    str_init(&out);
    str_append(&out, "'");
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            if (*p == '\'') str_append(&out, "'\\''");
            else str_appendn(&out, (const char *)p, 1);
        }
    }
    str_append(&out, "'");
    return str_take(&out);
}

/* ---------- encoding ---------- */
char *gs_url_encode(const char *s)
{
    Str out;
    str_init(&out);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
            (*p >= '0' && *p <= '9') || *p == '-' || *p == '_' || *p == '.' || *p == '~') {
            str_appendn(&out, (const char *)p, 1);
        } else if (*p == ' ') {
            str_append(&out, "+");
        } else {
            char esc[4];
            snprintf(esc, sizeof(esc), "%%%02X", *p);
            str_append(&out, esc);
        }
    }
    return str_take(&out);
}

char *gs_url_query_encode(const char *s)
{
    Str out;
    str_init(&out);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
            (*p >= '0' && *p <= '9') || *p == '-' || *p == '_' || *p == '.' || *p == '~') {
            str_appendn(&out, (const char *)p, 1);
        } else {
            char esc[4];
            snprintf(esc, sizeof(esc), "%%%02X", *p);
            str_append(&out, esc);
        }
    }
    return str_take(&out);
}

/* ---------- time ---------- */
time_t gs_parse_rfc3339(const char *s, int *has_value)
{
    if (has_value) *has_value = 0;
    if (!s) return 0;
    int year, mon, day, hour, min, sec;
    if (sscanf(s, "%d-%d-%dT%d:%d:%d", &year, &mon, &day, &hour, &min, &sec) != 6) return 0;
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    tm.tm_year = year - 1900;
    tm.tm_mon = mon - 1;
    tm.tm_mday = day;
    tm.tm_hour = hour;
    tm.tm_min = min;
    tm.tm_sec = sec;
    time_t t = timegm(&tm);
    const char *fraction = strchr(s, '.');
    const char *zone = strchr(s, 'Z');
    if (!zone) {
        /* Look for +hh:mm or -hh:mm after the seconds. */
        const char *p = strchr(s + 10, '+');
        if (!p) p = strchr(s + 10, '-');
        zone = p;
    }
    if (zone && *zone == 'Z') {
        if (has_value) *has_value = 1;
    } else if (zone && (zone[0] == '+' || zone[0] == '-') && strlen(zone) >= 6) {
        int zh, zm;
        if (sscanf(zone + 1, "%d:%d", &zh, &zm) == 2) {
            long offset = (long)(zh * 3600 + zm * 60);
            if (zone[0] == '-') offset = -offset;
            t -= offset;
            if (has_value) *has_value = 1;
        }
    }
    (void)fraction;
    return t;
}

char *gs_format_rfc3339(time_t t, long nanos)
{
    struct tm tm;
    gmtime_r(&t, &tm);
    char buf[128];
    size_t n = strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &tm);
    if (nanos > 0) {
        char frac[64];
        snprintf(frac, sizeof(frac), ".%09ld", nanos);
        char *p = frac + strlen(frac) - 1;
        while (p > frac && *p == '0') p--;
        if (*p != '0') {
            size_t flen = (size_t)(p - frac) + 1;
            if (n + flen < sizeof(buf)) {
                memcpy(buf + n, frac, flen);
                n += flen;
                buf[n] = '\0';
            }
        }
    }
    strcat(buf, "Z");
    return gs_strdup(buf);
}

char *gs_format_token_time(time_t t, long nanos)
{
    /* Write RFC3339Nano in the local zone and trim trailing zeroes in the
     * fractional second. */
    struct tm tm;
    localtime_r(&t, &tm);
    char buf[160];
    size_t n = strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &tm);
    if (nanos > 0) {
        char frac[64];
        snprintf(frac, sizeof(frac), ".%09ld", nanos);
        char *p = frac + strlen(frac) - 1;
        while (p > frac && *p == '0') p--;
        size_t flen = (size_t)(p - frac) + 1;
        if (n + flen + 8 < sizeof(buf)) {
            memcpy(buf + n, frac, flen);
            n += flen;
            buf[n] = '\0';
        }
    }
    long off = tm.tm_gmtoff;
    if (off == 0) {
        strcat(buf, "Z");
    } else {
        char zone[48];
        snprintf(zone, sizeof(zone), "%c%02d:%02d", off < 0 ? '-' : '+',
                 (int)(labs(off) / 3600), (int)((labs(off) % 3600) / 60));
        strcat(buf, zone);
    }
    return gs_strdup(buf);
}

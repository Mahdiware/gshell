#include "accounts.h"

#include "../utils/json.h"
#include "../utils/util.h"

#include <ctype.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

static Accounts g_store;
static int g_loaded;

void accounts_init(Accounts *a)
{
    memset(a, 0, sizeof(*a));
}

void accounts_free(Accounts *a)
{
    for (size_t i = 0; i < a->n; i++) free(a->items[i]);
    free(a->items);
    free(a->default_email);
    free(a->active_email);
    accounts_init(a);
}

char *accounts_dir(void)
{
    char *root = auth_config_root();
    char *dir = gs_join_path(root, "accounts");
    free(root);
    return dir;
}

char *accounts_index_path(void)
{
    char *dir = accounts_dir();
    char *path = gs_join_path(dir, "accounts.json");
    free(dir);
    return path;
}

/* Build a stable, filesystem-safe name from a complete email address. Every
 * byte outside [A-Za-z0-9._-] is hex-encoded, so e.g. a+b@gmail.com and
 * a-b@gmail.com can never collide. */
static char *token_file_name(const char *email)
{
    Str s;
    str_init(&s);
    for (const unsigned char *p = (const unsigned char *)email; *p; p++) {
        if (isalnum(*p) || *p == '.' || *p == '_' || *p == '-') {
            str_appendn(&s, (const char *)p, 1);
        } else {
            char hex[4];
            snprintf(hex, sizeof(hex), "%%%02X", *p);
            str_append(&s, hex);
        }
    }
    str_append(&s, ".json");
    return str_take(&s);
}

char *accounts_token_path(const char *email)
{
    char *dir = accounts_dir();
    char *name = token_file_name(email ? email : "");
    char *path = gs_join_path(dir, name);
    free(dir);
    free(name);
    return path;
}

/* The canonical account identity is the trimmed, case-insensitive email.
 * Every insertion goes through here, so duplicate registry entries (from a
 * hand-edited accounts.json or from `auth login`) are collapsed once, at the
 * source, instead of being filtered ad hoc by each caller. */
static int push_email(Accounts *a, const char *email)
{
    char *canonical = gs_trim(email);
    if (!canonical || !*canonical) { free(canonical); return -1; }
    if (accounts_find_exact(a, canonical) != GS_ACCOUNTS_NPOS) {
        free(canonical);
        return 0;
    }
    if (a->n + 1 >= a->cap) {
        size_t cap = a->cap ? a->cap * 2 : 8;
        char **items = gs_realloc(a->items, cap * sizeof(*items));
        a->items = items;
        a->cap = cap;
    }
    a->items[a->n++] = canonical;
    return 0;
}

size_t accounts_find_exact(const Accounts *a, const char *email)
{
    if (!a || !email) return GS_ACCOUNTS_NPOS;
    for (size_t i = 0; i < a->n; i++)
        if (gs_email_equal(a->items[i], email)) return i;
    return GS_ACCOUNTS_NPOS;
}

size_t accounts_match_prefix(const Accounts *a, const char *prefix,
                             size_t *out, size_t cap)
{
    size_t n = 0;
    if (!a || !prefix) return 0;
    for (size_t i = 0; i < a->n; i++) {
        if (gs_email_startswith(a->items[i], prefix)) {
            if (out && n < cap) out[n] = i;
            n++;
        }
    }
    return n;
}

/* Keep the default account at index 0, as required by the interactive
 * selector and by `gshell accounts list`. */
static void reorder_default(Accounts *a)
{
    if (!a->default_email || a->n == 0) return;
    size_t idx = accounts_find_exact(a, a->default_email);
    if (idx == GS_ACCOUNTS_NPOS || idx == 0) return;
    char *first = a->items[0];
    a->items[0] = a->items[idx];
    a->items[idx] = first;
}

static char *read_whole_file(const char *path, size_t *len_out, int *missing)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        *missing = (errno == ENOENT);
        if (!*missing)
            gs_error_set("failed to read %s: %s", path, strerror(errno));
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f); gs_error_set("failed to read %s", path); return NULL;
    }
    long len = ftell(f);
    if (len < 0) {
        fclose(f); gs_error_set("failed to read %s", path); return NULL;
    }
    rewind(f);
    char *data = gs_malloc((size_t)len + 1);
    size_t got = fread(data, 1, (size_t)len, f);
    data[got] = '\0';
    fclose(f);
    if (len_out) *len_out = got;
    return data;
}

/* First run with an old-style single-account credentials.json: import it
 * without deleting the original file. */
static int migrate_legacy(Accounts *a)
{
    char *legacy = auth_credentials_path();
    int missing = 0;
    size_t len = 0;
    char *data = read_whole_file(legacy, &len, &missing);
    free(legacy);
    if (!data) {
        if (missing) {
            a->load_err = GS_ERR_NO_CREDENTIALS;
            gs_error_set("not authenticated");
            return GS_ERR_NO_CREDENTIALS;
        }
        a->load_err = -1;
        return -1;
    }
    Json *j = json_parse(data, len);
    free(data);
    if (!j || j->type != J_OBJ) {
        json_free(j);
        a->load_err = -1;
        gs_error_set("failed to parse credentials file");
        return -1;
    }
    const char *email = json_get_str(j, "email", "");
    if (!*email) {
        json_free(j);
        a->load_err = GS_ERR_NO_CREDENTIALS;
        gs_error_set("not authenticated");
        return GS_ERR_NO_CREDENTIALS;
    }
    push_email(a, email);
    a->default_email = gs_strdup(a->items[0]);
    json_free(j);

    /* Copy the raw token document into the per-account store. */
    char *src = auth_credentials_path();
    int m = 0;
    size_t n = 0;
    char *raw = read_whole_file(src, &n, &m);
    free(src);
    char *dst = accounts_token_path(email);
    char *dir = accounts_dir();
    int rc = 0;
    if (gs_ensure_dir(dir, 0700) != 0) rc = -1;
    else if (raw && gs_write_file_private(dst, raw, 0600) != 0) rc = -1;
    free(raw); free(dst); free(dir);
    if (rc != 0) {
        a->load_err = -1;
        return -1;
    }
    if (accounts_save(a) != 0) {
        a->load_err = -1;
        return -1;
    }
    a->load_err = 0;
    return 0;
}

int accounts_load(Accounts *a)
{
    accounts_free(a);
    char *path = accounts_index_path();
    int missing = 0;
    size_t len = 0;
    char *data = read_whole_file(path, &len, &missing);
    free(path);
    if (!data) {
        if (missing) return migrate_legacy(a);
        a->load_err = -1;
        return -1;
    }
    Json *j = json_parse(data, len);
    free(data);
    if (!j || j->type != J_OBJ) {
        json_free(j);
        a->load_err = -1;
        gs_error_set("failed to parse accounts file");
        return -1;
    }
    Json *arr = json_get(j, "accounts");
    for (size_t i = 0; i < json_size(arr); i++) {
        Json *item = json_at(arr, i);
        if (item && item->type == J_STR && *item->str &&
            accounts_find_exact(a, item->str) == GS_ACCOUNTS_NPOS)
            push_email(a, item->str);
    }
    const char *def = json_get_str(j, "default", "");
    size_t idx = *def ? accounts_find_exact(a, def) : GS_ACCOUNTS_NPOS;
    a->default_email = gs_strdup(idx != GS_ACCOUNTS_NPOS ? a->items[idx] :
                                 (a->n ? a->items[0] : ""));
    json_free(j);
    reorder_default(a);
    if (a->n == 0) {
        a->load_err = GS_ERR_NO_CREDENTIALS;
        gs_error_set("not authenticated");
        return GS_ERR_NO_CREDENTIALS;
    }
    a->load_err = 0;
    return 0;
}

int accounts_save(const Accounts *a)
{
    char *dir = accounts_dir();
    if (gs_ensure_dir(dir, 0700) != 0) { free(dir); return -1; }
    free(dir);
    char *path = accounts_index_path();
    Str s;
    str_init(&s);
    str_append(&s, "{\n");
    int first = 1;
    if (a->default_email)
        json_append_field(&s, &first, "", "default", a->default_email);
    if (!first) str_append(&s, ",\n");
    str_append(&s, "  \"accounts\": [");
    for (size_t i = 0; i < a->n; i++) {
        if (i) str_append(&s, ", ");
        char *q = json_quote(a->items[i]);
        str_append(&s, q);
        free(q);
    }
    str_append(&s, "]\n}");
    int rc = gs_write_file_private(path, s.data, 0600);
    str_free(&s);
    free(path);
    return rc;
}

Accounts *accounts_current(void)
{
    if (!g_loaded) {
        accounts_init(&g_store);
        g_loaded = 1;
        accounts_load(&g_store);
    }
    return &g_store;
}

void accounts_reload(void)
{
    if (g_loaded) accounts_free(&g_store);
    g_loaded = 0;
    (void)accounts_current();
}

static int write_token(const Token *tok, const char *email)
{
    char *dir = accounts_dir();
    if (gs_ensure_dir(dir, 0700) != 0) { free(dir); return -1; }
    free(dir);
    char *path = accounts_token_path(email);
    char *json = auth_serialize_token(tok, email);
    if (!json) { free(path); return -1; }
    int rc = gs_write_file_private(path, json, 0600);
    free(json);
    free(path);
    return rc;
}

int accounts_add(Accounts *a, const Token *tok, const char *email)
{
    if (!email || !*email) {
        gs_error_set("account email is required");
        return -1;
    }
    size_t idx = accounts_find_exact(a, email);
    if (idx != GS_ACCOUNTS_NPOS) {
        gs_error_set("account %s is already registered", a->items[idx]);
        return -1;
    }
    push_email(a, email);
    if (a->n == 1) a->default_email = gs_strdup(a->items[0]);
    if (write_token(tok, email) != 0) {
        /* Roll back the in-memory entry on failure. */
        free(a->items[--a->n]);
        if (a->n == 0) { free(a->default_email); a->default_email = NULL; }
        return -1;
    }
    if (accounts_save(a) != 0) return -1;
    a->load_err = 0;
    return 0;
}

int accounts_ensure(Accounts *a, const char *email)
{
    if (!email || !*email) {
        gs_error_set("account email is required");
        return -1;
    }
    if (accounts_find_exact(a, email) != GS_ACCOUNTS_NPOS) return 0;
    push_email(a, email);
    if (a->n == 1) a->default_email = gs_strdup(a->items[0]);
    reorder_default(a);
    int rc = accounts_save(a);
    a->load_err = 0;
    return rc;
}

/* Exact addresses win; otherwise a unique prefix is accepted. */
static size_t resolve_index(const Accounts *a, const char *query)
{
    if (!query || !*query) {
        gs_error_set("account name cannot be empty");
        return GS_ACCOUNTS_NPOS;
    }
    size_t idx = accounts_find_exact(a, query);
    if (idx != GS_ACCOUNTS_NPOS) return idx;
    size_t found = GS_ACCOUNTS_NPOS, count = 0;
    for (size_t i = 0; i < a->n; i++) {
        if (gs_email_startswith(a->items[i], query)) { found = i; count++; }
    }
    if (count == 1) return found;
    if (count > 1)
        gs_error_set("multiple accounts match \"%s\"; use a complete email address", query);
    else
        gs_error_set("no Google account found matching \"%s\"", query);
    return GS_ACCOUNTS_NPOS;
}

int accounts_remove(Accounts *a, const char *email)
{
    size_t idx = resolve_index(a, email);
    if (idx == GS_ACCOUNTS_NPOS) return -1;
    char *removed = gs_strdup(a->items[idx]);
    char *path = accounts_token_path(removed);
    if (unlink(path) != 0 && errno != ENOENT) {
        gs_error_set("failed to remove credentials for %s: %s", removed, strerror(errno));
        free(path); free(removed);
        return -1;
    }
    free(path);
    free(a->items[idx]);
    memmove(a->items + idx, a->items + idx + 1, (a->n - idx - 1) * sizeof(*a->items));
    a->n--;
    if (a->default_email && gs_email_equal(a->default_email, removed)) {
        free(a->default_email);
        a->default_email = a->n ? gs_strdup(a->items[0]) : NULL;
    }
    if (a->active_email && gs_email_equal(a->active_email, removed)) {
        free(a->active_email);
        a->active_email = a->default_email ? gs_strdup(a->default_email) : NULL;
    }
    free(removed);
    int rc = accounts_save(a);
    a->load_err = a->n ? 0 : GS_ERR_NO_CREDENTIALS;
    if (a->n == 0) gs_error_set("not authenticated");
    return rc;
}

int accounts_set_default(Accounts *a, const char *email)
{
    size_t idx = resolve_index(a, email);
    if (idx == GS_ACCOUNTS_NPOS) return -1;
    char *canonical = gs_strdup(a->items[idx]);
    free(a->default_email);
    a->default_email = canonical;
    reorder_default(a);
    return accounts_save(a);
}

int accounts_set_active(Accounts *a, const char *email)
{
    if (!email || !*email) {
        free(a->active_email);
        a->active_email = NULL;
        return 0;
    }
    size_t idx = accounts_find_exact(a, email);
    if (idx == GS_ACCOUNTS_NPOS) {
        gs_error_set("no Google account found matching \"%s\"", email);
        return -1;
    }
    if (a->active_email && gs_email_equal(a->active_email, a->items[idx])) return 0;
    free(a->active_email);
    a->active_email = gs_strdup(a->items[idx]);
    return 0;
}

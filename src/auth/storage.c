#include "storage.h"

#include "accounts.h"

#include "../utils/json.h"
#include "../utils/util.h"

#include <errno.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

void token_init(Token *t) { memset(t, 0, sizeof(*t)); }

void token_free(Token *t)
{
    free(t->access_token);
    free(t->token_type);
    free(t->refresh_token);
    free(t->email);
    free(t->id_token);
    memset(t, 0, sizeof(*t));
}

char *auth_config_root(void)
{
    const char *xdg = getenv("XDG_CONFIG_HOME");
    /* A relative XDG_CONFIG_HOME is ignored; fall back to $HOME/.config. */
    if (xdg && *xdg && xdg[0] == '/') return gs_join_path(xdg, "gshell");
    const char *home = getenv("HOME");
    if (!home || !*home) return gs_strdup(".config/gshell");
    char *dotconfig = gs_join_path(home, ".config");
    char *dir = gs_join_path(dotconfig, "gshell");
    free(dotconfig);
    return dir;
}

char *auth_credentials_path(void)
{
    char *dir = auth_config_root();
    char *path = gs_join_path(dir, "credentials.json");
    free(dir);
    return path;
}

char *auth_config_path(void)
{
    char *dir = auth_config_root();
    char *path = gs_join_path(dir, "config.json");
    free(dir);
    return path;
}

void auth_parse_expiry(Token *t, const char *s)
{
    if (!s || !*s) { t->has_expiry = 0; return; }
    t->has_expiry = 1;
    long nanos = 0;
    const char *dot = strchr(s, '.');
    if (dot) {
        char digits[10] = "000000000";
        int n = 0;
        for (const char *p = dot + 1; p && *p && *p >= '0' && *p <= '9' && n < 9; p++) digits[n++] = *p;
        digits[9] = '\0';
        nanos = strtol(digits, NULL, 10);
    }
    t->expiry = gs_parse_rfc3339(s, NULL);
    t->expiry_nanos = nanos;
}

int auth_token_valid(const Token *t)
{
    if (!t || !t->access_token || !*t->access_token) return 0;
    if (!t->has_expiry) return 1;
    time_t now = time(NULL);
    time_t delta = t->expiry - 10;
    /* Treat the token as expired once expiry minus 10s is before now. */
    return now <= delta;
}

int auth_token_from_json(Token *t, const char *body)
{
    gs_error_clear();
    /* A refresh response normally omits refresh_token. Keep the existing one
     * unless the server supplies a replacement. */
    char *old_refresh = (t && t->refresh_token && *t->refresh_token)
                            ? gs_strdup(t->refresh_token) : NULL;
    Json *j = json_parse_string(body);
    if (!j) { free(old_refresh); return -1; }
    if (j->type != J_OBJ) {
        json_free(j); free(old_refresh); gs_error_set("invalid token response"); return -1;
    }
    const char *access = json_get_str(j, "access_token", "");
    if (!*access) {
        const char *err = json_get_str(j, "error", "");
        if (*err) gs_error_set("oauth2: %s: %s", err, json_get_str(j, "error_description", ""));
        else gs_error_set("oauth2: server response missing access_token");
        json_free(j); free(old_refresh);
        return -1;
    }
    token_free(t);
    t->access_token = gs_strdup(access);
    const char *v = json_get_str(j, "token_type", NULL);
    if (v) t->token_type = gs_strdup(v);
    v = json_get_str(j, "refresh_token", NULL);
    if (v && *v) {
        t->refresh_token = gs_strdup(v);
        free(old_refresh);
    } else {
        t->refresh_token = old_refresh;
    }
    t->expires_in = json_get_ll(j, "expires_in", 0);
    if (t->expires_in > 0) {
        /* Expiry is the issue time plus expires_in seconds, preserving the
         * sub-second part of the issue time. */
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        t->expiry = (time_t)ts.tv_sec + (time_t)t->expires_in;
        t->expiry_nanos = ts.tv_nsec;
        t->has_expiry = 1;
    }
    v = json_get_str(j, "id_token", NULL);
    if (v && *v) t->id_token = gs_strdup(v);
    json_free(j);
    return 0;
}

int auth_load_credentials(Token *tok, char **email)
{
    Accounts *a = accounts_current();
    if (a->load_err == GS_ERR_NO_CREDENTIALS || a->n == 0) {
        gs_error_set("not authenticated");
        return GS_ERR_NO_CREDENTIALS;
    }
    if (a->load_err != 0) return -1;

    const char *account = a->active_email ? a->active_email :
                          (a->default_email ? a->default_email : a->items[0]);
    char *path = accounts_token_path(account);
    FILE *f = fopen(path, "rb");
    if (!f) {
        int err = errno;
        free(path);
        /* Only a missing file means "not authenticated"; other failures
         * are reported as read errors. */
        if (err == ENOENT) {
            gs_error_set("not authenticated");
            return GS_ERR_NO_CREDENTIALS;
        }
        gs_error_set("failed to read credentials file: %s", strerror(err));
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); free(path); gs_error_set("failed to read credentials file"); return -1; }
    long len = ftell(f);
    if (len < 0) { fclose(f); free(path); gs_error_set("failed to read credentials file"); return -1; }
    rewind(f);
    char *data = gs_malloc((size_t)len + 1);
    size_t got = fread(data, 1, (size_t)len, f);
    data[got] = '\0';
    fclose(f);
    free(path);

    Json *j = json_parse(data, got);
    free(data);
    if (!j) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("failed to parse credentials file: %s", msg);
        free(msg);
        return -1;
    }
    token_free(tok);
    tok->access_token = gs_strdup(json_get_str(j, "access_token", ""));
    const char *v = json_get_str(j, "token_type", NULL);
    if (v) tok->token_type = gs_strdup(v);
    v = json_get_str(j, "refresh_token", NULL);
    if (v && *v) tok->refresh_token = gs_strdup(v);
    tok->expires_in = json_get_ll(j, "expires_in", 0);
    v = json_get_str(j, "expiry", NULL);
    if (v) auth_parse_expiry(tok, v);
    /* The registry's email is authoritative: complete addresses, not the
     * possibly absent JSON field, identify an account. */
    if (email) *email = gs_strdup(account);
    tok->email = gs_strdup(account);
    json_free(j);
    return 0;
}

int auth_load_token(Token *tok) { return auth_load_credentials(tok, NULL); }

int auth_email(char **email)
{
    Token tok;
    token_init(&tok);
    int rc = auth_load_credentials(&tok, email);
    token_free(&tok);
    return rc;
}

char *auth_serialize_token(const Token *t, const char *email)
{
    Str s;
    str_init(&s);
    str_append(&s, "{\n");
    int first = 1;
    json_append_field(&s, &first, "", "access_token", t->access_token ? t->access_token : "");
    if (t->token_type && *t->token_type) json_append_field(&s, &first, "", "token_type", t->token_type);
    if (t->refresh_token && *t->refresh_token) json_append_field(&s, &first, "", "refresh_token", t->refresh_token);
    if (t->has_expiry) {
        char *exp = gs_format_token_time(t->expiry, t->expiry_nanos);
        if (!first) str_append(&s, ",\n");
        first = 0;
        char *qexp = json_quote(exp);
        str_appendf(&s, "  \"expiry\": %s", qexp);
        free(qexp);
        free(exp);
    }
    if (t->expires_in) {
        if (!first) str_append(&s, ",\n");
        first = 0;
        str_appendf(&s, "  \"expires_in\": %lld", t->expires_in);
    }
    if (!first) str_append(&s, ",\n");
    str_appendf(&s, "  \"email\": ");
    char *q = json_quote(email ? email : "");
    str_append(&s, q);
    free(q);
    str_append(&s, "\n}");
    return str_take(&s);
}

int auth_save_token(const Token *t, const char *email)
{
    Accounts *a = accounts_current();
    const char *target = (email && *email) ? email :
                         (a->active_email ? a->active_email :
                          (a->default_email ? a->default_email :
                           (t->email && *t->email ? t->email : NULL)));
    if (!target || !*target) {
        gs_error_set("account email is required to save credentials");
        return -1;
    }
    /* A fresh login registers a new account; refreshing an existing account
     * only updates its own token file. */
    if (accounts_ensure(a, target) != 0) return -1;
    if (!a->active_email) {
        size_t idx = accounts_find_exact(a, target);
        a->active_email = gs_strdup(idx != GS_ACCOUNTS_NPOS ? a->items[idx] : target);
    }
    char *dir = accounts_dir();
    if (gs_ensure_dir(dir, 0700) != 0) { free(dir); return -1; }
    free(dir);
    char *path = accounts_token_path(target);
    char *json = auth_serialize_token(t, target);
    if (!json) { free(path); return -1; }
    int rc = gs_write_file_private(path, json, 0600);
    free(json);
    free(path);
    return rc;
}

int auth_delete_token(void)
{
    Accounts *a = accounts_current();
    if (a->n == 0) return 0;
    const char *target = a->active_email ? a->active_email :
                         (a->default_email ? a->default_email : a->items[0]);
    return accounts_remove(a, target);
}

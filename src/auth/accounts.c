#include "accounts.h"

#include "../utils/json.h"
#include "../utils/util.h"
#include "../utils/crypto.h"
#include "../utils/http.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/sha.h>

#define DEFAULT_CLIENT_ID     "32555940559.apps.googleusercontent.com"
#define DEFAULT_CLIENT_SECRET "ZmssLNjJy2998hD4CTg2ejr2"
#define AUTH_URL              "https://accounts.google.com/o/oauth2/auth"
#define TOKEN_URL             "https://oauth2.googleapis.com/token"
#define REDIRECT_URL          "https://sdk.cloud.google.com/authcode.html"
#define REVOKE_URL            "https://oauth2.googleapis.com/revoke"
#define CLOUD_PLATFORM_SCOPE  "https://www.googleapis.com/auth/cloud-platform"
#define USER_EMAIL_SCOPE      "https://www.googleapis.com/auth/userinfo.email"
#define SCOPE_STRING          "openid " USER_EMAIL_SCOPE " " CLOUD_PLATFORM_SCOPE

void oauth_config_init(OAuthConfig *c)
{
    memset(c, 0, sizeof(*c));
    const char *id = getenv("GSHELL_CLIENT_ID");
    const char *secret = getenv("GSHELL_CLIENT_SECRET");
    c->client_id = gs_strdup(id && *id ? id : DEFAULT_CLIENT_ID);
    c->client_secret = gs_strdup(secret && *secret ? secret : DEFAULT_CLIENT_SECRET);
    c->auth_url = gs_strdup(AUTH_URL);
    c->token_url = gs_strdup(TOKEN_URL);
    c->redirect_url = gs_strdup(REDIRECT_URL);
    c->scopes = gs_malloc(3 * sizeof(char *));
    c->scopes[0] = gs_strdup("openid");
    c->scopes[1] = gs_strdup(USER_EMAIL_SCOPE);
    c->scopes[2] = gs_strdup(CLOUD_PLATFORM_SCOPE);
    c->nscopes = 3;
}

void oauth_config_free(OAuthConfig *c)
{
    free(c->client_id); free(c->client_secret); free(c->auth_url);
    free(c->token_url); free(c->redirect_url);
    for (int i = 0; i < c->nscopes; i++) free(c->scopes[i]);
    free(c->scopes);
    memset(c, 0, sizeof(*c));
}

char *oauth_pkce_verifier(void)
{
    unsigned char bytes[32];
    if (gs_random_bytes(bytes, sizeof(bytes)) != 0) return NULL;
    return gs_b64url_encode(bytes, sizeof(bytes));
}

char *oauth_pkce_challenge(const char *verifier)
{
    if (!verifier) { gs_error_set("PKCE verifier is missing"); return NULL; }
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char *)verifier, strlen(verifier), digest);
    return gs_b64url_encode(digest, sizeof(digest));
}

typedef struct { const char *key, *val; } Pair;

static char *encode_pairs(Pair *pairs, size_t n)
{
    Str s;
    str_init(&s);
    for (size_t i = 0; i < n; i++) {
        if (i) str_append(&s, "&");
        char *k = gs_url_encode(pairs[i].key);
        char *v = gs_url_encode(pairs[i].val);
        str_appendf(&s, "%s=%s", k, v);
        free(k); free(v);
    }
    return str_take(&s);
}

char *oauth_auth_query(const OAuthConfig *c, const char *state, const char *challenge)
{
    /* Encode parameters in lexicographic key order. */
    Pair pairs[] = {
        { "access_type", "offline" },
        { "client_id", c->client_id },
        { "code_challenge", challenge },
        { "code_challenge_method", "S256" },
        { "prompt", "consent" },
        { "redirect_uri", c->redirect_url },
        { "response_type", "code" },
        { "scope", SCOPE_STRING },
        { "state", state },
    };
    return encode_pairs(pairs, sizeof(pairs) / sizeof(pairs[0]));
}

static int token_request(const OAuthConfig *c, const char *grant_specific,
                         const char *code, const char *verifier, const char *refresh,
                         Token *out)
{
    /* Encode parameters in lexicographic key order. */
    Pair pairs[7];
    size_t np = 0;
    pairs[np++] = (Pair){ "client_id", c->client_id };
    pairs[np++] = (Pair){ "client_secret", c->client_secret };
    if (code) {
        pairs[np++] = (Pair){ "code", code };
        pairs[np++] = (Pair){ "code_verifier", verifier };
    }
    pairs[np++] = (Pair){ "grant_type", grant_specific };
    if (code) pairs[np++] = (Pair){ "redirect_uri", c->redirect_url };
    if (refresh) pairs[np++] = (Pair){ "refresh_token", refresh };
    char *body = encode_pairs(pairs, np);

    const char *headers[] = { "Content-Type: application/x-www-form-urlencoded", NULL };
    HttpResult res;
    if (gs_http_request(c->token_url, "POST", body, headers, 30, &res) != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("%s", msg);
        free(msg);
        free(body);
        http_result_free(&res);
        return -1;
    }
    free(body);

    if (res.status != 200) {
        Json *err = json_parse_string(res.body);
        const char *code_str = err ? json_get_str(err, "error", NULL) : NULL;
        const char *desc = err ? json_get_str(err, "error_description", NULL) : NULL;
        if (code_str && *code_str) {
            if (desc && *desc) gs_error_set("oauth2: \"%s\" \"%s\"", code_str, desc);
            else gs_error_set("oauth2: \"%s\"", code_str);
        } else {
            const char *reason = gs_http_status_text(res.status);
            /* Never echo the raw response body: it is untrusted data and may
             * contain fragments of previously submitted credentials. */
            if (*reason)
                gs_error_set("oauth2: cannot fetch token: %d %s", res.status, reason);
            else
                gs_error_set("oauth2: cannot fetch token: %d", res.status);
        }
        json_free(err);
        http_result_free(&res);
        return -1;
    }
    int rc = auth_token_from_json(out, res.body);
    http_result_free(&res);
    return rc;
}

int oauth_exchange(const OAuthConfig *c, const char *code, const char *verifier, Token *out)
{
    return token_request(c, "authorization_code", code, verifier, NULL, out);
}

int oauth_refresh(const OAuthConfig *c, const char *refresh_token, Token *out)
{
    if (!refresh_token || !*refresh_token) {
        gs_error_set("oauth2: token expired and refresh token is not set");
        return -1;
    }
    return token_request(c, "refresh_token", NULL, NULL, refresh_token, out);
}

/* Interpret a revocation response using only its status and (for failures)
 * the OAuth "error" code.  The response body is never echoed: it is untrusted
 * and must not become a vehicle for leaking credentials into logs. */
static int revoke_http_result(int status, const char *body)
{
    if (status == 200 || status == 204) return 0;
    Json *j = body ? json_parse_string(body) : NULL;
    const char *err = j ? json_get_str(j, "error", "") : "";
    int already_invalid = err &&
        (strcmp(err, "invalid_token") == 0 || strcmp(err, "invalid_grant") == 0);
    json_free(j);
    /* Google treats an unknown/expired/already-revoked token as a successful
     * revocation.  Some deployments answer 400 with invalid_token instead:
     * either way the credential is no longer usable, so do not block cleanup. */
    if (status == 400 && already_invalid) return 0;
    const char *reason = gs_http_status_text(status);
    if (*reason)
        gs_error_set("token revocation failed: HTTP %d %s", status, reason);
    else
        gs_error_set("token revocation failed: HTTP %d", status);
    return -1;
}

int oauth_revoke(const Token *t)
{
    if (!t) { gs_error_set("no token to revoke"); return -1; }
    const char *value = (t->refresh_token && *t->refresh_token) ? t->refresh_token : t->access_token;
    if (!value || !*value) {
        gs_error_set("no token available to revoke");
        return -1;
    }
    char *enc = gs_url_encode(value);
    char *body = NULL;
    if (asprintf(&body, "token=%s", enc) < 0) {
        free(enc);
        gs_error_set("failed to build revocation request");
        return -1;
    }
    free(enc);
    const char *headers[] = { "Content-Type: application/x-www-form-urlencoded", NULL };
    /* Revocation is a cleanup step: one 15s attempt keeps account removal
     * bounded instead of running the default five-attempt retry budget. */
    RetryPolicy policy = gs_retry_default_policy();
    policy.max_attempts = 1;
    HttpOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.policy = &policy;
    HttpResult res;
    int rc = gs_http_request_with_options(REVOKE_URL, "POST", body, headers, 15,
                                          &opts, &res);
    int status = res.status;
    char *reply = gs_strdup(res.body ? res.body : "");
    http_result_free(&res);
    free(body);

    int result;
    if (status >= 400) {
        /* gs_http_request() reports HTTP failures as a request error and
         * keeps the status/body for us; classify them explicitly instead of
         * misreporting them as connectivity problems. */
        result = revoke_http_result(status, reply);
    } else if (rc != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("failed to reach Google: %s", msg ? msg : "unknown error");
        free(msg);
        result = -1;
    } else {
        result = revoke_http_result(status, reply);
    }
    free(reply);
    return result;
}

char *oauth_email_from_id_token(const char *id_token)
{
    if (!id_token) return NULL;
    char *copy = gs_strdup(id_token);
    char *p1 = strchr(copy, '.');
    if (!p1) { free(copy); return NULL; }
    char *p2 = strchr(p1 + 1, '.');
    if (!p2 || strchr(p2 + 1, '.')) { free(copy); return NULL; }
    *p2 = '\0';
    unsigned char *payload = NULL;
    size_t len = 0;
    if (gs_b64url_decode(p1 + 1, &payload, &len) != 0) { free(copy); return NULL; }
    free(copy);
    Json *j = json_parse((const char *)payload, len);
    free(payload);
    if (!j) return NULL;
    const char *email = json_get_str(j, "email", "");
    char *out = *email ? gs_strdup(email) : NULL;
    json_free(j);
    return out;
}

char *auth_bearer_header(const Token *t)
{
    if (!t || !t->access_token || !*t->access_token) {
        gs_error_set("no access token available");
        return NULL;
    }
    char *h = NULL;
    if (asprintf(&h, "Authorization: Bearer %s", t->access_token) < 0) {
        gs_error_set("failed to build authorization header");
        return NULL;
    }
    return h;
}

/* Shared by the single authentication consumer: load the selected account,
 * refresh it when needed, and persist the result.  All ownership transfers
 * are explicit: a Token owns its strings, `email` is a separate malloc'd copy. */
int auth_get_token(Token *out)
{
    if (!out) { gs_error_set("invalid token pointer"); return -1; }
    Token loaded;
    token_init(&loaded);
    char *email = NULL;
    int rc = auth_load_credentials(&loaded, &email);
    if (rc != 0) {
        token_free(&loaded);
        free(email);
        return rc;
    }
    /* The registry's canonical address is the account identity for the whole
     * lifecycle.  A refresh response never carries it, so keep it explicitly:
     * without this, a refreshed Token loses its account binding and every
     * downstream identity check would have to guess from process-local state. */
    const char *canonical = email ? email : loaded.email;
    if (auth_token_valid(&loaded)) {
        token_free(out);
        *out = loaded;
        memset(&loaded, 0, sizeof(loaded));
        if (!out->email && canonical) out->email = gs_strdup(canonical);
        /* Re-persist every successfully loaded token, even when no refresh
         * was needed. */
        rc = auth_save_token(out, canonical);
        free(email);
        return rc;
    }

    OAuthConfig conf;
    oauth_config_init(&conf);
    Token refreshed;
    token_init(&refreshed);
    /* Google's refresh response usually omits refresh_token; carry the
     * current one forward so it can be used for the next refresh. */
    if (loaded.refresh_token) refreshed.refresh_token = gs_strdup(loaded.refresh_token);
    rc = oauth_refresh(&conf, loaded.refresh_token, &refreshed);
    if (rc != 0) {
        char *msg = gs_strdup(gs_error());
        if (strstr(msg, "invalid_grant") || strstr(msg, "expired") || strstr(msg, "revoked"))
            gs_error_set("authentication expired or was revoked; run `gshell accounts add` again");
        else gs_error_set("%s", msg);
        free(msg);
    } else {
        token_free(out);
        *out = refreshed;
        memset(&refreshed, 0, sizeof(refreshed));
        if (!out->email && canonical) out->email = gs_strdup(canonical);
        rc = auth_save_token(out, canonical);
    }
    token_free(&refreshed);
    token_free(&loaded);
    free(email);
    oauth_config_free(&conf);
    return rc;
}

int auth_login_into(UI *u, Token *out, char **email)
{
    if (!u || !out) { gs_error_set("invalid login arguments"); return -1; }
    if (email) *email = NULL;
    OAuthConfig conf;
    oauth_config_init(&conf);
    char *verifier = oauth_pkce_verifier();
    char *challenge = verifier ? oauth_pkce_challenge(verifier) : NULL;
    char *query = challenge ? oauth_auth_query(&conf, "gshell-cli", challenge) : NULL;
    char *auth_url = NULL;
    if (query && asprintf(&auth_url, "%s?%s", conf.auth_url, query) < 0) auth_url = NULL;
    free(query); free(challenge);
    if (!auth_url) {
        gs_error_set("failed to build authorization URL");
        free(verifier);
        oauth_config_free(&conf);
        return -1;
    }

    ui_infof(u, "Go to the following link in your browser, and complete the sign-in prompts:");
    ui_infof(u, "");
    ui_infof(u, "    %s", auth_url);
    ui_infof(u, "");

    char *code = NULL;
    int rc = ui_prompt(u, "Once finished, enter the verification code provided in your browser: ", &code);
    if (rc != 0 || !code || !*code) {
        gs_error_set(rc != 0 ? "failed to read verification code: EOF"
                             : "verification code cannot be empty");
        free(code); free(auth_url); free(verifier); oauth_config_free(&conf);
        return -1;
    }
    Token tok;
    token_init(&tok);
    rc = oauth_exchange(&conf, code, verifier, &tok);
    if (rc != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("authentication failed: %s", msg);
        free(msg);
    } else {
        char *addr = oauth_email_from_id_token(tok.id_token);
        token_free(out);
        *out = tok;
        memset(&tok, 0, sizeof(tok));
        if (email) *email = addr;
        else free(addr);
    }
    token_free(&tok);
    free(code); free(auth_url); free(verifier);
    oauth_config_free(&conf);
    return rc;
}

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

/* Refuse a symlinked credential directory: all token and index paths are
 * resolved beneath it, and chmod()/rename() must not follow an attacker's
 * link out of the configuration tree. */
static int accounts_prepare_dir(void)
{
    char *dir = accounts_dir();
    struct stat st;
    if (lstat(dir, &st) == 0 && !S_ISDIR(st.st_mode)) {
        gs_error_set("credential directory is not a real directory: %s", dir);
        free(dir);
        return -1;
    }
    int rc = gs_ensure_dir_nofollow(dir, 0700);
    free(dir);
    return rc;
}

/* Serialize index/credential mutations across processes sharing this config.
 * The lock file is private and O_NOFOLLOW protects its final component. */
static int accounts_lock_fd = -1;

static int accounts_lock(void)
{
    char *dir = accounts_dir();
    if (gs_ensure_dir_nofollow(dir, 0700) != 0) { free(dir); return -1; }
    char *path = NULL;
    if (asprintf(&path, "%s/.lock", dir) < 0) {
        gs_error_set("failed to allocate lock path");
        free(dir);
        return -1;
    }
    free(dir);
    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        gs_error_set("failed to open account lock: %s", strerror(errno));
        free(path);
        return -1;
    }
    free(path);
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        gs_error_set("account lock is not a regular file");
        close(fd);
        return -1;
    }
    if (flock(fd, LOCK_EX) != 0) {
        gs_error_set("failed to lock account store: %s", strerror(errno));
        close(fd);
        return -1;
    }
    accounts_lock_fd = fd;
    return 0;
}

static void accounts_unlock(void)
{
    if (accounts_lock_fd >= 0) {
        flock(accounts_lock_fd, LOCK_UN);
        close(accounts_lock_fd);
        accounts_lock_fd = -1;
    }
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
 * hand-edited accounts.json) are collapsed once, at the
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

/* Read a configuration or credential file without following a symlink in the
 * final component.  A missing file is reported through `missing`. */
static char *read_whole_file(const char *path, size_t *len_out, int *missing)
{
    if (missing) *missing = 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        if (missing && err == ENOENT) *missing = 1;
        if (err == ELOOP)
            gs_error_set("refusing to read through a symlink: %s", path);
        else if (err != ENOENT)
            gs_error_set("failed to read %s: %s", path, strerror(err));
        return NULL;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        gs_error_set("refusing to read a non-regular file: %s", path);
        close(fd);
        return NULL;
    }
    FILE *f = fdopen(fd, "rb");
    if (!f) {
        close(fd);
        gs_error_set("failed to read %s", path);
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

int accounts_load(Accounts *a)
{
    accounts_free(a);
    char *path = accounts_index_path();
    int missing = 0;
    size_t len = 0;
    char *data = read_whole_file(path, &len, &missing);
    free(path);
    if (!data) {
        /* A missing index is the normal first-run state, not a read error. */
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

/* The index on disk contains only the default address and the account list.
 * `active_email` is process-local and is deliberately never persisted. */
static char *accounts_index_json(const Accounts *a)
{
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
    return str_take(&s);
}

int accounts_save(const Accounts *a)
{
    if (!a) { gs_error_set("invalid accounts pointer"); return -1; }
    if (accounts_lock() != 0) return -1;
    if (accounts_prepare_dir() != 0) { accounts_unlock(); return -1; }
    char *path = accounts_index_path();
    char *text = accounts_index_json(a);
    int rc = gs_write_file_private(path, text, 0600);
    free(text);
    free(path);
    accounts_unlock();
    return rc;
}

/* Write data to a fresh, private sibling file (fsynced, mode 0600).  Both
 * account removal and credential replacement commit by rename()ing the path
 * returned here, so there is exactly one implementation of the safe staging. */
static char *stage_private_file(const char *name_template, const char *data)
{
    if (!data) return NULL;
    char *dir = accounts_dir();
    char *tmpl = NULL;
    if (asprintf(&tmpl, "%s/%s", dir, name_template) < 0) {
        gs_error_set("failed to allocate temporary account path");
        free(dir);
        return NULL;
    }
    free(dir);
    /* mkstemp() creates the file atomically with mode 0600 and O_EXCL, so a
     * predictable name cannot be pre-created or replaced by another process. */
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        gs_error_set("failed to create temporary account file: %s", strerror(errno));
        free(tmpl);
        return NULL;
    }
    int rc = gs_write_fd_private(fd, data, 0600);
    if (close(fd) != 0 && rc == 0) {
        gs_error_set("failed to close temporary account file: %s", strerror(errno));
        rc = -1;
    }
    if (rc != 0) {
        (void)gs_unlink_regular_file(tmpl);
        free(tmpl);
        return NULL;
    }
    return tmpl;
}

/* Write a replacement index to a sibling temporary file.  The caller must
 * rename() it into place only after the credential files are gone. */
static char *accounts_stage_index(const Accounts *a)
{
    if (accounts_prepare_dir() != 0) return NULL;
    char *text = accounts_index_json(a);
    char *path = stage_private_file(".accounts.json.tmp.XXXXXX", text);
    free(text);
    return path;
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
    if (!tok || !email || !*email) {
        gs_error_set("invalid token or account email");
        return -1;
    }
    if (accounts_prepare_dir() != 0) return -1;
    char *path = accounts_token_path(email);
    char *json = auth_serialize_token(tok, email);
    if (!json) { free(path); return -1; }
    int rc = gs_write_file_private(path, json, 0600);
    free(json);
    free(path);
    return rc;
}

/* Accept "y"/"Y" and "yes" (any case), and likewise for "no". */
static int answer_is(const char *answer, char first, const char *rest)
{
    if (!answer || tolower((unsigned char)answer[0]) != first) return 0;
    const char *p = answer + 1;
    if (!*p) return 1; /* the single letter is always accepted */
    for (const char *r = rest; *r; r++, p++) {
        if (!*p || tolower((unsigned char)*p) != *r) return 0;
    }
    return !*p;
}

/* Interactive replacement confirmation.  This belongs to the account store
 * rather than to any one command: every registration path must ask the exact
 * same question with the exact same input rules.  Returns 1 when the user
 * confirms, 0 when they decline or input ends (no data is touched), and -1 on
 * a read error (gs_error() is set). */
int accounts_confirm_replace(UI *u, const char *email)
{
    if (!u || !email || !*email) {
        gs_error_set("invalid replacement confirmation arguments");
        return -1;
    }
    for (;;) {
        char *label = NULL;
        if (asprintf(&label,
                     "Account %s is already registered. Do you want to replace the existing account? [y/N]: ",
                     email) < 0) {
            gs_error_set("failed to format replacement prompt");
            return -1;
        }
        char *answer = NULL;
        int rc = ui_prompt(u, label, &answer);
        free(label);
        if (rc != 0) {
            free(answer);
            if (ferror(stdin)) {
                clearerr(stdin);
                gs_error_set("failed to read replacement confirmation");
                return -1;
            }
            return 0; /* EOF: default to No, leaving the account untouched. */
        }
        int yes = answer_is(answer, 'y', "es");
        int no = !answer || !*answer || answer_is(answer, 'n', "o");
        free(answer);
        if (yes) return 1;
        if (no) return 0;
        ui_infof(u, "Please answer y or n.");
    }
}

/* Write a credential to a private sibling temp file.  A failed write or a
 * crash before rename() cannot truncate the currently registered token. */
static char *stage_token(const Token *tok, const char *email)
{
    if (accounts_prepare_dir() != 0) return NULL;
    char *json = auth_serialize_token(tok, email);
    char *path = stage_private_file(".token.tmp.XXXXXX", json);
    free(json);
    return path;
}

int accounts_add(Accounts *a, const Token *tok, const char *email)
{
    if (!a || !email || !*email) {
        gs_error_set("account email is required");
        return -1;
    }
    size_t idx = accounts_find_exact(a, email);
    if (idx != GS_ACCOUNTS_NPOS) {
        gs_error_set("account %s is already registered", a->items[idx]);
        return -1;
    }
    if (push_email(a, email) != 0) {
        gs_error_set("account email is required");
        return -1;
    }
    const char *canonical = a->items[a->n - 1];
    if (a->n == 1) a->default_email = gs_strdup(canonical);
    if (write_token(tok, canonical) != 0) {
        /* Roll back the in-memory entry on failure. */
        free(a->items[--a->n]);
        if (a->n == 0) { free(a->default_email); a->default_email = NULL; }
        return -1;
    }
    if (accounts_save(a) != 0) {
        /* The index is authoritative: an account without an index entry is
         * unreachable, so do not leave an orphaned credential file behind. */
        char *path = accounts_token_path(canonical);
        (void)gs_unlink_regular_file(path);
        free(path);
        free(a->items[--a->n]);
        if (a->n == 0) { free(a->default_email); a->default_email = NULL; }
        return -1;
    }
    a->load_err = 0;
    return 0;
}

int accounts_ensure(Accounts *a, const char *email)
{
    if (!a || !email || !*email) {
        gs_error_set("account email is required");
        return -1;
    }
    if (accounts_find_exact(a, email) != GS_ACCOUNTS_NPOS) return 0;
    if (push_email(a, email) != 0) {
        gs_error_set("account email is required");
        return -1;
    }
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

/* Drop every entry for one account from the in-memory registry and repair the
 * default/active references.  Duplicate (case-insensitive) entries all refer
 * to the same account and are removed together. */
static void accounts_drop(Accounts *a, const char *email)
{
    size_t keep = 0;
    for (size_t i = 0; i < a->n; i++) {
        if (gs_email_equal(a->items[i], email)) {
            free(a->items[i]);
        } else {
            a->items[keep++] = a->items[i];
        }
    }
    a->n = keep;
    if (a->default_email && gs_email_equal(a->default_email, email)) {
        free(a->default_email);
        a->default_email = NULL;
    }
    if (a->active_email && gs_email_equal(a->active_email, email)) {
        free(a->active_email);
        a->active_email = NULL;
    }
    /* Discard references that cannot be resolved to a surviving entry. */
    if (a->default_email && accounts_find_exact(a, a->default_email) == GS_ACCOUNTS_NPOS) {
        free(a->default_email);
        a->default_email = NULL;
    }
    if (a->active_email && accounts_find_exact(a, a->active_email) == GS_ACCOUNTS_NPOS) {
        free(a->active_email);
        a->active_email = NULL;
    }
    if (a->n == 0) {
        a->load_err = GS_ERR_NO_CREDENTIALS;
        return;
    }
    if (!a->default_email) a->default_email = gs_strdup(a->items[0]);
    if (!a->active_email) a->active_email = gs_strdup(a->default_email);
    reorder_default(a);
    a->load_err = 0;
}

/* A spelling of the same account may have its own token file.  Only regular
 * files participate in the removal; a symlink is refused rather than followed
 * or unlinked. */
static int token_file_state(const char *path, int *present)
{
    struct stat st;
    if (lstat(path, &st) == 0) {
        *present = 1;
        if (!S_ISREG(st.st_mode)) {
            gs_error_set("refusing a non-regular credential file: %s", path);
            return -1;
        }
        return 0;
    }
    if (errno == ENOENT) { *present = 0; return 0; }
    gs_error_set("failed to inspect credential file %s: %s", path, strerror(errno));
    return -1;
}

/* Replace the credentials of an account that is already registered.
 *
 * The account identity is unchanged, so the index (and with it the default and
 * active selections) is never rewritten: there is no index to corrupt.  The
 * new token is fsynced into a private temp file and installed with rename(),
 * which is atomic; until that point the old credential is byte-for-byte
 * intact.  Any alternative spelling of the same address in a hand-edited
 * index is cleaned up only after the commit. */
int accounts_replace(Accounts *a, const Token *tok, const char *email)
{
    if (!a || !tok || !email || !*email) {
        gs_error_set("invalid replacement arguments");
        return -1;
    }
    if (accounts_lock() != 0) return -1;

    int rc = -1;
    char *canonical = NULL;
    char *target = NULL;
    char *tmp = NULL;
    char *dir = NULL;
    char **paths = NULL;
    size_t nfiles = 0;
    char *failure = NULL;

    /* OAuth can take a long time; re-read the index under the lock so we never
     * write credentials for an account another process removed meanwhile. */
    if (a == accounts_current()) {
        char *active = a->active_email ? gs_strdup(a->active_email) : NULL;
        accounts_load(a);
        if (active) {
            if (accounts_find_exact(a, active) != GS_ACCOUNTS_NPOS) a->active_email = active;
            else free(active);
        }
        if (a->load_err != 0 && a->load_err != GS_ERR_NO_CREDENTIALS) goto done;
    }

    size_t idx = accounts_find_exact(a, email);
    if (idx == GS_ACCOUNTS_NPOS) {
        gs_error_set("account %s is not registered", email);
        goto done;
    }
    canonical = gs_strdup(a->items[idx]);
    target = accounts_token_path(canonical);

    /* Refuse symlinks and collect every distinct credential file belonging to
     * this account, including stale spellings from a hand-edited index. */
    paths = gs_malloc(a->n * sizeof(*paths));
    for (size_t i = 0; i < a->n; i++) {
        if (!gs_email_equal(a->items[i], canonical)) continue;
        char *path = accounts_token_path(a->items[i]);
        int seen = 0;
        for (size_t j = 0; j < nfiles; j++) {
            if (strcmp(paths[j], path) == 0) { seen = 1; break; }
        }
        if (seen) { free(path); continue; }
        int present = 0;
        if (token_file_state(path, &present) != 0) { free(path); goto done; }
        if (!present && strcmp(path, target) != 0) { free(path); continue; }
        paths[nfiles++] = path;
    }

    tmp = stage_token(tok, canonical);
    if (!tmp) goto done;

    dir = accounts_dir();
    /* Commit point: the new, complete credential replaces the old one in a
     * single rename.  No index write is needed, so default/active survive. */
    if (rename(tmp, target) != 0) {
        gs_error_set("could not replace credentials: %s", strerror(errno));
        goto done;
    }
    free(tmp);
    tmp = NULL;

    if (gs_fsync_dir(dir) != 0 && !failure) failure = gs_strdup(gs_error());
    for (size_t j = 0; j < nfiles; j++) {
        if (strcmp(paths[j], target) == 0) continue;
        if (gs_unlink_regular_file(paths[j]) != 0 && !failure)
            failure = gs_strdup(gs_error());
    }
    if (gs_fsync_dir(dir) != 0 && !failure) failure = gs_strdup(gs_error());
    a->load_err = 0;
    rc = 0;

    if (failure) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("account %s replaced, but cleanup failed: %s (%s)",
                     canonical, failure, msg ? msg : "unknown error");
        free(msg);
        free(failure);
        rc = -1;
    }

done:
    if (tmp) (void)gs_unlink_regular_file(tmp);
    free(tmp);
    if (paths) {
        for (size_t j = 0; j < nfiles; j++) free(paths[j]);
    }
    free(paths);
    free(dir);
    free(target);
    free(canonical);
    accounts_unlock();
    return rc;
}

/* Revocation first, then a two-phase local commit:
 *
 *   1. stage the replacement index (fsynced);
 *   2. rename() it over accounts.json and fsync the directory -- the commit
 *      point, after which no stale account reference can exist on disk;
 *   3. delete the credential files and fsync the directory again.
 *
 * A crash before step 2 leaves the old index and its token files intact (only
 * a remotely revoked token).  A crash after step 2 leaves orphaned, unreferenced
 * token files but a consistent index, so recovery needs no journal. */
int accounts_remove(Accounts *a, const char *email)
{
    if (!a) { gs_error_set("invalid accounts pointer"); return -1; }
    if (accounts_lock() != 0) return -1;

    int rc = -1;
    char *canonical = NULL;
    char **paths = NULL;
    char **owners = NULL;
    size_t nfiles = 0;
    char *tmp = NULL;      /* owned until rename() succeeds */
    char *failure = NULL;  /* first post-commit problem, if any */

    /* The global store may have been loaded before another process changed
     * the index.  Re-read it under the lock; keep the process-local selection
     * only if that account still exists. */
    if (a == accounts_current()) {
        char *active = a->active_email ? gs_strdup(a->active_email) : NULL;
        accounts_load(a);
        if (active) {
            if (accounts_find_exact(a, active) != GS_ACCOUNTS_NPOS) a->active_email = active;
            else free(active);
        }
        if (a->load_err != 0 && a->load_err != GS_ERR_NO_CREDENTIALS) goto done;
    }

    size_t idx = resolve_index(a, email);
    if (idx == GS_ACCOUNTS_NPOS) goto done;
    canonical = gs_strdup(a->items[idx]);
    paths = gs_malloc(a->n * sizeof(*paths));
    owners = gs_malloc(a->n * sizeof(*owners));

    for (size_t i = 0; i < a->n; i++) {
        if (!gs_email_equal(a->items[i], canonical)) continue;
        char *path = accounts_token_path(a->items[i]);
        int seen = 0;
        for (size_t j = 0; j < nfiles; j++) {
            if (strcmp(paths[j], path) == 0) { seen = 1; break; }
        }
        if (seen) { free(path); continue; }
        int present = 0;
        if (token_file_state(path, &present) != 0) { free(path); goto done; }
        if (!present) { free(path); continue; }
        paths[nfiles] = path;
        owners[nfiles] = gs_strdup(a->items[i]);
        nfiles++;
    }
    if (nfiles == 0) {
        gs_error_set("no credentials found for %s; cannot revoke", canonical);
        goto done;
    }

    /* Revoke every distinct token belonging to this account: a hand-edited
     * registry can hold several spellings with different stored tokens. */
    for (size_t k = 0; k < nfiles; k++) {
        Token tok;
        token_init(&tok);
        /* token_from_email() re-derives the path from a canonical address, so
         * the token can only come from the account being removed. */
        int trc = token_from_email(&tok, owners[k]);
        if (trc == 0) trc = oauth_revoke(&tok);
        token_free(&tok);
        if (trc != 0) {
            char *msg = gs_strdup(gs_error());
            gs_error_set("could not revoke credentials for %s: %s", canonical,
                         msg ? msg : "unknown error");
            free(msg);
            goto done;
        }
    }

    Accounts next;
    accounts_init(&next);
    for (size_t i = 0; i < a->n; i++) {
        if (!gs_email_equal(a->items[i], canonical)) push_email(&next, a->items[i]);
    }
    next.default_email = (a->default_email && !gs_email_equal(a->default_email, canonical))
                             ? gs_strdup(a->default_email) : NULL;
    next.active_email = (a->active_email && !gs_email_equal(a->active_email, canonical))
                            ? gs_strdup(a->active_email) : NULL;
    accounts_drop(&next, canonical);
    tmp = accounts_stage_index(&next);
    accounts_free(&next);
    if (!tmp) goto done;

    char *dir = accounts_dir();
    char *index = accounts_index_path();
    int renamed = rename(tmp, index) == 0;
    int commit_err = errno;
    if (renamed) {
        free(tmp);
        tmp = NULL; /* ownership moved to accounts.json */
    } else {
        gs_error_set("could not update account configuration: %s", strerror(commit_err));
    }
    free(index);

    if (renamed) {
        if (gs_fsync_dir(dir) != 0 && !failure) failure = gs_strdup(gs_error());
        for (size_t j = 0; j < nfiles; j++) {
            if (gs_unlink_regular_file(paths[j]) != 0 && !failure) {
                failure = gs_strdup(gs_error());
            }
        }
        if (gs_fsync_dir(dir) != 0 && !failure) failure = gs_strdup(gs_error());
        /* The index is already authoritative; keep in-memory state in step. */
        accounts_drop(a, canonical);
        rc = 0;
    }
    free(dir);

    if (failure) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("account %s removed from configuration, but cleanup failed: %s (%s)",
                     canonical, failure, msg ? msg : "unknown error");
        free(msg);
        free(failure);
        rc = -1;
    }

done:
    if (tmp) (void)gs_unlink_regular_file(tmp);
    free(tmp);
    if (paths) {
        for (size_t j = 0; j < nfiles; j++) {
            free(paths[j]);
            free(owners[j]);
        }
    }
    free(paths);
    free(owners);
    free(canonical);
    accounts_unlock();
    return rc;
}

int accounts_set_default(Accounts *a, const char *email)
{
    if (!a) { gs_error_set("invalid accounts pointer"); return -1; }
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
    if (!a) { gs_error_set("invalid accounts pointer"); return -1; }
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

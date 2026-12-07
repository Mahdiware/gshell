#include "accounts.h"

#include "../utils/json.h"
#include "../utils/util.h"
#include "../utils/crypto.h"
#include "../utils/http.h"

#include <ctype.h>
#include <errno.h>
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
    (void)c;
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
            if (*reason)
                gs_error_set("oauth2: cannot fetch token: %d %s\nResponse: %s", res.status, reason, res.body);
            else
                gs_error_set("oauth2: cannot fetch token: %d\nResponse: %s", res.status, res.body);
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

int oauth_revoke(const Token *t)
{
    const char *value = (t->refresh_token && *t->refresh_token) ? t->refresh_token : t->access_token;
    if (!value || !*value) return 0;
    char *enc = gs_url_encode(value);
    char *body = NULL;
    if (asprintf(&body, "token=%s", enc) < 0) { free(enc); return -1; }
    free(enc);
    const char *headers[] = { "Content-Type: application/x-www-form-urlencoded", NULL };
    HttpResult res;
    if (gs_http_request(REVOKE_URL, "POST", body, headers, 15, &res) != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("failed to reach Google: %s", msg);
        free(msg);
        free(body);
        http_result_free(&res);
        return -1;
    }
    free(body);
    if (res.status != 200) {
        const char *reason = gs_http_status_text(res.status);
        if (*reason)
            gs_error_set("Google rejected the token: %d %s", res.status, reason);
        else
            gs_error_set("Google rejected the token: %d", res.status);
        http_result_free(&res);
        return -1;
    }
    http_result_free(&res);
    return 0;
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
    char *h = NULL;
    if (asprintf(&h, "Authorization: Bearer %s", t->access_token) < 0) return NULL;
    return h;
}

int get_token_email(Token *out, char **email)
{
    Token loaded;
    token_init(&loaded);
    int rc = token_from_email(&loaded, email);
    printf("email: %s\n", *email);
    if (rc != 0) {
        token_free(&loaded);
        free(email);
        return rc;
    }
    if (auth_token_valid(&loaded)) {
        token_free(out);
        *out = loaded;
        memset(&loaded, 0, sizeof(loaded));
        /* Re-persist every successfully loaded token, even when no refresh
         * was needed. */
        auth_save_token(out, email ? email : out->email);
        free(email);
        return 0;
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
        token_free(&refreshed);
        char *msg = gs_strdup(gs_error());
        if (strstr(msg, "invalid_grant") || strstr(msg, "expired") || strstr(msg, "revoked"))
            gs_error_set("authentication expired or was revoked; run `gshell auth login` to sign in again");
        else gs_error_set("%s", msg);
        free(msg);
    } else {
        token_free(out);
        *out = refreshed;
        memset(&refreshed, 0, sizeof(refreshed));
        auth_save_token(out, email ? email : loaded.email);
    }
    token_free(&loaded);
    free(email);
    oauth_config_free(&conf);
    return rc;
}


int auth_get_token(Token *out)
{
    Token loaded;
    token_init(&loaded);
    char *email = NULL;
    int rc = auth_load_credentials(&loaded, &email);
    printf("email: %s\n", email);
    if (rc != 0) {
        token_free(&loaded);
        free(email);
        return rc;
    }
    if (auth_token_valid(&loaded)) {
        token_free(out);
        *out = loaded;
        memset(&loaded, 0, sizeof(loaded));
        /* Re-persist every successfully loaded token, even when no refresh
         * was needed. */
        auth_save_token(out, email ? email : out->email);
        free(email);
        return 0;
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
        token_free(&refreshed);
        char *msg = gs_strdup(gs_error());
        if (strstr(msg, "invalid_grant") || strstr(msg, "expired") || strstr(msg, "revoked"))
            gs_error_set("authentication expired or was revoked; run `gshell auth login` to sign in again");
        else gs_error_set("%s", msg);
        free(msg);
    } else {
        token_free(out);
        *out = refreshed;
        memset(&refreshed, 0, sizeof(refreshed));
        auth_save_token(out, email ? email : loaded.email);
    }
    token_free(&loaded);
    free(email);
    oauth_config_free(&conf);
    return rc;
}

int auth_login_into(UI *u, Token *out, char **email)
{
    OAuthConfig conf;
    oauth_config_init(&conf);
    char *verifier = oauth_pkce_verifier();
    if (!verifier) { oauth_config_free(&conf); return -1; }
    char *challenge = oauth_pkce_challenge(verifier);
    char *query = oauth_auth_query(&conf, "gshell-cli", challenge);
    char *auth_url = NULL;
    if (asprintf(&auth_url, "%s?%s", conf.auth_url, query) < 0) auth_url = NULL;
    free(query); free(challenge);

    ui_infof(u, "Go to the following link in your browser, and complete the sign-in prompts:");
    ui_infof(u, "");
    ui_infof(u, "    %s", auth_url ? auth_url : "");
    ui_infof(u, "");

    char *code = NULL;
    int rc = ui_prompt(u, "Once finished, enter the verification code provided in your browser: ", &code);
    if (rc != 0) {
        gs_error_set("failed to read verification code: EOF");
        free(code); free(auth_url); free(verifier); oauth_config_free(&conf);
        return -1;
    }
    if (!*code) {
        gs_error_set("verification code cannot be empty");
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

int auth_login(UI *u)
{
    Token tok;
    token_init(&tok);
    char *email = NULL;
    int rc = auth_login_into(u, &tok, &email);
    if (rc != 0) { token_free(&tok); free(email); return -1; }
    if (auth_save_token(&tok, email ? email : "") != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("failed to save credentials: %s", msg);
        free(msg);
        rc = -1;
    }
    token_free(&tok);
    free(email);
    return rc;
}

int auth_logout(UI *u)
{
    Token tok;
    token_init(&tok);
    int rc = auth_load_token(&tok);
    if (rc == GS_ERR_NO_CREDENTIALS) { gs_error_set("not logged in"); return -1; }
    if (rc != 0) return rc;
    if (oauth_revoke(&tok) != 0) {
        char *msg = gs_strdup(gs_error());
        ui_warnf(u, "Could not revoke credentials: %s", msg);
        free(msg);
    }
    rc = auth_delete_token();
    if (rc == 0) ui_successf(u, "Logged out. Credentials removed.");
    token_free(&tok);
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

int accounts_load(Accounts *a)
{
    accounts_free(a);
    char *path = accounts_index_path();
    int missing = 0;
    size_t len = 0;
    char *data = read_whole_file(path, &len, &missing);
    free(path);
    if (!data) {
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
    Token tok;
    token_init(&tok);
    int rc = get_token_email(&tok, &email);
    if (rc == GS_ERR_NO_CREDENTIALS) { gs_error_set("not logged in"); return -1; }
    if (rc != 0) return rc;
    if (oauth_revoke(&tok) != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("Could not revoke credentials: %s", msg);
        free(msg);
    }
return 0;
    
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

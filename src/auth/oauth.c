#include "oauth.h"

#include "accounts.h"

#include "../utils/crypto.h"
#include "../utils/http.h"
#include "../utils/json.h"
#include "../utils/util.h"

#include <errno.h>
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

int auth_get_token(Token *out)
{
    Token loaded;
    token_init(&loaded);
    char *email = NULL;
    int rc = auth_load_credentials(&loaded, &email);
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

int auth_status(UI *u)
{
    Token tok;
    token_init(&tok);
    int rc = auth_load_token(&tok);
    if (rc != 0) return rc;
    if (!auth_token_valid(&tok)) {
        Token fresh;
        token_init(&fresh);
        rc = auth_get_token(&fresh);
        if (rc != 0) { token_free(&fresh); token_free(&tok); return rc; }
        token_free(&tok);
        tok = fresh;
    }
    ui_successf(u, "Authenticated to Google Cloud Shell");
    char *email = NULL;
    if (auth_email(&email) == 0 && email && *email) ui_printf(u, "  Account: %s\n", email);
    free(email);
    char *path = NULL;
    Accounts *a = accounts_current();
    const char *account = a->active_email ? a->active_email :
                          (a->default_email ? a->default_email : NULL);
    if (account) path = accounts_token_path(account);
    else path = auth_credentials_path();
    if (path) { ui_printf(u, "  Credentials: %s\n", path); free(path); }
    token_free(&tok);
    return 0;
}

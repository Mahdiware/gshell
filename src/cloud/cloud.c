#include "cloud.h"

#include "keys.h"
#include "../auth/accounts.h"
#include "../utils/http.h"
#include "../utils/json.h"

#include <stdlib.h>
#include <unistd.h>

void environment_free(Environment *e)
{
    free(e->name); free(e->state); free(e->ssh_host); free(e->ssh_username);
    sv_free(&e->public_keys);
    memset(e, 0, sizeof(*e));
}

void operation_free(Operation *o)
{
    free(o->name); free(o->error_message); free(o->error_reason); free(o->metadata_state);
    memset(o, 0, sizeof(*o));
}

void connection_free(ConnectionInfo *c)
{
    free(c->host); free(c->username); free(c->key_path);
    memset(c, 0, sizeof(*c));
}

int cloud_client_init(CloudClient *c)
{
    token_init(&c->token);
    c->ui = NULL;
    c->retry = NULL;
    c->step = NULL;
    c->quiet_retries = 0;
    int rc = auth_get_token(&c->token);
    if (rc == GS_ERR_NO_CREDENTIALS) return rc;
    if (rc != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("request to cloudshell failed: Get \"%s/%s\": %s",
                     CLOUDSHELL_BASE, DEFAULT_ENVIRONMENT, msg);
        free(msg);
        return rc;
    }
    /* The token and the process-local selection must name the same Google
     * account.  auth_get_token() loads the selected account's credentials,
     * but check here as well so a stale active_email can never send one
     * account's OAuth token to another account's environment. */
    Accounts *a = accounts_current();
    if (a && a->active_email && *a->active_email && c->token.email && *c->token.email &&
        !gs_email_equal(a->active_email, c->token.email)) {
        gs_error_set("account mismatch: selected %s but loaded credentials belong to %s",
                     a->active_email, c->token.email);
        cloud_client_free(c);
        return -1;
    }
    return 0;
}

void cloud_client_free(CloudClient *c)
{
    token_free(&c->token);
    c->ui = NULL;
    c->retry = NULL;
    c->step = NULL;
    c->quiet_retries = 0;
}

static int ensure_token(CloudClient *c)
{
    if (auth_token_valid(&c->token)) return 0;
    return auth_get_token(&c->token);
}

static const char *const *auth_headers(CloudClient *c, char **buf)
{
    if (ensure_token(c) != 0) return NULL;
    *buf = auth_bearer_header(&c->token);
    static const char *headers[2];
    headers[0] = *buf;
    headers[1] = NULL;
    return headers;
}

/* Force an OAuth refresh after Google rejects an otherwise valid token. */
static int refresh_token(CloudClient *c)
{
    OAuthConfig conf;
    oauth_config_init(&conf);
    Token fresh;
    token_init(&fresh);
    if (c->token.refresh_token) fresh.refresh_token = gs_strdup(c->token.refresh_token);
    int rc = oauth_refresh(&conf, c->token.refresh_token, &fresh);
    if (rc == 0) {
        Accounts *a = accounts_current();
        /* Own the address before token_free(): it may be the only copy when
         * no account was explicitly activated in this process. */
        const char *source = (a && a->active_email && *a->active_email) ? a->active_email : c->token.email;
        char *email = gs_strdup(source ? source : "");
        token_free(&c->token);
        c->token = fresh;
        memset(&fresh, 0, sizeof(fresh));
        auth_save_token(&c->token, email);
        free(email);
    } else {
        char *msg = gs_strdup(gs_error());
        if (strstr(msg, "invalid_grant") || strstr(msg, "expired") || strstr(msg, "revoked"))
            gs_error_set("authentication expired or was revoked; run `gshell accounts add` to sign in again");
        else gs_error_set("%s", msg);
        free(msg);
    }
    token_free(&fresh);
    oauth_config_free(&conf);
    return rc;
}

/* Use the selected account's explicit resource name so session initialization
 * always targets the account resolved by the centralized selector. */
static char *environment_name(CloudClient *c)
{
    /* The OAuth token is authoritative for the API request: it determines
     * which user the service may act as.  The process-local selection is only
     * a fallback for a token that predates the canonical-email binding. */
    const char *email = (c->token.email && *c->token.email) ? c->token.email : NULL;
    Accounts *a = accounts_current();
    if (!email && a && a->active_email && *a->active_email) email = a->active_email;
    if (!email || !*email || strchr(email, '/') || strchr(email, ' ')) {
        char *fallback = NULL;
        if (asprintf(&fallback, "%s/%s", CLOUDSHELL_BASE, DEFAULT_ENVIRONMENT) < 0) return NULL;
        return fallback;
    }
    char *name = NULL;
    if (asprintf(&name, "users/%s/environments/default", email) < 0) return NULL;
    return name;
}

static char *environment_url(CloudClient *c)
{
    char *name = environment_name(c);
    char *url = NULL;
    if (name) {
        if (asprintf(&url, "%s/%s", CLOUDSHELL_BASE, name) < 0) url = NULL;
        free(name);
    }
    return url;
}

static char *operation_url(const char *op_name)
{
    char *url = NULL;
    if (asprintf(&url, "%s/%s", CLOUDSHELL_BASE, op_name) < 0) return NULL;
    return url;
}

/* Retry status is delivered to the single progress-line owner.  With no
 * active step, non-interactive streams get plain lines while terminals stay
 * silent until a real error is printed. */
static void cloud_retry_progress(int attempt, const RetryEvent *event,
                                 long delay_ms, void *ctx)
{
    CloudClient *c = ctx;
    if (!c || !c->ui || c->quiet_retries) return;
    char status[128];
    gs_retry_status(status, sizeof(status), attempt, delay_ms);
    if (c->step) {
        ui_step_update(c->step, status);
    } else if (!c->ui->err_tty) {
        /* Pipes and logs get ordinary line-based messages.  On a terminal
         * with no active progress line, retry silently: the Go client shows
         * no per-request retry text either, and the final error is printed
         * by the CLI if the operation really fails. */
        ui_infof(c->ui, "%s - %s", gs_retry_reason(event), status);
    }
}

/* Central HTTP entry point for Cloud Shell calls. It applies the retry policy
 * and performs at most one OAuth refresh when Google answers 401. */
static int cloud_http(CloudClient *c, const char *url, const char *method, const char *payload,
                      const char *content_type, HttpResult *out)
{
    memset(out, 0, sizeof(*out));
    for (int auth_try = 0; auth_try < 2; auth_try++) {
        char *header = NULL;
        const char *const *auth = auth_headers(c, &header);
        if (!auth) return -1;
        const char *all[3];
        int n = 0;
        if (content_type) all[n++] = content_type;
        all[n++] = auth[0];
        all[n] = NULL;

        HttpOptions opts;
        memset(&opts, 0, sizeof(opts));
        opts.state = c->retry;
        opts.progress = cloud_retry_progress;
        opts.progress_ctx = c;
        opts.verbose = c->ui ? c->ui->verbose : 0;

        int rc = gs_http_request_with_options(url, method, payload, all,
                                              CLOUDSHELL_API_TIMEOUT_SECONDS, &opts, out);
        free(header);
        if (rc != 0) return -1;
        /* Keep the final 401 response (including its body) for the caller.
         * Clearing it here made the caller report "HTTP 0" with a NULL body
         * after a failed or already-attempted credential refresh. */
        if (out->status != 401 || auth_try == 1) return 0;
        if (refresh_token(c) != 0) return 0;
        http_result_free(out);
    }
    return 0;
}

char *environment_account(const Environment *e)
{
    if (!e->name || !gs_startswith(e->name, "users/")) return gs_strdup("");
    const char *rest = e->name + strlen("users/");
    const char *sep = strstr(rest, "/environments/");
    if (!sep || sep == rest) return gs_strdup("");
    size_t n = (size_t)(sep - rest);
    if (n == 2 && strncmp(rest, "me", 2) == 0) return gs_strdup("");
    return gs_strndup(rest, n);
}

int cloud_environment_account_check(const Environment *e, const char *email)
{
    char *api_account = environment_account(e);
    if (!api_account || !*api_account) { free(api_account); return 0; }
    int match = email && *email && gs_email_equal(api_account, email);
    if (!match) {
        gs_error_set("Cloud Shell environment belongs to %s, but %s is selected",
                     api_account, email && *email ? email : "(no account selected)");
    }
    free(api_account);
    return match ? 0 : -1;
}

static void parse_environment(Environment *out, Json *j)
{
    out->name = gs_strdup(json_get_str(j, "name", ""));
    out->state = gs_strdup(json_get_str(j, "state", ""));
    out->ssh_host = gs_strdup(json_get_str(j, "sshHost", ""));
    out->ssh_username = gs_strdup(json_get_str(j, "sshUsername", ""));
    out->ssh_port = json_get_int(j, "sshPort", 0);
    Json *keys = json_get(j, "publicKeys");
    for (size_t i = 0; i < json_size(keys); i++) {
        Json *k = json_at(keys, i);
        if (k && k->type == J_STR) sv_push(&out->public_keys, k->str);
    }
}

static void parse_operation(Operation *out, Json *j)
{
    out->name = gs_strdup(json_get_str(j, "name", ""));
    out->done = json_get_bool(j, "done", 0);
    Json *meta = json_get(j, "metadata");
    if (meta && meta->type == J_OBJ) out->metadata_state = gs_strdup(json_get_str(meta, "state", ""));
    Json *err = json_get(j, "error");
    if (err && err->type == J_OBJ) {
        out->has_error = 1;
        out->error_code = json_get_int(err, "code", 0);
        out->error_message = gs_strdup(json_get_str(err, "message", ""));
        Json *details = json_get(err, "details");
        for (size_t i = 0; i < json_size(details); i++) {
            Json *d = json_at(details, i);
            const char *code = json_get_str(d, "code", "");
            const char *reason = json_get_str(d, "reason", "");
            if (*code) { out->error_reason = gs_strdup(code); break; }
            if (*reason) { out->error_reason = gs_strdup(reason); break; }
        }
    }
}

static int check_operation(Operation *op)
{
    /* Google may return an error object with code 0 and no message; still
     * report it as "cloud shell operation failed (0)". */
    if (!op || !op->has_error) return 0;
    const char *reason = op->error_reason ? op->error_reason : "";
    if (strcmp(reason, "QUOTA_EXCEEDED") == 0) {
        gs_error_set("cloud shell quota exceeded: weekly free hours are used up");
        return -1;
    }
    if (op->error_message && *op->error_message) {
        gs_error_set("cloud shell operation failed: %s", op->error_message);
        return -1;
    }
    if (*reason) {
        char *lower = gs_lower_copy(reason);
        gs_error_set("cloud shell operation failed: %s", lower);
        free(lower);
        return -1;
    }
    gs_error_set("cloud shell operation failed (%d)", op->error_code);
    return -1;
}

int cloud_get_environment(CloudClient *c, Environment *out)
{
    char *url = environment_url(c);
    if (!url) { gs_error_set("failed to build cloud shell URL"); return -1; }
    HttpResult res;
    int rc = cloud_http(c, url, "GET", NULL, NULL, &res);
    if (rc != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("request to cloudshell failed: %s", msg);
        free(msg);
    } else if (res.status != 200) {
        gs_error_set("failed to get environment (%d): %s", res.status, res.body);
        rc = -1;
    } else {
        Json *j = json_parse_string(res.body);
        if (!j) {
            char *msg = gs_strdup(gs_error());
            gs_error_set("failed to decode environment response: %s", msg);
            free(msg);
            rc = -1;
        } else if (j->type != J_OBJ) {
            gs_error_set("failed to decode environment response: expected object");
            rc = -1;
        } else {
            parse_environment(out, j);
            rc = 0;
        }
        json_free(j);
    }
    free(url);
    http_result_free(&res);
    return rc;
}

static int post_operation(CloudClient *c, const char *suffix, const char *payload,
                          const char *transport_error, const char *status_error, Operation *out)
{
    char *name = environment_name(c);
    char *url = NULL;
    if (name && asprintf(&url, "%s/%s:%s", CLOUDSHELL_BASE, name, suffix) < 0) url = NULL;
    free(name);
    if (!url) { gs_error_set("failed to build cloud shell URL"); return -1; }
    const char *ct = "Content-Type: application/json";
    HttpResult res;
    int rc = cloud_http(c, url, "POST", payload ? payload : "{}", ct, &res);
    if (rc != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("%s: %s", transport_error, msg);
        free(msg);
    } else if (res.status != 200) {
        gs_error_set("%s (%d): %s", status_error, res.status, res.body);
        rc = -1;
    } else {
        Json *j = json_parse_string(res.body);
        if (!j) { rc = -1; }
        else if (j->type != J_OBJ) {
            gs_error_set("failed to decode operation response: expected object"); rc = -1;
        }
        else { parse_operation(out, j); rc = 0; }
        json_free(j);
    }
    free(url);
    http_result_free(&res);
    return rc;
}

int cloud_add_public_key(CloudClient *c, const char *public_key, Operation *out)
{
    char *trimmed = gs_trim(public_key);
    char *q = json_quote(trimmed);
    char *payload = NULL;
    if (asprintf(&payload, "{\"key\":%s}", q) < 0) payload = NULL;
    free(q); free(trimmed);
    int rc = post_operation(c, "addPublicKey", payload, "failed to send public key",
                            "add public key failed", out);
    free(payload);
    return rc;
}

int cloud_start_environment(CloudClient *c, const char *access_token, Operation *out)
{
    char *payload;
    if (access_token && *access_token) {
        char *q = json_quote(access_token);
        if (asprintf(&payload, "{\"accessToken\":%s}", q) < 0) payload = NULL;
        free(q);
    } else payload = gs_strdup("{}");
    int rc = post_operation(c, "start", payload, "start environment request failed",
                            "start environment failed", out);
    free(payload);
    return rc;
}

int cloud_authorize_environment(CloudClient *c)
{
    if (ensure_token(c) != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("failed to load access token: %s", msg);
        free(msg);
        return -1;
    }
    char *q = json_quote(c->token.access_token);
    char *payload = NULL;
    if (asprintf(&payload, "{\"accessToken\":%s}", q) < 0) payload = NULL;
    free(q);
    char *name = environment_name(c);
    char *url = NULL;
    if (name && asprintf(&url, "%s/%s:authorize", CLOUDSHELL_BASE, name) < 0) url = NULL;
    free(name);
    if (!url) { free(payload); gs_error_set("failed to build cloud shell URL"); return -1; }
    HttpResult res;
    int rc = cloud_http(c, url, "POST", payload, "Content-Type: application/json", &res);
    if (rc != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("authorize environment request failed: %s", msg);
        free(msg);
    } else if (res.status != 200) {
        gs_error_set("authorize environment failed (%d): %s", res.status, res.body);
        rc = -1;
    }
    free(url); free(payload);
    http_result_free(&res);
    return rc;
}

int cloud_wait_operation(CloudClient *c, const char *op_name)
{
    char *url = operation_url(op_name);
    if (!url) { gs_error_set("failed to build operation URL"); return -1; }
    int rc = -1;
    time_t deadline = time(NULL) + CLOUDSHELL_OP_TIMEOUT_SECONDS;
    char *last_state = NULL;
    /* LRO polling is internal to the startup step: transient poll failures are
     * retried silently instead of producing a stream of retry messages. */
    int saved_quiet = c->quiet_retries;
    c->quiet_retries = 1;
    for (;;) {
        if (time(NULL) > deadline) {
            gs_error_set("timed out waiting for cloud shell operation");
            break;
        }
        sleep(1);
        HttpResult res;
        if (cloud_http(c, url, "GET", NULL, NULL, &res) != 0) {
            http_result_free(&res);
            break;
        }
        Json *j = json_parse_string(res.body);
        http_result_free(&res);
        if (!j) break;
        Operation op;
        memset(&op, 0, sizeof(op));
        parse_operation(&op, j);
        json_free(j);

        if (op.metadata_state && *op.metadata_state &&
            (!last_state || strcmp(last_state, op.metadata_state) != 0)) {
            const char *msg = NULL;
            if (strcmp(op.metadata_state, "UNARCHIVING_DISK") == 0)
                msg = "restoring disk";
            else if (strcmp(op.metadata_state, "AWAITING_COMPUTE_RESOURCES") == 0)
                msg = "waiting for resources";
            if (msg && c->step) ui_step_update(c->step, msg);
            else if (msg && c->ui) ui_infof(c->ui, "%s...", msg);
            free(last_state);
            last_state = gs_strdup(op.metadata_state);
        }
        if (op.done) {
            rc = check_operation(&op);
            operation_free(&op);
            break;
        }
        operation_free(&op);
    }
    c->quiet_retries = saved_quiet;
    free(last_state);
    free(url);
    return rc;
}

static int wait_for_running(CloudClient *c, Environment *out)
{
    time_t deadline = time(NULL) + CLOUDSHELL_STARTUP_TIMEOUT_SECONDS;
    int rc = -1;
    int saved_quiet = c->quiet_retries;
    c->quiet_retries = 1;
    for (;;) {
        Environment env;
        memset(&env, 0, sizeof(env));
        if (cloud_get_environment(c, &env) != 0) break;
        if (strcmp(env.state, "RUNNING") == 0) {
            environment_free(out);
            *out = env;
            rc = 0;
            break;
        }
        if (strcmp(env.state, "DELETING") == 0 || strcmp(env.state, "STATE_UNSPECIFIED") == 0) {
            char *lower = gs_lower_copy(env.state);
            gs_error_set("cloud shell is unavailable (state: %s)", lower);
            free(lower);
            environment_free(&env);
            break;
        }
        if (time(NULL) > deadline) {
            char *lower = gs_lower_copy(env.state);
            gs_error_set("cloud shell did not start within %d seconds (state: %s)",
                         CLOUDSHELL_STARTUP_TIMEOUT_SECONDS, lower);
            free(lower);
            environment_free(&env);
            break;
        }
        environment_free(&env);
        sleep(2);
    }
    c->quiet_retries = saved_quiet;
    return rc;
}

int cloud_prepare(CloudClient *c, UI *ui, ConnectionInfo *out)
{
    c->ui = ui;

    KeyManager km;
    if (keymanager_init(&km) != 0) return -1;
    char *priv_path = NULL, *pub_str = NULL;
    if (keymanager_get_or_create(&km, &priv_path, &pub_str) != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("failed to initialize SSH keys: %s", msg);
        free(msg);
        keymanager_free(&km);
        return -1;
    }

    Environment env;
    memset(&env, 0, sizeof(env));
    if (cloud_get_environment(c, &env) != 0) {
        keymanager_free(&km); free(priv_path); free(pub_str);
        return -1;
    }
    /* Refuse to authorize a key on an environment that the API says belongs
     * to a different Google account.  Without this check a stale or spoofed
     * resource name could silently redirect the connection. */
    const char *selected = (c->token.email && *c->token.email) ? c->token.email : NULL;
    if (!selected) {
        Accounts *a = accounts_current();
        if (a && a->active_email) selected = a->active_email;
    }
    if (cloud_environment_account_check(&env, selected) != 0) {
        environment_free(&env); keymanager_free(&km); free(priv_path); free(pub_str);
        return -1;
    }

    int has_key = 0;
    for (size_t i = 0; i < env.public_keys.n; i++) {
        char *t = gs_trim(env.public_keys.items[i]);
        if (strcmp(t, pub_str) == 0) has_key = 1;
        free(t);
        if (has_key) break;
    }

    if (!has_key) {
        Operation op;
        memset(&op, 0, sizeof(op));
        int rc = cloud_add_public_key(c, pub_str, &op);
        if (rc == 0) rc = check_operation(&op);
        if (rc == 0 && !op.done) rc = cloud_wait_operation(c, op.name);
        operation_free(&op);
        if (rc != 0) { environment_free(&env); keymanager_free(&km); free(priv_path); free(pub_str); return -1; }
    }

    if (strcmp(env.state, "RUNNING") != 0) {
        /* The Go client wraps the start request, LRO polling and the RUNNING
         * wait in a single Step.  Do the same: one spinner, no per-poll lines. */
        Step *step = ui ? ui_step_start(ui, "Starting Cloud Shell") : NULL;
        c->step = step;
        char *access_token = auth_token_valid(&c->token) ? gs_strdup(c->token.access_token) : gs_strdup("");
        Operation op;
        memset(&op, 0, sizeof(op));
        int rc = cloud_start_environment(c, access_token, &op);
        if (rc == 0) rc = check_operation(&op);
        if (rc == 0 && !op.done) rc = cloud_wait_operation(c, op.name);
        if (rc == 0) rc = wait_for_running(c, &env);
        operation_free(&op);
        free(access_token);
        c->step = NULL;
        if (step) {
            /* `gshell run` never prints a readiness/success line: remote
             * stdout/stderr are its only output.  Other commands keep the
             * established "Cloud Shell ready (…)" progress result. */
            if (ui && ui->quiet_ready)
                ui_step_finish_silent(step);
            else
                ui_step_finish(step, rc == 0, rc == 0 ? "Cloud Shell ready" : NULL);
        }
        if (rc != 0) { environment_free(&env); keymanager_free(&km); free(priv_path); free(pub_str); return -1; }
    }

    if (cloud_authorize_environment(c) != 0) {
        environment_free(&env); keymanager_free(&km); free(priv_path); free(pub_str);
        return -1;
    }
    if (!env.ssh_host || !*env.ssh_host) {
        gs_error_set("cloud shell is running but returned no SSH host");
        environment_free(&env); keymanager_free(&km); free(priv_path); free(pub_str);
        return -1;
    }
    out->host = gs_strdup(env.ssh_host);
    out->port = env.ssh_port > 0 ? env.ssh_port : 22;
    out->username = gs_strdup(env.ssh_username ? env.ssh_username : "");
    out->key_path = gs_strdup(priv_path);
    environment_free(&env);
    keymanager_free(&km);
    free(priv_path); free(pub_str);
    return 0;
}

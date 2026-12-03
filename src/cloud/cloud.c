#include "cloud.h"

#include "keys.h"
#include "../utils/http.h"
#include "../utils/json.h"

#include <unistd.h>

#define CLOUDSHELL_HTTP_TIMEOUT 30
#define CLOUDSHELL_OP_TIMEOUT_SECONDS 600

void environment_free(Environment *e)
{
    free(e->name); free(e->state); free(e->ssh_host); free(e->ssh_username);
    sv_free(&e->public_keys);
    memset(e, 0, sizeof(*e));
}

void operation_free(Operation *o)
{
    free(o->name); free(o->error_message); free(o->error_reason);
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
    int rc = auth_get_token(&c->token);
    if (rc == GS_ERR_NO_CREDENTIALS) return rc;
    if (rc != 0) {
        /* Token refresh happens inside the authenticated HTTP transport, so
         * the failing request is named in the error. */
        char *msg = gs_strdup(gs_error());
        gs_error_set("request to cloudshell failed: Get \"%s/%s\": %s",
                     CLOUDSHELL_BASE, DEFAULT_ENVIRONMENT, msg);
        free(msg);
    }
    return rc;
}

void cloud_client_free(CloudClient *c) { token_free(&c->token); }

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
        char *lower = gs_strdup(reason);
        for (char *p = lower; *p; p++) if (*p >= 'A' && *p <= 'Z') *p += 32;
        gs_error_set("cloud shell operation failed: %s", lower);
        free(lower);
        return -1;
    }
    gs_error_set("cloud shell operation failed (%d)", op->error_code);
    return -1;
}

int cloud_get_environment(CloudClient *c, Environment *out)
{
    char *header = NULL;
    const char *const *headers = auth_headers(c, &header);
    if (!headers) return -1;
    char *url = NULL;
    if (asprintf(&url, "%s/%s", CLOUDSHELL_BASE, DEFAULT_ENVIRONMENT) < 0) url = NULL;
    HttpResult res;
    int rc = gs_http_request(url, "GET", NULL, headers, CLOUDSHELL_HTTP_TIMEOUT, &res);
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
    free(header);
    http_result_free(&res);
    return rc;
}

static int post_operation(CloudClient *c, const char *suffix, const char *payload,
                          const char *transport_error, const char *status_error, Operation *out)
{
    char *header = NULL;
    const char *const *headers = auth_headers(c, &header);
    if (!headers) return -1;
    char *url = NULL;
    if (asprintf(&url, "%s/%s:%s", CLOUDSHELL_BASE, DEFAULT_ENVIRONMENT, suffix) < 0) url = NULL;
    const char *ct[] = { "Content-Type: application/json", NULL };
    const char *all[4];
    int n = 0;
    all[n++] = ct[0];
    if (header) all[n++] = header;
    all[n] = NULL;
    (void)headers;

    HttpResult res;
    int rc = gs_http_request(url, "POST", payload ? payload : "{}", all, CLOUDSHELL_HTTP_TIMEOUT, &res);
    if (rc != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("%s: %s", transport_error, msg);
        free(msg);
    } else if (res.status != 200) {
        gs_error_set("%s (%d): %s", status_error, res.status, res.body);
        rc = -1;
    } else {
        Json *j = json_parse_string(res.body);
        if (!j) { rc = -1; } /* json_parse_string already set the decoder error */
        else if (j->type != J_OBJ) {
            gs_error_set("failed to decode operation response: expected object"); rc = -1;
        }
        else { parse_operation(out, j); rc = 0; }
        json_free(j);
    }
    free(url);
    free(header);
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
    char *header = auth_bearer_header(&c->token);
    const char *headers[] = { "Content-Type: application/json", header, NULL };
    char *url = NULL;
    if (asprintf(&url, "%s/%s:authorize", CLOUDSHELL_BASE, DEFAULT_ENVIRONMENT) < 0) url = NULL;
    HttpResult res;
    int rc = gs_http_request(url, "POST", payload, headers, CLOUDSHELL_HTTP_TIMEOUT, &res);
    if (rc != 0) {
        char *msg = gs_strdup(gs_error());
        gs_error_set("authorize environment request failed: %s", msg);
        free(msg);
    } else if (res.status != 200) {
        gs_error_set("authorize environment failed (%d): %s", res.status, res.body);
        rc = -1;
    }
    free(url); free(header); free(payload);
    http_result_free(&res);
    return rc;
}

int cloud_wait_operation(CloudClient *c, const char *op_name)
{
    char *header = NULL;
    const char *const *headers = auth_headers(c, &header);
    if (!headers) return -1;
    char *url = NULL;
    if (asprintf(&url, "%s/%s", CLOUDSHELL_BASE, op_name) < 0) url = NULL;
    int rc = -1;
    time_t deadline = time(NULL) + CLOUDSHELL_OP_TIMEOUT_SECONDS;
    for (;;) {
        if (time(NULL) > deadline) {
            gs_error_set("timed out waiting for cloud shell operation");
            break;
        }
        sleep(1);
        HttpResult res;
        if (gs_http_request(url, "GET", NULL, headers, CLOUDSHELL_HTTP_TIMEOUT, &res) != 0) {
            rc = -1;
            http_result_free(&res);
            break;
        }
        Json *j = json_parse_string(res.body);
        http_result_free(&res);
        if (!j) { rc = -1; break; }
        Operation op;
        memset(&op, 0, sizeof(op));
        parse_operation(&op, j);
        json_free(j);
        if (op.done) {
            rc = check_operation(&op);
            operation_free(&op);
            break;
        }
        operation_free(&op);
    }
    free(url);
    free(header);
    return rc;
}

static int wait_for_running(CloudClient *c, Environment *out)
{
    time_t deadline = time(NULL) + 90;
    for (;;) {
        Environment env;
        memset(&env, 0, sizeof(env));
        if (cloud_get_environment(c, &env) != 0) return -1;
        if (strcmp(env.state, "RUNNING") == 0) {
            environment_free(out);
            *out = env;
            return 0;
        }
        if (time(NULL) > deadline) {
            char *lower = gs_strdup(env.state ? env.state : "");
            for (char *p = lower; *p; p++) if (*p >= 'A' && *p <= 'Z') *p += 32;
            gs_error_set("cloud shell did not start (state: %s)", lower);
            free(lower);
            environment_free(&env);
            return -1;
        }
        environment_free(&env);
        sleep(2);
    }
}

int cloud_prepare(CloudClient *c, UI *ui, ConnectionInfo *out)
{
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
        Step *step = ui ? ui_step_start(ui, "Starting your Cloud Shell machine") : NULL;
        char *access_token = auth_token_valid(&c->token) ? gs_strdup(c->token.access_token) : gs_strdup("");
        Operation op;
        memset(&op, 0, sizeof(op));
        int rc = cloud_start_environment(c, access_token, &op);
        if (rc == 0) rc = check_operation(&op);
        if (rc == 0 && !op.done) rc = cloud_wait_operation(c, op.name);
        if (rc == 0) rc = wait_for_running(c, &env);
        operation_free(&op);
        free(access_token);
        if (step) { if (rc == 0) ui_step_done(step); else ui_step_fail(step); }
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

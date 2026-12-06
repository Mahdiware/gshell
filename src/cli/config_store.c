#include "config_store.h"

#include "../auth/storage.h"
#include "../utils/json.h"
#include "../utils/util.h"

#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

static int invalid_project(const char *id)
{
    char *quoted = json_quote(id ? id : "");
    gs_error_set("invalid project ID %s: use 6-30 lowercase letters, digits, or hyphens", quoted);
    free(quoted);
    return -1;
}

int config_validate_project(const char *id)
{
    if (!id) return invalid_project(id);
    size_t n = strlen(id);
    if (n < 6 || n > 30) return invalid_project(id);
    if (id[0] < 'a' || id[0] > 'z') return invalid_project(id);
    for (size_t i = 1; i + 1 < n; i++) {
        char c = id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
            return invalid_project(id);
    }
    char last = id[n - 1];
    if (!((last >= 'a' && last <= 'z') || (last >= '0' && last <= '9')))
        return invalid_project(id);
    return 0;
}

/* ---------- JSON tree helpers (used to preserve unknown config fields) ---------- */

static Json *json_new(JType type)
{
    Json *j = gs_malloc(sizeof(*j));
    memset(j, 0, sizeof(*j));
    j->type = type;
    return j;
}

static Json *json_new_str(const char *s)
{
    Json *j = json_new(J_STR);
    j->str = gs_strdup(s ? s : "");
    return j;
}

static Json *json_new_bool(int value)
{
    Json *j = json_new(J_BOOL);
    j->boolean = value ? 1 : 0;
    return j;
}

static void json_set_member(Json *obj, const char *key, Json *value)
{
    for (size_t i = 0; i < obj->n; i++) {
        if (strcmp(obj->keys[i], key) == 0) {
            json_free(obj->items[i]);
            obj->items[i] = value;
            return;
        }
    }
    if (obj->n + 1 >= obj->cap) {
        size_t cap = obj->cap ? obj->cap * 2 : 8;
        obj->items = gs_realloc(obj->items, cap * sizeof(*obj->items));
        obj->keys = gs_realloc(obj->keys, cap * sizeof(*obj->keys));
        obj->cap = cap;
    }
    obj->keys[obj->n] = gs_strdup(key);
    obj->items[obj->n] = value;
    obj->n++;
    obj->keys[obj->n] = NULL;
    obj->items[obj->n] = NULL;
}

static void json_remove_member(Json *obj, const char *key)
{
    for (size_t i = 0; i < obj->n; i++) {
        if (strcmp(obj->keys[i], key) != 0) continue;
        json_free(obj->items[i]);
        free(obj->keys[i]);
        for (size_t j = i + 1; j < obj->n; j++) {
            obj->items[j - 1] = obj->items[j];
            obj->keys[j - 1] = obj->keys[j];
        }
        obj->n--;
        obj->items[obj->n] = NULL;
        obj->keys[obj->n] = NULL;
        return;
    }
}

/* Returns an object tree; a missing file yields an empty object. */
static int read_config_json(Json **out)
{
    char *path = auth_config_path();
    if (!path) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) {
        if (errno == ENOENT) {
            *out = json_parse_string("{}");
            free(path);
            return 0;
        }
        gs_error_set("failed to read config file: %s", strerror(errno));
        free(path);
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f); free(path); gs_error_set("failed to read config file"); return -1;
    }
    long len = ftell(f);
    if (len < 0) {
        fclose(f); free(path); gs_error_set("failed to read config file"); return -1;
    }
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
        gs_error_set("failed to parse config file: %s", msg);
        free(msg);
        return -1;
    }
    if (j->type != J_OBJ) {
        /* A non-object document has never held GShell settings; keep the
         * historical behaviour of ignoring it rather than failing commands. */
        json_free(j);
        j = json_parse_string("{}");
    }
    *out = j;
    return 0;
}

static int write_config_json(const Json *j)
{
    char *path = auth_config_path();
    if (!path) return -1;
    char *dir = gs_dirname(path);
    if (gs_ensure_dir(dir, 0700) != 0) { free(dir); free(path); return -1; }
    free(dir);
    char *text = json_write(j);
    int rc = gs_write_file_private(path, text, 0600);
    free(text);
    free(path);
    return rc;
}

void app_config_init(AppConfig *c)
{
    memset(c, 0, sizeof(*c));
    c->project = gs_strdup("");
    keep_alive_settings_init(&c->keep_alive);
}

void app_config_free(AppConfig *c)
{
    if (!c) return;
    free(c->project);
    keep_alive_settings_free(&c->keep_alive);
    memset(c, 0, sizeof(*c));
}

int app_config_load(AppConfig *c)
{
    Json *j = NULL;
    if (read_config_json(&j) != 0) return -1;

    free(c->project);
    c->project = gs_strdup(json_get_str(j, "project", ""));

    Json *ka = json_get(j, "keep_alive");
    if (ka && ka->type == J_OBJ) {
        Json *enabled = json_get(ka, "enabled");
        if (enabled && enabled->type == J_BOOL) c->keep_alive.enabled = enabled->boolean;
        const char *command = json_get_str(ka, "command", NULL);
        if (command) {
            free(c->keep_alive.command);
            c->keep_alive.command = gs_strdup(command);
        }
        const char *interval = json_get_str(ka, "interval", NULL);
        if (interval) {
            free(c->keep_alive.interval_text);
            c->keep_alive.interval_text = gs_strdup(interval);
        }
    }
    /* The section may be malformed while the rest of the file is fine: record
     * the problem for callers that actually want to use keep-alive. */
    (void)keep_alive_settings_validate(&c->keep_alive);
    json_free(j);
    return 0;
}

int app_config_save(const AppConfig *c)
{
    Json *j = NULL;
    if (read_config_json(&j) != 0) return -1;

    if (c->project && *c->project) json_set_member(j, "project", json_new_str(c->project));
    else json_remove_member(j, "project");

    Json *ka = json_get(j, "keep_alive");
    if (!ka || ka->type != J_OBJ) {
        ka = json_new(J_OBJ);
        json_set_member(j, "keep_alive", ka);
    }
    json_set_member(ka, "enabled", json_new_bool(c->keep_alive.enabled));
    json_set_member(ka, "command", json_new_str(c->keep_alive.command));
    json_set_member(ka, "interval", json_new_str(c->keep_alive.interval_text));

    int rc = write_config_json(j);
    json_free(j);
    return rc;
}

static int load_keep_alive(KeepAliveSettings *out, int require_valid)
{
    if (!out) return -1;
    AppConfig c;
    app_config_init(&c);
    if (app_config_load(&c) != 0) {
        app_config_free(&c);
        return -1;
    }
    /* A disabled keep-alive section is never used, so a malformed interval in
     * it must not prevent an otherwise normal session from starting. */
    if (require_valid && c.keep_alive.enabled && !c.keep_alive.valid) {
        gs_error_set("%s", c.keep_alive.error ? c.keep_alive.error : "invalid keep-alive configuration");
        app_config_free(&c);
        return -1;
    }
    *out = c.keep_alive;
    memset(&c.keep_alive, 0, sizeof(c.keep_alive));
    app_config_free(&c);
    return 0;
}

int config_load_keep_alive(KeepAliveSettings *out)
{
    return load_keep_alive(out, 1);
}

int config_load_keep_alive_unvalidated(KeepAliveSettings *out)
{
    return load_keep_alive(out, 0);
}

int config_load(char **project)
{
    AppConfig c;
    app_config_init(&c);
    if (app_config_load(&c) != 0) {
        app_config_free(&c);
        return -1;
    }
    /* Validation of an unused keep-alive section is not a project error. */
    gs_error_clear();
    *project = gs_strdup(c.project);
    app_config_free(&c);
    return 0;
}

int config_save(const char *project)
{
    AppConfig c;
    app_config_init(&c);
    if (app_config_load(&c) != 0) {
        app_config_free(&c);
        return -1;
    }
    free(c.project);
    c.project = gs_strdup(project ? project : "");
    int rc = app_config_save(&c);
    app_config_free(&c);
    return rc;
}

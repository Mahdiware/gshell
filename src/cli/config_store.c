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

int config_load(char **project)
{
    char *path = auth_config_path();
    if (!path) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) {
        if (errno == ENOENT) {
            *project = gs_strdup("");
            free(path);
            return 0;
        }
        gs_error_set("failed to read config file: %s", strerror(errno));
        free(path);
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); free(path); gs_error_set("failed to read config file"); return -1; }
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
    const char *p = json_get_str(j, "project", "");
    *project = gs_strdup(p);
    json_free(j);
    return 0;
}

int config_save(const char *project)
{
    char *path = auth_config_path();
    char *dir = gs_dirname(path);
    if (gs_ensure_dir(dir, 0700) != 0) { free(dir); free(path); return -1; }
    free(dir);

    Str s;
    str_init(&s);
    if (project && *project) {
        char *q = json_quote(project);
        str_appendf(&s, "{\n  \"project\": %s\n}", q);
        free(q);
    } else {
        str_append(&s, "{}");
    }
    int rc = gs_write_file_private(path, s.data, 0600);
    str_free(&s);
    free(path);
    return rc;
}

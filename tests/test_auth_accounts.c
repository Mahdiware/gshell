/* Focused tests for the GShell authentication/account lifecycle.
 *
 * The HTTP transport is replaced at link time (see Makefile's --wrap), so
 * revocation and refresh scenarios are deterministic and need no network.
 * All token strings below are inert test sentinels, never real credentials.
 */
#include "../src/auth/accounts.h"
#include "../src/auth/storage.h"
#include "../src/cli/cli.h"
#include "../src/cli/config_store.h"
#include "../src/cli/persistent.h"
#include "../src/cloud/keys.h"
#include "../src/session/persistent.h"
#include "../src/utils/crypto.h"
#include "../src/utils/duration.h"
#include "../src/utils/http.h"
#include "../src/utils/util.h"
#include "../include/gshell.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int checks_run;
static int checks_failed;

#define CHECK(cond, ...)                                                      \
    do {                                                                      \
        checks_run++;                                                         \
        if (!(cond)) {                                                        \
            checks_failed++;                                                  \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);              \
            fprintf(stderr, __VA_ARGS__);                                     \
            fputc('\n', stderr);                                              \
        }                                                                     \
    } while (0)

typedef struct {
    int rc;                 /* 0 = HTTP response, -1 = transport failure */
    int status;
    const char *body;
    int calls;
    int had_token;          /* request carried a token= field */
    char method[16];
    char last_url[512];
} MockHttp;

static MockHttp mock;
static int mock_rename_fail;
static int mock_unlinkat_fail_left;

extern int __real_rename(const char *oldpath, const char *newpath);
extern int __real_unlinkat(int dirfd, const char *pathname, int flags);

int __wrap_rename(const char *oldpath, const char *newpath)
{
    if (mock_rename_fail) { errno = EIO; return -1; }
    return __real_rename(oldpath, newpath);
}

int __wrap_unlinkat(int dirfd, const char *pathname, int flags)
{
    if (mock_unlinkat_fail_left > 0) {
        mock_unlinkat_fail_left--;
        errno = EACCES;
        return -1;
    }
    return __real_unlinkat(dirfd, pathname, flags);
}

/* Linker wrapper for gs_http_request().  Never keeps or prints the body of
 * the outgoing request: we only record that a token field was present. */
int __wrap_gs_http_request(const char *url, const char *method, const char *body,
                           const char *const *headers, int timeout, HttpResult *out);

int __wrap_gs_http_request(const char *url, const char *method, const char *body,
                           const char *const *headers, int timeout, HttpResult *out)
{
    (void)headers; (void)timeout;
    mock.calls++;
    snprintf(mock.method, sizeof(mock.method), "%s", method ? method : "");
    snprintf(mock.last_url, sizeof(mock.last_url), "%s", url ? url : "");
    mock.had_token = body && strstr(body, "token=") ? 1 : 0;
    memset(out, 0, sizeof(*out));
    out->status = mock.status;
    out->body = gs_strdup(mock.body ? mock.body : "");
    out->len = strlen(out->body);
    return mock.rc;
}

/* oauth_revoke() uses the bounded single-attempt HTTP entry point. */
int __wrap_gs_http_request_with_options(const char *url, const char *method,
                                        const char *body,
                                        const char *const *headers, int timeout,
                                        const HttpOptions *opts, HttpResult *out)
{
    (void)opts;
    return __wrap_gs_http_request(url, method, body, headers, timeout, out);
}

/* ---------- SSH session boundary stubs ----------
 * These replace the real connection at link time so CLI timing tests exercise
 * the session lifecycle without credentials, network or a terminal. */
static int mock_connect_rc;
static int mock_interactive_rc;
static int mock_connect_delay_ms;
static int mock_connect_calls;
static int mock_interactive_calls;
static int mock_run_calls;
static int mock_cp_calls;
static int mock_forward_calls;
static size_t mock_forward_n;
static char mock_forward_args[128];
/* Read-only diagnostic probes.  NULL means "command unavailable" so tests can
 * cover a missing gcloud without ever contacting a real machine. */
static const char *mock_probe_whoami;
static const char *mock_probe_gcloud_account;
static const char *mock_probe_gcloud_project;
static const char *mock_probe_auth_list;
/* Remote command output and status, injected by the ssh_run_command stub. */
static const char *mock_run_stdout;
static const char *mock_run_stderr;
static int mock_run_rc;
static int mock_connect_announce; /* 1 = session banner requested by the caller */

/* ---------- persistent session mock state ----------
 * All scripts are sequential; entry 0 is consumed by the first cycle. */
typedef struct {
    int enabled;
    int connect_rc[32];
    int connect_n, connect_i;
    int interactive_rc[32];
    int interactive_n, interactive_i;
    int interactive_command_calls;
    char interactive_cmds[16][512];
    int interactive_ex_calls;
    int ka_enabled_seen;
    long long ka_interval_seen;
    int tmux_available;
    int tmux_session_alive;
    int run_bootstrap_calls;
    char run_bootstrap_cmds[8][1024];
    int run_user_calls;
    int disconnect_on_tail;
    int tail_disconnected;
    const char *log_content;
    const char *log_content2;
    int status_ready;
    int status_ready_after_reconnect;
    int kill_tmux_on_connect; /* connect count that simulates a reclaimed VM */
} PersistentMock;

static PersistentMock pm;

static void persistent_mock_reset(void)
{
    memset(&pm, 0, sizeof(pm));
    mock_connect_calls = 0;
    pm.status_ready = -1;
    pm.status_ready_after_reconnect = -1;
}

int __wrap_connect_cloud_shell(SSHClient *out, int announce);
int __wrap_ssh_interactive_ex(SSHClient *c, const char *project,
                              const KeepAliveSettings *settings, int verbose);
int __wrap_ssh_interactive_command(SSHClient *c, const char *command,
                                   const KeepAliveSettings *settings, int verbose);
int __wrap_ssh_run_command(SSHClient *c, const char *command, const char *project);
int __wrap_cmd_cp(char **args, size_t n, int recursive, int expand, int sync, int dry_run);
int __wrap_cmd_forward(char **args, size_t n);
int __wrap_ssh_capture(SSHClient *c, const char *command, char **stdout_text);

int __wrap_connect_cloud_shell(SSHClient *out, int announce)
{
    mock_connect_calls++;
    mock_connect_announce = announce;
    if (mock_connect_delay_ms > 0) usleep((useconds_t)mock_connect_delay_ms * 1000);
    if (out) {
        memset(out, 0, sizeof(*out));
        out->sock = (libssh2_socket_t)-1; /* ssh_close must not close stdin */
    }
    if (pm.enabled) {
        int rc = pm.connect_i < pm.connect_n ? pm.connect_rc[pm.connect_i++] : 0;
        if (pm.kill_tmux_on_connect && mock_connect_calls == pm.kill_tmux_on_connect)
            pm.tmux_session_alive = 0;
        if (rc == -3) gs_error_set("failed to prepare cloud shell session: cloud shell is unavailable (state: STATE_UNSPECIFIED)");
        else if (rc != 0) gs_error_set("DNS resolution failed after 3 attempt(s): Could not resolve host");
        return rc;
    }
    if (mock_connect_rc != 0) {
        gs_error_set("mock SSH connection failure");
        return mock_connect_rc;
    }
    return 0;
}

static int persistent_next_interactive_rc(void)
{
    int rc = pm.interactive_i < pm.interactive_n ? pm.interactive_rc[pm.interactive_i++] : 0;
    if (rc != 0) gs_error_set("SSH connection disconnected (mock network loss)");
    return rc;
}

int __wrap_ssh_interactive_ex(SSHClient *c, const char *project,
                              const KeepAliveSettings *settings, int verbose)
{
    (void)c; (void)project; (void)settings; (void)verbose;
    mock_interactive_calls++;
    if (pm.enabled) {
        pm.interactive_ex_calls++;
        pm.ka_enabled_seen = settings && settings->enabled;
        pm.ka_interval_seen = settings ? settings->interval : 0;
        return persistent_next_interactive_rc();
    }
    return mock_interactive_rc;
}

int __wrap_ssh_interactive_command(SSHClient *c, const char *command,
                                   const KeepAliveSettings *settings, int verbose)
{
    (void)c; (void)verbose;
    if (pm.enabled) {
        int idx = pm.interactive_command_calls++;
        if (idx >= 0 && idx < 16)
            snprintf(pm.interactive_cmds[idx], sizeof(pm.interactive_cmds[idx]),
                     "%s", command ? command : "");
        pm.ka_enabled_seen = settings && settings->enabled;
        pm.ka_interval_seen = settings ? settings->interval : 0;
        if (command && strstr(command, "tmux new-session")) pm.tmux_session_alive = 1;
        return persistent_next_interactive_rc();
    }
    gs_error_set("unexpected ssh_interactive_command call");
    return -1;
}

int __wrap_ssh_run_command(SSHClient *c, const char *command, const char *project)
{
    (void)c; (void)project;
    mock_run_calls++;
    if (pm.enabled) {
        if (command && strstr(command, "tmux new-session -d")) {
            int i = pm.run_bootstrap_calls++;
            if (i >= 0 && i < 8)
                snprintf(pm.run_bootstrap_cmds[i], sizeof(pm.run_bootstrap_cmds[i]),
                         "%s", command);
            pm.status_ready = -1;
            return 0;
        }
        pm.run_user_calls++;
        if (mock_run_rc < 0) gs_error_set("SSH connection lost while waiting for data");
        if (mock_run_stdout) fputs(mock_run_stdout, stdout);
        if (mock_run_stderr) fputs(mock_run_stderr, stderr);
        fflush(stdout);
        fflush(stderr);
        if (mock_run_rc > 0) gs_error_set("Process exited with status %d", mock_run_rc);
        return mock_run_rc;
    }
    if (mock_run_stdout) fputs(mock_run_stdout, stdout);
    if (mock_run_stderr) fputs(mock_run_stderr, stderr);
    fflush(stdout);
    fflush(stderr);
    if (mock_run_rc > 0) gs_error_set("Process exited with status %d", mock_run_rc);
    return mock_run_rc;
}

int __wrap_cmd_cp(char **args, size_t n, int recursive, int expand, int sync, int dry_run)
{
    (void)args; (void)n; (void)recursive; (void)expand; (void)sync; (void)dry_run;
    mock_cp_calls++;
    return 0;
}

int __wrap_ssh_capture(SSHClient *c, const char *command, char **stdout_text)
{
    (void)c;
    if (pm.enabled) {
        *stdout_text = gs_strdup("");
        if (strstr(command, "command -v tmux")) {
            free(*stdout_text);
            *stdout_text = gs_strdup(pm.tmux_available ? "yes" : "");
            return 0;
        }
        if (strstr(command, "tmux has-session")) {
            if (!pm.tmux_session_alive) gs_error_set("Process exited with status 1");
            return pm.tmux_session_alive ? 0 : -1;
        }
        if (strstr(command, "tail -c +")) {
            if (pm.disconnect_on_tail && !pm.tail_disconnected) {
                pm.tail_disconnected = 1;
                gs_error_set("SSH connection lost while waiting for data");
                return -1;
            }
            const char *text = pm.tail_disconnected
                                   ? (pm.log_content2 ? pm.log_content2 : "")
                                   : (pm.log_content ? pm.log_content : "");
            const char *plus = strstr(command, "tail -c +");
            long skip = plus ? atoll(plus + 9) - 1 : 0;
            size_t len = strlen(text);
            if (skip < 0) skip = 0;
            if ((size_t)skip > len) skip = (long)len;
            free(*stdout_text);
            *stdout_text = gs_strdup(text + skip);
            return 0;
        }
        if (strstr(command, "cat ") && strstr(command, ".status")) {
            int st = pm.status_ready >= 0 ? pm.status_ready : pm.status_ready_after_reconnect;
            if (st >= 0) {
                char buf[32];
                snprintf(buf, sizeof(buf), "%d\n", st);
                free(*stdout_text);
                *stdout_text = gs_strdup(buf);
                return 0;
            }
            gs_error_set("Process exited with status 1");
            return -1;
        }
        gs_error_set("Process exited with status 1");
        return -1;
    }
    const char *text = NULL;
    if (strstr(command, "whoami")) text = mock_probe_whoami;
    else if (strstr(command, "config get-value account")) text = mock_probe_gcloud_account;
    else if (strstr(command, "config get-value project")) text = mock_probe_gcloud_project;
    else if (strstr(command, "auth list")) text = mock_probe_auth_list;
    if (!text) { gs_error_set("remote command is unavailable"); return -1; }
    *stdout_text = gs_strdup(text);
    return 0;
}

int __wrap_cmd_forward(char **args, size_t n)
{
    mock_forward_calls++;
    mock_forward_n = n;
    mock_forward_args[0] = '\0';
    for (size_t i = 0; i < n; i++) {
        if (i) strncat(mock_forward_args, " ", sizeof(mock_forward_args) - strlen(mock_forward_args) - 1);
        strncat(mock_forward_args, args[i], sizeof(mock_forward_args) - strlen(mock_forward_args) - 1);
    }
    return 0;
}

static void mock_http(int rc, int status, const char *body)
{
    mock.rc = rc;
    mock.status = status;
    mock.body = body;
    mock.calls = 0;
    mock.had_token = 0;
    mock.method[0] = '\0';
    mock.last_url[0] = '\0';
}

static char root_dir[4096];

static void init_config(const char *name)
{
    static int root_ready = 0;
    if (!root_ready) {
        snprintf(root_dir, sizeof(root_dir), "/tmp/opencode/gshell-auth-tests-XXXXXX");
        if (!mkdtemp(root_dir)) {
            fprintf(stderr, "cannot create test directory: %s\n", strerror(errno));
            exit(2);
        }
        root_ready = 1;
    }
    char *dir = gs_join_path(root_dir, name);
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
        fprintf(stderr, "cannot create %s: %s\n", dir, strerror(errno));
        exit(2);
    }
    setenv("XDG_CONFIG_HOME", dir, 1);
    free(dir);
    accounts_reload();
    gs_error_clear();
    mock_http(0, 200, "");
}

static Token test_token(const char *email)
{
    Token t;
    token_init(&t);
    t.access_token = gs_strdup("TEST_ACCESS_SENTINEL_DO_NOT_LOG");
    t.refresh_token = gs_strdup("TEST_REFRESH_SENTINEL_DO_NOT_LOG");
    t.token_type = gs_strdup("Bearer");
    t.email = gs_strdup(email);
    t.has_expiry = 1;
    t.expiry = time(NULL) + 3600;
    return t;
}

static int file_exists(const char *email)
{
    char *path = accounts_token_path(email);
    int rc = access(path, F_OK) == 0;
    free(path);
    return rc;
}

static int error_has(const char *needle)
{
    return strstr(gs_error(), needle) != NULL;
}

static void test_index_json_has(const char *email, int expect_present)
{
    char *path = accounts_index_path();
    FILE *f = fopen(path, "rb");
    free(path);
    CHECK(f != NULL, "accounts index is missing");
    if (!f) return;
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    fclose(f);
    int present = strstr(buf, email) != NULL;
    CHECK(present == expect_present, "index entry for %s: present=%d expected=%d",
          email, present, expect_present);
}

static int count_stale_temp_files(void)
{
    char *dir = accounts_dir();
    DIR *d = opendir(dir);
    int n = 0;
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (strncmp(e->d_name, ".accounts.json.tmp.",
                        sizeof(".accounts.json.tmp.") - 1) == 0) n++;
        }
        closedir(d);
    }
    free(dir);
    return n;
}

static void test_add_list_select(void)
{
    init_config("add_list_select");
    Accounts a;
    accounts_init(&a);
    CHECK(accounts_load(&a) == GS_ERR_NO_CREDENTIALS,
          "fresh config should report no credentials: %s", gs_error());

    Token tok = test_token("user.one@example.com");
    CHECK(accounts_add(&a, &tok, " User.One@Example.com ") == 0,
          "add failed: %s", gs_error());
    CHECK(a.n == 1, "expected one account, got %zu", a.n);
    CHECK(accounts_find_exact(&a, "USER.ONE@example.com") == 0,
          "case-insensitive lookup failed");
    CHECK(accounts_add(&a, &tok, "user.one@example.com") == -1,
          "duplicate account was accepted");
    CHECK(accounts_set_default(&a, "USER") == 0, "set default failed: %s", gs_error());
    CHECK(accounts_set_active(&a, "USER.one@EXAMPLE.com") == 0,
          "set active failed: %s", gs_error());
    CHECK(gs_streq(a.active_email, "User.One@Example.com"), "active not canonicalized");

    Token loaded;
    token_init(&loaded);
    /* Token filenames preserve the registry's canonical spelling. */
    CHECK(token_from_email(&loaded, "User.One@Example.com") == 0,
          "token read failed: %s", gs_error());
    CHECK(gs_streq(loaded.email, "User.One@Example.com"), "token email not canonicalized");
    CHECK(gs_streq(loaded.refresh_token, tok.refresh_token), "refresh token lost");
    token_free(&loaded);

    Accounts reloaded;
    accounts_init(&reloaded);
    CHECK(accounts_load(&reloaded) == 0, "reload failed: %s", gs_error());
    CHECK(reloaded.n == 1 && gs_streq(reloaded.default_email, "User.One@Example.com"),
          "reload lost default/account");
    CHECK(reloaded.active_email == NULL, "active email must not be persisted");

    char *path = accounts_token_path("User.One@Example.com");
    struct stat st;
    CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600,
          "credential file is missing or not private");
    free(path);

    accounts_free(&reloaded);
    accounts_free(&a);
    token_free(&tok);
}

static void add_two(Accounts *a)
{
    Token one = test_token("one@example.com");
    Token two = test_token("two@example.com");
    CHECK(accounts_add(a, &one, "one@example.com") == 0, "add one: %s", gs_error());
    CHECK(accounts_add(a, &two, "two@example.com") == 0, "add two: %s", gs_error());
    token_free(&one);
    token_free(&two);
}

static void test_remove_existing(void)
{
    init_config("remove_existing");
    Accounts a;
    accounts_init(&a);
    add_two(&a);
    CHECK(accounts_set_default(&a, "one@example.com") == 0, "set default: %s", gs_error());
    CHECK(accounts_set_active(&a, "two@example.com") == 0, "set active: %s", gs_error());

    mock_http(0, 200, "");
    CHECK(accounts_remove(&a, "ONE@example.com") == 0, "remove failed: %s", gs_error());
    CHECK(mock.calls == 1 && strcmp(mock.method, "POST") == 0 && mock.had_token,
          "revocation request was not sent correctly");
    CHECK(a.n == 1 && gs_email_equal(a.items[0], "two@example.com"),
          "remaining account is wrong");
    CHECK(gs_email_equal(a.default_email, "two@example.com"), "default not repaired");
    CHECK(gs_email_equal(a.active_email, "two@example.com"), "active changed unexpectedly");
    CHECK(!file_exists("one@example.com"), "removed credential file still exists");
    CHECK(file_exists("two@example.com"), "other account's credentials were touched");
    test_index_json_has("one@example.com", 0);
    test_index_json_has("two@example.com", 1);

    Accounts reloaded;
    accounts_init(&reloaded);
    CHECK(accounts_load(&reloaded) == 0 && reloaded.n == 1, "stale index after removal");
    accounts_free(&reloaded);
    accounts_free(&a);
}

static void test_remove_active_and_default(void)
{
    init_config("remove_active");
    Accounts a;
    accounts_init(&a);
    add_two(&a);
    CHECK(accounts_set_default(&a, "one@example.com") == 0, "set default: %s", gs_error());
    CHECK(accounts_set_active(&a, "two@example.com") == 0, "set active: %s", gs_error());
    mock_http(0, 200, "");
    CHECK(accounts_remove(&a, "two@example.com") == 0, "remove active: %s", gs_error());
    CHECK(gs_email_equal(a.active_email, "one@example.com"),
          "active account was not replaced after removal");
    accounts_free(&a);

    init_config("remove_default");
    accounts_init(&a);
    add_two(&a);
    CHECK(accounts_set_default(&a, "two@example.com") == 0, "set default: %s", gs_error());
    CHECK(accounts_set_active(&a, "one@example.com") == 0, "set active: %s", gs_error());
    mock_http(0, 200, "");
    CHECK(accounts_remove(&a, "TWO@example.com") == 0, "remove default: %s", gs_error());
    CHECK(gs_email_equal(a.default_email, "one@example.com") &&
          gs_email_equal(a.items[0], "one@example.com"), "default not reselected");
    CHECK(gs_email_equal(a.active_email, "one@example.com"), "active lost after default removal");
    accounts_free(&a);
}

static void test_remove_last_and_nonexistent(void)
{
    init_config("remove_last");
    Accounts a;
    accounts_init(&a);
    Token tok = test_token("last@example.com");
    CHECK(accounts_add(&a, &tok, "last@example.com") == 0, "add: %s", gs_error());
    token_free(&tok);
    mock_http(0, 200, "");
    CHECK(accounts_remove(&a, "last@example.com") == 0, "remove last: %s", gs_error());
    CHECK(a.n == 0 && a.default_email == NULL && a.active_email == NULL,
          "empty registry state was not reset");
    CHECK(a.load_err == GS_ERR_NO_CREDENTIALS, "load_err not reset for empty registry");
    CHECK(!file_exists("last@example.com"), "last credential file remains");
    test_index_json_has("last@example.com", 0);
    Accounts reloaded;
    accounts_init(&reloaded);
    CHECK(accounts_load(&reloaded) == GS_ERR_NO_CREDENTIALS, "empty index should load as empty");
    accounts_free(&reloaded);

    /* A second removal must not revoke or delete anything. */
    mock_http(0, 200, "");
    CHECK(accounts_remove(&a, "nobody@example.com") == -1, "nonexistent account removed");
    CHECK(mock.calls == 0, "revocation attempted for nonexistent account");
    accounts_free(&a);

    init_config("remove_nonexistent");
    accounts_init(&a);
    add_two(&a);
    mock_http(0, 200, "");
    CHECK(accounts_remove(&a, "nobody@example.com") == -1, "missing account should fail");
    CHECK(mock.calls == 0, "unexpected revocation for unknown account");
    CHECK(file_exists("one@example.com") && file_exists("two@example.com"),
          "unknown account removal touched other credentials");
    accounts_free(&a);
}

static void write_raw_token(const char *email, const Token *tok)
{
    char *json = auth_serialize_token(tok, email);
    char *path = accounts_token_path(email);
    CHECK(gs_write_file_private(path, json, 0600) == 0, "write token: %s", gs_error());
    free(json);
    free(path);
}

static void test_duplicate_entries(void)
{
    init_config("duplicate_entries");
    Accounts a;
    accounts_init(&a);
    Token one = test_token("one@example.com");
    Token dup = test_token("dup@example.com");
    CHECK(accounts_add(&a, &one, "one@example.com") == 0, "add one: %s", gs_error());
    CHECK(accounts_add(&a, &dup, "dup@example.com") == 0, "add dup: %s", gs_error());
    /* Simulate a hand-edited index with a differently spelled duplicate. */
    write_raw_token("Dup@Example.com", &dup);
    a.items = gs_realloc(a.items, (a.n + 1) * sizeof(*a.items));
    a.items[a.n++] = gs_strdup("Dup@Example.com");
    CHECK(accounts_set_default(&a, "dup@example.com") == 0, "set default: %s", gs_error());

    mock_http(0, 200, "");
    CHECK(accounts_remove(&a, "DUP@example.com") == 0, "remove duplicate: %s", gs_error());
    CHECK(a.n == 1 && gs_email_equal(a.items[0], "one@example.com"),
          "duplicate entries were not all removed");
    CHECK(!file_exists("dup@example.com") && !file_exists("Dup@Example.com"),
          "one spelling of the duplicate credential remains");
    CHECK(file_exists("one@example.com"), "unrelated credential was removed");
    CHECK(mock.calls == 2, "every credential file of the account must be revoked");
    test_index_json_has("dup@example.com", 0);
    test_index_json_has("Dup@Example.com", 0);
    accounts_free(&a);
    token_free(&one);
    token_free(&dup);
}

static void expect_revocation_failure(const char *name, int rc, int status,
                                      const char *body, const char *error_fragment)
{
    init_config(name);
    Accounts a;
    accounts_init(&a);
    Token tok = test_token("keep@example.com");
    CHECK(accounts_add(&a, &tok, "keep@example.com") == 0, "add: %s", gs_error());
    mock_http(rc, status, body);
    int result = accounts_remove(&a, "keep@example.com");
    CHECK(result == -1, "%s: revocation failure must preserve the account", name);
    CHECK(file_exists("keep@example.com"), "%s: credential was deleted too early", name);
    CHECK(a.n == 1 && gs_email_equal(a.items[0], "keep@example.com"),
          "%s: registry changed on failure", name);
    test_index_json_has("keep@example.com", 1);
    CHECK(error_has(error_fragment), "%s: error should mention '%s', got '%s'",
          name, error_fragment, gs_error());
    CHECK(!error_has("TEST_ACCESS_SENTINEL") && !error_has("TEST_REFRESH_SENTINEL") &&
          !error_has("SECRET_BODY_SENTINEL"),
          "%s: error leaked credential material", name);
    accounts_free(&a);
    token_free(&tok);
}

static void test_revoke_failure_paths(void)
{
    expect_revocation_failure("revoke_network", -1, 0, "", "failed to reach Google");
    expect_revocation_failure("revoke_http500", -1, 500,
                              "{\"error\":\"server_error\",\"d\":\"SECRET_BODY_SENTINEL\"}",
                              "HTTP 500");
    expect_revocation_failure("revoke_bad_json", -1, 400, "SECRET_BODY_SENTINEL",
                              "HTTP 400");
    expect_revocation_failure("revoke_forbidden", 0, 403, "{\"error\":\"access_denied\"}",
                              "HTTP 403");
}

static void test_revoke_success_variants(void)
{
    init_config("revoke_no_content");
    Accounts a;
    accounts_init(&a);
    Token tok = test_token("nocontent@example.com");
    CHECK(accounts_add(&a, &tok, "nocontent@example.com") == 0, "add: %s", gs_error());
    mock_http(0, 204, "");
    CHECK(accounts_remove(&a, "nocontent@example.com") == 0,
          "204 should count as successful revocation: %s", gs_error());
    CHECK(!file_exists("nocontent@example.com"), "credential not deleted after 204");
    accounts_free(&a);
    token_free(&tok);

    init_config("revoke_already_invalid");
    accounts_init(&a);
    tok = test_token("invalid@example.com");
    CHECK(accounts_add(&a, &tok, "invalid@example.com") == 0, "add: %s", gs_error());
    mock_http(-1, 400, "{\"error\":\"invalid_token\"}");
    CHECK(accounts_remove(&a, "invalid@example.com") == 0,
          "invalid_token should be treated as already revoked: %s", gs_error());
    CHECK(!file_exists("invalid@example.com"), "invalid token credential not deleted");
    accounts_free(&a);
    token_free(&tok);
}

static void test_token_edge_cases(void)
{
    Token empty;
    token_init(&empty);
    mock_http(0, 200, "");
    CHECK(oauth_revoke(NULL) == -1, "NULL token accepted for revocation");
    CHECK(oauth_revoke(&empty) == -1, "empty token accepted for revocation");
    CHECK(oauth_pkce_challenge(NULL) == NULL, "NULL PKCE verifier accepted");
    CHECK(auth_bearer_header(NULL) == NULL, "NULL token produced a header");
    CHECK(auth_bearer_header(&empty) == NULL, "token without access produced a header");
    token_free(&empty);

    Token t;
    token_init(&t);
    CHECK(token_from_email(&t, NULL) == -1, "NULL email accepted for token read");
    char *email = (char *)0x1; /* must be cleared before any load */
    init_config("no_credentials");
    int rc = auth_load_credentials(&t, &email);
    CHECK(rc == GS_ERR_NO_CREDENTIALS, "missing credentials should be reported: %s", gs_error());
    CHECK(email == NULL, "email out-param not cleared on failure");
    token_free(&t);
}

static void test_auth_get_token_refresh(void)
{
    init_config("auth_get_token");
    Token expired = test_token("refresh@example.com");
    expired.expiry = time(NULL) - 3600;
    CHECK(auth_save_token(&expired, "refresh@example.com") == 0,
          "save expired token: %s", gs_error());
    token_free(&expired);

    mock_http(0, 200,
              "{\"access_token\":\"TEST_NEW_ACCESS_SENTINEL\",\"token_type\":\"Bearer\","
              "\"expires_in\":3600}");
    Token out;
    token_init(&out);
    CHECK(auth_get_token(&out) == 0, "refresh failed: %s", gs_error());
    CHECK(gs_streq(out.access_token, "TEST_NEW_ACCESS_SENTINEL"), "refreshed token not returned");
    CHECK(gs_streq(out.refresh_token, "TEST_REFRESH_SENTINEL_DO_NOT_LOG"),
          "refresh token was not carried forward");
    char *header = auth_bearer_header(&out);
    CHECK(header && strstr(header, "Bearer TEST_NEW_ACCESS_SENTINEL"), "bad bearer header");
    free(header);

    Token persisted;
    token_init(&persisted);
    CHECK(token_from_email(&persisted, "refresh@example.com") == 0, "reload after refresh: %s", gs_error());
    CHECK(gs_streq(persisted.access_token, "TEST_NEW_ACCESS_SENTINEL"), "refresh not persisted");
    token_free(&persisted);
    token_free(&out);
}

static void test_symlink_safety(void)
{
    init_config("symlink_safety");
    Accounts a;
    accounts_init(&a);
    Token tok = test_token("link@example.com");
    CHECK(accounts_add(&a, &tok, "link@example.com") == 0, "add: %s", gs_error());
    token_free(&tok);

    char *outside = gs_join_path(root_dir, "outside.json");
    CHECK(gs_write_file_private(outside, "{}", 0600) == 0, "create outside file: %s", gs_error());
    char *path = accounts_token_path("link@example.com");
    CHECK(unlink(path) == 0, "unlink original token: %s", strerror(errno));
    CHECK(symlink(outside, path) == 0, "create symlink: %s", strerror(errno));
    free(path);

    mock_http(0, 200, "");
    CHECK(accounts_remove(&a, "link@example.com") == -1, "symlinked credential was accepted");
    CHECK(access(outside, F_OK) == 0, "external symlink target was deleted");
    CHECK(a.n == 1, "registry changed after symlink refusal");
    CHECK(gs_unlink_regular_file(outside) == 0, "safe unlink failed: %s", gs_error());
    CHECK(access(outside, F_OK) != 0, "safe unlink did not remove the regular file");

    path = accounts_token_path("link@example.com");
    CHECK(gs_unlink_regular_file(path) == -1, "symlink was removed by safe unlink");
    free(path);
    accounts_free(&a);
    free(outside);
}

static void test_null_pointers_and_repeat(void)
{
    init_config("null_repeat");
    CHECK(accounts_find_exact(NULL, "x@example.com") == GS_ACCOUNTS_NPOS, "NULL registry lookup");
    CHECK(accounts_match_prefix(NULL, "x", NULL, 0) == 0, "NULL prefix lookup");
    CHECK(accounts_remove(NULL, "x@example.com") == -1, "NULL registry removal");
    CHECK(accounts_save(NULL) == -1, "NULL registry save");
    CHECK(accounts_set_active(NULL, "x@example.com") == -1, "NULL registry set active");
    CHECK(accounts_set_default(NULL, "x@example.com") == -1, "NULL registry set default");
    CHECK(accounts_ensure(NULL, "x@example.com") == -1, "NULL registry ensure");
    CHECK(accounts_add(NULL, NULL, "x@example.com") == -1, "NULL registry add");

    /* Repeated add/remove cycles must not leak or leave stale state. */
    for (int i = 0; i < 12; i++) {
        Accounts a;
        accounts_init(&a);
        Token tok = test_token("cycle@example.com");
        CHECK(accounts_add(&a, &tok, "cycle@example.com") == 0, "cycle add: %s", gs_error());
        mock_http(0, 200, "");
        CHECK(accounts_remove(&a, "cycle@example.com") == 0, "cycle remove: %s", gs_error());
        CHECK(a.n == 0, "cycle left an account behind");
        accounts_free(&a);
        token_free(&tok);
    }
}

static void test_blank_account_email(void)
{
    init_config("blank_email");
    Accounts a;
    accounts_init(&a);
    Token tok = test_token("blank@example.com");
    /* A whitespace-only address has no canonical spelling: it must be
     * rejected before writing any credential or index entry. */
    CHECK(accounts_add(&a, &tok, "   ") == -1, "blank email was registered");
    CHECK(a.n == 0, "blank email changed the registry");
    CHECK(accounts_ensure(&a, "\t ") == -1, "blank email was ensured");
    CHECK(a.n == 0, "blank ensure changed the registry");
    accounts_free(&a);
    token_free(&tok);
}

static void test_cloud_401_preserved(void)
{
    init_config("cloud_401");
    Accounts *a = accounts_current();
    Token tok = test_token("cloud@example.com");
    CHECK(accounts_add(a, &tok, "cloud@example.com") == 0, "add: %s", gs_error());
    CHECK(accounts_set_active(a, "cloud@example.com") == 0, "set active: %s", gs_error());

    CloudClient c;
    CHECK(cloud_client_init(&c) == 0, "cloud client init: %s", gs_error());
    /* Both the API call and the automatic refresh answer 401.  The caller
     * must still see the real status and body, not "HTTP 0" with no body. */
    mock_http(0, 401, "{\"error\":\"invalid_token\"}");
    Environment env;
    memset(&env, 0, sizeof(env));
    CHECK(cloud_get_environment(&c, &env) != 0, "401 was treated as success");
    CHECK(error_has("failed to get environment (401)"),
          "401 status was lost: %s", gs_error());
    CHECK(error_has("invalid_token"), "401 body was lost: %s", gs_error());
    cloud_client_free(&c);
    token_free(&tok);
}

static void test_global_store_removal(void)
{
    init_config("global_store");
    Token tok = test_token("global@example.com");
    CHECK(auth_save_token(&tok, "global@example.com") == 0, "save: %s", gs_error());
    Accounts *a = accounts_current();
    CHECK(a->n == 1 && a->active_email != NULL, "global store not populated");
    mock_http(0, 200, "");
    CHECK(accounts_remove(a, "global@example.com") == 0,
          "global store removal failed: %s", gs_error());
    CHECK(a->n == 0 && a->active_email == NULL && a->default_email == NULL,
          "global store references not reset");
    CHECK(!file_exists("global@example.com"), "global credential file remains");
    accounts_reload();
    CHECK(accounts_current()->n == 0, "global store did not reload as empty");
    token_free(&tok);
}

static void test_commit_failures(void)
{
    /* Failure before the commit point: credentials and index must survive,
     * and the staged temporary file must be cleaned up. */
    init_config("rename_failure");
    Accounts a;
    accounts_init(&a);
    Token tok = test_token("rename@example.com");
    CHECK(accounts_add(&a, &tok, "rename@example.com") == 0, "add: %s", gs_error());
    mock_http(0, 200, "");
    mock_rename_fail = 1;
    CHECK(accounts_remove(&a, "rename@example.com") == -1, "rename failure was ignored");
    mock_rename_fail = 0;
    CHECK(file_exists("rename@example.com"), "credential lost on rename failure");
    CHECK(a.n == 1, "registry changed before commit");
    test_index_json_has("rename@example.com", 1);
    CHECK(count_stale_temp_files() == 0, "staged temp file was left behind");
    accounts_free(&a);
    token_free(&tok);

    /* Failure after the commit point: the index no longer references the
     * account, so no stale reference exists even though cleanup failed. */
    init_config("unlink_failure");
    accounts_init(&a);
    tok = test_token("unlink@example.com");
    CHECK(accounts_add(&a, &tok, "unlink@example.com") == 0, "add: %s", gs_error());
    mock_http(0, 200, "");
    mock_unlinkat_fail_left = 1;
    CHECK(accounts_remove(&a, "unlink@example.com") == -1, "unlink failure was ignored");
    mock_unlinkat_fail_left = 0;
    CHECK(a.n == 0, "in-memory registry disagrees with committed index");
    test_index_json_has("unlink@example.com", 0);
    CHECK(file_exists("unlink@example.com"), "failed unlink was reported as success");
    CHECK(error_has("cleanup failed"), "post-commit failure not explained: %s", gs_error());
    CHECK(count_stale_temp_files() == 0, "staged temp file was left behind");
    accounts_free(&a);
    token_free(&tok);
}

static void test_parent_symlink_refusal(void)
{
    init_config("parent_symlink");
    const char *xdg = getenv("XDG_CONFIG_HOME");
    CHECK(xdg != NULL, "test config was not initialized");
    char *outside = gs_join_path(xdg, "outside");
    char *link = gs_join_path(xdg, "gshell");
    CHECK(mkdir(outside, 0700) == 0, "create outside dir: %s", strerror(errno));
    CHECK(symlink(outside, link) == 0, "create parent symlink: %s", strerror(errno));
    free(outside);
    free(link);

    Accounts a;
    accounts_init(&a);
    Token tok = test_token("symlink@example.com");
    CHECK(accounts_add(&a, &tok, "symlink@example.com") == -1,
          "parent symlink was followed");
    CHECK(error_has("symlink"), "symlink error not reported: %s", gs_error());
    accounts_free(&a);
    token_free(&tok);
}

/* ---------- replacement confirmation ----------
 * stdin/stdout are process-wide, so these tests feed scripted input through
 * freopen() and capture the prompt text from stderr.
 */
static int saved_err_fd = -1;

static void begin_scripted_input(const char *input, char *out_path, size_t out_sz)
{
    char *in_path = gs_join_path(root_dir, "confirm-input-XXXXXX");
    int fd = mkstemp(in_path);
    if (fd < 0 || write(fd, input, strlen(input)) != (ssize_t)strlen(input)) {
        fprintf(stderr, "cannot create scripted input: %s\n", strerror(errno));
        exit(2);
    }
    close(fd);
    if (!freopen(in_path, "r", stdin)) {
        fprintf(stderr, "cannot redirect stdin: %s\n", strerror(errno));
        exit(2);
    }
    unlink(in_path);
    free(in_path);

    char *out_tmpl = gs_join_path(root_dir, "confirm-output-XXXXXX");
    if (strlen(out_tmpl) >= out_sz) exit(2);
    strcpy(out_path, out_tmpl);
    free(out_tmpl);
    fd = mkstemp(out_path);
    if (fd < 0) {
        fprintf(stderr, "cannot create output capture: %s\n", strerror(errno));
        exit(2);
    }
    close(fd);
    saved_err_fd = dup(STDERR_FILENO);
    if (!freopen(out_path, "w", stderr)) {
        fprintf(stderr, "cannot redirect stderr: %s\n", strerror(errno));
        exit(2);
    }
}

static char *end_scripted_input(const char *out_path)
{
    fflush(stderr);
    if (saved_err_fd >= 0) {
        dup2(saved_err_fd, STDERR_FILENO);
        close(saved_err_fd);
        saved_err_fd = -1;
    }
    FILE *f = fopen(out_path, "rb");
    unlink(out_path);
    if (!f) return gs_strdup("");
    char *buf = gs_malloc(16384);
    size_t n = fread(buf, 1, 16383, f);
    buf[n] = '\0';
    fclose(f);
    return buf;
}

static char *read_token_content(const char *email)
{
    char *path = accounts_token_path(email);
    FILE *f = fopen(path, "rb");
    free(path);
    if (!f) return NULL;
    char *buf = gs_malloc(8192);
    size_t n = fread(buf, 1, 8191, f);
    buf[n] = '\0';
    fclose(f);
    return buf;
}

static int count_token_temp_files(void)
{
    char *dir = accounts_dir();
    DIR *d = opendir(dir);
    int n = 0;
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (strncmp(e->d_name, ".token.tmp.", sizeof(".token.tmp.") - 1) == 0) n++;
        }
        closedir(d);
    }
    free(dir);
    return n;
}

static void test_confirm_replace_prompt(void)
{
    init_config("confirm_prompt");
    Accounts a;
    accounts_init(&a);
    Token tok = test_token("replace@example.com");
    CHECK(accounts_add(&a, &tok, "replace@example.com") == 0, "add: %s", gs_error());
    token_free(&tok);

    UI u;
    ui_init(&u, 0, 1);
    static const struct {
        const char *input;
        int want;
        const char *name;
        int retry;
    } cases[] = {
        { "y\n", 1, "y", 0 },
        { "Y\n", 1, "uppercase Y", 0 },
        { "yes\n", 1, "yes", 0 },
        { "n\n", 0, "n", 0 },
        { "N\n", 0, "uppercase N", 0 },
        { "\n", 0, "empty input defaults to no", 0 },
        { "maybe\ny\n", 1, "invalid then yes", 1 },
        { "x\nn\n", 0, "invalid then no", 1 },
        { "", 0, "EOF cancels", 0 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char out[4096];
        begin_scripted_input(cases[i].input, out, sizeof(out));
        int rc = accounts_confirm_replace(&u, "replace@example.com");
        char *log = end_scripted_input(out);
        CHECK(rc == cases[i].want, "%s: confirm returned %d, expected %d",
              cases[i].name, rc, cases[i].want);
        CHECK(strstr(log, "Account replace@example.com is already registered. "
                          "Do you want to replace the existing account? [y/N]: ") != NULL,
              "%s: exact prompt text was not shown", cases[i].name);
        CHECK((strstr(log, "Please answer y or n.") != NULL) == !!cases[i].retry,
              "%s: retry hint mismatch", cases[i].name);
        free(log);
    }
    ui_destroy(&u);
    accounts_free(&a);
}

static void test_accounts_replace_store(void)
{
    init_config("replace_store");
    Accounts a;
    accounts_init(&a);
    Token one = test_token("one@example.com");
    Token two = test_token("two@example.com");
    CHECK(accounts_add(&a, &one, "one@example.com") == 0, "add one: %s", gs_error());
    CHECK(accounts_add(&a, &two, "two@example.com") == 0, "add two: %s", gs_error());
    CHECK(accounts_set_default(&a, "one@example.com") == 0, "set default: %s", gs_error());
    CHECK(accounts_set_active(&a, "one@example.com") == 0, "set active: %s", gs_error());
    char *def_before = gs_strdup(a.default_email);
    char *act_before = gs_strdup(a.active_email);

    /* A hand-edited index can carry a differently spelled duplicate. */
    write_raw_token("One@Example.com", &one);
    a.items = gs_realloc(a.items, (a.n + 1) * sizeof(*a.items));
    a.items[a.n++] = gs_strdup("One@Example.com");
    size_t n_before = a.n;

    Token fresh = test_token("one@example.com");
    free(fresh.access_token);
    fresh.access_token = gs_strdup("REPLACEMENT_ACCESS_SENTINEL");
    CHECK(accounts_replace(&a, &fresh, "ONE@example.com") == 0,
          "replace failed: %s", gs_error());

    char *content = read_token_content("one@example.com");
    CHECK(content && strstr(content, "REPLACEMENT_ACCESS_SENTINEL") &&
          !strstr(content, "TEST_ACCESS_SENTINEL"), "new credential was not installed");
    CHECK(!file_exists("One@Example.com"), "stale spelling credential was not removed");
    CHECK(a.n == n_before, "registry size changed during replacement");
    CHECK(gs_streq(a.default_email, def_before) && gs_streq(a.active_email, act_before),
          "default/active status was not preserved");
    test_index_json_has("one@example.com", 1);
    test_index_json_has("two@example.com", 1);

    Accounts reloaded;
    accounts_init(&reloaded);
    CHECK(accounts_load(&reloaded) == 0 && reloaded.n == 2, "index corrupted by replacement");
    accounts_free(&reloaded);
    accounts_free(&a);
    token_free(&fresh);
    token_free(&one);
    token_free(&two);
    free(def_before);
    free(act_before);
    free(content);
}

static void test_accounts_replace_failures(void)
{
    init_config("replace_failure");
    Accounts a;
    accounts_init(&a);
    Token old = test_token("one@example.com");
    CHECK(accounts_add(&a, &old, "one@example.com") == 0, "add: %s", gs_error());
    char *before = read_token_content("one@example.com");
    Token fresh = test_token("one@example.com");
    free(fresh.access_token);
    fresh.access_token = gs_strdup("REPLACEMENT_ACCESS_SENTINEL");

    mock_rename_fail = 1;
    CHECK(accounts_replace(&a, &fresh, "one@example.com") == -1,
          "rename failure was ignored");
    mock_rename_fail = 0;
    char *after = read_token_content("one@example.com");
    CHECK(after && strcmp(before, after) == 0, "old credential lost on rename failure");
    CHECK(a.n == 1 && gs_email_equal(a.items[0], "one@example.com"),
          "registry changed on failure");
    CHECK(count_token_temp_files() == 0, "staged token was left behind");
    free(before);
    free(after);
    accounts_free(&a);

    init_config("replace_symlink");
    accounts_init(&a);
    Token again = test_token("one@example.com");
    CHECK(accounts_add(&a, &again, "one@example.com") == 0, "add: %s", gs_error());
    char *outside = gs_join_path(root_dir, "outside.json");
    CHECK(gs_write_file_private(outside, "{}", 0600) == 0, "outside file: %s", gs_error());
    char *path = accounts_token_path("one@example.com");
    CHECK(unlink(path) == 0, "unlink token: %s", strerror(errno));
    CHECK(symlink(outside, path) == 0, "symlink token: %s", strerror(errno));
    free(path);
    CHECK(accounts_replace(&a, &fresh, "one@example.com") == -1,
          "symlinked credential was accepted");
    CHECK(access(outside, F_OK) == 0, "external symlink target was deleted");
    CHECK(a.n == 1, "registry changed after symlink refusal");
    accounts_free(&a);
    token_free(&old);
    token_free(&fresh);
    token_free(&again);
    free(outside);
}

static char *make_id_token(const char *email)
{
    char payload[1024];
    snprintf(payload, sizeof(payload), "{\"email\":\"%s\"}", email);
    char *enc = gs_b64url_encode((const unsigned char *)payload, strlen(payload));
    char *out = NULL;
    if (enc && asprintf(&out, "header.%s.signature", enc) < 0) out = NULL;
    free(enc);
    return out;
}

static void setup_cli(void)
{
    memset(&cli_ctx, 0, sizeof(cli_ctx));
    ui_init(&cli_ctx.ui, 0, 1);
}

static void test_cmd_replace_auth_failure(void)
{
    init_config("cmd_replace_auth_fail");
    Accounts *a = accounts_current();
    Token old = test_token("prof@example.com");
    CHECK(accounts_add(a, &old, "prof@example.com") == 0, "add: %s", gs_error());
    char *before = read_token_content("prof@example.com");

    setup_cli();
    char out[4096];
    mock_http(-1, 0, "");
    begin_scripted_input("y\nCODE\n", out, sizeof(out));
    int rc = cmd_accounts_add("prof@example.com");
    char *log = end_scripted_input(out);
    CHECK(rc == -1, "authentication failure was not reported");
    CHECK(strstr(log, "Account prof@example.com is already registered. "
                      "Do you want to replace the existing account? [y/N]: ") != NULL,
          "replacement was not confirmed before authentication");
    char *after = read_token_content("prof@example.com");
    CHECK(after && strcmp(before, after) == 0,
          "credential changed after failed authentication");
    CHECK(a->n == 1 && gs_email_equal(a->items[0], "prof@example.com"),
          "registry changed after failed authentication");
    ui_destroy(&cli_ctx.ui);
    free(cli_ctx.project);
    cli_ctx.project = NULL;
    free(before);
    free(after);
    free(log);
    token_free(&old);
}

static void test_cmd_replace_persistence_failure(void)
{
    init_config("cmd_replace_persist_fail");
    Accounts *a = accounts_current();
    Token old = test_token("prof@example.com");
    CHECK(accounts_add(a, &old, "prof@example.com") == 0, "add: %s", gs_error());
    char *before = read_token_content("prof@example.com");
    char *id = make_id_token("prof@example.com");
    char *body = NULL;
    CHECK(id != NULL, "could not build test ID token");
    CHECK(asprintf(&body,
                   "{\"access_token\":\"TEST_NEW_ACCESS_SENTINEL\",\"token_type\":\"Bearer\","
                   "\"expires_in\":3600,\"id_token\":\"%s\"}", id ? id : "") >= 0,
          "could not build token response");

    setup_cli();
    char out[4096];
    mock_http(0, 200, body);
    mock_rename_fail = 1;
    begin_scripted_input("y\nCODE\n", out, sizeof(out));
    int rc = cmd_accounts_add("prof@example.com");
    char *log = end_scripted_input(out);
    mock_rename_fail = 0;
    CHECK(rc == -1, "credential persistence failure was not reported");
    CHECK(strstr(log, "Account prof@example.com is already registered. "
                      "Do you want to replace the existing account? [y/N]: ") != NULL,
          "replacement prompt missing");
    char *after = read_token_content("prof@example.com");
    CHECK(after && strcmp(before, after) == 0, "credential lost on persistence failure");
    CHECK(a->n == 1 && gs_email_equal(a->items[0], "prof@example.com"),
          "registry changed on persistence failure");
    test_index_json_has("prof@example.com", 1);
    CHECK(count_token_temp_files() == 0, "staged token was left behind");
    ui_destroy(&cli_ctx.ui);
    free(cli_ctx.project);
    cli_ctx.project = NULL;
    free(before);
    free(after);
    free(body);
    free(id);
    free(log);
    token_free(&old);
}

static void test_cmd_replace_success(void)
{
    init_config("cmd_replace_success");
    Accounts *a = accounts_current();
    Token old = test_token("prof@example.com");
    CHECK(accounts_add(a, &old, "prof@example.com") == 0, "add: %s", gs_error());
    CHECK(accounts_set_default(a, "prof@example.com") == 0, "set default: %s", gs_error());
    CHECK(accounts_set_active(a, "prof@example.com") == 0, "set active: %s", gs_error());
    char *def_before = gs_strdup(a->default_email);
    char *id = make_id_token("prof@example.com");
    char *body = NULL;
    CHECK(id != NULL, "could not build test ID token");
    CHECK(asprintf(&body,
                   "{\"access_token\":\"TEST_NEW_ACCESS_SENTINEL\",\"token_type\":\"Bearer\","
                   "\"expires_in\":3600,\"id_token\":\"%s\"}", id ? id : "") >= 0,
          "could not build token response");

    setup_cli();
    char out[4096];
    mock_http(0, 200, body);
    /* Invalid input must be retried before the sign-in code is consumed. */
    begin_scripted_input("maybe\ny\nCODE\n", out, sizeof(out));
    int rc = cmd_accounts_add("prof@example.com");
    char *log = end_scripted_input(out);
    CHECK(rc == 0, "replacement failed: %s", gs_error());
    CHECK(strstr(log, "Please answer y or n.") != NULL, "invalid answer was not retried");
    char *content = read_token_content("prof@example.com");
    CHECK(content && strstr(content, "TEST_NEW_ACCESS_SENTINEL") &&
          !strstr(content, "TEST_ACCESS_SENTINEL_DO_NOT_LOG"),
          "new credential was not installed");
    CHECK(a->n == 1 && gs_email_equal(a->default_email, def_before) &&
          gs_email_equal(a->active_email, def_before),
          "default/active status changed on replacement");
    CHECK(count_token_temp_files() == 0, "staged token was left behind");
    ui_destroy(&cli_ctx.ui);
    free(cli_ctx.project);
    cli_ctx.project = NULL;
    free(def_before);
    free(content);
    free(body);
    free(id);
    free(log);
    token_free(&old);
}

static void test_cmd_replace_declined(void)
{
    init_config("cmd_replace_declined");
    Accounts *a = accounts_current();
    Token old = test_token("prof@example.com");
    CHECK(accounts_add(a, &old, "prof@example.com") == 0, "add: %s", gs_error());
    char *before = read_token_content("prof@example.com");

    setup_cli();
    char out[4096];
    begin_scripted_input("\n", out, sizeof(out));
    int rc = cmd_accounts_add("prof@example.com");
    char *log = end_scripted_input(out);
    CHECK(rc == 0, "declining replacement should cancel cleanly");
    CHECK(strstr(log, "Canceled.") != NULL, "cancellation was not reported");
    char *after = read_token_content("prof@example.com");
    CHECK(after && strcmp(before, after) == 0, "declining replacement changed credentials");
    CHECK(mock.calls == 0, "authentication started after cancellation");
    ui_destroy(&cli_ctx.ui);
    free(cli_ctx.project);
    cli_ctx.project = NULL;
    free(before);
    free(after);
    free(log);
    token_free(&old);
}

static void expect_duration(double seconds, const char *want)
{
    char *got = gs_format_duration(seconds);
    CHECK(got && strcmp(got, want) == 0,
          "duration %g: got '%s', expected '%s'", seconds, got ? got : "(null)", want);
    free(got);
}

static void test_progress_helpers(void)
{
    char buf[128];
    gs_retry_status(buf, sizeof(buf), 2, 100);
    CHECK(gs_streq(buf, "retrying in 1s (attempt 2)"), "retry status: '%s'", buf);
    gs_retry_status(buf, sizeof(buf), 3, 1600);
    CHECK(gs_streq(buf, "retrying in 2s (attempt 3)"), "retry status: '%s'", buf);

    char fitted[32];
    gs_fit_columns("abcd", 2, fitted, sizeof(fitted));
    CHECK(gs_streq(fitted, "a\342\200\246"), "ASCII truncation: '%s'", fitted);
    /* Truncation counts characters, not bytes, for UTF-8 text. */
    gs_fit_columns("\303\251\303\251\303\251", 2, fitted, sizeof(fitted));
    CHECK(gs_streq(fitted, "\303\251\342\200\246"), "UTF-8 truncation: '%s'", fitted);
}

static void test_rfc3339_formatting(void)
{
    char *utc = gs_format_rfc3339(0, 0);
    CHECK(gs_streq(utc, "1970-01-01T00:00:00Z"), "RFC3339 epoch: '%s'", utc);
    free(utc);

    utc = gs_format_rfc3339(0, 120000000L);
    CHECK(gs_streq(utc, "1970-01-01T00:00:00.12Z"), "RFC3339 fraction: '%s'", utc);
    free(utc);

    /* A zero nanosecond value must not leave a stray dot before the zone. */
    char *local = gs_format_token_time(0, 0);
    CHECK(local && strchr(local, '.') == NULL,
          "zero fraction emitted a stray dot: '%s'", local);
    free(local);

    local = gs_format_token_time(0, 120000000L);
    CHECK(local && strstr(local, ".12") != NULL,
          "token fraction was trimmed incorrectly: '%s'", local);
    free(local);
}

static void test_base64_variants(void)
{
    static const struct {
        const char *plain;
        const char *url;
        const char *std;
    } cases[] = {
        { "", "", "" },
        { "f", "Zg", "Zg==" },
        { "fo", "Zm8", "Zm8=" },
        { "foo", "Zm9v", "Zm9v" },
        { "foob", "Zm9vYg", "Zm9vYg==" },
        { "fooba", "Zm9vYmE", "Zm9vYmE=" },
        { "foobar", "Zm9vYmFy", "Zm9vYmFy" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const unsigned char *data = (const unsigned char *)cases[i].plain;
        size_t len = strlen(cases[i].plain);
        char *url = gs_b64url_encode(data, len);
        char *std = gs_b64_encode(data, len);
        CHECK(gs_streq(url, cases[i].url), "base64url len %zu: got '%s'", len, url);
        CHECK(gs_streq(std, cases[i].std), "base64 len %zu: got '%s'", len, std);
        unsigned char *decoded = NULL;
        size_t decoded_len = 0;
        CHECK(gs_b64url_decode(url, &decoded, &decoded_len) == 0 &&
              decoded_len == len && (len == 0 || memcmp(decoded, data, len) == 0),
              "base64url round trip len %zu failed", len);
        free(decoded);
        free(url);
        free(std);
    }
    /* The URL-safe alphabet must survive decoding of padded input too. */
    unsigned char *decoded = NULL;
    size_t decoded_len = 0;
    CHECK(gs_b64url_decode("Zm9vYmE=", &decoded, &decoded_len) == 0 &&
          decoded_len == 5 && memcmp(decoded, "fooba", 5) == 0,
          "padded base64url decode failed");
    free(decoded);
}

/* ---------- opt-in SSH session elapsed-time reporting ----------
 * The completion banner has always gone to stderr, which the scripted-input
 * helper captures.  Linker stubs above make each CLI invocation deterministic. */
static int count_substr(const char *text, const char *needle)
{
    int n = 0;
    size_t len = strlen(needle);
    if (!len) return 0;
    for (const char *p = text; (p = strstr(p, needle)) != NULL; p += len) n++;
    return n;
}

static int run_cli(char **argv, int argc, char **log_out)
{
    char out[4096];
    begin_scripted_input("", out, sizeof(out));
    int rc = cli_main(argc, argv);
    *log_out = end_scripted_input(out);
    return rc;
}

static void reset_session_mocks(int connect_rc, int interactive_rc)
{
    mock_connect_rc = connect_rc;
    mock_interactive_rc = interactive_rc;
    mock_connect_delay_ms = 0;
    mock_connect_calls = 0;
    mock_interactive_calls = 0;
    mock_run_calls = 0;
    mock_run_stdout = NULL;
    mock_run_stderr = NULL;
    mock_run_rc = 0;
    mock_connect_announce = -1;
    mock_cp_calls = 0;
    mock_forward_calls = 0;
    mock_forward_n = 0;
    mock_forward_args[0] = '\0';
    gs_error_clear();
}

static void test_session_timing_opt_in(void)
{
    init_config("cli_session_timing");
    Accounts *a = accounts_current();
    Token tok = test_token("cli-timing@example.com");
    CHECK(accounts_add(a, &tok, "cli-timing@example.com") == 0, "add: %s", gs_error());
    token_free(&tok);

    char *log = NULL;
    int rc;

    /* 1. Default connection: the session runs, but nothing is reported. */
    reset_session_mocks(0, 0);
    char *argv_default[] = { "gshell", NULL };
    rc = run_cli(argv_default, 1, &log);
    CHECK(rc == 0, "default session rc=%d", rc);
    CHECK(mock_connect_calls == 1 && mock_interactive_calls == 1,
          "default session did not reach the SSH boundary");
    CHECK(count_substr(log, "GShell finished") == 0, "default session printed completion banner");
    CHECK(count_substr(log, "Elapsed time") == 0, "default session printed elapsed time");
    free(log);

    /* 2. --time enables the banner, exactly once. */
    reset_session_mocks(0, 0);
    char *argv_time[] = { "gshell", "--time", NULL };
    rc = run_cli(argv_time, 2, &log);
    CHECK(rc == 0, "--time session rc=%d", rc);
    CHECK(mock_interactive_calls == 1, "--time did not run the interactive session");
    CHECK(count_substr(log, "GShell finished") == 1, "--time banner count != 1: '%s'", log);
    CHECK(count_substr(log, "Elapsed time:") == 1, "--time elapsed count != 1: '%s'", log);
    /* The mocked session is effectively instantaneous: check the short form. */
    CHECK(strstr(log, "Elapsed time: Less than a second") != NULL,
          "very short session text missing: '%s'", log);
    free(log);

    /* 3. -t is the short alias. */
    reset_session_mocks(0, 0);
    char *argv_short[] = { "gshell", "-t", NULL };
    rc = run_cli(argv_short, 2, &log);
    CHECK(rc == 0, "-t session rc=%d", rc);
    CHECK(mock_interactive_calls == 1, "-t did not run the interactive session");
    CHECK(count_substr(log, "GShell finished") == 1, "-t banner count != 1: '%s'", log);
    CHECK(count_substr(log, "Elapsed time:") == 1, "-t elapsed count != 1: '%s'", log);
    free(log);

    /* The flag works with an explicitly selected account, too. */
    reset_session_mocks(0, 0);
    char *argv_pos[] = { "gshell", "cli-timing", "--time", NULL };
    rc = run_cli(argv_pos, 3, &log);
    CHECK(rc == 0, "positional account session rc=%d", rc);
    CHECK(count_substr(log, "GShell finished") == 1, "positional account lost timing: '%s'", log);
    free(log);

    reset_session_mocks(0, 0);
    char *argv_a[] = { "gshell", "-a", "cli-timing@example.com", "--time", NULL };
    rc = run_cli(argv_a, 4, &log);
    CHECK(rc == 0, "-a account session rc=%d", rc);
    CHECK(count_substr(log, "GShell finished") == 1, "-a account lost timing: '%s'", log);
    free(log);

    /* 7. A failed connection never reports a completed interactive session. */
    reset_session_mocks(-1, 0);
    char *argv_fail[] = { "gshell", "--time", NULL };
    rc = run_cli(argv_fail, 2, &log);
    CHECK(rc != 0, "failed connection unexpectedly succeeded");
    CHECK(mock_connect_calls == 1 && mock_interactive_calls == 0,
          "interactive session started after connection failure");
    CHECK(count_substr(log, "GShell finished") == 0,
          "connection failure printed completion banner: '%s'", log);
    CHECK(count_substr(log, "Elapsed time") == 0,
          "connection failure printed elapsed time: '%s'", log);
    free(log);

    /* 4-6. Non-interactive commands stay silent, even when given --time. */
    mock_http(0, 200, "{}");
    reset_session_mocks(0, 0);
    char *argv_help[] = { "gshell", "help", "--time", NULL };
    rc = run_cli(argv_help, 3, &log);
    CHECK(rc == 0, "help rc=%d", rc);
    CHECK(count_substr(log, "GShell finished") == 0, "help printed completion banner");
    free(log);

    mock_http(0, 200, "{}");
    reset_session_mocks(0, 0);
    char *argv_status[] = { "gshell", "status", "--time", NULL };
    rc = run_cli(argv_status, 3, &log);
    CHECK(rc == 0, "status rc=%d", rc);
    CHECK(count_substr(log, "GShell finished") == 0, "status printed completion banner");
    free(log);

    reset_session_mocks(0, 0);
    char *argv_run[] = { "gshell", "run", "echo hi", "--time", NULL };
    rc = run_cli(argv_run, 4, &log);
    CHECK(rc == 0, "run rc=%d", rc);
    CHECK(mock_run_calls == 1 && mock_interactive_calls == 0, "run did not use the command path");
    CHECK(count_substr(log, "GShell finished") == 0, "run printed completion banner");
    free(log);

    /* cp is non-interactive too, even with the flag present. */
    reset_session_mocks(0, 0);
    char *argv_cp[] = { "gshell", "cp", "a", "b", "--time", NULL };
    rc = run_cli(argv_cp, 5, &log);
    CHECK(rc == 0 && mock_cp_calls == 1, "cp rc=%d calls=%d", rc, mock_cp_calls);
    CHECK(count_substr(log, "GShell finished") == 0, "cp printed completion banner");
    free(log);

    /* -t must not swallow a forwarding spec, nor start a timer for forward. */
    reset_session_mocks(0, 0);
    char *argv_forward[] = { "gshell", "forward", "8000", "-t", NULL };
    rc = run_cli(argv_forward, 4, &log);
    CHECK(rc == 0 && mock_forward_calls == 1, "forward rc=%d calls=%d", rc, mock_forward_calls);
    CHECK(mock_forward_n == 1 && strstr(mock_forward_args, "8000") != NULL,
          "-t consumed the forward spec: n=%zu args='%s'", mock_forward_n, mock_forward_args);
    CHECK(count_substr(log, "GShell finished") == 0, "forward printed completion banner");
    free(log);

    reset_session_mocks(0, 0);
    char *argv_forward_bare[] = { "gshell", "forward", "-t", NULL };
    rc = run_cli(argv_forward_bare, 3, &log);
    CHECK(rc != 0 && mock_forward_calls == 0, "bare forward -t should report a missing spec");
    CHECK(count_substr(log, "GShell finished") == 0, "bare forward printed completion banner");
    free(log);

    /* The measured duration really spans connection + session setup. */
    reset_session_mocks(0, 0);
    mock_connect_delay_ms = 1100;
    char *argv_delayed[] = { "gshell", "--time", NULL };
    rc = run_cli(argv_delayed, 2, &log);
    CHECK(rc == 0, "delayed session rc=%d", rc);
    CHECK(strstr(log, "Elapsed time: Less than a second") == NULL,
          "1.1s connect was not measured: '%s'", log);
    CHECK(count_substr(log, "GShell finished") == 1, "delayed session banner count != 1");
    free(log);

    /* An established session that ends abnormally still reports once. */
    reset_session_mocks(0, -1);
    gs_error_set("simulated network interruption");
    char *argv_abnormal[] = { "gshell", "--time", NULL };
    rc = run_cli(argv_abnormal, 2, &log);
    CHECK(rc != 0 && mock_interactive_calls == 1, "abnormal session rc=%d", rc);
    CHECK(count_substr(log, "GShell finished") == 1, "abnormal session banner count != 1: '%s'", log);
    free(log);

    /* Authentication failure happens before any connection: stay silent. */
    reset_session_mocks(0, 0);
    char *argv_bad_account[] = { "gshell", "-a", "no-such-account@example.com", "--time", NULL };
    rc = run_cli(argv_bad_account, 4, &log);
    CHECK(rc != 0 && mock_connect_calls == 0, "bad account rc=%d connects=%d", rc, mock_connect_calls);
    CHECK(count_substr(log, "GShell finished") == 0, "auth failure printed completion banner");
    free(log);

    /* A failed connection must not poison the next timed session. */
    reset_session_mocks(-1, 0);
    char *argv_fail_again[] = { "gshell", "--time", NULL };
    rc = run_cli(argv_fail_again, 2, &log);
    CHECK(rc != 0, "repeat failure unexpectedly succeeded");
    CHECK(count_substr(log, "GShell finished") == 0, "repeat failure printed a banner");
    free(log);

    reset_session_mocks(0, 0);
    char *argv_after_fail[] = { "gshell", "--time", NULL };
    rc = run_cli(argv_after_fail, 2, &log);
    CHECK(rc == 0, "session after failure rc=%d", rc);
    CHECK(count_substr(log, "GShell finished") == 1, "session after failure banner count != 1");
    free(log);

    mock_connect_rc = 0;
    mock_interactive_rc = 0;
}

static void test_elapsed_print_once(void)
{
    char out[4096];
    begin_scripted_input("", out, sizeof(out));
    gs_session_timer_start();
    gs_print_elapsed(stderr);
    gs_print_elapsed(stderr);
    char *log = end_scripted_input(out);
    CHECK(count_substr(log, "GShell finished") == 1,
          "repeated print produced more than one banner: '%s'", log);
    CHECK(strstr(log, "Elapsed time: Less than a second") != NULL,
          "short session text missing: '%s'", log);
    free(log);
}

static void write_config_text(const char *text)
{
    char *dir = auth_config_root();
    CHECK(gs_ensure_dir(dir, 0700) == 0, "cannot create config directory");
    free(dir);
    char *path = auth_config_path();
    FILE *f = path ? fopen(path, "wb") : NULL;
    CHECK(f != NULL, "cannot open config.json for writing");
    if (f) { fputs(text, f); fclose(f); }
    free(path);
}

static void test_keep_alive_config_ownership(void)
{
    init_config("keepalive_ownership");
    KeepAliveSettings ka;

    /* Valid stored settings must survive the ownership transfer intact. */
    write_config_text("{\"keep_alive\":{\"enabled\":true,\"command\":\"echo alive\",\"interval\":\"5m\"}}");
    setup_cli();
    memset(&ka, 0, sizeof(ka));
    CHECK(session_keep_alive_settings(&ka) == 0, "valid keep-alive config rejected: %s", gs_error());
    CHECK(ka.enabled == 1, "enabled flag lost");
    CHECK(ka.command && strcmp(ka.command, "echo alive") == 0, "configured command lost");
    CHECK(ka.interval == 300, "configured interval lost: %lld", ka.interval);
    keep_alive_settings_free(&ka);

    /* Malformed config plus an explicit interval: defaults must still work and
     * the zeroed struct must not be double-freed. */
    write_config_text("{not json");
    setup_cli();
    cli_ctx.keep_alive_cli = 1;
    cli_ctx.keep_alive_cli_interval = 42;
    memset(&ka, 0, sizeof(ka));
    CHECK(session_keep_alive_settings(&ka) == 0, "CLI keep-alive blocked by bad config: %s", gs_error());
    CHECK(ka.enabled == 1 && ka.interval == 42, "CLI interval not applied");
    CHECK(ka.command && strcmp(ka.command, GS_KA_DEFAULT_COMMAND) == 0, "default command lost");
    keep_alive_settings_free(&ka);
    setup_cli();
    gs_error_clear();
}

/* ---------- output capture for diagnostics and remote commands ---------- */
static int saved_out_fd = -1;
static int saved_err_fd2 = -1;

static void capture_path(char *out, size_t sz, const char *template)
{
    char *p = gs_join_path(root_dir, template);
    if (strlen(p) >= sz) exit(2);
    strcpy(out, p);
    free(p);
}

static char *read_capture(const char *path)
{
    FILE *f = fopen(path, "rb");
    unlink(path);
    if (!f) return gs_strdup("");
    char *buf = gs_malloc(16384);
    size_t n = fread(buf, 1, 16383, f);
    buf[n] = '\0';
    fclose(f);
    return buf;
}

static void begin_stdout_capture(char *out_path, size_t out_sz)
{
    capture_path(out_path, out_sz, "diag-out-XXXXXX");
    int fd = mkstemp(out_path);
    if (fd < 0) {
        fprintf(stderr, "cannot create stdout capture: %s\n", strerror(errno)); exit(2);
    }
    close(fd);
    saved_out_fd = dup(STDOUT_FILENO);
    if (!freopen(out_path, "w", stdout)) {
        fprintf(stderr, "cannot redirect stdout: %s\n", strerror(errno)); exit(2);
    }
}

static char *end_stdout_capture(const char *out_path)
{
    fflush(stdout);
    if (saved_out_fd >= 0) {
        dup2(saved_out_fd, STDOUT_FILENO);
        close(saved_out_fd);
        saved_out_fd = -1;
    }
    return read_capture(out_path);
}

/* Capture both streams: remote command stdout and stderr must stay distinct. */
static void begin_dual_capture(char *out_path, size_t out_sz, char *err_path, size_t err_sz)
{
    begin_stdout_capture(out_path, out_sz);
    capture_path(err_path, err_sz, "diag-err-XXXXXX");
    int fd = mkstemp(err_path);
    if (fd < 0) {
        fprintf(stderr, "cannot create stderr capture: %s\n", strerror(errno)); exit(2);
    }
    close(fd);
    saved_err_fd2 = dup(STDERR_FILENO);
    if (!freopen(err_path, "w", stderr)) {
        fprintf(stderr, "cannot redirect stderr: %s\n", strerror(errno)); exit(2);
    }
}

static void end_dual_capture(const char *out_path, const char *err_path,
                             char **out, char **err)
{
    fflush(stdout);
    fflush(stderr);
    if (saved_err_fd2 >= 0) {
        dup2(saved_err_fd2, STDERR_FILENO);
        close(saved_err_fd2);
        saved_err_fd2 = -1;
    }
    if (saved_out_fd >= 0) {
        dup2(saved_out_fd, STDOUT_FILENO);
        close(saved_out_fd);
        saved_out_fd = -1;
    }
    *out = read_capture(out_path);
    *err = read_capture(err_path);
}

/* The API resource name is what actually identifies the environment's owner. */
static char *environment_json(const char *email)
{
    /* Cloud Shell derives a Linux login from the account's local part. */
    const char *at = strchr(email, '@');
    size_t local_len = at ? (size_t)(at - email) : strlen(email);
    char user[256];
    snprintf(user, sizeof(user), "%.*s", (int)local_len, email);
    char *out = NULL;
    if (asprintf(&out,
                 "{\"name\":\"users/%s/environments/default\",\"state\":\"RUNNING\","
                 "\"sshHost\":\"ssh.example.test\",\"sshUsername\":\"linux_%s\","
                 "\"sshPort\":22,\"publicKeys\":[]}", email, user) < 0) out = NULL;
    return out;
}

static void add_test_account(const char *email, const char *access_token)
{
    Token t = test_token(email);
    free(t.access_token);
    t.access_token = gs_strdup(access_token);
    CHECK(accounts_add(accounts_current(), &t, email) == 0, "add %s: %s", email, gs_error());
    token_free(&t);
}

static void test_account_to_connection_mapping(void)
{
    init_config("identity_account_mapping");
    add_test_account("alice@example.com", "ALICE_ACCESS_SENTINEL");
    add_test_account("bob@example.com", "BOB_ACCESS_SENTINEL");
    Accounts *a = accounts_current();
    CHECK(accounts_set_default(a, "alice@example.com") == 0, "set default: %s", gs_error());

    /* Explicit -a selection must drive the API request for that account. */
    accounts_set_active(a, "bob@example.com");
    char *json = environment_json("bob@example.com");
    mock_http(0, 200, json);
    CloudClient client;
    memset(&client, 0, sizeof(client));
    CHECK(cloud_client_init(&client) == 0, "bob client init: %s", gs_error());
    CHECK(client.token.email && gs_email_equal(client.token.email, "bob@example.com"),
          "bob token lost its account binding: '%s'", client.token.email ? client.token.email : "(null)");
    Environment env;
    memset(&env, 0, sizeof(env));
    CHECK(cloud_get_environment(&client, &env) == 0, "bob environment: %s", gs_error());
    CHECK(strstr(mock.last_url, "users/bob@example.com/environments/default") != NULL,
          "wrong environment URL for bob: '%s'", mock.last_url);
    CHECK(strstr(mock.last_url, "alice") == NULL, "another account leaked into URL: '%s'", mock.last_url);
    environment_free(&env);
    cloud_client_free(&client);
    free(json);

    /* Clearing the process-local selection must fall back to the default. */
    accounts_set_active(a, NULL);
    json = environment_json("alice@example.com");
    mock_http(0, 200, json);
    memset(&client, 0, sizeof(client));
    CHECK(cloud_client_init(&client) == 0, "default client init: %s", gs_error());
    CHECK(client.token.email && gs_email_equal(client.token.email, "alice@example.com"),
          "default token binding: '%s'", client.token.email ? client.token.email : "(null)");
    memset(&env, 0, sizeof(env));
    CHECK(cloud_get_environment(&client, &env) == 0, "default environment: %s", gs_error());
    CHECK(strstr(mock.last_url, "users/alice@example.com/environments/default") != NULL,
          "default account not used: '%s'", mock.last_url);
    environment_free(&env);
    cloud_client_free(&client);
    free(json);

    /* An unknown account must fail instead of falling back to the default. */
    char *ghost_json = environment_json("alice@example.com");
    mock_http(0, 200, ghost_json);
    accounts_set_active(a, NULL);
    setup_cli();
    char *argv[] = { "gshell", "-a", "ghost@example.com", "status", NULL };
    int rc = cli_main(4, argv);
    CHECK(rc != 0, "unknown account unexpectedly succeeded");
    CHECK(mock.calls == 0, "unknown account still reached the Cloud Shell API");
    free(ghost_json);
    gs_error_clear();
}

static void test_token_email_survives_refresh(void)
{
    init_config("identity_refresh_binding");
    Token expired = test_token("refresh@example.com");
    expired.expiry = time(NULL) - 100;
    CHECK(accounts_add(accounts_current(), &expired, "refresh@example.com") == 0,
          "add: %s", gs_error());
    token_free(&expired);
    accounts_set_active(accounts_current(), "refresh@example.com");
    setup_cli();

    mock_http(0, 200, "{\"access_token\":\"TEST_REFRESHED_TOKEN\",\"token_type\":\"Bearer\",\"expires_in\":3600}");
    Token out;
    token_init(&out);
    CHECK(auth_get_token(&out) == 0, "refresh failed: %s", gs_error());
    CHECK(out.email && gs_email_equal(out.email, "refresh@example.com"),
          "refreshed token lost its account: '%s'", out.email ? out.email : "(null)");
    CHECK(out.access_token && gs_streq(out.access_token, "TEST_REFRESHED_TOKEN"),
          "refreshed access token missing");
    token_free(&out);
    gs_error_clear();
}

static void test_environment_account_check(void)
{
    Environment e;
    memset(&e, 0, sizeof(e));
    e.name = gs_strdup("users/bob@example.com/environments/default");
    CHECK(cloud_environment_account_check(&e, "bob@example.com") == 0, "matching account rejected");
    CHECK(cloud_environment_account_check(&e, "alice@example.com") == -1, "mismatch not detected");
    CHECK(error_has("belongs to"), "mismatch error unclear: %s", gs_error());
    gs_error_clear();
    environment_free(&e);

    memset(&e, 0, sizeof(e));
    e.name = gs_strdup("users/me/environments/default");
    CHECK(cloud_environment_account_check(&e, "bob@example.com") == 0,
          "unverifiable environment treated as mismatch");
    environment_free(&e);
}

static int has_field(const char *log, const char *label, const char *value)
{
    char expected[512];
    snprintf(expected, sizeof(expected), "  %-22s %s\n", label, value);
    return strstr(log, expected) != NULL;
}

static void set_probes(const char *who, const char *gcloud)
{
    mock_probe_whoami = who;
    mock_probe_gcloud_account = gcloud;
    /* Deliberately not probed: status must not issue unnecessary commands. */
    mock_probe_gcloud_project = NULL;
    mock_probe_auth_list = NULL;
}

/* The consolidated status command must present every diagnostic section and
 * prove both verifications using real API/probe evidence.  Mocked services
 * prove the mapping logic only, never a live Google account identity. */
static void test_status_comprehensive(void)
{
    init_config("status_comprehensive");
    add_test_account("alice@example.com", "ALICE_ACCESS_SENTINEL");
    add_test_account("bob@example.com", "BOB_ACCESS_SENTINEL");
    accounts_set_default(accounts_current(), "alice@example.com");
    accounts_set_active(accounts_current(), "bob@example.com");
    reset_session_mocks(0, 0);
    char *json = environment_json("bob@example.com");
    mock_http(0, 200, json);
    set_probes("testing_bob", "bob@example.com");

    setup_cli();
    cli_ctx.project = gs_strdup("my-project");
    char out[8192];
    char *log;
    begin_stdout_capture(out, sizeof(out));
    int rc = cmd_status();
    log = end_stdout_capture(out);

    CHECK(rc == 0, "status rc=%d: %s", rc, gs_error());
    CHECK(strstr(log, "Cloud Shell Status\n\n") != NULL, "status title missing: '%s'", log);
    CHECK(strstr(log, "Account\n") != NULL && strstr(log, "Environment\n") != NULL &&
          strstr(log, "SSH\n") != NULL && strstr(log, "Remote Identity\n") != NULL,
          "status sections missing: '%s'", log);
    CHECK(has_field(log, "Selected account", "bob@example.com"), "selected account: '%s'", log);
    CHECK(has_field(log, "Cloud Shell account", "bob@example.com"), "API account: '%s'", log);
    CHECK(has_field(log, "Account verification", "Match"), "API verdict: '%s'", log);
    CHECK(has_field(log, "Project", "my-project"), "project: '%s'", log);
    CHECK(has_field(log, "State", "Running"), "state: '%s'", log);
    CHECK(has_field(log, "Login", "linux_bob"), "SSH login: '%s'", log);
    CHECK(has_field(log, "Host", "ssh.example.test"), "SSH host: '%s'", log);
    CHECK(has_field(log, "Port", "22"), "SSH port: '%s'", log);
    CHECK(has_field(log, "Public keys", "0 registered"), "public keys: '%s'", log);
    CHECK(has_field(log, "Linux user", "testing_bob"), "remote Linux user: '%s'", log);
    CHECK(has_field(log, "Google account", "bob@example.com"), "remote Google account: '%s'", log);
    CHECK(count_substr(log, "Account verification   Match") == 2,
          "expected two Match verdicts: '%s'", log);
    CHECK(mock_connect_calls == 1 && mock_connect_announce == 0,
          "status must open one quiet SSH connection: calls=%d announce=%d",
          mock_connect_calls, mock_connect_announce);
    CHECK(mock.calls == 1, "status made %d API calls; expected one read", mock.calls);
    CHECK(strstr(log, "TEST_ACCESS") == NULL && strstr(log, "ALICE_ACCESS") == NULL &&
          strstr(log, "BOB_ACCESS") == NULL, "status leaked credential material");
    free(log);
    free(cli_ctx.project);
    cli_ctx.project = NULL;
    free(json);
    gs_error_clear();
}

/* A Cloud Shell environment owned by another Google account is a confirmed
 * mismatch: report it, never silently select that other account, and do not
 * open an SSH connection to it. */
static void test_status_environment_ownership(void)
{
    init_config("status_ownership");
    add_test_account("alice@example.com", "ALICE_ACCESS_SENTINEL");
    add_test_account("bob@example.com", "BOB_ACCESS_SENTINEL");
    accounts_set_default(accounts_current(), "alice@example.com");
    accounts_set_active(accounts_current(), "bob@example.com");
    reset_session_mocks(0, 0);
    char *json = environment_json("alice@example.com");
    mock_http(0, 200, json);
    set_probes("testing_alice", "alice@example.com");

    setup_cli();
    cli_ctx.project = gs_strdup("my-project");
    char out[8192];
    char *log;
    begin_stdout_capture(out, sizeof(out));
    int rc = cmd_status();
    log = end_stdout_capture(out);

    CHECK(rc != 0, "environment owned by another account was accepted");
    CHECK(has_field(log, "Selected account", "bob@example.com"), "selection lost: '%s'", log);
    CHECK(has_field(log, "Cloud Shell account", "alice@example.com"), "API owner missing: '%s'", log);
    CHECK(has_field(log, "Account verification", "Mismatch"), "mismatch not shown: '%s'", log);
    CHECK(has_field(log, "Account verification", "Not verifiable"),
          "remote identity not marked unverifiable: '%s'", log);
    CHECK(error_has("belongs to alice@example.com, but bob@example.com is selected"),
          "ownership error missing: %s", gs_error());
    CHECK(mock_connect_calls == 0, "connected to a mismatched environment");
    CHECK(mock_run_calls == 0, "remote command issued on mismatched environment");
    free(log);
    free(cli_ctx.project);
    cli_ctx.project = NULL;
    free(json);
    gs_error_clear();
}

/* Remote evidence is reported separately from API ownership: a mismatching
 * gcloud account fails, while missing/unset gcloud is only "Not verifiable". */
static void test_status_remote_identity_verdicts(void)
{
    init_config("status_remote_verdicts");
    add_test_account("bob@example.com", "BOB_ACCESS_SENTINEL");
    accounts_set_active(accounts_current(), "bob@example.com");
    reset_session_mocks(0, 0);
    char *json = environment_json("bob@example.com");
    mock_http(0, 200, json);
    char out[8192];
    char *log;
    int rc;

    set_probes("testing_bob", "alice@example.com");
    setup_cli();
    begin_stdout_capture(out, sizeof(out));
    rc = cmd_status();
    log = end_stdout_capture(out);
    CHECK(rc != 0, "mismatched gcloud identity was accepted");
    CHECK(has_field(log, "Account verification", "Mismatch"), "remote mismatch not shown: '%s'", log);
    CHECK(has_field(log, "Google account", "alice@example.com"), "remote account missing: '%s'", log);
    CHECK(error_has("active gcloud account alice@example.com does not match"),
          "mismatch error missing: %s", gs_error());
    free(log);

    /* Missing gcloud: graceful, never a successful verification. */
    set_probes("testing_bob", NULL);
    setup_cli();
    begin_stdout_capture(out, sizeof(out));
    rc = cmd_status();
    log = end_stdout_capture(out);
    CHECK(rc == 0, "missing gcloud should not fail status: %s", gs_error());
    CHECK(has_field(log, "Google account", "not available"), "missing gcloud shown as account: '%s'", log);
    CHECK(has_field(log, "Account verification", "Not verifiable"),
          "missing gcloud not marked unverifiable: '%s'", log);
    CHECK(has_field(log, "Linux user", "testing_bob"), "whoami lost: '%s'", log);
    free(log);

    /* Unverifiable remote identity: no whoami and an unset gcloud account. */
    set_probes(NULL, "(unset)");
    setup_cli();
    begin_stdout_capture(out, sizeof(out));
    rc = cmd_status();
    log = end_stdout_capture(out);
    CHECK(rc == 0, "unset gcloud should not fail status: %s", gs_error());
    CHECK(has_field(log, "Linux user", "not available"), "missing whoami shown as user: '%s'", log);
    CHECK(has_field(log, "Account verification", "Not verifiable"),
          "unset gcloud not marked unverifiable: '%s'", log);
    free(log);

    /* A "users/me" API name is unverifiable, not a fabricated match. */
    free(json);
    json = environment_json("me");
    mock_http(0, 200, json);
    set_probes("testing_bob", "bob@example.com");
    setup_cli();
    begin_stdout_capture(out, sizeof(out));
    rc = cmd_status();
    log = end_stdout_capture(out);
    CHECK(rc == 0, "unverifiable API owner should not fail status: %s", gs_error());
    CHECK(has_field(log, "Cloud Shell account", "not available"), "me not treated as unverifiable: '%s'", log);
    CHECK(has_field(log, "Account verification", "Not verifiable"),
          "API unverifiable not reported: '%s'", log);
    CHECK(has_field(log, "Account verification", "Match"),
          "gcloud evidence must still be reported: '%s'", log);
    free(log);

    free(json);
    gs_error_clear();
}

/* Selection is centralized: -a must drive the API URL and the report, and an
 * unknown account must fail before any API call instead of using the default. */
static void test_status_account_selection(void)
{
    init_config("status_selection");
    add_test_account("alice@example.com", "ALICE_ACCESS_SENTINEL");
    add_test_account("bob@example.com", "BOB_ACCESS_SENTINEL");
    accounts_set_default(accounts_current(), "alice@example.com");
    accounts_set_active(accounts_current(), NULL);
    reset_session_mocks(0, 0);
    char *json = environment_json("bob@example.com");
    mock_http(0, 200, json);
    set_probes("testing_bob", "bob@example.com");

    setup_cli();
    char out[8192];
    char *log;
    char *argv[] = { "gshell", "-a", "bob@example.com", "status", NULL };
    begin_stdout_capture(out, sizeof(out));
    int rc = cli_main(4, argv);
    log = end_stdout_capture(out);
    CHECK(rc == 0, "selected status rc=%d: %s", rc, gs_error());
    CHECK(has_field(log, "Selected account", "bob@example.com"), "-a selection lost: '%s'", log);
    CHECK(strstr(mock.last_url, "users/bob@example.com/environments/default") != NULL,
          "wrong account URL: '%s'", mock.last_url);
    CHECK(strstr(mock.last_url, "alice") == NULL, "default account leaked: '%s'", mock.last_url);
    free(log);

    /* Unknown account: no fallback to the default, no Cloud Shell API call. */
    free(json);
    json = environment_json("alice@example.com");
    mock_http(0, 200, json);
    accounts_set_active(accounts_current(), NULL);
    setup_cli();
    char *ghost[] = { "gshell", "-a", "ghost@example.com", "status", NULL };
    begin_stdout_capture(out, sizeof(out));
    rc = cli_main(4, ghost);
    free(end_stdout_capture(out));
    CHECK(rc != 0, "unknown account unexpectedly succeeded");
    CHECK(mock.calls == 0, "unknown account reached the API (%d calls)", mock.calls);
    free(json);
    gs_error_clear();
}

/* gshell identity is gone: no dispatch, no help, no completion entry. */
static void test_identity_command_removed(void)
{
    init_config("no_identity_command");

    setup_cli();
    char err[4096];
    begin_scripted_input("", err, sizeof(err));
    char *argv[] = { "gshell", "identity", NULL };
    int rc = cli_main(2, argv);
    char *log = end_scripted_input(err);
    CHECK(rc != 0, "removed identity command unexpectedly succeeded");
    CHECK(strstr(log, "unknown command \"identity\"") != NULL,
          "identity was not rejected as unknown: '%s'", log);
    CHECK(strstr(log, "\tidentity") == NULL, "identity still suggested: '%s'", log);
    free(log);

    setup_cli();
    char hout[8192];
    begin_stdout_capture(hout, sizeof(hout));
    char *help_argv[] = { "gshell", "help", NULL };
    rc = cli_main(2, help_argv);
    char *help = end_stdout_capture(hout);
    CHECK(rc == 0, "help rc=%d", rc);
    CHECK(strstr(help, "gshell identity") == NULL && strstr(help, "\n  identity ") == NULL,
          "help still documents identity: '%s'", help);
    free(help);

    char cout[8192];
    begin_stdout_capture(cout, sizeof(cout));
    char *comp_argv[] = { "gshell", "__complete", "", NULL };
    rc = cli_main(3, comp_argv);
    char *comp = end_stdout_capture(cout);
    CHECK(rc == 0, "completion rc=%d", rc);
    CHECK(strstr(comp, "identity") == NULL, "completion still offers identity: '%s'", comp);
    free(comp);
    gs_error_clear();
}

/* A successful `gshell run` must emit only the remote command's own output. */
static void check_no_success_noise(const char *out, const char *err)
{
    static const char *const banned[] = {
        "Cloud Shell ready",
        "Cloud Shell session established successfully",
        "Elapsed time",
        "Checking SSH connectivity",
        "done.",
        "✓"
    };
    for (size_t i = 0; i < sizeof(banned) / sizeof(banned[0]); i++) {
        CHECK(strstr(out, banned[i]) == NULL && strstr(err, banned[i]) == NULL,
              "run printed '%s': stdout='%s' stderr='%s'", banned[i], out, err);
    }
}

/* Remote command execution: real stdout/stderr, exact exit status, no banner,
 * and a distinct error when the SSH connection itself fails. */
static void test_run_remote_output(void)
{
    init_config("run_output");
    add_test_account("runner@example.com", "RUNNER_ACCESS_SENTINEL");
    accounts_set_active(accounts_current(), "runner@example.com");
    mock_http(0, 200, "{}");

    char out[8192], err[8192];
    char *so = NULL, *se = NULL;
    int rc;

    reset_session_mocks(0, 0);
    mock_run_stdout = "/home/testing_mohaan\n";
    setup_cli();
    begin_dual_capture(out, sizeof(out), err, sizeof(err));
    char *pwd[] = { "gshell", "run", "pwd", NULL };
    rc = cli_main(3, pwd);
    end_dual_capture(out, err, &so, &se);
    CHECK(rc == 0, "run rc=%d", rc);
    CHECK(strstr(so, "/home/testing_mohaan") != NULL, "remote stdout missing: '%s'", so);
    check_no_success_noise(so, se);
    CHECK(mock_connect_calls == 1 && mock_connect_announce == 0,
          "run did not request a quiet connection");
    CHECK(mock_run_calls == 1, "remote command was not executed");
    free(so); free(se);

    reset_session_mocks(0, 0);
    mock_run_stdout = "partial output\n";
    mock_run_stderr = "remote warning\n";
    setup_cli();
    begin_dual_capture(out, sizeof(out), err, sizeof(err));
    char *warn[] = { "gshell", "run", "emit", NULL };
    rc = cli_main(3, warn);
    end_dual_capture(out, err, &so, &se);
    CHECK(rc == 0, "run with stderr rc=%d", rc);
    CHECK(strstr(so, "partial output") != NULL, "stdout lost: '%s'", so);
    CHECK(strstr(se, "remote warning") != NULL, "stderr lost: '%s'", se);
    check_no_success_noise(so, se);
    free(so); free(se);

    reset_session_mocks(0, 0);
    mock_run_stdout = "before failure\n";
    mock_run_stderr = "fatal: bad revision\n";
    mock_run_rc = 42;
    setup_cli();
    begin_dual_capture(out, sizeof(out), err, sizeof(err));
    char *fail[] = { "gshell", "run", "git", "fail", NULL };
    rc = cli_main(4, fail);
    end_dual_capture(out, err, &so, &se);
    CHECK(rc == 42, "remote exit status not preserved: rc=%d", rc);
    CHECK(strstr(so, "before failure") != NULL, "stdout lost on failure: '%s'", so);
    CHECK(strstr(se, "fatal: bad revision") != NULL, "stderr lost on failure: '%s'", se);
    CHECK(strstr(se, "Process exited with status 42") != NULL,
          "execution error missing: '%s'", se);
    free(so); free(se);

    reset_session_mocks(-1, 0);
    mock_run_stdout = "must not appear\n";
    setup_cli();
    begin_dual_capture(out, sizeof(out), err, sizeof(err));
    char *connfail[] = { "gshell", "run", "pwd", NULL };
    rc = cli_main(3, connfail);
    end_dual_capture(out, err, &so, &se);
    CHECK(rc != 0, "SSH connection failure unexpectedly succeeded");
    CHECK(mock_run_calls == 0, "remote command ran after connection failure");
    CHECK(strstr(so, "must not appear") == NULL, "remote output after connection failure");
    CHECK(strstr(se, "mock SSH connection failure") != NULL,
          "connection error missing: '%s'", se);
    free(so); free(se);
    gs_error_clear();
}

/* The primitive that suppresses the "Cloud Shell ready (9.0s)" line must emit
 * no final text, while the ordinary finish used by other commands must still
 * print its label. */
static void test_step_finish_silent(void)
{
    UI u;
    ui_init(&u, 0, 1);
    char out[4096];
    char *log;

    begin_scripted_input("", out, sizeof(out));
    Step *quiet = ui_step_start(&u, "Starting Cloud Shell");
    ui_step_finish_silent(quiet);
    log = end_scripted_input(out);
    CHECK(strstr(log, "Cloud Shell ready") == NULL, "silent finish printed a label: '%s'", log);
    CHECK(strstr(log, "✓") == NULL, "silent finish printed a check mark: '%s'", log);
    CHECK(strstr(log, "Elapsed time") == NULL, "silent finish printed elapsed time: '%s'", log);
    CHECK(strstr(log, "done.") == NULL, "silent finish printed 'done.': '%s'", log);
    free(log);

    begin_scripted_input("", out, sizeof(out));
    Step *normal = ui_step_start(&u, "Starting Cloud Shell");
    ui_step_finish(normal, 1, "Cloud Shell ready");
    log = end_scripted_input(out);
    CHECK(strstr(log, "Cloud Shell ready") != NULL,
          "normal finish lost the label other commands rely on: '%s'", log);
    free(log);
    ui_destroy(&u);

    /* A quiet step emits no start line, no status line and no final line. */
    ui_init(&u, 0, 1);
    u.quiet_ready = 1;
    begin_scripted_input("", out, sizeof(out));
    Step *silent = ui_step_start_static(&u, "Checking SSH connectivity");
    ui_step_update(silent, "retrying in 1s (attempt 2)");
    ui_step_finish_silent(silent);
    log = end_scripted_input(out);
    CHECK(*log == '\0', "quiet step wrote output: '%s'", log);
    free(log);
    ui_destroy(&u);
}

static void test_duration_formatting(void)
{
    expect_duration(0.0, "Less than a second");
    expect_duration(0.999, "Less than a second");
    expect_duration(-5.0, "Less than a second");
    expect_duration(1.0, "1 second");
    expect_duration(20.0, "20 seconds");
    expect_duration(38.0, "38 seconds");
    expect_duration(59.9, "59 seconds");
    expect_duration(60.0, "1 minute");
    expect_duration(61.0, "1 minute and 1 second");
    expect_duration(140.0, "2 minutes and 20 seconds");
    expect_duration(3600.0, "1 hour");
    expect_duration(3660.0, "1 hour and 1 minute");
    expect_duration(3900.0, "1 hour and 5 minutes");
    expect_duration(8100.0, "2 hours and 15 minutes");
    expect_duration(86400.0, "1 day");
    expect_duration(93600.0, "1 day and 2 hours");
    expect_duration(90061.0, "1 day and 1 hour and 1 minute and 1 second");
    CHECK(gs_elapsed_seconds() >= 0.0, "monotonic elapsed time went negative");
}

/* ---------- GSHELL_CONFIG root override ---------- */

static int path_exists(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0;
}

/* Re-exec this test binary in a child process so environment propagation
 * across exec boundaries is exercised directly. */
static char *subprocess_config_root(const char *exe, const char *gshell_config)
{
    int pipefd[2];
    if (pipe(pipefd) != 0) return NULL;
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return NULL;
    }
    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(127);
        close(pipefd[1]);
        if (gshell_config) setenv("GSHELL_CONFIG", gshell_config, 1);
        else unsetenv("GSHELL_CONFIG");
        char *const args[] = { (char *)exe, "--print-config-root", NULL };
        execv(exe, args);
        _exit(127);
    }
    close(pipefd[1]);
    char buf[4096];
    size_t n = 0;
    ssize_t got;
    while ((got = read(pipefd[0], buf + n, sizeof(buf) - 1 - n)) > 0) {
        n += (size_t)got;
        if (n + 1 >= sizeof(buf)) break;
    }
    close(pipefd[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return NULL;
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
    buf[n] = '\0';
    return gs_strdup(buf);
}

static void test_gshell_config_override(const char *exe)
{
    const char *saved_gshell = getenv("GSHELL_CONFIG");
    char *keep_gshell = saved_gshell ? gs_strdup(saved_gshell) : NULL;
    const char *saved_xdg = getenv("XDG_CONFIG_HOME");
    char *keep_xdg = saved_xdg ? gs_strdup(saved_xdg) : NULL;
    const char *saved_home = getenv("HOME");
    char *keep_home = saved_home ? gs_strdup(saved_home) : NULL;

#define RESTORE_CONFIG_ENV()                                                   \
    do {                                                                       \
        if (keep_gshell) setenv("GSHELL_CONFIG", keep_gshell, 1);               \
        else unsetenv("GSHELL_CONFIG");                                        \
        if (keep_xdg) setenv("XDG_CONFIG_HOME", keep_xdg, 1);                   \
        else unsetenv("XDG_CONFIG_HOME");                                      \
        if (keep_home) setenv("HOME", keep_home, 1);                            \
        else unsetenv("HOME");                                                 \
        free(keep_gshell);                                                     \
        free(keep_xdg);                                                        \
        free(keep_home);                                                       \
        accounts_reload();                                                     \
        gs_error_clear();                                                      \
    } while (0)

    /* Default resolution: XDG_CONFIG_HOME/gshell, then $HOME/.config/gshell.
     * An empty GSHELL_CONFIG must behave exactly like an unset one. */
    init_config("override_default");
    char *xdg_dir = gs_strdup(getenv("XDG_CONFIG_HOME"));
    char *default_root = auth_config_root();
    char *expected = gs_join_path(xdg_dir, "gshell");
    CHECK(gs_streq(default_root, expected), "default XDG root wrong: '%s'", default_root);
    free(expected);

    setenv("GSHELL_CONFIG", "", 1);
    char *empty_root = auth_config_root();
    CHECK(gs_streq(empty_root, default_root), "empty GSHELL_CONFIG changed root: '%s'", empty_root);
    free(empty_root);

    unsetenv("XDG_CONFIG_HOME");
    char *fake_home = gs_join_path(root_dir, "override_fakehome");
    setenv("HOME", fake_home, 1);
    char *home_root = auth_config_root();
    expected = gs_join_path(fake_home, ".config/gshell");
    CHECK(gs_streq(home_root, expected), "$HOME default root wrong: '%s'", home_root);
    free(expected);
    free(home_root);
    free(fake_home);

    /* Seed the default root so isolation can be verified in both directions. */
    setenv("XDG_CONFIG_HOME", xdg_dir, 1);
    unsetenv("GSHELL_CONFIG");
    if (keep_home) setenv("HOME", keep_home, 1);
    accounts_reload();
    Accounts a;
    accounts_init(&a);
    Token default_tok = test_token("default@example.com");
    CHECK(accounts_add(&a, &default_tok, "default@example.com") == 0,
          "seed default account failed: %s", gs_error());
    accounts_free(&a);
    token_free(&default_tok);

    /* Custom absolute root replaces default/XDG/HOME entirely. */
    char *custom = gs_join_path(root_dir, "override_custom");
    setenv("GSHELL_CONFIG", custom, 1);
    accounts_reload();
    char *override_root = auth_config_root();
    CHECK(gs_streq(override_root, custom), "GSHELL_CONFIG root wrong: '%s'", override_root);
    free(override_root);
    expected = gs_join_path(custom, "accounts");
    char *actual_dir = accounts_dir();
    CHECK(gs_streq(actual_dir, expected), "custom accounts dir wrong: '%s'", actual_dir);
    free(expected);
    free(actual_dir);
    expected = gs_join_path(custom, "config.json");
    char *actual_cfg = auth_config_path();
    CHECK(gs_streq(actual_cfg, expected), "custom config.json path wrong: '%s'", actual_cfg);
    free(expected);
    free(actual_cfg);
    CHECK(accounts_current()->n == 0, "custom root inherited default accounts");

    /* Account and credential persistence under the custom root only. */
    accounts_init(&a);
    CHECK(accounts_load(&a) == GS_ERR_NO_CREDENTIALS,
          "fresh custom root should report no credentials: %s", gs_error());
    Token tok = test_token("custom@example.com");
    CHECK(accounts_add(&a, &tok, "custom@example.com") == 0,
          "account add under GSHELL_CONFIG failed: %s", gs_error());
    CHECK(file_exists("custom@example.com"), "custom token file missing");
    accounts_free(&a);

    expected = gs_join_path(custom, "accounts/accounts.json");
    CHECK(path_exists(expected), "custom accounts.json missing");
    free(expected);
    expected = gs_join_path(custom, "accounts/custom%40example.com.json");
    CHECK(path_exists(expected), "custom account token file missing");
    free(expected);
    expected = gs_join_path(default_root, "accounts/custom%40example.com.json");
    CHECK(!path_exists(expected), "custom account leaked into default root");
    free(expected);
    expected = gs_join_path(default_root, "accounts/default%40example.com.json");
    CHECK(path_exists(expected), "default account data was modified");
    free(expected);

    accounts_reload();
    Token loaded;
    token_init(&loaded);
    char *email = NULL;
    CHECK(auth_load_credentials(&loaded, &email) == 0,
          "auth_load_credentials from custom root failed: %s", gs_error());
    CHECK(gs_streq(email, "custom@example.com"), "wrong selected account: '%s'", email ? email : "");
    CHECK(gs_streq(loaded.access_token, tok.access_token), "custom token content mismatch");
    free(email);
    token_free(&loaded);

    Token tok2 = test_token("custom2@example.com");
    CHECK(auth_save_token(&tok2, "custom2@example.com") == 0,
          "auth_save_token under GSHELL_CONFIG failed: %s", gs_error());
    CHECK(file_exists("custom2@example.com"), "auth_save_token wrote no file");
    expected = gs_join_path(default_root, "accounts/custom2%40example.com.json");
    CHECK(!path_exists(expected), "auth_save_token leaked into default root");
    free(expected);
    token_free(&tok2);

    /* config.json is read/written under the custom root only. */
    AppConfig c;
    app_config_init(&c);
    free(c.project);
    c.project = gs_strdup("custom-proj");
    CHECK(app_config_save(&c) == 0, "app_config_save failed: %s", gs_error());
    expected = gs_join_path(custom, "config.json");
    CHECK(path_exists(expected), "config.json missing from custom root");
    free(expected);
    expected = gs_join_path(default_root, "config.json");
    CHECK(!path_exists(expected), "config.json leaked into default root");
    free(expected);
    app_config_free(&c);
    app_config_init(&c);
    CHECK(app_config_load(&c) == 0 && gs_streq(c.project, "custom-proj"),
          "app_config_load from custom root failed: %s", gs_error());
    app_config_free(&c);

    /* SSH keys resolve and are generated beneath the custom root only. */
    KeyManager km;
    CHECK(keymanager_init(&km) == 0, "keymanager_init failed: %s", gs_error());
    CHECK(gs_streq(km.dir, custom), "keymanager root wrong: '%s'", km.dir);
    char *priv = NULL, *pub = NULL;
    CHECK(keymanager_get_or_create(&km, &priv, &pub) == 0,
          "keymanager_get_or_create failed: %s", gs_error());
    expected = gs_join_path(custom, "id_rsa");
    CHECK(gs_streq(priv, expected), "private key path wrong: '%s'", priv ? priv : "");
    free(expected);
    expected = gs_join_path(custom, "id_rsa.pub");
    CHECK(path_exists(expected) && pub && *pub, "public key missing from custom root");
    free(expected);
    expected = gs_join_path(default_root, "id_rsa");
    CHECK(!path_exists(expected), "SSH key leaked into default root");
    free(expected);
    free(priv);
    free(pub);
    keymanager_free(&km);

    /* Directory creation uses 0700 under the resolved root. */
    struct stat st;
    CHECK(stat(custom, &st) == 0 && S_ISDIR(st.st_mode), "custom root was not created");
    CHECK((st.st_mode & 0777) == 0700, "custom root mode is %04o, expected 0700", st.st_mode & 0777);

    /* Subprocess inheritance: exec'd child sees the override, and an empty
     * override in the child falls back to the same default as the parent. */
    char *child_root = subprocess_config_root(exe, custom);
    CHECK(gs_streq(child_root, custom), "subprocess lost GSHELL_CONFIG: '%s'",
          child_root ? child_root : "(null)");
    free(child_root);
    child_root = subprocess_config_root(exe, "");
    expected = gs_join_path(xdg_dir, "gshell");
    CHECK(gs_streq(child_root, expected), "subprocess empty override wrong: '%s'",
          child_root ? child_root : "(null)");
    free(expected);
    free(child_root);

    /* Invalid paths must fail without falling back to the default root. */
    char *not_dir = gs_join_path(root_dir, "override_not_a_dir");
    FILE *f = fopen(not_dir, "wb");
    CHECK(f != NULL, "cannot create invalid-path fixture");
    if (f) { fputc('x', f); fclose(f); }
    accounts_init(&a);
    setenv("GSHELL_CONFIG", not_dir, 1);
    accounts_reload();
    CHECK(accounts_add(&a, &tok, "invalid@example.com") == -1,
          "regular file accepted as config root");
    expected = gs_join_path(default_root, "accounts/invalid%40example.com.json");
    CHECK(!path_exists(expected), "invalid root fell back to default");
    free(expected);

    char *nested = gs_join_path(not_dir, "child");
    setenv("GSHELL_CONFIG", nested, 1);
    accounts_reload();
    CHECK(accounts_add(&a, &tok, "invalid2@example.com") == -1,
          "path below a regular file accepted as config root");
    expected = gs_join_path(default_root, "accounts/invalid2%40example.com.json");
    CHECK(!path_exists(expected), "invalid root fell back to default");
    free(expected);
    accounts_free(&a);

    if (geteuid() != 0) {
        char *blocked = gs_join_path(root_dir, "override_blocked");
        CHECK(mkdir(blocked, 0700) == 0, "cannot create permission fixture");
        CHECK(chmod(blocked, 0000) == 0, "cannot restrict permission fixture");
        char *inside = gs_join_path(blocked, "inner");
        setenv("GSHELL_CONFIG", inside, 1);
        accounts_reload();
        accounts_init(&a);
        CHECK(accounts_add(&a, &tok, "blocked@example.com") == -1,
              "inaccessible config root was accepted");
        CHECK(error_has("Permission denied"), "permission error not reported: %s", gs_error());
        expected = gs_join_path(default_root, "accounts/blocked%40example.com.json");
        CHECK(!path_exists(expected), "inaccessible root fell back to default");
        free(expected);
        accounts_free(&a);
        chmod(blocked, 0700);
        free(inside);
        free(blocked);
    }
    free(nested);
    free(not_dir);

    /* Relative GSHELL_CONFIG paths are honored relative to the working dir. */
    char cwd[4096];
    CHECK(getcwd(cwd, sizeof(cwd)) != NULL, "cannot read cwd");
    CHECK(chdir(root_dir) == 0, "cannot chdir to test root: %s", strerror(errno));
    setenv("GSHELL_CONFIG", "rel-gshell", 1);
    accounts_reload();
    char *rel_root = auth_config_root();
    CHECK(gs_streq(rel_root, "rel-gshell"), "relative root wrong: '%s'", rel_root);
    free(rel_root);
    accounts_init(&a);
    CHECK(accounts_add(&a, &tok, "relative@example.com") == 0,
          "account add under relative root failed: %s", gs_error());
    accounts_free(&a);
    expected = gs_join_path(root_dir, "rel-gshell/accounts/relative%40example.com.json");
    CHECK(path_exists(expected), "relative root did not create files in cwd");
    free(expected);
    expected = gs_join_path(default_root, "accounts/relative%40example.com.json");
    CHECK(!path_exists(expected), "relative root leaked into default root");
    free(expected);
    CHECK(chdir(cwd) == 0, "cannot restore cwd");

    token_free(&tok);
    free(custom);
    free(xdg_dir);
    free(default_root);
    RESTORE_CONFIG_ENV();
#undef RESTORE_CONFIG_ENV
}

/* ---------- persistent SSH session recovery ---------- */

static int persist_err_fd = -1;

static void begin_persist_stderr(char *path, size_t cap)
{
    char *tmp = gs_join_path(root_dir, "persist-err-XXXXXX");
    if (strlen(tmp) >= cap) exit(2);
    strcpy(path, tmp);
    free(tmp);
    int fd = mkstemp(path);
    if (fd < 0) { fprintf(stderr, "cannot create stderr capture: %s\n", strerror(errno)); exit(2); }
    close(fd);
    fflush(stderr);
    persist_err_fd = dup(STDERR_FILENO);
    if (!freopen(path, "w", stderr)) exit(2);
}

static char *end_persist_stderr(const char *path)
{
    fflush(stderr);
    if (persist_err_fd >= 0) {
        dup2(persist_err_fd, STDERR_FILENO);
        close(persist_err_fd);
        persist_err_fd = -1;
    }
    return read_capture(path);
}

typedef struct {
    int connect_calls, run_calls;
    int active; /* detects overlapping connect attempts */
    int connect_script[40], connect_n, connect_i;
    const char *connect_errors[40];
    int run_script[40], run_n, run_i;
    const char *run_errors[40];
} LoopMock;

static int loop_connect(void *vctx, SSHClient *out)
{
    LoopMock *m = vctx;
    CHECK(m->active == 0, "overlapping connection attempts");
    m->active = 1;
    m->connect_calls++;
    memset(out, 0, sizeof(*out));
    out->sock = (libssh2_socket_t)-1;
    int i = m->connect_i++;
    int rc = i < m->connect_n ? m->connect_script[i] : 0;
    if (rc != 0) gs_error_set("%s", (i < 40 && m->connect_errors[i]) ? m->connect_errors[i] : "transient failure");
    m->active = 0;
    return rc;
}

static int loop_run(void *vctx, SSHClient *c)
{
    LoopMock *m = vctx;
    (void)c;
    CHECK(m->active == 0, "session callback ran during connect");
    m->run_calls++;
    int i = m->run_i++;
    int rc = i < m->run_n ? m->run_script[i] : 0;
    if (rc == GS_PERSISTENT_RECONNECT)
        gs_error_set("%s", (i < 40 && m->run_errors[i]) ? m->run_errors[i] : "SSH connection lost");
    return rc;
}

static void test_persistent_error_classification(void)
{
    CHECK(persistent_error_permanent("authentication expired; run gshell accounts add") == 1,
          "expired auth should be permanent");
    CHECK(persistent_error_permanent("persistent connection stopped: HTTP 401 after 1 attempt(s)") == 1,
          "401 should be permanent");
    CHECK(persistent_error_permanent("cloud shell quota exceeded: weekly free hours are used up") == 1,
          "quota should be permanent");
    CHECK(persistent_error_permanent("TLS certificate verification failed") == 1,
          "TLS verification failure should be permanent");
    CHECK(persistent_error_permanent("DNS resolution failed after 3 attempt(s)") == 0,
          "DNS outage should be recoverable");
    CHECK(persistent_error_permanent("cloud shell is unavailable (state: STATE_UNSPECIFIED)") == 0,
          "environment termination should be recoverable");
    CHECK(persistent_error_permanent("SSH connection reset by remote host") == 0,
          "SSH reset should be recoverable");
    CHECK(persistent_disconnect_error("SSH connection disconnected (reset by peer)") == 1,
          "SSH disconnect not classified");
    CHECK(persistent_disconnect_error("Process exited with status 1") == 0,
          "command exit status misclassified as disconnect");
    CHECK(persistent_disconnect_error("interrupted by signal 2") == 0,
          "local signal misclassified as disconnect");
}

static void test_persistent_recovery_loop(void)
{
    setenv("GSHELL_RECONNECT_BASE_MS", "600", 1);
    setenv("GSHELL_RECONNECT_MAX_MS", "1200", 1);
    LoopMock m;
    memset(&m, 0, sizeof(m));
    m.connect_script[0] = -1; m.connect_errors[0] = "DNS resolution failed";
    m.connect_script[1] = -1; m.connect_errors[1] = "connection failed";
    m.connect_script[2] = -1; m.connect_errors[2] = "SSH connection failed after 3 attempt(s): timeout";
    m.connect_script[3] = -1; m.connect_errors[3] = "cloud shell is unavailable (state: STATE_UNSPECIFIED)";
    m.connect_n = 4;
    m.run_script[0] = GS_PERSISTENT_RECONNECT; m.run_errors[0] = "SSH connection reset by remote host";
    m.run_script[1] = 0; m.run_n = 2;

    char err[4096];
    begin_persist_stderr(err, sizeof(err));
    PersistentCallbacks cb;
    memset(&cb, 0, sizeof(cb));
    cb.connect = loop_connect;
    cb.run = loop_run;
    cb.ctx = &m;
    cb.status_out = stderr;
    int rc = persistent_session_run(&cb);
    char *log = end_persist_stderr(err);

    CHECK(rc == 0, "recovery loop failed: rc=%d, gs_error=%s", rc, gs_error());
    CHECK(m.connect_calls == 6 && m.run_calls == 2,
          "unexpected cycles: connect=%d run=%d", m.connect_calls, m.run_calls);
    CHECK(strstr(log, "reconnecting in 1s (attempt 1)") != NULL, "first retry status missing");
    CHECK(strstr(log, "reconnecting in 2s (attempt 3)") != NULL, "backoff cap missing");
    CHECK(strstr(log, "attempt 6") == NULL, "backoff did not reset after reconnect");
    CHECK(strstr(log, "Persistent connection interrupted") != NULL, "disconnect reason missing");
    free(log);
}

static void test_persistent_permanent_errors(void)
{
    setenv("GSHELL_RECONNECT_BASE_MS", "20", 1);
    setenv("GSHELL_RECONNECT_MAX_MS", "40", 1);
    static const char *const errs[] = {
        "authentication expired; run gshell accounts add",
        "cloud shell quota exceeded: weekly free hours are used up",
        "HTTP 401 after 1 attempt(s): Request had invalid authentication credentials",
        "TLS certificate verification failed after 1 attempt(s)"
    };
    for (size_t i = 0; i < sizeof(errs) / sizeof(errs[0]); i++) {
        LoopMock m;
        memset(&m, 0, sizeof(m));
        m.connect_script[0] = -1; m.connect_errors[0] = errs[i]; m.connect_n = 1;
        char err[4096];
        begin_persist_stderr(err, sizeof(err));
        PersistentCallbacks cb;
        memset(&cb, 0, sizeof(cb));
        cb.connect = loop_connect; cb.run = loop_run; cb.ctx = &m; cb.status_out = stderr;
        int rc = persistent_session_run(&cb);
        char *log = end_persist_stderr(err);
        CHECK(rc == -1 && m.connect_calls == 1 && m.run_calls == 0,
              "permanent error %zu was retried: rc=%d connect=%d", i, rc, m.connect_calls);
        CHECK(strstr(gs_error(), "persistent connection stopped") != NULL,
              "permanent error %zu not reported: %s", i, gs_error());
        CHECK(strstr(log, "reconnecting") == NULL,
              "permanent error %zu produced retry status", i);
        free(log);
    }
}

/* Regression: Ctrl+C must interrupt `gshell -p` immediately, including while
 * connect_cloud_shell() is blocked in HTTP/auth/startup code.  The CLI's
 * progress_signal handler (ui.c) must remain in place so SIGINT re-raises with
 * SIG_DFL and gives the shell exit status 130, just like plain `gshell`. */
typedef struct {
    int ready_fd;
    int block_in_connect;
} CtrlCTestCtx;

static int ctrlc_connect(void *vctx, SSHClient *out)
{
    CtrlCTestCtx *x = vctx;
    memset(out, 0, sizeof(*out));
    out->sock = (libssh2_socket_t)-1;
    struct sigaction cur;
    sigaction(SIGINT, NULL, &cur);
    ssize_t ignored = write(x->ready_fd, &cur.sa_handler, sizeof(cur.sa_handler));
    (void)ignored;
    if (x->block_in_connect) usleep(10000000); /* simulates slow Cloud Shell prep */
    gs_error_set("DNS resolution failed after 3 attempt(s)");
    return -1;
}

static void check_ctrl_c_termination(int block_in_connect, const char *label)
{
    setup_cli();
    setenv("GSHELL_RECONNECT_BASE_MS", "2000", 1);
    setenv("GSHELL_RECONNECT_MAX_MS", "4000", 1);

    struct sigaction before;
    CHECK(sigaction(SIGINT, NULL, &before) == 0, "cannot inspect SIGINT handler");

    int ready[2];
    if (pipe(ready) != 0) { CHECK(0, "%s: pipe failed", label); return; }
    pid_t pid = fork();
    if (pid < 0) {
        CHECK(0, "%s: fork failed", label);
        close(ready[0]); close(ready[1]);
        return;
    }
    if (pid == 0) {
        close(ready[0]);
        CtrlCTestCtx ctx = { ready[1], block_in_connect };
        PersistentCallbacks cb;
        memset(&cb, 0, sizeof(cb));
        cb.connect = ctrlc_connect;
        cb.run = loop_run;
        cb.ctx = &ctx;
        cb.status_out = stderr;
        (void)persistent_session_run(&cb);
        _exit(0);
    }
    close(ready[1]);
    void *child_handler = NULL;
    ssize_t got = read(ready[0], &child_handler, sizeof(child_handler));
    close(ready[0]);
    CHECK(got == (ssize_t)sizeof(child_handler), "%s: child did not enter connect", label);
    CHECK(child_handler == before.sa_handler,
          "%s: persistent mode replaced the CLI's SIGINT handler", label);

    usleep(50000);
    CHECK(kill(pid, SIGINT) == 0, "%s: cannot send SIGINT", label);

    int status = 0, reaped = 0, waited = 0;
    while (waited < 1000) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) { reaped = 1; break; }
        if (r < 0) break;
        usleep(10000);
        waited += 10;
    }
    if (!reaped) {
        CHECK(0, "%s: SIGINT did not terminate within 1s", label);
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    } else {
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGINT,
              "%s: expected termination by SIGINT (exit 130), got status 0x%x", label, status);
    }
}

static void test_persistent_ctrl_c(void)
{
    check_ctrl_c_termination(1, "Ctrl+C during slow connect/authentication");
    check_ctrl_c_termination(0, "Ctrl+C during retry backoff");
}

static void test_persistent_long_running(void)
{
    setenv("GSHELL_RECONNECT_BASE_MS", "10", 1);
    setenv("GSHELL_RECONNECT_MAX_MS", "20", 1);
    LoopMock m;
    memset(&m, 0, sizeof(m));
    for (int i = 0; i < 30; i++) {
        m.run_script[i] = GS_PERSISTENT_RECONNECT;
        m.run_errors[i] = "SSH connection disconnected (network loss)";
    }
    m.run_n = 31; /* final clean exit */
    char err[4096];
    begin_persist_stderr(err, sizeof(err));
    PersistentCallbacks cb;
    memset(&cb, 0, sizeof(cb));
    cb.connect = loop_connect; cb.run = loop_run; cb.ctx = &m; cb.status_out = stderr;
    int rc = persistent_session_run(&cb);
    char *log = end_persist_stderr(err);
    CHECK(rc == 0, "long-running session failed: rc=%d %s", rc, gs_error());
    CHECK(m.connect_calls == 31 && m.run_calls == 31,
          "long-running cycles wrong: connect=%d run=%d", m.connect_calls, m.run_calls);
    CHECK(strstr(log, "attempt 3") == NULL, "backoff grew across long-running cycles");
    free(log);
}

static void test_persistent_interactive_tmux(void)
{
    init_config("persist_interactive");
    setup_cli();
    setenv("GSHELL_RECONNECT_BASE_MS", "20", 1);
    setenv("GSHELL_RECONNECT_MAX_MS", "40", 1);
    persistent_mock_reset();
    pm.enabled = 1;
    pm.tmux_available = 1;
    pm.tmux_session_alive = 0;
    pm.interactive_rc[0] = -1; /* internet disconnect */
    pm.interactive_rc[1] = -1; /* server disconnect */
    pm.interactive_rc[2] = 0;  /* user exit */
    pm.interactive_n = 3;

    /* Keep-alive is configured independently and must survive every cycle. */
    cli_ctx.keep_alive_cli = 1;
    cli_ctx.keep_alive_cli_interval = 600;
    KeepAliveSettings ka;
    CHECK(session_keep_alive_settings(&ka) == 0 && ka.enabled == 1,
          "keep-alive settings rejected: %s", gs_error());

    char err[4096];
    begin_persist_stderr(err, sizeof(err));
    int rc = run_persistent_session("my-proj", &ka);
    char *log = end_persist_stderr(err);

    CHECK(rc == 0, "persistent interactive session failed: rc=%d %s", rc, gs_error());
    CHECK(pm.interactive_command_calls == 3 && mock_connect_calls == 3,
          "unexpected cycle counts: commands=%d connects=%d",
          pm.interactive_command_calls, mock_connect_calls);
    CHECK(strstr(pm.interactive_cmds[0], "tmux new-session") != NULL,
          "first session did not create tmux: '%s'", pm.interactive_cmds[0]);
    CHECK(strstr(pm.interactive_cmds[1], "tmux attach-session") != NULL,
          "first reconnect did not restore tmux: '%s'", pm.interactive_cmds[1]);
    CHECK(strstr(pm.interactive_cmds[2], "tmux attach-session") != NULL,
          "second reconnect did not restore tmux: '%s'", pm.interactive_cmds[2]);
    CHECK(strstr(log, "Persistent session restored") != NULL,
          "restoration was not reported: '%s'", log);
    CHECK(pm.ka_enabled_seen == 1 && pm.ka_interval_seen == 600,
          "keep-alive was not passed to the persistent session");
    keep_alive_settings_free(&ka);
    free(log);

    /* Without tmux, recovery must clearly state that a new shell was created. */
    persistent_mock_reset();
    pm.enabled = 1;
    pm.tmux_available = 0;
    pm.interactive_rc[0] = -1;
    pm.interactive_rc[1] = 0;
    pm.interactive_n = 2;
    begin_persist_stderr(err, sizeof(err));
    rc = run_persistent_session(NULL, NULL);
    log = end_persist_stderr(err);
    CHECK(rc == 0, "non-tmux persistent session failed: rc=%d %s", rc, gs_error());
    CHECK(pm.interactive_ex_calls == 2 && pm.interactive_command_calls == 0,
          "non-tmux path used interactive_command");
    CHECK(strstr(log, "created a new shell") != NULL,
          "new shell not reported when tmux is unavailable: '%s'", log);
    free(log);
    setup_cli();
}

static void test_persistent_environment_terminated(void)
{
    init_config("persist_env_terminated");
    setup_cli();
    setenv("GSHELL_RECONNECT_BASE_MS", "20", 1);
    setenv("GSHELL_RECONNECT_MAX_MS", "40", 1);
    persistent_mock_reset();
    pm.enabled = 1;
    pm.tmux_available = 1;
    pm.tmux_session_alive = 0;
    pm.connect_rc[1] = -3; /* cloud shell environment terminated */
    pm.connect_n = 3;
    pm.kill_tmux_on_connect = 2; /* reconnect after restart wipes the tmux server */
    pm.interactive_rc[0] = -1;
    pm.interactive_rc[1] = 0;
    pm.interactive_n = 2;

    char err[4096];
    begin_persist_stderr(err, sizeof(err));
    int rc = run_persistent_session("", NULL);
    char *log = end_persist_stderr(err);

    CHECK(rc == 0, "environment recovery failed: rc=%d %s", rc, gs_error());
    CHECK(mock_connect_calls == 3, "unexpected connect count: %d", mock_connect_calls);
    CHECK(strstr(pm.interactive_cmds[0], "tmux new-session") != NULL &&
          strstr(pm.interactive_cmds[1], "tmux new-session") != NULL,
          "replacement environment did not create a new tmux session");
    CHECK(strstr(log, "created a new shell") != NULL,
          "new shell not reported after environment termination: '%s'", log);
    CHECK(strstr(log, "Persistent session restored") == NULL,
          "claimed restoration of a terminated remote session");
    free(log);
    setup_cli();
}

static void test_persistent_run_no_duplicates(void)
{
    init_config("persist_run");
    setup_cli();
    setenv("GSHELL_RECONNECT_BASE_MS", "20", 1);
    setenv("GSHELL_RECONNECT_MAX_MS", "40", 1);
    persistent_mock_reset();
    pm.enabled = 1;
    pm.tmux_available = 1;
    pm.tmux_session_alive = 1;
    pm.disconnect_on_tail = 1;
    pm.log_content = "line1\n";
    pm.log_content2 = "line1\nline2\n";
    pm.status_ready_after_reconnect = 7;

    char out[4096], err[4096];
    begin_stdout_capture(out, sizeof(out));
    begin_persist_stderr(err, sizeof(err));
    int rc = run_persistent_command("echo hello", NULL);
    char *log = end_persist_stderr(err);
    char *stdout_text = end_stdout_capture(out);

    CHECK(rc == 7, "did not return remote command status: rc=%d %s", rc, gs_error());
    CHECK(pm.run_bootstrap_calls == 1 && pm.run_user_calls == 0,
          "remote command launched more than once: bootstrap=%d user=%d",
          pm.run_bootstrap_calls, pm.run_user_calls);
    CHECK(strstr(stdout_text, "line1\nline2\n") != NULL && count_substr(stdout_text, "line1") == 1,
          "streamed output duplicated or missing: '%s'", stdout_text);
    CHECK(strstr(log, "resuming output without re-running") != NULL,
          "reconnect status missing: '%s'", log);
    free(stdout_text);
    free(log);

    /* Terminated remote command session: no re-run, clear error. */
    persistent_mock_reset();
    pm.enabled = 1;
    pm.tmux_available = 1;
    pm.tmux_session_alive = 1;
    pm.disconnect_on_tail = 1;
    pm.kill_tmux_on_connect = 2;
    begin_stdout_capture(out, sizeof(out));
    begin_persist_stderr(err, sizeof(err));
    rc = run_persistent_command("echo hello", NULL);
    log = end_persist_stderr(err);
    free(end_stdout_capture(out));
    CHECK(rc == -1 && strstr(gs_error(), "not re-run") != NULL,
          "terminated command did not report no re-run: %s", gs_error());
    CHECK(pm.run_bootstrap_calls == 1, "command was re-run after environment loss");
    free(log);

    /* Without tmux, a mid-command disconnect must never re-execute the command. */
    persistent_mock_reset();
    pm.enabled = 1;
    pm.tmux_available = 0;
    mock_run_rc = -1;
    begin_persist_stderr(err, sizeof(err));
    rc = run_persistent_command("echo hello", NULL);
    log = end_persist_stderr(err);
    CHECK(rc == -1 && pm.run_user_calls == 1, "non-tmux command was re-run");
    CHECK(strstr(log, "not re-running it to avoid duplicate execution") != NULL,
          "no-re-run status missing: '%s'", log);
    free(log);
    mock_run_rc = 0;
    setup_cli();
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--print-config-root") == 0) {
        char *root = auth_config_root();
        puts(root);
        free(root);
        return 0;
    }
    test_add_list_select();
    test_remove_existing();
    test_remove_active_and_default();
    test_remove_last_and_nonexistent();
    test_duplicate_entries();
    test_revoke_failure_paths();
    test_revoke_success_variants();
    test_token_edge_cases();
    test_auth_get_token_refresh();
    test_symlink_safety();
    test_blank_account_email();
    test_cloud_401_preserved();
    test_global_store_removal();
    test_commit_failures();
    test_parent_symlink_refusal();
    test_null_pointers_and_repeat();
    test_confirm_replace_prompt();
    test_accounts_replace_store();
    test_accounts_replace_failures();
    test_cmd_replace_auth_failure();
    test_cmd_replace_persistence_failure();
    test_cmd_replace_success();
    test_cmd_replace_declined();
    test_progress_helpers();
    test_rfc3339_formatting();
    test_base64_variants();
    test_session_timing_opt_in();
    test_elapsed_print_once();
    test_keep_alive_config_ownership();
    test_account_to_connection_mapping();
    test_token_email_survives_refresh();
    test_environment_account_check();
    test_status_comprehensive();
    test_status_environment_ownership();
    test_status_remote_identity_verdicts();
    test_status_account_selection();
    test_identity_command_removed();
    test_run_remote_output();
    test_step_finish_silent();
    test_duration_formatting();
    test_gshell_config_override(argv[0]);
    test_persistent_error_classification();
    test_persistent_recovery_loop();
    test_persistent_permanent_errors();
    test_persistent_ctrl_c();
    test_persistent_long_running();
    test_persistent_interactive_tmux();
    test_persistent_environment_terminated();
    test_persistent_run_no_duplicates();

    printf("gshell unit tests: %d checks, %d failed\n", checks_run, checks_failed);
    return checks_failed == 0 ? 0 : 1;
}

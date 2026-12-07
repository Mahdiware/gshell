/* Focused tests for the GShell authentication/account lifecycle.
 *
 * The HTTP transport is replaced at link time (see Makefile's --wrap), so
 * revocation and refresh scenarios are deterministic and need no network.
 * All token strings below are inert test sentinels, never real credentials.
 */
#include "../src/auth/accounts.h"
#include "../src/auth/storage.h"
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
    (void)url; (void)headers; (void)timeout;
    mock.calls++;
    snprintf(mock.method, sizeof(mock.method), "%s", method ? method : "");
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

static void mock_http(int rc, int status, const char *body)
{
    mock.rc = rc;
    mock.status = status;
    mock.body = body;
    mock.calls = 0;
    mock.had_token = 0;
    mock.method[0] = '\0';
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

int main(void)
{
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
    test_global_store_removal();
    test_commit_failures();
    test_parent_symlink_refusal();
    test_null_pointers_and_repeat();

    printf("auth/account tests: %d checks, %d failed\n", checks_run, checks_failed);
    return checks_failed == 0 ? 0 : 1;
}

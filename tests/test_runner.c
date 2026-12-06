/* Unit and CLI-behaviour tests for the native gshell implementation. */
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "gshell.h"
#include "../src/utils/util.h"
#include "../src/utils/json.h"
#include "../src/utils/crypto.h"
#include "../src/utils/http.h"
#include "../src/utils/retry.h"
#include "../src/terminal/ui.h"
#include "../src/auth/storage.h"
#include "../src/auth/accounts.h"
#include "../src/auth/oauth.h"
#include "../src/cli/account_select.h"
#include "../src/terminal/selector.h"
#include "../src/cloud/cloud.h"
#include "../src/cloud/keys.h"
#include "../src/cli/config_store.h"
#include "../src/cli/cli.h"
#include "../src/session/keep_alive.h"
#include "../src/session/port_forward.h"
#include "../src/transfer/sftp_client.h"

static int failures = 0;
static int checks = 0;

#define CHECK(cond, ...) do { \
    checks++; \
    if (!(cond)) { \
        failures++; \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
    } \
} while (0)

static void test_project_validation(void)
{
    const char *good[] = { "my-project", "abc123", "a1234b", "abcdefghijklmnopqrstuvwxyz0123",
                           "a-bcde", "project1" };
    const char *bad[] = { "", "abc", "abcde", "ABCDEF", "1abcdef", "a_bcde", "a-bcde-",
                          "abcdefghijklmnopqrstuvwxyz01234", "a.bcde", NULL };
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++)
        CHECK(config_validate_project(good[i]) == 0, "valid project rejected: %s", good[i]);
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        CHECK(config_validate_project(bad[i]) != 0, "invalid project accepted: %s", bad[i] ? bad[i] : "(null)");
    CHECK(strstr(gs_error(), "invalid project ID") != NULL, "unexpected validation error: %s", gs_error());
}

static void test_json(void)
{
    const char *text = "{\"name\":\"users/a@example.com/environments/default\",\"sshPort\":6000,"
                       "\"done\":true,\"publicKeys\":[\"ssh-rsa AAA\",\"ssh-rsa BBB\"],"
                       "\"error\":{\"code\":7,\"message\":\"boom\",\"details\":[{\"@type\":\"t\",\"code\":\"QUOTA_EXCEEDED\"}]},"
                       "\"esc\":\"a\\nb\\u00e9\"}";
    Json *j = json_parse_string(text);
    CHECK(j != NULL, "json parse failed: %s", gs_error());
    if (!j) return;
    CHECK(strcmp(json_get_str(j, "name", ""), "users/a@example.com/environments/default") == 0, "name");
    CHECK(json_get_int(j, "sshPort", 0) == 6000, "sshPort");
    CHECK(json_get_bool(j, "done", 0) == 1, "done");
    CHECK(json_size(json_get(j, "publicKeys")) == 2, "array size");
    Json *first = json_at(json_get(j, "publicKeys"), 0);
    CHECK(first && strcmp(first->str, "ssh-rsa AAA") == 0, "array element");
    Json *err = json_get(j, "error");
    CHECK(json_get_int(err, "code", 0) == 7, "nested code");
    CHECK(strcmp(json_get_str(json_at(json_get(err, "details"), 0), "code", ""), "QUOTA_EXCEEDED") == 0, "detail code");
    CHECK(strcmp(json_get_str(j, "esc", ""), "a\nb\303\251") == 0, "string escapes");
    CHECK(json_get(j, "missing") == NULL, "missing key");
    CHECK(json_get_str(j, "missing", "default") && strcmp(json_get_str(j, "missing", "default"), "default") == 0, "default");
    json_free(j);

    CHECK(json_parse_string("{invalid") == NULL, "invalid JSON accepted");
    CHECK(json_parse_string("{\"a\":1} trailing") == NULL, "trailing data accepted");

    char *q = json_quote("a\"b\\c\nd\te");
    CHECK(strcmp(q, "\"a\\\"b\\\\c\\nd\\te\"") == 0, "json_quote: %s", q);
    free(q);
}

static void test_crypto(void)
{
    unsigned char data[] = { 0, 1, 2, 3, 254, 255 };
    char *enc = gs_b64url_encode(data, sizeof(data));
    CHECK(strcmp(enc, "AAECA_7_") == 0, "b64url: %s", enc);
    unsigned char *dec = NULL;
    size_t n = 0;
    CHECK(gs_b64url_decode(enc, &dec, &n) == 0, "b64url decode");
    CHECK(n == sizeof(data) && memcmp(dec, data, n) == 0, "b64url roundtrip");
    free(dec); free(enc);

    char *std = gs_b64_encode((const unsigned char *)"foobar", 6);
    CHECK(strcmp(std, "Zm9vYmFy") == 0, "b64 standard: %s", std);
    free(std);

    char path[] = "/tmp/gshell-c-md5-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0, "mkstemp");
    const char *content = "abc";
    ssize_t written = write(fd, content, 3);
    CHECK(written == 3, "write md5 fixture");
    close(fd);
    char *md5 = gs_md5_file(path);
    CHECK(md5 && strcmp(md5, "900150983cd24fb0d6963f7d28e17f72") == 0, "md5: %s", md5 ? md5 : "(null)");
    free(md5);
    unlink(path);

    void *ctx = gs_md5_new();
    gs_md5_update(ctx, "abc", 3);
    char *streamed = gs_md5_finish(ctx);
    CHECK(strcmp(streamed, "900150983cd24fb0d6963f7d28e17f72") == 0, "stream md5");
    free(streamed);

    /* Long inputs used to overflow the signed accumulator in base64 decode. */
    unsigned char big[256];
    for (size_t i = 0; i < sizeof(big); i++) big[i] = (unsigned char)(i * 7);
    char *big_enc = gs_b64url_encode(big, sizeof(big));
    unsigned char *big_dec = NULL;
    size_t big_len = 0;
    CHECK(gs_b64url_decode(big_enc, &big_dec, &big_len) == 0, "long b64url decode");
    CHECK(big_len == sizeof(big) && memcmp(big_dec, big, big_len) == 0, "long b64url roundtrip");
    free(big_dec); free(big_enc);
}

static void test_shell_quoting(void)
{
    char *q = gs_shell_quote("simple");
    CHECK(q && strcmp(q, "'simple'") == 0, "shell quote simple: %s", q ? q : "(null)");
    free(q);
    q = gs_shell_quote("a'b");
    CHECK(q && strcmp(q, "'a'\\''b'") == 0,
          "shell quote embedded quote: %s", q ? q : "(null)");
    free(q);
    q = gs_shell_quote("");
    CHECK(q && strcmp(q, "''") == 0, "shell quote empty: %s", q ? q : "(null)");
    free(q);
}

static void test_paths(void)
{
    char *d = gs_dirname("/a/b/c.txt");
    CHECK(strcmp(d, "/a/b") == 0, "dirname: %s", d);
    free(d);
    d = gs_dirname("file.txt");
    CHECK(strcmp(d, ".") == 0, "dirname relative");
    free(d);
    char *b = gs_basename("/a/b/c.txt");
    CHECK(strcmp(b, "c.txt") == 0, "basename: %s", b);
    free(b);
    b = gs_basename("/a/b/");
    CHECK(strcmp(b, "b") == 0, "basename trailing slash");
    free(b);
    char *rel = gs_path_relative("/a/b", "/a/b/c/d.txt");
    CHECK(strcmp(rel, "c/d.txt") == 0, "relative: %s", rel);
    free(rel);
    rel = gs_path_relative("/a/b/c", "/a/b");
    CHECK(strcmp(rel, "..") == 0, "relative parent: %s", rel);
    free(rel);

    char *rp = sftp_resolve_remote_path("remote:~");
    CHECK(strcmp(rp, ".") == 0, "resolve ~");
    free(rp);
    rp = sftp_resolve_remote_path("remote:~/");
    CHECK(strcmp(rp, ".") == 0, "resolve ~/");
    free(rp);
    rp = sftp_resolve_remote_path("remote:~/project");
    CHECK(strcmp(rp, "project") == 0, "resolve ~/project");
    free(rp);
    rp = sftp_resolve_remote_path("remote:/tmp/x");
    CHECK(strcmp(rp, "/tmp/x") == 0, "resolve absolute");
    free(rp);
    char *disp = sftp_remote_display(".");
    CHECK(strcmp(disp, "remote:~") == 0, "display .");
    free(disp);
    disp = sftp_remote_display("project/a.txt");
    CHECK(strcmp(disp, "remote:~/project/a.txt") == 0, "display relative");
    free(disp);
    disp = sftp_remote_display("/tmp/x");
    CHECK(strcmp(disp, "remote:/tmp/x") == 0, "display absolute");
    free(disp);

    char *enc = gs_url_encode("openid a@b.com/x?y=z");
    CHECK(strcmp(enc, "openid+a%40b.com%2Fx%3Fy%3Dz") == 0, "url encode: %s", enc);
    free(enc);
    enc = gs_url_query_encode("a b");
    CHECK(strcmp(enc, "a%20b") == 0, "query encode: %s", enc);
    free(enc);

    int has = 0;
    time_t t = gs_parse_rfc3339("2026-12-03T10:00:00.123456789Z", &has);
    CHECK(has == 1 && t == 1796292000, "rfc3339: %lld", (long long)t);
    char *fmt = gs_format_rfc3339(t, 123456789);
    CHECK(strcmp(fmt, "2026-12-03T10:00:00.123456789Z") == 0, "rfc3339 format: %s", fmt);
    free(fmt);

    /* Token expiry uses RFC3339Nano in the local zone. */
    setenv("TZ", "UTC", 1);
    tzset();
    fmt = gs_format_token_time(t, 123456789);
    CHECK(strcmp(fmt, "2026-12-03T10:00:00.123456789Z") == 0, "token time format: %s", fmt);
    free(fmt);
    fmt = gs_format_token_time(t, 120000000);
    CHECK(strcmp(fmt, "2026-12-03T10:00:00.12Z") == 0, "token time trims zeroes: %s", fmt);
    free(fmt);
    unsetenv("TZ");
    tzset();
}

static void test_config_and_credentials(void)
{
    char dir[] = "/tmp/gshell-c-config-XXXXXX";
    char *tmp = mkdtemp(dir);
    CHECK(tmp != NULL, "mkdtemp config");
    setenv("XDG_CONFIG_HOME", tmp, 1);
    unsetenv("GSHELL_PROJECT");

    char *path = auth_config_path();
    CHECK(strstr(path, "gshell/config.json") != NULL, "config path: %s", path);
    free(path);
    char *project = NULL;
    CHECK(config_load(&project) == 0 && *project == '\0', "load missing config");
    free(project);
    CHECK(config_save("my-project") == 0, "save config: %s", gs_error());
    CHECK(config_load(&project) == 0 && strcmp(project, "my-project") == 0, "load config");
    free(project);
    struct stat st;
    path = auth_config_path();
    CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600, "config permissions");
    free(path);

    Token tok;
    token_init(&tok);
    const char *body = "{\"access_token\":\"acc\",\"token_type\":\"Bearer\",\"refresh_token\":\"ref\","
                       "\"expires_in\":3600,\"id_token\":\"h.e30.emailIjpudWxsfQ.x\"}";
    CHECK(auth_token_from_json(&tok, body) == 0, "token parse");
    CHECK(strcmp(tok.access_token, "acc") == 0, "access token");
    CHECK(strcmp(tok.token_type, "Bearer") == 0, "token type");
    CHECK(tok.has_expiry && tok.expiry > time(NULL) + 3500, "expiry");
    CHECK(auth_token_valid(&tok), "valid token");
    CHECK(auth_save_token(&tok, "someone@example.com") == 0, "save token: %s", gs_error());
    Token loaded;
    token_init(&loaded);
    char *email = NULL;
    CHECK(auth_load_credentials(&loaded, &email) == 0, "load credentials: %s", gs_error());
    CHECK(strcmp(email, "someone@example.com") == 0, "stored email");
    CHECK(strcmp(loaded.refresh_token, "ref") == 0, "stored refresh token");
    CHECK(auth_token_valid(&loaded), "loaded token valid");
    free(email);
    token_free(&loaded);
    token_free(&tok);
    CHECK(auth_delete_token() == 0, "delete token");
    token_init(&tok);
    int rc = auth_load_token(&tok);
    CHECK(rc == GS_ERR_NO_CREDENTIALS, "missing credentials sentinel");
    token_free(&tok);

    /* oauth2 considers a token valid until Expiry-10s (inclusive). */
    token_init(&tok);
    tok.access_token = gs_strdup("boundary");
    tok.has_expiry = 1;
    tok.expiry = time(NULL) + 10;
    CHECK(auth_token_valid(&tok), "expiry boundary valid");
    tok.expiry -= 1;
    CHECK(!auth_token_valid(&tok), "expiry boundary expired");
    token_free(&tok);

    /* id_token email extraction (payload {"email":"x@y.com"}). */
    char *jwt = "hdr.eyJlbWFpbCI6InhAeS5jb20ifQ.sig";
    char *extracted = oauth_email_from_id_token(jwt);
    CHECK(extracted && strcmp(extracted, "x@y.com") == 0, "JWT email: %s", extracted ? extracted : "(null)");
    free(extracted);
    CHECK(oauth_email_from_id_token("not-a-jwt") == NULL, "invalid JWT");

    /* auth URL contents. */
    OAuthConfig conf;
    oauth_config_init(&conf);
    char *challenge = oauth_pkce_challenge("verifier");
    CHECK(strlen(challenge) == 43, "PKCE challenge length");
    char *query = oauth_auth_query(&conf, "gshell-cli", challenge);
    CHECK(strstr(query, "access_type=offline") == query, "query sorted: %s", query);
    CHECK(strstr(query, "client_id=32555940559.apps.googleusercontent.com") != NULL, "client id");
    CHECK(strstr(query, "code_challenge_method=S256") != NULL, "challenge method");
    CHECK(strstr(query, "prompt=consent") != NULL, "prompt");
    CHECK(strstr(query, "redirect_uri=https%3A%2F%2Fsdk.cloud.google.com%2Fauthcode.html") != NULL, "redirect");
    CHECK(strstr(query, "scope=openid+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fuserinfo.email+"
                  "https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fcloud-platform") != NULL, "scopes");
    CHECK(strstr(query, "state=gshell-cli") != NULL, "state");
    free(query); free(challenge);
    oauth_config_free(&conf);

    /* Custom client env vars. */
    setenv("GSHELL_CLIENT_ID", "custom-id", 1);
    setenv("GSHELL_CLIENT_SECRET", "custom-secret", 1);
    oauth_config_init(&conf);
    CHECK(strcmp(conf.client_id, "custom-id") == 0, "client id override");
    CHECK(strcmp(conf.client_secret, "custom-secret") == 0, "client secret override");
    oauth_config_free(&conf);
    unsetenv("GSHELL_CLIENT_ID");
    unsetenv("GSHELL_CLIENT_SECRET");

    /* A relative XDG_CONFIG_HOME is ignored in favour of $HOME/.config. */
    setenv("XDG_CONFIG_HOME", "relative-xdg", 1);
    setenv("HOME", tmp, 1);
    path = auth_config_path();
    CHECK(strstr(path, "relative-xdg") == NULL && strstr(path, "/.config/gshell/") != NULL,
          "relative XDG ignored: %s", path);
    free(path);
    setenv("XDG_CONFIG_HOME", tmp, 1);

    /* Cleanup temp config dir. */
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmp);
    int cleanup_rc = system(cmd);
    CHECK(cleanup_rc == 0, "cleanup config dir");
}

static void test_keys(void)
{
    char dir[] = "/tmp/gshell-c-keys-XXXXXX";
    char *tmp = mkdtemp(dir);
    CHECK(tmp != NULL, "mkdtemp keys");
    setenv("XDG_CONFIG_HOME", tmp, 1);

    KeyManager km;
    CHECK(keymanager_init(&km) == 0, "keymanager init");
    char *priv = NULL, *pub = NULL;
    CHECK(keymanager_get_or_create(&km, &priv, &pub) == 0, "keygen: %s", gs_error());
    CHECK(priv && strstr(priv, "/gshell/id_rsa") != NULL, "private key path");
    CHECK(pub && gs_startswith(pub, "ssh-rsa "), "public key format: %s", pub ? pub : "(null)");
    struct stat st;
    CHECK(stat(priv, &st) == 0 && (st.st_mode & 0777) == 0600, "private key permissions");
    char pubpath[512];
    snprintf(pubpath, sizeof(pubpath), "%s.pub", priv);
    mode_t mask = umask(0);
    umask(mask);
    CHECK(stat(pubpath, &st) == 0 && (st.st_mode & 0777) == (mode_t)(0644 & ~mask),
          "public key permissions: %o (umask %o)", st.st_mode & 0777, mask);

    /* A second call must reuse the existing key. */
    char *priv2 = NULL, *pub2 = NULL;
    CHECK(keymanager_get_or_create(&km, &priv2, &pub2) == 0, "reuse keys");
    CHECK(strcmp(priv2, priv) == 0 && strcmp(pub2, pub) == 0, "key reuse");
    free(priv2); free(pub2);

    /* Verify the public key can also be derived from an OpenSSH-format
     * private key. */
    if (system("command -v ssh-keygen >/dev/null 2>&1") == 0) {
        char cmd[1024];
        snprintf(cmd, sizeof(cmd), "rm -f '%s' '%s' && ssh-keygen -q -t rsa -b 2048 -N '' -C '' -f '%s'",
                 priv, pubpath, priv);
        CHECK(system(cmd) == 0, "ssh-keygen");
        snprintf(cmd, sizeof(cmd), "ssh-keygen -y -f '%s' 2>/dev/null > /tmp/gshell-c-derived-pub", priv);
        CHECK(system(cmd) == 0, "ssh-keygen -y");
        char *priv3 = NULL, *pub3 = NULL;
        CHECK(keymanager_get_or_create(&km, &priv3, &pub3) == 0, "openssh key derivation: %s", gs_error());
        FILE *f = fopen("/tmp/gshell-c-derived-pub", "r");
        char expected[4096] = "";
        if (f) { size_t n = fread(expected, 1, sizeof(expected) - 1, f); expected[n] = 0; fclose(f); }
        char *trimmed = gs_trim(expected);
        CHECK(pub3 && strcmp(pub3, trimmed) == 0, "derived pub matches ssh-keygen: %s", pub3 ? pub3 : "(null)");
        free(trimmed);
        free(priv3); free(pub3);
        unlink("/tmp/gshell-c-derived-pub");
    }

    free(priv); free(pub);
    keymanager_free(&km);
    snprintf(dir, sizeof(dir), "rm -rf '%s'", tmp);
    int key_cleanup_rc = system(dir);
    (void)key_cleanup_rc;
}

static void test_result_and_ui(void)
{
    Result r;
    result_init(&r);
    result_copied(&r, "a.txt", "remote:~/a.txt", 100);
    result_skip(&r, "b.txt", "remote:~/b.txt");
    CHECK(r.files == 1 && r.bytes == 100 && r.skipped == 1 && r.n == 2, "result counters");
    Result other;
    result_init(&other);
    result_copied(&other, "c.txt", "remote:~/c.txt", 50);
    result_merge(&r, &other);
    CHECK(r.files == 2 && r.bytes == 150 && r.skipped == 1 && r.n == 3, "result merge");
    result_free(&other);
    result_free(&r);

    char *s = ui_bytes(512);
    CHECK(strcmp(s, "512 B") == 0, "bytes B: %s", s);
    free(s);
    s = ui_bytes(12700);
    CHECK(strcmp(s, "12.4 KB") == 0, "bytes KB: %s", s);
    free(s);
    s = ui_short_duration(0.4);
    CHECK(strcmp(s, "<1s") == 0, "duration short");
    free(s);
    s = ui_short_duration(1.25);
    CHECK(strcmp(s, "1.2s") == 0, "duration seconds: %s", s);
    free(s);
    s = ui_short_duration(62.0);
    CHECK(strcmp(s, "1m02s") == 0, "duration minutes: %s", s);
    free(s);
    s = ui_human_duration(90);
    CHECK(strcmp(s, "1 minute") == 0, "human minutes: %s", s);
    free(s);
    s = ui_human_duration(0);
    CHECK(strcmp(s, "expired") == 0, "human expired");
    free(s);
}

/* Exercise the libcurl transport against a tiny loopback HTTP server. */
static void test_http_transport(void)
{
    int pipe_fd[2];
    if (pipe(pipe_fd) != 0) { CHECK(0, "pipe"); return; }
    pid_t pid = fork();
    if (pid == 0) {
        close(pipe_fd[0]);
        int s = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(s, 1) != 0) _exit(1);
        socklen_t len = sizeof(addr);
        getsockname(s, (struct sockaddr *)&addr, &len);
        uint16_t port = ntohs(addr.sin_port);
        ssize_t wrote = write(pipe_fd[1], &port, sizeof(port));
        close(pipe_fd[1]);
        if (wrote != (ssize_t)sizeof(port)) _exit(1);
        int c = accept(s, NULL, NULL);
        char req[4096];
        ssize_t req_n = read(c, req, sizeof(req) - 1);
        if (req_n < 0) _exit(1);
        req[req_n] = '\0';
        FILE *cap = fopen("/tmp/gshell-c-http-request", "wb");
        if (cap) { fwrite(req, 1, (size_t)req_n, cap); fclose(cap); }
        const char *body = "{\"state\":\"RUNNING\",\"sshPort\":6000}";
        char resp[1024];
        int n = snprintf(resp, sizeof(resp),
                         "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
                         "Connection: close\r\n\r\n%s", strlen(body), body);
        if (write(c, resp, (size_t)n) != n) _exit(1);
        close(c);
        close(s);
        _exit(0);
    }
    close(pipe_fd[1]);
    uint16_t port = 0;
    ssize_t got = read(pipe_fd[0], &port, sizeof(port));
    close(pipe_fd[0]);
    CHECK(got == (ssize_t)sizeof(port), "mock server port");
    if (got != (ssize_t)sizeof(port)) { waitpid(pid, NULL, 0); return; }
    char url[160];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/v1/users/me/environments/default", (unsigned)port);
    HttpResult res;
    int rc = gs_http_request(url, "GET", NULL, NULL, 5, &res);
    CHECK(rc == 0, "http request: %s", gs_error());
    if (rc == 0) {
        CHECK(res.status == 200, "http status %d", res.status);
        Json *j = json_parse_string(res.body);
        CHECK(j && json_get_int(j, "sshPort", 0) == 6000, "http body parse");
        json_free(j);
    }
    http_result_free(&res);
    int status = 0;
    waitpid(pid, &status, 0);

    /* Request construction must use the expected headers. */
    FILE *cap = fopen("/tmp/gshell-c-http-request", "rb");
    CHECK(cap != NULL, "http request captured");
    if (cap) {
        char req[8192] = "";
        size_t n = fread(req, 1, sizeof(req) - 1, cap);
        req[n] = '\0';
        fclose(cap);
        CHECK(strstr(req, "GET /v1/users/me/environments/default HTTP/1.1") == req ||
              strstr(req, "GET /v1/users/me/environments/default HTTP/1.1") != NULL,
              "http method/path: %.100s", req);
        CHECK(strstr(req, "User-Agent: Go-http-client/1.1") != NULL, "http user agent");
        CHECK(strstr(req, "Accept-Encoding: gzip") != NULL, "http accept encoding");
        /* Suppress libcurl's default wildcard Accept header. */
        int has_accept = 0;
        for (char *line = req; line && *line;) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            if (strncmp(line, "Accept:", 7) == 0) has_accept = 1;
            if (!nl) break;
            line = nl + 1;
        }
        CHECK(!has_accept, "no default Accept header: %.200s", req);
        unlink("/tmp/gshell-c-http-request");
    }
}

/* Run a command and capture stdout+stderr, optionally feeding stdin. */
static int capture_output_input(char *const argv[], const char *input, char **out)
{
    int fds[2];
    if (pipe(fds) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(fds[1], STDOUT_FILENO);
        dup2(fds[1], STDERR_FILENO);
        close(fds[0]); close(fds[1]);
        if (input) {
            int in[2];
            if (pipe(in) == 0) {
                if (write(in[1], input, strlen(input)) < 0) { /* ignore */ }
                close(in[1]);
                dup2(in[0], STDIN_FILENO);
                close(in[0]);
            }
        }
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    close(fds[1]);
    Str s;
    str_init(&s);
    char buf[4096];
    ssize_t n;
    while ((n = read(fds[0], buf, sizeof(buf))) > 0) str_appendn(&s, buf, (size_t)n);
    close(fds[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    *out = str_take(&s);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int capture_output(char *const argv[], char **out)
{
    return capture_output_input(argv, NULL, out);
}

static void test_accounts(void)
{
    char dir[] = "/tmp/gshell-c-accounts-XXXXXX";
    char *tmp = mkdtemp(dir);
    CHECK(tmp != NULL, "mkdtemp accounts");
    if (!tmp) return;
    setenv("XDG_CONFIG_HOME", tmp, 1);
    accounts_reload();

    Accounts *a = accounts_current();
    CHECK(a->n == 0 && a->load_err == GS_ERR_NO_CREDENTIALS, "empty registry");
    char *idx = accounts_index_path();
    CHECK(strstr(idx, "gshell/accounts/accounts.json") != NULL, "accounts index path: %s", idx);
    free(idx);

    Token dev, m1, m2;
    token_init(&dev); token_init(&m1); token_init(&m2);
    dev.access_token = gs_strdup("dev-token");
    m1.access_token = gs_strdup("m1-token");
    m2.access_token = gs_strdup("m2-token");
    CHECK(accounts_add(a, &dev, "developer@gmail.com") == 0, "add developer: %s", gs_error());
    CHECK(accounts_add(a, &m1, "mahdiware@gmail.com") == 0, "add gmail: %s", gs_error());
    CHECK(accounts_add(a, &m2, "mahdiware@googlemail.com") == 0, "add googlemail: %s", gs_error());
    CHECK(a->n == 3, "three accounts");
    CHECK(strcmp(a->items[0], "developer@gmail.com") == 0, "default is first");
    CHECK(strcmp(a->default_email, "developer@gmail.com") == 0, "default email");

    CHECK(accounts_find_exact(a, "DEVELOPER@GMAIL.COM") == 0, "case-insensitive exact match");
    CHECK(accounts_find_exact(a, "developer") == GS_ACCOUNTS_NPOS, "prefix is not exact");
    size_t matches[8];
    CHECK(accounts_match_prefix(a, "mahdiware", matches, 8) == 2, "ambiguous prefix count");
    CHECK(accounts_match_prefix(a, "developer@", matches, 8) == 1, "unique prefix count");
    CHECK(accounts_add(a, &dev, "developer@gmail.com") != 0, "duplicate rejected");
    CHECK(a->n == 3, "duplicate did not add an entry");

    char *tok_path = accounts_token_path("mahdiware@gmail.com");
    struct stat st;
    CHECK(stat(tok_path, &st) == 0 && (st.st_mode & 0777) == 0600, "token file mode: %s", tok_path);
    free(tok_path);

    /* Selection is per process; loading/saving uses only the active account. */
    CHECK(accounts_set_active(a, "mahdiware@gmail.com") == 0, "set active");
    Token update, loaded;
    token_init(&update); token_init(&loaded);
    update.access_token = gs_strdup("updated-m1");
    CHECK(auth_save_token(&update, "mahdiware@gmail.com") == 0, "save active token: %s", gs_error());
    char *email = NULL;
    CHECK(auth_load_credentials(&loaded, &email) == 0, "load active token: %s", gs_error());
    CHECK(email && strcmp(email, "mahdiware@gmail.com") == 0, "active email");
    CHECK(strcmp(loaded.access_token, "updated-m1") == 0, "active token");
    free(email);
    token_free(&loaded); token_free(&update);

    /* Default changes persist and always reorder to the front. */
    CHECK(accounts_set_default(a, "mahdiware@googlemail") == 0, "set default by prefix: %s", gs_error());
    CHECK(strcmp(a->items[0], "mahdiware@googlemail.com") == 0, "new default first");
    accounts_reload();
    a = accounts_current();
    CHECK(a->n == 3 && strcmp(a->default_email, "mahdiware@googlemail.com") == 0, "default persisted");

    /* Removing one account leaves the other token files alone. */
    char *kept = accounts_token_path("mahdiware@gmail.com");
    CHECK(accounts_remove(a, "developer@gmail") == 0, "remove by prefix: %s", gs_error());
    CHECK(a->n == 2, "two accounts after removal");
    CHECK(access(kept, F_OK) == 0, "other account's token preserved");
    free(kept);
    CHECK(strcmp(a->default_email, "mahdiware@googlemail.com") == 0, "default preserved on removal");
    accounts_reload();
    a = accounts_current();
    CHECK(a->n == 2, "removal persisted");

    /* Removing the default picks another account. */
    CHECK(accounts_remove(a, "mahdiware@googlemail.com") == 0, "remove default");
    CHECK(a->n == 1 && strcmp(a->default_email, "mahdiware@gmail.com") == 0, "new default after removal");

    /* CLI-level behaviour with the same config directory. */
    char *out = NULL;
    char *argv_list[] = { (char *)"./gshell", "accounts", "list", NULL };
    int rc = capture_output(argv_list, &out);
    CHECK(rc == 0 && strstr(out, "Google Cloud Shell Accounts") == out &&
          strstr(out, "mahdiware@gmail.com  Default") != NULL &&
          strstr(out, "Total: 1 account\n") != NULL, "accounts list CLI: %s", out);
    free(out);

    char *argv_dup[] = { (char *)"./gshell", "accounts", "add", "mahdiware@gmail.com", NULL };
    rc = capture_output(argv_dup, &out);
    CHECK(rc == 1 && strstr(out, "already registered") != NULL, "duplicate CLI: %s", out);
    free(out);

    char *argv_bad[] = { (char *)"./gshell", "nobody", NULL };
    rc = capture_output(argv_bad, &out);
    CHECK(rc == 1 && strstr(out, "No Google account found matching \"nobody\"") != NULL &&
          strstr(out, "gshell accounts list") != NULL, "unknown prefix CLI: %s", out);
    free(out);

    char *argv_flag[] = { (char *)"./gshell", "-a", "nobody", "status", NULL };
    rc = capture_output(argv_flag, &out);
    CHECK(rc == 1 && strstr(out, "No Google account found matching \"nobody\"") != NULL,
          "short account flag CLI: %s", out);
    free(out);

    char *argv_remove[] = { (char *)"./gshell", "accounts", "remove", "mahdiware", NULL };
    rc = capture_output_input(argv_remove, "y\n", &out);
    CHECK(rc == 0 && strstr(out, "Removed account mahdiware@gmail.com") != NULL,
          "remove CLI: %s", out);
    free(out);

    accounts_reload();
    a = accounts_current();
    CHECK(a->n == 0, "all accounts removed");

    token_free(&dev); token_free(&m1); token_free(&m2);
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmp);
    CHECK(system(cmd) == 0, "cleanup accounts dir");
    /* Leave subsequent CLI tests with an empty config directory. */
    char empty[] = "/tmp/gshell-c-empty-XXXXXX";
    char *empty_dir = mkdtemp(empty);
    CHECK(empty_dir != NULL, "mkdtemp empty config");
    if (empty_dir) setenv("XDG_CONFIG_HOME", empty_dir, 1);
    accounts_reload();
}

/* The shared resolver is used by every command: verify its lookup rules and
 * canonical identities without needing a TTY (the picker itself is covered
 * by tests/test_selector_pty.py). */
static void test_account_resolution(void)
{
    char dir[] = "/tmp/gshell-c-resolve-XXXXXX";
    char *tmp = mkdtemp(dir);
    CHECK(tmp != NULL, "mkdtemp resolver config");
    if (!tmp) return;
    setenv("XDG_CONFIG_HOME", tmp, 1);
    char *accounts_dir = gs_join_path(tmp, "gshell/accounts");
    CHECK(gs_ensure_dir(accounts_dir, 0700) == 0, "resolver accounts dir");
    char *index = gs_join_path(accounts_dir, "accounts.json");
    /* Include a case-variant with surrounding whitespace: it is the same
     * canonical identity and must never become a second selectable result. */
    const char *json = "{\"default\":\"developer@gmail.com\",\"accounts\":["
                       "\"developer@gmail.com\",\"mahdiware@gmail.com\","
                       "\"mahdiware@googlemail.com\",\" Developer@Gmail.com \"]}";
    CHECK(gs_write_file_private(index, json, 0600) == 0, "write resolver index");
    free(index); free(accounts_dir);
    accounts_reload();

    Accounts *a = accounts_current();
    CHECK(a->n == 3, "duplicate identity collapsed on load: n=%zu", a->n);
    CHECK(account_get_default() && strcmp(account_get_default(), "developer@gmail.com") == 0,
          "default account");
    char *email = NULL;
    CHECK(account_find_by_email("MAHDIWARE@GMAIL.COM", &email) == 1 &&
          email && strcmp(email, "mahdiware@gmail.com") == 0, "exact canonical lookup");
    free(email); email = NULL;
    CHECK(account_find_by_email("nobody@example.com", &email) == 0 && email == NULL,
          "missing exact lookup");
    char **matches = NULL;
    size_t n = account_find_by_prefix("mahdiware", &matches);
    CHECK(n == 2 && matches && strcmp(matches[0], "mahdiware@gmail.com") == 0 &&
          strcmp(matches[1], "mahdiware@googlemail.com") == 0, "prefix matches: %zu", n);
    account_free_emails(matches, n);
    n = account_find_by_prefix("developer", &matches);
    CHECK(n == 1 && matches && strcmp(matches[0], "developer@gmail.com") == 0,
          "unique prefix match");
    account_free_emails(matches, n);

    CHECK(account_resolve("developer", &email) == 0 &&
          strcmp(email, "developer@gmail.com") == 0, "resolve unique prefix: %s",
          email ? email : "(null)");
    free(email); email = NULL;
    CHECK(account_resolve("mahdiware@googlemail.com", &email) == 0 &&
          strcmp(email, "mahdiware@googlemail.com") == 0, "resolve exact email");
    free(email); email = NULL;
    CHECK(account_resolve("nobody", &email) == -1 &&
          strstr(gs_error(), "No Google account found matching") != NULL,
          "resolve missing account: %s", gs_error());

    /* The automatic path is exercised with exactly one account. */
    const char *one = "{\"default\":\"solo@gmail.com\",\"accounts\":[\"solo@gmail.com\"]}";
    accounts_dir = gs_join_path(tmp, "gshell/accounts");
    index = gs_join_path(accounts_dir, "accounts.json");
    CHECK(gs_write_file_private(index, one, 0600) == 0, "write single-account index");
    free(index); free(accounts_dir);
    accounts_reload();
    CHECK(account_resolve_any(NULL, &email) == 0 && email &&
          strcmp(email, "solo@gmail.com") == 0, "auto-select single account");
    free(email); email = NULL;

    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmp);
    CHECK(system(cmd) == 0, "cleanup resolver config");
    /* Do not leave an empty registry behind for later CLI tests. */
    char empty[] = "/tmp/gshell-c-empty2-XXXXXX";
    char *empty_dir = mkdtemp(empty);
    if (empty_dir) setenv("XDG_CONFIG_HOME", empty_dir, 1);
    accounts_reload();
}

static void test_cli_output(void)
{
    const char *bin = "./gshell";
    char *out = NULL;
    int rc;

    char *argv1[] = { (char *)bin, "--version", NULL };
    rc = capture_output(argv1, &out);
    CHECK(rc == 0 && strcmp(out, "gshell version 2.0.0\n") == 0, "version output: %s", out);
    free(out);

    char *argv2[] = { (char *)bin, "bogus", NULL };
    rc = capture_output(argv2, &out);
    CHECK(rc == 1 && strcmp(out, "Error: unknown command \"bogus\" for \"gshell\"\n") == 0, "unknown command: %s", out);
    free(out);

    char *argv3[] = { (char *)bin, "config", "set", NULL };
    rc = capture_output(argv3, &out);
    CHECK(rc == 1 && strcmp(out, "Error: accepts 2 arg(s), received 0\n") == 0, "arg error: %s", out);
    free(out);

    char *argv4[] = { (char *)bin, "cp", "a", NULL };
    rc = capture_output(argv4, &out);
    CHECK(rc == 1 && strcmp(out, "Error: requires at least 2 arg(s), only received 1\n") == 0, "cp args: %s", out);
    free(out);

    char *argv5[] = { (char *)bin, "--project", NULL };
    rc = capture_output(argv5, &out);
    CHECK(rc == 1 && strcmp(out, "Error: flag needs an argument: --project\n") == 0, "flag value: %s", out);
    free(out);

    char *argv6[] = { (char *)bin, "run", NULL };
    rc = capture_output(argv6, &out);
    CHECK(rc == 1 && strcmp(out, "Error: requires at least 1 arg(s), only received 0\n") == 0, "run args: %s", out);
    free(out);

    /* Completion scripts have fixed, expected sizes. */
    extern const char *gshell_completion_script(const char *);
    CHECK(gshell_completion_script("bash") && strlen(gshell_completion_script("bash")) == 16153, "bash completion size");
    CHECK(gshell_completion_script("zsh") && strlen(gshell_completion_script("zsh")) == 7748, "zsh completion size");
    CHECK(gshell_completion_script("fish") && strlen(gshell_completion_script("fish")) == 9693, "fish completion size");
    CHECK(gshell_completion_script("powershell") && strlen(gshell_completion_script("powershell")) == 10820, "powershell completion size");
    CHECK(gshell_completion_script("BASH") == NULL, "unknown shell");
    extern char *gshell_completion_script_nodesc(const char *shell);
    char *variant = gshell_completion_script_nodesc("bash");
    CHECK(variant && strstr(variant, "__completeNoDesc") != NULL &&
          strlen(variant) == strlen(gshell_completion_script("bash")) + 6,
          "no-descriptions completion variant");
    free(variant);

    char *argv7[] = { (char *)bin, "__complete", "au", NULL };
    rc = capture_output(argv7, &out);
    CHECK(rc == 0 && strstr(out, "auth\tManage Google authentication credentials\n") != NULL &&
          strstr(out, ":4\n") != NULL, "__complete: %s", out);
    free(out);

    /* Command suggestions and hidden completion protocol. */
    char *argv8[] = { (char *)bin, "stats", NULL };
    rc = capture_output(argv8, &out);
    CHECK(rc == 1 && strstr(out, "Did you mean this?\n\tstatus\n") != NULL,
          "command suggestions: %s", out);
    free(out);

    char *argv9[] = { (char *)bin, "__complete", "--", NULL };
    rc = capture_output(argv9, &out);
    CHECK(rc == 0 && strstr(out, "--version\tversion for gshell\n") != NULL &&
          strstr(out, ":4\n") != NULL, "__complete flags: %s", out);
    free(out);

    char *argv10[] = { (char *)bin, "__completeNoDesc", "", NULL };
    rc = capture_output(argv10, &out);
    CHECK(rc == 0 && strstr(out, "auth\n") != NULL && strstr(out, "auth\t") == NULL,
          "__complete no descriptions: %s", out);
    free(out);

    char *argv11[] = { (char *)bin, "help", "help", NULL };
    rc = capture_output(argv11, &out);
    CHECK(rc == 0 && strstr(out, "Help provides help for any command") != NULL,
          "help help: %s", out);
    free(out);

    /* Command lookup skips flag-looking tokens before parsing flags. */
    char *argv12[] = { (char *)bin, "-r", "cp", "a", "b", NULL };
    rc = capture_output(argv12, &out);
    CHECK(rc == 1 && strstr(out, "Error: unknown command \"a\" for \"gshell\"") != NULL &&
          strstr(out, "Did you mean this?") != NULL, "flag before command: %s", out);
    free(out);

    /* --- CLI regressions --- */
    char *argv13[] = { (char *)bin, "config", "show", "--help", NULL };
    rc = capture_output(argv13, &out);
    CHECK(rc == 0 && strstr(out, "Show gshell configuration") == out,
          "config show --help: %s", out);
    free(out);

    char *argv14[] = { (char *)bin, "--help=false", "status", NULL };
    rc = capture_output(argv14, &out);
    CHECK(rc == 1 && strstr(out, "Not authenticated.") != NULL &&
          strstr(out, "Run: gshell auth login") != NULL, "--help=false: %s", out);
    free(out);

    char *argv15[] = { (char *)bin, "status", "--version", NULL };
    rc = capture_output(argv15, &out);
    CHECK(rc == 1 && strcmp(out, "Error: unknown flag: --version\n") == 0,
          "version after command: %s", out);
    free(out);

    char *argv16[] = { (char *)bin, "-h", "status", NULL };
    rc = capture_output(argv16, &out);
    CHECK(rc == 0 && strstr(out, "Terminal client for Google Cloud Shell") == out,
          "help before command: %s", out);
    free(out);

    char *argv17[] = { (char *)bin, "--version", "--help", NULL };
    rc = capture_output(argv17, &out);
    CHECK(rc == 0 && strstr(out, "Terminal client for Google Cloud Shell") == out,
          "help wins over version: %s", out);
    free(out);

    char *argv18[] = { (char *)bin, "--", "status", NULL };
    rc = capture_output(argv18, &out);
    CHECK(rc == 1 && strstr(out, "Not authenticated.") != NULL,
          "-- terminates command lookup: %s", out);
    free(out);

    char *argv19[] = { (char *)bin, "-", NULL };
    rc = capture_output(argv19, &out);
    CHECK(rc == 1 && strstr(out, "Not authenticated.") != NULL,
          "single dash is not a command: %s", out);
    free(out);

    char *argv20[] = { (char *)bin, "status", "--verbose=maybe", NULL };
    rc = capture_output(argv20, &out);
    CHECK(rc == 1 && strstr(out, "invalid argument \"maybe\" for \"--verbose\" flag") != NULL,
          "invalid bool flag: %s", out);
    free(out);
}

/* ---------- retry policy / classification (no network) ---------- */
static void test_retry_core(void)
{
    RetryPolicy p = gs_retry_default_policy();
    CHECK(p.max_attempts == 5 && p.base_delay_ms == 1000 &&
          p.max_delay_ms == 8000 && p.jitter_percent == 20, "default retry policy");

    CHECK(gs_net_class_from_curl(35, "") == GS_NET_TLS_HANDSHAKE, "SSL connect error class");
    CHECK(gs_net_class_from_curl(6, "") == GS_NET_DNS, "DNS class");
    CHECK(gs_net_class_from_curl(7, "") == GS_NET_CONNECT, "connect class");
    CHECK(gs_net_class_from_curl(28, "") == GS_NET_TIMEOUT, "timeout class");
    CHECK(gs_net_class_from_curl(56, "") == GS_NET_RESET, "reset class");
    CHECK(gs_net_class_from_curl(60, "") == GS_NET_TLS_VERIFY, "cert verification is permanent");
    CHECK(gs_net_class_from_curl(3, "") == GS_NET_PERMANENT, "bad URL is permanent");

    p.jitter_percent = 0;
    CHECK(gs_retry_delay_ms(&p, 1, 0) == 1000, "delay 1");
    CHECK(gs_retry_delay_ms(&p, 2, 0) == 2000, "delay 2");
    CHECK(gs_retry_delay_ms(&p, 3, 0) == 4000, "delay 3");
    CHECK(gs_retry_delay_ms(&p, 4, 0) == 8000, "delay 4");
    CHECK(gs_retry_delay_ms(&p, 5, 0) == 8000, "delay capped");
    CHECK(gs_retry_delay_ms(&p, 1, 3) == 3000, "Retry-After 3s");
    CHECK(gs_retry_delay_ms(&p, 1, 100) == 30000, "Retry-After capped at 30s");

    RetryEvent e;
    memset(&e, 0, sizeof(e));
    e.net_class = GS_NET_TLS_HANDSHAKE;
    e.curl_code = 35;
    CHECK(gs_retry_decide(&p, &e) == GS_RETRY_RETRY, "SSL handshake is retried");
    CHECK(strcmp(gs_retry_reason(&e), "SSL connection error") == 0, "SSL friendly reason");
    e.net_class = GS_NET_TLS_VERIFY;
    CHECK(gs_retry_decide(&p, &e) == GS_RETRY_STOP, "TLS verification is never retried");
    e.net_class = GS_NET_DNS;
    CHECK(gs_retry_decide(&p, &e) == GS_RETRY_RETRY, "DNS is retried");
    e.net_class = GS_NET_PERMANENT;
    CHECK(gs_retry_decide(&p, &e) == GS_RETRY_STOP, "permanent curl error is not retried");

    memset(&e, 0, sizeof(e));
    e.http_status = 429;
    CHECK(gs_retry_decide(&p, &e) == GS_RETRY_RETRY, "429 retried");
    e.http_status = 500;
    CHECK(gs_retry_decide(&p, &e) == GS_RETRY_RETRY, "500 retried");
    e.http_status = 503;
    CHECK(gs_retry_decide(&p, &e) == GS_RETRY_RETRY, "503 retried");
    e.http_status = 504;
    CHECK(gs_retry_decide(&p, &e) == GS_RETRY_RETRY, "504 retried");
    e.http_status = 401;
    CHECK(gs_retry_decide(&p, &e) == GS_RETRY_REFRESH, "401 refreshes credentials");
    e.http_status = 403;
    CHECK(gs_retry_decide(&p, &e) == GS_RETRY_STOP, "403 is permanent");
    e.http_status = 404;
    CHECK(gs_retry_decide(&p, &e) == GS_RETRY_STOP, "404 is permanent");
    e.http_status = 400;
    CHECK(gs_retry_decide(&p, &e) == GS_RETRY_STOP, "400 is permanent");

    RetryPolicy one = p;
    one.max_attempts = 1;
    e.http_status = 503;
    CHECK(gs_retry_decide(&one, &e) == GS_RETRY_STOP, "max_attempts=1 disables retry");

    CHECK(gs_retry_after_seconds("3", time(NULL)) == 3, "Retry-After seconds");
    char httpdate[128];
    time_t now = time(NULL);
    struct tm *tm = gmtime(&now);
    strftime(httpdate, sizeof(httpdate), "%a, %d %b %Y %H:%M:%S GMT", tm);
    CHECK(gs_retry_after_seconds(httpdate, now) == 0, "past HTTP-date");
    strftime(httpdate, sizeof(httpdate), "%a, %d %b %Y %H:%M:%S GMT", tm);
    CHECK(gs_retry_after_seconds("not-a-date", now) == 0, "invalid Retry-After");
}

/* Fork a loopback HTTP server that replies with a scripted response per
 * connection. A response beginning with "DROP" closes without replying. */
static pid_t mock_server(uint16_t *port, const char **responses, int n, const char *log_path)
{
    int fds[2];
    if (pipe(fds) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        close(fds[0]);
        int s = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(s, 8) != 0) _exit(1);
        socklen_t len = sizeof(addr);
        getsockname(s, (struct sockaddr *)&addr, &len);
        uint16_t p = ntohs(addr.sin_port);
        if (write(fds[1], &p, sizeof(p)) != (ssize_t)sizeof(p)) _exit(1);
        close(fds[1]);
        for (int i = 0; i < n; i++) {
            struct pollfd pfd = { s, POLLIN, 0 };
            int pr = poll(&pfd, 1, 5000);
            if (pr <= 0) break; /* avoid hanging when a test performs fewer requests */
            int c = accept(s, NULL, NULL);
            if (c < 0) _exit(1);
            char req[8192];
            ssize_t got = read(c, req, sizeof(req) - 1);
            if (got > 0) {
                req[got] = '\0';
                if (log_path) {
                    FILE *f = fopen(log_path, "a");
                    if (f) {
                        char *nl = strchr(req, '\n');
                        size_t m = nl ? (size_t)(nl - req + 1) : (size_t)got;
                        fwrite(req, 1, m, f);
                        fclose(f);
                    }
                }
            }
            const char *resp = responses[i];
            if (strncmp(resp, "DROP", 4) != 0) {
                size_t rlen = strlen(resp);
                ssize_t sent = write(c, resp, rlen);
                (void)sent;
            }
            close(c);
        }
        close(s);
        _exit(0);
    }
    close(fds[1]);
    uint16_t p = 0;
    ssize_t got = read(fds[0], &p, sizeof(p));
    close(fds[0]);
    if (got != (ssize_t)sizeof(p)) { waitpid(pid, NULL, 0); return -1; }
    *port = p;
    return pid;
}

/* Rotating buffers so a scripted array can hold several responses at once. */
#define MOCK_BUFS 24
static char mock_bufs[MOCK_BUFS][2048];
static int mock_buf_next;

static const char *ok_response(const char *body)
{
    char *buf = mock_bufs[mock_buf_next++ % MOCK_BUFS];
    snprintf(buf, 2048,
             "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
             "Content-Length: %zu\r\nConnection: close\r\n\r\n%s", strlen(body), body);
    return buf;
}

static const char *status_response(int status, const char *extra, const char *body)
{
    char *buf = mock_bufs[mock_buf_next++ % MOCK_BUFS];
    snprintf(buf, 2048,
             "HTTP/1.1 %d X\r\nContent-Type: application/json\r\n%s"
             "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
             status, extra ? extra : "", strlen(body), body);
    return buf;
}

static int progress_calls;
static void count_progress(int attempt, const RetryEvent *event, long delay_ms, void *ctx)
{
    (void)attempt; (void)event; (void)delay_ms; (void)ctx;
    progress_calls++;
}

static void test_http_retry(void)
{
    RetryPolicy fast = gs_retry_default_policy();
    fast.base_delay_ms = 1;
    fast.max_delay_ms = 2;
    fast.jitter_percent = 0;

    /* 503 with Retry-After, then success. */
    const char *r1[] = {
        status_response(503, "Retry-After: 0\r\n", "unavailable"),
        ok_response("{\"state\":\"RUNNING\"}"),
    };
    uint16_t port = 0;
    pid_t srv = mock_server(&port, r1, 2, NULL);
    char url[160];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/v1/users/me/environments/default", (unsigned)port);
    HttpOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.policy = &fast;
    opts.progress = count_progress;
    progress_calls = 0;
    HttpResult res;
    int rc = gs_http_request_with_options(url, "GET", NULL, NULL, 5, &opts, &res);
    CHECK(rc == 0 && res.status == 200, "retry after 503 succeeded: %s", gs_error());
    CHECK(progress_calls == 1, "one retry progress callback, got %d", progress_calls);
    http_result_free(&res);
    waitpid(srv, NULL, 0);

    /* 429 then success. */
    const char *r2[] = { status_response(429, "", "slow down"), ok_response("{}") };
    srv = mock_server(&port, r2, 2, NULL);
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/", (unsigned)port);
    progress_calls = 0;
    rc = gs_http_request_with_options(url, "GET", NULL, NULL, 5, &opts, &res);
    CHECK(rc == 0 && progress_calls == 1, "429 retried then succeeded");
    http_result_free(&res);
    waitpid(srv, NULL, 0);

    /* Three 500s then success: success after the fourth attempt. */
    const char *r3[] = {
        status_response(500, "", "x"), status_response(500, "", "x"),
        status_response(500, "", "x"), ok_response("{}")
    };
    srv = mock_server(&port, r3, 4, NULL);
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/", (unsigned)port);
    progress_calls = 0;
    rc = gs_http_request_with_options(url, "GET", NULL, NULL, 5, &opts, &res);
    CHECK(rc == 0 && progress_calls == 3, "500 retried three times: %d", progress_calls);
    http_result_free(&res);
    waitpid(srv, NULL, 0);

    /* Simulated connection reset (server closes without a response), then success. */
    const char *r4[] = { "DROP", ok_response("{}") };
    srv = mock_server(&port, r4, 2, NULL);
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/", (unsigned)port);
    progress_calls = 0;
    rc = gs_http_request_with_options(url, "GET", NULL, NULL, 5, &opts, &res);
    CHECK(rc == 0 && progress_calls == 1, "reset connection retried: %s", gs_error());
    http_result_free(&res);
    waitpid(srv, NULL, 0);

    /* Permanent HTTP errors and 401 are never blindly retried. */
    const char *r5[] = { status_response(403, "", "forbidden"), ok_response("{}") };
    srv = mock_server(&port, r5, 2, NULL);
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/", (unsigned)port);
    progress_calls = 0;
    rc = gs_http_request_with_options(url, "GET", NULL, NULL, 5, &opts, &res);
    CHECK(rc != 0 && res.status == 403 && progress_calls == 0, "403 not retried");
    http_result_free(&res);
    waitpid(srv, NULL, 0);

    const char *r6[] = { status_response(401, "", "unauthorized"), ok_response("{}") };
    srv = mock_server(&port, r6, 2, NULL);
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/", (unsigned)port);
    progress_calls = 0;
    rc = gs_http_request_with_options(url, "GET", NULL, NULL, 5, &opts, &res);
    CHECK(rc != 0 && res.status == 401 && progress_calls == 0, "401 not retried without refresh");
    http_result_free(&res);
    waitpid(srv, NULL, 0);

    /* Retry limit: five failures stop; no sixth connection. */
    const char *r7[] = {
        status_response(503, "", "x"), status_response(503, "", "x"),
        status_response(503, "", "x"), status_response(503, "", "x"),
        status_response(503, "", "x")
    };
    srv = mock_server(&port, r7, 5, NULL);
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/", (unsigned)port);
    progress_calls = 0;
    rc = gs_http_request_with_options(url, "GET", NULL, NULL, 5, &opts, &res);
    CHECK(rc != 0 && progress_calls == 4 && strstr(gs_error(), "after 5 attempt") != NULL,
          "retry stopped at 5 attempts: %s", gs_error());
    http_result_free(&res);
    waitpid(srv, NULL, 0);
}

/* ---------- one retry budget across stages ---------- */
static int scripted_left;
static GsNetClass scripted_class = GS_NET_TIMEOUT;
static int scripted_progress[32];
static int scripted_progress_n;

static int scripted_attempt(void *ctx, RetryEvent *event)
{
    (void)ctx;
    if (scripted_left-- <= 0) return 0;
    event->net_class = scripted_class;
    event->curl_code = 28;
    return -1;
}

static void scripted_progress_cb(int attempt, const RetryEvent *event,
                                 long delay_ms, void *ctx)
{
    (void)event; (void)delay_ms; (void)ctx;
    if (scripted_progress_n < 32)
        scripted_progress[scripted_progress_n++] = attempt;
}

static void test_retry_state(void)
{
    RetryPolicy fast = gs_retry_default_policy();
    fast.base_delay_ms = 1;
    fast.max_delay_ms = 2;
    fast.jitter_percent = 0;

    RetryState state;
    gs_retry_state_init(&state, &fast);
    RetryEvent last;
    scripted_progress_n = 0;
    scripted_class = GS_NET_TIMEOUT;
    scripted_left = 2; /* two timeouts, then success */

    CHECK(gs_retry_run(&state, scripted_attempt, NULL,
                       scripted_progress_cb, NULL, &last) == 0,
          "timeout then success: %s", gs_error());
    CHECK(scripted_progress_n == 2, "two retry status updates: %d", scripted_progress_n);
    CHECK(scripted_progress_n == 2 && scripted_progress[0] == 1 &&
          scripted_progress[1] == 2, "accurate retry counter: %d, %d",
          scripted_progress_n ? scripted_progress[0] : -1,
          scripted_progress_n > 1 ? scripted_progress[1] : -1);
    CHECK(state.attempts == 3 && state.total_attempts == 3 && state.retries == 2,
          "attempt totals: op=%d total=%d retries=%d",
          state.attempts, state.total_attempts, state.retries);

    /* Moving to the next internal stage must not reset the displayed counter. */
    scripted_left = 1;
    CHECK(gs_retry_run(&state, scripted_attempt, NULL,
                       scripted_progress_cb, NULL, &last) == 0,
          "second stage success");
    CHECK(scripted_progress_n == 3 && scripted_progress[2] == 4,
          "counter continues across stages: %d",
          scripted_progress_n > 2 ? scripted_progress[2] : -1);
    CHECK(state.total_attempts == 5 && state.retries == 3,
          "global totals across stages: %d, %d", state.total_attempts, state.retries);

    /* A successful stage produces no progress callback at all. */
    scripted_left = 0;
    int before = scripted_progress_n;
    CHECK(gs_retry_run(&state, scripted_attempt, NULL,
                       scripted_progress_cb, NULL, &last) == 0, "direct success");
    CHECK(scripted_progress_n == before, "no retry status for direct success");

    /* A transient SSL handshake failure behaves like any other retryable
     * transport error; certificate verification failures never do. */
    scripted_class = GS_NET_TLS_HANDSHAKE;
    scripted_left = 1;
    scripted_progress_n = 0;
    CHECK(gs_retry_run(&state, scripted_attempt, NULL,
                       scripted_progress_cb, NULL, &last) == 0,
          "SSL handshake retry succeeded");
    CHECK(scripted_progress_n == 1, "SSL handshake retried once");
    scripted_class = GS_NET_TLS_VERIFY;
    scripted_left = 3;
    scripted_progress_n = 0;
    int total_before = state.total_attempts;
    CHECK(gs_retry_run(&state, scripted_attempt, NULL,
                       scripted_progress_cb, NULL, &last) != 0,
          "certificate verification is permanent");
    CHECK(scripted_progress_n == 0 && state.total_attempts == total_before + 1,
          "certificate error stops after one attempt");

    /* Retry-After takes precedence over exponential backoff. */
    CHECK(gs_retry_delay_ms(&fast, 1, 1) == 1000, "Retry-After 1s honored");
    CHECK(gs_retry_delay_ms(&fast, 1, 0) == 1, "fast policy backoff");

    scripted_class = GS_NET_TIMEOUT;
}

static void test_http_retry_state(void)
{
    RetryPolicy fast = gs_retry_default_policy();
    fast.base_delay_ms = 1;
    fast.max_delay_ms = 2;
    fast.jitter_percent = 0;
    RetryState state;
    gs_retry_state_init(&state, &fast);

    const char *responses[] = {
        status_response(503, "", "unavailable"),
        status_response(503, "", "unavailable"),
        ok_response("{\"state\":\"RUNNING\"}")
    };
    uint16_t port = 0;
    pid_t srv = mock_server(&port, responses, 3, NULL);
    char url[160];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/", (unsigned)port);
    HttpOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.state = &state;
    opts.progress = scripted_progress_cb;
    scripted_progress_n = 0;
    HttpResult res;
    int rc = gs_http_request_with_options(url, "GET", NULL, NULL, 5, &opts, &res);
    CHECK(rc == 0 && res.status == 200, "shared HTTP budget succeeded: %s", gs_error());
    CHECK(scripted_progress_n == 2 && scripted_progress[0] == 1 &&
          scripted_progress[1] == 2, "HTTP retry counter is global and unique: %d",
          scripted_progress_n);
    CHECK(state.total_attempts == 3 && state.retries == 2, "HTTP shared totals");
    http_result_free(&res);
    waitpid(srv, NULL, 0);

    /* HTTP 429 with Retry-After: 1 waits one second, then succeeds. */
    const char *limited[] = {
        status_response(429, "Retry-After: 1\r\n", "slow down"),
        ok_response("{}")
    };
    srv = mock_server(&port, limited, 2, NULL);
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/", (unsigned)port);
    scripted_progress_n = 0;
    rc = gs_http_request_with_options(url, "GET", NULL, NULL, 5, &opts, &res);
    CHECK(rc == 0 && scripted_progress_n == 1, "429 honored Retry-After");
    http_result_free(&res);
    waitpid(srv, NULL, 0);
}

/* ---------- native keep-alive: interval parsing ---------- */
static void test_keep_alive_interval(void)
{
    struct { const char *text; long long want; } good[] = {
        { "10", 10 }, { "10s", 10 }, { "5m", 300 }, { "2h", 7200 },
        { "1h", 3600 }, { "1", 1 }, { "60s", 60 }, { "1m", 60 }
    };
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        long long got = -1;
        CHECK(keep_alive_parse_interval(good[i].text, &got) == 0 && got == good[i].want,
              "interval %s -> %lld, want %lld", good[i].text, got, good[i].want);
    }

    const char *bad[] = {
        "", "0", "0s", "0m", "0h", "10x", "1d", "s", "m", "h", "10S", "10M",
        "-5", "+5", " 10", "10 ", "10ss", "10.5", "10ms", "abc", "1_000",
        "999999999999999999999999", "9223372036854775807h", "9223372036854775808s",
        "18446744073709551615"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        long long got = 0;
        CHECK(keep_alive_parse_interval(bad[i], &got) != 0,
              "invalid interval accepted: %s", bad[i]);
    }
    long long v = 0;
    CHECK(keep_alive_parse_interval("10d", &v) != 0 && strstr(gs_error(), "unit") != NULL,
          "unsupported suffix message: %s", gs_error());
    CHECK(keep_alive_parse_interval("0", &v) != 0 && strstr(gs_error(), "greater than zero") != NULL,
          "zero message: %s", gs_error());
    CHECK(keep_alive_parse_interval("999999999999999999999999h", &v) != 0 &&
          strstr(gs_error(), "too large") != NULL, "overflow message: %s", gs_error());
    CHECK(keep_alive_parse_interval("10ms", &v) != 0 &&
          strstr(gs_error(), "unexpected characters") != NULL, "malformed message: %s", gs_error());

    CHECK(keep_alive_validate_command("uptime") == 0, "valid command");
    CHECK(keep_alive_validate_command("") != 0, "empty command rejected");
    CHECK(keep_alive_validate_command(NULL) != 0, "null command rejected");
    CHECK(keep_alive_validate_command("   ") != 0, "whitespace command rejected");
    CHECK(keep_alive_validate_command("echo hi\nrm -rf /") != 0, "control char rejected");
    char huge[GS_KA_MAX_COMMAND + 2];
    memset(huge, 'a', sizeof(huge) - 1);
    huge[sizeof(huge) - 1] = '\0';
    CHECK(keep_alive_validate_command(huge) != 0, "oversized command rejected");
}

/* ---------- native keep-alive: configuration ---------- */
static void write_config(const char *text)
{
    char *path = auth_config_path();
    CHECK(path != NULL, "config path");
    if (path) {
        char *dir = gs_dirname(path);
        CHECK(gs_ensure_dir(dir, 0700) == 0, "create config dir: %s", gs_error());
        free(dir);
        CHECK(gs_write_file_private(path, text, 0600) == 0, "write config fixture: %s", gs_error());
        free(path);
    }
}

static void test_keep_alive_config(void)
{
    char dir[] = "/tmp/gshell-c-keepalive-XXXXXX";
    char *tmp = mkdtemp(dir);
    CHECK(tmp != NULL, "mkdtemp keepalive config");
    if (!tmp) return;
    char old_xdg[512] = "";
    if (getenv("XDG_CONFIG_HOME")) snprintf(old_xdg, sizeof(old_xdg), "%s", getenv("XDG_CONFIG_HOME"));
    setenv("XDG_CONFIG_HOME", tmp, 1);
    unsetenv("GSHELL_PROJECT");

    /* Missing keep_alive object. */
    write_config("{}");
    AppConfig c;
    app_config_init(&c);
    CHECK(app_config_load(&c) == 0, "load empty config: %s", gs_error());
    CHECK(c.project[0] == '\0' && !c.keep_alive.enabled && c.keep_alive.valid,
          "empty config defaults");
    CHECK(strcmp(c.keep_alive.command, "uptime") == 0 &&
          strcmp(c.keep_alive.interval_text, "10m") == 0 && c.keep_alive.interval == 600,
          "default keep-alive settings");
    app_config_free(&c);

    /* Individual missing properties fall back to defaults. */
    write_config("{\"keep_alive\":{\"command\":\"date\"}}");
    app_config_init(&c);
    CHECK(app_config_load(&c) == 0, "load partial config");
    CHECK(!c.keep_alive.enabled && strcmp(c.keep_alive.command, "date") == 0 &&
          strcmp(c.keep_alive.interval_text, "10m") == 0 && c.keep_alive.valid,
          "partial keep-alive object");
    app_config_free(&c);

    /* Disabled configuration. */
    write_config("{\"keep_alive\":{\"enabled\":false,\"command\":\"uptime\",\"interval\":\"1h\"}}");
    app_config_init(&c);
    CHECK(app_config_load(&c) == 0 && !c.keep_alive.enabled &&
          c.keep_alive.interval == 3600 && c.keep_alive.valid, "disabled config");
    KeepAliveSettings resolved;
    CHECK(keep_alive_resolve(&c.keep_alive, 0, 0, &resolved) == 0 && !resolved.enabled,
          "disabled config is not activated");
    keep_alive_settings_free(&resolved);
    app_config_free(&c);

    /* Enabled configuration. */
    write_config("{\"keep_alive\":{\"enabled\":true,\"command\":\"uptime\",\"interval\":\"10m\"}}");
    KeepAliveSettings loaded;
    CHECK(config_load_keep_alive(&loaded) == 0, "load enabled config: %s", gs_error());
    CHECK(loaded.enabled && loaded.interval == 600 && loaded.valid &&
          strcmp(loaded.command, "uptime") == 0, "enabled config values");
    keep_alive_settings_free(&loaded);

    /* Invalid interval is rejected but does not break the rest of the config. */
    write_config("{\"project\":\"my-project\",\"keep_alive\":{\"enabled\":true,"
                 "\"command\":\"uptime\",\"interval\":\"10x\"}}");
    app_config_init(&c);
    CHECK(app_config_load(&c) == 0 && strcmp(c.project, "my-project") == 0 && !c.keep_alive.valid,
          "invalid interval recorded, project preserved");
    CHECK(config_load_keep_alive(&loaded) != 0 && strstr(gs_error(), "invalid interval") != NULL,
          "invalid interval rejected: %s", gs_error());
    app_config_free(&c);

    /* A disabled section with a bad interval must not break a normal session. */
    write_config("{\"keep_alive\":{\"enabled\":false,\"command\":\"uptime\",\"interval\":\"bad\"}}");
    CHECK(config_load_keep_alive(&loaded) == 0 && !loaded.enabled && !loaded.valid,
          "disabled invalid section is tolerated");
    CHECK(keep_alive_resolve(&loaded, 0, 0, &resolved) == 0 && !resolved.enabled,
          "disabled invalid section stays disabled");
    keep_alive_settings_free(&resolved);
    keep_alive_settings_free(&loaded);

    /* An invalid stored interval still allows a CLI override, and the stored
     * command survives even though the loaded settings are marked invalid. */
    write_config("{\"keep_alive\":{\"enabled\":true,\"command\":\"date\",\"interval\":\"10x\"}}");
    CHECK(config_load_keep_alive(&loaded) != 0, "invalid interval still rejected by strict load");
    keep_alive_settings_free(&loaded);
    CHECK(config_load_keep_alive_unvalidated(&loaded) == 0 && !loaded.valid &&
          strcmp(loaded.command, "date") == 0, "unvalidated load preserves command");
    CHECK(keep_alive_resolve(&loaded, 1, 42, &resolved) == 0 && resolved.enabled &&
          resolved.interval == 42 && resolved.valid && strcmp(resolved.command, "date") == 0,
          "CLI override reuses configured command despite invalid interval");
    keep_alive_settings_free(&resolved);
    keep_alive_settings_free(&loaded);

    /* CLI overrides the interval, keeps the command, and does not persist. */
    write_config("{\"project\":\"my-project\",\"keep_alive\":{\"enabled\":false,"
                 "\"command\":\"date\",\"interval\":\"1h\"}}");
    app_config_init(&c);
    CHECK(app_config_load(&c) == 0, "load override fixture");
    CHECK(keep_alive_resolve(&c.keep_alive, 1, 42, &resolved) == 0, "resolve CLI override");
    CHECK(resolved.enabled && resolved.interval == 42 && resolved.valid &&
          strcmp(resolved.command, "date") == 0, "CLI interval overrides config interval");
    CHECK(!c.keep_alive.enabled && c.keep_alive.interval == 3600,
          "CLI override does not mutate the configured settings");
    app_config_save(&c); /* same settings: file must still hold the stored interval */
    {
        char *path = auth_config_path();
        FILE *f = fopen(path, "rb");
        char body[2048] = "";
        if (f) { size_t n = fread(body, 1, sizeof(body) - 1, f); body[n] = '\0'; fclose(f); }
        CHECK(strstr(body, "\"interval\": \"1h\"") != NULL && strstr(body, "\"enabled\": false") != NULL,
              "CLI override was not persisted: %s", body);
        free(path);
    }
    keep_alive_settings_free(&resolved);
    app_config_free(&c);

    /* Saving must preserve unrelated fields, including numeric literals. */
    write_config("{\"project\":\"my-project\",\"future\":{\"count\":7,\"tags\":[\"a\",\"b\"]},"
                 "\"keep_alive\":{\"enabled\":true,\"command\":\"uptime\",\"interval\":\"1h\"}}");
    app_config_init(&c);
    CHECK(app_config_load(&c) == 0, "load preservation fixture");
    CHECK(app_config_save(&c) == 0, "save preservation fixture: %s", gs_error());
    {
        char *path = auth_config_path();
        FILE *f = fopen(path, "rb");
        char body[2048] = "";
        if (f) { size_t n = fread(body, 1, sizeof(body) - 1, f); body[n] = '\0'; fclose(f); }
        Json *j = json_parse_string(body);
        CHECK(j != NULL, "saved config is valid JSON: %s", body);
        if (j) {
            Json *future = json_get(j, "future");
            CHECK(strcmp(json_get_str(j, "project", ""), "my-project") == 0, "project preserved");
            CHECK(json_get(future, "count") && strcmp(json_get(future, "count")->num_raw, "7") == 0,
                  "numeric literal preserved");
            CHECK(json_size(json_get(future, "tags")) == 2, "unknown array preserved");
            Json *ka = json_get(j, "keep_alive");
            CHECK(json_get_bool(ka, "enabled", 0) == 1 &&
                  strcmp(json_get_str(ka, "command", ""), "uptime") == 0 &&
                  strcmp(json_get_str(ka, "interval", ""), "1h") == 0,
                  "keep-alive fields saved");
            json_free(j);
        }
        free(path);
    }
    app_config_free(&c);

    /* CLI settings survive a later `config set project`. */
    char *set_argv[] = { (char *)"./gshell", "config", "set", "keep_alive.interval", "5m", NULL };
    char *out = NULL;
    CHECK(capture_output(set_argv, &out) == 0, "config set keep_alive.interval: %s", out ? out : "");
    free(out);
    char *set_project[] = { (char *)"./gshell", "config", "set", "project", "my-project", NULL };
    CHECK(capture_output(set_project, &out) == 0, "config set project");
    free(out);
    app_config_init(&c);
    CHECK(app_config_load(&c) == 0 && strcmp(c.project, "my-project") == 0 &&
          strcmp(c.keep_alive.interval_text, "5m") == 0 && c.keep_alive.interval == 300,
          "project set preserves keep-alive settings");
    app_config_free(&c);

    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmp);
    CHECK(system(cmd) == 0, "cleanup keepalive config");
    if (old_xdg[0]) setenv("XDG_CONFIG_HOME", old_xdg, 1);
    else unsetenv("XDG_CONFIG_HOME");
}

/* ---------- native keep-alive: scheduler (mock transport) ---------- */
typedef struct {
    long long now;
    int channel;
    int open_count, exec_count, free_count, log_count;
    int fail_open, fail_exec;
    int eof;
    int exit_status;
    int exit_status_calls;
    int stream_data[2];  /* pending positive reads per stream */
    int read_calls[2];
    char last_cmd[128];
    char last_log[256];
} KaMock;

static void *ka_mock_open(void *ctx)
{
    KaMock *m = ctx;
    m->open_count++;
    return m->fail_open ? NULL : &m->channel;
}

static int ka_mock_exec(void *ctx, void *ch, const char *command)
{
    KaMock *m = ctx;
    (void)ch;
    m->exec_count++;
    snprintf(m->last_cmd, sizeof(m->last_cmd), "%s", command);
    m->eof = 0;
    return m->fail_exec ? -1 : 0;
}

static long ka_mock_read(void *ctx, void *ch, int stream, char *buf, size_t len)
{
    KaMock *m = ctx;
    (void)ch; (void)buf; (void)len;
    if (stream < 0 || stream > 1) return -1;
    m->read_calls[stream]++;
    if (m->stream_data[stream] > 0) {
        m->stream_data[stream]--;
        return (long)(len > 8 ? 8 : len); /* synthetic output */
    }
    return m->eof ? -1 : -2; /* no data: would block */
}

static int ka_mock_eof(void *ctx, void *ch)
{
    KaMock *m = ctx;
    (void)ch;
    return m->eof;
}

static int ka_mock_exit_status(void *ctx, void *ch)
{
    KaMock *m = ctx;
    (void)ch;
    m->exit_status_calls++;
    return m->exit_status;
}

static void ka_mock_free(void *ctx, void *ch)
{
    KaMock *m = ctx;
    (void)ch;
    m->free_count++;
}

static long long ka_mock_now(void *ctx)
{
    return ((KaMock *)ctx)->now;
}

static void ka_mock_log(void *ctx, const char *msg)
{
    KaMock *m = ctx;
    m->log_count++;
    snprintf(m->last_log, sizeof(m->last_log), "%s", msg);
}

static KeepAliveIO ka_mock_io(KaMock *m)
{
    KeepAliveIO io;
    memset(&io, 0, sizeof(io));
    io.ctx = m;
    io.channel_open = ka_mock_open;
    io.channel_exec = ka_mock_exec;
    io.channel_read = ka_mock_read;
    io.channel_eof = ka_mock_eof;
    io.channel_exit_status = ka_mock_exit_status;
    io.channel_free = ka_mock_free;
    io.now_ms = ka_mock_now;
    io.log = ka_mock_log;
    return io;
}

static void test_keep_alive_scheduler(void)
{
    /* No immediate execution; no overlap; reschedule after completion. */
    KaMock m;
    memset(&m, 0, sizeof(m));
    m.now = 1000;
    m.exit_status = 0;
    KeepAliveIO io = ka_mock_io(&m);
    KeepAlive *ka = keep_alive_new("uptime", 10, &io, 0);
    CHECK(ka != NULL, "create scheduler");
    if (!ka) return;
    CHECK(strcmp(keep_alive_command(ka), "uptime") == 0 && keep_alive_interval(ka) == 10,
          "scheduler settings");
    keep_alive_poll(ka);
    CHECK(m.exec_count == 0 && !keep_alive_running(ka), "no immediate execution");
    m.now = 10999;
    keep_alive_poll(ka);
    CHECK(m.exec_count == 0, "waits for the interval");
    m.now = 11000;
    keep_alive_poll(ka);
    CHECK(m.exec_count == 1 && keep_alive_running(ka) &&
          strcmp(m.last_cmd, "uptime") == 0, "command executed remotely once");
    for (int i = 0; i < 20; i++) { m.now += 100; keep_alive_poll(ka); }
    CHECK(m.exec_count == 1, "no overlapping executions while one is in flight");
    CHECK(m.log_count == 0, "silent by default");
    m.eof = 1;
    keep_alive_poll(ka);
    CHECK(!keep_alive_running(ka) && m.free_count == 1, "completed channel released");
    m.now += 10000;
    keep_alive_poll(ka);
    CHECK(m.exec_count == 2, "executes again after the interval");
    m.eof = 1;
    m.exit_status = 7;
    keep_alive_poll(ka);
    CHECK(!keep_alive_running(ka) && m.free_count == 2, "failed command handled safely");
    m.now += 10000;
    keep_alive_poll(ka);
    CHECK(m.exec_count == 3, "failure does not stop future executions");
    keep_alive_poll(ka);
    CHECK(keep_alive_running(ka), "in-flight before stop");
    keep_alive_stop(ka);
    CHECK(!keep_alive_running(ka) && m.free_count == 3, "stop cancels the in-flight command");
    m.now = 100000;
    keep_alive_poll(ka);
    CHECK(m.exec_count == 3, "stopped scheduler does not run again");
    keep_alive_free(ka);
    CHECK(m.free_count == 3, "free does not double-release the channel");

    /* Temporary open/exec failures are retried on the next interval. */
    memset(&m, 0, sizeof(m));
    io = ka_mock_io(&m);
    m.now = 5000;
    m.fail_open = 1;
    ka = keep_alive_new("uptime", 1, &io, 0);
    keep_alive_poll(ka);
    CHECK(m.exec_count == 0 && !keep_alive_running(ka), "open failure is non-fatal");
    m.fail_open = 0;
    m.now = 6000;
    keep_alive_poll(ka);
    CHECK(m.exec_count == 1 && keep_alive_running(ka), "retry after open failure");
    keep_alive_free(ka);

    memset(&m, 0, sizeof(m));
    io = ka_mock_io(&m);
    m.now = 0;
    m.fail_exec = 1;
    ka = keep_alive_new("uptime", 1, &io, 0);
    m.now = 1000;
    keep_alive_poll(ka);
    CHECK(m.exec_count == 1 && m.free_count == 1 && !keep_alive_running(ka),
          "exec failure releases the channel");
    m.fail_exec = 0;
    m.now = 3000;
    keep_alive_poll(ka);
    CHECK(m.exec_count == 2, "retry after exec failure");
    keep_alive_free(ka);

    /* A stuck command times out instead of blocking the session forever. */
    memset(&m, 0, sizeof(m));
    io = ka_mock_io(&m);
    m.now = 0;
    ka = keep_alive_new("uptime", 1, &io, 0);
    m.now = 1000;
    keep_alive_poll(ka);
    m.now = 32000;
    keep_alive_poll(ka);
    CHECK(!keep_alive_running(ka) && m.free_count == 1 && m.exec_count == 1,
          "in-flight command times out and is released");
    /* A timeout must not trigger an immediate catch-up execution. */
    keep_alive_poll(ka);
    CHECK(m.exec_count == 1, "no catch-up execution after timeout");
    m.now = 42000;
    keep_alive_poll(ka);
    CHECK(m.exec_count == 2, "normal scheduling resumes after timeout");
    keep_alive_free(ka);

    /* Each poll does bounded work even when a command floods both streams. */
    memset(&m, 0, sizeof(m));
    io = ka_mock_io(&m);
    m.now = 0;
    m.stream_data[0] = 1000;
    m.stream_data[1] = 1000;
    ka = keep_alive_new("uptime", 1, &io, 0);
    m.now = 1000;
    keep_alive_poll(ka); /* starts the command */
    m.read_calls[0] = m.read_calls[1] = 0;
    keep_alive_poll(ka); /* one bounded drain step */
    CHECK(m.read_calls[0] <= 32 && m.read_calls[1] <= 32 &&
          m.read_calls[0] + m.read_calls[1] <= 64,
          "one poll drains at most %d rounds per stream (got %d/%d)",
          32, m.read_calls[0], m.read_calls[1]);
    CHECK(keep_alive_running(ka), "flooding output does not finish the command early");
    keep_alive_free(ka);

    /* Completion logs are emitted only in verbose mode and report status. */
    memset(&m, 0, sizeof(m));
    io = ka_mock_io(&m);
    m.now = 0;
    m.exit_status = 3;
    ka = keep_alive_new("uptime", 1, &io, 1);
    m.now = 1000;
    keep_alive_poll(ka);
    m.eof = 1;
    keep_alive_poll(ka);
    CHECK(m.exit_status_calls == 1 && m.log_count == 2 &&
          strstr(m.last_log, "status 3") != NULL,
          "verbose completion log reports exit status: %s", m.last_log);
    keep_alive_free(ka);

    /* Invalid arguments and extreme intervals are rejected or saturated. */
    CHECK(keep_alive_new(NULL, 1, &io, 0) == NULL, "null command rejected by scheduler");
    CHECK(keep_alive_new("uptime", 0, &io, 0) == NULL, "zero interval rejected by scheduler");
    CHECK(keep_alive_new("uptime", 1, NULL, 0) == NULL, "null transport rejected");
    memset(&m, 0, sizeof(m));
    io = ka_mock_io(&m);
    ka = keep_alive_new("uptime", LLONG_MAX, &io, 0);
    CHECK(ka != NULL && keep_alive_interval(ka) == LLONG_MAX / 1000,
          "extreme interval saturates without overflow");
    keep_alive_free(ka);

    /* Optional verbose diagnostics use the log callback, silently by default. */
    memset(&m, 0, sizeof(m));
    io = ka_mock_io(&m);
    m.now = 0;
    ka = keep_alive_new("uptime", 1, &io, 1);
    m.now = 1000;
    keep_alive_poll(ka);
    CHECK(m.log_count == 1 && strstr(m.last_log, "keep-alive:") == m.last_log,
          "verbose diagnostic: %s", m.last_log);
    keep_alive_free(ka);
}

/* ---------- native keep-alive: CLI behaviour ---------- */
static void test_keep_alive_cli(void)
{
    char *out = NULL;
    char *help_long[] = { (char *)"./gshell", "--keep-alive", "10m", "--help", NULL };
    CHECK(capture_output(help_long, &out) == 0 && strstr(out, "keep the session alive") != NULL,
          "--keep-alive accepts an interval: %s", out ? out : "");
    free(out);
    char *help_short[] = { (char *)"./gshell", "-k", "30", "--help", NULL };
    CHECK(capture_output(help_short, &out) == 0 && strstr(out, "keep the session alive") != NULL,
          "-k accepts an interval: %s", out ? out : "");
    free(out);
    char *help_eq[] = { (char *)"./gshell", "--keep-alive=1h", "--help", NULL };
    CHECK(capture_output(help_eq, &out) == 0, "--keep-alive=1h: %s", out ? out : "");
    free(out);

    char *bad[] = { (char *)"./gshell", "-k", "bogus", NULL };
    CHECK(capture_output(bad, &out) == 1 && strstr(out, "invalid interval") != NULL,
          "invalid CLI interval: %s", out ? out : "");
    free(out);
    char *missing[] = { (char *)"./gshell", "-k", NULL };
    CHECK(capture_output(missing, &out) == 1 && strstr(out, "flag needs an argument: -k") != NULL,
          "missing CLI interval: %s", out ? out : "");
    free(out);
    char *zero[] = { (char *)"./gshell", "--keep-alive", "0", NULL };
    CHECK(capture_output(zero, &out) == 1 && strstr(out, "greater than zero") != NULL,
          "zero CLI interval: %s", out ? out : "");
    free(out);
    char *complete[] = { (char *)"./gshell", "__complete", "--keep", NULL };
    CHECK(capture_output(complete, &out) == 0 && strstr(out, "--keep-alive") != NULL,
          "completion includes --keep-alive: %s", out ? out : "");
    free(out);
}

static void test_port_forward_spec(void)
{
    int l = 0, r = 0;
    CHECK(port_forward_parse_spec("8000", &l, &r) == 0 && l == 8000 && r == 8000,
          "single-port forwarding spec");
    CHECK(port_forward_parse_spec("3000:8000", &l, &r) == 0 && l == 3000 && r == 8000,
          "two-port forwarding spec");
    CHECK(port_forward_parse_spec("65535:1", &l, &r) == 0 && l == 65535 && r == 1,
          "port boundary values");
    const char *bad[] = { "", " ", "abc", "0", "65536", "-1", "+1", "1:", ":1",
                          "1:2:3", "1:0", "1:65536", "1.2", "8000:abc", "8000 " };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        CHECK(port_forward_parse_spec(bad[i], &l, &r) != 0, "invalid spec accepted: \"%s\"", bad[i]);
    CHECK(port_forward_parse_spec(NULL, &l, &r) != 0, "NULL spec accepted");
    CHECK(port_forward_parse_spec("1", NULL, &r) != 0, "NULL out parameter accepted");
}

static int pf_free_port(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) { close(fd); return -1; }
    socklen_t n = sizeof(a);
    getsockname(fd, (struct sockaddr *)&a, &n);
    int port = ntohs(a.sin_port);
    close(fd);
    return port;
}

/* The CLI and the in-session command use this one parser for every form. */
static void test_port_forward_specs(void)
{
    PortForwardSpec s[GS_PF_MAX_LISTENERS];
    size_t n = 0;

    struct {
        const char *text;
        size_t want;
        int lp[4];
        int rp[4];
    } good[] = {
        { "8000", 1, { 8000 }, { 8000 } },
        { "3000:8000", 1, { 3000 }, { 8000 } },
        { "8080:6077,8081:6078", 2, { 8080, 8081 }, { 6077, 6078 } },
        { "8080:6077, 8081:6078", 2, { 8080, 8081 }, { 6077, 6078 } },
        { "8080:6077 ,8081:6078", 2, { 8080, 8081 }, { 6077, 6078 } },
        { "8080:6077 8081:6078", 2, { 8080, 8081 }, { 6077, 6078 } },
        { "2244,2243,2255", 3, { 2244, 2243, 2255 }, { 2244, 2243, 2255 } },
        { "2244 2243 2255", 3, { 2244, 2243, 2255 }, { 2244, 2243, 2255 } },
        { "2244, 8080:6077, 2255 8081:6078", 4,
          { 2244, 8080, 2255, 8081 }, { 2244, 6077, 2255, 6078 } },
        { "  65535  ", 1, { 65535 }, { 65535 } },
    };
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        n = 999;
        CHECK(port_forward_parse_specs(good[i].text, s, GS_PF_MAX_LISTENERS, &n) == 0 &&
              n == good[i].want, "parse specs \"%s\": n=%zu (%s)", good[i].text, n, gs_error());
        if (n == good[i].want) {
            for (size_t j = 0; j < n; j++)
                CHECK(s[j].local_port == good[i].lp[j] && s[j].remote_port == good[i].rp[j],
                      "spec %zu of \"%s\": %d:%d", j, good[i].text,
                      s[j].local_port, s[j].remote_port);
        }
    }

    const char *bad[] = {
        "", " ", "\t", "0", "65536", "abc", "8080:", ":6077", "8080:6077:9000",
        "8080,,6077", "8080,", ",8080", "8080, ", "8080  ,  ", "8080:0", "1:65536",
        "8080 8080", "8080,8080", "1:2 1:3", "-1", "80a", "8080;8081"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        n = 999;
        CHECK(port_forward_parse_specs(bad[i], s, GS_PF_MAX_LISTENERS, &n) != 0 && n == 0,
              "invalid specs accepted: \"%s\"", bad[i]);
    }

    /* At the maximum the parser succeeds; one more is rejected up front. */
    char text[512];
    size_t off = 0;
    for (int i = 0; i < GS_PF_MAX_LISTENERS; i++)
        off += (size_t)snprintf(text + off, sizeof(text) - off, "%s%d", i ? "," : "", 3000 + i);
    n = 0;
    CHECK(port_forward_parse_specs(text, s, GS_PF_MAX_LISTENERS, &n) == 0 &&
          n == GS_PF_MAX_LISTENERS, "maximum listeners: n=%zu (%s)", n, gs_error());
    off += (size_t)snprintf(text + off, sizeof(text) - off, ",3016");
    n = 999;
    CHECK(port_forward_parse_specs(text, s, GS_PF_MAX_LISTENERS, &n) != 0 && n == 0 &&
          strstr(gs_error(), "too many") != NULL, "over maximum listeners: %s", gs_error());
    CHECK(port_forward_parse_specs("8000", NULL, GS_PF_MAX_LISTENERS, &n) != 0,
          "NULL spec array accepted");
    CHECK(port_forward_parse_specs("8000", s, GS_PF_MAX_LISTENERS, NULL) != 0,
          "NULL count accepted");
}

/* add_many() prepares every listener before committing any of them.  A
 * session pointer is never dereferenced here (no channels exist yet). */
static void test_port_forward_add_many(void)
{
    SSHClient ssh;
    memset(&ssh, 0, sizeof(ssh));
    ssh.session = (LIBSSH2_SESSION *)(uintptr_t)0x1;
    PortForwardManager *pf = port_forward_manager_new(&ssh);
    CHECK(pf != NULL, "manager for atomic test");
    if (!pf) return;

    int p1 = pf_free_port(), p2 = pf_free_port(), busy = pf_free_port();
    CHECK(p1 > 0 && p2 > 0 && busy > 0 && p1 != p2 && p1 != busy && p2 != busy,
          "atomic test ports");
    int held = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((unsigned short)busy);
    CHECK(held >= 0 && bind(held, (struct sockaddr *)&a, sizeof(a)) == 0 &&
          listen(held, 4) == 0, "hold busy port");

    PortForwardSpec ok[2] = { { p1, 1 }, { p2, 2 } };
    CHECK(port_forward_add_many(pf, ok, 2) == 0, "atomic add two: %s", gs_error());
    CHECK(port_forward_count(pf) == 2, "two listeners committed");

    PortForwardSpec dup[2] = { { pf_free_port(), 1 }, { p1, 2 } };
    CHECK(port_forward_add_many(pf, dup, 2) != 0 && port_forward_count(pf) == 2,
          "duplicate against active listener rejected atomically");
    PortForwardSpec in_batch[2] = { { pf_free_port(), 1 }, { pf_free_port(), 1 } };
    in_batch[1].local_port = in_batch[0].local_port;
    CHECK(port_forward_add_many(pf, in_batch, 2) != 0 && port_forward_count(pf) == 2,
          "duplicate inside batch rejected atomically");

    PortForwardManager *fresh = port_forward_manager_new(&ssh);
    CHECK(fresh != NULL, "fresh manager");
    if (fresh) {
        PortForwardSpec partial[2] = { { pf_free_port(), 1 }, { busy, 1 } };
        CHECK(port_forward_add_many(fresh, partial, 2) != 0 &&
              strstr(gs_error(), "127.0.0.1") != NULL, "busy port reported: %s", gs_error());
        CHECK(port_forward_count(fresh) == 0, "no partial listeners after bind failure");
        port_forward_manager_free(fresh);
    }
    CHECK(port_forward_add_many(pf, ok, 2) != 0 && port_forward_count(pf) == 2,
          "duplicate batch leaves existing forwards intact");
    port_forward_manager_free(pf);
    close(held);
}

int main(void)
{
    setenv("NO_COLOR", "1", 1);
    test_project_validation();
    test_json();
    test_crypto();
    test_shell_quoting();
    test_paths();
    test_config_and_credentials();
    test_accounts();
    test_account_resolution();
    test_keys();
    test_http_transport();
    test_retry_core();
    test_http_retry();
    test_retry_state();
    test_http_retry_state();
    test_result_and_ui();
    test_cli_output();
    test_keep_alive_interval();
    test_keep_alive_config();
    test_keep_alive_scheduler();
    test_keep_alive_cli();
    test_port_forward_spec();
    test_port_forward_specs();
    test_port_forward_add_many();

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}

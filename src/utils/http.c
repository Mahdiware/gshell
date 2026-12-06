#include "http.h"

#include "util.h"

#include <curl/curl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static size_t write_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
    HttpResult *r = userdata;
    size_t n = size * nmemb;
    char *p = realloc(r->body, r->len + n + 1);
    if (!p) return 0;
    r->body = p;
    memcpy(r->body + r->len, ptr, n);
    r->len += n;
    r->body[r->len] = '\0';
    return n;
}

static size_t header_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
    HttpResult *r = userdata;
    size_t n = size * nmemb;
    if (n > 13 && strncasecmp(ptr, "Retry-After:", 12) == 0) {
        char value[128];
        size_t v = 0;
        const char *p = ptr + 12;
        while (*p == ' ' || *p == '\t') p++;
        while (*p && *p != '\r' && *p != '\n' && v + 1 < sizeof(value)) value[v++] = *p++;
        value[v] = '\0';
        r->retry_after_sec = gs_retry_after_seconds(value, time(NULL));
    }
    return n;
}

static void curl_ready_once(void)
{
    static int curl_ready = 0;
    if (!curl_ready) {
        if (curl_global_init(CURL_GLOBAL_DEFAULT) != 0)
            gs_error_set("failed to initialize HTTP library");
        curl_ready = 1;
    }
}

/* One libcurl attempt. Returns 0 when an HTTP response was received (even if
 * its status is an error) and -1 for a transport failure. */
static int perform_once(const char *url, const char *method, const char *body,
                        const char *const *extra_headers, int timeout_sec,
                        HttpResult *out, RetryEvent *event)
{
    /* The same HttpResult is reused across retry attempts: release a body
     * from a previous attempt before a fresh memset (otherwise each retry
     * leaks its response buffer). */
    http_result_free(out);
    memset(out, 0, sizeof(*out));
    memset(event, 0, sizeof(*event));

    CURL *curl = curl_easy_init();
    if (!curl) { gs_error_set("failed to initialize HTTP client"); return -1; }

    char errbuf[CURL_ERROR_SIZE] = "";
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, out);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_cb);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, out);
    curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
    /* Cloud Shell expects this User-Agent and gzip support (responses are
     * decompressed transparently). */
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "Go-http-client/1.1");
    curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "gzip");

    /* Certificate verification stays ENABLED. We never turn it off to hide a
     * handshake error. The system CA bundle (or CURL_CA_BUNDLE) is used. */
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    /* A fresh connection per attempt avoids reusing a stale TLS session. */
    curl_easy_setopt(curl, CURLOPT_FRESH_CONNECT, 1L);
    curl_easy_setopt(curl, CURLOPT_FORBID_REUSE, 1L);

    if (timeout_sec > 0) {
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long)timeout_sec);
        long connect = timeout_sec < 10 ? timeout_sec : 10;
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, connect);
    }

    struct curl_slist *headers = NULL;
    /* Suppress libcurl's default wildcard Accept header. */
    headers = curl_slist_append(headers, "Accept:");
    if (extra_headers)
        for (const char *const *h = extra_headers; *h; h++)
            headers = curl_slist_append(headers, *h);
    if (headers) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);

    if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body ? body : "");
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)(body ? strlen(body) : 0));
        if (strcmp(method, "POST") != 0)
            curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method);
    } else if (strcmp(method, "HEAD") == 0) {
        curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    }

    CURLcode rc = curl_easy_perform(curl);
    if (rc != CURLE_OK) {
        event->curl_code = (int)rc;
        event->net_class = gs_net_class_from_curl((int)rc, errbuf);
        const char *raw = errbuf[0] ? errbuf : curl_easy_strerror(rc);
        snprintf(event->lowlevel, sizeof(event->lowlevel), "%.*s",
                 (int)(strlen(raw) < sizeof(event->lowlevel) - 1 ?
                       strlen(raw) : sizeof(event->lowlevel) - 1), raw);
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        http_result_free(out);
        return -1;
    }
    long http_status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_status);
    out->status = (int)http_status;
    if (!out->body) out->body = gs_strdup("");
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return 0;
}

typedef struct {
    const char *url;
    const char *method;
    const char *body;
    const char *const *extra_headers;
    int timeout_sec;
    HttpResult *out;
} HttpAttemptCtx;

/* One attempt of the shared retry loop.  An HTTP response below 400 succeeds;
 * everything else is classified by gs_retry_decide(). */
static int http_attempt(void *ctx, RetryEvent *event)
{
    HttpAttemptCtx *a = ctx;
    int rc = perform_once(a->url, a->method, a->body, a->extra_headers,
                          a->timeout_sec, a->out, event);
    if (rc != 0) return -1; /* perform_once() filled the transport event */

    event->http_status = a->out->status;
    event->retry_after_sec = (int)a->out->retry_after_sec;
    size_t n = strlen(a->out->body ? a->out->body : "");
    snprintf(event->lowlevel, sizeof(event->lowlevel), "%.*s",
             (int)(n < 200 ? n : 200), a->out->body ? a->out->body : "");
    return a->out->status < 400 ? 0 : -1;
}

int gs_http_request_with_options(const char *url, const char *method, const char *body,
                                 const char *const *extra_headers, int timeout_sec,
                                 const HttpOptions *opts, HttpResult *out)
{
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    curl_ready_once();

    RetryState local;
    RetryState *state = opts && opts->state ? opts->state : &local;
    if (state == &local)
        gs_retry_state_init(&local, opts && opts->policy ? opts->policy : NULL);

    HttpAttemptCtx ctx = { url, method, body, extra_headers, timeout_sec, out };
    RetryEvent last;
    int rc = gs_retry_run(state, http_attempt, &ctx,
                          opts ? opts->progress : NULL,
                          opts ? opts->progress_ctx : NULL, &last);
    if (rc == 0) return 0;

    char detail[1024];
    snprintf(detail, sizeof(detail), "%s", gs_retry_detail(&last));
    if (last.http_status)
        gs_error_set("HTTP %d after %d attempt(s): %s", last.http_status,
                     state->attempts, detail);
    else if (last.net_class == GS_NET_TLS_VERIFY)
        gs_error_set("TLS certificate verification failed after %d attempt(s): %s",
                     state->attempts, detail);
    else
        gs_error_set("%s after %d attempt(s): %s",
                     gs_retry_reason(&last), state->attempts, detail);
    /* Keep the final response available to callers that need its status/body. */
    return -1;
}

int gs_http_request(const char *url, const char *method, const char *body,
                    const char *const *extra_headers, int timeout_sec, HttpResult *out)
{
    return gs_http_request_with_options(url, method, body, extra_headers, timeout_sec, NULL, out);
}

const char *gs_http_status_text(int status)
{
    switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 504: return "Gateway Timeout";
    default: return "";
    }
}

void http_result_free(HttpResult *r)
{
    if (!r) return;
    free(r->body);
    r->body = NULL;
    r->len = 0;
    r->status = 0;
    r->retry_after_sec = 0;
}

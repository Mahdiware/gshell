#include "http.h"

#include "util.h"

#include <curl/curl.h>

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

int gs_http_request(const char *url, const char *method, const char *body,
                    const char *const *extra_headers, int timeout_sec, HttpResult *out)
{
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    static int curl_ready = 0;
    if (!curl_ready) {
        if (curl_global_init(CURL_GLOBAL_DEFAULT) != 0) {
            gs_error_set("failed to initialize HTTP library");
            return -1;
        }
        curl_ready = 1;
    }
    CURL *curl = curl_easy_init();
    if (!curl) { gs_error_set("failed to initialize HTTP client"); return -1; }

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, out);
    /* Cloud Shell expects this User-Agent and gzip support (responses are
     * decompressed transparently). */
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "Go-http-client/1.1");
    curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "gzip");
    if (timeout_sec > 0) curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long)timeout_sec);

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
        gs_error_set("%s", curl_easy_strerror(rc));
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        return -1;
    }
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &out->status);
    if (!out->body) out->body = gs_strdup("");
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return 0;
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
    free(r->body);
    r->body = NULL;
    r->len = 0;
    r->status = 0;
}

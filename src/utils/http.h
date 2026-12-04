#ifndef GS_HTTP_H
#define GS_HTTP_H

#include "gshell.h"
#include "retry.h"

typedef struct {
    int status;    /* HTTP status code, 0 if the request never completed */
    char *body;    /* NUL-terminated response body */
    size_t len;
    long retry_after_sec; /* Retry-After header, 0 when absent */
} HttpResult;

/*
 * Optional per-request retry behaviour.  All fields may be NULL / zero.
 * `progress` is called after each failed attempt that will be retried.  When
 * `state` is shared between requests, `attempt` is the global attempt number.
 */
typedef struct {
    const RetryPolicy *policy;  /* NULL => gs_retry_default_policy() */
    RetryState *state;          /* optional shared budget/display counter */
    GsRetryProgress progress;   /* called once before each retry backoff */
    void *progress_ctx;
    int verbose;                /* include low-level libcurl detail in errors */
} HttpOptions;

/*
 * Perform an HTTP request with libcurl, retrying transient failures with
 * bounded exponential backoff and jitter.  Certificate verification failures
 * and permission errors are never retried.  extra_headers is a NULL-terminated
 * array of raw header lines (may be NULL).  timeout_sec of 0 means no timeout.
 * On failure returns -1 and sets gs_error(); on success returns 0 and fills out.
 */
int gs_http_request_with_options(const char *url, const char *method, const char *body,
                                 const char *const *extra_headers, int timeout_sec,
                                 const HttpOptions *opts, HttpResult *out);

/* Convenience wrapper with the default policy and no progress callback. */
int gs_http_request(const char *url, const char *method, const char *body,
                    const char *const *extra_headers, int timeout_sec, HttpResult *out);

void http_result_free(HttpResult *r);
/* Standard HTTP reason phrase ("Bad Request" for 400); "" when unknown. */
const char *gs_http_status_text(int status);

#endif /* GS_HTTP_H */

#ifndef GS_HTTP_H
#define GS_HTTP_H

#include "gshell.h"

typedef struct {
    int status;    /* HTTP status code, 0 if the request never completed */
    char *body;    /* NUL-terminated response body */
    size_t len;
} HttpResult;

/*
 * Perform an HTTP request with libcurl.  extra_headers is a NULL-terminated
 * array of raw header lines (may be NULL).  timeout_sec of 0 means no timeout.
 * On transport failure returns -1 and sets gs_error().
 */
int gs_http_request(const char *url, const char *method, const char *body,
                    const char *const *extra_headers, int timeout_sec, HttpResult *out);
void http_result_free(HttpResult *r);
/* Standard HTTP reason phrase ("Bad Request" for 400); "" when unknown. */
const char *gs_http_status_text(int status);

#endif /* GS_HTTP_H */

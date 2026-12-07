#include "retry.h"

#include <curl/curl.h>
#include <ctype.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

RetryPolicy gs_retry_default_policy(void)
{
    RetryPolicy p;
    p.max_attempts = 5;
    p.base_delay_ms = 1000;
    p.max_delay_ms = 8000;
    p.jitter_percent = 20;
    p.max_retry_after_sec = 30;
    return p;
}

void gs_retry_state_init(RetryState *state, const RetryPolicy *policy)
{
    if (!state) return;
    memset(state, 0, sizeof(*state));
    state->policy = policy ? *policy : gs_retry_default_policy();
}

void gs_retry_state_set_policy(RetryState *state, const RetryPolicy *policy)
{
    if (state && policy) state->policy = *policy;
}

GsNetClass gs_net_class_from_curl(int code, const char *error_buffer)
{
    (void)error_buffer; /* kept for API stability / future heuristics */
    /* Certificate verification failures are permanent. Never retry them and
     * never disable verification to make them go away. */
    if (code == CURLE_PEER_FAILED_VERIFICATION || code == CURLE_SSL_CACERT_BADFILE ||
        code == CURLE_SSL_ISSUER_ERROR || code == CURLE_SSL_INVALIDCERTSTATUS ||
        code == CURLE_SSL_PINNEDPUBKEYNOTMATCH || code == CURLE_SSL_CRL_BADFILE ||
        code == CURLE_SSL_CLIENTCERT)
        return GS_NET_TLS_VERIFY;

    switch (code) {
    case CURLE_COULDNT_RESOLVE_HOST:
    case CURLE_COULDNT_RESOLVE_PROXY:
        return GS_NET_DNS;
    case CURLE_COULDNT_CONNECT:
    case CURLE_PROXY:
        return GS_NET_CONNECT;
    case CURLE_SSL_CONNECT_ERROR:
        return GS_NET_TLS_HANDSHAKE;
    case CURLE_OPERATION_TIMEDOUT:
    case CURLE_FTP_ACCEPT_TIMEOUT:
        return GS_NET_TIMEOUT;
    case CURLE_RECV_ERROR:
    case CURLE_SEND_ERROR:
    case CURLE_HTTP2_STREAM:
    case CURLE_HTTP2:
    case CURLE_GOT_NOTHING:
    case CURLE_SSL_SHUTDOWN_FAILED:
        return GS_NET_RESET;
    case CURLE_PARTIAL_FILE:
    case CURLE_AGAIN:
    case CURLE_UNRECOVERABLE_POLL:
        return GS_NET_OTHER_TRANSIENT;
    case CURLE_OK:
        return GS_NET_NONE;
    default:
        return GS_NET_PERMANENT;
    }
}

GsRetryDecision gs_retry_decide(const RetryPolicy *policy, const RetryEvent *event)
{
    if (!policy || !event || policy->max_attempts <= 1) return GS_RETRY_STOP;

    if (event->net_class != GS_NET_NONE) {
        switch (event->net_class) {
        case GS_NET_DNS:
        case GS_NET_CONNECT:
        case GS_NET_TLS_HANDSHAKE:
        case GS_NET_TIMEOUT:
        case GS_NET_RESET:
        case GS_NET_OTHER_TRANSIENT:
            return GS_RETRY_RETRY;
        case GS_NET_TLS_VERIFY:
        case GS_NET_PERMANENT:
        default:
            return GS_RETRY_STOP;
        }
    }

    switch (event->http_status) {
    case 408: /* Request Timeout */
    case 429: /* Too Many Requests */
    case 500: /* Internal Server Error */
    case 502: /* Bad Gateway */
    case 503: /* Service Unavailable */
    case 504: /* Gateway Timeout */
        return GS_RETRY_RETRY;
    case 401: /* expired / invalid credentials: refresh once, then retry */
        return GS_RETRY_REFRESH;
    case 403: /* permission errors are permanent */
    default:
        return GS_RETRY_STOP;
    }
}

long gs_retry_delay_ms(const RetryPolicy *policy, int attempt, int retry_after_sec)
{
    if (!policy) return 0;
    long delay = policy->base_delay_ms;
    /* attempt 1 failed -> base; attempt 2 failed -> 2*base; ... */
    for (int i = 1; i < attempt && delay < policy->max_delay_ms; i++) {
        if (delay > policy->max_delay_ms / 2) { delay = policy->max_delay_ms; break; }
        delay *= 2;
    }
    if (delay > policy->max_delay_ms) delay = policy->max_delay_ms;
    if (delay < 0) delay = 0;

    if (retry_after_sec > 0) {
        long cap = (long)policy->max_retry_after_sec * 1000L;
        long server = (long)retry_after_sec * 1000L;
        delay = (cap > 0 && server > cap) ? cap : server;
    }

    if (policy->jitter_percent > 0 && delay > 0) {
        int span = policy->jitter_percent;
        /* rand_r keeps this deterministic per process and thread-safe enough
         * for a CLI; no synchronized retry storms across independent runs. */
        unsigned int seed = (unsigned int)(time(NULL) ^ (getpid() << 16));
        int j = (int)(rand_r(&seed) % (unsigned)(2 * span + 1)) - span;
        delay += delay * j / 100;
        if (delay < 0) delay = 0;
    }
    return delay;
}

int gs_retry_run(RetryState *state, GsRetryAttempt attempt, void *attempt_ctx,
                 GsRetryProgress progress, void *progress_ctx,
                 RetryEvent *last_event)
{
    if (!state || !attempt) return -1;
    if (last_event) memset(last_event, 0, sizeof(*last_event));

    /* Each operation gets its own budget, but the display counter is global. */
    state->attempts = 0;
    for (;;) {
        RetryEvent event;
        memset(&event, 0, sizeof(event));
        state->attempts++;
        state->total_attempts++;

        if (attempt(attempt_ctx, &event) == 0) return 0;
        if (last_event) *last_event = event;

        GsRetryDecision decision = gs_retry_decide(&state->policy, &event);
        if (decision != GS_RETRY_RETRY ||
            state->attempts >= state->policy.max_attempts)
            return -1;

        long delay = gs_retry_delay_ms(&state->policy, state->attempts,
                                       event.retry_after_sec);
        state->retries++;
        if (progress)
            progress(state->total_attempts, &event, delay, progress_ctx);

        /* Sleep in small slices so a signal can interrupt a long Retry-After. */
        long remaining = delay;
        while (remaining > 0) {
            long slice = remaining > 1000 ? 1000 : remaining;
            usleep((useconds_t)slice * 1000);
            remaining -= slice;
        }
    }
}

void gs_retry_status(char *buf, size_t cap, int attempt, long delay_ms)
{
    if (!buf || cap == 0) return;
    int sec = (int)((delay_ms + 500) / 1000);
    if (sec < 1) sec = 1;
    snprintf(buf, cap, "retrying in %ds (attempt %d)", sec, attempt);
}

const char *gs_retry_reason(const RetryEvent *event)
{
    if (!event) return "unknown error";
    if (event->net_class != GS_NET_NONE) {
        switch (event->net_class) {
        case GS_NET_DNS: return "DNS resolution failed";
        case GS_NET_CONNECT: return "connection failed";
        case GS_NET_TLS_HANDSHAKE: return "SSL connection error";
        case GS_NET_TIMEOUT: return "request timed out";
        case GS_NET_RESET: return "connection was reset";
        case GS_NET_OTHER_TRANSIENT: return "network error";
        case GS_NET_TLS_VERIFY: return "TLS certificate verification failed";
        default: return "connection error";
        }
    }
    switch (event->http_status) {
    case 401: return "authentication expired";
    case 403: return "permission denied";
    case 404: return "resource not found";
    case 408: return "request timed out";
    case 429: return "rate limited (HTTP 429)";
    case 500: return "server error (HTTP 500)";
    case 502: return "server error (HTTP 502)";
    case 503: return "server unavailable (HTTP 503)";
    case 504: return "server error (HTTP 504)";
    default: return "HTTP error";
    }
}

const char *gs_retry_detail(const RetryEvent *event)
{
    static char detail[640];
    if (!event) return "";
    const char *base = event->lowlevel;
    if (!base || !*base) base = gs_retry_reason(event);
    if (event->net_class == GS_NET_NONE && event->http_status)
        snprintf(detail, sizeof(detail), "HTTP %d: %s", event->http_status, base);
    else
        snprintf(detail, sizeof(detail), "%s", base);
    return detail;
}

long gs_retry_after_seconds(const char *header, time_t now)
{
    if (!header || !*header) return 0;
    const char *p = header;
    while (*p == ' ' || *p == '\t') p++;
    if (*p >= '0' && *p <= '9') {
        char *end = NULL;
        long v = strtol(p, &end, 10);
        while (*end == ' ' || *end == '\t') end++;
        if (*end == '\0' || *end == ',') return v > 0 ? v : 0;
    }
    /* HTTP-date, e.g. Wed, 21 Oct 2015 07:28:00 GMT */
    time_t then = curl_getdate(p, NULL);
    if (then <= 0) return 0;
    long delta = (long)(then - now);
    return delta > 0 ? delta : 0;
}

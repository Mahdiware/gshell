#ifndef GS_RETRY_H
#define GS_RETRY_H

#include "gshell.h"

/*
 * Centralized transient-failure policy for all HTTPS traffic in gshell.
 *
 * The classification helpers are deliberately transport-agnostic so they can
 * be unit tested without a network.  gs_http_request() maps libcurl codes to
 * GsNetClass; callers never have to decide whether an error is retryable.
 */

typedef enum {
    GS_NET_NONE = 0,
    GS_NET_DNS,             /* temporary name resolution failure */
    GS_NET_CONNECT,         /* refused / unreachable / reset while connecting */
    GS_NET_TLS_HANDSHAKE,   /* CURLE_SSL_CONNECT_ERROR: retryable */
    GS_NET_TIMEOUT,         /* connect or overall timeout */
    GS_NET_RESET,           /* reset while sending or receiving */
    GS_NET_OTHER_TRANSIENT, /* other recoverable I/O error */
    GS_NET_TLS_VERIFY,      /* certificate/hostname mismatch: NEVER retry */
    GS_NET_PERMANENT        /* malformed URL, bad options, etc. */
} GsNetClass;

typedef enum {
    GS_RETRY_STOP = 0,
    GS_RETRY_RETRY,
    GS_RETRY_REFRESH  /* credentials must be refreshed before retrying */
} GsRetryDecision;

typedef struct {
    int max_attempts;        /* total attempts, including the first (default 5) */
    int base_delay_ms;       /* delay before attempt 2 (default 1000) */
    int max_delay_ms;        /* cap on exponential delay (default 8000) */
    int jitter_percent;      /* +/- random jitter (default 20) */
    int max_retry_after_sec; /* upper bound for a server Retry-After (default 30) */
} RetryPolicy;

typedef struct {
    GsNetClass net_class;   /* GS_NET_NONE when the request completed over HTTP */
    int curl_code;          /* CURLcode, or 0 */
    int http_status;        /* 0 when no HTTP response was received */
    int retry_after_sec;    /* from Retry-After, or 0 */
    char lowlevel[256];     /* libcurl error buffer / server body excerpt */
} RetryEvent;

/*
 * One retry budget for a whole connection operation.  gs_retry_run() resets
 * the per-operation attempt count on each call but keeps total_attempts and
 * retries monotonically increasing, so a progress line never shows the
 * counter jumping back to 1 when the flow moves to another internal stage.
 */
typedef struct {
    RetryPolicy policy;
    int attempts;        /* attempts in the current operation */
    int total_attempts;  /* attempts across all operations (display counter) */
    int retries;         /* retries across all operations */
} RetryState;

/* Default policy: 5 attempts, delays 0/1/2/4/8 seconds +/- jitter. */
RetryPolicy gs_retry_default_policy(void);

/* Initialize a state.  A NULL policy means gs_retry_default_policy(). */
void gs_retry_state_init(RetryState *state, const RetryPolicy *policy);
/* Replace the budget without resetting the accumulated counters. */
void gs_retry_state_set_policy(RetryState *state, const RetryPolicy *policy);

/* Map libcurl CURLcode to a retry class (defined in retry.c). */
GsNetClass gs_net_class_from_curl(int curl_code, const char *error_buffer);

/* Decide what to do after a failed attempt. Never retries certificate
 * verification failures, 4xx errors (except 401 after a refresh), or
 * permanent transport errors. */
GsRetryDecision gs_retry_decide(const RetryPolicy *policy, const RetryEvent *event);

/* Exponential delay in milliseconds for the failure after `attempt`
 * (1-based), optionally overridden by Retry-After from the server. */
long gs_retry_delay_ms(const RetryPolicy *policy, int attempt, int retry_after_sec);

typedef int (*GsRetryAttempt)(void *ctx, RetryEvent *event);
typedef void (*GsRetryProgress)(int attempt, const RetryEvent *event,
                                long delay_ms, void *ctx);

/* The single retry loop used by HTTP and SSH.  `attempt` returns 0 on success
 * and -1 on failure after filling `event`.  `progress` (if set) is called
 * once before each bounded backoff sleep, with the *global* attempt number.
 * Returns 0 on success, -1 on exhausted/permanent failure.  The final event
 * is copied to `last_event` when non-NULL. */
int gs_retry_run(RetryState *state, GsRetryAttempt attempt, void *attempt_ctx,
                 GsRetryProgress progress, void *progress_ctx,
                 RetryEvent *last_event);

/* Format the shared "retrying in Ns (attempt M)" progress suffix. */
void gs_retry_status(char *buf, size_t cap, int attempt, long delay_ms);

/* Short, user-facing description of a failure for progress messages. */
const char *gs_retry_reason(const RetryEvent *event);

/* Detailed, low-level description (curl error buffer included). */
const char *gs_retry_detail(const RetryEvent *event);

/* Parse a Retry-After header (delta-seconds or HTTP-date). Returns seconds
 * until the indicated time (at least 0), or 0 when absent/unparseable. */
long gs_retry_after_seconds(const char *header, time_t now);

#endif /* GS_RETRY_H */

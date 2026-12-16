#ifndef GS_CLOUD_H
#define GS_CLOUD_H

#include "../auth/accounts.h"
#include "../terminal/ui.h"
#include "../utils/retry.h"
#include "../utils/util.h"

#define CLOUDSHELL_BASE "https://cloudshell.googleapis.com/v1"
#define DEFAULT_ENVIRONMENT "users/me/environments/default"

/* Separate timeouts for the different phases of session initialization. */
#define CLOUDSHELL_API_TIMEOUT_SECONDS 15
#define CLOUDSHELL_STARTUP_TIMEOUT_SECONDS 180
#define CLOUDSHELL_OP_TIMEOUT_SECONDS 600

typedef struct {
    char *name;
    char *state;
    char *ssh_host;
    char *ssh_username;
    int ssh_port;
    StrVec public_keys;
} Environment;

typedef struct {
    char *name;
    int done;
    int has_error;
    int error_code;
    char *error_message;
    char *error_reason;
    char *metadata_state; /* StartEnvironmentMetadata.state, when present */
} Operation;

typedef struct {
    char *host;
    int port;
    char *username;
    char *key_path;
} ConnectionInfo;

typedef struct {
    Token token;
    UI *ui;          /* optional: progress messages for retries and startup */
    RetryState *retry; /* optional: retry budget shared across stages */
    Step *step;      /* the one progress line that owns retry status */
    int quiet_retries; /* suppress status during internal LRO polling */
} CloudClient;

void environment_free(Environment *e);
void operation_free(Operation *o);
void connection_free(ConnectionInfo *c);

int cloud_client_init(CloudClient *c);
void cloud_client_free(CloudClient *c);

/* The account email embedded in the environment resource name. */
char *environment_account(const Environment *e);
/* Verify that an environment returned by the API belongs to `email`.  An
 * environment that does not report a concrete account is unverifiable, not
 * a mismatch (the API sometimes answers with "users/me/...").  Returns -1
 * with gs_error() set only on a confirmed mismatch. */
int cloud_environment_account_check(const Environment *e, const char *email);

int cloud_get_environment(CloudClient *c, Environment *out);
int cloud_add_public_key(CloudClient *c, const char *public_key, Operation *out);
int cloud_start_environment(CloudClient *c, const char *access_token, Operation *out);
int cloud_authorize_environment(CloudClient *c);
int cloud_wait_operation(CloudClient *c, const char *op_name);

/* Prepare a Cloud Shell session and return its connection details. */
int cloud_prepare(CloudClient *c, UI *ui, ConnectionInfo *out);

#endif /* GS_CLOUD_H */

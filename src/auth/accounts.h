#ifndef GS_ACCOUNTS_H
#define GS_ACCOUNTS_H

#include "storage.h"
#include "../terminal/ui.h"

typedef struct {
    char *client_id;
    char *client_secret;
    char *auth_url;
    char *token_url;
    char *redirect_url;
    char **scopes;
    int nscopes;
} OAuthConfig;

void oauth_config_init(OAuthConfig *c);
void oauth_config_free(OAuthConfig *c);

char *oauth_pkce_verifier(void);
char *oauth_pkce_challenge(const char *verifier);
/* Query string (without leading '?') with keys in lexicographic order. */
char *oauth_auth_query(const OAuthConfig *c, const char *state, const char *challenge);

int oauth_exchange(const OAuthConfig *c, const char *code, const char *verifier, Token *out);
int oauth_refresh(const OAuthConfig *c, const char *refresh_token, Token *out);
/* Revoke the account's refresh token (or access token as fallback).
 * Returns 0 when the token is gone or already invalid; -1 on transport or
 * server failure, with gs_error() describing the failure. */
int oauth_revoke(const Token *t);

/* Extract the email claim from an ID token (JWT), or NULL. */
char *oauth_email_from_id_token(const char *id_token);

/* The one authentication entry point: run the PKCE flow and return the token
 * and email without persisting them.  `gshell accounts add` is the only
 * command that registers the result. */
int auth_login_into(UI *u, Token *out, char **email);
/* Load the selected account's credentials, refreshing an expired token and
 * persisting the refreshed one. */
int auth_get_token(Token *out);
/* "Authorization: Bearer <token>" (malloc'd). */
char *auth_bearer_header(const Token *t);

/* Persistent registry of Google accounts.  The complete email address is the
 * unique account identifier; "default" and "active" are stored as such an
 * address.  Tokens live in one file per account so that removing an account
 * never touches another account's credentials. */
typedef struct {
    char **items;        /* canonical emails, default account first */
    size_t n;
    size_t cap;
    char *default_email;
    char *active_email;  /* process-local selection, never persisted */
    int load_err;        /* 0, GS_ERR_NO_CREDENTIALS, or -1 */
} Accounts;

#define GS_ACCOUNTS_NPOS ((size_t)-1)

void accounts_init(Accounts *a);
void accounts_free(Accounts *a);

/* ~/.config/gshell/accounts/ and its index/token files. */
char *accounts_dir(void);
char *accounts_index_path(void);
char *accounts_token_path(const char *email);

/* Load the index (migrating a legacy credentials.json on first use). */
int accounts_load(Accounts *a);
int accounts_save(const Accounts *a);

/* Process-wide registry used by auth_get_token() and friends. */
Accounts *accounts_current(void);
void accounts_reload(void);

/* Matching. Comparisons are case-insensitive; the canonical spelling from
 * the registry is always returned by callers. */
size_t accounts_find_exact(const Accounts *a, const char *email);
size_t accounts_match_prefix(const Accounts *a, const char *prefix,
                             size_t *out, size_t cap);

/* Interactive confirmation for an already registered account.  Returns 1 for
 * yes, 0 for no/EOF (nothing was changed), -1 for a read error. */
int accounts_confirm_replace(UI *u, const char *email);

/* Mutations. accounts_add refuses duplicates, accounts_ensure does not.
 * accounts_replace installs a new credential atomically for an existing
 * account without rewriting the index (default/active are preserved).
 * accounts_remove revokes first and only then deletes local data; on any
 * revocation or filesystem failure it leaves the account untouched. */
int accounts_add(Accounts *a, const Token *tok, const char *email);
int accounts_replace(Accounts *a, const Token *tok, const char *email);
int accounts_ensure(Accounts *a, const char *email);
int accounts_remove(Accounts *a, const char *email);
int accounts_set_default(Accounts *a, const char *email);
int accounts_set_active(Accounts *a, const char *email);

#endif /* GS_ACCOUNTS_H */

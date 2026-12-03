#ifndef GS_AUTH_OAUTH_H
#define GS_AUTH_OAUTH_H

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
int oauth_revoke(const Token *t);

/* Extract the email claim from an ID token (JWT), or NULL. */
char *oauth_email_from_id_token(const char *id_token);

/* High-level commands / token source equivalents. */
/* Run the PKCE flow and return the token and email without persisting them.
 * Account management decides whether/how to register the result. */
int auth_login_into(UI *u, Token *out, char **email);
int auth_login(UI *u);
int auth_logout(UI *u);
int auth_status(UI *u);
/* Load credentials and refresh them when expired; persists refreshed tokens. */
int auth_get_token(Token *out);
/* "Authorization: Bearer <token>" (malloc'd). */
char *auth_bearer_header(const Token *t);

#endif /* GS_AUTH_OAUTH_H */

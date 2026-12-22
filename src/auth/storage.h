#ifndef GS_AUTH_STORAGE_H
#define GS_AUTH_STORAGE_H

#include "gshell.h"

typedef struct {
    char *access_token;
    char *token_type;
    char *refresh_token;
    char *email;
    char *id_token;     /* in-memory only, never written to disk */
    time_t expiry;
    long expiry_nanos;
    long long expires_in;
    int has_expiry;
} Token;

void token_init(Token *t);
void token_free(Token *t);

/* $GSHELL_CONFIG, else $XDG_CONFIG_HOME/gshell, else ~/.config/gshell.
 * All configuration files (accounts, tokens, config.json, SSH keys) live
 * beneath this single root. */
char *auth_config_root(void);
char *auth_config_path(void);
/* Load the token file belonging to `email` (borrowed).  On success tok owns
 * all of its strings, including a copy of the account address.  Returns
 * GS_ERR_NO_CREDENTIALS when the file does not exist. */
int token_from_email(Token *tok, const char *email);
/* Load the selected account's token.  When `email` is non-NULL it receives a
 * malloc'd copy of the canonical address; the caller owns it. */
int auth_load_credentials(Token *tok, char **email);
/* Serialize a token as the JSON stored for one account (malloc'd). */
char *auth_serialize_token(const Token *t, const char *email);
int auth_save_token(const Token *tok, const char *email);

/* Token validity uses a 10-second expiry delta. */
int auth_token_valid(const Token *t);
/* Parse the "expiry" field in RFC3339Nano format. */
void auth_parse_expiry(Token *t, const char *s);
/* Fill a Token from a JSON object returned by the token endpoint. */
int auth_token_from_json(Token *t, const char *body);

#endif /* GS_AUTH_STORAGE_H */

#ifndef GS_ACCOUNTS_H
#define GS_ACCOUNTS_H

#include "storage.h"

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

/* Mutations. accounts_add refuses duplicates, accounts_ensure does not. */
int accounts_add(Accounts *a, const Token *tok, const char *email);
int accounts_ensure(Accounts *a, const char *email);
int accounts_remove(Accounts *a, const char *email);
int accounts_set_default(Accounts *a, const char *email);
int accounts_set_active(Accounts *a, const char *email);

#endif /* GS_ACCOUNTS_H */

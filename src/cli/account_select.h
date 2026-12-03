#ifndef GS_ACCOUNT_SELECT_H
#define GS_ACCOUNT_SELECT_H

#include <stddef.h>

/* Shared account-resolution layer.  Every command that needs a Google
 * account goes through account_resolve_any(); explicit flags win, then the
 * interactive selector, then the single-account shortcut, then an error.
 *
 * All functions return canonical registry emails (never a query spelling).
 * Returns 0 on success, GS_ERR_CANCELLED if the user cancels,
 * GS_ERR_NO_ACCOUNTS when nothing is registered, and -1 on error
 * (gs_error() is set). */

/* Exact (case-insensitive, whitespace-tolerant) lookup. Returns 1 and writes
 * a copy into *out_email when found, 0 otherwise. */
int account_find_by_email(const char *email, char **out_email);

/* All accounts whose address starts with query (case-insensitive). Returns
 * the number of matches and allocates that many canonical emails; free the
 * array with account_free_emails(). */
size_t account_find_by_prefix(const char *query, char ***out_emails);
void account_free_emails(char **emails, size_t n);

/* Canonical default account, or NULL when the registry is empty. */
const char *account_get_default(void);

/* Pick from all accounts: automatic with one, interactive with several,
 * GS_ERR_NO_ACCOUNTS with none. */
int account_pick(char **out_email);

/* Resolve an explicit email or email prefix. Exact addresses win; a unique
 * prefix is accepted directly; ambiguous prefixes open the selector. */
int account_resolve(const char *query, char **out_email);

/* Central entry point: query ? account_resolve() : account_pick(). */
int account_resolve_any(const char *query, char **out_email);

#endif /* GS_ACCOUNT_SELECT_H */

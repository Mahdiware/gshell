#ifndef GS_SELECTOR_H
#define GS_SELECTOR_H

#include "gshell.h"

/* GitHub CLI-like account picker. Writes the prompt to stdout.
 *
 * question:  text shown after "? " (e.g. "Choose Google account")
 * items:     complete account identifiers (emails)
 * n:         number of items
 * default_email: highlighted first (may be NULL)
 * out_index: index into items of the chosen entry
 *
 * Returns 0 on success, GS_ERR_CANCELLED when the user cancels, -1 on error. */
int ui_select(const char *question, char **items, size_t n,
              const char *default_email, int *out_index);

#endif /* GS_SELECTOR_H */

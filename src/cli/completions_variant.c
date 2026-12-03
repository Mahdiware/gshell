/*
 * --no-descriptions completion scripts differ from the default ones only by
 * using the hidden __completeNoDesc command in the generated request.
 * Derive that variant from the embedded templates so both stay byte-exact.
 */
#include "cli.h"

extern const char *gshell_completion_script(const char *shell);

char *gshell_completion_script_nodesc(const char *shell)
{
    const char *base = gshell_completion_script(shell);
    if (!base) return NULL;
    const char *needle = "__complete";
    const char *at = strstr(base, needle);
    if (!at) return gs_strdup(base);
    size_t prefix = (size_t)(at - base);
    size_t len = strlen(base);
    char *out = gs_malloc(len + 7); /* + len("NoDesc") + NUL */
    memcpy(out, base, prefix);
    memcpy(out + prefix, "__completeNoDesc", 16);
    memcpy(out + prefix + 16, at + 10, len - prefix - 10 + 1);
    return out;
}

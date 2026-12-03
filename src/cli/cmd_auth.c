#include "cli.h"

#include "../auth/oauth.h"

int cmd_auth_login(void)
{
    if (auth_login(&cli_ctx.ui) != 0) return -1;
    char *email = NULL;
    if (auth_email(&email) == 0 && email && *email)
        ui_successf(&cli_ctx.ui, "Authenticated as %s", email);
    else
        ui_successf(&cli_ctx.ui, "Authenticated");
    free(email);
    return 0;
}

int cmd_auth_logout(void) { return auth_logout(&cli_ctx.ui); }
int cmd_auth_status(void) { return auth_status(&cli_ctx.ui); }

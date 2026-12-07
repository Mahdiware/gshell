#include "cli.h"

#include "../auth/accounts.h"

int cmd_auth_logout(void) { return auth_logout(&cli_ctx.ui); }

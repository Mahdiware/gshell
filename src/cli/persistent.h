#ifndef GS_CLI_PERSISTENT_H
#define GS_CLI_PERSISTENT_H

#include "../session/keep_alive.h"

/* Interactive persistent session with SSH recovery and remote tmux session
 * restoration when tmux is available on Cloud Shell. */
int run_persistent_session(const char *project, const KeepAliveSettings *keep_alive);

/* Persistent execution of a single remote command.  The command is never
 * re-run after an interruption; output is streamed from a remote tmux session
 * when available so a reconnect resumes without duplicating the process. */
int run_persistent_command(const char *command, const char *project);

#endif /* GS_CLI_PERSISTENT_H */

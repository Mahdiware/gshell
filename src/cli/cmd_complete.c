#include "cli.h"

typedef struct {
    const char *name;
    const char *short_name; /* optional shorthand, e.g. "-h" */
    const char *desc;
} Candidate;

static const Candidate root_cmds[] = {
    { "accounts", NULL, "Manage Google Cloud Shell accounts" },
    { "auth", NULL, "Manage Google authentication credentials" },
    { "completion", NULL, "Generate the autocompletion script for the specified shell" },
    { "config", NULL, "Manage gshell configuration" },
    { "cp", NULL, "Copy files between your machine and Cloud Shell" },
    { "forward", NULL, "Forward a local port to Cloud Shell" },
    { "get-mount-command", NULL, "Print the sshfs command to mount Cloud Shell" },
    { "help", NULL, "Help about any command" },
    { "run", NULL, "Run a command on Cloud Shell" },
    { "status", NULL, "Show your Cloud Shell environment status" },
};

static const Candidate accounts_cmds[] = {
    { "add", NULL, "Add and authenticate a Google account" },
    { "default", NULL, "Set the default Google account" },
    { "list", NULL, "List registered Google accounts" },
    { "remove", NULL, "Remove a Google account" },
};

static const Candidate auth_cmds[] = {
    { "login", NULL, "Log in to your Google account" },
    { "logout", NULL, "Log out and remove saved credentials" },
    { "status", NULL, "View current authentication state" },
};

static const Candidate config_cmds[] = {
    { "set", NULL, "Set the project to use in Cloud Shell" },
    { "show", NULL, "Show gshell configuration" },
};

static const Candidate completion_cmds[] = {
    { "bash", NULL, "Generate the autocompletion script for bash" },
    { "fish", NULL, "Generate the autocompletion script for fish" },
    { "powershell", NULL, "Generate the autocompletion script for powershell" },
    { "zsh", NULL, "Generate the autocompletion script for zsh" },
};

static const Candidate global_flags[] = {
    { "--account", "-a", "Google account email or prefix to use" },
    { "--no-color", NULL, "Disable colored output" },
    { "--project", NULL, "Cloud Shell project to activate (defaults to GSHELL_PROJECT or saved config)" },
    { "--verbose", NULL, "Show detailed output" },
};

static const Candidate root_flags[] = {
    { "--account", "-a", "Google account email or prefix to use" },
    { "--help", "-h", "help for gshell" },
    { "--keep-alive", "-k", "Execute the configured remote command at this interval (s/m/h)" },
    { "--no-color", NULL, "Disable colored output" },
    { "--project", NULL, "Cloud Shell project to activate (defaults to GSHELL_PROJECT or saved config)" },
    { "--verbose", NULL, "Show detailed output" },
    { "--version", "-v", "version for gshell" },
};

static const Candidate cp_flags[] = {
    { "--account", "-a", "Google account email or prefix to use" },
    { "--no-color", NULL, "Disable colored output" },
    { "--project", NULL, "Cloud Shell project to activate (defaults to GSHELL_PROJECT or saved config)" },
    { "--verbose", NULL, "Show detailed output" },
    { "--dry-run", "-n", "Print planned transfers without copying" },
    { "--expand", "-e", "Expand remote file names on remote shell" },
    { "--help", "-h", "help for cp" },
    { "--recursive", "-r", "Recursively copy directories" },
    { "--sync", NULL, "Only transfer files that differ by checksum" },
};

static void emit(const Candidate *list, size_t n, const char *prefix, int no_desc)
{
    int shorthands = strcmp(prefix, "--") != 0;
    for (size_t i = 0; i < n; i++) {
        if (gs_startswith(list[i].name, prefix)) {
            if (no_desc) printf("%s\n", list[i].name);
            else printf("%s\t%s\n", list[i].name, list[i].desc);
        }
        if (shorthands && list[i].short_name) {
            if (gs_startswith(list[i].short_name, prefix)) {
                if (no_desc) printf("%s\n", list[i].short_name);
                else printf("%s\t%s\n", list[i].short_name, list[i].desc);
            }
        }
    }
}

static void finish(int directive)
{
    printf(":%d\n", directive);
    fprintf(stderr, "Completion ended with directive: %s\n",
            directive == 4 ? "ShellCompDirectiveNoFileComp" : "ShellCompDirectiveDefault");
}

static int command_flags(const char *cmd, const char *sub, const char *prefix, int no_desc)
{
    if (!*cmd) {
        emit(root_flags, sizeof(root_flags) / sizeof(root_flags[0]), prefix, no_desc);
    } else if (strcmp(cmd, "cp") == 0) {
        emit(cp_flags, sizeof(cp_flags) / sizeof(cp_flags[0]), prefix, no_desc);
    } else if (strcmp(cmd, "completion") == 0 && *sub &&
               (strcmp(sub, "bash") == 0 || strcmp(sub, "zsh") == 0 ||
                strcmp(sub, "fish") == 0 || strcmp(sub, "powershell") == 0)) {
        Candidate f[6];
        for (size_t i = 0; i < 4; i++) f[i] = global_flags[i];
        char desc[128];
        snprintf(desc, sizeof(desc), "help for %s", sub);
        f[4] = (Candidate){ "--help", "-h", desc };
        f[5] = (Candidate){ "--no-descriptions", NULL, "disable completion descriptions" };
        emit(f, 6, prefix, no_desc);
    } else {
        Candidate f[5];
        for (size_t i = 0; i < 4; i++) f[i] = global_flags[i];
        char desc[128];
        snprintf(desc, sizeof(desc), "help for %s", *sub ? sub : cmd);
        f[4] = (Candidate){ "--help", "-h", desc };
        emit(f, 5, prefix, no_desc);
    }
    finish(4);
    return 0;
}

static void unknown_command(char *const *args, size_t n)
{
    Str joined;
    str_init(&joined);
    str_append(&joined, "[");
    for (size_t i = 0; i < n; i++) {
        if (i) str_append(&joined, " ");
        str_append(&joined, args[i]);
    }
    str_append(&joined, "]");
    fprintf(stderr, "[Debug] [Error] unable to find a command for arguments: %s\n", joined.data);
    str_free(&joined);
}

int cmd_complete(char **args, size_t n, int no_desc)
{
    (void)no_desc;
    if (n == 0) {
        gs_error_set("requires at least 1 arg(s), only received 0");
        return -1;
    }
    const char *word = args[n - 1];
    const char *cmd = n > 1 ? args[0] : "";
    const char *sub = n > 2 ? args[1] : "";

    /* A flag's value is completed by the shell, not by gshell. */
    if (*cmd == '-') { finish(0); return 0; }

    if (*word == '-') return command_flags(cmd, sub, word, no_desc);

    /* "help" completes command names, optionally within a command tree. */
    if (strcmp(cmd, "help") == 0) {
        if (!*sub) {
            emit(root_cmds, sizeof(root_cmds) / sizeof(root_cmds[0]), word, no_desc);
            finish(4);
            return 0;
        }
        cmd = sub;
        sub = n > 3 ? args[2] : "";
    }

    if (!*cmd) {
        emit(root_cmds, sizeof(root_cmds) / sizeof(root_cmds[0]), word, no_desc);
        finish(4);
        return 0;
    }
    if (!*sub) {
        if (strcmp(cmd, "accounts") == 0) {
            emit(accounts_cmds, sizeof(accounts_cmds) / sizeof(accounts_cmds[0]), word, no_desc);
            finish(4);
            return 0;
        }
        if (strcmp(cmd, "auth") == 0) {
            emit(auth_cmds, sizeof(auth_cmds) / sizeof(auth_cmds[0]), word, no_desc);
            finish(4);
            return 0;
        }
        if (strcmp(cmd, "config") == 0) {
            emit(config_cmds, sizeof(config_cmds) / sizeof(config_cmds[0]), word, no_desc);
            finish(4);
            return 0;
        }
        if (strcmp(cmd, "completion") == 0) {
            emit(completion_cmds, sizeof(completion_cmds) / sizeof(completion_cmds[0]), word, no_desc);
            finish(4);
            return 0;
        }
        if (strcmp(cmd, "help") == 0) {
            emit(root_cmds, sizeof(root_cmds) / sizeof(root_cmds[0]), word, no_desc);
            finish(4);
            return 0;
        }
    }
    /* Known leaf commands accept arbitrary arguments (file names etc.). */
    static const char *const leaves[] = {
        "accounts", "cp", "forward", "get-mount-command", "run", "status", "auth", "config",
        "completion", "help"
    };
    for (size_t i = 0; i < sizeof(leaves) / sizeof(leaves[0]); i++) {
        if (strcmp(cmd, leaves[i]) == 0) { finish(0); return 0; }
    }
    unknown_command(args, n > 0 ? n - 1 : 0);
    finish(0);
    return 0;
}

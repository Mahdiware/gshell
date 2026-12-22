#include "cli.h"

static const char *global_flags =
    "Global Flags:\n"
    "  -a, --account string   Google account email or prefix to use\n"
    "      --no-color         Disable colored output\n"
    "  -p, --persistent       Automatically reconnect after SSH disconnections\n"
    "      --project string   Cloud Shell project to activate (defaults to GSHELL_PROJECT or saved config)\n"
    "  -t, --time             Report SSH session elapsed time on exit\n"
    "      --verbose          Show detailed output\n";

static const char *commands =
    "Available Commands:\n"
    "  accounts          Manage Google Cloud Shell accounts\n"
    "  completion        Generate the autocompletion script for the specified shell\n"
    "  config            Manage gshell configuration\n"
    "  cp                Copy files between your machine and Cloud Shell\n"
    "  forward           Forward a local port to Cloud Shell\n"
    "  get-mount-command Print the sshfs command to mount Cloud Shell\n"
    "  help              Help about any command\n"
    "  run               Run a command on Cloud Shell\n"
    "  status            Show your Cloud Shell environment status\n";

static void root_help(FILE *out, int description, int help_flag, int version_flag)
{
    if (description) fputs("Terminal client for Google Cloud Shell\n\n", out);
    fputs("Usage:\n  gshell [flags]\n  gshell [command]\n\n", out);
    fputs("Examples:\n"
          "  gshell                          # choose an account and open a session\n"
          "  gshell -k 10m                   # keep the session alive every 10 minutes\n"
          "  gshell --keep-alive 30          # keep the session alive every 30 seconds\n"
          "  gshell -k 1h                    # keep the session alive every hour\n"
          "  gshell --persistent             # reconnect automatically after SSH disconnections\n"
          "  gshell --persistent -k 10m      # recover disconnections and keep SSH active\n"
          "  gshell --time                   # report SSH session elapsed time on exit\n"
          "  gshell forward 8000            # forward local 8000 to remote 8000\n"
          "  gshell forward 3000:8000       # forward local 3000 to remote 8000\n"
          "  gshell forward 8080:6077,8081:6078  # two explicit mappings\n"
          "  gshell forward 2244 2243 2255  # three identical-port forwards\n"
          "  gshell mahdiware                # connect using an account prefix\n"
          "  gshell run \"git status\"         # run a command in Cloud Shell\n"
          "  gshell status                   # show environment and identity details\n"
          "  gshell cp ./project remote:~/   # copy files to Cloud Shell\n\n", out);
    fputs(commands, out);
    fputs("\nFlags:\n", out);
    if (help_flag) fputs("  -h, --help             help for gshell\n", out);
    fputs("  -a, --account string   Google account email or prefix to use\n"
          "  -k, --keep-alive duration  Run the configured remote command repeatedly at this interval\n"
          "      --no-color         Disable colored output\n"
          "  -p, --persistent    Automatically reconnect after SSH disconnections\n"
          "      --project string   Cloud Shell project to activate (defaults to GSHELL_PROJECT or saved config)\n"
          "  -t, --time             Report SSH session elapsed time on exit\n"
          "      --verbose          Show detailed output\n", out);
    if (version_flag) fputs("  -v, --version          version for gshell\n\n", out);
    else fputs("\n", out);
    fputs("Intervals are a positive number with an optional unit: s (seconds, the\n"
          "default), m (minutes) or h (hours), e.g. 30, 30s, 10m, 1h.\n"
          "Keep-alive maintains SSH activity by running a command on the existing\n"
          "connection; it does not reconnect after a disconnect or prevent Google\n"
          "from reclaiming an idle Cloud Shell VM. Persistent mode independently\n"
          "recovers SSH disconnections and interrupted Cloud Shell environments\n"
          "with exponential backoff, restoring a remote tmux session when available.\n\n", out);
    fputs("Use \"gshell [command] --help\" for more information about a command.\n", out);
}

void print_root_help_to(FILE *out, int include_help_flag)
{
    root_help(out, 1, include_help_flag, 1);
}

/* An unknown help topic prints only the usage block. */
void print_root_help_error_to(FILE *out)
{
    root_help(out, 0, 0, 0);
}

void print_root_help(int include_help_flag)
{
    print_root_help_to(stdout, include_help_flag);
}

void print_accounts_help(void)
{
    fputs("Manage Google Cloud Shell accounts.\n\n"
          "Use the complete email address to identify an account; an unambiguous\n"
          "email prefix also works. The default account is offered first.\n\n"
          "Usage:\n  gshell accounts [command]\n\n"
          "Available Commands:\n"
          "  add       Add and authenticate a Google account\n"
          "  default   Set the default Google account\n"
          "  list      List registered Google accounts\n"
          "  remove    Remove a Google account\n\n"
          "Flags:\n  -h, --help   help for accounts\n\n", stdout);
    fputs(global_flags, stdout);
    fputs("\nUse \"gshell accounts [command] --help\" for more information about a command.\n", stdout);
}

void print_accounts_sub_help(const char *name)
{
    const char *desc = NULL;
    const char *args = NULL;
    if (strcmp(name, "add") == 0) {
        desc = "Add and authenticate a Google account";
        args = "[email]";
    } else if (strcmp(name, "list") == 0) {
        desc = "List registered Google accounts";
        args = "";
    } else if (strcmp(name, "default") == 0) {
        desc = "Set the default Google account";
        args = "<email-or-prefix>";
    } else {
        desc = "Remove a Google account";
        args = "<email-or-prefix>";
    }
    fprintf(stdout, "%s\n\nUsage:\n  gshell accounts %s %s%s[flags]\n\n"
            "Flags:\n  -h, --help   help for %s\n\n",
            desc, name, args, *args ? " " : "", name);
    fputs(global_flags, stdout);
}

void print_config_help(void)
{
    fputs("Manage gshell configuration\n\n", stdout);
    fputs("Usage:\n  gshell config [command]\n\n", stdout);
    fputs("Available Commands:\n"
          "  set         Set the project or keep-alive settings in Cloud Shell\n"
          "  show        Show gshell configuration\n\n", stdout);
    fputs("Flags:\n  -h, --help   help for config\n\n", stdout);
    fputs(global_flags, stdout);
    fputs("\nUse \"gshell config [command] --help\" for more information about a command.\n", stdout);
}

void print_config_set_help(void)
{
    fputs("Set a value in config.json. Supported settings:\n\n"
          "  project                 Cloud Shell project ID\n"
          "  keep_alive.enabled      true or false (automatic keep-alive on startup)\n"
          "  keep_alive.command      remote command to execute (default: uptime)\n"
          "  keep_alive.interval     positive number with s/m/h suffix (default: 10m)\n\n", stdout);
    fputs("Usage:\n"
          "  gshell config set project <project-id> [flags]\n"
          "  gshell config set keep_alive.enabled true [flags]\n"
          "  gshell config set keep_alive.command uptime [flags]\n"
          "  gshell config set keep_alive.interval 10m [flags]\n\n", stdout);
    fputs("Flags:\n  -h, --help   help for set\n\n", stdout);
    fputs(global_flags, stdout);
}

void print_config_show_help(void)
{
    fputs("Show gshell configuration\n\n"
          "Usage:\n  gshell config show [flags]\n\n"
          "Flags:\n  -h, --help   help for show\n\n", stdout);
    fputs(global_flags, stdout);
}

void print_help_help(void)
{
    fputs("Help provides help for any command in the application.\n"
          "Simply type gshell help [path to command] for full details.\n\n"
          "Usage:\n  gshell help [command] [flags]\n\n"
          "Flags:\n  -h, --help   help for help\n\n", stdout);
    fputs(global_flags, stdout);
}

void print_cp_help(void)
{
    fputs("Copy files between the local and remote file systems.\n\n"
          "A 'remote:' prefix on any path indicates it refers to the Cloud Shell\n"
          "file system, resolved relative to the remote home directory.\n\n"
          "Direction is determined by where 'remote:' appears:\n"
          "  Upload:   gshell cp local.txt remote:~/project/\n"
          "  Download: gshell cp remote:~/file.txt ./local/\n\n"
          "The --recursive flag is required if any source is a directory.\n\n"
          "With the --expand flag, remote file names are treated as bash expressions,\n"
          "subject to expansion of tildes, braces, globs, and environment variables.\n\n"
          "With the --sync flag, only files that differ (by checksum) are transferred.\n\n"
          "With the --dry-run flag, no files are transferred; the planned transfers are\n"
          "printed instead.\n\n", stdout);
    fputs("Usage:\n  gshell cp [flags] <sources...> <dest>\n\n", stdout);
    fputs("Flags:\n"
          "  -n, --dry-run     Print planned transfers without copying\n"
          "  -e, --expand      Expand remote file names on remote shell\n"
          "  -h, --help        help for cp\n"
          "  -r, --recursive   Recursively copy directories\n"
          "      --sync        Only transfer files that differ by checksum\n\n", stdout);
    fputs(global_flags, stdout);
}

void print_run_help(void)
{
    fputs("Run a command on Cloud Shell\n\n", stdout);
    fputs("Usage:\n  gshell run <command...> [flags]\n\n", stdout);
    fputs("Examples:\n  gshell run ls -la\n  gshell run \"cd myproject && git status\"\n\n", stdout);
    fputs("Flags:\n  -h, --help   help for run\n\n", stdout);
    fputs(global_flags, stdout);
}

void print_forward_help(void)
{
    fputs("Forward local ports to Cloud Shell and open an interactive session.\n\n"
          "The listeners bind to 127.0.0.1 only and use the existing authenticated\n"
          "SSH connection.  A single port maps to the same remote port; LOCAL:REMOTE\n"
          "maps different ports.  Commas and/or whitespace separate several specs.\n"
          "Type the same command inside the session to add more forwards; all of them\n"
          "stop when the session ends or the SSH connection is lost.\n\n", stdout);
    fputs("Usage:\n  gshell forward <spec> [<spec> ...] [flags]\n\n", stdout);
    fputs("Examples:\n"
          "  gshell forward 8000                       # localhost:8000 -> remote:8000\n"
          "  gshell forward 3000:8000                  # localhost:3000 -> remote:8000\n"
          "  gshell forward 8080:6077,8081:6078        # two explicit mappings\n"
          "  gshell forward 8080:6077 8081:6078        # same, separated by spaces\n"
          "  gshell forward 2244,2243,2255             # identical local/remote ports\n"
          "  gshell forward 2244 2243 2255             # same, separated by spaces\n"
          "  gshell forward 2244,8080:6077,2255 8081:6078  # mixed mappings\n\n", stdout);
    fputs("Flags:\n  -h, --help   help for forward\n\n", stdout);
    fputs(global_flags, stdout);
}

void print_status_help(void)
{
    fputs("Show your Cloud Shell environment status, account ownership and remote\n"
          "identity diagnostics.\n\n"
          "The selected account, the account named by the Cloud Shell API and the\n"
          "active gcloud account are compared. A Linux username or a Cloud project\n"
          "alone is never treated as proof of a Google identity.\n\n", stdout);
    fputs("Usage:\n  gshell status [flags]\n\n", stdout);
    fputs("Flags:\n  -h, --help   help for status\n\n", stdout);
    fputs(global_flags, stdout);
}

void print_mount_help(void)
{
    fputs("Print the sshfs command that mounts your Cloud Shell home directory at the\n"
          "given local path.\n\n"
          "gshell does not run the command. sshfs and FUSE must be installed, and the user\n"
          "must have permission to mount.\n\n", stdout);
    fputs("Usage:\n  gshell get-mount-command <mount-dir> [flags]\n\n", stdout);
    fputs("Flags:\n  -h, --help   help for get-mount-command\n\n", stdout);
    fputs(global_flags, stdout);
}

void print_completion_help(void)
{
    fputs("Generate the autocompletion script for gshell for the specified shell.\n"
          "See each sub-command's help for details on how to use the generated script.\n\n", stdout);
    fputs("Usage:\n  gshell completion [command]\n\n", stdout);
    fputs("Available Commands:\n"
          "  bash        Generate the autocompletion script for bash\n"
          "  fish        Generate the autocompletion script for fish\n"
          "  powershell  Generate the autocompletion script for powershell\n"
          "  zsh         Generate the autocompletion script for zsh\n\n", stdout);
    fputs("Flags:\n  -h, --help   help for completion\n\n", stdout);
    fputs(global_flags, stdout);
    fputs("\nUse \"gshell completion [command] --help\" for more information about a command.\n", stdout);
}

void print_completion_shell_help(const char *shell)
{
    if (strcmp(shell, "bash") == 0) {
        fputs("Generate the autocompletion script for the bash shell.\n\n"
              "This script depends on the 'bash-completion' package.\n"
              "If it is not installed already, you can install it via your OS's package manager.\n\n"
              "To load completions in your current shell session:\n\n"
              "\tsource <(gshell completion bash)\n\n"
              "To load completions for every new session, execute once:\n\n"
              "#### Linux:\n\n"
              "\tgshell completion bash > /etc/bash_completion.d/gshell\n\n"
              "#### macOS:\n\n"
              "\tgshell completion bash > $(brew --prefix)/etc/bash_completion.d/gshell\n\n"
              "You will need to start a new shell for this setup to take effect.\n\n", stdout);
    } else if (strcmp(shell, "zsh") == 0) {
        fputs("Generate the autocompletion script for the zsh shell.\n\n"
              "If shell completion is not already enabled in your environment you will need\n"
              "to enable it.  You can execute the following once:\n\n"
              "\techo \"autoload -U compinit; compinit\" >> ~/.zshrc\n\n"
              "To load completions in your current shell session:\n\n"
              "\tsource <(gshell completion zsh)\n\n"
              "To load completions for every new session, execute once:\n\n"
              "#### Linux:\n\n"
              "\tgshell completion zsh > \"${fpath[1]}/_gshell\"\n\n"
              "#### macOS:\n\n"
              "\tgshell completion zsh > $(brew --prefix)/share/zsh/site-functions/_gshell\n\n"
              "You will need to start a new shell for this setup to take effect.\n\n", stdout);
    } else if (strcmp(shell, "fish") == 0) {
        fputs("Generate the autocompletion script for the fish shell.\n\n"
              "To load completions in your current shell session:\n\n"
              "\tgshell completion fish | source\n\n"
              "To load completions for every new session, execute once:\n\n"
              "\tgshell completion fish > ~/.config/fish/completions/gshell.fish\n\n"
              "You will need to start a new shell for this setup to take effect.\n\n", stdout);
    } else {
        fputs("Generate the autocompletion script for powershell.\n\n"
              "To load completions in your current shell session:\n\n"
              "\tgshell completion powershell | Out-String | Invoke-Expression\n\n"
              "To load completions for every new session, add the output of the above command\n"
              "to your powershell profile.\n\n", stdout);
    }
    fprintf(stdout, "Usage:\n  gshell completion %s%s\n\n", shell,
            strcmp(shell, "bash") == 0 ? "" : " [flags]");
    fprintf(stdout, "Flags:\n"
            "  -h, --help              help for %s\n"
            "      --no-descriptions   disable completion descriptions\n\n", shell);
    fputs(global_flags, stdout);
}

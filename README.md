# GShell

GShell is a native C command-line client for Google Cloud Shell. It
supports interactive SSH sessions, remote commands, SFTP transfers, port
forwarding, and multiple Google accounts.

It uses libcurl, OpenSSL, and libssh2. No language runtime is required.

## Features

-   Google OAuth authentication with PKCE.
-   Multiple Google accounts and interactive account selection.
-   Interactive SSH sessions with terminal resizing.
-   SSH keep-alive on the existing connection.
-   Persistent connection recovery with remote tmux session restoration.
-   Local TCP port forwarding.
-   Remote command execution.
-   SFTP upload, download, recursive copy, and synchronization.
-   Automatic retry for transient network failures.
-   Bash, Zsh, Fish, and PowerShell completions.
-   Secure local credential and SSH key storage.

## Requirements

-   Linux or Termux
-   GCC or Clang with C11 support
-   Make and pkg-config
-   libcurl, OpenSSL, libssh2, and zlib development libraries

### Debian / Ubuntu

``` sh
sudo apt install build-essential pkg-config \
    libcurl4-openssl-dev libssl-dev libssh2-1-dev zlib1g-dev
```

### Termux

``` sh
pkg install clang make pkg-config \
    libcurl openssl libssh2 zlib
```

## Build and Install

``` sh
make              # Release build
make debug        # Debug build
make clean        # Remove build artifacts
make install      # Install system-wide
```

For a user-local installation:

``` sh
make install-user
```

Termux automatically installs GShell into `$PREFIX/bin`.

## Quick Start

Authenticate with Google by adding an account:

``` sh
gshell accounts add
```

Open an interactive Cloud Shell session:

``` sh
gshell
```

Run a remote command:

``` sh
gshell run "git status"
```

Check the environment, account ownership and remote identity:

``` sh
gshell status
```

`status` reports the selected GShell account, the account named by the Cloud
Shell API, the SSH login, the remote Linux username and the active `gcloud`
account. The remote Linux username is derived from the Google account (it is
unrelated to your local username), and a configured Cloud project is not proof
of account identity. GShell treats a mismatch between the selected account,
the API environment and `gcloud config get-value account` as a failure rather
than reporting success.

Copy files:

``` sh
gshell cp ./project remote:~/
gshell cp remote:~/file.txt ./
```

## Commands

  Command                             Description
  ----------------------------------- -------------------------------------
  `gshell`                            Open an interactive SSH session
  `gshell accounts add`               Sign in and add an account
  `gshell accounts list`              List Google accounts
  `gshell accounts default <email>`   Set the default account
  `gshell accounts remove <email>`    Revoke and remove an account
  `gshell run <command>`              Execute a remote command
  `gshell cp <source> <dest>`         Transfer files using SFTP
  `gshell forward <spec>`             Forward local TCP ports
  `gshell status`                     Show Cloud Shell status and identity diagnostics
  `gshell config show`                Show configuration
  `gshell config set <key> <value>`   Update configuration
  `gshell get-mount-command <dir>`    Print an SSHFS mount command
  `gshell completion <shell>`         Generate shell completions

## SSH Options

Keep an SSH session active (periodic remote activity on the existing
connection; this does not reconnect after a disconnect):

``` sh
gshell -k 10m
gshell --keep-alive 30s
```

Automatically recover SSH disconnections, internet interruptions and
reclaimed Cloud Shell environments with exponential backoff:

``` sh
gshell --persistent
gshell --persistent --keep-alive 10m
gshell --persistent --account developer
gshell --persistent run "long-running command"
```

Persistent interactive sessions attach to a remote tmux session when
available so the shell survives SSH disconnections. If the remote session is
gone, GShell clearly reports that a new shell was created. Persistent remote
commands are never re-run automatically after an interruption. Press Ctrl+C
during retry waits to stop. Retry delays can be tuned with
`GSHELL_RECONNECT_BASE_MS` and `GSHELL_RECONNECT_MAX_MS`.

Forward local ports through the existing SSH connection:

``` sh
gshell forward 8000
gshell forward 3000:8000
gshell forward 8080:6077,8081:6078
```

Select a Google account:

``` sh
gshell -a developer@gmail.com
gshell --account developer
```

Use a specific Cloud Shell project:

``` sh
gshell --project my-project
```

## File Transfer

Upload:

``` sh
gshell cp ./project remote:~/
```

Download:

``` sh
gshell cp remote:~/file.txt ./
```

Recursive transfer:

``` sh
gshell cp -r ./assets remote:~/assets/
```

Synchronize files:

``` sh
gshell cp --sync ./src remote:~/src/
```

Preview transfers:

``` sh
gshell cp --dry-run ./project remote:~/
```

## Configuration and Credentials

Configuration and credentials are stored locally:

``` text
~/.config/gshell/
├── accounts/
│   ├── accounts.json
│   └── <account>.json
├── config.json
├── id_rsa
└── id_rsa.pub
```

Set `GSHELL_CONFIG` to override the entire configuration root (absolute or
relative path). Otherwise, when `XDG_CONFIG_HOME` is set, GShell uses
`$XDG_CONFIG_HOME/gshell` instead of `~/.config/gshell`. A custom root is
never mixed with or silently redirected to the default directory.

Sensitive files are protected with restrictive permissions. OAuth tokens
and private keys are not printed by normal CLI commands.

Useful environment variables:

  Variable                 Purpose
  ------------------------ ------------------------------
  `GSHELL_CONFIG`          Configuration root directory
  `XDG_CONFIG_HOME`        Base XDG configuration directory
  `GSHELL_PROJECT`         Default Cloud Shell project
  `GSHELL_CLIENT_ID`       OAuth client ID override
  `GSHELL_CLIENT_SECRET`   OAuth client secret override
  `NO_COLOR`               Disable colored output

Authentication and successful Cloud Shell operations require a valid
Google account.

## License

MIT. See [LICENSE](LICENSE).

## Author

**Mohamed Abdifatah (Mahdiware)**

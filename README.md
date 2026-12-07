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

Authenticate with Google:

``` sh
gshell auth login
```

Open an interactive Cloud Shell session:

``` sh
gshell
```

Run a remote command:

``` sh
gshell run "git status"
```

Check the environment:

``` sh
gshell status
```

Copy files:

``` sh
gshell cp ./project remote:~/
gshell cp remote:~/file.txt ./
```

## Commands

  Command                             Description
  ----------------------------------- -------------------------------------
  `gshell`                            Open an interactive SSH session
  `gshell auth login`                 Sign in with Google
  `gshell auth status`                Show authentication status
  `gshell auth logout`                Remove saved credentials
  `gshell accounts list`              List Google accounts
  `gshell accounts add`               Add an account
  `gshell accounts remove`            Remove an account
  `gshell run <command>`              Execute a remote command
  `gshell cp <source> <dest>`         Transfer files using SFTP
  `gshell forward <spec>`             Forward local TCP ports
  `gshell status`                     Show Cloud Shell environment status
  `gshell config show`                Show configuration
  `gshell config set <key> <value>`   Update configuration
  `gshell get-mount-command <dir>`    Print an SSHFS mount command
  `gshell completion <shell>`         Generate shell completions

## SSH Options

Keep an SSH session active:

``` sh
gshell -k 10m
gshell --keep-alive 30s
```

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

When `XDG_CONFIG_HOME` is set, GShell uses that directory instead.

Sensitive files are protected with restrictive permissions. OAuth tokens
and private keys are not printed by normal CLI commands.

Useful environment variables:

  Variable                 Purpose
  ------------------------ ------------------------------
  `XDG_CONFIG_HOME`        Configuration directory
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

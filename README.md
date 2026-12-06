# GShell

GShell is a command-line client for Google Cloud Shell. It opens an interactive
SSH session, runs a command remotely, or copies files with SFTP. It keeps
several Google accounts on the local machine and lets you choose which one to
use for each invocation.

GShell is a single C executable for Linux. It uses libcurl for HTTPS, OpenSSL
for key generation and hashing, and libssh2 for SSH and SFTP. No language
runtime is required.

## Features

- Interactive Google sign-in with PKCE and one token file per account.
- Multi-account selection with a typed, case-insensitive filter.
- Interactive Cloud Shell session with a raw terminal and window resizing.
- Native keep-alive that periodically executes a remote command on the *same*
  SSH connection, silently and without threads.
- Local port forwarding on the *same* SSH connection, with listeners bound to
  `127.0.0.1` only and cleanup tied to the session lifetime.
- One-shot remote commands with `gshell run`.
- Uploads and downloads with `gshell cp`, including recursive, sync, expand
  and dry-run modes.
- Saved project selection, environment status and an `sshfs` command printer.
- Automatic retry of transient HTTPS/DNS/connection failures with bounded
  exponential backoff and jitter; certificate verification stays enabled.
- Completion scripts for bash, zsh, fish and PowerShell.
- Credentials and private keys written with restrictive file permissions.

## Requirements

- Linux or another POSIX system
- A C11 compiler (GCC or Clang)
- `pkg-config`
- Development headers for libcurl, OpenSSL, libssh2 and zlib
- pthreads and libm

On Debian or Ubuntu:

```sh
sudo apt install build-essential pkg-config libcurl4-openssl-dev \
    libssl-dev libssh2-1-dev zlib1g-dev
```

Python 3 is optional. It is only needed to run the PTY-based selector tests.
`sshfs` and FUSE are needed only if you intend to use the command printed by
`gshell get-mount-command`.

## Installation

Build from source and install the resulting binary under `/opt/gshell`:

```sh
make
sudo make install
```

`make install` verifies the freshly built executable, copies it to
`/opt/gshell/gshell`, and creates the PATH symlink
`/usr/local/bin/gshell -> /opt/gshell/gshell`. The existing executable is
replaced only after the staged binary passes its `--version` check, so a failed
build never removes a working installation.

If `/opt` is not writable and `sudo` is unavailable, install into your home
directory instead and add `~/.local/bin` to your `PATH`:

```sh
make install-user
```

Uninstalling removes only the executable and the symlink (when it still points
at `/opt/gshell/gshell`). Configuration, OAuth tokens, the account registry and
the SSH key are **never** placed in `/opt/gshell` and are preserved:

```sh
sudo make uninstall
```

For packaging, `DESTDIR`, `PREFIX`, `BINDIR` and `SYMLINK` can be overridden.

## Build from source

```sh
make            # release build (-O2), produces ./gshell
make debug      # debug build (-g -O0)
make clean      # remove generated objects and binaries
make test       # unit tests plus PTY selector tests
```

The Makefile discovers libcurl, OpenSSL and libssh2 through `pkg-config`. It
also accepts the usual `CC`, `CPPFLAGS`, `LDFLAGS` and `CFLAGS` overrides.

## Quick start

Sign in once, then use any of the commands below:

```sh
gshell auth login
gshell                            # choose an account and open a session
gshell run "git status"
gshell status
gshell forward 8000            # interactive session with a local forward
gshell forward 8080:6077,8081:6078  # several forwards in one command
gshell cp ./project remote:~/
```

## Authentication

`gshell auth login` prints a Google sign-in URL. Open it in a browser, finish
the sign-in, and paste the verification code back into the terminal. The
tokens are exchanged with PKCE and saved locally.

Related commands:

```sh
gshell auth status                # show the active account
gshell auth logout                # revoke tokens and remove local credentials
```

Tokens are stored in `$XDG_CONFIG_HOME/gshell/accounts/` when that variable is
set, otherwise in `$HOME/.config/gshell/accounts/`. Each account has its own
JSON token file with mode `0600`; the directory is created with mode `0700`.
An older single-account `credentials.json` is imported the first time GShell
runs. Token contents are never printed by the CLI.

`gshell auth login` and `gshell auth logout` require access to Google's OAuth
endpoints. The other commands need a valid saved token.

## Multi-account management

```sh
gshell accounts list                  # list registered accounts
gshell accounts add                   # sign in and register another account
gshell accounts add developer@gmail.com
gshell accounts default developer     # change the default account
gshell accounts remove developer      # remove an account after confirmation
```

Accounts are identified by their complete email address. An unambiguous email
prefix also works where an account argument is accepted. The default account
is listed first and is selected automatically when only one account exists.

With several accounts and no explicit choice, commands that need a Cloud
Shell connection open an interactive selector:

```
? Choose Google account: mahdiware  [Use arrows to move, type to filter]
> mahdiware@gmail.com
  mahdiware@googlemail.com
```

The filter is typed in the prompt and results update on every keystroke. Use
Up and Down to move, Backspace to edit the filter, Ctrl+U to clear it, Enter
to confirm, and Ctrl+C or Esc to cancel. Filtering is case-insensitive.
Exactly one result is highlighted, and duplicate registry entries are
collapsed by account identity.

To skip the selector, name the account explicitly. Both forms work as global
flags, before or after a command:

```sh
gshell -a developer
gshell --account developer@gmail.com
gshell cp -a developer ./project remote:~/
gshell mahdiware                      # root command positional argument
```

A unique prefix resolves to one account. If a prefix matches several
accounts, GShell opens the selector over those matches. An explicit choice
always wins over the default account. The same resolution is used by the
session, `cp`, `run`, `status` and `get-mount-command`. Authentication and
account-management commands use their own arguments instead of the account
flags.

## Usage

```sh
gshell [flags] [account]
gshell <command> [flags] [arguments]
```

Global flags:

| Flag | Purpose |
|---|---|
| `-a`, `--account <email-or-prefix>` | Choose the Google account |
| `-k`, `--keep-alive <interval>` | Run the configured remote command periodically during an interactive session |
| `--project <project-id>` | Use a Cloud Shell project for this run |
| `--verbose` | Show detailed transfer progress |
| `--no-color` | Disable colored status output |
| `-h`, `--help` | Show help |
| `-v`, `--version` | Show the version |

## Command reference

### `gshell`

Opens an interactive SSH session in Cloud Shell. Terminal input is put in raw
mode while the session is active and restored on exit. The remote window size
follows local terminal resizes.

### Keeping the session alive

An idle terminal can eventually be disconnected. GShell can periodically run a
small command on the connected Cloud Shell machine to keep the SSH session
active:

```sh
gshell --keep-alive 10m        # long form
gshell -k 10m                  # short form, identical behaviour
gshell -k 30                   # no suffix means seconds
gshell -k 1h                   # hours
```

Both flags take a positive integer followed by an optional unit:

| Suffix | Meaning | Example | Seconds |
|---|---|---|---|
| (none) or `s` | seconds | `10`, `10s` | 10 |
| `m` | minutes | `5m` | 300 |
| `h` | hours | `2h` | 7200 |

Zero, negative values, empty values, decimal fractions, unsupported units such
as `10d`, and integer overflow are rejected before a connection is made.

The first execution happens one full interval after the session is ready, not
immediately. The command runs on a new channel of the **existing authenticated
SSH session**; GShell does not open a second SSH connection, does not use a
background thread, and never shares the libssh2 session across threads. Command
output is discarded, executions never overlap, and a slow or failing command
cannot block terminal input. Failures are retried at the next interval and are
only reported with `--verbose`.

Configuration is stored in the same `config.json` as the project setting:

```json
{
  "project": "my-project",
  "keep_alive": {
    "enabled": false,
    "command": "uptime",
    "interval": "10m"
  }
}
```

- `enabled`: activate keep-alive automatically on normal startup.
- `command`: remote command to execute periodically (default `uptime`).
- `interval`: default interval (default `10m`).

These can be changed without editing the file by hand:

```sh
gshell config set keep_alive.enabled true
gshell config set keep_alive.command uptime
gshell config set keep_alive.interval 10m
```

Precedence: with no flag and no configuration activation, keep-alive is off;
`"enabled": true` activates it using the configured command and interval; a CLI
interval enables it for that run and overrides the configured interval while
still using the configured command. CLI overrides are never written back to
`config.json`. Missing `keep_alive` fields fall back to the defaults above.
For safety, the command must be non-empty, at most 4096 characters and free of
control characters; it is passed verbatim to the remote shell, so do not place
untrusted text in it.

**Keep-alive maintains SSH session activity only.** It cannot guarantee that
Google Cloud Shell will preserve a VM against Google's own inactivity or
lifecycle policies, and it is not a substitute for a paid always-on instance.

### `gshell forward <spec> [<spec> ...]`

Opens the normal interactive Cloud Shell session and adds one or more local TCP
listeners before the session starts. A specification is either a single port
(identical local and remote ports) or `LOCAL:REMOTE`. Commas and/or whitespace
separate specifications, and whitespace around commas is harmless:

```sh
gshell forward 8000                       # localhost:8000 -> remote:8000
gshell forward 3000:8000                  # localhost:3000 -> remote:8000
gshell forward 8080:6077,8081:6078        # two explicit mappings
gshell forward 8080:6077 8081:6078        # same, separated by spaces
gshell forward 2244,2243,2255             # identical local/remote ports
gshell forward 2244 2243 2255             # same, separated by spaces
gshell forward 2244,8080:6077,2255 8081:6078
```

Every specification is parsed and validated first. A malformed entry, a
duplicate local port, a value outside 1..65535, more than 16 specifications, or
a local port that is already in use makes the command fail without starting any
listener; existing active forwards are left untouched.

The listeners bind to `127.0.0.1` only. Each accepted connection opens a
direct-tcpip channel on the **existing authenticated SSH session**; GShell does
not open a second connection, start a background process, or add a forwarding
management command. No separate `ssh` process is involved.

The session remains fully interactive: `ls`, `pwd`, editors and Ctrl+C behave
as usual. While in a forwarding session, type the same command again to add
another forward; it is handled locally instead of being sent to the remote
shell. In-band interception only applies to forwarding sessions, never to a
plain `gshell` session, and it stands down automatically while a full-screen
remote application (vim, nano, top, ...) owns the terminal; control keys such
as Ctrl+C, Ctrl+D, Backspace, Tab and arrow keys keep their normal meaning.

```
$ gshell forward 8000
Forwarding localhost:8000 -> remote:8000
$ ls
$ gshell forward 3000:8000, 4000:5000
Forwarding localhost:3000 -> remote:5000
Forwarding localhost:4000 -> remote:5000
$ pwd
/home/mahdiware
$ exit
```

Multiple forwards are tracked internally for that one session. All forwarding
is tied to the current SSH session: exiting GShell closes every tunnel. On SSH
disconnection GShell stops accepting new forwarded connections, releases all
direct-tcpip channels while the libssh2 session is still valid, closes all
local listeners, restores the terminal and exits with a clear error instead of
crashing. Invalid or unavailable local ports are reported as errors; no tunnel
is created in that case. Keep-alive (`-k` / `keep_alive.enabled`) continues to
run on the same connection while forwards are active, and is stopped as soon as
the transport fails.

### `gshell run <command...>`

Joins the arguments with spaces and runs them in Cloud Shell:

```sh
gshell run "git status"
gshell run ls -la
```

### `gshell cp [flags] <sources...> <dest>`

Copies files between the local machine and Cloud Shell. A `remote:` prefix
marks the remote side; `~` refers to the remote home directory.

```sh
gshell cp ./project remote:~/             # upload
gshell cp remote:~/file.txt ./            # download
gshell cp -r ./assets remote:~/site/      # recursive upload
gshell cp --sync ./src remote:~/src/      # copy only files that differ
gshell cp -n ./file remote:~/             # print the planned transfer only
gshell cp -e 'remote:~/*.log' ./          # expand remote source patterns
```

`--recursive` is required when a source is a directory. `--expand` applies to
remote source patterns. `--sync` compares checksums. `--dry-run` still opens
the SSH/SFTP connection and reads checksums, but prints the planned transfers
without changing files.

### `gshell status`

Prints the active account, project, environment state, SSH endpoint and the
number of registered public keys. It reads the Cloud Shell API; it does not
open an SSH session.

### `gshell get-mount-command <mount-dir>`

Prints an `sshfs` command that mounts the Cloud Shell home directory at the
given local path. GShell does not run the command itself.

### `gshell config set <setting> <value>` / `gshell config show`

Saves a setting or prints the values in `config.json`. Supported settings are
`project`, `keep_alive.enabled`, `keep_alive.command` and
`keep_alive.interval`. `config show` does not show `--project`,
`GSHELL_PROJECT` or a CLI keep-alive override. Project IDs must be 6-30
characters, start with a lowercase letter, end with a letter or digit, and
contain only lowercase letters, digits and hyphens. Rewriting the file preserves
any fields GShell does not own.

### `gshell completion <shell>`

Prints a completion script for `bash`, `zsh`, `fish` or `powershell`. For
example:

```sh
gshell completion bash > ~/.local/share/bash-completion/completions/gshell
gshell completion fish > ~/.config/fish/completions/gshell.fish
```

The leaf commands also accept `--no-descriptions` for shorter completions.

`gshell help [command]`, `--help` and `--version` print the built-in CLI help
and version information.

## Automatic connection retry

An intermittent `Error: failed to prepare cloud shell session: request to
cloudshell failed: SSL connect error` was traced to libcurl's
`CURLE_SSL_CONNECT_ERROR` (code 35) in the single-pass HTTP wrapper: a TLS
handshake failure aborted the whole session initialization immediately. The
error string was produced by `curl_easy_strerror()` and propagated unchanged;
there was no retry, no error buffer with TLS detail, and no distinction between
a transient handshake failure and a permanent certificate error. Repeating the
same command later worked because the failure was transient at the
connection/frontend level — not an authentication or project problem.

GShell now routes every Cloud Shell HTTP request through one retry layer:

| Attempt | Delay before attempt |
|---|---|
| 1 | immediate |
| 2 | 1 second |
| 3 | 2 seconds |
| 4 | 4 seconds |
| 5 | 8 seconds |

Delays use bounded exponential backoff with +/-20% random jitter, and a
`Retry-After` response header overrides the computed delay (capped at 30
seconds). Retried failures are transient DNS errors, connection failures,
TLS handshake errors, timeouts, resets, HTTP 408, 429 and retryable 5xx
responses (500/502/503/504). An HTTP 401 refreshes the OAuth token once before a
single retry; invalid credentials (403, `invalid_grant`) and TLS certificate
verification failures are **never** retried. TLS verification remains enabled —
it is not disabled to hide handshake errors — and each attempt uses a fresh
connection to avoid stale TLS sessions.

All HTTP requests and the SSH dial share one retry budget and one retry loop
(`gs_retry_run`).  Attempt numbers therefore keep increasing as the flow moves
from environment lookup to startup to SSH, instead of restarting at 1 in every
stage.  LRO polling and the `RUNNING` wait retry silently inside the startup
spinner, the same way the Go client keeps its single `Starting your Cloud Shell
machine` step spinning while it polls.

Normal output is compact.  Retry status rewrites the current progress line in
place; it never creates a new line, and a successful operation clears it:

```
? Choose Google account: mahdiware@gmail.com
⠋ Starting Cloud Shell...
⠹ Starting Cloud Shell... retrying in 2s (attempt 3)
✓ Cloud Shell ready (50.7s)
⠋ Checking SSH connectivity...
✓ Cloud Shell session established successfully.
```

When no retry is needed, only the spinner and the success line are printed.
On a pipe or log file, retries are written as plain line-based messages with
no terminal control sequences.  Progress and success lines are truncated to
the actual terminal width, so narrow SSH sessions remain readable.

If all attempts fail, the original error detail and the attempt count are
preserved. Add `--verbose` for low-level libcurl error-buffer detail.

The HTTP request timeout (15 s), environment startup timeout (180 s), operation
timeout (600 s) and SSH timeouts (30 s) are separate. GShell waits for the API
to report `RUNNING` before opening SSH, so an environment that is still
starting is never mistaken for an authentication or TLS error.

## Configuration

Project selection is resolved in this order:

1. `--project <project-id>`
2. `GSHELL_PROJECT`
3. `$XDG_CONFIG_HOME/gshell/config.json`, or
   `$HOME/.config/gshell/config.json` when `XDG_CONFIG_HOME` is not set

Other environment variables:

| Variable | Purpose |
|---|---|
| `XDG_CONFIG_HOME` | Base directory for GShell's configuration |
| `HOME` | Fallback configuration location |
| `GSHELL_PROJECT` | Default Cloud Shell project |
| `NO_COLOR` | Disable colored output |
| `TERM` | Terminal type; `dumb` disables color |
| `GSHELL_CLIENT_ID`, `GSHELL_CLIENT_SECRET` | Override the public OAuth client values |

Files GShell writes:

| Path | Mode | Contents |
|---|---|---|
| `accounts/accounts.json` | `0600` | Registered emails and default account |
| `accounts/<encoded-email>.json` | `0600` | One OAuth token per account |
| `config.json` | `0600` | Saved project and keep-alive settings |
| `id_rsa` | `0600` | SSH private key |
| `id_rsa.pub` | `0644` (subject to umask) | SSH public key |

Paths are relative to `$XDG_CONFIG_HOME/gshell` or `$HOME/.config/gshell`.
Characters outside letters, digits, `.`, `_` and `-` in an email are
percent-encoded in the token filename. A legacy `credentials.json`, if
present, is read once and imported into the per-account store; it is not
rewritten.

## Testing

```sh
make test
```

This runs the C unit tests in `tests/test_runner.c` and the PTY selector tests
in `tests/test_selector_pty.py`. The tests use temporary configuration
directories, fake tokens and a loopback mock HTTP server; they do not need or
modify real credentials. Keep-alive is covered without a Google Cloud Shell
connection: interval parsing (units, zero, malformed input, overflow), config
defaults/validation/preservation/CLI precedence, and scheduler lifecycle
(success, failure, timeout, shutdown and no overlapping executions) all use a
mock transport.

The C suite covers retry classification and backoff (including simulated SSL
handshake failures, DNS failures, connection resets, HTTP 429/500/503, retry
limits, `Retry-After`, and recovery after a temporary failure).  It also
checks that one shared retry counter spans stages and that permanent errors
stop immediately.  The PTY tests exercise the progress renderer at narrow and
normal widths: in-place retries, no duplicate lines, clearing on success or
failure, spinner shutdown, terminal restoration on interrupt, and plain
non-TTY output.

You can run the selector tests alone with:

```sh
python3 tests/test_selector_pty.py ./gshell
```

`tests/test_port_forward.c` exercises real SSH direct-tcpip channels against an
sshd that accepts the test key. It skips itself when no test server is
reachable; point it at one with `GS_TEST_SSH_HOST`, `GS_TEST_SSH_PORT`,
`GS_TEST_SSH_USER` and `GS_TEST_SSH_KEY`:

```sh
GS_TEST_SSH_PORT=2222 GS_TEST_SSH_KEY=/path/to/test-key ./tests/test_port_forward
```

Sign-in, token refresh, and successful `status`, `run`, `cp` and SSH sessions
depend on a live Google account and are not exercised by the automated suite.

## Project structure

```text
.
├── .gitignore
├── LICENSE
├── Makefile
├── README.md
├── include/
│   └── gshell.h
├── src/
│   ├── main.c
│   ├── auth/          account registry, OAuth and token storage
│   ├── cli/           command parsing and command implementations
│   ├── cloud/         Cloud Shell API and SSH key handling
│   ├── session/       SSH session and remote command execution
│   ├── terminal/      terminal state, output helpers and account selector
│   ├── transfer/      SFTP upload, download and sync
│   └── utils/         JSON, HTTP, retry policy, crypto and string helpers
└── tests/
    ├── test_runner.c
    └── test_selector_pty.py
```

## Security

- Sign-in uses PKCE. Token files and configuration files are written with
  mode `0600` inside directories created with mode `0700`.
- The SSH private key is written with mode `0600`; the public key is written
  with mode `0644` subject to the process umask.
- Normal CLI output does not contain access tokens. `gshell auth status`
  prints the credential file path, not its contents.
- Keep local configuration files out of version control. The `.gitignore`
  excludes generated binaries, object files and local GShell state.

## License

MIT. See [LICENSE](LICENSE).

## Author

Mohamed Abdifatah (Mahdiware)

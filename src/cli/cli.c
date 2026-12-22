#include "cli.h"

#include "account_select.h"

#include "../auth/accounts.h"
#include "../session/keep_alive.h"
#include "../terminal/selector.h"

#include <ctype.h>
#include <errno.h>

extern const char *gshell_completion_script(const char *shell);

CliContext cli_ctx;

/* Command tree. The command is resolved before its flags are parsed. */
typedef enum {
    CMD_NONE = -1,
    CMD_ROOT = 0,
    CMD_ACCOUNTS, CMD_ACCOUNTS_ADD, CMD_ACCOUNTS_LIST,
    CMD_ACCOUNTS_DEFAULT, CMD_ACCOUNTS_REMOVE,
    CMD_CONFIG, CMD_CONFIG_SET, CMD_CONFIG_SHOW,
    CMD_CP, CMD_RUN, CMD_STATUS, CMD_MOUNT, CMD_FORWARD,
    CMD_COMPLETION, CMD_COMPLETION_BASH, CMD_COMPLETION_ZSH,
    CMD_COMPLETION_FISH, CMD_COMPLETION_POWERSHELL,
    CMD_HELP, CMD_COMPLETE
} CmdId;

typedef struct {
    int verbose;
    int no_color;
    int time;           /* -t / --time: time the interactive SSH session */
    int persistent;     /* -p / --persistent: recover SSH disconnections */
    int help;
    int version;
    int no_descriptions;
    int recursive;
    int expand;
    int sync;
    int dry_run;
    int dash_dash;      /* a "--" ended flag/command parsing */
    char *project;
    char *account;      /* -a / --account: email or prefix */
    char *keep_alive_value; /* -k / --keep-alive interval text */
    long long keep_alive_seconds;
    int keep_alive_set;
    char **pos;
    size_t npos;
    size_t cap;
    char *pending_error;
} Parsed;

static void push_pos(Parsed *p, char *s)
{
    if (p->npos + 2 > p->cap) {
        size_t cap = p->cap ? p->cap * 2 : 16;
        p->pos = gs_realloc(p->pos, cap * sizeof(*p->pos));
        p->cap = cap;
    }
    p->pos[p->npos++] = s;
    p->pos[p->npos] = NULL;
}

/* ---------- command lookup and flag stripping ----------
 * The subcommand is resolved before its flags are parsed. While resolving,
 * only flags already registered at that level are known: root's persistent
 * flags plus a command's local flags. The generated --help/-h and root
 * --version/-v flags are added later, in execute(), so during lookup they
 * are treated as unknown flags and consume a following token. This is why
 * `gshell -h status` prints root help while `gshell status -h` prints
 * status help. */
static int flag_no_opt_defval(CmdId cmd, const char *name)
{
    if (!name) return 0;
    if (strcmp(name, "verbose") == 0 || strcmp(name, "no-color") == 0 ||
        strcmp(name, "time") == 0 || strcmp(name, "t") == 0 ||
        strcmp(name, "persistent") == 0 || strcmp(name, "p") == 0) return 1;
    if (strcmp(name, "project") == 0 || strcmp(name, "account") == 0 || strcmp(name, "a") == 0) return 0;
    if (strcmp(name, "keep-alive") == 0 || strcmp(name, "k") == 0) return 0;
    if (cmd == CMD_CP &&
        (strcmp(name, "recursive") == 0 || strcmp(name, "r") == 0 ||
         strcmp(name, "expand") == 0 || strcmp(name, "e") == 0 ||
         strcmp(name, "sync") == 0 ||
         strcmp(name, "dry-run") == 0 || strcmp(name, "n") == 0)) return 1;
    if ((cmd == CMD_COMPLETION_BASH || cmd == CMD_COMPLETION_ZSH ||
         cmd == CMD_COMPLETION_FISH || cmd == CMD_COMPLETION_POWERSHELL) &&
        strcmp(name, "no-descriptions") == 0) return 1;
    return 0;
}

static CmdId find_next(CmdId cur, const char *name)
{
    if (cur == CMD_ROOT) {
        if (strcmp(name, "accounts") == 0) return CMD_ACCOUNTS;
        if (strcmp(name, "config") == 0) return CMD_CONFIG;
        if (strcmp(name, "cp") == 0) return CMD_CP;
        if (strcmp(name, "run") == 0) return CMD_RUN;
        if (strcmp(name, "status") == 0) return CMD_STATUS;
        if (strcmp(name, "forward") == 0) return CMD_FORWARD;
        if (strcmp(name, "get-mount-command") == 0) return CMD_MOUNT;
        if (strcmp(name, "completion") == 0) return CMD_COMPLETION;
        if (strcmp(name, "help") == 0) return CMD_HELP;
        if (strcmp(name, "__complete") == 0 || strcmp(name, "__completeNoDesc") == 0)
            return CMD_COMPLETE;
    } else if (cur == CMD_ACCOUNTS) {
        if (strcmp(name, "add") == 0) return CMD_ACCOUNTS_ADD;
        if (strcmp(name, "list") == 0) return CMD_ACCOUNTS_LIST;
        if (strcmp(name, "default") == 0) return CMD_ACCOUNTS_DEFAULT;
        if (strcmp(name, "remove") == 0) return CMD_ACCOUNTS_REMOVE;
    } else if (cur == CMD_CONFIG) {
        if (strcmp(name, "set") == 0) return CMD_CONFIG_SET;
        if (strcmp(name, "show") == 0) return CMD_CONFIG_SHOW;
    } else if (cur == CMD_COMPLETION) {
        if (strcmp(name, "bash") == 0) return CMD_COMPLETION_BASH;
        if (strcmp(name, "zsh") == 0) return CMD_COMPLETION_ZSH;
        if (strcmp(name, "fish") == 0) return CMD_COMPLETION_FISH;
        if (strcmp(name, "powershell") == 0) return CMD_COMPLETION_POWERSHELL;
    }
    return CMD_NONE;
}

static void strip_flags(char **tokens, size_t n, CmdId cmd,
                        char ***cmds_out, size_t *ncmds_out)
{
    char **cmds = gs_malloc((n + 1) * sizeof(*cmds));
    size_t nc = 0;
    for (size_t i = 0; i < n; i++) {
        char *s = tokens[i];
        if (strcmp(s, "--") == 0) break;
        size_t rem = n - i - 1;
        if (gs_startswith(s, "--") && !strchr(s, '=') &&
            !flag_no_opt_defval(cmd, s + 2)) {
            if (rem <= 1) break;
            i++;
            continue;
        }
        if (s[0] == '-' && s[1] && s[2] == '\0' && !strchr(s, '=') &&
            !flag_no_opt_defval(cmd, s + 1)) {
            if (rem <= 1) break;
            i++;
            continue;
        }
        if (s[0] && s[0] != '-') cmds[nc++] = s;
    }
    cmds[nc] = NULL;
    *cmds_out = cmds;
    *ncmds_out = nc;
}

static char **args_minus_first_x(char **args, size_t n, const char *x, CmdId cmd,
                                 size_t *nout)
{
    for (size_t pos = 0; pos < n; pos++) {
        char *s = args[pos];
        if (strcmp(s, "--") == 0) break;
        if (gs_startswith(s, "--") && !strchr(s, '=') &&
            !flag_no_opt_defval(cmd, s + 2)) { pos++; continue; }
        if (s[0] == '-' && s[1] && s[2] == '\0' && !strchr(s, '=') &&
            !flag_no_opt_defval(cmd, s + 1)) { pos++; continue; }
        if (s[0] != '-' && strcmp(s, x) == 0) {
            char **ret = gs_malloc(n * sizeof(*ret));
            memcpy(ret, args, pos * sizeof(*ret));
            memcpy(ret + pos, args + pos + 1, (n - pos - 1) * sizeof(*ret));
            *nout = n - 1;
            return ret;
        }
    }
    *nout = n;
    return args;
}

static CmdId find_command(char **tokens, size_t n, char ***rest_out, size_t *nrest,
                          char **legacy_unknown)
{
    CmdId cur = CMD_ROOT;
    char **allocated = NULL; /* owns the current token array, if replaced */
    *legacy_unknown = NULL;
    for (;;) {
        char **cmds = NULL;
        size_t nc = 0;
        strip_flags(tokens, n, cur, &cmds, &nc);
        if (nc == 0) { free(cmds); break; }
        char *next = cmds[0];
        CmdId child = find_next(cur, next);
        free(cmds);
        if (child == CMD_NONE) {
            /* At the root an unknown positional is an account query when
             * accounts are registered (e.g. `gshell mahdiware`). With no
             * accounts it stays an unknown command, as before. */
            if (cur == CMD_ROOT && next[0] != '-' && accounts_current()->n == 0)
                *legacy_unknown = gs_strdup(next);
            break;
        }
        size_t newn = 0;
        char **newtokens = args_minus_first_x(tokens, n, next, cur, &newn);
        if (newtokens != tokens) {
            free(allocated);
            allocated = newtokens;
        }
        tokens = newtokens;
        n = newn;
        cur = child;
    }
    if (allocated && allocated != tokens) free(allocated);
    *rest_out = tokens;
    *nrest = n;
    return cur;
}

/* ---------- flags ---------- */
static int need_value(int argc, char **argv, int *i, const char *flag, char **out)
{
    if (*i + 1 >= argc) { gs_error_set("flag needs an argument: %s", flag); return -1; }
    *out = argv[++(*i)];
    return 0;
}

/* Boolean flag values accepted by the CLI. */
static int set_bool(int *dst, const char *val, const char *display)
{
    if (!val) { *dst = 1; return 0; }
    if (strcmp(val, "1") == 0 || strcmp(val, "t") == 0 || strcmp(val, "T") == 0 ||
        strcmp(val, "TRUE") == 0 || strcmp(val, "true") == 0 || strcmp(val, "True") == 0) {
        *dst = 1;
        return 0;
    }
    if (strcmp(val, "0") == 0 || strcmp(val, "f") == 0 || strcmp(val, "F") == 0 ||
        strcmp(val, "FALSE") == 0 || strcmp(val, "false") == 0 || strcmp(val, "False") == 0) {
        *dst = 0;
        return 0;
    }
    gs_error_set("invalid argument \"%s\" for \"%s\" flag: strconv.ParseBool: parsing \"%s\": invalid syntax",
                 val, display, val);
    return -1;
}

static int parse(int argc, char **argv, CmdId cmd, Parsed *p)
{
    memset(p, 0, sizeof(*p));
    int stop = 0;
    for (int i = 0; i < argc; i++) {
        char *t = argv[i];
        if (stop || strcmp(t, "-") == 0 || t[0] != '-') { push_pos(p, t); continue; }
        if (strcmp(t, "--") == 0) { stop = 1; p->dash_dash = 1; continue; }
        if (gs_startswith(t, "--")) {
            char *eq = strchr(t, '=');
            char name[128];
            size_t nlen = eq ? (size_t)(eq - t - 2) : strlen(t) - 2;
            if (nlen >= sizeof(name)) nlen = sizeof(name) - 1;
            memcpy(name, t + 2, nlen);
            name[nlen] = '\0';
            const char *val = eq ? eq + 1 : NULL;
            if (strcmp(name, "verbose") == 0) {
                if (set_bool(&p->verbose, val, "--verbose") != 0) return -1;
            } else if (strcmp(name, "no-color") == 0) {
                if (set_bool(&p->no_color, val, "--no-color") != 0) return -1;
            } else if (strcmp(name, "time") == 0) {
                if (set_bool(&p->time, val, "-t, --time") != 0) return -1;
            } else if (strcmp(name, "persistent") == 0) {
                if (set_bool(&p->persistent, val, "-p, --persistent") != 0) return -1;
            } else if (strcmp(name, "help") == 0) {
                if (set_bool(&p->help, val, "-h, --help") != 0) return -1;
            } else if (strcmp(name, "version") == 0) {
                if (cmd != CMD_ROOT) {
                    if (asprintf(&p->pending_error, "unknown flag: --version") < 0)
                        p->pending_error = NULL;
                    return 0;
                }
                if (set_bool(&p->version, val, "-v, --version") != 0) return -1;
            } else if (strcmp(name, "project") == 0) {
                if (eq) p->project = eq + 1;
                else if (need_value(argc, argv, &i, "--project", &p->project) != 0) return -1;
            } else if (strcmp(name, "account") == 0 || strcmp(name, "a") == 0) {
                if (eq) p->account = eq + 1;
                else if (need_value(argc, argv, &i, "--account", &p->account) != 0) return -1;
            } else if (strcmp(name, "keep-alive") == 0) {
                if (eq) p->keep_alive_value = eq + 1;
                else if (need_value(argc, argv, &i, "--keep-alive", &p->keep_alive_value) != 0) return -1;
                if (keep_alive_parse_interval(p->keep_alive_value, &p->keep_alive_seconds) != 0) return -1;
                p->keep_alive_set = 1;
            } else if (strcmp(name, "no-descriptions") == 0) {
                if (set_bool(&p->no_descriptions, val, "--no-descriptions") != 0) return -1;
            } else if (cmd == CMD_CP && strcmp(name, "recursive") == 0) {
                if (set_bool(&p->recursive, val, "-r, --recursive") != 0) return -1;
            } else if (cmd == CMD_CP && strcmp(name, "expand") == 0) {
                if (set_bool(&p->expand, val, "-e, --expand") != 0) return -1;
            } else if (cmd == CMD_CP && strcmp(name, "sync") == 0) {
                if (set_bool(&p->sync, val, "--sync") != 0) return -1;
            } else if (cmd == CMD_CP && strcmp(name, "dry-run") == 0) {
                if (set_bool(&p->dry_run, val, "-n, --dry-run") != 0) return -1;
            } else {
                if (asprintf(&p->pending_error, "unknown flag: --%s", name) < 0)
                    p->pending_error = NULL;
                return 0;
            }
        } else {
            for (const char *c = t + 1; *c; c++) {
                const char *val = c[1] == '=' ? c + 2 : NULL;
                char sh = *c;
                if (sh == 'h') {
                    if (set_bool(&p->help, val, "-h, --help") != 0) return -1;
                } else if (sh == 'v') {
                    if (cmd != CMD_ROOT) {
                        const char *rem = val ? t + 1 : c;
                        if (asprintf(&p->pending_error, "unknown shorthand flag: 'v' in -%s", rem) < 0)
                            p->pending_error = NULL;
                        return 0;
                    }
                    if (set_bool(&p->version, val, "-v, --version") != 0) return -1;
                } else if (sh == 't') {
                    if (set_bool(&p->time, val, "-t, --time") != 0) return -1;
                } else if (sh == 'p') {
                    if (set_bool(&p->persistent, val, "-p, --persistent") != 0) return -1;
                } else if (sh == 'a') {
                    if (val) p->account = (char *)val;
                    else if (c[1]) p->account = (char *)c + 1; /* -adeveloper */
                    else if (need_value(argc, argv, &i, "-a", &p->account) != 0) return -1;
                    break;
                } else if (sh == 'k') {
                    /* -k 10m, -k=10m and -k10m are all accepted. */
                    if (val) p->keep_alive_value = (char *)val;
                    else if (c[1]) p->keep_alive_value = (char *)c + 1;
                    else if (need_value(argc, argv, &i, "-k", &p->keep_alive_value) != 0) return -1;
                    if (keep_alive_parse_interval(p->keep_alive_value, &p->keep_alive_seconds) != 0) return -1;
                    p->keep_alive_set = 1;
                    break;
                } else if (cmd == CMD_CP && (sh == 'r' || sh == 'e' || sh == 'n')) {
                    const char *display = sh == 'r' ? "-r, --recursive" :
                                          sh == 'e' ? "-e, --expand" : "-n, --dry-run";
                    int *dst = sh == 'r' ? &p->recursive : sh == 'e' ? &p->expand : &p->dry_run;
                    if (set_bool(dst, val, display) != 0) return -1;
                } else {
                    const char *rem = val ? t + 1 : c;
                    if (asprintf(&p->pending_error, "unknown shorthand flag: '%c' in -%s", sh, rem) < 0)
                        p->pending_error = NULL;
                    return 0;
                }
                if (val) break;
            }
        }
    }
    return 0;
}

static void init_context(Parsed *p)
{
    memset(&cli_ctx, 0, sizeof(cli_ctx));
    cli_ctx.verbose = p->verbose;
    cli_ctx.no_color = p->no_color;
    cli_ctx.time_session = p->time;
    cli_ctx.persistent = p->persistent;
    cli_ctx.project = p->project ? gs_strdup(p->project) : gs_strdup("");
    cli_ctx.keep_alive_cli = p->keep_alive_set;
    cli_ctx.keep_alive_cli_interval = p->keep_alive_seconds;
    ui_init(&cli_ctx.ui, p->verbose, p->no_color);
    gs_retry_state_init(&cli_ctx.retry, NULL);
}

static void print_help_for(CmdId cmd)
{
    switch (cmd) {
    case CMD_ACCOUNTS: print_accounts_help(); return;
    case CMD_ACCOUNTS_ADD: print_accounts_sub_help("add"); return;
    case CMD_ACCOUNTS_LIST: print_accounts_sub_help("list"); return;
    case CMD_ACCOUNTS_DEFAULT: print_accounts_sub_help("default"); return;
    case CMD_ACCOUNTS_REMOVE: print_accounts_sub_help("remove"); return;
    case CMD_CONFIG: print_config_help(); return;
    case CMD_CONFIG_SET: print_config_set_help(); return;
    case CMD_CONFIG_SHOW: print_config_show_help(); return;
    case CMD_CP: print_cp_help(); return;
    case CMD_RUN: print_run_help(); return;
    case CMD_STATUS: print_status_help(); return;
    case CMD_MOUNT: print_mount_help(); return;
    case CMD_FORWARD: print_forward_help(); return;
    case CMD_COMPLETION: print_completion_help(); return;
    case CMD_COMPLETION_BASH: print_completion_shell_help("bash"); return;
    case CMD_COMPLETION_ZSH: print_completion_shell_help("zsh"); return;
    case CMD_COMPLETION_FISH: print_completion_shell_help("fish"); return;
    case CMD_COMPLETION_POWERSHELL: print_completion_shell_help("powershell"); return;
    case CMD_HELP: print_help_help(); return;
    default: print_root_help(1); return;
    }
}

static int handle_help(Parsed *p)
{
    /* Find() has already removed the "help" command token from the args. */
    char **a = p->pos;
    size_t na = p->npos;
    if (na == 0) { print_root_help_to(stdout, 1); return 0; }
    const char *topic = a[0];
    if (strcmp(topic, "help") == 0) { print_help_help(); return 0; }
    if (strcmp(topic, "accounts") == 0) {
        if (na < 2) { print_accounts_help(); return 0; }
        const char *b = a[1];
        if (strcmp(b, "add") == 0 || strcmp(b, "list") == 0 ||
            strcmp(b, "default") == 0 || strcmp(b, "remove") == 0)
            print_accounts_sub_help(b);
        else print_accounts_help();
        return 0;
    }
    if (strcmp(topic, "config") == 0) {
        if (na < 2) { print_config_help(); return 0; }
        if (strcmp(a[1], "set") == 0) print_config_set_help();
        else if (strcmp(a[1], "show") == 0) print_config_show_help();
        else print_config_help();
        return 0;
    }
    if (strcmp(topic, "cp") == 0) { print_cp_help(); return 0; }
    if (strcmp(topic, "run") == 0) { print_run_help(); return 0; }
    if (strcmp(topic, "status") == 0) { print_status_help(); return 0; }
    if (strcmp(topic, "get-mount-command") == 0) { print_mount_help(); return 0; }
    if (strcmp(topic, "forward") == 0) { print_forward_help(); return 0; }
    if (strcmp(topic, "completion") == 0) {
        if (na < 2) { print_completion_help(); return 0; }
        const char *b = a[1];
        if (strcmp(b, "bash") == 0 || strcmp(b, "zsh") == 0 || strcmp(b, "fish") == 0 ||
            strcmp(b, "powershell") == 0) print_completion_shell_help(b);
        else print_completion_help();
        return 0;
    }
    fprintf(stderr, "Unknown help topic [`%s`]\n", topic);
    print_root_help_error_to(stderr);
    return 0;
}

static int startswith_fold(const char *s, const char *prefix)
{
    size_t n = strlen(prefix);
    if (strlen(s) < n) return 0;
    for (size_t i = 0; i < n; i++)
        if (tolower((unsigned char)s[i]) != tolower((unsigned char)prefix[i])) return 0;
    return 1;
}

/* Command suggestions: Levenshtein distance <= 2 (case-insensitive) or a
 * case-insensitive prefix match, in command registration order. */
static int levenshtein(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    int prev[64], cur[64];
    /* The arrays hold lb + 1 entries; refuse inputs that cannot fit. */
    if (lb >= 64) return 3;
    for (size_t j = 0; j <= lb; j++) prev[j] = (int)j;
    for (size_t i = 1; i <= la; i++) {
        cur[0] = (int)i;
        for (size_t j = 1; j <= lb; j++) {
            int cost = tolower((unsigned char)a[i - 1]) == tolower((unsigned char)b[j - 1]) ? 0 : 1;
            int m = prev[j] + 1;
            if (cur[j - 1] + 1 < m) m = cur[j - 1] + 1;
            if (prev[j - 1] + cost < m) m = prev[j - 1] + cost;
            cur[j] = m;
        }
        memcpy(prev, cur, (lb + 1) * sizeof(int));
    }
    return prev[lb];
}

static void unknown_command_error(const char *name)
{
    static const char *const order[] = {
        "accounts", "auth", "config", "cp", "forward", "get-mount-command", "run", "status",
        "completion", "help"
    };
    Str s;
    str_init(&s);
    str_appendf(&s, "unknown command \"%s\" for \"gshell\"", name);
    int nsuggest = 0;
    Str suggestions;
    str_init(&suggestions);
    for (size_t i = 0; i < sizeof(order) / sizeof(order[0]); i++) {
        const char *c = order[i];
        if (levenshtein(name, c) <= 2 || startswith_fold(c, name)) {
            if (nsuggest++) str_append(&suggestions, "\n");
            str_appendf(&suggestions, "\t%s", c);
        }
    }
    if (nsuggest) {
        str_append(&s, "\n\nDid you mean this?\n");
        str_append(&s, suggestions.data);
        str_append(&s, "\n");
    }
    str_free(&suggestions);
    gs_error_set("%s", s.data);
    str_free(&s);
}

static int completion_output(CmdId cmd, Parsed *p)
{
    const char *shell = NULL;
    switch (cmd) {
    case CMD_COMPLETION_BASH: shell = "bash"; break;
    case CMD_COMPLETION_ZSH: shell = "zsh"; break;
    case CMD_COMPLETION_FISH: shell = "fish"; break;
    case CMD_COMPLETION_POWERSHELL: shell = "powershell"; break;
    default: break;
    }
    if (shell) {
        if (p->npos > 0) {
            gs_error_set("unknown command \"%s\" for \"gshell completion %s\"", p->pos[0], shell);
            return -1;
        }
        if (p->no_descriptions) {
            char *variant = gshell_completion_script_nodesc(shell);
            fputs(variant, stdout);
            free(variant);
        } else {
            fputs(gshell_completion_script(shell), stdout);
        }
        return 0;
    }
    if (p->npos == 0) { print_completion_help(); return 0; }
    const char *name = p->pos[0];
    const char *script = gshell_completion_script(name);
    if (!script) { print_completion_help(); return 0; }
    if (p->npos > 1) {
        gs_error_set("unknown command \"%s\" for \"gshell completion %s\"", p->pos[1], name);
        return -1;
    }
    if (p->no_descriptions) {
        char *variant = gshell_completion_script_nodesc(name);
        fputs(variant, stdout);
        free(variant);
    } else {
        fputs(script, stdout);
    }
    return 0;
}

static int dispatch(CmdId cmd, Parsed *p)
{
    switch (cmd) {
    case CMD_ACCOUNTS: print_accounts_help(); return 0;
    case CMD_ACCOUNTS_ADD:
        if (p->npos > 1) {
            gs_error_set("accepts at most 1 arg(s), received %d", (int)p->npos);
            return -1;
        }
        return cmd_accounts_add(p->npos ? p->pos[0] : NULL);
    case CMD_ACCOUNTS_LIST: return cmd_accounts_list();
    case CMD_ACCOUNTS_DEFAULT:
        if (p->npos != 1) {
            gs_error_set("accepts 1 arg(s), received %d", (int)p->npos);
            return -1;
        }
        return cmd_accounts_default(p->pos[0]);
    case CMD_ACCOUNTS_REMOVE:
        if (p->npos != 1) {
            gs_error_set("accepts 1 arg(s), received %d", (int)p->npos);
            return -1;
        }
        return cmd_accounts_remove(p->pos[0]);
    case CMD_CONFIG: print_config_help(); return 0;
    case CMD_CONFIG_SET:
        if (p->npos != 2) {
            gs_error_set("accepts 2 arg(s), received %d", (int)p->npos);
            return -1;
        }
        return cmd_config_set(p->pos[0], p->pos[1]);
    case CMD_CONFIG_SHOW: return cmd_config_show();
    case CMD_CP:
        if (p->npos < 2) {
            gs_error_set("requires at least 2 arg(s), only received %d", (int)p->npos);
            return -1;
        }
        return cmd_cp(p->pos, p->npos, p->recursive, p->expand, p->sync, p->dry_run);
    case CMD_RUN:
        if (p->npos < 1) { gs_error_set("requires at least 1 arg(s), only received 0"); return -1; }
        return cmd_run(p->pos, p->npos);
    case CMD_STATUS: return cmd_status();
    case CMD_MOUNT:
        if (p->npos != 1) {
            gs_error_set("accepts 1 arg(s), received %d", (int)p->npos);
            return -1;
        }
        return cmd_mount(p->pos[0]);
    case CMD_FORWARD:
        if (p->npos < 1) {
            gs_error_set("requires at least 1 arg(s), only received 0");
            return -1;
        }
        return cmd_forward(p->pos, p->npos);
    case CMD_COMPLETION:
    case CMD_COMPLETION_BASH: case CMD_COMPLETION_ZSH:
    case CMD_COMPLETION_FISH: case CMD_COMPLETION_POWERSHELL:
        return completion_output(cmd, p);
    case CMD_HELP: return handle_help(p);
    default: return cmd_session();
    }
}

static int is_accounts_cmd(CmdId cmd)
{
    return cmd == CMD_ACCOUNTS || cmd == CMD_ACCOUNTS_ADD ||
           cmd == CMD_ACCOUNTS_LIST || cmd == CMD_ACCOUNTS_DEFAULT ||
           cmd == CMD_ACCOUNTS_REMOVE;
}

/* Commands that act on a Cloud Shell connection need a resolved account.
 * Auth/login, account management, config, completion and help do not. */
static int requires_account(CmdId cmd)
{
    switch (cmd) {
    case CMD_ROOT:
    case CMD_CP:
    case CMD_RUN:
    case CMD_STATUS:
    case CMD_MOUNT:
    case CMD_FORWARD:
        return 1;
    default:
        return 0;
    }
}

/* Pick the account for this invocation.  The result is stored in the process
 * registry and used by auth_get_token(), so the Cloud Shell connection code
 * needs no account-specific handling.  All commands share this one path:
 * explicit -a/--account, then a positional account (root only), then the
 * interactive selector, then the single-account shortcut.  In particular,
 * `cp` must never silently fall back to the default account. */
static int select_account(CmdId cmd, Parsed *p)
{
    if (is_accounts_cmd(cmd) || !requires_account(cmd)) return 0;
    Accounts *a = accounts_current();
    int root = (cmd == CMD_ROOT);
    const char *query = p->account;
    /* After "--" (or for a lone "-") a positional is not an account query:
     * keep the original "pass it through" behaviour. */
    int positional_is_query = root && !p->dash_dash && p->npos > 0 &&
                              p->pos[0] && p->pos[0][0] != '-';

    if (root && (positional_is_query || query) && p->npos > (query ? 0 : 1)) {
        gs_error_set("accepts at most 1 arg(s), received %d", (int)p->npos);
        return -1;
    }
    if (positional_is_query && !query) query = p->pos[0];

    /* Let dispatch report malformed invocations first (argument counts are
     * validated before the command body runs). */
    if (cmd == CMD_CP && p->npos < 2) return 0;
    if (cmd == CMD_RUN && p->npos < 1) return 0;
    if (cmd == CMD_MOUNT && p->npos != 1) return 0;
    if (cmd == CMD_FORWARD && p->npos < 1) return 0;
    /* With "--" or a lone "-", a root positional is not an account query.
     * Keep the historical missing-credentials error when none are registered. */
    if (root && !query && (p->dash_dash || (p->npos > 0 && !positional_is_query)) &&
        (a->n == 0 || a->load_err == GS_ERR_NO_CREDENTIALS))
        return 0;

    char *email = NULL;
    int rc = account_resolve_any(query, &email);
    if (rc != 0) {
        if (rc == GS_ERR_NO_ACCOUNTS) {
            if (cmd == CMD_ROOT || cmd == CMD_CP) {
                fprintf(stderr, "No Google accounts found.\n");
                fprintf(stderr, "Add one with: gshell accounts add\n");
            } else {
                /* Read-only commands share the same account setup hint. */
                fprintf(stderr, "Not authenticated.\n");
                fprintf(stderr, "Add one with: gshell accounts add\n");
            }
        }
        free(email);
        return rc;
    }
    rc = accounts_set_active(a, email);
    free(email);
    return rc;
}

/* Every invocation leaves through this one place to release the CLI context.
 * Elapsed-time reporting is opt-in and belongs to the interactive SSH session
 * boundary (cmd_session), never here: non-interactive commands stay silent. */
static int finish(int rc, Parsed *p, char **rest, char **argv, int ui_ready)
{
    if (ui_ready) ui_destroy(&cli_ctx.ui);
    free(cli_ctx.project);
    cli_ctx.project = NULL;
    if (p) {
        free(p->pending_error);
        free(p->pos);
    }
    if (rest && rest != argv + 1) free(rest);
    return rc < 0 ? 1 : rc;
}

int cli_main(int argc, char **argv)
{
    /* The hidden completion protocol receives arguments verbatim; in
     * particular a trailing "--" is the token being completed, not an
     * end-of-flags marker. */
    if (argc > 1 && (strcmp(argv[1], "__complete") == 0 ||
                     strcmp(argv[1], "__completeNoDesc") == 0)) {
        int no_desc = strcmp(argv[1], "__completeNoDesc") == 0;
        int rc = cmd_complete(argv + 2, (size_t)(argc - 2), no_desc);
        if (rc != 0) fprintf(stderr, "Error: %s\n", gs_error());
        return rc != 0 ? 1 : 0;
    }

    char **rest = NULL;
    size_t nrest = 0;
    char *legacy_unknown = NULL;
    CmdId cmd = find_command(argv + 1, (size_t)(argc - 1), &rest, &nrest, &legacy_unknown);
    if (legacy_unknown) {
        unknown_command_error(legacy_unknown);
        fprintf(stderr, "Error: %s\n", gs_error());
        free(legacy_unknown);
        return finish(1, NULL, rest, argv, 0);
    }

    Parsed p;
    if (parse((int)nrest, rest, cmd, &p) != 0) {
        fprintf(stderr, "Error: %s\n", gs_error());
        return finish(1, &p, rest, argv, 0);
    }
    if (p.pending_error) {
        fprintf(stderr, "Error: %s\n", p.pending_error);
        return finish(1, &p, rest, argv, 0);
    }

    /* Help is checked before version, and --help is valid on every command. */
    if (p.help) {
        init_context(&p);
        if (cmd == CMD_HELP) handle_help(&p); else print_help_for(cmd);
        return finish(0, &p, rest, argv, 1);
    }
    if (cmd == CMD_ROOT && p.version) {
        printf("gshell version %s\n", GS_VERSION);
        return finish(0, &p, rest, argv, 0);
    }

    init_context(&p);
    int rc = select_account(cmd, &p);
    if (rc == 0) rc = dispatch(cmd, &p);

    if (rc == GS_ERR_NO_CREDENTIALS) {
        fprintf(stderr, "Not authenticated.\nAdd one with: gshell accounts add\n");
        rc = 1;
    } else if (rc == GS_ERR_CANCELLED || rc == GS_ERR_NO_ACCOUNTS) {
        /* The selector or the account hint already explained what happened. */
        rc = 1;
    } else if (rc != 0) {
        fprintf(stderr, "Error: %s\n", gs_error());
        /* A positive status is a real remote command exit code: keep it so
         * `gshell run` can be used in scripts.  Internal failures are negative
         * (GS_ERR_*) and collapse to 1. */
        if (rc < 0) rc = 1;
    }
    return finish(rc, &p, rest, argv, 1);
}

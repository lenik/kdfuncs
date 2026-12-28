/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "cli.h"

int g_console;
const char *g_master;
int g_in_shell;
char g_fd_pass[512];
char g_fd_master[512];

const char *fd_secret(const char *arg, char *buf) {
    if (read_secret_fd(arg, buf, 512) != 0) {
        fprintf(stderr, _("kdp: cannot read secret from file descriptor %s\n"), arg);
        return NULL;
    }
    return buf;
}

const cmd_info CMDS[NCMDS] = {
    {"login", "login [OPTIONS] [USER] [PASSPHRASE]",
     "-P\0--passphrase\0--passphrase-fd\0-r\0--hint\0-e\0--expire\0-w\0--timeout\0", 0},
    {"logout", "logout", "", 0},
    {"status", "status", "", 0},
    {"users", "users", "", 0},
    {"passphrase", "passphrase [OPTIONS] [PASSPHRASE]", "-N\0--new-passphrase\0--new-passphrase-fd\0-r\0--hint\0", 0},
    {"add", "add [OPTIONS] PROFILE [PASSWORD]",
     "-c\0--charset\0-t\0--type\0-l\0--length\0-y\0--year\0--no-year\0-m\0--month\0--no-month\0"
     "-0\0--none\0-A\0--alnum\0-a\0--alpha\0-u\0--uppercase\0-n\0--number\0-p\0--punct\0"
     "-P\0--passphrase\0--passphrase-fd\0-Q\0--master-password\0--master-password-fd\0"
     "-r\0--hint\0--legacy\0--kdf-version\0",
     0},
    {"remove", "remove [OPTIONS] PROFILE", "-P\0--passphrase\0--passphrase-fd\0-f\0--force\0", 0},
    {"ls", "ls [OPTIONS]", "-P\0--passphrase\0--passphrase-fd\0", 0},
    {"use", "use [OPTIONS] [PROFILE]", "-P\0--passphrase\0--passphrase-fd\0", 0},
    {"generate", "generate [OPTIONS] SALT...",
     "-c\0--console\0-b\0--copy\0-s\0--selection\0-n\0--lookback\0-u\0--user\0"
     "-P\0--passphrase\0--passphrase-fd\0-p\0--profile\0-Q\0--master-password\0"
     "--master-password-fd\0",
     0},
    {"decode", "decode MNEMONIC...", "", 0},
    {"help", "help [COMMAND]", "", 0},
    {"exit", "exit", "", 1},
    {"quit", "quit", "", 1},
};

/* Resolve an exact name or unique prefix. *ambiguous is set on conflicts. */
const cmd_info *resolve_command(const char *s, int *ambiguous) {
    if (ambiguous) {
        *ambiguous = 0;
    }
    if (!s || !*s) {
        return NULL;
    }
    if (strcmp(s, "?") == 0) {
        s = "help";
    }
    size_t len = strlen(s);
    const cmd_info *hit = NULL;
    int count = 0;
    for (int i = 0; i < NCMDS; i++) {
        if (CMDS[i].shell_only && !g_in_shell) {
            continue;
        }
        if (strcmp(s, CMDS[i].name) == 0) {
            return &CMDS[i];
        }
        if (!g_in_shell) {
            continue; /* prefixes are shell-only so top-level salts stay unambiguous */
        }
        if (strncmp(s, CMDS[i].name, len) == 0) {
            hit = &CMDS[i];
            count++;
        }
    }
    if (count > 1) {
        if (ambiguous) {
            *ambiguous = 1;
        }
        return NULL;
    }
    return hit;
}

void report_ambiguous(const char *s) {
    fprintf(stderr, _("kdp: ambiguous command: %s ("), s);
    int first = 1;
    size_t len = strlen(s);
    for (int i = 0; i < NCMDS; i++) {
        if ((CMDS[i].shell_only && !g_in_shell) || strncmp(s, CMDS[i].name, len) != 0) {
            continue;
        }
        fprintf(stderr, "%s%s", first ? "" : ", ", CMDS[i].name);
        first = 0;
    }
    fputs(")\n", stderr);
}

static void opt_line(FILE *out, const char *flag, const char *desc) {
    fprintf(out, "  %-30s %.*s\n", flag, (int)strcspn(desc, "\n"), desc);
}

static const char *cmd_summary(const char *name) {
    if (!strcmp(name, "login")) {
        return _("create vault or unlock existing\n");
    }
    if (!strcmp(name, "logout")) {
        return _("clear session\n");
    }
    if (!strcmp(name, "status")) {
        return _("show current login and profile");
    }
    if (!strcmp(name, "users")) {
        return _("list users");
    }
    if (!strcmp(name, "passphrase")) {
        return _("change vault unlock passphrase (after login)\n");
    }
    if (!strcmp(name, "add")) {
        return _("create/update a profile\n");
    }
    if (!strcmp(name, "remove")) {
        return _("remove a profile\n");
    }
    if (!strcmp(name, "ls")) {
        return _("list profiles\n");
    }
    if (!strcmp(name, "use")) {
        return _("select / show active profile\n");
    }
    if (!strcmp(name, "generate")) {
        return _("derive password from active profile\n");
    }
    if (!strcmp(name, "decode")) {
        return _("normalize BIP-39 word password\n");
    }
    if (!strcmp(name, "help")) {
        return _("show help for kdp or a command");
    }
    return _("leave the shell\n");
}

static void pass_help(FILE *out) {
    opt_line(out, "-P, --passphrase PASSPHRASE", _("vault unlock passphrase"));
    opt_line(out, "    --passphrase-fd FD", _("read the passphrase from file descriptor FD"));
}

static void master_fd_help(FILE *out) {
    opt_line(out, "    --master-password-fd FD",
             _("read the master password from file descriptor FD"));
}

static void cmd_options_help(FILE *out, const char *name) {
    if (!strcmp(name, "login")) {
        pass_help(out);
        opt_line(out, "-r, --hint TEXT", _("passphrase reminder text"));
        opt_line(out, "-e, --expire DATE", _("session expiry date (YYYY-MM-DD[ HH:MM] or @EPOCH)"));
        opt_line(out, "-w, --timeout DURATION", _("session lifetime (30s, 5m, 2h, 1d; default 8h; 0 disables)"));
    } else if (!strcmp(name, "passphrase")) {
        opt_line(out, "-N, --new-passphrase PASSPHRASE", _("new vault unlock passphrase"));
        opt_line(out, "    --new-passphrase-fd FD", _("read the passphrase from file descriptor FD"));
        opt_line(out, "-r, --hint TEXT", _("passphrase reminder text"));
    } else if (!strcmp(name, "add")) {
        opt_line(out, "-c, --charset NAME", "base32|bip39|base58|base62|base85|owasp95");
        opt_line(out, "-t, --type TYPE", "pbkdf2|argon2");
        opt_line(out, "-l, --length NUM", _("output symbol count (default 12)"));
        opt_line(out, "-y, --year", _("include @YYYY in salt\n"));
        opt_line(out, "    --no-year", _("stop including the year in salt"));
        opt_line(out, "-m, --month", _("include @MM in salt (with -y: @YYYYMM)\n"));
        opt_line(out, "    --no-month", _("stop including the month in salt"));
        opt_line(out, "-0, --none", _("disable strategy"));
        opt_line(out, "-A, --alnum", _("require an uppercase letter and a digit"));
        opt_line(out, "-a, --alpha", _("require a letter"));
        opt_line(out, "-u, --uppercase", _("require an uppercase letter"));
        opt_line(out, "-n, --number", _("require a digit"));
        opt_line(out, "-p, --punct", _("require punctuation"));
        pass_help(out);
        opt_line(out, "-Q, --master-password PASSWORD", _("profile master password"));
        master_fd_help(out);
        opt_line(out, "    --legacy", _("use the legacy 72-bit derivation"));
        opt_line(out, "    --kdf-version N", _("derivation version (1, 2, or 3; default 3)"));
        opt_line(out, "-r, --hint TEXT", _("master password reminder text"));
    } else if (!strcmp(name, "remove") || !strcmp(name, "ls") || !strcmp(name, "use")) {
        pass_help(out);
        if (!strcmp(name, "remove")) {
            opt_line(out, "-f, --force", _("remove without asking for confirmation"));
        }
    } else if (!strcmp(name, "generate")) {
        opt_line(out, "-c, --console", _("print result to stdout\n"));
        opt_line(out, "-b, --copy", _("copy to clipboard (default)\n"));
        opt_line(out, "-s, --selection", _("copy to primary selection\n"));
        opt_line(out, "-n, --lookback N", _("emit N dated results (year/month profiles)\n"));
        opt_line(out, "-u, --user USER", _("use this user for this run only"));
        opt_line(out, "-P, --passphrase PASSPHRASE", _("use this passphrase for this run only"));
        opt_line(out, "    --passphrase-fd FD", _("read the passphrase from file descriptor FD"));
        opt_line(out, "-p, --profile PROFILE", _("use this profile for this run only"));
        opt_line(out, "-Q, --master-password PASSWORD",
                 _("use this master password for this run only"));
        master_fd_help(out);
    }
}

void cmd_help(FILE *out, const cmd_info *c) {
    fprintf(out, _("Usage: kdp %s\n"), c->synopsis);
    const char *sum = cmd_summary(c->name);
    fprintf(out, "%.*s\n\n", (int)strcspn(sum, "\n"), sum);
    fputs(_("Options:\n"), out);
    cmd_options_help(out, c->name);
    opt_line(out, "-h, --help", _("display this help and exit\n"));
    if (!strcmp(c->name, "status")) {
        fputs(_("\nExits with status 1 when not logged in.\n"), out);
    }
    if (!strcmp(c->name, "add")) {
        fputs(_("\nDefault strategy: -Ap\n"), out);
    }
}

void usage(FILE *out) {
    fputs(_("Usage: kdp [OPTION]... [COMMAND [ARGS]...]\n"
            "       kdp [OPTION]... SALT...\n"
            "Key-derived password manager. Default UI is the TUI; -i starts a shell.\n"
            "With SALT arguments, derive passwords and exit (clipboard, or -c stdout).\n"),
          out);
    fputs("\n", out);
    fputs(_("Options:\n"), out);
    opt_line(out, "-c, --console", _("write result to stdout instead of clipboard\n"));
    opt_line(out, "-i, --interactive", _("readline shell mode\n"));
    opt_line(out, "-t, --tui", _("TUI mode (default when no SALT/COMMAND)\n"));
    opt_line(out, "-g, --gui", _("wxWidgets GUI (same behavior as TUI)\n"));
    opt_line(out, "-P, --passphrase PASSPHRASE",
             _("candidate unlock passphrase (repeatable; empty allowed)\n"));
    opt_line(out, "    --passphrase-fd FD", _("read the passphrase from file descriptor FD"));
    opt_line(out, "-Q, --master-password PASSWORD", _("use this master password for this run only"));
    master_fd_help(out);
    opt_line(out, "    --color[=WHEN]", _("TUI color highlights: auto (default), always, never\n"));
    opt_line(out, "-v, --verbose", _("more verbose logging\n"));
    opt_line(out, "-q, --quiet", _("less logging\n"));
    opt_line(out, "-h, --help", _("display this help and exit\n"));
    opt_line(out, "    --version", _("output version information and exit\n"));
    fputs("\n", out);
    fputs(_("Commands (unique prefixes accepted in the shell):\n"), out);
    for (int i = 0; i < NCMDS; i++) {
        if (CMDS[i].shell_only) {
            continue;
        }
        const char *sum = cmd_summary(CMDS[i].name);
        fprintf(out, "  %-34s %.*s\n", CMDS[i].synopsis, (int)strcspn(sum, "\n"), sum);
    }
    const char *leave = _("leave the shell\n");
    fprintf(out, "  %-34s %.*s\n", "exit / quit", (int)strcspn(leave, "\n"), leave);
    fputs("\n", out);
    fputs(_("Run 'kdp COMMAND --help' for command options.\n"), out);
    fputs(_("Environment: KDP_PASSPHRASE, KDP_MASTER_PASSWORD, KDP_TIMEOUT, KDP_CLIPBOARD_TIMEOUT.\n"), out);
    fprintf(out, _("Report bugs to: <%s>\n"), PROJECT_EMAIL);
}

int cmd_usage_error(const char *name) {
    const cmd_info *c = resolve_command(name, NULL);
    fprintf(stderr, _("kdp: usage: kdp %s\n"), c->synopsis);
    return 1;
}

int no_extra_args(const char *name, int argc, char **argv, int idx) {
    if (idx < argc) {
        fprintf(stderr, _("kdp: unexpected argument: %s\n"), argv[idx]);
        return cmd_usage_error(name);
    }
    return 0;
}

int load_user_vault(const char *user, vault *v) {
    if (!vault_valid_user(user)) {
        fprintf(stderr, _("kdp: invalid user name: %s\n"), user);
        return -1;
    }
    if (vault_load(user, v) != 0) {
        fprintf(stderr, _("kdp: failed to load vault for %s\n"), user);
        return -1;
    }
    return 0;
}

int save_vault(vault *v) {
    if (vault_save(v) != 0) {
        fprintf(stderr, _("kdp: failed to save vault\n"));
        return -1;
    }
    return 0;
}

int require_session(kdp_session *sess) {
    if (session_load(sess) == 0) {
        return 0;
    }
    if (auth_try_unlock_any(sess) == 0) {
        return 0;
    }
    fprintf(stderr, _("kdp: not logged in\n"));
    return -1;
}

/*
 * Resolve the session for a command. An explicit -P passphrase is used for
 * this invocation only and does not change the saved session.
 */
int command_session(kdp_session *sess, const char *passphrase) {
    if (!passphrase) {
        return require_session(sess);
    }
    kdp_session cur;
    if (session_load(&cur) == 0) {
        vault v;
        if (load_user_vault(cur.user, &v) != 0) {
            return -1;
        }
        int ok = vault_check_passphrase(&v, passphrase) == 0;
        vault_free(&v);
        if (!ok) {
            fprintf(stderr, _("kdp: invalid passphrase\n"));
            return -1;
        }
        *sess = cur;
        snprintf(sess->passphrase, sizeof sess->passphrase, "%s", passphrase);
        return 0;
    }
    if (auth_find_any(passphrase, sess) == 0) {
        return 0;
    }
    fprintf(stderr, _("kdp: invalid passphrase\n"));
    return -1;
}

/* Optional reminder prompt, only when attached to a terminal. */
void prompt_hint(char *buf, size_t buflen) {
    buf[0] = '\0';
    if (!isatty(STDIN_FILENO)) {
        return;
    }
    fprintf(stderr, "%s ", _("Hint (optional):"));
    fflush(stderr);
    if (!fgets(buf, (int)buflen, stdin)) {
        buf[0] = '\0';
        return;
    }
    buf[strcspn(buf, "\n")] = '\0';
}

int g_force;

int simple_opts(const char *name, int argc, char **argv, const char **passphrase,
                       int *done) {
    *done = 0;
    g_force = 0;
    optind = 0;
    static const struct option with_p[] = {
        {"force", no_argument, NULL, 'f'},
        {"passphrase", required_argument, NULL, 'P'},
        {"passphrase-fd", required_argument, NULL, OPT_PFD},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };
    int rm = strcmp(name, "remove") == 0;
    const struct option *lo = rm ? with_p : passphrase ? with_p + 1 : with_p + 3;
    const char *so = rm ? "fP:h" : passphrase ? "P:h" : "h";
    for (;;) {
        int c = getopt_long(argc, argv, so, lo, NULL);
        if (c == -1) {
            return 0;
        }
        switch (c) {
        case 'f':
            g_force = 1;
            break;
        case 'P':
            *passphrase = optarg;
            break;
        case OPT_PFD:
            if (!(*passphrase = fd_secret(optarg, g_fd_pass))) {
                *done = 1;
                return 1;
            }
            break;
        case 'h':
            cmd_help(stdout, resolve_command(name, NULL));
            *done = 1;
            return 0;
        default:
            *done = 1;
            return cmd_usage_error(name);
        }
    }
}

static const char *date_tag(const vault_profile *p) {
    if (p->include_month && p->include_year) {
        return "ym";
    }
    if (p->include_month) {
        return "month";
    }
    if (p->include_year) {
        return "year";
    }
    return "-";
}

void print_profile_settings(const vault_profile *p) {
    char strat[16];
    strategy_format(p->strategy, strat, sizeof strat);
    printf("charset=%-8s strategy=%-4s type=%-7s length=%u date=%s", charset_name(p->charset),
           strat, kdf_type_name(p->type), p->length, date_tag(p));
    if (p->kdf_version == KDF_VERSION_LEGACY) {
        fputs(" legacy", stdout);
    } else if (p->kdf_version != KDF_VERSION_CURRENT) {
        printf(" v%d", p->kdf_version);
    }
    if (p->hint[0]) {
        printf(" hint=%s", p->hint);
    }
    putchar('\n');
}

static int collect_user(const char *user, void *arg) {
    char ***list = arg;
    size_t n = 0;
    while (*list && (*list)[n]) {
        n++;
    }
    char **nl = realloc(*list, (n + 2) * sizeof *nl);
    if (!nl) {
        return -1;
    }
    *list = nl;
    nl[n] = strdup(user);
    nl[n + 1] = NULL;
    return nl[n] ? 0 : -1;
}

static int cmp_str(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

char **list_users(size_t *count) {
    char **list = NULL;
    vault_foreach_user(collect_user, &list);
    size_t n = 0;
    while (list && list[n]) {
        n++;
    }
    if (n > 1) {
        qsort(list, n, sizeof *list, cmp_str);
    }
    *count = n;
    return list;
}

void free_users(char **list) {
    if (!list) {
        return;
    }
    for (size_t i = 0; list[i]; i++) {
        free(list[i]);
    }
    free(list);
}

int parse_int_range(const char *s, int lo, int hi, int *out) {
    char *end;
    long n = strtol(s, &end, 10);
    if (end == s || *end || n < lo || n > hi) {
        return -1;
    }
    *out = (int)n;
    return 0;
}


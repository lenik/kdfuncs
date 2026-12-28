/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "auth.h"
#include "charset.h"
#include "config.h"
#include "generate.h"
#include "gui.h"
#include "kdf.h"
#include "session.h"
#include "strategy.h"
#include "tui.h"
#include "util.h"
#include "vault.h"

#include <bas/locale/i18n.h>
#include <bas/log/deflog.h>
#include <bas/proc/env.h>

#include <openssl/crypto.h>

#include <ctype.h>
#include <getopt.h>
#include <readline/history.h>
#include <readline/readline.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

define_logger();

enum { OPT_VERSION = 256, OPT_COLOR = 257, OPT_NO_YEAR = 258, OPT_NO_MONTH = 259 };

enum { RUN_TUI = 0, RUN_SHELL = 1, RUN_GUI = 2 };

#define SHELL_EXIT (-2)

static int g_console;
static const char *g_master;
static int g_in_shell;

static int parse_color_mode(const char *s) {
    if (!s || !*s || strcmp(s, "auto") == 0) {
        return TUI_COLOR_AUTO;
    }
    if (strcmp(s, "always") == 0 || strcmp(s, "yes") == 0 || strcmp(s, "force") == 0) {
        return TUI_COLOR_ALWAYS;
    }
    if (strcmp(s, "never") == 0 || strcmp(s, "no") == 0 || strcmp(s, "none") == 0) {
        return TUI_COLOR_NEVER;
    }
    return -1;
}

typedef struct {
    const char *name;
    const char *synopsis;
    const char *opts; /* NULL-separated list terminated by "" */
    int shell_only;
} cmd_info;

static const cmd_info CMDS[] = {
    {"login", "login [OPTIONS] [USER] [PASSPHRASE]",
     "-P\0--passphrase\0-r\0--hint\0-e\0--expire\0-w\0--timeout\0", 0},
    {"logout", "logout", "", 0},
    {"status", "status", "", 0},
    {"users", "users", "", 0},
    {"passphrase", "passphrase [OPTIONS] [PASSPHRASE]", "-P\0--passphrase\0-r\0--hint\0", 0},
    {"add", "add [OPTIONS] PROFILE [PASSWORD]",
     "-c\0--charset\0-t\0--type\0-l\0--length\0-y\0--year\0--no-year\0-m\0--month\0--no-month\0"
     "-0\0--none\0-A\0--alnum\0-a\0--alpha\0-u\0--uppercase\0-n\0--number\0-p\0--punct\0"
     "-P\0--passphrase\0-Q\0--master-password\0-r\0--hint\0",
     0},
    {"remove", "remove [OPTIONS] PROFILE", "-P\0--passphrase\0", 0},
    {"ls", "ls [OPTIONS]", "-P\0--passphrase\0", 0},
    {"use", "use [OPTIONS] [PROFILE]", "-P\0--passphrase\0", 0},
    {"generate", "generate [OPTIONS] SALT...",
     "-c\0--console\0-b\0--copy\0-s\0--selection\0-n\0--lookback\0-u\0--user\0"
     "-P\0--passphrase\0-p\0--profile\0-Q\0--master-password\0",
     0},
    {"decode", "decode MNEMONIC...", "", 0},
    {"help", "help [COMMAND]", "", 0},
    {"exit", "exit", "", 1},
    {"quit", "quit", "", 1},
};
#define NCMDS ((int)(sizeof CMDS / sizeof CMDS[0]))

/* Resolve an exact name or unique prefix. *ambiguous is set on conflicts. */
static const cmd_info *resolve_command(const char *s, int *ambiguous) {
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

static void report_ambiguous(const char *s) {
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

static void cmd_options_help(FILE *out, const char *name) {
    if (!strcmp(name, "login")) {
        opt_line(out, "-P, --passphrase PASSPHRASE", _("vault unlock passphrase"));
        opt_line(out, "-r, --hint TEXT", _("passphrase reminder text"));
        opt_line(out, "-e, --expire DATE", _("session expiry date (YYYY-MM-DD[ HH:MM] or @EPOCH)"));
        opt_line(out, "-w, --timeout DURATION", _("session lifetime (30s, 5m, 2h, 1d)"));
    } else if (!strcmp(name, "passphrase")) {
        opt_line(out, "-P, --passphrase PASSPHRASE", _("new vault unlock passphrase"));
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
        opt_line(out, "-P, --passphrase PASSPHRASE", _("vault unlock passphrase"));
        opt_line(out, "-Q, --master-password PASSWORD", _("profile master password"));
        opt_line(out, "-r, --hint TEXT", _("master password reminder text"));
    } else if (!strcmp(name, "remove") || !strcmp(name, "ls") || !strcmp(name, "use")) {
        opt_line(out, "-P, --passphrase PASSPHRASE", _("vault unlock passphrase"));
    } else if (!strcmp(name, "generate")) {
        opt_line(out, "-c, --console", _("print result to stdout\n"));
        opt_line(out, "-b, --copy", _("copy to clipboard (default)\n"));
        opt_line(out, "-s, --selection", _("copy to primary selection\n"));
        opt_line(out, "-n, --lookback N", _("emit N dated results (year/month profiles)\n"));
        opt_line(out, "-u, --user USER", _("use this user for this run only"));
        opt_line(out, "-P, --passphrase PASSPHRASE", _("use this passphrase for this run only"));
        opt_line(out, "-p, --profile PROFILE", _("use this profile for this run only"));
        opt_line(out, "-Q, --master-password PASSWORD",
                 _("use this master password for this run only"));
    }
}

static void cmd_help(FILE *out, const cmd_info *c) {
    fprintf(out, _("Usage: kdp %s\n"), c->synopsis);
    const char *sum = cmd_summary(c->name);
    fprintf(out, "%.*s\n\n", (int)strcspn(sum, "\n"), sum);
    fputs(_("Options:\n"), out);
    cmd_options_help(out, c->name);
    opt_line(out, "-h, --help", _("display this help and exit\n"));
    if (!strcmp(c->name, "add")) {
        fputs(_("\nDefault strategy: -Ap\n"), out);
    }
}

static void usage(FILE *out) {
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
    opt_line(out, "-Q, --master-password PASSWORD", _("use this master password for this run only"));
    opt_line(out, "    --color[=WHEN]", _("TUI color highlights: auto (default), always, never\n"));
    opt_line(out, "-v, --verbose", _("more verbose logging\n"));
    opt_line(out, "-q, --quiet", _("less logging\n"));
    opt_line(out, "-h, --help", _("display this help and exit\n"));
    opt_line(out, "    --version", _("output version information and exit\n"));
    fputs("\n", out);
    fputs(_("Commands (unique prefixes accepted):\n"), out);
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
    fprintf(out, _("Report bugs to: <%s>\n"), PROJECT_EMAIL);
}

static int cmd_usage_error(const char *name) {
    const cmd_info *c = resolve_command(name, NULL);
    fprintf(stderr, _("kdp: usage: kdp %s\n"), c->synopsis);
    return 1;
}

static int no_extra_args(const char *name, int argc, char **argv, int idx) {
    if (idx < argc) {
        fprintf(stderr, _("kdp: unexpected argument: %s\n"), argv[idx]);
        return cmd_usage_error(name);
    }
    return 0;
}

static int load_user_vault(const char *user, vault *v) {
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

static int save_vault(const vault *v) {
    if (vault_save(v) != 0) {
        fprintf(stderr, _("kdp: failed to save vault\n"));
        return -1;
    }
    return 0;
}

static int require_session(kdp_session *sess) {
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
static int command_session(kdp_session *sess, const char *passphrase) {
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
static void prompt_hint(char *buf, size_t buflen) {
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

static int cmd_login(int argc, char **argv) {
    const char *user = NULL;
    const char *passphrase = NULL;
    const char *hint = NULL;
    time_t expire = 0;

    /* GNU getopt: 0 fully resets nextchar (shell frees argv between lines). */
    optind = 0;
    static const struct option long_opts[] = {
        {"expire", required_argument, NULL, 'e'},
        {"timeout", required_argument, NULL, 'w'},
        {"passphrase", required_argument, NULL, 'P'},
        {"hint", required_argument, NULL, 'r'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };
    for (;;) {
        int c = getopt_long(argc, argv, "e:w:P:r:h", long_opts, NULL);
        if (c == -1) {
            break;
        }
        switch (c) {
        case 'e':
            if (parse_expire_date(optarg, &expire) != 0) {
                fprintf(stderr, _("kdp: invalid expire date: %s\n"), optarg);
                return 1;
            }
            break;
        case 'w': {
            time_t secs;
            if (parse_duration(optarg, &secs) != 0) {
                fprintf(stderr, _("kdp: invalid timeout: %s\n"), optarg);
                return 1;
            }
            expire = time(NULL) + secs;
            break;
        }
        case 'P':
            passphrase = optarg;
            break;
        case 'r':
            hint = optarg;
            break;
        case 'h':
            cmd_help(stdout, resolve_command("login", NULL));
            return 0;
        default:
            return cmd_usage_error("login");
        }
    }

    if (optind < argc) {
        user = argv[optind++];
    }
    if (!passphrase && optind < argc) {
        passphrase = argv[optind++];
    }
    if (no_extra_args("login", argc, argv, optind)) {
        return 1;
    }

    char userbuf[128];
    if (!user) {
        if (default_user(userbuf, sizeof userbuf) != 0) {
            fprintf(stderr, _("kdp: USER required\n"));
            return 1;
        }
        user = userbuf;
    }

    vault v;
    if (load_user_vault(user, &v) != 0) {
        return 1;
    }

    char ppbuf[512];
    char hintbuf[VAULT_HINT_MAX];
    int prompted = 0;
    if (!passphrase) {
        kdp_session tmp;
        if (v.has_passphrase && auth_find(user, &tmp) == 0) {
            snprintf(ppbuf, sizeof ppbuf, "%s", tmp.passphrase);
            OPENSSL_cleanse(&tmp, sizeof tmp);
        } else if (auth_prompt_passphrase(&v, ppbuf, sizeof ppbuf) != 0) {
            fprintf(stderr, _("kdp: failed to read passphrase\n"));
            vault_free(&v);
            return 1;
        } else {
            prompted = 1;
        }
        passphrase = ppbuf;
    }

    int dirty = 0;
    if (v.has_passphrase) {
        if (vault_check_passphrase(&v, passphrase) != 0) {
            fprintf(stderr, _("kdp: invalid passphrase\n"));
            if (v.hint[0]) {
                fprintf(stderr, _("Hint: %s\n"), v.hint);
            }
            vault_free(&v);
            return 1;
        }
        if (hint) {
            vault_set_hint(v.hint, hint);
            dirty = 1;
        }
    } else {
        if (!hint && prompted) {
            prompt_hint(hintbuf, sizeof hintbuf);
            hint = hintbuf;
        }
        if (vault_create_user(&v, passphrase, hint) != 0) {
            fprintf(stderr, _("kdp: failed to set passphrase\n"));
            vault_free(&v);
            return 1;
        }
        dirty = 1;
    }
    if (dirty && save_vault(&v) != 0) {
        vault_free(&v);
        return 1;
    }
    vault_free(&v);

    kdp_session sess;
    memset(&sess, 0, sizeof sess);
    snprintf(sess.user, sizeof sess.user, "%s", user);
    snprintf(sess.passphrase, sizeof sess.passphrase, "%s", passphrase);
    sess.expire = expire;
    OPENSSL_cleanse(ppbuf, sizeof ppbuf);

    if (session_save(&sess) != 0) {
        fprintf(stderr, _("kdp: failed to save session\n"));
        return 1;
    }
    return 0;
}

/* Parse commands that take only -h and optionally -P. */
static int simple_opts(const char *name, int argc, char **argv, const char **passphrase,
                       int *done) {
    *done = 0;
    optind = 0;
    static const struct option with_p[] = {
        {"passphrase", required_argument, NULL, 'P'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };
    const struct option *lo = passphrase ? with_p : with_p + 1;
    for (;;) {
        int c = getopt_long(argc, argv, passphrase ? "P:h" : "h", lo, NULL);
        if (c == -1) {
            return 0;
        }
        switch (c) {
        case 'P':
            *passphrase = optarg;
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

static int cmd_logout(int argc, char **argv) {
    int done;
    int rc = simple_opts("logout", argc, argv, NULL, &done);
    if (done) {
        return rc;
    }
    if (no_extra_args("logout", argc, argv, optind)) {
        return 1;
    }
    session_clear();
    return 0;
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

static void print_profile_settings(const vault_profile *p) {
    char strat[16];
    strategy_format(p->strategy, strat, sizeof strat);
    printf("charset=%-8s strategy=%-4s type=%-7s length=%u date=%s", charset_name(p->charset),
           strat, kdf_type_name(p->type), p->length, date_tag(p));
    if (p->hint[0]) {
        printf(" hint=%s", p->hint);
    }
    putchar('\n');
}

static int cmd_status(int argc, char **argv) {
    int done;
    int rc = simple_opts("status", argc, argv, NULL, &done);
    if (done) {
        return rc;
    }
    if (no_extra_args("status", argc, argv, optind)) {
        return 1;
    }
    kdp_session sess;
    if (session_load(&sess) != 0) {
        puts(_("Not logged in"));
        return 1;
    }
    vault v;
    if (load_user_vault(sess.user, &v) != 0) {
        return 1;
    }
    printf(_("User:     %s\n"), sess.user);
    if (v.hint[0]) {
        printf(_("Hint:     %s\n"), v.hint);
    }
    if (sess.expire) {
        char when[64];
        struct tm tm;
        localtime_r(&sess.expire, &tm);
        strftime(when, sizeof when, "%Y-%m-%d %H:%M:%S", &tm);
        printf(_("Expires:  %s\n"), when);
    } else {
        printf(_("Expires:  %s\n"), _("never"));
    }
    const vault_profile *p = v.active_profile[0] ? vault_get_profile_const(&v, v.active_profile)
                                                 : NULL;
    if (p) {
        printf(_("Profile:  %s\n"), p->name);
        fputs("          ", stdout);
        print_profile_settings(p);
    } else {
        printf(_("Profile:  %s\n"), _("(none)"));
    }
    printf(_("Profiles: %zu\n"), v.nprofiles);
    if (session_memory_count() > 1) {
        fputs(_("Unlocked:"), stdout);
        for (int i = 0; i < session_memory_count(); i++) {
            printf(" %s", session_memory_user(i));
        }
        putchar('\n');
    }
    vault_free(&v);
    return 0;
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

static char **list_users(size_t *count) {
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

static void free_users(char **list) {
    if (!list) {
        return;
    }
    for (size_t i = 0; list[i]; i++) {
        free(list[i]);
    }
    free(list);
}

static int cmd_users(int argc, char **argv) {
    int done;
    int rc = simple_opts("users", argc, argv, NULL, &done);
    if (done) {
        return rc;
    }
    if (no_extra_args("users", argc, argv, optind)) {
        return 1;
    }
    kdp_session sess;
    int logged = session_load(&sess) == 0;
    size_t n;
    char **users = list_users(&n);
    for (size_t i = 0; i < n; i++) {
        vault v;
        if (vault_load(users[i], &v) != 0) {
            continue;
        }
        const char *mark = (logged && strcmp(sess.user, users[i]) == 0) ? "*" : " ";
        printf("%s %-16s  profiles=%zu active=%s", mark, users[i], v.nprofiles,
               v.active_profile[0] ? v.active_profile : "-");
        if (v.hint[0]) {
            printf(" hint=%s", v.hint);
        }
        putchar('\n');
        vault_free(&v);
    }
    free_users(users);
    return 0;
}

static int cmd_passphrase(int argc, char **argv) {
    const char *passphrase = NULL;
    const char *hint = NULL;
    optind = 0;
    static const struct option long_opts[] = {
        {"passphrase", required_argument, NULL, 'P'},
        {"hint", required_argument, NULL, 'r'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };
    for (;;) {
        int c = getopt_long(argc, argv, "P:r:h", long_opts, NULL);
        if (c == -1) {
            break;
        }
        switch (c) {
        case 'P':
            passphrase = optarg;
            break;
        case 'r':
            hint = optarg;
            break;
        case 'h':
            cmd_help(stdout, resolve_command("passphrase", NULL));
            return 0;
        default:
            return cmd_usage_error("passphrase");
        }
    }
    if (!passphrase && optind < argc) {
        passphrase = argv[optind++];
    }
    if (no_extra_args("passphrase", argc, argv, optind)) {
        return 1;
    }

    kdp_session sess;
    vault v;
    if (require_session(&sess) != 0 || load_user_vault(sess.user, &v) != 0) {
        return 1;
    }
    if (!v.has_passphrase) {
        fprintf(stderr, _("kdp: login first to create a vault passphrase\n"));
        vault_free(&v);
        return 1;
    }

    char ppbuf[512];
    char hintbuf[VAULT_HINT_MAX];
    if (!passphrase) {
        if (read_secret(_("New passphrase:"), ppbuf, sizeof ppbuf) != 0) {
            fprintf(stderr, _("kdp: failed to read passphrase\n"));
            vault_free(&v);
            return 1;
        }
        passphrase = ppbuf;
        if (!hint && isatty(STDIN_FILENO)) {
            prompt_hint(hintbuf, sizeof hintbuf);
            if (hintbuf[0]) {
                hint = hintbuf;
            }
        }
    }

    if (vault_set_passphrase(&v, sess.passphrase, passphrase) != 0) {
        fprintf(stderr, _("kdp: failed to set passphrase (invalid current passphrase?)\n"));
        vault_free(&v);
        return 1;
    }
    if (hint) {
        vault_set_hint(v.hint, hint);
    }
    int rc = save_vault(&v);
    vault_free(&v);
    if (rc != 0) {
        return 1;
    }

    snprintf(sess.passphrase, sizeof sess.passphrase, "%s", passphrase);
    OPENSSL_cleanse(ppbuf, sizeof ppbuf);
    if (session_save(&sess) != 0) {
        fprintf(stderr, _("kdp: failed to save session\n"));
        return 1;
    }
    return 0;
}

static int parse_int_range(const char *s, int lo, int hi, int *out) {
    char *end;
    long n = strtol(s, &end, 10);
    if (end == s || *end || n < lo || n > hi) {
        return -1;
    }
    *out = (int)n;
    return 0;
}

static int cmd_add(int argc, char **argv) {
    profile_settings settings;
    profile_settings_defaults(&settings);
    int set_charset = 0, set_strategy = 0, set_type = 0, set_length = 0;
    int set_year = 0, set_month = 0;
    int strategy_accum = 0;
    const char *passphrase = NULL;
    const char *password = NULL;
    const char *hint = NULL;

    /* GNU getopt: 0 fully resets nextchar (shell frees argv between lines). */
    optind = 0;
    static const struct option long_opts[] = {
        {"charset", required_argument, NULL, 'c'},
        {"type", required_argument, NULL, 't'},
        {"length", required_argument, NULL, 'l'},
        {"year", no_argument, NULL, 'y'},
        {"no-year", no_argument, NULL, OPT_NO_YEAR},
        {"month", no_argument, NULL, 'm'},
        {"no-month", no_argument, NULL, OPT_NO_MONTH},
        {"none", no_argument, NULL, '0'},
        {"alnum", no_argument, NULL, 'A'},
        {"alpha", no_argument, NULL, 'a'},
        {"uppercase", no_argument, NULL, 'u'},
        {"number", no_argument, NULL, 'n'},
        {"punct", no_argument, NULL, 'p'},
        {"passphrase", required_argument, NULL, 'P'},
        {"master-password", required_argument, NULL, 'Q'},
        {"hint", required_argument, NULL, 'r'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };
    for (;;) {
        int c = getopt_long(argc, argv, "c:t:l:ym0AaunpP:Q:r:h", long_opts, NULL);
        if (c == -1) {
            break;
        }
        switch (c) {
        case 'c':
            if (charset_parse(optarg, &settings.charset) != 0) {
                fprintf(stderr, _("kdp: unknown charset: %s\n"), optarg);
                return 1;
            }
            set_charset = 1;
            break;
        case 't':
            if (kdf_type_parse(optarg, &settings.type) != 0) {
                fprintf(stderr, _("kdp: unknown type: %s\n"), optarg);
                return 1;
            }
            set_type = 1;
            break;
        case 'l': {
            int n;
            if (parse_int_range(optarg, 1, 256, &n) != 0) {
                fprintf(stderr, _("kdp: invalid length\n"));
                return 1;
            }
            settings.length = (unsigned)n;
            set_length = 1;
            break;
        }
        case 'y':
        case OPT_NO_YEAR:
            settings.include_year = c == 'y';
            set_year = 1;
            break;
        case 'm':
        case OPT_NO_MONTH:
            settings.include_month = c == 'm';
            set_month = 1;
            break;
        case '0':
            set_strategy = 1;
            strategy_accum = STRAT_NONE;
            break;
        case 'A':
            set_strategy = 1;
            strategy_accum |= STRAT_ALNUM;
            break;
        case 'a':
            set_strategy = 1;
            strategy_accum |= STRAT_ALPHA;
            break;
        case 'u':
            set_strategy = 1;
            strategy_accum |= STRAT_UPPER;
            break;
        case 'n':
            set_strategy = 1;
            strategy_accum |= STRAT_NUMBER;
            break;
        case 'p':
            set_strategy = 1;
            strategy_accum |= STRAT_PUNCT;
            break;
        case 'P':
            passphrase = optarg;
            break;
        case 'Q':
            password = optarg;
            break;
        case 'r':
            hint = optarg;
            break;
        case 'h':
            cmd_help(stdout, resolve_command("add", NULL));
            return 0;
        default:
            return cmd_usage_error("add");
        }
    }

    if (set_strategy) {
        settings.strategy = strategy_accum;
    }

    if (optind >= argc) {
        return cmd_usage_error("add");
    }
    const char *name = argv[optind++];
    if (!password && optind < argc) {
        password = argv[optind++];
    }
    if (no_extra_args("add", argc, argv, optind)) {
        return 1;
    }
    if (!password) {
        password = g_master;
    }

    kdp_session sess;
    if (command_session(&sess, passphrase) != 0) {
        return 1;
    }
    vault v;
    if (load_user_vault(sess.user, &v) != 0) {
        return 1;
    }
    if (!v.has_passphrase) {
        fprintf(stderr, _("kdp: login required\n"));
        vault_free(&v);
        return 1;
    }

    const vault_profile *cur = vault_get_profile_const(&v, name);
    int exists = cur != NULL;
    if (exists) {
        if (!set_charset) {
            settings.charset = cur->charset;
        }
        if (!set_strategy) {
            settings.strategy = cur->strategy;
        }
        if (!set_type) {
            settings.type = cur->type;
        }
        if (!set_length) {
            settings.length = cur->length;
        }
        if (!set_year) {
            settings.include_year = cur->include_year;
        }
        if (!set_month) {
            settings.include_month = cur->include_month;
        }
    }

    char err[256];
    if (charset_strategy_compatible(settings.charset, settings.strategy, err, sizeof err) != 0) {
        fprintf(stderr, _("kdp: %s\n"), err);
        vault_free(&v);
        return 1;
    }

    char pwbuf[VAULT_PASSWORD_MAX];
    char hintbuf[VAULT_HINT_MAX];
    if (!exists && !password) {
        if (read_secret(_("Master key password:"), pwbuf, sizeof pwbuf) != 0) {
            fprintf(stderr, _("kdp: password required\n"));
            vault_free(&v);
            return 1;
        }
        password = pwbuf;
        if (!hint) {
            prompt_hint(hintbuf, sizeof hintbuf);
            hint = hintbuf;
        }
    }

    int rc;
    if (!exists) {
        rc = vault_add_profile(&v, sess.passphrase, name, &settings, password);
        if (rc != 0) {
            fprintf(stderr, _("kdp: failed to add profile\n"));
        }
    } else {
        rc = vault_update_profile(&v, sess.passphrase, name, &settings, password);
        if (rc != 0) {
            fprintf(stderr, _("kdp: failed to update profile (invalid passphrase?)\n"));
        }
    }
    OPENSSL_cleanse(pwbuf, sizeof pwbuf);
    if (rc == 0) {
        if (hint) {
            vault_set_hint(vault_get_profile(&v, name)->hint, hint);
        }
        rc = save_vault(&v);
    }
    vault_free(&v);
    return rc == 0 ? 0 : 1;
}

static int cmd_remove(int argc, char **argv) {
    const char *passphrase = NULL;
    int done;
    int rc = simple_opts("remove", argc, argv, &passphrase, &done);
    if (done) {
        return rc;
    }
    if (optind >= argc) {
        return cmd_usage_error("remove");
    }
    const char *name = argv[optind++];
    if (no_extra_args("remove", argc, argv, optind)) {
        return 1;
    }
    kdp_session sess;
    if (command_session(&sess, passphrase) != 0) {
        return 1;
    }
    vault v;
    if (load_user_vault(sess.user, &v) != 0) {
        return 1;
    }
    if (vault_remove_profile(&v, name) != 0) {
        fprintf(stderr, _("kdp: profile not found: %s\n"), name);
        vault_free(&v);
        return 1;
    }
    rc = save_vault(&v);
    vault_free(&v);
    return rc == 0 ? 0 : 1;
}

static int cmd_ls(int argc, char **argv) {
    const char *passphrase = NULL;
    int done;
    int rc = simple_opts("ls", argc, argv, &passphrase, &done);
    if (done) {
        return rc;
    }
    if (no_extra_args("ls", argc, argv, optind)) {
        return 1;
    }
    kdp_session sess;
    if (command_session(&sess, passphrase) != 0) {
        return 1;
    }
    vault v;
    if (load_user_vault(sess.user, &v) != 0) {
        return 1;
    }
    for (size_t i = 0; i < v.nprofiles; i++) {
        const vault_profile *p = &v.profiles[i];
        const char *mark = (strcmp(p->name, v.active_profile) == 0) ? "*" : " ";
        printf("%s %-16s  ", mark, p->name);
        print_profile_settings(p);
    }
    vault_free(&v);
    return 0;
}

static int cmd_use(int argc, char **argv) {
    const char *passphrase = NULL;
    int done;
    int rc = simple_opts("use", argc, argv, &passphrase, &done);
    if (done) {
        return rc;
    }
    const char *name = optind < argc ? argv[optind++] : NULL;
    if (no_extra_args("use", argc, argv, optind)) {
        return 1;
    }
    kdp_session sess;
    if (command_session(&sess, passphrase) != 0) {
        return 1;
    }
    vault v;
    if (load_user_vault(sess.user, &v) != 0) {
        return 1;
    }

    rc = 1;
    if (!name) {
        if (v.active_profile[0]) {
            printf("%s\n", v.active_profile);
            rc = 0;
        } else {
            fprintf(stderr, _("kdp: no active profile\n"));
        }
    } else if (vault_find_profile(&v, name) < 0) {
        fprintf(stderr, _("kdp: profile not found: %s\n"), name);
    } else if (vault_check_passphrase(&v, sess.passphrase) != 0) {
        fprintf(stderr, _("kdp: invalid passphrase\n"));
    } else {
        snprintf(v.active_profile, sizeof v.active_profile, "%s", name);
        rc = save_vault(&v) == 0 ? 0 : 1;
    }
    vault_free(&v);
    return rc;
}

/*
 * Run generation. Overrides (user, passphrase, profile, master) apply to this
 * invocation only: neither the session nor the active profile is written.
 */
static int run_generate(const char *user, const char *passphrase, const char *profile,
                        generate_opts *opts, char **salts, int nsalt) {
    kdp_session sess;
    vault v;
    int override = user || passphrase || profile || opts->master;

    if (!override) {
        if (require_session(&sess) != 0 || load_user_vault(sess.user, &v) != 0) {
            return 1;
        }
        int rc = generate_salts(&sess, &v, salts, nsalt, opts);
        vault_free(&v);
        return rc;
    }

    opts->no_store = 1;
    memset(&sess, 0, sizeof sess);

    kdp_session cur;
    int logged = session_load(&cur) == 0;
    if (!user) {
        if (logged) {
            user = cur.user;
        } else if ((passphrase || auth_passphrase_count() > 0) &&
                   auth_find_any(passphrase, &sess) == 0) {
            user = sess.user;
        } else if (opts->master && !passphrase && !profile) {
            /* Pure automation: derive with default settings and the given master. */
            vault_init_defaults(&v);
            profile_settings s;
            profile_settings_defaults(&s);
            vault_profile *p = &v.profiles[0];
            snprintf(p->name, sizeof p->name, "%s", VAULT_DEFAULT_PROFILE);
            p->charset = s.charset;
            p->strategy = s.strategy;
            p->type = s.type;
            p->length = s.length;
            v.nprofiles = 1;
            snprintf(v.active_profile, sizeof v.active_profile, "%s", VAULT_DEFAULT_PROFILE);
            return generate_salts(&sess, &v, salts, nsalt, opts);
        } else if (passphrase) {
            fprintf(stderr, _("kdp: invalid passphrase\n"));
            return 1;
        } else {
            fprintf(stderr, _("kdp: not logged in\n"));
            return 1;
        }
    }

    char userbuf[128];
    snprintf(userbuf, sizeof userbuf, "%s", user);
    user = userbuf;
    if (load_user_vault(user, &v) != 0) {
        return 1;
    }
    int rc = 1;
    if (!v.has_passphrase) {
        fprintf(stderr, _("kdp: user not found: %s\n"), user);
        goto out;
    }

    if (passphrase) {
        if (vault_check_passphrase(&v, passphrase) != 0) {
            fprintf(stderr, _("kdp: invalid passphrase\n"));
            goto out;
        }
        memset(&sess, 0, sizeof sess);
        snprintf(sess.passphrase, sizeof sess.passphrase, "%s", passphrase);
    } else if (!opts->master && auth_find(user, &sess) != 0) {
        char ppbuf[512];
        if (auth_prompt_passphrase(&v, ppbuf, sizeof ppbuf) != 0) {
            fprintf(stderr, _("kdp: failed to read passphrase\n"));
            goto out;
        }
        if (vault_check_passphrase(&v, ppbuf) != 0) {
            OPENSSL_cleanse(ppbuf, sizeof ppbuf);
            fprintf(stderr, _("kdp: invalid passphrase\n"));
            goto out;
        }
        memset(&sess, 0, sizeof sess);
        snprintf(sess.passphrase, sizeof sess.passphrase, "%s", ppbuf);
        OPENSSL_cleanse(ppbuf, sizeof ppbuf);
    }
    snprintf(sess.user, sizeof sess.user, "%s", user);

    if (profile) {
        if (vault_find_profile(&v, profile) < 0) {
            fprintf(stderr, _("kdp: profile not found: %s\n"), profile);
            goto out;
        }
        snprintf(v.active_profile, sizeof v.active_profile, "%s", profile);
    }
    rc = generate_salts(&sess, &v, salts, nsalt, opts);
out:
    OPENSSL_cleanse(&sess, sizeof sess);
    OPENSSL_cleanse(&cur, sizeof cur);
    vault_free(&v);
    return rc;
}

static int cmd_generate(int argc, char **argv) {
    generate_opts opts;
    generate_opts_defaults(&opts);
    opts.master = g_master;
    const char *user = NULL, *passphrase = NULL, *profile = NULL;

    /* GNU getopt: 0 fully resets nextchar (shell frees argv between lines). */
    optind = 0;
    static const struct option long_opts[] = {
        {"console", no_argument, NULL, 'c'},
        {"copy", no_argument, NULL, 'b'},
        {"selection", no_argument, NULL, 's'},
        {"lookback", required_argument, NULL, 'n'},
        {"user", required_argument, NULL, 'u'},
        {"passphrase", required_argument, NULL, 'P'},
        {"profile", required_argument, NULL, 'p'},
        {"master-password", required_argument, NULL, 'Q'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };
    for (;;) {
        int c = getopt_long(argc, argv, "cbsn:u:P:p:Q:h", long_opts, NULL);
        if (c == -1) {
            break;
        }
        switch (c) {
        case 'c':
            opts.out_console = 1;
            break;
        case 'b':
            opts.out_copy = 1;
            break;
        case 's':
            opts.out_selection = 1;
            break;
        case 'n':
            if (parse_int_range(optarg, 1, 1200, &opts.lookback) != 0) {
                fprintf(stderr, _("kdp: invalid lookback\n"));
                return 1;
            }
            break;
        case 'u':
            user = optarg;
            break;
        case 'P':
            passphrase = optarg;
            break;
        case 'p':
            profile = optarg;
            break;
        case 'Q':
            opts.master = optarg;
            break;
        case 'h':
            cmd_help(stdout, resolve_command("generate", NULL));
            return 0;
        default:
            return cmd_usage_error("generate");
        }
    }

    if (optind >= argc) {
        return cmd_usage_error("generate");
    }
    if (g_console && !opts.out_copy && !opts.out_selection) {
        opts.out_console = 1;
    }
    return run_generate(user, passphrase, profile, &opts, argv + optind, argc - optind);
}

static int cmd_decode(int argc, char **argv) {
    if (argc >= 2 && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)) {
        cmd_help(stdout, resolve_command("decode", NULL));
        return 0;
    }
    if (argc < 2) {
        return cmd_usage_error("decode");
    }

    size_t total = 0;
    for (int i = 1; i < argc; i++) {
        total += strlen(argv[i]) + 1;
    }
    char *joined = malloc(total + 1);
    if (!joined) {
        return 1;
    }
    joined[0] = '\0';
    for (int i = 1; i < argc; i++) {
        if (i > 1) {
            strcat(joined, " ");
        }
        strcat(joined, argv[i]);
    }

    char out[4096];
    if (charset_decode_bip39(joined, out, sizeof out) != 0) {
        fprintf(stderr, _("kdp: invalid BIP-39 mnemonic\n"));
        free(joined);
        return 1;
    }
    free(joined);
    puts(out);
    return 0;
}

static const cmd_info *lookup_command(const char *s) {
    int ambiguous;
    const cmd_info *c = resolve_command(s, &ambiguous);
    if (!c) {
        if (ambiguous) {
            report_ambiguous(s);
        } else {
            fprintf(stderr, _("kdp: unknown command: %s\n"), s);
        }
    }
    return c;
}

static int cmd_help_cmd(int argc, char **argv) {
    if (argc < 2) {
        usage(stdout);
        return 0;
    }
    if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        cmd_help(stdout, resolve_command("help", NULL));
        return 0;
    }
    const cmd_info *c = lookup_command(argv[1]);
    if (!c) {
        return 1;
    }
    cmd_help(stdout, c);
    return 0;
}

static int dispatch_command(int argc, char **argv) {
    if (argc < 1 || !argv[0]) {
        return 1;
    }
    const cmd_info *c = lookup_command(argv[0]);
    if (!c) {
        return 1;
    }
    const char *cmd = c->name;

    if (strcmp(cmd, "login") == 0) {
        return cmd_login(argc, argv);
    }
    if (strcmp(cmd, "logout") == 0) {
        return cmd_logout(argc, argv);
    }
    if (strcmp(cmd, "status") == 0) {
        return cmd_status(argc, argv);
    }
    if (strcmp(cmd, "users") == 0) {
        return cmd_users(argc, argv);
    }
    if (strcmp(cmd, "passphrase") == 0) {
        return cmd_passphrase(argc, argv);
    }
    if (strcmp(cmd, "add") == 0) {
        return cmd_add(argc, argv);
    }
    if (strcmp(cmd, "remove") == 0) {
        return cmd_remove(argc, argv);
    }
    if (strcmp(cmd, "ls") == 0) {
        return cmd_ls(argc, argv);
    }
    if (strcmp(cmd, "use") == 0) {
        return cmd_use(argc, argv);
    }
    if (strcmp(cmd, "generate") == 0) {
        return cmd_generate(argc, argv);
    }
    if (strcmp(cmd, "decode") == 0) {
        return cmd_decode(argc, argv);
    }
    if (strcmp(cmd, "help") == 0) {
        return cmd_help_cmd(argc, argv);
    }
    return SHELL_EXIT;
}

/* --- shell + readline completion --- */

static char **split_line(const char *line, int *argc_out) {
    char **argv = NULL;
    int argc = 0, cap = 0;
    const char *p = line;
    while (*p) {
        while (*p && isspace((unsigned char)*p)) {
            p++;
        }
        if (!*p) {
            break;
        }
        const char *start = p;
        if (*p == '\'' || *p == '"') {
            char q = *p++;
            start = p;
            while (*p && *p != q) {
                p++;
            }
        } else {
            while (*p && !isspace((unsigned char)*p)) {
                p++;
            }
        }
        size_t len = (size_t)(p - start);
        char *tok = malloc(len + 1);
        if (!tok) {
            break;
        }
        memcpy(tok, start, len);
        tok[len] = '\0';
        if (*p == '\'' || *p == '"') {
            p++;
        }
        if (argc + 1 >= cap) {
            cap = cap ? cap * 2 : 8;
            char **n = realloc(argv, (size_t)cap * sizeof(char *));
            if (!n) {
                free(tok);
                break;
            }
            argv = n;
        }
        argv[argc++] = tok;
    }
    if (argv) {
        argv[argc] = NULL;
    }
    *argc_out = argc;
    return argv;
}

static void free_argv(char **argv, int argc) {
    if (!argv) {
        return;
    }
    for (int i = 0; i < argc; i++) {
        free(argv[i]);
    }
    free(argv);
}

static char *dupstr(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p) {
        memcpy(p, s, n);
    }
    return p;
}


static char **g_matches;
static size_t g_nmatches, g_match_idx;
static const char *g_match_text;

static void match_add(const char *s) {
    if (strncmp(s, g_match_text, strlen(g_match_text)) != 0) {
        return;
    }
    char **n = realloc(g_matches, (g_nmatches + 1) * sizeof *n);
    if (!n) {
        return;
    }
    g_matches = n;
    g_matches[g_nmatches++] = dupstr(s);
}

static void match_list(const char *list) {
    for (; *list; list += strlen(list) + 1) {
        match_add(list);
    }
}

static char *match_generator(const char *text, int state) {
    (void)text;
    if (!state) {
        g_match_idx = 0;
    }
    return g_match_idx < g_nmatches ? g_matches[g_match_idx++] : NULL;
}

static void match_commands(void) {
    for (int i = 0; i < NCMDS; i++) {
        match_add(CMDS[i].name);
    }
}

static void match_users(void) {
    size_t n;
    char **users = list_users(&n);
    for (size_t i = 0; i < n; i++) {
        match_add(users[i]);
    }
    free_users(users);
}

static void match_profiles(const char *user) {
    kdp_session sess;
    if (!user) {
        if (session_load(&sess) != 0) {
            return;
        }
        user = sess.user;
    }
    vault v;
    if (vault_load(user, &v) != 0) {
        return;
    }
    for (size_t i = 0; i < v.nprofiles; i++) {
        match_add(v.profiles[i].name);
    }
    vault_free(&v);
}

static int is_opt(const char *tok, const char *s, const char *l) {
    return strcmp(tok, s) == 0 || strcmp(tok, l) == 0;
}

static char **kdp_completion_fixed(const char *text, int start, int end) {
    (void)end;
    rl_attempted_completion_over = 1;

    g_matches = NULL;
    g_nmatches = 0;
    g_match_text = text;

    char *head = strndup(rl_line_buffer ? rl_line_buffer : "", (size_t)start);
    int argc = 0;
    char **argv = head ? split_line(head, &argc) : NULL;
    free(head);

    if (argc == 0) {
        match_commands();
    } else {
        const cmd_info *c = resolve_command(argv[0], NULL);
        if (c) {
            const char *name = c->name;
            const char *prev = argv[argc - 1];
            const char *user = NULL;
            for (int i = 1; i + 1 < argc; i++) {
                if (is_opt(argv[i], "-u", "--user")) {
                    user = argv[i + 1];
                }
            }
            if (!strcmp(name, "add") && is_opt(prev, "-c", "--charset")) {
                match_list("base32\0bip39\0base58\0base62\0base85\0owasp95\0"
                           "32\0"
                           "39\0"
                           "58\0"
                           "62\0"
                           "85\0"
                           "95\0");
            } else if (!strcmp(name, "add") && is_opt(prev, "-t", "--type")) {
                match_list("pbkdf2\0argon2\0");
            } else if (!strcmp(name, "generate") && is_opt(prev, "-u", "--user")) {
                match_users();
            } else if (!strcmp(name, "generate") && is_opt(prev, "-p", "--profile")) {
                match_profiles(user);
            } else if (is_opt(prev, "-P", "--passphrase") || is_opt(prev, "-Q", "--master-password") ||
                       is_opt(prev, "-r", "--hint") || is_opt(prev, "-l", "--length") ||
                       is_opt(prev, "-e", "--expire") || is_opt(prev, "-w", "--timeout") ||
                       (!strcmp(name, "generate") && is_opt(prev, "-n", "--lookback"))) {
                /* free-form value */
            } else if (text[0] == '-') {
                match_list(c->opts);
                match_list("-h\0--help\0");
            } else if (!strcmp(name, "login") && argc == 1) {
                match_users();
            } else if (!strcmp(name, "login")) {
                if (argc == 1 || prev[0] == '-' || (argc > 2 && argv[argc - 2][0] == '-')) {
                    match_users();
                }
            } else if (!strcmp(name, "add") || !strcmp(name, "use") || !strcmp(name, "remove")) {
                match_profiles(NULL);
            } else if (!strcmp(name, "help")) {
                match_commands();
            }
        }
    }
    free_argv(argv, argc);

    char **res = g_nmatches ? rl_completion_matches(text, match_generator) : NULL;
    free(g_matches);
    g_matches = NULL;
    return res;
}

static int run_shell(void) {
    g_in_shell = 1;
    rl_attempted_completion_function = kdp_completion_fixed;
    using_history();

    printf(_("kdp shell - type 'help' for commands, 'exit' to quit.\n"));

    for (;;) {
        char prompt[192];
        kdp_session sess;
        if (session_load(&sess) == 0) {
            snprintf(prompt, sizeof prompt, "kdp(%s)> ", sess.user);
        } else {
            snprintf(prompt, sizeof prompt, "kdp> ");
        }
        OPENSSL_cleanse(&sess, sizeof sess);
        char *line = readline(prompt);
        if (!line) {
            fputc('\n', stdout);
            break;
        }
        char *trim = line;
        while (*trim && isspace((unsigned char)*trim)) {
            trim++;
        }
        if (*trim == '\0') {
            free(line);
            continue;
        }

        int argc = 0;
        char **argv = split_line(trim, &argc);
        if (!argv || argc == 0) {
            free(line);
            free_argv(argv, argc);
            continue;
        }

        /* Keep lines that carry secrets out of the history. */
        const cmd_info *c = resolve_command(argv[0], NULL);
        int secret = c && argc > 1 &&
                     (!strcmp(c->name, "login") || !strcmp(c->name, "passphrase") ||
                      !strcmp(c->name, "add"));
        for (int i = 1; i < argc; i++) {
            if (!strncmp(argv[i], "-P", 2) || !strncmp(argv[i], "-Q", 2) ||
                !strncmp(argv[i], "--passphrase", 12) || !strncmp(argv[i], "--master-password", 17)) {
                secret = 1;
            }
        }
        if (!secret) {
            add_history(trim);
        }
        OPENSSL_cleanse(line, strlen(line));
        free(line);

        int rc = dispatch_command(argc, argv);
        for (int i = 0; i < argc; i++) {
            OPENSSL_cleanse(argv[i], strlen(argv[i]));
        }
        free_argv(argv, argc);
        if (rc == SHELL_EXIT) {
            break;
        }
    }
    return 0;
}

static int wants_override(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (a[0] != '-') {
            continue;
        }
        if (!strncmp(a, "-u", 2) || !strncmp(a, "-P", 2) || !strncmp(a, "-p", 2) ||
            !strncmp(a, "-Q", 2) || !strncmp(a, "--user", 6) || !strncmp(a, "--passphrase", 12) ||
            !strncmp(a, "--profile", 9) || !strncmp(a, "--master-password", 17)) {
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *exe = self_exe();
    init_i18n(LOCALEDIR);
    (void)exe;

    int run_mode = RUN_TUI;
    int color_mode = TUI_COLOR_AUTO;

    static const struct option long_opts[] = {
        {"console", no_argument, NULL, 'c'},
        {"interactive", no_argument, NULL, 'i'},
        {"tui", no_argument, NULL, 't'},
        {"gui", no_argument, NULL, 'g'},
        {"passphrase", required_argument, NULL, 'P'},
        {"master-password", required_argument, NULL, 'Q'},
        {"color", optional_argument, NULL, OPT_COLOR},
        {"verbose", no_argument, NULL, 'v'},
        {"quiet", no_argument, NULL, 'q'},
        {"help", no_argument, NULL, 'h'},
        {"version", no_argument, NULL, OPT_VERSION},
        {NULL, 0, NULL, 0},
    };

    for (;;) {
        int c = getopt_long(argc, argv, "+citgP:Q:vqh", long_opts, NULL);
        if (c == -1) {
            break;
        }
        switch (c) {
        case 'c':
            g_console = 1;
            break;
        case 'i':
            run_mode = RUN_SHELL;
            break;
        case 't':
            run_mode = RUN_TUI;
            break;
        case 'g':
            run_mode = RUN_GUI;
            break;
        case 'P':
            if (auth_add_passphrase(optarg ? optarg : "") != 0) {
                fprintf(stderr, _("kdp: too many --passphrase values\n"));
                return 1;
            }
            break;
        case 'Q':
            g_master = optarg;
            break;
        case OPT_COLOR: {
            int m = parse_color_mode(optarg ? optarg : "always");
            if (m < 0) {
                fprintf(stderr, _("kdp: invalid --color value (use auto, always, never)\n"));
                return 1;
            }
            color_mode = m;
            break;
        }
        case 'v':
            log_more();
            break;
        case 'q':
            log_less();
            break;
        case 'h':
            usage(stdout);
            return 0;
        case OPT_VERSION:
            printf("kdp %s\n", PROJECT_VERSION);
            printf(_("Copyright (C) %d %s\n"), PROJECT_YEAR, PROJECT_AUTHOR);
            fputs(_("License AGPL-3.0-or-later: <https://www.gnu.org/licenses/agpl-3.0.html>\n"),
                  stdout);
            fputs(_("This is free software: you are free to change and redistribute it.\n"),
                  stdout);
            fputs(_("This project opposes AI exploitation and AI hegemony.\n"), stdout);
            fputs(_("This project rejects mindless MIT-style licensing and politically naive "
                    "BSD-style licensing.\n"),
                  stdout);
            fputs(_("There is NO WARRANTY, to the extent permitted by law.\n"), stdout);
            return 0;
        default:
            usage(stderr);
            return 1;
        }
    }

    if (optind >= argc) {
        kdp_session pre;
        if (session_load(&pre) != 0) {
            (void)auth_try_unlock_any(&pre);
        }
        session_memory_enable();
        if (run_mode == RUN_SHELL) {
            return run_shell();
        }
        if (run_mode == RUN_GUI) {
            return run_gui();
        }
        return run_tui(color_mode);
    }

    int rest = argc - optind;
    char **args = argv + optind;
    int force_salt = optind > 0 && strcmp(argv[optind - 1], "--") == 0;
    if (!force_salt) {
        int ambiguous;
        const cmd_info *c = resolve_command(args[0], &ambiguous);
        if (ambiguous) {
            report_ambiguous(args[0]);
            return 1;
        }
        if (c) {
            int gen = strcmp(c->name, "generate") == 0;
            if (!(gen && (g_master || wants_override(rest, args))) &&
                strcmp(c->name, "login") != 0 && strcmp(c->name, "logout") != 0 &&
                strcmp(c->name, "help") != 0) {
                kdp_session pre;
                if (session_load(&pre) != 0) {
                    (void)auth_try_unlock_any(&pre);
                }
            }
            return dispatch_command(rest, args);
        }
    }

    /* Remaining args are salts: generate and exit. */
    generate_opts opts;
    generate_opts_defaults(&opts);
    opts.out_console = g_console;
    opts.master = g_master;
    return run_generate(NULL, NULL, NULL, &opts, args, rest);
}

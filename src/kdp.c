/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "charset.h"
#include "config.h"
#include "kdf.h"
#include "session.h"
#include "strategy.h"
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

define_logger();

enum { OPT_VERSION = 256 };

static const char *const SHELL_CMDS[] = {
    "login", "logout", "passphrase", "add", "remove", "ls", "use", "generate", "decode", "help",
    "exit",  "quit",   NULL,
};

static void usage(FILE *out) {
    fputs(_("Usage: kdp [OPTION]... [COMMAND [ARGS]...]\n"
            "Key-derived password manager. No COMMAND starts an interactive shell.\n"),
          out);
    fputs("\n", out);
    fputs(_("Commands:\n"), out);
    fputs("  login [USER] [PASSPHRASE]", out);
    fputs("  ", out);
    fputs(_("unlock vault\n"), out);
    fputs("  logout                    ", out);
    fputs(_("clear session\n"), out);
    fputs("  passphrase [PASSPHRASE]   ", out);
    fputs(_("set/change vault unlock passphrase\n"), out);
    fputs("  add [OPTIONS] PROFILE [PASSWORD]\n", out);
    fputs("                        ", out);
    fputs(_("create/update a profile\n"), out);
    fputs("      -c, --charset NAME    ", out);
    fputs(_("base32|bip39|base58|base62|base85|owasp95\n"), out);
    fputs("      -t, --type TYPE       ", out);
    fputs(_("pbkdf2|argon2\n"), out);
    fputs("      -l, --length NUM      ", out);
    fputs(_("output symbol count\n"), out);
    fputs("      -y, --year            ", out);
    fputs(_("include @YYYY in salt\n"), out);
    fputs("      -m, --month           ", out);
    fputs(_("include @MM in salt (with -y: @YYYYMM)\n"), out);
    fputs("      -0/--none -A -a -u -n -p  ", out);
    fputs(_("strategy flags (default -Ap)\n"), out);
    fputs("  remove PROFILE            ", out);
    fputs(_("remove a profile\n"), out);
    fputs("  ls                        ", out);
    fputs(_("list profiles\n"), out);
    fputs("  use [PROFILE]             ", out);
    fputs(_("select / show active profile\n"), out);
    fputs("  generate [OPTIONS] SALT   ", out);
    fputs(_("derive password from active profile\n"), out);
    fputs("      -c, --console         ", out);
    fputs(_("print result to stdout\n"), out);
    fputs("      -b, --copy            ", out);
    fputs(_("copy to clipboard (default)\n"), out);
    fputs("      -s, --selection       ", out);
    fputs(_("copy to primary selection\n"), out);
    fputs("      -n, --lookback N      ", out);
    fputs(_("emit N dated results (year/month profiles)\n"), out);
    fputs("  decode MNEMONIC...        ", out);
    fputs(_("normalize BIP-39 word password\n"), out);
    fputs("  help                      ", out);
    fputs(_("show this help (shell)\n"), out);
    fputs("  exit / quit               ", out);
    fputs(_("leave the shell\n"), out);
    fputs("\n", out);
    fputs("  -v, --verbose      ", out);
    fputs(_("more verbose logging\n"), out);
    fputs("  -q, --quiet        ", out);
    fputs(_("less logging\n"), out);
    fputs("  -h, --help         ", out);
    fputs(_("display this help and exit\n"), out);
    fputs("      --version      ", out);
    fputs(_("output version information and exit\n"), out);
    fputs("\n", out);
    fprintf(out, _("Report bugs to: <%s>\n"), PROJECT_EMAIL);
}

static int require_session(kdp_session *sess) {
    if (session_load(sess) != 0) {
        fprintf(stderr, _("kdp: not logged in\n"));
        return -1;
    }
    return 0;
}

static int load_user_vault(const char *user, vault *v) {
    if (vault_load(user, v) != 0) {
        fprintf(stderr, _("kdp: failed to load vault for %s\n"), user);
        return -1;
    }
    return 0;
}

static int cmd_login(int argc, char **argv) {
    const char *user = NULL;
    const char *passphrase = NULL;
    time_t expire = 0;
    int have_expire = 0;

    optind = 1;
    static const struct option long_opts[] = {
        {"expire", required_argument, NULL, 'e'},
        {"timeout", required_argument, NULL, 'w'},
        {NULL, 0, NULL, 0},
    };
    for (;;) {
        int c = getopt_long(argc, argv, "e:w:", long_opts, NULL);
        if (c == -1) {
            break;
        }
        switch (c) {
        case 'e': {
            time_t t;
            if (parse_expire_date(optarg, &t) != 0) {
                fprintf(stderr, _("kdp: invalid expire date: %s\n"), optarg);
                return 1;
            }
            expire = t;
            have_expire = 1;
            break;
        }
        case 'w': {
            time_t secs;
            if (parse_duration(optarg, &secs) != 0) {
                fprintf(stderr, _("kdp: invalid timeout: %s\n"), optarg);
                return 1;
            }
            expire = time(NULL) + secs;
            have_expire = 1;
            break;
        }
        default:
            return 1;
        }
    }

    if (optind < argc) {
        user = argv[optind++];
    }
    if (optind < argc) {
        passphrase = argv[optind++];
    }

    char userbuf[128];
    if (!user) {
        if (default_user(userbuf, sizeof userbuf) != 0) {
            fprintf(stderr, _("kdp: USER required\n"));
            return 1;
        }
        user = userbuf;
    }

    char ppbuf[512];
    if (!passphrase) {
        if (read_secret(_("Passphrase:"), ppbuf, sizeof ppbuf) != 0) {
            fprintf(stderr, _("kdp: passphrase required\n"));
            return 1;
        }
        passphrase = ppbuf;
    }

    vault v;
    if (load_user_vault(user, &v) != 0) {
        return 1;
    }

    if (v.has_passphrase) {
        if (vault_check_passphrase(&v, passphrase) != 0) {
            fprintf(stderr, _("kdp: invalid passphrase\n"));
            vault_free(&v);
            return 1;
        }
    }

    kdp_session sess;
    memset(&sess, 0, sizeof sess);
    snprintf(sess.user, sizeof sess.user, "%s", user);
    snprintf(sess.passphrase, sizeof sess.passphrase, "%s", passphrase);
    sess.expire = have_expire ? expire : 0;

    if (session_save(&sess) != 0) {
        fprintf(stderr, _("kdp: failed to save session\n"));
        vault_free(&v);
        return 1;
    }

    if (vault_save(&v) != 0 && !v.has_passphrase) {
        vault_save(&v);
    }

    vault_free(&v);
    return 0;
}

static int cmd_logout(void) {
    session_clear();
    return 0;
}

static int cmd_passphrase(int argc, char **argv) {
    kdp_session sess;
    vault v;
    char userbuf[128];
    const char *user = NULL;

    int logged_in = (session_load(&sess) == 0);
    if (logged_in) {
        user = sess.user;
    } else {
        if (default_user(userbuf, sizeof userbuf) != 0) {
            fprintf(stderr, _("kdp: not logged in\n"));
            return 1;
        }
        user = userbuf;
    }

    if (load_user_vault(user, &v) != 0) {
        return 1;
    }

    if (v.has_passphrase && !logged_in) {
        fprintf(stderr, _("kdp: login required to change passphrase\n"));
        vault_free(&v);
        return 1;
    }

    char ppbuf[512];
    const char *passphrase = (argc >= 2) ? argv[1] : NULL;
    if (!passphrase) {
        if (read_secret(_("New passphrase:"), ppbuf, sizeof ppbuf) != 0) {
            fprintf(stderr, _("kdp: passphrase required\n"));
            vault_free(&v);
            return 1;
        }
        passphrase = ppbuf;
    }

    const char *old_pp = logged_in ? sess.passphrase : NULL;
    if (vault_set_passphrase(&v, old_pp, passphrase) != 0) {
        fprintf(stderr, _("kdp: failed to set passphrase (invalid current passphrase?)\n"));
        vault_free(&v);
        return 1;
    }
    if (vault_save(&v) != 0) {
        fprintf(stderr, _("kdp: failed to save vault\n"));
        vault_free(&v);
        return 1;
    }

    if (!logged_in) {
        memset(&sess, 0, sizeof sess);
        snprintf(sess.user, sizeof sess.user, "%s", user);
    }
    snprintf(sess.passphrase, sizeof sess.passphrase, "%s", passphrase);
    session_save(&sess);

    vault_free(&v);
    return 0;
}

static int cmd_add(int argc, char **argv) {
    profile_settings settings;
    profile_settings_defaults(&settings);
    int set_charset = 0, set_strategy = 0, set_type = 0, set_length = 0;
    int set_year = 0, set_month = 0;
    int strategy_accum = 0;

    optind = 1;
    static const struct option long_opts[] = {
        {"charset", required_argument, NULL, 'c'},
        {"type", required_argument, NULL, 't'},
        {"length", required_argument, NULL, 'l'},
        {"year", no_argument, NULL, 'y'},
        {"month", no_argument, NULL, 'm'},
        {"none", no_argument, NULL, '0'},
        {"alnum", no_argument, NULL, 'A'},
        {"alpha", no_argument, NULL, 'a'},
        {"uppercase", no_argument, NULL, 'u'},
        {"number", no_argument, NULL, 'n'},
        {"punct", no_argument, NULL, 'p'},
        {NULL, 0, NULL, 0},
    };
    for (;;) {
        int c = getopt_long(argc, argv, "c:t:l:ym0Aaunp", long_opts, NULL);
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
            int n = atoi(optarg);
            if (n <= 0 || n > 256) {
                fprintf(stderr, _("kdp: invalid length\n"));
                return 1;
            }
            settings.length = (unsigned)n;
            set_length = 1;
            break;
        }
        case 'y':
            settings.include_year = 1;
            set_year = 1;
            break;
        case 'm':
            settings.include_month = 1;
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
        default:
            return 1;
        }
    }

    if (set_strategy) {
        settings.strategy = strategy_accum;
    }

    if (optind >= argc) {
        fprintf(stderr, _("kdp: usage: kdp add [OPTIONS] PROFILE [PASSWORD]\n"));
        return 1;
    }
    const char *name = argv[optind++];
    const char *password = (optind < argc) ? argv[optind++] : NULL;

    kdp_session sess;
    if (require_session(&sess) != 0) {
        return 1;
    }
    vault v;
    if (load_user_vault(sess.user, &v) != 0) {
        return 1;
    }
    if (!v.has_passphrase) {
        fprintf(stderr, _("kdp: set a passphrase first (kdp passphrase)\n"));
        vault_free(&v);
        return 1;
    }

    int exists = vault_find_profile(&v, name) >= 0;
    if (exists) {
        const vault_profile *cur = vault_get_profile_const(&v, name);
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

    char pwbuf[512];
    if (!exists && !password) {
        if (read_secret(_("Master key password:"), pwbuf, sizeof pwbuf) != 0) {
            fprintf(stderr, _("kdp: password required\n"));
            vault_free(&v);
            return 1;
        }
        password = pwbuf;
    }

    if (!exists) {
        if (vault_add_profile(&v, sess.passphrase, name, &settings, password) != 0) {
            fprintf(stderr, _("kdp: failed to add profile\n"));
            vault_free(&v);
            return 1;
        }
    } else {
        if (vault_update_profile(&v, sess.passphrase, name, &settings, password) != 0) {
            fprintf(stderr, _("kdp: failed to update profile (invalid passphrase?)\n"));
            vault_free(&v);
            return 1;
        }
    }

    if (vault_save(&v) != 0) {
        fprintf(stderr, _("kdp: failed to save vault\n"));
        vault_free(&v);
        return 1;
    }
    vault_free(&v);
    return 0;
}

static int cmd_remove(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, _("kdp: usage: kdp remove PROFILE\n"));
        return 1;
    }
    kdp_session sess;
    if (require_session(&sess) != 0) {
        return 1;
    }
    vault v;
    if (load_user_vault(sess.user, &v) != 0) {
        return 1;
    }
    if (vault_remove_profile(&v, argv[1]) != 0) {
        fprintf(stderr, _("kdp: profile not found: %s\n"), argv[1]);
        vault_free(&v);
        return 1;
    }
    if (vault_save(&v) != 0) {
        fprintf(stderr, _("kdp: failed to save vault\n"));
        vault_free(&v);
        return 1;
    }
    vault_free(&v);
    return 0;
}

static int cmd_ls(void) {
    kdp_session sess;
    if (require_session(&sess) != 0) {
        return 1;
    }
    vault v;
    if (load_user_vault(sess.user, &v) != 0) {
        return 1;
    }
    for (size_t i = 0; i < v.nprofiles; i++) {
        const vault_profile *p = &v.profiles[i];
        char strat[16];
        strategy_format(p->strategy, strat, sizeof strat);
        const char *mark = (strcmp(p->name, v.active_profile) == 0) ? "*" : " ";
        const char *date = "-";
        if (p->include_month && p->include_year) {
            date = "ym";
        } else if (p->include_month) {
            date = "month";
        } else if (p->include_year) {
            date = "year";
        }
        printf("%s %-16s  charset=%-8s strategy=%-4s type=%-7s length=%u date=%s\n", mark, p->name,
               charset_name(p->charset), strat, kdf_type_name(p->type), p->length, date);
    }
    vault_free(&v);
    return 0;
}

static int cmd_use(int argc, char **argv) {
    kdp_session sess;
    if (require_session(&sess) != 0) {
        return 1;
    }
    vault v;
    if (load_user_vault(sess.user, &v) != 0) {
        return 1;
    }

    if (argc < 2) {
        if (v.active_profile[0]) {
            printf("%s\n", v.active_profile);
        } else {
            fprintf(stderr, _("kdp: no active profile\n"));
            vault_free(&v);
            return 1;
        }
        vault_free(&v);
        return 0;
    }

    const char *name = argv[1];
    if (vault_find_profile(&v, name) < 0) {
        fprintf(stderr, _("kdp: profile not found: %s\n"), name);
        vault_free(&v);
        return 1;
    }

    char pw[VAULT_PASSWORD_MAX];
    if (vault_get_profile_password(&v, sess.passphrase, name, pw, sizeof pw) != 0) {
        fprintf(stderr, _("kdp: invalid passphrase\n"));
        vault_free(&v);
        return 1;
    }
    OPENSSL_cleanse(pw, sizeof pw);

    snprintf(v.active_profile, sizeof v.active_profile, "%s", name);
    if (vault_save(&v) != 0) {
        fprintf(stderr, _("kdp: failed to save vault\n"));
        vault_free(&v);
        return 1;
    }
    vault_free(&v);
    return 0;
}

static void date_shift_months(int *year, int *month, int back) {
    int y = *year;
    int m = *month - back;
    while (m < 1) {
        m += 12;
        y--;
    }
    *year = y;
    *month = m;
}

static int cmd_generate(int argc, char **argv) {
    int out_console = 0;
    int out_copy = 0;
    int out_selection = 0;
    int lookback = 1;

    optind = 1;
    static const struct option long_opts[] = {
        {"console", no_argument, NULL, 'c'},
        {"copy", no_argument, NULL, 'b'},
        {"selection", no_argument, NULL, 's'},
        {"lookback", required_argument, NULL, 'n'},
        {NULL, 0, NULL, 0},
    };
    for (;;) {
        int c = getopt_long(argc, argv, "cbsn:", long_opts, NULL);
        if (c == -1) {
            break;
        }
        switch (c) {
        case 'c':
            out_console = 1;
            break;
        case 'b':
            out_copy = 1;
            break;
        case 's':
            out_selection = 1;
            break;
        case 'n': {
            int n = atoi(optarg);
            if (n <= 0 || n > 1200) {
                fprintf(stderr, _("kdp: invalid lookback\n"));
                return 1;
            }
            lookback = n;
            break;
        }
        default:
            return 1;
        }
    }

    if (optind >= argc) {
        fprintf(stderr, _("kdp: usage: kdp generate [OPTIONS] SALT\n"));
        return 1;
    }
    const char *salt = argv[optind];

    /* Default output: clipboard copy */
    if (!out_console && !out_copy && !out_selection) {
        out_copy = 1;
    }

    kdp_session sess;
    if (require_session(&sess) != 0) {
        return 1;
    }
    vault v;
    if (load_user_vault(sess.user, &v) != 0) {
        return 1;
    }
    if (!v.active_profile[0]) {
        fprintf(stderr, _("kdp: no active profile; use `kdp use PROFILE`\n"));
        vault_free(&v);
        return 1;
    }

    const vault_profile *p = vault_get_profile_const(&v, v.active_profile);
    if (!p) {
        fprintf(stderr, _("kdp: active profile missing\n"));
        vault_free(&v);
        return 1;
    }

    if (lookback > 1 && !p->include_year && !p->include_month) {
        fprintf(stderr, _("kdp: --lookback requires a profile with -y/--year or -m/--month\n"));
        vault_free(&v);
        return 1;
    }

    char master[VAULT_PASSWORD_MAX];
    if (vault_get_profile_password(&v, sess.passphrase, v.active_profile, master, sizeof master) !=
        0) {
        fprintf(stderr, _("kdp: invalid passphrase\n"));
        vault_free(&v);
        return 1;
    }

    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    int cur_year = tm_now.tm_year + 1900;
    int cur_month = tm_now.tm_mon + 1;

    /* Accumulate labeled output for clipboard / console */
    size_t blob_cap = (size_t)lookback * 128;
    char *blob = malloc(blob_cap);
    if (!blob) {
        OPENSSL_cleanse(master, sizeof master);
        vault_free(&v);
        return 1;
    }
    blob[0] = '\0';
    size_t blob_len = 0;

    for (int i = 0; i < lookback; i++) {
        int year = cur_year;
        int month = cur_month;
        char label[32];

        if (p->include_month && p->include_year) {
            date_shift_months(&year, &month, i);
            snprintf(label, sizeof label, "%04d-%02d", year, month);
        } else if (p->include_month) {
            /* 12-month cycle: wrap month only */
            month = cur_month - i;
            while (month < 1) {
                month += 12;
            }
            snprintf(label, sizeof label, "%02d", month);
        } else if (p->include_year) {
            year = cur_year - i;
            snprintf(label, sizeof label, "%04d", year);
        } else {
            label[0] = '\0';
        }

        char pw[4096];
        if (kdf_generate_password(p->type, master, salt, p->include_year, p->include_month, year,
                                  month, p->charset, p->length, p->strategy, pw, sizeof pw) != 0) {
            fprintf(stderr, _("kdp: failed to generate password\n"));
            OPENSSL_cleanse(master, sizeof master);
            free(blob);
            vault_free(&v);
            return 1;
        }

        char line[4200];
        int ln;
        if (label[0]) {
            ln = snprintf(line, sizeof line, "%s  %s\n", label, pw);
        } else {
            ln = snprintf(line, sizeof line, "%s\n", pw);
        }
        if (ln < 0 || blob_len + (size_t)ln + 1 > blob_cap) {
            size_t ncap = blob_cap * 2 + (size_t)ln + 1;
            char *nb = realloc(blob, ncap);
            if (!nb) {
                OPENSSL_cleanse(master, sizeof master);
                free(blob);
                vault_free(&v);
                return 1;
            }
            blob = nb;
            blob_cap = ncap;
        }
        memcpy(blob + blob_len, line, (size_t)ln);
        blob_len += (size_t)ln;
        blob[blob_len] = '\0';
    }

    OPENSSL_cleanse(master, sizeof master);

    /* Strip final newline for single-password clipboard convenience when lookback==1
     * and no date label... keep newline for multi. For copy of single unlabeled:
     * copy without trailing newline. */
    char *copy_text = blob;
    char single_buf[4096];
    if (lookback == 1 && !p->include_year && !p->include_month && blob_len > 0 &&
        blob[blob_len - 1] == '\n') {
        size_t n = blob_len - 1;
        if (n >= sizeof single_buf) {
            n = sizeof single_buf - 1;
        }
        memcpy(single_buf, blob, n);
        single_buf[n] = '\0';
        copy_text = single_buf;
    } else if (blob_len > 0 && blob[blob_len - 1] == '\n' &&
               (out_copy || out_selection) && !out_console) {
        /* keep trailing newline in multi-line blob for paste; OK */
    }

    if (out_console) {
        fputs(blob, stdout);
        if (blob_len == 0 || blob[blob_len - 1] != '\n') {
            fputc('\n', stdout);
        }
    }
    if (out_copy) {
        if (copy_to_clipboard(copy_text, 0) != 0) {
            fprintf(stderr, _("kdp: failed to copy to clipboard\n"));
            free(blob);
            vault_free(&v);
            return 1;
        }
    }
    if (out_selection) {
        if (copy_to_clipboard(copy_text, 1) != 0) {
            fprintf(stderr, _("kdp: failed to copy to primary selection\n"));
            free(blob);
            vault_free(&v);
            return 1;
        }
    }

    free(blob);
    vault_free(&v);
    return 0;
}

static int cmd_decode(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, _("kdp: usage: kdp decode MNEMONIC...\n"));
        return 1;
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

static int dispatch_command(int argc, char **argv) {
    if (argc < 1 || !argv[0]) {
        return 1;
    }
    const char *cmd = argv[0];

    if (strcmp(cmd, "login") == 0) {
        return cmd_login(argc, argv);
    }
    if (strcmp(cmd, "logout") == 0) {
        return cmd_logout();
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
        return cmd_ls();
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
    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "?") == 0) {
        usage(stdout);
        return 0;
    }
    if (strcmp(cmd, "exit") == 0 || strcmp(cmd, "quit") == 0) {
        return -2; /* shell exit sentinel */
    }

    fprintf(stderr, _("kdp: unknown command: %s\n"), cmd);
    return 1;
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

static char *cmd_generator(const char *text, int state) {
    static int idx, len;
    if (!state) {
        idx = 0;
        len = (int)strlen(text);
    }
    while (SHELL_CMDS[idx]) {
        const char *c = SHELL_CMDS[idx++];
        if (strncmp(c, text, (size_t)len) == 0) {
            return dupstr(c);
        }
    }
    return NULL;
}

static char *profile_generator(const char *text, int state) {
    static vault v;
    static size_t idx;
    static int loaded;
    static int len;

    if (!state) {
        vault_free(&v);
        memset(&v, 0, sizeof v);
        loaded = 0;
        idx = 0;
        len = (int)strlen(text);
        kdp_session sess;
        if (session_load(&sess) == 0 && vault_load(sess.user, &v) == 0) {
            loaded = 1;
        }
    }
    if (!loaded) {
        return NULL;
    }
    while (idx < v.nprofiles) {
        const char *name = v.profiles[idx++].name;
        if (strncmp(name, text, (size_t)len) == 0) {
            return dupstr(name);
        }
    }
    return NULL;
}

static char *charset_generator(const char *text, int state) {
    static const char *names[] = {"base32", "bip39", "base58", "base62", "base85", "owasp95",
                                  "32",     "39",    "58",     "62",     "85",     "95",
                                  NULL};
    static int idx, len;
    if (!state) {
        idx = 0;
        len = (int)strlen(text);
    }
    while (names[idx]) {
        const char *c = names[idx++];
        if (strncmp(c, text, (size_t)len) == 0) {
            return dupstr(c);
        }
    }
    return NULL;
}

static char *type_generator(const char *text, int state) {
    static const char *names[] = {"pbkdf2", "argon2", NULL};
    static int idx, len;
    if (!state) {
        idx = 0;
        len = (int)strlen(text);
    }
    while (names[idx]) {
        const char *c = names[idx++];
        if (strncmp(c, text, (size_t)len) == 0) {
            return dupstr(c);
        }
    }
    return NULL;
}

static char *add_opt_generator(const char *text, int state) {
    static const char *opts[] = {"-c", "--charset", "-t", "--type", "-l", "--length",
                                 "-y", "--year",    "-m", "--month", "-0", "--none",
                                 "-A", "--alnum",   "-a", "--alpha", "-u", "--uppercase",
                                 "-n", "--number",  "-p", "--punct", NULL};
    static int idx, len;
    if (!state) {
        idx = 0;
        len = (int)strlen(text);
    }
    while (opts[idx]) {
        const char *c = opts[idx++];
        if (strncmp(c, text, (size_t)len) == 0) {
            return dupstr(c);
        }
    }
    return NULL;
}

static char *gen_opt_generator(const char *text, int state) {
    static const char *opts[] = {"-c", "--console", "-b", "--copy", "-s", "--selection",
                                 "-n", "--lookback", NULL};
    static int idx, len;
    if (!state) {
        idx = 0;
        len = (int)strlen(text);
    }
    while (opts[idx]) {
        const char *c = opts[idx++];
        if (strncmp(c, text, (size_t)len) == 0) {
            return dupstr(c);
        }
    }
    return NULL;
}

static char **kdp_completion_fixed(const char *text, int start, int end) {
    (void)end;
    rl_attempted_completion_over = 1;

    if (start == 0) {
        return rl_completion_matches(text, cmd_generator);
    }

    char cmd[64] = {0};
    const char *p = rl_line_buffer;
    while (*p && isspace((unsigned char)*p)) {
        p++;
    }
    size_t i = 0;
    while (*p && !isspace((unsigned char)*p) && i + 1 < sizeof cmd) {
        cmd[i++] = *p++;
    }
    cmd[i] = '\0';

    if (strcmp(cmd, "add") == 0) {
        if (text[0] == '-') {
            return rl_completion_matches(text, add_opt_generator);
        }
        /* detect value after -c/--charset or -t/--type */
        char *buf = dupstr(rl_line_buffer ? rl_line_buffer : "");
        if (buf) {
            /* truncate at completion point */
            if (start >= 0 && (size_t)start < strlen(buf)) {
                buf[start] = '\0';
            }
            char *last = strrchr(buf, ' ');
            while (last && last > buf && isspace((unsigned char)last[-1])) {
                *last = '\0';
                last = strrchr(buf, ' ');
            }
            const char *tok = last ? last + 1 : buf;
            while (*tok && isspace((unsigned char)*tok)) {
                tok++;
            }
            int is_c = (strcmp(tok, "-c") == 0 || strcmp(tok, "--charset") == 0);
            int is_t = (strcmp(tok, "-t") == 0 || strcmp(tok, "--type") == 0);
            free(buf);
            if (is_c) {
                return rl_completion_matches(text, charset_generator);
            }
            if (is_t) {
                return rl_completion_matches(text, type_generator);
            }
        }
        return rl_completion_matches(text, profile_generator);
    }
    if (strcmp(cmd, "generate") == 0) {
        if (text[0] == '-') {
            return rl_completion_matches(text, gen_opt_generator);
        }
        return NULL;
    }
    if (strcmp(cmd, "use") == 0 || strcmp(cmd, "remove") == 0) {
        return rl_completion_matches(text, profile_generator);
    }
    return NULL;
}

static int run_shell(void) {
    rl_attempted_completion_function = kdp_completion_fixed;
    using_history();

    printf(_("kdp shell - type 'help' for commands, 'exit' to quit.\n"));

    for (;;) {
        char *line = readline("kdp> ");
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
        add_history(trim);

        int argc = 0;
        char **argv = split_line(trim, &argc);
        free(line);
        if (!argv || argc == 0) {
            free_argv(argv, argc);
            continue;
        }

        int rc = dispatch_command(argc, argv);
        free_argv(argv, argc);
        if (rc == -2) {
            break;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *exe = self_exe();
    init_i18n(LOCALEDIR);
    (void)exe;

    static const struct option long_opts[] = {
        {"verbose", no_argument, NULL, 'v'},
        {"quiet", no_argument, NULL, 'q'},
        {"help", no_argument, NULL, 'h'},
        {"version", no_argument, NULL, OPT_VERSION},
        {NULL, 0, NULL, 0},
    };

    for (;;) {
        int c = getopt_long(argc, argv, "+vqh", long_opts, NULL);
        if (c == -1) {
            break;
        }
        switch (c) {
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
        return run_shell();
    }

    return dispatch_command(argc - optind, argv + optind);
}

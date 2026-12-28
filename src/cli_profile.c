/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "cli.h"

int cmd_add(int argc, char **argv) {
    profile_settings settings;
    profile_settings_defaults(&settings);
    int set_charset = 0, set_strategy = 0, set_type = 0, set_length = 0;
    int set_year = 0, set_month = 0, set_version = 0;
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
        {"passphrase-fd", required_argument, NULL, OPT_PFD},
        {"master-password", required_argument, NULL, 'Q'},
        {"master-password-fd", required_argument, NULL, OPT_QFD},
        {"legacy", no_argument, NULL, OPT_LEGACY},
        {"kdf-version", required_argument, NULL, OPT_KDFV},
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
        case OPT_PFD:
            if (!(passphrase = fd_secret(optarg, g_fd_pass))) {
                return 1;
            }
            break;
        case OPT_QFD:
            if (!(password = fd_secret(optarg, g_fd_master))) {
                return 1;
            }
            break;
        case OPT_KDFV:
            if (parse_int_range(optarg, KDF_VERSION_LEGACY, KDF_VERSION_CURRENT,
                                &settings.kdf_version) != 0) {
                fprintf(stderr, _("kdp: invalid derivation version: %s\n"), optarg);
                return 1;
            }
            set_version = 1;
            break;
        case OPT_LEGACY:
            settings.kdf_version = KDF_VERSION_LEGACY;
            set_version = 1;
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
        if (!set_version) {
            settings.kdf_version = cur->kdf_version;
        }
    }

    char err[256];
    if (profile_settings_check(&settings, err, sizeof err) != 0) {
        fprintf(stderr, _("kdp: %s\n"), err);
        vault_free(&v);
        return 1;
    }

    char pwbuf[VAULT_PASSWORD_MAX];
    char hintbuf[VAULT_HINT_MAX];
    if (!exists && !password) {
        if (read_new_secret(_("Master key password:"), pwbuf, sizeof pwbuf) != 0) {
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

int cmd_remove(int argc, char **argv) {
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
    if (vault_find_profile(&v, name) < 0) {
        fprintf(stderr, _("kdp: profile not found: %s\n"), name);
        vault_free(&v);
        return 1;
    }
    if (!g_force && isatty(STDIN_FILENO)) {
        char q[160];
        snprintf(q, sizeof q, _("Remove profile %s?"), name);
        if (!confirm(q)) {
            vault_free(&v);
            return 1;
        }
    }
    vault_remove_profile(&v, name);
    rc = save_vault(&v);
    vault_free(&v);
    return rc == 0 ? 0 : 1;
}

int cmd_ls(int argc, char **argv) {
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

int cmd_use(int argc, char **argv) {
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


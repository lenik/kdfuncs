/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "cli.h"

int cmd_login(int argc, char **argv) {
    const char *user = NULL;
    const char *passphrase = NULL;
    const char *hint = NULL;
    time_t expire = session_default_expire();

    /* GNU getopt: 0 fully resets nextchar (shell frees argv between lines). */
    optind = 0;
    static const struct option long_opts[] = {
        {"expire", required_argument, NULL, 'e'},
        {"timeout", required_argument, NULL, 'w'},
        {"passphrase", required_argument, NULL, 'P'},
        {"passphrase-fd", required_argument, NULL, OPT_PFD},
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
            expire = secs > 0 ? time(NULL) + secs : 0;
            break;
        }
        case 'P':
            passphrase = optarg;
            break;
        case OPT_PFD:
            if (!(passphrase = fd_secret(optarg, g_fd_pass))) {
                return 1;
            }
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

int cmd_logout(int argc, char **argv) {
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

int cmd_status(int argc, char **argv) {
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

int cmd_users(int argc, char **argv) {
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

int cmd_passphrase(int argc, char **argv) {
    const char *passphrase = NULL;
    const char *hint = NULL;
    optind = 0;
    static const struct option long_opts[] = {
        {"new-passphrase", required_argument, NULL, 'N'},
        {"new-passphrase-fd", required_argument, NULL, OPT_PFD},
        {"hint", required_argument, NULL, 'r'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };
    for (;;) {
        int c = getopt_long(argc, argv, "N:r:h", long_opts, NULL);
        if (c == -1) {
            break;
        }
        switch (c) {
        case 'N':
            passphrase = optarg;
            break;
        case OPT_PFD:
            if (!(passphrase = fd_secret(optarg, g_fd_pass))) {
                return 1;
            }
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
        if (read_new_secret(_("New passphrase:"), ppbuf, sizeof ppbuf) != 0) {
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


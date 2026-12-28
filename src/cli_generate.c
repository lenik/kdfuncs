/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "cli.h"

/*
 * Run generation. Overrides (user, passphrase, profile, master) apply to this
 * invocation only: neither the session nor the active profile is written.
 */
int run_generate(const char *user, const char *passphrase, const char *profile,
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
            p->kdf_version = s.kdf_version;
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

/* KDP_MASTER_PASSWORD applies to generation only. */
const char *generate_master(void) {
    return g_master ? g_master : getenv("KDP_MASTER_PASSWORD");
}

int cmd_generate(int argc, char **argv) {
    generate_opts opts;
    generate_opts_defaults(&opts);
    opts.master = generate_master();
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
        {"passphrase-fd", required_argument, NULL, OPT_PFD},
        {"master-password-fd", required_argument, NULL, OPT_QFD},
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
        case OPT_PFD:
            if (!(passphrase = fd_secret(optarg, g_fd_pass))) {
                return 1;
            }
            break;
        case OPT_QFD:
            if (!(opts.master = fd_secret(optarg, g_fd_master))) {
                return 1;
            }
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

int cmd_decode(int argc, char **argv) {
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


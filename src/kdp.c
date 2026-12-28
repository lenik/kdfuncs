/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "cli.h"

#include <bas/locale/i18n.h>
#include <bas/log/deflog.h>
#include <bas/proc/env.h>

define_logger();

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

int dispatch_command(int argc, char **argv) {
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
        {"passphrase-fd", required_argument, NULL, OPT_PFD},
        {"master-password-fd", required_argument, NULL, OPT_QFD},
        {"color", optional_argument, NULL, OPT_COLOR},
        {"verbose", no_argument, NULL, 'v'},
        {"quiet", no_argument, NULL, 'q'},
        {"help", no_argument, NULL, 'h'},
        {"version", no_argument, NULL, OPT_VERSION},
        {NULL, 0, NULL, 0},
    };

    const char *env_pass = getenv("KDP_PASSPHRASE");
    if (env_pass) {
        auth_add_passphrase(env_pass);
    }
    g_master = getenv("KDP_MASTER_PASSWORD");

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
        case OPT_PFD: {
            const char *pp = fd_secret(optarg, g_fd_pass);
            if (!pp) {
                return 1;
            }
            if (auth_add_passphrase(pp) != 0) {
                fprintf(stderr, _("kdp: too many --passphrase values\n"));
                return 1;
            }
            break;
        }
        case OPT_QFD:
            if (!(g_master = fd_secret(optarg, g_fd_master))) {
                return 1;
            }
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

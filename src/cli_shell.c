/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "cli.h"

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
                       is_opt(prev, "-N", "--new-passphrase") || strstr(prev, "-fd") ||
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

int run_shell(void) {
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
                !strncmp(argv[i], "-N", 2) ||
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


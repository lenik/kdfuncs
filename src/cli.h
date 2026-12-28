/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef CLI_H
#define CLI_H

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
enum { OPT_VERSION = 256, OPT_COLOR = 257, OPT_NO_YEAR = 258, OPT_NO_MONTH = 259,
       OPT_PFD = 260, OPT_QFD = 261, OPT_LEGACY = 262, OPT_KDFV = 263 };

enum { RUN_TUI = 0, RUN_SHELL = 1, RUN_GUI = 2 };

#define SHELL_EXIT (-2)

typedef struct {
    const char *name;
    const char *synopsis;
    const char *opts; /* NULL-separated list terminated by "" */
    int shell_only;
} cmd_info;

#define NCMDS 14
extern const cmd_info CMDS[NCMDS];
extern int g_console;
extern const char *g_master;
extern int g_in_shell;
extern int g_force;
extern char g_fd_pass[512];
extern char g_fd_master[512];

const char *fd_secret(const char *arg, char *buf);
const char *generate_master(void);
const cmd_info *resolve_command(const char *s, int *ambiguous);
void report_ambiguous(const char *s);
void cmd_help(FILE *out, const cmd_info *c);
void usage(FILE *out);
int cmd_usage_error(const char *name);
int no_extra_args(const char *name, int argc, char **argv, int idx);
int load_user_vault(const char *user, vault *v);
int save_vault(vault *v);
int require_session(kdp_session *sess);
int command_session(kdp_session *sess, const char *passphrase);
void prompt_hint(char *buf, size_t buflen);
int simple_opts(const char *name, int argc, char **argv, const char **passphrase,
                       int *done);
void print_profile_settings(const vault_profile *p);
char **list_users(size_t *count);
void free_users(char **list);
int parse_int_range(const char *s, int lo, int hi, int *out);
int cmd_login(int argc, char **argv);
int cmd_logout(int argc, char **argv);
int cmd_status(int argc, char **argv);
int cmd_users(int argc, char **argv);
int cmd_passphrase(int argc, char **argv);
int cmd_add(int argc, char **argv);
int cmd_remove(int argc, char **argv);
int cmd_ls(int argc, char **argv);
int cmd_use(int argc, char **argv);
int run_generate(const char *user, const char *passphrase, const char *profile,
                        generate_opts *opts, char **salts, int nsalt);
int cmd_generate(int argc, char **argv);
int cmd_decode(int argc, char **argv);
int run_shell(void);
int dispatch_command(int argc, char **argv);

#endif

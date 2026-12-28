/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef TUI_PRIV_H
#define TUI_PRIV_H

#include "tui.h"

#include "auth.h"
#include "charset.h"
#include "generate.h"
#include "kdf.h"
#include "session.h"
#include "strategy.h"
#include "util.h"
#include "vault.h"

#include <bas/locale/i18n.h>

#include <openssl/crypto.h>

#include <ctype.h>
#include <curses.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MAX_ROWS 512
#define MAX_SALTS 256
#define SALT_MAX 256

enum {
    CP_HEADER = 1,
    CP_SELECT = 2,
    CP_USER = 3,
    CP_PROFILE = 4,
    CP_NEW = 5,
    CP_SALT = 6,
    CP_PASS = 7,
    CP_STATUS = 8,
};

typedef enum {
    TUI_ROW_USER = 0,
    TUI_ROW_PROFILE,
    TUI_ROW_NEW_USER,
} tui_row_kind;

typedef struct {
    tui_row_kind kind;
    char user[128];
    char profile[VAULT_PROFILE_NAME_MAX];
    char hint[VAULT_HINT_MAX];
} tui_row;

typedef struct {
    tui_row rows[MAX_ROWS];
    int nrows;
    int left_sel;
    int left_top;

    char salts[MAX_SALTS][SALT_MAX];
    int nsalts;
    int right_sel;
    int right_top;

    int focus; /* 0=left 1=right */
    int show_help;
    char status[256];
    int pending_g; /* for gg */
    int show_passwords; /* right pane: show derived passwords */
    int lookback;       /* right pane: N history for year/month (1..10) */
    int color;          /* CSI / ncurses color pairs enabled */

    char active_user[128];
    char active_profile[VAULT_PROFILE_NAME_MAX];

    char *cache[MAX_SALTS]; /* derived text per salt for the current view */
    char cache_key[256];
} tui_state;

void on_attr(tui_state *st, int pair, int extra);
void off_attr(tui_state *st, int pair, int extra);
void cache_clear(tui_state *st);
void tui_reload_rows(tui_state *st);
void set_status(tui_state *st, const char *msg);
void load_salts_for_active_user(tui_state *st);
int ensure_session_for_user(tui_state *st, const char *user, kdp_session *sess);
int select_left_row(tui_state *st);
int prompt_text(const char *title, char *buf, size_t buflen);
int prompt_line(tui_state *st, const char *title, char *buf, size_t buflen);
int prompt_secret(tui_state *st, const char *title, char *buf, size_t buflen);
int add_profile_row(tui_state *st);
int remove_left_row(tui_state *st);
int add_salt(tui_state *st);
int remove_salt(tui_state *st);
int copy_selected_salt(tui_state *st);
int edit_profile_screen(tui_state *st);
void draw_help(tui_state *st);
void clamp_scroll(int *sel, int *top, int n, int view_h);
void draw(tui_state *st);

#endif

/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "tui_priv.h"

void draw_help(tui_state *st) {
    erase();
    int y = 1;
    on_attr(st, CP_HEADER, A_BOLD);
    mvprintw(y++, 2, "%s", _("kdp TUI help"));
    off_attr(st, CP_HEADER, A_BOLD);
    y++;
    mvprintw(y++, 2, "%s", _("Tab / h / l     switch left/right pane"));
    mvprintw(y++, 2, "%s", _("j/k / arrows    move selection"));
    mvprintw(y++, 2, "%s", _("gg / G          top / bottom"));
    mvprintw(y++, 2, "%s", _("Ctrl-d / Ctrl-u page down / up"));
    mvprintw(y++, 2, "%s", _("Enter (left)    activate user/profile (no login); create *new user*"));
    mvprintw(y++, 2, "%s", _("e (left)        edit profile parameters or user hint"));
    mvprintw(y++, 2, "%s", _("a / Insert      add profile (left) or salt (right)"));
    mvprintw(y++, 2, "%s", _("d / Delete      remove profile/user (left) or salt (right)"));
    mvprintw(y++, 2, "%s", _("Enter (right)   generate password, copy, save under session"));
    mvprintw(y++, 2, "%s", _("1 (right)       toggle password display"));
    mvprintw(y++, 2, "%s", _("0,2-9 (right)   lookback N history (0=10; year/month)"));
    mvprintw(y++, 2, "%s", _("r               reload user/profile tree"));
    mvprintw(y++, 2, "%s", _("L               log out and forget all passphrases"));
    mvprintw(y++, 2, "%s", _("? / H           this help (q to close)"));
    mvprintw(y++, 2, "%s", _("q / Esc         quit"));
    mvprintw(LINES - 1, 2, "%s", _("Press any key..."));
    refresh();
    getch();
}

void clamp_scroll(int *sel, int *top, int n, int view_h) {
    if (n <= 0) {
        *sel = 0;
        *top = 0;
        return;
    }
    if (*sel < 0) {
        *sel = 0;
    }
    if (*sel >= n) {
        *sel = n - 1;
    }
    if (*sel < *top) {
        *top = *sel;
    }
    if (*sel >= *top + view_h) {
        *top = *sel - view_h + 1;
    }
    if (*top < 0) {
        *top = 0;
    }
}

void draw(tui_state *st) {
    int h, w;
    getmaxyx(stdscr, h, w);
    erase();

    int mid = w / 3;
    if (mid < 20) {
        mid = 20;
    }
    if (mid > w - 20) {
        mid = w / 2;
    }

    int list_h = h - 3;
    if (list_h < 1) {
        list_h = 1;
    }

    on_attr(st, CP_HEADER, A_BOLD);
    mvprintw(0, 1, "kdp %s", _("Users"));
    {
        char title[80];
        if (st->show_passwords) {
            snprintf(title, sizeof title, "%s [%s N=%d]", _("Salts"), _("show"), st->lookback);
        } else {
            snprintf(title, sizeof title, "%s [N=%d]", _("Salts"), st->lookback);
        }
        mvprintw(0, mid + 1, "%s", title);
    }
    off_attr(st, CP_HEADER, A_BOLD);

    for (int y = 1; y < h - 1; y++) {
        mvaddch(y, mid, ACS_VLINE);
    }

    clamp_scroll(&st->left_sel, &st->left_top, st->nrows, list_h);

    for (int i = 0; i < list_h; i++) {
        int idx = st->left_top + i;
        if (idx >= st->nrows) {
            break;
        }
        tui_row *r = &st->rows[idx];
        char line[256];
        int pair = CP_PROFILE;
        int extra = 0;
        int is_active = 0;
        if (r->kind == TUI_ROW_USER) {
            is_active = (st->active_user[0] && strcmp(st->active_user, r->user) == 0);
            kdp_session mem;
            int unlocked = session_memory_get(r->user, &mem) == 0;
            OPENSSL_cleanse(&mem, sizeof mem);
            snprintf(line, sizeof line, "%s%s%s", is_active ? "* " : "  ", r->user,
                     unlocked ? " +" : "");
            pair = CP_USER;
            extra = A_BOLD;
        } else if (r->kind == TUI_ROW_PROFILE) {
            is_active = (st->active_user[0] && st->active_profile[0] &&
                         strcmp(st->active_user, r->user) == 0 &&
                         strcmp(st->active_profile, r->profile) == 0);
            snprintf(line, sizeof line, "%s  %s", is_active ? "* " : "  ", r->profile);
            pair = CP_PROFILE;
        } else {
            snprintf(line, sizeof line, "  %s", _("*new user*"));
            pair = CP_NEW;
        }

        int sel = (idx == st->left_sel);
        if (sel) {
            if (st->focus == 0) {
                on_attr(st, CP_SELECT, st->color ? 0 : A_REVERSE);
            } else {
                on_attr(st, pair, extra | A_BOLD);
            }
        } else {
            on_attr(st, pair, extra);
        }
        mvprintw(1 + i, 1, "%-*.*s", mid - 2, mid - 2, line);
        if (sel) {
            if (st->focus == 0) {
                off_attr(st, CP_SELECT, st->color ? 0 : A_REVERSE);
            } else {
                off_attr(st, pair, extra | A_BOLD);
            }
        } else {
            off_attr(st, pair, extra);
        }
    }

    kdp_session sess;
    vault v;
    int have_vault = 0;
    if (st->show_passwords && st->active_user[0] && st->active_profile[0] &&
        session_memory_get(st->active_user, &sess) == 0 && vault_load(st->active_user, &v) == 0) {
        char key[256];
        snprintf(key, sizeof key, "%s\n%s\n%d", st->active_user, st->active_profile, st->lookback);
        if (strcmp(key, st->cache_key) != 0) {
            cache_clear(st);
            snprintf(st->cache_key, sizeof st->cache_key, "%s", key);
        }
        snprintf(v.active_profile, sizeof v.active_profile, "%s", st->active_profile);
        have_vault = 1;
    }

    int y = 1;
    int salt_row = 0;
    while (y < h - 1 && salt_row < st->nsalts) {
        int idx = st->right_top + salt_row;
        if (idx >= st->nsalts) {
            break;
        }
        char line[512];
        snprintf(line, sizeof line, "* %s", st->salts[idx]);
        int sel = (idx == st->right_sel);
        if (sel && st->focus == 1) {
            on_attr(st, CP_SELECT, st->color ? 0 : A_REVERSE);
        } else if (sel) {
            on_attr(st, CP_SALT, A_BOLD);
        } else {
            on_attr(st, CP_SALT, 0);
        }
        mvprintw(y, mid + 2, "%-*.*s", w - mid - 4, w - mid - 4, line);
        if (sel && st->focus == 1) {
            off_attr(st, CP_SELECT, st->color ? 0 : A_REVERSE);
        } else if (sel) {
            off_attr(st, CP_SALT, A_BOLD);
        } else {
            off_attr(st, CP_SALT, 0);
        }
        y++;

        if (st->show_passwords && have_vault && y < h - 1) {
            char blob[8192];
            if (!st->cache[idx] && generate_lookback_text(&sess, &v, st->salts[idx], st->lookback,
                                                          blob, sizeof blob) == 0) {
                st->cache[idx] = strdup(blob);
            }
            if (st->cache[idx]) {
                snprintf(blob, sizeof blob, "%s", st->cache[idx]);
                char *p = blob;
                while (*p && y < h - 1) {
                    char *nl = strchr(p, '\n');
                    char one[256];
                    if (nl) {
                        size_t n = (size_t)(nl - p);
                        if (n >= sizeof one) {
                            n = sizeof one - 1;
                        }
                        memcpy(one, p, n);
                        one[n] = '\0';
                        p = nl + 1;
                    } else {
                        snprintf(one, sizeof one, "%.*s", (int)sizeof one - 1, p);
                        p += strlen(p);
                    }
                    on_attr(st, CP_PASS, 0);
                    mvprintw(y, mid + 4, "%-*.*s", w - mid - 6, w - mid - 6, one);
                    off_attr(st, CP_PASS, 0);
                    OPENSSL_cleanse(one, sizeof one);
                    y++;
                }
                OPENSSL_cleanse(blob, sizeof blob);
            } else {
                mvprintw(y, mid + 4, "%s", _("(generate failed)"));
                y++;
            }
        }
        salt_row++;
    }

    if (have_vault) {
        vault_free(&v);
    }

    if (st->right_sel < st->right_top) {
        st->right_top = st->right_sel;
    }
    if (st->nsalts > 0 && st->right_sel >= st->right_top + list_h) {
        st->right_top = st->right_sel - list_h + 1;
        if (st->right_top < 0) {
            st->right_top = 0;
        }
    }

    move(h - 1, 0);
    clrtoeol();
    on_attr(st, CP_STATUS, 0);
    if (st->status[0]) {
        mvprintw(h - 1, 1, "%.*s", w - 2, st->status);
    } else if (st->focus == 0 && st->nrows > 0 && st->rows[st->left_sel].hint[0]) {
        char msg[VAULT_HINT_MAX + 64];
        snprintf(msg, sizeof msg, "%s: %s", _("hint"), st->rows[st->left_sel].hint);
        mvprintw(h - 1, 1, "%.*s", w - 2, msg);
    } else {
        mvprintw(h - 1, 1, "%s",
                 _("Tab: pane  Enter: activate/copy  a/Ins: add  d/Del: remove  e: edit  ?: help"));
    }
    off_attr(st, CP_STATUS, 0);
    refresh();
}


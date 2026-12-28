/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "tui_priv.h"

static void move_sel(tui_state *st, int delta) {
    if (st->focus == 0) {
        st->left_sel += delta;
        clamp_scroll(&st->left_sel, &st->left_top, st->nrows, LINES - 3);
    } else {
        st->right_sel += delta;
        clamp_scroll(&st->right_sel, &st->right_top, st->nsalts, LINES - 3);
    }
}

static void page_sel(tui_state *st, int dir) {
    int page = LINES - 3;
    if (page < 1) {
        page = 1;
    }
    move_sel(st, dir * page);
}

static int resolve_color(int color_mode) {
    if (color_mode == TUI_COLOR_NEVER) {
        return 0;
    }
    if (color_mode == TUI_COLOR_ALWAYS) {
        return has_colors() ? 1 : 0;
    }
    /* auto */
    return (isatty(STDOUT_FILENO) && has_colors()) ? 1 : 0;
}

int run_tui(int color_mode) {
    tui_state st;
    memset(&st, 0, sizeof st);
    st.lookback = 1;
    tui_reload_rows(&st);

    kdp_session sess;
    if (session_load(&sess) == 0) {
        snprintf(st.active_user, sizeof st.active_user, "%s", sess.user);
        vault v;
        if (vault_load(sess.user, &v) == 0) {
            if (v.active_profile[0]) {
                snprintf(st.active_profile, sizeof st.active_profile, "%s", v.active_profile);
            }
            for (int i = 0; i < st.nrows; i++) {
                if (st.rows[i].kind == TUI_ROW_PROFILE && strcmp(st.rows[i].user, sess.user) == 0 &&
                    strcmp(st.rows[i].profile, v.active_profile) == 0) {
                    st.left_sel = i;
                    break;
                }
            }
            vault_free(&v);
        }
        load_salts_for_active_user(&st);
    }

    initscr();
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    curs_set(0);
    st.color = resolve_color(color_mode);
    if (st.color) {
        start_color();
        use_default_colors();
        init_pair(CP_HEADER, COLOR_CYAN, -1);
        init_pair(CP_SELECT, COLOR_BLACK, COLOR_CYAN);
        init_pair(CP_USER, COLOR_YELLOW, -1);
        init_pair(CP_PROFILE, COLOR_WHITE, -1);
        init_pair(CP_NEW, COLOR_GREEN, -1);
        init_pair(CP_SALT, COLOR_CYAN, -1);
        init_pair(CP_PASS, COLOR_GREEN, -1);
        init_pair(CP_STATUS, COLOR_MAGENTA, -1);
    }

    set_status(&st, NULL);

    for (;;) {
        draw(&st);
        int ch = getch();
        st.status[0] = '\0';

        if (ch == 'q' || ch == 27) {
            break;
        }
        if (ch == '?' || ch == 'H') {
            draw_help(&st);
            continue;
        }
        if (ch == '\t') {
            st.focus = 1 - st.focus;
            st.pending_g = 0;
            continue;
        }
        if (ch == 'h' && st.focus == 1) {
            st.focus = 0;
            st.pending_g = 0;
            continue;
        }
        if (ch == 'l' && st.focus == 0) {
            st.focus = 1;
            st.pending_g = 0;
            continue;
        }
        if (ch == 'r') {
            tui_reload_rows(&st);
            set_status(&st, _("reloaded"));
            st.pending_g = 0;
            continue;
        }

        if (ch == 'g') {
            if (st.pending_g) {
                if (st.focus == 0) {
                    st.left_sel = 0;
                } else {
                    st.right_sel = 0;
                }
                st.pending_g = 0;
            } else {
                st.pending_g = 1;
            }
            continue;
        }
        if (ch == 'G') {
            if (st.focus == 0) {
                st.left_sel = st.nrows > 0 ? st.nrows - 1 : 0;
            } else {
                st.right_sel = st.nsalts > 0 ? st.nsalts - 1 : 0;
            }
            st.pending_g = 0;
            continue;
        }
        st.pending_g = 0;

        if (ch == 'j' || ch == KEY_DOWN) {
            move_sel(&st, 1);
            continue;
        }
        if (ch == 'k' || ch == KEY_UP) {
            move_sel(&st, -1);
            continue;
        }
        if (ch == 4 /* Ctrl-D */) {
            page_sel(&st, 1);
            continue;
        }
        if (ch == 21 /* Ctrl-U */) {
            page_sel(&st, -1);
            continue;
        }

        if (ch == '\n' || ch == KEY_ENTER) {
            if (st.focus == 0) {
                select_left_row(&st);
            } else {
                copy_selected_salt(&st);
            }
            continue;
        }

        if (st.focus == 0 && ch == 'e') {
            edit_profile_screen(&st);
            continue;
        }

        if (ch == 'L') {
            session_clear();
            cache_clear(&st);
            load_salts_for_active_user(&st);
            st.show_passwords = 0;
            set_status(&st, _("logged out"));
            continue;
        }

        if (st.focus == 1 && ch >= '0' && ch <= '9' && st.active_user[0] &&
            !(ch == '1' && st.show_passwords)) {
            kdp_session s2;
            if (ensure_session_for_user(&st, st.active_user, &s2) != 0) {
                continue;
            }
            OPENSSL_cleanse(&s2, sizeof s2);
        }
        if (st.focus == 1 && ch == '1') {
            st.show_passwords = !st.show_passwords;
            set_status(&st, st.show_passwords ? _("password display on") : _("password display off"));
            continue;
        }
        if (st.focus == 1 && ch >= '0' && ch <= '9' && ch != '1') {
            int n = ch - '0';
            if (n == 0) {
                n = 10;
            }
            st.lookback = n;
            st.show_passwords = 1;
            char msg[64];
            snprintf(msg, sizeof msg, _("lookback N=%d"), n);
            set_status(&st, msg);
            continue;
        }

        if (ch == 'a' || ch == 'i' || ch == KEY_IC) {
            if (st.focus == 0) {
                add_profile_row(&st);
            } else {
                add_salt(&st);
            }
            continue;
        }
        if (ch == 'd' || ch == KEY_DC) {
            if (st.focus == 0) {
                remove_left_row(&st);
            } else {
                remove_salt(&st);
            }
            continue;
        }
    }

    cache_clear(&st);
    endwin();
    return 0;
}

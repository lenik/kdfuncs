/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "tui.h"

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
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_ROWS 256
#define MAX_SALTS 256
#define SALT_MAX 256

typedef struct {
    char user[128];
    char profile[VAULT_PROFILE_NAME_MAX];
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
} tui_state;

typedef struct {
    tui_state *st;
} scan_arg;

static int add_user_profiles(const char *user, void *arg) {
    scan_arg *sa = arg;
    tui_state *st = sa->st;
    vault v;
    if (vault_load(user, &v) != 0) {
        return 0;
    }
    if (v.nprofiles == 0) {
        if (st->nrows < MAX_ROWS) {
            tui_row *r = &st->rows[st->nrows++];
            snprintf(r->user, sizeof r->user, "%s", user);
            r->profile[0] = '\0';
        }
    } else {
        for (size_t i = 0; i < v.nprofiles && st->nrows < MAX_ROWS; i++) {
            tui_row *r = &st->rows[st->nrows++];
            snprintf(r->user, sizeof r->user, "%s", user);
            snprintf(r->profile, sizeof r->profile, "%s", v.profiles[i].name);
        }
    }
    vault_free(&v);
    return 0;
}

static void tui_reload_rows(tui_state *st) {
    st->nrows = 0;
    scan_arg sa = {.st = st};
    vault_foreach_user(add_user_profiles, &sa);
    if (st->left_sel >= st->nrows) {
        st->left_sel = st->nrows > 0 ? st->nrows - 1 : 0;
    }
}

static void set_status(tui_state *st, const char *msg) {
    snprintf(st->status, sizeof st->status, "%s", msg ? msg : "");
}

static int ensure_session_for_user(tui_state *st, const char *user, kdp_session *sess) {
    if (session_load(sess) == 0 && strcmp(sess->user, user) == 0) {
        return 0;
    }

    def_prog_mode();
    endwin();

    char ppbuf[512];
    char prompt[160];
    snprintf(prompt, sizeof prompt, _("Passphrase for %s:"), user);
    int rc = read_secret(prompt, ppbuf, sizeof ppbuf);
    reset_prog_mode();
    refresh();

    if (rc != 0) {
        set_status(st, _("passphrase required"));
        return -1;
    }

    vault v;
    if (vault_load(user, &v) != 0) {
        OPENSSL_cleanse(ppbuf, sizeof ppbuf);
        set_status(st, _("failed to load vault"));
        return -1;
    }

    if (v.has_passphrase) {
        if (vault_check_passphrase(&v, ppbuf) != 0) {
            vault_free(&v);
            OPENSSL_cleanse(ppbuf, sizeof ppbuf);
            set_status(st, _("invalid passphrase"));
            return -1;
        }
    } else {
        if (vault_set_passphrase(&v, NULL, ppbuf) != 0 || vault_save(&v) != 0) {
            vault_free(&v);
            OPENSSL_cleanse(ppbuf, sizeof ppbuf);
            set_status(st, _("failed to create vault passphrase"));
            return -1;
        }
    }
    vault_free(&v);

    memset(sess, 0, sizeof *sess);
    snprintf(sess->user, sizeof sess->user, "%s", user);
    snprintf(sess->passphrase, sizeof sess->passphrase, "%s", ppbuf);
    sess->expire = 0;
    OPENSSL_cleanse(ppbuf, sizeof ppbuf);

    if (session_save(sess) != 0) {
        set_status(st, _("failed to save session"));
        return -1;
    }
    set_status(st, _("logged in"));
    return 0;
}

static int select_left_row(tui_state *st) {
    if (st->nrows == 0) {
        set_status(st, _("no profiles; use shell: kdp -i"));
        return -1;
    }
    tui_row *r = &st->rows[st->left_sel];
    kdp_session sess;
    if (ensure_session_for_user(st, r->user, &sess) != 0) {
        return -1;
    }
    if (!r->profile[0]) {
        set_status(st, _("user has no profiles"));
        return -1;
    }

    vault v;
    if (vault_load(r->user, &v) != 0) {
        set_status(st, _("failed to load vault"));
        return -1;
    }
    if (vault_find_profile(&v, r->profile) < 0) {
        vault_free(&v);
        set_status(st, _("profile not found"));
        return -1;
    }
    snprintf(v.active_profile, sizeof v.active_profile, "%s", r->profile);
    if (vault_save(&v) != 0) {
        vault_free(&v);
        set_status(st, _("failed to save vault"));
        return -1;
    }
    vault_free(&v);

    char msg[200];
    snprintf(msg, sizeof msg, _("active: %s - %s"), r->user, r->profile);
    set_status(st, msg);
    return 0;
}

static int prompt_line(tui_state *st, const char *title, char *buf, size_t buflen) {
    int h, w;
    getmaxyx(stdscr, h, w);
    (void)h;
    echo();
    curs_set(1);
    move(LINES - 2, 0);
    clrtoeol();
    mvprintw(LINES - 2, 0, "%s ", title);
    buf[0] = '\0';
    int rc = getnstr(buf, (int)buflen - 1);
    noecho();
    curs_set(0);
    if (rc == ERR || buf[0] == '\0') {
        set_status(st, _("cancelled"));
        return -1;
    }
    return 0;
}

static int copy_selected_salt(tui_state *st) {
    if (st->nsalts == 0 || st->right_sel < 0 || st->right_sel >= st->nsalts) {
        set_status(st, _("no salt selected"));
        return -1;
    }
    if (st->nrows == 0) {
        set_status(st, _("select a profile first"));
        return -1;
    }

    tui_row *r = &st->rows[st->left_sel];
    kdp_session sess;
    if (ensure_session_for_user(st, r->user, &sess) != 0) {
        return -1;
    }
    if (r->profile[0]) {
        vault vtmp;
        if (vault_load(r->user, &vtmp) == 0) {
            snprintf(vtmp.active_profile, sizeof vtmp.active_profile, "%s", r->profile);
            vault_save(&vtmp);
            vault_free(&vtmp);
        }
    }

    vault v;
    if (vault_load(sess.user, &v) != 0) {
        set_status(st, _("failed to load vault"));
        return -1;
    }
    if (!v.active_profile[0] && r->profile[0]) {
        snprintf(v.active_profile, sizeof v.active_profile, "%s", r->profile);
    }

    char blob[8192];
    int lb = st->lookback > 0 ? st->lookback : 1;
    if (generate_lookback_text(&sess, &v, st->salts[st->right_sel], lb, blob, sizeof blob) != 0) {
        vault_free(&v);
        set_status(st, _("generate failed"));
        return -1;
    }
    vault_free(&v);

    /* Strip final newline for single-line clipboard convenience. */
    size_t blen = strlen(blob);
    char *copy_text = blob;
    if (blen > 0 && blob[blen - 1] == '\n' && lb == 1) {
        blob[blen - 1] = '\0';
    }
    if (copy_to_clipboard(copy_text, 0) != 0) {
        OPENSSL_cleanse(blob, sizeof blob);
        set_status(st, _("clipboard copy failed"));
        return -1;
    }
    OPENSSL_cleanse(blob, sizeof blob);
    set_status(st, _("copied to clipboard"));
    return 0;
}

static void draw_help(void) {
    erase();
    int y = 1;
    mvprintw(y++, 2, "%s", _("kdp TUI help"));
    y++;
    mvprintw(y++, 2, "%s", _("Tab / h / l     switch left/right pane"));
    mvprintw(y++, 2, "%s", _("j/k / arrows    move selection"));
    mvprintw(y++, 2, "%s", _("gg / G          top / bottom"));
    mvprintw(y++, 2, "%s", _("Ctrl-d / Ctrl-u page down / up"));
    mvprintw(y++, 2, "%s", _("Enter (left)    select user/profile (login if needed)"));
    mvprintw(y++, 2, "%s", _("e (left)        edit profile parameters"));
    mvprintw(y++, 2, "%s", _("Enter (right)   generate password and copy"));
    mvprintw(y++, 2, "%s", _("a / i (right)   add salt"));
    mvprintw(y++, 2, "%s", _("d (right)       delete salt"));
    mvprintw(y++, 2, "%s", _("1 (right)       toggle password display"));
    mvprintw(y++, 2, "%s", _("0,2-9 (right)   lookback N history (0=10; year/month)"));
    mvprintw(y++, 2, "%s", _("r               reload profile list"));
    mvprintw(y++, 2, "%s", _("? / H           this help (q to close)"));
    mvprintw(y++, 2, "%s", _("q / Esc         quit"));
    mvprintw(LINES - 1, 2, "%s", _("Press any key..."));
    refresh();
    getch();
}

static const charset_id CHARSET_CYCLE[] = {
    CHARSET_BASE32, CHARSET_BIP39, CHARSET_BASE58, CHARSET_BASE62, CHARSET_BASE85, CHARSET_OWASP95,
};
#define N_CHARSETS ((int)(sizeof CHARSET_CYCLE / sizeof CHARSET_CYCLE[0]))

enum {
    EF_CHARSET = 0,
    EF_TYPE,
    EF_LENGTH,
    EF_YEAR,
    EF_MONTH,
    EF_STRAT_ALNUM,
    EF_STRAT_ALPHA,
    EF_STRAT_UPPER,
    EF_STRAT_NUMBER,
    EF_STRAT_PUNCT,
    EF_COUNT
};

static int charset_index(charset_id id) {
    for (int i = 0; i < N_CHARSETS; i++) {
        if (CHARSET_CYCLE[i] == id) {
            return i;
        }
    }
    return 4; /* base85 */
}

static void cycle_charset(profile_settings *s, int dir) {
    int i = charset_index(s->charset);
    i = (i + dir + N_CHARSETS) % N_CHARSETS;
    s->charset = CHARSET_CYCLE[i];
}

static void toggle_strat(profile_settings *s, int flag) {
    if (s->strategy & flag) {
        s->strategy &= ~flag;
    } else {
        s->strategy |= flag;
        /* Clearing NONE is implicit once any flag is set */
    }
}

static int edit_profile_screen(tui_state *st) {
    if (st->nrows == 0 || st->left_sel < 0 || st->left_sel >= st->nrows) {
        set_status(st, _("no profile selected"));
        return -1;
    }
    tui_row *r = &st->rows[st->left_sel];
    if (!r->profile[0]) {
        set_status(st, _("user has no profiles"));
        return -1;
    }

    kdp_session sess;
    if (ensure_session_for_user(st, r->user, &sess) != 0) {
        return -1;
    }

    vault v;
    if (vault_load(r->user, &v) != 0) {
        set_status(st, _("failed to load vault"));
        return -1;
    }
    const vault_profile *cur = vault_get_profile_const(&v, r->profile);
    if (!cur) {
        vault_free(&v);
        set_status(st, _("profile not found"));
        return -1;
    }

    profile_settings settings;
    settings.charset = cur->charset;
    settings.strategy = cur->strategy;
    settings.type = cur->type;
    settings.length = cur->length;
    settings.include_year = cur->include_year;
    settings.include_month = cur->include_month;
    vault_free(&v);

    int field = 0;
    char edit_status[256];
    edit_status[0] = '\0';

    for (;;) {
        erase();
        mvprintw(0, 2, "%s: %s - %s", _("Edit profile"), r->user, r->profile);

        char strat[16];
        strategy_format(settings.strategy, strat, sizeof strat);

        const char *labels[EF_COUNT] = {
            _("charset"),
            _("type"),
            _("length"),
            _("year (@YYYY)"),
            _("month (@MM)"),
            _("strategy -A/--alnum"),
            _("strategy -a/--alpha"),
            _("strategy -u/--uppercase"),
            _("strategy -n/--number"),
            _("strategy -p/--punct"),
        };
        char values[EF_COUNT][64];
        snprintf(values[EF_CHARSET], sizeof values[0], "%s", charset_name(settings.charset));
        snprintf(values[EF_TYPE], sizeof values[0], "%s", kdf_type_name(settings.type));
        snprintf(values[EF_LENGTH], sizeof values[0], "%u", settings.length);
        snprintf(values[EF_YEAR], sizeof values[0], "%s", settings.include_year ? _("yes") : _("no"));
        snprintf(values[EF_MONTH], sizeof values[0], "%s",
                 settings.include_month ? _("yes") : _("no"));
        snprintf(values[EF_STRAT_ALNUM], sizeof values[0], "%s",
                 (settings.strategy & STRAT_ALNUM) ? _("on") : _("off"));
        snprintf(values[EF_STRAT_ALPHA], sizeof values[0], "%s",
                 (settings.strategy & STRAT_ALPHA) ? _("on") : _("off"));
        snprintf(values[EF_STRAT_UPPER], sizeof values[0], "%s",
                 (settings.strategy & STRAT_UPPER) ? _("on") : _("off"));
        snprintf(values[EF_STRAT_NUMBER], sizeof values[0], "%s",
                 (settings.strategy & STRAT_NUMBER) ? _("on") : _("off"));
        snprintf(values[EF_STRAT_PUNCT], sizeof values[0], "%s",
                 (settings.strategy & STRAT_PUNCT) ? _("on") : _("off"));

        for (int i = 0; i < EF_COUNT; i++) {
            int y = 2 + i;
            if (i == field) {
                attron(A_REVERSE);
            }
            mvprintw(y, 2, "%-24s  %-16s", labels[i], values[i]);
            if (i == field) {
                attroff(A_REVERSE);
            }
        }

        mvprintw(2 + EF_COUNT + 1, 2, "%s: %s", _("strategy"), strat[0] ? strat : "0");
        mvprintw(LINES - 2, 2, "%s",
                 _("j/k: field  Enter/Space/h/l: change  +/-: length  s: save  Esc: cancel"));
        if (edit_status[0]) {
            mvprintw(LINES - 1, 2, "%s", edit_status);
        }
        refresh();

        int ch = getch();
        edit_status[0] = '\0';

        if (ch == 27 || ch == 'q') {
            set_status(st, _("edit cancelled"));
            return 0;
        }
        if (ch == 's' || ch == 'S') {
            char err[256];
            if (charset_strategy_compatible(settings.charset, settings.strategy, err, sizeof err) !=
                0) {
                snprintf(edit_status, sizeof edit_status, "%s", err);
                continue;
            }
            vault vv;
            if (vault_load(r->user, &vv) != 0) {
                snprintf(edit_status, sizeof edit_status, "%s", _("failed to load vault"));
                continue;
            }
            if (vault_update_profile(&vv, sess.passphrase, r->profile, &settings, NULL) != 0) {
                vault_free(&vv);
                snprintf(edit_status, sizeof edit_status, "%s", _("failed to update profile"));
                continue;
            }
            if (vault_save(&vv) != 0) {
                vault_free(&vv);
                snprintf(edit_status, sizeof edit_status, "%s", _("failed to save vault"));
                continue;
            }
            vault_free(&vv);
            set_status(st, _("profile saved"));
            return 0;
        }
        if (ch == 'j' || ch == KEY_DOWN) {
            field = (field + 1) % EF_COUNT;
            continue;
        }
        if (ch == 'k' || ch == KEY_UP) {
            field = (field + EF_COUNT - 1) % EF_COUNT;
            continue;
        }
        if (ch == '+' || ch == '=') {
            if (settings.length < 256) {
                settings.length++;
            }
            field = EF_LENGTH;
            continue;
        }
        if (ch == '-' || ch == '_') {
            if (settings.length > 1) {
                settings.length--;
            }
            field = EF_LENGTH;
            continue;
        }

        int change = (ch == '\n' || ch == KEY_ENTER || ch == ' ' || ch == 'l' || ch == KEY_RIGHT);
        int change_back = (ch == 'h' || ch == KEY_LEFT);
        if (!change && !change_back) {
            continue;
        }
        int dir = change_back ? -1 : 1;

        switch (field) {
        case EF_CHARSET:
            cycle_charset(&settings, dir);
            break;
        case EF_TYPE:
            settings.type = (settings.type == KDF_PBKDF2) ? KDF_ARGON2 : KDF_PBKDF2;
            break;
        case EF_LENGTH: {
            char buf[32];
            snprintf(buf, sizeof buf, "%u", settings.length);
            if (prompt_line(st, _("Length:"), buf, sizeof buf) == 0) {
                int n = atoi(buf);
                if (n >= 1 && n <= 256) {
                    settings.length = (unsigned)n;
                } else {
                    snprintf(edit_status, sizeof edit_status, "%s", _("invalid length"));
                }
            }
            break;
        }
        case EF_YEAR:
            settings.include_year = !settings.include_year;
            break;
        case EF_MONTH:
            settings.include_month = !settings.include_month;
            break;
        case EF_STRAT_ALNUM:
            toggle_strat(&settings, STRAT_ALNUM);
            break;
        case EF_STRAT_ALPHA:
            toggle_strat(&settings, STRAT_ALPHA);
            break;
        case EF_STRAT_UPPER:
            toggle_strat(&settings, STRAT_UPPER);
            break;
        case EF_STRAT_NUMBER:
            toggle_strat(&settings, STRAT_NUMBER);
            break;
        case EF_STRAT_PUNCT:
            toggle_strat(&settings, STRAT_PUNCT);
            break;
        default:
            break;
        }
    }
}

static void clamp_scroll(int *sel, int *top, int n, int view_h) {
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

static void draw(tui_state *st) {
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

    mvprintw(0, 1, "kdp %s", _("TUI"));
    {
        char title[80];
        if (st->show_passwords) {
            snprintf(title, sizeof title, "%s [%s N=%d]", _("Salts (in-memory)"), _("show"),
                     st->lookback);
        } else {
            snprintf(title, sizeof title, "%s [N=%d]", _("Salts (in-memory)"), st->lookback);
        }
        mvprintw(0, mid + 1, "%s", title);
    }

    /* divider */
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
        if (r->profile[0]) {
            snprintf(line, sizeof line, "%s - %s", r->user, r->profile);
        } else {
            snprintf(line, sizeof line, "%s - (%s)", r->user, _("no profile"));
        }
        int attr = 0;
        if (idx == st->left_sel) {
            attr = (st->focus == 0) ? A_REVERSE : A_BOLD;
        }
        if (attr) {
            attron(attr);
        }
        mvprintw(1 + i, 1, "%-*.*s", mid - 2, mid - 2, line);
        if (attr) {
            attroff(attr);
        }
    }

    /* Right pane: salt rows; with show_passwords, expand lookback under each salt. */
    kdp_session sess;
    vault v;
    int have_vault = 0;
    if (st->show_passwords && st->nrows > 0 && st->left_sel < st->nrows) {
        tui_row *r = &st->rows[st->left_sel];
        if (r->profile[0] && session_load(&sess) == 0 && strcmp(sess.user, r->user) == 0 &&
            vault_load(r->user, &v) == 0) {
            if (!v.active_profile[0] || strcmp(v.active_profile, r->profile) != 0) {
                snprintf(v.active_profile, sizeof v.active_profile, "%s", r->profile);
            }
            have_vault = 1;
        }
    }

    int y = 1;
    int salt_row = 0;
    while (y < h - 1 && salt_row < st->nsalts) {
        int idx = st->right_top + salt_row;
        if (idx >= st->nsalts) {
            break;
        }
        int attr = 0;
        if (idx == st->right_sel) {
            attr = (st->focus == 1) ? A_REVERSE : A_BOLD;
        }
        char line[512];
        snprintf(line, sizeof line, "* %s", st->salts[idx]);
        if (attr) {
            attron(attr);
        }
        mvprintw(y, mid + 2, "%-*.*s", w - mid - 4, w - mid - 4, line);
        if (attr) {
            attroff(attr);
        }
        y++;

        if (st->show_passwords && have_vault && y < h - 1) {
            char blob[8192];
            if (generate_lookback_text(&sess, &v, st->salts[idx], st->lookback, blob,
                                      sizeof blob) == 0) {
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
                        snprintf(one, sizeof one, "%s", p);
                        p += strlen(p);
                    }
                    mvprintw(y, mid + 4, "%-*.*s", w - mid - 6, w - mid - 6, one);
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

    /* Keep right_sel in view among salt indices (not expanded lines). */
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
    if (st->status[0]) {
        mvprintw(h - 1, 1, "%.*s", w - 2, st->status);
    } else {
        mvprintw(h - 1, 1, "%s",
                 _("Tab: pane  Enter: copy  e: edit  1: show  0/2-9: N  a: add  ?: help  q: quit"));
    }
    refresh();
}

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

int run_tui(void) {
    tui_state st;
    memset(&st, 0, sizeof st);
    st.lookback = 1;
    tui_reload_rows(&st);

    /* Prefer session's active profile as initial selection */
    kdp_session sess;
    if (session_load(&sess) == 0) {
        vault v;
        if (vault_load(sess.user, &v) == 0) {
            for (int i = 0; i < st.nrows; i++) {
                if (strcmp(st.rows[i].user, sess.user) == 0 &&
                    strcmp(st.rows[i].profile, v.active_profile) == 0) {
                    st.left_sel = i;
                    break;
                }
            }
            vault_free(&v);
        }
    }

    initscr();
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    curs_set(0);
    if (has_colors()) {
        start_color();
        use_default_colors();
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
            draw_help();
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

        if (st.focus == 1 && (ch == 'a' || ch == 'i')) {
            char buf[SALT_MAX];
            if (prompt_line(&st, _("Salt:"), buf, sizeof buf) == 0) {
                if (st.nsalts < MAX_SALTS) {
                    snprintf(st.salts[st.nsalts], SALT_MAX, "%s", buf);
                    st.right_sel = st.nsalts;
                    st.nsalts++;
                    set_status(&st, _("salt added"));
                } else {
                    set_status(&st, _("salt list full"));
                }
            }
            continue;
        }
        if (st.focus == 1 && ch == 'd') {
            if (st.nsalts > 0 && st.right_sel < st.nsalts) {
                for (int i = st.right_sel; i < st.nsalts - 1; i++) {
                    memcpy(st.salts[i], st.salts[i + 1], SALT_MAX);
                }
                st.nsalts--;
                if (st.right_sel >= st.nsalts && st.nsalts > 0) {
                    st.right_sel = st.nsalts - 1;
                }
                set_status(&st, _("salt removed"));
            }
            continue;
        }
    }

    endwin();
    return 0;
}

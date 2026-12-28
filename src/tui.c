/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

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

typedef struct {
    tui_state *st;
} scan_arg;

static int add_new_user(tui_state *st);

static void on_attr(tui_state *st, int pair, int extra) {
    int a = extra;
    if (st->color && pair > 0) {
        a |= COLOR_PAIR(pair);
    }
    if (a) {
        attron(a);
    }
}

static void off_attr(tui_state *st, int pair, int extra) {
    int a = extra;
    if (st->color && pair > 0) {
        a |= COLOR_PAIR(pair);
    }
    if (a) {
        attroff(a);
    }
}

static int add_user_profiles(const char *user, void *arg) {
    scan_arg *sa = arg;
    tui_state *st = sa->st;
    vault v;
    if (vault_load(user, &v) != 0) {
        return 0;
    }
    if (st->nrows < MAX_ROWS) {
        tui_row *r = &st->rows[st->nrows++];
        r->kind = TUI_ROW_USER;
        snprintf(r->user, sizeof r->user, "%s", user);
        r->profile[0] = '\0';
        snprintf(r->hint, sizeof r->hint, "%s", v.hint);
    }
    for (size_t i = 0; i < v.nprofiles && st->nrows < MAX_ROWS; i++) {
        tui_row *r = &st->rows[st->nrows++];
        r->kind = TUI_ROW_PROFILE;
        snprintf(r->user, sizeof r->user, "%s", user);
        snprintf(r->profile, sizeof r->profile, "%s", v.profiles[i].name);
        snprintf(r->hint, sizeof r->hint, "%s", v.profiles[i].hint);
    }
    vault_free(&v);
    return 0;
}

static void cache_clear(tui_state *st) {
    for (int i = 0; i < MAX_SALTS; i++) {
        if (st->cache[i]) {
            OPENSSL_cleanse(st->cache[i], strlen(st->cache[i]));
            free(st->cache[i]);
            st->cache[i] = NULL;
        }
    }
    st->cache_key[0] = '\0';
}

static void tui_reload_rows(tui_state *st) {
    cache_clear(st);
    st->nrows = 0;
    scan_arg sa = {.st = st};
    vault_foreach_user(add_user_profiles, &sa);
    if (st->nrows < MAX_ROWS) {
        tui_row *r = &st->rows[st->nrows++];
        r->kind = TUI_ROW_NEW_USER;
        r->user[0] = '\0';
        r->profile[0] = '\0';
        r->hint[0] = '\0';
    }
    if (st->left_sel >= st->nrows) {
        st->left_sel = st->nrows > 0 ? st->nrows - 1 : 0;
    }
}

static void set_status(tui_state *st, const char *msg) {
    snprintf(st->status, sizeof st->status, "%s", msg ? msg : "");
}

static void load_salts_for_active_user(tui_state *st) {
    cache_clear(st);
    st->nsalts = 0;
    st->right_sel = 0;
    st->right_top = 0;
    if (!st->active_user[0]) {
        return;
    }
    int n = 0;
    if (session_load_salts(st->active_user, st->salts, MAX_SALTS, &n) == 0) {
        st->nsalts = n;
    }
}

static void persist_salts(tui_state *st) {
    if (!st->active_user[0]) {
        return;
    }
    (void)session_save_salts(st->active_user, st->salts, st->nsalts);
}

static int ensure_session_for_user(tui_state *st, const char *user, kdp_session *sess) {
    if (session_load(sess) == 0 && strcmp(sess->user, user) == 0) {
        return 0;
    }
    if (auth_try_unlock(user, sess) == 0) {
        return 0;
    }

    def_prog_mode();
    endwin();
    int rc = auth_unlock(user, sess, 1);
    reset_prog_mode();
    refresh();

    if (rc != 0) {
        set_status(st, _("invalid passphrase"));
        return -1;
    }
    set_status(st, _("logged in"));
    return 0;
}

static int select_left_row(tui_state *st) {
    if (st->nrows == 0 || st->left_sel < 0 || st->left_sel >= st->nrows) {
        set_status(st, _("no selection"));
        return -1;
    }
    tui_row *r = &st->rows[st->left_sel];

    if (r->kind == TUI_ROW_NEW_USER) {
        return add_new_user(st);
    }

    /* Reuse a remembered passphrase without prompting. */
    kdp_session sess;
    (void)auth_try_unlock(r->user, &sess);
    OPENSSL_cleanse(&sess, sizeof sess);

    if (r->kind == TUI_ROW_USER) {
        snprintf(st->active_user, sizeof st->active_user, "%s", r->user);
        st->active_profile[0] = '\0';
        vault v;
        if (vault_load(r->user, &v) == 0) {
            if (v.active_profile[0]) {
                snprintf(st->active_profile, sizeof st->active_profile, "%s", v.active_profile);
            }
            vault_free(&v);
        }
        load_salts_for_active_user(st);
        char msg[200];
        if (st->active_profile[0]) {
            snprintf(msg, sizeof msg, _("active: %s - %s"), st->active_user, st->active_profile);
        } else {
            snprintf(msg, sizeof msg, _("active: %s"), st->active_user);
        }
        set_status(st, msg);
        return 0;
    }

    /* profile: mark active only — do not prompt for passphrase/master password */
    snprintf(st->active_user, sizeof st->active_user, "%s", r->user);
    snprintf(st->active_profile, sizeof st->active_profile, "%s", r->profile);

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

    load_salts_for_active_user(st);

    char msg[200];
    snprintf(msg, sizeof msg, _("active: %s - %s"), r->user, r->profile);
    set_status(st, msg);
    return 0;
}

static int prompt_text(const char *title, char *buf, size_t buflen) {
    echo();
    curs_set(1);
    move(LINES - 2, 0);
    clrtoeol();
    mvprintw(LINES - 2, 0, "%s ", title);
    buf[0] = '\0';
    int rc = getnstr(buf, (int)buflen - 1);
    noecho();
    curs_set(0);
    return rc == ERR ? -1 : 0;
}

static int prompt_line(tui_state *st, const char *title, char *buf, size_t buflen) {
    int rc = prompt_text(title, buf, buflen);
    if (rc != 0 || buf[0] == '\0') {
        set_status(st, _("cancelled"));
        return -1;
    }
    return 0;
}

static int prompt_secret(tui_state *st, const char *title, char *buf, size_t buflen) {
    def_prog_mode();
    endwin();
    int rc = read_secret(title, buf, buflen);
    reset_prog_mode();
    refresh();
    if (rc != 0) {
        set_status(st, _("cancelled"));
        return -1;
    }
    return 0;
}

static int add_new_user(tui_state *st) {
    char user[128];
    if (prompt_line(st, _("New user:"), user, sizeof user) != 0) {
        return -1;
    }
    for (const char *p = user; *p; p++) {
        if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-' && *p != '.') {
            set_status(st, _("invalid user name"));
            return -1;
        }
    }

    vault v;
    if (vault_load(user, &v) != 0) {
        set_status(st, _("failed to load vault"));
        return -1;
    }
    if (v.has_passphrase) {
        vault_free(&v);
        set_status(st, _("user already exists"));
        return -1;
    }

    char ppbuf[512];
    if (prompt_secret(st, _("Passphrase:"), ppbuf, sizeof ppbuf) != 0) {
        vault_free(&v);
        return -1;
    }
    char hint[VAULT_HINT_MAX];
    (void)prompt_text(_("Hint (optional):"), hint, sizeof hint);
    if (vault_create_user(&v, ppbuf, hint) != 0 || vault_save(&v) != 0) {
        vault_free(&v);
        OPENSSL_cleanse(ppbuf, sizeof ppbuf);
        set_status(st, _("failed to create user"));
        return -1;
    }
    vault_free(&v);

    kdp_session sess;
    memset(&sess, 0, sizeof sess);
    snprintf(sess.user, sizeof sess.user, "%s", user);
    snprintf(sess.passphrase, sizeof sess.passphrase, "%s", ppbuf);
    OPENSSL_cleanse(ppbuf, sizeof ppbuf);
    if (session_save(&sess) != 0) {
        set_status(st, _("failed to save session"));
        return -1;
    }

    tui_reload_rows(st);
    snprintf(st->active_user, sizeof st->active_user, "%s", user);
    snprintf(st->active_profile, sizeof st->active_profile, "%s", VAULT_DEFAULT_PROFILE);
    load_salts_for_active_user(st);
    for (int i = 0; i < st->nrows; i++) {
        if (st->rows[i].kind == TUI_ROW_USER && strcmp(st->rows[i].user, user) == 0) {
            st->left_sel = i;
            break;
        }
    }
    set_status(st, _("user created"));
    return 0;
}

static int add_profile_row(tui_state *st) {
    if (st->nrows == 0 || st->left_sel < 0 || st->left_sel >= st->nrows) {
        set_status(st, _("select a user first"));
        return -1;
    }
    tui_row *r = &st->rows[st->left_sel];
    if (r->kind == TUI_ROW_NEW_USER) {
        return add_new_user(st);
    }

    char user[128];
    snprintf(user, sizeof user, "%s", r->user);
    kdp_session sess;
    if (ensure_session_for_user(st, user, &sess) != 0) {
        return -1;
    }

    char name[VAULT_PROFILE_NAME_MAX];
    if (prompt_line(st, _("Profile name:"), name, sizeof name) != 0) {
        return -1;
    }

    char pwbuf[512];
    if (prompt_secret(st, _("Master key password:"), pwbuf, sizeof pwbuf) != 0) {
        return -1;
    }

    vault v;
    if (vault_load(user, &v) != 0) {
        OPENSSL_cleanse(pwbuf, sizeof pwbuf);
        set_status(st, _("failed to load vault"));
        return -1;
    }
    if (vault_find_profile(&v, name) >= 0) {
        vault_free(&v);
        OPENSSL_cleanse(pwbuf, sizeof pwbuf);
        set_status(st, _("profile already exists"));
        return -1;
    }

    profile_settings settings;
    profile_settings_defaults(&settings);
    if (vault_add_profile(&v, sess.passphrase, name, &settings, pwbuf) != 0) {
        vault_free(&v);
        OPENSSL_cleanse(pwbuf, sizeof pwbuf);
        set_status(st, _("failed to add profile"));
        return -1;
    }
    OPENSSL_cleanse(pwbuf, sizeof pwbuf);
    char hint[VAULT_HINT_MAX];
    (void)prompt_text(_("Hint (optional):"), hint, sizeof hint);
    vault_set_hint(vault_get_profile(&v, name)->hint, hint);
    snprintf(v.active_profile, sizeof v.active_profile, "%s", name);
    if (vault_save(&v) != 0) {
        vault_free(&v);
        set_status(st, _("failed to save vault"));
        return -1;
    }
    vault_free(&v);

    tui_reload_rows(st);
    snprintf(st->active_user, sizeof st->active_user, "%s", user);
    snprintf(st->active_profile, sizeof st->active_profile, "%s", name);
    load_salts_for_active_user(st);
    for (int i = 0; i < st->nrows; i++) {
        if (st->rows[i].kind == TUI_ROW_PROFILE && strcmp(st->rows[i].user, user) == 0 &&
            strcmp(st->rows[i].profile, name) == 0) {
            st->left_sel = i;
            break;
        }
    }
    set_status(st, _("profile added"));
    return 0;
}

static int remove_left_row(tui_state *st) {
    if (st->nrows == 0 || st->left_sel < 0 || st->left_sel >= st->nrows) {
        set_status(st, _("nothing to remove"));
        return -1;
    }
    tui_row *r = &st->rows[st->left_sel];
    if (r->kind == TUI_ROW_NEW_USER) {
        set_status(st, _("cannot remove"));
        return -1;
    }

    if (r->kind == TUI_ROW_PROFILE) {
        kdp_session sess;
        if (ensure_session_for_user(st, r->user, &sess) != 0) {
            return -1;
        }
        vault v;
        if (vault_load(r->user, &v) != 0) {
            set_status(st, _("failed to load vault"));
            return -1;
        }
        if (vault_remove_profile(&v, r->profile) != 0) {
            vault_free(&v);
            set_status(st, _("profile not found"));
            return -1;
        }
        if (vault_save(&v) != 0) {
            vault_free(&v);
            set_status(st, _("failed to save vault"));
            return -1;
        }
        if (strcmp(st->active_user, r->user) == 0 && strcmp(st->active_profile, r->profile) == 0) {
            snprintf(st->active_profile, sizeof st->active_profile, "%s", v.active_profile);
        }
        vault_free(&v);
        tui_reload_rows(st);
        set_status(st, _("profile removed"));
        return 0;
    }

    /* user: only if no profiles remain */
    vault v;
    if (vault_load(r->user, &v) != 0) {
        set_status(st, _("failed to load vault"));
        return -1;
    }
    if (v.nprofiles > 0) {
        vault_free(&v);
        set_status(st, _("remove profiles first"));
        return -1;
    }
    vault_free(&v);

    kdp_session sess;
    if (v.has_passphrase && ensure_session_for_user(st, r->user, &sess) != 0) {
        return -1;
    }
    if (vault_delete_user(r->user) != 0) {
        set_status(st, _("failed to remove user"));
        return -1;
    }
    if (session_load(&sess) == 0 && strcmp(sess.user, r->user) == 0) {
        char path[512];
        if (session_path(path, sizeof path) == 0) {
            unlink(path);
        }
    }
    session_memory_forget(r->user);
    if (strcmp(st->active_user, r->user) == 0) {
        st->active_user[0] = '\0';
        st->active_profile[0] = '\0';
        load_salts_for_active_user(st);
    }
    tui_reload_rows(st);
    set_status(st, _("user removed"));
    return 0;
}

static int add_salt(tui_state *st) {
    if (!st->active_user[0]) {
        set_status(st, _("select a user first"));
        return -1;
    }
    char buf[SALT_MAX];
    if (prompt_line(st, _("Salt:"), buf, sizeof buf) != 0) {
        return -1;
    }
    if (st->nsalts >= MAX_SALTS) {
        set_status(st, _("salt list full"));
        return -1;
    }
    for (int i = 0; i < st->nsalts; i++) {
        if (strcmp(st->salts[i], buf) == 0) {
            st->right_sel = i;
            set_status(st, _("salt already listed"));
            return 0;
        }
    }
    snprintf(st->salts[st->nsalts], SALT_MAX, "%s", buf);
    st->right_sel = st->nsalts;
    st->nsalts++;
    persist_salts(st);
    set_status(st, _("salt added"));
    return 0;
}

static int remove_salt(tui_state *st) {
    if (st->nsalts <= 0 || st->right_sel < 0 || st->right_sel >= st->nsalts) {
        set_status(st, _("no salt selected"));
        return -1;
    }
    (void)session_remove_salt(st->active_user, st->salts[st->right_sel]);
    cache_clear(st);
    for (int i = st->right_sel; i < st->nsalts - 1; i++) {
        memcpy(st->salts[i], st->salts[i + 1], SALT_MAX);
    }
    st->nsalts--;
    if (st->right_sel >= st->nsalts && st->nsalts > 0) {
        st->right_sel = st->nsalts - 1;
    }
    persist_salts(st);
    set_status(st, _("salt removed"));
    return 0;
}

static int copy_selected_salt(tui_state *st) {
    if (st->nsalts == 0 || st->right_sel < 0 || st->right_sel >= st->nsalts) {
        set_status(st, _("no salt selected"));
        return -1;
    }
    if (!st->active_user[0] || !st->active_profile[0]) {
        set_status(st, _("select a profile first"));
        return -1;
    }

    kdp_session sess;
    if (ensure_session_for_user(st, st->active_user, &sess) != 0) {
        return -1;
    }

    vault v;
    if (vault_load(st->active_user, &v) != 0) {
        set_status(st, _("failed to load vault"));
        return -1;
    }
    snprintf(v.active_profile, sizeof v.active_profile, "%s", st->active_profile);
    vault_save(&v);

    char blob[8192];
    int lb = st->lookback > 0 ? st->lookback : 1;
    if (generate_lookback_text(&sess, &v, st->salts[st->right_sel], lb, blob, sizeof blob) != 0) {
        vault_free(&v);
        set_status(st, _("generate failed"));
        return -1;
    }

    (void)session_save_password(st->active_user, st->active_profile, st->salts[st->right_sel],
                                blob);
    persist_salts(st);

    /* Strip final newline for single-line clipboard convenience. */
    size_t blen = strlen(blob);
    char *copy_text = blob;
    if (blen > 0 && blob[blen - 1] == '\n' && lb == 1) {
        blob[blen - 1] = '\0';
    }
    if (copy_to_clipboard(copy_text, 0) != 0) {
        OPENSSL_cleanse(blob, sizeof blob);
        vault_free(&v);
        set_status(st, _("clipboard copy failed"));
        return -1;
    }
    OPENSSL_cleanse(blob, sizeof blob);
    vault_free(&v);
    set_status(st, _("copied to clipboard"));
    return 0;
}

static void draw_help(tui_state *st) {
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
    EF_MASTER,
    EF_HINT,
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
    }
}

static int edit_profile_screen(tui_state *st) {
    if (st->nrows == 0 || st->left_sel < 0 || st->left_sel >= st->nrows) {
        set_status(st, _("no profile selected"));
        return -1;
    }
    tui_row *r = &st->rows[st->left_sel];
    if (r->kind == TUI_ROW_USER) {
        kdp_session us;
        if (ensure_session_for_user(st, r->user, &us) != 0) {
            return -1;
        }
        char hint[VAULT_HINT_MAX];
        if (prompt_text(_("Hint (optional):"), hint, sizeof hint) != 0) {
            set_status(st, _("cancelled"));
            return -1;
        }
        vault uv;
        if (vault_load(r->user, &uv) != 0) {
            set_status(st, _("failed to load vault"));
            return -1;
        }
        vault_set_hint(uv.hint, hint);
        int rc = vault_save(&uv);
        vault_free(&uv);
        tui_reload_rows(st);
        set_status(st, rc == 0 ? _("user saved") : _("failed to save vault"));
        return rc;
    }
    if (r->kind != TUI_ROW_PROFILE) {
        set_status(st, _("select a profile to edit"));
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
    profile_settings_from(&settings, cur);
    char hint[VAULT_HINT_MAX];
    snprintf(hint, sizeof hint, "%s", cur->hint);
    char master[VAULT_PASSWORD_MAX] = "";
    int new_master = 0;
    vault_free(&v);

    int field = 0;
    char edit_status[256];
    edit_status[0] = '\0';

    for (;;) {
        erase();
        on_attr(st, CP_HEADER, A_BOLD);
        mvprintw(0, 2, "%s: %s - %s", _("Edit profile"), r->user, r->profile);
        off_attr(st, CP_HEADER, A_BOLD);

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
            _("master password"),
            _("hint"),
        };
        char values[EF_COUNT][VAULT_HINT_MAX];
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

        snprintf(values[EF_MASTER], sizeof values[0], "%s",
                 new_master ? _("(changed)") : _("(unchanged)"));
        snprintf(values[EF_HINT], sizeof values[0], "%s", hint[0] ? hint : "-");

        for (int i = 0; i < EF_COUNT; i++) {
            int y = 2 + i;
            if (i == field) {
                on_attr(st, CP_SELECT, st->color ? 0 : A_REVERSE);
            }
            mvprintw(y, 2, "%-24s  %-16s", labels[i], values[i]);
            if (i == field) {
                off_attr(st, CP_SELECT, st->color ? 0 : A_REVERSE);
            }
        }

        mvprintw(2 + EF_COUNT + 1, 2, "%s: %s", _("strategy"), strat[0] ? strat : "0");
        mvprintw(LINES - 2, 2, "%s",
                 _("j/k: field  Enter/Space/h/l: change  +/-: length  s: save  Esc: cancel"));
        if (edit_status[0]) {
            on_attr(st, CP_STATUS, 0);
            mvprintw(LINES - 1, 2, "%s", edit_status);
            off_attr(st, CP_STATUS, 0);
        }
        refresh();

        int ch = getch();
        edit_status[0] = '\0';

        if (ch == 27 || ch == 'q') {
            OPENSSL_cleanse(master, sizeof master);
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
            if (vault_update_profile(&vv, sess.passphrase, r->profile, &settings,
                                     new_master ? master : NULL) != 0) {
                vault_free(&vv);
                snprintf(edit_status, sizeof edit_status, "%s", _("failed to update profile"));
                continue;
            }
            vault_set_hint(vault_get_profile(&vv, r->profile)->hint, hint);
            if (vault_save(&vv) != 0) {
                vault_free(&vv);
                snprintf(edit_status, sizeof edit_status, "%s", _("failed to save vault"));
                continue;
            }
            vault_free(&vv);
            OPENSSL_cleanse(master, sizeof master);
            tui_reload_rows(st);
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
        case EF_MASTER:
            if (prompt_secret(st, _("Master key password:"), master, sizeof master) == 0) {
                new_master = 1;
            }
            break;
        case EF_HINT: {
            char buf[VAULT_HINT_MAX];
            if (prompt_text(_("Hint (optional):"), buf, sizeof buf) == 0) {
                vault_set_hint(hint, buf);
            }
            break;
        }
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
                        snprintf(one, sizeof one, "%s", p);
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

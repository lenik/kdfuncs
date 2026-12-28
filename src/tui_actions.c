/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "tui_priv.h"

typedef struct {
    tui_state *st;
} scan_arg;

void on_attr(tui_state *st, int pair, int extra) {
    int a = extra;
    if (st->color && pair > 0) {
        a |= COLOR_PAIR(pair);
    }
    if (a) {
        attron(a);
    }
}

void off_attr(tui_state *st, int pair, int extra) {
    int a = extra;
    if (st->color && pair > 0) {
        a |= COLOR_PAIR(pair);
    }
    if (a) {
        attroff(a);
    }
}

static int add_new_user(tui_state *st);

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

void cache_clear(tui_state *st) {
    for (int i = 0; i < MAX_SALTS; i++) {
        if (st->cache[i]) {
            OPENSSL_cleanse(st->cache[i], strlen(st->cache[i]));
            free(st->cache[i]);
            st->cache[i] = NULL;
        }
    }
    st->cache_key[0] = '\0';
}

void tui_reload_rows(tui_state *st) {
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

void set_status(tui_state *st, const char *msg) {
    snprintf(st->status, sizeof st->status, "%s", msg ? msg : "");
}

void load_salts_for_active_user(tui_state *st) {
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

int ensure_session_for_user(tui_state *st, const char *user, kdp_session *sess) {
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

int select_left_row(tui_state *st) {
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

int prompt_text(const char *title, char *buf, size_t buflen) {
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

int prompt_line(tui_state *st, const char *title, char *buf, size_t buflen) {
    int rc = prompt_text(title, buf, buflen);
    if (rc != 0 || buf[0] == '\0') {
        set_status(st, _("cancelled"));
        return -1;
    }
    return 0;
}

static int confirm_remove(tui_state *st, const char *what) {
    move(LINES - 1, 0);
    clrtoeol();
    char q[256];
    snprintf(q, sizeof q, _("Remove %s?"), what);
    mvprintw(LINES - 1, 1, "%s [y/N]", q);
    refresh();
    int ch = getch();
    if (ch != 'y' && ch != 'Y') {
        set_status(st, _("cancelled"));
        return 0;
    }
    return 1;
}

int prompt_secret(tui_state *st, const char *title, char *buf, size_t buflen) {
    def_prog_mode();
    endwin();
    int rc = read_new_secret(title, buf, buflen);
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
    sess.expire = session_default_expire();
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

int add_profile_row(tui_state *st) {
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

int remove_left_row(tui_state *st) {
    if (st->nrows == 0 || st->left_sel < 0 || st->left_sel >= st->nrows) {
        set_status(st, _("nothing to remove"));
        return -1;
    }
    tui_row *r = &st->rows[st->left_sel];
    if (r->kind == TUI_ROW_NEW_USER) {
        set_status(st, _("cannot remove"));
        return -1;
    }

    if (!confirm_remove(st, r->kind == TUI_ROW_PROFILE ? r->profile : r->user)) {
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

int add_salt(tui_state *st) {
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
    cache_clear(st);
    persist_salts(st);
    set_status(st, _("salt added"));
    return 0;
}

int remove_salt(tui_state *st) {
    if (st->nsalts <= 0 || st->right_sel < 0 || st->right_sel >= st->nsalts) {
        set_status(st, _("no salt selected"));
        return -1;
    }
    if (session_remove_salt(st->active_user, st->salts[st->right_sel]) != 0) {
        set_status(st, _("failed to remove salt"));
        return -1;
    }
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

int copy_selected_salt(tui_state *st) {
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

    char copy_text[4096];
    generate_clipboard_text(&v, blob, copy_text, sizeof copy_text);
    int copied = copy_to_clipboard(copy_text, 0);
    OPENSSL_cleanse(copy_text, sizeof copy_text);
    if (copied != 0) {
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


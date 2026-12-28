/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "tui_priv.h"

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

int edit_profile_screen(tui_state *st) {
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


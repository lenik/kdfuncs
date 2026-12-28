/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "auth.h"

#include "util.h"
#include "vault.h"

#include <bas/locale/i18n.h>

#include <openssl/crypto.h>

#include <stdio.h>
#include <string.h>

static char g_passes[AUTH_MAX_PASSPHRASES][512];
static int g_npasses;

int auth_add_passphrase(const char *passphrase) {
    if (g_npasses >= AUTH_MAX_PASSPHRASES) {
        return -1;
    }
    if (!passphrase) {
        passphrase = "";
    }
    snprintf(g_passes[g_npasses], sizeof g_passes[0], "%s", passphrase);
    g_npasses++;
    return 0;
}

int auth_passphrase_count(void) {
    return g_npasses;
}

const char *auth_passphrase_at(int i) {
    if (i < 0 || i >= g_npasses) {
        return NULL;
    }
    return g_passes[i];
}

static int unlock_with(const char *user, const char *passphrase, kdp_session *sess) {
    vault v;
    if (vault_load(user, &v) != 0) {
        return -1;
    }
    if (!v.has_passphrase) {
        vault_free(&v);
        return -1;
    }
    if (vault_check_passphrase(&v, passphrase) != 0) {
        vault_free(&v);
        return -1;
    }
    vault_free(&v);

    memset(sess, 0, sizeof *sess);
    snprintf(sess->user, sizeof sess->user, "%s", user);
    snprintf(sess->passphrase, sizeof sess->passphrase, "%s", passphrase);
    sess->expire = 0;
    if (session_save(sess) != 0) {
        return -1;
    }
    return 0;
}

int auth_try_unlock(const char *user, kdp_session *sess) {
    if (!user || !user[0] || !sess) {
        return -1;
    }
    for (int i = 0; i < g_npasses; i++) {
        if (unlock_with(user, g_passes[i], sess) == 0) {
            return 0;
        }
    }
    return -1;
}

typedef struct {
    kdp_session *sess;
    int ok;
} try_any_arg;

static int try_user_cb(const char *user, void *arg) {
    try_any_arg *a = arg;
    if (a->ok) {
        return 0;
    }
    if (auth_try_unlock(user, a->sess) == 0) {
        a->ok = 1;
    }
    return 0;
}

int auth_try_unlock_any(kdp_session *sess) {
    if (!sess || g_npasses == 0) {
        return -1;
    }
    try_any_arg a = {.sess = sess, .ok = 0};
    vault_foreach_user(try_user_cb, &a);
    return a.ok ? 0 : -1;
}

int auth_unlock(const char *user, kdp_session *sess, int allow_prompt) {
    if (!user || !user[0] || !sess) {
        return -1;
    }

    if (session_load(sess) == 0 && strcmp(sess->user, user) == 0) {
        return 0;
    }

    if (auth_try_unlock(user, sess) == 0) {
        return 0;
    }

    if (!allow_prompt) {
        return -1;
    }

    char ppbuf[512];
    char prompt[160];
    snprintf(prompt, sizeof prompt, _("Passphrase for %s:"), user);
    if (read_secret(prompt, ppbuf, sizeof ppbuf) != 0) {
        return -1;
    }

    vault v;
    if (vault_load(user, &v) != 0) {
        OPENSSL_cleanse(ppbuf, sizeof ppbuf);
        return -1;
    }

    if (v.has_passphrase) {
        if (vault_check_passphrase(&v, ppbuf) != 0) {
            vault_free(&v);
            OPENSSL_cleanse(ppbuf, sizeof ppbuf);
            return -1;
        }
    } else {
        if (vault_set_passphrase(&v, NULL, ppbuf) != 0 || vault_save(&v) != 0) {
            vault_free(&v);
            OPENSSL_cleanse(ppbuf, sizeof ppbuf);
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
        return -1;
    }
    return 0;
}

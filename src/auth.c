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
#include <unistd.h>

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

static void fill_session(kdp_session *sess, const char *user, const char *passphrase) {
    memset(sess, 0, sizeof *sess);
    snprintf(sess->user, sizeof sess->user, "%s", user);
    snprintf(sess->passphrase, sizeof sess->passphrase, "%s", passphrase);
    sess->expire = session_default_expire();
}

int auth_find(const char *user, kdp_session *sess) {
    if (!user || !user[0] || !sess) {
        return -1;
    }
    if (session_load(sess) == 0 && strcmp(sess->user, user) == 0) {
        return 0;
    }
    if (session_memory_get(user, sess) == 0) {
        return 0;
    }
    memset(sess, 0, sizeof *sess);
    if (g_npasses == 0) {
        return -1;
    }
    vault v;
    if (vault_load(user, &v) != 0) {
        return -1;
    }
    int rc = -1;
    for (int i = 0; v.has_passphrase && i < g_npasses; i++) {
        if (vault_check_passphrase(&v, g_passes[i]) == 0) {
            fill_session(sess, user, g_passes[i]);
            rc = 0;
            break;
        }
    }
    vault_free(&v);
    return rc;
}

typedef struct {
    kdp_session *sess;
    const char *passphrase;
    int ok;
} try_any_arg;

static int try_user_cb(const char *user, void *arg) {
    try_any_arg *a = arg;
    if (a->ok) {
        return 0;
    }
    vault v;
    if (vault_load(user, &v) != 0) {
        return 0;
    }
    if (v.has_passphrase) {
        if (a->passphrase) {
            if (vault_check_passphrase(&v, a->passphrase) == 0) {
                fill_session(a->sess, user, a->passphrase);
                a->ok = 1;
            }
        } else {
            for (int i = 0; i < g_npasses; i++) {
                if (vault_check_passphrase(&v, g_passes[i]) == 0) {
                    fill_session(a->sess, user, g_passes[i]);
                    a->ok = 1;
                    break;
                }
            }
        }
    }
    vault_free(&v);
    return 0;
}

int auth_find_any(const char *passphrase, kdp_session *sess) {
    if (!sess || (!passphrase && g_npasses == 0)) {
        return -1;
    }
    try_any_arg a = {.sess = sess, .passphrase = passphrase, .ok = 0};
    vault_foreach_user(try_user_cb, &a);
    return a.ok ? 0 : -1;
}

int auth_try_unlock(const char *user, kdp_session *sess) {
    if (auth_find(user, sess) != 0) {
        return -1;
    }
    return session_save(sess);
}

int auth_try_unlock_any(kdp_session *sess) {
    if (auth_find_any(NULL, sess) != 0) {
        return -1;
    }
    return session_save(sess);
}

int auth_prompt_passphrase(const vault *v, char *buf, size_t buflen) {
    char prompt[200];
    if (v->hint[0] && isatty(STDIN_FILENO)) {
        fprintf(stderr, _("Hint: %s\n"), v->hint);
    }
    snprintf(prompt, sizeof prompt, _("Passphrase for %s:"), v->user);
    if (!v->has_passphrase) {
        return read_new_secret(prompt, buf, buflen);
    }
    return read_secret(prompt, buf, buflen);
}

int auth_unlock(const char *user, kdp_session *sess, int allow_prompt) {
    if (!user || !user[0] || !sess) {
        return -1;
    }

    if (auth_try_unlock(user, sess) == 0) {
        return 0;
    }

    if (!allow_prompt) {
        return -1;
    }

    vault v;
    if (vault_load(user, &v) != 0) {
        return -1;
    }

    char ppbuf[512];
    if (auth_prompt_passphrase(&v, ppbuf, sizeof ppbuf) != 0) {
        vault_free(&v);
        return -1;
    }

    int rc;
    if (v.has_passphrase) {
        rc = vault_check_passphrase(&v, ppbuf);
    } else {
        rc = vault_create_user(&v, ppbuf, NULL);
        if (rc == 0) {
            rc = vault_save(&v);
        }
    }
    vault_free(&v);
    if (rc != 0) {
        OPENSSL_cleanse(ppbuf, sizeof ppbuf);
        return -1;
    }

    fill_session(sess, user, ppbuf);
    OPENSSL_cleanse(ppbuf, sizeof ppbuf);
    return session_save(sess);
}

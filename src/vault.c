/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "vault.h"
#include "strategy.h"

#include <dirent.h>
#include <errno.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char VERIFIER_PLAIN[] = "kdp-vault-v1";

void profile_settings_defaults(profile_settings *s) {
    s->charset = CHARSET_BASE85;
    s->strategy = STRATEGY_DEFAULT;
    s->type = KDF_PBKDF2;
    s->length = VAULT_DEFAULT_LENGTH;
    s->include_year = 0;
    s->include_month = 0;
    s->kdf_version = KDF_VERSION_CURRENT;
}

void profile_settings_from(profile_settings *s, const vault_profile *p) {
    s->charset = p->charset;
    s->strategy = p->strategy;
    s->type = p->type;
    s->length = p->length;
    s->include_year = p->include_year;
    s->include_month = p->include_month;
    s->kdf_version = p->kdf_version;
}

void vault_set_hint(char *dst, const char *hint) {
    size_t i = 0;
    if (hint) {
        for (; hint[i] && i + 1 < VAULT_HINT_MAX; i++) {
            unsigned char c = (unsigned char)hint[i];
            dst[i] = (c < 0x20 || c == 0x7f) ? ' ' : (char)c;
        }
    }
    dst[i] = '\0';
}

int vault_valid_user(const char *user) {
    if (!user || !user[0] || user[0] == '.' || strlen(user) >= 128) {
        return 0;
    }
    for (const unsigned char *p = (const unsigned char *)user; *p; p++) {
        if (*p == '/' || *p < 0x20 || *p == 0x7f) {
            return 0;
        }
    }
    return 1;
}

void vault_init_defaults(vault *v) {
    memset(v, 0, sizeof *v);
}

int vault_dir(const char *user, char *buf, size_t buflen) {
    const char *home = getenv("HOME");
    if (!home || !vault_valid_user(user)) {
        return -1;
    }
    if (snprintf(buf, buflen, "%s/.config/kdp/%s", home, user) >= (int)buflen) {
        return -1;
    }
    return 0;
}

int vault_path(const char *user, char *buf, size_t buflen) {
    char dir[512];
    if (vault_dir(user, dir, sizeof dir) != 0) {
        return -1;
    }
    if (snprintf(buf, buflen, "%s/vault", dir) >= (int)buflen) {
        return -1;
    }
    return 0;
}

int vault_wrap_key(const vault *v, const char *passphrase, unsigned char key[32]) {
    if (!v || !passphrase || !key) {
        return -1;
    }
    if (PKCS5_PBKDF2_HMAC(passphrase, (int)strlen(passphrase), v->wrap_salt, sizeof v->wrap_salt,
                          200000, EVP_sha256(), 32, key) != 1) {
        return -1;
    }
    return 0;
}

static int aes_gcm_encrypt(const unsigned char key[32], const unsigned char *plain, size_t plain_len,
                           unsigned char nonce[12], unsigned char *ct, unsigned char tag[16]) {
    if (RAND_bytes(nonce, 12) != 1) {
        return -1;
    }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return -1;
    }
    int ok = 0;
    int len = 0, ct_len = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        goto done;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1) {
        goto done;
    }
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) {
        goto done;
    }
    if (EVP_EncryptUpdate(ctx, ct, &len, plain, (int)plain_len) != 1) {
        goto done;
    }
    ct_len = len;
    if (EVP_EncryptFinal_ex(ctx, ct + len, &len) != 1) {
        goto done;
    }
    ct_len += len;
    if (ct_len != (int)plain_len) {
        goto done;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) {
        goto done;
    }
    ok = 1;
done:
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int aes_gcm_decrypt(const unsigned char key[32], const unsigned char nonce[12],
                           const unsigned char *ct, size_t ct_len, const unsigned char tag[16],
                           unsigned char *plain) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return -1;
    }
    int ok = 0;
    int len = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        goto done;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1) {
        goto done;
    }
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) {
        goto done;
    }
    if (EVP_DecryptUpdate(ctx, plain, &len, ct, (int)ct_len) != 1) {
        goto done;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag) != 1) {
        goto done;
    }
    if (EVP_DecryptFinal_ex(ctx, plain + len, &len) != 1) {
        goto done;
    }
    ok = 1;
done:
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}

void vault_free(vault *v) {
    if (!v) {
        return;
    }
    for (size_t i = 0; i < v->nprofiles; i++) {
        free(v->profiles[i].ct);
        v->profiles[i].ct = NULL;
        v->profiles[i].ct_len = 0;
    }
    v->nprofiles = 0;
}

int vault_find_profile(const vault *v, const char *name) {
    for (size_t i = 0; i < v->nprofiles; i++) {
        if (strcmp(v->profiles[i].name, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

vault_profile *vault_get_profile(vault *v, const char *name) {
    int idx = vault_find_profile(v, name);
    return idx < 0 ? NULL : &v->profiles[idx];
}

const vault_profile *vault_get_profile_const(const vault *v, const char *name) {
    int idx = vault_find_profile(v, name);
    return idx < 0 ? NULL : &v->profiles[idx];
}

int vault_check_passphrase(const vault *v, const char *passphrase) {
    if (!v->has_passphrase || v->verifier_ct_len != sizeof VERIFIER_PLAIN) {
        return -1;
    }
    unsigned char key[32];
    if (vault_wrap_key(v, passphrase, key) != 0) {
        return -1;
    }
    unsigned char plain[sizeof VERIFIER_PLAIN];
    int rc = aes_gcm_decrypt(key, v->verifier_nonce, v->verifier_ct, v->verifier_ct_len,
                             v->verifier_tag, plain);
    OPENSSL_cleanse(key, sizeof key);
    if (rc != 0) {
        return -1;
    }
    if (memcmp(plain, VERIFIER_PLAIN, sizeof VERIFIER_PLAIN) != 0) {
        return -1;
    }
    return 0;
}

int vault_set_passphrase(vault *v, const char *old_pass, const char *new_pass) {
    if (!v || !new_pass) {
        return -1;
    }

    char plain_keys[VAULT_MAX_PROFILES][VAULT_PASSWORD_MAX];
    size_t n = v->nprofiles;

    if (v->has_passphrase) {
        if (!old_pass || vault_check_passphrase(v, old_pass) != 0) {
            return -1;
        }
        for (size_t i = 0; i < n; i++) {
            if (vault_get_profile_password(v, old_pass, v->profiles[i].name, plain_keys[i],
                                           VAULT_PASSWORD_MAX) != 0) {
                return -1;
            }
        }
    } else {
        if (RAND_bytes(v->wrap_salt, sizeof v->wrap_salt) != 1) {
            return -1;
        }
    }

    unsigned char key[32];
    if (vault_wrap_key(v, new_pass, key) != 0) {
        return -1;
    }

    if (aes_gcm_encrypt(key, (const unsigned char *)VERIFIER_PLAIN, sizeof VERIFIER_PLAIN,
                        v->verifier_nonce, v->verifier_ct, v->verifier_tag) != 0) {
        OPENSSL_cleanse(key, sizeof key);
        return -1;
    }
    v->verifier_ct_len = sizeof VERIFIER_PLAIN;
    v->has_passphrase = 1;

    for (size_t i = 0; i < n; i++) {
        free(v->profiles[i].ct);
        v->profiles[i].ct = NULL;
        size_t plen = strlen(plain_keys[i]);
        v->profiles[i].ct = malloc(plen ? plen : 1);
        if (!v->profiles[i].ct) {
            OPENSSL_cleanse(key, sizeof key);
            return -1;
        }
        if (aes_gcm_encrypt(key, (const unsigned char *)plain_keys[i], plen, v->profiles[i].nonce,
                            v->profiles[i].ct, v->profiles[i].tag) != 0) {
            OPENSSL_cleanse(key, sizeof key);
            return -1;
        }
        v->profiles[i].ct_len = plen;
        OPENSSL_cleanse(plain_keys[i], sizeof plain_keys[i]);
    }

    OPENSSL_cleanse(key, sizeof key);
    return 0;
}

static void profile_apply_settings(vault_profile *p, const profile_settings *s) {
    p->charset = s->charset;
    p->strategy = s->strategy;
    p->type = s->type;
    p->length = s->length;
    p->include_year = s->include_year;
    p->include_month = s->include_month;
    p->kdf_version = s->kdf_version ? s->kdf_version : KDF_VERSION_CURRENT;
}

int vault_add_profile(vault *v, const char *passphrase, const char *name,
                      const profile_settings *settings, const char *password) {
    if (!v || !passphrase || !name || !name[0] || !password || !settings) {
        return -1;
    }
    if (!v->has_passphrase || vault_check_passphrase(v, passphrase) != 0) {
        return -1;
    }
    if (vault_find_profile(v, name) >= 0) {
        return -1;
    }
    if (v->nprofiles >= VAULT_MAX_PROFILES) {
        return -1;
    }
    if (strlen(name) >= VAULT_PROFILE_NAME_MAX || strpbrk(name, "]\n\r")) {
        return -1;
    }
    if (strlen(password) >= VAULT_PASSWORD_MAX) {
        return -1;
    }

    char err[256];
    if (charset_strategy_compatible(settings->charset, settings->strategy, err, sizeof err) != 0) {
        return -1;
    }

    unsigned char key[32];
    if (vault_wrap_key(v, passphrase, key) != 0) {
        return -1;
    }

    vault_profile *vp = &v->profiles[v->nprofiles];
    memset(vp, 0, sizeof *vp);
    snprintf(vp->name, sizeof vp->name, "%s", name);
    profile_apply_settings(vp, settings);

    size_t plen = strlen(password);
    vp->ct = malloc(plen ? plen : 1);
    if (!vp->ct) {
        OPENSSL_cleanse(key, sizeof key);
        return -1;
    }
    if (aes_gcm_encrypt(key, (const unsigned char *)password, plen, vp->nonce, vp->ct, vp->tag) !=
        0) {
        free(vp->ct);
        vp->ct = NULL;
        OPENSSL_cleanse(key, sizeof key);
        return -1;
    }
    vp->ct_len = plen;
    v->nprofiles++;
    if (v->active_profile[0] == '\0') {
        snprintf(v->active_profile, sizeof v->active_profile, "%s", name);
    }
    OPENSSL_cleanse(key, sizeof key);
    return 0;
}

int vault_update_profile(vault *v, const char *passphrase, const char *name,
                         const profile_settings *settings, const char *password) {
    vault_profile *vp = vault_get_profile(v, name);
    if (!vp || !passphrase || !settings) {
        return -1;
    }
    if (!v->has_passphrase || vault_check_passphrase(v, passphrase) != 0) {
        return -1;
    }

    char err[256];
    if (charset_strategy_compatible(settings->charset, settings->strategy, err, sizeof err) != 0) {
        return -1;
    }
    if (password && strlen(password) >= VAULT_PASSWORD_MAX) {
        return -1;
    }
    profile_apply_settings(vp, settings);

    if (password) {
        unsigned char key[32];
        if (vault_wrap_key(v, passphrase, key) != 0) {
            return -1;
        }
        free(vp->ct);
        size_t plen = strlen(password);
        vp->ct = malloc(plen ? plen : 1);
        if (!vp->ct) {
            OPENSSL_cleanse(key, sizeof key);
            return -1;
        }
        if (aes_gcm_encrypt(key, (const unsigned char *)password, plen, vp->nonce, vp->ct,
                            vp->tag) != 0) {
            free(vp->ct);
            vp->ct = NULL;
            OPENSSL_cleanse(key, sizeof key);
            return -1;
        }
        vp->ct_len = plen;
        OPENSSL_cleanse(key, sizeof key);
    }
    return 0;
}

int vault_create_user(vault *v, const char *passphrase, const char *hint) {
    if (!v || !passphrase || v->has_passphrase || v->nprofiles > 0) {
        return -1;
    }
    if (vault_set_passphrase(v, NULL, passphrase) != 0) {
        return -1;
    }
    vault_set_hint(v->hint, hint);
    profile_settings settings;
    profile_settings_defaults(&settings);
    return vault_add_profile(v, passphrase, VAULT_DEFAULT_PROFILE, &settings, "");
}

int vault_delete_user(const char *user) {
    char path[512], dir[512];
    if (vault_path(user, path, sizeof path) != 0 || vault_dir(user, dir, sizeof dir) != 0) {
        return -1;
    }
    if (unlink(path) != 0 && errno != ENOENT) {
        return -1;
    }
    if (rmdir(dir) != 0 && errno != ENOENT) {
        return -1;
    }
    return 0;
}

int vault_remove_profile(vault *v, const char *name) {
    int idx = vault_find_profile(v, name);
    if (idx < 0) {
        return -1;
    }
    free(v->profiles[idx].ct);
    for (size_t i = (size_t)idx; i + 1 < v->nprofiles; i++) {
        v->profiles[i] = v->profiles[i + 1];
    }
    v->nprofiles--;
    memset(&v->profiles[v->nprofiles], 0, sizeof v->profiles[0]);
    if (strcmp(v->active_profile, name) == 0) {
        if (v->nprofiles > 0) {
            snprintf(v->active_profile, sizeof v->active_profile, "%s", v->profiles[0].name);
        } else {
            v->active_profile[0] = '\0';
        }
    }
    return 0;
}

int vault_get_profile_password(const vault *v, const char *passphrase, const char *name, char *out,
                               size_t out_cap) {
    int idx = vault_find_profile(v, name);
    if (idx < 0 || !passphrase || !out || out_cap == 0) {
        return -1;
    }
    unsigned char key[32];
    if (vault_wrap_key(v, passphrase, key) != 0) {
        return -1;
    }
    const vault_profile *vp = &v->profiles[idx];
    if (vp->ct_len + 1 > out_cap) {
        OPENSSL_cleanse(key, sizeof key);
        return -1;
    }
    unsigned char *plain = malloc(vp->ct_len + 1);
    if (!plain) {
        OPENSSL_cleanse(key, sizeof key);
        return -1;
    }
    if (aes_gcm_decrypt(key, vp->nonce, vp->ct, vp->ct_len, vp->tag, plain) != 0) {
        free(plain);
        OPENSSL_cleanse(key, sizeof key);
        return -1;
    }
    memcpy(out, plain, vp->ct_len);
    out[vp->ct_len] = '\0';
    OPENSSL_cleanse(plain, vp->ct_len);
    free(plain);
    OPENSSL_cleanse(key, sizeof key);
    return 0;
}


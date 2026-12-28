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

#define KEY_CACHE_MAX 8
#define CRED_PREFIX "\001kdpkey:"

typedef struct {
    unsigned char salt[16];
    unsigned char pass_hash[32];
    unsigned char key[32];
} key_cache_entry;

static key_cache_entry g_keys[KEY_CACHE_MAX];
static int g_nkeys, g_next_key;

/* Credentials issued or loaded by this process. */
#define CRED_MAX 80
static char g_creds[CRED_MAX][128];
static int g_ncreds, g_next_cred;

void vault_forget_keys(void) {
    OPENSSL_cleanse(g_keys, sizeof g_keys);
    OPENSSL_cleanse(g_creds, sizeof g_creds);
    g_nkeys = g_next_key = g_ncreds = g_next_cred = 0;
}

static void to_hex(const unsigned char *in, size_t n, char *out) {
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = H[in[i] >> 4];
        out[2 * i + 1] = H[in[i] & 15];
    }
    out[2 * n] = '\0';
}

static int from_hex(const char *in, unsigned char *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned b;
        if (sscanf(in + 2 * i, "%2x", &b) != 1) {
            return -1;
        }
        out[i] = (unsigned char)b;
    }
    return 0;
}

int vault_is_credential(const char *s) {
    if (!s || s[0] != '\001') {
        return 0;
    }
    for (int i = 0; i < g_ncreds; i++) {
        if (strcmp(g_creds[i], s) == 0) {
            return 1;
        }
    }
    return 0;
}

int vault_register_credential(const char *salt_hex, const char *key_hex, char *out,
                              size_t out_cap) {
    unsigned char tmp[32];
    if (strlen(salt_hex) != 32 || strlen(key_hex) != 64 ||
        strspn(salt_hex, "0123456789abcdef") != 32 || strspn(key_hex, "0123456789abcdef") != 64 ||
        from_hex(key_hex, tmp, 32) != 0) {
        return -1;
    }
    OPENSSL_cleanse(tmp, sizeof tmp);
    char cred[128];
    snprintf(cred, sizeof cred, CRED_PREFIX "%s:%s", salt_hex, key_hex);
    if (strlen(cred) >= out_cap) {
        OPENSSL_cleanse(cred, sizeof cred);
        return -1;
    }
    if (!vault_is_credential(cred)) {
        memcpy(g_creds[g_next_cred], cred, sizeof cred);
        g_next_cred = (g_next_cred + 1) % CRED_MAX;
        if (g_ncreds < CRED_MAX) {
            g_ncreds++;
        }
    }
    memcpy(out, cred, strlen(cred) + 1);
    OPENSSL_cleanse(cred, sizeof cred);
    return 0;
}

int vault_split_credential(const char *cred, char salt_hex[33], char key_hex[65]) {
    if (!vault_is_credential(cred)) {
        return -1;
    }
    const char *p = cred + sizeof CRED_PREFIX - 1;
    memcpy(salt_hex, p, 32);
    salt_hex[32] = '\0';
    memcpy(key_hex, p + 33, 64);
    key_hex[64] = '\0';
    return 0;
}

int vault_wrap_key(const vault *v, const char *passphrase, unsigned char key[32]) {
    if (!v || !passphrase || !key) {
        return -1;
    }
    if (vault_is_credential(passphrase)) {
        const char *p = passphrase + sizeof CRED_PREFIX - 1;
        unsigned char salt[16];
        if (from_hex(p, salt, sizeof salt) != 0 || memcmp(salt, v->wrap_salt, sizeof salt) != 0) {
            return -1;
        }
        return from_hex(p + 33, key, 32);
    }

    unsigned char hash[32];
    unsigned hlen;
    if (EVP_Digest(passphrase, strlen(passphrase), hash, &hlen, EVP_sha256(), NULL) != 1) {
        return -1;
    }
    for (int i = 0; i < g_nkeys; i++) {
        if (memcmp(g_keys[i].salt, v->wrap_salt, 16) == 0 &&
            CRYPTO_memcmp(g_keys[i].pass_hash, hash, 32) == 0) {
            memcpy(key, g_keys[i].key, 32);
            OPENSSL_cleanse(hash, sizeof hash);
            return 0;
        }
    }
    if (PKCS5_PBKDF2_HMAC(passphrase, (int)strlen(passphrase), v->wrap_salt, sizeof v->wrap_salt,
                          200000, EVP_sha256(), 32, key) != 1) {
        OPENSSL_cleanse(hash, sizeof hash);
        return -1;
    }
    key_cache_entry *c = &g_keys[g_next_key];
    memcpy(c->salt, v->wrap_salt, 16);
    memcpy(c->pass_hash, hash, 32);
    memcpy(c->key, key, 32);
    g_next_key = (g_next_key + 1) % KEY_CACHE_MAX;
    if (g_nkeys < KEY_CACHE_MAX) {
        g_nkeys++;
    }
    OPENSSL_cleanse(hash, sizeof hash);
    return 0;
}

int vault_make_credential(const vault *v, const char *passphrase, char *out, size_t out_cap) {
    unsigned char key[32];
    if (vault_check_passphrase(v, passphrase) != 0 || vault_wrap_key(v, passphrase, key) != 0) {
        return -1;
    }
    char salt_hex[33], key_hex[65];
    to_hex(v->wrap_salt, 16, salt_hex);
    to_hex(key, 32, key_hex);
    int rc = vault_register_credential(salt_hex, key_hex, out, out_cap);
    OPENSSL_cleanse(key, sizeof key);
    OPENSSL_cleanse(key_hex, sizeof key_hex);
    return rc;
}

int profile_settings_check(const profile_settings *s, char *err, size_t err_len) {
    if (charset_strategy_compatible(s->charset, s->strategy, err, err_len) != 0) {
        return -1;
    }
    unsigned min = strategy_min_length(s->strategy);
    if (s->length < min) {
        if (err && err_len) {
            snprintf(err, err_len, "length %u is too short for this strategy (need at least %u)",
                     s->length, min);
        }
        return -1;
    }
    return 0;
}

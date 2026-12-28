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
}

void profile_settings_from(profile_settings *s, const vault_profile *p) {
    s->charset = p->charset;
    s->strategy = p->strategy;
    s->type = p->type;
    s->length = p->length;
    s->include_year = p->include_year;
    s->include_month = p->include_month;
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

static int ensure_parent_dir(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof tmp, "%s", path);
    char *slash = strrchr(tmp, '/');
    if (!slash) {
        return 0;
    }
    *slash = '\0';
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST) {
        char *slash2 = strrchr(tmp, '/');
        if (slash2) {
            *slash2 = '\0';
            mkdir(tmp, 0700);
            *slash2 = '/';
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST) {
                return -1;
            }
        } else {
            return -1;
        }
    }
    return 0;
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

static int hex_encode(const unsigned char *in, size_t len, char *out, size_t out_cap) {
    static const char H[] = "0123456789abcdef";
    if (out_cap < len * 2 + 1) {
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = H[in[i] >> 4];
        out[i * 2 + 1] = H[in[i] & 0xf];
    }
    out[len * 2] = '\0';
    return 0;
}

static int hex_decode(const char *in, unsigned char *out, size_t out_len) {
    size_t n = strlen(in);
    if (n != out_len * 2) {
        return -1;
    }
    for (size_t i = 0; i < out_len; i++) {
        unsigned int v;
        if (sscanf(in + i * 2, "%2x", &v) != 1) {
            return -1;
        }
        out[i] = (unsigned char)v;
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
    if (!v->has_passphrase) {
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

int vault_load(const char *user, vault *v) {
    vault_init_defaults(v);
    snprintf(v->user, sizeof v->user, "%s", user);

    /* Legacy vault-level defaults applied to profiles missing fields */
    profile_settings legacy;
    profile_settings_defaults(&legacy);
    /* Vaults written before per-profile lengths existed used 20. */
    legacy.length = 20;
    int have_legacy = 0;

    char path[512];
    if (vault_path(user, path, sizeof path) != 0) {
        return -1;
    }

    FILE *f = fopen(path, "r");
    if (!f) {
        if (errno == ENOENT) {
            return 0;
        }
        return -1;
    }

    char line[8192];
    vault_profile *cur = NULL;
    while (fgets(line, sizeof line, f)) {
        char *nl = strchr(line, '\n');
        if (nl) {
            *nl = '\0';
        }
        if (line[0] == '#' || line[0] == '\0') {
            continue;
        }
        if (strncmp(line, "[profile:", 9) == 0 || strncmp(line, "[key:", 5) == 0) {
            char name[VAULT_PROFILE_NAME_MAX];
            if (strncmp(line, "[profile:", 9) == 0) {
                if (sscanf(line, "[profile:%63[^]]]", name) != 1) {
                    cur = NULL;
                    continue;
                }
            } else {
                if (sscanf(line, "[key:%63[^]]]", name) != 1) {
                    cur = NULL;
                    continue;
                }
            }
            if (v->nprofiles >= VAULT_MAX_PROFILES) {
                cur = NULL;
                continue;
            }
            cur = &v->profiles[v->nprofiles++];
            memset(cur, 0, sizeof *cur);
            snprintf(cur->name, sizeof cur->name, "%s", name);
            profile_apply_settings(cur, &legacy);
            continue;
        }
        char *eq = strchr(line, '=');
        if (!eq) {
            continue;
        }
        *eq = '\0';
        const char *k = line;
        const char *val = eq + 1;

        if (strcmp(k, "wrap_salt") == 0) {
            hex_decode(val, v->wrap_salt, sizeof v->wrap_salt);
        } else if (strcmp(k, "has_passphrase") == 0) {
            v->has_passphrase = atoi(val);
        } else if (strcmp(k, "verifier_nonce") == 0) {
            hex_decode(val, v->verifier_nonce, sizeof v->verifier_nonce);
        } else if (strcmp(k, "verifier_ct") == 0) {
            size_t hexlen = strlen(val);
            if (hexlen % 2 == 0 && hexlen / 2 <= sizeof v->verifier_ct) {
                v->verifier_ct_len = hexlen / 2;
                hex_decode(val, v->verifier_ct, v->verifier_ct_len);
            }
        } else if (strcmp(k, "verifier_tag") == 0) {
            hex_decode(val, v->verifier_tag, sizeof v->verifier_tag);
        } else if (!cur && strcmp(k, "charset") == 0) {
            charset_id id;
            if (charset_parse(val, &id) == 0) {
                legacy.charset = id;
                have_legacy = 1;
            }
        } else if (!cur && strcmp(k, "strategy") == 0) {
            int s = strategy_parse(val);
            if (s >= 0) {
                legacy.strategy = s;
                have_legacy = 1;
            }
        } else if (!cur && strcmp(k, "type") == 0) {
            kdf_type t;
            if (kdf_type_parse(val, &t) == 0) {
                legacy.type = t;
                have_legacy = 1;
            }
        } else if (!cur && strcmp(k, "length") == 0) {
            unsigned L = (unsigned)atoi(val);
            if (L > 0) {
                legacy.length = L;
                have_legacy = 1;
            }
        } else if (strcmp(k, "hint") == 0) {
            vault_set_hint(cur ? cur->hint : v->hint, val);
        } else if (strcmp(k, "active_profile") == 0 || strcmp(k, "active_key") == 0) {
            snprintf(v->active_profile, sizeof v->active_profile, "%s", val);
        } else if (cur && strcmp(k, "charset") == 0) {
            charset_id id;
            if (charset_parse(val, &id) == 0) {
                cur->charset = id;
            }
        } else if (cur && strcmp(k, "strategy") == 0) {
            int s = strategy_parse(val);
            if (s >= 0) {
                cur->strategy = s;
            }
        } else if (cur && strcmp(k, "type") == 0) {
            kdf_type t;
            if (kdf_type_parse(val, &t) == 0) {
                cur->type = t;
            }
        } else if (cur && strcmp(k, "length") == 0) {
            unsigned L = (unsigned)atoi(val);
            if (L > 0) {
                cur->length = L;
            }
        } else if (cur && strcmp(k, "include_year") == 0) {
            cur->include_year = atoi(val) ? 1 : 0;
        } else if (cur && strcmp(k, "include_month") == 0) {
            cur->include_month = atoi(val) ? 1 : 0;
        } else if (cur && strcmp(k, "nonce") == 0) {
            hex_decode(val, cur->nonce, sizeof cur->nonce);
        } else if (cur && strcmp(k, "tag") == 0) {
            hex_decode(val, cur->tag, sizeof cur->tag);
        } else if (cur && strcmp(k, "ct") == 0) {
            size_t hexlen = strlen(val);
            if (hexlen % 2 == 0) {
                cur->ct_len = hexlen / 2;
                cur->ct = malloc(cur->ct_len ? cur->ct_len : 1);
                if (cur->ct) {
                    hex_decode(val, cur->ct, cur->ct_len);
                }
            }
        }
    }
    fclose(f);

    /* Apply legacy vault-level settings to profiles that were created before
     * per-profile fields existed (they already got legacy at section start). */
    (void)have_legacy;
    return 0;
}

int vault_save(const vault *v) {
    char path[512];
    if (vault_path(v->user, path, sizeof path) != 0) {
        return -1;
    }
    if (ensure_parent_dir(path) != 0) {
        char dir[512];
        if (vault_dir(v->user, dir, sizeof dir) != 0) {
            return -1;
        }
        char cfg[512];
        snprintf(cfg, sizeof cfg, "%s/.config", getenv("HOME") ? getenv("HOME") : "");
        mkdir(cfg, 0700);
        snprintf(cfg, sizeof cfg, "%s/.config/kdp", getenv("HOME") ? getenv("HOME") : "");
        mkdir(cfg, 0700);
        mkdir(dir, 0700);
    }

    char tmp[544];
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) {
        return -1;
    }

    char hex[4096];
    fprintf(f, "# kdp vault\n");
    hex_encode(v->wrap_salt, sizeof v->wrap_salt, hex, sizeof hex);
    fprintf(f, "wrap_salt=%s\n", hex);
    fprintf(f, "has_passphrase=%d\n", v->has_passphrase);
    hex_encode(v->verifier_nonce, sizeof v->verifier_nonce, hex, sizeof hex);
    fprintf(f, "verifier_nonce=%s\n", hex);
    hex_encode(v->verifier_ct, v->verifier_ct_len, hex, sizeof hex);
    fprintf(f, "verifier_ct=%s\n", hex);
    hex_encode(v->verifier_tag, sizeof v->verifier_tag, hex, sizeof hex);
    fprintf(f, "verifier_tag=%s\n", hex);
    fprintf(f, "active_profile=%s\n", v->active_profile);
    if (v->hint[0]) {
        fprintf(f, "hint=%s\n", v->hint);
    }

    for (size_t i = 0; i < v->nprofiles; i++) {
        const vault_profile *vp = &v->profiles[i];
        fprintf(f, "[profile:%s]\n", vp->name);
        fprintf(f, "charset=%s\n", charset_name(vp->charset));
        char strat[16];
        strategy_format(vp->strategy, strat, sizeof strat);
        fprintf(f, "strategy=%s\n", strat);
        fprintf(f, "type=%s\n", kdf_type_name(vp->type));
        fprintf(f, "length=%u\n", vp->length);
        fprintf(f, "include_year=%d\n", vp->include_year ? 1 : 0);
        fprintf(f, "include_month=%d\n", vp->include_month ? 1 : 0);
        if (vp->hint[0]) {
            fprintf(f, "hint=%s\n", vp->hint);
        }
        hex_encode(vp->nonce, sizeof vp->nonce, hex, sizeof hex);
        fprintf(f, "nonce=%s\n", hex);
        hex_encode(vp->tag, sizeof vp->tag, hex, sizeof hex);
        fprintf(f, "tag=%s\n", hex);
        if (vp->ct_len * 2 + 1 > sizeof hex) {
            char *big = malloc(vp->ct_len * 2 + 1);
            if (!big) {
                fclose(f);
                unlink(tmp);
                return -1;
            }
            hex_encode(vp->ct, vp->ct_len, big, vp->ct_len * 2 + 1);
            fprintf(f, "ct=%s\n", big);
            free(big);
        } else {
            hex_encode(vp->ct, vp->ct_len, hex, sizeof hex);
            fprintf(f, "ct=%s\n", hex);
        }
    }

    if (fclose(f) != 0) {
        unlink(tmp);
        return -1;
    }
    chmod(tmp, 0600);
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

int vault_root_dir(char *buf, size_t buflen) {
    const char *home = getenv("HOME");
    if (!home) {
        return -1;
    }
    if (snprintf(buf, buflen, "%s/.config/kdp", home) >= (int)buflen) {
        return -1;
    }
    return 0;
}

static int cmp_names(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

int vault_foreach_user(int (*cb)(const char *user, void *arg), void *arg) {
    char root[512];
    if (vault_root_dir(root, sizeof root) != 0) {
        return -1;
    }
    DIR *d = opendir(root);
    if (!d) {
        if (errno == ENOENT) {
            return 0;
        }
        return -1;
    }
    char **names = NULL;
    size_t n = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        char path[768];
        if (snprintf(path, sizeof path, "%s/%s", root, ent->d_name) >= (int)sizeof path) {
            continue;
        }
        struct stat st;
        if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) {
            continue;
        }
        char **grown = realloc(names, (n + 1) * sizeof *names);
        if (!grown) {
            break;
        }
        names = grown;
        names[n] = strdup(ent->d_name);
        if (names[n]) {
            n++;
        }
    }
    closedir(d);
    if (n > 1) {
        qsort(names, n, sizeof *names, cmp_names);
    }
    int rc = 0;
    for (size_t i = 0; i < n; i++) {
        if (rc == 0 && cb(names[i], arg) != 0) {
            rc = -1;
        }
        free(names[i]);
    }
    free(names);
    return rc;
}

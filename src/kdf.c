/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "kdf.h"

#include <argon2.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int kdf_type_parse(const char *name, kdf_type *out) {
    if (name == NULL || out == NULL) {
        return -1;
    }
    if (strcmp(name, "pbkdf2") == 0) {
        *out = KDF_PBKDF2;
        return 0;
    }
    if (strcmp(name, "argon2") == 0) {
        *out = KDF_ARGON2;
        return 0;
    }
    return -1;
}

const char *kdf_type_name(kdf_type t) {
    return t == KDF_ARGON2 ? "argon2" : "pbkdf2";
}

static int derive_dk(kdf_type type, const unsigned char *password, size_t password_len,
                     const unsigned char *salt, size_t salt_len, unsigned char *out,
                     size_t dk_len) {
    if (!password || !salt || !out) {
        return -1;
    }

    if (type == KDF_PBKDF2) {
        if (PKCS5_PBKDF2_HMAC((const char *)password, (int)password_len, salt, (int)salt_len,
                              KDF_PBKDF2_ITERATIONS, EVP_sha256(), (int)dk_len, out) != 1) {
            return -1;
        }
        return 0;
    }

    /* Argon2 requires salt length >= 8; pad with zeros if needed (deterministic). */
    unsigned char saltbuf[64];
    const unsigned char *asalt = salt;
    size_t asalt_len = salt_len;
    if (salt_len < 8) {
        memset(saltbuf, 0, sizeof saltbuf);
        memcpy(saltbuf, salt, salt_len);
        asalt = saltbuf;
        asalt_len = 8;
    } else if (salt_len > sizeof saltbuf) {
        /* uncommon; hash down via using only what we have — argon2 accepts large salts */
    }

    int rc = argon2_hash(3,           /* time_cost */
                         65536,       /* memory_cost KiB */
                         4,           /* parallelism */
                         password, password_len, asalt, asalt_len, out, dk_len, NULL, 0,
                         Argon2_id, ARGON2_VERSION_NUMBER);
    return rc == ARGON2_OK ? 0 : -1;
}

int kdf_derive_dk(kdf_type type, const unsigned char *password, size_t password_len,
                  const unsigned char *salt, size_t salt_len, unsigned char out[KDF_DK_LEN]) {
    return derive_dk(type, password, password_len, salt, salt_len, out, KDF_DK_LEN);
}

static int hkdf_expand(const unsigned char *dk, size_t dk_len, const char *info_s,
                       unsigned char *okm, size_t okm_len) {
    if (!dk || !okm || okm_len == 0) {
        return -1;
    }

    const unsigned char *info = (const unsigned char *)info_s;
    size_t info_len = strlen(info_s);
    const size_t hash_len = 32;
    size_t n = (okm_len + hash_len - 1) / hash_len;
    if (n > 255) {
        return -1;
    }

    unsigned char t[EVP_MAX_MD_SIZE];
    size_t t_len = 0;
    size_t offset = 0;
    unsigned char msg[EVP_MAX_MD_SIZE + 64 + 1];

    for (size_t i = 1; i <= n; i++) {
        size_t msg_len = 0;
        if (t_len > 0) {
            memcpy(msg, t, t_len);
            msg_len = t_len;
        }
        memcpy(msg + msg_len, info, info_len);
        msg_len += info_len;
        msg[msg_len++] = (unsigned char)i;

        unsigned int outl = 0;
        if (HMAC(EVP_sha256(), dk, (int)dk_len, msg, msg_len, t, &outl) == NULL) {
            return -1;
        }
        t_len = outl;

        size_t copy = okm_len - offset;
        if (copy > t_len) {
            copy = t_len;
        }
        memcpy(okm + offset, t, copy);
        offset += copy;
    }
    return 0;
}

int kdf_hkdf_expand(const unsigned char dk[KDF_DK_LEN], unsigned char *okm, size_t okm_len) {
    return hkdf_expand(dk, KDF_DK_LEN, KDF_HKDF_INFO, okm, okm_len);
}

int kdf_build_salt(char *buf, size_t buflen, const char *salt, int include_year, int include_month,
                   int year, int month, unsigned seq) {
    if (!buf || !salt || buflen == 0) {
        return -1;
    }
    if (include_month && (month < 1 || month > 12)) {
        return -1;
    }
    if (include_year && year < 1) {
        return -1;
    }

    int n;
    if (include_month && include_year) {
        if (seq > 0) {
            n = snprintf(buf, buflen, "%s@%04d%02d@%u", salt, year, month, seq);
        } else {
            n = snprintf(buf, buflen, "%s@%04d%02d", salt, year, month);
        }
    } else if (include_month) {
        /* 12-month cycle, no year in salt */
        if (seq > 0) {
            n = snprintf(buf, buflen, "%s@%02d@%u", salt, month, seq);
        } else {
            n = snprintf(buf, buflen, "%s@%02d", salt, month);
        }
    } else if (include_year) {
        if (seq > 0) {
            n = snprintf(buf, buflen, "%s@%04d@%u", salt, year, seq);
        } else {
            n = snprintf(buf, buflen, "%s@%04d", salt, year);
        }
    } else {
        if (seq > 0) {
            n = snprintf(buf, buflen, "%s@%u", salt, seq);
        } else {
            n = snprintf(buf, buflen, "%s", salt);
        }
    }
    if (n < 0 || (size_t)n >= buflen) {
        return -1;
    }
    return 0;
}

int kdf_generate_password(kdf_type type, const char *master_password, const char *salt,
                          int include_year, int include_month, int year, int month,
                          charset_id charset, unsigned length, int strategy_flags, char *out,
                          size_t out_cap) {
    return kdf_generate_password_v(KDF_VERSION_LEGACY, type, master_password, salt, include_year,
                                   include_month, year, month, charset, length, strategy_flags,
                                   out, out_cap);
}

/* Escape '%' and '@' so a salt cannot imitate a date tag. */
static int escape_salt(const char *salt, char *buf, size_t buflen) {
    size_t n = 0;
    for (const char *p = salt; *p; p++) {
        const char *rep = *p == '%' ? "%25" : *p == '@' ? "%40" : NULL;
        size_t len = rep ? 3 : 1;
        if (n + len >= buflen) {
            return -1;
        }
        memcpy(buf + n, rep ? rep : p, len);
        n += len;
    }
    buf[n] = '\0';
    return 0;
}

static int generate_v3(kdf_type type, const char *master_password, const char *salt,
                       int include_year, int include_month, int year, int month,
                       charset_id charset, unsigned length, int strategy_flags, char *out,
                       size_t out_cap, unsigned char *okm, size_t okm_need) {
    char escaped[4096], saltbuf[4096], info[48];
    unsigned char dk[KDF_DK_LEN_V2];
    if (escape_salt(salt, escaped, sizeof escaped) != 0 ||
        kdf_build_salt(saltbuf, sizeof saltbuf, escaped, include_year, include_month, year, month,
                       0) != 0 ||
        derive_dk(type, (const unsigned char *)master_password, strlen(master_password),
                  (const unsigned char *)saltbuf, strlen(saltbuf), dk, sizeof dk) != 0) {
        return -1;
    }
    int rc = -1;
    for (unsigned seq = 0; seq <= 100000; seq++) {
        snprintf(info, sizeof info, "%s:%u", KDF_HKDF_INFO_V3, seq);
        if (hkdf_expand(dk, sizeof dk, info, okm, okm_need) != 0 ||
            charset_encode(charset, okm, okm_need, length, out, out_cap) != 0) {
            break;
        }
        if (strategy_check(strategy_flags, out)) {
            rc = 0;
            break;
        }
    }
    OPENSSL_cleanse(dk, sizeof dk);
    return rc;
}

int kdf_generate_password_v(int version, kdf_type type, const char *master_password,
                            const char *salt, int include_year, int include_month, int year,
                            int month, charset_id charset, unsigned length, int strategy_flags,
                            char *out, size_t out_cap) {
    if (version < KDF_VERSION_LEGACY || version > KDF_VERSION_CURRENT) {
        return -1;
    }
    size_t dk_len = version == 1 ? KDF_DK_LEN : KDF_DK_LEN_V2;
    const char *info = version == 1 ? KDF_HKDF_INFO : KDF_HKDF_INFO_V2;
    if (!master_password || !salt || !out || length == 0) {
        return -1;
    }
    if (length < strategy_min_length(strategy_flags)) {
        return -1;
    }

    size_t okm_need = charset_okm_len(charset, length);
    unsigned char *okm = malloc(okm_need);
    if (!okm) {
        return -1;
    }

    int rc = -1;
    if (version == 3) {
        rc = generate_v3(type, master_password, salt, include_year, include_month, year, month,
                         charset, length, strategy_flags, out, out_cap, okm, okm_need);
    } else {
        char saltbuf[4096];
        unsigned char dk[KDF_DK_LEN_V2];
        for (unsigned seq = 0; seq <= 100000; seq++) {
            if (kdf_build_salt(saltbuf, sizeof saltbuf, salt, include_year, include_month, year,
                               month, seq) != 0 ||
                derive_dk(type, (const unsigned char *)master_password, strlen(master_password),
                          (const unsigned char *)saltbuf, strlen(saltbuf), dk, dk_len) != 0 ||
                hkdf_expand(dk, dk_len, info, okm, okm_need) != 0 ||
                charset_encode(charset, okm, okm_need, length, out, out_cap) != 0) {
                break;
            }
            if (strategy_check(strategy_flags, out)) {
                rc = 0;
                break;
            }
        }
        OPENSSL_cleanse(dk, sizeof dk);
    }
    OPENSSL_cleanse(okm, okm_need);
    free(okm);
    return rc;
}

/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "charset.h"
#include "kdf.h"
#include "strategy.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void expect_eq_int(const char *name, int got, int want) {
    if (got != want) {
        fprintf(stderr, "FAIL %s: got %d want %d\n", name, got, want);
        failures++;
    }
}

static void expect_true(const char *name, int cond) {
    if (!cond) {
        fprintf(stderr, "FAIL %s\n", name);
        failures++;
    }
}

static void expect_eq_str(const char *name, const char *got, const char *want) {
    if (strcmp(got, want) != 0) {
        fprintf(stderr, "FAIL %s: got [%s] want [%s]\n", name, got, want);
        failures++;
    }
}

static void expect_eq_mem(const char *name, const unsigned char *got, const unsigned char *want,
                          size_t n) {
    if (memcmp(got, want, n) != 0) {
        fprintf(stderr, "FAIL %s\n", name);
        failures++;
    }
}

int main(void) {
    unsigned char dk[KDF_DK_LEN];
    const char *pwd = "secret";
    const char *salt = "example.com";
    char saltbuf[128];
    char pwout[256];
    char err[128];
    charset_id id;

    expect_eq_int("pbkdf2 derive",
                  kdf_derive_dk(KDF_PBKDF2, (const unsigned char *)pwd, strlen(pwd),
                                (const unsigned char *)salt, strlen(salt), dk),
                  0);

    unsigned char dk2[KDF_DK_LEN];
    kdf_derive_dk(KDF_PBKDF2, (const unsigned char *)pwd, strlen(pwd),
                  (const unsigned char *)salt, strlen(salt), dk2);
    expect_eq_mem("pbkdf2 stable", dk, dk2, KDF_DK_LEN);

    unsigned char okm[32];
    expect_eq_int("hkdf expand", kdf_hkdf_expand(dk, okm, sizeof okm), 0);

    expect_eq_int("generate base85",
                  kdf_generate_password(KDF_PBKDF2, pwd, salt, 0, 0, 2026, 2, CHARSET_BASE85, 20,
                                        STRATEGY_DEFAULT, pwout, sizeof pwout),
                  0);
    expect_true("len 20", strlen(pwout) == 20);
    expect_true("strategy Ap ok", strategy_check(STRATEGY_DEFAULT, pwout));

    /* Salt forms */
    expect_eq_int("salt plain", kdf_build_salt(saltbuf, sizeof saltbuf, "example.com", 0, 0, 0, 0, 0),
                  0);
    expect_eq_str("salt plain val", saltbuf, "example.com");

    expect_eq_int("salt seq", kdf_build_salt(saltbuf, sizeof saltbuf, "example.com", 0, 0, 0, 0, 2),
                  0);
    expect_eq_str("salt seq val", saltbuf, "example.com@2");

    expect_eq_int("salt year",
                  kdf_build_salt(saltbuf, sizeof saltbuf, "example.com", 1, 0, 2026, 0, 0), 0);
    expect_eq_str("salt year val", saltbuf, "example.com@2026");

    /* -m without -y: 12-month cycle, no year */
    expect_eq_int("salt month only",
                  kdf_build_salt(saltbuf, sizeof saltbuf, "example.com", 0, 1, 0, 2, 0), 0);
    expect_eq_str("salt month only val", saltbuf, "example.com@02");

    expect_eq_int("salt month only seq",
                  kdf_build_salt(saltbuf, sizeof saltbuf, "example.com", 0, 1, 0, 12, 2), 0);
    expect_eq_str("salt month only seq val", saltbuf, "example.com@12@2");

    /* -y -m: year+month */
    expect_eq_int("salt ym",
                  kdf_build_salt(saltbuf, sizeof saltbuf, "example.com", 1, 1, 2026, 3, 0), 0);
    expect_eq_str("salt ym val", saltbuf, "example.com@202603");

    expect_eq_int("salt ym seq",
                  kdf_build_salt(saltbuf, sizeof saltbuf, "example.com", 1, 1, 2026, 3, 2), 0);
    expect_eq_str("salt ym seq val", saltbuf, "example.com@202603@2");

    /* Month-only passwords: same month different years → same salt → same password */
    char m02a[128], m02b[128], m03[128];
    kdf_generate_password(KDF_PBKDF2, pwd, salt, 0, 1, 2026, 2, CHARSET_BASE85, 16, STRATEGY_DEFAULT,
                          m02a, sizeof m02a);
    kdf_generate_password(KDF_PBKDF2, pwd, salt, 0, 1, 2025, 2, CHARSET_BASE85, 16, STRATEGY_DEFAULT,
                          m02b, sizeof m02b);
    kdf_generate_password(KDF_PBKDF2, pwd, salt, 0, 1, 2026, 3, CHARSET_BASE85, 16, STRATEGY_DEFAULT,
                          m03, sizeof m03);
    expect_true("month cycle same Feb", strcmp(m02a, m02b) == 0);
    expect_true("month cycle Feb!=Mar", strcmp(m02a, m03) != 0);

    /* Year lookback passwords differ */
    char y0[128], y1[128];
    kdf_generate_password(KDF_PBKDF2, pwd, salt, 1, 0, 2026, 1, CHARSET_BASE85, 16, STRATEGY_DEFAULT,
                          y0, sizeof y0);
    kdf_generate_password(KDF_PBKDF2, pwd, salt, 1, 0, 2025, 1, CHARSET_BASE85, 16, STRATEGY_DEFAULT,
                          y1, sizeof y1);
    expect_true("year passwords differ", strcmp(y0, y1) != 0);

    /* ym passwords differ across months */
    char ym1[128], ym2[128];
    kdf_generate_password(KDF_PBKDF2, pwd, salt, 1, 1, 2026, 2, CHARSET_BASE85, 16, STRATEGY_DEFAULT,
                          ym1, sizeof ym1);
    kdf_generate_password(KDF_PBKDF2, pwd, salt, 1, 1, 2026, 1, CHARSET_BASE85, 16, STRATEGY_DEFAULT,
                          ym2, sizeof ym2);
    expect_true("ym months differ", strcmp(ym1, ym2) != 0);

    expect_eq_int("bip39+none ok",
                  charset_strategy_compatible(CHARSET_BIP39, STRAT_NONE, err, sizeof err), 0);
    expect_eq_int("base85+Ap ok",
                  charset_strategy_compatible(CHARSET_BASE85, STRATEGY_DEFAULT, err, sizeof err), 0);
    expect_eq_int("base58+punct fail",
                  charset_strategy_compatible(CHARSET_BASE58, STRAT_PUNCT, err, sizeof err), -1);

    expect_eq_int(
        "generate bip39",
        kdf_generate_password(KDF_PBKDF2, pwd, salt, 0, 0, 0, 0, CHARSET_BIP39, 6, STRAT_NONE, pwout,
                              sizeof pwout),
        0);
    expect_true("bip39 has spaces", strchr(pwout, ' ') != NULL);

    expect_eq_int("argon2 derive",
                  kdf_derive_dk(KDF_ARGON2, (const unsigned char *)pwd, strlen(pwd),
                                (const unsigned char *)salt, strlen(salt), dk),
                  0);

    expect_eq_int("strategy parse Ap", strategy_parse("Ap"), STRATEGY_DEFAULT);
    expect_eq_int("parse base85", charset_parse("85", &id), 0);
    expect_eq_int("id base85", (int)id, (int)CHARSET_BASE85);
    expect_eq_int("parse bip39", charset_parse("bip39", &id), 0);

    expect_eq_int("owasp95 radix", (int)charset_radix(CHARSET_OWASP95), 94);
    char long_pw[300];
    expect_eq_int("owasp95 long",
                  kdf_generate_password_v(KDF_VERSION_CURRENT, KDF_PBKDF2, pwd, salt, 0, 0, 0, 0,
                                          CHARSET_OWASP95, 256, STRAT_NONE, long_pw,
                                          sizeof long_pw),
                  0);
    expect_eq_int("owasp95 no NUL", (int)strlen(long_pw), 256);

    char v1[64], v2[64];
    kdf_generate_password(KDF_PBKDF2, pwd, salt, 0, 0, 0, 0, CHARSET_BASE85, 16, 0, v1, sizeof v1);
    kdf_generate_password_v(KDF_VERSION_CURRENT, KDF_PBKDF2, pwd, salt, 0, 0, 0, 0,
                            CHARSET_BASE85, 16, 0, v2, sizeof v2);
    expect_true("v2 differs from v1", strcmp(v1, v2) != 0);
    expect_eq_int("unknown version",
                  kdf_generate_password_v(9, KDF_PBKDF2, pwd, salt, 0, 0, 0, 0, CHARSET_BASE85, 16,
                                          0, v2, sizeof v2),
                  -1);

    char v3a[64], v3b[64];
    kdf_generate_password_v(3, KDF_PBKDF2, pwd, "site", 1, 0, 2026, 1, CHARSET_BASE85, 16, 0, v3a,
                            sizeof v3a);
    kdf_generate_password_v(3, KDF_PBKDF2, pwd, "site@2026", 0, 0, 0, 0, CHARSET_BASE85, 16, 0,
                            v3b, sizeof v3b);
    expect_true("v3 escapes @", strcmp(v3a, v3b) != 0);
    expect_eq_int("v2 still works",
                  kdf_generate_password_v(KDF_VERSION_V2, KDF_PBKDF2, pwd, salt, 0, 0, 0, 0,
                                          CHARSET_BASE85, 16, 0, v3a, sizeof v3a),
                  0);
    expect_eq_int("min length Ap", (int)strategy_min_length(STRATEGY_DEFAULT), 3);
    expect_eq_int("impossible length",
                  kdf_generate_password_v(3, KDF_PBKDF2, pwd, salt, 0, 0, 0, 0, CHARSET_BASE85, 2,
                                          STRATEGY_DEFAULT, v3a, sizeof v3a),
                  -1);
    expect_eq_int("v3 retries",
                  kdf_generate_password_v(3, KDF_PBKDF2, pwd, salt, 0, 0, 0, 0, CHARSET_BASE85, 4,
                                          STRATEGY_DEFAULT, v3a, sizeof v3a),
                  0);

    return failures == 0 ? 0 : 1;
}

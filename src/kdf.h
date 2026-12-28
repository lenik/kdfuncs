#ifndef KDF_H
#define KDF_H

#include "charset.h"
#include "strategy.h"

#include <stddef.h>

typedef enum {
    KDF_PBKDF2 = 0,
    KDF_ARGON2 = 1,
} kdf_type;

#define KDF_DK_LEN 9
#define KDF_PBKDF2_ITERATIONS 100000
#define KDF_HKDF_INFO "kdp-password-v1"
#define KDF_DK_LEN_V2 32
#define KDF_HKDF_INFO_V2 "kdp-password-v2"
#define KDF_HKDF_INFO_V3 "kdp-password-v3"
#define KDF_VERSION_LEGACY 1
#define KDF_VERSION_V2 2
#define KDF_VERSION_CURRENT 3

int kdf_type_parse(const char *name, kdf_type *out);
const char *kdf_type_name(kdf_type t);

/* Derive 9-byte DK into out[KDF_DK_LEN]. */
int kdf_derive_dk(kdf_type type, const unsigned char *password, size_t password_len,
                  const unsigned char *salt, size_t salt_len, unsigned char out[KDF_DK_LEN]);

/* HKDF-Expand-SHA256 with PRK=dk (9 bytes). */
int kdf_hkdf_expand(const unsigned char dk[KDF_DK_LEN], unsigned char *okm, size_t okm_len);

/*
 * Full pipeline: derive password of `length` symbols for calendar year/month.
 * year/month are used when include_year / include_month are set (e.g. 2026, 2).
 * Effective salt: SALT, SALT@yyyy, or SALT@yyyymm; on strategy retry append @seq.
 */
int kdf_generate_password(kdf_type type, const char *master_password, const char *salt,
                          int include_year, int include_month, int year, int month,
                          charset_id charset, unsigned length, int strategy_flags, char *out,
                          size_t out_cap);

/*
 * Same pipeline with an explicit derivation version:
 * 1 = 9-byte DK, 2 = 32-byte DK,
 * 3 = 32-byte DK, escaped salt, and strategy retries through HKDF.
 */
int kdf_generate_password_v(int version, kdf_type type, const char *master_password,
                            const char *salt, int include_year, int include_month, int year,
                            int month, charset_id charset, unsigned length, int strategy_flags,
                            char *out, size_t out_cap);

/*
 * Build effective salt into buf.
 * year/month used when the corresponding include_* flag is set.
 */
int kdf_build_salt(char *buf, size_t buflen, const char *salt, int include_year, int include_month,
                   int year, int month, unsigned seq);

#endif /* KDF_H */

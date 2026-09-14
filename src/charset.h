#ifndef CHARSET_H
#define CHARSET_H

#include <stddef.h>

typedef enum {
    CHARSET_BASE32 = 32,
    CHARSET_BIP39 = 39,
    CHARSET_BASE58 = 58,
    CHARSET_BASE62 = 62,
    CHARSET_BASE85 = 85,
    CHARSET_OWASP95 = 95,
} charset_id;

/* Parse name or number ("base58", "58", "bip39", "39", ...). Returns 0 on ok. */
int charset_parse(const char *name, charset_id *out);

const char *charset_name(charset_id id);

/* Bits of entropy per symbol (exact for power-of-2 / bip39). */
unsigned charset_bits_per_symbol(charset_id id);

/* Alphabet size (2048 for bip39). */
unsigned charset_radix(charset_id id);

/*
 * Encode okm[okm_len] into `length` symbols.
 * Caller provides out buffer; for bip39 use at least length*9 bytes.
 * Returns 0 on success.
 */
int charset_encode(charset_id id, const unsigned char *okm, size_t okm_len, unsigned length,
                   char *out, size_t out_cap);

/*
 * Decode bip39 word list (space-separated) into normalized password string.
 * Returns 0 on success.
 */
int charset_decode_bip39(const char *mnemonic, char *out, size_t out_cap);

/*
 * Check whether strategy flags are satisfiable with this charset.
 * On failure, writes reason into err (may be NULL).
 */
int charset_strategy_compatible(charset_id id, int strategy_flags, char *err, size_t err_len);

/* Bytes of OKM needed to encode `length` symbols (with rejection margin). */
size_t charset_okm_len(charset_id id, unsigned length);

#endif /* CHARSET_H */

/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "charset.h"
#include "bip39_words.h"
#include "strategy.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char BASE32[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
static const char BASE58[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
static const char BASE62[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/* Z85-style base85 (85 chars; includes punctuation for -Ap).
 * Split across literals so a slash-star sequence is not a C comment. */
static const char BASE85[] =
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    ".-:+=^!/"
    "*?&<>()[]{}@%$#";
/* OWASP password specials + alnum (94 printable ASCII characters, no space) */
static const char OWASP95[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

static const char *alphabet_for(charset_id id, unsigned *radix_out) {
    switch (id) {
    case CHARSET_BASE32:
        *radix_out = 32;
        return BASE32;
    case CHARSET_BASE58:
        *radix_out = 58;
        return BASE58;
    case CHARSET_BASE62:
        *radix_out = 62;
        return BASE62;
    case CHARSET_BASE85:
        *radix_out = 85;
        return BASE85;
    case CHARSET_OWASP95:
        *radix_out = sizeof OWASP95 - 1;
        return OWASP95;
    case CHARSET_BIP39:
        *radix_out = BIP39_WORD_COUNT;
        return NULL;
    default:
        *radix_out = 0;
        return NULL;
    }
}

int charset_parse(const char *name, charset_id *out) {
    if (name == NULL || out == NULL) {
        return -1;
    }
    if (strcmp(name, "32") == 0 || strcmp(name, "base32") == 0) {
        *out = CHARSET_BASE32;
        return 0;
    }
    if (strcmp(name, "39") == 0 || strcmp(name, "bip39") == 0) {
        *out = CHARSET_BIP39;
        return 0;
    }
    if (strcmp(name, "58") == 0 || strcmp(name, "base58") == 0) {
        *out = CHARSET_BASE58;
        return 0;
    }
    if (strcmp(name, "62") == 0 || strcmp(name, "base62") == 0) {
        *out = CHARSET_BASE62;
        return 0;
    }
    if (strcmp(name, "85") == 0 || strcmp(name, "base85") == 0) {
        *out = CHARSET_BASE85;
        return 0;
    }
    if (strcmp(name, "95") == 0 || strcmp(name, "owasp95") == 0) {
        *out = CHARSET_OWASP95;
        return 0;
    }
    return -1;
}

const char *charset_name(charset_id id) {
    switch (id) {
    case CHARSET_BASE32:
        return "base32";
    case CHARSET_BIP39:
        return "bip39";
    case CHARSET_BASE58:
        return "base58";
    case CHARSET_BASE62:
        return "base62";
    case CHARSET_BASE85:
        return "base85";
    case CHARSET_OWASP95:
        return "owasp95";
    default:
        return "unknown";
    }
}

unsigned charset_bits_per_symbol(charset_id id) {
    switch (id) {
    case CHARSET_BASE32:
        return 5;
    case CHARSET_BIP39:
        return 11;
    case CHARSET_BASE58:
        return 6; /* with rejection */
    case CHARSET_BASE62:
        return 6;
    case CHARSET_BASE85:
        return 7;
    case CHARSET_OWASP95:
        return 7;
    default:
        return 8;
    }
}

unsigned charset_radix(charset_id id) {
    unsigned r = 0;
    alphabet_for(id, &r);
    return r;
}

size_t charset_okm_len(charset_id id, unsigned length) {
    /* Extra bytes for rejection sampling (esp. base58/62/85/95). */
    unsigned bits = charset_bits_per_symbol(id) * length;
    size_t need = (bits * 3 + 7) / 8; /* ~3x bit budget for rejection */
    need += 64;
    if (need < 32) {
        need = 32;
    }
    return need;
}

typedef struct {
    const unsigned char *data;
    size_t len;
    size_t bitpos;
} bitreader;

static int bitreader_get(bitreader *br, unsigned nbits, unsigned *out) {
    unsigned v = 0;
    for (unsigned i = 0; i < nbits; i++) {
        size_t byte = br->bitpos / 8;
        unsigned shift = 7 - (br->bitpos % 8);
        if (byte >= br->len) {
            return -1;
        }
        v = (v << 1) | ((br->data[byte] >> shift) & 1u);
        br->bitpos++;
    }
    *out = v;
    return 0;
}

int charset_encode(charset_id id, const unsigned char *okm, size_t okm_len, unsigned length,
                   char *out, size_t out_cap) {
    if (okm == NULL || out == NULL || length == 0) {
        return -1;
    }

    unsigned radix = 0;
    const char *alpha = alphabet_for(id, &radix);
    bitreader br = {okm, okm_len, 0};
    unsigned bits = charset_bits_per_symbol(id);

    if (id == CHARSET_BIP39) {
        size_t need = (size_t)length * 9; /* word + space + NUL margin */
        if (out_cap < need) {
            return -1;
        }
        size_t pos = 0;
        for (unsigned i = 0; i < length; i++) {
            unsigned idx = 0;
            if (bitreader_get(&br, 11, &idx) != 0) {
                return -1;
            }
            if (idx >= BIP39_WORD_COUNT) {
                return -1;
            }
            const char *w = bip39_english[idx];
            size_t wl = strlen(w);
            if (pos + wl + 2 > out_cap) {
                return -1;
            }
            if (i > 0) {
                out[pos++] = ' ';
            }
            memcpy(out + pos, w, wl);
            pos += wl;
        }
        out[pos] = '\0';
        return 0;
    }

    if (out_cap < (size_t)length + 1) {
        return -1;
    }

    for (unsigned i = 0; i < length; i++) {
        unsigned idx;
        for (;;) {
            if (bitreader_get(&br, bits, &idx) != 0) {
                return -1;
            }
            if (idx < radix) {
                break;
            }
            /* rejection: draw again */
        }
        out[i] = alpha[idx];
    }
    out[length] = '\0';
    return 0;
}

static int bip39_lookup(const char *word) {
    for (int i = 0; i < BIP39_WORD_COUNT; i++) {
        if (strcmp(bip39_english[i], word) == 0) {
            return i;
        }
    }
    return -1;
}

int charset_decode_bip39(const char *mnemonic, char *out, size_t out_cap) {
    if (mnemonic == NULL || out == NULL || out_cap == 0) {
        return -1;
    }

    char *dup = strdup(mnemonic);
    if (!dup) {
        return -1;
    }

    size_t pos = 0;
    int first = 1;
    char *save = NULL;
    for (char *tok = strtok_r(dup, " \t\n\r", &save); tok; tok = strtok_r(NULL, " \t\n\r", &save)) {
        if (bip39_lookup(tok) < 0) {
            free(dup);
            return -1;
        }
        size_t wl = strlen(tok);
        if (pos + wl + 2 > out_cap) {
            free(dup);
            return -1;
        }
        if (!first) {
            out[pos++] = ' ';
        }
        memcpy(out + pos, tok, wl);
        pos += wl;
        first = 0;
    }
    free(dup);
    if (first) {
        return -1;
    }
    out[pos] = '\0';
    return 0;
}

static int alphabet_has(const char *alpha, int (*pred)(int)) {
    for (const char *p = alpha; *p; p++) {
        if (pred((unsigned char)*p)) {
            return 1;
        }
    }
    return 0;
}

static int is_upper_c(int c) {
    return c >= 'A' && c <= 'Z';
}
static int is_lower_c(int c) {
    return c >= 'a' && c <= 'z';
}
static int is_digit_c(int c) {
    return c >= '0' && c <= '9';
}
static int is_alpha_c(int c) {
    return is_upper_c(c) || is_lower_c(c);
}
static int is_punct_c(int c) {
    return !(is_alpha_c(c) || is_digit_c(c));
}

int charset_strategy_compatible(charset_id id, int strategy_flags, char *err, size_t err_len) {
    if (strategy_flags == STRAT_NONE) {
        return 0;
    }

    if (id == CHARSET_BIP39) {
        if (err && err_len) {
            snprintf(err, err_len,
                     "charset bip39 is incompatible with password-character strategies; use "
                     "strategy -0/--none");
        }
        return -1;
    }

    unsigned radix = 0;
    const char *alpha = alphabet_for(id, &radix);
    if (!alpha) {
        return -1;
    }

    int has_upper = alphabet_has(alpha, is_upper_c);
    int has_alpha = alphabet_has(alpha, is_alpha_c);
    int has_digit = alphabet_has(alpha, is_digit_c);
    int has_punct = alphabet_has(alpha, is_punct_c);
    (void)alphabet_has(alpha, is_lower_c);

    if ((strategy_flags & STRAT_ALNUM) && !(has_upper && has_digit)) {
        if (err && err_len) {
            snprintf(err, err_len, "charset %s cannot satisfy -A/--alnum (need uppercase+digit)",
                     charset_name(id));
        }
        return -1;
    }
    if ((strategy_flags & STRAT_ALPHA) && !has_alpha) {
        if (err && err_len) {
            snprintf(err, err_len, "charset %s cannot satisfy -a/--alpha", charset_name(id));
        }
        return -1;
    }
    if ((strategy_flags & STRAT_UPPER) && !has_upper) {
        if (err && err_len) {
            snprintf(err, err_len, "charset %s cannot satisfy -u/--uppercase", charset_name(id));
        }
        return -1;
    }
    if ((strategy_flags & STRAT_NUMBER) && !has_digit) {
        if (err && err_len) {
            snprintf(err, err_len, "charset %s cannot satisfy -n/--number", charset_name(id));
        }
        return -1;
    }
    if ((strategy_flags & STRAT_PUNCT) && !has_punct) {
        if (err && err_len) {
            snprintf(err, err_len, "charset %s cannot satisfy -p/--punct", charset_name(id));
        }
        return -1;
    }
    return 0;
}

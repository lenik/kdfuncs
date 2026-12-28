/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "strategy.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

int strategy_parse(const char *spec) {
    if (spec == NULL) {
        return STRATEGY_DEFAULT;
    }
    if (spec[0] == '\0' || strcmp(spec, "0") == 0 || strcmp(spec, "none") == 0) {
        return STRAT_NONE;
    }

    int flags = 0;
    for (const char *p = spec; *p; p++) {
        switch (*p) {
        case 'A':
            flags |= STRAT_ALNUM;
            break;
        case 'a':
            flags |= STRAT_ALPHA;
            break;
        case 'u':
            flags |= STRAT_UPPER;
            break;
        case 'n':
            flags |= STRAT_NUMBER;
            break;
        case 'p':
            flags |= STRAT_PUNCT;
            break;
        default:
            return -1;
        }
    }
    return flags;
}

void strategy_format(int flags, char *buf, size_t buflen) {
    if (buflen == 0) {
        return;
    }
    if (flags == STRAT_NONE) {
        snprintf(buf, buflen, "0");
        return;
    }
    size_t i = 0;
    if ((flags & STRAT_ALNUM) && i + 1 < buflen) {
        buf[i++] = 'A';
    }
    if ((flags & STRAT_ALPHA) && i + 1 < buflen) {
        buf[i++] = 'a';
    }
    if ((flags & STRAT_UPPER) && i + 1 < buflen) {
        buf[i++] = 'u';
    }
    if ((flags & STRAT_NUMBER) && i + 1 < buflen) {
        buf[i++] = 'n';
    }
    if ((flags & STRAT_PUNCT) && i + 1 < buflen) {
        buf[i++] = 'p';
    }
    buf[i] = '\0';
}

int strategy_check(int flags, const char *password) {
    if (flags == STRAT_NONE) {
        return 1;
    }
    if (password == NULL) {
        return 0;
    }

    int has_upper = 0, has_lower = 0, has_digit = 0, has_punct = 0, has_alpha = 0;
    for (const unsigned char *p = (const unsigned char *)password; *p; p++) {
        if (isupper(*p)) {
            has_upper = 1;
            has_alpha = 1;
        } else if (islower(*p)) {
            has_lower = 1;
            has_alpha = 1;
        } else if (isdigit(*p)) {
            has_digit = 1;
        } else if (ispunct(*p)) {
            has_punct = 1;
        }
    }
    (void)has_lower;

    if ((flags & STRAT_ALNUM) && !(has_upper && has_digit)) {
        return 0;
    }
    if ((flags & STRAT_ALPHA) && !has_alpha) {
        return 0;
    }
    if ((flags & STRAT_UPPER) && !has_upper) {
        return 0;
    }
    if ((flags & STRAT_NUMBER) && !has_digit) {
        return 0;
    }
    if ((flags & STRAT_PUNCT) && !has_punct) {
        return 0;
    }
    return 1;
}

unsigned strategy_min_length(int flags) {
    unsigned upper = (flags & (STRAT_ALNUM | STRAT_UPPER)) ? 1 : 0;
    unsigned digit = (flags & (STRAT_ALNUM | STRAT_NUMBER)) ? 1 : 0;
    unsigned punct = (flags & STRAT_PUNCT) ? 1 : 0;
    unsigned alpha = ((flags & STRAT_ALPHA) && !upper) ? 1 : 0;
    unsigned n = upper + digit + punct + alpha;
    return n ? n : 1;
}

#ifndef STRATEGY_H
#define STRATEGY_H

#include <stddef.h>

enum {
    STRAT_NONE = 0,
    STRAT_ALNUM = 1 << 0,      /* -A: >=1 uppercase and >=1 digit */
    STRAT_ALPHA = 1 << 1,      /* -a: >=1 letter */
    STRAT_UPPER = 1 << 2,      /* -u: >=1 uppercase */
    STRAT_NUMBER = 1 << 3,     /* -n: >=1 digit */
    STRAT_PUNCT = 1 << 4,      /* -p: >=1 punctuation */
};

#define STRATEGY_DEFAULT (STRAT_ALNUM | STRAT_PUNCT)

/* Parse flags like "Ap", "A", "" / "0" / "none". Returns -1 on error. */
int strategy_parse(const char *spec);

/* Format flags into buf (e.g. "Ap", "0"). */
void strategy_format(int flags, char *buf, size_t buflen);

/* Return 1 if password satisfies strategy (or strategy is none). */
int strategy_check(int flags, const char *password);

/* Fewest characters that can satisfy the strategy. */
unsigned strategy_min_length(int flags);

#endif /* STRATEGY_H */

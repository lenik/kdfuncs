/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef GENERATE_H
#define GENERATE_H

#include "session.h"
#include "vault.h"

#include <stddef.h>

typedef struct {
    int out_console;
    int out_copy;
    int out_selection;
    int lookback; /* >= 1 */
    const char *master; /* optional master-password override */
    int no_store;       /* do not cache the result in the session directory */
    int quiet;          /* derive only; no output */
} generate_opts;

void generate_opts_defaults(generate_opts *o);

/* Derive for one salt using session user + vault active_profile. */
int generate_one(const kdp_session *sess, const vault *v, const char *salt, const generate_opts *opts);

/* Derive for each salt; clipboard gets the last password; console prints all. */
int generate_salts(const kdp_session *sess, const vault *v, char *const *salts, int nsalt,
                   const generate_opts *opts);

/*
 * Derive a single unlabeled password into out (NUL-terminated).
 * Uses current calendar year/month when profile has date tags.
 * Returns 0 on success.
 */
int generate_password_buf(const kdp_session *sess, const vault *v, const char *salt, char *out,
                          size_t out_cap);

/*
 * Fill out with lookback password lines (each "LABEL  password\n" or "password\n").
 * lookback forced to 1 if profile has no year/month tags.
 * Returns 0 on success.
 */
int generate_lookback_text(const kdp_session *sess, const vault *v, const char *salt, int lookback,
                           char *out, size_t out_cap);

/* Extract the most recent password, without date label, from lookback text. */
void generate_clipboard_text(const vault *v, const char *blob, char *out, size_t out_cap);

#endif /* GENERATE_H */

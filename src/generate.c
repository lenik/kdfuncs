/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "generate.h"

#include "kdf.h"
#include "session.h"
#include "util.h"

#include <bas/locale/i18n.h>

#include <openssl/crypto.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void date_shift_months(int *year, int *month, int back) {
    int y = *year;
    int m = *month - back;
    while (m < 1) {
        m += 12;
        y--;
    }
    *year = y;
    *month = m;
}

void generate_opts_defaults(generate_opts *o) {
    memset(o, 0, sizeof *o);
    o->out_console = 0;
    o->out_copy = 0;
    o->out_selection = 0;
    o->lookback = 1;
}

int generate_password_buf(const kdp_session *sess, const vault *v, const char *salt, char *out,
                          size_t out_cap) {
    if (!sess || !v || !salt || !out || out_cap < 2) {
        return -1;
    }
    if (!v->active_profile[0]) {
        return -1;
    }
    const vault_profile *p = vault_get_profile_const(v, v->active_profile);
    if (!p) {
        return -1;
    }

    char master[VAULT_PASSWORD_MAX];
    if (vault_get_profile_password(v, sess->passphrase, v->active_profile, master, sizeof master) !=
        0) {
        return -1;
    }

    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    int year = tm_now.tm_year + 1900;
    int month = tm_now.tm_mon + 1;

    int rc = kdf_generate_password_v(p->kdf_version, p->type, master, salt, p->include_year, p->include_month, year,
                                   month, p->charset, p->length, p->strategy, out, out_cap);
    OPENSSL_cleanse(master, sizeof master);
    return rc;
}

int generate_lookback_text(const kdp_session *sess, const vault *v, const char *salt, int lookback,
                           char *out, size_t out_cap) {
    if (!sess || !v || !salt || !out || out_cap < 2) {
        return -1;
    }
    if (!v->active_profile[0]) {
        return -1;
    }
    const vault_profile *p = vault_get_profile_const(v, v->active_profile);
    if (!p) {
        return -1;
    }
    if (lookback < 1) {
        lookback = 1;
    }
    if (lookback > 1 && !p->include_year && !p->include_month) {
        lookback = 1;
    }

    char master[VAULT_PASSWORD_MAX];
    if (vault_get_profile_password(v, sess->passphrase, v->active_profile, master, sizeof master) !=
        0) {
        return -1;
    }

    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    int cur_year = tm_now.tm_year + 1900;
    int cur_month = tm_now.tm_mon + 1;

    size_t len = 0;
    out[0] = '\0';

    for (int i = 0; i < lookback; i++) {
        int year = cur_year;
        int month = cur_month;
        char label[32];

        if (p->include_month && p->include_year) {
            date_shift_months(&year, &month, i);
            snprintf(label, sizeof label, "%04d-%02d", year, month);
        } else if (p->include_month) {
            month = cur_month - i;
            while (month < 1) {
                month += 12;
            }
            snprintf(label, sizeof label, "%02d", month);
        } else if (p->include_year) {
            year = cur_year - i;
            snprintf(label, sizeof label, "%04d", year);
        } else {
            label[0] = '\0';
        }

        char pw[4096];
        if (kdf_generate_password_v(p->kdf_version, p->type, master, salt, p->include_year, p->include_month, year,
                                  month, p->charset, p->length, p->strategy, pw, sizeof pw) != 0) {
            OPENSSL_cleanse(master, sizeof master);
            return -1;
        }

        char line[4200];
        int ln;
        if (label[0]) {
            ln = snprintf(line, sizeof line, "%s  %s\n", label, pw);
        } else {
            ln = snprintf(line, sizeof line, "%s\n", pw);
        }
        OPENSSL_cleanse(pw, sizeof pw);
        if (ln < 0 || len + (size_t)ln + 1 > out_cap) {
            OPENSSL_cleanse(master, sizeof master);
            return -1;
        }
        memcpy(out + len, line, (size_t)ln);
        len += (size_t)ln;
        out[len] = '\0';
    }

    OPENSSL_cleanse(master, sizeof master);
    return 0;
}

int generate_one(const kdp_session *sess, const vault *v, const char *salt,
                 const generate_opts *opts) {
    generate_opts o;
    if (opts) {
        o = *opts;
    } else {
        generate_opts_defaults(&o);
        o.out_copy = 1;
    }
    if (!o.quiet && !o.out_console && !o.out_copy && !o.out_selection) {
        o.out_copy = 1;
    }
    if (o.lookback < 1) {
        o.lookback = 1;
    }

    if (!v->active_profile[0]) {
        fprintf(stderr, _("kdp: no active profile; use `kdp use PROFILE`\n"));
        return 1;
    }

    const vault_profile *p = vault_get_profile_const(v, v->active_profile);
    if (!p) {
        fprintf(stderr, _("kdp: active profile missing\n"));
        return 1;
    }

    if (o.lookback > 1 && !p->include_year && !p->include_month) {
        fprintf(stderr, _("kdp: --lookback requires a profile with -y/--year or -m/--month\n"));
        return 1;
    }

    char master[VAULT_PASSWORD_MAX];
    if (o.master) {
        snprintf(master, sizeof master, "%s", o.master);
    } else if (vault_get_profile_password(v, sess->passphrase, v->active_profile, master,
                                          sizeof master) != 0) {
        fprintf(stderr, _("kdp: invalid passphrase\n"));
        return 1;
    }

    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    int cur_year = tm_now.tm_year + 1900;
    int cur_month = tm_now.tm_mon + 1;

    size_t blob_cap = (size_t)o.lookback * 128;
    char *blob = malloc(blob_cap);
    if (!blob) {
        OPENSSL_cleanse(master, sizeof master);
        return 1;
    }
    blob[0] = '\0';
    size_t blob_len = 0;
    char last_pw[4096];
    char first_pw[4096];
    last_pw[0] = '\0';
    first_pw[0] = '\0';

    for (int i = 0; i < o.lookback; i++) {
        int year = cur_year;
        int month = cur_month;
        char label[32];

        if (p->include_month && p->include_year) {
            date_shift_months(&year, &month, i);
            snprintf(label, sizeof label, "%04d-%02d", year, month);
        } else if (p->include_month) {
            month = cur_month - i;
            while (month < 1) {
                month += 12;
            }
            snprintf(label, sizeof label, "%02d", month);
        } else if (p->include_year) {
            year = cur_year - i;
            snprintf(label, sizeof label, "%04d", year);
        } else {
            label[0] = '\0';
        }

        char pw[4096];
        if (kdf_generate_password_v(p->kdf_version, p->type, master, salt, p->include_year, p->include_month, year,
                                  month, p->charset, p->length, p->strategy, pw, sizeof pw) != 0) {
            fprintf(stderr, _("kdp: failed to generate password\n"));
            OPENSSL_cleanse(master, sizeof master);
            free(blob);
            return 1;
        }
        snprintf(last_pw, sizeof last_pw, "%s", pw);
        if (i == 0) {
            snprintf(first_pw, sizeof first_pw, "%s", pw);
        }

        char line[4200];
        int ln;
        if (label[0]) {
            ln = snprintf(line, sizeof line, "%s  %s\n", label, pw);
        } else {
            ln = snprintf(line, sizeof line, "%s\n", pw);
        }
        if (ln < 0 || blob_len + (size_t)ln + 1 > blob_cap) {
            size_t ncap = blob_cap * 2 + (size_t)ln + 1;
            char *nb = realloc(blob, ncap);
            if (!nb) {
                OPENSSL_cleanse(master, sizeof master);
                free(blob);
                return 1;
            }
            blob = nb;
            blob_cap = ncap;
        }
        memcpy(blob + blob_len, line, (size_t)ln);
        blob_len += (size_t)ln;
        blob[blob_len] = '\0';
        OPENSSL_cleanse(pw, sizeof pw);
    }

    OPENSSL_cleanse(master, sizeof master);

    /* Clipboard gets the most recent password without its date label. */
    char *copy_text = first_pw;

    if (!o.no_store && !o.master) {
        (void)session_add_salt(sess->user, salt);
    }

    if (o.out_console) {
        fputs(blob, stdout);
        if (blob_len == 0 || blob[blob_len - 1] != '\n') {
            fputc('\n', stdout);
        }
    }
    if (o.out_copy) {
        if (copy_to_clipboard(copy_text, 0) != 0) {
            fprintf(stderr, _("kdp: failed to copy to clipboard\n"));
            OPENSSL_cleanse(last_pw, sizeof last_pw);
            OPENSSL_cleanse(first_pw, sizeof first_pw);
            free(blob);
            return 1;
        }
    }
    if (o.out_selection) {
        if (copy_to_clipboard(copy_text, 1) != 0) {
            fprintf(stderr, _("kdp: failed to copy to primary selection\n"));
            OPENSSL_cleanse(last_pw, sizeof last_pw);
            OPENSSL_cleanse(first_pw, sizeof first_pw);
            free(blob);
            return 1;
        }
    }

    OPENSSL_cleanse(last_pw, sizeof last_pw);
    OPENSSL_cleanse(first_pw, sizeof first_pw);
    OPENSSL_cleanse(blob, blob_len);
    free(blob);
    return 0;
}

int generate_salts(const kdp_session *sess, const vault *v, char *const *salts, int nsalt,
                   const generate_opts *opts) {
    if (!sess || !v || !salts || nsalt <= 0) {
        return 1;
    }

    generate_opts o;
    if (opts) {
        o = *opts;
    } else {
        generate_opts_defaults(&o);
    }
    if (!o.out_console && !o.out_copy && !o.out_selection) {
        o.out_copy = 1;
    }

    for (int i = 0; i < nsalt; i++) {
        generate_opts one = o;
        /* Multi-salt: print all to console; clipboard/selection get the last. */
        if (i != nsalt - 1) {
            if (!one.out_console) {
                if (!one.no_store && !one.master) {
                    (void)session_add_salt(sess->user, salts[i]);
                }
                continue;
            }
            one.out_copy = 0;
            one.out_selection = 0;
            one.quiet = !one.out_console;
        }
        if (generate_one(sess, v, salts[i], &one) != 0) {
            return 1;
        }
    }
    return 0;
}

void generate_clipboard_text(const vault *v, const char *blob, char *out, size_t out_cap) {
    const vault_profile *p = vault_get_profile_const(v, v->active_profile);
    const char *start = blob;
    if (p && (p->include_year || p->include_month)) {
        const char *sep = strstr(blob, "  ");
        if (sep) {
            start = sep + 2;
        }
    }
    size_t n = strcspn(start, "\n");
    if (n >= out_cap) {
        n = out_cap - 1;
    }
    memcpy(out, start, n);
    out[n] = '\0';
}

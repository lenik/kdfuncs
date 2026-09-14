/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _XOPEN_SOURCE 700

#include "session.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

int session_dir(char *buf, size_t buflen) {
    const char *runtime = getenv("XDG_RUNTIME_DIR");
    if (runtime && runtime[0]) {
        if (snprintf(buf, buflen, "%s/kdp", runtime) >= (int)buflen) {
            return -1;
        }
    } else {
        if (snprintf(buf, buflen, "/run/user/%ld/kdp", (long)getuid()) >= (int)buflen) {
            return -1;
        }
    }
    if (mkdir(buf, 0700) != 0 && errno != EEXIST) {
        return -1;
    }
    return 0;
}

int session_path(char *buf, size_t buflen) {
    char dir[512];
    if (session_dir(dir, sizeof dir) != 0) {
        return -1;
    }
    if (snprintf(buf, buflen, "%s/session", dir) >= (int)buflen) {
        return -1;
    }
    return 0;
}

int session_load(kdp_session *sess) {
    if (!sess) {
        return -1;
    }
    memset(sess, 0, sizeof *sess);

    char path[512];
    if (session_path(path, sizeof path) != 0) {
        return -1;
    }

    FILE *f = fopen(path, "r");
    if (!f) {
        return -1;
    }

    char line[1024];
    while (fgets(line, sizeof line, f)) {
        char *nl = strchr(line, '\n');
        if (nl) {
            *nl = '\0';
        }
        if (strncmp(line, "user=", 5) == 0) {
            snprintf(sess->user, sizeof sess->user, "%s", line + 5);
        } else if (strncmp(line, "passphrase=", 11) == 0) {
            snprintf(sess->passphrase, sizeof sess->passphrase, "%s", line + 11);
        } else if (strncmp(line, "expire=", 7) == 0) {
            sess->expire = (time_t)strtoll(line + 7, NULL, 10);
        }
    }
    fclose(f);

    if (sess->user[0] == '\0') {
        return -1;
    }
    if (sess->expire != 0) {
        time_t now = time(NULL);
        if (now >= sess->expire) {
            session_clear();
            return -1;
        }
    }
    return 0;
}

int session_save(const kdp_session *sess) {
    if (!sess || sess->user[0] == '\0') {
        return -1;
    }

    char path[512];
    if (session_path(path, sizeof path) != 0) {
        return -1;
    }

    char tmp[544];
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) {
        return -1;
    }
    fprintf(f, "user=%s\n", sess->user);
    fprintf(f, "passphrase=%s\n", sess->passphrase);
    fprintf(f, "expire=%lld\n", (long long)sess->expire);
    if (fclose(f) != 0) {
        unlink(tmp);
        return -1;
    }
    if (chmod(tmp, 0600) != 0) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

int session_clear(void) {
    char path[512];
    if (session_path(path, sizeof path) != 0) {
        return -1;
    }
    unlink(path);
    return 0;
}

int parse_duration(const char *s, time_t *out_seconds) {
    if (!s || !out_seconds || !*s) {
        return -1;
    }
    char *end = NULL;
    long long v = strtoll(s, &end, 10);
    if (end == s || v < 0) {
        return -1;
    }
    if (*end == '\0') {
        *out_seconds = (time_t)v;
        return 0;
    }
    long long mul = 1;
    switch (*end) {
    case 's':
    case 'S':
        mul = 1;
        break;
    case 'm':
    case 'M':
        mul = 60;
        break;
    case 'h':
    case 'H':
        mul = 3600;
        break;
    case 'd':
    case 'D':
        mul = 86400;
        break;
    default:
        return -1;
    }
    if (end[1] != '\0') {
        return -1;
    }
    *out_seconds = (time_t)(v * mul);
    return 0;
}

int parse_expire_date(const char *s, time_t *out) {
    if (!s || !out) {
        return -1;
    }
    if (s[0] == '@') {
        *out = (time_t)strtoll(s + 1, NULL, 10);
        return 0;
    }

    struct tm tm;
    memset(&tm, 0, sizeof tm);
    tm.tm_isdst = -1;

    const char *fmts[] = {"%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d", NULL};
    for (int i = 0; fmts[i]; i++) {
        memset(&tm, 0, sizeof tm);
        tm.tm_isdst = -1;
        char *r = strptime(s, fmts[i], &tm);
        if (r && *r == '\0') {
            time_t t = mktime(&tm);
            if (t == (time_t)-1) {
                return -1;
            }
            *out = t;
            return 0;
        }
    }
    return -1;
}

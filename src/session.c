/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include "session.h"
#include "session_priv.h"

#include <openssl/crypto.h>

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MEMORY_MAX 64
static int g_memory_on;
static kdp_session g_memory[MEMORY_MAX];
static int g_nmemory;

static void memory_put(const kdp_session *sess) {
    if (!g_memory_on) {
        return;
    }
    for (int i = 0; i < g_nmemory; i++) {
        if (strcmp(g_memory[i].user, sess->user) == 0) {
            g_memory[i] = *sess;
            return;
        }
    }
    if (g_nmemory < MEMORY_MAX) {
        g_memory[g_nmemory++] = *sess;
    }
}

static void memory_drop(int i) {
    OPENSSL_cleanse(&g_memory[i], sizeof g_memory[i]);
    for (; i + 1 < g_nmemory; i++) {
        g_memory[i] = g_memory[i + 1];
    }
    g_nmemory--;
    OPENSSL_cleanse(&g_memory[g_nmemory], sizeof g_memory[0]);
}

void session_memory_enable(void) {
    g_memory_on = 1;
    kdp_session cur;
    if (session_load(&cur) == 0) {
        memory_put(&cur);
    }
    OPENSSL_cleanse(&cur, sizeof cur);
}

int session_memory_get(const char *user, kdp_session *sess) {
    if (!g_memory_on || !user || !sess) {
        return -1;
    }
    for (int i = 0; i < g_nmemory; i++) {
        if (strcmp(g_memory[i].user, user) == 0) {
            if (g_memory[i].expire && time(NULL) >= g_memory[i].expire) {
                memory_drop(i);
                return -1;
            }
            *sess = g_memory[i];
            return 0;
        }
    }
    return -1;
}

void session_memory_forget(const char *user) {
    for (int i = 0; user && i < g_nmemory; i++) {
        if (strcmp(g_memory[i].user, user) == 0) {
            memory_drop(i);
            return;
        }
    }
}

int session_memory_count(void) {
    return g_nmemory;
}

const char *session_memory_user(int i) {
    return (i >= 0 && i < g_nmemory) ? g_memory[i].user : NULL;
}

time_t session_default_expire(void) {
    const char *env = getenv("KDP_TIMEOUT");
    time_t secs = SESSION_DEFAULT_TIMEOUT;
    if (env && env[0] && parse_duration(env, &secs) != 0) {
        secs = SESSION_DEFAULT_TIMEOUT;
    }
    return secs > 0 ? time(NULL) + secs : 0;
}

FILE *session_open_private(const char *path) {
    unlink(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        return NULL;
    }
    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(path);
    }
    return f;
}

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
    FILE *f = session_open_private(tmp);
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
    memory_put(sess);
    return 0;
}

int session_clear(void) {
    while (g_nmemory > 0) {
        memory_drop(g_nmemory - 1);
    }
    char path[512];
    if (session_path(path, sizeof path) != 0) {
        return -1;
    }
    unlink(path);
    session_clear_passwords();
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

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
#include "vault.h"

#include <bas/proc/env.h>

#include <openssl/crypto.h>

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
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
    char salt_hex[33] = "", key_hex[65] = "";
    while (fgets(line, sizeof line, f)) {
        char *nl = strchr(line, '\n');
        if (nl) {
            *nl = '\0';
        }
        if (strncmp(line, "user=", 5) == 0) {
            snprintf(sess->user, sizeof sess->user, "%.*s", (int)sizeof sess->user - 1, line + 5);
        } else if (strncmp(line, "passphrase=", 11) == 0) {
            snprintf(sess->passphrase, sizeof sess->passphrase, "%.*s",
                     (int)sizeof sess->passphrase - 1, line + 11);
        } else if (strncmp(line, "salt=", 5) == 0 && strlen(line + 5) == 32) {
            memcpy(salt_hex, line + 5, 33);
        } else if (strncmp(line, "key=", 4) == 0 && strlen(line + 4) == 64) {
            memcpy(key_hex, line + 4, 65);
        } else if (strncmp(line, "expire=", 7) == 0) {
            sess->expire = (time_t)strtoll(line + 7, NULL, 10);
        }
    }
    fclose(f);
    OPENSSL_cleanse(line, sizeof line);

    if (salt_hex[0] || key_hex[0]) {
        int rc = vault_register_credential(salt_hex, key_hex, sess->passphrase,
                                           sizeof sess->passphrase);
        OPENSSL_cleanse(key_hex, sizeof key_hex);
        if (rc != 0) {
            OPENSSL_cleanse(sess, sizeof *sess);
            return -1;
        }
    }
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

static void start_expiry_watch(void);

int session_save(const kdp_session *sess) {
    if (!sess || sess->user[0] == '\0') {
        return -1;
    }

    char path[512];
    if (session_path(path, sizeof path) != 0) {
        return -1;
    }

    kdp_session saved = *sess;
    vault v;
    if (vault_load(sess->user, &v) != 0) {
        OPENSSL_cleanse(&saved, sizeof saved);
        return -1;
    }
    int rc = vault_make_credential(&v, sess->passphrase, saved.passphrase, sizeof saved.passphrase);
    vault_free(&v);
    char salt_hex[33], key_hex[65];
    if (rc != 0 || vault_split_credential(saved.passphrase, salt_hex, key_hex) != 0) {
        OPENSSL_cleanse(&saved, sizeof saved);
        return -1;
    }

    char tmp[544];
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = session_open_private(tmp);
    if (!f) {
        OPENSSL_cleanse(&saved, sizeof saved);
        OPENSSL_cleanse(key_hex, sizeof key_hex);
        return -1;
    }
    fprintf(f, "user=%s\n", saved.user);
    fprintf(f, "salt=%s\nkey=%s\n", salt_hex, key_hex);
    fprintf(f, "expire=%lld\n", (long long)saved.expire);
    OPENSSL_cleanse(key_hex, sizeof key_hex);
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
    memory_put(&saved);
    OPENSSL_cleanse(&saved, sizeof saved);
    if (sess->expire != 0) {
        start_expiry_watch();
    }
    return 0;
}

int session_clear(void) {
    while (g_nmemory > 0) {
        memory_drop(g_nmemory - 1);
    }
    vault_forget_keys();
    char path[512];
    if (session_path(path, sizeof path) != 0) {
        return -1;
    }
    unlink(path);
    session_clear_passwords();
    return 0;
}

static int g_helpers;

void session_enable_helpers(void) {
    g_helpers = 1;
}

int session_helpers_enabled(void) {
    return g_helpers;
}

int spawn_helper(const char *arg, const char *data) {
    const char *exe = self_exe();
    if (!g_helpers || !exe || !exe[0]) {
        return -1;
    }
    int fds[2];
    if (pipe(fds) != 0) {
        return -1;
    }
    if (data) {
        size_t n = strlen(data);
        if (write(fds[1], data, n) != (ssize_t)n) {
            close(fds[0]);
            close(fds[1]);
            return -1;
        }
    }
    close(fds[1]);
    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        return -1;
    }
    if (pid == 0) {
        if (setsid() < 0) {
            _exit(1);
        }
        pid_t child = fork();
        if (child != 0) {
            _exit(child < 0);
        }
        int null = open("/dev/null", O_RDWR);
        dup2(fds[0], 0);
        dup2(null, 1);
        dup2(null, 2);
        long max = sysconf(_SC_OPEN_MAX);
        for (int fd = 3; fd < (max > 0 && max < 4096 ? max : 4096); fd++) {
            close(fd);
        }
        char *args[] = {(char *)exe, (char *)arg, NULL};
        execv(exe, args);
        _exit(1);
    }
    close(fds[0]);
    int st;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : -1;
}

static int expiry_lock(void) {
    char dir[512], path[544];
    if (session_dir(dir, sizeof dir) != 0) {
        return -1;
    }
    snprintf(path, sizeof path, "%s/expire.lock", dir);
    int fd = open(path, O_RDWR | O_CREAT, 0600);
    if (fd < 0) {
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void start_expiry_watch(void) {
    if (!g_helpers) {
        return;
    }
    int fd = expiry_lock();
    if (fd < 0) {
        return; /* a watcher is already running */
    }
    close(fd);
    (void)spawn_helper("--kdp-expire", NULL);
}

int session_watch_expiry(void) {
    signal(SIGHUP, SIG_IGN);
    int fd = expiry_lock();
    if (fd < 0) {
        return 0;
    }
    char path[512];
    if (session_path(path, sizeof path) != 0) {
        return 1;
    }
    for (;;) {
        if (access(path, F_OK) != 0) {
            close(fd);
            if (access(path, F_OK) != 0 || (fd = expiry_lock()) < 0) {
                return 0;
            }
            continue;
        }
        kdp_session s;
        int ok = session_load(&s) == 0;
        time_t expire = s.expire;
        OPENSSL_cleanse(&s, sizeof s);
        vault_forget_keys();
        if (!ok || expire == 0) {
            close(fd);
            /* A new session may have been saved while the lock was held. */
            ok = session_load(&s) == 0;
            expire = s.expire;
            OPENSSL_cleanse(&s, sizeof s);
            vault_forget_keys();
            if (!ok || expire == 0 || (fd = expiry_lock()) < 0) {
                return 0;
            }
            continue;
        }
        time_t left = expire - time(NULL);
        sleep(left > 5 ? 5 : left > 0 ? (unsigned)left : 1);
    }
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

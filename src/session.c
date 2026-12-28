/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _XOPEN_SOURCE 700

#include "session.h"

#include <openssl/crypto.h>

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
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

/* Defined below; used by session_clear. */
int session_clear_passwords(void);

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

static void sanitize_fs_name(const char *in, char *out, size_t outlen) {
    size_t j = 0;
    if (!in || !out || outlen == 0) {
        return;
    }
    for (size_t i = 0; in[i] && j + 1 < outlen; i++) {
        unsigned char c = (unsigned char)in[i];
        if (isalnum(c) || c == '.' || c == '-' || c == '_' || c == '@') {
            out[j++] = (char)c;
        } else {
            out[j++] = '_';
        }
    }
    out[j] = '\0';
    if (j == 0) {
        snprintf(out, outlen, "salt");
    }
}

static int mkdir_p_under(const char *base, const char *a, const char *b) {
    char path[768];
    if (snprintf(path, sizeof path, "%s/%s", base, a) >= (int)sizeof path) {
        return -1;
    }
    if (mkdir(path, 0700) != 0 && errno != EEXIST) {
        return -1;
    }
    if (snprintf(path, sizeof path, "%s/%s/%s", base, a, b) >= (int)sizeof path) {
        return -1;
    }
    if (mkdir(path, 0700) != 0 && errno != EEXIST) {
        return -1;
    }
    return 0;
}

int session_save_password(const char *user, const char *profile, const char *salt,
                          const char *text) {
    if (!user || !user[0] || !profile || !profile[0] || !salt || !text) {
        return -1;
    }

    char dir[512];
    if (session_dir(dir, sizeof dir) != 0) {
        return -1;
    }

    char pwroot[544];
    if (snprintf(pwroot, sizeof pwroot, "%s/passwords", dir) >= (int)sizeof pwroot) {
        return -1;
    }
    if (mkdir(pwroot, 0700) != 0 && errno != EEXIST) {
        return -1;
    }

    char user_s[128], profile_s[128], salt_s[256];
    sanitize_fs_name(user, user_s, sizeof user_s);
    sanitize_fs_name(profile, profile_s, sizeof profile_s);
    sanitize_fs_name(salt, salt_s, sizeof salt_s);

    if (mkdir_p_under(pwroot, user_s, profile_s) != 0) {
        return -1;
    }

    char path[900];
    if (snprintf(path, sizeof path, "%s/%s/%s/%s", pwroot, user_s, profile_s, salt_s) >=
        (int)sizeof path) {
        return -1;
    }

    char tmp[920];
    if (snprintf(tmp, sizeof tmp, "%s.tmp", path) >= (int)sizeof tmp) {
        return -1;
    }

    FILE *f = fopen(tmp, "w");
    if (!f) {
        return -1;
    }
    fputs(text, f);
    if (text[0] && text[strlen(text) - 1] != '\n') {
        fputc('\n', f);
    }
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

static int rm_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (!d) {
            return -1;
        }
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
                continue;
            }
            char child[768];
            if (snprintf(child, sizeof child, "%s/%s", path, de->d_name) >= (int)sizeof child) {
                closedir(d);
                return -1;
            }
            if (rm_tree(child) != 0) {
                closedir(d);
                return -1;
            }
        }
        closedir(d);
        return rmdir(path);
    }
    return unlink(path);
}

int session_clear_passwords(void) {
    char dir[512];
    if (session_dir(dir, sizeof dir) != 0) {
        return -1;
    }
    char pwroot[544];
    if (snprintf(pwroot, sizeof pwroot, "%s/passwords", dir) >= (int)sizeof pwroot) {
        return -1;
    }
    int rc = rm_tree(pwroot);
    char saltsroot[544];
    if (snprintf(saltsroot, sizeof saltsroot, "%s/salts", dir) >= (int)sizeof saltsroot) {
        return -1;
    }
    if (rm_tree(saltsroot) != 0) {
        rc = -1;
    }
    return rc;
}

static int salts_add_unique(char (*salts)[256], int *n, int max, const char *name) {
    if (!name || !name[0] || *n >= max) {
        return -1;
    }
    for (int i = 0; i < *n; i++) {
        if (strcmp(salts[i], name) == 0) {
            return 0;
        }
    }
    snprintf(salts[*n], 256, "%s", name);
    (*n)++;
    return 0;
}

static int salts_scan_passwords(const char *pw_user_dir, char (*salts)[256], int max, int *n) {
    DIR *d = opendir(pw_user_dir);
    if (!d) {
        return 0;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') {
            continue;
        }
        char profdir[768];
        if (snprintf(profdir, sizeof profdir, "%s/%s", pw_user_dir, de->d_name) >=
            (int)sizeof profdir) {
            continue;
        }
        struct stat st;
        if (stat(profdir, &st) != 0 || !S_ISDIR(st.st_mode)) {
            continue;
        }
        DIR *pd = opendir(profdir);
        if (!pd) {
            continue;
        }
        struct dirent *se;
        while ((se = readdir(pd)) != NULL) {
            if (se->d_name[0] == '.') {
                continue;
            }
            char spath[900];
            if (snprintf(spath, sizeof spath, "%s/%s", profdir, se->d_name) >= (int)sizeof spath) {
                continue;
            }
            if (stat(spath, &st) != 0 || !S_ISREG(st.st_mode)) {
                continue;
            }
            salts_add_unique(salts, n, max, se->d_name);
        }
        closedir(pd);
    }
    closedir(d);
    return 0;
}

int session_load_salts(const char *user, char (*salts)[256], int max_salts, int *out_n) {
    if (!user || !user[0] || !salts || max_salts < 1 || !out_n) {
        return -1;
    }
    *out_n = 0;

    char dir[512];
    if (session_dir(dir, sizeof dir) != 0) {
        return -1;
    }

    char user_s[128];
    sanitize_fs_name(user, user_s, sizeof user_s);

    char listpath[640];
    if (snprintf(listpath, sizeof listpath, "%s/salts/%s", dir, user_s) < (int)sizeof listpath) {
        FILE *f = fopen(listpath, "r");
        if (f) {
            char line[256];
            while (fgets(line, sizeof line, f) && *out_n < max_salts) {
                char *nl = strchr(line, '\n');
                if (nl) {
                    *nl = '\0';
                }
                if (line[0]) {
                    salts_add_unique(salts, out_n, max_salts, line);
                }
            }
            fclose(f);
        }
    }

    char pwdir[640];
    if (snprintf(pwdir, sizeof pwdir, "%s/passwords/%s", dir, user_s) < (int)sizeof pwdir) {
        salts_scan_passwords(pwdir, salts, max_salts, out_n);
    }
    return 0;
}

int session_save_salts(const char *user, char (*salts)[256], int nsalts) {
    if (!user || !user[0] || !salts || nsalts < 0) {
        return -1;
    }

    char dir[512];
    if (session_dir(dir, sizeof dir) != 0) {
        return -1;
    }

    char saltsroot[544];
    if (snprintf(saltsroot, sizeof saltsroot, "%s/salts", dir) >= (int)sizeof saltsroot) {
        return -1;
    }
    if (mkdir(saltsroot, 0700) != 0 && errno != EEXIST) {
        return -1;
    }

    char user_s[128];
    sanitize_fs_name(user, user_s, sizeof user_s);

    char path[640];
    if (snprintf(path, sizeof path, "%s/%s", saltsroot, user_s) >= (int)sizeof path) {
        return -1;
    }
    char tmp[656];
    if (snprintf(tmp, sizeof tmp, "%s.tmp", path) >= (int)sizeof tmp) {
        return -1;
    }

    FILE *f = fopen(tmp, "w");
    if (!f) {
        return -1;
    }
    for (int i = 0; i < nsalts; i++) {
        if (salts[i][0]) {
            fprintf(f, "%s\n", salts[i]);
        }
    }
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

int session_remove_salt(const char *user, const char *salt) {
    if (!user || !user[0] || !salt || !salt[0]) {
        return -1;
    }
    char dir[512];
    if (session_dir(dir, sizeof dir) != 0) {
        return -1;
    }
    char user_s[128], salt_s[256];
    sanitize_fs_name(user, user_s, sizeof user_s);
    sanitize_fs_name(salt, salt_s, sizeof salt_s);

    char pwdir[640];
    if (snprintf(pwdir, sizeof pwdir, "%s/passwords/%s", dir, user_s) >= (int)sizeof pwdir) {
        return -1;
    }
    DIR *d = opendir(pwdir);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') {
                continue;
            }
            char path[1200];
            if (snprintf(path, sizeof path, "%s/%s/%s", pwdir, de->d_name, salt_s) <
                (int)sizeof path) {
                unlink(path);
            }
        }
        closedir(d);
    }

    static char salts[256][256];
    int n = 0;
    if (session_load_salts(user, salts, 256, &n) != 0) {
        return -1;
    }
    int out = 0;
    for (int i = 0; i < n; i++) {
        if (strcmp(salts[i], salt) != 0) {
            if (out != i) {
                memcpy(salts[out], salts[i], 256);
            }
            out++;
        }
    }
    return session_save_salts(user, salts, out);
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

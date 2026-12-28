/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "session.h"
#include "session_priv.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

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
            return 0;
        }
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

    FILE *f = session_open_private(tmp);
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

int session_add_salt(const char *user, const char *salt) {
    if (!user || !user[0] || !salt || !salt[0] || strpbrk(salt, "\n\r")) {
        return -1;
    }
    static char salts[SESSION_MAX_SALTS][256];
    int n = 0;
    if (session_load_salts(user, salts, SESSION_MAX_SALTS, &n) != 0) {
        return -1;
    }
    if (salts_add_unique(salts, &n, SESSION_MAX_SALTS, salt) != 0) {
        return -1;
    }
    return session_save_salts(user, salts, n);
}

int session_remove_salt(const char *user, const char *salt) {
    if (!user || !user[0] || !salt || !salt[0]) {
        return -1;
    }
    static char salts[SESSION_MAX_SALTS][256];
    int n = 0;
    if (session_load_salts(user, salts, SESSION_MAX_SALTS, &n) != 0) {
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


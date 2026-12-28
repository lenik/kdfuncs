/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "vault.h"
#include "strategy.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static void hex_encode(const unsigned char *in, size_t len, char *out) {
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = H[in[i] >> 4];
        out[i * 2 + 1] = H[in[i] & 0xf];
    }
    out[len * 2] = '\0';
}

static int hex_decode(const char *in, unsigned char *out, size_t out_len) {
    if (strlen(in) != out_len * 2) {
        return -1;
    }
    for (size_t i = 0; i < out_len; i++) {
        int hi = hex_nibble(in[i * 2]), lo = hex_nibble(in[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (unsigned char)(hi << 4 | lo);
    }
    return 0;
}

static int parse_uint(const char *s, unsigned lo, unsigned hi, unsigned *out) {
    char *end;
    if (*s < '0' || *s > '9') {
        return -1;
    }
    unsigned long n = strtoul(s, &end, 10);
    if (*end || n < lo || n > hi) {
        return -1;
    }
    *out = (unsigned)n;
    return 0;
}

static int parse_flag(const char *s, int *out) {
    unsigned n;
    if (parse_uint(s, 0, 1, &n) != 0) {
        return -1;
    }
    *out = (int)n;
    return 0;
}

/* Returns 1 if handled, 0 if unknown, -1 if invalid. */
static int parse_setting(const char *k, const char *val, profile_settings *s) {
    if (strcmp(k, "charset") == 0) {
        return charset_parse(val, &s->charset) == 0 ? 1 : -1;
    }
    if (strcmp(k, "strategy") == 0) {
        int st = strategy_parse(val);
        if (st < 0) {
            return -1;
        }
        s->strategy = st;
        return 1;
    }
    if (strcmp(k, "type") == 0) {
        return kdf_type_parse(val, &s->type) == 0 ? 1 : -1;
    }
    if (strcmp(k, "length") == 0) {
        return parse_uint(val, 1, 256, &s->length) == 0 ? 1 : -1;
    }
    if (strcmp(k, "include_year") == 0) {
        return parse_flag(val, &s->include_year) == 0 ? 1 : -1;
    }
    if (strcmp(k, "include_month") == 0) {
        return parse_flag(val, &s->include_month) == 0 ? 1 : -1;
    }
    if (strcmp(k, "kdf_version") == 0) {
        unsigned n;
        if (parse_uint(val, KDF_VERSION_LEGACY, KDF_VERSION_CURRENT, &n) != 0) {
            return -1;
        }
        s->kdf_version = (int)n;
        return 1;
    }
    return 0;
}

static void apply(vault_profile *p, const profile_settings *s) {
    p->charset = s->charset;
    p->strategy = s->strategy;
    p->type = s->type;
    p->length = s->length;
    p->include_year = s->include_year;
    p->include_month = s->include_month;
    p->kdf_version = s->kdf_version;
}

static int parse_vault_field(vault *v, const char *k, const char *val, profile_settings *legacy) {
    if (strcmp(k, "version") == 0) {
        unsigned n;
        return parse_uint(val, 1, VAULT_FORMAT_VERSION, &n);
    }
    if (strcmp(k, "wrap_salt") == 0) {
        return hex_decode(val, v->wrap_salt, sizeof v->wrap_salt);
    }
    if (strcmp(k, "has_passphrase") == 0) {
        return parse_flag(val, &v->has_passphrase);
    }
    if (strcmp(k, "verifier_nonce") == 0) {
        return hex_decode(val, v->verifier_nonce, sizeof v->verifier_nonce);
    }
    if (strcmp(k, "verifier_ct") == 0) {
        size_t hexlen = strlen(val);
        if (hexlen % 2 || hexlen / 2 > sizeof v->verifier_ct) {
            return -1;
        }
        v->verifier_ct_len = hexlen / 2;
        return hex_decode(val, v->verifier_ct, v->verifier_ct_len);
    }
    if (strcmp(k, "verifier_tag") == 0) {
        return hex_decode(val, v->verifier_tag, sizeof v->verifier_tag);
    }
    if (strcmp(k, "hint") == 0) {
        vault_set_hint(v->hint, val);
        return 0;
    }
    if (strcmp(k, "active_profile") == 0 || strcmp(k, "active_key") == 0) {
        if (strlen(val) >= sizeof v->active_profile) {
            return -1;
        }
        snprintf(v->active_profile, sizeof v->active_profile, "%s", val);
        return 0;
    }
    return parse_setting(k, val, legacy) > 0 ? 0 : -1;
}

static int parse_profile_field(vault_profile *p, const char *k, const char *val) {
    if (strcmp(k, "hint") == 0) {
        vault_set_hint(p->hint, val);
        return 0;
    }
    if (strcmp(k, "nonce") == 0) {
        return hex_decode(val, p->nonce, sizeof p->nonce);
    }
    if (strcmp(k, "tag") == 0) {
        return hex_decode(val, p->tag, sizeof p->tag);
    }
    if (strcmp(k, "ct") == 0) {
        size_t hexlen = strlen(val);
        if (p->ct || hexlen % 2 || hexlen / 2 >= VAULT_PASSWORD_MAX) {
            return -1;
        }
        p->ct_len = hexlen / 2;
        p->ct = malloc(p->ct_len ? p->ct_len : 1);
        return p->ct ? hex_decode(val, p->ct, p->ct_len) : -1;
    }
    profile_settings s;
    profile_settings_from(&s, p);
    if (parse_setting(k, val, &s) <= 0) {
        return -1;
    }
    apply(p, &s);
    return 0;
}

static vault_profile *open_section(vault *v, const char *line, const profile_settings *legacy) {
    const char *start;
    if (strncmp(line, "[profile:", 9) == 0) {
        start = line + 9;
    } else if (strncmp(line, "[key:", 5) == 0) {
        start = line + 5;
    } else {
        return NULL;
    }
    size_t n = strlen(start);
    if (n < 2 || start[n - 1] != ']' || n - 1 >= VAULT_PROFILE_NAME_MAX ||
        v->nprofiles >= VAULT_MAX_PROFILES) {
        return NULL;
    }
    char name[VAULT_PROFILE_NAME_MAX];
    memcpy(name, start, n - 1);
    name[n - 1] = '\0';
    if (vault_find_profile(v, name) >= 0) {
        return NULL;
    }
    vault_profile *p = &v->profiles[v->nprofiles++];
    memset(p, 0, sizeof *p);
    snprintf(p->name, sizeof p->name, "%s", name);
    apply(p, legacy);
    return p;
}

/* Digest a file. Returns 0, 1 if missing, -1 on error. */
static int file_digest(const char *path, unsigned char out[32]) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        return errno == ENOENT ? 1 : -1;
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
    unsigned char buf[4096];
    size_t n;
    while (ok && (n = fread(buf, 1, sizeof buf, f)) > 0) {
        ok = EVP_DigestUpdate(ctx, buf, n) == 1;
    }
    unsigned len;
    ok = ok && !ferror(f) && EVP_DigestFinal_ex(ctx, out, &len) == 1;
    EVP_MD_CTX_free(ctx);
    fclose(f);
    return ok ? 0 : -1;
}

int vault_load(const char *user, vault *v) {
    vault_init_defaults(v);

    char path[512];
    if (vault_path(user, path, sizeof path) != 0) {
        return -1;
    }
    snprintf(v->user, sizeof v->user, "%s", user);

    /* Defaults for profiles written before per-profile fields existed. */
    profile_settings legacy;
    profile_settings_defaults(&legacy);
    legacy.length = 20;
    legacy.kdf_version = KDF_VERSION_LEGACY;

    int d = file_digest(path, v->loaded);
    if (d != 0) {
        return d > 0 ? 0 : -1;
    }
    v->has_loaded = 1;
    FILE *f = fopen(path, "r");
    if (!f) {
        return -1;
    }

    char line[8192];
    vault_profile *cur = NULL;
    int bad = 0;
    while (!bad && fgets(line, sizeof line, f)) {
        char *nl = strchr(line, '\n');
        if (!nl && !feof(f)) {
            bad = 1;
            break;
        }
        if (nl) {
            *nl = '\0';
        }
        if (line[0] == '#' || line[0] == '\0') {
            continue;
        }
        if (line[0] == '[') {
            cur = open_section(v, line, &legacy);
            bad = cur == NULL;
            continue;
        }
        char *eq = strchr(line, '=');
        if (!eq) {
            bad = 1;
            break;
        }
        *eq = '\0';
        bad = (cur ? parse_profile_field(cur, line, eq + 1)
                   : parse_vault_field(v, line, eq + 1, &legacy)) != 0;
    }
    if (ferror(f)) {
        bad = 1;
    }
    fclose(f);

    if (!bad && v->has_passphrase && v->verifier_ct_len != sizeof "kdp-vault-v1") {
        bad = 1;
    }
    for (size_t i = 0; !bad && i < v->nprofiles; i++) {
        bad = v->profiles[i].ct == NULL;
    }
    if (bad) {
        vault_free(v);
        vault_init_defaults(v);
        return -1;
    }
    if (v->active_profile[0] && vault_find_profile(v, v->active_profile) < 0) {
        snprintf(v->active_profile, sizeof v->active_profile, "%s",
                 v->nprofiles ? v->profiles[0].name : "");
    }
    return 0;
}

static int make_dirs(const char *user) {
    const char *home = getenv("HOME");
    char dir[512];
    if (!home) {
        return -1;
    }
    snprintf(dir, sizeof dir, "%s/.config", home);
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
        return -1;
    }
    snprintf(dir, sizeof dir, "%s/.config/kdp", home);
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
        return -1;
    }
    if (vault_dir(user, dir, sizeof dir) != 0) {
        return -1;
    }
    return (mkdir(dir, 0700) != 0 && errno != EEXIST) ? -1 : 0;
}

static void put_hex(FILE *f, const char *key, const unsigned char *data, size_t len) {
    char hex[VAULT_PASSWORD_MAX * 2 + 1];
    hex_encode(data, len, hex);
    fprintf(f, "%s=%s\n", key, hex);
}

static int copy_file(const char *src, const char *dst) {
    char tmp[560];
    snprintf(tmp, sizeof tmp, "%s.tmp", dst);
    unlink(tmp);
    int in = open(src, O_RDONLY);
    if (in < 0) {
        return -1;
    }
    int out = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (out < 0) {
        close(in);
        return -1;
    }
    char buf[4096];
    ssize_t n;
    int rc = 0;
    while ((n = read(in, buf, sizeof buf)) > 0) {
        if (write(out, buf, (size_t)n) != n) {
            rc = -1;
            break;
        }
    }
    if (n < 0 || fsync(out) != 0) {
        rc = -1;
    }
    close(in);
    if (close(out) != 0 || rc != 0 || rename(tmp, dst) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static int save_locked(vault *v, const char *path) {
    unsigned char cur[32], next[32];
    int d = file_digest(path, cur);
    if (d < 0) {
        return -1;
    }
    if ((d == 0) != (v->has_loaded != 0) || (d == 0 && memcmp(cur, v->loaded, 32) != 0)) {
        errno = EBUSY;
        return -1;
    }
    char tmp[544];
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        return -1;
    }
    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(tmp);
        return -1;
    }

    fprintf(f, "# kdp vault\nversion=%d\n", VAULT_FORMAT_VERSION);
    put_hex(f, "wrap_salt", v->wrap_salt, sizeof v->wrap_salt);
    fprintf(f, "has_passphrase=%d\n", v->has_passphrase ? 1 : 0);
    put_hex(f, "verifier_nonce", v->verifier_nonce, sizeof v->verifier_nonce);
    put_hex(f, "verifier_ct", v->verifier_ct, v->verifier_ct_len);
    put_hex(f, "verifier_tag", v->verifier_tag, sizeof v->verifier_tag);
    fprintf(f, "active_profile=%s\n", v->active_profile);
    if (v->hint[0]) {
        fprintf(f, "hint=%s\n", v->hint);
    }

    for (size_t i = 0; i < v->nprofiles; i++) {
        const vault_profile *vp = &v->profiles[i];
        char strat[16];
        strategy_format(vp->strategy, strat, sizeof strat);
        fprintf(f, "[profile:%s]\n", vp->name);
        fprintf(f, "kdf_version=%d\n", vp->kdf_version);
        fprintf(f, "charset=%s\n", charset_name(vp->charset));
        fprintf(f, "strategy=%s\n", strat);
        fprintf(f, "type=%s\n", kdf_type_name(vp->type));
        fprintf(f, "length=%u\n", vp->length);
        fprintf(f, "include_year=%d\n", vp->include_year ? 1 : 0);
        fprintf(f, "include_month=%d\n", vp->include_month ? 1 : 0);
        if (vp->hint[0]) {
            fprintf(f, "hint=%s\n", vp->hint);
        }
        put_hex(f, "nonce", vp->nonce, sizeof vp->nonce);
        put_hex(f, "tag", vp->tag, sizeof vp->tag);
        put_hex(f, "ct", vp->ct, vp->ct_len);
    }

    int err = fflush(f) != 0 || ferror(f) || fsync(fd) != 0;
    if (fclose(f) != 0 || err || file_digest(tmp, next) != 0) {
        unlink(tmp);
        return -1;
    }
    if (d == 0) {
        if (memcmp(cur, next, 32) == 0) {
            unlink(tmp);
            return 0;
        }
        char bak[520];
        snprintf(bak, sizeof bak, "%s.bak", path);
        if (copy_file(path, bak) != 0) {
            unlink(tmp);
            return -1;
        }
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    memcpy(v->loaded, next, 32);
    v->has_loaded = 1;
    return 0;
}

int vault_save(vault *v) {
    char path[512], dir[512];
    if (vault_path(v->user, path, sizeof path) != 0 || vault_dir(v->user, dir, sizeof dir) != 0 ||
        make_dirs(v->user) != 0) {
        return -1;
    }
    int lock = open(dir, O_RDONLY);
    if (lock < 0) {
        return -1;
    }
    int rc = -1;
    if (flock(lock, LOCK_EX) == 0) {
        rc = save_locked(v, path);
    }
    close(lock);
    return rc;
}

int vault_root_dir(char *buf, size_t buflen) {
    const char *home = getenv("HOME");
    if (!home) {
        return -1;
    }
    if (snprintf(buf, buflen, "%s/.config/kdp", home) >= (int)buflen) {
        return -1;
    }
    return 0;
}

static int cmp_names(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

int vault_foreach_user(int (*cb)(const char *user, void *arg), void *arg) {
    char root[512];
    if (vault_root_dir(root, sizeof root) != 0) {
        return -1;
    }
    DIR *d = opendir(root);
    if (!d) {
        if (errno == ENOENT) {
            return 0;
        }
        return -1;
    }
    char **names = NULL;
    size_t n = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        char path[768];
        if (snprintf(path, sizeof path, "%s/%s", root, ent->d_name) >= (int)sizeof path) {
            continue;
        }
        struct stat st;
        if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) {
            continue;
        }
        char **grown = realloc(names, (n + 1) * sizeof *names);
        if (!grown) {
            break;
        }
        names = grown;
        names[n] = strdup(ent->d_name);
        if (names[n]) {
            n++;
        }
    }
    closedir(d);
    if (n > 1) {
        qsort(names, n, sizeof *names, cmp_names);
    }
    int rc = 0;
    for (size_t i = 0; i < n; i++) {
        if (rc == 0 && cb(names[i], arg) != 0) {
            rc = -1;
        }
        free(names[i]);
    }
    free(names);
    return rc;
}

/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "generate.h"
#include "session.h"
#include "vault.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
#define CHECK(c)                                                                                   \
    do {                                                                                           \
        if (!(c)) {                                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                           \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

static char salts[SESSION_MAX_SALTS][256];

static int count_salts(const char *user) {
    int n = 0;
    CHECK(session_load_salts(user, salts, SESSION_MAX_SALTS, &n) == 0);
    return n;
}

static void test_salts(void) {
    CHECK(session_save_password("u", "default", "one", "x") == 0);
    CHECK(session_save_password("u", "default", "a/b", "y") == 0);
    CHECK(count_salts("u") == 2);
    CHECK(strcmp(salts[1], "a/b") == 0);
    CHECK(session_remove_salt("u", "a/b") == 0);
    CHECK(count_salts("u") == 1);
    CHECK(session_remove_salt("u", "one") == 0);
    CHECK(count_salts("u") == 0);

    /* A stale cached password must not bring a deleted salt back. */
    char dir[512], path[700];
    CHECK(session_dir(dir, sizeof dir) == 0);
    snprintf(path, sizeof path, "%s/passwords/u/default/stale", dir);
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    if (f) {
        fclose(f);
    }
    CHECK(count_salts("u") == 0);
    session_clear();
}

static void test_vault(void) {
    vault v, w;
    CHECK(vault_load("alice", &v) == 0);
    CHECK(vault_create_user(&v, "pw", "hint") == 0);
    CHECK(vault_save(&v) == 0);
    CHECK(vault_load("alice", &w) == 0);
    CHECK(w.nprofiles == 1);
    CHECK(w.profiles[0].kdf_version == KDF_VERSION_CURRENT);
    CHECK(strcmp(w.hint, "hint") == 0);

    kdp_session s;
    memset(&s, 0, sizeof s);
    snprintf(s.user, sizeof s.user, "alice");
    snprintf(s.passphrase, sizeof s.passphrase, "pw");
    w.profiles[0].include_year = 1;
    char blob[512], copy[512];
    CHECK(generate_lookback_text(&s, &w, "site", 2, blob, sizeof blob) == 0);
    generate_clipboard_text(&w, blob, copy, sizeof copy);
    CHECK(strlen(copy) == VAULT_DEFAULT_LENGTH);
    CHECK(strncmp(strstr(blob, "  ") + 2, copy, strlen(copy)) == 0);
    vault_free(&w);

    char path[512];
    CHECK(vault_path("alice", path, sizeof path) == 0);
    struct stat st;
    CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600);

    /* Legacy vaults without kdf_version keep the v1 derivation. */
    FILE *f = fopen(path, "r+");
    CHECK(f != NULL);
    char line[2048];
    long pos = 0;
    while (f && fgets(line, sizeof line, f)) {
        if (strncmp(line, "kdf_version=", 12) == 0) {
            fseek(f, pos, SEEK_SET);
            fputc('#', f);
            break;
        }
        pos = ftell(f);
    }
    if (f) {
        fclose(f);
    }
    CHECK(vault_load("alice", &w) == 0);
    CHECK(w.profiles[0].kdf_version == KDF_VERSION_LEGACY);
    vault_free(&w);

    f = fopen(path, "a");
    if (f) {
        fputs("length=abc\n", f);
        fclose(f);
    }
    CHECK(vault_load("alice", &w) != 0);
    vault_free(&v);
    CHECK(vault_delete_user("alice") == 0);
}

int main(void) {
    char tmpl[] = "/tmp/kdp-store-XXXXXX";
    char *dir = mkdtemp(tmpl);
    if (!dir) {
        return 1;
    }
    setenv("HOME", dir, 1);
    setenv("XDG_RUNTIME_DIR", dir, 1);
    test_salts();
    test_vault();
    char cmd[128];
    snprintf(cmd, sizeof cmd, "rm -rf %s", dir);
    if (system(cmd) != 0) {
        failures++;
    }
    return failures ? 1 : 0;
}

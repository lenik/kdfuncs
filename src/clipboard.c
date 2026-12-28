/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "session.h"
#include "util.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int pipe_write(const char *cmd, const char *text) {
    FILE *f = popen(cmd, "w");
    if (!f) {
        return -1;
    }
    size_t len = strlen(text);
    int ok = (fwrite(text, 1, len, f) == len);
    int st = pclose(f);
    return (ok && st == 0) ? 0 : -1;
}

static int set_clipboard(const char *text, int primary) {
    if (getenv("WAYLAND_DISPLAY")) {
        if (pipe_write(primary ? "wl-copy --primary 2>/dev/null" : "wl-copy 2>/dev/null", text) ==
            0) {
            return 0;
        }
    }
    const char *cmd = primary ? "xclip -selection primary 2>/dev/null"
                              : "xclip -selection clipboard 2>/dev/null";
    if (pipe_write(cmd, text) == 0) {
        return 0;
    }
    cmd = primary ? "xsel --primary --input 2>/dev/null" : "xsel --clipboard --input 2>/dev/null";
    return pipe_write(cmd, text);
}

static int read_clipboard(char *buf, size_t cap, int primary) {
    const char *cmds[3] = {
        getenv("WAYLAND_DISPLAY")
            ? (primary ? "wl-paste --primary --no-newline 2>/dev/null"
                       : "wl-paste --no-newline 2>/dev/null")
            : NULL,
        primary ? "xclip -o -selection primary 2>/dev/null"
                : "xclip -o -selection clipboard 2>/dev/null",
        primary ? "xsel --primary --output 2>/dev/null" : "xsel --clipboard --output 2>/dev/null",
    };
    for (int i = 0; i < 3; i++) {
        if (!cmds[i]) {
            continue;
        }
        FILE *f = popen(cmds[i], "r");
        if (!f) {
            continue;
        }
        size_t n = fread(buf, 1, cap - 1, f);
        buf[n] = '\0';
        if (pclose(f) == 0) {
            return 0;
        }
    }
    return -1;
}

static int digest_hex(const char *text, char out[65]) {
    static const char H[] = "0123456789abcdef";
    unsigned char d[32];
    unsigned len;
    if (EVP_Digest(text, strlen(text), d, &len, EVP_sha256(), NULL) != 1) {
        return -1;
    }
    for (int i = 0; i < 32; i++) {
        out[2 * i] = H[d[i] >> 4];
        out[2 * i + 1] = H[d[i] & 15];
    }
    out[64] = '\0';
    return 0;
}

void schedule_clipboard_clear(const char *text, int primary) {
    if (!session_helpers_enabled() || !text || !text[0]) {
        return;
    }
    time_t secs = CLIPBOARD_DEFAULT_TIMEOUT;
    const char *env = getenv("KDP_CLIPBOARD_TIMEOUT");
    if (env && env[0] && parse_duration(env, &secs) != 0) {
        secs = CLIPBOARD_DEFAULT_TIMEOUT;
    }
    if (secs <= 0) {
        return;
    }
    char hash[65], data[128];
    if (digest_hex(text, hash) != 0) {
        return;
    }
    snprintf(data, sizeof data, "%lld %d %s\n", (long long)secs, primary ? 1 : 0, hash);
    (void)spawn_helper("--kdp-clipboard", data);
}

int clipboard_clear_helper(void) {
    long long secs;
    int primary;
    char want[65];
    if (scanf("%lld %d %64s", &secs, &primary, want) != 3 || secs <= 0) {
        return 1;
    }
    while (secs > 0) {
        unsigned step = secs > 3600 ? 3600 : (unsigned)secs;
        sleep(step);
        secs -= step;
    }
    char buf[8192], have[65];
    if (read_clipboard(buf, sizeof buf, primary) == 0 && digest_hex(buf, have) == 0 &&
        CRYPTO_memcmp(want, have, 64) == 0) {
        set_clipboard("", primary);
    }
    OPENSSL_cleanse(buf, sizeof buf);
    return 0;
}

int copy_to_clipboard(const char *text, int primary) {
    if (!text) {
        return -1;
    }
    if (set_clipboard(text, primary) != 0) {
        return -1;
    }
    schedule_clipboard_clear(text, primary);
    return 0;
}

/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "util.h"
#include "session.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

int read_secret(const char *prompt, char *buf, size_t buflen) {
    if (!buf || buflen == 0) {
        return -1;
    }
    buf[0] = '\0';

    if (!isatty(STDIN_FILENO)) {
        if (!fgets(buf, (int)buflen, stdin)) {
            return -1;
        }
        char *nl = strchr(buf, '\n');
        if (nl) {
            *nl = '\0';
        }
        return 0; /* empty passphrase allowed */
    }

    if (prompt) {
        fputs(prompt, stderr);
        if (prompt[0] && prompt[strlen(prompt) - 1] != ' ') {
            fputc(' ', stderr);
        }
        fflush(stderr);
    }

    struct termios oldt, newt;
    if (tcgetattr(STDIN_FILENO, &oldt) != 0) {
        return -1;
    }
    newt = oldt;
    newt.c_lflag &= (tcflag_t)~ECHO;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &newt) != 0) {
        return -1;
    }

    int rc = -1;
    if (fgets(buf, (int)buflen, stdin)) {
        char *nl = strchr(buf, '\n');
        if (nl) {
            *nl = '\0';
        }
        rc = 0; /* empty passphrase allowed */
    }

    tcsetattr(STDIN_FILENO, TCSAFLUSH, &oldt);
    fputc('\n', stderr);
    return rc;
}

int default_user(char *buf, size_t buflen) {
    kdp_session sess;
    if (session_load(&sess) == 0 && sess.user[0]) {
        snprintf(buf, buflen, "%s", sess.user);
        return 0;
    }
    const char *u = getenv("USER");
    if (u && u[0]) {
        snprintf(buf, buflen, "%s", u);
        return 0;
    }
    u = getlogin();
    if (u && u[0]) {
        snprintf(buf, buflen, "%s", u);
        return 0;
    }
    return -1;
}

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

int copy_to_clipboard(const char *text, int primary) {
    if (!text) {
        return -1;
    }

    if (getenv("WAYLAND_DISPLAY") && !primary) {
        if (pipe_write("wl-copy", text) == 0) {
            return 0;
        }
    }
    if (getenv("WAYLAND_DISPLAY") && primary) {
        /* wl-copy --primary when available */
        if (pipe_write("wl-copy --primary", text) == 0) {
            return 0;
        }
    }

    const char *cmd = primary ? "xclip -selection primary" : "xclip -selection clipboard";
    if (pipe_write(cmd, text) == 0) {
        return 0;
    }
    cmd = primary ? "xsel --primary --input" : "xsel --clipboard --input";
    return pipe_write(cmd, text);
}

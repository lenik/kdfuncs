/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "config.h"
#include "gui.h"

#include <bas/locale/i18n.h>
#include <bas/proc/env.h>

#include <stdio.h>
#include <string.h>

#ifdef HAVE_GUI
#include <dlfcn.h>

static void *open_module(void) {
    const char *exe = self_exe();
    char path[1024];
    if (exe) {
        const char *slash = strrchr(exe, '/');
        if (slash && snprintf(path, sizeof path, "%.*s/%s", (int)(slash - exe), exe,
                              GUI_MODULE_NAME) < (int)sizeof path) {
            void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
            if (h) {
                return h;
            }
        }
    }
    return dlopen(GUI_MODULE_DIR "/" GUI_MODULE_NAME, RTLD_NOW | RTLD_LOCAL);
}

int run_gui(void) {
    void *h = open_module();
    if (!h) {
        fprintf(stderr, _("kdp: cannot load GUI module: %s\n"), dlerror());
        return 1;
    }
    int (*entry)(void) = (int (*)(void))dlsym(h, "kdp_gui_main");
    if (!entry) {
        fprintf(stderr, _("kdp: cannot load GUI module: %s\n"), dlerror());
        return 1;
    }
    return entry();
}
#else
int run_gui(void) {
    fprintf(stderr, _("kdp: GUI support was not enabled at build time (need wxWidgets)\n"));
    return 1;
}
#endif

/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "gui.h"

#include <bas/locale/i18n.h>

#include <stdio.h>

int run_gui(void) {
    fprintf(stderr, _("kdp: GUI support was not enabled at build time (need wxWidgets)\n"));
    return 1;
}

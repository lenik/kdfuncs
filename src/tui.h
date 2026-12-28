/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef TUI_H
#define TUI_H

enum {
    TUI_COLOR_AUTO = 0,
    TUI_COLOR_ALWAYS = 1,
    TUI_COLOR_NEVER = 2,
};

/* Interactive ncurses UI. Returns 0 on normal quit. */
int run_tui(int color_mode);

#endif /* TUI_H */

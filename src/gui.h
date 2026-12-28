/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef GUI_H
#define GUI_H

#ifdef __cplusplus
extern "C" {
#endif

/* wxWidgets GUI with the same behavior as the TUI. Returns 0 on normal quit. */
int run_gui(void);

#ifdef __cplusplus
}
#endif

#endif /* GUI_H */

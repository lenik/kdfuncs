/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Fallback and supplementary GTK stylesheets.
 */

#pragma once

/* Used when vibe-themes-gtk is not installed. */
static const char *kFallbackCss = R"CSS(/* Vibe Themes — Tomboy (generated; do not edit by hand) */
@define-color theme_bg_color #F2F5F8;
@define-color theme_fg_color #000000;
@define-color theme_base_color #FFFFFF;
@define-color theme_text_color #000000;
@define-color theme_selected_bg_color #D0E0F1;
@define-color theme_selected_fg_color #000000;
@define-color borders #AEBDCB;
@define-color theme_unfocused_bg_color #E9EDF1;
@define-color theme_unfocused_fg_color #000000;
@define-color insensitive_bg_color #EBEFE7;
@define-color insensitive_fg_color #536F3E;
@define-color accent_color #1E6BB8;

window,
.background {
  background-color: @theme_bg_color;
  color: @theme_fg_color;
}

headerbar,
.titlebar {
  background-color: @theme_unfocused_bg_color;
  color: @theme_fg_color;
  border-bottom-color: @borders;
}

notebook > header,
notebook tab {
  background-color: @insensitive_bg_color;
  color: @insensitive_fg_color;
}

notebook tab:checked {
  background-color: @theme_base_color;
  color: @theme_fg_color;
}

entry,
textview,
textview text {
  background-color: @theme_base_color;
  color: @theme_text_color;
  caret-color: @accent_color;
}

*:selected,
entry:selected,
textview text:selected {
  background-color: @theme_selected_bg_color;
  color: @theme_selected_fg_color;
}

button {
  background-color: @theme_unfocused_bg_color;
  color: @theme_fg_color;
  border-color: @borders;
}

button:hover {
  background-color: @theme_selected_bg_color;
}

button:active,
button.suggested-action {
  background-color: @accent_color;
  color: @theme_base_color;
}

scrollbar slider {
  background-color: @borders;
}

separator {
  background-color: @borders;
}

tooltip {
  background-color: @theme_unfocused_bg_color;
  color: @theme_fg_color;
  border-color: @borders;
}

treeview,
list,
listview {
  background-color: @theme_base_color;
  color: @theme_text_color;
}

treeview:selected,
list row:selected {
  background-color: @theme_selected_bg_color;
  color: @theme_selected_fg_color;
}

menubar,
menu,
popover {
  background-color: @theme_unfocused_bg_color;
  color: @theme_fg_color;
  border-color: @borders;
}

menuitem:hover,
modelbutton:hover {
  background-color: @theme_selected_bg_color;
}
)CSS";

/* Extra rules so widgets the generated theme leaves out follow its palette. */
static const char *kExtraCss = R"CSS(
button, entry, spinbutton, combobox button, toolbar, menubar, statusbar,
scrollbar, scrollbar trough, check, radio, tooltip, tooltip.background, menu, menuitem {
  background-image: none;
  box-shadow: none;
  text-shadow: none;
}
dialog, messagedialog, messagedialog .dialog-action-area, .background {
  background-color: @theme_bg_color;
  color: @theme_fg_color;
}
label, checkbutton, radiobutton {
  color: @theme_fg_color;
}
entry selection, textview text selection {
  background-color: @theme_selected_bg_color;
  color: @theme_selected_fg_color;
}
entry, spinbutton, combobox {
  background-color: @theme_base_color;
  color: @theme_text_color;
  border-color: @borders;
}
spinbutton entry {
  border: none;
}
button label, combobox button label, spinbutton button label {
  color: inherit;
}
button:disabled, entry:disabled, label:disabled, checkbutton:disabled label {
  color: @insensitive_fg_color;
}
button:disabled, entry:disabled {
  background-color: @insensitive_bg_color;
}
button.suggested-action, button.suggested-action label {
  color: @theme_base_color;
}
check, radio {
  background-color: @theme_base_color;
  border-color: @borders;
  color: @theme_text_color;
}
check:checked, radio:checked, check:indeterminate {
  background-color: @accent_color;
  border-color: @accent_color;
  color: @theme_base_color;
}
scrollbar, scrollbar trough {
  background-color: @theme_bg_color;
  border-color: @theme_bg_color;
}
menu, .menu, .context-menu {
  background-color: @theme_unfocused_bg_color;
  color: @theme_fg_color;
  border-color: @borders;
}
menuitem, menuitem arrow {
  color: @theme_fg_color;
}
menuitem:hover {
  background-color: @theme_selected_bg_color;
  color: @theme_selected_fg_color;
}
menuitem:disabled {
  color: @insensitive_fg_color;
}
tooltip, tooltip.background {
  background-color: @theme_unfocused_bg_color;
  color: @theme_fg_color;
}
tooltip label, tooltip.background label {
  color: @theme_fg_color;
}
)CSS";

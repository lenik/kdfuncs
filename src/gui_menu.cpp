/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * GUI context, theme, and language menus.
 */

#include "gui_priv.h"

static void MenuItem(wxMenu &menu, const char *icon, const wxString &label,
                     std::function<void()> fn, bool enabled = true) {
    auto *item = new wxMenuItem(&menu, wxID_ANY, label);
    item->SetBitmap(wxBitmapBundle(Icon(icon, 16, T().ink)));
    menu.Append(item);
    item->Enable(enabled);
    menu.Bind(wxEVT_MENU, [fn](wxCommandEvent &) { wxTheApp->CallAfter(fn); }, item->GetId());
}

void KdpFrame::UserMenu(const std::string &user) {
    wxMenu m;
    MenuItem(m, "lock-open", U(_("Unlock")), [this, user] {
        Session s;
        if (EnsureSession(user, s.get())) {
            SetStatusMsg(wxString::Format(U(_("active: %s")), U(user)));
        }
    });
    MenuItem(m, "pencil", U(_("Edit hint")), [this, user] { EditUser(user); });
    MenuItem(m, "folder-plus", U(_("New profile")), [this, user] {
        SelectUser(user);
        AddProfile();
    });
    m.AppendSeparator();
    MenuItem(m, "trash", U(_("Remove user")), [this, user] { RemoveUser(user); });
    PopupMenu(&m);
}

void KdpFrame::ProfileMenu(const std::string &profile) {
    wxMenu m;
    MenuItem(m, "pencil", U(_("Edit profile")), [this, profile] { EditProfile(profile); });
    m.AppendSeparator();
    MenuItem(m, "trash", U(_("Remove profile")),
             [this, profile] { RemoveProfile(profile); });
    PopupMenu(&m);
}

void KdpFrame::SaltMenu(int idx) {
    wxMenu m;
    MenuItem(m, "copy", U(_("Copy password")), [this, idx] { CopySalt(idx); },
             ActiveProfile() != nullptr);
    MenuItem(m, show_passwords_ ? "eye-off" : "eye",
             show_passwords_ ? U(_("Hide passwords")) : U(_("Show passwords")),
             [this] { ToggleShow(); }, ActiveProfile() != nullptr);
    m.AppendSeparator();
    MenuItem(m, "trash", U(_("Remove salt")), [this, idx] { RemoveSalt(idx); });
    PopupMenu(&m);
}

static void RadioItem(wxMenu &menu, const wxString &label, bool on, std::function<void()> fn) {
    wxMenuItem *item = menu.AppendCheckItem(wxID_ANY, label);
    item->Check(on);
    menu.Bind(wxEVT_MENU, [fn](wxCommandEvent &) { wxTheApp->CallAfter(fn); }, item->GetId());
}

static void SubMenu(wxMenu &menu, wxMenu *sub, const char *icon, const wxString &label) {
    auto *item = new wxMenuItem(&menu, wxID_ANY, label, wxEmptyString, wxITEM_NORMAL, sub);
    item->SetBitmap(wxBitmapBundle(Icon(icon, 16, T().ink)));
    menu.Append(item);
}

void KdpFrame::ChooseTheme() {
    static const char *icons[THEME_GROUPS] = {"user-heart", "sparkles", "confetti", "flag"};
    wxMenu m;
    for (int g = 0; g < THEME_GROUPS; g++) {
        auto group = (ThemeGroup)g;
        auto *gm = new wxMenu();
        for (int dark = 0; dark < 2; dark++) {
            auto *sub = new wxMenu();
            bool current = false;
            for (const Theme &t : Themes()) {
                if (t.group != group || t.dark != (dark == 1)) {
                    continue;
                }
                std::string id = t.id;
                bool on = id == T().id;
                current = current || on;
                RadioItem(*sub, wxControl::EscapeMnemonics(ThemeLabel(t)), on, [this, id] {
                    SetTheme(id);
                    PrefSet("theme", id);
                    Build();
                    ApplyFilter();
                });
            }
            if (sub->GetMenuItemCount() == 0) {
                delete sub;
                continue;
            }
            wxString label = U(dark ? _("Dark") : _("Light"));
            SubMenu(*gm, sub, dark ? "moon" : "sun", current ? label + U(" •") : label);
        }
        if (gm->GetMenuItemCount() == 0) {
            delete gm;
            continue;
        }
        wxString label = ThemeGroupLabel(group);
        SubMenu(m, gm, icons[g], T().group == group ? label + U(" •") : label);
    }
    if (Themes().size() == 1) {
        m.AppendSeparator();
        m.Append(wxID_ANY, U(_("Install vibe-themes-gtk for more themes")))->Enable(false);
    }
    PopupMenu(&m);
}

void KdpFrame::ChooseLocale() {
    wxMenu m;
    auto pick = [this](const std::string &id) {
        return [this, id] {
            SetLocale(id);
            PrefSet("locale", id);
            Build();
            ApplyFilter();
        };
    };
    RadioItem(m, U(_("System default")), CurrentLocale().empty(), pick(""));
    for (const Locale &l : Locales()) {
        RadioItem(m, U(l.name), CurrentLocale() == l.id, pick(l.id));
    }
    PopupMenu(&m);
}

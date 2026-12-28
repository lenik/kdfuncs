/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * GUI dialogs.
 */

#include "gui_priv.h"

static const charset_id GUI_CHARSETS[] = {CHARSET_BASE32, CHARSET_BIP39,  CHARSET_BASE58,
                                          CHARSET_BASE62, CHARSET_BASE85, CHARSET_OWASP95};

wxDialog *MakeDialog(wxWindow *parent, const wxString &title, const char *icon,
                     wxBoxSizer **body) {
    auto *dlg = new wxDialog(parent, wxID_ANY, title, wxDefaultPosition, wxDefaultSize,
                             wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER);
    StyleDialog(dlg);
    auto *top = new wxBoxSizer(wxVERTICAL);
    auto *head = new wxBoxSizer(wxHORIZONTAL);
    head->Add(new wxStaticBitmap(dlg, wxID_ANY, Icon(icon, 28, T().accent)), 0,
              wxALIGN_CENTER_VERTICAL | wxRIGHT, 12);
    auto *label = new wxStaticText(dlg, wxID_ANY, wxControl::EscapeMnemonics(title));
    wxFont f = label->GetFont();
    f.SetFractionalPointSize(f.GetFractionalPointSize() * 1.2);
    label->SetFont(f.Bold());
    head->Add(label, 1, wxALIGN_CENTER_VERTICAL);
    top->Add(head, 0, wxEXPAND | wxALL, 16);
    *body = new wxBoxSizer(wxVERTICAL);
    top->Add(*body, 1, wxEXPAND | wxLEFT | wxRIGHT, 16);
    dlg->SetSizer(top);
    return dlg;
}

void FinishDialog(wxDialog *dlg, wxBoxSizer *body, const wxString &ok) {
    (void)body;
    wxSizer *top = dlg->GetSizer();
    wxSizer *buttons;
    if (ok.empty()) {
        buttons = dlg->CreateStdDialogButtonSizer(wxCLOSE);
        dlg->FindWindow(wxID_CLOSE)->SetLabel(U(_("Close")));
        dlg->SetEscapeId(wxID_CLOSE);
        dlg->Bind(wxEVT_BUTTON, [dlg](wxCommandEvent &) { dlg->EndModal(wxID_CLOSE); },
                  wxID_CLOSE);
    } else {
        buttons = dlg->CreateStdDialogButtonSizer(wxOK | wxCANCEL);
        dlg->FindWindow(wxID_OK)->SetLabel(ok);
        dlg->FindWindow(wxID_CANCEL)->SetLabel(U(_("Cancel")));
    }
    top->Add(buttons, 0, wxEXPAND | wxALL, 14);
    StyleDialog(dlg);
    dlg->SetSizerAndFit(top);
    dlg->CentreOnParent();
}

void AddRow(wxDialog *dlg, wxFlexGridSizer *grid, const wxString &label, wxWindow *w) {
    grid->Add(new wxStaticText(dlg, wxID_ANY, label), 0, wxALIGN_CENTER_VERTICAL);
    grid->Add(w, 1, wxEXPAND);
}

wxTextCtrl *AddField(wxDialog *dlg, wxFlexGridSizer *grid, const wxString &label,
                     const wxString &value, long style) {
    auto *t = new wxTextCtrl(dlg, wxID_ANY, value, wxDefaultPosition, wxSize(260, -1), style);
    AddRow(dlg, grid, label, t);
    return t;
}

static wxFlexGridSizer *Grid(wxBoxSizer *body) {
    auto *g = new wxFlexGridSizer(2, 8, 12);
    g->AddGrowableCol(1);
    body->Add(g, 0, wxEXPAND);
    return g;
}

static void Error(wxWindow *parent, const wxString &msg) {
    wxMessageBox(msg, "kdp", wxOK | wxICON_ERROR, parent);
}

static void Note(wxDialog *dlg, wxBoxSizer *body, const char *icon, const wxString &text) {
    auto *row = new wxBoxSizer(wxHORIZONTAL);
    wxColour fg = T().ink;
    row->Add(new wxStaticBitmap(dlg, wxID_ANY, Icon(icon, 16, fg)), 0,
             wxALIGN_CENTER_VERTICAL | wxRIGHT, 8);
    auto *l = new wxStaticText(dlg, wxID_ANY, wxControl::EscapeMnemonics(text));
    l->Wrap(360);
    row->Add(l, 1, wxALIGN_CENTER_VERTICAL);
    body->Add(row, 0, wxEXPAND | wxBOTTOM, 12);
}

bool KdpFrame::AskSecret(const wxString &title, const wxString &prompt, const std::string &hint,
                         std::string *out) {
    wxBoxSizer *body;
    std::unique_ptr<wxDialog> dlg(MakeDialog(this, title, "lock", &body));
    body->Add(new wxStaticText(dlg.get(), wxID_ANY, wxControl::EscapeMnemonics(prompt)), 0, wxEXPAND | wxBOTTOM, 8);
    auto *field = new wxTextCtrl(dlg.get(), wxID_ANY, wxEmptyString, wxDefaultPosition,
                                 wxSize(320, -1), wxTE_PASSWORD);
    body->Add(field, 0, wxEXPAND | wxBOTTOM, 10);
    if (!hint.empty()) {
        Note(dlg.get(), body, "message-circle", U(_("Hint")) + ": " + U(hint));
    }
    FinishDialog(dlg.get(), body, U(_("OK")));
    field->SetFocus();
    if (dlg->ShowModal() != wxID_OK) {
        return false;
    }
    *out = S(field->GetValue());
    field->Clear();
    return true;
}

bool KdpFrame::ConfirmRemove(const std::string &what) {
    char buf[256];
    snprintf(buf, sizeof buf, _("Remove %s?"), what.c_str());
    wxBoxSizer *body;
    std::unique_ptr<wxDialog> dlg(MakeDialog(this, U(_("Remove")), "alert-triangle", &body));
    auto *l = new wxStaticText(dlg.get(), wxID_ANY, wxControl::EscapeMnemonics(U(buf)));
    l->Wrap(320);
    body->Add(l, 0, wxEXPAND);
    body->SetMinSize(wxSize(300, -1));
    FinishDialog(dlg.get(), body, U(_("Remove")));
    dlg->SetAffirmativeId(wxID_NONE);
    auto *cancel = static_cast<wxButton *>(dlg->FindWindow(wxID_CANCEL));
    cancel->SetDefault();
    cancel->SetFocus();
    dlg->Bind(wxEVT_BUTTON, [&dlg](wxCommandEvent &) { dlg->EndModal(wxID_OK); }, wxID_OK);
    if (dlg->ShowModal() != wxID_OK) {
        SetStatusMsg(U(_("cancelled")));
        return false;
    }
    return true;
}

void KdpFrame::AddNewUser() {
    wxBoxSizer *body;
    std::unique_ptr<wxDialog> dlg(MakeDialog(this, U(_("New user")), "user-plus", &body));
    auto *g = Grid(body);
    auto *name = AddField(dlg.get(), g, U(_("User name")));
    auto *pp = AddField(dlg.get(), g, U(_("Passphrase")), wxEmptyString, wxTE_PASSWORD);
    auto *pp2 = AddField(dlg.get(), g, U(_("Confirm")), wxEmptyString, wxTE_PASSWORD);
    auto *hint = AddField(dlg.get(), g, U(_("Hint (optional)")));
    FinishDialog(dlg.get(), body, U(_("Create")));
    name->SetFocus();
    for (;;) {
        if (dlg->ShowModal() != wxID_OK) {
            SetStatusMsg(U(_("cancelled")));
            return;
        }
        std::string user = S(name->GetValue().Trim().Trim(false));
        if (!vault_valid_user(user.c_str())) {
            Error(dlg.get(), U(_("invalid user name")));
            continue;
        }
        if (pp->GetValue() != pp2->GetValue()) {
            Error(dlg.get(), U(_("entries do not match")));
            continue;
        }
        vault v;
        if (vault_load(user.c_str(), &v) != 0) {
            Error(dlg.get(), U(_("failed to load vault")));
            continue;
        }
        if (v.has_passphrase) {
            vault_free(&v);
            Error(dlg.get(), U(_("user already exists")));
            continue;
        }
        std::string pass = S(pp->GetValue());
        wxBusyCursor busy;
        if (vault_create_user(&v, pass.c_str(), S(hint->GetValue()).c_str()) != 0 ||
            vault_save(&v) != 0) {
            vault_free(&v);
            Wipe(pass);
            Error(dlg.get(), U(_("failed to create user")));
            continue;
        }
        vault_free(&v);
        Session sess;
        snprintf(sess->user, sizeof sess->user, "%s", user.c_str());
        snprintf(sess->passphrase, sizeof sess->passphrase, "%s", pass.c_str());
        Wipe(pass);
        sess->expire = session_default_expire();
        session_save(sess.get());
        active_user_ = user;
        active_profile_ = VAULT_DEFAULT_PROFILE;
        selected_.clear();
        entry_->ChangeValue(wxEmptyString);
        RefreshAll();
        SetStatusMsg(U(_("user created")));
        return;
    }
}

void KdpFrame::EditUser(const std::string &user) {
    Session sess;
    if (!EnsureSession(user, sess.get())) {
        return;
    }
    vault v;
    if (vault_load(user.c_str(), &v) != 0) {
        SetStatusMsg(U(_("failed to load vault")), true);
        return;
    }
    wxBoxSizer *body;
    std::unique_ptr<wxDialog> dlg(MakeDialog(this, U(user), "user", &body));
    auto *hint = AddField(dlg.get(), Grid(body), U(_("Hint (optional)")), U(v.hint));
    FinishDialog(dlg.get(), body, U(_("Save")));
    hint->SetFocus();
    if (dlg->ShowModal() == wxID_OK) {
        vault_set_hint(v.hint, S(hint->GetValue()).c_str());
        bool ok = vault_save(&v) == 0;
        SetStatusMsg(U(ok ? _("user saved") : _("failed to save vault")), !ok);
    } else {
        SetStatusMsg(U(_("edit cancelled")));
    }
    vault_free(&v);
    LoadUsers();
    RebuildSidebar();
}

bool KdpFrame::ProfileDialog(const wxString &title, bool creating, std::string *name,
                             profile_settings *settings, std::string *password,
                             bool *set_password, std::string *hint) {
    wxBoxSizer *body;
    std::unique_ptr<wxDialog> dlg(
        MakeDialog(this, title, creating ? "folder-plus" : "settings", &body));
    wxDialog *d = dlg.get();
    auto *g = Grid(body);

    wxTextCtrl *nm = nullptr;
    if (creating) {
        nm = AddField(d, g, U(_("Profile name")));
    }
    auto *cs = new wxChoice(d, wxID_ANY);
    for (int i = 0; i < 6; i++) {
        cs->Append(U(charset_name(GUI_CHARSETS[i])));
        if (GUI_CHARSETS[i] == settings->charset) {
            cs->SetSelection(i);
        }
    }
    AddRow(d, g, U(_("Charset")), cs);
    auto *ty = new wxChoice(d, wxID_ANY);
    ty->Append("pbkdf2");
    ty->Append("argon2");
    ty->SetSelection(settings->type == KDF_ARGON2 ? 1 : 0);
    AddRow(d, g, U(_("KDF")), ty);
    auto *len = new wxSpinCtrl(d, wxID_ANY, wxEmptyString, wxDefaultPosition, wxDefaultSize,
                               wxSP_ARROW_KEYS, 1, 256, (int)settings->length);
    AddRow(d, g, U(_("Length")), len);

    auto check = [d](const char *label, bool on) {
        auto *c = new wxCheckBox(d, wxID_ANY, U(label));
        c->SetValue(on);
        return c;
    };
    auto *dates = new wxBoxSizer(wxHORIZONTAL);
    auto *yr = check(_("Year (@YYYY)"), settings->include_year);
    auto *mo = check(_("Month (@MM)"), settings->include_month);
    dates->Add(yr, 0, wxRIGHT, 16);
    dates->Add(mo);
    g->Add(new wxStaticText(d, wxID_ANY, U(_("Date tag"))), 0, wxALIGN_CENTER_VERTICAL);
    g->Add(dates);

    const int flags[] = {STRAT_ALNUM, STRAT_ALPHA, STRAT_UPPER, STRAT_NUMBER, STRAT_PUNCT};
    const char *flabels[] = {_("Uppercase and digit"), _("Letter"), _("Uppercase"), _("Digit"),
                             _("Punctuation")};
    auto *sg = new wxFlexGridSizer(2, 6, 16);
    wxCheckBox *st[5];
    for (int i = 0; i < 5; i++) {
        st[i] = check(flabels[i], (settings->strategy & flags[i]) != 0);
        sg->Add(st[i]);
    }
    g->Add(new wxStaticText(d, wxID_ANY, U(_("Must contain"))));
    g->Add(sg);

    wxCheckBox *chg = nullptr;
    if (!creating) {
        chg = check(_("Change master password"), false);
        g->AddSpacer(0);
        g->Add(chg);
    }
    auto *pw = AddField(d, g, U(_("Master password")), wxEmptyString, wxTE_PASSWORD);
    auto *pw2 = AddField(d, g, U(_("Confirm")), wxEmptyString, wxTE_PASSWORD);
    if (chg) {
        pw->Enable(false);
        pw2->Enable(false);
        chg->Bind(wxEVT_CHECKBOX, [pw, pw2](wxCommandEvent &e) {
            pw->Enable(e.IsChecked());
            pw2->Enable(e.IsChecked());
            e.Skip();
        });
    }
    auto *hn = AddField(d, g, U(_("Hint (optional)")), U(*hint));
    FinishDialog(d, body, creating ? U(_("Create")) : U(_("Save")));
    if (nm) {
        nm->SetFocus();
    }

    for (;;) {
        if (d->ShowModal() != wxID_OK) {
            SetStatusMsg(U(creating ? _("cancelled") : _("edit cancelled")));
            return false;
        }
        if (nm) {
            std::string n = S(nm->GetValue().Trim().Trim(false));
            if (n.empty() || n.size() >= VAULT_PROFILE_NAME_MAX ||
                n.find_first_of("]\n\r") != std::string::npos) {
                Error(d, U(_("invalid profile name")));
                continue;
            }
            const UserInfo *u = FindUser(active_user_);
            bool dup = u && std::any_of(u->profiles.begin(), u->profiles.end(),
                                        [&](const UserInfo::Profile &p) { return p.name == n; });
            if (dup) {
                Error(d, U(_("profile already exists")));
                continue;
            }
            *name = n;
        }
        settings->charset = GUI_CHARSETS[cs->GetSelection() < 0 ? 4 : cs->GetSelection()];
        settings->type = ty->GetSelection() == 1 ? KDF_ARGON2 : KDF_PBKDF2;
        settings->length = (unsigned)len->GetValue();
        settings->include_year = yr->GetValue();
        settings->include_month = mo->GetValue();
        settings->strategy = 0;
        for (int i = 0; i < 5; i++) {
            if (st[i]->GetValue()) {
                settings->strategy |= flags[i];
            }
        }
        bool setpw = creating || chg->GetValue();
        if (setpw && pw->GetValue() != pw2->GetValue()) {
            Error(d, U(_("entries do not match")));
            continue;
        }
        char err[256];
        if (profile_settings_check(settings, err, sizeof err) != 0) {
            Error(d, U(err));
            continue;
        }
        *set_password = setpw;
        *password = setpw ? S(pw->GetValue()) : "";
        *hint = S(hn->GetValue());
        return true;
    }
}

void KdpFrame::AddProfile() {
    std::string user = active_user_;
    if (user.empty()) {
        SetStatusMsg(U(_("select a user first")), true);
        return;
    }
    Session sess;
    if (!EnsureSession(user, sess.get())) {
        return;
    }
    profile_settings settings;
    profile_settings_defaults(&settings);
    std::string name, pw, hint;
    bool setpw = true;
    if (!ProfileDialog(U(_("New profile")), true, &name, &settings, &pw, &setpw, &hint)) {
        return;
    }
    vault v;
    if (vault_load(user.c_str(), &v) != 0) {
        Wipe(pw);
        SetStatusMsg(U(_("failed to load vault")), true);
        return;
    }
    int rc = vault_add_profile(&v, sess->passphrase, name.c_str(), &settings, pw.c_str());
    Wipe(pw);
    if (rc != 0) {
        vault_free(&v);
        SetStatusMsg(U(_("failed to add profile")), true);
        return;
    }
    vault_set_hint(vault_get_profile(&v, name.c_str())->hint, hint.c_str());
    snprintf(v.active_profile, sizeof v.active_profile, "%s", name.c_str());
    rc = vault_save(&v);
    vault_free(&v);
    if (rc != 0) {
        SetStatusMsg(U(_("failed to save vault")), true);
        return;
    }
    active_profile_ = name;
    RefreshAll();
    SetStatusMsg(U(_("profile added")));
}

void KdpFrame::EditProfile(const std::string &profile) {
    std::string user = active_user_, name = profile;
    if (user.empty() || name.empty()) {
        SetStatusMsg(U(_("select a profile to edit")), true);
        return;
    }
    Session sess;
    if (!EnsureSession(user, sess.get())) {
        return;
    }
    vault v;
    if (vault_load(user.c_str(), &v) != 0) {
        SetStatusMsg(U(_("failed to load vault")), true);
        return;
    }
    const vault_profile *cur = vault_get_profile_const(&v, name.c_str());
    if (!cur) {
        vault_free(&v);
        SetStatusMsg(U(_("profile not found")), true);
        return;
    }
    profile_settings settings;
    profile_settings_from(&settings, cur);
    std::string hint = cur->hint, pw;
    bool setpw = false;
    vault_free(&v);
    if (!ProfileDialog(U(_("Edit profile")) + ": " + U(name), false, &name, &settings, &pw,
                       &setpw, &hint)) {
        return;
    }
    if (vault_load(user.c_str(), &v) != 0) {
        Wipe(pw);
        SetStatusMsg(U(_("failed to load vault")), true);
        return;
    }
    int rc = vault_update_profile(&v, sess->passphrase, name.c_str(), &settings,
                                  setpw ? pw.c_str() : nullptr);
    Wipe(pw);
    if (rc != 0) {
        vault_free(&v);
        SetStatusMsg(U(_("failed to update profile")), true);
        return;
    }
    vault_set_hint(vault_get_profile(&v, name.c_str())->hint, hint.c_str());
    rc = vault_save(&v);
    vault_free(&v);
    if (rc != 0) {
        SetStatusMsg(U(_("failed to save vault")), true);
        return;
    }
    RefreshAll();
    SetStatusMsg(U(_("profile saved")));
}

void KdpFrame::ChooseLookback() {
    const UserInfo::Profile *p = ActiveProfile();
    if (!p || !p->dated) {
        SetStatusMsg(U(_("Lookback needs a profile with a year or month tag")), true);
        return;
    }
    wxBoxSizer *body;
    std::unique_ptr<wxDialog> dlg(MakeDialog(this, U(_("Lookback")), "history", &body));
    Note(dlg.get(), body, "calendar", U(_("Number of results for year/month profiles")));
    auto *spin = new wxSpinCtrl(dlg.get(), wxID_ANY, wxEmptyString, wxDefaultPosition,
                                wxDefaultSize, wxSP_ARROW_KEYS, 1, 120, lookback_);
    body->Add(spin, 0, wxEXPAND);
    FinishDialog(dlg.get(), body, U(_("OK")));
    spin->SetFocus();
    if (dlg->ShowModal() != wxID_OK) {
        return;
    }
    lookback_ = spin->GetValue();
    LoadSalts();
    SetStatusMsg(wxString::Format(U(_("lookback N=%d")), lookback_));
}

void KdpFrame::ShowKeys() {
    wxBoxSizer *body;
    std::unique_ptr<wxDialog> dlg(MakeDialog(this, U(_("Keyboard shortcuts")), "keyboard", &body));
    auto *g = new wxFlexGridSizer(2, 6, 24);
    const std::pair<const char *, const char *> keys[] = {
        {"Ctrl+N", _("New user")},
        {"Ctrl+Shift+N", _("New profile")},
        {"Ctrl+E", _("Edit profile")},
        {"Ctrl+F", _("Search or add a salt")},
        {"Enter", _("Add salt / copy password")},
        {"Ctrl+G", _("Copy password")},
        {"Ctrl+H", _("Show or hide passwords")},
        {"Ctrl+B", _("Lookback")},
        {"Ctrl+T", _("Toggle grid and list")},
        {"Ctrl+ +/-", _("Zoom")},
        {"Delete", _("Remove salt")},
        {"Ctrl+R", _("Reload")},
        {"Ctrl+L", _("Log out")},
        {"Ctrl+Q", _("Exit")},
    };
    for (const auto &k : keys) {
        auto *key = new wxStaticText(dlg.get(), wxID_ANY, k.first);
        key->SetFont(key->GetFont().Bold());
        g->Add(key);
        g->Add(new wxStaticText(dlg.get(), wxID_ANY, U(k.second)));
    }
    body->Add(g, 0, wxEXPAND);
    FinishDialog(dlg.get(), body, wxEmptyString);
    dlg->ShowModal();
}

void KdpFrame::ShowAbout() {
    wxBoxSizer *body;
    std::unique_ptr<wxDialog> dlg(MakeDialog(this, "kdp " PROJECT_VERSION, "shield-lock", &body));
    auto *l = new wxStaticText(dlg.get(), wxID_ANY,
                               U(_("Key-derived password manager")) + "\n\n" +
                                   wxString::Format("Copyright (C) %d %s\n", PROJECT_YEAR,
                                                    PROJECT_AUTHOR) +
                                   "AGPL-3.0-or-later\n\n" +
                                   U(_("Icons: Tabler Icons (MIT)")));
    body->Add(l, 0, wxEXPAND);
    body->SetMinSize(wxSize(300, -1));
    FinishDialog(dlg.get(), body, wxEmptyString);
    dlg->ShowModal();
}

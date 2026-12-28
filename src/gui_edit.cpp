/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * wxWidgets GUI mirroring the kdp TUI.
 */

#include "gui_priv.h"

static const charset_id GUI_CHARSETS[] = {CHARSET_BASE32, CHARSET_BIP39,  CHARSET_BASE58,
                                          CHARSET_BASE62, CHARSET_BASE85, CHARSET_OWASP95};

void KdpFrame::EditProfile() {
    NodeData *n = SelectedNode();
    if (n && n->kind == NODE_USER) {
        std::string user = n->user;
        kdp_session sess;
        if (!EnsureSession(user, &sess)) {
            return;
        }
        vault v;
        if (vault_load(user.c_str(), &v) != 0) {
            SetStatusMsg(wxString::FromUTF8(_("failed to load vault")));
            return;
        }
        wxTextEntryDialog dlg(this, wxString::FromUTF8(_("Hint (optional):")),
                              wxString::FromUTF8(user.c_str()), wxString::FromUTF8(v.hint));
        if (dlg.ShowModal() == wxID_OK) {
            vault_set_hint(v.hint, dlg.GetValue().utf8_str());
            SetStatusMsg(wxString::FromUTF8(vault_save(&v) == 0 ? _("user saved")
                                                                : _("failed to save vault")));
        } else {
            SetStatusMsg(wxString::FromUTF8(_("edit cancelled")));
        }
        vault_free(&v);
        ReloadTree();
        return;
    }
    std::string user = (n && n->kind == NODE_PROFILE) ? n->user : active_user_;
    std::string profile = (n && n->kind == NODE_PROFILE) ? n->profile : active_profile_;
    if (user.empty() || profile.empty()) {
        SetStatusMsg(wxString::FromUTF8(_("select a profile to edit")));
        return;
    }
    kdp_session sess;
    if (!EnsureSession(user, &sess)) {
        return;
    }
    vault v;
    if (vault_load(user.c_str(), &v) != 0) {
        SetStatusMsg(wxString::FromUTF8(_("failed to load vault")));
        return;
    }
    const vault_profile *cur = vault_get_profile_const(&v, profile.c_str());
    if (!cur) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("profile not found")));
        return;
    }
    profile_settings settings;
    profile_settings_from(&settings, cur);
    wxString hint0 = wxString::FromUTF8(cur->hint);
    vault_free(&v);

    wxDialog dlg(this, wxID_ANY,
                 wxString::FromUTF8(_("Edit profile")) + ": " +
                     wxString::FromUTF8((user + " - " + profile).c_str()));
    auto *grid = new wxFlexGridSizer(2, 6, 10);
    grid->AddGrowableCol(1);
    auto row = [&](const char *label, wxWindow *w) {
        grid->Add(new wxStaticText(&dlg, wxID_ANY, wxString::FromUTF8(label)), 0,
                  wxALIGN_CENTER_VERTICAL);
        grid->Add(w, 1, wxEXPAND);
    };

    auto *cs = new wxChoice(&dlg, wxID_ANY);
    for (int i = 0; i < 6; i++) {
        cs->Append(wxString::FromUTF8(charset_name(GUI_CHARSETS[i])));
        if (GUI_CHARSETS[i] == settings.charset) {
            cs->SetSelection(i);
        }
    }
    row(_("charset"), cs);
    auto *ty = new wxChoice(&dlg, wxID_ANY);
    ty->Append("pbkdf2");
    ty->Append("argon2");
    ty->SetSelection(settings.type == KDF_ARGON2 ? 1 : 0);
    row(_("type"), ty);
    auto *len = new wxSpinCtrl(&dlg, wxID_ANY, wxEmptyString, wxDefaultPosition, wxDefaultSize,
                               wxSP_ARROW_KEYS, 1, 256, (int)settings.length);
    row(_("length"), len);

    auto check = [&](const char *label, bool on) {
        auto *c = new wxCheckBox(&dlg, wxID_ANY, wxString::FromUTF8(label));
        c->SetValue(on);
        grid->AddSpacer(0);
        grid->Add(c);
        return c;
    };
    auto *yr = check(_("year (@YYYY)"), settings.include_year);
    auto *mo = check(_("month (@MM)"), settings.include_month);
    const int flags[] = {STRAT_ALNUM, STRAT_ALPHA, STRAT_UPPER, STRAT_NUMBER, STRAT_PUNCT};
    const char *flabels[] = {_("strategy -A/--alnum"), _("strategy -a/--alpha"),
                             _("strategy -u/--uppercase"), _("strategy -n/--number"),
                             _("strategy -p/--punct")};
    wxCheckBox *st[5];
    for (int i = 0; i < 5; i++) {
        st[i] = check(flabels[i], (settings.strategy & flags[i]) != 0);
    }
    auto *chg = check(_("Change master password"), false);
    auto *pw = new wxTextCtrl(&dlg, wxID_ANY, wxEmptyString, wxDefaultPosition, wxSize(220, -1),
                              wxTE_PASSWORD);
    pw->Enable(false);
    row(_("master password"), pw);
    auto *pw2 = new wxTextCtrl(&dlg, wxID_ANY, wxEmptyString, wxDefaultPosition, wxSize(220, -1),
                               wxTE_PASSWORD);
    pw2->Enable(false);
    chg->Bind(wxEVT_CHECKBOX, [pw, pw2](wxCommandEvent &e) {
        pw->Enable(e.IsChecked());
        pw2->Enable(e.IsChecked());
        e.Skip();
    });
    row(_("Confirm:"), pw2);
    auto *hint = new wxTextCtrl(&dlg, wxID_ANY, hint0);
    row(_("hint"), hint);

    auto *top = new wxBoxSizer(wxVERTICAL);
    top->Add(grid, 1, wxEXPAND | wxALL, 12);
    top->Add(dlg.CreateStdDialogButtonSizer(wxOK | wxCANCEL), 0, wxEXPAND | wxALL, 8);
    dlg.SetSizerAndFit(top);

    for (;;) {
        if (dlg.ShowModal() != wxID_OK) {
            SetStatusMsg(wxString::FromUTF8(_("edit cancelled")));
            return;
        }
        settings.charset = GUI_CHARSETS[cs->GetSelection() < 0 ? 4 : cs->GetSelection()];
        settings.type = ty->GetSelection() == 1 ? KDF_ARGON2 : KDF_PBKDF2;
        settings.length = (unsigned)len->GetValue();
        settings.include_year = yr->GetValue();
        settings.include_month = mo->GetValue();
        settings.strategy = 0;
        for (int i = 0; i < 5; i++) {
            if (st[i]->GetValue()) {
                settings.strategy |= flags[i];
            }
        }
        if (chg->GetValue() && pw->GetValue() != pw2->GetValue()) {
            wxMessageBox(wxString::FromUTF8(_("entries do not match")),
                         wxString::FromUTF8(_("Edit profile")), wxOK | wxICON_ERROR, &dlg);
            continue;
        }
        char err[256];
        if (charset_strategy_compatible(settings.charset, settings.strategy, err, sizeof err) ==
            0) {
            break;
        }
        wxMessageBox(wxString::FromUTF8(err), wxString::FromUTF8(_("Edit profile")),
                     wxOK | wxICON_ERROR, &dlg);
    }

    vault vv;
    if (vault_load(user.c_str(), &vv) != 0) {
        SetStatusMsg(wxString::FromUTF8(_("failed to load vault")));
        return;
    }
    std::string master(pw->GetValue().utf8_str());
    if (vault_update_profile(&vv, sess.passphrase, profile.c_str(), &settings,
                             chg->GetValue() ? master.c_str() : nullptr) != 0) {
        vault_free(&vv);
        SetStatusMsg(wxString::FromUTF8(_("failed to update profile")));
        return;
    }
    vault_set_hint(vault_get_profile(&vv, profile.c_str())->hint, hint->GetValue().utf8_str());
    int rc = vault_save(&vv);
    vault_free(&vv);
    if (rc != 0) {
        SetStatusMsg(wxString::FromUTF8(_("failed to save vault")));
        return;
    }
    ReloadTree();
    LoadSalts();
    SetStatusMsg(wxString::FromUTF8(_("profile saved")));
}


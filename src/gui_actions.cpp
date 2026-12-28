/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * wxWidgets GUI mirroring the kdp TUI.
 */

#include "gui_priv.h"

std::string KdpFrame::AskHint() {
    wxTextEntryDialog dlg(this, wxString::FromUTF8(_("Hint (optional):")));
    if (dlg.ShowModal() != wxID_OK) {
        return "";
    }
    return std::string(dlg.GetValue().utf8_str());
}

bool KdpFrame::AskNewSecret(const char *prompt, std::string *out) {
    wxPasswordEntryDialog first(this, wxString::FromUTF8(prompt));
    if (first.ShowModal() != wxID_OK) {
        SetStatusMsg(wxString::FromUTF8(_("cancelled")));
        return false;
    }
    wxPasswordEntryDialog again(this, wxString::FromUTF8(_("Confirm:")));
    if (again.ShowModal() != wxID_OK) {
        SetStatusMsg(wxString::FromUTF8(_("cancelled")));
        return false;
    }
    if (first.GetValue() != again.GetValue()) {
        SetStatusMsg(wxString::FromUTF8(_("entries do not match")));
        return false;
    }
    *out = std::string(first.GetValue().utf8_str());
    return true;
}

bool KdpFrame::ConfirmRemove(const std::string &what) {
    char buf[256];
    snprintf(buf, sizeof buf, _("Remove %s?"), what.c_str());
    wxString q = wxString::FromUTF8(buf);
    if (wxMessageBox(q, "kdp", wxYES_NO | wxNO_DEFAULT | wxICON_QUESTION, this) != wxYES) {
        SetStatusMsg(wxString::FromUTF8(_("cancelled")));
        return false;
    }
    return true;
}

void KdpFrame::AddNewUser() {
    wxTextEntryDialog name_dlg(this, wxString::FromUTF8(_("New user:")));
    if (name_dlg.ShowModal() != wxID_OK || name_dlg.GetValue().IsEmpty()) {
        SetStatusMsg(wxString::FromUTF8(_("cancelled")));
        return;
    }
    std::string user(name_dlg.GetValue().utf8_str());
    if (!vault_valid_user(user.c_str())) {
        SetStatusMsg(wxString::FromUTF8(_("invalid user name")));
        return;
    }
    vault v;
    if (vault_load(user.c_str(), &v) != 0) {
        SetStatusMsg(wxString::FromUTF8(_("failed to load vault")));
        return;
    }
    if (v.has_passphrase) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("user already exists")));
        return;
    }
    std::string pp;
    if (!AskNewSecret(_("Passphrase:"), &pp)) {
        vault_free(&v);
        return;
    }
    std::string hint = AskHint();
    if (vault_create_user(&v, pp.c_str(), hint.c_str()) != 0 || vault_save(&v) != 0) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("failed to create user")));
        return;
    }
    vault_free(&v);
    kdp_session sess{};
    snprintf(sess.user, sizeof sess.user, "%s", user.c_str());
    snprintf(sess.passphrase, sizeof sess.passphrase, "%s", pp.c_str());
    sess.expire = session_default_expire();
    session_save(&sess);
    active_user_ = user;
    active_profile_ = VAULT_DEFAULT_PROFILE;
    ReloadTree();
    LoadSalts();
    SetStatusMsg(wxString::FromUTF8(_("user created")));
}

void KdpFrame::AddProfile(const std::string &user) {
    kdp_session sess;
    if (!EnsureSession(user, &sess)) {
        return;
    }
    wxTextEntryDialog name_dlg(this, wxString::FromUTF8(_("Profile name:")));
    if (name_dlg.ShowModal() != wxID_OK || name_dlg.GetValue().IsEmpty()) {
        SetStatusMsg(wxString::FromUTF8(_("cancelled")));
        return;
    }
    std::string name(name_dlg.GetValue().utf8_str());
    std::string pw;
    if (!AskNewSecret(_("Master key password:"), &pw)) {
        return;
    }
    std::string hint = AskHint();
    vault v;
    if (vault_load(user.c_str(), &v) != 0) {
        SetStatusMsg(wxString::FromUTF8(_("failed to load vault")));
        return;
    }
    if (vault_find_profile(&v, name.c_str()) >= 0) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("profile already exists")));
        return;
    }
    profile_settings settings;
    profile_settings_defaults(&settings);
    if (vault_add_profile(&v, sess.passphrase, name.c_str(), &settings, pw.c_str()) != 0) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("failed to add profile")));
        return;
    }
    vault_set_hint(vault_get_profile(&v, name.c_str())->hint, hint.c_str());
    snprintf(v.active_profile, sizeof v.active_profile, "%s", name.c_str());
    if (vault_save(&v) != 0) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("failed to save vault")));
        return;
    }
    vault_free(&v);
    active_user_ = user;
    active_profile_ = name;
    ReloadTree();
    LoadSalts();
    SetStatusMsg(wxString::FromUTF8(_("profile added")));
}

void KdpFrame::RemoveSelection() {
    if (salts_focus_) {
        RemoveSalt();
        return;
    }
    NodeData *n = SelectedNode();
    if (!n) {
        SetStatusMsg(wxString::FromUTF8(_("nothing to remove")));
        return;
    }
    if (n->kind == NODE_NEW_USER) {
        SetStatusMsg(wxString::FromUTF8(_("cannot remove")));
        return;
    }
    if (!ConfirmRemove(n->kind == NODE_PROFILE ? n->profile : n->user)) {
        return;
    }
    if (n->kind == NODE_PROFILE) {
        kdp_session sess;
        if (!EnsureSession(n->user, &sess)) {
            return;
        }
        vault v;
        if (vault_load(n->user.c_str(), &v) != 0) {
            SetStatusMsg(wxString::FromUTF8(_("failed to load vault")));
            return;
        }
        vault_remove_profile(&v, n->profile.c_str());
        if (vault_save(&v) != 0) {
            vault_free(&v);
            SetStatusMsg(wxString::FromUTF8(_("failed to save vault")));
            return;
        }
        if (active_profile_ == n->profile && active_user_ == n->user) {
            active_profile_ = v.active_profile;
        }
        vault_free(&v);
        ReloadTree();
        LoadSalts();
        SetStatusMsg(wxString::FromUTF8(_("profile removed")));
        return;
    }
    vault v;
    if (vault_load(n->user.c_str(), &v) != 0) {
        SetStatusMsg(wxString::FromUTF8(_("failed to load vault")));
        return;
    }
    if (v.nprofiles > 0) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("remove profiles first")));
        return;
    }
    vault_free(&v);
    kdp_session sess;
    if (v.has_passphrase && !EnsureSession(n->user, &sess)) {
        return;
    }
    if (vault_delete_user(n->user.c_str()) != 0) {
        SetStatusMsg(wxString::FromUTF8(_("failed to remove user")));
        return;
    }
    if (session_load(&sess) == 0 && n->user == sess.user) {
        char path[512];
        if (session_path(path, sizeof path) == 0) {
            unlink(path);
        }
    }
    session_memory_forget(n->user.c_str());
    if (active_user_ == n->user) {
        active_user_.clear();
        active_profile_.clear();
    }
    ReloadTree();
    LoadSalts();
    SetStatusMsg(wxString::FromUTF8(_("user removed")));
}

void KdpFrame::AddSalt() {
    if (active_user_.empty()) {
        SetStatusMsg(wxString::FromUTF8(_("select a user first")));
        return;
    }
    wxTextEntryDialog dlg(this, wxString::FromUTF8(_("Salt:")));
    if (dlg.ShowModal() != wxID_OK || dlg.GetValue().IsEmpty()) {
        SetStatusMsg(wxString::FromUTF8(_("cancelled")));
        return;
    }
    wxString salt = dlg.GetValue();
    long idx = salts_->InsertItem(salts_->GetItemCount(), salt);
    salts_->SetItemState(idx, wxLIST_STATE_SELECTED, wxLIST_STATE_SELECTED);
    PersistSalts();
    if (show_passwords_) {
        LoadSalts();
    }
    SetStatusMsg(wxString::FromUTF8(_("salt added")));
}

void KdpFrame::RemoveSalt() {
    long i = salts_->GetNextItem(-1, wxLIST_NEXT_ALL, wxLIST_STATE_SELECTED);
    if (i < 0) {
        SetStatusMsg(wxString::FromUTF8(_("no salt selected")));
        return;
    }
    if (session_remove_salt(active_user_.c_str(), salts_->GetItemText(i, 0).utf8_str()) != 0) {
        SetStatusMsg(wxString::FromUTF8(_("failed to remove salt")));
        return;
    }
    salts_->DeleteItem(i);
    PersistSalts();
    SetStatusMsg(wxString::FromUTF8(_("salt removed")));
}

void KdpFrame::GenerateSelected() {
    long i = salts_->GetNextItem(-1, wxLIST_NEXT_ALL, wxLIST_STATE_SELECTED);
    if (i < 0) {
        SetStatusMsg(wxString::FromUTF8(_("no salt selected")));
        return;
    }
    if (active_user_.empty() || active_profile_.empty()) {
        SetStatusMsg(wxString::FromUTF8(_("select a profile first")));
        return;
    }
    kdp_session sess;
    if (!EnsureSession(active_user_, &sess)) {
        return;
    }
    vault v;
    if (vault_load(active_user_.c_str(), &v) != 0) {
        SetStatusMsg(wxString::FromUTF8(_("failed to load vault")));
        return;
    }
    snprintf(v.active_profile, sizeof v.active_profile, "%s", active_profile_.c_str());
    std::string salt(salts_->GetItemText(i, 0).utf8_str());
    char blob[8192];
    if (generate_lookback_text(&sess, &v, salt.c_str(), lookback_, blob, sizeof blob) != 0) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("generate failed")));
        return;
    }
    PersistSalts();

    char copy_text[4096];
    generate_clipboard_text(&v, blob, copy_text, sizeof copy_text);
    snprintf(blob, sizeof blob, "%s", copy_text);
    OPENSSL_cleanse(copy_text, sizeof copy_text);
    if (wxTheClipboard->Open()) {
        wxTheClipboard->SetData(new wxTextDataObject(wxString::FromUTF8(blob)));
        wxTheClipboard->Flush();
        wxTheClipboard->Close();
        schedule_clipboard_clear(blob, 0);
        SetStatusMsg(wxString::FromUTF8(_("copied to clipboard")));
    } else if (copy_to_clipboard(blob, 0) == 0) {
        SetStatusMsg(wxString::FromUTF8(_("copied to clipboard")));
    } else {
        SetStatusMsg(wxString::FromUTF8(_("clipboard copy failed")));
    }
    OPENSSL_cleanse(blob, sizeof blob);
    vault_free(&v);
    if (show_passwords_) {
        LoadSalts();
    }
}


/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * wxWidgets GUI mirroring the kdp TUI.
 */

#include "gui.h"

extern "C" {
#include "auth.h"
#include "charset.h"
#include "generate.h"
#include "session.h"
#include "strategy.h"
#include "util.h"
#include "vault.h"
}

#include <bas/locale/i18n.h>

#include <openssl/crypto.h>

#include <wx/clipbrd.h>
#include <wx/listctrl.h>
#include <wx/splitter.h>
#include <wx/textdlg.h>
#include <wx/treectrl.h>
#include <wx/wx.h>

/* Prefer project gettext domain over wxWidgets' _() macro. */
#ifdef _
#undef _
#endif
#define _(s) dgettext("kdfuncs", (s))

#include <cstring>
#include <string>
#include <unistd.h>
#include <vector>

enum {
    ID_TREE = wxID_HIGHEST + 1,
    ID_SALTS,
    ID_ADD,
    ID_REMOVE,
    ID_GENERATE,
    ID_EDIT,
    ID_RELOAD,
    ID_TOGGLE_SHOW,
};

enum NodeKind { NODE_USER = 1, NODE_PROFILE = 2, NODE_NEW_USER = 3 };

class NodeData : public wxTreeItemData {
  public:
    NodeKind kind;
    std::string user;
    std::string profile;
    NodeData(NodeKind k, std::string u, std::string p = "")
        : kind(k), user(std::move(u)), profile(std::move(p)) {}
};

class KdpFrame : public wxFrame {
  public:
    KdpFrame();

  private:
    wxTreeCtrl *tree_;
    wxListCtrl *salts_;
    wxStatusBar *status_;
    std::string active_user_;
    std::string active_profile_;
    int lookback_ = 1;
    bool show_passwords_ = false;

    void OnClose(wxCloseEvent &);
    void OnTreeActivate(wxTreeEvent &);
    void OnTreeSelect(wxTreeEvent &);
    void OnSaltActivate(wxListEvent &);
    void OnAdd(wxCommandEvent &);
    void OnRemove(wxCommandEvent &);
    void OnGenerate(wxCommandEvent &);
    void OnEdit(wxCommandEvent &);
    void OnReload(wxCommandEvent &);
    void OnToggleShow(wxCommandEvent &);
    void OnQuit(wxCommandEvent &);

    void SetStatusMsg(const wxString &s);
    void ReloadTree();
    void LoadSalts();
    void PersistSalts();
    bool EnsureSession(const std::string &user, kdp_session *sess);
    NodeData *SelectedNode();
    void ActivateUser(const std::string &user);
    void ActivateProfile(const std::string &user, const std::string &profile);
    void AddNewUser();
    void AddProfile(const std::string &user);
    void RemoveSelection();
    void AddSalt();
    void RemoveSalt();
    void GenerateSelected();
    void EditProfile();

    wxDECLARE_EVENT_TABLE();
};

wxBEGIN_EVENT_TABLE(KdpFrame, wxFrame)
    EVT_CLOSE(KdpFrame::OnClose)
    EVT_TREE_ITEM_ACTIVATED(ID_TREE, KdpFrame::OnTreeActivate)
    EVT_TREE_SEL_CHANGED(ID_TREE, KdpFrame::OnTreeSelect)
    EVT_LIST_ITEM_ACTIVATED(ID_SALTS, KdpFrame::OnSaltActivate)
    EVT_MENU(ID_ADD, KdpFrame::OnAdd)
    EVT_MENU(ID_REMOVE, KdpFrame::OnRemove)
    EVT_MENU(ID_GENERATE, KdpFrame::OnGenerate)
    EVT_MENU(ID_EDIT, KdpFrame::OnEdit)
    EVT_MENU(ID_RELOAD, KdpFrame::OnReload)
    EVT_MENU(ID_TOGGLE_SHOW, KdpFrame::OnToggleShow)
    EVT_MENU(wxID_EXIT, KdpFrame::OnQuit)
wxEND_EVENT_TABLE()

class KdpApp : public wxApp {
  public:
    bool OnInit() override;
};

wxIMPLEMENT_APP_NO_MAIN(KdpApp);

bool KdpApp::OnInit() {
    if (!wxApp::OnInit()) {
        return false;
    }
    auto *frame = new KdpFrame();
    frame->Show(true);
    return true;
}

KdpFrame::KdpFrame()
    : wxFrame(nullptr, wxID_ANY, wxString::FromUTF8("kdp"), wxDefaultPosition, wxSize(900, 560)) {
    auto *menubar = new wxMenuBar();
    auto *file = new wxMenu();
    file->Append(ID_RELOAD, wxString::FromUTF8(_("&Reload")) + "\tCtrl-R");
    file->AppendSeparator();
    file->Append(wxID_EXIT, wxString::FromUTF8(_("&Quit")) + "\tCtrl-Q");
    menubar->Append(file, wxString::FromUTF8(_("&File")));

    auto *edit = new wxMenu();
    edit->Append(ID_ADD, wxString::FromUTF8(_("&Add")) + "\tInsert");
    edit->Append(ID_REMOVE, wxString::FromUTF8(_("&Remove")) + "\tDelete");
    edit->Append(ID_EDIT, wxString::FromUTF8(_("&Edit profile")) + "\tCtrl-E");
    edit->AppendSeparator();
    edit->Append(ID_GENERATE, wxString::FromUTF8(_("&Generate")) + "\tCtrl-G");
    edit->Append(ID_TOGGLE_SHOW, wxString::FromUTF8(_("Toggle &password display")) + "\tCtrl-1");
    menubar->Append(edit, wxString::FromUTF8(_("&Edit")));
    SetMenuBar(menubar);

    auto *split = new wxSplitterWindow(this, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                                       wxSP_LIVE_UPDATE | wxSP_3D);
    tree_ = new wxTreeCtrl(split, ID_TREE, wxDefaultPosition, wxDefaultSize,
                           wxTR_HAS_BUTTONS | wxTR_LINES_AT_ROOT | wxTR_HIDE_ROOT | wxTR_SINGLE);
    salts_ = new wxListCtrl(split, ID_SALTS, wxDefaultPosition, wxDefaultSize,
                            wxLC_REPORT | wxLC_SINGLE_SEL);
    salts_->AppendColumn(wxString::FromUTF8(_("Salt")), wxLIST_FORMAT_LEFT, 360);
    salts_->AppendColumn(wxString::FromUTF8(_("Password")), wxLIST_FORMAT_LEFT, 280);
    split->SplitVertically(tree_, salts_, 280);

    status_ = CreateStatusBar(1);
    SetStatusMsg(wxString::FromUTF8(_("Enter activates user/profile; Insert adds; Delete removes")));

    kdp_session sess;
    if (session_load(&sess) == 0) {
        active_user_ = sess.user;
        vault v;
        if (vault_load(sess.user, &v) == 0) {
            if (v.active_profile[0]) {
                active_profile_ = v.active_profile;
            }
            vault_free(&v);
        }
    }

    ReloadTree();
    LoadSalts();
}

void KdpFrame::SetStatusMsg(const wxString &s) {
    if (status_) {
        status_->SetStatusText(s);
    }
}

void KdpFrame::OnClose(wxCloseEvent &e) {
    Destroy();
    e.Skip();
}

void KdpFrame::OnQuit(wxCommandEvent &) {
    Close(true);
}

struct TreeFill {
    wxTreeCtrl *tree;
    wxTreeItemId root;
    std::string active_user;
    std::string active_profile;
    wxTreeItemId select;
};

static int fill_user(const char *user, void *arg) {
    auto *f = static_cast<TreeFill *>(arg);
    vault v;
    if (vault_load(user, &v) != 0) {
        return 0;
    }
    wxString label = wxString::FromUTF8(user);
    if (f->active_user == user) {
        label = wxString::FromUTF8("* ") + label;
    }
    auto uid = f->tree->AppendItem(f->root, label, -1, -1, new NodeData(NODE_USER, user));
    if (f->active_user == user && f->active_profile.empty()) {
        f->select = uid;
    }
    for (size_t i = 0; i < v.nprofiles; i++) {
        const char *pn = v.profiles[i].name;
        wxString plabel = wxString::FromUTF8(pn);
        if (f->active_user == user && f->active_profile == pn) {
            plabel = wxString::FromUTF8("* ") + plabel;
            f->select = f->tree->AppendItem(uid, plabel, -1, -1, new NodeData(NODE_PROFILE, user, pn));
        } else {
            f->tree->AppendItem(uid, plabel, -1, -1, new NodeData(NODE_PROFILE, user, pn));
        }
    }
    f->tree->Expand(uid);
    vault_free(&v);
    return 0;
}

void KdpFrame::ReloadTree() {
    tree_->DeleteAllItems();
    auto root = tree_->AddRoot(wxString::FromUTF8("kdp"));
    TreeFill f{tree_, root, active_user_, active_profile_, wxTreeItemId()};
    vault_foreach_user(fill_user, &f);
    tree_->AppendItem(root, wxString::FromUTF8(_("*new user*")), -1, -1,
                      new NodeData(NODE_NEW_USER, ""));
    if (f.select.IsOk()) {
        tree_->SelectItem(f.select);
        tree_->EnsureVisible(f.select);
    }
}

void KdpFrame::LoadSalts() {
    salts_->DeleteAllItems();
    if (active_user_.empty()) {
        return;
    }
    char buf[256][256];
    int n = 0;
    if (session_load_salts(active_user_.c_str(), buf, 256, &n) != 0) {
        return;
    }
    for (int i = 0; i < n; i++) {
        long idx = salts_->InsertItem(i, wxString::FromUTF8(buf[i]));
        if (show_passwords_ && !active_profile_.empty()) {
            kdp_session sess;
            if (EnsureSession(active_user_, &sess)) {
                vault v;
                if (vault_load(active_user_.c_str(), &v) == 0) {
                    snprintf(v.active_profile, sizeof v.active_profile, "%s",
                             active_profile_.c_str());
                    char blob[8192];
                    if (generate_lookback_text(&sess, &v, buf[i], lookback_, blob, sizeof blob) ==
                        0) {
                        char *nl = strchr(blob, '\n');
                        if (nl) {
                            *nl = '\0';
                        }
                        salts_->SetItem(idx, 1, wxString::FromUTF8(blob));
                        OPENSSL_cleanse(blob, sizeof blob);
                    }
                    vault_free(&v);
                }
            }
        }
    }
}

void KdpFrame::PersistSalts() {
    if (active_user_.empty()) {
        return;
    }
    char buf[256][256];
    int n = salts_->GetItemCount();
    if (n > 256) {
        n = 256;
    }
    for (int i = 0; i < n; i++) {
        wxString s = salts_->GetItemText(i, 0);
        snprintf(buf[i], sizeof buf[i], "%s", s.utf8_str().data());
    }
    session_save_salts(active_user_.c_str(), buf, n);
}

bool KdpFrame::EnsureSession(const std::string &user, kdp_session *sess) {
    if (session_load(sess) == 0 && sess->user == user) {
        return true;
    }
    if (auth_try_unlock(user.c_str(), sess) == 0) {
        return true;
    }
    wxPasswordEntryDialog dlg(this, wxString::Format(wxString::FromUTF8(_("Passphrase for %s:")),
                                                     wxString::FromUTF8(user.c_str())));
    dlg.SetValue(wxEmptyString);
    if (dlg.ShowModal() != wxID_OK) {
        SetStatusMsg(wxString::FromUTF8(_("cancelled")));
        return false;
    }
    wxString pp = dlg.GetValue();
    std::string pps(pp.utf8_str());

    vault v;
    if (vault_load(user.c_str(), &v) != 0) {
        SetStatusMsg(wxString::FromUTF8(_("failed to load vault")));
        return false;
    }
    if (v.has_passphrase) {
        if (vault_check_passphrase(&v, pps.c_str()) != 0) {
            vault_free(&v);
            SetStatusMsg(wxString::FromUTF8(_("invalid passphrase")));
            return false;
        }
    } else {
        if (vault_set_passphrase(&v, nullptr, pps.c_str()) != 0 || vault_save(&v) != 0) {
            vault_free(&v);
            SetStatusMsg(wxString::FromUTF8(_("failed to create vault passphrase")));
            return false;
        }
    }
    vault_free(&v);
    memset(sess, 0, sizeof *sess);
    snprintf(sess->user, sizeof sess->user, "%s", user.c_str());
    snprintf(sess->passphrase, sizeof sess->passphrase, "%s", pps.c_str());
    if (session_save(sess) != 0) {
        SetStatusMsg(wxString::FromUTF8(_("failed to save session")));
        return false;
    }
    return true;
}

NodeData *KdpFrame::SelectedNode() {
    wxTreeItemId id = tree_->GetSelection();
    if (!id.IsOk()) {
        return nullptr;
    }
    return dynamic_cast<NodeData *>(tree_->GetItemData(id));
}

void KdpFrame::ActivateUser(const std::string &user) {
    active_user_ = user;
    active_profile_.clear();
    vault v;
    if (vault_load(user.c_str(), &v) == 0) {
        if (v.active_profile[0]) {
            active_profile_ = v.active_profile;
        }
        vault_free(&v);
    }
    LoadSalts();
    ReloadTree();
    if (active_profile_.empty()) {
        SetStatusMsg(wxString::Format(wxString::FromUTF8(_("active: %s")), wxString::FromUTF8(user.c_str())));
    } else {
        SetStatusMsg(wxString::Format(wxString::FromUTF8(_("active: %s - %s")),
                                      wxString::FromUTF8(user.c_str()),
                                      wxString::FromUTF8(active_profile_.c_str())));
    }
}

void KdpFrame::ActivateProfile(const std::string &user, const std::string &profile) {
    active_user_ = user;
    active_profile_ = profile;
    vault v;
    if (vault_load(user.c_str(), &v) != 0) {
        SetStatusMsg(wxString::FromUTF8(_("failed to load vault")));
        return;
    }
    if (vault_find_profile(&v, profile.c_str()) < 0) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("profile not found")));
        return;
    }
    snprintf(v.active_profile, sizeof v.active_profile, "%s", profile.c_str());
    vault_save(&v);
    vault_free(&v);
    LoadSalts();
    ReloadTree();
    SetStatusMsg(wxString::Format(wxString::FromUTF8(_("active: %s - %s")),
                                  wxString::FromUTF8(user.c_str()),
                                  wxString::FromUTF8(profile.c_str())));
}

void KdpFrame::AddNewUser() {
    wxTextEntryDialog name_dlg(this, wxString::FromUTF8(_("New user:")));
    if (name_dlg.ShowModal() != wxID_OK || name_dlg.GetValue().IsEmpty()) {
        SetStatusMsg(wxString::FromUTF8(_("cancelled")));
        return;
    }
    std::string user(name_dlg.GetValue().utf8_str());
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
    wxPasswordEntryDialog pp_dlg(this, wxString::FromUTF8(_("Passphrase:")));
    if (pp_dlg.ShowModal() != wxID_OK) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("cancelled")));
        return;
    }
    std::string pp(pp_dlg.GetValue().utf8_str());
    if (vault_set_passphrase(&v, nullptr, pp.c_str()) != 0 || vault_save(&v) != 0) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("failed to create user")));
        return;
    }
    vault_free(&v);
    kdp_session sess{};
    snprintf(sess.user, sizeof sess.user, "%s", user.c_str());
    snprintf(sess.passphrase, sizeof sess.passphrase, "%s", pp.c_str());
    session_save(&sess);
    active_user_ = user;
    active_profile_.clear();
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
    wxPasswordEntryDialog pw_dlg(this, wxString::FromUTF8(_("Master key password:")));
    if (pw_dlg.ShowModal() != wxID_OK) {
        SetStatusMsg(wxString::FromUTF8(_("cancelled")));
        return;
    }
    std::string pw(pw_dlg.GetValue().utf8_str());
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
    snprintf(v.active_profile, sizeof v.active_profile, "%s", name.c_str());
    vault_save(&v);
    vault_free(&v);
    active_user_ = user;
    active_profile_ = name;
    ReloadTree();
    LoadSalts();
    SetStatusMsg(wxString::FromUTF8(_("profile added")));
}

void KdpFrame::RemoveSelection() {
    if (salts_->HasFocus() || FindFocus() == salts_) {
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
        vault_save(&v);
        vault_free(&v);
        if (active_profile_ == n->profile && active_user_ == n->user) {
            active_profile_.clear();
        }
        ReloadTree();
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
    char path[512];
    if (vault_path(n->user.c_str(), path, sizeof path) == 0) {
        unlink(path);
    }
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
    SetStatusMsg(wxString::FromUTF8(_("salt added")));
}

void KdpFrame::RemoveSalt() {
    long i = salts_->GetNextItem(-1, wxLIST_NEXT_ALL, wxLIST_STATE_SELECTED);
    if (i < 0) {
        SetStatusMsg(wxString::FromUTF8(_("no salt selected")));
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
    vault_save(&v);
    std::string salt(salts_->GetItemText(i, 0).utf8_str());
    char blob[8192];
    if (generate_lookback_text(&sess, &v, salt.c_str(), lookback_, blob, sizeof blob) != 0) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("generate failed")));
        return;
    }
    session_save_password(active_user_.c_str(), active_profile_.c_str(), salt.c_str(), blob);
    PersistSalts();

    size_t blen = strlen(blob);
    if (blen > 0 && blob[blen - 1] == '\n' && lookback_ == 1) {
        blob[blen - 1] = '\0';
    }
    if (wxTheClipboard->Open()) {
        wxTheClipboard->SetData(new wxTextDataObject(wxString::FromUTF8(blob)));
        wxTheClipboard->Close();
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

void KdpFrame::EditProfile() {
    if (active_user_.empty() || active_profile_.empty()) {
        SetStatusMsg(wxString::FromUTF8(_("select a profile to edit")));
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
    const vault_profile *cur = vault_get_profile_const(&v, active_profile_.c_str());
    if (!cur) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("profile not found")));
        return;
    }
    profile_settings settings;
    settings.charset = cur->charset;
    settings.strategy = cur->strategy;
    settings.type = cur->type;
    settings.length = cur->length;
    settings.include_year = cur->include_year;
    settings.include_month = cur->include_month;
    vault_free(&v);

    wxString msg = wxString::Format(
        wxString::FromUTF8("%s\ncharset=%s type=%s length=%u year=%d month=%d\n%s"),
        wxString::FromUTF8(_("Edit via TUI for full controls, or confirm to keep current settings.")),
        wxString::FromUTF8(charset_name(settings.charset)),
        wxString::FromUTF8(kdf_type_name(settings.type)), settings.length, settings.include_year,
        settings.include_month, wxString::FromUTF8(_("Toggle year/month?")));
    int ans = wxMessageBox(msg, wxString::FromUTF8(_("Edit profile")), wxYES_NO | wxCANCEL | wxYES_DEFAULT, this);
    if (ans == wxCANCEL) {
        SetStatusMsg(wxString::FromUTF8(_("edit cancelled")));
        return;
    }
    if (ans == wxYES) {
        settings.include_year = !settings.include_year;
        settings.include_month = !settings.include_month;
    }
    vault vv;
    if (vault_load(active_user_.c_str(), &vv) != 0) {
        SetStatusMsg(wxString::FromUTF8(_("failed to load vault")));
        return;
    }
    if (vault_update_profile(&vv, sess.passphrase, active_profile_.c_str(), &settings, nullptr) !=
            0 ||
        vault_save(&vv) != 0) {
        vault_free(&vv);
        SetStatusMsg(wxString::FromUTF8(_("failed to update profile")));
        return;
    }
    vault_free(&vv);
    SetStatusMsg(wxString::FromUTF8(_("profile saved")));
}

void KdpFrame::OnTreeActivate(wxTreeEvent &e) {
    tree_->SelectItem(e.GetItem());
    NodeData *n = dynamic_cast<NodeData *>(tree_->GetItemData(e.GetItem()));
    if (!n) {
        return;
    }
    if (n->kind == NODE_NEW_USER) {
        AddNewUser();
    } else if (n->kind == NODE_USER) {
        ActivateUser(n->user);
    } else if (n->kind == NODE_PROFILE) {
        ActivateProfile(n->user, n->profile);
    }
}

void KdpFrame::OnTreeSelect(wxTreeEvent &) {
    /* activation is on double-click / Enter via ACTIVATED */
}

void KdpFrame::OnSaltActivate(wxListEvent &) {
    GenerateSelected();
}

void KdpFrame::OnAdd(wxCommandEvent &) {
    if (salts_->HasFocus() || FindFocus() == salts_) {
        AddSalt();
        return;
    }
    NodeData *n = SelectedNode();
    if (!n || n->kind == NODE_NEW_USER) {
        AddNewUser();
    } else {
        AddProfile(n->user);
    }
}

void KdpFrame::OnRemove(wxCommandEvent &) {
    RemoveSelection();
}

void KdpFrame::OnGenerate(wxCommandEvent &) {
    GenerateSelected();
}

void KdpFrame::OnEdit(wxCommandEvent &) {
    EditProfile();
}

void KdpFrame::OnReload(wxCommandEvent &) {
    ReloadTree();
    LoadSalts();
    SetStatusMsg(wxString::FromUTF8(_("reloaded")));
}

void KdpFrame::OnToggleShow(wxCommandEvent &) {
    show_passwords_ = !show_passwords_;
    LoadSalts();
    SetStatusMsg(wxString::FromUTF8(show_passwords_ ? _("password display on")
                                                    : _("password display off")));
}

extern "C" int run_gui(void) {
    char arg0[] = "kdp";
    char *argv[] = {arg0, nullptr};
    int argc = 1;
    return wxEntry(argc, argv);
}

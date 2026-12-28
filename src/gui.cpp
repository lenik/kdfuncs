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
#include <wx/numdlg.h>
#include <wx/spinctrl.h>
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
    ID_NEW_USER,
    ID_ADD_SALT,
    ID_LOOKBACK,
    ID_LOGOUT,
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
    bool salts_focus_ = false;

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
    void OnNewUser(wxCommandEvent &);
    void OnAddSalt(wxCommandEvent &);
    void OnLookback(wxCommandEvent &);
    void OnLogout(wxCommandEvent &);
    void OnFocus(wxChildFocusEvent &);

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
    std::string AskHint();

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
    EVT_MENU(ID_NEW_USER, KdpFrame::OnNewUser)
    EVT_MENU(ID_ADD_SALT, KdpFrame::OnAddSalt)
    EVT_MENU(ID_LOOKBACK, KdpFrame::OnLookback)
    EVT_MENU(ID_LOGOUT, KdpFrame::OnLogout)
    EVT_CHILD_FOCUS(KdpFrame::OnFocus)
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
    file->Append(ID_NEW_USER, wxString::FromUTF8(_("&New user")) + "\tCtrl-N");
    file->Append(ID_LOGOUT, wxString::FromUTF8(_("&Log out")) + "\tCtrl-L");
    file->Append(ID_RELOAD, wxString::FromUTF8(_("&Reload")) + "\tCtrl-R");
    file->AppendSeparator();
    file->Append(wxID_EXIT, wxString::FromUTF8(_("&Quit")) + "\tCtrl-Q");
    menubar->Append(file, wxString::FromUTF8(_("&File")));

    auto *edit = new wxMenu();
    edit->Append(ID_ADD, wxString::FromUTF8(_("&Add")) + "\tInsert");
    edit->Append(ID_ADD_SALT, wxString::FromUTF8(_("Add &salt")) + "\tCtrl-S");
    edit->Append(ID_REMOVE, wxString::FromUTF8(_("&Remove")) + "\tDelete");
    edit->Append(ID_EDIT, wxString::FromUTF8(_("&Edit profile")) + "\tCtrl-E");
    edit->AppendSeparator();
    edit->Append(ID_GENERATE, wxString::FromUTF8(_("&Generate")) + "\tCtrl-G");
    edit->Append(ID_TOGGLE_SHOW, wxString::FromUTF8(_("Toggle &password display")) + "\tCtrl-1");
    edit->Append(ID_LOOKBACK, wxString::FromUTF8(_("&Lookback...")) + "\tCtrl-B");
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
    kdp_session mem;
    if (session_memory_get(user, &mem) == 0) {
        label += " +";
    }
    OPENSSL_cleanse(&mem, sizeof mem);
    if (v.hint[0]) {
        label += " (" + wxString::FromUTF8(v.hint) + ")";
    }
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
        if (v.profiles[i].hint[0]) {
            plabel += " (" + wxString::FromUTF8(v.profiles[i].hint) + ")";
        }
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
    kdp_session sess;
    vault v;
    bool have = false;
    if (show_passwords_ && n > 0 && !active_profile_.empty() && EnsureSession(active_user_, &sess) &&
        vault_load(active_user_.c_str(), &v) == 0) {
        snprintf(v.active_profile, sizeof v.active_profile, "%s", active_profile_.c_str());
        have = true;
    }
    for (int i = 0; i < n; i++) {
        long idx = salts_->InsertItem(i, wxString::FromUTF8(buf[i]));
        if (have) {
            char blob[8192];
            if (generate_lookback_text(&sess, &v, buf[i], lookback_, blob, sizeof blob) == 0) {
                wxString text = wxString::FromUTF8(blob);
                text.Trim();
                text.Replace("\n", " | ");
                salts_->SetItem(idx, 1, text);
                OPENSSL_cleanse(blob, sizeof blob);
            } else {
                salts_->SetItem(idx, 1, wxString::FromUTF8(_("(generate failed)")));
            }
        }
    }
    if (have) {
        vault_free(&v);
    }
    OPENSSL_cleanse(&sess, sizeof sess);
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
    vault v;
    if (vault_load(user.c_str(), &v) != 0) {
        SetStatusMsg(wxString::FromUTF8(_("failed to load vault")));
        return false;
    }
    wxString prompt = wxString::Format(wxString::FromUTF8(_("Passphrase for %s:")),
                                       wxString::FromUTF8(user.c_str()));
    if (v.hint[0]) {
        prompt = wxString::FromUTF8(_("hint")) + ": " + wxString::FromUTF8(v.hint) + "\n" + prompt;
    }
    wxPasswordEntryDialog dlg(this, prompt);
    dlg.SetValue(wxEmptyString);
    if (dlg.ShowModal() != wxID_OK) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("cancelled")));
        return false;
    }
    std::string pps(dlg.GetValue().utf8_str());
    if (v.has_passphrase) {
        if (vault_check_passphrase(&v, pps.c_str()) != 0) {
            vault_free(&v);
            SetStatusMsg(wxString::FromUTF8(_("invalid passphrase")));
            return false;
        }
    } else {
        if (vault_create_user(&v, pps.c_str(), nullptr) != 0 || vault_save(&v) != 0) {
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

static void ReuseSession(const std::string &user) {
    kdp_session sess;
    (void)auth_try_unlock(user.c_str(), &sess);
    OPENSSL_cleanse(&sess, sizeof sess);
}

void KdpFrame::ActivateUser(const std::string &user) {
    ReuseSession(user);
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
    ReuseSession(user);
    LoadSalts();
    ReloadTree();
    SetStatusMsg(wxString::Format(wxString::FromUTF8(_("active: %s - %s")),
                                  wxString::FromUTF8(user.c_str()),
                                  wxString::FromUTF8(profile.c_str())));
}

std::string KdpFrame::AskHint() {
    wxTextEntryDialog dlg(this, wxString::FromUTF8(_("Hint (optional):")));
    if (dlg.ShowModal() != wxID_OK) {
        return "";
    }
    return std::string(dlg.GetValue().utf8_str());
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
    wxPasswordEntryDialog pp_dlg(this, wxString::FromUTF8(_("Passphrase:")));
    if (pp_dlg.ShowModal() != wxID_OK) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("cancelled")));
        return;
    }
    std::string pp(pp_dlg.GetValue().utf8_str());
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
    wxPasswordEntryDialog pw_dlg(this, wxString::FromUTF8(_("Master key password:")));
    if (pw_dlg.ShowModal() != wxID_OK) {
        SetStatusMsg(wxString::FromUTF8(_("cancelled")));
        return;
    }
    std::string pw(pw_dlg.GetValue().utf8_str());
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
    session_remove_salt(active_user_.c_str(), salts_->GetItemText(i, 0).utf8_str());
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
        wxTheClipboard->Flush();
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
    chg->Bind(wxEVT_CHECKBOX, [pw](wxCommandEvent &e) { pw->Enable(e.IsChecked()); });
    row(_("master password"), pw);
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

void KdpFrame::OnTreeActivate(wxTreeEvent &e) {
    tree_->SelectItem(e.GetItem());
    NodeData *n = dynamic_cast<NodeData *>(tree_->GetItemData(e.GetItem()));
    if (!n) {
        return;
    }
    /* ReloadTree() frees n, so work on copies. */
    std::string user = n->user, profile = n->profile;
    if (n->kind == NODE_NEW_USER) {
        AddNewUser();
    } else if (n->kind == NODE_USER) {
        ActivateUser(user);
    } else if (n->kind == NODE_PROFILE) {
        ActivateProfile(user, profile);
    }
}

void KdpFrame::OnTreeSelect(wxTreeEvent &) {
    /* activation is on double-click / Enter via ACTIVATED */
}

void KdpFrame::OnSaltActivate(wxListEvent &) {
    GenerateSelected();
}

void KdpFrame::OnAdd(wxCommandEvent &) {
    if (salts_focus_) {
        AddSalt();
        return;
    }
    NodeData *n = SelectedNode();
    if (!n || n->kind == NODE_NEW_USER) {
        AddNewUser();
    } else {
        std::string user = n->user;
        AddProfile(user);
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

void KdpFrame::OnNewUser(wxCommandEvent &) {
    AddNewUser();
}

void KdpFrame::OnAddSalt(wxCommandEvent &) {
    AddSalt();
}

void KdpFrame::OnLookback(wxCommandEvent &) {
    long n = wxGetNumberFromUser(wxString::FromUTF8(_("Number of results for year/month profiles")),
                                 "N:", wxString::FromUTF8(_("Lookback")), lookback_, 1, 120, this);
    if (n < 0) {
        return;
    }
    lookback_ = (int)n;
    LoadSalts();
    SetStatusMsg(wxString::Format(wxString::FromUTF8(_("lookback N=%d")), lookback_));
}

void KdpFrame::OnLogout(wxCommandEvent &) {
    session_clear();
    show_passwords_ = false;
    ReloadTree();
    LoadSalts();
    SetStatusMsg(wxString::FromUTF8(_("logged out")));
}

void KdpFrame::OnFocus(wxChildFocusEvent &e) {
    for (wxWindow *w = e.GetWindow(); w; w = w->GetParent()) {
        if (w == salts_) {
            salts_focus_ = true;
            break;
        }
        if (w == tree_) {
            salts_focus_ = false;
            break;
        }
    }
    e.Skip();
}

extern "C" int run_gui(void) {
    char arg0[] = "kdp";
    char *argv[] = {arg0, nullptr};
    int argc = 1;
    return wxEntry(argc, argv);
}

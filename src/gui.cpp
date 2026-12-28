/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * wxWidgets GUI mirroring the kdp TUI.
 */

#include "gui_priv.h"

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

    /* wxChildFocusEvent is not reliable on every toolkit, so watch the panes directly. */
    salts_->Bind(wxEVT_SET_FOCUS, [this](wxFocusEvent &e) {
        salts_focus_ = true;
        e.Skip();
    });
    salts_->Bind(wxEVT_LIST_ITEM_SELECTED, [this](wxListEvent &e) {
        salts_focus_ = true;
        e.Skip();
    });
    salts_->Bind(wxEVT_LEFT_DOWN, [this](wxMouseEvent &e) {
        salts_focus_ = true;
        e.Skip();
    });
    tree_->Bind(wxEVT_SET_FOCUS, [this](wxFocusEvent &e) {
        salts_focus_ = false;
        e.Skip();
    });
    tree_->Bind(wxEVT_LEFT_DOWN, [this](wxMouseEvent &e) {
        salts_focus_ = false;
        e.Skip();
    });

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
    if (!v.has_passphrase) {
        wxPasswordEntryDialog again(this, wxString::FromUTF8(_("Confirm:")));
        if (again.ShowModal() != wxID_OK || std::string(again.GetValue().utf8_str()) != pps) {
            vault_free(&v);
            SetStatusMsg(wxString::FromUTF8(_("entries do not match")));
            return false;
        }
    }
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
    sess->expire = session_default_expire();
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
    if (vault_save(&v) != 0) {
        vault_free(&v);
        SetStatusMsg(wxString::FromUTF8(_("failed to save vault")));
        return;
    }
    vault_free(&v);
    ReuseSession(user);
    LoadSalts();
    ReloadTree();
    SetStatusMsg(wxString::Format(wxString::FromUTF8(_("active: %s - %s")),
                                  wxString::FromUTF8(user.c_str()),
                                  wxString::FromUTF8(profile.c_str())));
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
    SyncFocus();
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
    SyncFocus();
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

void KdpFrame::TrackFocus(wxWindow *w) {
    for (; w; w = w->GetParent()) {
        if (w == salts_) {
            salts_focus_ = true;
            return;
        }
        if (w == tree_) {
            salts_focus_ = false;
            return;
        }
    }
}

void KdpFrame::SyncFocus() {
    TrackFocus(wxWindow::FindFocus());
}

void KdpFrame::OnFocus(wxChildFocusEvent &e) {
    TrackFocus(e.GetWindow());
    e.Skip();
}

extern "C" int kdp_gui_main(void) {
    char arg0[] = "kdp";
    char *argv[] = {arg0, nullptr};
    int argc = 1;
    return wxEntry(argc, argv);
}

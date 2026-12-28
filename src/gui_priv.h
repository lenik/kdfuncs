/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * wxWidgets GUI mirroring the kdp TUI.
 */

#pragma once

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


#include <openssl/crypto.h>

#include <wx/clipbrd.h>
#include <wx/listctrl.h>
#include <wx/numdlg.h>
#include <wx/spinctrl.h>
#include <wx/splitter.h>
#include <wx/textdlg.h>
#include <wx/treectrl.h>
#include <wx/wx.h>

#include <libintl.h>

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
    void TrackFocus(wxWindow *w);
    void SyncFocus();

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
    bool AskNewSecret(const char *prompt, std::string *out);
    bool ConfirmRemove(const std::string &what);

    wxDECLARE_EVENT_TABLE();
};


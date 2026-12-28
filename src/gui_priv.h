/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * wxWidgets GUI for kdp.
 */

#pragma once

#include "gui.h"

extern "C" {
#include "auth.h"
#include "charset.h"
#include "config.h"
#include "generate.h"
#include "session.h"
#include "strategy.h"
#include "util.h"
#include "vault.h"
}

#include <openssl/crypto.h>

#include <wx/bmpbndl.h>
#include <wx/clipbrd.h>
#include <wx/dcbuffer.h>
#include <wx/graphics.h>
#include <wx/scrolwin.h>
#include <wx/spinctrl.h>
#include <wx/textdlg.h>
#include <wx/wx.h>

#include <libintl.h>

/* Prefer project gettext domain over wxWidgets' _() macro. */
#ifdef _
#undef _
#endif
#define _(s) dgettext("kdfuncs", (s))

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <unistd.h>
#include <vector>

inline wxString U(const char *s) { return wxString::FromUTF8(s); }
inline wxString U(const std::string &s) { return wxString::FromUTF8(s.c_str()); }
inline std::string S(const wxString &s) { return std::string(s.utf8_str()); }

enum ThemeGroup { THEME_PERSONA, THEME_VIBE, THEME_FESTIVAL, THEME_COUNTRY, THEME_GROUPS };

/* A vibe-themes-gtk theme. */
struct Theme {
    std::string id, name, css;
    ThemeGroup group = THEME_VIBE;
    wxColour bg, surface, surface2, ink, muted, accent, on_accent, danger, border, sidebar;
    wxColour selected, on_selected;
    bool dark = false;
};

#define GUI_DEFAULT_THEME "light-tomboy"

const std::vector<Theme> &Themes();
const Theme &T();
void SetTheme(const std::string &id);
wxString ThemeLabel(const Theme &t);
wxString ThemeGroupLabel(ThemeGroup g);
void StyleDialog(wxWindow *w);

struct Locale {
    const char *id;
    const char *name;
};

const std::vector<Locale> &Locales();
const std::string &CurrentLocale();
void SetLocale(const std::string &id);

wxBitmap Icon(const char *name, int size, const wxColour &colour);
const char *SaltIcon(const std::string &salt);

std::string PrefGet(const std::string &key, const std::string &fallback);
void PrefSet(const std::string &key, const std::string &value);

/* Flat icon button with hover and active states. */
class IconButton : public wxWindow {
  public:
    IconButton(wxWindow *parent, const char *icon, const wxString &tip, std::function<void()> fn,
               const wxString &label = wxEmptyString);
    void SetIcon(const char *icon);
    void SetActive(bool on);
    void SetPrimary(bool on);
    void SetDanger(bool on);
    void SetEnabledState(bool on);
    bool AcceptsFocus() const override { return false; }
    bool AcceptsFocusFromKeyboard() const override { return false; }

  private:
    void OnPaint(wxPaintEvent &);
    std::string icon_;
    wxString label_;
    std::function<void()> fn_;
    bool hover_ = false, active_ = false, primary_ = false, danger_ = false, enabled_ = true;
};

/* Sidebar row: icon, label, optional trailing icon. */
class NavItem : public wxWindow {
  public:
    NavItem(wxWindow *parent, const char *icon, const wxString &label, const char *trailing,
            bool selected, std::function<void()> click, std::function<void()> menu = nullptr);
    bool AcceptsFocus() const override { return false; }
    bool AcceptsFocusFromKeyboard() const override { return false; }

  private:
    void OnPaint(wxPaintEvent &);
    std::string icon_, trailing_;
    wxString label_;
    bool selected_, hover_ = false;
};

struct SaltItem {
    std::string salt;
    std::string blob; /* generated lookback text, empty when hidden */
    bool failed = false;
};

/* Grid or list of salts. */
class SaltView : public wxScrolledWindow {
  public:
    SaltView(wxWindow *parent);
    void SetItems(const std::vector<SaltItem> &items);
    void SetList(bool list);
    void SetZoom(int zoom);
    void SetShow(bool show);
    void SetEmptyText(const wxString &title, const wxString &hint);
    int Selected() const { return sel_; }
    void Select(int idx);
    void Move(int dx, int dy);

    std::function<void(int)> on_select, on_activate, on_menu;

  private:
    void OnPaint(wxPaintEvent &);
    void Relayout();
    wxRect ItemRect(int i) const;
    int HitTest(const wxPoint &p) const;
    void DrawCard(wxGraphicsContext *gc, int i, const wxRect &r);
    void DrawRow(wxGraphicsContext *gc, int i, const wxRect &r);

    std::vector<SaltItem> items_;
    bool list_ = false, show_ = false;
    int zoom_ = 1, cols_ = 1, sel_ = -1, hover_ = -1;
    wxString empty_title_, empty_hint_;
};

struct UserInfo {
    std::string name, hint, active;
    bool unlocked = false;
    struct Profile {
        std::string name, hint, summary;
        bool dated = false;
    };
    std::vector<Profile> profiles;
};

enum {
    ID_NEW_USER = wxID_HIGHEST + 1,
    ID_NEW_PROFILE,
    ID_EDIT,
    ID_REMOVE_PROFILE,
    ID_COPY,
    ID_REMOVE_SALT,
    ID_TOGGLE_SHOW,
    ID_LOOKBACK,
    ID_VIEW,
    ID_RELOAD,
    ID_LOGOUT,
    ID_FIND,
    ID_ZOOM_IN,
    ID_ZOOM_OUT,
    ID_KEYS,
    ID_ABOUT,
};

class KdpFrame : public wxFrame {
  public:
    KdpFrame();
    ~KdpFrame() override;

  private:
    void Build();
    void BuildSidebar(wxWindow *parent);
    wxWindow *BuildMain(wxWindow *parent);
    void RebuildSidebar();
    void UpdateDetails();
    void UpdateToolbar();
    void SetStatusMsg(const wxString &s, bool error = false);

    void RefreshAll();
    void LoadUsers();
    const UserInfo *FindUser(const std::string &name) const;
    const UserInfo::Profile *ActiveProfile() const;
    void LoadSalts();
    void ApplyFilter();
    void PersistSalts();
    bool Derive(const std::string &salt, std::string *blob);
    void ClearCache();

    bool EnsureSession(const std::string &user, kdp_session *sess);
    void SelectUser(const std::string &user);
    void SelectProfile(const std::string &user, const std::string &profile);
    void AddNewUser();
    void EditUser(const std::string &user);
    void RemoveUser(const std::string &user);
    void AddProfile();
    void EditProfile(const std::string &profile);
    void RemoveProfile(const std::string &profile);
    bool ProfileDialog(const wxString &title, bool creating, std::string *name,
                       profile_settings *settings, std::string *password, bool *set_password,
                       std::string *hint);
    bool AskSecret(const wxString &title, const wxString &prompt, const std::string &hint,
                   std::string *out);
    bool ConfirmRemove(const std::string &what);

    void AddSaltFromEntry();
    void RemoveSalt(int idx);
    void CopySalt(int idx);
    void ToggleShow();
    void ChooseLookback();
    void ToggleView();
    void Zoom(int delta);
    void Reload();
    void Logout();
    void ChooseTheme();
    void ChooseLocale();
    void ShowKeys();
    void ShowAbout();
    void UserMenu(const std::string &user);
    void ProfileMenu(const std::string &profile);
    void SaltMenu(int idx);
    void OnKey(wxKeyEvent &e);
    void OnCommand(wxCommandEvent &e);

    wxPanel *root_ = nullptr;
    wxScrolledWindow *nav_ = nullptr;
    wxTextCtrl *entry_ = nullptr;
    SaltView *view_ = nullptr;
    wxScrolledWindow *details_ = nullptr;
    wxStaticText *title_ = nullptr, *subtitle_ = nullptr, *status_ = nullptr, *count_ = nullptr;
    IconButton *show_btn_ = nullptr, *look_btn_ = nullptr, *grid_btn_ = nullptr,
               *list_btn_ = nullptr, *edit_btn_ = nullptr, *add_btn_ = nullptr;

    std::vector<UserInfo> users_;
    std::string active_user_, active_profile_;
    std::vector<std::string> salts_;
    std::vector<SaltItem> shown_;
    std::map<std::string, std::string> cache_;
    std::string selected_;
    int lookback_ = 1;
    int zoom_ = 1;
    bool show_passwords_ = false;
    bool list_view_ = false;
};

/* Session that is wiped when it goes out of scope. */
struct Session {
    kdp_session s{};
    ~Session() { OPENSSL_cleanse(&s, sizeof s); }
    kdp_session *operator->() { return &s; }
    kdp_session *get() { return &s; }
};

inline void Wipe(std::string &s) {
    if (!s.empty()) {
        OPENSSL_cleanse(&s[0], s.size());
    }
    s.clear();
}

/* Helpers shared by the dialogs. */
wxDialog *MakeDialog(wxWindow *parent, const wxString &title, const char *icon, wxBoxSizer **body);
void FinishDialog(wxDialog *dlg, wxBoxSizer *body, const wxString &ok);
wxTextCtrl *AddField(wxDialog *dlg, wxFlexGridSizer *grid, const wxString &label,
                     const wxString &value = wxEmptyString, long style = 0);
void AddRow(wxDialog *dlg, wxFlexGridSizer *grid, const wxString &label, wxWindow *w);

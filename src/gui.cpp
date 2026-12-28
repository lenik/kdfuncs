/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * wxWidgets GUI for kdp.
 */

#include "gui_priv.h"

class KdpApp : public wxApp {
  public:
    bool OnInit() override;
};

wxIMPLEMENT_APP_NO_MAIN(KdpApp);

bool KdpApp::OnInit() {
    if (!wxApp::OnInit()) {
        return false;
    }
    wxInitAllImageHandlers();
    SetLocale(PrefGet("locale", ""));
    SetTheme(PrefGet("theme", GUI_DEFAULT_THEME));
    auto *frame = new KdpFrame();
    frame->Show(true);
    return true;
}

static wxPanel *Panel(wxWindow *parent, const wxColour &bg) {
    auto *p = new wxPanel(parent, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                          wxTAB_TRAVERSAL | wxBORDER_NONE);
    p->SetBackgroundColour(bg);
    p->SetForegroundColour(T().ink);
    return p;
}

static wxStaticText *Label(wxWindow *parent, const wxString &text, const wxColour &fg,
                           double scale = 1.0, bool bold = false) {
    auto *l = new wxStaticText(parent, wxID_ANY, wxEmptyString, wxDefaultPosition, wxDefaultSize,
                               wxST_ELLIPSIZE_END);
    l->SetLabelText(text);
    wxFont f = l->GetFont();
    f.SetFractionalPointSize(f.GetFractionalPointSize() * scale);
    if (bold) {
        f.MakeBold();
    }
    l->SetFont(f);
    l->SetForegroundColour(fg);
    return l;
}

static wxWindow *Rule(wxWindow *parent, bool vertical = false) {
    auto *w = new wxWindow(parent, wxID_ANY, wxDefaultPosition,
                           vertical ? wxSize(1, -1) : wxSize(-1, 1));
    w->SetBackgroundColour(T().border);
    w->SetMinSize(vertical ? wxSize(1, -1) : wxSize(-1, 1));
    return w;
}

KdpFrame::KdpFrame()
    : wxFrame(nullptr, wxID_ANY, "kdp", wxDefaultPosition, wxSize(1120, 700)) {
    SetMinSize(wxSize(820, 520));
    wxIcon icon;
    icon.CopyFromBitmap(Icon("shield-lock", 64, T().accent));
    SetIcon(icon);

    list_view_ = PrefGet("view", "grid") == "list";
    zoom_ = std::max(0, std::min(2, atoi(PrefGet("zoom", "1").c_str())));

    kdp_session sess;
    if (session_load(&sess) == 0) {
        active_user_ = sess.user;
    }
    OPENSSL_cleanse(&sess, sizeof sess);
    LoadUsers();
    if (!FindUser(active_user_)) {
        active_user_ = users_.empty() ? "" : users_.front().name;
    }
    if (const UserInfo *u = FindUser(active_user_)) {
        active_profile_ = u->active;
    }

    Build();
    LoadSalts();

    wxAcceleratorEntry acc[] = {
        {wxACCEL_CTRL, 'N', ID_NEW_USER},
        {wxACCEL_CTRL | wxACCEL_SHIFT, 'N', ID_NEW_PROFILE},
        {wxACCEL_CTRL, 'E', ID_EDIT},
        {wxACCEL_CTRL, 'G', ID_COPY},
        {wxACCEL_CTRL, 'H', ID_TOGGLE_SHOW},
        {wxACCEL_CTRL, 'B', ID_LOOKBACK},
        {wxACCEL_CTRL, 'T', ID_VIEW},
        {wxACCEL_CTRL, 'R', ID_RELOAD},
        {wxACCEL_CTRL, 'L', ID_LOGOUT},
        {wxACCEL_CTRL, 'F', ID_FIND},
        {wxACCEL_CTRL, '=', ID_ZOOM_IN},
        {wxACCEL_CTRL, '+', ID_ZOOM_IN},
        {wxACCEL_CTRL, '-', ID_ZOOM_OUT},
        {wxACCEL_CTRL, 'Q', wxID_EXIT},
        {wxACCEL_NORMAL, WXK_F1, ID_KEYS},
    };
    SetAcceleratorTable(wxAcceleratorTable(WXSIZEOF(acc), acc));
    Bind(wxEVT_MENU, &KdpFrame::OnCommand, this);
    Bind(wxEVT_CHAR_HOOK, &KdpFrame::OnKey, this);
    Centre();
}

KdpFrame::~KdpFrame() { ClearCache(); }

void KdpFrame::Build() {
    Freeze();
    if (root_) {
        root_->Destroy();
    }
    const Theme &t = T();
    SetBackgroundColour(t.bg);
    SetForegroundColour(t.ink);
    SetLayoutDirection(wxLayout_LeftToRight);
    root_ = Panel(this, t.bg);
    auto *row = new wxBoxSizer(wxHORIZONTAL);

    wxPanel *side = Panel(root_, t.sidebar);
    side->SetMinSize(wxSize(240, -1));
    BuildSidebar(side);
    row->Add(side, 0, wxEXPAND);
    row->Add(Rule(root_, true), 0, wxEXPAND);
    row->Add(BuildMain(root_), 1, wxEXPAND);
    root_->SetSizer(row);

    auto *outer = new wxBoxSizer(wxVERTICAL);
    outer->Add(root_, 1, wxEXPAND);
    SetSizer(outer, true);
    RebuildSidebar();
    Layout();
    Thaw();
    UpdateToolbar();
    UpdateDetails();
    view_->SetFocus();
}

void KdpFrame::BuildSidebar(wxWindow *parent) {
    const Theme &t = T();
    auto *col = new wxBoxSizer(wxVERTICAL);

    auto *brand = new wxBoxSizer(wxHORIZONTAL);
    brand->Add(new wxStaticBitmap(parent, wxID_ANY, Icon("shield-lock", 28, t.accent)), 0,
               wxALIGN_CENTER_VERTICAL | wxRIGHT, 10);
    brand->Add(Label(parent, "kdp", t.accent, 1.5, true), 0, wxALIGN_CENTER_VERTICAL);
    col->Add(brand, 0, wxEXPAND | wxALL, 16);
    col->Add(Rule(parent), 0, wxEXPAND | wxLEFT | wxRIGHT, 12);

    nav_ = new wxScrolledWindow(parent, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                                wxVSCROLL | wxBORDER_NONE);
    nav_->SetBackgroundColour(t.sidebar);
    nav_->SetScrollRate(0, 12);
    nav_->SetSizer(new wxBoxSizer(wxVERTICAL));
    col->Add(nav_, 1, wxEXPAND | wxLEFT | wxRIGHT, 10);

    col->Add(Rule(parent), 0, wxEXPAND | wxLEFT | wxRIGHT, 12);
    auto *tools = new wxBoxSizer(wxHORIZONTAL);
    tools->Add(new IconButton(parent, "palette", U(_("Theme")), [this] { ChooseTheme(); }), 0,
               wxRIGHT, 4);
    tools->Add(new IconButton(parent, "language", U(_("Language")), [this] { ChooseLocale(); }),
               0, wxRIGHT, 4);
    tools->Add(new IconButton(parent, "keyboard", U(_("Keyboard shortcuts")), [this] { ShowKeys(); }),
               0, wxRIGHT, 4);
    tools->Add(new IconButton(parent, "info-circle", U(_("About")), [this] { ShowAbout(); }));
    col->Add(tools, 0, wxLEFT | wxRIGHT | wxTOP, 10);
    col->Add(new NavItem(parent, "logout", U(_("Log out")), nullptr, false, [this] { Logout(); }),
             0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, 10);
    col->Add(new NavItem(parent, "door-exit", U(_("Exit")), nullptr, false, [this] { Close(true); }),
             0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 10);
    parent->SetSizer(col);
}

static bool FocusInside(wxWindow *w) {
    for (wxWindow *f = wxWindow::FindFocus(); f; f = f->GetParent()) {
        if (f == w) {
            return true;
        }
    }
    return false;
}

void KdpFrame::RebuildSidebar() {
    const Theme &t = T();
    if (view_ && FocusInside(nav_)) {
        view_->SetFocus();
    }
    nav_->Freeze();
    nav_->DestroyChildren();
    wxSizer *s = nav_->GetSizer();
    s->Clear(false);

    auto section = [&](const wxString &text, const char *icon, const wxString &tip,
                       std::function<void()> fn) {
        auto *h = new wxBoxSizer(wxHORIZONTAL);
        h->Add(Label(nav_, text, t.muted, 0.85, true), 1, wxALIGN_CENTER_VERTICAL | wxLEFT, 8);
        if (fn) {
            h->Add(new IconButton(nav_, icon, tip, std::move(fn)), 0, wxALIGN_CENTER_VERTICAL);
        }
        s->Add(h, 0, wxEXPAND | wxTOP, 10);
    };

    section(U(_("USERS")), "user-plus", U(_("New user")), [this] { AddNewUser(); });
    for (const UserInfo &u : users_) {
        std::string name = u.name;
        auto *item = new NavItem(nav_, "user", U(name), u.unlocked ? "lock-open" : "lock",
                                 name == active_user_, [this, name] { SelectUser(name); },
                                 [this, name] { UserMenu(name); });
        if (!u.hint.empty()) {
            item->SetToolTip(U(u.hint));
        }
        s->Add(item, 0, wxEXPAND | wxBOTTOM, 2);
    }

    if (const UserInfo *u = FindUser(active_user_)) {
        section(U(_("PROFILES")), "folder-plus", U(_("New profile")), [this] { AddProfile(); });
        for (const auto &p : u->profiles) {
            std::string user = u->name, name = p.name;
            auto *item = new NavItem(nav_, p.dated ? "calendar" : "key", U(name), nullptr,
                                     name == active_profile_,
                                     [this, user, name] { SelectProfile(user, name); },
                                     [this, name] { ProfileMenu(name); });
            item->SetToolTip(U(p.hint.empty() ? p.summary : p.summary + "\n" + p.hint));
            s->Add(item, 0, wxEXPAND | wxBOTTOM, 2);
        }
    }
    nav_->FitInside();
    nav_->Layout();
    nav_->Thaw();
}

wxWindow *KdpFrame::BuildMain(wxWindow *parent) {
    const Theme &t = T();
    wxPanel *main = Panel(parent, t.bg);
    auto *col = new wxBoxSizer(wxVERTICAL);

    wxPanel *head = Panel(main, t.surface);
    auto *hs = new wxBoxSizer(wxVERTICAL);

    auto *top = new wxBoxSizer(wxHORIZONTAL);
    auto *titles = new wxBoxSizer(wxVERTICAL);
    title_ = Label(head, "", t.ink, 1.3, true);
    subtitle_ = Label(head, "", t.muted, 0.9);
    titles->Add(title_, 0, wxEXPAND);
    titles->Add(subtitle_, 0, wxEXPAND | wxTOP, 2);
    top->Add(titles, 1, wxALIGN_CENTER_VERTICAL);

    auto tool = [&](const char *icon, const wxString &tip, std::function<void()> fn) {
        auto *b = new IconButton(head, icon, tip, std::move(fn));
        top->Add(b, 0, wxALIGN_CENTER_VERTICAL | wxLEFT, 2);
        return b;
    };
    edit_btn_ = tool("settings", U(_("Edit profile")), [this] { EditProfile(active_profile_); });
    show_btn_ = tool("eye", U(_("Show or hide passwords")), [this] { ToggleShow(); });
    look_btn_ = tool("history", U(_("Lookback")), [this] { ChooseLookback(); });
    tool("zoom-out", U(_("Zoom out")), [this] { Zoom(-1); });
    tool("zoom-in", U(_("Zoom in")), [this] { Zoom(1); });
    grid_btn_ = tool("layout-grid", U(_("Grid view")), [this] {
        if (list_view_) {
            ToggleView();
        }
    });
    list_btn_ = tool("list-details", U(_("List view")), [this] {
        if (!list_view_) {
            ToggleView();
        }
    });
    tool("refresh", U(_("Reload")), [this] { Reload(); });
    hs->Add(top, 0, wxEXPAND | wxALL, 14);

    auto *search = new wxBoxSizer(wxHORIZONTAL);
    search->Add(new wxStaticBitmap(head, wxID_ANY, Icon("search", 18, t.muted)), 0,
                wxALIGN_CENTER_VERTICAL | wxRIGHT, 8);
    entry_ = new wxTextCtrl(head, wxID_ANY, wxEmptyString, wxDefaultPosition, wxSize(-1, 34),
                            wxTE_PROCESS_ENTER);
    entry_->SetHint(U(_("Search or type a new salt and press Enter")));
    entry_->SetBackgroundColour(t.surface);
    entry_->SetForegroundColour(t.ink);
    entry_->Bind(wxEVT_TEXT, [this](wxCommandEvent &) { ApplyFilter(); });
    entry_->Bind(wxEVT_TEXT_ENTER, [this](wxCommandEvent &) { AddSaltFromEntry(); });
    search->Add(entry_, 1, wxALIGN_CENTER_VERTICAL);
    add_btn_ = new IconButton(head, "plus", U(_("Add salt")), [this] { AddSaltFromEntry(); },
                              U(_("Add")));
    add_btn_->SetPrimary(true);
    search->Add(add_btn_, 0, wxALIGN_CENTER_VERTICAL | wxLEFT, 8);
    hs->Add(search, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 14);
    head->SetSizer(hs);
    col->Add(head, 0, wxEXPAND);
    col->Add(Rule(main), 0, wxEXPAND);

    auto *body = new wxBoxSizer(wxHORIZONTAL);
    view_ = new SaltView(main);
    view_->SetList(list_view_);
    view_->SetZoom(zoom_);
    view_->SetShow(show_passwords_);
    view_->on_select = [this](int i) {
        selected_ = (i >= 0 && i < (int)shown_.size()) ? shown_[i].salt : "";
        UpdateDetails();
    };
    view_->on_activate = [this](int i) { CopySalt(i); };
    view_->on_menu = [this](int i) { SaltMenu(i); };
    body->Add(view_, 1, wxEXPAND);
    body->Add(Rule(main, true), 0, wxEXPAND);
    details_ = new wxScrolledWindow(main, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                                    wxVSCROLL | wxBORDER_NONE);
    details_->SetBackgroundColour(t.surface);
    details_->SetScrollRate(0, 12);
    details_->SetMinSize(wxSize(280, -1));
    details_->SetSizer(new wxBoxSizer(wxVERTICAL));
    body->Add(details_, 0, wxEXPAND);
    col->Add(body, 1, wxEXPAND);

    col->Add(Rule(main), 0, wxEXPAND);
    wxPanel *bar = Panel(main, t.surface2);
    auto *bs = new wxBoxSizer(wxHORIZONTAL);
    status_ = Label(bar, U(_("Double-click a salt to copy its password")), t.muted, 0.9);
    count_ = Label(bar, "", t.muted, 0.9);
    bs->Add(status_, 1, wxALIGN_CENTER_VERTICAL | wxLEFT, 12);
    bs->Add(count_, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 12);
    auto *wrap = new wxBoxSizer(wxVERTICAL);
    wrap->Add(bs, 0, wxEXPAND | wxTOP | wxBOTTOM, 5);
    bar->SetSizer(wrap);
    col->Add(bar, 0, wxEXPAND);

    main->SetSizer(col);
    return main;
}

void KdpFrame::SetStatusMsg(const wxString &s, bool error) {
    status_->SetForegroundColour(error ? T().danger : T().ink);
    status_->SetLabelText(s);
    status_->GetParent()->Layout();
}

void KdpFrame::UpdateToolbar() {
    const UserInfo::Profile *p = ActiveProfile();
    if (p) {
        title_->SetLabelText(U(active_user_) + U("  /  ") + U(p->name));
        subtitle_->SetLabelText(U(p->summary));
    } else if (!active_user_.empty()) {
        title_->SetLabelText(U(active_user_));
        subtitle_->SetLabelText(U(_("No profile selected")));
    } else {
        title_->SetLabelText(U(_("Welcome to kdp")));
        subtitle_->SetLabelText(U(_("Create a user to get started")));
    }
    edit_btn_->SetEnabledState(p != nullptr);
    show_btn_->SetEnabledState(p != nullptr);
    show_btn_->SetIcon(show_passwords_ ? "eye-off" : "eye");
    show_btn_->SetActive(show_passwords_);
    look_btn_->SetEnabledState(p && p->dated);
    look_btn_->SetActive(p && p->dated && lookback_ > 1);
    grid_btn_->SetActive(!list_view_);
    list_btn_->SetActive(list_view_);
    add_btn_->SetEnabledState(!active_user_.empty());
    entry_->Enable(!active_user_.empty());
    title_->GetParent()->Layout();
}

void KdpFrame::UpdateDetails() {
    const Theme &t = T();
    if (FocusInside(details_)) {
        view_->SetFocus();
    }
    details_->Freeze();
    details_->DestroyChildren();
    wxSizer *s = details_->GetSizer();
    s->Clear(false);
    auto *inner = new wxBoxSizer(wxVERTICAL);

    int idx = view_->Selected();
    const UserInfo::Profile *p = ActiveProfile();
    if (idx < 0 || idx >= (int)shown_.size()) {
        if (p) {
            inner->Add(new wxStaticBitmap(details_, wxID_ANY, Icon("key", 40, t.accent)), 0,
                       wxBOTTOM, 12);
            inner->Add(Label(details_, U(p->name), t.ink, 1.2, true), 0, wxEXPAND);
            inner->Add(Label(details_, U(_("Profile")), t.muted, 0.9), 0, wxEXPAND | wxBOTTOM, 12);
            auto *sum = new wxStaticText(details_, wxID_ANY, wxControl::EscapeMnemonics(U(p->summary)));
            sum->SetForegroundColour(t.ink);
            sum->Wrap(240);
            inner->Add(sum, 0, wxEXPAND | wxBOTTOM, 12);
            if (!p->hint.empty()) {
                auto *h = new wxBoxSizer(wxHORIZONTAL);
                h->Add(new wxStaticBitmap(details_, wxID_ANY, Icon("message-circle", 16, t.muted)),
                       0, wxRIGHT, 6);
                auto *hl = new wxStaticText(details_, wxID_ANY, wxControl::EscapeMnemonics(U(p->hint)));
                hl->SetForegroundColour(t.muted);
                hl->Wrap(210);
                h->Add(hl, 1);
                inner->Add(h, 0, wxEXPAND | wxBOTTOM, 12);
            }
            inner->Add(new IconButton(details_, "pencil", U(_("Edit profile")),
                                      [this] { EditProfile(active_profile_); },
                                      U(_("Edit profile"))),
                       0, wxEXPAND);
        } else if (active_user_.empty()) {
            auto *b = new IconButton(details_, "user-plus", U(_("New user")),
                                     [this] { AddNewUser(); }, U(_("New user")));
            b->SetPrimary(true);
            inner->Add(b, 0, wxEXPAND);
        } else {
            auto *b = new IconButton(details_, "folder-plus", U(_("New profile")),
                                     [this] { AddProfile(); }, U(_("New profile")));
            b->SetPrimary(true);
            inner->Add(b, 0, wxEXPAND);
        }
    } else {
        const SaltItem &it = shown_[idx];
        inner->Add(new wxStaticBitmap(details_, wxID_ANY, Icon(SaltIcon(it.salt), 40, t.accent)),
                   0, wxBOTTOM, 12);
        auto *name = new wxStaticText(details_, wxID_ANY, wxControl::EscapeMnemonics(U(it.salt)));
        wxFont f = name->GetFont();
        f.SetFractionalPointSize(f.GetFractionalPointSize() * 1.2);
        name->SetFont(f.Bold());
        name->SetForegroundColour(t.ink);
        name->Wrap(240);
        inner->Add(name, 0, wxEXPAND);
        inner->Add(Label(details_, U(_("Salt")), t.muted, 0.9), 0, wxEXPAND | wxBOTTOM, 14);

        wxPanel *box = Panel(details_, t.surface2);
        auto *bx = new wxBoxSizer(wxVERTICAL);
        wxFont mono(GetFont().GetPointSize(), wxFONTFAMILY_TELETYPE, wxFONTSTYLE_NORMAL,
                    wxFONTWEIGHT_NORMAL);
        if (show_passwords_ && !it.blob.empty()) {
            wxString all = U(it.blob);
            all.Trim();
            for (const wxString &line : wxSplit(all, '\n')) {
                auto *l = new wxStaticText(box, wxID_ANY, wxEmptyString);
                l->SetFont(mono);
                l->SetForegroundColour(t.ink);
                wxString wrapped, cur;
                for (wxUniChar c : line) {
                    if (!cur.empty() && l->GetTextExtent(cur + c).x > 220) {
                        wrapped += cur + "\n";
                        cur.clear();
                    }
                    cur += c;
                }
                l->SetLabelText(wrapped + cur);
                bx->Add(l, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, 8);
            }
        } else {
            auto *l = new wxStaticText(box, wxID_ANY,
                                       it.failed ? U(_("(generate failed)")) : U("••••••••••••"));
            l->SetFont(mono);
            l->SetForegroundColour(it.failed ? t.danger : t.muted);
            bx->Add(l, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, 8);
        }
        bx->AddSpacer(8);
        box->SetSizer(bx);
        inner->Add(box, 0, wxEXPAND | wxBOTTOM, 14);

        auto *copy = new IconButton(details_, "copy", U(_("Copy password")),
                                    [this, idx] { CopySalt(idx); }, U(_("Copy password")));
        copy->SetPrimary(true);
        copy->SetEnabledState(p != nullptr);
        inner->Add(copy, 0, wxEXPAND | wxBOTTOM, 8);
        inner->Add(new IconButton(details_, show_passwords_ ? "eye-off" : "eye",
                                  U(_("Show or hide passwords")), [this] { ToggleShow(); },
                                  show_passwords_ ? U(_("Hide passwords")) : U(_("Show passwords"))),
                   0, wxEXPAND | wxBOTTOM, 8);
        auto *rm = new IconButton(details_, "trash", U(_("Remove salt")),
                                  [this, idx] { RemoveSalt(idx); }, U(_("Remove salt")));
        rm->SetDanger(true);
        inner->Add(rm, 0, wxEXPAND);
    }
    s->Add(inner, 1, wxEXPAND | wxALL, 18);
    details_->FitInside();
    details_->Layout();
    details_->Thaw();
}

void KdpFrame::OnCommand(wxCommandEvent &e) {
    switch (e.GetId()) {
    case ID_NEW_USER: AddNewUser(); break;
    case ID_NEW_PROFILE: AddProfile(); break;
    case ID_EDIT: EditProfile(active_profile_); break;
    case ID_COPY: CopySalt(view_->Selected()); break;
    case ID_TOGGLE_SHOW: ToggleShow(); break;
    case ID_LOOKBACK: ChooseLookback(); break;
    case ID_VIEW: ToggleView(); break;
    case ID_RELOAD: Reload(); break;
    case ID_LOGOUT: Logout(); break;
    case ID_FIND: entry_->SetFocus(); break;
    case ID_ZOOM_IN: Zoom(1); break;
    case ID_ZOOM_OUT: Zoom(-1); break;
    case ID_KEYS: ShowKeys(); break;
    case ID_ABOUT: ShowAbout(); break;
    case ID_REMOVE_PROFILE: RemoveProfile(active_profile_); break;
    case ID_REMOVE_SALT: RemoveSalt(view_->Selected()); break;
    case wxID_EXIT: Close(true); break;
    default: e.Skip();
    }
}

void KdpFrame::OnKey(wxKeyEvent &e) {
    int k = e.GetKeyCode();
    wxWindow *focus = wxWindow::FindFocus();
    if (focus == entry_) {
        if (k == WXK_ESCAPE) {
            entry_->Clear();
            view_->SetFocus();
            return;
        }
        if (k == WXK_DOWN) {
            view_->SetFocus();
            if (view_->Selected() < 0) {
                view_->Move(0, 0);
            }
            return;
        }
        e.Skip();
        return;
    }
    if (focus == view_ && !e.HasAnyModifiers()) {
        switch (k) {
        case WXK_LEFT: view_->Move(-1, 0); return;
        case WXK_RIGHT: view_->Move(1, 0); return;
        case WXK_UP: view_->Move(0, -1); return;
        case WXK_DOWN: view_->Move(0, 1); return;
        case WXK_RETURN:
        case WXK_NUMPAD_ENTER: CopySalt(view_->Selected()); return;
        case WXK_DELETE: RemoveSalt(view_->Selected()); return;
        case WXK_ESCAPE: view_->Select(-1); return;
        }
    }
    if (focus == view_ && e.ControlDown() && k == 'C') {
        CopySalt(view_->Selected());
        return;
    }
    e.Skip();
}

extern "C" int kdp_gui_main(void) {
    char arg0[] = "kdp";
    char *argv[] = {arg0, nullptr};
    int argc = 1;
    return wxEntry(argc, argv);
}

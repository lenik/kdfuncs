/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * GUI state and actions.
 */

#include "gui_priv.h"

static std::string Summary(const vault_profile &p) {
    char strat[16];
    strategy_format(p.strategy, strat, sizeof strat);
    char buf[160];
    snprintf(buf, sizeof buf, "%s · %s · %u · %s", charset_name(p.charset),
             p.type == KDF_ARGON2 ? "argon2" : "pbkdf2", p.length, strat);
    std::string s = buf;
    if (p.include_year && p.include_month) {
        s += " · @YYYYMM";
    } else if (p.include_year) {
        s += " · @YYYY";
    } else if (p.include_month) {
        s += " · @MM";
    }
    return s;
}

static int FillUser(const char *user, void *arg) {
    auto *out = static_cast<std::vector<UserInfo> *>(arg);
    vault v;
    if (vault_load(user, &v) != 0) {
        return 0;
    }
    UserInfo u;
    u.name = user;
    u.hint = v.hint;
    u.active = v.active_profile;
    if (u.active.empty() && v.nprofiles > 0) {
        u.active = v.profiles[0].name;
    }
    Session mem;
    u.unlocked = session_memory_get(user, mem.get()) == 0;
    for (size_t i = 0; i < v.nprofiles; i++) {
        const vault_profile &p = v.profiles[i];
        u.profiles.push_back({p.name, p.hint, Summary(p), p.include_year || p.include_month});
    }
    vault_free(&v);
    out->push_back(std::move(u));
    return 0;
}

void KdpFrame::LoadUsers() {
    users_.clear();
    vault_foreach_user(FillUser, &users_);
    std::sort(users_.begin(), users_.end(),
              [](const UserInfo &a, const UserInfo &b) { return a.name < b.name; });
}

const UserInfo *KdpFrame::FindUser(const std::string &name) const {
    for (const UserInfo &u : users_) {
        if (u.name == name) {
            return &u;
        }
    }
    return nullptr;
}

const UserInfo::Profile *KdpFrame::ActiveProfile() const {
    const UserInfo *u = FindUser(active_user_);
    if (!u) {
        return nullptr;
    }
    for (const auto &p : u->profiles) {
        if (p.name == active_profile_) {
            return &p;
        }
    }
    return nullptr;
}

void KdpFrame::RefreshAll() {
    LoadUsers();
    if (!FindUser(active_user_)) {
        active_user_ = users_.empty() ? "" : users_.front().name;
        active_profile_.clear();
        selected_.clear();
    }
    if (const UserInfo *u = FindUser(active_user_)) {
        if (!ActiveProfile()) {
            active_profile_ = u->active;
        }
    }
    RebuildSidebar();
    LoadSalts();
}

void KdpFrame::ClearCache() {
    for (auto &kv : cache_) {
        Wipe(kv.second);
    }
    cache_.clear();
}

void KdpFrame::LoadSalts() {
    salts_.clear();
    if (!active_user_.empty()) {
        auto buf = std::make_unique<char[][256]>(SESSION_MAX_SALTS);
        int n = 0;
        if (session_load_salts(active_user_.c_str(), buf.get(), SESSION_MAX_SALTS, &n) == 0) {
            for (int i = 0; i < n; i++) {
                salts_.push_back(buf[i]);
            }
        }
    }
    ClearCache();
    if (show_passwords_ && ActiveProfile() && !salts_.empty()) {
        Session sess;
        vault v;
        if (EnsureSession(active_user_, sess.get()) && vault_load(active_user_.c_str(), &v) == 0) {
            snprintf(v.active_profile, sizeof v.active_profile, "%s", active_profile_.c_str());
            wxBusyCursor busy;
            char blob[8192];
            for (const std::string &salt : salts_) {
                if (generate_lookback_text(sess.get(), &v, salt.c_str(), lookback_, blob,
                                           sizeof blob) == 0) {
                    cache_[salt] = blob;
                }
            }
            OPENSSL_cleanse(blob, sizeof blob);
            vault_free(&v);
        } else {
            show_passwords_ = false;
        }
    }
    view_->SetShow(show_passwords_);
    UpdateToolbar();
    ApplyFilter();
}

void KdpFrame::ApplyFilter() {
    wxString q = entry_->GetValue().Lower();
    q.Trim().Trim(false);
    for (SaltItem &it : shown_) {
        Wipe(it.blob);
    }
    shown_.clear();
    int sel = -1;
    bool derive = show_passwords_ && ActiveProfile();
    for (const std::string &salt : salts_) {
        if (!q.empty() && !U(salt).Lower().Contains(q)) {
            continue;
        }
        SaltItem it;
        it.salt = salt;
        if (derive) {
            auto c = cache_.find(salt);
            if (c != cache_.end()) {
                it.blob = c->second;
            } else {
                it.failed = true;
            }
        }
        if (salt == selected_) {
            sel = (int)shown_.size();
        }
        shown_.push_back(std::move(it));
    }
    if (active_user_.empty()) {
        view_->SetEmptyText(U(_("No users yet")), U(_("Press Ctrl+N to create your first user")));
    } else if (!q.empty()) {
        view_->SetEmptyText(U(_("No matching salt")), U(_("Press Enter to add this salt")));
    } else {
        view_->SetEmptyText(U(_("No salts yet")),
                            U(_("Type a site or service name above and press Enter")));
    }
    view_->SetItems(shown_);
    count_->SetLabelText(wxString::Format(U(_("%d salts")), (int)shown_.size()));
    count_->GetParent()->Layout();
    std::string keep = selected_;
    view_->Select(sel);
    if (sel < 0) {
        selected_ = keep;
    }
}

void KdpFrame::PersistSalts() {
    if (active_user_.empty()) {
        return;
    }
    auto buf = std::make_unique<char[][256]>(SESSION_MAX_SALTS);
    int n = std::min((int)salts_.size(), SESSION_MAX_SALTS);
    for (int i = 0; i < n; i++) {
        snprintf(buf[i], sizeof buf[i], "%s", salts_[i].c_str());
    }
    session_save_salts(active_user_.c_str(), buf.get(), n);
}

bool KdpFrame::Derive(const std::string &salt, std::string *blob) {
    Session sess;
    if (!EnsureSession(active_user_, sess.get())) {
        return false;
    }
    vault v;
    if (vault_load(active_user_.c_str(), &v) != 0) {
        SetStatusMsg(U(_("failed to load vault")), true);
        return false;
    }
    snprintf(v.active_profile, sizeof v.active_profile, "%s", active_profile_.c_str());
    char text[8192];
    wxBusyCursor busy;
    bool ok = generate_lookback_text(sess.get(), &v, salt.c_str(), lookback_, text, sizeof text) == 0;
    if (ok) {
        char copy[4096];
        generate_clipboard_text(&v, text, copy, sizeof copy);
        *blob = copy;
        OPENSSL_cleanse(copy, sizeof copy);
    } else {
        SetStatusMsg(U(_("generate failed")), true);
    }
    OPENSSL_cleanse(text, sizeof text);
    vault_free(&v);
    return ok;
}

bool KdpFrame::EnsureSession(const std::string &user, kdp_session *sess) {
    if (session_load(sess) == 0 && sess->user == user) {
        return true;
    }
    if (auth_try_unlock(user.c_str(), sess) == 0) {
        LoadUsers();
        RebuildSidebar();
        return true;
    }
    vault v;
    if (vault_load(user.c_str(), &v) != 0) {
        SetStatusMsg(U(_("failed to load vault")), true);
        return false;
    }
    wxString prompt = wxString::Format(U(_("Passphrase for %s:")), U(user));
    std::string pps;
    for (;;) {
        if (!AskSecret(U(_("Unlock")), prompt, v.hint, &pps)) {
            vault_free(&v);
            SetStatusMsg(U(_("cancelled")));
            return false;
        }
        if (!v.has_passphrase) {
            std::string again;
            bool same = AskSecret(U(_("Unlock")), U(_("Confirm:")), "", &again) && again == pps;
            Wipe(again);
            if (!same) {
                Wipe(pps);
                vault_free(&v);
                SetStatusMsg(U(_("entries do not match")), true);
                return false;
            }
            if (vault_create_user(&v, pps.c_str(), nullptr) != 0 || vault_save(&v) != 0) {
                Wipe(pps);
                vault_free(&v);
                SetStatusMsg(U(_("failed to create vault passphrase")), true);
                return false;
            }
            break;
        }
        wxBusyCursor busy;
        if (vault_check_passphrase(&v, pps.c_str()) == 0) {
            break;
        }
        Wipe(pps);
        SetStatusMsg(U(_("invalid passphrase")), true);
        prompt = U(_("invalid passphrase")) + "\n" +
                 wxString::Format(U(_("Passphrase for %s:")), U(user));
    }
    vault_free(&v);
    memset(sess, 0, sizeof *sess);
    snprintf(sess->user, sizeof sess->user, "%s", user.c_str());
    snprintf(sess->passphrase, sizeof sess->passphrase, "%s", pps.c_str());
    Wipe(pps);
    sess->expire = session_default_expire();
    if (session_save(sess) != 0) {
        SetStatusMsg(U(_("failed to save session")), true);
        return false;
    }
    LoadUsers();
    RebuildSidebar();
    return true;
}

static void ReuseSession(const std::string &user) {
    Session sess;
    (void)auth_try_unlock(user.c_str(), sess.get());
}

void KdpFrame::SelectUser(const std::string &user) {
    if (user == active_user_) {
        return;
    }
    ReuseSession(user);
    active_user_ = user;
    active_profile_.clear();
    selected_.clear();
    entry_->ChangeValue(wxEmptyString);
    RefreshAll();
    SetStatusMsg(wxString::Format(U(_("active: %s")), U(user)));
}

void KdpFrame::SelectProfile(const std::string &user, const std::string &profile) {
    vault v;
    if (vault_load(user.c_str(), &v) != 0) {
        SetStatusMsg(U(_("failed to load vault")), true);
        return;
    }
    if (vault_find_profile(&v, profile.c_str()) < 0) {
        vault_free(&v);
        SetStatusMsg(U(_("profile not found")), true);
        return;
    }
    snprintf(v.active_profile, sizeof v.active_profile, "%s", profile.c_str());
    int rc = vault_save(&v);
    vault_free(&v);
    if (rc != 0) {
        SetStatusMsg(U(_("failed to save vault")), true);
        return;
    }
    ReuseSession(user);
    active_user_ = user;
    active_profile_ = profile;
    RefreshAll();
    SetStatusMsg(wxString::Format(U(_("active: %s - %s")), U(user), U(profile)));
}

void KdpFrame::RemoveUser(const std::string &user) {
    vault v;
    if (vault_load(user.c_str(), &v) != 0) {
        SetStatusMsg(U(_("failed to load vault")), true);
        return;
    }
    bool has_profiles = v.nprofiles > 0;
    bool locked = v.has_passphrase;
    vault_free(&v);
    if (has_profiles) {
        SetStatusMsg(U(_("remove profiles first")), true);
        return;
    }
    if (!ConfirmRemove(user)) {
        return;
    }
    Session sess;
    if (locked && !EnsureSession(user, sess.get())) {
        return;
    }
    if (vault_delete_user(user.c_str()) != 0) {
        SetStatusMsg(U(_("failed to remove user")), true);
        return;
    }
    if (session_load(sess.get()) == 0 && user == sess->user) {
        char path[512];
        if (session_path(path, sizeof path) == 0) {
            unlink(path);
        }
    }
    session_memory_forget(user.c_str());
    RefreshAll();
    SetStatusMsg(U(_("user removed")));
}

void KdpFrame::RemoveProfile(const std::string &profile) {
    std::string user = active_user_, name = profile;
    if (user.empty() || name.empty() || !ConfirmRemove(name)) {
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
    vault_remove_profile(&v, name.c_str());
    int rc = vault_save(&v);
    vault_free(&v);
    if (rc != 0) {
        SetStatusMsg(U(_("failed to save vault")), true);
        return;
    }
    RefreshAll();
    SetStatusMsg(U(_("profile removed")));
}

void KdpFrame::AddSaltFromEntry() {
    if (active_user_.empty()) {
        SetStatusMsg(U(_("select a user first")), true);
        return;
    }
    wxString value = entry_->GetValue();
    value.Trim().Trim(false);
    if (value.empty()) {
        entry_->SetFocus();
        return;
    }
    std::string salt = S(value);
    if (salt.size() >= 256 || salt.find_first_of("\r\n") != std::string::npos) {
        SetStatusMsg(U(_("invalid salt")), true);
        return;
    }
    bool exists = std::find(salts_.begin(), salts_.end(), salt) != salts_.end();
    if (!exists) {
        if ((int)salts_.size() >= SESSION_MAX_SALTS) {
            SetStatusMsg(U(_("too many salts")), true);
            return;
        }
        salts_.push_back(salt);
        PersistSalts();
    }
    selected_ = salt;
    entry_->ChangeValue(wxEmptyString);
    LoadSalts();
    view_->SetFocus();
    SetStatusMsg(exists ? U(_("salt already listed")) : U(_("salt added")));
}

void KdpFrame::RemoveSalt(int idx) {
    if (idx < 0 || idx >= (int)shown_.size()) {
        SetStatusMsg(U(_("no salt selected")), true);
        return;
    }
    std::string salt = shown_[idx].salt;
    if (session_remove_salt(active_user_.c_str(), salt.c_str()) != 0) {
        SetStatusMsg(U(_("failed to remove salt")), true);
        return;
    }
    salts_.erase(std::remove(salts_.begin(), salts_.end(), salt), salts_.end());
    PersistSalts();
    selected_.clear();
    if (shown_.size() > 1) {
        selected_ = shown_[idx + 1 < (int)shown_.size() ? idx + 1 : idx - 1].salt;
    }
    ApplyFilter();
    SetStatusMsg(U(_("salt removed")));
}

void KdpFrame::CopySalt(int idx) {
    if (idx < 0 || idx >= (int)shown_.size()) {
        SetStatusMsg(U(_("no salt selected")), true);
        return;
    }
    if (!ActiveProfile()) {
        SetStatusMsg(U(_("select a profile first")), true);
        return;
    }
    std::string salt = shown_[idx].salt;
    std::string pw;
    if (!Derive(salt, &pw)) {
        return;
    }
    if (wxTheClipboard->Open()) {
        wxTheClipboard->SetData(new wxTextDataObject(U(pw)));
        wxTheClipboard->Flush();
        wxTheClipboard->Close();
        schedule_clipboard_clear(pw.c_str(), 0);
        SetStatusMsg(wxString::Format(U(_("Copied password for %s")), U(salt)));
    } else if (copy_to_clipboard(pw.c_str(), 0) == 0) {
        SetStatusMsg(wxString::Format(U(_("Copied password for %s")), U(salt)));
    } else {
        SetStatusMsg(U(_("clipboard copy failed")), true);
    }
    Wipe(pw);
}

void KdpFrame::ToggleShow() {
    if (!ActiveProfile()) {
        return;
    }
    show_passwords_ = !show_passwords_;
    if (show_passwords_) {
        Session sess;
        if (!EnsureSession(active_user_, sess.get())) {
            show_passwords_ = false;
            return;
        }
    }
    LoadSalts();
    SetStatusMsg(U(show_passwords_ ? _("password display on") : _("password display off")));
}

void KdpFrame::ToggleView() {
    list_view_ = !list_view_;
    PrefSet("view", list_view_ ? "list" : "grid");
    view_->SetList(list_view_);
    UpdateToolbar();
}

void KdpFrame::Zoom(int delta) {
    zoom_ = std::max(0, std::min(2, zoom_ + delta));
    PrefSet("zoom", std::to_string(zoom_));
    view_->SetZoom(zoom_);
}

void KdpFrame::Reload() {
    RefreshAll();
    SetStatusMsg(U(_("reloaded")));
}

void KdpFrame::Logout() {
    session_clear();
    selected_.clear();
    entry_->ChangeValue(wxEmptyString);
    show_passwords_ = false;
    RefreshAll();
    SetStatusMsg(U(_("logged out")));
}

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

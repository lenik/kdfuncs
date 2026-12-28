/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * GUI themes, Tabler icons, and preferences.
 */

#include "gui_priv.h"

#include <wx/dir.h>
#include <wx/file.h>
#include <wx/filename.h>
#include <wx/stdpaths.h>

#include <dlfcn.h>

#include <cmath>
#include <fstream>
#include <sstream>

/* Used when vibe-themes-gtk is not installed. */
static const char *kFallbackCss = R"CSS(/* Vibe Themes — Tomboy (generated; do not edit by hand) */
@define-color theme_bg_color #F2F5F8;
@define-color theme_fg_color #000000;
@define-color theme_base_color #FFFFFF;
@define-color theme_text_color #000000;
@define-color theme_selected_bg_color #D0E0F1;
@define-color theme_selected_fg_color #000000;
@define-color borders #AEBDCB;
@define-color theme_unfocused_bg_color #E9EDF1;
@define-color theme_unfocused_fg_color #000000;
@define-color insensitive_bg_color #EBEFE7;
@define-color insensitive_fg_color #536F3E;
@define-color accent_color #1E6BB8;

window,
.background {
  background-color: @theme_bg_color;
  color: @theme_fg_color;
}

headerbar,
.titlebar {
  background-color: @theme_unfocused_bg_color;
  color: @theme_fg_color;
  border-bottom-color: @borders;
}

notebook > header,
notebook tab {
  background-color: @insensitive_bg_color;
  color: @insensitive_fg_color;
}

notebook tab:checked {
  background-color: @theme_base_color;
  color: @theme_fg_color;
}

entry,
textview,
textview text {
  background-color: @theme_base_color;
  color: @theme_text_color;
  caret-color: @accent_color;
}

*:selected,
entry:selected,
textview text:selected {
  background-color: @theme_selected_bg_color;
  color: @theme_selected_fg_color;
}

button {
  background-color: @theme_unfocused_bg_color;
  color: @theme_fg_color;
  border-color: @borders;
}

button:hover {
  background-color: @theme_selected_bg_color;
}

button:active,
button.suggested-action {
  background-color: @accent_color;
  color: @theme_base_color;
}

scrollbar slider {
  background-color: @borders;
}

separator {
  background-color: @borders;
}

tooltip {
  background-color: @theme_unfocused_bg_color;
  color: @theme_fg_color;
  border-color: @borders;
}

treeview,
list,
listview {
  background-color: @theme_base_color;
  color: @theme_text_color;
}

treeview:selected,
list row:selected {
  background-color: @theme_selected_bg_color;
  color: @theme_selected_fg_color;
}

menubar,
menu,
popover {
  background-color: @theme_unfocused_bg_color;
  color: @theme_fg_color;
  border-color: @borders;
}

menuitem:hover,
modelbutton:hover {
  background-color: @theme_selected_bg_color;
}
)CSS";

/* Extra rules so widgets the generated theme leaves out follow its palette. */
static const char *kExtraCss = R"CSS(
button, entry, spinbutton, combobox button, toolbar, menubar, statusbar,
scrollbar, scrollbar trough, check, radio, tooltip, tooltip.background, menu, menuitem {
  background-image: none;
  box-shadow: none;
  text-shadow: none;
}
dialog, messagedialog, messagedialog .dialog-action-area, .background {
  background-color: @theme_bg_color;
  color: @theme_fg_color;
}
label, checkbutton, radiobutton {
  color: @theme_fg_color;
}
entry selection, textview text selection {
  background-color: @theme_selected_bg_color;
  color: @theme_selected_fg_color;
}
entry, spinbutton, combobox {
  background-color: @theme_base_color;
  color: @theme_text_color;
  border-color: @borders;
}
spinbutton entry {
  border: none;
}
button label, combobox button label, spinbutton button label {
  color: inherit;
}
button:disabled, entry:disabled, label:disabled, checkbutton:disabled label {
  color: @insensitive_fg_color;
}
button:disabled, entry:disabled {
  background-color: @insensitive_bg_color;
}
button.suggested-action, button.suggested-action label {
  color: @theme_base_color;
}
check, radio {
  background-color: @theme_base_color;
  border-color: @borders;
  color: @theme_text_color;
}
check:checked, radio:checked, check:indeterminate {
  background-color: @accent_color;
  border-color: @accent_color;
  color: @theme_base_color;
}
scrollbar, scrollbar trough {
  background-color: @theme_bg_color;
  border-color: @theme_bg_color;
}
menu, .menu, .context-menu {
  background-color: @theme_unfocused_bg_color;
  color: @theme_fg_color;
  border-color: @borders;
}
menuitem, menuitem arrow {
  color: @theme_fg_color;
}
menuitem:hover {
  background-color: @theme_selected_bg_color;
  color: @theme_selected_fg_color;
}
menuitem:disabled {
  color: @insensitive_fg_color;
}
tooltip, tooltip.background {
  background-color: @theme_unfocused_bg_color;
  color: @theme_fg_color;
}
tooltip label, tooltip.background label {
  color: @theme_fg_color;
}
)CSS";

static double Luminance(const wxColour &c) {
    return (0.2126 * c.Red() + 0.7152 * c.Green() + 0.0722 * c.Blue()) / 255.0;
}

static wxColour Mix(const wxColour &a, const wxColour &b, double t) {
    auto m = [t](int x, int y) { return (unsigned char)(x + (y - x) * t + 0.5); };
    return wxColour(m(a.Red(), b.Red()), m(a.Green(), b.Green()), m(a.Blue(), b.Blue()));
}

static std::string ReadFile(const std::string &path) {
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

static ThemeGroup GroupOf(const std::string &id) {
    static const std::map<std::string, ThemeGroup> members = [] {
        std::map<std::string, ThemeGroup> m;
        auto add = [&m](ThemeGroup g, const char *names) {
            std::istringstream in(names);
            std::string n;
            while (in >> n) {
                m[n] = g;
            }
        };
        add(THEME_PERSONA, "innocent maiden lgbtq lesbian lady gal tomboy gym-bro femboy "
                           "moe-girl tycoon rugged agent heir lolita");
        add(THEME_FESTIVAL, "january february march april may june july august september "
                            "october november december");
        return m;
    }();
    std::string base = id;
    if (base.rfind("dark-", 0) == 0) {
        base = base.substr(5);
    } else if (base.rfind("light-", 0) == 0) {
        base = base.substr(6);
    }
    if (base.rfind("country-", 0) == 0) {
        return THEME_COUNTRY;
    }
    auto it = members.find(base);
    return it == members.end() ? THEME_VIBE : it->second;
}

static bool ParseTheme(const std::string &id, const std::string &name, const std::string &css,
                       Theme *out) {
    std::map<std::string, wxColour> c;
    std::istringstream in(css);
    std::string line;
    while (std::getline(in, line)) {
        char key[64], val[16];
        if (sscanf(line.c_str(), "@define-color %63s %15[#0-9A-Fa-f];", key, val) == 2) {
            wxColour col(val);
            if (col.IsOk()) {
                c[key] = col;
            }
        }
    }
    if (!c.count("theme_bg_color") || !c.count("theme_fg_color")) {
        return false;
    }
    auto get = [&c](const char *k, const wxColour &fallback) {
        auto it = c.find(k);
        return it == c.end() ? fallback : it->second;
    };
    Theme t;
    t.id = id;
    t.name = name;
    t.css = css;
    t.group = GroupOf(id);
    t.bg = c["theme_bg_color"];
    t.ink = c["theme_fg_color"];
    t.dark = Luminance(t.bg) < 0.5;
    t.surface = get("theme_base_color", t.bg);
    t.surface2 = get("theme_unfocused_bg_color", Mix(t.bg, t.ink, 0.06));
    t.sidebar = t.surface2;
    t.border = get("borders", Mix(t.bg, t.ink, 0.25));
    t.accent = get("accent_color", get("theme_selected_bg_color", t.ink));
    t.selected = get("theme_selected_bg_color", Mix(t.bg, t.accent, 0.3));
    t.on_selected = get("theme_selected_fg_color", t.ink);
    t.on_accent = std::abs(Luminance(t.surface) - Luminance(t.accent)) > 0.3
                      ? t.surface
                      : (Luminance(t.accent) > 0.5 ? *wxBLACK : *wxWHITE);
    t.muted = Mix(t.ink, t.bg, 0.4);
    t.danger = t.dark ? wxColour("#F07178") : wxColour("#C53030");
    *out = std::move(t);
    return true;
}

static std::vector<std::string> ThemeDirs() {
    std::vector<std::string> dirs;
    const char *env = getenv("KDP_THEMES");
    auto split = [&dirs](const char *list, const char *suffix) {
        std::istringstream in(list);
        std::string d;
        while (std::getline(in, d, ':')) {
            if (!d.empty()) {
                dirs.push_back(d + suffix);
            }
        }
    };
    if (env && *env) {
        split(env, "");
        return dirs;
    }
    const char *home = getenv("HOME");
    const char *data = getenv("XDG_DATA_HOME");
    if (data && *data) {
        dirs.push_back(std::string(data) + "/themes");
    } else if (home) {
        dirs.push_back(std::string(home) + "/.local/share/themes");
    }
    if (home) {
        dirs.push_back(std::string(home) + "/.themes");
    }
    const char *sys = getenv("XDG_DATA_DIRS");
    split(sys && *sys ? sys : "/usr/local/share:/usr/share", "/themes");
    return dirs;
}

static std::vector<Theme> DiscoverThemes() {
    std::map<std::string, Theme> found;
    for (const std::string &root : ThemeDirs()) {
        if (!wxDirExists(U(root))) {
            continue;
        }
        wxDir dir(U(root));
        wxString entry;
        for (bool ok = dir.GetFirst(&entry, wxEmptyString, wxDIR_DIRS); ok;
             ok = dir.GetNext(&entry)) {
            std::string id = S(entry);
            if (found.count(id)) {
                continue;
            }
            std::string path = root + "/" + id;
            std::string meta = ReadFile(path + "/index.theme");
            if (meta.find("Vibe Themes") == std::string::npos) {
                continue;
            }
            std::string name = id;
            size_t pos = meta.find("\nName=");
            if (pos != std::string::npos) {
                pos += 6;
                name = meta.substr(pos, meta.find_first_of("\r\n", pos) - pos);
            }
            Theme t;
            if (ParseTheme(id, name, ReadFile(path + "/gtk-3.0/gtk.css"), &t)) {
                found.emplace(id, std::move(t));
            }
        }
    }
    if (!found.count(GUI_DEFAULT_THEME)) {
        Theme t;
        ParseTheme(GUI_DEFAULT_THEME, "Tomboy", kFallbackCss, &t);
        found.emplace(t.id, t);
    }
    std::vector<Theme> out;
    for (auto &kv : found) {
        out.push_back(std::move(kv.second));
    }
    std::sort(out.begin(), out.end(), [](const Theme &a, const Theme &b) {
        if (a.group != b.group) {
            return a.group < b.group;
        }
        if (a.dark != b.dark) {
            return !a.dark;
        }
        return U(a.name).CmpNoCase(U(b.name)) < 0;
    });
    return out;
}

const std::vector<Theme> &Themes() {
    static const std::vector<Theme> themes = DiscoverThemes();
    return themes;
}

static size_t g_theme;

const Theme &T() { return Themes()[g_theme]; }

wxString ThemeLabel(const Theme &t) {
    return wxString::Format(U(t.dark ? _("Dark %s") : _("Light %s")), U(t.name));
}

wxString ThemeGroupLabel(ThemeGroup g) {
    switch (g) {
    case THEME_PERSONA: return U(_("Persona"));
    case THEME_VIBE: return U(_("Vibe"));
    case THEME_FESTIVAL: return U(_("Festival"));
    default: return U(_("Country"));
    }
}

#ifdef __WXGTK3__
/* Apply the theme's GTK stylesheet to the native widgets. */
static void ApplyGtkCss(const std::string &css) {
    static void *gtk = dlopen("libgtk-3.so.0", RTLD_NOW | RTLD_NOLOAD);
    static void *gobj = dlopen("libgobject-2.0.so.0", RTLD_NOW | RTLD_NOLOAD);
    if (!gtk || !gobj) {
        return;
    }
    auto provider_new = (void *(*)())dlsym(gtk, "gtk_css_provider_new");
    auto load = (int (*)(void *, const char *, long, void **))dlsym(gtk,
                                                                     "gtk_css_provider_load_from_data");
    auto screen_get = (void *(*)())dlsym(gtk, "gdk_screen_get_default");
    auto add = (void (*)(void *, void *, unsigned))dlsym(
        gtk, "gtk_style_context_add_provider_for_screen");
    auto remove = (void (*)(void *, void *))dlsym(gtk,
                                                  "gtk_style_context_remove_provider_for_screen");
    auto unref = (void (*)(void *))dlsym(gobj, "g_object_unref");
    if (!provider_new || !load || !screen_get || !add || !remove || !unref) {
        return;
    }
    auto settings = (void *(*)())dlsym(gtk, "gtk_settings_get_default");
    auto set = (void (*)(void *, const char *, ...))dlsym(gobj, "g_object_set");
    if (settings && set && settings()) {
        set(settings(), "gtk-menu-images", 1, (char *)nullptr);
    }
    static void *provider;
    void *screen = screen_get();
    if (!screen) {
        return;
    }
    if (provider) {
        remove(screen, provider);
        unref(provider);
    }
    provider = provider_new();
    std::string all = css + kExtraCss;
    /* The generated catch-all selection rule also paints menu labels. */
    size_t any = all.find("*:selected,");
    if (any != std::string::npos) {
        all.erase(any, strlen("*:selected,"));
    }
    load(provider, all.c_str(), -1, nullptr);
    add(screen, provider, 600); /* GTK_STYLE_PROVIDER_PRIORITY_APPLICATION */
}
#endif

void SetTheme(const std::string &id) {
    const auto &all = Themes();
    size_t pick = 0;
    for (size_t i = 0; i < all.size(); i++) {
        if (all[i].id == id) {
            pick = i;
            break;
        }
        if (all[i].id == GUI_DEFAULT_THEME) {
            pick = i;
        }
    }
    g_theme = pick;
#ifdef __WXGTK3__
    ApplyGtkCss(T().css);
#endif
}

void StyleDialog(wxWindow *w) {
    const Theme &t = T();
    if (dynamic_cast<wxTextCtrl *>(w) || dynamic_cast<wxSpinCtrl *>(w) ||
        dynamic_cast<wxChoice *>(w)) {
        w->SetBackgroundColour(t.surface);
        w->SetForegroundColour(t.ink);
    } else if (dynamic_cast<wxButton *>(w)) {
        return;
    } else {
        w->SetBackgroundColour(t.bg);
        w->SetForegroundColour(t.ink);
    }
    for (wxWindow *child : w->GetChildren()) {
        StyleDialog(child);
    }
}

static std::string IconDir() {
    static std::string dir;
    if (!dir.empty()) {
        return dir;
    }
    std::string path = S(wxStandardPaths::Get().GetExecutablePath());
    char exe[4096];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (n > 0) {
        path.assign(exe, (size_t)n);
    }
    size_t slash = path.rfind('/');
    if (slash != std::string::npos) {
        std::string local = path.substr(0, slash) + "/../data/tabler-icons/outline";
        if (wxFileName::DirExists(U(local))) {
            dir = local;
            return dir;
        }
    }
    dir = GUI_ICON_DIR;
    return dir;
}

wxBitmap Icon(const char *name, int size, const wxColour &colour) {
    static std::map<std::string, std::string> svgs;
    static std::map<std::string, wxBitmap> cache;
    std::string hex = S(colour.GetAsString(wxC2S_HTML_SYNTAX));
    std::string key = std::string(name) + ":" + std::to_string(size) + ":" + hex;
    auto hit = cache.find(key);
    if (hit != cache.end()) {
        return hit->second;
    }
    auto it = svgs.find(name);
    if (it == svgs.end()) {
        std::ifstream in(IconDir() + "/" + name + ".svg");
        std::stringstream ss;
        ss << in.rdbuf();
        it = svgs.emplace(name, ss.str()).first;
    }
    std::string svg = it->second;
    wxBitmap bmp;
    if (!svg.empty()) {
        const std::string from = "currentColor";
        for (size_t pos = 0; (pos = svg.find(from, pos)) != std::string::npos; pos += hex.size()) {
            svg.replace(pos, from.size(), hex);
        }
        bmp = wxBitmapBundle::FromSVG(svg.c_str(), wxSize(size, size)).GetBitmap(wxSize(size, size));
    }
    if (!bmp.IsOk()) {
        wxImage img(size, size);
        img.InitAlpha();
        memset(img.GetAlpha(), 0, (size_t)size * size);
        bmp = wxBitmap(img);
    }
    cache[key] = bmp;
    return bmp;
}

const char *SaltIcon(const std::string &salt) {
    std::string s;
    for (unsigned char c : salt) {
        s += (char)tolower(c);
    }
    static const std::pair<const char *, const char *> table[] = {
        {"github", "brand-github"}, {"gitlab", "code"},     {"git", "code"},
        {"mail", "mail"},           {"bank", "building-bank"}, {"pay", "wallet"},
        {"wallet", "wallet"},       {"shop", "shopping-cart"}, {"amazon", "shopping-cart"},
        {"cloud", "cloud"},         {"server", "server"},   {"ssh", "server"},
        {"db", "database"},         {"sql", "database"},    {"pc", "device-desktop"},
        {"desktop", "device-desktop"}, {"login", "user-circle"},
    };
    for (const auto &e : table) {
        if (s.find(e.first) != std::string::npos) {
            return e.second;
        }
    }
    return s.find('.') != std::string::npos ? "world" : "key";
}

static std::string PrefPath() {
    char root[512];
    if (vault_root_dir(root, sizeof root) != 0) {
        return "";
    }
    return std::string(root) + "/.gui";
}

static std::map<std::string, std::string> LoadPrefs() {
    std::map<std::string, std::string> m;
    std::ifstream in(PrefPath());
    std::string line;
    while (std::getline(in, line)) {
        size_t eq = line.find('=');
        if (eq != std::string::npos) {
            m[line.substr(0, eq)] = line.substr(eq + 1);
        }
    }
    return m;
}

std::string PrefGet(const std::string &key, const std::string &fallback) {
    auto m = LoadPrefs();
    auto it = m.find(key);
    return it == m.end() ? fallback : it->second;
}

void PrefSet(const std::string &key, const std::string &value) {
    std::string path = PrefPath();
    if (path.empty()) {
        return;
    }
    auto m = LoadPrefs();
    m[key] = value;
    wxFileName::Mkdir(wxFileName(U(path)).GetPath(), 0700, wxPATH_MKDIR_FULL);
    std::ofstream out(path, std::ios::trunc);
    for (const auto &kv : m) {
        out << kv.first << "=" << kv.second << "\n";
    }
}

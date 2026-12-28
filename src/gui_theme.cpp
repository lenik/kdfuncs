/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * GUI themes, Tabler icons, and preferences.
 */

#include "gui_priv.h"

#include <wx/file.h>
#include <wx/filename.h>
#include <wx/stdpaths.h>

#include <fstream>
#include <sstream>

static Theme MakeTheme(const char *id, const char *label, const char *bg, const char *surface,
                       const char *surface2, const char *ink, const char *muted,
                       const char *accent, const char *on_accent, const char *ok,
                       const char *danger, const char *border, const char *sidebar, bool dark) {
    return Theme{id, label, wxColour(bg), wxColour(surface), wxColour(surface2), wxColour(ink),
                 wxColour(muted), wxColour(accent), wxColour(on_accent), wxColour(ok),
                 wxColour(danger), wxColour(border), wxColour(sidebar), dark};
}

const std::vector<Theme> &Themes() {
    static const std::vector<Theme> themes = {
        MakeTheme("light", "Light", "#F7F8FA", "#FFFFFF", "#EEF1F5", "#1F2933", "#6B7785",
                  "#3F6E9E", "#FFFFFF", "#2F855A", "#C53030", "#DCE1E8", "#EEF0F3", false),
        MakeTheme("paper", "Paper", "#FBF8F2", "#FFFDF8", "#F1EBDF", "#2D2A26", "#7D7468",
                  "#9A6B3F", "#FFFFFF", "#4F7A4A", "#B23B3B", "#E3DACB", "#F3EEE4", false),
        MakeTheme("forest", "Forest", "#F4F8F5", "#FFFFFF", "#E6EFE9", "#1E2D24", "#62786A",
                  "#2F7D5B", "#FFFFFF", "#2F7D5B", "#C0392B", "#D3E1D8", "#EAF1EC", false),
        MakeTheme("dark", "Dark", "#1E2228", "#262B33", "#2F3540", "#E6E9EE", "#9AA4B2",
                  "#5B8FC7", "#FFFFFF", "#5FBF8A", "#EF6B6B", "#3A414D", "#191C21", true),
        MakeTheme("midnight", "Midnight", "#14172A", "#1C2038", "#252A47", "#E4E6F5", "#9A9FC0",
                  "#7C6CF0", "#FFFFFF", "#4CC38A", "#F07178", "#30365A", "#10121F", true),
    };
    return themes;
}

static size_t g_theme;

const Theme &T() { return Themes()[g_theme]; }

void SetTheme(const std::string &id) {
    const auto &all = Themes();
    for (size_t i = 0; i < all.size(); i++) {
        if (id == all[i].id) {
            g_theme = i;
            return;
        }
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

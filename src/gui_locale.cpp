/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Runtime locale switching for the GUI.
 */

#include "gui_priv.h"

#include <wx/filename.h>

#include <locale.h>

#ifdef __GLIBC__
extern "C" int _nl_msg_cat_cntr;
#endif

const std::vector<Locale> &Locales() {
    static const std::vector<Locale> locales = {
        {"en", "English"},     {"ar", "العربية"}, {"de", "Deutsch"},
        {"es_MX", "Español (México)"}, {"fr", "Français"}, {"it", "Italiano"},
        {"ja", "日本語"},      {"ko", "한국어"},    {"zh_CN", "简体中文"},
    };
    return locales;
}

static std::string g_locale;

const std::string &CurrentLocale() { return g_locale; }

static bool IsC(const char *l) {
    return !l || !strcmp(l, "C") || !strcmp(l, "POSIX") || !strncmp(l, "C.", 2);
}

/* gettext ignores LANGUAGE while LC_MESSAGES is C, so pick any other locale. */
static void EnsureMessagesLocale(const std::string &id) {
    if (!IsC(setlocale(LC_MESSAGES, nullptr))) {
        return;
    }
    static const std::map<std::string, const char *> full = {
        {"en", "en_US"}, {"ar", "ar_EG"}, {"de", "de_DE"}, {"es_MX", "es_MX"}, {"fr", "fr_FR"},
        {"it", "it_IT"}, {"ja", "ja_JP"}, {"ko", "ko_KR"}, {"zh_CN", "zh_CN"},
    };
    std::vector<std::string> tries;
    auto it = full.find(id);
    if (it != full.end()) {
        tries.push_back(std::string(it->second) + ".UTF-8");
    }
    for (const auto &kv : full) {
        tries.push_back(std::string(kv.second) + ".UTF-8");
    }
    for (const std::string &t : tries) {
        if (setlocale(LC_MESSAGES, t.c_str())) {
            return;
        }
    }
}

void SetLocale(const std::string &id) {
    static bool saved;
    static bool had_language;
    static std::string language, messages;
    if (!saved) {
        saved = true;
        const char *env = getenv("LANGUAGE");
        had_language = env != nullptr;
        language = env ? env : "";
        messages = setlocale(LC_MESSAGES, nullptr);

        char exe[4096];
        ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
        if (n > 0) {
            std::string path(exe, (size_t)n);
            std::string dev = path.substr(0, path.rfind('/')) + "/po";
            if (wxFileName::FileExists(U(dev + "/zh_CN/LC_MESSAGES/kdfuncs.mo"))) {
                bindtextdomain("kdfuncs", dev.c_str());
            }
        }
        bind_textdomain_codeset("kdfuncs", "UTF-8");
    }

    g_locale.clear();
    for (const Locale &l : Locales()) {
        if (id == l.id) {
            g_locale = id;
        }
    }
    if (g_locale.empty()) {
        setlocale(LC_MESSAGES, messages.c_str());
        if (had_language) {
            setenv("LANGUAGE", language.c_str(), 1);
        } else {
            unsetenv("LANGUAGE");
        }
    } else {
        EnsureMessagesLocale(g_locale);
        setenv("LANGUAGE", g_locale.c_str(), 1);
    }
    /* Invalidate gettext's cached lookups. */
    textdomain(textdomain(nullptr));
#ifdef __GLIBC__
    ++_nl_msg_cat_cntr;
#endif
}

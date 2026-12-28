/*
 * Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Custom-drawn GUI widgets.
 */

#include "gui_priv.h"

static void FillRound(wxGraphicsContext *gc, const wxRect &r, double radius, const wxColour &fill,
                      const wxColour *stroke = nullptr) {
    gc->SetBrush(wxBrush(fill));
    gc->SetPen(stroke ? wxPen(*stroke) : *wxTRANSPARENT_PEN);
    gc->DrawRoundedRectangle(r.x + 0.5, r.y + 0.5, r.width - 1, r.height - 1, radius);
}

static wxString Ellipsize(wxGraphicsContext *gc, const wxString &text, double maxw) {
    double w, h;
    gc->GetTextExtent(text, &w, &h);
    if (w <= maxw) {
        return text;
    }
    wxString dots = U("…");
    size_t lo = 0, hi = text.length();
    while (lo < hi) {
        size_t mid = (lo + hi + 1) / 2;
        gc->GetTextExtent(text.Left(mid) + dots, &w, &h);
        if (w <= maxw) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    return text.Left(lo) + dots;
}

IconButton::IconButton(wxWindow *parent, const char *icon, const wxString &tip,
                       std::function<void()> fn, const wxString &label)
    : wxWindow(parent, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxBORDER_NONE), icon_(icon),
      label_(label), fn_(std::move(fn)) {
    SetBackgroundStyle(wxBG_STYLE_PAINT);
    int w = 34;
    if (!label_.empty()) {
        w = GetTextExtent(label_).x + 48;
    }
    SetMinSize(wxSize(w, 34));
    SetToolTip(tip);
    SetCursor(wxCursor(wxCURSOR_HAND));
    Bind(wxEVT_PAINT, &IconButton::OnPaint, this);
    Bind(wxEVT_ENTER_WINDOW, [this](wxMouseEvent &) {
        hover_ = true;
        Refresh();
    });
    Bind(wxEVT_LEAVE_WINDOW, [this](wxMouseEvent &) {
        hover_ = false;
        Refresh();
    });
    Bind(wxEVT_LEFT_UP, [this](wxMouseEvent &) {
        if (enabled_ && fn_) {
            auto f = fn_;
            wxTheApp->CallAfter(f);
        }
    });
}

void IconButton::SetIcon(const char *icon) {
    icon_ = icon;
    Refresh();
}
void IconButton::SetActive(bool on) {
    active_ = on;
    Refresh();
}
void IconButton::SetPrimary(bool on) {
    primary_ = on;
    Refresh();
}
void IconButton::SetDanger(bool on) {
    danger_ = on;
    Refresh();
}
void IconButton::SetEnabledState(bool on) {
    enabled_ = on;
    Refresh();
}

void IconButton::OnPaint(wxPaintEvent &) {
    wxAutoBufferedPaintDC dc(this);
    dc.SetBackground(wxBrush(GetParent()->GetBackgroundColour()));
    dc.Clear();
    std::unique_ptr<wxGraphicsContext> gc(wxGraphicsContext::Create(dc));
    wxRect r(GetClientSize());
    const Theme &t = T();
    wxColour fg = danger_ ? t.danger : t.ink;
    if (primary_ && enabled_) {
        FillRound(gc.get(), r, 8, hover_ ? t.accent.ChangeLightness(110) : t.accent);
        fg = t.on_accent;
    } else if (active_) {
        FillRound(gc.get(), r, 8, t.accent.ChangeLightness(t.dark ? 70 : 170));
        fg = t.dark ? t.ink : t.accent.ChangeLightness(70);
    } else if (hover_ && enabled_) {
        FillRound(gc.get(), r, 8, t.surface2);
    } else if (!label_.empty()) {
        FillRound(gc.get(), r, 8, t.surface, &t.border);
    }
    if (!enabled_) {
        fg = t.border.ChangeLightness(t.dark ? 140 : 80);
    }
    int is = 18;
    int x = label_.empty() ? (r.width - is) / 2 : 12;
    gc->DrawBitmap(Icon(icon_.c_str(), is, fg), x, (r.height - is) / 2, is, is);
    if (!label_.empty()) {
        gc->SetFont(GetFont(), fg);
        double tw, th;
        gc->GetTextExtent(label_, &tw, &th);
        gc->DrawText(label_, x + is + 8, (r.height - th) / 2);
    }
}

NavItem::NavItem(wxWindow *parent, const char *icon, const wxString &label, const char *trailing,
                 bool selected, std::function<void()> click, std::function<void()> menu)
    : wxWindow(parent, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxBORDER_NONE), icon_(icon),
      trailing_(trailing ? trailing : ""), label_(label), selected_(selected) {
    SetBackgroundStyle(wxBG_STYLE_PAINT);
    SetMinSize(wxSize(-1, 34));
    SetCursor(wxCursor(wxCURSOR_HAND));
    Bind(wxEVT_PAINT, &NavItem::OnPaint, this);
    Bind(wxEVT_ENTER_WINDOW, [this](wxMouseEvent &) {
        hover_ = true;
        Refresh();
    });
    Bind(wxEVT_LEAVE_WINDOW, [this](wxMouseEvent &) {
        hover_ = false;
        Refresh();
    });
    Bind(wxEVT_LEFT_UP, [click](wxMouseEvent &) {
        if (click) {
            wxTheApp->CallAfter(click);
        }
    });
    if (menu) {
        Bind(wxEVT_RIGHT_UP, [menu](wxMouseEvent &) { wxTheApp->CallAfter(menu); });
    }
}

void NavItem::OnPaint(wxPaintEvent &) {
    wxAutoBufferedPaintDC dc(this);
    dc.SetBackground(wxBrush(GetParent()->GetBackgroundColour()));
    dc.Clear();
    std::unique_ptr<wxGraphicsContext> gc(wxGraphicsContext::Create(dc));
    wxRect r(GetClientSize());
    const Theme &t = T();
    wxColour fg = t.ink;
    if (selected_) {
        FillRound(gc.get(), r, 8, t.accent);
        fg = t.on_accent;
    } else if (hover_) {
        FillRound(gc.get(), r, 8, t.surface2);
    }
    gc->DrawBitmap(Icon(icon_.c_str(), 18, fg), 10, (r.height - 18) / 2, 18, 18);
    int right = r.width - 10;
    if (!trailing_.empty()) {
        right -= 16;
        gc->DrawBitmap(Icon(trailing_.c_str(), 16, selected_ ? fg : t.muted), right,
                       (r.height - 16) / 2, 16, 16);
        right -= 6;
    }
    wxFont f = GetFont();
    if (selected_) {
        f.MakeBold();
    }
    gc->SetFont(f, fg);
    wxString text = Ellipsize(gc.get(), label_, right - 38);
    double tw, th;
    gc->GetTextExtent(text, &tw, &th);
    gc->DrawText(text, 38, (r.height - th) / 2);
}

SaltView::SaltView(wxWindow *parent)
    : wxScrolledWindow(parent, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                       wxVSCROLL | wxBORDER_NONE | wxWANTS_CHARS) {
    SetBackgroundStyle(wxBG_STYLE_PAINT);
    SetScrollRate(0, 20);
    Bind(wxEVT_PAINT, &SaltView::OnPaint, this);
    Bind(wxEVT_SIZE, [this](wxSizeEvent &e) {
        Relayout();
        e.Skip();
    });
    Bind(wxEVT_MOTION, [this](wxMouseEvent &e) {
        int h = HitTest(e.GetPosition());
        if (h != hover_) {
            hover_ = h;
            Refresh();
        }
    });
    Bind(wxEVT_LEAVE_WINDOW, [this](wxMouseEvent &) {
        hover_ = -1;
        Refresh();
    });
    Bind(wxEVT_LEFT_DOWN, [this](wxMouseEvent &e) {
        SetFocus();
        Select(HitTest(e.GetPosition()));
    });
    Bind(wxEVT_LEFT_DCLICK, [this](wxMouseEvent &e) {
        int i = HitTest(e.GetPosition());
        if (i >= 0 && on_activate) {
            auto f = on_activate;
            wxTheApp->CallAfter([f, i] { f(i); });
        }
    });
    Bind(wxEVT_RIGHT_UP, [this](wxMouseEvent &e) {
        SetFocus();
        int i = HitTest(e.GetPosition());
        if (i >= 0 && on_menu) {
            Select(i);
            auto f = on_menu;
            wxTheApp->CallAfter([f, i] { f(i); });
        }
    });
}

void SaltView::SetItems(const std::vector<SaltItem> &items) {
    items_ = items;
    hover_ = -1;
    if (sel_ >= (int)items_.size()) {
        sel_ = -1;
    }
    Relayout();
}

void SaltView::SetList(bool list) {
    list_ = list;
    Relayout();
}

void SaltView::SetZoom(int zoom) {
    zoom_ = zoom;
    Relayout();
}

void SaltView::SetShow(bool show) {
    show_ = show;
    Relayout();
}

void SaltView::SetEmptyText(const wxString &title, const wxString &hint) {
    empty_title_ = title;
    empty_hint_ = hint;
    Refresh();
}

static const int kCardW[] = {120, 150, 190};
static const int kCardH[] = {104, 124, 150};
static const int kIcon[] = {32, 42, 56};
static const int kRowH[] = {40, 48, 58};

wxRect SaltView::ItemRect(int i) const {
    int w = GetClientSize().x;
    if (list_) {
        int h = kRowH[zoom_];
        return wxRect(12, 12 + i * (h + 6), w - 24, h);
    }
    int cw = kCardW[zoom_], ch = kCardH[zoom_] + (show_ ? 18 : 0);
    int gap = 10;
    int used = cols_ * cw + (cols_ - 1) * gap;
    int x0 = std::max(12, (w - used) / 2);
    return wxRect(x0 + (i % cols_) * (cw + gap), 14 + (i / cols_) * (ch + gap), cw, ch);
}

void SaltView::Relayout() {
    int w = GetClientSize().x;
    cols_ = list_ ? 1 : std::max(1, (w - 24 + 10) / (kCardW[zoom_] + 10));
    int h = items_.empty() ? 0 : ItemRect((int)items_.size() - 1).GetBottom() + 16;
    SetVirtualSize(w, h);
    Refresh();
}

int SaltView::HitTest(const wxPoint &p) const {
    wxPoint u = CalcUnscrolledPosition(p);
    for (size_t i = 0; i < items_.size(); i++) {
        if (ItemRect((int)i).Contains(u)) {
            return (int)i;
        }
    }
    return -1;
}

void SaltView::Select(int idx) {
    if (idx >= (int)items_.size()) {
        idx = -1;
    }
    sel_ = idx;
    if (idx >= 0) {
        wxRect r = ItemRect(idx);
        int top = CalcUnscrolledPosition(wxPoint(0, 0)).y;
        int vh = GetClientSize().y;
        if (r.y < top) {
            Scroll(0, r.y / 20);
        } else if (r.GetBottom() > top + vh) {
            Scroll(0, (r.GetBottom() - vh) / 20 + 1);
        }
    }
    Refresh();
    if (on_select) {
        on_select(idx);
    }
}

void SaltView::Move(int dx, int dy) {
    if (items_.empty()) {
        return;
    }
    int n = (int)items_.size();
    int i = sel_ < 0 ? 0 : sel_ + dx + dy * cols_;
    Select(std::max(0, std::min(n - 1, i)));
}

static wxString FirstPassword(const SaltItem &it) {
    if (it.failed) {
        return U(_("(generate failed)"));
    }
    std::string line = it.blob.substr(0, it.blob.find('\n'));
    size_t sep = line.find("  ");
    if (sep != std::string::npos && sep <= 7) {
        line = line.substr(sep + 2);
    }
    return U(line);
}

void SaltView::DrawCard(wxGraphicsContext *gc, int i, const wxRect &r) {
    const Theme &t = T();
    const SaltItem &it = items_[i];
    bool sel = i == sel_;
    wxColour fill = sel ? t.accent.ChangeLightness(t.dark ? 55 : 185) : t.surface;
    wxColour edge = sel ? t.accent : (i == hover_ ? t.accent.ChangeLightness(t.dark ? 80 : 140) : t.border);
    FillRound(gc, r, 12, fill, &edge);
    int is = kIcon[zoom_];
    int y = r.y + 16;
    gc->DrawBitmap(Icon(SaltIcon(it.salt), is, sel ? t.accent : t.ink), r.x + (r.width - is) / 2, y,
                   is, is);
    y += is + 12;
    wxFont f = GetFont();
    f.MakeBold();
    gc->SetFont(f, t.ink);
    wxString name = Ellipsize(gc, U(it.salt), r.width - 16);
    double tw, th;
    gc->GetTextExtent(name, &tw, &th);
    gc->DrawText(name, r.x + (r.width - tw) / 2, y);
    y += (int)th + 6;
    wxFont mono(GetFont().GetPointSize() - 1, wxFONTFAMILY_TELETYPE, wxFONTSTYLE_NORMAL,
                wxFONTWEIGHT_NORMAL);
    gc->SetFont(mono, it.failed ? t.danger : t.muted);
    wxString pw = show_ ? FirstPassword(it) : U("••••••••");
    pw = Ellipsize(gc, pw, r.width - 16);
    gc->GetTextExtent(pw, &tw, &th);
    gc->DrawText(pw, r.x + (r.width - tw) / 2, y);
}

void SaltView::DrawRow(wxGraphicsContext *gc, int i, const wxRect &r) {
    const Theme &t = T();
    const SaltItem &it = items_[i];
    bool sel = i == sel_;
    wxColour fill = sel ? t.accent.ChangeLightness(t.dark ? 55 : 185) : t.surface;
    wxColour edge = sel ? t.accent : (i == hover_ ? t.accent.ChangeLightness(t.dark ? 80 : 140) : t.border);
    FillRound(gc, r, 10, fill, &edge);
    int is = kIcon[zoom_] / 2 + 4;
    gc->DrawBitmap(Icon(SaltIcon(it.salt), is, sel ? t.accent : t.ink), r.x + 12,
                   r.y + (r.height - is) / 2, is, is);
    wxFont f = GetFont();
    f.MakeBold();
    gc->SetFont(f, t.ink);
    int half = r.width / 2;
    wxString name = Ellipsize(gc, U(it.salt), half - is - 32);
    double tw, th;
    gc->GetTextExtent(name, &tw, &th);
    gc->DrawText(name, r.x + 24 + is, r.y + (r.height - th) / 2);
    wxFont mono(GetFont().GetPointSize(), wxFONTFAMILY_TELETYPE, wxFONTSTYLE_NORMAL,
                wxFONTWEIGHT_NORMAL);
    gc->SetFont(mono, it.failed ? t.danger : t.muted);
    wxString pw = show_ ? FirstPassword(it) : U("••••••••");
    pw = Ellipsize(gc, pw, half - 20);
    gc->GetTextExtent(pw, &tw, &th);
    gc->DrawText(pw, r.x + half, r.y + (r.height - th) / 2);
}

void SaltView::OnPaint(wxPaintEvent &) {
    wxAutoBufferedPaintDC dc(this);
    dc.SetBackground(wxBrush(T().bg));
    dc.Clear();
    std::unique_ptr<wxGraphicsContext> gc(wxGraphicsContext::Create(dc));
    wxSize sz = GetClientSize();
    if (items_.empty()) {
        const Theme &t = T();
        int y = std::max(20, sz.y / 2 - 80);
        gc->DrawBitmap(Icon("shield-lock", 56, t.muted), (sz.x - 56) / 2, y, 56, 56);
        y += 72;
        wxFont f = GetFont();
        f.SetFractionalPointSize(f.GetFractionalPointSize() * 1.2);
        f.MakeBold();
        gc->SetFont(f, t.ink);
        double tw, th;
        gc->GetTextExtent(empty_title_, &tw, &th);
        gc->DrawText(empty_title_, (sz.x - tw) / 2, y);
        y += (int)th + 8;
        gc->SetFont(GetFont(), t.muted);
        gc->GetTextExtent(empty_hint_, &tw, &th);
        gc->DrawText(empty_hint_, (sz.x - tw) / 2, y);
        return;
    }
    int top = CalcUnscrolledPosition(wxPoint(0, 0)).y;
    gc->Translate(0, -top);
    for (size_t i = 0; i < items_.size(); i++) {
        wxRect r = ItemRect((int)i);
        if (r.GetBottom() < top || r.y > top + sz.y) {
            continue;
        }
        if (list_) {
            DrawRow(gc.get(), (int)i, r);
        } else {
            DrawCard(gc.get(), (int)i, r);
        }
    }
}

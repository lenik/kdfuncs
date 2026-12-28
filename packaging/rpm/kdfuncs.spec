# Version is injected by packaging/rpm/Makefile via `zfr version`.
# RPM Version cannot contain '-'; use `zfr version -r` (hyphens → '_').
# srcversion is the unsanitized Meson/git version and names the tarball.
%{!?version:%global version 0.0.0}
%{!?srcversion:%global srcversion %{version}}

Name:           kdfuncs
Version:        %{version}
Release:        1%{?dist}
Summary:        Key-derived password manager (kdp)

License:        AGPL-3.0-or-later AND MIT
URL:            https://github.com/lenik/kdfuncs
Packager:       Lenik <kdfuncs@bodz.net>
Source0:        %{name}-%{srcversion}.tar.xz

BuildRequires:  meson
BuildRequires:  ninja-build
BuildRequires:  pkgconf
BuildRequires:  asciidoctor
BuildRequires:  libbas-c-devel
BuildRequires:  openssl-devel
BuildRequires:  libargon2-devel
BuildRequires:  readline-devel
BuildRequires:  ncurses-devel
BuildRequires:  wxGTK3-devel
BuildRequires:  gettext

%description
kdfuncs provides kdp, a key-derived password manager with a ncurses TUI
(default), readline shell (-i), and one-shot salt generation. Passwords
are derived from profile master keys using PBKDF2-HMAC-SHA256 or Argon2id,
HKDF-Expand, and configurable charsets (including BIP-39 words). Vaults
are stored under ~/.config/kdp with a runtime session under XDG_RUNTIME_DIR.

%prep
%setup -q -n %{name}-%{srcversion}

%build
meson setup build \
    --prefix=%{_prefix} \
    --bindir=%{_bindir} \
    --libdir=%{_libdir} \
    --datadir=%{_datadir} \
    --mandir=%{_mandir} \
    --sysconfdir=%{_sysconfdir} \
    --localstatedir=%{_localstatedir} \
    --buildtype=plain
meson compile -C build

%install
meson install -C build --destdir=%{buildroot}

%files
%{_bindir}/kdp
%{_libdir}/%{name}/
%{_datadir}/kdfuncs/
%{_datadir}/bash-completion/completions/kdp
%{_mandir}/man1/kdp.1*
%{_mandir}/*/man1/kdp.1*
%{_mandir}/ar/man1/ar-kdp.1*
%{_mandir}/de/man1/de-kdp.1*
%{_mandir}/es_MX/man1/es_MX-kdp.1*
%{_mandir}/fr/man1/fr-kdp.1*
%{_mandir}/it/man1/it-kdp.1*
%{_mandir}/ja/man1/ja-kdp.1*
%{_mandir}/ko/man1/ko-kdp.1*
%{_mandir}/zh_CN/man1/zh_CN-kdp.1*
%{_datadir}/locale/*/LC_MESSAGES/kdfuncs.mo
%{_datadir}/doc/%{name}/

%changelog
* Thu Aug 20 2026 Lenik <kdfuncs@bodz.net>
- Align spec with debian/control (Meson, AGPL-3.0-or-later).
- Version comes from `zfr version`, the same method meson.build uses.

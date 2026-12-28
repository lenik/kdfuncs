project(
    'kdfuncs',
    'c',
    version: run_command(
        'sh',
        '-c', '''
        v=$(
            command -v zfr >/dev/null 2>&1 && zfr version 2>/dev/null || true
        )
        if [ -z "$v" ] && [ -f VERSION ]; then
            v=$(head -n1 VERSION | tr -d '\r')
            v=${v#v}
        fi
        if [ -z "$v" ]; then
            v="0.0.0" # FIXED TO 0.0.0, DO NOT MODIFY
        fi
        printf '%s' "$v"
        ''',
        check: false,
    ).stdout().strip(),
    license: 'AGPL-3.0-or-later',
    default_options: [
        'c_std=c99',
        'warning_level=2',
    ],
)

project_author = 'Lenik'
project_email = 'kdfuncs@bodz.net'
project_year = 2026

asciidoctor = find_program('asciidoctor', required: true)
fs = import('fs')

prefix = get_option('prefix')
bindir = prefix / get_option('bindir')
datadir = prefix / get_option('datadir')
mandir = prefix / get_option('mandir')
localedir = prefix / get_option('localedir')
pkgdocdir = datadir / 'doc' / meson.project_name()
pkgdatadir = datadir / meson.project_name()

config_h = configuration_data()
config_h.set_quoted('PROJECT_VERSION', meson.project_version())
config_h.set_quoted('PROJECT_AUTHOR', project_author)
config_h.set_quoted('PROJECT_EMAIL', project_email)
config_h.set('PROJECT_YEAR', project_year)
config_h.set_quoted('LOCALEDIR', localedir)

configure_file(
    output: 'config.h',
    configuration: config_h,
)

bas_c_dep = dependency('bas-c', required: true)
libcrypto_dep = dependency('libcrypto', required: true)
libargon2_dep = dependency('libargon2', required: true)
readline_dep = dependency('readline', required: true)
ncurses_dep = dependency('ncursesw', required: false)
if not ncurses_dep.found()
    ncurses_dep = dependency('ncurses', required: true)
endif

build_gui = false
if not get_option('gui').disabled()
    # Meson needs C++ enabled before it can look up wxWidgets.
    if add_languages('cpp', native: false, required: get_option('gui'))
        wx_dep = dependency(
            'wxwidgets',
            version: '>=3.2',
            modules: ['std'],
            required: get_option('gui'),
        )
        build_gui = wx_dep.found()
    else
        warning('C++ compiler not found; building without wxWidgets GUI')
    endif
endif
summary('wxWidgets GUI (-g)', build_gui, bool_yn: true)

bas_args = ['-DLOGGER_NAME=' + meson.project_name(), '-DTEXT_DOMAIN=' + meson.project_name()]

inc = include_directories('src', '.')

kdp_sources = [
    'src/kdp.c',
    'src/cli_help.c',
    'src/cli_session.c',
    'src/cli_profile.c',
    'src/cli_generate.c',
    'src/cli_shell.c',
    'src/util.c',
    'src/clipboard.c',
    'src/gui_load.c',
    'src/session.c',
    'src/session_cache.c',
    'src/vault.c',
    'src/vault_key.c',
    'src/vault_store.c',
    'src/kdf.c',
    'src/charset.c',
    'src/strategy.c',
    'src/bip39_words.c',
    'src/generate.c',
    'src/tui.c',
    'src/tui_actions.c',
    'src/tui_edit.c',
    'src/tui_draw.c',
    'src/auth.c',
]

kdp_deps = [bas_c_dep, libcrypto_dep, libargon2_dep, readline_dep, ncurses_dep]

kdp_c_args = bas_args
if build_gui
    gui_dir = prefix / get_option('libdir') / meson.project_name()
    icon_dir = pkgdatadir / 'tabler-icons' / 'outline'
    gui_mod = shared_module(
        'kdp-gui',
        [
            'src/gui.cpp',
            'src/gui_actions.cpp',
            'src/gui_edit.cpp',
            'src/gui_locale.cpp',
            'src/gui_menu.cpp',
            'src/gui_theme.cpp',
            'src/gui_widgets.cpp',
        ],
        name_prefix: '',
        name_suffix: 'so',
        include_directories: inc,
        dependencies: [wx_dep, bas_c_dep, libcrypto_dep,
                       meson.get_compiler('c').find_library('dl', required: false)],
        cpp_args: bas_args + ['-DGUI_ICON_DIR="' + icon_dir + '"'],
        override_options: ['b_lundef=false'],
        install: true,
        install_dir: gui_dir,
    )
    install_subdir(
        'data/tabler-icons',
        install_dir: pkgdatadir,
    )
    kdp_c_args += ['-DHAVE_GUI', '-DGUI_MODULE_NAME="kdp-gui.so"', '-DGUI_MODULE_DIR="' + gui_dir + '"']
    kdp_deps += [meson.get_compiler('c').find_library('dl', required: false)]
endif

kdp_exe = executable(
    'kdp',
    kdp_sources,
    include_directories: inc,
    dependencies: kdp_deps,
    c_args: kdp_c_args,
    export_dynamic: build_gui,
    install: true,
    install_dir: bindir,
)

bash_files = [
    'kdp.bash',
]

foreach file : bash_files
    name = fs.stem(file)
    install_data(
        file,
        install_dir: datadir / 'bash-completion' / 'completions',
        rename: name,
    )
endforeach

install_data(
    [
        'LICENSE',
        'README.md',
        'README-zh_CN.md',
    ],
    install_dir: pkgdocdir,
)

install_subdir(
    'docs/images',
    install_dir: pkgdocdir / 'docs',
)

man_puffs = [
    'kdp',
]
foreach puff : man_puffs
    custom_target(
        puff + '-man',
        input: 'docs' / (puff + '.adoc'),
        output: puff + '.1',
        command: [
            asciidoctor,
            '-b', 'manpage',
            '-a', 'project-version=' + meson.project_version(),
            '-a', 'project-year=@0@'.format(project_year),
            '-a', 'project-author=' + project_author,
            '-a', 'project-email=' + project_email,
            '-o', '@OUTPUT@',
            '@INPUT@',
        ],
        build_by_default: true,
        install: true,
        install_dir: mandir / 'man1',
    )
endforeach

man_locales = ['ar', 'de', 'es_MX', 'fr', 'it', 'ja', 'ko', 'zh_CN']
man_names = ['kdp']
foreach locale : man_locales
    foreach man_name : man_names
        man_src = 'docs' / locale / (man_name + '.adoc')
        if fs.exists(man_src)
            custom_target(
                man_name + '-man-' + locale,
                input: man_src,
                output: locale + '-' + man_name + '.1',
                command: [
                    asciidoctor,
                    '-b', 'manpage',
                    '-a', 'project-version=' + meson.project_version(),
                    '-a', 'project-year=@0@'.format(project_year),
                    '-a', 'project-author=' + project_author,
                    '-a', 'project-email=' + project_email,
                    '-o', '@OUTPUT@',
                    '@INPUT@',
                ],
                build_by_default: true,
                install: false,
            )
        endif
    endforeach
endforeach

meson.add_install_script(
    'sh',
    '-euc',
    '''
    build="@0@"
    prefix="${MESON_INSTALL_DESTDIR_PREFIX:-${DESTDIR:-}${MESON_INSTALL_PREFIX:-}}"
    for loc in @1@; do
      for name in kdp; do
        src="$build/${loc}-${name}.1"
        [ -f "$src" ] || continue
        dest_dir="$prefix/share/man/${loc}/man1"
        mkdir -p "$dest_dir"
        install -m644 "$src" "$dest_dir/${loc}-${name}.1"
        ln -sfn "${loc}-${name}.1" "$dest_dir/${name}.1"
      done
    done
  '''.format(meson.current_build_dir(), ' '.join(man_locales)),
)

subdir('tests')

subdir('po')

run_target(
    'look',
    command: [
        'bash',
        '-euc', '''
            tmpdir=$(mktemp -d)
            DESTDIR=$tmpdir meson install -C "@BUILD_ROOT@"
            tree "$tmpdir"
            rm -fr "$tmpdir"
        ''',
    ],
)

run_target(
    'install-symlinks',
    command: [
        'bash',
        '-euc', '''
            prefix="@0@"
            bindir="@1@"
            datadir="@2@"
            mandir="@3@"
            mkdir -p "$bindir" "$datadir/bash-completion/completions" "$mandir/man1"
            sudo ln -sfn "@BUILD_ROOT@/kdp" "$bindir/kdp"
            sudo ln -sfn "@BUILD_ROOT@/kdp.1" "$mandir/man1/kdp.1"
            sudo ln -sfn "@SOURCE_ROOT@/kdp.bash" "$datadir/bash-completion/completions/kdp"
            printf "Symlinks installed under %s\n" "$prefix"
        '''.format(get_option('prefix'), bindir, datadir, mandir),
    ],
)

run_target(
    'uninstall-symlinks',
    command: [
        'bash',
        '-euc', '''
            for p in \
                "@1@/kdp" \
                "@3@/man1/kdp.1" \
                "@2@/bash-completion/completions/kdp"
            do
                if [ -L "$p" ]; then
                    sudo rm -f "$p"
                    printf "Removed %s\n" "$p"
                else
                    printf "Skipped (not a symlink): %s\n" "$p"
                fi
            done
        '''.format(get_option('prefix'), bindir, datadir, mandir),
    ],
)

# kdfuncs

Key derivation utilities. Ships **`kdp`**, a key-derived password manager:
site passwords from a master key via PBKDF2 or Argon2id, HKDF-Expand, and a
charset (**base85** by default, or BIP-39 words).

![kdp graphical interface](docs/images/gui.png)

## Concepts

- **PASSPHRASE** — unlocks the vault (`login` creates/validates; `passphrase` changes it after login).
- **Profile** — named config: charset, strategy, type, length, year/month salt tags, plus encrypted master-key **PASSWORD**.
- **SALT** — site tag for generation. Effective salt may append `@YYYY` / `@MM` / `@YYYYMM`.

Default UI is the **TUI** (`kdp` / `kdp -t`). Use `kdp -g` for the wxWidgets GUI,
or `kdp -i` for a readline shell.
`kdp SALT...` derives and exits (clipboard; `-c` → stdout).
Repeatable `-P/--passphrase` supplies unlock candidates (empty allowed).
`-P/--passphrase` and `-Q/--master-password` are the common options for the
unlock passphrase and the profile master password.
`--passphrase-fd FD` and `--master-password-fd FD` read one line from a file
descriptor instead, keeping secrets out of the process list.

A new user automatically gets a `default` profile whose master password is the
user's passphrase. Changing the passphrase later leaves that master password
unchanged. Set a different one with `kdp add -Q PASSWORD default`.
Users and profiles can carry an optional reminder text (`-r/--hint`), stored in
plain text and shown when unlocking or listing.
The TUI, GUI, and shell remember the passphrase of every user you unlock until
logout or exit.
Sessions expire after 8 hours by default. Change this with `kdp login -w DURATION`
or `KDP_TIMEOUT`; `0` disables expiry. A background helper clears an expired session.
New passphrases and master passwords are asked for twice at an interactive prompt.

## Quick start

```bash
kdp login alice                 # new user: sets unlock passphrase, adds "default"
kdp add -Q masterpass default   # set the master password (base85, -Ap, pbkdf2, 12)
kdp -c example.com              # generate once to stdout
kdp generate -c example.com     # same via subcommand
kdp                             # TUI
kdp -i                          # shell
```

Vaults: `~/.config/kdp/<USER>/vault` (previous version kept as `vault.bak`).  
Session: `$XDG_RUNTIME_DIR/kdp/session` (holds the derived vault key).  
Recent salts: `$XDG_RUNTIME_DIR/kdp/salts/<USER>` (cleared on logout).

## Effective salt

| Profile flags | Effective salt |
|---------------|----------------|
| (none) | `example.com` |
| `-y` | `example.com@2026` |
| `-m` (no year) | `example.com@02` |
| `-y -m` | `example.com@202603` |

`%` and `@` inside a salt are escaped as `%25` and `%40`.

### Generate output & lookback

```bash
kdp -c example.com                       # top-level: stdout
kdp generate -c example.com              # same via subcommand
kdp generate -b example.com              # clipboard
kdp generate -s example.com              # primary selection

# Profile with -y; current year 2026, N=3:
kdp generate -c -n 3 example.com
# 2026  <password>
# 2025  <password>
# 2024  <password>

# Profile with -m only (12-month cycle, no year); current month 02, N=3:
kdp generate -c -n 3 example.com
# 02  <password>
# 01  <password>
# 12  <password>

# Profile with -y -m; current 2026-02, N=3:
kdp generate -c -n 3 example.com
# 2026-02  <password>
# 2026-01  <password>
# 2025-12  <password>
```

(`-n/--lookback`; short `-b` on `generate` is `--copy`.)
The clipboard receives only the most recent password, without the date label,
and is cleared after 30 seconds (`KDP_CLIPBOARD_TIMEOUT`).

## Example scenarios

### First-time setup

```bash
kdp login alice -r "my hint"     # creates vault + unlock passphrase
kdp add -Q masterpass -r "key hint" default
kdp ls
# * default  charset=base85  strategy=Ap  type=pbkdf2  length=12 date=- hint=key hint
kdp status                       # current login and profile (exit 1 if logged out)
kdp users                        # all users
```

### Daily generate

```bash
kdp login alice
kdp example.com                  # clipboard
kdp -c example.com other.org     # stdout, one line each
kdp logout
```

### Automation

`generate` can pick a user, passphrase, profile, and master password for one
run without changing the login session or the active profile:

```bash
kdp generate -c -u alice -P unlock -p default example.com
kdp generate -c -u alice -p default -Q masterpass example.com

# Keep secrets off the command line
kdp generate -c -u alice --passphrase-fd 3 -p default example.com 3<passfile
kdp generate -c -u alice -p default --master-password-fd 0 example.com <masterfile
KDP_PASSPHRASE=unlock kdp ls
```

Environment variables:

- `KDP_PASSPHRASE` — candidate unlock passphrase, like a global `-P`.
- `KDP_MASTER_PASSWORD` — master password used for generation only.
- `KDP_TIMEOUT` — default session lifetime (`8h`; `0` disables expiry).
- `KDP_CLIPBOARD_TIMEOUT` — time before a copied password is cleared (`30s`; `0` disables).

### TUI

![kdp terminal interface](docs/images/tui.png)

Left pane: user tree with profile children, plus `*new user*` at the end.  
`Enter` activates a user/profile (no passphrase prompt) and loads that user's salts on the right.  
Right pane: per-user salts (`a`/`Insert` add, `d`/`Delete` remove, `Enter` copy).  
`a`/`Insert` on the left adds a profile (or creates a user on `*new user*`).  
Removing a profile or user asks for confirmation.  
`e` edits profile parameters (including master password and hint) or a user's hint.  
`L` logs out and forgets all remembered passphrases. A `+` marks unlocked users.  
`1` toggles showing derived passwords; `0`/`2`–`9` set lookback _N_ (`0`=10).  
`--color=auto` (default) enables CSI highlights when the terminal supports color.  
`Tab` switches panes; `?` help; `q` quit.

### GUI

`kdp -g` opens the graphical interface (wxWidgets 3.2 or later).
The sidebar lists users and the selected user's profiles; right-click an entry to edit or remove it.
Type in the search box to filter salts, or enter a new salt and press `Enter` to add it.
Double-click a salt to copy its password. The toolbar toggles password display, lookback, zoom, and grid or list view.
The palette button picks a color theme from the installed `vibe-themes-gtk` package, grouped as Persona, Vibe, Festival, and Country. The default is Light Tomboy, which is built in.
The language button switches the interface language. `F1` lists the keyboard shortcuts.
GUI preferences are stored in `~/.config/kdp/.gui`.

![Editing a profile in the GUI](docs/images/gui-profile.png)

![GUI list view with the Dark Tomboy theme](docs/images/gui-dark.png)

### Change unlock passphrase

```bash
kdp login alice
kdp passphrase                   # change only (not first-time setup)
kdp passphrase -N newpass        # or --new-passphrase-fd FD
```

### Annual / monthly rotating salt

```bash
kdp add -y yearly masterpass          # salt gets @YYYY
kdp add -m monthly masterpass         # salt gets @MM (12-month cycle)
kdp use monthly
kdp generate banking.example          # e.g. uses banking.example@03
```

### BIP-39 words (disable strategy)

```bash
kdp add -c bip39 -0 -l 6 mnemonic
kdp use mnemonic
kdp generate wallet.backup
```

### Stricter / other charsets

```bash
kdp add -c owasp95 -Ap -l 24 banking   # -Ap is already default
kdp add -c base58 -A only58            # no -p: base58 has no punctuation
```

### Interactive shell

```bash
$ kdp -i
kdp> login alice
kdp> ls
kdp> g example.com               # unique prefixes work in the shell
kdp> exit
```

## Algorithm

1. Decrypt active profile PASSWORD with wrap key from session PASSPHRASE.
2. Build effective salt (`SALT[@YYYY|@MM|@YYYYMM]`, with `%` and `@` escaped).
3. **DK** (32 bytes): PBKDF2-HMAC-SHA256 (100000) or Argon2id (t=3, m=65536, p=4).
4. **HKDF-Expand-SHA256** (`info=kdp-password-v3:seq`) → OKM for `length` symbols.
5. Encode in profile charset; on strategy failure repeat step 4 with the next `seq`.

Profiles created by earlier versions keep their original derivation (v1 with a
9-byte DK, or v2), so their passwords stay the same. `ls` marks them `legacy`
or `v2`. Use `kdp add --kdf-version N PROFILE` or `--legacy` to create one.
The `owasp95` charset fix changes passwords derived with that charset.

## Commands

| Command | Purpose |
|---------|---------|
| *(no args)* | TUI (use `-i` for shell) |
| `kdp SALT...` | Derive and exit |
| `login` / `logout` / `passphrase` | Session / vault unlock |
| `status` | Show current login and profile (exits 1 when logged out) |
| `users` | List users |
| `add [OPTIONS] PROFILE [PASSWORD]` | Create/update profile |
| `remove [-f] PROFILE` | Remove a profile (asks for confirmation on a terminal) |
| `ls` / `use` | List / select profiles |
| `generate [OPTIONS] SALT...` | Derive site passwords |
| `decode MNEMONIC...` | Normalize BIP-39 |

Command names must be spelled in full on the command line. The interactive
shell also accepts unique prefixes (`g` for `generate`, `s` for `status`).
Every command supports `-h/--help`; `kdp help COMMAND` works too.
Use `kdp -- SALT` for a salt that looks like a command.

**Global options:** `-c/--console`, `-i/--interactive`, `-t/--tui`, `-g/--gui`,
`-P/--passphrase`, `--passphrase-fd`, `-Q/--master-password`, `--master-password-fd`,
`--color[=WHEN]`.

**`add` options:** `-c/--charset`, `-t/--type`, `-l/--length`, `-y/--year`, `-m/--month`,  
`--no-year`, `--no-month`, `-P/--passphrase`, `--passphrase-fd`, `-Q/--master-password`, `--master-password-fd`,
`--legacy`, `--kdf-version`, `-r/--hint`,  
strategy flags `-0/-A/-a/-u/-n/-p` (default **-Ap**). No separate `-s/--strategy`.

Default profile: charset **base85**, strategy **Ap**, type **pbkdf2**, length **12**.

## Build

```bash
sudo apt install meson ninja-build gcc pkg-config asciidoctor \
    libbas-c-dev libssl-dev libargon2-dev libreadline-dev libncurses-dev
meson setup /build && ninja -C /build && meson test -C /build
```

## License

Copyright (C) 2026 Lenik <kdfuncs@bodz.net> — **AGPL-3.0-or-later**.

GUI icons from [Tabler Icons](https://github.com/tabler/tabler-icons), Copyright (c) 2020-2026 Paweł Kuna, MIT License.

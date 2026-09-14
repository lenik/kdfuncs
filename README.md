# kdfuncs

Key derivation utilities. Ships **`kdp`**, a key-derived password manager:
site passwords from a master key via PBKDF2 or Argon2id, HKDF-Expand, and a
charset (**base85** by default, or BIP-39 words).

## Concepts

- **PASSPHRASE** — unlocks the vault (`login` / `passphrase`).
- **Profile** — named config: charset, strategy, type, length, year/month salt tags, plus encrypted master-key **PASSWORD**.
- **SALT** — site tag for `generate`. Effective salt may append `@YYYY` / `@MM` / `@YYYYMM` and `@seq`.

Run `kdp` with no command for an interactive shell (`kdp>`) with Tab completion.

## Quick start

```bash
kdp login alice
kdp passphrase
kdp add personal               # defaults: base85, -Ap, pbkdf2, length 20
kdp use personal
kdp generate example.com
```

Vaults: `~/.config/kdp/<USER>/`.  
Session: `$XDG_RUNTIME_DIR/kdp/session`.

## Effective salt

| Profile flags | First try | Strategy retry (`seq=2`) |
|---------------|-----------|---------------------------|
| (none) | `example.com` | `example.com@2` |
| `-y` | `example.com@2026` | `example.com@2026@2` |
| `-m` (no year) | `example.com@02` | `example.com@02@2` |
| `-y -m` | `example.com@202603` | `example.com@202603@2` |

### `generate` output & lookback

```bash
kdp generate -c example.com              # print to stdout (default is clipboard -b)
kdp generate -b example.com              # copy to clipboard
kdp generate -s example.com              # copy to primary selection
kdp generate -c -b example.com           # both print and copy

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

(`-n/--lookback`; short `-b` is reserved for `--copy`.)

## Example scenarios

### First-time setup

```bash
kdp login alice
kdp passphrase
kdp add personal
kdp ls
# * personal  charset=base85  strategy=Ap  type=pbkdf2  length=20 date=-
```

### Daily generate

```bash
kdp login alice
kdp use personal
kdp generate github.com
kdp logout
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
$ kdp
kdp> login alice
kdp> ls
kdp> generate example.com
kdp> exit
```

## Algorithm

1. Decrypt active profile PASSWORD with wrap key from session PASSPHRASE.
2. Build effective salt (`SALT[@YYYY|@MM|@YYYYMM][@seq]`).
3. **DK** (9 bytes): PBKDF2-HMAC-SHA256 (100000) or Argon2id (t=3, m=65536, p=4).
4. **HKDF-Expand-SHA256** (`info=kdp-password-v1`) → OKM for `length` symbols.
5. Encode in profile charset; on strategy failure retry with next `seq`.

## Commands

| Command | Purpose |
|---------|---------|
| *(no args)* | Interactive shell |
| `login` / `logout` / `passphrase` | Session / vault unlock |
| `add [OPTIONS] PROFILE [PASSWORD]` | Create/update profile |
| `remove` / `ls` / `use` | Profile management |
| `generate SALT` | Derive site password |
| `decode MNEMONIC...` | Normalize BIP-39 |

**`add` options:** `-c/--charset`, `-t/--type`, `-l/--length`, `-y/--year`, `-m/--month`,  
strategy flags `-0/-A/-a/-u/-n/-p` (default **-Ap**). No separate `-s/--strategy`.

Default profile: charset **base85**, strategy **Ap**, type **pbkdf2**, length **20**.

## Build

```bash
sudo apt install meson ninja-build gcc pkg-config asciidoctor \
    libbas-c-dev libssl-dev libargon2-dev libreadline-dev
meson setup /build && ninja -C /build && meson test -C /build
```

## License

Copyright (C) 2026 Lenik <kdfuncs@bodz.net> — **AGPL-3.0-or-later**.

#!/bin/sh
# Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
kdp=$1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
unset KDP_PASSPHRASE KDP_MASTER_PASSWORD KDP_TIMEOUT KDP_CLIPBOARD_TIMEOUT
export HOME=$tmp XDG_RUNTIME_DIR=$tmp LC_ALL=C
mkdir -p "$HOME/.config"
fail() { echo "FAIL: $*" >&2; exit 1; }

for c in login logout status users passphrase add remove ls use generate decode help; do
    $kdp "$c" -h >/dev/null || fail "$c -h"
done

$kdp login alice -P pa -r "alice hint"
$kdp ls | grep -q '^\* default .*length=12 ' || fail "default profile"
$kdp status | grep -q 'alice hint' || fail "status hint"
if $kdp status | grep -q 'never'; then fail "default expiry"; fi
$kdp login bob -P pb -w 0
$kdp status | grep -q 'never' || fail "disabled expiry"
$kdp add -Q m1 -r mh work
$kdp users | grep -q '^\* bob' || fail "users"

a=$($kdp generate -c -u alice -P pa site)
b=$($kdp generate -c -p work site)
c=$($kdp generate -c -Q m1 site)
[ "$b" = "$c" ] || fail "master override"
[ "$a" != "$b" ] || fail "distinct passwords"
[ "$($kdp generate -c -u alice -p default -Q pa site)" = "$a" ] || fail "default profile uses passphrase"
if grep -q pb "$tmp/kdp/session"; then fail "session stores passphrase"; fi
d=$(printf 'm1\n' | $kdp generate -c --master-password-fd 0 site)
[ "$b" = "$d" ] || fail "master fd"
e=$(KDP_MASTER_PASSWORD=m1 $kdp generate -c site)
[ "$b" = "$e" ] || fail "master env"
$kdp status | grep -q 'User: *bob' || fail "session unchanged"
[ "$($kdp use)" = default ] || fail "profile unchanged"

# Top-level words that are only prefixes are salts.
$kdp -c g >/dev/null || fail "prefix as salt"
grep -qx g "$tmp/kdp/salts/bob" || fail "salt recorded"

if [ -e "$tmp/kdp/passwords" ]; then fail "passwords cached"; fi
if $kdp add -l 2 -Q m1 short 2>/dev/null; then fail "short length accepted"; fi
KDP_MASTER_PASSWORD=other $kdp add -l 12 work
[ "$($kdp generate -c -p work site)" = "$b" ] || fail "env master changed profile"
$kdp add --kdf-version 2 -Q m1 v2p
$kdp ls | grep -q 'v2p .*v2' || fail "kdf version"
$kdp remove -f v2p
[ -f "$HOME/.config/kdp/bob/vault.bak" ] || fail "vault backup"
$kdp add --legacy -Q m1 old
$kdp ls | grep -q 'old .*legacy' || fail "legacy profile"
$kdp passphrase -N pb2
$kdp remove -f old
$kdp logout
[ "$($kdp generate -c -P pa site)" = "$a" ] || fail "passphrase-only generate"
if $kdp status >/dev/null; then fail "generate must not log in"; fi
KDP_PASSPHRASE=pb2 $kdp users >/dev/null
if KDP_PASSPHRASE=pb2 $kdp status >/dev/null; then fail "status logged in"; fi
$kdp -P pb2 generate -cu bob site >/dev/null || fail "combined override"
if $kdp status >/dev/null; then fail "override logged in"; fi
$kdp login bob -P pb2 -w 1s
sleep 3
if [ -e "$tmp/kdp/session" ]; then fail "session not expired in background"; fi
KDP_PASSPHRASE=pb2 $kdp ls >/dev/null || fail "passphrase env"
$kdp logout

out=$(printf 'login alice pa\nlogin bob pb2\nlogin alice\ns\nexit\n' | $kdp -i)
echo "$out" | grep -q 'User: *alice' || fail "remembered passphrase"
out=$(printf 'l\nexit\n' | $kdp -i 2>&1)
echo "$out" | grep -q 'ambiguous' || fail "ambiguous shell prefix"

echo 'garbage' >> "$HOME/.config/kdp/alice/vault"
if $kdp login alice -P pa 2>/dev/null; then fail "corrupt vault accepted"; fi

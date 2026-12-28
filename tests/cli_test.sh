#!/bin/sh
# Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
kdp=$1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HOME=$tmp XDG_RUNTIME_DIR=$tmp LC_ALL=C
mkdir -p "$HOME/.config"
fail() { echo "FAIL: $*" >&2; exit 1; }

for c in login logout status users passphrase add remove ls use generate decode help; do
    $kdp "$c" -h >/dev/null || fail "$c -h"
done

$kdp login alice -P pa -r "alice hint"
$kdp ls | grep -q '^\* default .*length=12 ' || fail "default profile"
$kdp s | grep -q 'alice hint' || fail "status hint"
$kdp login bob -P pb
$kdp a -Q m1 -r mh work
$kdp users | grep -q '^\* bob' || fail "users"

a=$($kdp g -c -u alice -P pa site)
b=$($kdp g -c -p work site)
c=$($kdp g -c -Q m1 site)
[ "$b" = "$c" ] || fail "master override"
[ "$a" != "$b" ] || fail "distinct passwords"
$kdp s | grep -q 'User: *bob' || fail "session unchanged"
[ "$($kdp use)" = default ] || fail "profile unchanged"

if $kdp l 2>/dev/null; then fail "ambiguous command"; fi
$kdp logout
[ "$($kdp g -c -P pa site)" = "$a" ] || fail "passphrase-only generate"
if $kdp status >/dev/null; then fail "generate must not log in"; fi

out=$(printf 'login alice pa\nlogin bob pb\nlogin alice\ns\nexit\n' | $kdp -i)
echo "$out" | grep -q 'User: *alice' || fail "remembered passphrase"

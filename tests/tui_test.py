#!/usr/bin/env python3
# Copyright (C) 2026 Lenik <kdfuncs@bodz.net>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Drive the kdp TUI through a pseudo-terminal."""
import fcntl
import os
import pty
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import time

kdp = sys.argv[1]
tmp = tempfile.mkdtemp(prefix="kdp-tui-")
env = {k: v for k, v in os.environ.items() if not k.startswith("KDP_")}
env.update(HOME=tmp, XDG_RUNTIME_DIR=tmp, LC_ALL="C", TERM="xterm")


def cli(*args):
    return subprocess.run([kdp, *args], env=env, check=True, capture_output=True, text=True).stdout


def salts():
    with open(os.path.join(tmp, "kdp/salts/alice")) as f:
        return f.read().split()


def vault():
    with open(os.path.join(tmp, ".config/kdp/alice/vault")) as f:
        return f.read()


class Tui:
    def __init__(self):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execve(kdp, [kdp, "-t"], env)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 120, 0, 0))
        self.drain(1.0)

    def drain(self, t=0.4):
        end = time.time() + t
        out = b""
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], 0.05)
            if r:
                try:
                    chunk = os.read(self.fd, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                out += chunk
        return out.decode("utf-8", "replace")

    def key(self, s, t=0.4):
        os.write(self.fd, s.encode())
        return self.drain(t)

    def wait(self, cond, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return
            self.drain(0.2)
        raise AssertionError("timed out waiting for TUI state")

    def quit(self):
        self.key("q")
        _, status = os.waitpid(self.pid, 0)
        os.close(self.fd)
        assert os.WEXITSTATUS(status) == 0


try:
    cli("login", "alice", "-P", "pw")
    cli("add", "-Q", "m", "work")
    cli("generate", "-c", "one", "two")
    assert salts() == ["one", "two"]

    t = Tui()
    t.key("\t")
    t.key("d")
    t.wait(lambda: salts() == ["two"])
    t.key("a")
    t.key("three\r")
    t.wait(lambda: salts() == ["two", "three"])
    t.quit()

    t = Tui()
    t.key("\t")
    t.key("d")
    t.wait(lambda: salts() == ["three"])
    t.key("\t")
    # Selection starts on the active profile; move to "work".
    t.key("j")
    t.key("d")
    t.key("n")
    assert "[profile:work]" in vault()
    t.key("d")
    t.key("y")
    t.wait(lambda: "[profile:work]" not in vault())

    # Mismatched confirmation must not create a profile.
    t.key("gg")
    t.key("a", 0.8)
    t.key("bad\r", 0.8)
    t.key("x\n")
    t.key("y\n", 0.8)
    assert "[profile:bad]" not in vault()

    t.key("a", 0.8)
    t.key("good\r", 0.8)
    t.key("x\n")
    t.key("x\n", 0.8)
    t.key("\r")
    t.wait(lambda: "[profile:good]" in vault())
    t.quit()
    assert salts() == ["three"]
finally:
    shutil.rmtree(tmp, ignore_errors=True)

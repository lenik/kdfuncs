# Optional packaging

Platform recipes aligned with `debian/`. Version: `zfr version`.

Local builds: `make -C packaging/<platform>` (or `… local`). `lib/host.sh`
checks whether this host can build a target (`can-local`).

Remote builds (`.config/kdfuncs/<packaging>.build-host`) are orchestrated by
**gh-makerelease**, not by these Makefiles.

| Platform | Directory | Build |
|----------|-----------|-------|
| RPM      | rpm/      | `make -C packaging/rpm srpm` |
| macOS    | macos/    | `make -C packaging/macos` |
| Arch     | arch/     | `make -C packaging/arch` |
| FreeBSD  | freebsd/  | `make -C packaging/freebsd` |

kdp relies on POSIX APIs, so there is no Windows packaging.

# Security Policy

DiskWhy is intentionally read-only for its default scan mode. Safety bugs include filesystem mutation, command execution from rule data, path traversal, symlink following, or misclassifying credentials and user state as disposable.

Please report these issues privately to the project maintainer before opening a public issue. Include the macOS version, command, rule, resolved path, and relevant output.

The tool does not require root privileges. Do not run it with `sudo`; reports produced as root can resolve a different home directory and expose paths outside the intended user-level model.

## Trash command safety model

The `diskwhy trash <ID>` command moves files to the macOS Trash (via Finder) instead of deleting them directly. This provides a two-step safety net: the user must confirm in the CLI, then can review and recover from Trash in Finder before emptying it.

The trash command enforces multiple safety layers:

1. **System path blacklist** — hardcoded rejection of `/System`, `/Library`, `/usr`, `/bin`, `/sbin`, `/private`, `/var`, `/etc`, `/tmp`. These paths are never operable regardless of rule configuration.
2. **Home-relative sensitive paths** — `~/.ssh`, `~/.gnupg`, `~/.Trash` are always rejected.
3. **PROTECTED rules** — any rule with `risk: PROTECTED` is unconditionally rejected. This protects credentials, browser profiles, IDE configuration, device backups, and user data.
4. **Owner presence check** — REVIEW-level items whose owning application is still installed are rejected. Only items marked LEFTOVER (owner uninstalled) or SAFE items may proceed.
5. **Path containment** — the resolved path must be under `Path.home()`. Symlink escape is prevented by resolving before comparison.
6. **Interactive confirmation** — the path, size, and description are printed before prompting for `y/N` confirmation.
7. **Trash not delete** — uses macOS Finder's trash mechanism, allowing recovery until the user explicitly empties the Trash.

The CLI must not gain direct delete, `rm`, `rm -rf`, or any irreversible file removal capability. IDE configuration, plugins, preferences, Local History, account state, activation state, and shared user-data parents must remain `PROTECTED`.

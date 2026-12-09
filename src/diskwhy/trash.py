from __future__ import annotations

import json
import platform
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from diskwhy.models import Risk, Rule

DEFAULT_HISTORY_PATH = Path.home() / ".config" / "diskwhy" / "history.jsonl"

NEVER_TOUCH_ABSOLUTE = (
    "/System",
    "/Library",
    "/usr",
    "/bin",
    "/sbin",
    "/private",
    "/var",
    "/etc",
    "/tmp",
)

NEVER_TOUCH_HOME_RELATIVE = (
    ".ssh",
    ".gnupg",
    ".Trash",
)

# Strictly whitelisted, non-destructive vendor cleanup commands (fixed argv, shell=False)
SAFE_VENDOR_COMMANDS: dict[str, list[str]] = {
    "uv-cache": ["uv", "cache", "clean", "--force"],
    "npm-cache": ["npm", "cache", "clean", "--force"],
    "pip-cache": ["python3", "-m", "pip", "cache", "purge"],
    "homebrew-cache": ["brew", "cleanup"],
    "pm2-logs": ["pm2", "flush"],
    "pm2-main-log": ["pm2", "flush"],
}


class TrashError(Exception):
    pass


def _is_under_home(path: Path, home: Path) -> bool:
    try:
        resolved = path.resolve(strict=True)
        return resolved.is_relative_to(home.resolve())
    except (OSError, ValueError):
        return False


def _is_system_path(path: Path, home: Path) -> bool:
    resolved = str(path.resolve())
    home_resolved = str(home.resolve())
    # If path is under the user's home, it's not a system path
    if resolved.startswith(home_resolved + "/") or resolved == home_resolved:
        # But check home-relative sensitive dirs
        for name in NEVER_TOUCH_HOME_RELATIVE:
            blocked = str((home / name).resolve())
            if resolved == blocked or resolved.startswith(blocked + "/"):
                return True
        return False
    for prefix in NEVER_TOUCH_ABSOLUTE:
        if resolved == prefix or resolved.startswith(prefix + "/"):
            return True
    return False


def find_running_processes(process_names: tuple[str, ...]) -> list[str]:
    """Return any process names from `process_names` currently running on this machine."""
    if not process_names:
        return []
    try:
        completed = subprocess.run(
            ["ps", "-axo", "comm="],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if completed.returncode != 0:
        return []

    running_comms = {
        Path(line.strip()).name.lower()
        for line in completed.stdout.splitlines()
        if line.strip()
    }
    matched: list[str] = []
    for name in process_names:
        low = name.lower()
        if low in running_comms or any(low in comm for comm in running_comms):
            matched.append(name)
    return matched


def find_inactive_claude_versions(home: Path | None = None) -> list[tuple[Path, int]]:
    """Find old Claude Code binaries in ~/.local/share/claude/versions, keeping the active one."""
    scan_home = (home or Path.home()).resolve()
    versions_dir = scan_home / ".local" / "share" / "claude" / "versions"
    if not versions_dir.is_dir():
        return []

    active_target: Path | None = None
    claude_bin = scan_home / ".local" / "bin" / "claude"
    if claude_bin.exists() or claude_bin.is_symlink():
        try:
            active_target = claude_bin.resolve(strict=True)
        except OSError:
            active_target = None

    entries = [p for p in versions_dir.iterdir() if p.is_file() and not p.is_symlink()]
    if len(entries) <= 1:
        return []

    # Fallback: if symlink not found, protect the newest modified binary
    if active_target is None:
        entries.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        active_target = entries[0].resolve()

    inactive: list[tuple[Path, int]] = []
    for entry in sorted(entries, key=lambda p: p.name):
        try:
            if entry.resolve() == active_target:
                continue
            inactive.append((entry, entry.stat().st_size))
        except OSError:
            continue
    return inactive


def is_safe_to_trash(
    path: Path,
    rule: Rule,
    owner_present: bool | None,
    *,
    check_processes: bool = True,
) -> tuple[bool, str]:
    home = Path.home()

    if rule.risk is Risk.PROTECTED:
        return False, f"拒绝操作：{rule.id} 是 PROTECTED 级别，包含用户数据或配置，不可删除"

    if not path.exists():
        return False, f"路径不存在：{path}"

    if not _is_under_home(path, home):
        return False, f"拒绝操作：路径不在用户目录下：{path}"

    if _is_system_path(path, home):
        return False, f"拒绝操作：路径属于系统关键目录：{path}"

    if rule.risk is Risk.REVIEW and owner_present is True:
        return False, (
            f"拒绝操作：{rule.id} 的所属应用仍在运行/安装中。"
            "请先卸载应用或使用应用自带的清理功能"
        )

    if check_processes and rule.process_names:
        running = find_running_processes(rule.process_names)
        if running:
            return False, (
                f"拒绝操作：{rule.id} 的关联进程正在运行（{', '.join(running)}）。"
                "请先退出应用后再清理"
            )

    return True, ""


def is_safe_leftover_to_trash(
    path: Path,
    bundle_id: str,
    installed_bundle_ids: set[str],
    *,
    home: Path | None = None,
) -> tuple[bool, str]:
    """Validate that an orphaned Container / Group Container belongs to an uninstalled app."""
    scan_home = (home or Path.home()).resolve()
    if "com.apple." in bundle_id.lower():
        return False, f"拒绝操作：{bundle_id} 属于 Apple 系统容器"
    if bundle_id.lower() in {b.lower() for b in installed_bundle_ids}:
        return False, f"拒绝操作：{bundle_id} 对应的应用仍在安装中"
    if not path.exists():
        return False, f"路径不存在：{path}"
    if not _is_under_home(path, scan_home):
        return False, f"拒绝操作：路径不在用户目录下：{path}"

    resolved = path.resolve()
    allowed_parents = (
        (scan_home / "Library" / "Containers").resolve(),
        (scan_home / "Library" / "Group Containers").resolve(),
    )
    if resolved.parent not in allowed_parents:
        return False, f"拒绝操作：仅支持清理 Containers / Group Containers 残留：{resolved}"
    return True, ""


def _is_sandbox_container_root(path: Path, home: Path) -> bool:
    containers_root = (home / "Library" / "Containers").resolve()
    try:
        return path.resolve().parent == containers_root
    except OSError:
        return False


def move_to_trash(path: Path) -> None:
    if platform.system() != "Darwin":
        raise TrashError("移到废纸篓功能仅支持 macOS")

    resolved = path.resolve(strict=True)
    home = Path.home()

    if not resolved.is_relative_to(home.resolve()):
        raise TrashError(f"安全拒绝：路径不在用户目录下：{resolved}")

    if _is_system_path(resolved, home):
        raise TrashError(f"安全拒绝：路径属于系统关键目录：{resolved}")

    # macOS SIP protects ~/Library/Containers/<bundle_id> root & metadata plist;
    # safely move the contents of Data/ to Trash instead.
    if _is_sandbox_container_root(resolved, home):
        data_dir = resolved / "Data"
        if not data_dir.is_dir():
            return
        for child in list(data_dir.iterdir()):
            _trash_single_path(child)
        return

    _trash_single_path(resolved)


def _trash_single_path(resolved: Path) -> None:
    posix_path = str(resolved)

    # Try PyObjC (NSFileManager) first — faster and more reliable than osascript
    try:
        from Foundation import NSURL, NSFileManager
        file_url = NSURL.fileURLWithPath_(posix_path)
        fm = NSFileManager.defaultManager()
        success, error = fm.trashItemAtURL_resultingItemURL_error_(file_url, None, None)
        if success:
            return
        err_msg = error.localizedDescription() if error else "未知错误"
        raise TrashError(f"移到废纸篓失败：{err_msg}")
    except ImportError:
        pass

    # Fallback: osascript via Finder
    script = (
        f'tell application "Finder" to delete '
        f'(POSIX file "{posix_path}" as alias)'
    )

    try:
        result = subprocess.run(
            ["osascript", "-e", script],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        raise TrashError("操作超时：Finder 未响应") from e
    except OSError as e:
        raise TrashError(f"无法执行 osascript：{e}") from e

    if result.returncode != 0:
        stderr = result.stderr.strip()
        raise TrashError(f"移到废纸篓失败：{stderr or '未知错误'}")


def run_vendor_cleanup(rule_id: str) -> tuple[bool, str]:
    """Execute a strictly whitelisted vendor cache cleanup command."""
    argv = SAFE_VENDOR_COMMANDS.get(rule_id)
    if not argv:
        return False, f"规则 {rule_id} 没有配置自动厂商清理命令"
    if shutil.which(argv[0]) is None:
        return False, f"未安装命令 `{argv[0]}`，跳过自动清理"
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as err:
        return False, f"执行 `{' '.join(argv)}` 失败：{err}"
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        return False, f"执行 `{' '.join(argv)}` 返回错误：{detail or completed.returncode}"
    return True, f"已执行 `{' '.join(argv)}`"


def is_path_in_use_by_running_process(path: Path) -> bool:
    """Return True if any running process command line references `path` or its project parent."""
    try:
        completed = subprocess.run(
            ["ps", "-axo", "args="],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if completed.returncode != 0:
        return False

    resolved = str(path.resolve())
    parent_resolved = str(path.resolve().parent)
    for line in completed.stdout.splitlines():
        if resolved in line or (
            path.name in {".venv", "node_modules"} and f"{parent_resolved}/" in line
        ):
            return True
    return False


def record_history(
    *,
    action: str,
    target: str,
    bytes_freed: int,
    method: str,
    detail: str = "",
    history_path: Path | None = None,
) -> None:
    """Append a structured cleanup audit entry to ~/.config/diskwhy/history.jsonl."""
    dest = history_path or DEFAULT_HISTORY_PATH
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "action": action,
            "target": target,
            "bytes_freed": bytes_freed,
            "method": method,
            "detail": detail,
        }
        with open(dest, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def load_history(
    *,
    limit: int = 50,
    history_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Read recent cleanup history entries (newest first)."""
    src = history_path or DEFAULT_HISTORY_PATH
    if not src.is_file():
        return []
    entries: list[dict[str, Any]] = []
    try:
        for line in src.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    entries.append(item)
            except json.JSONDecodeError:
                continue
    except OSError:
        return []
    entries.reverse()
    return entries[:limit]

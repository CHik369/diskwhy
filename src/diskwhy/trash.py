from __future__ import annotations

import platform
import subprocess
from pathlib import Path

from diskwhy.models import Risk, Rule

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


def is_safe_to_trash(
    path: Path,
    rule: Rule,
    owner_present: bool | None,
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

    return True, ""


def move_to_trash(path: Path) -> None:
    if platform.system() != "Darwin":
        raise TrashError("移到废纸篓功能仅支持 macOS")

    resolved = path.resolve(strict=True)
    home = Path.home()

    if not resolved.is_relative_to(home.resolve()):
        raise TrashError(f"安全拒绝：路径不在用户目录下：{resolved}")

    if _is_system_path(resolved, home):
        raise TrashError(f"安全拒绝：路径属于系统关键目录：{resolved}")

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

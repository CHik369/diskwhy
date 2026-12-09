from __future__ import annotations

import glob
import os
import stat
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from diskwhy.models import ProjectArtifact, Risk, Rule, ScanResult, ScanStats


def allocated_size(stat_result: os.stat_result, logical: bool) -> int:
    if logical or not hasattr(stat_result, "st_blocks"):
        return stat_result.st_size
    return stat_result.st_blocks * 512


def measure_path(path: Path, *, logical: bool = False) -> ScanStats:
    """Measure a path without following symlinks or failing on unreadable entries."""
    total = files = directories = inaccessible = 0
    seen: set[tuple[int, int]] = set()
    stack = [path]

    while stack:
        current = stack.pop()
        try:
            stat_result = current.lstat()
        except (FileNotFoundError, PermissionError, OSError):
            inaccessible += 1
            continue

        if stat.S_ISLNK(stat_result.st_mode):
            continue

        inode = (stat_result.st_dev, stat_result.st_ino)
        if inode in seen:
            continue
        seen.add(inode)

        if stat.S_ISDIR(stat_result.st_mode):
            directories += 1
            try:
                with os.scandir(current) as entries:
                    stack.extend(Path(entry.path) for entry in entries)
            except (PermissionError, FileNotFoundError, OSError):
                inaccessible += 1
        elif stat.S_ISREG(stat_result.st_mode):
            files += 1
            total += allocated_size(stat_result, logical)

    return ScanStats(total, files, directories, inaccessible)


def expand_rule_path(rule: Rule, home: Path) -> list[Path]:
    relative = rule.path.removeprefix("~/")
    candidate = home / relative
    if not glob.has_magic(str(candidate)):
        return [candidate]
    return [Path(item) for item in sorted(glob.glob(str(candidate), recursive=False))]


def owner_is_present(rule: Rule, home: Path) -> bool | None:
    if not rule.owner_apps:
        return None
    for raw_path in rule.owner_apps:
        path = home / raw_path.removeprefix("~/") if raw_path.startswith("~/") else Path(raw_path)
        if glob.has_magic(str(path)):
            if glob.glob(str(path), recursive=False):
                return True
        elif path.exists():
            return True
    return False


def scan_rule(rule: Rule, home: Path, *, logical: bool = False) -> list[ScanResult]:
    paths = expand_rule_path(rule, home)
    if not paths:
        return []
    results: list[ScanResult] = []
    owner_present = owner_is_present(rule, home)
    for path in paths:
        exists = path.exists() or path.is_symlink()
        stats = measure_path(path, logical=logical) if exists else ScanStats(0, 0, 0, 0)
        results.append(
            ScanResult(
                rule=rule,
                path=path,
                exists=exists,
                stats=stats,
                owner_present=owner_present,
            )
        )
    return results


def scan_rules(
    rules: Iterable[Rule],
    *,
    home: Path | None = None,
    workers: int = 6,
    logical: bool = False,
    progress_callback: callable | None = None,
) -> list[ScanResult]:
    scan_home = (home or Path.home()).resolve()
    rule_list = list(rules)
    total = len(rule_list)
    results: list[ScanResult] = []
    done = 0
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 16))) as pool:
        futures = {
            pool.submit(scan_rule, rule, scan_home, logical=logical): rule for rule in rule_list
        }
        for future in as_completed(futures):
            rule = futures[future]
            done += 1
            if progress_callback:
                progress_callback(done, total)
            try:
                results.extend(future.result())
            except OSError as error:
                path = expand_rule_path(rule, scan_home)[0]
                results.append(
                    ScanResult(
                        rule=rule,
                        path=path,
                        exists=path.exists(),
                        stats=ScanStats(0, 0, 0, 1),
                        owner_present=owner_is_present(rule, scan_home),
                        error=str(error),
                    )
                )
    return sorted(results, key=lambda item: (-item.stats.bytes_used, item.rule.id, str(item.path)))


ARTIFACTS: dict[str, tuple[Risk, str]] = {
    "node_modules": (Risk.REVIEW, "Recreate with the project's package manager install command."),
    ".next": (Risk.SAFE, "Recreate with the Next.js build or development command."),
    ".nuxt": (Risk.SAFE, "Recreate with the Nuxt build or development command."),
    ".turbo": (Risk.SAFE, "Recreate by running the Turborepo task again."),
    ".vite": (Risk.SAFE, "Recreate by running Vite dev or build."),
    ".parcel-cache": (Risk.SAFE, "Recreate by running Parcel."),
    ".pytest_cache": (Risk.SAFE, "Recreate by running pytest."),
    ".ruff_cache": (Risk.SAFE, "Recreate by running Ruff."),
    ".mypy_cache": (Risk.SAFE, "Recreate by running mypy."),
    ".venv": (Risk.REVIEW, "Recreate from pyproject.toml, requirements.txt, or a lock file."),
    "target": (
        Risk.REVIEW,
        "For Rust projects, recreate with Cargo. Verify other target folders manually.",
    ),
}

INSTALLER_EXTENSIONS = {".dmg", ".pkg", ".mpkg", ".xip", ".iso"}
DEFAULT_INSTALLER_DIRS = ("Downloads", "Desktop", "Documents")

SKIP_DIRECTORIES = {".git", ".hg", ".svn", ".Trash", "Library"}
LARGE_FILE_SKIP_DIRECTORIES = {".git", ".hg", ".svn", ".Trash"}


def discover_project_artifacts(
    root: Path,
    *,
    max_depth: int = 5,
    logical: bool = False,
) -> list[ProjectArtifact]:
    root = root.expanduser().resolve()
    if not root.is_dir():
        return []

    candidates: list[tuple[Path, str, Risk, str]] = []
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            continue
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    if entry.name in SKIP_DIRECTORIES:
                        continue
                    path = Path(entry.path)
                    artifact = ARTIFACTS.get(entry.name)
                    if artifact and depth > 0:
                        risk, hint = artifact
                        candidates.append((path, entry.name, risk, hint))
                        continue
                    stack.append((path, depth + 1))
        except (PermissionError, FileNotFoundError, OSError):
            continue

    results: list[ProjectArtifact] = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        future_map = {
            pool.submit(measure_path, path, logical=logical): (path, kind, risk, hint)
            for path, kind, risk, hint in candidates
        }
        for future in as_completed(future_map):
            path, kind, risk, hint = future_map[future]
            try:
                stats = future.result()
            except OSError:
                stats = ScanStats(0, 0, 0, 1)
            results.append(ProjectArtifact(kind, path, risk, stats, hint))
    return sorted(results, key=lambda item: (-item.stats.bytes_used, str(item.path)))


def find_large_files(
    root: Path,
    *,
    minimum_bytes: int,
    max_depth: int = 8,
    logical: bool = False,
) -> tuple[list[tuple[Path, int]], int]:
    root = root.expanduser().resolve()
    if not root.is_dir():
        return [], 0

    found: list[tuple[Path, int]] = []
    inaccessible = 0
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        current, depth = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if depth < max_depth and entry.name not in LARGE_FILE_SKIP_DIRECTORIES:
                                stack.append((Path(entry.path), depth + 1))
                        elif entry.is_file(follow_symlinks=False):
                            stat_result = entry.stat(follow_symlinks=False)
                            size = allocated_size(stat_result, logical)
                            if size >= minimum_bytes:
                                found.append((Path(entry.path), size))
                    except (PermissionError, FileNotFoundError, OSError):
                        inaccessible += 1
        except (PermissionError, FileNotFoundError, OSError):
            inaccessible += 1
    return sorted(found, key=lambda item: (-item[1], str(item[0]))), inaccessible


def find_installers(
    home: Path | None = None,
    *,
    directories: tuple[str, ...] = DEFAULT_INSTALLER_DIRS,
    max_depth: int = 2,
    logical: bool = False,
) -> list[tuple[Path, int]]:
    """Find leftover macOS installer files (.dmg, .pkg, .mpkg, .xip, .iso) in common user folders."""
    scan_home = (home or Path.home()).expanduser().resolve()
    found: list[tuple[Path, int]] = []

    for rel_dir in directories:
        root = scan_home / rel_dir
        if not root.is_dir():
            continue
        stack: list[tuple[Path, int]] = [(root, 0)]
        while stack:
            current, depth = stack.pop()
            try:
                with os.scandir(current) as entries:
                    for entry in entries:
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if depth < max_depth and not entry.name.startswith("."):
                                    stack.append((Path(entry.path), depth + 1))
                            elif entry.is_file(follow_symlinks=False):
                                suffix = Path(entry.name).suffix.lower()
                                if suffix in INSTALLER_EXTENSIONS:
                                    stat_result = entry.stat(follow_symlinks=False)
                                    size = allocated_size(stat_result, logical)
                                    found.append((Path(entry.path), size))
                        except (PermissionError, FileNotFoundError, OSError):
                            continue
            except (PermissionError, FileNotFoundError, OSError):
                continue

    return sorted(found, key=lambda item: (-item[1], str(item[0])))

from __future__ import annotations

import plistlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

from diskwhy.scanner import measure_path


@dataclass
class DiscoveredApp:
    bundle_id: str
    name: str
    app_path: Path
    installed: bool
    data_paths: list[tuple[Path, int]] = field(default_factory=list)
    total_bytes: int = 0


# Known locations where macOS apps store data, keyed by pattern type
_DATA_LOCATIONS = [
    ("~/Library/Application Support/{bundle_id}", False),
    ("~/Library/Application Support/{name}", False),
    ("~/Library/Caches/{bundle_id}", False),
    ("~/Library/Containers/{bundle_id}", False),
    ("~/Library/Group Containers/group.{bundle_id}", False),
    ("~/Library/HTTPStorages/{bundle_id}", False),
    ("~/Library/Saved Application State/{bundle_id}.savedState", False),
    ("~/Library/WebKit/{bundle_id}", False),
    ("~/Library/Preferences/{bundle_id}.plist", True),
]


def _read_bundle_info(app_path: Path) -> tuple[str, str] | None:
    """Read bundle ID and name from an app's Info.plist."""
    plist_path = app_path / "Contents" / "Info.plist"
    if not plist_path.is_file():
        return None
    try:
        with open(plist_path, "rb") as f:
            info = plistlib.load(f)
        bundle_id = info.get("CFBundleIdentifier", "")
        name = info.get("CFBundleName") or info.get("CFBundleDisplayName") or app_path.stem
        if not bundle_id:
            return None
        return bundle_id, name
    except (plistlib.InvalidFileException, OSError, KeyError):
        return None


def _find_apps(directories: list[Path]) -> list[tuple[Path, str, str]]:
    """Find all .app bundles and extract their bundle IDs."""
    apps: list[tuple[Path, str, str]] = []
    for directory in directories:
        if not directory.is_dir():
            continue
        try:
            for entry in directory.iterdir():
                if not entry.name.endswith(".app") or not entry.is_dir():
                    continue
                info = _read_bundle_info(entry)
                if info:
                    bundle_id, name = info
                    apps.append((entry, bundle_id, name))
        except (PermissionError, OSError):
            continue
    return apps


def _find_data_paths(
    bundle_id: str, name: str, home: Path
) -> list[tuple[Path, int]]:
    """Find all data directories for a given bundle ID."""
    found: list[tuple[Path, int]] = []
    for pattern, is_file in _DATA_LOCATIONS:
        path_str = pattern.format(bundle_id=bundle_id, name=name)
        path = Path(path_str.replace("~", str(home)))
        if is_file:
            if path.is_file():
                try:
                    size = path.stat().st_size
                    found.append((path, size))
                except OSError:
                    pass
        else:
            if path.is_dir():
                stats = measure_path(path)
                if stats.bytes_used > 0:
                    found.append((path, stats.bytes_used))
    return found


def discover_apps(
    *,
    home: Path | None = None,
    progress_callback: callable | None = None,
) -> list[DiscoveredApp]:
    """Discover all installed apps and their data directories."""
    scan_home = home or Path.home()
    app_dirs = [Path("/Applications"), scan_home / "Applications"]

    raw_apps = _find_apps(app_dirs)
    results: list[DiscoveredApp] = []
    total = len(raw_apps)

    def _process_app(item: tuple[Path, str, str]) -> DiscoveredApp:
        app_path, bundle_id, name = item
        data_paths = _find_data_paths(bundle_id, name, scan_home)
        total_bytes = sum(size for _, size in data_paths)
        return DiscoveredApp(
            bundle_id=bundle_id,
            name=name,
            app_path=app_path,
            installed=app_path.exists(),
            data_paths=data_paths,
            total_bytes=total_bytes,
        )

    with ThreadPoolExecutor(max_workers=max(1, min(6, 16))) as pool:
        futures = {pool.submit(_process_app, app): i for i, app in enumerate(raw_apps)}
        done = 0
        for future in as_completed(futures):
            done += 1
            if progress_callback:
                progress_callback(done, total)
            try:
                result = future.result()
                if result.total_bytes > 0:
                    results.append(result)
            except OSError:
                continue

    results.sort(key=lambda a: -a.total_bytes)
    return results


def find_leftover_data(
    *,
    home: Path | None = None,
    known_bundle_ids: set[str] | None = None,
) -> list[DiscoveredApp]:
    """Find data directories in ~/Library that belong to no installed app."""
    scan_home = home or Path.home()
    installed_ids = known_bundle_ids or set()

    # Scan Containers for orphaned bundle IDs
    leftovers: list[DiscoveredApp] = []
    containers_dir = scan_home / "Library" / "Containers"
    if containers_dir.is_dir():
        try:
            for entry in containers_dir.iterdir():
                if not entry.is_dir():
                    continue
                bundle_id = entry.name
                if bundle_id in installed_ids:
                    continue
                if bundle_id.startswith("com.apple."):
                    continue
                stats = measure_path(entry)
                if stats.bytes_used > 0:
                    leftovers.append(DiscoveredApp(
                        bundle_id=bundle_id,
                        name=bundle_id.split(".")[-1] if "." in bundle_id else bundle_id,
                        app_path=Path("/Applications") / f"{bundle_id}.app",
                        installed=False,
                        data_paths=[(entry, stats.bytes_used)],
                        total_bytes=stats.bytes_used,
                    ))
        except (PermissionError, OSError):
            pass

    leftovers.sort(key=lambda a: -a.total_bytes)
    return leftovers

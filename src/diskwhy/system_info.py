from __future__ import annotations

import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class DiskInfo:
    total: int
    used: int
    free: int

    @property
    def percent_used(self) -> float:
        return (self.used / self.total * 100) if self.total else 0


def disk_info(path: Path | None = None) -> DiskInfo:
    usage = shutil.disk_usage(path or Path.home())
    return DiskInfo(total=usage.total, used=usage.used, free=usage.free)


def local_snapshots() -> list[str]:
    if platform.system() != "Darwin" or shutil.which("tmutil") is None:
        return []
    try:
        completed = subprocess.run(
            ["tmutil", "listlocalsnapshots", "/"],
            check=False,
            capture_output=True,
            text=True,
            timeout=8,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if completed.returncode != 0:
        return []
    return [line.strip() for line in completed.stdout.splitlines() if "." in line]


def doctor_checks() -> list[tuple[str, bool, str]]:
    disk = disk_info()
    return [
        (
            "macOS",
            platform.system() == "Darwin",
            f"Detected {platform.system()} {platform.mac_ver()[0] or 'unknown'}",
        ),
        (
            "Python",
            sys.version_info >= (3, 12),
            f"Detected Python {platform.python_version()}; 3.12+ is required",
        ),
        (
            "Free space",
            disk.free / disk.total >= 0.10,
            f"{disk.free / (1024**3):.1f} GiB free ({100 - disk.percent_used:.1f}%)",
        ),
    ]

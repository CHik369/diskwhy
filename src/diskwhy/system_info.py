from __future__ import annotations

import platform
import re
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


@dataclass(frozen=True)
class APFSInfo:
    vm_bytes: int = 0
    preboot_bytes: int = 0
    system_bytes: int = 0
    data_bytes: int = 0
    recovery_bytes: int = 0
    free_bytes: int = 0
    has_pending_update_snapshot: bool = False

    def warnings(self) -> list[str]:
        notes: list[str] = []
        gib = 1024**3
        if self.vm_bytes >= 4 * gib:
            notes.append(
                f"APFS VM（虚拟内存 Swap）占 {self.vm_bytes / gib:.1f} GiB，重启 Mac 可直接释放"
            )
        if self.has_pending_update_snapshot or self.preboot_bytes >= 8 * gib:
            if self.preboot_bytes > 0:
                notes.append(
                    f"Preboot 占 {self.preboot_bytes / gib:.1f} GiB"
                    + (
                        "（检测到未完成的系统更新快照 MSUPrepareUpdate，重启或完成更新后释放）"
                        if self.has_pending_update_snapshot
                        else "（偏大，重启或完成系统更新后通常会回落）"
                    )
                )
            elif self.has_pending_update_snapshot:
                notes.append("检测到未完成的系统更新快照（MSUPrepareUpdate），重启或完成更新后释放")
        return notes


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


def parse_apfs_list(output: str, snapshots: list[str] | None = None) -> APFSInfo:
    """Parse `diskutil apfs list` output for root APFS container volume sizes."""
    vm_bytes = preboot_bytes = system_bytes = data_bytes = recovery_bytes = free_bytes = 0
    current_name: str | None = None

    free_match = re.search(r"Capacity Not Allocated:\s+(\d+)\s+B", output)
    if free_match:
        free_bytes = int(free_match.group(1))

    for raw_line in output.splitlines():
        name_match = re.search(r"Name:\s+(.+?)(?:\s+\(|$)", raw_line)
        if name_match:
            current_name = name_match.group(1).strip()
            continue
        cap_match = re.search(r"Capacity Consumed:\s+(\d+)\s+B", raw_line)
        if cap_match and current_name:
            consumed = int(cap_match.group(1))
            if current_name == "VM":
                vm_bytes = max(vm_bytes, consumed)
            elif current_name == "Preboot":
                preboot_bytes = max(preboot_bytes, consumed)
            elif current_name == "Recovery":
                recovery_bytes = max(recovery_bytes, consumed)
            elif current_name.endswith(" - Data"):
                data_bytes = max(data_bytes, consumed)
            elif current_name == "Macintosh HD":
                system_bytes = max(system_bytes, consumed)

    snap_list = snapshots or []
    has_pending = any("MSUPrepareUpdate" in s for s in snap_list)
    return APFSInfo(
        vm_bytes=vm_bytes,
        preboot_bytes=preboot_bytes,
        system_bytes=system_bytes,
        data_bytes=data_bytes,
        recovery_bytes=recovery_bytes,
        free_bytes=free_bytes,
        has_pending_update_snapshot=has_pending,
    )


def apfs_info(snapshots: list[str] | None = None) -> APFSInfo:
    if platform.system() != "Darwin" or shutil.which("diskutil") is None:
        return APFSInfo()
    try:
        completed = subprocess.run(
            ["diskutil", "apfs", "list"],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return APFSInfo()
    if completed.returncode != 0:
        return APFSInfo()
    return parse_apfs_list(completed.stdout, snapshots=snapshots)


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

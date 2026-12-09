from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

from diskwhy.config import is_whitelisted
from diskwhy.discover import find_leftover_data
from diskwhy.models import Recommendation, Risk, Rule
from diskwhy.scanner import find_installers
from diskwhy.system_info import APFSInfo, parse_apfs_list
from diskwhy.trash import (
    find_inactive_claude_versions,
    is_path_in_use_by_running_process,
    is_safe_leftover_to_trash,
    is_safe_to_trash,
    load_history,
    move_to_trash,
    record_history,
    run_vendor_cleanup,
)

SAMPLE_APFS_OUTPUT = """\
APFS Container Reference: disk3
    Size (Capacity Ceiling):      245107195904 B (245.1 GB)
    Capacity In Use By Volumes:   198083891200 B (198.1 GB) (80.8% used)
    Capacity Not Allocated:       47023304704 B (47.0 GB) (19.2% free)
    +-> Volume disk3s1
    |   Name:                      Macintosh HD (Case-insensitive)
    |   Capacity Consumed:         17158991872 B (17.2 GB)
    +-> Volume disk3s2
    |   Name:                      Preboot (Case-insensitive)
    |   Capacity Consumed:         16330326016 B (16.3 GB)
    +-> Volume disk3s3
    |   Name:                      Recovery (Case-insensitive)
    |   Capacity Consumed:         2572566528 B (2.6 GB)
    +-> Volume disk3s5
    |   Name:                      Macintosh HD - Data (Case-insensitive)
    |   Capacity Consumed:         141580185600 B (141.6 GB)
    +-> Volume disk3s6
        Name:                      VM (Case-insensitive)
        Capacity Consumed:         19329015808 B (19.3 GB)
"""


def test_parse_apfs_list_extracts_volumes_and_warnings() -> None:
    info = parse_apfs_list(
        SAMPLE_APFS_OUTPUT,
        snapshots=["com.apple.os.update-MSUPrepareUpdate"],
    )
    assert info.vm_bytes == 19329015808
    assert info.preboot_bytes == 16330326016
    assert info.free_bytes == 47023304704
    assert info.has_pending_update_snapshot is True

    warnings = info.warnings()
    assert len(warnings) == 2
    assert "VM" in warnings[0]
    assert "MSUPrepareUpdate" in warnings[1]


def test_apfs_warnings_silent_when_healthy() -> None:
    info = APFSInfo(vm_bytes=1 * 1024**3, preboot_bytes=2 * 1024**3)
    assert info.warnings() == []


def test_find_leftover_skips_tiny_sip_stubs_and_detects_group_containers(tmp_path: Path) -> None:
    containers = tmp_path / "Library" / "Containers"
    # Tiny cleaned stub (<100 KiB) should be ignored
    stub = containers / "com.tencent.qq"
    stub.mkdir(parents=True)
    (stub / ".com.apple.containermanagerd.metadata.plist").write_bytes(b"x" * 2048)

    # Large leftover container should be detected
    wps = containers / "com.kingsoft.wpsoffice.mac.global" / "Data"
    wps.mkdir(parents=True)
    (wps / "blob.bin").write_bytes(b"a" * (200 * 1024))

    # Group Containers: installed prefix kept, orphaned flagged
    groups = tmp_path / "Library" / "Group Containers"
    warp = groups / "2BBY89MBSN.dev.warp"
    warp.mkdir(parents=True)
    (warp / "db").write_bytes(b"b" * (200 * 1024))

    orphan_group = groups / "ABCD123456.com.example.gone"
    orphan_group.mkdir(parents=True)
    (orphan_group / "cache").write_bytes(b"c" * (200 * 1024))

    # Apple plural groups.* and dual-bundle-ID app (Telegram) must NOT be flagged
    apple_podcasts = groups / "243LU875E5.groups.com.apple.podcasts"
    apple_podcasts.mkdir(parents=True)
    (apple_podcasts / "db").write_bytes(b"d" * (200 * 1024))

    tg_group = groups / "6N38VWS5BX.ru.keepcoder.Telegram"
    tg_group.mkdir(parents=True)
    (tg_group / "data").write_bytes(b"e" * (200 * 1024))

    leftovers = find_leftover_data(
        home=tmp_path,
        known_bundle_ids={"dev.warp.Warp-Stable", "com.tdesktop.Telegram"},
    )
    ids = {item.bundle_id for item in leftovers}
    assert "com.tencent.qq" not in ids
    assert "2BBY89MBSN.dev.warp" not in ids
    assert "243LU875E5.groups.com.apple.podcasts" not in ids
    assert "6N38VWS5BX.ru.keepcoder.Telegram" not in ids
    assert "com.kingsoft.wpsoffice.mac.global" in ids
    assert "ABCD123456.com.example.gone" in ids


def test_find_inactive_claude_versions_preserves_symlinked_active_binary(tmp_path: Path) -> None:
    versions = tmp_path / ".local" / "share" / "claude" / "versions"
    versions.mkdir(parents=True)
    old_v1 = versions / "2.1.334"
    old_v2 = versions / "2.1.337"
    active = versions / "2.1.339"
    old_v1.write_bytes(b"1" * 1000)
    old_v2.write_bytes(b"2" * 2000)
    active.write_bytes(b"3" * 3000)

    bin_dir = tmp_path / ".local" / "bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "claude").symlink_to(active)

    inactive = find_inactive_claude_versions(tmp_path)
    names = [p.name for p, _ in inactive]
    assert names == ["2.1.334", "2.1.337"]
    assert "2.1.339" not in names


def test_is_safe_to_trash_blocks_when_process_running(tmp_path: Path) -> None:
    cache_dir = tmp_path / "chrome-cache"
    cache_dir.mkdir()
    rule = Rule(
        id="chrome-cache",
        name="Chrome cache",
        category="Browsers",
        path="~/chrome-cache",
        risk=Risk.SAFE,
        recommendation=Recommendation.REVIEW,
        description="cache",
        reason="cache",
        process_names=("Google Chrome",),
    )
    with (
        patch("diskwhy.trash.Path.home", return_value=tmp_path),
        patch("diskwhy.trash.find_running_processes", return_value=["Google Chrome"]),
    ):
        safe, reason = is_safe_to_trash(cache_dir, rule, owner_present=True)
    assert not safe
    assert "Google Chrome" in reason


def test_is_safe_leftover_to_trash_validation(tmp_path: Path) -> None:
    container = tmp_path / "Library" / "Containers" / "com.example.gone"
    container.mkdir(parents=True)

    ok, _ = is_safe_leftover_to_trash(
        container, "com.example.gone", {"com.other.app"}, home=tmp_path
    )
    assert ok

    bad_installed, reason1 = is_safe_leftover_to_trash(
        container, "com.example.gone", {"com.example.gone"}, home=tmp_path
    )
    assert not bad_installed
    assert "仍在安装中" in reason1

    bad_apple, reason2 = is_safe_leftover_to_trash(
        container, "com.apple.mail", set(), home=tmp_path
    )
    assert not bad_apple
    assert "Apple" in reason2


def test_move_to_trash_handles_sandbox_container_data_children(tmp_path: Path) -> None:
    container = tmp_path / "Library" / "Containers" / "com.example.gone"
    data = container / "Data"
    child1 = data / "Caches"
    child2 = data / "Documents"
    child1.mkdir(parents=True)
    child2.mkdir(parents=True)

    trashed: list[Path] = []
    with (
        patch("diskwhy.trash.platform.system", return_value="Darwin"),
        patch("diskwhy.trash.Path.home", return_value=tmp_path),
        patch("diskwhy.trash._trash_single_path", side_effect=trashed.append),
    ):
        move_to_trash(container)

    assert set(trashed) == {child1.resolve(), child2.resolve()}


def test_run_vendor_cleanup_enforces_whitelist() -> None:
    ok, msg = run_vendor_cleanup("not-whitelisted")
    assert not ok
    assert "没有配置" in msg

    fake_completed = MagicMock(returncode=0, stdout="ok", stderr="")
    with (
        patch("diskwhy.trash.shutil.which", return_value="/usr/local/bin/pm2"),
        patch("diskwhy.trash.subprocess.run", return_value=fake_completed) as mock_run,
    ):
        ok, msg = run_vendor_cleanup("pm2-logs")
    assert ok
    assert "pm2 flush" in msg
    mock_run.assert_called_once()


def test_whitelist_matches_ids_and_paths(tmp_path: Path) -> None:
    protected_dir = tmp_path / "www" / "GeetaAlphaArbit"
    nested_venv = protected_dir / "trend_radar" / ".venv"
    nested_venv.mkdir(parents=True)
    other_dir = tmp_path / "www" / "other"
    other_dir.mkdir(parents=True)

    config = {
        "whitelist": {
            "ids": ["chrome-cache"],
            "paths": ["~/www/GeetaAlphaArbit"],
        }
    }

    assert is_whitelisted(target_id="chrome-cache", config=config, home=tmp_path)
    assert not is_whitelisted(target_id="npm-cache", config=config, home=tmp_path)
    assert is_whitelisted(path=nested_venv, config=config, home=tmp_path)
    assert not is_whitelisted(path=other_dir, config=config, home=tmp_path)


def test_find_installers_discovers_dmg_and_pkg(tmp_path: Path) -> None:
    downloads = tmp_path / "Downloads"
    downloads.mkdir()
    dmg = downloads / "Cursor-darwin-arm64.dmg"
    pkg = downloads / "Tool.pkg"
    txt = downloads / "notes.txt"
    dmg.write_bytes(b"x" * 5000)
    pkg.write_bytes(b"y" * 2000)
    txt.write_bytes(b"hello")

    found = find_installers(home=tmp_path, logical=True)
    names = [p.name for p, _ in found]
    assert names == ["Cursor-darwin-arm64.dmg", "Tool.pkg"]


def test_is_path_in_use_by_running_process(tmp_path: Path) -> None:
    proj = tmp_path / "GeetaAlphaArbit"
    venv = proj / ".venv"
    venv.mkdir(parents=True)

    fake_ps = MagicMock(
        returncode=0,
        stdout=f"python {proj.resolve()}/worker.py\n",
    )
    with patch("diskwhy.trash.subprocess.run", return_value=fake_ps):
        assert is_path_in_use_by_running_process(venv) is True

    fake_ps_clean = MagicMock(returncode=0, stdout="/usr/bin/zsh\n")
    with patch("diskwhy.trash.subprocess.run", return_value=fake_ps_clean):
        assert is_path_in_use_by_running_process(venv) is False


def test_cleanup_history_roundtrip(tmp_path: Path) -> None:
    hist = tmp_path / "history.jsonl"
    record_history(
        action="clean",
        target="uv-cache",
        bytes_freed=1024 * 1024,
        method="vendor",
        detail="uv cache clean --force",
        history_path=hist,
    )
    record_history(
        action="installer",
        target="App.dmg",
        bytes_freed=5 * 1024 * 1024,
        method="trash",
        detail="/Users/test/Downloads/App.dmg",
        history_path=hist,
    )
    entries = load_history(limit=10, history_path=hist)
    assert len(entries) == 2
    assert entries[0]["target"] == "App.dmg"  # newest first
    assert entries[1]["target"] == "uv-cache"
    assert sum(e["bytes_freed"] for e in entries) == 6 * 1024 * 1024

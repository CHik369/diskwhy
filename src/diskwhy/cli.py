from __future__ import annotations

import argparse
import platform
import sys
import time
from pathlib import Path

from diskwhy import __version__
from diskwhy.cache import invalidate_cache, save_cache
from diskwhy.config import is_whitelisted, load_config
from diskwhy.discover import discover_apps, find_leftover_data
from diskwhy.models import Risk
from diskwhy.report import (
    human_size,
    parse_size,
    print_json,
    print_large_files,
    print_rule,
    print_scan_report,
    scan_payload,
)
from diskwhy.rules import RuleError, find_rules, load_rules
from diskwhy.scanner import (
    discover_project_artifacts,
    find_installers,
    find_large_files,
    scan_rule,
    scan_rules,
)
from diskwhy.system_info import apfs_info, disk_info, local_snapshots
from diskwhy.trash import (
    SAFE_VENDOR_COMMANDS,
    TrashError,
    find_inactive_claude_versions,
    find_running_processes,
    is_path_in_use_by_running_process,
    is_safe_leftover_to_trash,
    is_safe_to_trash,
    load_history,
    move_to_trash,
    record_history,
    run_vendor_cleanup,
)

try:
    from rich.console import Console
    from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn
except ImportError:
    Console = None
    Progress = None

DEFAULT_PROJECT_DIRECTORIES = ("www", "Developer", "Projects")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="diskwhy",
        description="Explain what is using space on this Mac. Read-only by design.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--json", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--deep",
        action="store_true",
        help="Also search the home directory for large individual files (slower)",
    )
    parser.add_argument(
        "--min-size",
        default="500MB",
        metavar="SIZE",
        help=argparse.SUPPRESS,
    )
    parser.add_argument("--explain", metavar="ID", help=argparse.SUPPRESS)
    parser.add_argument(
        "--project",
        action="append",
        type=Path,
        metavar="PATH",
        help=argparse.SUPPRESS,
    )
    parser.add_argument("--no-projects", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--all", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--logical", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--workers", type=int, default=6, help=argparse.SUPPRESS)
    parser.add_argument("--rules", type=Path, help=argparse.SUPPRESS)
    parser.add_argument(
        "--min-display",
        metavar="SIZE",
        help="Hide items smaller than SIZE (default: 10MB, set 0 to show all)",
    )
    parser.add_argument(
        "--fresh",
        action="store_true",
        help="Force a full rescan, ignoring any cached results",
    )
    parser.add_argument(
        "--detail",
        action="store_true",
        help="Show full detail tables (default: summary only)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "command",
        nargs="?",
        default=None,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "command_args",
        nargs="*",
        help=argparse.SUPPRESS,
    )
    return parser


def ensure_macos() -> None:
    if platform.system() != "Darwin":
        print("error: DiskWhy is designed for macOS only.", file=sys.stderr)
        raise SystemExit(1)


def project_roots(args: argparse.Namespace, home: Path) -> list[Path]:
    if args.no_projects:
        return []
    roots: list[Path] = list(args.project or [])
    for name in DEFAULT_PROJECT_DIRECTORIES:
        candidate = home / name
        if candidate.is_dir():
            roots.append(candidate)
    return roots


def collect_project_artifacts(roots, *, logical=False):
    artifacts = []
    for root in roots:
        artifacts.extend(discover_project_artifacts(root, logical=logical))
    return artifacts


def resolve_min_display(args: argparse.Namespace, config: dict) -> int:
    raw = args.min_display
    if raw is None:
        raw = config.get("display", {}).get("min_size", "10MB")
    try:
        return parse_size(str(raw))
    except ValueError as error:
        raise RuntimeError(str(error)) from error


def run_report(args: argparse.Namespace, rules) -> int:
    ensure_macos()
    home = Path.home()
    config = load_config()
    min_display_bytes = resolve_min_display(args, config)
    start_time = time.time()

    if args.fresh:
        invalidate_cache()

    if Progress is not None and Console is not None and not args.json:
        console = Console()
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=20),
            TaskProgressColumn(),
            console=console,
            transient=True,
        ) as progress:
            # Phase 1: Discover apps
            discover_task = progress.add_task("发现已安装应用...", total=None)
            apps = discover_apps(
                progress_callback=lambda done, total: progress.update(
                    discover_task, completed=done, total=total,
                    description=f"发现已安装应用... {done}/{total}"
                )
            )
            progress.update(discover_task, completed=1, total=1)

            # Phase 2: Scan rules
            rule_list = list(rules)
            scan_task = progress.add_task(f"扫描已知规则... 0/{len(rule_list)}", total=len(rule_list))
            results = scan_rules(
                rule_list,
                workers=args.workers,
                logical=args.logical,
                progress_callback=lambda done, total: progress.update(
                    scan_task, completed=done, total=total,
                    description=f"扫描已知规则... {done}/{total}"
                ),
            )

            # Phase 3: Project artifacts
            artifact_task = progress.add_task("扫描项目产物...", total=None)
            roots = project_roots(args, home)
            artifacts = collect_project_artifacts(roots, logical=args.logical)
            progress.update(artifact_task, completed=1, total=1)

        elapsed = time.time() - start_time
        console.print(
            f"[dim]✓ 扫描完成：{len(rule_list)} 规则 + {len(apps)} 应用 + "
            f"{len(artifacts)} 项目产物，耗时 {elapsed:.1f}s[/dim]\n"
        )
    else:
        apps = discover_apps()
        results = scan_rules(rules, workers=args.workers, logical=args.logical)
        roots = project_roots(args, home)
        artifacts = collect_project_artifacts(roots, logical=args.logical)

    disk = disk_info()
    snapshots = local_snapshots()
    apfs = apfs_info(snapshots=snapshots)

    # Find leftover app data & installers
    installed_ids = {app.bundle_id for app in apps}
    leftovers = find_leftover_data(known_bundle_ids=installed_ids)
    installers = find_installers(home=home, logical=args.logical)

    large_files: list[tuple[Path, int]] = []
    large_inaccessible = 0
    minimum = None
    if args.deep:
        try:
            minimum = parse_size(args.min_size)
        except ValueError as error:
            raise RuntimeError(str(error)) from error
        large_files, large_inaccessible = find_large_files(
            home,
            minimum_bytes=minimum,
            max_depth=8,
            logical=args.logical,
        )

    if args.json:
        payload = scan_payload(results, disk, artifacts, snapshots, apfs=apfs)
        payload["project_roots"] = [str(path) for path in roots]
        payload["discovered_apps"] = [
            {"bundle_id": a.bundle_id, "name": a.name, "total_bytes": a.total_bytes}
            for a in apps
        ]
        payload["leftover_apps"] = [
            {
                "bundle_id": a.bundle_id,
                "total_bytes": a.total_bytes,
                "paths": [str(p) for p, _ in a.data_paths],
            }
            for a in leftovers
        ]
        payload["installers"] = [
            {"path": str(p), "bytes_used": size} for p, size in installers
        ]
        payload["deep_scan"] = {
            "enabled": args.deep,
            "minimum_bytes": minimum,
            "inaccessible_entries": large_inaccessible,
            "files": [{"path": str(path), "bytes_used": size} for path, size in large_files],
        }
        print_json(payload)
    else:
        print_scan_report(
            results, disk, artifacts, snapshots,
            show_missing=args.all,
            min_display_bytes=min_display_bytes,
            discovered_apps=apps,
            leftover_apps=leftovers,
            apfs=apfs,
            installers=installers,
            detail=args.detail,
        )
        if args.deep:
            print_large_files(large_files, large_inaccessible)

    # Save cache for faster subsequent runs
    app_cache = [
        {"bundle_id": a.bundle_id, "name": a.name, "total_bytes": a.total_bytes}
        for a in apps
    ]
    save_cache(app_cache, time.time() - start_time)

    return 0


def _trash_claude_old_versions(home: Path) -> int:
    inactive = find_inactive_claude_versions(home)
    if not inactive:
        print("没有可清理的 Claude Code 旧版本（仅存在当前激活版本）。")
        return 0
    total = sum(size for _, size in inactive)
    print(f"\n将以下 {len(inactive)} 个非活跃 Claude Code 旧版本移到废纸篓（自动保留当前版）：")
    for path, size in inactive:
        print(f"  {human_size(size):>10}  {path}")
    print(f"  预计释放：{human_size(total)}\n")
    try:
        confirm = input("确认移到废纸篓？(y/N): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\n已取消")
        return 0
    if confirm != "y":
        print("已取消")
        return 0
    for path, size in inactive:
        try:
            move_to_trash(path)
            record_history(
                action="trash",
                target="claude-versions",
                bytes_freed=size,
                method="trash",
                detail=str(path),
            )
            print(f"已移到废纸篓：{path}")
        except TrashError as error:
            print(f"error: {error}", file=sys.stderr)
            return 1
    invalidate_cache()
    print("请在 Finder 中确认后清空废纸篓以释放空间。")
    return 0


def _trash_leftover_bundle(bundle_id: str, home: Path) -> int:
    apps = discover_apps(home=home)
    installed_ids = {app.bundle_id for app in apps}
    leftovers = find_leftover_data(home=home, known_bundle_ids=installed_ids)
    matched = [a for a in leftovers if a.bundle_id.lower() == bundle_id.lower()]
    if not matched:
        print(f"error: unknown rule ID or leftover bundle ID: {bundle_id}", file=sys.stderr)
        return 2

    app = matched[0]
    for path, size in app.data_paths:
        safe, reason = is_safe_leftover_to_trash(path, app.bundle_id, installed_ids, home=home)
        if not safe:
            print(f"error: {reason}", file=sys.stderr)
            return 1
        print("\n将已卸载应用残留移到废纸篓：")
        print(f"  Bundle ID：{app.bundle_id}")
        print(f"  路径：{path}")
        print(f"  大小：{human_size(size)}\n")
        try:
            confirm = input("确认移到废纸篓？(y/N): ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\n已取消")
            return 0
        if confirm != "y":
            print("已取消")
            return 0
        try:
            move_to_trash(path)
            record_history(
                action="trash",
                target=app.bundle_id,
                bytes_freed=size,
                method="trash",
                detail=str(path),
            )
        except TrashError as error:
            print(f"error: {error}", file=sys.stderr)
            return 1
        print(f"已移到废纸篓：{path}")
    invalidate_cache()
    print("请在 Finder 中确认后清空废纸篓以释放空间。")
    return 0


def run_trash(targets: list[str], rules) -> int:
    ensure_macos()
    home = Path.home()
    config = load_config()
    by_id = {rule.id: rule for rule in rules}

    for target in targets:
        if is_whitelisted(target_id=target, config=config, home=home):
            print(f"skip: {target} 在 ~/.config/diskwhy/config.toml 白名单中，已跳过")
            continue

        if target == "claude-versions":
            code = _trash_claude_old_versions(home)
            if code != 0:
                return code
            continue

        if target not in by_id:
            code = _trash_leftover_bundle(target, home)
            if code != 0:
                return code
            continue

        rule = by_id[target]
        results = scan_rule(rule, home)
        if not results:
            print(f"error: no paths found for rule {target}", file=sys.stderr)
            return 2

        if target in SAFE_VENDOR_COMMANDS:
            total = sum(r.stats.bytes_used for r in results if r.exists)
            if total == 0:
                print(f"skip: {target} 当前无缓存可清理")
                continue
            cmd_str = " ".join(SAFE_VENDOR_COMMANDS[target])
            print(f"\n将执行官方清理命令：{cmd_str}")
            print(f"  目标：{target}（约 {human_size(total)}）")
            print(f"  说明：{rule.cleanup_note or rule.description}\n")
            try:
                confirm = input("确认执行？(y/N): ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print("\n已取消")
                return 0
            if confirm != "y":
                print("已取消")
                continue
            ok, msg = run_vendor_cleanup(target)
            if not ok:
                print(f"error: {msg}", file=sys.stderr)
                return 1
            record_history(
                action="trash",
                target=target,
                bytes_freed=total,
                method="vendor",
                detail=cmd_str,
            )
            print(msg)
            invalidate_cache()
            continue

        for result in results:
            if not result.exists:
                print(f"skip: {result.path} does not exist")
                continue

            if is_whitelisted(target_id=rule.id, path=result.path, config=config, home=home):
                print(f"skip: {result.path} 在白名单中，已跳过")
                continue

            safe, reason = is_safe_to_trash(result.path, rule, result.owner_present)
            if not safe:
                print(f"error: {reason}", file=sys.stderr)
                return 1

            size = human_size(result.stats.bytes_used)
            print("\n将移到废纸篓：")
            print(f"  路径：{result.path}")
            print(f"  大小：{size}")
            print(f"  说明：{rule.cleanup_note or rule.description}")
            if result.owner_present is False:
                print("  状态：所属应用已卸载 (LEFTOVER)")
            print()

            try:
                confirm = input("确认移到废纸篓？(y/N): ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print("\n已取消")
                return 0

            if confirm != "y":
                print("已取消")
                return 0

            try:
                move_to_trash(result.path)
            except TrashError as error:
                print(f"error: {error}", file=sys.stderr)
                return 1

            record_history(
                action="trash",
                target=rule.id,
                bytes_freed=result.stats.bytes_used,
                method="trash",
                detail=str(result.path),
            )
            invalidate_cache()
            print(f"已移到废纸篓：{result.path}")
            print("请在 Finder 中确认后清空废纸篓以释放空间。")

    return 0


def run_clean(args: argparse.Namespace, rules) -> int:
    """Batch-clean all SAFE caches, verified uninstalled leftovers, and inactive Claude binaries."""
    ensure_macos()
    home = Path.home()
    config = load_config()
    dry_run = bool(getattr(args, "dry_run", False))

    apps = discover_apps(home=home)
    installed_ids = {app.bundle_id for app in apps}
    leftovers = find_leftover_data(home=home, known_bundle_ids=installed_ids)
    results = scan_rules(rules, home=home, workers=args.workers, logical=args.logical)
    inactive_claude = find_inactive_claude_versions(home)

    # Plan items: (kind, label, size, note, payload)
    # kind in {"vendor", "trash_rule", "trash_leftover", "trash_claude"}
    plan: list[tuple[str, str, int, str, object]] = []
    skipped: list[tuple[str, str]] = []
    seen_vendor_cmds: set[tuple[str, ...]] = set()

    for item in results:
        if not item.exists or item.stats.bytes_used == 0:
            continue
        if item.rule.risk is Risk.PROTECTED:
            continue
        eligible = item.rule.risk is Risk.SAFE or item.owner_present is False
        if not eligible:
            continue
        if is_whitelisted(target_id=item.rule.id, path=item.path, config=config, home=home):
            skipped.append((item.rule.id, "已在 config.toml 白名单中保护"))
            continue

        if item.rule.id in SAFE_VENDOR_COMMANDS:
            cmd_tuple = tuple(SAFE_VENDOR_COMMANDS[item.rule.id])
            if cmd_tuple in seen_vendor_cmds:
                continue
            seen_vendor_cmds.add(cmd_tuple)
            plan.append((
                "vendor",
                item.rule.id,
                item.stats.bytes_used,
                f"执行 `{' '.join(cmd_tuple)}`",
                item.rule.id,
            ))
            continue

        if item.rule.process_names:
            running = find_running_processes(item.rule.process_names)
            if running:
                skipped.append((item.rule.id, f"关联进程运行中（{', '.join(running)}），已跳过"))
                continue

        safe, reason = is_safe_to_trash(
            item.path, item.rule, item.owner_present, check_processes=False
        )
        if not safe:
            skipped.append((item.rule.id, reason))
            continue

        note = "已卸载应用残留" if item.owner_present is False else (item.rule.cleanup_note or "安全缓存")
        plan.append(("trash_rule", item.rule.id, item.stats.bytes_used, note, item.path))

    for app in leftovers:
        for path, size in app.data_paths:
            if is_whitelisted(target_id=app.bundle_id, path=path, config=config, home=home):
                skipped.append((app.bundle_id, "已在 config.toml 白名单中保护"))
                continue
            safe, reason = is_safe_leftover_to_trash(path, app.bundle_id, installed_ids, home=home)
            if not safe:
                skipped.append((app.bundle_id, reason))
                continue
            plan.append(("trash_leftover", app.bundle_id, size, "已卸载应用沙盒残留", path))

    if inactive_claude and not is_whitelisted(target_id="claude-versions", config=config, home=home):
        old_bytes = sum(size for _, size in inactive_claude)
        plan.append((
            "trash_claude",
            "claude-versions",
            old_bytes,
            f"清理 {len(inactive_claude)} 个旧版本（保留当前激活版）",
            [p for p, _ in inactive_claude],
        ))

    plan.sort(key=lambda entry: -entry[2])

    if not plan:
        print("当前没有需要安全清理的条目。")
        if skipped:
            print("\n已跳过（应用运行中或受保护）：")
            for label, reason in skipped:
                print(f"  - {label}: {reason}")
        return 0

    total_bytes = sum(entry[2] for entry in plan)
    header = "DiskWhy 安全清理预览 (--dry-run)" if dry_run else "DiskWhy 安全清理计划"
    print(f"\n{header}（共 {len(plan)} 项，预计释放 {human_size(total_bytes)}）：\n")
    for kind, label, size, note, _payload in plan:
        tag = "CMD  " if kind == "vendor" else "TRASH"
        print(f"  [{tag}] {human_size(size):>10}  {label:<28} {note}")

    if skipped:
        print("\n已自动跳过：")
        for label, reason in skipped:
            print(f"  - {label}: {reason}")

    if dry_run:
        print("\n预览模式未执行任何修改。去掉 --dry-run 即可交互确认后执行。")
        return 0

    print()
    try:
        confirm = input(f"确认执行以上 {len(plan)} 项安全清理？(y/N): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\n已取消")
        return 0
    if confirm != "y":
        print("已取消")
        return 0

    freed = 0
    failures = 0
    for kind, label, size, _note, payload in plan:
        if kind == "vendor":
            ok, msg = run_vendor_cleanup(str(payload))
            if ok:
                freed += size
                record_history(
                    action="clean", target=label, bytes_freed=size, method="vendor", detail=msg
                )
                print(f"✓ {label}: {msg}")
            else:
                failures += 1
                print(f"✗ {label}: {msg}", file=sys.stderr)
        elif kind == "trash_claude":
            ok_all = True
            for p in payload:  # type: ignore[union-attr]
                try:
                    move_to_trash(p)
                except TrashError as err:
                    ok_all = False
                    failures += 1
                    print(f"✗ {p.name}: {err}", file=sys.stderr)
            if ok_all:
                freed += size
                record_history(
                    action="clean",
                    target=label,
                    bytes_freed=size,
                    method="trash",
                    detail=f"{len(payload)} old binaries",  # type: ignore[arg-type]
                )
                print(f"✓ {label}: 已将旧版本移到废纸篓 ({human_size(size)})")
        else:
            try:
                move_to_trash(payload)  # type: ignore[arg-type]
                freed += size
                record_history(
                    action="clean",
                    target=label,
                    bytes_freed=size,
                    method="trash",
                    detail=str(payload),
                )
                print(f"✓ {label}: 已移到废纸篓 ({human_size(size)})")
            except TrashError as err:
                failures += 1
                print(f"✗ {label}: {err}", file=sys.stderr)

    invalidate_cache()
    print(f"\n清理完成：预计释放 {human_size(freed)}（移入废纸篓的项目可在 Finder 清空或恢复）。")
    return 1 if failures else 0


def run_purge(args: argparse.Namespace) -> int:
    """Preview or trash rebuildable project build artifacts, skipping active/whitelisted projects."""
    ensure_macos()
    home = Path.home()
    config = load_config()
    dry_run = bool(getattr(args, "dry_run", False))
    roots = project_roots(args, home)
    artifacts = collect_project_artifacts(roots, logical=args.logical)

    eligible = []
    skipped: list[tuple[Path, str]] = []
    for art in artifacts:
        if art.stats.bytes_used == 0:
            continue
        if is_whitelisted(path=art.path, config=config, home=home):
            skipped.append((art.path, "已在 config.toml 白名单中保护"))
            continue
        if is_path_in_use_by_running_process(art.path):
            skipped.append((art.path, "检测到运行中进程正在使用该项目，已自动跳过"))
            continue
        eligible.append(art)

    if not eligible:
        print("未发现可清理的项目构建产物。")
        if skipped:
            print("\n已自动跳过：")
            for p, reason in skipped:
                print(f"  - {p}: {reason}")
        return 0

    total = sum(a.stats.bytes_used for a in eligible)
    title = "DiskWhy 项目产物清理预览 (--dry-run)" if dry_run else "DiskWhy 项目产物清理计划"
    print(f"\n{title}（共 {len(eligible)} 项，预计释放 {human_size(total)}）：\n")
    for art in eligible:
        print(f"  [{art.risk.value:<6}] {human_size(art.stats.bytes_used):>10}  {art.kind:<14} {art.path}")

    if skipped:
        print("\n已自动跳过：")
        for p, reason in skipped:
            print(f"  - {p}: {reason}")

    if dry_run:
        print("\n预览模式未执行任何修改。去掉 --dry-run 即可交互确认后移到废纸篓。")
        return 0

    print()
    try:
        confirm = input(f"确认将以上 {len(eligible)} 个项目产物移到废纸篓？(y/N): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\n已取消")
        return 0
    if confirm != "y":
        print("已取消")
        return 0

    freed = 0
    failures = 0
    for art in eligible:
        try:
            move_to_trash(art.path)
            freed += art.stats.bytes_used
            record_history(
                action="purge",
                target=art.kind,
                bytes_freed=art.stats.bytes_used,
                method="trash",
                detail=str(art.path),
            )
            print(f"✓ {art.path} ({human_size(art.stats.bytes_used)})")
        except TrashError as err:
            failures += 1
            print(f"✗ {art.path}: {err}", file=sys.stderr)

    invalidate_cache()
    print(f"\n项目产物清理完成：已将 {human_size(freed)} 移到废纸篓。")
    return 1 if failures else 0


def run_installer(args: argparse.Namespace) -> int:
    """Find and optionally trash leftover macOS installer files (.dmg/.pkg/.xip/.iso)."""
    ensure_macos()
    home = Path.home()
    config = load_config()
    dry_run = bool(getattr(args, "dry_run", False))

    found = find_installers(home=home, logical=args.logical)
    eligible = [(p, sz) for p, sz in found if not is_whitelisted(path=p, config=config, home=home)]

    if not eligible:
        print("未在 Downloads / Desktop / Documents 中发现残留安装包（.dmg/.pkg/.xip/.iso）。")
        return 0

    total = sum(sz for _, sz in eligible)
    title = "DiskWhy 残留安装包预览 (--dry-run)" if dry_run else "DiskWhy 残留安装包清理计划"
    print(f"\n{title}（共 {len(eligible)} 个，总计 {human_size(total)}）：\n")
    for path, sz in eligible:
        print(f"  {human_size(sz):>10}  {path}")

    if dry_run:
        print("\n预览模式未执行任何修改。去掉 --dry-run 即可交互确认后移到废纸篓。")
        return 0

    print()
    try:
        confirm = input(f"确认将以上 {len(eligible)} 个安装包移到废纸篓？(y/N): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\n已取消")
        return 0
    if confirm != "y":
        print("已取消")
        return 0

    freed = 0
    failures = 0
    for path, sz in eligible:
        try:
            move_to_trash(path)
            freed += sz
            record_history(
                action="installer",
                target=path.name,
                bytes_freed=sz,
                method="trash",
                detail=str(path),
            )
            print(f"✓ 已移到废纸篓：{path} ({human_size(sz)})")
        except TrashError as err:
            failures += 1
            print(f"✗ {path}: {err}", file=sys.stderr)

    invalidate_cache()
    print(f"\n安装包清理完成：已将 {human_size(freed)} 移到废纸篓。")
    return 1 if failures else 0


def run_history(args: argparse.Namespace) -> int:
    """Display recorded DiskWhy cleanup history."""
    entries = load_history(limit=50)
    if args.json:
        print_json({
            "count": len(entries),
            "total_freed_bytes": sum(int(e.get("bytes_freed", 0)) for e in entries),
            "entries": entries,
        })
        return 0

    if not entries:
        print("暂无清理历史记录（执行 trash / clean / purge / installer 后会自动记录）。")
        return 0

    total = sum(int(e.get("bytes_freed", 0)) for e in entries)
    print(f"\nDiskWhy 清理历史（最近 {len(entries)} 条，累计释放 {human_size(total)}）：\n")
    for e in entries:
        ts = e.get("timestamp", "")
        action = e.get("action", "")
        target = e.get("target", "")
        size = human_size(int(e.get("bytes_freed", 0)))
        detail = e.get("detail", "")
        print(f"  {ts}  [{action:<9}] {size:>10}  {target:<24} {detail}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "serve":
            try:
                from diskwhy.mcp_server import serve
            except ImportError:
                print(
                    "error: MCP dependencies not installed.\n"
                    "Install with: uv pip install diskwhy[mcp]",
                    file=sys.stderr,
                )
                return 2
            serve()
            return 0
        if args.command == "history":
            return run_history(args)
        if args.command == "purge":
            return run_purge(args)
        if args.command == "installer":
            return run_installer(args)
        rules = load_rules(args.rules)
        if args.command == "trash":
            if not args.command_args:
                print("usage: diskwhy trash <RULE_ID|BUNDLE_ID> [...]", file=sys.stderr)
                return 2
            return run_trash(args.command_args, rules)
        if args.command == "clean":
            return run_clean(args, rules)
        if args.explain:
            print_rule(find_rules(rules, [args.explain])[0])
            return 0
        return run_report(args, rules)
    except (RuleError, RuntimeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

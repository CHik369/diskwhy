from __future__ import annotations

import argparse
import platform
import sys
import time
from pathlib import Path

from diskwhy import __version__
from diskwhy.cache import invalidate_cache, save_cache
from diskwhy.config import load_config
from diskwhy.discover import discover_apps, find_leftover_data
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
from diskwhy.scanner import discover_project_artifacts, find_large_files, scan_rule, scan_rules
from diskwhy.system_info import disk_info, local_snapshots
from diskwhy.trash import TrashError, is_safe_to_trash, move_to_trash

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

    # Find leftover app data
    installed_ids = {app.bundle_id for app in apps}
    leftovers = find_leftover_data(known_bundle_ids=installed_ids)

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
        payload = scan_payload(results, disk, artifacts, snapshots)
        payload["project_roots"] = [str(path) for path in roots]
        payload["discovered_apps"] = [
            {"bundle_id": a.bundle_id, "name": a.name, "total_bytes": a.total_bytes}
            for a in apps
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


def run_trash(rule_id: str, rules) -> int:
    ensure_macos()
    home = Path.home()
    matched = find_rules(rules, [rule_id])
    if not matched:
        print(f"error: unknown rule ID: {rule_id}", file=sys.stderr)
        return 2

    rule = matched[0]
    results = scan_rule(rule, home)
    if not results:
        print(f"error: no paths found for rule {rule_id}", file=sys.stderr)
        return 2

    for result in results:
        if not result.exists:
            print(f"skip: {result.path} does not exist")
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

        print(f"已移到废纸篓：{result.path}")
        print("请在 Finder 中确认后清空废纸篓以释放空间。")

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
        rules = load_rules(args.rules)
        if args.command == "trash":
            if not args.command_args:
                print("usage: diskwhy trash <RULE_ID>", file=sys.stderr)
                return 2
            return run_trash(args.command_args[0], rules)
        if args.explain:
            print_rule(find_rules(rules, [args.explain])[0])
            return 0
        return run_report(args, rules)
    except (RuleError, RuntimeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from diskwhy.models import ProjectArtifact, Recommendation, Risk, Rule, ScanResult
from diskwhy.system_info import APFSInfo, DiskInfo
from diskwhy.trash import find_inactive_claude_versions

try:
    from rich.console import Console
    from rich.table import Table
except ImportError:  # The scanner remains usable from a source checkout without dependencies.
    Console = None  # type: ignore[assignment,misc]
    Table = None  # type: ignore[assignment,misc]


def human_size(value: int) -> str:
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    size = float(value)
    for unit in units:
        if size < 1024 or unit == units[-1]:
            return f"{size:.0f} {unit}" if unit in {"B", "KiB"} else f"{size:.1f} {unit}"
        size /= 1024
    return f"{value} B"


def parse_size(value: str) -> int:
    normalized = value.strip().lower().replace("ib", "b")
    multipliers = {
        "b": 1,
        "kb": 1024,
        "mb": 1024**2,
        "gb": 1024**3,
        "tb": 1024**4,
    }
    for suffix in ("tb", "gb", "mb", "kb", "b"):
        if normalized.endswith(suffix):
            number = normalized[: -len(suffix)].strip()
            try:
                return int(float(number) * multipliers[suffix])
            except ValueError as error:
                raise ValueError(f"Invalid size: {value}") from error
    try:
        return int(normalized)
    except ValueError as error:
        raise ValueError(f"Invalid size: {value}") from error


def scan_payload(
    results: Iterable[ScanResult],
    disk: DiskInfo,
    artifacts: Iterable[ProjectArtifact] = (),
    snapshots: Iterable[str] = (),
    apfs: APFSInfo | None = None,
) -> dict[str, Any]:
    result_list = list(results)
    artifact_list = list(artifacts)
    candidates = [
        item
        for item in result_list
        if item.exists
        and item.rule.risk is not Risk.PROTECTED
        and item.rule.recommendation is not Recommendation.KEEP
    ]
    payload: dict[str, Any] = {
        "disk": {
            "total_bytes": disk.total,
            "used_bytes": disk.used,
            "free_bytes": disk.free,
            "percent_used": round(disk.percent_used, 2),
        },
        "review_opportunity_bytes": sum(item.stats.bytes_used for item in candidates),
        "inaccessible_entries": sum(item.stats.inaccessible for item in result_list),
        "results": [item.to_dict() for item in result_list],
        "project_artifacts": [item.to_dict() for item in artifact_list],
        "local_snapshots": list(snapshots),
    }
    if apfs is not None:
        payload["apfs"] = {
            "vm_bytes": apfs.vm_bytes,
            "preboot_bytes": apfs.preboot_bytes,
            "system_bytes": apfs.system_bytes,
            "data_bytes": apfs.data_bytes,
            "recovery_bytes": apfs.recovery_bytes,
            "free_bytes": apfs.free_bytes,
            "has_pending_update_snapshot": apfs.has_pending_update_snapshot,
            "warnings": apfs.warnings(),
        }
    return payload


def print_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _risk_label(risk: Risk) -> str:
    return {
        Risk.SAFE: "[green]SAFE[/green]",
        Risk.REVIEW: "[yellow]REVIEW[/yellow]",
        Risk.PROTECTED: "[red]PROTECTED[/red]",
    }[risk]


def _cleanup_note(item: ScanResult) -> str:
    parts = []
    if item.rule.cleanup_note:
        parts.append(item.rule.cleanup_note)
    elif item.rule.description:
        parts.append(item.rule.description)
    if item.owner_present is False:
        parts.append("[bold red]应用已卸载，可安全清理[/bold red]")
    return " ".join(parts)


def print_scan_report(
    results: list[ScanResult],
    disk: DiskInfo,
    artifacts: list[ProjectArtifact],
    snapshots: list[str],
    *,
    show_missing: bool = False,
    min_display_bytes: int = 0,
    discovered_apps: list | None = None,
    leftover_apps: list | None = None,
    apfs: APFSInfo | None = None,
    installers: list[tuple[Path, int]] | None = None,
    detail: bool = False,
) -> None:
    visible = [item for item in results if item.exists or show_missing]
    if min_display_bytes > 0:
        visible = [
            item
            for item in visible
            if item.rule.risk is Risk.PROTECTED or item.stats.bytes_used >= min_display_bytes
        ]
    inaccessible = sum(item.stats.inaccessible for item in results)
    candidates = [
        item
        for item in results
        if item.exists
        and item.rule.risk is not Risk.PROTECTED
        and item.rule.recommendation is not Recommendation.KEEP
    ]

    if Console is None or Table is None:
        print(f"DiskWhy - {human_size(disk.used)} used / {human_size(disk.total)}")
        for item in visible:
            print(
                f"{item.rule.risk.value:9} {human_size(item.stats.bytes_used):>10}  {item.rule.id:24} {item.path}"
            )
        if artifacts:
            print("\nProject artifacts")
            for item in artifacts:
                print(f"{item.risk.value:9} {human_size(item.stats.bytes_used):>10}  {item.path}")
        print(
            f"\nReviewable opportunity: {human_size(sum(item.stats.bytes_used for item in candidates))}"
        )
        if inaccessible:
            print(f"Warning: {inaccessible} entries could not be read; totals are lower bounds.")
        return

    console = Console()

    # === 顶部摘要面板 — 最重要的信息先展示 ===
    safe_bytes = sum(
        item.stats.bytes_used for item in results
        if item.exists and item.rule.risk is Risk.SAFE
    )
    leftover_bytes = sum(
        item.stats.bytes_used for item in results
        if item.exists and item.owner_present is False and item.rule.risk is not Risk.PROTECTED
    )
    review_bytes = sum(
        item.stats.bytes_used for item in results
        if item.exists and item.rule.risk is Risk.REVIEW
    )
    protected_bytes = sum(
        item.stats.bytes_used for item in results
        if item.exists and item.rule.risk is Risk.PROTECTED
    )
    container_leftover_bytes = sum(a.total_bytes for a in (leftover_apps or []))
    inactive_claude = find_inactive_claude_versions()
    claude_old_bytes = sum(size for _, size in inactive_claude)
    installer_bytes = sum(size for _, size in (installers or []))
    recoverable = (
        safe_bytes + leftover_bytes + container_leftover_bytes + claude_old_bytes + installer_bytes
    )

    # Disk usage bar
    bar_filled = int(disk.percent_used / 5)
    bar_empty = 20 - bar_filled
    if disk.percent_used >= 90:
        bar_color = "red"
    elif disk.percent_used >= 75:
        bar_color = "yellow"
    else:
        bar_color = "green"
    bar = f"[{bar_color}]{'▰' * bar_filled}{'▱' * bar_empty}[/{bar_color}]"

    console.print()
    console.print("[bold]DiskWhy[/bold]  磁盘存储分析")
    console.print(
        f"  {bar}  [bold]{human_size(disk.used)}[/bold] / {human_size(disk.total)} "
        f"({disk.percent_used:.1f}%)  剩余 {human_size(disk.free)}"
    )
    console.print()
    if recoverable > 0:
        console.print(
            f"  [green]●[/green] 可安全回收：[bold green]{human_size(recoverable)}[/bold green]"
            "（缓存 + 已卸载应用残留）"
        )
    if review_bytes > 0:
        console.print(
            f"  [yellow]●[/yellow] 需人工审核：[bold yellow]{human_size(review_bytes)}[/bold yellow]"
            "（运行时 / AI 模型 / 壁纸等）"
        )
    if protected_bytes > 0:
        console.print(
            f"  [red]●[/red] 受保护数据：[bold]{human_size(protected_bytes)}[/bold]"
            "（用户数据，不可删除）"
        )
    if apfs is not None:
        for warning in apfs.warnings():
            console.print(f"  [cyan]ℹ[/cyan] {warning}")
    console.print()

    # === 已发现的应用数据（智能发现结果）===
    if discovered_apps:
        top_apps = [a for a in discovered_apps if a.total_bytes >= min_display_bytes][:10]
        if top_apps:
            table = Table(title="已安装应用存储占用 Top 10", show_lines=False)
            table.add_column("应用", style="cyan", width=20)
            table.add_column("大小", justify="right", width=10)
            table.add_column("说明", overflow="fold")
            for app in top_apps:
                table.add_row(
                    app.name,
                    human_size(app.total_bytes),
                    f"{len(app.data_paths)} 个数据目录",
                )
            console.print(table)

    # === 已卸载应用残留（高价值清理机会）===
    if leftover_apps:
        visible_leftovers = [a for a in leftover_apps if a.total_bytes >= min_display_bytes]
        if visible_leftovers:
            table = Table(
                title="[bold red]已卸载应用残留（可安全清理）[/bold red]", show_lines=False
            )
            table.add_column("Bundle ID", style="red", width=30)
            table.add_column("大小", justify="right", width=10)
            table.add_column("路径", overflow="fold")
            for app in visible_leftovers[:10]:
                paths_str = str(app.data_paths[0][0]) if app.data_paths else ""
                table.add_row(app.bundle_id, human_size(app.total_bytes), paths_str)
            console.print(table)

    # === 详细表格（默认精简模式隐藏，--detail 展开）===
    if detail:
        grouped: dict[str, list[ScanResult]] = defaultdict(list)
        for item in visible:
            grouped[item.rule.category].append(item)
        preferred_categories = [
            "App Leftovers", "AI Tools", "Browsers", "Developer Tools", "macOS"
        ]
        categories = preferred_categories + sorted(set(grouped) - set(preferred_categories))
        for category in categories:
            items = grouped.get(category, [])
            if not items:
                continue
            table = Table(title=category, show_lines=False)
            table.add_column("Risk", width=10)
            table.add_column("Size", justify="right", width=10)
            table.add_column("ID", style="cyan")
            table.add_column("Owner", width=10)
            table.add_column("Note", overflow="fold", max_width=36)
            table.add_column("Path", overflow="fold")
            for item in items:
                size = human_size(item.stats.bytes_used) if item.exists else "missing"
                owner = (
                    "installed"
                    if item.owner_present
                    else "LEFTOVER"
                    if item.owner_present is False
                    else "-"
                )
                note = _cleanup_note(item)
                table.add_row(
                    _risk_label(item.rule.risk), size, item.rule.id, owner, note, str(item.path)
                )
            console.print(table)

        if artifacts:
            visible_artifacts = artifacts
            if min_display_bytes > 0:
                visible_artifacts = [
                    item for item in artifacts if item.stats.bytes_used >= min_display_bytes
                ]
            if visible_artifacts:
                table = Table(title="Project Build Artifacts", show_lines=False)
                table.add_column("Risk", width=10)
                table.add_column("Size", justify="right", width=10)
                table.add_column("Kind", style="cyan")
                table.add_column("Note", overflow="fold", max_width=36)
                table.add_column("Path", overflow="fold")
                for item in visible_artifacts:
                    table.add_row(
                        _risk_label(item.risk),
                        human_size(item.stats.bytes_used),
                        item.kind,
                        item.rebuild_hint,
                        str(item.path),
                    )
                console.print(table)
    else:
        console.print(
            "[dim]使用 --detail 查看完整分类表格[/dim]"
        )

    opportunity = sum(item.stats.bytes_used for item in candidates)
    console.print(f"\n可审核空间总计：[bold]{human_size(opportunity)}[/bold]")
    if snapshots:
        console.print(f"本地 Time Machine 快照：[bold]{len(snapshots)}[/bold] 个")
    if inaccessible:
        console.print(
            f"[yellow]{inaccessible} 个条目无法读取，实际占用可能更大。"
            "授予「完全磁盘访问权限」可获取更多信息。[/yellow]"
        )

    _print_cleanup_suggestions(
        console,
        results,
        artifacts,
        leftover_apps=leftover_apps,
        inactive_claude=inactive_claude,
        installers=installers,
    )


def _print_cleanup_suggestions(
    console: Console,
    results: list[ScanResult],
    artifacts: list[ProjectArtifact],
    *,
    leftover_apps: list | None = None,
    inactive_claude: list[tuple[Path, int]] | None = None,
    installers: list[tuple[Path, int]] | None = None,
) -> None:
    suggestions: list[tuple[int, str, str, str]] = []

    for item in results:
        if not item.exists or item.rule.risk is Risk.PROTECTED:
            continue
        if item.stats.bytes_used == 0:
            continue
        if item.owner_present is False:
            reason = "应用已卸载，残留数据可安全清理"
            suggestions.append((
                item.stats.bytes_used, item.rule.id, reason,
                item.rule.manual_action or f"diskwhy trash {item.rule.id}",
            ))
        elif item.rule.risk is Risk.SAFE:
            reason = item.rule.cleanup_note or "可重建的缓存"
            action = item.rule.manual_action or f"diskwhy trash {item.rule.id}"
            suggestions.append((item.stats.bytes_used, item.rule.id, reason, action))

    for app in leftover_apps or []:
        if app.total_bytes > 0:
            suggestions.append((
                app.total_bytes,
                app.bundle_id,
                "已卸载应用沙盒残留，可安全清理",
                f"diskwhy trash {app.bundle_id}",
            ))

    if inactive_claude:
        old_bytes = sum(size for _, size in inactive_claude)
        if old_bytes > 0:
            suggestions.append((
                old_bytes,
                "claude-versions",
                f"Claude Code {len(inactive_claude)} 个非活跃旧版本（自动保留当前版）",
                "diskwhy trash claude-versions",
            ))

    if installers:
        inst_bytes = sum(size for _, size in installers)
        if inst_bytes > 0:
            suggestions.append((
                inst_bytes,
                "installers",
                f"残留安装包 {len(installers)} 个（.dmg/.pkg/.xip/.iso）",
                "diskwhy installer --dry-run",
            ))

    if not suggestions:
        return

    suggestions.sort(key=lambda x: -x[0])
    console.print("\n[bold green]推荐清理（按收益排序，安全优先）[/bold green]")
    console.print("[dim]以下条目可安全清理，不会影响系统或软件运行：[/dim]\n")

    total_recoverable = 0
    for size, rule_id, reason, action in suggestions[:10]:
        total_recoverable += size
        console.print(
            f"  [bold]{human_size(size):>10}[/bold]  {rule_id:<28} {reason}"
        )
        console.print(f"             [dim]{action}[/dim]")

    console.print(f"\n  [bold]预计可回收：{human_size(total_recoverable)}[/bold]")
    if len(suggestions) > 10:
        console.print(f"  [dim]（还有 {len(suggestions) - 10} 项未显示）[/dim]")
    console.print(
        "\n[dim]使用 diskwhy clean --dry-run 预览一键安全清理，"
        "或 diskwhy trash <ID/BundleID> 单项移到废纸篓。[/dim]"
    )


def print_rule(rule: Rule) -> None:
    lines = [
        f"{rule.name} ({rule.id})",
        f"Category: {rule.category}",
        f"Risk: {rule.risk.value}",
        f"Recommendation: {rule.recommendation.value}",
        f"Path: {rule.path}",
        f"What: {rule.description}",
        f"Why this rating: {rule.reason}",
    ]
    if rule.regenerates:
        lines.append("Can return after manual removal: yes")
    if rule.prevention:
        lines.append(f"Prevention: {rule.prevention}")
    if rule.manual_action:
        lines.append(f"Recommended action: {rule.manual_action}")
    if rule.process_names:
        lines.append(f"Close before manual changes: {', '.join(rule.process_names)}")
    print("\n".join(lines))


def print_large_files(files: list[tuple[Path, int]], inaccessible: int) -> None:
    if Console is None or Table is None:
        for path, size in files:
            print(f"{human_size(size):>10}  {path}")
        if inaccessible:
            print(f"Warning: {inaccessible} entries could not be read.")
        return
    table = Table(title="Large Files")
    table.add_column("Size", justify="right")
    table.add_column("Path", overflow="fold")
    for path, size in files:
        table.add_row(human_size(size), str(path))
    Console().print(table)
    if inaccessible:
        Console().print(f"[yellow]{inaccessible} entries could not be read.[/yellow]")

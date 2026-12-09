from __future__ import annotations

import asyncio
import json
from pathlib import Path

try:
    from mcp.server import MCPServer
except ImportError as _err:
    raise ImportError(
        "MCP dependencies not installed. Install with: uv pip install diskwhy[mcp]"
    ) from _err

from diskwhy.discover import discover_apps, find_leftover_data
from diskwhy.report import human_size, scan_payload
from diskwhy.rules import find_rules, load_rules
from diskwhy.scanner import discover_project_artifacts, find_installers, scan_rule, scan_rules
from diskwhy.system_info import apfs_info, disk_info, local_snapshots
from diskwhy.trash import (
    SAFE_VENDOR_COMMANDS,
    TrashError,
    find_inactive_claude_versions,
    is_safe_leftover_to_trash,
    is_safe_to_trash,
    load_history,
    move_to_trash,
    record_history,
    run_vendor_cleanup,
)

server = MCPServer("DiskWhy")


@server.tool()
def disk_summary() -> str:
    """获取磁盘使用摘要：总容量、已用、剩余、可回收空间。

    Returns a concise summary of disk usage and recoverable space.
    """
    rules = load_rules()
    results = scan_rules(rules)
    disk = disk_info()
    snapshots = local_snapshots()
    apfs = apfs_info(snapshots=snapshots)
    apps = discover_apps()
    installed_ids = {app.bundle_id for app in apps}
    leftovers = find_leftover_data(known_bundle_ids=installed_ids)
    inactive_claude = find_inactive_claude_versions()

    safe_bytes = sum(
        item.stats.bytes_used for item in results
        if item.exists and item.rule.risk.value == "SAFE"
    )
    leftover_bytes = sum(
        item.stats.bytes_used for item in results
        if item.exists and item.owner_present is False
        and item.rule.risk.value != "PROTECTED"
    )
    review_bytes = sum(
        item.stats.bytes_used for item in results
        if item.exists and item.rule.risk.value == "REVIEW"
    )
    protected_bytes = sum(
        item.stats.bytes_used for item in results
        if item.exists and item.rule.risk.value == "PROTECTED"
    )
    container_leftover_bytes = sum(a.total_bytes for a in leftovers)
    claude_old_bytes = sum(size for _, size in inactive_claude)
    recoverable = safe_bytes + leftover_bytes + container_leftover_bytes + claude_old_bytes

    lines = [
        f"磁盘状态：{human_size(disk.used)} / {human_size(disk.total)} ({disk.percent_used:.1f}%)，剩余 {human_size(disk.free)}",
        "",
        f"可安全回收：{human_size(recoverable)}（缓存 + 已卸载应用残留 + 旧版工具）",
        f"需人工审核：{human_size(review_bytes)}（运行时 / AI 模型等）",
        f"受保护数据：{human_size(protected_bytes)}（用户数据，不可删除）",
        "",
        f"已发现 {len(apps)} 个已安装应用，{len(leftovers)} 个已卸载残留容器",
    ]
    for warning in apfs.warnings():
        lines.append(f"系统提示：{warning}")
    return "\n".join(lines)


@server.tool()
def disk_scan() -> str:
    """完整磁盘扫描，返回 JSON 格式的详细结果。

    Full disk scan returning JSON with rules, apps, artifacts, and disk info.
    """
    rules = load_rules()
    results = scan_rules(rules)
    disk = disk_info()
    snapshots = local_snapshots()
    apfs = apfs_info(snapshots=snapshots)

    home = Path.home()
    project_dirs = ["www", "Developer", "Projects"]
    roots = [home / d for d in project_dirs if (home / d).is_dir()]
    artifacts = []
    for root in roots:
        artifacts.extend(discover_project_artifacts(root))

    apps = discover_apps()
    installed_ids = {app.bundle_id for app in apps}
    leftovers = find_leftover_data(known_bundle_ids=installed_ids)

    payload = scan_payload(results, disk, artifacts, snapshots, apfs=apfs)
    payload["discovered_apps"] = [
        {
            "bundle_id": a.bundle_id,
            "name": a.name,
            "total_bytes": a.total_bytes,
            "installed": a.installed,
            "data_paths": [{"path": str(p), "bytes": s} for p, s in a.data_paths],
        }
        for a in apps[:20]
    ]
    payload["leftover_apps"] = [
        {
            "bundle_id": a.bundle_id,
            "total_bytes": a.total_bytes,
            "data_paths": [{"path": str(p), "bytes": s} for p, s in a.data_paths],
        }
        for a in leftovers
    ]
    installers = find_installers(home=home)
    payload["installers"] = [{"path": str(p), "bytes_used": s} for p, s in installers]
    return json.dumps(payload, ensure_ascii=False, indent=2)


@server.tool()
def disk_explain(rule_id: str) -> str:
    """解释某个规则 ID 对应的目录是什么、为什么占空间、能否安全清理。

    Args:
        rule_id: Rule ID like "chrome-cache", "codex-runtimes", "docker-group-data"
    """
    rules = load_rules()
    matched = find_rules(rules, [rule_id])
    if not matched:
        return f"未找到规则：{rule_id}。使用 disk_scan 获取所有可用的规则 ID。"

    rule = matched[0]
    lines = [
        f"名称：{rule.name}",
        f"分类：{rule.category}",
        f"路径：{rule.path}",
        f"风险等级：{rule.risk.value}",
        f"说明：{rule.description}",
        f"原因：{rule.reason}",
    ]
    if rule.cleanup_note:
        lines.append(f"清理建议：{rule.cleanup_note}")
    if rule.manual_action:
        lines.append(f"推荐操作：{rule.manual_action}")
    if rule.regenerates:
        lines.append("删除后会重新生成：是")
    if rule.process_names:
        lines.append(f"操作前请关闭：{', '.join(rule.process_names)}")

    risk_guidance = {
        "SAFE": "此条目可安全删除，数据可自动重建。",
        "REVIEW": "此条目需要人工判断，删除可能造成重新下载或丢失工作数据。",
        "PROTECTED": "此条目包含用户数据或配置，绝对不可删除。",
    }
    lines.append(f"\n结论：{risk_guidance.get(rule.risk.value, '')}")

    return "\n".join(lines)


@server.tool()
def disk_trash(rule_id: str, confirm: bool = False) -> str:
    """将指定规则 ID 或已卸载应用 Bundle ID 安全移到废纸篓（或执行官方白名单清理命令）。

    Safety checks: system path blacklist → PROTECTED rejection → owner & process check → path validation.
    Files go to Trash (recoverable in Finder), not permanently deleted.

    Args:
        rule_id: Rule ID (e.g. "chrome-cache", "claude-versions") or uninstalled bundle ID
        confirm: Must be True to execute (safety gate)
    """
    if not confirm:
        return (
            f"安全确认：你确定要清理 {rule_id} 吗？\n"
            "请将 confirm 参数设为 True 来确认操作。\n"
            "文件会被移到废纸篓（不是直接删除），你可以在 Finder 中恢复。"
        )

    home = Path.home()
    if rule_id == "claude-versions":
        inactive = find_inactive_claude_versions(home)
        if not inactive:
            return "没有可清理的 Claude Code 旧版本（已保留当前激活版本）。"
        lines = []
        for path, size in inactive:
            try:
                move_to_trash(path)
                lines.append(f"已移到废纸篓：{path} ({human_size(size)})")
            except TrashError as error:
                lines.append(f"操作失败：{error}")
        return "\n".join(lines)

    rules = load_rules()
    by_id = {r.id: r for r in rules}
    if rule_id not in by_id:
        apps = discover_apps(home=home)
        installed_ids = {app.bundle_id for app in apps}
        leftovers = find_leftover_data(home=home, known_bundle_ids=installed_ids)
        matched_leftover = [a for a in leftovers if a.bundle_id.lower() == rule_id.lower()]
        if not matched_leftover:
            return f"错误：未找到规则或已卸载残留 {rule_id}"
        lines = []
        for path, size in matched_leftover[0].data_paths:
            safe, reason = is_safe_leftover_to_trash(path, matched_leftover[0].bundle_id, installed_ids, home=home)
            if not safe:
                lines.append(f"拒绝：{reason}")
                continue
            try:
                move_to_trash(path)
                lines.append(f"已移到废纸篓：{path} ({human_size(size)})")
            except TrashError as error:
                lines.append(f"操作失败：{error}")
        return "\n".join(lines)

    rule = by_id[rule_id]
    if rule_id in SAFE_VENDOR_COMMANDS:
        ok, msg = run_vendor_cleanup(rule_id)
        if ok:
            record_history(
                action="mcp-trash", target=rule_id, bytes_freed=0, method="vendor", detail=msg
            )
        return msg if ok else f"操作失败：{msg}"

    results = scan_rule(rule, home)
    if not results:
        return f"错误：规则 {rule_id} 没有找到对应路径"

    output_lines = []
    for result in results:
        if not result.exists:
            output_lines.append(f"跳过：{result.path} 不存在")
            continue

        safe, reason = is_safe_to_trash(result.path, rule, result.owner_present)
        if not safe:
            output_lines.append(f"拒绝：{reason}")
            continue

        try:
            move_to_trash(result.path)
            record_history(
                action="mcp-trash",
                target=rule_id,
                bytes_freed=result.stats.bytes_used,
                method="trash",
                detail=str(result.path),
            )
            output_lines.append(
                f"已移到废纸篓：{result.path} ({human_size(result.stats.bytes_used)})\n"
                "请在 Finder 中确认后清空废纸篓以释放空间。"
            )
        except TrashError as error:
            output_lines.append(f"操作失败：{error}")

    return "\n".join(output_lines) if output_lines else "没有可操作的路径"


@server.tool()
def disk_top_cleanup() -> str:
    """列出当前最值得清理的条目 Top 10，按可回收空间从大到小排序。

    Only includes SAFE items, uninstalled app leftovers, and inactive Claude versions.
    Never includes PROTECTED data.
    """
    rules = load_rules()
    results = scan_rules(rules)
    apps = discover_apps()
    installed_ids = {app.bundle_id for app in apps}
    leftovers = find_leftover_data(known_bundle_ids=installed_ids)
    inactive_claude = find_inactive_claude_versions()

    suggestions = []
    for item in results:
        if not item.exists or item.rule.risk.value == "PROTECTED":
            continue
        if item.stats.bytes_used == 0:
            continue
        if item.owner_present is False:
            suggestions.append((
                item.stats.bytes_used,
                item.rule.id,
                "应用已卸载，残留数据可安全清理",
                item.rule.manual_action or f"diskwhy trash {item.rule.id}",
            ))
        elif item.rule.risk.value == "SAFE":
            suggestions.append((
                item.stats.bytes_used,
                item.rule.id,
                item.rule.cleanup_note or "可重建的缓存",
                item.rule.manual_action or f"diskwhy trash {item.rule.id}",
            ))

    for app in leftovers:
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
                f"Claude Code {len(inactive_claude)} 个旧版本（保留当前版）",
                "diskwhy trash claude-versions",
            ))

    suggestions.sort(key=lambda x: -x[0])
    if not suggestions:
        return "当前没有可安全清理的条目。"

    lines = ["推荐清理（按收益排序，安全优先）：\n"]
    total = 0
    for size, rule_id, reason, action in suggestions[:10]:
        total += size
        lines.append(f"  {human_size(size):>10}  {rule_id:<28} {reason}")
        lines.append(f"             操作：{action}")

    lines.append(f"\n预计可回收：{human_size(total)}")
    lines.append("\n使用 disk_trash(rule_id, confirm=True) 执行清理。")
    return "\n".join(lines)


@server.tool()
def disk_history(limit: int = 20) -> str:
    """查看最近的 DiskWhy 清理历史与累计释放空间。"""
    entries = load_history(limit=limit)
    if not entries:
        return "暂无清理历史记录。"
    total = sum(int(e.get("bytes_freed", 0)) for e in entries)
    lines = [f"最近 {len(entries)} 条清理记录（累计 {human_size(total)}）：\n"]
    for e in entries:
        lines.append(
            f"  {e.get('timestamp', '')}  [{e.get('action', '')}] "
            f"{human_size(int(e.get('bytes_freed', 0))):>10}  {e.get('target', '')}  {e.get('detail', '')}"
        )
    return "\n".join(lines)


def serve():
    """Start the MCP server via stdio transport."""
    asyncio.run(server.run_stdio_async())

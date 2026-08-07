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
from diskwhy.scanner import discover_project_artifacts, scan_rule, scan_rules
from diskwhy.system_info import disk_info, local_snapshots
from diskwhy.trash import TrashError, is_safe_to_trash, move_to_trash

server = MCPServer("DiskWhy")


@server.tool()
def disk_summary() -> str:
    """获取磁盘使用摘要：总容量、已用、剩余、可回收空间。

    Returns a concise summary of disk usage and recoverable space.
    """
    rules = load_rules()
    results = scan_rules(rules)
    disk = disk_info()
    apps = discover_apps()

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
    recoverable = safe_bytes + leftover_bytes

    lines = [
        f"磁盘状态：{human_size(disk.used)} / {human_size(disk.total)} ({disk.percent_used:.1f}%)，剩余 {human_size(disk.free)}",
        "",
        f"可安全回收：{human_size(recoverable)}（缓存 + 已卸载应用残留）",
        f"需人工审核：{human_size(review_bytes)}（运行时 / AI 模型等）",
        f"受保护数据：{human_size(protected_bytes)}（用户数据，不可删除）",
        "",
        f"已发现 {len(apps)} 个已安装应用",
    ]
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

    home = Path.home()
    project_dirs = ["www", "Developer", "Projects"]
    roots = [home / d for d in project_dirs if (home / d).is_dir()]
    artifacts = []
    for root in roots:
        artifacts.extend(discover_project_artifacts(root))

    apps = discover_apps()
    installed_ids = {app.bundle_id for app in apps}
    leftovers = find_leftover_data(known_bundle_ids=installed_ids)

    payload = scan_payload(results, disk, artifacts, snapshots)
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
    """将指定规则 ID 对应的目录安全移到废纸篓。

    Safety checks: system path blacklist → PROTECTED rejection → owner check → path validation.
    Files go to Trash (recoverable in Finder), not permanently deleted.

    Args:
        rule_id: Rule ID to clean up
        confirm: Must be True to execute (safety gate)
    """
    if not confirm:
        return (
            f"安全确认：你确定要将 {rule_id} 移到废纸篓吗？\n"
            "请将 confirm 参数设为 True 来确认操作。\n"
            "文件会被移到废纸篓（不是直接删除），你可以在 Finder 中恢复。"
        )

    rules = load_rules()
    matched = find_rules(rules, [rule_id])
    if not matched:
        return f"错误：未找到规则 {rule_id}"

    rule = matched[0]
    home = Path.home()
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

    Only includes SAFE items and uninstalled app leftovers. Never includes PROTECTED data.
    """
    rules = load_rules()
    results = scan_rules(rules)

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

    suggestions.sort(key=lambda x: -x[0])
    if not suggestions:
        return "当前没有可安全清理的条目。"

    lines = ["推荐清理（按收益排序，安全优先）：\n"]
    total = 0
    for size, rule_id, reason, action in suggestions[:10]:
        total += size
        lines.append(f"  {human_size(size):>10}  {rule_id:<24} {reason}")
        lines.append(f"             操作：{action}")

    lines.append(f"\n预计可回收：{human_size(total)}")
    lines.append("\n使用 disk_trash(rule_id, confirm=True) 执行清理。")
    return "\n".join(lines)


def serve():
    """Start the MCP server via stdio transport."""
    asyncio.run(server.run_stdio_async())

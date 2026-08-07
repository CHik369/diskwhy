# DiskWhy Usage Guide

## Quick Start

### Requirements

- macOS (Linux/Windows not supported)
- Python 3.12+
- [uv](https://docs.astral.sh/uv/) (recommended)

### Install

One command, no clone needed:

```bash
uv tool install git+https://github.com/CHik369/diskwhy.git
diskwhy
```

Or if you want to run from source:

```bash
git clone https://github.com/CHik369/diskwhy.git
cd diskwhy
uv run diskwhy
```

---

## Command Reference

### `diskwhy` (default scan)

Run a full scan and output a compact report.

```bash
diskwhy
```

Output:
1. Disk usage progress bar
2. Three-tier summary (recoverable / needs review / protected)
3. Top 10 installed apps by storage
4. Uninstalled app leftovers
5. Recommended cleanup actions (sorted by recoverable size)

### `diskwhy --detail`

Show full category tables with all items.

```bash
diskwhy --detail
```

### `diskwhy --deep`

Also search the home directory for large individual files.

```bash
diskwhy --deep
```

Note: Traverses the entire home directory; slower than default scan.

### `diskwhy trash <RULE_ID>`

Safely move a rule's directory to macOS Trash.

```bash
diskwhy trash chrome-cache
diskwhy trash npm-cache
diskwhy trash codex-cache
```

Safety checks (in order):
1. Verify rule ID exists
2. Check against system path blacklist → reject
3. Check if risk level is PROTECTED → reject
4. Check if owning app is still installed (REVIEW items) → reject
5. Verify path is under `~/` (prevent symlink escape)
6. Display path, size, description; require `y` confirmation
7. Move to Trash via macOS NSFileManager

Example:
```
将移到废纸篓：
  路径：/Users/you/Library/Caches/Google/Chrome
  大小：413 MiB
  说明：浏览器缓存，退出 Chrome 后可安全删除

确认移到废纸篓？(y/N): y
已移到废纸篓：/Users/you/Library/Caches/Google/Chrome
请在 Finder 中确认后清空废纸篓以释放空间。
```

### `diskwhy --explain <RULE_ID>`

Show detailed explanation for a rule.

```bash
diskwhy --explain chrome-cache
```

### `diskwhy --fresh`

Force a full rescan, ignoring cached results.

```bash
diskwhy --fresh
```

### `diskwhy --min-display <SIZE>`

Hide items smaller than the specified size.

```bash
diskwhy --min-display 100MB   # Only show items > 100MB
diskwhy --min-display 0       # Show everything
```

Default: 10MB (configurable in config file).

### `diskwhy --json`

Output JSON for scripting or other tools.

```bash
diskwhy --json > scan.json
diskwhy --json | jq '.discovered_apps[] | {name, total_bytes}'
```

### `diskwhy serve`

Start the MCP Server for AI tool integration.

```bash
# Install MCP dependencies first
uv pip install -e ".[mcp]"
diskwhy serve
```

---

## Configuration

Location: `~/.config/diskwhy/config.toml`

```toml
[display]
min_size = "10MB"    # Hide items smaller than this
```

Priority: CLI argument > config file > built-in default

---

## Risk Levels

### SAFE (green)

Clearly rebuildable caches. Apps regenerate this data automatically.

Examples: Chrome cache, npm package cache, Homebrew downloads, .next build output

### REVIEW (yellow)

Data with download cost or work-time cost. Requires human judgment.

Examples: Codex runtimes (3.4GB, will re-download), aerial wallpapers (2.4GB), node_modules (needs `npm install` to restore)

### PROTECTED (red)

User data, credentials, configuration. Never deletable.

Examples: Chrome profiles (passwords/bookmarks), WeChat chat history, ~/.ssh, IDE configuration

---

## MCP Server Integration

### With Claude Code

Add to your MCP settings:

```json
{
  "mcpServers": {
    "diskwhy": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/diskwhy", "diskwhy", "serve"]
    }
  }
}
```

Then ask Claude:
- "Why is my disk full?" → calls `disk_summary`
- "What can I safely clean?" → calls `disk_top_cleanup`
- "What is chrome-cache?" → calls `disk_explain`
- "Clean up npm cache" → calls `disk_trash`

### Available Tools

| Tool | Parameters | Function |
|------|-----------|----------|
| `disk_summary` | none | Disk usage summary |
| `disk_scan` | none | Full scan (JSON) |
| `disk_explain` | `rule_id: str` | Explain a rule |
| `disk_trash` | `rule_id: str, confirm: bool` | Safe cleanup (confirm must be True) |
| `disk_top_cleanup` | none | Top 10 cleanup suggestions |

---

## FAQ

### Why does the folder come back after I delete it?

Cache directories are part of app state. Chrome, Codex, and macOS wallpaper services recreate their directories on launch. This is normal.

Use `diskwhy --explain <ID>` to check if an item regenerates and how to prevent it.

### Why doesn't "Storage" update immediately?

Moving to Trash doesn't free disk space until you empty the Trash in Finder. macOS Storage categories may also update with a delay.

### Why is something PROTECTED but marked LEFTOVER?

Example: `~/.docker` — Docker is uninstalled (LEFTOVER), but the directory may contain login credentials and CLI config, so it stays PROTECTED. LEFTOVER means "app is gone," not "safe to delete."

### Why is node_modules REVIEW instead of SAFE?

Because deleting it requires `npm install` to restore (network + time). It's not "invisibly rebuilt" like a cache. If you haven't used the project recently, it's safe to delete.

### How do I add custom rules?

Edit `src/diskwhy/data/rules.json`. See `docs/rules.md` for field documentation.

---

## License

MIT

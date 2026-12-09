# DiskWhy

**[中文](#中文) | [English](#english)**

## 中文

DiskWhy 是一个面向 macOS 用户的智能磁盘存储分析工具。

它不把所有大目录都叫作"垃圾"。它会解释数据属于哪个应用、为什么占空间、是否能重建、删除后会不会重新下载。它特别关注传统清理工具忽略的 AI 工具运行时、本地模型、开发缓存、Docker 数据和 macOS 动态壁纸。

### 特性

- **智能发现** — 自动扫描 `/Applications` 提取所有已安装应用及其数据目录，并识别已卸载应用的 `Containers` / `Group Containers` 残留（自动过滤 SIP 空壳）
- **APFS 系统卷诊断** — 自动解析 `diskutil apfs list` 与系统更新快照，识别 `VM` 虚拟内存过高或 `MSUPrepareUpdate` 残留快照并给出重启释放建议
- **安全分级与进程保护** — 三级风险分类（SAFE/REVIEW/PROTECTED），PROTECTED 绝不可操作，自动检测运行中进程与项目占用防误删
- **一键批量安全清理** — `diskwhy clean --dry-run` 预览全部安全缓存、已卸载残留与非活跃旧版 Claude Code 二进制；支持白名单厂商命令（`uv`/`npm`/`pm2`/`brew`）
- **项目产物 & 安装包清理** — 吸收 Mole 精华，支持 `diskwhy purge --dry-run`（自动跳过运行中进程占用的项目）与 `diskwhy installer --dry-run`（扫描 `.dmg`/`.pkg`/`.xip`/`.iso`）
- **可恢复 + 可审计** — 所有文件删除均移到 macOS 废纸篓（SIP 容器自动安全清理 `Data/`），每次操作写入 `diskwhy history` 审计日志，并支持 `[whitelist]` 白名单保护
- **MCP Server** — 可被 Claude Code、Cursor 等 AI 工具直接调用

### 安装

需要 macOS 与 Python 3.12+。推荐使用 [uv](https://docs.astral.sh/uv/)：

```bash
# 一键安装，无需 clone
uv tool install git+https://github.com/CHik369/diskwhy.git
diskwhy
```

或从源码运行（开发者）：

```bash
git clone https://github.com/CHik369/diskwhy.git
cd diskwhy
uv run diskwhy
```

### 使用

```bash
# 默认精简报告（推荐）
diskwhy

# 完整详细表格
diskwhy --detail

# 深度扫描（搜索 home 目录下的大文件）
diskwhy --deep

# 安全清理某个条目（支持规则 ID、多个 ID、已卸载 Bundle ID 或 claude-versions）
diskwhy trash <RULE_ID|BUNDLE_ID>

# 一键安全清理预览 / 执行（全部 SAFE 缓存 + 已卸载残留 + Claude 旧版）
diskwhy clean --dry-run
diskwhy clean

# 清理项目构建产物（自动跳过运行中进程占用的项目与白名单）
diskwhy purge --dry-run
diskwhy purge

# 扫描并清理残留安装包（.dmg/.pkg/.xip/.iso）
diskwhy installer --dry-run
diskwhy installer

# 查看历史清理记录与累计释放空间
diskwhy history

# 解释某个规则
diskwhy --explain <RULE_ID>

# 强制全量重扫（忽略缓存）
diskwhy --fresh

# 隐藏小于指定大小的条目
diskwhy --min-display 100MB

# 显示所有条目（包括 0 字节）
diskwhy --min-display 0

# JSON 输出（供其他工具消费）
diskwhy --json

# 启动 MCP Server（供 AI 工具调用）
diskwhy serve
```

### 输出示例

```
✓ 扫描完成：46 规则 + 16 应用 + 18 项目产物，耗时 5.7s

DiskWhy  磁盘存储分析
  ▰▰▰▰▰▰▰▰▰▰▰▰▱▱▱▱▱▱▱▱  143 GiB / 228 GiB (62.8%)  剩余 85 GiB

  ● 可安全回收：667 MiB（缓存 + 已卸载应用残留）
  ● 需人工审核：9.7 GiB（运行时 / AI 模型 / 壁纸等）
  ● 受保护数据：10.0 GiB（用户数据，不可删除）

             已安装应用存储占用 Top 10
┃ 应用                 ┃       大小 ┃ 说明         ┃
│ WeChat               │    1.8 GiB │ 1 个数据目录 │
│ ChatGPT              │    1.4 GiB │ 4 个数据目录 │
│ NeteaseMusic         │    1.2 GiB │ 5 个数据目录 │
...

推荐清理（按收益排序，安全优先）
   413 MiB  chrome-cache    浏览器缓存，退出 Chrome 后可安全删除
    92 MiB  uv-cache        Python 包缓存，运行 uv cache prune 清理
    81 MiB  npm-cache       包下载缓存，可安全删除
```

### 安全承诺

| 等级 | 含义 | 行为 |
|------|------|------|
| `SAFE` | 可重建的缓存、日志或构建中间产物 | 可安全清理 |
| `REVIEW` | 运行时、AI 模型、壁纸视频等有成本的数据 | 解释风险，由用户判断 |
| `PROTECTED` | 配置、凭据、浏览器 Profile、用户数据 | 绝不可操作 |

安全机制：

- 系统路径硬编码黑名单（`/System`、`/Library`、`/usr`、`/bin`、`/sbin`）
- PROTECTED 级别永远无法通过 `diskwhy trash` 操作
- 应用仍安装中的 REVIEW 条目拒绝操作
- 路径必须在 `~/` 下且防 symlink 逃逸
- 所有"删除"实际是移到废纸篓，可在 Finder 恢复
- 操作前必须交互确认（y/N）

### 配置

创建 `~/.config/diskwhy/config.toml`：

```toml
[display]
min_size = "10MB"    # 隐藏小于此大小的条目

[whitelist]
ids = ["chrome-cache"]              # 永不自动清理的规则 ID / Bundle ID
paths = ["~/www/GeetaAlphaArbit"]   # 永不清理的路径前缀（保护活跃项目）
```

### MCP Server 集成

让 Claude Code / Cursor 等 AI 工具直接调用 DiskWhy：

```bash
# 安装 MCP 依赖
uv pip install -e ".[mcp]"

# 启动
diskwhy serve
```

在 Claude Code 的 MCP 配置中注册：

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

暴露的工具：

| Tool | 功能 |
|------|------|
| `disk_summary` | 磁盘使用摘要 |
| `disk_scan` | 完整扫描（JSON） |
| `disk_explain` | 解释某个规则 |
| `disk_trash` | 安全清理到废纸篓（支持规则 ID、已卸载 Bundle ID、旧版 Claude 与白名单厂商命令） |
| `disk_top_cleanup` | Top 10 清理建议 |
| `disk_history` | 查看清理历史与累计释放空间 |

### 开发

```bash
uv sync --extra dev
uv run pytest        # 26 tests
uv run ruff check .  # lint
```

### 项目结构

```
src/diskwhy/
├── cli.py          # CLI 入口 + 进度条
├── config.py       # 用户配置加载
├── discover.py     # 自动应用发现（bundle ID 扫描）
├── cache.py        # 扫描结果缓存
├── scanner.py      # 文件系统测量
├── report.py       # 报告渲染（摘要 + 详细）
├── trash.py        # 安全删除（多层检查 + 废纸篓）
├── mcp_server.py   # MCP Server（AI 工具集成）
├── models.py       # 数据模型
├── rules.py        # 规则加载与验证
├── system_info.py  # 磁盘信息 + Time Machine
└── data/
    └── rules.json  # 46 条预置规则
```

---

## English

DiskWhy is an intelligent macOS disk storage analyzer for developers and everyday users.

It doesn't label every large directory as "junk." It explains what owns the data, why it's there, whether it can be rebuilt, and what happens if you remove it. It covers AI tool runtimes, local models, dev caches, Docker data, and macOS aerial wallpapers that traditional cleaners miss.

### Features

- **Smart Discovery** — Automatically scans `/Applications` to find all installed apps and their data directories
- **Safety Classification** — Three-tier risk system (SAFE/REVIEW/PROTECTED). PROTECTED data can never be operated on
- **Leftover Detection** — Finds data from uninstalled apps (e.g., Docker removed but `~/.docker` remains)
- **Safe Deletion** — `diskwhy trash` moves to macOS Trash (not `rm`), recoverable in Finder
- **Progress Feedback** — Real-time progress bar during scanning
- **MCP Server** — Can be called directly by Claude Code, Cursor, and other AI tools
- **Compact Report** — Default shows only what matters (66 lines vs 259 in detail mode)

### Install

Requires macOS and Python 3.12+. Install with [uv](https://docs.astral.sh/uv/):

```bash
# One command, no clone needed
uv tool install git+https://github.com/CHik369/diskwhy.git
diskwhy
```

Or run from source (developers):

```bash
git clone https://github.com/CHik369/diskwhy.git
cd diskwhy
uv run diskwhy
```

### Usage

```bash
diskwhy              # Compact summary (recommended)
diskwhy --detail     # Full category tables
diskwhy --deep       # Also scan home for large files
diskwhy trash <ID>   # Move item to Trash (with confirmation)
diskwhy --explain ID # Explain a rule
diskwhy --fresh      # Force full rescan
diskwhy --json       # JSON output for automation
diskwhy serve        # Start MCP server for AI tools
```

### Safety Model

- Hardcoded system path blacklist (`/System`, `/Library`, `/usr`, `/bin`, `/sbin`)
- PROTECTED items can never be trashed
- REVIEW items with owner still installed are rejected
- All "deletions" go to Trash (recoverable)
- Interactive confirmation required before any operation
- No `sudo`, no symlink following, no background processes

### MCP Server

Register in your AI tool's MCP configuration:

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

Available tools: `disk_summary`, `disk_scan`, `disk_explain`, `disk_trash`, `disk_top_cleanup`

### Development

```bash
uv sync --extra dev
uv run pytest
uv run ruff check .
```

### License

MIT

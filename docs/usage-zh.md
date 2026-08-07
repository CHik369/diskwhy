# DiskWhy 使用文档

## 快速开始

### 环境要求

- macOS（不支持 Linux/Windows）
- Python 3.12+
- [uv](https://docs.astral.sh/uv/)（推荐）

### 安装

```bash
# 一键安装，无需 clone（推荐）
uv tool install git+https://github.com/CHik369/diskwhy.git
diskwhy
```

或从源码运行（开发者）：

```bash
git clone https://github.com/CHik369/diskwhy.git
cd diskwhy
uv run diskwhy
```

---

## 命令参考

### `diskwhy`（默认扫描）

运行一次完整扫描，输出精简报告。

```bash
diskwhy
```

输出内容：
1. 磁盘使用进度条
2. 三级分类摘要（可回收 / 需审核 / 受保护）
3. 已安装应用存储 Top 10
4. 已卸载应用残留列表
5. 推荐清理操作（按收益排序）

### `diskwhy --detail`

显示完整的分类详细表格。

```bash
diskwhy --detail
```

适用于需要逐条检查所有条目的场景。

### `diskwhy --deep`

在默认扫描基础上，额外搜索 home 目录下的大文件。

```bash
diskwhy --deep
```

注意：会遍历整个 home 目录，速度较慢。

### `diskwhy trash <RULE_ID>`

将指定规则对应的目录安全移到废纸篓。

```bash
diskwhy trash chrome-cache
diskwhy trash npm-cache
diskwhy trash codex-cache
```

安全检查流程：
1. 验证规则 ID 存在
2. 检查路径是否在系统黑名单中 → 拒绝
3. 检查风险级别是否为 PROTECTED → 拒绝
4. 检查所属应用是否仍安装（REVIEW 级别）→ 拒绝
5. 验证路径在用户目录下（防 symlink 逃逸）
6. 显示路径、大小、说明，要求输入 `y` 确认
7. 通过 macOS NSFileManager 移到废纸篓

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

查看某条规则的详细说明。

```bash
diskwhy --explain chrome-cache
```

输出：
```
Chrome cache (chrome-cache)
Category: Browsers
Risk: SAFE
Recommendation: review
Path: ~/Library/Caches/Google/Chrome
What: Browser response and media cache stored outside Chrome profiles.
Why this rating: Chrome recreates these files; cookies, passwords, and bookmarks are elsewhere.
Can return after manual removal: yes
Prevention: Quit Chrome before making manual changes.
Close before manual changes: Google Chrome
```

### `diskwhy --fresh`

强制全量重扫，忽略缓存。

```bash
diskwhy --fresh
```

### `diskwhy --min-display <SIZE>`

隐藏小于指定大小的条目。

```bash
diskwhy --min-display 100MB   # 只显示大于 100MB 的
diskwhy --min-display 0       # 显示所有（包括 0 字节）
```

默认值：10MB（可在配置文件中修改）。

### `diskwhy --json`

输出 JSON 格式，供其他工具或脚本消费。

```bash
diskwhy --json > scan.json
diskwhy --json | jq '.discovered_apps[] | {name, total_bytes}'
```

### `diskwhy serve`

启动 MCP Server，供 AI 工具（Claude Code、Cursor）调用。

```bash
# 需要先安装 MCP 依赖
uv pip install -e ".[mcp]"
diskwhy serve
```

---

## 配置文件

位置：`~/.config/diskwhy/config.toml`

```toml
[display]
min_size = "10MB"    # 默认隐藏小于此大小的条目
```

优先级：命令行参数 > 配置文件 > 内置默认值

---

## 风险级别说明

### SAFE（绿色）

明确可重建的缓存数据。删除后应用会自动重新生成。

示例：Chrome 缓存、npm 包缓存、Homebrew 下载缓存、.next 构建产物

### REVIEW（黄色）

有下载成本或工作时间成本的数据。需要用户根据自身情况判断。

示例：Codex 运行时（3.4GB，删了会重新下载）、动态壁纸视频（2.4GB）、node_modules（删了要重新 install）

### PROTECTED（红色）

用户数据、配置、凭据。绝对不可删除。

示例：Chrome Profile（含密码/书签）、微信聊天记录、~/.ssh、IDE 配置

---

## MCP Server 集成指南

### 在 Claude Code 中使用

在项目的 `.claude/settings.json` 或全局设置中添加：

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

之后在 Claude Code 中可以直接说：
- "帮我看看磁盘为什么满了" → 调用 `disk_summary`
- "哪些可以安全清理" → 调用 `disk_top_cleanup`
- "chrome-cache 是什么" → 调用 `disk_explain`
- "帮我清理 npm 缓存" → 调用 `disk_trash`

### 可用工具

| Tool | 参数 | 功能 |
|------|------|------|
| `disk_summary` | 无 | 返回磁盘使用摘要（中文） |
| `disk_scan` | 无 | 完整扫描，返回 JSON |
| `disk_explain` | `rule_id: str` | 解释某条规则 |
| `disk_trash` | `rule_id: str, confirm: bool` | 安全清理（confirm 必须为 True） |
| `disk_top_cleanup` | 无 | Top 10 清理建议 |

---

## 常见问题

### 为什么删了文件夹它又出现了？

缓存目录是应用状态的一部分。Chrome、Codex 和 macOS 壁纸服务启动时会立即创建新目录。这是正常行为，不是 bug。

使用 `diskwhy --explain <ID>` 查看是否会重建以及如何防止。

### 为什么"存储空间"数字没有马上变化？

移到废纸篓不会立即释放磁盘空间。需要在 Finder 中清空废纸篓。macOS 设置中的分类显示可能延迟更新。

### 为什么某些条目是 PROTECTED 但标了 LEFTOVER？

比如 `~/.docker` — Docker 已卸载（LEFTOVER），但里面可能有登录凭据和 CLI 配置，所以保持 PROTECTED。LEFTOVER 只表示"应用不在了"，不等于"可以删"。

### 为什么 node_modules 是 REVIEW 而不是 SAFE？

因为删除 node_modules 后，你需要重新运行 `npm install`（需要网络 + 时间）。它不像缓存那样"无感重建"。如果项目长期不用，建议删除以回收空间。

### 如何添加自定义规则？

编辑 `src/diskwhy/data/rules.json`，参考 `docs/rules.md` 中的字段说明。

# 搭配 AAM：单 MCP 入口（快速 UI + Badger 安全工具箱）

[Android Agent Fast MCP (AAM)](https://github.com/0xAmoxicillin/Android-agent-fast-mcp)
是一个面向 Android 模拟器的轻量 MCP 入口：默认 7 个工具（`session` / `device` /
`emulator` / `app` / `ui` / `screen` / `log`），走纯 ADB + 可选无障碍 helper。
它提供一个可选的 `badger` 网关工具：不把 Badger 的 68 个工具平铺进 `tools/list`，
而是让 AI 按需调用 Badger（APK/JADX 分析、源码/设备/流量审计、Frida Hook、MITM 代理、
API 探测、安全报告）。网关**默认关闭**，只有显式配置后才注册为第 8 个工具。

适合这样的场景：

- 希望 AI 客户端只配一个 MCP server，但既要毫秒级 UI 控制，又要 Badger 的安全能力；
- 希望 `tools/list` 保持精简（8 个 / 6.8 KB，而不是 68 个 / 43 KB），降低工具选择成本；
- 在 MuMu 等没有 `uiautomator` 的模拟器上仍需要稳定的 UI 树与快速点击。

## 工作方式

- Agent 日常观察/点击/启动 App 走 AAM 原生工具：`ui.snapshot`（a11y helper 优先）、
  `ui.tap`、`app.launch`、`screen.capture` 等；
- 需要安全能力时调用 `badger` 网关：
  - `badger(action="status")`：连接状态、Badger 版本、工具数、serial 同步状态；
  - `badger(action="list", group="audit")`：精简目录（`apk` / `source` / `audit` /
    `frida` / `traffic` / `automation` / `device` / `other`；默认隐藏 18 个与 AAM
    重复的设备控制工具，`all=true` 或 `group="overlap"` 可列出）；
  - `badger(action="help", tool="apk_analyze")`：完整 JSON schema；
  - `badger(action="call", tool="apk_security_audit", args={"apk_path": "..."})`：
    透传调用，原样保留 `structuredContent` / `isError`。
- **serial 自动同步**：AAM 选中的设备变化时，网关在后续 `badger call` 前自动执行一次
  Badger `select_device`（成功同步后缓存）；
- **懒启动 + 自动恢复**：第一次 `badger` 调用才启动 Badger 子进程；子进程退出后下一次
  `badger` 调用透明重连；`--badger-timeout` 控制单次调用超时并清理整个进程组；
- **质量不变**：经网关调 `apk_security_audit` 与直连 Badger 的 JSON 结果完全一致。

## 配置

### 方式一：stdio 子进程（自包含，推荐无 GUI 场景）

AAM 在首次调用 `badger` 时启动 Badger 的 `--mcp` 子进程（`Badger --mcp --adb ...`）。
`--badger-mcp` 指向 Badger 可执行文件：

- macOS：`/Applications/Badger.app/Contents/MacOS/Badger`
- Windows：`C:\Tools\Badger\Badger.exe`（或 `Badger-vX.Y.Z-win64.exe`）
- 源码运行：包装脚本 `exec python3 /path/to/Badger/main.py "$@"`

```json
{
  "mcpServers": {
    "android-agent-fast-mcp": {
      "command": "/path/to/aam-mcp",
      "args": [
        "--adb", "/opt/homebrew/bin/adb",
        "--a11y-mode", "on",
        "--badger-mcp", "/Applications/Badger.app/Contents/MacOS/Badger"
      ]
    }
  }
}
```

### 方式二：连接正在运行的 Badger GUI MCP HTTP

先在 Badger GUI 的 MCP 页面启动 HTTP 服务（或 `python3 main.py --mcp --http 127.0.0.1:8765`），
然后让 AAM 的网关连接它——**共享 GUI 会话里的设备、代理、Frida、流量状态**：

```json
{
  "mcpServers": {
    "android-agent-fast-mcp": {
      "command": "/path/to/aam-mcp",
      "args": [
        "--adb", "/opt/homebrew/bin/adb",
        "--a11y-mode", "on",
        "--badger-url", "http://127.0.0.1:8765/mcp"
      ]
    }
  }
}
```

- 端口被占用时按 GUI 显示的端口修改 URL；`--badger-url` 与 `--badger-mcp` 同时给出时 URL 优先。
- 也可用环境变量 `BADGER_MCP_BIN` / `BADGER_MCP_URL` 配置；`--badger-timeout` 默认 300
  秒；`--no-badger` 可忽略以上配置强制关闭网关。
- 网关为**显式 opt-in**：未配置时 AAM 保持 7 个工具、不启动 Badger 子进程。

## 实测数据

环境：MuMuPlayer（Android 12，1440×2560），Badger v1.3.8，AAM 通过 stdio 网关调用
Badger（源码模式），完整 MCP `tools/call` 往返：

| 指标 | AAM（启用网关） | 直连 Badger |
|---|---:|---:|
| 冷启动 `initialize`（未调 `badger`，子进程数 0） | 13–33 ms | 727 ms |
| `tools/list` | 8 个 / 6.8 KB | 68 个 / 43 KB |
| `badger(action="list")` 热态 | 2.0–2.9 ms（默认 50 工具 17 KB；`audit` 组 4.5 KB） | — |
| 首次 `badger(status)`（懒启动 Badger + 握手 + 目录） | 478–540 ms | — |
| 热态 `badger(status)` | 0.8–0.9 ms | — |
| 网关透传净开销（`crypto_transform` p50，n=20） | +0.2 ms | — |
| `badger call apk_security_audit` | 26–47 ms，结果与直连同字节 | 17 ms |
| 混合工作流 | `app.launch` 176 ms → `ui.snapshot` 63 元素 → `device_security_audit` 884 ms → `security_checklist` 3.9 ms → `apk_security_audit` 32 ms | — |

AAM 原生 UI 快路径实测（同一台 MuMu，a11y helper）：`ui.snapshot` 热态约 40–70 ms
（MuMu 上 Badger 的 `ui_dump` 因缺少 `uiautomator` 不可用），`ui.tap` 约 5 ms；
网关只增加 1 个工具与约 1.1 KB 的 `tools/list`，AAM 的 7 个原生工具不经过网关。

## 安全边界

- 启用网关会把 Badger 的全套工具能力委托给 AAM 的 MCP 客户端，包括 `adb_shell`、
  本地 APK 文件读取、`app_install`、Frida、代理抓包等；只在**已授权的测试模拟器/设备**上使用。
- AAM 自身的 7 个工具仍保持原有边界（默认只接受模拟器 serial、`app.install` 默认关闭、
  不提供通用 `adb shell`）；需要完整 Badger 能力时才显式启用 `badger` 网关。
- Badger 侧仍需遵守本仓库的安全声明：只测试自有或已获书面授权的应用。

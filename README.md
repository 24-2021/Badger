# Badger

简体中文 · [English](README.en.md) · [Русский](README.ru.md)

**Badger 是一个面向授权 Android App 安全测试的本地实验室**：把 ADB 设备管理、Frida Hook、HTTPS MITM 抓包与加解密、APK/JADX/Native SO 审计、ADBSpy 控制台和 MCP AI 自动化放进同一套桌面工具，GUI 与 MCP 共享设备、流量和 `analysis/` 产物。

**MCP Server Instructions**（连接时随 `initialize` 下发）：

> Android app security lab. Authorized testing only. Call system_status, then pentest_workflow.

客户端连接后先调用 `system_status` 确认 adb、Frida、设备与项目路径可用，再调用 `pentest_workflow` 获取标准授权测试流程。

![Badger 控制台](docs/screenshots/01-control.png)

## 安全声明与授权边界

Badger 仅用于**已获得明确书面授权**的 Android 应用与设备安全测试、教学和研究。

- **禁止未授权使用**：不得用于未授权的渗透、破解、数据窃取、监视、绕过付费/DRM 或违法用途。
- **高权限操作**：包括 Frida 注入、系统/用户 CA 安装、HTTPS 代理抓包、APK 拉取与反编译、UI 控制、Shell 命令、文件操作及设备信息采集；仅在你有权操作的设备上使用。
- **数据默认留在本机**：Badger 不上传抓包、APK、源码或设备数据；你配置的 AI 客户端、上游代理或第三方服务可能外发数据，请自行审查。
- **MCP 无鉴权**：本地服务默认只监听 `127.0.0.1`；不要在未加认证/防火墙的情况下暴露到公网。`adb_shell`、`app_install`、`proxy_start` 等强能力工具只在授权目标上使用。
- **无担保**：设备损坏、数据丢失、服务中断或法律责任由使用者自行承担。发现 Badger 自身漏洞请按 [SECURITY.md](SECURITY.md) 私下报告。

## 解决的痛点

| 常见痛点 | Badger 的做法 |
|---|---|
| 环境搭建散乱：Python、adb、JDK、Android SDK、AVD、frida-server 各装一套 | 一键脚本创建 `.venv` 并安装项目内 JDK 17 / SDK / emulator / API 34 AVD；Windows 另有单文件 exe，内置 adb、frida-server 与 18 个 Hook |
| Frida 注入、Hook 管理和抓包割裂 | 控制台统一管理设备、frida-server 与 Spawn/Attach；内置 18 个 Hook 自动注入/编辑/即时运行；抓包、Logcat、运行日志同屏 |
| HTTPS 抓包与证书配置繁琐 | 内置 MITM 代理 + 一键生成/安装 CA；支持系统信任库与无 root 用户库回退；可导入 Burp/Yakit 证书或转发二级代理 |
| 抓包数据看不懂、解密重放靠手工 | Burp 风格请求/响应、cURL、HAR 导出；自动识别 Base64/hex/gzip/JWT 等编码；AES/DES/3DES/RC4/XOR/RSA 加解密；Frida `crypto` 事件与请求/响应 Body 动态关联 |
| APK 静态分析、脱壳、源码与流量校验反复切工具 | 拉取 APK、jadx 反编译、运行时 DEX 脱壳合并、敏感信息规则扫描（71 条 + 自定义）、Native SO ELF 审计，统一输出 `findings.json` / `report.html` |
| AI MCP 工具面过大、UI 操作慢 | MCP 68 个工具（含 6 个高层编排）分组暴露；可选 [AAM 单入口](#aam-快速-ui-入口可选)，UI 走无障碍 helper 毫秒级快路径，减少 `tools/list` 负担 |
| 证据难复核、步骤会丢失 | GUI 与 MCP 使用同一套状态与输出；捕获记录、扫描结果、HAR、报告落盘；MCP 活动日志写入 `analysis/mcp.log` |

## 环境要求

- Windows 10/11、Linux 或 macOS；Windows 路径与 adb 自动探测最完整
- Python 3.9+（推荐使用一键脚本创建的 `.venv`）
- Android 设备/模拟器已开启 USB 调试；项目自带 Windows `platform-tools/adb.exe`
- JDK 17+（一键脚本在系统 Java 低于 17 时自动下载到 `android-sdk/jdk/`）
- APK 反编译：GUI 可一键下载 JADX 1.5.7 与 JRE 17 到 `tools/`（未安装时仍可执行 APK 拉取与原始字节扫描）
- 可选：Node.js（仅开发时用于 Hook 脚本语法检查）

## 快速开始

### Windows 单文件 exe（推荐体验）

直接下载：[Badger-v1.3.9-win64.exe](https://github.com/24-2021/Badger/releases/download/v1.3.9/Badger-v1.3.9-win64.exe)

```text
SHA256: d36d2383235ba5e1eae7c7e92323e2ea9aea2dd50360e95f81fb4f2fbc4425c7
```

- 双击运行，无需系统 Python；首次启动在 exe 同目录生成 `hook_scripts/`、`platform-tools/`、`analysis/`、`gui_config.json`，不覆盖已有 Hook 或配置。
- 已内置 18 个 Hook、Windows adb 与 frida-server 16.5.6（x86_64 / arm64）；JADX/JRE 体积较大未内置，可在 GUI 内一键下载。
- 支持 `Badger.exe --mcp`、`Badger.exe --setup-android`（`--check`、`--api 34`、`--region CN`、`--proxy` 等）与无 GUI 安装 AVD。

### 源码运行

```bat
:: Windows：安装依赖、项目内 Android 环境和 AVD
install.bat
start_gui.bat
:: 只启动 MCP
start_mcp.bat
```

```bash
# Linux / macOS
bash ./install.sh
bash ./start_gui.sh
```

Windows 常用安装参数：`install.bat --check`（只检查不联网）、`--region CN`（国内镜像）、`--no-avd`（只装 SDK）、`--api 34 --force`、`--proxy http://127.0.0.1:7897`；只修复模拟器环境用 `install_android.bat` / `install_android.sh`。

手动安装（已有 Python 环境时）：

```bash
# Windows
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe main.py

# Linux / macOS
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python main.py
```

已验证依赖组合：PySide6-Essentials 6.7.3、frida 16.5.6、frida-tools 13.x、pytest 8.4.2（仅测试）。

### macOS

- 先安装 adb：`brew install android-platform-tools`；Badger 会自动探测 `/opt/homebrew/bin/adb`、`/usr/local/bin/adb`、`~/Library/Android/sdk/platform-tools/adb` 与 `PATH`。
- 打包 `.app`：

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python scripts/build_mac.py
```

产物为 `dist/Badger.app` 与 `dist/Badger-v<版本>-macos-<arch>.zip`（附 `.sha256`）。`.app` 未签名/公证，首次打开右键「打开」，或执行 `xattr -dr com.apple.quarantine dist/Badger.app`。

- 冻结版把配置、Hook、`analysis/` 与 `tools/` 存到 `~/Library/Application Support/Badger/`；MCP 入口为 `Badger.app/Contents/MacOS/Badger --mcp`。
- JADX/JRE 下载会按当前系统与 CPU（arm64 / x64）选择对应 Adoptium JRE。

## 部署流程

### 1. 准备 adb 与 frida-server

```bash
adb devices                         # 项目内 platform-tools/adb.exe 或 adb 命令
frida --version                     # 应显示 16.5.6 或兼容版本
```

项目根目录的 `adb.cmd` 会转发到 `platform-tools/adb.exe`；`start_gui.bat` / `start_mcp.bat` 会把 `platform-tools` 加入 `PATH`。设备状态必须是 `device`，列表为空只表示当前没有在线设备或 AVD。

frida-server 部署由 GUI/ MCP 自动完成：按设备 ABI 从 `tools/frida-server/` 选择 `frida-server-16.5.6-android-x86_64.xz` 或 `arm64.xz`，解压、推送并启动。模拟器先 `adb root`，真机需要 `su`；无 root 设备请改用 frida-gadget。手动等价命令：

```bash
adb push frida-server /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
adb shell su -c "/data/local/tmp/frida-server &"
```

### 2. 准备模拟器或真机

- **项目内 AVD（推荐）**：`install.bat` / `install.sh` 已创建 `android-sdk/` 与 `android-avd/badger-api34.avd`；GUI 启动时自动检测项目内 emulator，并在 `5554..5682` 中选择空闲端口。AVD 与 system image 不提交 Git。
- **Android Studio AVD**：在「AI 自动化」页填写/检测 `emulator.exe`，刷新 AVD 列表后启动，工具会等待 `sys.boot_completed=1`。
- **第三方模拟器**：在控制台「ADB 地址」填写 `主机:端口` 后连接，或在「AI 自动化」页使用自动探测：

```bash
adb connect 127.0.0.1:16384    # MuMu（端口由 mumu-cli info 决定）
adb connect 127.0.0.1:7555     # MuMu 旧版/转发端口
adb connect 127.0.0.1:5555     # LDPlayer / BlueStacks
adb connect 127.0.0.1:62001    # Nox
```

### 3. 启动 GUI

```bat
start_gui.bat
```

或 `python main.py`（Linux/macOS 用 `bash ./start_gui.sh`）。启动后在控制台确认设备下拉、型号/Android 版本/ABI 与 Frida 连接状态；点击「推送并启动 frida-server」可按需部署服务端。

GUI 主要流程：

1. **控制台**：连接设备，确认 frida-server 运行，选择目标应用，Spawn/Attach 会话。
2. **Hook 脚本**：选择内置或自定义脚本，勾选自动注入，点击注入/卸载/运行；可在脚本编辑器保存或另存为。
3. **API 捕获**：填写端口（默认 8899），点击「开始代理」并安装 CA；强制停止并重启目标 App 后开始捕获。选中记录可查看 Burp 风格请求/响应、复制 cURL、导出 JSON/HAR，或打开「解密 / 解码」。
4. **APK 分析**：按包名拉取 APK，一键安装 JADX/JRE 并反编译；存在 `dex_dump/` 时勾选「反编译脱壳 DEX」合并源码；查看命中规则、保存反编译源码、生成 HTML/JSON 报告。
5. **ADBSpy**：原生设备控制台，提供命令终端、交互式 PTY、文件浏览/编辑/上传下载/删除，不启动 HTTP 或浏览器。
6. **Logcat / 运行日志**：按 PID、Tag、文本、级别过滤，导出证据；MCP 活动日志显示在「MCP 日志」中。

### 4. 部署并接入 MCP

先做最小自检：

```bat
.venv\Scripts\python.exe mcp_server.py --version
:: 预期：Badger MCP 1.3.9
.venv\Scripts\python.exe mcp_server.py --cli --tool system_status --json
```

选择传输方式：

| 场景 | 传输 | 启动/配置 |
|---|---|---|
| 单客户端（Claude Desktop 等） | stdio | 客户端直接拉起 `.venv` 中的 Python 与 `mcp_server.py` |
| 本机多客户端共享 | Streamable HTTP | `start_mcp.bat --http 127.0.0.1:8765`，客户端填 `http://127.0.0.1:8765/mcp` |
| 跨机器 | HTTP + SSH 隧道 | 服务端保持回环绑定；`ssh -N -L 8765:127.0.0.1:8765 user@server` |
| 仅支持 SSE 的旧客户端 | SSE | `http://127.0.0.1:8765/sse` |

MCP 默认端口 `8765`，被占用时 GUI 会自动选择 `8766..8795`，以界面显示的实际 URL 为准。完整端点与各客户端配置见 [docs/mcp-config.md](docs/mcp-config.md)。

## MCP 使用方法

`mcp_server.py` 不依赖额外 MCP SDK，协议版本 `2024-11-05`，暴露 **68 个工具**，支持 stdio、Streamable HTTP（`/mcp`）与 SSE（`/sse`）。

**Server Instructions**：

> Android app security lab. Authorized testing only. Call system_status, then pentest_workflow.

连接后的推荐顺序：`system_status` → `pentest_workflow` → 按任务调用工具或 `auto_*` 高层编排。`system_status` 用于确认 `adb_online`、`frida_version`、`devices` 与 `adb_error`；`pentest_workflow` 返回从设备准备到报告归档的完整提示流程。

### 客户端配置

通用 `mcpServers` 结构（Claude Desktop、Cursor、Cline 通用；Windows 路径用正斜杠，`command` 只放 exe）：

```json
{
  "mcpServers": {
    "badger": {
      "command": "C:/path/to/Badger/.venv/Scripts/python.exe",
      "args": ["C:/path/to/Badger/mcp_server.py"],
      "env": { "PYTHONIOENCODING": "utf-8" }
    }
  }
}
```

- Claude Desktop：Windows `%APPDATA%\Claude\claude_desktop_config.json`；macOS `~/Library/Application Support/Claude/claude_desktop_config.json`。修改后彻底退出并重启客户端。
- Cursor：项目 `.cursor/mcp.json` 或全局 `~/.cursor/mcp.json`；HTTP 模式用 `{"mcpServers":{"badger":{"url":"http://127.0.0.1:8765/mcp"}}}`。
- Cline：VS Code 侧栏 **MCP Servers → Installed → Configure MCP Servers**，合并上面的 JSON；远程服务填 `/mcp` 或 `/sse` 的完整 URL。
- VS Code 原生 MCP（`.vscode/mcp.json`，顶层键是 `servers`）：

```json
{
  "servers": {
    "badger": {
      "type": "stdio",
      "command": "C:/path/to/Badger/.venv/Scripts/python.exe",
      "args": ["C:/path/to/Badger/mcp_server.py"]
    }
  }
}
```

HTTP 手动启动与健康检查：

```bat
start_mcp.bat --http 127.0.0.1:8765
curl -s http://127.0.0.1:8765/health
:: 预期：{"ok":true,"server":"Badger","version":"1.3.9","protocol":"2024-11-05","transport":"http","tools":68}
```

stdio/HTTP 往返验证：

```bash
# Linux / macOS；Windows 把 python3 换为 .venv\Scripts\python.exe
python3 main.py --cli --tool system_status --json
python3 main.py --cli --url http://127.0.0.1:8765/mcp --tool system_status --json
printf 'call system_status\nquit\n' | python3 main.py --cli --url http://127.0.0.1:8765/mcp
```

`/mcp` 用 Streamable HTTP；`/sse` 只用于旧客户端；同一个 URL 不要混用两种传输。服务端默认只监听回环地址，浏览器跨域只接受本机来源；仅可信局域网且加了防火墙限制时才使用 `--http 0.0.0.0:8765`（无认证，禁止映射公网）。

### MCP 工具地图（68 个）

| 分组 | 工具 |
|---|---|
| 环境 | `system_status`、`adb_devices`、`select_device`、`adb_connect`、`adb_shell` |
| 自动化编排 | `auto_device`、`auto_reverse`、`auto_capture`、`auto_hook`、`auto_api_recon`、`auto_app_pentest` |
| 模拟器 | `emulator_list`、`emulator_start`、`emulator_wait`、`emulator_stop` |
| 应用 | `app_list`、`app_details`、`app_install`、`app_launch`、`app_stop` |
| Frida | `hooks_list`、`hook_generate`、`frida_server_start`、`frida_session_start`、`frida_script_load`、`frida_session_stop` |
| 捕获 / 流量 / 发包 | `capture_start`、`capture_poll`、`capture_stop`、`traffic_search`、`traffic_get`、`http_send`、`http_replay` |
| 代理 | `proxy_start`、`proxy_stop`、`proxy_status`、`proxy_endpoints`、`proxy_export_har` |
| 服务端 API | `api_surface`、`api_scan` |
| 日志 | `logcat_start`、`logcat_poll`、`logcat_stop` |
| APK / 源码 | `apk_pull`、`apk_analyze`、`apk_decompile`、`analysis_packages`、`analysis_files`、`analysis_read`、`analysis_search`、`analysis_findings` |
| 加密与安全审计 | `crypto_analyze`、`crypto_transform`、`security_checklist`、`apk_security_audit`、`source_security_audit`、`device_security_audit`、`traffic_security_audit`、`security_report` |
| ADBSpy / UI / 提示 | `adbspy_start`、`adbspy_stop`、`adbspy_status`、`ui_dump`、`ui_tap`、`ui_text`、`ui_swipe`、`screen_capture`、`pentest_workflow` |

`capture_poll` / `logcat_poll` 用游标分页：把上次返回的 `cursor` 作为下一次 `after`。

### 高层编排与标准流程

| 工具 | 一次完成 |
|---|---|
| `auto_device` | 启动/选择 AVD 或 adb 设备，安装 APK，启动应用 |
| `auto_reverse` | 拉取/反编译 APK，扫描敏感信息，APK/源码审计，生成 Hook |
| `auto_capture` | 启动代理/SSL 绕过，采集流量，端点清点，HAR 导出，流量审计 |
| `auto_hook` | 按场景生成并加载 Hook；已有同包 Frida 会话时直接注入 |
| `auto_api_recon` | 合并源码与已捕获流量，提取 Web API/URL/JS 并做静态审计，写 agent handoff |
| `auto_app_pentest` | 证书/代理 + 有界 UI 点击 + 抓包归因 + API/JS 清点 + 可选 `api_scan` + HAR |

`scan` 默认关闭，只有显式开启才会对已捕获端点主动发包；主动探测会写入 `analysis/<包名>/server_findings.json`。

标准 AI 工作流：

```text
system_status → adb_devices
→ emulator_start / adb_connect
→ app_install → app_launch
→ capture_start → 操作 App 或 ui_dump / ui_tap
→ capture_poll / logcat_poll
→ traffic_search → traffic_get
→ crypto_analyze / crypto_transform
→ http_replay 或 http_send 验证
→ api_surface → api_scan（按需）
→ apk_pull / apk_analyze / apk_decompile
→ analysis_* 审计源码
→ hook_generate → frida_script_load
→ apk_security_audit / source_security_audit / device_security_audit / traffic_security_audit
→ security_checklist → security_report(include_server=true)
→ capture_stop / logcat_stop
```

### 调用示例

```bash
# 1) initialize（完整握手的首包）
curl -s -X POST http://127.0.0.1:8765/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  --data-binary '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"curl","version":"1.0"}}}'

# 2) 调用工具；后续把 name/arguments 换成 capture_start、capture_poll 等
curl -s -X POST http://127.0.0.1:8765/mcp \
  -H "Content-Type: application/json" \
  --data-binary '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"system_status","arguments":{}}}'
```

`http_send` / `http_replay` 由主机侧发包并记录到捕获表；`http_replay` 默认按 `id` 保留原始头（可覆盖/删除），`set_headers` 支持 JSON 对象。需要模拟 App 签名逻辑时优先用 `http_replay`，不要把主机直发结果误当作 App 自身行为。

### 验证与故障排查

```bash
# stdio 自检
start_mcp.bat --version
.venv\Scripts\python.exe mcp_server.py --cli --tool system_status --json
# HTTP 健康检查
curl -s http://127.0.0.1:8765/health
```

| 现象 | 处理 |
|---|---|
| 工具未出现或少于 68 个 | 检查 JSON 语法与顶层键（`mcpServers` / VS Code `servers`）；彻底重启客户端；确认版本 `1.3.9` |
| `ModuleNotFoundError` | `command` 写成 `.venv` 里的绝对路径 Python，不要用系统 `python`/`py` |
| 路径含空格启动失败 | `command` 只写 exe，脚本放 `args` 数组；JSON 内路径用 `/`，值内不要额外加引号 |
| HTTP `Connection refused` | 先点 GUI「一键启动 MCP」或运行 `start_mcp.bat --http 127.0.0.1:8765`，按界面实际端口配置 |
| HTTP 403 / 404 | 403 多为非回环 `Origin` 或未开启局域网访问；404 检查是否混用 `/mcp` 与 `/sse` |
| 设备为空 / frida 未运行 | 先 `adb devices`、确认授权USB调试；模拟器 `adb root`，真机 `su`；检查 `system_status` 的 `adb_error` |

MCP 活动日志在 `analysis/mcp.log`，HTTP 子进程 stderr 在 `analysis/mcp_server.log`，超 4 MiB 自动只保留最后 512 KiB。

## AAM 快速 UI 入口（可选）

[Android Agent Fast MCP (AAM)](https://github.com/0xAmoxicillin/Android-agent-fast-mcp) 可作为统一 MCP 入口：AAM 负责毫秒级的 `device/ui/screen/app` 控制（7 个工具），通过可选的 `badger` 网关按需调用 Badger 的 68 个工具（`--badger-mcp` 懒启动子进程，或 `--badger-url` 连接正在运行的 Badger HTTP 服务）。

- Agent 日常观察/点击走 AAM 原生 `ui.snapshot` / `ui.tap` / `app.launch`；需要安全能力时调用 `badger` 网关。
- `tools/list` 仍是 8 个工具 / 约 6.8 KB（Badger 直连 68 个 / 43 KB），降低模型工具选择成本。
- AAM 自动同步选中的设备 serial；首次 `badger call` 才懒启动 Badger，热态透传净开销约 +0.2 ms；`apk_security_audit` 结果与直连一致。
- **MuMu UI 快路径**：可选无障碍 helper（`com.aam.helper`）在 MuMu 等无 `uiautomator` 的模拟器上提供稳定 UI 树与手势；helper 热态下 `ui.snapshot mode=tree` 约几十毫秒（文档记录约 33 ms），`ui.tap` 约 5 ms；不可用时自动回退 `uiautomator` / 截图。
- 部署 helper：按 `tools/a11y-helper/README.md` 执行 `tools/a11y-helper/build.sh` 生成 `bin/aam-a11y-helper.apk`（需 Android SDK build-tools、platform `android.jar`、JDK 11+ 与 `~/.android/debug.keystore`）；再运行 `aam-helper setup --adb <adb> --serial <模拟器>` 安装并启用（或首次询问时启用），启动 AAM 时可加 `--a11y-mode on --a11y-port 27183`，配置保存在 `~/.aam/config.json`。用 `session.status` 确认 `a11y_configured=true`、`a11y_connected=true`、`last_tree_source="a11y"`。

**贡献者归属**：AAM 快速 UI 优化及单 MCP 网关接入方案由 [0xAmoxicillin](https://github.com/0xAmoxicillin) 提出并推动，相关接入文档与数据见 [docs/aam-gateway.md](docs/aam-gateway.md)。

## 详细用法

### API 捕获、证书与加解密

- GUI「API 捕获」页选择端口（默认 8899）点击「开始代理」；首次运行生成 `analysis/proxy/badger-ca.pem/.cer`，自动执行 `adb reverse` 并设置设备全局代理。
- 需要代理 Frida/系统流量时，代理启动会按授权选项推送 CA，并在有 root 时临时挂载系统信任库；安装 CA 后必须**强制停止并重启目标 App**（Chrome 同样需要）。
- 没有 root 时写入用户 CA（Android 14+ 可能仍不信任，可用 Frida `universal_ssl_bypass.js` 辅助）。也可在「证书安装」页导入 Burp/Yakit 证书，每次重建信任库会与代理 CA 合并；停止代理只卸载代理 CA，手动证书保留。
- 「二级代理」可选转发到 Burp/Yakit：HTTP 使用 absolute-form 请求行，HTTPS 先 `CONNECT`，上游通常二次 MITM，Badger 不校验上游这一跳。
- 捕获记录支持表格筛选、Burp 风格详情、cURL、JSON/HAR 导出；`proxy_endpoints` 按 host+path 聚合。`/health` 与 `/mcp` 的端口以 GUI 显示为准。
- 「解密 / 解码」支持自动识别 Base64/hex/URL/gzip/zlib/JWT/JSON/表单高熵字段；支持 AES（CBC/ECB/CTR/CFB/OFB/GCM）、DES/3DES、RC4、XOR、RSA 加解密；密钥/IV 可手动输入或从 `crypto_trace.js` 的 `crypto` 事件填入。动态加密关联会把事件 key/IV/tag 与请求响应 Body 做字节级匹配，支持修改明文后按原算法重新加密并重放。

### APK 分析、脱壳与报告

- 按包名拉取 base/split APK，支持 jadx 反编译与源码保存（`<包名>-sources/sources`、`resources`）。
- `dex_dump.js` 记录 `DexClassLoader` / `InMemoryDexClassLoader` 并扫描内存 DEX，保存到 `analysis/<包名>/dex_dump/`；APK 分析页可一键「反编译脱壳 DEX」，同名类以脱壳版本覆盖，资源/Manifest 仍只信任 base APK。
- 内置 71 条规则覆盖云 AK/SK、各类 Token、私钥、数据库连接串、JWT、身份证、银行卡（Luhn）、护照、IMEI、MAC、手机号、URL/IP/内网地址等；支持根目录 `patterns.json` 自定义规则：

```json
{
  "内部 API 域名": {
    "regex": "https://api\\.internal\\.example\\.com[^\\s\"']*",
    "severity": "high",
    "description": "内部 API 地址"
  }
}
```

- Native SO 静态分析解析 ELF 导入导出、JNI 入口、反调试特征、NX/RELRO/栈保护/FORTIFY/RWX 与关键字符串，输出 `native_audit.json`；不执行 SO，也不依赖 Ghidra/IDA。
- 审计结果写入 `analysis/<包名>/findings.json`、`report.html`，聚合报告写入 `security_report.md/.json`。静态扫描只是调查线索，不替代人工验证。

### ADBSpy 原生设备控制台

- 「ADBSpy」页面直接调用本机 adb，不启动 HTTP、不跳转浏览器；设备下拉与「控制台」同步。
- 命令终端：一次性 `adb shell` 流式输出，结束附带退出码。
- 交互式终端：通过 `shell,v2,pty:` 建立原生 PTY，支持方向键、历史、Tab、Ctrl+C/D/Z、粘贴、ANSI 颜色、复制粘贴与窗口缩放同步。
- 文件管理：默认 `/sdcard`，支持进入目录、上传/下载、新建文件夹、重命名、删除；文本编辑上限 2 MiB，拒绝二进制与非 UTF-8；删除前二次确认并拒绝 `/`、`/system`、`/data` 等受保护根路径。
- MCP 的 `adbspy_start/stop/status` 提供独立 loopback HTTP/WebSocket 控制台，监听 `127.0.0.1` 随机端口，一次性 token 换 `HttpOnly; SameSite=Strict` Cookie。

### 内置 Hook 脚本（18 个）

| 分类 | 脚本与用途 |
|---|---|
| TLS / 网络 | `universal_ssl_bypass.js`（常见 TrustManager/OkHttp/WebView/OpenSSL 绕过）、`ssl_plaintext.js`（BoringSSL/Flutter/Cronet 明文）、`http_trace.js`（OkHttp/HttpURLConnection）、`native_io.js`（libc 文件/连接目标） |
| 反检测 | `anti_emulator.js`、`emulator_abi.js`（x86_64 上伪装 `e_machine`，辅助 SecNeo 壳选 ABI）、`root_bypass.js`、`anti_debug.js`、`frida_bypass.js`（实验性） |
| 数据 / 存储 | `java_file_io.js`、`sharedprefs_trace.js`、`sqlite_trace.js`、`webview_debug.js`、`intent_trace.js` |
| 加解密 | `crypto_trace.js`（Cipher/MessageDigest/Mac/Base64）、`native_crypto_trace.js`（实验性 BoringSSL/OpenSSL AES/EVP） |
| 逆向 / 脱壳 | `dex_dump.js`（运行时 DEX 导出）、`obfuscation_trace.js`（类加载/反射/动态代理线索） |

自定义脚本放入 `hook_scripts/` 即可出现在列表；`hook_generate` 生成的脚本放在 `hook_scripts/generated/`，不会覆盖内置脚本，默认不提交 Git。反模拟器/Root 脚本只影响设备本地检测，无法绕过服务端 Play Integrity/SafetyNet。

### 输出结构

```text
analysis/<package>/
├── apk/                  # 拉取的 base/split APK
├── jadx/                 # jadx 反编译结果与源码
├── jadx_dex/             # 脱壳 DEX 的中间反编译结果
├── dex_dump/             # dex_dump.js 导出的运行时 DEX
├── findings.json         # 规则与审计结构化结果
├── native_audit.json     # Native SO ELF 审计结果
├── server_findings.json  # api_scan 服务端探测结果（带 package）
├── security_report.md    # 聚合安全报告
├── security_report.json
└── report.html           # 可浏览报告

hook_scripts/generated/   # hook_generate 输出（默认 gitignore）
```

MCP 与模拟器日志也写入 `analysis/`（`mcp.log`、`mcp_server.log`、`emulator.log`）。

### 项目结构（核心）

```text
Badger/
├── main.py               # GUI 入口
├── mcp_server.py         # MCP stdio/HTTP/SSE 入口
├── gui.py                # 主窗口与 12 个页面
├── install.bat/.sh       # 一键依赖 + 项目内 Android SDK/AVD
├── install_android.*     # 只安装/修复项目内 Android 环境
├── start_gui.* / start_mcp.*
├── adb.cmd               # 项目内 adb 包装器
├── hook_scripts/         # 18 个内置 Frida Hook
├── platform-tools/       # 项目自带 Windows adb
├── tools/frida-server/   # frida-server 16.5.6 x86_64/arm64
├── docs/                 # aam-gateway.md、mcp-config.md、screenshots/
├── adbspy_static/        # ADBSpy MCP/HTTP 前端
├── skills/               # 客户端安全测试工作流与判定
├── src/                  # 核心实现（见各模块说明）
│   ├── adb.py / adbspy.py
│   ├── api_proxy.py / pure_x509.py
│   ├── apk_analysis.py / jadx_setup.py
│   ├── security_audit.py / server_audit.py
│   ├── frida_manager.py / hook_gen.py
│   ├── mcp_server.py / mcp_cli.py / mcp_log.py
│   ├── automation.py / auto_ops.py
│   └── emulator.py / mumu.py / android_setup.py
├── tests/                # 单元、MCP 与 GUI 冒烟测试
├── android-sdk/          # 一键安装生成（gitignore）
├── android-avd/          # 一键安装生成（gitignore）
└── analysis/             # 默认输出（gitignore）
```

## 测试

```bash
.venv\Scripts\python.exe -m pytest -q
```

GUI 冒烟测试不需要显示器：

```bash
QT_QPA_PLATFORM=offscreen .venv\Scripts\python.exe -m pytest tests/test_gui_smoke.py -q
```

测试覆盖 ADB/Frida、APK 规则扫描与报告、Hook 生成、MCP stdio/HTTP JSON-RPC、API 探测、ADBSpy 鉴权、加解密、证书与信任库、模拟器发现、安装脚本及 12 页 GUI 构建。

## 已知限制

- SSL Pinning 绕过只覆盖常见 Java/OkHttp/OpenSSL 路径；Native 自定义固定、双向认证或服务端校验无效。
- APK 静态分析是正则 + 结构扫描，存在误报/漏报；APK 拉取和扫描不覆盖服务端下发代码、VMP、加固壳的完整运行时逻辑。
- Native SO 分析只解析 ELF 结构与字符串/符号，不做反编译或执行；动态注册 JNI、自定义链接器、运行时解密字符串可能无法覆盖。
- `dex_dump.js` 只能拿到内存中结构完整的 DEX；VMP/Native 自解密/分片加密可能拿不到完整代码。脱壳与 `obfuscation_trace.js` 脚本可能改变启动行为或触发加固检测，仅在授权应用上手动注入。
- jadx 反编译大 APK 可能较慢；取消只在扫描阶段立即生效，无法中断已启动的 jadx 子进程。
- `Attach` 依赖目标进程允许 ptrace；应用反调试可能导致附加失败，建议改用 Spawn。
- 仓库不提交 Android 系统镜像；x86_64 AVD 需要 BIOS 开启虚拟化；真机需解锁并授权 USB 调试，模拟器部署 frida-server 需 `adb root`，真机需 `su`。
- 服务端探测只覆盖已捕获的端点，`unauth`/`idor` 等属于响应差异初筛，业务影响与资源归属需人工确认；主动探测可能被 WAF/风控记录，务必在授权范围内设置请求预算。
- `hook_generate` 基于正则定位源码，混淆后的类名、Kotlin 内联、Native 自实现算法可能定位不到；生成脚本需人工核对后再注入。
- 动态加密关联只能使用已捕获的事件字节、key/IV；服务端下发算法、白盒密码、硬件 Keystore、随机 IV 未记录等情况可能无法匹配或解密。自动解密结果只是线索，重放前确认授权与服务端校验（签名、时间戳、nonce、防重放）。
- MCP HTTP 服务没有认证，只应绑定回环地址或可信网络；强能力工具（`adb_shell`、`app_install`、`proxy_start`）不提供权限沙箱。

## 贡献者

- [24-2021](https://github.com/24-2021)：项目作者，Android 实验室、Frida 集成、GUI、MCP、APK/源码/流量审计与报告。
- [0xAmoxicillin](https://github.com/0xAmoxicillin)（累计 29 个提交）：
  - **AAM 快速 UI 优化提出与实现**：提出 Android Agent Fast MCP (AAM) 单入口/可选 `badger` 网关方案，引入可选无障碍 helper（`com.aam.helper`）在 MuMu 等无 `uiautomator` 模拟器上提供毫秒级 UI 树与点击（热态 tree 约几十毫秒、tap 约 5 ms），并补充 [docs/aam-gateway.md](docs/aam-gateway.md) 接入文档与实测数据。
  - **macOS 构建支持**：`.app` 打包、Homebrew adb 探测、按平台与 CPU 下载 JRE、macOS MCP 入口说明。
  - **安全加固与稳定性**：ADBSpy/终端/爬虫/Hook 扫描修复、ADB 与 launcher Activity 精确校验、HAR/报告输出路径限制、MCP HTTP `Host`/`Origin` 与请求体上限、jadx/JRE 下载校验与归档安全、CA 私钥 `0600` 权限等。
  - **规则与修复**：扩充云 AK/SK、服务 Token、Webhook、银行卡、护照、IMEI、MAC 等规则并降低占位符/日志/表达式误报；修复 MCP 源码读取、代理、证书解码等问题。

## 参考项目与资料

- [Frida](https://github.com/frida/frida)、[frida-tools](https://github.com/frida/frida-tools)、[Frida CodeShare](https://codeshare.frida.re/)
- [Android Platform Tools](https://developer.android.com/tools/releases/platform-tools)、[jadx](https://github.com/skylot/jadx)、[PySide6](https://doc.qt.io/qtforpython-6/)
- [Model Context Protocol](https://modelcontextprotocol.io/)
- [Android Agent Fast MCP (AAM)](https://github.com/0xAmoxicillin/Android-agent-fast-mcp)
- [Spade-sec/First](https://github.com/Spade-sec/First)、[24-2021/24adbspy](https://github.com/24-2021/24adbspy)

## 更新记录

- **v1.3.9**：合并 PR #4（ADBSpy/终端/Hook 扫描/路径穿越/抓包稳定性修复）、PR #5（规则扩至 71 条并收敛误报）、PR #6（AAM 单 MCP 网关接入文档）；Windows 单文件 exe 重新构建。
- 更早版本：https://github.com/24-2021/Badger/releases

## 许可证

Badger 以 [MIT License](LICENSE) 开源。仅限已获得明确授权的安全测试、教学与研究。

## Star 统计

[![GitHub stars](https://img.shields.io/github/stars/24-2021/Badger?style=social)](https://github.com/24-2021/Badger/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/24-2021/Badger?style=social)](https://github.com/24-2021/Badger/network/members)

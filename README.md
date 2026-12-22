# Badger

简体中文 · [English](README.en.md) · [Русский](README.ru.md)

Badger 是一款面向 Android App 的安全调试桌面工具，集成 ADB 设备管理、Frida Hook、HTTPS 抓包与加解密、APK/源码/Native 分析、ADBSpy、Logcat 和 MCP AI 自动化。GUI 与 MCP 共用同一套设备、会话、抓包记录和输出目录。

> 仅用于已获得明确授权的安全测试、教学与研究。

## 安全声明与授权边界

Badger 仅用于**已获得明确书面授权**的 Android 应用与设备安全测试、教学和研究。

- **禁止未授权使用**：不得用于未授权的渗透测试、破解、数据窃取、监视、绕过付费/DRM 或任何违法用途。
- **高权限操作**：工具会执行 Frida 注入、系统/用户证书安装、HTTPS 代理抓包、APK 拉取与反编译、UI 控制、Shell 命令、文件上传/下载/删除及设备信息采集。仅在你有权操作的设备上使用。
- **数据默认留在本机**：MCP 与 ADBSpy 默认只绑定回环地址，Badger 不上传抓包、APK、源码或设备数据；你配置的 AI 客户端、上游代理或第三方服务可能外发数据，请自行审查。
- **无担保**：因使用本工具造成的设备损坏、数据丢失、服务中断或法律责任由使用者承担。
- **漏洞报告**：发现 Badger 自身的安全问题，请按 [SECURITY.md](SECURITY.md) 私下报告，不要公开可直接利用的细节。

## 功能

- **控制台与设备**：ADB 路径自动检测或手动填写、主动连接 ADB（主机:端口）、设备与模拟器管理、Frida 会话、frida-server 状态与一键部署、PID/前台 Activity、Logcat。
- **应用与证书**：第三方/系统应用列表、版本、首次安装/最近更新时间、APK 路径、筛选、启动/停止、复制包名；导入 Burp/Yakit 证书并安装到 Android 信任库，无 root 时回退用户证书库。
- **Hook 与脚本**：18 个内置 Frida 脚本，按 TLS、反检测、网络、数据、组件、逆向分类；支持自动注入、即时注入、卸载和脚本编辑，也可根据反编译源码生成 Hook。
- **API 捕获与解密**：捕获 OkHttp/HttpURLConnection 请求；内置无第三方依赖的 HTTP/HTTPS MITM 代理，支持 `adb reverse`、全局代理、CA 安装、Burp 风格请求/响应查看、cURL、JSON/HAR 导出，以及可选 Burp/Yakit 二级代理。
- **解密 / 解码**：自动识别 Base64/hex/URL/gzip/zlib/JWT 与高熵字段；支持 AES、DES/3DES、RC4、XOR、RSA 加解密，并可把 Frida 捕获的 crypto 事件与请求/响应 Body 动态关联。
- **APK 与源码分析**：拉取 base/split APK、jadx 反编译、71 条内置敏感信息规则与自定义规则、`findings.json`/`report.html`；支持运行时脱壳 DEX 的反编译合并，以及 Native SO ELF 静态分析。
- **安全审计**：内置 Android 客户端安全检查清单（2.1–2.10），支持 APK、源码、设备和流量审计，并汇总为 `security_report.md` / `.json`。
- **服务端 API 初筛**：从已捕获流量聚合端点与参数，支持去鉴权、IDOR、CORS、HTTP 方法和错误泄露初筛，结果可并入安全报告。
- **ADBSpy 设备控制台**：原生页面提供 ADB 命令终端、交互式 PTY 终端和文件管理；MCP 另提供独立的回环 HTTP/WebSocket 控制台。
- **模拟器**：项目内一键安装并启动 AVD，支持 MuMu（动态端口）、LDPlayer、Nox、BlueStacks 等常见模拟器连接。
- **MCP / AI 自动化**：`mcp_server.py` 提供 **68 个 MCP 工具**，支持 stdio 与 HTTP/SSE，并通过高层编排工具串联设备、逆向、抓包、Hook 和服务端安全审计。
- **界面与日志**：中文 / English / Русский 界面切换、深色/浅色主题、统一运行日志、MCP 活动日志。

## 工作流程

Badger 把一次授权测试拆成“设备准备 → 动态取证 → 请求验证 → 静态补证 → 报告归档”五个阶段，GUI 与 MCP 共用同一套环境和产物。

```mermaid
flowchart TD
    A[启动 Badger：连接设备或启动 AVD] --> B[部署 frida-server，选择目标应用]
    B --> C[选择 Hook 脚本并建立 Spawn / Attach 会话]
    C --> D[操作 App 或 UI 自动化触发行为]
    D --> E[API 捕获：筛选、解密、改包重放]
    D --> F[APK 分析：拉取、jadx 反编译、脱壳]
    E --> G[服务端 API 初筛]
    F --> H[源码 / Native SO 审计与 Hook 生成]
    E --> I[安全审计与报告]
    G --> I
    H --> I
    I --> J[导出证据，停止代理与会话]
```

核心原则：先抓真实流量，再补静态代码证据，最后合并为可复核报告。抓包记录默认只保存在内存（最多 5,000 条），需要长期留证时先导出 HAR/JSON 或生成安全报告。GUI 适合手工探索，MCP 适合让 AI 客户端按同一链路调用；具体操作见「启动 GUI」。

## 环境要求

- Windows 10/11、Linux 或 macOS；Windows 路径与 adb 自动探测最完整
- Python 3.9+
- 项目内已附带 Windows `platform-tools/adb.exe`，也可以使用系统 adb
- Android 设备已开启 USB 调试；或准备好 Android 模拟器
- AVD 可用项目内一键安装（推荐），也可复用 Android Studio 的 emulator + system image；仓库不提交系统镜像
- APK 反编译：可在 GUI 内一键下载 JADX 1.5.7 与 JRE 17 到 `tools/`，无需系统 Java 11+
- 可选：Node.js（仅开发时用于 `node --check` 校验 Hook 脚本）

## Windows 单文件 exe（可选）

不想安装 Python/SDK 时，直接下载：

[Badger-v1.3.9-win64.exe](https://github.com/24-2021/Badger/releases/download/v1.3.9/Badger-v1.3.9-win64.exe)

```text
SHA256: d36d2383235ba5e1eae7c7e92323e2ea9aea2dd50360e95f81fb4f2fbc4425c7
```

- 双击运行，无需系统 Python；首次启动在 exe 同目录生成 `hook_scripts/`、`platform-tools/`、`analysis/` 与 `gui_config.json`，不覆盖已有 Hook 或配置。
- 已内置 18 个 Hook、Windows adb 与 frida-server 16.5.6（x86_64 / arm64）；JADX/JRE 可在 GUI 内一键下载到 exe 同目录的 `tools/`。
- 支持 `Badger.exe --mcp` 作为 MCP 入口，也支持 `Badger.exe --setup-android` 无界面安装 Android 环境（可加 `--check`、`--api 34`、`--region CN`、`--proxy` 等参数）。
- `start_gui.bat`、`.venv\Scripts\python.exe main.py` 和 `python mcp_server.py` 仍然可用；exe 只是同一套源码的打包产物，配置、Hook 与 `analysis/` 布局一致。

## macOS 版本（源码运行 / 打包 .app）

- 系统要求：macOS 11+，Apple Silicon 或 Intel，Python 3.9+。
- adb：先执行 `brew install android-platform-tools`；Badger 会自动探测 `/opt/homebrew/bin/adb`、`/usr/local/bin/adb`、`~/Library/Android/sdk/platform-tools/adb` 与 `PATH`。
- 源码启动：`bash ./install.sh` 创建 `.venv` 并安装依赖，之后运行 `./start_gui.sh`。
- 打包 `.app`：

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python scripts/build_mac.py
```

  产物位于 `dist/Badger.app` 与 `dist/Badger-v<版本>-macos-<arch>.zip`（附 `.sha256`）。`.app` 未做代码签名与公证，首次打开请右键「打开」，或执行 `xattr -dr com.apple.quarantine dist/Badger.app`。
- 冻结版的配置、Hook、`analysis/` 与 `tools/` 存放在 `~/Library/Application Support/Badger/`，不写入 `.app` 内部。
- `Badger.app/Contents/MacOS/Badger --mcp` 可作为 MCP stdio/HTTP 入口，GUI 的「AI 自动化」页会据此生成客户端配置。

## 安装

### 一键安装（推荐）

Windows 双击 `install.bat`，或在终端运行：

```bat
install.bat
```

Linux / macOS：

```bash
bash ./install.sh
```

默认会创建 `.venv`、安装依赖，并下载**项目内**的 JDK 17、Android SDK、emulator 与 `system-images;android-34;google_apis;x86_64`，最后创建 `badger-api34` 到 `android-avd/`。`android-sdk/` 与 `android-avd/` 不提交到 Git；首次下载约 2–4 GB。

脚本会按公网地区选择下载源（国内镜像与官方源自动回退），常用参数：

```bat
install.bat --check                 :: 只检查本地环境，不联网、不装依赖
install.bat --region CN             :: 强制使用国内镜像
install.bat --no-avd                :: 只装 SDK，不建 AVD
install.bat --api 34 --force        :: 指定 API / 强制重装
install.bat --proxy http://127.0.0.1:7897
```

只安装或修复模拟器环境（不重装 Python 依赖）：

```bat
install_android.bat --check
install_android.bat --region CN
install_android.bat
```

Linux / macOS 使用 `install_android.sh`。

### 手动安装

```bat
cd C:\path\to\Badger
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

项目自带 `platform-tools/adb.exe`、`adb.cmd` 以及 `tools/frida-server/` 下的 frida-server 资产。JADX 与 JRE 17 可在 GUI 中下载到 `tools/`；也可以运行 `python -c "from src.jadx_setup import install; install(log=print)"`（使用项目 `.venv` 的 Python）。

## 准备 adb 与 frida-server

1. 在项目根目录执行 `adb.cmd devices` 或 `platform-tools\adb.exe devices`，确认设备状态为 `device`。列表为空通常只是没有启动真机或模拟器，不代表 adb 不可用。
2. 使用启动脚本（`start_gui.bat` / `start_gui.sh` / `start_mcp.bat` / `start_mcp.sh`）启动时，会自动把 `platform-tools` 加入当前进程的 `PATH`；也可以在 GUI 中填写其他 `adb.exe` 路径。
3. 确认本机 Frida 可用：

   ```bash
   .venv\Scripts\python.exe -c "import frida; print(frida.__version__)"
   ```

4. 将 `tools/frida-server/` 中对应 ABI 的 `.xz` 文件保持原样即可。GUI 在启动调试前会自动检查 frida-server，未运行时解压到 `.build/`、推送到 `/data/local/tmp/frida-server` 并启动；也可点击「推送并启动 frida-server」。模拟器需要先 `adb root`，真机需要 `su`；无 root 环境请改用 frida-gadget。

手动启动 frida-server 的等价命令：

```bash
adb push frida-server /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
adb shell su -c "/data/local/tmp/frida-server &"
```

## 启动 GUI

```bat
start_gui.bat
```

```bash
bash ./start_gui.sh
```

也可以直接运行 `python main.py`。界面截图见 `docs/screenshots/`。按以下顺序操作即可完成一次完整调试：

1. **连接设备**：在「控制台」确认设备在线；列表为空时可在「ADB 地址」填写 `127.0.0.1:7555` 一类地址并点击「连接 ADB」，或先启动模拟器。用 `platform-tools\adb.exe devices` 确认状态为 `device`，而不是 `offline` / `unauthorized`。

   ![连接设备与 Frida 状态](docs/screenshots/01-control.png)

2. **部署 frida-server**：在控制台确认 Frida 状态为「已连接」；未运行时点击「推送并启动 frida-server」。模拟器执行 `adb root`，真机需要 `su`。
3. **选择目标应用**：进入「应用管理」→「加载应用」→ 筛选并选中目标 →「填入目标」；后续 Frida、抓包和 APK 分析都以该包名为准。

   ![应用列表与目标包名](docs/screenshots/02-apps.png)

4. **选择 Hook 与建立会话**：在「Hook 脚本」只勾选当前需要的脚本，抓 API 的最小组合是 `http_trace.js` + `universal_ssl_bypass.js`；不要默认全选，`dex_dump.js`、`obfuscation_trace.js` 等脱壳/混淆脚本只在需要时手动使用。回到控制台选择 `Spawn`（推荐）或 `Attach`，点击「启动调试」，确认状态栏显示 `● 调试中`。

   ![Hook 脚本与自动注入](docs/screenshots/03-hooks.png)

   ![Frida 会话已建立](docs/screenshots/04-session.png)

   ![Hook 注入状态](docs/screenshots/04b-hooks-injected.png)

   ![脚本编辑器](docs/screenshots/10-editor.png)

5. **捕获 API**：可用 `http_trace.js` 捕获 OkHttp 请求，或在「API 捕获」页启动代理（默认端口 `8899`）。代理会自动执行 `adb reverse`、设置全局代理并尝试安装 CA；重启目标 App 后生效。选中记录可查看 Burp 风格请求/响应、复制 cURL、解密/解码、改包重放或导出 JSON/HAR。停止代理会清理全局代理和临时 CA。

   ![API 捕获列表与请求详情](docs/screenshots/05-capture.png)

   ![证书安装](docs/screenshots/09-certs.png)

6. **分析 APK**：进入「APK 分析」，没有本地 JADX 时点击「下载到项目」，再点击「拉取并分析」，结果按级别显示并生成 `findings.json` 与 `report.html`。反编译完成后可「保存源码」到指定目录；加固/壳应用可先用 `dex_dump.js` 获取运行时 DEX，再点「反编译脱壳 DEX」合并到 `jadx/sources`。

   ![APK 分析与敏感信息结果](docs/screenshots/06-analysis.png)

7. **MCP / AI 自动化**：进入「AI 自动化」页，点击「MCP 自检」或「一键启动 MCP」，再复制客户端配置。HTTP 服务默认监听 `127.0.0.1:8765`，端口占用时自动顺延；关闭 GUI 或点击「停止 MCP」会结束服务。客户端连接后先调用 `system_status`，再按 `pentest_workflow` 执行。

   ![MCP HTTP 服务与自检](docs/screenshots/07-mcp.png)

8. **日志与收尾**：用「运行日志」和「Logcat」排查 ADB/Frida/Hook/分析事件；需要交付时导出捕获 JSON/HAR、`report.html`、`findings.json` 或安全报告。结束前停止代理和 Frida 会话，再关闭 GUI。

   ![运行日志](docs/screenshots/08-logs.png)

   ![Logcat](docs/screenshots/11-logcat.png)

> 安装 Burp/Yakit CA 后需强制停止并重启目标 App（Chrome 也要重启）；模拟器重启后临时 CA 挂载会失效，需要重新安装。证书安装页支持 PEM/CRT/CER/DER 与多证书 PEM 包。

## MCP 部署与使用教程

Badger 通过 `mcp_server.py` 提供 MCP 服务（协议 `2024-11-05`，共 68 个工具），支持 `stdio` 与 HTTP/SSE。大多数用户直接使用 GUI 的「AI 自动化」页即可；需要多客户端共享、脚本调用或远程部署时使用命令行。

### 1. 选择传输方式

| 场景 | 推荐方式 | 服务启动方 |
|---|---|---|
| Claude Desktop、单客户端 | stdio | 客户端拉起 `mcp_server.py` |
| Cursor/Cline 多客户端共享、curl 调试 | Streamable HTTP（`/mcp`） | GUI「一键启动 MCP」或 `start_mcp.* --http` |
| 远程/局域网 | HTTP + SSH 隧道或受控 LAN | 服务端启动，客户端连接 URL |

同一个客户端不要同时配置 `/mcp` 与 `/sse`；只有老客户端不支持 Streamable HTTP 时才使用 `/sse`。

### 2. 通过 GUI 一键部署（推荐）

1. 按上文完成「安装」并启动 GUI：`start_gui.bat` 或 `bash ./start_gui.sh`。
2. 打开 **AI 自动化**，点击 **MCP 自检**。自检会真实启动一次 stdio 子进程并执行 `initialize` + `tools/list`，通过时应显示 **自检通过 · 68 个工具**。
3. 需要 HTTP 服务时点击 **一键启动 MCP**。服务默认只监听 `127.0.0.1`，端口从 `8765` 起在 `8765–8795` 内自动选择空闲端口；以状态栏/复制出的实际 URL 为准。GUI 运行期间服务保持运行，关闭 GUI 或点击 **停止 MCP** 会结束服务。
4. 点击 **复制客户端配置** 获取 stdio 的 `command`/`args` JSON，或点击 **复制 HTTP 配置** 获取当前实际端口的 `{"url": "..."}` JSON，粘贴到客户端配置文件中；**复制命令** 用于终端手工验证。
5. 仅在需要局域网内其他机器访问时，先勾选 **允许局域网访问（0.0.0.0）** 再启动。该模式会绑定所有网卡且无鉴权，只应在可信网络使用（见第 8 节）。

使用 Windows 单文件 exe 时，`Badger.exe --mcp` 是 stdio 入口；GUI 的「AI 自动化 / MCP」页会生成基于当前 exe 的客户端配置，可直接复制。

### 3. 命令行启动 HTTP 服务

Windows：

```bat
start_mcp.bat --http 127.0.0.1:8765
```

Linux / macOS：

```bash
bash ./start_mcp.sh --http 127.0.0.1:8765
```

也可以直接运行项目 Python：

```bat
.venv\Scripts\python.exe mcp_server.py --http 127.0.0.1:8765
```

- `--http 127.0.0.1:8765` 只监听本机；只写端口（`--http 8765`）同样默认绑定回环地址。
- 需要远程直连时才使用 `--http 0.0.0.0:8765`（所有网卡、无鉴权），并配合防火墙限制来源网段。
- 常用端点：`POST /mcp`（Streamable HTTP JSON-RPC）、`GET /health`（健康检查）、`GET /sse`（旧版 SSE）、`DELETE /mcp`（结束会话）。
- 查看版本：`.venv\Scripts\python.exe mcp_server.py --version`，预期输出 `Badger MCP 1.3.9`。
- 远程服务端也需要安装项目依赖、adb 与可用的已授权设备/模拟器；可用 `--serial` 指定默认设备。跨机器访问优先按第 8 节使用 SSH 隧道，避免直接暴露 `0.0.0.0`。

### 4. 接入 AI 客户端

**stdio 配置**（Claude Desktop、Cursor、Cline 等使用 `mcpServers` 的客户端；把路径替换为项目绝对路径，Windows 建议使用正斜杠；若已有其他服务器，只合并 `badger` 条目）：

```json
{
  "mcpServers": {
    "badger": {
      "command": "C:/path/to/Badger/.venv/Scripts/python.exe",
      "args": ["C:/path/to/Badger/mcp_server.py"],
      "env": {
        "PYTHONIOENCODING": "utf-8"
      }
    }
  }
}
```

macOS / Linux 将 `command` 改为项目内的 `.venv/bin/python`。Claude Desktop 的配置通常位于 `%APPDATA%\Claude\claude_desktop_config.json` 或 `~/Library/Application Support/Claude/claude_desktop_config.json`；修改后需完全退出客户端（包括托盘进程）再重启。

**HTTP 配置**（先在 GUI 点击「一键启动 MCP」，或按第 3 节启动服务）：

```json
{
  "mcpServers": {
    "badger": {
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

Cline 的 **Remote Servers** 直接填写上述 URL 并选择 **Streamable HTTP**。VS Code 原生 MCP（`.vscode/mcp.json`）的顶层键是 `servers`，格式为：

```json
{
  "servers": {
    "badger": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

注意：`command` 只填 Python 可执行文件，不要把 `mcp_server.py` 拼进 `command`；必须使用项目 `.venv` 的绝对路径，不要依赖系统 `python` / `py` / `PATH`。GUI 复制的配置已按当前环境生成，优先直接使用。

### 5. 验证部署

1. 命令行验证服务版本：

   ```bat
   .venv\Scripts\python.exe mcp_server.py --version
   ```

2. HTTP 模式检查健康状态：

   ```bash
   curl -s http://127.0.0.1:8765/health
   ```

   预期返回包含 `"server":"Badger"`、`"version":"1.3.9"`、`"tools":68`、`"transport":"http"`。

3. GUI 点击「MCP 自检」应显示 68 个工具；客户端重启后在工具列表确认出现 `Badger`。
4. 在客户端调用 `system_status`，确认 `adb_online`、`frida_version`、`devices` 与 `adb_error` 正常，再调用 `adb_devices` 或 `app_list` 验证设备链路。

无桌面环境可用内置 CLI 排查（不依赖 Qt/PySide6）：

```bash
python3 main.py --cli --doctor
python3 main.py --cli --list-tools
python3 main.py --cli --url http://127.0.0.1:8765/mcp --tool system_status --json
```

### 6. 首次使用流程（仅限已授权目标）

```text
system_status → adb_devices / select_device
→ app_install → app_launch
→ capture_start 或 proxy_start
→ capture_poll(after=cursor) / traffic_search / traffic_get
→ crypto_analyze / http_replay / http_send
→ apk_analyze / apk_decompile / analysis_search
→ api_surface → api_scan
→ security_report
→ capture_stop / proxy_stop / logcat_stop
```

- `capture_poll` 与 `logcat_poll` 使用游标：把上次响应中的 `cursor` 作为下一次的 `after`，避免重复读取。
- 想自动串联流程时，可直接使用 `pentest_workflow` 提示或高层工具 `auto_device`、`auto_reverse`、`auto_capture`、`auto_hook`、`auto_api_recon`、`auto_app_pentest`。其中 `auto_capture` / `auto_app_pentest` 的 `scan` 默认 `false`，只有显式开启才会调用 `api_scan`；主动发包前确认授权范围。
- 生成的报告与证据位于 `analysis/<包名>/`，可在「MCP 日志」和 `analysis/mcp.log` 查看调用记录。

### 7. 常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| 客户端工具列表没有 `Badger` | JSON 语法错误、改错文件或未重启客户端 | 校验 JSON；Claude/Cursor/Cline 顶层是 `mcpServers`，VS Code 是 `servers`；完全退出客户端后重试 |
| `[WinError 2]` / `spawn ... ENOENT` | `command` 路径错误或使用了 `~` | 填写 `.venv` 中 Python 的绝对路径；先在终端执行该 `command --version` |
| `ModuleNotFoundError: No module named 'frida'` | 使用了系统 Python | 将 `command` 指向项目 `.venv`，或执行 `.venv\Scripts\python.exe -m pip install -r requirements.txt` |
| `Connection refused` 或 HTTP 404 | HTTP 服务未启动、端口不对或路径写错 | 先启动 GUI MCP / 命令行 HTTP；核对状态栏端口；HTTP 路径为 `/mcp`，SSE 用 `/sse` |
| HTTP 403 `origin not allowed` | 客户端带了非回环 `Origin`，或未开启局域网访问 | 非浏览器 MCP 客户端通常不发 `Origin`；远程访问改用 SSH 隧道，或勾选允许局域网并配置防火墙 |
| `adb devices` 为空 / frida-server 未运行 | MCP 找不到 adb 或设备未授权 | 先在 GUI 确认设备在线并部署 frida-server，再调用 `system_status` 重试 |
| 端口被占用 | 其他服务占用了 `8765` | GUI 会自动顺延端口（8765–8795）；复制状态栏实际 URL，重新生成 HTTP 配置 |
| `tools/list` 只有旧工具 | 客户端缓存或旧 MCP 进程仍在运行 | 结束旧进程并彻底重启客户端；确认版本为 1.3.9 且工具数为 68 |

### 8. 安全边界

- 默认只绑定 `127.0.0.1`，并校验 `Host` 与浏览器 `Origin`，避免网页借本机 MCP 执行命令。
- 绑定 `0.0.0.0` 后没有 token 鉴权，可达主机都能调用全部 68 个工具（包括 `adb_shell`、`app_install`、`proxy_start`）；不要把端口映射到公网，局域网使用时至少用防火墙限制来源网段。
- 跨机器优先使用 SSH 隧道，服务端保持回环绑定：

  ```bash
  ssh -N -L 8765:127.0.0.1:8765 user@server
  ```

  客户端仍填写 `http://127.0.0.1:8765/mcp`。公网访问必须另加 TLS 反向代理与 Basic Auth/mTLS，并限制来源。
- `adb_shell`、`app_install`、`proxy_start` 等工具能力较强，只在你拥有或已获得书面授权的设备/应用上使用。

更多客户端配置、远程部署、CyberStrikeAI 接入与完整排障见 [docs/mcp-config.md](docs/mcp-config.md)；AAM 单入口网关见 [docs/aam-gateway.md](docs/aam-gateway.md)。

## 更多说明

- **模拟器**：`install.bat` / `install.sh` 会在项目内生成 `android-sdk/` 与 `android-avd/`；GUI 会自动注入 `ANDROID_SDK_ROOT`、`ANDROID_HOME`、`ANDROID_AVD_HOME`。MuMu 15 的 ADB 端口为动态分配，GUI 会通过 `mumu-cli info` 读取真实端口后连接；也支持 LDPlayer、Nox、BlueStacks 和 Android Studio AVD。
- **ADBSpy**：侧边栏「ADBSpy」直接调用本机 adb，提供命令终端、交互式 PTY 终端和文件管理（上传、下载、查看/编辑文本、新建、重命名、删除）。删除前会二次确认并拒绝 `/`、`/system`、`/data` 等受保护根路径；页面本身不启动 Web 服务。MCP 的 `adbspy_start` / `adbspy_stop` / `adbspy_status` 提供独立回环 HTTP/WebSocket 控制台。
- **服务端 API 初筛**：`api_surface` 从已捕获流量聚合请求方法、路径模板、查询/正文参数、鉴权头和状态码；`api_scan` 在请求预算内检查去鉴权、IDOR、CORS、HTTP 方法与错误泄露。探测请求会写入捕获缓冲（`source=mcp-probe`），结果写入 `analysis/<包名>/server_findings.json`，并可通过 `security_report(include_server=true)` 汇总。
- **AAM 快速 UI 单入口（可选）**：如果希望 AI 客户端只配置一个 MCP 入口，同时保留 Badger 的 68 个工具，可用 [Android Agent Fast MCP (AAM)](https://github.com/0xAmoxicillin/Android-agent-fast-mcp) 作为统一网关；配置与实测数据见 [docs/aam-gateway.md](docs/aam-gateway.md)。
- **输出与自定义规则**：默认输出到 `analysis/<包名>/`（`findings.json`、`report.html`、`security_report.md/.json`、`server_findings.json`、`jadx/`、`dex_dump/`）；生成的 Hook 位于 `hook_scripts/generated/`。项目根目录的 `patterns.json` 可添加自定义敏感信息正则规则（`regex`、`severity`、`description`）。
- **已知限制**：静态扫描存在误报/漏报，不覆盖运行时解密与 VMP/Native 自解密；Native SO 分析只做 ELF 结构与符号/字符串检查，结果是调查线索；SSL Pinning 绕过只覆盖常见 Java/OkHttp/OpenSSL 路径；服务端探测只覆盖已捕获端点，结论需人工确认；`hook_generate` 与动态加密关联结果也需人工复核后再注入或重放。MCP 的 `adb_shell`、`app_install`、`proxy_start` 等工具能力较强，请只在授权目标上使用。

## 版本与更新

当前版本为 **v1.3.9**，历史更新记录与安装包见 [GitHub Releases](https://github.com/24-2021/Badger/releases)。

## 贡献者

- [24-2021](https://github.com/24-2021)：项目作者，Android 实验室、Frida 集成、GUI、MCP 与安全审计。
- [0xAmoxicillin](https://github.com/0xAmoxicillin)：macOS 构建支持、安全加固、规则扩展与文档改进，提交了以下 PR：
  - [PR #1](https://github.com/24-2021/Badger/pull/1)：macOS 构建支持（`.app` 打包、Homebrew `adb`、按平台下载 JRE）、MCP 源码读取与 `app_launch` 兼容性修正。
  - [PR #2](https://github.com/24-2021/Badger/pull/2)：安全加固（MCP HTTP、jadx/JDK 安装校验、下载/报告路径、CA 私钥权限）与敏感信息规则扩展（40 → 65 条）。
  - [PR #4](https://github.com/24-2021/Badger/pull/4)：ADBSpy、终端、路径校验、Hook 扫描、爬虫与网络审计的稳定性修复/加固。
  - [PR #5](https://github.com/24-2021/Badger/pull/5)：敏感信息规则扩展（65 → 71 条）：腾讯地图 Key、云令牌、银行卡与护照格式。
  - [PR #6](https://github.com/24-2021/Badger/pull/6)：AAM 快速 UI 单入口网关接入文档（`docs/aam-gateway.md`、MCP 配置与 README）。

## 参考项目与资料

- [Frida](https://github.com/frida/frida)：动态插桩运行时与 Python 绑定。
- [frida-tools](https://github.com/frida/frida-tools)：Frida CLI 工具。
- [Android Platform Tools](https://developer.android.com/tools/releases/platform-tools)：项目内 adb 的来源。
- [jadx](https://github.com/skylot/jadx)：APK 反编译。
- [PySide6](https://doc.qt.io/qtforpython-6/)：GUI 框架。
- [Model Context Protocol](https://modelcontextprotocol.io/)：MCP 工具协议参考。
- [Frida CodeShare](https://codeshare.frida.re/)：Hook 脚本与思路参考。
- [Spade-sec/First](https://github.com/Spade-sec/First)：参考项目。
- [24-2021/24adbspy](https://github.com/24-2021/24adbspy)：ADB 调试与设备交互参考项目。

## 许可证

Badger 以 [MIT License](LICENSE) 开源。仅限已获得明确授权的安全测试、教学与研究。

## Star 统计

[![GitHub stars](https://img.shields.io/github/stars/24-2021/Badger?style=social)](https://github.com/24-2021/Badger/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/24-2021/Badger?style=social)](https://github.com/24-2021/Badger/network/members)

[![Star History Chart](https://api.star-history.com/svg?repos=24-2021/Badger&type=Date)](https://star-history.com/#24-2021/Badger&Date)

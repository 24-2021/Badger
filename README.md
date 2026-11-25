# app-kai

面向 Android App 的安全调试桌面工具。界面参考同目录下的 `First`（微信小程序调试工具），功能针对 Android 重写：ADB 设备/应用管理、Frida 会话、Hook 脚本、API 捕获、APK 反编译与敏感信息扫描、Logcat，以及 **MCP 自动化** 与 **AVD 模拟器** 支持。

> 仅用于已获得明确授权的应用与设备。请勿用于未授权的渗透、破解或数据获取。

![控制台](docs/screenshots/control.png)

## 更新记录

### v1.2.0

- 修复 **spawn 前同时注入多个 Hook 脚本导致目标进程秒崩**：Frida 16.x 在 Android 15 上会让多个脚本的 `Java.perform` 递归压爆 Java 桥栈；启动时自动合并为单脚本注入，仍保留逐脚本卸载能力。
- 修复 Frida 会话断开后管理器仍显示“已附加”的问题；断线后可重新启动会话。
- 修复 **Attach 模式在 MuMu 上按包名找不到进程**：部分模拟器把进程名上报为应用标签（如“高德地图”），现在从 `enumerate_applications()` 的 `identifier` 回退解析 PID；Attach 超时会提示改用 Spawn。
- 修复 **SharedPreferences 读取钩子导致高德启动 SIGSEGV**：写入钩子立即挂载，读取钩子延后 6 秒挂载，避开启动期原生网络线程竞态；实测高德 Spawn 稳定 30 秒、Attach 稳定 12 秒。
- 新增 **HTTP/HTTPS MITM 代理**：纯 Python X.509 证书链，无 `cryptography` 依赖；`adb reverse` + 全局代理 + 临时系统 CA 挂载，实测捕获高德 25/25 个 HTTPS 请求；GUI 与 MCP 均支持启动/停止/端点/HAR。
- 新增 **MCP 反编译源码审计**：`analysis_packages/files/read/search/findings`，带路径越界防护、行号范围、正则上下文与大小上限。
- MCP 工具由 33 个增至 **43 个**；测试由 76 个增至 **89 个**，覆盖代理 HTTP/HTTPS 抓包与 HAR、源码索引、Frida Attach PID 回退等。
- 统一版本号为 `1.2.0`：GUI 侧边栏、MCP `serverInfo`、`automation.status()` 与 `pyproject.toml`。

### v1.1.0

- 新增 **AI 自动化 / MCP** 页面：复制 MCP 启动命令/客户端 JSON，真实启动 stdio 子进程做 `initialize` + `tools/list` 自检，查看项目内 adb、Frida 与 frida-server 状态。
- 新增 `install.bat` / `install.sh` 一键安装（虚拟环境 + 项目内 Android SDK/AVD）与 `install_android.bat` / `install_android.sh` 只装模拟器环境。
- 项目内新增 `android-sdk/`、`android-avd/` 本地环境；GUI 与 MCP 自动注入 `ANDROID_SDK_ROOT`、`ANDROID_HOME`、`ANDROID_AVD_HOME`。
- 新增无第三方依赖的 MCP 服务 `mcp_server.py`，支持 stdio 与 HTTP/SSE，向 Claude Desktop / Cursor / Cline 暴露 33 个工具；GUI 可一键启动/停止本机 HTTP 服务。
- 新增 MuMu 15 联动：通过 `mumu-cli info` 读取动态 ADB 端口，启动/连接并自动选中设备。
- 新增本地 JADX：GUI「下载到项目」把 JADX 1.5.7 + JRE 17 安装到 `tools/`，不依赖系统 Java。
- APK 分析新增「保存源码」：反编译完成后一键把完整 jadx 输出（`.java`、资源和清单）复制到用户选择的位置，重名目录自动追加序号。
- 新增 `src/automation.py`：设备选择、应用安装/启动、Frida 会话、HTTP 捕获游标、Logcat 游标、UI 自动化、截图、APK 分析统一封装。
- 新增 `src/emulator.py`：查找 Android SDK emulator、列出/启动/等待/停止 AVD，以及 MuMu、LDPlayer、Nox、BlueStacks 的 `adb connect` 地址。
- 项目内自带 Windows `adb`（`platform-tools/`）与 frida-server 16.5.6 资产（`tools/frida-server/`，x86_64 / arm64）；运行时按设备 ABI 解压并推送。
- 新增 `start_gui.bat` / `start_mcp.bat`，优先使用项目内 `.venv`。
- 新增项目根目录 `adb.cmd`，启动脚本会把 `platform-tools` 加入 `PATH`；项目内路径配置保存为相对路径。
- 测试覆盖 MCP JSON-RPC（stdio/HTTP）、MuMu 动态端口、jadx 部分反编译、源码导出、模拟器解析/本地 SDK 发现、自动化缓冲区、Frida 部署、应用启动回退、路径配置与 GUI 9 页构建（当前 76 个）。

![AI 自动化 / 模拟器](docs/screenshots/mcp-emulator.png)

## 功能

- **控制台**：ADB 路径自动检测/手填、设备列表、Frida 连接、Spawn/Attach 会话、PID 与前台 Activity、frida-server 状态与一键部署。
- **应用管理**：第三方/系统应用列表、版本、APK 路径、筛选、启动、强制停止、填入目标、复制包名。
- **Hook 脚本**：11 个内置 Frida 脚本，按 TLS / 反检测 / 网络 / 数据 / 组件分类；支持自动注入勾选、即时注入、卸载、编辑。
- **脚本编辑器**：内置与自定义脚本编辑、新建、保存、另存为、Ctrl+S、运行到当前会话。
- **API 捕获**：OkHttp 请求/响应完整捕获；HttpURLConnection 记录 URL/状态；表格 + 详情、cURL 复制、JSON 导出。
- **外部流量捕获**：内置无第三方依赖的 HTTP/HTTPS MITM 代理；`adb reverse` + 全局代理抓取 App 的 OkHttp、WebView、原生网络请求，记录请求/响应头、Body、状态码与耗时，支持端点聚合与 HAR 导出。
- **APK 分析**：按包名拉取 base/split APK，可选 jadx 反编译；内置规则扫描 AccessKey、私钥、JWT、数据库连接串、硬编码密码、Bearer、Firebase、身份证、URL/IP 等；自动生成 `findings.json` 与 `report.html`；支持自定义规则 `patterns.json`；反编译完成后可「保存源码」到任意目录，并可通过 MCP `analysis_*` 工具只读审计源码。
- **AI 自动化**：MCP 工具服务、AVD 启动、第三方模拟器连接、APK 安装、应用启动/停止、MCP 工作流提示。
- **Logcat**：按 PID、Tag、文本、级别过滤，彩色显示，清空/导出。
- **运行日志**：统一记录 ADB/Frida/Hook/分析事件，支持级别过滤、复制、导出。
- 深色/浅色主题，配置自动保存到 `gui_config.json`。

## 环境要求

- Windows 10/11、Linux 或 macOS；Windows 路径与 adb 自动探测最完整
- Python 3.9+
- 项目内 `platform-tools/adb.exe` 已附带；也可使用系统 adb
- Android 设备已开启 USB 调试
- AVD：可用项目内一键安装（推荐），或复用 Android Studio 的 emulator + system image；仓库不提交镜像
- JDK 17+：一键脚本会在系统 Java 低于 17 时下载便携 JDK 到 `android-sdk/jdk/`
- APK 反编译：GUI 可一键把 [jadx](https://github.com/skylot/jadx) 1.5.7 与 JRE 17 下载到 `tools/jadx`、`tools/jre17`，无需系统 Java 11+；未安装时仍可直接扫描 APK
- 可选：Node.js（仅开发时用于 `node --check` 校验 Hook 脚本）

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

默认会创建 `.venv`、安装依赖，并下载 **项目内** 的 JDK 17、Android SDK、emulator 与
`system-images;android-34;google_apis;x86_64`，最后创建 `app-kai-api34` 到
`android-avd/`。首次约 2-4 GB，耗时取决于网络。

常用参数：

```bat
install.bat --check                 :: 只检查本地环境，不联网、不装依赖
install.bat --no-avd                :: 只装 SDK，不建 AVD
install.bat --api 34 --force        :: 指定 API / 强制重装
install.bat --proxy http://127.0.0.1:7897
```

只安装/修复模拟器环境（不重装 Python 依赖）：

```bat
install_android.bat --check
install_android.bat
```

Linux / macOS 使用 `install_android.sh`。脚本生成的 `android-sdk/env.bat` /
`env.sh` 使用脚本自身位置推导 SDK/AVD/JDK 路径，项目整体移动后仍可继续使用；
正常启动 GUI 时会自动注入对应环境变量。`--check` 会校验 AVD 的 `.avd/config.ini`
与 system image 是否完整，不再只看 `.ini` 是否存在。

### 手动安装

推荐在项目内创建虚拟环境，避免污染系统 Python：

```bat
cd app-kai
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

已验证的依赖组合：

```text
PySide6-Essentials 6.7.3
frida 16.5.6
frida-tools 13.x
pytest 8.4.2（仅测试）
```

项目自带：

```text
platform-tools/adb.exe                         # 官方 platform-tools，Windows
adb.cmd                                        # 项目根目录 adb 包装器
tools/frida-server/frida-server-16.5.6-android-x86_64.xz
tools/frida-server/frida-server-16.5.6-android-arm64.xz
```

## 准备 adb 与 frida-server

1. 在项目根目录打开 cmd，直接运行 `adb devices`；项目内 `adb.cmd` 会转发到 `platform-tools\adb.exe`。也可以使用完整路径 `platform-tools\adb.exe devices`。
2. 确认设备状态为 `device`。列表为空说明当前没有连接真机或启动 AVD，并不代表 adb 不可用。
3. `start_gui.bat` / `start_mcp.bat` 会把 `platform-tools` 加入当前进程的 `PATH`，因此从启动脚本派生的子进程也能直接找到 adb。
4. 也可在应用中填写其他 `adb.exe` 路径，或设置 `PATH` / `ANDROID_SDK_ROOT`；应用优先使用项目内 adb。

`gui_config.json` 中位于项目内的路径会自动保存为相对路径：

```json
{
  "adb_path": "platform-tools/adb.exe",
  "output_dir": "analysis",
  "jadx_path": "",
  "emulator_path": ""
}
```

使用相对路径后，整个目录移动或改名不需要重新填写 adb/输出目录。项目外部的工具路径仍按绝对路径保存。GUI 启动时会自动解析相对路径到当前项目目录。

5. 查询本机 Frida 版本：

   ```bash
   .venv\Scripts\python.exe -c "import frida; print(frida.__version__)"
   ```

6. 将 `tools/frida-server/` 中对应 ABI 的 `.xz` 保持原样即可。GUI 在“启动调试”前会自动检查 frida-server，未运行则解压到 `.build/`、`adb push` 到 `/data/local/tmp/frida-server` 并尝试启动；也可点击控制台的“推送并启动 frida-server”。MCP 的 `frida_server_start`（或 `capture_start` 的 `auto_start_server=true`）使用同一套部署逻辑。
7. 必须拥有 root：模拟器可先 `adb root`；真机需要 `su`。无 root 设备请改用 frida-gadget，本工具默认按 frida-server 连接。

手动启动等价命令：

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

或：

```bash
python main.py
```

启动后：

1. 刷新设备，选择在线设备。
2. 加载应用列表，选择包名（或直接输入）。
3. 选择 `Spawn`（启动时注入）或 `Attach`（附加运行中进程）。
4. 在 Hook 页面勾选自动脚本（默认不勾选，避免改变目标行为），或在会话启动后单独注入。
5. 点击“启动调试”。API 捕获、Logcat 页面同步可用。
6. APK 分析页输入包名，选择输出目录；jadx 留空会自动使用 `tools/jadx`，也可点「下载到项目」安装，然后点击“拉取并分析”。
7. 反编译完成后点击「保存源码」，选择父目录，即可得到 `<包名>-sources` 完整源码目录。

## APK 反编译（本地 JADX）

APK 分析页的「下载到项目」按钮会把以下内容安装到仓库目录，不修改系统 `JAVA_HOME`：

```text
tools/jadx/       # JADX 1.5.7（bin/jadx.bat、lib/jadx-1.5.7-all.jar）
tools/jadx/jadx-appkai.cmd  # 固定使用 tools/jre17 的启动器
tools/jre17/      # Temurin JRE 17
```

也可在命令行安装：

```bash
.venv/Scripts/python.exe -c "from src.jadx_setup import install; install(log=print)"
```

`src/apk_analysis.detect_jadx()` 的优先级是：显式填写的路径 → `tools/jadx/jadx-appkai.cmd`
→ `PATH` 中的 `jadx`。jadx 在大 APK 上可能以退出码 3 结束并报告部分类失败；
只要已生成 `.java` 文件，GUI 就按部分成功继续扫描，不会丢弃已有反编译结果。

`tools/jadx/`、`tools/jre17/` 和下载缓存 `tools/jadx-download/` 已在 `.gitignore` 中，
不会把约 200 MB 的二进制提交到仓库。

### 保存反编译源码

分析完成且 `jadx` 输出存在时，APK 分析页的「保存源码」按钮变为可用；点击后选择父目录，
程序会在后台复制完整 jadx 目录并创建 `<包名>-sources`，内容包括：

```text
<包名>-sources/
├── sources/             # 反编译 .java
└── resources/           # AndroidManifest.xml、res/ 等资源
```

若目标目录已存在，会自动改用 `<包名>-sources-2`、`-3`，不会覆盖已有文件。复制期间界面
保持可操作，完成或失败都会写入「分析日志」和底部运行日志。

![保存源码](docs/screenshots/apk-save-source.png)

## 外部 API 捕获（HTTP/HTTPS MITM）

GUI「API 捕获」页填写端口（默认 8899）后点击 **开始代理**；也可通过 MCP：

```json
{"name":"proxy_start","arguments":{"port":8899,"package":"com.example.target","mode":"spawn","install_ca":true}}
```

启动流程：

1. 本机 `127.0.0.1:<port>` 启动 HTTP/1.1 MITM 代理，首次运行在 `analysis/proxy/` 生成 CA（`app-kai-ca.pem/.cer`）与共享叶子密钥。
2. `adb reverse tcp:<port> tcp:<port>`，再 `settings put global http_proxy 127.0.0.1:<port>`；设备侧流量经 USB/adb 回到本机。
3. 推送 CA 到设备。Android 7+ 且 `targetSdk>=24` 的 App 默认不信任用户 CA；有 root 时把合并后的 CA 目录 bind-mount 到 `/system/etc/security/cacerts` 与 `/apex/com.android.conscrypt/cacerts`，使系统信任库临时包含该 CA。
4. 可选同时启动 Frida + `universal_ssl_bypass.js`，用于绕过部分证书锁定；强 pinning 仍需专门脚本。

抓到的记录包含 `method`、`url`、`host`、`status`、`ms`、请求/响应头与 Body；`proxy_endpoints` 按 host+path 聚合，`proxy_export_har` 导出 HAR 1.2。停止时 `proxy_stop` 会清空全局代理、卸载 CA bind mount、删除临时证书并移除 reverse；重启目标 App 后 CA 生效。

> 仅对已授权设备/应用使用。无 root 的模拟器只能写入用户 CA，Android 14+ 目标可能仍不信任；此时需 root 或改用 Frida 绕过。

## 模拟器

### 项目内 AVD（推荐）

`install.bat` / `install.sh` 会在项目目录生成：

```text
android-sdk/
├── cmdline-tools/latest/bin/sdkmanager.bat
├── emulator/emulator.exe
├── platform-tools/adb.exe
├── platforms/android-34/
├── system-images/android-34/google_apis/x86_64/
└── jdk/                              # 系统 Java <17 时自动下载
android-avd/
└── app-kai-api34.avd/
```

`android-sdk/` 与 `android-avd/` 都在 `.gitignore` 中，不会进入 Git。GUI 启动时会自动
检测项目内 emulator，并为子进程设置 `ANDROID_SDK_ROOT`、`ANDROID_HOME`、
`ANDROID_AVD_HOME`；也可以在「AI 自动化」页点「安装本地 AVD」，安装完成后点
「刷新 AVD」。

启动时会在 `5554..5682` 中选一对空闲的偶数/奇数端口，并把 `-port` 固定传给
emulator，因此返回的 `emulator-<port>` 在启动前就确定。等待阶段只认这个 serial，
再用 `adb emu avd name` 校验 AVD 名称；进程提前退出或 180 秒内
`sys.boot_completed` 仍不为 `1` 都会报失败，不会显示“已启动”。无窗口模式额外使用
`-gpu swiftshader_indirect`，避免远程/无显卡环境因 GPU 后端不同而启动失败。日志写入
`analysis/emulator.log`，失败时会附上日志尾部。

设备列表刷新时会自动清理“进程已退出、只剩 `offline`”的模拟器 transport：
`emulator-N` 以控制台端口 `N` 是否监听为准，`127.0.0.1:N` 以该端口为准；仍在
boot 的模拟器端口保持打开，不会被断开。若同一 AVD 已在运行，点「启动模拟器」会
直接复用它并切换设备；新出现的 `emulator-*` 在线后会自动选中，不需要手动刷新。
顶部设备下拉还会显示“等待 ADB 注册”，避免把启动中的模拟器误判为未发现。

> 如果外部设置了 `ANDROID_AVD_HOME`，emulator 可能看不到项目内 AVD；GUI 会在 AVD
> 列表为空但项目内存在 `.ini` 时给出警告。可先 `unset ANDROID_AVD_HOME` 再刷新。

> x86_64 模拟器需要 BIOS 开启虚拟化；Windows 可用 WHPX/Hyper-V，Linux 可用 KVM，
> macOS Apple Silicon 会自动选择 `arm64-v8a` 镜像。

本机实测（项目内路径）：

```text
emulator 37.3.10 / platform-tools 37.0.3 / Android 14 (API 34)
adb wait-for-device  → emulator-<port> device
sys.boot_completed   → 1
adb root             → uid=0(root)
```

### Android Studio AVD

1. 安装 Android Studio，在 SDK Manager 中安装 **Android Emulator** 和一个 system image。
2. 在 Device Manager 创建 AVD，或使用已有 AVD。
3. 在「AI 自动化」页面填写/检测 `emulator.exe`，点击「刷新 AVD」。
4. 选择 AVD，点击「启动模拟器」；工具会等待 `sys.boot_completed=1` 并把设备设为当前目标。
5. 安装 APK、启动应用，再回到 Hook/API 捕获页面进行调试。

也可以用 MCP：

```json
{"name": "emulator_list", "arguments": {}}
{"name": "emulator_start", "arguments": {"avd": "Pixel_7_API_34", "wait": true}}
{"name": "app_install", "arguments": {"apk_path": "C:/work/target.apk", "reinstall": true}}
{"name": "app_launch", "arguments": {"package": "com.example.target"}}
```

### 第三方模拟器

MuMu 15 的 ADB 端口是动态分配的（例如 `127.0.0.1:16384`），不要只依赖固定的
`:7555`。点击「启动/连接 MuMu」会自动：

1. 找到 `mumu-cli.exe`（常见路径或 `MUMU_CLI` 环境变量）；
2. 执行 `mumu-cli info --vmindex all` 读取当前实例的真实 `adb_host_ip:adb_port`；
3. 实例未运行时先 `control launch` 并等待 Android 启动；
4. `adb connect` 到该动态端口，并轮询 `adb devices` 确认状态为 `device`；
5. 自动刷新设备列表并选中该模拟器。

手动填写地址后点 `adb connect`，或点「自动探测」尝试常见端口也可以。所有连接都
只在设备真正进入 `device` 状态后才算成功，不会把 `adb connect` 打印的
“connected” 误报为可用。命令行等价操作：

```bash
adb connect 127.0.0.1:16384    # MuMu 当前实例（以 mumu-cli info 为准）
adb connect 127.0.0.1:7555     # MuMu 旧版/转发端口
adb connect 127.0.0.1:5555     # LDPlayer / BlueStacks
adb connect 127.0.0.1:62001    # Nox
```

连接成功后设备列表会自动刷新并选中该模拟器。

## MCP（AI 自动化）

`mcp_server.py` 是**无额外 MCP SDK 依赖**的 JSON-RPC 服务，默认协议版本
`2024-11-05`，同时支持 stdio 与 HTTP/SSE 两种传输。

- **stdio**：由 Claude Desktop / Cursor / Cline 等客户端启动并持有 stdin/stdout，
  适合单客户端配置。此时 GUI 的「MCP 自检」只做真实握手验证（启动子进程 →
  `initialize` → `tools/list` → 退出）。
- **HTTP/SSE**：GUI 的「一键启动 MCP」在后台启动 `mcp_server.py --http`，
  监听 `127.0.0.1:8765`（端口被占用时自动改用空闲端口）。服务可被多个客户端共享，
  状态栏会显示实际端口和工具数量；点击「停止 MCP」或关闭 GUI 会结束该进程。

GUI「AI 自动化」页提供：

- **一键启动 MCP / 停止 MCP**：启动或停止本机 HTTP MCP 服务，显示 `HTTP 运行中 · 43 个工具`。
- **复制 HTTP 配置**：生成指向当前实际端口的 MCP 客户端 JSON。
- **MCP 自检**：启动真实的 `mcp_server.py` 子进程，校验协议版本和 43 个工具。
- **复制客户端配置 / 复制命令**：stdio 客户端配置与完整启动命令。

HTTP 端点：

| 方法 | 路径 | 用途 |
|---|---|---|
| `POST` | `/mcp` | JSON-RPC 请求/响应（适合一次性调用） |
| `GET` | `/sse` | SSE 事件流，返回 `endpoint` 事件 |
| `POST` | `/messages?session_id=...` | SSE 会话的 JSON-RPC 消息入口 |
| `GET` | `/health` | 健康检查，返回版本、协议、传输方式和工具数 |
| `DELETE` | `/mcp` | 结束会话 |

GUI 启动的服务只监听 `127.0.0.1`；浏览器跨域请求仅接受 `localhost` / `127.0.0.1` 来源，
其他 `Origin` 的 `POST`/`DELETE` 返回 403，避免任意网页借本机 MCP 执行 ADB 命令。

手动启动 HTTP 服务：

```bat
start_mcp.bat --http 127.0.0.1:8765
```

```bash
curl http://127.0.0.1:8765/health
```

stdio 手动启动只用于调试：

```bat
start_mcp.bat --version
start_mcp.bat
```

Linux / macOS：

```bash
bash ./start_mcp.sh --version
bash ./start_mcp.sh
```

stdio 与 HTTP 在代码层固定为 UTF-8，不依赖 Windows 代码页或 `PYTHONIOENCODING`；
JSON-RPC 响应中的中文工具说明和错误信息不会因系统区域设置变成乱码。

### Claude Desktop 配置

编辑 `%APPDATA%\Claude\claude_desktop_config.json`：

```json
{
  "mcpServers": {
    "app-kai": {
      "command": "C:/path/to/app-kai/.venv/Scripts/python.exe",
      "args": ["C:/path/to/app-kai/mcp_server.py"]
    }
  }
}
```

没有 `.venv` 时把 `command` 换成 `python`。Windows 路径建议使用正斜杠；GUI「AI 自动化」页可直接复制本机完整命令。

### Cursor / Cline 配置

`.cursor/mcp.json` 或 Cline 的 MCP 设置使用同样的 `command` + `args` 结构即可。

### MCP 工具

| 分组 | 工具 |
|---|---|
| 环境 | `system_status`、`adb_devices`、`select_device`、`adb_connect`、`adb_shell` |
| 模拟器 | `emulator_list`、`emulator_start`、`emulator_wait`、`emulator_stop` |
| 应用 | `app_list`、`app_details`、`app_install`、`app_launch`、`app_stop` |
| Frida | `hooks_list`、`frida_server_start`、`frida_session_start`、`frida_script_load`、`frida_session_stop` |
| 捕获 | `capture_start`、`capture_poll`、`capture_stop` |
| 代理 | `proxy_start`、`proxy_stop`、`proxy_status`、`proxy_endpoints`、`proxy_export_har` |
| 日志 | `logcat_start`、`logcat_poll`、`logcat_stop` |
| APK | `apk_pull`、`apk_analyze` |
| 反编译源码 | `analysis_packages`、`analysis_files`、`analysis_read`、`analysis_search`、`analysis_findings` |
| UI | `ui_dump`、`ui_tap`、`ui_text`、`ui_swipe`、`screen_capture` |
| 提示 | `pentest_workflow` |

`capture_poll` 与 `logcat_poll` 使用游标：把上次返回的 `cursor` 作为下一次 `after`，避免重复读取。

### AI 渗透测试工作流

```text
system_status → adb_devices
→ emulator_start(avd, wait=true) 或 adb_connect(127.0.0.1:7555)
→ app_install(apk_path) → app_launch(package)
→ capture_start(package, mode="spawn")
→ 用户操作 App 触发 API；或 ui_dump / ui_tap / ui_text 驱动
→ capture_poll(after=cursor) / logcat_poll(after=cursor)
→ screen_capture / ui_dump 取证
→ apk_pull(package) → apk_analyze(package, use_jadx=true)
→ analysis_packages → analysis_search / analysis_read / analysis_findings
→ capture_stop / logcat_stop
```

MCP 调用示例：

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"system_status","arguments":{}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"capture_start","arguments":{"package":"com.example.target","mode":"spawn"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"capture_poll","arguments":{"after":0,"limit":50}}}
```

## 内置 Hook 脚本

| 脚本 | 作用 |
|---|---|
| `universal_ssl_bypass.js` | TrustManager / OkHttp CertificatePinner / HostnameVerifier / OpenSSL 校验绕过 |
| `root_bypass.js` | su/Magisk 路径、Build 属性、root 包查询隐藏 |
| `anti_debug.js` | `isDebuggerConnected` / `waitForDebugger` / 调试属性 |
| `http_trace.js` | OkHttp 完整请求响应；HttpURLConnection 记录 |
| `ssl_plaintext.js` | `SSL_read` / `SSL_write` 明文（Flutter/Cronet/BoringSSL） |
| `native_io.js` | libc 文件打开与网络连接目标 |
| `crypto_trace.js` | Cipher / MessageDigest / Mac / Base64 |
| `sharedprefs_trace.js` | SharedPreferences 写入即时追踪；读取启动 6 秒后追踪 |
| `sqlite_trace.js` | SQLite 查询与写入 |
| `webview_debug.js` | WebView 调试开关、URL、JS 接口 |
| `intent_trace.js` | Activity/Service/Broadcast Intent |

脚本的 `send({type: ...})` 消息会进入运行日志或 API 捕获。自定义脚本放入 `hook_scripts/` 即会自动出现在列表。

## 自定义扫描规则

在项目根目录创建 `patterns.json`：

```json
{
  "内部 API 域名": {
    "regex": "https://api\\.internal\\.example\\.com[^\\s\"']*",
    "severity": "high",
    "description": "内部 API 地址"
  }
}
```

键名为规则名，`regex` 为 Python 正则，`severity` 可取 critical/high/medium/low/info。

## 输出结构

```text
analysis/<package>/
├── apk/                 # 拉取的 base.apk / split APK
├── jadx/                # jadx 反编译结果（启用且成功时）
├── findings.json        # 结构化结果
└── report.html          # 可浏览报告
```

MCP 截图保存在 `analysis/screenshots/`，模拟器日志在 `analysis/emulator.log`。

## 项目结构

```text
app-kai/
├── main.py              # GUI 入口
├── mcp_server.py        # MCP stdio 入口
├── start_gui.bat/.sh    # 优先使用 .venv 启动 GUI
├── start_mcp.bat/.sh    # 优先使用 .venv 启动 MCP
├── install.bat/.sh      # 一键安装依赖 + 项目内 SDK/AVD
├── install_android.*    # 只安装/修复项目内 Android 环境
├── adb.cmd              # 项目根目录 adb 包装器
├── .gitattributes       # Windows/Linux 脚本行尾固定
├── gui.py               # 主窗口与 9 个页面
├── scripts/
│   └── setup_android.py # 下载 JDK/SDK/emulator/image 并创建 AVD
├── src/
│   ├── adb.py           # ADB 封装与输出解析
│   ├── automation.py    # GUI/MCP 共用自动化会话
│   ├── api_proxy.py     # HTTP/HTTPS MITM 代理、记录、端点、HAR
│   ├── pure_x509.py     # 纯 Python X.509 证书生成与签名
│   ├── source_index.py  # MCP 只读反编译源码索引
│   ├── emulator.py      # AVD 与第三方模拟器
│   ├── mumu.py          # MuMu 15 CLI、动态 ADB 端口、连接
│   ├── mcp_server.py    # 43 个 MCP 工具、stdio 与 HTTP/SSE
│   ├── frida_manager.py # Frida 会话/脚本生命周期
│   ├── hook_catalog.py  # Hook 脚本元数据
│   ├── apk_analysis.py  # 拉取、jadx、规则扫描、报告
│   ├── jadx_setup.py    # 本地 JADX/JRE 17 安装与启动器
│   └── ui_theme.py      # 主题、QSS、通用控件
├── platform-tools/      # 项目内 adb
├── android-sdk/         # 一键安装生成，gitignore
├── android-avd/         # 一键安装生成，gitignore
├── tools/frida-server/  # frida-server 16.5.6 xz 资产
├── tools/jadx/          # 本地 JADX（gitignore，可一键重下）
├── tools/jre17/         # 本地 JRE 17（gitignore）
├── hook_scripts/        # Frida JavaScript
├── docs/screenshots/    # README 截图
├── tests/               # 单元、MCP 与 GUI 冒烟测试
├── analysis/            # 默认输出目录
└── gui_config.json      # 本地配置（设备序列号等，已 gitignore）
```

## 测试

```bash
.venv\Scripts\python.exe -m pytest -q
```

当前覆盖：

- ADB 输出解析、应用列表/详情、端口与设备状态。
- APK 拉取目录、规则扫描、JSON/HTML 报告、自定义规则。
- Hook 脚本发现与 JavaScript 语法。
- `EventBuffer` 游标/上限、frida-server ABI 映射、无设备时 `status()`。
- emulator 路径、本地 `android-sdk` 发现、Device/字典序列解析、AVD 列表解析、boot 轮询、第三方地址。
- 一键安装脚本的镜像包、代理参数、sdkmanager 路径与 `--sdk_root=` 参数格式。
- MCP 子进程 `initialize` / `tools/list` / `tools/call` 的真实 JSON-RPC 往返，以及 HTTP `/health`、`/mcp` 往返。
- MuMu 动态端口解析与 Qt 环境隔离。
- jadx 部分反编译（退出码非 0 但已生成 `.java`）不丢结果。
- GUI 9 页构建、主题切换、MCP 命令与客户端 JSON 配置生成。

GUI 冒烟测试使用 Qt offscreen 平台，无需显示器：

```bash
QT_QPA_PLATFORM=offscreen .venv\Scripts\python.exe -m pytest tests/test_gui_smoke.py -q
```

## 已知限制

- **真机 `e95f450b` 仍为 offline**：AVD `app-kai-api34` 已在本机完成引导验证；真机应用列表、APK 安装与 Frida 注入仍需解锁手机并授权 USB 调试后复测。
- SSL Pinning 绕过只覆盖常见 Java/OkHttp/OpenSSL 路径；证书固定写在 Native 自定义逻辑、双向认证或服务端校验时无效。
- APK 分析是静态正则扫描，存在误报/漏报；混淆、加固、运行时解密的内容无法覆盖。
- jadx 反编译大 APK 可能耗时较长，取消操作只在扫描阶段立即生效，无法中断 jadx 子进程。
- `Attach` 依赖目标进程可见且允许 ptrace；MuMu 本地化进程名已回退到应用表 PID，但应用反调试仍可能导致附加失败，建议改用 Spawn。
- 仓库不提交 Android 系统镜像；`install_android.bat --check` 可检查，一键脚本把 JDK/SDK/emulator/system image 下载到 `android-sdk/`。x86_64 AVD 需要 BIOS 开启虚拟化。
- MCP 的 `adb_shell` 能力较强，请只在授权设备上使用；服务本身不做权限沙箱。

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

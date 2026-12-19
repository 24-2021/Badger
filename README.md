# Badger

简体中文 · [English](README.en.md) · [Русский](README.ru.md)

Badger 是一款面向 Android App 的安全调试桌面工具，集成 ADB 设备管理、Frida Hook、HTTPS 抓包、APK 分析与 MCP 自动化。

## 安全声明与授权边界

Badger 仅用于**已获得明确书面授权**的 Android 应用与设备安全测试、教学和研究。

- **禁止未授权使用**：不得用于未授权的渗透测试、破解、数据窃取、监视、绕过付费/DRM 或任何违法用途。
- **高权限操作**：工具会执行 Frida 注入、系统/用户证书安装、HTTPS 代理抓包、APK 拉取与反编译、UI 控制、Shell 命令、文件上传/下载/删除，以及采集联系人、短信、位置、Wi-Fi 等设备信息。仅在你有权操作的设备上使用。
- **数据默认留在本机**：MCP 与 ADBSpy 仅绑定回环地址，Badger 不上传抓包、APK、源码或设备数据；但你配置的 AI 客户端、上游代理或第三方服务可能外发数据，请自行审查。
- **无担保**：因使用本工具造成的设备损坏、数据丢失、服务中断或法律责任由使用者承担。
- **漏洞报告**：发现 Badger 自身的安全问题，请按 [SECURITY.md](SECURITY.md) 私下报告，不要公开可直接利用的细节。

功能针对 Android 重写：ADB 设备/应用管理、Frida 会话、Hook 脚本、API 捕获、ADBSpy 设备控制台、APK 反编译与敏感信息扫描、Logcat，以及 **MCP 自动化**、**客户端 + 服务端联合安全测试** 与 **AVD 模拟器** 支持。

> 仅用于已获得明确授权的应用与设备。请勿用于未授权的渗透、破解或数据获取。



## 功能

- **控制台**：ADB 路径自动检测/手填、主动连接 ADB（主机:端口）、设备列表、Frida 连接、Spawn/Attach 会话、PID 与前台 Activity、frida-server 状态与一键部署。
- **证书安装**：导入 Burp/Yakit 的 PEM/CRT/CER/DER，安装到 Android 系统信任库；无 root 回退用户库。侧边栏独立页面，控制台也保留快捷按钮。
- **应用管理**：第三方/系统应用列表、版本、首次安装/最近更新时间、APK 路径、筛选、启动、强制停止、填入目标、复制包名；点击表头可按包名、版本号、类型、安装/更新时间或路径排序。
- **Hook 脚本**：18 个内置 Frida 脚本，按 TLS / 反检测 / 网络 / 数据 / 组件 / 逆向分类；支持全选/全不选自动注入、即时注入、卸载、编辑。
- **脚本编辑器**：内置与自定义脚本编辑、新建、保存、另存为、Ctrl+S、运行到当前会话。
- **API 捕获**：OkHttp 请求/响应完整捕获；HttpURLConnection 记录 URL/状态；表格 + Burp 风格请求/响应包、字段详情、cURL 复制、JSON 导出；选中记录后可打开「解密 / 解码」。
- **解密 / 解码**：自动识别 Base64/hex/URL/gzip/zlib/JWT 与 JSON/表单高熵字段，递归解码；支持 AES、DES/3DES、RC4、XOR、RSA 的加解密，支持手动密钥/IV 或从 `crypto_trace.js` 事件一键填入，结果可复制/保存为文本、hex 或 Base64。
- **动态加密关联**：把 Frida `type:"crypto"` 事件的 key/IV/tag/输入/输出与代理捕获的请求/响应 Body 做字节级匹配（JSON 字段、表单字段、Base64/hex/二进制、带 IV 前缀或 GCM 尾 tag），自动解密并给出字段路径、事件与置信度；修改明文后可沿用原算法/模式/密钥/IV 重新加密并写回原 Body，供重放。Java `crypto_trace.js` 覆盖 `Cipher`/`Mac` 等路径；`native_crypto_trace.js` 额外 Hook BoringSSL/OpenSSL AES/EVP 导出，属于实验性、需手动加载。
- **捕获页证书入口**：「API 捕获」页可直接生成并安装 Badger CA、导出 PEM/CER、导入 Burp/Yakit 证书，也可勾选「注入 SSL 绕过」对控制台所选包名注入 Frida 脚本。
- **CA 切换安全**：代理叶子证书按当前 CA 指纹缓存；CA 被替换后不会复用旧 CA 签发的叶子证书。系统信任库安装会修正 SELinux 标签，但仍需强制停止并重启目标应用（包括 Chrome），因为 Android 在进程启动时缓存信任锚。
- **外部流量捕获**：内置无第三方依赖的 HTTP/HTTPS MITM 代理；`adb reverse` + 全局代理抓取 App 的 OkHttp、WebView、原生网络请求，记录请求/响应头、Body、状态码与耗时，支持端点聚合与 HAR 导出；可选把解密流量转发到 Burp/Yakit 二级代理。
- **服务端 API 测试**：捕获页的「服务端测试」对话框把流量聚合成可筛选的端点/参数表，勾选检查项并设置请求预算后可直接扫描选中或全部端点，结果按级别列出并可查看完整请求/响应；同一能力也通过 MCP `api_surface` / `api_scan` 提供。探测包括去鉴权重放、对象编号 +1（IDOR）、任意 `Origin`（CORS）、`OPTIONS` 方法枚举与响应报错泄露；所有探测请求写入抓包缓冲（`source=mcp-probe`），结果落盘 `analysis/<包名>/server_findings.json` 并可并入安全报告。
- **ADBSpy 设备控制台**：原生页面直接调用本机 adb，提供命令终端、交互式终端和文件管理（浏览、查看/编辑文本、上传、下载、新建、重命名、删除），不启动 Web 服务，也不跳转浏览器。MCP 仍通过 `adbspy_start` 提供独立的 loopback HTTP/WebSocket 控制台。
- **APK 分析**：按包名拉取 base/split APK，可选 jadx 反编译；若 `dex_dump/` 已有运行时脱壳 DEX，会把它们反编译并合并进同一份 `jadx/sources`；内置规则扫描 AccessKey、私钥、JWT、数据库连接串、硬编码密码、Bearer、Firebase、身份证、URL/IP 等；自动生成 `findings.json` 与 `report.html`；支持自定义规则 `patterns.json`；反编译完成后可「保存源码」到任意目录，并可通过 MCP `analysis_*` 工具只读审计源码。
- **Native SO 静态分析**：纯 Python 解析 APK 内 `lib/<abi>/*.so` 的 ELF32/64（ARM/AArch64/x86/x86_64、大小端），提取 `DT_NEEDED`/SONAME/RPATH、动态导入导出、`Java_*`/`JNI_OnLoad`、字符串 URL/IP/路径与反调试特征；检查 NX、RELRO/BIND_NOW、栈保护、FORTIFY、TEXTREL、RWX、AArch64 BTI/PAC，并把 Java/Kotlin `native` 声明、`System.loadLibrary` 与 SO 导出交叉比对。结果与 Java 层 findings 合并输出，并写出 `native_audit.json`；不执行 SO，也不依赖 Ghidra/IDA。
- **运行时脱壳**：用 `dex_dump.js` 记录 `DexClassLoader` / `InMemoryDexClassLoader` 入口并扫描内存中的 DEX，宿主保存到 `analysis/<包名>/dex_dump/`；APK 分析页可「反编译脱壳 DEX」，把运行时 DEX 反编译后合并到 `jadx/sources`，同名类以脱壳版本为准；取消「反编译源码」时只对 DEX 原始字节做敏感信息扫描。`obfuscation_trace.js` 记录类加载、反射和动态代理元数据，辅助定位混淆入口。
- **自动反编译 / Hook 生成**：`apk_decompile` 独立跑 jadx（设备包或本地 APK），产出 `analysis/<包名>/jadx/sources`；`hook_generate` 在源码里定位加密、网络、反调试、存储、Native 类与方法，套用固定模板生成 `hook_scripts/generated/gen_<包名>_<主题>.js`，`frida_script_load(name="generated/...")` 直接加载，避免 AI 盲写 JS。
- **AI 自动化**：MCP 工具服务、4 条高层编排（设备、逆向、抓包、Hook）、AVD 启动、第三方模拟器连接、APK 安装、应用启动/停止、MCP 工作流提示。
- **Logcat**：按 PID、Tag、文本、级别过滤，彩色显示，清空/导出。
- **运行日志**：统一记录 ADB/Frida/Hook/分析事件，支持级别过滤、复制、导出。
- 深色/浅色主题，配置自动保存到 `gui_config.json`。

## 工作流程

Badger 把一次授权测试拆成“设备准备 → 动态取证 → 请求验证 → 静态补证 → 报告归档”五段，GUI 与 MCP 共用同一套产物。

```mermaid
flowchart TD
    A[启动 Badger] --> B[连接设备或启动 AVD]
    B --> C[按需部署 frida-server]
    C --> D[选择目标应用]
    D --> E{先做哪条线}
    E -->|动态分析| F[加载 Hook 脚本]
    F --> G[安装 CA 并启动 HTTPS 抓包]
    G --> H[操作 App 或 UI 自动化触发请求]
    H --> I[筛选流量 / 解密 / 改包重放]
    I --> J[服务端 API 初筛]
    E -->|静态分析| K[拉取 APK / jadx 反编译]
    K --> L[源码、清单与敏感信息审计]
    L --> M[按主题生成 Hook]
    J --> N[APK / 源码 / 设备 / 流量安全审计]
    M --> N
    N --> O[生成 security_report.md / .json]
    O --> P[导出证据并清理环境]
```

核心原则：先抓真实流量，再补静态代码证据，最后合并成可复核报告。抓包记录默认只保存在内存（最多 5,000 条），需要长期留证时先导出 HAR/JSON 或生成安全报告。GUI 适合手工探索，MCP 适合让 AI 客户端按同一链路调用；逐步操作见「启动 GUI」，详细调用顺序见「AI 渗透测试工作流」。

## 环境要求

- Windows 10/11、Linux 或 macOS；Windows 路径与 adb 自动探测最完整
- Python 3.9+
- 项目内 `platform-tools/adb.exe` 已附带；也可使用系统 adb
- Android 设备已开启 USB 调试
- AVD：可用项目内一键安装（推荐），或复用 Android Studio 的 emulator + system image；仓库不提交镜像
- JDK 17+：一键脚本会在系统 Java 低于 17 时下载便携 JDK 到 `android-sdk/jdk/`
- APK 反编译：GUI 可一键把 [jadx](https://github.com/skylot/jadx) 1.5.7 与 JRE 17 下载到 `tools/jadx`、`tools/jre17`，无需系统 Java 11+；未安装时仍可直接扫描 APK
- 可选：Node.js（仅开发时用于 `node --check` 校验 Hook 脚本）

## Windows 单文件 exe（可选）

不想安装 Python/SDK 时，直接下载：

[Badger-v1.3.9-win64.exe](https://github.com/24-2021/Badger/releases/download/v1.3.9/Badger-v1.3.9-win64.exe)

```text
SHA256: d36d2383235ba5e1eae7c7e92323e2ea9aea2dd50360e95f81fb4f2fbc4425c7
```

- 双击运行，无需 Python。首次启动会在 exe 同目录生成 `hook_scripts/`、`platform-tools/`、`analysis/` 与 `gui_config.json`；不会覆盖已有 Hook 或配置。
- 已内置 18 个 Hook、Windows adb 与 frida-server 16.5.6（x86_64 / arm64），目标设备部署时不需要本机 Python。
- JADX/JRE 体积较大，未内置；仍可在 GUI 内一键下载到 exe 同目录的 `tools/`。
- exe 直接支持 MCP：`Badger.exe --mcp`；GUI 的「AI 自动化 / MCP」页会显示基于当前 exe 的客户端配置。
- exe 也支持无界面安装 Android 环境：`Badger.exe --setup-android`（可加 `--check`、`--api 34`、`--proxy`、`--region CN`）；安装到 exe 同目录的 `android-sdk/`、`android-avd/`，与 GUI 的「安装本地 AVD」是同一实现。
- **源码启动仍然可用**：`start_gui.bat`、`.venv\Scripts\python.exe main.py` 和 `python mcp_server.py` 均保持原行为；exe 只是同一套源码的打包产物，配置文件、Hook 与 `analysis/` 布局一致。

## macOS 版本（源码运行 / 打包 .app）

- 系统要求：macOS 11+，Apple Silicon 或 Intel，Python 3.9+。
- adb：仓库自带的 `platform-tools/` 是 Windows 二进制，macOS 不会使用。请先安装：`brew install android-platform-tools`。Badger 会自动探测 `/opt/homebrew/bin/adb`、`/usr/local/bin/adb`、`~/Library/Android/sdk/platform-tools/adb` 与 `PATH`。
- 源码启动：`bash ./install.sh` 创建 `.venv` 并安装依赖，之后运行 `./start_gui.sh`。
- 打包 `.app`：

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python scripts/build_mac.py
```

  产物位于 `dist/Badger.app` 与 `dist/Badger-v<版本>-macos-<arch>.zip`（附 `.sha256`）。`.app` 未做代码签名与公证，首次打开请右键「打开」，或执行 `xattr -dr com.apple.quarantine dist/Badger.app`。
- 冻结版的配置、Hook、`analysis/` 与 `tools/` 存放在 `~/Library/Application Support/Badger/`，不写入 `.app` 内部。
- 「安装本地 AVD」在 GUI 内直接下载并创建（不依赖终端/脚本），Windows、macOS 与源码运行走同一条路径；冻结版安装到可写目录（macOS 为 `~/Library/Application Support/Badger/android-sdk`）。
- JADX 与 JRE 17：GUI 一键下载会按当前系统与 CPU（arm64 / x64）选择对应的 Adoptium JRE。
- `Badger.app/Contents/MacOS/Badger --mcp` 可作为 MCP stdio / HTTP 服务入口；GUI 的「AI 自动化」页会据此生成客户端配置。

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
`system-images;android-34;google_apis;x86_64`，最后创建 `badger-api34` 到
`android-avd/`。`install.bat` / `install.sh` 会显式创建并操作 `android-sdk/` 与
`android-avd/`，首次约 2-4 GB，耗时取决于网络。

安装脚本会用公网出口 IP 查询地区（ipinfo / Cloudflare / ifconfig / ipapi，失败不阻塞）：

- `CN`：腾讯云 Android SDK 镜像 + 清华 TUNA Temurin 17；`sdkmanager` 通过
  `SDK_TEST_BASE_URL` 使用镜像仓库。
- 其他地区或检测失败：Google / Adoptium 官方源。
- 镜像下载或 `sdkmanager` 失败时自动回退官方源；`--check` 不联网。
- 可用 `--region CN` / `--region US` 跳过来源检测。

常用参数：

```bat
install.bat --check                 :: 只检查本地环境，不联网、不装依赖
install.bat --region CN             :: 强制使用国内镜像
install.bat --no-avd                :: 只装 SDK，不建 AVD
install.bat --api 34 --force        :: 指定 API / 强制重装
install.bat --proxy http://127.0.0.1:7897
```

只安装/修复模拟器环境（不重装 Python 依赖）：

```bat
install_android.bat --check
install_android.bat --region CN
install_android.bat
```

Linux / macOS 使用 `install_android.sh`。脚本生成的 `android-sdk/env.bat` /
`env.sh` 使用脚本自身位置推导 SDK/AVD/JDK 路径，项目整体移动后仍可继续使用；
正常启动 GUI 时会自动注入对应环境变量。`--check` 会校验 AVD 的 `.avd/config.ini`
与 system image 是否完整，不再只看 `.ini` 是否存在。

### 手动安装

推荐在项目内创建虚拟环境，避免污染系统 Python：

```bat
cd C:\path\to\Badger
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

启动后按下面的顺序操作即可完成一次完整的调试/取证。

> 截图来自实际运行的 GUI：设备 `emulator-5554`（SM-A5360 / Android 15 / x86_64），演示应用
> `com.termux`。设备、应用列表、18 个 Hook 脚本、注入状态和界面控件为实际状态；为便于展示，
> 「API 捕获」的 3 条记录与「APK 分析」的 14 条命中是整理后的演示数据。包名、PID、URL 和扫描
> 结果会随环境变化。

### 1. 连接设备并确认 frida-server

![连接设备与 Frida 状态](docs/screenshots/01-control.png)

1. 启动 GUI，在「控制台」确认设备下拉出现 `emulator-5554 · SM A5360` 一类的在线设备；
   下方应显示型号、Android 版本和 ABI。
2. 如果设备列表为空，可在控制台「ADB 地址」填写 `127.0.0.1:7555` 一类的
   `主机:端口` 并点击「连接 ADB」；也可以启动模拟器后在「AI 自动化」页连接第三方模拟器。
   真机需要解锁并授权 USB 调试。
3. 「Frida 连接」应显示 `已连接`，会话详情中显示 `frida-server 运行中 (PID ...)`。未运行时点击
   「推送并启动 frida-server」，程序会按设备 ABI 选择 `tools/frida-server/` 中的资产，
   解压、推送并启动；模拟器需要 `adb root`，真机需要 `su`。
4. 先用项目内 adb 做一次最小验证：

   ```bat
   platform-tools\adb.exe devices
   ```

   状态必须是 `device`，不是 `offline` 或 `unauthorized`。

### 2. 选择目标应用

![应用列表与目标包名](docs/screenshots/02-apps.png)

1. 进入「应用管理」，点击「加载应用」；默认列出第三方应用，勾选「显示系统应用」可查看全部。
2. 在筛选框输入包名或版本关键字，选中目标行，点击「填入目标」；也可以直接在控制台的
   包名输入框里输入完整包名。
3. 确认 APK 路径和版本号正确。后续的 Frida、API 捕获、APK 分析都以这个包名为准。
4. 点击「启动」「强制停止」可以单独验证应用能否被 adb 拉起；失败时先看底部运行日志。

### 3. 选择 Hook 脚本

![Hook 脚本与自动注入](docs/screenshots/03-hooks.png)

1. 进入「Hook 脚本」，共 18 个内置脚本，按 TLS、反检测、网络、数据、组件、逆向分类。
2. 抓 API 的最小组合是 `http_trace.js` + `universal_ssl_bypass.js`；需要看本地存储时再加
   `sharedprefs_trace.js`、`sqlite_trace.js` 或 `java_file_io.js`。
3. 勾选「自动」列，脚本会在下一次启动会话时加载；也可以点「全选」/「全不选」批量切换
   这一列（只改自动注入配置，不会立刻注入）。不勾选也可以在会话建立后逐脚本注入、卸载。
4. 不要一次勾选全部脚本。反调试、Native IO、SharedPreferences 读取等 Hook 可能改变
   目标行为或触发崩溃；优先保留与当前问题直接相关的脚本。
5. **脱壳 / 混淆脚本不要默认自动注入**。`dex_dump.js` 会扫描进程内存并回传二进制 DEX，
   `obfuscation_trace.js` 会包装类加载和反射入口；两者都可能增加启动耗时，或在加固应用上
   触发检测/崩溃。只在已授权目标上按需勾选，并先保留一份未注入的基线结果。
6. 目标启动即崩溃时，先取消 `anti_debug.js`、`anti_emulator.js`、`frida_bypass.js`、`native_io.js`、`sharedprefs_trace.js`，
   再逐个加回定位冲突。

### 4. 启动 Frida 会话

![Frida 会话已建立](docs/screenshots/04-session.png)

1. 回到「控制台」，选择 `Spawn`（启动时注入，推荐）或 `Attach`（附加到已运行进程）。
2. 点击「启动调试」。成功后状态栏显示 `● 调试中`，会话详情包含 PID、`spawn`、脚本数量和
   前台包名。
3. Spawn 会先强制停止目标，再由 Frida 拉起，因此能捕获启动阶段的网络与初始化逻辑；
   Attach 适合已经运行、不能重启的进程。
4. Attach 找不到 PID 时，程序会从 Frida 应用表的 `identifier` 回退解析（部分模拟器把进程名
   显示成应用标签）；仍然失败就改用 Spawn。
5. 会话断开后可以重新启动；停止按钮会卸载脚本并结束会话，不会留下半连接状态。

![Hook 注入状态](docs/screenshots/04b-hooks-injected.png)

注入成功后，Hook 页的状态列从「未注入」变为「已注入」。Spawn 和 Attach 都会把本次选中的
脚本合并到同一个 `badger-hooks` 运行时，避免 Android 15 上多个 `Java.perform` 递归压爆
Java 桥栈。会话建立后手动注入第二个脚本时，程序先卸载旧脚本再按新集合重建；单脚本会话也会
迁移到合并运行时。取消某个脚本或单独重载时，同样重建该运行时，而不是再附加一个 Frida 脚本。

> `03-hooks.png` 展示的是注入前状态（状态「未注入」；脚本数随内置脚本更新变化）。图中的
> 自动项是本次演示脱壳临时勾选的 `dex_dump.js` 与 `obfuscation_trace.js`；日常分析不要
> 默认开启这两个脚本。

### 5. 捕获 API

![API 捕获列表与请求详情](docs/screenshots/05-capture.png)

有两种互补的捕获方式：

- **应用内 Hook**：已加载 `http_trace.js` 时，OkHttp 的请求/响应会直接进入「API 捕获」，
  来源列显示 `okhttp`；适合看业务 API 的完整 Body。
- **外部 MITM 代理**：在「API 捕获」页填写端口（默认 `8899`）并点击「开始代理」。程序会
  启动本机 HTTP/HTTPS MITM、执行 `adb reverse`、设置全局代理并尝试安装临时 CA；重启目标
  App 后，WebView、原生网络和第三方 SDK 的请求也会经过代理。来源列显示 `proxy`。
- **二级代理**：默认关闭。勾选「二级代理」并填写 Burp/Yakit 的 HTTP 代理地址与端口
  （Burp 常见为 `127.0.0.1:8080`），Badger 解密后的请求会继续转发到上游代理。HTTP 使用
  absolute-form，HTTPS 使用 `CONNECT` + TLS；为兼容 Burp/Yakit 的 MITM 证书，Badger 不校验
  上游证书。不要把二级代理指向 Badger 自身端口。
- **导入 Burp/Yakit 证书**：在侧边栏「证书安装」点「选择证书并安装」，或从「控制台」点「安装证书」，选择工具导出的 `.pem`、`.crt`、
  `.cer` 或 `.der`（也支持包含多张证书的 PEM 包）。程序计算 `<subject_hash_old>.0` 后推送
  到设备，有 root 时合并挂载 `/system/etc/security/cacerts` 与
  `/apex/com.android.conscrypt/cacerts`；无 root 时写入 `/data/misc/user/0/cacerts-added`。

操作要点：

1. 选中一行，下方以 Burp 风格显示「请求包」和「响应包」：起始行、全部头部、一个空行、
   Body；随后「字段详情」再列出请求头/正文、响应头/正文。重建包会补全缺失的 `Host`，
   移除 `Proxy-Connection`，但 Body 可能已解压或截断。右侧按钮可复制 cURL、复制详情、
   导出 JSON 或 HAR。
2. 只捕获需要的流量时，先在顶部筛选框输入域名或 API 路径，再操作 App。
3. 截图中的 3 条记录是演示数据：`api.example.com` 的登录/资料请求和 `httpbin.org` 的
   GET 请求，用于展示 200/401、请求头与 Body 的呈现方式；真实项目请替换为授权目标。
4. `http_trace.js` 对 `HttpURLConnection` 只记录 URL 和状态码；需要完整 Body 时用代理。
5. 停止代理会清理全局代理和 `adb reverse`，并卸载 Badger 临时 CA；通过「安装证书」
   上传的 Burp/Yakit 证书会继续保留。异常退出后可在设备上执行
   `adb shell settings put global http_proxy :0` 兜底。
6. 证书挂载在设备重启后失效；重新启动 App 或重新点「安装证书」即可恢复。
7. 需要查看加密 Body 时，选中记录后点「解密 / 解码」：弹窗会自动分析响应体并递归解码
   Base64/hex/URL/JWT；先注入 `crypto_trace.js`（或手动加载实验性的
   `native_crypto_trace.js`）再操作 App，点「自动匹配」会按字节找出产生当前 Body 的
   key/IV/tag 事件并直接解密；也可在「Frida 事件」里选中 `Cipher.doFinal` 等事件，用
   「填入密钥 / 填入输入」手工复用。改明文后用「加密」得到新密文，按原字段格式写回
   Body 再走 `http_replay`。分析完全在本地进行，不会上传 Body。

### 6. 分析 APK

![APK 分析与敏感信息结果](docs/screenshots/06-analysis.png)

1. 进入「APK 分析」，包名会自动同步当前目标；确认输出目录，默认是 `analysis/<包名>/`。
2. `jadx` 留空会自动使用 `tools/jadx`；没有本地 jadx 时点「下载到项目」，也可以取消
   「反编译源码」只做 APK 静态扫描。
3. 点击「拉取并分析」，程序会拉取 base/split APK、可选反编译、按内置规则扫描，并生成
   `findings.json` 与 `report.html`。
4. 结果区按 `critical → high → medium → low` 排序；选中一条查看文件、行号、匹配内容和上下文。
   截图中的 14 条命中（critical 2、high 4、medium 3、low 5）是整理后的演示数据，用于展示
   分级、筛选和脱壳计数，不代表真实漏洞结论。
5. 反编译成功后可点「保存源码」，把完整 `.java` 与资源复制到指定父目录；MCP 客户端可用
   `analysis_packages`、`analysis_search`、`analysis_read`、`analysis_findings` 只读审计。
6. **加固/壳应用先运行时脱壳**：在「Hook 脚本」只勾选 `dex_dump.js`（必要时加
   `obfuscation_trace.js`），启动会话后等待日志出现「脱壳 DEX 已保存」。文件写入
   `analysis/<包名>/dex_dump/`，不会写目标应用沙箱。回到「APK 分析」点「打开脱壳目录」
   查看文件，点「反编译脱壳 DEX」把运行时 DEX 反编译到 `jadx_dex/` 并合并进
   `jadx/sources`，同名类以脱壳版本为准；没有 APK 也能单独执行。取消「反编译源码」时
   该按钮只扫描 DEX 原始字节。导出的 DEX 也可用 `tools/jadx/jadx-badger.cmd` 手工打开。
7. 静态正则扫描有误报和漏报；密钥、证书、导出组件等命中需要人工确认。静态扫描不覆盖
   运行时解密内容，第 6 步的脱壳只覆盖能在内存中定位到完整 DEX 的壳；VMP、Native 自解密、
   服务端下发代码仍可能无法还原。

### 7. 通过 MCP / AI 客户端操作

![MCP HTTP 服务与自检](docs/screenshots/07-mcp.png)

1. 进入「AI 自动化」页。「MCP 自检」会真实启动 `mcp_server.py` stdio 子进程，完成
   `initialize` + `tools/list`，确认协议版本和 68 个工具。
2. 需要让 Cursor、Cline 等客户端共享同一个服务时，点击「一键启动 MCP」；GUI 默认在
   `127.0.0.1:8765` 起 HTTP 服务，端口被占用时自动顺延。需要局域网内其他机器访问时，
   先勾选「允许局域网访问（0.0.0.0）」再启动：服务绑定所有网卡，界面与复制出的配置会
   自动换成 `http://<本机IP>:<端口>/mcp`。截图展示的是默认 `8765`；配置和调用必须以
   状态栏/复制出的实际 URL 为准。
3. 「复制 HTTP 配置」生成 `{"url": "..."}` 配置；「复制客户端配置」生成 stdio 的
   `command` + `args` 配置；「复制命令」用于在终端手工验证。
4. 服务运行期间不要关闭 GUI；关闭 GUI 或点击「停止 MCP」会结束 HTTP 进程。
5. 客户端接入后先调用 `system_status`，确认 `adb`、Frida、设备和项目路径都可见，再执行
   `adb_devices`、`app_list`、`capture_start` 等工具。

完整的客户端配置、验证请求和常见错误见下一节「MCP（AI 自动化）」。

### 8. 查看运行日志并取证

![运行日志](docs/screenshots/08-logs.png)

1. 「运行日志」汇总 ADB、Frida、Hook、APK、MCP 和脚本 `send()` 消息；可按级别过滤、复制、
   导出。
2. 「Logcat」按 PID、Tag、文本、级别过滤，适合确认崩溃栈、SSL 握手失败和 Native 日志。
3. 需要交付时，按顺序导出：API 捕获 JSON/HAR、APK `findings.json`/`report.html`、反编译源码、
   Logcat 文本，并在报告中记录设备型号、Android 版本、应用版本和测试时间。
4. 结束操作时先停止代理和 Frida 会话，再关闭 GUI；代理停止会恢复设备全局代理设置。

### 9. 安装 Burp/Yakit 证书

![证书安装](docs/screenshots/09-certs.png)

1. 侧边栏「证书安装」支持单张 PEM/CRT/CER/DER 和包含多张证书的 PEM 包；选择后自动推送
   到当前设备。
2. 有 root 时合并挂载 `/system/etc/security/cacerts` 与 Android 14+ 的
   `/apex/com.android.conscrypt/cacerts`；无 root 时回退用户证书库，`targetSdk >= 24` 的应用
   可能仍不信任。
3. 页面状态显示 `Badger CA: 系统信任库` 表示系统信任库已就绪；手动导入的 Burp/Yakit CA
   会与 Badger 代理 CA 合并，停止代理不会删除手动证书。
4. 安装后必须强制停止并重启目标 App（Chrome 也要重启），因为 Android 在进程启动时缓存
   信任锚；模拟器重启后 bind mount 失效，需要重新安装。

### 10. 编辑 Hook 脚本

![脚本编辑器](docs/screenshots/10-editor.png)

「脚本编辑器」可打开内置脚本或自定义脚本，支持新建、保存、另存为、`Ctrl+S` 和「运行」到
当前 Frida 会话。保存后的脚本会出现在 Hook 页的脚本列表中；运行仍走统一的 `badger-hooks`
运行时，不会为目标进程额外附加脚本。

### 11. 查看 Logcat

![Logcat](docs/screenshots/11-logcat.png)

Logcat 支持按 PID、Tag、文本和级别过滤；勾选「仅当前目标 PID」可跟随控制台选中的应用，
适合确认崩溃栈、SSL 握手失败和 Native 日志。日志可清空或导出，与「运行日志」中的
Badger 自身事件分开保存。

## ADBSpy 设备控制台（原生）

侧边栏「ADBSpy」页面直接通过本机 adb 操作设备，不启动 HTTP 服务，也不跳转系统浏览器。
页面顶部的设备下拉框与「控制台」同步，切换设备会重建对应的终端和目录视图。

1. 先在「控制台」选中在线设备；进入「ADBSpy」后设备列表自动同步，也可点「刷新设备」。
2. 「命令终端」执行一次性 `adb shell` 命令，输出流式显示，结束时附带退出码；运行中可停止。
3. 「交互式终端」通过 adb server 的 `shell,v2,pty:` 建立原生 PTY，按键即时发送：方向键/历史、
   Tab 补全、Ctrl+C/D/Z、粘贴与 ANSI 颜色均可用；支持回滚、鼠标选择、`Ctrl+Shift+C/V` 复制粘贴，
   窗口缩放会同步调整远端 PTY 行列；断开或按 `Ctrl+D` 后可重新连接。
4. 「文件管理」默认打开 `/sdcard`，支持双击目录进入、路径跳转、上级、刷新、上传、下载、
   新建文件夹、重命名与删除；列表显示名称、大小、权限和修改时间。双击文件或点「查看/编辑」
   可打开文本编辑器（上限 2 MiB，拒绝二进制与非 UTF-8），`Ctrl+S` 保存回设备原路径。
5. 删除直接执行 `rm -rf`，删除前二次确认，并拒绝 `/`、`/system`、`/data` 等受保护根路径。
   关闭 GUI 会终止所有命令、终端和文件进程。

MCP 对应工具 `adbspy_start`、`adbspy_stop`、`adbspy_status` 仍提供独立的 loopback
HTTP/WebSocket 控制台，供 AI 客户端使用，与 GUI 页面互不依赖。该服务只监听
`127.0.0.1` 随机端口，每次启动生成一次性 token，并交换为
`HttpOnly; SameSite=Strict` Cookie；`adbspy_start` 返回本次 URL，`status` 不返回 token。

安全边界：

- GUI 页面不监听端口、不经过浏览器，只使用本机 adb 与已授权设备。
- MCP 服务只监听回环地址，拒绝非 loopback `Host` 与跨站 WebSocket `Origin`。
- 文件删除拒绝 `/`、`/system`、`/data` 等受保护根路径；远端路径先归一化再交给 adb。
- 不绕过 Android 权限：能否访问联系人、短信、位置等数据，取决于 adb shell 与目标
  Android 版本的权限。ADBSpy 不是 root 工具，也不提供提权。
- 页面会执行 Shell 和文件操作，只应在已授权设备上使用。

## APK 反编译（本地 JADX）

APK 分析页的「下载到项目」按钮会把以下内容安装到仓库目录，不修改系统 `JAVA_HOME`：

```text
tools/jadx/       # JADX 1.5.7（bin/jadx.bat、lib/jadx-1.5.7-all.jar）
tools/jadx/jadx-badger.cmd  # 固定使用 tools/jre17 的启动器
tools/jre17/      # Temurin JRE 17
```

也可在命令行安装：

```bash
.venv/Scripts/python.exe -c "from src.jadx_setup import install; install(log=print)"
```

`src/apk_analysis.detect_jadx()` 的优先级是：显式填写的路径 → `tools/jadx/jadx-badger.cmd`
→ `PATH` 中的 `jadx`。jadx 在大 APK 上可能以退出码 3 结束并报告部分类失败；
只要已生成 `.java` 文件，GUI 就按部分成功继续扫描，不会丢弃已有反编译结果。

`tools/jadx/`、`tools/jre17/` 和下载缓存 `tools/jadx-download/` 已在 `.gitignore` 中，
不会把约 200 MB 的二进制提交到仓库。

### 反编译脱壳 DEX 并合并

`analysis/<包名>/dex_dump/` 下存在 `.dex` 时，「反编译脱壳 DEX」按钮和 `analyze()` 会：

1. 用 `--no-res` 把全部 DEX 反编译到 `analysis/<包名>/jadx_dex/`；每批最多 24 个输入，
   避免 Windows `cmd.exe` 约 8 KiB 的命令行限制。
2. 只把 `jadx_dex/sources/**/*.java` 合并到 `jadx/sources`。base APK 中不存在的类新增，
   同名类用脱壳版本覆盖（运行时执行的是脱壳代码），内容相同则跳过。
3. 资源与 `AndroidManifest.xml` 仍只信任 base APK，不从 DEX 合并。
4. 随后只扫描合并后的源码树；原始 `dex_dump/*.dex` 仍做一次字节级扫描，避免反编译失败时漏报。

`findings.json` 与 MCP `apk_analyze` 返回新增字段：

| 字段 | 含义 |
|---|---|
| `dumped_dex_files` | 本次纳入的脱壳 DEX 路径 |
| `dumped_decompiled_dir` | 脱壳源码中间目录，未反编译时为 `""` |
| `dumped_java_files` | 脱壳 DEX 单独反编译出的 `.java` 数 |
| `merged_java_files` | 新增到 `jadx/sources` 的 `.java` 数 |
| `overwritten_java_files` | 被脱壳版本覆盖的同名 `.java` 数 |

没有 `dex_dump/` 时不会创建 `jadx_dex/`，行为与旧版一致。`jadx_dex/` 可随时删除，
重新点按钮会先清理再生成。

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

## 外部 API 捕获（HTTP/HTTPS MITM）

GUI「API 捕获」页填写端口（默认 8899）后点击 **开始代理**；也可通过 MCP：

```json
{"name":"proxy_start","arguments":{"port":8899,"package":"com.example.target","mode":"spawn","install_ca":true}}
```

需要转发到 Burp/Yakit 时，再传上游 HTTP 代理（默认关闭）：

```json
{"name":"proxy_start","arguments":{"port":8899,"upstream_host":"127.0.0.1","upstream_port":8080}}
```

启动流程：

1. 本机 `127.0.0.1:<port>` 启动 HTTP/1.1 MITM 代理，首次运行在 `analysis/proxy/` 生成 CA（`badger-ca.pem/.cer`）与共享叶子密钥。
2. `adb reverse tcp:<port> tcp:<port>`，再 `settings put global http_proxy 127.0.0.1:<port>`；设备侧流量经 USB/adb 回到本机。
3. 推送 CA 到设备，并与「安装证书」上传的手动 CA 合并。Android 7+ 且 `targetSdk>=24` 的 App 默认不信任用户 CA；有 root 时把合并后的 CA 目录 bind-mount 到 `/system/etc/security/cacerts` 与 `/apex/com.android.conscrypt/cacerts`，使系统信任库临时包含这些 CA。暂存文件会执行 `chcon u:object_r:system_file:s0`，避免 SELinux 拒绝系统应用读取。
4. 可选同时启动 Frida + `universal_ssl_bypass.js`，用于绕过部分证书锁定；强 pinning 仍需专门脚本。
5. 安装 CA 后**强制停止并重启目标应用**（Chrome 同样需要），因为 Android 在进程启动时缓存信任锚；仅重新发请求不会加载新 CA。

「API 捕获」页提供 **生成并安装 CA**、**导出 CA**、**导入证书** 和 **证书页** 快捷入口；代理启动时也会自动安装 Badger CA。CA 叶子证书按当前 CA 指纹缓存，CA 更换后不会复用旧 CA 签发的叶子证书。

「二级代理」默认关闭。开启后 Badger 先完成客户端侧 MITM 解密，再把明文请求转发给 Burp/Yakit：HTTP 使用 absolute-form 请求行，HTTPS 先向上游发送 `CONNECT host:port`，再在隧道内建立 TLS。上游代理通常会用自己的 CA 二次 MITM，因此 Badger 对上游这一跳不校验证书；`proxy_status` 的 `upstream_proxy` 返回是否启用及地址。

抓到的记录包含 `method`、`url`、`host`、`status`、`ms`、请求/响应头与 Body；`proxy_endpoints` 按 host+path 聚合，`proxy_export_har` 导出 HAR 1.2。AI 客户端可直接用 `traffic_search` 过滤流量、`traffic_get` 取完整包、`http_replay` 改包重放、`http_send` 直发验证，这些请求同样进入本机表格与 HAR（详见 [AI 主动发包与重放](#ai-主动发包与重放)）。通过「证书安装」页或「控制台 → 安装证书」上传的 Burp/Yakit CA 保存在 `/data/local/tmp/badger-user-certs`，每次重建信任库时与代理 CA 合并。停止代理只卸载代理 CA，手动证书继续挂载；设备重启后挂载失效，需重新安装。`proxy_stop` 会清空全局代理、移除 reverse，并在没有手动证书时卸载 bind mount 与清理暂存目录。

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
└── badger-api34.avd/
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

也可以直接在控制台「ADB 地址」填写 `主机:端口` 后点「连接 ADB」，或在「AI 自动化」
页点「自动探测」尝试常见端口。所有连接都只在设备真正进入 `device` 状态后才算成功，
不会把 `adb connect` 打印的 “connected” 误报为可用。命令行等价操作：

```bash
adb connect 127.0.0.1:16384    # MuMu 当前实例（以 mumu-cli info 为准）
adb connect 127.0.0.1:7555     # MuMu 旧版/转发端口
adb connect 127.0.0.1:5555     # LDPlayer / BlueStacks
adb connect 127.0.0.1:62001    # Nox
```

连接成功后设备列表会自动刷新并选中该模拟器。

## MCP（AI 自动化）

`mcp_server.py` 是**无额外 MCP SDK 依赖**的 JSON-RPC 服务，协议版本 `2024-11-05`，
向客户端暴露 **68 个工具**，同时支持 stdio 与 HTTP/SSE。stdio 与 HTTP 在代码层固定为
UTF-8，不依赖 Windows 代码页或 `PYTHONIOENCODING`。工具覆盖客户端（设备、Frida、APK、Hook）
与服务端（端点清点、去鉴权/IDOR/CORS/方法/报错探测），可让 AI 在一条链路里完成
「反编译 → 生成 Hook → 运行时抓包 → 服务端探测 → 联合报告」。

### 搭配 AAM 快速 UI 网关（可选）

如果希望 AI 客户端只配置**一个 MCP 入口**，同时保留 Badger 的 68 个安全工具，可以用
[Android Agent Fast MCP (AAM)](https://github.com/0xAmoxicillin/Android-agent-fast-mcp)
作为统一入口：AAM 负责毫秒级的 `device/ui/screen/app` 控制（7 个工具），并通过可选的
`badger` 网关按需调用 Badger 的 68 个工具（`tools/list` 仍是 7+1 个工具，不把 68 个工具
平铺进去）。支持懒启动 Badger stdio 子进程（`--badger-mcp`）或连接正在运行的 Badger GUI
HTTP（`--badger-url`），并自动同步 AAM 选中的设备 serial。

实测（MuMu Android 12，Badger v1.3.8）：初始化 13–33 ms（Badger 直连 727 ms）；
`tools/list` 8 个/6.8 KB（Badger 68 个/43 KB）；网关透传净开销约 +0.2 ms；
`apk_security_audit` 结果与直连逐字节一致；MuMu 上 UI 树/点击走 AAM 的 a11y 快路径
（Badger 的 `ui_dump` 在无 `uiautomator` 的 MuMu 上不可用）。

配置示例、网关动作与完整数据见 [docs/aam-gateway.md](docs/aam-gateway.md)。

### 选择 stdio 还是 HTTP/SSE

| 场景 | 推荐传输 | 配置位置 | 行为 |
|---|---|---|---|
| Claude Desktop | stdio | `%APPDATA%\Claude\claude_desktop_config.json` | 客户端启动并持有 `mcp_server.py` 子进程，单客户端使用最简单 |
| Cursor（本机项目） | stdio 或 Streamable HTTP | 项目 `.cursor/mcp.json`；全局 `~/.cursor/mcp.json` | stdio 由 Cursor 拉起；HTTP 需先启动 GUI 服务 |
| Cline（VS Code） | stdio 或 Remote MCP | Cline 侧栏 MCP Servers → Installed / Remote Servers | 图形界面粘贴 JSON 或填 URL；权限提示需逐项确认 |
| VS Code 原生 MCP | stdio 或 HTTP | `.vscode/mcp.json` | 顶层键是 `servers`，不是 `mcpServers` |
| curl / 自写脚本 | HTTP | `POST http://127.0.0.1:8765/mcp` | 适合自动化验证和多客户端共享 |

- **stdio**：由客户端启动进程，客户端退出进程即结束；适合单客户端、无需常驻。
- **HTTP/SSE**：由 GUI「一键启动 MCP」或 `start_mcp.bat --http` 常驻；适合 Cursor/Cline
  同时连接、或让脚本反复调用。GUI 关闭或「停止 MCP」会结束服务。

### 先验证命令（所有客户端通用）

在项目根目录执行，确认 Python、路径和服务版本都正确：

```bat
cd C:\path\to\Badger
.venv\Scripts\python.exe mcp_server.py --version
start_mcp.bat --version
```

预期输出：

```text
Badger MCP 1.3.9
```

再确认 Frida 绑定可用：

```bat
.venv\Scripts\python.exe -c "import frida; print(frida.__version__)"
```

如果这里报 `ModuleNotFoundError`，说明客户端将使用错误的 Python。配置里必须写项目
`.venv` 的**绝对路径**，不要依赖系统 `python`、`py` 或 `PATH`。Windows 路径建议用正斜杠
`C:/path/to/Badger/...`；JSON 字符串内不要再给路径加引号。

### Linux 服务端 CLI 排查

`main.py --cli` 不导入 Qt/PySide6，适合在无桌面的 Linux 服务器上排查 MCP 部署。
它直接调用与 JSON-RPC 相同的工具处理器，不需要 AI 客户端。

```bash
# 环境诊断：Python、adb、AVD、Frida、Hook/分析目录读写权限
python3 main.py --cli --doctor

# 查看全部工具，或按名称/说明过滤
python3 main.py --cli --list-tools
python3 main.py --cli --list-tools adb

# 调用单个工具，参数为 JSON；--json 输出单行，便于 jq
python3 main.py --cli --tool system_status --json
python3 main.py --cli --tool adb_shell \
  --args '{"command":"getprop ro.product.cpu.abilist"}'

# 交互模式：help、tools、call、doctor、json on|off、quit
python3 main.py --cli
```

如果 MCP 服务已经常驻，CLI 可连接该服务，避免两个进程同时占用 adb/Frida 会话：

```bash
bash ./start_mcp.sh --http 127.0.0.1:8765     # 终端 1
python3 main.py --cli --url http://127.0.0.1:8765/mcp --doctor
python3 main.py --cli --url http://127.0.0.1:8765/mcp --tool system_status --json
```

`--url` 只发 JSON-RPC 到 `/mcp`，`--doctor` 额外读取 `/health`，返回远端服务的
`system_status`。`start_mcp.sh` 本身也接受同一组选项，例如
`bash ./start_mcp.sh --cli --doctor`。管道输入同样可用：

```bash
printf 'call system_status\nquit\n' | python3 main.py --cli --url http://127.0.0.1:8765/mcp
```

### Claude Desktop 配置

先完全退出 Claude Desktop（包括托盘进程），再编辑：

- Windows：`%APPDATA%\Claude\claude_desktop_config.json`
- macOS：`~/Library/Application Support/Claude/claude_desktop_config.json`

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

macOS 把 `command` 改为项目内的 `.../.venv/bin/python`，其余结构相同。如果文件里已有其他
`mcpServers`，把 `badger` 条目合并进去，不要覆盖整个文件。`env` 是可选的兼容项；服务端
自身已固定 UTF-8。

保存后从开始菜单/托盘彻底重启 Claude Desktop，再在对话工具列表里确认出现 `Badger`
和 68 个工具。GUI「AI 自动化」页的「复制客户端配置」生成的 JSON 与本例结构一致，可直接
替换其中的绝对路径使用。

### Cursor 配置

项目级配置写入 `.cursor/mcp.json`（只对当前项目生效）；全局配置写入
`%USERPROFILE%\.cursor\mcp.json`（Windows）或 `~/.cursor/mcp.json`。stdio 示例：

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

HTTP/Streamable HTTP 示例（先在 GUI 点「一键启动 MCP」，并保持 GUI 运行）：

```json
{
  "mcpServers": {
    "badger": {
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

GUI 的「复制 HTTP 配置」会按**当前实际端口**生成同样的 `url` 配置；端口被占用时可能是
`8766` 或更高，必须以界面显示为准。保存后在 Cursor 的 MCP 面板点刷新/重载，或重启
Cursor。若客户端要求选择传输类型，`/mcp` 选 Streamable HTTP；老版本只支持 SSE 时改用
`http://127.0.0.1:8765/sse`，两者不要同时配置。

### Cline 配置

在 VS Code 侧栏打开 Cline → **MCP Servers** → **Installed** → **Configure MCP Servers**，
把下面的 stdio JSON 合并进配置文件：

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

远程服务在 **Remote Servers** 中添加 URL：Streamable HTTP 填
`http://127.0.0.1:8765/mcp`，SSE 填 `http://127.0.0.1:8765/sse`，传输类型与 URL 必须匹配。
Cline 会为 `adb_shell`、`app_install`、`capture_start` 等工具弹出确认；只对授权目标
勾选自动批准。

### VS Code / 通用 JSON 客户端

VS Code 原生 MCP 的 `.vscode/mcp.json` 使用 `servers` 和 `type`：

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

HTTP 版本把 `type` 改为 `http`，并删除 `command`/`args`，改用：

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

其他通用客户端若使用 `mcpServers`，直接套用 Claude/Cursor 的 stdio 结构；若只支持
`url`，使用 GUI 复制的 HTTP 配置。不要把 `command` 写成
`"C:/.../python.exe C:/.../mcp_server.py"` 一整条字符串，否则客户端不会拆分参数。

### HTTP/SSE 手动启动与端点

默认端口：

```bat
start_mcp.bat --http 127.0.0.1:8765
```

Linux / macOS：

```bash
bash ./start_mcp.sh --http 127.0.0.1:8765
```

GUI 会从 `8765` 开始寻找空闲端口（`8765..8795`），并在状态栏显示实际 URL。端点：

| 方法 | 路径 | 用途 |
|---|---|---|
| `POST` | `/mcp` | Streamable HTTP JSON-RPC 请求/响应 |
| `GET` | `/mcp` | SSE 事件流（兼容别名） |
| `GET` | `/sse` | SSE 事件流，先返回 `endpoint` 事件 |
| `POST` | `/messages?session_id=...` | SSE 会话的 JSON-RPC 消息入口 |
| `GET` | `/health` | 健康检查，返回版本、协议、传输方式和工具数 |
| `DELETE` | `/mcp` | 结束会话 |

健康检查：

```bash
curl -s http://127.0.0.1:8765/health
```

预期返回（字段顺序可能不同）：

```json
{"ok":true,"server":"Badger","version":"1.3.9","protocol":"2024-11-05","transport":"http","tools":68}
```

手工验证 `initialize`、`tools/list` 和 `system_status`（Git Bash / WSL / macOS / Linux）：

```bash
curl -s -X POST http://127.0.0.1:8765/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  --data-binary @- <<'JSON'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"curl","version":"1.0"}}}
JSON

curl -s -X POST http://127.0.0.1:8765/mcp \
  -H "Content-Type: application/json" \
  --data-binary '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'

curl -s -X POST http://127.0.0.1:8765/mcp \
  -H "Content-Type: application/json" \
  --data-binary '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"system_status","arguments":{}}}'
```

SSE 调试：

```bash
curl -N http://127.0.0.1:8765/sse
```

先收到 `event: endpoint` 和 `/messages?session_id=...`，再把 JSON-RPC POST 到该地址；
服务端每 15 秒发送一次 `: ping` 保活。GUI 启动的服务默认只监听 `127.0.0.1`，浏览器跨域
请求仅接受 `localhost` / `127.0.0.1` 来源，其他 `Origin` 的 `POST`/`DELETE` 返回 403，避免
任意网页借本机 MCP 执行 ADB 命令。勾选「允许局域网访问（0.0.0.0）」后服务绑定所有网卡，
`Host` 校验随之放开；服务本身没有认证，仅限可信局域网，并建议用防火墙限制来源网段，
不要把端口映射到公网。

### 本地与远程配置

本地 stdio 与 `127.0.0.1` HTTP 的客户端 JSON 见上文；完整的本地/远程示例（Claude Desktop、
Cursor、Cline、VS Code、LAN、SSH 隧道、验证命令与安全边界）见
[docs/mcp-config.md](docs/mcp-config.md)。

跨机器优先 SSH 隧道，服务端保持回环绑定：

```bash
ssh -N -L 8765:127.0.0.1:8765 user@server
```

客户端仍填 `http://127.0.0.1:8765/mcp`，`Host` 校验与回环限制都不变。

只有在可信 LAN、且防火墙已限制来源网段时才绑定所有网卡：

```bat
start_mcp.bat --http 0.0.0.0:8765
```

该模式下没有鉴权，68 个工具对所有可达主机开放；不要把端口直接映射到公网，公网访问需
TLS 反向代理并叠加 Basic Auth/mTLS。

### GUI 按钮对应关系

| 按钮 | 实际行为 | 适用场景 |
|---|---|---|
| **MCP 自检** | 启动真实 stdio 子进程，执行 `initialize` + `tools/list`，随后退出 | 验证 Python、脚本路径和 68 个工具，不常驻 |
| **一键启动 MCP** | 后台启动 `mcp_server.py --http`，默认绑定 `127.0.0.1`，状态变为 `HTTP 运行中 · 68 个工具` | Cursor/Cline/脚本共享服务；关闭 GUI 即结束 |
| **允许局域网访问（0.0.0.0）** | 启动前勾选，改为绑定所有网卡；界面和复制配置使用本机 LAN IP | 跨机器直连；服务无鉴权，仅限可信局域网并配合防火墙 |
| **复制客户端配置** | 生成 `mcpServers` + `command`/`args` 的 stdio JSON | Claude Desktop、Cline、Cursor 的 stdio 模式 |
| **复制 HTTP 配置** | 生成当前实际端口的 `{"url": "..."}` JSON | Cursor/Cline 的 Remote/HTTP 模式 |
| **复制命令** | 复制 `"<python>" "<mcp_server.py>"` | 终端手工启动、排查客户端拉起失败 |

MCP 的活动记录在**左侧「MCP 日志」模块**（「运行日志」之后）。`analysis/mcp.log` 由 `mcp_server`
进程自己追加，连客户端自行拉起的 stdio 进程也写同一个文件，因此 AI 每次调用都会实时出现在页面上：

```
17:18:55 [INFO][MCP] initialize cline 3.0 protocol=2024-11-05
17:18:55 [INFO][MCP] -> system_status {}
17:18:55 [INFO][MCP] <- system_status ok 91ms 1132B
```

失败/异常行标红；`清空` 只清视图、不删文件；`打开日志` 打开 `analysis/mcp.log`，
`打开进程输出` 打开 HTTP 子进程的 stderr `analysis/mcp_server.log`。页面底部显示两个文件的路径与大小，
活动文件超过 4 MiB 时自动只保留最后 512 KiB。

### 配置后的验证清单

1. 在终端运行 GUI 复制的「启动命令」并在末尾加 `--version`，应输出 `Badger MCP 1.3.9`。
2. GUI 点「MCP 自检」，应提示 `自检通过 · 68 个工具`，协议为 `2024-11-05`。
3. HTTP 模式访问 `/health`，`tools` 必须是 `68`，`transport` 是 `http`。
4. 客户端里调用 `system_status`，确认 `adb_online`、`frida_version`、`devices` 与
   `adb_error` 符合预期。
5. 再调用 `adb_devices` 或 `app_list`。若这里失败，先修设备/adb，不要怀疑 MCP 握手。
6. 工具列表为空或少于 68 个，通常是客户端缓存了旧配置：完全退出客户端再启动，或删除
   旧的 MCP 进程后重试。

### 常见故障排查

| 现象 | 常见原因 | 处理 |
|---|---|---|
| 客户端工具列表没有 `Badger` | JSON 语法错误、改错文件、未重启客户端 | 用 JSON 校验器检查；确认顶层是 `mcpServers`（VS Code 是 `servers`）；彻底退出客户端 |
| `[WinError 2]` / `spawn ... ENOENT` | `command` 路径不存在或用了 `~` | 写绝对路径；先在同一终端执行该路径的 `--version` |
| `ModuleNotFoundError: No module named 'frida'` | 用了系统 Python，不是项目 `.venv` | `command` 指向 `.venv/Scripts/python.exe`；重装 `requirements.txt` |
| 路径含空格时启动失败 | 把整条命令塞进 `command`，或给 JSON 值加了额外引号 | `command` 只放 exe，脚本放 `args` 数组；值内不要加引号 |
| 进程启动后立即退出 | `mcp_server.py` 导入失败、参数错误、工作目录不对 | 去掉客户端，手动执行复制出的完整命令看 stderr |
| HTTP `Connection refused` | 没有启动服务，或客户端用了旧端口 | GUI 点「一键启动 MCP」；按界面实际端口更新配置 |
| HTTP 404 | 路径写成 `/`、`/api` 或 SSE/Streamable 混用 | POST 用 `/mcp`；SSE 用 `/sse` 或 `GET /mcp` |
| HTTP 403 `origin not allowed` | 客户端带了非回环 `Origin`（CORS 仍只允许本机来源）；或未勾选局域网访问却从其他机器连接 | 非浏览器 MCP 客户端通常不发 `Origin`；LAN 访问先在 GUI 勾选「允许局域网访问（0.0.0.0）」并用本机 IP，浏览器跨机访问仍会被拒绝 |
| 中文乱码 | 旧终端代码页或客户端未按 UTF-8 解码 | 设置 `PYTHONIOENCODING=utf-8`；Windows 终端可 `chcp 65001`；服务端固定 UTF-8 |
| `tools/list` 只有旧工具 | 客户端缓存/旧进程仍在运行 | 结束旧 MCP 进程，重启客户端；确认版本 `1.3.9` |
| `adb devices` 为空 | MCP 进程找不到项目 adb，或设备未授权 | 配置 `--adb` 绝对路径；先在 GUI 里确认设备在线 |
| `frida-server` 未运行 | 设备无 root、未部署或被杀 | GUI 点「推送并启动 frida-server」；模拟器 `adb root`，真机 `su` |
| `apk_analyze` 超时 | jadx 大 APK 耗时超过客户端默认超时 | 改用 GUI 分析，或提高客户端工具超时；先「仅拉取 APK」再分析 |
| 端口被占用 | 另一个 MCP/HTTP 服务占用 `8765` | 使用 GUI 显示的实际端口；重新复制 HTTP 配置 |

MCP 的 `adb_shell`、`app_install`、`proxy_start` 能力较强，只在自有或已获书面授权的
设备/应用上使用；不要把本机 HTTP 服务暴露给不受信任的客户端。

### MCP 工具

| 分组 | 工具 |
|---|---|
| 环境 | `system_status`、`adb_devices`、`select_device`、`adb_connect`、`adb_shell` |
| 自动化编排 | `auto_device`、`auto_reverse`、`auto_capture`、`auto_hook`、`auto_api_recon`、`auto_app_pentest` |
| 模拟器 | `emulator_list`、`emulator_start`、`emulator_wait`、`emulator_stop` |
| 应用 | `app_list`、`app_details`、`app_install`、`app_launch`、`app_stop` |
| Frida | `hooks_list`、`hook_generate`、`frida_server_start`、`frida_session_start`、`frida_script_load`、`frida_session_stop` |
| 捕获 | `capture_start`、`capture_poll`、`capture_stop` |
| 流量 / 发包 | `traffic_search`、`traffic_get`、`http_send`、`http_replay` |
| 服务端 API | `api_surface`、`api_scan` |
| 代理 | `proxy_start`、`proxy_stop`、`proxy_status`、`proxy_endpoints`、`proxy_export_har` |
| 日志 | `logcat_start`、`logcat_poll`、`logcat_stop` |
| APK | `apk_pull`、`apk_analyze`、`apk_decompile` |
| 反编译源码 | `analysis_packages`、`analysis_files`、`analysis_read`、`analysis_search`、`analysis_findings` |
| 加密分析 | `crypto_analyze`、`crypto_transform` |
| 客户端安全 | `security_checklist`、`apk_security_audit`、`source_security_audit`、`device_security_audit`、`traffic_security_audit`、`security_report` |
| ADBSpy | `adbspy_start`、`adbspy_stop`、`adbspy_status` |
| UI | `ui_dump`、`ui_tap`、`ui_text`、`ui_swipe`、`screen_capture` |
| 提示 | `pentest_workflow` |

`capture_poll` 与 `logcat_poll` 使用游标：把上次返回的 `cursor` 作为下一次 `after`，避免重复读取。

#### 自动化编排（授权测试）

六个高层工具把常用步骤串起来，底层工具仍可单独调用：

| 工具 | 一次完成 |
|---|---|
| `auto_device` | 启动/选择 AVD 或 adb 设备，安装 APK，启动包 |
| `auto_reverse` | 拉取/反编译 APK，扫描敏感信息，APK 审计，源码审计，生成 Hook |
| `auto_capture` | 启动代理/SSL 绕过，采集流量，端点清点，HAR 导出，流量审计 |
| `auto_hook` | 按场景生成并加载 Hook；已有同包 Frida 会话时直接注入 |
| `auto_api_recon` | 合并反编译源码与已捕获流量，提取 Web API/URL/JS，静态审计 JS 端点、source map、密钥与 DOM sink，写 agent handoff |
| `auto_app_pentest` | 证书/代理 + 有界 UI 自动点击 + 抓包归因 + API/JS 清点 + 可选 `api_scan` + HAR + agent handoff |

```json
{"name":"auto_device","arguments":{"avd":"Pixel_API_34","apk_path":"target.apk","package":"com.example.target"}}
{"name":"auto_reverse","arguments":{"package":"com.example.target","topics":["crypto","network"],"top":30}}
{"name":"auto_capture","arguments":{"package":"com.example.target","wait_seconds":15,"scan":false}}
{"name":"auto_hook","arguments":{"package":"com.example.target","scenario":"crypto","load":true}}
{"name":"auto_api_recon","arguments":{"package":"com.example.target","decompile":true,"fetch_js":true}}
{"name":"auto_app_pentest","arguments":{"package":"com.example.target","crawl":true,"decompile":true,"scan":false}}
```

`auto_capture` 与 `auto_app_pentest` 的 `scan` 默认 `false`，不会主动发包；只有显式开启才调用 `api_scan`，且只使用已捕获端点。`auto_app_pentest` 的 UI 点击默认跳过退出/注销/删除/支付/解绑等文本，不填写输入框；WebView/Flutter/游戏界面可能无法完整遍历。
`auto_reverse` 的审计结果会截断为摘要，完整发现用 `analysis_findings` / `analysis_read` 读取。
若 `auto_reverse` 使用了自定义 `output_dir`，调用 `auto_hook(..., sources_dir=<output_dir>/jadx/sources)` 指定源码根目录。

### AI 主动发包与重放

| 工具 | 参数 | 作用 |
|---|---|---|
| `traffic_search` | `host`、`method`、`contains`、`status`、`source`、`after`、`limit` | 过滤代理/Frida/AI 产生的流量，返回 `id`、状态、耗时、来源与 `cursor`，不返回 Body |
| `traffic_get` | `id` | 取单条完整请求/响应包，可直接交给 `crypto_analyze` / `crypto_transform` |
| `http_send` | `method`、`url`、`headers`、`body`、`body_base64`、`timeout`、`verify_tls`、`follow_redirects` | 从主机直发原始 HTTP/1.1，自动补 `Host`/`Content-Length`，结果进入捕获缓冲区 |
| `http_replay` | `id` + `method`/`url`/`headers`/`set_headers`/`remove_headers`/`body` | 按抓到的原始包改包重放，未覆盖的头（Cookie、Authorization）继续沿用 |

`headers` 三种写法都接受：原始 `Name: value` 多行文本、JSON 对象、`[{"name","value"}]` 列表。
重放结果标记 `source=mcp-replay` 与 `replay_of=<原 id>`；`http_send` 标记 `source=mcp`。
两者都会 `capture.add`，因此 GUI 表格、`capture_poll`、`traffic_search` 与 HAR 导出都能看到。

```json
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"http_send","arguments":{"method":"POST","url":"https://api.example.com/v1/login","headers":"Content-Type: application/json","body":"{\"user\":\"test\"}"}}}
{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"traffic_search","arguments":{"host":"api.example.com","method":"POST","source":"mcp"}}}
{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"http_replay","arguments":{"id":1,"set_headers":{"X-User-Id":"2"},"body":"{\"user\":\"admin\"}"}}}
```

注意：`http_send`/`http_replay` 由主机侧发起，不带设备会话、App 的 UA/证书或客户端签名逻辑；
需要还原 App 行为时优先用 `http_replay` 并补齐签名头，必要时再回到设备上触发。

### 服务端 API 测试（api_surface / api_scan）

服务端测试只使用**已捕获的流量**，不主动爬站或扫外网；每条探测请求都经过代理/捕获通道记录，
因此在 GUI 表格、`traffic_search` 与 HAR 导出里都能复核。

GUI 入口在「API 捕获」页的「服务端测试」：先选择主机，表格列出端点、状态码、鉴权头和测试提示；
勾选检查项、设置请求预算后点「扫描选中」或「扫描全部」，发现按级别显示在下方，双击可查看完整
请求/响应与修复建议。扫描结果同时写入 `analysis/<包名>/server_findings.json`（包名有效时）。

| 工具 | 参数 | 作用 |
|---|---|---|
| `api_surface` | `host`、`source`、`limit` | 按 `方法 + scheme://host/路径模板` 聚合端点；数字/UUID/长 hex 归一为 `{id}`/`{uuid}`/`{hex}`；返回查询参数名、JSON/表单字段名、鉴权头、状态码、Content-Type 与测试提示 |
| `api_scan` | `ids`、`host`、`checks`、`max_requests`、`timeout`、`package` | 在请求预算内重放探测：`unauth` 去鉴权后仍 2xx、`idor` 对象号 +1 后响应变化、`cors` 回显任意 `Origin`、`methods` 读 `Allow`、`errors` 命中异常/路径信息；`package` 合法时落盘 |

`checks` 默认全部执行。探测结果结构：

```json
{"ok":true,"checks":["errors","unauth","idor","cors","methods"],"requests":12,
 "findings":[{"check":"unauth","severity":"high","title":"去除鉴权头后仍返回成功",
              "endpoint":"GET https://api.example.com/api/users/{id}","evidence":"...",
              "request":{...},"response":{...},"recommendation":"..."}],
 "summary":{"total":4,"high":2,"medium":1,"low":1,"info":0}}
```

```json
{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"api_surface","arguments":{"host":"api.example.com"}}}
{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"api_scan","arguments":{"host":"api.example.com","checks":["unauth","idor"],"max_requests":20,"package":"com.example.target"}}}
{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"security_report","arguments":{"package":"com.example.target","include_server":true}}}
```

- 探测请求标记 `source=mcp-probe`；`max_requests` 是硬上限（1–200），达到后返回 `truncated=true`。
- 2xx 但响应体是登录页/错误 JSON 时按软失败处理，不报未授权。
- IDOR 只看「编号 +1 后仍 2xx 且响应体变化」，属于初筛；确认越权需人工核对资源归属。
- `security_report(include_server=true)` 会读取 `analysis/<包名>/server_findings.json`，在报告中增加「服务端 / API 探测」章节并并入总发现表。

### 自动反编译与 Hook 生成（apk_decompile / hook_generate）

```text
apk_decompile(package) 或 apk_decompile(apk_path="app.apk")
→ analysis/<包名>/jadx/sources
→ hook_generate(package, topics=["crypto","network","root","storage","native"])
→ hook_scripts/generated/gen_<包名>_<主题>.js
→ frida_script_load(name="generated/gen_<包名>_crypto.js")
```

- `apk_decompile` 复用 GUI 同款 jadx 探测（`tools/jadx` 或 `jadx_path`），支持 `clean` 与超时；返回 `java_files`、包前缀、`log_tail`，源码可直接交给 `analysis_read`/`analysis_search`。
- `hook_generate` 先按主题正则扫描源码中的类与方法（每类最多 12 个方法、每主题最多 60 个类），再用固定模板生成 `Java.perform` 脚本；同时附带 Cipher/MessageDigest、OkHttp、`Runtime.exec`/Debug、SharedPreferences/SQLite、`System.loadLibrary` 等框架级兜底。
- 脚本以 LF 写入，`hook_scripts/generated/` 默认不纳入版本控制；`hooks_list` 会以 `generated/<文件名>` 列出，`frida_script_load` 支持相对名与基名解析。
- 生成的脚本只是起点：混淆/加固、Native 自实现算法或服务端下发代码仍需人工补充。

### AI 渗透测试工作流

```text
system_status → adb_devices
→ emulator_start(avd, wait=true) 或 adb_connect(127.0.0.1:7555)
→ app_install(apk_path) → app_launch(package)
→ capture_start(package, mode="spawn")
→ 用户操作 App 触发 API；或 ui_dump / ui_tap / ui_text 驱动
→ capture_poll(after=cursor) / logcat_poll(after=cursor)
→ traffic_search(host, method, contains, status) → traffic_get(id)
→ crypto_analyze / crypto_transform（解密参数或签名）
→ http_replay(id, set_headers, body) 或 http_send(url, headers, body) 验证越权/注入
→ traffic_search(source="mcp-replay") 对比响应差异
→ api_surface(host) → api_scan(host/ids, checks=[unauth,idor,cors,methods,errors], package=...)
→ screen_capture / ui_dump 取证
→ apk_pull(package) → apk_analyze(package, use_jadx=true) 或 apk_decompile(package)
→ analysis_packages → analysis_search / analysis_read / analysis_findings
→ hook_generate(package, topics=[...]) → frida_script_load(name="generated/...")
→ apk_security_audit / source_security_audit
→ device_security_audit / traffic_security_audit
→ security_checklist → security_report(include_server=true)
→ capture_stop / logcat_stop
```

MCP 调用示例：

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"system_status","arguments":{}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"capture_start","arguments":{"package":"com.example.target","mode":"spawn"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"capture_poll","arguments":{"after":0,"limit":50}}}
```

## Android 渗透测试成果

以下为使用 Badger 对 **Termux 定制重打包构建（`com.termux`）** 进行的授权客户端安全测试。目标为 Android 15 模拟器（`SM-A5360`，`127.0.0.1:7555`）上的 `com.termux` 0.118.3（versionCode 1002，minSdk 24 / targetSdk 28）。测试使用 Badger 的 ADB/MCP、jadx 反编译、APK 清单审计，以及系统 `am`、`content`、`run-as`、`uiautomator` 命令；下列 8 项均注明验证方式，服务端类测试不适用。

> 目标为定制重打包构建，v2 签名证书为 `CN=APK Signer, OU=Earth, O=Earth`，不是 Termux 官方/F-Droid 证书；结论不直接等同于上游 Termux 官方发布版。

### 结论摘要

| ID | 严重性 | 问题 | 验证方式 |
|---|---|---|---|
| V1 | 严重 | `TermuxFileReceiverActivity` 路径穿越 → 任意文件写入 | 动态实测 |
| V2 | 严重 | V1 写入 `$PREFIX/etc/profile.d/*.sh` → Termux UID 命令执行 | 动态实测（端到端） |
| V3 | 高 | `debuggable=true` → `run-as` 读取私有数据 | 动态实测 |
| V4 | 高（供应链） | 非官方 v2 签名重打包 | 静态核实 |
| V5 | 低 | `SettingsActivity` 导出且无权限 | 清单核实 |
| V6 | 低 | 动态广播未校验来源 | 代码核实 |
| V7 | 中（默认不可利用） | `RunCommandService` 导出 + dangerous 权限 + 策略门 | 动态实测（默认阻断） |
| V8 | 信息 | `TermuxDocumentsProvider` 路径未规范化 | 代码核实 |

### V1 路径穿越 → 任意文件写入

**组件**：`com.termux/.filepicker.TermuxFileReceiverActivity`，导出且未声明 `android:permission`。`targetSdk=28` 使带 `SEND`/`VIEW` intent-filter 的组件默认导出，第三方应用可直接拉起。

**根因**：`handleContentUri()` 直接使用 Provider 返回的 `_display_name` 作为文件名；TEXT 分支把 `EXTRA_TITLE`/`EXTRA_SUBJECT` 拼上 `.txt` 后同样直接使用。`saveStreamWithName()` 只用 `new File(receiveDir, attachmentFileName)` 拼接，没有 `getCanonicalPath()`、前缀校验或 `..` 过滤：

```java
File receiveDir = new File(TERMUX_RECEIVEDIR);          // ~/downloads
File outFile = new File(receiveDir, attachmentFileName); // 未规范化
FileOutputStream f = new FileOutputStream(outFile);
```

**复现**（TEXT 分支）：

```bash
adb shell am start -W \
  -n com.termux/com.termux.filepicker.TermuxFileReceiverActivity \
  -a android.intent.action.SEND -t text/plain \
  --es android.intent.extra.TEXT 'BADGER_TRAVERSAL_POC' \
  --es android.intent.extra.TITLE '../../poc-badger-traversal.txt'
```

保存对话框显示 `../../poc-badger-traversal.txt.txt`；点击 `EDIT` 后落盘到：

```text
/data/data/com.termux/files/poc-badger-traversal.txt.txt
```

内容为 `BADGER_TRAVERSAL_POC`，长度 20 字节。STREAM 分支使用恶意 Provider 返回 `_display_name=../../usr/etc/profile.d/zz-badger-poc.sh`，同样可写入 `$PREFIX/etc/profile.d/`。

**影响**：可覆盖或新建 Termux 沙箱内任意可写文件，包括 shell 配置、`$PREFIX` 脚本、`~/bin`、`~/.termux/*`；一次点击即可完成写入。

**修复**：写入前 `getCanonicalFile()` 并校验路径必须位于 `downloads` 前缀内；拒绝 `/`、`\`、`..`；非必要将组件设为 `exported="false"`，确需分享时加签名权限并只接受 `content://` 流。

### V2 任意文件写入 → Termux 上下文命令执行

**链条**：第三方应用 → 导出接收器 → 路径穿越写 `$PREFIX/etc/profile.d/zz-badger-poc.sh` → 用户下次打开 Termux 或新建会话 → 登录 shell 源入 `profile.d/*.sh` → 攻击者脚本以 Termux UID 执行。

**根因**：`files/usr/etc/profile` 会遍历并源入 `etc/profile.d/*.sh`；`TermuxSession` 以 login shell 启动。写入的脚本为：

```bash
id > /data/data/com.termux/files/home/badger-rce-proof.txt
echo BADGER_RCE >> /data/data/com.termux/files/home/badger-rce-proof.txt
```

**复现**：用恶意 Provider 触发 STREAM 分支，保存对话框显示 `../../usr/etc/profile.d/zz-badger-poc.sh`；点击 `EDIT` 后文件为 132 字节。`am force-stop com.termux` 再启动 Termux，证明文件出现，内容为：

```text
uid=10060(u0_a60) gid=10060(u0_a60) groups=10060(u0_a60),3003(inet),9997(everybody),20060(u0_a60_cache),50060(all_a60)
BADGER_RCE
```

**影响**：以 Termux 应用身份执行任意代码，可读取后续放入 Termux 的 SSH 私钥、云 token、shell 历史，并可借 `profile.d` 持久化。该身份持有已授权的存储、通知和网络权限。

**另一条即时执行链**：`TermuxFileReceiverActivity` 在点击 `EDIT` 后若 `$HOME/bin/termux-file-editor` 存在，会通过 `ACTION_SERVICE_EXECUTE` 立即执行。本机该文件不存在，未复现；若用户已配置编辑器，同一次点击即可触发。

**修复**：同 V1；并将 `profile.d`、`$PREFIX/etc` 放在接收器不可写的路径之外，或在写入前强制目标必须位于 `downloads`。

### V3 debuggable → 私有数据读取

**根因**：manifest 中 `android:debuggable="true"`，运行时 `pkgFlags=[ DEBUGGABLE ... ]`。`run-as com.termux` 可直接进入应用 UID 并读取私有目录。

**复现**：

```bash
adb shell run-as com.termux id -u          # 10060
adb shell run-as com.termux id -Z          # u:r:runas_app:s0:...
adb shell run-as com.termux cat shared_prefs/com.termux_preferences.xml
adb shell dumpsys package com.termux | grep -E 'versionName|flags=\['
```

`shared_prefs/com.termux_preferences.xml` 可读，`current_session` 为本地终端会话 UUID（截图中已打码），另有 `log_level` 等配置。当前 prefs 没有凭据，但同一机制会覆盖后续 SSH 密钥、shell 历史等文件。

**影响**：任何获得 adb 授权的主机可读取全部私有数据并以应用 UID 执行代码；与 V2 组合可无 UI 持久化。

**修复**：release 构建关闭 `debuggable`；移除 `sharedUserId`；敏感数据不明文存储。

### V4 非官方证书重打包（供应链）

静态审计记录：

```text
apksigner verify --print-certs base.apk
Verifies
Verified using v2 scheme (APK Signature Scheme v2): true
Signer #1 certificate DN: CN=APK Signer, OU=Earth, O=Earth
```

仅 v2 签名（v1/v3 均 false），证书为通用自签名 DN，不是 Termux 官方/F-Droid 证书。结合 `debuggable=true`、`sharedUserId=com.termux`、`targetSdk=28`，判定为自建/重打包构建。

> 工具聚合报告曾标记“未发现 APK 签名”，与 `apksigner` 实测不符；该包有 v2 签名，问题在证书来源不可信。

**影响**：若经非可信渠道分发，攻击者可替换任意代码且不影响安装（同签名可升级），并借 `sharedUserId` 继承历史数据。

**修复**：仅分发官方签名构建；校验证书指纹与发布渠道一致。

### V5 SettingsActivity 导出无权限（低）

`com.termux.app.activities.SettingsActivity` 在 manifest 中 `android:exported="true"` 且无 `android:permission`：

```bash
adb shell am start -W -n com.termux/.app.activities.SettingsActivity
```

可正常拉起。影响限于展示或切换设置，未发现越权写入路径。建议改为 `exported="false"`。

### V6 动态广播未校验来源（低）

`TermuxActivity` 注册 `com.termux.app.reload_style`、`com.termux.app.request_storage_permissions` 时未传 `broadcastPermission`，action 为全局字符串。任意应用可触发 UI 重载或权限请求提示。建议使用应用内 action 或签名权限。

### V7 RunCommandService（中，默认不可利用）

manifest 中 `RunCommandService` 导出，声明 `android:permission="com.termux.permission.RUN_COMMAND"`（dangerous，安装期授予），action 为 `com.termux.RUN_COMMAND`。服务在 `onStartCommand` 中先检查 `PluginUtils.checkIfAllowExternalAppsPolicyIsViolated()`，要求 `~/.termux/termux.properties` 的 `allow-external-apps=true`；默认值为 false。

**实测**：默认配置下 `am start-foreground-service ...` 返回：

```text
RunCommandService requires `allow-external-apps` property to be set to `true` in `~/.termux/termux.properties` file.
```

将属性改为 true 后，同一命令可执行脚本，说明策略门是唯一阻断点。测试结束后已恢复默认注释状态。结论：默认配置不可利用；开启该属性后，持有 `RUN_COMMAND` 权限的应用可执行任意命令（文档化设计）。

### V8 TermuxDocumentsProvider 路径未规范化（信息）

`TermuxDocumentsProvider.getFileForDocId()` 直接 `new File(docId)`，没有 canonical 校验；但 provider 声明 `android.permission.MANAGE_DOCUMENTS`（系统级），第三方应用不可达，当前不构成可利用漏洞。建议仍补 canonical 校验作为纵深防御。

### 服务端类测试项：不适用

Termux 是纯本地终端，没有 HTTP API、没有内置 sshd、没有监听端口。运行时检查未发现 uid 10060 的监听套接字，`files/usr/etc/ssh` 与 `files/home/.ssh` 均不存在。弱口令、任意用户登录、JWT/token 接管、注册/重置、SQLi、任意文件上传、个人信息接口泄露等服务端测试项均不适用；`current_session` 是本地终端会话 UUID，不是认证令牌。

设备上 27042(Frida)、8000、44397、5555 等端口属于 uid 0 或其他组件，与 `com.termux` 无关，未纳入本目标结论。

### 证据截图

![V1 路径穿越写入对话框](docs/screenshots/android-pentest-01-traversal.png)

![V2 写入 profile.d 后以 Termux UID 执行](docs/screenshots/android-pentest-02-rce.png)

![V3 debuggable、run-as 与 v2 签名](docs/screenshots/android-pentest-03-debuggable.png)

### Cyber 接入 Badger MCP

![Cyber 的 MCP 管理页接入 Badger](docs/screenshots/android-pentest-05-cyber-mcp.png)

Cyber 的「MCP 管理」页把 Badger 作为外部 MCP 接入：`badger` 显示已连接、68 个工具，传输为 HTTP，右侧按需启用工具。图中 URL 的局域网地址已隐去。

### Cyber 漏洞扫描记录

![Cyber 漏洞扫描结果（历史记录）](docs/screenshots/android-pentest-04-cyber-findings.png)

该图是测试阶段 Cyber 平台导出的 4 条发现记录。记录早于复核，其中 `termux-url-opener` 条目未能复现，已从 V1–V8 结论中移除；本图仅作为扫描过程留存，最终结论以正文为准。

### 修复优先级

1. **P0**：`TermuxFileReceiverActivity` 写入前做 `getCanonicalPath()` + `downloads` 前缀校验，拒绝 `..`/分隔符；非必要设 `exported="false"`。
2. **P0**：release 关闭 `debuggable`，移除 `sharedUserId=com.termux`。
3. **P1**：`profile.d`/`$PREFIX/etc` 增加写入来源校验；`termux-file-editor` 调用前校验文件归属与路径。
4. **P2**：收敛 `SettingsActivity` 导出；动态广播改应用内 action；`RunCommandService` 保持默认策略关闭。
5. **P3**：Provider 路径 canonical 校验；native 开启 stack protector；`targetSdk` 升级到 34+ 并显式声明 `android:exported`。

## 内置 Hook 脚本

| 脚本 | 作用 |
|---|---|
| `universal_ssl_bypass.js` | TrustManager / OkHttp CertificatePinner / HostnameVerifier / WebView SSL 错误 / OpenSSL 校验绕过 |
| `anti_emulator.js` | Build/SystemProperties/电话标识伪装，模拟器文件与包隐藏（含 native 属性） |
| `emulator_abi.js` | 把 `/proc/self/exe` 首读的 `e_machine` 伪装为 AArch64，并把 `DexHelper-x86*` 路径改写为 `DexHelper`；用于只带 arm64 库的 SecNeo 壳在 x86_64 模拟器上选对 ABI |
| `root_bypass.js` | su/Magisk/KernelSU 路径与包隐藏、Build 属性伪装、root 命令拦截 |
| `anti_debug.js` | `isDebuggerConnected` / `waitForDebugger` / 调试属性 |
| `frida_bypass.js` | 实验性 Frida 检测绕过：隐藏 frida 包/文件/进程与 readlink 目标，清理 `/proc` maps/status/task/net 端口，过滤 `dl_iterate_phdr` 模块名并拦截 27042/27043 连接，伪装 `TracerPid`、pthread/线程名和 `ptrace(PTRACE_TRACEME)`；不覆盖内核隐藏、内存扫描或服务端判定 |
| `http_trace.js` | OkHttp 完整请求响应；HttpURLConnection 记录 URL、状态码与请求/响应头 |
| `ssl_plaintext.js` | `SSL_read` / `SSL_write` 明文（Flutter/Cronet/BoringSSL） |
| `native_io.js` | libc `open`/`open64`/`openat`/`openat64` 文件打开与网络连接目标 |
| `java_file_io.js` | Java 文件流、`ContentResolver` URI、SQLite 打开路径；只记录敏感路径，不读内容 |
| `crypto_trace.js` | Cipher / MessageDigest / Mac / Base64；`SecretKeySpec`、`IvParameterSpec` 参数 |
| `native_crypto_trace.js` | 实验性 Hook BoringSSL/OpenSSL `AES_*` 与 `EVP_*`，记录 native key/IV/输入/输出；静态链接、自定义引擎或无导出符号时可能无结果 |
| `sharedprefs_trace.js` | SharedPreferences 写入（含 StringSet）即时追踪；读取启动 6 秒后追踪 |
| `sqlite_trace.js` | SQLite 查询、写入、`compileStatement` 与 `SQLiteStatement` 执行 |
| `webview_debug.js` | WebView 调试开关、URL/loadData/postUrl、JS 接口 |
| `intent_trace.js` | Activity/Service/Broadcast Intent，含 flags 与 extras 明细 |
| `dex_dump.js` | `DexClassLoader` / `InMemoryDexClassLoader` / `DelegateLastClassLoader` 入口追踪 + 内存 DEX 扫描，导出到 `analysis/<包名>/dex_dump/` |
| `obfuscation_trace.js` | 类加载（含 `findClass`）、`Class.forName`、反射 Method/Constructor、动态代理元数据 |

脚本的 `send({type: ...})` 消息会进入运行日志或 API 捕获。自定义脚本放入 `hook_scripts/` 即会自动出现在列表；`hook_generate` 生成的脚本放在 `hook_scripts/generated/`，在列表中显示为 `generated/<文件名>`，不会被内置脚本覆盖，也默认不提交到仓库。

反模拟器/Root 脚本只处理设备本地检测，无法绕过服务端 Play Integrity / SafetyNet 判定；模拟器上伪装 `Build` 不等于可运行 ARM 原生库，ABI 字段刻意未改。`emulator_abi.js` 只修正壳的 ABI 选择：它能消除 `library "libDexHelper-x86.so" not found`，但不会把 ARM 指令变成可执行代码。若加固壳自身在 `libndk_translation` 下崩溃（例如 arm64 `libDexHelper.so` 内的 JNI/异常处理），仍应换 arm64 真机或 arm64 系统镜像，脚本日志会给出 `/proc/self/exe e_machine` 改写结果作为判断依据。

运行时脱壳只导出内存里结构完整的 DEX：外壳把多个 DEX 拆散、加密后延迟解密、或使用 VMP/Native 自解密时，可能只能拿到部分代码，甚至什么都拿不到。`obfuscation_trace.js` 只提供定位线索，不做控制流还原。两者都不要默认自动注入。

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

内置规则分三类（共 71 条）：

- **密钥类**：`阿里云 AccessKey`/`腾讯云 SecretId`/`AWS AccessKey`/`AWS Secret Key`、`AWS 临时凭据 Key`、`阿里云 STS Token`、`火山引擎/金山云 AK`、`云厂商 AK/SK 字段`、`GitHub Token`、`GitLab Token`、`npm Token`、`Slack Token`/`Slack Webhook`、`Stripe Key`、`SendGrid Key`、`Mailgun Key`、`Twilio Key`、`Sentry DSN`/`Sentry Auth Token`、`Google API Key`/`Google OAuth Client Secret`、`OpenAI/Anthropic Key`、`HuggingFace Token`、`DigitalOcean Token`、`HashiCorp Vault Token`、`Mapbox Token`、`Telegram Bot Token`、`Azure 存储密钥`/`Azure SAS 签名`、`GCP 服务账号文件`、`FCM 服务端密钥`、`钉钉机器人`、`企业微信 Webhook`、`飞书/Lark Webhook`、`Discord Webhook`、`微信 AppSecret`/`微信 AppID`、`支付宝 AppID`、`SDK 凭据字段`、`Manifest meta-data 密钥`、`硬编码密码/密钥`（含 `client_secret`）、`JSON 凭据字段`、`驼峰命名密钥`、`XML 凭据资源`、`属性文件凭据`、`字符串内键值凭据`、`Basic 认证头`、`签名密钥`、`Bearer Token`、`JWT`。
- **数据类**：`URL 内嵌凭据`/`HTTP URL 内嵌凭据`、`数据库连接串`、`私钥`/`加密/PGP 私钥`/`Base64 PKCS8/PKCS1 私钥`、`Firebase 地址`、`身份证号`（ISO 7064 校验位）、`银行卡号`（Luhn 校验，覆盖银联/Visa/Mastercard 含 2 系列/Amex/JCB/Discover）、`邮箱地址`、`护照号`（含新版 `E[A-Z]\d{7}`）、`IMEI`、`MAC 地址`、`中国手机号`。
- **地址类**：`URL`、`云存储桶地址`、`内网地址`（RFC1918/回环/链路本地）、`IPv4`。

降误报行为：密钥类规则会丢弃占位符（`YOUR_KEY`、`xxxxxxxx`、`changeme`、`${...}`、`<...>`、纯中文提示串）、字段名/日志标签/正则字面量/Java 表达式拼接串；`JWT` 必须首段能解出含 `alg` 的 JSON；`Bearer Token` 校验结构；`URL` 忽略 schema/规范/库文档主机（`schemas.android.com`、`w3.org`、`json-schema.org`、`github.com` 等）与图片/字体/媒体资源后缀；`IPv4` 不再报内网、回环、版本号（如 `1.2.3.4`）与运营商 WAP 网关（`10.0.0.172`）；`身份证`/`银行卡号` 校验数学校验位；`邮箱地址`/`微信 AppID` 按归一化值去重并忽略示例域名；测试手机号（如 `13800138000`）被忽略；同一归一化 URL/IP/手机号跨文件只保留首条。`example.com` 仍按真实发现上报，便于测试自定义规则。

## 输出结构

```text
analysis/<package>/
├── apk/                 # 拉取的 base.apk / split APK
├── jadx/                # jadx 反编译结果（启用且成功时）
├── jadx_dex/            # 脱壳 DEX 的中间反编译结果（存在 dex_dump 时）
├── dex_dump/            # dex_dump.js 保存的运行时 DEX
├── findings.json        # 结构化结果
├── server_findings.json # api_scan 服务端探测结果（带 package 时）
├── security_report.md   # security_report 聚合报告
├── security_report.json
└── report.html          # 可浏览报告

hook_scripts/
├── *.js                 # 18 个内置脚本
└── generated/           # hook_generate 输出（默认 gitignore）
    └── gen_<package>_<topic>.js
```

README 截图保存在 `docs/screenshots/`；MCP 与模拟器运行日志在 `analysis/`（如
`analysis/mcp_server.log`、`analysis/emulator.log`），该目录默认不提交。

## 项目结构

```text
Badger/
├── main.py              # GUI 入口
├── mcp_server.py        # MCP stdio 入口
├── start_gui.bat/.sh    # 优先使用 .venv 启动 GUI
├── start_mcp.bat/.sh    # 优先使用 .venv 启动 MCP
├── install.bat/.sh      # 一键安装依赖 + 项目内 SDK/AVD
├── install_android.*    # 只安装/修复项目内 Android 环境
├── adb.cmd              # 项目根目录 adb 包装器
├── .gitattributes       # Windows/Linux 脚本行尾固定
├── gui.py               # 主窗口与 12 个页面
├── adbspy_static/       # ADBSpy MCP/HTTP 前端（xterm.js、归属说明）
├── scripts/
│   └── setup_android.py # 兼容入口，转调 src/android_setup.py
├── src/
│   ├── adb.py           # ADB 封装与输出解析
│   ├── adbspy.py        # ADBSpy 解析器、loopback HTTP/WebSocket 服务与设备 API
│   ├── android_setup.py # 下载 JDK/SDK/emulator/image 并创建 AVD
│   ├── automation.py    # GUI/MCP 共用自动化会话
│   ├── auto_ops.py      # MCP 高层编排：设备、逆向、抓包、Hook
│   ├── api_proxy.py     # HTTP/HTTPS MITM 代理、记录、端点、HAR
│   ├── pure_x509.py     # 纯 Python X.509 证书生成与签名
│   ├── source_index.py  # MCP 只读反编译源码索引
│   ├── emulator.py      # AVD 与第三方模拟器
│   ├── mumu.py          # MuMu 15 CLI、动态 ADB 端口、连接
│   ├── mcp_server.py    # 68 个 MCP 工具、stdio 与 HTTP/SSE
│   ├── mcp_cli.py       # 无 Qt 的终端客户端：本地/--url 远程诊断与工具调用
│   ├── mcp_log.py       # MCP 活动日志：行格式、级别映射、analysis/mcp.log 落盘与轮转
│   ├── frida_manager.py # Frida 会话/脚本生命周期
│   ├── hook_catalog.py  # Hook 脚本元数据
│   ├── hook_gen.py      # 从反编译源码定位类/方法并生成 Hook 脚本
│   ├── server_audit.py  # 服务端端点清点与去鉴权/IDOR/CORS/方法/报错探测
│   ├── apk_analysis.py  # 拉取、jadx、规则扫描、报告
│   ├── security_audit.py # 2.1-2.10 清单、APK/源码/设备/流量审计与报告
│   ├── jadx_setup.py    # 本地 JADX/JRE 17 安装与启动器
│   └── ui_theme.py      # 主题、QSS、通用控件
├── skills/
│   └── android-client-security/SKILL.md  # 客户端安全测试流程与判定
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
- `http_send` / `http_replay` / `traffic_search` / `traffic_get` 端到端（本地 HTTP 服务），以及原始头解析与 302 跟随。
- 服务端端点归一化与参数聚合，`api_scan` 的去鉴权/IDOR/CORS/方法/报错探测、请求预算与 findings 落盘。
- ADBSpy token/Cookie 鉴权、静态路径逃逸、文件/Shell/设备信息 API、受保护路径删除拦截与 WebSocket 终端回显。
- Hook 生成：源码类/方法定位、主题与类名过滤、`generated/` 脚本发现与相对名解析、jadx 缺失报错与反编译摘要。
- APK 规则正反例：占位符与伪 JWT 不报、新增泄露点命中、内网/公网 IP 与手机号分流、库 URL 忽略、跨文件去重。
- 客户端安全清单合并、合成 APK 的 Manifest/组件/签名/证书、二进制 AXML、源码规则、流量脱敏与 sign/nonce、设备权限/logcat、报告落盘。
- MuMu 动态端口解析与 Qt 环境隔离。
- jadx 部分反编译（退出码非 0 但已生成 `.java`）不丢结果。
- CA 证书 PEM/DER/多证书解析、系统双路径 bind mount、无 root 用户库回退、停止代理后保留手动证书。
- GUI 12 页构建、主题切换、证书安装按钮状态、MCP 命令与客户端 JSON 配置生成、ADBSpy 页面初始状态。

GUI 冒烟测试使用 Qt offscreen 平台，无需显示器：

```bash
QT_QPA_PLATFORM=offscreen .venv\Scripts\python.exe -m pytest tests/test_gui_smoke.py -q
```

## 已知限制

- **真机 `e95f450b` 仍为 offline**：AVD `badger-api34` 已在本机完成引导验证；真机应用列表、APK 安装与 Frida 注入仍需解锁手机并授权 USB 调试后复测。
- SSL Pinning 绕过只覆盖常见 Java/OkHttp/OpenSSL 路径；证书固定写在 Native 自定义逻辑、双向认证或服务端校验时无效。
- APK 分析是静态正则扫描，存在误报/漏报；静态流程不覆盖混淆、加固和运行时解密内容。
- Native SO 分析只解析 ELF 结构和字符串/符号，不做反编译、控制流还原或动态验证；动态注册 JNI、VMP/加固壳、自定义链接器和运行时解密字符串可能无法覆盖。Native 命中项是调查线索，不应直接当作可利用漏洞。
- 运行时脱壳依赖目标进程里存在完整 DEX：只支持能通过 `DexClassLoader` / `InMemoryDexClassLoader` 或内存扫描发现的标准 DEX；VMP、Native 自解密、服务端下发代码不保证能还原。
- `dex_dump.js` / `obfuscation_trace.js` 只应在已授权应用上手动注入；它们可能改变启动行为、增加内存开销或触发加固检测，不要默认自动加载。
- jadx 反编译大 APK 可能耗时较长，取消操作只在扫描阶段立即生效，无法中断 jadx 子进程。
- `Attach` 依赖目标进程可见且允许 ptrace；MuMu 本地化进程名已回退到应用表 PID，但应用反调试仍可能导致附加失败，建议改用 Spawn。
- 仓库不提交 Android 系统镜像；`install_android.bat --check` 可检查，一键脚本把 JDK/SDK/emulator/system image 下载到 `android-sdk/`。x86_64 AVD 需要 BIOS 开启虚拟化。
- MCP 的 `adb_shell` 能力较强，请只在授权设备上使用；服务本身不做权限沙箱。
- 服务端探测只覆盖已捕获的端点，不做爬虫/字典/被动流量发现；`unauth`/`idor` 是响应差异初筛，业务归属与影响必须人工确认，且存在被 WAF/风控记录的风险。
- `hook_generate` 基于正则定位 jadx 源码，混淆后的类名、Kotlin 内联、Native 自实现算法与动态下发代码可能定位不到；生成脚本需人工核对后再注入。
- 动态加密关联只使用已捕获到的事件字节/key/IV：服务端下发算法、白盒/自定义密码、VMP、硬件 Keystore、每次请求随机 IV 且未记录、native 静态链接 crypto 或字符串/函数动态注册时，可能无法匹配或解密。自动解密结果是测试线索，不等于已证明服务端可接受篡改后的包；重放前确认授权范围与服务端校验（签名、时间戳、nonce、防重放）。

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

## 更新记录

<details>
<summary>v1.3.9</summary>

- 合并 PR #4 安全与稳定性修复：ADBSpy 折叠前导 `//` 后再校验受保护路径；token 改为字节比较，非 ASCII 输入不再触发 `TypeError`；下载文件名移除 CR/LF 与控制字符，非 ASCII 名称通过 `filename*` 输出；非法 `Origin` 端口不再抛错；下载/查看输出限制 64 MiB，超限时终止 adb。
- 终端修复：`CSI ?1048l` 恢复光标与滚动区域时钳制越界值；`CSI Ps @` 限制插入字符数；备用屏幕调整大小时不把主屏内容推入回滚；整行组合字符附加到末尾单元格；Ctrl+Backspace 发送 `0x08`。
- `package` 在传入 `apk_path` 时也会校验，阻止 `../` 路径穿越；`analyze_apk`、`auto_reverse`、`api_recon` 等入口同步生效。
- Hook 扫描正则移除重叠量词，超长空白/修饰符行不再灾难性回溯；已连接 Frida 时 `inject_script()` 通过 `find_hook()` 解析 `generated/gen_*.js`；`capture(launch=true)` 在 Frida spawn 失败后仍会启动应用。
- UI 爬虫将失败点击标记为已尝试并计数，避免无限重试；`merge_inventory` 不再把静态端点并入其他主机的运行时端点；host 过滤按主机名边界匹配，`example.com` 不再误匹配 `notexample.com` 或 URL 路径文本。
- 合并 PR #5：内置敏感规则增至 71 条，新增腾讯地图 Key、DigitalOcean/Vault/Google OAuth/HuggingFace/Sentry 令牌，银行卡覆盖银联/Visa（13/16/19）/Mastercard 2 系列/Amex/JCB/Discover，护照支持新版 `E[A-Z]\d{7}`；补充规则边界与占位符回归校验。
- 合并 PR #6：新增 AAM 单 MCP 网关接入文档（`docs/aam-gateway.md`），更新 `docs/mcp-config.md` 与 README。
- CLI REPL 捕获非法简写 JSON 与诊断异常，不再退出；完整测试集 400 个用例，390 通过、10 跳过；版本统一为 `1.3.9`。

</details>

<details>
<summary>v1.3.8</summary>

- 修复测试 `test_builtin_hooks_discovered` 把 `hook_scripts/` 下用户自定义脚本误判为内置脚本的问题；现在只要求内置清单中的脚本存在，并覆盖 `frida_bypass.js`、`native_crypto_trace.js`。
- MCP 新增 4 个自动化编排工具：`auto_device`（启动/选择设备、安装、启动）、`auto_reverse`（反编译、敏感信息扫描、APK/源码审计、生成 Hook）、`auto_capture`（代理、流量采集、端点清点、HAR、流量审计）、`auto_hook`（按场景生成并加载 Hook）；工具数由 **62 增至 66**。
- `auto_capture` 默认 `scan=false`，不主动发包；主动探测只在显式开启时执行，且只作用于已捕获端点。
- 新增 `src/auto_ops.py` 与 `tests/test_auto_ops.py`；`pentest_workflow` 增加四条快速路径。
- MCP 再新增 2 个高层工具：`auto_api_recon`（反编译/抓包 Web API 与 JS 资产合并、静态审计、agent handoff）与 `auto_app_pentest`（证书/代理、UI 自动触发、抓包归因、可选主动探测、HAR 与 handoff）；工具数由 **66 增至 68**。
- 新增 **Native SO 静态分析**：`src/native_analysis.py` 解析 APK 内 ELF 的加固、符号、JNI、字符串和反调试特征，并把结果并入 APK 审计与 `native_audit.json`。
- 补齐 v1.3.7 说明中已列出但未随源码发布的 **动态加密关联**、实验性 `frida_bypass.js` / `native_crypto_trace.js` 与 MCP LAN 绑定；1.3.8 源码和 Windows 构建实际包含这些实现。
- 版本统一为 `1.3.8`；完整测试集 374 个用例，364 通过、10 跳过；README 的 Star 统计改为实时徽章与 star-history 曲线。

</details>

<details>
<summary>v1.3.7</summary>

- 新增 **动态加密关联**：`src/dynamic_crypto.py` 把 Frida `crypto` 事件的 key/IV/tag/输入/输出与代理 Body 做字节级匹配，支持 JSON/表单/Base64/hex/二进制、带 IV 前缀与 GCM 尾 tag，自动解密并返回字段路径与置信度；修改明文后可重新加密并写回原 Body。GUI 解密弹窗新增「自动匹配」；MCP `crypto_analyze` 支持 `events`/`target`，`crypto_transform` 支持直接传 `event`，工具数仍为 **68**。
- 新增实验性 `native_crypto_trace.js`，Hook BoringSSL/OpenSSL `AES_*`/`EVP_*` 导出并输出同构 crypto 事件，供 Java 层未覆盖的 native 加密路径关联；需手动加载，静态链接或自定义引擎可能无符号。
- 新增实验性 `frida_bypass.js`：隐藏 frida 包/文件/进程与 readlink 目标，清理 `/proc` maps/status/task/net 端口，过滤 `dl_iterate_phdr` 模块名并拦截 27042/27043 连接，伪装 `TracerPid`、pthread/线程名和 `ptrace(PTRACE_TRACEME)`；不覆盖内核隐藏、内存扫描、直接 syscall 或服务端完整性判定。
- GUI「MCP 工具服务」新增「允许局域网访问（0.0.0.0）」选项：勾选后绑定所有网卡，地址栏和复制的 HTTP 配置自动使用本机局域网 IP；端口按绑定地址检测，服务运行期间该选项禁用，避免中途切换。
- 未勾选时仍只监听 `127.0.0.1`。局域网模式没有鉴权，仅限可信网络；首次监听非回环地址时需在系统防火墙放行入站端口，禁止映射到公网。
- `--http 0.0.0.0:<端口>` 启动时会同时打印监听地址和客户端应使用的局域网 URL。
- 新增 `docs/mcp-config.md` 本地/远程配置指南（含端口冲突与安全提示）、`docs/ROADMAP.md` 和 Android 渗透测试截图；版本统一为 `1.3.7`。

</details>

<details>
<summary>v1.3.6</summary>

- GUI 新增界面语言切换（中文 / English / Русский），位置在左侧栏底部，切换即时生效并写入配置；默认中文。
- 新增 `src/i18n.py` 运行时翻译层与 `src/i18n_en.json`、`src/i18n_ru.json` 词典，覆盖导航、页面标题、按钮、表单、表头、标签页、对话框、提示与占位符；日志、命令输出与抓包内容保持原文。
- GUI「ADBSpy」页面改为原生控制台：本机 adb 命令终端、交互式终端与文件管理；MCP 的 loopback HTTP/WebSocket 服务保持不变。
- ADBSpy 交互式终端改为内嵌 PTY：实时窗口尺寸同步、方向键/历史/Tab 补全、ANSI 颜色、回滚与复制；修复全局样式表覆盖终端等宽字体、导致光标与文本之间出现大段空白的问题。
- ADBSpy 文件管理支持查看/编辑文本：双击文件或点「查看/编辑」打开编辑器，`Ctrl+S` 保存回设备原路径；上限 2 MiB，拒绝二进制与非 UTF-8。Web 控制台通过 `GET/POST /api/file` 同步支持。
- Windows/macOS 打包加入 `src/i18n_en.json`、`src/i18n_ru.json`，版本统一为 `1.3.6`。

</details>

<details>
<summary>v1.3.5</summary>

- 新增独立模块 **ADBSpy**：`src/adbspy.py` + `adbspy_static/`，在系统浏览器中提供设备、文件、交互式 Shell、截图与设备信息控制台；只监听 `127.0.0.1` 随机端口，每次启动生成 token，静态资源/API/WebSocket 统一鉴权。
- 新增 GUI「ADBSpy」页面（启动/打开/复制地址/停止，关闭 GUI 自动停止），不引入 QtWebEngine。
- MCP 新增 `adbspy_start`、`adbspy_stop`、`adbspy_status`，工具数由 **59 增至 62**；`adbspy_status` 不返回 token。
- 新增 `tests/test_adbspy.py`：token/Cookie、静态路径逃逸、文件/Shell/设备信息、受保护路径删除拦截、WebSocket 终端。
- 新增 `README.en.md` 与 `README.ru.md`；三份 README 顶部置顶安全声明与语言跳转，并新增 `SECURITY.md`。
- Windows/macOS 打包加入 `adbspy_static/`，版本统一为 `1.3.5`。
- 后续源码将 GUI「ADBSpy」页面改为原生控制台：本机 adb 命令终端、交互式终端与文件管理；MCP 的 loopback HTTP/WebSocket 服务保持不变。

</details>

<details>
<summary>v1.3.4</summary>

- 合入贡献者 `0xAmoxicillin` 的硬化分支（18 个提交 fast-forward，保留原作者）：MCP HTTP 校验 `Host`/`Origin` 并限制请求体 8 MiB；gzip/zlib 分层解码设总解压上限；jadx 与 JDK 下载改为 `.part` + 长度校验 + 原子替换，归档解压拒绝越界条目、设备文件并限制总大小；ADB 启动组件精确匹配 launcher Activity 并加引号；CA 私钥以 `0600` 写入。
- 修复合并后 gzip 分层解码只保留首个 member 的回归：`_gunzip()` 拼接全部串联 gzip 成员，累计解压仍以 16 MiB 为上限；新增多成员与累计上限回归测试。
- 报告/HAR 输出除扩展名、目录、符号链接外，拒绝 FIFO/设备等非普通文件，与「plain file」约定一致。
- 敏感规则增至 65 条（云厂商 AK/SK、STS、GCP/Azure/FCM、OpenAI/Anthropic、GitLab/npm/Twilio/Sentry、飞书/Discord/Slack Webhook、云存储桶、微信/支付宝 AppID、Base64 PKCS8/PKCS1 私钥、银行卡 Luhn、护照、IMEI、MAC、邮箱等），并补充版本号/运营商网关/字段名/拼接串误报过滤。
- 源码审计同时识别裸 `Cipher.getInstance("AES")` 等默认 ECB 算法；证据脱敏扩展到 api_key/cookie/Authorization/Bearer/JWT/身份证。
- 测试 261 个通过、10 个跳过。
- 统一版本号为 `1.3.4`：GUI、MCP `serverInfo`、`automation.status()`、`pyproject.toml`、打包信息。

</details>

<details>
<summary>v1.3.3</summary>

- 新增 **服务端 API 测试**：`api_surface` 把捕获流量聚合成端点/参数清单（数字/UUID/长 hex 归一为 `{id}/{uuid}/{hex}`，汇总查询参数、JSON/表单字段、鉴权头、状态码与测试提示）；`api_scan` 在请求预算内自动重放检查去鉴权（`unauth`）、对象编号 +1（`idor`）、任意 `Origin`（`cors`）、`OPTIONS` 方法枚举（`methods`）与报错泄露（`errors`）。
- 探测请求统一写入捕获缓冲（`source=mcp-probe`），GUI/`capture_poll`/`traffic_search`/HAR 均可复核；`package` 合法时落盘 `analysis/<包名>/server_findings.json`，`security_report(include_server=true)` 增加「服务端 / API 探测」章节并并入总发现表。
- 新增 **独立反编译** `apk_decompile`：设备包或本地 APK 跑 jadx，返回 `analysis/<包名>/jadx/sources`、`java_files`、包前缀与日志尾部，源码可直接交给 `analysis_*` 工具。
- 新增 **Hook 自动生成** `hook_generate`：按 crypto/network/root/storage/native 主题扫描 jadx 源码中的类与方法，套用固定模板 + 框架级兜底生成 `hook_scripts/generated/gen_<包名>_<主题>.js`；`hooks_list` 以 `generated/<文件名>` 展示，`frida_script_load` 支持相对名/基名加载。
- MCP 工具数由 **55 个增至 59 个**，`pentest_workflow` 增加「服务端清点 → 探测 → 报告」与「反编译 → 生成 Hook → 加载」链路。
- 服务端探测只使用已捕获流量，`max_requests` 硬上限 1–200，达到后 `truncated=true`；所有工具描述标注仅限授权目标。
- 测试由 164 个增至 **178 个**，新增服务端端点聚合/探测（本地 HTTP 服务）与 Hook 生成/发现/反编译摘要。
- 统一版本号为 `1.3.3`：GUI、MCP `serverInfo`、`automation.status()`、`pyproject.toml`、打包信息。

</details>

<details>
<summary>v1.3.2</summary>

- 新增 **AI 主动发包**：MCP 工具 `http_send`（原始 HTTP/1.1，自动补 `Host`/`Content-Length`，支持 `body_base64`、`verify_tls=false`、跟随重定向）与 `http_replay`（按捕获 id 改方法/URL/头/Body 重放，未覆盖的 Cookie/Authorization 沿用），让 AI 自己触发接口验证越权、注入与 IDOR。
- 新增 **流量检索**：`traffic_search`（host/method/包含文本/状态码/来源过滤，带游标）与 `traffic_get`（取完整请求响应包），可直接接 `crypto_analyze`/`crypto_transform` 解密参数后再重放。MCP 工具数由 **51 个增至 55 个**。
- `http_send`/`http_replay` 的结果写入统一捕获缓冲区（`source=mcp` / `mcp-replay`，附 `replay_of`），GUI 表格、`capture_poll`、`traffic_search` 与 HAR 导出都能看到；代理运行时同步进入代理记录，且不重复触发入库回调。
- MCP 工作流提示补充「抓取 → 筛包 → 取包 → 解密 → 改包重放 → 对比响应」链路，并注明主机直连不带设备会话与 App 签名逻辑。
- **APK 扫描降误报**：占位符（`YOUR_KEY`、`xxxxxxxx`、`changeme`、`${...}`、`<...>`）、伪 JWT（首段必须解出含 `alg` 的 JSON）、库/规范主机（`schemas.android.com`、`w3.org`、`json-schema.org`、`github.com` 等）与图片/字体资源 URL、测试手机号、内网/回环 IP 均不再误报。
- **APK 泄露点新增**：AWS Secret Key、GitHub Token、Slack Token、Stripe Key、SendGrid Key、钉钉机器人、企业微信 Webhook、URL 内嵌凭据、签名密钥、内网地址、中国手机号；同类 URL/IP/手机号按归一化值跨文件去重。
- 文档：README 更新记录移到文末，新增「AI 主动发包与重放」用法与内置规则说明。
- 统一版本号为 `1.3.2`：GUI、MCP `serverInfo`、`automation.status()`、`pyproject.toml`、打包信息。
- 测试由 156 个增至 **164 个**，新增发包/重放端到端、原始请求头解析与重定向跟随、APK 规则正反例与跨文件去重。

</details>

<details>
<summary>v1.3.1</summary>

- 新增 **Android 客户端安全检测**：`src/security_audit.py` 按 `安卓安全测试/Android客户端安全.pdf` 的 2.1–2.10 检测项输出 41 项清单，`pass` 只由证据得出，未执行/无法访问的项保持 `manual` / `not_tested`。
- 新增 6 个 MCP 工具：`security_checklist`、`apk_security_audit`、`source_security_audit`、`device_security_audit`、`traffic_security_audit`、`security_report`；工具数由 **45 个增至 51 个**。
- 新增 **APK 静态审计**：纯标准库解析二进制 `AndroidManifest.xml`，检查导出组件、debuggable/allowBackup、明文 HTTP、V1/V2/V3 签名与 Janus、Native 栈保护、证书/私钥、加固/第三方 SDK 线索。
- 新增 **Native SO 静态分析**：APK 分析、`apk_security_audit` 与 `auto_reverse` 现在会解析 `lib/<abi>/*.so`，提取 ELF 加固、依赖/RPATH、导入导出、JNI 入口、URL/IP/路径与反调试字符串，并把 Java/Kotlin native 方法与 SO 导出交叉比对；结果进入同一份 `findings.json`/HTML 报告。不新增 MCP 工具，工具数仍为 **68 个**。
- 新增 **源码审计**：扫描 jadx 源码中的硬编码密钥/IV、AES-ECB/DES、TrustManager、HostnameVerifier、WebView SSL、HTTP/测试地址、日志泄露、SQL 拼接、动态广播和全局文件权限。
- 新增 **运行时只读审计**：root/模拟器环境、包 flags、`/data/data` 权限、SharedPreferences/SQLite 敏感字段、logcat 泄露；不启动组件、不修改数据。
- 新增 **流量审计**：明文 HTTP、密码/令牌/手机号/身份证、Cookie 属性、JWT、sign/nonce/timestamp 完整性候选字段，敏感值默认打码。
- 新增 **聚合报告**：`security_report` 输出 `analysis/<包名>/security_report.md` 与 `.json`，包含覆盖矩阵、按级别发现、证据、限制与未测项。
- 新增 skill `skills/android-client-security/SKILL.md`：把 PDF 2.1–2.10 映射到 Badger GUI + MCP 调用和证据要求。
- 新增 **MCP 日志页**：左侧导航「运行日志」之后的独立模块，实时显示握手与每次工具调用（`src/mcp_log.py` 统一 `-> 工具 参数` / `<- 工具 ok 耗时 大小` 格式与级别）；`mcp_server` 无论被 GUI 还是 AI 客户端拉起都写入 `analysis/mcp.log`，支持清空与打开日志/进程输出。
- 贡献者新增 [0xAmoxicillin](https://github.com/0xAmoxicillin)（macOS 构建与 MCP 源码读取修正，PR #1）。
- 统一版本号为 `1.3.1`：GUI、MCP `serverInfo`、`automation.status()`、`pyproject.toml`、打包信息。
- 测试由 131 个增至 **156 个**，新增清单合并、合成 APK/Manifest、二进制 AXML、源码规则、流量脱敏与完整性候选、设备权限/logcat、报告落盘与 MCP 工具调用、MCP 日志页。

</details>

<details>
<summary>v1.3.0</summary>

- 新增 **请求/响应解密与编码分析**：捕获页「解密 / 解码」弹窗自动识别 Base64、hex、URL、gzip/zlib、JWT 并递归解码；检测 JSON/表单中的高熵字段、AES 分组对齐与哈希长度提示。分析在本地完成，不上传数据。
- 新增 **AES/DES/3DES/RC4/XOR/RSA 加解密**：AES 支持 CBC/ECB/CTR/CFB/OFB/GCM，DES/3DES 支持 CBC/ECB/CFB/OFB；支持 hex、Base64、UTF-8 密钥与 IV，PKCS7/zero/无填充，GCM tag/AAD，以及 RSA OAEP-SHA256、OAEP-SHA1、PKCS1v15。密钥/IV 可手动输入，也可从 Frida `Crypto` 事件一键填入。
- `crypto_trace.js` 改为结构化事件：记录 `Cipher.init/update/doFinal/getTag/updateAAD`、`SecretKeySpec`、`IvParameterSpec`、`GCMParameterSpec`、`KeyGenerator.generateKey`、`MessageDigest`、`Mac`、`Signature` 与 PBE 参数；密钥/IV 与数据按上限截断，避免事件洪泛。
- MCP 新增 `crypto_analyze` / `crypto_transform`，工具数由 43 个增至 **45 个**。
- 新增依赖 `pycryptodome`；Windows exe 已加入 Crypto 相关 hidden imports，源码启动与冻结版均可用。
- 测试由 118 个增至 **131 个**，新增 AES NIST 向量、GCM、JWT/编码链、密钥格式、RSA 往返、MCP 工具调用与 GUI 解密弹窗。

</details>

<details>
<summary>v1.2.0</summary>

- **项目更名为 Badger**：GUI、MCP、包名、证书、AVD、临时目录、JADX 启动器、Hook 注释与报告标题统一使用新名称；升级后需重新安装一次代理/手动 CA，旧 AVD 名称不再作为默认值。
- 新增 **Windows 单文件 exe**：`Badger-v1.2.0-win64.exe` 内置 Hook、adb、frida-server 与绿色图标，无需 Python；同一份源码仍可用 `python main.py` / `start_gui.bat` 启动，功能与 exe 一致。
- **主题升级**：深色主题改为纯黑背景与中性灰层级，主色由绿色调整为蓝色，覆盖按钮、导航、链接、输入框焦点与选中态；浅色主题同步切换蓝色，状态色仍保留绿/黄/红语义。
- 修复 **spawn 前同时注入多个 Hook 脚本导致目标进程秒崩**：Frida 16.x 在 Android 15 上会让多个脚本的 `Java.perform` 递归压爆 Java 桥栈。Spawn 与 Attach 现在都把本次选中的脚本合并到同一个 `badger-hooks` 运行时；会话中再注入第二个脚本时会卸载旧脚本、重建合并源码，单脚本会话也会迁移到该运行时。逐脚本卸载/重载仍会更新这个合并运行时，界面状态列与运行日志保持同步。
- 修复 Frida 会话断开后管理器仍显示“已附加”的问题；断线后可重新启动会话。
- 修复 **Attach 模式在 MuMu 上按包名找不到进程**：部分模拟器把进程名上报为应用标签（如“高德地图”），现在从 `enumerate_applications()` 的 `identifier` 回退解析 PID；Attach 超时会提示改用 Spawn。
- 修复 **SharedPreferences 读取钩子导致高德启动 SIGSEGV**：写入钩子立即挂载，读取钩子延后 6 秒挂载，避开启动期原生网络线程竞态；实测高德 Spawn 稳定 30 秒、Attach 稳定 12 秒。
- 新增 **HTTP/HTTPS MITM 代理**：纯 Python X.509 证书链，无 `cryptography` 依赖；`adb reverse` + 全局代理 + 临时系统 CA 挂载，实测捕获高德 25/25 个 HTTPS 请求；GUI 与 MCP 均支持启动/停止/端点/HAR。
- 新增 **API 捕获二级代理**：默认关闭，可把 Badger 解密后的请求转发到 Burp/Yakit 等上游 HTTP 代理；HTTP 使用 absolute-form，HTTPS 使用 `CONNECT` + TLS，并跳过上游证书校验以兼容 MITM CA。GUI 勾选即可启用，MCP `proxy_start` 支持 `upstream_host` / `upstream_port`。
- **API 捕获详情改为 Burp 风格**：请求包、响应包按起始行 + 头部 + 空行 + Body 展示；请求行归一化为 origin-form，缺失 `Host` 自动补全，隐藏代理专用头；原头部与 Body 仍保留在「字段详情」。
- 新增 **一键安装 Burp/Yakit CA**：侧边栏「证书安装」或控制台「安装证书」支持 PEM、CRT、CER、DER 与 PEM 证书包，自动推送到模拟器并合并挂载到 `/system` 与 Android 14+ 的 APEX 信任库；无 root 时回退用户证书库并提示限制。停止代理只卸载 Badger 临时 CA，手动证书继续保留。
- 新增 **控制台主动连接 ADB**：填写 `主机:端口` 后点「连接 ADB」，自动轮询到设备真正 `device` 后刷新并选中；地址会记住，下次启动可直接复用。
- 修复 **应用管理刷新按钮在调试会话运行中被禁用**：现在可在会话运行期间刷新/加载应用列表；加载中会禁用按钮并显示「刷新中… / 加载中…」。
- 新增 **MCP 反编译源码审计**：`analysis_packages/files/read/search/findings`，带路径越界防护、行号范围、正则上下文与大小上限。
- 新增 **脱壳 DEX 反编译合并**：APK 分析会把 `dex_dump/*.dex` 反编译到 `jadx_dex/`，再合并进 `jadx/sources`；同名类优先运行时脱壳版本，资源仍取 base APK；新增/覆盖 `.java` 数写入报告与 MCP 返回值。
- **安装脚本按公网地区选源**：创建项目内 `android-sdk/`、`android-avd/`；中国大陆自动使用腾讯云 Android SDK/清华 TUNA JDK 镜像，其他地区或检测失败使用 Google/Adoptium 官方源，镜像失败自动回退；支持 `--region CN` 覆盖检测。
- MCP 工具由 33 个增至 **43 个**；测试由 76 个增至 **118 个**，覆盖代理 HTTP/HTTPS 抓包、二级代理链与 HAR、CA 证书解析/安装/CA 轮换、源码索引、脱壳 DEX 多输入反编译与源码合并、Frida Attach PID 回退、主动 ADB 连接与延迟注册、安装源地区选择与回退等。
- 统一版本号为 `1.2.0`：GUI 侧边栏、MCP `serverInfo`、`automation.status()` 与 `pyproject.toml`。
- 文档：新增完整使用流程与 12 张真实界面截图；补齐 Claude Desktop、Cursor、Cline、VS Code 与 HTTP/SSE 的 MCP 配置、自检方法、故障排查和安全边界。

</details>

<details>
<summary>v1.1.0</summary>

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
- 测试覆盖 MCP JSON-RPC（stdio/HTTP）、MuMu 动态端口、jadx 部分反编译、源码导出、模拟器解析/本地 SDK 发现、自动化缓冲区、Frida 部署、应用启动回退、路径配置与 GUI 9 页构建（v1.1.0 为 76 个）。

</details>

## 许可证

Badger 以 [MIT License](LICENSE) 开源。仅限已获得明确授权的安全测试、教学与研究。

## Star 统计

[![GitHub stars](https://img.shields.io/github/stars/24-2021/Badger?style=social)](https://github.com/24-2021/Badger/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/24-2021/Badger?style=social)](https://github.com/24-2021/Badger/network/members)

[![Star History Chart](https://api.star-history.com/svg?repos=24-2021/Badger&type=Date)](https://star-history.com/#24-2021/Badger&Date)

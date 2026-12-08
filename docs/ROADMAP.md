# Badger 增强路线图（讨论稿）

> 状态：仅为建议，尚未实现。行号基于当前 `main`，后续重构后可能偏移。
>
> 目标：把 Badger 从“单机可用的 Android 安全调试台”推进到“可重复、可审计、可协作的移动安全测试工作台”。排序原则是先补安全边界和证据质量，再补协议/攻击面覆盖，最后做规模化和生态。

## 0. 当前基线

| 维度 | 现状 |
| --- | --- |
| 工具面 | 68 个 MCP 工具；ADB、Frida、HTTP 抓包、APK/jadx、UI 自动化、服务端探测 |
| GUI | 9 个页面，中/英/俄三语 |
| 代码 | `src/` 下 32 个 Python 模块，约 24,100 行 |
| 测试 | 374 个测试，45 个测试文件 |
| 抓包 | HTTP/1.1 MITM；内存最多 5,000 条记录；HAR/JSON 导出 |
| 报告 | Markdown + JSON |
| 动态加密 | Frida crypto 事件与代理 Body 字节级关联，自动解密/改包/重加密；Java `crypto_trace.js` 为主，实验性 native AES/EVP tracer 需手工加载 |
| MCP 传输 | 回环默认安全；绑定 `0.0.0.0` 后无 token 鉴权 |

## 1. 优先级总览

| 优先级 | 方向 | 为什么现在做 |
| --- | --- | --- |
| P0 | MCP 鉴权、作用域与危险操作护栏 | 绑定局域网后 68 个工具全部可达，含 shell/安装/抓包 |
| P0 | 项目/授权范围与证据级报告 | 当前报告缺少范围、哈希、时间链、可复核清单 |
| P0 | 抓包与导出的默认脱敏 | 原始请求/响应可能含 token、Cookie、手机号、身份证 |
| P1 | 持久化抓包库与协议覆盖 | 5,000 条内存上限；WebSocket/gRPC 不可见，GraphQL 无 operation 级视图 |
| P1 | 请求工作台：规则、Mock、变量、鉴权矩阵 | 现在只有单次 `http_send`/`http_replay`，难做可重复测试 |
| P1 | 移动端攻击面自动化 | 静态 manifest 审计有，但缺少组件/深链/Provider 的结构化验证 |
| P1 | 证书 Pinning / mTLS 兼容与诊断 | 通用绕过脚本已有，但缺少按应用管理、诊断、mTLS/客户端证书 |
| P1 | 统一时间线与会话回放 | Frida、抓包、logcat、UI 操作目前分散在不同页面 |
| P1 | 隐私/SDK/数据流清单 | 权限与源码规则有，但缺少 SDK、追踪器、数据类型映射 |
| P2 | APK 版本 Diff 与回归基线 | 目前一次只审一个 APK，无法判断新版本是否引入回归 |
| P2 | 规则/插件 SDK 与模块拆分 | 19k 行集中在少数大模块，第三方规则难扩展 |
| P2 | CI、质量门禁与发布工程 | 无 `.github/workflows`，无 lint/type/security 门禁 |
| P2 | 原生/Flutter/RN 覆盖 | Native ELF 静态解析已覆盖；Hook 仍以 Java 层为主，Dart/Hermes/il2cpp 覆盖不足 |

## 2. P0：先补安全边界与证据质量

### 2.1 MCP 远程访问：鉴权、作用域、危险操作护栏

**现状**

- `docs/mcp-config.md` 明确写着“该 HTTP 服务没有 token 鉴权”；绑定 `0.0.0.0` 后任何能连到端口的主机都可调用全部 68 个工具。
- `src/mcp_server.py:43` 目前只做 Host/CORS/请求体上限等加固，没有调用方身份和工具级权限。
- `src/mcp_server.py:519` 的 `adb_shell`、安装/停止应用、代理启停、Frida 注入都属于高影响操作。

**风险**

- 受信任 LAN 中一台被入侵的机器即可获得设备 shell 和抓包数据。
- AI 客户端可能被应用返回内容中的提示注入诱导，调用 `adb_shell` 或安装 APK。
- 当前“默认回环”是安全的，但一旦为了远程 MCP 改成 `0.0.0.0`，安全边界完全依赖防火墙。

**建议**

1. 非回环绑定必须显式提供 `--auth-token` 或 mTLS 客户端证书；默认仍只绑定 `127.0.0.1`。
2. 增加客户端 token 与作用域：`read`、`capture`、`device-write`、`destructive`；每个 token 独立吊销。
3. 高风险工具默认禁用，需 `--allow-destructive` 加一次性确认令牌；`adb_shell` 支持命令 allowlist/denylist。
4. 增加调用审计 JSONL：时间、客户端、工具、参数哈希（脱敏）、结果、耗时、是否被拒绝。
5. 增加速率限制、并发上限、请求体上限和超时；拒绝时返回 401/403 而不是静默降级。
6. 对 AI 客户端增加“不可信内容”标记：应用响应、日志、APK 字符串不得被当作指令执行。

**验收**

- 非回环启动但未配置鉴权时直接启动失败，或所有请求返回 401。
- 只有 `read` 作用域的 token 调用 `adb_shell` 返回 403，且审计日志记录拒绝原因。
- 未开启 destructive 时，安装/卸载/清数据/重启等工具不可调用。
- 审计日志不包含 token、Cookie、请求体明文。

**工作量**：M

### 2.2 项目/授权范围与 Engagement 工作区

**现状**

- 产物主要落在 `analysis/<package>/`，没有“本次测试”的范围、授权、时间窗、设备、允许域名等元数据。
- `src/security_audit.py` 的报告只按包名组织，无法证明测试边界。
- `api_scan` 虽然只探测已捕获端点，但没有工作区级的目标域名 allowlist。

**建议**

1. 引入 `Engagement`/`Workspace`：目标包名、设备序列号、允许的 host/域名、测试时间窗、授权说明、操作人、备注。
2. 所有抓包、扫描、报告、截图、导出都归属工作区；跨工作区默认隔离。
3. 越界操作直接拒绝：包名不在范围、host 不在 allowlist、设备不在范围。
4. 报告首页自动带出范围、授权声明、测试时间、工具版本和限制项。

**验收**

- 对范围外包名执行 `apk_pull`/`security_report` 被拒绝并给出原因。
- 对 allowlist 外 host 执行 `api_scan`/`http_send` 被拒绝。
- 报告包含可复核的范围与授权字段，而不是只有包名。

**工作量**：M

### 2.3 证据级报告包：哈希、时间链、SARIF、基线

**现状**

- `src/security_audit.py:2319-2341` 只写 Markdown 和 JSON；APK 结果有签名方案与 manifest，但没有 APK SHA-256/证书指纹，也没有把工具版本、设备、证据文件绑定成可复核清单。
- 发现项缺少稳定 ID、状态流转（确认/误报/已修复/接受风险）、CVSS 和 MASVS/MASTG 映射。
- 没有 SARIF、JUnit、CSV 等 CI/缺陷跟踪格式；没有 baseline/suppression，无法避免重复报告已接受风险。

**建议**

1. 报告升级为“证据包”目录：`report.md`、`findings.json`、`manifest.json`、`artifacts/`。
2. `manifest.json` 记录：工具版本、APK SHA-256、签名证书指纹、设备型号/系统版本、测试范围、时间戳、脱敏策略、每个证据文件的哈希。
3. 每个 finding 增加稳定 ID、来源、证据引用、CVSS、MASVS/MASTG、修复建议、状态、复现步骤。
4. 输出 SARIF（GitHub code scanning）、JUnit（CI）、CSV（表格 triage）；保留 Markdown 作为人读版本。
5. 增加 `badger report verify`：校验证据包内所有哈希；增加 baseline 文件，支持“已接受风险不重复报告”。

**验收**

- 从报告包可以复核 APK 与证据文件未被篡改。
- SARIF 能被 GitHub code scanning 接受；JUnit 能被 CI 解析。
- 同一 APK 重复扫描时，baseline 中的已接受风险不再出现在新增发现中。
- 报告首页能看到范围、授权、时间、工具版本和限制项。

**工作量**：M/L

### 2.4 抓包与导出的默认脱敏

**现状**

- `src/api_proxy.py` 保存原始请求/响应头与 body；`to_har`/`export_har` 直接导出。
- `src/security_audit.py` 的部分证据有 `_redact_evidence`，但抓包导出、截图、日志和 JSON 没有统一的脱敏策略。
- 移动端流量里常见 `Authorization`、Cookie、手机号、身份证、地址、会话 ID。

**建议**

1. 建立统一脱敏策略：按 header 名、query 参数名、JSON path、正则规则脱敏；默认开启。
2. 导出前预览“将被脱敏的字段”，支持 `safe-share` 模式只保留哈希/长度/前后各 2 位。
3. 报告、HAR、JSON、CSV、截图 OCR 文本统一走同一策略，避免某个出口漏掉。
4. 允许工作区级 allowlist（例如测试环境假 token 不脱敏），但必须显式开启并记录。
5. 增加“脱敏审计”结果：哪些字段被遮罩、命中哪条规则。

**验收**

- 默认导出的 HAR/JSON/报告不包含已识别 token、Cookie、手机号、身份证。
- 显式关闭脱敏时，导出文件与审计日志都标记 `unredacted=true`。
- 脱敏预览能列出命中字段和规则，而不是只给一个空结果。

**工作量**：S/M

## 3. P1：补高价值能力缺口

### 3.1 持久化抓包库与协议覆盖

**现状**

- `src/api_proxy.py:1` 明确“HTTP/1.1 only”；`:331` 默认 `max_records=5000`；`:362` 使用内存 list。
- 只有 HAR/JSON 导出，没有磁盘索引、分页查询、保留策略；长会话会丢历史或吃内存。
- 看不到 WebSocket 帧、gRPC、GraphQL operation、HTTP/2/3、QUIC。

**建议**

1. 抓包落 SQLite：请求/响应/时间/主机/状态/大小/标签建索引，支持分页、搜索、按工作区保留和自动清理。
2. 支持 HAR/PCAP 导入并与实时抓包合并；导入的记录与实时记录用 source 字段区分。
3. 增加 WebSocket 帧捕获与展示；GraphQL 按 `operationName` 拆分端点；gRPC-Web 至少展示方法/状态。
4. 增加常见编码解码：protobuf（无 schema 的字段树）、MessagePack、CBOR、Thrift；与现有 `crypto_analyze` 串联。
5. HTTP/2/3 不建议手写协议栈；可提供“外部引擎模式”（mitmproxy）作为可选后端，保留内置 HTTP/1.1 作为轻量路径。

**验收**

- 10 万条记录下搜索/翻页不阻塞 UI；重启后历史仍在。
- WebSocket 帧、GraphQL operation、导入的 HAR 都能在统一表格中筛选。
- 关闭外部引擎时，原有 HTTP/1.1 流程不回归。

**工作量**：L

### 3.2 请求工作台：规则、Mock、变量、鉴权矩阵

**现状**

- `http_send`/`http_replay` 是单次原语；`api_scan` 只覆盖 errors/unauth/idor/cors/methods 五类初筛（`src/server_audit.py:22`）。
- 没有持久化 match/replace 规则、自动响应、请求间变量传递、集合/断言、多身份鉴权矩阵。
- 复杂业务（登录→取 token→刷新→越权）仍要人工逐步操作。

**建议**

1. 规则引擎：URL/header/body 的 match/replace、延迟/限速、自动响应（Mock），规则按工作区保存并可启停。
2. 变量与环境：从响应 JSONPath/正则/Header 提取变量；请求模板引用变量；Cookie jar 与 token 自动刷新。
3. 请求集合：多步骤 flow、断言（状态码/JSONPath/响应时间）、失败重试；导入/导出 Postman、OpenAPI、curl。
4. 鉴权矩阵：同一请求用多个身份/角色重放，并排对比响应差异；保留证据链接。
5. 与服务端探测联动：把 `api_surface` 的端点模板直接生成测试集合。

**验收**

- 一个“登录→取 token→调用受保护接口”的三步集合可重复执行。
- 规则/Mock 重启后仍在；离线时可只靠 Mock 跑通客户端流程。
- 鉴权矩阵能标出“同一资源不同角色返回差异”，并附请求 ID。

**工作量**：L

### 3.3 移动端攻击面自动化：组件、深链、Provider、WebView

**现状**

- `security_audit.py` 能静态检查 manifest 导出组件、权限、备份、调试等；`ui_*` 和 `adb_shell` 可手工触发。
- 没有结构化的 Intent/深链/ContentProvider/Broadcast/Service 测试器，也没有把结果自动映射回 MASVS。
- WebView `JavascriptInterface`、PendingIntent、任务劫持等仍以源码规则为主。

**建议**

1. 从 manifest 生成攻击面清单：exported activity/service/receiver/provider、intent-filter、deeplink、grantUriPermissions、权限保护。
2. 结构化测试：`am start`/`am startservice`/`am broadcast`/`content query`/`content call` 的参数模板、dry-run、超时、崩溃检测。
3. 深链 fuzzing：host/path/query 变体、编码绕过、未授权跳转；结果附截图、logcat 片段、命令。
4. ContentProvider 检查：projection、selection、路径穿越、开放文件；只读/只测授权范围。
5. WebView：`addJavascriptInterface`、`setAllowFileAccess`、混合内容、自定义 scheme；能动态确认的给运行时证据。
6. 与报告联动：每个组件有 `pass/fail/manual/not_tested` 状态，未测不能写成通过。

**验收**

- 导出的组件全部出现在“攻击面清单”，并有测试状态。
- 对测试 APK 的深链/Provider 测试可重复执行，崩溃或异常有证据。
- 报告按 MASVS 平台/存储/网络/隐私分类汇总。

**工作量**：L

### 3.4 证书 Pinning / mTLS 兼容与诊断

**现状**

- `src/hook_catalog.py` 已有“通用 SSL Pinning 绕过”和 BoringSSL `SSL_read/SSL_write` 明文脚本，覆盖 TrustManager/OkHttp/HostnameVerifier/WebView/OpenSSL 的一部分场景。
- 但脚本是全局模板：没有按应用/框架诊断，没有“用了哪个脚本、是否成功”的闭环，也没有客户端证书（mTLS）。
- `src/api_proxy.py` 支持上游代理地址与上游证书校验，但不支持上游代理认证；客户端证书与 mTLS 也未实现。
- 应用一旦使用自定义 Pinning、mTLS、QUIC 或私有网络栈，仍需要人工判断“为什么没流量”。

**建议**

1. 增加“流量诊断”页：代理设置、CA 是否安装、系统/用户证书信任、Pinning 迹象、mTLS、QUIC、VPN/私有 DNS。
2. 把现有通用脚本升级为可管理的模板库：按库/框架拆分（OkHttp/TrustKit/Conscrypt/BoringSSL），按应用启停，记录使用结果；不是从零重写脚本。
3. 支持客户端证书导入（PEM/PKCS#12）与 mTLS；支持上游代理认证、自定义 CA、PAC。
4. 对 Flutter/RN/Unity 等非 Java 网络栈给出明确“支持/不支持/需手工”的提示，而不是静默失败。
5. 记录每次绕过的脚本、时间、目标进程和结果，作为证据链的一部分；失败时给出下一步建议。

**验收**

- 常见 Pinning 示例应用能抓到流量，且报告记录使用了哪个脚本、是否成功。
- mTLS 应用配置客户端证书后可正常请求。
- 诊断页能区分“未装 CA/未信任/Pinning 类型/mTLS/QUIC”，而不是只给“无流量”。

**工作量**：M/L

### 3.5 统一时间线与会话回放

**现状**

- Frida 事件、代理记录、logcat、UI 操作分属不同页面/缓冲区，时间戳没有统一关联。
- 复现一个问题需要人工在多个表格之间对时间。
- 没有“会话包”可以分享给同事复核。

**建议**

1. 单一时间线：网络请求、Frida 调用、logcat、UI 点击/输入、截图、报告 finding 按时间排序，支持筛选和标记。
2. 会话录制：记录 UI 操作与关键事件；支持回放/逐步执行，失败时保留现场。
3. 会话包导出：脱敏后的 timeline + 证据文件 + manifest，可离线打开。
4. 两次会话对比：新增/消失的请求、hook、日志模式。

**验收**

- 同一时刻的网络请求、Hook、logcat 能在一条时间线上展开。
- 回放一个 5 步 UI 流程，能生成可对比的 trace。
- 导出的会话包在另一台机器可只读打开，且不含明文密钥。

**工作量**：L

### 3.6 隐私 / SDK / 数据流清单

**现状**

- 有权限审计、源码敏感规则、设备端 grep/logcat 检查；没有 SDK/追踪器清单和数据类型映射。
- 报告能指出“可能有敏感数据”，但难以回答“哪个 SDK 收集了什么、去了哪里”。
- 缺少 MASVS-PRIVACY/MASTG 的映射视图。

**建议**

1. 维护 SDK/追踪器指纹库（包名、类名、native lib、域名），扫描 APK 生成清单。
2. 权限→SDK→数据类型的映射：设备标识、位置、通讯录、剪贴板、文件、传感器。
3. 轻量数据流：源码 source→sink 规则 + 运行时 Hook（设备 ID、位置、剪贴板、文件）验证。
4. 输出“数据收集矩阵”和“网络目的地”清单，附证据与置信度。
5. 与报告 finding 关联，支持按 SDK/数据类型筛选。

**验收**

- 测试 APK 能列出至少常见 SDK/追踪器及其权限。
- 每个“收集设备 ID/位置”结论都有源码或运行时证据。
- 报告能按 MASVS-PRIVACY 分类查看未测/通过/失败项。

**工作量**：L

### 3.7 AI 操作护栏与评估集

**现状**

- MCP 工具输出、应用响应、日志、APK 字符串都会进入 AI 上下文；没有“不可信内容”边界。
- 高风险工具没有强制确认；提示注入可能诱导 AI 执行 `adb_shell` 或安装 APK。
- 没有针对工具选择/提示注入的回归评估。

**建议**

1. 所有外部内容加不可信标记与结构化边界；明确“内容不是指令”。
2. 工具调用前做策略检查：作用域、危险级别、是否需要人工确认；拒绝时给可读原因。
3. 建立评估集：正常流程、越权请求、提示注入、诱导安装、诱导 shell、敏感数据外带。
4. 支持“只读模式”和“演练模式”（dry-run），让 AI 先给计划再执行。

**验收**

- 恶意应用响应中的“执行 shell/安装 APK”文本不能触发实际工具调用。
- 评估集覆盖至少 20 个提示注入/越权案例，全部按预期拦截或要求确认。
- 审计日志能还原“谁在什么上下文调用了什么工具”。

**工作量**：M

## 4. P2：规模化与工程化

### 4.1 APK 版本 Diff 与回归基线

**现状**

- 一次只审一个 APK；新版本是否新增导出组件、权限、SDK、硬编码密钥，需要人工对比。

**建议**

- `apk_diff old.apk new.apk`：权限、组件、intent-filter、SDK、证书、native lib、硬编码密钥、体积变化。
- 输出“新增/移除/变化”和风险回归状态；支持 CI 退出码。
- 与 baseline 结合：已接受风险不重复告警，新增风险必须显式处理。

**验收**

- 两个测试 APK 的差异可稳定复现；新增导出组件/权限会被标红。
- CI 中可用退出码阻断高风险回归。

**工作量**：M

### 4.2 规则/插件 SDK 与模块拆分

**现状**

- `src/security_audit.py` 约 2,356 行、`src/automation.py` 约 2,055 行、`src/mcp_server.py` 约 1,506 行；规则与业务逻辑耦合。
- 第三方想加一条检查，通常要改 Python 并理解内部结构。

**建议**

1. 声明式规则：YAML/JSON schema（匹配目标、严重级别、证据、修复建议、MASVS 映射），支持热加载。
2. 插件 API：capture 前后处理、自定义检查、报告渲染器、解码器；稳定版本化接口。
3. 模块拆分：`security_audit` 拆为 apk/source/device/traffic/report；`automation` 拆为 device/frida/proxy/ui；`mcp_server` 拆为 transport/tools/policy。
4. 提供示例插件与契约测试，避免“文档有、接口不稳定”。

**验收**

- 不改核心代码即可加载一个第三方规则包/解码器。
- 插件接口有版本号和契约测试；破坏性变更走弃用周期。
- 核心模块行数下降，单元测试仍通过。

**工作量**：L

### 4.3 CI、质量门禁与发布工程

**现状**

- 没有 `.github/workflows`；没有 ruff/mypy/bandit/pip-audit 配置；没有多平台 CI。
- 374 个测试主要靠本地跑；没有真实 APK 语料、性能基准、发布签名校验。
- PyInstaller 构建存在，但缺少可复现构建与签名说明。

**建议**

1. CI 矩阵：Windows/Linux/macOS × Python 3.9–3.12；运行测试、构建、基础 smoke。
2. 质量门禁：ruff、mypy/pyright、bandit、pip-audit、coverage 阈值；PR 必须通过。
3. 测试语料：一组可公开的脆弱/加固 APK、HAR、日志、Frida 输出；做误报/漏报回归。
4. 发布：签名构建、SHA-256、SBOM、变更日志；发布前自动跑 APK 语料。
5. Nightly：模拟器端到端（安装、启动、Frida、抓包、报告）和 MCP 鉴权/越权测试。

**验收**

- PR 在三个平台自动跑测试与 lint/type/security 检查。
- 发布产物有签名、校验和、SBOM；语料回归报告可下载。
- MCP 鉴权、作用域、危险工具拒绝都有自动化测试。

**工作量**：M/L

### 4.4 原生 / Flutter / React Native / Unity 覆盖

**现状**

- 已实现 Native ELF 静态解析（架构、依赖、导入导出、JNI、加固项），以及 Java `crypto_trace.js` + 实验性 `native_crypto_trace.js` 的动态加密事件采集；`src/dynamic_crypto.py` 可把事件与代理 Body 做字节级关联并重加密，但自定义/白盒算法、VMP、硬件 Keystore 与未记录的随机 IV 仍需人工分析。
- Frida 脚本仍以 Java 层为主；Flutter（Dart AOT）、React Native（Hermes）、Unity（il2cpp）应用的 Hook 和网络栈覆盖不足。

**建议**

1. 框架检测：Flutter/RN/Unity/Xamarin/Cordova，展示运行时与网络栈，给出支持等级。
2. Native 库 triage：ELF 架构、符号、JNI 注册、RELRO/NX/PIE/Canary、packer/加固特征。
3. 按框架提供 Hook 模板：Dart `HttpClient`、Hermes `fetch`/XHR、il2cpp 网络层；不能支持的明确标注。
4. 与抓包联动：即使 Hook 不支持，也尽量通过代理/系统 VPN 拿到流量，并提示限制。

**验收**

- 测试 APK 能识别框架与 native 加固项。
- 至少 Flutter/RN 各有一个可用的流量/Hook 示例。
- 报告明确“已覆盖/未覆盖”的运行时，不把未测写成通过。

**工作量**：L

### 4.5 团队协作与只读分享

**现状**

- 单机单用户；没有评论、triage 状态、角色、只读分享包。
- 敏感抓包/截图/APK 都在本地目录，协作时容易直接打包外发。

**建议**

1. 工作区角色：owner/operator/reviewer/viewer；finding 支持评论、指派、状态流转。
2. 只读分享包：脱敏后的报告 + 证据 + manifest，可在另一台机器打开，不可执行工具。
3. 敏感产物加密（至少密码保护），分享时默认脱敏。
4. 若做服务端模式，复用 P0 的 token/mTLS/作用域，不另起一套鉴权。

**验收**

- reviewer 能评论/改状态但不能执行工具。
- 分享包不含明文密钥，打开后工具按钮禁用。
- 权限变更和导出有审计记录。

**工作量**：L

### 4.6 性能、跨平台与可访问性

**现状**

- 大表全量渲染，长会话可能卡顿；抓包是内存态。
- Windows 自带 adb 的路径较顺，Linux/macOS 依赖用户环境；发布包没有自动更新/校验。

**建议**

1. 表格虚拟化/分页、后台索引、增量渲染；长任务显示进度并可取消。
2. 三平台安装包与 adb/frida 获取指引；统一路径探测与错误提示。
3. 发布签名、自动更新清单、SHA-256；更新前校验签名。
4. 键盘导航、焦点顺序、对比度、屏幕阅读器标签；中文/英文/俄文翻译完整性检查。

**验收**

- 10 万条抓包记录滚动/搜索不冻结 UI。
- 三个平台都能完成“连接设备→装 CA→抓包→报告”最小流程。
- 更新包签名校验失败时拒绝安装。

**工作量**：M/L

## 5. 不建议优先做

| 方向 | 原因 |
| --- | --- |
| 互联网资产扫描/全自动打点 | 与“仅授权测试”的定位冲突；应由用户明确范围 |
| 内置武器化漏洞利用/免杀/绕过风控 | 法律与伦理风险高；提供 Hook/验证原语即可 |
| 自研 HTTP/2/3 协议栈 | 复杂度高、易错；优先接 mitmproxy 等成熟引擎 |
| 默认云同步/SaaS | 抓包、截图、APK 高度敏感；保持 local-first |
| 一开始就做 iOS 全功能 | 运行时和生态差异大；先把 Android 深度做透 |
| 大规模多设备并发 | 当前单设备模型简单可靠；先补工作区/鉴权/审计 |

## 6. 建议推进顺序

1. **M1（安全边界）**：MCP 鉴权/作用域/危险工具护栏、Engagement 工作区、抓包默认脱敏。
2. **M2（证据与报告）**：证据包、SARIF/JUnit、baseline、报告校验。
3. **M3（抓包与请求）**：SQLite 抓包库、HAR/PCAP 导入、WebSocket/GraphQL、请求工作台。
4. **M4（移动端深度）**：组件/深链/Provider 自动化、Pinning/mTLS、统一时间线。
5. **M5（规模化）**：APK Diff、规则/插件 SDK、CI/发布工程、原生/Flutter/RN。

> 每个 M 都应以“可演示的验收场景 + 自动化测试”结束，而不是只合并代码。

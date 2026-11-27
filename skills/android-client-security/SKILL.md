---
name: android-client-security
description: 对已获授权的 Android 客户端执行 2.1-2.10 客户端安全检测：APK/Manifest、反编译源码、运行时私有数据、MITM 流量、加密与完整性验证；使用 Badger GUI 与 MCP，只输出有证据的结论。
---

# Android 客户端安全测试

## 适用与边界

用于自有应用、测试包或取得书面授权的目标。默认只读：不修改业务数据、不批量拉起组件、不做拒绝服务测试。

- `pass` 必须来自实际证据；规则未命中只是“未发现”，不能直接判通过。
- 没有设备、源码或抓包时写 `manual` / `not_tested`，并在报告中说明限制。
- 私钥、令牌、密码、手机号、身份证只在本地处理；报告中的证据默认打码。
- 组件越权、重放、设备绑定、失败锁定等需要人工操作；先确认授权范围和回滚方案。

## 工具面

| 工具 | 用途 |
|---|---|
| `system_status` / `adb_devices` / `select_device` | 确认 adb、Frida、设备在线并选中目标 |
| `app_details` | 包名、版本、数据目录、签名等基础信息 |
| `apk_pull` / `apk_analyze` | 拉取 base/split APK，反编译到 `analysis/<包名>/jadx/sources` |
| `apk_security_audit` | Manifest、导出组件、签名/Janus、debuggable、明文、Native、证书、加固/SDK |
| `source_security_audit` | jadx 源码规则：硬编码密钥/IV、ECB/DES、TrustManager、HostnameVerifier、WebView、HTTP、SQL 拼接、日志 |
| `device_security_audit` | 只读检查 root/模拟器、包 flags、私有目录权限、SharedPreferences/SQLite 敏感字段、logcat |
| `proxy_start` / `capture_start` / `capture_poll` | 抓取 HTTP/HTTPS 或 App 层请求 |
| `traffic_security_audit` | 明文 HTTP、敏感字段、Cookie 属性、JWT、sign/nonce/timestamp |
| `crypto_analyze` / `crypto_transform` | 识别编码/加密字段，做 AES/DES/3DES/RC4/XOR/RSA 验证 |
| `security_checklist` | 41 项清单与当前证据状态 |
| `security_report` | 聚合 APK/源码/设备/流量，写 `security_report.md` + `.json` |
| `analysis_search` / `analysis_read` / `analysis_findings` | 对反编译源码做定向复核 |

## 推荐流程

1. **建基线**：`system_status` → `adb_devices` → `select_device`；记录设备型号、Android 版本、是否模拟器/root。
2. **拉包**：`app_details(package)` → `apk_pull(package)`；需要代码级证据时 `apk_analyze(package, use_jadx=true)`。
3. **静态审计**：`apk_security_audit(package=...)` → `source_security_audit(package=...)`；用 `analysis_search`/`analysis_read` 复核关键命中。
4. **运行时审计**：`device_security_audit(package=...)`；只在授权范围内操作 App，配合 `logcat_start` / `logcat_poll`。
5. **通信审计**：`proxy_start(package=..., mode="spawn")` → 操作 App 触发接口 → `capture_poll` / `proxy_endpoints` → `traffic_security_audit()`。
6. **加密与完整性**：对可疑字段用 `crypto_analyze`，必要时 `crypto_transform` 复算；对 sign/nonce 做人工重放。
7. **汇总**：`security_checklist()` 查看缺口 → `security_report(package=..., apk_path=...)`；报告必须保留 `manual` / `not_tested`。

## 2.1 逆向工程防护

| ID | 目标 | Badger 操作 | 证据 | 判定与修复 |
|---|---|---|---|---|
| 2.1.1 | 完整性校验 | `apk_security_audit` 看签名/加固信息；`app_details` 对比版本；授权环境下做二次打包安装测试 | 签名块、加固特征、篡改包是否被拒 | 无校验或可绕过为 fail；建议服务端校验包签名/文件哈希，关键逻辑放 Native/服务端 |
| 2.1.2 | 签名校验 | `apk_security_audit` 的 `signature`；`analysis_search("getPackageInfo|GET_SIGNATURES|SigningInfo")` | V1/V2/V3、证书指纹、校验调用点 | 仅客户端本地校验为 manual；应固定证书指纹并配合服务端校验 |
| 2.1.3 | DEX 加密/动态调试 | `apk_security_audit` 的 `packer.hints` / `assets_dex`；`dex_dump.js`、`frida_session_start` | 壳特征、运行时 DEX、可附加状态 | 有壳只说明需动态分析；无壳且可直接附加为说明性证据，不等于漏洞 |
| 2.1.4 | Native 加固与调试 | `apk_security_audit` 的 `native.libs` / `stack_protector`；`analysis_search("__stack_chk_fail|ptrace")` | `.so` 列表、栈保护标记、反调试符号 | 缺栈保护为 fail；建议 `-fstack-protector-strong`、RELRO、反调试 |
| 2.1.5 | 动态注入防护 | `hooks_list`、`frida_session_start`、`anti_debug.js`；观察进程是否退出/检测 | Frida 附加结果、崩溃日志、检测提示 | 可稳定附加并执行业务为 fail/manual；建议多态检测、完整性校验、服务端风控 |
| 2.1.6 | 模拟器检测 | `device_security_audit` 的 `environment.emulator`；`emulator_start` 复测 | `ro.kernel.qemu`、`ro.hardware`、`ro.product.model` | 模拟器可运行且无检测为 fail；建议综合属性、传感器、硬件特征 |
| 2.1.7 | Root 检测 | `device_security_audit` 的 `environment.root` / `debuggable_rom`；`root_bypass.js` 对照 | `su` 可用、test-keys、Magisk 路径 | Root 下可正常使用为 fail；建议多路径检测并服务端风控 |

## 2.2 本地数据

| ID | 目标 | Badger 操作 | 证据 | 判定与修复 |
|---|---|---|---|---|
| 2.2.1 | 内存敏感信息 | `capture_start` + `crypto_trace.js` / `sharedprefs_trace.js`；`screen_capture`；人工检查界面回显 | 明文密钥/令牌、界面泄露、Frida 事件 | 仅动态可见为 manual；建议不长期驻留明文、避免日志/剪贴板泄露 |
| 2.2.2 | SQLite 明文敏感 | `device_security_audit(include_data=true)`；`analysis_search("SQLiteDatabase|Room\\.databaseBuilder")` | `databases/` 文件、grep 命中、字段名 | 命中为 fail；建议 SQLCipher/加密字段/最小化存储 |
| 2.2.3 | SharedPreferences 明文敏感 | 同上，重点 `shared_prefs`；`sharedprefs_trace.js` | XML 文件名、grep 命中、写入事件 | 命中为 fail；建议 EncryptedSharedPreferences 或 Keystore 加密 |

`device_security_audit` 在无 root/run-as 时返回 `manual`/`not_tested`，不要把它当成 pass。

## 2.3 加密

| ID | 目标 | Badger 操作 | 证据 | 判定与修复 |
|---|---|---|---|---|
| 2.3.1 | 密钥硬编码 | `source_security_audit`；`analysis_search("SecretKeySpec|IvParameterSpec|-----BEGIN.*PRIVATE KEY")`；`crypto_trace.js` | 文件:行号、密钥/IV 片段（打码） | 硬编码为 fail；迁移 Android Keystore 或服务端下发 |
| 2.3.2 | 算法配置 | `source_security_audit` 的 AES-ECB/DES；`crypto_analyze` / `crypto_transform` 复算 | `Cipher.getInstance` 参数、分组/填充、IV 复用 | ECB/DES/固定 IV 为 fail；改 AES-GCM 或 CBC+随机 IV，校验 MAC |

## 2.4 IPC

| ID | 目标 | Badger 操作 | 证据 | 判定与修复 |
|---|---|---|---|---|
| 2.4.1 | Provider 目录遍历 | `apk_security_audit` 找导出 Provider/authorities；`analysis_search("openFile|ParcelFileDescriptor")`；授权后手工 `content query` | URI、返回文件、路径校验代码 | 可读越界文件为 fail；规范化路径、拒绝 `..`、校验调用方 |
| 2.4.2 | Provider SQL 注入 | `source_security_audit` 的 SQL 拼接；`analysis_search("rawQuery|execSQL")`；授权后构造查询 | 拼接代码、异常/返回差异 | 可注入为 fail；参数化查询、`selectionArgs` |
| 2.4.3 | Provider 数据泄露 | `apk_security_audit` 的 2.4.3 finding；检查 read/writePermission；授权后查询 | authorities、权限、返回列 | 无权限可读敏感表为 fail；signature 权限、最小投影 |
| 2.4.4 | Activity/Service DoS | 静态看导出与 `Intent` 解析；只在授权测试环境做单次畸形 Intent | 组件、崩溃栈、ANR | 可稳定崩溃为 fail；校验 extras、限制大小、try/catch；禁止批量压测 |
| 2.4.5 | 动态广播 | `source_security_audit` 的 `registerReceiver`；`analysis_search("registerReceiver|sendBroadcast")` | 注册点、action、是否校验来源 | 全局 action 且无权限为 fail/manual；应用内 action、签名权限、LocalBroadcastManager |

手工组件命令只做单次、可回滚验证，例如 `adb shell am start -n <pkg>/<activity>`、`adb shell content query --uri <uri>`；不要执行批量/畸形压测。

## 2.5 通信

| ID | 目标 | Badger 操作 | 证据 | 判定与修复 |
|---|---|---|---|---|
| 2.5.1 | HostnameVerifier | `source_security_audit`；`analysis_search("HostnameVerifier|ALLOW_ALL")` | 文件:行号、verify 返回 true | 命中为 fail；使用系统默认校验，禁止 `ALLOW_ALL` |
| 2.5.2 | TrustManager | `source_security_audit`；`apk_security_audit` 的 user CA 配置；`universal_ssl_bypass.js` 对照 | 自定义 TrustManager、`checkServerTrusted` 空实现、user trust anchors | 信任所有证书为 fail；校验证书链，pinning 不跳过校验 |
| 2.5.3 | HTTP 明文 | `apk_security_audit` 的 cleartext/network config；`source_security_audit`；`traffic_security_audit` | `usesCleartextTraffic`、HTTP URL、抓包记录 | 生产流量明文为 fail；全站 HTTPS、`cleartextTrafficPermitted=false` |
| 2.5.4 | WebView SSL | `source_security_audit` 的 `onReceivedSslError` / `addJavascriptInterface` | `proceed()` 调用、JS 接口暴露 | `proceed` 为 fail；SSL 错误必须 cancel，限制 JS 接口与域名 |
| 2.5.5 | 证书/私钥打包 | `apk_security_audit` 的 `certificates.private_key_files` / `files` | 文件路径、是否含 `PRIVATE KEY` | 私钥为 fail；证书文件为 manual；移除私钥，证书仅公钥用途 |
| 2.5.6 | 敏感数据明文 | `traffic_security_audit`；`crypto_analyze` | 密码/令牌/手机号/身份证命中（打码） | 明文敏感字段为 fail；TLS + 应用层加密，避免放 URL |

## 2.6 会话

| ID | 目标 | Badger 操作 | 证据 | 判定与修复 |
|---|---|---|---|---|
| 2.6.1 | 设备绑定 | `traffic_security_audit` 识别 token；人工把同一 token 换到第二台授权设备重放 | 跨设备请求是否成功、绑定字段 | 可跨设备复用为 fail；绑定设备指纹/密钥，服务端校验 |
| 2.6.2 | 失败锁定/清数据 | 人工在授权测试账号连续错误登录；`logcat_poll` 记录 | 失败次数、锁定提示、本地数据是否清除 | 无锁定/无限重试为 fail；指数退避、验证码、清理本地令牌 |
| 2.6.3 | 会话过期 | `traffic_security_audit` 看 Cookie/Token；人工等待过期后重放 | 过期时间、刷新机制、旧 token 是否可用 | 不过期/可无限刷新为 fail；短 TTL、服务端吊销、Secure/HttpOnly/SameSite |

## 2.7 开发规范

| ID | 目标 | Badger 操作 | 证据 | 判定与修复 |
|---|---|---|---|---|
| 2.7.1 | debuggable | `apk_security_audit` + `device_security_audit` 的 `pkgFlags` | `DEBUGGABLE`、Manifest 属性 | 生产包为 fail；release 关闭 `debuggable` |
| 2.7.2 | allowBackup | 同上 | `ALLOW_BACKUP`、Manifest 属性 | 生产包为 fail；`allowBackup=false`，配置备份规则 |
| 2.7.3 | URL 硬编码 | `source_security_audit` 的测试/内网地址；`analysis_search("https?://")` | 文件:行号、域名 | 测试/内网地址进入生产为 fail；集中配置、按环境切换 |
| 2.7.4 | 测试信息残留 | `analysis_search("test|debug|admin|TODO|FIXME")`；`apk_security_audit` 的 SDK/日志线索 | 测试账号、调试开关、注释 | 敏感残留为 fail；构建期剔除、代码审查 |
| 2.7.5 | Native 栈保护 | `apk_security_audit` 的 `native.libs[].stack_protector` | 缺失列表 | 缺失为 fail；编译加 `-fstack-protector-strong`、RELRO |
| 2.7.6 | Janus | `apk_security_audit` 的 `signature` | V1-only + minSdk、V2/V3 块 | minSdk≤27 且仅 V1 为 fail；使用 V2/V3 签名 |

## 2.8 组件

| ID | 目标 | Badger 操作 | 证据 | 判定与修复 |
|---|---|---|---|---|
| 2.8.1 | Activity 导出 | `apk_security_audit` 的 `components` / finding；授权后单次 `am start` | 组件名、exported、permission、Intent | 无权限导出且可越权为 fail；`exported=false` 或 signature 权限 |
| 2.8.2 | Service 导出 | 同上，过滤 `service`；单次 `am startservice` | 组件、权限、返回 | 无权限导出为 fail；最小导出、权限校验 |
| 2.8.3 | Receiver 导出 | 同上，过滤 `receiver`；单次 `am broadcast` | action、permission、是否校验来源 | 全局 action 无权限为 fail；应用内 action/签名权限 |
| 2.8.4 | Provider 导出 | 同上，过滤 `provider`；检查 read/writePermission | authorities、权限、路径 | 无权限导出为 fail；signature 权限、`grantUriPermissions` 最小化 |

## 2.9 敏感信息

| ID | 目标 | Badger 操作 | 证据 | 判定与修复 |
|---|---|---|---|---|
| 2.9.1 | 数据文件权限 | `device_security_audit` 的 `files[].mode` / `data_dir` | `rw-rw-rw-`、group/world 读写 | 过宽为 fail；`MODE_PRIVATE`、目录 0700 |
| 2.9.2 | 数据文件内容 | `device_security_audit` 的 `secrets` / grep 命中 | 文件:行、字段名（打码） | 明文敏感为 fail；加密/最小化存储 |
| 2.9.3 | logcat | `device_security_audit(include_logcat=true)`；`logcat_start/poll` | 命中行、PID/Tag | 敏感日志为 fail；release 关闭调试日志、脱敏 |

## 2.10 增强

| ID | 目标 | Badger 操作 | 证据 | 判定与修复 |
|---|---|---|---|---|
| 2.10.1 | 第三方 SDK | `apk_security_audit` 的 `sdk_hints`；`analysis_search` 查 SDK 初始化/密钥 | SDK 名称、版本、配置 | 仅识别为 manual；核对版本漏洞、隐私合规、密钥最小权限 |
| 2.10.2 | 完整性与重放 | `traffic_security_audit` 的 `integrity_candidates`；人工修改 body/重放；`crypto_transform` 复算 | sign/nonce/timestamp、服务端响应 | 可篡改/重放为 fail；服务端校验签名、时间窗、nonce 一次性 |

## 判定与报告

- `fail`：有可复现证据（文件:行、抓包记录、命令输出、崩溃栈）。
- `manual`：需要人工操作或当前环境无法自动判定（无 root、pinned 流量、业务语义）。
- `not_tested`：没有执行、没有数据；不得写成 pass。
- `pass`：规则未命中且有覆盖证明（如源码已扫描、流量无明文、签名 V2/V3）。

报告调用：

```json
{"name":"security_report","arguments":{"package":"com.example.app","apk_path":"analysis/com.example.app/apk/base.apk","include_source":true,"include_device":true,"include_traffic":true}}
```

输出 `analysis/<包名>/security_report.md` 与 `.json`。报告必须包含覆盖矩阵、按级别排序的发现、证据、限制和未测项；不要把 `manual` 汇总成“通过”。

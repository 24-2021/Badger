"""Curated translations for the core UI.

Machine-generated catalogs live in ``i18n_en.json`` / ``i18n_ru.json``; these
overrides guarantee that navigation, primary actions and dynamic status
fragments read naturally and stay stable across releases.
"""
from __future__ import annotations

OVERRIDES: dict[str, dict[str, str]] = {
    "en": {
        "控制台": "Console",
        "证书安装": "Certificates",
        "应用管理": "Apps",
        "Hook 脚本": "Hook scripts",
        "脚本编辑器": "Script editor",
        "API 捕获": "API capture",
        "APK 分析": "APK analysis",
        "AI 自动化": "AI automation",
        "运行日志": "Runtime logs",
        "MCP 日志": "MCP logs",
        "连接设备、启动 Frida、管理调试会话": "Connect devices, start Frida and manage debug sessions",
        "把 Burp / Yakit 的 CA 安装到 Android 系统信任库": "Install the Burp / Yakit CA into the Android system trust store",
        "列出已安装应用，启动/停止并定位 APK": "List installed apps, start/stop them and locate their APKs",
        "选择脚本注入，或设置启动时自动注入": "Choose scripts to inject, or enable injection at launch",
        "编写并即时运行自定义 Frida JavaScript": "Write and run custom Frida JavaScript",
        "查看 OkHttp / HttpURLConnection 请求与响应": "Inspect OkHttp / HttpURLConnection requests and responses",
        "本机 adb 直连：命令终端、交互式终端与文件管理": "Local adb: command terminal, interactive shell and file manager",
        "拉取 APK、jadx 反编译、敏感信息扫描": "Pull APKs, decompile with jadx and scan for sensitive data",
        "MCP 工具服务、AVD 模拟器与应用安装": "MCP tool service, AVD emulators and app installation",
        "按 PID / Tag / 级别过滤系统日志": "Filter system logs by PID / tag / level",
        "Badger 运行日志与脚本输出": "Badger runtime logs and script output",
        "AI 调用 MCP 工具的握手、参数与结果，stdio 与 HTTP 都写入": "MCP handshakes, arguments and results, over stdio and HTTP",
        "连接 ADB": "Connect ADB",
        "启动调试": "Start debugging",
        "停止会话": "Stop session",
        "复制全部": "Copy all",
        "导出": "Export",
        "清空": "Clear",
        "全部": "All",
        "信息": "Info",
        "警告": "Warning",
        "错误": "Error",
        "最低级别": "Minimum level",
        "未连接设备": "No device connected",
        "未选择应用": "No app selected",
        "● 空闲": "● Idle",
        "● 调试中": "● Debugging",
        "◐  切换到浅色": "◐  Switch to light",
        "◑  切换到深色": "◑  Switch to dark",
        "界面语言": "UI language",
        "仅限授权测试": "Authorized testing only",
        "v1.3.6 · 仅限授权测试": "v1.3.6 · Authorized testing only",
        "Badger · Android 安全调试": "Badger · Android security debugging",
        "响应体": "Response body",
        "请求体": "Request body",
        "解密": "Decrypt",
        "加密": "Encrypt",
        "自动分析": "Auto analyze",
        "自动解码": "Auto decode",
        "失败": "Failed",
        "完成": "Done",
        "成功": "Success",
        "目标": "Target",
        "事件": "Event",
        "暂无 crypto 事件": "No crypto events",
        "操作": "Action",
        "算法": "Algorithm",
        "模式": "Mode",
        "填充": "Padding",
        "输入": "Input",
        "输出": "Output",
        "密钥": "Key",
        "填入密钥": "Fill key",
        "填入输入": "Fill input",
        "全部主机": "All hosts",
        "刷新接口": "Refresh API",
        "导出运行日志": "Export runtime logs",
        "运行日志已复制": "Runtime logs copied",
        "已加载 ": "Loaded ",
        " 个应用": " apps",
        "个应用": " apps",
        " 个工具": " tools",
        " 个脚本": " scripts",
        " 个脚本 · 自动 ": " scripts · auto ",
        " 条": " items",
        " 字符": " characters",
        " 个 AVD": " AVD",
        " 个": " ",
        "正在读取设备信息…": "Reading device info…",
        "就绪…": "ready…",
        "等待 ": "Waiting ",
        "运行中 · ": "Running · ",
        "已连接": "Connected",
        "未连接": "Not connected",
        "未生成": "Not generated",
        "已保存": "Saved",
        "查看/编辑": "View / Edit",
        "请选择文件": "Select a file",
        "请先关闭当前编辑器": "Close the current editor first",
        "文件过大": "File too large",
        "文件超过 2 MiB，无法在编辑器中打开。": "The file exceeds 2 MiB and cannot be opened in the editor.",
        "文件大小 ": "File size: ",
        "，超过 2 MiB，无法在编辑器中打开。": ", exceeds 2 MiB and cannot be opened in the editor.",
        "无法打开文件": "Cannot open file",
        "文件包含 NUL 字节，可能是二进制文件，无法以文本编辑。": "The file contains NUL bytes, is probably binary, and cannot be edited as text.",
        "文件不是有效的 UTF-8 文本，无法以文本编辑。": "The file is not valid UTF-8 text and cannot be edited.",
        "保存失败": "Save failed",
        "正在保存": "Saving",
        "文件正在保存，请稍候。": "The file is being saved; please wait.",
        "文件尚未保存，确定关闭？": "The file has unsaved changes. Close anyway?",
        "已修改": "Modified",
        "无修改": "No changes",
        "保存中…": "Saving…",
        "保存已取消": "Save cancelled",
        "已保存到设备": "Saved to device",
        "保存失败: ": "Save failed: ",
        "读取文件失败: ": "Failed to read file: ",
        "保存文件失败: ": "Failed to save file: ",
        "设备已断开": "Device disconnected",
        "另一个文件操作仍在进行，请稍候": "Another file operation is still running; please wait.",
        "文件超过 2 MiB，无法保存": "The file exceeds 2 MiB and cannot be saved.",
        "创建临时文件失败: ": "Failed to create temporary file: ",
        "编辑 · ": "Edit · ",
        "已打开 ": "Opened ",
        "读取 ": "Reading ",
        "保存 ": "Saving ",
        "已停止": "Stopped",
        "失败: ": "Failed: ",
        "已保存到 ": "Saved to ",
        "已连接 · ": "Connected · ",
        "直接输入命令 · Ctrl+Shift+C/V 复制粘贴 · Ctrl+C 中断 · Shift+PageUp/PageDown 回滚": (
            "Type directly · Ctrl+Shift+C/V copy/paste · Ctrl+C interrupt"
            " · Shift+PageUp/PageDown scrollback"
        ),
        "中断 ^C": "Interrupt ^C",
        "粘贴": "Paste",
        "复制": "Copy",
        "\r\n[连接结束，": "\r\n[Connection closed, ",
        "\r\n[连接结束]\r\n": "\r\n[Connection closed]\r\n",
        "\r\n[连接已断开]\r\n": "\r\n[Disconnected]\r\n",
        "\r\n[交互式终端启动失败: ": "\r\n[Interactive terminal failed to start: ",
        "已安装到": "Installed to ",
        "正在启动 ": "Starting ",
        "正在停止": "Stopping",
        "ADB 已注册但 boot 未确认: ": "ADB registered but boot unconfirmed: ",
        "已启动并完成 boot: ": "Started and booted: ",
        "模拟器启动失败: ": "Emulator failed to start: ",
        "HTTP 运行中 · ": "HTTP running · ",
        "自检通过 · ": "Self-check passed · ",
        "进程退出码 ": "Process exit code ",
        "前台 · ": "Foreground · ",
        "自动注入: ": "Auto-inject: ",
        "代理: ": "Proxy: ",
        "日志 ": "Log ",
        "CA: 未生成": "CA: not generated",
        "扫描失败: ": "Scan failed: ",
        "读取接口失败: ": "Failed to read API: ",
        "安装失败：": "Install failed: ",
        "ADB 设备: 未连接": "ADB device: not connected",
        "应用会话: 未连接": "App session: not connected",
        "Frida 连接: 未连接": "Frida connection: not connected",
        "项目 adb: ": "project adb: ",
        "本地 SDK 已就绪": "local SDK ready",
        "AVD 已创建": "AVD created",
        " · 本地 SDK 已就绪": " · local SDK ready",
        " · AVD 已创建": " · AVD created",
        "导出 HAR": "Export HAR",
        "── 请求包（Burp 风格） ──": "── Request (Burp style) ──",
        "── 响应包（Burp 风格） ──": "── Response (Burp style) ──",
        "── 字段详情 ──": "── Field details ──",
        "请求头:": "Request headers:",
        "请求正文 / 请求体:": "Request body:",
        "响应头:": "Response headers:",
        "响应正文 / 响应体:": "Response body:",
        "cURL 已复制到剪贴板": "cURL copied to clipboard",
        "导出 API 捕获": "Export API capture",
        "导出 Badger 代理 CA": "Export Badger proxy CA",
        "CA 证书 (*.cer *.pem *.crt);;所有文件 (*)": (
            "CA certificate (*.cer *.pem *.crt);;All files (*)"
        ),
        "CA: 系统信任库": "CA: system trust store",
        "正在启动代理…": "Starting proxy…",
        "代理: 启动中…": "Proxy: starting…",
        "代理: 停止中…": "Proxy: stopping…",
        "选择分析输出目录": "Choose analysis output directory",
        "选择 jadx 可执行文件": "Choose jadx executable",
        "开始下载 JADX 到 tools/jadx（并准备 JRE 17）…": (
            "Downloading JADX to tools/jadx (and preparing JRE 17)…"
        ),
        "脱壳": "Unpack",
        "无发现": "No findings",
        "收到取消请求，将在当前文件扫描结束后停止…": (
            "Cancel requested; will stop after the current file scan…"
        ),
        "正在取消 APK 分析…": "Cancelling APK analysis…",
        "全设备": "All devices",
        "正在停止…": "Stopping…",
        "正在停止 Logcat…": "Stopping Logcat…",
        "Logcat 已停止": "Logcat stopped",
        "启动中": "Starting",
        "全站 HTTPS，targetSdk>=28 禁用明文，配置 networkSecurityConfig。": (
            "HTTPS everywhere; disable cleartext when targetSdk>=28; configure "
            "networkSecurityConfig."
        ),
        " 个疑似加密字段": " suspected encryption fields",
        "十六进制，": "hex, ",
        "友盟": "Umeng",
        "极光": "JPush",
        " 个 Provider": " providers",
        "级别: ": "Level: ",
        "端点: ": "Endpoint: ",
        "证据:": "Evidence:",
        "建议:": "Recommendation:",
        "请求:": "Request:",
        "响应:": "Response:",
        "匹配: ": "Match: ",
        "上下文:": "Context:",
        "证书解析失败（第 ": "Certificate parsing failed (item ",
        " 个）：请选择 PEM、CRT、CER 或 DER 格式的 X.509 证书": (
            "): select an X.509 certificate in PEM, CRT, CER or DER format"
        ),
        "第 ": "item ",
        " 个 PEM 证书不是有效的 Base64": " PEM certificate is not valid Base64",
        "不支持的算法: ": "Unsupported algorithm: ",
        "不支持的模式: ": "Unsupported mode: ",
        "输入不是合法十六进制": "Input is not valid hex",
        "输入不是合法 Base64": "Input is not valid Base64",
        "未安装 pycryptodome，无法执行真实加解密；请 pip install pycryptodome": (
            "pycryptodome is not installed; cannot perform real encryption/decryption. "
            "Run pip install pycryptodome"
        ),
        "未安装 pycryptodome，无法执行 RSA": (
            "pycryptodome is not installed; cannot perform RSA"
        ),
        "中文": "Chinese",
        "• Yakit：在 MITM 交互劫持端下载或导出 CA 证书，通常为 PEM / CRT。": (
            "• Yakit: download or export the CA certificate from the MITM "
            "interception page; usually PEM / CRT."
        ),
        "• Android 14+ 的系统证书库位于 APEX；有 root 时会同时挂载 /system 与 /apex 两个路径。": (
            "• On Android 14+, the system trust store lives in APEX; with root, "
            "both /system and /apex are mounted."
        ),
        "• 无 root 设备只能写入用户证书库，targetSdk >= 24 的应用可能不信任；优先使用带 root 的模拟器。": (
            "• Without root, certificates can only be added to the user store; "
            "apps with targetSdk >= 24 may not trust them. Prefer a rooted emulator."
        ),
        "• 安装后重启目标 App 生效；模拟器重启后挂载失效，需要重新安装。": (
            "• Restart the target app after installation; emulator reboots drop "
            "the mount, so reinstall afterwards."
        ),
        "• Android 会在进程启动时缓存信任锚；已运行的应用（包括 Chrome）必须先强制停止再启动。": (
            "• Android caches trust anchors when a process starts; force-stop "
            "running apps (including Chrome) before relaunching."
        ),
        "• 代理运行中安装的证书会与 Badger 代理 CA 合并，停止代理不会删除手动安装的证书。": (
            "• Certificates installed while the proxy is running are merged with "
            "the Badger Proxy CA; stopping the proxy does not remove manually "
            "installed certificates."
        ),
        "• 1. 启动调试会自动检查并部署 frida-server；无 root 设备需改用 frida-gadget。": (
            "• 1. Starting a debug session checks for and deploys frida-server "
            "automatically; non-root devices must use frida-gadget."
        ),
        "• 2. Spawn 模式会先挂起应用、注入脚本、再恢复，适合绕过启动时的检测。": (
            "• 2. Spawn mode suspends the app, injects scripts, then resumes it; "
            "best for bypassing startup checks."
        ),
        "• 3. Attach 模式要求目标应用已在运行；部分应用会主动阻止 ptrace。": (
            "• 3. Attach mode requires the target app to be running; some apps "
            "actively block ptrace."
        ),
        "• 4. SSL 绕过仅对本地校验有效，服务端证书校验无法绕过。": (
            "• 4. SSL bypass only affects local checks; server-side certificate "
            "validation cannot be bypassed."
        ),
        "• 5. 安装证书支持 Burp/Yakit 的 PEM、CRT、CER、DER；Android 14+ 会同时挂载 APEX 证书库。": (
            "• 5. Certificate installation supports Burp/Yakit PEM, CRT, CER and "
            "DER; Android 14+ also mounts the APEX trust store."
        ),
        " 个接口 · ": " endpoints · ",
        " 条记录": " records",
        " 个接口（请求预算 ": " endpoints (request budget ",
        "[已停止]\n": "[Stopped]\n",
        "\n[连接 ": "\n[Connecting ",
        "\n[连接结束，": "\n[Connection closed, ",
        "\n[连接已断开]\n": "\n[Disconnected]\n",
        " 台设备，但状态为 ": " devices, but state is ",
        "失败\n": "Failed\n",
        "读取脚本失败: ": "Failed to read script: ",
        "创建失败: ": "Create failed: ",
        "导出失败: ": "Export failed: ",
        "代理 CA 已导出（": "Proxy CA exported (",
        "Badger CA 仅写入用户库，targetSdk>=24 应用可能不信任。": (
            "The Badger CA is installed only into the user store; apps with "
            "targetSdk>=24 may not trust it."
        ),
        "Badger CA 安装失败: ": "Badger CA install failed: ",
        "停止代理": "Stop proxy",
        "二级代理端口必须是数字。": "Upstream proxy port must be numeric.",
        "请先连接在线设备再启动代理。": (
            "Connect an online device before starting the proxy."
        ),
        "代理 ": "Proxy ",
        " 已启动": " started",
        "；HAR/端点可用。": "; HAR/endpoints available.",
        "反编译": "Decompile",
        "扫描": "Scan",
        "已拉取 ": "Pulled ",
        " 个 APK": " APKs",
        "加载自定义规则 ": "Loaded custom rules ",
        " 条 (": " items (",
        "报告写入失败: ": "Failed to write report: ",
        "无路径": "No path",
        "Logcat 已导出: ": "Logcat exported: ",
        "日志已导出: ": "Logs exported: ",
        "自检失败": "Self-check failed",
        "事件 ": "Event ",
        "未知错误": "Unknown error",
        "已填入 ": "Filled ",
        "未选择包名（不落盘）": "No package selected (not saved)",
        "本地 AVD 安装未完成（退出码 ": "Local AVD setup incomplete (exit code ",
        "），请查看上方日志。": "); see the log above.",
        "复用已运行的 ": "Reusing running ",
        " 个文件（": " files (",
        " 个 .java）到 ": " .java) to ",
        " 个文件…": " files…",
        " 个 .java，按部分成功处理": " .java; treated as partial success",
        " 个输入": " inputs",
    },
    "ru": {
        "控制台": "Консоль",
        "证书安装": "Сертификаты",
        "应用管理": "Приложения",
        "Hook 脚本": "Hook-скрипты",
        "脚本编辑器": "Редактор",
        "API 捕获": "Захват API",
        "APK 分析": "Анализ APK",
        "AI 自动化": "AI-автоматизация",
        "运行日志": "Журнал работы",
        "MCP 日志": "Журнал MCP",
        "连接设备、启动 Frida、管理调试会话": "Подключение устройств, запуск Frida и управление сеансами",
        "把 Burp / Yakit 的 CA 安装到 Android 系统信任库": "Установка CA Burp / Yakit в системное хранилище Android",
        "列出已安装应用，启动/停止并定位 APK": "Список приложений, запуск/остановка и поиск APK",
        "选择脚本注入，或设置启动时自动注入": "Выбор скриптов для инъекции или автозапуск при старте",
        "编写并即时运行自定义 Frida JavaScript": "Написание и запуск собственного Frida JavaScript",
        "查看 OkHttp / HttpURLConnection 请求与响应": "Просмотр запросов и ответов OkHttp / HttpURLConnection",
        "本机 adb 直连：命令终端、交互式终端与文件管理": "Локальный adb: терминал команд, интерактивный терминал и файлы",
        "拉取 APK、jadx 反编译、敏感信息扫描": "Загрузка APK, декомпиляция jadx и поиск чувствительных данных",
        "MCP 工具服务、AVD 模拟器与应用安装": "Сервис MCP, эмуляторы AVD и установка приложений",
        "按 PID / Tag / 级别过滤系统日志": "Фильтрация системного журнала по PID / Tag / уровню",
        "Badger 运行日志与脚本输出": "Журнал Badger и вывод скриптов",
        "AI 调用 MCP 工具的握手、参数与结果，stdio 与 HTTP 都写入": "Handshake, параметры и результаты вызовов MCP; stdio и HTTP",
        "连接 ADB": "Подключить ADB",
        "启动调试": "Запустить отладку",
        "停止会话": "Остановить сеанс",
        "复制全部": "Копировать всё",
        "导出": "Экспорт",
        "清空": "Очистить",
        "全部": "Все",
        "信息": "Информация",
        "警告": "Предупреждение",
        "错误": "Ошибка",
        "最低级别": "Минимальный уровень",
        "未连接设备": "Устройство не подключено",
        "未选择应用": "Приложение не выбрано",
        "● 空闲": "● Свободно",
        "● 调试中": "● Отладка",
        "◐  切换到浅色": "◐  Светлая тема",
        "◑  切换到深色": "◑  Тёмная тема",
        "界面语言": "Язык интерфейса",
        "仅限授权测试": "Только авторизованное тестирование",
        "v1.3.6 · 仅限授权测试": "v1.3.6 · Только авторизованное тестирование",
        "Badger · Android 安全调试": "Badger · Отладка безопасности Android",
        "响应体": "Тело ответа",
        "请求体": "Тело запроса",
        "解密": "Расшифровать",
        "加密": "Зашифровать",
        "自动分析": "Автоанализ",
        "自动解码": "Автодекодирование",
        "失败": "Ошибка",
        "完成": "Готово",
        "成功": "Успешно",
        "目标": "Цель",
        "事件": "Событие",
        "暂无 crypto 事件": "Нет событий crypto",
        "操作": "Действие",
        "算法": "Алгоритм",
        "模式": "Режим",
        "填充": "Заполнение",
        "输入": "Ввод",
        "输出": "Вывод",
        "密钥": "Ключ",
        "填入密钥": "Вставить ключ",
        "填入输入": "Вставить ввод",
        "全部主机": "Все хосты",
        "刷新接口": "Обновить API",
        "导出运行日志": "Экспорт журнала",
        "运行日志已复制": "Журнал скопирован",
        "已加载 ": "Загружено ",
        " 个应用": " приложений",
        "个应用": " приложений",
        " 个工具": " инструментов",
        " 个脚本": " скриптов",
        " 个脚本 · 自动 ": " скриптов · авто ",
        " 条": " записей",
        " 字符": " символов",
        " 个 AVD": " AVD",
        " 个": " ",
        "正在读取设备信息…": "Чтение данных устройства…",
        "就绪…": "готов…",
        "等待 ": "Ожидание ",
        "运行中 · ": "Работает · ",
        "已连接": "Подключено",
        "未连接": "Не подключено",
        "未生成": "Не создан",
        "已保存": "Сохранено",
        "查看/编辑": "Просмотр / правка",
        "请选择文件": "Выберите файл",
        "请先关闭当前编辑器": "Сначала закройте текущий редактор",
        "文件过大": "Файл слишком большой",
        "文件超过 2 MiB，无法在编辑器中打开。": "Файл больше 2 MiB; открыть его в редакторе нельзя.",
        "文件大小 ": "Размер файла: ",
        "，超过 2 MiB，无法在编辑器中打开。": ", больше 2 MiB; открыть его в редакторе нельзя.",
        "无法打开文件": "Не удалось открыть файл",
        "文件包含 NUL 字节，可能是二进制文件，无法以文本编辑。": "Файл содержит байты NUL, вероятно, это двоичный файл; редактировать его как текст нельзя.",
        "文件不是有效的 UTF-8 文本，无法以文本编辑。": "Файл не является корректным текстом UTF-8; редактировать его нельзя.",
        "保存失败": "Ошибка сохранения",
        "正在保存": "Сохранение",
        "文件正在保存，请稍候。": "Файл сохраняется; подождите.",
        "文件尚未保存，确定关闭？": "В файле есть несохранённые изменения. Закрыть?",
        "已修改": "Изменено",
        "无修改": "Без изменений",
        "保存中…": "Сохранение…",
        "保存已取消": "Сохранение отменено",
        "已保存到设备": "Сохранено на устройстве",
        "保存失败: ": "Ошибка сохранения: ",
        "读取文件失败: ": "Ошибка чтения файла: ",
        "保存文件失败: ": "Ошибка сохранения файла: ",
        "设备已断开": "Устройство отключено",
        "另一个文件操作仍在进行，请稍候": "Другая файловая операция ещё выполняется; подождите.",
        "文件超过 2 MiB，无法保存": "Файл больше 2 MiB; сохранить его нельзя.",
        "创建临时文件失败: ": "Не удалось создать временный файл: ",
        "编辑 · ": "Правка · ",
        "已打开 ": "Открыт ",
        "读取 ": "Чтение ",
        "保存 ": "Сохранение ",
        "已停止": "Остановлено",
        "失败: ": "Ошибка: ",
        "已保存到 ": "Сохранено в ",
        "已连接 · ": "Подключено · ",
        "直接输入命令 · Ctrl+Shift+C/V 复制粘贴 · Ctrl+C 中断 · Shift+PageUp/PageDown 回滚": (
            "Ввод напрямую · Ctrl+Shift+C/V копировать/вставить · Ctrl+C прервать"
            " · Shift+PageUp/PageDown прокрутка"
        ),
        "中断 ^C": "Прервать ^C",
        "粘贴": "Вставить",
        "复制": "Копировать",
        "\r\n[连接结束，": "\r\n[Соединение закрыто, ",
        "\r\n[连接结束]\r\n": "\r\n[Соединение закрыто]\r\n",
        "\r\n[连接已断开]\r\n": "\r\n[Отключено]\r\n",
        "\r\n[交互式终端启动失败: ": "\r\n[Не удалось запустить интерактивный терминал: ",
        "已安装到": "Установлено в ",
        "正在启动 ": "Запуск ",
        "正在停止": "Остановка",
        "ADB 已注册但 boot 未确认: ": "ADB зарегистрирован, но загрузка не подтверждена: ",
        "已启动并完成 boot: ": "Запущено, загрузка завершена: ",
        "模拟器启动失败: ": "Не удалось запустить эмулятор: ",
        "HTTP 运行中 · ": "HTTP работает · ",
        "自检通过 · ": "Самопроверка пройдена · ",
        "进程退出码 ": "Код выхода процесса ",
        "前台 · ": "На переднем плане · ",
        "自动注入: ": "Автовнедрение: ",
        "代理: ": "Прокси: ",
        "日志 ": "Журнал ",
        "CA: 未生成": "CA: не создан",
        "扫描失败: ": "Ошибка сканирования: ",
        "读取接口失败: ": "Не удалось прочитать API: ",
        "安装失败：": "Ошибка установки: ",
        "ADB 设备: 未连接": "ADB-устройство: не подключено",
        "应用会话: 未连接": "Сеанс приложения: не подключён",
        "Frida 连接: 未连接": "Подключение Frida: не подключено",
        "项目 adb: ": "проект adb: ",
        "本地 SDK 已就绪": "локальный SDK готов",
        "AVD 已创建": "AVD создан",
        " · 本地 SDK 已就绪": " · локальный SDK готов",
        " · AVD 已创建": " · AVD создан",
        "导出 HAR": "Экспорт HAR",
        "── 请求包（Burp 风格） ──": "── Запрос (стиль Burp) ──",
        "── 响应包（Burp 风格） ──": "── Ответ (стиль Burp) ──",
        "── 字段详情 ──": "── Детали поля ──",
        "请求头:": "Заголовки запроса:",
        "请求正文 / 请求体:": "Тело запроса:",
        "响应头:": "Заголовки ответа:",
        "响应正文 / 响应体:": "Тело ответа:",
        "cURL 已复制到剪贴板": "cURL скопирован в буфер обмена",
        "导出 API 捕获": "Экспорт захвата API",
        "导出 Badger 代理 CA": "Экспорт CA прокси Badger",
        "CA 证书 (*.cer *.pem *.crt);;所有文件 (*)": (
            "Сертификат CA (*.cer *.pem *.crt);;Все файлы (*)"
        ),
        "CA: 系统信任库": "CA: системное хранилище",
        "正在启动代理…": "Запуск прокси…",
        "代理: 启动中…": "Прокси: запуск…",
        "代理: 停止中…": "Прокси: остановка…",
        "选择分析输出目录": "Выберите каталог вывода анализа",
        "选择 jadx 可执行文件": "Выберите исполняемый файл jadx",
        "开始下载 JADX 到 tools/jadx（并准备 JRE 17）…": (
            "Загрузка JADX в tools/jadx (и подготовка JRE 17)…"
        ),
        "脱壳": "Распаковка",
        "无发现": "Ничего не найдено",
        "收到取消请求，将在当前文件扫描结束后停止…": (
            "Запрошена отмена; остановка после текущего файла…"
        ),
        "正在取消 APK 分析…": "Отмена анализа APK…",
        "全设备": "Все устройства",
        "正在停止…": "Остановка…",
        "正在停止 Logcat…": "Остановка Logcat…",
        "Logcat 已停止": "Logcat остановлен",
        "启动中": "Запуск",
        "请先选择一个有效包名。": "Сначала выберите корректное имя пакета.",
        " 个疑似加密字段": " полей с признаками шифрования",
        "退出码": "Код выхода",
        "端点": "Эндпоинт",
        "异常": "Ошибка",
        "十六进制，": "шестнадцатеричный, ",
        "mumu-cli 退出码 ": "Код выхода mumu-cli: ",
        "友盟": "Umeng",
        "极光": "JPush",
        " 个 Provider": " провайдеров",
        "级别: ": "Уровень: ",
        "端点: ": "Эндпоинт: ",
        "证据:": "Доказательства:",
        "建议:": "Рекомендация:",
        "请求:": "Запрос:",
        "响应:": "Ответ:",
        "匹配: ": "Совпадение: ",
        "上下文:": "Контекст:",
        " 是 JWT；先解码 claims，再验证签名。": (
            " — это JWT; сначала декодируйте claims, затем проверьте подпись."
        ),
        " 个脱壳 DEX": " распакованных DEX",
        " 个 .java": " .java",
        "全站 HTTPS，targetSdk>=28 禁用明文，配置 networkSecurityConfig。": (
            "HTTPS на всём сайте; запрет открытого HTTP при targetSdk>=28; "
            "настройте networkSecurityConfig."
        ),
        "抓包检查请求/响应中的密码、token、手机号、身份证号是否明文。": (
            "Проверьте в перехваченных запросах/ответах, не передаются ли пароли, "
            "токены, телефоны и номера документов в открытом виде."
        ),
        "证书解析失败（第 ": "Ошибка разбора сертификата (элемент ",
        " 个）：请选择 PEM、CRT、CER 或 DER 格式的 X.509 证书": (
            "): выберите сертификат X.509 в формате PEM, CRT, CER или DER"
        ),
        "第 ": "элемент ",
        " 个 PEM 证书不是有效的 Base64": (
            " PEM-сертификат не является корректным Base64"
        ),
        "不支持的算法: ": "Неподдерживаемый алгоритм: ",
        "不支持的模式: ": "Неподдерживаемый режим: ",
        "输入不是合法十六进制": "Ввод не является корректным hex",
        "输入不是合法 Base64": "Ввод не является корректным Base64",
        "未安装 pycryptodome，无法执行真实加解密；请 pip install pycryptodome": (
            "pycryptodome не установлен; реальное шифрование/дешифрование недоступно. "
            "Выполните pip install pycryptodome"
        ),
        "未安装 pycryptodome，无法执行 RSA": (
            "pycryptodome не установлен; RSA недоступен"
        ),
        "中文": "Китайский",
        "• Yakit：在 MITM 交互劫持端下载或导出 CA 证书，通常为 PEM / CRT。": (
            "• Yakit: скачайте или экспортируйте CA-сертификат на странице "
            "MITM-перехвата; обычно PEM / CRT."
        ),
        "• Android 14+ 的系统证书库位于 APEX；有 root 时会同时挂载 /system 与 /apex 两个路径。": (
            "• В Android 14+ системное хранилище сертификатов находится в APEX; "
            "при наличии root монтируются и /system, и /apex."
        ),
        "• 无 root 设备只能写入用户证书库，targetSdk >= 24 的应用可能不信任；优先使用带 root 的模拟器。": (
            "• Без root сертификат можно добавить только в пользовательское "
            "хранилище; приложения с targetSdk >= 24 могут ему не доверять. "
            "Предпочтителен эмулятор с root."
        ),
        "• 安装后重启目标 App 生效；模拟器重启后挂载失效，需要重新安装。": (
            "• После установки перезапустите целевое приложение; перезагрузка "
            "эмулятора сбрасывает монтирование — установите сертификат снова."
        ),
        "• Android 会在进程启动时缓存信任锚；已运行的应用（包括 Chrome）必须先强制停止再启动。": (
            "• Android кэширует доверенные корни при запуске процесса; сначала "
            "принудительно остановите работающие приложения (включая Chrome), "
            "затем запустите их снова."
        ),
        "• 代理运行中安装的证书会与 Badger 代理 CA 合并，停止代理不会删除手动安装的证书。": (
            "• Сертификаты, установленные во время работы прокси, объединяются с "
            "CA Badger Proxy; остановка прокси не удаляет сертификаты, "
            "установленные вручную."
        ),
        "• 1. 启动调试会自动检查并部署 frida-server；无 root 设备需改用 frida-gadget。": (
            "• 1. При запуске отладки frida-server проверяется и разворачивается "
            "автоматически; на устройствах без root используйте frida-gadget."
        ),
        "• 2. Spawn 模式会先挂起应用、注入脚本、再恢复，适合绕过启动时的检测。": (
            "• 2. Режим Spawn приостанавливает приложение, внедряет скрипты и "
            "возобновляет его; подходит для обхода проверок при запуске."
        ),
        "• 3. Attach 模式要求目标应用已在运行；部分应用会主动阻止 ptrace。": (
            "• 3. Режим Attach требует, чтобы целевое приложение уже работало; "
            "некоторые приложения блокируют ptrace."
        ),
        "• 4. SSL 绕过仅对本地校验有效，服务端证书校验无法绕过。": (
            "• 4. Обход SSL действует только на локальные проверки; серверную "
            "проверку сертификата обойти нельзя."
        ),
        "• 5. 安装证书支持 Burp/Yakit 的 PEM、CRT、CER、DER；Android 14+ 会同时挂载 APEX 证书库。": (
            "• 5. Установка сертификатов поддерживает PEM, CRT, CER и DER от "
            "Burp/Yakit; Android 14+ также монтирует хранилище APEX."
        ),
        "仅限自有应用或已获得书面授权的测试；服务端证书固定、Native 校验与强反调试需人工分析。": (
            "Только собственные приложения или тестирование с письменным "
            "разрешением; certificate pinning, Native-проверки и активная "
            "антиотладка требуют ручного анализа."
        ),
        "所有操作只使用本机 adb 与已授权设备；文件删除直接执行 rm -rf，受保护路径 /、/system、/data 会被拒绝。": (
            "Все операции используют только локальный adb и авторизованные "
            "устройства; удаление файлов выполняется через rm -rf, защищённые "
            "пути /, /system, /data отклоняются."
        ),
        " 个接口 · ": " эндпоинтов · ",
        " 条记录": " записей",
        " 个接口（请求预算 ": " эндпоинтов (бюджет запросов ",
        "[已停止]\n": "[Остановлено]\n",
        "\n[连接 ": "\n[Подключение ",
        "\n[连接结束，": "\n[Соединение закрыто, ",
        "\n[连接已断开]\n": "\n[Отключено]\n",
        " 台设备，但状态为 ": " устройств, но состояние ",
        "失败\n": "Ошибка\n",
        "读取脚本失败: ": "Не удалось прочитать скрипт: ",
        "创建失败: ": "Не удалось создать: ",
        "导出失败: ": "Не удалось экспортировать: ",
        "代理 CA 已导出（": "CA прокси экспортирован (",
        "Badger CA 仅写入用户库，targetSdk>=24 应用可能不信任。": (
            "CA Badger устанавливается только в пользовательское хранилище; "
            "приложения с targetSdk>=24 могут ему не доверять."
        ),
        "Badger CA 安装失败: ": "Не удалось установить CA Badger: ",
        "停止代理": "Остановить прокси",
        "二级代理端口必须是数字。": "Порт вышестоящего прокси должен быть числом.",
        "请先连接在线设备再启动代理。": (
            "Сначала подключите устройство, затем запускайте прокси."
        ),
        "代理 ": "Прокси ",
        " 已启动": " запущен",
        "；HAR/端点可用。": "; HAR/эндпоинты доступны.",
        "反编译": "Декомпилировать",
        "扫描": "Сканировать",
        "已拉取 ": "Загружено ",
        " 个 APK": " APK",
        "加载自定义规则 ": "Загружено правил ",
        " 条 (": " записей (",
        "报告写入失败: ": "Не удалось записать отчёт: ",
        "无路径": "Нет пути",
        "Logcat 已导出: ": "Logcat экспортирован: ",
        "日志已导出: ": "Журналы экспортированы: ",
        "自检失败": "Самопроверка не пройдена",
        "事件 ": "Событие ",
        "未知错误": "Неизвестная ошибка",
        "已填入 ": "Заполнено ",
        "未选择包名（不落盘）": "Пакет не выбран (не сохраняется)",
        "本地 AVD 安装未完成（退出码 ": "Установка локального AVD не завершена (код ",
        "），请查看上方日志。": "); см. журнал выше.",
        "复用已运行的 ": "Повторно используется ",
        " 个文件（": " файлов (",
        " 个 .java）到 ": " .java) в ",
        " 个文件…": " файлов…",
        " 个 .java，按部分成功处理": " .java; обработано частично",
        " 个输入": " входов",
    },
}

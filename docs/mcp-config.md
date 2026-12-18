# Badger MCP 配置指南（本地 / 远程）

服务端入口：`mcp_server.py`（版本 1.3.9，MCP 协议 `2024-11-05`）。支持 **stdio**、
**Streamable HTTP**（`/mcp`）和旧版 **SSE**（`/sse`）。

## 0. 传输方式选择

| 场景 | 传输 | 启动方式 | 客户端配置 |
|---|---|---|---|
| Claude Desktop、单客户端 | stdio | 客户端拉起进程 | `command` + `args` |
| 本机多客户端共享 | Streamable HTTP | `start_mcp.bat --http` | `url: http://127.0.0.1:8765/mcp` |
| 跨机器（LAN） | Streamable HTTP | `--http 0.0.0.0:8765` | `url: http://<服务器IP>:8765/mcp` |
| 跨机器（安全） | Streamable HTTP + SSH 隧道 | 服务端仍绑 `127.0.0.1` | `url: http://127.0.0.1:8765/mcp` |
| 老客户端只支持 SSE | SSE | 同上 | `url: http://<host>:8765/sse` |

同一个 URL 只能选一种传输；`/mcp` 与 `/sse` 不要同时配置。

## 1. 本地配置

### 1.1 stdio（客户端启动服务进程）

Windows 用项目 `.venv` 的绝对路径，不要依赖系统 `python`/`PATH`。JSON 字符串里路径用正斜杠。

Claude Desktop（`%APPDATA%\Claude\claude_desktop_config.json`）：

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

Cursor（项目 `.cursor/mcp.json` 或全局 `~/.cursor/mcp.json`）结构同上，顶层键为
`mcpServers`。

VS Code 原生 MCP（`.vscode/mcp.json`，顶层键是 `servers`）：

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

Cline：**MCP Servers → Installed → Configure MCP Servers**，把同样的
`mcpServers.badger` 条目合并进配置。

### 1.2 本地 HTTP

```bat
start_mcp.bat --http 127.0.0.1:8765
```

```bash
bash ./start_mcp.sh --http 127.0.0.1:8765
```

也可以直接用 Python：

```bash
.venv/Scripts/python.exe mcp_server.py --http 127.0.0.1:8765
# 只写端口时默认绑定回环地址：
.venv/Scripts/python.exe mcp_server.py --http 8765
```

Cursor：

```json
{
  "mcpServers": {
    "badger": { "url": "http://127.0.0.1:8765/mcp" }
  }
}
```

VS Code：

```json
{
  "servers": {
    "badger": { "type": "http", "url": "http://127.0.0.1:8765/mcp" }
  }
}
```

Cline：**Remote Servers** 填 `http://127.0.0.1:8765/mcp`，传输选 **Streamable HTTP**。

GUI 的「一键启动 MCP」默认只监听 `127.0.0.1`，端口从 8765 起在 8765–8795 内寻找空闲端口，
以界面显示的实际 URL 为准；需要局域网访问时勾选「允许局域网访问（0.0.0.0）」再启动。

### 1.3 CyberStrikeAI（添加外部 MCP）

CyberStrikeAI 的「MCP 管理 → 外部 MCP 配置 → 添加外部 MCP」输入框只接受 **JSON 对象**，
顶层直接是 `{服务器名: 配置}`；不要写 `mcpServers`、`servers` 包裹，也不要粘贴
`external_mcp:` 开头的 YAML（会报 `Unexpected token 'e'`）。

HTTP（Badger 已启动 HTTP 服务，且 8765 必须是 Badger 实际监听的端口）：

```json
{
  "badger": {
    "type": "http",
    "url": "http://127.0.0.1:8765/mcp",
    "timeout": 300
  }
}
```

端口以 GUI 或启动日志显示的实际值为准：8765 被其他程序占用时，Badger 会自动改用 8766
等端口。若连接报 `malformed HTTP status code "HELLO"`，说明该端口已被非 HTTP 服务占用
（对方返回了 `HELLO` 文本，不是 Badger）。先用 `curl http://<IP>:<端口>/health` 确认返回
`"server":"Badger"`，再把配置里的端口改成实际值。

stdio（由 CyberStrikeAI 拉起进程）：

```json
{
  "badger": {
    "command": "C:/path/to/Badger/.venv/Scripts/python.exe",
    "args": ["C:/path/to/Badger/mcp_server.py"],
    "timeout": 300
  }
}
```

- 二选一；同一台机器上 HTTP 模式需要先启动 Badger 的 MCP HTTP 服务。
- LAN 访问把 URL 换成 `http://<服务器IP>:8765/mcp`，服务端按 2.1 绑定 `0.0.0.0`。
- CyberStrikeAI 若跑在 Docker/WSL 中，`127.0.0.1` 是容器自身，需改用宿主机 LAN IP
  （或 Docker Desktop 的 `host.docker.internal`）。
- `external_mcp_enable` 由面板的启停按钮维护，不需要写进 JSON。

## 2. 远程配置

### 2.1 服务端监听

```bat
start_mcp.bat --http 0.0.0.0:8765
```

```bash
bash ./start_mcp.sh --http 0.0.0.0:8765
# 或
.venv/Scripts/python.exe mcp_server.py --http 0.0.0.0:8765
```

GUI 路径：「AI 自动化」→ 勾选「允许局域网访问（0.0.0.0）」→「一键启动 MCP」。
默认不勾选，等价于 `127.0.0.1`；勾选后界面与「复制 HTTP 配置」会自动使用本机 LAN IP
（`http://<本机IP>:<端口>/mcp`），多网卡时以实际监听网卡的 IP 为准。Windows 首次启动
需在防火墙提示中允许专用网络访问。

- `--http 8765` 等价于 `127.0.0.1:8765`，外部不可达。
- `--http 0.0.0.0:8765` 监听所有网卡；也可绑定具体网卡 IP。CLI 启动后会额外打印
  `Client URL: http://<本机IP>:8765/mcp`，可直接复制给客户端。
- 远程机器必须自行安装并配置好 adb、设备/模拟器；可用 `--serial` 指定默认设备。

### 2.2 安全边界（重要）

该 HTTP 服务**没有 token 鉴权**：

- 绑定 `127.0.0.1` 时校验 `Host` 头只允许回环地址/绑定地址（防 DNS rebinding）。
- 绑定 `0.0.0.0` 后 `Host` 校验放开，任何能连到端口的主机都可调用**全部 68 个工具**
  （shell、安装、抓包等）。
- CORS 只允许回环 `Origin`；非浏览器 MCP 客户端不发 `Origin`，不受影响。

因此不要把 8765 直接暴露公网。LAN 场景至少用防火墙限制来源网段：

```bat
netsh advfirewall firewall add rule name="Badger MCP" dir=in action=allow protocol=TCP localport=8765 remoteip=192.168.1.0/24
```

```bash
sudo ufw allow from 192.168.1.0/24 to any port 8765 proto tcp
```

### 2.3 SSH 隧道（推荐）

服务端保持回环绑定，客户端建隧道：

```bash
ssh -N -L 8765:127.0.0.1:8765 user@server
```

客户端仍使用本地 URL，`Host` 校验与回环限制都保留：

```json
{
  "mcpServers": {
    "badger": { "url": "http://127.0.0.1:8765/mcp" }
  }
}
```

### 2.4 客户端直连服务器 IP

服务端以 `0.0.0.0:8765` 启动且防火墙放行后：

Cursor / Cline / 通用 `mcpServers` 客户端：

```json
{
  "mcpServers": {
    "badger": { "url": "http://192.168.1.50:8765/mcp" }
  }
}
```

VS Code 原生：

```json
{
  "servers": {
    "badger": { "type": "http", "url": "http://192.168.1.50:8765/mcp" }
  }
}
```

Cline 的 Remote Servers 直接填 `http://192.168.1.50:8765/mcp`，传输选 Streamable HTTP。

### 2.5 反向代理（可选）

需要公网访问时，用 Nginx/Caddy 终止 TLS 并加 Basic Auth/mTLS，后端转发到
`127.0.0.1:8765`。不要直接 `proxy_pass` 到 `0.0.0.0` 暴露的端口而跳过鉴权。

## 3. HTTP 端点

| 方法 | 路径 | 用途 |
|---|---|---|
| `POST` | `/mcp` | Streamable HTTP JSON-RPC 请求/响应 |
| `GET` | `/mcp` | SSE 事件流（兼容别名） |
| `GET` | `/sse` | SSE 事件流，先返回 `endpoint` 事件 |
| `POST` | `/messages?session_id=...` | SSE 会话的 JSON-RPC 消息入口 |
| `GET` | `/health` | 健康检查：版本、协议、传输、工具数 |
| `DELETE` | `/mcp` | 结束会话 |

## 4. 验证

```bash
curl -s http://127.0.0.1:8765/health
```

```json
{"ok":true,"server":"Badger","version":"1.3.9","protocol":"2024-11-05","transport":"http","tools":68}
```

调用工具（以 `system_status` 为例）：

```bash
curl -s -X POST http://127.0.0.1:8765/mcp \
  -H "Content-Type: application/json" \
  --data-binary '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"system_status","arguments":{}}}'
```

用 Badger 自带 CLI 对远端做诊断：

```bash
python3 main.py --cli --url http://192.168.1.50:8765/mcp --doctor
python3 main.py --cli --url http://192.168.1.50:8765/mcp --tool system_status --json
```

## 5. 注意事项

- 一个服务进程只有一个 `AutomationSession`，所有 HTTP 请求串行执行；多个客户端共享同一
  份 adb/Frida 状态，不要再同时开 stdio 实例操作同一设备。
- `url` 与 `command`/`args` 不能混写；只支持 URL 的客户端不要写 `command`。
- 客户端若要求选择传输类型：`/mcp` = Streamable HTTP，`/sse` = SSE。
- 端口被占用时换端口（GUI 会自动 8765–8795 递增），客户端 URL 同步修改。
- Windows 首次监听非回环地址时，记得放行防火墙入站规则。


## 6. 搭配 AAM 单 MCP 入口（可选）

AAM（Android Agent Fast MCP）的 `badger` 网关可以把 Badger 的 68 个工具作为 1 个网关工具
接在 AAM 的 7 个快速 UI 工具后面，适合“一个 MCP 入口同时要速度和 Badger 安全能力”的场景。
支持 `--badger-mcp`（懒启动 stdio 子进程）或 `--badger-url`（连接 Badger GUI HTTP，共享会话状态）。
详见 [aam-gateway.md](aam-gateway.md)。

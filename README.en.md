# Badger

English · [简体中文](README.md) · [Русский](README.ru.md)

Badger is a desktop security debugging tool for Android apps, combining ADB device management, Frida hooking, HTTPS capture, APK analysis and MCP automation.

## Security statement and authorization

Badger is intended only for Android app and device security testing, teaching and research where you have **explicit written authorization**.

- **No unauthorized use**: do not use it for unauthorized penetration testing, cracking, data theft, surveillance, paywall/DRM circumvention or any illegal purpose.
- **High-privilege operations**: the tool performs Frida injection, system/user certificate installation, HTTPS proxy interception, APK extraction and decompilation, UI control, shell commands, file upload/download/delete, and collection of contacts, SMS, location, Wi-Fi and other device information. Use it only on devices you are entitled to operate.
- **Data stays on the local machine by default**: MCP and ADBSpy bind to loopback addresses only, and Badger never uploads captures, APKs, source code or device data; however, the AI clients, upstream proxies or third-party services you configure may transmit data externally, so review them yourself.
- **No warranty**: device damage, data loss, service interruption or legal liability caused by using this tool is borne by the user.
- **Vulnerability reporting**: if you discover a security issue in Badger itself, report it privately according to [SECURITY.md](SECURITY.md) rather than publishing directly exploitable details.

The functionality is rewritten for Android: ADB device/app management, Frida sessions, hook scripts, API capture, the ADBSpy device console, APK decompilation and sensitive-information scanning, Logcat, plus **MCP automation**, **combined client and server security testing** and **AVD emulator** support.

> Use only on apps and devices for which you hold explicit authorization. Do not use it for unauthorized penetration testing, cracking or data acquisition.

## Features

- **Console**: automatic/manual ADB path detection, active ADB connection (host:port), device list, Frida connection, Spawn/Attach sessions, PID and foreground Activity, frida-server status and one-click deployment.
- **Certificate installation**: import Burp/Yakit PEM/CRT/CER/DER and install it into the Android system trust store; falls back to the user store without root. A dedicated sidebar page, with a shortcut button kept in the console as well.
- **App management**: third-party/system app list, version, first install/last update time, APK path, filtering, launch, force stop, fill target, copy package name; click a column header to sort by package name, version, type, install/update time or path.
- **Hook scripts**: 18 built-in Frida scripts, grouped as TLS / anti-detection / network / data / components / reverse engineering; select-all/deselect-all for automatic injection, immediate injection, unload and edit.
- **Script editor**: edit built-in and custom scripts, create, save, save as, `Ctrl+S`, and run into the current session.
- **API capture**: full OkHttp request/response capture; HttpURLConnection records URL/status; table plus Burp-style request/response packets, field details, cURL copy and JSON export; select a record to open "Decrypt / decode".
- **Decrypt / decode**: automatically detects Base64/hex/URL/gzip/zlib/JWT and high-entropy fields in JSON/forms, decoding recursively; supports AES, DES/3DES, RC4, XOR and RSA encryption/decryption with manual keys/IVs or one-click fill from `crypto_trace.js` events; results can be copied or saved as text, hex or Base64.
- **Dynamic encryption correlation**: matches key/IV/tag/input/output bytes from Frida `type:"crypto"` events against captured request/response bodies (JSON and form fields, Base64/hex/binary, IV-prefixed and GCM-tag-appended payloads), decrypts automatically and reports the field path, event and confidence. After editing the plaintext, it re-encrypts with the original algorithm/mode/key/IV and writes the value back into the same body for replay. Java `crypto_trace.js` covers `Cipher`/`Mac` paths; the experimental `native_crypto_trace.js` additionally hooks BoringSSL/OpenSSL AES/EVP exports and must be loaded manually.
- **Certificate entry points on the capture page**: the "API capture" page can generate and install the Badger CA, export PEM/CER, import Burp/Yakit certificates, and inject the SSL-bypass Frida script for the package selected in the console.
- **Safe CA rotation**: proxy leaf certificates are cached by the current CA fingerprint, so leaves issued by an old CA are never reused after the CA is replaced. Installing into the system trust store also fixes SELinux labels, but the target app (including Chrome) must still be force-stopped and restarted because Android caches trust anchors at process start.
- **External traffic capture**: a built-in, dependency-free HTTP/HTTPS MITM proxy; `adb reverse` plus a global proxy captures the app's OkHttp, WebView and native network requests, recording request/response headers, bodies, status codes and timings, with endpoint aggregation and HAR export; decrypted traffic can optionally be forwarded to a Burp/Yakit upstream proxy.
- **Server-side API testing**: the "Server test" dialog on the capture page aggregates traffic into a filterable endpoint/parameter table; select checks, set a request budget, then scan the selected or all endpoints, with results listed by severity and full requests/responses available. The same capability is exposed through the MCP `api_surface` / `api_scan` tools. Probes include unauthenticated replay, object id +1 (IDOR), arbitrary `Origin` (CORS), `OPTIONS` method enumeration and error leakage; every probe request is written into the capture buffer (`source=mcp-probe`), and results land in `analysis/<package>/server_findings.json` and can be merged into the security report.
- **ADBSpy device console**: a native page drives the local adb directly, with a command terminal, an interactive terminal and a file manager (browse, view/edit text, upload, download, mkdir, rename, delete); it starts no web service and never opens a browser. MCP still exposes a separate loopback HTTP/WebSocket console through `adbspy_start`.
- **APK analysis**: pull base/split APKs by package, with optional jadx decompilation; if `dex_dump/` already contains runtime-dumped DEX files, they are decompiled and merged into the same `jadx/sources`; built-in rules scan for AccessKeys, private keys, JWTs, database connection strings, hardcoded passwords, Bearer tokens, Firebase, ID card numbers, URLs/IPs and more; generates `findings.json` and `report.html`; supports custom rules via `patterns.json`; after decompilation, "Save sources" copies them to any directory, and the MCP `analysis_*` tools provide read-only source auditing.
- **Native SO static analysis**: a dependency-free ELF32/64 parser for `lib/<abi>/*.so` in APKs (ARM/AArch64/x86/x86_64, both endiannesses) extracts `DT_NEEDED`/SONAME/RPATH, dynamic imports/exports, `Java_*`/`JNI_OnLoad`, URLs/IPs/paths and anti-debug strings; it checks NX, RELRO/BIND_NOW, stack canary, FORTIFY, TEXTREL, RWX and AArch64 BTI/PAC, then cross-checks Java/Kotlin `native` declarations and `System.loadLibrary` against SO exports. Results merge with Java-layer findings and are saved to `native_audit.json`; SOs are never executed and Ghidra/IDA are not required.
- **Runtime unpacking**: `dex_dump.js` records `DexClassLoader` / `InMemoryDexClassLoader` entry points and scans memory for DEX, saving them under `analysis/<package>/dex_dump/`; the APK analysis page can "Decompile dumped DEX" and merge the result into `jadx/sources`, with same-name classes taken from the dumped version; when "Decompile sources" is unchecked, only the raw DEX bytes are scanned for sensitive information. `obfuscation_trace.js` records class loading, reflection and dynamic-proxy metadata to help locate obfuscated entry points.
- **Automatic decompilation / hook generation**: `apk_decompile` runs jadx on its own (device package or local APK) and produces `analysis/<package>/jadx/sources`; `hook_generate` locates crypto, network, anti-debug, storage and native classes and methods in the sources and generates `hook_scripts/generated/gen_<package>_<topic>.js` from fixed templates, which `frida_script_load(name="generated/...")` loads directly, preventing the AI from hand-writing blind JS.
- **AI automation**: MCP tool service, four high-level pipelines (device, reverse, capture, hook), AVD launch, third-party emulator connections, APK installation, app launch/stop, and MCP workflow prompts.
- **Logcat**: filter by PID, tag, text and level, with colored output, clear and export.
- **Runtime log**: centrally records ADB/Frida/hook/analysis events, with level filtering, copy and export.
- Dark/light themes, with configuration saved automatically to `gui_config.json`.

## Requirements

- Windows 10/11, Linux or macOS; Windows has the most complete path and adb auto-detection
- Python 3.9+
- The bundled `platform-tools/adb.exe`; a system adb also works
- An Android device with USB debugging enabled
- AVD: use the project's one-click install (recommended), or reuse Android Studio's emulator + system image; the repository does not commit images
- JDK 17+: the one-click script downloads a portable JDK into `android-sdk/jdk/` when the system Java is older than 17
- APK decompilation: the GUI can download [jadx](https://github.com/skylot/jadx) 1.5.7 and JRE 17 into `tools/jadx` and `tools/jre17` with one click, so no system Java 11+ is needed; APKs can still be scanned when it is not installed
- Optional: Node.js (development only, for validating hook scripts with `node --check`)

## Windows single-file exe (optional)

If you do not want to install Python/SDK, download directly:

[Badger-v1.3.9-win64.exe](https://github.com/24-2021/Badger/releases/download/v1.3.9/Badger-v1.3.9-win64.exe)

```text
SHA256: d36d2383235ba5e1eae7c7e92323e2ea9aea2dd50360e95f81fb4f2fbc4425c7
```

- Double-click to run; no Python required. On first launch it creates `hook_scripts/`, `platform-tools/`, `analysis/` and `gui_config.json` next to the exe, without overwriting existing hooks or configuration.
- It bundles the 16 hooks, Windows adb and frida-server 16.5.6 (x86_64 / arm64), so no local Python is needed when deploying to a target device.
- JADX/JRE are large and not bundled; they can still be downloaded with one click into `tools/` next to the exe.
- The exe supports MCP directly: `Badger.exe --mcp`; the GUI's "AI automation / MCP" page shows client configuration based on the current exe.
- The exe also installs the Android environment headlessly: `Badger.exe --setup-android` (optionally with `--check`, `--api 34`, `--proxy`, `--region CN`); it installs into `android-sdk/` and `android-avd/` next to the exe and shares the same implementation as the GUI's "Install local AVD".
- **Running from source still works**: `start_gui.bat`, `.venv\Scripts\python.exe main.py` and `python mcp_server.py` all keep their previous behavior; the exe is just a packaged build of the same source, with identical configuration files, hooks and `analysis/` layout.

## macOS version (running from source / packaging .app)

- Requirements: macOS 11+, Apple Silicon or Intel, Python 3.9+.
- adb: the bundled `platform-tools/` contains Windows binaries and is not used on macOS. Install adb first: `brew install android-platform-tools`. Badger automatically detects `/opt/homebrew/bin/adb`, `/usr/local/bin/adb`, `~/Library/Android/sdk/platform-tools/adb` and `PATH`.
- Run from source: `bash ./install.sh` creates `.venv` and installs dependencies; then run `./start_gui.sh`.
- Package a `.app`:

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python scripts/build_mac.py
```

  The artifacts are `dist/Badger.app` and `dist/Badger-v<version>-macos-<arch>.zip` (with a `.sha256`). The `.app` is not code-signed or notarized, so on first open use right-click → "Open", or run `xattr -dr com.apple.quarantine dist/Badger.app`.
- In the frozen build, configuration, hooks, `analysis/` and `tools/` are stored in `~/Library/Application Support/Badger/`, never inside the `.app`.
- "Install local AVD" downloads and creates the AVD directly inside the GUI (no terminal/scripts needed); Windows, macOS and source runs all use the same path. The frozen build installs into a writable directory (on macOS, `~/Library/Application Support/Badger/android-sdk`).
- JADX and JRE 17: the GUI's one-click download selects the matching Adoptium JRE for the current OS and CPU (arm64 / x64).
- `Badger.app/Contents/MacOS/Badger --mcp` serves as an MCP stdio / HTTP entry point; the GUI's "AI automation" page generates client configuration from it.

## Installation

### One-click install (recommended)

On Windows, double-click `install.bat`, or run in a terminal:

```bat
install.bat
```

Linux / macOS:

```bash
bash ./install.sh
```

By default it creates `.venv`, installs dependencies, downloads the **project-local** JDK 17, Android SDK, emulator and
`system-images;android-34;google_apis;x86_64`, and finally creates `badger-api34` under
`android-avd/`. `install.bat` / `install.sh` explicitly create and operate on `android-sdk/` and
`android-avd/`; the first run needs roughly 2-4 GB and takes time depending on the network.

The install scripts query the region through the public egress IP (ipinfo / Cloudflare / ifconfig / ipapi; failure is non-blocking):

- `CN`: Tencent Cloud Android SDK mirror + Tsinghua TUNA Temurin 17; `sdkmanager` uses the mirror repository through
  `SDK_TEST_BASE_URL`.
- Other regions or failed detection: official Google / Adoptium sources.
- If a mirror download or `sdkmanager` fails, it automatically falls back to the official source; `--check` performs no network access.
- Use `--region CN` / `--region US` to skip source detection.

Common parameters:

```bat
install.bat --check                 :: check the local environment only, no network, no dependency install
install.bat --region CN             :: force mainland China mirrors
install.bat --no-avd                :: install the SDK only, do not create an AVD
install.bat --api 34 --force        :: specify the API level / force reinstall
install.bat --proxy http://127.0.0.1:7897
```

Install/repair only the emulator environment (without reinstalling Python dependencies):

```bat
install_android.bat --check
install_android.bat --region CN
install_android.bat
```

Linux / macOS use `install_android.sh`. The generated `android-sdk/env.bat` /
`env.sh` derive SDK/AVD/JDK paths from the script's own location, so the project keeps working after being moved;
starting the GUI normally injects the matching environment variables. `--check` validates the AVD's `.avd/config.ini`
and the completeness of the system image, rather than only checking whether the `.ini` exists.

### Manual installation

Creating a virtual environment inside the project is recommended to avoid polluting the system Python:

```bat
cd C:\path\to\Badger
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Verified dependency set:

```text
PySide6-Essentials 6.7.3
frida 16.5.6
frida-tools 13.x
pytest 8.4.2 (tests only)
```

Bundled with the project:

```text
platform-tools/adb.exe                         # official platform-tools, Windows
adb.cmd                                        # project-root adb wrapper
tools/frida-server/frida-server-16.5.6-android-x86_64.xz
tools/frida-server/frida-server-16.5.6-android-arm64.xz
```

## Preparing adb and frida-server

1. Open cmd in the project root and run `adb devices` directly; the project's `adb.cmd` forwards to `platform-tools\adb.exe`. You can also use the full path `platform-tools\adb.exe devices`.
2. Confirm the device state is `device`. An empty list means no physical device is connected and no AVD is running; it does not mean adb is unavailable.
3. `start_gui.bat` / `start_mcp.bat` add `platform-tools` to the current process `PATH`, so child processes spawned from the launcher scripts can also find adb directly.
4. You can also enter a different `adb.exe` path in the app, or set `PATH` / `ANDROID_SDK_ROOT`; the app prefers the project-local adb.

Paths inside the project are saved as relative paths in `gui_config.json` automatically:

```json
{
  "adb_path": "platform-tools/adb.exe",
  "output_dir": "analysis",
  "jadx_path": "",
  "emulator_path": ""
}
```

With relative paths, moving or renaming the whole directory does not require re-entering the adb/output paths. Tool paths outside the project are still saved as absolute paths. On GUI startup, relative paths are resolved against the current project directory.

5. Query the local Frida version:

   ```bash
   .venv\Scripts\python.exe -c "import frida; print(frida.__version__)"
   ```

6. Leave the `.xz` file for the matching ABI in `tools/frida-server/` as is. Before "Start debugging", the GUI checks frida-server automatically; if it is not running, it extracts the archive into `.build/`, `adb push`es it to `/data/local/tmp/frida-server` and tries to start it. You can also click "Push and start frida-server" in the console. The MCP `frida_server_start` tool (or `capture_start` with `auto_start_server=true`) uses the same deployment logic.
7. Root is required: emulators can use `adb root` first; physical devices need `su`. For devices without root, use frida-gadget instead; this tool connects through frida-server by default.

Equivalent manual start commands:

```bash
adb push frida-server /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
adb shell su -c "/data/local/tmp/frida-server &"
```

## Starting the GUI

```bat
start_gui.bat
```

```bash
bash ./start_gui.sh
```

Or:

```bash
python main.py
```

## GUI walkthrough

After launching, follow the steps below to complete a full debugging/forensics run.

> The screenshots come from a real GUI run: device `emulator-5554` (SM-A5360 / Android 15 / x86_64) and demo app
> `com.termux`. The device, app list, 16 hook scripts, injection states and interface controls reflect real states; for
> presentation purposes, the 3 "API capture" records and the 14 "APK analysis" hits are curated demo data. Package names,
> PIDs, URLs and scan results vary by environment.

### 1. Connect a device and confirm frida-server

![Connecting a device and Frida status](docs/screenshots/01-control.png)

1. Start the GUI and confirm in "Console" that the device dropdown shows an online device such as
   `emulator-5554 · SM A5360`; the model, Android version and ABI should be displayed below.
2. If the device list is empty, enter a `host:port` such as `127.0.0.1:7555` in the console's "ADB address"
   field and click "Connect ADB"; you can also launch an emulator and connect a third-party emulator on the "AI automation" page.
   Physical devices must be unlocked and have USB debugging authorized.
3. "Frida connection" should show `Connected`, and the session details should show `frida-server running (PID ...)`. If it is
   not running, click "Push and start frida-server"; the program selects the asset under `tools/frida-server/` for the device ABI,
   extracts, pushes and starts it. Emulators need `adb root`, physical devices need `su`.
4. First run a minimal check with the project-local adb:

   ```bat
   platform-tools\adb.exe devices
   ```

   The state must be `device`, not `offline` or `unauthorized`.

### 2. Select the target app

![App list and target package name](docs/screenshots/02-apps.png)

1. Open "App management" and click "Load apps"; third-party apps are listed by default, and checking "Show system apps" reveals all.
2. Enter a package name or version keyword in the filter box, select the target row and click "Fill target"; you can also type the
   full package name directly into the console's package field.
3. Confirm the APK path and version number are correct. Frida, API capture and APK analysis all use this package name.
4. Click "Launch" / "Force stop" to verify independently that the app can be started via adb; if that fails, check the runtime log at the bottom first.

### 3. Choose hook scripts

![Hook scripts and automatic injection](docs/screenshots/03-hooks.png)

1. Open "Hook scripts"; there are 18 built-in scripts, grouped as TLS, anti-detection, network, data, components and reverse engineering.
2. The minimal set for API capture is `http_trace.js` + `universal_ssl_bypass.js`; add `sharedprefs_trace.js`,
   `sqlite_trace.js` or `java_file_io.js` when you need to inspect local storage.
3. Check the "Auto" column and the script loads on the next session start; you can also use "Select all" / "Deselect all" to toggle
   the column in bulk (this only changes the automatic injection configuration and does not inject immediately). Without checking it,
   you can still inject and unload scripts individually once a session exists.
4. Do not check all scripts at once. Hooks for anti-debugging, native IO, SharedPreferences reads and similar may change
   target behavior or trigger crashes; keep only the scripts directly relevant to the current problem.
5. **Do not enable the unpacking / obfuscation scripts for automatic injection by default.** `dex_dump.js` scans process memory and
   returns binary DEX, and `obfuscation_trace.js` wraps class loading and reflection entry points; both may increase startup time or
   trigger detection/crashes on hardened apps. Enable them on demand only on authorized targets, and keep a baseline result captured without them first.
6. If the target crashes right after launch, first uncheck `anti_debug.js`, `anti_emulator.js`, `frida_bypass.js`, `native_io.js` and `sharedprefs_trace.js`,
   then add them back one at a time to isolate the conflict.

### 4. Start a Frida session

![Frida session established](docs/screenshots/04-session.png)

1. Return to "Console" and choose `Spawn` (inject at launch, recommended) or `Attach` (attach to a running process).
2. Click "Start debugging". On success, the status bar shows `● Debugging`, and the session details include the PID, `spawn`, script count and
   foreground package name.
3. Spawn force-stops the target first and then lets Frida launch it, so it can capture startup-phase network and initialization logic;
   Attach suits processes that are already running and cannot be restarted.
4. If Attach cannot find the PID, the program falls back to resolving it from the `identifier` in Frida's application table (some emulators
   report the process name as the app label); if that still fails, switch to Spawn.
5. After the session disconnects you can start it again; the stop button unloads scripts and ends the session without leaving a half-open connection.

![Hook injection status](docs/screenshots/04b-hooks-injected.png)

After successful injection, the status column on the Hook page changes from "Not injected" to "Injected". Both Spawn and Attach merge the
scripts selected for this run into a single `badger-hooks` runtime, avoiding the Java bridge stack overflow caused by recursive `Java.perform`
calls from multiple scripts on Android 15. When you manually inject a second script after the session is established, the program unloads the old
scripts and rebuilds the set; single-script sessions migrate to the merged runtime as well. Unchecking a script or reloading one individually
also rebuilds that runtime instead of attaching another Frida script.

> `03-hooks.png` shows the pre-injection state (status "Not injected"; the script count changes as built-in scripts are updated). The auto
> entries in the screenshot are `dex_dump.js` and `obfuscation_trace.js`, temporarily checked for this demo; do not enable these two by
> default during routine analysis.

### 5. Capture APIs

![API capture list and request details](docs/screenshots/05-capture.png)

There are two complementary capture methods:

- **In-app hooks**: with `http_trace.js` loaded, OkHttp requests/responses go straight into "API capture", with the source column showing
  `okhttp`; this is ideal for seeing complete business API bodies.
- **External MITM proxy**: enter a port (default `8899`) on the "API capture" page and click "Start proxy". The program starts a local HTTP/HTTPS
  MITM, runs `adb reverse`, sets the global proxy and attempts to install a temporary CA; after restarting the target app, requests from WebView,
  native networking and third-party SDKs also pass through the proxy. The source column shows `proxy`.
- **Upstream proxy**: off by default. Check "Upstream proxy" and enter the HTTP proxy address and port of Burp/Yakit (commonly `127.0.0.1:8080`);
  requests decrypted by Badger are then forwarded to the upstream proxy. HTTP uses absolute-form and HTTPS uses `CONNECT` + TLS; to be compatible
  with Burp/Yakit MITM certificates, Badger does not verify the upstream certificate. Do not point the upstream proxy at Badger's own port.
- **Import Burp/Yakit certificates**: in the sidebar's "Certificate installation" click "Choose certificate and install", or click "Install certificate"
  from the "Console", and select the `.pem`, `.crt`, `.cer` or `.der` exported by the tool (PEM bundles containing multiple certificates are also
  supported). The program computes `<subject_hash_old>.0` and pushes it to the device; with root it bind-mounts
  `/system/etc/security/cacerts` and `/apex/com.android.conscrypt/cacerts`; without root it writes to `/data/misc/user/0/cacerts-added`.

Usage notes:

1. Select a row and the "Request packet" and "Response packet" are shown below in Burp style: start line, all headers, a blank line and the body;
   "Field details" then lists request headers/body and response headers/body. Reconstructed packets fill in a missing `Host` and remove
   `Proxy-Connection`, but the body may already be decompressed or truncated. Buttons on the right copy the cURL, copy details, export JSON or export HAR.
2. To capture only the traffic you need, enter a domain or API path in the top filter box before operating the app.
3. The 3 records in the screenshot are demo data: a login/profile request to `api.example.com` and a GET request to `httpbin.org`, used to show
   how 200/401, headers and bodies are presented; replace them with authorized targets in real projects.
4. `http_trace.js` records only the URL and status code for `HttpURLConnection`; use the proxy when you need the full body.
5. Stopping the proxy clears the global proxy and `adb reverse` and uninstalls the temporary Badger CA; Burp/Yakit certificates uploaded through
   "Install certificate" are retained. After an abnormal exit, you can run
   `adb shell settings put global http_proxy :0` on the device as a fallback.
6. Certificate mounts are lost after a device reboot; restarting the app or clicking "Install certificate" again restores them.
7. To inspect an encrypted body, select the record and click "Decrypt / decode": the dialog analyzes the response body automatically and recursively
   decodes Base64/hex/URL/JWT; inject `crypto_trace.js` (or manually load the experimental `native_crypto_trace.js`) before operating the app, then click
   "Auto match" to find the event whose key/IV/tag produced the current body bytes and decrypt directly. You can also select events such as `Cipher.doFinal`
   under "Frida events" and use "Fill key / Fill input" manually. After editing the plaintext, click "Encrypt" and write the new ciphertext back into the
   original body field, then replay it with `http_replay`. The analysis is entirely local and never uploads the body.

### 6. Analyze the APK

![APK analysis and sensitive-information results](docs/screenshots/06-analysis.png)

1. Open "APK analysis"; the package name is synchronized from the current target automatically. Confirm the output directory, which defaults to `analysis/<package>/`.
2. Leave `jadx` empty to use `tools/jadx` automatically; if there is no local jadx, click "Download to project", or uncheck
   "Decompile sources" to perform only static APK scanning.
3. Click "Pull and analyze"; the program pulls the base/split APKs, optionally decompiles, scans with the built-in rules and generates
   `findings.json` and `report.html`.
4. Results are sorted `critical → high → medium → low`; select an entry to view the file, line number, matched content and context.
   The 14 hits in the screenshot (critical 2, high 4, medium 3, low 5) are curated demo data showing severity levels, filtering and unpacking counts,
   not real vulnerability conclusions.
5. After successful decompilation you can click "Save sources" to copy the complete `.java` sources and resources to a chosen parent directory; MCP clients can use
   `analysis_packages`, `analysis_search`, `analysis_read` and `analysis_findings` for read-only auditing.
6. **For hardened/packed apps, unpack at runtime first**: on "Hook scripts" check only `dex_dump.js` (plus `obfuscation_trace.js` if needed), start a
   session and wait for the log line "Dumped DEX saved". Files are written to `analysis/<package>/dex_dump/`, never into the target app sandbox. Back on
   "APK analysis", click "Open dump directory" to inspect the files, then "Decompile dumped DEX" to decompile the runtime DEX into `jadx_dex/` and merge it
   into `jadx/sources`, with same-name classes taken from the dumped version; this also works without an APK. When "Decompile sources" is unchecked, that button
   only scans the raw DEX bytes. Exported DEX files can also be opened manually with `tools/jadx/jadx-badger.cmd`.
7. Static regex scanning has false positives and false negatives; hits for keys, certificates, exported components and similar require manual confirmation. Static
   scanning does not cover runtime-decrypted content, and the step-6 unpacking only covers packers whose full DEX can be located in memory; VMP, native
   self-decryption and server-delivered code may still be unrecoverable.

### 7. Operate through MCP / an AI client

![MCP HTTP service and self-check](docs/screenshots/07-mcp.png)

1. Open the "AI automation" page. "MCP self-check" really starts an `mcp_server.py` stdio subprocess, completes
   `initialize` + `tools/list`, and confirms the protocol version and all 68 tools.
2. To share one service with Cursor, Cline and similar clients, click "One-click start MCP"; the GUI starts an HTTP service on
   `127.0.0.1:8765` by default and automatically moves to the next free port if it is occupied. To let other machines on the LAN connect,
   tick "Allow LAN access (0.0.0.0)" before starting: the service binds all interfaces, and the UI plus copied config switch to
   `http://<host-ip>:<port>/mcp`. The screenshot shows the default `8765`; always use the actual URL shown in the status bar or copied
   from the dialog for configuration and calls.
3. "Copy HTTP config" generates a `{"url": "..."}` configuration; "Copy client config" generates a stdio `command` + `args` configuration;
   "Copy command" is for manual verification in a terminal.
4. Do not close the GUI while the service is running; closing the GUI or clicking "Stop MCP" ends the HTTP process.
5. After a client connects, call `system_status` first to confirm that `adb`, Frida, the device and project paths are all visible, then run tools such as
   `adb_devices`, `app_list` and `capture_start`.

Complete client configuration, verification requests and common errors are covered in the next section, "MCP (AI automation)".

### 8. Review the runtime log and collect evidence

![Runtime log](docs/screenshots/08-logs.png)

1. "Runtime log" aggregates ADB, Frida, hook, APK, MCP and script `send()` messages; it can be filtered by level, copied and exported.
2. "Logcat" filters by PID, tag, text and level, and is suitable for confirming crash stacks, SSL handshake failures and native logs.
3. For a deliverable, export in order: API capture JSON/HAR, APK `findings.json`/`report.html`, decompiled sources, the Logcat text, and record the device
   model, Android version, app version and test time in the report.
4. When finishing, stop the proxy and Frida session first, then close the GUI; stopping the proxy restores the device's global proxy settings.

### 9. Install a Burp/Yakit certificate

![Certificate installation](docs/screenshots/09-certs.png)

1. The sidebar's "Certificate installation" accepts single PEM/CRT/CER/DER files and PEM bundles containing multiple certificates; after selection the
   certificate is pushed to the current device automatically.
2. With root it bind-mounts `/system/etc/security/cacerts` and the Android 14+ `/apex/com.android.conscrypt/cacerts`; without root it falls back to the user
   certificate store, which apps with `targetSdk >= 24` may still not trust.
3. The page status `Badger CA: system trust store` means the system trust store is ready; manually imported Burp/Yakit CAs are merged with the Badger proxy CA,
   and stopping the proxy does not delete manual certificates.
4. After installation you must force-stop and restart the target app (Chrome included), because Android caches trust anchors at process start; bind mounts are
   lost after an emulator reboot and must be reinstalled.

### 10. Edit hook scripts

![Script editor](docs/screenshots/10-editor.png)

"Script editor" can open built-in or custom scripts and supports creating, saving, save as, `Ctrl+S` and "Run" into the current Frida session. Saved scripts
appear in the hook page's script list; running them still goes through the unified `badger-hooks` runtime and does not attach an extra script to the target process.

### 11. Inspect Logcat

![Logcat](docs/screenshots/11-logcat.png)

Logcat supports filtering by PID, tag, text and level; checking "Current target PID only" follows the app selected in the console, which is convenient for
confirming crash stacks, SSL handshake failures and native logs. Logs can be cleared or exported, and are stored separately from Badger's own events in the
"Runtime log".

## ADBSpy device console (native)

The sidebar's "ADBSpy" page drives the local adb directly; it starts no HTTP service and never opens the system browser. The device combo box at the top stays in
sync with "Console", and switching devices rebuilds the terminal and directory views.

1. Select an online device in "Console"; opening "ADBSpy" synchronizes the device list automatically, or click "Refresh devices".
2. "Command terminal" runs a one-shot `adb shell` command, streams its output and appends the exit code; a running command can be stopped.
3. "Interactive terminal" opens a native PTY through adb server's `shell,v2,pty:` service and sends every keystroke immediately: arrows and history,
   Tab completion, Ctrl+C/D/Z, paste and ANSI colors all work. It supports scrollback, mouse selection, `Ctrl+Shift+C/V` copy/paste and live PTY
   resizing when the window changes; reconnect after a disconnect or `Ctrl+D`.
4. "File manager" opens `/sdcard` by default and supports double-click navigation, path entry, parent, refresh, upload, download, mkdir, rename and delete;
   the table shows name, size, permissions and modification time. Double-click a file or click "View / Edit" to open a text editor (2 MiB limit,
   binary and non-UTF-8 files rejected); `Ctrl+S` saves back to the same device path.
5. Delete runs `rm -rf` after confirmation and rejects protected root paths such as `/`, `/system` and `/data`. Closing the GUI terminates every command,
   terminal and file process.

The MCP tools `adbspy_start`, `adbspy_stop` and `adbspy_status` still provide a separate loopback HTTP/WebSocket console for AI clients, independent of the GUI
page. That service listens only on a random `127.0.0.1` port, generates a one-time token on every start, and exchanges it for an
`HttpOnly; SameSite=Strict` cookie; `adbspy_start` returns the URL for this run, while `status` never returns the token.

Security model:

- The GUI page listens on no port and never goes through a browser; it only uses the local adb and authorized devices.
- The MCP service listens on loopback only and rejects non-loopback `Host` headers and cross-site WebSocket `Origin` headers.
- File deletion rejects protected root paths such as `/`, `/system` and `/data`; remote paths are normalized before being handed to adb.
- Android permissions are not bypassed: whether contacts, SMS, location and similar data are reachable depends on adb shell and the target Android version's
  permissions. ADBSpy is not a root tool and provides no privilege escalation.
- The page executes shell commands and file operations, so use it only on authorized devices.

## APK decompilation (local JADX)

The "Download to project" button on the APK analysis page installs the following into the repository directory without modifying the system `JAVA_HOME`:

```text
tools/jadx/       # JADX 1.5.7 (bin/jadx.bat, lib/jadx-1.5.7-all.jar)
tools/jadx/jadx-badger.cmd  # launcher pinned to tools/jre17
tools/jre17/      # Temurin JRE 17
```

It can also be installed from the command line:

```bash
.venv/Scripts/python.exe -c "from src.jadx_setup import install; install(log=print)"
```

`src/apk_analysis.detect_jadx()` resolves in this order: an explicitly configured path → `tools/jadx/jadx-badger.cmd`
→ `jadx` on `PATH`. On large APKs, jadx may exit with code 3 and report partial class failures;
as long as `.java` files were produced, the GUI continues scanning as a partial success and does not discard existing decompilation output.

`tools/jadx/`, `tools/jre17/` and the download cache `tools/jadx-download/` are listed in `.gitignore`, so the roughly 200 MB of binaries are not committed.

### Decompiling and merging dumped DEX

When `.dex` files exist under `analysis/<package>/dex_dump/`, the "Decompile dumped DEX" button and `analyze()` do the following:

1. Decompile all DEX files into `analysis/<package>/jadx_dex/` with `--no-res`; each batch contains at most 24 inputs,
   avoiding the roughly 8 KiB command-line limit of Windows `cmd.exe`.
2. Merge only `jadx_dex/sources/**/*.java` into `jadx/sources`. Classes absent from the base APK are added, same-name classes are overwritten with the dumped
   version (the runtime executes the dumped code), and identical content is skipped.
3. Resources and `AndroidManifest.xml` still come only from the base APK and are never merged from DEX.
4. The merged source tree is then scanned; the original `dex_dump/*.dex` files still receive a byte-level scan so that decompilation failures do not hide findings.

`findings.json` and the MCP `apk_analyze` response gain these fields:

| Field | Meaning |
|---|---|
| `dumped_dex_files` | Dumped DEX paths included in this run |
| `dumped_decompiled_dir` | Intermediate directory for dumped sources, `""` when not decompiled |
| `dumped_java_files` | Number of `.java` files produced from the dumped DEX alone |
| `merged_java_files` | Number of `.java` files added to `jadx/sources` |
| `overwritten_java_files` | Number of same-name `.java` files overwritten by dumped versions |

Without `dex_dump/`, no `jadx_dex/` is created and behavior matches older versions. `jadx_dex/` can be deleted at any time; clicking the button again cleans it
before regenerating.

### Saving decompiled sources

When analysis has completed and jadx output exists, the "Save sources" button on the APK analysis page becomes available; clicking it lets you pick a parent
directory, and the program copies the complete jadx directory in the background, creating `<package>-sources` with:

```text
<package>-sources/
├── sources/             # decompiled .java
└── resources/           # AndroidManifest.xml, res/ and other resources
```

If the target directory already exists, it automatically uses `<package>-sources-2`, `-3` and so on, never overwriting existing files. The interface stays
usable during copying, and both success and failure are written to the "Analysis log" and the runtime log at the bottom.

## External API capture (HTTP/HTTPS MITM)

On the GUI's "API capture" page, enter a port (default 8899) and click **Start proxy**; this is also available through MCP:

```json
{"name":"proxy_start","arguments":{"port":8899,"package":"com.example.target","mode":"spawn","install_ca":true}}
```

To forward to Burp/Yakit, additionally pass an upstream HTTP proxy (off by default):

```json
{"name":"proxy_start","arguments":{"port":8899,"upstream_host":"127.0.0.1","upstream_port":8080}}
```

Startup flow:

1. Start an HTTP/1.1 MITM proxy on local `127.0.0.1:<port>`; on first run it generates a CA (`badger-ca.pem/.cer`) and a shared leaf key under `analysis/proxy/`.
2. Run `adb reverse tcp:<port> tcp:<port>`, then `settings put global http_proxy 127.0.0.1:<port>`; device traffic returns to the host over USB/adb.
3. Push the CA to the device and merge it with manual CAs uploaded through "Install certificate". Apps with Android 7+ and `targetSdk>=24` do not trust user CAs
   by default; with root, the merged CA directory is bind-mounted onto `/system/etc/security/cacerts` and `/apex/com.android.conscrypt/cacerts`, so the system trust
   store temporarily includes these CAs. Staged files get `chcon u:object_r:system_file:s0` to prevent SELinux from denying system apps read access.
4. Optionally start Frida + `universal_ssl_bypass.js` at the same time to bypass some certificate pinning; strong pinning still needs a dedicated script.
5. After installing the CA, **force-stop and restart the target app** (Chrome included), because Android caches trust anchors at process start; simply resending
   requests does not load the new CA.

The "API capture" page provides the **Generate and install CA**, **Export CA**, **Import certificate** and **Certificate page** shortcuts; the proxy also installs
the Badger CA automatically on startup. CA leaf certificates are cached by the current CA fingerprint, so leaves issued by an old CA are not reused after the CA changes.

"Upstream proxy" is off by default. When enabled, Badger completes client-side MITM decryption first and forwards the plaintext request to Burp/Yakit: HTTP uses an
absolute-form request line, and HTTPS sends `CONNECT host:port` upstream first, then establishes TLS inside the tunnel. Upstream proxies usually perform their own
MITM with their own CA, so Badger does not verify the certificate on that hop; `proxy_status`'s `upstream_proxy` reports whether it is enabled and the address.

Captured records include `method`, `url`, `host`, `status`, `ms`, request/response headers and bodies; `proxy_endpoints` aggregates by host+path and
`proxy_export_har` exports HAR 1.2. AI clients can directly filter traffic with `traffic_search`, fetch complete packets with `traffic_get`, replay modified packets
with `http_replay` and send directly with `http_send`; those requests also enter the local table and HAR (see [AI request sending and replay](#ai-request-sending-and-replay)).
Burp/Yakit CAs uploaded through the "Certificate installation" page or "Console → Install certificate" are stored in `/data/local/tmp/badger-user-certs` and merged
with the proxy CA every time the trust store is rebuilt. Stopping the proxy uninstalls only the proxy CA; manual certificates stay mounted. Mounts are lost after a
device reboot and must be reinstalled. `proxy_stop` clears the global proxy, removes the reverse mapping, and uninstalls bind mounts and cleans the staging directory
when no manual certificates exist.

> Use only on authorized devices/apps. Emulators without root can only install a user CA, which Android 14+ targets may still not trust; in that case root or a Frida
> bypass is required.

## Emulators

### Project-local AVD (recommended)

`install.bat` / `install.sh` generate the following in the project directory:

```text
android-sdk/
├── cmdline-tools/latest/bin/sdkmanager.bat
├── emulator/emulator.exe
├── platform-tools/adb.exe
├── platforms/android-34/
├── system-images/android-34/google_apis/x86_64/
└── jdk/                              # downloaded automatically when system Java < 17
android-avd/
└── badger-api34.avd/
```

Both `android-sdk/` and `android-avd/` are in `.gitignore` and never enter Git. On GUI startup, the project-local emulator is detected automatically and
`ANDROID_SDK_ROOT`, `ANDROID_HOME` and `ANDROID_AVD_HOME` are set for child processes; you can also click "Install local AVD" on the "AI automation" page and
"Refresh AVD" when installation completes.

At startup, a free even/odd port pair is chosen from `5554..5682` and passed explicitly as `-port`, so the returned `emulator-<port>` is known before launch. The
wait phase only accepts that serial and then verifies the AVD name with `adb emu avd name`; an early process exit or `sys.boot_completed` still not equal to `1`
within 180 seconds is reported as a failure, never as "started". Headless mode additionally uses `-gpu swiftshader_indirect` so that remote or GPU-less
environments do not fail due to a different GPU backend. Logs go to `analysis/emulator.log`, and the log tail is attached on failure.

When the device list refreshes, emulator transports that have "exited but left only `offline`" are cleaned up automatically: `emulator-N` is judged by whether
console port `N` is listening, and `127.0.0.1:N` by that port; emulators still booting keep their ports open and are not disconnected. If the same AVD is already
running, clicking "Start emulator" reuses it and switches devices; newly appearing online `emulator-*` devices are selected automatically, with no manual refresh.
The top device dropdown also shows "Waiting for ADB registration" so a booting emulator is not mistaken for a missing one.

> If `ANDROID_AVD_HOME` is set externally, the emulator may not see the project-local AVD; the GUI warns when the AVD list is empty but `.ini` files exist in the
> project. Run `unset ANDROID_AVD_HOME` and refresh.

> x86_64 emulators require virtualization enabled in the BIOS; Windows can use WHPX/Hyper-V, Linux KVM, and Apple Silicon macOS selects an `arm64-v8a` image
> automatically.

Measured locally (project-local paths):

```text
emulator 37.3.10 / platform-tools 37.0.3 / Android 14 (API 34)
adb wait-for-device  → emulator-<port> device
sys.boot_completed   → 1
adb root             → uid=0(root)
```

### Android Studio AVD

1. Install Android Studio and use the SDK Manager to install **Android Emulator** and a system image.
2. Create an AVD in Device Manager, or use an existing one.
3. Enter/detect `emulator.exe` on the "AI automation" page and click "Refresh AVD".
4. Select the AVD and click "Start emulator"; the tool waits for `sys.boot_completed=1` and makes the device the current target.
5. Install the APK, launch the app, and return to the Hook/API capture pages to debug.

This is also available through MCP:

```json
{"name": "emulator_list", "arguments": {}}
{"name": "emulator_start", "arguments": {"avd": "Pixel_7_API_34", "wait": true}}
{"name": "app_install", "arguments": {"apk_path": "C:/work/target.apk", "reinstall": true}}
{"name": "app_launch", "arguments": {"package": "com.example.target"}}
```

### Third-party emulators

MuMu 15 assigns its ADB port dynamically (for example `127.0.0.1:16384`), so do not rely only on the fixed `:7555`. Clicking "Start/connect MuMu" automatically:

1. finds `mumu-cli.exe` (common paths or the `MUMU_CLI` environment variable);
2. runs `mumu-cli info --vmindex all` to read the real `adb_host_ip:adb_port` of the current instance;
3. if the instance is not running, runs `control launch` first and waits for Android to boot;
4. runs `adb connect` to that dynamic port and polls `adb devices` until the state is `device`;
5. refreshes the device list and selects the emulator.

You can also enter `host:port` in the console's "ADB address" field and click "Connect ADB", or click "Auto-detect" on the "AI automation" page to try common
ports. Every connection counts as successful only after the device truly reaches the `device` state; the "connected" text printed by `adb connect` is never
reported as usable on its own. Equivalent command-line operations:

```bash
adb connect 127.0.0.1:16384    # current MuMu instance (per mumu-cli info)
adb connect 127.0.0.1:7555     # MuMu legacy/forwarded port
adb connect 127.0.0.1:5555     # LDPlayer / BlueStacks
adb connect 127.0.0.1:62001    # Nox
```

After a successful connection, the device list refreshes and selects the emulator automatically.

## MCP (AI automation)

`mcp_server.py` is a JSON-RPC service with **no extra MCP SDK dependency**, protocol version `2024-11-05`, exposing **68 tools** to clients, with support for both
stdio and HTTP/SSE. stdio and HTTP are fixed to UTF-8 at the code level, independent of the Windows code page or `PYTHONIOENCODING`. The tools cover the client side
(device, Frida, APK, hooks) and the server side (endpoint inventory, unauthenticated/IDOR/CORS/method/error probing), letting an AI complete
"decompile → generate hooks → runtime capture → server-side probing → combined report" in a single chain.

### Choosing stdio or HTTP/SSE

| Scenario | Recommended transport | Configuration location | Behavior |
|---|---|---|---|
| Claude Desktop | stdio | `%APPDATA%\Claude\claude_desktop_config.json` | The client starts and owns the `mcp_server.py` subprocess; simplest for a single client |
| Cursor (local project) | stdio or Streamable HTTP | Project `.cursor/mcp.json`; global `~/.cursor/mcp.json` | stdio is launched by Cursor; HTTP requires the GUI service to be started first |
| Cline (VS Code) | stdio or Remote MCP | Cline sidebar → MCP Servers → Installed / Remote Servers | Paste JSON or enter a URL in the GUI; permission prompts must be confirmed individually |
| VS Code native MCP | stdio or HTTP | `.vscode/mcp.json` | The top-level key is `servers`, not `mcpServers` |
| curl / custom scripts | HTTP | `POST http://127.0.0.1:8765/mcp` | Good for automated verification and sharing across clients |

- **stdio**: the client starts the process, and it ends when the client exits; suitable for a single client without a long-running service.
- **HTTP/SSE**: started by the GUI's "One-click start MCP" or `start_mcp.bat --http` and kept running; suitable for Cursor/Cline connecting simultaneously or for
  scripts that call repeatedly. Closing the GUI or clicking "Stop MCP" ends the service.

### Verify commands first (all clients)

Run in the project root to confirm Python, paths and the service version are correct:

```bat
cd C:\path\to\Badger
.venv\Scripts\python.exe mcp_server.py --version
start_mcp.bat --version
```

Expected output:

```text
Badger MCP 1.3.9
```

Then confirm the Frida binding is usable:

```bat
.venv\Scripts\python.exe -c "import frida; print(frida.__version__)"
```

If this raises `ModuleNotFoundError`, the client is using the wrong Python. Configuration must contain the **absolute path** of the project `.venv`, never relying
on the system `python`, `py` or `PATH`. On Windows, prefer forward slashes such as `C:/path/to/Badger/...`; do not add extra quotes around paths inside JSON strings.

### Linux server-side CLI troubleshooting

`main.py --cli` does not import Qt/PySide6, making it suitable for troubleshooting MCP deployments on headless Linux servers. It calls the same tool handlers as
JSON-RPC and needs no AI client.

```bash
# Environment diagnostics: Python, adb, AVD, Frida, hook/analysis directory read/write permissions
python3 main.py --cli --doctor

# List all tools, or filter by name/description
python3 main.py --cli --list-tools
python3 main.py --cli --list-tools adb

# Call a single tool with JSON arguments; --json prints one line, convenient for jq
python3 main.py --cli --tool system_status --json
python3 main.py --cli --tool adb_shell \
  --args '{"command":"getprop ro.product.cpu.abilist"}'

# Interactive mode: help, tools, call, doctor, json on|off, quit
python3 main.py --cli
```

If the MCP service is already running, the CLI can connect to it, avoiding two processes competing for adb/Frida sessions:

```bash
bash ./start_mcp.sh --http 127.0.0.1:8765     # terminal 1
python3 main.py --cli --url http://127.0.0.1:8765/mcp --doctor
python3 main.py --cli --url http://127.0.0.1:8765/mcp --tool system_status --json
```

`--url` sends only JSON-RPC to `/mcp`; `--doctor` additionally reads `/health` and returns the remote service's `system_status`. `start_mcp.sh` itself accepts the
same options, for example `bash ./start_mcp.sh --cli --doctor`. Piped input works as well:

```bash
printf 'call system_status\nquit\n' | python3 main.py --cli --url http://127.0.0.1:8765/mcp
```

### Claude Desktop configuration

Fully quit Claude Desktop first (including the tray process), then edit:

- Windows: `%APPDATA%\Claude\claude_desktop_config.json`
- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`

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

On macOS, change `command` to the project's `.../.venv/bin/python`; the rest of the structure is identical. If the file already contains other `mcpServers`, merge
the `badger` entry into it rather than overwriting the whole file. `env` is an optional compatibility item; the server itself fixes UTF-8.

After saving, restart Claude Desktop completely from the Start menu/tray and confirm that `Badger` and 68 tools appear in the conversation's tool list. The JSON
generated by "Copy client config" on the GUI's "AI automation" page has the same structure and can be used by replacing the absolute paths.

### Cursor configuration

Project-level configuration goes into `.cursor/mcp.json` (applies only to the current project); global configuration goes into
`%USERPROFILE%\.cursor\mcp.json` (Windows) or `~/.cursor/mcp.json`. stdio example:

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

HTTP/Streamable HTTP example (click "One-click start MCP" in the GUI first and keep the GUI running):

```json
{
  "mcpServers": {
    "badger": {
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

"Copy HTTP config" in the GUI generates the same `url` configuration using the **actual current port**; if the port is occupied it may be `8766` or higher, so
always use what the interface shows. After saving, click refresh/reload in Cursor's MCP panel, or restart Cursor. If the client asks for a transport type, choose
Streamable HTTP for `/mcp`; older versions that only support SSE should use `http://127.0.0.1:8765/sse` instead, and the two must not be configured at the same time.

### Cline configuration

In the VS Code sidebar, open Cline → **MCP Servers** → **Installed** → **Configure MCP Servers** and merge the following stdio JSON into the configuration file:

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

For a remote service, add the URL under **Remote Servers**: Streamable HTTP uses `http://127.0.0.1:8765/mcp` and SSE uses `http://127.0.0.1:8765/sse`; the
transport type and URL must match. Cline prompts for confirmation on tools such as `adb_shell`, `app_install` and `capture_start`; enable auto-approval only for
authorized targets.

### VS Code / generic JSON clients

VS Code's native MCP `.vscode/mcp.json` uses `servers` and `type`:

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

For the HTTP version, change `type` to `http`, delete `command`/`args` and use:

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

Other generic clients that use `mcpServers` can copy the Claude/Cursor stdio structure directly; if they only support `url`, use the HTTP configuration copied
from the GUI. Never put `"C:/.../python.exe C:/.../mcp_server.py"` as one string in `command`, or the client will not split the arguments.

### Manual HTTP/SSE startup and endpoints

Default port:

```bat
start_mcp.bat --http 127.0.0.1:8765
```

Linux / macOS:

```bash
bash ./start_mcp.sh --http 127.0.0.1:8765
```

The GUI looks for a free port starting at `8765` (`8765..8795`) and shows the actual URL in the status bar. Endpoints:

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/mcp` | Streamable HTTP JSON-RPC requests/responses |
| `GET` | `/mcp` | SSE event stream (compatibility alias) |
| `GET` | `/sse` | SSE event stream, returns an `endpoint` event first |
| `POST` | `/messages?session_id=...` | JSON-RPC message entry point for an SSE session |
| `GET` | `/health` | Health check returning version, protocol, transport and tool count |
| `DELETE` | `/mcp` | Ends the session |

Health check:

```bash
curl -s http://127.0.0.1:8765/health
```

Expected response (field order may differ):

```json
{"ok":true,"server":"Badger","version":"1.3.9","protocol":"2024-11-05","transport":"http","tools":68}
```

Manually verify `initialize`, `tools/list` and `system_status` (Git Bash / WSL / macOS / Linux):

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

SSE debugging:

```bash
curl -N http://127.0.0.1:8765/sse
```

You first receive `event: endpoint` and `/messages?session_id=...`, then POST JSON-RPC to that address; the server sends a `: ping` keep-alive every 15 seconds.
The service started by the GUI listens on `127.0.0.1` by default; cross-origin browser requests are accepted only from `localhost` / `127.0.0.1` origins, and
`POST`/`DELETE` from other origins returns 403, preventing arbitrary web pages from executing ADB commands through the local MCP. Ticking
"Allow LAN access (0.0.0.0)" binds all interfaces and relaxes the `Host` check; the service itself has no authentication, so use it only on a trusted
LAN, restrict sources with the firewall, and never map the port to the internet.

### GUI button mapping

| Button | Actual behavior | When to use |
|---|---|---|
| **MCP self-check** | Starts a real stdio subprocess, runs `initialize` + `tools/list`, then exits | Verify Python, script path and 68 tools without a long-running service |
| **One-click start MCP** | Starts `mcp_server.py --http` in the background, bound to `127.0.0.1` by default; the status becomes `HTTP running · 68 tools` | Share the service with Cursor/Cline/scripts; ends when the GUI closes |
| **Allow LAN access (0.0.0.0)** | Ticked before start, binds all interfaces; the UI and copied config use the host LAN IP | Cross-machine direct access; no auth, trusted LAN plus firewall only |
| **Copy client config** | Generates stdio JSON with `mcpServers` + `command`/`args` | stdio mode for Claude Desktop, Cline, Cursor |
| **Copy HTTP config** | Generates `{"url": "..."}` JSON for the actual current port | Remote/HTTP mode for Cursor/Cline |
| **Copy command** | Copies `"<python>" "<mcp_server.py>"` | Manual terminal startup; diagnose client launch failures |

MCP activity appears in the **left "MCP log" module** (after "Runtime log"). `analysis/mcp.log` is appended by the `mcp_server` process itself, including stdio
processes launched by clients, so every AI call shows up on the page in real time:

```
17:18:55 [INFO][MCP] initialize cline 3.0 protocol=2024-11-05
17:18:55 [INFO][MCP] -> system_status {}
17:18:55 [INFO][MCP] <- system_status ok 91ms 1132B
```

Failure/exception lines are red; `Clear` only clears the view and does not delete the file; `Open log` opens `analysis/mcp.log`, and `Open process output` opens the
HTTP subprocess's stderr at `analysis/mcp_server.log`. The bottom of the page shows the path and size of both files, and the active file is trimmed to the last
512 KiB once it exceeds 4 MiB.

### Post-configuration verification checklist

1. Run the GUI-copied "start command" in a terminal with `--version` appended; it should print `Badger MCP 1.3.9`.
2. Click "MCP self-check" in the GUI; it should report `Self-check passed · 68 tools` with protocol `2024-11-05`.
3. In HTTP mode, visit `/health`; `tools` must be `68` and `transport` must be `http`.
4. Call `system_status` from the client and confirm that `adb_online`, `frida_version`, `devices` and `adb_error` match expectations.
5. Then call `adb_devices` or `app_list`. If this fails, fix the device/adb first instead of suspecting the MCP handshake.
6. If the tool list is empty or has fewer than 68 entries, the client usually cached an old configuration: fully quit the client and restart it, or delete the old
   MCP process and retry.

### Common troubleshooting

| Symptom | Common cause | Fix |
|---|---|---|
| Client tool list has no `Badger` | JSON syntax error, wrong file edited, client not restarted | Validate with a JSON checker; confirm the top-level key is `mcpServers` (`servers` for VS Code); fully quit the client |
| `[WinError 2]` / `spawn ... ENOENT` | `command` path does not exist or uses `~` | Use an absolute path; run `--version` with that path in the same terminal first |
| `ModuleNotFoundError: No module named 'frida'` | System Python is used instead of the project `.venv` | Point `command` at `.venv/Scripts/python.exe`; reinstall `requirements.txt` |
| Launch fails when paths contain spaces | The whole command was put in `command`, or JSON values got extra quotes | Put only the exe in `command` and the script in the `args` array; do not quote inside values |
| Process exits immediately after launch | `mcp_server.py` import failure, wrong arguments, wrong working directory | Bypass the client and run the copied full command manually to see stderr |
| HTTP `Connection refused` | Service not started, or the client uses an old port | Click "One-click start MCP" in the GUI; update the config to the port shown in the UI |
| HTTP 404 | Path written as `/`, `/api`, or SSE/Streamable mixed up | POST to `/mcp`; use `/sse` or `GET /mcp` for SSE |
| HTTP 403 `origin not allowed` | Client sends a non-loopback `Origin` (CORS still allows local origins only), or LAN access without opt-in | Non-browser MCP clients usually send no `Origin`; for LAN, tick "Allow LAN access (0.0.0.0)" and use the host IP; cross-machine browser access is still rejected |
| Garbled CJK text | Old terminal code page or client not decoding UTF-8 | Set `PYTHONIOENCODING=utf-8`; on Windows run `chcp 65001`; the server fixes UTF-8 |
| `tools/list` shows only old tools | Client cache or old process still running | Kill the old MCP process, restart the client; confirm version `1.3.9` |
| `adb devices` is empty | MCP process cannot find the project adb, or the device is unauthorized | Configure an absolute `--adb` path; confirm the device is online in the GUI first |
| `frida-server` not running | Device has no root, was not deployed, or the process was killed | Click "Push and start frida-server" in the GUI; `adb root` on emulators, `su` on physical devices |
| `apk_analyze` times out | jadx takes longer than the client's default timeout on a large APK | Analyze in the GUI, or raise the client tool timeout; "Pull APK only" first, then analyze |
| Port already in use | Another MCP/HTTP service occupies `8765` | Use the actual port shown by the GUI; copy the HTTP config again |

The MCP `adb_shell`, `app_install` and `proxy_start` capabilities are powerful; use them only on devices/apps you own or have written authorization for. Never expose
the local HTTP service to untrusted clients.

### MCP tools

| Group | Tools |
|---|---|
| Environment | `system_status`, `adb_devices`, `select_device`, `adb_connect`, `adb_shell` |
| Automation | `auto_device`, `auto_reverse`, `auto_capture`, `auto_hook`, `auto_api_recon`, `auto_app_pentest` |
| Emulator | `emulator_list`, `emulator_start`, `emulator_wait`, `emulator_stop` |
| Apps | `app_list`, `app_details`, `app_install`, `app_launch`, `app_stop` |
| Frida | `hooks_list`, `hook_generate`, `frida_server_start`, `frida_session_start`, `frida_script_load`, `frida_session_stop` |
| Capture | `capture_start`, `capture_poll`, `capture_stop` |
| Traffic / sending | `traffic_search`, `traffic_get`, `http_send`, `http_replay` |
| Server-side API | `api_surface`, `api_scan` |
| Proxy | `proxy_start`, `proxy_stop`, `proxy_status`, `proxy_endpoints`, `proxy_export_har` |
| Logs | `logcat_start`, `logcat_poll`, `logcat_stop` |
| APK | `apk_pull`, `apk_analyze`, `apk_decompile` |
| Decompiled sources | `analysis_packages`, `analysis_files`, `analysis_read`, `analysis_search`, `analysis_findings` |
| Cryptanalysis | `crypto_analyze`, `crypto_transform` |
| Client security | `security_checklist`, `apk_security_audit`, `source_security_audit`, `device_security_audit`, `traffic_security_audit`, `security_report` |
| ADBSpy | `adbspy_start`, `adbspy_stop`, `adbspy_status` |
| UI | `ui_dump`, `ui_tap`, `ui_text`, `ui_swipe`, `screen_capture` |
| Prompts | `pentest_workflow` |

`capture_poll` and `logcat_poll` use cursors: pass the `cursor` returned last time as the next `after` to avoid reading duplicates.

#### Automation pipelines (authorized testing)

The six high-level tools compose common steps; every low-level tool remains callable:

| Tool | One-call result |
|---|---|
| `auto_device` | Start/select an AVD or adb device, install an APK, launch the package |
| `auto_reverse` | Pull/decompile an APK, scan secrets, audit the APK and sources, generate hooks |
| `auto_capture` | Start proxy/SSL bypass, collect traffic, inventory endpoints, export HAR, audit traffic |
| `auto_hook` | Generate and load scenario hooks; inject into an existing same-package Frida session |
| `auto_api_recon` | Merge decompiled sources and captured traffic, extract Web APIs/URLs/JS, statically audit JS endpoints/source maps/secrets/DOM sinks, and write an agent handoff |
| `auto_app_pentest` | Certificate/proxy + bounded UI tapping + capture attribution + API/JS inventory + optional `api_scan` + HAR + agent handoff |

```json
{"name":"auto_device","arguments":{"avd":"Pixel_API_34","apk_path":"target.apk","package":"com.example.target"}}
{"name":"auto_reverse","arguments":{"package":"com.example.target","topics":["crypto","network"],"top":30}}
{"name":"auto_capture","arguments":{"package":"com.example.target","wait_seconds":15,"scan":false}}
{"name":"auto_hook","arguments":{"package":"com.example.target","scenario":"crypto","load":true}}
{"name":"auto_api_recon","arguments":{"package":"com.example.target","decompile":true,"fetch_js":true}}
{"name":"auto_app_pentest","arguments":{"package":"com.example.target","crawl":true,"decompile":true,"scan":false}}
```

`auto_capture` and `auto_app_pentest` default to `scan=false` and do not send probes; only an explicit `scan=true` calls `api_scan`, using already-captured endpoints. `auto_app_pentest` skips logout/delete/payment/unlink labels and never fills input fields; WebView/Flutter/game surfaces may not be fully enumerable.
`auto_reverse` returns truncated audit summaries; use `analysis_findings` / `analysis_read` for full evidence.
If `auto_reverse` used a custom `output_dir`, pass `auto_hook(..., sources_dir=<output_dir>/jadx/sources)` to point at the source root.

### AI request sending and replay

| Tool | Parameters | Purpose |
|---|---|---|
| `traffic_search` | `host`, `method`, `contains`, `status`, `source`, `after`, `limit` | Filter traffic produced by the proxy/Frida/AI; returns `id`, status, duration, source and `cursor`, but no bodies |
| `traffic_get` | `id` | Fetch one complete request/response packet, ready to hand to `crypto_analyze` / `crypto_transform` |
| `http_send` | `method`, `url`, `headers`, `body`, `body_base64`, `timeout`, `verify_tls`, `follow_redirects` | Send raw HTTP/1.1 from the host, auto-filling `Host`/`Content-Length`; the result enters the capture buffer |
| `http_replay` | `id` + `method`/`url`/`headers`/`set_headers`/`remove_headers`/`body` | Replay a captured packet with modifications; headers not overridden (Cookie, Authorization) are reused |

`headers` accepts all three forms: raw multi-line `Name: value` text, a JSON object, or a `[{"name","value"}]` list. Replay results are marked `source=mcp-replay`
and `replay_of=<original id>`; `http_send` results are marked `source=mcp`. Both call `capture.add`, so they appear in the GUI table, `capture_poll`,
`traffic_search` and HAR exports.

```json
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"http_send","arguments":{"method":"POST","url":"https://api.example.com/v1/login","headers":"Content-Type: application/json","body":"{\"user\":\"test\"}"}}}
{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"traffic_search","arguments":{"host":"api.example.com","method":"POST","source":"mcp"}}}
{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"http_replay","arguments":{"id":1,"set_headers":{"X-User-Id":"2"},"body":"{\"user\":\"admin\"}"}}}
```

Note: `http_send`/`http_replay` originate on the host side and carry no device session, app UA/certificates or client-side signing logic; to reproduce app behavior,
prefer `http_replay` with the signing headers filled in, and fall back to triggering the request on the device when necessary.

### Server-side API testing (api_surface / api_scan)

Server-side testing uses **only already-captured traffic** and never crawls sites or scans the internet; every probe request is recorded through the proxy/capture
channel, so it can be reviewed in the GUI table, `traffic_search` and HAR exports.

The GUI entry point is "Server test" on the "API capture" page: choose a host first, and the table lists endpoints, status codes, auth headers and test hints; select
checks, set a request budget and click "Scan selected" or "Scan all". Findings appear below by severity, and double-clicking shows the full request/response and a
remediation suggestion. Scan results are also written to `analysis/<package>/server_findings.json` (when the package name is valid).

| Tool | Parameters | Purpose |
|---|---|---|
| `api_surface` | `host`, `source`, `limit` | Aggregate endpoints by `method + scheme://host/path template`; numbers/UUIDs/long hex are normalized to `{id}`/`{uuid}`/`{hex}`; returns query parameter names, JSON/form field names, auth headers, status codes, Content-Type and test hints |
| `api_scan` | `ids`, `host`, `checks`, `max_requests`, `timeout`, `package` | Replay probes within a request budget: `unauth` still returns 2xx after auth headers are removed, `idor` response changes after object id +1, `cors` echoes an arbitrary `Origin`, `methods` reads `Allow`, `errors` hits exceptions/path information; writes to disk when `package` is valid |

`checks` runs all checks by default. Probe result structure:

```json
{"ok":true,"checks":["errors","unauth","idor","cors","methods"],"requests":12,
 "findings":[{"check":"unauth","severity":"high","title":"Still succeeds after removing auth headers",
              "endpoint":"GET https://api.example.com/api/users/{id}","evidence":"...",
              "request":{...},"response":{...},"recommendation":"..."}],
 "summary":{"total":4,"high":2,"medium":1,"low":1,"info":0}}
```

```json
{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"api_surface","arguments":{"host":"api.example.com"}}}
{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"api_scan","arguments":{"host":"api.example.com","checks":["unauth","idor"],"max_requests":20,"package":"com.example.target"}}}
{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"security_report","arguments":{"package":"com.example.target","include_server":true}}}
```

- Probe requests are marked `source=mcp-probe`; `max_requests` is a hard limit (1–200), and `truncated=true` is returned when it is reached.
- A 2xx response whose body is a login page or error JSON is treated as a soft failure and is not reported as unauthorized.
- IDOR only looks at "still 2xx after id +1 and the response body changed", which is preliminary screening; confirming an authorization flaw requires manually
  verifying resource ownership.
- `security_report(include_server=true)` reads `analysis/<package>/server_findings.json`, adds a "Server / API probing" chapter to the report and merges the findings
  into the overall findings table.

### Automatic decompilation and hook generation (apk_decompile / hook_generate)

```text
apk_decompile(package) or apk_decompile(apk_path="app.apk")
→ analysis/<package>/jadx/sources
→ hook_generate(package, topics=["crypto","network","root","storage","native"])
→ hook_scripts/generated/gen_<package>_<topic>.js
→ frida_script_load(name="generated/gen_<package>_crypto.js")
```

- `apk_decompile` reuses the same jadx detection as the GUI (`tools/jadx` or `jadx_path`), supports `clean` and a timeout, and returns `java_files`, package prefixes
  and `log_tail`; the sources can be handed directly to `analysis_read`/`analysis_search`.
- `hook_generate` first scans classes and methods in the sources with topic regexes (at most 12 methods per class and 60 classes per topic), then generates
  `Java.perform` scripts from fixed templates; it also adds framework-level fallbacks for Cipher/MessageDigest, OkHttp, `Runtime.exec`/Debug,
  SharedPreferences/SQLite and `System.loadLibrary`.
- Scripts are written with LF; `hook_scripts/generated/` is not version-controlled by default; `hooks_list` lists them as `generated/<filename>`, and
  `frida_script_load` resolves both relative names and base names.
- Generated scripts are only a starting point: obfuscation/hardening, native self-implemented algorithms or server-delivered code still require manual work.

### AI penetration testing workflow

```text
system_status → adb_devices
→ emulator_start(avd, wait=true) or adb_connect(127.0.0.1:7555)
→ app_install(apk_path) → app_launch(package)
→ capture_start(package, mode="spawn")
→ the user operates the app to trigger APIs; or drive it with ui_dump / ui_tap / ui_text
→ capture_poll(after=cursor) / logcat_poll(after=cursor)
→ traffic_search(host, method, contains, status) → traffic_get(id)
→ crypto_analyze / crypto_transform (decrypt parameters or signatures)
→ http_replay(id, set_headers, body) or http_send(url, headers, body) to verify authorization flaws/injection
→ traffic_search(source="mcp-replay") to compare response differences
→ api_surface(host) → api_scan(host/ids, checks=[unauth,idor,cors,methods,errors], package=...)
→ screen_capture / ui_dump for evidence
→ apk_pull(package) → apk_analyze(package, use_jadx=true) or apk_decompile(package)
→ analysis_packages → analysis_search / analysis_read / analysis_findings
→ hook_generate(package, topics=[...]) → frida_script_load(name="generated/...")
→ apk_security_audit / source_security_audit
→ device_security_audit / traffic_security_audit
→ security_checklist → security_report(include_server=true)
→ capture_stop / logcat_stop
```

MCP call examples:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"system_status","arguments":{}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"capture_start","arguments":{"package":"com.example.target","mode":"spawn"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"capture_poll","arguments":{"after":0,"limit":50}}}
```

## Built-in hook scripts

| Script | Purpose |
|---|---|
| `universal_ssl_bypass.js` | Bypasses TrustManager / OkHttp CertificatePinner / HostnameVerifier / WebView SSL errors / OpenSSL verification |
| `anti_emulator.js` | Spoofs Build/SystemProperties/telephony identifiers and hides emulator files and packages (including native properties) |
| `emulator_abi.js` | Spoofs the `e_machine` of the first read of `/proc/self/exe` as AArch64 and rewrites `DexHelper-x86*` paths to `DexHelper`; helps SecNeo packers that ship only arm64 libraries pick the right ABI on x86_64 emulators |
| `root_bypass.js` | Hides su/Magisk/KernelSU paths and packages, spoofs Build properties and intercepts root commands |
| `anti_debug.js` | `isDebuggerConnected` / `waitForDebugger` / debug properties |
| `frida_bypass.js` | Experimental Frida detection bypass: hides frida packages/files/processes and readlink targets, sanitizes `/proc` maps/status/task/net ports, filters `dl_iterate_phdr` module names and blocks connections to 27042/27043, spoofs `TracerPid`, pthread/thread names and `ptrace(PTRACE_TRACEME)`; does not cover kernel hiding, memory scans or server-side verdicts |
| `http_trace.js` | Full OkHttp request/response; HttpURLConnection URL, status code and request/response headers |
| `ssl_plaintext.js` | `SSL_read` / `SSL_write` plaintext (Flutter/Cronet/BoringSSL) |
| `native_io.js` | libc `open`/`open64`/`openat`/`openat64` file opens and network connection targets |
| `java_file_io.js` | Java file streams, `ContentResolver` URIs and SQLite open paths; logs sensitive paths only, never contents |
| `crypto_trace.js` | Cipher / MessageDigest / Mac / Base64; `SecretKeySpec`, `IvParameterSpec` parameters |
| `native_crypto_trace.js` | Experimental hooks for BoringSSL/OpenSSL `AES_*` and `EVP_*`, recording native key/IV/input/output; may produce nothing for static linking, custom engines or missing exports |
| `sharedprefs_trace.js` | Immediate tracking of SharedPreferences writes (including StringSet); reads are tracked 6 seconds after startup |
| `sqlite_trace.js` | SQLite queries, writes, `compileStatement` and `SQLiteStatement` execution |
| `webview_debug.js` | WebView debugging toggle, URL/loadData/postUrl and JS interfaces |
| `intent_trace.js` | Activity/Service/Broadcast Intents, including flags and extras details |
| `dex_dump.js` | `DexClassLoader` / `InMemoryDexClassLoader` / `DelegateLastClassLoader` entry tracking + memory DEX scanning, exported to `analysis/<package>/dex_dump/` |
| `obfuscation_trace.js` | Class loading (including `findClass`), `Class.forName`, reflective Method/Constructor and dynamic-proxy metadata |

A script's `send({type: ...})` messages go to the runtime log or API capture. Custom scripts placed in `hook_scripts/` appear in the list automatically; scripts
generated by `hook_generate` live in `hook_scripts/generated/`, are displayed as `generated/<filename>`, never overwrite built-in scripts and are not committed to
the repository by default.

Anti-emulator/root scripts only handle device-local detection and cannot bypass server-side Play Integrity / SafetyNet verdicts; spoofing `Build` on an emulator
does not make ARM native libraries runnable, and ABI fields are deliberately left unchanged. `emulator_abi.js` only fixes the packer's ABI selection: it removes
`library "libDexHelper-x86.so" not found`, but does not turn ARM instructions into executable code. If the hardened packer itself crashes under
`libndk_translation` (for example JNI/exception handling inside an arm64 `libDexHelper.so`), switch to an arm64 physical device or arm64 system image instead; the
script log reports the rewritten `/proc/self/exe e_machine` as evidence for the decision.

Runtime unpacking only exports DEX files with an intact structure in memory: when a packer splits multiple DEX files, encrypts them for delayed decryption, or uses
VMP/native self-decryption, you may only recover part of the code or nothing at all. `obfuscation_trace.js` only provides localization hints and performs no control-flow
recovery. Do not enable either of them for automatic injection by default.

## Custom scan rules

Create `patterns.json` in the project root:

```json
{
  "Internal API domain": {
    "regex": "https://api\\.internal\\.example\\.com[^\\s\"']*",
    "severity": "high",
    "description": "Internal API address"
  }
}
```

The key is the rule name, `regex` is a Python regular expression, and `severity` can be critical/high/medium/low/info.

Built-in rules fall into three categories (71 rules in total):

- **Credentials**: `Alibaba Cloud AccessKey`/`Tencent Cloud SecretId`/`AWS AccessKey`/`AWS Secret Key`, `AWS temporary credential Key`,
  `Alibaba Cloud STS Token`, `Volcengine/Kingsoft Cloud AK`, `cloud vendor AK/SK fields`, `GitHub Token`, `GitLab Token`, `npm Token`,
  `Slack Token`/`Slack Webhook`, `Stripe Key`, `SendGrid Key`, `Mailgun Key`, `Twilio Key`, `Sentry DSN`/`Sentry Auth Token`, `Google API Key`/`Google OAuth Client Secret`,
  `OpenAI/Anthropic Key`, `HuggingFace Token`, `DigitalOcean Token`, `HashiCorp Vault Token`, `Mapbox Token`, `Telegram Bot Token`, `Azure Storage Key`/`Azure SAS signature`, `GCP service account file`,
  `FCM server key`, `DingTalk bot`, `WeCom Webhook`, `Feishu/Lark Webhook`, `Discord Webhook`, `WeChat AppSecret`/`WeChat AppID`,
  `Alipay AppID`, `SDK credential fields`, `Manifest meta-data key`, `hardcoded password/secret` (including `client_secret`),
  `JSON credential fields`, `camelCase key`, `XML credential resource`, `properties file credentials`, `key-value credentials in strings`,
  `Basic auth header`, `signing key`, `Bearer Token`, `JWT`.
- **Data**: `credentials embedded in URL`/`credentials embedded in HTTP URL`, `database connection string`, `private key`/`encrypted/PGP private key`/
  `Base64 PKCS8/PKCS1 private key`, `Firebase URL`, `ID card number` (ISO 7064 check digit), `bank card number` (Luhn check; UnionPay/Visa/Mastercard incl. 2-series/Amex/JCB/Discover), `email address`,
  `passport number` (including new `E[A-Z]\d{7}`), `IMEI`, `MAC address`, `Chinese mobile number`.
- **Addresses**: `URL`, `cloud storage bucket URL`, `intranet address` (RFC1918/loopback/link-local), `IPv4`.

False-positive reduction: credential rules discard placeholders (`YOUR_KEY`, `xxxxxxxx`, `changeme`, `${...}`, `<...>`, purely descriptive Chinese strings),
field names/log tags/regex literals/concatenated Java expressions; `JWT` requires the first segment to decode into JSON containing `alg`; `Bearer Token` is
structure-validated; `URL` ignores schema/specification/library documentation hosts (`schemas.android.com`, `w3.org`, `json-schema.org`, `github.com` and others)
as well as image/font/media resource suffixes; `IPv4` no longer reports intranet, loopback, version numbers (such as `1.2.3.4`) or carrier WAP gateways
(`10.0.0.172`); `ID card`/`bank card number` values are mathematically validated; `email address`/`WeChat AppID` are deduplicated by normalized value and ignore
sample domains; test phone numbers (such as `13800138000`) are ignored; the same normalized URL/IP/phone number is kept only once across files.
`example.com` is still reported as a real finding, which makes testing custom rules easy.

## Output layout

```text
analysis/<package>/
├── apk/                 # pulled base.apk / split APKs
├── jadx/                # jadx decompilation output (when enabled and successful)
├── jadx_dex/            # intermediate decompilation of dumped DEX (when dex_dump exists)
├── dex_dump/            # runtime DEX saved by dex_dump.js
├── findings.json        # structured results
├── server_findings.json # api_scan server-side probe results (with a package name)
├── security_report.md   # security_report aggregated report
├── security_report.json
└── report.html          # browsable report

hook_scripts/
├── *.js                 # 18 built-in scripts
└── generated/           # hook_generate output (gitignored by default)
    └── gen_<package>_<topic>.js
```

README screenshots are stored in `docs/screenshots/`; MCP and emulator runtime logs live in `analysis/` (for example
`analysis/mcp_server.log`, `analysis/emulator.log`), and that directory is not committed by default.

## Project structure

```text
Badger/
├── main.py              # GUI entry point
├── mcp_server.py        # MCP stdio entry point
├── start_gui.bat/.sh    # start the GUI, preferring .venv
├── start_mcp.bat/.sh    # start MCP, preferring .venv
├── install.bat/.sh      # one-click dependency + project-local SDK/AVD install
├── install_android.*    # install/repair only the project-local Android environment
├── adb.cmd              # project-root adb wrapper
├── .gitattributes       # fixed line endings for Windows/Linux scripts
├── gui.py               # main window and 12 pages
├── adbspy_static/       # ADBSpy MCP/HTTP front end (xterm.js, attribution)
├── scripts/
│   └── setup_android.py # compatibility entry point forwarding to src/android_setup.py
├── src/
│   ├── adb.py           # ADB wrapper and output parsing
│   ├── adbspy.py        # ADBSpy parsers, loopback HTTP/WebSocket service and device APIs
│   ├── android_setup.py # download JDK/SDK/emulator/image and create an AVD
│   ├── automation.py    # automation sessions shared by the GUI and MCP
│   ├── auto_ops.py      # MCP high-level pipelines: device, reverse, capture, hook
│   ├── api_proxy.py     # HTTP/HTTPS MITM proxy, records, endpoints, HAR
│   ├── pure_x509.py     # pure-Python X.509 certificate generation and signing
│   ├── source_index.py  # read-only decompiled-source index for MCP
│   ├── emulator.py      # AVDs and third-party emulators
│   ├── mumu.py          # MuMu 15 CLI, dynamic ADB ports, connections
│   ├── mcp_server.py    # 68 MCP tools, stdio and HTTP/SSE
│   ├── mcp_cli.py       # Qt-free terminal client: local/--url remote diagnostics and tool calls
│   ├── mcp_log.py       # MCP activity log: line format, level mapping, analysis/mcp.log persistence and rotation
│   ├── frida_manager.py # Frida session/script lifecycle
│   ├── hook_catalog.py  # hook script metadata
│   ├── hook_gen.py      # locate classes/methods in decompiled sources and generate hook scripts
│   ├── server_audit.py  # server endpoint inventory and unauthenticated/IDOR/CORS/method/error probing
│   ├── apk_analysis.py  # pulling, jadx, rule scanning, reports
│   ├── security_audit.py # 2.1-2.10 checklist, APK/source/device/traffic audits and reports
│   ├── jadx_setup.py    # local JADX/JRE 17 installation and launcher
│   └── ui_theme.py      # themes, QSS, shared widgets
├── skills/
│   └── android-client-security/SKILL.md  # client security testing workflow and criteria
├── platform-tools/      # project-local adb
├── android-sdk/         # generated by the one-click install, gitignored
├── android-avd/         # generated by the one-click install, gitignored
├── tools/frida-server/  # frida-server 16.5.6 xz assets
├── tools/jadx/          # local JADX (gitignored, re-downloadable with one click)
├── tools/jre17/         # local JRE 17 (gitignored)
├── hook_scripts/        # Frida JavaScript
├── docs/screenshots/    # README screenshots
├── tests/               # unit, MCP and GUI smoke tests
├── analysis/            # default output directory
└── gui_config.json      # local configuration (device serials and more, gitignored)
```

## Tests

```bash
.venv\Scripts\python.exe -m pytest -q
```

Current coverage:

- ADB output parsing, app list/details, port and device state.
- APK pull directory, rule scanning, JSON/HTML reports, custom rules.
- Hook script discovery and JavaScript syntax.
- `EventBuffer` cursors/limits, frida-server ABI mapping, `status()` with no device.
- emulator paths, local `android-sdk` discovery, Device/dictionary serial parsing, AVD list parsing, boot polling, third-party addresses.
- One-click install script mirror packages, proxy arguments, sdkmanager paths and the `--sdk_root=` argument format.
- Real JSON-RPC round trips of the MCP subprocess `initialize` / `tools/list` / `tools/call`, plus HTTP `/health` and `/mcp` round trips.
- `http_send` / `http_replay` / `traffic_search` / `traffic_get` end to end (local HTTP service), plus raw header parsing and 302 following.
- Server endpoint normalization and parameter aggregation; `api_scan` unauthenticated/IDOR/CORS/method/error probing, request budgets and findings persistence.
- ADBSpy token/cookie authentication, static path traversal, file/shell/device-info APIs, protected-path deletion blocking and WebSocket terminal echo.
- Hook generation: source class/method location, topic and class-name filtering, `generated/` script discovery and relative-name resolution, missing-jadx errors and decompilation summaries.
- APK rule positive/negative cases: placeholders and fake JWTs not reported, new leak points matched, intranet/public IPs and phone numbers separated, library URLs ignored, cross-file deduplication.
- Client security checklist merging, synthetic APK Manifest/components/signatures/certificates, binary AXML, source rules, traffic masking and sign/nonce, device permissions/logcat, report persistence.
- MuMu dynamic port parsing and Qt environment isolation.
- jadx partial decompilation (non-zero exit code but `.java` already produced) not losing results.
- CA certificate PEM/DER/multi-certificate parsing, system dual-path bind mounts, user-store fallback without root, manual certificates retained after stopping the proxy.
- GUI 12-page construction, theme switching, certificate install button states, MCP command and client JSON config generation, ADBSpy page initial state.

GUI smoke tests use the Qt offscreen platform and need no display:

```bash
QT_QPA_PLATFORM=offscreen .venv\Scripts\python.exe -m pytest tests/test_gui_smoke.py -q
```

## Known limitations

- **Physical device `e95f450b` is still offline**: the AVD `badger-api34` has completed boot verification on this machine; physical-device app listing, APK installation and Frida injection still need retesting after unlocking the phone and authorizing USB debugging.
- SSL pinning bypass covers only common Java/OkHttp/OpenSSL paths; it does not work when certificate pinning lives in custom native logic, mutual authentication or server-side verification.
- APK analysis is static regex scanning with false positives and false negatives; the static flow does not cover obfuscation, hardening or runtime-decrypted content.
- Runtime unpacking depends on a complete DEX existing in the target process: it only supports standard DEX discoverable through `DexClassLoader` / `InMemoryDexClassLoader` or memory scanning; VMP, native self-decryption and server-delivered code are not guaranteed to be recoverable.
- `dex_dump.js` / `obfuscation_trace.js` should be injected manually only on authorized apps; they may change startup behavior, increase memory usage or trigger hardening detection, so do not load them automatically by default.
- jadx may take a long time on large APKs; cancellation only takes effect immediately during the scanning phase and cannot interrupt the jadx subprocess.
- `Attach` depends on the target process being visible and allowing ptrace; for MuMu, localized process names already fall back to the application-table PID, but app anti-debugging may still make attaching fail, in which case use Spawn.
- The repository does not commit Android system images; `install_android.bat --check` can verify them, and the one-click script downloads the JDK/SDK/emulator/system image into `android-sdk/`. x86_64 AVDs require virtualization enabled in the BIOS.
- MCP's `adb_shell` is powerful; use it only on authorized devices. The service itself provides no permission sandbox.
- Server-side probing covers only captured endpoints, with no crawler/dictionary/passive traffic discovery; `unauth`/`idor` are response-difference screening, so business ownership and impact must be confirmed manually, and there is a risk of being logged by a WAF/risk-control system.
- `hook_generate` locates classes via regex on jadx sources; obfuscated class names, Kotlin inlining, native self-implemented algorithms and dynamically delivered code may not be located; review generated scripts manually before injecting them.
- Dynamic encryption correlation only uses captured event bytes/key/IV: server-delivered algorithms, white-box/custom ciphers, VMP, hardware Keystore, per-request random IVs that were never recorded, statically linked native crypto, or dynamically registered symbols may prevent matching or decryption. A successful local decrypt is a testing lead, not proof that the server accepts a modified packet; confirm authorization scope and server-side checks (signature, timestamp, nonce, anti-replay) before replaying.

## Contributors

- [24-2021](https://github.com/24-2021): project author — Android lab, Frida integration, GUI, MCP and security auditing.
- [0xAmoxicillin](https://github.com/0xAmoxicillin): macOS build support (`.app` packaging, Homebrew `adb`, per-platform JRE downloads) and MCP source-reading fixes (PR #1).

## References

- [Frida](https://github.com/frida/frida): dynamic instrumentation runtime and Python bindings.
- [frida-tools](https://github.com/frida/frida-tools): Frida CLI tools.
- [Android Platform Tools](https://developer.android.com/tools/releases/platform-tools): source of the bundled adb.
- [jadx](https://github.com/skylot/jadx): APK decompilation.
- [PySide6](https://doc.qt.io/qtforpython-6/): GUI framework.
- [Model Context Protocol](https://modelcontextprotocol.io/): MCP tool protocol reference.
- [Frida CodeShare](https://codeshare.frida.re/): hook script and idea references.
- [Spade-sec/First](https://github.com/Spade-sec/First): reference project.
- [24-2021/24adbspy](https://github.com/24-2021/24adbspy): ADB debugging and device interaction reference project.

## Changelog

<details>
<summary>v1.3.9</summary>

- Merged PR #4 security and stability fixes: ADBSpy collapses leading `//` before the protected-path check; tokens are compared as bytes so non-ASCII input cannot raise `TypeError`; download filenames strip CR/LF and control characters and emit non-ASCII names via `filename*`; invalid `Origin` ports no longer raise; download/view output is capped at 64 MiB and adb is terminated when exceeded.
- Terminal fixes: clamp `CSI ?1048l` cursor/margin restore values; cap `CSI Ps @` insert counts; keep main-screen rows out of scrollback when resizing the alternate screen; attach combining marks on a full line to the last cell; send `0x08` for Ctrl+Backspace.
- `package` is validated even when `apk_path` is supplied, blocking `../` path traversal across `analyze_apk`, `auto_reverse`, `api_recon`, and related entry points.
- Hook-scanning regexes drop overlapping quantifiers, removing catastrophic backtracking on long whitespace/modifier lines; `inject_script()` resolves `generated/gen_*.js` through `find_hook()` when Frida is already attached; `capture(launch=true)` still launches the app if Frida spawn fails.
- The UI crawler marks failed taps as attempted and counts them instead of retrying forever; `merge_inventory` no longer merges a static endpoint into another host's runtime endpoint; host filters match on hostname boundaries, so `example.com` no longer matches `notexample.com` or URL path text.
- Merged PR #5: built-in sensitive rules increase to 71, adding Tencent Map Key, DigitalOcean/Vault/Google OAuth/HuggingFace/Sentry tokens; bank cards now cover UnionPay/Visa (13/16/19)/Mastercard 2-series/Amex/JCB/Discover; passports accept the new `E[A-Z]\d{7}` format; added regression checks for rule boundaries and placeholders.
- Merged PR #6: added AAM single-MCP-gateway documentation (`docs/aam-gateway.md`) and updated `docs/mcp-config.md` and README.
- The CLI REPL catches malformed shorthand JSON and doctor failures instead of exiting; the full suite has 400 tests, 390 passed and 10 skipped; version unified as `1.3.9`.

</details>

<details>
<summary>v1.3.8</summary>

- Fixed `test_builtin_hooks_discovered` treating user scripts in `hook_scripts/` as built-ins; the test now requires only the documented built-in set and covers `frida_bypass.js` / `native_crypto_trace.js`.
- MCP adds four automation pipelines: `auto_device` (device setup/install/launch), `auto_reverse` (decompile, secret scan, APK/source audit, hook generation), `auto_capture` (proxy, traffic collection, endpoint inventory, HAR, traffic audit), and `auto_hook` (scenario hook generation/loading); the tool count rises from **62 to 66**.
- `auto_capture` defaults to `scan=false` and sends no probes; active probing runs only when explicitly enabled and only against already-captured endpoints.
- Adds `src/auto_ops.py` and `tests/test_auto_ops.py`; `pentest_workflow` gains four quick paths.
- MCP adds two more high-level tools: `auto_api_recon` (merge decompiled/captured Web APIs and JS assets, static audit, agent handoff) and `auto_app_pentest` (certificate/proxy, automated UI triggering, capture attribution, optional active probing, HAR and handoff); the tool count rises from **66 to 68**.
- Added **native SO static analysis**: `src/native_analysis.py` parses ELF hardening, symbols, JNI, strings and anti-debugging indicators from APK `lib/<abi>/*.so`, and merges the result into APK audits and `native_audit.json`.
- Completed the **dynamic crypto correlation**, experimental `frida_bypass.js` / `native_crypto_trace.js` and MCP LAN binding that were listed in the v1.3.7 notes but had not shipped in source; v1.3.8 source and the Windows build contain them.
- Unified the version as `1.3.8`; the full suite has 374 tests, 364 passed and 10 skipped. The README star section now uses live badges plus the star-history chart.

</details>

<details>
<summary>v1.3.7</summary>

- Added **dynamic encryption correlation**: `src/dynamic_crypto.py` matches key/IV/tag/input/output from Frida `crypto` events against proxy bodies at byte level, supporting JSON/forms/Base64/hex/binary, IV prefixes and appended GCM tags, then decrypts automatically with field paths and confidence; edited plaintext can be re-encrypted and written back into the same body. The GUI decrypt dialog gains "Auto match"; MCP `crypto_analyze` accepts `events`/`target` and `crypto_transform` accepts an `event` directly, keeping the tool count at **68**.
- Added the experimental `native_crypto_trace.js`, which hooks BoringSSL/OpenSSL `AES_*`/`EVP_*` exports and emits compatible crypto events for native paths not covered by the Java layer; it must be loaded manually and may find no symbols with static linking or custom engines.
- Added the experimental `frida_bypass.js`: hides frida packages/files/processes and readlink targets, sanitizes `/proc` maps/status/task/net ports, filters `dl_iterate_phdr` module names and blocks connections to 27042/27043, and spoofs `TracerPid`, pthread/thread names and `ptrace(PTRACE_TRACEME)`; it does not cover kernel hiding, memory scans, direct syscalls or server-side integrity verdicts.
- Added an "Allow LAN access (0.0.0.0)" option to the GUI MCP card: when enabled, the server binds all interfaces and the URL/copied HTTP config use the host's LAN IP; port selection checks the chosen bind address, and the option is disabled while the server runs to prevent switching mid-session.
- With the option off, the server still listens only on `127.0.0.1`. LAN mode has no authentication; use it only on trusted networks, allow the inbound port in the OS firewall on first use, and never expose it to the public internet.
- `--http 0.0.0.0:<port>` now prints both the listening address and the client URL with the LAN IP.
- Added `docs/mcp-config.md` (local/remote setup, port-conflict and security notes), `docs/ROADMAP.md`, and Android pentest screenshots; unified version `1.3.7`.

</details>

<details>
<summary>v1.3.6</summary>

- Added a GUI language switcher (中文 / English / Русский) at the bottom of the sidebar; switching applies immediately and persists to the config; Chinese remains the default.
- Added the `src/i18n.py` runtime translation layer with `src/i18n_en.json` and `src/i18n_ru.json`, covering navigation, page titles, buttons, forms, table headers, tabs, dialogs, tooltips and placeholders; logs, command output and captured traffic stay in their original language.
- The GUI "ADBSpy" page is now a native console: local adb command terminal, interactive terminal and file manager; the MCP loopback HTTP/WebSocket service is unchanged.
- The ADBSpy interactive terminal now uses an embedded PTY with live window-size sync, arrow keys/history/Tab completion, ANSI colors, scrollback and copy; fixed a global stylesheet overriding the terminal's monospace font, which left a large blank gap between the text and cursor.
- The ADBSpy file manager can view and edit text files: double-click a file or click "View / Edit", then `Ctrl+S` saves back to the same device path; the limit is 2 MiB and binary/non-UTF-8 files are rejected. The web console supports the same through `GET/POST /api/file`.
- Windows/macOS packaging includes `src/i18n_en.json` and `src/i18n_ru.json`; the version is unified as `1.3.6`.

</details>

<details>
<summary>v1.3.5</summary>

- Added the standalone **ADBSpy** module: `src/adbspy.py` + `adbspy_static/`, providing a device, file, interactive shell, screenshot and device-information console in the system browser; it listens only on a random `127.0.0.1` port, generates a token on every start, and authenticates static assets/APIs/WebSockets uniformly.
- Added the GUI "ADBSpy" page (start/open/copy address/stop, automatically stopped when the GUI closes), without pulling in QtWebEngine.
- MCP adds `adbspy_start`, `adbspy_stop`, `adbspy_status`; the tool count rises from **59 to 62**; `adbspy_status` does not return the token.
- Added `tests/test_adbspy.py`: token/cookie, static path traversal, file/shell/device information, protected-path deletion blocking and the WebSocket terminal.
- Added `README.en.md` and `README.ru.md`; all three READMEs now pin the security statement and language switcher at the top, and `SECURITY.md` is new.
- Windows/macOS packaging now includes `adbspy_static/`, with the version unified as `1.3.5`.
- Subsequent source replaces the GUI "ADBSpy" page with a native console: local adb command terminal, interactive terminal and file manager; the MCP loopback HTTP/WebSocket service is unchanged.

</details>

<details>
<summary>v1.3.4</summary>

- Merged contributor `0xAmoxicillin`'s hardening branch (18 commits fast-forwarded, original authorship kept): MCP HTTP validates `Host`/`Origin` and limits request bodies to 8 MiB; layered gzip/zlib decoding gets an overall decompression limit; jadx and JDK downloads now use `.part` + length validation + atomic replacement, and archive extraction rejects out-of-bounds entries, device files and enforces a total size limit; ADB launch-component matching precisely matches the launcher Activity and quotes it; the CA private key is written as `0600`.
- Fixed a regression after the merge where layered gzip decoding kept only the first member: `_gunzip()` now concatenates all chained gzip members, with cumulative decompression still capped at 16 MiB; regression tests for multiple members and the cumulative limit were added.
- Report/HAR output now rejects FIFOs/devices and other non-regular files in addition to extensions, directories and symlinks, consistent with the "plain file" contract.
- Sensitive rules increased to 65 (cloud vendor AK/SK, STS, GCP/Azure/FCM, OpenAI/Anthropic, GitLab/npm/Twilio/Sentry, Feishu/Discord/Slack Webhooks, cloud storage buckets, WeChat/Alipay AppIDs, Base64 PKCS8/PKCS1 private keys, bank card Luhn, passport, IMEI, MAC, email and more), with false-positive filtering for version numbers/carrier gateways/field names/concatenated strings.
- Source auditing now also recognizes default ECB algorithms such as bare `Cipher.getInstance("AES")`; evidence masking was extended to api_key/cookie/Authorization/Bearer/JWT/ID card numbers.
- 261 tests pass, 10 skipped.
- Version unified as `1.3.4`: GUI, MCP `serverInfo`, `automation.status()`, `pyproject.toml` and packaging information.

</details>

<details>
<summary>v1.3.3</summary>

- Added **server-side API testing**: `api_surface` aggregates captured traffic into an endpoint/parameter inventory (numbers/UUIDs/long hex normalized to `{id}/{uuid}/{hex}`, summarizing query parameters, JSON/form fields, auth headers, status codes and test hints); `api_scan` automatically replays checks within a request budget for missing authentication (`unauth`), object id +1 (`idor`), arbitrary `Origin` (`cors`), `OPTIONS` method enumeration (`methods`) and error leakage (`errors`).
- Probe requests are uniformly written into the capture buffer (`source=mcp-probe`), reviewable in the GUI/`capture_poll`/`traffic_search`/HAR; when `package` is valid, results are persisted to `analysis/<package>/server_findings.json`, and `security_report(include_server=true)` gains a "Server / API probing" chapter merged into the overall findings table.
- Added **standalone decompilation** `apk_decompile`: runs jadx on a device package or local APK and returns `analysis/<package>/jadx/sources`, `java_files`, package prefixes and the log tail, so the sources can be passed directly to `analysis_*` tools.
- Added **automatic hook generation** `hook_generate`: scans classes and methods in jadx sources by crypto/network/root/storage/native topics and generates `hook_scripts/generated/gen_<package>_<topic>.js` from fixed templates plus framework-level fallbacks; `hooks_list` displays them as `generated/<filename>`, and `frida_script_load` supports relative-name/base-name loading.
- MCP tool count rises from **55 to 59**, and `pentest_workflow` gains the "server inventory → probing → report" and "decompile → generate hooks → load" chains.
- Server-side probing uses only captured traffic; `max_requests` is hard-capped at 1–200, returning `truncated=true` when reached; all tool descriptions state that only authorized targets are allowed.
- Tests grow from 164 to **178**, adding server endpoint aggregation/probing (local HTTP service) and hook generation/discovery/decompilation summaries.
- Version unified as `1.3.3`: GUI, MCP `serverInfo`, `automation.status()`, `pyproject.toml` and packaging information.

</details>

<details>
<summary>v1.3.2</summary>

- Added **AI-initiated requests**: MCP tools `http_send` (raw HTTP/1.1, auto-filling `Host`/`Content-Length`, supporting `body_base64`, `verify_tls=false` and redirect following) and `http_replay` (replaying a captured id with modified method/URL/headers/body, reusing Cookie/Authorization unless overridden), letting the AI trigger APIs itself to verify authorization flaws, injection and IDOR.
- Added **traffic search**: `traffic_search` (filter by host/method/contained text/status/source, with a cursor) and `traffic_get` (fetch the full request/response packet), which can feed `crypto_analyze`/`crypto_transform` to decrypt parameters before replaying. MCP tool count rises from **51 to 55**.
- `http_send`/`http_replay` results are written into the unified capture buffer (`source=mcp` / `mcp-replay`, with `replay_of`), visible in the GUI table, `capture_poll`, `traffic_search` and HAR exports; while the proxy is running they also enter proxy records without triggering the persistence callback twice.
- The MCP workflow prompt gains the "capture → filter packets → fetch packet → decrypt → replay modified packet → compare responses" chain, and notes that direct host requests carry no device session or app signing logic.
- **Fewer APK scan false positives**: placeholders (`YOUR_KEY`, `xxxxxxxx`, `changeme`, `${...}`, `<...>`), fake JWTs (the first segment must decode into JSON containing `alg`), library/specification hosts (`schemas.android.com`, `w3.org`, `json-schema.org`, `github.com` and others), image/font resource URLs, test phone numbers and intranet/loopback IPs are no longer reported.
- **New APK leak points**: AWS Secret Key, GitHub Token, Slack Token, Stripe Key, SendGrid Key, DingTalk bot, WeCom Webhook, credentials embedded in URLs, signing keys, intranet addresses and Chinese mobile numbers; identical URLs/IPs/phone numbers are deduplicated across files by normalized value.
- Documentation: the README changelog moved to the end, and "AI request sending and replay" usage plus built-in rule descriptions were added.
- Version unified as `1.3.2`: GUI, MCP `serverInfo`, `automation.status()`, `pyproject.toml` and packaging information.
- Tests grow from 156 to **164**, adding request-sending/replay end to end, raw header parsing and redirect following, and APK rule positive/negative cases with cross-file deduplication.

</details>

<details>
<summary>v1.3.1</summary>

- Added **Android client security checks**: `src/security_audit.py` outputs a 41-item checklist for checks 2.1–2.10 of `安卓安全测试/Android客户端安全.pdf`, where `pass` is only derived from evidence and items not executed/inaccessible remain `manual` / `not_tested`.
- Added 6 MCP tools: `security_checklist`, `apk_security_audit`, `source_security_audit`, `device_security_audit`, `traffic_security_audit`, `security_report`; the tool count rises from **45 to 51**.
- Added **APK static auditing**: parses the binary `AndroidManifest.xml` with the standard library only, checking exported components, debuggable/allowBackup, cleartext HTTP, V1/V2/V3 signatures and Janus, native stack protection, certificates/private keys and hardening/third-party SDK hints.
- Added **Native SO static analysis**: APK analysis, `apk_security_audit` and `auto_reverse` now parse `lib/<abi>/*.so`, extracting ELF hardening, dependencies/RPATH, imports/exports, JNI entry points, URLs/IPs/paths and anti-debug strings, and cross-check Java/Kotlin native methods against SO exports; results feed the same `findings.json`/HTML report. No MCP tool was added, so the tool count remains **68**.
- Added **source auditing**: scans jadx sources for hardcoded keys/IVs, AES-ECB/DES, TrustManager, HostnameVerifier, WebView SSL, HTTP/test addresses, log leakage, SQL concatenation, dynamic broadcasts and global file permissions.
- Added **runtime read-only auditing**: root/emulator environment, package flags, `/data/data` permissions, SharedPreferences/SQLite sensitive fields, logcat leakage; it starts no components and modifies no data.
- Added **traffic auditing**: cleartext HTTP, passwords/tokens/phone numbers/ID card numbers, cookie attributes, JWT, sign/nonce/timestamp integrity candidate fields, with sensitive values masked by default.
- Added **aggregated reports**: `security_report` writes `analysis/<package>/security_report.md` and `.json`, including the coverage matrix, findings by severity, evidence, limitations and untested items.
- Added the skill `skills/android-client-security/SKILL.md`: maps PDF checks 2.1–2.10 to Badger GUI + MCP calls and evidence requirements.
- Added the **MCP log page**: an independent module after "Runtime log" in the left navigation, showing the handshake and every tool call in real time (`src/mcp_log.py` unifies the `-> tool arguments` / `<- tool ok duration size` format and levels); `mcp_server` writes to `analysis/mcp.log` whether launched by the GUI or an AI client, and supports clearing and opening the log/process output.
- Added contributor [0xAmoxicillin](https://github.com/0xAmoxicillin) (macOS build and MCP source-reading fixes, PR #1).
- Version unified as `1.3.1`: GUI, MCP `serverInfo`, `automation.status()`, `pyproject.toml` and packaging information.
- Tests grow from 131 to **156**, adding checklist merging, synthetic APK/Manifest, binary AXML, source rules, traffic masking and integrity candidates, device permissions/logcat, report persistence and MCP tool calls, and the MCP log page.

</details>

<details>
<summary>v1.3.0</summary>

- Added **request/response decryption and encoding analysis**: the capture page's "Decrypt / decode" dialog automatically detects Base64, hex, URL, gzip/zlib and JWT and decodes recursively; it detects high-entropy fields in JSON/forms, AES block alignment and hash-length hints. Analysis is performed locally and no data is uploaded.
- Added **AES/DES/3DES/RC4/XOR/RSA encryption/decryption**: AES supports CBC/ECB/CTR/CFB/OFB/GCM, DES/3DES supports CBC/ECB/CFB/OFB; supports hex, Base64 and UTF-8 keys and IVs, PKCS7/zero/no padding, GCM tag/AAD, as well as RSA OAEP-SHA256, OAEP-SHA1 and PKCS1v15. Keys/IVs can be entered manually or filled from Frida `Crypto` events with one click.
- `crypto_trace.js` was changed to structured events: it records `Cipher.init/update/doFinal/getTag/updateAAD`, `SecretKeySpec`, `IvParameterSpec`, `GCMParameterSpec`, `KeyGenerator.generateKey`, `MessageDigest`, `Mac`, `Signature` and PBE parameters; keys/IVs and data are truncated at limits to avoid event flooding.
- MCP adds `crypto_analyze` / `crypto_transform`; the tool count rises from 43 to **45**.
- Added the `pycryptodome` dependency; the Windows exe now includes Crypto-related hidden imports, so both source runs and the frozen build work.
- Tests grow from 118 to **131**, adding AES NIST vectors, GCM, JWT/encoding chains, key formats, RSA round trips, MCP tool calls and the GUI decryption dialog.

</details>

<details>
<summary>v1.2.0</summary>

- **Project renamed to Badger**: the GUI, MCP, package name, certificates, AVD, temporary directories, JADX launcher, hook comments and report titles all use the new name; upgrading requires reinstalling the proxy/manual CA once, and the old AVD name is no longer the default.
- Added the **Windows single-file exe**: `Badger-v1.2.0-win64.exe` bundles hooks, adb, frida-server and a green icon without requiring Python; the same source still starts via `python main.py` / `start_gui.bat`, with identical functionality to the exe.
- **Theme upgrade**: the dark theme switched to a pure black background with neutral gray layers and the accent color changed from green to blue, covering buttons, navigation, links, input focus and selection states; the light theme switches to blue as well, while status colors retain green/yellow/red semantics.
- Fixed **target processes crashing instantly when multiple hook scripts were injected before spawn**: on Android 15, Frida 16.x caused recursive `Java.perform` calls from multiple scripts to overflow the Java bridge stack. Spawn and Attach now merge the scripts selected for the run into a single `badger-hooks` runtime; injecting a second script during a session unloads the old scripts and rebuilds the merged source, and single-script sessions migrate to that runtime as well. Per-script unload/reload still updates this merged runtime, with the interface status column and runtime log kept in sync.
- Fixed the manager still showing "attached" after a Frida session disconnected; the session can be restarted after disconnection.
- Fixed **Attach mode failing to find the process by package name on MuMu**: some emulators report the process name as the app label (for example "Amap"), so the PID is now resolved by falling back to the `identifier` from `enumerate_applications()`; when Attach times out, it suggests switching to Spawn.
- Fixed **SharedPreferences read hooks causing a SIGSEGV at Amap launch**: the write hook is installed immediately, while the read hook is delayed by 6 seconds to avoid a race with native network threads during startup; measured Amap ran stably for 30 seconds with Spawn and 12 seconds with Attach.
- Added the **HTTP/HTTPS MITM proxy**: a pure-Python X.509 certificate chain with no `cryptography` dependency; `adb reverse` + global proxy + temporary system CA mount, measured capturing 25/25 HTTPS requests from Amap; the GUI and MCP both support start/stop/endpoints/HAR.
- Added an **API capture upstream proxy**: off by default, it forwards requests decrypted by Badger to an upstream HTTP proxy such as Burp/Yakit; HTTP uses absolute-form, HTTPS uses `CONNECT` + TLS, and upstream certificate verification is skipped to be compatible with MITM CAs. Enable it with a GUI checkbox; MCP `proxy_start` supports `upstream_host` / `upstream_port`.
- **API capture details changed to Burp style**: request and response packets are shown as start line + headers + blank line + body; the request line is normalized to origin-form, a missing `Host` is filled in automatically, and proxy-specific headers are hidden; the original headers and body remain available under "Field details".
- Added **one-click Burp/Yakit CA installation**: the sidebar's "Certificate installation" or the console's "Install certificate" supports PEM, CRT, CER, DER and PEM bundles, automatically pushes them to the emulator and bind-mounts them into the `/system` and Android 14+ APEX trust stores; without root it falls back to the user certificate store with a limitation warning. Stopping the proxy uninstalls only the temporary Badger CA, keeping manual certificates.
- Added **active ADB connection from the console**: enter `host:port` and click "Connect ADB"; it polls until the device is truly in the `device` state, then refreshes and selects it; the address is remembered for reuse on the next launch.
- Fixed **the app-management refresh button being disabled while a debug session was running**: app lists can now be refreshed/loaded during a session; buttons are disabled with a "Refreshing… / Loading…" label while loading.
- Added **MCP decompiled-source auditing**: `analysis_packages/files/read/search/findings`, with path traversal protection, line ranges, regex context and size limits.
- Added **dumped DEX decompilation merging**: APK analysis decompiles `dex_dump/*.dex` into `jadx_dex/` and merges it into `jadx/sources`; same-name classes prefer the runtime-dumped version, resources still come from the base APK, and the number of added/overwritten `.java` files is written into the report and the MCP return value.
- **Install scripts choose sources by public region**: they create project-local `android-sdk/` and `android-avd/`; mainland China automatically uses the Tencent Cloud Android SDK/Tsinghua TUNA JDK mirrors, other regions or failed detection use official Google/Adoptium sources, and mirror failures fall back automatically; `--region CN` overrides detection.
- MCP tools grow from 33 to **43**; tests grow from 76 to **118**, covering proxy HTTP/HTTPS capture, the upstream proxy chain and HAR, CA certificate parsing/install/CA rotation, the source index, dumped-DEX multi-input decompilation and source merging, Frida Attach PID fallback, active ADB connection and delayed registration, and install-source region selection/fallback.
- Version unified as `1.2.0`: GUI sidebar, MCP `serverInfo`, `automation.status()` and `pyproject.toml`.
- Documentation: added the complete usage flow and 12 real interface screenshots; completed MCP configuration, self-check methods, troubleshooting and security boundaries for Claude Desktop, Cursor, Cline, VS Code and HTTP/SSE.

</details>

<details>
<summary>v1.1.0</summary>

- Added the **AI automation / MCP** page: copy the MCP start command/client JSON, really start a stdio subprocess for `initialize` + `tools/list` self-checks, and view project-local adb, Frida and frida-server status.
- Added `install.bat` / `install.sh` one-click installation (virtual environment + project-local Android SDK/AVD) and `install_android.bat` / `install_android.sh` for installing only the emulator environment.
- Added project-local `android-sdk/` and `android-avd/` environments; the GUI and MCP automatically inject `ANDROID_SDK_ROOT`, `ANDROID_HOME` and `ANDROID_AVD_HOME`.
- Added the dependency-free MCP service `mcp_server.py`, supporting stdio and HTTP/SSE and exposing 33 tools to Claude Desktop / Cursor / Cline; the GUI can start/stop the local HTTP service with one click.
- Added MuMu 15 integration: reads the dynamic ADB port via `mumu-cli info`, launches/connects and selects the device automatically.
- Added local JADX: the GUI's "Download to project" installs JADX 1.5.7 + JRE 17 into `tools/`, independent of the system Java.
- APK analysis gains "Save sources": after decompilation, copy the complete jadx output (`.java`, resources and manifest) to a user-chosen location with one click, appending a sequence number when the directory name already exists.
- Added `src/automation.py`: unified wrappers for device selection, app install/launch, Frida sessions, HTTP capture cursors, Logcat cursors, UI automation, screenshots and APK analysis.
- Added `src/emulator.py`: locate the Android SDK emulator, list/start/wait/stop AVDs, and handle `adb connect` addresses for MuMu, LDPlayer, Nox and BlueStacks.
- The project bundles Windows `adb` (`platform-tools/`) and frida-server 16.5.6 assets (`tools/frida-server/`, x86_64 / arm64); at runtime they are extracted and pushed according to the device ABI.
- Added `start_gui.bat` / `start_mcp.bat`, preferring the project-local `.venv`.
- Added the project-root `adb.cmd`; launcher scripts add `platform-tools` to `PATH`; project-local path configuration is saved as relative paths.
- Tests cover MCP JSON-RPC (stdio/HTTP), MuMu dynamic ports, jadx partial decompilation, source export, emulator parsing/local SDK discovery, automation buffers, Frida deployment, app launch fallback, path configuration and the 9-page GUI build (76 tests in v1.1.0).

</details>

## Star statistics

[![GitHub stars](https://img.shields.io/github/stars/24-2021/Badger?style=social)](https://github.com/24-2021/Badger/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/24-2021/Badger?style=social)](https://github.com/24-2021/Badger/network/members)

[![Star History Chart](https://api.star-history.com/svg?repos=24-2021/Badger&type=Date)](https://star-history.com/#24-2021/Badger&Date)

## License

Badger is released under the [MIT License](LICENSE). Authorized security testing, teaching and research only.
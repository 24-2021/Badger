import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.hook_catalog import CATEGORY_ORDER, discover_hooks, read_script

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOK_DIR = os.path.join(ROOT, "hook_scripts")


def test_builtin_hooks_discovered():
    hooks = discover_hooks(HOOK_DIR)
    assert len(hooks) >= 15
    names = {hook.filename for hook in hooks}
    assert "universal_ssl_bypass.js" in names
    assert "anti_emulator.js" in names
    assert "root_bypass.js" in names
    assert "http_trace.js" in names
    assert "sqlite_trace.js" in names
    assert "java_file_io.js" in names
    assert "dex_dump.js" in names
    assert "obfuscation_trace.js" in names
    required = {
        "universal_ssl_bypass.js",
        "anti_emulator.js",
        "emulator_abi.js",
        "root_bypass.js",
        "anti_debug.js",
        "frida_bypass.js",
        "http_trace.js",
        "ssl_plaintext.js",
        "native_io.js",
        "java_file_io.js",
        "crypto_trace.js",
        "native_crypto_trace.js",
        "sharedprefs_trace.js",
        "sqlite_trace.js",
        "intent_trace.js",
        "webview_debug.js",
        "dex_dump.js",
        "obfuscation_trace.js",
    }
    assert {hook.filename for hook in hooks if hook.builtin} == required
    assert all(hook.category in CATEGORY_ORDER for hook in hooks)
    assert all(hook.title and hook.description for hook in hooks)


def test_custom_hook_discovery(tmp_path):
    (tmp_path / "my.js").write_text("Java.perform(function () {});", encoding="utf-8")
    hooks = discover_hooks(str(tmp_path))
    assert len(hooks) == 1
    assert hooks[0].filename == "my.js"
    assert hooks[0].category == "自定义"
    assert hooks[0].builtin is False
    assert "Java.perform" in read_script(hooks[0].path)


def test_hook_javascript_syntax():
    node = shutil.which("node")
    if not node:
        return
    for filename in sorted(os.listdir(HOOK_DIR)):
        if not filename.endswith(".js"):
            continue
        proc = subprocess.run(
            [node, "--check", os.path.join(HOOK_DIR, filename)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, f"{filename}: {proc.stdout}"

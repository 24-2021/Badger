import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src.automation import AutomationError, AutomationSession
from src import hook_gen
from src.hook_catalog import discover_hooks, find_hook

CRYPTO_JAVA = """package com.demo.app;

public class CryptoHelper {
    public String encrypt(String data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        return Base64.encodeToString(cipher.doFinal(data.getBytes()), 0);
    }

    public String decrypt(String data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return data;
    }
}
"""

NETWORK_JAVA = """package com.demo.app.net;

public class ApiClient {
    public void call(String url) {
        OkHttpClient client = new OkHttpClient();
        HostnameVerifier verifier = null;
        client.newCall(null).execute();
    }
}
"""

ROOT_JAVA = """package com.demo.app.guard;

public class RootCheck {
    public boolean isRooted() {
        return new File("/system/xbin/su").exists() || Runtime.getRuntime().exec("su") != null;
    }
}
"""


def _write_sources(tmp_path):
    sources = tmp_path / "jadx" / "sources"
    (sources / "com" / "demo" / "app").mkdir(parents=True)
    (sources / "com" / "demo" / "app" / "CryptoHelper.java").write_text(CRYPTO_JAVA, encoding="utf-8")
    (sources / "com" / "demo" / "app" / "net").mkdir()
    (sources / "com" / "demo" / "app" / "net" / "ApiClient.java").write_text(NETWORK_JAVA, encoding="utf-8")
    (sources / "com" / "demo" / "app" / "guard").mkdir()
    (sources / "com" / "demo" / "app" / "guard" / "RootCheck.java").write_text(ROOT_JAVA, encoding="utf-8")
    (sources / "README.txt").write_text("ignored", encoding="utf-8")
    return str(sources)


def test_generate_hooks_for_scanned_classes(tmp_path):
    sources = _write_sources(tmp_path)
    out = hook_gen.generate(sources, "com.demo.app", str(tmp_path / "generated"))
    assert out["scanned_files"] == 3
    by_topic = {item["topic"]: item for item in out["scripts"]}
    assert {"crypto", "network", "root"} <= set(by_topic)
    crypto_path = by_topic["crypto"]["path"]
    script = open(crypto_path, encoding="utf-8").read()
    assert "Java.perform" in script
    assert "com.demo.app.CryptoHelper" in script
    assert "encrypt" in script
    assert "Cipher" in script
    assert "仅限" in script
    assert by_topic["crypto"]["classes"] == ["com.demo.app.CryptoHelper"]
    assert by_topic["crypto"]["filename"].startswith("gen_com.demo.app_crypto")
    assert by_topic["crypto"]["bytes"] == os.path.getsize(crypto_path)


def test_generate_topic_and_class_filters(tmp_path):
    sources = _write_sources(tmp_path)
    out = hook_gen.generate(
        sources,
        "com.demo.app",
        str(tmp_path / "generated"),
        topics=["network"],
        class_filter="Api",
    )
    assert [item["topic"] for item in out["scripts"]] == ["network"]
    assert out["scripts"][0]["classes"] == ["com.demo.app.net.ApiClient"]
    with pytest.raises(ValueError):
        hook_gen.generate(sources, "com.demo.app", str(tmp_path / "generated"), topics=["nope"])
    with pytest.raises(FileNotFoundError):
        hook_gen.generate(str(tmp_path / "missing"), "com.demo.app", str(tmp_path / "generated"))


def test_generated_scripts_are_discoverable(tmp_path):
    hook_dir = tmp_path / "hook_scripts"
    (hook_dir / "generated").mkdir(parents=True)
    (hook_dir / "example.js").write_text("// demo", encoding="utf-8")
    generated = hook_dir / "generated" / "gen_com.demo_crypto.js"
    generated.write_text("// generated", encoding="utf-8")
    hooks = discover_hooks(str(hook_dir))
    names = {item.filename for item in hooks}
    assert names == {"example.js", "generated/gen_com.demo_crypto.js"}
    entry = next(item for item in hooks if item.filename.startswith("generated/"))
    assert entry.path == str(generated)
    assert entry.builtin is False
    assert entry.title == "com.demo crypto"
    found = find_hook(str(hook_dir), "gen_com.demo_crypto.js")
    assert found is not None
    assert found.filename == entry.filename
    assert found.path == entry.path


def test_session_hook_generate_requires_sources(tmp_path):
    session = AutomationSession(analysis_dir=str(tmp_path), hook_dir=str(tmp_path / "hook_scripts"))
    with pytest.raises(AutomationError):
        session.hook_generate("com.demo.app")
    with pytest.raises(AutomationError):
        session.hook_generate("bad package")


def test_session_hook_generate_writes_generated_dir(tmp_path):
    analysis = tmp_path / "analysis"
    sources = _write_sources(tmp_path)
    target = analysis / "com.demo.app" / "jadx" / "sources"
    target.parent.mkdir(parents=True)
    os.rename(sources, str(target))
    session = AutomationSession(analysis_dir=str(analysis), hook_dir=str(tmp_path / "hook_scripts"))
    result = session.hook_generate("com.demo.app", topics=["crypto"], max_targets=5)
    assert result["scripts"]
    path = result["scripts"][0]["path"]
    assert os.path.dirname(path) == str(tmp_path / "hook_scripts" / "generated")
    assert os.path.isfile(path)


def test_session_decompile_requires_jadx(tmp_path):
    session = AutomationSession(analysis_dir=str(tmp_path))
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04")
    with pytest.raises(AutomationError):
        session.decompile_apk(apk_path=str(apk), jadx_path=str(tmp_path / "no-jadx"))
    with pytest.raises(AutomationError):
        session.decompile_apk()


def test_session_decompile_summarizes_sources(tmp_path, monkeypatch):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04")
    out_dir = tmp_path / "jadx-out"

    monkeypatch.setattr("src.automation.detect_jadx", lambda path="": "jadx")
    captured = {}

    def fake_decompile(files, output_dir, jadx_path, log, **kwargs):
        captured["files"] = list(files)
        captured["output_dir"] = output_dir
        src = os.path.join(output_dir, "sources", "com", "demo")
        os.makedirs(src, exist_ok=True)
        with open(os.path.join(src, "A.java"), "w", encoding="utf-8") as handle:
            handle.write("package com.demo; class A {}")
        log("fake jadx done")
        return True

    monkeypatch.setattr("src.automation.decompile_inputs", fake_decompile)
    session = AutomationSession(analysis_dir=str(tmp_path))
    result = session.decompile_apk(apk_path=str(apk), output_dir=str(out_dir))
    assert result["ok"] is True
    assert result["java_files"] == 1
    assert result["packages"] == ["com/demo"]
    assert result["sources"] == os.path.join(str(out_dir), "sources")
    assert captured["files"] == [str(apk)]
    assert result["log_tail"] == ["fake jadx done"]


def test_hook_scanner_handles_pathological_lines_quickly(tmp_path):
    import time

    worst = tmp_path / "Worst.java"
    worst.write_text(
        "package com.demo;\n"
        + " " * 5000
        + "\npublic class Worst {\n"
        + "  public " * 20000
        + "\n}\n",
        encoding="utf-8",
    )
    start = time.monotonic()
    hook_gen._scan_file(str(worst), ["crypto"], "", "")
    assert time.monotonic() - start < 2.0


def test_session_inject_script_resolves_generated_hook(tmp_path):
    hook_dir = tmp_path / "hooks"
    generated = hook_dir / "generated"
    generated.mkdir(parents=True)
    (generated / "gen_com.demo.app_crypto.js").write_text("Java.perform(function(){});", encoding="utf-8")
    session = AutomationSession(hook_dir=str(hook_dir), analysis_dir=str(tmp_path / "analysis"))
    loaded = []

    class FakeFrida:
        attached = True
        loaded_scripts = ["generated/gen_com.demo.app_crypto.js"]

        def load_script(self, name, source):
            loaded.append((name, source))

    session.frida = FakeFrida()
    result = session.inject_script("gen_com.demo.app_crypto.js")
    assert loaded and loaded[0][0] == "generated/gen_com.demo.app_crypto.js"
    assert result["loaded"] == "generated/gen_com.demo.app_crypto.js"

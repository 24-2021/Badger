import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.frida_manager import FridaError, FridaManager


class _Script:
    def __init__(self, source, name):
        self.source = source
        self.name = name
        self.loaded = False
        self.unloaded = False
        self.handlers = []

    def on(self, event, handler):
        self.handlers.append((event, handler))

    def load(self):
        self.loaded = True

    def unload(self):
        self.unloaded = True


class _Session:
    def __init__(self):
        self.created = []
        self.detached = False

    def on(self, event, handler):
        pass

    def create_script(self, source, name=""):
        script = _Script(source, name)
        self.created.append(script)
        return script

    def detach(self):
        self.detached = True


class ProcessNotFoundError(Exception):
    pass


class _Application:
    def __init__(self, identifier, name, pid):
        self.identifier = identifier
        self.name = name
        self.pid = pid


class _Device:
    id = "serial"
    type = "usb"
    name = "Fake device"

    def __init__(self):
        self.session = _Session()
        self.spawned = []
        self.resumed = []
        self.attached = []
        self.applications = []
        self.process_error = ProcessNotFoundError("unable to find process")

    def enumerate_applications(self):
        return self.applications

    def get_process(self, name):
        raise self.process_error

    def spawn(self, argv):
        self.spawned.append(argv)
        return 4242

    def attach(self, target):
        self.attached.append(target)
        return self.session

    def resume(self, pid):
        self.resumed.append(pid)


def test_start_merges_scripts_into_one_before_resume():
    events = []
    manager = FridaManager(events.append)
    device = _Device()
    manager.device = device

    result = manager.start(
        "com.termux",
        True,
        [("a.js", "send('a');"), ("b.js", "send('b');")],
        "serial",
    )

    assert result["pid"] == 4242
    assert result["loaded"] == ["a.js", "b.js"]
    assert result["failures"] == []
    assert device.resumed == [4242]
    assert len(device.session.created) == 1
    merged = device.session.created[0]
    assert "send('a');" in merged.source
    assert "send('b');" in merged.source
    assert manager.loaded_scripts == ["a.js", "b.js"]
    assert sum(1 for e in events if e.get("kind") == "script_loaded") == 2


def test_attach_merges_scripts_into_one_runtime():
    events = []
    manager = FridaManager(events.append)
    device = _Device()
    device.applications = [
        _Application("com.autonavi.minimap", "高德地图", 40569),
    ]
    manager.device = device

    result = manager.start(
        "com.autonavi.minimap",
        False,
        [("a.js", "send('a');"), ("b.js", "send('b');")],
        "serial",
    )

    assert result["pid"] == 40569
    assert result["loaded"] == ["a.js", "b.js"]
    assert len(device.session.created) == 1
    merged = device.session.created[0]
    assert merged.name == "badger-hooks"
    assert "send('a');" in merged.source
    assert "send('b');" in merged.source
    assert manager.loaded_scripts == ["a.js", "b.js"]
    assert sum(1 for e in events if e.get("kind") == "script_loaded") == 2


def test_second_manual_script_rebuilds_as_single_runtime():
    manager = FridaManager(lambda event: None)
    device = _Device()
    device.applications = [_Application("com.termux", "Termux", 4242)]
    manager.device = device
    manager.start("com.termux", False, [("a.js", "send('a');")], "serial")

    assert len(device.session.created) == 1
    assert device.session.created[0].name == "a.js"

    manager.load_script("b.js", "send('b');")

    assert len(device.session.created) == 2
    assert device.session.created[0].unloaded is True
    merged = device.session.created[1]
    assert merged.name == "badger-hooks"
    assert "send('a');" in merged.source
    assert "send('b');" in merged.source
    assert manager.loaded_scripts == ["a.js", "b.js"]


def test_unload_rebuilds_merged_script_and_keeps_remaining_hooks():
    manager = FridaManager(lambda event: None)
    device = _Device()
    manager.device = device
    manager.start(
        "com.termux",
        True,
        [("a.js", "send('a');"), ("b.js", "send('b');")],
        "serial",
    )

    manager.unload_script("a.js")

    assert manager.loaded_scripts == ["b.js"]
    assert len(device.session.created) == 2
    assert device.session.created[0].unloaded is True
    assert "send('b');" in device.session.created[1].source
    assert "send('a');" not in device.session.created[1].source

    manager.unload_script("b.js")

    assert manager.loaded_scripts == []
    assert device.session.created[1].unloaded is True


def test_detached_event_clears_session_state():
    manager = FridaManager(lambda event: None)
    device = _Device()
    manager.device = device
    manager.start("com.termux", True, [("a.js", "send('a');")], "serial")
    assert manager.attached is True

    manager._on_detached("process-terminated")

    assert manager.attached is False
    assert manager.pid is None
    assert manager.package == ""
    assert manager.loaded_scripts == []


def test_attach_falls_back_to_application_pid_for_localized_name():
    manager = FridaManager(lambda event: None)
    device = _Device()
    device.applications = [
        _Application("com.autonavi.minimap", "高德地图", 40569),
    ]
    manager.device = device

    result = manager.start("com.autonavi.minimap", False, [], "serial")

    assert result["pid"] == 40569
    assert result["mode"] == "attach"
    assert device.attached == [40569]


def test_attach_timeout_suggests_spawn_mode():
    class TimedOutError(Exception):
        pass

    manager = FridaManager(lambda event: None)
    device = _Device()
    device.applications = [_Application("com.termux", "Termux", 4242)]
    device.attach = lambda target: (_ for _ in ()).throw(TimedOutError("timed out"))
    manager.device = device

    try:
        manager.start("com.termux", False, [], "serial")
    except FridaError as exc:
        assert "Spawn 模式" in str(exc)
    else:
        raise AssertionError("expected FridaError")


def test_binary_dex_dump_is_saved_and_deduplicated(tmp_path):
    events = []
    manager = FridaManager(events.append, dump_dir=str(tmp_path))
    payload = b"dex\n035\x00" + b"\x00" * (0x70 - 8)
    message = {
        "type": "send",
        "payload": {
            "type": "dex_dump",
            "name": "../../bad name.dex",
            "size": len(payload),
            "source": "anonymous",
        },
    }

    manager._on_message("dex_dump.js", message, payload)

    event = events[-1]
    assert event["kind"] == "dex_dump"
    assert event["saved"] is True
    assert event["size"] == len(payload)
    saved = event["path"]
    assert os.path.dirname(saved) == str(tmp_path)
    assert os.path.basename(saved) == "bad_name.dex"
    with open(saved, "rb") as handle:
        assert handle.read() == payload

    manager._on_message("dex_dump.js", message, payload)
    duplicate = events[-1]
    assert duplicate["duplicate"] is True
    assert duplicate["path"] == saved
    assert len(os.listdir(tmp_path)) == 1


def test_invalid_dex_dump_is_rejected_without_writing(tmp_path):
    events = []
    manager = FridaManager(events.append, dump_dir=str(tmp_path))
    message = {
        "type": "send",
        "payload": {"type": "dex_dump", "name": "bad.dex", "size": 8},
    }

    manager._on_message("dex_dump.js", message, b"not-a-dex")

    event = events[-1]
    assert event.get("saved") is not True
    assert "error" in event
    assert os.listdir(tmp_path) == []

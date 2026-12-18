import io
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import src.mcp_cli as mcp_cli


class FakeClient:
    def __init__(self):
        self.calls = []

    def dispatch(self, name, arguments):
        self.calls.append((name, arguments))
        return {"ok": True}


def test_repl_shorthand_bad_json_does_not_crash(monkeypatch, capsys):
    client = FakeClient()
    monkeypatch.setattr(sys, "stdin", io.StringIO('system_status {"bad"\nquit\n'))

    def broken_doctor():
        raise ValueError("doctor failed")

    assert mcp_cli._repl(client, broken_doctor, True) == 0
    out = capsys.readouterr().out
    assert "参数错误" in out
    assert client.calls == []

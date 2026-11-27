"""Shared test fixtures."""
import pytest


@pytest.fixture(autouse=True)
def mcp_log_file(tmp_path, monkeypatch):
    """Keep MCP activity logging in the test tmp dir instead of analysis/mcp.log."""
    path = tmp_path / "mcp.log"
    monkeypatch.setenv("BADGER_MCP_LOG", str(path))
    return str(path)

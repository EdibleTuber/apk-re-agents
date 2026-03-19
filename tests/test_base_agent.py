from apk_re.agents.base.base_agent import create_agent_server


def test_create_agent_server_returns_mcp():
    server = create_agent_server("test_agent")
    assert server.name == "test_agent"


def test_agent_server_has_read_file_tool():
    server = create_agent_server("test_agent")
    # FastMCP registers tools internally -- check via the tools dict
    assert "read_file" in server._tool_manager._tools


import os
from unittest.mock import patch, MagicMock, ANY

from pydantic import BaseModel


class _DummySchema(BaseModel):
    x: str = ""


def _make_mock_client(content: str):
    mock_client = MagicMock()
    mock_client.chat.return_value = {"message": {"content": content}}
    return mock_client


@patch("ollama.Client")
def test_call_ollama_default_timeout_is_900(mock_client_class, monkeypatch):
    """When OLLAMA_TIMEOUT is not set, call_ollama uses 900s."""
    monkeypatch.delenv("OLLAMA_TIMEOUT", raising=False)
    mock_client_class.return_value = _make_mock_client('{"x": "y"}')

    from apk_re.agents.base.base_agent import call_ollama
    call_ollama("test prompt", _DummySchema)

    mock_client_class.assert_called_once_with(host=ANY, timeout=900.0)


@patch("ollama.Client")
def test_call_ollama_respects_ollama_timeout_env(mock_client_class, monkeypatch):
    """OLLAMA_TIMEOUT env var overrides the default."""
    monkeypatch.setenv("OLLAMA_TIMEOUT", "1200")
    mock_client_class.return_value = _make_mock_client('{"x": "y"}')

    from apk_re.agents.base.base_agent import call_ollama
    call_ollama("test prompt", _DummySchema)

    mock_client_class.assert_called_once_with(host=ANY, timeout=1200.0)


@patch("ollama.Client")
def test_call_ollama_explicit_timeout_overrides_env(mock_client_class, monkeypatch):
    """Explicit timeout= kwarg takes precedence over OLLAMA_TIMEOUT env var."""
    monkeypatch.setenv("OLLAMA_TIMEOUT", "1200")
    mock_client_class.return_value = _make_mock_client('{"x": "y"}')

    from apk_re.agents.base.base_agent import call_ollama
    call_ollama("test prompt", _DummySchema, timeout=30.0)

    mock_client_class.assert_called_once_with(host=ANY, timeout=30.0)

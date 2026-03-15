# Ollama Integration & Manifest Analyzer Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Add Ollama inference support to the agent framework and build the Manifest Analyzer as the first LLM-powered agent, proving that a 7B model can handle structured extraction with a narrow prompt.

**Architecture:** Each agent container gets an Ollama client via environment variables. The base agent provides a helper for calling Ollama with Pydantic-enforced structured output. The Manifest Analyzer reads AndroidManifest.xml and returns structured findings via a single inference call.

**Tech Stack:** `ollama` Python SDK, `pydantic` for structured output schemas, existing MCP agent framework

---

## Task 1: Update Config Defaults to Match Available Models

**Files:**
- Modify: `src/apk_re/config.py`
- Modify: `tests/test_config.py`

**Step 1: Update the test to match new defaults**

```python
# tests/test_config.py
from apk_re.config import Settings


def test_default_settings():
    settings = Settings()
    assert settings.ollama_host == "http://localhost:11434"
    assert settings.small_model == "qwen2.5-coder:7b"
    assert settings.large_model == "qwen2.5-coder:32b-instruct-q4_K_M"
    assert settings.shared_volume.is_absolute()


def test_settings_from_env(monkeypatch):
    monkeypatch.setenv("OLLAMA_HOST", "http://10.0.0.5:11434")
    monkeypatch.setenv("SMALL_MODEL", "mistral:7b")
    settings = Settings()
    assert settings.ollama_host == "http://10.0.0.5:11434"
    assert settings.small_model == "mistral:7b"
```

**Step 2: Run test to verify it fails**

Run: `.venv/bin/pytest tests/test_config.py -v`
Expected: FAIL on `assert settings.small_model == "qwen2.5-coder:7b"`

**Step 3: Update config.py**

```python
# src/apk_re/config.py
from pathlib import Path
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    ollama_host: str = "http://localhost:11434"
    small_model: str = "qwen2.5-coder:7b"
    large_model: str = "qwen2.5-coder:32b-instruct-q4_K_M"
    shared_volume: Path = Path("/data/apk_re/shared")
    coordinator_port: int = 8000
    agent_base_port: int = 9000
```

**Step 4: Run test to verify it passes**

Run: `.venv/bin/pytest tests/test_config.py -v`
Expected: PASS (2 tests)

**Step 5: Commit**

```bash
git add src/apk_re/config.py tests/test_config.py
git commit -m "fix: update default model names to match available Ollama models"
```

---

## Task 2: Add Ollama Helper to Base Agent

**Files:**
- Modify: `src/apk_re/agents/base/base_agent.py`
- Create: `tests/test_ollama_helper.py`

**Step 1: Write the failing test**

```python
# tests/test_ollama_helper.py
import json
import os
from unittest.mock import MagicMock, patch

from pydantic import BaseModel, Field

from apk_re.agents.base.base_agent import create_agent_server, call_ollama


class MockOutput(BaseModel):
    name: str
    count: int


@patch("apk_re.agents.base.base_agent.ollama.Client")
def test_call_ollama_returns_validated_model(mock_client_cls):
    mock_client = MagicMock()
    mock_client_cls.return_value = mock_client
    mock_client.chat.return_value = {
        "message": {"content": '{"name": "test", "count": 42}'}
    }

    result = call_ollama(
        prompt="Extract data",
        output_schema=MockOutput,
        ollama_host="http://localhost:11434",
        model="qwen2.5-coder:7b",
    )

    assert isinstance(result, MockOutput)
    assert result.name == "test"
    assert result.count == 42

    mock_client.chat.assert_called_once()
    call_kwargs = mock_client.chat.call_args[1]
    assert call_kwargs["model"] == "qwen2.5-coder:7b"
    assert call_kwargs["format"] == MockOutput.model_json_schema()


@patch("apk_re.agents.base.base_agent.ollama.Client")
def test_call_ollama_with_system_prompt(mock_client_cls):
    mock_client = MagicMock()
    mock_client_cls.return_value = mock_client
    mock_client.chat.return_value = {
        "message": {"content": '{"name": "x", "count": 1}'}
    }

    call_ollama(
        prompt="Extract data",
        output_schema=MockOutput,
        system_prompt="You are an analyst.",
        ollama_host="http://localhost:11434",
        model="qwen2.5-coder:7b",
    )

    messages = mock_client.chat.call_args[1]["messages"]
    assert messages[0]["role"] == "system"
    assert messages[0]["content"] == "You are an analyst."
    assert messages[1]["role"] == "user"


@patch("apk_re.agents.base.base_agent.ollama.Client")
def test_call_ollama_raises_on_invalid_json(mock_client_cls):
    mock_client = MagicMock()
    mock_client_cls.return_value = mock_client
    mock_client.chat.return_value = {
        "message": {"content": "not json at all"}
    }

    import pytest
    with pytest.raises(Exception):
        call_ollama(
            prompt="Extract data",
            output_schema=MockOutput,
            ollama_host="http://localhost:11434",
            model="qwen2.5-coder:7b",
        )
```

**Step 2: Run test to verify it fails**

Run: `.venv/bin/pytest tests/test_ollama_helper.py -v`
Expected: FAIL with `ImportError` (call_ollama doesn't exist)

**Step 3: Write implementation**

```python
# src/apk_re/agents/base/base_agent.py
from pathlib import Path
from typing import TypeVar

import ollama
from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)


def call_ollama(
    prompt: str,
    output_schema: type[T],
    ollama_host: str = "http://localhost:11434",
    model: str = "qwen2.5-coder:7b",
    system_prompt: str | None = None,
) -> T:
    """Call Ollama and return a validated Pydantic model.

    Args:
        prompt: The user prompt to send.
        output_schema: Pydantic model class to validate the response against.
        ollama_host: Ollama server URL.
        model: Model name to use.
        system_prompt: Optional system prompt.
    """
    client = ollama.Client(host=ollama_host)

    messages = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    messages.append({"role": "user", "content": prompt})

    response = client.chat(
        model=model,
        messages=messages,
        format=output_schema.model_json_schema(),
    )

    return output_schema.model_validate_json(response["message"]["content"])


def create_agent_server(name: str, host: str = "0.0.0.0", port: int = 8080) -> FastMCP:
    server = FastMCP(name, host=host, port=port)

    @server.tool()
    def read_file(file_path: str, start_line: int = 0, max_lines: int = 200) -> str:
        """Read a file from the shared volume.

        Args:
            file_path: Path to the file (relative to /work or absolute).
            start_line: Line number to start reading from (0-indexed).
            max_lines: Maximum number of lines to return.
        """
        path = Path(file_path)
        if not path.is_absolute():
            path = Path("/work") / path
        if not path.exists():
            return f"Error: file not found: {path}"
        lines = path.read_text().splitlines()
        selected = lines[start_line : start_line + max_lines]
        return "\n".join(selected)

    return server
```

**Step 4: Run test to verify it passes**

Run: `.venv/bin/pytest tests/test_ollama_helper.py -v`
Expected: PASS (3 tests)

**Step 5: Run full suite**

Run: `.venv/bin/pytest -v`
Expected: All tests pass (existing + 3 new)

**Step 6: Commit**

```bash
git add src/apk_re/agents/base/base_agent.py tests/test_ollama_helper.py
git commit -m "feat: add call_ollama helper with Pydantic structured output"
```

---

## Task 3: Manifest Analyzer Agent

**Files:**
- Create: `src/apk_re/agents/manifest_analyzer/__init__.py`
- Create: `src/apk_re/agents/manifest_analyzer/server.py`
- Create: `tests/test_manifest_analyzer.py`

**Step 1: Write the failing tests**

```python
# tests/test_manifest_analyzer.py
import json
from unittest.mock import patch, MagicMock

from apk_re.agents.manifest_analyzer.server import create_manifest_analyzer_server, SYSTEM_PROMPT
from apk_re.schemas import ManifestFindings


def test_manifest_analyzer_has_tools():
    server = create_manifest_analyzer_server()
    tool_names = list(server._tool_manager._tools.keys())
    assert "read_file" in tool_names
    assert "analyze_manifest" in tool_names


def test_system_prompt_exists():
    assert "Android" in SYSTEM_PROMPT
    assert len(SYSTEM_PROMPT) > 50


@patch("apk_re.agents.manifest_analyzer.server.call_ollama")
def test_analyze_manifest_calls_ollama(mock_call_ollama):
    mock_findings = ManifestFindings(
        permissions=[],
        activities=[],
        services=[],
        receivers=[],
    )
    mock_call_ollama.return_value = mock_findings

    server = create_manifest_analyzer_server()
    # Get the analyze_manifest function from the tool manager
    analyze_fn = server._tool_manager._tools["analyze_manifest"].fn

    result = analyze_fn(manifest_path="/work/decompiled/apktool/AndroidManifest.xml")

    mock_call_ollama.assert_called_once()
    call_kwargs = mock_call_ollama.call_args[1]
    assert call_kwargs["output_schema"] == ManifestFindings
    assert "AndroidManifest" in call_kwargs["prompt"] or "manifest" in call_kwargs["prompt"].lower()
```

**Step 2: Run test to verify it fails**

Run: `.venv/bin/pytest tests/test_manifest_analyzer.py -v`
Expected: FAIL with `ImportError`

**Step 3: Write implementation**

```python
# src/apk_re/agents/manifest_analyzer/server.py
import os
from pathlib import Path

from apk_re.agents.base.base_agent import create_agent_server, call_ollama
from apk_re.schemas import ManifestFindings

OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
MODEL_NAME = os.environ.get("MODEL_NAME", "qwen2.5-coder:7b")

SYSTEM_PROMPT = """You are an Android security analyst specializing in manifest analysis.
Given an AndroidManifest.xml file, extract all security-relevant information into structured data.

For each permission:
- Set dangerous=true for permissions in the DANGEROUS category (e.g., READ_CONTACTS, ACCESS_FINE_LOCATION, CAMERA, READ_SMS, CALL_PHONE, RECORD_AUDIO, READ_EXTERNAL_STORAGE, WRITE_EXTERNAL_STORAGE, ACCESS_COARSE_LOCATION, READ_PHONE_STATE, READ_CALENDAR, WRITE_CALENDAR, BODY_SENSORS, SEND_SMS, RECEIVE_SMS, READ_CALL_LOG, WRITE_CALL_LOG, ADD_VOICEMAIL, USE_SIP, PROCESS_OUTGOING_CALLS, ANSWER_PHONE_CALLS, READ_PHONE_NUMBERS, ACCESS_BACKGROUND_LOCATION, ACTIVITY_RECOGNITION, BLUETOOTH_CONNECT, BLUETOOTH_SCAN, NEARBY_WIFI_DEVICES, POST_NOTIFICATIONS, READ_MEDIA_IMAGES, READ_MEDIA_VIDEO, READ_MEDIA_AUDIO)
- Set dangerous=false for NORMAL permissions (e.g., INTERNET, ACCESS_NETWORK_STATE, VIBRATE, WAKE_LOCK)

For each component (activity, service, receiver):
- Set exported=true if android:exported="true" or if it has intent-filters (implicitly exported)
- List all intent-filter actions

Be thorough. Extract every permission and every component."""


def create_manifest_analyzer_server():
    server = create_agent_server("manifest_analyzer")

    @server.tool()
    def analyze_manifest(manifest_path: str) -> str:
        """Analyze an AndroidManifest.xml file and extract security-relevant findings.

        Args:
            manifest_path: Path to AndroidManifest.xml on the shared volume.
        """
        path = Path(manifest_path)
        if not path.is_absolute():
            path = Path("/work") / path
        if not path.exists():
            return f"Error: file not found: {path}"

        manifest_content = path.read_text()

        findings = call_ollama(
            prompt=f"Analyze this AndroidManifest.xml and extract all permissions, activities, services, and receivers:\n\n{manifest_content}",
            output_schema=ManifestFindings,
            ollama_host=OLLAMA_HOST,
            model=MODEL_NAME,
            system_prompt=SYSTEM_PROMPT,
        )

        return findings.model_dump_json(indent=2)

    return server


if __name__ == "__main__":
    server = create_manifest_analyzer_server()
    server.run(transport="sse")
```

```python
# src/apk_re/agents/manifest_analyzer/__init__.py
```

**Step 4: Run test to verify it passes**

Run: `.venv/bin/pytest tests/test_manifest_analyzer.py -v`
Expected: PASS (3 tests)

Note: The third test accesses the tool function directly. If `server._tool_manager._tools["analyze_manifest"].fn` doesn't work, try inspecting the tool manager to find the correct attribute for the callable. The function needs to be called with `manifest_path=` as a keyword argument.

**Step 5: Commit**

```bash
git add src/apk_re/agents/manifest_analyzer/ tests/test_manifest_analyzer.py
git commit -m "feat: add manifest analyzer agent with Ollama-powered analysis"
```

---

## Task 4: Manifest Analyzer Dockerfile

**Files:**
- Create: `src/apk_re/agents/manifest_analyzer/Dockerfile`
- Create: `src/apk_re/agents/manifest_analyzer/requirements.txt`

**Step 1: Create requirements.txt**

```
mcp
ollama
pydantic>=2.0
```

**Step 2: Create Dockerfile**

```dockerfile
# src/apk_re/agents/manifest_analyzer/Dockerfile
FROM python:3.11-slim

WORKDIR /app

# Install Python dependencies
COPY src/apk_re/agents/manifest_analyzer/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the package with correct module structure
COPY src/apk_re/__init__.py ./apk_re/__init__.py
COPY src/apk_re/schemas.py ./apk_re/schemas.py
COPY src/apk_re/agents/__init__.py ./apk_re/agents/__init__.py
COPY src/apk_re/agents/base/__init__.py ./apk_re/agents/base/__init__.py
COPY src/apk_re/agents/base/base_agent.py ./apk_re/agents/base/base_agent.py
COPY src/apk_re/agents/manifest_analyzer/__init__.py ./apk_re/agents/manifest_analyzer/__init__.py
COPY src/apk_re/agents/manifest_analyzer/server.py ./apk_re/agents/manifest_analyzer/server.py

ENV PYTHONPATH=/app

EXPOSE 8080
CMD ["python", "-m", "apk_re.agents.manifest_analyzer.server"]
```

**Step 3: Commit**

```bash
git add src/apk_re/agents/manifest_analyzer/Dockerfile src/apk_re/agents/manifest_analyzer/requirements.txt
git commit -m "feat: add Dockerfile for manifest analyzer agent"
```

---

## Task 5: Wire Manifest Analyzer into Docker Compose and Pipeline

**Files:**
- Modify: `docker-compose.yml`
- Modify: `src/apk_re/coordinator/pipeline.py`

**Step 1: Uncomment and update manifest_analyzer in docker-compose.yml**

Replace the commented-out manifest_analyzer block with:

```yaml
  manifest_analyzer:
    build:
      context: .
      dockerfile: src/apk_re/agents/manifest_analyzer/Dockerfile
    ports:
      - "9001:8080"
    volumes:
      - shared_data:/work
    environment:
      - OLLAMA_HOST=${OLLAMA_HOST:-http://host.docker.internal:11434}
      - MODEL_NAME=${SMALL_MODEL:-qwen2.5-coder:7b}
```

**Step 2: Update pipeline _execute_agent_tools for manifest_analyzer**

Add a case for manifest_analyzer in the `_execute_agent_tools` method:

```python
    async def _execute_agent_tools(
        self, session: ClientSession, agent_name: str, tool_names: list[str], job: JobRequest
    ) -> dict:
        """Execute the appropriate tools for each agent type."""
        if agent_name == "unpacker":
            # Translate coordinator path to agent mount path
            agent_apk_path = job.apk_path.replace(str(self.shared_volume), "/work")
            jadx_result = await session.call_tool("run_jadx", arguments={"apk_path": agent_apk_path})
            apktool_result = await session.call_tool("run_apktool", arguments={"apk_path": agent_apk_path})
            # Extract text from MCP CallToolResult
            jadx_text = jadx_result.content[0].text if jadx_result.content else str(jadx_result)
            apktool_text = apktool_result.content[0].text if apktool_result.content else str(apktool_result)
            return {"jadx": jadx_text, "apktool": apktool_text}
        elif agent_name == "manifest_analyzer":
            manifest_path = "/work/decompiled/apktool/AndroidManifest.xml"
            result = await session.call_tool("analyze_manifest", arguments={"manifest_path": manifest_path})
            result_text = result.content[0].text if result.content else str(result)
            # Parse the JSON string returned by the agent
            try:
                return json.loads(result_text)
            except json.JSONDecodeError:
                return {"raw_output": result_text}
        elif "read_file" in tool_names:
            return {"status": "completed", "agent": agent_name}
        return {}
```

**Step 3: Run full test suite**

Run: `.venv/bin/pytest -v`
Expected: All tests pass

**Step 4: Commit**

```bash
git add docker-compose.yml src/apk_re/coordinator/pipeline.py
git commit -m "feat: wire manifest analyzer into docker-compose and pipeline"
```

---

## Summary

| Task | What it builds | Tests |
|------|---------------|-------|
| 1 | Update config defaults to match available models | 2 (updated) |
| 2 | Ollama helper with Pydantic structured output | 3 |
| 3 | Manifest analyzer agent with LLM-powered analysis | 3 |
| 4 | Manifest analyzer Dockerfile | - |
| 5 | Wire into docker-compose and pipeline | - |

**Total: 5 tasks, 6 new tests**

After these tasks: `docker compose up --build` will start the coordinator, unpacker, and manifest analyzer. Submit a job, the unpacker decompiles the APK, then the manifest analyzer reads AndroidManifest.xml and uses qwen2.5-coder:7b to extract structured findings.

# Phase 2: Agent Fixes Implementation Plan

> **For agentic workers:** REQUIRED: Use superpowers:subagent-driven-development (if subagents available) or superpowers:executing-plans to implement this plan. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix 5 targeted bugs and tuning issues across 6 source files in `apk_re_agents`.

**Architecture:** All changes are isolated to individual agent server files and the coordinator pipeline. No new files, no architectural changes. Each task is independent and can be committed separately.

**Tech Stack:** Python 3.11, FastMCP, Pydantic v2, pytest-asyncio. Tests use `unittest.mock` (patch/MagicMock/AsyncMock). Run tests with `pytest tests/ -v` from the repo root. Install dev deps with `pip install -e ".[dev]"`.

> **Note on pre-existing test failures:** `tests/test_pipeline.py` has 8 pre-existing failures (stale stage-list assertion + async tests that need `pytest-asyncio` installed). When Step 4 of Task 2 says "run `pytest tests/test_pipeline.py -v`", run only the two new tests by name — do not expect the full file to pass. The final full-suite run in Task 5 should also be run with `pytest tests/ -v --ignore=tests/test_pipeline.py` OR after confirming `pytest-asyncio` is installed (`pip install pytest-asyncio`). Pre-existing failures are not regressions introduced by this work.

**Spec:** `docs/superpowers/specs/2026-03-18-phase2-agent-fixes-design.md`

---

## Chunk 1: Reliability Fixes

### Task 1: OLLAMA_TIMEOUT env var

**Files:**
- Modify: `src/apk_re/agents/base/base_agent.py`
- Test: `tests/test_base_agent.py`

- [ ] **Step 1: Write failing tests**

Add to `tests/test_base_agent.py`:

```python
import os
from unittest.mock import patch, MagicMock, ANY

from pydantic import BaseModel


class _DummySchema(BaseModel):
    x: str = ""


def _make_mock_client(content: str):
    mock_client = MagicMock()
    mock_client.chat.return_value = MagicMock(
        message=MagicMock(content=content)
    )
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
```

- [ ] **Step 2: Run tests to confirm they fail**

```bash
cd /home/edible/Projects/apk_re_agents
pytest tests/test_base_agent.py::test_call_ollama_default_timeout_is_900 \
       tests/test_base_agent.py::test_call_ollama_respects_ollama_timeout_env \
       tests/test_base_agent.py::test_call_ollama_explicit_timeout_overrides_env -v
```

Expected: 3 failures (ImportError or assertion failures — `call_ollama` doesn't exist yet or uses 600s).

- [ ] **Step 3: Implement the fix in `base_agent.py`**

Add `import os` at the top of the file (it is not currently imported). Then change the `call_ollama` function signature and body:

```python
# Change the signature — replace timeout: float = 600.0 with:
timeout: float | None = None,

# Change the body — replace:
client = ollama.Client(host=ollama_host, timeout=timeout)

# With:
to = timeout if timeout is not None else float(os.environ.get("OLLAMA_TIMEOUT", "900"))
client = ollama.Client(host=ollama_host, timeout=to)
```

Also update the docstring line that says `default 600s` to:
```
timeout: Per-call timeout in seconds. Defaults to OLLAMA_TIMEOUT env var (default 900s).
```

- [ ] **Step 4: Run tests to confirm they pass**

```bash
pytest tests/test_base_agent.py -v
```

Expected: all pass, including the 3 new tests.

- [ ] **Step 5: Commit**

```bash
git add src/apk_re/agents/base/base_agent.py tests/test_base_agent.py
git commit -m "fix: read OLLAMA_TIMEOUT from env in call_ollama, default 900s"
```

---

### Task 2: class_name normalization in code_deep

**Files:**
- Modify: `src/apk_re/coordinator/pipeline.py` (line ~185)
- Test: `tests/test_pipeline.py`

- [ ] **Step 1: Write failing tests**

Add the following test functions to the existing `tests/test_pipeline.py` file. Do NOT duplicate imports — `json`, `pytest`, `AsyncMock`, `MagicMock`, `Pipeline`, `JobRequest`, and `PipelineStage` are already imported at the top of this file.

```python
@pytest.mark.asyncio
async def test_code_deep_strips_sources_prefix(tmp_path):
    """class_name starting with 'sources.' is stripped before path construction."""
    pipeline = Pipeline(shared_volume=str(tmp_path))

    findings_dir = tmp_path / "findings" / "job1"
    findings_dir.mkdir(parents=True)
    triage_data = {
        "classes": [
            {"class_name": "sources.com.ergatta.Foo", "relevance_score": 0.8,
             "summary": "", "flags": ["network"]}
        ]
    }
    (findings_dir / "code_analyzer.json").write_text(json.dumps(triage_data))

    job = JobRequest(apk_path="/tmp/test.apk", job_id="job1")
    session = MagicMock()
    session.call_tool = AsyncMock(
        return_value=MagicMock(content=[MagicMock(text="{}")])
    )

    await pipeline._execute_agent_tools(
        session, "code_analyzer", ["analyze_class"], job, stage_name="code_deep"
    )

    call_args = session.call_tool.call_args
    file_path = call_args[1]["arguments"]["file_path"]
    assert "sources/sources" not in file_path, "double 'sources/' prefix in path"
    assert file_path.endswith("sources/com/ergatta/Foo.java")


@pytest.mark.asyncio
async def test_code_deep_strips_inner_class_suffix(tmp_path):
    """class_name with '$InnerClass' suffix is stripped to the outer class file."""
    pipeline = Pipeline(shared_volume=str(tmp_path))

    findings_dir = tmp_path / "findings" / "job2"
    findings_dir.mkdir(parents=True)
    triage_data = {
        "classes": [
            {"class_name": "com.ergatta.Foo$Builder", "relevance_score": 0.9,
             "summary": "", "flags": ["auth"]}
        ]
    }
    (findings_dir / "code_analyzer.json").write_text(json.dumps(triage_data))

    job = JobRequest(apk_path="/tmp/test.apk", job_id="job2")
    session = MagicMock()
    session.call_tool = AsyncMock(
        return_value=MagicMock(content=[MagicMock(text="{}")])
    )

    await pipeline._execute_agent_tools(
        session, "code_analyzer", ["analyze_class"], job, stage_name="code_deep"
    )

    call_args = session.call_tool.call_args
    file_path = call_args[1]["arguments"]["file_path"]
    assert "$" not in file_path, "inner class '$' leaked into file path"
    assert file_path.endswith("sources/com/ergatta/Foo.java")
```

- [ ] **Step 2: Run tests to confirm they fail**

```bash
pytest tests/test_pipeline.py::test_code_deep_strips_sources_prefix \
       tests/test_pipeline.py::test_code_deep_strips_inner_class_suffix -v
```

Expected: 2 failures — path contains `sources/sources` or `$Builder`.

- [ ] **Step 3: Implement the fix in `pipeline.py`**

Find this line (around line 185):
```python
class_path = f"{source_dir}/sources/{cls['class_name'].replace('.', '/')}.java"
```

Replace with:
```python
cn = cls['class_name']
if cn.startswith("sources."):
    cn = cn[len("sources."):]
cn = cn.split("$")[0]
class_path = f"{source_dir}/sources/{cn.replace('.', '/')}.java"
```

- [ ] **Step 4: Run tests to confirm they pass**

```bash
pytest tests/test_pipeline.py -v
```

Expected: all pass, including the 2 new tests.

- [ ] **Step 5: Commit**

```bash
git add src/apk_re/coordinator/pipeline.py tests/test_pipeline.py
git commit -m "fix: normalize class_name in code_deep path construction

Strip 'sources.' prefix and '$InnerClass' suffix before building the
file path. The LLM sometimes includes the 'sources/' directory prefix
in the class name, and may hallucinate inner class names for classes
that are stored in the outer class file."
```

---

## Chunk 2: Quality Fixes

### Task 3: Network mapper — PLACEHOLDER blocklist + prompt + MAX_CHARS

**Files:**
- Modify: `src/apk_re/agents/network_mapper/server.py`
- Test: `tests/test_network_mapper.py`

- [ ] **Step 1: Write failing tests**

Add the following test functions to the existing `tests/test_network_mapper.py` file. `SYSTEM_PROMPT`, `ENDPOINT_PATTERN`, and other symbols are already imported at the top of that file. Add only the new imports (`_ENDPOINT_BLOCKLIST`, `MAX_CHARS_PER_FILE`) to the existing import block:

```python
# Add to the existing import from apk_re.agents.network_mapper.server:
from apk_re.agents.network_mapper.server import (
    _ENDPOINT_BLOCKLIST,
    MAX_CHARS_PER_FILE,
)


def test_endpoint_blocklist_catches_placeholder():
    """BASE.URL.PLACEHOLDER must be caught by _ENDPOINT_BLOCKLIST."""
    assert _ENDPOINT_BLOCKLIST.match("BASE.URL.PLACEHOLDER")
    assert _ENDPOINT_BLOCKLIST.match("BASE.URL")
    assert _ENDPOINT_BLOCKLIST.match("base.url.placeholder")  # case-insensitive


def test_endpoint_blocklist_does_not_catch_real_endpoints():
    """Real endpoints must NOT be caught by the blocklist."""
    assert not _ENDPOINT_BLOCKLIST.match("https://api.example.com")
    assert not _ENDPOINT_BLOCKLIST.match("api.example.com")
    assert not _ENDPOINT_BLOCKLIST.match("unknown")


def test_placeholder_would_pass_endpoint_pattern():
    """Confirm BASE.URL passes ENDPOINT_PATTERN (this is the bug the blocklist fixes)."""
    assert ENDPOINT_PATTERN.match("BASE.URL.PLACEHOLDER")


def test_max_chars_per_file_is_16000():
    assert MAX_CHARS_PER_FILE == 16000


def test_system_prompt_discourages_placeholders():
    assert "placeholder" in SYSTEM_PROMPT.lower() or "unknown" in SYSTEM_PROMPT.lower()
```

- [ ] **Step 2: Run tests to confirm they fail**

```bash
pytest tests/test_network_mapper.py::test_endpoint_blocklist_catches_placeholder \
       tests/test_network_mapper.py::test_endpoint_blocklist_does_not_catch_real_endpoints \
       tests/test_network_mapper.py::test_max_chars_per_file_is_16000 \
       tests/test_network_mapper.py::test_system_prompt_discourages_placeholders -v
```

Expected: 4 failures (ImportError on `_ENDPOINT_BLOCKLIST`, wrong `MAX_CHARS_PER_FILE` value, prompt missing the text).

- [ ] **Step 3: Implement all three changes in `network_mapper/server.py`**

**3a.** Add `_ENDPOINT_BLOCKLIST` at module scope, near `ENDPOINT_PATTERN`:

```python
_ENDPOINT_BLOCKLIST = re.compile(
    r'^(BASE\.URL|PLACEHOLDER|BASE_URL|YOUR_|EXAMPLE\.|localhost:0)',
    re.IGNORECASE,
)
```

**3b.** Update the validation loop in `_map_network_impl` (find the existing single-condition loop):

```python
# Replace:
for finding in all_findings:
    if not ENDPOINT_PATTERN.match(finding.endpoint):
        finding.endpoint = "unknown"

# With:
for finding in all_findings:
    if _ENDPOINT_BLOCKLIST.match(finding.endpoint):
        finding.endpoint = "unknown"
    elif not ENDPOINT_PATTERN.match(finding.endpoint):
        finding.endpoint = "unknown"
```

**3c.** Append to `SYSTEM_PROMPT` (add before the closing `"""`):

```
\nIf you cannot identify the specific endpoint, use "unknown" in the endpoint field. Do not use placeholder strings like BASE.URL or similar."""
```

**3d.** Change `MAX_CHARS_PER_FILE`:

```python
# Change:
MAX_CHARS_PER_FILE = 8000
# To:
MAX_CHARS_PER_FILE = 16000
```

- [ ] **Step 4: Run tests to confirm they pass**

```bash
pytest tests/test_network_mapper.py -v
```

Expected: all pass, including the 4 new tests.

- [ ] **Step 5: Commit**

```bash
git add src/apk_re/agents/network_mapper/server.py tests/test_network_mapper.py
git commit -m "fix: network_mapper — blocklist BASE.URL.PLACEHOLDER, raise MAX_CHARS to 16000

Add _ENDPOINT_BLOCKLIST to catch hallucinated placeholder endpoints that
slip past ENDPOINT_PATTERN. Add prompt constraint to discourage them.
Raise MAX_CHARS_PER_FILE 8000->16000 (reduces truncation from 25%->10%
of Ergatta APK files)."
```

---

### Task 4: Raise MAX_CHARS_PER_FILE in code_analyzer and api_extractor

**Files:**
- Modify: `src/apk_re/agents/code_analyzer/server.py`
- Modify: `src/apk_re/agents/api_extractor/server.py`
- Test: `tests/test_code_analyzer.py`, `tests/test_api_extractor.py`

- [ ] **Step 1: Write failing tests**

Add to `tests/test_code_analyzer.py`:
```python
from apk_re.agents.code_analyzer.server import MAX_CHARS_PER_FILE as CODE_MAX_CHARS

def test_max_chars_per_file_is_16000():
    assert CODE_MAX_CHARS == 16000
```

Add to `tests/test_api_extractor.py`:
```python
from apk_re.agents.api_extractor.server import MAX_CHARS_PER_FILE as API_MAX_CHARS

def test_max_chars_per_file_is_16000():
    assert API_MAX_CHARS == 16000
```

- [ ] **Step 2: Run tests to confirm they fail**

```bash
pytest tests/test_code_analyzer.py::test_max_chars_per_file_is_16000 \
       tests/test_api_extractor.py::test_max_chars_per_file_is_16000 -v
```

Expected: 2 failures — both constants are currently 8000.

- [ ] **Step 3: Update the constants**

In `src/apk_re/agents/code_analyzer/server.py`:
```python
# Change:
MAX_CHARS_PER_FILE = 8000
# To:
MAX_CHARS_PER_FILE = 16000
```

In `src/apk_re/agents/api_extractor/server.py`:
```python
# Change:
MAX_CHARS_PER_FILE = 8000
# To:
MAX_CHARS_PER_FILE = 16000
```

- [ ] **Step 4: Run tests to confirm they pass**

> **Note:** `tests/test_code_analyzer.py` has pre-existing failures related to `TRIAGE_BATCH_SIZE` (changed from 5→1 in a prior commit, but tests still assert 5). Run only the new tests by name:

```bash
pytest tests/test_code_analyzer.py::test_max_chars_per_file_is_16000 \
       tests/test_api_extractor.py::test_max_chars_per_file_is_16000 -v
```

Expected: 2 pass.

- [ ] **Step 5: Commit**

```bash
git add src/apk_re/agents/code_analyzer/server.py \
        src/apk_re/agents/api_extractor/server.py \
        tests/test_code_analyzer.py \
        tests/test_api_extractor.py
git commit -m "fix: raise MAX_CHARS_PER_FILE 8000->16000 in code_analyzer and api_extractor

Based on file size distribution of Ergatta APK (36578 files): current
8000-char limit truncates 25% of files. 16000 reduces truncation to ~10%.
Coupled with OLLAMA_TIMEOUT raise from Task 1."
```

---

### Task 5: Report synthesizer hallucination constraint

**Files:**
- Modify: `src/apk_re/agents/report_synthesizer/server.py`
- Test: `tests/test_report_synthesizer.py`

- [ ] **Step 1: Write failing test**

Add to `tests/test_report_synthesizer.py`:

```python
from apk_re.agents.report_synthesizer.server import SYSTEM_PROMPT

def test_system_prompt_has_grounding_constraint():
    """SYSTEM_PROMPT must instruct the model not to hallucinate."""
    assert "Only report findings explicitly present" in SYSTEM_PROMPT
```

- [ ] **Step 2: Run test to confirm it fails**

```bash
pytest tests/test_report_synthesizer.py::test_system_prompt_has_grounding_constraint -v
```

Expected: FAIL — the constraint text is not in the current prompt.

- [ ] **Step 3: Add the grounding constraint to `SYSTEM_PROMPT`**

Find the end of `SYSTEM_PROMPT` in `report_synthesizer/server.py`. The current last line before the closing `"""` is:
```
Prioritize findings by severity. Flag anything that could be exploited."""
```

Change it to:
```
Prioritize findings by severity. Flag anything that could be exploited.

Only report findings explicitly present in the data above. Do not infer, speculate, or add findings not supported by the provided input."""
```

- [ ] **Step 4: Run test to confirm it passes**

```bash
pytest tests/test_report_synthesizer.py -v
```

Expected: all pass.

- [ ] **Step 5: Run the full test suite to confirm no new regressions**

```bash
pytest tests/ -v --ignore=tests/test_pipeline.py
```

Expected: all tests pass except pre-existing `TRIAGE_BATCH_SIZE` failures in `test_code_analyzer.py` (3 tests). All newly-added tests from Tasks 1–5 should pass. No new regressions.

- [ ] **Step 6: Commit**

```bash
git add src/apk_re/agents/report_synthesizer/server.py tests/test_report_synthesizer.py
git commit -m "fix: add grounding constraint to report_synthesizer SYSTEM_PROMPT

Prevents the LLM from adding plausible-sounding findings not present
in the actual agent output."
```

# Phase 2: Agent Fixes — Design Spec

**Date:** 2026-03-18
**Project:** `apk_re_agents`
**Scope:** Bug fixes and tuning across 6 files; no architectural changes.

---

## 1. OLLAMA_TIMEOUT — `base_agent.py`

**Problem:** `call_ollama` hardcodes `timeout=600.0`. The logs confirm at least 2 triage calls exceeded this (file 14 timed out twice). Dense decompiled files with raised `MAX_CHARS_PER_FILE` will need even more time.

**Fix:** Read timeout from `OLLAMA_TIMEOUT` env var; default 900s.

```python
# Add at top of file (not currently imported):
import os

# in call_ollama signature — change default from 600.0 to None:
timeout: float | None = None,

# in body — replace hardcoded client construction:
to = timeout if timeout is not None else float(os.environ.get("OLLAMA_TIMEOUT", "900"))
client = ollama.Client(host=ollama_host, timeout=to)
```

Also update the docstring: change `default 600s` → `default 900s (override with OLLAMA_TIMEOUT env var)`.

**File:** `src/apk_re/agents/base/base_agent.py`
**Impact:** All agents that call `call_ollama` without an explicit `timeout` pick this up automatically (all of them). Operators can override per-deployment via `OLLAMA_TIMEOUT=1200` in `.env`.

---

## 2. class_name Normalization — `pipeline.py`

**Problem:** `code_deep` stage constructs the file path from the LLM-returned `class_name`. Two observed failure modes:

1. **`sources.` prefix**: The LLM sees `--- sources/com/ergatta/Foo.java ---` and sometimes returns `sources.com.ergatta.Foo` instead of `com.ergatta.Foo`. Path becomes `.../sources/sources/com/ergatta/Foo.java` — not found.
2. **`$` inner class suffix**: The LLM may hallucinate `com.ergatta.Foo$Builder` for a class that has inner classes. All `$`-named files in JADX output are library files filtered before triage, so no actual `$` file will be present. Path fails to resolve.

When the path is wrong, `_analyze_class_impl` returns `"Error: file not found: ..."` (a plain string, not JSON), which pipeline.py stores as `{"raw_output": "Error: ..."}` — silent data loss in the deep analysis results.

**Fix:** Normalize `class_name` before building the path in `pipeline.py:185`:

```python
cn = cls['class_name']
if cn.startswith("sources."):
    cn = cn[len("sources."):]
cn = cn.split("$")[0]
class_path = f"{source_dir}/sources/{cn.replace('.', '/')}.java"
```

**File:** `src/apk_re/coordinator/pipeline.py` (line ~185)

---

## 3. BASE.URL.PLACEHOLDER — `network_mapper/server.py`

**Problem:** When the LLM cannot resolve a base URL it synthesizes `BASE.URL.PLACEHOLDER` as the endpoint value. This string passes `ENDPOINT_PATTERN` because `BASE.URL` matches the hostname regex `[a-z0-9][-a-z0-9]*\.[a-z]{2,}` with `re.IGNORECASE`. It then appears in the report as a real-looking endpoint.

**Fix:** Two layers:

**Layer 1 — Prompt addition** (prevents the hallucination):
Append to `SYSTEM_PROMPT`:
> `If you cannot identify the specific endpoint, use "unknown" in the endpoint field. Do not use placeholder strings like BASE.URL or similar.`

**Layer 2 — Post-LLM normalization** (safety net):
Add `_ENDPOINT_BLOCKLIST` at **module scope** alongside `ENDPOINT_PATTERN` (not as a local variable):

```python
# Add near ENDPOINT_PATTERN at module level:
_ENDPOINT_BLOCKLIST = re.compile(
    r'^(BASE\.URL|PLACEHOLDER|BASE_URL|YOUR_|EXAMPLE\.|localhost:0)',
    re.IGNORECASE
)
```

Then update the validation loop in `_map_network_impl` (currently a single-condition loop):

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

**File:** `src/apk_re/agents/network_mapper/server.py`

---

## 4. MAX_CHARS_PER_FILE — three agents

**Problem:** Current limit of 8,000 chars truncates ~25% of files in the Ergatta APK (36,578 files; p75 = 8,142 chars). Dense decompiled Java method bodies are cut mid-logic, reducing LLM analysis quality.

**Fix:** Raise to 16,000 chars. This cuts truncation to ~10% (p90 = 16,850 chars). The remaining 10% are large generated/synthetic files (Glide, DataBinding, etc.) where truncation has less impact.

**Files and constants to change:**

| File | Constant | Old | New |
|------|----------|-----|-----|
| `code_analyzer/server.py` | `MAX_CHARS_PER_FILE` | 8000 | 16000 |
| `network_mapper/server.py` | `MAX_CHARS_PER_FILE` | 8000 | 16000 |
| `api_extractor/server.py` | `MAX_CHARS_PER_FILE` | 8000 | 16000 |

**Note:** This is coupled with the timeout increase (fix 1). Larger context = longer LLM calls. 900s gives comfortable headroom for 16K-char files at ~10–15 tok/s on the P40.

---

## 5. Report Hallucination Constraint — `report_synthesizer/server.py`

**Problem:** The current `SYSTEM_PROMPT` instructs the model to "Be concise but thorough" with no grounding constraint. The model may add plausible-sounding findings not present in the actual agent output.

**Fix:** Append to end of `SYSTEM_PROMPT`:

> `Only report findings explicitly present in the data above. Do not infer, speculate, or add findings not supported by the provided input.`

**File:** `src/apk_re/agents/report_synthesizer/server.py`

---

## Files Changed

| File | Change |
|------|--------|
| `src/apk_re/agents/base/base_agent.py` | `OLLAMA_TIMEOUT` env var, default 900s |
| `src/apk_re/coordinator/pipeline.py` | class_name normalization (sources. prefix + $ suffix) |
| `src/apk_re/agents/network_mapper/server.py` | PLACEHOLDER blocklist + prompt fix + MAX_CHARS_PER_FILE 16000 |
| `src/apk_re/agents/code_analyzer/server.py` | MAX_CHARS_PER_FILE 16000 |
| `src/apk_re/agents/api_extractor/server.py` | MAX_CHARS_PER_FILE 16000 |
| `src/apk_re/agents/report_synthesizer/server.py` | anti-hallucination prompt constraint |

---

## Out of Scope

- `api_extractor` coverage gaps (`/workout_results` etc.) — root cause not yet confirmed; deferred
- `network_mapper` missing Braze/Firebase — by-design SDK filter; needs dedicated pass, deferred
- Dynamic analysis buddy agent — deferred to future planning session

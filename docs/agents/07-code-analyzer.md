# Code Analyzer Agent

**File**: `src/apk_re/agents/code_analyzer/server.py`

---

## Purpose

The code analyzer performs two-pass security analysis of decompiled Java classes. The first pass (triage) scores every security-relevant class for risk level. The second pass (deep analysis) performs thorough per-class security analysis on only the highest-scoring classes. This two-stage design avoids wasting LLM calls on low-relevance code while ensuring that critical classes receive detailed attention.

MobSF-flagged class paths can be injected into the triage system prompt to steer the model's attention toward files that MobSF's rule-based engine has already identified as dangerous.

---

## Pipeline Position

- **Stage 4 (`code_triage`)**: Runs `triage_classes`, writes `code_analyzer.json`
- **Stage 5 (`code_deep`)**: Reads `code_analyzer.json`, calls `analyze_class` for each class with `relevance_score >= 0.6`, writes `code_analyzer_deep.json`
- **Depends on**: `unpacker` (jadx source), `mobsf_analyzer` (optional context via `mobsf_code_context.txt`)
- **Depended on by**: `report_synthesizer` (reads `code_analyzer.json`)

Note: `code_analyzer_deep.json` is written but the current `report_synthesizer` only reads `code_analyzer.json` (the triage results). The deep analysis file is available for future use.

---

## MCP Tools Exposed

### `triage_classes(source_dir: str, mobsf_context_path: str = "") -> str`

Triage decompiled Java classes by security relevance.

Pre-filters files using regex for security-relevant keywords, then sends matching files to the LLM in batches of 5 for scoring.

- `source_dir`: Path to the decompiled source directory.
- `mobsf_context_path`: Optional path to MobSF code context snippet file.

Returns a JSON object with a `classes` array of `CodeAnalysisSummary` objects.

### `analyze_class(file_path: str) -> str`

Perform deep security analysis on a single Java class file.

- `file_path`: Path to the Java file to analyze.

Returns a JSON object serializing a `CodeAnalysisSummary` with detailed findings.

---

## How It Works

### Triage Pass

#### Step 1 — Find Relevant Files

```python
SECURITY_KEYWORDS = re.compile(
    r'(?:crypto|cipher|key|secret|password|token|auth|ssl|tls|certificate|'
    r'network|socket|http|database|sqlite|sharedpreferences|file|storage|'
    r'permission|intent|broadcast|content.?provider|webview|javascript)',
    re.IGNORECASE,
)

def _find_relevant_files(source_dir: Path) -> list[Path]:
    for java_file in source_dir.rglob("*.java"):
        if is_library_path(str(java_file)):
            continue
        if java_file.stat().st_size > MAX_FILE_SIZE:
            continue
        content = java_file.read_text(errors="ignore")
        matches = SECURITY_KEYWORDS.findall(content)
        if matches:
            relevant.append((len(matches), java_file))
    relevant.sort(key=lambda x: x[0], reverse=True)
    return [path for _, path in relevant[:MAX_FILES]]
```

Files are sorted by keyword match count (density) and capped at 75. This is a higher cap than `network_mapper` (40) because code analysis needs broader coverage to catch all security-relevant classes.

#### Step 2 — Inject MobSF Context

```python
effective_system_prompt = TRIAGE_PROMPT
if mobsf_context_path:
    ctx_path = Path(mobsf_context_path)
    if ctx_path.exists():
        mobsf_context = ctx_path.read_text().strip()
        if mobsf_context:
            effective_system_prompt = mobsf_context + "\n\n" + TRIAGE_PROMPT
```

If `mobsf_code_context.txt` exists, its content (a list of MobSF-flagged files and violation titles) is prepended to the triage system prompt. This primes the LLM to assign higher scores to classes that MobSF already flagged.

#### Step 3 — Batch LLM Triage

Files are sent to the LLM in batches of `TRIAGE_BATCH_SIZE` (5):

```python
for i in range(0, len(relevant_files), TRIAGE_BATCH_SIZE):
    batch = relevant_files[i:i + TRIAGE_BATCH_SIZE]
    file_sections = []
    for f in batch:
        content = f.read_text(errors="ignore")
        if len(content) > MAX_CHARS_PER_FILE:
            content = content[:MAX_CHARS_PER_FILE] + "\n... (truncated)"
        file_sections.append(f"--- {f.relative_to(path)} ---\n{content}")

    prompt = (
        "Triage the following decompiled Java classes for security relevance. "
        "Score each class and provide a summary and flags:\n\n"
        + "\n\n".join(file_sections)
    )
    result = call_ollama(
        prompt=prompt,
        output_schema=TriageResult,
        ollama_host=OLLAMA_HOST,
        model=MODEL_NAME,
        system_prompt=effective_system_prompt,
    )
    all_classes.extend(result.classes)
```

The triage system prompt instructs the model to score each class 0.0–1.0:

```
- 0.0-0.3: Benign (UI layouts, adapters, generated code)
- 0.3-0.6: Moderate (data models, utilities with some security surface)
- 0.6-0.8: Significant (network clients, auth handlers, data storage)
- 0.8-1.0: Critical (crypto implementations, certificate handling, secret management)
```

Scores MUST be decimal values (0.3, 0.65, 0.9) — not percentages or integers. Each class must also have at least one flag from: `network`, `crypto`, `storage`, `auth`, `webview`, `ipc`.

#### Step 4 — Post-Processing and Validation

```python
for cls in all_classes:
    # Normalize percentage scores (LLM sometimes returns 30, 65, 90 instead of 0.3, 0.65, 0.9)
    if cls.relevance_score > 1.0:
        cls.relevance_score = min(cls.relevance_score / 100.0, 1.0)

    # Assign flag fallback if LLM returned empty flags
    if not cls.flags:
        matching_files = [f for f in relevant_files if cls.class_name.replace(".", "/") in str(f)]
        if matching_files:
            content = matching_files[0].read_text(errors="ignore")
            if any(kw in content for kw in ("Http", "Socket", "Url", "Retrofit", "OkHttp", "Volley")):
                cls.flags = ["network"]
            elif any(kw in content for kw in ("Cipher", "KeyStore", "MessageDigest", "SecretKey")):
                cls.flags = ["crypto"]
            elif any(kw in content for kw in ("SharedPreferences", "SQLite", "ContentProvider", "Room")):
                cls.flags = ["storage"]
            elif any(kw in content for kw in ("login", "token", "password", "auth", "credential", "session")):
                cls.flags = ["auth"]
            else:
                cls.flags = ["other"]
        else:
            cls.flags = ["other"]
```

Two corrections are applied:

1. **Score normalization**: If the model returns a score > 1.0 (i.e., it used a 0–100 scale instead of 0–1), the score is divided by 100 and clamped to 1.0.
2. **Flag fallback**: If the model returned an empty `flags` list, the file content is re-read and checked for specific keywords to assign one flag heuristically. If no keywords match, `["other"]` is assigned.

### Deep Analysis Pass

The coordinator reads `code_analyzer.json` and for each class with `relevance_score >= 0.6`, constructs the file path and calls `analyze_class`:

```python
for cls in classes:
    if cls.get("relevance_score", 0) >= 0.6:
        class_path = f"{source_dir}/sources/{cls['class_name'].replace('.', '/')}.java"
        result = await session.call_tool("analyze_class", arguments={"file_path": class_path})
```

The `analyze_class` tool reads the file and sends it to the LLM with a deeper analysis prompt:

```python
def _analyze_class_impl(file_path: str) -> str:
    content = path.read_text(errors="ignore")
    prompt = (
        f"Perform a deep security analysis on this Java class:\n\n"
        f"--- {path.name} ---\n{content}"
    )
    result = call_ollama(
        prompt=prompt,
        output_schema=CodeAnalysisSummary,
        ollama_host=OLLAMA_HOST,
        model=MODEL_NAME,
        system_prompt=ANALYSIS_PROMPT,
    )
    return result.model_dump_json(indent=2)
```

The deep analysis prompt asks the model to:
- Identify specific vulnerabilities (insecure crypto, hardcoded secrets, SQL injection)
- Note security-relevant patterns (cert pinning, encryption, auth flows)
- Flag anti-patterns or risky behaviors
- Assess overall security posture

The result is the same `CodeAnalysisSummary` schema but with a more detailed `summary` field.

---

## The `sent_classes` Filter — Why It Was Removed

### What the Filter Did

An earlier version of `_triage_classes_impl` built a set of class names derived from the file paths that were actually sent to the LLM:

```python
sent_classes: set[str] = set()
for f in batch:
    rel = str(f.relative_to(path))
    class_name = rel.replace("/", ".").replace(".java", "")
    if class_name.startswith("sources."):
        class_name = class_name[len("sources."):]
    sent_classes.add(class_name)
```

After the LLM responded, any result whose `class_name` was not in `sent_classes` was silently dropped:

```python
for cls in result.classes:
    if cls.class_name not in sent_classes:
        continue
    all_classes.append(cls)
```

### Why It Was Intended

The filter was designed to prevent the LLM from hallucinating class names that were not in the batch it was shown. If the model invented a class name like `com.example.app.SomeNonexistentClass`, that result would be dropped rather than cascading into the deep analysis stage and causing a "file not found" error.

### Why It Failed in Practice

The filter worked correctly for well-known library classes (e.g., `it.unimi.dsi.fastutil.something.SomeClass` or `android.support.v4.media.SomeClass`) because the model returned names that exactly matched the path-derived format.

However, for first-party app classes like `com.ergatta.seaborn.*`, the filter rejected virtually all results. The root cause is a format mismatch: jadx's output directory structure under `/work/decompiled/jadx/sources/` produces paths like:

```
sources/com/ergatta/seaborn/SomeClass.java
```

which the path-derivation logic strips to:

```
com.ergatta.seaborn.SomeClass
```

But the LLM was returning names in a slightly different format — possibly with different capitalization, extra package segments, or inner class notation (e.g., `SomeClass$Builder`). The exact mismatch varied by class and model run, but the effect was consistent: nearly all first-party class results were dropped, leaving only library classes in the triage output.

This inverted the intended behavior: the filter was supposed to remove hallucinated names but instead it removed real app classes, which are precisely what the pipeline needs to analyze.

### What Was Removed

The entire `sent_classes` construction and the `if cls.class_name not in sent_classes: continue` guard were deleted. No replacement filter was added.

### What the Flow Looks Like Now

All LLM results from each batch pass through to the score normalization and flag fallback logic. The deep analysis stage in the coordinator then filters to `relevance_score >= 0.6` before calling `analyze_class`. If a class name in those results is slightly malformed or hallucinated, `analyze_class` will fail to find the file at the constructed path and log an error — the coordinator catches this and continues.

### What the Risk Is

The LLM could hallucinate a class name that does not exist in the decompiled source tree. When the deep analysis stage tries to open the file at the constructed path, it will not exist and `analyze_class` will return an error string (`"Error: file not found: /work/decompiled/jadx/sources/..."`) rather than a security analysis. That error ends up in `code_analyzer_deep.json` but does not affect the triage output in `code_analyzer.json` or the final report. The failure is contained and non-cascading, which is acceptable.

---

## Input / Output

**Input**:
- `source_dir`: `/work/decompiled/jadx`
- `mobsf_context_path`: path to `mobsf_code_context.txt` if it exists, else `""`
- For deep analysis: class file paths constructed from `code_analyzer.json`

**Output**:

`findings/<job_id>/code_analyzer.json` (triage):
```json
{
  "classes": [
    {
      "class_name": "com.example.app.network.ApiClient",
      "relevance_score": 0.85,
      "summary": "Manages Retrofit HTTP client with configurable base URL and auth interceptor",
      "flags": ["network", "auth"]
    },
    {
      "class_name": "com.example.app.crypto.KeyManager",
      "relevance_score": 0.9,
      "summary": "Handles AES key generation and secure storage in Android Keystore",
      "flags": ["crypto"]
    }
  ]
}
```

`findings/<job_id>/code_analyzer_deep.json`:
```json
{
  "deep_analysis": [
    {
      "class_name": "com.example.app.network.ApiClient",
      "relevance_score": 0.85,
      "summary": "ApiClient uses OkHttp with a custom Interceptor that adds Authorization headers. No certificate pinning is configured. Base URL is loaded from BuildConfig.API_BASE_URL, which should be inspected for environment-specific values...",
      "flags": ["network", "auth"]
    }
  ]
}
```

---

## Key Constants

| Constant | Value | Notes |
|---|---|---|
| `MAX_FILES` | 75 | Max files selected by keyword density for triage |
| `MAX_FILE_SIZE` | 500 KB | Files larger than this are skipped |
| `MAX_CHARS_PER_FILE` | 8000 | Files truncated to this before LLM call |
| `TRIAGE_BATCH_SIZE` | 5 | Number of files per LLM triage call |
| Deep analysis threshold | `>= 0.6` | `relevance_score` cutoff for `analyze_class` calls |
| Model | `qwen2.5-coder:7b` | Overridden by `MODEL_NAME` env var |
| LLM timeout | 600 seconds | Per call |

---

## Known Issues / Limitations

- With 75 files and a batch size of 5, triage requires 15 LLM calls. At 60+ seconds per call for a 7B model, total triage time can exceed 15 minutes. This is expected and the coordinator's `sse_read_timeout=3600` accommodates it.
- Score normalization only handles the case where the model returns integer percentages (> 1.0). It does not handle other invalid score formats (negative numbers, NaN, strings).
- The flag fallback reads file content again after the LLM has already read it during triage. This is a minor inefficiency but avoids caching complexity.
- The deep analysis stage constructs file paths as `{source_dir}/sources/{class_name.replace('.', '/')}.java`. This assumes jadx places all source files under a `sources/` subdirectory, which is its current default. If the jadx output structure changes, path construction will fail silently with "file not found" errors.
- Batch failures (the entire `call_ollama` call raising an exception) cause the whole batch's files to be unscored. There is no per-file retry within a batch.

# Round 3: Chunked Extraction & Hybrid Regex+LLM

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Fix the pipeline's biggest blind spot — the API extractor finds 1/85 endpoints — by switching to regex-first extraction with chunked LLM enrichment. Apply the same chunking fix to network mapper and code analyzer triage.

**Architecture:** Regex does the deterministic work (extracting `@GET("path")` annotations, finding base URLs). LLM handles the ambiguous parts (classifying security relevance, extracting request/response schemas) in small batches the model can actually process.

**Design principle:** The original architecture called for "narrow prompts and structured output" with "one inference call per tool invocation." We drifted by concatenating 20-30 files into single prompts. This plan restores the original intent.

---

## Ground Truth Comparison (why this matters)

Manually reverse-engineering ergatta.apk found:
- **52 Retrofit interfaces** with **85+ annotated endpoints** (`@GET`, `@POST`, etc.)
- **6 domains**: api.ergatta.com, appupdates.ergatta.com, sdk.iad-05.braze.com, firebaselogging-pa.googleapis.com, images.ergatta.com, api.ipdata.co
- Base URL uses a runtime placeholder pattern (`BASE.URL.PLACEHOLDER` → replaced by OkHttp interceptor)
- Full REST API at api.ergatta.com with ~40+ endpoints

The pipeline found:
- **1 gRPC endpoint** from an embedded SDK (not even the app's own API)
- **2 method call strings** instead of actual URLs
- **1 irrelevant class** from the iFit SDK

Root cause: dumping 200K chars of code into a single LLM call.

---

## Task 1: API Extractor — Regex-First Endpoint Extraction

**Problem:** Sends 25 files × 8000 chars = 200K chars in one LLM call. Model returns 1 result. Meanwhile, `@GET("users/{id}")` is trivially extractable with regex.

**Files:**
- Modify: `src/apk_re/agents/api_extractor/server.py`
- Test: `tests/test_api_extractor.py`

### Phase 1: Regex extraction (new, replaces the single-LLM-call approach)

Add a regex-based pre-extraction step that pulls Retrofit annotations directly:

```python
RETROFIT_ANNOTATION = re.compile(
    r'@(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|HTTP)\s*\(\s*["\']([^"\']+)["\']\s*\)'
)

def _extract_retrofit_endpoints(source_dir: Path) -> list[dict]:
    """Extract endpoint paths directly from Retrofit annotations using regex."""
    endpoints = []
    for java_file in source_dir.rglob("*.java"):
        if is_library_path(str(java_file)):
            continue
        if java_file.stat().st_size > MAX_FILE_SIZE:
            continue
        try:
            content = java_file.read_text(errors="ignore")
        except OSError:
            continue
        # Only process files that import retrofit2
        if "retrofit2" not in content:
            continue
        try:
            rel_path = str(java_file.relative_to(source_dir))
        except ValueError:
            rel_path = str(java_file)
        source_class = rel_path.replace("/", ".").replace(".java", "")
        if source_class.startswith("sources."):
            source_class = source_class[len("sources."):]

        for match in RETROFIT_ANNOTATION.finditer(content):
            method = match.group(1)
            path = match.group(2)
            endpoints.append({
                "method": method,
                "path": path,
                "source_class": source_class,
            })
    return endpoints
```

### Phase 2: Base URL discovery (new)

Add regex search for base URL configuration:

```python
BASE_URL_PATTERNS = re.compile(
    r'(?:baseUrl|BASE_URL|base_url|api_url|API_URL|server_url)\s*[=(]\s*["\']([^"\']+)["\']'
    r'|new\s+Retrofit\.Builder\(\)\s*\.baseUrl\s*\(\s*["\']?([^"\')\s]+)'
)

URL_LITERAL = re.compile(r'https?://[a-zA-Z0-9][-a-zA-Z0-9.]*\.[a-zA-Z]{2,}')

def _find_base_urls(source_dir: Path) -> list[str]:
    """Find base URL configurations in the codebase."""
    urls = set()
    for java_file in source_dir.rglob("*.java"):
        if is_library_path(str(java_file)):
            continue
        if java_file.stat().st_size > MAX_FILE_SIZE:
            continue
        try:
            content = java_file.read_text(errors="ignore")
        except OSError:
            continue
        # Look for baseUrl patterns
        for match in BASE_URL_PATTERNS.finditer(content):
            url = match.group(1) or match.group(2)
            if url:
                urls.add(url)
        # Look for URL string literals near Retrofit/API context
        if any(kw in content for kw in ("baseUrl", "BASE_URL", "Retrofit.Builder", "api_url")):
            for match in URL_LITERAL.finditer(content):
                urls.add(match.group(0))
    return list(urls)
```

### Phase 3: Chunked LLM enrichment (replaces the single massive call)

For files with Retrofit annotations, send them to the LLM **one at a time** to extract request/response field schemas:

```python
ENRICHMENT_PROMPT = """You are an Android API analyst. Given a single Retrofit interface definition, extract the request and response field schemas for each endpoint.

For each endpoint method:
- request_fields: parameter names and types from @Body, @Query, @Field, @Part annotations
- response_fields: field names and types from the return type (if visible)

Only extract what is explicitly visible in the code. Do NOT fabricate fields."""

BATCH_SIZE = 1  # One file per LLM call — narrow prompt, reliable output

def _enrich_with_llm(source_dir: Path, files_with_endpoints: list[Path]) -> dict[str, dict]:
    """Send individual files to LLM for request/response schema extraction."""
    enrichments = {}
    for f in files_with_endpoints:
        try:
            content = f.read_text(errors="ignore")
        except OSError:
            continue
        if len(content) > MAX_CHARS_PER_FILE:
            content = content[:MAX_CHARS_PER_FILE] + "\n... (truncated)"
        try:
            rel = str(f.relative_to(source_dir))
        except ValueError:
            rel = str(f)
        prompt = f"Extract request/response schemas from this Retrofit interface:\n\n--- {rel} ---\n{content}"
        result = call_ollama(
            prompt=prompt,
            output_schema=FileEndpointSchemas,  # new schema — see below
            ollama_host=OLLAMA_HOST,
            model=MODEL_NAME,
            system_prompt=ENRICHMENT_PROMPT,
        )
        enrichments[rel] = result
    return enrichments
```

### Phase 4: Combine regex + LLM results

The `extract_apis` tool now:
1. Calls `_extract_retrofit_endpoints()` — gets all 85+ endpoint paths deterministically
2. Calls `_find_base_urls()` — finds base URL config and placeholders
3. Calls `_enrich_with_llm()` — sends files one-at-a-time for schema extraction
4. Merges regex-extracted paths with LLM-extracted schemas
5. Returns complete `ApiAnalysisResult`

### New Pydantic schema for enrichment

```python
class EndpointSchema(BaseModel):
    method_name: str = ""  # Java method name (e.g., "registerNewDevice")
    request_fields: dict[str, str] = Field(default_factory=dict)  # field_name -> type
    response_fields: dict[str, str] = Field(default_factory=dict)

class FileEndpointSchemas(BaseModel):
    endpoints: list[EndpointSchema] = Field(default_factory=list)
```

### What to keep from existing code

- `NON_API_URL_PATTERNS` post-filter — still useful for filtering doc/repo URLs
- `is_library_path` filtering — still needed
- `MAX_FILE_SIZE` — still needed

### What to remove

- The single massive `_find_relevant_files()` + concatenate-all-files approach
- `API_KEYWORDS` regex (replaced by `RETROFIT_ANNOTATION` + `retrofit2` import check)
- `MAX_FILES = 25` limit (regex handles all files, LLM gets them one at a time)

### Tests

- Test regex extraction against sample Retrofit interface (use BaseRudderApi.java pattern)
- Test base URL discovery against `Retrofit.Builder().baseUrl(...)` pattern
- Test that library paths are still filtered
- Test that non-Retrofit files (OkHttp direct, Volley, HttpURLConnection) are still caught by a fallback path

### Fallback for non-Retrofit APIs

Keep a simplified version of the keyword scan for files that use OkHttp/Volley/HttpURLConnection directly (not all apps use Retrofit). Process these with per-file LLM calls too:

```python
NON_RETROFIT_KEYWORDS = re.compile(
    r'(?:Request\.Builder|HttpURLConnection|\.newCall|Volley\.|'
    r'JsonObjectRequest|StringRequest|GraphQL)',
    re.IGNORECASE
)
```

These get sent one-at-a-time to the LLM with the existing `SYSTEM_PROMPT`.

---

## Task 2: Network Mapper — Chunked LLM Calls

**Problem:** Sends 20 files in one LLM call. Model returns method calls instead of URLs.

**Files:**
- Modify: `src/apk_re/agents/network_mapper/server.py`
- Test: `tests/test_network_mapper.py`

### Fix: Process files individually

Replace the single-call approach with per-file LLM calls:

```python
BATCH_SIZE = 1  # One file per LLM call

def map_network(source_dir: str) -> str:
    # ... pre-filter stays the same ...
    relevant_files = _find_relevant_files(path)

    all_findings = []
    for f in relevant_files:
        try:
            content = f.read_text(errors="ignore")
        except OSError:
            continue
        if len(content) > MAX_CHARS_PER_FILE:
            content = content[:MAX_CHARS_PER_FILE] + "\n... (truncated)"

        try:
            rel = str(f.relative_to(path))
        except ValueError:
            rel = str(f)

        prompt = (
            f"Analyze this single Java file for network behavior:\n\n"
            f"--- {rel} ---\n{content}"
        )

        result = call_ollama(
            prompt=prompt,
            output_schema=NetworkAnalysisResult,
            ollama_host=OLLAMA_HOST,
            model=MODEL_NAME,
            system_prompt=SYSTEM_PROMPT,
        )

        all_findings.extend(result.findings)

    # Post-process: validate endpoints, deduplicate (existing code)
    for finding in all_findings:
        if not ENDPOINT_PATTERN.match(finding.endpoint):
            finding.endpoint = "unknown"

    seen = set()
    deduped = []
    for finding in all_findings:
        key = (finding.endpoint, finding.source_class)
        if key not in seen:
            seen.add(key)
            deduped.append(finding)

    return NetworkAnalysisResult(findings=deduped).model_dump_json(indent=2)
```

### Also add: regex extraction of URL literals

Before the LLM pass, scan for hardcoded URLs in the relevant files:

```python
HARDCODED_URL = re.compile(r'"(https?://[^"]+)"')

def _extract_url_literals(files: list[Path]) -> list[NetworkFinding]:
    """Extract hardcoded URLs from files without LLM."""
    findings = []
    for f in files:
        content = f.read_text(errors="ignore")
        for match in HARDCODED_URL.finditer(content):
            url = match.group(1)
            if FALSE_POSITIVE_URL_PATTERNS.match(url):
                continue
            # ... create NetworkFinding ...
    return findings
```

### Tests

- Test per-file processing produces results
- Test that endpoint validation still works
- Test deduplication across file results

---

## Task 3: Code Analyzer Triage — Chunked Batches

**Problem:** Sends 30 files in one LLM call. Model only returns 1 class.

**Files:**
- Modify: `src/apk_re/agents/code_analyzer/server.py`
- Test: `tests/test_code_analyzer.py`

### Fix: Batch into groups of 5

```python
TRIAGE_BATCH_SIZE = 5

def triage_classes(source_dir: str) -> str:
    # ... pre-filter stays the same ...
    relevant_files = _find_relevant_files(path)

    all_classes = []
    # Process in batches of 5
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
            system_prompt=TRIAGE_PROMPT,
        )
        all_classes.extend(result.classes)

    # Post-process: clamp, filter hallucinations, assign flags (existing code)
    # ... same as current ...
```

### Tests

- Test that batching produces results from multiple batches
- Test that post-processing still works across batched results

---

## Task 4: Pipeline — Wire Up code_deep Stage

**Problem:** The `code_deep` pipeline stage exists but `_execute_agent_tools` always calls `triage_classes` for the code_analyzer agent. The `analyze_class` tool (per-file deep analysis) is never called.

**Files:**
- Modify: `src/apk_re/coordinator/pipeline.py`
- Test: `tests/test_pipeline.py`

### Fix: code_deep reads triage results and calls analyze_class per file

```python
elif agent_name == "code_analyzer":
    source_dir = "/work/decompiled/jadx"
    if stage_name == "code_deep":
        # Read triage results from previous stage
        triage_file = findings_dir / "code_analyzer.json"
        if triage_file.exists():
            triage_data = json.loads(triage_file.read_text())
            classes = triage_data.get("classes", [])
            # Deep-analyze classes with relevance_score >= 0.6
            deep_results = []
            for cls in classes:
                if cls.get("relevance_score", 0) >= 0.6:
                    # Convert class name back to file path
                    class_path = f"{source_dir}/sources/{cls['class_name'].replace('.', '/')}.java"
                    result = await session.call_tool(
                        "analyze_class", arguments={"file_path": class_path}
                    )
                    result_text = result.content[0].text if result.content else str(result)
                    try:
                        deep_results.append(json.loads(result_text))
                    except json.JSONDecodeError:
                        deep_results.append({"raw_output": result_text})
            return {"deep_analysis": deep_results}
    else:
        # Triage stage (existing code)
        result = await session.call_tool("triage_classes", arguments={"source_dir": source_dir})
        ...
```

This requires passing `stage_name` into `_execute_agent_tools`. Update the signature:

```python
async def _execute_agent_tools(
    self, session: ClientSession, agent_name: str, tool_names: list[str],
    job: JobRequest, stage_name: str = ""
) -> dict:
```

And update the call site in `_call_agent` to pass `stage.name`.

### Tests

- Test that code_deep stage reads triage output and calls analyze_class
- Test that only classes with score >= 0.6 get deep analysis

---

## Task 5: Update Documentation

**Files:**
- Modify: `docs/DESIGN.md`

### Updates

- **API Extractor section:** Document hybrid regex+LLM approach, per-file enrichment
- **Network Mapper section:** Document per-file LLM calls
- **Code Analyzer section:** Document batched triage (groups of 5), deep analysis wiring
- **Pipeline section:** Document code_deep stage now functional
- **"How a Job Runs" section:** Update to reflect that code_deep now calls analyze_class
- **Post-Processing table:** Add regex extraction entries for API extractor

---

## Task 6: Rebuild, Re-run, Compare

**No code changes.** Rebuild all containers, re-run on ergatta.apk, dump findings.

**Success criteria against ground truth:**

| Agent | Current | Target |
|-------|---------|--------|
| API Extractor | 1 gRPC endpoint | 50+ REST endpoints from Retrofit annotations |
| Network Mapper | 2 method call strings | Real domains/URLs, cert pinning status |
| Code Analyzer (triage) | 1 class | 10+ security-relevant classes |
| Code Analyzer (deep) | Not run | Deep analysis of high-scoring classes |
| String Extractor | ~30 findings, some FPs | Same (no changes this round) |
| Manifest Analyzer | 2 permissions | Same (no changes this round) |

---

## Execution Order

Tasks 1-3 are independent (different agents). Task 4 depends on Task 3's schema being stable. Task 5 after code changes. Task 6 last.

Recommended: **1 → 2 → 3 → 4 → 5 → 6**

Or parallel: **(1, 2, 3) → 4 → 5 → 6**

---

## LLM Context Budget

After these changes, each LLM call processes:

| Agent | Before | After |
|-------|--------|-------|
| API Extractor | 25 files × 8K = 200K chars | 1 file × 8K = 8K chars |
| Network Mapper | 20 files × 8K = 160K chars | 1 file × 8K = 8K chars |
| Code Analyzer (triage) | 30 files × 8K = 240K chars | 5 files × 8K = 40K chars |
| Code Analyzer (deep) | Not called | 1 file × 8K = 8K chars |

Trade-off: More LLM calls (20-50 instead of 1-3), but each call is within the model's reliable context window. With glm-4.7-flash's speed, per-file calls at 8K context should be fast.

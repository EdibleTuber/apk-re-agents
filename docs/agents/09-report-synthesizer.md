# Report Synthesizer Agent

**File**: `src/apk_re/agents/report_synthesizer/server.py`

---

## Purpose

The report synthesizer is the final stage of the pipeline. It reads the findings files produced by all previous agents, selects and trims the most relevant data from each, constructs a single large prompt, and asks the LLM to write a coherent security assessment report.

The agent does not produce new analysis — it synthesizes and narrates what the earlier agents found. Its value is in combining signals from six different analysis perspectives into a unified risk assessment with actionable recommendations.

---

## Pipeline Position

- **Stage**: `report` (Stage 7 of 7, the final stage)
- **Depends on**: All prior agents (reads their output files from the job directory)
- **Depended on by**: Nothing — this is the terminal stage

---

## MCP Tools Exposed

### `synthesize_report(job_id: str) -> str`

Synthesize a security analysis report from all agent findings.

- `job_id`: The job identifier used to locate findings under `/work/findings/{job_id}/`.

Returns a JSON string serializing a `SecurityReport` Pydantic model.

---

## How It Works

### Step 1 — Load and Select Findings

`_load_findings` reads six findings files from the job directory. For each file that exists, a selector function trims the data to keep only the most informative subset before computing character budget:

```python
_SELECTORS = {
    "manifest_analyzer": ("Manifest Analysis",    _select_manifest),
    "network_mapper":    ("Network Mapping",       _select_network),
    "code_analyzer":     ("Code Analysis",         _select_code),
    "api_extractor":     ("API Extraction",        _select_apis),
    "string_extractor":  ("String/Secrets",        _select_strings),
    "mobsf_analyzer":    ("MobSF Pre-scan",        _select_mobsf),
}
```

**`_select_manifest`**: Passes the manifest findings through unchanged. Manifest files are always small.

**`_select_network`**: Drops findings with `endpoint == "unknown"`, keeping only real resolved endpoints.

```python
def _select_network(data: dict) -> dict:
    findings = data.get("findings", [])
    real = [f for f in findings if f.get("endpoint", "unknown") != "unknown"]
    data["findings"] = real
    return data
```

**`_select_code`**: Sorts classes by `relevance_score` descending and keeps the top 25.

**`_select_apis`**: Sorts endpoints by: (1) resolved `base_url` present, (2) non-empty `headers`, (3) total parameter count, (4) `source_class` package depth. Keeps the top 60.

```python
def _select_apis(data: dict) -> dict:
    endpoints.sort(key=lambda e: (
        e.get("base_url") is not None,
        len(e.get("headers", {})) > 0,
        len(e.get("query_params", [])) + len(e.get("path_params", [])),
        e.get("source_class", "").count("."),
    ), reverse=True)
    data["endpoints"] = endpoints[:60]
    return data
```

**`_select_strings`**: Sorts findings by entropy descending and keeps the top 50 — the highest-signal secrets appear first.

**`_select_mobsf`**: Keeps only the fields that add value beyond what the other agents already report: `app_name`, `package_name`, `version`, `min_sdk`, `target_sdk`, `certificate`, `apkid`, `vulnerable_libraries`, `niap_findings`, `manifest_issues`. Network and code findings are excluded because those are covered by dedicated agents.

### Step 2 — Apply Character Budgets

After selection, each section is serialized to JSON and hard-truncated to its budget:

```python
_SECTION_BUDGETS = {
    "manifest_analyzer":  4000,
    "network_mapper":     4000,
    "code_analyzer":      5000,
    "api_extractor":      8000,
    "string_extractor":   4000,
    "mobsf_analyzer":     4000,
}
```

The api_extractor budget is the largest (8000 chars) because endpoint data is the most actionable finding for understanding the app's attack surface.

Each section is formatted as `"## {label}\n{json_content}"`. If the JSON exceeds the budget, `"\n... (truncated)"` is appended.

### Step 3 — LLM Synthesis

```python
prompt = (
    "Synthesize the following analysis findings into a security report:\n\n"
    + findings_text
)
result = call_ollama(
    prompt=prompt,
    output_schema=SecurityReport,
    ollama_host=OLLAMA_HOST,
    model=MODEL_NAME,
    system_prompt=SYSTEM_PROMPT,
)
```

The system prompt instructs the LLM to act as a senior Android security analyst and fill a structured `SecurityReport` schema:

```python
class SecurityReport(BaseModel):
    app_name: str = ""
    risk_level: str = "unknown"   # "low", "medium", "high", "critical"
    summary: str = ""
    key_findings: list[str]       # Top 5-10 most important findings
    permissions_analysis: str = ""
    network_analysis: str = ""
    secrets_analysis: str = ""
    code_analysis: str = ""
    recommendations: list[str]    # Actionable recommendations
```

The system prompt emphasizes: synthesize (not repeat), prioritize by severity, flag exploitable issues, and focus on security implications rather than implementation details.

### Step 4 — Handle Empty Findings

If no findings files exist or all are unreadable, an empty report is returned immediately without calling the LLM:

```python
if not findings_text:
    return SecurityReport(
        summary="No findings available. All analysis agents either failed or produced no output.",
        risk_level="unknown",
    ).model_dump_json(indent=2)
```

---

## Input / Output

**Input**: All `.json` files in `findings/<job_id>/` that match the known agent names:
- `manifest_analyzer.json`
- `network_mapper.json`
- `code_analyzer.json`
- `api_extractor.json`
- `string_extractor.json`
- `mobsf_analyzer.json`

Files that do not exist are silently skipped.

**Output** written to `findings/<job_id>/report_synthesizer.json`:

```json
{
  "app_name": "com.example.app",
  "risk_level": "high",
  "summary": "The app requests dangerous location and contacts permissions, communicates with three external API backends without certificate pinning on two of them, and embeds what appears to be a Google API key in BuildConfig. The overall security posture warrants investigation before deployment.",
  "key_findings": [
    "Google API key hardcoded in BuildConfig.java (AIzaSy...)",
    "ACCESS_FINE_LOCATION and ACCESS_BACKGROUND_LOCATION permissions granted",
    "No certificate pinning on primary API endpoint https://api.example.com",
    "Custom X509TrustManager in NetworkUtils disables hostname verification",
    "Exported activity com.example.app.DeepLinkActivity accepts arbitrary URLs"
  ],
  "permissions_analysis": "The app requests 8 dangerous permissions...",
  "network_analysis": "The app communicates with 3 backend domains...",
  "secrets_analysis": "A Google API key was found in BuildConfig.java...",
  "code_analysis": "Two classes warrant attention: NetworkUtils overrides checkServerTrusted...",
  "recommendations": [
    "Remove the hardcoded Google API key from BuildConfig; use server-side secrets management",
    "Implement OkHttp CertificatePinner for api.example.com",
    "Review the exported DeepLinkActivity for open redirect vulnerabilities",
    "Restrict background location access to cases where strictly necessary"
  ]
}
```

---

## Key Constants

| Constant | Value | Notes |
|---|---|---|
| Model | `qwen2.5-coder:7b` | Overridden by `MODEL_NAME` env var |
| LLM timeout | 600 seconds | Single call for the full synthesis |
| manifest budget | 4000 chars | |
| network budget | 4000 chars | |
| code budget | 5000 chars | |
| api budget | 8000 chars | Largest — most actionable data |
| strings budget | 4000 chars | |
| mobsf budget | 4000 chars | |
| Code classes kept | 25 | Top by relevance_score |
| API endpoints kept | 60 | Top by base_url + header richness + depth |
| String findings kept | 50 | Top by entropy |

---

## Known Issues / Limitations

- The synthesis is a single LLM call over a potentially large prompt (up to ~33,000 chars across all sections). For the 7B model, this is at the edge of the context window. If findings are unusually large, important data may be truncated before reaching the LLM.
- `code_analyzer_deep.json` is not read by the synthesizer. The deep analysis results from Stage 5 are currently unused in the final report. This is a gap — the per-class vulnerability details from deep analysis would strengthen the `code_analysis` section.
- If the LLM call fails (timeout, OOM, malformed output), the coordinator catches the exception, writes an error JSON to `report_synthesizer.json`, and the pipeline finishes with `state="completed"` but no readable report. There is no retry.
- The `risk_level` field is a free-form string from the LLM. The system prompt constrains it to `low/medium/high/critical` but there is no Pydantic validation on this — any string is accepted.
- Selector functions mutate the `data` dict in place (`data["findings"] = real`). If `_load_findings` were ever called more than once on the same job, this would corrupt the cached data. Currently it is only called once per `synthesize_report` invocation, so this is not a practical issue.

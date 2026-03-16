# Network Mapper Agent

**File**: `src/apk_re/agents/network_mapper/server.py`

---

## Purpose

The network mapper identifies all network-related behavior in the decompiled app: hardcoded API endpoints, WebSocket connections, raw socket usage, certificate pinning implementations, and custom TrustManagers that may disable SSL validation.

It uses a hybrid approach: deterministic regex extraction of hardcoded URL literals first, then per-file LLM analysis for deeper reasoning about protocol handling, cert pinning, and non-obvious network patterns. The regex pass produces findings with no risk of hallucination; the LLM pass adds context that regex alone cannot provide.

MobSF network security findings can optionally be injected as context into the LLM prompt for each file, helping the model understand the network security configuration before analyzing the code.

---

## Pipeline Position

- **Stage**: `parallel_analysis` (Stage 3 of 7, runs in parallel with manifest_analyzer and string_extractor)
- **Depends on**: `unpacker` (jadx source), `mobsf_analyzer` (optional context via `mobsf_network_context.txt`)
- **Depended on by**: `report_synthesizer`

---

## MCP Tools Exposed

### `map_network(source_dir: str, mobsf_context_path: str = "") -> str`

Analyze decompiled Java source files for network-related behavior.

- `source_dir`: Path to the decompiled source directory (e.g., `/work/decompiled/jadx`).
- `mobsf_context_path`: Optional path to MobSF network security context snippet file.

Returns a JSON object with a `findings` array of `NetworkFinding` objects.

---

## How It Works

### Step 1 — Load MobSF Context

```python
if mobsf_context_path:
    ctx_path = Path(mobsf_context_path)
    if ctx_path.exists():
        net_context = ctx_path.read_text().strip()
```

If provided and the file exists, the MobSF network security context is loaded. It will be prepended to each file's LLM prompt as: `"{net_context}\n\n"`. If the file does not exist or the path is empty, `net_context` remains `""` and no prefix is added.

### Step 2 — Find Relevant Files

```python
NETWORK_KEYWORDS = re.compile(
    r'(?:OkHttp|Retrofit|HttpURLConnection|HttpClient|WebSocket|'
    r'SSLContext|TrustManager|CertificatePinner|X509|'
    r'\.openConnection|\.getInputStream|Volley|'
    r'https?://|wss?://|Socket\(|ServerSocket|'
    r'NetworkSecurityConfig|cleartext)',
    re.IGNORECASE
)

def _find_relevant_files(source_dir: Path) -> list[Path]:
    relevant: list[tuple[int, Path]] = []
    for java_file in source_dir.rglob("*.java"):
        if is_library_path(str(java_file)):
            continue
        if java_file.stat().st_size > MAX_FILE_SIZE:
            continue
        content = java_file.read_text(errors="ignore")
        matches = NETWORK_KEYWORDS.findall(content)
        if matches:
            relevant.append((len(matches), java_file))
    relevant.sort(key=lambda x: x[0], reverse=True)
    return [path for _, path in relevant[:MAX_FILES]]
```

Files are ranked by the number of keyword matches (keyword density). The top `MAX_FILES` (40) files are selected. This ensures the LLM sees the most network-dense code first and that low-relevance files don't consume the budget.

### Step 3 — Regex URL Extraction (No LLM)

```python
HARDCODED_URL = re.compile(r'"(https?://[^"]+)"')

def _extract_url_literals(files: list[Path], source_dir: Path) -> list[NetworkFinding]:
    for f in files:
        for match in HARDCODED_URL.finditer(content):
            url = match.group(1)
            if _is_fp_url(url):
                continue
            findings.append(NetworkFinding(
                endpoint=url,
                protocol="https" if url.startswith("https") else "http",
                source_class=source_class,
                cert_pinning=False,
                notes="Hardcoded URL literal",
            ))
```

False positive URLs are filtered by three criteria:

1. **Known schema/documentation prefixes**: `schemas.android.com`, `www.w3.org`, `developer.android.com`, etc.
2. **Media file extensions**: URLs ending in `.m3u8`, `.mp4`, `.webm`, `.mkv`, `.png`, `.jpg`, `.gif`, `.svg`, `.webp` (with optional query string). CDN content URLs are never API endpoints.
3. **Malformed/truncated URLs**: URLs containing the ellipsis character `…` (`\u2026`) or backslash (jadx rendering artifacts from string concatenation).

### Step 4 — Per-File LLM Analysis

Each relevant file is sent to the LLM individually:

```python
context_prefix = (net_context + "\n\n") if net_context else ""
prompt = (
    f"{context_prefix}"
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
for finding in result.findings:
    finding.source_class = source_class
all_findings.extend(result.findings)
```

If the LLM call fails for any file, a warning is logged and that file is skipped. The `source_class` field is always overwritten with the path-derived class name after the LLM responds — this prevents the LLM from hallucinating a class name.

Files are truncated to `MAX_CHARS_PER_FILE` (8000 chars) before being sent to the LLM.

### Step 5 — Endpoint Validation

```python
ENDPOINT_PATTERN = re.compile(
    r'^('
    r'https?://|wss?://|tcp://|udp://'
    r'|\*\.'
    r'|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
    r'|[a-z0-9][-a-z0-9]*\.[a-z]{2,}'
    r'|unknown'
    r'|localhost'
    r')',
    re.IGNORECASE
)

for finding in all_findings:
    if not ENDPOINT_PATTERN.match(finding.endpoint):
        finding.endpoint = "unknown"
```

Any finding whose `endpoint` field does not look like a URL, IP address, hostname, wildcard hostname, `unknown`, or `localhost` is rewritten to `"unknown"`. This guards against the LLM placing a class name or method name in the `endpoint` field (which the system prompt explicitly warns against, but which can still happen).

### Step 6 — Deduplication

```python
seen: set[tuple[str, str]] = set()
deduped: list[NetworkFinding] = []
for finding in all_findings:
    key = (finding.endpoint, finding.source_class)
    if key not in seen:
        seen.add(key)
        deduped.append(finding)
```

Findings are deduplicated on `(endpoint, source_class)`. A URL found by both the regex pass and the LLM pass will appear once with the first occurrence kept (regex findings come first, so regex-sourced entries take priority).

---

## System Prompt

The system prompt instructs the LLM to:
- Populate `endpoint` with a URL, hostname, IP, or URL pattern — never a class or method name
- Populate `source_class` with the Java class name
- Identify certificate pinning (`CertificatePinner`, `TrustManager`, `X509TrustManager`)
- Focus on: hardcoded API endpoints, custom TrustManagers, WebSocket connections, raw socket usage

---

## Input / Output

**Input**:
- `source_dir`: `/work/decompiled/jadx` (hardcoded by coordinator)
- `mobsf_context_path`: path to `mobsf_network_context.txt` if it exists, else `""`

**Output** written to `findings/<job_id>/network_mapper.json`:

```json
{
  "findings": [
    {
      "endpoint": "https://api.example.com",
      "protocol": "https",
      "source_class": "com.example.app.network.ApiClient",
      "cert_pinning": true,
      "notes": "Uses OkHttp CertificatePinner"
    },
    {
      "endpoint": "wss://ws.example.com/events",
      "protocol": "wss",
      "source_class": "com.example.app.realtime.WebSocketManager",
      "cert_pinning": false,
      "notes": null
    }
  ]
}
```

---

## Key Constants

| Constant | Value | Notes |
|---|---|---|
| `MAX_FILES` | 40 | Maximum files sent to LLM, chosen by keyword density |
| `MAX_FILE_SIZE` | 500 KB | Files larger than this are skipped |
| `MAX_CHARS_PER_FILE` | 8000 | Files are truncated to this before LLM call |
| Model | `qwen2.5-coder:7b` | Overridden by `MODEL_NAME` env var |
| LLM timeout | 600 seconds | Per call, inherited from `call_ollama` |

---

## Known Issues / Limitations

- The `source_class` field is overwritten from the file path after every LLM call. This is correct for app classes but means the LLM cannot report a different class within the same file (e.g., inner classes or anonymous classes). All findings from a file are attributed to the outer class.
- `cert_pinning=False` is hardcoded for regex-extracted URL literal findings. The regex pass has no ability to detect cert pinning — only the LLM pass can set `cert_pinning=True`.
- The endpoint validation regex rejects valid endpoints that contain non-ASCII characters or non-standard port specifications (e.g., `http://api.example.com:8443/`). Port numbers pass because the prefix `http://api.example.com` still matches the URL scheme prefix at the start of the string.
- LLM failures per-file are silently skipped (warning logged). A pattern of LLM failures (e.g., OOM on the Ollama server) will silently produce incomplete results.
- Files over `MAX_CHARS_PER_FILE` are hard-truncated at 8000 characters. This may cut off the relevant network code if it appears in the second half of a large file.

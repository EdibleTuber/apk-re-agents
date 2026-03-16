# API Extractor Agent

**File**: `src/apk_re/agents/api_extractor/server.py`

---

## Purpose

The API extractor maps all backend API endpoints the app communicates with: URL paths, HTTP methods, base URLs, request parameters, response field schemas, and header annotations. It focuses on being precise — extracting only endpoints that are actually defined in the code, not guessed.

The agent uses a four-phase hybrid approach:

1. **Regex extraction** of Retrofit annotations (deterministic, no LLM)
2. **Base URL discovery** via pattern matching across the entire codebase
3. **LLM enrichment** of Retrofit interface files to extract request/response schemas
4. **Fallback LLM analysis** of non-Retrofit HTTP code (OkHttp direct, Volley, HttpURLConnection)

MobSF-flagged file stems can boost Phase 4 scoring so that files already identified as network-relevant get priority.

---

## Pipeline Position

- **Stage**: `api_extraction` (Stage 6 of 7)
- **Depends on**: `unpacker` (jadx source), `mobsf_analyzer` (optional Phase 4 scoring via `mobsf_api_flagged.txt`)
- **Depended on by**: `report_synthesizer`

---

## MCP Tools Exposed

### `extract_apis(source_dir: str, mobsf_flagged_path: str = "") -> str`

Analyze decompiled Java source files for API endpoint definitions.

Uses a hybrid regex+LLM approach:
1. Regex extraction of Retrofit annotations (deterministic)
2. Base URL discovery via pattern matching
3. Per-file LLM enrichment for request/response schemas
4. Fallback LLM analysis for non-Retrofit HTTP libraries

- `source_dir`: Path to the decompiled source directory (e.g., `/work/decompiled/jadx`).
- `mobsf_flagged_path`: Optional path to MobSF network-flagged file stems.

Returns a JSON object with `endpoints` array and `base_urls` array.

---

## How It Works

### Phase 1 — Retrofit Annotation Extraction

```python
RETROFIT_ANNOTATION = re.compile(
    r'@(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|HTTP)\s*\(\s*["\']([^"\']+)["\']\s*\)'
)
HEADER_ANNOTATION = re.compile(r'@Header(?:s)?\s*\(\s*\{?([^)]+)\}?\s*\)')
QUERY_ANNOTATION = re.compile(r'@Query\s*\(\s*["\']([^"\']+)["\']\s*\)\s+\w+\s+(\w+)')
PATH_ANNOTATION = re.compile(r'@Path\s*\(\s*["\']([^"\']+)["\']\s*\)\s+\w+\s+(\w+)')
BODY_ANNOTATION = re.compile(r'@Body\s+(\w+)\s+(\w+)')
```

`_extract_retrofit_endpoints` scans all `.java` files (skipping library paths and oversized files). For a file to be processed it must:
- Contain the string `"retrofit2"` (import check)
- Contain at least one Retrofit HTTP method annotation

Matching files are split on HTTP method annotations to create per-method blocks. For each block, the agent extracts:
- HTTP method and URL path from `@GET`/`@POST`/etc.
- Header key-value pairs from `@Header("key")` (runtime value recorded as `"<runtime>"`) or `@Headers({"Key: value", ...})`
- `@Path` parameter names
- `@Query` parameter names

Results are returned as a dict mapping `file_path -> list[RetrofitMethod]`.

### Phase 2 — Base URL Discovery

```python
BASE_URL_PATTERNS = re.compile(
    r'(?:baseUrl|BASE_URL|base_url|api_url|API_URL|server_url)\s*[=(]\s*["\']([^"\']+)["\']'
    r'|new\s+Retrofit\.Builder\(\)\s*\.baseUrl\s*\(\s*["\']?([^"\')\s]+)'
)
URL_LITERAL = re.compile(r'https?://[a-zA-Z0-9][-a-zA-Z0-9.]*\.[a-zA-Z]{2,}')
```

`_discover_base_urls` scans all `.java` files for base URL variable assignments and `Retrofit.Builder().baseUrl(...)` calls. In files that mention `baseUrl`, `BASE_URL`, or `Retrofit`, all URL literals are also extracted. Non-API URLs (GitHub, GitLab, StackOverflow, documentation sites) are filtered out.

The result is a sorted deduplicated list of base URL strings.

### Phase 2b — Interface-to-Base-URL Mapping

`_build_interface_base_url_map` links each Retrofit interface (by simple name, e.g., `SeabornApi`) to its base URL using two strategies:

**Strategy 1 — Callsite scanning**:
```python
for chain in re.split(r'new\s+Retrofit\.Builder\s*\(\s*\)', content):
    url_m = BASEURL_LITERAL.search(chain)
    if not url_m:
        continue
    base = url_m.group(1).rstrip("/")
    for create_m in CREATE_PATTERN.finditer(chain):
        iface = create_m.group(1)
        if iface in interface_names and iface not in result:
            result[iface] = base
```

The file is split on `new Retrofit.Builder()` occurrences. Within each builder chain, any literal `.baseUrl("...")` and `.create(SomeApi.class)` patterns are extracted. If the interface name appears in the set of known Retrofit interface names, the association is recorded.

**Strategy 2 — Name-based heuristics** (fallback for unresolved interfaces):

```python
_INTERFACE_BASE_URL_HINTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r'Rudder|Seaborn', re.IGNORECASE), "api.ergatta.com"),
    (re.compile(r'Update(?:Metadata)?Api', re.IGNORECASE), "appupdates.ergatta.com"),
    (re.compile(r'Chargebee|Billing(?!Api)', re.IGNORECASE), "www.chargebee.com"),
    (re.compile(r'Stripe', re.IGNORECASE), "api.stripe.com"),
    (re.compile(r'Segment', re.IGNORECASE), "api.segment.io"),
    (re.compile(r'Simulcast|RestApi|SimulcastApi', re.IGNORECASE), "cast.feed.fm"),
]
```

If callsite scanning fails to resolve an interface, the interface name is matched against these patterns. When a pattern matches, the corresponding URL hint is looked up in the discovered base URL list and assigned if found. These hints are Ergatta-specific and reflect the known API domains of that app.

### Phase 3 — LLM Enrichment of Retrofit Files

Each Retrofit interface file is sent to the LLM to extract request and response field schemas:

```python
def _enrich_file_with_llm(file_path, source_dir, ollama_host, model) -> FileEndpointSchemas:
    content = file_path.read_text(errors="ignore")
    if len(content) > MAX_CHARS_PER_FILE:
        content = content[:MAX_CHARS_PER_FILE] + "\n... (truncated)"
    result = call_ollama(
        prompt=f"--- {rel_path} ---\n{content}",
        output_schema=FileEndpointSchemas,
        ollama_host=ollama_host,
        model=model,
        system_prompt=ENRICHMENT_PROMPT,
    )
    return result
```

The enrichment prompt asks the LLM to extract, for each method, the `method_name`, `request_fields` (from `@Body`, `@Query`, `@Field`, `@Part`), and `response_fields` (from the return type). It is told explicitly not to fabricate fields.

After enrichment, the regex-extracted `RetrofitMethod` entries are merged with the LLM-extracted schemas:

```python
for rm in methods:
    for ep_schema in enrichment.endpoints:
        if len(methods) == 1 and len(enrichment.endpoints) == 1:
            req_fields = ep_schema.request_fields
            resp_fields = ep_schema.response_fields
            break
        if ep_schema.method_name:
            path_parts = rm.url_path.strip("/").split("/")
            last_part = path_parts[-1] if path_parts else ""
            if last_part.lower().rstrip("s") in ep_schema.method_name.lower():
                req_fields = ep_schema.request_fields
                resp_fields = ep_schema.response_fields
                break
```

Matching logic: if there is exactly one method and one enrichment result, they are matched unconditionally. Otherwise, matching is attempted by checking if the last URL path segment (plural-stripped) appears in the LLM's method name. This is a heuristic that works for REST-style paths like `/users` → `getUsers`.

### Phase 4 — Fallback for Non-Retrofit HTTP Code

```python
NON_RETROFIT_KEYWORDS = re.compile(
    r'(?:Request\.Builder|HttpURLConnection|\.newCall|Volley\.|'
    r'JsonObjectRequest|StringRequest|GraphQL)',
    re.IGNORECASE
)

def _find_non_retrofit_files(source_dir, retrofit_files, mobsf_flagged=None):
    for java_file in source_dir.rglob("*.java"):
        if java_file in retrofit_files:
            continue
        matches = NON_RETROFIT_KEYWORDS.findall(content)
        if matches:
            score = len(matches)
            if mobsf_flagged and java_file.stem.lower() in mobsf_flagged:
                score += 10  # bonus for MobSF-flagged files
            results.append((score, java_file))
    results.sort(key=lambda x: x[0], reverse=True)
    return [path for _, path in results[:MAX_NON_RETROFIT_FILES]]
```

Files already identified as Retrofit interfaces are excluded. The remaining files are scored by non-Retrofit keyword density, with a +10 bonus for files whose stem appears in `mobsf_api_flagged.txt`. The top 25 files are sent to the LLM with the fallback system prompt, which asks for URL extraction without fabrication.

### Final Steps

**Non-API URL filtering**: After all phases, a post-filter removes any endpoint whose URL matches:
```python
NON_API_URL_PATTERNS = re.compile(
    r'(?:github\.com|gitlab\.com|bitbucket\.org|sources\.gett\.com'
    r'|stackoverflow\.com|developer\.android\.com|www\.w3\.org'
    r'|schemas\.android\.com|apache\.org|/commit/|/blob/|/tree/)'
)
```

**Deduplication** on `(http_method, url)`:
```python
seen: dict[tuple[str | None, str], EndpointFinding] = {}
for ep in all_endpoints:
    key = (ep.http_method, ep.url)
    existing = seen.get(key)
    if existing is None:
        seen[key] = ep
    else:
        ep_score = (ep.base_url is not None, ep.source_class.count("."))
        ex_score = (existing.base_url is not None, existing.source_class.count("."))
        if ep_score > ex_score:
            seen[key] = ep
```

When two entries have the same `(method, url)` key, the one with a resolved `base_url` wins. If both or neither have a base URL, the one with more package components in `source_class` (i.e., more specific) wins.

---

## Input / Output

**Input**:
- `source_dir`: `/work/decompiled/jadx`
- `mobsf_flagged_path`: path to `mobsf_api_flagged.txt` if it exists, else `""`

**Output** written to `findings/<job_id>/api_extractor.json`:

```json
{
  "endpoints": [
    {
      "url": "/v2/users/{userId}/profile",
      "http_method": "GET",
      "source_class": "com.example.app.api.UserApi",
      "base_url": "https://api.example.com",
      "headers": {"Authorization": "<runtime>"},
      "path_params": ["userId"],
      "query_params": [],
      "request_fields": {},
      "response_fields": {"id": "String", "displayName": "String", "email": "String"}
    },
    {
      "url": "/v2/sessions",
      "http_method": "POST",
      "source_class": "com.example.app.api.AuthApi",
      "base_url": "https://api.example.com",
      "headers": {},
      "path_params": [],
      "query_params": [],
      "request_fields": {"email": "String", "password": "String"},
      "response_fields": {"token": "String", "expiresAt": "String"}
    }
  ],
  "base_urls": [
    "https://api.example.com",
    "https://cdn.example.com"
  ]
}
```

---

## Key Constants

| Constant | Value | Notes |
|---|---|---|
| `MAX_FILE_SIZE` | 500 KB | Files larger skipped in all phases |
| `MAX_NON_RETROFIT_FILES` | 25 | Phase 4 file cap |
| `MAX_CHARS_PER_FILE` | 8000 | File content truncated before LLM calls |
| Model | `qwen2.5-coder:7b` | Overridden by `MODEL_NAME` env var |
| LLM timeout | 600 seconds | Per call |

---

## Known Issues / Limitations

- The Phase 2b name-based heuristics (`_INTERFACE_BASE_URL_HINTS`) are Ergatta-specific. They will not produce meaningful results for other apps unless updated.
- The method-matching heuristic in Phase 3 (last URL segment, plural-stripped) is fragile for non-REST-style APIs or paths with version prefixes as the last segment (e.g., `/api/v2` → last segment `v2` will not match any method name).
- Phase 4 uses the LLM to extract endpoints from non-Retrofit code, which is harder than Retrofit — the code is more varied and the LLM is more likely to hallucinate URLs or misidentify parameters. The `NON_API_URL_PATTERNS` post-filter removes the most obvious false positives but does not eliminate all hallucinated endpoints.
- Deduplication is on `(http_method, url)`. Two distinct API services that happen to share the same URL path (e.g., both have a `/health` endpoint) will be deduplicated to one entry.
- The `BODY_ANNOTATION` regex is defined but never used in the current `_extract_retrofit_endpoints` logic. `@Body` parameter types are not extracted by the regex phase — they are only captured if the LLM enrichment phase returns them.

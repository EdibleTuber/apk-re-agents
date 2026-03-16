# String Extractor Agent

**File**: `src/apk_re/agents/string_extractor/server.py`

---

## Purpose

The string extractor scans the entire decompiled Java source tree for security-relevant string literals: API keys, bearer tokens, JWT tokens, hardcoded URLs, base64-encoded blobs, and other high-entropy secrets. It uses no LLM — the analysis is entirely regex-based combined with Shannon entropy scoring.

Running without an LLM makes it fast (it processes the entire source tree in a single pass), deterministic (same input always produces the same output), and free from hallucination. The tradeoff is that it can only find things that match known patterns or cross entropy thresholds; it cannot reason about obfuscated secrets or understand context.

---

## Pipeline Position

- **Stage**: `parallel_analysis` (Stage 3 of 7, runs in parallel with manifest_analyzer and network_mapper)
- **Depends on**: `unpacker` (needs jadx decompiled source at `/work/decompiled/jadx`)
- **Depended on by**: `report_synthesizer` (reads `string_extractor.json`)

---

## MCP Tools Exposed

### `extract_strings(source_dir: str) -> str`

Scan decompiled Java source files for security-relevant strings.

Finds API keys, URLs, tokens, and encoded blobs using regex patterns and Shannon entropy analysis.

- `source_dir`: Path to decompiled source directory (e.g., `/work/decompiled/jadx`). If relative, resolved against `/work`.

Returns a JSON array of `StringFinding` objects, sorted by entropy descending, capped at 500 entries.

---

## How It Works

### Step 1 — File Discovery

```python
for java_file in root.rglob("*.java"):
    if is_library_path(str(java_file)):
        continue
    if java_file.stat().st_size > MAX_FILE_SIZE:
        continue
    file_findings = extract_strings_from_file(java_file)
```

All `.java` files under `source_dir` are walked. Library paths (per `base_agent.LIBRARY_PATH_SEGMENTS`) and files larger than 1 MB are skipped. Every non-skipped file is processed.

### Step 2 — Per-File Extraction

`extract_strings_from_file` scans each line of each file with four pattern categories:

**URLs** (regex `https?://[^\s"'<>]+`):
```python
for m in URL_PATTERN.finditer(line):
    url = m.group(0).rstrip(".,;)\"'")
    if _is_false_positive_url(url):
        continue
    findings.append(StringFinding(value=url, category="url", ...))
```

False positive URLs are filtered by a pattern that rejects schema/documentation namespaces (`schemas.android.com`, `www.w3.org`, `ns.adobe.com`, `xmlpull.org`, `www.apache.org`, `developer.android.com`, `schemas.xmlsoap.org`) and Google auth scopes (`https://www.googleapis.com/auth/`).

**JWT tokens** (regex `eyJ[A-Za-z0-9_-]+\.eyJ...`):
Matched directly; any match is kept without false positive filtering.

**API key prefixes** (known-prefix regex):
```
AIza[0-9A-Za-z_-]{35}     # Google API key
sk-[0-9A-Za-z]{32,}       # OpenAI / Stripe secret key
AKIA[0-9A-Z]{16}           # AWS access key
ghp_[0-9A-Za-z]{36}        # GitHub personal access token
glpat-[0-9A-Za-z_-]{20,}  # GitLab personal access token
```

**Base64 blobs** (20+ char base64-alphabet strings, entropy >= 4.5):
```python
for m in BASE64_PATTERN.finditer(line):
    val = m.group(1)
    if _is_false_positive_string(val):
        continue
    if not re.search(r'[0-9+/=]', val):
        continue  # pure-letter strings are identifiers
    ent = shannon_entropy(val)
    if ent < 4.5:
        continue
    findings.append(StringFinding(..., category="encoded_blob", entropy=ent))
```

**Generic high-entropy keys** (string literals from `"..."` with entropy > 4.0):
```python
string_literals = re.findall(r'"([^"]{32,})"', line)
for lit in string_literals:
    if _is_false_positive_string(lit):
        continue
    ent = shannon_entropy(lit)
    if ent > 4.0 and re.match(r'^[A-Za-z0-9_+/=-]+$', lit):
        findings.append(StringFinding(..., category="api_key", entropy=ent))
```

### Step 3 — False Positive Filtering

`_is_false_positive_string` applies a layered filter that rejects strings matching any of the following patterns (evaluated in order):

1. Standard Java/Android package names (`com.android.*`, `com.google.*`, etc.)
2. Known Java identifiers (`serialVersionUID`, `CREATOR`, etc.)
3. All-lowercase with underscores (likely variable/method names)
4. All-uppercase with underscores (likely constants like `MAX_SIZE`)
5. Pure-letter camelCase starting with lowercase
6. PascalCase identifiers (starts uppercase, mixed case, no separators)
7. Strings ending with common Java class suffixes (`Exception`, `Handler`, `Activity`, etc. — 24 suffixes)
8. JVM internal type descriptor prefixes (`Ljava/`, `Landroid/`, `Lkotlin/`, etc.)
9. Kotlin name-mangled method names (`m<digits><name>` or `name-<hash4-10chars>`)
10. Android STYLEABLE getter/setter names (`getSTYLEABLE_*`, `setSTYLEABLE_*`)
11. Java class path strings (`org/slf4j/impl/StaticLoggerBinder`)
12. Underscore-separated resource/config identifiers (`config_showMenuShortcutsWhenKeyboardPresent`)
13. Build config / Gradle module strings (`src_kotlin_main_...`, `layout/`)
14. Data binding generated keys (`viewModelState...`, `wrapUpModel...`, `boundView...`)

### Step 4 — Deduplication and Sort

```python
seen_values: set[str] = set()
for finding in file_findings:
    if finding.value in seen_values:
        continue
    seen_values.add(finding.value)
    all_findings.append(finding)

all_findings.sort(key=lambda f: f.entropy or 0.0, reverse=True)
all_findings = all_findings[:MAX_FINDINGS]
```

Duplicate values (same string appearing in multiple files) are deduplicated globally — only the first occurrence (by file walk order) is kept. The final list is sorted by entropy descending so that the highest-signal findings are never truncated by the 500-entry cap.

---

## Shannon Entropy

```python
def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())
```

Entropy measures character distribution randomness. A perfectly uniform 8-bit string has entropy 8.0. English text typically scores 3.5–4.5. Random API keys and base64-encoded data typically score 4.5–6.0. Entropy is stored on each finding and used for sorting and filtering.

---

## Input / Output

**Input**:
- `source_dir`: `/work/decompiled/jadx` (hardcoded by coordinator)

**Output** written to `findings/<job_id>/string_extractor.json`:

```json
[
  {
    "value": "AIzaSyD...",
    "category": "api_key",
    "source_file": "sources/com/example/app/BuildConfig.java",
    "line_number": 12,
    "entropy": 5.23
  },
  {
    "value": "https://api.example.com/v2",
    "category": "url",
    "source_file": "sources/com/example/app/network/ApiClient.java",
    "line_number": 34,
    "entropy": 3.87
  }
]
```

---

## Key Constants

| Constant | Value | Notes |
|---|---|---|
| `MAX_FINDINGS` | 500 | Cap on total findings returned, after entropy sort |
| `MAX_FILE_SIZE` | 1,000,000 bytes (1 MB) | Files larger than this are skipped entirely |
| Base64 entropy threshold | 4.5 | Below this, encoded-looking strings are dropped |
| Generic key entropy threshold | 4.0 | Below this, string literals are dropped |
| Min string literal length | 32 chars | Shorter literals are not checked for entropy |

---

## Known Issues / Limitations

- The deduplication strategy (first occurrence wins) means that if the same secret appears in both a debug build config file and a production class, which one is recorded depends on file walk order, which is filesystem-dependent.
- The false positive filter is conservative but not perfect. High-entropy Kotlin-generated identifiers that don't match any of the 14 filter patterns will appear as findings. These generate noise in the `report_synthesizer` output.
- JWTs are accepted without any false positive filtering. A JWT that appears in a comment (e.g., in a test) will be flagged as a finding.
- The agent does not scan resource XML files (strings.xml, network_security_config.xml) or smali files — only `.java` from jadx. Secrets embedded in resource strings are not detected.
- Base64 strings require at least one digit or base64 special character (`+/=`) to pass filtering. This prevents pure-letter class names from being flagged, but also means base64 strings that happen to be all-alpha (rare but possible) are silently dropped.

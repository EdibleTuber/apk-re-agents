# MobSF Analyzer Agent

**File**: `src/apk_re/agents/mobsf_analyzer/server.py`

---

## Purpose

The MobSF analyzer agent runs [MobSF (Mobile Security Framework)](https://github.com/MobSF/Mobile-Security-Framework-MobSF) as a pre-scan step before any LLM-based analysis. MobSF is a rule-based static analysis engine that catches well-known vulnerability patterns, certificate issues, dangerous API usage, and network security misconfigurations — all without an LLM.

Its output serves two purposes:

1. **Direct findings**: certificate analysis, packer detection (apkid), NIAP compliance, vulnerable native libraries, and manifest rule violations are written to `mobsf_analyzer.json` and read by `report_synthesizer`.
2. **Context injection**: the coordinator digests `mobsf_analyzer.json` into three small snippet files that are passed as context to `code_analyzer`, `network_mapper`, and `api_extractor` — allowing those agents to prioritize files that MobSF has already flagged.

No LLM is involved in this agent.

---

## Pipeline Position

- **Stage**: `mobsf_pre_scan` (Stage 2 of 7)
- **Depends on**: `unpacker` (needs the APK file, which must already exist on the shared volume)
- **Depended on by**:
  - `code_analyzer` (via `mobsf_code_context.txt`)
  - `network_mapper` (via `mobsf_network_context.txt`)
  - `api_extractor` (via `mobsf_api_flagged.txt`)
  - `report_synthesizer` (reads `mobsf_analyzer.json` directly)

After this stage completes, the coordinator's `_digest_mobsf_findings()` method runs synchronously to produce the three snippet files before Stage 3 begins.

---

## MCP Tools Exposed

### `analyze_with_mobsf(apk_path: str) -> str`

Upload an APK to MobSF and return structured static analysis findings.

Runs MobSF's full static analysis: cert analysis, manifest rule checks, dangerous API pattern matching, apkid packer detection, NIAP compliance. No LLM involved — pure rule-based analysis.

- `apk_path`: Path to the APK file on the shared volume.

Returns a JSON string serializing a `MobSFFindings` Pydantic model, or `{"error": "..."}` if the scan fails.

---

## How It Works

### Step 1 — Upload

```python
with open(path, "rb") as fh:
    resp = client.post(
        "/api/v1/upload",
        files={"file": (path.name, fh, "application/octet-stream")},
        headers=headers,
    )
upload = resp.json()
file_hash = upload.get("hash")
file_name = upload.get("file_name")
```

The APK is uploaded to MobSF's REST API. The response includes a `hash` (SHA-256) and a `file_name` that must be passed to subsequent calls.

### Step 2 — Scan

```python
resp = client.post(
    "/api/v1/scan",
    data={"scan_type": "apk", "file_name": file_name, "hash": file_hash},
    headers=headers,
)
```

This triggers MobSF's full static analysis pipeline. The call blocks until the scan is complete. For a typical APK this takes 30–120 seconds.

### Step 3 — Fetch Report

```python
resp = client.post(
    "/api/v1/report_json",
    data={"hash": file_hash},
    headers=headers,
)
report = resp.json()
```

The JSON report is a large document covering dozens of analysis categories. The agent parses only the fields relevant to this pipeline.

### Step 4 — Parse Into Structured Model

Seven private parsing functions extract specific sections from the raw report:

**`_parse_certificate(report)`**: Extracts certificate subject, issuer, algorithm, validity dates, and findings (severity + title + description tuples). Capped at 20 findings.

**`_parse_apkid(report)`**: Returns the `apkid` dict (filename → list of detection strings) as-is, filtering out empty lists.

**`_parse_manifest_issues(report)`**: Extracts manifest rule violation dicts with title, severity, description. Fields are truncated to 100/200 chars. Capped at 30 issues.

**`_parse_code_issues(report)`**: Extracts only `high`, `warning`, or `error` severity code analysis hits. For each, records title, severity, and up to 3 affected file paths. Capped at 40 entries.

```python
def _parse_code_issues(report: dict) -> list[dict[str, str]]:
    for title, detail in report.get("code_analysis", {}).get("findings", {}).items():
        severity = str(detail.get("metadata", {}).get("severity", "")).lower()
        if severity not in ("high", "warning", "error"):
            continue
        raw_files = detail.get("files", [])
        for f in files_list[:3]:
            issues.append({
                "title": str(title)[:100],
                "severity": severity,
                "file": str(f.get("file_path", "") if isinstance(f, dict) else f)[:150],
            })
    return issues[:40]
```

**`_parse_niap(report)`**: Extracts NIAP compliance check results (check name, status, description). Capped at 25 entries.

**`_parse_network_security(report)`**: Extracts network security config findings (cleartext traffic permissions, custom trust anchors, etc.). Capped at 15 entries.

**`_parse_vulnerable_libs(report)`**: Extracts names of known-vulnerable native libraries. Capped at 20 entries.

All parsed data is assembled into a `MobSFFindings` model and serialized to JSON.

---

## Post-Scan Digest (Coordinator Side)

After the agent writes `mobsf_analyzer.json`, the coordinator's `_digest_mobsf_findings()` method runs and produces three snippet files in the job findings directory:

**`mobsf_code_context.txt`** — A human-readable list of MobSF-flagged files, severity, and violation title, capped at 1500 characters. Prepended to the `code_analyzer` triage system prompt.

**`mobsf_network_context.txt`** — A list of network security config issues, capped at 1000 characters. Prepended to each per-file `network_mapper` LLM prompt.

**`mobsf_api_flagged.txt`** — Newline-separated lowercase filename stems (no extension) extracted from `code_issues` entries whose title contains network-related keywords (`http`, `url`, `network`, `socket`, `ssl`, `tls`, `request`, `retrofit`). Used by `api_extractor` Phase 4 to boost scoring of MobSF-flagged files.

If `mobsf_analyzer.json` does not exist, cannot be parsed, or contains an `"error"` key, the digest step logs a warning and skips producing snippet files. Downstream agents then receive empty `mobsf_context_path` strings and fall back to operating without MobSF context.

---

## Input / Output

**Input**:
- `apk_path`: path to the APK on the shared volume (e.g., `/work/com.example.app.apk`)
- Environment: `MOBSF_URL` (default `http://localhost:8000`), `MOBSF_API_KEY` (default `changeme`)

**Output** written to `findings/<job_id>/mobsf_analyzer.json`:

```json
{
  "app_name": "Example App",
  "package_name": "com.example.app",
  "version": "4.2.1",
  "min_sdk": "26",
  "target_sdk": "34",
  "certificate": {
    "subject": "CN=Android Debug, ...",
    "issuer": "CN=Android Debug, ...",
    "algorithm": "SHA256withRSA",
    "valid_from": "2022-01-01",
    "valid_to": "2052-01-01",
    "findings": ["warning: Certificate is self-signed"]
  },
  "apkid": {
    "classes.dex": ["dexguard!"]
  },
  "vulnerable_libraries": ["libssl.so.1.0.0"],
  "manifest_issues": [
    {"title": "...", "severity": "high", "description": "..."}
  ],
  "code_issues": [
    {"title": "SSL Error Ignore", "severity": "high", "file": "..."}
  ],
  "niap_findings": [
    {"check": "...", "status": "fail", "description": "..."}
  ],
  "network_security_issues": [
    "Cleartext traffic permitted for all domains"
  ]
}
```

---

## Key Constants

| Constant | Value | Notes |
|---|---|---|
| `SCAN_TIMEOUT` | 600 seconds | httpx client timeout for the entire MobSF interaction |
| `MOBSF_URL` | `http://localhost:8000` | Overridden by `MOBSF_URL` env var |
| `MOBSF_API_KEY` | `changeme` | Overridden by `MOBSF_API_KEY` env var |
| Max cert findings | 20 | Fields truncated to 100/200 chars |
| Max manifest issues | 30 | |
| Max code issues | 40 | |
| Max NIAP findings | 25 | |
| Max net sec issues | 15 | |
| Max vuln libs | 20 | |

---

## Known Issues / Limitations

- MobSF must be running and reachable. If it is not, the agent returns `{"error": "MobSF HTTP error: ..."}` and the coordinator continues without MobSF context. All downstream agents degrade gracefully.
- MobSF's scan can take over 2 minutes for large APKs. The 600-second timeout is generous but not infinite.
- The `_parse_certificate` function iterates `certificate_info` as a list of dicts. MobSF's actual API response format for this field has varied between versions; the current code handles the most common format but may silently skip data if MobSF's format changes.
- `code_issues` only captures `high`, `warning`, and `error` severity — `info` and `medium` findings are dropped. This is intentional to keep the context snippets focused.

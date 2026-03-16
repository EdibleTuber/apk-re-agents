# Manifest Analyzer Agent

**File**: `src/apk_re/agents/manifest_analyzer/server.py`

---

## Purpose

The manifest analyzer reads the decoded `AndroidManifest.xml` (produced by apktool) and extracts all security-relevant declarations into a structured schema. It identifies dangerous permissions, exported components that might be accessible to other apps, and intent filter registrations.

This agent uses an LLM to parse the XML because manifest files can be large and deeply nested, and extracting every component correctly (activities vs. services vs. receivers, exported vs. not, intent filter actions) is more reliable with a language model than with a bespoke XML parser — especially for edge cases like components exported implicitly via intent filters.

After the LLM responds, the agent applies deterministic post-processing to correct any misclassification of permissions as dangerous or safe.

---

## Pipeline Position

- **Stage**: `parallel_analysis` (Stage 3 of 7, runs in parallel with string_extractor and network_mapper)
- **Depends on**: `unpacker` (needs `/work/decompiled/apktool/AndroidManifest.xml`)
- **Depended on by**: `report_synthesizer` (reads `manifest_analyzer.json`)

---

## MCP Tools Exposed

### `analyze_manifest(manifest_path: str) -> str`

Analyze an AndroidManifest.xml file and extract security-relevant findings.

- `manifest_path`: Path to `AndroidManifest.xml` on the shared volume. If relative, resolved against `/work`.

Returns a JSON string serializing a `ManifestFindings` Pydantic model.

---

## How It Works

### Step 1 — Read the Manifest

```python
manifest_content = path.read_text()
```

The entire manifest file is read into memory and sent to the LLM as part of the prompt. There is no size truncation — manifest files are typically small (< 50 KB) and must be processed whole to avoid missing components.

### Step 2 — LLM Extraction

```python
findings = call_ollama(
    prompt=f"Analyze this AndroidManifest.xml and extract all permissions, activities, services, and receivers:\n\n{manifest_content}",
    output_schema=ManifestFindings,
    ollama_host=OLLAMA_HOST,
    model=MODEL_NAME,
    system_prompt=SYSTEM_PROMPT,
)
```

The system prompt is detailed and prescriptive:

```
You are an Android security analyst specializing in manifest analysis.
...
For each permission:
- Set dangerous=true for permissions in the DANGEROUS category (e.g., READ_CONTACTS, ...)
- Set dangerous=false for NORMAL permissions (...)

Extract ALL activities, services, and receivers declared in the manifest:
- Activities are declared with <activity> tags. Extract EVERY one, including the main launcher activity.
- Do NOT put activities in the services or receivers lists, or vice versa. Match the XML tag type.

For each component:
- Set exported=true if android:exported="true" or if it has intent-filters (implicitly exported)
- List all intent-filter actions
```

The LLM returns structured JSON conforming to `ManifestFindings`:

```python
class ManifestFindings(BaseModel):
    permissions: list[Permission]
    activities: list[Component]
    services: list[Component]
    receivers: list[Component]
```

### Step 3 — Permission Post-Processing

After the LLM responds, every permission is cross-checked against two hardcoded sets. This corrects any hallucinated or reversed dangerous/safe classifications:

```python
for perm in findings.permissions:
    if perm.name in KNOWN_NORMAL_PERMISSIONS:
        perm.dangerous = False
    elif perm.name in KNOWN_DANGEROUS_PERMISSIONS:
        perm.dangerous = True
```

Permissions not in either set keep whatever the LLM assigned. The LLM is still authoritative for unknown or custom permissions (e.g., `com.example.custom.PERMISSION`).

The `KNOWN_NORMAL_PERMISSIONS` set includes: `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, `VIBRATE`, `WAKE_LOCK`, `RECEIVE_BOOT_COMPLETED`, `FOREGROUND_SERVICE`, `BILLING`, `REQUEST_INSTALL_PACKAGES`, `NFC`, `BLUETOOTH`, `CHANGE_NETWORK_STATE`, `CHANGE_WIFI_STATE`, `SET_ALARM`, and two Google C2DM permissions.

The `KNOWN_DANGEROUS_PERMISSIONS` set covers all Android `DANGEROUS` protection-level permissions as of API 34: location (fine, coarse, background), contacts (read/write), camera, SMS (read/send/receive), call log (read/write), phone state, calendar, body sensors, activity recognition, Bluetooth (connect/scan), nearby WiFi, notifications, and media (images/video/audio).

---

## Input / Output

**Input**:
- `manifest_path`: `/work/decompiled/apktool/AndroidManifest.xml` (hardcoded by coordinator)

**Output** written to `findings/<job_id>/manifest_analyzer.json`:

```json
{
  "permissions": [
    {"name": "android.permission.INTERNET", "dangerous": false},
    {"name": "android.permission.ACCESS_FINE_LOCATION", "dangerous": true}
  ],
  "activities": [
    {
      "name": "com.example.app.MainActivity",
      "exported": true,
      "intent_filters": ["android.intent.action.MAIN"]
    }
  ],
  "services": [
    {
      "name": "com.example.app.SyncService",
      "exported": false,
      "intent_filters": []
    }
  ],
  "receivers": [
    {
      "name": "com.example.app.PushReceiver",
      "exported": true,
      "intent_filters": ["com.google.firebase.MESSAGING_EVENT"]
    }
  ]
}
```

---

## Key Constants

| Constant | Value | Notes |
|---|---|---|
| Model | `qwen2.5-coder:7b` | Overridden by `MODEL_NAME` env var |
| Ollama host | `http://localhost:11434` | Overridden by `OLLAMA_HOST` env var |
| LLM timeout | 600 seconds | Inherited from `call_ollama` default |
| Size truncation | None | Manifest files are always read whole |

---

## Post-Processing / Validation

The only validation performed is the permission reclassification loop described above. There is no schema validation beyond what Pydantic enforces automatically (field types, required fields). If the LLM omits a required field or returns a type mismatch, `model_validate_json` will raise and the tool will propagate the exception — the coordinator catches this, writes an error JSON, and continues.

---

## Known Issues / Limitations

- The LLM is asked to extract "EVERY" activity, service, and receiver, but for very large manifests (some apps declare hundreds of components) it may truncate its output or miss components near the end of the file. There is no chunking logic.
- The system prompt explicitly warns the LLM not to mix component types (e.g., put activities in the services list), but this type confusion has been observed with smaller models.
- Custom permissions defined by `<permission>` tags in the manifest are not explicitly handled — the LLM may or may not include them in the permissions list.
- There is no retry logic. If the LLM call fails or returns malformed JSON, the coordinator writes an error file and the manifest analysis is simply absent from the final report.

# Unpacker Agent

**File**: `src/apk_re/agents/unpacker/server.py`

---

## Purpose

The unpacker agent is the first stage of the pipeline. Its sole job is to decompile the input APK into human-readable form so that all subsequent agents have Java source code and decoded resources to analyze.

It runs two tools:

- **`run_jadx`**: Produces decompiled Java source code using [jadx](https://github.com/skylot/jadx). This is the primary source for all LLM-based analysis — manifest_analyzer, string_extractor, network_mapper, code_analyzer, api_extractor, and report_synthesizer all read from the jadx output directory.
- **`run_apktool`**: Decodes APK resources and produces a human-readable `AndroidManifest.xml` using [apktool](https://apktool.org/). The manifest_analyzer reads the manifest from the apktool output.

No LLM is involved. This agent is purely a subprocess wrapper.

---

## Pipeline Position

- **Stage**: `unpack` (Stage 1 of 7)
- **Depends on**: Nothing. This is the first stage.
- **Depended on by**: Every subsequent agent. jadx output feeds all analysis stages. apktool output feeds manifest_analyzer.

---

## MCP Tools Exposed

### `run_jadx(apk_path: str, output_dir: str = "/work/decompiled/jadx") -> str`

Decompile an APK using jadx.

- `apk_path`: Path to the APK file on the shared volume.
- `output_dir`: Directory to write decompiled Java source. Defaults to `/work/decompiled/jadx`.

Returns a success message (`"Decompiled to {output_dir}"`) or an error string if jadx is not found or exits non-zero.

### `run_apktool(apk_path: str, output_dir: str = "/work/decompiled/apktool") -> str`

Decode an APK using apktool (resources and manifest).

- `apk_path`: Path to the APK file on the shared volume.
- `output_dir`: Directory to write decoded resources. Defaults to `/work/decompiled/apktool`.

Returns a success message or an error string.

---

## How It Works

Both tools follow the same pattern: create the output directory, run a subprocess, check the return code, return stdout/stderr as a string.

```python
def _run_jadx_impl(apk_path: str, output_dir: str) -> str:
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    result = subprocess.run(
        ["jadx", "--deobf", "-d", output_dir, apk_path],
        capture_output=True,
        text=True,
        timeout=300,
    )
    if result.returncode != 0:
        return f"jadx error: {result.stderr}"
    return f"Decompiled to {output_dir}"
```

The `--deobf` flag enables jadx's built-in deobfuscation pass, which renames mangled identifiers back to readable forms where possible. This improves the quality of downstream LLM analysis.

```python
def _run_apktool_impl(apk_path: str, output_dir: str) -> str:
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    result = subprocess.run(
        ["apktool", "d", "-f", "-o", output_dir, apk_path],
        ...
        timeout=300,
    )
```

The `-f` flag forces overwrite of any existing output directory. This makes re-runs on the same job directory safe.

Both implementations are sync functions (`_run_jadx_impl`, `_run_apktool_impl`) called via `anyio.to_thread.run_sync` from the async tool handlers. This keeps the asyncio event loop free during the subprocess wait, allowing SSE keepalive pings to fire.

---

## Input / Output

**Input**:
- `apk_path`: e.g., `/work/com.example.app.apk`

**Output** (written to shared volume, not to findings directory):
- `/work/decompiled/jadx/sources/` — Java source tree
- `/work/decompiled/apktool/AndroidManifest.xml` — decoded manifest
- `/work/decompiled/apktool/res/` — decoded resources

The coordinator also writes the tool results to `findings/<job_id>/unpacker.json`:

```json
{
  "jadx": "Decompiled to /work/decompiled/jadx",
  "apktool": "Decoded to /work/decompiled/apktool"
}
```

---

## Key Constants

| Constant | Value | Notes |
|---|---|---|
| subprocess timeout | 300 seconds | Per-tool. Large APKs (100+ MB) can take several minutes. |
| jadx flags | `--deobf` | Enables deobfuscation pass |
| apktool flags | `d -f` | Decode, force overwrite |

---

## Known Issues / Limitations

- If jadx fails (non-zero exit), the coordinator still records the error JSON and continues. Subsequent agents will find no `.java` files in the jadx directory and will return empty results rather than crashing.
- The 300-second subprocess timeout may be insufficient for very large APKs (>100 MB) with complex ProGuard/R8 configurations. If this triggers, jadx will be killed mid-run and the output directory will be partially populated.
- jadx's deobfuscation is heuristic; class names may still be mangled for heavily obfuscated apps, which can reduce LLM analysis quality.
- Both tools hardcode their output directories as defaults. The coordinator always passes these defaults — there is currently no mechanism to customize output paths per job.

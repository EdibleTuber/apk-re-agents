# APK RE Agents — Pipeline Overview

## Agent Table

| Agent | Port | Model | Role |
|---|---|---|---|
| unpacker | 8080 | none | Decompiles APK with jadx and apktool |
| mobsf_analyzer | 8080 | none (rule-based) | Runs MobSF static scan, extracts structured findings |
| manifest_analyzer | 8080 | qwen2.5-coder:7b | LLM analysis of AndroidManifest.xml |
| string_extractor | 8080 | none (regex + entropy) | Scans decompiled source for secrets, URLs, tokens |
| network_mapper | 8080 | qwen2.5-coder:7b | Maps network endpoints and TLS behavior |
| code_analyzer | 8080 | qwen2.5-coder:7b | Triages and deep-analyzes security-relevant classes |
| api_extractor | 8080 | qwen2.5-coder:7b | Extracts API endpoint definitions (Retrofit + fallback) |
| report_synthesizer | 8080 | qwen2.5-coder:7b | Synthesizes all findings into final security report |

All agents listen on port 8080 inside their container and expose an MCP-over-SSE endpoint at `http://<service_name>:8080/sse`. The coordinator connects to each agent using Docker Compose internal DNS.

---

## Pipeline Stages

```
APK file on shared volume
        │
        ▼
┌─────────────────────────────────┐
│  Stage 1: unpack                │  Sequential
│  Agent: unpacker                │
│  Writes: /work/decompiled/jadx/ │
│          /work/decompiled/apktool/│
└─────────────────────────────────┘
        │
        ▼
┌─────────────────────────────────┐
│  Stage 2: mobsf_pre_scan        │  Sequential
│  Agent: mobsf_analyzer          │
│  Writes: mobsf_analyzer.json    │
│  Then coordinator digests this  │
│  into three snippet files:      │
│    mobsf_code_context.txt       │
│    mobsf_network_context.txt    │
│    mobsf_api_flagged.txt        │
└─────────────────────────────────┘
        │
        ▼
┌─────────────────────────────────────────────────────────┐
│  Stage 3: parallel_analysis                             │  Parallel (asyncio.gather)
│  Agents: manifest_analyzer, string_extractor,           │
│          network_mapper                                 │
│  Writes: manifest_analyzer.json                         │
│          string_extractor.json                          │
│          network_mapper.json                            │
└─────────────────────────────────────────────────────────┘
        │
        ▼
┌─────────────────────────────────┐
│  Stage 4: code_triage           │  Sequential
│  Agent: code_analyzer           │
│  Tool: triage_classes           │
│  Writes: code_analyzer.json     │
└─────────────────────────────────┘
        │
        ▼
┌─────────────────────────────────┐
│  Stage 5: code_deep             │  Sequential
│  Agent: code_analyzer           │
│  Tool: analyze_class            │
│  (iterates classes with         │
│   relevance_score >= 0.6)       │
│  Writes: code_analyzer_deep.json│
└─────────────────────────────────┘
        │
        ▼
┌─────────────────────────────────┐
│  Stage 6: api_extraction        │  Sequential
│  Agent: api_extractor           │
│  Writes: api_extractor.json     │
└─────────────────────────────────┘
        │
        ▼
┌─────────────────────────────────┐
│  Stage 7: report                │  Sequential
│  Agent: report_synthesizer      │
│  Reads all *.json from job dir  │
│  Writes: report_synthesizer.json│
└─────────────────────────────────┘
```

---

## Shared Volume Layout

All containers mount the same volume at `/work`. The coordinator mounts it at a configurable host path (default `/data/apk_re/shared`).

```
/work/
├── <apk_filename>.apk          # Input APK, placed here before job starts
│
├── decompiled/
│   ├── jadx/                   # jadx Java source output
│   │   └── sources/
│   │       └── com/example/app/
│   │           └── *.java
│   └── apktool/                # apktool resource/manifest output
│       ├── AndroidManifest.xml
│       ├── res/
│       └── smali/
│
└── findings/
    └── <job_id>/
        ├── status.json                 # Pipeline progress
        ├── mobsf_analyzer.json         # MobSF raw structured findings
        ├── mobsf_code_context.txt      # Snippet: MobSF-flagged files for code_analyzer
        ├── mobsf_network_context.txt   # Snippet: network security issues for network_mapper
        ├── mobsf_api_flagged.txt       # Snippet: filename stems for api_extractor Phase 4
        ├── manifest_analyzer.json
        ├── string_extractor.json
        ├── network_mapper.json
        ├── code_analyzer.json          # Triage results (all scored classes)
        ├── code_analyzer_deep.json     # Deep analysis (score >= 0.6 only)
        ├── api_extractor.json
        └── report_synthesizer.json     # Final security report
```

---

## Transport and Communication

- **Protocol**: MCP over SSE (`mcp.client.sse.sse_client`)
- **Timeout**: `sse_read_timeout=3600` seconds — necessary because per-file LLM calls accumulate over dozens of files and the total wall time can reach 30–60 minutes
- **Keepalive**: `sse_starlette` sends 15-second pings to keep the connection alive; this requires that agent tools are `async def` and offload blocking work to a thread pool (`anyio.to_thread.run_sync`), otherwise the event loop blocks and pings cannot fire

---

## Data Flow Summary

Each stage writes one JSON findings file per agent to `/work/findings/<job_id>/`. The coordinator reads and passes paths between stages — agents themselves never read other agents' output. The only exception is:

1. The coordinator digests `mobsf_analyzer.json` after stage 2 into three small text snippet files, then passes those snippet paths as arguments to later agent tool calls.
2. The coordinator reads `code_analyzer.json` during `code_deep` to identify which classes to deep-analyze.
3. `report_synthesizer` reads all findings files directly from the job directory to construct its synthesis prompt.

# APK RE Agents -- Design Document

## What This Is

An automated APK reverse engineering pipeline. You submit an APK, it gets decompiled and analyzed by a team of specialized subagents, and you get back a structured report covering permissions, API endpoints, hardcoded secrets, network behavior, and code-level findings.

The system runs entirely on the inference server (colocated with Ollama). A lightweight API lets external clients (like pi-mono on the Pi 5) submit jobs and check results.

## Core Hypothesis

Small local models (7B parameters) can handle targeted security extraction tasks when given narrow prompts and structured output schemas. The Manifest Analyzer proved this -- qwen2.5-coder:7b correctly extracts permissions, activities, services, and receivers from AndroidManifest.xml with Pydantic-enforced JSON output.

## System Architecture

```
                        Inference Server
 +---------------------------------------------------------+
 |                                                         |
 |   Coordinator (FastAPI, port 8000)                      |
 |     |                                                   |
 |     |-- POST /jobs       Submit APK for analysis        |
 |     |-- GET  /jobs/{id}  Check job status / get report  |
 |     |-- GET  /health     Health check                   |
 |     |                                                   |
 |     +-- Pipeline Orchestrator                           |
 |           |                                             |
 |           |  MCP/SSE connections                        |
 |           |                                             |
 |   +-------+-------+-------+-------+----+----+----+----+|
 |   |       |       |       |       |    |    |    |    ||
 |   v       v       v       v       v    v    v    v    ||
 |  [unpack][mobsf_a][manifest][string][network][code][api][report]|
 |   :9000   :9007    :9001    :9002   :9003  :9004 :9005 :9006   |
 |                                                         |
 |   Each agent = Docker container + MCP server            |
 |                                                         |
 |   Ollama (port 11434) <--- agents call for inference    |
 |                                                         |
 |   /work  <--- shared Docker volume                      |
 |     /input/             APKs staged here                |
 |     /decompiled/        jadx + apktool output           |
 |     /findings/{job_id}/ Per-job JSON results            |
 |                                                         |
 +---------------------------------------------------------+
         ^
         |  HTTP (submit APK, poll status, get report)
         |
     Pi 5 (pi-mono)
```

## How a Job Runs

1. **Client submits an APK** via `POST /jobs` with `{"apk_path": "/work/input/some.apk"}`. Gets back a `job_id` immediately (HTTP 202).

2. **Pipeline runs in background** through 7 stages:

```
Stage 1: unpack (sequential)
  unpacker -> runs jadx + apktool, writes to /decompiled/

Stage 2: mobsf_pre_scan (sequential)
  mobsf_analyzer -> uploads APK to MobSF REST API, digests results into 3 snippet
                    files used by downstream agents as context; non-fatal if MobSF
                    is unavailable or times out

Stage 3: parallel_analysis (concurrent)
  manifest_analyzer  \
  string_extractor    }-- all run simultaneously
  network_mapper     /   (network_mapper receives mobsf_network_context.txt)

Stage 4: code_triage (sequential)
  code_analyzer -> scores classes in batches of 5, writes to code_analyzer.json
                   (receives mobsf_code_context.txt to boost flagged classes)

Stage 5: code_deep (sequential)
  code_analyzer -> reads triage results, deep-analyzes classes scoring >= 0.6
                   writes to code_analyzer_deep.json

Stage 6: api_extraction (sequential)
  api_extractor -> regex extracts Retrofit endpoints, LLM enriches per-file
                   (receives mobsf_api_flagged.txt for +10 scoring boost)

Stage 7: report (sequential)
  report_synthesizer -> combines all findings into final report
```

3. **Each stage writes findings** to `/work/findings/{job_id}/{agent_name}.json`.

4. **Client polls** `GET /jobs/{job_id}` to check progress. Status includes `state` (pending/running/completed/failed) and `current_stage`.

## Component Details

### Coordinator (`src/apk_re/coordinator/`)

**api.py** -- FastAPI application factory. Three endpoints:
- `GET /health` -- returns `{"status": "ok"}`
- `POST /jobs` -- accepts `JobRequest`, writes initial status, kicks off pipeline in background
- `GET /jobs/{job_id}` -- reads `status.json` from disk, returns current state

**pipeline.py** -- Orchestrates the 6-stage pipeline. Each stage has:
- A list of agents to invoke
- A `parallel` flag (if true, agents run concurrently via `asyncio.gather`)

The pipeline connects to each agent via MCP over SSE (`mcp.client.sse.sse_client`), discovers available tools, and calls the appropriate ones. Results get written to the shared volume as JSON.

**agent_manager.py** -- Manages Docker container lifecycle. Handles:
- Registering agents (name + image + auto-assigned port)
- Starting containers with shared volume mount
- Stopping and removing containers

### Agents (`src/apk_re/agents/`)

Each agent is a Docker container running an MCP server over SSE on port 8080 (mapped to host ports 9000-9006).

**Base agent** (`agents/base/base_agent.py`) -- Provides shared building blocks:
- `create_agent_server(name)` -- factory that returns a FastMCP instance with a `read_file` tool pre-registered
- `call_ollama(prompt, output_schema, ...)` -- calls Ollama with a Pydantic JSON schema for structured output, returns a validated model instance
- `LIBRARY_PATH_SEGMENTS` -- canonical list of third-party library path prefixes to exclude from analysis (io/netty, okio, okhttp3, retrofit2, dagger, androidx, com/google, kotlin, io/grpc, org/slf4j, etc.)
- `is_library_path(path)` -- helper to check if a file path belongs to a library

**MobSF Analyzer** (`agents/mobsf_analyzer/server.py`) -- No LLM, pure REST. Uploads the APK to a locally-hosted MobSF instance via its REST API (upload → scan → report_json). Parses the JSON report into a `MobSFFindings` Pydantic model covering: cert analysis, apkid packer detection, NIAP compliance, manifest issues, high-severity code patterns, network security config issues, and vulnerable library list. Non-fatal — pipeline continues with empty context if MobSF is unreachable or times out (SCAN_TIMEOUT=600s).

After `mobsf_pre_scan` completes, the coordinator reads `mobsf_analyzer.json` and writes 3 plain-text snippet files to the job findings directory for downstream agents to consume:
- `mobsf_code_context.txt` — class-level code issues for code_analyzer triage system prompt
- `mobsf_network_context.txt` — network security issues for network_mapper per-file prompt prefix
- `mobsf_api_flagged.txt` — file stems of MobSF-flagged classes for api_extractor scoring boost

**Unpacker** (`agents/unpacker/server.py`) -- Pure tooling, no LLM. Extends base agent with:
- `run_jadx` -- decompiles APK to Java source (with deobfuscation)
- `run_apktool` -- decodes APK resources and manifest

**Manifest Analyzer** (`agents/manifest_analyzer/server.py`) -- LLM-powered (qwen2.5-coder:7b). Reads AndroidManifest.xml and uses Ollama to extract structured security findings:
- Permissions with dangerous/normal classification
- Activities, services, and receivers with exported status and intent filters
- Uses a baked-in system prompt with the full Android dangerous permissions list
- Post-processing overrides LLM permission classification with hardcoded maps for known NORMAL and DANGEROUS permissions (LLM unreliable for this)

**Network Mapper** (`agents/network_mapper/server.py`) -- LLM-powered (qwen2.5-coder:7b). Two-phase analysis with per-file LLM calls:
- Phase 1 (regex): Extracts hardcoded URL literals from `.java` files, filters false positives (schema URIs, docs)
- Phase 2 (LLM): Pre-filters files for network keywords (OkHttp, Retrofit, HttpURLConnection, WebSocket, SSL, CertificatePinner, etc.), then sends each file individually to the LLM for endpoint/protocol/cert-pinning extraction
- Post-processing validates endpoint fields (must be URL/hostname/IP, not class names), overrides LLM source_class with path-derived names, and deduplicates across both finding sources

**API Extractor** (`agents/api_extractor/server.py`) -- Hybrid regex + LLM. Four-phase analysis:
- Phase 1 (regex): Extracts Retrofit `@GET/@POST/@PUT/@DELETE/@PATCH` annotations directly from code — deterministic, catches all endpoints
- Phase 2 (regex): Discovers base URL configurations (`baseUrl()`, `BASE_URL`, URL literals near Retrofit builders)
- Phase 3 (LLM): Sends each Retrofit interface file individually to extract request/response field schemas
- Phase 4 (LLM fallback): Files using OkHttp/Volley/HttpURLConnection directly (non-Retrofit) are processed one-at-a-time with a general extraction prompt
- Post-processing filters non-API URLs (repo links, docs)

**Report Synthesizer** (`agents/report_synthesizer/server.py`) -- LLM-powered (qwen2.5-coder:32b). The final pipeline stage:
- Reads all previous agent findings from `/work/findings/{job_id}/`
- Synthesizes a coherent security report with risk level, key findings, and recommendations
- Handles missing findings gracefully (some agents may have failed)
- Produces a SecurityReport with executive summary, per-category analysis, and actionable recommendations

**Code Analyzer** (`agents/code_analyzer/server.py`) -- LLM-powered (glm-4.7-flash). Exposes two tools:
- `triage_classes` -- pre-filters Java files for security keywords, then sends them to the LLM in batches of 5 (not all at once) for scoring. Post-processing clamps scores to 0.0-1.0 (model outputs percentages), filters hallucinated class names against actual input, and assigns default flags when the LLM returns empty lists.
- `analyze_class` -- deep security analysis of a single Java file. Called by the pipeline's `code_deep` stage for classes scoring >= 0.6 in triage.

**String Extractor** (`agents/string_extractor/server.py`) -- Pure regex, no LLM. Scans decompiled Java source for:
- URLs (filtering Android/W3C/Apache false positives)
- API keys with known prefixes (Google `AIza`, OpenAI `sk-`, AWS `AKIA`, GitHub `ghp_`, GitLab `glpat-`)
- JWT tokens (`eyJ...eyJ...` pattern)
- Base64 encoded blobs (20+ chars, entropy > 4.5, must contain digits or +/=)
- Generic high-entropy string literals (entropy > 4.0)
- Calculates Shannon entropy for each finding to help identify secrets
- Skips library code via shared `is_library_path()` filter
- Filters false positives: camelCase/PascalCase identifiers, Java class suffixes, JVM type descriptors, Kotlin name-mangled methods (m<digits> prefix, -<hash> suffix), STYLEABLE getter names, Java class path strings, underscore resource identifiers
- Deduplicates by value, caps at 200 findings, skips files over 1MB

### Ollama Integration

Inference happens agent-side. Each agent container that needs LLM has its own Ollama client, connects directly to the Ollama server, and handles all reasoning internally. The coordinator only tells agents *what* to analyze, not *how*.

```
Coordinator                    Agent Container
    |                               |
    |-- call_tool("analyze_*") ---->|
    |                               |-- read file from /work
    |                               |-- build prompt (baked-in template)
    |                               |-- ollama.chat(model, prompt, format=schema)
    |                               |-- validate response with Pydantic
    |<---- structured JSON ---------│
```

Key constraints:
- Narrow prompts: each LLM call processes 1 file (network mapper, API extractor) or a small batch of 5 (code analyzer triage). No massive concatenated prompts.
- Prompt templates are constants baked into the agent code
- Structured output enforced via Pydantic JSON schema passed to Ollama
- Agent reads its own files -- coordinator does not pass file content over MCP
- Regex handles deterministic extraction (Retrofit annotations, URL literals); LLM handles ambiguous analysis (schemas, security classification)
- All blocking/LLM calls are `async def` + `anyio.to_thread.run_sync` to avoid blocking the asyncio event loop (FastMCP does NOT run sync tools in a thread pool)
- Ollama call timeout: 600s (raised from 120s — P40 hardware is slow on larger batches)

### Post-Processing: "LLM Generates, Code Validates"

The 7B model is unreliable for certain deterministic constraints (numeric ranges, known fact lookups, field format enforcement). Rather than iterating on prompts indefinitely, each agent applies code-level post-processing to enforce what the model can't:

| Agent | Post-processing |
|-------|----------------|
| Manifest Analyzer | Override permission classification with hardcoded NORMAL/DANGEROUS maps |
| Code Analyzer | Clamp scores >1.0 by dividing by 100; filter hallucinated classes against input files; assign default flags from source keywords |
| Network Mapper | Validate endpoint field matches URL/hostname/IP regex; replace invalid with "unknown"; override LLM source_class with path-derived name for consistent dedup |
| API Extractor | Regex extracts Retrofit annotations deterministically; LLM enriches per-file; filter non-API URLs (repo links, docs) |
| String Extractor | Library path filtering, Kotlin mangled name detection, STYLEABLE/path/identifier filters |

This pattern is cheaper and more reliable than upgrading to a larger model for these specific failure modes.

### Configuration (`src/apk_re/config.py`)

All settings via environment variables (no hardcoded IPs):

| Variable | Default | Purpose |
|----------|---------|---------|
| `OLLAMA_HOST` | `http://localhost:11434` | Ollama inference endpoint |
| `SMALL_MODEL` | `qwen2.5-coder:7b` | Model for extraction agents |
| `LARGE_MODEL` | `qwen2.5-coder:32b-instruct-q4_K_M` | Model for report synthesis |
| `SHARED_VOLUME` | `/data/apk_re/shared` | Shared volume path |
| `COORDINATOR_PORT` | `8000` | Coordinator API port |
| `AGENT_BASE_PORT` | `9000` | First agent port (auto-increments) |

In Docker, set `OLLAMA_HOST` via a `.env` file in the project root (gitignored). Docker Compose reads it automatically.

### Data Schemas (`src/apk_re/schemas.py`)

All inter-agent communication uses Pydantic models serialized as JSON:

- **JobRequest** -- `apk_path` + auto-generated `job_id`
- **JobStatus** -- `job_id`, `state`, `current_stage`, `results`
- **ManifestFindings** -- permissions, activities, services, receivers
- **StringFinding** -- value, category (api_key/url/token/encoded_blob), source file, entropy
- **EndpointFinding** -- URL, HTTP method, source class, request/response field shapes
- **CodeAnalysisSummary** -- class name, relevance score, summary, flags
- **NetworkFinding** -- endpoint, protocol, cert pinning, source class
- **MobSFCertificate** -- subject, issuer, algorithm, valid_from/to, certificate findings list
- **MobSFFindings** -- app_name, package_name, version, SDK levels, certificate, apkid detections, vulnerable libraries, manifest/code/NIAP/network security issues
- **AgentResult** -- generic wrapper (agent name, job ID, status, findings dict)

## Communication Flow

```
Coordinator                          Agent Container
    |                                      |
    |-- SSE connect to :port/sse --------->|
    |<--------- SSE session established ---|
    |                                      |
    |-- initialize() -------------------->|
    |<--------- capabilities --------------|
    |                                      |
    |-- list_tools() -------------------->|
    |<--------- [read_file, run_jadx, ...]-|
    |                                      |
    |-- call_tool("run_jadx", {args}) ---->|
    |<--------- result --------------------|
    |                                      |
    |-- (write result to shared volume)    |
    |-- (close SSE connection)             |
```

The coordinator is the MCP **client**. Each agent is an MCP **server**. The coordinator decides what tools to call and in what order -- agents don't make decisions, they just execute.

## Shared Volume Layout

```
/work/
  input/
    some-app.apk              # APK to analyze
  decompiled/
    jadx/                     # jadx Java output
      com/example/app/
        MainActivity.java
        ...
    apktool/                  # apktool decoded output
      AndroidManifest.xml
      res/
      smali/
  findings/
    {job_id}/
      status.json                # Pipeline progress
      unpacker.json              # Unpacker results
      mobsf_analyzer.json        # Full MobSF structured findings
      mobsf_code_context.txt     # Snippet: code issues for code_analyzer
      mobsf_network_context.txt  # Snippet: network issues for network_mapper
      mobsf_api_flagged.txt      # Snippet: flagged file stems for api_extractor
      manifest_analyzer.json     # Manifest analysis
      string_extractor.json      # Secrets/strings found
      network_mapper.json        # Network behavior
      code_analyzer.json         # Code triage (scores + flags)
      code_analyzer_deep.json    # Deep analysis of high-scoring classes
      api_extractor.json         # API endpoints (regex + LLM enriched)
      report_synthesizer.json    # Final report
```

## Docker Setup

`docker-compose.yml` defines services sharing a `shared_data` Docker volume mounted at `/work` across all containers.

Each agent has its own Dockerfile in `src/apk_re/agents/{name}/Dockerfile`. The unpacker's Dockerfile includes jadx 1.5.1 and apktool 2.9.3 with a JDK. LLM-powered agents include the `ollama` Python SDK.

Containers that need to reach Ollama on the host use `extra_hosts: host.docker.internal:host-gateway` for Linux compatibility.

## Model Allocation

| Agent | Model | Env Var | Rationale |
|-------|-------|---------|-----------|
| Unpacker | none | — | Pure tooling (jadx + apktool) |
| MobSF Analyzer | none | — | Pure REST (httpx to MobSF API) |
| Manifest Analyzer | qwen2.5-coder:7b | `SMALL_MODEL` | Structured extraction, post-processing handles classification |
| String Extractor | none | — | Pure regex + entropy |
| Network Mapper | qwen2.5-coder:7b | `SMALL_MODEL` | Pattern recognition, post-processing validates endpoints |
| Code Analyzer | glm-4.7-flash | `REASONING_MODEL` | Needs accurate scoring and flag assignment |
| API Extractor | glm-4.7-flash | `REASONING_MODEL` | Hybrid regex + faithful LLM enrichment per file |
| Report Synthesizer | glm-4.7-flash | `REASONING_MODEL` | Coherent long-form reasoning and accurate synthesis |

Models are set via `.env` file: `SMALL_MODEL=qwen2.5-coder:7b`, `REASONING_MODEL=glm-4.7-flash`

## Current State

**Implemented and tested:**
- Coordinator (API + pipeline orchestrator + agent manager)
- All data schemas (including MobSFFindings, MobSFCertificate)
- Configuration with env vars
- Base agent with MCP template + Ollama helper (600s timeout)
- Unpacker agent (jadx + apktool, with Dockerfile)
- MobSF Analyzer agent (REST-only, with Dockerfile; non-fatal on timeout)
- Manifest Analyzer agent (LLM-powered, with Dockerfile)
- String Extractor agent (regex-based, with Dockerfile)
- Network Mapper agent (LLM-powered, with Dockerfile)
- Code Analyzer agent (LLM-powered, with Dockerfile)
- API Extractor agent (LLM-powered, with Dockerfile)
- Report Synthesizer agent (LLM-powered, with Dockerfile)
- Docker Compose with coordinator + MobSF service + all 8 agents (complete pipeline)
- MobSF pre-pass with context snippet injection to downstream agents
- All blocking tool calls made async via `anyio.to_thread.run_sync` (event loop fix)
- End-to-end pipeline tested against Ergatta APK; all 7 stages complete successfully
- Post-processing validation on all LLM-powered agents (Round 2 prompt tuning)
- Round 3: Hybrid regex+LLM extraction for API extractor, per-file LLM calls for network mapper, batched triage for code analyzer, code_deep stage wired up

**Known issues under investigation:**
- `code_analyzer` `sent_classes` validation filter rejecting ~99% of triage results — only 1 class surviving per run. Root cause: class name format mismatch between path-derived names and LLM-returned names. Needs `pipeline.py` + unpacker output path inspection before fix.
- `network_mapper` emitting `BASE.URL.PLACEHOLDER` hallucination — LLM inventing a value when base URL is unresolved instead of omitting it.
- `network_mapper` not surfacing Braze/Firebase domains — those files filtered by `is_library_path` before LLM sees them.
- `api_extractor` missing core workflow endpoints (`/workout_results`, `/workout_history`, etc.) — scoring function prioritizing config/feature-flag interfaces over core API interfaces.

**Not yet implemented:**
- Error handling / retry logic in pipeline
- Authentication on the coordinator API

## Running with Docker

```bash
# Create .env with your Ollama host
echo "OLLAMA_HOST=http://192.168.1.14:11434" > .env

# Build and start
docker compose up --build

# Force full rebuild (no cache)
docker compose build --no-cache && docker compose up

# Submit a job
docker compose exec coordinator mkdir -p /work/input
docker compose cp some-app.apk coordinator:/work/input/
curl -X POST http://localhost:8000/jobs \
  -H "Content-Type: application/json" \
  -d '{"apk_path": "/work/input/some-app.apk"}'

# Check results
curl http://localhost:8000/jobs/{job_id}
```

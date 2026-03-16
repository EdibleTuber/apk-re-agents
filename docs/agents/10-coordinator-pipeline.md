# Coordinator Pipeline

**File**: `src/apk_re/coordinator/pipeline.py`

---

## Purpose

The coordinator pipeline orchestrates the entire analysis run. It is not an agent — it runs in the coordinator container and is responsible for:

1. Defining the ordered list of pipeline stages
2. Connecting to each agent's MCP-over-SSE endpoint
3. Calling the appropriate tool(s) on each agent with the correct arguments
4. Writing agent output to the job findings directory
5. Post-processing MobSF output into snippet files for downstream agents
6. Writing job status updates

The coordinator is the only component that knows the full pipeline structure. Individual agents know nothing about other agents or the pipeline order.

---

## Key Data Structures

### `PipelineStage`

```python
@dataclass
class PipelineStage:
    name: str
    agents: list[str]
    parallel: bool = False
```

A stage groups one or more agents and declares whether they run in parallel. Currently only `parallel_analysis` (Stage 3) runs agents in parallel; all other stages are sequential.

### `Pipeline`

```python
class Pipeline:
    AGENT_NAMES = [
        "unpacker", "manifest_analyzer", "string_extractor",
        "network_mapper", "code_analyzer", "api_extractor",
        "report_synthesizer", "mobsf_analyzer",
    ]

    def __init__(self, shared_volume: str = "/data/apk_re/shared", agent_urls: dict[str, str] | None = None):
        self.shared_volume = Path(shared_volume)
        self.agent_urls = agent_urls or {
            name: f"http://{name}:8080/sse" for name in self.AGENT_NAMES
        }
        self.stages = self._default_stages()
```

Agent URLs default to Docker Compose internal DNS (`http://unpacker:8080/sse`, etc.). These can be overridden at construction time for testing or non-Docker deployments.

---

## Pipeline Stages

```python
@staticmethod
def _default_stages() -> list[PipelineStage]:
    return [
        PipelineStage(name="unpack",           agents=["unpacker"],                                parallel=False),
        PipelineStage(name="mobsf_pre_scan",   agents=["mobsf_analyzer"],                         parallel=False),
        PipelineStage(name="parallel_analysis",agents=["manifest_analyzer","string_extractor","network_mapper"], parallel=True),
        PipelineStage(name="code_triage",      agents=["code_analyzer"],                           parallel=False),
        PipelineStage(name="code_deep",        agents=["code_analyzer"],                           parallel=False),
        PipelineStage(name="api_extraction",   agents=["api_extractor"],                           parallel=False),
        PipelineStage(name="report",           agents=["report_synthesizer"],                      parallel=False),
    ]
```

The `code_analyzer` agent appears in two stages: `code_triage` and `code_deep`. The stage name is passed through to `_execute_agent_tools` so the coordinator can branch its behavior for each stage.

---

## How It Works

### `Pipeline.run(job: JobRequest) -> JobStatus`

```python
async def run(self, job: JobRequest) -> JobStatus:
    job_dir = self.shared_volume / "findings" / job.job_id
    job_dir.mkdir(parents=True, exist_ok=True)
    status = JobStatus(job_id=job.job_id, state="running")

    for stage in self.stages:
        status.current_stage = stage.name
        self._write_status(job_dir, status)
        await self._run_stage(stage, job)
        if stage.name == "mobsf_pre_scan":
            self._digest_mobsf_findings(job)

    status.state = "completed"
    status.current_stage = None
    self._write_status(job_dir, status)
    return status
```

Iterates stages in order. After `mobsf_pre_scan` completes, `_digest_mobsf_findings` runs synchronously before Stage 3 starts. Status is written to `status.json` before each stage and after the final stage.

### `_run_stage`

```python
async def _run_stage(self, stage: PipelineStage, job: JobRequest) -> None:
    if stage.parallel:
        await asyncio.gather(
            *[self._call_agent(agent, job, stage.name) for agent in stage.agents]
        )
    else:
        for agent in stage.agents:
            await self._call_agent(agent, job, stage.name)
```

Parallel stages use `asyncio.gather`. Sequential stages iterate agents one by one.

### `_call_agent`

```python
async def _call_agent(self, agent_name: str, job: JobRequest, stage_name: str = "") -> None:
    url = self.agent_urls.get(agent_name)
    findings_file = findings_dir / f"{agent_name}.json"
    # Exception: code_deep writes to a separate file
    if stage_name == "code_deep" and agent_name == "code_analyzer":
        findings_file = findings_dir / "code_analyzer_deep.json"

    async with sse_client(url, sse_read_timeout=60 * 60) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            tool_names = [t.name for t in tools.tools]
            result = await self._execute_agent_tools(session, agent_name, tool_names, job, stage_name)
            findings_file.write_text(
                json.dumps(result, indent=2) if isinstance(result, dict) else str(result)
            )
```

The `sse_read_timeout=3600` (one hour) is critical. Without it, the default httpx read timeout (5 seconds) would fire during the first long LLM call. All 7B model LLM calls take 60–120 seconds each; some agents make 15+ calls in sequence.

Exceptions are caught at this level. If anything fails, an error JSON is written and the stage continues with the next agent.

### `_execute_agent_tools`

The large dispatch method that routes each `agent_name` to the appropriate tool call(s). Key behaviors:

**unpacker**: Translates the APK path from the coordinator's volume mount path to the agent's `/work` mount path, then calls both `run_jadx` and `run_apktool`. Returns `{"jadx": ..., "apktool": ...}`.

**manifest_analyzer**, **string_extractor**, **api_extractor**, **mobsf_analyzer**, **report_synthesizer**: Single tool call, result parsed from JSON, written as-is.

**network_mapper**: Passes `mobsf_context_path` from `_snippet_path(job, "mobsf_network_context.txt")`.

**code_analyzer (triage stage)**:
```python
result = await session.call_tool(
    "triage_classes",
    arguments={
        "source_dir": source_dir,
        "mobsf_context_path": self._snippet_path(job, "mobsf_code_context.txt"),
    },
)
```

**code_analyzer (deep stage)**:
```python
triage_data = json.loads(triage_file.read_text())
classes = triage_data.get("classes", [])
deep_results = []
for cls in classes:
    if cls.get("relevance_score", 0) >= 0.6:
        class_path = f"{source_dir}/sources/{cls['class_name'].replace('.', '/')}.java"
        result = await session.call_tool(
            "analyze_class", arguments={"file_path": class_path}
        )
        deep_results.append(json.loads(result_text))
return {"deep_analysis": deep_results}
```

The coordinator reads `code_analyzer.json` from the previous stage, filters to score >= 0.6, constructs file paths, and calls `analyze_class` for each one sequentially. This can produce a large number of individual LLM calls depending on how many classes scored >= 0.6.

### `_digest_mobsf_findings`

Reads `mobsf_analyzer.json` after Stage 2 and writes three context snippet files:

```python
# mobsf_code_context.txt — list of MobSF-flagged files with severity and title
lines = ["MobSF flagged these files for dangerous API patterns:"]
for issue in code_issues:
    fp = issue.get("file", "")
    if fp:
        lines.append(f"  [{issue.get('severity', '')}] {fp} — {issue.get('title', '')}")
snippet = "\n".join(lines)[:1500]
(findings_dir / "mobsf_code_context.txt").write_text(snippet)

# mobsf_network_context.txt — network security config issues
lines = ["MobSF network security config findings:"]
lines.extend(f"  - {issue}" for issue in net_issues[:10])
snippet = "\n".join(lines)[:1000]
(findings_dir / "mobsf_network_context.txt").write_text(snippet)

# mobsf_api_flagged.txt — lowercase filename stems of network-relevant flagged files
network_keywords = {"http", "url", "network", "socket", "ssl", "tls", "request", "retrofit"}
for issue in code_issues:
    if any(kw in issue.get("title", "").lower() for kw in network_keywords):
        fp = issue.get("file", "")
        if fp:
            flagged_stems.add(Path(fp).stem.lower())
(findings_dir / "mobsf_api_flagged.txt").write_text("\n".join(sorted(flagged_stems)))
```

If `mobsf_analyzer.json` contains `{"error": ...}`, the digest is skipped and downstream agents receive empty context paths.

### `_snippet_path`

```python
def _snippet_path(self, job: JobRequest, filename: str) -> str:
    host_path = self.shared_volume / "findings" / job.job_id / filename
    if not host_path.exists():
        return ""
    return str(host_path).replace(str(self.shared_volume), "/work")
```

Converts a host-side path (under `shared_volume`) to an agent-side path (under `/work`), but only if the file exists. If it does not exist (e.g., MobSF failed or produced no relevant data), returns `""` so agents fall back gracefully.

---

## Job Lifecycle

A job starts with a `JobRequest`:

```python
class JobRequest(BaseModel):
    apk_path: str
    job_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
```

Status is tracked in `status.json`:

```python
class JobStatus(BaseModel):
    job_id: str
    state: str  # "pending", "running", "completed", "failed"
    current_stage: str | None = None
    results: dict[str, str] | None = None
```

The `state` transitions from `"running"` at the start of `Pipeline.run()` to `"completed"` at the end, regardless of individual agent failures (those are written as error JSONs, not propagated as exceptions).

---

## Key Constants

| Constant | Value | Notes |
|---|---|---|
| `sse_read_timeout` | 3600 seconds | Must accommodate 15+ sequential LLM calls |
| Default shared volume | `/data/apk_re/shared` | Configurable at `Pipeline()` construction |
| Default agent port | 8080 | All agents listen on the same port in their container |
| Code deep threshold | 0.6 | `relevance_score` cutoff for `analyze_class` |
| MobSF code context cap | 1500 chars | Snippets prepended to code_analyzer system prompt |
| MobSF network context cap | 1000 chars | Snippets prepended to network_mapper per-file prompt |

---

## Known Issues / Limitations

- Individual agent failures are swallowed and written as error JSONs. There is no mechanism to retry a failed stage or agent. If `unpacker` fails, all subsequent agents will find no source files and return empty results, but the pipeline will run to completion and produce an empty report.
- The `code_deep` stage makes one MCP connection per class, not one connection per stage. Opening and closing an SSE connection for each of potentially dozens of `analyze_class` calls is inefficient. A future improvement would be to keep one session open and call the tool in a loop.
- There is no concurrency limit within `parallel_analysis`. If three agents all start long LLM calls simultaneously, they all compete for the same Ollama inference backend. On a single-GPU setup this causes serialization at the GPU level, making parallel execution wall-time equivalent to sequential while consuming more memory.
- `_execute_agent_tools` is a single large method with one elif branch per agent. Adding a new agent requires modifying this method.
- The path translation logic (`job.apk_path.replace(str(self.shared_volume), "/work")`) is fragile if `apk_path` is not under `shared_volume`. No validation is performed.

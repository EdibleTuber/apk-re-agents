# Base Agent

**File**: `src/apk_re/agents/base/base_agent.py`

---

## Purpose

`base_agent.py` is not a standalone agent. It is a shared library module that all eight agents import. It provides:

1. A factory function (`create_agent_server`) that instantiates a `FastMCP` server and registers a universal `read_file` tool on it.
2. A synchronous Ollama client function (`call_ollama`) that sends a prompt and returns a validated Pydantic model.
3. A library path filter (`is_library_path` / `LIBRARY_PATH_SEGMENTS`) used by several agents to skip third-party code during file scanning.

---

## `create_agent_server`

```python
def create_agent_server(name: str, host: str = "0.0.0.0", port: int = 8080) -> FastMCP:
    server = FastMCP(name, host=host, port=port)

    @server.tool()
    def read_file(file_path: str, start_line: int = 0, max_lines: int = 200) -> str:
        """Read a file from the shared volume."""
        path = Path(file_path)
        if not path.is_absolute():
            path = Path("/work") / path
        ...
        lines = path.read_text().splitlines()
        selected = lines[start_line : start_line + max_lines]
        return "\n".join(selected)

    return server
```

Every agent calls `create_agent_server("agent_name")` and then registers its own tools on the returned server object. The `read_file` tool is available on all agents and is intended for ad-hoc inspection; the pipeline coordinator does not call it during normal operation.

---

## `call_ollama`

```python
def call_ollama(
    prompt: str,
    output_schema: type[T],
    ollama_host: str = "http://localhost:11434",
    model: str = "qwen2.5-coder:7b",
    system_prompt: str | None = None,
    timeout: float = 600.0,
) -> T:
```

- Creates a synchronous `ollama.Client` with the given host and timeout.
- Sends `messages` (optional system + user) via `client.chat(format=output_schema.model_json_schema())`, which instructs Ollama to return JSON conforming to the schema.
- Parses and validates the response with `output_schema.model_validate_json(...)`.
- Returns the validated Pydantic model instance.
- This function is **blocking**. All agents that call it must do so inside `anyio.to_thread.run_sync` to avoid blocking the asyncio event loop (see the architecture note in the project memory).

Default model: `qwen2.5-coder:7b`. Each agent overrides this via the `MODEL_NAME` environment variable if set.

Default timeout: 600 seconds (10 minutes). This is per individual LLM call, not per agent run.

---

## Library Path Filter

```python
LIBRARY_PATH_SEGMENTS = (
    "/io/netty/", "/okio/", "/okhttp3/", "/retrofit2/",
    "/dagger/", "/hilt_aggregated_deps/", "/androidx/",
    "/com/google/", "/com/android/", "/kotlin/", "/kotlinx/",
    "/org/apache/", "/io/reactivex/", "/com/squareup/",
    "/com/facebook/", "/com/crashlytics/", "/net/jodah/",
    "/com/braze/", "/com/airbnb/", "/exoplayer2/",
    "/io/grpc/", "/org/slf4j/", "/org/codehaus/",
    "/com/fasterxml/", "/org/bouncycastle/",
    "/com/soywiz/", "/com/barchart/", "/com/bumptech/",
    "/com/segment/", "/fm/feed/", "/com/chargebee/",
    "/com/alipay/", "/bo/app/",
)

def is_library_path(path: str) -> bool:
    return any(seg in path for seg in LIBRARY_PATH_SEGMENTS)
```

`string_extractor`, `network_mapper`, `code_analyzer`, and `api_extractor` all call `is_library_path` on each `.java` file path before deciding whether to process it. Files matching any segment are skipped. This prevents the LLM from wasting time and tokens on SDK code that is not part of the app under analysis.

Note that `com/segment/` and `fm/feed/` appear here even though Segment and Feed.fm are third-party SDKs, not first-party app code. The rationale is that SDK internals are not useful analysis targets; the API-level calls to those SDKs are captured by the endpoint extraction logic instead.

---

## Key Constants

| Constant | Value | Notes |
|---|---|---|
| Default model | `qwen2.5-coder:7b` | Overridden per-agent by `MODEL_NAME` env var |
| Default Ollama host | `http://localhost:11434` | Overridden by `OLLAMA_HOST` env var in containers |
| LLM timeout | 600 seconds | Per single `client.chat()` call |
| `read_file` default max_lines | 200 | Coordinator never calls this in normal flow |

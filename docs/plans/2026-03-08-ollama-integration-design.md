# Ollama Integration Design

## Goal

Enable agents to call Ollama for LLM inference with narrow, targeted prompts and structured output. Prove the approach with the Manifest Analyzer as the first LLM-powered agent.

## Architecture

Inference happens agent-side. Each agent container has its own Ollama client, connects directly to the Ollama server, and handles all reasoning internally. The coordinator only tells agents *what* to analyze, not *how*.

```
Coordinator                    Agent Container
    |                               |
    |-- call_tool("analyze_*") ---->|
    |                               |-- read file from /work
    |                               |-- build prompt (baked-in template)
    |                               |-- ollama.chat(model, prompt, format=schema)
    |                               |-- validate response with Pydantic
    |<---- structured JSON ---------|
```

## Agent-Side Inference Pattern

Every LLM-powered agent follows this pattern:

1. Container starts with OLLAMA_HOST and MODEL_NAME env vars
2. Base agent creates a shared ollama.Client instance
3. Agent exposes an analyze_* MCP tool that:
   a. Reads relevant file(s) from the shared volume
   b. Builds a prompt from a baked-in template + file content
   c. Calls Ollama with format=PydanticModel.model_json_schema()
   d. Validates and returns structured JSON

### Key Constraints

- One inference call per tool invocation (no multi-turn chatter)
- Prompt templates are constants baked into the agent code
- Structured output enforced via Pydantic JSON schema passed to Ollama
- Agent reads its own files -- coordinator does not pass file content over MCP

## Configuration

Passed via environment variables per container:

| Variable | Default | Purpose |
|----------|---------|---------|
| OLLAMA_HOST | http://localhost:11434 | Ollama server address |
| MODEL_NAME | qwen2.5-coder:7b | Model to use for inference |

Docker-compose sets these per service, so different agents can use different models without code changes.

## Manifest Analyzer (Proof of Concept)

### Tool

analyze_manifest(manifest_path: str) -> str (JSON)

### Flow

1. Read AndroidManifest.xml from shared volume
2. Build prompt: system instructions + manifest content
3. Call Ollama with ManifestFindings JSON schema
4. Validate response, return structured findings

### Prompt Design

- System: "You are an Android security analyst. Extract structured data from AndroidManifest.xml."
- User: The raw manifest XML + specific extraction instructions
- Output schema: ManifestFindings (permissions, activities, services, receivers)
- Flag dangerous permissions based on Android's dangerous permission list

### Model

qwen2.5-coder:7b -- smallest code-aware model available. This is the hypothesis test: can a 7B model handle structured extraction with a tight prompt?

## Changes Required

1. base_agent.py -- add optional Ollama client setup (ollama_host, model_name params)
2. manifest_analyzer/server.py -- first LLM-powered agent
3. manifest_analyzer/Dockerfile -- lightweight, just Python + mcp + ollama
4. docker-compose.yml -- uncomment manifest_analyzer, add OLLAMA_HOST and MODEL_NAME
5. pipeline.py -- wire manifest_analyzer into _execute_agent_tools
6. config.py -- update default model names to match available models

## Model Allocation

| Agent | Model | Rationale |
|-------|-------|-----------|
| Unpacker | none | Pure tooling |
| Manifest Analyzer | qwen2.5-coder:7b | Structured extraction, small context |
| String Extractor | none / qwen2.5-coder:7b | Mostly regex, LLM for classification |
| Network Mapper | qwen2.5-coder:7b | Pattern recognition in code |
| Code Analyzer | qwen2.5-coder:7b or 14b | May need more capacity for reasoning |
| API Extractor | qwen2.5-coder:7b | Structured extraction from code |
| Report Synthesizer | qwen2.5-coder:32b | Needs coherent long-form reasoning |

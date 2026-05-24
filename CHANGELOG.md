# Changelog

## [0.2.0] — 2026-05-24

### Changed
- All 8 agent containers migrated from MCP-over-SSE to MCP-over-Streamable-HTTP. MCP-over-SSE is deprecated per the MCP 2025-03-26 spec; FastMCP 3.3.1 supports `transport="streamable-http"` with the same FastMCP API.
- Coordinator (`apk_re.coordinator.pipeline`) updated to use `mcp.client.streamable_http.streamablehttp_client`. Agent URL suffix changed from `/sse` to `/mcp`.

### Notes
- The HTTP `/jobs` REST API is unchanged. External clients (e.g., PARE's `static_analyze` Tool) need no updates.
- The agents' MCP tool surface is unchanged. Tool names, parameters, and return shapes are identical.
- PARE Phase 3 consumes these agents directly via MCP-over-Streamable-HTTP through `agent_core@v1.3.0`'s `discover_and_register`.

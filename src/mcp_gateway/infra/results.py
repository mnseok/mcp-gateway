"""Size accounting for upstream MCP tool results."""
from __future__ import annotations

import json
from mcp.types import CallToolResult, TextContent

def result_size(result: CallToolResult) -> int:
    try:
        body = result.model_dump(mode="json", exclude_none=True)
        return len(json.dumps(body, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8"))
    except Exception:
        return len(repr(result).encode("utf-8", errors="replace"))

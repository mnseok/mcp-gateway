"""Serve boundary: `cli serve` over real stdio in an isolated HOME and temporary databases.

Starts the actual CLI process, lists tools over MCP, runs a Monty program and checks
that the registry and run audit databases were created with private permissions.
"""
import asyncio
import os
import stat
import sys
import tempfile
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

ROOT = Path(__file__).resolve().parents[2]


async def main():
    with tempfile.TemporaryDirectory(prefix="gateway-serve-boundary-") as tmp:
        isolated = Path(tmp)
        db = isolated / "data" / "registry.db"
        audit = isolated / "data" / "run-audit.db"
        env = dict(os.environ, HOME=tmp, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
        transport = StdioTransport(
            command=sys.executable,
            args=["-B", "-m", "mcp_gateway.cli", "serve", "--db", str(db), "--audit-db", str(audit)],
            env=env, cwd=str(ROOT))
        async with Client(transport) as client:
            names = {tool.name for tool in await client.list_tools()}
            assert names == {"search", "run"}, names
            print("PASS: registry-backed serve exposes only search and run over stdio")
            result = await client.call_tool("run", {"code": "return {'serve': 'ok'}"})
            assert result.data == {"result": {"serve": "ok"}}, result.data  # Run envelope
            print("PASS: Monty execution through the served registry gateway")
        assert db.exists() and audit.exists()
        for path in (db, audit):
            mode = stat.S_IMODE(path.stat().st_mode)
            assert mode & 0o077 == 0, (path.name, oct(mode))
        print("PASS: registry and run-audit databases created with owner-only permissions")


if __name__ == "__main__":
    asyncio.run(main())

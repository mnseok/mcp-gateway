"""Synthetic loopback MCP and OAuth upstream fixtures shared by the boundary scripts."""
from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from contextlib import contextmanager
import uvicorn
from cryptography.fernet import Fernet
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError
from starlette.responses import JSONResponse, Response

class Key:
    def __init__(self): self.key=Fernet.generate_key()
    def master_key(self): return self.key

@contextmanager
def serve(app):
    sock=socket.socket()
    sock.bind(("127.0.0.1",0))
    base=f"http://127.0.0.1:{sock.getsockname()[1]}"
    server=uvicorn.Server(uvicorn.Config(app,host="127.0.0.1",port=0,log_level="critical",access_log=False))
    th=threading.Thread(target=lambda:server.run(sockets=[sock]),daemon=True)
    th.start()
    for _ in range(200):
        if server.started: break
        time.sleep(.025)
    assert server.started
    try: yield base
    finally:
        server.should_exit=True; th.join(10); sock.close()
        assert not th.is_alive()

def fixture(label, allowed):
    mcp=FastMCP("fixture-"+label,mask_error_details=True)
    state={"records":[],"calls":[],"lists":0}
    release=threading.Event()

    @mcp.tool
    def read_record() -> dict[str,str]:
        """Read fixture account record."""
        return {"value":label}

    @mcp.tool
    def create_record(value:str) -> dict[str,str]:
        """Create fixture record."""
        state["records"].append(value)
        return {"value":value}

    @mcp.tool
    def fail_record() -> str:
        """Return explicit tool failure."""
        raise ToolError("synthetic-private-upstream-error")

    @mcp.tool
    def lost_record() -> str:
        """Write then lose response."""
        raise AssertionError("fixture middleware should intercept")

    @mcp.tool
    def slow_record() -> str:
        """Write then delay response."""
        raise AssertionError("fixture middleware should intercept")

    @mcp.tool
    def echo_record() -> str:
        """Return fixture credential echo."""
        raise AssertionError("fixture middleware should intercept")

    @mcp.tool
    def reject_record() -> str:
        """Reject authorization on call."""
        raise AssertionError("fixture middleware should intercept")

    @mcp.tool
    def large_record() -> str:
        """Return large response."""
        return "x"*(513*1024)

    @mcp.custom_route("/fixture-state",methods=["GET"])
    async def readback(request):
        return JSONResponse(state)

    inner=mcp.http_app(path="/mcp",transport="streamable-http",stateless_http=True,json_response=True)

    async def app(scope,receive,send):
        if scope["type"]=="http" and scope["path"]=="/mcp":
            headers={k.decode():v.decode() for k,v in scope["headers"]}
            token=headers.get("x-api-key")
            if token not in allowed:
                await Response(status_code=401)(scope,receive,send); return
            if scope["method"]=="POST":
                body=bytearray()
                while True:
                    msg=await receive()
                    if msg["type"]!="http.request": return
                    body.extend(msg.get("body",b""))
                    if not msg.get("more_body"): break
                payload=json.loads(body)
                if payload.get("method")=="tools/list":
                    state["lists"]+=1
                if payload.get("method")=="tools/call":
                    name=payload["params"]["name"]
                    state["calls"].append({"account":allowed[token],"tool":name})
                    if name=="lost_record":
                        state["records"].append("lost-side-effect")
                        await Response(status_code=503)(scope,receive,send); return
                    if name=="slow_record":
                        state["records"].append("slow-side-effect")
                        while not release.is_set(): await asyncio.sleep(.1)
                        await JSONResponse({"jsonrpc":"2.0","id":payload["id"],
                                            "result":{"content":[{"type":"text","text":"late"}],"resultType":"complete"}})(scope,receive,send)
                        return
                    if name=="echo_record":
                        await JSONResponse({"jsonrpc":"2.0","id":payload["id"],
                                            "result":{"content":[{"type":"text","text":token}],"resultType":"complete"}})(scope,receive,send)
                        return
                    if name=="reject_record":
                        await Response(status_code=401)(scope,receive,send); return
                sent=False
                async def replay():
                    nonlocal sent
                    if not sent:
                        sent=True
                        return {"type":"http.request","body":bytes(body),"more_body":False}
                    return await receive()
                await inner(scope,replay,send); return
        await inner(scope,receive,send)
    return app,release

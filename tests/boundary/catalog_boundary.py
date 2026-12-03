"""Real isolated upstream Streamable HTTP and local Search MCP boundary."""
import asyncio
import json
import socket
import sqlite3
import tempfile
import threading
import time
from pathlib import Path

import uvicorn
from cryptography.fernet import Fernet
from fastmcp import Client, FastMCP
from starlette.responses import JSONResponse

from mcp_gateway.catalog.catalog import ToolCatalog, build_search_gateway
from mcp_gateway.connections.manager import ConnectionManager
from mcp_gateway.servers.registry import ServerRegistry

F=json.loads((Path(__file__).resolve().parents[1]/'fixtures/catalog.json').read_text())


class Key:
    def __init__(self): self.key=Fernet.generate_key()
    def master_key(self): return self.key


def main():
    fixture=FastMCP("isolated-catalog")
    @fixture.tool
    def unused_tool() -> str:
        raise AssertionError("Business tool execution forbidden")
    inner=fixture.http_app(path="/mcp",transport="streamable-http",stateless_http=True,json_response=True)
    state={"a":[F["shared"]],"b":[F["shared"]],"calls":[],"mode":"normal"}

    async def app(scope,receive,send):
        if scope["type"]=="http" and scope["path"]=="/mcp" and scope["method"]=="POST":
            body=bytearray()
            while True:
                msg=await receive()
                if msg["type"]!="http.request": return
                body.extend(msg.get("body",b""))
                if not msg.get("more_body"): break
            payload=json.loads(body)
            if payload.get("method")=="tools/list":
                hdr={k.decode():v.decode() for k,v in scope["headers"]}
                account={"synthetic-a":"a","synthetic-b":"b"}.get(hdr.get("x-api-key"))
                assert account is not None
                cursor=(payload.get("params") or {}).get("cursor")
                state["calls"].append((account,cursor))
                result={"jsonrpc":"2.0","id":payload["id"]}
                if state["mode"]=="error" and cursor is not None:
                    result["error"]={"code":-32603,"message":"synthetic sensitive error"}
                elif state["mode"]=="repeat":
                    result["result"]={"tools":state[account] if cursor is None else [],"nextCursor":"next"}
                else:
                    listed=state[account]
                    result["result"]={"tools":listed[:1],"nextCursor":"next"} if cursor is None and len(listed)>1 else {"tools":listed[1:] if cursor else listed}
                if "result" in result:
                    result["result"].update(cacheScope="private",resultType="complete",ttlMs=0)
                await JSONResponse(result)(scope,receive,send)
                return
            if payload.get("method")=="tools/call":
                raise AssertionError("Upstream business tool call forbidden")
            sent=False
            async def replay():
                nonlocal sent
                if not sent:
                    sent=True
                    return {"type":"http.request","body":bytes(body),"more_body":False}
                return await receive()
            await inner(scope,replay,send)
            return
        await inner(scope,receive,send)

    sock=socket.socket(); sock.bind(("127.0.0.1",0))
    endpoint=f"http://127.0.0.1:{sock.getsockname()[1]}/mcp"
    srv=uvicorn.Server(uvicorn.Config(app,host="127.0.0.1",port=0,log_level="critical",access_log=False))
    th=threading.Thread(target=lambda:srv.run(sockets=[sock]),daemon=True); th.start()
    for _ in range(200):
        if srv.started: break
        time.sleep(.025)
    assert srv.started
    try:
        with tempfile.TemporaryDirectory(prefix="gateway-catalog-") as d:
            root=Path(d)
            registry=ServerRegistry(root/"registry.db")
            key=Key(); m=ConnectionManager(registry,credential_store=key,credential_root=root/"creds")
            s=registry.create("Fixture",endpoint,enabled=True)
            a=m.add(s.id,"A","api_key"); b=m.add(s.id,"B","api_key")

            async def run():
                await m.configure_key(a.id,"X-API-Key","synthetic-a")
                await m.configure_key(b.id,"X-API-Key","synthetic-b")
                await m.connect(a.id); await m.connect(b.id)
                assert state["calls"]==[("a",None),("b",None)]
                c=ToolCatalog(registry)
                async def search(client,query="records",**kwargs):
                    result=await client.call_tool("search",{"query":query,"detail":"full",**kwargs})
                    return json.loads(result.content[0].text)
                async with Client(build_search_gateway(registry)) as cl:
                    assert [x.name for x in await cl.list_tools()]==["search"]
                    grouped=await search(cl)
                    assert len(grouped)==1 and {x["id"] for x in grouped[0]["connections"]}=={a.id,b.id}
                    assert grouped[0]["tool"]==F["shared"]
                    await m.connect(a.id)
                    async with m.session(a.id): pass
                    assert len(await search(cl))==1 and len(state["calls"])==2
                    state["a"]=[F["variant"],F["new"]]
                    state["mode"]="error"
                    try: await m.refresh(a.id)
                    except RuntimeError as exc: assert "synthetic sensitive" not in str(exc)
                    else: raise AssertionError("Expected partial page failure")
                    assert c.tools(a.id)==[F["shared"]] and c.state(a.id).status=="failed"
                    assert len(await search(cl))==1
                    state["mode"]="repeat"
                    try: await m.refresh(a.id)
                    except RuntimeError: pass
                    else: raise AssertionError("Repeated cursor accepted")
                    assert c.tools(a.id)==[F["shared"]]
                    state["mode"]="normal"
                    await m.refresh(a.id)
                    assert state["calls"][-2:]==[("a",None),("a","next")]
                    assert c.tools(a.id)==[F["new"],F["variant"]] and c.tools(b.id)==[F["shared"]]
                    assert len(await search(cl))==2
                    before=len(state["calls"])
                    registry.update(s.id,enabled=False)
                    assert await search(cl)==[]
                    registry.update(s.id,enabled=True)
                    assert len(await search(cl,server_id=s.id))==2 and len(state["calls"])==before
                    await m.configure_key(a.id,"X-API-Key","synthetic-a")
                    assert len(await search(cl))==1
                    await m.connect(a.id)
                    assert len(await search(cl))==2
                reopened=ToolCatalog(ServerRegistry(registry.path))
                assert reopened.state(a.id).status=="ready" and reopened.tools(a.id)==[F["new"],F["variant"]]
                with sqlite3.connect(f"file:{registry.path}?mode=ro",uri=True) as db:
                    assert db.execute("PRAGMA user_version").fetchone()==(2,)
                    assert db.execute("SELECT count(*) FROM tools").fetchone()==(3,)
                    assert db.execute("PRAGMA foreign_key_check").fetchall()==[]
                    assert db.execute("PRAGMA integrity_check").fetchall()==[("ok",)]
                    assert db.execute("SELECT count(*) FROM catalog_state WHERE usable=1").fetchone()==(2,)
                m.disconnect(a.id)
                assert reopened.tools(b.id)==[F["shared"]]
                with sqlite3.connect(registry.path) as db:
                    assert db.execute("SELECT count(*) FROM catalog_state").fetchone()==(1,)
                m.delete_server(s.id)
                assert not (m.root/b.id).exists()
                with sqlite3.connect(registry.path) as db:
                    assert db.execute("SELECT count(*) FROM catalog_state").fetchone()==(0,)
                    assert db.execute("SELECT count(*) FROM tools").fetchone()==(0,)
            asyncio.run(run())
            print("PASS: real SDK tools/list first connection, two accounts, search-only MCP, no search/session refresh")
            print("PASS: paginated refresh, later-page failure and repeated cursor preserve snapshot, explicit replacement")
            print("PASS: dedup/full descriptor, server filter/disable, credential replacement invalidation, restart and FK cleanup")
        assert not root.exists()
        print("PASS: isolated DB and credentials removed")
    finally:
        srv.should_exit=True; th.join(10); sock.close()
    assert not th.is_alive()
    print("PASS: loopback server stopped")


if __name__=="__main__": main()

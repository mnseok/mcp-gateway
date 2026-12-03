"""Run boundary: Monty limits, wall timeout, metadata-only audit readback and cleanup over isolated loopback servers."""
from __future__ import annotations

import asyncio
import json
import socket
import sqlite3
import tempfile
import time
from pathlib import Path
import httpx2
from fastmcp import Client, FastMCP
from fastmcp.client.transports import StreamableHttpTransport
from mcp_gateway.runs.audit import RunAudit
from mcp_gateway.connections.manager import ConnectionManager
from mcp_gateway.servers.registry import ServerRegistry
from mcp_gateway.runs.runtime import build_runtime_gateway
from mcp_fixture import fixture, Key, serve

def main():
    a_app,release_a=fixture("source",{"synthetic-key-a":"A","synthetic-key-b":"B"})
    b_app,release_b=fixture("destination",{"synthetic-key-c":"C"})
    with tempfile.TemporaryDirectory(prefix="gateway-runs-") as d, serve(a_app) as a_url, serve(b_app) as b_url:
        root=Path(d)
        reg=ServerRegistry(root/"registry.db")
        manager=ConnectionManager(reg,credential_store=Key(),credential_root=root/"creds")
        a=reg.create("Source",a_url+"/mcp",enabled=True)
        b=reg.create("Destination",b_url+"/mcp",enabled=True)
        ca=manager.add(a.id,"A","api_key")
        cb=manager.add(a.id,"B","api_key")
        cc=manager.add(b.id,"C","api_key")
        audit=RunAudit(root/"audit.sqlite")
        def call(cid,name,args="{}"):
            return f"await call_tool({cid!r},{name!r},{args})"
        async def setup():
            for c,token in [(ca,"synthetic-key-a"),(cb,"synthetic-key-b"),(cc,"synthetic-key-c")]:
                await manager.configure_key(c.id,"X-API-Key",token)
                await manager.connect(c.id)
        asyncio.run(setup())
        runtime=build_runtime_gateway(manager,audit)
        with serve(runtime.http_app(path="/mcp",transport="streamable-http",stateless_http=True,json_response=True)) as runtime_url:
            async def checks():
                async with Client(StreamableHttpTransport(runtime_url+"/mcp"),timeout=40) as client, httpx2.AsyncClient() as independent:
                    assert {t.name for t in await client.list_tools()}=={"search","run"}
                    search=await client.call_tool("search",{"query":"record","detail":"full"})
                    hits=json.loads(search.content[0].text)
                    assert any({x["id"] for x in g["connections"]}=={ca.id,cb.id} for g in hits)
                    async def run(code):
                        result=await client.call_tool_mcp("run",{"code":code})
                        output=result.structured_content
                        assert isinstance(output,dict)
                        assert result.is_error==("error" in output)
                        return output
                    async def state(url):
                        return (await independent.get(url+"/fixture-state")).json()
                    write_args="{'value': x['value']}"
                    composed=await run(f"x={call(cb.id,'read_record')}\ny={call(cc.id,'create_record',write_args)}\nreturn y['value']")
                    assert composed=={"result":"source"}
                    assert (await state(a_url))["calls"]==[{"account":"B","tool":"read_record"}]
                    assert (await state(b_url))["records"]==["source"]
                    failed=await run(f"{call(ca.id,'read_record')}\n{call(cc.id,'fail_record')}\nreturn 0")
                    assert [x["status"] for x in failed["calls"]]==["SUCCESS","FAILED"]
                    assert "synthetic-private-upstream-error" not in json.dumps(failed)
                    assert "result" not in failed
                    unknown=await run(f"return {call(cc.id,'lost_record')}")
                    assert unknown["calls"][0]["status"]=="UNKNOWN"
                    assert (await state(b_url))["records"]==["source","lost-side-effect"]
                    assert sum(x["tool"]=="lost_record" for x in (await state(b_url))["calls"])==1
                    echo=await run(f"return {call(ca.id,'echo_record')}")
                    assert echo["error"]=="CREDENTIAL_ECHO_BLOCKED" and echo["calls"][0]["status"]=="SUCCESS"
                    assert "synthetic-key-a" not in json.dumps(echo)
                    large=await run(f"return {call(ca.id,'large_record')}")
                    assert large["error"]=="RESULT_LIMIT" and large["calls"][0]["status"]=="SUCCESS"
                    before=len((await state(a_url))["calls"])
                    reg.update(a.id,enabled=False)
                    denied=await run(f"return {call(ca.id,'read_record')}")
                    assert denied["calls"][0]["status"]=="NOT_EXECUTED"
                    assert len((await state(a_url))["calls"])==before
                    reg.update(a.id,enabled=True)
                    assert (await run(f"return {call(ca.id,'reject_record')}"))["calls"][0]["status"]=="FAILED"
                    assert manager.get(ca.id).status=="reconnect_required"
                    assert manager.get(cb.id).status=="connected"
                    many=await run(f"for i in range(13):\n    {call(cb.id,'read_record')}\nreturn 1")
                    assert many["error"]=="CALL_LIMIT" and [x["status"] for x in many["calls"]]==["SUCCESS"]*12+["NOT_EXECUTED"]
                    assert (await run("a = 'x' * 70000000\nreturn len(a)"))["error"]=="MEMORY_LIMIT"
                    for code in (f"return open({str(root/'forbidden')!r},'w')","import socket\nreturn socket.socket()"):
                        assert "error" in await run(code)
                    assert not (root/"forbidden").exists()
                    print("PASS: actual Search/Run HTTP MCP, explicit account routing, read/write, no retry, partial/unknown/not-executed, credential echo, cap and memory/isolation",flush=True)
                    started=time.monotonic()
                    feed=await run("while True:\n    pass")
                    elapsed=time.monotonic()-started
                    assert feed["error"]=="FEED_TIMEOUT" and 7.5<=elapsed<12,(feed,elapsed)
                    print(f"PASS: actual 8s Monty feed limit ({elapsed:.2f}s)",flush=True)
                    started=time.monotonic()
                    wall=await run(f"return {call(cc.id,'slow_record')}")
                    elapsed=time.monotonic()-started
                    release_b.set()
                    assert wall["error"]=="WALL_TIMEOUT" and wall["calls"][0]["status"]=="UNKNOWN",(wall,elapsed)
                    assert 19<=elapsed<25,elapsed
                    assert (await state(b_url))["records"]==["source","lost-side-effect","slow-side-effect"]
                    assert sum(x["tool"]=="slow_record" for x in (await state(b_url))["calls"])==1
                    assert (await state(a_url))["lists"]==2 and (await state(b_url))["lists"]==1
                    print(f"PASS: actual 20s wall timeout ({elapsed:.2f}s), no retry/rollback, no Run/Search tools/list",flush=True)
            try: asyncio.run(checks())
            finally: release_a.set();release_b.set()
        with sqlite3.connect(f"file:{audit.path}?mode=ro",uri=True) as db:
            cols=[r[1] for r in db.execute("PRAGMA table_info(events)")]
            assert cols==["timestamp","tool","connection_id","success","duration_ms"]
            records=db.execute("SELECT tool,connection_id,success FROM events").fetchall()
            assert ("create_record",cc.id,1) in records and ("lost_record",cc.id,0) in records
            assert ("slow_record",cc.id,0) in records and ("echo_record",ca.id,1) in records
            assert db.execute("PRAGMA integrity_check").fetchall()==[("ok",)]
        assert not any(v in audit.path.read_bytes() for v in (b"synthetic-key-a",b"synthetic-private-upstream-error",b"lost-side-effect"))
        manager.delete_server(a.id)
        assert any(x["connection_id"]==ca.id for x in audit.records())
        print("PASS: independent audit readback, metadata only, deletion preserves history",flush=True)
    assert not root.exists()
    print("PASS: all isolated servers stopped; DB and credential fixtures removed",flush=True)

if __name__=="__main__": main()

"""Exercise Run's OAuth-specific credential observation and no replay path."""
import asyncio
import json
import socket
import tempfile
from pathlib import Path
from urllib.parse import parse_qs

from fastmcp import FastMCP
from mcp.shared.auth import OAuthToken, OAuthClientInformationFull
from starlette.responses import JSONResponse,Response
from mcp_gateway.connections.manager import ConnectionManager
from mcp_gateway.connections.oauth import ConnectionOAuth
from mcp_gateway.servers.registry import ServerRegistry
from mcp_gateway.runs.audit import RunAudit
from mcp_gateway.runs.runtime import RunEngine
from mcp_fixture import Key,serve


def main():
    fixture=FastMCP("oauth-run-fixture")
    counts={"calls":0,"list":0,"refresh":0}
    reject=[False]
    base_ref=[]
    @fixture.tool
    def read_record()->str:
        return "fixture"

    @fixture.custom_route("/token",methods=["POST"])
    async def token(request):
        form=parse_qs((await request.body()).decode())
        assert form["grant_type"]==["refresh_token"]
        assert form["refresh_token"]==["synthetic-oauth-refresh"]
        counts["refresh"]+=1
        return JSONResponse({"access_token":"synthetic-oauth-refreshed","refresh_token":"synthetic-oauth-refresh",
                             "expires_in":3600,"token_type":"Bearer"})

    @fixture.custom_route("/.well-known/oauth-protected-resource",methods=["GET"])
    async def prm(request):
        base=base_ref[0]
        return JSONResponse({"resource":base+"/mcp","authorization_servers":[base]})

    @fixture.custom_route("/.well-known/oauth-authorization-server",methods=["GET"])
    async def asm(request):
        base=base_ref[0]
        return JSONResponse({"issuer":base,"authorization_endpoint":base+"/authorize","token_endpoint":base+"/token",
                             "response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],
                             "token_endpoint_auth_methods_supported":["none"],"code_challenge_methods_supported":["S256"]})

    inner=fixture.http_app(path="/mcp",transport="streamable-http",stateless_http=True,json_response=True)
    async def app(scope,receive,send):
        if scope["type"]=="http" and scope["path"]=="/mcp":
            headers={k.decode():v.decode() for k,v in scope["headers"]}
            assert headers.get("authorization") in ("Bearer synthetic-oauth-access","Bearer synthetic-oauth-refreshed")
            if scope["method"]=="POST":
                body=bytearray()
                while True:
                    msg=await receive()
                    if msg["type"]!="http.request":return
                    body.extend(msg.get("body",b""))
                    if not msg.get("more_body"):break
                payload=json.loads(body)
                if payload.get("method")=="tools/list": counts["list"]+=1
                if payload.get("method")=="tools/call":
                    counts["calls"]+=1
                    if reject[0]:
                        await Response(status_code=401,headers={"WWW-Authenticate":
                            f'Bearer resource_metadata="{base_ref[0]}/.well-known/oauth-protected-resource"'})(scope,receive,send)
                        return
                sent=False
                async def replay():
                    nonlocal sent
                    if not sent:
                        sent=True
                        return {"type":"http.request","body":bytes(body),"more_body":False}
                    return await receive()
                await inner(scope,replay,send);return
        await inner(scope,receive,send)

    with tempfile.TemporaryDirectory(prefix="gateway-runs-oauth-") as d,serve(app) as base:
        base_ref.append(base); root=Path(d)
        db=ServerRegistry(root/"registry.db")
        manager=ConnectionManager(db,credential_store=Key(),credential_root=root/"creds")
        server=db.create("OAuth fixture",base+"/mcp",enabled=True)
        c=manager.add(server.id,"OAuth","oauth")
        async def checks():
            await manager.configure_oauth(c.id)
            store=manager._store(c.id)
            auth=ConnectionOAuth(store=store,mcp_url=server.url,callback_host="127.0.0.1")
            await auth.token_storage_adapter.set_client_info(OAuthClientInformationFull(
                client_id="synthetic-client",issuer=base,token_endpoint_auth_method="none"))
            await auth.token_storage_adapter.set_tokens(OAuthToken(access_token="synthetic-oauth-access",
                refresh_token="synthetic-oauth-refresh",expires_in=3600))
            await store.put(key="oauth-binding",collection="connection-settings",value={
                "issuer":base,"metadata":{"issuer":base,"authorization_endpoint":base+"/authorize",
                "token_endpoint":base+"/token","token_endpoint_auth_methods_supported":["none"]}})
            await manager.connect(c.id)
            await auth.token_storage_adapter.set_tokens(OAuthToken(access_token="synthetic-oauth-access",
                refresh_token="synthetic-oauth-refresh",expires_in=-1))
            engine=RunEngine(manager,RunAudit(root/"audit.sqlite"))
            code=f"return await call_tool({c.id!r},'read_record',{{}})"
            out=await engine.run(code)
            assert out=={"result":{"result":"fixture"}},(out,counts,manager.get(c.id).status)
            assert counts=={"calls":1,"list":1,"refresh":1},counts
            reject[0]=True
            result=await engine.run(code)
            assert result["calls"][0]["status"]=="FAILED",result
            assert manager.get(c.id).status=="reconnect_required"
            assert counts["calls"]==2 and counts["list"]==1
            assert "synthetic-oauth" not in json.dumps(result)
            assert b"synthetic-oauth" not in engine.audit.path.read_bytes()
        asyncio.run(checks())
        print("PASS: actual SDK OAuth refresh before Run, selected account, 401 no replay/no reauthorization, reconnect-required; no tools/list during Run")
    assert not root.exists()
    print("PASS: disposable OAuth fixture and server cleaned up")


if __name__=="__main__":main()

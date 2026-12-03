"""Real HTTP management app + browser + isolated MCP and synthetic OAuth issuer."""
import json,os,shutil,socket,sqlite3,subprocess,tempfile,threading,time
from pathlib import Path
from contextlib import contextmanager
from urllib.parse import urlencode,parse_qs
import uvicorn
from fastmcp import FastMCP
from starlette.responses import JSONResponse,Response,RedirectResponse
from mcp_gateway.admin.app import build_admin_app
from mcp_gateway.servers.registry import ServerRegistry
from mcp_gateway.connections.manager import ConnectionManager
from mcp_fixture import Key,serve

def fixture(oauth=False):
    mcp=FastMCP("admin-fixture")
    state={"lists":0,"calls":0,"grants":0,"fail":False,"headers":[]}
    base_ref=[]
    @mcp.tool
    def read_record(id:str)->str:
        state["calls"]+=1
        return id
    @mcp.custom_route("/fixture-state",methods=["GET"])
    async def status(_):return JSONResponse(state)
    @mcp.custom_route("/fixture-fail",methods=["POST"])
    async def fail(_):state["fail"]=True;return JSONResponse({"ok":True})
    @mcp.custom_route("/fixture-restore",methods=["POST"])
    async def restore(_):state["fail"]=False;return JSONResponse({"ok":True})
    @mcp.custom_route("/.well-known/oauth-protected-resource",methods=["GET"])
    async def prm(_):
        base=base_ref[0];return JSONResponse({"resource":base+"/mcp","authorization_servers":[base]})
    @mcp.custom_route("/.well-known/oauth-authorization-server",methods=["GET"])
    async def asm(_):
        b=base_ref[0];return JSONResponse({"issuer":b,"authorization_endpoint":b+"/authorize","token_endpoint":b+"/token","registration_endpoint":b+"/register","response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none"]})
    @mcp.custom_route("/register",methods=["POST"])
    async def register(request):
        data=await request.json()
        return JSONResponse(dict(data,client_id="synthetic-admin-client"),status_code=201)
    @mcp.custom_route("/authorize",methods=["GET"])
    async def authorize(request):
        q=request.query_params;redirect=q["redirect_uri"]
        assert redirect.startswith("http://127.0.0.1:") or redirect.startswith("http://localhost:")
        assert q["code_challenge_method"]=="S256"
        return RedirectResponse(redirect+"?"+urlencode({"code":"synthetic-admin-code","state":q["state"]}))
    @mcp.custom_route("/token",methods=["POST"])
    async def token(request):
        data=parse_qs((await request.body()).decode());assert data["code"]==["synthetic-admin-code"] and data["code_verifier"]
        state["grants"]+=1
        return JSONResponse({"access_token":"synthetic-admin-oauth","refresh_token":"synthetic-admin-refresh","token_type":"Bearer","expires_in":3600})
    inner=mcp.http_app(path="/mcp",transport="streamable-http",stateless_http=True,json_response=True)
    async def app(scope,receive,send):
        if scope["type"]=="http" and scope["path"]=="/mcp":
            headers={k.decode():v.decode() for k,v in scope["headers"]}
            if oauth and headers.get("authorization")!="Bearer synthetic-admin-oauth":
                await Response(status_code=401,headers={"WWW-Authenticate":f'Bearer resource_metadata="{base_ref[0]}/.well-known/oauth-protected-resource"'})(scope,receive,send);return
            if scope["method"]=="POST":
                body=bytearray()
                while True:
                    msg=await receive()
                    if msg["type"]!="http.request":return
                    body.extend(msg.get("body",b""))
                    if not msg.get("more_body"):break
                payload=json.loads(body)
                if payload.get("method")=="tools/list":
                    state["lists"]+=1
                    state["headers"].append(headers.get("x-api-key"))
                    if state["fail"]:
                        await JSONResponse({"jsonrpc":"2.0","id":payload["id"],"error":{"code":-32603,"message":"synthetic private failure"}})(scope,receive,send);return
                if payload.get("method")=="tools/call":raise AssertionError("business call forbidden")
                sent=False
                async def replay():
                    nonlocal sent
                    if not sent:
                        sent=True;return {"type":"http.request","body":bytes(body),"more_body":False}
                    return await receive()
                await inner(scope,replay,send);return
        await inner(scope,receive,send)
    return app,state,base_ref

@contextmanager
def serve_admin(manager):
    sock=socket.socket();sock.bind(("127.0.0.1",0))
    base=f"http://127.0.0.1:{sock.getsockname()[1]}"
    app=build_admin_app(manager,origin=base)
    srv=uvicorn.Server(uvicorn.Config(app,host="127.0.0.1",port=0,log_level="critical",access_log=False))
    thread=threading.Thread(target=lambda:srv.run(sockets=[sock]),daemon=True);thread.start()
    for _ in range(200):
        if srv.started:break
        time.sleep(.025)
    assert srv.started
    try:yield base
    finally:srv.should_exit=True;thread.join(10);sock.close();assert not thread.is_alive()

def main():
    a,st,ar=fixture();b,ost,br=fixture(True)
    with tempfile.TemporaryDirectory(prefix="gateway-admin-") as d,serve(a) as au,serve(b) as bu:
        ar.append(au);br.append(bu);root=Path(d)
        reg=ServerRegistry(root/"registry.db");manager=ConnectionManager(reg,credential_store=Key(),credential_root=root/"creds")
        with serve_admin(manager) as admin:
            env=dict(os.environ,ADMIN_E2E_ADMIN=admin,ADMIN_E2E_UPSTREAM=au,ADMIN_E2E_OAUTH=bu,
                ADMIN_E2E_SCREENSHOT=str(root/"desktop.png"),ADMIN_E2E_MOBILE=str(root/"mobile.png"))
            p=subprocess.run(["node","tests/boundary/admin_browser.cjs"],env=env,timeout=100)
            assert p.returncode==0,p.returncode
        assert st["calls"]==ost["calls"]==0
        assert st["lists"]==6,st
        assert "synthetic-admin-key" in st["headers"] and "synthetic-admin-replacement" in st["headers"]
        assert ost["grants"]==2 and ost["lists"]==2,ost
        with sqlite3.connect(f"file:{reg.path}?mode=ro",uri=True) as db:
            for table in ("servers","connections","tools","catalog_state"):
                assert db.execute(f"SELECT count(*) FROM {table}").fetchone()==(0,)
            assert db.execute("PRAGMA integrity_check").fetchall()==[("ok",)]
            assert db.execute("PRAGMA foreign_key_check").fetchall()==[]
        # The gateway intentionally retains DCR client registrations after the
        # last account is removed so a later connection does not register again.
        shutil.rmtree(manager.root,ignore_errors=True)
        assert not list(manager.root.glob("*"))
        print("PASS: independent fixture counts, no business calls, DB FK/integrity and selected local credential cleanup")
    assert not root.exists()
    print("PASS: all local HTTP servers stopped, temporary registry and credential fixtures removed")
if __name__=="__main__":main()

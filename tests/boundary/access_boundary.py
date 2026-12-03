"""Actual isolated HTTP listeners; synthetic issuer/JWKS and Serve/Funnel routing."""
import asyncio,json,socket,sqlite3,tempfile,threading,time
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
import httpx2,uvicorn
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from fastmcp.server.auth.providers.jwt import JWTVerifier,RSAKeyPair
from joserfc import jwk
from mcp_gateway.access.inbound import Auth0Settings,build_access_apps
from mcp_gateway.servers.registry import ServerRegistry
from mcp_gateway.connections.manager import ConnectionManager
from mcp_gateway.runs.audit import RunAudit
from mcp_fixture import Key,fixture

@contextmanager
def serve(app):
    sock=socket.socket();sock.bind(("127.0.0.1",0))
    base=f"http://127.0.0.1:{sock.getsockname()[1]}"
    srv=uvicorn.Server(uvicorn.Config(app,host="127.0.0.1",port=0,log_level="critical",access_log=False,proxy_headers=False))
    th=threading.Thread(target=lambda:srv.run(sockets=[sock]),daemon=True);th.start()
    for _ in range(200):
        if srv.started:break
        time.sleep(.025)
    assert srv.started
    try:yield base
    finally:srv.should_exit=True;th.join(10);sock.close();assert not th.is_alive()

def main():
    pair=RSAKeyPair.generate();other=RSAKeyPair.generate()
    public_origin="https://gateway.fixture.ts.net:8443"
    private_origin="https://gateway.fixture.ts.net"
    issuer="https://fixture.auth0.example/"
    owner="google-oauth2|synthetic-owner"
    settings=Auth0Settings(issuer,public_origin,owner)
    jwks_calls=[]
    async def keys(request):
        jwks_calls.append(request.url.path)
        return JSONResponse({"keys":[dict(jwk.import_key(pair.public_key,"RSA").as_dict(),kid="fixture",alg="RS256",use="sig")]})
    jwks_app=Starlette(routes=[Route("/.well-known/jwks.json",keys)])
    upstream,release=fixture("source",{"synthetic-key-a":"A"})
    with tempfile.TemporaryDirectory(prefix="gateway-access-") as d,serve(upstream) as upstream_url,serve(jwks_app) as jwks_url:
        root=Path(d);r=ServerRegistry(root/"registry.db")
        m=ConnectionManager(r,credential_store=Key(),credential_root=root/"creds")
        a=RunAudit(root/"audit.db");s=r.create("Fixture",upstream_url+"/mcp",enabled=True)
        c=m.add(s.id,"A","api_key")
        async def setup():
            await m.configure_key(c.id,"X-API-Key","synthetic-key-a");await m.connect(c.id)
        asyncio.run(setup())
        # The production verifier uses the configured HTTPS issuer and SSRF-safe
        # JWKS retrieval. Only in this test replace the fetch transport to reach
        # a real local HTTP fixture. Signature and all claim checks remain real.
        async def local_fetch(self):
            assert self.jwks_uri==issuer+".well-known/jwks.json" and self.ssrf_safe
            async with httpx2.AsyncClient() as client:
                res=await client.get(jwks_url+"/.well-known/jwks.json");res.raise_for_status();return res.json()
        def mint(key=pair,**kw):
            return key.create_token(**({"issuer":issuer,"audience":public_origin+"/mcp","subject":owner,
                "scopes":["gateway:execute"],"kid":"fixture"}|kw))
        with patch.object(JWTVerifier,"_fetch_jwks",local_fetch):
            runtime,admin=build_access_apps(m,a,settings,admin_origin=private_origin)
            with serve(runtime) as ru,serve(admin) as au:
                async def checks():
                    async with httpx2.AsyncClient(timeout=15) as cl:
                        pub={"Host":"gateway.fixture.ts.net:8443","Accept":"application/json, text/event-stream"}
                        private={"Host":"gateway.fixture.ts.net","Tailscale-User-Login":"fixture@example.invalid"}
                        meta=await cl.get(ru+"/.well-known/oauth-protected-resource/mcp",headers=pub)
                        assert meta.status_code==200 and meta.json()["resource"]==public_origin+"/mcp"
                        assert meta.json()["authorization_servers"]==[issuer]
                        def payload(method,params=None):
                            return {"jsonrpc":"2.0","id":1,"method":method,"params":params or {}}
                        async def rpc(method,params=None,token=None,extra=None):
                            h=dict(pub)
                            if token:h["Authorization"]="Bearer "+token
                            if extra:h.update(extra)
                            return await cl.post(ru+"/mcp",headers=h,json=payload(method,params))
                        valid=mint()
                        missing=await rpc("initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}})
                        assert missing.status_code==401 and "resource_metadata" in missing.headers["www-authenticate"]
                        run_params={"name":"run","arguments":{"code":f"return await call_tool({c.id!r},'read_record',{{}})"}}
                        for bad in [mint(key=other),mint(subject="other"),mint(issuer="https://other.example/"),mint(audience="https://account-manager.example/mcp"),mint(scopes=["other"]),mint(expires_in_seconds=-1),mint(additional_claims={"exp":None}),mint(additional_claims={"gty":"client-credentials"})]:
                            assert (await rpc("tools/call",run_params,bad)).status_code==401
                        assert (await rpc("tools/call",run_params,extra={"Tailscale-User-Login":"fixture@example.invalid","X-Forwarded-For":"127.0.0.1"})).status_code==401
                        assert a.records()==[]
                        init=await rpc("initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}},valid)
                        assert init.status_code==200,init.text
                        listed=await rpc("tools/list",token=valid)
                        assert listed.status_code==200 and {t["name"] for t in listed.json()["result"]["tools"]}=={"search","run"}
                        searched=await rpc("tools/call",{"name":"search","arguments":{"query":"record","detail":"full"}},valid)
                        assert searched.status_code==200 and c.id in searched.text
                        ran=await rpc("tools/call",run_params,valid)
                        assert ran.status_code==200 and ran.json()["result"]["structuredContent"]=={"result":{"value":"source"}},ran.text
                        assert (await rpc("tools/list")).status_code==401
                        assert (await rpc("tools/call",run_params,mint(expires_in_seconds=-1))).status_code==401
                        for path in ("/","/api/servers","/assets/admin.js","/authorize","/token"):
                            assert (await cl.get(ru+path,headers=pub|{"Authorization":"Bearer "+valid,"Tailscale-User-Login":"spoof"})).status_code==404
                        assert (await cl.get(au+"/api/servers",headers={"Host":private["Host"],"Authorization":"Bearer "+valid})).status_code==403
                        assert (await cl.get(au+"/",headers=private)).status_code==200
                        assert (await cl.get(au+"/mcp",headers=private)).status_code==404
                        assert (await cl.get(au+"/.well-known/oauth-protected-resource/mcp",headers=private)).status_code==404
                        body={"name":"Admin fixture","url":"https://fixture.example/mcp"}
                        assert (await cl.post(au+"/api/servers",headers=private|{"Origin":"https://wrong.example"},json=body)).status_code==403
                        assert (await cl.post(au+"/api/servers",headers=private,json=body)).status_code==403
                        res=await cl.post(au+"/api/servers",headers=private|{"Origin":private_origin},json=body)
                        assert res.status_code==201,res.text
                        assert (await cl.get(au+"/api/servers",headers=private|{"Host":"wrong.example"})).status_code==403
                        assert (await cl.delete(au+"/api/servers/"+res.json()["id"],headers=private|{"Origin":private_origin})).status_code==200
                        independent=(await cl.get(upstream_url+"/fixture-state")).json()
                        assert independent["calls"]==[{"account":"A","tool":"read_record"}] and independent["lists"]==1,independent
                        assert len(a.records())==1 and a.records()[0]["success"]
                        assert jwks_calls
                        assert valid.encode() not in a.path.read_bytes() and valid.encode() not in r.path.read_bytes()
                asyncio.run(checks())
        with sqlite3.connect(f"file:{r.path}?mode=ro",uri=True) as db:
            assert db.execute("SELECT count(*) FROM servers").fetchone()==(1,)
            assert db.execute("PRAGMA integrity_check").fetchall()==[("ok",)]
            assert db.execute("PRAGMA foreign_key_check").fetchall()==[]
        print("PASS: real separate HTTP listeners, RFC9728 discovery/challenge, real RSA/JWKS verification, valid Search/Run, rejected requests cause zero extra calls, Serve identity/CSRF/route separation")
        print("PASS: actual local JWKS fetch via isolated test transport, independent upstream/audit/DB readback; no stored bearer")
    assert not root.exists()
    print("PASS: all temporary listeners and fixtures cleaned up")
if __name__=="__main__":main()

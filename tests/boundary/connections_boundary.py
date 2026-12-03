"""Stage-6 real loopback MCP/SDK OAuth boundary; no actual user credentials or browser."""
import asyncio
import json
import logging
import subprocess
import sys
import os
import socket
import sqlite3
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import uvicorn
from cryptography.fernet import Fernet
from fastmcp import FastMCP
from mcp.shared.auth import AuthorizationCodeResult, OAuthToken
from starlette.responses import JSONResponse, Response

from mcp_gateway.connections.manager import ConnectionManager

from mcp_gateway.connections.oauth import ConnectionOAuth

from mcp_gateway.connections.model import ConnectionFailure
from mcp_gateway.servers.registry import ServerRegistry


class DisposableKey:
    def __init__(self):
        self.key = Fernet.generate_key()

    def master_key(self):
        return self.key


def main():
    state = {"mode": "none", "calls": [], "refresh_fail": False, "authorized": 0}
    mcp = FastMCP("isolated-connections-fixture")
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    base = f"http://127.0.0.1:{sock.getsockname()[1]}"
    endpoint = base + "/mcp"

    @mcp.custom_route("/.well-known/oauth-protected-resource", methods=["GET"])
    async def prm(request):
        state["calls"].append("prm")
        return JSONResponse({"resource": endpoint, "authorization_servers": [base]})

    @mcp.custom_route("/.well-known/oauth-authorization-server", methods=["GET"])
    async def asm(request):
        state["calls"].append("asm")
        return JSONResponse({"issuer": base, "authorization_endpoint": base+"/authorize",
                             "token_endpoint": base+"/oauth/token", "registration_endpoint": base+"/register",
                             "response_types_supported": ["code"], "grant_types_supported": ["authorization_code","refresh_token"],
                             "code_challenge_methods_supported": ["S256"], "token_endpoint_auth_methods_supported":["none"]})

    @mcp.custom_route("/register", methods=["POST"])
    async def register(request):
        data = await request.json()
        assert data["redirect_uris"] and "refresh_token" in data["grant_types"]
        state["calls"].append("register")
        return JSONResponse(dict(data, client_id="synthetic-client"), status_code=201)

    @mcp.custom_route("/oauth/token", methods=["POST"])
    async def token(request):
        body = parse_qs((await request.body()).decode())
        grant = body.get("grant_type", [""])[0]
        state["calls"].append(grant)
        assert body.get("client_id") == ["synthetic-client"]
        if grant == "authorization_code":
            assert body.get("code") == ["synthetic-code"]
            assert body.get("code_verifier")
            return JSONResponse({"access_token":"synthetic-access", "refresh_token":"synthetic-refresh",
                                 "expires_in":3600,"token_type":"Bearer"})
        if grant == "refresh_token":
            assert body.get("refresh_token") == ["synthetic-refresh"]
            if state["refresh_fail"]:
                return JSONResponse({"error":"invalid_grant"}, status_code=400)
            return JSONResponse({"access_token":"synthetic-refreshed","refresh_token":"synthetic-refresh",
                                 "expires_in":3600,"token_type":"Bearer"})
        return JSONResponse({"error":"unsupported_grant_type"},status_code=400)

    inner = mcp.http_app(path="/mcp", transport="streamable-http", stateless_http=True, json_response=True)

    async def app(scope, receive, send):
        if scope["type"] == "http" and scope["path"] == "/mcp":
            headers = {k.decode(): v.decode() for k,v in scope["headers"]}
            authorization = headers.get("authorization")
            api = headers.get("x-api-key")
            kind = ("a" if api=="synthetic-key-a" else "b" if authorization=="Bearer synthetic-key-b"
                    else "oauth" if authorization in ("Bearer synthetic-access","Bearer synthetic-refreshed")
                    else "none" if not authorization and not api else "wrong")
            state["calls"].append("mcp:"+kind)
            valid = kind == state["mode"]
            if not valid:
                await Response(status_code=401,headers={"WWW-Authenticate":
                    f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource"'})(scope, receive, send)
                return
        await inner(scope, receive, send)

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="critical", access_log=False))
    thread = threading.Thread(target=lambda: server.run(sockets=[sock]), daemon=True)
    thread.start()
    for _ in range(200):
        if server.started:
            break
        time.sleep(.025)
    assert server.started

    try:
        with tempfile.TemporaryDirectory(prefix="gateway-connections-boundary-") as directory:
            root=Path(directory)
            db=ServerRegistry(root/"registry.db")
            key=DisposableKey()
            manager=ConnectionManager(db,credential_store=key,credential_root=root/"creds")
            s=db.create("Fixture",endpoint,enabled=True)
            other=db.create("Other",endpoint,enabled=True)

            async def run():
                assert await manager.detect(s.id) == "none"
                a=manager.add(s.id,"No auth","none")
                assert (await manager.connect(a.id)).status == "connected"
                assert not (manager.root/a.id).exists()

                b=manager.add(s.id,"API A","api_key")
                c=manager.add(s.id,"API B","api_key")
                await manager.configure_key(b.id,"X-API-Key","synthetic-key-a")
                await manager.configure_key(c.id,"Authorization","Bearer synthetic-key-b")
                for cid,mode in [(b.id,"a"),(c.id,"b")]:
                    state["mode"]=mode
                    start=len(state["calls"])
                    assert (await manager.connect(cid)).status=="connected"
                    assert set(state["calls"][start:])=={"mcp:"+mode}

                # Actual rejection of an invalid credential must not expose it
                # or fall back to the sibling account.
                state["mode"]="a"
                try:
                    await manager.connect(c.id)
                except ConnectionFailure:
                    pass
                else:
                    raise AssertionError("Wrong account was accepted")
                assert manager.get(c.id).status=="reconnect_required"
                assert manager.get(b.id).status=="connected"
                state["mode"]="b"
                assert (await manager.reconnect(c.id)).status=="connected"

                state["mode"]="oauth"
                o=manager.add(s.id,"OAuth","oauth")
                await manager.configure_oauth(o.id)
                observed={}
                async def authorize(url):
                    assert urlsplit(url).path == "/authorize"
                    q=parse_qs(urlsplit(url).query)
                    assert q["code_challenge_method"]==["S256"] and q["client_id"]==["synthetic-client"]
                    observed["state"]=q["state"][0]
                    state["authorized"]+=1
                async def synthetic_callback(self):
                    return AuthorizationCodeResult(code="synthetic-code",state=observed["state"])
                original=ConnectionOAuth.callback_handler
                ConnectionOAuth.callback_handler=synthetic_callback
                try:
                    assert (await manager.connect(o.id,authorize=authorize)).status=="connected"
                finally:
                    ConnectionOAuth.callback_handler=original
                assert state["authorized"]==1
                assert "authorization_code" in state["calls"] and "register" in state["calls"]
                assert "prm" in state["calls"] and "asm" in state["calls"]
                store=manager._store(o.id)
                auth=ConnectionOAuth(store=store,mcp_url=endpoint,callback_host="127.0.0.1")
                token=await auth.token_storage_adapter.get_tokens()
                assert token.access_token=="synthetic-access"
                binding=await store.get(key="oauth-binding",collection="connection-settings")
                assert binding["metadata"]["token_endpoint"]==base+"/oauth/token"
                await auth.token_storage_adapter.set_tokens(OAuthToken(
                    access_token=token.access_token, refresh_token=token.refresh_token, expires_in=-1))
                # Recreate manager and SDK provider to verify persistent expiry/AS binding.
                reopened=ConnectionManager(ServerRegistry(db.path),credential_store=key,credential_root=manager.root)
                before=state["calls"].count("refresh_token")
                assert (await reopened.connect(o.id)).status=="connected"
                assert state["calls"].count("refresh_token")==before+1
                assert state["authorized"]==1
                loaded=ConnectionOAuth(store=reopened._store(o.id),mcp_url=endpoint,callback_host="127.0.0.1")
                assert (await loaded.token_storage_adapter.get_tokens()).access_token=="synthetic-refreshed"

                await loaded.token_storage_adapter.set_tokens(OAuthToken(
                    access_token="synthetic-refreshed",refresh_token="synthetic-refresh",expires_in=-1))
                state["refresh_fail"]=True
                try:
                    await reopened.connect(o.id)
                except ConnectionFailure:
                    pass
                else:
                    raise AssertionError("refresh failure unexpectedly succeeded")
                assert reopened.get(o.id).status=="reconnect_required"
                assert reopened.get(b.id).status=="connected" and reopened.get(c.id).status=="connected"
                assert state["authorized"]==1
                state["refresh_fail"]=False
                ConnectionOAuth.callback_handler=synthetic_callback
                try:
                    assert (await reopened.reconnect(o.id,authorize=authorize)).status=="connected"
                finally:
                    ConnectionOAuth.callback_handler=original
                assert state["authorized"]==2
                assert state["calls"].count("authorization_code")==2

                keep=reopened.add(other.id,"Keep","api_key")
                await reopened.configure_key(keep.id,"X-API-Key","synthetic-other")
                legacy=root/"legacy-token-preserved"; legacy.write_text("sentinel")
                for path in [db.path,*reopened.root.rglob("*")]:
                    if path.is_file():
                        content=path.read_bytes()
                        assert all(x not in content for x in (b"synthetic-key-a",b"synthetic-key-b",b"synthetic-refresh",b"synthetic-refreshed"))
                reopened.disconnect(b.id)
                assert not (reopened.root/b.id).exists() and (reopened.root/c.id).exists()
                reopened.delete_server(s.id)
                assert (reopened.root/keep.id).is_dir() and legacy.read_text()=="sentinel"
                assert not (reopened.root/o.id).exists() and not (reopened.root/c.id).exists()
                with sqlite3.connect(f"file:{db.path}?mode=ro",uri=True) as conn:
                    assert conn.execute("SELECT id FROM servers").fetchall()==[(other.id,)]
                    assert conn.execute("SELECT id FROM connections").fetchall()==[(keep.id,)]
                    assert conn.execute("PRAGMA foreign_key_check").fetchall()==[]
                    assert conn.execute("PRAGMA integrity_check").fetchall()==[("ok",)]
                assert state["authorized"]==2

                # Exercise the existing servers registry public CLI delete path with the
                # canonical default credential namespace, using only a disposable
                # key and isolated HOME.
                prior_home=os.environ.get("HOME")
                isolated_home=root/"home"
                isolated_home.mkdir()
                os.environ["HOME"]=str(isolated_home)
                try:
                    cli_db=ServerRegistry(root/"cli-registry.db")
                    cli_manager=ConnectionManager(cli_db,credential_store=key)
                    target=cli_db.create("CLI target",endpoint)
                    sibling=cli_db.create("CLI sibling",endpoint)
                    target_conn=cli_manager.add(target.id,"Target","api_key")
                    sibling_conn=cli_manager.add(sibling.id,"Sibling","api_key")
                    await cli_manager.configure_key(target_conn.id,"X-API-Key","synthetic-cli-target")
                    await cli_manager.configure_key(sibling_conn.id,"X-API-Key","synthetic-cli-sibling")
                    p=subprocess.run([sys.executable,"-B","-m","mcp_gateway.cli","server","--db",
                                      str(cli_db.path),"delete",target.id],
                                      capture_output=True,text=True,timeout=20,env=dict(os.environ))
                    assert p.returncode==0 and json.loads(p.stdout)=={"deleted":target.id}
                    assert not (cli_manager.root/target_conn.id).exists()
                    assert (cli_manager.root/sibling_conn.id).is_dir()
                    with sqlite3.connect(f"file:{cli_db.path}?mode=ro",uri=True) as conn:
                        assert conn.execute("SELECT id FROM servers").fetchall()==[(sibling.id,)]
                        assert conn.execute("SELECT id FROM connections").fetchall()==[(sibling_conn.id,)]
                        assert conn.execute("PRAGMA foreign_key_check").fetchall()==[]
                finally:
                    if prior_home is None: os.environ.pop("HOME",None)
                    else: os.environ["HOME"]=prior_home

            asyncio.run(run())
            print("PASS: real Streamable HTTP None, distinct API header/token accounts, SDK DCR + synthetic authorization-code exchange")
            print("PASS: SDK encrypted token/AS metadata restart + automatic refresh + refresh failure/reconnect-required")
            print("PASS: local unlink/server cascade, independent DB/ciphertext readback, other account/legacy sentinel retained")
            print("PASS: real CLI server deletion removes authenticated child's local credentials only (isolated HOME)")
        assert not root.exists()
        print("PASS: temporary SQLite/credentials removed")
    finally:
        server.should_exit=True
        thread.join(10)
        sock.close()
    assert not thread.is_alive()
    print("PASS: isolated loopback server stopped")


if __name__ == "__main__":
    main()

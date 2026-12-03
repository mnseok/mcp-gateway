"""Local management application. No runtime routes or public listener configuration."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlsplit

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, FileResponse
from starlette.routing import Route

from mcp_gateway.catalog.catalog import ToolCatalog, CatalogFailure
from mcp_gateway.infra.http import validate_origin
from mcp_gateway.connections.model import ConnectionFailure, ReconnectRequired
from mcp_gateway.connections.transport import _secure_auth_endpoint

ASSETS = Path(__file__).parent / "assets"


def _oauth_failure_message(exc):
    """Return actionable OAuth errors without exposing upstream response bodies."""
    seen = set()
    pending = [exc]
    while pending:
        error = pending.pop()
        if error is None or id(error) in seen:
            continue
        seen.add(id(error))
        if (type(error).__name__ == "OAuthRegistrationError"
                and "too_many_entities" in str(error)):
            return ("Auth0 테넌트의 애플리케이션 한도에 도달해 OAuth Client 자동 등록이 거절됐습니다. "
                    "Auth0에서 사용하지 않는 애플리케이션을 정리하거나 기존 Client ID를 고급 설정에 입력하세요.")
        pending.extend((getattr(error, "__cause__", None), getattr(error, "__context__", None)))
        pending.extend(getattr(error, "exceptions", ()))
    return "OAuth 연결을 시작하지 못했습니다. 다시 시도하거나 Gateway 로그를 확인하세요."


def build_admin_app(manager, *, origin, serve=False, identity_check=None):
    """Explicit local origin; Tailnet routing and authentication belong to the access domain."""
    parsed = urlsplit(origin)
    if serve:
        if identity_check is None:
            raise ValueError("Private Serve mode requires an identity check")
        validate_origin(origin)
    elif (parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost", "::1")
            or not parsed.port or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment):
        raise ValueError("Explicit loopback HTTP origin required")
    registry = manager.registry
    catalog = ToolCatalog(registry)
    jobs = {}

    def response(data, status=200):
        return JSONResponse(data, status_code=status)

    async def body(request, allowed, required=()):
        if request.headers.get("content-type","").split(";")[0] != "application/json":
            raise ValueError
        raw=await request.body()
        if len(raw)>65536:
            raise ValueError
        data=await request.json()
        if not isinstance(data,dict) or set(data)-set(allowed) or set(required)-set(data):
            raise ValueError
        return data

    def busy(cid=None):
        return any(not job["task"].done() for key,job in jobs.items() if cid is None or key==cid)

    def connection(cid):
        c=manager.get(cid)
        return {**asdict(c),"catalog":asdict(catalog.state(cid)), "tools":catalog.tools(cid)}

    async def home(_):
        return FileResponse(ASSETS/"index.html",media_type="text/html")

    async def asset(request):
        name=request.path_params["name"]
        media_types = {"admin.js":"text/javascript", "admin.css":"text/css", "favicon.svg":"image/svg+xml"}
        if name not in media_types:
            return response({"error":"Not found"},404)
        return FileResponse(ASSETS/name,media_type=media_types[name])

    async def servers(request):
        if request.method=="GET":
            return response([asdict(s) for s in registry.list()])
        data=await body(request,{"name","url"},{"name","url"})
        return response(asdict(registry.create(data["name"],data["url"])),201)

    async def server(request):
        sid=request.path_params["sid"]
        if request.method=="GET":
            return response({**asdict(registry.get(sid)), "connections":[connection(c.id) for c in manager.list(sid)]})
        if busy():
            return response({"error":"OAuth operation in progress"},409)
        if request.method=="DELETE":
            manager.delete_server(sid)
            return response({"deleted":sid})
        data=await body(request,{"name","url","enabled"})
        if not data or any(v is None for v in data.values()):
            raise ValueError
        # Same lifecycle lock as session; do not change endpoint/state mid-call.
        with manager._lock():
            return response(asdict(registry.update(sid,**data)))

    async def detect(request):
        sid=request.path_params["sid"]
        await body(request,set())
        try:
            return response({"method":await manager.detect(sid)})
        except ReconnectRequired:
            return response({"method":None,"message":"인증이 필요하지만 OAuth 메타데이터를 검증할 수 없습니다. OAuth 또는 API Key를 선택하세요."})
        except ConnectionFailure:
            return response({"method":None,"message":"MCP 서버에 연결할 수 없습니다. URL과 서버 상태를 확인하세요."})

    async def add(request):
        sid=request.path_params["sid"]
        data=await body(request,{"name","method","header","value","oauth"},{"name","method"})
        method=data["method"]
        if method not in ("none","api_key","oauth"):
            raise ValueError
        extras=set(data)-{"name","method"}
        if (method=="none" and extras or method=="api_key" and extras!={"header","value"}
                or method=="oauth" and not extras<= {"oauth"}):
            raise ValueError
        if busy():
            return response({"error":"OAuth operation in progress"},409)
        if method=="oauth":
            settings=data.get("oauth",{})
            if not isinstance(settings,dict):
                raise ValueError
            c=await manager.add_oauth(sid,data["name"],**settings)
            return response(connection(c.id),201)
        c=manager.add(sid,data["name"],method)
        try:
            if method=="api_key":
                await manager.configure_key(c.id,data["header"],data["value"])
        except Exception:
            manager.disconnect(c.id)
            raise
        return response(connection(c.id),201)

    async def action(request):
        cid=request.path_params["cid"]
        cmd=request.path_params.get("action")
        c=manager.get(cid)
        if busy():
            return response({"error":"OAuth operation in progress"},409)
        if request.method=="DELETE":
            manager.disconnect(cid)
            jobs.pop(cid,None)
            return response({"deleted":cid})
        data=await body(request,{"header","value"} if cmd=="reconnect" else set())
        if cmd=="connect":
            if c.auth_method=="oauth":
                return response({"error":"Use explicit OAuth authorization"},409)
            await manager.connect(cid)
        elif cmd=="reconnect":
            if data:
                if c.auth_method!="api_key" or set(data)!={"header","value"}:
                    raise ValueError
                await manager.configure_key(cid,data["header"],data["value"])
            await manager.reconnect(cid)
        elif cmd=="refresh":
            await manager.refresh(cid)
        elif cmd=="test":
            # Connection handshake only, no catalog refresh or business execution.
            async with manager._session(cid,management=True):
                pass
        else:
            return response({"error":"Not found"},404)
        return response(connection(cid))

    async def oauth(request):
        cid=request.path_params["cid"]
        c=manager.get(cid)
        if c.auth_method!="oauth":
            raise ValueError
        if request.method=="GET":
            job=jobs.get(cid)
            if job is None:
                return response({"state":"idle"})
            return response({k:v for k,v in job.items() if k in ("state","url","message")})
        if request.method=="DELETE":
            job=jobs.pop(cid,None)
            if job and not job["task"].done():
                job["task"].cancel()
                await asyncio.gather(job["task"],return_exceptions=True)
            return response({"state":"cancelled"})
        data=await body(request,{"reconnect","oauth"})
        if type(data.get("reconnect",False)) is not bool:
            raise ValueError
        if busy():
            return response({"error":"OAuth operation in progress"},409)
        if "oauth" in data:
            if not isinstance(data["oauth"],dict):
                raise ValueError
            await manager.configure_oauth(cid,**data["oauth"])
        job={"state":"starting"}
        jobs[cid]=job

        async def authorize(url):
            _secure_auth_endpoint(url)
            job.update(state="authorize",url=str(url))

        async def run():
            try:
                async with asyncio.timeout(180):
                    if data.get("reconnect"):
                        await manager.reconnect(cid,authorize=authorize)
                    else:
                        await manager.connect(cid,authorize=authorize)
                job["state"]="connected"
            except asyncio.CancelledError:
                job["state"]="cancelled"
                raise
            except Exception as exc:
                job.update(state="failed",message=_oauth_failure_message(exc))
            finally:
                job.pop("url",None)
        job["task"]=asyncio.create_task(run())
        return response({"state":"starting"},202)

    @asynccontextmanager
    async def lifespan(_):
        try:
            yield
        finally:
            pending=[j["task"] for j in jobs.values() if not j["task"].done()]
            for t in pending: t.cancel()
            await asyncio.gather(*pending,return_exceptions=True)
            jobs.clear()

    async def boundary(request,call_next):
        if serve:
            if not identity_check(request.scope):
                result=response({"error":"Private Serve access required"},403)
                result.headers["Cache-Control"]="no-store"
                return result
        if request.headers.getlist("host")!=[parsed.netloc]:
            result=response({"error":"Invalid host"},403)
        elif request.method not in ("GET","HEAD") and request.headers.getlist("origin")!=[origin]:
            result=response({"error":"Invalid origin"},403)
        else:
            try:
                result=await call_next(request)
            except KeyError:
                result=response({"error":"Not found"},404)
            except (ValueError,TypeError):
                result=response({"error":"Invalid input or server update not allowed"},400)
            except ReconnectRequired:
                result=response({"error":"Reconnect required"},409)
            except CatalogFailure:
                result=response({"error":"Tool list refresh failed; previous snapshot retained"},502)
            except ConnectionFailure as exc:
                messages={
                    "Connection manager busy":"다른 연결 작업이 진행 중입니다. 잠시 후 다시 시도하세요.",
                    "Credential storage failed":"OAuth 설정을 로컬 암호화 저장소에 기록하지 못했습니다. Gateway Vault와 저장소 권한을 확인하세요.",
                    "Local credential cleanup failed":"로컬 인증정보를 정리하지 못했습니다. Gateway 로그를 확인하세요.",
                }
                result=response({"error":messages.get(str(exc),"연결 작업을 완료하지 못했습니다. 설정을 확인하고 다시 시도하세요.")},409)
            except Exception:
                result=response({"error":"Management operation failed"},500)
        result.headers.update({"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
            "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
            "Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})
        return result

    app=Starlette(routes=[
        Route("/",home),Route("/assets/{name}",asset),
        Route("/api/servers",servers,methods=["GET","POST"]),
        Route("/api/servers/{sid}",server,methods=["GET","PATCH","DELETE"]),
        Route("/api/servers/{sid}/detect",detect,methods=["POST"]),
        Route("/api/servers/{sid}/connections",add,methods=["POST"]),
        Route("/api/connections/{cid}/oauth",oauth,methods=["GET","POST","DELETE"]),
        Route("/api/connections/{cid}",action,methods=["DELETE"]),
        Route("/api/connections/{cid}/{action}",action,methods=["POST"])],lifespan=lifespan)
    app.add_middleware(BaseHTTPMiddleware,dispatch=boundary)
    return app

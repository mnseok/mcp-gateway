"""Inbound access: external OAuth resource server and private Serve-only management.
No authorization server, live configuration, or listener startup here.
"""
from __future__ import annotations

import ipaddress
import logging
import math
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from fastmcp.server.auth import RemoteAuthProvider
from fastmcp.server.auth.providers.jwt import JWTVerifier
from pydantic import AnyHttpUrl
from starlette.responses import JSONResponse

from mcp_gateway.admin.app import build_admin_app
from mcp_gateway.infra.http import validate_origin

SCOPE="gateway:execute"
MCP_PATH="/mcp"
METADATA_PATH="/.well-known/oauth-protected-resource"




@dataclass(frozen=True)
class OAuthSettings:
    issuer: str
    public_origin: str
    owner_sub: str
    jwks_uri: str | None = None

# Existing launchers may still import the old name.
Auth0Settings = OAuthSettings


class OwnerJWTVerifier(JWTVerifier):
    def __init__(self, settings):
        super().__init__(issuer=settings.issuer,audience=settings.public_origin+MCP_PATH,
                         jwks_uri=settings.jwks_uri or settings.issuer+".well-known/jwks.json",
                         algorithm="RS256",required_scopes=[SCOPE],ssrf_safe=True)
        self.owner_sub=settings.owner_sub
        # SDK rejection logs can contain arbitrary JWT claim values. Suppress
        # only this verifier instance's diagnostics; do not alter shared logging.
        self.logger=logging.Logger("gateway.inbound.jwt")
        self.logger.addHandler(logging.NullHandler())
        self.logger.propagate=False

    async def verify_token(self, token):
        try:
            result=await super().verify_token(token)
            if result is None:
                return None
            claims=result.claims or {}
            exp=claims.get("exp")
            # SDK permits missing expiration, but inbound access tokens require it.
            if type(exp) not in (int,float) or not math.isfinite(exp) or exp<=time.time():
                return None
            if claims.get("sub")!=self.owner_sub:
                return None
            if claims.get("gty")=="client-credentials":
                return None
            return result
        except Exception:
            return None


def build_auth_provider(settings):
    validate_origin(settings.public_origin)
    if not isinstance(settings.issuer,str) or not settings.issuer.endswith("/"):
        raise ValueError("OAuth issuer must be an HTTPS origin with trailing slash")
    validate_origin(settings.issuer[:-1])
    if settings.jwks_uri is not None:
        if not isinstance(settings.jwks_uri, str):
            raise ValueError("Invalid JWKS URI")
        jwks = urlsplit(settings.jwks_uri)
        issuer = urlsplit(settings.issuer)
        if (jwks.scheme != "https" or jwks.netloc != issuer.netloc or not jwks.path.startswith("/")
                or jwks.username or jwks.password or jwks.query or jwks.fragment):
            raise ValueError("JWKS URI must be HTTPS on the issuer origin without query or fragment")
    if (not isinstance(settings.owner_sub,str) or not settings.owner_sub
            or settings.owner_sub.endswith("@clients")
            or any(c.isspace() or ord(c)<32 for c in settings.owner_sub)):
        raise ValueError("Explicit verified human owner subject required")
    verifier=OwnerJWTVerifier(settings)
    return RemoteAuthProvider(token_verifier=verifier,
        authorization_servers=[AnyHttpUrl(settings.issuer)],base_url=settings.public_origin,
        scopes_supported=[SCOPE, "offline_access"],required_scopes=[SCOPE],resource_name="MCP Gateway")


def _headers(scope,name):
    return [v for k,v in scope.get("headers",[]) if k.lower()==name]


def _local_peer(scope):
    try:
        return ipaddress.ip_address(scope["client"][0]).is_loopback
    except (ValueError,TypeError,KeyError,IndexError):
        return False


def serve_identity_allowed(scope):
    # Real socket peer only. Deploy with proxy_headers=False, localhost bind,
    # and exclusive private Serve mapping. Never infer identity from forwarded IP.
    if not _local_peer(scope):
        return False
    values=_headers(scope,b"tailscale-user-login")
    return len(values)==1 and bool(values[0].strip()) and not any(c<32 or c==127 for c in values[0])


class PublicBoundary:
    def __init__(self, app, origin):
        self.app=app
        self.host=validate_origin(origin).netloc.encode("ascii")

    async def __call__(self,scope,receive,send):
        if scope["type"]!="http":
            return await self.app(scope,receive,send)
        path=scope["path"]
        if not _local_peer(scope) or _headers(scope,b"host")!=[self.host]:
            return await JSONResponse({"error":"Invalid transport boundary"},403)(scope,receive,send)
        if path not in (MCP_PATH,METADATA_PATH,METADATA_PATH+MCP_PATH):
            return await JSONResponse({"error":"Not found"},404)(scope,receive,send)
        if len(_headers(scope,b"authorization"))>1:
            return await JSONResponse({"error":"Invalid authorization header"},400)(scope,receive,send)
        # All authentication and RFC9728 challenges remain in FastMCP.
        async def safe_send(message):
            if message["type"]=="http.response.start":
                message["headers"]=[(k,v) for k,v in message.get("headers",[]) if k.lower()!=b"cache-control"]+[(b"cache-control",b"no-store")]
            await send(message)
        return await self.app(scope,receive,safe_send)


def build_public_app(manager,audit,settings):
    from mcp_gateway.runs.runtime import build_runtime_gateway
    auth=build_auth_provider(settings)
    server=build_runtime_gateway(manager,audit,auth=auth)
    app=server.http_app(path=MCP_PATH,transport="streamable-http",stateless_http=True,
                        json_response=True,allowed_hosts=[validate_origin(settings.public_origin).netloc])
    return PublicBoundary(app,settings.public_origin)


def build_private_app(manager,*,origin):
    validate_origin(origin)
    return build_admin_app(manager,origin=origin,serve=True,identity_check=serve_identity_allowed)


def build_access_apps(manager,audit,settings,*,admin_origin):
    """Distinct listeners required; never mount private routes into public app."""
    if validate_origin(settings.public_origin).netloc==validate_origin(admin_origin).netloc:
        raise ValueError("Public and private origins must differ")
    return build_public_app(manager,audit,settings),build_private_app(manager,origin=admin_origin)

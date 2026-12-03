"""Outbound MCP HTTP transport: SDK log hygiene, secure requests, auth status capture."""
from __future__ import annotations

import ipaddress
import logging
import re
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from urllib.parse import urlsplit
import httpx2
from fastmcp.client.auth import OAuth
from fastmcp.client.transports import StreamableHttpTransport
from mcp_gateway.connections.model import ConnectionFailure, ReconnectRequired

_SDK_AUTH_SCOPE = ContextVar("gateway_sdk_auth_scope", default=False)

class _SDKAuthLogFilter(logging.Filter):
    def filter(self, record):
        # The pinned SDK may include response bodies and OAuth state in
        # diagnostics. Drop these records only inside this connection context.
        return not _SDK_AUTH_SCOPE.get()

_SDK_LOG_FILTER = _SDKAuthLogFilter()

_SDK_LOG_PREFIXES = ("mcp.client", "mcp.shared", "fastmcp.client", "httpx2", "httpcore2", "key_value")

_SDK_LOG_NAMES = ("mcp.client.auth.oauth2", "mcp.client.auth.utils",
                  "mcp.client.streamable_http", "fastmcp.client.auth.oauth",
                  "fastmcp.client.oauth_callback", "fastmcp.client.client")

@contextmanager
def _quiet_sdk():
    names = set(_SDK_LOG_NAMES)
    names.update(name for name in list(logging.Logger.manager.loggerDict)
                 if any(name == prefix or name.startswith(prefix+".") for prefix in _SDK_LOG_PREFIXES))
    for name in names:
        logging.getLogger(name).addFilter(_SDK_LOG_FILTER)
    token = _SDK_AUTH_SCOPE.set(True)
    try:
        yield
    finally:
        _SDK_AUTH_SCOPE.reset(token)

def _secure_auth_endpoint(url):
    try:
        p = urlsplit(str(url))
        if p.username is not None or p.password is not None or not p.hostname or p.fragment:
            raise ValueError
        if p.scheme == "https":
            return
        if p.scheme == "http":
            try:
                if ipaddress.ip_address(p.hostname).is_loopback:
                    return
            except ValueError:
                if p.hostname == "localhost":
                    return
    except ValueError:
        pass
    raise ReconnectRequired("Untrusted OAuth/HTTP endpoint")

async def _secure_request(request):
    _secure_auth_endpoint(request.url)

def _http_client(**kwargs):
    # No redirect-based credential forwarding, including custom API headers.
    kwargs["follow_redirects"] = False
    hooks = dict(kwargs.pop("event_hooks", {}) or {})
    hooks["request"] = [*hooks.get("request", []), _secure_request]
    return httpx2.AsyncClient(event_hooks=hooks, **kwargs)

class _MCPAuthStatus:
    """Observe the actual endpoint's HTTP status before MCP normalizes errors."""
    def __init__(self, endpoint, wire=None):
        self.endpoint = httpx2.URL(endpoint)
        self.rejected = False
        self.challenge = None
        self.wire = wire

    async def observe(self, response):
        if response.request.url == self.endpoint:
            self.rejected = response.status_code in (401, 403)
            if self.rejected:
                self.challenge = (response.status_code, response.headers.get("www-authenticate"))
            if self.wire is not None:
                self.wire.observe(response)

    async def observe_request(self, request):
        if self.wire is not None and request.url == self.endpoint and request.method == "POST":
            self.wire.request(request)

    def factory(self, **kwargs):
        if self.wire is not None:
            # The Run's 20-second wall deadline is authoritative. Avoid the
            # default HTTP client's 5-second read deadline cutting it short.
            kwargs.setdefault("timeout", httpx2.Timeout(30.0))
        hooks = dict(kwargs.pop("event_hooks", {}) or {})
        hooks["request"] = [*hooks.get("request", []), self.observe_request]
        hooks["response"] = [*hooks.get("response", []), self.observe]
        return _http_client(event_hooks=hooks, **kwargs)

def _transport_with_status(endpoint, auth=None, wire=None):
    observed = _MCPAuthStatus(endpoint, wire)
    return StreamableHttpTransport(endpoint, auth=auth, httpx_client_factory=observed.factory), observed

def _bearer_challenge(value):
    return isinstance(value, str) and re.search(r"(?i)(?:^|,)\s*Bearer(?:\s|$)", value) is not None

class _HeaderAuth(httpx2.Auth):
    def __init__(self, header, value, endpoint):
        self._header, self._value, self._endpoint = header, value, httpx2.URL(endpoint)

    def auth_flow(self, request):
        if request.url != self._endpoint:
            raise ConnectionFailure("Credential destination mismatch")
        request.headers[self._header] = self._value
        yield request

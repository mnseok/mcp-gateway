"""ConnectionManager: connection lifecycle and credential cleanup over the registry."""
from __future__ import annotations

import asyncio
import fcntl
import hashlib
import os
import re
import shutil
from contextlib import asynccontextmanager, contextmanager
from urllib.parse import urlsplit
from pathlib import Path
from uuid import uuid4
import httpx2
from fastmcp import Client
from fastmcp.client.auth import OAuth
from fastmcp.client.auth.oauth import check_if_auth_required
from mcp.client.auth.oauth2 import (
    build_oauth_authorization_server_metadata_discovery_urls,
    build_protected_resource_metadata_discovery_urls,
    check_resource_allowed,
    create_oauth_metadata_request,
    extract_resource_metadata_from_www_auth,
    handle_auth_metadata_response,
    handle_protected_resource_response,
    resource_url_from_server_url,
    validate_metadata_issuer,
)
from mcp_gateway.catalog.catalog import CatalogFailure, ToolCatalog
from mcp_gateway.connections.model import _AUTH, _auth_error, _credential_store_failed, _SETTINGS, Connection, ConnectionBusy, ConnectionFailure, ReconnectRequired
from mcp_gateway.connections.oauth import _validated_oauth_settings, ConnectionOAuth
from mcp_gateway.connections.transport import _bearer_challenge, _HeaderAuth, _http_client, _quiet_sdk, _secure_auth_endpoint, _transport_with_status
from mcp_gateway.infra.vault import encrypted_file_store
from mcp_gateway.servers.registry import _name, ServerRegistry

OAUTH_CALLBACK_PORT = 8769
OAUTH_INTERACTIVE_TIMEOUT = 180
LOCK_WAIT_SECONDS = 5

class ConnectionManager:
    def __init__(self, registry: ServerRegistry, *, credential_store=None, credential_root=None,
                 client_factory=None):
        self.registry = registry
        self.credential_store = credential_store
        namespace = hashlib.sha256(os.fsencode(registry.path)).hexdigest()
        self.root = (Path(credential_root) if credential_root is not None else
                     Path.home()/".local/share/local-mcp-gateway/connection-tokens"/namespace).resolve()
        self._custom_client_factory = client_factory is not None
        self.client_factory = client_factory or (lambda transport: Client(
            transport, init_timeout=15, cache=False))
        self.lock_path = registry.path.with_suffix(registry.path.suffix + ".connections.lock")

    @contextmanager
    def _lock(self):
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ConnectionBusy("Connection manager busy") from None
            yield
        finally:
            os.close(fd)

    @asynccontextmanager
    async def _async_lock(self):
        """Wait without blocking the event loop; never replay a business call."""
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + LOCK_WAIT_SECONDS
        try:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        raise ConnectionBusy("Connection manager busy") from None
                    await asyncio.sleep(min(0.05, remaining))
            yield
        finally:
            os.close(fd)

    @staticmethod
    def _record(row):
        if row is None:
            raise KeyError("Unknown connection ID")
        return Connection(row["id"], row["server_id"], row["display_name"], row["auth_method"], row["status"])

    def add(self, server_id, name, method):
        if method not in {"none", "oauth", "api_key"}:
            raise ValueError("Select None, OAuth or API key/token")
        c = Connection(uuid4().hex, server_id, _name(name), method, "disconnected")
        with self._lock(), self.registry._db(write=True) as db:
            self.registry._get(db, server_id)
            db.execute("INSERT INTO connections VALUES(?,?,?,?,?)",
                       (c.id, c.server_id, c.display_name, c.auth_method, c.status))
        return c

    async def add_oauth(self, server_id, name, **settings):
        """Create an OAuth connection and persist its settings under one lifecycle lock."""
        settings = _validated_oauth_settings(settings)
        c = Connection(uuid4().hex, server_id, _name(name), "oauth", "disconnected")
        with self._lock():
            with self.registry._db(write=True) as db:
                self.registry._get(db, server_id)
                db.execute("INSERT INTO connections VALUES(?,?,?,?,?)",
                           (c.id, c.server_id, c.display_name, c.auth_method, c.status))
            try:
                await self._store(c.id).put(key=_AUTH, collection=_SETTINGS, value=settings)
            except Exception as exc:
                _credential_store_failed("connection creation", exc)
                try:
                    self._clear(c.id)
                finally:
                    with self.registry._db(write=True) as db:
                        db.execute("DELETE FROM connections WHERE id=?", (c.id,))
                raise ConnectionFailure("Credential storage failed") from None
        return c

    def get(self, connection_id):
        with self.registry._db() as db:
            return self._record(db.execute("SELECT * FROM connections WHERE id=?", (connection_id,)).fetchone())

    def list(self, server_id):
        with self.registry._db() as db:
            self.registry._get(db, server_id)
            return [self._record(row) for row in db.execute(
                "SELECT * FROM connections WHERE server_id=? ORDER BY display_name,id", (server_id,))]

    def _status(self, connection_id, status):
        with self.registry._db(write=True) as db:
            if db.execute("UPDATE connections SET status=? WHERE id=?", (status, connection_id)).rowcount != 1:
                raise KeyError("Unknown connection ID")

    def _path(self, connection_id):
        if not isinstance(connection_id, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", connection_id):
            raise ValueError("Invalid connection ID")
        p = self.root/connection_id
        if p.is_symlink():
            raise ConnectionFailure("Unsafe credential directory")
        return p

    def _store(self, connection_id):
        return encrypted_file_store(self._path(connection_id), credential_store=self.credential_store, sanitize_keys=True)

    @staticmethod
    def _oauth_client_store_id(endpoint):
        digest = hashlib.sha256(endpoint.rstrip("/").encode("utf-8")).hexdigest()
        return "oauth-client-" + digest

    def _clear(self, connection_id):
        p = self._path(connection_id)
        if p.exists():
            shutil.rmtree(p)

    async def _oauth_metadata_available(self, endpoint, status, challenge):
        if status not in (401, 403) or not _bearer_challenge(challenge):
            return False
        challenged = httpx2.Response(status, headers={"WWW-Authenticate": challenge},
                                     request=httpx2.Request("GET", endpoint))
        prm_url = extract_resource_metadata_from_www_auth(challenged)
        async with _http_client(timeout=5.0) as client:
            prm = None
            for url in build_protected_resource_metadata_discovery_urls(prm_url, endpoint):
                _secure_auth_endpoint(url)
                try:
                    response = await client.send(create_oauth_metadata_request(url))
                    prm = await handle_protected_resource_response(response)
                except httpx2.RequestError:
                    continue
                if prm is not None:
                    break

            if prm is not None:
                if prm.resource and not check_resource_allowed(
                        requested_resource=resource_url_from_server_url(endpoint),
                        configured_resource=str(prm.resource)):
                    raise ReconnectRequired("OAuth resource metadata does not match the MCP endpoint")
                if not prm.authorization_servers:
                    return False
                issuer = str(prm.authorization_servers[0])
            else:
                parsed = urlsplit(endpoint)
                issuer = f"{parsed.scheme}://{parsed.netloc}"

            _secure_auth_endpoint(issuer)
            for url in build_oauth_authorization_server_metadata_discovery_urls(issuer, endpoint):
                _secure_auth_endpoint(url)
                try:
                    response = await client.send(create_oauth_metadata_request(url))
                    ok, metadata = await handle_auth_metadata_response(response)
                except httpx2.RequestError:
                    continue
                if not ok or metadata is None:
                    continue
                validate_metadata_issuer(metadata, issuer)
                _secure_auth_endpoint(metadata.authorization_endpoint)
                _secure_auth_endpoint(metadata.token_endpoint)
                if metadata.registration_endpoint is not None:
                    _secure_auth_endpoint(metadata.registration_endpoint)
                return True
        return False

    async def detect(self, server_id):
        """Resolve unauthenticated MCP or standards-based OAuth without registering a client."""
        url = self.registry.get(server_id).url
        with self._lock(), _quiet_sdk():
            if await check_if_auth_required(url, httpx_kwargs={"follow_redirects": False}):
                try:
                    async with _http_client(timeout=5.0) as http:
                        probe = await http.get(url)
                except httpx2.RequestError:
                    raise ConnectionFailure("MCP endpoint is unavailable") from None
                if await self._oauth_metadata_available(
                        url, probe.status_code, probe.headers.get("www-authenticate")):
                    return "oauth"
                raise ReconnectRequired("Authentication is required; OAuth metadata could not be verified")

            # A successful preliminary GET is not proof of an MCP handshake.
            transport, observed = _transport_with_status(url)
            try:
                async with self.client_factory(transport):
                    pass
            except Exception as exc:
                if observed.rejected and observed.challenge:
                    status, challenge = observed.challenge
                    if await self._oauth_metadata_available(url, status, challenge):
                        return "oauth"
                if _auth_error(exc) or observed.rejected:
                    raise ReconnectRequired("Authentication is required; OAuth metadata could not be verified") from None
                raise ConnectionFailure("MCP connection failed; authentication could not be determined") from None
            return "none"

    async def configure_key(self, connection_id, header, value):
        if (not isinstance(header, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", header)
                or header.lower() in {"host", "cookie", "set-cookie", "proxy-authorization",
                                      "connection", "content-length", "transfer-encoding", "accept",
                                      "content-type", "mcp-session-id", "mcp-protocol-version"}
                or not isinstance(value, str) or not value or value != value.strip()
                or any(ord(c) < 32 or ord(c) >= 127 for c in value)):
            raise ValueError("Invalid authentication header or value")
        with self._lock():
            c = self.get(connection_id)
            if c.auth_method != "api_key":
                raise ValueError("Connection is not configured for API key/token")
            self._status(c.id, "disconnected")
            ToolCatalog(self.registry).invalidate(c.id)
            try:
                await self._store(c.id).put(key=_AUTH, collection=_SETTINGS, value={"header":header,"value":value})
            except Exception as exc:
                _credential_store_failed("API key update", exc)
                raise ConnectionFailure("Credential storage failed") from None

    async def configure_oauth(self, connection_id, **settings):
        settings = _validated_oauth_settings(settings)
        with self._lock():
            c = self.get(connection_id)
            if c.auth_method != "oauth":
                raise ValueError("Connection is not configured for OAuth")
            self._status(c.id, "disconnected")
            ToolCatalog(self.registry).invalidate(c.id)
            try:
                self._clear(c.id)
                await self._store(c.id).put(key=_AUTH, collection=_SETTINGS, value=settings)
            except Exception as exc:
                _credential_store_failed("OAuth configuration", exc)
                raise ConnectionFailure("Credential storage failed") from None

    async def _transport(self, c, authorize, wire=None):
        endpoint = self.registry.get(c.server_id).url
        auth = None
        if c.auth_method != "none":
            if not self._path(c.id).is_dir():
                raise ReconnectRequired("Authentication configuration required")
            store = self._store(c.id)
            settings = await store.get(key=_AUTH, collection=_SETTINGS)
            if settings is None:
                raise ReconnectRequired("Authentication configuration required")
            if c.auth_method == "api_key":
                auth = _HeaderAuth(settings["header"], settings["value"], endpoint)
            else:
                client_info_store = (store if settings.get("client_id") else
                                     self._store(self._oauth_client_store_id(endpoint)))
                oauth_settings = dict(settings)
                if not settings.get("client_id"):
                    oauth_settings["callback_port"] = OAUTH_CALLBACK_PORT
                    oauth_settings["client_name"] = "Local MCP Gateway"
                auth = ConnectionOAuth(store=store, client_info_store=client_info_store,
                                       mcp_url=endpoint, authorize=authorize,
                                       callback_host="127.0.0.1", **oauth_settings)
                if wire is not None:
                    # Remember only selected connection credentials in host memory,
                    # including the pre-refresh values, so direct echoes are blocked.
                    wire.remember(settings.get("client_secret"))
                    tokens=await auth.context.storage.get_tokens()
                    info=await auth.context.storage.get_client_info()
                    if tokens is not None:
                        wire.remember(tokens.access_token)
                        wire.remember(tokens.refresh_token)
                    if info is not None:
                        wire.remember(info.client_secret)
        if wire is not None:
            wire.auth_secrets(auth)
        return _transport_with_status(endpoint, auth, wire)

    @asynccontextmanager
    async def _session(self, connection_id, *, management, authorize=None, reset_oauth=False,
                       catalog_mode=None, wire=None):
        async with self._async_lock():
            with _quiet_sdk():
                c = self.get(connection_id)
                server = self.registry.get(c.server_id)
                if not management and (not server.enabled or c.status != "connected"):
                    raise ConnectionFailure("Server or connection unavailable")
                entered = False
                observed = None
                catalog = ToolCatalog(self.registry) if catalog_mode else None
                try:
                    if reset_oauth and c.auth_method == "oauth":
                        self._status(c.id, "disconnected")
                        if catalog is not None:
                            catalog.invalidate(c.id)
                    transport, observed = await self._transport(c, authorize, wire)
                    if reset_oauth and c.auth_method == "oauth":
                        await transport.auth.reset_registration()
                    client_cm = (Client(transport, init_timeout=OAUTH_INTERACTIVE_TIMEOUT, cache=False)
                                 if authorize is not None and not self._custom_client_factory
                                 else self.client_factory(transport))
                    async with client_cm as client:
                        self._status(c.id, "connected")
                        entered = True
                        if catalog is not None and (catalog_mode == "refresh" or not catalog.state(c.id).usable):
                            await catalog.collect(c.id,client)
                        yield client
                except Exception as exc:
                    if catalog is not None and (catalog_mode == "refresh" or isinstance(exc,CatalogFailure)
                                                 or not catalog.state(c.id).usable):
                        catalog.failed(c.id)
                    if entered:
                        # Later tool execution errors belong to the runs domain. Authentication
                        # errors still invalidate the selected connection.
                        if _auth_error(exc) or (observed is not None and observed.rejected):
                            self._status(c.id, "reconnect_required")
                            raise ReconnectRequired("Authentication failed; reconnect required") from None
                        if isinstance(exc,CatalogFailure):
                            raise CatalogFailure("Tool catalog refresh failed") from None
                        raise
                    auth_failed = _auth_error(exc) or (observed is not None and observed.rejected)
                    if auth_failed:
                        self._status(c.id, "reconnect_required")
                        raise ConnectionFailure("Authentication failed; reconnect required") from None
                    if management:
                        self._status(c.id, "failed")
                    raise ConnectionFailure("MCP connection failed") from None
    async def connect(self, connection_id, *, authorize=None):
        async with self._session(connection_id, management=True, authorize=authorize, catalog_mode="initial"):
            pass
        return self.get(connection_id)

    async def reconnect(self, connection_id, *, authorize=None):
        """Try the stored connection; explicit OAuth authorization resets only its registration."""
        async with self._session(connection_id, management=True, authorize=authorize,
                                 reset_oauth=authorize is not None, catalog_mode="initial"):
            pass
        return self.get(connection_id)

    async def refresh(self, connection_id):
        async with self._session(connection_id, management=True, catalog_mode="refresh"):
            pass
        return ToolCatalog(self.registry).state(connection_id)

    def session(self, connection_id, *, wire=None):
        return self._session(connection_id, management=False, wire=wire)

    def disconnect(self, connection_id):
        with self._lock():
            c = self.get(connection_id)
            self._status(c.id, "disconnected")
            try:
                self._clear(c.id)
            except Exception:
                raise ConnectionFailure("Local credential cleanup failed") from None
            with self.registry._db(write=True) as db:
                db.execute("DELETE FROM connections WHERE id=?", (c.id,))

    def delete_server(self, server_id):
        with self._lock():
            with self.registry._db(write=True) as db:
                self.registry._get(db, server_id)
                ids = [row[0] for row in db.execute("SELECT id FROM connections WHERE server_id=?", (server_id,))]
                db.execute("UPDATE connections SET status='disconnected' WHERE server_id=?", (server_id,))
            try:
                for cid in ids:
                    self._clear(cid)
            except Exception:
                raise ConnectionFailure("Local credential cleanup failed") from None
            with self.registry._db(write=True) as db:
                db.execute("DELETE FROM servers WHERE id=?", (server_id,))

"""Upstream OAuth for connections: settings validation, split token storage, OAuth client."""
from __future__ import annotations

import anyio
from fastmcp.client.auth import OAuth
from fastmcp.client.auth.oauth import TokenStorageAdapter
from fastmcp.client.oauth_callback import OAuthCallbackResult, create_oauth_callback_server
from mcp.client.auth.utils import issuers_match
from mcp.shared.auth import AuthorizationCodeResult, OAuthMetadata
from mcp_gateway.connections.model import _METADATA, _SETTINGS, ReconnectRequired
from mcp_gateway.connections.transport import _http_client, _secure_auth_endpoint
from mcp_gateway.servers.registry import _url

def _validated_oauth_settings(settings):
    allowed = {"client_id", "client_secret", "issuer", "scopes", "callback_port"}
    if set(settings) - allowed:
        raise ValueError("Unsupported OAuth configuration")
    for key in ("client_id", "client_secret", "issuer"):
        if key in settings and (not isinstance(settings[key], str) or not settings[key]):
            raise ValueError("Invalid OAuth configuration")
    if settings.get("client_secret") and not (settings.get("client_id") and settings.get("issuer")):
        raise ValueError("Static client secret requires client ID and issuer")
    if "issuer" in settings:
        _url(settings["issuer"])
    if "scopes" in settings and (not isinstance(settings["scopes"], list) or
                                 not all(isinstance(item, str) for item in settings["scopes"])):
        raise ValueError("Invalid OAuth scopes")
    if "callback_port" in settings and (type(settings["callback_port"]) is not int or
                                         not 1024 <= settings["callback_port"] <= 65535):
        raise ValueError("Invalid callback port")
    return dict(settings)

class _SplitOAuthStorage:
    """Keep user tokens local but share this Gateway's DCR client registration."""
    def __init__(self, account_storage, client_storage):
        self.account_storage = account_storage
        self.client_storage = client_storage

    async def get_tokens(self):
        return await self.account_storage.get_tokens()

    async def set_tokens(self, tokens):
        await self.account_storage.set_tokens(tokens)

    async def get_client_info(self):
        info = await self.client_storage.get_client_info()
        if info is not None:
            return info
        # Migrate a registration written by older Gateway versions.
        info = await self.account_storage.get_client_info()
        if info is not None:
            await self.client_storage.set_client_info(info)
        return info

    async def set_client_info(self, client_info):
        await self.client_storage.set_client_info(client_info)

class ConnectionOAuth(OAuth):
    """Reuse SDK token storage and refresh; require explicit authorization callback."""
    def __init__(self, *, store, client_info_store=None, authorize=None, **kwargs):
        self._store = store
        self._authorize = authorize
        super().__init__(token_storage=store, httpx_client_factory=_http_client, **kwargs)
        shared = TokenStorageAdapter(async_key_value=client_info_store or store, server_url=self.mcp_url)
        self.context.storage = _SplitOAuthStorage(self.token_storage_adapter, shared)

    async def redirect_handler(self, authorization_url):
        if self._authorize is None:
            raise ReconnectRequired("Explicit OAuth authorization required")
        await self._authorize(authorization_url)

    async def callback_handler(self) -> AuthorizationCodeResult:
        """Run the loopback callback server and always release its socket on cancel/timeout."""
        result = OAuthCallbackResult()
        result_ready = anyio.Event()
        serve_done = anyio.Event()
        server = create_oauth_callback_server(
            port=self.redirect_port,
            host=self._callback_host,
            server_url=self.mcp_url,
            result_container=result,
            result_ready=result_ready,
        )

        async def serve() -> None:
            try:
                await server.serve()
            except SystemExit as exc:
                raise OSError(
                    "OAuth callback server could not start on "
                    f"http://{self._callback_host}:{self.redirect_port}; "
                    "is the port already in use?"
                ) from exc
            finally:
                with anyio.CancelScope(shield=True):
                    for srv in getattr(server, "servers", None) or ():
                        srv.close()
                        await srv.wait_closed()
                serve_done.set()

        async with anyio.create_task_group() as tg:
            tg.start_soon(serve)
            try:
                with anyio.fail_after(self._callback_timeout):
                    await result_ready.wait()
                    if result.error:
                        raise result.error
                    return AuthorizationCodeResult(
                        code=result.code,
                        state=result.state,
                        iss=result.iss,
                    )
            except TimeoutError as e:
                raise TimeoutError(
                    f"OAuth callback timed out after {self._callback_timeout} seconds"
                ) from e
            finally:
                server.should_exit = True
                with anyio.CancelScope(shield=True):
                    with anyio.move_on_after(2.0):
                        await serve_done.wait()
                tg.cancel_scope.cancel()

        raise RuntimeError("OAuth callback handler could not be started")

    async def _perform_authorization(self):
        if self._authorize is None:
            raise ReconnectRequired("Explicit OAuth authorization required")
        if self.context.oauth_metadata is not None:
            _secure_auth_endpoint(self.context.oauth_metadata.authorization_endpoint)
            _secure_auth_endpoint(self.context.oauth_metadata.token_endpoint)
        return await super()._perform_authorization()

    async def _initialize(self):
        binding = await self._store.get(key=_METADATA, collection=_SETTINGS)
        if binding is not None:
            metadata = OAuthMetadata.model_validate(binding["metadata"])
            if not issuers_match(str(metadata.issuer), binding["issuer"]):
                raise ReconnectRequired("OAuth issuer binding mismatch")
            _secure_auth_endpoint(metadata.token_endpoint)
            self.context.oauth_metadata = metadata
            self.context.auth_server_url = binding["issuer"]
        await super()._initialize()
        info = self.context.client_info
        if (self.context.oauth_metadata is not None and info is not None and info.issuer
                and not issuers_match(str(self.context.oauth_metadata.issuer), info.issuer)):
            raise ReconnectRequired("OAuth client issuer mismatch")

    async def _refresh_token(self):
        # SDK metadata is otherwise ephemeral; never send stored refresh tokens
        # to a guessed /token endpoint after restart.
        if self.context.oauth_metadata is None or self.context.oauth_metadata.token_endpoint is None:
            raise ReconnectRequired("OAuth token endpoint not verified; reconnect required")
        _secure_auth_endpoint(self.context.oauth_metadata.token_endpoint)
        return await super()._refresh_token()

    async def _handle_token_response(self, response):
        # Invalidate the previous binding before the token exchange is accepted.
        # An interruption leaves refresh fail-closed rather than pairing old
        # tokens with a new issuer or guessing a token endpoint on restart.
        await self._store.delete(key=_METADATA, collection=_SETTINGS)
        await super()._handle_token_response(response)
        metadata = self.context.oauth_metadata
        if metadata is not None and metadata.token_endpoint is not None:
            _secure_auth_endpoint(metadata.token_endpoint)
            await self._store.put(key=_METADATA, collection=_SETTINGS, value={
                "issuer": str(metadata.issuer), "metadata": metadata.model_dump(mode="json")})

    async def reset_registration(self):
        await self._store.delete(key=_METADATA, collection=_SETTINGS)
        await self.token_storage_adapter.clear()

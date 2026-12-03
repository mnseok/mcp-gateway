import asyncio
import json
import sqlite3
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from mcp_gateway.servers.registry import ServerRegistry
from mcp_gateway.connections.manager import ConnectionManager, OAUTH_CALLBACK_PORT
from mcp_gateway.connections.oauth import _SplitOAuthStorage
from mcp_gateway.infra import vault

F = json.loads((Path(__file__).parent/'fixtures/connections.json').read_text())


def test_s00_windows_vault_resolves_powershell_outside_interactive_path(tmp_path, monkeypatch):
    executable=tmp_path/'powershell.exe'
    executable.touch()
    monkeypatch.setattr(vault.shutil,'which',lambda _name:None)
    monkeypatch.setattr(vault,'_POWERSHELL_CANDIDATE',executable)
    assert vault._powershell_executable()==str(executable)


def test_s00b_oauth_client_registration_shared_but_account_tokens_isolated():
    class MemoryStorage:
        def __init__(self): self.tokens=None; self.client_info=None
        async def get_tokens(self): return self.tokens
        async def set_tokens(self,value): self.tokens=value
        async def get_client_info(self): return self.client_info
        async def set_client_info(self,value): self.client_info=value
    account_a,account_b,shared=MemoryStorage(),MemoryStorage(),MemoryStorage()
    a=_SplitOAuthStorage(account_a,shared); b=_SplitOAuthStorage(account_b,shared)
    client_info=object(); token_a=object(); token_b=object()
    async def check():
        await a.set_client_info(client_info)
        assert await b.get_client_info() is client_info
        await a.set_tokens(token_a); await b.set_tokens(token_b)
        assert await a.get_tokens() is token_a
        assert await b.get_tokens() is token_b
    asyncio.run(check())
    assert OAUTH_CALLBACK_PORT==8769


def test_s00c_gateway_shares_dcr_client_and_keeps_account_tokens_separate(env):
    from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
    db,server,key,manager,seen=env
    async def check():
        accounts=[manager.add(server.id,name,'oauth') for name in ('A','B')]
        for account in accounts:
            await manager.configure_oauth(account.id)
        auths=[]
        for account in accounts:
            transport,_=await manager._transport(account,None)
            auths.append(transport.auth)
        registration=OAuthClientInformationFull(client_id='gateway-dcr-client',
                                                 token_endpoint_auth_method='none')
        await auths[0].context.storage.set_client_info(registration)
        assert (await auths[1].context.storage.get_client_info()).client_id=='gateway-dcr-client'
        await auths[0].context.storage.set_tokens(OAuthToken.model_validate(F['oauth']))
        assert await auths[0].context.storage.get_tokens() is not None
        assert await auths[1].context.storage.get_tokens() is None
        for account in accounts: manager.disconnect(account.id)
    asyncio.run(check())

class Key:
    def __init__(self): self.key = Fernet.generate_key(); self.calls = 0
    def master_key(self): self.calls += 1; return self.key

class ClientDouble:
    def __init__(self, transport, *, fail=None): self.transport=transport; self.fail=fail
    async def __aenter__(self):
        if self.fail: raise self.fail
        return self
    async def __aexit__(self,*args): pass
    async def list_tools_mcp(self, **kwargs):
        from types import SimpleNamespace
        return SimpleNamespace(tools=[],next_cursor=None)

@pytest.fixture
def env(tmp_path):
    db=ServerRegistry(tmp_path/'registry.db'); server=db.create(**F['server']); key=Key(); seen=[]
    def factory(transport): seen.append(transport); return ClientDouble(transport)
    m=ConnectionManager(db,credential_store=key,credential_root=tmp_path/'creds',client_factory=factory)
    return db,server,key,m,seen


def test_s01_multiple_none_and_persistence(env):
    db,s,k,m,seen=env
    a=m.add(s.id,'A','none'); b=m.add(s.id,'B','none')
    assert a.id != b.id and a.status==F['expected']['pending']
    assert {x.id for x in m.list(s.id)}=={a.id,b.id}
    assert ConnectionManager(db,credential_store=k,credential_root=m.root).get(a.id)==a
    assert asyncio.run(m.connect(a.id)).status=='connected'
    assert k.calls==0 and seen[-1].auth is None


def test_s02_api_key_isolation_and_encryption(env):
    db,s,k,m,seen=env
    async def run():
        ids=[]
        for item in F['accounts']:
            c=m.add(s.id,item['name'],item['method']); ids.append(c.id)
            await m.configure_key(c.id,item['header'],item['value'])
            assert (await m.connect(c.id)).status=='connected'
            import httpx2
            req=httpx2.Request('POST',s.url)
            result=next(seen[-1].auth.auth_flow(req))
            assert result.headers[item['header']]==item['value']
        assert ids[0]!=ids[1]
        for header,value in [('Cookie','x'),('X-API-Key','bad\r\nvalue'),('Host','x'),('X-API-Key','')]:
            with pytest.raises(ValueError): await m.configure_key(ids[0],header,value)
        for path in [db.path,*m.root.rglob('*')]:
            if path.is_file():
                assert all(x['value'].encode() not in path.read_bytes() for x in F['accounts'])
    asyncio.run(run())


def test_s03_oauth_storage_and_no_interactive(env):
    db,s,k,m,seen=env
    async def run():
        a=m.add(s.id,'OAuth','oauth'); await m.configure_oauth(a.id)
        await m.connect(a.id)
        auth=seen[-1].auth
        from mcp.shared.auth import OAuthToken
        await auth.token_storage_adapter.set_tokens(OAuthToken.model_validate(F['oauth']))
        await m.connect(a.id)
        assert (await seen[-1].auth.token_storage_adapter.get_tokens()).refresh_token==F['oauth']['refresh_token']
        with pytest.raises(RuntimeError): await seen[-1].auth.redirect_handler('https://fixture.example.invalid/authorize')
        assert F['oauth']['refresh_token'].encode() not in b''.join(p.read_bytes() for p in m.root.rglob('*') if p.is_file())
    asyncio.run(run())


def test_s04_runtime_disabled_and_failures(env):
    db,s,k,m,seen=env
    a=m.add(s.id,'A','none'); b=m.add(s.id,'B','none')
    async def run():
        await m.connect(a.id); db.update(s.id,enabled=False)
        with pytest.raises(RuntimeError):
            async with m.session(a.id): pass
        assert (await m.connect(a.id)).status=='connected'
        db.update(s.id,enabled=True)
        m.client_factory=lambda t: ClientDouble(t,fail=OSError('synthetic-sensitive-message'))
        with pytest.raises(RuntimeError) as e: await m.connect(a.id)
        assert 'synthetic-sensitive-message' not in str(e.value)
        assert m.get(a.id).status=='failed' and m.get(b.id).status=='disconnected'
    asyncio.run(run())


def test_s05_reconnect_and_unlink(env):
    db,s,k,m,seen=env
    async def run():
        a=m.add(s.id,'A','api_key'); b=m.add(s.id,'B','api_key')
        await m.configure_key(a.id,'X-API-Key','synthetic-a'); await m.configure_key(b.id,'X-API-Key','synthetic-b')
        await m.connect(a.id); await m.connect(b.id)
        await m.configure_key(a.id,'X-API-Key','synthetic-replacement')
        assert (await m.connect(a.id)).id==a.id
        m.disconnect(a.id)
        with pytest.raises(KeyError): m.get(a.id)
        assert not (m.root/a.id).exists() and (m.root/b.id).is_dir()
        assert m.get(b.id).status=='connected'
    asyncio.run(run())


def test_s06_delete_server_and_fail_closed(env,monkeypatch):
    db,s,k,m,seen=env
    async def run():
        a=m.add(s.id,'A','api_key'); await m.configure_key(a.id,'X-API-Key','synthetic-a'); await m.connect(a.id)
        other=db.create('Other','https://other.example.invalid/mcp'); b=m.add(other.id,'B','api_key'); await m.configure_key(b.id,'X-API-Key','synthetic-b')
        with sqlite3.connect(db.path) as c: c.execute('INSERT INTO tools VALUES(?,?,?)',(a.id,'x','{}'))
        original=m._clear
        def fail(cid): raise OSError('synthetic-sensitive-message')
        monkeypatch.setattr(m,'_clear',fail)
        with pytest.raises(RuntimeError): m.delete_server(s.id)
        assert m.get(a.id).status=='disconnected' and db.get(s.id)==s
        monkeypatch.setattr(m,'_clear',original)
        m.delete_server(s.id)
        with pytest.raises(KeyError): db.get(s.id)
        assert not (m.root/a.id).exists() and (m.root/b.id).exists()
        with sqlite3.connect(db.path) as c: assert c.execute('SELECT count(*) FROM tools').fetchone()==(0,)
    asyncio.run(run())


def test_s07_busy_session_prevents_unlink(env):
    db,s,k,m,seen=env
    async def run():
        a=m.add(s.id,'A','none'); await m.connect(a.id)
        async with m.session(a.id):
            with pytest.raises(RuntimeError): m.disconnect(a.id)
        m.disconnect(a.id)
        with pytest.raises(KeyError): m.get(a.id)
    asyncio.run(run())


def test_s08_detection_unsupported(env,monkeypatch):
    db,s,k,m,seen=env
    from mcp_gateway.connections import manager as connections
    import httpx2
    async def required(url,**kwargs): return True
    monkeypatch.setattr(connections,'check_if_auth_required',required)
    class Client:
        async def __aenter__(self): return self
        async def __aexit__(self,*args): pass
        async def get(self,url):
            return httpx2.Response(401,headers={'WWW-Authenticate':'Basic realm="fixture"'},
                                   request=httpx2.Request('GET',url))
    monkeypatch.setattr(connections,'_http_client',lambda **kwargs:Client())
    async def run():
        with pytest.raises(RuntimeError): await m.detect(s.id)
        assert m.list(s.id)==[]
    asyncio.run(run())


def test_s09_explicit_oauth_reconnect_resets_only_selected(env):
    db,s,k,m,seen=env
    async def run():
        from mcp.shared.auth import OAuthToken
        a=m.add(s.id,'A','oauth'); b=m.add(s.id,'B','oauth')
        for x in (a,b):
            await m.configure_oauth(x.id)
            await m.connect(x.id)
            await seen[-1].auth.token_storage_adapter.set_tokens(OAuthToken.model_validate(F['oauth']))
        async def authorize(url): raise AssertionError("double must not invoke authorization")
        assert (await m.reconnect(a.id,authorize=authorize)).id==a.id
        assert await seen[-1].auth.token_storage_adapter.get_tokens() is None
        await m.connect(b.id)
        assert (await seen[-1].auth.token_storage_adapter.get_tokens()).refresh_token==F['oauth']['refresh_token']
    asyncio.run(run())


def test_s10_sdk_diagnostics_do_not_expose_credentials(env, caplog):
    import logging
    db,s,k,m,seen=env
    a=m.add(s.id,'A','oauth')
    class LoggingDouble(ClientDouble):
        async def __aenter__(self):
            try:
                raise RuntimeError('synthetic-sensitive-response-body')
            except RuntimeError:
                logging.getLogger('mcp.client.auth.oauth2').exception('OAuth flow error')
                raise
    async def run():
        await m.configure_oauth(a.id)
        m.client_factory=LoggingDouble
        with pytest.raises(RuntimeError) as error: await m.connect(a.id)
        assert 'synthetic-sensitive-response-body' not in str(error.value)
    asyncio.run(run())
    assert 'synthetic-sensitive-response-body' not in caplog.text


def test_s11_oauth_callback_releases_port_on_cancel():
    import socket
    from key_value.aio.stores.memory import MemoryStore
    from mcp_gateway.connections.oauth import ConnectionOAuth

    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]

    async def run():
        auth = ConnectionOAuth(store=MemoryStore(), mcp_url='https://example.invalid/mcp',
                               callback_host='127.0.0.1', callback_port=port)
        task = asyncio.create_task(auth.callback_handler())
        for _ in range(50):
            with socket.socket() as sock:
                if sock.connect_ex(('127.0.0.1', port)) == 0:
                    break
            await asyncio.sleep(0.05)
        else:
            raise AssertionError('OAuth callback server did not bind port')
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        # Port must be immediately reusable after cancellation (no leaked uvicorn socket).
        with socket.socket() as rebind:
            rebind.bind(('127.0.0.1', port))

    asyncio.run(run())


def test_s12_interactive_oauth_uses_extended_init_timeout(tmp_path, monkeypatch):
    from mcp_gateway.connections import manager as manager_mod

    db = ServerRegistry(tmp_path / 'registry.db')
    server = db.create(**F['server'])
    key = Key()
    m = ConnectionManager(db, credential_store=key, credential_root=tmp_path / 'creds')
    c = m.add(server.id, 'Interactive', 'oauth')
    captured = []

    class FakeClient(ClientDouble):
        def __init__(self, transport, **kwargs):
            captured.append(kwargs.get('init_timeout'))
            super().__init__(transport)

    monkeypatch.setattr(manager_mod, 'Client', FakeClient)

    async def authorize(url):
        pass

    async def run():
        await m.configure_oauth(c.id)
        await m.connect(c.id)
        await m.connect(c.id, authorize=authorize)

    asyncio.run(run())
    assert captured == [15, manager_mod.OAUTH_INTERACTIVE_TIMEOUT]


def test_s13_runtime_transient_error_preserves_connected_status(env):
    from mcp_gateway.connections.model import ConnectionFailure, ReconnectRequired

    db, s, k, m, seen = env
    a = m.add(s.id, 'A', 'none')

    async def run():
        await m.connect(a.id)
        assert m.get(a.id).status == 'connected'

        m.client_factory = lambda t: ClientDouble(t, fail=OSError('synthetic-sensitive-message'))
        with pytest.raises(ConnectionFailure) as transient_err:
            async with m.session(a.id):
                pass
        assert str(transient_err.value) == 'MCP connection failed'
        assert 'synthetic-sensitive-message' not in str(transient_err.value)
        assert m.get(a.id).status == 'connected'

        m.client_factory = lambda t: ClientDouble(t, fail=ReconnectRequired('synthetic-auth-error'))
        with pytest.raises(ConnectionFailure) as auth_err:
            async with m.session(a.id):
                pass
        assert str(auth_err.value) == 'Authentication failed; reconnect required'
        assert 'synthetic-auth-error' not in str(auth_err.value)
        assert m.get(a.id).status == 'reconnect_required'

    asyncio.run(run())

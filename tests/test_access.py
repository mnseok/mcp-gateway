import asyncio,json,time,logging
from pathlib import Path
import pytest
from starlette.testclient import TestClient
from fastmcp.server.auth.providers.jwt import RSAKeyPair
from joserfc import jwk
from mcp_gateway.access.inbound import Auth0Settings,build_auth_provider,build_public_app,build_private_app
from mcp_gateway.servers.registry import ServerRegistry
from mcp_gateway.connections.manager import ConnectionManager
from mcp_gateway.runs.audit import RunAudit

F=json.loads((Path(__file__).parent/'fixtures/access.json').read_text())
S=Auth0Settings(F['issuer'],F['public_origin'],F['owner'])
KEY=RSAKeyPair.generate()
OTHER=RSAKeyPair.generate()
JWKS={"keys":[dict(jwk.import_key(KEY.public_key,"RSA").as_dict(),kid="fixture",alg="RS256",use="sig")]}
def token(key=KEY,**claims):
    defaults={"issuer":F['issuer'],"audience":F['public_origin']+"/mcp","subject":F['owner'],"scopes":[F['scope']],"kid":"fixture"}
    return key.create_token(**(defaults|claims))
@pytest.fixture
def issuer(monkeypatch):
    from fastmcp.server.auth.providers.jwt import JWTVerifier
    async def fetch(self):
        assert self.jwks_uri==F['issuer']+".well-known/jwks.json"
        return JWKS
    monkeypatch.setattr(JWTVerifier,'_fetch_jwks',fetch)
@pytest.fixture
def deps(tmp_path):
    r=ServerRegistry(tmp_path/'registry.db');m=ConnectionManager(r,credential_root=tmp_path/'creds')
    return m,RunAudit(tmp_path/'audit.db')

def test_s01_tokens(issuer,caplog):
    p=build_auth_provider(S)
    async def check():
        assert await p.verify_token(token())
        assert await p.verify_token(token(audience=[F['public_origin']+"/mcp",F['issuer']+"userinfo"]))
        bad=[token(key=OTHER),token(issuer=F['invalid']['issuer']),token(audience=F['invalid']['audience']),token(scopes=[F['invalid']['scope']]),token(subject=F['invalid']['owner']),token(subject=F['invalid']['m2m']),token(expires_in_seconds=-1),token(additional_claims={'exp':None}),token(additional_claims={'exp':True}),token(additional_claims={'nbf':int(time.time())+120}),token(additional_claims={'azp':'synthetic-private-log','scope':'synthetic-private-log'}),'garbage']
        for t in bad: assert await p.verify_token(t) is None
    with caplog.at_level(logging.DEBUG): asyncio.run(check())
    assert 'synthetic-private-log' not in caplog.text

def test_s02_config():
    for bad in [Auth0Settings("http://fixture.example/",F['public_origin'],F['owner']),Auth0Settings(F['issuer'],F['public_origin']+"/path",F['owner']),Auth0Settings(F['issuer'],F['public_origin'],""),Auth0Settings(F['issuer']+"?x=1",F['public_origin'],F['owner'])]:
        with pytest.raises(ValueError): build_auth_provider(bad)

def test_s03_public_routes(issuer,deps):
    m,a=deps
    with TestClient(build_public_app(m,a,S),base_url=F['public_origin'],client=('127.0.0.1',1234)) as c:
        meta=c.get('/.well-known/oauth-protected-resource/mcp')
        assert meta.status_code==200
        d=meta.json();assert d['resource']==F['public_origin']+'/mcp' and d['authorization_servers']==[F['issuer']]
        assert d['scopes_supported']==[F['scope'],'offline_access']
        h={'Accept':'application/json, text/event-stream'}
        res=c.post('/mcp',json={'jsonrpc':'2.0','id':1,'method':'tools/list'},headers=h)
        assert res.status_code==401 and 'resource_metadata' in res.headers['www-authenticate']
        assert c.post('/mcp',json={'jsonrpc':'2.0','id':1,'method':'tools/list'},headers=h|{'Authorization':'Bearer '+token(subject='other')}).status_code==401
        for path in ['/','/api/servers','/assets/admin.js','/authorize','/token']:
            assert c.get(path,headers={'Authorization':'Bearer '+token(),'Tailscale-User-Login':'fixture@example.invalid'}).status_code==404
        assert c.get('/.well-known/oauth-protected-resource/mcp',headers={'Host':'wrong.example'}).status_code==403
        assert a.records()==[]

def test_s04_private(deps):
    m,a=deps
    origin=F['admin_origin'];headers={'Tailscale-User-Login':'fixture@example.invalid'}
    app=build_private_app(m,origin=origin)
    with TestClient(app,base_url=origin,client=('127.0.0.1',1234)) as c:
        assert c.get('/').status_code==403
        assert c.get('/',headers=headers).status_code==200
        assert c.get('/mcp',headers=headers).status_code==404
        assert c.get('/.well-known/oauth-protected-resource/mcp',headers=headers).status_code==404
        body={'name':'Fixture','url':'https://fixture.example/mcp'}
        assert c.post('/api/servers',json=body,headers=headers|{'Origin':'https://evil.example'}).status_code==403
        assert c.post('/api/servers',json=body,headers=headers).status_code==403
        assert c.get('/api/servers',headers=headers|{'Host':'evil.example'}).status_code==403
        assert c.get('/api/servers',headers=headers).json()==[]
        assert c.post('/api/servers',json=body,headers=headers|{'Origin':origin}).status_code==201
        assert c.get('/api/servers',headers=headers).json()[0]['name']=='Fixture'
        assert c.get('/',headers=[('Tailscale-User-Login','a'),('Tailscale-User-Login','b')]).status_code==403
    with TestClient(app,base_url=origin,client=('192.0.2.1',1234)) as c:
        assert c.get('/',headers=headers|{'X-Forwarded-For':'127.0.0.1'}).status_code==403

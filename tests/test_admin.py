import json
from pathlib import Path
from types import SimpleNamespace
import pytest
from starlette.testclient import TestClient
from cryptography.fernet import Fernet
from mcp.types import Tool,ListToolsResult
from mcp_gateway.servers.registry import ServerRegistry
from mcp_gateway.connections.manager import ConnectionManager
from mcp_gateway.admin.app import build_admin_app, _oauth_failure_message

F=json.loads((Path(__file__).parent/'fixtures/admin.json').read_text())
ORIGIN='http://127.0.0.1:8123'
class Key:
    def __init__(self): self.key=Fernet.generate_key()
    def master_key(self): return self.key

class Double:
    def __init__(self,state): self.state=state
    async def __aenter__(self):
        self.state['handshakes']+=1
        return self
    async def __aexit__(self,*args): pass
    async def list_tools_mcp(self,**kwargs):
        self.state['lists']+=1
        if self.state['fail']: raise RuntimeError('synthetic sensitive upstream error')
        return ListToolsResult(tools=[Tool.model_validate(F['tool'])])

@pytest.fixture
def env(tmp_path):
    r=ServerRegistry(tmp_path/'db.sqlite')
    state={'lists':0,'handshakes':0,'fail':False}
    m=ConnectionManager(r,credential_store=Key(),credential_root=tmp_path/'creds',client_factory=lambda _:Double(state))
    with TestClient(build_admin_app(m,origin=ORIGIN),base_url=ORIGIN,headers={'Origin':ORIGIN}) as c:
        yield c,m,state

def create(c):
    res=c.post('/api/servers',json=F['server'])
    assert res.status_code==201,res.text
    return res.json()['id']

def add(c,s,method='api_key'):
    body=dict(F['connection']) if method=='api_key' else {'name':'Other','method':method}
    res=c.post(f'/api/servers/{s}/connections',json=body)
    assert res.status_code==201,res.text
    return res.json()['id']

def test_s01_server_crud(env):
    c,m,st=env
    s=create(c)
    assert c.get('/api/servers').json()[0]['enabled'] is False
    assert c.patch(f'/api/servers/{s}',json={'name':'Renamed','enabled':True}).status_code==200
    assert m.registry.get(s).name=='Renamed' and m.registry.get(s).enabled
    assert c.delete(f'/api/servers/{s}').status_code==200
    assert c.get('/api/servers').json()==[]

def test_s02_connection_management(env):
    c,m,st=env
    s=create(c); a=add(c,s); b=add(c,s,'none')
    assert a!=b
    detail=c.get(f'/api/servers/{s}').json()
    assert F['connection']['value'] not in json.dumps(detail)
    assert c.post(f'/api/connections/{a}/connect',json={}).status_code==200
    assert c.post(f'/api/connections/{b}/connect',json={}).status_code==200
    assert st['lists']==2
    assert c.post(f'/api/connections/{a}/reconnect',json={'header':'X-API-Key','value':'replacement'}).status_code==200
    assert m.get(a).status=='connected'
    assert c.delete(f'/api/connections/{a}').status_code==200
    assert not (m.root/a).exists() and m.get(b).status=='connected'

def test_s03_refresh_and_test(env):
    c,m,st=env
    s=create(c); a=add(c,s,'none')
    assert c.post(f'/api/connections/{a}/connect',json={}).status_code==200
    assert c.post(f'/api/connections/{a}/test',json={}).status_code==200
    assert st['lists']==1 and st['handshakes']==2
    assert c.post(f'/api/connections/{a}/refresh',json={}).status_code==200
    st['fail']=True
    res=c.post(f'/api/connections/{a}/refresh',json={})
    assert res.status_code>=400 and 'sensitive' not in res.text
    detail=c.get(f'/api/servers/{s}').json()['connections'][0]
    assert detail['catalog']['status']=='failed' and detail['tools'][0]['name']=='read_record'

def test_s04_oauth_requires_explicit_start(env):
    c,m,st=env
    s=create(c); a=add(c,s,'oauth')
    assert c.post(f'/api/connections/{a}/connect',json={}).status_code>=400
    assert c.post(f'/api/connections/{a}/oauth',json={'reconnect':False}).status_code==202
    assert c.delete(f'/api/connections/{a}/oauth').status_code==200

def test_s04b_oauth_storage_failure_is_actionable_and_atomic(env,monkeypatch,caplog):
    c,m,st=env
    s=create(c)
    class BrokenStore:
        async def put(self,**kwargs): raise OSError('synthetic-sensitive-storage-detail')
    monkeypatch.setattr(m,'_store',lambda cid:BrokenStore())
    result=c.post(f'/api/servers/{s}/connections',json={'name':'OAuth','method':'oauth'})
    assert result.status_code==409
    assert '암호화 저장소' in result.json()['error']
    assert m.list(s)==[]
    assert 'OSError' in caplog.text
    assert 'synthetic-sensitive-storage-detail' not in caplog.text

def test_s04c_dcr_quota_failure_is_actionable_without_upstream_body():
    OAuthRegistrationError=type('OAuthRegistrationError',(RuntimeError,),{})
    error=ExceptionGroup('registration',[
        OAuthRegistrationError('403 private response body: too_many_entities')])
    message=_oauth_failure_message(error)
    assert '애플리케이션 한도' in message
    assert 'private response body' not in message

def test_s05_origin_and_input(env):
    c,m,st=env
    assert c.post('/api/servers',json=F['server'],headers={'Origin':'https://wrong.example'}).status_code==403
    assert c.post('/api/servers',json=F['server'],headers={'Origin':''}).status_code==403
    assert c.get('/api/servers',headers={'Host':'wrong.example'}).status_code==403
    assert c.post('/api/servers',json=dict(F['server'],enabled=True)).status_code==400
    assert c.get('/api/servers').json()==[]
    assert c.get('/mcp').status_code==404
    assert c.get('/').headers['cache-control']=='no-store'

def test_s06_html_scope(env):
    c,m,st=env
    html=c.get('/').text
    assert 'MCP Gateway' in html and '서버 추가' in html
    assert c.get('/assets/admin.js').status_code==200
    assert c.get('/assets/admin.css').status_code==200
    assert 'Content-Security-Policy' in c.get('/').headers

def test_admin_favicon(env):
    c,_,_=env
    html=c.get('/').text
    assert '<link rel="icon" type="image/svg+xml" href="/assets/favicon.svg">' in html
    assert '<img class="mark" src="/assets/favicon.svg" alt="" width="36" height="36">' in html
    assert '<span class="mark" aria-hidden="true">M</span>' not in html
    assert '.mark{display:block;flex:none;width:36px;height:36px}' in c.get('/assets/admin.css').text
    r=c.get('/assets/favicon.svg')
    assert r.status_code==200
    assert r.headers['content-type'].split(';')[0]=='image/svg+xml'
    assert r.headers['cache-control']=='no-store'
    assert r.headers['x-content-type-options']=='nosniff'
    from xml.etree import ElementTree as ET
    svg=ET.fromstring(r.content)
    assert svg.tag=='{http://www.w3.org/2000/svg}svg'
    assert svg.attrib['viewBox']=='0 0 64 64'
    assert len(svg.findall('.//{http://www.w3.org/2000/svg}circle'))==7
    assert c.get('/assets/index.html').status_code==404
    assert c.get('/assets/favicon.svg',headers={'Host':'wrong.example'}).status_code==403

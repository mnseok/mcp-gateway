import asyncio
import json
import sqlite3
from pathlib import Path
import pytest
from mcp.types import Tool
from mcp_gateway.servers.registry import ServerRegistry
from mcp_gateway.connections.manager import ConnectionManager
from mcp_gateway.catalog.catalog import ToolCatalog, build_search_gateway
F=json.loads((Path(__file__).parent/'fixtures/catalog.json').read_text())

class ClientDouble:
    def __init__(self, state): self.state=state
    async def __aenter__(self): return self
    async def __aexit__(self,*args): pass
    async def list_tools_mcp(self, **kwargs):
        self.state['calls']+=1
        assert kwargs.get('cache_mode')=='bypass'
        if self.state.get('error'): raise RuntimeError('sensitive synthetic body')
        from types import SimpleNamespace
        return SimpleNamespace(tools=[Tool.model_validate(t) for t in self.state['tools']],next_cursor=None)

@pytest.fixture
def env(tmp_path):
    r=ServerRegistry(tmp_path/'db.sqlite')
    s=r.create('A','https://a.example.invalid/mcp',enabled=True)
    state={'tools':[F['shared']],'calls':0}
    m=ConnectionManager(r,client_factory=lambda _:ClientDouble(state),credential_root=tmp_path/'creds')
    a=m.add(s.id,'Account A','none'); b=m.add(s.id,'Account B','none')
    return r,s,m,a,b,state,ToolCatalog(r)

def run(coro): return asyncio.run(coro)
def full(c,q='records',**kw): return json.loads(run(c.search(q,detail='full',**kw)))

def test_s01_first_empty_restart(env):
    r,s,m,a,b,st,c=env
    run(m.connect(a.id))
    assert st['calls']==1
    assert c.state(a.id).has_snapshot and c.state(a.id).usable
    assert c.tools(a.id)==[F['shared']]
    run(m.connect(a.id)); assert st['calls']==1
    st['tools']=[]; run(m.connect(b.id)); assert st['calls']==2
    c=ToolCatalog(ServerRegistry(r.path))
    assert c.state(b.id).has_snapshot and c.tools(b.id)==[]
    run(m.connect(b.id)); assert st['calls']==2

def test_s02_refresh_replace_disabled(env):
    r,s,m,a,b,st,c=env
    run(m.connect(a.id)); run(m.connect(b.id))
    r.update(s.id,enabled=False)
    st['tools']=[F['new']]; run(m.refresh(a.id))
    assert c.tools(a.id)==[F['new']] and c.tools(b.id)==[F['shared']]
    assert full(c)==[]
    st['tools']=[]; run(m.refresh(a.id)); assert c.tools(a.id)==[]
    assert c.state(a.id).has_snapshot

def test_s03_failure_and_duplicate_preserve(env):
    r,s,m,a,b,st,c=env
    run(m.connect(a.id)); st['error']=True
    with pytest.raises(RuntimeError) as e: run(m.refresh(a.id))
    assert 'sensitive synthetic' not in str(e.value)
    assert c.state(a.id).status=='failed' and c.state(a.id).usable
    assert c.tools(a.id)==[F['shared']]
    with pytest.raises(RuntimeError): run(m.connect(b.id))
    assert not c.state(b.id).has_snapshot and c.state(b.id).status=='failed'
    st['error']=False; st['tools']=[F['shared'],F['variant']]
    with pytest.raises(RuntimeError): run(m.refresh(a.id))
    assert c.tools(a.id)==[F['shared']]
    st['tools']=[F['new']]; run(m.refresh(a.id))
    assert c.state(a.id).status=='ready' and c.tools(a.id)==[F['new']]

def test_s04_transaction_and_auth_boundary(env):
    r,s,m,a,b,st,c=env
    run(m.connect(a.id)); st['tools']=[F['new']]
    with sqlite3.connect(r.path) as db:
        db.execute("CREATE TRIGGER deny_insert BEFORE INSERT ON tools BEGIN SELECT RAISE(ABORT,'fixture'); END")
    with pytest.raises(RuntimeError): run(m.refresh(a.id))
    assert c.tools(a.id)==[F['shared']] and c.state(a.id).status=='failed'
    m._status(a.id,'reconnect_required')
    assert full(c)==[] and c.tools(a.id)==[F['shared']]
    m.disconnect(a.id)
    with pytest.raises(KeyError): c.state(a.id)

def test_s05_identity_scope_and_no_network(env):
    r,s,m,a,b,st,c=env
    run(m.connect(a.id)); run(m.connect(b.id))
    got=full(c); assert len(got)==1
    assert {x['id'] for x in got[0]['connections']}=={a.id,b.id}
    assert got[0]['tool']==F['shared']
    st['tools']=[F['variant']]; run(m.refresh(b.id))
    got=full(c); assert len(got)==2
    assert {x['connections'][0]['id'] for x in got}=={a.id,b.id}
    second=r.create('B','https://b.example.invalid/mcp',enabled=True)
    d=m.add(second.id,'Other','none'); st['tools']=[F['shared']]; run(m.connect(d.id))
    before=st['calls']; assert len(full(c))==3 and len(full(c,server_id=s.id))==2
    r.update(s.id,enabled=False); assert len(full(c))==1
    assert st['calls']==before
    with pytest.raises(KeyError): full(c,server_id='missing')

def test_s06_bm25_detail_limit(env):
    r,s,m,a,b,st,c=env
    st['tools']=[dict(F['shared'],name=f'read_records_{i}') for i in range(15)]
    run(m.connect(a.id))
    assert len(full(c))==12 and len(full(c,limit=3))==3 and len(full(c,limit=0))==0
    assert full(c,'nonexistent')==[]
    brief=run(c.search('identifier',limit=1))
    detailed=run(c.search('identifier',detail='detailed',limit=1))
    assert 'Account A' in brief and 'Read account records' in brief and 'record_id' not in brief
    assert 'record_id' in detailed and 'required' in detailed and 'Account A' in detailed
    with pytest.raises(ValueError): run(c.search('records',detail='invalid'))

def test_s07_invalidation_and_migration(env):
    r,s,m,a,b,st,c=env
    run(m.connect(a.id)); c.invalidate(a.id)
    assert not c.state(a.id).usable and c.tools(a.id)==[F['shared']]
    assert full(c)==[]
    st['error']=True
    with pytest.raises(RuntimeError): run(m.connect(a.id))
    assert full(c)==[] and c.tools(a.id)==[F['shared']]
    st['error']=False; st['tools']=[F['variant']]; run(m.connect(a.id))
    assert full(c)[0]['tool']==F['variant']
    with sqlite3.connect(r.path) as db:
        assert db.execute('PRAGMA user_version').fetchone()==(2,)
        assert db.execute('PRAGMA foreign_key_check').fetchall()==[]

def test_s08_search_mcp_only(env):
    from fastmcp import Client
    r,s,m,a,b,st,c=env
    async def check():
        await m.connect(a.id)
        async with Client(build_search_gateway(r)) as cl:
            tools=await cl.list_tools()
            assert [x.name for x in tools]==['search']
            assert 'server_id' in tools[0].input_schema['properties']
            res=await cl.call_tool('search',{'query':'records','detail':'full'})
            assert json.loads(res.content[0].text)[0]['tool']==F['shared']
    run(check())

def test_s09_repeated_cursor_cannot_publish_partial(env):
    from types import SimpleNamespace
    r,s,m,a,b,st,c=env
    run(m.connect(a.id))
    class Repeat(ClientDouble):
        async def list_tools_mcp(self, *, cursor=None, cache_mode):
            return SimpleNamespace(tools=[Tool.model_validate(F['new'])] if cursor is None else [],
                                   next_cursor='repeat')
        async def list_tools(self,**kw):
            # Mirrors pinned SDK repeated-cursor early return.
            return [Tool.model_validate(F['new'])]
    m.client_factory=lambda _:Repeat(st)
    with pytest.raises(RuntimeError): run(m.refresh(a.id))
    assert c.tools(a.id)==[F['shared']] and c.state(a.id).status=='failed'

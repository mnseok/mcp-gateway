import asyncio
import json
from pathlib import Path
from datetime import datetime,timezone,timedelta
import sqlite3

import pytest
from mcp.types import Tool, CallToolResult, TextContent, ListToolsResult
from mcp_gateway.servers.registry import ServerRegistry
from mcp_gateway.connections.manager import ConnectionManager
from mcp_gateway.runs.runtime import RunEngine, build_runtime_gateway
from mcp_gateway.runs.audit import RunAudit

F=json.loads((Path(__file__).parent/'fixtures/runs.json').read_text())

class ClientDouble:
    def __init__(self, transport, state):
        self.transport=transport
        self.state=state
        self.session=self
    async def __aenter__(self):
        if self.state.get('connect_fail'): raise OSError('synthetic private connect error')
        return self
    async def __aexit__(self,*args): pass
    async def list_tools_mcp(self,**kwargs):
        self.state['list']+=1
        return ListToolsResult(tools=[Tool.model_validate(F['tool']),Tool.model_validate(F['write'])])
    def _absorb_tool_listing(self,result,*,complete): return result
    async def send_request(self,request,result_type,**kwargs):
        args=request.params.arguments or {}
        self.state['calls'].append((str(self.transport.url),request.params.name,args))
        # Simulate the actual HTTP request observer at the SDK transport boundary.
        self.transport.httpx_client_factory.__self__.wire.attempted=True
        if self.state.get('delay'): await asyncio.sleep(self.state['delay'])
        if self.state.get('lost'): raise OSError('synthetic private transport error')
        if self.state.get('fail')==request.params.name:
            return CallToolResult(content=[TextContent(type='text',text='synthetic private tool error')],isError=True)
        return CallToolResult(content=[],structuredContent={'value':args.get('value','fixture')})

@pytest.fixture
def env(tmp_path):
    r=ServerRegistry(tmp_path/'registry.db')
    a=r.create('A','https://a.example.invalid/mcp',enabled=True); b=r.create('B','https://b.example.invalid/mcp',enabled=True)
    state={'calls':[],'list':0}
    m=ConnectionManager(r,client_factory=lambda t:ClientDouble(t,state),credential_root=tmp_path/'creds')
    ca=m.add(a.id,'Account A','none'); cb=m.add(b.id,'Account B','none')
    async def connect():
        await m.connect(ca.id); await m.connect(cb.id)
    asyncio.run(connect())
    return r,a,b,m,ca,cb,state,tmp_path

def go(coro): return asyncio.run(coro)
def engine(env): return RunEngine(env[3],RunAudit(env[-1]/'audit.sqlite'))
def call(cid,name,args=None): return f"await call_tool({cid!r}, {name!r}, {args or {}!r})"
def test_s01_compose(env):
    r,a,b,m,ca,cb,s,p=env
    e=engine(env)
    out=go(e.run(f"x={call(ca.id,'read_record')}\ny=await call_tool({cb.id!r}, 'create_record', {{'value':x['value']}})\nreturn y['value']"))
    assert out=={'result':'fixture'}
    assert s['calls']==[(a.url,'read_record',{}),(b.url,'create_record',{'value':'fixture'})]
    assert s['list']==2
    assert len(e.audit.records())==2

def test_s02_not_executed(env):
    r,a,b,m,ca,cb,s,p=env
    e=engine(env)
    for cid,name,args in [(ca.id,'unlisted',{}),('absent','read_record',{}),(ca.id,'create_record',{})]:
        out=go(e.run(f"return {call(cid,name,args)}"))
        assert out['calls'][0]['status']=='NOT_EXECUTED'
    r.update(a.id,enabled=False)
    assert go(e.run(f"return {call(ca.id,'read_record')}"))['calls'][0]['status']=='NOT_EXECUTED'
    assert s['calls']==[]

def test_s03_partial_failure(env):
    r,a,b,m,ca,cb,s,p=env
    e=engine(env); s['fail']='create_record'
    code=f"{call(ca.id,'read_record')}\ntry:\n    {call(cb.id,'create_record',{'value':'private payload'})}\nexcept Exception:\n    pass\n{call(ca.id,'read_record')}\nreturn 'ignored'"
    out=go(e.run(code))
    assert [x['status'] for x in out['calls']]==['SUCCESS','FAILED','NOT_EXECUTED']
    assert len(s['calls'])==2 and 'result' not in out
    assert out['calls'][1]['detail']=='synthetic private tool error'
    assert 'private payload' not in json.dumps(out)
    assert b'synthetic private tool error' not in e.audit.path.read_bytes()

def test_upstream_structured_error_and_credential_guard(env):
    r,a,b,m,ca,cb,s,p=env
    class Error(ClientDouble):
        async def send_request(self,request,result_type,**kwargs):
            await super().send_request(request,result_type,**kwargs)
            return CallToolResult(content=[],structuredContent=s['error_body'],isError=True)
    m.client_factory=lambda t:Error(t,s)
    e=engine(env)
    s['error_body']={'code':'INVALID_INPUT','message':'A planned time is required'}
    out=go(e.run(f"return {call(ca.id,'read_record')}"))
    assert out['error']=='UPSTREAM_FAILED'
    assert out['calls'][0]['detail']==s['error_body']
    # Simulate a credential known to the transport, echoed by the provider.
    from mcp_gateway.runs.runtime import WireObservation
    original=WireObservation.auth_secrets
    def remember(self,auth):
        original(self,auth); self.remember('synthetic-secret')
    from unittest.mock import patch
    s['error_body']={'message':'token synthetic-secret'}
    with patch.object(WireObservation,'auth_secrets',remember):
        out=go(e.run(f"return {call(ca.id,'read_record')}"))
    assert out['error']=='CREDENTIAL_ECHO_BLOCKED'
    assert 'synthetic-secret' not in json.dumps(out)

def test_s04_unknown_and_pre_dispatch(env):
    r,a,b,m,ca,cb,s,p=env
    e=engine(env); s['lost']=True
    out=go(e.run(f"return {call(ca.id,'read_record')}"))
    assert out['calls'][0]['status']=='UNKNOWN' and len(s['calls'])==1
    s.pop('lost'); s['connect_fail']=True
    out=go(e.run(f"return {call(cb.id,'read_record')}"))
    assert out['calls'][0]['status']=='NOT_EXECUTED' and len(s['calls'])==1

def test_concurrent_runs_wait_for_connection_lock(env,monkeypatch):
    import mcp_gateway.connections.manager as manager_module
    e=engine(env); ca=env[4]; s=env[6]; m=env[3]
    s['delay']=0.1
    async def concurrent():
        code=f"return {call(ca.id,'read_record')}"
        return await asyncio.gather(e.run(code),e.run(code))
    results=go(concurrent())
    assert all('result' in result for result in results)
    assert len(s['calls'])==2
    monkeypatch.setattr(manager_module,'LOCK_WAIT_SECONDS',0.05)
    with m._lock():
        result=go(e.run(f"return {call(ca.id,'read_record')}"))
    assert result['error']=='CONNECTION_BUSY'
    assert result['calls'][0]['status']=='NOT_EXECUTED'
    assert len(s['calls'])==2

def test_s05_limits_and_sandbox(env):
    r,a,b,m,ca,cb,s,p=env
    e=engine(env)
    assert e.max_calls==12 and e.wall_timeout==20
    assert e.sandbox.limits=={'max_feed_duration_secs':8,'max_memory':64000000}
    out=go(e.run(f"for i in range(13):\n    {call(ca.id,'read_record')}\nreturn 1"))
    assert len(s['calls'])==12 and out['calls'][-1]['status']=='NOT_EXECUTED'
    probe=p/'forbidden'
    for code in (f"return open({str(probe)!r},'w')","import socket\nreturn socket.socket()"):
        assert 'error' in go(e.run(code))
    assert not probe.exists()
    e.wall_timeout=.05; s['delay']=1
    out=go(e.run(f"return {call(ca.id,'read_record')}"))
    assert out['calls'][0]['status']=='UNKNOWN' and out['error']=='WALL_TIMEOUT'

def test_s06_audit_retention(env):
    p=env[-1]/'audit.sqlite'
    now=datetime(2026,11,30,tzinfo=timezone.utc); clock=[now-timedelta(days=31)]
    log=RunAudit(p,clock=lambda:clock[0])
    log.emit(tool='old',connection_id='a',success=True,duration_ms=1)
    clock[0]=now-timedelta(days=29)
    log.emit(tool='recent',connection_id='a',success=False,duration_ms=2)
    clock[0]=now
    assert [x['tool'] for x in log.records()]==['recent']
    assert sorted(log.records()[0])==sorted(F['expected']['audit_fields'])
    assert [x['tool'] for x in RunAudit(p,clock=lambda:now).records()]==['recent']

def test_s07_combined_mcp(env):
    from fastmcp import Client
    r,a,b,m,ca,cb,s,p=env
    async def check():
        async with Client(build_runtime_gateway(m,RunAudit(p/'audit.sqlite'))) as c:
            tools={x.name:x for x in await c.list_tools()}
            assert set(tools)=={'search','run'}
            assert 'detail field' in tools['run'].description
            result=await c.call_tool('search',{'query':'record','detail':'full'})
            assert ca.id in result.content[0].text
            result=await c.call_tool('run',{'code':f"return {call(cb.id,'read_record')}"})
            assert result.structured_content=={'result':{'value':'fixture'}}
    go(check())

def test_s08_resource_limit_reason(env):
    e=engine(env)
    out=go(e.run("a = 'x' * 70000000\nreturn len(a)"))
    assert out['error']=='MEMORY_LIMIT'
    # Shortened feed duration for targeted test; production 8s verified separately.
    e.sandbox.limits['max_feed_duration_secs']=0.03
    assert go(e.run("while True:\n    pass"))['error']=='FEED_TIMEOUT'


def test_s09_known_credential_echo_and_replay(env):
    from mcp_gateway.runs.runtime import WireObservation
    from cryptography.fernet import Fernet
    import httpx2
    r,a,b,m,ca,cb,s,p=env
    class K:
        def __init__(self): self.key=Fernet.generate_key()
        def master_key(self): return self.key
    m.credential_store=K()
    target=m.add(a.id,'API','api_key')
    secret='synthetic-runs-private-token'
    go(m.configure_key(target.id,'X-API-Key',secret)); go(m.connect(target.id))
    class Echo(ClientDouble):
        async def send_request(self,request,result_type,**kwargs):
            await super().send_request(request,result_type,**kwargs)
            return CallToolResult(content=[],structuredContent={'nested':[secret]})
    m.client_factory=lambda t:Echo(t,s)
    e=engine(env)
    out=go(e.run(f"return {call(target.id,'read_record')}"))
    assert out['error']=='CREDENTIAL_ECHO_BLOCKED' and out['calls'][0]['status']=='SUCCESS'
    assert secret not in json.dumps(out)
    assert secret.encode() not in e.audit.path.read_bytes()
    wire=WireObservation()
    req=httpx2.Request('POST',a.url,json={'method':'tools/call','id':1},headers={'Authorization':'Bearer synthetic-private'})
    wire.request(req)
    with pytest.raises(RuntimeError): wire.request(req)
    assert wire.contains_secret({'x':'synthetic-private'})


def test_s10_audit_failure_halts_after_confirmed_call(env,monkeypatch):
    e=engine(env); ca=env[4]; s=env[6]
    def fail(**kwargs): raise OSError('private audit error')
    monkeypatch.setattr(e.audit,'emit',fail)
    out=go(e.run(f"{call(ca.id,'read_record')}\n{call(ca.id,'read_record')}\nreturn 1"))
    assert out['error']=='AUDIT_FAILURE'
    assert [x['status'] for x in out['calls']]==['SUCCESS','NOT_EXECUTED']
    assert len(s['calls'])==1

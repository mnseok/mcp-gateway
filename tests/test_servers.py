import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

import pytest

from mcp_gateway.servers.registry import ServerRegistry

F = json.loads((Path(__file__).parent / 'fixtures/servers.json').read_text())


def rows(path, sql, args=()):
    with sqlite3.connect(path) as db:
        return db.execute(sql, args).fetchall()


def counts(path):
    return [rows(path, f'SELECT count(*) FROM {t}')[0][0] for t in ('servers','connections','tools')]


def seed(reg, path, auth='none'):
    a = reg.create(**F['create']); b = reg.create(**F['other'])
    with sqlite3.connect(path) as db:
        db.execute('PRAGMA foreign_keys=ON')
        for s, child, mode in [(a,F['child'],auth),(b,F['other_child'],'none')]:
            db.execute('INSERT INTO connections(id,server_id,display_name,auth_method,status) VALUES(?,?,?,?,?)',
                       (child['id'],s.id,child['display_name'],mode,child['status']))
            db.execute('INSERT INTO tools(connection_id,name,schema_json) VALUES(?,?,?)',
                       (child['id'],F['tool']['name'],json.dumps(F['tool']['schema'])))
    return a,b


def test_s01_create_list_get(tmp_path):
    path = tmp_path/'registry.db'; reg = ServerRegistry(path)
    a = reg.create(F['create']['name'],F['create']['url']); b = reg.create(**F['other'])
    assert a.id != b.id and a.id and b.id
    assert asdict(reg.get(a.id)) == {'id':a.id,**F['create']}
    assert {s.id for s in reg.list()} == {a.id,b.id}
    assert counts(path) == F['expected']['counts_after_create']
    assert rows(path,'SELECT name,url,enabled FROM servers WHERE id=?',(a.id,)) == [(F['create']['name'],F['create']['url'],0)]


def test_s02_update_restart_disable(tmp_path):
    path = tmp_path/'registry.db'; reg = ServerRegistry(path)
    a = reg.create(**F['create']); b = reg.create(**F['other'])
    assert asdict(reg.update(a.id,**F['edit'])) == {'id':a.id,**F['edit']}
    reg = ServerRegistry(path)
    assert asdict(reg.get(a.id)) == {'id':a.id,**F['edit']}
    assert reg.update(a.id,enabled=False).enabled is False
    assert reg.update(a.id,enabled=False).enabled is False
    assert [s.name for s in ServerRegistry(path).list(enabled_only=True)] == F['expected']['enabled_after_disable']
    assert reg.get(b.id) == b


def test_s03_invalid_input_no_write(tmp_path):
    path = tmp_path/'registry.db'; reg = ServerRegistry(path)
    a = reg.create(**F['create'])
    for url in F['invalid_urls']:
        with pytest.raises(ValueError): reg.create('invalid',url)
        with pytest.raises(ValueError): reg.update(a.id,url=url)
    for name in ('','  '):
        with pytest.raises(ValueError): reg.create(name,a.url)
        with pytest.raises(ValueError): reg.update(a.id,name=name)
    for enabled in (1,'false'):
        with pytest.raises(ValueError): reg.create('invalid',a.url,enabled=enabled)
        with pytest.raises(ValueError): reg.update(a.id,enabled=enabled)
    assert reg.list() == [a]
    assert reg.create('loopback','http://127.0.0.1:8769/mcp').enabled is False


def test_s04_missing_id(tmp_path):
    reg = ServerRegistry(tmp_path/'registry.db'); a = reg.create(**F['create'])
    for f in (reg.get,reg.update,reg.delete):
        with pytest.raises(KeyError): f('missing')
    assert reg.list() == [a]


def test_s05_fk_cascade_and_isolation(tmp_path):
    path = tmp_path/'registry.db'; reg = ServerRegistry(path); a,b = seed(reg,path)
    with sqlite3.connect(path) as db:
        db.execute('PRAGMA foreign_keys=ON')
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("INSERT INTO connections VALUES('orphan','missing','x','none','fixture')")
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("INSERT INTO tools VALUES('missing','read','{}')")
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("INSERT INTO tools VALUES('c-a','bad','not-json')")
    reg.delete(a.id)
    assert counts(path) == F['expected']['counts_after_cascade']
    assert reg.get(b.id) == b
    assert rows(path,'SELECT id FROM connections') == [('c-b',)]
    assert json.loads(rows(path,'SELECT schema_json FROM tools')[0][0]) == F['tool']['schema']
    assert rows(path,'PRAGMA foreign_key_check') == []
    assert rows(path,'PRAGMA integrity_check') == [('ok',)]


def test_s06_endpoint_edit_with_children(tmp_path):
    path = tmp_path/'registry.db'; reg = ServerRegistry(path); a,b = seed(reg,path)
    with pytest.raises(ValueError): reg.update(a.id,url=F['edit']['url'])
    assert reg.get(a.id) == a
    assert reg.update(a.id,name=F['edit']['name']).name == F['edit']['name']
    assert reg.get(b.id) == b
    assert counts(path) == [2,2,2]


def test_s07_auth_cleanup_boundary(tmp_path):
    path = tmp_path/'registry.db'; reg = ServerRegistry(path); a,b = seed(reg,path,auth='oauth')
    with pytest.raises(RuntimeError): reg.delete(a.id)
    assert counts(path) == [2,2,2]
    assert reg.get(a.id) == a
    reg.delete(b.id)
    assert counts(path) == [1,1,1]


def test_s08_failure_rollback_and_concurrency(tmp_path):
    path = tmp_path/'registry.db'; reg = ServerRegistry(path); a,b = seed(reg,path)
    with sqlite3.connect(path) as db:
        db.execute("CREATE TRIGGER fail_delete BEFORE DELETE ON tools WHEN OLD.connection_id='c-a' BEGIN SELECT RAISE(ABORT,'injected'); END")
    with pytest.raises(sqlite3.IntegrityError): reg.delete(a.id)
    assert counts(path) == F['expected']['counts_after_rollback']
    assert ServerRegistry(path).get(a.id) == a
    with ThreadPoolExecutor(max_workers=2) as ex:
        f1 = ex.submit(reg.update,a.id,name='Concurrent A')
        f2 = ex.submit(reg.update,a.id,enabled=True)
        f1.result(); f2.result()
    assert reg.get(a.id).name == 'Concurrent A' and reg.get(a.id).enabled is True
    assert reg.get(b.id) == b
    assert rows(path,'PRAGMA integrity_check') == [('ok',)]


def test_s09_schema_version_and_secret_exclusion(tmp_path):
    path = tmp_path/'registry.db'; reg = ServerRegistry(path); a=reg.create(**F['create'])
    assert rows(path,"SELECT name FROM sqlite_master WHERE type='table' ORDER BY name") == [(x,) for x in F['expected']['tables']]
    assert rows(path,'PRAGMA user_version') == [(F['expected']['schema_version'],)]
    for table in F['expected']['tables']:
        cols = [r[1] for r in rows(path,f'PRAGMA table_info({table})')]
        assert not any('secret' in c or 'token' in c or 'password' in c for c in cols)
    assert ServerRegistry(path).get(a.id) == a
    with sqlite3.connect(path) as db: db.execute('PRAGMA user_version=99')
    with pytest.raises(RuntimeError): ServerRegistry(path)
    assert rows(path,'PRAGMA user_version') == [(99,)]
    assert counts(path) == [1,0,0]


def test_s10_cli_management_entrypoint(tmp_path,capsys):
    from mcp_gateway.cli import build_parser
    path = tmp_path/'registry.db'
    def call(*args):
        ns = build_parser().parse_args(['server','--db',str(path),*args])
        assert ns.func(ns) == 0
        return json.loads(capsys.readouterr().out)
    a = call('add',F['create']['name'],F['create']['url'])
    assert a == {'id':a['id'],**F['create']}
    assert call('get',a['id']) == a
    assert call('edit',a['id'],'--name','Edited')['name'] == 'Edited'
    assert call('enable',a['id'])['enabled'] is True
    assert len(call('list','--enabled-only')) == 1
    assert call('disable',a['id'])['enabled'] is False
    assert call('list','--enabled-only') == []
    assert call('delete',a['id']) == {'deleted':a['id']}
    assert call('list') == []

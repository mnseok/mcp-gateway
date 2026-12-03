"""Explicit Stage-6 real local CLI/SQLite boundary check; no upstream or real credential access."""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    root = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(prefix='gateway-servers-boundary-') as tmp:
        isolated = Path(tmp); path = isolated/'registry.db'
        env = dict(os.environ, HOME=tmp, XDG_DATA_HOME=str(isolated/'data'), XDG_CONFIG_HOME=str(isolated/'config'),
                   PYTHONPATH=str(root/'src'), PYTHONDONTWRITEBYTECODE='1')
        def run(*args, expected=0):
            p = subprocess.run([sys.executable,'-B','-m','mcp_gateway.cli','server','--db',str(path),*args],
                               env=env,cwd=root,capture_output=True,text=True,timeout=20)
            assert p.returncode == expected, (args[0],p.returncode,p.stderr)
            return json.loads(p.stdout) if expected == 0 else p.stderr
        a = run('add','Alpha','https://alpha.example.invalid/mcp')
        b = run('add','Beta','https://beta.example.invalid/mcp')
        assert a['enabled'] is False and b['enabled'] is False
        assert run('enable',a['id'])['enabled'] is True
        assert run('edit',a['id'],'--name','Alpha revised')['name'] == 'Alpha revised'
        assert run('get',a['id']) == dict(a,name='Alpha revised',enabled=True)
        assert run('list','--enabled-only') == [dict(a,name='Alpha revised',enabled=True)]
        assert run('disable',a['id'])['enabled'] is False
        assert run('list','--enabled-only') == []
        assert 'Expected HTTPS' in run('add','Invalid','https://user:placeholder@alpha.example.invalid/mcp',expected=1)
        with sqlite3.connect(path) as db:
            db.execute('PRAGMA foreign_keys=ON')
            for row,cid in [(a,'alpha-c'),(b,'beta-c')]:
                db.execute('INSERT INTO connections VALUES(?,?,?,?,?)',(cid,row['id'],'Fixture','none','fixture'))
                db.execute('INSERT INTO tools VALUES(?,?,?)',(cid,'sample','{"inputSchema":{"type":"object"}}'))
        assert run('delete',a['id']) == {'deleted':a['id']}
        assert run('list') == [b]
        with sqlite3.connect(f'file:{path}?mode=ro',uri=True) as db:
            assert db.execute('SELECT id FROM servers').fetchall() == [(b['id'],)]
            assert db.execute('SELECT id,server_id FROM connections').fetchall() == [('beta-c',b['id'])]
            assert db.execute('SELECT connection_id,name FROM tools').fetchall() == [('beta-c','sample')]
            assert db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
            assert db.execute('PRAGMA foreign_key_check').fetchall() == []
        assert path.stat().st_mode & 0o077 == 0
        assert not (isolated/'data').exists() and not (isolated/'config').exists()
        print('PASS: independent processes, CRUD/enable/disable, invalid URL, cascade, isolation, readback, integrity/FK, private file mode')
    assert not isolated.exists()
    print('PASS: temporary database and isolated HOME removed')


if __name__ == '__main__':
    main()

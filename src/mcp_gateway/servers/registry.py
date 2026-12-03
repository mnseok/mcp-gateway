"""Server registry (SQLite): server records and their hierarchy. Network and credential operations belong to the connections and runs domains."""
from __future__ import annotations

import ipaddress
import os
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4


@dataclass(frozen=True)
class Server:
    id: str
    name: str
    url: str
    enabled: bool


_SCHEMA = (
    """CREATE TABLE servers (
        id TEXT PRIMARY KEY NOT NULL,
        name TEXT NOT NULL CHECK(length(trim(name)) > 0),
        url TEXT NOT NULL CHECK(length(url) > 0),
        enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0, 1))
    )""",
    """CREATE TABLE connections (
        id TEXT PRIMARY KEY NOT NULL,
        server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
        display_name TEXT NOT NULL CHECK(length(trim(display_name)) > 0),
        auth_method TEXT NOT NULL CHECK(auth_method IN ('none', 'oauth', 'api_key')),
        status TEXT NOT NULL
    )""",
    "CREATE INDEX connections_server_idx ON connections(server_id)",
    """CREATE TABLE tools (
        connection_id TEXT NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
        name TEXT NOT NULL CHECK(length(name) > 0),
        schema_json TEXT NOT NULL CHECK(json_valid(schema_json)),
        PRIMARY KEY (connection_id, name)
    )""",
)


def _name(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Server name must be non-empty text without control characters")
    return value.strip()


def _url(value: str) -> str:
    error = "Expected HTTPS MCP URL (HTTP only for loopback), without embedded credentials, query or fragment"
    if not isinstance(value, str) or not value or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value) or any(c in value for c in ('\\', '?', '#')):
        raise ValueError(error)
    try:
        parsed = urlsplit(value)
        host, port = parsed.hostname, parsed.port
        if not host or parsed.username is not None or parsed.password is not None or port == 0:
            raise ValueError(error)
        if parsed.scheme == 'http':
            try:
                loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                loopback = host == 'localhost'
            if not loopback:
                raise ValueError(error)
        elif parsed.scheme != 'https':
            raise ValueError(error)
    except ValueError:
        raise ValueError(error) from None
    return value


def _enabled(value: bool) -> int:
    if type(value) is not bool:
        raise ValueError("enabled must be a boolean")
    return int(value)


class ServerRegistry:
    """Explicit on-disk SQLite registry. No import of existing service configuration."""

    def __init__(self, path: Path | str):
        self.path = Path(path).resolve()
        # Do not implicitly create directories, import data or touch the live vault.
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        with self._db(write=True) as db:
            version = db.execute('PRAGMA user_version').fetchone()[0]
            if version in (1, 2):
                return
            if version != 0 or db.execute("SELECT 1 FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1").fetchone():
                raise RuntimeError("Unsupported registry database; existing data preserved")
            for ddl in _SCHEMA:
                db.execute(ddl)
            db.execute('PRAGMA user_version=1')

    @contextmanager
    def _db(self, *, write: bool = False):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute('PRAGMA foreign_keys=ON')
            if write:
                db.execute('BEGIN IMMEDIATE')
            yield db
            if write:
                db.commit()
        except BaseException:
            if db.in_transaction:
                db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _server(row: sqlite3.Row) -> Server:
        return Server(row['id'], row['name'], row['url'], bool(row['enabled']))

    @classmethod
    def _get(cls, db: sqlite3.Connection, server_id: str) -> Server:
        row = db.execute('SELECT id,name,url,enabled FROM servers WHERE id=?', (server_id,)).fetchone()
        if row is None:
            raise KeyError('Unknown server ID')
        return cls._server(row)

    def create(self, name: str, url: str, *, enabled: bool = False) -> Server:
        server = Server(uuid4().hex, _name(name), _url(url), bool(_enabled(enabled)))
        with self._db(write=True) as db:
            db.execute('INSERT INTO servers(id,name,url,enabled) VALUES(?,?,?,?)',
                       (server.id, server.name, server.url, int(server.enabled)))
        return server

    def get(self, server_id: str) -> Server:
        with self._db() as db:
            return self._get(db, server_id)

    def list(self, *, enabled_only: bool = False) -> list[Server]:
        _enabled(enabled_only)
        sql = 'SELECT id,name,url,enabled FROM servers'
        if enabled_only:
            sql += ' WHERE enabled=1'
        with self._db() as db:
            return [self._server(row) for row in db.execute(sql + ' ORDER BY name,id')]

    def update(self, server_id: str, *, name: str | None = None, url: str | None = None,
               enabled: bool | None = None) -> Server:
        with self._db(write=True) as db:
            old = self._get(db, server_id)
            new = Server(old.id, old.name if name is None else _name(name),
                         old.url if url is None else _url(url),
                         old.enabled if enabled is None else bool(_enabled(enabled)))
            if new.url != old.url and db.execute('SELECT 1 FROM connections WHERE server_id=? LIMIT 1', (server_id,)).fetchone():
                raise ValueError('Remove existing connections before changing the server URL')
            db.execute('UPDATE servers SET name=?,url=?,enabled=? WHERE id=?',
                       (new.name, new.url, int(new.enabled), server_id))
            return new

    def delete(self, server_id: str) -> None:
        with self._db(write=True) as db:
            self._get(db, server_id)
            # The connections domain coordinates encrypted credential cleanup. Never orphan an authenticated connection's credentials.
            if db.execute("SELECT 1 FROM connections WHERE server_id=? AND auth_method <> 'none' LIMIT 1", (server_id,)).fetchone():
                raise RuntimeError('Authenticated connections require connections-domain credential cleanup before deletion')
            db.execute('DELETE FROM servers WHERE id=?', (server_id,))

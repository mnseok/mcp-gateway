"""Run audit: metadata-only records of upstream tool executions."""
from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path

class RunAudit:
    """Metadata-only registry-runtime audit log."""
    def __init__(self, path, *, clock=None):
        self.path = Path(path).resolve()
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        os.chmod(self.path, 0o600)
        with self._db() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS events (
                timestamp TEXT NOT NULL, tool TEXT NOT NULL, connection_id TEXT NOT NULL,
                success INTEGER NOT NULL CHECK(success IN (0,1)), duration_ms INTEGER NOT NULL
                CHECK(duration_ms >= 0))""")
            db.execute("CREATE INDEX IF NOT EXISTS events_timestamp_idx ON events(timestamp)")
            self._prune(db)

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.path, timeout=5)
        try:
            db.execute("PRAGMA secure_delete=ON")
            with db:
                yield db
        finally:
            db.close()

    def _now(self):
        return self.clock().astimezone(timezone.utc)

    def _prune(self, db):
        db.execute("DELETE FROM events WHERE timestamp < ?",
                   ((self._now()-timedelta(days=30)).isoformat(),))

    def prune(self):
        with self._db() as db:
            self._prune(db)

    def emit(self, *, tool, connection_id, success, duration_ms):
        with self._db() as db:
            self._prune(db)
            db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
                       (self._now().isoformat(),tool,connection_id,int(success),max(0,int(duration_ms))))

    def records(self):
        with self._db() as db:
            self._prune(db)
            return [{"timestamp":ts,"tool":tool,"connection_id":cid,
                     "success":bool(ok),"duration_ms":ms}
                    for ts,tool,cid,ok,ms in db.execute("SELECT * FROM events ORDER BY timestamp,rowid")]

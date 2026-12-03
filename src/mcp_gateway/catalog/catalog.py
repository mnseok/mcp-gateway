"""Stored tool catalog; the catalog does not expose or execute upstream business tools."""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Literal

from fastmcp import FastMCP
from fastmcp.experimental.transforms.code_mode import _render_tools
from fastmcp.server.transforms.search.base import _extract_searchable_text
from fastmcp.server.transforms.search.bm25 import _BM25Index
from fastmcp.tools.base import Tool as SearchTool
from mcp.types import Tool as MCPTool

Detail = Literal["brief", "detailed", "full"]


class CatalogFailure(RuntimeError):
    pass


@dataclass(frozen=True)
class CatalogState:
    has_snapshot: bool
    status: str
    usable: bool


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _descriptor(tool):
    # Preserve all protocol descriptor fields, including metadata and annotations.
    obj = MCPTool.model_validate(tool.model_dump(mode="json", by_alias=True, exclude_none=True))
    if not obj.name or not isinstance(obj.input_schema, dict):
        raise ValueError("Invalid tool descriptor")
    return obj.model_dump(mode="json", by_alias=True, exclude_none=True)


class ToolCatalog:
    def __init__(self, registry):
        self.registry = registry
        with registry._db(write=True) as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version == 1:
                db.execute("""CREATE TABLE catalog_state (
                    connection_id TEXT PRIMARY KEY NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
                    has_snapshot INTEGER NOT NULL CHECK(has_snapshot IN (0,1)),
                    status TEXT NOT NULL CHECK(status IN ('pending','ready','failed')),
                    usable INTEGER NOT NULL CHECK(usable IN (0,1) AND usable <= has_snapshot)
                )""")
                # Prior v1 rows had no completeness/identity evidence. Keep them
                # for inspection; they are not searchable until collected anew.
                db.execute("PRAGMA user_version=2")
            elif version != 2:
                raise RuntimeError("Unsupported catalog schema")

    @staticmethod
    def _require(db, connection_id):
        if not db.execute("SELECT 1 FROM connections WHERE id=?", (connection_id,)).fetchone():
            raise KeyError("Unknown connection ID")

    def state(self, connection_id):
        with self.registry._db() as db:
            self._require(db, connection_id)
            row = db.execute("SELECT has_snapshot,status,usable FROM catalog_state WHERE connection_id=?",
                             (connection_id,)).fetchone()
            return CatalogState(bool(row[0]),row[1],bool(row[2])) if row else CatalogState(False,"pending",False)

    def tools(self, connection_id):
        with self.registry._db() as db:
            self._require(db, connection_id)
            return [json.loads(r[0]) for r in db.execute(
                "SELECT schema_json FROM tools WHERE connection_id=? ORDER BY name",(connection_id,))]

    def invalidate(self, connection_id):
        with self.registry._db(write=True) as db:
            self._require(db, connection_id)
            db.execute("""INSERT INTO catalog_state VALUES(?,0,'pending',0)
                ON CONFLICT(connection_id) DO UPDATE SET status='pending',usable=0""",(connection_id,))

    def failed(self, connection_id):
        with self.registry._db(write=True) as db:
            self._require(db, connection_id)
            db.execute("""INSERT INTO catalog_state VALUES(?,0,'failed',0)
                ON CONFLICT(connection_id) DO UPDATE SET status='failed'""",(connection_id,))

    async def collect(self, connection_id, client):
        try:
            # Reuse SDK protocol requests, but require the terminal page:
            # SDK list_tools() stops on a repeated cursor and returns partial data.
            from fastmcp.client.mixins.tools import AUTO_PAGINATION_MAX_PAGES
            encoded = {}
            cursor = None
            seen = set()
            for _ in range(AUTO_PAGINATION_MAX_PAGES):
                page = await client.list_tools_mcp(cursor=cursor, cache_mode="bypass")
                for tool in page.tools:
                    desc = _descriptor(tool)
                    if desc["name"] in encoded:
                        raise ValueError("Duplicate tool name in one connection")
                    encoded[desc["name"]] = _canonical(desc)
                cursor = page.next_cursor
                if cursor is None:
                    break
                if not cursor or cursor in seen:
                    raise ValueError("Invalid or repeated pagination cursor")
                seen.add(cursor)
            else:
                raise ValueError("Catalog pagination did not complete")
            with self.registry._db(write=True) as db:
                self._require(db,connection_id)
                db.execute("DELETE FROM tools WHERE connection_id=?",(connection_id,))
                db.executemany("INSERT INTO tools(connection_id,name,schema_json) VALUES(?,?,?)",
                               [(connection_id,name,schema) for name,schema in encoded.items()])
                db.execute("""INSERT INTO catalog_state VALUES(?,1,'ready',1)
                    ON CONFLICT(connection_id) DO UPDATE SET has_snapshot=1,status='ready',usable=1""",
                           (connection_id,))
        except Exception as exc:
            self.failed(connection_id)
            raise CatalogFailure("Tool catalog refresh failed") from exc
        return self.state(connection_id)

    def execution_descriptor(self, connection_id, name):
        """Exact stored target, never an upstream discovery request."""
        with self.registry._db() as db:
            row=db.execute("""SELECT t.schema_json FROM tools t
                JOIN connections c ON c.id=t.connection_id
                JOIN servers s ON s.id=c.server_id
                JOIN catalog_state cs ON cs.connection_id=c.id
                WHERE c.id=? AND t.name=? AND s.enabled=1
                AND c.status='connected' AND cs.usable=1""",(connection_id,name)).fetchone()
            if row is None:
                raise KeyError("Unavailable execution target")
            return json.loads(row[0])

    def _groups(self, server_id):
        with self.registry._db() as db:
            if server_id is not None:
                self.registry._get(db,server_id)
            sql = """SELECT s.id AS server_id,s.name AS server_name,c.id AS connection_id,
                      c.display_name,t.schema_json
                     FROM tools t JOIN connections c ON c.id=t.connection_id
                     JOIN servers s ON s.id=c.server_id
                     JOIN catalog_state cs ON cs.connection_id=c.id
                     WHERE s.enabled=1 AND c.status='connected' AND cs.usable=1"""
            args = ()
            if server_id is not None:
                sql += " AND s.id=?"
                args = (server_id,)
            groups = {}
            for row in db.execute(sql+" ORDER BY s.id,t.name,t.schema_json,c.id",args):
                descriptor=json.loads(row["schema_json"])
                key=(row["server_id"],_canonical(descriptor))
                group=groups.setdefault(key,{"server_id":row["server_id"],"server_name":row["server_name"],
                                              "tool":descriptor,"connections":[]})
                group["connections"].append({"id":row["connection_id"],"name":row["display_name"]})
            return list(groups.values())

    async def search(self, query: str, *, server_id: str | None=None, detail: Detail="brief",
                     limit: int | None=12) -> str:
        if not isinstance(query,str) or detail not in ("brief","detailed","full"):
            raise ValueError("Invalid search query or detail")
        if limit is not None and type(limit) is not int:
            raise ValueError("Invalid search limit")
        groups=self._groups(server_id)
        # Reuse exactly the pinned SDK index + searchable text + renderer.
        # Index by position: same tool name can have different descriptors.
        searchable=[SearchTool(name=g["tool"]["name"],description=g["tool"].get("description"),
                               parameters=g["tool"]["inputSchema"],output_schema=g["tool"].get("outputSchema"))
                    for g in groups]
        index=_BM25Index()
        index.build([_extract_searchable_text(t) for t in searchable])
        hits=index.query(query,len(groups) if limit is None else max(0,limit))
        if detail=="full":
            return json.dumps([groups[i] for i in hits],ensure_ascii=False,indent=2)
        if not hits:
            return _render_tools([],detail)
        blocks=[]
        for i in hits:
            g=groups[i]
            # JSON-quoted names/IDs keep explicit routing metadata unambiguous.
            routing=json.dumps({"server_id":g["server_id"],"server_name":g["server_name"],
                                "connections":g["connections"]},ensure_ascii=False)
            blocks.append(_render_tools([searchable[i]],detail)+"\n"+routing)
        return "\n\n".join(blocks)


def build_search_gateway(registry):
    """Isolated new Search surface; Run integration belongs to the runs domain."""
    catalog=ToolCatalog(registry)
    gateway=FastMCP("local-mcp-gateway-search")

    @gateway.tool
    async def search(query: str, server_id: str | None=None, detail: Detail="brief",
                     limit: int | None=12) -> str:
        """Find stored tools by relevance and available Connections; optionally scope to a Server."""
        try:
            return await catalog.search(query,server_id=server_id,detail=detail,limit=limit)
        except KeyError:
            raise ValueError("Unknown server ID") from None

    return gateway

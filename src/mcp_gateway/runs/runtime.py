"""Registry-backed CodeMode runtime, with per-call observed outcomes."""
from __future__ import annotations

import asyncio
import json
import time
from contextlib import asynccontextmanager
from typing import Any

from fastmcp import FastMCP
from fastmcp.experimental.transforms.code_mode import CodeMode, MontySandboxProvider
from fastmcp.tools.base import Tool, ToolResult
from mcp.types import CallToolRequest, CallToolRequestParams, CallToolResult, ListToolsResult, Tool as MCPTool, TextContent
from mcp.shared.exceptions import MCPError
from jsonschema.validators import validator_for
from referencing import Registry
from pydantic_monty import MontyRuntimeError

from mcp_gateway.catalog.catalog import ToolCatalog, Detail
from mcp_gateway.connections.model import ConnectionBusy, ConnectionFailure, ReconnectRequired
from mcp_gateway.connections.transport import _HeaderAuth
from mcp_gateway.connections.oauth import ConnectionOAuth
from mcp_gateway.infra.results import result_size

MAX_CALLS=12
WALL_TIMEOUT=20
LIMITS={"max_feed_duration_secs":8,"max_memory":64_000_000}
MAX_RESULT_BYTES=512*1024


class RunStopped(RuntimeError):
    pass


class WireObservation:
    """One business request per session; no automatic replay, even by SDK."""
    def __init__(self):
        self.attempted=False
        self.response_status=None
        self.secrets=set()

    @staticmethod
    def is_call(request):
        try:
            body=json.loads(request.content)
        except Exception:
            raise ConnectionFailure("Unrecognized SDK request body") from None
        return isinstance(body,dict) and body.get("method")=="tools/call"

    def remember(self, value):
        if isinstance(value,str) and value:
            self.secrets.add(value)
            if value.lower().startswith("bearer "):
                self.secrets.add(value[7:])

    def auth_secrets(self, auth):
        if isinstance(auth,_HeaderAuth):
            self.remember(auth._value)
        elif isinstance(auth,ConnectionOAuth):
            ctx=auth.context
            if ctx.current_tokens:
                self.remember(ctx.current_tokens.access_token)
                self.remember(ctx.current_tokens.refresh_token)
            if ctx.client_info:
                self.remember(ctx.client_info.client_secret)

    def request(self, request):
        self.remember(request.headers.get("Authorization"))
        if not self.is_call(request):
            return
        if self.attempted:
            raise ConnectionFailure("Business call replay blocked")
        self.attempted=True
        self.remember(request.headers.get("Authorization"))

    def observe(self, response):
        if response.request.method=="POST" and self.is_call(response.request):
            self.response_status=response.status_code

    def contains_secret(self, value):
        # Reject exact known credential echoes anywhere in result data.
        if isinstance(value,str):
            return any(secret in value for secret in self.secrets)
        if isinstance(value,dict):
            return any(self.contains_secret(k) or self.contains_secret(v) for k,v in value.items())
        if isinstance(value,(list,tuple)):
            return any(self.contains_secret(v) for v in value)
        return False


def _validate(schema, value):
    cls=validator_for(schema)
    cls.check_schema(schema)
    # No external schema retrieval; only references in supplied documents.
    cls(schema,registry=Registry()).validate(value)


def _result_value(result):
    if result.structured_content is not None:
        return result.structured_content
    if any(not isinstance(x,TextContent) for x in result.content):
        raise RunStopped("UNSUPPORTED_RESULT")
    return "\n".join(x.text for x in result.content)


class RunEngine:
    def __init__(self, manager, audit):
        self.manager,self.audit=manager,audit
        self.catalog=ToolCatalog(manager.registry)
        self.max_calls=MAX_CALLS
        self.wall_timeout=WALL_TIMEOUT
        self.sandbox=MontySandboxProvider(limits=LIMITS.copy())

    async def run(self, code):
        calls=[]
        failure=None
        dispatched=0
        lock=asyncio.Lock()
        all_secrets=set()

        async def call_tool(connection_id, name, arguments):
            nonlocal dispatched,failure
            async with lock:
                # Never echo arbitrary user-provided names/IDs (may contain secrets).
                entry={"index":len(calls)+1,"status":"NOT_EXECUTED"}
                calls.append(entry)
                if failure is not None:
                    raise RunStopped("Previous call failed")
                if dispatched>=self.max_calls:
                    failure="CALL_LIMIT"
                    raise RunStopped(failure)
                if not isinstance(connection_id,str) or not isinstance(name,str) or not isinstance(arguments,dict):
                    failure="INVALID_TARGET_OR_ARGUMENTS"
                    raise RunStopped(failure)
                try:
                    desc=self.catalog.execution_descriptor(connection_id,name)
                    entry.update(connection_id=connection_id,tool=name)
                    _validate(desc["inputSchema"],arguments)
                except Exception:
                    failure="INVALID_TARGET_OR_ARGUMENTS"
                    raise RunStopped(failure) from None
                wire=WireObservation()
                started=time.monotonic()
                audit_ready=False
                try:
                    self.audit.prune()
                    audit_ready=True
                    async with self.manager.session(connection_id,wire=wire) as client:
                        # Validate again after the connection lifecycle lock was acquired.
                        current=self.catalog.execution_descriptor(connection_id,name)
                        if current!=desc:
                            raise RunStopped("CATALOG_CHANGED")
                        wire.auth_secrets(client.transport.auth)
                        # Seed SDK per-tool schema/header state from the stored descriptor.
                        client.session._absorb_tool_listing(ListToolsResult(
                            tools=[MCPTool.model_validate(desc)]),complete=False)
                        # One raw SDK request, no SDK input-required driver or automatic tools/list.
                        request=CallToolRequest(params=CallToolRequestParams(name=name,arguments=arguments))
                        dispatched+=1
                        result=await client.session.send_request(request,CallToolResult)
                        wire.auth_secrets(client.transport.auth)
                        if result.result_type!="complete":
                            entry["status"]="UNKNOWN"
                            raise RunStopped("INCOMPLETE_RESULT")
                        if result.is_error:
                            entry["status"]="FAILED"
                            # Error bodies have the same size and credential safeguards as
                            # successful results; they are returned to the caller, never audited.
                            if result_size(result)>MAX_RESULT_BYTES:
                                raise RunStopped("RESULT_LIMIT")
                            if wire.contains_secret(result.model_dump(mode="json")):
                                raise RunStopped("CREDENTIAL_ECHO_BLOCKED")
                            entry["detail"]=_result_value(result)
                            raise RunStopped("UPSTREAM_FAILED")
                        entry["status"]="SUCCESS"
                        if result_size(result)>MAX_RESULT_BYTES:
                            raise RunStopped("RESULT_LIMIT")
                        if wire.contains_secret(result.model_dump(mode="json")):
                            raise RunStopped("CREDENTIAL_ECHO_BLOCKED")
                        if desc.get("outputSchema") is not None:
                            try:
                                _validate(desc["outputSchema"],result.structured_content)
                            except Exception:
                                raise RunStopped("OUTPUT_SCHEMA_ERROR") from None
                        value=_result_value(result)
                    return value
                except asyncio.CancelledError:
                    if entry["status"]=="NOT_EXECUTED" and wire.attempted:
                        entry["status"]="UNKNOWN"
                    raise
                except Exception as exc:
                    if entry["status"]=="NOT_EXECUTED" and wire.attempted:
                        # Explicit rejection / protocol error versus ambiguous transport loss.
                        explicit=wire.response_status in (400,401,403,404,405,422)
                        if isinstance(exc,MCPError) and wire.response_status==200 and exc.code in (-32600,-32601,-32602):
                            explicit=True
                        entry["status"]="FAILED" if explicit else "UNKNOWN"
                    if not audit_ready:
                        failure="AUDIT_FAILURE"
                    elif isinstance(exc,RunStopped):
                        failure=str(exc)
                    elif isinstance(exc,ReconnectRequired):
                        failure="AUTHENTICATION_FAILED"
                    elif isinstance(exc,ConnectionBusy):
                        failure="CONNECTION_BUSY"
                    else:
                        failure="CALL_FAILED" if wire.attempted else "CALL_NOT_EXECUTED"
                    raise RunStopped(failure) from None
                finally:
                    all_secrets.update(wire.secrets)
                    if audit_ready:
                        try:
                            self.audit.emit(tool=name,connection_id=connection_id,
                                            success=entry["status"]=="SUCCESS",
                                            duration_ms=int((time.monotonic()-started)*1000))
                        except Exception:
                            failure="AUDIT_FAILURE"

        try:
            result=await asyncio.wait_for(self.sandbox.run(code,external_functions={"call_tool":call_tool}),
                                          timeout=self.wall_timeout)
            if failure is None:
                # Do not expose credentials even if a code path reconstructs a known echo.
                check=WireObservation();check.secrets=all_secrets
                if check.contains_secret(result):
                    failure="CREDENTIAL_ECHO_BLOCKED"
                else:
                    # Reject unserializable/nonfinite output without leaking diagnostics.
                    json.dumps(result,allow_nan=False)
                    return {"result":result}
        except TimeoutError:
            failure="WALL_TIMEOUT"
        except MontyRuntimeError as exc:
            if failure is None:
                inner=exc.exception()
                if isinstance(inner,MemoryError) and str(inner).startswith("memory limit exceeded:"):
                    failure="MEMORY_LIMIT"
                elif isinstance(inner,TimeoutError) and str(inner).startswith("feed time limit exceeded:"):
                    failure="FEED_TIMEOUT"
                else:
                    failure="SANDBOX_ERROR"
        except Exception:
            failure=failure or "SANDBOX_ERROR"
        # A later credential refresh may reveal a secret already present in an
        # earlier error body. Do not return any details if that happens.
        check=WireObservation(); check.secrets=all_secrets
        if check.contains_secret(calls):
            for entry in calls:
                entry.pop("detail",None)
            failure="CREDENTIAL_ECHO_BLOCKED"
        return {"error":failure or "SANDBOX_ERROR","calls":calls}


class RegistryCodeMode(CodeMode):
    """Reuse CodeMode discovery/execution surface, replace routing callback only."""
    def __init__(self, engine):
        self.engine=engine
        def discovery(_):
            async def search(query: str,server_id: str|None=None,detail: Detail="brief",
                             limit: int|None=12)->str:
                """Search stored tool descriptors and available Connection IDs."""
                try:
                    return await engine.catalog.search(query,server_id=server_id,detail=detail,limit=limit)
                except KeyError:
                    raise ValueError("Unknown server ID") from None
            return Tool.from_function(fn=search,name="search")
        super().__init__(sandbox_provider=engine.sandbox,discovery_tools=[discovery],
                         execute_tool_name="run",max_tool_calls=MAX_CALLS,
                         wall_clock_timeout_secs=WALL_TIMEOUT)

    def _make_execute_tool(self):
        async def execute(code: str) -> Any:
            """Run isolated Python; await call_tool(connection_id, name, arguments). Return only needed data."""
            result=await self.engine.run(code)
            if "error" in result:
                return ToolResult(content=[TextContent(type="text",text=json.dumps(result))],
                                  structured_content=result,is_error=True)
            return result
        return Tool.from_function(fn=execute,name="run",
            description="Execute a Monty program with await call_tool(connection_id, name, arguments). Use IDs from search. Return only the needed result. On failure, the response contains an error code and calls with execution statuses; an upstream tool error may include its details in the failed call's detail field. CONNECTION_BUSY means the call was not executed because the connection was busy. No retry or rollback.")


def build_runtime_gateway(manager,audit, *, auth=None):
    engine=RunEngine(manager,audit)

    @asynccontextmanager
    async def lifespan(_server):
        audit.prune()

        async def expire():
            while True:
                await asyncio.sleep(3600)
                try:
                    audit.prune()
                except Exception:
                    # No raw diagnostic or credential; next Run checks audit
                    # availability again before dispatch.
                    pass

        cleanup=asyncio.create_task(expire())
        try:
            yield {}
        finally:
            cleanup.cancel()
            await asyncio.gather(cleanup,return_exceptions=True)

    return FastMCP("local-mcp-gateway-runtime",transforms=[RegistryCodeMode(engine)],
                   lifespan=lifespan,mask_error_details=True,auth=auth)

"""Connection records, domain errors and shared connection setting keys."""
from __future__ import annotations

import logging
from dataclasses import dataclass
import httpx2
from fastmcp.client.auth import OAuth
from mcp.client.auth import OAuthFlowError

_logger = logging.getLogger("mcp_gateway.connections")

_SETTINGS = "connection-settings"

_AUTH = "auth"

_METADATA = "oauth-binding"

def _credential_store_failed(operation, exc):
    # Never log exception text here: SDK/store errors can contain OAuth data.
    _logger.error("Encrypted credential storage failed during %s (%s)",
                  operation, type(exc).__name__)

@dataclass(frozen=True)
class Connection:
    id: str
    server_id: str
    display_name: str
    auth_method: str
    status: str

class ConnectionFailure(RuntimeError):
    """Sanitized connection error; never includes upstream exception bodies."""

class ConnectionBusy(ConnectionFailure):
    """The connection lifecycle lock could not be acquired in time."""

class ReconnectRequired(ConnectionFailure):
    pass

def _auth_error(exc):
    seen = set()
    pending = [exc]
    while pending:
        e = pending.pop()
        if e is None or id(e) in seen:
            continue
        seen.add(id(e))
        if isinstance(e, (ReconnectRequired, OAuthFlowError)):
            return True
        if isinstance(e, httpx2.HTTPStatusError) and e.response.status_code in (401, 403):
            return True
        pending.extend(getattr(e, "exceptions", ()))
        pending.extend((getattr(e, "__cause__", None), getattr(e, "__context__", None)))
    return False

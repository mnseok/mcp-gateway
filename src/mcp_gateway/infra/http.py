"""Generic HTTP origin validation shared by inbound and admin apps."""
from __future__ import annotations

from urllib.parse import urlsplit


def validate_origin(value):
    if not isinstance(value,str) or any(c.isspace() or ord(c)<32 or ord(c)==127 for c in value):
        raise ValueError("Explicit HTTPS origin required")
    p=urlsplit(value)
    if (p.scheme!="https" or not p.hostname or p.username is not None or p.password is not None
            or p.path or p.query or p.fragment or p.port==0 or any(c in value for c in ("\\","?","#"))
            or p.netloc!=p.netloc.lower()):
        raise ValueError("Explicit HTTPS origin required")
    return p

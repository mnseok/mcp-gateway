"""Load OAuth resource-server settings from a private JSON file.

The file must be owned by the current user, not a symlink, and mode 0600.
Validation of issuer, origin and owner subject is delegated to inbound.build_auth_provider.
"""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from mcp_gateway.access.inbound import OAuthSettings, build_auth_provider


class AuthConfigError(ValueError):
    pass


def load_oauth_settings(path: Path | str) -> OAuthSettings:
    path = Path(path)
    if path.is_symlink() or not path.exists():
        raise AuthConfigError(f"Auth config must be a regular file: {path}")
    info = path.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise AuthConfigError(f"Auth config must be owned by the current user with mode 0600: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AuthConfigError(f"Auth config is not valid JSON: {path}") from exc
    missing = [key for key in ("issuer", "public_origin", "owner_sub") if not data.get(key)]
    if missing:
        raise AuthConfigError(f"Auth config is missing: {', '.join(missing)}")
    settings = OAuthSettings(issuer=data["issuer"], public_origin=data["public_origin"],
                             owner_sub=data["owner_sub"], jwks_uri=data.get("jwks_uri"))
    build_auth_provider(settings)  # fail closed on bad issuer, origin or owner subject
    return settings

# Backward compatibility for existing callers.
load_auth0_settings = load_oauth_settings

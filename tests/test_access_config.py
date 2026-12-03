import json
import os

import pytest

from mcp_gateway.access.config import AuthConfigError, load_auth0_settings, load_oauth_settings
from mcp_gateway.access.inbound import Auth0Settings, OAuthSettings, build_auth_provider

GOOD = {
    "issuer": "https://issuer.example.invalid/",
    "public_origin": "https://gateway.example.invalid",
    "owner_sub": "google-oauth2|1234567890",
}


def write(path, data, mode=0o600):
    path.write_text(json.dumps(data))
    os.chmod(path, mode)
    return path


def test_valid_auth_config_loads(tmp_path):
    settings = load_auth0_settings(write(tmp_path / "launch.json", GOOD))
    assert settings.issuer == GOOD["issuer"]
    assert settings.public_origin == GOOD["public_origin"]
    assert settings.owner_sub == GOOD["owner_sub"]
    assert Auth0Settings is OAuthSettings
    assert load_oauth_settings is load_auth0_settings


def test_custom_issuer_jwks_and_unsafe_locations(tmp_path):
    data = dict(GOOD, jwks_uri="https://issuer.example.invalid/keys/jwks.json")
    settings = load_oauth_settings(write(tmp_path / "launch.json", data))
    assert build_auth_provider(settings).token_verifier.jwks_uri == data["jwks_uri"]
    for uri in ("http://issuer.example.invalid/keys", "https://other.example.invalid/keys",
                "https://issuer.example.invalid/keys?token=x", "https://issuer.example.invalid/keys#fragment"):
        with pytest.raises(ValueError, match="JWKS URI"):
            load_oauth_settings(write(tmp_path / "launch.json", dict(GOOD, jwks_uri=uri)))


def test_world_readable_auth_config_is_refused(tmp_path):
    with pytest.raises(AuthConfigError, match="mode 0600"):
        load_auth0_settings(write(tmp_path / "launch.json", GOOD, mode=0o644))


def test_missing_owner_is_refused(tmp_path):
    data = dict(GOOD)
    del data["owner_sub"]
    with pytest.raises(AuthConfigError, match="owner_sub"):
        load_auth0_settings(write(tmp_path / "launch.json", data))


def test_service_account_owner_is_refused(tmp_path):
    data = dict(GOOD, owner_sub="client-id@clients")
    with pytest.raises(ValueError, match="human owner"):
        load_auth0_settings(write(tmp_path / "launch.json", data))


def test_symlinked_auth_config_is_refused(tmp_path):
    target = write(tmp_path / "real.json", GOOD)
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(AuthConfigError, match="regular file"):
        load_auth0_settings(link)

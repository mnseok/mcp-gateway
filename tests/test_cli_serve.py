import asyncio

import pytest

from fastmcp import Client

from mcp_gateway.cli import DATA_DIR, build_parser, build_registry_gateway


def test_serve_defaults_to_registry_backed_gateway(tmp_path):
    args = build_parser().parse_args(["serve"])
    assert args.db == DATA_DIR / "registry.db"
    assert args.audit_db == DATA_DIR / "run-audit.db"


def test_serve_defaults_to_stdio_and_loopback_port():
    args = build_parser().parse_args(["serve"])
    assert args.transport == "stdio"
    assert args.port == 8768
    assert args.host == "127.0.0.1"


def test_http_serve_requires_auth_config():
    from mcp_gateway.cli import cmd_serve
    args = build_parser().parse_args(["serve", "--transport", "streamable-http"])
    with pytest.raises(SystemExit, match="--auth-config"):
        cmd_serve(args)


def test_http_serve_refuses_non_loopback_host(tmp_path):
    from mcp_gateway.cli import cmd_serve
    args = build_parser().parse_args(["serve", "--transport", "streamable-http", "--host", "0.0.0.0",
                                      "--auth-config", str(tmp_path / "x.json")])
    with pytest.raises(SystemExit, match="loopback"):
        cmd_serve(args)


def test_serve_accepts_explicit_database_paths(tmp_path):
    args = build_parser().parse_args(["serve", "--db", str(tmp_path / "r.db"), "--audit-db", str(tmp_path / "a.db")])
    assert args.db == tmp_path / "r.db"
    assert args.audit_db == tmp_path / "a.db"


def test_registry_gateway_exposes_only_search_and_run(tmp_path):
    gateway = build_registry_gateway(tmp_path / "data" / "registry.db", tmp_path / "data" / "run-audit.db")

    async def names():
        async with Client(gateway) as client:
            return {tool.name for tool in await client.list_tools()}

    assert asyncio.run(names()) == {"search", "run"}
    assert (tmp_path / "data" / "registry.db").exists()
    assert (tmp_path / "data" / "run-audit.db").exists()


def test_serve_accepts_state_dir(tmp_path):
    state = tmp_path / "state"
    args = build_parser().parse_args(["serve", "--state-dir", str(state)])
    assert args.state_dir == state

    gateway = build_registry_gateway(
        state / "registry.db",
        state / "audit.db",
        credential_root=state / "credentials",
    )

    async def names():
        async with Client(gateway) as client:
            return {tool.name for tool in await client.list_tools()}

    assert asyncio.run(names()) == {"search", "run"}
    assert (state / "registry.db").exists()
    assert (state / "audit.db").exists()

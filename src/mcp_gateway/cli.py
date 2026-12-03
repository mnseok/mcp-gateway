from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from mcp_gateway.infra.vault import MASTER_KEY_NAME, WindowsCredentialStore, secure_umask


def cmd_vault(args) -> int:
    store = WindowsCredentialStore()
    if args.action == "init":
        created = store.init_master_key()
        print("Created a random Fernet master key in Windows Credential Manager." if created else "Master key already exists; left unchanged.")
        return 0
    print("Master key present." if store.exists(MASTER_KEY_NAME) else "Master key not initialized.")
    return 0


def cmd_secret(args) -> int:
    store = WindowsCredentialStore()
    if args.action == "set":
        value = getpass.getpass(f"Value for {args.name} (input hidden): ")
        confirm = getpass.getpass("Confirm value: ")
        if not value or value != confirm:
            raise SystemExit("Values were empty or did not match; nothing stored.")
        store.set(args.name, value)
        print(f"Stored {args.name} in Windows Credential Manager.")
    elif args.action == "delete":
        print(f"Deleted {args.name}." if store.delete(args.name) else f"{args.name} was not present.")
    else:
        names = ["github.client_id", "github.client_secret", "google.client_id", "google.client_secret"]
        for name in names:
            print(f"{name}: {'present' if store.exists(name) else 'not set'}")
    return 0


DATA_DIR = Path.home() / ".local" / "share" / "local-mcp-gateway"


def build_registry_gateway(db: Path, audit_db: Path, *, credential_root: Path | None = None):
    """Search/Run over the SQLite registry: stored catalog, Connections and run audit."""
    from mcp_gateway.connections.manager import ConnectionManager
    from mcp_gateway.runs.audit import RunAudit
    from mcp_gateway.runs.runtime import build_runtime_gateway
    from mcp_gateway.servers.registry import ServerRegistry

    for path in (db, audit_db):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    registry = ServerRegistry(db)
    return build_runtime_gateway(ConnectionManager(registry, credential_root=credential_root), RunAudit(audit_db))


RUNTIME_STATE_DIR = DATA_DIR / "registry-runtime"  # same layout as the launcher's state_dir


def build_oauth_public_app(auth_config: Path, state_dir: Path):
    """Streamable HTTP resource server using an external OAuth issuer."""
    from mcp_gateway.access.config import load_oauth_settings
    from mcp_gateway.access.inbound import build_public_app
    from mcp_gateway.connections.manager import ConnectionManager
    from mcp_gateway.runs.audit import RunAudit
    from mcp_gateway.servers.registry import ServerRegistry

    settings = load_oauth_settings(auth_config)
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    registry = ServerRegistry(state_dir / "registry.db")
    manager = ConnectionManager(registry, credential_root=state_dir / "credentials")
    return build_public_app(manager, RunAudit(state_dir / "audit.db"), settings)


def cmd_serve(args) -> int:
    secure_umask()
    if args.transport == "stdio":
        if args.state_dir is not None:
            server = build_registry_gateway(
                args.state_dir / "registry.db",
                args.state_dir / "audit.db",
                credential_root=args.state_dir / "credentials",
            )
        else:
            server = build_registry_gateway(args.db, args.audit_db)
        server.run(transport="stdio")  # the parent MCP host process is the trust boundary
        return 0
    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        raise SystemExit("HTTP mode binds loopback only; the tunnel/tailnet proxy is the public path")
    if args.auth_config is None:
        raise SystemExit("HTTP mode requires --auth-config (OAuth settings file)")
    import uvicorn

    try:
        app = build_oauth_public_app(args.auth_config, args.state_dir or RUNTIME_STATE_DIR)
    except ValueError as exc:
        raise SystemExit(str(exc))
    uvicorn.run(app, host=args.host, port=args.port, proxy_headers=False, access_log=False, log_level="warning")
    return 0


def cmd_registry(args) -> int:
    from dataclasses import asdict
    from mcp_gateway.servers.registry import ServerRegistry

    try:
        registry = ServerRegistry(args.db)
        action = args.action
        if action == "add":
            result = asdict(registry.create(args.name, args.url))
        elif action == "list":
            result = [asdict(server) for server in registry.list(enabled_only=args.enabled_only)]
        elif action == "get":
            result = asdict(registry.get(args.server_id))
        elif action == "edit":
            result = asdict(registry.update(args.server_id, name=args.name, url=args.url))
        elif action in {"enable", "disable"}:
            result = asdict(registry.update(args.server_id, enabled=action == "enable"))
        elif action == "delete":
            from mcp_gateway.connections.manager import ConnectionManager
            ConnectionManager(registry).delete_server(args.server_id)
            result = {"deleted": args.server_id}
        else:
            raise ValueError("Unknown registry action")
    except (ValueError, KeyError, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mcp-gateway", description="Local, fail-closed FastMCP gateway")
    sub = parser.add_subparsers(dest="command", required=True)
    vault = sub.add_parser("vault", help="Manage the Windows Credential Manager-backed encryption key")
    vault.add_argument("action", choices=["init", "status"]); vault.set_defaults(func=cmd_vault)
    secret = sub.add_parser("secret", help="Store OAuth client credentials without writing them to files")
    secret.add_argument("action", choices=["set", "delete", "list"]); secret.add_argument("name", nargs="?"); secret.set_defaults(func=cmd_secret)
    serve = sub.add_parser("serve", help="Run the gateway: stdio for a local host, or Streamable HTTP with OAuth")
    serve.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    serve.add_argument("--host", default="127.0.0.1"); serve.add_argument("--port", type=int, default=8768)
    serve.add_argument("--auth-config", type=Path, default=None,
                       help="OAuth settings JSON (issuer, public_origin, owner_sub; mode 0600); required for streamable-http")
    serve.add_argument("--state-dir", type=Path, default=None,
                       help="State directory (registry.db, audit.db, credentials/); default in HTTP mode is registry-runtime")
    serve.add_argument("--db", type=Path, default=DATA_DIR / "registry.db", help="stdio mode: server registry database")
    serve.add_argument("--audit-db", type=Path, default=DATA_DIR / "run-audit.db", help="stdio mode: run audit database")
    serve.set_defaults(func=cmd_serve)
    registry = sub.add_parser("server", help="Manage SQLite server registrations (no upstream calls)")
    registry.add_argument("--db", type=Path, required=True, help="Explicit registry database path")
    actions = registry.add_subparsers(dest="action", required=True)
    add = actions.add_parser("add"); add.add_argument("name"); add.add_argument("url")
    listing = actions.add_parser("list"); listing.add_argument("--enabled-only", action="store_true")
    for action in ("get", "enable", "disable", "delete"):
        actions.add_parser(action).add_argument("server_id")
    edit = actions.add_parser("edit"); edit.add_argument("server_id")
    edit.add_argument("--name"); edit.add_argument("--url")
    registry.set_defaults(func=cmd_registry)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    if args.command == "secret" and args.action != "list" and not args.name:
        raise SystemExit("secret set/delete requires a secret name")
    try:
        raise SystemExit(args.func(args))
    except KeyboardInterrupt:
        raise SystemExit(130)


if __name__ == "__main__":
    main()

# Local MCP Gateway

A FastMCP gateway that exposes `search` and `run`, discovers tools from registered MCP servers, and executes calls in a Monty sandbox. Servers and connections are managed through the admin interface.

## Runtime

Python 3.12, FastMCP 4.2.6 and the dependencies pinned in `uv.lock`.

```bash
./scripts/mcp-gateway serve [--state-dir PATH]
PYTHONPATH=src uv run --locked pytest -q
```

Stdio is intended for a local MCP host. `serve --transport streamable-http --auth-config <json>` starts the OAuth-protected runtime on loopback; expose it only through the configured tunnel or tailnet proxy. Copy [the example](examples/oauth-settings.example.json) to a private file, replace its values, and set mode 0600. Existing Auth0 configuration remains supported.

The external issuer must use an HTTPS origin ending in `/`, provide RS256-signed access tokens with audience `<public_origin>/mcp`, scope `gateway:execute`, a finite expiration, and the configured human `owner_sub`. The optional `jwks_uri` must be on that issuer origin; if omitted, `issuer + .well-known/jwks.json` is used. The gateway validates tokens and advertises the issuer; it does not implement an authorization server. A new provider must also support the OAuth discovery and client authorization flows needed by the MCP client. Provider compatibility must be tested end-to-end.

See [architecture](docs/architecture.md), [operator runbook](docs/operator-runbook.md), and [security model](docs/security-model.md).

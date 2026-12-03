# Architecture

The gateway is organised by **domain** (what a piece of code is about) and split into **layers** (how far it may reach). Import direction is enforced by `tests/test_layering.py`; a violation fails the test suite.

## Layers

| Layer | Packages | May import | Role |
|---|---|---|---|
| 0 infrastructure | `infra` | nothing in the gateway | Credential store (`infra.vault`), generic HTTPS origin check (`infra.http`), MCP result size accounting (`infra.results`). |
| 1 domains | `servers`, `catalog`, `connections`, `runs` | lower domains and `infra` (see table below) | Business rules and their persistence. |
| 2 interfaces | `admin`, `access`, `cli` | domains and `infra` | HTTP management app, inbound access boundary, command-line entrypoint. `cli` is the composition root and may import anything. |

Allowed domain edges:

```
servers      -> infra
catalog      -> servers, infra
connections  -> servers, catalog, infra
runs         -> servers, catalog, connections, infra
admin        -> servers, connections, catalog, infra
access       -> runs, admin, servers, connections, catalog, infra
cli          -> everything
```

The admin app does not import `access`: the private Serve identity check is injected by `access` (`build_admin_app(..., identity_check=...)`), and admin fails closed when Serve mode has no check.

## Package map

| Path | Domain | Contents |
|---|---|---|
| `servers/registry.py` | servers | `ServerRegistry`: SQLite Server records, connection and tool rows, FK cascade rules. |
| `catalog/catalog.py` | catalog | `ToolCatalog`: stored upstream tool snapshots; `build_search_gateway` exposes the Search surface. |
| `connections/model.py` | connections | `Connection` record, `ConnectionFailure`, `ReconnectRequired`, setting keys, credential-error mapping. |
| `connections/transport.py` | connections | Outbound HTTP client, SDK log hygiene, secure auth-endpoint checks, auth status capture, header auth. |
| `connections/oauth.py` | connections | Upstream OAuth: settings validation, split token storage, `ConnectionOAuth`. |
| `connections/manager.py` | connections | `ConnectionManager`: connection lifecycle, reconnect, deletion and credential cleanup. |
| `runs/runtime.py` | runs | `RunEngine` and `build_runtime_gateway`: Monty CodeMode execution over the catalog with per-call limits. |
| `runs/audit.py` | runs | `RunAudit`: metadata-only run records. |
| `access/inbound.py` | access | OAuth resource server, owner JWT verification, public boundary, private Serve app. |
| `admin/app.py`, `admin/assets/` | admin | Local management API and static UI. |
| `cli.py` | interface | `argparse` entrypoint: `serve` (registry gateway), `server` (registry CRUD), and vault management. |

## Current wiring

- `cli serve` builds the registry-backed Search/Run gateway (`runs.runtime.build_runtime_gateway` over `ConnectionManager(ServerRegistry)` and `RunAudit`). Defaults: `~/.local/share/local-mcp-gateway/registry.db` and `run-audit.db`, overridable with `--db` and `--audit-db`. Both parent directories are created with mode 0700.
- `cli serve` (stdio, default): for a local MCP host. The parent process is the trust boundary.
- The operator launcher (`~/.config/gateway-launch-prep/launch.py`, outside this repo) applies the approval gate and `runtime`/`admin` invariants. Its `runtime` role then execs the CLI below, so there is one runtime implementation.
- `cli serve --transport streamable-http --auth-config <json>`: the public runtime. Loopback only, OAuth bearer checks via `access.inbound.build_public_app`, settings from `access.config.load_oauth_settings` (mode 0600). State: `--state-dir` (default `~/.local/share/local-mcp-gateway/registry-runtime`, same layout as the launcher). Expose it only through the tunnel/tailnet proxy.
- The admin app and the access apps (OAuth public boundary, private Serve app) are exercised by tests and boundary scripts but are not started by `cli serve`.
- `cli registry ...` and `cli server ...` operate on the registry domain directly.

## Mapping from old stage IDs

Earlier work was tracked as stages I-01 to I-06. The code and tests now use domain names. Decision-log references (DEC-LOG-*) live outside this repository, so this table is the bridge.

| Old stage | Domain | Code | Tests |
|---|---|---|---|
| I-01 | servers | `servers/registry.py` | `tests/test_servers.py`, `tests/boundary/servers_boundary.py` |
| I-02 | connections | `connections/` | `tests/test_connections.py`, `tests/boundary/connections_boundary.py` |
| I-03 | catalog | `catalog/catalog.py` | `tests/test_catalog.py`, `tests/boundary/catalog_boundary.py` |
| I-04 | runs | `runs/` | `tests/test_runs.py`, `tests/boundary/runs_boundary.py`, `tests/boundary/runs_oauth_boundary.py` |
| I-05 | admin | `admin/` | `tests/test_admin.py`, `tests/boundary/admin_boundary.py` (+ `admin_browser.cjs`) |
| I-06 | access | `access/inbound.py`, `infra/http.py` | `tests/test_access.py`, `tests/boundary/access_boundary.py` |


## Tests

```bash
PYTHONPATH=src uv run --locked pytest -q
```

- `tests/test_*.py`: unit and integration tests, one file per domain, plus `test_layering.py` (import rules), `test_cli_serve.py` (serve wiring).
- `tests/boundary/*.py`: scripts that start real isolated processes, listeners or SQLite databases and assert independent readback. Run each directly with `PYTHONPATH=src`. `mcp_fixture.py` holds the shared synthetic upstream and is imported by the other boundary scripts.
- `tests/boundary/serve_boundary.py`: starts `cli serve` over real stdio in an isolated HOME and checks tools, a Monty run, and database permissions.
- `tests/boundary/serve_auth_boundary.py`: starts `cli serve --transport streamable-http` with synthetic Auth0 settings and checks metadata, 401 without a token, and 403 for a wrong Host.
- `tests/boundary/admin_browser.cjs`: Chromium/Playwright step driven by `admin_boundary.py`. It needs `ADMIN_E2E_PLAYWRIGHT` (path to the Playwright module) and `ADMIN_E2E_CHROMIUM` (browser executable). Without them the admin boundary fails at this step.

## Rules for adding code

1. Put new behaviour in the domain it belongs to; if none fits, add a domain package and a rule in `tests/test_layering.py` `ALLOWED`.
2. Do not import upward (interfaces into domains is fine; domains into interfaces is not).
3. Infrastructure must not know about domains. Shared helpers that two domains need belong in `infra/`.
4. Keep stage IDs out of code and tests. Name things by what they do.

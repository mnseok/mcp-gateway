# Operator runbook

Manage servers and connections through the private admin interface. Register the server URL, add a connection, complete any required authentication, collect its tool catalog, and enable the server. OAuth authorization is initiated explicitly from the admin interface.

The encryption key is stored in Windows Credential Manager. Do not delete `LocalMcpGateway:vault.master_key` while encrypted connection credentials exist. Check its status with:

```bash
./scripts/mcp-gateway vault status
```

Run a local stdio gateway with `./scripts/mcp-gateway serve`. The public runtime uses `serve --transport streamable-http --auth-config <json>` on loopback, behind the configured proxy. The private admin and runtime services are managed separately by the local launcher.

## Deploy

Push the reviewed commit to the remote `deploy` branch, then run `./scripts/deploy` from this checkout. The script fetches that branch, refuses a downgrade or divergent history, creates a separate release and virtual environment, runs the test suite, then switches the `current` symlink and restarts the runtime and admin services. If restart or port checks fail, it switches back to the previous release. It does not modify the registry, credentials, launcher configuration, or Tailscale service.

The user systemd drop-ins point to `~/.local/share/mcp-gateway-deploy/current`; the launcher and its Auth0 settings remain under `~/.config/gateway-launch-prep`. Release snapshots and virtual environments are under `~/.local/share/mcp-gateway-deploy/releases`. The initial release was bootstrapped from the already running commit; `--bootstrap` is only for an installation without an existing `current` link. Deployments are initiated manually; pushing the branch alone does not deploy.

Search finds enabled servers' collected tools by tool metadata. A run may execute upstream write tools; check the provider's tool descriptions and permissions before invoking them. On failure, inspect the error and per-call status before deciding whether a retry is safe.

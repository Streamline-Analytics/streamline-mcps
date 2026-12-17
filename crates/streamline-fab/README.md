# streamline-fab

**Pure-Rust Microsoft Fabric CLI & native MCP Server** — built to **100% command & item-type parity** with [`microsoft/fabric-cli` `v1.9.0`](https://github.com/microsoft/fabric-cli/releases/tag/v1.9.0), with sub-10ms cold start, zero Python/pipx runtime dependencies, parallel async OneLake/workspace operations, and a built-in JSON-RPC 2.0 MCP server.

## Why `streamline-fab`?

| Capability | Python `ms-fabric-cli` | `streamline-fab` (Pure Rust) |
|---|---|---|
| Cold-start latency | ~500ms–1.5s | **<10ms** |
| Runtime dependencies | Python 3.10+, pipx, MSAL, azure-identity | **Single static binary** |
| Fabric `v1.9.0` item types | 51 | **51 / 51 (100%)** |
| Fabric `v1.9.0` command groups | 11 | **11 / 11 (100%)** |
| Windows SSO & `az.cmd` support | Python subprocess | Native `rundll32` + `az.cmd` + `CREATE_NO_WINDOW` |
| Parallel OneLake `cp -r` / `find` / `export -a` | Sequential | **8-way async (`tokio`)** |
| Native MCP Server for AI agents | No | **Built-in (`streamline-fab mcp`)** |
| Automated upstream release alerts | N/A | **Daily GitHub Actions watcher + parity diff** |

## Install

```bash
cargo install --path crates/streamline-fab
# Optional drop-in alias:
alias fab=streamline-fab
```

## Quick Start

```bash
# Authenticate (interactive Entra PKCE SSO, Azure CLI, SPN, or Managed Identity)
streamline-fab auth login
streamline-fab auth login --azure-cli
streamline-fab auth status

# Explore workspaces, items, folders, and OneLake
streamline-fab ls /
streamline-fab ls /Analytics.Workspace -l -a
streamline-fab ls /Analytics.Workspace/Lakehouse1.Lakehouse/Files

# Export / import PBIP, TMDL, Notebooks, Pipelines
streamline-fab export /Analytics.Workspace/Sales.SemanticModel -o ./exports --format TMDL
streamline-fab import /Analytics.Workspace/Sales.SemanticModel -i ./exports/Sales.SemanticModel -f
streamline-fab bulk-export /Analytics.Workspace -o ./backup --recursive

# Run notebooks, pipelines, or refresh a Semantic Model
streamline-fab job run /Analytics.Workspace/ETL.DataPipeline
streamline-fab job run /Analytics.Workspace/Sales.SemanticModel

# Parallel OneLake file copy & Delta table inspection
streamline-fab cp ./local_data /Analytics.Workspace/LH.Lakehouse/Files/landing -r
streamline-fab table schema /Analytics.Workspace/LH.Lakehouse/Tables/orders

# Interactive REPL shell (run with no arguments)
streamline-fab
```

## Native MCP Server (`streamline-fab mcp`)

Add to Cursor, Claude Desktop, Claude Code, or Antigravity:

```json
{
  "mcpServers": {
    "streamline-fab": {
      "command": "streamline-fab",
      "args": ["mcp"]
    }
  }
}
```

## Automated Upstream Parity Tracking

- Synced upstream tag is pinned in `.github/upstream-fab-version.json`.
- `.github/workflows/upstream-watch.yml` runs daily at **08:00 AEST**, checks `microsoft/fabric-cli/releases/latest`, runs `scripts/check-upstream-parity.py` against the new tag, and opens an assigned GitHub Issue with the exact parser/command/item-type diff whenever Microsoft publishes a new release.

## License

MIT

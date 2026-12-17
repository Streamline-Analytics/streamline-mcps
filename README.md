# streamline-mcps

Fast, lean, pure-Rust Model Context Protocol (MCP) servers and CLIs built for low token overhead, native speed, and strict security guardrails.

Replacing heavy Node.js / Python / `mcp-remote` wrappers cuts ~20,000+ schema tokens per prompt, eliminates cold-start latency, and runs in ~6–12 MB RAM per server.

## Crates

### 1. `jira-mcp` — Jira Cloud REST API v3 + Agile v1
Native Rust MCP server & CLI talking directly to Jira Cloud's latest endpoints (`/rest/api/3/search/jql`, issues, comments, atomic transitions, worklogs, and `/rest/agile/1.0/` sprints) with a built-in bidirectional Markdown ↔ Atlassian Document Format (ADF) converter.

* **10 direct tools (~1,350 tokens total):** `whoami`, `search`, `get_issue` (description + comments + transitions in one call), `create_issue`, `edit_issue`, `comment`, `transition` (by status name), `worklog`, `sprints`, `manage_sprint`.
* **Auth:** Reads `ATLASSIAN_EMAIL`, `ATLASSIAN_API_TOKEN`, `JIRA_BASE_URL` (optional `ATLASSIAN_TOKEN_EXPIRES`) from environment variables, `JIRA_ENV_FILE` (default `~/.config/jira-mcp/jira.env`), or macOS Keychain (`jira-mcp set-token --email you@example.com --url https://your-site.atlassian.net --expires YYYY-MM-DD`).

### 2. `outlook-mcp` — Microsoft Graph v1.0 Mail & Teams
Native Rust MCP server using OAuth 2.0 Authorization Code + PKCE with automatic silent token refresh stored in macOS Keychain (via stdin `security -i`, never exposing tokens on CLI `argv`).

* **7 lean tools (~830 tokens total):** `list_mail_messages`, `get_mail_message`, `send_mail`, `update_mail_message`, `create_reply_all_draft` (preserves thread + CC recipients), `list_chats`, `list_chat_messages`.
* **Setup:** Register a single-tenant Entra ID Public Client app with redirect URI `http://localhost` and delegated permissions `Mail.ReadWrite Mail.Read Mail.Send Chat.Read Chat.ReadBasic User.Read offline_access openid profile`. Set `MS365_MCP_TENANT_ID` and `MS365_MCP_CLIENT_ID`, then run `outlook-mcp login` once.

### 3. `pbi-qa` — Power BI Desktop Canvas QA (Zero Playwright)
Standalone cross-platform Power BI Desktop visual QA tool speaking raw WebView2 Chrome DevTools Protocol (CDP, `127.0.0.1:9222`). Replaces `playwright-core` (~50 MB) and hardcoded sleeps with ~15ms direct WebSocket calls.

* **Pure Windows:** Single ~2 MB `pbi-qa.exe` (x64 & ARM64) or zero-dependency Node 22/24 fallback (`crates/pbi-qa/pbi-qa-cdp.mjs`).
* **Modes:** CLI (`pbi-qa pages | sweep | digest | matrix | slicers | set-slicer | fire-bookmark | cross-filter | hover | screenshot | reopen | close | launch`) and native stdio MCP (`pbi-qa mcp`).
* See [`crates/pbi-qa/README.md`](./crates/pbi-qa/README.md) for Windows setup and Defender ASR signing notes.

### 4. `pbi-vm-mcp` — macOS ↔ Windows VM Power BI Modeling + Canvas QA Bridge
Single-binary Rust stdio client + persistent `0600` Unix-socket daemon (`~/.cache/pbi-vm-mcp/pbi-vm-mcp.sock`) bridging macOS MCP clients over SSH to Microsoft's `powerbi-modeling-mcp.exe` and `pbi-qa` on a Windows VM.

* **Features:** SSH keepalive (`ServerAliveInterval=30`), 600s timeouts for `RefreshWithXMLA` / `Execute` / `Import` / `Export`, DAX base64 blob-to-text decoding, server-side tool allowlisting, schema description compaction, and built-in `canvas_qa` tool (including `reopen` and direct PNG screenshots to `~/.cache/pbi-qa/` with zero `scp`).
* **Configuration:** Set `PBI_VM_SSH_HOST` (default `pbi-vm`, matching your `~/.ssh/config` host alias), optional `PBI_QA_OUTPUT_DIR`, and `PBI_VM_QA_BACKEND=node|rust`.

### 5. `streamline-fab` — Microsoft Fabric CLI & MCP Server (100% `microsoft/fabric-cli` `v1.9.0` Parity)
Pure-Rust replacement for Python `ms-fabric-cli` (`fab`) with **51/51** Fabric item types, **47/47** commands across all **11** command groups (`auth`, `config`, `ls/cd/pwd/exists/get/set/mkdir/rm/cp/mv/ln/export/bulk-export/import/deploy/open/start/stop/assign/unassign`, `job`, `acl`, `label`, `table`, `api`, `desc`, `find`), interactive REPL, 8-way parallel async OneLake/workspace ops, and a native stdio MCP server (`streamline-fab mcp`).

* **Sub-10ms cold start** vs ~500ms–1.5s for Python `fab` — zero Python/pipx/MSAL runtime dependencies.
* **Cross-platform auth:** Entra PKCE browser SSO (`rundll32` on Windows, `open` on macOS, `xdg-open` on Linux), Azure CLI (`az.cmd` + `CREATE_NO_WINDOW`), Service Principal, Managed Identity, and OS Keychain caching.
* **Automated upstream sync:** Daily GitHub Actions watcher (`.github/workflows/upstream-watch.yml` + `scripts/check-upstream-parity.py`) alerts via assigned GitHub Issue whenever Microsoft publishes a new `microsoft/fabric-cli` release.
* **Built-in Fabric IQ proxy (`streamline-fab fabriciq-mcp`) & Pipeline DAG linter (`streamline-fab dag-validate`).**
* See [`crates/streamline-fab/README.md`](./crates/streamline-fab/README.md) for full usage and MCP configuration.

### 6. `vercel-mcp` — Lean Vercel REST MCP Server
Direct pure-Rust client to `https://api.vercel.com` replacing heavy `npx mcp-remote https://mcp.vercel.com` + Python wrappers (~212 tools → **10 lean tools**, ~1,100 tokens: `list_teams`, `list_projects`, `get_project`, `list_deployments`, `get_deployment`, `get_deployment_events`, `get_runtime_logs`, `list_project_domains`, `list_env_vars` [metadata-only], `redeploy`). Reads `VERCEL_TOKEN`, OS Keychain (`vercel-mcp set-token`), or Vercel CLI `auth.json`.

### 7. `azure-mcp` — Lean Azure Resource Manager MCP Server
Replaces heavy `npx -y @azure/mcp@latest` (~150+ tools) with **11 focused tools** (~1,200 tokens: subscriptions, resource groups, resources, storage accounts, Key Vaults & secret metadata, Web Apps, Container Apps, SQL/Postgres servers, Fabric capacities, and raw ARM requests) reusing `streamline-fab-core`'s Entra/`az.cmd` auth (honoring `AZURE_CONFIG_DIR`).

### 8. `aws-mcp-proxy` — Pure-Rust AWS SigV4 stdio ↔ HTTPS MCP Proxy
Drop-in replacement for Python `uvx mcp-proxy-for-aws` with <5ms startup, strict `.api.aws`/`.amazonaws.com` HTTPS allowlisting, full AWS Signature V4 signing (env vars or `aws configure export-credentials`), and `--skip-auth` support.

### 9. `web-fetch` — SSRF-Safe HTML-to-Markdown Fetcher & MCP Server
Pure-Rust replacement for Python `trafilatura` — strips scripts/nav/chrome, extracts clean Markdown or plain text, blocks private/loopback/link-local/CGNAT IPs after DNS resolution, and runs as both CLI (`web-fetch <url>`) and stdio MCP (`web-fetch mcp`).

## Build & Install

```bash
cargo test --workspace
cargo build --release

# Install macOS binaries
for bin in jira-mcp outlook-mcp pbi-vm-mcp pbi-qa streamline-fab vercel-mcp azure-mcp aws-mcp-proxy web-fetch; do
  rm -f ~/.local/bin/$bin
  cp target/release/$bin ~/.local/bin/$bin
done
```

### Cross-compiling `pbi-qa.exe` for Windows (from macOS with `cargo-xwin`)

```bash
cargo xwin build --release -p pbi-qa --target x86_64-pc-windows-msvc
cargo xwin build --release -p pbi-qa --target aarch64-pc-windows-msvc
```

## License

MIT — see [LICENSE](./LICENSE).

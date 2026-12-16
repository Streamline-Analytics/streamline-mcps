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

## Build & Install

```bash
cargo test
cargo build --release

# Install macOS binaries
for bin in jira-mcp outlook-mcp pbi-vm-mcp pbi-qa; do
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

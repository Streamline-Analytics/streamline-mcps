# pbi-qa — Standalone Power BI Desktop Canvas QA (Zero Playwright)

Ultra-lightweight Power BI Desktop visual QA over WebView2 Chrome DevTools Protocol (CDP, `127.0.0.1:9222`). Replaces `playwright-core` (~50 MB) and hardcoded connection sleeps with raw CDP WebSockets (~15ms per command).

Two zero-bloat options for **pure Windows** users (no Mac, no SSH tunnel):

## Option A: Pure-Rust single binary (`pbi-qa.exe`)
Zero dependencies (no Node.js, no Playwright, no PowerShell launcher). Built for Windows x64 (`x86_64-pc-windows-msvc`, ~2.1 MB) and Windows ARM64 (`aarch64-pc-windows-msvc`, ~1.9 MB).

> **Enterprise Windows / Defender ASR note:** On machines enforcing Microsoft Defender ASR rule `01443614-CD74-433A-B99E-2ECDC07BFC25` (*Block executable files unless they meet prevalence/age/trusted criteria*), sign `pbi-qa.exe` with Azure Artifact Signing before distributing, or use Option B below.

```powershell
# Launch Desktop with CDP enabled
pbi-qa.exe launch "C:\path\Report.pbip"

# CLI usage (prints JSON)
pbi-qa.exe pages
pbi-qa.exe sweep
pbi-qa.exe goto "Overview"
pbi-qa.exe matrix
pbi-qa.exe set-slicer "2024"
pbi-qa.exe screenshot page.png

# Or run directly as a native stdio MCP server (exposes `canvas_qa`)
pbi-qa.exe mcp
```

## Option B: Zero-dependency Node 22/24 script (`pbi-qa-cdp.mjs`, ~10 KB)
Uses only Node's built-in `fetch` and `WebSocket` — **no `npm install`, no `playwright-core`, no `NODE_PATH`**. Runs under signed `node.exe` so it passes enterprise Defender ASR out of the box.

```powershell
node pbi-qa-cdp.mjs pages
node pbi-qa-cdp.mjs sweep
node pbi-qa-cdp.mjs matrix
node pbi-qa-cdp.mjs mcp   # stdio MCP server
```

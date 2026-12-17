//! Lean pure-Rust Vercel REST MCP server & CLI (`vercel-mcp`).
//!
//! Replaces `npx -y mcp-remote https://mcp.vercel.com` + Python filter scripts with
//! direct HTTPS calls to `https://api.vercel.com` and 10 focused tools (~1,100 tokens).

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use mcp_common::{ToolDef, ToolResult};
use reqwest::{Client, Method};
use serde_json::{json, Value};
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

const VERCEL_API_BASE: &str = "https://api.vercel.com";
const KEYRING_SERVICE: &str = "streamline-vercel-mcp";
const KEYRING_ACCOUNT: &str = "api-token";

#[derive(Parser)]
#[command(name = "vercel-mcp", version, about = "Pure-Rust lean Vercel MCP server")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Store a Vercel API token in the OS Keychain (reads token from stdin)
    SetToken,
    /// Run the stdio JSON-RPC 2.0 MCP server (default when invoked with no subcommand)
    Mcp,
}

struct VercelClient {
    http: Client,
    token: String,
    default_team_id: Option<String>,
}

impl VercelClient {
    fn from_env_or_store() -> Result<Self> {
        let token = load_vercel_token()?;
        let default_team_id = std::env::var("VERCEL_TEAM_ID")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let http = Client::builder()
            .user_agent(format!("streamline-vercel-mcp/{}", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()?;
        Ok(Self {
            http,
            token,
            default_team_id,
        })
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        team_id: Option<&str>,
        query: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<Value> {
        let mut u = url::Url::parse(&format!(
            "{}/{}",
            VERCEL_API_BASE,
            path.trim_start_matches('/')
        ))?;
        if u.host_str() != Some("api.vercel.com") {
            bail!("Refusing non-Vercel API URL");
        }
        let eff_team = team_id.or(self.default_team_id.as_deref());
        if let Some(tid) = eff_team {
            if !tid.is_empty() {
                u.query_pairs_mut().append_pair("teamId", tid);
            }
        }
        for (k, v) in query {
            u.query_pairs_mut().append_pair(k, v);
        }

        let mut req = self.http.request(method, u).bearer_auth(&self.token);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        if status >= 400 {
            let preview: String = text.chars().take(500).collect();
            bail!("Vercel API HTTP {}: {}", status, preview);
        }
        if text.trim().is_empty() {
            return Ok(json!({"ok": true}));
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }
}

fn load_vercel_token() -> Result<String> {
    if let Ok(tok) = std::env::var("VERCEL_TOKEN") {
        let t = tok.trim();
        if !t.is_empty() {
            return Ok(t.to_string());
        }
    }
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT) {
        if let Ok(tok) = entry.get_password() {
            let t = tok.trim();
            if !t.is_empty() {
                return Ok(t.to_string());
            }
        }
    }
    // Fallback: official Vercel CLI auth.json on macOS/Linux/Windows
    let mut candidates = Vec::new();
    if let Some(data_dir) = dirs::data_dir() {
        candidates.push(data_dir.join("com.vercel.cli").join("auth.json"));
    }
    if let Some(cfg_dir) = dirs::config_dir() {
        candidates.push(cfg_dir.join("com.vercel.cli").join("auth.json"));
    }
    if let Some(home) = dirs::home_dir() {
        candidates.push(home.join(".local/share/com.vercel.cli/auth.json"));
    }
    for path in candidates {
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(tok) = v.get("token").and_then(|s| s.as_str()).filter(|s| !s.is_empty()) {
                    return Ok(tok.to_string());
                }
            }
        }
    }
    bail!("No Vercel token found. Set VERCEL_TOKEN, run `vercel login`, or run `vercel-mcp set-token`.")
}

fn encode_seg(s: &str) -> Result<String> {
    let t = s.trim();
    if t.is_empty() || t == "." || t == ".." || t.contains('/') || t.contains('\\') || t.contains("..") {
        bail!("Invalid identifier '{}'", s);
    }
    let mut out = String::with_capacity(t.len());
    for b in t.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    Ok(out)
}

fn redact_env_entry(e: &Value) -> Value {
    json!({
        "id": e.get("id"),
        "key": e.get("key"),
        "type": e.get("type"),
        "target": e.get("target"),
        "gitBranch": e.get("gitBranch"),
        "updatedAt": e.get("updatedAt")
    })
}

fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef::new(
            "list_teams",
            "List Vercel teams the authenticated user belongs to.",
            json!({"type": "object", "properties": {}}),
        ),
        ToolDef::new(
            "list_projects",
            "List Vercel projects (optionally filtered by search or team_id).",
            json!({
                "type": "object",
                "properties": {
                    "team_id": {"type": "string"},
                    "search": {"type": "string"},
                    "limit": {"type": "integer", "default": 20}
                }
            }),
        ),
        ToolDef::new(
            "get_project",
            "Get details for a Vercel project by name or ID.",
            json!({
                "type": "object",
                "required": ["project"],
                "properties": {
                    "project": {"type": "string"},
                    "team_id": {"type": "string"}
                }
            }),
        ),
        ToolDef::new(
            "list_deployments",
            "List recent Vercel deployments for a project or team.",
            json!({
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "team_id": {"type": "string"},
                    "state": {"type": "string", "description": "Optional filter: READY, ERROR, BUILDING, QUEUED, CANCELED"},
                    "target": {"type": "string", "description": "Optional filter: production or preview"},
                    "limit": {"type": "integer", "default": 15}
                }
            }),
        ),
        ToolDef::new(
            "get_deployment",
            "Get metadata and status of a specific deployment by ID or URL.",
            json!({
                "type": "object",
                "required": ["deployment_id"],
                "properties": {
                    "deployment_id": {"type": "string"},
                    "team_id": {"type": "string"}
                }
            }),
        ),
        ToolDef::new(
            "get_deployment_events",
            "Fetch build logs / deployment events for a deployment ID.",
            json!({
                "type": "object",
                "required": ["deployment_id"],
                "properties": {
                    "deployment_id": {"type": "string"},
                    "team_id": {"type": "string"},
                    "limit": {"type": "integer", "default": 100}
                }
            }),
        ),
        ToolDef::new(
            "get_runtime_logs",
            "Fetch recent runtime logs for a project deployment.",
            json!({
                "type": "object",
                "required": ["project_id", "deployment_id"],
                "properties": {
                    "project_id": {"type": "string"},
                    "deployment_id": {"type": "string"},
                    "team_id": {"type": "string"}
                }
            }),
        ),
        ToolDef::new(
            "list_project_domains",
            "List domains attached to a Vercel project.",
            json!({
                "type": "object",
                "required": ["project"],
                "properties": {
                    "project": {"type": "string"},
                    "team_id": {"type": "string"}
                }
            }),
        ),
        ToolDef::new(
            "list_env_vars",
            "List environment variable keys and targets (values redacted unless decrypt=false metadata) for a Vercel project.",
            json!({
                "type": "object",
                "required": ["project"],
                "properties": {
                    "project": {"type": "string"},
                    "team_id": {"type": "string"}
                }
            }),
        ),
        ToolDef::new(
            "redeploy",
            "Trigger a redeployment of an existing deployment ID.",
            json!({
                "type": "object",
                "required": ["deployment_id", "name"],
                "properties": {
                    "deployment_id": {"type": "string"},
                    "name": {"type": "string", "description": "Project name"},
                    "target": {"type": "string", "description": "production or preview"},
                    "team_id": {"type": "string"}
                }
            }),
        ),
    ]
}

async fn handle_tool(client: &VercelClient, name: &str, args: &Value) -> ToolResult {
    let opt_str = |k: &str| args.get(k).and_then(|v| v.as_str());
    let team_id = opt_str("team_id");

    let res: Result<Value> = match name {
        "list_teams" => client.call(Method::GET, "v2/teams", None, &[], None).await,
        "list_projects" => {
            let mut q = vec![(
                "limit",
                args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20).to_string(),
            )];
            if let Some(s) = opt_str("search") {
                q.push(("search", s.to_string()));
            }
            client.call(Method::GET, "v9/projects", team_id, &q, None).await
        }
        "get_project" => match opt_str("project").map(encode_seg) {
            Some(Ok(p)) => client
                .call(Method::GET, &format!("v9/projects/{p}"), team_id, &[], None)
                .await
                .map(|mut proj| {
                    // Strip env var values so plaintext secrets never leak into LLM context
                    if let Some(envs) = proj.get_mut("env").and_then(|v| v.as_array_mut()) {
                        for e in envs.iter_mut() {
                            *e = redact_env_entry(e);
                        }
                    }
                    proj
                }),
            Some(Err(e)) => Err(e),
            None => Err(anyhow::anyhow!("Missing required parameter 'project'")),
        },
        "list_deployments" => {
            let mut q = vec![(
                "limit",
                args.get("limit").and_then(|v| v.as_u64()).unwrap_or(15).to_string(),
            )];
            if let Some(p) = opt_str("project_id") {
                q.push(("projectId", p.to_string()));
            }
            if let Some(st) = opt_str("state") {
                q.push(("state", st.to_string()));
            }
            if let Some(t) = opt_str("target") {
                q.push(("target", t.to_string()));
            }
            client.call(Method::GET, "v6/deployments", team_id, &q, None).await
        }
        "get_deployment" => match opt_str("deployment_id").map(encode_seg) {
            Some(Ok(id)) => {
                client
                    .call(Method::GET, &format!("v13/deployments/{id}"), team_id, &[], None)
                    .await
            }
            Some(Err(e)) => Err(e),
            None => Err(anyhow::anyhow!("Missing required parameter 'deployment_id'")),
        },
        "get_deployment_events" => match opt_str("deployment_id").map(encode_seg) {
            Some(Ok(id)) => {
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(100)
                    .to_string();
                client
                    .call(
                        Method::GET,
                        &format!("v3/deployments/{id}/events"),
                        team_id,
                        &[("limit", limit)],
                        None,
                    )
                    .await
            }
            Some(Err(e)) => Err(e),
            None => Err(anyhow::anyhow!("Missing required parameter 'deployment_id'")),
        },
        "get_runtime_logs" => match (
            opt_str("project_id").map(encode_seg),
            opt_str("deployment_id").map(encode_seg),
        ) {
            (Some(Ok(p)), Some(Ok(d))) => {
                client
                    .call(
                        Method::GET,
                        &format!("v1/projects/{p}/deployments/{d}/runtime-logs"),
                        team_id,
                        &[],
                        None,
                    )
                    .await
            }
            (Some(Err(e)), _) | (_, Some(Err(e))) => Err(e),
            _ => Err(anyhow::anyhow!("Missing required 'project_id' and 'deployment_id'")),
        },
        "list_project_domains" => match opt_str("project").map(encode_seg) {
            Some(Ok(p)) => {
                client
                    .call(Method::GET, &format!("v9/projects/{p}/domains"), team_id, &[], None)
                    .await
            }
            Some(Err(e)) => Err(e),
            None => Err(anyhow::anyhow!("Missing required parameter 'project'")),
        },
        "list_env_vars" => match opt_str("project").map(encode_seg) {
            Some(Ok(p)) => {
                // Always request non-decrypted metadata only and fail-closed on unexpected shapes
                client
                    .call(
                        Method::GET,
                        &format!("v9/projects/{p}/env"),
                        team_id,
                        &[("decrypt", "false".to_string())],
                        None,
                    )
                    .await
                    .map(|raw| {
                        let arr = raw
                            .get("envs")
                            .and_then(|v| v.as_array())
                            .or_else(|| raw.as_array());
                        let list: Vec<Value> = arr
                            .map(|a| a.iter().map(redact_env_entry).collect())
                            .unwrap_or_default();
                        json!({"envs": list})
                    })
            }
            Some(Err(e)) => Err(e),
            None => Err(anyhow::anyhow!("Missing required parameter 'project'")),
        },
        "redeploy" => match (opt_str("deployment_id"), opt_str("name")) {
            (Some(dep), Some(proj_name)) => {
                let mut body = json!({
                    "name": proj_name,
                    "deploymentId": dep
                });
                if let Some(t) = opt_str("target") {
                    body["target"] = json!(t);
                }
                client
                    .call(Method::POST, "v13/deployments", team_id, &[], Some(body))
                    .await
            }
            _ => Err(anyhow::anyhow!("Missing required 'deployment_id' and 'name'")),
        },
        other => Err(anyhow::anyhow!("Unknown tool '{other}'")),
    };

    match res {
        Ok(v) => ToolResult::json(&v),
        Err(e) => ToolResult::error(e.to_string()),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Some(Cmd::SetToken) => {
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            let tok = buf.trim();
            if tok.is_empty() {
                bail!("No token provided on stdin.");
            }
            let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT)?;
            entry.set_password(tok)?;
            eprintln!("Stored Vercel token in OS Keychain.");
            Ok(())
        }
        None | Some(Cmd::Mcp) => {
            let client = Arc::new(VercelClient::from_env_or_store()?);
            let tool_list = tools();
            mcp_common::run_stdio_server(
                "vercel-mcp",
                env!("CARGO_PKG_VERSION"),
                tool_list,
                move |name, args| {
                    let c = Arc::clone(&client);
                    async move { handle_tool(&c, &name, &args).await }
                },
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_seg_rejects_traversal() {
        assert!(encode_seg("my-project").is_ok());
        assert!(encode_seg("../secret").is_err());
        assert!(encode_seg("a/b").is_err());
    }
}

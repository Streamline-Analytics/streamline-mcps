//! Pure-Rust lean Azure Resource Manager MCP server (`azure-mcp`).
//!
//! Replaces heavy `npx -y @azure/mcp@latest` (~150+ tools) with 11 focused tools (~1,200 tokens)
//! reusing `streamline-fab-core`'s cross-platform Entra ID / `az.cmd` authentication (honoring `AZURE_CONFIG_DIR`).

use anyhow::{bail, Result};
use clap::Parser;
use mcp_common::{ToolDef, ToolResult};
use reqwest::Method;
use serde_json::{json, Value};
use std::sync::Arc;
use streamline_fab_core::auth::{Audience, AuthManager};
use streamline_fab_core::client::FabricClient;
use streamline_fab_core::config::FabConfig;

#[derive(Parser)]
#[command(name = "azure-mcp", version, about = "Pure-Rust lean Azure ARM MCP server")]
struct Cli {
    /// Allow non-GET mutating calls on `arm_request` (disabled by default for safety)
    #[arg(long)]
    allow_writes: bool,
}

const FORBIDDEN_SECRET_ACTIONS: &[&str] = &[
    "/listkeys",
    "/listsecrets",
    "/listadminkeys",
    "/listaccountsas",
    "/listservicesas",
    "/listcredentials",
    "/config/appsettings/list",
    "/config/connectionstrings/list",
];

fn validate_ident(val: &str, label: &str) -> Result<String> {
    let t = val.trim();
    if t.is_empty()
        || !t
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        || t.contains("..")
    {
        bail!("Invalid {} '{}'", label, val);
    }
    Ok(t.to_string())
}

fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef::new(
            "list_subscriptions",
            "List accessible Azure subscriptions.",
            json!({"type": "object", "properties": {}}),
        ),
        ToolDef::new(
            "list_resource_groups",
            "List resource groups in an Azure subscription.",
            json!({
                "type": "object",
                "required": ["subscription_id"],
                "properties": {"subscription_id": {"type": "string"}}
            }),
        ),
        ToolDef::new(
            "list_resources",
            "List Azure resources in a subscription or specific resource group.",
            json!({
                "type": "object",
                "required": ["subscription_id"],
                "properties": {
                    "subscription_id": {"type": "string"},
                    "resource_group": {"type": "string"}
                }
            }),
        ),
        ToolDef::new(
            "list_storage_accounts",
            "List Azure Storage accounts in a subscription or resource group.",
            json!({
                "type": "object",
                "required": ["subscription_id"],
                "properties": {
                    "subscription_id": {"type": "string"},
                    "resource_group": {"type": "string"}
                }
            }),
        ),
        ToolDef::new(
            "list_key_vaults",
            "List Azure Key Vaults in a subscription or resource group (metadata only).",
            json!({
                "type": "object",
                "required": ["subscription_id"],
                "properties": {
                    "subscription_id": {"type": "string"},
                    "resource_group": {"type": "string"}
                }
            }),
        ),
        ToolDef::new(
            "list_key_vault_secrets",
            "List secret names & attributes (NEVER secret values) in an Azure Key Vault.",
            json!({
                "type": "object",
                "required": ["subscription_id", "resource_group", "vault_name"],
                "properties": {
                    "subscription_id": {"type": "string"},
                    "resource_group": {"type": "string"},
                    "vault_name": {"type": "string"}
                }
            }),
        ),
        ToolDef::new(
            "list_web_apps",
            "List Azure App Service Web Apps / Function Apps.",
            json!({
                "type": "object",
                "required": ["subscription_id"],
                "properties": {
                    "subscription_id": {"type": "string"},
                    "resource_group": {"type": "string"}
                }
            }),
        ),
        ToolDef::new(
            "list_container_apps",
            "List Azure Container Apps.",
            json!({
                "type": "object",
                "required": ["subscription_id"],
                "properties": {
                    "subscription_id": {"type": "string"},
                    "resource_group": {"type": "string"}
                }
            }),
        ),
        ToolDef::new(
            "list_sql_servers",
            "List Azure SQL / PostgreSQL Flexible Servers.",
            json!({
                "type": "object",
                "required": ["subscription_id"],
                "properties": {
                    "subscription_id": {"type": "string"},
                    "engine": {"type": "string", "enum": ["sql", "postgres"], "default": "sql"}
                }
            }),
        ),
        ToolDef::new(
            "list_fabric_capacities",
            "List Microsoft Fabric Capacities (SKU, state, region) via Azure ARM.",
            json!({
                "type": "object",
                "required": ["subscription_id"],
                "properties": {
                    "subscription_id": {"type": "string"},
                    "resource_group": {"type": "string"}
                }
            }),
        ),
        ToolDef::new(
            "arm_request",
            "Make a raw authenticated Azure Resource Manager (management.azure.com) REST call (read-only GET by default; secret-listing endpoints blocked).",
            json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "description": "Relative ARM path including ?api-version=..."},
                    "method": {"type": "string", "enum": ["get", "post", "put", "patch", "delete"], "default": "get"},
                    "body": {"type": "object", "description": "Optional inline JSON body (requires --allow-writes)"}
                }
            }),
        ),
    ]
}

async fn handle_tool(client: &FabricClient, allow_writes: bool, name: &str, args: &Value) -> ToolResult {
    let req_id = |k: &str| -> Result<String> {
        let s = args
            .get(k)
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing required parameter '{k}'"))?;
        validate_ident(s, k)
    };
    let opt_id = |k: &str| -> Result<Option<String>> {
        match args.get(k).and_then(|v| v.as_str()) {
            Some(s) if !s.trim().is_empty() => Ok(Some(validate_ident(s, k)?)),
            _ => Ok(None),
        }
    };

    let res: Result<Value> = match name {
        "list_subscriptions" => client
            .get_paginated(Audience::Azure, "subscriptions?api-version=2022-12-01", None)
            .await
            .map(Value::Array)
            .map_err(|e| anyhow::anyhow!("{e}")),
        "list_resource_groups" => match req_id("subscription_id") {
            Ok(sub) => client
                .get_paginated(
                    Audience::Azure,
                    &format!("subscriptions/{sub}/resourcegroups?api-version=2024-03-01"),
                    None,
                )
                .await
                .map(Value::Array)
                .map_err(|e| anyhow::anyhow!("{e}")),
            Err(e) => Err(e),
        },
        "list_resources" => match (req_id("subscription_id"), opt_id("resource_group")) {
            (Ok(sub), Ok(Some(rg))) => client
                .get_paginated(
                    Audience::Azure,
                    &format!("subscriptions/{sub}/resourceGroups/{rg}/resources?api-version=2024-03-01"),
                    None,
                )
                .await
                .map(Value::Array)
                .map_err(|e| anyhow::anyhow!("{e}")),
            (Ok(sub), Ok(None)) => client
                .get_paginated(
                    Audience::Azure,
                    &format!("subscriptions/{sub}/resources?api-version=2024-03-01"),
                    None,
                )
                .await
                .map(Value::Array)
                .map_err(|e| anyhow::anyhow!("{e}")),
            (Err(e), _) | (_, Err(e)) => Err(e),
        },
        "list_storage_accounts" => {
            provider_list(client, req_id("subscription_id"), opt_id("resource_group"), "Microsoft.Storage/storageAccounts", "2023-05-01").await
        }
        "list_key_vaults" => {
            provider_list(client, req_id("subscription_id"), opt_id("resource_group"), "Microsoft.KeyVault/vaults", "2023-07-01").await
        }
        "list_key_vault_secrets" => match (
            req_id("subscription_id"),
            req_id("resource_group"),
            req_id("vault_name"),
        ) {
            (Ok(sub), Ok(rg), Ok(vault)) => {
                // Explicitly project safe metadata fields only (defense-in-depth against secret exposure)
                client
                    .get_paginated(
                        Audience::Azure,
                        &format!("subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.KeyVault/vaults/{vault}/secrets?api-version=2023-07-01"),
                        None,
                    )
                    .await
                    .map(|items| {
                        Value::Array(
                            items
                                .into_iter()
                                .map(|s| {
                                    json!({
                                        "id": s.get("id"),
                                        "name": s.get("name"),
                                        "contentType": s.pointer("/properties/contentType"),
                                        "attributes": s.pointer("/properties/attributes"),
                                        "tags": s.get("tags")
                                    })
                                })
                                .collect(),
                        )
                    })
                    .map_err(|e| anyhow::anyhow!("{e}"))
            }
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => Err(e),
        },
        "list_web_apps" => {
            provider_list(client, req_id("subscription_id"), opt_id("resource_group"), "Microsoft.Web/sites", "2023-12-01").await
        }
        "list_container_apps" => {
            provider_list(client, req_id("subscription_id"), opt_id("resource_group"), "Microsoft.App/containerApps", "2024-03-01").await
        }
        "list_sql_servers" => {
            let engine = args.get("engine").and_then(|v| v.as_str()).unwrap_or("sql");
            let (prov, ver) = if engine.eq_ignore_ascii_case("postgres") {
                ("Microsoft.DBforPostgreSQL/flexibleServers", "2024-08-01")
            } else {
                ("Microsoft.Sql/servers", "2023-08-01-preview")
            };
            provider_list(client, req_id("subscription_id"), Ok(None), prov, ver).await
        }
        "list_fabric_capacities" => {
            provider_list(client, req_id("subscription_id"), opt_id("resource_group"), "Microsoft.Fabric/capacities", "2023-11-01").await
        }
        "arm_request" => {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let path_no_query = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
            if path.is_empty() || path.starts_with("http://") || path.starts_with("https://") {
                Err(anyhow::anyhow!("'path' must be a relative ARM path (e.g. subscriptions?api-version=2022-12-01)"))
            } else if FORBIDDEN_SECRET_ACTIONS.iter().any(|suf| path_no_query.ends_with(suf)) {
                Err(anyhow::anyhow!("Refusing secret-exfiltrating ARM action '{}'", path_no_query))
            } else {
                let m_str = args.get("method").and_then(|v| v.as_str()).unwrap_or("get").to_ascii_lowercase();
                if m_str != "get" && !allow_writes {
                    return ToolResult::error(
                        "Mutating/POST ARM requests are disabled by default. Launch azure-mcp with --allow-writes to permit them.",
                    );
                }
                let method = match m_str.as_str() {
                    "get" => Method::GET,
                    "post" => Method::POST,
                    "put" => Method::PUT,
                    "patch" => Method::PATCH,
                    "delete" => Method::DELETE,
                    other => return ToolResult::error(format!("Unsupported HTTP method '{other}'")),
                };
                let body = args.get("body").cloned();
                client
                    .request(Audience::Azure, method, path, None, body, None, false)
                    .await
                    .map(|r| json!({"status": r.status, "body": r.body}))
                    .map_err(|e| anyhow::anyhow!("{e}"))
            }
        }
        other => Err(anyhow::anyhow!("Unknown tool '{other}'")),
    };

    match res {
        Ok(v) => ToolResult::json(&v),
        Err(e) => ToolResult::error(e.to_string()),
    }
}

async fn provider_list(
    client: &FabricClient,
    sub: Result<String>,
    rg: Result<Option<String>>,
    provider_resource: &str,
    api_version: &str,
) -> Result<Value> {
    let sub = sub?;
    let ep = match rg? {
        Some(rg_name) => format!(
            "subscriptions/{sub}/resourceGroups/{rg_name}/providers/{provider_resource}?api-version={api_version}"
        ),
        None => format!(
            "subscriptions/{sub}/providers/{provider_resource}?api-version={api_version}"
        ),
    };
    client
        .get_paginated(Audience::Azure, &ep, None)
        .await
        .map(Value::Array)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let allow_writes = cli.allow_writes;
    let cfg = FabConfig::load().map_err(|e| anyhow::anyhow!("{e}"))?;
    let auth = Arc::new(AuthManager::new(&cfg).map_err(|e| anyhow::anyhow!("{e}"))?);
    let client = Arc::new(FabricClient::new(auth, false).map_err(|e| anyhow::anyhow!("{e}"))?);
    mcp_common::run_stdio_server("azure-mcp", env!("CARGO_PKG_VERSION"), tools(), move |name, args| {
        let c = Arc::clone(&client);
        async move { handle_tool(&c, allow_writes, &name, &args).await }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_ident_blocks_traversal_and_specials() {
        assert!(validate_ident("12345678-1234-1234-1234-1234567890ab", "sub").is_ok());
        assert!(validate_ident("rg-prod_01", "rg").is_ok());
        assert!(validate_ident("../other", "rg").is_err());
        assert!(validate_ident("a/b", "rg").is_err());
    }
}

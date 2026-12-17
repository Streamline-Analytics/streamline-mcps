//! Native JSON-RPC 2.0 stdio MCP server (`streamline-fab mcp`).
//!
//! Gives AI agents (Cursor, Claude Desktop, Claude Code, Antigravity, etc.) direct sub-10ms
//! access to Microsoft Fabric workspaces, items, PBIP/TMDL import & export, OneLake files,
//! Delta tables, jobs & semantic model refreshes, ACLs, and raw authenticated Fabric/Power BI REST calls.

use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use streamline_fab_core::ops::{
    self,
    api::ApiOptions,
    fs::{GetOptions, LsOptions},
    jobs::JobRunOptions,
    tables::TableLoadOptions,
    FabContext,
};
use streamline_fab_core::UPSTREAM_FAB_VERSION;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

const PROTOCOL_VERSION: &str = "2024-11-05";

enum ToolCallErr {
    InvalidParams(String),
    Execution(String),
}

pub async fn run_mcp_server(ctx: Arc<FabContext>) -> Result<(), String> {
    let stdin = tokio::io::stdin();
    let stdout = Arc::new(Mutex::new(tokio::io::stdout()));
    let mut lines = BufReader::new(stdin).lines();

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {"code": -32700, "message": format!("Parse error: {}", e)}
                });
                write_json_line(&stdout, &err).await?;
                continue;
            }
        };

        let Some(obj) = req.as_object() else {
            let err = json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {"code": -32600, "message": "Invalid Request: expected JSON object"}
            });
            write_json_line(&stdout, &err).await?;
            continue;
        };

        let id = obj.get("id").cloned();
        if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
            let err = json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "error": {"code": -32600, "message": "Invalid Request: missing jsonrpc 2.0"}
            });
            write_json_line(&stdout, &err).await?;
            continue;
        }
        let Some(method) = obj.get("method").and_then(|v| v.as_str()).map(|s| s.to_string()) else {
            let err = json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "error": {"code": -32600, "message": "Invalid Request: missing string method"}
            });
            write_json_line(&stdout, &err).await?;
            continue;
        };
        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no id and require no reply
        let Some(id) = id else {
            continue;
        };

        match method.as_str() {
            "initialize" => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": { "tools": {} },
                        "serverInfo": {
                            "name": "streamline-fab",
                            "version": env!("CARGO_PKG_VERSION"),
                            "upstreamParity": UPSTREAM_FAB_VERSION
                        }
                    }
                });
                write_json_line(&stdout, &resp).await?;
            }
            "ping" => {
                let resp = json!({"jsonrpc": "2.0", "id": id, "result": {}});
                write_json_line(&stdout, &resp).await?;
            }
            "tools/list" => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "tools": tool_definitions() }
                });
                write_json_line(&stdout, &resp).await?;
            }
            "tools/call" => {
                let ctx_c = Arc::clone(&ctx);
                let out_c = Arc::clone(&stdout);
                tokio::spawn(async move {
                    let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32602, "message": "Invalid params: missing tool name"}
                        });
                        let _ = write_json_line(&out_c, &resp).await;
                        return;
                    };
                    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                    let resp = match execute_tool(&ctx_c, name, &args).await {
                        Ok(val) => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{
                                    "type": "text",
                                    "text": serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string())
                                }],
                                "isError": false
                            }
                        }),
                        Err(ToolCallErr::InvalidParams(msg)) => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32602, "message": msg}
                        }),
                        Err(ToolCallErr::Execution(err_msg)) => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": err_msg }],
                                "isError": true
                            }
                        }),
                    };
                    let _ = write_json_line(&out_c, &resp).await;
                });
            }
            other => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32601, "message": format!("Method not found: {}", other)}
                });
                write_json_line(&stdout, &resp).await?;
            }
        }
    }
    Ok(())
}

async fn write_json_line(
    stdout: &Arc<Mutex<tokio::io::Stdout>>,
    val: &Value,
) -> Result<(), String> {
    let mut s = serde_json::to_string(val).map_err(|e| e.to_string())?;
    s.push('\n');
    let mut guard = stdout.lock().await;
    guard.write_all(s.as_bytes()).await.map_err(|e| e.to_string())?;
    guard.flush().await.map_err(|e| e.to_string())?;
    Ok(())
}

pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "fab_auth_status",
            "description": "Check Microsoft Fabric CLI authentication status (active account, tenant, auth source).",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "fab_ls",
            "description": "List Fabric workspaces, folders, items, OneLake files/tables, or virtual containers (/.capacities, /.connections, /.domains, /.gateways).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Fabric virtual path (e.g. '/', '/Analytics.Workspace', '/Analytics.Workspace/LH.Lakehouse/Files')"},
                    "all": {"type": "boolean", "description": "Include hidden virtual containers"},
                    "query": {"type": "string", "description": "Optional JMESPath filter expression"}
                }
            }
        },
        {
            "name": "fab_get",
            "description": "Get detailed properties (and optional definition with verbose=true) of a Fabric workspace, folder, item, or virtual resource.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": {"type": "string"},
                    "query": {"type": "string"},
                    "verbose": {"type": "boolean"}
                }
            }
        },
        {
            "name": "fab_exists",
            "description": "Check whether a Fabric workspace, folder, item, or OneLake path exists.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {"path": {"type": "string"}}
            }
        },
        {
            "name": "fab_find",
            "description": "Search across all Fabric workspaces and items in parallel.",
            "inputSchema": {
                "type": "object",
                "required": ["search_text"],
                "properties": {
                    "search_text": {"type": "string"},
                    "item_type": {"type": "string", "description": "Optional filter (e.g. Report, SemanticModel, Notebook, Lakehouse)"},
                    "workspace": {"type": "string", "description": "Optional workspace substring filter"}
                }
            }
        },
        {
            "name": "fab_export",
            "description": "Export a Fabric item definition (PBIP/TMDL/Notebook/Pipeline/etc.) or all workspace items (all=true) to a local directory.",
            "inputSchema": {
                "type": "object",
                "required": ["path", "output"],
                "properties": {
                    "path": {"type": "string"},
                    "output": {"type": "string"},
                    "all": {"type": "boolean"},
                    "format": {"type": "string"},
                    "force": {"type": "boolean"}
                }
            }
        },
        {
            "name": "fab_import",
            "description": "Import a local item definition folder (PBIP/TMDL/Notebook/Pipeline/etc.) to create or update (force=true) a Fabric item.",
            "inputSchema": {
                "type": "object",
                "required": ["path", "input"],
                "properties": {
                    "path": {"type": "string"},
                    "input": {"type": "string"},
                    "format": {"type": "string"},
                    "force": {"type": "boolean"}
                }
            }
        },
        {
            "name": "fab_mkdir",
            "description": "Create a Fabric workspace, folder, item, or OneLake directory.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": {"type": "string"},
                    "params": {"type": "array", "items": {"type": "string"}, "description": "Optional key=value parameters"}
                }
            }
        },
        {
            "name": "fab_job_run",
            "description": "Start or run a Fabric item job (Notebook, Pipeline, SparkJob, Lakehouse TableMaintenance) or refresh a SemanticModel.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": {"type": "string"},
                    "wait": {"type": "boolean", "description": "Wait for job completion (default true)"},
                    "params": {"type": "array", "items": {"type": "string"}},
                    "timeout_secs": {"type": "integer"}
                }
            }
        },
        {
            "name": "fab_job_list",
            "description": "List recent job runs or schedules for a Fabric item or Semantic Model refresh history.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": {"type": "string"},
                    "schedule": {"type": "boolean"}
                }
            }
        },
        {
            "name": "fab_table_schema",
            "description": "Read a Lakehouse Delta table schema directly from OneLake _delta_log.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {"path": {"type": "string", "description": "e.g. /Ws.Workspace/LH.Lakehouse/Tables/my_table"}}
            }
        },
        {
            "name": "fab_table_load",
            "description": "Load a OneLake file or folder into a Lakehouse Delta table.",
            "inputSchema": {
                "type": "object",
                "required": ["path", "file"],
                "properties": {
                    "path": {"type": "string"},
                    "file": {"type": "string"},
                    "mode": {"type": "string", "enum": ["overwrite", "append"]},
                    "format": {"type": "string"}
                }
            }
        },
        {
            "name": "fab_acl_ls",
            "description": "List ACL role assignments for a Workspace, Item, Connection, Gateway, or OneLake path.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {"path": {"type": "string"}}
            }
        },
        {
            "name": "fab_api",
            "description": "Make a raw authenticated REST API request against Fabric, Power BI, Storage/OneLake, or Azure ARM (inline JSON body only).",
            "inputSchema": {
                "type": "object",
                "required": ["endpoint"],
                "properties": {
                    "endpoint": {"type": "string"},
                    "method": {"type": "string", "enum": ["get", "post", "put", "patch", "delete"]},
                    "audience": {"type": "string", "enum": ["fabric", "powerbi", "storage", "azure"]},
                    "input": {"type": "string", "description": "Inline JSON request body"},
                    "query": {"type": "string", "description": "Optional JMESPath filter"}
                }
            }
        },
        {
            "name": "fab_desc",
            "description": "Describe supported commands and capabilities for a Fabric path or item type (or all 51 v1.9.0 item types when path is omitted).",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string"}}
            }
        },
        {
            "name": "fab_dag_validate",
            "description": "Validate Fabric Data Pipeline DAGs (*.DataPipeline/pipeline-content.json) for Wait-0, cycles, broken dependsOn, duplicate activities, and Try-Catch failure swallows.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {"path": {"type": "string", "description": "Local directory or pipeline-content.json path"}}
            }
        }
    ])
}

async fn execute_tool(ctx: &FabContext, name: &str, args: &Value) -> Result<Value, ToolCallErr> {
    let req_str = |k: &str| -> Result<String, ToolCallErr> {
        args.get(k)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| ToolCallErr::InvalidParams(format!("Missing required parameter '{}'", k)))
    };
    let opt_str = |k: &str| -> Option<String> {
        args.get(k).and_then(|v| v.as_str()).map(|s| s.to_string())
    };
    let opt_bool = |k: &str, default: bool| -> bool {
        args.get(k).and_then(|v| v.as_bool()).unwrap_or(default)
    };

    let res = match name {
        "fab_auth_status" => Ok(serde_json::to_value(ctx.client.auth().status().await).unwrap()),
        "fab_ls" => {
            ops::fs::ls(
                ctx,
                opt_str("path").as_deref(),
                &LsOptions {
                    long: true,
                    all: opt_bool("all", false),
                    query: opt_str("query"),
                },
            )
            .await
        }
        "fab_get" => {
            let p = req_str("path")?;
            ops::fs::get(
                ctx,
                &p,
                &GetOptions {
                    query: opt_str("query"),
                    output: None,
                    verbose: opt_bool("verbose", false),
                    force: false,
                },
            )
            .await
        }
        "fab_exists" => {
            let p = req_str("path")?;
            ops::fs::exists(ctx, &p).await.map(|b| json!({"exists": b}))
        }
        "fab_find" => {
            let q = req_str("search_text")?;
            let mut params = Vec::new();
            if let Some(t) = opt_str("item_type") {
                params.push(format!("type={}", t));
            }
            if let Some(w) = opt_str("workspace") {
                params.push(format!("workspace={}", w));
            }
            ops::find::find(ctx, &q, &params, None).await
        }
        "fab_export" => {
            let p = req_str("path")?;
            let out = PathBuf::from(req_str("output")?);
            ops::fs::export(
                ctx,
                &p,
                &out,
                opt_bool("all", false),
                opt_str("format").as_deref(),
                opt_bool("force", false),
            )
            .await
        }
        "fab_import" => {
            let p = req_str("path")?;
            let inp = PathBuf::from(req_str("input")?);
            ops::fs::import(
                ctx,
                &p,
                &inp,
                opt_str("format").as_deref(),
                opt_bool("force", false),
            )
            .await
        }
        "fab_mkdir" => {
            let p = req_str("path")?;
            let params: Vec<String> = args
                .get("params")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            ops::fs::mkdir(ctx, &p, &params).await
        }
        "fab_job_run" => {
            let p = req_str("path")?;
            let params: Vec<String> = args
                .get("params")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            ops::jobs::start_or_run(
                ctx,
                &p,
                &JobRunOptions {
                    params,
                    config: Vec::new(),
                    input: None,
                    wait: opt_bool("wait", true),
                    timeout_secs: args.get("timeout_secs").and_then(|v| v.as_u64()),
                    polling_interval_secs: None,
                },
            )
            .await
        }
        "fab_job_list" => {
            let p = req_str("path")?;
            ops::jobs::run_list(ctx, &p, opt_bool("schedule", false)).await
        }
        "fab_table_schema" => {
            let p = req_str("path")?;
            ops::tables::schema(ctx, &p).await
        }
        "fab_table_load" => {
            let p = req_str("path")?;
            let file = req_str("file")?;
            ops::tables::load(
                ctx,
                &p,
                &TableLoadOptions {
                    file,
                    extension: None,
                    mode: opt_str("mode").unwrap_or_else(|| "overwrite".to_string()),
                    format: opt_str("format"),
                },
            )
            .await
        }
        "fab_acl_ls" => {
            let p = req_str("path")?;
            ops::acls::ls(ctx, &p, None).await
        }
        "fab_api" => {
            let ep = req_str("endpoint")?;
            ops::api::request(
                ctx,
                &ep,
                &ApiOptions {
                    method: opt_str("method").unwrap_or_else(|| "get".to_string()),
                    input: opt_str("input"),
                    audience: opt_str("audience"),
                    params: Vec::new(),
                    headers: Vec::new(),
                    query: opt_str("query"),
                    show_headers: false,
                    allow_file_input: false,
                },
            )
            .await
        }
        "fab_desc" => {
            let cwd = ctx.cwd().await;
            ops::describe::describe(opt_str("path").as_deref(), &cwd)
        }
        "fab_dag_validate" => {
            let p = PathBuf::from(req_str("path")?);
            ops::dag::validate_path(&p).map(|r| serde_json::to_value(r).unwrap())
        }
        other => {
            return Err(ToolCallErr::InvalidParams(format!(
                "Unknown MCP tool '{}'",
                other
            )));
        }
    };

    res.map_err(|e| ToolCallErr::Execution(e.to_string()))
}

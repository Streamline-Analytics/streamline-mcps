//! Delta table (`table`) commands matching `microsoft/fabric-cli` `v1.9.0`:
//! `table schema`, `table load`, `table optimize`, `table vacuum`.

use crate::error::{ErrorCode, FabError, FabResult};
use crate::ops::{onelake, FabContext};
use crate::path::FabPath;
use crate::types::{FabricJobType, ItemType};
use serde_json::{json, Value};

fn extract_lakehouse_table(path: &FabPath) -> FabResult<String> {
    let FabPath::OneLake {
        item_type, subpath, ..
    } = path
    else {
        return Err(FabError::new(
            ErrorCode::InvalidPath,
            "Table commands require a Lakehouse Tables/<table_name> path.",
        ));
    };
    if *item_type != ItemType::Lakehouse {
        return Err(FabError::new(
            ErrorCode::InvalidOperation,
            "Table operations are only supported within a Lakehouse.",
        ));
    }
    if subpath.len() < 2 || !subpath[0].eq_ignore_ascii_case("Tables") {
        return Err(FabError::new(
            ErrorCode::InvalidPath,
            "Path must point to a table under Tables/<table_name>.",
        ));
    }
    Ok(subpath[1..].join("/"))
}

/// Read the Delta table schema directly from `_delta_log/*.json` in OneLake.
pub async fn schema(ctx: &FabContext, raw_path: &str) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let table_name = extract_lakehouse_table(&parsed)?;
    let (ws_id, item_id, subpath) = onelake::resolve_dfs_target(ctx, &parsed).await?;

    let mut delta_log_sub = subpath.clone();
    delta_log_sub.push("_delta_log".to_string());
    let delta_log_path = match parsed.clone() {
        FabPath::OneLake {
            workspace,
            ws_type,
            folders,
            item_name,
            item_type,
            ..
        } => FabPath::OneLake {
            workspace,
            ws_type,
            folders,
            item_name,
            item_type,
            subpath: delta_log_sub,
        },
        _ => unreachable!(),
    };

    let entries = onelake::ls(ctx, &delta_log_path, false).await?;
    let mut json_commits: Vec<String> = entries
        .into_iter()
        .filter(|e| !e.is_directory && e.name.ends_with(".json"))
        .map(|e| e.full_path)
        .collect();
    json_commits.sort();
    json_commits.reverse();

    for commit_full in &json_commits {
        let dfs_rel = format!("{}/{}", ws_id, commit_full);
        let bytes = onelake::download_bytes(ctx, &dfs_rel).await?;
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines() {
            if let Ok(obj) = serde_json::from_str::<Value>(line) {
                if let Some(schema_str) = obj
                    .pointer("/metaData/schemaString")
                    .and_then(|v| v.as_str())
                {
                    let parsed_schema: Value = serde_json::from_str(schema_str).map_err(|e| {
                        FabError::new(ErrorCode::InvalidDeltaTable, format!("Corrupt Delta schema: {}", e))
                    })?;
                    return Ok(json!({
                        "table": table_name,
                        "lakehouseId": item_id,
                        "schema": parsed_schema
                    }));
                }
            }
        }
    }

    Err(FabError::new(
        ErrorCode::InvalidDeltaTable,
        format!("No Delta Lake metadata schema found in _delta_log for '{}'.", table_name),
    ))
}

#[derive(Debug, Clone)]
pub struct TableLoadOptions {
    pub file: String,
    pub extension: Option<String>,
    pub mode: String,
    pub format: Option<String>,
}

pub async fn load(
    ctx: &FabContext,
    raw_path: &str,
    opts: &TableLoadOptions,
) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let table_name = extract_lakehouse_table(&parsed)?;
    let (ws_id, lh_id, _, _) = ctx.resolve_item_path(&parsed).await?;

    let mode = if opts.mode.eq_ignore_ascii_case("append") {
        "Append"
    } else {
        "Overwrite"
    };
    let fmt = opts.format.as_deref().unwrap_or("Parquet");
    let path_type = if opts.file.ends_with('/') { "Folder" } else { "File" };

    let mut body = json!({
        "relativePath": opts.file,
        "pathType": path_type,
        "mode": mode,
        "fileFormatOptions": {
            "format": fmt
        }
    });
    if let Some(ref ext) = opts.extension {
        if fmt.eq_ignore_ascii_case("csv") {
            for kv in ext.split(',') {
                if let Some((k, v)) = kv.split_once('=') {
                    body["fileFormatOptions"][k.trim()] = json!(v.trim());
                }
            }
        }
    }

    let encoded_table: String = url::form_urlencoded::byte_serialize(table_name.as_bytes()).collect();
    let ep = format!("workspaces/{}/lakehouses/{}/tables/{}/load", ws_id, lh_id, encoded_table);
    let resp = ctx.client.post_json(&ep, body, true).await?;
    Ok(json!({
        "table": table_name,
        "mode": mode,
        "status": "Loaded",
        "response": resp.body
    }))
}

pub async fn optimize(
    ctx: &FabContext,
    raw_path: &str,
    vorder: bool,
    zorder: Option<&str>,
) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let table_name = extract_lakehouse_table(&parsed)?;
    let (ws_id, lh_id, _, _) = ctx.resolve_item_path(&parsed).await?;

    let mut opt_settings = json!({ "vOrder": vorder });
    if let Some(cols) = zorder {
        let list: Vec<String> = cols
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        opt_settings["zOrderBy"] = json!(list);
    }

    let body = json!({
        "executionData": {
            "tableName": table_name,
            "optimizeSettings": opt_settings
        }
    });
    let ep = format!(
        "workspaces/{}/items/{}/jobs/instances?jobType={}",
        ws_id,
        lh_id,
        FabricJobType::TableMaintenance.as_str()
    );
    let resp = ctx.client.post_json(&ep, body, true).await?;
    Ok(json!({"table": table_name, "action": "optimize", "response": resp.body}))
}

pub async fn vacuum(
    ctx: &FabContext,
    raw_path: &str,
    retain_n_hours: u64,
) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let table_name = extract_lakehouse_table(&parsed)?;
    let (ws_id, lh_id, _, _) = ctx.resolve_item_path(&parsed).await?;

    let days = retain_n_hours / 24;
    let rem_hours = retain_n_hours % 24;
    let retention = format!("{}.{:02}:00:00", days, rem_hours);

    let body = json!({
        "executionData": {
            "tableName": table_name,
            "vacuumSettings": {
                "retentionPeriod": retention
            }
        }
    });
    let ep = format!(
        "workspaces/{}/items/{}/jobs/instances?jobType={}",
        ws_id,
        lh_id,
        FabricJobType::TableMaintenance.as_str()
    );
    let resp = ctx.client.post_json(&ep, body, true).await?;
    Ok(json!({"table": table_name, "action": "vacuum", "retentionPeriod": retention, "response": resp.body}))
}

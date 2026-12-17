//! Parallel async `find` command across Fabric workspaces and items.

use crate::auth::Audience;
use crate::error::FabResult;
use crate::ops::FabContext;
use crate::query::{apply_jmespath, parse_kv_params};
use futures::stream::{self, StreamExt};
use serde_json::{json, Value};

pub async fn find(
    ctx: &FabContext,
    search_text: &str,
    raw_params: &[String],
    query: Option<&str>,
) -> FabResult<Value> {
    let params = parse_kv_params(raw_params)?;
    let filter_type = params
        .get("type")
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase());
    let filter_ws = params
        .get("workspace")
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase());
    let needle = search_text.to_ascii_lowercase();

    let workspaces = ctx.list_workspaces().await?;
    let mut matches = Vec::new();

    let mut target_ws = Vec::new();
    for ws in workspaces {
        let ws_id = ws.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let ws_name = ws.get("displayName").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let ws_type = ws.get("type").and_then(|v| v.as_str()).unwrap_or("Workspace").to_string();
        if let Some(ref fw) = filter_ws {
            if !ws_name.to_ascii_lowercase().contains(fw) {
                continue;
            }
        }
        if ws_name.to_ascii_lowercase().contains(&needle)
            && filter_type.as_deref().map(|t| t == "workspace").unwrap_or(true)
        {
            matches.push(json!({
                "path": format!("/{}.{}", ws_name, ws_type),
                "id": ws_id,
                "name": ws_name,
                "type": ws_type
            }));
        }
        target_ws.push((ws_id, ws_name, ws_type));
    }

    // Fan out across workspaces in parallel (up to 8 concurrent requests)
    let per_ws: Vec<Vec<Value>> = stream::iter(target_ws)
        .map(|(ws_id, ws_name, ws_type)| {
            let needle = needle.clone();
            let filter_type = filter_type.clone();
            async move {
                let mut found = Vec::new();
                if let Ok(items) = ctx
                    .client
                    .get_paginated(Audience::Fabric, &format!("workspaces/{}/items", ws_id), None)
                    .await
                {
                    for it in items {
                        let name = it.get("displayName").and_then(|v| v.as_str()).unwrap_or("");
                        let typ = it.get("type").and_then(|v| v.as_str()).unwrap_or("Item");
                        let id = it.get("id").and_then(|v| v.as_str()).unwrap_or("");
                        if let Some(ref ft) = filter_type {
                            if typ.to_ascii_lowercase() != *ft {
                                continue;
                            }
                        }
                        if name.to_ascii_lowercase().contains(&needle)
                            || id.to_ascii_lowercase().contains(&needle)
                        {
                            found.push(json!({
                                "path": format!("/{}.{}/{}.{}", ws_name, ws_type, name, typ),
                                "id": id,
                                "name": name,
                                "type": typ,
                                "workspaceId": ws_id
                            }));
                        }
                    }
                }
                found
            }
        })
        .buffer_unordered(8)
        .collect()
        .await;

    for chunk in per_ws {
        matches.extend(chunk);
    }

    let val = Value::Array(matches);
    if let Some(q) = query {
        return apply_jmespath(&val, q);
    }
    Ok(val)
}

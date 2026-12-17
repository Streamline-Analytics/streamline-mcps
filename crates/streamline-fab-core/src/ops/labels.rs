//! Sensitivity label (`label`) commands matching `microsoft/fabric-cli` `v1.9.0`:
//! `label set`, `label rm`, `label list-local`.

use crate::error::{ErrorCode, FabError, FabResult};
use crate::ops::FabContext;
use crate::path::FabPath;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub async fn list_local(ctx: &FabContext) -> FabResult<Value> {
    let map = load_local_labels(ctx).await?;
    Ok(serde_json::to_value(map).unwrap_or_else(|_| json!({})))
}

pub async fn set(ctx: &FabContext, raw_path: &str, label_name: &str) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let (_ws_id, item_id, item_type, _) = ctx.resolve_item_path(&parsed).await?;

    let labels = load_local_labels(ctx).await?;
    let label_id = labels
        .iter()
        .find(|(k, v)| k.eq_ignore_ascii_case(label_name) || v.eq_ignore_ascii_case(label_name))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| label_name.to_string());

    let body = json!({
        "items": [{ "id": item_id, "type": item_type.as_str() }],
        "labelId": label_id
    });
    let resp = ctx
        .client
        .post_json("admin/items/bulkSetLabels", body, false)
        .await?;
    Ok(resp.body)
}

pub async fn rm(ctx: &FabContext, raw_path: &str) -> FabResult<Value> {
    let cwd = ctx.cwd().await;
    let parsed = FabPath::parse(raw_path, &cwd)?;
    let (_ws_id, item_id, item_type, _) = ctx.resolve_item_path(&parsed).await?;

    let body = json!({
        "items": [{ "id": item_id, "type": item_type.as_str() }]
    });
    let resp = ctx
        .client
        .post_json("admin/items/bulkRemoveLabels", body, false)
        .await?;
    Ok(resp.body)
}

async fn load_local_labels(ctx: &FabContext) -> FabResult<BTreeMap<String, String>> {
    let path = ctx
        .config
        .read()
        .await
        .get("local_definition_labels")
        .ok()
        .flatten()
        .unwrap_or_default();
    if path.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let raw = tokio::fs::read_to_string(&path).await.map_err(|e| {
        FabError::new(
            ErrorCode::InvalidInput,
            format!("Failed reading local_definition_labels '{}': {}", path, e),
        )
    })?;
    let parsed: Value = serde_json::from_str(&raw)
        .map_err(|e| FabError::new(ErrorCode::InvalidJson, format!("Invalid labels JSON: {}", e)))?;
    let mut out = BTreeMap::new();
    if let Some(obj) = parsed.as_object() {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_string());
            } else if let Some(id) = v.get("id").and_then(|s| s.as_str()) {
                out.insert(k.clone(), id.to_string());
            }
        }
    } else if let Some(arr) = parsed.as_array() {
        for item in arr {
            if let (Some(name), Some(id)) = (
                item.get("name").and_then(|s| s.as_str()),
                item.get("id").and_then(|s| s.as_str()),
            ) {
                out.insert(name.to_string(), id.to_string());
            }
        }
    }
    Ok(out)
}
